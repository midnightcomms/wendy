"""Browser-based capture and evidence-led component detection."""

from __future__ import annotations

import gzip
import hashlib
import logging
import os
import re
import threading
import time
from contextlib import contextmanager
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urljoin, urlsplit

from . import artifact_store, dast, storage
from .browser_observations import BrowserObservations, CSP_INIT_SCRIPT
from .page_surface import MAX_MANIFEST_BYTES, capture_surface
from .performance_har import analyze_har
from .favicon import favicon_hashes
from .image_preview import extract_exif
from .fingerprint import compute_fingerprint
from .extractions import extract as extract_definitions
from .technology import runtime_snapshot
from .network import RestrictedProxy, fetch_small_public, public_addresses, target_variants, valid_web_port, validate_tor_host
from .tls_probe import probe_tls
from .traffic_analysis import analyze_traffic
from .vulnerabilities import lookup_vulnerabilities
from .safe_browsing import navigation_urls
from .waf import detect_waf
from .hosting import cookie_technology_components, inspect_hosting_cookies
from .cookies import capture_cookie_inventory
from .user_agents import profile as user_agent_profile


MAX_HTML = 8 * 1024 * 1024
LOG = logging.getLogger(__name__)


@contextmanager
def bounded_playwright(factory, seconds: int):
    """Release a worker if a browser call or HAR close stops responding."""
    manager = factory()
    expired = threading.Event()
    timer = None

    def stop_driver() -> None:
        expired.set()
        driver = manager._connection._transport._proc
        if driver is not None and driver.returncode is None:
            try:
                driver.kill()
            except ProcessLookupError:
                pass

    try:
        with manager as playwright:
            timer = threading.Timer(seconds, stop_driver)
            timer.daemon = True
            timer.start()
            yield playwright
    except Exception as exc:
        if expired.is_set():
            raise TimeoutError(f"Browser capture exceeded {seconds} seconds") from exc
        raise
    finally:
        if timer is not None:
            timer.cancel()


def retained_main_body(response, response_by_request: dict) -> bytes:
    """Read the main document saved by the requestfinished handler."""
    item = response_by_request.get(response.request)
    path = item.get("body_path") if item else None
    if not path:
        raise RuntimeError("Main response body did not finish during capture")
    with gzip.open(path, "rb") as handle:
        raw = handle.read(MAX_HTML + 1)
    if len(raw) > MAX_HTML:
        raise RuntimeError("Page HTML exceeds the 8 MiB capture limit")
    if hashlib.sha1(raw, usedforsecurity=False).hexdigest() != item["body_sha1"]:
        raise RuntimeError("Saved main response body failed integrity check")
    return raw


class PageInspector(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.scripts: list[str] = []
        self.styles: list[str] = []
        self.icons: list[str] = []
        self.generator: str | None = None
        self.text_parts: list[str] = []
        self.skip = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        data = dict(attrs)
        if tag in {"script", "style"}:
            self.skip += 1
        if tag == "script" and data.get("src"):
            self.scripts.append(data["src"] or "")
        if tag == "link" and data.get("rel") == "stylesheet" and data.get("href"):
            self.styles.append(data["href"] or "")
        if tag == "link" and "icon" in (data.get("rel") or "").lower().split() and data.get("href"):
            self.icons.append(data["href"] or "")
        if tag == "meta" and (data.get("name") or "").lower() == "generator":
            self.generator = data.get("content")

    def handle_endtag(self, tag: str) -> None:
        if tag in {"script", "style"}:
            self.skip = max(0, self.skip - 1)

    def handle_data(self, data: str) -> None:
        if not self.skip and data.strip():
            self.text_parts.append(data.strip())


def detect_components(dom: str, headers: dict[str, str], asset_urls: list[str]) -> list[dict[str, str | None]]:
    inspector = PageInspector()
    inspector.feed(dom)
    found: dict[tuple[str, str | None, str], dict[str, str | None]] = {}

    def add(name: str, version: str | None, ecosystem: str | None, source: str, evidence: str,
            confidence: str, purl: str | None = None, cpe: str | None = None) -> None:
        key = (name.lower(), version, source)
        found[key] = {"name": name, "version": version, "ecosystem": ecosystem,
                      "source": source, "evidence": evidence[:1000], "confidence": confidence,
                      "purl": purl, "cpe": cpe}

    urls = list(dict.fromkeys(asset_urls + inspector.scripts + inspector.styles))
    for url in urls[:500]:
        url = unquote(url)
        parsed = urlsplit(url)
        host = (parsed.hostname or "").lower()
        matches = (
            (("cdn.jsdelivr.net",), r"^/npm/(@?[^/@?#]+(?:/[^/@?#]+)?)@([0-9][^/?#]*)", "npm"),
            (("unpkg.com",), r"^/(@?[^/@?#]+(?:/[^/@?#]+)?)@([0-9][^/?#]*)", "npm"),
            (("static.parastorage.com",),
             r"^/unpkg/(@?[^/@?#]+(?:/[^/@?#]+)?)@([0-9][^/?#]*)", "npm"),
            (("cdnjs.cloudflare.com",), r"^/ajax/libs/([^/?#]+)/([0-9][^/?#]*)", "generic"),
            (("ajax.googleapis.com",), r"^/ajax/libs/([^/?#]+)/([0-9][^/?#]*)", "generic"),
        )
        for hosts, pattern, ecosystem in matches:
            if host not in hosts:
                continue
            match = re.search(pattern, parsed.path, re.I)
            if match:
                name, version = match.groups()
                name = {"jqueryui": "jquery-ui"}.get(name.lower(), name)
                if name in {"jquery", "jquery-ui"}:
                    ecosystem = "npm"
                purl = f"pkg:{ecosystem}/{name}@{version}" if ecosystem == "npm" else None
                add(name, version, ecosystem, "asset", url, "high", purl=purl)
                break
        else:
            filename = parsed.path.rsplit("/", 1)[-1]
            match = re.match(r"(jquery|bootstrap|vue|react|angular|modernizr|font-awesome)[.-](\d+\.\d+(?:\.\d+)?)", filename, re.I)
            if match:
                add(match.group(1).lower(), match.group(2), None, "asset", url, "medium")
                continue
            known_files = {
                "jquery": r"^jquery(?:[.-](?:min|slim|migrate|\d))?(?:[.-]|$)",
                "bootstrap": r"^bootstrap(?:[.-](?:bundle|min|\d))?(?:[.-]|$)",
                "modernizr": r"^modernizr(?:[.-]|$)",
                "masonry": r"^masonry(?:[.-]|$)",
                "font-awesome": r"^font-awesome(?:[.-]|$)",
                "react": r"^react(?:[.-](?:production|min|development|\d))?(?:[.-]|$)",
                "vue": r"^vue(?:[.-](?:runtime|min|\d))?(?:[.-]|$)",
            }
            for name, pattern in known_files.items():
                if re.search(pattern, filename, re.I):
                    add(name, None, None, "asset", url, "low")
                    break

        path = parsed.path.lower()
        for marker, name in (("/_next/", "Next.js"), ("/_nuxt/", "Nuxt"),
                             ("/wp-content/", "WordPress"), ("/wp-includes/", "WordPress")):
            if marker in path:
                add(name, None, None, "asset", url, "medium")
                break
        if path.startswith("/etc.clientlibs/") or path.startswith("/etc/cloudsettings.kernel.js/"):
            add("Adobe Experience Manager", None, None, "asset", url, "high")
        if host == "assets.adobedtm.com" and re.search(r"/launch-[^/]+\.js$", path):
            add("Adobe Launch", None, None, "asset", url, "high")
        if "/@adobe/helix-rum-js@" in path:
            add("@adobe/helix-rum-js", None, "npm", "asset", url, "high")

    lowered = {key.lower(): value for key, value in headers.items()}
    header_products = {
        "server": [
            (r"\bnginx(?:/([0-9][\w.\-]*))?\b", "nginx", "nginx:nginx"),
            (r"\bApache(?:/([0-9][\w.\-]*))?\b", "Apache HTTP Server", "apache:http_server"),
            (r"\bMicrosoft-IIS(?:/([0-9][\w.\-]*))?\b", "Microsoft IIS", "microsoft:internet_information_services"),
            (r"\bopenresty(?:/([0-9][\w.\-]*))?\b", "OpenResty", None),
            (r"\bCaddy(?:/([0-9][\w.\-]*))?\b", "Caddy", None),
            (r"\bLiteSpeed(?:/([0-9][\w.\-]*))?\b", "LiteSpeed", None),
            (r"\benvoy(?:/([0-9][\w.\-]*))?\b", "Envoy", None),
            (r"\bgunicorn(?:/([0-9][\w.\-]*))?\b", "Gunicorn", None),
            (r"\bcloudflare\b", "Cloudflare", None),
            (r"\bgws\b", "Google Web Server", None),
        ],
        "x-powered-by": [
            (r"\bPHP(?:/([0-9][\w.\-]*))?\b", "PHP", "php:php"),
            (r"\bASP\.NET(?:/([0-9][\w.\-]*))?\b", "ASP.NET", None),
            (r"\bExpress\b", "Express", None),
            (r"\bNext\.js(?:/([0-9][\w.\-]*))?\b", "Next.js", None),
        ],
    }
    for header, products in header_products.items():
        value = lowered.get(header, "")
        for pattern, name, vendor_product in products:
            match = re.search(pattern, value, re.I)
            if match:
                version = match.group(1) if match.lastindex else None
                cpe = f"cpe:2.3:a:{vendor_product}:{version}:*:*:*:*:*:*:*" if version and vendor_product else None
                add(name, version, None, "header", f"{header}: {value}", "high", cpe=cpe)
    for header, name in (("cf-ray", "Cloudflare"), ("x-vercel-id", "Vercel"),
                         ("x-amz-cf-id", "Amazon CloudFront"),
                         ("akamai-cache-status", "Akamai")):
        if header in lowered and not any(c["name"] == name for c in found.values()):
            add(name, None, None, "header", f"{header}: {lowered[header]}", "medium")
    if inspector.generator:
        for pattern, name, vendor_product in (
            (r"\bWordPress(?:\s+([0-9][\w.\-]*))?\b", "WordPress", "wordpress:wordpress"),
            (r"\bDrupal(?:\s+([0-9][\w.\-]*))?\b", "Drupal", "drupal:drupal"),
            (r"\bJoomla!(?:\s+([0-9][\w.\-]*))?", "Joomla", "joomla:joomla"),
            (r"\bGhost(?:\s+([0-9][\w.\-]*))?\b", "Ghost", None),
        ):
            match = re.search(pattern, inspector.generator, re.I)
            if match:
                version = match.group(1)
                cpe = f"cpe:2.3:a:{vendor_product}:{version}:*:*:*:*:*:*:*" if version and vendor_product else None
                add(name, version, None, "dom", f"meta generator: {inspector.generator}", "high", cpe=cpe)
                break
    for marker, name in (("__NEXT_DATA__", "Next.js"), ("__NUXT__", "Nuxt")):
        if marker in dom and not any(c["name"] == name for c in found.values()):
            add(name, None, None, "dom", f"DOM marker: {marker}", "medium")
    versioned = {(c["name"].lower(), c["source"]) for c in found.values() if c["version"]}
    return [c for c in found.values() if c["version"] or (c["name"].lower(), c["source"]) not in versioned]


def capture(scan: dict, proxy: RestrictedProxy) -> None:
    from playwright.sync_api import TimeoutError as PlaywrightTimeoutError, sync_playwright

    scan_id = scan["id"]
    target = scan["target"]
    tor_mode = scan.get("network_mode") == "tor"
    browser_profile = user_agent_profile(scan.get("user_agent_profile") or "chromium")
    selected_user_agent = scan.get("user_agent") or browser_profile["user_agent"]
    resolved: list[str] = []
    attempts: list[dict] = []
    before = len(proxy.connections)
    artifact_dir = storage.DATA_DIR / "artifacts" / scan_id
    response_dir = artifact_dir / "responses"
    response_dir.mkdir(parents=True, exist_ok=True)
    har_path = artifact_dir / "traffic.har.zip"
    assets_by_page: dict = {}
    redirects_by_page: dict = {}
    observed_responses: list[dict] = []
    response_by_request: dict = {}
    request_started: dict = {}
    browser_cookie_names: list[dict] = []
    browser_observations = BrowserObservations()
    surface: dict = {}
    performance: dict = {}
    with bounded_playwright(sync_playwright, 180 if tor_mode else 120) as playwright:
        browser_args = ["--proxy-bypass-list=<-loopback>", "--disable-background-networking",
                        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp", "--dns-prefetch-disable"]
        target_port = urlsplit(target).port
        if target_port is not None and valid_web_port(target_port):
            # Chromium blocks some otherwise valid HTTP(S) ports before the proxy sees them.
            browser_args.append(f"--explicitly-allowed-ports={target_port}")
        browser = playwright.chromium.launch(
            headless=True,
            proxy={"server": f"http://127.0.0.1:{proxy.server_port}"},
            args=browser_args,
        )
        context_options = {
            "viewport": {"width": 390, "height": 844} if browser_profile["mobile"] else {"width": 1440, "height": 900},
            "service_workers": "block", "ignore_https_errors": False,
            "record_har_path": str(har_path), "record_har_content": "embed", "record_har_mode": "full",
        }
        if browser_profile["mobile"]:
            context_options.update(is_mobile=True, has_touch=True, device_scale_factor=2)
        if selected_user_agent:
            context_options["user_agent"] = selected_user_agent
        context = browser.new_context(**context_options)
        context.add_init_script(script=CSP_INIT_SCRIPT)
        if not selected_user_agent:
            blank = context.new_page()
            selected_user_agent = blank.evaluate("navigator.userAgent")
            blank.close()
        storage.update_scan(scan_id, user_agent=selected_user_agent)
        def guard_request(route) -> None:
            try:
                parts = urlsplit(route.request.url)
                if parts.scheme in {"data", "blob", "about"}:
                    route.continue_()
                    return
                if parts.scheme not in {"http", "https"} or not parts.hostname:
                    raise ValueError("Unsupported resource URL")
                port = parts.port if parts.port is not None else (443 if parts.scheme == "https" else 80)
                if not valid_web_port(port):
                    raise ValueError("Unsupported resource port")
                validate_tor_host(parts.hostname) if tor_mode else public_addresses(parts.hostname)
                route.continue_()
            except Exception:
                route.abort()

        context.route("**/*", guard_request)

        def on_request(request, active_page) -> None:
            request_started[request] = time.perf_counter()
            browser_observations.playwright_request(request)
            if request.resource_type in {"script", "stylesheet"}:
                assets_by_page[active_page].append(request.url)

        def on_response(response, active_page) -> None:
            is_main = response.request.is_navigation_request() and response.request.frame == active_page.main_frame
            if is_main:
                redirects_by_page[active_page].append({"url": response.url, "status": response.status})
            item = {
                "response_index": len(observed_responses),
                "url": response.url, "status_code": response.status,
                "resource_type": response.request.resource_type, "is_main": is_main,
                "headers": [], "body_sha1": None, "body_size": None, "body_path": None,
                "duration_ms": None,
                "body_error": "Response body did not finish during capture",
            }
            observed_responses.append(item)
            response_by_request[response.request] = item
            try:
                item["headers"] = response.headers_array()
            except Exception:
                item["headers"] = [{"name": name, "value": value} for name, value in response.all_headers().items()]

        def on_request_finished(request) -> None:
            item = response_by_request.get(request)
            if item is None:
                return
            started = request_started.pop(request, None)
            if started is not None:
                item["duration_ms"] = round((time.perf_counter() - started) * 1000, 1)
            try:
                response = request.response()
                if response is None:
                    raise RuntimeError("Response unavailable")
                body = response.body()
                item["body_sha1"] = hashlib.sha1(body, usedforsecurity=False).hexdigest()
                item["body_size"] = len(body)
                item["body_error"] = None
                content_type = next((field["value"] for field in item["headers"]
                                     if field["name"].lower() == "content-type"), None)
                browser_observations.response_body(request, body, content_type)
                if storage.response_file_group(item["resource_type"], content_type, item["url"]) == "image":
                    item["exif"] = extract_exif(body)
                path = response_dir / f"{item['response_index']:05d}.body.gz"
                try:
                    with gzip.open(path, "wb", compresslevel=4) as handle:
                        handle.write(body)
                    item["body_path"] = str(path)
                except OSError as exc:
                    item["body_error"] = f"Body hashed but could not be retained: {exc}"[:300]
            except Exception as exc:
                item["body_error"] = str(exc)[:300]

        def on_request_failed(request) -> None:
            browser_observations.playwright_failed(request)
            item = response_by_request.get(request)
            if item is not None:
                started = request_started.pop(request, None)
                if started is not None:
                    item["duration_ms"] = round((time.perf_counter() - started) * 1000, 1)
                item["body_error"] = request.failure or "Request failed before body completed"

        def new_page():
            active_page = context.new_page()
            session = context.new_cdp_session(active_page)
            session.on("Network.requestWillBeSent", browser_observations.request)
            session.on("Network.responseReceived", browser_observations.response)
            session.on("Network.loadingFailed", browser_observations.failed)
            session.on("Network.responseReceivedExtraInfo", browser_observations.response_extra)
            session.on("Network.requestWillBeSentExtraInfo", browser_observations.request_extra)
            session.on("Network.requestServedFromCache", browser_observations.served_from_cache)
            session.send("Network.enable")
            assets_by_page[active_page] = []
            redirects_by_page[active_page] = []
            active_page.on("request", lambda request: on_request(request, active_page))
            active_page.on("response", lambda response: on_response(response, active_page))
            active_page.on("requestfinished", on_request_finished)
            active_page.on("requestfailed", on_request_failed)
            active_page.on("console", browser_observations.console)
            active_page.on("pageerror", browser_observations.exception)
            active_page.on("frameattached", browser_observations.frame_snapshot)
            active_page.on("framenavigated", browser_observations.frame_navigated)
            active_page.on("framedetached", browser_observations.frame_detached)
            active_page.on("worker", browser_observations.worker)
            active_page.on("websocket", browser_observations.websocket)
            browser_observations.frame_snapshot(active_page.main_frame)
            return active_page

        def collect_csp(active_page) -> None:
            page_parts = urlsplit(active_page.url)
            page_origin = (page_parts.scheme, page_parts.hostname,
                           page_parts.port or (443 if page_parts.scheme == "https" else 80))
            for frame in active_page.frames:
                if frame != active_page.main_frame:
                    frame_parts = urlsplit(frame.url)
                    frame_origin = (frame_parts.scheme, frame_parts.hostname,
                                    frame_parts.port or (443 if frame_parts.scheme == "https" else 80))
                    if frame_origin != page_origin:
                        continue
                try:
                    browser_observations.csp(frame.evaluate("window.__wendyCspEvents || []"))
                except Exception:
                    continue

        try:
            response = None
            fallback = None
            selected_page = None
            for candidate in target_variants(target)[:2]:
                attempt: dict = {"url": candidate}
                page = new_page()
                navigation_started = None
                try:
                    candidate_host = urlsplit(candidate).hostname or ""
                    addresses = [] if tor_mode else public_addresses(candidate_host)
                    if not tor_mode:
                        attempt["resolved_ips"] = addresses
                    navigation_started = time.perf_counter()
                    navigation = page.goto(candidate, wait_until="domcontentloaded", timeout=45000 if tor_mode else 20000,
                                           **({"referer": scan["referrer_url"]} if scan.get("referrer_url") else {}))
                    attempt["load_time_ms"] = round((time.perf_counter() - navigation_started) * 1000, 1)
                    if navigation is None:
                        raise RuntimeError("No main-page response")
                    attempt.update(status_code=navigation.status, final_url=page.url)
                    if navigation.status < 400:
                        attempt["outcome"] = "selected"
                        response = navigation
                        resolved = addresses
                        selected_page = page
                    else:
                        attempt["outcome"] = "http_error"
                        if fallback is None:
                            fallback = (page, navigation, addresses, len(attempts))
                except Exception as exc:
                    if navigation_started is not None:
                        attempt["load_time_ms"] = round((time.perf_counter() - navigation_started) * 1000, 1)
                    attempt.update(outcome="error", error=str(exc).splitlines()[0][:300])
                    if redirects_by_page[page]:
                        attempt["status_code"] = redirects_by_page[page][-1]["status"]
                attempts.append(attempt)
                storage.update_scan(scan_id, target_attempts=attempts)
                if page is not selected_page and (fallback is None or page is not fallback[0]):
                    collect_csp(page)
                    page.close()
                if response is not None:
                    break
            if response is None:
                if fallback is None:
                    raise RuntimeError("Both address attempts failed: " + "; ".join(
                        f"{item['url']} ({item.get('error', item.get('status_code', 'no response'))})" for item in attempts))
                page, response, resolved, fallback_index = fallback
                attempts[fallback_index].update(outcome="selected" if response.status < 400 else "selected_http_error",
                                                status_code=response.status, final_url=page.url)
                storage.update_scan(scan_id, target_attempts=attempts)
            else:
                page = selected_page
                if fallback is not None:
                    collect_csp(fallback[0])
                    fallback[0].close()
            LOG.info("Scan %s: page selected; collecting DOM and browser state", scan_id)
            page.wait_for_timeout(1200)
            try:
                page.wait_for_load_state("networkidle", timeout=4000)
            except PlaywrightTimeoutError:
                pass
            runtime_signals = runtime_snapshot(page)
            dom = page.content()
            LOG.info("Scan %s: DOM collected; inspecting page surface", scan_id)
            for frame in page.frames:
                browser_observations.frame_snapshot(frame)
            try:
                surface = capture_surface(
                    context, page, dom, observed_responses,
                    manifest_fetcher=lambda url: fetch_small_public(
                        url, max_bytes=MAX_MANIFEST_BYTES, redirects=2,
                        user_agent=selected_user_agent,
                        connector=lambda host, port: proxy.connect_target(host, port, timeout=5),
                        accept="application/manifest+json, application/json;q=0.9, */*;q=0.1",
                        allowed_origin=page.url, max_duration=12),
                    artifact_dir=artifact_dir)
            except Exception as exc:
                surface = {"version": 1, "status": "unavailable", "error": str(exc)[:200],
                           "forms": [], "storage": [], "manifests": [],
                           "service_worker_references": [], "service_workers_blocked": True}
            # Asking Playwright for the same body again can wait forever.
            raw = retained_main_body(response, response_by_request)
            headers = response.all_headers()
            final_url = page.url
            status_code = response.status
            redirects = redirects_by_page[page]
            LOG.info("Scan %s: page surface collected; capturing screenshots", scan_id)
            screenshot = page.screenshot(type="jpeg", quality=75, full_page=True, timeout=15000)
            viewport = page.screenshot(type="jpeg", quality=80, full_page=False, timeout=15000)
            if not any(item["is_main"] and item["url"] == response.url for item in observed_responses):
                observed_responses.append({"url": response.url, "status_code": response.status,
                                           "resource_type": "document", "is_main": True,
                                           "headers": response.headers_array(),
                                           "body_sha1": hashlib.sha1(raw, usedforsecurity=False).hexdigest(),
                                           "body_size": len(raw), "body_path": None,
                                           "duration_ms": None,
                                           "body_error": None})
            else:
                for item in observed_responses:
                    if item["is_main"] and item["url"] == response.url and not item["body_sha1"]:
                        started = request_started.get(response.request)
                        item.update(body_sha1=hashlib.sha1(raw, usedforsecurity=False).hexdigest(), body_size=len(raw),
                                    duration_ms=round((time.perf_counter() - started) * 1000, 1) if started else None,
                                    body_error=None)
            try:
                browser_cookie_names = [{"name": cookie["name"], "domain": cookie["domain"],
                                         "path": cookie.get("path"), "secure": cookie.get("secure"),
                                         "httpOnly": cookie.get("httpOnly"), "sameSite": cookie.get("sameSite"),
                                         "expires": cookie.get("expires")}
                                        for cookie in context.cookies()]
            except Exception:
                pass
            collect_csp(page)
        finally:
            LOG.info("Scan %s: closing browser context", scan_id)
            context.close()
            browser.close()
            # Keep failure evidence even when both navigation attempts fail.
            browser_report = browser_observations.report()
            performance = analyze_har(har_path, browser_report)
            storage.update_scan(scan_id, browser_json=browser_report, performance_json=performance)

    if len(raw) > MAX_HTML or len(dom.encode("utf-8")) > MAX_HTML:
        raise RuntimeError("Page HTML exceeds the 8 MiB capture limit")
    raw_path = artifact_dir / "raw.html.gz"
    dom_path = artifact_dir / "rendered.html.gz"
    full_path = artifact_dir / "full-page.jpg"
    viewport_path = artifact_dir / "viewport.jpg"
    with gzip.open(raw_path, "wb") as handle:
        handle.write(raw)
    with gzip.open(dom_path, "wb") as handle:
        handle.write(dom.encode("utf-8"))
    raw_sha1 = hashlib.sha1(raw, usedforsecurity=False).hexdigest()
    for response_index, item in enumerate(observed_responses):
        path = Path(item["body_path"]) if item.get("body_path") else None
        if item["is_main"] and item["url"] == final_url and item["body_sha1"] == raw_sha1:
            if path and path.is_file():
                path.unlink()
            item["body_path"] = str(raw_path)
            continue
        if path and path.is_file():
            content_type = next((field["value"] for field in item["headers"]
                                 if field["name"].lower() == "content-type"), None)
            group = storage.response_file_group(item["resource_type"], content_type, item["url"])
            destination = response_dir / group / f"{response_index:05d}-{item['body_sha1']}.body.gz"
            destination.parent.mkdir(parents=True, exist_ok=True)
            path.replace(destination)
            item["body_path"] = str(destination)
    full_path.write_bytes(screenshot)
    viewport_path.write_bytes(viewport)
    tls, chain_pem = probe_tls(final_url, proxy)
    chain_path = None
    if chain_pem:
        chain_file = artifact_dir / "certificate-chain.pem"
        chain_file.write_text(chain_pem)
        chain_path = str(chain_file)
    inspector = PageInspector()
    inspector.feed(dom)
    dom_text = " ".join(inspector.text_parts)[:1_000_000]
    site_fingerprint, fingerprint_features = compute_fingerprint(raw.decode("utf-8", errors="replace"), final_url)
    favicon_path = favicon_url = favicon_sha256 = favicon_md5 = favicon_shodan = None
    icon_candidates = [urljoin(final_url, icon) for icon in inspector.icons]
    icon_candidates.append(urljoin(final_url, "/favicon.ico"))
    for candidate in icon_candidates[:6]:
        try:
            actual_url, icon_data, _ = fetch_small_public(candidate, user_agent=selected_user_agent,
                                                          connector=proxy.connect_target)
            if icon_data.startswith(b"\x89PNG\r\n\x1a\n"):
                suffix = ".png"
            elif icon_data[:4] == b"\x00\x00\x01\x00":
                suffix = ".ico"
            elif icon_data.startswith(b"\xff\xd8\xff"):
                suffix = ".jpg"
            elif icon_data.startswith((b"GIF87a", b"GIF89a")):
                suffix = ".gif"
            elif icon_data.startswith(b"RIFF") and icon_data[8:12] == b"WEBP":
                suffix = ".webp"
            else:
                continue
            icon_file = artifact_dir / ("favicon" + suffix)
            icon_file.write_bytes(icon_data)
            favicon_path, favicon_url = str(icon_file), actual_url
            favicon_sha256, favicon_shodan = favicon_hashes(icon_data)
            favicon_md5 = hashlib.md5(icon_data, usedforsecurity=False).hexdigest()
            break
        except Exception:
            continue
    components = detect_components(dom, headers, assets_by_page[page])
    lookup_errors: list[str] = []
    vulnerabilities = lookup_vulnerabilities(components, lookup_errors)
    traffic = None
    if proxy.traffic:
        capture_info = proxy.traffic.close()
        capture_info["network_mode"] = "tor" if tor_mode else "direct"
        try:
            traffic = analyze_traffic(capture_info)
        except Exception as exc:
            traffic = {"version": 1, "status": "unavailable", "capture": capture_info,
                       "zeek": {"status": "error", "error": str(exc)[:500], "counts": {}, "logs": {}},
                       "suricata": {"status": "unavailable", "event_counts": {}, "alert_count": 0, "alerts": []}}
    storage.replace_response_headers(scan_id, observed_responses)
    dast_result = dast.analyze(observed_responses, final_url, har_path,
                               user_agent=selected_user_agent,
                               defer_replay=os.environ.get("WENDY_REPLAY_ISOLATED") == "1",
                               performance=performance, tls=tls)
    extractions = extract_definitions(dom, final_url, observed_responses)
    response_fields = storage.all_response_headers(scan_id)
    waf = detect_waf(final_url, target, response_fields,
                     storage.waf_response_bodies(scan_id), browser_cookie_names)
    hosting = inspect_hosting_cookies(final_url, target, response_fields, browser_cookie_names)
    cookie_inventory = capture_cookie_inventory(response_fields, browser_cookie_names)
    storage.save_technology_runtime(scan_id, runtime_signals)
    for cookie_component in cookie_technology_components(hosting):
        if not any(item["name"].lower() == cookie_component["name"].lower() for item in components):
            components.append(cookie_component)
    storage.replace_findings(scan_id, components, vulnerabilities)
    if not tor_mode:
        storage.queue_ip_enrichment(scan_id, set(resolved) | {item["ip"] for item in proxy.connections[before:]})
    if storage.DATA_DIR == storage._ORIGINAL_DATA_DIR:
        artifact_store.promote_scan(scan_id)
    storage.finish_scan(
        scan_id, target_attempts=attempts, resolved_ips=resolved,
        connections=proxy.connections[before:], final_url=final_url,
        status_code=status_code, headers=headers, redirects=redirects,
        raw_html_path=str(raw_path), dom_path=str(dom_path), screenshot_path=str(full_path),
        viewport_path=str(viewport_path), dom_text=dom_text, tls_json=tls,
        certificate_chain_path=chain_path,
        favicon_path=favicon_path, favicon_url=favicon_url,
        favicon_sha256=favicon_sha256, favicon_md5=favicon_md5,
        favicon_shodan=favicon_shodan,
        site_fingerprint=site_fingerprint, fingerprint_features=fingerprint_features,
        waf_json=waf, hosting_json=hosting, cookies_json=cookie_inventory,
        traffic_json=traffic or {}, extractions_json=extractions, dast_json=dast_result,
        surface_json=surface,
        lookup_errors=lookup_errors,
    )
    if not tor_mode:
        storage.queue_safe_browsing(scan_id, navigation_urls({"target": target, "target_attempts": attempts,
            "redirects": redirects, "final_url": final_url}))
        domains = {urlsplit(target).hostname, urlsplit(final_url).hostname}
        domains.update(urlsplit(item["url"]).hostname for item in observed_responses)
        domains.update(item.get("host") for item in proxy.connections[before:])
        storage.queue_dns_enrichment(scan_id, domains)


def cyclonedx(scan: dict) -> dict:
    components = []
    for component in scan["components"]:
        item = {
            "type": "library" if component["source"] == "asset" else "application",
            "name": component["name"],
            "bom-ref": f"component-{component['id']}",
            "properties": [
                {"name": "wendy:source", "value": component["source"]},
                {"name": "wendy:evidence", "value": component["evidence"]},
                {"name": "wendy:confidence", "value": component["confidence"]},
            ],
        }
        for key in ("version", "purl", "cpe"):
            if component.get(key):
                item[key] = component[key]
        components.append(item)
    vulns = []
    epss_by_cve = {item["cve_id"]: item for item in scan.get("epss", [])}
    for vuln in scan["vulnerabilities"]:
        item = {
            "id": vuln["cve_id"] or vuln["vuln_id"],
            "source": {"name": vuln["source"], "url": vuln["url"] or ""},
            "affects": [{"ref": f"component-{vuln['component_id']}"}],
            "description": vuln["summary"] or "",
            "properties": [{"name": "wendy:match-status", "value": vuln["match_status"]}],
        }
        method = {"4.0": "CVSSv4", "3.1": "CVSSv31", "3.0": "CVSSv3"}.get(vuln.get("cvss_version"))
        if method and vuln.get("cvss_score") is not None and vuln.get("cvss_vector"):
            severity = str(vuln.get("severity") or "unknown").lower()
            item["ratings"] = [{"source": {"name": "NVD", "url": vuln["url"] or ""},
                                "score": vuln["cvss_score"],
                                "severity": severity if severity in {"critical", "high", "medium", "low", "info", "none"} else "unknown",
                                "method": method, "vector": vuln["cvss_vector"]}]
        forecast = epss_by_cve.get(vuln["cve_id"])
        if forecast and forecast["status"] == "completed":
            item["properties"].extend([
                {"name": "wendy:epss-probability", "value": str(forecast["epss"])},
                {"name": "wendy:epss-percentile", "value": str(forecast["percentile"])},
                {"name": "wendy:epss-date", "value": forecast["score_date"]},
                {"name": "wendy:epss-fetched-at", "value": forecast["fetched_at"]},
                {"name": "wendy:epss-source", "value": "https://api.first.org/data/v1/epss"},
            ])
        vulns.append(item)
    metadata_properties = [{"name": "wendy:scope", "value": "observed-public-web-assets"}]
    if scan.get("site_fingerprint"):
        metadata_properties.append({"name": "wendy:site-fingerprint", "value": scan["site_fingerprint"]})
    if scan.get("risk"):
        metadata_properties.extend([
            {"name": "wendy:risk-score", "value": str(scan["risk"]["score"])},
            {"name": "wendy:risk-version", "value": scan["risk"]["version"]},
        ])
    if scan.get("hosting"):
        if scan["hosting"].get("provider"):
            metadata_properties.append({"name": "wendy:hosting-signal-provider",
                                        "value": scan["hosting"]["provider"]})
        if scan["hosting"].get("service"):
            metadata_properties.append({"name": "wendy:hosting-signal-service",
                                        "value": scan["hosting"]["service"]})
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1,
        "metadata": {
            "timestamp": scan["finished_at"] or scan["created_at"],
            "component": {"type": "application", "name": scan["host"],
                          "externalReferences": [{"type": "website", "url": scan["target"]}]},
            "properties": metadata_properties,
        },
        "components": components,
        "compositions": [{"aggregate": "incomplete", "assemblies": [f"component-{c['id']}" for c in scan["components"]]}],
        "vulnerabilities": vulns,
    }
