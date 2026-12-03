"""Single-server HTTP API and durable scan worker pool."""

from __future__ import annotations

import hashlib
import json
import logging
import mimetypes
import os
import re
import shutil
import subprocess
import tempfile
import threading
import time
import zipfile

import pyzipper
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import parse_qs, quote, urlsplit

from . import api_keys, artifact_store, auth_store, bulk_inspect, directory_bulk, dns_records, epss, ip_intel, key_channel, qr_codes, rdap, report_export, safe_browsing, settings_store, shodan_internetdb, storage, target_extract, technology, tranco, urlscan, whois_lookup
from .image_preview import LARGE_PREVIEW_SIZE, MAX_SOURCE_BYTES, render_image_preview
from .network import normalize_target, start_proxy, validate_referrer
from .scanner import capture, cyclonedx
from .uploads import parse_uploads
from .vulnerabilities import lookup_osv_severity, lookup_vulnerabilities
from .user_agents import PROFILES, selected_profiles


STATIC = Path(__file__).resolve().parent.parent / "static"
LOG = logging.getLogger("wendy")
TOR_PROCESS: subprocess.Popen | None = None
TOR_PROGRESS = 0
TOR_STARTED_AT = 0.0
MAX_SCAN_WORKERS = 5
BULK_ARCHIVE_PASSWORD = b"infected"
RESPONSE_FOCUS_CONTEXT = 280
MAX_RESPONSE_FOCUS_OFFSET = 100_000_000
MAX_RESPONSE_FOCUS_LINE = 100_000


def response_focus_excerpt(path: Path, offset: int, length: int, fingerprint: str) -> dict:
    """Read an exact saved key location without loading the whole decoded response."""
    if not (0 <= offset <= MAX_RESPONSE_FOCUS_OFFSET and 16 <= length <= 256
            and re.fullmatch(r"[0-9a-f]{64}", fingerprint)):
        raise ValueError("Invalid saved key location")
    with artifact_store.open_gzip_text(path) as body:
        remaining = offset
        before = ""
        while remaining:
            chunk = body.read(min(remaining, 64 * 1024))
            if not chunk:
                raise LookupError("Saved key location is beyond the response body")
            before = (before + chunk)[-RESPONSE_FOCUS_CONTEXT:]
            remaining -= len(chunk)
        match = body.read(length)
        if hashlib.sha256(match.encode("utf-8")).hexdigest() != fingerprint:
            raise LookupError("Saved key location no longer matches this response")
        after = body.read(RESPONSE_FOCUS_CONTEXT + 1)
    return {"before": before, "match": match, "after": after[:RESPONSE_FOCUS_CONTEXT],
            "before_truncated": offset > len(before), "after_truncated": len(after) > RESPONSE_FOCUS_CONTEXT,
            "position": offset}


def response_focus_line(path: Path, line: int, length: int, fingerprint: str) -> dict:
    """Locate a parsed definition on its saved source line by fingerprint."""
    if not (1 <= line <= MAX_RESPONSE_FOCUS_LINE and 16 <= length <= 256
            and re.fullmatch(r"[0-9a-f]{64}", fingerprint)):
        raise ValueError("Invalid saved key line")
    position = 0
    with artifact_store.open_gzip_text(path) as body:
        for number in range(1, line + 1):
            content = body.readline(1_000_001)
            if not content:
                raise LookupError("Saved key line is beyond the response body")
            if len(content) > 1_000_000 and not content.endswith("\n"):
                raise LookupError("Saved key line is too long to preview")
            if number == line:
                for candidate in re.finditer(r"[A-Za-z0-9_+/=.\-]{16,256}", content):
                    value = candidate.group()
                    if len(value) == length and hashlib.sha256(value.encode()).hexdigest() == fingerprint:
                        return response_focus_excerpt(path, position + candidate.start(), length, fingerprint)
            position += len(content)
    raise LookupError("Saved key was not found on its source line")


def response_focus_fingerprint(path: Path, length: int, fingerprint: str) -> dict:
    """Recover a definition whose reported line was relative to an inline script."""
    if not (16 <= length <= 256 and re.fullmatch(r"[0-9a-f]{64}", fingerprint)):
        raise ValueError("Invalid saved key fingerprint")
    consumed = 0
    carry = ""
    with artifact_store.open_gzip_text(path) as body:
        while consumed <= MAX_RESPONSE_FOCUS_OFFSET:
            chunk = body.read(64 * 1024)
            if not chunk:
                break
            base = consumed - len(carry)
            window = carry + chunk
            for candidate in re.finditer(r"[A-Za-z0-9_+/=.\-]{16,256}", window):
                if base + candidate.end() <= consumed:
                    continue
                value = candidate.group()
                if len(value) == length and hashlib.sha256(value.encode()).hexdigest() == fingerprint:
                    return response_focus_excerpt(path, base + candidate.start(), length, fingerprint)
            consumed += len(chunk)
            carry = window[-256:]
    raise LookupError("Saved key was not found in this response")


def scan_worker_count() -> int:
    """Bound the configured number of concurrent browser scan sessions."""
    try:
        configured = int(os.environ.get("SCAN_WORKERS", str(MAX_SCAN_WORKERS)))
    except ValueError:
        configured = MAX_SCAN_WORKERS
    return max(1, min(MAX_SCAN_WORKERS, configured))


def start_tor() -> None:
    global TOR_PROCESS, TOR_STARTED_AT
    try:
        TOR_PROCESS = subprocess.Popen(["tor", "-f", str(STATIC.parent / "torrc")],
                                       stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                       text=True, bufsize=1)
        TOR_STARTED_AT = time.monotonic()
    except OSError as exc:
        LOG.error("Tor service could not start: %s", exc)
        return
    process = TOR_PROCESS
    def read_log() -> None:
        global TOR_PROGRESS
        if process is None or process.stdout is None:
            return
        for line in process.stdout:
            match = re.search(r"Bootstrapped (\d+)%", line)
            if match:
                TOR_PROGRESS = int(match.group(1))
            LOG.info("Tor: %s", line.rstrip())
    threading.Thread(target=read_log, daemon=True, name="tor-log").start()


def tor_status() -> dict:
    running = TOR_PROCESS is not None and TOR_PROCESS.poll() is None
    timed_out = bool(running and TOR_PROGRESS < 100 and time.monotonic() - TOR_STARTED_AT > 180)
    return {"running": running, "bootstrap_percent": TOR_PROGRESS,
            "ready": bool(running and TOR_PROGRESS >= 100), "timed_out": timed_out}


def worker_loop(index: int, stop: threading.Event) -> None:
    while not stop.is_set():
        status = tor_status()
        scan = storage.take_next_scan(allow_tor=status["ready"] or not status["running"] or status["timed_out"])
        if scan is None:
            stop.wait(1)
            continue
        proxy = None
        try:
            if scan["network_mode"] == "tor" and not tor_status()["ready"]:
                raise RuntimeError("Tor service is unavailable or did not bootstrap within 180 seconds; rescan when Tor is ready")
            LOG.info("Worker %s scanning %s via %s", index, scan["target"], scan["network_mode"])
            if storage.DATA_DIR == storage._ORIGINAL_DATA_DIR:
                artifact_store.prepare_scan(scan["id"])
            proxy = start_proxy(storage.DATA_DIR / "artifacts" / scan["id"] / "traffic" / "traffic.pcap",
                                mode=scan["network_mode"], scan_id=scan["id"])
            capture(scan, proxy)
            LOG.info("Worker %s finished %s", index, scan["target"])
        except Exception as exc:
            LOG.exception("Scan failed: %s", scan["target"])
            storage.fail_scan(scan["id"], str(exc))
        finally:
            if proxy:
                proxy.shutdown()
                proxy.server_close()
                if proxy.traffic:
                    proxy.traffic.close()
            if storage.DATA_DIR == storage._ORIGINAL_DATA_DIR:
                try:
                    artifact_store.promote_scan(scan["id"])
                except Exception:
                    LOG.exception("Could not seal artifacts for %s", scan["id"])


def ip_worker_loop(stop: threading.Event) -> None:
    while not stop.is_set():
        job = storage.take_next_ip_enrichment()
        if job is None:
            stop.wait(1)
            continue
        try:
            cached = storage.get_cached_ip_enrichment(job["ip"])
            if cached:
                storage.finish_ip_enrichment(job["scan_id"], job["ip"], cached["data"], cached["fetched_at"])
            else:
                storage.finish_ip_enrichment(job["scan_id"], job["ip"], ip_intel.lookup(job["ip"]))
        except Exception as exc:
            LOG.warning("IP enrichment failed for %s: %s", job["ip"], exc)
            storage.fail_ip_enrichment(job["scan_id"], job["ip"], str(exc))


def shodan_worker_loop(stop: threading.Event) -> None:
    while not stop.is_set():
        job = storage.take_next_shodan_enrichment()
        if job is None:
            stop.wait(1)
            continue
        try:
            cached = storage.get_cached_shodan_enrichment(job["ip"])
            if cached:
                data = cached["data"] if cached["status"] == "completed" else None
                storage.finish_shodan_enrichment(job["scan_id"], job["ip"], data, cached["fetched_at"])
            else:
                storage.finish_shodan_enrichment(job["scan_id"], job["ip"],
                                                 shodan_internetdb.lookup(job["ip"]))
        except Exception as exc:
            LOG.warning("InternetDB lookup failed for %s: %s", job["ip"], exc)
            storage.fail_shodan_enrichment(job["scan_id"], job["ip"], str(exc))


def dns_worker_loop(stop: threading.Event) -> None:
    while not stop.is_set():
        job = storage.take_next_dns_enrichment()
        if job is None:
            stop.wait(1)
            continue
        try:
            storage.finish_dns_enrichment(job["scan_id"], job["domain"],
                                          dns_records.lookup(job["domain"], job.get("data")))
        except Exception as exc:
            LOG.warning("DNS lookup failed for %s: %s", job["domain"], exc)
            storage.fail_dns_enrichment(job["scan_id"], job["domain"], str(exc))


def lookup_registration(domain: str) -> dict:
    try:
        return rdap.lookup(domain)
    except LookupError:
        return whois_lookup.lookup(domain)


def whois_worker_loop(stop: threading.Event) -> None:
    while not stop.is_set():
        job = storage.take_next_whois_enrichment()
        if job is None:
            stop.wait(1)
            continue
        try:
            data = storage.get_cached_whois(job["domain"])
            if not data:
                data = lookup_registration(job["domain"])
            storage.finish_whois_enrichment(job["scan_id"], data)
        except LookupError as exc:
            storage.fail_whois_enrichment(job["scan_id"], str(exc), not_found=True)
        except Exception as exc:
            LOG.warning("WHOIS lookup failed for %s: %s", job["domain"], exc)
            storage.fail_whois_enrichment(job["scan_id"], str(exc))


def epss_worker_loop(stop: threading.Event) -> None:
    while not stop.is_set():
        job = storage.take_next_epss_enrichment()
        if job is None:
            stop.wait(1)
            continue
        remaining = job["cves"]
        try:
            cached = storage.get_cached_epss(remaining)
            if cached:
                storage.finish_epss_enrichment(job["scan_id"], list(cached), cached, cache_results=False)
            remaining = [cve for cve in remaining if cve not in cached]
            if remaining:
                storage.finish_epss_enrichment(job["scan_id"], remaining, epss.lookup(remaining))
        except Exception as exc:
            LOG.warning("FIRST EPSS lookup failed for %s CVEs: %s", len(remaining), exc)
            storage.fail_epss_enrichment(job["scan_id"], remaining, str(exc))


def safe_browsing_worker_loop(stop: threading.Event) -> None:
    while not stop.is_set():
        api_key = settings_store.get_key("GOOGLE_SAFE_BROWSING_API_KEY")
        if not api_key:
            stop.wait(1)
            continue
        job = storage.take_next_safe_browsing()
        if job is None:
            stop.wait(1)
            continue
        try:
            cached = storage.get_cached_safe_browsing(job["url"])
            result = cached or safe_browsing.check_url(job["url"], api_key)
            storage.finish_safe_browsing(job["scan_id"], job["url"], result, cache_result=cached is None)
        except Exception as exc:
            LOG.warning("Safe Browsing lookup failed for %s: %s", job["url"], exc)
            storage.fail_safe_browsing(job["scan_id"], job["url"], str(exc))


def tranco_worker_loop(stop: threading.Event, unlocked: threading.Event) -> None:
    """Refresh the public list even while encrypted reports are locked."""
    while not stop.is_set():
        try:
            status = tranco.refresh()
            if status == "updated":
                LOG.info("Tranco %s imported", tranco.snapshot()["list_id"])
                if unlocked.is_set():
                    count = storage.sync_tranco_ranks()
                    LOG.info("Updated Tranco ranks in %s reports", count)
        except Exception as exc:
            LOG.warning("Tranco weekly refresh failed; previous ranking retained: %s", exc)
        stop.wait(3600)


def tranco_sync_after_unlock() -> None:
    try:
        count = storage.sync_tranco_ranks()
        LOG.info("Applied current Tranco ranking to %s saved reports", count)
    except Exception:
        LOG.exception("Could not apply the saved Tranco ranking")


def qr_worker_loop(stop: threading.Event) -> None:
    """Decode already saved images; never visit decoded URLs."""
    while not stop.is_set():
        scan_id = storage.take_next_qr_analysis()
        if scan_id is None:
            stop.wait(2)
            continue
        try:
            result = qr_codes.analyze_saved_scan(scan_id)
        except Exception as exc:
            LOG.warning("QR analysis failed for %s: %s", scan_id, exc)
            result = {"version": qr_codes.VERSION, "status": "error", "items": [],
                      "error": str(exc).splitlines()[0][:300]}
        storage.finish_qr_analysis(scan_id, result)


def bulk_worker_loop(stop: threading.Event) -> None:
    while not stop.is_set():
        scan_id = storage.take_next_bulk_analysis()
        if scan_id is None:
            backfill = storage.take_next_bulk_type_backfill()
            if backfill is not None:
                archived_id, report = backfill
                try:
                    directory_bulk.classify_archived_files(archived_id, report)
                except Exception:
                    LOG.exception("Archived file type detection failed for %s", archived_id)
                    report["type_version"] = directory_bulk.TYPE_VERSION
                storage.finish_bulk_type_backfill(archived_id, report)
                continue
            stop.wait(2)
            continue
        try:
            result = directory_bulk.analyze_saved_scan(scan_id)
        except Exception as exc:
            LOG.exception("Open-directory download failed for %s", scan_id)
            shutil.rmtree(storage.DATA_DIR / "artifacts" / scan_id / "open-directory", ignore_errors=True)
            result = {"version": directory_bulk.VERSION, "status": "error", "items": [],
                      "reason": str(exc).splitlines()[0][:300]}
        storage.finish_bulk_analysis(scan_id, result)


def response_type_worker_loop(stop: threading.Event) -> None:
    while not stop.is_set():
        scan_id = storage.next_response_type_backfill()
        if scan_id is None:
            stop.wait(5)
            continue
        try:
            storage.get_response_summaries(scan_id)
        except Exception:
            LOG.exception("Saved response type detection failed for %s", scan_id)
            stop.wait(10)


def technology_worker_loop(stop: threading.Event) -> None:
    while not stop.is_set():
        scan_id = storage.take_next_technology_analysis()
        if scan_id is None:
            stop.wait(1)
            continue
        try:
            inputs = storage.load_technology_inputs(scan_id)
            result = technology.analyze(**inputs)
            result["api_keys"] = api_keys.analyze(**inputs, definitions=storage.load_saved_definitions(scan_id))
            candidates = [item for item in result["findings"] if item.get("purl") and item.get("version")
                          and item.get("confidence") == "high"]
            lookup_errors: list[str] = []
            packages = [{"name": item["name"], "version": item["version"], "purl": item["purl"],
                         "ecosystem": "npm" if item["purl"].startswith("pkg:npm/") else None}
                        for item in candidates]
            vulnerabilities = lookup_vulnerabilities(packages, lookup_errors) if packages else []
            storage.finish_technology_analysis(scan_id, result, vulnerabilities, lookup_errors)
            LOG.info("Technology analysis completed for %s: %s findings", scan_id, len(result["findings"]))
        except Exception as exc:
            LOG.exception("Technology analysis failed for %s", scan_id)
            storage.fail_technology_analysis(scan_id, str(exc))


def fingerprint_backfill_loop() -> None:
    try:
        count = storage.backfill_site_fingerprints()
        if count:
            LOG.info("Calculated fingerprints for %s archived scans", count)
    except Exception:
        LOG.exception("Archived fingerprint backfill failed")


def waf_backfill_loop() -> None:
    try:
        count = storage.backfill_waf_detection()
        if count:
            LOG.info("Classified WAF evidence for %s archived scans", count)
    except Exception:
        LOG.exception("Archived WAF detection backfill failed")


def hosting_backfill_loop() -> None:
    try:
        count = storage.backfill_hosting_detection()
        if count:
            LOG.info("Inspected cookies for %s archived scans", count)
        count = storage.backfill_cookie_inventory()
        if count:
            LOG.info("Inventoried cookies for %s archived scans", count)
    except Exception:
        LOG.exception("Archived cookie inspection failed")


def osv_severity_backfill_loop(stop: threading.Event) -> None:
    """Fill saved package-match ratings from OSV without revisiting websites."""
    while not stop.is_set():
        try:
            pending = storage.unrated_osv_advisories()
            for vulnerability_id in pending:
                if stop.is_set():
                    return
                try:
                    severity = lookup_osv_severity(vulnerability_id)
                    updated = storage.finish_osv_severity_backfill(vulnerability_id, severity)
                    if updated:
                        LOG.info("Rated %s saved OSV matches for %s", updated, vulnerability_id)
                except Exception as exc:
                    LOG.warning("Could not refresh OSV severity for %s: %s", vulnerability_id, exc)
                stop.wait(0.5)
        except Exception:
            LOG.exception("Archived OSV severity backfill failed")
        stop.wait(3600)


class AppHandler(BaseHTTPRequestHandler):
    server_version = "Wendy/0.1"

    def log_message(self, format: str, *args: object) -> None:
        LOG.info("%s - %s", self.address_string(), format % args)

    def _send_headers(self, length: int, content_type: str, status: int = 200,
                      filename: str | None = None, csp: str | None = None,
                      extra_headers: dict[str, str] | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(length))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", csp or "default-src 'self'; img-src 'self' data: https://tile.openstreetmap.org; style-src 'self'; script-src 'self'; base-uri 'none'; frame-ancestors 'none'")
        if filename:
            self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        for name, value in (extra_headers or {}).items():
            self.send_header(name, value)
        self.end_headers()

    def _send(self, data: bytes, content_type: str, status: int = 200,
              filename: str | None = None, csp: str | None = None,
              extra_headers: dict[str, str] | None = None) -> None:
        self._send_headers(len(data), content_type, status, filename, csp, extra_headers)
        self.wfile.write(data)

    def _json(self, value: object, status: int = 200) -> None:
        self._send(json.dumps(value, ensure_ascii=False).encode(), "application/json; charset=utf-8", status)

    def _error(self, message: str, status: int = 400) -> None:
        self._json({"error": message}, status)

    def _session_token(self) -> str | None:
        try:
            cookie = SimpleCookie()
            cookie.load(self.headers.get("Cookie", ""))
            return cookie["wendy_session"].value if "wendy_session" in cookie else None
        except Exception:
            return None

    def _authorized(self, *, allow_setup: bool = False) -> bool:
        return auth_store.valid_session(self._session_token(), allow_setup=allow_setup)

    def _require_auth(self, *, page: bool = False, allow_setup: bool = False) -> bool:
        if self._authorized(allow_setup=allow_setup):
            return True
        if self._authorized(allow_setup=True):
            if page:
                self._send(b"", "text/plain", 302, extra_headers={"Location": "/setup"})
            else:
                self._error("Change the default password before opening reports", 403)
            return False
        if page:
            next_path = (self.path if self.path.startswith("/") and not self.path.startswith("//")
                         and "\\" not in self.path and not any(ord(char) < 32 for char in self.path) else "/")
            self._send(b"", "text/plain", 302,
                       extra_headers={"Location": "/login?next=" + quote(next_path, safe="")})
        else:
            self._error("Login required", 401)
        return False

    def _same_origin_write(self) -> bool:
        origin = self.headers.get("Origin")
        if self.headers.get("Sec-Fetch-Site") == "cross-site":
            return False
        if not origin:
            return True
        try:
            parts = urlsplit(origin)
            return parts.scheme in {"http", "https"} and parts.netloc.lower() == self.headers.get("Host", "").lower()
        except ValueError:
            return False

    def _session_cookie(self, token: str, *, clear: bool = False) -> str:
        secure = "; Secure" if self.headers.get("X-Forwarded-Proto", "").lower() == "https" else ""
        return (f"wendy_session={token}; HttpOnly; SameSite=Strict; Path=/; "
                f"Max-Age={0 if clear else auth_store.SESSION_SECONDS}{secure}")

    def _body(self) -> dict:
        if self.headers.get("Content-Type", "").split(";")[0] != "application/json":
            raise ValueError("Expected application/json")
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0 or length > 1_000_000:
            raise ValueError("Request body must be between 1 byte and 1 MiB")
        result = json.loads(self.rfile.read(length))
        if not isinstance(result, dict):
            raise ValueError("Expected a JSON object")
        return result

    def do_GET(self) -> None:
        parts = urlsplit(self.path)
        path = parts.path
        if path == "/api/health":
            active_workers = sum(thread.name.startswith("scan-worker-") and thread.is_alive()
                                 for thread in threading.enumerate())
            self._json({"status": "ok", "scan_workers": active_workers,
                        "configured_scan_workers": scan_worker_count()})
            return
        if path in {"/login", "/login.html", "/login.css", "/login.js", "/setup.css", "/setup.js", "/brand.png", "/random-tranco-die.png"}:
            if path in {"/login", "/login.html"} and self._authorized():
                self._send(b"", "text/plain", 302, extra_headers={"Location": "/"})
                return
            filename = "login.html" if path == "/login" else path.lstrip("/")
            file = STATIC / filename
            self._send(file.read_bytes(), mimetypes.guess_type(filename)[0] or "application/octet-stream")
            return
        if path in {"/setup", "/setup.html"}:
            if not self._require_auth(page=True, allow_setup=True):
                return
            self._send((STATIC / "setup.html").read_bytes(), "text/html; charset=utf-8")
            return
        if path == "/api/auth/me":
            if not self._require_auth(allow_setup=True):
                return
            self._json({"username": auth_store.USERNAME,
                        "default_password": auth_store.default_password_in_use(),
                        "setup_required": auth_store.setup_required()})
            return
        if not self._require_auth(page=path == "/" or path in {"/index.html", "/app.js", "/style.css", "/dark.css", "/theme.js", "/brand.png"}):
            return
        if path == "/api/tor-status":
            self._json(tor_status())
            return
        if path == "/api/settings":
            self._json(settings_store.status())
            return
        if path == "/api/user-agents":
            self._json({"profiles": [{"id": key, "label": value["label"], "mobile": value["mobile"]}
                                     for key, value in PROFILES.items()]})
            return
        if path == "/api/tranco/random":
            choice = tranco.random_site()
            if choice is None:
                self._error("Tranco ranking is not available yet", 503)
            else:
                self._json(choice)
            return
        if path == "/api/scans":
            params = parse_qs(parts.query)
            query = params.get("q", [""])[0]
            try:
                offset = int(params.get("offset", ["0"])[0])
                if offset < 0 or offset > 1_000_000:
                    raise ValueError("Invalid scan result offset")
                self._json({"scans": storage.list_scans(query, offset=offset),
                            "matched_total": storage.count_scans(query), "total": storage.count_scans()})
            except Exception as exc:
                self._error(str(exc))
            return
        match = re.fullmatch(r"/api/scans/([0-9a-f-]{36})/response-headers", path)
        if match:
            if storage.get_scan(match.group(1)) is None:
                self._error("Scan not found", 404)
                return
            params = parse_qs(parts.query)
            try:
                query = params.get("q", [""])[0]
                offset = int(params.get("offset", ["0"])[0])
                if offset < 0 or offset > 1_000_000:
                    raise ValueError("Invalid header result offset")
                response_index = int(params["response_index"][0]) if "response_index" in params else None
                if response_index is not None and not (0 <= response_index <= 1_000_000):
                    raise ValueError("Invalid response index")
                self._json(storage.get_response_headers(match.group(1), query, offset=offset,
                                                        response_index=response_index))
            except ValueError as exc:
                self._error(str(exc))
            return
        match = re.fullmatch(r"/api/scans/([0-9a-f-]{36})/responses/(\d+)/(body|thumbnail|image-preview)", path)
        if match:
            if match.group(3) in {"thumbnail", "image-preview"}:
                self._response_image_preview(match.group(1), int(match.group(2)),
                                             large=match.group(3) == "image-preview")
            else:
                params = parse_qs(parts.query)
                self._response_body(match.group(1), int(match.group(2)),
                                    params.get("preview") == ["1"], params)
            return
        match = re.fullmatch(r"/api/scans/([0-9a-f-]{36})/bulk/([0-9]{1,5})/inspect", path)
        if match:
            scan = storage.get_scan(match.group(1))
            if not scan or not scan.get("bulk_directory"):
                self._error("Bulk directory report not found", 404)
                return
            self._bulk_inspect(scan, int(match.group(2)))
            return
        match = re.fullmatch(r"/api/scans/([0-9a-f-]{36})/bulk/(archive|\d+)", path)
        if match:
            scan = storage.get_scan(match.group(1))
            if not scan or not scan.get("bulk_directory"):
                self._error("Bulk directory report not found", 404)
                return
            if match.group(2) == "archive":
                self._bulk_archive(scan)
            else:
                self._bulk_file(scan, int(match.group(2)))
            return
        match = re.fullmatch(r"/api/scans/([0-9a-f-]{36})/pwa-manifests/(\d{2}-[0-9a-f]{40}\.webmanifest)", path)
        if match:
            if storage.get_scan(match.group(1)) is None:
                self._error("Scan not found", 404)
                return
            file = storage.DATA_DIR / "artifacts" / match.group(1) / "pwa-manifests" / match.group(2)
            if not file.is_file():
                self._error("Manifest artifact is unavailable", 404)
                return
            self._send(artifact_store.read_bytes(file), "application/manifest+json", filename=match.group(2))
            return
        match = re.fullmatch(r"/api/scans/([0-9a-f-]{36})/traffic/(pcap|zeek/(?:conn|http|ssl|dns|notice|weird|files)|suricata/eve)", path)
        if match:
            if storage.get_scan(match.group(1)) is None:
                self._error("Scan not found", 404)
                return
            name = match.group(2)
            filename = ("traffic.pcap" if name == "pcap" else
                        name.split("/", 1)[1] + (".log" if name.startswith("zeek/") else ".json"))
            relative = ("traffic.pcap" if name == "pcap" else
                        ("zeek/" if name.startswith("zeek/") else "suricata/") + filename)
            file = storage.DATA_DIR / "artifacts" / match.group(1) / "traffic" / relative
            if not file.is_file():
                self._error("Traffic artifact is unavailable", 404)
                return
            mime = "application/vnd.tcpdump.pcap" if name == "pcap" else "application/x-ndjson"
            self._send(artifact_store.read_bytes(file), mime, filename=filename)
            return
        match = re.fullmatch(r"/api/scans/([0-9a-f-]{36})/urlscan(?:/([0-9a-f-]{36}))?", path)
        if match:
            scan = storage.get_scan(match.group(1))
            if not scan:
                self._error("Scan not found", 404)
                return
            try:
                if match.group(2):
                    if not settings_store.get_key("URLSCAN_API_KEY"):
                        self._error("Add a urlscan API key in Settings to retrieve complete result JSON", 403)
                        return
                    key = "result|" + match.group(2)
                    cached = storage.get_urlscan_cache(scan["id"], key)
                    if not cached:
                        value = urlscan.result(match.group(2))
                        storage.set_urlscan_cache(scan["id"], key, value)
                        cached = storage.get_urlscan_cache(scan["id"], key)
                    self._json(cached)
                else:
                    params = parse_qs(parts.query)
                    mode = params.get("mode", ["primary"])[0]
                    cursor = params.get("cursor", [""])[0]
                    if len(cursor) > 500:
                        raise ValueError("Cursor is too long")
                    key = f"search|{mode}|{cursor}"
                    cached = storage.get_urlscan_cache(scan["id"], key)
                    if not cached or params.get("refresh") == ["1"]:
                        value = urlscan.search(scan["host"], mode, cursor)
                        storage.set_urlscan_cache(scan["id"], key, value)
                        cached = storage.get_urlscan_cache(scan["id"], key)
                    self._json({**cached, "api_enabled": bool(settings_store.get_key("URLSCAN_API_KEY"))})
            except HTTPError as exc:
                self._error(f"urlscan returned HTTP {exc.code}", 429 if exc.code == 429 else 502)
            except (ValueError, OSError) as exc:
                self._error(str(exc), 502)
            return
        match = re.fullmatch(r"/api/scans/([0-9a-f-]{36})(?:/(sbom|archive|raw|dom|text|screenshot|viewport|certificate|favicon))?", path)
        if match:
            scan = storage.get_scan(match.group(1))
            if scan is None:
                self._error("Scan not found", 404)
                return
            kind = match.group(2)
            if not kind:
                scan["dom_text"] = scan["dom_text"][:100_000]
                self._json(scan)
            elif kind == "text":
                self._json({"text": scan["dom_text"]})
            elif kind == "sbom":
                self._send(json.dumps(cyclonedx(scan), indent=2).encode(), "application/json", filename=f"{scan['host']}-sbom.json")
            elif kind == "archive":
                self._archive(scan)
            else:
                self._artifact(scan, kind)
            return
        if path == "/" or path in {"/index.html", "/style.css", "/dark.css", "/theme.js", "/app.js", "/brand.png"}:
            filename = "index.html" if path == "/" else path.lstrip("/")
            file = STATIC / filename
            if not file.is_file():
                self._error("Static file not found", 404)
                return
            self._send(file.read_bytes(), mimetypes.guess_type(filename)[0] or "application/octet-stream")
            return
        if re.fullmatch(r"/technology-logos/[a-z0-9]+\.svg", path):
            file = STATIC / path.lstrip("/")
            if not file.is_file():
                self._error("Logo not found", 404)
                return
            self._send(file.read_bytes(), "image/svg+xml", csp="default-src 'none'; sandbox")
            return
        if re.fullmatch(r"/vendor-logos/(akamai|cloudflare|adobe|vercel|aws|azure|f5|fastly|googlecloud)\.svg", path):
            file = STATIC / path.lstrip("/")
            if not file.is_file():
                self._error("Logo not found", 404)
                return
            self._send(file.read_bytes(), "image/svg+xml", csp="default-src 'none'; sandbox")
            return
        if re.fullmatch(r"/agent-icons/(chromium|edge|safari|chrome|firefox|windows|macos|linux|ios|android)\.svg", path):
            file = STATIC / path.lstrip("/")
            if not file.is_file():
                self._error("Icon not found", 404)
                return
            self._send(file.read_bytes(), "image/svg+xml", csp="default-src 'none'; sandbox")
            return
        self._error("Not found", 404)

    def _artifact(self, scan: dict, kind: str) -> None:
        mapping = {
            "raw": ("raw_html_path", "text/html; charset=utf-8", "raw.html"),
            "dom": ("dom_path", "text/html; charset=utf-8", "rendered.html"),
            "screenshot": ("screenshot_path", "image/jpeg", "full-page.jpg"),
            "viewport": ("viewport_path", "image/jpeg", "viewport.jpg"),
            "certificate": ("certificate_chain_path", "application/x-pem-file", "certificate-chain.pem"),
            "favicon": ("favicon_path", "image/png", "favicon"),
        }
        column, mime, filename = mapping[kind]
        path = scan.get(column)
        if not path or not Path(path).is_file():
            self._error("Artifact not available", 404)
            return
        data = artifact_store.read_gzip(path) if filename.endswith(".html") else artifact_store.read_bytes(path)
        if kind == "favicon":
            mime = mimetypes.guess_type(path)[0] or "application/octet-stream"
        self._send(data, mime, filename=filename if filename.endswith((".html", ".pem")) else None)

    def _response_body(self, scan_id: str, response_index: int, preview: bool,
                       params: dict[str, list[str]] | None = None) -> None:
        response = storage.get_response_body(scan_id, response_index)
        if response is None:
            self._error("Response not found", 404)
            return
        body_path = response["body_path"]
        if not body_path:
            self._error("Body was not saved in this scan; rescan the site to retain it", 404)
            return
        path = Path(body_path)
        root = (storage.DATA_DIR / "artifacts" / scan_id).resolve()
        if not path.is_file() or not path.resolve().is_relative_to(root):
            self._error("Saved response body is unavailable", 404)
            return
        sent = False
        try:
            params = params or {}
            if "focus_offset" in params or "focus_line" in params:
                if not preview:
                    self._error("A saved key can only be focused in a text preview")
                    return
                try:
                    length = int(params.get("focus_length", [""])[0])
                    fingerprint = params.get("focus_sha256", [""])[0]
                    if "focus_offset" in params:
                        offset = int(params["focus_offset"][0])
                        if response.get("body_size") is not None and offset >= response["body_size"]:
                            raise ValueError("Saved key location is beyond the response body")
                        excerpt = response_focus_excerpt(path, offset, length, fingerprint)
                    else:
                        try:
                            excerpt = response_focus_line(path, int(params["focus_line"][0]), length, fingerprint)
                        except LookupError:
                            excerpt = response_focus_fingerprint(path, length, fingerprint)
                except ValueError as exc:
                    self._error(str(exc))
                    return
                except LookupError as exc:
                    self._error(str(exc), 409)
                    return
                self._send(json.dumps(excerpt, ensure_ascii=False).encode(),
                           "application/json; charset=utf-8", csp="default-src 'none'; sandbox")
                return
            with artifact_store.open_gzip(path) as body:
                if preview:
                    data = body.read(200_001)
                    truncated = len(data) > 200_000
                    if len(data) > 200_000:
                        data = data[:200_000]
                    payload = json.dumps({"text": data.decode("utf-8", "replace"),
                                          "truncated": truncated}, ensure_ascii=False).encode("utf-8")
                    sent = True
                    self._send(payload, "application/json; charset=utf-8",
                               csp="default-src 'none'; sandbox")
                else:
                    filename = re.sub(r"[^A-Za-z0-9._-]", "_", response["filename"])[:80]
                    filename = filename or f"response-{response_index}.bin"
                    self._send_headers(response["body_size"], "application/octet-stream", filename=filename)
                    sent = True
                    shutil.copyfileobj(body, self.wfile, 1024 * 1024)
        except (OSError, EOFError) as exc:
            LOG.warning("Saved response body is unreadable for %s/%s: %s", scan_id, response_index, exc)
            if not sent:
                self._error("Saved response body is unreadable", 500)

    def _response_image_preview(self, scan_id: str, response_index: int, *, large: bool = False) -> None:
        response = storage.get_response_body(scan_id, response_index)
        if response is None or storage.response_file_group(response["resource_type"],
                response["content_type"], response["response_url"]) != "image":
            self._error("Image response not found", 404)
            return
        root = (storage.DATA_DIR / "artifacts" / scan_id).resolve()
        body_path = response.get("body_path")
        path = Path(body_path) if body_path else None
        if not path or not path.is_file() or not path.resolve().is_relative_to(root):
            self._error("Saved image body is unavailable", 404)
            return
        try:
            with artifact_store.open_gzip(path) as source:
                data = source.read(MAX_SOURCE_BYTES + 1)
            preview, mime = render_image_preview(data, response["content_type"],
                                                  LARGE_PREVIEW_SIZE if large else (176, 112))
        except (OSError, EOFError, ValueError) as exc:
            LOG.info("Image preview unavailable for %s/%s: %s", scan_id, response_index, exc)
            self._error(str(exc) if isinstance(exc, ValueError) else "Saved image body is unreadable", 415)
            return
        self._send(preview, mime,
                   csp="default-src 'none'; img-src data:; style-src 'unsafe-inline'; script-src 'none'; sandbox")

    def _bulk_item_path(self, scan: dict, index: int) -> tuple[dict, Path] | None:
        items = scan.get("bulk_directory", {}).get("items", [])
        if index < 0 or index >= len(items) or items[index].get("status") != "downloaded":
            return None
        item = items[index]
        root = (storage.DATA_DIR / "artifacts" / scan["id"]).resolve()
        path = root / item.get("artifact", "")
        if not path.is_file() or not path.resolve().is_relative_to(root):
            return None
        return item, path

    def _bulk_file(self, scan: dict, index: int) -> None:
        found = self._bulk_item_path(scan, index)
        if not found:
            self._error("Downloaded file is unavailable", 404)
            return
        item, path = found
        try:
            artifact_store.verify_encrypted_file(path)
        except (OSError, ValueError):
            self._error("Downloaded file failed integrity verification", 500)
            return
        filename = re.sub(r"[^A-Za-z0-9._-]", "_", item["name"])[:100] or "file.bin"
        self._send_bulk_zip(filename + ".zip", [(filename, path)])

    def _bulk_inspect(self, scan: dict, index: int) -> None:
        found = self._bulk_item_path(scan, index)
        if not found:
            self._error("Downloaded file is unavailable", 404)
            return
        item, path = found
        try:
            result = bulk_inspect.inspect_saved_file(path, int(item["size"]), item.get("sha1"))
        except (OSError, ValueError, TypeError):
            self._error("Saved file failed inspection or integrity verification", 500)
            return
        result.update(name=item["name"], file_type=item.get("type_label") or item.get("file_type"),
                      url=item.get("url"))
        self._send(json.dumps(result, ensure_ascii=False).encode("utf-8"),
                   "application/json; charset=utf-8", csp="default-src 'none'; sandbox")

    def _send_bulk_zip(self, filename: str, entries: list[tuple[str, Path]],
                       manifest: dict | None = None) -> None:
        """Stream AES-256 ZIP entries without buffering the bulk file bytes."""
        self.send_response(200)
        for name, value in (("Content-Type", "application/zip"),
                            ("Content-Disposition", f'attachment; filename="{filename}"'),
                            ("X-Content-Type-Options", "nosniff"), ("Cache-Control", "no-store"),
                            ("Content-Security-Policy", "default-src 'none'; sandbox"),
                            ("Connection", "close")):
            self.send_header(name, value)
        self.end_headers()
        self.close_connection = True
        with pyzipper.AESZipFile(self.wfile, "w", compression=pyzipper.ZIP_STORED,
                                 allowZip64=True) as archive:
            archive.setpassword(BULK_ARCHIVE_PASSWORD)
            archive.setencryption(pyzipper.WZ_AES, nbits=256)
            if manifest is not None:
                archive.writestr("manifest.json", json.dumps(manifest, indent=2))
            for entry_name, path in entries:
                with archive.open(entry_name, "w") as destination:
                    for chunk in artifact_store.iter_decrypted_chunks(path):
                        destination.write(chunk)

    def _bulk_archive(self, scan: dict) -> None:
        report = scan["bulk_directory"]
        if report.get("status") not in {"completed", "partial"}:
            self._error("Bulk download is not complete", 409)
            return
        ready = []
        try:
            for index, item in enumerate(report.get("items", [])):
                if item.get("status") != "downloaded":
                    continue
                found = self._bulk_item_path(scan, index)
                if not found:
                    raise OSError("A saved bulk file is missing")
                artifact_store.verify_encrypted_file(found[1])
                ready.append((found[0]["archive_name"], found[1]))
        except (OSError, ValueError):
            self._error("Bulk archive contains an unavailable or corrupted file", 500)
            return
        self._send_bulk_zip(f'{scan["id"]}-directory.zip', ready, report)

    def _archive(self, scan: dict) -> None:
        if scan["status"] != "completed":
            self._error("Archive is available after the scan completes", 409)
            return
        output = tempfile.SpooledTemporaryFile(max_size=8 * 1024 * 1024, dir="/dev/shm")
        hashes = {}
        report_images = {"brand": report_export.brand_image()}
        response_previews: dict[str, dict] = {}
        preview_bytes = 0
        with zipfile.ZipFile(output, "w", zipfile.ZIP_DEFLATED) as archive:
            for kind, filename in (("raw_html_path", "raw.html"), ("dom_path", "rendered.html"),
                                   ("screenshot_path", "full-page.jpg"), ("viewport_path", "viewport.jpg"),
                                   ("certificate_chain_path", "certificate-chain.pem")):
                path = scan.get(kind)
                if path and Path(path).is_file():
                    data = artifact_store.read_gzip(path) if filename.endswith(".html") else artifact_store.read_bytes(path)
                    archive.writestr(filename, data)
                    hashes[filename] = hashlib.sha256(data).hexdigest()
                    if filename in {"full-page.jpg", "viewport.jpg"}:
                        report_images["full" if filename == "full-page.jpg" else "viewport"] = report_export.data_image(data, "image/jpeg")
            favicon = scan.get("favicon_path")
            if favicon and Path(favicon).is_file():
                filename = Path(favicon).name
                data = artifact_store.read_bytes(favicon)
                archive.writestr(filename, data)
                hashes[filename] = hashlib.sha256(data).hexdigest()
                favicon_mime = {".png": "image/png", ".ico": "image/x-icon", ".jpg": "image/jpeg",
                                ".jpeg": "image/jpeg", ".gif": "image/gif", ".webp": "image/webp"}.get(Path(filename).suffix.lower())
                if favicon_mime:
                    report_images["favicon"] = report_export.data_image(data, favicon_mime)
            for response in scan["responses"]:
                if not response["body_available"]:
                    continue
                stored = storage.get_response_body(scan["id"], response["response_index"])
                if not stored or not stored["body_path"]:
                    continue
                path = Path(stored["body_path"])
                root = (storage.DATA_DIR / "artifacts" / scan["id"]).resolve()
                if not path.is_file() or not path.resolve().is_relative_to(root):
                    continue
                suffix = Path(response["filename"]).suffix.lower()
                if not re.fullmatch(r"\.[a-z0-9]{1,8}", suffix):
                    suffix = ".bin"
                filename = (f"responses/{response['file_group']}/"
                            f"{response['response_index']:05d}-{response['body_sha1'] or 'body'}{suffix}")
                digest = hashlib.sha256()
                with artifact_store.open_gzip(path) as source, archive.open(filename, "w") as destination:
                    while chunk := source.read(1024 * 1024):
                        destination.write(chunk)
                        digest.update(chunk)
                response["archive_path"] = filename
                hashes[filename] = digest.hexdigest()
                preview_key = str(response["response_index"])
                if preview_bytes < 4 * 1024 * 1024 and response.get("body_size") is not None:
                    if response["file_group"] == "image" and response["body_size"] <= MAX_SOURCE_BYTES:
                        try:
                            with artifact_store.open_gzip(path) as body:
                                image_data = body.read(MAX_SOURCE_BYTES + 1)
                            preview, mime = render_image_preview(image_data, stored["content_type"])
                            encoded = report_export.data_image(preview, mime)
                            if len(encoded) + preview_bytes <= 4 * 1024 * 1024:
                                response_previews[preview_key] = {"kind": "image", "src": encoded}
                                preview_bytes += len(encoded)
                        except (OSError, EOFError, ValueError):
                            pass
                    elif response["file_group"] in {"document", "script", "stylesheet", "data"}:
                        try:
                            with artifact_store.open_gzip(path) as body:
                                prefix = body.read(16_385)
                            text_preview = prefix[:16_384].decode("utf-8", "replace")
                            if len(text_preview) + preview_bytes <= 4 * 1024 * 1024:
                                response_previews[preview_key] = {"kind": "text", "text": text_preview,
                                                                  "truncated": len(prefix) > 16_384 or response["body_size"] > 16_384}
                                preview_bytes += len(text_preview)
                        except (OSError, EOFError):
                            pass
            traffic_root = storage.DATA_DIR / "artifacts" / scan["id"] / "traffic"
            replay_har = storage.DATA_DIR / "artifacts" / scan["id"] / "traffic.har.zip"
            if replay_har.is_file():
                har_data = artifact_store.read_bytes(replay_har)
                archive.writestr("traffic.har.zip", har_data)
                hashes["traffic.har.zip"] = hashlib.sha256(har_data).hexdigest()
            traffic_files = ["traffic.pcap", "suricata/eve.json", "suricata/active.rules"]
            traffic_files.extend(f"zeek/{name}.log" for name in
                                 ("conn", "http", "ssl", "dns", "notice", "weird", "files"))
            for relative in traffic_files:
                source_path = traffic_root / relative
                if not source_path.is_file() or not source_path.resolve().is_relative_to(traffic_root.resolve()):
                    continue
                archive_name = "traffic/" + relative
                digest = hashlib.sha256()
                with artifact_store.open_bytes(source_path) as source, archive.open(archive_name, "w") as destination:
                    while chunk := source.read(1024 * 1024):
                        destination.write(chunk)
                        digest.update(chunk)
                hashes[archive_name] = digest.hexdigest()
            sbom = json.dumps(cyclonedx(scan), indent=2).encode()
            archive.writestr("sbom.json", sbom)
            hashes["sbom.json"] = hashlib.sha256(sbom).hexdigest()
            if scan.get("dast"):
                dast_data = json.dumps(scan["dast"], indent=2).encode()
                archive.writestr("dast.json", dast_data)
                hashes["dast.json"] = hashlib.sha256(dast_data).hexdigest()
            if scan.get("browser"):
                browser_data = json.dumps(scan["browser"], indent=2).encode()
                archive.writestr("browser-observations.json", browser_data)
                hashes["browser-observations.json"] = hashlib.sha256(browser_data).hexdigest()
            for key, name in (("performance", "performance.json"), ("surface", "page-surface.json")):
                if scan.get(key):
                    data = json.dumps(scan[key], indent=2).encode()
                    archive.writestr(name, data)
                    hashes[name] = hashlib.sha256(data).hexdigest()
            if scan.get("qr_codes", {}).get("status") == "completed":
                qr_data = json.dumps(scan["qr_codes"], indent=2).encode()
                archive.writestr("qr-codes.json", qr_data)
                hashes["qr-codes.json"] = hashlib.sha256(qr_data).hexdigest()
            if scan.get("bulk_directory"):
                bulk_data = json.dumps(scan["bulk_directory"], indent=2).encode()
                archive.writestr("open-directory.json", bulk_data)
                hashes["open-directory.json"] = hashlib.sha256(bulk_data).hexdigest()
            manifest_dir = storage.DATA_DIR / "artifacts" / scan["id"] / "pwa-manifests"
            if manifest_dir.is_dir():
                for file in manifest_dir.glob("[0-9][0-9]-*.webmanifest"):
                    if not re.fullmatch(r"\d{2}-[0-9a-f]{40}\.webmanifest", file.name) or not file.is_file():
                        continue
                    name = "pwa-manifests/" + file.name
                    raw_manifest = artifact_store.read_bytes(file)
                    archive.writestr(name, raw_manifest)
                    hashes[name] = hashlib.sha256(raw_manifest).hexdigest()
            metadata = {key: value for key, value in scan.items() if key not in
                        {"dom_text", "raw_html_path", "dom_path", "screenshot_path", "viewport_path", "certificate_chain_path", "favicon_path"}}
            metadata_data = json.dumps(metadata, indent=2).encode()
            archive.writestr("scan.json", metadata_data)
            hashes["scan.json"] = hashlib.sha256(metadata_data).hexdigest()
            response_groups = {kind: [item for item in scan["responses"] if item["file_group"] == kind]
                               for kind in ("document", "script", "stylesheet", "image", "font", "media", "data", "other")}
            response_data = json.dumps({kind: items for kind, items in response_groups.items() if items}, indent=2).encode()
            archive.writestr("http-responses.json", response_data)
            hashes["http-responses.json"] = hashlib.sha256(response_data).hexdigest()
            response_headers = storage.all_response_headers(scan["id"])
            if response_headers:
                header_data = json.dumps(response_headers, indent=2).encode()
                archive.writestr("response-headers.json", header_data)
                hashes["response-headers.json"] = hashlib.sha256(header_data).hexdigest()
            urlscan_records = storage.all_urlscan_cache(scan["id"])
            if urlscan_records:
                urlscan_data = json.dumps(urlscan_records, indent=2).encode()
                archive.writestr("urlscan-results.json", urlscan_data)
                hashes["urlscan-results.json"] = hashlib.sha256(urlscan_data).hexdigest()
            report_html = report_export.render_report(scan, response_headers, urlscan_records,
                                                      report_images, response_previews, list(hashes))
            archive.writestr("report.html", report_html)
            hashes["report.html"] = hashlib.sha256(report_html).hexdigest()
            archive.writestr("manifest.json", json.dumps({"sha256": hashes}, indent=2))
        length = output.tell()
        output.seek(0)
        try:
            self._send_headers(length, "application/zip", filename=f"{scan['host']}-{scan['id']}.zip")
            shutil.copyfileobj(output, self.wfile, 1024 * 1024)
        finally:
            output.close()

    def do_POST(self) -> None:
        path = urlsplit(self.path).path
        if not self._same_origin_write():
            self._error("Request must come from this Wendy page", 403)
            return
        if path == "/api/auth/login":
            try:
                body = self._body()
                token = auth_store.login(body.get("username"), body.get("password"), self.client_address[0])
                if token is None:
                    self._error("Invalid username or password", 401)
                    return
                payload = json.dumps({"username": auth_store.USERNAME,
                                      "default_password": auth_store.default_password_in_use(),
                                      "setup_required": auth_store.setup_required()}).encode()
                self._send(payload, "application/json; charset=utf-8",
                           extra_headers={"Set-Cookie": self._session_cookie(token)})
            except PermissionError as exc:
                self._error(str(exc), 429)
            except Exception:
                LOG.exception("Account login or report unlock failed")
                self._error("Could not unlock Wendy reports", 503)
            return
        if path == "/api/auth/password":
            if not self._require_auth(allow_setup=True):
                return
            try:
                body = self._body()
                token = auth_store.change_password(body.get("current"), body.get("password"),
                                                   self._session_token() or "")
                self._send(b"{}", "application/json; charset=utf-8",
                           extra_headers={"Set-Cookie": self._session_cookie(token)})
            except (ValueError, PermissionError) as exc:
                self._error(str(exc), 400)
            except Exception:
                LOG.exception("Could not secure Wendy reports after password change")
                self._error("Could not secure Wendy reports; sign in again with the new password", 503)
            return
        if path == "/api/auth/logout":
            if not self._require_auth(allow_setup=True):
                return
            auth_store.logout(self._session_token())
            self._send(b"{}", "application/json; charset=utf-8",
                       extra_headers={"Set-Cookie": self._session_cookie("", clear=True)})
            return
        if not self._require_auth():
            return
        try:
            if path == "/api/settings":
                origin = self.headers.get("Origin")
                same_origin = not origin or (urlsplit(origin).scheme in {"http", "https"}
                                             and urlsplit(origin).netloc.lower() == self.headers.get("Host", "").lower())
                if self.headers.get("X-Wendy-Settings") != "1" or not same_origin:
                    self._error("Settings request must come from this Wendy page", 403)
                    return
                body = self._body()
                if set(body) != {"keys"}:
                    raise ValueError("Expected API key updates")
                self._json(settings_store.update_keys(body["keys"]))
                return
            if path == "/api/scans":
                body = self._body()
                raw = body.get("targets", "")
                if not isinstance(raw, str):
                    raise ValueError("targets must be text")
                entries = target_extract.extract_text_targets(raw)
                entries.extend(parse_uploads(body.get("uploads", [])))
                if not entries or len(entries) > 100:
                    raise ValueError("Provide 1 to 100 domains or URLs")
                profiles = selected_profiles(body.get("user_agent_profiles"))
                network_mode = body.get("network_mode", "direct")
                if network_mode not in {"direct", "tor"}:
                    raise ValueError("Choose Direct or Tor for the network route")
                referrer_url = validate_referrer(body.get("referrer_url"))
                bulk_mode = body.get("bulk_directory", False)
                if not isinstance(bulk_mode, bool):
                    raise ValueError("Bulk directory mode must be true or false")
                queued = []
                rejected = []
                seen = set()
                for entry in entries:
                    if entry.lower() in {"domain", "domains", "url", "urls"}:
                        continue
                    try:
                        target = normalize_target(entry, allow_onion=network_mode == "tor")
                        if target in seen:
                            continue
                        seen.add(target)
                        queued.append(target)
                    except ValueError as exc:
                        rejected.append({"input": entry, "error": str(exc)})
                if len(queued) * len(profiles) > 100:
                    raise ValueError("A batch can create at most 100 domain and browser profile scans")
                queued = [{"id": storage.queue_scan(target, urlsplit(target).hostname or "", profile_name, network_mode, referrer_url, bulk_mode),
                           "target": target, "user_agent_profile": profile_name, "network_mode": network_mode,
                           "bulk_directory": bulk_mode}
                          for target in queued for profile_name in profiles]
                self._json({"queued": queued, "rejected": rejected}, 202)
                return
            match = re.fullmatch(r"/api/scans/([0-9a-f-]{36})/rescan", path)
            if match:
                scan = storage.get_scan(match.group(1))
                if not scan:
                    self._error("Scan not found", 404)
                    return
                scan_id = storage.queue_scan(scan["target"], scan["host"],
                                             scan.get("user_agent_profile") or "chromium", scan["network_mode"],
                                             scan.get("referrer_url"), bool(scan.get("bulk_mode")))
                self._json({"id": scan_id}, 202)
                return
            match = re.fullmatch(r"/api/scans/([0-9a-f-]{36})/qr/(\d+)/scan", path)
            if match:
                parent = storage.get_scan(match.group(1))
                if not parent:
                    self._error("Scan not found", 404)
                    return
                findings = parent["qr_codes"].get("items", [])
                index = int(match.group(2))
                if parent["qr_codes"].get("status") != "completed" or index >= len(findings):
                    self._error("QR URL not found", 404)
                    return
                try:
                    target, route = qr_codes.scan_target(findings[index]["url"],
                                                          network_mode=parent["network_mode"])
                except ValueError as exc:
                    self._error(str(exc))
                    return
                scan_id = storage.queue_scan(target, urlsplit(target).hostname or "",
                                             parent.get("user_agent_profile") or "chromium", route)
                self._json({"id": scan_id, "target": target, "source_scan_id": parent["id"]}, 202)
                return
            match = re.fullmatch(r"/api/scans/([0-9a-f-]{36})/reanalyze-technologies", path)
            if match:
                scan = storage.get_scan(match.group(1))
                if not scan or scan["status"] != "completed":
                    self._error("Completed scan not found", 404)
                    return
                storage.queue_technology_analysis(scan["id"])
                self._json({"status": "queued"}, 202)
                return
            match = re.fullmatch(r"/api/scans/([0-9a-f-]{36})/rescan-yara", path)
            if match:
                scan = storage.get_scan(match.group(1))
                if not scan or not scan.get("bulk_directory"):
                    self._error("Open-directory report not found", 404)
                    return
                if scan["bulk_directory"].get("yara", {}).get("status") == "running":
                    self._error("YARA-X scan is already running", 409)
                    return
                if not storage.queue_bulk_yara(scan["id"]):
                    self._error("No saved directory files are available", 409)
                    return
                self._json({"status": "queued"}, 202)
                return
            match = re.fullmatch(r"/api/scans/([0-9a-f-]{36})/refresh-vulnerabilities", path)
            if match:
                scan = storage.get_scan(match.group(1))
                if not scan or scan["status"] != "completed":
                    self._error("Completed scan not found", 404)
                    return
                lookup_errors: list[str] = []
                findings = lookup_vulnerabilities(scan["components"], lookup_errors)
                storage.replace_vulnerabilities(scan["id"], findings)
                storage.update_scan(scan["id"], lookup_errors=lookup_errors)
                self._json({"count": len(findings), "errors": lookup_errors})
                return
            match = re.fullmatch(r"/api/scans/([0-9a-f-]{36})/retry-epss-enrichment", path)
            if match:
                scan = storage.get_scan(match.group(1))
                if not scan or scan["status"] != "completed":
                    self._error("Completed scan not found", 404)
                    return
                self._json({"queued": storage.retry_epss_enrichment(scan["id"])}, 202)
                return
            match = re.fullmatch(r"/api/scans/([0-9a-f-]{36})/retry-safe-browsing", path)
            if match:
                scan = storage.get_scan(match.group(1))
                if not scan or scan["status"] != "completed":
                    self._error("Completed scan not found", 404)
                    return
                if scan["network_mode"] == "tor":
                    self._error("Safe Browsing lookups are disabled for Tor scans", 409)
                    return
                if not settings_store.get_key("GOOGLE_SAFE_BROWSING_API_KEY"):
                    self._error("Add a Google Safe Browsing API key in Settings to enable lookups", 409)
                    return
                self._json({"queued": storage.retry_safe_browsing(scan["id"])}, 202)
                return
            match = re.fullmatch(r"/api/scans/([0-9a-f-]{36})/recheck-safe-browsing", path)
            if match:
                scan = storage.get_scan(match.group(1))
                if not scan or scan["status"] != "completed":
                    self._error("Completed scan not found", 404)
                    return
                if scan["network_mode"] == "tor":
                    self._error("Safe Browsing lookups are disabled for Tor scans", 409)
                    return
                if not settings_store.get_key("GOOGLE_SAFE_BROWSING_API_KEY"):
                    self._error("Add a Google Safe Browsing API key in Settings to enable lookups", 409)
                    return
                self._json({"queued": storage.recheck_expired_safe_browsing(scan["id"])}, 202)
                return
            match = re.fullmatch(r"/api/scans/([0-9a-f-]{36})/retry-ip-enrichment", path)
            if match:
                scan = storage.get_scan(match.group(1))
                if not scan or scan["status"] != "completed":
                    self._error("Completed scan not found", 404)
                    return
                self._json({"queued": storage.retry_ip_enrichment(scan["id"])}, 202)
                return
            match = re.fullmatch(r"/api/scans/([0-9a-f-]{36})/retry-shodan-enrichment", path)
            if match:
                scan = storage.get_scan(match.group(1))
                if not scan:
                    self._error("Scan not found", 404)
                    return
                self._json({"queued": storage.retry_shodan_enrichment(scan["id"])}, 202)
                return
            match = re.fullmatch(r"/api/scans/([0-9a-f-]{36})/retry-dns-enrichment", path)
            if match:
                scan = storage.get_scan(match.group(1))
                if not scan or scan["status"] != "completed":
                    self._error("Completed scan not found", 404)
                    return
                self._json({"queued": storage.retry_dns_enrichment(scan["id"])}, 202)
                return
            match = re.fullmatch(r"/api/scans/([0-9a-f-]{36})/retry-whois-enrichment", path)
            if match:
                scan = storage.get_scan(match.group(1))
                if not scan or scan["network_mode"] == "tor":
                    self._error("Direct scan not found", 404)
                    return
                self._json({"queued": storage.retry_whois_enrichment(scan["id"])}, 202)
                return
            self._error("Not found", 404)
        except (ValueError, json.JSONDecodeError) as exc:
            self._error(str(exc))
        except Exception as exc:
            LOG.exception("API failure")
            self._error(str(exc), 502)

    def do_DELETE(self) -> None:
        if not self._same_origin_write():
            self._error("Request must come from this Wendy page", 403)
            return
        if not self._require_auth():
            return
        path = urlsplit(self.path).path
        if path == "/api/scans":
            try:
                body = self._body()
                deleted = storage.delete_scans(body.get("ids"))
                self._json({"deleted": deleted, "count": len(deleted)})
            except storage.ScanRunningError as exc:
                self._error(str(exc), 409)
            except LookupError as exc:
                self._error(str(exc), 404)
            except ValueError as exc:
                self._error(str(exc), 400)
            except Exception as exc:
                LOG.exception("Bulk scan deletion failed")
                self._error(str(exc), 502)
            return
        match = re.fullmatch(r"/api/scans/([0-9a-f-]{36})", path)
        if not match:
            self._error("Not found", 404)
            return
        try:
            if not storage.delete_scan(match.group(1)):
                self._error("Scan not found", 404)
                return
            self._json({"deleted": True, "id": match.group(1)})
        except storage.ScanRunningError as exc:
            self._error(str(exc), 409)
        except ValueError as exc:
            self._error(str(exc), 400)
        except Exception as exc:
            LOG.exception("Scan deletion failed")
            self._error(str(exc), 502)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    stop = threading.Event()
    reports_unlocked = threading.Event()
    threading.Thread(target=tranco_worker_loop, args=(stop, reports_unlocked), daemon=True,
                     name="tranco-ranking-worker").start()
    workers = scan_worker_count()
    started = False
    start_lock = threading.Lock()

    def start_after_unlock(key: bytes) -> None:
        nonlocal started
        settings_store.load()
        storage.unlock(key)
        reports_unlocked.set()
        with start_lock:
            if started:
                return
            started = True
            threading.Thread(target=key_channel.serve, args=(key, stop), daemon=True,
                             name="replay-key-channel").start()
            start_tor()
            threading.Thread(target=fingerprint_backfill_loop, daemon=True, name="fingerprint-backfill").start()
            threading.Thread(target=waf_backfill_loop, daemon=True, name="waf-backfill").start()
            threading.Thread(target=hosting_backfill_loop, daemon=True, name="hosting-backfill").start()
            threading.Thread(target=osv_severity_backfill_loop, args=(stop,), daemon=True,
                             name="osv-severity-backfill").start()
            threading.Thread(target=technology_worker_loop, args=(stop,), daemon=True, name="technology-analysis-worker").start()
            threading.Thread(target=qr_worker_loop, args=(stop,), daemon=True, name="qr-analysis-worker").start()
            threading.Thread(target=bulk_worker_loop, args=(stop,), daemon=True, name="bulk-directory-worker").start()
            threading.Thread(target=response_type_worker_loop, args=(stop,), daemon=True, name="response-type-worker").start()
            threading.Thread(target=tranco_sync_after_unlock, daemon=True,
                             name="tranco-report-sync").start()
            for index in range(workers):
                threading.Thread(target=worker_loop, args=(index + 1, stop), daemon=True,
                                 name=f"scan-worker-{index+1}").start()
            for name, target in (("ip-enrichment", ip_worker_loop), ("shodan-enrichment", shodan_worker_loop),
                                 ("dns-enrichment", dns_worker_loop), ("whois-enrichment", whois_worker_loop),
                                 ("epss-enrichment", epss_worker_loop), ("safe-browsing", safe_browsing_worker_loop)):
                threading.Thread(target=target, args=(stop,), daemon=True, name=name + "-worker").start()

    auth_store.bootstrap(start_after_unlock)
    port = int(os.environ.get("PORT", "3737"))
    server = ThreadingHTTPServer(("0.0.0.0", port), AppHandler)
    LOG.info("Wendy listening on port %s; reports locked until account login", port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        server.server_close()
        if TOR_PROCESS and TOR_PROCESS.poll() is None:
            TOR_PROCESS.terminate()
            try:
                TOR_PROCESS.wait(timeout=5)
            except subprocess.TimeoutExpired:
                TOR_PROCESS.kill()


if __name__ == "__main__":
    main()
