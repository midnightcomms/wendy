"""Single-visit passive checks and network-denied browser replay."""

from __future__ import annotations

import json
import re
import uuid
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import SplitResult, urljoin, urlsplit, urlunsplit

from . import artifact_store
from .network import start_proxy


VERSION = 6
MAX_HTML_BYTES = 8 * 1024 * 1024
MAX_FINDINGS = 200
MAX_CLASSIC_HTML_BYTES = 1024 * 1024
MAX_CLASSIC_HTML_PAGES = 12
SESSION_COOKIE = re.compile(r"(?:session|sessid|auth|token|sid$)", re.I)
_CLASSIC_HANDLER_PATH = re.compile(r"\.(?:aspx|asmx|ashx)$", re.I)
_CLASSIC_RESOURCE_PATH = re.compile(r"(?:^|/)(?:WebResource|ScriptResource)\.axd$", re.I)
_HTTP_SYS_SERVER = re.compile(r"^\s*Microsoft-(IIS|HTTPAPI)(?:/|\s|$)", re.I)
_H2_H3 = re.compile(r"^(?:h2|http/2(?:\.0)?|h3(?:-[A-Za-z0-9]+)?|http/3(?:\.0)?)$", re.I)
_TOP10 = {
    "A02:2025": ("Security Misconfiguration", "https://top10.owasp.org/2025/A02_2025-Security_Misconfiguration/"),
    "A03:2025": ("Software Supply Chain Failures", "https://top10.owasp.org/2025/A03_2025-Software_Supply_Chain_Failures/"),
    "A04:2025": ("Cryptographic Failures", "https://top10.owasp.org/2025/A04_2025-Cryptographic_Failures/"),
    "A05:2025": ("Injection", "https://top10.owasp.org/2025/A05_2025-Injection/"),
    "A07:2025": ("Authentication Failures", "https://top10.owasp.org/2025/A07_2025-Authentication_Failures/"),
}
_WSTG = {
    "WSTG-CONF-06": "https://wstg.owasp.org/latest/06-Configuration_and_Deployment_Management/06-HTTP_Strict_Transport_Security/",
    "WSTG-CONF-10": "https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management/10-Content_Security_Policy/",
    "WSTG-CONF-14": "https://wstg.owasp.org/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management/14-Additional_Browser_Security_Controls/",
    "WSTG-CLNT-08": "https://wstg.owasp.org/latest/15-Client-side/08-Clickjacking/",
    "WSTG-SESS-02": "https://wstg.owasp.org/latest/10-Session_Management/02-Cookies_Attributes/",
    "WSTG-ATHN-01": "https://wstg.owasp.org/v4.1/4-Web_Application_Security_Testing/04-Authentication_Testing/01-Testing_for_Credentials_Transported_over_an_Encrypted_Channel/",
}
_GUIDANCE = {
    **{rule: ("A07:2025", "WSTG-SESS-02") for rule in (
        "session-cookie-no-secure", "session-cookie-no-httponly", "session-cookie-no-samesite",
        "cookie-samesite-none-no-secure", "cookie-prefix-invalid")},
    **{rule: ("A04:2025", "WSTG-CONF-06") for rule in (
        "hsts-missing", "hsts-invalid", "hsts-disabled", "https-to-http-redirect")},
    "insecure-page-resource": ("A04:2025", None),
    **{rule: ("A02:2025", "WSTG-CONF-10") for rule in ("csp-unsafe-directive", "csp-report-only")},
    **{rule: ("A02:2025", "WSTG-CONF-14") for rule in (
        "x-content-type-options-missing", "referrer-policy-unsafe")},
    "clickjacking-protection-missing": ("A02:2025", "WSTG-CLNT-08"),
    "third-party-script-no-integrity": ("A03:2025", "WSTG-CONF-14"),
    "password-form-uses-get": ("A07:2025", "WSTG-ATHN-01"),
    "offline-dom-injection": ("A05:2025", None),
}


def owasp_guidance(rule: str) -> dict | None:
    """Map an observed rule to related OWASP guidance, not a compliance verdict."""
    mapped = _GUIDANCE.get(rule)
    if not mapped:
        return None
    category, test_id = mapped
    name, category_url = _TOP10[category]
    result = {"category": category, "category_name": name, "category_url": category_url}
    if test_id:
        result.update(test_id=test_id, test_url=_WSTG[test_id])
    return result


def _safe_url(value: str) -> str:
    """Keep a useful origin and path in findings without copying URL credentials or queries."""
    try:
        parts = urlsplit(value)
        host = parts.hostname or ""
        authority = f"[{host}]" if ":" in host else host
        if parts.port:
            authority += f":{parts.port}"
        return urlunsplit((parts.scheme, authority, parts.path or "/", "", ""))
    except ValueError:
        return ""


def _headers(response: dict) -> dict[str, list[str]]:
    found: dict[str, list[str]] = {}
    for item in response.get("headers", []):
        found.setdefault(str(item.get("name", "")).lower(), []).append(str(item.get("value", "")))
    return found


def _cookie_parts(value: str) -> tuple[str, dict[str, str]]:
    parts = value.split(";")
    if "=" not in parts[0]:
        return "", {}
    name = parts[0].split("=", 1)[0].strip()
    attributes: dict[str, str] = {}
    for part in parts[1:]:
        key, _, attribute_value = part.strip().partition("=")
        if key:
            attributes[key.lower()] = attribute_value.strip().strip('"')
    return name, attributes


def _html_document(response: dict, headers: dict[str, list[str]]) -> bool:
    if not response.get("is_main"):
        return False
    content_type = (headers.get("content-type") or [""])[0].split(";", 1)[0].strip().lower()
    return content_type in {"text/html", "application/xhtml+xml"} or (
        not content_type and response.get("resource_type") == "document")


def _hsts_max_age(value: str) -> int | None:
    for directive in value.split(";"):
        key, separator, age = directive.strip().partition("=")
        if key.strip().lower() != "max-age":
            continue
        age = age.strip().strip('"')
        return int(age) if separator and len(age) <= 20 and re.fullmatch(r"\d+", age) else None
    return None


def _finding(rule: str, title: str, severity: str, confidence: str, response: dict,
             evidence: str, *, basis: str = "observed_live", source: str | None = None) -> dict:
    return {"rule": rule, "title": title, "severity": severity, "confidence": confidence,
            "basis": basis, "response_index": response.get("response_index"),
            "response_url": response.get("url"), "evidence": evidence[:500], "source": source,
            "owasp": owasp_guidance(rule)}


class _ClassicAspNetMarkup(HTMLParser):
    """Extract Web Forms markers without copying page text or field values."""

    def __init__(self, host: str, base_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.host = host
        self.base_url = base_url
        self.signals: dict[str, str] = {}

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = {key.lower(): value or "" for key, value in attrs}
        if tag == "input":
            field = (values.get("name") or values.get("id") or "").upper()
            if field in {"__VIEWSTATE", "__EVENTVALIDATION", "__VIEWSTATEGENERATOR",
                         "__VIEWSTATEENCRYPTED", "__EVENTTARGET", "__EVENTARGUMENT", "__PREVIOUSPAGE"}:
                self.signals[f"Web Forms field {field}"] = field
        resource = values.get("src") if tag in {"script", "img", "iframe"} else \
            values.get("href") if tag in {"link", "a"} else values.get("action") if tag == "form" else ""
        if resource:
            try:
                target = urlsplit(urljoin(self.base_url, resource))
                if target.hostname == self.host:
                    if _CLASSIC_RESOURCE_PATH.search(target.path):
                        self.signals["WebResource.axd or ScriptResource.axd reference"] = target.path.rsplit("/", 1)[-1]
                    elif tag in {"a", "form", "iframe"} and _CLASSIC_HANDLER_PATH.search(target.path):
                        self.signals["classic ASP.NET route reference"] = "." + target.path.rsplit(".", 1)[-1].lower()
            except ValueError:
                pass


def _nemesiis_exposure(responses: list[dict], final_url: str) -> dict | None:
    """Identify the affected IIS/classic ASP.NET stack, without inferring patch state."""
    try:
        site_host = urlsplit(final_url).hostname
    except ValueError:
        return None
    if not site_host:
        return None
    iis_response = None
    evidence_refs: list[dict] = []
    seen_refs: set[tuple[str, str, str]] = set()

    def add_ref(label: str, response: dict, kind: str, field: str = "", marker: str = "") -> None:
        index = response.get("response_index")
        key = (label, kind, field)
        if key in seen_refs:
            return
        seen_refs.add(key)
        evidence_refs.append({"label": label, "response_index": index,
                              "response_url": _safe_url(str(response.get("url") or "")),
                              "kind": kind, "field": field, "marker": marker})

    site_responses: list[tuple[dict, SplitResult]] = []
    for response in responses:
        try:
            parts = urlsplit(str(response.get("url") or ""))
            if parts.hostname != site_host:
                continue
        except ValueError:
            continue
        if not isinstance(response.get("status_code"), int) or response["status_code"] >= 400:
            continue
        site_responses.append((response, parts))
        if any(re.match(r"^\s*Microsoft-IIS(?:/|\s|$)", value, re.I)
               for value in _headers(response).get("server", [])):
            iis_response = iis_response or response
            add_ref("Server: Microsoft-IIS", response, "header", "server")
    if not iis_response:
        return None
    classic_response = None
    classic_signals: set[str] = set()

    def add_signal(label: str, response: dict, kind: str, field: str = "", marker: str = "") -> None:
        nonlocal classic_response
        classic_signals.add(label)
        classic_response = classic_response or response
        add_ref(label, response, kind, field, marker)

    pages_read = 0
    for response, parts in site_responses:
        headers = _headers(response)
        if any(re.match(r"^\s*(?:[124]\.\d+(?:\.\d+)*)\s*$", value)
               for value in headers.get("x-aspnet-version", [])):
            add_signal("X-AspNet-Version", response, "header", "x-aspnet-version")
        if headers.get("x-aspnetmvc-version"):
            add_signal("X-AspNetMvc-Version", response, "header", "x-aspnetmvc-version")
        if headers.get("x-aspnetwebpages-version"):
            add_signal("X-AspNetWebPages-Version", response, "header", "x-aspnetwebpages-version")
        if any(re.search(r"(?:^|,)\s*ASP\.NET\s*(?:,|$)", value, re.I)
               for value in headers.get("x-powered-by", [])):
            add_signal("X-Powered-By: ASP.NET", response, "header", "x-powered-by")
        if any(_cookie_parts(value)[0].lower() == "asp.net_sessionid"
               for value in headers.get("set-cookie", [])):
            add_signal("ASP.NET_SessionId cookie", response, "header", "set-cookie")
        if _CLASSIC_RESOURCE_PATH.search(parts.path):
            add_signal("WebResource.axd or ScriptResource.axd response", response, "url")
        if _CLASSIC_HANDLER_PATH.search(parts.path):
            add_signal("classic ASP.NET handler path", response, "url")
        content_type = " ".join(headers.get("content-type", [])).lower()
        body_path = response.get("body_path")
        if (pages_read < MAX_CLASSIC_HTML_PAGES and body_path and
                ("text/html" in content_type or "application/xhtml+xml" in content_type or
                 response.get("resource_type") == "document") and Path(body_path).is_file()):
            pages_read += 1
            try:
                with artifact_store.open_gzip(body_path) as handle:
                    body = handle.read(MAX_CLASSIC_HTML_BYTES)
                markup = _ClassicAspNetMarkup(site_host, parts.geturl())
                markup.feed(body.decode("utf-8", errors="replace"))
                for label, marker in markup.signals.items():
                    add_signal(label, response, "body", marker=marker)
            except (OSError, EOFError, ValueError):
                pass
    if not classic_signals or classic_signals == {"classic ASP.NET route reference"}:
        return None
    finding = _finding(
        "nemesiis-potential-exposure", "Potential NemesIIS exposure (CVE-2026-142748)",
        "informational", "medium", classic_response or iis_response,
        "Microsoft-IIS and classic ASP.NET signals observed on the same host: "
        + ", ".join(sorted(classic_signals)) + ". Patch status is unknown.",
        source="https://www.slcyber.io/research/nemesiis",
    )
    finding.update(cve_id="CVE-2026-142748", assessment="potential_exposure",
                   patch_status="unknown", evidence_refs=evidence_refs)
    finding["response_url"] = _safe_url(str(finding.get("response_url") or ""))
    return finding


def _origin(value: str) -> tuple[str, str, int] | None:
    try:
        parts = urlsplit(value)
        if parts.scheme not in {"http", "https"} or not parts.hostname:
            return None
        return parts.scheme.lower(), parts.hostname.lower(), parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError:
        return None


def _iis2bleed_exposure(responses: list[dict], final_url: str, performance: dict | None,
                        tls: dict | None) -> dict | None:
    """Use captured HTTP/2 or HTTP/3 and HTTP.sys clues; never probe the flaw."""
    final_origin = _origin(final_url)
    if not final_origin:
        return None
    server_response = None
    server_label = None
    for response in responses:
        if _origin(str(response.get("url") or "")) != final_origin:
            continue
        for value in _headers(response).get("server", []):
            match = _HTTP_SYS_SERVER.match(value)
            if match:
                server_response = response
                server_label = "Microsoft-IIS" if match.group(1).lower() == "iis" else "Microsoft-HTTPAPI"
                break
        if server_response:
            break
    if not server_response:
        return None

    protocol_ref = None
    observed_protocol = None
    if isinstance(performance, dict) and performance.get("status") == "captured":
        for entry in performance.get("entries") or []:
            if not isinstance(entry, dict) or _origin(str(entry.get("url") or "")) != final_origin:
                continue
            if not isinstance(entry.get("status"), int) or not 100 <= entry["status"] <= 599:
                continue
            protocol = str(entry.get("protocol") or "").strip()
            if not _H2_H3.fullmatch(protocol):
                continue
            observed_protocol = protocol
            protocol_ref = {"label": f"Captured {protocol} response", "kind": "performance",
                            "response_index": None, "response_url": _safe_url(str(entry.get("url") or "")),
                            "field": "protocol", "marker": protocol}
            break
    if (not observed_protocol and final_origin[0] == "https" and isinstance(tls, dict) and
            _H2_H3.fullmatch(str(tls.get("alpn") or ""))):
        observed_protocol = str(tls["alpn"])
        protocol_ref = {"label": f"TLS ALPN: {observed_protocol}", "kind": "tls",
                        "response_index": None, "response_url": _safe_url(final_url),
                        "field": "alpn", "marker": observed_protocol}
    if not observed_protocol:
        return None

    finding = _finding(
        "iis2bleed-potential-exposure", "Potential IIS2BLEED exposure (CVE-2026-145705)",
        "informational", "medium" if protocol_ref["kind"] == "performance" else "low", server_response,
        f"{server_label} and {observed_protocol} observed on the scanned origin. "
        "Windows patch level, HTTP.sys routing, and the web.config 8.3 prerequisite are unknown.",
        source="https://www.cert.europa.eu/publications/security-advisories/2026-024/",
    )
    finding.update(cve_id="CVE-2026-145705", assessment="potential_exposure", patch_status="unknown",
                   evidence_refs=[{"label": f"Server: {server_label}", "kind": "header",
                                   "response_index": server_response.get("response_index"),
                                   "response_url": _safe_url(str(server_response.get("url") or "")),
                                   "field": "server", "marker": ""}, protocol_ref])
    finding["response_url"] = _safe_url(str(finding.get("response_url") or ""))
    return finding


def combine_findings(passive: list[dict], replay: list[dict]) -> list[dict]:
    """Keep offline reproduction visible even when passive evidence reaches the cap."""
    offline = replay[:MAX_FINDINGS]
    return passive[:MAX_FINDINGS - len(offline)] + offline


class _PageMarkup(HTMLParser):
    def __init__(self, base_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.insecure: list[tuple[str, str]] = []
        self.external_scripts: list[str] = []
        self.password_get_forms: list[str] = []
        self._forms: list[tuple[str, str]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = dict(attrs)
        if tag == "form":
            try:
                action = urljoin(self.base_url, values.get("action") or self.base_url)
            except ValueError:
                action = self.base_url
            self._forms.append(((values.get("method") or "get").lower(), action))
        elif tag == "input" and (values.get("type") or "").lower() == "password" and self._forms:
            method, action = self._forms[-1]
            if method == "get":
                self.password_get_forms.append(_safe_url(action))
        if tag == "script" and values.get("src") and not values.get("integrity") and \
                (values.get("type") or "").lower() in {"", "module", "text/javascript", "application/javascript",
                                                        "text/ecmascript", "application/ecmascript"}:
            try:
                script = urlsplit(urljoin(self.base_url, values["src"] or ""))
                page = urlsplit(self.base_url)
                if page.scheme == "https" and script.scheme == "https" and \
                        (script.scheme, script.hostname, script.port) != \
                        (page.scheme, page.hostname, page.port):
                    self.external_scripts.append(_safe_url(script.geturl()))
            except ValueError:
                pass
        attribute = "src" if tag in {"script", "iframe"} else "href" if tag == "link" and \
            "stylesheet" in (values.get("rel") or "").lower() else "action" if tag == "form" else None
        if not attribute or not values.get(attribute):
            return
        try:
            url = urljoin(self.base_url, values[attribute] or "")
            if urlsplit(url).scheme == "http":
                self.insecure.append((tag, _safe_url(url)))
        except ValueError:
            pass

    def handle_endtag(self, tag: str) -> None:
        if tag == "form" and self._forms:
            self._forms.pop()


def passive_findings(responses: list[dict], final_url: str, *, performance: dict | None = None,
                     tls: dict | None = None) -> list[dict]:
    """Inspect recorded bytes only; no network activity."""
    exposure = _nemesiis_exposure(responses, final_url)
    findings: list[dict] = [exposure] if exposure else []
    iis2bleed = _iis2bleed_exposure(responses, final_url, performance, tls)
    if iis2bleed:
        findings.append(iis2bleed)
    seen: set[tuple[str, int | None, str]] = set()
    for response in responses:
        headers = _headers(response)
        url = str(response.get("url") or "")
        if not url:
            continue

        def add(rule: str, title: str, severity: str, confidence: str, evidence: str) -> None:
            key = (rule, response.get("response_index"), evidence)
            if key not in seen and len(findings) < MAX_FINDINGS:
                seen.add(key)
                findings.append(_finding(rule, title, severity, confidence, response, evidence))

        scheme = urlsplit(url).scheme
        status = response.get("status_code")
        html_document = _html_document(response, headers)
        for cookie in headers.get("set-cookie", []):
            name, attrs = _cookie_parts(cookie)
            if not name:
                continue
            if scheme == "https":
                if SESSION_COOKIE.search(name) and "secure" not in attrs:
                    add("session-cookie-no-secure", "Session cookie lacks Secure", "medium", "high",
                        f"Set-Cookie: {name}; Secure attribute absent")
                if SESSION_COOKIE.search(name) and "httponly" not in attrs:
                    add("session-cookie-no-httponly", "Session cookie lacks HttpOnly", "low", "medium",
                        f"Set-Cookie: {name}; HttpOnly attribute absent")
            if SESSION_COOKIE.search(name) and "samesite" not in attrs:
                add("session-cookie-no-samesite", "Session cookie has no explicit SameSite policy",
                    "low", "high", f"Set-Cookie: {name}; SameSite attribute absent")
            if attrs.get("samesite", "").lower() == "none" and "secure" not in attrs:
                add("cookie-samesite-none-no-secure", "SameSite=None cookie lacks Secure",
                    "low", "high", f"Set-Cookie: {name}; SameSite=None; Secure attribute absent")
            host_prefix = name.startswith(("__Host-", "__Host-Http-"))
            http_prefix = name.startswith(("__Http-", "__Host-Http-"))
            secure_prefix = name.startswith(("__Secure-", "__Host-", "__Http-", "__Host-Http-"))
            if secure_prefix:
                problems = []
                if scheme != "https":
                    problems.append("HTTPS response required")
                if "secure" not in attrs:
                    problems.append("Secure absent")
                if http_prefix and "httponly" not in attrs:
                    problems.append("HttpOnly absent")
                if host_prefix and "domain" in attrs:
                    problems.append("Domain must be absent")
                if host_prefix and attrs.get("path") != "/":
                    problems.append("Path=/ required")
                if problems:
                    add("cookie-prefix-invalid", "Cookie prefix requirements are not met",
                        "low", "high", f"Set-Cookie: {name}; " + ", ".join(problems))
        if scheme == "https":
            if response.get("is_main") and isinstance(status, int) and status < 400 and \
                    "strict-transport-security" not in headers:
                add("hsts-missing", "HSTS not observed on main response", "informational", "high",
                    "Strict-Transport-Security header absent")
            if response.get("is_main") and isinstance(status, int) and status < 400 and \
                    headers.get("strict-transport-security"):
                max_age = _hsts_max_age(headers["strict-transport-security"][0])
                if max_age is None:
                    add("hsts-invalid", "HSTS header has no valid max-age", "low", "high",
                        "Strict-Transport-Security: valid max-age directive absent")
                elif max_age == 0:
                    add("hsts-disabled", "HSTS is disabled by max-age=0", "low", "high",
                        "Strict-Transport-Security: max-age=0")
        if scheme == "https" and isinstance(status, int) and 300 <= status < 400:
            for location in headers.get("location", []):
                try:
                    destination = urlsplit(urljoin(url, location))
                    host, port = destination.hostname, destination.port
                except ValueError:
                    continue
                if destination.scheme == "http" and host:
                    origin = f"http://[{host}]" if ":" in host else f"http://{host}"
                    if port:
                        origin += f":{port}"
                    add("https-to-http-redirect", "HTTPS response redirects to HTTP", "medium", "high",
                        f"HTTP {status} Location origin: {origin}")
        csp = " ".join(headers.get("content-security-policy", []))
        if csp and ("'unsafe-inline'" in csp or "'unsafe-eval'" in csp):
            directives = ", ".join(value for value in ("'unsafe-inline'", "'unsafe-eval'") if value in csp)
            add("csp-unsafe-directive", "CSP contains an unsafe directive", "low", "high", directives)
        if html_document and isinstance(status, int) and 200 <= status < 300:
            enforced_csp = " ".join(headers.get("content-security-policy", []))
            ancestors = re.search(r"(?:^|;)\s*frame-ancestors\s+([^;]+)", enforced_csp, re.I)
            frame_policy = bool(ancestors and ancestors.group(1).strip() and
                                "*" not in ancestors.group(1).split())
            xfo_values = [value.strip().upper() for value in headers.get("x-frame-options", [])]
            xfo_policy = bool(xfo_values and len(set(xfo_values)) == 1 and
                              xfo_values[0] in {"DENY", "SAMEORIGIN"})
            if not frame_policy and not xfo_policy:
                add("clickjacking-protection-missing", "Framing restriction not observed", "informational", "high",
                    "Enforced CSP frame-ancestors and valid X-Frame-Options absent on HTML document")
            if headers.get("content-security-policy-report-only") and not headers.get("content-security-policy"):
                add("csp-report-only", "CSP response header is report-only", "informational", "high",
                    "Content-Security-Policy-Report-Only present; enforced response header absent")
            if not any(value.strip().lower() == "nosniff" for value in headers.get("x-content-type-options", [])):
                add("x-content-type-options-missing", "MIME sniffing protection not observed",
                    "informational", "high", "X-Content-Type-Options: nosniff absent on HTML document")
            policies = [item.strip().lower() for value in headers.get("referrer-policy", [])
                        for item in value.split(",")]
            if policies and policies[-1] == "unsafe-url":
                add("referrer-policy-unsafe", "Referrer-Policy allows full URL disclosure",
                    "low", "high", "Referrer-Policy: unsafe-url")
        if response.get("is_main"):
            body_path = response.get("body_path")
            if body_path and Path(body_path).is_file():
                try:
                    with artifact_store.open_gzip(body_path) as handle:
                        content = handle.read(MAX_HTML_BYTES + 1)
                    if len(content) <= MAX_HTML_BYTES:
                        parser = _PageMarkup(url)
                        parser.feed(content.decode("utf-8", errors="replace"))
                        if scheme == "https":
                            for tag, insecure_url in parser.insecure[:20]:
                                add("insecure-page-resource", "HTTPS page references HTTP content", "medium", "high",
                                    f"<{tag}> references {insecure_url}")
                        if html_document and isinstance(status, int) and 200 <= status < 300:
                            for script in parser.external_scripts[:20]:
                                add("third-party-script-no-integrity", "Cross-origin script has no integrity pin",
                                    "informational", "high", f"<script src={script}> has no integrity attribute")
                            for action in parser.password_get_forms[:20]:
                                add("password-form-uses-get", "Password form submits with GET", "medium", "high",
                                    f"<form method=GET> contains a password field; action {_safe_url(action)}")
                except (OSError, EOFError, ValueError):
                    pass
    return findings


_SINK_HOOK = r"""
(() => {
  const marker = __MARKER__;
  const events = [];
  Object.defineProperty(window, '__wendySinkEvents', {value: events});
  function note(name, value) {
    if (typeof value === 'string' && value.includes(marker) && events.length < 20) {
      events.push({sink: name, stack: String(new Error().stack || '').slice(0, 600)});
    }
  }
  for (const name of ['innerHTML', 'outerHTML']) {
    const descriptor = Object.getOwnPropertyDescriptor(Element.prototype, name);
    if (descriptor && descriptor.set && descriptor.configurable) {
      Object.defineProperty(Element.prototype, name, {
        configurable: true, enumerable: descriptor.enumerable, get: descriptor.get,
        set(value) { note(name, value); return descriptor.set.call(this, value); }
      });
    }
  }
  const insert = Element.prototype.insertAdjacentHTML;
  Element.prototype.insertAdjacentHTML = function(position, html) {
    note('insertAdjacentHTML', html); return insert.call(this, position, html);
  };
  const write = Document.prototype.write;
  Document.prototype.write = function(...values) {
    for (const value of values) note('document.write', value);
    return write.apply(this, values);
  };
  const contextualFragment = Range.prototype.createContextualFragment;
  if (typeof contextualFragment === 'function') {
    Range.prototype.createContextualFragment = function(html) {
      note('createContextualFragment', html);
      return contextualFragment.call(this, html);
    };
  }
  const setAttribute = Element.prototype.setAttribute;
  Element.prototype.setAttribute = function(name, value) {
    const attribute = String(name).toLowerCase();
    if (attribute === 'srcdoc' || /^on[a-z]+$/.test(attribute)) {
      note('setAttribute(' + attribute + ')', value);
    }
    return setAttribute.call(this, name, value);
  };
  const srcdoc = Object.getOwnPropertyDescriptor(HTMLIFrameElement.prototype, 'srcdoc');
  if (srcdoc && srcdoc.set && srcdoc.configurable) {
    Object.defineProperty(HTMLIFrameElement.prototype, 'srcdoc', {
      configurable: true, enumerable: srcdoc.enumerable, get: srcdoc.get,
      set(value) { note('iframe.srcdoc', value); return srcdoc.set.call(this, value); }
    });
  }
})();
"""


def offline_replay(har_path: Path, final_url: str, response: dict, *, user_agent: str | None = None) -> dict:
    """Replay saved HAR responses through an HTTP proxy that cannot reach the internet."""
    from playwright.sync_api import sync_playwright

    if not har_path.is_file():
        return {"status": "unavailable", "reason": "No replay archive was captured", "findings": []}
    marker = "WENDY_DAST_" + uuid.uuid4().hex
    payload = (f"<img src=\"data:image/png;base64,AA\" "
               f"onerror=\"window.__wendyReplayProof='{marker}'\">")
    failures: list[str] = []
    served: list[str] = []
    events: list[dict] = []
    executed = False
    navigation_error = None
    proxy = start_proxy(mode="offline")
    try:
        with artifact_store.temporary_plaintext(har_path) as replay_har, sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True,
                proxy={"server": f"http://127.0.0.1:{proxy.server_port}"},
                args=["--proxy-bypass-list=<-loopback>", "--disable-background-networking",
                      "--force-webrtc-ip-handling-policy=disable_non_proxied_udp", "--dns-prefetch-disable"])
            try:
                options = {"service_workers": "block", "ignore_https_errors": False}
                if user_agent:
                    options["user_agent"] = user_agent
                context = browser.new_context(**options)
                try:
                    context.route_from_har(str(replay_har), not_found="abort")
                    context.add_init_script(script=_SINK_HOOK.replace("__MARKER__", json.dumps(marker)))
                    if hasattr(context, "route_web_socket"):
                        context.route_web_socket("**/*", lambda ws: ws.close())
                    page = context.new_page()
                    page.on("requestfailed", lambda request: failures.append(request.url[:300]))
                    page.on("response", lambda result: served.append(result.url[:300]))
                    try:
                        page.goto(final_url, wait_until="domcontentloaded", timeout=12000)
                        page.wait_for_timeout(500)
                        page.evaluate("payload => { location.hash = payload; window.postMessage(payload, '*'); }", payload)
                        page.wait_for_timeout(900)
                        result = page.evaluate("() => ({events: window.__wendySinkEvents || [], proof: window.__wendyReplayProof || null})")
                        events = result["events"]
                        executed = result["proof"] == marker
                    except Exception as exc:
                        navigation_error = str(exc).splitlines()[0][:300]
                finally:
                    context.close()
            finally:
                browser.close()
    finally:
        proxy.shutdown()
        proxy.server_close()
    findings = []
    if events or executed:
        sink = events[0]["sink"] if events else "DOM event handler"
        findings.append(_finding("offline-dom-injection", "Browser input reached an executable DOM path" if executed
            else "Browser input reached an HTML sink", "high" if executed else "medium",
            "high" if executed else "medium", response,
            f"Offline canary reached {sink}; script execution {'observed' if executed else 'not observed'}",
            basis="reproduced_offline" if executed else "potential_offline", source="URL fragment or postMessage"))
        findings[-1]["stack"] = events[0].get("stack", "") if events else ""
    return {"status": "partial" if navigation_error or failures else "completed",
            "reason": navigation_error, "requests_served": len(served), "requests_blocked": len(failures),
            "blocked_examples": failures[:5], "tested_sources": ["URL fragment", "postMessage"],
            "findings": findings}


def analyze(responses: list[dict], final_url: str, har_path: Path, *, user_agent: str | None = None,
            defer_replay: bool = False, performance: dict | None = None, tls: dict | None = None) -> dict:
    passive = passive_findings(responses, final_url, performance=performance, tls=tls)
    main = next((item for item in responses if item.get("is_main") and item.get("url") == final_url),
                {"url": final_url, "response_index": None})
    if defer_replay:
        replay = {"status": "queued" if har_path.is_file() else "unavailable",
                  "reason": None if har_path.is_file() else "No replay archive was captured", "findings": []}
    else:
        try:
            replay = offline_replay(har_path, final_url, main, user_agent=user_agent)
        except Exception as exc:
            replay = {"status": "error", "reason": str(exc).splitlines()[0][:300], "findings": []}
    status = "pending" if replay["status"] == "queued" else "completed" if replay["status"] == "completed" else "partial"
    return {"version": VERSION, "status": status,
            "coverage": {"observed_responses": len(responses),
                         "saved_bodies": sum(bool(item.get("body_path")) for item in responses),
                         "scope": "One live browser visit; offline checks did not contact the site"},
            "findings": combine_findings(passive, replay["findings"]), "replay": replay}
