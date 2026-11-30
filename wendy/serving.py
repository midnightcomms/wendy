"""Identify the visible delivery and application layers from first-party response evidence."""

from __future__ import annotations

import re
from urllib.parse import urlsplit


VERSION = "serving4"

# Exact service hosts keep analytics and unrelated sites off the CDN list.
_ASSET_CDNS = {
    "unpkg.com": "UNPKG",
    "esm.unpkg.com": "UNPKG",
    "cdn.jsdelivr.net": "jsDelivr",
    "fastly.jsdelivr.net": "jsDelivr",
    "cdnjs.cloudflare.com": "cdnjs",
    "ajax.googleapis.com": "Google Hosted Libraries",
    "fonts.googleapis.com": "Google Fonts",
    "fonts.gstatic.com": "Google Fonts",
    "esm.sh": "esm.sh",
    "cdn.skypack.dev": "Skypack",
}

_EDGE_CDNS = {
    "Akamai Edge Delivery": "Akamai",
    "Cloudflare Edge": "Cloudflare",
    "Amazon CloudFront": "Amazon CloudFront",
    "Azure Front Door": "Azure Front Door",
    "Vercel": "Vercel",
    "Imperva (Incapsula) Edge": "Imperva",
}

_CACHE_HEADERS = {
    "Akamai": "akamai-cache-status",
    "Cloudflare": "cf-cache-status",
    "Amazon CloudFront": "x-cache",
    "Azure Front Door": "x-cache",
    "Vercel": "x-vercel-cache",
}


def _host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower().removeprefix("www.")
    except ValueError:
        return ""


def _display_url(url: str) -> str:
    try:
        parts = urlsplit(url)
        return f"{parts.scheme}://{parts.netloc}{parts.path or '/'}"
    except ValueError:
        return url[:200]


def detect_serving(final_url: str, target_url: str, fields: list[dict],
                   responses: list[dict] | None = None, tls: dict | None = None) -> dict:
    """Return bounded, explainable delivery and application findings."""
    hosts = {_host(final_url), _host(target_url)} - {""}
    rows = [row for row in fields if _host(str(row.get("response_url") or "")) in hosts]
    rows.sort(key=lambda row: (str(row.get("response_url") or "") != final_url,
                               row.get("response_index") or 0, row.get("field_index") or 0))
    headers: dict[str, list[dict]] = {}
    urls: set[str] = set()
    for row in rows:
        name = str(row.get("name") or "").lower()
        headers.setdefault(name, []).append(row)
        urls.add(str(row.get("response_url") or ""))

    findings: list[dict] = []

    def evidence(names: tuple[str, ...], check=None) -> list[dict]:
        selected = []
        for name in names:
            for row in headers.get(name, []):
                value = str(row.get("value") or "")
                if check and not check(name, value):
                    continue
                selected.append({"header": name, "value": value[:160],
                                 "response_url": _display_url(str(row.get("response_url") or "")),
                                 "status_code": row.get("status_code"),
                                 "resource_type": row.get("resource_type")})
                break
        return selected[:4]

    def add(name: str, category: str, confidence: str, matches: list[dict], explanation: str) -> None:
        if matches:
            scope = "Main page" if any(item["response_url"] == _display_url(final_url)
                                       for item in matches) else "Navigation response" if any(
                                           item["resource_type"] == "document" for item in matches
                                       ) else "First-party resource"
            findings.append({"name": name, "category": category, "confidence": confidence,
                             "scope": scope, "evidence": matches, "explanation": explanation})

    add("Akamai Edge Delivery", "delivery", "high",
        evidence(("akamai-cache-status", "akamai-grn", "x-akamai-transformed", "server"),
                 lambda name, value: name != "server" or value.lower().strip() == "akamaighost"),
        "Akamai cache and request headers identify delivery through Akamai.")
    add("Cloudflare Edge", "delivery", "high",
        evidence(("cf-ray", "server"),
                 lambda name, value: name != "server" or value.lower().strip() == "cloudflare"),
        "Cloudflare response identifiers show traffic through its edge.")
    add("Amazon CloudFront", "delivery", "high", evidence(("x-amz-cf-id",)),
        "CloudFront response identifier shows delivery through its edge.")
    add("Vercel", "delivery", "high", evidence(("x-vercel-id",)),
        "Vercel response identifier shows delivery through its edge.")
    add("Azure Front Door", "delivery", "high", evidence(("x-azure-ref",)),
        "Azure Front Door reference identifies its edge.")

    # Keep only first-party evidence. Cookie *names* are useful identifiers; values
    # may contain session secrets and must never enter derived findings.
    imperva_matches: list[dict] = []
    imperva_signals: set[str] = set()

    def imperva_match(signal: str, label: str, value: str, row: dict | None = None) -> None:
        imperva_signals.add(signal)
        imperva_matches.append({
            "header": label, "value": value[:160],
            "response_url": _display_url(str(row.get("response_url") or "")) if row else _display_url(final_url),
            "status_code": row.get("status_code") if row else None,
            "resource_type": row.get("resource_type") if row else "document",
        })

    for name in ("x-cdn", "x-iinfo"):
        row = next((row for row in headers.get(name, []) if
                    (name == "x-iinfo" and str(row.get("value") or "").strip()) or
                    (name == "x-cdn" and re.search(r"\b(?:imperva|incapsula)\b", str(row.get("value") or ""), re.I))), None)
        if row:
            imperva_match(name, name, str(row.get("value") or ""), row)
    cookie_names: set[str] = set()
    for row in headers.get("set-cookie", []):
        cookie_name = str(row.get("value") or "").split("=", 1)[0].strip()
        signal = next((prefix for prefix, pattern in (
            ("visid_incap", r"visid_incap_\d+"),
            ("incap_ses", r"incap_ses_\d+_\d+"),
            ("nlbi", r"nlbi_\d+(?:_\d+)?"),
        ) if re.fullmatch(pattern, cookie_name, re.I)), None)
        if signal and signal not in cookie_names:
            cookie_names.add(signal)
            imperva_match(signal, "Set-Cookie name", cookie_name, row)
    first_party_responses = [row for row in responses or [] if
                             _host(str(row.get("response_url") or row.get("url") or "")) in hosts]
    first_party_responses.extend({"response_url": url, "resource_type": "resource"} for url in urls)
    for row in first_party_responses:
        url = str(row.get("response_url") or row.get("url") or "")
        if urlsplit(url).path.lower().startswith("/_incapsula_resource"):
            imperva_match("incapsula_path", "response path", urlsplit(url).path, row)
            break

    # The TLS probe verifies both chain and requested hostname. A certificate
    # signal is only attributed to the final site when that check succeeded.
    cert = (tls or {}).get("certificate") or {}
    final_host = (urlsplit(final_url).hostname or "").lower().rstrip(".")
    probe_host = str((tls or {}).get("probe_host") or "").lower().rstrip(".")
    if (tls or {}).get("certificate_trusted") is True and final_host and probe_host == final_host:
        subject = cert.get("subject") or []
        common_names = [str(pair[1]).lower().rstrip(".") for rdn in subject for pair in rdn
                        if len(pair) == 2 and str(pair[0]).lower() == "commonname"]
        vendor_names = {"imperva.com", "incapsula.com"}
        for common_name in common_names:
            if common_name in vendor_names:
                imperva_match("tls_subject", "TLS certificate subject CN", common_name)
                break
        for san in cert.get("dns_sans") or []:
            if str(san).lower().rstrip(".") in vendor_names:
                imperva_match("tls_san", "TLS certificate DNS SAN", str(san))
                break

    strong = {"x-cdn", "x-iinfo", "visid_incap", "incap_ses", "incapsula_path", "tls_subject"}
    if imperva_signals & strong or ("tls_san" in imperva_signals and len(imperva_signals) > 1):
        high = bool(imperva_signals & {"x-cdn", "tls_subject"}) or len(imperva_signals & strong) >= 2
        add("Imperva (Incapsula) Edge", "delivery", "high" if high else "medium",
            imperva_matches[:9],
            "First-party response, cookie, resource-path, or verified certificate signals identify Imperva/Incapsula delivery. The observed signals do not establish which security policies are enabled.")

    vhost = evidence(("x-vhost", "x-dispatcher"))
    aem_urls = sorted(url for url in urls if "/etc.clientlibs/" in urlsplit(url).path.lower()
                      or "/libs/granite/" in urlsplit(url).path.lower())
    if vhost and (headers.get("x-dispatcher") or aem_urls):
        add("Adobe Experience Manager / Dispatcher", "application", "high" if aem_urls else "medium",
            vhost,
            "X-Vhost/X-Dispatcher identifies a publish routing tier; first-party AEM client-library paths strengthen the attribution."
            if aem_urls else "X-Dispatcher is an AEM Dispatcher routing breadcrumb; confirm against other site evidence.")
        if aem_urls:
            findings[-1]["supporting_url"] = _display_url(aem_urls[0])
    elif vhost:
        add("Virtual host routing", "routing", "low", vhost,
            "X-Vhost identifies a configured route but does not identify the application by itself.")

    cdn_findings: list[dict] = []
    site_host = _host(final_url) or _host(target_url)
    for finding in findings:
        provider = _EDGE_CDNS.get(finding["name"])
        if not provider:
            continue
        cache_header = _CACHE_HEADERS.get(provider)
        cache_row = next((row for row in rows if cache_header and str(row.get("name") or "").lower() == cache_header
                          and _display_url(str(row.get("response_url") or "")) == _display_url(final_url)), None)
        cache_status = str(cache_row.get("value") or "")[:80] if cache_row else None
        cdn_findings.append({
            "name": provider, "scope": "Site edge", "host": site_host,
            "confidence": finding["confidence"], "request_count": None,
            "cache_status": cache_status,
            "evidence": finding["evidence"] + ([{
                "header": cache_header, "value": cache_status,
                "response_url": _display_url(final_url),
                "status_code": cache_row.get("status_code"),
                "resource_type": cache_row.get("resource_type"),
            }] if cache_row else []),
        })

    assets: dict[tuple[str, str], dict] = {}
    for response in responses or []:
        url = str(response.get("response_url") or response.get("url") or "")
        try:
            host = (urlsplit(url).hostname or "").lower().rstrip(".")
        except ValueError:
            continue
        if not host or _host(url) in hosts:
            continue
        provider = _ASSET_CDNS.get(host)
        if not provider:
            continue
        item = assets.setdefault((provider, host), {
            "name": provider, "scope": "External asset CDN", "host": host,
            "confidence": "high", "request_count": 0,
            "cache_status": None, "evidence": [],
        })
        item["request_count"] += 1
        if len(item["evidence"]) < 3 and not any(
                entry["response_url"] == _display_url(url) for entry in item["evidence"]):
            item["evidence"].append({
                "response_url": _display_url(url),
                "resource_type": response.get("resource_type"),
                "status_code": response.get("status_code"),
            })
    cdn_findings.extend(sorted(assets.values(), key=lambda item: (item["name"], item["host"])))

    return {"version": VERSION, "findings": findings,
            "cdn_findings": cdn_findings,
            "first_party_header_count": len(rows)}
