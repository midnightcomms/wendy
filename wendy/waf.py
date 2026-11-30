"""Passive WAF and bot-protection signals from first-party HTTP responses."""

from __future__ import annotations

import re
from urllib.parse import urlsplit


VERSION = "waf3"

_DNS_EDGE_PROVIDERS = (
    (re.compile(r"\bcloudflare\b", re.I), "Cloudflare"),
    (re.compile(r"\bakamai\b", re.I), "Akamai"),
    (re.compile(r"\bfastly\b", re.I), "Fastly"),
    (re.compile(r"\b(?:imperva|incapsula)\b", re.I), "Imperva"),
    (re.compile(r"\bsucuri\b", re.I), "Sucuri"),
)


def infer_dns_waf_coverage(final_url: str, target_url: str, dns_records: list[dict],
                           ip_intel: list[dict]) -> list[dict]:
    """Flag WAF-capable edge networks on the site's A records, not WAF enablement."""
    host = (urlsplit(final_url or target_url).hostname or "").lower().rstrip(".")
    snapshot = next((item for item in dns_records
                     if item.get("domain", "").lower() == host and item.get("status") == "completed"), None)
    if not snapshot:
        return []
    by_ip = {item.get("ip"): item for item in ip_intel if item.get("status") == "completed"}
    grouped: dict[str, dict] = {}
    for record in snapshot.get("records", {}).get("A", []):
        ip = record.get("value")
        intel = by_ip.get(ip)
        if not intel:
            continue
        organization = str(intel.get("org") or "")
        provider = next((name for pattern, name in _DNS_EDGE_PROVIDERS
                         if pattern.search(organization)), None)
        if not provider:
            continue
        item = grouped.setdefault(provider, {"provider": provider, "domain": host,
                                             "basis": "DNS A record and IP allocation organization",
                                             "dns_queried_at": snapshot.get("queried_at") or snapshot.get("fetched_at"),
                                             "addresses": []})
        item["addresses"].append({"ip": ip, "asn": intel.get("asn"),
                                  "organization": organization,
                                  "ip_fetched_at": intel.get("fetched_at")})
    for item in grouped.values():
        item["addresses"].sort(key=lambda address: address["ip"])
    return sorted(grouped.values(), key=lambda item: item["provider"])


def _site_host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower().removeprefix("www.")
    except ValueError:
        return ""


def _display_url(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}{parts.path or '/'}"


def detect_waf(final_url: str, target_url: str, fields: list[dict],
               bodies: list[dict] | None = None, cookies: list[dict] | None = None) -> dict:
    """Classify passive first-party evidence; absence is not proof of no WAF."""
    hosts = {_site_host(final_url), _site_host(target_url)} - {""}
    matches: dict[str, dict] = {}
    edges: dict[str, dict] = {}
    observed_fields = 0

    def evidence(row: dict, signal: str) -> dict:
        return {"signal": signal, "response_url": _display_url(row["response_url"]),
                "status_code": row.get("status_code")}

    def add(provider: str, kind: str, confidence: str, row: dict, signal: str) -> None:
        item = matches.setdefault(provider, {"name": provider, "kind": kind,
                                             "confidence": confidence, "evidence": []})
        if confidence == "high":
            item["confidence"] = "high"
        if not any(entry["signal"] == signal for entry in item["evidence"]):
            item["evidence"].append(evidence(row, signal))

    def edge(provider: str, row: dict, signal: str) -> None:
        if provider == "Akamai" and signal.startswith("X-Akamai-Transformed"):
            edges[provider] = evidence(row, signal)
        else:
            edges.setdefault(provider, evidence(row, signal))

    def cookie_signal(cookie: str, row: dict, source: str) -> None:
        if cookie == "__cf_bm":
            add("Cloudflare", "bot protection", "high", row, f"Cloudflare __cf_bm {source}")
        elif cookie == "cf_clearance":
            add("Cloudflare", "challenge clearance", "medium", row, f"Cloudflare cf_clearance {source}")
        elif cookie == "aws-waf-token":
            add("AWS WAF", "WAF token", "high", row, f"AWS WAF token {source}")
        elif cookie == "datadome":
            add("DataDome", "bot protection", "high", row, f"DataDome {source}")
        elif cookie == "bm_sv":
            add("Akamai Bot Manager", "bot protection", "medium", row, f"Akamai bm_sv {source}")
        elif re.fullmatch(r"ts[0-9a-f]{8,}", cookie):
            add("F5 Advanced WAF", "website firewall", "medium", row, f"F5 TS* {source}")

    for row in fields:
        response_url = row.get("response_url") or ""
        if _site_host(response_url) not in hosts:
            continue
        observed_fields += 1
        name = str(row.get("name") or "").lower()
        value = str(row.get("value") or "")
        lowered = value.lower()
        if name == "cf-mitigated" and lowered.strip() == "challenge":
            add("Cloudflare", "WAF challenge", "high", row, "cf-mitigated: challenge")
        elif name == "x-amzn-waf-action" and lowered.strip() in {"challenge", "captcha"}:
            add("AWS WAF", "WAF challenge", "high", row, f"x-amzn-waf-action: {lowered.strip()}")
        elif name in {"x-sucuri-id", "x-sucuri-cache"}:
            add("Sucuri", "website firewall", "high", row, f"{name} response header")
        elif name == "server" and "sucuri/website firewall" in lowered:
            add("Sucuri", "website firewall", "high", row, "Server: Sucuri/Website Firewall")
        elif name == "x-datadome" and lowered.strip() == "protected":
            add("DataDome", "bot protection", "high", row, "X-DataDome: protected")
        elif name == "x-datadome-protection" and lowered.strip() in {"enabled", "sampled"}:
            add("DataDome", "bot protection", "high", row,
                f"X-DataDome-protection: {lowered.strip()}")
        elif name == "set-cookie" and "=" in value:
            cookie = value.split("=", 1)[0].strip().lower()
            cookie_signal(cookie, row, "response cookie")

        if name == "cf-ray" or (name == "server" and lowered.strip() == "cloudflare"):
            edge("Cloudflare", row, "Cloudflare edge response header")
        elif name == "x-akamai-transformed":
            edge("Akamai", row, "X-Akamai-Transformed (Front-End Optimization) response header")
        elif name == "akamai-cache-status" or (name == "server-timing" and re.search(r"(?:^|,)\s*ak_p\s*;", lowered)):
            edge("Akamai", row, "Akamai edge response header")
        elif name == "x-amz-cf-id":
            edge("Amazon CloudFront", row, "CloudFront edge response header")
        elif name == "x-vercel-id":
            edge("Vercel", row, "Vercel edge response header")
        elif name == "x-azure-ref":
            edge("Azure Front Door", row, "Azure Front Door edge response header")

    for cookie in cookies or []:
        domain = str(cookie.get("domain") or "").lstrip(".")
        if _site_host(f"https://{domain}/") not in hosts:
            continue
        observed_fields += 1
        cookie_signal(str(cookie.get("name") or "").lower(),
                      {"response_url": f"https://{domain}/", "status_code": None},
                      "browser cookie")

    azure_references = {row["response_index"]: str(row.get("value") or "").strip().lower()
                        for row in fields if str(row.get("name") or "").lower() == "x-azure-ref"
                        and row.get("response_index") is not None
                        and _site_host(row.get("response_url") or "") in hosts}
    for row in bodies or []:
        if _site_host(row.get("response_url") or "") not in hosts:
            continue
        observed_fields += 1
        body = str(row.get("body") or "").lower()
        reference = azure_references.get(row.get("response_index"))
        if row.get("status_code") == 403 and reference and len(reference) >= 8 \
                and "the request is blocked." in body and reference in body:
            add("Azure Front Door WAF", "website firewall", "high", row,
                "Azure Front Door default WAF block page (403 + matching reference)")
        elif row.get("status_code") == 403 and "sucuri" in body and "access denied" in body:
            add("Sucuri", "website firewall", "medium", row,
                "Sucuri Access Denied block page (403)")

    providers = sorted(matches.values(), key=lambda item: (item["confidence"] != "high", item["name"]))
    primary = providers[0] if providers else None
    edge_provider = next(iter(edges), None)
    return {
        "version": VERSION,
        "detected": bool(primary),
        "status": "detected" if primary else "not_observed" if observed_fields else "insufficient_evidence",
        "provider": primary["name"] if primary else None,
        "kind": primary["kind"] if primary else None,
        "confidence": primary["confidence"] if primary else None,
        "providers": providers,
        "evidence": [entry for item in providers for entry in item["evidence"]],
        "edge_provider": edge_provider,
        "edge_evidence": edges.get(edge_provider),
    }
