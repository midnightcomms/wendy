"""Versioned Wendy attention score for observed website security signals."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from urllib.parse import urlsplit


VERSION = "wr4"
ADVISORY_WEIGHTS = {"CRITICAL": 18, "HIGH": 12, "MEDIUM": 7, "LOW": 3}
ADVISORY_CAP = 60
PLATFORM_EXPOSURE_POINTS = 10
PLATFORM_EXPOSURES = (
    ("nemesiis_signal", "nemesiis-potential-exposure", "CVE-2026-142748",
     "IIS and classic ASP.NET observed"),
    ("iis2bleed_signal", "iis2bleed-potential-exposure", "CVE-2026-145705",
     "IIS or HTTP.sys with HTTP/2 or HTTP/3 observed"),
)


def _expired(not_after: str | None, assessed_at: str | None) -> bool:
    if not not_after or not assessed_at:
        return False
    try:
        expiry = parsedate_to_datetime(not_after)
        observed = datetime.fromisoformat(assessed_at.replace("Z", "+00:00"))
        if expiry.tzinfo is None:
            expiry = expiry.replace(tzinfo=timezone.utc)
        if observed.tzinfo is None:
            observed = observed.replace(tzinfo=timezone.utc)
        return expiry < observed
    except (TypeError, ValueError, OverflowError):
        return False


def score_scan(scan: dict, vulnerabilities: list[dict]) -> dict | None:
    """Score observed signals and distinguish potential exposure from version matches."""
    if scan.get("status") != "completed":
        return None

    seen: set[str] = set()
    advisory_raw = 0
    advisory_details: list[str] = []
    potential_count = 0
    for finding in vulnerabilities:
        if finding.get("match_status") != "package-version match":
            potential_count += 1
            continue
        identifier = str(finding.get("cve_id") or finding.get("vuln_id") or "").upper()
        if not identifier or identifier in seen:
            continue
        seen.add(identifier)
        severity = str(finding.get("severity") or "UNKNOWN").upper()
        points = ADVISORY_WEIGHTS.get(severity, 5)
        advisory_raw += points
        advisory_details.append(f"{identifier}: +{points} ({severity.lower()})")
    advisory_points = min(ADVISORY_CAP, advisory_raw)

    dast = scan.get("dast") or scan.get("dast_json") or {}
    dast_findings = (dast.get("findings") or []) if isinstance(dast, dict) else []
    platform_details: list[str] = []
    for timeline_flag, rule, cve_id, detail in PLATFORM_EXPOSURES:
        observed = bool(scan.get(timeline_flag)) or any(
            isinstance(item, dict) and item.get("rule") == rule and
            item.get("assessment") == "potential_exposure" for item in dast_findings)
        if observed and cve_id not in seen:
            platform_details.append(f"{cve_id}: +{PLATFORM_EXPOSURE_POINTS} ({detail}; patch status unknown)")
    platform_points = PLATFORM_EXPOSURE_POINTS * len(platform_details)

    tls = scan.get("tls") or {}
    tls_points = 0
    tls_details: list[str] = []
    version = str(tls.get("tls_version") or "")
    if version in {"SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"}:
        tls_points += 20
        tls_details.append(f"Older TLS ({version}): +20")
    cert = tls.get("certificate") or {}
    expired = _expired(cert.get("not_after"), scan.get("finished_at") or scan.get("created_at"))
    if tls.get("certificate_trusted") is False:
        tls_points += 20
        reason = str(tls.get("certificate_trust_reason") or "verification failed")[:120]
        tls_details.append(f"Certificate verification failed ({reason}): +20")
        if expired:
            tls_details.append("Certificate was also expired at scan time (included in verification failure)")
    elif expired:
        tls_points += 20
        tls_details.append("Certificate expired at scan time: +20")

    headers = {str(key).lower(): str(value) for key, value in (scan.get("headers") or {}).items()}
    header_points = 0
    header_details: list[str] = []
    final_url = scan.get("final_url") or scan.get("target") or ""
    scheme = urlsplit(final_url).scheme
    transport_points = 20 if scheme == "http" else 0
    transport_details = ["Final page uses HTTP: +20"] if transport_points else []
    transport_observed = f"Final page: {scheme.upper()}" if scheme in {"http", "https"} else "Final page transport unavailable"
    content_type = headers.get("content-type", "").split(";", 1)[0].strip().lower()
    is_html = content_type in {"text/html", "application/xhtml+xml"}
    if scheme == "https" and headers:
        hsts = headers.get("strict-transport-security", "")
        age = re.search(r"(?:^|;)\s*max-age\s*=\s*(\d+)", hsts, re.I)
        if not age or int(age.group(1)) == 0:
            header_points += 5
            header_details.append("No active HSTS: +5")
        csp = headers.get("content-security-policy", "")
        if is_html and not csp.strip():
            header_points += 5
            header_details.append("No enforced CSP: +5")
        if headers.get("x-content-type-options", "").strip().lower() != "nosniff":
            header_points += 2
            header_details.append("No nosniff header: +2")
        xfo = headers.get("x-frame-options", "").strip().lower()
        ancestors = re.search(r"(?:^|;)\s*frame-ancestors\s+([^;]+)", csp, re.I)
        restricted_ancestors = bool(ancestors and ancestors.group(1).strip() not in {"", "*"})
        if is_html and xfo not in {"deny", "sameorigin"} and not restricted_ancestors:
            header_points += 3
            header_details.append("No frame protection: +3")

    value = min(100, advisory_points + platform_points + tls_points + transport_points + header_points)
    level = 0 if value < 20 else 1 if value < 40 else 2 if value < 70 else 3
    labels = ("No scored findings" if value == 0 else "Low attention", "Review", "Prioritize", "Urgent review")
    notes = [
        "This score prioritizes observed signals; it does not estimate exploit likelihood or business impact.",
        "Advisory checks cover only identified package versions, not hidden server-side dependencies.",
    ]
    if potential_count:
        notes.append(f"{potential_count} potential advisory match(es) are shown in the report but excluded from this score.")
    if platform_points:
        notes.append("Platform exposure points mark observed signals, not confirmed unpatched servers.")
    lookup_errors = scan.get("lookup_errors") or []
    if lookup_errors:
        notes.append(f"{len(lookup_errors)} advisory lookup(s) failed or were incomplete; the score may omit findings.")
    if scheme == "https" and not headers:
        notes.append("Main-page response headers were unavailable; header checks were not scored.")
    if scheme == "https" and headers and not content_type:
        notes.append("Main-page Content-Type was unavailable; CSP and frame checks were not scored.")
    if scheme == "https" and not version:
        notes.append("TLS version was unavailable; that check was not scored.")
    if scheme == "https" and tls.get("certificate_trusted") is None and not expired:
        notes.append("Certificate trust was not verified; that check was not scored.")
    return {
        "version": VERSION,
        "score": value,
        "level": level,
        "label": labels[level],
        "advisory_matches": {"scored": len(seen), "potential": potential_count},
        "sections": [
            {"name": "Version-matched advisories", "points": advisory_points, "limit": ADVISORY_CAP,
             "details": advisory_details},
            {"name": "Potential platform exposure", "points": platform_points,
             "limit": PLATFORM_EXPOSURE_POINTS * len(PLATFORM_EXPOSURES),
             "details": platform_details},
            {"name": "TLS & certificate", "points": tls_points, "limit": 40,
             "details": tls_details},
            {"name": "HTTP transport", "points": transport_points, "limit": 20,
             "details": transport_details, "observed": transport_observed},
            {"name": "HTTPS headers", "points": header_points, "limit": 15,
             "details": header_details},
        ],
        "methodology": [
            "Each distinct version-matched advisory: critical +18, high +12, medium +7, low +3, unknown +5; capped at 60. Potential header matches add no points.",
            "Observed IIS and classic ASP.NET with potential NemesIIS exposure: +10; patch status remains unknown. Do not double count a version-matched CVE-2026-142748 advisory.",
            "Observed IIS or HTTP.sys with HTTP/2 or HTTP/3 and potential IIS2BLEED exposure: +10; patch status remains unknown. Do not double count a version-matched CVE-2026-145705 advisory.",
            "TLS older than 1.2: +20. Certificate verification failure or expiry: +20 total. Missing or unavailable TLS evidence adds no points.",
            "If the final page uses HTTP, add 20 points; HTTPS adds 0.",
            "For HTTPS with captured headers: no active HSTS +5, no nosniff +2. For HTML pages: no enforced CSP +5, no frame protection +3.",
            "Total capped at 100. A zero means no scored findings were observed, not that the site is secure.",
        ],
        "notes": notes,
    }
