"""DNS A, TXT, and MX snapshots from the system and public resolvers."""

from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone


RECORD_TYPES = ("A", "TXT", "MX")
RESOLVERS = {"local": None, "cloudflare": "1.1.1.1", "google": "8.8.8.8",
             "opendns": "208.67.222.222"}


def verification_marker(value: str) -> str | None:
    """Return the marker name of a recognizable TXT verification string."""
    normalized = value.strip().lower()
    if re.fullmatch(r"ms=ms[0-9]+", normalized):
        return "MS"
    for marker in ("amazonses", "brevo-code"):
        if re.fullmatch(rf"{marker}:[^\s]+", normalized):
            return marker
    if re.fullmatch(r"zoom_verify_sk_[^\s]+", normalized):
        return "zoom_verify_sk"
    if re.fullmatch(r"mandrill_verify\.[^\s]+", normalized):
        return "mandrill_verify"
    match = re.fullmatch(r"([a-z][a-z0-9_-]{1,100})=([^\s]+)", normalized)
    if match:
        marker = match.group(1)
        if "verification" in marker or "verify" in marker or marker == "smartsheet-site-validation":
            return marker
    return None


def classify_record(kind: str, value: str) -> dict:
    """Identify documented DNS patterns without inferring an origin host."""
    normalized = value.strip().rstrip(".").lower()
    if kind == "MX":
        if value.strip() == ".":
            return {"service": "No inbound mail (null MX)", "providers": []}
        if normalized == "smtp.google.com" or re.fullmatch(r"(?:alt[1-4]\.)?aspmx\.l\.google\.com", normalized):
            return {"service": "Inbound mail", "providers": ["Google Workspace"]}
        if normalized.endswith(".mail.protection.outlook.com") or normalized.endswith(".mx.microsoft"):
            return {"service": "Inbound mail", "providers": ["Microsoft 365"]}
        if normalized in {"mail.protonmail.ch", "mailsec.protonmail.ch"}:
            return {"service": "Inbound mail", "providers": ["Proton Mail"]}
        if normalized in {"smtp.secureserver.net", "mailstore1.secureserver.net"}:
            return {"service": "Inbound mail", "providers": ["GoDaddy Professional Email"]}
        if normalized.endswith(".pphosted.com") or normalized.endswith(".ppe-hosted.com"):
            return {"service": "Inbound mail security gateway", "providers": ["Proofpoint"]}
        if re.fullmatch(r"mx[0-9]*\.zoho\.[a-z.]+", normalized):
            return {"service": "Inbound mail", "providers": ["Zoho Mail"]}
        if re.fullmatch(r"inbound-smtp\.[a-z0-9-]+\.amazonaws\.com", normalized):
            return {"service": "Inbound mail", "providers": ["Amazon SES"]}
        return {"service": "Inbound mail", "providers": []}
    if kind == "TXT":
        if normalized.startswith("v=spf1"):
            includes = set(re.findall(r"(?:^|\s)[+?~-]?include:([^\s]+)", normalized))
            providers = []
            for include, provider in (("_spf.google.com", "Google Workspace"),
                                      ("spf.protection.outlook.com", "Microsoft 365"),
                                      ("amazonses.com", "Amazon SES"),
                                      ("secureserver.net", "GoDaddy Professional Email"),
                                      ("_spf.protonmail.ch", "Proton Mail"),
                                      ("zohomail.com", "Zoho Mail")):
                if include in includes:
                    providers.append(provider)
            return {"service": "SPF sender authorization", "providers": providers}
        marker = verification_marker(value)
        if marker:
            providers = {"google-site-verification": ["Google"], "amazonses": ["Amazon SES"],
                         "MS": ["Microsoft"], "adobe-idp-site-verification": ["Adobe"],
                         "atlassian-domain-verification": ["Atlassian"],
                         "brevo-code": ["Brevo"]}
            return {"service": "Domain verification", "providers": providers.get(marker, []),
                    "verification_marker": marker}
        if normalized.startswith("v=dmarc1"):
            return {"service": "DMARC mail policy", "providers": []}
        if normalized.startswith("v=dkim1"):
            return {"service": "DKIM public key", "providers": []}
    return {"service": None, "providers": []}


def _lookup_one(domain: str, source: str) -> dict:
    """Query one resolver without silently falling back to another source."""
    import dns.exception
    import dns.resolver

    server = RESOLVERS[source]
    resolver = dns.resolver.Resolver(configure=server is None)
    if server:
        resolver.nameservers = [server]
    resolver.timeout = 2.0
    resolver.lifetime = 5.0
    records: dict[str, list[dict]] = {}
    errors: dict[str, str] = {}
    for kind in RECORD_TYPES:
        try:
            answer = resolver.resolve(domain, kind, search=False, raise_on_no_answer=False)
            ttl = answer.rrset.ttl if answer.rrset else None
            rows = []
            for record in answer:
                if kind == "A":
                    value = record.address
                    priority = None
                elif kind == "MX":
                    exchange = record.exchange.to_text()
                    value = "." if exchange == "." else exchange.rstrip(".")
                    priority = int(record.preference)
                else:
                    value = b"".join(record.strings).decode("utf-8", errors="replace")
                    priority = None
                rows.append({"value": value, "priority": priority, "ttl": ttl,
                             **classify_record(kind, value)})
            records[kind] = sorted(rows, key=lambda item: (item["priority"] if item["priority"] is not None else 0, item["value"]))
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            records[kind] = []
        except (dns.exception.DNSException, OSError) as exc:
            records[kind] = []
            errors[kind] = str(exc).splitlines()[0][:300]
    if len(errors) == len(RECORD_TYPES):
        raise RuntimeError("All DNS record lookups failed: " + "; ".join(f"{kind}: {error}" for kind, error in errors.items()))
    return {"status": "partial" if errors else "completed", "server": server or "system",
            "queried_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "records": records, "errors": errors}


def lookup(domain: str, existing: dict | None = None) -> dict:
    """Preserve completed snapshots and fill missing or failed resolver sources."""
    existing = existing or {}
    snapshots = existing.get("resolvers") or {}
    snapshots = {key: dict(value) for key, value in snapshots.items() if key in RESOLVERS and isinstance(value, dict)}
    if "local" not in snapshots and "records" in existing and existing.get("queried_at"):
        snapshots["local"] = {"status": "partial" if existing.get("errors") else "completed",
                              "server": "system", "queried_at": existing["queried_at"],
                              "records": existing["records"], "errors": existing.get("errors", {})}
    pending = [source for source in RESOLVERS if snapshots.get(source, {}).get("status") != "completed"]
    if pending:
        with ThreadPoolExecutor(max_workers=len(pending)) as pool:
            futures = {source: pool.submit(_lookup_one, domain, source) for source in pending}
            for source, future in futures.items():
                try:
                    snapshots[source] = future.result()
                except Exception as exc:
                    snapshots[source] = {"status": "failed", "server": RESOLVERS[source] or "system",
                                         "queried_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                                         "records": {kind: [] for kind in RECORD_TYPES}, "errors": {},
                                         "error": str(exc).splitlines()[0][:300]}
    local = snapshots["local"]
    return {"queried_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "records": local.get("records", {}), "errors": local.get("errors", {}),
            "resolvers": snapshots}
