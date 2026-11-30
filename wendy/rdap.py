"""Domain registration lookup using registry and Cloudflare Registrar RDAP."""

from __future__ import annotations

import ipaddress
import json
import re
import threading
import time
from datetime import datetime, timezone
from urllib.error import HTTPError
from urllib.parse import quote, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .network import public_addresses

BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
CLOUDFLARE_RDAP_BASE = "https://rdap.cloudflare.com/rdap/v1"
MAX_JSON_BYTES = 2 * 1024 * 1024
RESULT_VERSION = 5
CONTACT_ROLES = {"registrant": "registrant", "administrative": "administrative",
                 "admin": "administrative", "technical": "technical", "tech": "technical",
                 "billing": "billing"}
_BOOTSTRAP: dict | None = None
_BOOTSTRAP_AT = 0.0
_BOOTSTRAP_LOCK = threading.Lock()


class NoRdapService(LookupError):
    """IANA has not published an RDAP endpoint for this TLD."""


def nameserver_products(nameservers: list[str]) -> list[str]:
    """Identify DNS products only from recognizable delegated nameserver hostnames."""
    products = set()
    for value in nameservers:
        name = str(value).lower().rstrip(".")
        if re.fullmatch(r"[a-z0-9-]+\.ns\.cloudflare\.com", name):
            products.add("Cloudflare DNS")
        elif re.fullmatch(r"[a-z0-9-]+\.foundationdns\.(?:com|net|org)", name):
            products.add("Cloudflare Foundation DNS")
        elif re.fullmatch(r"[a-z0-9-]+\.secondary\.cloudflare\.com", name):
            products.add("Cloudflare Secondary DNS")
        elif re.fullmatch(r"ns-\d+\.awsdns-\d+\.(?:com|net|org|co\.uk)", name):
            products.add("Amazon Route 53")
        elif re.fullmatch(r"ns-cloud-[a-z]\d+\.googledomains\.com", name):
            products.add("Google Cloud DNS")
        elif re.fullmatch(r"ns\d+-\d+\.azure-dns\.(?:com|net|org|info)", name):
            products.add("Azure DNS")
        elif re.fullmatch(r"ns\d+\.domaincontrol\.com", name):
            products.add("GoDaddy DNS")
        elif re.fullmatch(r"a\d+-\d+\.akam\.net", name):
            products.add("Akamai Edge DNS")
        elif re.fullmatch(r"dns\d+\.p\d+\.nsone\.net", name):
            products.add("IBM NS1 Connect")
    return sorted(products)


def normalize_domain(value: str) -> str | None:
    """Accept public DNS names only; registration queries never target IPs or onion hosts."""
    if not isinstance(value, str):
        return None
    try:
        name = value.strip().rstrip(".").encode("idna").decode("ascii").lower()
    except (UnicodeError, ValueError):
        return None
    try:
        ipaddress.ip_address(name)
    except ValueError:
        pass
    else:
        return None
    if len(name) > 253 or "." not in name or name.endswith(".onion"):
        return None
    if any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
           for label in name.split(".")):
        return None
    return name


def _validate_url(url: str) -> None:
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname or parts.username or parts.password or parts.port not in (None, 443):
        raise ValueError("RDAP service must be a public HTTPS endpoint")
    public_addresses(parts.hostname)


class _PublicRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, msg, headers, newurl):
        _validate_url(newurl)
        return super().redirect_request(request, fp, code, msg, headers, newurl)


def _fetch_json(url: str) -> dict:
    _validate_url(url)
    request = Request(url, headers={"User-Agent": "Wendy/0.1", "Accept": "application/rdap+json, application/json"})
    with build_opener(_PublicRedirect()).open(request, timeout=12) as response:
        body = response.read(MAX_JSON_BYTES + 1)
    if len(body) > MAX_JSON_BYTES:
        raise ValueError("RDAP response exceeds the 2 MiB limit")
    data = json.loads(body)
    if not isinstance(data, dict):
        raise ValueError("Invalid RDAP JSON response")
    return data


def _bootstrap() -> dict:
    global _BOOTSTRAP, _BOOTSTRAP_AT
    with _BOOTSTRAP_LOCK:
        if _BOOTSTRAP is None or time.monotonic() - _BOOTSTRAP_AT > 86400:
            data = _fetch_json(BOOTSTRAP_URL)
            if not isinstance(data.get("services"), list):
                raise ValueError("Invalid IANA RDAP bootstrap response")
            _BOOTSTRAP, _BOOTSTRAP_AT = data, time.monotonic()
        return _BOOTSTRAP


def _vcard(entity: dict) -> dict[str, str]:
    card = entity.get("vcardArray") or []
    fields = card[1] if len(card) > 1 and isinstance(card[1], list) else []
    values: dict[str, str] = {}
    for field in fields:
        if not isinstance(field, list) or len(field) < 4:
            continue
        name, value = field[0], field[3]
        if name in {"fn", "org", "email", "tel"}:
            if isinstance(value, list):
                value = ", ".join(str(part) for part in value if part)
            if isinstance(value, str) and value.strip():
                values.setdefault(name, value.strip()[:500])
        if name == "adr":
            parts = value if isinstance(value, list) else [value]
            address = ", ".join(str(part).strip() for part in parts if part and str(part).strip())
            if address:
                values.setdefault("address", address[:1000])
    return values


def _contacts(entities: list[dict]) -> dict[str, dict[str, str]]:
    contacts: dict[str, dict[str, str]] = {}
    for entity in entities:
        if not isinstance(entity, dict):
            continue
        card = _vcard(entity)
        if not card:
            continue
        for role in entity.get("roles") or []:
            normalized = CONTACT_ROLES.get(str(role).lower())
            if normalized:
                contacts.setdefault(normalized, {}).update(card)
    return contacts


def _registrar(entities: list[dict]) -> tuple[str | None, str | None]:
    for entity in entities:
        if "registrar" not in entity.get("roles", []):
            continue
        name = _vcard(entity).get("fn") or entity.get("handle")
        identifier = next((str(item.get("identifier")) for item in entity.get("publicIds", [])
                           if "IANA" in str(item.get("type", "")).upper()), None)
        return name, identifier
    return None, None


def _parse(query_domain: str, url: str, data: dict) -> dict:
    if data.get("objectClassName") != "domain":
        raise ValueError("RDAP service did not return a domain record")
    entities = data.get("entities") or []
    registrar, registrar_id = _registrar(entities)
    contacts = _contacts(entities)
    events = [{"action": item.get("eventAction"), "date": item.get("eventDate")}
              for item in data.get("events", []) if item.get("eventAction") and item.get("eventDate")]
    dates = {item["action"]: item["date"] for item in events}
    nameservers = sorted({item.get("ldhName", "").lower().rstrip(".") for item in data.get("nameservers", [])
                          if item.get("ldhName")})
    secure = data.get("secureDNS") or {}
    return {"version": RESULT_VERSION, "queried_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "query_domain": query_domain, "domain": str(data.get("ldhName") or query_domain).lower(),
            "source_url": url, "source": "Registry", "handle": data.get("handle"), "registrar": registrar,
            "registrar_iana_id": registrar_id, "registrant": contacts.get("registrant", {}),
            "contacts": contacts, "nameserver_products": nameserver_products(nameservers),
            "created_at": dates.get("registration"), "updated_at": dates.get("last changed"),
            "expires_at": dates.get("expiration"), "events": events,
            "statuses": list(data.get("status") or []), "nameservers": nameservers,
            "dnssec": secure.get("delegationSigned"), "raw": data}


def _is_cloudflare_registered(record: dict) -> bool:
    """Cloudflare DNS or CDN alone does not imply Cloudflare Registrar ownership."""
    registrar_id = record.get("registrar_iana_id")
    if registrar_id:
        return registrar_id == "1910"
    if str(record.get("registrar") or "").strip().casefold() in {"cloudflare, inc.", "cloudflare inc."}:
        return True
    for link in record.get("raw", {}).get("links") or []:
        if not isinstance(link, dict) or link.get("rel") != "related":
            continue
        parts = urlsplit(str(link.get("href") or ""))
        if parts.scheme == "https" and parts.hostname == "rdap.cloudflare.com":
            return True
    return False


def _cloudflare_record(query_domain: str, registry_record: dict) -> dict:
    registered = registry_record["domain"]
    url = CLOUDFLARE_RDAP_BASE + "/domain/" + quote(registered, safe="")
    data = _fetch_json(url)
    if normalize_domain(data.get("ldhName")) != registered:
        raise ValueError("Cloudflare RDAP returned a different domain")
    result = _parse(query_domain, url, data)
    result["source"] = "Cloudflare Registrar"
    result["registry_source_url"] = registry_record["source_url"]
    result["registry_raw"] = registry_record["raw"]
    return result


def lookup(domain: str) -> dict:
    """Find the registered domain, stripping subdomains only after an RDAP 404."""
    name = normalize_domain(domain)
    if not name:
        raise ValueError("WHOIS lookup requires a public domain name")
    tld = name.rsplit(".", 1)[-1]
    bases = next((urls for labels, urls in _bootstrap()["services"] if tld in labels), None)
    if not bases:
        raise NoRdapService(f"No RDAP service is published for .{tld}")
    labels = name.split(".")
    failures = []
    for index in range(len(labels) - 1):
        candidate = ".".join(labels[index:])
        for base in bases[:3]:
            url = base.rstrip("/") + "/domain/" + quote(candidate, safe="")
            try:
                data = _fetch_json(url)
            except HTTPError as exc:
                if exc.code in {400, 404}:
                    continue
                failures.append(f"{exc.code} from registry service")
                continue
            except (OSError, ValueError, json.JSONDecodeError) as exc:
                failures.append(str(exc).splitlines()[0][:200])
                continue
            registry_record = _parse(name, url, data)
            if _is_cloudflare_registered(registry_record):
                try:
                    return _cloudflare_record(name, registry_record)
                except (OSError, ValueError, TypeError):
                    registry_record["cloudflare_rdap_status"] = "unavailable"
            return registry_record
    if failures:
        raise RuntimeError("RDAP lookup failed: " + failures[-1])
    raise LookupError("No registration record was returned for the submitted domain")
