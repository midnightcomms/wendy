"""Bounded registry WHOIS fallback for domains without usable RDAP records."""

from __future__ import annotations

import re
import socket
import threading
import time
from datetime import datetime, timezone

from .network import public_addresses
from .rdap import RESULT_VERSION, nameserver_products, normalize_domain


IANA_SERVER = "whois.iana.org"
MAX_RESPONSE_BYTES = 256 * 1024
_REFERRALS: dict[str, tuple[str, float]] = {}
_REFERRAL_LOCK = threading.Lock()
_REDACTED = re.compile(r"^(?:redacted(?: for privacy)?|not disclosed|data protected|n/?a|-)$", re.I)


def _query(server: str, name: str) -> str:
    """Connect to a pinned public IP; never follow WHOIS response referrals."""
    if normalize_domain(server) != server or not re.fullmatch(r"[a-z0-9.-]{1,253}", server):
        raise ValueError("Invalid WHOIS server")
    if not re.fullmatch(r"[a-z0-9.-]{1,253}", name):
        raise ValueError("Invalid WHOIS query")
    last_error: OSError | None = None
    for address in public_addresses(server):
        try:
            with socket.create_connection((address, 43), timeout=6) as connection:
                connection.settimeout(6)
                connection.sendall((name + "\r\n").encode("ascii"))
                body = bytearray()
                while chunk := connection.recv(4096):
                    body.extend(chunk)
                    if len(body) > MAX_RESPONSE_BYTES:
                        raise ValueError("WHOIS response exceeds the 256 KiB limit")
            return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", body.decode("utf-8", "replace"))
        except OSError as exc:
            last_error = exc
    raise OSError(f"WHOIS connection failed: {last_error}")


def _registry_server(tld: str) -> str:
    with _REFERRAL_LOCK:
        cached = _REFERRALS.get(tld)
        if cached and time.monotonic() - cached[1] < 86400:
            return cached[0]
    response = _query(IANA_SERVER, tld)
    domain = re.search(r"(?im)^domain:\s*(\S+)\s*$", response)
    server = re.search(r"(?im)^whois:\s*(\S+)\s*$", response)
    if not domain or domain.group(1).lower() != tld:
        raise ValueError("IANA returned a different TLD")
    if not server:
        raise LookupError(f"WHOIS server is not published for .{tld}")
    hostname = server.group(1).lower().rstrip(".")
    if normalize_domain(hostname) != hostname:
        raise ValueError("IANA returned an invalid WHOIS server")
    with _REFERRAL_LOCK:
        _REFERRALS[tld] = (hostname, time.monotonic())
    return hostname


def _fields(response: str) -> dict[str, list[str]]:
    fields: dict[str, list[str]] = {}
    for line in response.splitlines():
        match = re.match(r"^\s*([A-Za-z][A-Za-z0-9 _-]{0,40}):\s*(.*?)\s*$", line)
        if not match or not match.group(2):
            continue
        key = re.sub(r"[^a-z0-9]", "", match.group(1).lower())
        fields.setdefault(key, []).append(match.group(2)[:1000])
    return fields


def _first(fields: dict[str, list[str]], *keys: str) -> str | None:
    for key in keys:
        for value in fields.get(key, []):
            if value.strip() and not _REDACTED.fullmatch(value.strip()):
                return value.strip()
    return None


def _contacts(fields: dict[str, list[str]]) -> dict[str, dict[str, str]]:
    result = {}
    for role, prefixes in (("registrant", ("registrant",)),
                           ("administrative", ("admin", "administrative")),
                           ("technical", ("tech", "technical")),
                           ("billing", ("billing", "bill"))):
        def value(*suffixes: str) -> str | None:
            return _first(fields, *(prefix + suffix for prefix in prefixes for suffix in suffixes))
        contact = {key: item for key, item in (("fn", value("name")),
                   ("org", value("organization", "org")), ("email", value("email")),
                   ("tel", value("phone"))) if item}
        address = [value("street"), value("city"), value("state", "stateprovince"),
                   value("postalcode", "zipcode"), value("country")]
        if any(address):
            contact["address"] = ", ".join(part for part in address if part)
        if contact:
            result[role] = contact
    return result


def _parse(query_domain: str, candidate: str, server: str, response: str) -> dict | None:
    # WHOIS terms often mention rate limits even in ordinary no-match responses.
    if any(re.match(r"(?i)^\s*(?:error:\s*)?(?:rate limit|quota exceeded|too many quer|query limit|you have exceeded your query limit)", line)
           for line in response.splitlines()[:4]):
        raise RuntimeError("WHOIS server rate limited this lookup")
    fields = _fields(response)
    reported = _first(fields, "domainname", "domain")
    if normalize_domain(reported) != candidate:
        return None
    nameservers = sorted({host for key in ("nameserver", "nameservers", "nserver")
                          for entry in fields.get(key, [])
                          if (host := normalize_domain(entry.split()[0].strip(",;")))})
    contacts = _contacts(fields)
    dnssec = _first(fields, "dnssec")
    return {"version": RESULT_VERSION, "queried_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "query_domain": query_domain, "domain": candidate, "source": "Registry WHOIS",
            "source_server": server, "handle": _first(fields, "registrydomainid", "domainid"),
            "registrar": _first(fields, "registrar", "registrarname"),
            "registrar_iana_id": _first(fields, "registrarianaid"),
            "created_at": _first(fields, "creationdate", "created", "registrationdate", "registered"),
            "updated_at": _first(fields, "updateddate", "lastupdated", "changed", "modified"),
            "expires_at": _first(fields, "registryexpirydate", "registrarexpirationdate", "expirationdate",
                                 "expirydate", "expires", "paidtill"),
            "statuses": sorted({entry.split()[0] for key in ("domainstatus", "status")
                                for entry in fields.get(key, []) if entry}),
            "nameservers": nameservers, "nameserver_products": nameserver_products(nameservers),
            "dnssec": (True if dnssec and dnssec.lower() in {"signeddelegation", "signed", "yes"}
                       else False if dnssec and dnssec.lower() in {"unsigned", "no", "not signed"}
                       else None),
            "registrant": contacts.get("registrant", {}), "contacts": contacts,
            "events": [], "raw": response}


def lookup(domain: str) -> dict:
    name = normalize_domain(domain)
    if not name:
        raise ValueError("WHOIS lookup requires a public domain name")
    server = _registry_server(name.rsplit(".", 1)[-1])
    labels = name.split(".")
    # Always reach the likely registered suffix, even for deep hostnames.
    indexes = list(range(len(labels) - 1))
    if len(indexes) > 5:
        indexes = indexes[:2] + indexes[-3:]
    for index in indexes:
        candidate = ".".join(labels[index:])
        response = _query(server, candidate)
        record = _parse(name, candidate, server, response)
        if record:
            return record
    raise LookupError("WHOIS registration record was not returned for this domain")
