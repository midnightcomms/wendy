"""Google Safe Browsing v5 URL lookups for a scan's navigation chain."""

from __future__ import annotations

import ipaddress
import json
import re
from datetime import datetime, timedelta, timezone
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit, urlunsplit
from urllib.request import Request

from .provider_http import urlopen

from .network import valid_web_port


API_URL = "https://safebrowsing.googleapis.com/v5/urls:search"
MAX_URLS_PER_SCAN = 20
_DURATION = re.compile(r"^(\d+)(?:\.(\d{1,9}))?s$")
_MAX_RESPONSE_BYTES = 1_000_000
_THREAT_TYPES = {1: "MALWARE", 2: "SOCIAL_ENGINEERING", 3: "UNWANTED_SOFTWARE",
                 4: "POTENTIALLY_HARMFUL_APPLICATION"}


def threat_types(matches: list[dict]) -> list[str]:
    """Keep every threat type returned by Google, including future enum values."""
    return sorted({kind for match in matches if isinstance(match, dict)
                   for kind in match.get("threat_types", []) if isinstance(kind, str)
                   and kind and kind != "THREAT_TYPE_UNSPECIFIED"})


def classify_result(status: str, matches: list[dict]) -> str:
    """Use Google's threat types; supply a label only when none was returned."""
    if status == "no_match":
        return "Not found"
    if status == "matched":
        return ", ".join(threat_types(matches)) or "Unclassified"
    return status


def _varint(data: bytes, offset: int) -> tuple[int, int]:
    value = 0
    for shift in range(0, 70, 7):
        if offset >= len(data):
            break
        byte = data[offset]
        offset += 1
        value |= (byte & 0x7f) << shift
        if not byte & 0x80:
            return value, offset
    raise ValueError("Google Safe Browsing returned an invalid protobuf response")


def _fields(data: bytes):
    offset = 0
    while offset < len(data):
        tag, offset = _varint(data, offset)
        number, wire = tag >> 3, tag & 7
        if not number:
            raise ValueError("Google Safe Browsing returned an invalid protobuf response")
        if wire == 0:
            value, offset = _varint(data, offset)
        elif wire == 2:
            length, offset = _varint(data, offset)
            if length > len(data) - offset:
                raise ValueError("Google Safe Browsing returned an invalid protobuf response")
            value = data[offset:offset + length]
            offset += length
        elif wire in {1, 5}:
            length = 8 if wire == 1 else 4
            if length > len(data) - offset:
                raise ValueError("Google Safe Browsing returned an invalid protobuf response")
            value = data[offset:offset + length]
            offset += length
        else:
            raise ValueError("Google Safe Browsing returned an invalid protobuf response")
        yield number, wire, value


def _protobuf_response(raw: bytes) -> dict:
    """Decode the documented v5 SearchUrlsResponse fields used by Wendy."""
    threats = []
    duration = None
    for number, wire, value in _fields(raw):
        if number == 1 and wire == 2:
            url, kinds = None, []
            for field, field_wire, item in _fields(value):
                if field == 1 and field_wire == 2:
                    try:
                        url = item.decode("utf-8")
                    except UnicodeError as exc:
                        raise ValueError("Google Safe Browsing returned an invalid protobuf response") from exc
                elif field == 2 and field_wire == 0:
                    kinds.append(item)
                elif field == 2 and field_wire == 2:
                    offset = 0
                    while offset < len(item):
                        kind, offset = _varint(item, offset)
                        kinds.append(kind)
            if url:
                threats.append({"url": url, "threatTypes": [
                    _THREAT_TYPES.get(kind, f"UNKNOWN_THREAT_TYPE_{kind}") for kind in kinds if kind]})
        elif number == 2 and wire == 2:
            seconds, nanos = 0, 0
            for field, field_wire, item in _fields(value):
                if field == 1 and field_wire == 0:
                    seconds = item
                elif field == 2 and field_wire == 0:
                    nanos = item
            if seconds > 30 * 86400 or nanos >= 1_000_000_000:
                raise ValueError("Google Safe Browsing returned an invalid cache duration")
            duration = f"{seconds}.{nanos:09d}s" if nanos else f"{seconds}s"
    if duration is None:
        raise ValueError("Google Safe Browsing omitted a valid cache duration")
    return {"threats": threats, "cacheDuration": duration}


def lookup_url(value: str | None) -> str | None:
    """Retain the navigated scheme, host, and path; omit query and fragment."""
    if not isinstance(value, str) or len(value) > 2048 or any(ord(char) < 32 for char in value):
        return None
    try:
        parts = urlsplit(value)
        if parts.scheme not in {"http", "https"} or not parts.hostname or parts.username or parts.password:
            return None
        if parts.port is not None and not valid_web_port(parts.port):
            return None
        host = parts.hostname.encode("idna").decode("ascii").lower()
        if host in {"localhost", "localhost.localdomain"} or host.endswith(".local"):
            return None
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            if not address.is_global:
                return None
        authority = f"[{host}]" if ":" in host else host
        if parts.port:
            authority += f":{parts.port}"
        return urlunsplit((parts.scheme, authority, parts.path or "/", "", ""))
    except (ValueError, UnicodeError):
        return None


def navigation_urls(scan: dict) -> list[str]:
    """Check only submitted/attempted main-page URLs and observed redirect hops."""
    candidates = [scan.get("target")]
    for attempt in scan.get("target_attempts") or []:
        candidates.extend((attempt.get("url"), attempt.get("final_url")))
    candidates.extend(hop.get("url") for hop in scan.get("redirects") or [])
    candidates.append(scan.get("final_url"))
    return list(dict.fromkeys(filter(None, (lookup_url(value) for value in candidates))))[:MAX_URLS_PER_SCAN]


def check_url(url: str, api_key: str) -> dict:
    """Query one URL so returned host/path expressions belong to that lookup."""
    checked = lookup_url(url)
    if not checked or not api_key:
        raise ValueError("A valid public HTTP(S) URL and Safe Browsing API key are required")
    query = urlencode({"key": api_key, "urls": checked})
    request = Request(API_URL + "?" + query, headers={"User-Agent": "Wendy/0.1", "Accept": "application/x-protobuf"})
    try:
        with urlopen(request, timeout=10) as response:
            raw = response.read(_MAX_RESPONSE_BYTES + 1)
            if len(raw) > _MAX_RESPONSE_BYTES:
                raise ValueError("Google Safe Browsing response exceeded the size limit")
            content_type = (getattr(response, "headers", None) or {}).get("Content-Type", "").split(";", 1)[0].lower()
            payload = (_protobuf_response(raw) if content_type == "application/x-protobuf" or
                       (not content_type and not raw.lstrip().startswith(b"{")) else json.loads(raw))
    except HTTPError as exc:
        raise RuntimeError(f"Google Safe Browsing returned HTTP {exc.code}") from None
    except URLError:
        raise RuntimeError("Google Safe Browsing network request failed") from None
    if not isinstance(payload, dict) or not isinstance(payload.get("threats", []), list):
        raise ValueError("Google Safe Browsing returned an invalid response")
    duration = _DURATION.fullmatch(str(payload.get("cacheDuration") or ""))
    if not duration:
        raise ValueError("Google Safe Browsing omitted a valid cache duration")
    seconds = int(duration.group(1)) + int((duration.group(2) or "").ljust(9, "0")) / 1_000_000_000
    if seconds > 30 * 86400:
        raise ValueError("Google Safe Browsing returned an invalid cache duration")
    matches = []
    for item in payload.get("threats", []):
        if not isinstance(item, dict) or not isinstance(item.get("url"), str):
            raise ValueError("Google Safe Browsing returned an invalid threat entry")
        kinds = item.get("threatTypes", [])
        if not isinstance(kinds, list):
            raise ValueError("Google Safe Browsing returned an invalid threat entry")
        types = sorted({str(kind)[:80] for kind in kinds if isinstance(kind, str) and kind
                        and kind != "THREAT_TYPE_UNSPECIFIED"})
        matches.append({"expression": item["url"][:2048], "threat_types": types})
    observed = datetime.now(timezone.utc)
    return {"url": checked, "status": "matched" if matches else "no_match", "matches": matches,
            "checked_at": observed.isoformat(timespec="seconds"),
            "expires_at": (observed + timedelta(seconds=seconds)).isoformat(timespec="seconds"),
            "cache_duration": payload["cacheDuration"]}
