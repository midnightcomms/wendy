"""Find scan targets in free-form text pasted into the New scan form."""

from __future__ import annotations

import ipaddress
import re
from bisect import bisect_right
from urllib.parse import urlsplit, urlunsplit


_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
_TLD = r"[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?"
_HOST = rf"(?:{_LABEL}\.)+{_TLD}"
_URL = re.compile(r"(?i)(?<![a-z0-9])https?://[^\s<>\"'`{}|\\^]+")
_BARE = re.compile(rf"(?i)(?<![a-z0-9_.-]){_HOST}(?::\d{{1,5}})?(?:/[^\s<>\"'`{{}}|\\^]*)?")
_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?::\d{1,5})?(?:/[^\s<>\"'`{}|\\^]*)?")
_FILE_SUFFIXES = {"7z", "apk", "bin", "css", "csv", "dll", "doc", "docx", "exe", "gif", "gz", "html",
                  "ico", "jar", "jpeg", "jpg", "js", "json", "log", "map", "md", "pdf", "php", "png",
                  "py", "rar", "sh", "svg", "tar", "txt", "wasm", "xml", "yaml", "yml", "zip"}
_TRAILING = ".,;:!?)]}>"
MAX_TARGETS = 100


def _public_shape(host: str) -> bool:
    if "." in host:
        return True
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _url_candidate(value: str) -> tuple[str, str] | None:
    value = value.rstrip(_TRAILING)
    try:
        parts = urlsplit(value)
        host = parts.hostname
        if parts.scheme.lower() not in {"http", "https"} or not host or not _public_shape(host):
            return None
        # Scan targets intentionally omit query strings and fragments.
        return urlunsplit((parts.scheme.lower(), parts.netloc, parts.path, "", "")), host.lower()
    except ValueError:
        return None


def extract_text_targets(text: str) -> list[str]:
    """Return ordered URL and domain candidates; prose is ignored."""
    candidates: list[tuple[int, str]] = []
    url_spans: list[tuple[int, int]] = []
    url_hosts: set[str] = set()
    for match in _URL.finditer(text):
        parsed = _url_candidate(match.group())
        if parsed:
            value, host = parsed
            candidates.append((match.start(), value))
            url_spans.append(match.span())
            url_hosts.add(host)
    span_starts = [start for start, _ in url_spans]
    for pattern in (_BARE, _IPV4):
        for match in pattern.finditer(text):
            previous = bisect_right(span_starts, match.start()) - 1
            if previous >= 0 and match.start() < url_spans[previous][1]:
                continue
            value = match.group().rstrip(_TRAILING).split("?", 1)[0].split("#", 1)[0]
            host = value.split("/", 1)[0].split(":", 1)[0].lower()
            if host in url_hosts:
                continue
            if pattern is _BARE and host.count(".") == 1 and host.rsplit(".", 1)[-1] in _FILE_SUFFIXES:
                continue
            if pattern is _IPV4:
                try:
                    ipaddress.IPv4Address(host)
                except ValueError:
                    continue
            candidates.append((match.start(), value))
    found: list[str] = []
    seen: set[str] = set()
    for _, value in sorted(candidates, key=lambda item: item[0]):
        key = value.lower() if "://" not in value else value
        if key not in seen:
            seen.add(key)
            found.append(value)
            if len(found) > MAX_TARGETS:
                break
    return found
