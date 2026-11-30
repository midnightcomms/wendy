"""Offline, bounded URL and domain extraction from saved directory file bytes."""

from __future__ import annotations

import re
import time
from pathlib import Path
from urllib.parse import urlsplit


VERSION = 1
CHUNK_BYTES = 1024 * 1024
OVERLAP_BYTES = 8192
MAX_PER_TYPE_PER_FILE = 100
MAX_PER_TYPE_PER_SCAN = 20_000
MAX_SECONDS_PER_FILE = 30
_ASCII_URL = re.compile(rb"(?i)(?<![a-z0-9])https?://[^\x00-\x20<>\"'`{}|\\^]{1,2048}")
_ASCII_DOMAIN = re.compile(rb"(?i)(?<![a-z0-9_.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})(?![a-z0-9_.-])")
_UTF16_RUN = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")
_DOMAIN = re.compile(r"(?i)^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$")
_FILE_SUFFIXES = {"7z", "apk", "asp", "aspx", "bin", "bmp", "class", "css", "csv", "dll", "doc", "docx",
                  "exe", "gif", "gz", "htm", "html", "ico", "jar", "jpeg", "jpg", "js", "json", "log",
                  "map", "md", "pdf", "php", "png", "ps1", "py", "rar", "sh", "svg", "tar", "txt", "wasm",
                  "xml", "yaml", "yml", "zip"}


def _domain(value: str, *, from_url: bool = False) -> str | None:
    name = value.lower().rstrip(".")
    if len(name) > 253 or not _DOMAIN.fullmatch(name):
        return None
    if not from_url and name.count(".") == 1 and name.rsplit(".", 1)[-1] in _FILE_SUFFIXES:
        return None
    return name


def _url(raw: bytes) -> tuple[str, str | None] | None:
    value = raw.decode("ascii", "ignore").rstrip(".,;:!?)]}>")
    if len(value) > 2048:
        return None
    try:
        parts = urlsplit(value)
        if parts.scheme.lower() not in {"http", "https"} or not parts.hostname or parts.username or parts.password:
            return None
        if parts.port is not None and not 1 <= parts.port <= 65535:
            return None
        host = parts.hostname
    except ValueError:
        return None
    return value, _domain(host, from_url=True)


def extract_file(path: Path, *, domain_limit: int = MAX_PER_TYPE_PER_FILE,
                 url_limit: int = MAX_PER_TYPE_PER_FILE) -> dict:
    """Read the entire file as bytes; never resolve or visit extracted values."""
    if domain_limit <= 0 and url_limit <= 0:
        return {"version": VERSION, "status": "completed", "domains": [], "urls": [], "truncated": True}
    domains: dict[str, dict] = {}
    urls: dict[str, dict] = {}
    truncated = domain_limit <= 0 or url_limit <= 0
    started = time.monotonic()
    tail = b""
    position = 0

    def collect(data: bytes, base: int, encoding: str, *, final: bool) -> None:
        nonlocal truncated
        for match in _ASCII_URL.finditer(data):
            if not final and match.end() == len(data):
                continue
            parsed = _url(match.group())
            if not parsed:
                continue
            value, host = parsed
            offset = base + match.start() * (2 if encoding == "UTF-16LE" else 1)
            if value not in urls:
                if len(urls) < url_limit:
                    urls[value] = {"value": value, "offset": offset, "encoding": encoding}
                else:
                    truncated = True
            if host and host not in domains:
                if len(domains) < domain_limit:
                    domains[host] = {"value": host, "offset": offset, "encoding": encoding}
                else:
                    truncated = True
        for match in _ASCII_DOMAIN.finditer(data):
            if not final and match.end() == len(data):
                continue
            value = _domain(match.group().decode("ascii"))
            if value and value not in domains:
                if len(domains) < domain_limit:
                    domains[value] = {"value": value,
                                      "offset": base + match.start() * (2 if encoding == "UTF-16LE" else 1),
                                      "encoding": encoding}
                else:
                    truncated = True

    with path.open("rb") as source:
        while True:
            if time.monotonic() - started > MAX_SECONDS_PER_FILE:
                raise TimeoutError("File indicator extraction timed out")
            chunk = source.read(CHUNK_BYTES)
            data = tail + chunk
            base = position - len(tail)
            final = not chunk
            collect(data, base, "ASCII", final=final)
            for run in _UTF16_RUN.finditer(data):
                collect(run.group()[::2], base + run.start(), "UTF-16LE",
                        final=final or run.end() < len(data))
            if final:
                break
            position += len(chunk)
            tail = data[-OVERLAP_BYTES:]
    return {"version": VERSION, "status": "completed", "domains": list(domains.values()),
            "urls": list(urls.values()), "truncated": truncated}
