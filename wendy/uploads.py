"""Validate text and single-column CSV files submitted with scan targets."""

from __future__ import annotations

import csv
import io
import ipaddress
import re
from urllib.parse import urlsplit

from .network import normalize_target


MAX_FILES = 20
MAX_FILE_BYTES = 900_000
HOST_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
TOP_LABEL = r"[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?"
DOMAIN_RE = re.compile(rf"^(?:{HOST_LABEL}\.)+{TOP_LABEL}$", re.I)


def upload_kind(name: str) -> str:
    """Use the filename suffix as the allowed upload type, not browser MIME hints."""
    if not isinstance(name, str) or not 1 <= len(name) <= 255 or "/" in name or "\\" in name:
        raise ValueError("Upload must have a valid .txt or .csv filename")
    kind = name.rsplit(".", 1)[-1].lower()
    if kind not in {"txt", "csv"}:
        raise ValueError(f"{name}: only .txt and .csv files are accepted")
    return kind


def validate_csv_target(value: str) -> None:
    """Check a public IP or RFC-style dotted hostname in a supported URL form."""
    if not value or len(value) > 2048 or re.search(r"[\s\\]", value):
        raise ValueError("Expected a domain or HTTP(S) URL")
    try:
        target = normalize_target(value)
        host = urlsplit(target).hostname or ""
        try:
            ipaddress.ip_address(host)
        except ValueError:
            if len(host) > 253 or not DOMAIN_RE.fullmatch(host):
                raise ValueError("Domain must use valid dotted hostname labels")
    except (UnicodeError, ValueError) as exc:
        raise ValueError(str(exc)) from exc


def parse_uploads(uploads: object) -> list[str]:
    """Parse all uploads before any scan is queued; one CSV field per row."""
    if not isinstance(uploads, list) or len(uploads) > MAX_FILES:
        raise ValueError(f"Provide at most {MAX_FILES} .txt or .csv files")
    entries: list[str] = []
    for item in uploads:
        if not isinstance(item, dict):
            raise ValueError("Each upload must include a filename and text content")
        name, content = item.get("name"), item.get("content")
        kind = upload_kind(name)
        if not isinstance(content, str):
            raise ValueError(f"{name}: file is too large or is not text")
        try:
            byte_count = len(content.encode("utf-8"))
        except UnicodeError as exc:
            raise ValueError(f"{name}: file is not valid UTF-8 text") from exc
        if byte_count > MAX_FILE_BYTES:
            raise ValueError(f"{name}: file is too large or is not text")
        if "\x00" in content or "\ufffd" in content:
            raise ValueError(f"{name}: file is not valid UTF-8 text")
        if kind == "txt":
            entries.extend(value.strip() for value in re.split(r"[,\r\n]+", content) if value.strip())
            continue
        start_count = len(entries)
        reader = csv.reader(io.StringIO(content.lstrip("\ufeff"), newline=""), strict=True)
        found = 0
        try:
            for row in reader:
                if not row or (len(row) == 1 and not row[0].strip()):
                    continue
                if len(row) != 1:
                    raise ValueError(f"{name}, line {reader.line_num}: expected one domain or URL per row")
                value = row[0].strip()
                if not found and value.lower() in {"domain", "domains", "url", "urls"}:
                    found = 1
                    continue
                try:
                    validate_csv_target(value)
                except ValueError as exc:
                    raise ValueError(f"{name}, line {reader.line_num}: {value[:80]!r} is invalid ({exc})") from exc
                entries.append(value)
                found += 1
        except csv.Error as exc:
            raise ValueError(f"{name}, line {reader.line_num}: malformed CSV ({exc})") from exc
        if len(entries) == start_count:
            raise ValueError(f"{name}: no domains or URLs found")
    return entries
