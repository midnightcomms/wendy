"""Parse captured Content Security Policy headers for report and search pivots."""

from __future__ import annotations

import re
from urllib.parse import urlsplit


CSP_HEADERS = ("content-security-policy", "content-security-policy-report-only")
_HOST_SOURCE = re.compile(r"^(?:\*\.)?[a-z0-9-]+(?:\.[a-z0-9-]+)+(?:\:\d+)?(?:/[^\s]*)?$", re.I)


def source_host(value: str) -> str | None:
    """Return a hostname for a CSP host/URL source, excluding CSP keywords."""
    token = value.strip()
    try:
        if token.startswith("//"):
            return urlsplit("https:" + token).hostname
        if urlsplit(token).scheme in {"http", "https", "ws", "wss"}:
            return urlsplit(token).hostname
        if _HOST_SOURCE.fullmatch(token):
            return urlsplit("https://" + token.removeprefix("*.")).hostname
    except ValueError:
        return None
    return None


def parse_policy(value: str) -> list[dict]:
    """Keep every directive token, with URL/host sources separated for inspection."""
    result = []
    for part in value.split(";"):
        words = part.strip().split()
        if not words:
            continue
        values = words[1:]
        result.append({"name": words[0].lower(), "values": values,
                       "url_values": [token for token in values if source_host(token) or token.startswith("/")]})
    return result
