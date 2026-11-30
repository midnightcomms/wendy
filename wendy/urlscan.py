"""Read-only urlscan.io historical search and result retrieval."""

from __future__ import annotations

import json
from urllib.parse import urlencode
from urllib.request import Request

from . import settings_store
from .provider_http import urlopen


def _get(url: str, limit: int) -> dict:
    headers = {"User-Agent": "Wendy/0.1", "Accept": "application/json"}
    api_key = settings_store.get_key("URLSCAN_API_KEY")
    if api_key:
        headers["api-key"] = api_key
    request = Request(url, headers=headers)
    with urlopen(request, timeout=15) as response:
        data = response.read(limit + 1)
        if len(data) > limit:
            raise ValueError("urlscan response exceeds size limit")
        return json.loads(data)


def search(host: str, mode: str = "primary", cursor: str = "") -> dict:
    if mode not in {"primary", "contacted"}:
        raise ValueError("Unknown urlscan search mode")
    field = "page.domain" if mode == "primary" else "domain"
    params = {"q": f"{field}:{host}", "size": "100"}
    if cursor:
        params["search_after"] = cursor[:500]
    return _get("https://urlscan.io/api/v1/search/?" + urlencode(params), 3_000_000)


def result(scan_uuid: str) -> dict:
    return _get(f"https://urlscan.io/api/v1/result/{scan_uuid}/", 12_000_000)
