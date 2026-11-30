"""Build a bounded request waterfall from the HAR already saved by Playwright."""

from __future__ import annotations

import json
import zipfile
from collections import defaultdict, deque
from datetime import datetime
from pathlib import Path

from . import artifact_store
from .browser_observations import safe_url


VERSION = 1
MAX_HAR_BYTES = 64 * 1024 * 1024
MAX_ENTRIES = 2000
PHASES = ("blocked", "dns", "connect", "ssl", "send", "wait", "receive")


def _milliseconds(value) -> float | None:
    if isinstance(value, (int, float)) and not isinstance(value, bool) and value >= 0:
        return round(min(float(value), 3_600_000), 2)
    return None


def analyze_har(path: str | Path, browser_report: dict | None = None) -> dict:
    result = {"version": VERSION, "status": "unavailable", "entries": [], "pages": [],
              "total_count": 0, "truncated_count": 0, "span_ms": 0,
              "cache_hits": 0, "cache_unknown": 0, "response_bytes": 0,
              "types": {}, "protocols": {}}
    try:
        with artifact_store.open_bytes(path) as source, zipfile.ZipFile(source) as archive:
            member = next((item for item in archive.infolist() if item.filename.endswith(".har")), None)
            if member is None:
                return result
            if member.file_size > MAX_HAR_BYTES:
                return {**result, "status": "too_large"}
            with archive.open(member) as handle:
                data = handle.read(MAX_HAR_BYTES + 1)
            if len(data) > MAX_HAR_BYTES:
                return {**result, "status": "too_large"}
        har = json.loads(data)
    except (OSError, zipfile.BadZipFile, json.JSONDecodeError, ValueError, KeyError):
        return {**result, "status": "invalid"}

    if not isinstance(har, dict) or not isinstance(har.get("log"), dict):
        return {**result, "status": "invalid"}

    source_entries = har.get("log", {}).get("entries", [])
    if not isinstance(source_entries, list):
        return {**result, "status": "invalid"}
    result["total_count"] = len(source_entries)
    result["truncated_count"] = max(0, len(source_entries) - MAX_ENTRIES)
    by_request = defaultdict(deque)
    for item in (browser_report or {}).get("requests", []):
        by_request[(item.get("method"), item.get("url"))].append(item)
    rows = []
    for source in source_entries[:MAX_ENTRIES]:
        if not isinstance(source, dict):
            continue
        try:
            started = datetime.fromisoformat(source["startedDateTime"].replace("Z", "+00:00"))
        except (KeyError, ValueError, TypeError):
            continue
        request = source.get("request") or {}
        response = source.get("response") or {}
        method = str(request.get("method") or "GET")[:20]
        url = safe_url(request.get("url"))
        matched = by_request[(method, url)].popleft() if by_request[(method, url)] else None
        protocol = response.get("httpVersion") or (matched.get("protocol") if matched else "")
        phases = {name: _milliseconds((source.get("timings") or {}).get(name)) for name in PHASES}
        body_bytes = response.get("bodySize")
        if not isinstance(body_bytes, int) or body_bytes < 0:
            body_bytes = None
        row = {"url": url, "method": method, "status": response.get("status"),
               "resource_type": str(source.get("_resourceType") or "other")[:40],
               "protocol": str(protocol)[:30],
               "mime_type": str((response.get("content") or {}).get("mimeType") or "")[:100],
               "started_utc": started.isoformat().replace("+00:00", "Z"),
               "duration_ms": _milliseconds(source.get("time")), "phases_ms": phases,
               "response_bytes": body_bytes, "from_cache": matched.get("from_cache") if matched else None,
               "page_ref": str(source.get("pageref") or "")[:100],
               "_started": started}
        rows.append(row)
    rows.sort(key=lambda item: item["_started"])
    if rows:
        origin = rows[0]["_started"]
        for row in rows:
            row["start_ms"] = round((row.pop("_started") - origin).total_seconds() * 1000, 2)
            result["span_ms"] = max(result["span_ms"], row["start_ms"] + (row["duration_ms"] or 0))
            group = row["resource_type"]
            result["types"][group] = result["types"].get(group, 0) + 1
            protocol = row["protocol"] or "unknown"
            result["protocols"][protocol] = result["protocols"].get(protocol, 0) + 1
            if row["from_cache"] is True:
                result["cache_hits"] += 1
            elif row["from_cache"] is None:
                result["cache_unknown"] += 1
            result["response_bytes"] += row["response_bytes"] or 0
    result["entries"] = rows
    result["span_ms"] = round(result["span_ms"], 2)
    for page in har.get("log", {}).get("pages", [])[:20]:
        timing = page.get("pageTimings") or {}
        result["pages"].append({"id": str(page.get("id") or "")[:100],
                                "dom_content_loaded_ms": _milliseconds(timing.get("onContentLoad")),
                                "load_ms": _milliseconds(timing.get("onLoad"))})
    result["status"] = "captured"
    return result
