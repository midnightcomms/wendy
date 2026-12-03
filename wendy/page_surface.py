"""Read-only form, origin storage, and PWA inventory from the visited page."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from html.parser import HTMLParser
from pathlib import Path
from typing import Callable
from urllib.parse import urljoin, urlsplit

from . import artifact_store
from .browser_observations import safe_url


VERSION = 1
MAX_FRAMES = 30
MAX_DOM_BYTES = 2 * 1024 * 1024
MAX_FORMS = 100
MAX_CONTROLS = 100
MAX_STORAGE_NAMES = 100
MAX_MANIFEST_BYTES = 1024 * 1024
MAX_MANIFEST_FETCHES = 3
MAX_SCRIPT_BYTES = 512 * 1024
MAX_SERVICE_WORKER_REFERENCES = 100
SERVICE_WORKER_REGISTER = re.compile(
    r"\b(?:navigator\s*\.\s*)?serviceWorker\s*\.\s*register\s*\(\s*(['\"])([^'\"]{1,300})\1",
    re.I,
)


def _web_url(value: str | None, base: str) -> str:
    if value is not None and not isinstance(value, str):
        return ""
    candidate = urljoin(base, value or "")
    if urlsplit(candidate).scheme not in {"http", "https"}:
        return ""
    return safe_url(candidate)


class _SurfaceParser(HTMLParser):
    def __init__(self, frame_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.frame_url = frame_url
        self.forms: list[dict] = []
        self.manifest_urls: list[str] = []
        self.current_form: dict | None = None
        self.skipped_forms = 0
        self.skipped_controls = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = dict(attrs)
        if tag == "link" and "manifest" in (values.get("rel") or "").lower().split():
            href = values.get("href")
            if href and len(self.manifest_urls) < 10:
                self.manifest_urls.append(urljoin(self.frame_url, href))
        if tag == "form":
            if len(self.forms) >= MAX_FORMS:
                self.skipped_forms += 1
                self.current_form = None
                return
            form = {"frame_url": safe_url(self.frame_url),
                    "action": _web_url(values.get("action"), self.frame_url),
                    "method": (values.get("method") or "GET").upper()[:20],
                    "enctype": str(values.get("enctype") or "application/x-www-form-urlencoded")[:100],
                    "id": str(values.get("id") or "")[:100],
                    "name": str(values.get("name") or "")[:100],
                    "controls": []}
            self.forms.append(form)
            self.current_form = form
        elif tag in {"input", "textarea", "select", "button"} and self.current_form is not None:
            if len(self.current_form["controls"]) >= MAX_CONTROLS:
                self.skipped_controls += 1
                return
            control_type = values.get("type") or ("text" if tag == "input" else tag)
            self.current_form["controls"].append({
                "tag": tag, "type": str(control_type)[:50],
                "name": str(values.get("name") or "")[:100],
                "id": str(values.get("id") or "")[:100],
                "autocomplete": str(values.get("autocomplete") or "")[:100],
                "required": "required" in values, "disabled": "disabled" in values,
            })

    def handle_endtag(self, tag: str) -> None:
        if tag == "form":
            self.current_form = None


def parse_forms_and_manifests(dom: str, frame_url: str) -> dict:
    parser = _SurfaceParser(frame_url)
    parser.feed(dom[:MAX_DOM_BYTES])
    return {"forms": parser.forms, "manifest_urls": parser.manifest_urls,
            "skipped_forms": parser.skipped_forms, "skipped_controls": parser.skipped_controls}


def _origin(url: str) -> str:
    parts = urlsplit(url)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        return ""
    host = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname
    port = f":{parts.port}" if parts.port else ""
    return f"{parts.scheme}://{host}{port}"


def _storage_snapshot(context, frame, origin: str) -> dict:
    result = {"origin": origin, "local_storage": {"count": 0, "keys": []},
              "session_storage": {"count": 0, "keys": []},
              "indexed_db": {"count": 0, "databases": []},
              "cache_storage": {"count": 0, "names": []}}
    try:
        session = context.new_cdp_session(frame)
    except Exception:
        try:
            # Same-process child frames share the parent page's CDP session.
            session = context.new_cdp_session(frame.page)
        except Exception:
            result["error"] = "Browser storage session unavailable"
            return result
    try:
        for local, name in ((True, "local_storage"), (False, "session_storage")):
            try:
                entries = session.send("DOMStorage.getDOMStorageItems", {
                    "storageId": {"securityOrigin": origin, "isLocalStorage": local}}).get("entries", [])
                result[name] = {"count": len(entries),
                                "keys": [str(entry[0])[:100] for entry in entries[:MAX_STORAGE_NAMES]]}
            except Exception:
                result[name] = {"count": None, "keys": [], "error": "Unavailable"}
        try:
            names = session.send("IndexedDB.requestDatabaseNames", {"securityOrigin": origin}).get("databaseNames", [])
            databases = []
            for name in names[:30]:
                item = {"name": str(name)[:100], "object_stores": []}
                try:
                    database = session.send("IndexedDB.requestDatabase", {
                        "securityOrigin": origin, "databaseName": name}).get("databaseWithObjectStores") or {}
                    item["version"] = database.get("version")
                    item["object_stores"] = [str(store.get("name") or "")[:100]
                                             for store in (database.get("objectStores") or [])[:MAX_STORAGE_NAMES]]
                except Exception:
                    pass
                databases.append(item)
            result["indexed_db"] = {"count": len(names), "databases": databases}
        except Exception:
            result["indexed_db"] = {"count": None, "databases": [], "error": "Unavailable"}
        try:
            caches = session.send("CacheStorage.requestCacheNames", {"securityOrigin": origin}).get("caches", [])
            result["cache_storage"] = {"count": len(caches),
                                       "names": [str(cache.get("cacheName") or "")[:100]
                                                 for cache in caches[:MAX_STORAGE_NAMES]]}
        except Exception:
            result["cache_storage"] = {"count": None, "names": [], "error": "Unavailable"}
    finally:
        try:
            session.detach()
        except Exception:
            pass
    return result


def _saved_body(item: dict, limit: int) -> bytes | None:
    path = item.get("body_path")
    if not path or not Path(path).is_file():
        return None
    try:
        with artifact_store.open_gzip(path) as handle:
            data = handle.read(limit + 1)
        return data if len(data) <= limit else None
    except (OSError, EOFError):
        return None


def _manifest_bytes(url: str, body: bytes) -> dict | None:
    try:
        value = json.loads(body)
    except (ValueError, UnicodeDecodeError, RecursionError):
        return None
    if not isinstance(value, dict):
        return None
    result = {"url": safe_url(url), "name": str(value.get("name") or "")[:200],
              "short_name": str(value.get("short_name") or "")[:100],
              "description": str(value.get("description") or "")[:300],
              "start_url": _web_url(value.get("start_url"), url) if value.get("start_url") else "",
              "scope": _web_url(value.get("scope"), url) if value.get("scope") else "",
              "display": str(value.get("display") or "")[:50],
              "theme_color": str(value.get("theme_color") or "")[:50],
              "background_color": str(value.get("background_color") or "")[:50],
              "icons": [], "categories": []}
    icons = value.get("icons") if isinstance(value.get("icons"), list) else []
    for icon in icons[:30]:
        if isinstance(icon, dict) and icon.get("src"):
            result["icons"].append({"url": _web_url(icon["src"], url),
                                    "sizes": str(icon.get("sizes") or "")[:100],
                                    "type": str(icon.get("type") or "")[:100]})
    categories = value.get("categories") if isinstance(value.get("categories"), list) else []
    result["categories"] = [str(category)[:100] for category in categories[:30]]
    return result


def _manifest(url: str, response: dict) -> dict | None:
    body = _saved_body(response, MAX_MANIFEST_BYTES)
    return _manifest_bytes(url, body) if body is not None else None


def capture_surface(context, page, main_dom: str, observed_responses: list[dict],
                    manifest_fetcher: Callable[[str], tuple[str, bytes, str]] | None = None,
                    artifact_dir: Path | None = None) -> dict:
    frames = page.frames
    page_origin = _origin(page.url)
    report = {"version": VERSION, "forms": [], "storage": [], "manifests": [],
              "service_worker_references": [], "service_workers_blocked": True,
              "truncated": {"frames": max(0, len(frames) - MAX_FRAMES), "forms": 0,
                            "controls": 0, "service_worker_references": 0}}
    manifest_urls: list[str] = []
    origins_seen = set()
    for frame in frames[:MAX_FRAMES]:
        try:
            frame_url = frame.url
            # An unresolved or third-party iframe can keep frame.content()
            # pending indefinitely. Site-owned forms and storage are the
            # surface reported here; other frames remain in traffic evidence.
            if frame != page.main_frame and _origin(frame_url) != page_origin:
                continue
            dom = main_dom if frame == page.main_frame else frame.content()
        except Exception:
            continue
        parsed = parse_forms_and_manifests(dom, frame_url)
        available = MAX_FORMS - len(report["forms"])
        report["forms"].extend(parsed["forms"][:available])
        report["truncated"]["forms"] += parsed["skipped_forms"] + max(0, len(parsed["forms"]) - available)
        report["truncated"]["controls"] += parsed["skipped_controls"]
        manifest_urls.extend(parsed["manifest_urls"])
        origin = _origin(frame_url)
        if origin and origin not in origins_seen:
            origins_seen.add(origin)
            report["storage"].append(_storage_snapshot(context, frame, origin))
    by_url = {item.get("url"): item for item in observed_responses}
    manifest_fetches = 0
    for url in dict.fromkeys(manifest_urls):
        if len(report["manifests"]) >= 20:
            break
        record = {"url": safe_url(url), "captured": False}
        response = by_url.get(url)
        if response:
            parsed = _manifest(url, response)
            if parsed:
                record = {**parsed, "captured": True, "source": "Browser response"}
        if not record["captured"] and manifest_fetcher:
            if _origin(url) != _origin(page.url):
                record["reason"] = "Cross-origin manifest was not fetched"
            elif manifest_fetches >= MAX_MANIFEST_FETCHES:
                record["reason"] = "Same-origin manifest fetch limit reached"
            elif len(url) > 2048:
                record["reason"] = "Manifest URL exceeds fetch limit"
            else:
                manifest_fetches += 1
                try:
                    actual_url, body, content_type = manifest_fetcher(url)
                    if _origin(actual_url) != _origin(page.url):
                        record["reason"] = "Cross-origin manifest redirect was blocked"
                    elif len(body) > MAX_MANIFEST_BYTES:
                        record["reason"] = "Manifest response exceeds size limit"
                    else:
                        parsed = _manifest_bytes(actual_url, body)
                        if parsed is None:
                            record["reason"] = "Manifest response was not valid JSON"
                        else:
                            record = {**parsed, "captured": True, "source": "Separate same-origin manifest fetch",
                                      "content_type": str(content_type)[:100], "body_size": len(body),
                                      "sha1": hashlib.sha1(body, usedforsecurity=False).hexdigest(),
                                      "fetched_at": datetime.now(timezone.utc).isoformat()}
                            if artifact_dir is not None:
                                folder = artifact_dir / "pwa-manifests"
                                folder.mkdir(parents=True, exist_ok=True)
                                name = f"{len(report['manifests']):02d}-{record['sha1']}.webmanifest"
                                (folder / name).write_bytes(body)
                                record["raw_artifact"] = f"pwa-manifests/{name}"
                except Exception as exc:
                    record["reason"] = f"Manifest fetch failed ({type(exc).__name__})"
        elif not record["captured"]:
            record["reason"] = "Manifest body was not observed"
        report["manifests"].append(record)
    for item in observed_responses:
        if item.get("resource_type") not in {"document", "script"}:
            continue
        body = _saved_body(item, MAX_SCRIPT_BYTES)
        if not body:
            continue
        source_url = item.get("url") or ""
        for match in SERVICE_WORKER_REGISTER.finditer(body.decode("utf-8", errors="replace")):
            if len(report["service_worker_references"]) >= MAX_SERVICE_WORKER_REFERENCES:
                report["truncated"]["service_worker_references"] += 1
                continue
            report["service_worker_references"].append({
                "source_url": safe_url(source_url),
                "registration_url": _web_url(match.group(2), source_url),
                "basis": "Static registration call in captured response"})
    return report
