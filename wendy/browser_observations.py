"""Passive browser diagnostics and request provenance from a single visit."""

from __future__ import annotations

import json
import re
from urllib.parse import parse_qsl, urlsplit, urlunsplit


VERSION = 2
MAX_REQUESTS = 2000
MAX_DIAGNOSTICS = 500
MAX_FIELDS = 50
MAX_FRAMES = 200
MAX_WORKERS = 100
MAX_WEBSOCKETS = 100


def safe_url(value: str | None) -> str:
    """Keep the address and query *names* without retaining credentials or values."""
    if not value:
        return ""
    try:
        parts = urlsplit(value)
        host = parts.hostname or ""
        if not host:
            return str(value).split("?", 1)[0][:500]
        if ":" in host:
            host = f"[{host}]"
        port = f":{parts.port}" if parts.port else ""
        query_names = sorted({name[:100] for name, _ in parse_qsl(parts.query, keep_blank_values=True)})
        query = "&".join(query_names[:MAX_FIELDS])
        return urlunsplit((parts.scheme, host + port, parts.path[:400], query, ""))[:600]
    except (ValueError, TypeError):
        return str(value).split("?", 1)[0][:500]


def safe_message(value: str | None) -> str:
    text = str(value or "")[:1000]
    text = re.sub(r"https?://[^\s\"'<>]+", lambda match: safe_url(match.group(0)), text)
    text = re.sub(r"(?i)\b(bearer|token|api[_ -]?key|password|secret)\s*[:=]\s*[^\s,;]+",
                  r"\1=[redacted]", text)
    return text


def body_fields(post_data: str | None, mime_type: str | None = None) -> tuple[list[str], str | None]:
    if not post_data:
        return [], None
    fields: list[str] = []
    operation = None
    try:
        if "json" in (mime_type or "").lower() or post_data.lstrip().startswith(("{", "[")):
            value = json.loads(post_data)
            if isinstance(value, dict):
                fields = [str(key)[:100] for key in value]
                candidate = value.get("operationName")
                if isinstance(candidate, str) and re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]{0,99}", candidate):
                    operation = candidate
        elif "form" in (mime_type or "").lower():
            fields = [key[:100] for key, _ in parse_qsl(post_data, keep_blank_values=True)]
    except (ValueError, TypeError):
        pass
    return sorted(set(fields))[:MAX_FIELDS], operation


class BrowserObservations:
    def __init__(self) -> None:
        self.requests: list[dict] = []
        self.diagnostics: list[dict] = []
        self._by_id: dict[str, dict] = {}
        self._frames: dict[object, dict] = {}
        self._workers: dict[object, dict] = {}
        self.websockets: list[dict] = []
        self._overflow = {"requests": 0, "diagnostics": 0, "frames": 0, "workers": 0, "websockets": 0}

    def _diagnostic(self, kind: str, **fields) -> None:
        if len(self.diagnostics) >= MAX_DIAGNOSTICS:
            self._overflow["diagnostics"] += 1
            return
        self.diagnostics.append({"kind": kind, **{key: value for key, value in fields.items() if value}})

    def request(self, event: dict) -> None:
        if len(self.requests) >= MAX_REQUESTS:
            self._overflow["requests"] += 1
            return
        data = event.get("request") or {}
        initiator = event.get("initiator") or {}
        stack = initiator.get("stack") or {}
        frames = stack.get("callFrames") or []
        caller = frames[0] if frames else initiator
        fields, operation = body_fields(data.get("postData"), (data.get("headers") or {}).get("Content-Type"))
        previous = self._by_id.get(event.get("requestId"))
        item = {
            "url": safe_url(data.get("url")), "method": str(data.get("method") or "GET")[:20],
            "resource_type": str(event.get("type") or "Other")[:40],
            "document_url": safe_url(event.get("documentURL")),
            "frame_id": str(event.get("frameId") or "")[:100],
            "initiator_type": str(initiator.get("type") or "other")[:40],
            "initiator_url": safe_url(caller.get("url")),
            "initiator_line": caller.get("lineNumber"),
            "initiator_function": str(caller.get("functionName") or "")[:100],
            "redirect_from": previous["url"] if previous and event.get("redirectResponse") else None,
            "query_fields": sorted({key[:100] for key, _ in parse_qsl(urlsplit(data.get("url") or "").query)})[:MAX_FIELDS],
            "body_fields": fields, "operation": operation,
        }
        self.requests.append(item)
        if event.get("requestId"):
            self._by_id[event["requestId"]] = item

    def playwright_request(self, request) -> None:
        url = safe_url(request.url)
        item = next((candidate for candidate in reversed(self.requests)
                     if candidate["url"] == url and candidate["method"] == request.method), None)
        if item is None:
            return
        if not item["body_fields"]:
            fields, operation = body_fields(request.post_data, request.headers.get("content-type"))
            item["body_fields"], item["operation"] = fields, operation

    def response_body(self, request, body: bytes, content_type: str | None) -> None:
        if "json" not in (content_type or "").lower() or len(body) > 1024 * 1024:
            return
        try:
            value = json.loads(body)
        except (ValueError, UnicodeDecodeError, RecursionError):
            return
        if isinstance(value, list) and value and isinstance(value[0], dict):
            value = value[0]
        if not isinstance(value, dict):
            return
        item = next((candidate for candidate in reversed(self.requests)
                     if candidate["url"] == safe_url(request.url) and candidate["method"] == request.method), None)
        if item:
            item["response_fields"] = sorted(str(key)[:100] for key in value)[:MAX_FIELDS]

    def response(self, event: dict) -> None:
        item = self._by_id.get(event.get("requestId"))
        if item:
            response = event.get("response") or {}
            item["status"] = response.get("status")
            item["protocol"] = str(response.get("protocol") or "")[:30]
            item["from_cache"] = bool(item.get("from_cache") or response.get("fromDiskCache") or
                                      response.get("fromPrefetchCache"))

    def served_from_cache(self, event: dict) -> None:
        item = self._by_id.get(event.get("requestId"))
        if item:
            item["from_cache"] = True

    def frame_snapshot(self, frame) -> None:
        item = self._frames.get(frame)
        if item is None:
            if len(self._frames) >= MAX_FRAMES:
                self._overflow["frames"] += 1
                return
            item = {"url": "", "parent_url": "", "name": "", "navigations": 0, "detached": False}
            self._frames[frame] = item
        try:
            parent = frame.parent_frame
            item.update(url=safe_url(frame.url), parent_url=safe_url(parent.url) if parent else "",
                        name=str(frame.name or "")[:100])
        except Exception:
            pass

    def frame_navigated(self, frame) -> None:
        self.frame_snapshot(frame)
        item = self._frames.get(frame)
        if item:
            item["navigations"] += 1

    def frame_detached(self, frame) -> None:
        item = self._frames.get(frame)
        if item:
            item["detached"] = True

    def worker(self, worker) -> None:
        if len(self._workers) >= MAX_WORKERS:
            self._overflow["workers"] += 1
            return
        item = {"url": safe_url(worker.url), "closed": False}
        self._workers[worker] = item
        worker.on("close", lambda _: item.update(closed=True))

    def websocket(self, socket) -> None:
        if len(self.websockets) >= MAX_WEBSOCKETS:
            self._overflow["websockets"] += 1
            return
        item = {"url": safe_url(socket.url), "sent_frames": 0, "received_frames": 0,
                "sent_bytes": 0, "received_bytes": 0, "closed": False, "error": ""}
        self.websockets.append(item)

        def count(direction: str, payload: str | bytes) -> None:
            item[f"{direction}_frames"] += 1
            item[f"{direction}_bytes"] += len(payload.encode("utf-8") if isinstance(payload, str) else payload)

        socket.on("framesent", lambda payload: count("sent", payload))
        socket.on("framereceived", lambda payload: count("received", payload))
        socket.on("close", lambda _: item.update(closed=True))
        socket.on("socketerror", lambda error: item.update(error=safe_message(error)))

    def failed(self, event: dict) -> None:
        item = self._by_id.get(event.get("requestId"))
        fields = {"url": item["url"] if item else "", "reason": safe_message(event.get("errorText")),
                  "blocked_reason": str(event.get("blockedReason") or "")[:100]}
        if event.get("corsErrorStatus"):
            fields["cors_error"] = str(event["corsErrorStatus"].get("corsError") or "")[:100]
        if item:
            item["failure"] = fields["reason"]
        self._diagnostic("request_failed", **fields)

    def response_extra(self, event: dict) -> None:
        item = self._by_id.get(event.get("requestId"))
        for blocked in event.get("blockedCookies") or []:
            cookie = blocked.get("cookie") or {}
            self._diagnostic("cookie_blocked", url=item["url"] if item else "",
                             cookie=str(cookie.get("name") or "")[:100],
                             reason=", ".join(blocked.get("blockedReasons") or [])[:300])

    def request_extra(self, event: dict) -> None:
        item = self._by_id.get(event.get("requestId"))
        for associated in event.get("associatedCookies") or []:
            reasons = associated.get("blockedReasons") or []
            if reasons:
                cookie = associated.get("cookie") or {}
                self._diagnostic("cookie_blocked", url=item["url"] if item else "",
                                 cookie=str(cookie.get("name") or "")[:100], reason=", ".join(reasons)[:300])

    def console(self, message) -> None:
        if message.type not in {"error", "warning"}:
            return
        location = message.location or {}
        self._diagnostic("console", level=message.type, message=safe_message(message.text),
                         url=safe_url(location.get("url")), line=location.get("lineNumber"))

    def exception(self, error) -> None:
        self._diagnostic("page_exception", message=safe_message(error))

    def playwright_failed(self, request) -> None:
        url = safe_url(request.url)
        reason = safe_message(request.failure)
        if not any(item.get("kind") == "request_failed" and item.get("url") == url and
                   item.get("reason") == reason for item in self.diagnostics):
            self._diagnostic("request_failed", url=url, reason=reason)

    def csp(self, events: list[dict]) -> None:
        for event in events:
            self._diagnostic("csp_violation", directive=str(event.get("directive") or "")[:100],
                             blocked_url=safe_url(event.get("blockedURL")),
                             document_url=safe_url(event.get("documentURL")),
                             source_url=safe_url(event.get("sourceURL")),
                             disposition=str(event.get("disposition") or "")[:40])

    def report(self) -> dict:
        seen = set()
        diagnostics = []
        for item in self.diagnostics:
            key = (item.get("kind"), item.get("url"), item.get("reason"), item.get("message"),
                   item.get("cookie"), item.get("directive"), item.get("blocked_url"))
            if key not in seen:
                seen.add(key)
                diagnostics.append(item)
        return {"version": VERSION, "requests": self.requests, "diagnostics": diagnostics,
                "frames": list(self._frames.values()), "workers": list(self._workers.values()),
                "websockets": self.websockets,
                "truncated": dict(self._overflow)}


CSP_INIT_SCRIPT = """(() => {
  window.__wendyCspEvents = [];
  document.addEventListener('securitypolicyviolation', event => {
    if (window.__wendyCspEvents.length < 200) window.__wendyCspEvents.push({
      directive: event.effectiveDirective, blockedURL: event.blockedURI,
      documentURL: document.URL, sourceURL: event.sourceFile, disposition: event.disposition
    });
  });
})()"""
