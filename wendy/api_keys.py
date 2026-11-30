"""Passive API key candidate detection over retained scan evidence.

Only masked values and digests leave this module. A match is a review clue, not
proof that a key is valid, private, or unrestricted.
"""

from __future__ import annotations

import hashlib
import math
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from . import artifact_store


VERSION = 3
CHUNK_SIZE = 128 * 1024
OVERLAP = 1024
MAX_KEYS = 1000
MAX_LOCATIONS = 30
MAX_OBSERVATIONS = 30000


@dataclass(frozen=True)
class Pattern:
    name: str
    expression: str
    confidence: str = "high"


PROVIDER_PATTERNS = (
    Pattern("AWS access key ID", r"(?<![A-Z0-9])(?P<value>(?:AKIA|ASIA)[A-Z0-9]{16})(?![A-Z0-9])"),
    Pattern("Google API key", r"(?<![A-Za-z0-9_-])(?P<value>AIza[A-Za-z0-9_-]{35})(?![A-Za-z0-9_-])"),
    Pattern("GitHub token", r"(?<![A-Za-z0-9_])(?P<value>(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{40,}))(?![A-Za-z0-9_])"),
    Pattern("Stripe secret key", r"(?<![A-Za-z0-9_])(?P<value>(?:sk|rk)_live_[A-Za-z0-9]{16,})(?![A-Za-z0-9_])"),
    Pattern("SendGrid API key", r"(?<![A-Za-z0-9_-])(?P<value>SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})(?![A-Za-z0-9_-])"),
    Pattern("Slack token", r"(?<![A-Za-z0-9_-])(?P<value>xox[baprs]-[A-Za-z0-9-]{20,})(?![A-Za-z0-9-])"),
    Pattern("Anthropic API key", r"(?<![A-Za-z0-9_-])(?P<value>sk-ant-[A-Za-z0-9_-]{20,})(?![A-Za-z0-9_-])"),
    Pattern("OpenAI-style API key", r"(?<![A-Za-z0-9_-])(?P<value>sk-(?:proj-)?[A-Za-z0-9_-]{20,})(?![A-Za-z0-9_-])", "medium"),
)
_PROVIDERS = [(rule, re.compile(rule.expression)) for rule in PROVIDER_PATTERNS]
_KEY_SUFFIX = r"(?:api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|secret[_-]?key)"
_KEY_IDENTIFIER = rf"(?:[A-Za-z][A-Za-z0-9]{{0,30}}[_-]){{0,3}}{_KEY_SUFFIX}"
_ASSIGNMENT = re.compile(
    rf"(?i)(?P<name>\b{_KEY_IDENTIFIER}\b)"
    r"\s*[\"']?\s*[:=]\s*(?P<quote>[\"'`])(?P<value>[A-Za-z0-9_+/=.\-]{16,256})(?P=quote)"
)
_BEARER = re.compile(r"(?i)\bBearer\s+(?P<value>[A-Za-z0-9_~+./=-]{24,256})(?![A-Za-z0-9_~+./=-])")
_KEY_NAMES = re.compile(rf"(?i)^{_KEY_IDENTIFIER}$")
_PLACEHOLDER = re.compile(r"(?i)(?:example|sample|placeholder|replace|your[_-]?|dummy|abcdef|123456|not[_-]?set|undefined|process\.env|import\.meta)")


def _entropy(value: str) -> float:
    counts = Counter(value)
    return -sum((count / len(value)) * math.log2(count / len(value)) for count in counts.values())


def _plausible(value: str) -> bool:
    return (16 <= len(value) <= 256 and not _PLACEHOLDER.search(value) and
            len(set(value)) >= 8 and _entropy(value) >= 3.2)


def _host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def _provider(value: str) -> Pattern | None:
    return next((rule for rule, pattern in _PROVIDERS if pattern.fullmatch(value)), None)


def _identity(value: str, key_name: str | None, fallback: str) -> tuple[str, str]:
    provider = _provider(value)
    if provider:
        return provider.name, provider.confidence
    if (key_name or "").rsplit(".", 1)[-1].lower() == "boomr_api_key":
        return "Akamai mPulse app key (client identifier)", "high"
    return fallback, "medium"


def _mask(value: str) -> str:
    return value[:4] + "…" + value[-4:]


def _textual(resource_type: str, content_type: str) -> bool:
    kind = content_type.split(";", 1)[0].strip().lower()
    if kind:
        return (kind.startswith("text/") or kind.endswith(("+json", "+xml")) or
                kind in {"application/json", "application/javascript", "application/x-javascript",
                         "application/xml", "application/xhtml+xml", "application/ld+json",
                         "image/svg+xml", "application/x-www-form-urlencoded"})
    return resource_type in {"document", "script", "stylesheet", "xhr", "fetch", "manifest"}


def analyze(final_url: str, raw_html: str, rendered_html: str, responses: list[dict],
            header_fields: list[dict], cookie_names: list[str], runtime: dict | None,
            artifact_root: Path, definitions: dict | None = None) -> dict:
    """Scan saved text and metadata; never fetch URLs or retain candidate values."""
    del cookie_names, runtime
    findings: dict[str, dict] = {}
    seen_locations: set[tuple] = set()
    unreadable: list[int] = []
    scanned_files = 0
    truncated = False

    def emit(value: str, name: str, confidence: str, source: str, url: str,
             response_index: int | None, offset: int | None = None,
             field: str | None = None, body_sha1: str | None = None,
             key_name: str | None = None, line: int | None = None) -> None:
        nonlocal truncated
        if not _plausible(value):
            return
        digest = hashlib.sha256(value.encode("utf-8")).hexdigest()
        location_id = (digest, source, response_index, offset, field, line)
        if location_id in seen_locations:
            return
        if len(seen_locations) >= MAX_OBSERVATIONS:
            truncated = True
            return
        seen_locations.add(location_id)
        if digest not in findings:
            if len(findings) >= MAX_KEYS:
                truncated = True
                return
            findings[digest] = {"type": name, "confidence": confidence, "masked": _mask(value),
                                "sha256": digest, "length": len(value), "occurrences": 0,
                                "names": [], "locations": []}
        item = findings[digest]
        if key_name and key_name not in item["names"]:
            item["names"].append(key_name)
        if confidence == "high" and item["confidence"] != "high":
            item["type"], item["confidence"] = name, confidence
        item["occurrences"] += 1
        if len(item["locations"]) < MAX_LOCATIONS:
            item["locations"].append({"source": source, "host": _host(url),
                                      "response_index": response_index, "offset": offset,
                                      "field": field, "body_sha1": body_sha1, "line": line,
                                      "key_name": key_name})
        else:
            truncated = True

    def inspect_value(value: str, label: str, source: str, url: str,
                      response_index: int | None, field: str | None = None) -> None:
        if not _plausible(value):
            return
        name, confidence = _identity(value, field, label)
        emit(value, name, confidence, source, url,
             response_index, field=field, key_name=field)

    def inspect_text(text: str, source: str, url: str, response_index: int | None,
                     body_sha1: str | None = None) -> None:
        consumed = 0
        carry = ""
        checked_until = 0
        while consumed < len(text):
            chunk = text[consumed:consumed + CHUNK_SIZE]
            base = consumed - len(carry)
            window = carry + chunk
            for rule, pattern in _PROVIDERS:
                for match in pattern.finditer(window):
                    offset = base + match.start("value")
                    if base + match.end("value") > checked_until:
                        emit(match.group("value"), rule.name, rule.confidence, source, url,
                             response_index, offset, body_sha1=body_sha1)
            for match in _ASSIGNMENT.finditer(window):
                if base + match.end("value") > checked_until:
                    value = match.group("value")
                    name, confidence = _identity(value, match.group("name"), "Named API key or token")
                    emit(value, name, confidence, source, url,
                         response_index, base + match.start("value"), body_sha1=body_sha1,
                         key_name=match.group("name"))
            for match in _BEARER.finditer(window):
                if base + match.end("value") > checked_until:
                    provider = _provider(match.group("value"))
                    emit(match.group("value"), provider.name if provider else "Bearer token",
                         provider.confidence if provider else "medium", source, url,
                         response_index, base + match.start("value"), body_sha1=body_sha1)
            consumed += len(chunk)
            checked_until = max(0, consumed - OVERLAP)
            carry = window[-OVERLAP:]

    inspect_text(raw_html, "raw HTML", final_url, None)
    if rendered_html != raw_html:
        inspect_text(rendered_html, "rendered DOM", final_url, None)

    for response in responses:
        url = response.get("response_url") or response.get("url") or ""
        index = response.get("response_index")
        try:
            query = urlsplit(url).query
        except ValueError:
            query = ""
        for key, value in parse_qsl(query, keep_blank_values=False):
            if _KEY_NAMES.fullmatch(key):
                inspect_value(value, "API key in request URL", "request URL", url, index, key)

    for field in header_fields:
        name = str(field.get("name") or "")
        value = str(field.get("value") or "")
        url = str(field.get("response_url") or "")
        index = field.get("response_index")
        if _KEY_NAMES.fullmatch(name):
            inspect_value(value, "API key in response header", "response header", url, index, name)
        if name.lower() == "authorization":
            match = _BEARER.search(value)
            if match:
                provider = _provider(match.group("value"))
                emit(match.group("value"), provider.name if provider else "Bearer token",
                     provider.confidence if provider else "medium", "response header", url,
                     index, field=name)

    for definition in (definitions or {}).get("items", []):
        name = str(definition.get("name") or "")
        leaf = name.rsplit(".", 1)[-1]
        if not _KEY_NAMES.fullmatch(leaf):
            continue
        raw_value = definition.get("value")
        if not isinstance(raw_value, str) or len(raw_value) > 512:
            continue
        raw_value = raw_value.strip()
        if raw_value[:1] in {'"', "'", "`"} and raw_value[-1:] == raw_value[:1]:
            value = raw_value[1:-1]
        elif definition.get("kind") in {"meta", "data_attribute", "dom_name"}:
            value = raw_value
        else:
            continue
        label, confidence = _identity(value, name, "Named API key or token")
        emit(value, label, confidence, "parsed definition",
             str(definition.get("url") or final_url), definition.get("response_index"),
             key_name=name, line=definition.get("line"))

    content_types = {field.get("response_index"): str(field.get("value") or "")
                     for field in header_fields if str(field.get("name") or "").lower() == "content-type"}
    root = artifact_root.resolve()
    for response in responses:
        index = response.get("response_index")
        if not _textual(str(response.get("resource_type") or ""), content_types.get(index, "")):
            continue
        path_value = response.get("body_path")
        if not path_value:
            continue
        url = response.get("response_url") or response.get("url") or ""
        try:
            path = Path(path_value)
            if not path.resolve().is_relative_to(root):
                raise OSError("body path outside scan archive")
            with artifact_store.open_gzip_text(path) as body:
                # A response can be large; process it in bounded windows.
                carry = ""
                consumed = 0
                checked_until = 0
                while chunk := body.read(CHUNK_SIZE):
                    base = consumed - len(carry)
                    window = carry + chunk
                    for rule, pattern in _PROVIDERS:
                        for match in pattern.finditer(window):
                            if base + match.end("value") > checked_until:
                                emit(match.group("value"), rule.name, rule.confidence,
                                     "response body", url, index, base + match.start("value"),
                                     body_sha1=response.get("body_sha1"))
                    for match in _ASSIGNMENT.finditer(window):
                        if base + match.end("value") > checked_until:
                            value = match.group("value")
                            name, confidence = _identity(value, match.group("name"), "Named API key or token")
                            emit(value, name, confidence, "response body", url,
                                 index, base + match.start("value"), body_sha1=response.get("body_sha1"),
                                 key_name=match.group("name"))
                    for match in _BEARER.finditer(window):
                        if base + match.end("value") > checked_until:
                            provider = _provider(match.group("value"))
                            emit(match.group("value"), provider.name if provider else "Bearer token",
                                 provider.confidence if provider else "medium", "response body",
                                 url, index, base + match.start("value"), body_sha1=response.get("body_sha1"))
                    consumed += len(chunk)
                    checked_until = max(0, consumed - OVERLAP)
                    carry = window[-OVERLAP:]
            scanned_files += 1
        except (OSError, EOFError, UnicodeError):
            unreadable.append(index)

    items = sorted(findings.values(), key=lambda item: (item["type"].lower(), item["sha256"]))
    return {"version": VERSION, "findings": items, "scanned_files": scanned_files,
            "unreadable": unreadable, "truncated": truncated,
            "redacted": True, "validity_checked": False}
