"""Versioned fingerprint of a site's HTML structure, imports, and body text."""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from html.parser import HTMLParser
from urllib.parse import unquote, urljoin, urlsplit


VERSION = "sg2"
VOID_TAGS = {"area", "base", "br", "col", "embed", "hr", "img", "input", "link",
             "meta", "param", "source", "track", "wbr"}
NON_TEXT_TAGS = {"script", "style", "template", "noscript", "title"}


def _asset_key(value: str, base_url: str) -> str | None:
    try:
        asset = urlsplit(urljoin(base_url, value.strip()))
        base = urlsplit(base_url)
    except ValueError:
        return None
    if asset.scheme.lower() not in {"http", "https"} or not asset.hostname:
        return None
    host = asset.hostname.lower().removeprefix("www.")
    base_host = (base.hostname or "").lower().removeprefix("www.")
    path = re.sub(r"/+", "/", unquote(asset.path or "/"))
    return ("self" if host == base_host else host) + path


class _SiteParser(HTMLParser):
    def __init__(self, base_url: str):
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.stack: list[str] = []
        self.paths: set[str] = set()
        self.imports: set[str] = set()
        self.generator: str | None = None
        self.body_parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        attributes = {key.lower(): value for key, value in attrs if key and value is not None}
        if tag != "title":
            self.paths.add("/".join((*self.stack[-3:], tag)))
        if tag == "script" and attributes.get("src"):
            key = _asset_key(attributes["src"], self.base_url)
            if key:
                self.imports.add("script:" + key)
        elif tag == "link" and attributes.get("href"):
            rel = attributes.get("rel", "").lower().split()
            kind = "style" if "stylesheet" in rel or ("preload" in rel and attributes.get("as", "").lower() == "style") else None
            if "modulepreload" in rel or ("preload" in rel and attributes.get("as", "").lower() == "script"):
                kind = "script"
            if kind:
                key = _asset_key(attributes["href"], self.base_url)
                if key:
                    self.imports.add(kind + ":" + key)
        elif tag == "base" and attributes.get("href"):
            self.base_url = urljoin(self.base_url, attributes["href"])
        elif tag == "meta" and attributes.get("name", "").lower() == "generator":
            self.generator = attributes.get("content")
        if tag not in VOID_TAGS:
            self.stack.append(tag)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.handle_starttag(tag, attrs)
        if tag.lower() not in VOID_TAGS:
            self.handle_endtag(tag)

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        for index in range(len(self.stack) - 1, -1, -1):
            if self.stack[index] == tag:
                del self.stack[index:]
                break

    def handle_data(self, data: str) -> None:
        if "body" in self.stack and not any(tag in NON_TEXT_TAGS for tag in self.stack):
            self.body_parts.append(data)


def compute_fingerprint(dom: str, base_url: str) -> tuple[str | None, list[str]]:
    """Return the SG2 digest and canonical inputs from original HTML."""
    parser = _SiteParser(base_url)
    parser.feed(dom)
    features = {"dom:" + path for path in parser.paths}
    features.update("import:" + item for item in parser.imports)
    if parser.generator:
        features.add("generator:" + " ".join(parser.generator.lower().split())[:200])
    body_text = unicodedata.normalize("NFC", " ".join(" ".join(parser.body_parts).split()))
    features.add("body-text-sha256:" + hashlib.sha256(body_text.encode("utf-8")).hexdigest())
    ordered = sorted(features)
    if not ordered:
        return None, []
    payload = json.dumps({"version": VERSION, "features": ordered}, ensure_ascii=False,
                         separators=(",", ":")).encode("utf-8")
    return f"{VERSION}:{hashlib.sha256(payload).hexdigest()}", ordered
