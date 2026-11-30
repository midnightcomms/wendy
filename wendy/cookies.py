"""Inventory observed cookie names and attributes without retaining cookie values."""

from __future__ import annotations

import re
from urllib.parse import urlsplit

VERSION = 1
COOKIE_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+\Z")


def _safe_url(value: str) -> str:
    try:
        parts = urlsplit(value)
        return f"{parts.scheme}://{parts.netloc}{parts.path or '/'}"
    except ValueError:
        return ""


def capture_cookie_inventory(fields: list[dict], browser_cookies: list[dict] | None = None,
                             coverage: str = "response-and-browser") -> dict:
    """Merge Set-Cookie observations with browser storage by name, domain, and path."""
    found: dict[tuple[str, str, str], dict] = {}
    response_headers = 0
    browser_count = 0

    def add(name: str, domain: str, path: str, source: str, *, secure: bool = False,
            http_only: bool = False, same_site: str | None = None, expires: str | None = None,
            max_age: str | None = None, partitioned: bool = False, priority: str | None = None,
            response_url: str = "", status_code: int | None = None) -> None:
        if not COOKIE_NAME.fullmatch(name) or not domain:
            return
        domain = domain.lower().lstrip(".")
        path = path or "/"
        key = (name.lower(), domain, path)
        item = found.get(key)
        if item is None:
            item = {"name": name, "domain": domain, "path": path, "sources": [],
                    "response_urls": [], "status_codes": [], "secure": False,
                    "http_only": False, "same_site": None, "expires": None,
                    "max_age": None, "partitioned": False, "priority": None,
                    "observations": 0}
            found[key] = item
        item["observations"] += 1
        if source not in item["sources"]:
            item["sources"].append(source)
        if response_url:
            safe_url = _safe_url(response_url)
            if safe_url and safe_url not in item["response_urls"]:
                item["response_urls"].append(safe_url)
        if status_code is not None and status_code not in item["status_codes"]:
            item["status_codes"].append(status_code)
        item["secure"] |= secure
        item["http_only"] |= http_only
        item["partitioned"] |= partitioned
        item["same_site"] = item["same_site"] or same_site
        item["expires"] = item["expires"] or expires
        item["max_age"] = item["max_age"] or max_age
        item["priority"] = item["priority"] or priority

    for row in fields:
        if str(row.get("name") or "").lower() != "set-cookie":
            continue
        response_headers += 1
        response_url = str(row.get("response_url") or "")
        try:
            origin = urlsplit(response_url).hostname or ""
        except ValueError:
            continue
        parts = str(row.get("value") or "").split(";")
        name, separator, _ = parts[0].partition("=")
        if not separator:
            continue
        attrs: dict[str, str] = {}
        for part in parts[1:]:
            key, _, value = part.strip().partition("=")
            attrs[key.lower()] = value.strip()
        same_site = attrs.get("samesite")
        if same_site and same_site.lower() not in {"lax", "strict", "none"}:
            same_site = None
        add(name.strip(), attrs.get("domain") or origin, attrs.get("path") or "/", "response",
            secure="secure" in attrs, http_only="httponly" in attrs,
            same_site=same_site, expires=attrs.get("expires"),
            max_age=attrs.get("max-age"), partitioned="partitioned" in attrs,
            priority=attrs.get("priority"), response_url=response_url,
            status_code=row.get("status_code"))

    for cookie in browser_cookies or []:
        browser_count += 1
        expires = cookie.get("expires")
        add(str(cookie.get("name") or ""), str(cookie.get("domain") or ""),
            str(cookie.get("path") or "/"), "browser",
            secure=bool(cookie.get("secure")), http_only=bool(cookie.get("httpOnly")),
            same_site=cookie.get("sameSite"),
            expires=str(expires) if expires is not None and expires >= 0 else None)

    return {"version": VERSION, "coverage": coverage,
            "response_cookie_headers": response_headers, "browser_cookie_count": browser_count,
            "cookies": sorted(found.values(), key=lambda item: (item["domain"], item["name"].lower(), item["path"]))}
