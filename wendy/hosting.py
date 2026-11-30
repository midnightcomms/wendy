"""Inspect first-party cookie names for delivery and hosting-platform signals."""

from __future__ import annotations

import re
from urllib.parse import urlsplit


VERSION = "hosting2"
COOKIE_NAME = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+\Z")


def _host(value: str) -> str:
    try:
        return (urlsplit(value).hostname or "").lower().removeprefix("www.")
    except ValueError:
        return ""


def _safe_url(value: str) -> str:
    parts = urlsplit(value)
    return f"{parts.scheme}://{parts.netloc}{parts.path or '/'}"


def _provider(name: str) -> tuple[str, str, str] | None:
    cookie = name.lower()
    if cookie in {"awsalb", "awsalbcors", "awsalbtg", "awsalbtgcors"} or \
            re.fullmatch(r"awsalbapp-[0-9]+", cookie):
        return "Amazon Web Services", "Application Load Balancer", "high"
    if cookie in {"awselb", "awselbcors"}:
        return "Amazon Web Services", "Classic Load Balancer", "high"
    if cookie in {"gclb", "gcilb"}:
        return "Google Cloud", "Application Load Balancer", "high"
    if cookie in {"applicationgatewayaffinity", "applicationgatewayaffinitycors"}:
        return "Microsoft Azure", "Application Gateway", "high"
    if cookie in {"arraffinity", "arraffinitysamesite"}:
        return "Microsoft Azure", "ARR affinity (App Service or legacy Application Gateway)", "medium"
    if cookie == "__cflb":
        return "Cloudflare", "Load Balancing", "high"
    if cookie.startswith("bigipserver") and len(cookie) > len("bigipserver"):
        return "F5", "BIG-IP Local Traffic Manager", "high"
    return None


def application_cookie_signals(cookies: list[dict]) -> list[dict]:
    """Identify application runtimes from first-party cookie names, without values."""
    php = [cookie for cookie in cookies if cookie["name"].lower() == "phpsessid"]
    if not php:
        return []
    evidence = [{"cookie": cookie["name"], "source": ", ".join(cookie["sources"]),
                 "response_url": cookie["response_url"], "status_code": cookie["status_code"]}
                for cookie in php]
    confidence = "medium" if any("response" in cookie["sources"] for cookie in php) else "low"
    return [{"name": "PHP", "category": "application runtime", "confidence": confidence,
             "evidence": evidence,
             "explanation": "PHPSESSID is PHP's default session cookie name. It suggests PHP is used by the first-party application, but another application can set the same name and the PHP version is unknown."}]


def cookie_technology_components(hosting: dict) -> list[dict]:
    """Turn cookie runtime signals into unversioned, evidence-backed SBOM entries."""
    components = []
    for signal in hosting.get("applications", []):
        source = signal["evidence"][0]
        components.append({"name": signal["name"], "version": None, "ecosystem": None,
                           "source": "cookie", "evidence": f"{source['cookie']} first-party cookie at {source['response_url']}; runtime and version unconfirmed",
                           "confidence": signal["confidence"], "purl": None, "cpe": None})
    return components


def inspect_hosting_cookies(final_url: str, target_url: str, fields: list[dict],
                            browser_cookies: list[dict] | None = None) -> dict:
    """Keep cookie names and safe attributes; never retain cookie values here."""
    hosts = {_host(final_url), _host(target_url)} - {""}
    cookies: dict[tuple[str, str, str], dict] = {}
    providers: dict[tuple[str, str], dict] = {}
    observed_responses = 0

    def add_cookie(name: str, domain: str, path: str, source: str, secure: bool,
                   http_only: bool, same_site: str | None, response_url: str,
                   status_code: int | None) -> None:
        if not COOKIE_NAME.fullmatch(name):
            return
        identified = _provider(name)
        key = (name.lower(), _host(f"https://{domain.lstrip('.')}/"), path)
        item = cookies.get(key)
        if item is None:
            item = {"name": name, "domain": domain, "path": path, "sources": [],
                    "secure": secure, "http_only": http_only, "same_site": same_site,
                    "response_url": _safe_url(response_url), "status_code": status_code,
                    "provider": identified[0] if identified else None,
                    "service": identified[1] if identified else None,
                    "observations": 0}
            cookies[key] = item
        item["observations"] += 1
        if source not in item["sources"]:
            item["sources"].append(source)
        item["secure"] |= secure
        item["http_only"] |= http_only
        item["same_site"] = item["same_site"] or same_site
        if not identified:
            return
        provider, service, confidence = identified
        match = providers.setdefault((provider, service), {"name": provider, "service": service,
                                                          "confidence": confidence, "evidence": []})
        if not any(entry["cookie"] == name.lower() for entry in match["evidence"]):
            match["evidence"].append({"cookie": name.lower(), "source": source,
                                      "response_url": _safe_url(response_url),
                                      "status_code": status_code})

    for row in fields:
        response_url = str(row.get("response_url") or "")
        if _host(response_url) not in hosts:
            continue
        observed_responses += 1
        if str(row.get("name") or "").lower() != "set-cookie":
            continue
        value = str(row.get("value") or "")
        parts = value.split(";")
        if "=" not in parts[0]:
            continue
        name = parts[0].split("=", 1)[0].strip()
        attrs: dict[str, str] = {}
        for part in parts[1:]:
            key, _, attribute = part.strip().partition("=")
            attrs[key.lower()] = attribute.strip()
        domain = attrs.get("domain") or (urlsplit(response_url).hostname or "")
        response_host = urlsplit(response_url).hostname or ""
        cookie_domain = domain.lower().lstrip(".")
        if response_host != cookie_domain and not response_host.endswith("." + cookie_domain):
            continue
        same_site = attrs.get("samesite")
        if same_site and same_site.lower() not in {"lax", "strict", "none"}:
            same_site = None
        add_cookie(name, domain, attrs.get("path") or "/", "response", "secure" in attrs,
                   "httponly" in attrs, same_site, response_url, row.get("status_code"))

    for cookie in browser_cookies or []:
        domain = str(cookie.get("domain") or "").lstrip(".")
        if _host(f"https://{domain}/") not in hosts:
            continue
        name = str(cookie.get("name") or "")
        add_cookie(name, domain, str(cookie.get("path") or "/"), "browser",
                   bool(cookie.get("secure")), bool(cookie.get("httpOnly")),
                   cookie.get("sameSite"), f"https://{domain}/", None)

    found = sorted(providers.values(), key=lambda item: (item["confidence"] != "high", item["name"], item["service"]))
    primary = found[0] if found else None
    saved_cookies = sorted(cookies.values(), key=lambda item: (item["name"].lower(), item["domain"], item["path"]))
    return {"version": VERSION, "detected": bool(primary),
            "status": "detected" if primary else "not_observed" if observed_responses or cookies else "insufficient_evidence",
            "provider": primary["name"] if primary else None,
            "service": primary["service"] if primary else None,
            "providers": found, "applications": application_cookie_signals(saved_cookies),
            "cookies": saved_cookies}
