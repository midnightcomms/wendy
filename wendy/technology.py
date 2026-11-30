"""Evidence-led technology detection from saved page sources and bounded runtime probes."""

from __future__ import annotations

import re
from dataclasses import dataclass
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urljoin, urlsplit, urlunsplit

from . import artifact_store
from .technology_catalog import CURATED_RULES, package_rules


VERSION = 12
CHUNK_SIZE = 256 * 1024
OVERLAP = 4096


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    category: str
    channel: str
    pattern: str
    confidence: str = "medium"
    purl: str | None = None
    first_party_only: bool = False
    excerpt_mode: str = "context"
    reference: str | None = None


# Wendy-authored fingerprints. A source match means delivered code contains a
# technology; only a runtime match claims that the page was observed using it.
_BASE_RULES = (
    Rule("react-dom-source", "React", "JavaScript framework", "script", r"\breact-dom\b"),
    Rule("react-source", "React", "JavaScript framework", "script", r"\breact(?:\.production(?:\.min)?)?\.js\b"),
    Rule("react-core-export-version", "React", "JavaScript framework", "correlated-script",
         r"\b([A-Za-z_$][\w$]*)\.version\s*=\s*['\"](\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)['\"]",
         "high", "pkg:npm/react@{version}", excerpt_mode="match",
         reference="https://react.dev/versions"),
    Rule("react-dom-renderer-version", "React DOM", "JavaScript framework", "script",
         r"\bversion\s*:\s*['\"](\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)['\"]\s*,\s*rendererPackageName\s*:\s*['\"]react-dom['\"]",
         "high", "pkg:npm/react-dom@{version}", excerpt_mode="match",
         reference="https://react.dev/versions"),
    Rule("vue-runtime-source", "Vue", "JavaScript framework", "script", r"@vue/runtime-dom|\bVue\.js\s+v?[0-9]"),
    Rule("vue-version-banner", "Vue", "JavaScript framework", "script",
         r"\bVue\.js\s+v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)(?![\d.])",
         "high", "pkg:npm/vue@{version}", excerpt_mode="match",
         reference="https://github.com/vuejs/core/blob/main/packages/vue/package.json"),
    Rule("angular-core-source", "Angular", "JavaScript framework", "script", r"@angular/core"),
    Rule("svelte-source", "Svelte", "JavaScript framework", "script", r"svelte/internal"),
    Rule("preact-source", "Preact", "JavaScript framework", "script", r"\bpreact/(?:compat|hooks|jsx-runtime)\b"),
    Rule("jquery-banner", "jQuery", "JavaScript library", "script",
         r"jQuery JavaScript Library v(\d+\.\d+(?:\.\d+)?)", "high", "pkg:npm/jquery@{version}"),
    Rule("bootstrap-banner", "Bootstrap", "CSS framework", "style",
         r"Bootstrap\s+v(\d+\.\d+(?:\.\d+)?)", "high", "pkg:npm/bootstrap@{version}"),
    Rule("webpack-runtime", "Webpack", "Build tool", "script", r"\b__webpack_require__\b", "medium", first_party_only=True),
    Rule("next-data", "Next.js", "JavaScript framework", "html", r"id=[\"']__NEXT_DATA__[\"']", "high"),
    Rule("nuxt-data", "Nuxt", "JavaScript framework", "html", r"\b__NUXT__\b", "medium"),
    Rule("gatsby-root", "Gatsby", "JavaScript framework", "html", r"id=[\"']___gatsby[\"']", "high"),
    Rule("next-assets", "Next.js", "JavaScript framework", "url", r"/_next/(?:static|data)/", "medium", first_party_only=True),
    Rule("nuxt-assets", "Nuxt", "JavaScript framework", "url", r"/_nuxt/", "medium", first_party_only=True),
    Rule("wix-request-header", "Wix", "Site builder", "header", r"^x-wix-request-id:\s*\S+", "high", first_party_only=True),
    Rule("wix-thunderbolt-asset", "Wix", "Site builder", "url",
         r"^https?://static\.parastorage\.com/services/wix-thunderbolt/", "medium"),
    Rule("wix-first-party-api", "Wix", "Site builder", "url",
         r"^https?://[^/]+/_api/wix-code/", "high", first_party_only=True),
    Rule("mpulse-loader", "Akamai mPulse (Boomerang)", "Real user monitoring", "html",
         r"(?:https?:)?//(?:c|s|s2)\.go-mpulse\.net/boomerang/", "high", excerpt_mode="match",
         reference="https://techdocs.akamai.com/mpulse-boomerang/docs/implementation"),
    Rule("mpulse-app-key-marker", "Akamai mPulse (Boomerang)", "Real user monitoring", "html",
         r"\b(?:window\.)?BOOMR_API_key\s*=", "medium", excerpt_mode="match",
         reference="https://techdocs.akamai.com/mpulse-boomerang/docs/implementation"),
    Rule("sentry-browser-sdk", "Sentry", "Monitoring", "url",
         r"^https?://browser\.sentry-cdn\.com/(\d+\.\d+\.\d+)/[^?#]+\.js(?:[?#]|$)", "high"),
    Rule("cdnjs-asset", "cdnjs", "CDN", "url", r"^https?://cdnjs\.cloudflare\.com/ajax/libs/", "high"),
    Rule("onsen-ui-asset", "Onsen UI", "Mobile framework", "url",
         r"^https?://[^/]+/[^?#]*(?:angular-)?onsenui(?:\.min)?\.js(?:[?#]|$)", "high"),
    Rule("react-wix-package", "React", "JavaScript framework", "url",
         r"^https?://static\.parastorage\.com/unpkg/react@(\d+\.\d+\.\d+)/", "high", "pkg:npm/react@{version}"),
    Rule("react-dom-wix-package", "React DOM", "JavaScript framework", "url",
         r"^https?://static\.parastorage\.com/unpkg/react-dom@(\d+\.\d+\.\d+)/", "high", "pkg:npm/react-dom@{version}"),
    Rule("lodash-wix-package", "Lodash", "JavaScript library", "url",
         r"^https?://static\.parastorage\.com/unpkg/lodash@(\d+\.\d+\.\d+)/", "high", "pkg:npm/lodash@{version}"),
    Rule("gtm-script", "Google Tag Manager", "Analytics integration", "url",
         r"^https?://www\.googletagmanager\.com/gtm\.js(?:\?|$)", "high"),
    Rule("gtm-script-tag", "Google Tag Manager", "Analytics integration", "html",
         r"<script\b[^>]*\bsrc=[\"']https?://www\.googletagmanager\.com/gtm\.js(?:\?[^\"']*)?[\"']", "medium"),
    Rule("google-analytics-gtag", "Google Analytics", "Analytics integration", "url",
         r"^https?://www\.googletagmanager\.com/gtag/js(?:\?|$)", "high"),
    Rule("google-analytics-script", "Google Analytics", "Analytics integration", "url",
         r"^https?://www\.google-analytics\.com/analytics\.js(?:\?|$)", "high"),
    Rule("google-analytics-collection", "Google Analytics", "Analytics integration", "url",
         r"^https?://(?:[a-z0-9-]+\.)?google-analytics\.com/(?:g/collect|collect)(?:\?|$)", "high"),
    Rule("google-adsense-script", "Google AdSense", "Advertising", "url",
         r"^https?://pagead2\.googlesyndication\.com/pagead/js/adsbygoogle\.js(?:\?|$)", "high"),
    Rule("google-ads-conversion", "Google Ads Conversion", "Advertising", "url",
         r"^https?://pagead2\.googlesyndication\.com/pagead/conversion/", "high"),
    Rule("doubleclick-floodlight", "DoubleClick Floodlight", "Advertising", "url",
         r"^https?://(?:ad|fls)\.doubleclick\.net/(?:activity|activityi)(?:[;/]|$)", "high"),
    Rule("doubleclick-measurement", "DoubleClick", "Advertising", "url",
         r"^https?://ad\.doubleclick\.net/ccm/s/collect(?:\?|$)", "high"),
    Rule("cloudflare-bot-cookie", "Cloudflare Bot Management", "Security", "cookie",
         r"^__cf_bm$", "high", first_party_only=True),
    Rule("shopify-header", "Shopify", "Commerce platform", "header", r"^x-shopify-stage:\s*.+", "high", first_party_only=True),
    Rule("drupal-header", "Drupal", "CMS", "header", r"^x-drupal-cache:\s*.+", "high", first_party_only=True),
    Rule("magento-header", "Magento", "Commerce platform", "header", r"^x-magento-cache-debug:\s*.+", "high", first_party_only=True),
    Rule("laravel-cookie", "Laravel", "Application framework", "cookie", r"^laravel_session$", "medium", first_party_only=True),
    Rule("wordpress-cookie", "WordPress", "CMS", "cookie", r"^wordpress_logged_in_[0-9a-f]+$", "high", first_party_only=True),
    Rule("woocommerce-cookie", "WooCommerce", "Commerce platform", "cookie", r"^woocommerce_items_in_cart$", "high", first_party_only=True),
    Rule("generator-wordpress", "WordPress", "CMS", "meta", r"\bWordPress\s*(\d+\.\d+(?:\.\d+)?)?", "high"),
    Rule("generator-drupal", "Drupal", "CMS", "meta", r"\bDrupal\s*(\d+\.\d+(?:\.\d+)?)?", "high"),
    Rule("generator-hugo", "Hugo", "Site generator", "meta", r"\bHugo\s*(\d+\.\d+(?:\.\d+)?)?", "high"),
    Rule("generator-webflow", "Webflow", "Site builder", "meta", r"\bWebflow\b", "high"),
    Rule("angular-dom", "Angular", "JavaScript framework", "attribute", r"^ng-version=(\d+\.\d+(?:\.\d+)?)$", "high", "pkg:npm/@angular/core@{version}"),
    Rule("vue-dom", "Vue", "JavaScript framework", "attribute", r"^data-v-app$", "high"),
)
RULES = _BASE_RULES + tuple(
    Rule(id, name, category, channel, pattern, confidence, purl,
         first_party_only, "match", reference)
    for id, name, category, channel, pattern, confidence, reference,
        first_party_only, purl in CURATED_RULES + package_rules()
)
_COMPILED = [(rule, re.compile(rule.pattern, re.I)) for rule in RULES]
_RULE_BY_ID = {rule.id: rule for rule in RULES}
_REACT_CORE_VERSION = re.compile(_RULE_BY_ID["react-core-export-version"].pattern, re.I)
_RUNTIME = {
    "BOOMR.version": ("Akamai mPulse (Boomerang)", "Real user monitoring"),
    "react-fiber": ("React", "JavaScript framework"),
    "React.version": ("React", "JavaScript framework"),
    "ReactDOM.version": ("React DOM", "JavaScript framework"),
    "vue-app": ("Vue", "JavaScript framework"),
    "Vue.version": ("Vue", "JavaScript framework"),
    "angular.version.full": ("Angular", "JavaScript framework"),
    "ng-version": ("Angular", "JavaScript framework"),
    "jQuery.fn.jquery": ("jQuery", "JavaScript library"),
    "Shopify.theme": ("Shopify", "Commerce platform"),
    "__NEXT_DATA__": ("Next.js", "JavaScript framework"),
    "__NUXT__": ("Nuxt", "JavaScript framework"),
}


class _PageSignals(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.meta: list[str] = []
        self.attributes: list[str] = []
        self.asset_urls: list[str] = []

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        if tag == "meta" and (values.get("name") or "").lower() == "generator":
            self.meta.append(values.get("content") or "")
        if values.get("ng-version"):
            self.attributes.append("ng-version=" + values["ng-version"])
        if "data-v-app" in values:
            self.attributes.append("data-v-app")
        if tag == "script" and values.get("src"):
            self.asset_urls.append(values["src"])
        if tag == "link" and values.get("href"):
            rel = (values.get("rel") or "").lower().split()
            if set(rel) & {"stylesheet", "preload", "modulepreload"}:
                self.asset_urls.append(values["href"])


def _host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def _first_party(url: str, site_host: str) -> bool:
    host = _host(url)
    site = site_host.removeprefix("www.")
    return bool(host and (host == site or host == "www." + site or host.endswith("." + site)))


def _version(match: re.Match) -> str | None:
    if not match.lastindex:
        return None
    value = (match.group(1) or "").strip()
    return value if re.fullmatch(r"\d+(?:\.[0-9A-Za-z-]+){1,4}", value) else None


def _excerpt(text: str, match: re.Match) -> str:
    fragment = text[max(0, match.start() - 45):min(len(text), match.end() + 55)]
    return re.sub(r"\s+", " ", fragment).strip()[:180]


def _evidence_url(url: str | None) -> str | None:
    if not url:
        return url
    try:
        parts = urlsplit(url)
        path = re.sub(r"(?<=/boomerang/)[^/]+", "[client identifier]", parts.path)
        return urlunsplit((parts.scheme, parts.netloc, path, "", ""))
    except ValueError:
        return None


def analyze(final_url: str, raw_html: str, rendered_html: str, responses: list[dict],
            header_fields: list[dict], cookie_names: list[str], runtime: dict | None,
            artifact_root: Path) -> dict:
    """Analyze all saved script/style bodies using bounded memory, without fetching URLs."""
    site_host = _host(final_url)
    evidence: dict[str, list[dict]] = {}
    seen: set[tuple] = set()
    unreadable: list[str] = []
    analyzed_files = 0
    runtime = runtime or {}

    def emit(rule: Rule, match: re.Match | None, value: str, scope: str,
             url: str | None = None, response_index: int | None = None,
             sha1: str | None = None, version: str | None = None,
             confidence: str | None = None):
        key = (rule.id, response_index, url, value[:180])
        if key in seen:
            return
        seen.add(key)
        evidence.setdefault(rule.name, []).append({
            "rule": rule.id, "kind": rule.channel, "scope": scope,
            "confidence": confidence or rule.confidence, "version": version if version is not None else _version(match) if match else None,
            "excerpt": (match.group(0)[:180] if rule.excerpt_mode == "match" else _excerpt(value, match))
                       if match else value[:180],
            "url": _evidence_url(url), "response_index": response_index, "sha1": sha1,
            "reference": rule.reference,
        })

    def match_text(channel: str, text: str, scope: str, url: str | None = None,
                   response_index: int | None = None, sha1: str | None = None,
                   matched_rules: set[str] | None = None,
                   confidence: str | None = None):
        for rule, pattern in _COMPILED:
            if rule.channel != channel or (rule.first_party_only and scope in {"external asset", "declared external asset"}):
                continue
            if matched_rules is not None and rule.id in matched_rules:
                continue
            match = pattern.search(text)
            if match:
                emit(rule, match, text, scope, url, response_index, sha1,
                     confidence=confidence)
                if matched_rules is not None:
                    matched_rules.add(rule.id)

    def match_react_core_version(text: str, scope: str, url: str,
                                 response_index: int | None, sha1: str | None,
                                 matched_rules: set[str]):
        rule = _RULE_BY_ID["react-core-export-version"]
        if rule.id in matched_rules:
            return
        for match in _REACT_CORE_VERSION.finditer(text):
            export = re.escape(match.group(1))
            before = text[max(0, match.start() - 3000):match.start()]
            signatures = (
                ("createElement", 3000),
                ("createContext", 3000),
                ("useEffect", 1200),
                ("useState", 1200),
            )
            if not all(re.search(r"\b" + export + r"\." + member + r"\s*=",
                                 before[-distance:])
                       for member, distance in signatures):
                continue
            emit(rule, match, text, scope, url, response_index, sha1,
                 version=match.group(2))
            matched_rules.add(rule.id)
            return

    match_text("html", raw_html, "site markup", final_url)
    if rendered_html != raw_html:
        match_text("html", rendered_html, "rendered DOM", final_url)
    parser = _PageSignals()
    parser.feed(raw_html)
    if rendered_html != raw_html:
        parser.feed(rendered_html)
    for item in parser.meta:
        match_text("meta", item, "site markup", final_url)
    for item in parser.attributes:
        match_text("attribute", item, "rendered DOM", final_url)
    for declared in dict.fromkeys(parser.asset_urls):
        asset_url = urljoin(final_url, declared)
        try:
            scheme = urlsplit(asset_url).scheme
        except ValueError:
            continue
        if scheme not in {"http", "https"}:
            continue
        scope = "declared first-party asset" if _first_party(asset_url, site_host) else "declared external asset"
        match_text("url", asset_url, scope, asset_url, confidence="medium")

    for response in responses:
        url = response.get("response_url") or response.get("url") or ""
        scope = "first-party bundle" if _first_party(url, site_host) else "external asset"
        match_text("url", url, scope, url, response.get("response_index"), response.get("body_sha1"))
        if response.get("resource_type") not in {"script", "stylesheet"}:
            continue
        path_value = response.get("body_path")
        if not path_value:
            continue
        path = Path(path_value)
        try:
            if not path.resolve().is_relative_to(artifact_root.resolve()):
                raise OSError("body path outside scan archive")
            channel = "script" if response["resource_type"] == "script" else "style"
            matched: set[str] = set()
            carry = ""
            with artifact_store.open_gzip_text(path) as body:
                while chunk := body.read(CHUNK_SIZE):
                    text = carry + chunk
                    match_text(channel, text, scope, url, response.get("response_index"),
                               response.get("body_sha1"), matched)
                    if channel == "script":
                        match_react_core_version(text, scope, url, response.get("response_index"),
                                                 response.get("body_sha1"), matched)
                    carry = text[-OVERLAP:]
            analyzed_files += 1
        except (OSError, EOFError, UnicodeError):
            unreadable.append(url)

    for row in header_fields:
        url = row.get("response_url") or ""
        scope = "site header" if _first_party(url, site_host) else "external asset"
        value = str(row.get("name") or "") + ": " + str(row.get("value") or "")
        match_text("header", value, scope, url, row.get("response_index"))
    for cookie in cookie_names:
        match_text("cookie", str(cookie), "site cookie", final_url)
    for item in runtime.get("signals") or []:
        marker = str(item.get("marker") or "")
        if marker not in _RUNTIME:
            continue
        name, category = _RUNTIME[marker]
        version = str(item.get("version") or "")
        if version and not re.fullmatch(r"\d+(?:\.[0-9A-Za-z-]+){1,4}", version):
            version = ""
        rule = Rule("runtime-" + marker, name, category, "runtime", marker, "high")
        emit(rule, None, marker + (" " + version if version else ""), "active runtime",
             final_url, version=version or None)

    findings = []
    rank = {"low": 1, "medium": 2, "high": 3}
    scope_rank = {"declared external asset": 0, "external asset": 1,
                  "declared first-party asset": 1, "first-party bundle": 2, "site header": 3,
                  "site cookie": 3, "site markup": 3, "rendered DOM": 3, "active runtime": 4}
    for name, items in evidence.items():
        rule = next((_RULE_BY_ID[item["rule"]] for item in items if item["rule"] in _RULE_BY_ID), None)
        category = rule.category if rule else _RUNTIME[items[0]["rule"].removeprefix("runtime-")][1]
        versions = {item["version"] for item in items if item["version"]}
        version = next(iter(versions)) if len(versions) == 1 else None
        purl = next((r.purl.format(version=version) for r in RULES
                     if r.name == name and r.purl and version and any(item["rule"] == r.id for item in items)), None)
        confidence = max((item["confidence"] for item in items), key=rank.__getitem__)
        scope = max((item["scope"] for item in items), key=scope_rank.__getitem__)
        findings.append({"name": name, "category": category, "scope": scope,
                         "confidence": confidence, "version": version,
                         "versions": sorted(versions), "version_conflict": len(versions) > 1,
                         "purl": purl, "evidence": items})
    findings.sort(key=lambda item: (item["category"], item["name"].lower()))
    return {"version": VERSION, "findings": findings, "analyzed_files": analyzed_files,
            "unreadable": unreadable, "runtime_available": bool(runtime.get("version")),
            "runtime_checked_nodes": runtime.get("checked_nodes"),
            "runtime_truncated": bool(runtime.get("truncated")),
            "runtime_error": runtime.get("error")}


RUNTIME_PROBE = r"""() => {
  const signals = [];
  const add = (marker, version) => {
    if (!signals.some(item => item.marker === marker)) signals.push({marker, version: typeof version === 'string' ? version.slice(0, 40) : null});
  };
  const ownValue = path => {
    let value = window;
    for (const part of path.split('.')) {
      if (value === null || (typeof value !== 'object' && typeof value !== 'function')) return null;
      const descriptor = Object.getOwnPropertyDescriptor(value, part);
      if (!descriptor || !Object.prototype.hasOwnProperty.call(descriptor, 'value')) return null;
      value = descriptor.value;
    }
    return value;
  };
  for (const path of ['React.version', 'ReactDOM.version', 'Vue.version', 'angular.version.full', 'jQuery.fn.jquery', 'BOOMR.version']) {
    const version = ownValue(path);
    if (typeof version === 'string') add(path, version);
  }
  if (ownValue('Shopify.theme')) add('Shopify.theme');
  if (ownValue('__NEXT_DATA__')) add('__NEXT_DATA__');
  if (ownValue('__NUXT__')) add('__NUXT__');
  const walker = document.createTreeWalker(document.documentElement, NodeFilter.SHOW_ELEMENT);
  let element, checked = 0, truncated = false;
  while ((element = walker.nextNode())) {
    if (++checked > 5000) { truncated = true; break; }
    if (element.hasAttribute('ng-version')) add('ng-version', element.getAttribute('ng-version'));
    if (Object.getOwnPropertyDescriptor(element, '__vue_app__')) add('vue-app');
    if (Object.keys(element).some(key => key.startsWith('__reactFiber$') || key.startsWith('__reactContainer$'))) add('react-fiber');
  }
  return {version: 2, signals, checked_nodes: checked, truncated};
}"""


def runtime_snapshot(page) -> dict:
    """Read selected page properties without invoking getters or site functions."""
    try:
        return page.evaluate(RUNTIME_PROBE)
    except Exception as exc:
        return {"version": 2, "signals": [], "error": str(exc).splitlines()[0][:200]}
