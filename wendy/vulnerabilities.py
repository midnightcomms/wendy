"""OSV and NVD lookups. Failed external lookups do not fail site captures."""

from __future__ import annotations

import json
import re
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request

from . import settings_store
from .provider_http import urlopen


_OSV_SEVERITIES = {"CRITICAL": "CRITICAL", "HIGH": "HIGH", "MODERATE": "MEDIUM",
                   "MEDIUM": "MEDIUM", "LOW": "LOW"}


def _osv_severity(vulnerability: dict) -> str | None:
    """Use the publisher's qualitative label; CVSS vectors are not numeric scores."""
    label = (vulnerability.get("database_specific") or {}).get("severity")
    return _OSV_SEVERITIES.get(str(label).upper())


def lookup_osv_severity(vulnerability_id: str) -> str | None:
    """Fetch only a known OSV identifier when filling archived advisory ratings."""
    if not re.fullmatch(r"[A-Za-z0-9:_.-]{1,100}", vulnerability_id):
        raise ValueError("Invalid OSV vulnerability identifier")
    result = _json_request("https://api.osv.dev/v1/vulns/" + quote(vulnerability_id, safe=""))
    if result.get("id") != vulnerability_id:
        raise ValueError("OSV returned a different vulnerability")
    return _osv_severity(result)


def _json_request(url: str, body: dict | None = None, headers: dict[str, str] | None = None) -> dict:
    data = json.dumps(body).encode() if body is not None else None
    request = Request(url, data=data, headers={"User-Agent": "Wendy/0.1", "Content-Type": "application/json", **(headers or {})})
    with urlopen(request, timeout=8) as response:
        return json.load(response)


def _direct_nvd_match(vulnerability: dict, cpe: str) -> bool:
    product = ":".join(cpe.split(":")[:5])
    def walk(node: dict) -> bool:
        for match in node.get("cpeMatch", []):
            if match.get("vulnerable") and ":".join(match.get("criteria", "").split(":")[:5]) == product:
                return True
        return any(walk(child) for child in node.get("children", []))
    return any(walk(node) for config in vulnerability.get("configurations", []) for node in config.get("nodes", []))


def _nvd_cvss(metrics: dict) -> dict:
    """Keep the best available NVD Base assessment with its original vector."""
    for name in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
        candidates = metrics.get(name) or []
        if not candidates:
            continue
        metric = next((item for item in candidates if item.get("type") == "Primary"), candidates[0])
        data = metric.get("cvssData") or {}
        score, vector = data.get("baseScore"), data.get("vectorString")
        version = data.get("version")
        if isinstance(score, (int, float)) and 0 <= score <= 10 and isinstance(vector, str) and version in {"4.0", "3.1", "3.0"}:
            return {"severity": data.get("baseSeverity") or metric.get("baseSeverity"),
                    "cvss_version": version, "cvss_score": float(score), "cvss_vector": vector}
    return {}


def lookup_vulnerabilities(components: list[dict], errors: list[str] | None = None) -> list[dict]:
    findings = []
    for index, component in enumerate(components[:40]):
        if component.get("purl") and component.get("version") and component.get("ecosystem") in {"npm", "pypi", "gem", "maven", "nuget"}:
            try:
                result = _json_request("https://api.osv.dev/v1/query", {"package": {"purl": component["purl"]}})
                for vuln in result.get("vulns", [])[:50]:
                    aliases = vuln.get("aliases") or []
                    cve = next((alias for alias in aliases if alias.startswith("CVE-")), None)
                    findings.append({"component_index": index, "vuln_id": vuln["id"], "cve_id": cve,
                                     "summary": vuln.get("summary", ""), "severity": _osv_severity(vuln), "source": "OSV",
                                     "url": f"https://osv.dev/vulnerability/{quote(vuln['id'])}", "match_status": "package-version match"})
            except (HTTPError, URLError, TimeoutError, ValueError, KeyError) as exc:
                if errors is not None:
                    errors.append(f"OSV lookup failed for {component['name']}: {exc}")
        elif component.get("cpe"):
            try:
                headers = {}
                api_key = settings_store.get_key("NVD_API_KEY")
                if api_key:
                    headers["apiKey"] = api_key
                url = "https://services.nvd.nist.gov/rest/json/cves/2.0?cpeName=" + quote(component["cpe"], safe="") + "&resultsPerPage=2000"
                result = _json_request(url, headers=headers)
                for item in result.get("vulnerabilities", []):
                    vuln = item["cve"]
                    if not _direct_nvd_match(vuln, component["cpe"]):
                        continue
                    descriptions = vuln.get("descriptions") or []
                    summary = next((d["value"] for d in descriptions if d.get("lang") == "en"), "")
                    cvss = _nvd_cvss(vuln.get("metrics", {}))
                    findings.append({"component_index": index, "vuln_id": vuln["id"], "cve_id": vuln["id"],
                                     "summary": summary, "severity": cvss.get("severity"), "source": "NVD", **cvss,
                                     "url": f"https://nvd.nist.gov/vuln/detail/{quote(vuln['id'])}",
                                     "match_status": "potential header fingerprint match"})
                if result.get("totalResults", 0) > len(result.get("vulnerabilities", [])) and errors is not None:
                    errors.append(f"NVD results were truncated for {component['name']}")
            except (HTTPError, URLError, TimeoutError, ValueError, KeyError) as exc:
                if errors is not None:
                    errors.append(f"NVD lookup failed for {component['name']}: {exc}")
    return findings
