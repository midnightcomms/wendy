"""Small-batch, public FIRST EPSS lookups for observed CVE identifiers."""

from __future__ import annotations

import json
import re
from datetime import date
from urllib.parse import urlencode
from urllib.request import Request

from .provider_http import urlopen


API_URL = "https://api.first.org/data/v1/epss"
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)
MAX_CVES = 80
MAX_CVE_QUERY_CHARS = 1900  # FIRST permits at most 2,000 characters including commas.


def valid_cve(value: str | None) -> str | None:
    candidate = str(value or "").upper()
    return candidate if len(candidate) <= 32 and CVE_RE.fullmatch(candidate) else None


def lookup(cves: list[str]) -> dict[str, dict]:
    """Return valid API matches only; omitted CVEs have no published EPSS score."""
    normalized = list(dict.fromkeys(filter(None, (valid_cve(cve) for cve in cves))))
    if not normalized or len(normalized) > MAX_CVES or len(",".join(normalized)) > MAX_CVE_QUERY_CHARS:
        raise ValueError("EPSS lookup requires 1 to 80 valid CVEs within the API query limit")
    url = API_URL + "?" + urlencode({"cve": ",".join(normalized), "limit": MAX_CVES})
    with urlopen(Request(url, headers={"User-Agent": "Wendy/0.1", "Accept": "application/json"}), timeout=10) as response:
        payload = json.load(response)
    if payload.get("status") != "OK" or not isinstance(payload.get("data"), list):
        raise ValueError("FIRST EPSS returned an invalid response")
    if payload.get("total", 0) > len(payload["data"]):
        raise ValueError("FIRST EPSS response was truncated")
    requested = set(normalized)
    results = {}
    for item in payload["data"]:
        if not isinstance(item, dict):
            continue
        cve = valid_cve(item.get("cve"))
        if cve not in requested:
            continue
        try:
            probability = float(item["epss"])
            percentile = float(item["percentile"])
            score_date = date.fromisoformat(item["date"]).isoformat()
        except (KeyError, TypeError, ValueError):
            continue
        if not (0 <= probability <= 1 and 0 <= percentile <= 1):
            continue
        results[cve] = {"epss": probability, "percentile": percentile, "score_date": score_date}
    return results
