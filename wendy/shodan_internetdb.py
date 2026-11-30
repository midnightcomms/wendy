"""Public IP enrichment from Shodan's keyless InternetDB API."""

from __future__ import annotations

import ipaddress
import json
from urllib.error import HTTPError
from urllib.request import Request

from .provider_http import urlopen


SOURCE = "internetdb.shodan.io"


def normalize_result(ip: str, payload: dict) -> dict:
    address = ipaddress.ip_address(ip)
    if not isinstance(payload, dict):
        raise ValueError("InternetDB returned a different IP address")
    try:
        returned_address = ipaddress.ip_address(payload.get("ip"))
    except (TypeError, ValueError) as exc:
        raise ValueError("InternetDB returned an invalid IP address") from exc
    if returned_address != address:
        raise ValueError("InternetDB returned a different IP address")
    result = {"ip": str(address), "source": SOURCE}
    for key in ("cpes", "hostnames", "tags", "vulns"):
        values = payload.get(key)
        if not isinstance(values, list) or any(not isinstance(value, str) for value in values):
            raise ValueError(f"InternetDB returned invalid {key}")
        result[key] = values
    ports = payload.get("ports")
    if not isinstance(ports, list) or any(type(port) is not int or not 1 <= port <= 65535 for port in ports):
        raise ValueError("InternetDB returned invalid ports")
    result["ports"] = ports
    return result


def lookup(ip: str) -> dict | None:
    address = ipaddress.ip_address(ip)
    if not address.is_global:
        raise ValueError("InternetDB only supports public IP addresses")
    request = Request(f"https://{SOURCE}/{address}", headers={
        "User-Agent": "Wendy/0.1", "Accept": "application/json",
    })
    try:
        with urlopen(request, timeout=8) as response:
            body = response.read(262145)
            if len(body) > 262144:
                raise ValueError("InternetDB response exceeds size limit")
    except HTTPError as exc:
        if exc.code == 404:
            return None
        raise
    return normalize_result(str(address), json.loads(body))
