"""Approximate GeoIP and ASN enrichment from the public ipwho.is API."""

from __future__ import annotations

import ipaddress
import json
from urllib.request import Request

from .provider_http import urlopen


SOURCE = "ipwho.is"


def normalize_result(ip: str, payload: dict) -> dict:
    if payload.get("success") is not True:
        raise ValueError(payload.get("message") or "IP lookup failed")
    if payload.get("ip"):
        try:
            if ipaddress.ip_address(payload["ip"]) != ipaddress.ip_address(ip):
                raise ValueError("IP lookup returned a different address")
        except (TypeError, ipaddress.AddressValueError) as exc:
            raise ValueError("IP lookup returned an invalid address") from exc
    connection = payload.get("connection") or {}
    asn = connection.get("asn")
    if asn is not None:
        asn = "AS" + str(asn).removeprefix("AS")
    latitude = payload.get("latitude")
    longitude = payload.get("longitude")
    if isinstance(latitude, bool) or not isinstance(latitude, (int, float)) or not -90 <= latitude <= 90:
        latitude = None
    if isinstance(longitude, bool) or not isinstance(longitude, (int, float)) or not -180 <= longitude <= 180:
        longitude = None
    return {
        "ip": ip, "asn": asn, "org": connection.get("org"), "isp": connection.get("isp"),
        "country": payload.get("country"), "country_code": payload.get("country_code"),
        "region": payload.get("region"), "city": payload.get("city"),
        "latitude": latitude, "longitude": longitude, "source": SOURCE,
    }


def lookup(ip: str) -> dict:
    address = ipaddress.ip_address(ip)
    if not address.is_global:
        raise ValueError("Only public IP addresses can be enriched")
    request = Request(f"https://ipwho.is/{address}", headers={
        "User-Agent": "Wendy/0.1", "Accept": "application/json",
    })
    with urlopen(request, timeout=8) as response:
        body = response.read(65537)
        if len(body) > 65536:
            raise ValueError("IP lookup response exceeds size limit")
    return normalize_result(str(address), json.loads(body))
