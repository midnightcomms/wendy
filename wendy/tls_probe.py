"""TLS certificate, SAN, JA3S, and JA4S observation for a pinned public IP."""

from __future__ import annotations

import hashlib
import re
import socket
import ssl
import subprocess
from urllib.parse import urlsplit

from .network import RestrictedProxy, UnsafeDestination, connect_public


def _hello_bytes(output: str, direction: str) -> bytes | None:
    lines = output.splitlines()
    for index, line in enumerate(lines):
        if line.startswith(direction) and "ServerHello" in line:
            chunks = []
            for next_line in lines[index + 1:]:
                stripped = next_line.strip()
                if not re.fullmatch(r"(?:[0-9a-fA-F]{2}(?:\s+|$))+", stripped):
                    break
                chunks.extend(stripped.split())
            try:
                return bytes.fromhex("".join(chunks))
            except ValueError:
                return None
    return None


def fingerprints(server_hello: bytes, alpn: str | None = None) -> dict[str, str]:
    if len(server_hello) < 44 or server_hello[0] != 2:
        raise ValueError("Invalid TLS ServerHello")
    total = int.from_bytes(server_hello[1:4], "big")
    if len(server_hello) < total + 4:
        raise ValueError("Truncated TLS ServerHello")
    pos = 4
    legacy_version = int.from_bytes(server_hello[pos:pos + 2], "big")
    pos += 34  # protocol version plus random
    session_len = server_hello[pos]
    pos += 1 + session_len
    cipher = int.from_bytes(server_hello[pos:pos + 2], "big")
    pos += 3  # cipher plus compression method
    extensions: list[int] = []
    selected_version = legacy_version
    if pos + 2 <= len(server_hello):
        ext_len = int.from_bytes(server_hello[pos:pos + 2], "big")
        pos += 2
        end = min(pos + ext_len, len(server_hello))
        while pos + 4 <= end:
            kind = int.from_bytes(server_hello[pos:pos + 2], "big")
            size = int.from_bytes(server_hello[pos + 2:pos + 4], "big")
            pos += 4
            if pos + size > end:
                break
            value = server_hello[pos:pos + size]
            pos += size
            extensions.append(kind)
            if kind == 43 and len(value) >= 2:
                selected_version = int.from_bytes(value[:2], "big")
    def grease(value: int) -> bool:
        return value >> 8 == value & 0xff and value & 0x0f0f == 0x0a0a
    ja3_raw = f"{legacy_version},{cipher}," + "-".join(str(ext) for ext in extensions if not grease(ext))
    version = {0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10"}.get(selected_version, "00")
    alpn_part = (alpn[0] + alpn[-1]) if alpn else "00"
    extension_hex = ",".join(f"{ext:04x}" for ext in extensions)
    extension_hash = hashlib.sha256(extension_hex.encode()).hexdigest()[:12] if extensions else "000000000000"
    prefix = f"t{version}{min(len(extensions), 99):02d}{alpn_part}_{cipher:04x}_"
    return {
        "ja3s": hashlib.md5(ja3_raw.encode(), usedforsecurity=False).hexdigest(),
        "ja3s_raw": ja3_raw,
        "ja4s": prefix + extension_hash,
        "ja4s_raw": prefix + extension_hex,
    }


def _verify_certificate(host: str, address: str | None, port: int,
                        proxy: RestrictedProxy | None = None) -> dict:
    """Verify the chain and requested hostname using the scanner's system CA store."""
    result: dict = {"certificate_trusted": None}
    try:
        context = ssl.create_default_context()
        context.set_alpn_protocols(["h2", "http/1.1"])
        raw_socket = proxy.connect_target(host, port)[0] if proxy and proxy.mode == "tor" else socket.create_connection((address, port), timeout=8)
        with raw_socket as raw:
            with context.wrap_socket(raw, server_hostname=host) as connection:
                cert = connection.getpeercert()
                der = connection.getpeercert(binary_form=True)
                result.update({
                    "certificate_trusted": True,
                    "tls_version": connection.version(), "cipher": connection.cipher()[0],
                    "alpn": connection.selected_alpn_protocol(),
                    "certificate": {
                        "subject": cert.get("subject"), "issuer": cert.get("issuer"),
                        "serial": cert.get("serialNumber"), "not_before": cert.get("notBefore"),
                        "not_after": cert.get("notAfter"),
                        "sha256": hashlib.sha256(der).hexdigest(),
                        "dns_sans": sorted({value for kind, value in cert.get("subjectAltName", []) if kind == "DNS"}),
                        "ip_sans": sorted({value for kind, value in cert.get("subjectAltName", []) if kind == "IP Address"}),
                        "uri_sans": sorted({value for kind, value in cert.get("subjectAltName", []) if kind == "URI"}),
                    },
                })
    except ssl.SSLCertVerificationError as exc:
        result["certificate_trusted"] = False
        result["certificate_trust_reason"] = (exc.verify_message or str(exc))[:300]
        result["certificate_verify_code"] = exc.verify_code
        result["certificate_error"] = str(exc)[:300]
    except (OSError, ssl.SSLError, UnsafeDestination) as exc:
        result["certificate_error"] = str(exc)[:300]
    return result


def probe_tls(url: str, proxy: RestrictedProxy | None = None) -> tuple[dict, str | None]:
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname:
        return {"status": "not applicable", "reason": "Final URL is not HTTPS",
                "certificate_trusted": None}, None
    host = parts.hostname
    port = parts.port or 443
    result: dict = {"status": "observed", "probe_host": host, "probe_port": port,
                    "certificate_trusted": None}
    try:
        raw_probe, address = proxy.connect_target(host, port) if proxy and proxy.mode == "tor" else connect_public(host, port)
    except (UnsafeDestination, OSError) as exc:
        result["status"] = "unavailable"
        result["certificate_error"] = str(exc)[:300]
        return result, None
    raw_probe.close()
    if address:
        result["probe_ip"] = address
    elif proxy and proxy.mode == "tor":
        result["probe_transport"] = "tor"
    result.update(_verify_certificate(host, address, port, proxy))
    connect_to = (f"[{address}]:{port}" if ":" in address else f"{address}:{port}") if address else f"{host}:{port}"
    try:
        proc = subprocess.run(
            ["openssl", "s_client", *(["-proxy", f"127.0.0.1:{proxy.server_port}"] if proxy and proxy.mode == "tor" else []),
             "-connect", connect_to, "-servername", host, "-showcerts", "-msg", "-alpn", "h2,http/1.1"],
            input=b"", capture_output=True, timeout=12, check=False,
        )
        output = (proc.stdout + proc.stderr).decode("latin-1", errors="replace")
        chain = list(dict.fromkeys(re.findall(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", output, re.S)))
        result["certificate_chain_count"] = len(chain)
        alpn_match = re.search(r"ALPN protocol:\s*([^\s]+)", output)
        hello = _hello_bytes(output, "<<<")
        if hello:
            result.update(fingerprints(hello, alpn_match.group(1) if alpn_match else result.get("alpn")))
        else:
            result["fingerprint_error"] = "TLS ServerHello was not available from the probe"
        return result, "\n".join(chain) + "\n" if chain else None
    except (OSError, subprocess.TimeoutExpired, ValueError) as exc:
        result["fingerprint_error"] = str(exc)[:300]
        return result, None
