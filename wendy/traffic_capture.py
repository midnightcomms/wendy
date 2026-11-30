"""Per-scan PCAP of the TCP bytes that pass through the restricted proxy.

The proxy owns each outbound socket, so recording its streams keeps concurrent
scans separate without privileged packet capture. TCP/IP envelopes are
reconstructed; payload bytes and their direction are the bytes actually sent.
"""

from __future__ import annotations

import ipaddress
import secrets
import socket
import struct
import threading
import time
from dataclasses import dataclass
from pathlib import Path


MAX_PCAP_BYTES = 64 * 1024 * 1024
MAX_SEGMENT = 12 * 1024


def _checksum(data: bytes) -> int:
    if len(data) & 1:
        data += b"\0"
    words = struct.unpack(f"!{len(data) // 2}H", data)
    total = sum(words)
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


@dataclass
class Flow:
    client_ip: ipaddress.IPv4Address | ipaddress.IPv6Address
    server_ip: ipaddress.IPv4Address | ipaddress.IPv6Address
    client_port: int
    server_port: int
    client_seq: int
    server_seq: int


class TrafficCapture:
    def __init__(self, path: Path, limit: int = MAX_PCAP_BYTES) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        self.limit = limit
        self._file = path.open("wb")
        self._file.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        self._bytes = 24
        self.packets = 0
        self.flows = 0
        self.truncated = False
        self.closed = False
        self._lock = threading.Lock()

    def open_stream(self, remote: socket.socket) -> Flow | None:
        local = remote.getsockname()
        peer = remote.getpeername()
        client_ip = ipaddress.ip_address(local[0])
        server_ip = ipaddress.ip_address(peer[0])
        if client_ip.version != server_ip.version:
            raise ValueError("Proxy socket address families differ")
        flow = Flow(client_ip, server_ip, local[1], peer[1], secrets.randbits(32), secrets.randbits(32))
        with self._lock:
            if self.closed:
                return None
            self.flows += 1
            self._emit(flow, True, b"", 0x02)  # SYN
            flow.client_seq = (flow.client_seq + 1) & 0xFFFFFFFF
            self._emit(flow, False, b"", 0x12)  # SYN ACK
            flow.server_seq = (flow.server_seq + 1) & 0xFFFFFFFF
            self._emit(flow, True, b"", 0x10)  # ACK
        return flow

    def record(self, flow: Flow, from_client: bool, data: bytes) -> None:
        if not data:
            return
        with self._lock:
            if self.closed or self.truncated:
                return
            for start in range(0, len(data), MAX_SEGMENT):
                chunk = data[start:start + MAX_SEGMENT]
                if not self._emit(flow, from_client, chunk, 0x18):  # PSH ACK
                    return
                if from_client:
                    flow.client_seq = (flow.client_seq + len(chunk)) & 0xFFFFFFFF
                else:
                    flow.server_seq = (flow.server_seq + len(chunk)) & 0xFFFFFFFF

    def _emit(self, flow: Flow, from_client: bool, payload: bytes, flags: int) -> bool:
        source = flow.client_ip if from_client else flow.server_ip
        target = flow.server_ip if from_client else flow.client_ip
        src_port = flow.client_port if from_client else flow.server_port
        dst_port = flow.server_port if from_client else flow.client_port
        seq = flow.client_seq if from_client else flow.server_seq
        ack = flow.server_seq if from_client else flow.client_seq
        tcp = struct.pack("!HHIIHHHH", src_port, dst_port, seq, ack,
                          (5 << 12) | flags, 65535, 0, 0)
        length = len(tcp) + len(payload)
        if source.version == 4:
            pseudo = source.packed + target.packed + struct.pack("!BBH", 0, 6, length)
        else:
            pseudo = source.packed + target.packed + struct.pack("!I3xB", length, 6)
        check = _checksum(pseudo + tcp + payload)
        tcp = tcp[:16] + struct.pack("!H", check) + tcp[18:]
        if source.version == 4:
            header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + length,
                                 self.packets & 0xFFFF, 0x4000, 64, 6, 0,
                                 source.packed, target.packed)
            header = header[:10] + struct.pack("!H", _checksum(header)) + header[12:]
            ether_type = 0x0800
        else:
            header = struct.pack("!IHBB16s16s", 6 << 28, length, 6, 64,
                                 source.packed, target.packed)
            ether_type = 0x86DD
        packet = b"\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01" + struct.pack("!H", ether_type) + header + tcp + payload
        if self._bytes + 16 + len(packet) > self.limit:
            self.truncated = True
            return False
        instant = time.time_ns()
        self._file.write(struct.pack("<IIII", instant // 1_000_000_000,
                                     (instant // 1000) % 1_000_000, len(packet), len(packet)))
        self._file.write(packet)
        self._bytes += 16 + len(packet)
        self.packets += 1
        return True

    def close(self) -> dict:
        with self._lock:
            if not self.closed:
                self._file.close()
                self.closed = True
            return {"path": str(self.path), "bytes": self._bytes, "packets": self.packets,
                    "flows": self.flows, "truncated": self.truncated,
                    "capture_mode": "reconstructed_proxy_tcp"}
