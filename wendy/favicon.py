"""Local SHA-256 and Shodan-compatible favicon fingerprints."""

from __future__ import annotations

import base64
import hashlib


def murmur3_32(data: bytes, seed: int = 0) -> int:
    mask = 0xffffffff
    c1, c2 = 0xcc9e2d51, 0x1b873593
    h = seed & mask
    blocks = len(data) // 4
    for index in range(blocks):
        k = int.from_bytes(data[index * 4:index * 4 + 4], "little")
        k = (k * c1) & mask
        k = ((k << 15) | (k >> 17)) & mask
        k = (k * c2) & mask
        h ^= k
        h = ((h << 13) | (h >> 19)) & mask
        h = (h * 5 + 0xe6546b64) & mask
    tail = data[blocks * 4:]
    k = 0
    for index, byte in enumerate(tail):
        k |= byte << (index * 8)
    if tail:
        k = (k * c1) & mask
        k = ((k << 15) | (k >> 17)) & mask
        k = (k * c2) & mask
        h ^= k
    h ^= len(data)
    h ^= h >> 16
    h = (h * 0x85ebca6b) & mask
    h ^= h >> 13
    h = (h * 0xc2b2ae35) & mask
    h ^= h >> 16
    return h if h < 0x80000000 else h - 0x100000000


def favicon_hashes(data: bytes) -> tuple[str, int]:
    return hashlib.sha256(data).hexdigest(), murmur3_32(base64.encodebytes(data))
