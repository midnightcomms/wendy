"""Bounded, inert previews of encrypted open-directory files."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

from cryptography.exceptions import InvalidTag

from . import artifact_store
from .directory_bulk import MAX_FILE_BYTES


TEXT_BYTES = 64 * 1024
HEX_BYTES = 4 * 1024
STRINGS_BYTES = 8 * 1024 * 1024
MAX_STRINGS = 1000
MAX_STRING_CHARS = 512
_ASCII_RUN = re.compile(rb"[\x20-\x7e]{4,}")
_UTF16_RUN = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")
_BIDI_CONTROLS = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A))


def _display_text(data: bytes) -> str:
    output = []
    for char in data.decode("utf-8", "replace"):
        code = ord(char)
        if char in {"\n", "\t"} or (code >= 32 and code != 127 and not 0x80 <= code < 0xA0
                                      and code not in _BIDI_CONTROLS):
            output.append(char)
        elif code <= 255:
            output.append(f"\\x{code:02x}")
        else:
            output.append(f"\\u{code:04x}")
    return "".join(output)


def _looks_text(data: bytes) -> bool:
    sample = data[:8192]
    if not sample:
        return True
    if b"\x00" in sample:
        return False
    decoded = sample.decode("utf-8", "replace")
    unusual = sum(char == "\ufffd" or (ord(char) < 32 and char not in "\r\n\t")
                  for char in decoded)
    return unusual <= max(1, len(decoded) // 50)


def _hex_view(data: bytes) -> str:
    lines = []
    for offset in range(0, len(data), 16):
        chunk = data[offset:offset + 16]
        hex_bytes = " ".join(f"{byte:02x}" for byte in chunk)
        ascii_bytes = "".join(chr(byte) if 32 <= byte <= 126 else "." for byte in chunk)
        lines.append(f"{offset:08x}  {hex_bytes:<47}  |{ascii_bytes}|")
    return "\n".join(lines)


def _strings(data: bytes) -> tuple[list[dict], bool]:
    found = []
    for pattern, encoding, width in ((_ASCII_RUN, "ASCII", 1), (_UTF16_RUN, "UTF-16LE", 2)):
        count = 0
        for match in pattern.finditer(data):
            start, end = match.span()
            segment = data[start:min(end, start + MAX_STRING_CHARS * width)]
            value = segment.decode("ascii" if width == 1 else "utf-16-le")
            found.append({"offset": start, "encoding": encoding, "text": value,
                          "truncated": end - start > MAX_STRING_CHARS * width})
            count += 1
            if count > MAX_STRINGS:
                break
    found.sort(key=lambda item: (item["offset"], item["encoding"]))
    return found[:MAX_STRINGS], len(found) > MAX_STRINGS


def inspect_saved_file(path: Path, expected_size: int, expected_sha1: str | None) -> dict:
    """Read saved bytes only; consume the whole ciphertext to verify its GCM tag."""
    if expected_size < 0 or expected_size > MAX_FILE_BYTES:
        raise ValueError("Saved file size is outside the inspection limit")
    content = bytearray()
    strings_source = bytearray()
    digest = hashlib.sha1(usedforsecurity=False)
    size = 0
    try:
        for chunk in artifact_store.iter_decrypted_chunks(path):
            size += len(chunk)
            if size > MAX_FILE_BYTES:
                raise ValueError("Saved file exceeds the inspection limit")
            digest.update(chunk)
            if len(content) < TEXT_BYTES:
                content.extend(chunk[:TEXT_BYTES - len(content)])
            if len(strings_source) < STRINGS_BYTES:
                strings_source.extend(chunk[:STRINGS_BYTES - len(strings_source)])
    except InvalidTag as exc:
        raise ValueError("Saved file integrity check failed") from exc
    if size != expected_size or (expected_sha1 and digest.hexdigest() != expected_sha1):
        raise ValueError("Saved file does not match its recorded hash or size")
    content_bytes = bytes(content)
    extracted, result_cap = _strings(bytes(strings_source))
    return {"size": size, "sha1": digest.hexdigest(), "text": _display_text(content_bytes),
            "text_like": _looks_text(content_bytes), "text_bytes": len(content_bytes),
            "text_truncated": size > TEXT_BYTES, "hex": _hex_view(content_bytes[:HEX_BYTES]),
            "hex_bytes": min(size, HEX_BYTES), "hex_truncated": size > HEX_BYTES,
            "strings": extracted, "strings_bytes": min(size, STRINGS_BYTES),
            "strings_truncated": size > STRINGS_BYTES or result_cap}
