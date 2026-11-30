"""Find URL-bearing QR codes in saved response images and screenshots."""

from __future__ import annotations

import io
import uuid
from pathlib import Path
from urllib.parse import urlsplit

from PIL import Image, UnidentifiedImageError

from . import artifact_store
from .network import normalize_target


VERSION = 1
MAX_IMAGE_BYTES = 8_000_000
MAX_TOTAL_BYTES = 80_000_000
MAX_PIXELS = 20_000_000
MAX_IMAGES = 500
RASTER_FORMATS = {"PNG", "JPEG", "GIF", "WEBP", "BMP"}


def qr_url(text: str) -> str | None:
    """Keep only complete HTTP(S) URLs; QR text is never opened here."""
    value = text.strip()
    if not value or len(value) > 4096 or any(char.isspace() or ord(char) < 32 or ord(char) == 127
                                                 for char in value):
        return None
    try:
        parts = urlsplit(value)
        if parts.scheme.lower() not in {"http", "https"} or not parts.hostname:
            return None
    except ValueError:
        return None
    return value


def scan_target(url: str, *, network_mode: str = "direct") -> tuple[str, str]:
    """Validate a decoded URL before a person may queue its secondary scan."""
    if qr_url(url) is None:
        raise ValueError("QR code does not contain an HTTP(S) URL")
    host = urlsplit(url).hostname or ""
    route = "tor" if host.lower().endswith(".onion") else network_mode
    if route not in {"direct", "tor"}:
        raise ValueError("Unsupported network route")
    return normalize_target(url, allow_onion=route == "tor", allow_query_fragment=True), route


def decode_image(data: bytes) -> list[str]:
    """Decode raster pixels only; image metadata and SVG content never execute."""
    import zxingcpp

    if len(data) > MAX_IMAGE_BYTES:
        return []
    try:
        with Image.open(io.BytesIO(data)) as source:
            if source.format not in RASTER_FORMATS or source.width * source.height > MAX_PIXELS:
                return []
            image = source.convert("RGB")
    except (UnidentifiedImageError, OSError, ValueError, Image.DecompressionBombError):
        return []
    found = []
    try:
        codes = zxingcpp.read_barcodes(image, formats=zxingcpp.BarcodeFormat.QRCode)
    except (RuntimeError, ValueError):
        return []
    for code in codes:
        url = qr_url(code.text)
        if url and url not in found:
            found.append(url)
    return found


def analyze_saved_scan(scan_id: str) -> dict:
    """Read only retained evidence; never fetch a QR image or its decoded URL."""
    from . import storage

    scan_id = str(uuid.UUID(scan_id))
    root = (storage.DATA_DIR / "artifacts" / scan_id).resolve()
    with storage.connect() as conn:
        scan = conn.execute("SELECT viewport_path, screenshot_path, network_mode FROM scans WHERE id=?",
                            (scan_id,)).fetchone()
        if scan is None:
            raise ValueError("Scan not found")
        rows = conn.execute("""SELECT r.response_index, r.response_url, r.resource_type, r.body_path, r.body_size,
            (SELECT value FROM response_headers h WHERE h.scan_id=r.scan_id AND h.response_index=r.response_index
             AND lower(name)='content-type' ORDER BY field_index LIMIT 1) AS content_type
            FROM http_responses r WHERE r.scan_id=? ORDER BY r.response_index""", (scan_id,)).fetchall()
    candidates = []
    for row in rows:
        if not row["body_path"] or storage.response_file_group(row["resource_type"],
                row["content_type"], row["response_url"]) != "image":
            continue
        candidates.append((Path(row["body_path"]), True, {
            "kind": "response", "response_index": row["response_index"], "image_url": row["response_url"]},
            row["body_size"]))
    for kind, column in (("viewport", "viewport_path"), ("screenshot", "screenshot_path")):
        if scan[column]:
            candidates.append((Path(scan[column]), False, {"kind": kind}, None))

    items: dict[str, dict] = {}
    checked = skipped = 0
    total_bytes = 0
    truncated = False
    for path, compressed, reference, size in candidates:
        if checked + skipped >= MAX_IMAGES or total_bytes >= MAX_TOTAL_BYTES:
            truncated = True
            break
        if not path.is_file() or not path.resolve().is_relative_to(root):
            skipped += 1
            continue
        try:
            if path.stat().st_size > MAX_IMAGE_BYTES + 128:
                skipped += 1
                continue
        except OSError:
            skipped += 1
            continue
        if size is not None and size > MAX_IMAGE_BYTES:
            skipped += 1
            continue
        try:
            with (artifact_store.open_gzip(path) if compressed else artifact_store.open_bytes(path)) as source:
                data = source.read(min(MAX_IMAGE_BYTES, MAX_TOTAL_BYTES - total_bytes) + 1)
        except (OSError, EOFError, ValueError):
            skipped += 1
            continue
        if len(data) > MAX_IMAGE_BYTES or total_bytes + len(data) > MAX_TOTAL_BYTES:
            skipped += 1
            truncated = True
            continue
        total_bytes += len(data)
        checked += 1
        for url in decode_image(data):
            finding = items.setdefault(url, {"url": url, "references": []})
            finding["references"].append(reference)

    output = []
    for finding in items.values():
        try:
            target, route = scan_target(finding["url"], network_mode=scan["network_mode"])
            finding.update(scannable=True, network_mode=route, target=target)
        except ValueError as exc:
            finding.update(scannable=False, reason=str(exc))
        output.append(finding)
    return {"version": VERSION, "status": "completed", "items": output,
            "checked_images": checked, "skipped_images": skipped, "truncated": truncated}
