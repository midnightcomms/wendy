"""Build a self-contained, inert web report for the scan archive."""

from __future__ import annotations

import base64
import hashlib
import io
import json
from pathlib import Path

from PIL import Image


STATIC = Path(__file__).resolve().parent.parent / "static"


def data_image(data: bytes, mime: str) -> str:
    if mime not in {"image/png", "image/jpeg", "image/gif", "image/webp", "image/svg+xml", "image/x-icon"}:
        raise ValueError("Unsupported report image type")
    return f"data:{mime};base64,{base64.b64encode(data).decode('ascii')}"


def brand_image() -> str:
    """Embed a small trusted logo instead of the multi-megabyte source asset."""
    with Image.open(STATIC / "brand.png") as source:
        source.thumbnail((96, 96), Image.Resampling.LANCZOS)
        output = io.BytesIO()
        source.convert("RGBA").save(output, format="PNG", optimize=True)
    return data_image(output.getvalue(), "image/png")


def render_report(scan: dict, response_headers: list[dict], urlscan_records: list[dict],
                  images: dict[str, str], response_previews: dict[str, dict],
                  available_files: list[str]) -> bytes:
    """Return a single HTML file that needs no server, assets, or network."""
    payload = {"scan": scan, "response_headers": response_headers,
               "urlscan_records": urlscan_records, "images": images,
               "response_previews": response_previews, "available_files": available_files}
    encoded = json.dumps(payload, ensure_ascii=True, separators=(",", ":"))
    # Site content is untrusted. Keep it inside a non-executable JSON script.
    encoded = encoded.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")
    css = (STATIC / "offline_report.css").read_text(encoding="utf-8")
    script = (STATIC / "offline_report.js").read_text(encoding="utf-8")
    script_hash = base64.b64encode(hashlib.sha256(script.encode()).digest()).decode("ascii")
    template = (STATIC / "offline_report.html").read_text(encoding="utf-8")
    html = (template.replace("__SCRIPT_HASH__", script_hash)
            .replace("__REPORT_CSS__", css)
            .replace("__REPORT_JS__", script)
            .replace("__REPORT_JSON__", encoded))
    return html.encode("utf-8")
