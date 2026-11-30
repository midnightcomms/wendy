"""Small, bounded previews made only from retained HTTP image bodies."""

from __future__ import annotations

import io
import re

import defusedxml.ElementTree as ET
from defusedxml.common import DefusedXmlException

from PIL import ExifTags, Image, ImageOps, UnidentifiedImageError


MAX_SOURCE_BYTES = 8 * 1024 * 1024
MAX_SVG_BYTES = 2 * 1024 * 1024
MAX_PIXELS = 10_000_000
THUMBNAIL_SIZE = (176, 112)
LARGE_PREVIEW_SIZE = (1600, 1200)
RASTER_FORMATS = {"PNG", "JPEG", "GIF", "WEBP", "AVIF", "ICO", "BMP", "TIFF"}
SVG_NAMESPACE = "http://www.w3.org/2000/svg"
BLOCKED_SVG_ELEMENTS = {"script", "foreignObject", "iframe", "object", "embed", "audio", "video"}
SAFE_DATA_IMAGE = re.compile(r"^data:image/(?:png|jpeg|gif|webp);base64,", re.I)


def _exif_value(value) -> str | None:
    if isinstance(value, bytes):
        if len(value) > 128:
            return f"Binary data ({len(value)} bytes)"
        decoded = value.rstrip(b"\x00").decode("utf-8", "replace")
        return decoded[:500] if decoded.isprintable() else value.hex()[:256]
    if isinstance(value, (list, tuple)):
        return ", ".join(filter(None, (_exif_value(part) for part in value[:32])))[:500]
    if isinstance(value, (str, int, float)):
        return str(value).strip()[:500] or None
    return str(value).strip()[:500] or None


def extract_exif(data: bytes) -> dict[str, str]:
    """Extract bounded, readable EXIF tags from a retained raster image."""
    if len(data) > MAX_SOURCE_BYTES:
        return {}
    try:
        with Image.open(io.BytesIO(data)) as image:
            if image.format not in RASTER_FORMATS or image.width * image.height > MAX_PIXELS:
                return {}
            exif = image.getexif()
            if not exif:
                return {}
            values: dict[str, str] = {}
            for tag, value in list(exif.items())[:200]:
                name = ExifTags.TAGS.get(tag, f"Tag {tag}")
                if name in {"ExifOffset", "GPSInfo", "InteroperabilityOffset", "MakerNote"}:
                    continue
                readable = _exif_value(value)
                if readable:
                    values[str(name)] = readable
            for tag, prefix, names in ((0x8769, "Exif", ExifTags.TAGS),
                                       (0x8825, "GPS", ExifTags.GPSTAGS),
                                       (0xA005, "Interop", ExifTags.TAGS)):
                try:
                    nested = exif.get_ifd(tag)
                except (AttributeError, KeyError, TypeError, ValueError):
                    continue
                for key, value in list(nested.items())[:100]:
                    name = names.get(key, f"Tag {key}")
                    if name == "MakerNote":
                        continue
                    readable = _exif_value(value)
                    if readable:
                        values[f"{prefix}.{name}"] = readable
            return values
    except (OSError, UnidentifiedImageError, SyntaxError, ValueError):
        return {}


def _safe_svg(data: bytes) -> None:
    if len(data) > MAX_SVG_BYTES or b"\x00" in data[:512] or b"<!doctype" in data.lower() or b"<!entity" in data.lower():
        raise ValueError("SVG preview is unavailable")
    try:
        root = ET.fromstring(data)
    except (ET.ParseError, DefusedXmlException) as exc:
        raise ValueError("SVG preview is unavailable") from exc
    if root.tag != f"{{{SVG_NAMESPACE}}}svg":
        raise ValueError("SVG preview is unavailable")
    for element in root.iter():
        if element.tag.rsplit("}", 1)[-1] in BLOCKED_SVG_ELEMENTS:
            raise ValueError("SVG preview contains active content")
        for key, value in element.attrib.items():
            name = key.rsplit("}", 1)[-1].lower()
            if name.startswith("on"):
                raise ValueError("SVG preview contains active content")
            if name == "href" and not (value.startswith("#") or SAFE_DATA_IMAGE.match(value)):
                raise ValueError("SVG preview contains an external reference")
            for target in re.findall(r"url\(\s*['\"]?([^)'\"]+)", value, re.I):
                if not target.strip().startswith("#"):
                    raise ValueError("SVG preview contains an external reference")
        if element.tag.rsplit("}", 1)[-1] == "style" and element.text:
            if "@import" in element.text.lower():
                raise ValueError("SVG preview contains an external reference")
            for target in re.findall(r"url\(\s*['\"]?([^)'\"]+)", element.text, re.I):
                if not target.strip().startswith("#"):
                    raise ValueError("SVG preview contains an external reference")


def render_image_preview(data: bytes, content_type: str | None,
                         max_size: tuple[int, int] = THUMBNAIL_SIZE) -> tuple[bytes, str]:
    """Return a bounded PNG, or a validated SVG for browser image-only rendering."""
    if len(data) > MAX_SOURCE_BYTES:
        raise ValueError("Image exceeds the preview size limit")
    mime = (content_type or "").split(";", 1)[0].strip().lower()
    if mime == "image/svg+xml" or data.lstrip().startswith((b"<svg", b"<?xml")):
        _safe_svg(data)
        return data, "image/svg+xml"
    try:
        with Image.open(io.BytesIO(data)) as source:
            if source.format not in RASTER_FORMATS or source.width * source.height > MAX_PIXELS:
                raise ValueError("Image format or dimensions are unavailable for preview")
            source.seek(0)
            image = ImageOps.exif_transpose(source)
            image.thumbnail(max_size, Image.Resampling.LANCZOS)
            clean = Image.new("RGBA", image.size)
            clean.paste(image.convert("RGBA"))
            output = io.BytesIO()
            clean.save(output, format="PNG", optimize=True)
            return output.getvalue(), "image/png"
    except (OSError, UnidentifiedImageError, SyntaxError) as exc:
        raise ValueError("Image preview is unavailable") from exc
