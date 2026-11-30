"""Identify saved HTTP files from bytes, with headers and names as evidence."""

from __future__ import annotations

import mimetypes
import threading
from pathlib import Path

import magic


SAMPLE_BYTES = 8192
EMPTY_MIME = "application/x-empty"
_GENERIC = {"application/octet-stream", "binary/octet-stream", "application/unknown"}
_TEXTUAL = {"application/javascript", "application/x-javascript", "text/javascript",
            "text/css", "text/html", "application/xhtml+xml", "application/json",
            "text/json", "application/xml", "text/xml", "image/svg+xml"}
_LABELS = {"text/x-msdos-batch": "Windows batch script",
           "application/x-dosexec": "Windows executable",
           "application/pdf": "PDF document"}
_local = threading.local()


def _magic_mime(sample: bytes) -> str:
    if not sample:
        return EMPTY_MIME
    detector = getattr(_local, "detector", None)
    if detector is None:
        detector = magic.Magic(mime=True)
        _local.detector = detector
    return detector.from_buffer(sample) or "application/octet-stream"


def identify(sample: bytes | None, filename: str, content_type: str | None) -> dict[str, str | bool | None]:
    """Return a type decision and its evidence. None means bytes were not saved."""
    header = (content_type or "").split(";", 1)[0].strip().lower() or None
    name = Path(filename).name
    extension = mimetypes.guess_type(name, strict=False)[0]
    if name.lower().endswith((".cmd", ".bat")):
        extension = "text/x-msdos-batch"
    detected = _magic_mime(sample[:SAMPLE_BYTES]) if sample is not None else None
    if detected == EMPTY_MIME:
        chosen, source, label = EMPTY_MIME, "content", "Empty file"
    elif detected and detected not in _GENERIC | {"text/plain"}:
        chosen, source, label = detected, "content", _LABELS.get(detected, detected)
    elif detected == "text/plain" and header in _TEXTUAL:
        chosen, source, label = header, "header + content", header
    elif detected == "text/plain" and extension in _TEXTUAL:
        chosen, source, label = extension, "filename + content", extension
    elif detected == "text/plain":
        chosen, source, label = detected, "content", "Text (Windows script filename)" if extension == "text/x-msdos-batch" else detected
    elif header and header not in _GENERIC:
        chosen, source, label = header, "header", header
    elif extension:
        chosen, source, label = extension, "filename", extension
    else:
        chosen, source, label = detected or header, "content" if detected else "header" if header else "unknown", detected or header or "Unknown"
    conflict = bool(detected and header and header not in _GENERIC and detected != header
                    and not (detected == "text/plain" and header in _TEXTUAL))
    return {"file_type": chosen, "type_label": label, "type_source": source,
            "content_mime": detected, "header_mime": header, "filename_mime": extension,
            "type_conflict": conflict}
