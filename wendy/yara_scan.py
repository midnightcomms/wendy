"""Offline YARA-X analysis of encrypted open-directory downloads."""

from __future__ import annotations

import hashlib
import json
import re
import tempfile
import time
import uuid
from pathlib import Path
from typing import Callable
from urllib.parse import quote

import yara_x

from . import artifact_store, file_iocs


VERSION = 2
RULE_ROOT = Path(__file__).resolve().parent.parent / "rules" / "nextron"
REVISION = (RULE_ROOT / "REVISION").read_text().strip()
RULES_PATH = RULE_ROOT / "compiled.yarx"
MANIFEST_PATH = RULE_ROOT / "manifest.json"
PLAINTEXT_DIR = Path("/dev/shm")
FILE_TIMEOUT_SECONDS = 20
MAX_REPORTED_MATCHES = 100
RULE_SET_URL = "https://github.com/Neo23x0/signature-base"
LICENSE_URL = RULE_SET_URL + "/blob/" + REVISION + "/LICENSE"
_LICENSE_PATTERN = re.compile(r"(?im)^\s*license\s*=\s*['\"]([^'\"]+)")
_LICENSE_NOTICE_PATTERN = re.compile(
    r"(?i)^\s*(?:/\*+|\*|//|#)?\s*(?:license\b|licensed under\b|"
    r"(?:the\s+)?(?:2-clause\s+)?(?:BSD|MIT|Apache)\s+License\b)")
_RULE_PATTERN = re.compile(r"(?m)^\s*(?:(?:private|global)\s+)*rule\s+[A-Za-z_]\w*")
_HEADER_AUTHOR_PATTERN = re.compile(r"(?i)^\s*(?:/\*+|\*|//|#)?\s*Authors?\s*:\s*(.+)$")


def compile_bundle() -> dict:
    """Build a pinned, audited rule bundle inside the Docker image."""
    source_root = RULE_ROOT / "source"
    files = sorted(source_root.glob("*.yar"))
    if len(files) < 500:
        raise RuntimeError("Nextron rule snapshot is incomplete")
    compiler = yara_x.Compiler()
    namespaces: dict[str, str] = {}
    file_authors: dict[str, str] = {}
    rules_count = 0
    for index, path in enumerate(files):
        source = path.read_text(encoding="utf-8")
        licenses = _LICENSE_PATTERN.findall(source)
        if any("Detection Rule License 1.1" not in license for license in licenses):
            raise RuntimeError(f"Unexpected license in {path.name}")
        if any(_LICENSE_NOTICE_PATTERN.search(line) and "Detection Rule License 1.1" not in line
               for line in source.splitlines()):
            raise RuntimeError(f"Different license notice in {path.name}")
        # Each file has already passed a standalone YARA-X compile check.
        namespace = f"n{index:04d}"
        compiler.new_namespace(namespace)
        compiler.add_source(source)
        namespaces[namespace] = path.name
        for line in source.splitlines()[:80]:
            author = _HEADER_AUTHOR_PATTERN.match(line)
            if author:
                file_authors[path.name] = author.group(1).strip(" */")[:300]
                break
        rules_count += len(_RULE_PATTERN.findall(source))
    rules = compiler.build()
    with RULES_PATH.open("wb") as destination:
        rules.serialize_into(destination)
    manifest = {
        "engine": "YARA-X", "engine_version": "1.25.0",
        "source": RULE_SET_URL, "revision": REVISION,
        "license": "Detection Rule License 1.1", "license_url": LICENSE_URL,
        "files_compiled": len(files), "rules_compiled": rules_count,
        "namespaces": namespaces, "file_authors": file_authors,
    }
    MANIFEST_PATH.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def load_bundle() -> tuple[yara_x.Rules, dict]:
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    if manifest.get("revision") != REVISION:
        raise RuntimeError("YARA rule manifest revision mismatch")
    with RULES_PATH.open("rb") as source:
        return yara_x.Rules.deserialize_from(source), manifest


def _match(rule: yara_x.Rule, manifest: dict) -> dict[str, str | list[str]]:
    metadata = {str(key).lower(): str(value) for key, value in rule.metadata}
    source_file = manifest["namespaces"].get(rule.namespace, "")
    result: dict[str, str | list[str]] = {
        "rule": rule.identifier,
        "source": f"{RULE_SET_URL}/blob/{manifest['revision']}/yara/{quote(source_file)}",
        "license": "Detection Rule License 1.1",
    }
    if not metadata.get("author") and manifest.get("file_authors", {}).get(source_file):
        metadata["author"] = manifest["file_authors"][source_file]
    for key in ("author", "description", "level", "severity", "reference"):
        if metadata.get(key):
            result[key] = metadata[key][:500]
    if getattr(rule, "tags", ()):
        result["tags"] = [str(tag)[:100] for tag in rule.tags][:20]
    return result


def scan_saved_files(scan_id: str, report: dict, *, bundle: tuple[yara_x.Rules, dict] | None = None,
                     progress: Callable[[dict], None] | None = None) -> dict:
    """Scan retained bytes only. Plaintext exists only in a private tmpfs file."""
    from . import storage

    scan_id = str(uuid.UUID(scan_id))
    rules, manifest = bundle or load_bundle()
    scanner = yara_x.Scanner(rules)
    scanner.set_timeout(FILE_TIMEOUT_SECONDS)
    scanner.fast_scan(True)
    root = (storage.DATA_DIR / "artifacts" / scan_id).resolve()
    items = [item for item in report.get("items", []) if item.get("status") == "downloaded"]
    summary = report.setdefault("yara", {})
    summary.update({"version": VERSION, "revision": manifest["revision"],
                    "engine": manifest["engine"], "engine_version": manifest["engine_version"],
                    "source": manifest["source"], "license_url": manifest["license_url"],
                    "rules_compiled": manifest["rules_compiled"],
                    "rule_files": manifest["files_compiled"],
                    "status": "running", "files_total": len(items), "files_scanned": 0,
                    "files_failed": 0, "matched_files": 0, "match_count": 0})
    indicators = report.setdefault("indicators", {})
    indicators.update({"version": file_iocs.VERSION, "status": "running", "files_checked": 0,
                       "files_failed": 0, "domains": 0, "urls": 0, "truncated_files": 0})
    last_update = time.monotonic()
    for item in items:
        item.pop("yara", None)
        item.pop("indicators", None)
        artifact = (root / str(item.get("artifact", ""))).resolve()
        temporary: Path | None = None
        try:
            if not artifact.is_relative_to(root) or not artifact.is_file():
                raise ValueError("Saved file is missing or outside this report")
            digest = hashlib.sha256()
            with tempfile.NamedTemporaryFile(prefix="wendy-yara-", dir=PLAINTEXT_DIR,
                                             delete=False) as output:
                temporary = Path(output.name)
                for chunk in artifact_store.iter_decrypted_chunks(artifact):
                    digest.update(chunk)
                    output.write(chunk)
            if digest.hexdigest() != item.get("sha256"):
                raise ValueError("Saved file hash does not match this report")
            try:
                matches = scanner.scan_file(str(temporary)).matching_rules
                item["yara"] = {
                    "status": "matched" if matches else "no_match",
                    "match_count": len(matches),
                    "truncated": len(matches) > MAX_REPORTED_MATCHES,
                    "matches": [_match(rule, manifest) for rule in matches[:MAX_REPORTED_MATCHES]],
                }
                summary["matched_files"] += bool(matches)
                summary["match_count"] += len(matches)
            except yara_x.TimeoutError:
                item["yara"] = {"status": "timeout", "error": "YARA-X timed out", "matches": []}
                summary["files_failed"] += 1
            except (OSError, yara_x.ScanError) as exc:
                item["yara"] = {"status": "error", "error": str(exc).splitlines()[0][:200], "matches": []}
                summary["files_failed"] += 1
            try:
                item["indicators"] = file_iocs.extract_file(
                    temporary,
                    domain_limit=min(file_iocs.MAX_PER_TYPE_PER_FILE,
                                     file_iocs.MAX_PER_TYPE_PER_SCAN - indicators["domains"]),
                    url_limit=min(file_iocs.MAX_PER_TYPE_PER_FILE,
                                  file_iocs.MAX_PER_TYPE_PER_SCAN - indicators["urls"]))
                indicators["domains"] += len(item["indicators"]["domains"])
                indicators["urls"] += len(item["indicators"]["urls"])
                indicators["truncated_files"] += bool(item["indicators"]["truncated"])
            except (OSError, ValueError, TimeoutError) as exc:
                item["indicators"] = {"status": "error", "error": str(exc).splitlines()[0][:200],
                                      "domains": [], "urls": []}
                indicators["files_failed"] += 1
            indicators["files_checked"] += 1
        except (OSError, ValueError) as exc:
            error = str(exc).splitlines()[0][:200]
            item["yara"] = {"status": "error", "error": error, "matches": []}
            item["indicators"] = {"status": "error", "error": error, "domains": [], "urls": []}
            summary["files_failed"] += 1
            indicators["files_failed"] += 1
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)
        summary["files_scanned"] += 1
        if progress and (summary["files_scanned"] % 25 == 0 or time.monotonic() - last_update >= 5):
            progress(report)
            last_update = time.monotonic()
    summary["status"] = "partial" if summary["files_failed"] else "completed"
    summary["finished_at"] = storage.now()
    indicators["status"] = "partial" if indicators["files_failed"] or indicators["truncated_files"] else "completed"
    indicators["finished_at"] = summary["finished_at"]
    return report


if __name__ == "__main__":
    import sys

    if sys.argv[1:] != ["build"]:
        raise SystemExit("Usage: python -m wendy.yara_scan build")
    print(json.dumps(compile_bundle(), indent=2))
