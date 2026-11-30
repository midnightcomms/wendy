"""Opt-in, same-directory bulk download of public directory-index files."""

from __future__ import annotations

import http.client
import posixpath
import re
import shutil
import socket
import ssl
import time
import uuid
from contextlib import contextmanager
from html.parser import HTMLParser
from pathlib import Path
from typing import Callable, Iterator
from urllib.parse import quote, unquote, urljoin, urlsplit, urlunsplit

from . import artifact_store, file_type
from .network import connect_public, connect_tor, valid_web_port


VERSION = 1
TYPE_VERSION = 1
MAX_FILES = 10_000
MAX_DIRECTORIES = 1_000
MAX_FILE_BYTES = 512 * 1024 * 1024
MAX_TOTAL_BYTES = 2 * 1024 * 1024 * 1024
MAX_LISTING_BYTES = 2 * 1024 * 1024
MAX_FILE_SECONDS = 300


class DirectoryIndex(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.hrefs: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "a":
            href = dict(attrs).get("href")
            if href:
                self.hrefs.append(href)


def _scope(start_url: str) -> tuple[str, str, int, str]:
    parts = urlsplit(start_url)
    if parts.scheme not in {"http", "https"} or not parts.hostname or parts.username or parts.password:
        raise ValueError("Directory URL must be HTTP(S) without credentials")
    port = parts.port or (443 if parts.scheme == "https" else 80)
    if not valid_web_port(port):
        raise ValueError("Invalid directory port")
    path = posixpath.normpath(unquote(parts.path or "/"))
    if not path.startswith("/"):
        path = "/" + path
    return parts.scheme, parts.hostname.lower(), port, path.rstrip("/") + "/"


def _within(url: str, scope: tuple[str, str, int, str]) -> bool:
    if "\\" in url or any(ord(char) < 32 or ord(char) == 127 for char in url):
        return False
    try:
        parts = urlsplit(url)
        port = parts.port or (443 if parts.scheme == "https" else 80)
        path = posixpath.normpath(unquote(parts.path or "/"))
        if parts.path.endswith("/") and path != "/":
            path += "/"
        return (parts.scheme, (parts.hostname or "").lower(), port) == scope[:3] and not (
            parts.username or parts.password) and path.startswith(scope[3])
    except ValueError:
        return False


def _links(html: bytes, page_url: str, scope: tuple[str, str, int, str]) -> tuple[list[str], list[str]] | None:
    text = html.decode("utf-8", "replace")
    if not re.search(r"(?:<title[^>]*>|<h1[^>]*>)\s*(?:Index of|Directory listing for|Directory Listing --)",
                     text[:20_000], re.I):
        return None
    parser = DirectoryIndex()
    parser.feed(text)
    if not urlsplit(page_url).path.endswith("/"):
        parts = urlsplit(page_url)
        page_url = urlunsplit((parts.scheme, parts.netloc, parts.path + "/", "", ""))
    directories, files = [], []
    for href in parser.hrefs:
        if href.startswith(("#", "?")):
            continue
        candidate = urljoin(page_url, href)
        parts = urlsplit(candidate)
        candidate = urlunsplit((parts.scheme, parts.netloc, parts.path, parts.query, ""))
        if not _within(candidate, scope):
            continue
        if parts.path.endswith("/"):
            if candidate not in directories:
                directories.append(candidate)
        elif candidate not in files:
            files.append(candidate)
    return directories, files


def _connector(network_mode: str, scan_id: str) -> Callable[[str, int], tuple[socket.socket, str | None]]:
    if network_mode == "tor":
        return lambda host, port: connect_tor(host, port, scan_id, timeout=30)
    if network_mode == "direct":
        return lambda host, port: connect_public(host, port, timeout=10)
    raise ValueError("Unsupported network route")


@contextmanager
def _request(url: str, scope: tuple[str, str, int, str], connector: Callable,
             user_agent: str) -> Iterator[tuple[str, http.client.HTTPResponse]]:
    """Open one scoped GET, following at most three scoped redirects."""
    if any(ord(char) < 32 or ord(char) == 127 for char in user_agent):
        raise ValueError("Invalid scan user agent")
    for _ in range(4):
        if not _within(url, scope):
            raise ValueError("Directory link left the submitted directory")
        parts = urlsplit(url)
        path = quote(parts.path or "/", safe="/%:@!$&'()*+,;=-._~")
        if parts.query:
            path += "?" + quote(parts.query, safe="%:@!$&'()*+,;=/?-._~")
        if any(ord(char) < 32 or ord(char) == 127 for char in path):
            raise ValueError("Invalid directory link")
        host = parts.hostname or ""
        port = parts.port or (443 if parts.scheme == "https" else 80)
        host_header = (f"[{host}]" if ":" in host else host) + (f":{port}" if parts.port else "")
        raw, _ = connector(host, port)
        raw.settimeout(20)
        try:
            connection = ssl.create_default_context().wrap_socket(raw, server_hostname=host) if parts.scheme == "https" else raw
        except Exception:
            raw.close()
            raise
        try:
            request = (f"GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: {user_agent}\r\n"
                       "Accept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n")
            connection.sendall(request.encode("ascii"))
            response = http.client.HTTPResponse(connection)
            response.begin()
            if response.status in {301, 302, 303, 307, 308}:
                location = response.getheader("Location")
                if not location:
                    raise ValueError("Directory redirect has no Location")
                url = urljoin(url, location)
                continue
            yield url, response
            return
        finally:
            connection.close()
            if connection is not raw:
                raw.close()
    raise ValueError("Too many directory redirects")


class _TimedReader:
    def __init__(self, source: http.client.HTTPResponse):
        self.source = source
        self.started = time.monotonic()

    def read(self, size: int) -> bytes:
        if time.monotonic() - self.started > MAX_FILE_SECONDS:
            raise TimeoutError("File download exceeded five minutes")
        return self.source.read(size)


def analyze_saved_scan(scan_id: str, *, connector: Callable | None = None) -> dict:
    """Crawl only an explicitly selected directory and store encrypted file bytes."""
    from . import storage

    scan_id = str(uuid.UUID(scan_id))
    with storage.connect() as conn:
        scan = conn.execute("SELECT final_url, raw_html_path, user_agent, network_mode, bulk_mode "
                            "FROM scans WHERE id=?", (scan_id,)).fetchone()
    if scan is None or not scan["bulk_mode"]:
        raise ValueError("Bulk mode was not selected for this scan")
    start_url = scan["final_url"]
    if not start_url or not scan["raw_html_path"]:
        return {"version": VERSION, "status": "unavailable", "reason": "No directory page was captured", "items": []}
    scope = _scope(start_url)
    with artifact_store.open_gzip(scan["raw_html_path"]) as source:
        root_html = source.read(MAX_LISTING_BYTES + 1)
    if len(root_html) > MAX_LISTING_BYTES:
        return {"version": VERSION, "status": "unavailable", "reason": "Directory listing exceeds 2 MiB", "items": []}
    root_links = _links(root_html, start_url, scope)
    if root_links is None:
        return {"version": VERSION, "status": "unavailable", "reason": "The scanned page is not a recognized open directory listing", "items": []}

    connector = connector or _connector(scan["network_mode"], scan_id)
    root = storage.DATA_DIR / "artifacts" / scan_id / "open-directory"
    if root.exists():
        shutil.rmtree(root)
    root.mkdir(parents=True, exist_ok=True)
    queue = [(start_url, root_links)]
    visited_dirs = set()
    seen_files = set()
    items = []
    directory_errors = []
    total_bytes = 0
    truncated = False
    while queue:
        page_url, links = queue.pop(0)
        if page_url in visited_dirs:
            continue
        if len(visited_dirs) >= MAX_DIRECTORIES:
            truncated = True
            break
        visited_dirs.add(page_url)
        if links is None:
            try:
                with _request(page_url, scope, connector, scan["user_agent"] or "Wendy/0.1") as (actual, response):
                    if response.status != 200:
                        raise ValueError(f"Directory returned HTTP {response.status}")
                    html = response.read(MAX_LISTING_BYTES + 1)
                    if len(html) > MAX_LISTING_BYTES:
                        raise ValueError("Directory listing exceeds 2 MiB")
                    links = _links(html, actual, scope)
                    if links is None:
                        raise ValueError("Linked page is not a directory listing")
            except (OSError, ValueError, TimeoutError) as exc:
                if len(directory_errors) < 100:
                    directory_errors.append({"url": page_url, "error": str(exc)[:200]})
                continue
        directories, files = links
        for directory in directories:
            if directory not in visited_dirs and all(directory != item[0] for item in queue):
                queue.append((directory, None))
        for url in files:
            if url in seen_files:
                continue
            seen_files.add(url)
            if len(items) >= MAX_FILES or total_bytes >= MAX_TOTAL_BYTES:
                truncated = True
                break
            name = unquote(urlsplit(url).path.rsplit("/", 1)[-1])[:255] or "file"
            safe_name = re.sub(r"[^A-Za-z0-9._-]", "_", name)[:100] or "file"
            artifact = f"open-directory/files/{len(items):05d}.bin"
            record = {"url": url, "name": name, "archive_name": f"files/{len(items):05d}-{safe_name}",
                      "artifact": artifact, "status": "pending"}
            items.append(record)
            path = storage.DATA_DIR / "artifacts" / scan_id / artifact
            try:
                with _request(url, scope, connector, scan["user_agent"] or "Wendy/0.1") as (actual, response):
                    record["response_url"] = actual
                    record["http_status"] = response.status
                    if response.status != 200:
                        raise ValueError(f"File returned HTTP {response.status}")
                    remaining = min(MAX_FILE_BYTES, MAX_TOTAL_BYTES - total_bytes)
                    declared = response.getheader("Content-Length")
                    if declared and declared.isdecimal() and int(declared) > remaining:
                        raise ValueError("File exceeds the bulk download size limit")
                    sample = bytearray()
                    digest = artifact_store.write_encrypted_stream(path, _TimedReader(response),
                                                                    max_bytes=remaining, sample_buffer=sample)
                    record.update(digest)
                    record["content_type"] = response.getheader("Content-Type", "application/octet-stream")
                    record.update(file_type.identify(bytes(sample), name, record["content_type"]))
                    record["status"] = "downloaded"
                    total_bytes += int(digest["size"])
            except (OSError, ValueError, TimeoutError, http.client.HTTPException) as exc:
                record.update(status="skipped", error=str(exc).splitlines()[0][:200])
        if truncated:
            break
    downloaded = sum(item["status"] == "downloaded" for item in items)
    return {"version": VERSION, "type_version": TYPE_VERSION,
            "status": "partial" if directory_errors or truncated or downloaded < len(items) else "completed",
            "source_url": start_url, "items": items, "downloaded": downloaded,
            "total_bytes": total_bytes, "directories_checked": len(visited_dirs),
            "directory_errors": directory_errors, "truncated": truncated,
            "limits": {"files": MAX_FILES, "directories": MAX_DIRECTORIES,
                       "file_bytes": MAX_FILE_BYTES, "total_bytes": MAX_TOTAL_BYTES}}


def classify_archived_files(scan_id: str, report: dict) -> dict:
    """Classify existing encrypted downloads without fetching their URLs again."""
    from . import storage

    root = (storage.DATA_DIR / "artifacts" / scan_id).resolve()
    for item in report.get("items", []):
        if item.get("status") != "downloaded" or item.get("file_type"):
            continue
        path = (root / str(item.get("artifact", ""))).resolve()
        if not path.is_relative_to(root) or not path.is_file():
            continue
        sample = bytearray()
        try:
            for chunk in artifact_store.iter_decrypted_chunks(path):
                if len(sample) < file_type.SAMPLE_BYTES:
                    sample.extend(chunk[:file_type.SAMPLE_BYTES - len(sample)])
        except (OSError, ValueError):
            continue
        item.update(file_type.identify(bytes(sample), item.get("name", ""), item.get("content_type")))
    report["type_version"] = TYPE_VERSION
    return report
