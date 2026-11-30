"""Opt-in directory download scope, encrypted storage, and archive endpoints."""

import gzip
import hashlib
import io
import json
import os
import socket
import tempfile
import threading
import unittest
import pyzipper
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.request import urlopen

from wendy import artifact_store, auth_store, directory_bulk, storage
from wendy.server import AppHandler


ROOT_HTML = b'''<html><title>Index of /pub/</title><body>
<a href="one.txt">one.txt</a><a href="empty.jpg">empty.jpg</a><a href="sub/">sub/</a>
<a href="../private.txt">Parent file</a>
<a href="https://other.example/foreign.bin">Other site</a></body></html>'''


class Fixture(BaseHTTPRequestHandler):
    hits = []

    def do_GET(self):
        Fixture.hits.append(self.path)
        if self.path == "/pub/redirect.txt":
            self.send_response(302)
            self.send_header("Location", "/private.txt")
            self.end_headers()
            return
        resources = {
            "/pub/sub/": (b'<title>Index of /pub/sub/</title><a href="two.bin">two.bin</a>', "text/html"),
            "/pub/one.txt": (b"first saved file", "text/plain"),
            "/pub/empty.jpg": (b"", "image/jpeg"),
            "/pub/sub/two.bin": (b"second saved file", "application/octet-stream"),
            "/private.txt": (b"must not be fetched", "text/plain"),
        }
        body, mime = resources.get(self.path, (b"missing", "text/plain"))
        self.send_response(200 if self.path in resources else 404)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


class PublicTestHandler(AppHandler):
    def _authorized(self, **_kwargs):
        return True


class DirectoryBulkTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.previous = (storage.DATA_DIR, storage.DB_PATH, artifact_store.ROOT, auth_store._DATA_KEY)
        storage.DATA_DIR = self.root
        storage.DB_PATH = self.root / "scans.sqlite3"
        artifact_store.set_root(self.root / "artifacts")
        auth_store.set_worker_key(os.urandom(32))
        storage.init_db()
        Fixture.hits = []
        self.fixture = ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
        threading.Thread(target=self.fixture.serve_forever, daemon=True).start()

    def tearDown(self):
        self.fixture.shutdown()
        self.fixture.server_close()
        storage.DATA_DIR, storage.DB_PATH, artifact_store.ROOT, auth_store._DATA_KEY = self.previous
        self.temp.cleanup()

    def test_downloads_only_listed_files_within_directory_and_keeps_hashes(self):
        start = f"http://127.0.0.1:{self.fixture.server_port}/pub/"
        scan_id = storage.queue_scan(start, "127.0.0.1", bulk_mode=True)
        root = self.root / "artifacts" / scan_id
        root.mkdir(parents=True)
        html_path = root / "raw.html.gz"
        with gzip.open(html_path, "wb") as handle:
            handle.write(ROOT_HTML)
        storage.update_scan(scan_id, status="completed", finished_at=storage.now(),
                            final_url=start, raw_html_path=str(html_path))

        self.assertEqual(storage.take_next_bulk_analysis(), scan_id)
        connector = lambda _host, port: (socket.create_connection(("127.0.0.1", port)), "127.0.0.1")
        result = directory_bulk.analyze_saved_scan(scan_id, connector=connector)
        self.assertEqual(result["type_version"], directory_bulk.TYPE_VERSION)
        self.assertEqual(result["items"][0]["file_type"], "text/plain")
        storage.finish_bulk_analysis(scan_id, result)
        self.assertEqual(result["status"], "completed", result)
        self.assertEqual(result["downloaded"], 3)
        self.assertEqual(set(Fixture.hits), {"/pub/sub/", "/pub/one.txt", "/pub/empty.jpg", "/pub/sub/two.bin"})
        self.assertEqual(storage.take_next_bulk_analysis(), None)
        self.assertEqual(storage.get_scan(scan_id)["bulk_directory"]["items"], result["items"])
        for item, expected in zip(result["items"], (b"first saved file", b"", b"second saved file")):
            path = root / item["artifact"]
            self.assertTrue(artifact_store.encrypted(path))
            self.assertEqual(b"".join(artifact_store.iter_decrypted_chunks(path)), expected)
            self.assertEqual(item["sha1"], hashlib.sha1(expected).hexdigest())
            self.assertEqual(item["sha256"], hashlib.sha256(expected).hexdigest())
            self.assertEqual([entry["id"] for entry in storage.list_scans("sha1:" + item["sha1"])], [scan_id])
            self.assertEqual([entry["id"] for entry in storage.list_scans("sha256:" + item["sha256"])], [scan_id])

        web = ThreadingHTTPServer(("127.0.0.1", 0), PublicTestHandler)
        threading.Thread(target=web.serve_forever, daemon=True).start()
        try:
            base = f"http://127.0.0.1:{web.server_port}/api/scans/{scan_id}/bulk"
            with urlopen(base + "/0/inspect") as response:
                self.assertEqual(response.headers["Content-Type"], "application/json; charset=utf-8")
                self.assertEqual(response.headers["Content-Security-Policy"], "default-src 'none'; sandbox")
                self.assertEqual(response.headers["Cache-Control"], "no-store")
                inspected = json.load(response)
                self.assertEqual(inspected["text"], "first saved file")
                self.assertEqual(inspected["sha1"], result["items"][0]["sha1"])
                self.assertTrue(inspected["strings"])
            with urlopen(base + "/1/inspect") as response:
                self.assertEqual(json.load(response)["size"], 0)
            with urlopen(base + "/0") as response:
                self.assertEqual(response.headers["Content-Type"], "application/zip")
                self.assertIn('filename="one.txt.zip"', response.headers["Content-Disposition"])
                with pyzipper.AESZipFile(io.BytesIO(response.read())) as archive:
                    self.assertEqual(archive.namelist(), ["one.txt"])
                    self.assertTrue(archive.getinfo("one.txt").flag_bits & 1)
                    with self.assertRaises(RuntimeError):
                        archive.read("one.txt")
                    with self.assertRaises(RuntimeError):
                        archive.read("one.txt", pwd=b"wrong")
                    self.assertEqual(archive.read("one.txt", pwd=b"infected"), b"first saved file")
            with urlopen(base + "/1") as response:
                with pyzipper.AESZipFile(io.BytesIO(response.read())) as archive:
                    self.assertEqual(archive.namelist(), ["empty.jpg"])
                    with self.assertRaises(RuntimeError):
                        archive.read("empty.jpg")
                    self.assertEqual(archive.read("empty.jpg", pwd=b"infected"), b"")
            with urlopen(base + "/archive") as response:
                self.assertEqual(response.headers["Content-Type"], "application/zip")
                with pyzipper.AESZipFile(io.BytesIO(response.read())) as archive:
                    self.assertEqual(set(archive.namelist()), {"manifest.json", *(item["archive_name"] for item in result["items"])})
                    self.assertTrue(all(entry.flag_bits & 1 for entry in archive.infolist()))
                    with self.assertRaises(RuntimeError):
                        archive.read("manifest.json")
                    self.assertEqual(json.loads(archive.read("manifest.json", pwd=b"infected"))["downloaded"], 3)
                    for item, expected in zip(result["items"], (b"first saved file", b"", b"second saved file")):
                        self.assertEqual(archive.read(item["archive_name"], pwd=b"infected"), expected)
        finally:
            web.shutdown()
            web.server_close()

        old_report = json.loads(json.dumps(result))
        old_report.pop("type_version")
        for item in old_report["items"]:
            for key in ("file_type", "type_label", "type_source", "content_mime",
                        "header_mime", "filename_mime", "type_conflict"):
                item.pop(key, None)
        with storage.connect() as conn:
            conn.execute("UPDATE scans SET bulk_json=? WHERE id=?", (json.dumps(old_report), scan_id))
        claimed = storage.take_next_bulk_type_backfill()
        self.assertEqual(claimed[0], scan_id)
        directory_bulk.classify_archived_files(*claimed)
        storage.finish_bulk_type_backfill(*claimed)
        self.assertEqual(storage.get_scan(scan_id)["bulk_directory"]["items"][0]["file_type"], "text/plain")
        self.assertEqual(set(Fixture.hits), {"/pub/sub/", "/pub/one.txt", "/pub/empty.jpg", "/pub/sub/two.bin"})

    def test_mode_requires_explicit_opt_in_and_a_directory_index(self):
        plain = storage.queue_scan("https://example.test/", "example.test")
        storage.update_scan(plain, status="completed", finished_at=storage.now())
        self.assertIsNone(storage.take_next_bulk_analysis())
        scan_id = storage.queue_scan("https://example.test/", "example.test", bulk_mode=True)
        root = self.root / "artifacts" / scan_id
        root.mkdir(parents=True)
        html_path = root / "raw.html.gz"
        with gzip.open(html_path, "wb") as handle:
            handle.write(b"<html><title>Normal site</title><a href='/admin'>link</a></html>")
        storage.update_scan(scan_id, status="completed", finished_at=storage.now(),
                            final_url="https://example.test/", raw_html_path=str(html_path))
        self.assertEqual(storage.take_next_bulk_analysis(), scan_id)
        report = directory_bulk.analyze_saved_scan(scan_id)
        self.assertEqual(report["status"], "unavailable")
        self.assertEqual(report["items"], [])

    def test_redirect_outside_directory_is_blocked_before_fetch(self):
        start = f"http://127.0.0.1:{self.fixture.server_port}/pub/"
        scan_id = storage.queue_scan(start, "127.0.0.1", bulk_mode=True)
        root = self.root / "artifacts" / scan_id
        root.mkdir(parents=True)
        html_path = root / "raw.html.gz"
        with gzip.open(html_path, "wb") as handle:
            handle.write(b'<title>Index of /pub/</title><a href="redirect.txt">redirect</a>')
        storage.update_scan(scan_id, status="completed", finished_at=storage.now(),
                            final_url=start, raw_html_path=str(html_path))
        connector = lambda _host, port: (socket.create_connection(("127.0.0.1", port)), "127.0.0.1")
        report = directory_bulk.analyze_saved_scan(scan_id, connector=connector)
        self.assertEqual(report["status"], "partial")
        self.assertEqual(report["downloaded"], 0)
        self.assertIn("left the submitted directory", report["items"][0]["error"])
        self.assertEqual(Fixture.hits, ["/pub/redirect.txt"])


if __name__ == "__main__":
    unittest.main()
