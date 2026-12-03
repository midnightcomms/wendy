"""Offline report export, including archive integrity and inert site data."""

import gzip
import hashlib
import io
import json
import tempfile
import unittest
import zipfile
from pathlib import Path

from wendy import report_export, server, storage


class ReportArchiveTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.old_data, self.old_db = storage.DATA_DIR, storage.DB_PATH
        storage.DATA_DIR = Path(self.temp.name)
        storage.DB_PATH = storage.DATA_DIR / "scans.sqlite3"
        storage.init_db()

    def tearDown(self):
        storage.DATA_DIR, storage.DB_PATH = self.old_data, self.old_db
        self.temp.cleanup()

    def test_archive_contains_one_click_report_and_hash(self):
        marker = '</script><script>window.archiveInjected=true</script>'
        scan_id = storage.queue_scan("https://example.com/", "example.com")
        root = storage.DATA_DIR / "artifacts" / scan_id
        root.mkdir(parents=True)
        raw = root / "raw.html.gz"
        dom = root / "rendered.html.gz"
        body = root / "response.body.gz"
        for path, contents in ((raw, b"<html>saved</html>"),
                               (dom, b"<html>rendered</html>"),
                               (body, b"text response")):
            with gzip.open(path, "wb") as handle:
                handle.write(contents)
        screenshot = root / "full-page.jpg"
        screenshot.write_bytes(b"\xff\xd8\xffmock-jpeg")
        storage.replace_response_headers(scan_id, [{
            "url": "https://example.com/data.txt", "status_code": 200,
            "resource_type": "fetch", "is_main": False,
            "headers": [{"name": "Content-Type", "value": "text/plain"},
                        {"name": "X-Archive-Marker", "value": marker}],
            "body_path": str(body), "body_sha1": hashlib.sha1(b"text response").hexdigest(),
            "body_size": 13,
        }])
        storage.finish_scan(scan_id, final_url="https://example.com/", status_code=200,
                            raw_html_path=str(raw), dom_path=str(dom), screenshot_path=str(screenshot),
                            dom_text=marker)
        scan = storage.get_scan(scan_id)

        class Download:
            def __init__(self):
                self.wfile = io.BytesIO()
                self.filename = None

            def _send_headers(self, length, content_type, filename=None):
                self.filename = filename
                self.content_type = content_type

        download = Download()
        server.AppHandler._archive(download, scan)
        self.assertEqual(download.content_type, "application/zip")
        with zipfile.ZipFile(io.BytesIO(download.wfile.getvalue())) as archive:
            names = set(archive.namelist())
            self.assertIn("report.html", names)
            self.assertIn("raw.html", names)
            self.assertIn("full-page.jpg", names)
            self.assertTrue(any(name.startswith("responses/") for name in names))
            report = archive.read("report.html").decode()
            self.assertIn("Archived site report", report)
            self.assertIn("Complete scan data", report)
            self.assertIn("data:image/jpeg;base64,", report)
            self.assertIn("\\u003c/script\\u003e", report)
            self.assertNotIn(marker, report)
            manifest = json.loads(archive.read("manifest.json"))
            self.assertEqual(manifest["sha256"]["report.html"],
                             hashlib.sha256(archive.read("report.html")).hexdigest())
            self.assertEqual(manifest["sha256"]["scan.json"],
                             hashlib.sha256(archive.read("scan.json")).hexdigest())

    def test_report_opens_offline_without_executing_captured_text(self):
        from playwright.sync_api import sync_playwright

        marker = '</script><script>window.archiveInjected=true</script>'
        filename = "responses/document/00000-" + "a" * 40 + ".html"
        scan = {"id": "12345678-1234-1234-1234-123456789abc",
                "host": "example.com", "target": "https://example.com/",
                "final_url": "https://example.com/", "status": "completed",
                "status_code": 200, "created_at": "2026-12-02T10:00:00Z",
                "network_mode": "direct", "user_agent_label": "Chromium",
                "dom_text": marker, "components": [], "vulnerabilities": [],
                "connections": [], "responses": [{
                    "response_index": 0, "response_url": "https://example.com/",
                    "status_code": 200, "file_group": "document", "file_type": "text/html",
                    "body_available": True, "archive_path": filename,
                    "filename": "index.html", "body_sha1": "a" * 40,
                }]}
        page_path = Path(self.temp.name) / "report.html"
        page_path.write_bytes(report_export.render_report(scan, [], [],
                              {"brand": report_export.brand_image()}, {}, [filename]))
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True)
            try:
                page = browser.new_page()
                errors, external = [], []
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.on("request", lambda request: external.append(request.url)
                        if request.url.startswith(("https://", "http://")) else None)
                page.goto(page_path.as_uri())
                self.assertEqual(page.locator("#panel h2").inner_text(), "Summary")
                page.get_by_role("button", name="Files", exact=True).click()
                self.assertEqual(page.locator("#panel a[download]").count(), 1)
                page.get_by_role("button", name="Content", exact=True).click()
                page.get_by_placeholder("Find in page text…").fill("archiveInjected")
                page.evaluate("window.dispatchEvent(new HashChangeEvent('hashchange'))")
                self.assertEqual(page.locator("#panel mark").inner_text(), "archiveInjected")
                self.assertFalse(page.evaluate("Boolean(window.archiveInjected)"))
                self.assertEqual(errors, [])
                self.assertEqual(external, [])
            finally:
                browser.close()


if __name__ == "__main__":
    unittest.main()
