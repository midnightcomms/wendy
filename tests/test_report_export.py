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

    def test_iis2bleed_evidence_links_open_saved_header_protocol_and_tls(self):
        from playwright.sync_api import sync_playwright

        url = "https://iis.example.test/"
        scan = {"id": "12345678-1234-1234-1234-123456789abc", "host": "iis.example.test",
                "target": url, "final_url": url, "status": "completed", "status_code": 200,
                "created_at": "2026-12-09T10:00:00Z", "network_mode": "direct",
                "components": [], "vulnerabilities": [], "connections": [],
                "responses": [{"response_index": 0, "response_url": url, "status_code": 200}],
                "performance": {"status": "captured", "entries": [
                    {"url": url, "status": 200, "protocol": "HTTP/2.0"}]},
                "tls": {"alpn": "h2"},
                "risk": {"score": 10, "label": "Low attention", "sections": [
                    {"name": "Potential platform exposure", "points": 10}]},
                "dast": {"findings": [{"rule": "iis2bleed-potential-exposure",
                    "title": "Potential IIS2BLEED exposure (CVE-2026-145705)",
                    "cve_id": "CVE-2026-145705", "assessment": "potential_exposure",
                    "patch_status": "unknown", "evidence": "IIS and HTTP/2 observed",
                    "response_index": 0, "evidence_refs": [
                        {"kind": "header", "label": "Server: Microsoft-IIS", "response_index": 0,
                         "field": "server"},
                        {"kind": "performance", "label": "Captured HTTP/2.0 response",
                         "response_url": url, "marker": "HTTP/2.0"},
                        {"kind": "tls", "label": "TLS ALPN: h2", "field": "alpn", "marker": "h2"},
                    ]}]}}
        page_path = Path(self.temp.name) / "iis2bleed-report.html"
        page_path.write_bytes(report_export.render_report(scan, [{"response_index": 0,
            "name": "Server", "value": "Microsoft-IIS/10.0"}], [],
            {"brand": report_export.brand_image()}, {}, []))
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True)
            try:
                page = browser.new_page()
                errors = []
                page.on("pageerror", lambda error: errors.append(str(error)))
                page.goto(page_path.as_uri())
                self.assertIn("Potential platform exposure +10", page.locator("#panel").inner_text())
                page.get_by_role("button", name="Security", exact=True).click()
                page.get_by_role("button", name="Captured HTTP/2.0 response →").click()
                self.assertEqual(page.locator("#panel h2").inner_text(), "Performance")
                self.assertEqual(page.locator("#section-traffic-statistics mark").inner_text(), url)
                page.get_by_role("button", name="Security", exact=True).click()
                page.get_by_role("button", name="TLS ALPN: h2 →").click()
                self.assertEqual(page.locator("#panel h2").inner_text(), "Security")
                self.assertEqual(page.locator("#section-tls-and-certificates mark").inner_text(), "alpn")
                page.get_by_role("button", name="Server: Microsoft-IIS · response #0 →").click()
                self.assertEqual(page.locator("#panel h2").inner_text(), "HTTP transactions")
                self.assertEqual(page.locator("#response-0 .response-headers-detail mark").inner_text(), "Server")
                self.assertEqual(errors, [])
            finally:
                browser.close()


if __name__ == "__main__":
    unittest.main()
