"""QR URL extraction from retained evidence and explicit secondary scans."""

import gzip
import io
import os
import tempfile
import unittest
from pathlib import Path

import zxingcpp
from PIL import Image

from wendy import artifact_store, auth_store, storage
from wendy.qr_codes import analyze_saved_scan, qr_url, scan_target
from wendy.server import AppHandler


class QrCodeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.previous = (storage.DATA_DIR, storage.DB_PATH, artifact_store.ROOT, auth_store._DATA_KEY)
        storage.DATA_DIR = Path(self.temp.name)
        storage.DB_PATH = storage.DATA_DIR / "scans.sqlite3"
        artifact_store.set_root(storage.DATA_DIR / "artifacts")
        auth_store.set_worker_key(os.urandom(32))
        storage.init_db()

    def tearDown(self):
        storage.DATA_DIR, storage.DB_PATH, artifact_store.ROOT, auth_store._DATA_KEY = self.previous
        self.temp.cleanup()

    def dispatch(self, path):
        handler = object.__new__(AppHandler)
        handler.path = path
        handler.headers = {}
        handler._authorized = lambda **_kwargs: True
        handler._body = lambda: {}
        result = {}
        handler._json = lambda value, status=200: result.update(value=value, status=status)
        handler._error = lambda message, status=400: result.update(value={"error": message}, status=status)
        handler.do_POST()
        return result

    def test_qr_urls_are_archived_and_scanned_only_after_explicit_post(self):
        destination = "https://destination.example:8443/path?ticket=one#details"
        barcode = zxingcpp.create_barcode(destination, zxingcpp.BarcodeFormat.QRCode)
        image = Image.fromarray(barcode.to_image(scale=5))
        output = io.BytesIO()
        image.save(output, format="PNG")
        png = output.getvalue()

        scan_id = storage.queue_scan("https://source.example/", "source.example")
        root = storage.DATA_DIR / "artifacts" / scan_id
        root.mkdir(parents=True)
        body_path = root / "qr.body.gz"
        with gzip.open(body_path, "wb") as handle:
            handle.write(png)
        viewport = root / "viewport.png"
        viewport.write_bytes(png)
        artifact_store.seal_file(body_path)
        artifact_store.seal_file(viewport)
        self.assertTrue(artifact_store.encrypted(body_path))
        storage.replace_response_headers(scan_id, [{
            "url": "https://source.example/assets/check-in.png", "status_code": 200,
            "resource_type": "image", "body_path": str(body_path), "body_size": len(png),
            "headers": [{"name": "Content-Type", "value": "image/png"}],
        }])
        storage.update_scan(scan_id, status="completed", finished_at=storage.now(),
                            final_url="https://source.example/", viewport_path=str(viewport))
        self.assertEqual(storage.count_scans(), 1)
        self.assertEqual(storage.take_next_qr_analysis(), scan_id)
        report = analyze_saved_scan(scan_id)
        storage.finish_qr_analysis(scan_id, report)
        self.assertEqual(storage.count_scans(), 1, "QR decoding queued a scan without a click")
        self.assertEqual(report["status"], "completed")
        self.assertEqual(len(report["items"]), 1)
        finding = report["items"][0]
        self.assertEqual(finding["url"], destination)
        self.assertEqual({item["kind"] for item in finding["references"]}, {"response", "viewport"})
        self.assertEqual(finding["references"][0]["image_url"],
                         "https://source.example/assets/check-in.png")
        self.assertEqual(storage.get_scan(scan_id)["qr_codes"]["items"], report["items"])
        self.assertEqual([item["id"] for item in storage.list_scans("qr:destination.example")], [scan_id])

        result = self.dispatch(f"/api/scans/{scan_id}/qr/0/scan")
        self.assertEqual(result["status"], 202)
        child = storage.get_scan(result["value"]["id"])
        self.assertEqual(child["target"], destination)
        self.assertEqual(child["network_mode"], "direct")
        self.assertEqual(storage.count_scans(), 2)
        self.assertEqual(self.dispatch(f"/api/scans/{scan_id}/qr/99/scan")["status"], 404)

    def test_only_supported_public_urls_can_be_queued(self):
        self.assertIsNone(qr_url("WIFI:T:WPA;S:network;P:secret;;"))
        self.assertIsNone(qr_url("javascript:alert(1)"))
        self.assertIsNone(qr_url("https://example.com/a b"))
        for value in ("http://127.0.0.1/", "http://intranet.local/", "https://user:pass@example.com/"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                scan_target(value)
        target, route = scan_target("https://example.com/path?token=abc#view")
        self.assertEqual((target, route), ("https://example.com/path?token=abc#view", "direct"))


if __name__ == "__main__":
    unittest.main()
