import tempfile
import unittest
from pathlib import Path

from wendy import storage


class SurfaceStorageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.old_dir, self.old_db = storage.DATA_DIR, storage.DB_PATH
        storage.DATA_DIR = Path(self.temp.name)
        storage.DB_PATH = storage.DATA_DIR / "scans.sqlite3"
        storage.init_db()

    def tearDown(self):
        storage.DATA_DIR, storage.DB_PATH = self.old_dir, self.old_db
        self.temp.cleanup()

    def test_new_values_persist_search_and_delete(self):
        scan_id = storage.queue_scan("https://site.example/", "site.example")
        storage.update_scan(scan_id, status="completed",
            browser_json={"version": 2, "frames": [{"url": "https://site.example/widget", "name": "widget"}],
                          "workers": [{"url": "https://site.example/worker.js"}],
                          "websockets": [{"url": "wss://site.example/live"}]},
            performance_json={"version": 1, "status": "captured", "entries": [
                {"url": "https://site.example/api", "method": "POST", "protocol": "HTTP/2.0",
                 "resource_type": "fetch", "duration_ms": 125.5}]},
            surface_json={"version": 1, "forms": [{"action": "https://site.example/login", "method": "POST",
                "controls": [{"name": "username", "type": "email"}]}],
                "storage": [{"origin": "https://site.example", "local_storage": {"keys": ["user-theme"]},
                    "session_storage": {"keys": []}, "cache_storage": {"names": ["app-shell"]},
                    "indexed_db": {"databases": [{"name": "app-db", "object_stores": ["profiles"]}]}}],
                "manifests": [{"url": "https://site.example/app.webmanifest", "name": "Site App"}],
                "service_worker_references": [{"source_url": "https://site.example/app.js",
                    "registration_url": "https://site.example/sw.js"}]})
        scan = storage.get_scan(scan_id)
        self.assertEqual(scan["performance"]["entries"][0]["duration_ms"], 125.5)
        self.assertEqual(scan["surface"]["forms"][0]["controls"][0]["name"], "username")
        for query in ("frame:widget", "worker:worker.js", "websocket:live", "performance:125.5",
                      "form:username", "storage:app-db", "storage:app-shell", "pwa:sw.js"):
            self.assertIn(scan_id, [item["id"] for item in storage.list_scans(query)], query)
        storage.delete_scan(scan_id)
        self.assertEqual(storage.list_scans("form:username"), [])


if __name__ == "__main__":
    unittest.main()
