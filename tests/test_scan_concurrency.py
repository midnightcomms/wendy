"""Five scan workers claim distinct queued scans concurrently."""

import os
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from wendy import server, storage


class ScanConcurrencyTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.old_dir, self.old_db = storage.DATA_DIR, storage.DB_PATH
        storage.DATA_DIR = Path(self.temp.name)
        storage.DB_PATH = storage.DATA_DIR / "scans.sqlite3"
        storage.init_db()

    def tearDown(self):
        storage.DATA_DIR, storage.DB_PATH = self.old_dir, self.old_db
        self.temp.cleanup()

    def test_worker_count_defaults_and_caps_at_five(self):
        for value, expected in (("5", 5), ("9", 5), ("0", 1), ("invalid", 5)):
            with self.subTest(value=value), patch.dict(os.environ, {"SCAN_WORKERS": value}):
                self.assertEqual(server.scan_worker_count(), expected)
        with patch.dict(os.environ, {"SCAN_WORKERS": ""}):
            self.assertEqual(server.scan_worker_count(), 5)

    def test_five_workers_claim_five_distinct_jobs(self):
        ids = [storage.queue_scan(f"https://site{i}.example/", f"site{i}.example") for i in range(6)]
        claimed = []
        lock = threading.Lock()
        ready = threading.Barrier(6)
        release = threading.Event()
        stop = threading.Event()

        class FakeProxy:
            traffic = None

            def shutdown(self): pass
            def server_close(self): pass

        def capture(scan, _proxy):
            with lock:
                claimed.append(scan["id"])
            ready.wait(timeout=10)
            release.wait(timeout=10)

        with patch.object(server, "tor_status", return_value={"ready": True, "running": False, "timed_out": False}), \
             patch.object(server, "start_proxy", return_value=FakeProxy()), \
             patch.object(server, "capture", side_effect=capture):
            workers = [threading.Thread(target=server.worker_loop, args=(i, stop), daemon=True)
                       for i in range(5)]
            for thread in workers:
                thread.start()
            try:
                ready.wait(timeout=10)
                self.assertEqual(len(set(claimed)), 5)
                self.assertEqual(set(claimed), set(ids[:5]))
                with storage.connect() as conn:
                    statuses = {row["id"]: row["status"] for row in conn.execute(
                        "SELECT id, status FROM scans WHERE id IN (" + ",".join("?" for _ in ids) + ")", ids)}
                self.assertEqual([statuses[scan_id] for scan_id in ids], ["running"] * 5 + ["queued"])
            finally:
                stop.set()
                release.set()
                for thread in workers:
                    thread.join(timeout=5)


if __name__ == "__main__":
    unittest.main()
