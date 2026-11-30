"""Tranco snapshot validation, weekly refresh, and encrypted report integration."""

import io
import json
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import urlopen
from unittest.mock import patch

from wendy import server, storage, tranco


class TrancoTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.patches = [
            patch.object(tranco, "DATA_DIR", self.root),
            patch.object(tranco, "DB_PATH", self.root / "tranco.sqlite3"),
            patch.object(storage, "DATA_DIR", self.root),
            patch.object(storage, "DB_PATH", self.root / "scans.sqlite3"),
        ]
        for item in self.patches:
            item.start()
        storage.init_db()

    def tearDown(self):
        for item in reversed(self.patches):
            item.stop()
        self.temp.cleanup()

    def import_rows(self, list_id="PY4VJ", content=b"1,google.com\n2,example.com\n3,example.co.uk\n"):
        metadata = {"list_id": list_id, "list_date": "2026-11-28",
                    "download": f"https://tranco-list.eu/download/{list_id}/1000000"}
        with patch.object(tranco, "urlopen", return_value=io.BytesIO(content)):
            return tranco._import_list(metadata, "2026-11-29T12:00:00+00:00", expected_rows=3)

    def test_rank_lookup_report_search_and_weekly_replacement(self):
        self.assertEqual(self.import_rows(), 3)
        self.assertEqual(tranco.lookup("www.GOOGLE.com")["rank"], 1)
        self.assertEqual(tranco.lookup("shop.example.co.uk")["domain"], "example.co.uk")
        self.assertIsNone(tranco.lookup("unknown.test")["rank"])
        scan_id = storage.queue_scan("https://www.google.com/", "www.google.com")
        self.assertEqual(storage.get_scan(scan_id)["tranco_rank"], 1)
        self.assertEqual(storage.count_scans("tranco:top2"), 1)
        self.assertEqual(storage.list_scans()[0]["tranco_list_id"], "PY4VJ")

        self.import_rows("NEW12", b"1,example.com\n2,google.com\n3,example.co.uk\n")
        self.assertEqual(storage.sync_tranco_ranks(), 1)
        report = storage.get_scan(scan_id)
        self.assertEqual((report["tranco_rank"], report["tranco_domain"], report["tranco_list_id"]),
                         (2, "google.com", "NEW12"))
        self.assertEqual(storage.count_scans("tranco:top1"), 0)
        self.assertEqual(storage.count_scans("tranco:top2"), 1)
        self.assertEqual(storage.count_scans("tranco:2"), 1)
        self.assertEqual(storage.sync_tranco_ranks(), 0)

    def test_bad_download_retains_previous_snapshot_and_weekly_check(self):
        self.import_rows()
        with self.assertRaisesRegex(ValueError, "invalid rank"):
            self.import_rows("BAD12", b"1,google.com\n3,example.com\n3,example.co.uk\n")
        self.assertEqual(tranco.snapshot()["list_id"], "PY4VJ")
        just_after = datetime(2026, 11, 29, 13, tzinfo=timezone.utc)
        with patch.object(tranco, "_utc_now", return_value=just_after), patch.object(tranco, "_latest") as latest:
            self.assertEqual(tranco.refresh(), "not_due")
            latest.assert_not_called()
        after_week = just_after + timedelta(days=8)
        with patch.object(tranco, "_utc_now", return_value=after_week), patch.object(tranco, "_latest", return_value={
                "list_id": "PY4VJ", "list_date": "2026-11-28",
                "download": "https://tranco-list.eu/download/PY4VJ/1000000"}):
            self.assertEqual(tranco.refresh(), "unchanged")
        self.assertEqual(tranco.snapshot()["checked_at"], after_week.isoformat(timespec="seconds"))

    def test_tranco_wildcard_placeholder_keeps_rank_positions(self):
        self.import_rows(content=b"1,google.com\n2,_wildcard_.ph\n3,example.com\n")
        self.assertEqual(tranco.lookup("example.com")["rank"], 3)
        self.assertIsNone(tranco.lookup("_wildcard_.ph")["rank"])
        with patch.object(tranco.secrets, "randbelow", side_effect=[1, 2]):
            choice = tranco.random_site()
        self.assertEqual((choice["domain"], choice["rank"], choice["list_id"]),
                         ("example.com", 3, "PY4VJ"))

    def test_random_endpoint_requires_login_and_reports_unavailable_list(self):
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.AppHandler)
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        url = f"http://127.0.0.1:{httpd.server_port}/api/tranco/random"
        try:
            with patch.object(server.AppHandler, "_authorized", return_value=False):
                with self.assertRaises(HTTPError) as failure:
                    urlopen(url)
                self.assertEqual(failure.exception.code, 401)
            with patch.object(server.AppHandler, "_authorized", return_value=True):
                with self.assertRaises(HTTPError) as failure:
                    urlopen(url)
                self.assertEqual(failure.exception.code, 503)
                self.import_rows()
                with patch.object(tranco.secrets, "randbelow", return_value=0):
                    with urlopen(url) as response:
                        choice = json.load(response)
                self.assertEqual(choice, {"domain": "google.com", "rank": 1,
                                          "list_id": "PY4VJ", "list_date": "2026-11-28"})
        finally:
            httpd.shutdown()
            httpd.server_close()
            thread.join(timeout=2)

    def test_public_refresh_runs_while_reports_are_locked(self):
        class OneCycle:
            done = False

            def is_set(self):
                return self.done

            def wait(self, _seconds):
                self.done = True

        from threading import Event
        unlocked = Event()
        with patch.object(server.tranco, "refresh", return_value="updated") as refresh, \
             patch.object(server.tranco, "snapshot", return_value={"list_id": "PY4VJ"}), \
             patch.object(server.storage, "sync_tranco_ranks", return_value=1) as sync:
            server.tranco_worker_loop(OneCycle(), unlocked)
            refresh.assert_called_once()
            sync.assert_not_called()
            unlocked.set()
            server.tranco_worker_loop(OneCycle(), unlocked)
            self.assertEqual(sync.call_count, 1)


if __name__ == "__main__":
    unittest.main()
