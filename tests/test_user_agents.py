"""Browser-profile submission and archived identity coverage."""

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from wendy import storage
from wendy.server import AppHandler
from wendy.user_agents import PROFILES, selected_profiles


class UserAgentTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.old_dir, self.old_db = storage.DATA_DIR, storage.DB_PATH
        storage.DATA_DIR = Path(self.tmp.name)
        storage.DB_PATH = storage.DATA_DIR / "scans.sqlite3"
        storage.init_db()

    def tearDown(self):
        storage.DATA_DIR, storage.DB_PATH = self.old_dir, self.old_db
        self.tmp.cleanup()

    def dispatch(self, path, data=None):
        handler = object.__new__(AppHandler)
        handler.path = path
        handler.headers = {}
        handler._authorized = lambda **_kwargs: True
        handler._body = lambda: data
        response = {}
        handler._json = lambda value, status=200: response.update(value=value, status=status)
        handler._error = lambda message, status=400: response.update(value={"error": message}, status=status)
        (handler.do_POST if data is not None else handler.do_GET)()
        return response

    def test_all_named_profiles_have_distinct_expected_tokens(self):
        self.assertEqual(len(PROFILES), 8)
        for name, token in (("edge_windows", "Windows NT 10.0"), ("edge_macos", "Edg/"),
                            ("safari_macos", "Version/"), ("chrome_linux", "X11; Linux"),
                            ("firefox_linux", "Firefox/"), ("safari_ios", "iPhone"),
                            ("chrome_android", "Mobile Safari/")):
            with self.subTest(name=name):
                self.assertIn(token, PROFILES[name]["user_agent"])
        self.assertIsNone(PROFILES["chromium"]["user_agent"])
        self.assertTrue(PROFILES["safari_ios"]["mobile"])
        self.assertTrue(PROFILES["chrome_android"]["mobile"])
        self.assertEqual(selected_profiles(None), ["chromium"])
        for bad in ([], ["unknown"], ["chrome_linux", "chrome_linux"], "chrome_linux"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                selected_profiles(bad)

    def test_batch_persists_profiles_searches_and_rescans(self):
        self.assertEqual(len(self.dispatch("/api/user-agents")["value"]["profiles"]), len(PROFILES))
        result = self.dispatch("/api/scans", {"targets": "example.com\nexample.org",
                                              "user_agent_profiles": ["edge_windows", "safari_ios"]})["value"]
        self.assertEqual(len(result["queued"]), 4)
        first = storage.get_scan(result["queued"][0]["id"])
        self.assertEqual(first["user_agent_profile"], "edge_windows")
        self.assertIn("Edg/", first["user_agent"])
        self.assertEqual(first["user_agent_label"], "Edge on Windows")
        self.assertEqual(len(storage.list_scans("agent:Safari on iOS")), 2)
        self.assertEqual(len(storage.list_scans("agent:Edg")), 2)
        rescan = self.dispatch(f"/api/scans/{result['queued'][1]['id']}/rescan", {})["value"]
        self.assertEqual(storage.get_scan(rescan["id"])["user_agent_profile"], "safari_ios")
        self.assertEqual(storage.get_scan(rescan["id"])["user_agent"], PROFILES["safari_ios"]["user_agent"])

    def test_invalid_or_oversized_profile_batch_is_atomic(self):
        for payload in ({"targets": "example.com", "user_agent_profiles": ["other"]},
                        {"targets": "example.com", "user_agent_profiles": []},
                        {"targets": "\n".join(f"example{i}.com" for i in range(13)),
                         "user_agent_profiles": list(PROFILES)}):
            with self.subTest(payload=payload):
                self.assertEqual(self.dispatch("/api/scans", payload)["status"], 400)
        self.assertEqual(storage.count_scans(), 0)

    def test_legacy_docker_scan_identity_is_marked_inferred(self):
        scan_id = storage.queue_scan("https://example.com/", "example.com")
        with storage.connect() as conn:
            conn.execute("UPDATE scans SET user_agent_profile=NULL, user_agent=NULL WHERE id=?", (scan_id,))
        with patch.dict(os.environ, {"PLAYWRIGHT_BROWSERS_PATH": "/ms-playwright", "APP_DATA_DIR": "/data"}):
            with storage.connect() as conn:
                storage._index_scan_metadata(conn, scan_id)
            report = storage.get_scan(scan_id)
            self.assertEqual(report["user_agent_label"], "Chromium on Linux (inferred)")
            self.assertEqual(report["user_agent_icon_profile"], "chromium")
            self.assertTrue(report["user_agent_inferred"])
            self.assertIsNone(report["user_agent"])
            self.assertEqual([item["id"] for item in storage.list_scans("agent:legacy")], [scan_id])
        with patch.dict(os.environ, {"PLAYWRIGHT_BROWSERS_PATH": "", "APP_DATA_DIR": ""}):
            self.assertEqual(storage.get_scan(scan_id)["user_agent_label"], "Not recorded")


if __name__ == "__main__":
    unittest.main()
