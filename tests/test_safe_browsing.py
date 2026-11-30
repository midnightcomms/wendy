"""Google Safe Browsing lookup and durable scan snapshot tests."""

import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError

from wendy import safe_browsing, storage


class SafeBrowsingTests(unittest.TestCase):
    def test_classification_keeps_google_threat_types(self):
        classify = safe_browsing.classify_result
        self.assertEqual(classify("no_match", []), "Not found")
        self.assertEqual(classify("failed", []), "failed")
        self.assertEqual(classify("matched", [{"threat_types": ["MALWARE"]}]), "MALWARE")
        self.assertEqual(classify("matched", [{"threat_types": ["SOCIAL_ENGINEERING"]}]), "SOCIAL_ENGINEERING")
        self.assertEqual(classify("matched", [{"threat_types": ["UNWANTED_SOFTWARE"]}]), "UNWANTED_SOFTWARE")
        self.assertEqual(classify("matched", [{"threat_types": ["POTENTIALLY_HARMFUL_APPLICATION"]}]), "POTENTIALLY_HARMFUL_APPLICATION")
        self.assertEqual(classify("matched", [{"threat_types": ["UNKNOWN_THREAT_TYPE_99"]}]), "UNKNOWN_THREAT_TYPE_99")
        self.assertEqual(classify("matched", [{"threat_types": ["MALWARE", "UNWANTED_SOFTWARE"]}]), "MALWARE, UNWANTED_SOFTWARE")
        self.assertEqual(classify("matched", [{"threat_types": []}]), "Unclassified")

    def test_navigation_scope_and_private_url_filter(self):
        scan = {"target": "https://Example.com/start?token=secret#part",
                "target_attempts": [{"url": "https://example.com/start", "final_url": "https://example.com/end?key=value"}],
                "redirects": [{"url": "https://example.com/end?key=value"},
                              {"url": "http://127.0.0.1/internal"}],
                "final_url": "https://example.com/end?key=value"}
        self.assertEqual(safe_browsing.navigation_urls(scan),
                         ["https://example.com/start", "https://example.com/end"])
        self.assertIsNone(safe_browsing.lookup_url("https://user:pass@example.com/"))
        self.assertIsNone(safe_browsing.lookup_url("ftp://example.com/"))
        self.assertEqual(safe_browsing.lookup_url("https://Example.com:8443/path?token=secret"),
                         "https://example.com:8443/path")
        self.assertIsNone(safe_browsing.lookup_url("https://example.com:0/"))

    def test_v5_match_and_no_match_respect_cache_duration_without_leaking_key(self):
        payload = {"threats": [{"url": "https://example.com/evil", "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING"]}],
                   "cacheDuration": "300.5s"}
        with patch("wendy.safe_browsing.urlopen", return_value=io.BytesIO(json.dumps(payload).encode())) as request:
            result = safe_browsing.check_url("https://example.com/evil?secret=value", "private-api-key")
        self.assertEqual(result["status"], "matched")
        self.assertEqual(result["url"], "https://example.com/evil")
        self.assertEqual(result["matches"][0]["threat_types"], ["MALWARE", "SOCIAL_ENGINEERING"])
        self.assertNotIn("private-api-key", json.dumps(result))
        self.assertIn("urls=https%3A%2F%2Fexample.com%2Fevil", request.call_args.args[0].full_url)
        with patch("wendy.safe_browsing.urlopen", return_value=io.BytesIO(b'{"cacheDuration":"60s"}')):
            empty = safe_browsing.check_url("https://example.com/", "private-api-key")
        self.assertEqual(empty["status"], "no_match")
        self.assertEqual(empty["matches"], [])
        with patch("wendy.safe_browsing.urlopen", side_effect=HTTPError("https://example/?key=private-api-key", 429, "quota", {}, None)):
            with self.assertRaisesRegex(RuntimeError, "HTTP 429") as caught:
                safe_browsing.check_url("https://example.com/", "private-api-key")
        self.assertNotIn("private-api-key", str(caught.exception))

    def test_v5_protobuf_match_and_no_match(self):
        # Captured shapes from Google's v5 test URL and an ordinary no-match reply.
        threat = io.BytesIO(bytes.fromhex(
            "0a310a2b746573747361666562726f7773696e672e61707073706f742e636f6d2f732f"
            "6d616c776172652e68746d6c12020104120308ac02"))
        threat.headers = {"Content-Type": "application/x-protobuf"}
        with patch("wendy.safe_browsing.urlopen", return_value=threat):
            result = safe_browsing.check_url("https://testsafebrowsing.appspot.com/s/malware.html", "private-api-key")
        self.assertEqual(result["status"], "matched")
        self.assertEqual(result["matches"][0]["threat_types"],
                         ["MALWARE", "POTENTIALLY_HARMFUL_APPLICATION"])
        self.assertEqual(result["cache_duration"], "300s")

        clean = io.BytesIO(bytes.fromhex("120308ac02"))
        clean.headers = {"Content-Type": "application/x-protobuf"}
        with patch("wendy.safe_browsing.urlopen", return_value=clean):
            result = safe_browsing.check_url("https://example.com/", "private-api-key")
        self.assertEqual(result["status"], "no_match")
        self.assertEqual(result["matches"], [])

        malformed = io.BytesIO(bytes.fromhex("120308ac"))
        malformed.headers = {"Content-Type": "application/x-protobuf"}
        with patch("wendy.safe_browsing.urlopen", return_value=malformed):
            with self.assertRaisesRegex(ValueError, "invalid protobuf"):
                safe_browsing.check_url("https://example.com/", "private-api-key")

    def test_unknown_protobuf_threat_type_is_not_reported_as_no_match(self):
        def field(number, value):
            return bytes((number << 3 | 2, len(value))) + value
        threat = field(1, b"example.com/flagged") + field(2, bytes((99,)))
        response = io.BytesIO(field(1, threat) + field(2, bytes.fromhex("08ac02")))
        response.headers = {"Content-Type": "application/x-protobuf"}
        with patch("wendy.safe_browsing.urlopen", return_value=response):
            result = safe_browsing.check_url("https://example.com/flagged", "private-api-key")
        self.assertEqual(result["status"], "matched")
        self.assertEqual(result["matches"][0]["threat_types"], ["UNKNOWN_THREAT_TYPE_99"])

    def test_unclassified_threat_is_a_match_without_a_google_classification(self):
        payload = b'{"threats":[{"url":"example.com/","threatTypes":[]}],"cacheDuration":"300s"}'
        with patch("wendy.safe_browsing.urlopen", return_value=io.BytesIO(payload)):
            result = safe_browsing.check_url("https://example.com/", "private-api-key")
        self.assertEqual(result["status"], "matched")
        self.assertEqual(result["matches"], [{"expression": "example.com/", "threat_types": []}])
        self.assertEqual(safe_browsing.classify_result(result["status"], result["matches"]), "Unclassified")

    def test_no_match_does_not_search_as_malicious(self):
        with tempfile.TemporaryDirectory() as directory, patch("wendy.settings_store.get_key", return_value="test-key"):
            root = Path(directory)
            with patch.object(storage, "DATA_DIR", root), patch.object(storage, "DB_PATH", root / "scans.sqlite3"):
                storage.init_db()
                scan_id = storage.queue_scan("https://python.org/", "python.org")
                storage.finish_scan(scan_id, final_url="https://python.org/")
                storage.queue_safe_browsing(scan_id, ["https://python.org/"])
                job = storage.take_next_safe_browsing()
                storage.finish_safe_browsing(scan_id, job["url"], {
                    "status": "no_match", "checked_at": "2026-11-29T12:00:00+00:00",
                    "expires_at": "2099-11-29T12:05:00+00:00", "cache_duration": "300s", "matches": []})
                self.assertEqual(storage.count_scans("safebrowsing:malicious"), 0)
                self.assertEqual(storage.count_scans("safebrowsing:Not found"), 1)

    def test_saved_results_are_searchable_cached_without_archived_auto_queue(self):
        with tempfile.TemporaryDirectory() as directory, patch("wendy.settings_store.get_key", return_value="test-key"):
            root = Path(directory)
            with patch.object(storage, "DATA_DIR", root), patch.object(storage, "DB_PATH", root / "scans.sqlite3"):
                storage.init_db()
                scan_id = storage.queue_scan("https://example.com/", "example.com")
                storage.finish_scan(scan_id, final_url="https://example.com/redirected",
                                    redirects=[{"url": "https://example.com/", "status": 301}])
                storage.init_db()
                self.assertIsNone(storage.take_next_safe_browsing())
                storage.queue_safe_browsing(scan_id, ["https://example.com/", "https://example.com/redirected"])
                jobs = [storage.take_next_safe_browsing(), storage.take_next_safe_browsing()]
                self.assertEqual({job["url"] for job in jobs},
                                 {"https://example.com/", "https://example.com/redirected"})
                result = {"status": "matched", "checked_at": "2026-11-22T12:00:00+00:00",
                          "expires_at": "2099-11-22T12:05:00+00:00", "cache_duration": "300s",
                          "matches": [{"expression": "example.com/", "threat_types": ["MALWARE"]}]}
                storage.finish_safe_browsing(scan_id, jobs[0]["url"], result)
                storage.fail_safe_browsing(scan_id, jobs[1]["url"], "temporary failure")
                report = storage.get_scan(scan_id)
                self.assertTrue(report["safe_browsing"]["configured"])
                self.assertEqual({item["status"] for item in report["safe_browsing"]["items"]},
                                 {"matched", "failed"})
                self.assertEqual({item["category"] for item in report["safe_browsing"]["items"]},
                                 {"MALWARE", "failed"})
                self.assertEqual(storage.count_scans("safebrowsing:MALWARE"), 1)
                self.assertEqual(storage.get_cached_safe_browsing(jobs[0]["url"])["status"], "matched")
                self.assertEqual(storage.retry_safe_browsing(scan_id), 1)
                self.assertEqual(storage.recheck_expired_safe_browsing(scan_id), 0)
                with storage.connect() as conn:
                    conn.execute("UPDATE scan_safe_browsing SET expires_at='2020-01-01T00:00:00+00:00' WHERE scan_id=? AND url=?",
                                 (scan_id, jobs[0]["url"]))
                self.assertEqual(storage.recheck_expired_safe_browsing(scan_id), 1)


if __name__ == "__main__":
    unittest.main()
