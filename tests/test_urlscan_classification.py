"""Cached urlscan classifications remain available with search results."""

import tempfile
import unittest
from pathlib import Path

from wendy import storage


class UrlscanClassificationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.old_dir, self.old_db = storage.DATA_DIR, storage.DB_PATH
        storage.DATA_DIR = Path(self.tmp.name)
        storage.DB_PATH = storage.DATA_DIR / "scans.sqlite3"
        storage.init_db()

    def tearDown(self):
        storage.DATA_DIR, storage.DB_PATH = self.old_dir, self.old_db
        self.tmp.cleanup()

    def test_full_result_verdict_and_labels_enrich_cached_search(self):
        scan_id = storage.queue_scan("https://example.com/", "example.com")
        uuid = "11111111-1111-4111-8111-111111111111"
        search = {"results": [{"_id": uuid, "page": {"title": "Example"}, "labels": []},
                              {"_id": "22222222-2222-4222-8222-222222222222", "page": {"title": "Other"}}]}
        storage.set_urlscan_cache(scan_id, "search|primary|", search)
        storage.set_urlscan_cache(scan_id, "result|" + uuid,
                                  {"verdicts": {"malicious": True, "categories": ["phishing"], "score": 85},
                                   "labels": ["domain.parked"]})
        merged = storage.get_urlscan_cache(scan_id, "search|primary|")["result"]["results"]
        self.assertEqual(merged[0]["verdicts"]["categories"], ["phishing"])
        self.assertEqual(merged[0]["labels"], ["domain.parked"])
        self.assertNotIn("verdicts", merged[1])
        original = next(entry["result"] for entry in storage.all_urlscan_cache(scan_id)
                        if entry["key"] == "search|primary|")["results"][0]
        self.assertNotIn("verdicts", original)


if __name__ == "__main__":
    unittest.main()
