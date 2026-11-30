import json
import tempfile
import unittest
import zipfile
from pathlib import Path

from wendy.performance_har import analyze_har


class PerformanceHarTests(unittest.TestCase):
    def test_waterfall_uses_saved_har_and_omits_query_values(self):
        har = {"log": {"pages": [{"id": "page-1", "pageTimings": {"onContentLoad": 180, "onLoad": 420}}],
                       "entries": [
            {"startedDateTime": "2026-11-25T12:00:00.100Z", "time": 120,
             "request": {"method": "GET", "url": "https://site.example/?key=secret"},
             "response": {"status": 200, "httpVersion": "HTTP/2.0", "bodySize": 100,
                          "content": {"mimeType": "text/html"}},
             "timings": {"blocked": -1, "dns": 10, "connect": 40, "ssl": 25,
                         "send": 1, "wait": 60, "receive": 9}, "_resourceType": "document", "pageref": "page-1"},
            {"startedDateTime": "2026-11-25T12:00:00.150Z", "time": 50,
             "request": {"method": "GET", "url": "https://site.example/app.js"},
             "response": {"status": 200, "httpVersion": "HTTP/2.0", "bodySize": 20,
                          "content": {"mimeType": "text/javascript"}},
             "timings": {"blocked": -1, "dns": -1, "connect": -1, "ssl": -1,
                         "send": 0, "wait": 40, "receive": 10}, "_resourceType": "script", "pageref": "page-1"},
        ]}}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "traffic.har.zip"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("traffic.har", json.dumps(har))
            report = analyze_har(path, {"requests": [{"method": "GET", "url": "https://site.example/?key",
                                                       "from_cache": False},
                                                      {"method": "GET", "url": "https://site.example/app.js",
                                                       "from_cache": True}]})
        self.assertEqual(report["status"], "captured")
        self.assertEqual(report["total_count"], 2)
        self.assertEqual(report["span_ms"], 120)
        self.assertEqual(report["response_bytes"], 120)
        self.assertEqual(report["cache_hits"], 1)
        self.assertEqual(report["entries"][1]["start_ms"], 50)
        self.assertEqual(report["entries"][0]["phases_ms"]["ssl"], 25)
        self.assertIsNone(report["entries"][0]["phases_ms"]["blocked"])
        self.assertEqual(report["pages"][0]["dom_content_loaded_ms"], 180)
        self.assertNotIn("secret", json.dumps(report))


if __name__ == "__main__":
    unittest.main()
