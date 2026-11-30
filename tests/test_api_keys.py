"""API key candidate detection and safe report persistence."""

import gzip
import json
import tempfile
import unittest
from pathlib import Path

from wendy import api_keys, storage


AWS_ID = "AKIA" + "7N9Q2P4R6S8T0V1W"  # Synthetic fixture; keep scanners from treating it as a leaked credential.
GITHUB_TOKEN = "ghp_" + "aB7cD9eF2gH4jK6mN8pQ1rS3tU5vW7xY9zA0"
GENERIC_KEY = "Z9vP2qR8sT4uV6wX1yA3bC5dE7fG0hJ2"
BOOMR_KEY = "q7V9m-K2p4R-t6W8x-Y1z3A-b5C7d"


class ApiKeyTests(unittest.TestCase):
    def test_prefixed_api_key_in_definitions_is_called_out(self):
        with tempfile.TemporaryDirectory() as directory:
            html = f'<script>window.BOOMR_API_key="{BOOMR_KEY}";</script>'
            definitions = {"version": 2, "items": [{"kind": "global", "name": "BOOMR_API_key",
                "value": '"' + BOOMR_KEY + '"', "source": "rendered DOM script",
                "url": "https://example.com/", "response_index": None, "line": 1}]}
            result = api_keys.analyze("https://example.com/", html, html, [], [], [], {},
                                      Path(directory), definitions)
            self.assertEqual(len(result["findings"]), 1)
            item = result["findings"][0]
            self.assertEqual(item["type"], "Akamai mPulse app key (client identifier)")
            self.assertEqual(item["names"], ["BOOMR_API_key"])
            self.assertEqual({location["source"] for location in item["locations"]},
                             {"raw HTML", "parsed definition"})
            self.assertNotIn(BOOMR_KEY, json.dumps(result))

    def test_saved_definition_value_is_analyzed_even_without_raw_match(self):
        with tempfile.TemporaryDirectory() as directory:
            definitions = {"version": 2, "items": [{"kind": "global", "name": "BOOMR_API_key",
                "value": '"' + BOOMR_KEY + '"', "source": "rendered DOM script",
                "url": "https://example.com/", "response_index": None, "line": 1}]}
            result = api_keys.analyze("https://example.com/", "", "", [], [], [], {},
                                      Path(directory), definitions)
            self.assertEqual(result["findings"][0]["locations"][0]["source"], "parsed definition")

    def test_provider_and_named_matches_are_redacted_and_grouped(self):
        with tempfile.TemporaryDirectory() as directory:
            html = f'<script>const apiKey="{GENERIC_KEY}"; const id="{AWS_ID}";</script>'
            result = api_keys.analyze("https://example.com/", html, html, [], [], [], {}, Path(directory))
            by_type = {item["type"]: item for item in result["findings"]}
            self.assertEqual(set(by_type), {"AWS access key ID", "Named API key or token"})
            self.assertEqual(by_type["Named API key or token"]["occurrences"], 1)
            self.assertEqual(by_type["AWS access key ID"]["locations"][0]["source"], "raw HTML")
            serialized = json.dumps(result)
            self.assertNotIn(AWS_ID, serialized)
            self.assertNotIn(GENERIC_KEY, serialized)
            self.assertTrue(result["redacted"])

    def test_saved_body_crosses_chunk_boundary_and_ignores_binary_and_placeholder(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            script = root / "script.gz"
            token = GITHUB_TOKEN
            padding = "a" * (api_keys.CHUNK_SIZE - 12)
            with gzip.open(script, "wt") as output:
                output.write(padding + 'const apiKey="' + token + '";')
            image = root / "image.gz"
            with gzip.open(image, "wt") as output:
                output.write(token)
            responses = [
                {"response_index": 0, "response_url": "https://example.com/app.js",
                 "resource_type": "script", "body_path": str(script), "body_sha1": "a" * 40},
                {"response_index": 1, "response_url": "https://example.com/logo.png",
                 "resource_type": "image", "body_path": str(image)},
            ]
            headers = [{"response_index": 0, "response_url": "https://example.com/app.js",
                        "name": "Content-Type", "value": "application/javascript"},
                       {"response_index": 1, "response_url": "https://example.com/logo.png",
                        "name": "Content-Type", "value": "image/png"}]
            result = api_keys.analyze("https://example.com/", 'apiKey="YOUR_API_KEY_1234567890"',
                                      'apiKey="YOUR_API_KEY_1234567890"', responses, headers, [], {}, root)
            self.assertEqual(result["scanned_files"], 1)
            self.assertEqual(len(result["findings"]), 1)
            finding = result["findings"][0]
            self.assertEqual(finding["type"], "GitHub token")
            self.assertEqual(finding["occurrences"], 1)
            self.assertEqual(finding["locations"][0]["response_index"], 0)
            self.assertNotIn(token, json.dumps(result))

    def test_url_and_header_candidates_store_no_raw_url_or_value(self):
        with tempfile.TemporaryDirectory() as directory:
            url = f"https://example.com/collect?api_key={GENERIC_KEY}"
            responses = [{"response_index": 2, "response_url": url, "resource_type": "other"}]
            headers = [{"response_index": 2, "response_url": url,
                        "name": "Authorization", "value": "Bearer " + GITHUB_TOKEN}]
            result = api_keys.analyze("https://example.com/", "", "", responses,
                                      headers, [], {}, Path(directory))
            self.assertEqual({item["type"] for item in result["findings"]},
                             {"API key in request URL", "GitHub token"})
            serialized = json.dumps(result)
            self.assertNotIn(GENERIC_KEY, serialized)
            self.assertNotIn(GITHUB_TOKEN, serialized)
            self.assertNotIn(url, serialized)
            self.assertTrue(all(location["host"] == "example.com" for item in result["findings"]
                                for location in item["locations"]))

    def test_findings_persist_and_search_by_type_or_fingerprint(self):
        with tempfile.TemporaryDirectory() as directory:
            old_dir, old_db = storage.DATA_DIR, storage.DB_PATH
            try:
                storage.DATA_DIR = Path(directory)
                storage.DB_PATH = storage.DATA_DIR / "scans.sqlite3"
                storage.init_db()
                scan_id = storage.queue_scan("https://example.com/", "example.com")
                storage.finish_scan(scan_id, final_url="https://example.com/")
                keys = api_keys.analyze("https://example.com/", f'"apiKey":"{GENERIC_KEY}"',
                                        f'"apiKey":"{GENERIC_KEY}"', [], [], [], {}, Path(directory))
                storage.finish_technology_analysis(scan_id, {"findings": [], "api_keys": keys})
                report = storage.get_scan(scan_id)
                self.assertEqual(len(report["technology_analysis"]["api_keys"]["findings"]), 1)
                digest = keys["findings"][0]["sha256"]
                self.assertEqual(storage.list_scans("apikey:" + digest)[0]["id"], scan_id)
                self.assertEqual(storage.list_scans("apikey:Named")[0]["id"], scan_id)
            finally:
                storage.DATA_DIR, storage.DB_PATH = old_dir, old_db


if __name__ == "__main__":
    unittest.main()
