"""Scan route, custom referrer, and static definition extraction."""

import gzip
import tempfile
import unittest
from pathlib import Path

from wendy import storage
from wendy.extractions import extract
from wendy.network import normalize_target, validate_referrer, validate_tor_host
from wendy.server import AppHandler
from wendy.target_extract import extract_text_targets


class ScanOptionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.old_dir, self.old_db = storage.DATA_DIR, storage.DB_PATH
        storage.DATA_DIR = Path(self.tmp.name)
        storage.DB_PATH = storage.DATA_DIR / "scans.sqlite3"
        storage.init_db()

    def tearDown(self):
        storage.DATA_DIR, storage.DB_PATH = self.old_dir, self.old_db
        self.tmp.cleanup()

    def dispatch(self, path, data):
        handler = object.__new__(AppHandler)
        handler.path = path
        handler.headers = {}
        handler._authorized = lambda **_kwargs: True
        handler._body = lambda: data
        result = {}
        handler._json = lambda value, status=200: result.update(value=value, status=status)
        handler._error = lambda message, status=400: result.update(value={"error": message}, status=status)
        handler.do_POST()
        return result

    def test_referrer_is_validated_archived_searchable_and_reused(self):
        referrer = "https://source.example/landing?campaign=test"
        result = self.dispatch("/api/scans", {"targets": "example.com", "referrer_url": referrer})
        self.assertEqual(result["status"], 202)
        scan_id = result["value"]["queued"][0]["id"]
        self.assertEqual(storage.get_scan(scan_id)["referrer_url"], referrer)
        self.assertEqual([item["id"] for item in storage.list_scans("referrer:campaign=test")], [scan_id])
        rescan_id = self.dispatch(f"/api/scans/{scan_id}/rescan", {})["value"]["id"]
        self.assertEqual(storage.get_scan(rescan_id)["referrer_url"], referrer)
        for invalid in ("javascript:alert(1)", "https://user@source.example/", "https://source.example/#frag",
                        "https://source.example/a b", "https://source.example:99999/"):
            with self.subTest(invalid=invalid):
                self.assertEqual(self.dispatch("/api/scans", {"targets": "example.com", "referrer_url": invalid})["status"], 400)
        self.assertEqual(storage.count_scans(), 2)
        self.assertIsNone(validate_referrer(None))

    def test_submission_accepts_explicit_web_ports(self):
        result = self.dispatch("/api/scans", {"targets": "http://example.com:8080/path\nhttps://example.org:8443/"})
        self.assertEqual(result["status"], 202)
        self.assertEqual({item["target"] for item in result["value"]["queued"]},
                         {"http://example.com:8080/path", "https://example.org:8443/"})
        self.assertEqual(storage.count_scans(), 2)

    def test_pasted_prose_and_markdown_extract_only_scan_targets(self):
        pasted = ("Top sites:\n| Rank | Domain |\n| 25 | office.com |\n"
                  "| 150 | [Shopify](https://shopify.com/products?token=private) |\n"
                  "See http://example.org:8080/files/ and office.com again. "
                  "report.csv and app.js are filenames.")
        self.assertEqual(extract_text_targets(pasted),
                         ["office.com", "https://shopify.com/products", "http://example.org:8080/files/"])
        result = self.dispatch("/api/scans", {"targets": pasted})
        self.assertEqual(result["status"], 202)
        self.assertEqual([item["target"] for item in result["value"]["queued"]],
                         ["https://office.com/", "https://shopify.com/products",
                          "http://example.org:8080/files/"])
        self.assertEqual(result["value"]["rejected"], [])

    def test_paste_limit_is_checked_before_queueing(self):
        pasted = "\n".join(f"site{index}.example.com" for index in range(101))
        result = self.dispatch("/api/scans", {"targets": pasted})
        self.assertEqual(result["status"], 400)
        self.assertEqual(storage.count_scans(), 0)

    def test_open_directory_mode_must_be_explicit(self):
        normal = self.dispatch("/api/scans", {"targets": "example.com"})
        bulk = self.dispatch("/api/scans", {"targets": "example.org/files/", "bulk_directory": True})
        self.assertEqual(storage.get_scan(normal["value"]["queued"][0]["id"])["bulk_mode"], 0)
        self.assertEqual(storage.get_scan(bulk["value"]["queued"][0]["id"])["bulk_mode"], 1)
        invalid = self.dispatch("/api/scans", {"targets": "example.net", "bulk_directory": "true"})
        self.assertEqual(invalid["status"], 400)

    def test_tor_selection_preserves_route_and_avoids_local_names(self):
        onion = "a" * 56 + ".onion"
        self.assertEqual(normalize_target(onion, allow_onion=True), "https://" + onion + "/")
        self.assertEqual(validate_tor_host(onion), onion)
        for host in ("localhost", "intranet.local", "127.0.0.1", "10.0.0.1", "a.onion"):
            with self.subTest(host=host), self.assertRaises(ValueError):
                validate_tor_host(host)
        result = self.dispatch("/api/scans", {"targets": onion, "network_mode": "tor"})
        self.assertEqual(result["status"], 202)
        scan_id = result["value"]["queued"][0]["id"]
        self.assertEqual(storage.get_scan(scan_id)["network_mode"], "tor")
        self.assertEqual([item["id"] for item in storage.list_scans("route:tor")], [scan_id])

    def test_static_extraction_reads_dom_js_and_json_and_indexes_names(self):
        js_path = Path(self.tmp.name) / "app.js.gz"
        json_path = Path(self.tmp.name) / "data.json.gz"
        with gzip.open(js_path, "wb") as handle:
            handle.write(b"const loaded = 1; function render(){}; class Widget{}; window.siteFlag = true;")
        with gzip.open(json_path, "wb") as handle:
            handle.write(b'{"session":{"enabled":true}}')
        result = extract('<div id="app" data-build="v1"></div><script>let inlineValue = 1;</script>',
                         "https://example.com/", [
            {"url": "https://example.com/app.js", "resource_type": "script", "body_path": str(js_path),
             "headers": [{"name": "Content-Type", "value": "application/javascript"}]},
            {"url": "https://example.com/data", "resource_type": "fetch", "body_path": str(json_path),
             "headers": [{"name": "Content-Type", "value": "application/json"}]},
        ])
        names = {(item["kind"], item["name"]) for item in result["items"]}
        for expected in (("dom_id", "app"), ("data_attribute", "data-build"), ("variable", "inlineValue"),
                         ("variable", "loaded"), ("function", "render"), ("class", "Widget"),
                         ("global", "siteFlag"), ("json_key", "session.enabled")):
            self.assertIn(expected, names)
        values = {(item["kind"], item["name"]): item["value"] for item in result["items"]}
        self.assertIn('id="app"', values[("dom_id", "app")])
        self.assertEqual(values[("data_attribute", "data-build")], "v1")
        self.assertEqual(values[("variable", "loaded")], "1")
        self.assertIn("function render(){}", values[("function", "render")])
        self.assertEqual(values[("global", "siteFlag")], "true")
        self.assertEqual(values[("json_key", "session.enabled")], "true")
        scan_id = storage.queue_scan("https://example.com/", "example.com")
        storage.update_scan(scan_id, extractions_json=result)
        self.assertEqual([item["id"] for item in storage.list_scans("definition:siteFlag")], [scan_id])
        self.assertEqual(storage.get_scan(scan_id)["extractions"]["counts"]["global"], 1)

    def test_all_definitions_and_response_bodies_are_extracted_and_legacy_values_backfilled(self):
        responses = []
        for index in range(101):
            path = Path(self.tmp.name) / f"script-{index}.body.gz"
            source = f"const external_{index} = {index};"
            if index == 0:
                source += "".join(f"const local_{number} = {number};" for number in range(1601))
            with gzip.open(path, "wb") as handle:
                handle.write(source.encode())
            responses.append({"url": f"https://example.com/script-{index}.js", "resource_type": "script",
                              "body_path": str(path), "headers": [{"name": "content-type", "value": "text/javascript"}]})
        dom = '<meta name="theme-color" content="#123456"><div data-build="new"></div>'
        result = extract(dom, "https://example.com/", responses)
        self.assertEqual(result["version"], 2)
        self.assertGreater(len(result["items"]), 1700)
        values = {item["name"]: item["value"] for item in result["items"]}
        self.assertEqual(values["local_1600"], "1600")
        self.assertEqual(values["external_100"], "100")
        self.assertEqual(values["theme-color"], "#123456")
        self.assertEqual(values["data-build"], "new")
        scan_id = storage.queue_scan("https://example.com/", "example.com")
        dom_path = Path(self.tmp.name) / "rendered.html.gz"
        with gzip.open(dom_path, "wt", encoding="utf-8") as handle:
            handle.write(dom)
        storage.update_scan(scan_id, status="completed", final_url="https://example.com/",
                            dom_path=str(dom_path), extractions_json={"version": 1, "items": []})
        upgraded = storage.get_scan(scan_id)["extractions"]
        self.assertEqual(upgraded["version"], 2)
        self.assertEqual({item["name"]: item["value"] for item in upgraded["items"]}["data-build"], "new")
        self.assertEqual([item["id"] for item in storage.list_scans("definition:new")], [scan_id])


if __name__ == "__main__":
    unittest.main()
