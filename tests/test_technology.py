"""Technology source analysis, evidence scoping, and durable backfill."""

import gzip
import tempfile
import unittest
from pathlib import Path

from wendy import storage
from wendy.technology import CHUNK_SIZE, analyze, runtime_snapshot


class TechnologyTests(unittest.TestCase):
    def test_source_marker_does_not_claim_runtime_use(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            script = root / "app.js.gz"
            with gzip.open(script, "wt") as output:
                output.write("/*! app includes react-dom and __webpack_require__ */")
            responses = [{"response_index": 1, "response_url": "https://example.com/app.js",
                          "resource_type": "script", "body_path": str(script), "body_sha1": "a" * 40}]
            result = analyze("https://example.com/", "<html></html>", "<html></html>",
                             responses, [], [], {}, root)
            react = next(item for item in result["findings"] if item["name"] == "React")
            self.assertEqual((react["scope"], react["confidence"], react["version"]),
                             ("first-party bundle", "medium", None))
            self.assertEqual(react["evidence"][0]["response_index"], 1)
            self.assertEqual(react["evidence"][0]["sha1"], "a" * 40)
            observed = analyze("https://example.com/", "<html></html>", "<html></html>",
                               responses, [], [], {"version": 1, "signals": [{"marker": "react-fiber"}]}, root)
            react = next(item for item in observed["findings"] if item["name"] == "React")
            self.assertEqual((react["scope"], react["confidence"]), ("active runtime", "high"))
            self.assertEqual(len(react["evidence"]), 2)

    def test_react_dom_runtime_version_does_not_conflict_with_react(self):
        with tempfile.TemporaryDirectory() as directory:
            result = analyze("https://example.com/", "", "", [], [], [],
                             {"version": 1, "signals": [
                                 {"marker": "React.version", "version": "18.3.1"},
                                 {"marker": "ReactDOM.version", "version": "18.3.1-next-test"}]},
                             Path(directory))
            found = {item["name"]: item for item in result["findings"]}
            self.assertEqual(found["React"]["version"], "18.3.1")
            self.assertFalse(found["React"]["version_conflict"])
            self.assertEqual(found["React DOM"]["version"], "18.3.1-next-test")

    def test_conflicting_package_and_runtime_versions_are_retained(self):
        with tempfile.TemporaryDirectory() as directory:
            result = analyze(
                "https://example.com/", "", "",
                [{"response_url": "https://static.parastorage.com/unpkg/react-dom@18.3.1/client.js",
                  "resource_type": "other"}], [], [],
                {"version": 2, "signals": [{"marker": "ReactDOM.version",
                                            "version": "18.3.1-next-test"}]},
                Path(directory))
            finding = next(item for item in result["findings"] if item["name"] == "React DOM")
            self.assertIsNone(finding["version"])
            self.assertIsNone(finding["purl"])
            self.assertTrue(finding["version_conflict"])
            self.assertEqual(finding["versions"], ["18.3.1", "18.3.1-next-test"])

    def test_vue_banner_version_is_reported_from_saved_script(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            script = root / "vue.js.gz"
            with gzip.open(script, "wt") as output:
                output.write("/*! Vue.js v3.5.13 */\n")
            result = analyze("https://example.com/", "", "", [{
                "response_url": "https://example.com/vue.js", "resource_type": "script",
                "body_path": str(script)}], [], [], {}, root)
            vue = next(item for item in result["findings"] if item["name"] == "Vue")
            self.assertEqual(vue["version"], "3.5.13")
            self.assertEqual(vue["purl"], "pkg:npm/vue@3.5.13")

    def test_bundled_react_exports_supply_exact_react_and_renderer_versions(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            script = root / "site.js.gz"
            source = ("x" * (CHUNK_SIZE - 900)
                      + 'other.version="8.4.45";'
                      + 't.createElement=function(){};t.createContext=function(){};'
                      + 't.useEffect=function(){};t.useState=function(){};'
                      + 't.version="18.3.1";'
                      + 'devtools={version:"18.3.1",rendererPackageName:"react-dom"};'
                      + 't.reconcilerVersion="18.3.1-next-test";')
            with gzip.open(script, "wt") as output:
                output.write(source)
            result = analyze("https://example.com/", "", "", [{
                "response_index": 4, "response_url": "https://example.com/site.js",
                "resource_type": "script", "body_path": str(script), "body_sha1": "a" * 40,
            }], [], [], {}, root)
            found = {item["name"]: item for item in result["findings"]}
            self.assertEqual(found["React"]["version"], "18.3.1")
            self.assertEqual(found["React"]["purl"], "pkg:npm/react@18.3.1")
            self.assertFalse(found["React"]["version_conflict"])
            self.assertEqual(found["React DOM"]["version"], "18.3.1")
            self.assertEqual(found["React DOM"]["purl"], "pkg:npm/react-dom@18.3.1")
            self.assertEqual(found["React"]["evidence"][0]["response_index"], 4)
            self.assertEqual(found["React"]["evidence"][0]["sha1"], "a" * 40)

    def test_unrelated_bundle_version_does_not_become_react_version(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            script = root / "site.js.gz"
            with gzip.open(script, "wt") as output:
                output.write('/*! react-dom */ other.version="8.4.45";t.version="18.3.1";')
            result = analyze("https://example.com/", "", "", [{
                "response_url": "https://example.com/site.js",
                "resource_type": "script", "body_path": str(script),
            }], [], [], {}, root)
            react = next(item for item in result["findings"] if item["name"] == "React")
            self.assertIsNone(react["version"])
            self.assertIsNone(react["purl"])

    def test_mpulse_loader_and_key_marker_identify_boomerang_without_exposing_key(self):
        with tempfile.TemporaryDirectory() as directory:
            key = "q7V9m-K2p4R-t6W8x-Y1z3A-b5C7d"
            html = ('<script>var loader="https://s.go-mpulse.net/boomerang/";'
                    f'window.BOOMR_API_key="{key}";</script>')
            result = analyze("https://example.com/", html, html, [], [], [], {}, Path(directory))
            finding = next(item for item in result["findings"] if item["name"] == "Akamai mPulse (Boomerang)")
            self.assertEqual((finding["category"], finding["confidence"], finding["scope"]),
                             ("Real user monitoring", "high", "site markup"))
            self.assertEqual({item["rule"] for item in finding["evidence"]},
                             {"mpulse-loader", "mpulse-app-key-marker"})
            self.assertNotIn(key, str(finding))
            marker_only = analyze("https://example.com/", f'<script>window.BOOMR_API_key="{key}"</script>',
                                  "", [], [], [], {}, Path(directory))
            self.assertEqual(marker_only["findings"][0]["confidence"], "medium")

    def test_boomerang_runtime_version_confirms_execution(self):
        with tempfile.TemporaryDirectory() as directory:
            result = analyze("https://example.com/", "", "", [], [], [],
                             {"version": 2, "signals": [{"marker": "BOOMR.version", "version": "1.747.0"}]},
                             Path(directory))
            finding = result["findings"][0]
            self.assertEqual((finding["name"], finding["scope"], finding["version"]),
                             ("Akamai mPulse (Boomerang)", "active runtime", "1.747.0"))

    def test_external_header_cannot_identify_site_platform(self):
        with tempfile.TemporaryDirectory() as directory:
            result = analyze("https://example.com/", "<html></html>", "<html></html>", [], [
                {"response_url": "https://cdn.other.test/app.js", "name": "X-Shopify-Stage", "value": "production"}
            ], [], {}, Path(directory))
            self.assertEqual(result["findings"], [])

    def test_archived_wix_site_recovers_observed_urlscan_technologies(self):
        with tempfile.TemporaryDirectory() as directory:
            urls = [
                "https://static.parastorage.com/services/wix-thunderbolt/dist/app.js",
                "https://browser.sentry-cdn.com/7.120.3/bundle.tracing.es5.min.js",
                "https://static.parastorage.com/unpkg/react@18.3.1/umd/react.production.min.js",
                "https://static.parastorage.com/unpkg/react-dom@18.3.1/umd/react-dom.production.min.js",
                "https://static.parastorage.com/unpkg/lodash@4.18.1/lodash.min.js",
                "https://cdnjs.cloudflare.com/ajax/libs/font-awesome/4.7.0/css/font-awesome.min.css",
            ]
            responses = [{"response_index": i, "response_url": url, "resource_type": "other"}
                         for i, url in enumerate(urls)]
            html = '<script async src="https://www.googletagmanager.com/gtm.js?id=GTM-TEST"></script>'
            result = analyze("https://example.com/", "<html></html>", html, responses,
                             [{"response_url": "https://example.com/", "name": "x-wix-request-id",
                               "value": "abc123"}], ["__cf_bm"],
                             {"version": 1, "signals": [{"marker": "react-fiber"}]}, Path(directory))
            found = {item["name"]: item for item in result["findings"]}
            self.assertTrue({"Wix", "Sentry", "React", "React DOM", "Lodash", "cdnjs",
                             "Google Tag Manager", "Cloudflare Bot Management"} <= found.keys())
            self.assertEqual(found["Wix"]["scope"], "site header")
            self.assertEqual(found["React"]["scope"], "active runtime")
            self.assertEqual(found["React"]["version"], "18.3.1")
            self.assertEqual(found["React"]["purl"], "pkg:npm/react@18.3.1")
            self.assertEqual(found["Lodash"]["purl"], "pkg:npm/lodash@4.18.1")
            self.assertEqual(found["Google Tag Manager"]["confidence"], "medium")
            self.assertFalse({"Onsen UI", "Google AdSense", "Google Analytics",
                              "DoubleClick Floodlight"} & found.keys())

    def test_external_wix_header_and_unrelated_onsen_word_do_not_match(self):
        with tempfile.TemporaryDirectory() as directory:
            result = analyze("https://example.com/", "consentPolicy", "consentPolicy",
                             [{"response_url": "https://static.parastorage.com/services/wix-thunderbolt/dist/consentPolicy.js",
                               "resource_type": "other"}],
                             [{"response_url": "https://cdn.other.test/a.js", "name": "x-wix-request-id",
                               "value": "abc123"}], [], {}, Path(directory))
            by_name = {item["name"]: item for item in result["findings"]}
            self.assertNotIn("Onsen UI", by_name)
            self.assertEqual(by_name["Wix"]["confidence"], "medium")

    def test_analytics_and_ads_collection_urls_keep_product_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            urls = ["https://region1.google-analytics.com/g/collect?v=2",
                    "https://pagead2.googlesyndication.com/pagead/conversion/123/?x=1",
                    "https://ad.doubleclick.net/ccm/s/collect?x=1"]
            result = analyze("https://example.com/", "", "",
                             [{"response_url": url, "resource_type": "other"} for url in urls],
                             [], [], {}, Path(directory))
            names = {item["name"] for item in result["findings"]}
            self.assertEqual(names, {"Google Analytics", "Google Ads Conversion", "DoubleClick"})

    def test_versioned_source_and_dom_expose_exact_package_identity(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            script = root / "jquery.gz"
            with gzip.open(script, "wt") as output:
                output.write("/*! jQuery JavaScript Library v3.7.1 */")
            result = analyze("https://example.com/", "<html></html>",
                             '<div ng-version="17.3.0"></div>',
                             [{"response_index": 2, "response_url": "https://example.com/jquery.js",
                               "resource_type": "script", "body_path": str(script), "body_sha1": "b" * 40}],
                             [], [], {}, root)
            by_name = {item["name"]: item for item in result["findings"]}
            self.assertEqual(by_name["jQuery"]["purl"], "pkg:npm/jquery@3.7.1")
            self.assertEqual(by_name["Angular"]["purl"], "pkg:npm/@angular/core@17.3.0")

    def test_analysis_queue_backfills_saved_scan_and_indexes_findings(self):
        with tempfile.TemporaryDirectory() as directory:
            old_dir, old_db = storage.DATA_DIR, storage.DB_PATH
            try:
                storage.DATA_DIR = Path(directory)
                storage.DB_PATH = storage.DATA_DIR / "scans.sqlite3"
                storage.init_db()
                scan_id = storage.queue_scan("https://example.com/", "example.com")
                root = storage.DATA_DIR / "artifacts" / scan_id
                root.mkdir(parents=True)
                raw = root / "raw.html.gz"
                with gzip.open(raw, "wt") as output:
                    output.write("<html></html>")
                script = root / "app.js.gz"
                with gzip.open(script, "wt") as output:
                    output.write("/*! react-dom */")
                storage.replace_response_headers(scan_id, [{
                    "url": "https://example.com/app.js", "resource_type": "script", "status_code": 200,
                    "body_path": str(script), "body_sha1": "c" * 40, "body_size": 17,
                    "headers": [{"name": "Content-Type", "value": "application/javascript"}],
                }])
                storage.finish_scan(scan_id, final_url="https://example.com/",
                                    raw_html_path=str(raw), dom_path=str(raw))
                self.assertEqual(storage.get_technology_analysis(scan_id)["status"], "queued")
                self.assertEqual(storage.take_next_technology_analysis(), scan_id)
                result = analyze(**storage.load_technology_inputs(scan_id))
                storage.finish_technology_analysis(scan_id, result)
                report = storage.get_scan(scan_id)
                self.assertEqual(report["technology_analysis"]["status"], "completed")
                self.assertIn("React", [item["name"] for item in report["components"]])
                self.assertEqual(storage.list_scans("technology:React")[0]["id"], scan_id)
                storage.init_db()
                self.assertEqual(storage.get_technology_analysis(scan_id)["status"], "completed")
                self.assertIsNone(storage.take_next_technology_analysis())
            finally:
                storage.DATA_DIR, storage.DB_PATH = old_dir, old_db

    def test_source_analysis_promotes_existing_unversioned_component(self):
        with tempfile.TemporaryDirectory() as directory:
            old_dir, old_db = storage.DATA_DIR, storage.DB_PATH
            try:
                storage.DATA_DIR = Path(directory)
                storage.DB_PATH = storage.DATA_DIR / "scans.sqlite3"
                storage.init_db()
                scan_id = storage.queue_scan("https://example.com/", "example.com")
                storage.finish_scan(scan_id, final_url="https://example.com/")
                storage.replace_findings(scan_id, [{"name": "react", "version": None,
                    "source": "asset", "evidence": "react.production.min.js", "confidence": "low"}], [])
                finding = {"name": "React", "version": "18.3.1", "confidence": "high",
                           "purl": "pkg:npm/react@18.3.1", "evidence": [{"rule": "react-wix-package",
                           "scope": "external asset", "url": "https://static.parastorage.com/unpkg/react@18.3.1/",
                           "excerpt": "react@18.3.1"}]}
                storage.finish_technology_analysis(scan_id, {"findings": [finding]})
                components = storage.get_scan(scan_id)["components"]
                self.assertEqual(len(components), 1)
                self.assertEqual((components[0]["name"], components[0]["version"],
                                  components[0]["confidence"], components[0]["purl"]),
                                 ("React", "18.3.1", "high", "pkg:npm/react@18.3.1"))
                self.assertEqual(storage.list_scans("technology:React")[0]["id"], scan_id)
            finally:
                storage.DATA_DIR, storage.DB_PATH = old_dir, old_db

    def test_cookie_analysis_rejects_third_party_claim_of_site_domain(self):
        with tempfile.TemporaryDirectory() as directory:
            old_dir, old_db = storage.DATA_DIR, storage.DB_PATH
            try:
                storage.DATA_DIR = Path(directory)
                storage.DB_PATH = storage.DATA_DIR / "scans.sqlite3"
                storage.init_db()
                scan_id = storage.queue_scan("https://app.example.com/", "app.example.com")
                storage.finish_scan(scan_id, final_url="https://app.example.com/",
                                    cookies_json={"version": 1, "cookies": [
                                        {"name": "laravel_session", "domain": "example.com", "path": "/", "sources": ["response"],
                                         "response_urls": ["https://app.example.com/"]},
                                        {"name": "wordpress_logged_in_deadbeef", "domain": "example.com", "path": "/", "sources": ["response"],
                                         "response_urls": ["https://other.test/"]},
                                    ]})
                self.assertEqual(storage.load_technology_inputs(scan_id)["cookie_names"], ["laravel_session"])
            finally:
                storage.DATA_DIR, storage.DB_PATH = old_dir, old_db

    def test_runtime_probe_reads_known_properties(self):
        from playwright.sync_api import sync_playwright
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True, args=["--no-sandbox"])
            try:
                page = browser.new_page()
                page.set_content('<div id="root" ng-version="17.3.0"></div>')
                page.evaluate("""() => {
                    window.React = {version: '18.2.0'};
                    window.BOOMR = {version: '1.747.0'};
                    document.getElementById('root').__reactFiber$test = {};
                }""")
                result = runtime_snapshot(page)
                markers = {item["marker"]: item.get("version") for item in result["signals"]}
                self.assertEqual(markers["React.version"], "18.2.0")
                self.assertEqual(markers["BOOMR.version"], "1.747.0")
                self.assertEqual(markers["ng-version"], "17.3.0")
                self.assertIn("react-fiber", markers)
            finally:
                browser.close()
