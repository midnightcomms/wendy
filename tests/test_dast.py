"""Checks for passive evidence and the replay network boundary."""

import gzip
import importlib.util
import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.request import urlopen

from wendy.dast import VERSION, MAX_FINDINGS, _SINK_HOOK, analyze, combine_findings, offline_replay, passive_findings
from wendy import artifact_store, auth_store
from wendy.network import RestrictedProxy, UnsafeDestination


class DastTests(unittest.TestCase):
    def test_local_iis_fixture_scan_reports_potential_exposure(self):
        class IISFixture(BaseHTTPRequestHandler):
            server_version = "Microsoft-IIS/10.0"
            sys_version = ""

            def do_GET(self):
                body = (b'<html><form><input type="hidden" name="__VIEWSTATE" value="fixture-secret">'
                        b'<script src="/WebResource.axd?d=fixture-secret"></script></form></html>')
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), IISFixture)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            url = f"http://127.0.0.1:{server.server_port}/"
            with urlopen(url, timeout=3) as reply:
                body = reply.read()
                headers = [{"name": name, "value": value} for name, value in reply.headers.items()]
                status = reply.status
            with tempfile.TemporaryDirectory() as directory:
                body_path = Path(directory) / "response.gz"
                with gzip.open(body_path, "wb") as saved:
                    saved.write(body)
                response = {"response_index": 0, "url": url, "is_main": True,
                            "resource_type": "document", "status_code": status,
                            "body_path": str(body_path), "headers": headers}
                report = analyze([response], url, Path(directory) / "missing.har.zip", defer_replay=True)
                self.assertEqual(report["coverage"]["observed_responses"], 1)
                findings = report["findings"]
                matching = [item for item in findings if item.get("cve_id") == "CVE-2026-142748"]
                self.assertEqual(len(matching), 1)
                self.assertEqual(matching[0]["assessment"], "potential_exposure")
                self.assertEqual(matching[0]["patch_status"], "unknown")
                self.assertEqual(matching[0]["basis"], "observed_live")
                self.assertIn("Web Forms field __VIEWSTATE", matching[0]["evidence"])
                self.assertIn("WebResource.axd", matching[0]["evidence"])
                self.assertNotIn("fixture-secret", matching[0]["evidence"])
                refs = matching[0]["evidence_refs"]
                self.assertTrue(any(item["kind"] == "header" and item["field"] == "server"
                                    and item["response_index"] == 0 for item in refs))
                self.assertTrue(any(item["kind"] == "body" and item["marker"] == "__VIEWSTATE"
                                    and item["response_index"] == 0 for item in refs))
                self.assertTrue(all("fixture-secret" not in json.dumps(item) for item in refs))
        finally:
            server.shutdown()
            server.server_close()
            worker.join(timeout=3)

    def test_nemesiis_requires_iis_and_classic_aspnet_on_same_host(self):
        base = {"response_index": 0, "url": "https://example.test/", "status_code": 200}
        def response(server, aspnet="", url="https://example.test/"):
            return {**base, "url": url, "headers": [
                {"name": "Server", "value": server},
                {"name": "X-Powered-By", "value": aspnet}]}
        samples = [
            [response("Microsoft-IIS/10.0", "ASP.NET Core")],
            [response("nginx", "ASP.NET")],
            [response("Microsoft-IIS/10.0"), response("nginx", "ASP.NET", "https://other.test/")],
        ]
        for sample in samples:
            with self.subTest(sample=sample):
                self.assertFalse(any(item["rule"] == "nemesiis-potential-exposure"
                                     for item in passive_findings(sample, base["url"])))
        self.assertTrue(any(item["rule"] == "nemesiis-potential-exposure"
                            for item in passive_findings([response("Microsoft-IIS/10.0", "ASP.NET")],
                                                         base["url"])))

    def test_nemesiis_detects_first_party_classic_resource_path(self):
        root = {"response_index": 0, "url": "https://example.test/", "status_code": 200,
                "headers": [{"name": "Server", "value": "Microsoft-IIS/10.0"}]}
        axd = {"response_index": 1, "url": "https://example.test/ScriptResource.axd?d=secret",
               "status_code": 200, "headers": []}
        result = passive_findings([root, axd], root["url"])
        match = next(item for item in result if item["rule"] == "nemesiis-potential-exposure")
        self.assertIn("ScriptResource.axd response", match["evidence"])
        self.assertNotIn("secret", match["evidence"])
        self.assertTrue(any(item["kind"] == "url" and item["response_index"] == 1
                            and item["response_url"] == "https://example.test/ScriptResource.axd"
                            for item in match["evidence_refs"]))

    def test_nemesiis_webpages_header_and_webforms_route_reference(self):
        response = {"response_index": 4, "url": "https://example.test/", "status_code": 200,
                    "headers": [{"name": "Server", "value": "Microsoft-IIS/10.0"},
                                {"name": "X-AspNetWebPages-Version", "value": "3.2.6"}]}
        match = next(item for item in passive_findings([response], response["url"])
                     if item["rule"] == "nemesiis-potential-exposure")
        self.assertTrue(any(item["field"] == "x-aspnetwebpages-version"
                            for item in match["evidence_refs"]))
        with tempfile.TemporaryDirectory() as directory:
            body_path = Path(directory) / "page.gz"
            with gzip.open(body_path, "wb") as body:
                body.write(b'<form action="/Login.aspx"></form>')
            only_route = {**response, "body_path": str(body_path),
                          "headers": [{"name": "Server", "value": "Microsoft-IIS/10.0"},
                                      {"name": "Content-Type", "value": "text/html"}]}
            self.assertFalse(any(item["rule"] == "nemesiis-potential-exposure"
                                 for item in passive_findings([only_route], response["url"])))

    def test_iis2bleed_uses_saved_http2_and_iis_evidence(self):
        response = {"response_index": 3, "url": "https://iis.example.test/page?secret=private",
                    "status_code": 200, "headers": [{"name": "Server", "value": "Microsoft-IIS/10.0"}]}
        performance = {"status": "captured", "entries": [
            {"url": "https://iis.example.test/page?secret", "status": 200, "protocol": "HTTP/2.0"}]}
        matches = [item for item in passive_findings([response], response["url"], performance=performance)
                   if item.get("cve_id") == "CVE-2026-145705"]
        self.assertEqual(len(matches), 1)
        match = matches[0]
        self.assertEqual(match["assessment"], "potential_exposure")
        self.assertEqual(match["patch_status"], "unknown")
        self.assertEqual(match["confidence"], "medium")
        self.assertEqual(match["response_url"], "https://iis.example.test/page")
        self.assertEqual([ref["kind"] for ref in match["evidence_refs"]], ["header", "performance"])
        self.assertEqual(match["evidence_refs"][0]["response_index"], 3)
        self.assertEqual(match["evidence_refs"][1]["response_url"], "https://iis.example.test/page")
        self.assertNotIn("private", json.dumps(match))
        cleartext = {**response, "url": "http://iis.example.test/page"}
        cleartext_performance = {"status": "captured", "entries": [
            {"url": cleartext["url"], "status": 200, "protocol": "h2"}]}
        self.assertTrue(any(item.get("cve_id") == "CVE-2026-145705" for item in
                            passive_findings([cleartext], cleartext["url"],
                                             performance=cleartext_performance)))

        for altered_response, altered_performance, final_url in [
            (response, {"status": "captured", "entries": [{"url": response["url"], "status": 200,
                 "protocol": "HTTP/1.1"}]}, response["url"]),
            ({**response, "headers": [{"name": "Server", "value": "nginx"}]}, performance, response["url"]),
            (response, {"status": "captured", "entries": [{"url": "https://other.test/page", "status": 200,
                 "protocol": "h2"}]}, response["url"]),
            (response, {"status": "captured", "entries": [{"url": response["url"], "status": 0,
                 "protocol": "h2"}]}, response["url"]),
            ({**response, "url": "http://iis.example.test/"}, performance, "http://iis.example.test/"),
        ]:
            with self.subTest(response=altered_response, performance=altered_performance):
                self.assertFalse(any(item.get("cve_id") == "CVE-2026-145705" for item in
                                     passive_findings([altered_response], final_url,
                                                      performance=altered_performance)))

    def test_iis2bleed_supports_http3_and_tls_alpn_without_active_probe(self):
        response = {"response_index": 1, "url": "https://api.example.test/", "status_code": 404,
                    "headers": [{"name": "Server", "value": "Microsoft-HTTPAPI/2.0"}]}
        performance = {"status": "captured", "entries": [
            {"url": response["url"], "status": 404, "protocol": "h3"}]}
        match = next(item for item in passive_findings([response], response["url"], performance=performance)
                     if item.get("cve_id") == "CVE-2026-145705")
        self.assertIn("h3 observed", match["evidence"])
        self.assertEqual(match["evidence_refs"][1]["kind"], "performance")
        alpn_only = next(item for item in passive_findings([response], response["url"], tls={"alpn": "h2"})
                         if item.get("cve_id") == "CVE-2026-145705")
        self.assertEqual(alpn_only["confidence"], "low")
        self.assertEqual(alpn_only["evidence_refs"][1]["kind"], "tls")
        self.assertFalse(any(item.get("cve_id") == "CVE-2026-145705" for item in
                             passive_findings([response], response["url"], tls={"alpn": "http/1.1"})))

    def test_passive_checks_use_captured_response_only(self):
        with tempfile.TemporaryDirectory() as directory:
            body_path = Path(directory) / "page.gz"
            with gzip.open(body_path, "wb") as body:
                body.write(b'<html><script src="http://cdn.example.test/app.js"></script></html>')
            response = {
                "response_index": 3, "url": "https://example.test/", "is_main": True,
                "status_code": 200, "body_path": str(body_path),
                "headers": [
                    {"name": "Content-Type", "value": "text/html"},
                    {"name": "Set-Cookie", "value": "PHPSESSID=secret; Path=/"},
                    {"name": "Content-Security-Policy", "value": "script-src 'self' 'unsafe-inline'"},
                ],
            }
            findings = passive_findings([response], response["url"])
            rules = {item["rule"] for item in findings}
            self.assertEqual(rules, {"session-cookie-no-secure", "session-cookie-no-httponly",
                                     "session-cookie-no-samesite", "hsts-missing",
                                     "csp-unsafe-directive", "insecure-page-resource",
                                     "clickjacking-protection-missing", "x-content-type-options-missing"})
            self.assertTrue(all(item["basis"] == "observed_live" and item["response_index"] == 3
                                for item in findings))
            self.assertTrue(all("secret" not in item["evidence"] for item in findings))

    def test_cookie_attributes_and_prefix_requirements(self):
        response = {"response_index": 1, "url": "https://example.test/", "status_code": 200,
                    "headers": [
                        {"name": "Set-Cookie", "value": "__Host-session=secret; Path=/; SameSite=None"},
                        {"name": "Set-Cookie", "value": "PHPSESSID=private; Secure; HttpOnly"},
                    ]}
        findings = passive_findings([response], response["url"])
        rules = {item["rule"] for item in findings}
        self.assertTrue({"session-cookie-no-secure", "cookie-samesite-none-no-secure",
                         "cookie-prefix-invalid", "session-cookie-no-samesite"} <= rules)
        self.assertTrue(all("secret" not in item["evidence"] and "private" not in item["evidence"]
                            for item in findings))

    def test_security_header_and_redirect_rules(self):
        page = {"response_index": 2, "url": "https://example.test/", "is_main": True,
                "resource_type": "document", "status_code": 200,
                "headers": [
                    {"name": "Content-Type", "value": "text/html; charset=utf-8"},
                    {"name": "Strict-Transport-Security", "value": "max-age=0"},
                    {"name": "Content-Security-Policy-Report-Only", "value": "default-src 'self'"},
                    {"name": "Referrer-Policy", "value": "unsafe-url"},
                ]}
        redirect = {"response_index": 3, "url": "https://example.test/old", "status_code": 302,
                    "headers": [{"name": "Location", "value": "http://example.test/new?token=private"}]}
        invalid_hsts = {**page, "response_index": 4, "headers": [
            {"name": "Strict-Transport-Security", "value": "includeSubDomains"},
            {"name": "X-Content-Type-Options", "value": "nosniff"},
        ]}
        findings = passive_findings([page, redirect, invalid_hsts], page["url"])
        rules = {item["rule"] for item in findings}
        self.assertEqual(rules, {"hsts-disabled", "hsts-invalid", "csp-report-only",
                                 "x-content-type-options-missing", "referrer-policy-unsafe",
                                 "https-to-http-redirect", "clickjacking-protection-missing"})
        self.assertTrue(all("token=private" not in item["evidence"] for item in findings))

    def test_well_configured_headers_do_not_raise_new_findings(self):
        response = {"response_index": 1, "url": "https://example.test/", "is_main": True,
                    "resource_type": "document", "status_code": 200, "headers": [
                        {"name": "Content-Type", "value": "text/html"},
                        {"name": "Strict-Transport-Security", "value": "max-age=31536000"},
                        {"name": "Content-Security-Policy", "value": "default-src 'self'"},
                        {"name": "X-Frame-Options", "value": "SAMEORIGIN"},
                        {"name": "X-Content-Type-Options", "value": "nosniff"},
                        {"name": "Referrer-Policy", "value": "strict-origin-when-cross-origin"},
                        {"name": "Set-Cookie", "value": "__Host-session=secret; Secure; HttpOnly; Path=/; SameSite=Lax"},
                    ]}
        self.assertEqual(passive_findings([response], response["url"]), [])

    def test_owasp_markup_checks_use_only_saved_html_and_hide_url_queries(self):
        with tempfile.TemporaryDirectory() as directory:
            body_path = Path(directory) / "page.gz"
            with gzip.open(body_path, "wb") as body:
                body.write(b'''<script src="https://cdn.example.test/lib.js?key=private"></script>
                    <script src="https://cdn.example.test/pinned.js" integrity="sha384-abc"></script>
                    <script src="/same-origin.js"></script>
                    <form action="/login?token=private"><input type="password"></form>
                    <form method="POST" action="/other"><input type="password"></form>''')
            response = {"response_index": 1, "url": "https://example.test/", "is_main": True,
                        "resource_type": "document", "status_code": 200, "body_path": str(body_path),
                        "headers": [{"name": "Content-Type", "value": "text/html"},
                                    {"name": "Strict-Transport-Security", "value": "max-age=3600"},
                                    {"name": "Content-Security-Policy", "value": "frame-ancestors 'self'"},
                                    {"name": "X-Content-Type-Options", "value": "nosniff"}]}
            findings = passive_findings([response], response["url"])
            self.assertEqual({item["rule"] for item in findings},
                             {"third-party-script-no-integrity", "password-form-uses-get"})
            self.assertTrue(all("private" not in item["evidence"] for item in findings))
            self.assertEqual({item["owasp"]["category"] for item in findings},
                             {"A03:2025", "A07:2025"})
            self.assertTrue(all(item["owasp"]["test_url"].startswith("https://wstg.owasp.org/")
                                for item in findings))

    def test_replay_finding_survives_passive_finding_limit(self):
        passive = [{"rule": "passive"}] * MAX_FINDINGS
        reproduced = {"rule": "offline-dom-injection", "basis": "reproduced_offline"}
        combined = combine_findings(passive, [reproduced])
        self.assertEqual(len(combined), MAX_FINDINGS)
        self.assertIs(combined[-1], reproduced)

    def test_offline_proxy_cannot_open_target_socket(self):
        proxy = object.__new__(RestrictedProxy)
        proxy.mode = "offline"
        with self.assertRaises(UnsafeDestination):
            proxy.connect_target("example.test", 443)

    @unittest.skipUnless(importlib.util.find_spec("tree_sitter"), "Storage dependencies are installed in Docker")
    def test_nemesiis_archived_report_and_cve_search(self):
        from wendy import storage

        with tempfile.TemporaryDirectory() as directory:
            old_dir, old_db = storage.DATA_DIR, storage.DB_PATH
            storage.DATA_DIR = Path(directory)
            storage.DB_PATH = storage.DATA_DIR / "scans.sqlite3"
            try:
                storage.init_db()
                scan_id = storage.queue_scan("https://iis.example.test/", "iis.example.test")
                storage.replace_response_headers(scan_id, [{
                    "url": "https://iis.example.test/", "status_code": 200,
                    "resource_type": "document", "is_main": True,
                    "headers": [{"name": "Server", "value": "Microsoft-IIS/10.0"},
                                {"name": "X-AspNet-Version", "value": "4.0.30319"},
                                {"name": "Content-Type", "value": "text/html"}],
                }])
                storage.finish_scan(scan_id, final_url="https://iis.example.test/", dast_json={
                    "version": 3, "status": "completed", "findings": [],
                    "replay": {"status": "unavailable", "findings": []}})
                report = storage.get_scan(scan_id)["dast"]
                matches = [item for item in report["findings"]
                           if item.get("cve_id") == "CVE-2026-142748"]
                self.assertEqual(len(matches), 1)
                self.assertEqual(matches[0]["patch_status"], "unknown")
                self.assertEqual(storage.list_scans("cve:CVE-2026-142748")[0]["id"], scan_id)
                self.assertEqual(storage.list_scans("dast:nemesiis")[0]["id"], scan_id)
                self.assertEqual(storage.get_scan(scan_id)["risk"]["sections"][1]["points"], 10)
                self.assertEqual(storage.list_scans()[0]["risk_score"],
                                 storage.get_scan(scan_id)["risk"]["score"])
            finally:
                storage.DATA_DIR, storage.DB_PATH = old_dir, old_db

    @unittest.skipUnless(importlib.util.find_spec("tree_sitter"), "Storage dependencies are installed in Docker")
    def test_iis2bleed_archived_report_and_timeline_score(self):
        from wendy import storage

        with tempfile.TemporaryDirectory() as directory:
            old_dir, old_db = storage.DATA_DIR, storage.DB_PATH
            storage.DATA_DIR = Path(directory)
            storage.DB_PATH = storage.DATA_DIR / "scans.sqlite3"
            try:
                storage.init_db()
                scan_id = storage.queue_scan("https://iis.example.test/", "iis.example.test")
                storage.replace_response_headers(scan_id, [{
                    "url": "https://iis.example.test/", "status_code": 200,
                    "resource_type": "document", "is_main": True,
                    "headers": [{"name": "Server", "value": "Microsoft-IIS/10.0"}],
                }])
                storage.finish_scan(scan_id, final_url="https://iis.example.test/",
                                    performance_json={"version": 1, "status": "captured", "entries": [
                                        {"url": "https://iis.example.test/", "status": 200,
                                         "protocol": "h2"}]},
                                    dast_json={"version": 5, "status": "completed", "findings": [],
                                               "replay": {"status": "unavailable", "findings": []}})
                report = storage.get_scan(scan_id)
                matches = [item for item in report["dast"]["findings"]
                           if item.get("cve_id") == "CVE-2026-145705"]
                self.assertEqual(len(matches), 1)
                self.assertEqual(matches[0]["evidence_refs"][1]["kind"], "performance")
                self.assertEqual(report["risk"]["sections"][1]["points"], 10)
                self.assertEqual(storage.list_scans("cve:CVE-2026-145705")[0]["id"], scan_id)
                self.assertEqual(storage.list_scans("dast:iis2bleed")[0]["id"], scan_id)
                self.assertEqual(storage.list_scans()[0]["risk_score"], report["risk"]["score"])
            finally:
                storage.DATA_DIR, storage.DB_PATH = old_dir, old_db

    @unittest.skipUnless(importlib.util.find_spec("tree_sitter"), "Storage dependencies are installed in Docker")
    def test_archived_scan_rechecks_saved_responses_and_keeps_replay(self):
        from wendy import storage

        with tempfile.TemporaryDirectory() as directory:
            old_dir, old_db = storage.DATA_DIR, storage.DB_PATH
            storage.DATA_DIR = Path(directory)
            storage.DB_PATH = storage.DATA_DIR / "scans.sqlite3"
            try:
                storage.init_db()
                scan_id = storage.queue_scan("https://example.test/", "example.test")
                storage.replace_response_headers(scan_id, [{
                    "url": "https://example.test/", "status_code": 200,
                    "resource_type": "document", "is_main": True,
                    "headers": [{"name": "Content-Type", "value": "text/html"},
                                {"name": "Strict-Transport-Security", "value": "max-age=3600"}],
                }])
                replay_finding = {"rule": "offline-dom-injection", "title": "Offline finding",
                                  "basis": "reproduced_offline", "evidence": "Local proof"}
                storage.finish_scan(scan_id, final_url="https://example.test/", dast_json={
                    "version": 1, "status": "completed", "coverage": {"observed_responses": 1},
                    "findings": [replay_finding],
                    "replay": {"status": "completed", "findings": [replay_finding]}})
                report = storage.get_scan(scan_id)["dast"]
                self.assertEqual(report["version"], VERSION)
                self.assertEqual(report["replay"]["status"], "completed")
                self.assertEqual({item["rule"] for item in report["findings"]},
                                 {"x-content-type-options-missing", "clickjacking-protection-missing",
                                  "offline-dom-injection"})
                self.assertEqual(storage.list_scans("dast:MIME")[0]["id"], scan_id)
                self.assertEqual(storage.list_scans("owasp:A02:2025")[0]["id"], scan_id)
                self.assertEqual(report["replay"]["findings"][0]["owasp"]["category"], "A05:2025")
            finally:
                storage.DATA_DIR, storage.DB_PATH = old_dir, old_db

    @unittest.skipUnless(importlib.util.find_spec("tree_sitter"), "Storage dependencies are installed in Docker")
    def test_replay_queue_survives_worker_restart_and_indexes_findings(self):
        from wendy import storage

        with tempfile.TemporaryDirectory() as directory:
            old_dir, old_db = storage.DATA_DIR, storage.DB_PATH
            storage.DATA_DIR = Path(directory)
            storage.DB_PATH = storage.DATA_DIR / "scans.sqlite3"
            try:
                storage.init_db()
                scan_id = storage.queue_scan("https://example.test/", "example.test")
                storage.finish_scan(scan_id, final_url="https://example.test/", dast_json={
                    "version": 1, "status": "pending", "coverage": {}, "findings": [],
                    "replay": {"status": "queued", "findings": []}})
                first = storage.take_next_dast_replay()
                self.assertEqual(first["scan_id"], scan_id)
                storage.reset_dast_replays()
                self.assertEqual(storage.take_next_dast_replay()["scan_id"], scan_id)
                storage.finish_dast_replay(scan_id, {"status": "completed", "findings": [{
                    "rule": "offline-dom-injection", "title": "Injected content", "severity": "high",
                    "confidence": "high", "basis": "reproduced_offline", "evidence": "Local proof"}]})
                report = storage.get_scan(scan_id)["dast"]
                self.assertEqual(report["version"], VERSION)
                self.assertEqual(report["status"], "completed")
                self.assertEqual(report["findings"][0]["title"], "Injected content")
                self.assertEqual(storage.list_scans("dast:Injected")[0]["id"], scan_id)
                self.assertIsNone(storage.take_next_dast_replay())
            finally:
                storage.DATA_DIR, storage.DB_PATH = old_dir, old_db

    @unittest.skipUnless(importlib.util.find_spec("playwright"), "Playwright is installed in Docker")
    def test_offline_hook_records_additional_html_sinks(self):
        from playwright.sync_api import sync_playwright

        marker = "WENDY_TEST_CANARY"
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True)
            try:
                context = browser.new_context()
                context.add_init_script(script=_SINK_HOOK.replace("__MARKER__", json.dumps(marker)))
                page = context.new_page()
                page.goto("data:text/html,<html><body><div></div></body></html>")
                page.evaluate("""marker => {
                    const range = document.createRange();
                    range.selectNode(document.body);
                    range.createContextualFragment(marker);
                    document.createElement('div').setAttribute('onclick', marker);
                    document.createElement('iframe').srcdoc = marker;
                }""", marker)
                sinks = {item["sink"] for item in page.evaluate("window.__wendySinkEvents")}
                self.assertEqual(sinks, {"createContextualFragment", "setAttribute(onclick)",
                                         "iframe.srcdoc"})
                context.close()
            finally:
                browser.close()

    @unittest.skipUnless(importlib.util.find_spec("playwright"), "Playwright is installed in Docker")
    def test_replay_reproduces_dom_injection_without_recontacting_fixture(self):
        from playwright.sync_api import sync_playwright

        class Fixture(BaseHTTPRequestHandler):
            hits = 0

            def do_GET(self):
                Fixture.hits += 1
                body = (b'<div id="out"></div><script>'
                        b'window.addEventListener("hashchange",()=>{'
                        b'document.getElementById("out").innerHTML='
                        b'decodeURIComponent(location.hash.slice(1));'
                        b'fetch("/uncaptured").catch(()=>{});});</script>')
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_args):
                pass

        with tempfile.TemporaryDirectory() as directory:
            server = ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
            threading.Thread(target=server.serve_forever, daemon=True).start()
            url = f"http://127.0.0.1:{server.server_port}/"
            har_path = Path(directory) / "visit.har.zip"
            try:
                with sync_playwright() as playwright:
                    browser = playwright.chromium.launch(headless=True)
                    context = browser.new_context(record_har_path=str(har_path),
                                                  record_har_content="embed", record_har_mode="full")
                    context.new_page().goto(url, wait_until="domcontentloaded")
                    context.close()
                    browser.close()
                before = Fixture.hits
                replay = offline_replay(har_path, url, {"url": url, "response_index": 0})
                self.assertEqual(Fixture.hits, before, "Replay sent another request to the fixture server")
                self.assertGreaterEqual(replay["requests_served"], 1)
                self.assertGreaterEqual(replay["requests_blocked"], 1)
                self.assertTrue(any("/uncaptured" in item for item in replay["blocked_examples"]))
                self.assertEqual(replay["findings"][0]["basis"], "reproduced_offline", replay)
                previous_root, previous_key = artifact_store.ROOT, auth_store._DATA_KEY
                try:
                    artifact_store.set_root(Path(directory))
                    auth_store.set_worker_key(os.urandom(32))
                    artifact_store.seal_file(har_path)
                    self.assertTrue(artifact_store.encrypted(har_path))
                    encrypted_replay = offline_replay(har_path, url, {"url": url, "response_index": 0})
                    self.assertEqual(Fixture.hits, before, "Encrypted replay contacted the fixture server")
                    self.assertGreaterEqual(encrypted_replay["requests_served"], 1)
                    self.assertEqual(encrypted_replay["findings"][0]["basis"], "reproduced_offline",
                                     encrypted_replay)
                finally:
                    artifact_store.set_root(previous_root)
                    auth_store._DATA_KEY = previous_key
            finally:
                server.shutdown()
                server.server_close()


if __name__ == "__main__":
    unittest.main()
