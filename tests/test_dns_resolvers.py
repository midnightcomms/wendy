"""Independent DNS resolver snapshots and legacy enrichment."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from wendy import dns_records, storage


def snapshot(server: str, address: str, status: str = "completed") -> dict:
    return {"status": status, "server": server, "queried_at": "2026-11-22T12:00:00+00:00",
            "records": {"A": [{"value": address, "priority": None, "ttl": 60,
                                "service": None, "providers": []}], "TXT": [], "MX": []}, "errors": {}}


class MultiResolverTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.old_dir, self.old_db = storage.DATA_DIR, storage.DB_PATH
        storage.DATA_DIR = Path(self.tmp.name)
        storage.DB_PATH = storage.DATA_DIR / "scans.sqlite3"
        storage.init_db()

    def tearDown(self):
        storage.DATA_DIR, storage.DB_PATH = self.old_dir, self.old_db
        self.tmp.cleanup()

    def test_legacy_local_snapshot_is_preserved_and_remote_sources_added(self):
        local = snapshot("system", "8.8.4.4")
        legacy = {"queried_at": local["queried_at"], "records": local["records"], "errors": {}}
        calls = []

        def lookup_one(domain, source):
            calls.append(source)
            addresses = {"cloudflare": "1.1.1.1", "google": "8.8.8.8", "opendns": "208.67.222.222"}
            return snapshot(dns_records.RESOLVERS[source], addresses[source])

        with patch.object(dns_records, "_lookup_one", side_effect=lookup_one):
            result = dns_records.lookup("example.com", legacy)
        self.assertEqual(set(calls), {"cloudflare", "google", "opendns"})
        self.assertEqual(result["records"]["A"][0]["value"], "8.8.4.4")
        self.assertEqual(result["resolvers"]["local"]["queried_at"], legacy["queried_at"])
        self.assertEqual(result["resolvers"]["cloudflare"]["records"]["A"][0]["value"], "1.1.1.1")
        self.assertEqual(result["resolvers"]["google"]["records"]["A"][0]["value"], "8.8.8.8")
        self.assertEqual(result["resolvers"]["opendns"]["records"]["A"][0]["value"], "208.67.222.222")

    def test_storage_indexes_all_sources_and_retries_failed_one(self):
        scan_id = storage.queue_scan("https://example.com/", "example.com")
        storage.queue_dns_enrichment(scan_id, {"example.com"})
        job = storage.take_next_dns_enrichment()
        self.assertEqual(job["data"], {})
        local = snapshot("system", "8.8.4.4")
        cloudflare = snapshot("1.1.1.1", "1.1.1.1")
        opendns = snapshot("208.67.222.222", "208.67.222.222")
        google = {"status": "failed", "server": "8.8.8.8", "queried_at": storage.now(),
                  "records": {"A": [], "TXT": [], "MX": []}, "errors": {}, "error": "timed out"}
        data = {"queried_at": storage.now(), "records": local["records"], "errors": {},
                "resolvers": {"local": local, "cloudflare": cloudflare, "google": google, "opendns": opendns}}
        storage.finish_dns_enrichment(scan_id, "example.com", data)
        report = storage.get_dns_enrichment(scan_id)[0]
        self.assertEqual(report["resolvers"]["cloudflare"]["server"], "1.1.1.1")
        self.assertEqual([item["id"] for item in storage.list_scans("dns:cloudflare")], [scan_id])
        self.assertEqual([item["id"] for item in storage.list_scans("dns:1.1.1.1")], [scan_id])
        self.assertEqual([item["id"] for item in storage.list_scans("dns:opendns")], [scan_id])
        self.assertEqual([item["id"] for item in storage.list_scans("dns:208.67.222.222")], [scan_id])
        with storage.connect() as conn:
            self.assertEqual(conn.execute("SELECT status FROM scan_ip_enrichment WHERE scan_id=? AND ip='1.1.1.1'",
                                          (scan_id,)).fetchone()[0], "queued")
        self.assertEqual(storage.retry_dns_enrichment(scan_id), 1)
        retried = storage.take_next_dns_enrichment()
        self.assertEqual(retried["data"]["resolvers"]["local"]["records"], local["records"])
        calls = []

        def lookup_one(domain, source):
            calls.append(source)
            return snapshot("8.8.8.8", "8.8.8.8")

        with patch.object(dns_records, "_lookup_one", side_effect=lookup_one):
            result = dns_records.lookup("example.com", retried["data"])
        self.assertEqual(calls, ["google"])
        self.assertEqual(result["resolvers"]["google"]["status"], "completed")

    def test_all_resolver_failures_keep_individual_errors_for_retry(self):
        scan_id = storage.queue_scan("https://example.com/", "example.com")
        storage.queue_dns_enrichment(scan_id, {"example.com"})
        storage.take_next_dns_enrichment()
        with patch.object(dns_records, "_lookup_one", side_effect=RuntimeError("timed out")):
            result = dns_records.lookup("example.com")
        self.assertEqual({item["status"] for item in result["resolvers"].values()}, {"failed"})
        storage.finish_dns_enrichment(scan_id, "example.com", result)
        saved = storage.get_dns_enrichment(scan_id)[0]
        self.assertEqual(saved["status"], "failed")
        self.assertIn("cloudflare: timed out", saved["error"])
        self.assertEqual(saved["resolvers"]["google"]["error"], "timed out")
        self.assertEqual(storage.retry_dns_enrichment(scan_id), 1)

    def test_existing_three_source_snapshot_backfills_only_opendns(self):
        scan_id = storage.queue_scan("https://example.com/", "example.com")
        storage.queue_dns_enrichment(scan_id, {"example.com"})
        storage.take_next_dns_enrichment()
        local = snapshot("system", "8.8.4.4")
        data = {"queried_at": storage.now(), "records": local["records"], "errors": {},
                "resolvers": {"local": local, "cloudflare": snapshot("1.1.1.1", "1.1.1.1"),
                              "google": snapshot("8.8.8.8", "8.8.8.8")}}
        storage.finish_dns_enrichment(scan_id, "example.com", data)
        storage.init_db()
        job = storage.take_next_dns_enrichment()
        self.assertEqual(job["domain"], "example.com")
        with patch.object(dns_records, "_lookup_one",
                          return_value=snapshot("208.67.222.222", "208.67.222.222")) as lookup_one:
            updated = dns_records.lookup(job["domain"], job["data"])
        lookup_one.assert_called_once_with("example.com", "opendns")
        self.assertEqual(updated["resolvers"]["local"], local)
        self.assertEqual(updated["resolvers"]["opendns"]["server"], "208.67.222.222")

    def test_verification_markers_include_named_tokens_but_not_mail_policies(self):
        examples = {
            "google-site-verification=abc": "google-site-verification",
            "MS=ms77229718": "MS",
            "adobe-idp-site-verification=abc": "adobe-idp-site-verification",
            "cursor-domain-verification-2z4547=abc": "cursor-domain-verification-2z4547",
            "ZOOM_verify_sk_abc": "zoom_verify_sk",
            "brevo-code:abc": "brevo-code",
            "smartsheet-site-validation=abc": "smartsheet-site-validation",
            "v=spf1 include:_spf.google.com ~all": None,
            "v=DMARC1; p=reject": None,
            "validity-domain-monitoring=abc": None,
            "bare-random-token": None,
        }
        for value, expected in examples.items():
            with self.subTest(value=value):
                self.assertEqual(dns_records.verification_marker(value), expected)
        self.assertEqual(dns_records.classify_record("TXT", "adobe-idp-site-verification=abc")["providers"], ["Adobe"])

    def test_saved_txt_records_gain_verification_markers_on_upgrade(self):
        scan_id = storage.queue_scan("https://example.com/", "example.com")
        storage.queue_dns_enrichment(scan_id, {"example.com"})
        storage.take_next_dns_enrichment()
        sources = {name: snapshot(server or "system", "1.2.3.4") for name, server in dns_records.RESOLVERS.items()}
        for source in sources.values():
            source["records"]["TXT"] = [{"value": "google-site-verification=abc", "ttl": 60,
                                           "priority": None, "service": None, "providers": []}]
        data = {"queried_at": storage.now(), "records": sources["local"]["records"], "errors": {},
                "resolvers": sources}
        storage.finish_dns_enrichment(scan_id, "example.com", data)
        storage.init_db()
        saved = storage.get_dns_enrichment(scan_id)[0]
        for source in saved["resolvers"].values():
            self.assertEqual(source["records"]["TXT"][0]["verification_marker"], "google-site-verification")
        self.assertEqual([item["id"] for item in storage.list_scans("dns:Domain verification")], [scan_id])


if __name__ == "__main__":
    unittest.main()
