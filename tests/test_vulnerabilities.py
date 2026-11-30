"""Advisory severity extraction and archived report repair."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from wendy import storage
from wendy.vulnerabilities import _osv_severity, lookup_osv_severity, lookup_vulnerabilities


class OsVSeverityTests(unittest.TestCase):
    def test_osv_package_matches_keep_the_publishers_severity(self):
        component = {"name": "example", "version": "1.0", "ecosystem": "npm",
                     "purl": "pkg:npm/example@1.0"}
        response = {"vulns": [{"id": "GHSA-test-1234-5678", "aliases": ["CVE-2026-1234"],
                               "summary": "Example advisory", "database_specific": {"severity": "MODERATE"},
                               "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L"}]}]}
        with patch("wendy.vulnerabilities._json_request", return_value=response):
            findings = lookup_vulnerabilities([component])
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "MEDIUM")
        self.assertEqual(findings[0]["match_status"], "package-version match")
        self.assertIsNone(_osv_severity({"database_specific": {"severity": "UNKNOWN"}}))
        with patch("wendy.vulnerabilities._json_request", return_value={
                "id": "GHSA-test-1234-5678", "database_specific": {"severity": "HIGH"}}):
            self.assertEqual(lookup_osv_severity("GHSA-test-1234-5678"), "HIGH")

    def test_archived_unknown_matches_receive_a_rating_and_recompute_score(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with patch.object(storage, "DATA_DIR", root), patch.object(storage, "DB_PATH", root / "scans.sqlite3"):
                storage.init_db()
                scan_id = storage.queue_scan("https://example.test/", "example.test")
                storage.replace_findings(scan_id, [{"name": "example", "version": "1.0",
                    "source": "asset", "evidence": "saved script", "confidence": "high"}], [{
                    "component_index": 0, "vuln_id": "GHSA-test-1234-5678", "cve_id": "CVE-2026-1234",
                    "summary": "Example advisory", "severity": None, "source": "OSV",
                    "match_status": "package-version match"}])
                storage.finish_scan(scan_id, final_url="https://example.test/")
                self.assertEqual(storage.get_scan(scan_id)["risk"]["sections"][0]["points"], 5)
                self.assertEqual(storage.unrated_osv_advisories(), ["GHSA-test-1234-5678"])
                self.assertEqual(storage.finish_osv_severity_backfill("GHSA-test-1234-5678", "HIGH"), 1)
                self.assertEqual(storage.get_scan(scan_id)["vulnerabilities"][0]["severity"], "HIGH")
                self.assertEqual(storage.get_scan(scan_id)["risk"]["sections"][0]["points"], 12)
                self.assertEqual(storage.unrated_osv_advisories(), [])


if __name__ == "__main__":
    unittest.main()
