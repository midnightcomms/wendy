"""FIRST enrichment parsing and durable scan integration."""

import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from wendy import epss, storage
from wendy.scanner import cyclonedx
from wendy.vulnerabilities import _nvd_cvss


class EpssTests(unittest.TestCase):
    def test_first_response_is_validated_and_scoped_to_requested_cves(self):
        payload = {"status": "OK", "total": 3, "data": [
            {"cve": "CVE-2021-44228", "epss": "0.999990000", "percentile": "1.000000000", "date": "2026-11-21"},
            {"cve": "CVE-2022-1111", "epss": "1.5", "percentile": "0.8", "date": "2026-11-21"},
            {"cve": "CVE-2023-9999", "epss": "0.9", "percentile": "0.9", "date": "2026-11-21"},
        ]}
        with patch("wendy.epss.urlopen", return_value=io.BytesIO(json.dumps(payload).encode())) as request:
            result = epss.lookup(["cve-2021-44228", "CVE-2022-1111"])
        self.assertEqual(list(result), ["CVE-2021-44228"])
        self.assertEqual(result["CVE-2021-44228"]["epss"], 0.99999)
        self.assertIn("limit=80", request.call_args.args[0].full_url)
        self.assertIsNone(epss.valid_cve("GHSA-abcd-1234"))
        with self.assertRaises(ValueError):
            epss.lookup(["CVE-2021-44228"] * 81 + [f"CVE-2026-{i:04d}" for i in range(81)])

    def test_scan_enrichment_survives_restart_and_exports_epss(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with patch.object(storage, "DATA_DIR", root), patch.object(storage, "DB_PATH", root / "scans.sqlite3"):
                storage.init_db()
                scan_id = storage.queue_scan("https://example.com/", "example.com")
                component = {"name": "Example", "version": "1.0", "ecosystem": "npm", "purl": "pkg:npm/example@1.0",
                             "source": "asset", "evidence": "https://example.com/example.js", "confidence": "high"}
                finding = {"component_index": 0, "vuln_id": "CVE-2026-1234", "cve_id": "CVE-2026-1234",
                           "summary": "Test advisory", "severity": "HIGH", "source": "NVD",
                           "url": "https://nvd.nist.gov/vuln/detail/CVE-2026-1234",
                           "match_status": "potential header fingerprint match", "cvss_version": "4.0",
                           "cvss_score": 8.7, "cvss_vector": "CVSS:4.0/AV:N/AC:L"}
                storage.replace_findings(scan_id, [component], [finding])
                storage.finish_scan(scan_id, final_url="https://example.com/")
                job = storage.take_next_epss_enrichment()
                self.assertEqual(job, {"scan_id": scan_id, "cves": ["CVE-2026-1234"]})
                storage.finish_epss_enrichment(scan_id, job["cves"], {
                    "CVE-2026-1234": {"epss": 0.12, "percentile": 0.91, "score_date": "2026-11-21"}})
                storage.init_db()
                scan = storage.get_scan(scan_id)
                self.assertEqual(scan["epss"][0]["epss"], 0.12)
                self.assertEqual(scan["vulnerabilities"][0]["cvss_vector"], "CVSS:4.0/AV:N/AC:L")
                self.assertEqual(scan["risk"]["score"], 0)  # A potential match remains unscored.
                self.assertEqual(storage.count_scans("epss:CVE-2026-1234"), 1)
                sbom_vuln = cyclonedx(scan)["vulnerabilities"][0]
                self.assertEqual(sbom_vuln["ratings"][0]["method"], "CVSSv4")
                self.assertIn({"name": "wendy:epss-probability", "value": "0.12"}, sbom_vuln["properties"])
                self.assertIsNone(storage.take_next_epss_enrichment())

    def test_nvd_cvss_prefers_primary_v4_and_preserves_vector(self):
        metrics = {"cvssMetricV40": [
            {"type": "Secondary", "cvssData": {"version": "4.0", "baseScore": 5.0,
                "baseSeverity": "MEDIUM", "vectorString": "CVSS:4.0/SECONDARY"}},
            {"type": "Primary", "cvssData": {"version": "4.0", "baseScore": 9.1,
                "baseSeverity": "CRITICAL", "vectorString": "CVSS:4.0/PRIMARY"}},
        ]}
        self.assertEqual(_nvd_cvss(metrics), {"severity": "CRITICAL", "cvss_version": "4.0",
                                               "cvss_score": 9.1, "cvss_vector": "CVSS:4.0/PRIMARY"})


if __name__ == "__main__":
    unittest.main()
