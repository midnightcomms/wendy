"""Offline YARA-X scanning, attribution, search, and encrypted file handling."""

import io
import json
import os
import tempfile
import unittest
from pathlib import Path

import yara_x

from wendy import artifact_store, auth_store, storage, yara_scan


class YaraScanTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.previous = (storage.DATA_DIR, storage.DB_PATH, artifact_store.ROOT,
                         auth_store._DATA_KEY, yara_scan.PLAINTEXT_DIR)
        storage.DATA_DIR = self.root
        storage.DB_PATH = self.root / "scans.sqlite3"
        artifact_store.set_root(self.root / "artifacts")
        auth_store.set_worker_key(os.urandom(32))
        yara_scan.PLAINTEXT_DIR = self.root / "plaintext"
        yara_scan.PLAINTEXT_DIR.mkdir()
        storage.init_db()

    def tearDown(self):
        storage.DATA_DIR, storage.DB_PATH, artifact_store.ROOT, auth_store._DATA_KEY, yara_scan.PLAINTEXT_DIR = self.previous
        self.temp.cleanup()

    def _bundle(self):
        compiler = yara_x.Compiler()
        compiler.new_namespace("n0000")
        compiler.add_source('''rule Test_Marker {
            meta: author = "Unit author" description = "Known test marker"
            strings: $a = "wendy-test-marker"
            condition: $a
        }''')
        return compiler.build(), {
            "engine": "YARA-X", "engine_version": "1.25.0",
            "source": yara_scan.RULE_SET_URL, "revision": yara_scan.REVISION,
            "license_url": yara_scan.LICENSE_URL,
            "rules_compiled": 1, "files_compiled": 1,
            "namespaces": {"n0000": "test_rule.yar"},
        }

    def _report(self, payloads):
        scan_id = storage.queue_scan("https://example.test/pub/", "example.test", bulk_mode=True)
        items = []
        for index, payload in enumerate(payloads):
            artifact = f"open-directory/files/{index:05d}.bin"
            digest = artifact_store.write_encrypted_stream(
                self.root / "artifacts" / scan_id / artifact, io.BytesIO(payload), max_bytes=1024)
            items.append({"name": f"file-{index}.txt", "url": f"https://example.test/pub/file-{index}.txt",
                          "artifact": artifact, "status": "downloaded", **digest})
        report = {"version": 1, "type_version": 1, "status": "completed", "items": items, "downloaded": len(items)}
        with storage.connect() as conn:
            conn.execute("UPDATE scans SET status='completed', finished_at=?, bulk_json=? WHERE id=?",
                         (storage.now(), json.dumps(report), scan_id))
        return scan_id, report

    def test_scans_saved_bytes_and_indexes_attributed_matches(self):
        scan_id, _ = self._report([b"hello wendy-test-marker https://host.example.org/path",
                                   b"ordinary saved file and api.example.net"])
        claimed = storage.take_next_bulk_yara()
        self.assertEqual(claimed[0], scan_id)
        with self.assertRaises(storage.ScanRunningError):
            storage.delete_scans([scan_id])
        result = yara_scan.scan_saved_files(*claimed, bundle=self._bundle())
        self.assertEqual(result["yara"]["status"], "completed")
        self.assertEqual(result["yara"]["files_scanned"], 2)
        self.assertEqual(result["yara"]["matched_files"], 1)
        self.assertEqual(result["items"][0]["yara"]["matches"][0]["author"], "Unit author")
        self.assertEqual(result["items"][1]["yara"]["status"], "no_match")
        self.assertEqual(result["indicators"]["status"], "completed")
        self.assertEqual(result["indicators"]["urls"], 1)
        self.assertEqual(result["indicators"]["domains"], 2)
        self.assertEqual(list(yara_scan.PLAINTEXT_DIR.iterdir()), [])
        storage.finish_bulk_yara(scan_id, result)
        self.assertEqual(storage.take_next_bulk_yara(), None)
        self.assertEqual(storage.get_scan(scan_id)["bulk_directory"]["yara"]["match_count"], 1)
        self.assertEqual([scan["id"] for scan in storage.list_scans("yara:Test_Marker")], [scan_id])
        self.assertEqual([scan["id"] for scan in storage.list_scans("domain:api.example.net")], [scan_id])
        self.assertEqual([scan["id"] for scan in storage.list_scans("url:host.example.org/path")], [scan_id])
        self.assertTrue(storage.queue_bulk_yara(scan_id))
        self.assertEqual(storage.take_next_bulk_yara()[0], scan_id)

    def test_hash_mismatch_is_an_error_and_plaintext_is_removed(self):
        scan_id, report = self._report([b"wendy-test-marker"])
        report["items"][0]["sha256"] = "0" * 64
        result = yara_scan.scan_saved_files(scan_id, report, bundle=self._bundle())
        self.assertEqual(result["yara"]["status"], "partial")
        self.assertEqual(result["items"][0]["yara"]["status"], "error")
        self.assertIn("hash", result["items"][0]["yara"]["error"])
        self.assertEqual(list(yara_scan.PLAINTEXT_DIR.iterdir()), [])

    def test_pinned_nextron_bundle_loads(self):
        if not yara_scan.RULES_PATH.is_file():
            self.skipTest("Compiled bundle is created during Docker build")
        rules, manifest = yara_scan.load_bundle()
        self.assertEqual(manifest["revision"], yara_scan.REVISION)
        self.assertGreater(manifest["rules_compiled"], 4000)
        # EICAR is a harmless test string with an attributed Nextron rule.
        sample = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
        matches = {rule.identifier for rule in rules.scan(sample).matching_rules}
        self.assertIn("SUSP_Just_EICAR", matches)


if __name__ == "__main__":
    unittest.main()
