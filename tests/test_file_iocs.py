"""Offline URL and domain extraction from saved open-directory bytes."""

import tempfile
import unittest
from pathlib import Path

from wendy import file_iocs


class FileIndicatorTests(unittest.TestCase):
    def _extract(self, content: bytes, **limits):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "sample.bin"
            path.write_bytes(content)
            return file_iocs.extract_file(path, **limits)

    def test_extracts_ascii_and_utf16_without_visiting_values(self):
        data = (b"Visit https://Example.COM/path?x=1 and mail.example.org; file.js is a filename.\n"
                + "Connect to https://wide.example.net/a".encode("utf-16-le"))
        result = self._extract(data)
        self.assertEqual(result["status"], "completed")
        self.assertIn("https://Example.COM/path?x=1", [entry["value"] for entry in result["urls"]])
        self.assertIn("https://wide.example.net/a", [entry["value"] for entry in result["urls"]])
        self.assertEqual({entry["value"] for entry in result["domains"]},
                         {"example.com", "mail.example.org", "wide.example.net"})
        self.assertNotIn("file.js", [entry["value"] for entry in result["domains"]])
        self.assertEqual(next(entry for entry in result["urls"] if "wide.example.net" in entry["value"])["encoding"],
                         "UTF-16LE")

    def test_crosses_chunk_boundary_and_rejects_credentials(self):
        data = (b" " * (file_iocs.CHUNK_BYTES - 10) +
                b" https://boundary.example.org/path\nhttps://user:pass@example.com/private\n")
        result = self._extract(data)
        self.assertEqual([entry["value"] for entry in result["urls"]],
                         ["https://boundary.example.org/path"])
        self.assertEqual(result["urls"][0]["offset"], file_iocs.CHUNK_BYTES - 9)

    def test_caps_results_and_marks_truncation(self):
        result = self._extract(b"a.example.com b.example.org c.example.net", domain_limit=2)
        self.assertEqual(len(result["domains"]), 2)
        self.assertTrue(result["truncated"])


if __name__ == "__main__":
    unittest.main()
