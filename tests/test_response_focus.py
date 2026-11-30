"""Exact, bounded previews of archived API key locations."""

import gzip
import hashlib
import tempfile
import unittest
from pathlib import Path

from wendy.server import response_focus_excerpt, response_focus_fingerprint, response_focus_line


class ResponseFocusTests(unittest.TestCase):
    def test_key_beyond_standard_preview_is_located_and_verified(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "body.gz"
            before = "a" * 250_000 + "🙂\nconst apiKey = \""
            key = "Z9vP2qR8sT4uV6wX1yA3bC5dE7fG0hJ2"
            after = "\";\n<script>alert(1)</script>"
            with gzip.open(path, "wt", encoding="utf-8") as body:
                body.write(before + key + after)
            fingerprint = hashlib.sha256(key.encode()).hexdigest()
            result = response_focus_excerpt(path, len(before), len(key), fingerprint)
            self.assertEqual(result["match"], key)
            self.assertEqual(result["position"], len(before))
            self.assertTrue(result["before_truncated"])
            self.assertIn("const apiKey", result["before"])
            self.assertIn("<script>", result["after"])
            self.assertEqual(response_focus_fingerprint(path, len(key), fingerprint)["position"], len(before))
            with self.assertRaisesRegex(LookupError, "no longer matches"):
                response_focus_excerpt(path, len(before) - 1, len(key), fingerprint)
            with self.assertRaisesRegex(ValueError, "Invalid saved key"):
                response_focus_excerpt(path, 0, 257, fingerprint)

    def test_parsed_definition_uses_source_line_and_fingerprint(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "body.gz"
            key = "Z9vP2qR8sT4uV6wX1yA3bC5dE7fG0hJ2"
            with gzip.open(path, "wt", encoding="utf-8") as body:
                body.write("first line\nwindow.apiKey='" + key + "';\n")
            fingerprint = hashlib.sha256(key.encode()).hexdigest()
            self.assertEqual(response_focus_line(path, 2, len(key), fingerprint)["match"], key)
            with self.assertRaisesRegex(LookupError, "not found"):
                response_focus_line(path, 1, len(key), fingerprint)
            self.assertEqual(response_focus_fingerprint(path, len(key), fingerprint)["match"], key)


if __name__ == "__main__":
    unittest.main()
