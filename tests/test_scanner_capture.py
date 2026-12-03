"""Regression coverage for browser capture completion."""

import gzip
import hashlib
import tempfile
import unittest
from pathlib import Path

from wendy.scanner import retained_main_body


class RetainedMainBodyTests(unittest.TestCase):
    def test_uses_saved_body_without_calling_playwright_again(self):
        class Response:
            request = object()

            def body(self):
                raise AssertionError("Playwright body was requested twice")

        response = Response()
        body = b"<html><body>captured</body></html>"
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "main.body.gz"
            with gzip.open(path, "wb") as handle:
                handle.write(body)
            observed = {response.request: {
                "body_path": str(path),
                "body_sha1": hashlib.sha1(body, usedforsecurity=False).hexdigest(),
            }}
            self.assertEqual(retained_main_body(response, observed), body)

    def test_missing_body_fails_without_waiting(self):
        class Response:
            request = object()

        with self.assertRaisesRegex(RuntimeError, "did not finish"):
            retained_main_body(Response(), {})


if __name__ == "__main__":
    unittest.main()
