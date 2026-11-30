"""Offline, bounded inspection of encrypted directory downloads."""

import hashlib
import io
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from wendy import artifact_store, auth_store, bulk_inspect


class BulkInspectTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.previous = artifact_store.ROOT, auth_store._DATA_KEY
        artifact_store.set_root(self.root)
        auth_store.set_worker_key(os.urandom(32))

    def tearDown(self):
        artifact_store.ROOT, auth_store._DATA_KEY = self.previous
        self.temp.cleanup()

    def saved(self, body):
        path = self.root / "sample.bin"
        artifact_store.write_encrypted_stream(path, io.BytesIO(body), max_bytes=len(body))
        return path

    def test_html_is_returned_as_text_with_printable_strings(self):
        body = b'<script>window.test_marker=1</script>\n<img src="https://outside.example/x">'
        result = bulk_inspect.inspect_saved_file(self.saved(body), len(body), hashlib.sha1(body).hexdigest())
        self.assertEqual(result["text"], body.decode())
        self.assertTrue(result["text_like"])
        self.assertIn("<script>", result["strings"][0]["text"])
        self.assertEqual(result["size"], len(body))

    def test_binary_hex_ascii_utf16_and_cross_chunk_string(self):
        body = b"\x00\xff" + b"\x00" * (1024 * 1024 - 4) + b"CROSS" + b"\x00\x00" + "WideText".encode("utf-16le")
        result = bulk_inspect.inspect_saved_file(self.saved(body), len(body), hashlib.sha1(body).hexdigest())
        self.assertFalse(result["text_like"])
        self.assertTrue(result["hex"].startswith("00000000  00 ff"))
        self.assertTrue(any(item["encoding"] == "UTF-16LE" and item["text"] == "WideText"
                            for item in result["strings"]))
        self.assertTrue(any(item["offset"] == 1024 * 1024 - 2 and item["text"] == "CROSS"
                            for item in result["strings"]))

    def test_limits_are_reported_and_tampering_is_rejected(self):
        body = b"first line\nsecond line\nthird line\n"
        path = self.saved(body)
        with patch.object(bulk_inspect, "TEXT_BYTES", 12), patch.object(bulk_inspect, "HEX_BYTES", 8), \
             patch.object(bulk_inspect, "STRINGS_BYTES", 25), patch.object(bulk_inspect, "MAX_STRINGS", 1):
            result = bulk_inspect.inspect_saved_file(path, len(body), hashlib.sha1(body).hexdigest())
        self.assertTrue(result["text_truncated"])
        self.assertTrue(result["hex_truncated"])
        self.assertTrue(result["strings_truncated"])
        self.assertEqual(len(result["strings"]), 1)
        data = bytearray(path.read_bytes())
        data[-17] ^= 1
        path.write_bytes(data)
        with self.assertRaises(ValueError):
            bulk_inspect.inspect_saved_file(path, len(body), hashlib.sha1(body).hexdigest())


if __name__ == "__main__":
    unittest.main()
