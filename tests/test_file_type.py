"""Content-based file labels and evidence precedence."""

import unittest
from io import BytesIO

from PIL import Image

from wendy.file_type import EMPTY_MIME, identify


class FileTypeTests(unittest.TestCase):
    def test_empty_response_overrides_image_header_and_name(self):
        result = identify(b"", "1.jpg", "image/jpeg")
        self.assertEqual(result["file_type"], EMPTY_MIME)
        self.assertEqual(result["type_label"], "Empty file")
        self.assertEqual(result["type_source"], "content")
        self.assertTrue(result["type_conflict"])

    def test_signature_overrides_misleading_header_and_extension(self):
        output = BytesIO()
        Image.new("RGB", (1, 1)).save(output, format="PNG")
        result = identify(output.getvalue(), "payload.txt", "text/plain")
        self.assertEqual(result["file_type"], "image/png")
        self.assertEqual(result["content_mime"], "image/png")
        self.assertTrue(result["type_conflict"])

    def test_generic_octet_stream_can_be_identified_as_text_script(self):
        result = identify(b"@echo off\r\necho hello\r\n", "tk1.cmd", "application/octet-stream")
        self.assertIn(result["file_type"], ("text/plain", "text/x-msdos-batch"))
        self.assertEqual(result["filename_mime"], "text/x-msdos-batch")
        self.assertEqual(result["type_source"], "content")
        self.assertFalse(result["type_conflict"])

    def test_specific_text_header_refines_plain_text(self):
        result = identify(b"console.log('hello');", "app.js", "text/javascript; charset=utf-8")
        self.assertEqual(result["file_type"], "text/javascript")
        self.assertEqual(result["type_source"], "header + content")
        self.assertFalse(result["type_conflict"])

    def test_unsaved_file_falls_back_to_filename(self):
        result = identify(None, "app.js", None)
        self.assertIn(result["file_type"], ("text/javascript", "application/javascript"))
        self.assertEqual(result["type_source"], "filename")
        self.assertIsNone(result["content_mime"])


if __name__ == "__main__":
    unittest.main()
