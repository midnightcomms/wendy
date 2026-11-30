import unittest

from wendy.uploads import parse_uploads, upload_kind, validate_csv_target


class UploadTests(unittest.TestCase):
    def test_only_text_and_csv_extensions_are_accepted(self):
        self.assertEqual(upload_kind("sites.TXT"), "txt")
        self.assertEqual(upload_kind("sites.CSV"), "csv")
        for name in ("sites.json", "sites.csv.exe", "sites", "../sites.csv", "sites.html"):
            with self.subTest(name=name), self.assertRaises(ValueError):
                parse_uploads([{"name": name, "content": "example.com"}])

    def test_single_column_csv_with_header_and_quoted_url(self):
        entries = parse_uploads([{"name": "sites.csv", "content":
            '\ufeffdomain\r\nexample.com\r\n"https://www.example.org/a,b"\r\n\r\n'}])
        self.assertEqual(entries, ["example.com", "https://www.example.org/a,b"])
        self.assertEqual(parse_uploads([{"name": "sites.txt", "content": "example.com,https://example.org/\n"}]),
                         ["example.com", "https://example.org/"])

    def test_csv_rejects_invalid_rows_before_queueing(self):
        invalid = ("not_a_domain.com", "singleword", "ftp://example.com/",
                   "https://user:pass@example.com/", "https://example.com/?q=1",
                   "https://example.com:0/", "https://example.com:65536/", "bad..example.com", "http://localhost/")
        for value in invalid:
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "line 3"):
                parse_uploads([{"name": "sites.csv", "content": f"url\nexample.com\n{value}\n"}])
        with self.assertRaisesRegex(ValueError, "expected one domain or URL per row"):
            parse_uploads([{"name": "sites.csv", "content": "domain,notes\nexample.com,valid\n"}])
        with self.assertRaisesRegex(ValueError, "no domains or URLs"):
            parse_uploads([{"name": "empty.csv", "content": "domain\n\n"}])

    def test_csv_accepts_nonstandard_http_ports(self):
        entries = parse_uploads([{"name": "sites.csv", "content":
            "url\nhttp://example.com:8080/\nhttps://example.org:8443/path\n"}])
        self.assertEqual(entries, ["http://example.com:8080/", "https://example.org:8443/path"])

    def test_target_host_labels_follow_standard_shape(self):
        for value in ("example.com", "https://sub.example.co.uk/path", "8.8.8.8", "https://bücher.example/"):
            with self.subTest(value=value):
                validate_csv_target(value)
        for value in ("-bad.example", "bad-.example", "a" * 64 + ".example", "example.123"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                validate_csv_target(value)

    def test_text_upload_must_be_text_and_within_limit(self):
        with self.assertRaisesRegex(ValueError, "valid UTF-8"):
            parse_uploads([{"name": "sites.txt", "content": "example.com\x00"}])
        with self.assertRaisesRegex(ValueError, "too large"):
            parse_uploads([{"name": "sites.txt", "content": "x" * 900001}])


if __name__ == "__main__":
    unittest.main()
