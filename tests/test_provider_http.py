"""Provider API requests must not redirect credentials to another host."""

import unittest
from urllib.request import Request

from wendy.provider_http import _ProviderRedirect, urlopen


class ProviderHttpTests(unittest.TestCase):
    def test_rejects_non_https_request_before_network_access(self):
        with self.assertRaisesRegex(ValueError, "HTTPS"):
            urlopen(Request("file:///etc/passwd"))

    def test_rejects_cross_host_and_downgrade_redirects(self):
        handler = _ProviderRedirect()
        request = Request("https://api.example.test/v1/query", headers={"apiKey": "private-key"})
        for destination in ("https://other.example.test/collect", "http://api.example.test/collect",
                            "https://api.example.test:8443/collect"):
            with self.subTest(destination=destination), self.assertRaisesRegex(ValueError, "trusted HTTPS host"):
                handler.redirect_request(request, None, 302, "Found", {}, destination)
        same_host = handler.redirect_request(request, None, 302, "Found", {},
                                             "https://api.example.test/v1/other")
        self.assertEqual(same_host.full_url, "https://api.example.test/v1/other")


if __name__ == "__main__":
    unittest.main()
