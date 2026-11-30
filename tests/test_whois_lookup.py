"""Registry WHOIS fallback uses only IANA referrals and preserves its source."""

import unittest
from unittest.mock import call, patch

from wendy import rdap, server, whois_lookup


class WhoisLookupTests(unittest.TestCase):
    def setUp(self):
        whois_lookup._REFERRALS.clear()

    def test_iana_referral_and_registered_domain(self):
        iana = "domain:       IO\nwhois:        whois.nic.io\n"
        no_record = "No match for www.example.io\n"
        registry = ("Domain Name: EXAMPLE.IO\nRegistrar: Example Registrar\n"
                    "Creation Date: 2020-01-02T00:00:00Z\n"
                    "Name Server: NS1.EXAMPLE.IO\n"
                    "Domain Status: clientTransferProhibited https://icann.org/epp\n"
                    "Registrant Name: REDACTED FOR PRIVACY\n"
                    "Registrant Organization: Example Ltd\n"
                    "Admin Email: admin@example.io\n")
        with patch.object(whois_lookup, "_query", side_effect=[iana, no_record, registry]) as query:
            result = whois_lookup.lookup("www.example.io")
        self.assertEqual(query.call_args_list,
                         [call("whois.iana.org", "io"), call("whois.nic.io", "www.example.io"),
                          call("whois.nic.io", "example.io")])
        self.assertEqual(result["source"], "Registry WHOIS")
        self.assertEqual(result["source_server"], "whois.nic.io")
        self.assertEqual(result["domain"], "example.io")
        self.assertEqual(result["query_domain"], "www.example.io")
        self.assertEqual(result["nameservers"], ["ns1.example.io"])
        self.assertEqual(result["statuses"], ["clientTransferProhibited"])
        self.assertEqual(result["registrant"], {"org": "Example Ltd"})
        self.assertEqual(result["contacts"]["administrative"]["email"], "admin@example.io")
        self.assertEqual(result["raw"], registry)

    def test_missing_referral_does_not_query_an_unverified_server(self):
        with patch.object(whois_lookup, "_query", return_value="domain: IO\n") as query:
            with self.assertRaisesRegex(LookupError, "not published"):
                whois_lookup.lookup("example.io")
        query.assert_called_once_with("whois.iana.org", "io")

    def test_deep_hostname_reaches_registered_suffix_within_query_limit(self):
        calls = []
        def answer(server, name):
            calls.append(name)
            return "Domain Name: example.io\n" if name == "example.io" else "No match\n"
        with patch.object(whois_lookup, "_registry_server", return_value="whois.nic.io"), \
             patch.object(whois_lookup, "_query", side_effect=answer):
            result = whois_lookup.lookup("a.b.c.d.e.f.example.io")
        self.assertEqual(result["domain"], "example.io")
        self.assertLessEqual(len(calls), 5)

    def test_rate_limit_is_not_misreported_as_not_found(self):
        with self.assertRaisesRegex(RuntimeError, "rate limited"):
            whois_lookup._parse("example.io", "example.io", "whois.nic.io", "Query limit exceeded")
        ordinary = "Malformed request.\nTerms of Use: If too many queries are received, queries are throttled.\n"
        self.assertIsNone(whois_lookup._parse("www.example.io", "www.example.io", "whois.nic.io", ordinary))

    def test_rdap_is_preferred_and_whois_only_handles_missing_records(self):
        fallback = {"source": "Registry WHOIS"}
        with patch.object(server.rdap, "lookup", side_effect=rdap.NoRdapService("no service")), \
             patch.object(server.whois_lookup, "lookup", return_value=fallback) as whois:
            self.assertEqual(server.lookup_registration("example.io"), fallback)
            whois.assert_called_once_with("example.io")
        with patch.object(server.rdap, "lookup", side_effect=RuntimeError("RDAP rate limited")), \
             patch.object(server.whois_lookup, "lookup") as whois:
            with self.assertRaisesRegex(RuntimeError, "rate limited"):
                server.lookup_registration("example.io")
            whois.assert_not_called()


if __name__ == "__main__":
    unittest.main()
