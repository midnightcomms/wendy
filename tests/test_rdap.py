import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError

from wendy import rdap, storage


class RdapTests(unittest.TestCase):
    def test_subdomain_fallback_and_registration_fields(self):
        record = {
            "objectClassName": "domain", "ldhName": "EXAMPLE.COM", "handle": "D123",
            "status": ["client transfer prohibited"],
            "events": [{"eventAction": "registration", "eventDate": "2000-01-01T00:00:00Z"},
                       {"eventAction": "expiration", "eventDate": "2030-01-01T00:00:00Z"}],
            "nameservers": [{"ldhName": "NS1.EXAMPLE.COM."}],
            "secureDNS": {"delegationSigned": True},
            "entities": [{"roles": ["registrar"],
                          "vcardArray": ["vcard", [["fn", {}, "text", "Example Registrar"]]],
                          "publicIds": [{"type": "IANA Registrar ID", "identifier": "123"}]}],
        }
        bootstrap = {"services": [[['com'], ['https://rdap.example.test/rdap/']]]}
        missing = HTTPError('https://rdap.example.test/rdap/domain/www.example.com', 404, 'not found', None, None)
        with patch.object(rdap, '_bootstrap', return_value=bootstrap), \
             patch.object(rdap, '_fetch_json', side_effect=[missing, record]) as fetch:
            result = rdap.lookup('WWW.Example.Com')
        self.assertEqual(fetch.call_count, 2)
        self.assertEqual(result['query_domain'], 'www.example.com')
        self.assertEqual(result['domain'], 'example.com')
        self.assertEqual(result['registrar'], 'Example Registrar')
        self.assertEqual(result['registrar_iana_id'], '123')
        self.assertEqual(result['source'], 'Registry')
        self.assertEqual(result['created_at'], '2000-01-01T00:00:00Z')
        self.assertEqual(result['expires_at'], '2030-01-01T00:00:00Z')
        self.assertEqual(result['nameservers'], ['ns1.example.com'])
        self.assertTrue(result['dnssec'])
        self.assertTrue(result['queried_at'].endswith('+00:00'))

    def test_rejects_non_domain_targets(self):
        for value in ('127.0.0.1', 'localhost', 'test.onion', 'bad..example.com'):
            self.assertIsNone(rdap.normalize_domain(value))
        with self.assertRaises(ValueError):
            rdap._validate_url('http://localhost/rdap')

    def test_registry_record_does_not_query_linked_registrar(self):
        registry = {'objectClassName': 'domain', 'ldhName': 'example.com',
                    'links': [{'rel': 'related', 'href': 'https://rdap.registrar.test/domain/example.com'}],
                    'entities': [{'roles': ['registrant'], 'vcardArray': ['vcard', [
                        ['fn', {}, 'text', 'Registry Contact']]]}]}
        with patch.object(rdap, '_bootstrap', return_value={'services': [[['com'], ['https://rdap.registry.test/']]]}), \
             patch.object(rdap, '_fetch_json', return_value=registry) as fetch:
            result = rdap.lookup('example.com')
        self.assertEqual(fetch.call_count, 1)
        self.assertEqual(result['contacts']['registrant']['fn'], 'Registry Contact')

    def test_cloudflare_registrar_uses_cloudflare_rdap(self):
        registry = {'objectClassName': 'domain', 'ldhName': 'EXAMPLE.COM', 'handle': 'REGISTRY-1',
                    'entities': [{'roles': ['registrar'], 'publicIds': [
                        {'type': 'IANA Registrar ID', 'identifier': '1910'}]}]}
        cloudflare = {'objectClassName': 'domain', 'ldhName': 'EXAMPLE.COM', 'handle': 'CLOUDFLARE-1',
                      'entities': [{'roles': ['registrar'], 'vcardArray': ['vcard', [
                          ['fn', {}, 'text', 'Cloudflare, Inc.']]]}]}
        with patch.object(rdap, '_bootstrap', return_value={'services': [[['com'], ['https://rdap.registry.test/']]]}), \
             patch.object(rdap, '_fetch_json', side_effect=[registry, cloudflare]) as fetch:
            result = rdap.lookup('www.example.com')
        self.assertEqual(fetch.call_args_list[1].args[0],
                         'https://rdap.cloudflare.com/rdap/v1/domain/example.com')
        self.assertEqual(result['source'], 'Cloudflare Registrar')
        self.assertEqual(result['query_domain'], 'www.example.com')
        self.assertEqual(result['domain'], 'example.com')
        self.assertEqual(result['handle'], 'CLOUDFLARE-1')
        self.assertEqual(result['registry_raw'], registry)
        self.assertEqual(result['raw'], cloudflare)

    def test_cloudflare_failure_keeps_registry_record(self):
        registry = {'objectClassName': 'domain', 'ldhName': 'example.com', 'handle': 'REGISTRY-1',
                    'links': [{'rel': 'related', 'href': 'https://rdap.cloudflare.com/rdap/v1/domain/example.com'}]}
        missing = HTTPError('https://rdap.cloudflare.com/rdap/v1/domain/example.com',
                            404, 'not found', None, None)
        with patch.object(rdap, '_bootstrap', return_value={'services': [[['com'], ['https://rdap.registry.test/']]]}), \
             patch.object(rdap, '_fetch_json', side_effect=[registry, missing]) as fetch:
            result = rdap.lookup('example.com')
        self.assertEqual(fetch.call_count, 2)
        self.assertEqual(result['source'], 'Registry')
        self.assertEqual(result['handle'], 'REGISTRY-1')
        self.assertEqual(result['cloudflare_rdap_status'], 'unavailable')

    def test_cloudflare_dns_does_not_imply_cloudflare_registrar(self):
        registry = {'objectClassName': 'domain', 'ldhName': 'example.com',
                    'nameservers': [{'ldhName': 'alice.ns.cloudflare.com'}],
                    'links': [{'rel': 'related', 'href': 'https://rdap.cloudflare.com/rdap/v1/domain/example.com'}],
                    'entities': [{'roles': ['registrar'], 'publicIds': [
                        {'type': 'IANA Registrar ID', 'identifier': '123'}]}]}
        with patch.object(rdap, '_bootstrap', return_value={'services': [[['com'], ['https://rdap.registry.test/']]]}), \
             patch.object(rdap, '_fetch_json', return_value=registry) as fetch:
            result = rdap.lookup('example.com')
        self.assertEqual(fetch.call_count, 1)
        self.assertEqual(result['source'], 'Registry')
        self.assertEqual(result['nameserver_products'], ['Cloudflare DNS'])

    def test_nameserver_products_require_documented_hostname_patterns(self):
        self.assertEqual(rdap.nameserver_products(['a1-83.akam.net.', 'a13-65.akam.net']), ['Akamai Edge DNS'])
        self.assertEqual(rdap.nameserver_products(['alice.ns.cloudflare.com', 'ns-2048.awsdns-64.net']),
                         ['Amazon Route 53', 'Cloudflare DNS'])
        self.assertEqual(rdap.nameserver_products(['ns1.example.com', 'evil-ns.cloudflare.com.example.net']), [])


class WhoisStorageTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.old_dir, self.old_db = storage.DATA_DIR, storage.DB_PATH
        storage.DATA_DIR = Path(self.tmp.name)
        storage.DB_PATH = storage.DATA_DIR / 'scans.sqlite3'
        storage.init_db()

    def tearDown(self):
        storage.DATA_DIR, storage.DB_PATH = self.old_dir, self.old_db
        self.tmp.cleanup()

    def test_queued_cached_archived_and_searchable(self):
        scan_id = storage.queue_scan('https://www.example.com/', 'www.example.com')
        job = storage.take_next_whois_enrichment()
        self.assertEqual(job, {'scan_id': scan_id, 'domain': 'www.example.com'})
        data = {'version': rdap.RESULT_VERSION, 'queried_at': storage.now(), 'query_domain': 'www.example.com',
                'domain': 'example.com', 'registrar': 'Example Registrar',
                'nameservers': ['a1-83.akam.net'],
                'contacts': {'administrative': {'fn': 'Admin Example', 'email': 'admin@example.com',
                                                'address': '1 Main St, Denver, CO, US'}},
                'raw': {'handle': 'D123'}}
        storage.finish_whois_enrichment(scan_id, data)
        result = storage.get_scan(scan_id)['whois']
        self.assertEqual(result['status'], 'completed')
        self.assertEqual(result['registrar'], 'Example Registrar')
        self.assertEqual(result['nameserver_products'], ['Akamai Edge DNS'])
        self.assertEqual(storage.get_cached_whois('www.example.com')['domain'], 'example.com')
        self.assertEqual(storage.get_cached_whois('example.com')['domain'], 'example.com')
        self.assertEqual(storage.list_scans('whois:Example Registrar')[0]['id'], scan_id)
        self.assertEqual(storage.list_scans('rdap:Example Registrar')[0]['id'], scan_id)
        self.assertEqual(storage.list_scans('whois:D123')[0]['id'], scan_id)
        self.assertEqual(storage.list_scans('whois:admin@example.com')[0]['id'], scan_id)
        self.assertEqual(storage.list_scans('whois:Akamai Edge DNS')[0]['id'], scan_id)
        self.assertEqual(storage.list_scans('whois:' + data['queried_at'][:10])[0]['id'], scan_id)
        with storage.connect() as conn:
            conn.execute("UPDATE whois_cache SET data=? WHERE domain=?", ('{}', 'www.example.com'))
        self.assertIsNone(storage.get_cached_whois('www.example.com'))
        storage.finish_whois_enrichment(scan_id, {**data, 'version': rdap.RESULT_VERSION - 1})
        self.assertEqual(storage.retry_whois_enrichment(scan_id), 1)
        self.assertIsNone(storage.get_cached_whois('www.example.com'))
        self.assertIsNone(storage.get_cached_whois('example.com'))
        self.assertEqual(storage.take_next_whois_enrichment()['scan_id'], scan_id)
        with storage.connect() as conn:
            conn.execute("UPDATE scan_whois_enrichment SET status='failed', error='temporary' WHERE scan_id=?", (scan_id,))
        self.assertEqual(storage.retry_whois_enrichment(scan_id), 1)
        self.assertEqual(storage.take_next_whois_enrichment()['scan_id'], scan_id)
        tor_id = storage.queue_scan('https://example.com/', 'example.com', network_mode='tor')
        self.assertIsNone(storage.get_whois_enrichment(tor_id))

    def test_upgrade_retries_old_missing_rdap_records_once(self):
        old_scan = storage.queue_scan('https://example.io/', 'example.io')
        storage.fail_whois_enrichment(old_scan, 'No RDAP service is published for .io', not_found=True)
        unavailable_scan = storage.queue_scan('https://other.io/', 'other.io')
        storage.fail_whois_enrichment(unavailable_scan,
                                      'WHOIS registration record was not returned for this domain', not_found=True)
        storage.init_db()
        self.assertEqual(storage.get_whois_enrichment(old_scan)['status'], 'queued')
        self.assertEqual(storage.get_whois_enrichment(unavailable_scan)['status'], 'not_found')
