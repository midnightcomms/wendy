import hashlib
import gzip
import io
import json
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from PIL import Image
from wendy import storage
from wendy.dns_records import classify_record
from wendy.cookies import capture_cookie_inventory
from wendy.image_preview import LARGE_PREVIEW_SIZE, extract_exif, render_image_preview
from wendy.favicon import favicon_hashes, murmur3_32
from wendy.fingerprint import compute_fingerprint
from wendy.hosting import cookie_technology_components, inspect_hosting_cookies
from wendy.ip_intel import normalize_result
from wendy.network import UnsafeDestination, normalize_target, target_variants
from wendy.risk import score_scan
from wendy.scanner import PageInspector, cyclonedx, detect_components
from wendy.shodan_internetdb import normalize_result as normalize_shodan_result
from wendy.serving import detect_serving
from wendy.security_policy import parse_policy, source_host
from wendy.tls_probe import _verify_certificate, fingerprints, probe_tls
from wendy.vulnerabilities import _direct_nvd_match
from wendy.waf import detect_waf, infer_dns_waf_coverage


class CoreTests(unittest.TestCase):
    def test_imperva_detection_uses_first_party_headers_cookies_paths_and_verified_cert(self):
        site = "https://www.example.com/"
        fields = [
            {"response_url": site, "name": "X-CDN", "value": "Imperva", "resource_type": "document"},
            {"response_url": site, "name": "X-Iinfo", "value": "edge-identifier", "resource_type": "document"},
            {"response_url": site, "name": "Set-Cookie", "value": "visid_incap_123=secret-session; Secure", "resource_type": "document"},
            {"response_url": site, "name": "Set-Cookie", "value": "incap_ses_1_123=another-secret; Secure", "resource_type": "document"},
            {"response_url": "https://third-party.example/", "name": "X-CDN", "value": "Imperva"},
        ]
        responses = [{"response_url": "https://www.example.com/_Incapsula_Resource?nonce=private",
                      "status_code": 200, "resource_type": "script"}]
        tls = {"certificate_trusted": True, "probe_host": "www.example.com",
               "certificate": {"subject": [[['commonName', 'imperva.com']]],
                               "dns_sans": ["www.example.com", "imperva.com"]}}
        result = detect_serving(site, site, fields, responses, tls)
        finding = result["findings"][0]
        self.assertEqual((finding["name"], finding["confidence"], finding["scope"]),
                         ("Imperva (Incapsula) Edge", "high", "Main page"))
        evidence = " ".join(str(item) for item in finding["evidence"])
        self.assertIn("TLS certificate subject CN", evidence)
        self.assertIn("TLS certificate DNS SAN", evidence)
        self.assertIn("/_Incapsula_Resource", evidence)
        self.assertNotIn("secret-session", evidence)
        self.assertNotIn("private", evidence)
        self.assertEqual(result["cdn_findings"][0]["name"], "Imperva")
        self.assertIsNone(result["cdn_findings"][0]["cache_status"])
        self.assertEqual(detect_serving(site, site, [fields[-1]])["findings"], [])
        self.assertEqual(detect_serving(site, site, [], tls={**tls, "certificate_trusted": False})["findings"], [])
        self.assertEqual(detect_serving(site, site, [], tls={**tls, "probe_host": "other.example.com"})["findings"], [])
        self.assertEqual(detect_serving(site, site, [], tls=tls)["findings"][0]["name"],
                         "Imperva (Incapsula) Edge")

    def test_csp_parser_keeps_all_values_and_identifies_host_sources(self):
        directives = parse_policy("default-src 'self' https://cdn.example.com/a.js *.assets.example.com; "
                                  "connect-src wss://socket.example.com https:; report-uri /csp-report")
        self.assertEqual(directives[0]["values"], ["'self'", "https://cdn.example.com/a.js", "*.assets.example.com"])
        self.assertEqual(directives[0]["url_values"], ["https://cdn.example.com/a.js", "*.assets.example.com"])
        self.assertEqual(directives[1]["url_values"], ["wss://socket.example.com"])
        self.assertEqual(directives[2]["url_values"], ["/csp-report"])
        self.assertEqual(source_host("*.assets.example.com"), "assets.example.com")
        self.assertIsNone(source_host("'self'"))

    def test_serving_headers_distinguish_delivery_application_and_waf(self):
        site = "https://www.example.com/"
        fields = [
            {"response_url": site, "response_index": 0, "name": "Akamai-GRN", "value": "0.123.456"},
            {"response_url": site, "response_index": 0, "name": "Akamai-Cache-Status", "value": "Hit from child"},
            {"response_url": site, "response_index": 0, "name": "X-Vhost", "value": "prod-publish"},
            {"response_url": "https://www.example.com/etc.clientlibs/site/app.js", "response_index": 1,
             "name": "Content-Type", "value": "text/javascript"},
            {"response_url": "https://www.example.com/.rum/micro.js", "response_index": 2,
             "name": "Cf-Ray", "value": "resource-only"},
            {"response_url": "https://third-party.example/", "response_index": 2,
             "name": "Cf-Ray", "value": "third-party-only"},
        ]
        result = detect_serving(site, "https://example.com/", fields)
        self.assertEqual([(item["name"], item["confidence"]) for item in result["findings"]],
                         [("Akamai Edge Delivery", "high"), ("Cloudflare Edge", "high"),
                          ("Adobe Experience Manager / Dispatcher", "high")])
        self.assertEqual(result["findings"][0]["evidence"][0]["header"], "akamai-cache-status")
        self.assertEqual(result["findings"][0]["scope"], "Main page")
        self.assertEqual(result["findings"][1]["scope"], "First-party resource")
        self.assertIn("/etc.clientlibs/", result["findings"][2]["supporting_url"])
        self.assertEqual(detect_serving(site, site, [fields[-1]])["findings"], [])
        self.assertEqual(detect_serving(site, site, [fields[2]])["findings"][0]["name"], "Virtual host routing")

    def test_cdn_detection_separates_site_edge_from_external_assets(self):
        site = "https://example.com/"
        fields = [
            {"response_url": site, "response_index": 0, "name": "Cf-Ray", "value": "123-XYZ",
             "status_code": 200, "resource_type": "document"},
            {"response_url": site, "response_index": 0, "name": "Cf-Cache-Status", "value": "DYNAMIC",
             "status_code": 200, "resource_type": "document"},
            {"response_url": "https://static.cloudflareinsights.com/beacon.min.js", "response_index": 1,
             "name": "Cf-Ray", "value": "456-XYZ"},
        ]
        responses = [
            {"response_url": site, "resource_type": "document", "status_code": 200},
            {"response_url": "https://unpkg.com/foo", "resource_type": "script", "status_code": 302},
            {"response_url": "https://unpkg.com/foo@1.0.0/index.js", "resource_type": "script", "status_code": 200},
            {"response_url": "https://static.cloudflareinsights.com/beacon.min.js", "resource_type": "script", "status_code": 200},
            {"response_url": "https://cdn-looking.example.net/app.js", "resource_type": "script", "status_code": 200},
        ]
        found = detect_serving(site, site, fields, responses)["cdn_findings"]
        self.assertEqual([(item["name"], item["scope"], item["host"]) for item in found],
                         [("Cloudflare", "Site edge", "example.com"),
                          ("UNPKG", "External asset CDN", "unpkg.com")])
        self.assertEqual(found[0]["cache_status"], "DYNAMIC")
        self.assertEqual(found[1]["request_count"], 2)
        self.assertEqual(len(found[1]["evidence"]), 2)

    def test_image_preview_resizes_raster_and_rejects_active_svg(self):
        original = io.BytesIO()
        Image.new("RGB", (800, 400), "#417e8c").save(original, format="PNG")
        preview, mime = render_image_preview(original.getvalue(), "image/png")
        self.assertEqual(mime, "image/png")
        self.assertLess(len(preview), len(original.getvalue()))
        with Image.open(io.BytesIO(preview)) as image:
            self.assertLessEqual(image.width, 176)
            self.assertLessEqual(image.height, 112)
        large, mime = render_image_preview(original.getvalue(), "image/png", LARGE_PREVIEW_SIZE)
        self.assertEqual(mime, "image/png")
        with Image.open(io.BytesIO(large)) as image:
            self.assertEqual(image.size, (800, 400))
        svg = b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 20"><circle cx="10" cy="10" r="9"/></svg>'
        self.assertEqual(render_image_preview(svg, "image/svg+xml"), (svg, "image/svg+xml"))
        for bad in (b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>',
                    b'<svg xmlns="http://www.w3.org/2000/svg"><image href="https://external.example/x.png"/></svg>',
                    b'<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"/>',
                    b'<!DOCTYPE svg [<!ENTITY x "expanded">]><svg xmlns="http://www.w3.org/2000/svg">&x;</svg>',
                    b'<html><script>alert(1)</script></html>'):
            with self.subTest(bad=bad[:40]), self.assertRaises(ValueError):
                render_image_preview(bad, "image/svg+xml")

    def test_exif_extraction_keeps_readable_tags_and_ignores_non_images(self):
        original = io.BytesIO()
        metadata = Image.Exif()
        metadata[271] = "Example Camera"
        metadata[272] = "Model 7"
        Image.new("RGB", (80, 60), "#417e8c").save(original, format="JPEG", exif=metadata)
        self.assertEqual(extract_exif(original.getvalue()), {"Make": "Example Camera", "Model": "Model 7"})
        self.assertEqual(extract_exif(b"<script>alert(1)</script>"), {})

    def test_dns_waf_coverage_requires_first_party_a_and_matching_ip_organization(self):
        dns = [{"domain": "www.example.com", "status": "completed", "queried_at": "2026-11-19T00:00:00+00:00",
                "records": {"A": [{"value": "23.36.217.55"}, {"value": "198.51.100.1"}]}},
               {"domain": "cdn.other.test", "status": "completed", "records": {"A": [{"value": "1.1.1.1"}]}}]
        intel = [{"ip": "23.36.217.55", "status": "completed", "asn": "AS20940",
                  "org": "Akamai International, BV", "fetched_at": "2026-11-19T00:01:00+00:00"},
                 {"ip": "198.51.100.1", "status": "completed", "org": "Webflow, Inc",
                  "isp": "Cloudflare London, LLC"},
                 {"ip": "1.1.1.1", "status": "completed", "org": "Cloudflare, Inc."}]
        coverage = infer_dns_waf_coverage("https://www.example.com/", "https://example.com/", dns, intel)
        self.assertEqual([item["provider"] for item in coverage], ["Akamai"])
        self.assertEqual(coverage[0]["addresses"][0]["ip"], "23.36.217.55")
        self.assertEqual(infer_dns_waf_coverage("https://example.com/", "https://example.com/", dns, intel), [])
        self.assertEqual(infer_dns_waf_coverage("https://www.example.com/", "", dns,
            [{**intel[0], "status": "queued"}]), [])
        for organization, expected in (("Cloudflare, Inc.", "Cloudflare"),
                                       ("Fastly, Inc.", "Fastly"),
                                       ("Imperva Inc.", "Imperva"),
                                       ("Sucuri Inc.", "Sucuri")):
            with self.subTest(organization=organization):
                self.assertEqual(infer_dns_waf_coverage("https://www.example.com/", "", dns,
                    [{**intel[0], "org": organization}])[0]["provider"], expected)
        self.assertEqual(infer_dns_waf_coverage("https://www.example.com/", "", dns,
            [{**intel[0], "org": "Amazon Web Services"}]), [])

    def test_dns_record_service_labels_are_conservative(self):
        self.assertEqual(classify_record("MX", "site-com.mail.protection.outlook.com"),
                         {"service": "Inbound mail", "providers": ["Microsoft 365"]})
        self.assertEqual(classify_record("MX", "smtp.google.com"),
                         {"service": "Inbound mail", "providers": ["Google Workspace"]})
        self.assertEqual(classify_record("MX", "smtp.secureserver.net")["providers"], ["GoDaddy Professional Email"])
        self.assertEqual(classify_record("MX", "mx0a-00264502.pphosted.com")["providers"], ["Proofpoint"])
        self.assertEqual(classify_record("TXT", "amazonses:example-token")["providers"], ["Amazon SES"])
        self.assertEqual(classify_record("TXT", "v=spf1 include:_spf.google.com include:spf.protection.outlook.com -all"),
                         {"service": "SPF sender authorization", "providers": ["Google Workspace", "Microsoft 365"]})
        self.assertEqual(classify_record("TXT", "google-site-verification=abc")["service"], "Domain verification")
        self.assertEqual(classify_record("MX", ".")["service"], "No inbound mail (null MX)")
        self.assertEqual(classify_record("A", "8.8.8.8")["providers"], [])
        self.assertEqual(classify_record("TXT", "opaque random value")["providers"], [])

    def test_hosting_cookie_signals_and_safe_inspection(self):
        url = "https://www.example.com/"
        cases = [
            ("AWSALB", "Amazon Web Services", "Application Load Balancer"),
            ("AWSALBCORS", "Amazon Web Services", "Application Load Balancer"),
            ("AWSALBTG", "Amazon Web Services", "Application Load Balancer"),
            ("AWSALBTGCORS", "Amazon Web Services", "Application Load Balancer"),
            ("AWSALBAPP-0", "Amazon Web Services", "Application Load Balancer"),
            ("AWSELB", "Amazon Web Services", "Classic Load Balancer"),
            ("AWSELBCORS", "Amazon Web Services", "Classic Load Balancer"),
            ("GCLB", "Google Cloud", "Application Load Balancer"),
            ("GCILB", "Google Cloud", "Application Load Balancer"),
            ("ApplicationGatewayAffinity", "Microsoft Azure", "Application Gateway"),
            ("ARRAffinity", "Microsoft Azure", "ARR affinity (App Service or legacy Application Gateway)"),
            ("__cflb", "Cloudflare", "Load Balancing"),
            ("BIGipServerMyPool", "F5", "BIG-IP Local Traffic Manager"),
        ]
        for name, provider, service in cases:
            with self.subTest(name=name):
                row = {"response_url": url, "status_code": 200, "name": "Set-Cookie",
                       "value": f"{name}=secret; Domain=.example.com; Path=/; Secure; HttpOnly; SameSite=Lax"}
                result = inspect_hosting_cookies(url, url, [row])
                self.assertEqual((result["provider"], result["service"]), (provider, service))
                self.assertEqual(result["cookies"][0]["name"], name)
                self.assertTrue(result["cookies"][0]["secure"])
                self.assertNotIn("secret", str(result))
        unrelated = inspect_hosting_cookies(url, url, [
            {"response_url": url, "name": "Set-Cookie", "value": "PHPSESSID=secret"},
            {"response_url": "https://other.example/", "name": "Set-Cookie", "value": "AWSALB=secret"},
            {"response_url": url, "name": "Set-Cookie", "value": "AWSALB=secret; Domain=other.example"}])
        self.assertFalse(unrelated["detected"])
        self.assertEqual([cookie["name"] for cookie in unrelated["cookies"]], ["PHPSESSID"])
        self.assertEqual(unrelated["applications"][0]["name"], "PHP")
        self.assertEqual(unrelated["applications"][0]["confidence"], "medium")
        self.assertEqual(cookie_technology_components(unrelated)[0]["source"], "cookie")
        self.assertNotIn("secret", str(unrelated["applications"]))
        browser = inspect_hosting_cookies(url, url, [], [
            {"name": "AWSALB", "domain": ".example.com", "path": "/", "secure": True},
            {"name": "GCLB", "domain": ".other.example", "path": "/"}])
        self.assertEqual(browser["provider"], "Amazon Web Services")
        self.assertEqual(browser["cookies"][0]["sources"], ["browser"])

    def test_cookie_inventory_covers_other_hosts_without_values(self):
        fields = [
            {"response_url": "https://example.com/start?token=private", "name": "Set-Cookie",
             "value": "PHPSESSID=secret; Path=/; HttpOnly; SameSite=Lax", "status_code": 200},
            {"response_url": "https://cdn.other.test/asset", "name": "Set-Cookie",
             "value": "third_party=private; Domain=.other.test; Secure; Max-Age=3600", "status_code": 200},
        ]
        browser = [{"name": "third_party", "domain": ".other.test", "path": "/",
                    "secure": True, "httpOnly": False, "sameSite": "None", "expires": 1790000000},
                   {"name": "browser_only", "domain": "other.test", "path": "/",
                    "secure": True, "httpOnly": True, "sameSite": "Strict", "expires": -1}]
        inventory = capture_cookie_inventory(fields, browser)
        by_name = {item["name"]: item for item in inventory["cookies"]}
        self.assertEqual(set(by_name), {"PHPSESSID", "third_party", "browser_only"})
        self.assertEqual(by_name["third_party"]["sources"], ["response", "browser"])
        self.assertEqual(by_name["third_party"]["observations"], 2)
        self.assertEqual(by_name["browser_only"]["response_urls"], [])
        self.assertEqual(by_name["PHPSESSID"]["response_urls"], ["https://example.com/start"])
        self.assertNotIn("secret", str(inventory))
        self.assertNotIn("private", str(inventory))

    def test_waf_detection_requires_first_party_protection_signal(self):
        def field(name, value, url="https://example.com/"):
            return {"response_url": url, "status_code": 200, "name": name, "value": value}

        cdn = detect_waf("https://example.com/", "https://example.com/", [
            field("x-akamai-transformed", "9 17007 0"),
            field("set-cookie", "AWSALB=secret; Path=/"),
            field("cf-mitigated", "challenge", "https://third-party.example/")])
        self.assertFalse(cdn["detected"])
        self.assertEqual(cdn["edge_provider"], "Akamai")
        self.assertIn("Front-End Optimization", cdn["edge_evidence"]["signal"])
        self.assertEqual(cdn["status"], "not_observed")

        cases = [
            ("cf-mitigated", "challenge", "Cloudflare"),
            ("set-cookie", "__cf_bm=secret; Path=/", "Cloudflare"),
            ("x-amzn-waf-action", "captcha", "AWS WAF"),
            ("set-cookie", "aws-waf-token=secret; Path=/", "AWS WAF"),
            ("x-sucuri-id", "11005", "Sucuri"),
            ("x-datadome", "protected", "DataDome"),
            ("set-cookie", "datadome=secret; Path=/", "DataDome"),
            ("set-cookie", "bm_sv=secret; Path=/", "Akamai Bot Manager"),
            ("set-cookie", "TS1234567890abcdef=secret; Path=/", "F5 Advanced WAF"),
        ]
        for name, value, provider in cases:
            with self.subTest(provider=provider):
                result = detect_waf("https://example.com/", "https://example.com/", [field(name, value)])
                self.assertTrue(result["detected"])
                self.assertEqual(result["provider"], provider)
                self.assertNotIn("secret", str(result["evidence"]))

    def test_waf_browser_cookies_and_block_pages_require_first_party_context(self):
        url = "https://example.com/"
        fields = [{"response_index": 0, "response_url": url, "status_code": 403,
                   "name": "X-Azure-Ref", "value": "opaque-request-id"}]
        body = {"response_index": 0, "response_url": url, "status_code": 403,
                "body": "<h1>The request is blocked.</h1> Reference: opaque-request-id"}
        result = detect_waf(url, url, fields, [body])
        self.assertEqual(result["provider"], "Azure Front Door WAF")
        self.assertEqual(result["edge_provider"], "Azure Front Door")
        self.assertNotIn("opaque-request-id", str(result["evidence"]))
        self.assertFalse(detect_waf(url, url, fields)["detected"])
        self.assertFalse(detect_waf(url, url, [], [body])["detected"])
        self.assertFalse(detect_waf(url, url, fields,
                                    [{**body, "body": "The request is blocked."}])["detected"])
        self.assertFalse(detect_waf(url, url, [{"response_index": 1, **{k: v for k, v in fields[0].items() if k != "response_index"}}], [body])["detected"])
        self.assertFalse(detect_waf(url, url, [], [{**body, "response_url": "https://other.example/"}])["detected"])
        self.assertFalse(detect_waf(url, url, [{"response_url": url, "name": "X-DataDome-protection",
                                             "value": "disabled"}])["detected"])
        browser = detect_waf(url, url, [], cookies=[
            {"name": "aws-waf-token", "domain": ".example.com"},
            {"name": "datadome", "domain": ".other.example"}])
        self.assertEqual(browser["provider"], "AWS WAF")
        self.assertEqual(len(browser["providers"]), 1)
        self.assertTrue(any("browser cookie" in item["signal"] for item in browser["evidence"]))

    def test_wendy_risk_score_uses_observed_evidence_and_is_capped(self):
        scan = {"status": "completed", "target": "https://example.com/", "final_url": "https://example.com/",
                "finished_at": "2026-11-19T15:00:00+00:00",
                "headers": {"Server": "example", "Content-Type": "text/html; charset=UTF-8"},
                "tls": {"tls_version": "TLSv1.1", "certificate": {"not_after": "Nov 18 15:00:00 2026 GMT"}}}
        findings = [
            {"cve_id": "CVE-1", "severity": "CRITICAL", "match_status": "package-version match"},
            {"cve_id": "CVE-1", "severity": "CRITICAL", "match_status": "package-version match"},
            {"cve_id": "CVE-2", "severity": None, "match_status": "potential header fingerprint match"},
        ]
        risk = score_scan(scan, findings)
        self.assertEqual(risk["version"], "wr4")
        self.assertEqual(risk["score"], 73)
        self.assertEqual(risk["level"], 3)
        self.assertEqual([section["points"] for section in risk["sections"]], [18, 0, 40, 0, 15])
        self.assertEqual(risk["sections"][3]["observed"], "Final page: HTTPS")
        self.assertEqual(risk["advisory_matches"], {"scored": 1, "potential": 1})
        self.assertTrue(any("If the final page uses HTTP" in rule for rule in risk["methodology"]))
        self.assertTrue(any("excluded" in note for note in risk["notes"]))
        self.assertEqual(score_scan({"status": "completed", "target": "http://example.com/"}, [])["score"], 20)
        redirected = score_scan({"status": "completed", "target": "http://example.com/",
                                 "final_url": "https://example.com/", "tls": {"tls_version": "TLSv1.3"}}, [])
        self.assertEqual(redirected["sections"][3]["points"], 0)
        self.assertEqual(redirected["sections"][3]["observed"], "Final page: HTTPS")
        self.assertIsNone(score_scan({"status": "running"}, []))
        scan["headers"] = {"Content-Type": "text/html", "Strict-Transport-Security": "max-age=31536000",
                           "Content-Security-Policy": "frame-ancestors 'self'",
                           "X-Content-Type-Options": "nosniff"}
        scan["tls"] = {"tls_version": "TLSv1.3", "certificate": {"not_after": "Nov 20 15:00:00 2026 GMT"}}
        self.assertEqual(score_scan(scan, [])["score"], 0)
        scan["headers"].pop("X-Frame-Options", None)
        scan["headers"]["Content-Security-Policy"] = "frame-ancestors *"
        self.assertEqual(score_scan(scan, [])["score"], 3)
        scan["headers"] = {"Content-Type": "application/json"}
        self.assertEqual(score_scan(scan, [])["score"], 7)

    def test_wendy_risk_score_distinguishes_untrusted_and_missing_evidence(self):
        scan = {"status": "completed", "target": "https://example.com/", "headers": {},
                "tls": {"certificate_trusted": False, "certificate_trust_reason": "hostname mismatch"},
                "lookup_errors": ["OSV lookup failed"]}
        risk = score_scan(scan, [{"vuln_id": "CVE-1", "severity": "CRITICAL",
                                  "match_status": "potential header fingerprint match"}])
        self.assertEqual(risk["score"], 20)
        self.assertEqual(risk["advisory_matches"], {"scored": 0, "potential": 1})
        self.assertEqual([section["points"] for section in risk["sections"]], [0, 0, 20, 0, 0])
        self.assertTrue(any("lookup" in note for note in risk["notes"]))
        self.assertTrue(any("headers were unavailable" in note for note in risk["notes"]))
        no_evidence = score_scan({"status": "completed", "target": "https://example.com/"}, [])
        self.assertEqual(no_evidence["score"], 0)
        self.assertEqual(no_evidence["label"], "No scored findings")
        self.assertTrue(any("TLS version" in note for note in no_evidence["notes"]))
        self.assertTrue(any("Certificate trust" in note for note in no_evidence["notes"]))

    def test_potential_advisories_are_counted_beside_score_without_inflating_it(self):
        findings = [{"vuln_id": f"CVE-2026-{index}", "severity": "CRITICAL",
                     "match_status": "potential header fingerprint match"} for index in range(90)]
        risk = score_scan({"status": "completed", "target": "https://example.com/"}, findings)
        self.assertEqual(risk["score"], 0)
        self.assertEqual(risk["advisory_matches"], {"scored": 0, "potential": 90})
        self.assertEqual(risk["sections"][0]["points"], 0)

    def test_nemesiis_platform_signal_adds_triage_points_once(self):
        finding = {"rule": "nemesiis-potential-exposure", "assessment": "potential_exposure",
                   "cve_id": "CVE-2026-142748", "patch_status": "unknown"}
        scan = {"status": "completed", "target": "https://example.test/",
                "dast": {"findings": [finding]}}
        risk = score_scan(scan, [])
        self.assertEqual(risk["score"], 10)
        self.assertEqual(risk["sections"][1]["points"], 10)
        self.assertIn("patch status unknown", risk["sections"][1]["details"][0])
        matched = [{"cve_id": "CVE-2026-142748", "severity": "CRITICAL",
                    "match_status": "package-version match"}]
        self.assertEqual(score_scan(scan, matched)["score"], 18)
        self.assertEqual(score_scan(scan, matched)["sections"][1]["points"], 0)

    def test_iis2bleed_platform_signal_scores_separately_without_double_counting(self):
        findings = [
            {"rule": "nemesiis-potential-exposure", "assessment": "potential_exposure"},
            {"rule": "iis2bleed-potential-exposure", "assessment": "potential_exposure"},
        ]
        scan = {"status": "completed", "target": "https://example.test/",
                "dast": {"findings": findings}}
        risk = score_scan(scan, [])
        self.assertEqual(risk["score"], 20)
        self.assertEqual(risk["sections"][1]["points"], 20)
        self.assertEqual(risk["sections"][1]["limit"], 20)
        self.assertEqual(len(risk["sections"][1]["details"]), 2)
        matched = [{"cve_id": "CVE-2026-145705", "severity": "HIGH",
                    "match_status": "package-version match"}]
        risk = score_scan(scan, matched)
        self.assertEqual(risk["sections"][0]["points"], 12)
        self.assertEqual(risk["sections"][1]["points"], 10)
        self.assertEqual(risk["score"], 22)

    def test_site_fingerprint_is_stable_for_unchanged_structure(self):
        first = '''<html><head><title> Example Site </title><meta name="generator" content="WordPress 6.4">
            <link rel="stylesheet" href="/assets/app.css?request=123">
            <script src="https://www.example.com/js/app.js?token=abc"></script></head>
            <body><main><article><p>Today is Monday</p></article></main></body></html>'''
        second = '''<html><head><script src="https://example.com/js/app.js?token=xyz"></script>
            <link rel="stylesheet" href="/assets/app.css?request=999">
            <meta name="generator" content="WordPress 6.4"><title>A Different Title</title></head>
            <body><main><article><p>Today  is   Monday</p></article></main></body></html>'''
        digest, features = compute_fingerprint(first, "https://example.com/")
        self.assertEqual((digest, features), compute_fingerprint(second, "http://www.example.com/"))
        self.assertTrue(digest.startswith("sg2:"))
        self.assertEqual(len(digest), 68)
        self.assertIn("import:script:self/js/app.js", features)
        self.assertIn("import:style:self/assets/app.css", features)
        self.assertTrue(any(feature.startswith("body-text-sha256:") for feature in features))
        self.assertFalse(any(feature.startswith("title:") for feature in features))
        changed = first.replace("/js/app.js", "/js/app-v2.js")
        self.assertNotEqual(digest, compute_fingerprint(changed, "https://example.com/")[0])
        changed_text = first.replace("Today is Monday", "Today is Tuesday")
        self.assertNotEqual(digest, compute_fingerprint(changed_text, "https://example.com/")[0])

    def test_target_normalization_and_rejections(self):
        self.assertEqual(normalize_target("Example.COM"), "https://example.com/")
        self.assertEqual(normalize_target("http://example.com/path"), "http://example.com/path")
        self.assertEqual(normalize_target("example.com:8080"), "https://example.com:8080/")
        self.assertEqual(normalize_target("https://example.com:8443/path"), "https://example.com:8443/path")
        for target in ("file:///etc/passwd", "localhost", "127.0.0.1", "http://example.com:0/",
                       "https://example.com:65536/", "https://user:pw@example.com"):
            with self.subTest(target=target), self.assertRaises(ValueError):
                normalize_target(target)

    def test_target_variants_cover_www_and_both_schemes(self):
        self.assertEqual(target_variants(normalize_target("example.com")), [
            "https://example.com/", "https://www.example.com/",
            "http://example.com/", "http://www.example.com/",
        ])
        self.assertEqual(target_variants(normalize_target("http://www.example.com/path")), [
            "http://www.example.com/path", "http://example.com/path",
            "https://www.example.com/path", "https://example.com/path",
        ])
        self.assertEqual(target_variants(normalize_target("https://8.8.8.8/")), [
            "https://8.8.8.8/", "http://8.8.8.8/",
        ])
        self.assertEqual(target_variants(normalize_target("https://8.8.8.8:8443/")), [
            "https://8.8.8.8:8443/", "http://8.8.8.8:8443/",
        ])

    def test_component_evidence(self):
        html = '<html><head><link rel="icon" href="/favicon.ico"><meta name="generator" content="WordPress 6.4"></head><body><script src="https://cdn.jsdelivr.net/npm/jquery@3.7.1/dist/jquery.min.js"></script></body></html>'
        inspector = PageInspector()
        inspector.feed(html)
        self.assertEqual(inspector.icons, ["/favicon.ico"])
        components = detect_components(html, {"server": "nginx/1.24.0"}, [])
        self.assertEqual({c["name"] for c in components}, {"jquery", "nginx", "WordPress"})
        self.assertIn("pkg:npm/jquery@3.7.1", [c["purl"] for c in components])

    def test_unversioned_headers_and_common_public_assets(self):
        html = ('<script src="https://ajax.googleapis.com/ajax/libs/jquery/1.8.2/jquery.min.js"></script>'
                '<script src="/static/js/libs/modernizr.js"></script>'
                '<link rel="stylesheet" href="/static/stylesheets/font-awesome.css">')
        components = detect_components(html, {"server": "nginx"}, [])
        self.assertEqual({(c["name"], c["version"]) for c in components},
                         {("jquery", "1.8.2"), ("modernizr", None),
                          ("font-awesome", None), ("nginx", None)})
        self.assertEqual(next(c for c in components if c["name"] == "jquery")["purl"],
                         "pkg:npm/jquery@1.8.2")
        self.assertEqual(detect_components("", {"server": "gws"}, [])[0]["name"], "Google Web Server")
        self.assertEqual(detect_components("", {"server": "cloudflare"}, [])[0]["name"], "Cloudflare")

    def test_wix_proxy_exposes_versioned_npm_packages(self):
        urls = ["https://static.parastorage.com/unpkg/react@18.3.1/umd/react.production.min.js",
                "https://static.parastorage.com/unpkg/lodash@4.18.1/lodash.min.js"]
        components = detect_components("", {}, urls)
        self.assertEqual({(item["name"], item["version"], item["purl"]) for item in components},
                         {("react", "18.3.1", "pkg:npm/react@18.3.1"),
                          ("lodash", "4.18.1", "pkg:npm/lodash@4.18.1")})
        spoofed = detect_components("", {},
                                    ["https://example.com/?asset=https://unpkg.com/react@18.3.1/index.js"])
        self.assertEqual(spoofed, [])

    def test_adobe_site_markers_from_captured_assets_and_headers(self):
        html = ('<script src="/etc.clientlibs/core/wcm/components/commons/datalayer/v2/clientlibs/core.js"></script>'
                '<script src="//assets.adobedtm.com/org/launch-123.min.js"></script>'
                '<script src="/.rum/@adobe/helix-rum-js@%5E2/dist/micro.js"></script>')
        components = detect_components(html, {"Akamai-Cache-Status": "Miss from child"}, [])
        self.assertEqual({c["name"] for c in components},
                         {"Adobe Experience Manager", "Adobe Launch", "@adobe/helix-rum-js", "Akamai"})
        self.assertTrue(all(c["version"] is None for c in components))
        self.assertEqual(detect_components('<script src="/assets/site.js"></script>', {}, []), [])

    def test_favicon_hashes(self):
        self.assertEqual(murmur3_32(b"foo"), -156908512)
        sha, shodan = favicon_hashes(b"foo")
        self.assertEqual(sha, hashlib.sha256(b"foo").hexdigest())
        self.assertEqual(shodan, 851989093)

    def test_tls_fingerprints(self):
        body = bytes.fromhex("0303") + bytes(32) + b"\x00" + bytes.fromhex("1301") + b"\x00" + bytes.fromhex("0006 002b 0002 0304")
        hello = b"\x02" + len(body).to_bytes(3, "big") + body
        result = fingerprints(hello, "h2")
        self.assertEqual(result["ja3s_raw"], "771,4865,43")
        self.assertEqual(result["ja4s_raw"], "t1301h2_1301_002b")
        self.assertEqual(result["ja4s"], "t1301h2_1301_" + hashlib.sha256(b"002b").hexdigest()[:12])

    def test_tls_certificate_trust_checks_chain_and_hostname(self):
        with tempfile.TemporaryDirectory() as directory:
            cert = Path(directory) / "cert.pem"
            key = Path(directory) / "key.pem"
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                            "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
                            "-keyout", str(key), "-out", str(cert)], check=True, capture_output=True)
            server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server_context.load_cert_chain(str(cert), str(key))
            try:
                listener_socket = socket.socket()
            except PermissionError:
                self.skipTest("Loopback sockets are unavailable in this sandbox")
            with listener_socket as listener:
                listener.bind(("127.0.0.1", 0))
                listener.listen(3)
                listener.settimeout(5)
                port = listener.getsockname()[1]
                def serve():
                    for _ in range(3):
                        try:
                            raw, _ = listener.accept()
                            with raw:
                                with server_context.wrap_socket(raw, server_side=True):
                                    pass
                        except (OSError, ssl.SSLError):
                            pass
                thread = threading.Thread(target=serve, daemon=True)
                thread.start()
                untrusted = _verify_certificate("localhost", "127.0.0.1", port)
                self.assertIs(untrusted["certificate_trusted"], False)
                self.assertTrue(untrusted["certificate_trust_reason"])
                default_context = ssl.create_default_context
                def trusted_context():
                    context = default_context()
                    context.load_verify_locations(cafile=str(cert))
                    return context
                with patch("wendy.tls_probe.ssl.create_default_context", side_effect=trusted_context):
                    trusted = _verify_certificate("localhost", "127.0.0.1", port)
                    wrong_host = _verify_certificate("other.example", "127.0.0.1", port)
                self.assertIs(trusted["certificate_trusted"], True)
                self.assertEqual(trusted["certificate"]["dns_sans"], ["localhost"])
                self.assertIs(wrong_host["certificate_trusted"], False)
                self.assertIn("hostname", wrong_host["certificate_trust_reason"].lower())
                thread.join(timeout=5)
                self.assertFalse(thread.is_alive())

    def test_tls_connection_failure_has_unknown_trust(self):
        with patch("wendy.tls_probe.connect_public", side_effect=UnsafeDestination("No public DNS answer")):
            result, chain = probe_tls("https://example.com/")
        self.assertIsNone(result["certificate_trusted"])
        self.assertEqual(result["status"], "unavailable")
        self.assertEqual(result["certificate_error"], "No public DNS answer")
        self.assertIsNone(chain)
        http_result, _ = probe_tls("http://example.com/")
        self.assertEqual(http_result["status"], "not applicable")

    def test_nvd_requires_vulnerable_product_match(self):
        cpe = "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"
        finding = {"configurations": [{"nodes": [{"cpeMatch": [
            {"vulnerable": False, "criteria": cpe}]}]}]}
        self.assertFalse(_direct_nvd_match(finding, cpe))
        finding["configurations"][0]["nodes"][0]["cpeMatch"][0]["vulnerable"] = True
        self.assertTrue(_direct_nvd_match(finding, cpe))

    def test_ip_intel_normalization(self):
        result = normalize_result("8.8.8.8", {"success": True, "country": "United States",
            "latitude": 37.3, "longitude": -121.9,
            "connection": {"asn": 15169, "org": "Google LLC", "isp": "Google LLC"}})
        self.assertEqual(result["asn"], "AS15169")
        self.assertEqual((result["latitude"], result["longitude"]), (37.3, -121.9))
        with self.assertRaises(ValueError):
            normalize_result("8.8.8.8", {"success": False, "message": "Reserved range"})
        with self.assertRaises(ValueError):
            normalize_result("8.8.8.8", {"success": True, "ip": "1.1.1.1"})

    def test_shodan_internetdb_normalization(self):
        payload = {"ip": "8.8.8.8", "ports": [53, 443], "hostnames": ["dns.google"],
                   "cpes": ["cpe:2.3:a:example:server:1.0:*:*:*:*:*:*:*"],
                   "tags": ["cloud"], "vulns": ["CVE-2026-1234"]}
        result = normalize_shodan_result("8.8.8.8", payload)
        self.assertEqual(result["ports"], [53, 443])
        self.assertEqual(result["vulns"], ["CVE-2026-1234"])
        for changed in ({**payload, "ip": "1.1.1.1"}, {**payload, "ports": [True]},
                        {**payload, "vulns": "CVE-2026-1234"}):
            with self.assertRaises(ValueError):
                normalize_shodan_result("8.8.8.8", changed)


class StorageTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.old_dir, self.old_db = storage.DATA_DIR, storage.DB_PATH
        storage.DATA_DIR = Path(self.tmp.name)
        storage.DB_PATH = storage.DATA_DIR / "scans.sqlite3"
        storage.init_db()

    def tearDown(self):
        storage.DATA_DIR, storage.DB_PATH = self.old_dir, self.old_db
        self.tmp.cleanup()

    def test_imperva_certificate_and_csp_are_reported_and_searchable(self):
        scan_id = storage.queue_scan("https://www.example.com/", "example.com")
        policy = "default-src 'self' https://assets.example.com/js; img-src *.images.example.com data:; report-uri /csp-report"
        storage.replace_response_headers(scan_id, [
            {"url": "https://www.example.com/", "status_code": 200, "resource_type": "document", "is_main": True,
             "headers": [{"name": "Content-Security-Policy", "value": policy}]},
            {"url": "https://www.example.com/asset.js", "status_code": 200, "resource_type": "script",
             "headers": [{"name": "Content-Security-Policy-Report-Only", "value": "script-src https://cdn.example.net"}]},
        ])
        storage.finish_scan(scan_id, final_url="https://www.example.com/", tls_json={
            "status": "observed", "certificate_trusted": True, "probe_host": "www.example.com",
            "certificate": {"subject": [[['commonName', 'imperva.com']]],
                            "dns_sans": ["www.example.com", "imperva.com"],
                            "ip_sans": ["8.8.8.8"], "uri_sans": ["https://example.com/identity"]}})
        report = storage.get_scan(scan_id)
        self.assertEqual(report["serving"]["findings"][0]["name"], "Imperva (Incapsula) Edge")
        self.assertIn("TLS certificate DNS SAN", [item["header"] for item in report["serving"]["findings"][0]["evidence"]])
        self.assertEqual(report["serving"]["cdn_findings"][0]["name"], "Imperva")
        self.assertEqual(len(report["content_security_policies"]), 2)
        self.assertEqual(report["content_security_policies"][0]["directives"][0]["url_values"],
                         ["https://assets.example.com/js"])
        self.assertEqual(report["tls"]["certificate"]["uri_sans"], ["https://example.com/identity"])
        for query in ("serving:Imperva", "cdn:Imperva", "cert:imperva.com",
                      "csp:assets.example.com", "domain:assets.example.com", "url:assets.example.com/js",
                      "url:www.example.com/csp-report"):
            with self.subTest(query=query):
                self.assertEqual(storage.list_scans(query)[0]["id"], scan_id)
        with storage.connect() as conn:
            conn.execute("UPDATE scans SET serving_json=json_set(serving_json, '$.version', 'serving2') WHERE id=?", (scan_id,))
        storage.init_db()
        self.assertEqual(storage.get_scan(scan_id)["serving"]["version"], "serving4")
        self.assertEqual(storage.list_scans("serving:Imperva")[0]["id"], scan_id)

    def test_archived_image_exif_is_backfilled_displayed_and_searchable(self):
        scan_id = storage.queue_scan("https://example.com/", "example.com")
        metadata = Image.Exif()
        metadata[271] = "Example Camera"
        metadata[272] = "Model 7"
        original = io.BytesIO()
        Image.new("RGB", (80, 60), "#417e8c").save(original, format="JPEG", exif=metadata)
        artifact = storage.DATA_DIR / "artifacts" / scan_id / "responses" / "image" / "00000.body.gz"
        artifact.parent.mkdir(parents=True, exist_ok=True)
        with gzip.open(artifact, "wb") as handle:
            handle.write(original.getvalue())
        response = {"url": "https://example.com/photo.jpg", "status_code": 200,
                    "resource_type": "image", "is_main": False,
                    "headers": [{"name": "Content-Type", "value": "image/jpeg"}],
                    "body_sha1": hashlib.sha1(original.getvalue()).hexdigest(),
                    "body_size": len(original.getvalue()), "body_path": str(artifact)}
        with storage.connect() as conn:
            storage._insert_response_headers(conn, scan_id, [response])
        item = storage.get_response_summaries(scan_id)[0]
        self.assertEqual(item["exif"]["Make"], "Example Camera")
        self.assertEqual(item["exif"]["Model"], "Model 7")
        with storage.connect() as conn:
            self.assertIsNotNone(conn.execute("SELECT exif_json FROM http_responses WHERE scan_id=?", (scan_id,)).fetchone()[0])
        self.assertEqual(storage.list_scans("file:Example Camera")[0]["id"], scan_id)

    def test_dns_provider_data_remains_without_derived_protection_reporting(self):
        scan_id = storage.queue_scan("https://example.com/", "example.com")
        storage.finish_scan(scan_id, final_url="https://example.com/")
        storage.queue_dns_enrichment(scan_id, {"example.com"})
        storage.finish_dns_enrichment(scan_id, "example.com", {"queried_at": storage.now(),
            "records": {"A": [{"value": "23.36.217.55", "ttl": 60, "priority": None,
                                "service": None, "providers": []}], "TXT": [], "MX": []}, "errors": {}})
        storage.finish_ip_enrichment(scan_id, "23.36.217.55", {
            "ip": "23.36.217.55", "asn": "AS20940", "org": "Akamai International, BV", "isp": "Akamai"})
        report = storage.get_scan(scan_id)
        self.assertNotIn("waf_detected", report)
        self.assertNotIn("waf_dns_coverage", report)
        self.assertEqual(report["dns_records"][0]["records"]["A"][0]["value"], "23.36.217.55")
        self.assertEqual(report["ip_intel"][0]["asn"], "AS20940")
        self.assertEqual([item["id"] for item in storage.list_scans("dns:23.36.217.55")], [scan_id])
        storage.delete_scan(scan_id)
        self.assertEqual(storage.list_scans("dns:23.36.217.55"), [])

    def test_dns_snapshots_search_queue_and_archive_backfill(self):
        scan_id = storage.queue_scan("https://example.com/", "example.com")
        storage.finish_scan(scan_id, final_url="https://www.example.com/",
                            connections=[{"host": "cdn.example.net", "ip": "8.8.8.8", "port": 443}])
        storage.replace_response_headers(scan_id, [{"url": "https://assets.example.net/app.js",
            "status_code": 200, "resource_type": "script", "headers": []}])
        storage.init_db()
        domains = {item["domain"] for item in storage.get_dns_enrichment(scan_id)}
        self.assertEqual(domains, {"example.com", "www.example.com", "cdn.example.net", "assets.example.net"})
        storage.queue_dns_enrichment(scan_id, {"8.8.8.8", "localhost", "bad..example.com", "EXAMPLE.COM."})
        self.assertEqual({item["domain"] for item in storage.get_dns_enrichment(scan_id)}, domains)
        job = storage.take_next_dns_enrichment()
        self.assertIn(job["domain"], domains)
        data = {"queried_at": storage.now(), "records": {"A": [{"value": "8.8.4.4", "priority": None,
                 "ttl": 120, "service": None, "providers": []}],
                 "TXT": [{"value": "v=spf1 include:_spf.google.com -all", "priority": None,
                 "ttl": 120, **classify_record("TXT", "v=spf1 include:_spf.google.com -all")}],
                 "MX": [{"value": "smtp.google.com", "priority": 10, "ttl": 120,
                 **classify_record("MX", "smtp.google.com")}]}, "errors": {}}
        storage.finish_dns_enrichment(scan_id, job["domain"], data)
        self.assertEqual({item["domain"]: item for item in storage.get_scan(scan_id)["dns_records"]}[job["domain"]]["status"], "completed")
        self.assertEqual(len(storage.list_scans("dns:smtp.google.com")), 1)
        self.assertEqual(len(storage.list_scans("dns:Google Workspace")), 1)
        self.assertEqual(len(storage.list_scans("ip:8.8.4.4")), 1)
        with storage.connect() as conn:
            self.assertEqual(conn.execute("SELECT status FROM scan_ip_enrichment WHERE scan_id=? AND ip='8.8.4.4'", (scan_id,)).fetchone()[0], "queued")
        failed_domain = (domains - {job["domain"]}).pop()
        storage.fail_dns_enrichment(scan_id, failed_domain, "transient failure")
        self.assertEqual(storage.retry_dns_enrichment(scan_id), 1)
        self.assertEqual({item["domain"]: item for item in storage.get_dns_enrichment(scan_id)}[failed_domain]["status"], "queued")
        storage.delete_scan(scan_id)
        self.assertEqual(storage.list_scans("dns:smtp.google.com"), [])

    def test_delete_scan_removes_evidence_and_rejects_running_scan(self):
        scan_id = storage.queue_scan("https://example.com/", "example.com")
        artifact_dir = storage.DATA_DIR / "artifacts" / scan_id
        artifact_dir.mkdir(parents=True)
        (artifact_dir / "raw.html").write_text("saved content")
        storage.update_scan(scan_id, raw_html_path=str(artifact_dir / "raw.html"))
        storage.replace_findings(scan_id, [{"name": "jquery", "source": "asset",
            "evidence": "https://example.com/jquery.js", "confidence": "high"}], [])
        storage.replace_response_headers(scan_id, [{"url": "https://example.com/", "status_code": 200,
            "resource_type": "document", "headers": [{"name": "X-Scan-Token", "value": "private-value"}]}])
        storage.set_urlscan_cache(scan_id, "search|primary|", {"result": "cached-lookup"})
        storage.queue_ip_enrichment(scan_id, {"8.8.8.8"})
        self.assertTrue(storage.list_scans("component:jquery"))
        self.assertTrue(storage.delete_scan(scan_id))
        self.assertFalse(artifact_dir.exists())
        self.assertIsNone(storage.get_scan(scan_id))
        self.assertEqual(storage.count_scans(), 0)
        for query in ("component:jquery", "header:private-value", "urlscan:cached-lookup"):
            self.assertEqual(storage.list_scans(query), [])
        with storage.connect() as conn:
            for table in ("components", "http_responses", "response_headers", "search_docs",
                          "urlscan_cache", "scan_ip_enrichment", "scan_shodan_enrichment", "scan_fts", "urlscan_fts",
                          "response_header_fts", "ip_enrichment_fts"):
                self.assertEqual(conn.execute(f"SELECT COUNT(*) FROM {table} WHERE scan_id=?",
                                              (scan_id,)).fetchone()[0], 0, table)
        self.assertFalse(storage.delete_scan(scan_id))

        running_id = storage.queue_scan("https://example.org/", "example.org")
        self.assertEqual(storage.take_next_scan()["id"], running_id)
        with self.assertRaisesRegex(ValueError, "running scan"):
            storage.delete_scan(running_id)
        self.assertIsNotNone(storage.get_scan(running_id))

    def test_bulk_delete_is_atomic_and_removes_artifacts(self):
        first = storage.queue_scan("https://first.example/", "first.example")
        second = storage.queue_scan("https://second.example/", "second.example")
        for scan_id in (first, second):
            artifact = storage.DATA_DIR / "artifacts" / scan_id
            artifact.mkdir(parents=True)
            (artifact / "saved.txt").write_text("archived")
        storage.finish_scan(first)
        self.assertEqual(storage.take_next_scan()["id"], second)
        with self.assertRaises(storage.ScanRunningError):
            storage.delete_scans([first, second])
        self.assertIsNotNone(storage.get_scan(first))
        self.assertIsNotNone(storage.get_scan(second))
        storage.finish_scan(second)
        with self.assertRaises(LookupError):
            storage.delete_scans([first, "00000000-0000-0000-0000-000000000000"])
        self.assertEqual(storage.count_scans(), 2)
        self.assertEqual(storage.delete_scans([first, first, second]), [first, second])
        self.assertEqual(storage.count_scans(), 0)
        for scan_id in (first, second):
            self.assertFalse((storage.DATA_DIR / "artifacts" / scan_id).exists())

    def test_site_fingerprint_backfill_search_and_archive_snapshot(self):
        scan_id = storage.queue_scan("https://example.com/", "example.com")
        dom = "<html><head><title>Example</title><script src='/app.js'></script></head><body><main></main></body></html>"
        raw_path = storage.DATA_DIR / "raw.html.gz"
        with gzip.open(raw_path, "wb") as handle:
            handle.write(dom.encode())
        storage.finish_scan(scan_id, raw_html_path=str(raw_path), final_url="https://example.com/")
        digest, features = compute_fingerprint(dom, "https://example.com/")
        self.assertEqual(storage.backfill_site_fingerprints(), 1)
        scan = storage.get_scan(scan_id)
        self.assertEqual(scan["site_fingerprint"], digest)
        self.assertEqual(scan["fingerprint_features"], features)
        self.assertEqual(storage.list_scans("fingerprint:" + digest)[0]["id"], scan_id)
        self.assertEqual(storage.list_scans("fingerprint:" + digest[4:])[0]["id"], scan_id)
        self.assertEqual(storage.list_scans("fingerprint:" + digest.upper())[0]["id"], scan_id)
        self.assertEqual(storage.list_scans()[0]["site_fingerprint"], digest)
        with storage.connect() as conn:
            conn.execute("UPDATE scans SET site_fingerprint=?, fingerprint_features=? WHERE id=?",
                         ("sg1:" + digest[4:], '["title:Old title"]', scan_id))
        self.assertEqual(storage.list_scans("fingerprint:" + digest[4:])[0]["id"], scan_id)
        self.assertEqual(storage.backfill_site_fingerprints(), 1)
        self.assertEqual(storage.get_scan(scan_id)["site_fingerprint"], digest)
        self.assertEqual(storage.list_scans("fingerprint:sg1:" + digest[4:]), [])
        self.assertEqual(scan["risk"]["score"], 0)
        self.assertEqual(storage.list_scans()[0]["risk_score"], 0)
        sbom = cyclonedx(scan)
        self.assertIn({"name": "wendy:site-fingerprint", "value": digest}, sbom["metadata"]["properties"])
        self.assertIn({"name": "wendy:risk-score", "value": "0"}, sbom["metadata"]["properties"])
        rescan_id = storage.queue_scan("https://www.example.com/", "www.example.com")
        rescan_path = storage.DATA_DIR / "rescan.html.gz"
        with gzip.open(rescan_path, "wb") as handle:
            handle.write(dom.replace("/app.js", "/app.js?cache=456").replace("<title>Example</title>", "<title>New title</title>").encode())
        storage.finish_scan(rescan_id, raw_html_path=str(rescan_path), final_url="https://www.example.com/")
        self.assertEqual(storage.backfill_site_fingerprints(), 1)
        self.assertEqual(storage.get_scan(rescan_id)["site_fingerprint"], digest)
        self.assertEqual({item["id"] for item in storage.list_scans("fingerprint:" + digest)}, {scan_id, rescan_id})

    def test_serving_signals_in_report_and_search(self):
        scan_id = storage.queue_scan("https://example.com/", "example.com")
        storage.replace_response_headers(scan_id, [
            {"url": "https://example.com/", "status_code": 200, "resource_type": "document", "is_main": True,
             "headers": [{"name": "akamai-cache-status", "value": "Hit from child"},
                         {"name": "x-vhost", "value": "prod-publish"}]},
            {"url": "https://example.com/etc.clientlibs/site/app.js", "status_code": 200,
             "resource_type": "script", "headers": [{"name": "content-type", "value": "text/javascript"}]},
        ])
        storage.finish_scan(scan_id, final_url="https://example.com/")
        report = storage.get_scan(scan_id)
        self.assertEqual([item["name"] for item in report["serving"]["findings"]],
                         ["Akamai Edge Delivery", "Adobe Experience Manager / Dispatcher"])
        self.assertEqual([item["name"] for item in storage.list_scans()[0]["serving_vendors"]],
                         ["Akamai Edge Delivery", "Adobe Experience Manager / Dispatcher"])
        self.assertEqual(storage.list_scans("serving:Adobe Experience Manager")[0]["id"], scan_id)
        self.assertEqual(storage.list_scans("serving:Akamai Edge Delivery")[0]["id"], scan_id)
        with storage.connect() as conn:
            conn.execute("UPDATE scans SET serving_json='{}' WHERE id=?", (scan_id,))
        storage.init_db()
        self.assertEqual(storage.list_scans()[0]["serving_vendors"][0]["name"], "Akamai Edge Delivery")
        storage.replace_response_headers(scan_id, [])
        self.assertEqual(storage.list_scans("serving:Akamai Edge Delivery"), [])
        self.assertEqual(storage.list_scans()[0]["serving_vendors"], [])

    def test_protection_classification_is_not_reported_or_exported(self):
        scan_id = storage.queue_scan("https://example.com/", "example.com")
        storage.replace_response_headers(scan_id, [{"url": "https://example.com/", "status_code": 202,
            "resource_type": "document", "is_main": True,
            "headers": [{"name": "x-amzn-waf-action", "value": "challenge"}]}])
        storage.finish_scan(scan_id, final_url="https://example.com/",
                            headers={"x-amzn-waf-action": "challenge"})
        self.assertEqual(storage.backfill_waf_detection(), 1)
        self.assertEqual(storage.backfill_waf_detection(), 0)
        scan = storage.get_scan(scan_id)
        with storage.connect() as conn:
            self.assertTrue(json.loads(conn.execute("SELECT waf_json FROM scans WHERE id=?", (scan_id,)).fetchone()[0])["detected"])
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM search_docs WHERE pivot IN ('waf', 'edge')").fetchone()[0], 0)
        self.assertFalse(any("waf" in key for key in scan))
        self.assertFalse(any("waf" in key for key in storage.list_scans()[0]))
        self.assertFalse(any("waf" in item["name"] for item in cyclonedx(scan)["metadata"]["properties"]))
        self.assertEqual(storage.list_scans("header:x-amzn-waf-action")[0]["id"], scan_id)
        edge_id = storage.queue_scan("https://edge.example/", "edge.example")
        storage.replace_response_headers(edge_id, [{"url": "https://edge.example/", "status_code": 200,
            "resource_type": "document", "is_main": True,
            "headers": [{"name": "x-akamai-transformed", "value": "9 17007 0"}]}])
        storage.finish_scan(edge_id, final_url="https://edge.example/")
        self.assertEqual(storage.backfill_waf_detection(), 1)
        self.assertNotIn("waf_detected", storage.get_scan(edge_id))
        self.assertEqual(storage.list_scans("serving:Akamai Edge Delivery")[0]["id"], edge_id)

    def test_waf_backfill_reads_archived_block_page(self):
        scan_id = storage.queue_scan("https://blocked.example/", "blocked.example")
        body_path = storage.DATA_DIR / "blocked.html.gz"
        with gzip.open(body_path, "wb") as handle:
            handle.write(b"<html><body>The request is blocked. Reference: opaque-reference-123</body></html>")
        storage.replace_response_headers(scan_id, [{"url": "https://blocked.example/",
            "status_code": 403, "resource_type": "document", "is_main": True,
            "body_path": str(body_path), "headers": [{"name": "X-Azure-Ref", "value": "opaque-reference-123"}]}])
        storage.finish_scan(scan_id, final_url="https://blocked.example/")
        self.assertEqual(storage.backfill_waf_detection(), 1)
        self.assertNotIn("waf_provider", storage.get_scan(scan_id))
        self.assertEqual(storage.list_scans("serving:Azure Front Door")[0]["id"], scan_id)

    def test_waf_backfill_reads_legacy_raw_html(self):
        scan_id = storage.queue_scan("https://legacy.example/", "legacy.example")
        raw_path = storage.DATA_DIR / "legacy.html.gz"
        with gzip.open(raw_path, "wb") as handle:
            handle.write(b"<html><body>The request is blocked. Reference: opaque-reference</body></html>")
        storage.finish_scan(scan_id, final_url="https://legacy.example/", status_code=403,
                            headers={"X-Azure-Ref": "opaque-reference"}, raw_html_path=str(raw_path))
        self.assertEqual(storage.backfill_waf_detection(), 1)
        self.assertNotIn("waf_provider", storage.get_scan(scan_id))

    def test_hosting_cookie_backfill_report_search_and_sbom(self):
        scan_id = storage.queue_scan("https://example.com/", "example.com")
        storage.replace_response_headers(scan_id, [{"url": "https://example.com/",
            "status_code": 200, "resource_type": "document", "is_main": True,
            "headers": [{"name": "Set-Cookie", "value": "AWSALB=secret; Path=/; Secure"},
                        {"name": "Set-Cookie", "value": "PHPSESSID=private; HttpOnly"}]}])
        storage.finish_scan(scan_id, final_url="https://example.com/")
        self.assertEqual(storage.backfill_hosting_detection(), 1)
        self.assertEqual(storage.backfill_hosting_detection(), 0)
        scan = storage.get_scan(scan_id)
        self.assertEqual(scan["hosting_provider"], "Amazon Web Services")
        self.assertEqual(scan["hosting"]["service"], "Application Load Balancer")
        self.assertEqual({item["name"] for item in scan["hosting"]["cookies"]}, {"AWSALB", "PHPSESSID"})
        self.assertEqual([item["name"] for item in scan["hosting"]["applications"]], ["PHP"])
        self.assertEqual([(item["name"], item["source"], item["version"]) for item in scan["components"]],
                         [("PHP", "cookie", None)])
        self.assertNotIn("secret", str(scan["hosting"]))
        self.assertNotIn("private", str(scan["hosting"]))
        self.assertEqual(storage.list_scans()[0]["hosting_provider"], "Amazon Web Services")
        self.assertEqual(storage.list_scans("hosting:Amazon Web Services")[0]["id"], scan_id)
        self.assertEqual(storage.list_scans("cookie:AWSALB")[0]["id"], scan_id)
        self.assertEqual(storage.list_scans("cookie:PHPSESSID")[0]["id"], scan_id)
        self.assertEqual(storage.list_scans("component:PHP")[0]["id"], scan_id)
        self.assertEqual(storage.list_scans("waf:AWS WAF"), [])
        sbom = cyclonedx(scan)
        self.assertIn({"name": "wendy:hosting-signal-provider", "value": "Amazon Web Services"},
                      sbom["metadata"]["properties"])
        self.assertTrue(any(item["name"] == "PHP" and "version" not in item for item in sbom["components"]))

    def test_cookie_backfill_preserves_browser_only_php_signal(self):
        scan_id = storage.queue_scan("https://example.com/", "example.com")
        storage.finish_scan(scan_id, final_url="https://example.com/")
        storage.update_scan(scan_id, hosting_json={"version": "hosting1", "provider": None,
            "service": None, "providers": [], "cookies": [{"name": "PHPSESSID",
            "domain": "example.com", "path": "/", "sources": ["browser"],
            "secure": False, "http_only": True, "same_site": "Lax",
            "response_url": "https://example.com/", "status_code": None,
            "observations": 1}]})
        self.assertEqual(storage.backfill_hosting_detection(), 1)
        report = storage.get_scan(scan_id)
        self.assertEqual(report["hosting"]["applications"][0]["confidence"], "low")
        self.assertEqual(report["hosting"]["cookies"][0]["sources"], ["browser"])
        self.assertEqual([item["name"] for item in report["components"]], ["PHP"])
        self.assertEqual(storage.backfill_hosting_detection(), 0)
        self.assertEqual(len(storage.get_scan(scan_id)["components"]), 1)

    def test_archived_cookie_inventory_is_backfilled_and_searchable(self):
        scan_id = storage.queue_scan("https://example.com/", "example.com")
        storage.replace_response_headers(scan_id, [{"url": "https://example.com/",
            "status_code": 200, "resource_type": "document", "is_main": True,
            "headers": [{"name": "Set-Cookie", "value": "main=private; HttpOnly"}]},
            {"url": "https://cdn.other.test/image.png", "status_code": 200,
             "resource_type": "image", "is_main": False,
             "headers": [{"name": "Set-Cookie", "value": "edge=secret; Domain=.other.test; Secure"}]}])
        storage.finish_scan(scan_id, final_url="https://example.com/")
        self.assertEqual(storage.backfill_cookie_inventory(), 1)
        self.assertEqual(storage.backfill_cookie_inventory(), 0)
        inventory = storage.get_scan(scan_id)["cookies"]
        self.assertEqual({item["name"] for item in inventory["cookies"]}, {"main", "edge"})
        self.assertEqual(inventory["coverage"], "archived-response")
        self.assertEqual(storage.list_scans("cookie:edge")[0]["id"], scan_id)
        self.assertNotIn("private", str(inventory))
        self.assertNotIn("secret", str(inventory))

    def test_shodan_enrichment_queue_cache_search_and_snapshot(self):
        scan_id = storage.queue_scan("https://example.com/", "example.com")
        storage.queue_ip_enrichment(scan_id, {"8.8.8.8", "127.0.0.1"})
        initial = {item["ip"]: item for item in storage.get_shodan_enrichment(scan_id)}
        self.assertEqual(initial["127.0.0.1"]["status"], "unsupported")
        self.assertEqual(initial["8.8.8.8"]["status"], "queued")
        self.assertEqual(storage.take_next_shodan_enrichment()["ip"], "8.8.8.8")
        self.assertIsNone(storage.take_next_shodan_enrichment())
        data = normalize_shodan_result("8.8.8.8", {"ip": "8.8.8.8", "ports": [53, 443],
            "hostnames": ["dns.google"], "cpes": ["cpe:2.3:a:example:server:1.0:*:*:*:*:*:*:*"],
            "tags": ["cloud"], "vulns": ["CVE-2026-1234"]})
        storage.finish_shodan_enrichment(scan_id, "8.8.8.8", data)
        self.assertEqual(storage.get_cached_shodan_enrichment("8.8.8.8")["data"], data)
        self.assertEqual(storage.get_scan(scan_id)["shodan_intel"][1]["vulns"], ["CVE-2026-1234"])
        for query in ("shodan:443", "shodan:dns.google", "cve:CVE-2026-1234",
                      "component:cpe:2.3:a:example:server:1.0"):
            self.assertEqual(storage.list_scans(query)[0]["id"], scan_id, query)
        storage.fail_shodan_enrichment(scan_id, "8.8.8.8", "temporary failure")
        self.assertEqual(storage.retry_shodan_enrichment(scan_id), 1)
        self.assertEqual(storage.get_shodan_enrichment(scan_id)[1]["status"], "queued")
        storage.finish_shodan_enrichment(scan_id, "8.8.8.8", None)
        self.assertEqual(storage.get_shodan_enrichment(scan_id)[1]["status"], "not_found")
        self.assertEqual(storage.get_cached_shodan_enrichment("8.8.8.8")["status"], "not_found")

    def test_persistent_queue_search_archive_data_and_sbom(self):
        scan_id = storage.queue_scan("https://example.com/", "example.com")
        taken = storage.take_next_scan()
        self.assertEqual(taken["id"], scan_id)
        self.assertEqual(storage.take_next_scan(), None)
        storage.replace_findings(scan_id, [{"name": "jquery", "version": "3.7.1", "ecosystem": "npm",
            "purl": "pkg:npm/jquery@3.7.1", "source": "asset", "evidence": "https://example.com/jquery.js", "confidence": "high"}], [])
        storage.finish_scan(scan_id, dom_text="a searchable widget", favicon_sha256="abc123", favicon_shodan=-42,
                            tls_json={"ja3s": "deadbeef"}, lookup_errors=["OSV unavailable"])
        storage.update_scan(scan_id, target_attempts=[
            {"url": "https://example.com/", "status_code": 404, "outcome": "http_error"},
            {"url": "https://www.example.com/", "status_code": 200, "outcome": "selected"},
        ])
        scan = storage.get_scan(scan_id)
        self.assertEqual(len(scan["target_attempts"]), 2)
        self.assertEqual(storage.list_scans()[0]["response_codes"], [404, 200])
        self.assertEqual(scan["tls"]["ja3s"], "deadbeef")
        self.assertEqual(scan["lookup_errors"], ["OSV unavailable"])
        for query in ("widget", "jquery", "abc123", "-42", "deadbeef"):
            with self.subTest(query=query):
                self.assertEqual(storage.list_scans(query)[0]["id"], scan_id)
        storage.set_urlscan_cache(scan_id, "search|primary|", {"results": [{"page": {"title": "Archived portal"}}]})
        self.assertEqual(storage.list_scans("Archived")[0]["id"], scan_id)
        self.assertEqual(len(storage.all_urlscan_cache(scan_id)), 1)
        bom = cyclonedx(scan)
        self.assertEqual(bom["components"][0]["purl"], "pkg:npm/jquery@3.7.1")
        self.assertEqual(bom["compositions"][0]["aggregate"], "incomplete")
        storage.init_db()
        self.assertEqual(storage.get_scan(scan_id)["status"], "completed")

    def test_response_header_fields_duplicates_index_and_legacy_backfill(self):
        scan_id = storage.queue_scan("https://example.com/", "example.com")
        storage.replace_response_headers(scan_id, [{
            "url": "https://example.com/", "status_code": 200,
            "resource_type": "document", "is_main": True,
            "headers": [{"name": "Set-Cookie", "value": "session=abc123"},
                        {"name": "Set-Cookie", "value": "theme=dark"},
                        {"name": "X-Trace-Id", "value": "unique-trace-789"}],
        }, {
            "url": "https://cdn.example.com/app.js", "status_code": 200,
            "resource_type": "script", "is_main": False,
            "headers": [{"name": "Cache-Control", "value": "max-age=86400"}],
        }])
        self.assertEqual(storage.get_response_headers(scan_id)["total"], 4)
        self.assertEqual([(r["resource_type"], r["header_count"]) for r in storage.get_scan(scan_id)["responses"]],
                         [("document", 3), ("script", 1)])
        self.assertEqual(storage.get_response_headers(scan_id, "Set-Cookie")["total"], 2)
        self.assertEqual(storage.get_response_headers(scan_id, "cdn.example.com")["total"], 1)
        self.assertEqual(storage.get_response_headers(scan_id, "trace-789")["total"], 1)
        self.assertEqual(storage.get_response_headers(scan_id, "Set-Cookie", response_index=0)["total"], 2)
        self.assertEqual(storage.get_response_headers(scan_id, "Set-Cookie", response_index=1)["total"], 0)
        self.assertEqual(storage.get_response_headers(scan_id, limit=2, offset=2)["items"][0]["name"], "X-Trace-Id")
        for query in ("Set-Cookie", "trace-789", "max-age=86400"):
            with self.subTest(query=query):
                self.assertEqual(storage.list_scans(query)[0]["id"], scan_id)
        self.assertEqual(len(storage.all_response_headers(scan_id)), 4)
        storage.replace_response_headers(scan_id, [{
            "url": "https://example.com/", "status_code": 200,
            "resource_type": "document", "is_main": True,
            "headers": [{"name": "Server", "value": "nginx"}],
        }])
        self.assertEqual(storage.get_response_headers(scan_id)["total"], 1)
        self.assertEqual(storage.list_scans("trace-789"), [])

        old_id = storage.queue_scan("https://old.example.com/", "old.example.com")
        storage.finish_scan(old_id, final_url="https://old.example.com/", status_code=200,
                            headers={"Server": "Apache", "Set-Cookie": "one=1\ntwo=2"})
        storage.init_db()
        legacy = storage.get_response_headers(old_id)["items"]
        self.assertEqual(len(legacy), 3)
        self.assertTrue(all(item["capture_mode"] == "legacy-main" for item in legacy))
        storage.init_db()
        self.assertEqual(storage.get_response_headers(old_id)["total"], 3)

    def test_http_file_hash_timing_groups_search_and_old_main_backfill(self):
        self.assertEqual(storage.response_filename("https://example.com/data", "attachment; filename*=UTF-8''report%20one.json", 4),
                         ("report one.json", "Content-Disposition"))
        self.assertEqual(storage.response_filename("https://example.com/assets/my%20file.js", None, 5),
                         ("my file.js", "URL path"))
        self.assertEqual(storage.response_filename("https://example.com/", None, 6),
                         ("response-00006.bin", "Generated"))
        scan_id = storage.queue_scan("https://example.com/", "example.com")
        image = b"\x89PNG\r\n\x1a\nimage bytes"
        script = b"console.log('test')"
        image_sha1 = hashlib.sha1(image).hexdigest()
        script_sha1 = hashlib.sha1(script).hexdigest()
        body_dir = storage.DATA_DIR / "artifacts" / scan_id / "responses" / "image"
        body_dir.mkdir(parents=True)
        image_path = body_dir / "00000.body.gz"
        with gzip.open(image_path, "wb") as handle:
            handle.write(image)
        storage.replace_response_headers(scan_id, [
            {"url": "https://example.com/logo.bin", "status_code": 200, "resource_type": "other",
             "is_main": False, "headers": [{"name": "Content-Type", "value": "image/png; charset=binary"},
                                           {"name": "Content-Disposition", "value": "inline; filename=logo.png"}],
             "body_sha1": image_sha1, "body_size": len(image), "body_path": str(image_path),
             "duration_ms": 123.4},
            {"url": "https://example.com/app.js", "status_code": 200, "resource_type": "script",
             "is_main": False, "headers": [], "body_sha1": script_sha1, "body_size": len(script),
             "duration_ms": 55.2},
            {"url": "https://example.com/data", "status_code": 200, "resource_type": "fetch",
             "is_main": False, "headers": [{"name": "Content-Type", "value": "application/json"}],
             "body_sha1": hashlib.sha1(b"{}").hexdigest(), "body_size": 2, "duration_ms": 8.0},
            {"url": "https://example.com/typeface.woff2", "status_code": 200, "resource_type": "other",
             "is_main": False, "headers": [], "body_sha1": hashlib.sha1(b"font").hexdigest(),
             "body_size": 4, "duration_ms": 20.0},
        ])
        responses = storage.get_scan(scan_id)["responses"]
        self.assertEqual([item["file_group"] for item in responses], ["image", "script", "data", "font"])
        self.assertEqual(responses[1]["header_count"], 0)
        self.assertEqual(responses[0]["body_size"], len(image))
        self.assertEqual(responses[0]["filename"], "logo.png")
        self.assertEqual(responses[0]["filename_source"], "Content-Disposition")
        self.assertEqual(responses[0]["file_type"], "image/png")
        self.assertEqual(responses[1]["filename"], "app.js")
        self.assertIn(responses[1]["file_type"], ("text/javascript", "application/javascript"))
        self.assertEqual(responses[1]["type_source"], "filename")
        self.assertTrue(responses[0]["body_available"])
        self.assertFalse(responses[1]["body_available"])
        self.assertEqual(storage.get_response_body(scan_id, 0)["body_path"], str(image_path))
        self.assertEqual(storage.get_response_body(scan_id, 0)["filename"], "logo.png")
        self.assertEqual(responses[0]["duration_ms"], 123.4)
        self.assertEqual(storage.list_scans("file:logo.png")[0]["id"], scan_id)
        self.assertEqual(storage.list_scans("file:image/png")[0]["id"], scan_id)
        self.assertEqual(storage.list_scans("sha1:" + image_sha1)[0]["id"], scan_id)
        self.assertEqual(storage.list_scans(script_sha1)[0]["id"], scan_id)
        self.assertEqual(storage.list_scans("response:123.4")[0]["id"], scan_id)
        storage.replace_response_headers(scan_id, [])
        self.assertEqual(storage.list_scans("sha1:" + image_sha1), [])

        old_id = storage.queue_scan("https://old.example.com/", "old.example.com")
        raw = b"<html>archived main body</html>"
        raw_path = storage.DATA_DIR / "artifacts" / old_id / "raw.html.gz"
        raw_path.parent.mkdir(parents=True)
        with gzip.open(raw_path, "wb") as handle:
            handle.write(raw)
        storage.replace_response_headers(old_id, [{"url": "https://old.example.com/",
            "status_code": 200, "resource_type": "document", "is_main": True,
            "headers": [{"name": "Content-Type", "value": "text/html"}]}])
        storage.finish_scan(old_id, final_url="https://old.example.com/", raw_html_path=str(raw_path))
        storage.init_db()
        old_response = storage.get_scan(old_id)["responses"][0]
        self.assertEqual(old_response["body_sha1"], hashlib.sha1(raw).hexdigest())
        self.assertTrue(old_response["body_available"])
        self.assertIsNone(old_response["duration_ms"])

    def test_saved_empty_response_overrides_image_header_and_is_searchable(self):
        scan_id = storage.queue_scan("https://example.com/", "example.com")
        path = storage.DATA_DIR / "artifacts" / scan_id / "responses" / "empty.body.gz"
        path.parent.mkdir(parents=True)
        with gzip.open(path, "wb"):
            pass
        storage.replace_response_headers(scan_id, [{
            "url": "https://example.com/1.jpg", "status_code": 200,
            "resource_type": "image", "is_main": False,
            "headers": [{"name": "Content-Type", "value": "image/jpeg"}],
            "body_path": str(path), "body_size": 0,
        }])
        item = storage.get_response_summaries(scan_id)[0]
        self.assertEqual(item["type_label"], "Empty file")
        self.assertEqual(item["file_group"], "other")
        self.assertTrue(item["type_conflict"])
        self.assertEqual(storage.list_scans("file:application/x-empty")[0]["id"], scan_id)

    def test_ip_enrichment_queue_cache_snapshot_and_search(self):
        scan_id = storage.queue_scan("https://example.com/", "example.com")
        storage.queue_ip_enrichment(scan_id, {"8.8.8.8", "127.0.0.1"})
        job = storage.take_next_ip_enrichment()
        self.assertEqual(job["ip"], "8.8.8.8")
        self.assertIsNone(storage.take_next_ip_enrichment())
        data = {"ip": "8.8.8.8", "asn": "AS15169", "org": "Google LLC", "country": "United States",
                "latitude": 37.3, "longitude": -121.9, "source": "ipwho.is"}
        storage.finish_ip_enrichment(scan_id, "8.8.8.8", data)
        self.assertEqual(storage.get_cached_ip_enrichment("8.8.8.8")["data"], data)
        self.assertEqual(storage.get_scan(scan_id)["ip_intel"][0]["asn"], "AS15169")
        for query in ("AS15169", "Google LLC", "37.3"):
            with self.subTest(query=query):
                self.assertEqual(storage.list_scans(query)[0]["id"], scan_id)
        self.assertEqual(storage.retry_ip_enrichment(scan_id), 0)

    def test_central_search_pivots_timeline_pagination_and_rebuild(self):
        first = storage.queue_scan("https://example.com/", "example.com")
        second = storage.queue_scan("https://second.example/", "second.example")
        third = storage.queue_scan("https://third.example/", "third.example")
        self.assertEqual([s["id"] for s in storage.list_scans(limit=2)], [third, second])
        self.assertEqual(storage.list_scans(limit=2, offset=2)[0]["id"], first)

        raw_path = Path(self.tmp.name) / "raw.html.gz"
        dom_path = Path(self.tmp.name) / "rendered.html.gz"
        with gzip.open(raw_path, "wt") as handle:
            handle.write('<meta name="archive-marker" content="raw-only-value">')
        with gzip.open(dom_path, "wt") as handle:
            handle.write('<div data-index-pivot="dom-only-value">Visible text</div>')
        storage.replace_response_headers(first, [{"url": "https://cdn.example.com/app.js", "status_code": 200,
            "resource_type": "script", "is_main": False,
            "headers": [{"name": "X-Trace-Id", "value": "trace-789"}]}])
        storage.replace_findings(first, [{"name": "jquery", "version": "3.7.1", "ecosystem": "npm",
            "purl": "pkg:npm/jquery@3.7.1", "source": "asset", "evidence": "https://cdn.example.com/jquery.js",
            "confidence": "high"}], [{"component_index": 0, "vuln_id": "CVE-2026-1234",
            "cve_id": "CVE-2026-1234", "summary": "Example advisory", "severity": "HIGH",
            "source": "NVD", "url": "https://nvd.nist.gov/vuln/detail/CVE-2026-1234", "match_status": "potential"}])
        storage.finish_scan(first, final_url="https://www.example.com/", resolved_ips=["8.8.8.8"],
            connections=[{"host": "cdn.example.com", "ip": "8.8.8.8"}],
            redirects=[{"url": "https://www.example.com/", "status": 301}],
            headers={"Server": "nginx"}, dom_text="Visible text", raw_html_path=str(raw_path),
            dom_path=str(dom_path), favicon_sha256="a" * 64, favicon_shodan=-42,
            tls_json={"ja3s": "ja3s-deadbeef", "ja4s": "ja4s-cafebabe", "probe_ip": "8.8.8.8",
                      "certificate": {"sha256": "cert-deadbeef", "dns_sans": ["alt.example.com"]}})
        storage.queue_ip_enrichment(first, {"8.8.8.8"})
        storage.finish_ip_enrichment(first, "8.8.8.8", {"asn": "AS15169", "org": "Google LLC",
            "country": "United States", "latitude": 37.3})
        storage.set_urlscan_cache(first, "search|primary|", {"results": [{"page": {"title": "Archived portal"}}]})
        for query in ("domain:alt.example.com", "ip:8.8.8.8", "asn:AS15169", "geo:United States",
                      "cert:cert-deadbeef", "favicon:-42", "header:trace-789", "component:jquery",
                      "cve:CVE-2026-1234", "ja3s:ja3s-deadbeef", "ja4s:ja4s-cafebabe",
                      "url:cdn.example.com", "content:raw-only-value", "content:dom-only-value",
                      "urlscan:Archived portal", "nginx"):
            with self.subTest(query=query):
                self.assertEqual([s["id"] for s in storage.list_scans(query)], [first])
                self.assertEqual(storage.count_scans(query), 1)
        storage.replace_response_headers(first, [{"url": "https://example.com/", "status_code": 200,
            "resource_type": "document", "is_main": True, "headers": [{"name": "Server", "value": "Apache"}]}])
        self.assertEqual(storage.list_scans("header:trace-789"), [])
        with storage.connect() as conn:
            conn.execute("DELETE FROM search_docs")
            conn.execute("DELETE FROM search_meta WHERE key='version'")
        storage.init_db()
        self.assertEqual(storage.list_scans("cert:alt.example.com")[0]["id"], first)
        self.assertEqual(storage.list_scans("header:trace-789"), [])


if __name__ == "__main__":
    unittest.main()
