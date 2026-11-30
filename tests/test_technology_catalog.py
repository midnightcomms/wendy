"""Coverage and false-positive checks for the researched technology catalog."""

import tempfile
import unittest
from pathlib import Path

from wendy.technology import RULES, analyze
from wendy.technology_catalog import CURATED_RULES, POPULAR_NPM, package_rules


class TechnologyCatalogTests(unittest.TestCase):
    def analyze_urls(self, urls, html=""):
        with tempfile.TemporaryDirectory() as directory:
            return analyze(
                "https://example.com/", html, html,
                [{"response_index": index, "response_url": url, "resource_type": "other"}
                 for index, url in enumerate(urls)],
                [], [], {}, Path(directory))

    def test_rule_ids_are_unique_and_documented(self):
        self.assertEqual(len(RULES), len({rule.id for rule in RULES}))
        self.assertGreaterEqual(len(POPULAR_NPM), 10)
        self.assertGreaterEqual(len(CURATED_RULES) + len(package_rules()), 50)
        for rule in RULES:
            if rule.id.startswith("npm-") or rule in RULES[-len(CURATED_RULES) - len(package_rules()):]:
                self.assertTrue(rule.reference and rule.reference.startswith("https://"), rule.id)

    def test_common_versioned_packages_across_documented_cdns(self):
        cases = (
            ("https://cdn.jsdelivr.net/npm/jquery@3.7.1/dist/jquery.min.js", "jQuery", "pkg:npm/jquery@3.7.1"),
            ("https://unpkg.com/react@18.3.1/umd/react.production.min.js", "React", "pkg:npm/react@18.3.1"),
            ("https://cdnjs.cloudflare.com/ajax/libs/lodash.js/4.17.21/lodash.min.js", "Lodash", "pkg:npm/lodash@4.17.21"),
            ("https://static.parastorage.com/unpkg/gsap@3.12.5/dist/gsap.min.js", "GSAP", "pkg:npm/gsap@3.12.5"),
            ("https://cdn.jsdelivr.net/npm/bootstrap@5.3.3/dist/css/bootstrap.min.css", "Bootstrap", "pkg:npm/bootstrap@5.3.3"),
            ("https://unpkg.com/vue@3.5.13/dist/vue.global.js", "Vue", "pkg:npm/vue@3.5.13"),
        )
        findings = self.analyze_urls([url for url, _, _ in cases])["findings"]
        found = {item["name"]: item for item in findings}
        for _, name, purl in cases:
            self.assertEqual(found[name]["purl"], purl)
            self.assertEqual(found[name]["confidence"], "high")

    def test_unpinned_and_spoofed_cdn_urls_do_not_get_package_identity(self):
        urls = [
            "https://cdn.jsdelivr.net/npm/react@latest/umd/react.js",
            "https://unpkg.com/jquery@3/dist/jquery.js",
            "https://cdn.jsdelivr.net.evil.test/npm/vue@3.5.13/vue.js",
            "https://cdn.jsdelivr.net/npm/react-dom-helper@18.3.1/app.js",
        ]
        findings = self.analyze_urls(urls)["findings"]
        self.assertFalse({item["name"] for item in findings} & {"React", "React DOM", "Vue", "jQuery"})

    def test_declared_asset_is_medium_confidence_until_request_is_observed(self):
        url = "https://cdn.jsdelivr.net/npm/react@18.3.1/umd/react.production.min.js"
        html = f'<script src="{url}"></script>'
        declared = self.analyze_urls([], html)["findings"]
        react = next(item for item in declared if item["name"] == "React")
        self.assertEqual((react["confidence"], react["scope"]), ("medium", "declared external asset"))
        observed = self.analyze_urls([url], html)["findings"]
        react = next(item for item in observed if item["name"] == "React")
        self.assertEqual((react["confidence"], react["scope"]), ("high", "external asset"))
        self.assertEqual({item["scope"] for item in react["evidence"]},
                         {"declared external asset", "external asset"})

    def test_cms_paths_require_first_party_assets(self):
        result = self.analyze_urls([
            "https://example.com/wp-content/plugins/contact-form/app.js",
            "https://third-party.test/cdn/shop/files/logo.png",
            "https://third-party.test/wp-includes/js/wp.js",
        ])
        found = {item["name"]: item for item in result["findings"]}
        self.assertEqual(found["WordPress"]["confidence"], "medium")
        self.assertNotIn("Shopify", found)
        own_shop = self.analyze_urls(["https://example.com/cdn/shop/files/logo.png"])
        self.assertIn("Shopify", {item["name"] for item in own_shop["findings"]})

    def test_common_analytics_and_monitoring_endpoints(self):
        urls = [
            "https://connect.facebook.net/en_US/fbevents.js",
            "https://static.cloudflareinsights.com/beacon.min.js",
            "https://www.clarity.ms/collect",
            "https://cdn.matomo.cloud/example.matomo.cloud/matomo.js",
            "https://plausible.io/js/script.js",
            "https://js-agent.newrelic.com/nr-loader-spa-1.280.0.min.js",
            "https://www.datadoghq-browser-agent.com/us1/v6/datadog-rum.js",
            "https://static.hotjar.com/c/hotjar-1234.js",
            "https://s.go-mpulse.net/boomerang/public-client-id",
            "https://mc.yandex.ru/metrika/tag.js",
            "https://assets.adobedtm.com/abc/def/launch-123.min.js",
        ]
        found = {item["name"]: item for item in self.analyze_urls(urls)["findings"]}
        self.assertTrue({
            "Meta Pixel", "Cloudflare Web Analytics", "Microsoft Clarity", "Matomo",
            "Plausible Analytics", "New Relic Browser", "Datadog RUM", "Hotjar",
            "Akamai mPulse (Boomerang)", "Yandex Metrica",
            "Adobe Experience Platform Tags",
        } <= found.keys())
        self.assertNotIn("public-client-id", str(found["Akamai mPulse (Boomerang)"]))
        self.assertTrue(found["Akamai mPulse (Boomerang)"]["evidence"][0]["reference"].startswith("https://"))

    def test_generator_and_plugin_signals(self):
        result = self.analyze_urls(
            ["https://example.com/wp-content/plugins/jetpack/js/stats.js",
             "https://example.com/wp-content/plugins/woocommerce/assets/app.js"],
            '<meta name="generator" content="Squarespace">')
        found = {item["name"] for item in result["findings"]}
        self.assertTrue({"WordPress", "Jetpack", "WooCommerce", "Squarespace"} <= found)

    def test_unrelated_host_and_path_do_not_trigger_analytics_rules(self):
        findings = self.analyze_urls([
            "https://clarity.ms.evil.test/collect",
            "https://example.com/collect",
            "https://example.com/fbevents.js",
            "https://static.cloudflareinsights.com.evil.test/beacon.min.js",
        ])["findings"]
        self.assertFalse({item["name"] for item in findings} &
                         {"Microsoft Clarity", "Meta Pixel", "Cloudflare Web Analytics"})


if __name__ == "__main__":
    unittest.main()
