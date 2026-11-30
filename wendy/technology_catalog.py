"""Independently authored fingerprints for commonly deployed web technologies.

Keep matches tied to product-owned hosts, first-party paths, or distinctive
markers. ``reference`` records the primary documentation used for each rule.
An observed asset means the site delivered or requested it, not that it ran.
"""

from __future__ import annotations

import re


# id, display name, category, channel, pattern, confidence, reference,
# first-party only, optional exact-version PURL template.
CURATED_RULES = (
    # CMS and commerce paths are deliberately first-party and medium confidence:
    # exported sites and reverse proxies can retain these paths.
    ("wordpress-content-path", "WordPress", "CMS", "url",
     r"^https?://[^/]+/wp-content/(?:themes|plugins)/", "medium",
     "https://developer.wordpress.org/plugins/plugin-basics/determining-plugin-and-content-directories/", True, None),
    ("wordpress-includes-path", "WordPress", "CMS", "url",
     r"^https?://[^/]+/wp-includes/(?:js|css)/", "medium",
     "https://developer.wordpress.org/plugins/plugin-basics/determining-plugin-and-content-directories/", True, None),
    ("shopify-cdn-path", "Shopify", "Commerce platform", "url",
     r"^https?://[^/]+/cdn/shop/(?:files|products|t)/", "medium",
     "https://shopify.dev/docs/storefronts/themes/best-practices/performance/use-shopify-cdn", True, None),
    ("generator-joomla", "Joomla", "CMS", "meta", r"\bJoomla!?\s*(\d+\.\d+(?:\.\d+)?)?", "high",
     "https://docs.joomla.org/Help36:Site_Global_Configuration/en", False, None),
    ("generator-ghost", "Ghost", "CMS", "meta", r"\bGhost\s*(\d+\.\d+(?:\.\d+)?)?", "high",
     "https://ghost.org/docs/themes/helpers/", False, None),
    ("generator-squarespace", "Squarespace", "Site builder", "meta", r"\bSquarespace\b", "high",
     "https://support.squarespace.com/hc/en-us/articles/219311968-Sharing-URLs-from-your-site", False, None),
    ("wordpress-jetpack-path", "Jetpack", "Analytics integration", "url",
     r"^https?://[^/]+/wp-content/plugins/jetpack/", "medium",
     "https://jetpack.com/support/jetpack-stats/", True, None),
    ("wordpress-woocommerce-path", "WooCommerce", "Commerce platform", "url",
     r"^https?://[^/]+/wp-content/plugins/woocommerce/", "medium",
     "https://woocommerce.com/document/woocommerce-plugin/", True, None),
    # The loader/request hosts below are owned by the named services.
    ("mpulse-request", "Akamai mPulse (Boomerang)", "Real user monitoring", "url",
     r"^https?://(?:c|s|s2)\.go-mpulse\.net/boomerang/", "high",
     "https://techdocs.akamai.com/mpulse-boomerang/docs/implementation", False, None),
    ("meta-pixel-script", "Meta Pixel", "Analytics integration", "url",
     r"^https?://connect\.facebook\.net/[^/]+/fbevents\.js(?:[?#]|$)", "high",
     "https://github.com/meta/facebook-for-woocommerce/blob/main/facebook-commerce-pixel-event.php", False, None),
    ("meta-pixel-collect", "Meta Pixel", "Analytics integration", "url",
     r"^https?://www\.facebook\.com/tr(?:[/?#]|$)", "high",
     "https://developers.facebook.com/docs/meta-pixel/implementation/conversion-tracking/", False, None),
    ("cf-web-analytics-beacon", "Cloudflare Web Analytics", "Analytics integration", "url",
     r"^https?://static\.cloudflareinsights\.com/beacon(?:\.min)?\.js(?:[?#]|$)", "high",
     "https://developers.cloudflare.com/web-analytics/faq/", False, None),
    ("cf-web-analytics-rum", "Cloudflare Web Analytics", "Analytics integration", "url",
     r"^https?://[^/]+/cdn-cgi/rum(?:[?#]|$)", "medium",
     "https://developers.cloudflare.com/web-analytics/faq/", True, None),
    ("clarity-collect", "Microsoft Clarity", "Analytics integration", "url",
     r"^https?://www\.clarity\.ms/collect(?:[?#]|$)", "high",
     "https://learn.microsoft.com/en-us/clarity/setup-and-installation/clarity-setup", False, None),
    ("clarity-loader", "Microsoft Clarity", "Analytics integration", "url",
     r"^https?://www\.clarity\.ms/tag/[^/?#]+", "high",
     "https://learn.microsoft.com/en-us/clarity/setup-and-installation/clarity-setup", False, None),
    ("matomo-cloud-loader", "Matomo", "Analytics integration", "url",
     r"^https?://cdn\.matomo\.cloud/[^/?#]+/matomo\.js(?:[?#]|$)", "high",
     "https://matomo.org/faq/how-to/how-do-i-install-the-matomo-analytics-tracking-code-on-an-html-website/", False, None),
    ("matomo-tag-manager", "Matomo Tag Manager", "Analytics integration", "url",
     r"^https?://[^/]+/js/container_[A-Za-z0-9]+\.js(?:[?#]|$)", "medium",
     "https://matomo.org/guide/tag-manager/", True, None),
    ("plausible-loader", "Plausible Analytics", "Analytics integration", "url",
     r"^https?://plausible\.io/js/(?:script(?:\.[^/?#]+)?|pa-[A-Za-z0-9]+)\.js(?:[?#]|$)", "high",
     "https://plausible.io/docs/script-extensions", False, None),
    ("newrelic-browser-loader", "New Relic Browser", "Real user monitoring", "url",
     r"^https?://js-agent\.newrelic\.com/(?:nr-loader-[^/?#]+|nr-[^/?#]+)\.min\.js(?:[?#]|$)", "high",
     "https://docs.newrelic.com/docs/browser/new-relic-browser/installation/update-browser-agent/", False, None),
    ("datadog-rum-loader", "Datadog RUM", "Real user monitoring", "url",
     r"^https?://www\.datadoghq-browser-agent\.com/[^/?#]+/v\d+/datadog-rum\.js(?:[?#]|$)", "high",
     "https://docs.datadoghq.com/real_user_monitoring/application_monitoring/browser/setup/client/", False, None),
    ("hotjar-loader", "Hotjar", "Analytics integration", "url",
     r"^https?://static\.hotjar\.com/c/hotjar-[0-9]+\.js(?:[?#]|$)", "high",
     "https://help.hotjar.com/hc/en-us/articles/115009336727-How-to-Install-the-Hotjar-Tracking-Code", False, None),
    ("yandex-metrica-loader", "Yandex Metrica", "Analytics integration", "url",
     r"^https?://mc\.yandex\.(?:ru|com)/metrika/tag\.js(?:[?#]|$)", "high",
     "https://yandex.com/support/metrica/en/general/alternative-domain", False, None),
    ("yandex-metrica-watch", "Yandex Metrica", "Analytics integration", "url",
     r"^https?://mc\.yandex\.(?:ru|com)/watch/[0-9]+(?:[?#]|$)", "high",
     "https://yandex.com/support/metrica/en/general/alternative-domain", False, None),
    ("adobe-tags-loader", "Adobe Experience Platform Tags", "Analytics integration", "url",
     r"^https?://assets\.adobedtm\.com/(?:[^/?#]+/)*launch-[^/?#]+\.min\.js(?:[?#]|$)", "high",
     "https://experienceleague.adobe.com/en/docs/experience-platform/tags/publish/hosts/managed-by-adobe-host", False, None),
)


# Versioned packages are recognized only on CDN path schemes that encode the
# npm package and a pinned, three-part version. Tags/ranges never become PURLs.
# The CDN URL formats are documented by their operators:
# https://www.jsdelivr.com/documentation
# https://unpkg.com/
# https://cdnjs.com/about
POPULAR_NPM = (
    ("jquery", "jQuery", "JavaScript library", "jquery"),
    ("bootstrap", "Bootstrap", "CSS framework", "bootstrap"),
    ("underscore", "Underscore.js", "JavaScript library", "underscore.js"),
    ("lodash", "Lodash", "JavaScript library", "lodash.js"),
    ("modernizr", "Modernizr", "JavaScript library", "modernizr"),
    ("react", "React", "JavaScript framework", "react"),
    ("react-dom", "React DOM", "JavaScript framework", "react-dom"),
    ("vue", "Vue", "JavaScript framework", "vue"),
    ("gsap", "GSAP", "Animation library", "gsap"),
    ("moment", "Moment.js", "JavaScript library", "moment.js"),
    ("alpinejs", "Alpine.js", "JavaScript framework", "alpinejs"),
)


def package_rules() -> tuple[tuple, ...]:
    result = []
    version = r"(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)"
    cdns = (
        ("jsdelivr", r"cdn\.jsdelivr\.net/npm/{package}@{version}/", "https://www.jsdelivr.com/documentation"),
        ("unpkg", r"unpkg\.com/{package}@{version}/", "https://unpkg.com/"),
        ("wix-unpkg", r"static\.parastorage\.com/unpkg/{package}@{version}/", "https://www.jsdelivr.com/documentation"),
        ("cdnjs", r"cdnjs\.cloudflare\.com/ajax/libs/{package}/{version}/", "https://cdnjs.com/about"),
    )
    for package, name, category, cdnjs_name in POPULAR_NPM:
        for cdn, template, reference in cdns:
            slug = cdnjs_name if cdn == "cdnjs" else package
            path = template.format(package=re.escape(slug), version=version)
            result.append((f"npm-{package}-{cdn}", name, category, "url",
                           r"^https?://" + path, "high", reference, False,
                           f"pkg:npm/{package}@{{version}}"))
    return tuple(result)
