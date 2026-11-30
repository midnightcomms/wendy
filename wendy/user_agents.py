"""Named, bounded browser identities for site capture.

These are User-Agent profiles, not alternate browser engines. The versions are
deliberately pinned so archived scans record a reproducible request identity.
"""

from __future__ import annotations


CHROME = "143.0.0.0"
SAFARI = "26.0"
WEBKIT = "605.1.15"
FIREFOX = "143.0"

PROFILES = {
    "chromium": {"label": "Chromium (default)", "user_agent": None, "mobile": False},
    "edge_windows": {"label": "Edge on Windows", "user_agent":
        f"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{CHROME} Safari/537.36 Edg/{CHROME}", "mobile": False},
    "edge_macos": {"label": "Edge on macOS", "user_agent":
        f"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{CHROME} Safari/537.36 Edg/{CHROME}", "mobile": False},
    "safari_macos": {"label": "Safari on macOS", "user_agent":
        f"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/{WEBKIT} (KHTML, like Gecko) Version/{SAFARI} Safari/{WEBKIT}", "mobile": False},
    "chrome_linux": {"label": "Chrome on Linux", "user_agent":
        f"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{CHROME} Safari/537.36", "mobile": False},
    "firefox_linux": {"label": "Firefox on Linux", "user_agent":
        f"Mozilla/5.0 (X11; Linux x86_64; rv:{FIREFOX}) Gecko/20100101 Firefox/{FIREFOX}", "mobile": False},
    "safari_ios": {"label": "Safari on iOS", "user_agent":
        f"Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/{WEBKIT} (KHTML, like Gecko) Version/{SAFARI} Mobile/15E148 Safari/604.1", "mobile": True},
    "chrome_android": {"label": "Chrome on Android", "user_agent":
        f"Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{CHROME} Mobile Safari/537.36", "mobile": True},
}


def profile(name: str) -> dict:
    if not isinstance(name, str) or name not in PROFILES:
        raise ValueError("Unsupported browser profile")
    return PROFILES[name]


def selected_profiles(value: object) -> list[str]:
    if value is None:
        return ["chromium"]
    if not isinstance(value, list) or not value or len(value) > len(PROFILES):
        raise ValueError("Select one or more supported browser profiles")
    result = []
    for name in value:
        profile(name)
        if name in result:
            raise ValueError("Duplicate browser profile")
        result.append(name)
    return result
