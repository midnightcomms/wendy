import gzip
import json
import tempfile
import unittest
from pathlib import Path

from wendy.page_surface import _storage_snapshot, capture_surface, parse_forms_and_manifests


class _FakeSession:
    def __init__(self):
        self.commands = []

    def send(self, method, params):
        self.commands.append(method)
        if method == "DOMStorage.getDOMStorageItems":
            return {"entries": [["session_key", "secret-value"]]}
        if method == "IndexedDB.requestDatabaseNames":
            return {"databaseNames": ["app-db"]}
        if method == "IndexedDB.requestDatabase":
            return {"databaseWithObjectStores": {"version": 2, "objectStores": [{"name": "users"}]}}
        if method == "CacheStorage.requestCacheNames":
            return {"caches": [{"cacheName": "app-shell"}]}
        raise AssertionError(method)

    def detach(self):
        pass


class _FakeContext:
    def __init__(self):
        self.session = _FakeSession()

    def new_cdp_session(self, frame):
        return self.session


class _FakeFrame:
    url = "https://site.example/account"


class _FakePage:
    def __init__(self, frame):
        self.frames = [frame]
        self.main_frame = frame
        self.url = frame.url


class PageSurfaceTests(unittest.TestCase):
    def test_form_inventory_does_not_keep_field_values_or_submit(self):
        dom = '''<link rel="manifest" href="/app.webmanifest?token=private">
          <form id="login" method="post" action="/session?csrf=secret">
            <input name="username" type="email" autocomplete="username" value="person@example.test" required>
            <input name="password" type="password" value="private-password">
            <input name="csrf" type="hidden" value="secret-token">
          </form>'''
        result = parse_forms_and_manifests(dom, "https://site.example/account")
        form = result["forms"][0]
        self.assertEqual(form["action"], "https://site.example/session?csrf")
        self.assertEqual(form["method"], "POST")
        self.assertEqual([field["name"] for field in form["controls"]], ["username", "password", "csrf"])
        self.assertTrue(form["controls"][0]["required"])
        self.assertNotIn("private-password", json.dumps(result))
        self.assertNotIn("secret-token", json.dumps(result))

    def test_storage_and_manifest_use_read_only_snapshot(self):
        context, frame = _FakeContext(), _FakeFrame()
        snapshot = _storage_snapshot(context, frame, "https://site.example")
        self.assertEqual(snapshot["local_storage"]["keys"], ["session_key"])
        self.assertEqual(snapshot["indexed_db"]["databases"][0]["object_stores"], ["users"])
        self.assertEqual(snapshot["cache_storage"]["names"], ["app-shell"])
        self.assertNotIn("secret-value", json.dumps(snapshot))
        self.assertEqual(set(context.session.commands), {"DOMStorage.getDOMStorageItems",
                                                         "IndexedDB.requestDatabaseNames",
                                                         "IndexedDB.requestDatabase",
                                                         "CacheStorage.requestCacheNames"})
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "manifest.gz"
            script_path = Path(directory) / "app.js.gz"
            with gzip.open(path, "wb") as handle:
                handle.write(b'{"name":"Sample App","start_url":"/home?token=private","icons":[{"src":"/icon.png"}]}')
            with gzip.open(script_path, "wb") as handle:
                handle.write(b'navigator.serviceWorker.register("/sw.js?token=private")')
            result = capture_surface(context, _FakePage(frame),
                '<link rel="manifest" href="/app.webmanifest"><form action="/submit"><input name="q" value="secret"></form>',
                [{"url": "https://site.example/app.webmanifest", "body_path": str(path), "resource_type": "manifest"},
                 {"url": "https://site.example/app.js", "body_path": str(script_path), "resource_type": "script"}])
        self.assertTrue(result["manifests"][0]["captured"])
        self.assertEqual(result["manifests"][0]["start_url"], "https://site.example/home?token")
        self.assertEqual(result["forms"][0]["controls"][0]["name"], "q")
        self.assertEqual(result["service_worker_references"][0]["registration_url"],
                         "https://site.example/sw.js?token")
        self.assertNotIn("private", json.dumps(result))
        self.assertNotIn('"secret"', json.dumps(result))

    def test_same_process_child_frame_uses_page_cdp_session(self):
        class Child:
            page = object()

        class Context(_FakeContext):
            def new_cdp_session(self, target):
                if target is child:
                    raise RuntimeError("Child shares the page session")
                return self.session

        child = Child()
        report = _storage_snapshot(Context(), child, "https://child.example")
        self.assertEqual(report["local_storage"]["keys"], ["session_key"])
        self.assertNotIn("error", report)

    def test_unresolved_third_party_frame_does_not_block_site_surface(self):
        class UnresolvedFrame:
            url = ""

            def content(self):
                raise AssertionError("Unresolved iframe content was requested")

        page = _FakePage(_FakeFrame())
        page.frames.append(UnresolvedFrame())
        report = capture_surface(_FakeContext(), page,
                                 '<form action="/submit"><input name="q"></form>', [])
        self.assertEqual(len(report["forms"]), 1)
        self.assertEqual(len(report["storage"]), 1)

    def test_missing_same_origin_manifest_is_fetched_once_and_archived(self):
        calls = []
        body = b'{"name":"Fetched App","start_url":"/home?token=private"}'

        def fetch(url):
            calls.append(url)
            return url, body, "application/manifest+json"

        dom = ('<link rel="manifest" href="/app.webmanifest">'
               '<link rel="manifest" href="https://other.example/external.webmanifest">')
        with tempfile.TemporaryDirectory() as directory:
            report = capture_surface(_FakeContext(), _FakePage(_FakeFrame()), dom, [],
                                     manifest_fetcher=fetch, artifact_dir=Path(directory))
            fetched, external = report["manifests"]
            self.assertEqual(calls, ["https://site.example/app.webmanifest"])
            self.assertTrue(fetched["captured"])
            self.assertEqual(fetched["name"], "Fetched App")
            self.assertEqual(fetched["source"], "Separate same-origin manifest fetch")
            self.assertEqual((Path(directory) / fetched["raw_artifact"]).read_bytes(), body)
            self.assertFalse(external["captured"])
            self.assertIn("Cross-origin", external["reason"])
            self.assertNotIn("private", json.dumps(report))


if __name__ == "__main__":
    unittest.main()
