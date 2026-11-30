import json
import io
import os
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from unittest.mock import patch

from wendy import auth_store, settings_store
from wendy import urlscan, vulnerabilities
from wendy.server import AppHandler


class SettingsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.patches = [
            patch.object(settings_store, "SETTINGS_FILE", Path(self.temp.name) / "settings.json"),
            patch.object(auth_store, "data_key", return_value=b"release-test-data-key".ljust(32, b"!")),
            patch.dict(os.environ, {name: "ignored-environment-value" for name in settings_store.KEY_NAMES}),
            patch.object(AppHandler, "_authorized", return_value=True),
        ]
        for item in self.patches:
            item.start()
        settings_store.load()

    def tearDown(self):
        settings_store._saved = {}
        for item in reversed(self.patches):
            item.stop()
        self.temp.cleanup()

    def test_saved_keys_are_private_persistent_and_ignore_environment(self):
        self.assertIsNone(settings_store.get_key("URLSCAN_API_KEY"))
        self.assertFalse(settings_store.status()["keys"]["URLSCAN_API_KEY"]["configured"])
        secret = "test-secret-value-123"
        status = settings_store.update_keys({"URLSCAN_API_KEY": secret})
        self.assertEqual(status["keys"]["URLSCAN_API_KEY"], {"configured": True, "source": "saved"})
        self.assertNotIn(secret, json.dumps(status))
        self.assertEqual(settings_store.get_key("URLSCAN_API_KEY"), secret)
        self.assertEqual(os.environ["URLSCAN_API_KEY"], "ignored-environment-value")
        self.assertEqual(settings_store.SETTINGS_FILE.stat().st_mode & 0o077, 0)
        self.assertTrue(settings_store.SETTINGS_FILE.read_bytes().startswith(settings_store._MAGIC))
        self.assertNotIn(secret.encode(), settings_store.SETTINGS_FILE.read_bytes())
        settings_store.load()
        self.assertEqual(settings_store.get_key("URLSCAN_API_KEY"), secret)
        removed = settings_store.update_keys({"URLSCAN_API_KEY": None})
        self.assertEqual(removed["keys"]["URLSCAN_API_KEY"], {"configured": False, "source": "none"})
        self.assertIsNone(settings_store.get_key("URLSCAN_API_KEY"))
        self.assertNotIn(secret.encode(), settings_store.SETTINGS_FILE.read_bytes())

    def test_settings_api_masks_values_and_requires_same_origin_custom_header(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), AppHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{server.server_port}/api/settings"
        secret = "another-test-secret-456"
        body = json.dumps({"keys": {"NVD_API_KEY": secret}}).encode()
        try:
            with urlopen(base) as response:
                self.assertNotIn(secret, response.read().decode())
            for headers in ({"Content-Type": "application/json"},
                            {"Content-Type": "application/json", "X-Wendy-Settings": "1",
                             "Origin": "https://other.example"}):
                with self.assertRaises(HTTPError) as failure:
                    urlopen(Request(base, data=body, headers=headers))
                self.assertEqual(failure.exception.code, 403)
            request = Request(base, data=body, headers={"Content-Type": "application/json",
                                                         "X-Wendy-Settings": "1", "Origin": base.rsplit("/api", 1)[0]})
            with urlopen(request) as response:
                self.assertNotIn(secret, response.read().decode())
            with urlopen(base) as response:
                status = response.read().decode()
            self.assertNotIn(secret, status)
            self.assertIn('"source": "saved"', status)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_integrations_use_container_file_keys_even_when_environment_has_values(self):
        with patch("wendy.urlscan.urlopen", return_value=io.BytesIO(b'{}')) as request:
            urlscan.search("example.com")
            self.assertNotIn("api-key", {key.lower() for key in request.call_args.args[0].headers})
        component = {"name": "Example", "cpe": "cpe:2.3:a:example:server:1.0:*:*:*:*:*:*:*"}
        with patch("wendy.vulnerabilities._json_request", return_value={"vulnerabilities": []}) as request:
            vulnerabilities.lookup_vulnerabilities([component])
            self.assertNotIn("apiKey", request.call_args.kwargs["headers"])
        settings_store.update_keys({"URLSCAN_API_KEY": "saved-urlscan", "NVD_API_KEY": "saved-nvd"})
        with patch("wendy.urlscan.urlopen", return_value=io.BytesIO(b'{}')) as request:
            urlscan.search("example.com")
            self.assertEqual({key.lower(): value for key, value in request.call_args.args[0].headers.items()}["api-key"], "saved-urlscan")
        with patch("wendy.vulnerabilities._json_request", return_value={"vulnerabilities": []}) as request:
            vulnerabilities.lookup_vulnerabilities([component])
            self.assertEqual(request.call_args.kwargs["headers"]["apiKey"], "saved-nvd")

    def test_removed_reversinglabs_token_is_erased_on_load(self):
        settings_store.SETTINGS_FILE.write_text(json.dumps({"keys": {
            "URLSCAN_API_KEY": "retained-key", "REVERSINGLABS_TOKEN": "removed-secret"}}))
        status = settings_store.load()
        self.assertEqual(set(status["keys"]), set(settings_store.KEY_NAMES))
        self.assertTrue(settings_store.SETTINGS_FILE.read_bytes().startswith(settings_store._MAGIC))
        self.assertNotIn(b"REVERSINGLABS_TOKEN", settings_store.SETTINGS_FILE.read_bytes())
        self.assertNotIn(b"removed-secret", settings_store.SETTINGS_FILE.read_bytes())
        self.assertEqual(settings_store.get_key("URLSCAN_API_KEY"), "retained-key")

    def test_encrypted_settings_reject_tampering(self):
        settings_store.update_keys({"NVD_API_KEY": "private-test-key"})
        payload = bytearray(settings_store.SETTINGS_FILE.read_bytes())
        payload[-1] ^= 1
        settings_store.SETTINGS_FILE.write_bytes(payload)
        with self.assertRaisesRegex(ValueError, "could not be read"):
            settings_store.load()
