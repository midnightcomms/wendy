"""Account login, per-account encryption, and artifact integrity."""

import gzip
import json
import os
import sqlite3
import tempfile
import threading
import time
import unittest
import uuid
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from cryptography.exceptions import InvalidTag

from wendy import artifact_store, auth_store, key_channel, server, storage


class EncryptedAccessTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.previous = (auth_store.AUTH_FILE, auth_store._DATA_KEY, auth_store._UNLOCK,
                         storage.DATA_DIR, storage.DB_PATH, storage._ORIGINAL_DATA_DIR,
                         storage._DB_KEY, artifact_store.ROOT, artifact_store.ACTIVE_ROOT,
                         key_channel.SOCKET_PATH)
        auth_store.AUTH_FILE = self.root / "auth.json"
        auth_store._DATA_KEY = None
        auth_store._UNLOCK = None
        auth_store._SESSIONS.clear()
        auth_store._FAILURES.clear()
        storage.DATA_DIR = self.root
        storage.DB_PATH = self.root / "scans.sqlite3"
        storage._ORIGINAL_DATA_DIR = self.root / "different"
        storage._DB_KEY = None
        artifact_store.ROOT = self.root / "artifacts"
        artifact_store.ACTIVE_ROOT = self.root / "active"
        key_channel.SOCKET_PATH = self.root / "key.sock"

    def tearDown(self):
        (auth_store.AUTH_FILE, auth_store._DATA_KEY, auth_store._UNLOCK,
         storage.DATA_DIR, storage.DB_PATH, storage._ORIGINAL_DATA_DIR,
         storage._DB_KEY, artifact_store.ROOT, artifact_store.ACTIVE_ROOT,
         key_channel.SOCKET_PATH) = self.previous
        auth_store._SESSIONS.clear()
        auth_store._FAILURES.clear()
        self.temp.cleanup()

    def test_default_login_password_change_and_session_revocation(self):
        unlocked = []
        auth_store.bootstrap(unlocked.append)
        self.assertEqual(auth_store.AUTH_FILE.stat().st_mode & 0o777, 0o600)
        self.assertIsNone(auth_store.login("wendy", "wrong", "client"))
        token = auth_store.login("wendy", "admin123", "client")
        self.assertTrue(auth_store.valid_session(token, allow_setup=True))
        self.assertFalse(auth_store.valid_session(token))
        self.assertEqual(len(unlocked), 0)
        self.assertTrue(auth_store.default_password_in_use())
        replacement = auth_store.change_password("admin123", "a-longer-private-password", token)
        self.assertEqual(len(unlocked), 1)
        self.assertFalse(auth_store.valid_session(token))
        self.assertTrue(auth_store.valid_session(replacement))
        self.assertFalse(auth_store.default_password_in_use())
        self.assertIsNone(auth_store.login("wendy", "admin123", "client"))
        self.assertTrue(auth_store.valid_session(auth_store.login("wendy", "a-longer-private-password", "client")))

    def test_plaintext_database_and_artifacts_migrate_to_encrypted_storage(self):
        storage.init_db()
        scan_id = storage.queue_scan("https://site.example/", "site.example")
        artifact = artifact_store.ROOT / scan_id / "raw.html.gz"
        artifact.parent.mkdir(parents=True)
        artifact.write_bytes(gzip.compress(b"private report body"))
        auth_store.bootstrap(storage.unlock)
        storage._ORIGINAL_DATA_DIR = self.root
        setup_token = auth_store.login("wendy", "admin123", "client")
        token = auth_store.change_password("admin123", "a-longer-private-password", setup_token)
        self.assertTrue(auth_store.valid_session(token))
        self.assertNotEqual(storage.DB_PATH.read_bytes()[:16], b"SQLite format 3\x00")
        self.assertEqual(artifact.read_bytes()[:len(artifact_store.MAGIC)], artifact_store.MAGIC)
        self.assertEqual(artifact_store.read_gzip(artifact), b"private report body")
        self.assertIsNotNone(storage.get_scan(scan_id))
        with self.assertRaises(sqlite3.DatabaseError):
            sqlite3.connect(storage.DB_PATH).execute("SELECT * FROM scans").fetchall()
        auth_store._DATA_KEY = None
        auth_store._SESSIONS.clear()
        storage._DB_KEY = None
        with self.assertRaises(PermissionError):
            storage.connect()
        self.assertIsNone(auth_store.login("wendy", "admin123", "client"))
        reopened = auth_store.login("wendy", "a-longer-private-password", "client")
        self.assertTrue(auth_store.valid_session(reopened))
        self.assertIsNotNone(storage.get_scan(scan_id))

    def test_scan_stages_in_memory_and_promotes_encrypted_files(self):
        key = os.urandom(32)
        auth_store.set_worker_key(key)
        scan_id = str(uuid.uuid4())
        artifact_store.prepare_scan(scan_id)
        link = artifact_store.ROOT / scan_id
        self.assertTrue(link.is_symlink())
        file = link / "responses" / "body.gz"
        file.parent.mkdir(parents=True)
        file.write_bytes(gzip.compress(b"captured file"))
        artifact_store.promote_scan(scan_id)
        self.assertFalse(link.is_symlink())
        self.assertEqual(file.read_bytes()[:len(artifact_store.MAGIC)], artifact_store.MAGIC)
        self.assertEqual(artifact_store.read_gzip(file), b"captured file")
        other = artifact_store.ROOT / str(uuid.uuid4()) / "responses" / "body.gz"
        other.parent.mkdir(parents=True)
        other.write_bytes(file.read_bytes())
        with self.assertRaises(InvalidTag):
            artifact_store.read_bytes(other)

    def test_report_api_requires_login_and_logout_revokes_access(self):
        storage.init_db()
        scan_id = storage.queue_scan("https://private.example/", "private.example")
        auth_store.bootstrap(lambda _key: None)
        web = ThreadingHTTPServer(("127.0.0.1", 0), server.AppHandler)
        threading.Thread(target=web.serve_forever, daemon=True).start()
        root = f"http://127.0.0.1:{web.server_port}"
        try:
            with self.assertRaises(HTTPError) as denied:
                urlopen(root + "/api/scans")
            self.assertEqual(denied.exception.code, 401)
            for path in (f"/api/scans/{scan_id}", f"/api/scans/{scan_id}/archive",
                         f"/api/scans/{scan_id}/pwa-manifests/00-{'0' * 40}.webmanifest"):
                with self.subTest(path=path), self.assertRaises(HTTPError) as blocked:
                    urlopen(root + path)
                self.assertEqual(blocked.exception.code, 401)
            login = Request(root + "/api/auth/login", method="POST",
                            data=json.dumps({"username": "wendy", "password": "admin123"}).encode(),
                            headers={"Content-Type": "application/json"})
            with urlopen(login) as response:
                cookie = response.headers["Set-Cookie"].split(";", 1)[0]
                self.assertIn("HttpOnly", response.headers["Set-Cookie"])
                self.assertIn("SameSite=Strict", response.headers["Set-Cookie"])
                self.assertTrue(json.load(response)["setup_required"])
            authorized = Request(root + "/api/scans", headers={"Cookie": cookie})
            with self.assertRaises(HTTPError) as setup_only:
                urlopen(authorized)
            self.assertEqual(setup_only.exception.code, 403)
            password = Request(root + "/api/auth/password", method="POST",
                               data=json.dumps({"current": "admin123", "password": "a-longer-private-password"}).encode(),
                               headers={"Cookie": cookie, "Content-Type": "application/json"})
            with urlopen(password) as response:
                cookie = response.headers["Set-Cookie"].split(";", 1)[0]
            authorized = Request(root + "/api/scans", headers={"Cookie": cookie})
            self.assertEqual(urlopen(authorized).status, 200)
            self.assertEqual(urlopen(Request(root + f"/api/scans/{scan_id}", headers={"Cookie": cookie})).status, 200)
            logout = Request(root + "/api/auth/logout", method="POST", data=b"{}",
                             headers={"Cookie": cookie, "Content-Type": "application/json"})
            self.assertEqual(urlopen(logout).status, 200)
            with self.assertRaises(HTTPError) as revoked:
                urlopen(authorized)
            self.assertEqual(revoked.exception.code, 401)
        finally:
            web.shutdown()
            web.server_close()

    def test_replay_key_channel_is_ephemeral_and_private(self):
        key = os.urandom(32)
        stop = threading.Event()
        thread = threading.Thread(target=key_channel.serve, args=(key, stop), daemon=True)
        thread.start()
        try:
            received = None
            for _ in range(20):
                received = key_channel.receive(timeout=0.1)
                if received is not None:
                    break
                time.sleep(0.02)
            self.assertEqual(received, key)
            self.assertEqual(key_channel.SOCKET_PATH.stat().st_mode & 0o777, 0o600)
            self.assertTrue(key_channel.current_key_available(key))
        finally:
            stop.set()
            thread.join(timeout=2)
        self.assertFalse(key_channel.SOCKET_PATH.exists())


if __name__ == "__main__":
    unittest.main()
