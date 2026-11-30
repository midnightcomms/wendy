"""Single-account, password-unlocked access to Wendy's data key."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from pathlib import Path
from typing import Callable

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag


AUTH_FILE = Path(os.environ.get("APP_DATA_DIR", "data")) / "auth.json"
USERNAME = "wendy"
INITIAL_PASSWORD = "admin123"
SESSION_SECONDS = 12 * 60 * 60
MAX_FAILURES = 5
FAILURE_WINDOW_SECONDS = 60
_LOCK = threading.RLock()
_SESSIONS: dict[str, tuple[float, bool]] = {}
_FAILURES: dict[str, list[float]] = {}
_DATA_KEY: bytes | None = None
_UNLOCK: Callable[[bytes], None] | None = None


def _b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _decode(value: str) -> bytes:
    return base64.b64decode(value, validate=True)


def _derive(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**15, r=8, p=1,
                          dklen=32, maxmem=64 * 1024 * 1024)


def _record(password: str, data_key: bytes, *, setup_required: bool = False) -> dict:
    salt, nonce = os.urandom(16), os.urandom(12)
    kek = _derive(password, salt)
    return {"version": 1, "username": USERNAME, "setup_required": setup_required, "salt": _b64(salt),
            "nonce": _b64(nonce),
            "wrapped_key": _b64(AESGCM(kek).encrypt(nonce, data_key, USERNAME.encode()))}


def _read() -> dict:
    value = json.loads(AUTH_FILE.read_text())
    if value.get("version") != 1 or value.get("username") != USERNAME:
        raise ValueError("Unsupported Wendy account file")
    return value


def _unwrap(record: dict, password: str) -> bytes | None:
    try:
        key = AESGCM(_derive(password, _decode(record["salt"]))).decrypt(
            _decode(record["nonce"]), _decode(record["wrapped_key"]), USERNAME.encode())
        return key if len(key) == 32 else None
    except (InvalidTag, ValueError, KeyError, TypeError):
        return None


def bootstrap(unlock: Callable[[bytes], None]) -> None:
    """Create only the initial credential; reports remain locked until login."""
    global _UNLOCK
    with _LOCK:
        AUTH_FILE.parent.mkdir(parents=True, exist_ok=True)
        if not AUTH_FILE.exists():
            payload = json.dumps(_record(INITIAL_PASSWORD, os.urandom(32), setup_required=True)).encode()
            try:
                descriptor = os.open(AUTH_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            except FileExistsError:
                pass
            else:
                with os.fdopen(descriptor, "wb") as handle:
                    handle.write(payload)
                    handle.flush()
                    os.fsync(handle.fileno())
        _read()
        _UNLOCK = unlock


def login(username: str, password: str, client: str) -> str | None:
    global _DATA_KEY
    with _LOCK:
        now = time.monotonic()
        failures = [when for when in _FAILURES.get(client, []) if now - when < FAILURE_WINDOW_SECONDS]
        _FAILURES[client] = failures
        if len(failures) >= MAX_FAILURES:
            raise PermissionError("Too many login attempts. Try again in a minute.")
        if not isinstance(username, str) or not isinstance(password, str) or len(password) > 1024:
            failures.append(now)
            return None
        record = _read()
        key = _unwrap(record, password)
        if not hmac.compare_digest(username, USERNAME) or key is None:
            failures.append(now)
            return None
        setup_required = bool(record.get("setup_required"))
        if _DATA_KEY is None and not setup_required:
            if _UNLOCK is None:
                raise RuntimeError("Wendy data unlocker is unavailable")
            _DATA_KEY = key
            try:
                _UNLOCK(key)
            except Exception:
                _DATA_KEY = None
                raise
        elif _DATA_KEY is not None and not setup_required and not hmac.compare_digest(_DATA_KEY, key):
            raise RuntimeError("Account key does not match the unlocked data")
        _FAILURES.pop(client, None)
        token = secrets.token_urlsafe(32)
        _SESSIONS[token] = (now + SESSION_SECONDS, setup_required)
        return token


def valid_session(token: str | None, *, allow_setup: bool = False) -> bool:
    if not token:
        return False
    with _LOCK:
        session = _SESSIONS.get(token)
        if session is None:
            return False
        expires, setup_required = session
        if expires <= time.monotonic():
            _SESSIONS.pop(token, None)
            return False
        return allow_setup or not setup_required


def logout(token: str | None) -> None:
    if token:
        with _LOCK:
            _SESSIONS.pop(token, None)


def change_password(current: str, replacement: str, token: str) -> str:
    """Rewrap the data key and invalidate every previous browser session."""
    global _DATA_KEY
    if not isinstance(current, str) or not current or len(current) > 1024:
        raise ValueError("Current password is required")
    if not isinstance(replacement, str) or len(replacement) < 12 or len(replacement) > 256:
        raise ValueError("New password must be 12 to 256 characters")
    if replacement == current:
        raise ValueError("Choose a different password")
    with _LOCK:
        if not valid_session(token, allow_setup=True):
            raise PermissionError("Login required")
        record = _read()
        key = _unwrap(record, current)
        if key is None or (_DATA_KEY is not None and not record.get("setup_required")
                           and not hmac.compare_digest(key, _DATA_KEY)):
            raise ValueError("Current password is incorrect")
        setup_required = bool(record.get("setup_required"))
        if setup_required:
            key = os.urandom(32)  # Never encrypt reports under the published default password.
        temporary = AUTH_FILE.with_suffix(".tmp")
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(json.dumps(_record(replacement, key)).encode())
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, AUTH_FILE)
        if setup_required:
            _DATA_KEY = key
            try:
                if _UNLOCK is None:
                    raise RuntimeError("Wendy data unlocker is unavailable")
                _UNLOCK(key)
            except Exception:
                _DATA_KEY = None
                _SESSIONS.clear()
                raise
        _SESSIONS.clear()
        new_token = secrets.token_urlsafe(32)
        _SESSIONS[new_token] = (time.monotonic() + SESSION_SECONDS, False)
        return new_token


def data_key() -> bytes:
    with _LOCK:
        if _DATA_KEY is None:
            raise PermissionError("Wendy reports are locked until login")
        return _DATA_KEY


def set_worker_key(key: bytes) -> None:
    global _DATA_KEY
    if len(key) != 32:
        raise ValueError("Invalid Wendy data key")
    with _LOCK:
        _DATA_KEY = key


def default_password_in_use() -> bool:
    with _LOCK:
        return bool(_read().get("setup_required")) or _unwrap(_read(), INITIAL_PASSWORD) is not None


def setup_required() -> bool:
    with _LOCK:
        return bool(_read().get("setup_required"))
