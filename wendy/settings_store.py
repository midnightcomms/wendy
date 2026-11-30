"""API keys read only from Wendy's private container data file."""

from __future__ import annotations

import json
import os
import threading
import uuid
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import auth_store


KEY_NAMES = ("NVD_API_KEY", "URLSCAN_API_KEY", "GOOGLE_SAFE_BROWSING_API_KEY")
_REMOVED_KEYS = {"REVERSINGLABS_TOKEN"}
SETTINGS_FILE = Path(os.environ.get("APP_DATA_DIR", "data")) / "settings.json"
_MAGIC = b"WENDYKEY1"
_AAD = b"wendy-settings-v1"
_LOCK = threading.RLock()
_saved: dict[str, str] = {}


def _write(saved: dict[str, str]) -> None:
    SETTINGS_FILE.parent.mkdir(parents=True, exist_ok=True)
    temporary = SETTINGS_FILE.with_name(SETTINGS_FILE.name + "." + uuid.uuid4().hex + ".tmp")
    nonce = os.urandom(12)
    plaintext = json.dumps({"keys": saved}, separators=(",", ":")).encode("utf-8")
    payload = _MAGIC + nonce + AESGCM(auth_store.data_key()).encrypt(nonce, plaintext, _AAD)
    try:
        descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, SETTINGS_FILE)
    finally:
        temporary.unlink(missing_ok=True)


def _read() -> dict[str, str]:
    if not SETTINGS_FILE.exists():
        return {}
    try:
        payload = SETTINGS_FILE.read_bytes()
        legacy = not payload.startswith(_MAGIC)
        if legacy:
            data = json.loads(payload)
        else:
            nonce = payload[len(_MAGIC):len(_MAGIC) + 12]
            ciphertext = payload[len(_MAGIC) + 12:]
            if len(nonce) != 12 or len(ciphertext) < 16:
                raise ValueError("Truncated settings")
            data = json.loads(AESGCM(auth_store.data_key()).decrypt(nonce, ciphertext, _AAD))
        keys = data["keys"]
        if not isinstance(keys, dict) or any(name not in set(KEY_NAMES) | _REMOVED_KEYS for name in keys) or any(
                not isinstance(value, str) or not value for name, value in keys.items() if name in KEY_NAMES):
            raise ValueError
        active = {name: value for name, value in keys.items() if name in KEY_NAMES}
        if legacy or _REMOVED_KEYS & keys.keys():
            _write(active)
        return active
    except (OSError, KeyError, TypeError, ValueError, InvalidTag) as exc:
        raise ValueError("Saved API key settings could not be read") from exc


def _status() -> dict:
    return {"keys": {name: {"configured": name in _saved,
                             "source": "saved" if name in _saved else "none"}
                     for name in KEY_NAMES}}


def load() -> dict:
    """Load saved keys from the container data file at server startup."""
    global _saved
    with _LOCK:
        _saved = _read()
        return _status()


def get_key(name: str) -> str | None:
    if name not in KEY_NAMES:
        raise ValueError("Unknown API key setting")
    with _LOCK:
        return _saved.get(name)


def status() -> dict:
    """Expose configuration state without ever returning key values."""
    with _LOCK:
        return _status()


def update_keys(updates: dict) -> dict:
    """Replace specified saved keys; None removes a key from the container file."""
    global _saved
    if not isinstance(updates, dict) or not updates or set(updates) - set(KEY_NAMES):
        raise ValueError("Choose one or more supported API keys")
    for value in updates.values():
        if value is None:
            continue
        if not isinstance(value, str) or not value.strip() or value.strip() != value or len(value) > 4096 or any(ord(char) < 32 for char in value):
            raise ValueError("API keys must be nonempty text without control characters")
    with _LOCK:
        saved = _read()
        for name, value in updates.items():
            if value is None:
                saved.pop(name, None)
            else:
                saved[name] = value
        _write(saved)
        _saved = saved
        return _status()
