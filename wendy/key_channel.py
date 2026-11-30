"""Ephemeral Unix socket for the network-isolated replay worker's data key."""

from __future__ import annotations

import hmac
import os
import socket
import threading
import time
from pathlib import Path


SOCKET_PATH = Path(os.environ.get("APP_DATA_DIR", "data")) / ".wendy-key.sock"


def serve(key: bytes, stop: threading.Event) -> None:
    SOCKET_PATH.unlink(missing_ok=True)
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        listener.bind(str(SOCKET_PATH))
        os.chmod(SOCKET_PATH, 0o600)
        listener.listen(4)
        listener.settimeout(1)
        while not stop.is_set():
            try:
                connection, _ = listener.accept()
            except socket.timeout:
                continue
            with connection:
                connection.sendall(key)
    finally:
        listener.close()
        SOCKET_PATH.unlink(missing_ok=True)


def receive(timeout: float = 2) -> bytes | None:
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(timeout)
            connection.connect(str(SOCKET_PATH))
            data = bytearray()
            while len(data) < 32:
                chunk = connection.recv(32 - len(data))
                if not chunk:
                    return None
                data.extend(chunk)
            return bytes(data)
    except OSError:
        return None


def wait_for_key() -> bytes:
    while True:
        key = receive()
        if key is not None:
            return key
        time.sleep(1)


def current_key_available(key: bytes) -> bool:
    received = receive()
    return received is not None and hmac.compare_digest(received, key)
