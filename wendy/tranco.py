"""Weekly, reproducible Tranco top-million ranking snapshot."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import secrets
import sqlite3
import threading
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import Request

from .provider_http import urlopen


DATA_DIR = Path(os.environ.get("APP_DATA_DIR", "data"))
DB_PATH = DATA_DIR / "tranco.sqlite3"
LATEST_URL = "https://tranco-list.eu/api/lists/date/latest"
REFRESH_INTERVAL = timedelta(days=7)
MAX_BYTES = 80_000_000
MAX_ROWS = 1_000_000
_ID = re.compile(r"[A-Za-z0-9]{5,12}\Z")
_DOMAIN = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_LOCK = threading.RLock()


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _read_metadata(conn: sqlite3.Connection) -> dict[str, str]:
    return dict(conn.execute("SELECT key, value FROM metadata"))


def snapshot() -> dict[str, str] | None:
    if not DB_PATH.is_file():
        return None
    try:
        with sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True, timeout=5) as conn:
            return _read_metadata(conn)
    except (OSError, sqlite3.Error):
        return None


def _candidates(host: str) -> list[str]:
    try:
        domain = host.strip().rstrip(".").encode("idna").decode("ascii").lower()
        if not _DOMAIN.fullmatch(domain):
            return []
        ipaddress.ip_address(domain)
        return []
    except ValueError:
        pass
    except UnicodeError:
        return []
    labels = domain.split(".")
    return [".".join(labels[index:]) for index in range(len(labels) - 1)]


def lookup(host: str, conn: sqlite3.Connection | None = None) -> dict | None:
    """Return a rank and matched parent domain, or an unranked snapshot."""
    own = conn is None
    if own:
        if not DB_PATH.is_file():
            return None
        try:
            conn = sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True, timeout=5)
        except (OSError, sqlite3.Error):
            return None
    if conn is None:
        return None
    try:
        metadata = _read_metadata(conn)
        result = {"rank": None, "domain": None, "list_id": metadata["list_id"],
                  "list_date": metadata["list_date"], "refreshed_at": metadata["refreshed_at"]}
        for candidate in _candidates(host):
            row = conn.execute("SELECT rank FROM ranks WHERE domain=?", (candidate,)).fetchone()
            if row:
                result.update(rank=row[0], domain=candidate)
                break
        return result
    except (KeyError, sqlite3.Error):
        return None
    finally:
        if own:
            conn.close()


def random_site() -> dict | None:
    """Choose uniformly among rankable domains in the saved snapshot."""
    if not DB_PATH.is_file():
        return None
    try:
        with sqlite3.connect(f"file:{DB_PATH}?mode=ro", uri=True, timeout=5) as conn:
            metadata = _read_metadata(conn)
            highest = conn.execute("SELECT MAX(rank) FROM ranks").fetchone()[0]
            if not highest:
                return None
            # Rejection sampling skips Tranco's six wildcard placeholders.
            for _ in range(20):
                selected_rank = secrets.randbelow(highest) + 1
                row = conn.execute("SELECT domain FROM ranks WHERE rank=?", (selected_rank,)).fetchone()
                if row:
                    return {"domain": row[0], "rank": selected_rank,
                            "list_id": metadata["list_id"], "list_date": metadata["list_date"]}
            row = conn.execute("SELECT domain, rank FROM ranks ORDER BY RANDOM() LIMIT 1").fetchone()
            return {"domain": row[0], "rank": row[1], "list_id": metadata["list_id"],
                    "list_date": metadata["list_date"]} if row else None
    except (OSError, KeyError, sqlite3.Error):
        return None


def _latest() -> dict:
    with urlopen(Request(LATEST_URL, headers={"User-Agent": "Wendy/0.1", "Accept": "application/json"}), timeout=20) as response:
        if urlsplit(response.url).netloc != "tranco-list.eu":
            raise ValueError("Tranco metadata redirected to an unexpected host")
        raw = response.read(100_001)
        if len(raw) > 100_000:
            raise ValueError("Tranco metadata exceeded the size limit")
        metadata = json.loads(raw)
    list_id = metadata.get("list_id")
    if not metadata.get("available") or not isinstance(list_id, str) or not _ID.fullmatch(list_id):
        raise ValueError("Tranco did not provide an available list")
    download = metadata.get("download")
    parts = urlsplit(download) if isinstance(download, str) else None
    if not parts or parts.scheme != "https" or parts.netloc != "tranco-list.eu" or parts.path != f"/download/{list_id}/1000000":
        raise ValueError("Tranco returned an unexpected download URL")
    created_on = metadata.get("created_on")
    if not isinstance(created_on, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}T[0-9:.]+", created_on):
        raise ValueError("Tranco did not provide a list date")
    return {"list_id": list_id, "download": download, "list_date": created_on[:10]}


def _import_list(metadata: dict, checked_at: str, expected_rows: int = MAX_ROWS) -> int:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    temporary = DB_PATH.with_name(DB_PATH.name + "." + uuid.uuid4().hex + ".tmp")
    conn = sqlite3.connect(temporary)
    try:
        os.chmod(temporary, 0o600)
        conn.execute("CREATE TABLE metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        conn.execute("CREATE TABLE ranks (domain TEXT PRIMARY KEY, rank INTEGER NOT NULL UNIQUE)")
        conn.executemany("INSERT INTO metadata(key, value) VALUES (?, ?)",
                         ((key, value) for key, value in (
                             ("list_id", metadata["list_id"]), ("list_date", metadata["list_date"]),
                             ("refreshed_at", checked_at), ("checked_at", checked_at))))
        count = 0
        size = 0
        batch = []
        request = Request(metadata["download"], headers={"User-Agent": "Wendy/0.1", "Accept": "text/csv"})
        with urlopen(request, timeout=60) as response:
            if urlsplit(getattr(response, "url", metadata["download"])).netloc != "tranco-list.eu":
                raise ValueError("Tranco list redirected to an unexpected host")
            for raw in response:
                size += len(raw)
                count += 1
                if size > MAX_BYTES or count > expected_rows or len(raw) > 512:
                    raise ValueError("Tranco list exceeded expected size")
                try:
                    rank, domain = raw.decode("utf-8").strip().split(",", 1)
                except (UnicodeError, ValueError) as exc:
                    raise ValueError("Tranco list contains an invalid row") from exc
                if rank != str(count):
                    raise ValueError("Tranco list contains an invalid rank or domain")
                if domain.startswith("_wildcard_.") and all(
                    _LABEL.fullmatch(label) for label in domain[len("_wildcard_.") :].split(".")
                ):
                    # Tranco includes a few wildcard placeholders; they are not sites.
                    continue
                if not _DOMAIN.fullmatch(domain):
                    raise ValueError("Tranco list contains an invalid rank or domain")
                batch.append((domain, count))
                if len(batch) >= 5000:
                    conn.executemany("INSERT INTO ranks(domain, rank) VALUES (?, ?)", batch)
                    batch.clear()
        if count != expected_rows:
            raise ValueError(f"Tranco list contained {count} of {expected_rows} expected rows")
        if batch:
            conn.executemany("INSERT INTO ranks(domain, rank) VALUES (?, ?)", batch)
        conn.commit()
        if conn.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise ValueError("Tranco rank index failed integrity check")
        conn.close()
        os.replace(temporary, DB_PATH)
        return count
    finally:
        conn.close()
        temporary.unlink(missing_ok=True)


def refresh(*, force: bool = False) -> str:
    """Return not_due, unchanged, or updated. Keep the old snapshot on errors."""
    with _LOCK:
        current = snapshot()
        now = _utc_now()
        if current and not force:
            try:
                checked = datetime.fromisoformat(current["checked_at"])
                if now - checked < REFRESH_INTERVAL:
                    return "not_due"
            except (KeyError, ValueError):
                pass
        latest = _latest()
        checked_at = now.isoformat(timespec="seconds")
        if current and latest["list_id"] == current.get("list_id"):
            with sqlite3.connect(DB_PATH, timeout=10) as conn:
                conn.execute("INSERT OR REPLACE INTO metadata(key, value) VALUES ('checked_at', ?)",
                             (checked_at,))
            return "unchanged"
        _import_list(latest, checked_at)
        return "updated"
