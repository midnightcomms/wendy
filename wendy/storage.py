"""SQLite persistence for scans and findings."""

from __future__ import annotations

import json
import hashlib
import ipaddress
import os
import re
import shutil
import sqlite3
import threading
import uuid
from datetime import datetime, timedelta, timezone
from email.message import Message
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urljoin, urlsplit

import sqlcipher3.dbapi2 as encrypted_sqlite

from .fingerprint import VERSION as FINGERPRINT_VERSION, compute_fingerprint
from .dns_records import classify_record
from .cookies import VERSION as COOKIE_INVENTORY_VERSION, capture_cookie_inventory
from .epss import MAX_CVES as EPSS_BATCH_SIZE, MAX_CVE_QUERY_CHARS, valid_cve
from .extractions import extract as extract_definitions
from .hosting import VERSION as HOSTING_VERSION, cookie_technology_components, inspect_hosting_cookies
from .image_preview import MAX_SOURCE_BYTES, extract_exif
from .risk import score_scan
from .rdap import (RESULT_VERSION as WHOIS_RESULT_VERSION,
                   nameserver_products, normalize_domain as normalize_whois_domain)
from .safe_browsing import classify_result, navigation_urls, threat_types
from .serving import VERSION as SERVING_VERSION, detect_serving
from .security_policy import CSP_HEADERS, parse_policy, source_host
from . import artifact_store, file_type, settings_store, tranco
from .technology import VERSION as TECHNOLOGY_VERSION
from .waf import VERSION as WAF_VERSION, detect_waf
from .user_agents import profile as user_agent_profile
from .network import validate_referrer
from .performance_har import analyze_har


DATA_DIR = Path(os.environ.get("APP_DATA_DIR", "data"))
DB_PATH = DATA_DIR / "scans.sqlite3"
_ORIGINAL_DATA_DIR = DATA_DIR
_DB_KEY: bytes | None = None
_UNLOCK_LOCK = threading.RLock()


class ScanRunningError(ValueError):
    """A requested deletion includes a scan currently being captured."""


def _user_agent_display(row: dict | sqlite3.Row) -> dict[str, Any]:
    name = row["user_agent_profile"]
    if name:
        return {"user_agent_label": user_agent_profile(name)["label"],
                "user_agent_icon_profile": name, "user_agent_inferred": False}
    # Before profile selection, Wendy's Docker image used Chromium on Linux.
    # Display that historical identity only inside this known container runtime.
    if os.environ.get("PLAYWRIGHT_BROWSERS_PATH") == "/ms-playwright" and os.environ.get("APP_DATA_DIR") == "/data":
        return {"user_agent_label": "Chromium on Linux (inferred)",
                "user_agent_icon_profile": "chromium", "user_agent_inferred": True}
    return {"user_agent_label": "Not recorded", "user_agent_icon_profile": None,
            "user_agent_inferred": False}


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def connect() -> sqlite3.Connection:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    encrypted = DATA_DIR == _ORIGINAL_DATA_DIR
    if encrypted and _DB_KEY is None:
        raise PermissionError("Wendy reports are locked until login")
    driver = encrypted_sqlite if encrypted else sqlite3
    conn = driver.connect(DB_PATH, timeout=30)
    if encrypted:
        conn.execute(f"PRAGMA key = \"x'{_DB_KEY.hex()}'\"")
    conn.row_factory = driver.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def unlock(key: bytes) -> None:
    """Unlock SQLCipher, migrate a legacy database, and seal legacy artifacts."""
    global _DB_KEY
    if len(key) != 32:
        raise ValueError("Invalid Wendy data key")
    with _UNLOCK_LOCK:
        if _DB_KEY is not None and _DB_KEY != key:
            raise PermissionError("The supplied key does not match the unlocked database")
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        artifact_store.set_root(DATA_DIR / "artifacts")
        legacy = DATA_DIR / "scans.sqlite3.legacy.tmp"
        if not DB_PATH.exists() and legacy.is_file():
            os.replace(legacy, DB_PATH)
        with DB_PATH.open("rb") if DB_PATH.is_file() else open(os.devnull, "rb") as header_file:
            legacy_plaintext = header_file.read(16) == b"SQLite format 3\x00"
        if legacy_plaintext:
            plaintext = sqlite3.connect(DB_PATH)
            try:
                plaintext.execute("PRAGMA wal_checkpoint(TRUNCATE)")
                original_count = plaintext.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
            finally:
                plaintext.close()
            temporary = DATA_DIR / "scans.sqlite3.encrypted.tmp"
            temporary.unlink(missing_ok=True)
            source = encrypted_sqlite.connect(DB_PATH, timeout=30)
            try:
                source.execute("ATTACH DATABASE ? AS encrypted KEY ?", (str(temporary), f"x'{key.hex()}'"))
                source.execute("SELECT sqlcipher_export('encrypted')")
                source.execute("DETACH DATABASE encrypted")
            finally:
                source.close()
            migrated = encrypted_sqlite.connect(temporary)
            try:
                migrated.execute(f"PRAGMA key = \"x'{key.hex()}'\"")
                if migrated.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                    raise ValueError("Encrypted database integrity check failed")
                if migrated.execute("SELECT COUNT(*) FROM scans").fetchone()[0] != original_count:
                    raise ValueError("Encrypted database scan count differs from original")
            finally:
                migrated.close()
            os.replace(DB_PATH, legacy)
            try:
                os.replace(temporary, DB_PATH)
            except Exception:
                os.replace(legacy, DB_PATH)
                raise
            legacy.unlink()
            for suffix in ("-wal", "-shm", "-journal"):
                (DATA_DIR / ("scans.sqlite3" + suffix)).unlink(missing_ok=True)
        elif legacy.is_file():
            legacy.unlink()  # An interrupted cleanup left the already-migrated database in place.
        _DB_KEY = key
        with connect() as check:
            check.execute("SELECT COUNT(*) FROM sqlite_master").fetchone()
        init_db()
        artifact_store.seal_existing()


def set_worker_key(key: bytes) -> None:
    """Open an already-migrated database in the isolated replay process."""
    global _DB_KEY
    if len(key) != 32:
        raise ValueError("Invalid Wendy data key")
    _DB_KEY = key
    artifact_store.set_root(DATA_DIR / "artifacts")
    with connect() as conn:
        conn.execute("SELECT COUNT(*) FROM sqlite_master").fetchone()


def init_db() -> None:
    with connect() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id TEXT PRIMARY KEY,
                target TEXT NOT NULL,
                host TEXT NOT NULL,
                user_agent_profile TEXT,
                user_agent TEXT,
                network_mode TEXT NOT NULL DEFAULT 'direct',
                referrer_url TEXT,
                target_attempts TEXT NOT NULL DEFAULT '[]',
                status TEXT NOT NULL DEFAULT 'queued',
                created_at TEXT NOT NULL,
                started_at TEXT,
                finished_at TEXT,
                error TEXT,
                resolved_ips TEXT NOT NULL DEFAULT '[]',
                connections TEXT NOT NULL DEFAULT '[]',
                final_url TEXT,
                status_code INTEGER,
                headers TEXT NOT NULL DEFAULT '{}',
                redirects TEXT NOT NULL DEFAULT '[]',
                raw_html_path TEXT,
                dom_path TEXT,
                screenshot_path TEXT,
                viewport_path TEXT,
                dom_text TEXT NOT NULL DEFAULT '',
                tls_json TEXT NOT NULL DEFAULT '{}',
                certificate_chain_path TEXT,
                favicon_path TEXT,
                favicon_url TEXT,
                favicon_sha256 TEXT,
                favicon_md5 TEXT,
                favicon_shodan INTEGER,
                site_fingerprint TEXT,
                fingerprint_features TEXT NOT NULL DEFAULT '[]',
                waf_json TEXT NOT NULL DEFAULT '{}',
                serving_json TEXT NOT NULL DEFAULT '{}',
                hosting_json TEXT NOT NULL DEFAULT '{}',
                cookies_json TEXT NOT NULL DEFAULT '{}',
                traffic_json TEXT NOT NULL DEFAULT '{}',
                browser_json TEXT NOT NULL DEFAULT '{}',
                performance_json TEXT NOT NULL DEFAULT '{}',
                surface_json TEXT NOT NULL DEFAULT '{}',
                extractions_json TEXT NOT NULL DEFAULT '{}',
                dast_json TEXT NOT NULL DEFAULT '{}',
                qr_json TEXT NOT NULL DEFAULT '{}',
                bulk_mode INTEGER NOT NULL DEFAULT 0,
                bulk_json TEXT NOT NULL DEFAULT '{}',
                tranco_rank INTEGER,
                tranco_domain TEXT,
                tranco_list_id TEXT,
                tranco_list_date TEXT,
                tranco_refreshed_at TEXT,
                lookup_errors TEXT NOT NULL DEFAULT '[]'
            );
            CREATE INDEX IF NOT EXISTS scans_created ON scans(created_at DESC);
            CREATE INDEX IF NOT EXISTS scans_host ON scans(host);
            CREATE TABLE IF NOT EXISTS components (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
                name TEXT NOT NULL,
                version TEXT,
                ecosystem TEXT,
                purl TEXT,
                cpe TEXT,
                source TEXT NOT NULL,
                evidence TEXT NOT NULL,
                confidence TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS components_scan ON components(scan_id);
            CREATE TABLE IF NOT EXISTS scan_technology_analysis (
                scan_id TEXT PRIMARY KEY REFERENCES scans(id) ON DELETE CASCADE,
                rule_version INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL DEFAULT 'queued',
                runtime_json TEXT NOT NULL DEFAULT '{}',
                findings_json TEXT NOT NULL DEFAULT '{}',
                analyzed_at TEXT,
                error TEXT
            );
            CREATE INDEX IF NOT EXISTS technology_analysis_queue ON scan_technology_analysis(status, scan_id);
            CREATE TABLE IF NOT EXISTS vulnerabilities (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
                component_id INTEGER REFERENCES components(id) ON DELETE CASCADE,
                vuln_id TEXT NOT NULL,
                cve_id TEXT,
                summary TEXT,
                severity TEXT,
                cvss_version TEXT,
                cvss_score REAL,
                cvss_vector TEXT,
                source TEXT NOT NULL,
                url TEXT,
                match_status TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS vulns_scan ON vulnerabilities(scan_id);
            CREATE TABLE IF NOT EXISTS scan_epss_enrichment (
                scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
                cve_id TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'queued',
                created_at TEXT NOT NULL,
                fetched_at TEXT,
                epss REAL,
                percentile REAL,
                score_date TEXT,
                error TEXT,
                PRIMARY KEY(scan_id, cve_id)
            );
            CREATE INDEX IF NOT EXISTS scan_epss_queue ON scan_epss_enrichment(status, created_at);
            CREATE TABLE IF NOT EXISTS epss_cache (
                cve_id TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                fetched_at TEXT NOT NULL,
                epss REAL,
                percentile REAL,
                score_date TEXT
            );
            CREATE TABLE IF NOT EXISTS scan_safe_browsing (
                scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
                url TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'queued',
                created_at TEXT NOT NULL,
                checked_at TEXT,
                expires_at TEXT,
                data TEXT NOT NULL DEFAULT '{}',
                error TEXT,
                PRIMARY KEY(scan_id, url)
            );
            CREATE INDEX IF NOT EXISTS scan_safe_browsing_queue ON scan_safe_browsing(status, created_at);
            CREATE TABLE IF NOT EXISTS safe_browsing_cache (
                url TEXT PRIMARY KEY,
                checked_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                data TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS urlscan_cache (
                scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
                cache_key TEXT NOT NULL,
                fetched_at TEXT NOT NULL,
                result TEXT NOT NULL,
                PRIMARY KEY(scan_id, cache_key)
            );
            CREATE VIRTUAL TABLE IF NOT EXISTS scan_fts USING fts5(scan_id UNINDEXED, target, dom_text);
            CREATE VIRTUAL TABLE IF NOT EXISTS urlscan_fts USING fts5(scan_id UNINDEXED, cache_key UNINDEXED, values_text);
            CREATE TABLE IF NOT EXISTS http_responses (
                scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
                response_index INTEGER NOT NULL,
                response_url TEXT NOT NULL,
                status_code INTEGER,
                resource_type TEXT NOT NULL,
                is_main INTEGER NOT NULL,
                capture_mode TEXT NOT NULL,
                body_sha1 TEXT,
                body_size INTEGER,
                body_path TEXT,
                duration_ms REAL,
                body_error TEXT,
                exif_json TEXT,
                type_json TEXT,
                PRIMARY KEY(scan_id, response_index)
            );
            CREATE INDEX IF NOT EXISTS http_responses_sha1 ON http_responses(body_sha1);
            CREATE TABLE IF NOT EXISTS response_headers (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
                response_index INTEGER NOT NULL,
                response_url TEXT NOT NULL,
                status_code INTEGER,
                resource_type TEXT NOT NULL,
                is_main INTEGER NOT NULL,
                field_index INTEGER NOT NULL,
                name TEXT NOT NULL,
                value TEXT NOT NULL,
                capture_mode TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS response_headers_scan ON response_headers(scan_id, response_index, field_index);
            CREATE VIRTUAL TABLE IF NOT EXISTS response_header_fts USING fts5(
                scan_id UNINDEXED, response_url, resource_type, status_code, name, value
            );
            CREATE TABLE IF NOT EXISTS ip_enrichment_cache (
                ip TEXT PRIMARY KEY,
                fetched_at TEXT NOT NULL,
                data TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS scan_ip_enrichment (
                scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
                ip TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'queued',
                created_at TEXT NOT NULL,
                fetched_at TEXT,
                data TEXT NOT NULL DEFAULT '{}',
                error TEXT,
                PRIMARY KEY(scan_id, ip)
            );
            CREATE INDEX IF NOT EXISTS scan_ip_enrichment_queue ON scan_ip_enrichment(status, created_at);
            CREATE VIRTUAL TABLE IF NOT EXISTS ip_enrichment_fts USING fts5(scan_id UNINDEXED, ip UNINDEXED, values_text);
            CREATE TABLE IF NOT EXISTS shodan_cache (
                ip TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                fetched_at TEXT NOT NULL,
                data TEXT NOT NULL DEFAULT '{}'
            );
            CREATE TABLE IF NOT EXISTS scan_shodan_enrichment (
                scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
                ip TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'queued',
                created_at TEXT NOT NULL,
                fetched_at TEXT,
                data TEXT NOT NULL DEFAULT '{}',
                error TEXT,
                PRIMARY KEY(scan_id, ip)
            );
            CREATE INDEX IF NOT EXISTS scan_shodan_queue ON scan_shodan_enrichment(status, created_at);
            CREATE TABLE IF NOT EXISTS scan_whois_enrichment (
                scan_id TEXT PRIMARY KEY REFERENCES scans(id) ON DELETE CASCADE,
                domain TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'queued',
                created_at TEXT NOT NULL,
                fetched_at TEXT,
                data TEXT NOT NULL DEFAULT '{}',
                error TEXT
            );
            CREATE INDEX IF NOT EXISTS scan_whois_queue ON scan_whois_enrichment(status, created_at);
            CREATE TABLE IF NOT EXISTS whois_cache (
                domain TEXT PRIMARY KEY,
                fetched_at TEXT NOT NULL,
                data TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS scan_dns_enrichment (
                scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
                domain TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'queued',
                created_at TEXT NOT NULL,
                fetched_at TEXT,
                data TEXT NOT NULL DEFAULT '{}',
                error TEXT,
                PRIMARY KEY(scan_id, domain)
            );
            CREATE INDEX IF NOT EXISTS scan_dns_queue ON scan_dns_enrichment(status, created_at);
            CREATE TABLE IF NOT EXISTS search_docs (
                id INTEGER PRIMARY KEY,
                scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
                source TEXT NOT NULL,
                pivot TEXT NOT NULL,
                value TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS search_docs_source ON search_docs(scan_id, source);
            CREATE VIRTUAL TABLE IF NOT EXISTS search_fts USING fts5(value, content='search_docs', content_rowid='id');
            CREATE TRIGGER IF NOT EXISTS search_docs_ai AFTER INSERT ON search_docs BEGIN
                INSERT INTO search_fts(rowid, value) VALUES (new.id, new.value);
            END;
            CREATE TRIGGER IF NOT EXISTS search_docs_ad AFTER DELETE ON search_docs BEGIN
                INSERT INTO search_fts(search_fts, rowid, value) VALUES ('delete', old.id, old.value);
            END;
            CREATE TABLE IF NOT EXISTS search_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            """
        )
        conn.execute("DROP TABLE IF EXISTS rl_cache")
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(scans)")}
        if "user_agent_profile" not in columns:
            conn.execute("ALTER TABLE scans ADD COLUMN user_agent_profile TEXT")
        if "user_agent" not in columns:
            conn.execute("ALTER TABLE scans ADD COLUMN user_agent TEXT")
        if "network_mode" not in columns:
            conn.execute("ALTER TABLE scans ADD COLUMN network_mode TEXT NOT NULL DEFAULT 'direct'")
        if "referrer_url" not in columns:
            conn.execute("ALTER TABLE scans ADD COLUMN referrer_url TEXT")
        if "tls_json" not in columns:
            conn.execute("ALTER TABLE scans ADD COLUMN tls_json TEXT NOT NULL DEFAULT '{}'")
        if "certificate_chain_path" not in columns:
            conn.execute("ALTER TABLE scans ADD COLUMN certificate_chain_path TEXT")
        for name in ("favicon_path", "favicon_url", "favicon_sha256", "favicon_md5", "favicon_shodan"):
            if name not in columns:
                conn.execute(f"ALTER TABLE scans ADD COLUMN {name} {'INTEGER' if name == 'favicon_shodan' else 'TEXT'}")
        if "site_fingerprint" not in columns:
            conn.execute("ALTER TABLE scans ADD COLUMN site_fingerprint TEXT")
        if "fingerprint_features" not in columns:
            conn.execute("ALTER TABLE scans ADD COLUMN fingerprint_features TEXT NOT NULL DEFAULT '[]'")
        if "waf_json" not in columns:
            conn.execute("ALTER TABLE scans ADD COLUMN waf_json TEXT NOT NULL DEFAULT '{}'")
        if "serving_json" not in columns:
            conn.execute("ALTER TABLE scans ADD COLUMN serving_json TEXT NOT NULL DEFAULT '{}'")
        if "hosting_json" not in columns:
            conn.execute("ALTER TABLE scans ADD COLUMN hosting_json TEXT NOT NULL DEFAULT '{}'")
        if "cookies_json" not in columns:
            conn.execute("ALTER TABLE scans ADD COLUMN cookies_json TEXT NOT NULL DEFAULT '{}'")
        if "traffic_json" not in columns:
            conn.execute("ALTER TABLE scans ADD COLUMN traffic_json TEXT NOT NULL DEFAULT '{}'")
        if "browser_json" not in columns:
            conn.execute("ALTER TABLE scans ADD COLUMN browser_json TEXT NOT NULL DEFAULT '{}'")
        if "performance_json" not in columns:
            conn.execute("ALTER TABLE scans ADD COLUMN performance_json TEXT NOT NULL DEFAULT '{}'")
        if "surface_json" not in columns:
            conn.execute("ALTER TABLE scans ADD COLUMN surface_json TEXT NOT NULL DEFAULT '{}'")
        if "extractions_json" not in columns:
            conn.execute("ALTER TABLE scans ADD COLUMN extractions_json TEXT NOT NULL DEFAULT '{}'")
        if "dast_json" not in columns:
            conn.execute("ALTER TABLE scans ADD COLUMN dast_json TEXT NOT NULL DEFAULT '{}'")
        if "qr_json" not in columns:
            conn.execute("ALTER TABLE scans ADD COLUMN qr_json TEXT NOT NULL DEFAULT '{}'")
        if "bulk_mode" not in columns:
            conn.execute("ALTER TABLE scans ADD COLUMN bulk_mode INTEGER NOT NULL DEFAULT 0")
        if "bulk_json" not in columns:
            conn.execute("ALTER TABLE scans ADD COLUMN bulk_json TEXT NOT NULL DEFAULT '{}'")
        for name, kind in (("tranco_rank", "INTEGER"), ("tranco_domain", "TEXT"),
                           ("tranco_list_id", "TEXT"), ("tranco_list_date", "TEXT"),
                           ("tranco_refreshed_at", "TEXT")):
            if name not in columns:
                conn.execute(f"ALTER TABLE scans ADD COLUMN {name} {kind}")
        conn.execute("CREATE INDEX IF NOT EXISTS scans_tranco_rank ON scans(tranco_rank)")
        conn.execute("CREATE INDEX IF NOT EXISTS scans_site_fingerprint ON scans(site_fingerprint)")
        conn.execute("CREATE INDEX IF NOT EXISTS scans_favicon_sha256 ON scans(favicon_sha256)")
        conn.execute("CREATE INDEX IF NOT EXISTS scans_favicon_md5 ON scans(favicon_md5)")
        conn.execute("CREATE INDEX IF NOT EXISTS scans_favicon_shodan ON scans(favicon_shodan)")
        if "lookup_errors" not in columns:
            conn.execute("ALTER TABLE scans ADD COLUMN lookup_errors TEXT NOT NULL DEFAULT '[]'")
        if "target_attempts" not in columns:
            conn.execute("ALTER TABLE scans ADD COLUMN target_attempts TEXT NOT NULL DEFAULT '[]'")
        vulnerability_columns = {row["name"] for row in conn.execute("PRAGMA table_info(vulnerabilities)")}
        for name, kind in (("cvss_version", "TEXT"), ("cvss_score", "REAL"), ("cvss_vector", "TEXT")):
            if name not in vulnerability_columns:
                conn.execute(f"ALTER TABLE vulnerabilities ADD COLUMN {name} {kind}")
        response_columns = {row["name"] for row in conn.execute("PRAGMA table_info(http_responses)")}
        if "body_path" not in response_columns:
            conn.execute("ALTER TABLE http_responses ADD COLUMN body_path TEXT")
        if "duration_ms" not in response_columns:
            conn.execute("ALTER TABLE http_responses ADD COLUMN duration_ms REAL")
        if "exif_json" not in response_columns:
            conn.execute("ALTER TABLE http_responses ADD COLUMN exif_json TEXT")
        if "type_json" not in response_columns:
            conn.execute("ALTER TABLE http_responses ADD COLUMN type_json TEXT")
        conn.execute("UPDATE scans SET status='queued', started_at=NULL WHERE status='running'")
        conn.execute("UPDATE scan_ip_enrichment SET status='queued' WHERE status='running'")
        conn.execute("UPDATE scan_shodan_enrichment SET status='queued' WHERE status='running'")
        conn.execute("UPDATE scan_dns_enrichment SET status='queued' WHERE status='running'")
        conn.execute("UPDATE scan_whois_enrichment SET status='queued' WHERE status='running'")
        conn.execute("""UPDATE scan_whois_enrichment SET status='queued', error=NULL
            WHERE (status='not_found' AND (error IS NULL OR error NOT LIKE 'WHOIS %'))
               OR (status='failed' AND error LIKE 'No RDAP service is published%')""")
        conn.execute("UPDATE scan_epss_enrichment SET status='queued' WHERE status='running'")
        conn.execute("UPDATE scan_safe_browsing SET status='queued' WHERE status='running'")
        conn.execute("UPDATE scan_technology_analysis SET status='queued' WHERE status='running'")
        conn.execute("UPDATE scans SET qr_json=json_set(qr_json, '$.status', 'queued') "
                     "WHERE json_extract(qr_json, '$.status')='running'")
        conn.execute("UPDATE scans SET bulk_json=json_set(bulk_json, '$.status', 'queued') "
                     "WHERE json_extract(bulk_json, '$.status')='running'")
        conn.execute("UPDATE scans SET bulk_json=json_set(bulk_json, '$.type_status', 'queued') "
                     "WHERE json_extract(bulk_json, '$.type_status')='running'")
        conn.execute("UPDATE scans SET bulk_json=json_set(bulk_json, '$.yara.status', 'queued') "
                     "WHERE json_extract(bulk_json, '$.yara.status')='running'")
        conn.execute("""INSERT OR IGNORE INTO scan_technology_analysis(scan_id)
            SELECT id FROM scans WHERE status='completed'""")
        conn.execute("""UPDATE scan_technology_analysis SET status='queued', error=NULL
            WHERE rule_version<? AND scan_id IN (SELECT id FROM scans WHERE status='completed')""",
            (TECHNOLOGY_VERSION,))
        conn.execute("DELETE FROM safe_browsing_cache WHERE expires_at<=?", (now(),))
        reclassified_scans = set()
        for row in conn.execute("SELECT scan_id, domain, data FROM scan_dns_enrichment WHERE status='completed'").fetchall():
            data = json.loads(row["data"])
            changed = False
            for snapshot in [data, *data.get("resolvers", {}).values()]:
                for kind, records in snapshot.get("records", {}).items():
                    for record in records:
                        if kind == "MX" and record.get("value") == "":
                            record["value"] = "."
                            changed = True
                        labels = classify_record(kind, record["value"])
                        if any(record.get(key) != value for key, value in labels.items()):
                            record.update(labels)
                            changed = True
            if changed:
                conn.execute("UPDATE scan_dns_enrichment SET data=? WHERE scan_id=? AND domain=?",
                             (json.dumps(data), row["scan_id"], row["domain"]))
                reclassified_scans.add(row["scan_id"])
        for scan_id in reclassified_scans:
            _index_dns(conn, scan_id)
        for row in conn.execute("""SELECT d.scan_id, d.domain, d.data FROM scan_dns_enrichment d
            JOIN scans s ON s.id=d.scan_id WHERE d.status='completed' AND s.network_mode='direct'""").fetchall():
            sources = json.loads(row["data"]).get("resolvers", {})
            if any(source not in sources for source in ("local", "cloudflare", "google", "opendns")):
                conn.execute("UPDATE scan_dns_enrichment SET status='queued' WHERE scan_id=? AND domain=?",
                             (row["scan_id"], row["domain"]))
                _index_dns(conn, row["scan_id"])
        conn.execute("INSERT INTO scan_fts (scan_id, target, dom_text) SELECT s.id, s.target, s.dom_text FROM scans s WHERE NOT EXISTS (SELECT 1 FROM scan_fts f WHERE f.scan_id=s.id)")
        conn.execute("INSERT INTO urlscan_fts (scan_id, cache_key, values_text) SELECT u.scan_id, u.cache_key, u.result FROM urlscan_cache u WHERE NOT EXISTS (SELECT 1 FROM urlscan_fts f WHERE f.scan_id=u.scan_id AND f.cache_key=u.cache_key)")
        # Older scans retained merged main-page headers but did not record individual responses.
        for row in conn.execute("""SELECT id, final_url, target, status_code, headers FROM scans s
            WHERE status='completed' AND NOT EXISTS
            (SELECT 1 FROM response_headers h WHERE h.scan_id=s.id)""").fetchall():
            fields = json.loads(row["headers"])
            if fields:
                pairs = []
                for name, value in fields.items():
                    values = value.split("\n") if name.lower() == "set-cookie" else [value]
                    pairs.extend({"name": name, "value": item} for item in values)
                _insert_response_headers(conn, row["id"], [{
                    "url": row["final_url"] or row["target"], "status_code": row["status_code"],
                    "resource_type": "document", "is_main": True, "headers": pairs,
                    "capture_mode": "legacy-main",
                }])
        for row in conn.execute("SELECT id, resolved_ips, connections FROM scans WHERE network_mode='direct'").fetchall():
            ips = set(json.loads(row["resolved_ips"]))
            ips.update(item.get("ip") for item in json.loads(row["connections"]))
            _queue_ip_enrichment(conn, row["id"], ips)
            _queue_shodan_enrichment(conn, row["id"], ips)
        conn.execute("""INSERT OR IGNORE INTO http_responses
            (scan_id, response_index, response_url, status_code, resource_type, is_main, capture_mode)
            SELECT scan_id, response_index, MIN(response_url), MIN(status_code), MIN(resource_type),
                   MAX(is_main), MIN(capture_mode) FROM response_headers
            GROUP BY scan_id, response_index""")
        for row in conn.execute("""SELECT id FROM scans WHERE status='completed'
            AND (serving_json='{}' OR json_extract(serving_json, '$.version') IS NOT ?)""",
            (SERVING_VERSION,)).fetchall():
            serving = _serving_for_scan(conn, row["id"])
            conn.execute("UPDATE scans SET serving_json=? WHERE id=?", (json.dumps(serving), row["id"]))
            _index_headers(conn, row["id"])
        for row in conn.execute("""SELECT r.scan_id, r.response_index, s.raw_html_path
            FROM http_responses r JOIN scans s ON s.id=r.scan_id
            WHERE r.is_main=1 AND r.response_url=s.final_url
              AND r.body_path IS NULL AND s.raw_html_path IS NOT NULL""").fetchall():
            try:
                with artifact_store.open_gzip(row["raw_html_path"]) as handle:
                    body = handle.read()
                conn.execute("""UPDATE http_responses SET body_sha1=?, body_size=?, body_path=?, body_error=NULL
                    WHERE scan_id=? AND response_index=?""",
                    (hashlib.sha1(body, usedforsecurity=False).hexdigest(), len(body), row["raw_html_path"], row["scan_id"], row["response_index"]))
            except (OSError, EOFError):
                pass
        for row in conn.execute("SELECT id, target, final_url, connections FROM scans WHERE status='completed' AND network_mode='direct'").fetchall():
            domains = {_domain_from_url(row["target"]), _domain_from_url(row["final_url"] or "")}
            domains.update(item.get("host") for item in json.loads(row["connections"]))
            domains.update(_domain_from_url(item["response_url"]) for item in conn.execute(
                "SELECT response_url FROM http_responses WHERE scan_id=?", (row["id"],)))
            _queue_dns_enrichment(conn, row["id"], domains)
        for row in conn.execute("SELECT id, host FROM scans WHERE network_mode='direct'").fetchall():
            _queue_whois_enrichment(conn, row["id"], row["host"])
        for row in conn.execute("SELECT scan_id FROM scan_whois_enrichment WHERE status='completed'").fetchall():
            _index_whois(conn, row["scan_id"])
        for row in conn.execute("SELECT DISTINCT scan_id FROM vulnerabilities WHERE cve_id LIKE 'CVE-%'").fetchall():
            _sync_epss_queue(conn, row["scan_id"])
        version = conn.execute("SELECT value FROM search_meta WHERE key='version'").fetchone()
        if version is None or version["value"] != "27":
            conn.execute("DELETE FROM search_docs")
            for row in conn.execute("SELECT id FROM scans").fetchall():
                scan_id = row["id"]
                _index_scan_metadata(conn, scan_id)
                _index_content(conn, scan_id)
                _index_findings(conn, scan_id)
                _index_epss(conn, scan_id)
                _index_safe_browsing(conn, scan_id)
                _index_headers(conn, scan_id)
                _index_ip_intel(conn, scan_id)
                _index_shodan(conn, scan_id)
                _index_dns(conn, scan_id)
                _index_urlscan(conn, scan_id)
                _index_traffic(conn, scan_id)
                _index_browser(conn, scan_id)
                _index_performance(conn, scan_id)
                _index_surface(conn, scan_id)
                _index_extractions(conn, scan_id)
            conn.execute("INSERT OR REPLACE INTO search_meta(key, value) VALUES ('version', '27')")


def _fingerprint_archived_html(path: str, page_url: str) -> tuple[str | None, list[str]]:
    with artifact_store.open_gzip(path) as handle:
        content = handle.read(8 * 1024 * 1024 + 1)
    if len(content) > 8 * 1024 * 1024:
        raise ValueError("Archived HTML exceeds fingerprint size limit")
    return compute_fingerprint(content.decode("utf-8", errors="replace"), page_url)


def backfill_site_fingerprints() -> int:
    """Upgrade archived HTML fingerprints to the current version without blocking startup."""
    with connect() as conn:
        rows = conn.execute("""SELECT id, raw_html_path, final_url, target FROM scans
            WHERE status='completed' AND (site_fingerprint IS NULL OR site_fingerprint NOT LIKE ?)
              AND raw_html_path IS NOT NULL""", (FINGERPRINT_VERSION + ':%',)).fetchall()
    count = 0
    for row in rows:
        try:
            digest, features = _fingerprint_archived_html(row["raw_html_path"], row["final_url"] or row["target"])
            if digest:
                update_scan(row["id"], site_fingerprint=digest, fingerprint_features=features)
                count += 1
        except (OSError, EOFError, ValueError):
            continue
    return count


def _scan_waf(scan_id: str, final_url: str, target: str, headers: dict) -> dict:
    fields = all_response_headers(scan_id)
    if not fields:
        fields = [{"response_index": 0, "response_url": final_url or target, "status_code": None,
                   "name": name, "value": value} for name, value in headers.items()]
    return detect_waf(final_url or target, target, fields, waf_response_bodies(scan_id))


def backfill_waf_detection() -> int:
    """Classify retained first-party responses on scans captured before WAF3."""
    with connect() as conn:
        rows = conn.execute("SELECT id, final_url, target, headers, waf_json FROM scans WHERE status='completed'").fetchall()
    count = 0
    for row in rows:
        if json.loads(row["waf_json"]).get("version") == WAF_VERSION:
            continue
        result = _scan_waf(row["id"], row["final_url"] or row["target"], row["target"], json.loads(row["headers"]))
        update_scan(row["id"], waf_json=result)
        count += 1
    return count


def _saved_browser_cookies(hosting: dict) -> list[dict]:
    """Preserve browser-only cookie observations when archived reports are reclassified."""
    return [{"name": cookie["name"], "domain": cookie["domain"], "path": cookie["path"],
             "secure": cookie["secure"], "httpOnly": cookie["http_only"],
             "sameSite": cookie["same_site"]}
            for cookie in hosting.get("cookies", []) if "browser" in cookie.get("sources", [])]


def _scan_hosting(scan_id: str, final_url: str, target: str, headers: dict,
                  browser_cookies: list[dict] | None = None) -> dict:
    fields = all_response_headers(scan_id)
    if not fields:
        fields = [{"response_url": final_url or target, "status_code": None,
                   "name": name, "value": value} for name, value in headers.items()]
    return inspect_hosting_cookies(final_url or target, target, fields, browser_cookies)


def add_cookie_components(scan_id: str, hosting: dict) -> int:
    """Add unversioned runtime findings without disturbing existing CVE references."""
    additions = cookie_technology_components(hosting)
    if not additions:
        return 0
    count = 0
    with connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        for component in additions:
            exists = conn.execute("SELECT 1 FROM components WHERE scan_id=? AND lower(name)=? LIMIT 1",
                                  (scan_id, component["name"].lower())).fetchone()
            if exists:
                continue
            conn.execute("""INSERT INTO components
                (scan_id, name, version, ecosystem, purl, cpe, source, evidence, confidence)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (scan_id, component["name"], component["version"], component["ecosystem"],
                 component["purl"], component["cpe"], component["source"],
                 component["evidence"], component["confidence"]))
            count += 1
        if count:
            _index_findings(conn, scan_id)
    return count


def backfill_hosting_detection() -> int:
    """Reclassify archived cookies and add application runtime components."""
    with connect() as conn:
        rows = conn.execute("""SELECT id, final_url, target, headers, hosting_json
            FROM scans WHERE status='completed'""").fetchall()
    count = 0
    for row in rows:
        previous = json.loads(row["hosting_json"])
        if previous.get("version") == HOSTING_VERSION:
            add_cookie_components(row["id"], previous)
            continue
        result = _scan_hosting(row["id"], row["final_url"] or row["target"],
                               row["target"], json.loads(row["headers"]),
                               _saved_browser_cookies(previous))
        update_scan(row["id"], hosting_json=result)
        add_cookie_components(row["id"], result)
        count += 1
    return count


def _scan_cookie_inventory(scan_id: str, hosting: dict) -> dict:
    fields = all_response_headers(scan_id)
    if not fields:
        with connect() as conn:
            scan = conn.execute("SELECT final_url, target, headers FROM scans WHERE id=?", (scan_id,)).fetchone()
        if scan:
            for name, value in json.loads(scan["headers"]).items():
                if name.lower() == "set-cookie":
                    for line in value.split("\n"):
                        fields.append({"response_url": scan["final_url"] or scan["target"],
                                       "name": name, "value": line, "status_code": None})
    browser = _saved_browser_cookies(hosting)
    coverage = "archived-response-and-saved-browser" if browser else "archived-response"
    return capture_cookie_inventory(fields, browser, coverage=coverage)


def backfill_cookie_inventory() -> int:
    """Recover archived cookie names and attributes from saved responses."""
    with connect() as conn:
        rows = conn.execute("SELECT id, cookies_json, hosting_json FROM scans WHERE status='completed'").fetchall()
    count = 0
    for row in rows:
        if json.loads(row["cookies_json"]).get("version") == COOKIE_INVENTORY_VERSION:
            continue
        inventory = _scan_cookie_inventory(row["id"], json.loads(row["hosting_json"]))
        update_scan(row["id"], cookies_json=inventory)
        count += 1
    return count


def _replace_search_source(conn: sqlite3.Connection, scan_id: str, source: str,
                           entries: list[tuple[str, str]]) -> None:
    conn.execute("DELETE FROM search_docs WHERE scan_id=? AND source=?", (scan_id, source))
    conn.executemany("INSERT INTO search_docs(scan_id, source, pivot, value) VALUES (?, ?, ?, ?)",
                     ((scan_id, source, pivot, str(value)) for pivot, value in entries if value is not None and str(value).strip()))


def _add_url(entries: list[tuple[str, str]], value: str | None) -> None:
    if not value:
        return
    entries.append(("url", value))
    try:
        host = urlsplit(value).hostname
    except ValueError:
        host = None
    if host:
        entries.append(("domain", host))


def _flatten(value: Any, prefix: str = ""):
    if isinstance(value, dict):
        for key, item in value.items():
            yield from _flatten(item, f"{prefix}.{key}" if prefix else str(key))
    elif isinstance(value, list):
        for item in value:
            yield from _flatten(item, prefix)
    elif value is not None and value != "":
        yield prefix, str(value)


def _index_scan_metadata(conn: sqlite3.Connection, scan_id: str) -> None:
    row = conn.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
    if not row:
        return
    entries: list[tuple[str, str]] = []
    for key in ("id", "target", "host", "status", "created_at", "started_at", "finished_at",
                "error", "final_url", "status_code", "favicon_url"):
        if row[key] is not None:
            entries.append(("site", f"{key} {row[key]}"))
    entries.append(("domain", row["host"]))
    if row["tranco_list_id"]:
        entries.append(("tranco", f"list {row['tranco_list_id']} {row['tranco_list_date']}"))
        if row["tranco_rank"] is not None:
            entries.append(("tranco", f"rank {row['tranco_rank']} {row['tranco_domain']}"))
            entries.append(("tranco", str(row["tranco_rank"])))
            entries.append(("domain", row["tranco_domain"]))
    entries.append(("route", row["network_mode"]))
    if row["referrer_url"]:
        entries.append(("referrer", row["referrer_url"]))
    if row["user_agent_profile"]:
        entries.append(("agent", f"{row['user_agent_profile']} {user_agent_profile(row['user_agent_profile'])['label']}"))
    elif _user_agent_display(row)["user_agent_inferred"]:
        entries.append(("agent", "Chromium Linux inferred legacy"))
    if row["user_agent"]:
        entries.append(("agent", row["user_agent"]))
    for key in ("target", "final_url", "favicon_url"):
        _add_url(entries, row[key])
    for ip in json.loads(row["resolved_ips"]):
        entries.append(("ip", ip))
    for item in json.loads(row["connections"]):
        for key, value in _flatten(item):
            entries.append(("network", f"{key} {value}"))
            if key.endswith("ip"):
                entries.append(("ip", value))
            elif key.endswith("host"):
                entries.append(("domain", value))
            elif key.endswith("url"):
                _add_url(entries, value)
    for item in json.loads(row["redirects"]):
        for key, value in _flatten(item):
            entries.append(("site", f"redirect.{key} {value}"))
            if key.endswith("url"):
                _add_url(entries, value)
    for item in json.loads(row["target_attempts"]):
        for key, value in _flatten(item):
            entries.append(("site", f"attempt.{key} {value}"))
            if key.endswith("url"):
                _add_url(entries, value)
    for key, value in json.loads(row["headers"]).items():
        entries.append(("header", f"{key} {value}"))
    tls = json.loads(row["tls_json"])
    for key, value in _flatten(tls):
        entries.append(("tls", f"{key} {value}"))
        if key.startswith("certificate."):
            entries.append(("cert", f"{key} {value}"))
        if "dns_sans" in key:
            entries.append(("domain", value))
        if key == "probe_ip":
            entries.append(("ip", value))
        if key in {"ja3s", "ja3s_raw", "ja4s", "ja4s_raw"}:
            entries.append(("ja3s" if key.startswith("ja3") else "ja4s", value))
    for key in ("favicon_sha256", "favicon_md5", "favicon_shodan"):
        if row[key] is not None:
            entries.append(("favicon", str(row[key])))
    if row["site_fingerprint"]:
        entries.append(("fingerprint", row["site_fingerprint"]))
    for feature in json.loads(row["fingerprint_features"]):
        entries.append(("fingerprint", feature))
    hosting = json.loads(row["hosting_json"])
    if hosting.get("version"):
        for provider in hosting.get("providers", []):
            entries.append(("hosting", f"{provider['name']} {provider['service']}"))
            for item in provider.get("evidence", []):
                entries.append(("hosting", item["cookie"]))
        for cookie in hosting.get("cookies", []):
            entries.append(("cookie", f"{cookie['name']} {cookie['domain']} {cookie['path']}"))
    inventory = json.loads(row["cookies_json"])
    for cookie in inventory.get("cookies", []):
        searchable = [cookie["name"], cookie["domain"], cookie["path"],
                      *cookie.get("sources", []), *cookie.get("response_urls", [])]
        searchable.extend(name for name, key in (("Secure", "secure"), ("HttpOnly", "http_only"),
                                                  ("Partitioned", "partitioned")) if cookie.get(key))
        entries.append(("cookie", " ".join(searchable)))
    for key, value in _flatten(json.loads(row["lookup_errors"])):
        entries.append(("site", f"lookup_error {value}"))
    for finding in json.loads(row["dast_json"]).get("findings", []):
        entries.append(("dast", " ".join(str(finding.get(key) or "") for key in
                                      ("rule", "title", "severity", "confidence", "basis", "evidence", "response_url", "cve_id", "assessment", "patch_status"))))
        if finding.get("cve_id"):
            entries.append(("cve", str(finding["cve_id"])))
        guidance = finding.get("owasp") or {}
        if guidance:
            entries.append(("owasp", " ".join(str(guidance.get(key) or "") for key in
                                          ("category", "category_name", "test_id", "test_url"))))
    for finding in json.loads(row["qr_json"]).get("items", []):
        entries.append(("qr", finding["url"]))
        _add_url(entries, finding["url"])
        for reference in finding.get("references", []):
            if reference.get("image_url"):
                entries.append(("qr", reference["image_url"]))
    for item in json.loads(row["bulk_json"]).get("items", []):
        entries.append(("file", " ".join(str(item.get(key) or "") for key in
                       ("name", "url", "content_type", "file_type", "content_mime", "filename_mime", "type_source"))))
        _add_url(entries, item.get("url"))
        if item.get("sha1"):
            entries.append(("sha1", item["sha1"]))
        if item.get("sha256"):
            entries.append(("sha256", item["sha256"]))
        for match in item.get("yara", {}).get("matches", []):
            entries.append(("yara", " ".join(str(value or "") for value in
                           (item.get("name"), item.get("sha1"), match.get("rule"),
                            match.get("author"), match.get("description"), match.get("level"),
                            match.get("severity"), match.get("reference"), match.get("license"),
                            " ".join(match.get("tags", [])), match.get("source")))))
        for entry in item.get("indicators", {}).get("domains", []):
            value = entry.get("value")
            if value:
                entries.append(("domain", value))
                entries.append(("file", f"{item.get('name', '')} {value}"))
        for entry in item.get("indicators", {}).get("urls", []):
            value = entry.get("value")
            if value:
                _add_url(entries, value)
                entries.append(("file", f"{item.get('name', '')} {value}"))
    _replace_search_source(conn, scan_id, "metadata", entries)


def _index_content(conn: sqlite3.Connection, scan_id: str) -> None:
    row = conn.execute("SELECT dom_text, raw_html_path, dom_path FROM scans WHERE id=?", (scan_id,)).fetchone()
    if not row:
        return
    entries = [("content", row["dom_text"])]
    for key in ("raw_html_path", "dom_path"):
        if row[key]:
            try:
                with artifact_store.open_gzip_text(row[key]) as handle:
                    entries.append(("content", handle.read()))
            except (OSError, EOFError):
                pass
    _replace_search_source(conn, scan_id, "content", entries)


def _index_technology(conn: sqlite3.Connection, scan_id: str) -> None:
    row = conn.execute("SELECT findings_json FROM scan_technology_analysis WHERE scan_id=?", (scan_id,)).fetchone()
    entries = []
    if row:
        result = json.loads(row["findings_json"])
        for finding in result.get("findings", []):
            entries.append(("technology", " ".join(str(finding.get(key) or "") for key in
                            ("name", "category", "scope", "version", "confidence"))))
            for item in finding.get("evidence", []):
                entries.append(("technology", " ".join(str(item.get(key) or "") for key in
                                ("rule", "kind", "scope", "excerpt", "url", "sha1"))))
                _add_url(entries, item.get("url"))
        for finding in result.get("api_keys", {}).get("findings", []):
            entries.append(("apikey", f"{finding['type']} {finding['sha256']} {finding['confidence']}"))
            for location in finding.get("locations", []):
                entries.append(("apikey", " ".join(str(location.get(key) or "") for key in
                                ("source", "host", "field", "key_name"))))
    _replace_search_source(conn, scan_id, "technology", entries)


def _index_findings(conn: sqlite3.Connection, scan_id: str) -> None:
    entries = []
    for row in conn.execute("SELECT * FROM components WHERE scan_id=?", (scan_id,)):
        entries.append(("component", f"{row['name']} {row['version'] or ''}"))
        for key, value in dict(row).items():
            if key not in {"scan_id"} and value is not None:
                entries.append(("component", f"{key} {value}"))
                if key == "evidence":
                    _add_url(entries, value)
    for row in conn.execute("SELECT * FROM vulnerabilities WHERE scan_id=?", (scan_id,)):
        for key, value in dict(row).items():
            if key != "scan_id" and value is not None:
                entries.append(("cve", f"{key} {value}"))
                if key == "url":
                    _add_url(entries, value)
    _replace_search_source(conn, scan_id, "findings", entries)


def _index_epss(conn: sqlite3.Connection, scan_id: str) -> None:
    entries = []
    for row in conn.execute("SELECT * FROM scan_epss_enrichment WHERE scan_id=?", (scan_id,)):
        entries.append(("epss", row["cve_id"]))
        if row["status"] == "completed":
            entries.append(("epss", f"{row['cve_id']} probability {row['epss']} percentile {row['percentile']} date {row['score_date']}"))
            entries.append(("cve", f"{row['cve_id']} EPSS {row['epss']} {row['score_date']}"))
    _replace_search_source(conn, scan_id, "epss", entries)


def _index_safe_browsing(conn: sqlite3.Connection, scan_id: str) -> None:
    entries = []
    for row in conn.execute("SELECT url, status, checked_at, expires_at, data, error FROM scan_safe_browsing WHERE scan_id=?", (scan_id,)):
        entries.append(("safebrowsing", f"{row['url']} {row['status']} {row['checked_at'] or ''} {row['expires_at'] or ''} {row['error'] or ''}"))
        data = json.loads(row["data"])
        category = classify_result(row["status"], data.get("matches", []))
        entries.append(("safebrowsing", f"{row['url']} {category}"))
        if data.get("cache_duration"):
            entries.append(("safebrowsing", f"cache duration {data['cache_duration']}"))
        if row["status"] == "matched":
            for match in data.get("matches", []):
                entries.append(("safebrowsing", f"{row['url']} {match['expression']} {' '.join(match['threat_types'])}"))
        _add_url(entries, row["url"])
    _replace_search_source(conn, scan_id, "safe_browsing", entries)


def _serving_for_scan(conn: sqlite3.Connection, scan_id: str) -> dict:
    scan = conn.execute("SELECT target, final_url, tls_json FROM scans WHERE id=?", (scan_id,)).fetchone()
    if not scan:
        return {"version": SERVING_VERSION, "findings": [], "cdn_findings": [], "first_party_header_count": 0}
    fields = [dict(row) for row in conn.execute("SELECT * FROM response_headers WHERE scan_id=?", (scan_id,))]
    responses = [dict(row) for row in conn.execute("""SELECT response_url, resource_type, status_code
        FROM http_responses WHERE scan_id=? ORDER BY response_index""", (scan_id,))]
    return detect_serving(scan["final_url"] or scan["target"], scan["target"], fields, responses,
                          json.loads(scan["tls_json"]))


def _index_headers(conn: sqlite3.Connection, scan_id: str) -> None:
    entries = []
    scan = conn.execute("SELECT target, final_url FROM scans WHERE id=?", (scan_id,)).fetchone()
    header_values: dict[int, dict[str, str]] = {}
    for field in conn.execute("""SELECT response_index, name, value FROM response_headers
        WHERE scan_id=? AND lower(name) IN ('content-type', 'content-disposition')
        ORDER BY response_index, field_index""", (scan_id,)):
        header_values.setdefault(field["response_index"], {}).setdefault(field["name"].lower(), field["value"])
    for row in conn.execute("SELECT * FROM http_responses WHERE scan_id=?", (scan_id,)):
        entries.append(("response", " ".join(str(row[key]) for key in
            ("response_url", "status_code", "resource_type", "is_main", "capture_mode", "body_size", "duration_ms", "body_error") if row[key] is not None)))
        headers = header_values.get(row["response_index"], {})
        filename, source = response_filename(row["response_url"], headers.get("content-disposition"),
                                             row["response_index"])
        type_data = json.loads(row["type_json"]) if row["type_json"] else {}
        entries.append(("file", " ".join(str(value or "") for value in
                       (filename, source, row["response_url"], headers.get("content-type"),
                        type_data.get("file_type"), type_data.get("content_mime"),
                        type_data.get("filename_mime"), type_data.get("type_source"), row["body_sha1"]))))
        if row["body_sha1"]:
            entries.append(("sha1", row["body_sha1"]))
        if row["exif_json"]:
            for tag, value in _flatten(json.loads(row["exif_json"])):
                entries.append(("file", f"EXIF {tag} {value}"))
        _add_url(entries, row["response_url"])
    fields = [dict(row) for row in conn.execute("SELECT * FROM response_headers WHERE scan_id=?", (scan_id,))]
    for row in fields:
        entries.append(("header", " ".join(str(row[key]) for key in
            ("name", "value", "response_url", "status_code", "resource_type", "is_main", "capture_mode", "response_index", "field_index"))))
        _add_url(entries, row["response_url"])
        if row["name"].lower() in CSP_HEADERS:
            for directive in parse_policy(row["value"]):
                for value in directive["values"]:
                    entries.append(("csp", f"{directive['name']} {value} {row['response_url']}"))
                    host = source_host(value)
                    if host:
                        entries.append(("domain", host))
                        if "://" in value or value.startswith("//"):
                            entries.append(("url", value))
                    elif value.startswith("/"):
                        entries.append(("url", urljoin(row["response_url"], value)))
    if scan:
        serving = _serving_for_scan(conn, scan_id)
        for finding in serving["cdn_findings"]:
            entries.append(("cdn", f"{finding['name']} {finding['scope']} {finding['host']} {finding['cache_status'] or ''}"))
            for item in finding["evidence"]:
                entries.append(("cdn", f"{finding['name']} {item.get('header', '')} {item.get('value', '')} {item['response_url']}"))
        for finding in serving["findings"]:
            entries.append(("serving", f"{finding['category']} {finding['name']} {finding['confidence']}"))
            for evidence in finding["evidence"]:
                entries.append(("serving", f"{finding['name']} {evidence['header']} {evidence['value']} {evidence['response_url']}"))
    _replace_search_source(conn, scan_id, "headers", entries)


def _index_ip_intel(conn: sqlite3.Connection, scan_id: str) -> None:
    entries = []
    for row in conn.execute("SELECT * FROM scan_ip_enrichment WHERE scan_id=?", (scan_id,)):
        entries.append(("ip", row["ip"]))
        for key in ("status", "created_at", "fetched_at", "error"):
            if row[key] is not None:
                entries.append(("network", f"{key} {row[key]}"))
        for key, value in _flatten(json.loads(row["data"])):
            entries.append(("network", f"{key} {value}"))
            if key in {"asn", "org", "isp", "asname"}:
                entries.append(("asn", value))
            elif key in {"country", "country_code", "region", "city", "latitude", "longitude", "timezone"}:
                entries.append(("geo", value))
    _replace_search_source(conn, scan_id, "ip_intel", entries)


def _index_shodan(conn: sqlite3.Connection, scan_id: str) -> None:
    entries = []
    for row in conn.execute("SELECT ip, status, data FROM scan_shodan_enrichment WHERE scan_id=?", (scan_id,)):
        entries.append(("ip", row["ip"]))
        entries.append(("shodan", f"{row['ip']} {row['status']}"))
        for key, value in _flatten(json.loads(row["data"])):
            entries.append(("shodan", f"{key} {value}"))
            if key.startswith("vulns"):
                entries.append(("cve", value))
            elif key.startswith("cpes"):
                entries.append(("component", value))
    _replace_search_source(conn, scan_id, "shodan", entries)


def _index_dns(conn: sqlite3.Connection, scan_id: str) -> None:
    entries = []
    for row in conn.execute("SELECT domain, status, fetched_at, data, error FROM scan_dns_enrichment WHERE scan_id=?", (scan_id,)):
        entries.append(("dns", row["domain"]))
        entries.append(("domain", row["domain"]))
        data = json.loads(row["data"])
        entries.append(("dns", f"{row['domain']} {row['status']} {row['fetched_at'] or ''} {data.get('queried_at') or ''}"))
        sources = data.get("resolvers") or {"local": data}
        for source, snapshot in sources.items():
            entries.append(("dns", f"{row['domain']} {source} {snapshot.get('server', '')} {snapshot.get('status', '')} {snapshot.get('queried_at', '')}"))
            for kind, records in snapshot.get("records", {}).items():
                for record in records:
                    fields = [row["domain"], source, kind, record["value"], record.get("service") or ""]
                    fields.extend(record.get("providers", []))
                    if record.get("priority") is not None:
                        fields.append(str(record["priority"]))
                    if record.get("ttl") is not None:
                        fields.append(str(record["ttl"]))
                    entries.append(("dns", " ".join(fields)))
                    if kind == "A":
                        entries.append(("ip", record["value"]))
            for kind, error in snapshot.get("errors", {}).items():
                entries.append(("dns", f"{row['domain']} {source} {kind} {error}"))
            if snapshot.get("error"):
                entries.append(("dns", f"{row['domain']} {source} {snapshot['error']}"))
        if row["error"]:
            entries.append(("dns", f"{row['domain']} {row['error']}"))
    _replace_search_source(conn, scan_id, "dns", entries)


def _index_whois(conn: sqlite3.Connection, scan_id: str) -> None:
    row = conn.execute("SELECT domain, status, fetched_at, data, error FROM scan_whois_enrichment WHERE scan_id=?", (scan_id,)).fetchone()
    entries: list[tuple[str, str]] = []
    if row:
        entries.append(("whois", f"{row['domain']} {row['status']} {row['fetched_at'] or ''} {row['error'] or ''}"))
        data = json.loads(row["data"])
        for key, value in _flatten(data):
            entries.append(("whois", f"{key} {value}"))
            if re.match(r"\d{4}-\d{2}-\d{2}T", value):
                entries.append(("whois", value[:10]))
        for product in nameserver_products(data.get("nameservers") or []):
            entries.append(("whois", f"nameserver product {product}"))
        if data.get("domain"):
            entries.append(("domain", data["domain"]))
        for name in data.get("nameservers", []):
            entries.append(("domain", name))
    _replace_search_source(conn, scan_id, "whois", entries)


def _index_urlscan(conn: sqlite3.Connection, scan_id: str) -> None:
    entries = [("urlscan", f"{row['cache_key']} {row['result']}") for row in
               conn.execute("SELECT cache_key, result FROM urlscan_cache WHERE scan_id=?", (scan_id,))]
    _replace_search_source(conn, scan_id, "urlscan", entries)


def _index_traffic(conn: sqlite3.Connection, scan_id: str) -> None:
    row = conn.execute("SELECT traffic_json FROM scans WHERE id=?", (scan_id,)).fetchone()
    if not row:
        return
    traffic = json.loads(row["traffic_json"])
    entries: list[tuple[str, str]] = []
    for alert in traffic.get("suricata", {}).get("alerts", []):
        value = " ".join(str(alert.get(key) or "") for key in
                         ("signature_id", "signature", "category", "src_ip", "src_port",
                          "dest_ip", "dest_port", "app_proto"))
        entries.extend((("traffic", value), ("suricata", value)))
    for name, events in traffic.get("zeek", {}).get("logs", {}).items():
        for event in events:
            value = " ".join(str(event.get(key) or "") for key in
                             ("id.orig_h", "id.resp_h", "host", "uri", "server_name",
                              "method", "status_code", "note", "msg", "name"))
            entries.extend((("traffic", value), ("zeek", value)))
    _replace_search_source(conn, scan_id, "traffic", entries)


def _index_browser(conn: sqlite3.Connection, scan_id: str) -> None:
    row = conn.execute("SELECT browser_json FROM scans WHERE id=?", (scan_id,)).fetchone()
    if not row:
        return
    report = json.loads(row["browser_json"])
    entries = []
    for item in report.get("requests", []):
        entries.append(("request", " ".join(str(item.get(key) or "") for key in
                    ("method", "url", "resource_type", "document_url", "initiator_type", "initiator_url",
                     "initiator_function", "redirect_from", "operation", "status", "protocol", "failure"))
                    + " " + " ".join(item.get("query_fields", []) + item.get("body_fields", [])
                                     + item.get("response_fields", []))))
    for item in report.get("diagnostics", []):
        entries.append(("browser", " ".join(str(item.get(key) or "") for key in
                      ("kind", "level", "message", "url", "reason", "blocked_reason", "cors_error",
                       "cookie", "directive", "blocked_url", "document_url", "source_url"))))
    for pivot, key, fields in (
        ("frame", "frames", ("url", "parent_url", "name", "navigations", "detached")),
        ("worker", "workers", ("url", "closed")),
        ("websocket", "websockets", ("url", "sent_frames", "received_frames", "error")),
    ):
        for item in report.get(key, []):
            entries.append((pivot, " ".join(str(item.get(field) or "") for field in fields)))
    _replace_search_source(conn, scan_id, "browser", entries)


def _index_performance(conn: sqlite3.Connection, scan_id: str) -> None:
    row = conn.execute("SELECT performance_json FROM scans WHERE id=?", (scan_id,)).fetchone()
    if not row:
        return
    report = json.loads(row["performance_json"])
    entries = [("performance", " ".join(str(item.get(key) or "") for key in
                ("url", "method", "status", "resource_type", "protocol", "mime_type", "duration_ms", "response_bytes")))
               for item in report.get("entries", [])]
    _replace_search_source(conn, scan_id, "performance", entries)


def _index_surface(conn: sqlite3.Connection, scan_id: str) -> None:
    row = conn.execute("SELECT surface_json FROM scans WHERE id=?", (scan_id,)).fetchone()
    if not row:
        return
    report = json.loads(row["surface_json"])
    entries: list[tuple[str, str]] = []
    for form in report.get("forms", []):
        value = " ".join(str(form.get(key) or "") for key in
                         ("frame_url", "action", "method", "enctype", "id", "name"))
        fields = " ".join(" ".join(str(control.get(key) or "") for key in
                                 ("tag", "type", "name", "id", "autocomplete"))
                          for control in form.get("controls", []))
        entries.append(("form", value + " " + fields))
    for item in report.get("storage", []):
        fields = [item.get("origin", "")]
        fields.extend(item.get("local_storage", {}).get("keys", []))
        fields.extend(item.get("session_storage", {}).get("keys", []))
        fields.extend(item.get("cache_storage", {}).get("names", []))
        for database in item.get("indexed_db", {}).get("databases", []):
            fields.append(database.get("name", ""))
            fields.extend(database.get("object_stores", []))
        entries.append(("storage", " ".join(fields)))
    for item in report.get("manifests", []):
        fields = [str(item.get(key) or "") for key in
                  ("url", "name", "short_name", "description", "start_url", "scope", "display", "source", "sha1", "reason")]
        fields.extend(str(icon.get("url") or "") for icon in item.get("icons", []))
        fields.extend(item.get("categories", []))
        entries.append(("pwa", " ".join(fields)))
    for item in report.get("service_worker_references", []):
        entries.append(("pwa", f"service worker {item.get('source_url', '')} {item.get('registration_url', '')}"))
    _replace_search_source(conn, scan_id, "surface", entries)


def _index_extractions(conn: sqlite3.Connection, scan_id: str) -> None:
    row = conn.execute("SELECT extractions_json FROM scans WHERE id=?", (scan_id,)).fetchone()
    if not row:
        return
    entries = [("definition", f"{item.get('kind', '')} {item.get('name', '')} {item.get('url', '')} {item.get('value') or ''}")
               for item in json.loads(row["extractions_json"]).get("items", [])]
    _replace_search_source(conn, scan_id, "extractions", entries)


def _extract_archived_scan(scan: dict[str, Any]) -> dict[str, Any]:
    """Upgrade saved definitions using retained DOM and response bodies."""
    with artifact_store.open_gzip_text(scan["dom_path"]) as handle:
        dom = handle.read()
    with connect() as conn:
        rows = conn.execute("""SELECT r.response_index, r.response_url, r.resource_type, r.body_path,
            (SELECT value FROM response_headers h WHERE h.scan_id=r.scan_id
             AND h.response_index=r.response_index AND lower(h.name)='content-type'
             ORDER BY h.field_index LIMIT 1) AS content_type
            FROM http_responses r WHERE r.scan_id=? ORDER BY r.response_index""", (scan["id"],)).fetchall()
    responses = [{"url": row["response_url"], "resource_type": row["resource_type"],
                  "body_path": row["body_path"], "headers": [{"name": "content-type", "value": row["content_type"] or ""}]}
                 for row in rows]
    return extract_definitions(dom, scan["final_url"] or scan["target"], responses)


def _insert_response_headers(conn: sqlite3.Connection, scan_id: str, responses: list[dict[str, Any]]) -> None:
    for response_index, response in enumerate(responses):
        conn.execute("""INSERT INTO http_responses
            (scan_id, response_index, response_url, status_code, resource_type, is_main,
             capture_mode, body_sha1, body_size, body_path, duration_ms, body_error, exif_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (scan_id, response_index, response["url"], response.get("status_code"),
             response.get("resource_type", "other"), int(response.get("is_main", False)),
             response.get("capture_mode", "browser"), response.get("body_sha1"),
             response.get("body_size"), response.get("body_path"), response.get("duration_ms"),
             response.get("body_error"), json.dumps(response["exif"]) if "exif" in response else None))
        for field_index, header in enumerate(response["headers"]):
            values = (scan_id, response_index, response["url"], response.get("status_code"),
                      response.get("resource_type", "other"), int(response.get("is_main", False)),
                      field_index, header["name"], header["value"], response.get("capture_mode", "browser"))
            conn.execute("""INSERT INTO response_headers
                (scan_id, response_index, response_url, status_code, resource_type, is_main,
                 field_index, name, value, capture_mode) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""", values)
            conn.execute("""INSERT INTO response_header_fts
                (scan_id, response_url, resource_type, status_code, name, value)
                VALUES (?, ?, ?, ?, ?, ?)""",
                (scan_id, response["url"], response.get("resource_type", "other"),
                 str(response.get("status_code") or ""), header["name"], header["value"]))


def replace_response_headers(scan_id: str, responses: list[dict[str, Any]]) -> None:
    with connect() as conn:
        conn.execute("DELETE FROM response_headers WHERE scan_id=?", (scan_id,))
        conn.execute("DELETE FROM response_header_fts WHERE scan_id=?", (scan_id,))
        conn.execute("DELETE FROM http_responses WHERE scan_id=?", (scan_id,))
        _insert_response_headers(conn, scan_id, responses)
        conn.execute("UPDATE scans SET serving_json=? WHERE id=?",
                     (json.dumps(_serving_for_scan(conn, scan_id)), scan_id))
        _index_headers(conn, scan_id)


def get_response_headers(scan_id: str, query: str = "", limit: int = 200, offset: int = 0,
                         response_index: int | None = None) -> dict[str, Any]:
    limit = max(1, min(500, limit))
    offset = max(0, offset)
    pattern = "%" + query[:200].replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
    where = "scan_id=?"
    params: list[Any] = [scan_id]
    if response_index is not None:
        where += " AND response_index=?"
        params.append(response_index)
    if query:
        where += " AND (name LIKE ? ESCAPE '\\' OR value LIKE ? ESCAPE '\\' OR response_url LIKE ? ESCAPE '\\' OR resource_type LIKE ? ESCAPE '\\' OR CAST(status_code AS TEXT) LIKE ? ESCAPE '\\')"
        params.extend([pattern] * 5)
    with connect() as conn:
        total = conn.execute(f"SELECT COUNT(*) FROM response_headers WHERE {where}", params).fetchone()[0]
        rows = conn.execute(f"""SELECT response_index, response_url, status_code, resource_type,
                is_main, field_index, name, value, capture_mode FROM response_headers WHERE {where}
                ORDER BY response_index, field_index LIMIT ? OFFSET ?""", (*params, limit, offset)).fetchall()
    return {"total": total, "items": [dict(row) for row in rows]}


def all_response_headers(scan_id: str) -> list[dict[str, Any]]:
    with connect() as conn:
        rows = conn.execute("""SELECT response_index, response_url, status_code, resource_type,
            is_main, field_index, name, value, capture_mode FROM response_headers WHERE scan_id=?
            ORDER BY response_index, field_index""", (scan_id,)).fetchall()
    return [dict(row) for row in rows]


def get_content_security_policies(scan_id: str) -> list[dict[str, Any]]:
    """Return all captured CSP headers with their directive values intact."""
    with connect() as conn:
        rows = conn.execute("""SELECT response_index, response_url, status_code, resource_type,
            name, value FROM response_headers WHERE scan_id=?
            AND lower(name) IN (?, ?) ORDER BY response_index, field_index""",
            (scan_id, *CSP_HEADERS)).fetchall()
    return [{"response_index": row["response_index"], "response_url": row["response_url"],
             "status_code": row["status_code"], "resource_type": row["resource_type"],
             "header": row["name"].lower(), "directives": parse_policy(row["value"])} for row in rows]


def waf_response_bodies(scan_id: str) -> list[dict[str, Any]]:
    """Read a bounded prefix of archived HTML responses for passive block-page checks."""
    with connect() as conn:
        rows = conn.execute("""SELECT r.response_index, r.response_url, r.status_code, r.body_path
            FROM http_responses r WHERE r.scan_id=? AND r.body_path IS NOT NULL
              AND (r.resource_type='document' OR EXISTS (
                SELECT 1 FROM response_headers h WHERE h.scan_id=r.scan_id
                  AND h.response_index=r.response_index AND lower(h.name)='content-type'
                  AND lower(h.value) LIKE 'text/html%'))
            ORDER BY r.is_main DESC, r.response_index LIMIT 24""", (scan_id,)).fetchall()
        scan = conn.execute("""SELECT s.final_url, s.target, s.status_code, s.raw_html_path,
            (SELECT r.response_index FROM http_responses r WHERE r.scan_id=s.id
             AND r.response_url=coalesce(s.final_url, s.target)
             ORDER BY r.is_main DESC, r.response_index LIMIT 1) AS main_response_index
            FROM scans s WHERE s.id=?""", (scan_id,)).fetchone()
    bodies = []
    for row in rows:
        try:
            with artifact_store.open_gzip(row["body_path"]) as handle:
                body = handle.read(128 * 1024).decode("utf-8", errors="replace")
        except (OSError, EOFError, ValueError):
            continue
        bodies.append({"response_index": row["response_index"],
                       "response_url": row["response_url"],
                       "status_code": row["status_code"], "body": body})
    if scan and scan["raw_html_path"] and not any(
            item["response_url"] == (scan["final_url"] or scan["target"]) for item in bodies):
        try:
            with artifact_store.open_gzip(scan["raw_html_path"]) as handle:
                body = handle.read(128 * 1024).decode("utf-8", errors="replace")
            bodies.append({"response_index": scan["main_response_index"] if scan["main_response_index"] is not None else 0,
                           "response_url": scan["final_url"] or scan["target"],
                           "status_code": scan["status_code"], "body": body})
        except (OSError, EOFError, ValueError):
            pass
    return bodies


def response_filename(url: str, content_disposition: str | None, response_index: int) -> tuple[str, str]:
    """Prefer the response header's filename, then the request URL path."""
    if content_disposition:
        message = Message()
        message["content-disposition"] = content_disposition[:4096]
        candidate = message.get_filename()
        if candidate:
            name = re.sub(r"[\x00-\x1f\x7f]", "", candidate.replace("\\", "/").rsplit("/", 1)[-1]).strip()[:255]
            if name and name not in {".", ".."}:
                return name, "Content-Disposition"
    try:
        candidate = unquote(urlsplit(url).path.rsplit("/", 1)[-1])
    except ValueError:
        candidate = ""
    name = re.sub(r"[\x00-\x1f\x7f]", "", candidate.replace("\\", "/").rsplit("/", 1)[-1]).strip()[:255]
    if name and name not in {".", ".."}:
        return name, "URL path"
    return f"response-{response_index:05d}.bin", "Generated"


def response_file_group(resource_type: str, content_type: str | None, url: str) -> str:
    mime = (content_type or "").split(";", 1)[0].strip().lower()
    if mime.startswith("image/"):
        return "image"
    if "javascript" in mime or mime in {"text/x-msdos-batch", "text/x-shellscript", "application/x-sh"}:
        return "script"
    if mime == "text/css":
        return "stylesheet"
    if mime.startswith("font/") or mime in {"application/font-woff", "application/vnd.ms-fontobject"}:
        return "font"
    if mime.startswith(("video/", "audio/")):
        return "media"
    if mime in {"text/html", "application/xhtml+xml"}:
        return "document"
    if mime in {"application/json", "text/json", "application/xml", "text/xml"} or mime.endswith("+json"):
        return "data"
    if resource_type in {"document", "script", "stylesheet", "image", "font", "media"}:
        return resource_type
    if resource_type in {"fetch", "xhr", "eventsource", "websocket"}:
        return "data"
    try:
        suffix = Path(urlsplit(url).path).suffix.lower()
    except ValueError:
        suffix = ""
    if suffix in {".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".avif", ".bmp"}:
        return "image"
    if suffix in {".js", ".mjs", ".cjs", ".cmd", ".bat", ".ps1", ".sh"}:
        return "script"
    if suffix == ".css":
        return "stylesheet"
    if suffix in {".woff", ".woff2", ".ttf", ".otf", ".eot"}:
        return "font"
    if suffix in {".mp4", ".webm", ".mp3", ".ogg", ".wav"}:
        return "media"
    if suffix in {".html", ".htm"}:
        return "document"
    return "other"


def get_response_summaries(scan_id: str) -> list[dict[str, Any]]:
    with connect() as conn:
        scan_row = conn.execute("SELECT status FROM scans WHERE id=?", (scan_id,)).fetchone()
        scan_completed = bool(scan_row and scan_row["status"] == "completed")
        rows = conn.execute("""SELECT r.response_index, r.response_url, r.status_code, r.resource_type,
            r.is_main, r.capture_mode, r.body_sha1, r.body_size, r.body_path, r.duration_ms, r.body_error, r.exif_json, r.type_json,
            (SELECT COUNT(*) FROM response_headers h WHERE h.scan_id=r.scan_id
             AND h.response_index=r.response_index) AS header_count
            FROM http_responses r WHERE r.scan_id=? ORDER BY r.response_index""", (scan_id,)).fetchall()
        header_values: dict[int, dict[str, str]] = {}
        for field in conn.execute("""SELECT response_index, name, value FROM response_headers
            WHERE scan_id=? AND lower(name) IN ('content-type', 'content-disposition')
            ORDER BY response_index, field_index""", (scan_id,)):
            header_values.setdefault(field["response_index"], {}).setdefault(field["name"].lower(), field["value"])
    result = []
    exif_updates = []
    type_updates = []
    artifact_root = (DATA_DIR / "artifacts" / scan_id).resolve()
    for row in rows:
        item = dict(row)
        item["body_available"] = bool(item.pop("body_path") and Path(row["body_path"]).is_file())
        headers = header_values.get(item["response_index"], {})
        item["content_type"] = headers.get("content-type")
        item["filename"], item["filename_source"] = response_filename(item["response_url"],
            headers.get("content-disposition"), item["response_index"])
        type_json = item.pop("type_json")
        if type_json:
            type_data = json.loads(type_json)
        else:
            sample = None
            path = Path(row["body_path"]) if row["body_path"] else None
            if item["body_available"] and path.resolve().is_relative_to(artifact_root):
                try:
                    if item["body_size"] == 0:
                        sample = b""
                    else:
                        with artifact_store.open_gzip(path) as source:
                            sample = source.read(file_type.SAMPLE_BYTES)
                except (OSError, EOFError, ValueError):
                    sample = None
            type_data = file_type.identify(sample, item["filename"], item["content_type"])
            if item["body_available"] or scan_completed:
                type_updates.append((json.dumps(type_data), scan_id, item["response_index"]))
        item.update(type_data)
        if item["type_source"] == "content":
            item["file_group"] = ("other" if item["file_type"] == file_type.EMPTY_MIME else
                                  response_file_group("other", item["file_type"], ""))
        else:
            item["file_group"] = response_file_group(item["resource_type"], item["file_type"], item["response_url"])
        exif_json = item.pop("exif_json")
        if item["file_group"] == "image" and exif_json is None and item["body_available"]:
            path = Path(row["body_path"])
            if path.resolve().is_relative_to(artifact_root):
                try:
                    with artifact_store.open_gzip(path) as source:
                        exif_json = json.dumps(extract_exif(source.read(MAX_SOURCE_BYTES + 1)))
                except (OSError, EOFError, ValueError):
                    exif_json = "{}"
                exif_updates.append((exif_json, scan_id, item["response_index"]))
        item["exif"] = json.loads(exif_json) if exif_json else {}
        result.append(item)
    if exif_updates or type_updates:
        with connect() as conn:
            conn.executemany("UPDATE http_responses SET exif_json=? WHERE scan_id=? AND response_index=?", exif_updates)
            conn.executemany("UPDATE http_responses SET type_json=? WHERE scan_id=? AND response_index=?", type_updates)
            _index_headers(conn, scan_id)
    return result


def next_response_type_backfill() -> str | None:
    """Find a completed report whose saved response types still need indexing."""
    with connect() as conn:
        row = conn.execute("""SELECT s.id FROM scans s JOIN http_responses r ON r.scan_id=s.id
            WHERE s.status='completed' AND r.type_json IS NULL
            ORDER BY s.finished_at DESC, s.id LIMIT 1""").fetchone()
        return row["id"] if row else None


def get_response_body(scan_id: str, response_index: int) -> dict[str, Any] | None:
    with connect() as conn:
        row = conn.execute("""SELECT r.response_index, r.response_url, r.resource_type, r.body_sha1,
            r.body_size, r.body_path,
            (SELECT value FROM response_headers h WHERE h.scan_id=r.scan_id
             AND h.response_index=r.response_index AND lower(h.name)='content-type'
             ORDER BY h.field_index LIMIT 1) AS content_type,
            (SELECT value FROM response_headers h WHERE h.scan_id=r.scan_id
             AND h.response_index=r.response_index AND lower(h.name)='content-disposition'
             ORDER BY h.field_index LIMIT 1) AS content_disposition
            FROM http_responses r WHERE r.scan_id=? AND r.response_index=?""",
            (scan_id, response_index)).fetchone()
    if row is None:
        return None
    result = dict(row)
    result["filename"], result["filename_source"] = response_filename(result["response_url"],
        result["content_disposition"], response_index)
    return result


def _sync_epss_queue(conn: sqlite3.Connection, scan_id: str) -> None:
    cves = {cve for row in conn.execute("SELECT cve_id FROM vulnerabilities WHERE scan_id=?", (scan_id,))
            if (cve := valid_cve(row["cve_id"]))}
    for row in conn.execute("SELECT cve_id FROM scan_epss_enrichment WHERE scan_id=?", (scan_id,)).fetchall():
        if row["cve_id"] not in cves:
            conn.execute("DELETE FROM scan_epss_enrichment WHERE scan_id=? AND cve_id=?",
                         (scan_id, row["cve_id"]))
    conn.executemany("INSERT OR IGNORE INTO scan_epss_enrichment(scan_id, cve_id, created_at) VALUES (?, ?, ?)",
                     ((scan_id, cve, now()) for cve in sorted(cves)))
    _index_epss(conn, scan_id)


def take_next_epss_enrichment() -> dict[str, Any] | None:
    with connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        first = conn.execute("""SELECT scan_id FROM scan_epss_enrichment WHERE status='queued'
            ORDER BY created_at, rowid LIMIT 1""").fetchone()
        if first is None:
            return None
        candidates = conn.execute("""SELECT cve_id FROM scan_epss_enrichment
            WHERE scan_id=? AND status='queued' ORDER BY created_at, rowid LIMIT ?""",
            (first["scan_id"], EPSS_BATCH_SIZE)).fetchall()
        cves: list[str] = []
        length = 0
        for row in candidates:
            extra = len(row["cve_id"]) + (1 if cves else 0)
            if length + extra > MAX_CVE_QUERY_CHARS:
                break
            cves.append(row["cve_id"])
            length += extra
        conn.executemany("UPDATE scan_epss_enrichment SET status='running' WHERE scan_id=? AND cve_id=?",
                         ((first["scan_id"], cve) for cve in cves))
        return {"scan_id": first["scan_id"], "cves": cves}


def get_cached_epss(cves: list[str]) -> dict[str, dict | None]:
    if not cves:
        return {}
    cutoff = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat(timespec="seconds")
    placeholders = ",".join("?" for _ in cves)
    with connect() as conn:
        rows = conn.execute(f"SELECT * FROM epss_cache WHERE cve_id IN ({placeholders}) AND fetched_at>=?",
                            (*cves, cutoff)).fetchall()
    return {row["cve_id"]: ({"epss": row["epss"], "percentile": row["percentile"],
                              "score_date": row["score_date"], "fetched_at": row["fetched_at"]}
                             if row["status"] == "completed" else None) for row in rows}


def finish_epss_enrichment(scan_id: str, cves: list[str], results: dict[str, dict | None],
                           *, cache_results: bool = True) -> None:
    fetched_at = now()
    with connect() as conn:
        for cve in cves:
            data = results.get(cve)
            status = "completed" if data else "not-scored"
            timestamp = data.get("fetched_at", fetched_at) if data else fetched_at
            values = (status, timestamp, data.get("epss") if data else None,
                      data.get("percentile") if data else None,
                      data.get("score_date") if data else None, scan_id, cve)
            conn.execute("""UPDATE scan_epss_enrichment SET status=?, fetched_at=?, epss=?,
                percentile=?, score_date=?, error=NULL WHERE scan_id=? AND cve_id=?""", values)
            if cache_results:
                conn.execute("""INSERT OR REPLACE INTO epss_cache
                    (cve_id, status, fetched_at, epss, percentile, score_date) VALUES (?, ?, ?, ?, ?, ?)""",
                    (cve, *values[:5]))
        _index_epss(conn, scan_id)


def fail_epss_enrichment(scan_id: str, cves: list[str], error: str) -> None:
    with connect() as conn:
        conn.executemany("""UPDATE scan_epss_enrichment SET status='failed', error=?
            WHERE scan_id=? AND cve_id=?""", ((error[:500], scan_id, cve) for cve in cves))


def retry_epss_enrichment(scan_id: str) -> int:
    with connect() as conn:
        cursor = conn.execute("""UPDATE scan_epss_enrichment SET status='queued', error=NULL
            WHERE scan_id=? AND status='failed'""", (scan_id,))
        return cursor.rowcount


def get_epss_enrichment(scan_id: str) -> list[dict[str, Any]]:
    with connect() as conn:
        rows = conn.execute("""SELECT cve_id, status, fetched_at, epss, percentile, score_date, error
            FROM scan_epss_enrichment WHERE scan_id=? ORDER BY cve_id""", (scan_id,)).fetchall()
    return [dict(row) for row in rows]


def _queue_safe_browsing(conn: sqlite3.Connection, scan_id: str, urls: list[str]) -> None:
    conn.executemany("""INSERT OR IGNORE INTO scan_safe_browsing(scan_id, url, created_at)
        VALUES (?, ?, ?)""", ((scan_id, url, now()) for url in urls))
    _index_safe_browsing(conn, scan_id)


def queue_safe_browsing(scan_id: str, urls: list[str]) -> None:
    if not settings_store.get_key("GOOGLE_SAFE_BROWSING_API_KEY"):
        return
    with connect() as conn:
        row = conn.execute("SELECT network_mode FROM scans WHERE id=?", (scan_id,)).fetchone()
        if row and row["network_mode"] == "direct":
            _queue_safe_browsing(conn, scan_id, urls)


def take_next_safe_browsing() -> dict[str, str] | None:
    with connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("""SELECT scan_id, url FROM scan_safe_browsing WHERE status='queued'
            ORDER BY created_at, rowid LIMIT 1""").fetchone()
        if row is None:
            return None
        conn.execute("UPDATE scan_safe_browsing SET status='running' WHERE scan_id=? AND url=?",
                     (row["scan_id"], row["url"]))
        return dict(row)


def get_cached_safe_browsing(url: str) -> dict[str, Any] | None:
    with connect() as conn:
        row = conn.execute("""SELECT data FROM safe_browsing_cache
            WHERE url=? AND expires_at>?""", (url, now())).fetchone()
    return json.loads(row["data"]) if row else None


def finish_safe_browsing(scan_id: str, url: str, result: dict[str, Any], *, cache_result: bool = True) -> None:
    with connect() as conn:
        conn.execute("""UPDATE scan_safe_browsing SET status=?, checked_at=?, expires_at=?,
            data=?, error=NULL WHERE scan_id=? AND url=?""",
            (result["status"], result["checked_at"], result["expires_at"], json.dumps(result), scan_id, url))
        if cache_result:
            conn.execute("""INSERT OR REPLACE INTO safe_browsing_cache(url, checked_at, expires_at, data)
                VALUES (?, ?, ?, ?)""", (url, result["checked_at"], result["expires_at"], json.dumps(result)))
        _index_safe_browsing(conn, scan_id)


def fail_safe_browsing(scan_id: str, url: str, error: str) -> None:
    with connect() as conn:
        conn.execute("""UPDATE scan_safe_browsing SET status='failed', error=?
            WHERE scan_id=? AND url=?""", (error[:500], scan_id, url))
        _index_safe_browsing(conn, scan_id)


def retry_safe_browsing(scan_id: str) -> int:
    with connect() as conn:
        cursor = conn.execute("""UPDATE scan_safe_browsing SET status='queued', error=NULL
            WHERE scan_id=? AND status='failed'""", (scan_id,))
        _index_safe_browsing(conn, scan_id)
        return cursor.rowcount


def recheck_expired_safe_browsing(scan_id: str) -> int:
    with connect() as conn:
        cursor = conn.execute("""UPDATE scan_safe_browsing SET status='queued', error=NULL
            WHERE scan_id=? AND status IN ('matched', 'no_match') AND expires_at<=?""",
            (scan_id, now()))
        _index_safe_browsing(conn, scan_id)
        return cursor.rowcount


def get_safe_browsing(scan_id: str) -> list[dict[str, Any]]:
    with connect() as conn:
        rows = conn.execute("""SELECT url, status, checked_at, expires_at, data, error
            FROM scan_safe_browsing WHERE scan_id=? ORDER BY created_at, rowid""", (scan_id,)).fetchall()
    items = []
    for row in rows:
        matches = json.loads(row["data"]).get("matches", [])
        items.append({**{key: row[key] for key in ("url", "status", "checked_at", "expires_at", "error")},
                      "matches": matches, "threat_types": threat_types(matches),
                      "category": classify_result(row["status"], matches)})
    return items


def _queue_ip_enrichment(conn: sqlite3.Connection, scan_id: str, ips: set[str | None]) -> None:
    for ip in sorted(ips - {None}):
        try:
            if not ipaddress.ip_address(ip).is_global:
                continue
        except ValueError:
            continue
        conn.execute("""INSERT OR IGNORE INTO scan_ip_enrichment (scan_id, ip, created_at)
            VALUES (?, ?, ?)""", (scan_id, ip, now()))


def queue_ip_enrichment(scan_id: str, ips: set[str | None]) -> None:
    with connect() as conn:
        _queue_ip_enrichment(conn, scan_id, ips)
        _queue_shodan_enrichment(conn, scan_id, ips)
        _index_ip_intel(conn, scan_id)
        _index_dns(conn, scan_id)
        _index_shodan(conn, scan_id)


def _queue_shodan_enrichment(conn: sqlite3.Connection, scan_id: str, ips: set[str | None]) -> None:
    for ip in sorted(ips - {None}):
        try:
            address = ipaddress.ip_address(ip)
        except ValueError:
            continue
        status = "queued" if address.is_global else "unsupported"
        conn.execute("""INSERT OR IGNORE INTO scan_shodan_enrichment (scan_id, ip, status, created_at)
            VALUES (?, ?, ?, ?)""", (scan_id, str(address), status, now()))


def take_next_shodan_enrichment() -> dict[str, Any] | None:
    with connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("""SELECT scan_id, ip FROM scan_shodan_enrichment
            WHERE status='queued' ORDER BY created_at, rowid LIMIT 1""").fetchone()
        if row is None:
            return None
        conn.execute("UPDATE scan_shodan_enrichment SET status='running' WHERE scan_id=? AND ip=?",
                     (row["scan_id"], row["ip"]))
        return dict(row)


def get_cached_shodan_enrichment(ip: str) -> dict[str, Any] | None:
    with connect() as conn:
        row = conn.execute("SELECT status, fetched_at, data FROM shodan_cache WHERE ip=?", (ip,)).fetchone()
    if row and datetime.fromisoformat(row["fetched_at"]) >= datetime.now(timezone.utc) - timedelta(days=7):
        return {"status": row["status"], "fetched_at": row["fetched_at"], "data": json.loads(row["data"])}
    return None


def finish_shodan_enrichment(scan_id: str, ip: str, data: dict[str, Any] | None,
                             fetched_at: str | None = None) -> None:
    status = "completed" if data is not None else "not_found"
    fresh = fetched_at is None
    fetched_at = fetched_at or now()
    content = json.dumps(data or {})
    with connect() as conn:
        if fresh:
            conn.execute("INSERT OR REPLACE INTO shodan_cache (ip, status, fetched_at, data) VALUES (?, ?, ?, ?)",
                         (ip, status, fetched_at, content))
        conn.execute("""UPDATE scan_shodan_enrichment SET status=?, fetched_at=?, data=?, error=NULL
            WHERE scan_id=? AND ip=?""", (status, fetched_at, content, scan_id, ip))
        _index_shodan(conn, scan_id)


def fail_shodan_enrichment(scan_id: str, ip: str, error: str) -> None:
    with connect() as conn:
        conn.execute("""UPDATE scan_shodan_enrichment SET status='failed', error=?
            WHERE scan_id=? AND ip=?""", (error[:500], scan_id, ip))
        _index_shodan(conn, scan_id)


def retry_shodan_enrichment(scan_id: str) -> int:
    with connect() as conn:
        cursor = conn.execute("""UPDATE scan_shodan_enrichment SET status='queued', error=NULL
            WHERE scan_id=? AND status='failed'""", (scan_id,))
        _index_shodan(conn, scan_id)
        return cursor.rowcount


def get_shodan_enrichment(scan_id: str) -> list[dict[str, Any]]:
    with connect() as conn:
        rows = conn.execute("""SELECT ip, status, fetched_at, data, error FROM scan_shodan_enrichment
            WHERE scan_id=? ORDER BY ip""", (scan_id,)).fetchall()
    return [{**json.loads(row["data"]), "ip": row["ip"], "status": row["status"],
             "fetched_at": row["fetched_at"], "error": row["error"]} for row in rows]


def take_next_ip_enrichment() -> dict[str, Any] | None:
    with connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("""SELECT scan_id, ip FROM scan_ip_enrichment
            WHERE status='queued' ORDER BY created_at, rowid LIMIT 1""").fetchone()
        if row is None:
            return None
        conn.execute("UPDATE scan_ip_enrichment SET status='running' WHERE scan_id=? AND ip=?",
                     (row["scan_id"], row["ip"]))
        _index_ip_intel(conn, row["scan_id"])
        return dict(row)


def get_cached_ip_enrichment(ip: str) -> dict[str, Any] | None:
    with connect() as conn:
        row = conn.execute("SELECT fetched_at, data FROM ip_enrichment_cache WHERE ip=?", (ip,)).fetchone()
    if row and datetime.fromisoformat(row["fetched_at"]) >= datetime.now(timezone.utc) - timedelta(days=30):
        return {"data": json.loads(row["data"]), "fetched_at": row["fetched_at"]}
    return None


def finish_ip_enrichment(scan_id: str, ip: str, data: dict[str, Any], fetched_at: str | None = None) -> None:
    fresh = fetched_at is None
    fetched_at = fetched_at or now()
    content = json.dumps(data)
    with connect() as conn:
        if fresh:
            conn.execute("INSERT OR REPLACE INTO ip_enrichment_cache (ip, fetched_at, data) VALUES (?, ?, ?)",
                         (ip, fetched_at, content))
        conn.execute("""UPDATE scan_ip_enrichment SET status='completed', fetched_at=?, data=?, error=NULL
            WHERE scan_id=? AND ip=?""", (fetched_at, content, scan_id, ip))
        conn.execute("DELETE FROM ip_enrichment_fts WHERE scan_id=? AND ip=?", (scan_id, ip))
        conn.execute("INSERT INTO ip_enrichment_fts (scan_id, ip, values_text) VALUES (?, ?, ?)",
                     (scan_id, ip, content))
        _index_ip_intel(conn, scan_id)
        _index_dns(conn, scan_id)


def fail_ip_enrichment(scan_id: str, ip: str, error: str) -> None:
    with connect() as conn:
        conn.execute("""UPDATE scan_ip_enrichment SET status='failed', error=?
            WHERE scan_id=? AND ip=?""", (error[:500], scan_id, ip))
        _index_ip_intel(conn, scan_id)
        _index_dns(conn, scan_id)


def retry_ip_enrichment(scan_id: str) -> int:
    with connect() as conn:
        cursor = conn.execute("""UPDATE scan_ip_enrichment SET status='queued', error=NULL
            WHERE scan_id=? AND status='failed'""", (scan_id,))
        _index_ip_intel(conn, scan_id)
        return cursor.rowcount


def get_ip_enrichment(scan_id: str) -> list[dict[str, Any]]:
    with connect() as conn:
        rows = conn.execute("""SELECT ip, status, fetched_at, data, error
            FROM scan_ip_enrichment WHERE scan_id=? ORDER BY ip""", (scan_id,)).fetchall()
    return [{**json.loads(row["data"]), "ip": row["ip"], "status": row["status"],
             "fetched_at": row["fetched_at"], "error": row["error"]} for row in rows]


def _domain_from_url(url: str) -> str | None:
    try:
        return urlsplit(url).hostname
    except ValueError:
        return None


def _valid_dns_domain(value: str | None) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        name = value.strip().rstrip(".").encode("idna").decode("ascii").lower()
    except (UnicodeError, ValueError):
        return None
    if not name or len(name) > 253 or "." not in name:
        return None
    try:
        ipaddress.ip_address(name)
        return None
    except ValueError:
        pass
    if any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
           for label in name.split(".")):
        return None
    return name


def _queue_dns_enrichment(conn: sqlite3.Connection, scan_id: str, domains: set[str | None]) -> None:
    names = set(filter(None, {_valid_dns_domain(value) for value in domains}))
    names.update(name[4:] for name in list(names) if name.startswith("www."))
    for domain in sorted(names):
        conn.execute("INSERT OR IGNORE INTO scan_dns_enrichment (scan_id, domain, created_at) VALUES (?, ?, ?)",
                     (scan_id, domain, now()))


def queue_dns_enrichment(scan_id: str, domains: set[str | None]) -> None:
    with connect() as conn:
        row = conn.execute("SELECT network_mode FROM scans WHERE id=?", (scan_id,)).fetchone()
        if row and row["network_mode"] == "direct":
            _queue_dns_enrichment(conn, scan_id, domains)
            _index_dns(conn, scan_id)


def take_next_dns_enrichment() -> dict[str, Any] | None:
    with connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT scan_id, domain, data FROM scan_dns_enrichment WHERE status='queued' ORDER BY created_at, rowid LIMIT 1").fetchone()
        if row is None:
            return None
        conn.execute("UPDATE scan_dns_enrichment SET status='running' WHERE scan_id=? AND domain=?",
                     (row["scan_id"], row["domain"]))
        return {"scan_id": row["scan_id"], "domain": row["domain"], "data": json.loads(row["data"])}


def finish_dns_enrichment(scan_id: str, domain: str, data: dict[str, Any]) -> None:
    with connect() as conn:
        sources = data.get("resolvers") or {"local": data}
        failures = [f"{source}: {snapshot.get('error') or 'lookup failed'}"
                    for source, snapshot in sources.items() if snapshot.get("status") == "failed"]
        status = "failed" if len(failures) == len(sources) else "completed"
        conn.execute("UPDATE scan_dns_enrichment SET status=?, fetched_at=?, data=?, error=? WHERE scan_id=? AND domain=?",
                     (status, data["queried_at"], json.dumps(data), "; ".join(failures)[:500] if status == "failed" else None,
                      scan_id, domain))
        ips = {record["value"] for snapshot in sources.values()
               for record in snapshot.get("records", {}).get("A", [])}
        _queue_ip_enrichment(conn, scan_id, ips)
        _queue_shodan_enrichment(conn, scan_id, ips)
        _index_ip_intel(conn, scan_id)
        _index_shodan(conn, scan_id)
        _index_dns(conn, scan_id)


def fail_dns_enrichment(scan_id: str, domain: str, error: str) -> None:
    with connect() as conn:
        conn.execute("UPDATE scan_dns_enrichment SET status='failed', error=? WHERE scan_id=? AND domain=?",
                     (error[:500], scan_id, domain))
        _index_dns(conn, scan_id)


def retry_dns_enrichment(scan_id: str) -> int:
    with connect() as conn:
        rows = conn.execute("SELECT domain, status, data FROM scan_dns_enrichment WHERE scan_id=?", (scan_id,)).fetchall()
        domains = [row["domain"] for row in rows if row["status"] == "failed" or
                   (row["status"] == "completed" and any(
                       item.get("status") in {"failed", "partial"}
                       for item in json.loads(row["data"]).get("resolvers", {}).values()))]
        for domain in domains:
            conn.execute("UPDATE scan_dns_enrichment SET status='queued', error=NULL WHERE scan_id=? AND domain=?",
                         (scan_id, domain))
        _index_dns(conn, scan_id)
        return len(domains)


def get_dns_enrichment(scan_id: str) -> list[dict[str, Any]]:
    with connect() as conn:
        rows = conn.execute("SELECT domain, status, fetched_at, data, error FROM scan_dns_enrichment WHERE scan_id=? ORDER BY domain", (scan_id,)).fetchall()
    return [{**json.loads(row["data"]), "domain": row["domain"], "status": row["status"],
             "fetched_at": row["fetched_at"], "error": row["error"]} for row in rows]


def _queue_whois_enrichment(conn: sqlite3.Connection, scan_id: str, domain: str | None) -> None:
    name = normalize_whois_domain(domain)
    if name:
        conn.execute("INSERT OR IGNORE INTO scan_whois_enrichment (scan_id, domain, created_at) VALUES (?, ?, ?)",
                     (scan_id, name, now()))


def take_next_whois_enrichment() -> dict[str, str] | None:
    with connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT scan_id, domain FROM scan_whois_enrichment WHERE status='queued' ORDER BY created_at DESC, rowid DESC LIMIT 1").fetchone()
        if row is None:
            return None
        conn.execute("UPDATE scan_whois_enrichment SET status='running' WHERE scan_id=?", (row["scan_id"],))
        return dict(row)


def get_cached_whois(domain: str) -> dict | None:
    with connect() as conn:
        row = conn.execute("SELECT fetched_at, data FROM whois_cache WHERE domain=?", (domain,)).fetchone()
    if row:
        data = json.loads(row["data"])
        lifetime = timedelta(days=7) if data.get("source") == "Registry WHOIS" else timedelta(days=1)
        if (data.get("version") == WHOIS_RESULT_VERSION
                and datetime.now(timezone.utc) - datetime.fromisoformat(row["fetched_at"]) < lifetime):
            return data
    return None


def finish_whois_enrichment(scan_id: str, data: dict) -> None:
    fetched = data["queried_at"]
    with connect() as conn:
        row = conn.execute("SELECT domain FROM scan_whois_enrichment WHERE scan_id=?", (scan_id,)).fetchone()
        if not row:
            return
        conn.execute("UPDATE scan_whois_enrichment SET status='completed', fetched_at=?, data=?, error=NULL WHERE scan_id=?",
                     (fetched, json.dumps(data), scan_id))
        conn.execute("INSERT OR REPLACE INTO whois_cache (domain, fetched_at, data) VALUES (?, ?, ?)",
                     (row["domain"], fetched, json.dumps(data)))
        if data.get("domain") and data["domain"] != row["domain"]:
            conn.execute("INSERT OR REPLACE INTO whois_cache (domain, fetched_at, data) VALUES (?, ?, ?)",
                         (data["domain"], fetched, json.dumps(data)))
        _index_whois(conn, scan_id)


def fail_whois_enrichment(scan_id: str, error: str, *, not_found: bool = False) -> None:
    with connect() as conn:
        conn.execute("UPDATE scan_whois_enrichment SET status=?, error=? WHERE scan_id=?",
                     ("not_found" if not_found else "failed", error[:500], scan_id))
        _index_whois(conn, scan_id)


def retry_whois_enrichment(scan_id: str) -> int:
    with connect() as conn:
        row = conn.execute("SELECT domain, status, data FROM scan_whois_enrichment WHERE scan_id=?", (scan_id,)).fetchone()
        if not row:
            return 0
        if row["status"] == "completed":
            data = json.loads(row["data"])
            if data.get("version") == WHOIS_RESULT_VERSION:
                return 0
        elif row["status"] not in {"failed", "not_found"}:
            return 0
        cursor = conn.execute("UPDATE scan_whois_enrichment SET status='queued', error=NULL WHERE scan_id=?", (scan_id,))
        conn.execute("DELETE FROM whois_cache WHERE domain=?", (row["domain"],))
        if row["status"] == "completed":
            registered = data.get("domain")
            if registered and registered != row["domain"]:
                conn.execute("DELETE FROM whois_cache WHERE domain=?", (registered,))
        _index_whois(conn, scan_id)
        return cursor.rowcount


def get_whois_enrichment(scan_id: str) -> dict | None:
    with connect() as conn:
        row = conn.execute("SELECT domain, status, fetched_at, data, error FROM scan_whois_enrichment WHERE scan_id=?", (scan_id,)).fetchone()
    if not row:
        return None
    data = json.loads(row["data"])
    data["nameserver_products"] = nameserver_products(data.get("nameservers") or [])
    return {**data, "query_domain": row["domain"], "status": row["status"],
            "fetched_at": row["fetched_at"], "error": row["error"]}


def queue_scan(target: str, host: str, user_agent_profile_name: str = "chromium",
               network_mode: str = "direct", referrer_url: str | None = None,
               bulk_mode: bool = False) -> str:
    browser_profile = user_agent_profile(user_agent_profile_name)
    if network_mode not in {"direct", "tor"}:
        raise ValueError("Unsupported network route")
    referrer_url = validate_referrer(referrer_url)
    if not isinstance(bulk_mode, bool):
        raise ValueError("Bulk directory mode must be true or false")
    ranking = tranco.lookup(host) or {}
    scan_id = str(uuid.uuid4())
    with connect() as conn:
        conn.execute(
            """INSERT INTO scans (id, target, host, user_agent_profile, user_agent, network_mode,
                referrer_url, bulk_mode, created_at, tranco_rank, tranco_domain, tranco_list_id,
                tranco_list_date, tranco_refreshed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (scan_id, target, host, user_agent_profile_name, browser_profile["user_agent"],
             network_mode, referrer_url, int(bulk_mode), now(), ranking.get("rank"),
             ranking.get("domain"), ranking.get("list_id"), ranking.get("list_date"),
             ranking.get("refreshed_at")),
        )
        _index_scan_metadata(conn, scan_id)
        if network_mode == "direct":
            _queue_whois_enrichment(conn, scan_id, host)
    return scan_id


def sync_tranco_ranks() -> int:
    """Apply the current public list to encrypted reports and their search index."""
    if not tranco.DB_PATH.is_file():
        return 0
    source = sqlite3.connect(f"file:{tranco.DB_PATH}?mode=ro", uri=True, timeout=10)
    try:
        with connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            rows = conn.execute("""SELECT id, host, tranco_rank, tranco_domain, tranco_list_id,
                tranco_list_date, tranco_refreshed_at FROM scans""").fetchall()
            changed = 0
            for row in rows:
                ranking = tranco.lookup(row["host"], source)
                if not ranking:
                    continue
                values = (ranking["rank"], ranking["domain"], ranking["list_id"],
                          ranking["list_date"], ranking["refreshed_at"])
                if values == tuple(row[key] for key in ("tranco_rank", "tranco_domain",
                                                       "tranco_list_id", "tranco_list_date",
                                                       "tranco_refreshed_at")):
                    continue
                conn.execute("""UPDATE scans SET tranco_rank=?, tranco_domain=?, tranco_list_id=?,
                    tranco_list_date=?, tranco_refreshed_at=? WHERE id=?""", (*values, row["id"]))
                _index_scan_metadata(conn, row["id"])
                changed += 1
            return changed
    finally:
        source.close()


def delete_scan(scan_id: str) -> bool:
    """Remove a saved scan, its indexed evidence, and its artifact directory."""
    try:
        delete_scans([scan_id])
    except LookupError:
        return False
    return True


def delete_scans(scan_ids: list[str]) -> list[str]:
    """Delete a batch of non-running scans in one database transaction."""
    if not isinstance(scan_ids, list) or not 1 <= len(scan_ids) <= 1000:
        raise ValueError("Provide 1 to 1000 scan IDs")
    try:
        ids = list(dict.fromkeys(str(uuid.UUID(scan_id)) for scan_id in scan_ids))
    except (AttributeError, TypeError, ValueError) as exc:
        raise ValueError("Scan IDs must be UUID strings") from exc
    placeholders = ",".join("?" for _ in ids)
    with connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        rows = conn.execute(f"SELECT id, status, bulk_json FROM scans WHERE id IN ({placeholders})", ids).fetchall()
        if len(rows) != len(ids):
            raise LookupError("One or more selected scans were not found")
        running = [row["id"] for row in rows if row["status"] == "running" or
                   json.loads(row["bulk_json"]).get("status") == "running" or
                   json.loads(row["bulk_json"]).get("yara", {}).get("status") == "running"]
        if running:
            raise ScanRunningError(f"{len(running)} running scan(s) cannot be deleted until they finish")
        for table in ("scan_fts", "urlscan_fts", "response_header_fts", "ip_enrichment_fts"):
            conn.execute(f"DELETE FROM {table} WHERE scan_id IN ({placeholders})", ids)
        conn.execute(f"DELETE FROM scans WHERE id IN ({placeholders})", ids)
    for scan_id in ids:
        artifact_dir = DATA_DIR / "artifacts" / scan_id
        if artifact_dir.is_symlink():
            active = artifact_dir.resolve()
            artifact_dir.unlink()
            if active.is_dir() and active.is_relative_to(artifact_store.ACTIVE_ROOT.resolve()):
                shutil.rmtree(active)
        elif artifact_dir.exists():
            shutil.rmtree(artifact_dir)
    return ids


def take_next_scan(*, allow_tor: bool = True) -> dict[str, Any] | None:
    with connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT * FROM scans WHERE status='queued' AND (network_mode='direct' OR ?) ORDER BY created_at, rowid LIMIT 1",
                           (int(allow_tor),)).fetchone()
        if row is None:
            return None
        conn.execute("UPDATE scans SET status='running', started_at=? WHERE id=?", (now(), row["id"]))
        _index_scan_metadata(conn, row["id"])
        return dict(row)


def finish_scan(scan_id: str, **fields: Any) -> None:
    fields = {**fields, "status": "completed", "finished_at": now(), "error": None}
    update_scan(scan_id, **fields)
    queue_technology_analysis(scan_id)


def fail_scan(scan_id: str, error: str) -> None:
    update_scan(scan_id, status="failed", finished_at=now(), error=error[:1000])


def update_scan(scan_id: str, **fields: Any) -> None:
    allowed = {
        "status", "started_at", "finished_at", "error", "user_agent", "target_attempts", "resolved_ips", "connections", "final_url",
        "status_code", "headers", "redirects", "raw_html_path", "dom_path", "screenshot_path",
        "viewport_path", "dom_text", "tls_json", "certificate_chain_path", "favicon_path",
        "favicon_url", "favicon_sha256", "favicon_md5", "favicon_shodan", "site_fingerprint",
        "fingerprint_features", "waf_json", "hosting_json", "cookies_json", "traffic_json", "browser_json",
        "performance_json", "surface_json", "extractions_json", "dast_json", "qr_json", "lookup_errors",
    }
    invalid = set(fields) - allowed
    if invalid:
        raise ValueError(f"Invalid scan fields: {invalid}")
    for key in ("target_attempts", "resolved_ips", "connections", "headers", "redirects", "tls_json", "lookup_errors", "fingerprint_features", "waf_json", "hosting_json", "cookies_json", "traffic_json", "browser_json", "performance_json", "surface_json", "extractions_json", "dast_json", "qr_json"):
        if key in fields and not isinstance(fields[key], str):
            fields[key] = json.dumps(fields[key])
    assignments = ", ".join(f"{key}=?" for key in fields)
    with connect() as conn:
        conn.execute(f"UPDATE scans SET {assignments} WHERE id=?", (*fields.values(), scan_id))
        _index_scan_metadata(conn, scan_id)
        if "traffic_json" in fields:
            _index_traffic(conn, scan_id)
        if "browser_json" in fields:
            _index_browser(conn, scan_id)
        if "performance_json" in fields:
            _index_performance(conn, scan_id)
        if "surface_json" in fields:
            _index_surface(conn, scan_id)
        if "extractions_json" in fields:
            _index_extractions(conn, scan_id)
        if "final_url" in fields or "tls_json" in fields:
            conn.execute("UPDATE scans SET serving_json=? WHERE id=?",
                         (json.dumps(_serving_for_scan(conn, scan_id)), scan_id))
            _index_headers(conn, scan_id)
        if {"dom_text", "raw_html_path", "dom_path"} & fields.keys():
            _index_content(conn, scan_id)
        if "dom_text" in fields:
            conn.execute("DELETE FROM scan_fts WHERE scan_id=?", (scan_id,))
            target = conn.execute("SELECT target FROM scans WHERE id=?", (scan_id,)).fetchone()["target"]
            conn.execute("INSERT INTO scan_fts (scan_id, target, dom_text) VALUES (?, ?, ?)",
                         (scan_id, target, fields["dom_text"]))


def reset_dast_replays() -> None:
    """Return replay jobs interrupted by a worker restart to the queue."""
    with connect() as conn:
        rows = conn.execute("""SELECT id, dast_json FROM scans WHERE status='completed'
            AND json_extract(dast_json, '$.replay.status')='running'""").fetchall()
        for row in rows:
            report = json.loads(row["dast_json"])
            report["replay"]["status"] = "queued"
            conn.execute("UPDATE scans SET dast_json=? WHERE id=?", (json.dumps(report), row["id"]))


def take_next_dast_replay() -> dict[str, Any] | None:
    """Claim one completed capture for the network-isolated replay worker."""
    with connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("""SELECT id, final_url, user_agent, dast_json FROM scans
            WHERE status='completed' AND json_extract(dast_json, '$.replay.status')='queued'
            ORDER BY finished_at, id LIMIT 1""").fetchone()
        if row is None:
            return None
        report = json.loads(row["dast_json"])
        report["replay"]["status"] = "running"
        conn.execute("UPDATE scans SET dast_json=? WHERE id=?", (json.dumps(report), row["id"]))
        main = conn.execute("""SELECT response_index FROM http_responses WHERE scan_id=?
            AND is_main=1 AND response_url=? ORDER BY response_index LIMIT 1""",
            (row["id"], row["final_url"])).fetchone()
        return {"scan_id": row["id"], "final_url": row["final_url"],
                "user_agent": row["user_agent"],
                "response_index": main["response_index"] if main else None}


def finish_dast_replay(scan_id: str, replay: dict[str, Any]) -> None:
    from .dast import combine_findings
    with connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT dast_json FROM scans WHERE id=?", (scan_id,)).fetchone()
        if row is None:
            return
        report = json.loads(row["dast_json"])
        if report.get("replay", {}).get("status") != "running":
            return
        report["replay"] = replay
        report["status"] = "completed" if replay.get("status") == "completed" else "partial"
        report["findings"] = combine_findings(
            [item for item in report.get("findings", []) if item.get("basis") == "observed_live"],
            replay.get("findings", []))
        conn.execute("UPDATE scans SET dast_json=? WHERE id=?", (json.dumps(report), scan_id))
        _index_scan_metadata(conn, scan_id)


def take_next_qr_analysis() -> str | None:
    """Claim a completed report whose retained images need QR decoding."""
    from .qr_codes import VERSION
    with connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("""SELECT id FROM scans WHERE status='completed'
            AND (coalesce(json_extract(qr_json, '$.version'), 0) < ?
                 OR json_extract(qr_json, '$.status')='queued')
            ORDER BY finished_at DESC, id LIMIT 1""", (VERSION,)).fetchone()
        if row is None:
            return None
        conn.execute("UPDATE scans SET qr_json=? WHERE id=?",
                     (json.dumps({"version": VERSION, "status": "running", "items": []}), row["id"]))
        return row["id"]


def finish_qr_analysis(scan_id: str, result: dict[str, Any]) -> None:
    with connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT qr_json FROM scans WHERE id=?", (scan_id,)).fetchone()
        if row is None or json.loads(row["qr_json"]).get("status") != "running":
            return
        conn.execute("UPDATE scans SET qr_json=? WHERE id=?", (json.dumps(result), scan_id))
        _index_scan_metadata(conn, scan_id)


def take_next_bulk_analysis() -> str | None:
    """Claim an explicitly opted-in completed directory scan."""
    from .directory_bulk import VERSION
    with connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("""SELECT id FROM scans WHERE status='completed' AND bulk_mode=1
            AND (coalesce(json_extract(bulk_json, '$.version'), 0) < ?
                 OR json_extract(bulk_json, '$.status')='queued')
            ORDER BY finished_at, id LIMIT 1""", (VERSION,)).fetchone()
        if row is None:
            return None
        conn.execute("UPDATE scans SET bulk_json=? WHERE id=?",
                     (json.dumps({"version": VERSION, "status": "running", "items": []}), row["id"]))
        return row["id"]


def finish_bulk_analysis(scan_id: str, result: dict[str, Any]) -> None:
    with connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT bulk_json FROM scans WHERE id=?", (scan_id,)).fetchone()
        if row is None or json.loads(row["bulk_json"]).get("status") != "running":
            return
        conn.execute("UPDATE scans SET bulk_json=? WHERE id=?", (json.dumps(result), scan_id))
        _index_scan_metadata(conn, scan_id)


def take_next_bulk_type_backfill() -> tuple[str, dict[str, Any]] | None:
    """Claim an archived bulk report for offline type detection."""
    from .directory_bulk import TYPE_VERSION
    with connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("""SELECT id, bulk_json FROM scans WHERE status='completed' AND bulk_mode=1
            AND json_extract(bulk_json, '$.status') IN ('completed', 'partial')
            AND coalesce(json_extract(bulk_json, '$.type_version'), 0) < ?
            AND coalesce(json_extract(bulk_json, '$.type_status'), 'queued')='queued'
            ORDER BY finished_at DESC, id LIMIT 1""", (TYPE_VERSION,)).fetchone()
        if row is None:
            return None
        report = json.loads(row["bulk_json"])
        report["type_status"] = "running"
        conn.execute("UPDATE scans SET bulk_json=? WHERE id=?", (json.dumps(report), row["id"]))
        return row["id"], report


def finish_bulk_type_backfill(scan_id: str, report: dict[str, Any]) -> None:
    with connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT bulk_json FROM scans WHERE id=?", (scan_id,)).fetchone()
        if row is None or json.loads(row["bulk_json"]).get("type_status") != "running":
            return
        report.pop("type_status", None)
        conn.execute("UPDATE scans SET bulk_json=? WHERE id=?", (json.dumps(report), scan_id))
        _index_scan_metadata(conn, scan_id)


def reset_bulk_yara() -> None:
    """Requeue offline YARA jobs interrupted by a replay-worker restart."""
    with connect() as conn:
        conn.execute("UPDATE scans SET bulk_json=json_set(bulk_json, '$.yara.status', 'queued') "
                     "WHERE json_extract(bulk_json, '$.yara.status')='running'")


def take_next_bulk_yara() -> tuple[str, dict[str, Any]] | None:
    from .yara_scan import REVISION, VERSION
    from .directory_bulk import TYPE_VERSION

    with connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("""SELECT id, bulk_json FROM scans
            WHERE status='completed' AND bulk_mode=1
              AND json_extract(bulk_json, '$.status') IN ('completed', 'partial')
              AND coalesce(json_extract(bulk_json, '$.type_version'), 0) >= ?
              AND coalesce(json_extract(bulk_json, '$.downloaded'), 0) > 0
              AND (coalesce(json_extract(bulk_json, '$.yara.version'), 0) < ?
                   OR coalesce(json_extract(bulk_json, '$.yara.revision'), '') != ?
                   OR json_extract(bulk_json, '$.yara.status')='queued')
            ORDER BY finished_at DESC, id LIMIT 1""", (TYPE_VERSION, VERSION, REVISION)).fetchone()
        if row is None:
            return None
        report = json.loads(row["bulk_json"])
        report["yara"] = {"version": VERSION, "revision": REVISION, "status": "running",
                          "files_total": report.get("downloaded", 0), "files_scanned": 0}
        report["indicators"] = {"status": "queued"}
        for item in report.get("items", []):
            item.pop("yara", None)
            item.pop("indicators", None)
        conn.execute("UPDATE scans SET bulk_json=? WHERE id=?", (json.dumps(report), row["id"]))
        return row["id"], report


def update_bulk_yara_progress(scan_id: str, report: dict[str, Any]) -> None:
    with connect() as conn:
        conn.execute("UPDATE scans SET bulk_json=? WHERE id=? AND json_extract(bulk_json, '$.yara.status')='running'",
                     (json.dumps(report), scan_id))


def finish_bulk_yara(scan_id: str, report: dict[str, Any]) -> None:
    with connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT bulk_json FROM scans WHERE id=?", (scan_id,)).fetchone()
        if row is None or json.loads(row["bulk_json"]).get("yara", {}).get("status") != "running":
            return
        conn.execute("UPDATE scans SET bulk_json=? WHERE id=?", (json.dumps(report), scan_id))
        _index_scan_metadata(conn, scan_id)


def queue_bulk_yara(scan_id: str) -> bool:
    """Request a fresh offline scan of retained open-directory files."""
    with connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT status, bulk_mode, bulk_json FROM scans WHERE id=?", (scan_id,)).fetchone()
        if not row or row["status"] != "completed" or not row["bulk_mode"]:
            return False
        report = json.loads(row["bulk_json"])
        if report.get("status") not in {"completed", "partial"} or not report.get("downloaded"):
            return False
        if report.get("yara", {}).get("status") == "running":
            raise ScanRunningError("YARA-X scan is already running")
        report.setdefault("yara", {})["status"] = "queued"
        conn.execute("UPDATE scans SET bulk_json=? WHERE id=?", (json.dumps(report), scan_id))
        return True


def replace_findings(scan_id: str, components: list[dict[str, Any]], vulnerabilities: list[dict[str, Any]]) -> None:
    with connect() as conn:
        conn.execute("DELETE FROM vulnerabilities WHERE scan_id=?", (scan_id,))
        conn.execute("DELETE FROM components WHERE scan_id=?", (scan_id,))
        component_ids: list[int] = []
        for component in components:
            cursor = conn.execute(
                """INSERT INTO components
                (scan_id, name, version, ecosystem, purl, cpe, source, evidence, confidence)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    scan_id, component["name"], component.get("version"), component.get("ecosystem"),
                    component.get("purl"), component.get("cpe"), component["source"],
                    component["evidence"], component["confidence"],
                ),
            )
            component_ids.append(cursor.lastrowid)
        for vuln in vulnerabilities:
            index = vuln["component_index"]
            conn.execute(
                """INSERT INTO vulnerabilities
                (scan_id, component_id, vuln_id, cve_id, summary, severity, cvss_version, cvss_score,
                 cvss_vector, source, url, match_status)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    scan_id, component_ids[index], vuln["vuln_id"], vuln.get("cve_id"),
                    vuln.get("summary"), vuln.get("severity"), vuln.get("cvss_version"),
                    vuln.get("cvss_score"), vuln.get("cvss_vector"), vuln["source"],
                    vuln.get("url"), vuln["match_status"],
                ),
            )
        _index_findings(conn, scan_id)
        _sync_epss_queue(conn, scan_id)


def replace_vulnerabilities(scan_id: str, vulnerabilities: list[dict[str, Any]]) -> None:
    components = get_components(scan_id)
    with connect() as conn:
        conn.execute("DELETE FROM vulnerabilities WHERE scan_id=?", (scan_id,))
        for vuln in vulnerabilities:
            component_id = components[vuln["component_index"]]["id"]
            conn.execute(
                """INSERT INTO vulnerabilities
                (scan_id, component_id, vuln_id, cve_id, summary, severity, cvss_version, cvss_score,
                 cvss_vector, source, url, match_status)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (scan_id, component_id, vuln["vuln_id"], vuln.get("cve_id"), vuln.get("summary"),
                 vuln.get("severity"), vuln.get("cvss_version"), vuln.get("cvss_score"),
                 vuln.get("cvss_vector"), vuln["source"], vuln.get("url"), vuln["match_status"]),
            )
        _index_findings(conn, scan_id)
        _sync_epss_queue(conn, scan_id)


def get_scan(scan_id: str) -> dict[str, Any] | None:
    with connect() as conn:
        row = conn.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
    if row is None:
        return None
    result = dict(row)
    result.update(_user_agent_display(result))
    if result["status"] == "completed" and not json.loads(result["performance_json"]).get("version"):
        har_path = DATA_DIR / "artifacts" / scan_id / "traffic.har.zip"
        if har_path.is_file():
            performance = analyze_har(har_path, json.loads(result["browser_json"]))
            update_scan(scan_id, performance_json=performance)
            result["performance_json"] = json.dumps(performance)
    from .dast import VERSION as DAST_VERSION
    existing_dast = json.loads(result["dast_json"])
    if result["status"] == "completed" and existing_dast.get("version", 0) < DAST_VERSION:
        from .dast import combine_findings, owasp_guidance, passive_findings
        with connect() as conn:
            response_rows = conn.execute("""SELECT response_index, response_url, status_code, resource_type, is_main, body_path
                FROM http_responses WHERE scan_id=? ORDER BY response_index""", (scan_id,)).fetchall()
            header_rows = conn.execute("""SELECT response_index, name, value FROM response_headers
                WHERE scan_id=? ORDER BY response_index, field_index""", (scan_id,)).fetchall()
        headers_by_response: dict[int, list[dict[str, str]]] = {}
        for field in header_rows:
            headers_by_response.setdefault(field["response_index"], []).append(
                {"name": field["name"], "value": field["value"]})
        archived = [{"response_index": item["response_index"], "url": item["response_url"],
                     "status_code": item["status_code"], "resource_type": item["resource_type"],
                     "is_main": bool(item["is_main"]),
                     "body_path": item["body_path"],
                     "headers": headers_by_response.get(item["response_index"], [])}
                    for item in response_rows]
        replay = existing_dast.get("replay") or {"status": "unavailable",
            "reason": "This scan predates HAR capture", "findings": []}
        replay_findings = replay.get("findings") or [item for item in existing_dast.get("findings", [])
            if item.get("basis") != "observed_live"]
        for item in replay_findings:
            item.setdefault("owasp", owasp_guidance(item.get("rule", "")))
        passive = passive_findings(archived, result["final_url"] or result["target"],
                                   performance=json.loads(result["performance_json"]),
                                   tls=json.loads(result["tls_json"])) if archived else [
            item for item in existing_dast.get("findings", []) if item.get("basis") == "observed_live"]
        report = {**existing_dast, "version": DAST_VERSION,
                  "status": existing_dast.get("status") or "partial",
                  "coverage": existing_dast.get("coverage") or {
                      "observed_responses": len(archived),
                      "saved_bodies": sum(bool(item["body_path"]) for item in archived),
                      "scope": "Archived traffic only; offline browser replay unavailable"},
                  "findings": combine_findings(passive, replay_findings),
                  "replay": replay}
        update_scan(scan_id, dast_json=report)
        result["dast_json"] = json.dumps(report)
    if result["status"] == "completed" and result["dom_path"] and json.loads(result["extractions_json"]).get("version", 0) < 2:
        try:
            extractions = _extract_archived_scan(result)
            update_scan(scan_id, extractions_json=extractions)
            result["extractions_json"] = json.dumps(extractions)
        except (OSError, EOFError, ValueError):
            pass
    if result["status"] == "completed" and not (result["site_fingerprint"] or "").startswith(FINGERPRINT_VERSION + ":") and result["raw_html_path"]:
        try:
            digest, features = _fingerprint_archived_html(result["raw_html_path"], result["final_url"] or result["target"])
            if digest:
                update_scan(scan_id, site_fingerprint=digest, fingerprint_features=features)
                result["site_fingerprint"] = digest
                result["fingerprint_features"] = json.dumps(features)
        except (OSError, EOFError, ValueError):
            pass
    for key in ("target_attempts", "resolved_ips", "connections", "headers", "redirects", "tls_json", "lookup_errors", "fingerprint_features", "waf_json", "serving_json", "hosting_json", "cookies_json", "traffic_json", "browser_json", "performance_json", "surface_json", "extractions_json", "dast_json", "qr_json", "bulk_json"):
        result[key] = json.loads(result[key])
    qr_report = result.pop("qr_json")
    result["qr_codes"] = (qr_report if qr_report.get("version") else
                          {"version": 1, "status": "queued" if result["status"] == "completed" else "pending",
                           "items": []})
    bulk_report = result.pop("bulk_json")
    result["bulk_directory"] = (bulk_report if bulk_report.get("version") else
                                {"version": 1, "status": "queued" if result["bulk_mode"] and result["status"] == "completed" else "pending",
                                 "items": []}) if result["bulk_mode"] else None
    result["tls"] = result.pop("tls_json")
    result.pop("waf_json")
    hosting = result.pop("hosting_json")
    if result["status"] == "completed" and hosting.get("version") != HOSTING_VERSION:
        hosting = _scan_hosting(scan_id, result["final_url"] or result["target"],
                                result["target"], result["headers"],
                                _saved_browser_cookies(hosting))
        update_scan(scan_id, hosting_json=hosting)
    if result["status"] == "completed" and hosting.get("applications"):
        add_cookie_components(scan_id, hosting)
    result["hosting"] = hosting if hosting.get("version") else None
    result["hosting_provider"] = hosting.get("provider")
    cookie_inventory = result.pop("cookies_json")
    if result["status"] == "completed" and cookie_inventory.get("version") != COOKIE_INVENTORY_VERSION:
        cookie_inventory = _scan_cookie_inventory(scan_id, hosting)
        update_scan(scan_id, cookies_json=cookie_inventory)
    result["cookies"] = cookie_inventory if cookie_inventory.get("version") else None
    result["technology_analysis"] = get_technology_analysis(scan_id)
    result["components"] = get_components(scan_id)
    result["vulnerabilities"] = get_vulnerabilities(scan_id)
    result["epss"] = get_epss_enrichment(scan_id)
    result["safe_browsing"] = {"configured": bool(settings_store.get_key("GOOGLE_SAFE_BROWSING_API_KEY")) and result["network_mode"] == "direct",
                               "items": get_safe_browsing(scan_id)}
    result["risk"] = score_scan(result, result["vulnerabilities"])
    result["responses"] = get_response_summaries(scan_id)
    result["content_security_policies"] = get_content_security_policies(scan_id)
    serving = result.pop("serving_json")
    result["serving"] = serving if result["status"] == "completed" and serving.get("version") else None
    result["ip_intel"] = get_ip_enrichment(scan_id)
    result["shodan_intel"] = get_shodan_enrichment(scan_id)
    result["dns_records"] = get_dns_enrichment(scan_id)
    result["whois"] = get_whois_enrichment(scan_id)
    traffic = result.pop("traffic_json")
    result["traffic"] = traffic if traffic.get("version") else None
    browser = result.pop("browser_json")
    result["browser"] = browser if browser.get("version") else None
    performance = result.pop("performance_json")
    result["performance"] = performance if performance.get("version") else None
    surface = result.pop("surface_json")
    result["surface"] = surface if surface.get("version") else None
    extracted = result.pop("extractions_json")
    result["extractions"] = extracted if extracted.get("version") else None
    dast_report = result.pop("dast_json")
    result["dast"] = dast_report if dast_report.get("version") else None
    return result


SEARCH_PIVOTS = {"site", "domain", "url", "file", "yara", "serving", "cdn", "csp", "qr", "ip", "asn", "geo", "network", "route", "referrer", "definition", "apikey", "dast", "owasp", "dns", "tls", "cert", "epss", "safebrowsing", "tranco", "agent", "sha256",
                 "ja3s", "ja4s", "favicon", "header", "response", "sha1", "component", "cve", "content", "urlscan", "shodan", "fingerprint", "hosting", "cookie", "whois", "rdap", "traffic", "zeek", "suricata", "technology", "browser", "request", "frame", "worker", "websocket", "performance", "form", "storage", "pwa"}


def _search_parts(query: str) -> tuple[str | None, str]:
    query = query.strip()[:200]
    if ":" in query:
        candidate, value = query.split(":", 1)
        if candidate.lower() in SEARCH_PIVOTS:
            return ("whois" if candidate.lower() == "rdap" else candidate.lower()), value.strip()
    return None, query


def _search_filter(query: str) -> tuple[str, list[Any]]:
    pivot, value = _search_parts(query)
    if not value:
        return "", []
    clean = value.replace('"', ' ').strip()
    if not re.search(r"\w", clean):
        return " WHERE 0", []
    if pivot == "favicon" and re.fullmatch(r"-?\d+", clean):
        return " WHERE s.favicon_shodan=?", [int(clean)]
    if pivot == "tranco":
        match = re.fullmatch(r"top\s*(\d{1,7})", clean, re.I)
        if match:
            return " WHERE s.tranco_rank<=?", [int(match.group(1))]
        if re.fullmatch(r"\d{1,7}", clean):
            return " WHERE s.tranco_rank=?", [int(clean)]
    if pivot == "sha1" and re.fullmatch(r"[0-9a-fA-F]{40}", clean):
        return """ WHERE s.id IN (
            SELECT r.scan_id FROM http_responses r WHERE r.body_sha1=?
            UNION SELECT d.scan_id FROM search_fts JOIN search_docs d ON d.id=search_fts.rowid
            WHERE search_fts MATCH ? AND d.pivot='sha1')""", [clean.lower(), '"' + clean.lower() + '"']
    if pivot == "fingerprint" and re.fullmatch(r"(?:sg[12]:)?[0-9a-fA-F]{64}", clean, re.I):
        if ":" in clean:
            return " WHERE s.site_fingerprint=?", [clean.lower()]
        digest = clean.lower()
        return " WHERE s.site_fingerprint IN (?, ?)", ["sg1:" + digest, FINGERPRINT_VERSION + ":" + digest]
    phrase = '"' + clean + '"' + ('*' if re.fullmatch(r"\w+", clean) else '')
    clause = """ WHERE s.id IN (
        SELECT d.scan_id FROM search_fts JOIN search_docs d ON d.id=search_fts.rowid
        WHERE search_fts MATCH ?"""
    params: list[Any] = [phrase]
    if pivot:
        clause += " AND d.pivot=?"
        params.append(pivot)
    return clause + ")", params


def list_scans(query: str = "", limit: int = 100, offset: int = 0) -> list[dict[str, Any]]:
    limit = max(1, min(limit, 100))
    offset = max(0, offset)
    projection = """SELECT s.id, s.target, s.host, s.user_agent_profile, s.user_agent, s.network_mode, s.referrer_url, s.status, s.created_at, s.finished_at,
        s.status_code, s.target_attempts, s.error, s.favicon_sha256, s.favicon_md5, s.favicon_shodan,
        s.site_fingerprint, s.final_url, s.headers, s.tls_json, s.serving_json, s.hosting_json, s.traffic_json,
        EXISTS(SELECT 1 FROM json_each(s.dast_json, '$.findings') AS finding
            WHERE json_extract(finding.value, '$.rule')='nemesiis-potential-exposure'
              AND json_extract(finding.value, '$.assessment')='potential_exposure') AS nemesiis_signal,
        EXISTS(SELECT 1 FROM json_each(s.dast_json, '$.findings') AS finding
            WHERE json_extract(finding.value, '$.rule')='iis2bleed-potential-exposure'
              AND json_extract(finding.value, '$.assessment')='potential_exposure') AS iis2bleed_signal,
        json_extract(s.bulk_json, '$.status') AS bulk_status,
        json_extract(s.bulk_json, '$.yara.status') AS yara_status,
        s.tranco_rank, s.tranco_domain, s.tranco_list_id, s.tranco_list_date, s.tranco_refreshed_at,
        (SELECT COUNT(*) FROM components c WHERE c.scan_id=s.id) AS component_count,
        (SELECT COUNT(*) FROM vulnerabilities v WHERE v.scan_id=s.id) AS vulnerability_count
        FROM scans s"""
    clause, params = _search_filter(query)
    with connect() as conn:
        rows = conn.execute(projection + clause + " ORDER BY s.created_at DESC, s.rowid DESC LIMIT ? OFFSET ?",
                            (*params, limit, offset)).fetchall()
        findings_by_scan: dict[str, list[dict[str, Any]]] = {row["id"]: [] for row in rows}
        if rows:
            placeholders = ",".join("?" for _ in rows)
            for finding in conn.execute(
                f"SELECT scan_id, cve_id, vuln_id, severity, match_status FROM vulnerabilities WHERE scan_id IN ({placeholders})",
                [row["id"] for row in rows],
            ):
                findings_by_scan[finding["scan_id"]].append(dict(finding))
    result = []
    for row in rows:
        item = dict(row)
        item.update(_user_agent_display(item))
        item["headers"] = json.loads(item["headers"])
        item["tls"] = json.loads(item.pop("tls_json"))
        risk = score_scan(item, findings_by_scan[item["id"]])
        item.pop("nemesiis_signal", None)
        item.pop("iis2bleed_signal", None)
        item["risk_score"] = risk["score"] if risk else None
        item["risk_level"] = risk["level"] if risk else None
        item["risk_label"] = risk["label"] if risk else None
        serving = json.loads(item.pop("serving_json"))
        item["serving_vendors"] = [{key: finding.get(key) for key in ("name", "category", "scope", "confidence")}
                                   for finding in serving.get("findings", []) if finding.get("category") != "routing"]
        item["cdn_vendors"] = [{key: finding.get(key) for key in ("name", "scope", "host")}
                               for finding in serving.get("cdn_findings", [])]
        hosting = json.loads(item.pop("hosting_json"))
        item["hosting_provider"] = hosting.get("provider")
        item["hosting_service"] = hosting.get("service")
        traffic = json.loads(item.pop("traffic_json"))
        item["traffic_status"] = traffic.get("status")
        item["traffic_alert_count"] = traffic.get("suricata", {}).get("alert_count", 0) + traffic.get("zeek", {}).get("counts", {}).get("notice", 0)
        item.pop("headers")
        item.pop("tls")
        item.pop("final_url")
        attempts = json.loads(item.pop("target_attempts"))
        item["response_codes"] = [attempt["status_code"] for attempt in attempts
                                  if attempt.get("status_code") is not None]
        if not item["response_codes"] and item["status_code"] is not None:
            item["response_codes"] = [item["status_code"]]
        result.append(item)
    return result


def count_scans(query: str = "") -> int:
    clause, params = _search_filter(query)
    with connect() as conn:
        return conn.execute("SELECT COUNT(*) FROM scans s" + clause, params).fetchone()[0]


def get_components(scan_id: str) -> list[dict[str, Any]]:
    with connect() as conn:
        rows = conn.execute("SELECT * FROM components WHERE scan_id=? ORDER BY id", (scan_id,)).fetchall()
    return [dict(row) for row in rows]


def get_vulnerabilities(scan_id: str) -> list[dict[str, Any]]:
    with connect() as conn:
        rows = conn.execute("SELECT * FROM vulnerabilities WHERE scan_id=? ORDER BY cve_id, vuln_id", (scan_id,)).fetchall()
    return [dict(row) for row in rows]


def unrated_osv_advisories() -> list[str]:
    """Return archived OSV matches whose publisher rating is absent or stale."""
    retry_before = (datetime.now(timezone.utc) - timedelta(days=30)).isoformat(timespec="seconds")
    with connect() as conn:
        rows = conn.execute("""SELECT DISTINCT v.vuln_id FROM vulnerabilities v
            LEFT JOIN search_meta m ON m.key='osv-severity:' || v.vuln_id
            WHERE v.source='OSV' AND v.severity IS NULL
              AND (m.value IS NULL OR m.value<?)
            ORDER BY v.vuln_id""", (retry_before,)).fetchall()
    return [row["vuln_id"] for row in rows]


def finish_osv_severity_backfill(vulnerability_id: str, severity: str | None) -> int:
    """Update all saved occurrences and defer unrated rechecks for 30 days."""
    if severity not in {None, "CRITICAL", "HIGH", "MEDIUM", "LOW"}:
        raise ValueError("Invalid advisory severity")
    with connect() as conn:
        affected = conn.execute("""SELECT DISTINCT scan_id FROM vulnerabilities
            WHERE source='OSV' AND vuln_id=? AND severity IS NULL""", (vulnerability_id,)).fetchall()
        if severity:
            conn.execute("""UPDATE vulnerabilities SET severity=?
                WHERE source='OSV' AND vuln_id=? AND severity IS NULL""", (severity, vulnerability_id))
            for row in affected:
                _index_findings(conn, row["scan_id"])
        conn.execute("INSERT OR REPLACE INTO search_meta(key, value) VALUES (?, ?)",
                     ("osv-severity:" + vulnerability_id, now()))
    return len(affected) if severity else 0


def get_urlscan_cache(scan_id: str, key: str) -> dict[str, Any] | None:
    with connect() as conn:
        row = conn.execute("SELECT fetched_at, result FROM urlscan_cache WHERE scan_id=? AND cache_key=?",
                           (scan_id, key)).fetchone()
        if not row:
            return None
        result = json.loads(row["result"])
        if key.startswith("search|") and isinstance(result.get("results"), list):
            def item_uuid(item: Any) -> str | None:
                if not isinstance(item, dict):
                    return None
                task = item.get("task")
                return item.get("_id") or (task.get("uuid") if isinstance(task, dict) else None)

            uuids = list(dict.fromkeys(item_uuid(item) for item in result["results"]))
            uuids = [uuid for uuid in uuids if isinstance(uuid, str) and len(uuid) == 36]
            if uuids:
                placeholders = ",".join("?" for _ in uuids)
                saved = conn.execute(f"SELECT cache_key, result FROM urlscan_cache WHERE scan_id=? AND cache_key IN ({placeholders})",
                                     (scan_id, *("result|" + uuid for uuid in uuids))).fetchall()
                full_by_uuid = {entry["cache_key"][7:]: json.loads(entry["result"]) for entry in saved}
                updated = []
                for item in result["results"]:
                    if not isinstance(item, dict):
                        updated.append(item)
                        continue
                    uuid = item_uuid(item)
                    full = full_by_uuid.get(uuid, {})
                    merged = dict(item)
                    if "verdicts" in full:
                        merged["verdicts"] = full["verdicts"]
                    if "labels" in full:
                        merged["labels"] = full["labels"]
                    updated.append(merged)
                result = {**result, "results": updated}
    return {"fetched_at": row["fetched_at"], "result": result}


def set_urlscan_cache(scan_id: str, key: str, result: dict[str, Any]) -> None:
    with connect() as conn:
        content = json.dumps(result)
        conn.execute("INSERT OR REPLACE INTO urlscan_cache (scan_id, cache_key, fetched_at, result) VALUES (?, ?, ?, ?)",
                     (scan_id, key, now(), content))
        conn.execute("DELETE FROM urlscan_fts WHERE scan_id=? AND cache_key=?", (scan_id, key))
        conn.execute("INSERT INTO urlscan_fts (scan_id, cache_key, values_text) VALUES (?, ?, ?)",
                     (scan_id, key, content))
        _index_urlscan(conn, scan_id)


def all_urlscan_cache(scan_id: str) -> list[dict[str, Any]]:
    with connect() as conn:
        rows = conn.execute("SELECT cache_key, fetched_at, result FROM urlscan_cache WHERE scan_id=? ORDER BY fetched_at",
                            (scan_id,)).fetchall()
    return [{"key": row["cache_key"], "fetched_at": row["fetched_at"], "result": json.loads(row["result"])} for row in rows]


def save_technology_runtime(scan_id: str, runtime: dict) -> None:
    """Preserve runtime signals collected before the browser context closes."""
    with connect() as conn:
        conn.execute("INSERT OR IGNORE INTO scan_technology_analysis(scan_id) VALUES (?)", (scan_id,))
        conn.execute("UPDATE scan_technology_analysis SET runtime_json=? WHERE scan_id=?",
                     (json.dumps(runtime), scan_id))


def queue_technology_analysis(scan_id: str) -> None:
    with connect() as conn:
        conn.execute("INSERT OR IGNORE INTO scan_technology_analysis(scan_id) VALUES (?)", (scan_id,))
        conn.execute("UPDATE scan_technology_analysis SET status='queued', error=NULL WHERE scan_id=?", (scan_id,))


def get_technology_analysis(scan_id: str) -> dict[str, Any]:
    with connect() as conn:
        row = conn.execute("SELECT * FROM scan_technology_analysis WHERE scan_id=?", (scan_id,)).fetchone()
    if not row:
        return {"status": "pending", "version": 0, "findings": [], "runtime_available": False,
                "api_keys": {"version": 0, "findings": []}}
    result = json.loads(row["findings_json"])
    return {"status": row["status"], "version": row["rule_version"],
            "analyzed_at": row["analyzed_at"], "error": row["error"],
            "runtime_available": bool(json.loads(row["runtime_json"]).get("version")),
            "findings": result.get("findings", []),
            "analyzed_files": result.get("analyzed_files", 0),
            "unreadable": result.get("unreadable", []),
            "runtime_checked_nodes": result.get("runtime_checked_nodes"),
            "runtime_truncated": result.get("runtime_truncated", False),
            "runtime_error": result.get("runtime_error"),
            "api_keys": result.get("api_keys", {"version": 0, "findings": []})}


def take_next_technology_analysis() -> str | None:
    with connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("""SELECT a.scan_id FROM scan_technology_analysis a
            JOIN scans s ON s.id=a.scan_id WHERE a.status='queued' AND s.status='completed'
            ORDER BY s.created_at DESC, s.rowid DESC LIMIT 1""").fetchone()
        if row is None:
            return None
        conn.execute("UPDATE scan_technology_analysis SET status='running' WHERE scan_id=?", (row["scan_id"],))
        return row["scan_id"]


def load_technology_inputs(scan_id: str) -> dict[str, Any]:
    """Load only archived, same-scan content. No additional network requests."""
    with connect() as conn:
        scan = conn.execute("SELECT target, final_url, raw_html_path, dom_path, cookies_json FROM scans WHERE id=? AND status='completed'",
                            (scan_id,)).fetchone()
        if not scan:
            raise ValueError("Completed scan not found")
        responses = [dict(row) for row in conn.execute("""SELECT response_index, response_url, resource_type,
            body_sha1, body_path FROM http_responses WHERE scan_id=? ORDER BY response_index""", (scan_id,))]
        fields = [dict(row) for row in conn.execute("""SELECT response_index, response_url, name, value
            FROM response_headers WHERE scan_id=? ORDER BY response_index, field_index""", (scan_id,))]
        analysis = conn.execute("SELECT runtime_json FROM scan_technology_analysis WHERE scan_id=?", (scan_id,)).fetchone()
    root = (DATA_DIR / "artifacts" / scan_id).resolve()

    def read_html(value: str | None) -> str:
        if not value:
            return ""
        path = Path(value)
        if not path.resolve().is_relative_to(root):
            raise OSError("HTML path outside scan archive")
        with artifact_store.open_gzip_text(path) as body:
            return body.read(8 * 1024 * 1024 + 1)[:8 * 1024 * 1024]

    cookies = json.loads(scan["cookies_json"]).get("cookies", [])
    site_host = _domain_from_url(scan["final_url"] or scan["target"]).removeprefix("www.")
    def same_site(host: str) -> bool:
        host = host.lower().lstrip(".")
        return bool(site_host and (host == site_host or host.endswith("." + site_host) or
                                   (host.count(".") >= 1 and site_host.endswith("." + host))))
    names = sorted({item["name"] for item in cookies if item.get("name") and
                    same_site(item.get("domain") or "") and
                    ("browser" in item.get("sources", []) or any(
                        same_site(_domain_from_url(url)) for url in item.get("response_urls", [])))})
    try:
        raw = read_html(scan["raw_html_path"])
    except (OSError, EOFError):
        raw = ""
    try:
        dom = read_html(scan["dom_path"])
    except (OSError, EOFError):
        dom = raw
    return {"final_url": scan["final_url"] or scan["target"], "raw_html": raw,
            "rendered_html": dom, "responses": responses, "header_fields": fields,
            "cookie_names": names, "runtime": json.loads(analysis["runtime_json"]) if analysis else {},
            "artifact_root": root}


def load_saved_definitions(scan_id: str) -> dict[str, Any]:
    """Use the same parsed definitions shown in the report for API key analysis."""
    with connect() as conn:
        row = conn.execute("SELECT extractions_json FROM scans WHERE id=?", (scan_id,)).fetchone()
    return json.loads(row["extractions_json"]) if row else {}


def finish_technology_analysis(scan_id: str, result: dict, vulnerabilities: list[dict] | None = None,
                               lookup_errors: list[str] | None = None) -> None:
    """Replace derived findings atomically while preserving independently captured evidence."""
    candidates = [item for item in result.get("findings", []) if item.get("purl") and item.get("version")
                  and item.get("confidence") == "high"]
    with connect() as conn:
        conn.execute("DELETE FROM components WHERE scan_id=? AND source='source-analysis'", (scan_id,))
        existing = {(row["name"].lower(), row["version"] or ""): dict(row) for row in conn.execute(
            "SELECT * FROM components WHERE scan_id=?", (scan_id,))}
        component_ids: dict[tuple[str, str], int] = {}
        rank = {"low": 1, "medium": 2, "high": 3}
        for finding in result.get("findings", []):
            key = (finding["name"].lower(), finding.get("version") or "")
            previous = existing.get(key)
            if previous is None and finding.get("version"):
                previous = existing.get((key[0], ""))
            if previous is None and not finding.get("version"):
                same_name = [row for (name, _), row in existing.items() if name == key[0]]
                if len(same_name) == 1:
                    previous = same_name[0]
            if previous is not None:
                confidence = max((previous["confidence"], finding["confidence"]), key=rank.__getitem__)
                version = previous["version"] or finding.get("version")
                purl = previous["purl"] or (finding.get("purl") if confidence == "high" else None)
                conn.execute("""UPDATE components SET name=?, version=?, ecosystem=?, purl=?, confidence=?
                    WHERE id=?""", (finding["name"], version,
                    previous["ecosystem"] or ("npm" if purl and purl.startswith("pkg:npm/") else None),
                    purl, confidence, previous["id"]))
                existing.pop((previous["name"].lower(), previous["version"] or ""), None)
                previous.update(name=finding["name"], version=version, purl=purl, confidence=confidence)
                existing[(key[0], version or "")] = previous
                component_ids[key] = previous["id"]
                continue
            item = finding["evidence"][0]
            description = f"{item['rule']} ({item['scope']}) at {item.get('url') or '(page)'}: {item['excerpt']}"[:1000]
            purl = finding.get("purl") if finding.get("confidence") == "high" else None
            cursor = conn.execute("""INSERT INTO components
                (scan_id, name, version, ecosystem, purl, cpe, source, evidence, confidence)
                VALUES (?, ?, ?, ?, ?, NULL, 'source-analysis', ?, ?)""",
                (scan_id, finding["name"], finding.get("version"),
                 "npm" if purl and purl.startswith("pkg:npm/") else None,
                 purl, description, finding["confidence"]))
            component_ids[key] = cursor.lastrowid
            existing[key] = {"id": cursor.lastrowid, "name": finding["name"],
                             "version": finding.get("version"), "purl": purl,
                             "confidence": finding["confidence"]}
        for vuln in vulnerabilities or []:
            index = vuln.get("component_index")
            if not isinstance(index, int) or index < 0 or index >= len(candidates):
                continue
            candidate = candidates[index]
            component_id = component_ids.get((candidate["name"].lower(), candidate.get("version") or ""))
            if component_id is None:
                continue
            if conn.execute("""SELECT 1 FROM vulnerabilities WHERE component_id=? AND vuln_id=?
                AND source=? LIMIT 1""", (component_id, vuln["vuln_id"], vuln["source"])).fetchone():
                continue
            conn.execute("""INSERT INTO vulnerabilities
                (scan_id, component_id, vuln_id, cve_id, summary, severity, cvss_version, cvss_score,
                 cvss_vector, source, url, match_status)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (scan_id, component_id, vuln["vuln_id"], vuln.get("cve_id"), vuln.get("summary"),
                 vuln.get("severity"), vuln.get("cvss_version"), vuln.get("cvss_score"),
                 vuln.get("cvss_vector"), vuln["source"], vuln.get("url"), vuln["match_status"]))
        result["lookup_errors"] = lookup_errors or []
        conn.execute("""UPDATE scan_technology_analysis SET rule_version=?, status='completed',
            findings_json=?, analyzed_at=?, error=NULL WHERE scan_id=?""",
            (TECHNOLOGY_VERSION, json.dumps(result), now(), scan_id))
        _index_findings(conn, scan_id)
        _index_technology(conn, scan_id)
        _sync_epss_queue(conn, scan_id)


def fail_technology_analysis(scan_id: str, error: str) -> None:
    with connect() as conn:
        conn.execute("UPDATE scan_technology_analysis SET status='failed', error=? WHERE scan_id=?",
                     (error[:500], scan_id))
