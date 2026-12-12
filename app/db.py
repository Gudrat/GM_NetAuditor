"""SQLite storage for scans, hosts, services and findings.

A single module-level path plus a lock keeps writes safe across the
background scan threads without needing a connection pool.
"""

import os
import sqlite3
import threading
import time

_LOCK = threading.Lock()
_DB_PATH = None

_SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
  id       INTEGER PRIMARY KEY AUTOINCREMENT,
  type     TEXT NOT NULL,
  target   TEXT,
  status   TEXT NOT NULL,
  started  REAL NOT NULL,
  finished REAL,
  summary  TEXT
);
CREATE TABLE IF NOT EXISTS hosts (
  ip         TEXT PRIMARY KEY,
  mac        TEXT,
  vendor     TEXT,
  hostname   TEXT,
  first_seen REAL,
  last_seen  REAL
);
CREATE TABLE IF NOT EXISTS services (
  id        INTEGER PRIMARY KEY AUTOINCREMENT,
  ip        TEXT NOT NULL,
  port      INTEGER NOT NULL,
  proto     TEXT,
  name      TEXT,
  product   TEXT,
  version   TEXT,
  last_seen REAL,
  UNIQUE(ip, port, proto)
);
CREATE TABLE IF NOT EXISTS findings (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  ip             TEXT,
  severity       TEXT NOT NULL,
  category       TEXT,
  title          TEXT NOT NULL,
  detail         TEXT,
  recommendation TEXT,
  created        REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS state (
  key     TEXT PRIMARY KEY,
  value   TEXT,
  updated REAL
);
"""


def init_db(path: str) -> None:
    global _DB_PATH
    _DB_PATH = path
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with _connect() as c:
        c.executescript(_SCHEMA)
        c.commit()


def _connect() -> sqlite3.Connection:
    c = sqlite3.connect(_DB_PATH, timeout=10)
    c.row_factory = sqlite3.Row
    return c


def _write(sql: str, params: tuple = ()):  # one locked write
    with _LOCK, _connect() as c:
        cur = c.execute(sql, params)
        c.commit()
        return cur.lastrowid


def _query(sql: str, params: tuple = ()):
    with _connect() as c:
        return [dict(r) for r in c.execute(sql, params).fetchall()]


# ---- scans -----------------------------------------------------------------

def record_scan(job: dict) -> None:
    _write(
        "INSERT INTO scans(type, target, status, started, finished, summary) "
        "VALUES(?,?,?,?,?,?)",
        (job["type"], job.get("target"), job["status"],
         job["started"], job.get("finished"), job.get("summary", "")),
    )


def list_scans(limit: int = 50):
    return _query("SELECT * FROM scans ORDER BY started DESC LIMIT ?", (limit,))


# ---- hosts -----------------------------------------------------------------

def upsert_host(ip, mac=None, vendor=None, hostname=None) -> None:
    now = time.time()
    with _LOCK, _connect() as c:
        c.execute(
            "INSERT INTO hosts(ip, mac, vendor, hostname, first_seen, last_seen) "
            "VALUES(?,?,?,?,?,?) "
            "ON CONFLICT(ip) DO UPDATE SET "
            "  mac=COALESCE(excluded.mac, hosts.mac), "
            "  vendor=COALESCE(excluded.vendor, hosts.vendor), "
            "  hostname=COALESCE(excluded.hostname, hosts.hostname), "
            "  last_seen=excluded.last_seen",
            (ip, mac, vendor, hostname, now, now),
        )
        c.commit()


def list_hosts():
    return _query("SELECT * FROM hosts ORDER BY ip")


def _ip_sort_key(ip: str):
    try:
        return tuple(int(p) for p in ip.split("."))
    except ValueError:
        return (0, 0, 0, 0)


# ---- services --------------------------------------------------------------

def upsert_service(ip, port, proto="tcp", name=None, product=None, version=None):
    now = time.time()
    with _LOCK, _connect() as c:
        c.execute(
            "INSERT INTO services(ip, port, proto, name, product, version, last_seen) "
            "VALUES(?,?,?,?,?,?,?) "
            "ON CONFLICT(ip, port, proto) DO UPDATE SET "
            "  name=excluded.name, product=excluded.product, "
            "  version=excluded.version, last_seen=excluded.last_seen",
            (ip, port, proto, name, product, version, now),
        )
        c.commit()


def list_services(ip=None):
    if ip:
        return _query("SELECT * FROM services WHERE ip=? ORDER BY port", (ip,))
    return _query("SELECT * FROM services ORDER BY ip, port")


# ---- findings --------------------------------------------------------------

def add_finding(ip, severity, category, title, detail="", recommendation=""):
    _write(
        "INSERT INTO findings(ip, severity, category, title, detail, "
        "recommendation, created) VALUES(?,?,?,?,?,?,?)",
        (ip, severity, category, title, detail, recommendation, time.time()),
    )


def list_findings():
    rows = _query("SELECT * FROM findings ORDER BY created DESC")
    order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    rows.sort(key=lambda r: order.get(r["severity"], 9))
    return rows


def clear_findings(category=None):
    if category is None:
        _write("DELETE FROM findings")
    else:
        _write("DELETE FROM findings WHERE category=?", (category,))


# ---- key/value state (e.g. the change-detection baseline) ------------------

def set_state(key, value):
    _write(
        "INSERT INTO state(key, value, updated) VALUES(?,?,?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value, "
        "updated=excluded.updated",
        (key, value, time.time()),
    )


def get_state(key):
    rows = _query("SELECT value FROM state WHERE key=?", (key,))
    return rows[0]["value"] if rows else None
