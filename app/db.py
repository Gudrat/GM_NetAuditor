"""SQLite storage for scans, hosts, services and findings.

A single module-level path plus a lock keeps writes safe across the
background scan threads without needing a connection pool.
"""

import json
import os
import secrets
import sqlite3
import threading
import time

from . import log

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
CREATE TABLE IF NOT EXISTS scores (
  id      INTEGER PRIMARY KEY AUTOINCREMENT,
  score   INTEGER NOT NULL,
  high    INTEGER,
  medium  INTEGER,
  low     INTEGER,
  created REAL NOT NULL
);
"""


# Columns added after the first release — created by _migrate on existing DBs.
_HOST_COLS = [
    ("name", "TEXT"),            # user-assigned friendly name
    ("dtype", "TEXT"),           # guessed device type (router/camera/pc…)
    ("note", "TEXT"),            # free-form user note
    ("known", "INTEGER DEFAULT 0"),   # 1 = user marked this device as trusted
    ("online", "INTEGER DEFAULT 1"),  # seen in the latest discovery
]


def init_db(path: str) -> None:
    global _DB_PATH
    _DB_PATH = path
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with _connect() as c:
        # WAL lets HTTP reads and scan-thread writes proceed concurrently with
        # far fewer brief "database is locked" stalls; NORMAL is safe under WAL.
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("PRAGMA synchronous=NORMAL")
        c.executescript(_SCHEMA)
        _migrate(c)
        c.commit()


def _migrate(c) -> None:
    cols = {r[1] for r in c.execute("PRAGMA table_info(hosts)").fetchall()}
    for col, decl in _HOST_COLS:
        if col not in cols:
            c.execute(f"ALTER TABLE hosts ADD COLUMN {col} {decl}")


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
    # Keep the history bounded on a 24/7 device (like scores) — oldest rows go.
    _write("DELETE FROM scans WHERE id NOT IN "
           "(SELECT id FROM scans ORDER BY id DESC LIMIT 500)")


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


def set_hosts_online(online_ips) -> None:
    """Mark the given IPs online and every other known host offline.

    Called only after a full-subnet discovery, so a single-target scan
    (e.g. the router check) never flips everything to offline.
    """
    ips = [ip for ip in online_ips if ip]
    with _LOCK, _connect() as c:
        c.execute("UPDATE hosts SET online=0")
        if ips:
            placeholders = ",".join("?" * len(ips))
            c.execute(
                f"UPDATE hosts SET online=1 WHERE ip IN ({placeholders})", ips)
        c.commit()


def clear_devices() -> None:
    """Wipe the discovered-device inventory and every port/service tied to it.
    The Devices and Ports pages share the same hosts, so with no devices the
    old port list is meaningless — both tables are emptied together. A fresh
    network scan repopulates them. Checkpointed so the clear survives a
    power-off."""
    with _LOCK, _connect() as c:
        c.execute("DELETE FROM services")
        c.execute("DELETE FROM hosts")
        c.commit()
    checkpoint()


def set_host_meta(ip, name=None, known=None, note=None, dtype=None) -> None:
    sets, vals = [], []
    if name is not None:
        sets.append("name=?"); vals.append(name)
    if known is not None:
        sets.append("known=?"); vals.append(int(bool(known)))
    if note is not None:
        sets.append("note=?"); vals.append(note)
    if dtype is not None:
        sets.append("dtype=?"); vals.append(dtype)
    if not sets:
        return
    vals.append(ip)
    _write(f"UPDATE hosts SET {', '.join(sets)} WHERE ip=?", tuple(vals))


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


def prune_services(ip, keep_ports) -> None:
    """Drop services of `ip` whose port isn't in `keep_ports` — so a port that
    was closed since the last scan (e.g. after disabling UPnP) stops being
    reported. Called after a fresh port scan of that host."""
    ports = [int(p) for p in keep_ports]
    with _LOCK, _connect() as c:
        if ports:
            ph = ",".join("?" * len(ports))
            c.execute(f"DELETE FROM services WHERE ip=? AND port NOT IN ({ph})",
                      (ip, *ports))
        else:
            c.execute("DELETE FROM services WHERE ip=?", (ip,))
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
    # Journal every finding with its source, so the log shows where each
    # problem came from (which host triggered it).
    log.log(f"[{severity}] {title}" + (f" — {ip}" if ip else ""), "находка")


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


# ---- security score (overall posture, 0–100) + history ---------------------

# Penalty per finding by severity; "info" findings are neutral (many are
# positive, e.g. "сеть защищена"). A clean network stays at 100.
_SCORE_WEIGHT = {"high": 15, "medium": 7, "low": 2, "info": 0}


def _grade(score: int) -> str:
    if score >= 90:
        return "Отлично"
    if score >= 75:
        return "Хорошо"
    if score >= 50:
        return "Средне"
    if score >= 25:
        return "Слабо"
    return "Критично"


def security_score() -> dict:
    """Overall 0–100 posture score from the current findings, plus a breakdown."""
    counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
    for r in _query("SELECT severity, COUNT(*) AS c FROM findings GROUP BY severity"):
        counts[r["severity"]] = counts.get(r["severity"], 0) + r["c"]
    penalty = sum(_SCORE_WEIGHT.get(s, 0) * n for s, n in counts.items())
    score = max(0, 100 - penalty)
    return {"score": score, "grade": _grade(score), "counts": counts}


def snapshot_score() -> None:
    """Record the current score for the trend chart (keep the last 500)."""
    s = security_score()
    c = s["counts"]
    _write("INSERT INTO scores(score, high, medium, low, created) "
           "VALUES(?,?,?,?,?)",
           (s["score"], c["high"], c["medium"], c["low"], time.time()))
    _write("DELETE FROM scores WHERE id NOT IN "
           "(SELECT id FROM scores ORDER BY id DESC LIMIT 500)")


def score_history(limit: int = 60):
    rows = _query("SELECT score, high, medium, low, created FROM scores "
                  "ORDER BY id DESC LIMIT ?", (limit,))
    rows.reverse()
    return rows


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


def get_api_pin() -> str:
    """Shared 6-digit PIN that gates the API for non-local clients. Generated
    once on first use and kept in the state table; shown only on the device's
    own screen (see /api/info for a local client)."""
    pin = get_state("api_pin")
    if not pin:
        pin = f"{secrets.randbelow(1000000):06d}"
        set_state("api_pin", pin)
        checkpoint()
    return pin


def checkpoint() -> None:
    """Flush the WAL into the main DB file and fsync it. We run with
    synchronous=NORMAL for speed, so a just-saved change can sit only in the
    -wal file; checkpointing after a config write guarantees it reaches disk and
    survives even a hard power-off (the appliance is powered off by pulling the
    plug)."""
    try:
        with _LOCK, _connect() as c:
            c.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    except sqlite3.Error:
        pass


# ---- internet speed results (structured, for the charts on the speed page) --
# Stored in the state table: speed_last = the most recent measurement,
# speed_history = a rolling list of the last runs (for the trend chart). Kept
# small so the 512 MB Pi never grows this unbounded.

_SPEED_HISTORY_MAX = 30


def save_speed(result: dict) -> None:
    """Persist one speed measurement (down/up/ping/jitter/loss/ts) as the last
    result and append it to the rolling history, then flush to disk."""
    try:
        set_state("speed_last", json.dumps(result))
        raw = get_state("speed_history")
        hist = json.loads(raw) if raw else []
        if not isinstance(hist, list):
            hist = []
        hist.append(result)
        hist = hist[-_SPEED_HISTORY_MAX:]
        set_state("speed_history", json.dumps(hist))
    except (sqlite3.Error, ValueError, TypeError):
        return
    checkpoint()


def get_speed() -> dict:
    """Return {last, history} for the speed page charts."""
    out = {"last": None, "history": []}
    try:
        raw = get_state("speed_last")
        if raw:
            out["last"] = json.loads(raw)
        rawh = get_state("speed_history")
        if rawh:
            h = json.loads(rawh)
            if isinstance(h, list):
                out["history"] = h
    except ValueError:
        pass
    return out


# ---- findings for notifications --------------------------------------------

_SEV_RANK = {"high": 0, "medium": 1, "low": 2, "info": 3}


def findings_since(ts: float, min_sev: str = "info"):
    """Findings created at/after `ts` and at/above `min_sev` severity."""
    max_rank = _SEV_RANK.get(min_sev, 3)
    rows = _query("SELECT * FROM findings WHERE created >= ?", (ts,))
    rows = [r for r in rows if _SEV_RANK.get(r["severity"], 3) <= max_rank]
    rows.sort(key=lambda r: _SEV_RANK.get(r["severity"], 9))
    return rows


# ---- settings (stored as one JSON blob in the state table) -----------------

_SETTINGS_DEFAULTS = {
    "sched_enabled": False,
    "sched_interval_min": 180,
    "sched_type": "changes",          # changes | full | vuln | router | wifi
    "notify_enabled": False,
    "notify_channel": "telegram",     # telegram | webhook
    "notify_telegram_token": "",
    "notify_telegram_chat": "",
    "notify_webhook_url": "",
    "notify_min_sev": "medium",       # info | low | medium | high
    "alert_unknown": False,           # raise a finding for devices not marked "свои"
    "scan_subnets": "",               # extra subnets to scan besides the local one
    "pw_custom": [],                  # user-maintained [{name,user,password}] list
    "sound_click": False,             # buzzer tick on button press
    "sound_done": False,              # buzzer signal when a scan finishes
    "sound_boot": False,              # buzzer jingle on system start
}


def get_settings() -> dict:
    s = dict(_SETTINGS_DEFAULTS)
    raw = get_state("settings")
    if raw:
        try:
            saved = json.loads(raw)
            if isinstance(saved, dict):
                s.update({k: saved[k] for k in _SETTINGS_DEFAULTS if k in saved})
        except (ValueError, TypeError):
            pass
    return s


def set_settings(patch: dict) -> dict:
    s = get_settings()
    for k in _SETTINGS_DEFAULTS:
        if k in patch:
            s[k] = patch[k]
    set_state("settings", json.dumps(s))
    checkpoint()          # make the saved settings durable immediately
    return s
