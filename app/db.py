# Автор: Гудрат Мехдиев
# Версия проекта: см. app/__init__.py
"""Хранилище SQLite для сканов, хостов, сервисов и находок.

Один путь к БД на уровне модуля плюс блокировка делают запись безопасной из
фоновых потоков сканирования без пула соединений.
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


# Столбцы, добавленные после первого релиза — создаёт _migrate в уже существующих БД.
_HOST_COLS = [
    ("name", "TEXT"),            # заданное пользователем понятное имя
    ("dtype", "TEXT"),           # предполагаемый тип устройства (роутер/камера/пк…)
    ("note", "TEXT"),            # свободная заметка пользователя
    ("known", "INTEGER DEFAULT 0"),   # 1 = пользователь пометил устройство как «своё»
    ("online", "INTEGER DEFAULT 1"),  # замечено в последнем обнаружении
    ("os_guess", "TEXT"),             # догадка nmap -O об ОС (опционально, см. nmap_os_detect)
]


def init_db(path: str) -> None:
    """Открыть/создать БД по пути, включить режим WAL и применить схему + миграции."""
    global _DB_PATH
    _DB_PATH = path
    parent = os.path.dirname(path)
    if parent:                             # путь с каталогом — создаём каталог при необходимости
        os.makedirs(parent, exist_ok=True)
    with _connect() as c:
        # WAL позволяет HTTP-чтениям и записи из потока скана идти параллельно с
        # куда меньшим числом коротких зависаний "database is locked"; NORMAL под WAL безопасен.
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("PRAGMA synchronous=NORMAL")
        c.executescript(_SCHEMA)
        _migrate(c)
        c.commit()


def _migrate(c) -> None:
    """Добавить в таблицу hosts недостающие столбцы из _HOST_COLS (миграция старых БД)."""
    cols = {r[1] for r in c.execute("PRAGMA table_info(hosts)").fetchall()}
    for col, decl in _HOST_COLS:
        if col not in cols:                # столбца ещё нет — добавляем
            c.execute(f"ALTER TABLE hosts ADD COLUMN {col} {decl}")


def _connect() -> sqlite3.Connection:
    """Открыть соединение с БД, отдающее строки как dict-подобные sqlite3.Row."""
    c = sqlite3.connect(_DB_PATH, timeout=10)
    c.row_factory = sqlite3.Row
    return c


def _write(sql: str, params: tuple = ()):  # одна запись под блокировкой
    """Выполнить один запрос на запись под блокировкой и вернуть id вставленной строки."""
    with _LOCK, _connect() as c:
        cur = c.execute(sql, params)
        c.commit()
        return cur.lastrowid


def _query(sql: str, params: tuple = ()):
    """Выполнить SELECT и вернуть список строк в виде словарей."""
    with _connect() as c:
        return [dict(r) for r in c.execute(sql, params).fetchall()]


# ---- сканы -----------------------------------------------------------------

def record_scan(job: dict) -> None:
    """Записать завершённый скан в историю и обрезать историю до последних 500 строк."""
    _write(
        "INSERT INTO scans(type, target, status, started, finished, summary) "
        "VALUES(?,?,?,?,?,?)",
        (job["type"], job.get("target"), job["status"],
         job["started"], job.get("finished"), job.get("summary", "")),
    )
    # Держим историю ограниченной на приборе 24/7 (как scores) — старые строки удаляются.
    _write("DELETE FROM scans WHERE id NOT IN "
           "(SELECT id FROM scans ORDER BY id DESC LIMIT 500)")


def list_scans(limit: int = 50):
    """Вернуть последние сканы (по убыванию времени старта), не более limit."""
    return _query("SELECT * FROM scans ORDER BY started DESC LIMIT ?", (limit,))


# ---- хосты -----------------------------------------------------------------

def upsert_host(ip, mac=None, vendor=None, hostname=None) -> None:
    """Добавить хост или обновить существующий, сохраняя ранее известные mac/vendor/hostname."""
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
    """Вернуть все хосты, отсортированные по IP."""
    return _query("SELECT * FROM hosts ORDER BY ip")


def set_hosts_online(online_ips) -> None:
    """Пометить указанные IP онлайн, а все прочие известные хосты — офлайн.

    Вызывается только после обнаружения по всей подсети, поэтому скан одной цели
    (например, проверка роутера) не переводит всё в офлайн.
    """
    ips = [ip for ip in online_ips if ip]
    with _LOCK, _connect() as c:
        c.execute("UPDATE hosts SET online=0")
        if ips:                            # есть онлайн-адреса — помечаем их онлайн
            placeholders = ",".join("?" * len(ips))
            c.execute(
                f"UPDATE hosts SET online=1 WHERE ip IN ({placeholders})", ips)
        c.commit()


def clear_devices() -> None:
    """Очистить список найденных устройств и все их порты/сервисы.
    Страницы «Устройства» и «Порты» используют одни и те же хосты, поэтому без
    устройств старый список портов бессмыслен — обе таблицы очищаются вместе.
    Новое сканирование сети заполнит их заново. С контрольной точкой, чтобы
    очистка пережила выключение питания."""
    with _LOCK, _connect() as c:
        c.execute("DELETE FROM services")
        c.execute("DELETE FROM hosts")
        c.commit()
    checkpoint()


def set_host_meta(ip, name=None, known=None, note=None, dtype=None) -> None:
    """Обновить только переданные пользовательские поля хоста (имя/«своё»/заметка/тип)."""
    sets, vals = [], []
    if name is not None:
        sets.append("name=?"); vals.append(name)
    if known is not None:
        sets.append("known=?"); vals.append(int(bool(known)))
    if note is not None:
        sets.append("note=?"); vals.append(note)
    if dtype is not None:
        sets.append("dtype=?"); vals.append(dtype)
    if not sets:                           # обновлять нечего — выходим
        return
    vals.append(ip)
    _write(f"UPDATE hosts SET {', '.join(sets)} WHERE ip=?", tuple(vals))


def set_host_os(ip, os_guess) -> None:
    """Сохранить догадку nmap -O об ОС хоста (None — скан её не дал, оставляем прежнюю)."""
    if os_guess is None:
        return
    _write("UPDATE hosts SET os_guess=? WHERE ip=?", (os_guess, ip))


def _ip_sort_key(ip: str):
    """Ключ сортировки IP по числовым октетам (чтобы .2 шёл перед .10)."""
    try:
        return tuple(int(p) for p in ip.split("."))
    except ValueError:                     # не IPv4 — отправляем в начало
        return (0, 0, 0, 0)


# ---- сервисы ---------------------------------------------------------------

def upsert_service(ip, port, proto="tcp", name=None, product=None, version=None):
    """Добавить сервис (порт) хоста или обновить его имя/продукт/версию."""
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
    """Удалить сервисы хоста `ip`, чьи порты не входят в `keep_ports` — чтобы порт,
    закрытый с прошлого скана (например, после отключения UPnP), перестал
    показываться. Вызывается после свежего скана портов этого хоста."""
    ports = [int(p) for p in keep_ports]
    with _LOCK, _connect() as c:
        if ports:                          # есть открытые порты — удаляем все, кроме них
            ph = ",".join("?" * len(ports))
            c.execute(f"DELETE FROM services WHERE ip=? AND port NOT IN ({ph})",
                      (ip, *ports))
        else:                              # открытых портов нет — удаляем все сервисы хоста
            c.execute("DELETE FROM services WHERE ip=?", (ip,))
        c.commit()


def list_services(ip=None):
    """Вернуть сервисы одного хоста (если задан ip) или все сервисы."""
    if ip:
        return _query("SELECT * FROM services WHERE ip=? ORDER BY port", (ip,))
    return _query("SELECT * FROM services ORDER BY ip, port")


# ---- находки ---------------------------------------------------------------

def add_finding(ip, severity, category, title, detail="", recommendation=""):
    """Сохранить находку в БД и записать её в журнал (с источником — хостом)."""
    _write(
        "INSERT INTO findings(ip, severity, category, title, detail, "
        "recommendation, created) VALUES(?,?,?,?,?,?,?)",
        (ip, severity, category, title, detail, recommendation, time.time()),
    )
    # Журналируем каждую находку с источником, чтобы в логе было видно, откуда
    # пришла проблема (какой хост её вызвал).
    log.log(f"[{severity}] {title}" + (f" — {ip}" if ip else ""), "находка")


def list_findings():
    """Вернуть все находки, отсортированные по важности (high → info)."""
    rows = _query("SELECT * FROM findings ORDER BY created DESC")
    order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    rows.sort(key=lambda r: order.get(r["severity"], 9))
    return rows


def clear_findings(category=None):
    """Удалить находки: все, либо только одной категории, если она задана."""
    if category is None:                   # категория не задана — чистим все находки
        _write("DELETE FROM findings")
    else:
        _write("DELETE FROM findings WHERE category=?", (category,))


# ---- оценка безопасности (общий уровень, 0–100) + история -------------------

# Штраф за находку по важности; находки "info" нейтральны (многие из них
# положительные, напр. "сеть защищена"). Чистая сеть остаётся на 100.
_SCORE_WEIGHT = {"high": 15, "medium": 7, "low": 2, "info": 0}


def _grade(score: int) -> str:
    """Перевести числовую оценку 0–100 в словесную («Отлично»…«Критично»)."""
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
    """Общая оценка 0–100 по текущим находкам плюс разбивка по важности."""
    counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
    for r in _query("SELECT severity, COUNT(*) AS c FROM findings GROUP BY severity"):
        counts[r["severity"]] = counts.get(r["severity"], 0) + r["c"]
    penalty = sum(_SCORE_WEIGHT.get(s, 0) * n for s, n in counts.items())
    score = max(0, 100 - penalty)          # оценка не опускается ниже 0
    return {"score": score, "grade": _grade(score), "counts": counts}


def snapshot_score() -> None:
    """Записать текущую оценку для графика динамики (храним последние 500)."""
    s = security_score()
    c = s["counts"]
    _write("INSERT INTO scores(score, high, medium, low, created) "
           "VALUES(?,?,?,?,?)",
           (s["score"], c["high"], c["medium"], c["low"], time.time()))
    _write("DELETE FROM scores WHERE id NOT IN "
           "(SELECT id FROM scores ORDER BY id DESC LIMIT 500)")


def score_history(limit: int = 60):
    """Вернуть историю оценок в хронологическом порядке (не более limit записей)."""
    rows = _query("SELECT score, high, medium, low, created FROM scores "
                  "ORDER BY id DESC LIMIT ?", (limit,))
    rows.reverse()
    return rows


# ---- ключ/значение состояния (напр. базовая линия для детекции изменений) ---

def set_state(key, value):
    """Сохранить значение по ключу в таблице state (вставка или обновление)."""
    _write(
        "INSERT INTO state(key, value, updated) VALUES(?,?,?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value, "
        "updated=excluded.updated",
        (key, value, time.time()),
    )


def get_state(key):
    """Вернуть значение по ключу из таблицы state или None, если ключа нет."""
    rows = _query("SELECT value FROM state WHERE key=?", (key,))
    return rows[0]["value"] if rows else None


def get_api_pin() -> str:
    """Общий 6-значный PIN, закрывающий API для не-локальных клиентов. Создаётся
    один раз при первом обращении и хранится в таблице state; показывается только
    на экране самого прибора (см. /api/info для локального клиента)."""
    pin = get_state("api_pin")
    if not pin:                            # PIN ещё не создан — генерируем и сохраняем
        pin = f"{secrets.randbelow(1000000):06d}"
        set_state("api_pin", pin)
        checkpoint()
    return pin


def checkpoint() -> None:
    """Сбросить WAL в основной файл БД и на диск. Мы работаем с synchronous=NORMAL
    ради скорости, поэтому только что сохранённое изменение может лежать лишь в
    файле -wal; контрольная точка после записи настроек гарантирует, что данные
    дошли до диска и переживут даже жёсткое отключение питания (прибор выключают,
    выдёргивая шнур)."""
    try:
        with _LOCK, _connect() as c:
            c.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    except sqlite3.Error:
        pass


# ---- результаты теста скорости (структурно, для графиков на странице скорости) --
# Хранятся в таблице state: speed_last = последнее измерение,
# speed_history = скользящий список последних запусков (для графика динамики).
# Держим небольшим, чтобы на 512 МБ Pi он не рос бесконечно.

_SPEED_HISTORY_MAX = 30


def save_speed(result: dict) -> None:
    """Сохранить одно измерение скорости (down/up/ping/jitter/loss/ts) как последнее
    и добавить его в скользящую историю, затем сбросить на диск."""
    try:
        set_state("speed_last", json.dumps(result))
        raw = get_state("speed_history")
        hist = json.loads(raw) if raw else []
        if not isinstance(hist, list):     # повреждённая история — начинаем заново
            hist = []
        hist.append(result)
        hist = hist[-_SPEED_HISTORY_MAX:]  # оставляем только последние N измерений
        set_state("speed_history", json.dumps(hist))
    except (sqlite3.Error, ValueError, TypeError):
        return
    checkpoint()


def get_speed() -> dict:
    """Вернуть {last, history} для графиков на странице скорости."""
    out = {"last": None, "history": []}
    try:
        raw = get_state("speed_last")
        if raw:
            out["last"] = json.loads(raw)
        rawh = get_state("speed_history")
        if rawh:
            h = json.loads(rawh)
            if isinstance(h, list):        # история должна быть списком
                out["history"] = h
    except ValueError:
        pass
    return out


# ---- находки для уведомлений -----------------------------------------------

_SEV_RANK = {"high": 0, "medium": 1, "low": 2, "info": 3}


def findings_since(ts: float, min_sev: str = "info"):
    """Находки, созданные в момент ts или позже и с важностью не ниже min_sev."""
    max_rank = _SEV_RANK.get(min_sev, 3)
    rows = _query("SELECT * FROM findings WHERE created >= ?", (ts,))
    rows = [r for r in rows if _SEV_RANK.get(r["severity"], 3) <= max_rank]
    rows.sort(key=lambda r: _SEV_RANK.get(r["severity"], 9))
    return rows


# ---- настройки (хранятся одним JSON-блоком в таблице state) -----------------

_SETTINGS_DEFAULTS = {
    "lang": "ru",                     # язык интерфейса: ru | en
    "sched_enabled": False,
    "sched_interval_min": 180,
    "sched_type": "changes",          # changes | full | vuln | router | wifi
    "notify_enabled": False,
    "notify_channel": "telegram",     # telegram | webhook
    "notify_telegram_token": "",
    "notify_telegram_chat": "",
    "notify_webhook_url": "",
    "notify_min_sev": "medium",       # info | low | medium | high
    "alert_unknown": False,           # поднимать находку для устройств не из «своих»
    "scan_subnets": "",               # доп. подсети для сканирования, кроме локальной
    "nmap_max_parallelism": 24,       # потолок одновременных проб nmap (нагрузка на слабый прибор); 0 = по умолчанию nmap
    "nmap_max_retries": 2,            # число повторов зонда (по умолчанию nmap до 10 — долго и тяжело); 0 = по умолчанию
    "nmap_host_timeout": 0,           # предел времени на хост, сек; 0 = без ограничения
    "nmap_os_detect": False,          # определение ОС (nmap -O): точнее, но заметно дольше на хост
    "pw_custom": [],                  # поддерживаемый пользователем список [{name,user,password}]
    "sound_click": False,             # тик зуммера при нажатии кнопки
    "sound_done": False,              # сигнал зуммера при завершении скана
    "sound_boot": False,              # джингл зуммера при старте системы
}


def get_settings() -> dict:
    """Вернуть настройки: дефолты, поверх которых наложены сохранённые значения."""
    s = dict(_SETTINGS_DEFAULTS)
    raw = get_state("settings")
    if raw:
        try:
            saved = json.loads(raw)
            if isinstance(saved, dict):    # берём только известные ключи из сохранённого
                s.update({k: saved[k] for k in _SETTINGS_DEFAULTS if k in saved})
        except (ValueError, TypeError):
            pass
    return s


def set_settings(patch: dict) -> dict:
    """Обновить только известные ключи настроек из patch, сохранить и сбросить на диск."""
    s = get_settings()
    for k in _SETTINGS_DEFAULTS:
        if k in patch:                     # принимаем только заранее известные ключи
            s[k] = patch[k]
    set_state("settings", json.dumps(s))
    checkpoint()          # сразу делаем сохранённые настройки устойчивыми к сбою питания
    return s
