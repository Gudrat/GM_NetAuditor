"""Scan engine.

Each scan type has a real implementation that shells out to `nmap`, and a
mock fallback used when nmap is not installed (e.g. developing on a laptop)
so the UI always has believable data to render.

Scans run as background jobs tracked in an in-memory registry; results are
persisted to the SQLite database.
"""

import base64
import json
import random
import shutil
import ssl
import subprocess
import threading
import time
import urllib.error
import urllib.request
import uuid
import xml.etree.ElementTree as ET

from . import db, log, netinfo, oui

NMAP = shutil.which("nmap")
NMCLI = shutil.which("nmcli")

# ---- job registry ----------------------------------------------------------

_JOBS: dict[str, dict] = {}
_PROCS: dict[str, subprocess.Popen] = {}   # live nmap process per job (for stop)
_JLOCK = threading.Lock()
_CUR = threading.local()                   # current job id of the running thread


class _Cancelled(Exception):
    """Raised inside a scan thread when the user requested a stop."""


def start_job(jtype: str, target: str | None = None) -> str:
    jid = uuid.uuid4().hex[:8]
    job = {
        "id": jid, "type": jtype, "target": target, "status": "running",
        "progress": 0, "step": "Запуск…", "started": time.time(),
        "finished": None, "summary": "", "nmap": bool(NMAP), "cancel": False,
    }
    with _JLOCK:
        _JOBS[jid] = job
    threading.Thread(target=_run_job, args=(jid,), daemon=True).start()
    return jid


def get_job(jid: str) -> dict | None:
    with _JLOCK:
        j = _JOBS.get(jid)
        return dict(j) if j else None


def any_running() -> bool:
    with _JLOCK:
        return any(j.get("status") == "running" for j in _JOBS.values())


def request_stop(jid: str) -> bool:
    """Ask a running scan to stop: set its flag and kill its nmap process."""
    with _JLOCK:
        job = _JOBS.get(jid)
        if job:
            job["cancel"] = True
        proc = _PROCS.get(jid)
    if proc:
        try:
            proc.terminate()
        except OSError:
            pass
    return bool(job)


def _cancelled(jid: str | None) -> bool:
    if not jid:
        return False
    with _JLOCK:
        j = _JOBS.get(jid)
        return bool(j and j.get("cancel"))


def _check_cancel() -> None:
    if _cancelled(getattr(_CUR, "jid", None)):
        raise _Cancelled()


def _set(jid, **kw):
    with _JLOCK:
        if jid in _JOBS:
            _JOBS[jid].update(kw)


def _run_job(jid: str) -> None:
    _CUR.jid = jid
    job = get_job(jid)
    try:
        jtype = job["type"]
        target = job["target"]
        log.log(f"Запуск анализа «{jtype}»" + (f" ({target})" if target else ""), "скан")
        if jtype == "full":
            _job_full(jid, target)
        elif jtype == "discovery":
            hosts = _discover(target or netinfo.guess_subnet(), jid)
            _set(jid, summary=f"Найдено устройств: {len(hosts)}")
        elif jtype == "ports":
            n = _scan_ports(jid, target)
            _set(jid, summary=f"Просканировано хостов: {n}")
        elif jtype == "vuln":
            n = _vuln_scan(jid, target)
            _set(jid, summary=f"Проверок уязвимостей: {n}")
        elif jtype == "passwords":
            n = _password_check(jid, target)
            _set(jid, summary=(f"Найдено заводских паролей: {n}" if n
                               else "Заводских паролей не найдено"))
        elif jtype == "changes":
            _changes_scan(jid, target)  # sets its own summary
        elif jtype == "router":
            n = _router_check(jid, target)
            _set(jid, summary=f"Проверок роутера: {n}")
        elif jtype == "wifi":
            n = _wifi_scan(jid, target)
            _set(jid, summary=f"Wi-Fi: проверок {n}")
        else:
            raise ValueError(f"Неизвестный тип анализа: {jtype}")
        _set(jid, status="done", step="Готово")
        log.log(f"Анализ «{jtype}» завершён: {get_job(jid).get('summary') or 'готово'}", "скан")
    except _Cancelled:
        _set(jid, status="cancelled", step="Остановлено",
             summary="Сканирование остановлено")
        log.log(f"Анализ «{jtype}» остановлен пользователем", "скан")
    except Exception as e:  # noqa: BLE001 - surface any engine error to UI
        _set(jid, status="error", step="Ошибка", summary=str(e))
        log.log(f"Анализ «{jtype}» — ошибка: {e}", "скан")
    finally:
        with _JLOCK:
            _PROCS.pop(jid, None)
        _set(jid, progress=100, finished=time.time())
        db.record_scan(get_job(jid))


# ---- full chained scan -----------------------------------------------------

def _job_full(jid: str, target: str | None) -> None:
    subnet = target or netinfo.guess_subnet()
    _set(jid, step=f"Обнаружение устройств в {subnet}…", progress=5)
    hosts = _discover(subnet, jid)
    _set(jid, step="Сканирование портов…", progress=45)
    _scan_ports(jid, None)
    _classify_hosts()  # refine device types now that ports are known
    _set(jid, step="Анализ рисков…", progress=85)
    _risk_review()
    _set(jid, summary=f"Устройств: {len(hosts)}; анализ завершён")


# ---- discovery -------------------------------------------------------------

def _discover(subnet: str, jid: str) -> list[dict]:
    if NMAP:
        hosts = _nmap_discover(subnet)
    else:
        hosts = _mock_discover(subnet)
    for h in hosts:
        vendor = h.get("vendor") or oui.lookup(h.get("mac"))
        db.upsert_host(h["ip"], h.get("mac"), vendor, h.get("hostname"))
    db.set_hosts_online([h["ip"] for h in hosts])
    _classify_hosts()
    _set(jid, progress=40)
    return hosts


# ---- device classification -------------------------------------------------

_VENDOR_HINTS = [
    ("camera", ("hikvision", "dahua", "axis communications", "reolink", "amcrest")),
    ("printer", ("hewlett", "canon", "epson", "brother", "lexmark", "kyocera")),
    ("nas", ("synology", "qnap")),
    ("media", ("roku", "sonos", "amazon technologies")),
    ("phone", ("samsung electro", "xiaomi", "huawei", "oneplus")),
]


def _guess_dtype(vendor, ports, is_gateway=False) -> str:
    if is_gateway:
        return "router"
    ps = set(ports or [])
    if {554, 8554} & ps:
        return "camera"
    if {9100, 631, 515} & ps:
        return "printer"
    if {445, 139} & ps:
        return "pc"
    if {32400, 8008, 8009} & ps:
        return "media"
    v = (vendor or "").lower()
    for dt, needles in _VENDOR_HINTS:
        if any(n in v for n in needles):
            return dt
    return "device"


def _classify_hosts() -> None:
    gw = netinfo.guess_gateway()
    ports_by_ip: dict[str, set[int]] = {}
    for s in db.list_services():
        ports_by_ip.setdefault(s["ip"], set()).add(s["port"])
    for h in db.list_hosts():
        dt = _guess_dtype(h.get("vendor"), ports_by_ip.get(h["ip"]),
                          is_gateway=(h["ip"] == gw))
        if dt and dt != h.get("dtype"):
            db.set_host_meta(h["ip"], dtype=dt)


def _nmap_discover(subnet: str) -> list[dict]:
    xml = _nmap(["-sn", "-oX", "-", subnet])
    hosts = []
    for h in _parse_hosts(xml):
        hosts.append(h)
    return hosts


def _mock_discover(subnet: str) -> list[dict]:
    base = subnet.rsplit(".", 1)[0]
    time.sleep(1.2)
    samples = [
        (1, None, "роутер TP-Link", "00:11:32:AA:BB:01", "TP-Link"),
        (12, "pc-home", "ПК (Windows)", "D8:3A:DD:AA:BB:02", "Intel"),
        (23, "nas", "NAS Synology", "00:11:32:AA:BB:03", "Synology"),
        (37, "ipcam-hall", "IP-камера", "2C:CF:67:AA:BB:04", "Hikvision"),
        (58, "printer", "Принтер HP", "9C:93:4E:AA:BB:05", "HP"),
        (99, "phone", "Телефон", "A4:50:46:AA:BB:06", "Samsung"),
    ]
    return [
        {"ip": f"{base}.{n}", "hostname": host, "vendor": vendor, "mac": mac}
        for n, host, _label, mac, vendor in samples
    ]


# ---- port / service scan ---------------------------------------------------

def _scan_ports(jid: str, target: str | None, fast: bool = False) -> int:
    targets = [target] if target else [h["ip"] for h in db.list_hosts()]
    total = max(len(targets), 1)
    for i, ip in enumerate(targets):
        if not ip:
            continue
        _check_cancel()
        if NMAP:
            services = _nmap_ports_fast(ip) if fast else _nmap_services(ip)
        else:
            services = _mock_services(ip)
        for s in services:
            db.upsert_service(ip, s["port"], s.get("proto", "tcp"),
                              s.get("name"), s.get("product"), s.get("version"))
        _set(jid, step=f"Порты: {ip}", progress=45 + int(40 * (i + 1) / total))
    return total


# nmap flags kept light on purpose: this runs on a 512 MB Pi alongside the
# browser, so heavy version detection across many hosts would swap it to death.
_SCAN_LIMITS = ["-T4", "--max-retries", "1", "--host-timeout", "90s"]


def _nmap_services(ip: str) -> list[dict]:
    # -sV with low version intensity: a few probes, not the full battery.
    xml = _nmap(["-sV", "--version-intensity", "2", "--top-ports", "100",
                 *_SCAN_LIMITS, "-oX", "-", ip])
    out = []
    for host in _parse_hosts(xml):
        out.extend(host.get("services", []))
    return out


def _nmap_ports_fast(ip: str) -> list[dict]:
    # Open-port check only (no version detection) — cheap, for change detection.
    xml = _nmap(["--top-ports", "100", *_SCAN_LIMITS, "-oX", "-", ip])
    out = []
    for host in _parse_hosts(xml):
        out.extend(host.get("services", []))
    return out


def _mock_services(ip: str) -> list[dict]:
    time.sleep(0.4)
    last = int(ip.rsplit(".", 1)[-1])
    catalog = {
        1:  [(80, "http", "RouterOS admin"), (23, "telnet", ""), (53, "domain", "")],
        12: [(135, "msrpc", ""), (139, "netbios-ssn", ""), (445, "microsoft-ds", "")],
        23: [(22, "ssh", "OpenSSH 7.4"), (445, "microsoft-ds", "Samba 3.x"), (5000, "upnp", "")],
        37: [(80, "http", "cam web"), (554, "rtsp", ""), (23, "telnet", "")],
        58: [(9100, "jetdirect", ""), (80, "http", "HP panel")],
        99: [],
    }
    items = catalog.get(last, [(80, "http", "")])
    return [{"port": p, "proto": "tcp", "name": n, "product": prod, "version": ""}
            for p, n, prod in items]


# ---- vulnerability scan (NSE detection scripts) ----------------------------

# Safe, detection-only NSE scripts (no exploitation, no brute force). nmap
# runs each only against ports where its service matches, so passing the whole
# set is fine. `vulners` (online CVE lookup) is intentionally left out — it
# would send service versions to an external site.
_VULN_SCRIPTS = ",".join([
    "ssl-enum-ciphers", "ssh2-enum-algos", "ftp-anon",
    "smb-protocols", "smb-security-mode", "smb2-security-mode",
    "smb-vuln-ms17-010", "rdp-enum-encryption", "http-methods", "vnc-info",
])


def _vuln_scan(jid: str, target: str | None) -> int:
    # Make sure we have something to scan: discover + port-scan if the DB is empty.
    hosts = db.list_hosts()
    if not hosts:
        _set(jid, step="Обнаружение устройств…", progress=8)
        _discover(target or netinfo.guess_subnet(), jid)
        hosts = db.list_hosts()
    if not db.list_services():
        _set(jid, step="Сканирование портов…", progress=25)
        _scan_ports(jid, None)

    # Baseline findings from service rules (this clears old findings); NSE
    # findings are appended afterwards so both show up together.
    _risk_review()

    if not NMAP:
        _mock_vuln()
        return len(hosts)

    targets = [target] if target else [h["ip"] for h in hosts]
    total = max(len(targets), 1)
    found = 0
    for i, ip in enumerate(targets):
        if not ip:
            continue
        _check_cancel()
        ports = [str(s["port"]) for s in db.list_services(ip)]
        if not ports:
            continue
        _set(jid, step=f"Проверка уязвимостей: {ip}",
             progress=40 + int(55 * i / total))
        xml = _nmap(["-sV", "-T4", "--script", _VULN_SCRIPTS,
                     "-p", ",".join(sorted(set(ports), key=int)), "-oX", "-", ip])
        found += _parse_vuln(xml)
    return found


def _parse_vuln(xml_text: str) -> int:
    """Turn NSE <script> output into findings. Returns how many were added."""
    if not xml_text.strip():
        return 0
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return 0
    added = 0
    for host in root.findall("host"):
        ip = None
        for addr in host.findall("address"):
            if addr.get("addrtype") == "ipv4":
                ip = addr.get("addr")
        if not ip:
            continue
        # Collect (port, script-id, output) from port scripts and host scripts.
        scripts: list[tuple[int | None, str, str]] = []
        ports = host.find("ports")
        if ports is not None:
            for p in ports.findall("port"):
                portid = int(p.get("portid")) if p.get("portid") else None
                for sc in p.findall("script"):
                    scripts.append((portid, sc.get("id", ""), sc.get("output", "") or ""))
        hs = host.find("hostscript")
        if hs is not None:
            for sc in hs.findall("script"):
                scripts.append((None, sc.get("id", ""), sc.get("output", "") or ""))

        for portid, sid, out in scripts:
            fnd = _vuln_finding(sid, out)
            if not fnd:
                continue
            sev, title, detail, rec = fnd
            where = f" — порт {portid}" if portid else ""
            db.add_finding(ip, sev, "Уязвимость", f"{title}{where}", detail, rec)
            added += 1
    return added


def _vuln_finding(sid: str, out: str) -> tuple[str, str, str, str] | None:
    """Map one script id + output to a finding, or None if nothing notable."""
    low = out.lower()

    # Any *-vuln-* script that confirms a vulnerability: generic high finding.
    if "vulnerable" in low and "not vulnerable" not in low:
        snippet = " ".join(out.split())[:200]
        return ("high", f"Подтверждённая уязвимость ({sid})",
                snippet, "Обновите прошивку/ПО устройства до актуальной версии.")

    if sid == "ssl-enum-ciphers":
        weak = [w for w in ("sslv3", "tlsv1.0", "tlsv1.1", "rc4", "export",
                            " md5", "des-cbc") if w in low]
        grade_weak = any(f"least strength: {g}" in low for g in ("c", "d", "e", "f"))
        if weak or grade_weak:
            return ("medium", "Слабое шифрование TLS/SSL",
                    "Поддерживаются устаревшие протоколы или слабые шифры: "
                    + (", ".join(sorted(set(weak))) or "низкая оценка стойкости") + ".",
                    "Отключите SSLv3/TLS 1.0/1.1 и слабые шифры, оставьте TLS 1.2+.")
        return None

    if sid == "ssh2-enum-algos":
        weak = [w for w in ("diffie-hellman-group1-sha1", "ssh-rsa", "arcfour",
                            "hmac-md5", "hmac-sha1", "-cbc") if w in low]
        if weak:
            return ("low", "Устаревшие алгоритмы SSH",
                    "Сервер SSH поддерживает слабые алгоритмы: "
                    + ", ".join(sorted(set(weak))) + ".",
                    "Отключите устаревшие алгоритмы в настройках SSH-сервера.")
        return None

    if sid == "ftp-anon" and "anonymous ftp login allowed" in low:
        return ("high", "Анонимный вход по FTP",
                "FTP-сервер разрешает вход без пароля (anonymous).",
                "Запретите анонимный доступ или отключите FTP.")

    if sid in ("smb-security-mode", "smb2-security-mode") and (
            "signing: disabled" in low or "not required" in low
            or "message signing enabled but not required" in low):
        return ("medium", "SMB без обязательной подписи",
                "Подпись SMB не требуется — возможны атаки «человек посередине».",
                "Включите обязательную подпись SMB.")

    if sid == "smb-protocols" and ("smbv1" in low or "nt lm 0.12" in low):
        return ("high", "Включён устаревший SMBv1",
                "Протокол SMBv1 небезопасен (EternalBlue и др.).",
                "Отключите SMBv1, используйте SMBv2/3.")

    if sid == "rdp-enum-encryption" and ("ssl: false" in low
            or "security layer: rdp" in low or "native rdp" in low):
        return ("medium", "Слабое шифрование RDP",
                "RDP использует устаревший уровень безопасности без TLS.",
                "Включите уровень безопасности TLS/NLA для RDP.")

    if sid == "http-methods":
        risky = [m for m in ("put", "delete", "trace", "connect") if m in low]
        if "potentially risky methods" in low or risky:
            return ("low", "Опасные HTTP-методы",
                    "Веб-сервер допускает методы: "
                    + (", ".join(m.upper() for m in risky) or "см. детали") + ".",
                    "Отключите неиспользуемые HTTP-методы на сервере.")
        return None

    if sid == "vnc-info":
        return ("medium", "Открыт VNC",
                "Удалённый рабочий стол VNC доступен по сети.",
                "Ограничьте доступ к VNC, задайте сложный пароль или отключите.")

    return None


def _mock_vuln() -> None:
    """Demo findings when nmap is absent, so the UI has believable data."""
    hosts = db.list_hosts()
    if not hosts:
        return
    ips = [h["ip"] for h in hosts]
    samples = [
        (0, "high", "Подтверждённая уязвимость (smb-vuln-ms17-010) — порт 445",
         "State: VULNERABLE (MS17-010, EternalBlue).",
         "Обновите Windows, отключите SMBv1."),
        (1, "medium", "Слабое шифрование TLS/SSL — порт 443",
         "Поддерживаются устаревшие протоколы: tlsv1.0, rc4.",
         "Отключите TLS 1.0/1.1 и слабые шифры, оставьте TLS 1.2+."),
        (2, "high", "Анонимный вход по FTP — порт 21",
         "FTP-сервер разрешает вход без пароля (anonymous).",
         "Запретите анонимный доступ или отключите FTP."),
        (3, "low", "Устаревшие алгоритмы SSH — порт 22",
         "Сервер SSH поддерживает слабые алгоритмы: hmac-sha1, ssh-rsa.",
         "Отключите устаревшие алгоритмы в настройках SSH-сервера."),
    ]
    for idx, sev, title, detail, rec in samples:
        db.add_finding(ips[idx % len(ips)], sev, "Уязвимость", title, detail, rec)


# ---- default-password check (defensive, opt-in) ---------------------------

_HTTP_PORTS = {80, 81, 443, 591, 8000, 8008, 8080, 8081, 8443, 8888, 7547}


def _password_check(jid: str, target: str | None) -> int:
    """Check web admin panels for well-known factory default credentials.

    Uses nmap's http-default-accounts, which fingerprints the device and only
    tries that device's documented defaults — a default-credential audit, not
    a brute force. Scoped to the user's own LAN and opt-in from the UI.
    """
    hosts = db.list_hosts()
    if not hosts:
        _set(jid, step="Обнаружение устройств…", progress=8)
        _discover(target or netinfo.guess_subnet(), jid)
        hosts = db.list_hosts()
    if not db.list_services():
        _set(jid, step="Сканирование портов…", progress=25)
        _scan_ports(jid, None)

    db.clear_findings("Пароль")  # only our own category, keep other findings

    if not NMAP:
        return _mock_passwords()

    targets = [target] if target else [h["ip"] for h in hosts]
    total = max(len(targets), 1)
    found = 0
    for i, ip in enumerate(targets):
        if not ip:
            continue
        _check_cancel()
        ports = sorted({s["port"] for s in db.list_services(ip)
                        if s["port"] in _HTTP_PORTS
                        or "http" in (s.get("name") or "")})
        if not ports:
            log.log(f"{ip} — нет веб-портов, пропуск", "пароли")
            continue
        _set(jid, step=f"Проверка паролей: {ip}",
             progress=40 + int(55 * i / total))
        log.log(f"{ip} — nmap http-default-accounts, порты {','.join(str(p) for p in ports)}", "пароли")
        xml = _nmap(["-sV", "--script", "http-default-accounts",
                     "-p", ",".join(str(p) for p in ports), "-oX", "-", ip])
        n = _parse_default_accounts(xml)
        if n:
            log.log(f"{ip} — nmap нашёл заводских учёток: {n}", "пароли")
        found += n

    # Also try the user's own credential table (editable in Settings) against
    # Basic-auth web panels — lets the user add new devices' defaults without
    # touching code. One attempt per pair per panel, Basic-auth only.
    pairs = db.get_settings().get("pw_custom") or []
    if pairs:
        _set(jid, step="Проверка своих паролей…", progress=92)
        found += _custom_cred_check(jid, hosts, pairs)
    return found


_HTTPS_PORTS = {443, 8443}

# One opener for panel probes: ignores TLS certs (routers use self-signed) and
# follows redirects (http→https login pages) with that same relaxed TLS, so a
# redirect to a login page is seen rather than failing on the cert.
_PANEL_OPENER = urllib.request.build_opener(
    urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))


def _custom_cred_check(jid: str, hosts: list[dict], pairs: list[dict]) -> int:
    """Try user-supplied login:password pairs on HTTP Basic-auth panels.

    Every panel is logged with the auth scheme detected and the decision, so
    it is visible (e.g. in the Журнал screen) why a given router was or was not
    actually probed. Passwords are never logged — only host, port, scheme and
    the login name.
    """
    pairs = [p for p in pairs if (p.get("user") or p.get("password"))][:50]
    if not pairs:
        return 0
    log.log(f"Своя таблица паролей: {len(pairs)} пар(ы), проверяю веб-панели", "пароли")
    found, basic_panels = 0, 0
    for h in hosts:
        ip = h.get("ip")
        if not ip:
            continue
        _check_cancel()
        ports = sorted({s["port"] for s in db.list_services(ip)
                        if s["port"] in _HTTP_PORTS or "http" in (s.get("name") or "")})
        for port in ports:
            scheme = "https" if port in _HTTPS_PORTS else "http"
            kind, detail = _panel_scheme(ip, port, scheme)
            if kind != "basic":
                reason = {
                    "form": f"форма входа ({detail}) — не Basic-auth",
                    "open": "ответ 200, не Basic-auth (вход через форму/JS или без пароля)",
                    "auth": f"авторизация {detail} (не Basic)",
                    "none": f"нет ответа ({detail})",
                    "http": f"HTTP {detail}",
                }.get(kind, kind)
                log.log(f"{ip}:{port} — {reason} → пропуск (парой логин/пароль так не проверить)", "пароли")
                continue
            basic_panels += 1
            log.log(f"{ip}:{port} — HTTP Basic-auth, пробую {len(pairs)} пар(ы)", "пароли")
            hit = False
            for p in pairs:
                _check_cancel()
                user = (p.get("user") or "").strip()
                pw = p.get("password") or ""
                if _basic_ok(ip, port, scheme, user, pw):
                    name = (p.get("name") or "").strip()
                    who = f"«{name}» " if name else ""
                    log.log(f"{ip}:{port} — ПОДОШЁЛ логин «{user}»"
                            + (f" (строка {name})" if name else ""), "пароли")
                    db.add_finding(
                        ip, "high", "Пароль",
                        f"Подошёл ваш пароль на веб-панели — порт {port}",
                        f"Веб-панель {who}приняла логин «{user}» из вашей таблицы паролей.",
                        "Смените логин и пароль на этом устройстве.")
                    found += 1
                    hit = True
                    break  # one hit per panel is enough
            if not hit:
                log.log(f"{ip}:{port} — ни одна пара не подошла", "пароли")
    log.log(f"Своя таблица: Basic-auth панелей проверено {basic_panels}, совпадений {found}", "пароли")
    return found


def _panel_scheme(ip: str, port: int, scheme: str) -> tuple[str, str]:
    """Classify a web panel's auth: basic / form / open / auth / http / none.

    Returns (kind, detail). Only 'basic' panels can be tested with a plain
    login:password pair; 'form' panels (most modern routers) use an HTML login
    form and are deliberately left alone.
    """
    url = f"{scheme}://{ip}:{port}/"
    try:
        r = _PANEL_OPENER.open(url, timeout=6)
        final = (r.geturl() or "").lower()
        body = ""
        try:
            body = r.read(8000).decode("utf-8", "ignore").lower()
        except Exception:  # noqa: BLE001
            body = ""
        redirected = final.rstrip("/") != url.lower().rstrip("/")
        markers = ("login", "signin", "password", 'type="password"', "j_username",
                   "username", "csrf", "<form", "auth")
        if (redirected or "login" in final or "signin" in final
                or any(m in body for m in markers)):
            tail = final.rsplit("/", 1)[-1] or final
            return "form", tail[:40] or "редирект"
        return "open", ""
    except urllib.error.HTTPError as e:
        wa = e.headers.get("WWW-Authenticate", "") or ""
        if e.code == 401 and "basic" in wa.lower():
            return "basic", ""
        if e.code == 401:
            return "auth", (wa.split(" ", 1)[0] if wa else "?")
        return "http", str(e.code)
    except Exception as ex:  # noqa: BLE001
        return "none", type(ex).__name__


def _basic_ok(ip: str, port: int, scheme: str, user: str, pw: str) -> bool:
    url = f"{scheme}://{ip}:{port}/"
    token = base64.b64encode(f"{user}:{pw}".encode()).decode()
    req = urllib.request.Request(url, headers={"Authorization": "Basic " + token})
    try:
        with _PANEL_OPENER.open(req, timeout=5) as r:
            return 200 <= getattr(r, "status", 200) < 400
    except Exception:  # noqa: BLE001 - HTTPError (401/403) or network issue → no
        return False


def _parse_default_accounts(xml_text: str) -> int:
    if not xml_text.strip():
        return 0
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return 0
    added = 0
    for host in root.findall("host"):
        ip = None
        for addr in host.findall("address"):
            if addr.get("addrtype") == "ipv4":
                ip = addr.get("addr")
        if not ip:
            continue
        ports = host.find("ports")
        if ports is None:
            continue
        for p in ports.findall("port"):
            portid = p.get("portid")
            for sc in p.findall("script"):
                if sc.get("id") != "http-default-accounts":
                    continue
                for name, pair in _creds_from_output(sc.get("output", "") or ""):
                    dev = f"«{name}» " if name else ""
                    db.add_finding(
                        ip, "high", "Пароль",
                        f"Заводской пароль на веб-панели — порт {portid}",
                        f"Веб-панель {dev}принимает заводской вход ({pair}).",
                        "Срочно смените логин и пароль на этом устройстве.")
                    added += 1
    return added


def _creds_from_output(out: str) -> list[tuple[str, str]]:
    """Pull (device-name, 'login:password') pairs from script output.

    http-default-accounts prints credential lines only when a default login
    actually works, so any such line is a real finding.
    """
    creds = []
    name = ""
    for raw in out.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("[") and "]" in line:
            name = line[1:line.index("]")]
            continue
        tok = line.split()[0]
        if " " not in line and tok.count(":") == 1 and len(tok) >= 3:
            creds.append((name, tok))
    return creds


def _mock_passwords() -> int:
    hosts = db.list_hosts()
    if not hosts:
        return 0
    db.add_finding(
        hosts[0]["ip"], "high", "Пароль",
        "Заводской пароль на веб-панели — порт 80",
        "Веб-панель «TP-Link Router» принимает заводской вход (admin:admin).",
        "Срочно смените логин и пароль на этом устройстве.")
    return 1


# ---- change detection (vs a saved baseline) -------------------------------

def _changes_scan(jid: str, target: str | None = None) -> None:
    subnet = target or netinfo.guess_subnet()
    _set(jid, step=f"Обнаружение устройств в {subnet}…", progress=10)
    _discover(subnet, jid)
    _set(jid, step="Сканирование портов…", progress=45)
    _scan_ports(jid, None, fast=True)  # open ports only — light on the device
    _classify_hosts()
    _set(jid, step="Сравнение с базовой линией…", progress=90)

    current = _snapshot()
    db.clear_findings("Изменение")
    raw = db.get_state("baseline")
    if not raw:
        db.set_state("baseline", json.dumps(current))
        db.add_finding(
            None, "info", "Изменение", "Базовая линия сети сохранена",
            f"Запомнено устройств: {len(current['hosts'])}. "
            "Повторный запуск покажет, что изменилось.",
            "Запускайте периодически, чтобы замечать чужие устройства и новые порты.")
        _set(jid, summary=f"База сохранена: {len(current['hosts'])} устройств")
        return

    try:
        base = json.loads(raw)
    except (ValueError, TypeError):
        base = {"hosts": {}, "services": {}}
    n = _diff_findings(base, current)
    db.set_state("baseline", json.dumps(current))  # roll baseline forward
    _set(jid, summary=(f"Изменений: {n}" if n else "Изменений нет"))


def _snapshot() -> dict:
    hosts = {h["ip"]: {"mac": h.get("mac"), "hostname": h.get("hostname")}
             for h in db.list_hosts()}
    services: dict[str, list[int]] = {}
    for s in db.list_services():
        services.setdefault(s["ip"], []).append(s["port"])
    services = {ip: sorted(set(ports)) for ip, ports in services.items()}
    return {"hosts": hosts, "services": services}


def _diff_findings(base: dict, cur: dict) -> int:
    added = 0
    base_hosts = set(base.get("hosts", {}))
    cur_hosts = set(cur.get("hosts", {}))

    for ip in sorted(cur_hosts - base_hosts):
        info = cur["hosts"][ip]
        name = f" ({info['hostname']})" if info.get("hostname") else ""
        mac = f", MAC {info['mac']}" if info.get("mac") else ""
        db.add_finding(
            ip, "medium", "Изменение", "Новое устройство в сети",
            f"Появилось устройство {ip}{name}{mac}.",
            "Убедитесь, что это ваше устройство; чужое — заблокируйте на роутере.")
        added += 1

    for ip in sorted(base_hosts - cur_hosts):
        db.add_finding(
            ip, "info", "Изменение", "Устройство пропало из сети",
            f"{ip} больше не отвечает.", "Норма, если устройство выключено.")
        added += 1

    base_s, cur_s = base.get("services", {}), cur.get("services", {})
    for ip in sorted(cur_hosts & base_hosts):
        new_ports = set(cur_s.get(ip, [])) - set(base_s.get(ip, []))
        for port in sorted(new_ports):
            db.add_finding(
                ip, "medium", "Изменение", f"Новый открытый порт {port}",
                f"На {ip} открылся порт {port}, которого раньше не было.",
                "Проверьте, что сервис запущен вами; незнакомый порт может быть "
                "признаком вредоноса.")
            added += 1
    return added


# ---- router / gateway hygiene ----------------------------------------------

# Open ports that matter specifically on the gateway.
_ROUTER_PORT_RULES = {
    23:   ("high", "Telnet на роутере",
           "Управление роутером по Telnet идёт без шифрования.",
           "Отключите Telnet на роутере."),
    21:   ("medium", "FTP на роутере",
           "На роутере открыт FTP.",
           "Отключите FTP на роутере, если не используете."),
    80:   ("low", "Веб-панель роутера по HTTP",
           "Админка роутера доступна по незашифрованному HTTP.",
           "Открывайте админку роутера только по HTTPS."),
    1900: ("medium", "UPnP на роутере",
           "UPnP позволяет устройствам самим открывать порты наружу.",
           "Отключите UPnP на роутере, если он не нужен."),
}


def _router_check(jid: str, target: str | None = None) -> int:
    gw = target or netinfo.guess_gateway()
    db.clear_findings("Роутер")
    if not gw:
        db.add_finding(None, "info", "Роутер", "Шлюз не определён",
                       "Не удалось определить адрес роутера.",
                       "Проверьте подключение прибора к сети.")
        _set(jid, progress=90)
        return 0

    _set(jid, step=f"Сканирование роутера {gw}…", progress=25)
    db.upsert_host(gw)
    services = _nmap_ports_fast(gw) if NMAP else _mock_services(gw)
    for s in services:
        db.upsert_service(gw, s["port"], s.get("proto", "tcp"),
                          s.get("name"), s.get("product"), s.get("version"))

    found = 0
    seen = {s["port"] for s in services}
    for port, (sev, title, detail, rec) in _ROUTER_PORT_RULES.items():
        if port in seen:
            db.add_finding(gw, sev, "Роутер", f"{title} — порт {port}", detail, rec)
            found += 1

    ports = sorted(seen)
    if NMAP and ports:
        _set(jid, step="Проверки роутера…", progress=60)
        xml = _nmap(["-sV", "--version-intensity", "2", *_SCAN_LIMITS,
                     "--script", "http-default-accounts,ssl-enum-ciphers,http-methods",
                     "-p", ",".join(str(p) for p in ports), "-oX", "-", gw])
        found += _parse_router_nse(gw, xml)

    if not found:
        db.add_finding(gw, "info", "Роутер", "Явных проблем на роутере не найдено",
                       f"Базовые проверки роутера {gw} пройдены.",
                       "Регулярно обновляйте прошивку роутера.")
    _set(jid, progress=95)
    return found


def _parse_router_nse(gw: str, xml_text: str) -> int:
    if not xml_text.strip():
        return 0
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return 0
    added = 0
    for host in root.findall("host"):
        ports = host.find("ports")
        if ports is None:
            continue
        for p in ports.findall("port"):
            portid = p.get("portid")
            for sc in p.findall("script"):
                sid, out = sc.get("id", ""), sc.get("output", "") or ""
                if sid == "http-default-accounts":
                    for name, pair in _creds_from_output(out):
                        dev = f"«{name}» " if name else ""
                        db.add_finding(
                            gw, "high", "Роутер", "Заводской пароль на роутере",
                            f"Веб-панель роутера {dev}принимает заводской вход ({pair}).",
                            "Срочно смените логин и пароль роутера.")
                        added += 1
                else:
                    f = _vuln_finding(sid, out)
                    if f:
                        sev, title, detail, rec = f
                        db.add_finding(gw, sev, "Роутер",
                                       f"{title} — порт {portid}", detail, rec)
                        added += 1
    return added


# ---- risk review (rules over discovered services) --------------------------

_RISK_RULES = {
    "telnet": ("high", "Открыт Telnet",
               "Telnet передаёт пароли в открытом виде.",
               "Отключите Telnet, используйте SSH."),
    "ftp": ("medium", "Открыт FTP",
            "Классический FTP передаёт данные без шифрования.",
            "Используйте SFTP/FTPS или отключите, если не нужен."),
    "microsoft-ds": ("medium", "Открыт SMB",
                     "Файловый доступ SMB доступен по сети.",
                     "Закройте доступ извне, отключите SMBv1, обновите ОС."),
    "netbios-ssn": ("low", "Открыт NetBIOS",
                    "Устаревший сетевой протокол.",
                    "Отключите, если не используется."),
    "ms-wbt-server": ("high", "Открыт RDP",
                      "Удалённый рабочий стол доступен по сети.",
                      "Ограничьте доступ, включите NLA и сложный пароль."),
    "upnp": ("medium", "Активен UPnP",
             "UPnP может сам открывать порты наружу.",
             "Отключите UPnP на роутере, если не требуется."),
    "rtsp": ("low", "Открыт RTSP (камера)",
             "Видеопоток камеры доступен по сети.",
             "Смените пароль камеры, ограничьте доступ."),
}
_RISK_PORTS = {3389: "ms-wbt-server"}


def _risk_review() -> None:
    db.clear_findings()
    for s in db.list_services():
        name = (s.get("name") or "").lower()
        key = name if name in _RISK_RULES else _RISK_PORTS.get(s.get("port"))
        if key and key in _RISK_RULES:
            sev, title, detail, rec = _RISK_RULES[key]
            db.add_finding(s["ip"], sev, "Опасный сервис",
                           f"{title} — порт {s['port']}", detail, rec)


# ---- Wi-Fi airspace audit --------------------------------------------------

def _wifi_scan(jid: str, target: str | None = None) -> int:
    db.clear_findings("Wi-Fi")
    _set(jid, step="Поиск Wi-Fi сетей…", progress=20)
    nets = _nmcli_wifi() if NMCLI else _mock_wifi()
    _set(jid, step="Анализ эфира…", progress=70)
    return _wifi_findings(nets)


def _split_nmcli(line: str) -> list[str]:
    """Split one `nmcli -t` line on unescaped ':' (colons in BSSIDs are '\\:')."""
    out, cur, i = [], "", 0
    while i < len(line):
        ch = line[i]
        if ch == "\\" and i + 1 < len(line):
            cur += line[i + 1]
            i += 2
            continue
        if ch == ":":
            out.append(cur)
            cur = ""
            i += 1
            continue
        cur += ch
        i += 1
    out.append(cur)
    return out


def _nmcli_wifi() -> list[dict]:
    try:
        subprocess.run([NMCLI, "dev", "wifi", "rescan"],
                       capture_output=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        pass
    try:
        proc = subprocess.run(
            [NMCLI, "-t", "-f", "IN-USE,SSID,BSSID,CHAN,SIGNAL,SECURITY",
             "dev", "wifi", "list"],
            capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return []
    nets = []
    for line in proc.stdout.splitlines():
        if not line.strip():
            continue
        f = _split_nmcli(line)
        if len(f) < 6:
            continue
        nets.append({
            "inuse": f[0].strip() in ("*", "yes"),
            "ssid": f[1].strip(),
            "bssid": f[2].strip().upper(),
            "chan": f[3].strip(),
            "signal": f[4].strip(),
            "security": f[5].strip(),
        })
    return nets


def _mock_wifi() -> list[dict]:
    time.sleep(0.6)
    return [
        {"inuse": True, "ssid": "HomeNet", "bssid": "AA:BB:CC:00:00:01",
         "chan": "6", "signal": "82", "security": "WPA2"},
        {"inuse": False, "ssid": "HomeNet", "bssid": "66:77:88:99:00:FF",
         "chan": "11", "signal": "47", "security": ""},
        {"inuse": False, "ssid": "Guest-Open", "bssid": "AA:BB:CC:00:00:02",
         "chan": "1", "signal": "60", "security": ""},
    ]


def _wifi_is_open(sec: str) -> bool:
    s = (sec or "").strip().upper()
    return s in ("", "--", "NONE") or s == "OPEN"


def _gateway_vendor() -> str | None:
    return (_gateway_host() or {}).get("vendor")


def _gateway_mac() -> str | None:
    return (_gateway_host() or {}).get("mac")


def _gateway_host() -> dict | None:
    gw = netinfo.guess_gateway()
    for h in db.list_hosts():
        if h["ip"] == gw:
            return h
    return None


def _mac_octets(mac: str | None) -> list[str] | None:
    if not mac:
        return None
    parts = mac.replace("-", ":").upper().split(":")
    return parts if len(parts) == 6 else None


def _same_radio(a: str | None, b: str | None) -> bool:
    """True if two BSSIDs almost certainly belong to the same physical AP.

    Multi-BSSID routers emit several BSSIDs that share the middle octets and
    differ only in the first octet (locally-administered bit) and/or the last
    octet — e.g. 5C:A6:E6:DA:75:58 and 7A:A6:E6:DA:75:50. Matching the four
    middle octets is an extremely strong signal of the same hardware.
    """
    oa, ob = _mac_octets(a), _mac_octets(b)
    if not oa or not ob:
        return False
    return oa[1:5] == ob[1:5]


def _same_brand(a: str | None, b: str | None) -> bool:
    """True if two vendor strings look like the same manufacturer."""
    if not a or not b:
        return False
    norm = lambda s: s.lower().split()[0].strip(",.")
    return norm(a) == norm(b)


def _signal_hint(sig: str) -> str:
    try:
        s = int(str(sig).strip())
    except (TypeError, ValueError):
        return ""
    if s >= 70:
        return "источник очень близко"
    if s >= 45:
        return "источник рядом"
    return "источник, вероятно, поодаль"


def _evil_twin_rec() -> str:
    return (
        "Защита (НЕ пытайтесь глушить чужую точку — это незаконно и не помогает): "
        "1) включите на роутере WPA3 + защиту кадров управления (PMF/802.11w) — "
        "тогда ваши устройства не перейдут на слабый двойник; "
        "2) на телефонах/ПК «забудьте» открытые сети с этим именем и отключите "
        "автоподключение к открытым сетям; "
        "3) найдите источник по уровню сигнала и производителю (см. детали) и "
        "обесточьте его; если он подключён к вашей сети — заблокируйте его MAC "
        "на роутере."
    )


def _wifi_findings(nets: list[dict]) -> int:
    added = 0
    ours = next((n for n in nets if n["inuse"]), None)
    our_ssid = ours["ssid"] if ours else None

    if ours:
        sec = ours["security"].upper()
        label = f"«{our_ssid}»"
        if _wifi_is_open(sec):
            db.add_finding(None, "high", "Wi-Fi", "Ваш Wi-Fi без пароля",
                           f"Сеть {label} открыта — к ней может подключиться любой.",
                           "Включите шифрование WPA2/WPA3 с надёжным паролем.")
            added += 1
        elif "WEP" in sec:
            db.add_finding(None, "high", "Wi-Fi", "Ваш Wi-Fi на устаревшем WEP",
                           f"Сеть {label} использует WEP — он взламывается за минуты.",
                           "Переключите роутер на WPA2/WPA3.")
            added += 1
        elif "WPA3" in sec:
            db.add_finding(None, "info", "Wi-Fi", "Ваш Wi-Fi защищён (WPA3)",
                           f"Сеть {label} использует WPA3 — это хорошо.",
                           "Отдельных действий не требуется.")
            added += 1
        elif "WPA1" in sec and "WPA2" not in sec:
            db.add_finding(None, "medium", "Wi-Fi", "Ваш Wi-Fi на старом WPA/TKIP",
                           f"Сеть {label} использует WPA1/TKIP.",
                           "Переключите роутер на WPA2 или WPA3 (AES).")
            added += 1
        else:  # WPA2 without WPA3
            db.add_finding(None, "low", "Wi-Fi", "Ваш Wi-Fi без WPA3",
                           f"Сеть {label} защищена WPA2. WPA3 надёжнее.",
                           "Если роутер умеет WPA3 — включите режим WPA2/WPA3.")
            added += 1

    # Evil-twin check: another BSSID advertising our SSID. Enrich with the
    # twin's vendor (offline OUI), channel and signal, and try to tell "my own
    # mesh/repeater" (same manufacturer as our AP/router) from a foreign AP.
    if ours and our_ssid:
        our_oui = oui.lookup(ours["bssid"])
        gw_vendor = _gateway_vendor()
        gw_mac = _gateway_mac()
        for n in nets:
            if n["ssid"] != our_ssid or n["bssid"] == ours["bssid"]:
                continue
            tw_vendor = oui.lookup(n["bssid"])
            open_twin = _wifi_is_open(n["security"])
            # Same physical router (virtual BSSID) or same manufacturer → yours.
            mine = (_same_radio(n["bssid"], ours["bssid"])
                    or _same_radio(n["bssid"], gw_mac)
                    or _same_brand(tw_vendor, our_oui)
                    or _same_brand(tw_vendor, gw_vendor))
            chan = n.get("chan") or "?"
            sig = n.get("signal") or "?"
            vlabel = tw_vendor or "производитель неизвестен"
            hint = _signal_hint(sig)
            det = (f"BSSID {n['bssid']} ({vlabel}), канал {chan}, сигнал {sig}%"
                   + (f" — {hint}" if hint else "")
                   + f". Шифрование: {n['security'] or 'открытая'}.")
            if open_twin:
                db.add_finding(
                    None, "high", "Wi-Fi", "Открытый двойник вашей Wi-Fi сети",
                    det + " Открытая точка с вашим именем — классический «злой "
                    "двойник»: устройства могут подключиться к ней автоматически "
                    "и трафик пойдёт через чужой роутер.",
                    _evil_twin_rec())
            elif mine:
                db.add_finding(
                    None, "info", "Wi-Fi",
                    "Вторая точка вашей сети (похоже, ваш роутер/репитер)",
                    det + " Это тот же роутер (другой диапазон или гостевая сеть) "
                    "либо ваш mesh/репитер — как правило, норма.",
                    "Если вы не ставили репитер/точку с этим именем — отнеситесь к "
                    "ней как к чужой: " + _evil_twin_rec())
            else:
                db.add_finding(
                    None, "medium", "Wi-Fi",
                    "Вторая точка с именем вашей сети (не распознана как ваша)",
                    det + " Производитель не совпадает с вашим роутером — возможно "
                    "поддельная точка (evil twin), через которую могут красть "
                    "данные.",
                    _evil_twin_rec())
            added += 1

    if not ours:
        db.add_finding(None, "info", "Wi-Fi", "Активная Wi-Fi сеть не определена",
                       "Не удалось понять, к какой сети подключён прибор "
                       "(возможно, он по кабелю).",
                       "Для аудита эфира подключите прибор по Wi-Fi.")
        added += 1
    return added


# ---- nmap helpers ----------------------------------------------------------

def _nmap(args: list[str]) -> str:
    jid = getattr(_CUR, "jid", None)
    _check_cancel()
    proc = subprocess.Popen([NMAP, *args], stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, text=True)
    if jid:
        with _JLOCK:
            _PROCS[jid] = proc
    try:
        out, _ = proc.communicate(timeout=600)
    except subprocess.TimeoutExpired:
        proc.kill()
        out, _ = proc.communicate()
    finally:
        if jid:
            with _JLOCK:
                _PROCS.pop(jid, None)
    _check_cancel()  # a stop during the run terminates the proc → bail here
    return out or ""


def _parse_hosts(xml_text: str) -> list[dict]:
    hosts = []
    if not xml_text.strip():
        return hosts
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return hosts
    for host in root.findall("host"):
        status = host.find("status")
        if status is not None and status.get("state") != "up":
            continue
        ip = mac = vendor = hostname = None
        for addr in host.findall("address"):
            if addr.get("addrtype") == "ipv4":
                ip = addr.get("addr")
            elif addr.get("addrtype") == "mac":
                mac = addr.get("addr")
                vendor = addr.get("vendor")
        hn = host.find("hostnames/hostname")
        if hn is not None:
            hostname = hn.get("name")
        services = []
        ports = host.find("ports")
        if ports is not None:
            for p in ports.findall("port"):
                st = p.find("state")
                if st is None or st.get("state") != "open":
                    continue
                svc = p.find("service")
                services.append({
                    "port": int(p.get("portid")),
                    "proto": p.get("protocol", "tcp"),
                    "name": svc.get("name") if svc is not None else None,
                    "product": svc.get("product") if svc is not None else None,
                    "version": svc.get("version") if svc is not None else None,
                })
        if ip:
            hosts.append({"ip": ip, "mac": mac, "vendor": vendor,
                          "hostname": hostname, "services": services})
    return hosts
