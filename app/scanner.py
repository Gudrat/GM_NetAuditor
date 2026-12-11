"""Scan engine.

Each scan type has a real implementation that shells out to `nmap`, and a
mock fallback used when nmap is not installed (e.g. developing on a laptop)
so the UI always has believable data to render.

Scans run as background jobs tracked in an in-memory registry; results are
persisted to the SQLite database.
"""

import random
import shutil
import subprocess
import threading
import time
import uuid
import xml.etree.ElementTree as ET

from . import db, netinfo

NMAP = shutil.which("nmap")

# ---- job registry ----------------------------------------------------------

_JOBS: dict[str, dict] = {}
_JLOCK = threading.Lock()


def start_job(jtype: str, target: str | None = None) -> str:
    jid = uuid.uuid4().hex[:8]
    job = {
        "id": jid, "type": jtype, "target": target, "status": "running",
        "progress": 0, "step": "Запуск…", "started": time.time(),
        "finished": None, "summary": "", "nmap": bool(NMAP),
    }
    with _JLOCK:
        _JOBS[jid] = job
    threading.Thread(target=_run_job, args=(jid,), daemon=True).start()
    return jid


def get_job(jid: str) -> dict | None:
    with _JLOCK:
        j = _JOBS.get(jid)
        return dict(j) if j else None


def _set(jid, **kw):
    with _JLOCK:
        if jid in _JOBS:
            _JOBS[jid].update(kw)


def _run_job(jid: str) -> None:
    job = get_job(jid)
    try:
        jtype = job["type"]
        target = job["target"]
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
        else:
            raise ValueError(f"Неизвестный тип анализа: {jtype}")
        _set(jid, status="done", step="Готово")
    except Exception as e:  # noqa: BLE001 - surface any engine error to UI
        _set(jid, status="error", step="Ошибка", summary=str(e))
    finally:
        _set(jid, progress=100, finished=time.time())
        db.record_scan(get_job(jid))


# ---- full chained scan -----------------------------------------------------

def _job_full(jid: str, target: str | None) -> None:
    subnet = target or netinfo.guess_subnet()
    _set(jid, step=f"Обнаружение устройств в {subnet}…", progress=5)
    hosts = _discover(subnet, jid)
    _set(jid, step="Сканирование портов…", progress=45)
    _scan_ports(jid, None)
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
        db.upsert_host(h["ip"], h.get("mac"), h.get("vendor"), h.get("hostname"))
    _set(jid, progress=40)
    return hosts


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

def _scan_ports(jid: str, target: str | None) -> int:
    targets = [target] if target else [h["ip"] for h in db.list_hosts()]
    total = max(len(targets), 1)
    for i, ip in enumerate(targets):
        if not ip:
            continue
        services = _nmap_services(ip) if NMAP else _mock_services(ip)
        for s in services:
            db.upsert_service(ip, s["port"], s.get("proto", "tcp"),
                              s.get("name"), s.get("product"), s.get("version"))
        _set(jid, step=f"Порты: {ip}", progress=45 + int(40 * (i + 1) / total))
    return total


def _nmap_services(ip: str) -> list[dict]:
    xml = _nmap(["-sV", "--top-ports", "100", "-oX", "-", ip])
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


# ---- vulnerability scan (v0: structured placeholder) -----------------------

def _vuln_scan(jid: str, target: str | None) -> int:
    # v0 derives risk findings from known services; real NSE wiring comes in v1.
    _risk_review()
    _set(jid, progress=90)
    return len(db.list_hosts())


# ---- risk review (rules over discovered services) --------------------------

_RISK_RULES = {
    "telnet": ("high", "Открыт Telnet",
               "Telnet передаёт пароли в открытом виде.",
               "Отключите Telnet, используйте SSH."),
    "ftp": ("medium", "Открыт FTP",
            "Классический FTP передаёт данные без шифрования.",
            "Используйте SFTP/FTPS или отключите, если не нужен."),
    "microsoft-ds": ("medium", "Открыт SMB (445)",
                     "Файловый доступ SMB доступен по сети.",
                     "Закройте доступ извне, отключите SMBv1, обновите ОС."),
    "netbios-ssn": ("low", "Открыт NetBIOS (139)",
                    "Устаревший сетевой протокол.",
                    "Отключите, если не используется."),
    "ms-wbt-server": ("high", "Открыт RDP (3389)",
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


# ---- nmap helpers ----------------------------------------------------------

def _nmap(args: list[str]) -> str:
    proc = subprocess.run([NMAP, *args], capture_output=True, text=True, timeout=600)
    return proc.stdout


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
