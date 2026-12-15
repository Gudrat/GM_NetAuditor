"""Scan engine.

Each scan type has a real implementation that shells out to `nmap`, and a
mock fallback used when nmap is not installed (e.g. developing on a laptop)
so the UI always has believable data to render.

Scans run as background jobs tracked in an in-memory registry; results are
persisted to the SQLite database.
"""

import base64
import hashlib
import http.client
import http.cookiejar
import ipaddress
import json
import random
import secrets
import shutil
import socket
import ssl
import struct
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import xml.etree.ElementTree as ET
from html.parser import HTMLParser

from . import db, hw, log, netinfo, oui

NMAP = shutil.which("nmap")
NMCLI = shutil.which("nmcli")
OPENSSL = shutil.which("openssl")   # used for AES in the TP-Link login handler
# iw / tcpdump live in /usr/sbin, which isn't on the systemd service PATH.
_SBIN = "/usr/sbin:/sbin:/usr/bin:/bin"
IW = shutil.which("iw") or shutil.which("iw", path=_SBIN)
TCPDUMP = shutil.which("tcpdump") or shutil.which("tcpdump", path=_SBIN)
IP = shutil.which("ip") or shutil.which("ip", path=_SBIN)
PING = shutil.which("ping") or shutil.which("ping", path=_SBIN)

# ---- job registry ----------------------------------------------------------

_JOBS: dict[str, dict] = {}
_PROCS: dict[str, subprocess.Popen] = {}   # live nmap process per job (for stop)
_JLOCK = threading.Lock()
_CUR = threading.local()                   # current job id of the running thread


class _Cancelled(Exception):
    """Raised inside a scan thread when the user requested a stop."""


def _valid_target(t: str) -> bool:
    """True only for an IP, CIDR subnet or plain hostname. Anything starting
    with '-' or carrying odd characters is rejected, so a target from the API
    can never be smuggled in as an nmap option (argument injection — the scan
    engine runs as root)."""
    if not t or len(t) > 255 or t[0] == "-":
        return False
    try:
        ipaddress.ip_network(t, strict=False)
        return True
    except ValueError:
        pass
    return all(c.isalnum() or c in ".-_" for c in t)


def start_job(jtype: str, target: str | None = None) -> tuple[str, bool]:
    """Start a scan. Returns (job_id, started). If a scan is already running,
    does NOT start a second one (would swap a 512 MB Pi to death) — returns the
    running job's id with started=False so the caller can say "уже идёт". The
    check-and-insert is atomic under the lock to avoid a race between clients."""
    if target and not _valid_target(target):
        log.log(f"Отклонён недопустимый target «{target}» — сканируем сеть целиком",
                "скан")
        target = None
    with _JLOCK:
        running = next((j for j in _JOBS.values()
                        if j.get("status") == "running"), None)
        if running:
            return running["id"], False
        jid = uuid.uuid4().hex[:8]
        _JOBS[jid] = {
            "id": jid, "type": jtype, "target": target, "status": "running",
            "progress": 0, "step": "Запуск…", "started": time.time(),
            "finished": None, "summary": "", "nmap": bool(NMAP), "cancel": False,
        }
        # Keep memory bounded on a 24/7 device: drop oldest finished jobs so the
        # registry can't grow without limit across months of scheduled scans.
        if len(_JOBS) > 60:
            old = [k for k, v in _JOBS.items() if v.get("status") != "running"]
            for k in old[:len(_JOBS) - 50]:
                _JOBS.pop(k, None)
    threading.Thread(target=_run_job, args=(jid,), daemon=True).start()
    return jid, True


def get_job(jid: str) -> dict | None:
    with _JLOCK:
        j = _JOBS.get(jid)
        return dict(j) if j else None


def any_running() -> bool:
    with _JLOCK:
        return any(j.get("status") == "running" for j in _JOBS.values())


def active_job() -> dict | None:
    """The currently running job (most recently started), or None. Lets every
    client learn about a scan started elsewhere — shared live state."""
    with _JLOCK:
        running = [j for j in _JOBS.values() if j.get("status") == "running"]
        if not running:
            return None
        return dict(max(running, key=lambda j: j.get("started", 0)))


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
        elif jtype == "full_reset":
            # «Полное сканирование»: wipe everything found so far (all findings,
            # all devices and their ports), then run every safe module in order.
            db.clear_findings()
            db.clear_devices()
            _job_full_all(jid, target)
        elif jtype == "discovery":
            hosts = _discover_all(target, jid)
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
            # Merged Wi-Fi module: radio security + WPS + deauth protection, each
            # writing its own finding category (Wi-Fi/WPS/Deauth) shown together.
            n = _wifi_scan(jid, target)
            _check_cancel()
            n += _wps_scan(jid, target)
            _check_cancel()
            n += _deauth_scan(jid, target)
            _set(jid, summary=f"Wi-Fi: проверок {n}")
        elif jtype == "shares":
            n = _shares_scan(jid, target)
            _set(jid, summary=get_job(jid).get("summary") or f"Папки: проверок {n}")
        elif jtype == "cameras":
            n = _cameras_scan(jid, target)
            _set(jid, summary=get_job(jid).get("summary") or f"Камеры: проверок {n}")
        elif jtype == "dns":
            n = _dns_scan(jid, target)
            _set(jid, summary=get_job(jid).get("summary") or f"DNS: проверок {n}")
        elif jtype == "exposure":
            n = _exposure_scan(jid, target)
            _set(jid, summary=get_job(jid).get("summary") or f"Экспозиция: проверок {n}")
        elif jtype == "mitm":
            n = _mitm_scan(jid, target)
            _set(jid, summary=f"Защита от MITM: проверок {n}")
        elif jtype == "snmp":
            n = _snmp_scan(jid, target)
            _set(jid, summary=get_job(jid).get("summary") or f"SNMP: проверок {n}")
        elif jtype == "printers":
            n = _printers_scan(jid, target)
            _set(jid, summary=get_job(jid).get("summary") or f"Принтеры: проверок {n}")
        elif jtype == "speed":
            n = _speed_scan(jid, target)
            _set(jid, summary=get_job(jid).get("summary") or "Тест скорости завершён")
        elif jtype == "iot":
            n = _mqtt_adb_scan(jid, target)
            _set(jid, summary=get_job(jid).get("summary") or f"MQTT/ADB: находок {n}")
        elif jtype == "deep_ports":
            n = _deep_ports_scan(jid, target)
            _set(jid, summary=get_job(jid).get("summary") or f"Глубокий скан: хостов {n}")
        elif jtype == "udp_scan":
            n = _udp_scan(jid, target)
            _set(jid, summary=get_job(jid).get("summary") or f"UDP-скан: открыто {n}")
        else:
            raise ValueError(f"Неизвестный тип анализа: {jtype}")
        _set(jid, status="done", step="Готово")
        log.log(f"Анализ «{jtype}» завершён: {get_job(jid).get('summary') or 'готово'}", "скан")
        try:
            if db.get_settings().get("sound_done"):
                hw.beep("done")        # audible "analysis finished"
        except Exception:
            pass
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
        try:
            db.snapshot_score()   # feed the security-score trend
        except Exception:  # noqa: BLE001 - never let bookkeeping fail a scan
            pass


# ---- full chained scan -----------------------------------------------------

def _job_full(jid: str, target: str | None) -> None:
    subnet = target or netinfo.guess_subnet()
    _set(jid, step=f"Обнаружение устройств в {subnet}…", progress=5)
    hosts = _discover_all(target, jid)
    _set(jid, step="Сканирование портов…", progress=45)
    _scan_ports(jid, None)
    _classify_hosts()  # refine device types now that ports are known
    _set(jid, step="Анализ рисков…", progress=85)
    _risk_review()
    _set(jid, summary=f"Устройств: {len(hosts)}; анализ завершён")


# Modules run, in order, by «Полное сканирование». Each clears only its own
# finding category, so they chain safely after the risk review (which clears
# all findings). Excluded on purpose: passwords (can lock out devices — opt-in)
# and speed (uses real external traffic) stay manual. Exposure IS included now
# (it contacts an external STUN server for the public IP — the full-scan confirm
# dialog warns about this) and SNMP «public» too. «Изменения» is excluded: a full
# scan wipes everything and re-discovers, so a diff against the saved baseline is
# meaningless here (and it redundantly re-runs discovery+ports). It stays a
# separate, deliberate check.
# Order matters: fast checks first so findings appear quickly, and the slow
# vulnerability scan (nmap --script vuln across every host) runs last so it
# never makes the scan look "stuck" before any results show up.
_FULL_MODULES = [
    ("Роутер", lambda jid: _router_check(jid, None)),
    ("Wi-Fi", lambda jid: _wifi_scan(jid, None)),
    ("WPS", lambda jid: _wps_scan(jid, None)),
    ("DNS-гигиена", lambda jid: _dns_scan(jid, None)),
    ("Защита от MITM", lambda jid: _mitm_scan(jid, None)),
    ("Сетевые папки", lambda jid: _shares_scan(jid, None)),
    ("Сетевые принтеры", lambda jid: _printers_scan(jid, None)),
    ("Открытые камеры", lambda jid: _cameras_scan(jid, None)),
    ("Защита от deauth", lambda jid: _deauth_scan(jid, None)),
    ("IoT: MQTT/ADB", lambda jid: _mqtt_adb_scan(jid, None)),
    ("SNMP «public»", lambda jid: _snmp_scan(jid, None)),
    ("Внешняя экспозиция", lambda jid: _exposure_scan(jid, None)),
    # NSE-only (no risk review) so it doesn't wipe the findings above.
    ("Уязвимости", lambda jid: _vuln_nse(jid, None)),
]


def _job_full_all(jid: str, target: str | None) -> None:
    """«Полное сканирование»: network discovery + risk review, then every safe
    module in sequence. Device inventory and findings were wiped by the caller."""
    subnet = target or netinfo.guess_subnet()
    # `phase` is a separate field the per-module scans never overwrite (they set
    # only `step`), so the UI can always show "3/10 · WPS" even while a module
    # updates its own step — the device never looks frozen on one long module.
    _set(jid, phase="Подготовка", step=f"Обнаружение устройств в {subnet}…",
         progress=2)
    hosts = _discover_all(target, jid)
    _set(jid, step="Сканирование портов…", progress=12)
    _scan_ports(jid, None)
    _classify_hosts()
    _set(jid, step="Анализ рисков…", progress=22)
    _risk_review()

    total = len(_FULL_MODULES)
    for i, (label, fn) in enumerate(_FULL_MODULES):
        _check_cancel()
        _set(jid, phase=f"{i + 1}/{total} · {label}", step=f"{label}…",
             summary="", progress=25 + int(70 * i / total))
        try:
            fn(jid)
        except _Cancelled:
            raise
        except Exception as e:  # noqa: BLE001 - one module must not abort the rest
            log.log(f"Полное сканирование: «{label}» — ошибка: {e}", "скан")
    _set(jid, phase="", step="Готово", progress=97,
         summary=f"Полное сканирование: устройств {len(hosts)}")


# ---- discovery -------------------------------------------------------------

def _discover_one(subnet: str) -> list[dict]:
    """Discover one subnet and upsert its hosts (no online/offline bookkeeping)."""
    hosts = _nmap_discover(subnet) if NMAP else _mock_discover(subnet)
    for h in hosts:
        vendor = h.get("vendor") or oui.lookup(h.get("mac"))
        db.upsert_host(h["ip"], h.get("mac"), vendor, h.get("hostname"))
    return hosts


def _finalize_discovery(all_hosts: list[dict], jid: str) -> list[dict]:
    db.set_hosts_online([h["ip"] for h in all_hosts])
    _classify_hosts()
    _flag_unknown_devices()
    _set(jid, progress=40)
    return all_hosts


def _discover(subnet: str, jid: str) -> list[dict]:
    """Single-subnet discovery (used by the per-host scans)."""
    return _finalize_discovery(_discover_one(subnet), jid)


def _parse_subnets(raw) -> list[str]:
    """Validated extra subnets from Settings (CIDR or host/range nmap accepts).
    Invalid tokens are skipped; capped at 5 — plenty for a small office."""
    out = []
    for tok in (raw or "").replace(",", " ").replace(";", " ").split():
        try:
            out.append(str(ipaddress.ip_network(tok, strict=False)))
        except ValueError:
            if _valid_target(tok):      # a hostname/range nmap can still take
                out.append(tok)
        if len(out) >= 5:               # shortcut: 5 subnets max, raise if offices need more
            break
    return out


def _subnet_list() -> list[str]:
    """The local subnet plus any extra office subnets configured in Settings."""
    subs = [netinfo.guess_subnet()]
    for extra in _parse_subnets(db.get_settings().get("scan_subnets")):
        if extra not in subs:
            subs.append(extra)
    return subs


def _discover_all(target: str | None, jid: str) -> list[dict]:
    """Discover the local subnet (plus configured office subnets), or just
    `target` when one was given. Hosts across all subnets are reconciled once."""
    subs = [target] if target else _subnet_list()
    hosts: list[dict] = []
    for sub in subs:
        _check_cancel()
        hosts.extend(_discover_one(sub))
    return _finalize_discovery(hosts, jid)


def _flag_unknown_devices() -> None:
    """Alert on devices that are online but the user hasn't marked as trusted
    («своё»). Off by default; a small office turns it on after labelling its own
    kit, so a new unknown device joining the network raises one finding (which a
    scheduled scan then forwards as a notification). Re-run idempotently: the
    category is cleared and rebuilt each discovery."""
    db.clear_findings("Устройство")
    if not db.get_settings().get("alert_unknown"):
        return
    unknown = [h for h in db.list_hosts() if h.get("online") and not h.get("known")]
    if not unknown:
        return
    names = ", ".join(
        f"{h['ip']} ({h.get('name') or h.get('hostname') or h.get('vendor') or '?'})"
        for h in unknown[:20])
    more = f" и ещё {len(unknown) - 20}" if len(unknown) > 20 else ""
    db.add_finding(
        None, "medium", "Устройство",
        f"Неизвестные устройства в сети: {len(unknown)}",
        f"Не отмечены как свои: {names}{more}. "
        "Чужое устройство в сети может перехватывать трафик или искать уязвимости.",
        "Откройте «Устройства»: пометьте свои как доверенные, незнакомые — "
        "отключите от сети или выясните, чьи они.")


# ---- SNMP «public» check ---------------------------------------------------
# Many office switches, printers and UPSes ship with SNMP v1/v2c open and the
# factory community string "public", which leaks the device config and a map of
# the network to anyone on the LAN. We send one read-only GET of sysDescr.0 with
# community "public"; any well-formed answer means "public" works. Pure stdlib:
# the SNMP packet is built and parsed by hand (BER/ASN.1) over a UDP socket.

_SNMP_SYSDESCR = bytes([0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00])  # 1.3.6.1.2.1.1.1.0


def _ber_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = []
    while n:
        b.insert(0, n & 0xFF)
        n >>= 8
    return bytes([0x80 | len(b)]) + bytes(b)


def _ber_tlv(tag: int, val: bytes) -> bytes:
    return bytes([tag]) + _ber_len(len(val)) + val


def _ber_int(n: int) -> bytes:
    v = bytearray()
    x = n
    while True:
        v.insert(0, x & 0xFF)
        x >>= 8
        if x == 0 and not (v[0] & 0x80):
            break
        if x == -1:
            break
    return _ber_tlv(0x02, bytes(v))


def _snmp_get(community: str, reqid: int, version: int) -> bytes:
    """version: 0 = SNMPv1, 1 = SNMPv2c."""
    varbind = _ber_tlv(0x30, _ber_tlv(0x06, _SNMP_SYSDESCR) + _ber_tlv(0x05, b""))
    pdu = _ber_tlv(0xA0, _ber_int(reqid) + _ber_int(0) + _ber_int(0)
                   + _ber_tlv(0x30, varbind))
    return _ber_tlv(0x30, _ber_int(version)
                    + _ber_tlv(0x04, community.encode()) + pdu)


def _ber_parse_len(data: bytes, i: int) -> tuple[int, int]:
    b = data[i]
    i += 1
    if b < 0x80:
        return b, i
    n = b & 0x7F
    return int.from_bytes(data[i:i + n], "big"), i + n


def _collect_octets(data: bytes, i: int, end: int, out: list) -> None:
    while i < end:
        tag = data[i]
        i += 1
        ln, i = _ber_parse_len(data, i)
        if tag in (0x30, 0xA0, 0xA1, 0xA2, 0xA3):     # constructed → recurse
            _collect_octets(data, i, i + ln, out)
        elif tag == 0x04:                              # OCTET STRING
            out.append(data[i:i + ln])
        i += ln


def _snmp_probe(ip: str, timeout: float = 1.0) -> str | None:
    """Return the device's sysDescr (or a marker) if it answers SNMP with
    community "public"; None if it doesn't answer. Tries v2c then v1."""
    for version in (1, 0):
        reqid = uuid.uuid4().int & 0x7FFFFFFF
        pkt = _snmp_get("public", reqid, version)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        try:
            s.sendto(pkt, (ip, 161))
            data, _ = s.recvfrom(4096)
        except OSError:
            continue
        finally:
            try:
                s.close()
            except OSError:
                pass
        if not data or data[0] != 0x30:
            continue
        octs: list = []
        try:
            ln, j = _ber_parse_len(data, 1)
            _collect_octets(data, j, j + ln, octs)
        except (IndexError, ValueError):
            pass
        desc = ""
        for o in octs:
            t = o.decode("utf-8", "replace").strip()
            if t and t != "public" and t.isprintable() and len(t) > len(desc):
                desc = t
        return desc or "(отвечает на SNMP)"
    return None


def _snmp_scan(jid: str, target: str | None = None) -> int:
    db.clear_findings("SNMP")
    hosts = [h for h in db.list_hosts() if h.get("online")]
    if target:
        hosts = [h for h in hosts if h["ip"] == target] or [{"ip": target}]
    found = 0
    for i, h in enumerate(hosts):
        _check_cancel()
        ip = h["ip"]
        _set(jid, step=f"SNMP: проверка {ip}…",
             progress=int(95 * i / max(1, len(hosts))))
        desc = _snmp_probe(ip)
        if desc is None:
            continue
        found += 1
        name = h.get("name") or h.get("hostname") or h.get("vendor") or ip
        model = "" if desc == "(отвечает на SNMP)" else f" Модель: {desc}."
        db.add_finding(
            ip, "medium", "SNMP",
            "SNMP открыт с паролем «public» — порт 161/UDP",
            f"{name}: устройство отвечает на SNMP с заводским сообществом "
            f"«public».{model} Это раскрывает настройки устройства и карту сети "
            "любому в локальной сети.",
            "Смените SNMP-community или отключите SNMP v1/v2c; по возможности "
            "перейдите на SNMPv3 с аутентификацией.")
    log.log(f"SNMP «public»: проверено {len(hosts)}, найдено {found}", "snmp")
    _set(jid, summary=(f"SNMP «public»: найдено {found}" if found
                       else "SNMP «public» не найден"))
    return found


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
        db.prune_services(ip, [s["port"] for s in services])  # drop now-closed ports
        ports_open = ", ".join(str(p) for p in sorted(s["port"] for s in services))
        log.log(f"{ip}: открыты порты [{ports_open}]" if services
                else f"{ip}: открытых портов нет", "порты")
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


def _nmap_services_deep(ip: str) -> list[dict]:
    # Full TCP range (-p-): catches backdoors/admin panels on odd ports the
    # top-100 scan misses. version-intensity 0 still names standard ports without
    # the slow full probe battery; longer host cap than the top-100 scan.
    xml = _nmap(["-p-", "-sV", "--version-intensity", "0", "-T4",
                 "--max-retries", "1", "--host-timeout", "300s", "-oX", "-", ip])
    out = []
    for host in _parse_hosts(xml):
        out.extend(host.get("services", []))
    return out


def _deep_ports_scan(jid: str, target: str | None = None) -> int:
    """Manual full-range TCP port scan on known hosts, then re-classify and
    re-run the risk review so any hidden dangerous port is flagged at once.
    Slow (all 65535 ports/host), so it's opt-in only — not in the full chain."""
    targets = [target] if target else [h["ip"] for h in db.list_hosts()]
    total = max(len(targets), 1)
    for i, ip in enumerate(targets):
        if not ip:
            continue
        _check_cancel()
        _set(jid, step=f"Глубокий скан портов: {ip}", progress=int(90 * (i + 1) / total))
        services = _nmap_services_deep(ip) if NMAP else _mock_services(ip)
        for s in services:
            db.upsert_service(ip, s["port"], s.get("proto", "tcp"),
                              s.get("name"), s.get("product"), s.get("version"))
        db.prune_services(ip, [s["port"] for s in services])
        ports_open = ", ".join(str(p) for p in sorted(s["port"] for s in services))
        log.log(f"{ip}: глубокий скан — порты [{ports_open}]" if services
                else f"{ip}: глубокий скан — открытых портов нет", "порты")
    _classify_hosts()
    _risk_review()  # re-evaluate dangerous services over the full port set
    _set(jid, progress=100, summary=f"Глубокий скан портов: хостов {total}")
    return total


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


# ---- IoT exposure: MQTT broker + ADB debug bridge -------------------------
# These TCP ports aren't in the top-100 port scan, so probe them directly with
# a minimal protocol handshake. Detection only — we never send device commands.

_IOT_CONNECT = 1.5  # socket connect timeout (s)
_IOT_READ = 2.5     # response read timeout (s)


def _probe_mqtt(ip: str, port: int, tls: bool) -> str | None:
    """'anon' if the MQTT broker accepts an anonymous CONNECT, 'auth' if it
    answers but refuses, None if nothing MQTT is listening."""
    # MQTT 3.1.1 CONNECT: clean session, no credentials, client id "netauditor".
    payload = b"\x00\x04MQTT\x04\x02\x00\x3c\x00\nnetauditor"
    pkt = b"\x10" + bytes([len(payload)]) + payload
    try:
        sock = socket.create_connection((ip, port), _IOT_CONNECT)
    except OSError:
        return None
    try:
        if tls:
            sock = ssl._create_unverified_context().wrap_socket(sock, server_hostname=ip)
        sock.settimeout(_IOT_READ)
        sock.sendall(pkt)
        resp = sock.recv(8)
    except OSError:
        return None
    finally:
        try:
            sock.close()
        except OSError:
            pass
    # CONNACK: byte0 0x20, byte3 = return/reason code (0 = accepted). Works for
    # both MQTT 3.1.1 and 5.0 (5.0 adds properties after, but byte3 still holds).
    if len(resp) >= 4 and resp[0] == 0x20:
        return "anon" if resp[3] == 0 else "auth"
    return None


def _probe_adb(ip: str, port: int = 5555) -> str | None:
    """'open' if an ADB daemon on 5555 accepts us (CNXN), 'auth' if it requires
    key pairing (AUTH), None otherwise."""
    data = b"host::\x00"
    # ADB A_CNXN: version, maxdata, payload len, payload checksum (byte sum),
    # magic (command XOR 0xffffffff), all little-endian.
    hdr = struct.pack("<6I", 0x4e584e43, 0x01000000, 0x00100000,
                      len(data), sum(data) & 0xffffffff, 0x4e584e43 ^ 0xffffffff)
    try:
        sock = socket.create_connection((ip, port), _IOT_CONNECT)
    except OSError:
        return None
    try:
        sock.settimeout(_IOT_READ)
        sock.sendall(hdr + data)
        resp = sock.recv(24)
    except OSError:
        return None
    finally:
        try:
            sock.close()
        except OSError:
            pass
    if len(resp) >= 4:
        cmd = struct.unpack("<I", resp[:4])[0]
        if cmd == 0x4e584e43:  # CNXN — device accepted the connection
            return "open"
        if cmd == 0x48545541:  # AUTH — device wants key pairing
            return "auth"
    return None


def _mqtt_adb_scan(jid: str, target: str | None = None) -> int:
    """Check every host for an exposed MQTT broker (1883/8883) or ADB debug
    bridge (5555) — both give an attacker control of IoT/Android devices."""
    db.clear_findings("IoT")
    targets = [target] if target else [h["ip"] for h in db.list_hosts()]
    total = max(len(targets), 1)
    found = 0
    for i, ip in enumerate(targets):
        if not ip:
            continue
        _check_cancel()
        _set(jid, step=f"MQTT/ADB: {ip}", progress=int(95 * (i + 1) / total))
        mq = _probe_mqtt(ip, 1883, False) or _probe_mqtt(ip, 8883, True)
        if mq == "anon":
            found += 1
            db.add_finding(ip, "high", "IoT", "MQTT-брокер без пароля",
                "К брокеру MQTT можно подключиться без логина и пароля — любой в сети "
                "способен читать данные и слать команды устройствам умного дома.",
                "Включите аутентификацию и ACL на брокере; не пробрасывайте порт наружу.")
        elif mq == "auth":
            found += 1
            db.add_finding(ip, "info", "IoT", "Открыт MQTT-брокер",
                "Найден брокер MQTT; подключение требует логин/пароль — это нормально.",
                "Убедитесь, что порт 1883/8883 не доступен из интернета.")
        adb = _probe_adb(ip)
        if adb == "open":
            found += 1
            db.add_finding(ip, "high", "IoT", "Открыт ADB (отладка Android)",
                "Порт 5555 принимает подключение по ADB без подтверждения — это полный "
                "удалённый доступ к устройству (shell, установка приложений).",
                "Отключите «Отладку по сети» / ADB over TCP на устройстве.")
        elif adb == "auth":
            found += 1
            db.add_finding(ip, "medium", "IoT", "Доступен ADB (требует сопряжения)",
                "Порт 5555 отвечает по протоколу ADB, но запрашивает сопряжение ключом.",
                "Отключите ADB over TCP, если им не пользуетесь.")
    _set(jid, summary=f"MQTT/ADB: проверено {total}, найдено {found}")
    log.log(f"MQTT/ADB: проверено {total}, найдено {found}", "iot")
    return found


# ---- targeted UDP scan (manual) -------------------------------------------

_UDP_PORTS = "53,67,68,161,1900"
_UDP_NAMES = {53: "DNS", 67: "DHCP-сервер", 68: "DHCP-клиент",
              161: "SNMP", 1900: "UPnP/SSDP"}


def _udp_scan(jid: str, target: str | None = None) -> int:
    """Manual nmap -sU on key UDP ports (TCP scans miss these). Only ports that
    actually reply (state 'open') are reported — 'open|filtered' (no answer) is
    dropped by the parser, so no false alarms. Needs root (the service runs as root)."""
    db.clear_findings("UDP")
    if not NMAP:
        _set(jid, summary="UDP-скан недоступен (нет nmap)")
        return 0
    targets = [target] if target else [h["ip"] for h in db.list_hosts()]
    total = max(len(targets), 1)
    found = 0
    for i, ip in enumerate(targets):
        if not ip:
            continue
        _check_cancel()
        _set(jid, step=f"UDP-порты: {ip}", progress=int(95 * (i + 1) / total))
        xml = _nmap(["-sU", "-p", _UDP_PORTS, "-T4", "--max-retries", "1",
                     "--host-timeout", "120s", "-oX", "-", ip])
        for host in _parse_hosts(xml):
            for s in host.get("services", []):
                if s.get("proto") != "udp":
                    continue
                found += 1
                nm = _UDP_NAMES.get(s["port"], s.get("name") or "")
                db.add_finding(ip, "info", "UDP",
                    f"Открыт UDP-порт {s['port']} ({nm})",
                    "Порт отвечает на запросы по UDP.",
                    "Убедитесь, что служба нужна и не доступна из интернета.")
                log.log(f"{ip}: открыт UDP {s['port']} ({nm})", "порты")
    _set(jid, summary=f"UDP-скан: проверено {total}, открыто {found}")
    return found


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

# Ports / service names the scripts above can actually act on. A host whose open
# ports match none of these has nothing for the scripts to do, so we skip it
# instead of burning the per-host timeout — the main speed-up on IoT devices that
# only expose an odd high port. Matched by port OR by the service name the port
# scan's -sV already detected, so a known service on an unusual port still counts.
_VULN_PORTS = {21, 22, 80, 139, 443, 445, 3389, 5900, 5901,
               8000, 8008, 8080, 8081, 8181, 8443, 8888, 993, 995}
_VULN_SVCS = {"ssh", "ftp", "microsoft-ds", "netbios-ssn", "ms-wbt-server",
              "rdp", "vnc", "http", "https", "http-proxy", "http-alt", "ssl"}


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

    return _vuln_nse(jid, target)


def _vuln_nse(jid: str, target: str | None = None) -> int:
    """The slow NSE + TLS-cert part of the vulnerability scan, WITHOUT the
    _risk_review() that clears all findings. «Полное сканирование» calls this
    directly (it already ran the risk review once) so the vuln step, which runs
    last, doesn't wipe every other module's findings."""
    if not NMAP:
        return 0
    hosts = db.list_hosts()
    targets = [target] if target else [h["ip"] for h in hosts]
    total = max(len(targets), 1)
    found = 0
    for i, ip in enumerate(targets):
        if not ip:
            continue
        _check_cancel()
        # Only the ports the scripts can act on — skip the rest (and whole hosts
        # with none), so we don't spend a host-timeout on e.g. a lone port 7070.
        ports = sorted({s["port"] for s in db.list_services(ip)
                        if s["port"] in _VULN_PORTS
                        or (s.get("name") or "").lower() in _VULN_SVCS})
        if not ports:
            continue
        _set(jid, step=f"Проверка уязвимостей: {ip}",
             progress=40 + int(55 * i / total))
        # NSE scripts can be slow; cap each host so one stuck host can't tie up
        # the whole vuln scan for minutes (180s — NSE needs more than the 90s
        # used for plain port scans). version-intensity 2 matches the port scan:
        # enough to drive the scripts, far faster than the -sV default (7).
        xml = _nmap(["-sV", "--version-intensity", "2", "-T4", "--max-retries", "1",
                     "--host-timeout", "180s", "--script", _VULN_SCRIPTS,
                     "-p", ",".join(str(p) for p in ports), "-oX", "-", ip])
        found += _parse_vuln(xml)
        # TLS certificate hygiene on HTTPS ports (expiry / self-signed), via openssl
        for sp in db.list_services(ip):
            if sp["port"] in (443, 8443) or (sp.get("name") or "") in ("https", "ssl"):
                _check_cancel()
                found += _tls_cert_findings(ip, sp["port"])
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
    vendors = {h["ip"]: (h.get("vendor") or "") for h in db.list_hosts()}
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
            # TP-Link routers/APs keep SSH (22) only for the Tether app and don't
            # let you change its SSH algorithms, so a weak-algo finding there is
            # informational, not a fixable low-severity issue.
            if portid == 22 and sid == "ssh2-enum-algos" and "tp-link" in vendors.get(ip, "").lower():
                sev = "info"
                detail += " Порт 22 на устройствах TP-Link зарезервирован для приложения Tether."
                rec = "Действий не требуется: порт 22 обслуживает приложение TP-Link Tether, его настройки SSH изменить нельзя."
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

    found = 0

    # 1) The user's own credential table FIRST — this is the fast, meaningful
    #    part (Basic-auth, HTML forms, TP-Link encrypted login) and gives a
    #    result in seconds. The nmap pass below is slow and runs afterwards so
    #    it never buries this.
    pairs = db.get_settings().get("pw_custom") or []
    if pairs:
        _set(jid, step="Проверка своих паролей…", progress=20)
        found += _custom_cred_check(jid, hosts, pairs)

    if not NMAP:
        if not pairs:
            return _mock_passwords()
        return found

    # 2) nmap http-default-accounts: fingerprints each device and tries only
    #    its documented factory defaults. Slow, so each host is time-capped and
    #    it runs after the quick check above.
    targets = [target] if target else [h["ip"] for h in hosts]
    total = max(len(targets), 1)
    log.log("Теперь медленная проверка nmap (заводские учётки по отпечатку "
            "устройства) — её можно остановить, результат своей таблицы уже выше",
            "пароли")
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
        _set(jid, step=f"nmap заводские учётки: {ip}",
             progress=40 + int(55 * i / total))
        log.log(f"{ip} — nmap http-default-accounts, порты {','.join(str(p) for p in ports)}", "пароли")
        xml = _nmap(["-sV", "--version-intensity", "2", *_SCAN_LIMITS,
                     "--script", "http-default-accounts",
                     "-p", ",".join(str(p) for p in ports), "-oX", "-", ip])
        n = _parse_default_accounts(xml)
        if n:
            log.log(f"{ip} — nmap нашёл заводских учёток: {n}", "пароли")
        found += n
    return found


_HTTPS_PORTS = {443, 8443}

# One opener for panel probes: ignores TLS certs (routers use self-signed) and
# follows redirects (http→https login pages) with that same relaxed TLS, so a
# redirect to a login page is seen rather than failing on the cert.
_PANEL_OPENER = urllib.request.build_opener(
    urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))


def _custom_cred_check(jid: str, hosts: list[dict], pairs: list[dict]) -> int:
    """Try user-supplied login:password pairs on web admin panels.

    Two kinds of panel are handled:
      * HTTP Basic-auth  — one request per pair with an Authorization header;
      * HTML form login  — most modern routers/cameras: the pair is submitted
        to the page's own login <form> and success is judged from the reply.

    Panels whose login is driven by JavaScript/AJAX (no plain HTML form) cannot
    be driven this way and are logged as such instead of guessed at. Every panel
    and decision is logged (Журнал screen) so it is visible why a device was or
    was not actually probed. Passwords are never logged — only host, port,
    scheme and the login name.
    """
    pairs = [p for p in pairs if (p.get("user") or p.get("password"))][:50]
    if not pairs:
        return 0
    log.log(f"Своя таблица паролей: {len(pairs)} пар(ы), проверяю веб-панели", "пароли")
    found = basic_panels = form_panels = tplink_panels = 0
    for h in hosts:
        ip = h.get("ip")
        if not ip:
            continue
        _check_cancel()
        ports = sorted({s["port"] for s in db.list_services(ip)
                        if s["port"] in _HTTP_PORTS or "http" in (s.get("name") or "")})
        # TP-Link routers with the encrypted "webpages" login (AX/Archer) use
        # neither Basic-auth nor a plain HTML form — handle them with a
        # dedicated handshake handler before the generic logic.
        n_tl = _tplink_check(jid, ip, ports, pairs)
        if n_tl is not None:
            tplink_panels += 1
            found += n_tl
            continue
        for port in ports:
            scheme = "https" if port in _HTTPS_PORTS else "http"
            kind, detail = _panel_scheme(ip, port, scheme)
            if kind == "basic":
                basic_panels += 1
                log.log(f"{ip}:{port} — HTTP Basic-auth, пробую {len(pairs)} пар(ы)", "пароли")
                found += _basic_login_try(jid, ip, port, scheme, pairs)
            elif kind in ("form", "open"):
                # 'form' — login markers seen; 'open' — 200 without markers, but
                # a real <form> may still be deeper in the page, so we look.
                lead = "форма входа" if kind == "form" else "ответ 200"
                log.log(f"{ip}:{port} — {lead}" + (f" ({detail})" if detail else "")
                        + " — ищу HTML-форму входа", "пароли")
                n, had_form = _form_login_check(jid, ip, port, scheme, pairs)
                if had_form:
                    form_panels += 1
                found += n
            else:
                reason = {
                    "auth": f"авторизация {detail} (не Basic)",
                    "none": f"нет ответа ({detail})",
                    "http": f"HTTP {detail}",
                }.get(kind, kind)
                log.log(f"{ip}:{port} — {reason} → пропуск (парой логин/пароль так не проверить)", "пароли")
                continue
    log.log(f"Своя таблица: Basic-auth панелей {basic_panels}, форм входа {form_panels}, "
            f"TP-Link {tplink_panels}, совпадений {found}", "пароли")
    return found


def _basic_login_try(jid: str, ip: str, port: int, scheme: str,
                     pairs: list[dict]) -> int:
    """Try each pair against an HTTP Basic-auth panel. One finding at most."""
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
            return 1
    log.log(f"{ip}:{port} — ни одна пара не подошла (Basic-auth)", "пароли")
    return 0


# ---- HTML form login (modern routers/cameras) ------------------------------

# Words that mark a *failed* login in the server's reply (RU + EN). Seeing one
# means the pair did not work — kept narrow to avoid matching unrelated text.
_FAIL_MARKERS = (
    "неверн", "ошибка входа", "incorrect", "invalid password", "invalid login",
    "login failed", "authentication failed", "wrong password", "wrong username",
    "access denied", "не удалось войти",
)
# Words that mark a lockout / rate-limit — we stop probing that panel at once.
_LOCK_MARKERS = (
    "заблокир", "too many", "попыток", "locked out", "подождите",
    "try again later", "временно недоступ",
)


class _FormParser(HTMLParser):
    """Collect HTML forms and their input fields (stdlib, no dependencies)."""

    def __init__(self) -> None:
        super().__init__()
        self.forms: list[dict] = []
        self.loose: list[dict] = []   # inputs not wrapped in a <form>
        self._cur: dict | None = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form":
            self._cur = {"action": a.get("action") or "",
                         "method": (a.get("method") or "get").lower(),
                         "inputs": []}
            self.forms.append(self._cur)
        elif tag in ("input", "select", "textarea"):
            field = {"name": a.get("name") or "",
                     "type": (a.get("type") or "text").lower(),
                     "value": a.get("value") or ""}
            (self._cur["inputs"] if self._cur is not None else self.loose).append(field)

    def handle_endtag(self, tag):
        if tag == "form":
            self._cur = None


def _cookie_opener():
    """A fresh opener with its own cookie jar (login often needs a session
    cookie / CSRF token set on the GET). Ignores self-signed TLS, follows
    redirects."""
    cj = http.cookiejar.CookieJar()
    op = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ssl._create_unverified_context()),
        urllib.request.HTTPCookieProcessor(cj))
    op.addheaders = [("User-Agent", "NetAuditor/local")]
    return op, cj


def _pick_login_form(html_text: str, page_url: str) -> dict | None:
    """Find the login form on a page: the first form with a password field.

    Returns {action, user, pass, hidden, short} or None. 'hidden' carries the
    hidden/submit fields (CSRF tokens etc.) that must be echoed back.
    """
    parser = _FormParser()
    try:
        parser.feed(html_text)
    except Exception:  # noqa: BLE001 - malformed HTML shouldn't crash a scan
        pass
    forms = list(parser.forms)
    if parser.loose:  # some pages place inputs outside any <form>
        forms.append({"action": "", "method": "post", "inputs": parser.loose})
    for f in forms:
        pfield = ufield = None
        hidden: dict[str, str] = {}
        for inp in f["inputs"]:
            name, typ = inp["name"], inp["type"]
            if not name:
                continue
            if typ == "password" and pfield is None:
                pfield = name
            elif typ == "hidden":
                hidden[name] = inp["value"]
            elif typ in ("submit", "button") and inp["value"]:
                hidden[name] = inp["value"]
            elif typ in ("text", "email", "tel") and ufield is None:
                ufield = name
        if not pfield:
            continue
        action = urllib.parse.urljoin(page_url, f["action"] or "")
        short = (urllib.parse.urlparse(action).path or "/").rsplit("/", 1)[-1] or "/"
        return {"action": action, "user": ufield, "pass": pfield,
                "hidden": hidden, "short": short}
    return None


def _judge_login(resp: str, resp_url: str, login_url: str, status: int) -> tuple[bool, str]:
    """Decide from the POST reply whether login succeeded. Conservative: only a
    clear transition away from the login page counts, so we never over-claim."""
    low = resp.lower()
    if any(m in low for m in _LOCK_MARKERS):
        return False, "lockout"
    if any(m in low for m in _FAIL_MARKERS):
        return False, "сообщение об ошибке"
    has_pw = 'type="password"' in low or "type='password'" in low
    away = (resp_url.rstrip("/").lower() != login_url.rstrip("/").lower()
            and "login" not in resp_url.lower() and "signin" not in resp_url.lower())
    if not has_pw and (away or status in (301, 302, 303)):
        return True, "перенаправление после входа"
    if not has_pw and status == 200 and resp.strip():
        return True, "страница сменилась, поля пароля нет"
    return False, "снова форма входа"


def _form_attempt(base: str, ufield, pfield: str, user: str, pw: str) -> tuple[bool, str]:
    """One form-login attempt with a fresh cookie jar: GET to pick up the form +
    any CSRF token, then POST the pair."""
    opener, _cj = _cookie_opener()
    try:
        r = opener.open(base, timeout=6)
        page_url = r.geturl() or base
        html_text = r.read(80000).decode("utf-8", "ignore")
    except Exception as ex:  # noqa: BLE001
        return False, type(ex).__name__.lower()
    form = _pick_login_form(html_text, page_url)
    if not form:
        return False, "no-form"
    data = dict(form["hidden"])
    if form["user"]:
        data[form["user"]] = user
    data[form["pass"]] = pw
    body = urllib.parse.urlencode(data).encode()
    req = urllib.request.Request(form["action"], data=body, method="POST")
    req.add_header("Content-Type", "application/x-www-form-urlencoded")
    req.add_header("Referer", page_url)
    try:
        r2 = opener.open(req, timeout=8)
        resp_url = r2.geturl() or form["action"]
        resp = r2.read(80000).decode("utf-8", "ignore")
        status = getattr(r2, "status", 200)
    except urllib.error.HTTPError as e:
        # 401/403 → wrong creds; other codes → treat body if any
        try:
            resp = e.read(80000).decode("utf-8", "ignore")
        except Exception:  # noqa: BLE001
            resp = ""
        if e.code in (401, 403):
            return False, f"HTTP {e.code}"
        resp_url, status = form["action"], e.code
    except Exception as ex:  # noqa: BLE001
        return False, type(ex).__name__.lower()
    return _judge_login(resp, resp_url, page_url, status)


def _form_login_check(jid: str, ip: str, port: int, scheme: str,
                      pairs: list[dict]) -> tuple[int, bool]:
    """Try each pair against a page's HTML login form.

    Returns (findings_added, had_usable_form). If no plain HTML form is found
    (JS/AJAX login), logs that honestly and reports had_usable_form=False.
    """
    base = f"{scheme}://{ip}:{port}/"
    opener, _cj = _cookie_opener()
    try:
        r = opener.open(base, timeout=6)
        page_url = r.geturl() or base
        html_text = r.read(80000).decode("utf-8", "ignore")
    except Exception as ex:  # noqa: BLE001
        log.log(f"{ip}:{port} — не удалось открыть страницу входа "
                f"({type(ex).__name__}) → пропуск", "пароли")
        return 0, False
    form = _pick_login_form(html_text, page_url)
    if not form:
        log.log(f"{ip}:{port} — обычной HTML-формы входа не найдено "
                "(вероятно вход через JavaScript/AJAX) → автоматически проверить "
                "нельзя, пропуск", "пароли")
        return 0, False
    log.log(f"{ip}:{port} — форма входа: отправка на «{form['short']}», "
            f"поле логина «{form['user'] or '—'}», поле пароля «{form['pass']}», "
            f"пробую {len(pairs)} пар(ы)", "пароли")
    for p in pairs:
        _check_cancel()
        user = (p.get("user") or "").strip()
        pw = p.get("password") or ""
        ok, why = _form_attempt(base, form["user"], form["pass"], user, pw)
        if ok:
            name = (p.get("name") or "").strip()
            who = f"«{name}» " if name else ""
            log.log(f"{ip}:{port} — ВОЗМОЖНО подошёл логин «{user}» через форму "
                    f"({why})", "пароли")
            db.add_finding(
                ip, "high", "Пароль",
                f"Подошёл ваш пароль на веб-панели (форма входа) — порт {port}",
                f"Веб-панель {who}приняла вход «{user}» из вашей таблицы паролей "
                f"(форма входа: {why}). Проверьте вручную, войдя этим логином.",
                "Смените логин и пароль на этом устройстве.")
            return 1, True
        if why == "lockout":
            log.log(f"{ip}:{port} — похоже на блокировку по числу попыток, "
                    "останавливаю проверку этой панели", "пароли")
            break
        log.log(f"{ip}:{port} — логин «{user}» не подошёл ({why})", "пароли")
        time.sleep(0.8)  # gentle: avoid tripping lockouts on the user's own gear
    return 0, True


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


# ---- TP-Link encrypted login (AX / Archer "webpages" firmware) -------------
#
# These routers use neither Basic-auth nor a plain HTML form: the web UI
# encrypts the login with a published scheme (tpEncrypt.js) — RSA public keys
# fetched from the router + an AES-128-CBC session, the credentials hashed with
# MD5 and signed with RSA. We reproduce exactly that handshake so the user's own
# password (from their table) can be verified against their own router, which
# the generic form-login cannot do. Defensive, opt-in, own network.
#
# SAFETY: the router locks the admin account after a handful of wrong tries
# (it reports `attemptsAllowed`). We cap attempts hard, stop well before the
# limit, and never use more than the user's own pairs — so a scan can never
# lock the owner out of their own router. The password is never logged.

_TPLINK_MAX_TRIES = 3          # never try more pairs than this on one router
_TPLINK_KEEP_FREE = 2          # keep this many attempts in reserve for the owner


def _tplink_base(ip: str, port: int, scheme: str) -> str:
    return f"{scheme}://{ip}:{port}/cgi-bin/luci/;stok=/login"


def _tplink_post(base: str, form: str, body: dict, timeout: int = 8) -> dict:
    data = urllib.parse.urlencode(body).encode()
    req = urllib.request.Request(
        f"{base}?form={form}", data=data,
        headers={"Content-Type": "application/x-www-form-urlencoded",
                 "User-Agent": "NetAuditor/local"})
    with _PANEL_OPENER.open(req, timeout=timeout) as r:
        return json.loads(r.read(20000).decode("utf-8", "ignore"))


def _tplink_handshake(base: str):
    """Fetch the RSA keys + sequence. Returns (pwd_key, sign_key, seq) or None
    when the host is not a TP-Link encrypted-login router. Read-only — does not
    consume any login attempt."""
    try:
        k = _tplink_post(base, "keys", {"operation": "read"}, timeout=5)
        a = _tplink_post(base, "auth", {"operation": "read"}, timeout=5)
    except Exception:  # noqa: BLE001 - 404/other → not this firmware
        return None
    try:
        pwd = k["data"]["password"]
        key = a["data"]["key"]
        seq = int(a["data"]["seq"])
    except (KeyError, TypeError, ValueError):
        return None
    if isinstance(pwd, list) and isinstance(key, list) and len(pwd) == 2 and len(key) == 2:
        return (pwd[0], pwd[1]), (key[0], key[1]), seq
    return None


def _rsa_block(msg: bytes, n_hex: str, e_hex: str) -> str:
    """One RSA PKCS#1 v1.5 (type 2) block, hex output padded to the key length —
    matches encrypt.js `su.encrypt`."""
    n = int(n_hex, 16)
    e = int(e_hex, 16)
    k = (len(n_hex) + 1) // 2            # key size in bytes
    if len(msg) > k - 11:
        msg = msg[:k - 11]
    ps = bytes(secrets.choice(range(1, 256)) for _ in range(k - 3 - len(msg)))
    em = b"\x00\x02" + ps + b"\x00" + msg
    c = pow(int.from_bytes(em, "big"), e, n)
    return format(c, "x").rjust(k * 2, "0")


def _rsa_sign(s: str, n_hex: str, e_hex: str) -> str:
    """RSA-encrypt a string in 53-char chunks (tpEncrypt.js getSignature)."""
    return "".join(_rsa_block(s[o:o + 53].encode(), n_hex, e_hex)
                   for o in range(0, len(s), 53))


def _aes128(data: bytes, key: str, iv: str, decrypt: bool = False) -> bytes:
    """AES-128-CBC/PKCS7 via the system openssl (stdlib has no AES). key/iv are
    the 16-char numeric strings used as raw bytes, as CryptoJS does."""
    args = [OPENSSL, "enc", "-aes-128-cbc", "-K", key.encode().hex(),
            "-iv", iv.encode().hex(), "-a", "-A"]
    if decrypt:
        args.insert(2, "-d")
    p = subprocess.run(args, input=data, capture_output=True, timeout=8)
    return p.stdout


def _tplink_attempt(base: str, hs, user: str, pw: str):
    """One encrypted login attempt. Returns (ok, remaining, raw_errorcode)."""
    (pwd_n, pwd_e), (sgn_n, sgn_e), seq = hs
    enc_pwd = _rsa_block(pw.encode(), pwd_n, pwd_e)
    aes_key = "".join(str(secrets.randbelow(10)) for _ in range(16))
    aes_iv = "".join(str(secrets.randbelow(10)) for _ in range(16))
    data_plain = f"operation=login&password={enc_pwd}"
    enc_data = _aes128(data_plain.encode(), aes_key, aes_iv).decode().strip()
    if not enc_data:
        return False, None, "aes-error"
    h = hashlib.md5((user + pw).encode()).hexdigest()
    sign = _rsa_sign(f"k={aes_key}&i={aes_iv}&h={h}&s={seq + len(enc_data)}",
                     sgn_n, sgn_e)
    try:
        resp = _tplink_post(base, "login", {"sign": sign, "data": enc_data})
    except Exception as ex:  # noqa: BLE001
        return False, None, type(ex).__name__.lower()
    info: dict = {}
    body = resp.get("data") if isinstance(resp, dict) else None
    if body:
        try:
            dec = _aes128(body.encode(), aes_key, aes_iv, decrypt=True)
            info = json.loads(dec.decode("utf-8", "ignore") or "{}")
        except Exception:  # noqa: BLE001
            info = {}
    d = info.get("data", {}) if isinstance(info, dict) else {}
    ok = bool((isinstance(resp, dict) and resp.get("success"))
              or (isinstance(info, dict) and info.get("success"))
              or (isinstance(d, dict) and d.get("stok")))
    remaining = None
    if isinstance(d, dict) and "attemptsAllowed" in d and "failureCount" in d:
        try:
            remaining = int(d["attemptsAllowed"]) - int(d["failureCount"])
        except (TypeError, ValueError):
            remaining = None
    err = (info.get("errorcode") if isinstance(info, dict) else None) or ""
    return ok, remaining, str(err)


def _tplink_check(jid: str, ip: str, ports, pairs: list[dict]):
    """If `ip` is a TP-Link encrypted-login router, verify the user's pairs
    against it and return the number of findings; otherwise return None so the
    caller falls back to the generic Basic-auth / form logic."""
    web = [p for p in ports if p in _HTTP_PORTS or p in (80, 443)]
    if not web:
        return None
    # Prefer HTTPS (the cgi endpoint redirects http→https anyway).
    cand = ([(p, "https") for p in web if p in _HTTPS_PORTS]
            + [(p, "http") for p in web if p not in _HTTPS_PORTS])
    base = hs = None
    for port, scheme in cand:
        b = _tplink_base(ip, port, scheme)
        hs = _tplink_handshake(b)
        if hs:
            base = b
            used_port = port
            break
    if not hs:
        return None  # not this firmware
    if not OPENSSL:
        log.log(f"{ip}:{used_port} — роутер TP-Link (шифрованный вход), но нет "
                "openssl для AES → проверить не могу, пропуск", "пароли")
        return 0
    log.log(f"{ip}:{used_port} — роутер TP-Link (шифрованный вход AX/Archer), "
            f"пробую до {min(len(pairs), _TPLINK_MAX_TRIES)} пар(ы) осторожно", "пароли")
    found = 0
    for i, p in enumerate(pairs[:_TPLINK_MAX_TRIES]):
        _check_cancel()
        user = (p.get("user") or "admin").strip() or "admin"
        pw = p.get("password") or ""
        ok, remaining, err = _tplink_attempt(base, hs, user, pw)
        if ok:
            name = (p.get("name") or "").strip()
            log.log(f"{ip}:{used_port} — ПОДОШЁЛ логин «{user}» на роутере TP-Link"
                    + (f" (строка {name})" if name else ""), "пароли")
            db.add_finding(
                ip, "high", "Пароль",
                f"Подошёл ваш пароль на роутере TP-Link — порт {used_port}",
                f"Веб-панель роутера приняла вход «{user}» из вашей таблицы "
                "паролей (шифрованный вход TP-Link).",
                "Смените пароль роутера на длинный и уникальный.")
            found = 1
            break
        tail = f", осталось попыток ~{remaining}" if remaining is not None else ""
        log.log(f"{ip}:{used_port} — логин «{user}» не подошёл "
                f"({err or 'login failed'}{tail})", "пароли")
        # Stop well before the router locks the admin account.
        if remaining is not None and remaining <= _TPLINK_KEEP_FREE:
            log.log(f"{ip}:{used_port} — осталось мало попыток до блокировки "
                    f"(~{remaining}), останавливаю проверку роутера, чтобы не "
                    "заблокировать вход", "пароли")
            break
        # Re-fetch keys/seq for the next attempt (seq is single-use).
        if i + 1 < min(len(pairs), _TPLINK_MAX_TRIES):
            time.sleep(1.0)
            hs = _tplink_handshake(base) or hs
    return found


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
    _discover_all(target, jid)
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


def _http_redirects_to_https(ip: str, timeout: float = 4.0) -> bool:
    """True if the device's plain-HTTP port (80) only redirects to HTTPS, so the
    admin panel isn't actually served unencrypted (common on routers with
    «Local Management via HTTPS» on — port 80 stays open just for the redirect)."""
    try:
        c = http.client.HTTPConnection(ip, 80, timeout=timeout)
        c.request("GET", "/")
        r = c.getresponse()                       # http.client never auto-follows
        loc = (r.getheader("Location") or "").lower()
        c.close()
        return r.status in (301, 302, 303, 307, 308) and loc.startswith("https")
    except (OSError, http.client.HTTPException):
        return False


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
    db.prune_services(gw, [s["port"] for s in services])  # drop now-closed ports

    found = 0
    seen = {s["port"] for s in services}
    for port, (sev, title, detail, rec) in _ROUTER_PORT_RULES.items():
        if port in seen:
            if port == 80 and _http_redirects_to_https(gw):
                continue  # port 80 only redirects to HTTPS — panel isn't on plain HTTP
            db.add_finding(gw, sev, "Роутер", f"{title} — порт {port}", detail, rec)
            found += 1

    ports = sorted(seen)
    if NMAP and ports:
        _set(jid, step="Проверки роутера…", progress=60)
        xml = _nmap(["-sV", "--version-intensity", "2", *_SCAN_LIMITS,
                     "--script", "http-default-accounts,ssl-enum-ciphers,http-methods",
                     "-p", ",".join(str(p) for p in ports), "-oX", "-", gw])
        found += _parse_router_nse(gw, xml)

    _check_cancel()
    _set(jid, step="Проверка SNMP…", progress=78)
    found += _snmp_check(gw)
    _check_cancel()
    _set(jid, step="Аудит проброса портов (UPnP)…", progress=88)
    found += _upnp_check(gw)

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


# ---- extra targeted checks: SNMP community, TLS certs, UPnP port maps -------

def _ber(tag: int, content: bytes) -> bytes:
    return bytes([tag, len(content)]) + content  # short-form length (all < 128)


def _snmp_open(ip: str, community: str, timeout: float = 2.0) -> bool:
    """True if the host answers an SNMPv1 GET with this community string."""
    oid = bytes([0x2b, 6, 1, 2, 1, 1, 1, 0])          # 1.3.6.1.2.1.1.1.0 sysDescr
    varbind = _ber(0x30, _ber(0x06, oid) + _ber(0x05, b""))
    pdu = _ber(0xA0, _ber(0x02, b"\x01") + _ber(0x02, b"\x00")
               + _ber(0x02, b"\x00") + _ber(0x30, varbind))
    msg = _ber(0x30, _ber(0x02, b"\x00") + _ber(0x04, community.encode())
               + pdu)
    s = None
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(timeout)
        s.sendto(msg, (ip, 161))
        data, _ = s.recvfrom(2048)
        return bool(data) and data[:1] == b"\x30"       # got an SNMP response
    except (OSError, socket.timeout):
        return False
    finally:
        if s:
            s.close()


def _snmp_check(gw: str) -> int:
    """Flag default SNMP community strings on the gateway (read-only probe)."""
    weak = [c for c in ("public", "private") if _snmp_open(gw, c)]
    if not weak:
        return 0
    rw = " (включая 'private' — возможна и запись настроек!)" if "private" in weak else ""
    db.add_finding(
        gw, "high", "Роутер", "Открыт SNMP со стандартным паролем",
        f"Роутер {gw} отвечает по SNMP на заводские строки доступа: "
        f"{', '.join(weak)}{rw}. Через SNMP можно вычитать (а иногда и менять) "
        "настройки устройства по сети.",
        "Отключите SNMP, если он не нужен; иначе смените community-строки на "
        "сложные и ограничьте доступ к порту 161/UDP.")
    return 1


def _tls_cert_findings(ip: str, port: int) -> int:
    """Check an HTTPS service's certificate: expiry and self-signed, via openssl."""
    if not OPENSSL:
        return 0
    try:
        p = subprocess.run(
            [OPENSSL, "s_client", "-connect", f"{ip}:{port}", "-servername", ip],
            input="", capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return 0
    out = p.stdout or ""
    beg, end = "-----BEGIN CERTIFICATE-----", "-----END CERTIFICATE-----"
    if beg not in out or end not in out:
        return 0
    pem = out[out.index(beg):out.index(end) + len(end)] + "\n"
    try:
        x = subprocess.run(
            [OPENSSL, "x509", "-noout", "-enddate", "-issuer", "-subject"],
            input=pem, capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return 0
    info = x.stdout or ""
    not_after = issuer = subject = ""
    for ln in info.splitlines():
        if ln.startswith("notAfter="):
            not_after = ln.split("=", 1)[1].strip()
        elif ln.startswith("issuer="):
            issuer = ln.split("=", 1)[1].strip()
        elif ln.startswith("subject="):
            subject = ln.split("=", 1)[1].strip()

    added = 0
    days = _cert_days_left(not_after)
    if days is not None:
        if days < 0:
            db.add_finding(
                ip, "medium", "Уязвимость", f"Просроченный TLS-сертификат — порт {port}",
                f"Сертификат HTTPS на {ip}:{port} истёк ({not_after}). Браузеры "
                "будут ругаться, а устаревший сертификат проще подделать.",
                "Обновите/перевыпустите сертификат устройства.")
            added += 1
        elif days < 30:
            db.add_finding(
                ip, "low", "Уязвимость", f"TLS-сертификат скоро истечёт — порт {port}",
                f"Сертификат HTTPS на {ip}:{port} истекает через {days} дн. "
                f"({not_after}).",
                "Перевыпустите сертификат заранее.")
            added += 1
    if issuer and subject and issuer == subject:
        db.add_finding(
            ip, "info", "Уязвимость", f"Самоподписанный TLS-сертификат — порт {port}",
            f"HTTPS на {ip}:{port} использует самоподписанный сертификат "
            "(издатель совпадает с владельцем). Для домашних роутеров/NAS это "
            "обычное дело, но соединение невозможно проверить на подлинность.",
            "По возможности установите доверенный сертификат; на своих "
            "устройствах принимайте такой сертификат осознанно.")
        added += 1
    return added


def _cert_days_left(not_after: str) -> int | None:
    if not not_after:
        return None
    s = not_after.replace(" GMT", "").strip()
    for fmt in ("%b %d %H:%M:%S %Y", "%b  %d %H:%M:%S %Y"):
        try:
            exp = time.strptime(s, fmt)
            return int((time.mktime(exp) - time.time()) // 86400)
        except ValueError:
            continue
    return None


def _between(s: str, a: str, b: str) -> str:
    i = s.find(a)
    if i < 0:
        return ""
    i += len(a)
    j = s.find(b, i)
    return s[i:j] if j >= 0 else ""


def _xml_val(text: str, tag: str) -> str:
    return _between(text, f"<{tag}>", f"</{tag}>").strip()


def _ssdp_igd(gw: str) -> str | None:
    """Discover the router's UPnP IGD; return its description URL (LOCATION)."""
    msg = ("M-SEARCH * HTTP/1.1\r\nHOST:239.255.255.250:1900\r\n"
           "MAN:\"ssdp:discover\"\r\nMX:2\r\n"
           "ST:urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n")
    s = None
    found = []
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.settimeout(3.0)
        s.sendto(msg.encode(), ("239.255.255.250", 1900))
        deadline = time.time() + 3.5
        while time.time() < deadline:
            try:
                data, addr = s.recvfrom(2048)
            except socket.timeout:
                break
            for ln in data.decode("latin-1").splitlines():
                if ln.lower().startswith("location:"):
                    url = ln.split(":", 1)[1].strip()
                    found.append((addr[0], url))
    except OSError:
        return None
    finally:
        if s:
            s.close()
    for host, url in found:               # prefer the gateway's own IGD
        if host == gw:
            return url
    return found[0][1] if found else None


def _upnp_wan_service(loc: str):
    """From the IGD description, return (serviceType, absolute controlURL)."""
    try:
        with urllib.request.urlopen(loc, timeout=6) as r:
            xml = r.read().decode("utf-8", "replace")
    except (urllib.error.URLError, OSError, ValueError):
        return None, None
    try:
        root = ET.fromstring(xml)
    except ET.ParseError:
        return None, None
    for svc in root.iter():
        if svc.tag.split("}")[-1] != "service":
            continue
        st = ctrl = ""
        for ch in svc:
            name = ch.tag.split("}")[-1]
            if name == "serviceType":
                st = (ch.text or "").strip()
            elif name == "controlURL":
                ctrl = (ch.text or "").strip()
        if "WANIPConnection" in st or "WANPPPConnection" in st:
            return st, urllib.parse.urljoin(loc, ctrl)
    return None, None


def _upnp_get_mapping(svc_type: str, ctrl: str, index: int):
    """Fetch one UPnP port-mapping by index, or None past the end / on error."""
    body = (
        '<?xml version="1.0"?>'
        '<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
        's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>'
        f'<u:GetGenericPortMappingEntry xmlns:u="{svc_type}">'
        f'<NewPortMappingIndex>{index}</NewPortMappingIndex>'
        '</u:GetGenericPortMappingEntry></s:Body></s:Envelope>')
    req = urllib.request.Request(
        ctrl, data=body.encode("utf-8"), method="POST",
        headers={"Content-Type": 'text/xml; charset="utf-8"',
                 "SOAPAction": f'"{svc_type}#GetGenericPortMappingEntry"'})
    try:
        with urllib.request.urlopen(req, timeout=6) as r:
            text = r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError:
        return None          # SpecifiedArrayIndexInvalid → past the last entry
    except (urllib.error.URLError, OSError, ValueError):
        return None
    return {
        "ext": _xml_val(text, "NewExternalPort"),
        "proto": _xml_val(text, "NewProtocol"),
        "client": _xml_val(text, "NewInternalClient"),
        "iport": _xml_val(text, "NewInternalPort"),
        "desc": _xml_val(text, "NewPortMappingDescription"),
    }


def _upnp_check(gw: str) -> int:
    """List ports the router forwards to the internet via UPnP — real WAN exposure."""
    loc = _ssdp_igd(gw)
    if not loc:
        return 0
    svc_type, ctrl = _upnp_wan_service(loc)
    if not ctrl:
        return 0
    maps = []
    for i in range(0, 60):
        entry = _upnp_get_mapping(svc_type, ctrl, i)
        if entry is None:
            break
        if entry.get("ext"):
            maps.append(entry)
    if not maps:
        db.add_finding(
            gw, "low", "Роутер", "UPnP включён (проброшенных портов нет)",
            f"Роутер {gw} разрешает устройствам открывать порты наружу через "
            "UPnP, но сейчас проброшенных портов нет. UPnP опасен тем, что любая "
            "программа может молча открыть порт в интернет.",
            "Отключите UPnP на роутере, если он не нужен.")
        return 1
    lines = []
    for m in maps[:20]:
        lines.append(f"{m['proto']} :{m['ext']} → {m['client']}:{m['iport']}"
                     + (f" ({m['desc']})" if m['desc'] else ""))
    db.add_finding(
        gw, "high", "Роутер", f"Порты открыты наружу через UPnP: {len(maps)}",
        f"Роутер {gw} пробрасывает из интернета внутрь сети: " + "; ".join(lines)
        + ". Каждый такой порт — вход в вашу сеть снаружи, часто открытый "
        "устройством автоматически без вашего ведома.",
        "Проверьте каждый проброс: ненужные удалите на роутере; если не "
        "пользуетесь пробросом портов — отключите UPnP полностью.")
    return 1


# ---- risk review (rules over discovered services) --------------------------

_RISK_RULES = {
    "telnet": ("high", "Открыт Telnet",
               "Telnet передаёт пароли в открытом виде.",
               "Отключите Telnet, используйте SSH."),
    "ftp": ("medium", "Открыт FTP",
            "Классический FTP передаёт данные без шифрования.",
            "Используйте SFTP/FTPS или отключите, если не нужен."),
    "microsoft-ds": ("medium", "Открыт SMB",
                     "Файловый доступ SMB доступен по сети. Для NAS/общих папок в "
                     "локальной сети это ожидаемо; опасно, если порт виден из "
                     "интернета или включён старый SMBv1.",
                     "Не пробрасывайте порт 445 на роутере (доступ только из "
                     "локальной сети) и используйте SMBv2/3. Если на устройстве уже "
                     "выключен SMBv1 — дополнительно делать ничего не нужно."),
    "netbios-ssn": ("low", "Открыт NetBIOS",
                    "Устаревший протокол (SMB поверх NetBIOS и разрешение имён).",
                    "Можно отключить: сетевые диски Windows работают через SMB "
                    "(порт 445), NetBIOS (порт 139) им не нужен — доступ к папкам "
                    "не потеряется. Отключайте, если нет старых устройств."),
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
# Well-known ports mapped by NUMBER, not by nmap's service name — the name is an
# unreliable signal of SMB vs NetBIOS. On a NAS, nmap -sV reports the Samba service
# on port 445 with the service NAME "netbios-ssn", which otherwise made 445 show as
# "Открыт NetBIOS" with dangerous "можно отключить" advice — disabling 445 kills
# SMB. Port wins over name for these.
_RISK_PORTS = {3389: "ms-wbt-server", 445: "microsoft-ds", 139: "netbios-ssn"}


def _risk_review() -> None:
    db.clear_findings()
    for s in db.list_services():
        name = (s.get("name") or "").lower()
        key = _RISK_PORTS.get(s.get("port")) or (name if name in _RISK_RULES else None)
        if key and key in _RISK_RULES:
            sev, title, detail, rec = _RISK_RULES[key]
            db.add_finding(s["ip"], sev, "Опасный сервис",
                           f"{title} — порт {s['port']}", detail, rec)


# ---- open network shares (anonymous SMB) -----------------------------------
# "Port 445 open" is not the same as "data exposed". A share that a null/guest
# session can READ (or worse, WRITE) means anyone on the LAN can download —
# or modify/delete — your files. Very common on home NAS/PC with default
# sharing. We enumerate anonymous access with nmap (already present), read-only,
# own network. Administrative shares (IPC$/ADMIN$/*$) are skipped — they are
# normal and not a user-data leak.

def _smb_hosts() -> list[str]:
    """IPs known to have SMB (445) or NetBIOS (139) open, from the saved scan."""
    ips = set()
    for s in db.list_services():
        if s.get("port") in (445, 139):
            ips.add(s["ip"])
    return sorted(ips)


def _parse_smb_shares(xml_text: str) -> list[tuple[str, str, str]]:
    """-> (ip, share, access) for anonymously reachable, non-admin shares.
    access is 'READ' or 'READ/WRITE'."""
    if not xml_text.strip():
        return []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return []
    out: list[tuple[str, str, str]] = []
    for host in root.findall("host"):
        # a LAN host lists both ipv4 and mac addresses in unspecified order
        ip = next((a.get("addr") for a in host.findall("address")
                   if a.get("addrtype") == "ipv4"), None)
        if not ip:
            continue
        ports = host.find("ports")
        if ports is None:
            continue
        for p in ports.findall("port"):
            for sc in p.findall("script"):
                if sc.get("id") != "smb-enum-shares":
                    continue
                txt = sc.get("output", "") or ""
                share = None
                for raw in txt.splitlines():
                    s = raw.strip()
                    if s.startswith("\\\\") and s.endswith(":"):
                        share = s[:-1].rstrip("\\").split("\\")[-1]
                    elif share and s.lower().startswith("anonymous access:"):
                        val = s.split(":", 1)[1].strip().upper()
                        if share.endswith("$") or share.upper() in (
                                "IPC$", "ADMIN$", "PRINT$"):
                            share = None
                            continue
                        if "READ/WRITE" in val:
                            out.append((ip, share, "READ/WRITE"))
                        elif "READ" in val:
                            out.append((ip, share, "READ"))
                        share = None
    return out


# ---- network printers ------------------------------------------------------
# Office printers often expose raw printing (9100), LPD (515) and IPP (631) with
# no authentication, so anyone on the LAN can print, and on many models read or
# alter stored jobs and settings. We only read the saved port list from a prior
# network scan — no extra probing — and flag the exposed print services.

_PRINT_PORTS = {9100: "raw", 515: "lpd", 631: "ipp"}


def _printers_scan(jid: str, target: str | None = None) -> int:
    db.clear_findings("Принтеры")
    hosts = {h["ip"]: h for h in db.list_hosts()}
    ports_by_ip: dict[str, set] = {}
    for s in db.list_services():
        ports_by_ip.setdefault(s["ip"], set()).add(s["port"])
    cands = [ip for ip, h in hosts.items()
             if (ports_by_ip.get(ip, set()) & set(_PRINT_PORTS))
             or h.get("dtype") == "printer"]
    if target:
        cands = [ip for ip in cands if ip == target]
    if not cands:
        db.add_finding(
            None, "info", "Принтеры", "Принтеров не найдено",
            "В сохранённом списке нет устройств с портами печати (9100/515/631). "
            "Возможно, сеть ещё не просканирована.",
            "Запустите «Сканировать сеть» или «Полное сканирование», затем "
            "повторите проверку.")
        _set(jid, summary="Принтеров не найдено")
        return 1

    issues = 0
    for i, ip in enumerate(cands):
        _check_cancel()
        h = hosts.get(ip, {})
        name = h.get("name") or h.get("hostname") or h.get("vendor") or ip
        ports = ports_by_ip.get(ip, set())
        _set(jid, step=f"Принтеры: {ip}…",
             progress=15 + int(75 * i / max(1, len(cands))))
        if 9100 in ports:
            db.add_finding(
                ip, "medium", "Принтеры",
                "Открытая печать без пароля (RAW/JetDirect) — порт 9100",
                f"{name}: принтер принимает задания на порт 9100 без пароля — "
                "любой в сети может печатать, а на многих моделях читать или "
                "менять сохранённые задания и настройки.",
                "Ограничьте доступ к порту 9100 (брандмауэр/ACL) или включите "
                "защищённую печать на принтере.")
            issues += 1
        if 515 in ports:
            db.add_finding(
                ip, "low", "Принтеры", "Устаревший протокол печати LPD — порт 515",
                f"{name}: открыт старый протокол печати LPD (515), обычно без "
                "аутентификации.",
                "Отключите LPD, если не используется.")
            issues += 1
        if 631 in ports:
            db.add_finding(
                ip, "low", "Принтеры", "IPP открыт — порт 631",
                f"{name}: доступна печать по IPP (631). Проверьте, что печать и "
                "веб-администрирование CUPS/принтера закрыты паролем.",
                "Включите аутентификацию IPP или ограничьте доступ к порту 631.")
            issues += 1
        if h.get("dtype") == "printer" and ({80, 443} & ports) and not (9100 in ports):
            db.add_finding(
                ip, "low", "Принтеры", "Веб-панель принтера доступна",
                f"{name}: открыта веб-панель управления принтером.",
                "Убедитесь, что вход в панель защищён паролем.")
            issues += 1

    if issues == 0:
        db.add_finding(
            None, "info", "Принтеры", "Проблем с принтерами не найдено",
            f"Проверено принтеров: {len(cands)}. Открытых служб печати без "
            "пароля не обнаружено.",
            "Хорошо. Держите печать и веб-панель под паролем.")
    _set(jid, summary=(f"Принтеры: проблем {issues}" if issues
                       else "Принтеры: проблем не найдено"))
    return max(issues, 1)


def _shares_scan(jid: str, target: str | None = None) -> int:
    db.clear_findings("Папки")
    log.log("Проверка сетевых папок: анонимный доступ к SMB (пассивно)", "shares")
    if not NMAP:
        db.add_finding(
            None, "info", "Папки", "Проверка недоступна",
            "На приборе не найден nmap, поэтому проверить доступ к сетевым "
            "папкам нельзя.",
            "Установите nmap (sudo apt install nmap).")
        return 1
    hosts = [target] if target else _smb_hosts()
    if not hosts:
        db.add_finding(
            None, "info", "Папки", "Устройств с общим доступом не найдено",
            "В сохранённом списке нет устройств с открытым SMB (порт 445 или "
            "139). Возможно, сеть ещё не просканирована.",
            "Запустите «Сканировать сеть», затем повторите проверку папок.")
        _set(jid, summary="Сетевых папок с доступом не найдено")
        return 1

    n = 0
    total = 0
    for i, ip in enumerate(hosts):
        _check_cancel()
        _set(jid, step=f"Проверка папок {ip}…",
             progress=15 + int(75 * i / max(1, len(hosts))))
        xml = _nmap(["-p", "445", *_SCAN_LIMITS, "--script", "smb-enum-shares",
                     "-oX", "-", ip])
        for sip, name, access in _parse_smb_shares(xml):
            total += 1
            if access == "READ/WRITE":
                db.add_finding(
                    sip, "high", "Папки", f"Папка «{name}» открыта на запись всем",
                    f"Сетевая папка \\\\{sip}\\{name} доступна без пароля на "
                    "чтение И запись — любой в вашей сети может скачать, изменить "
                    "или удалить файлы в ней.",
                    "Закройте анонимный доступ: включите вход по паролю для этой "
                    "папки или уберите её из общего доступа.")
            else:
                db.add_finding(
                    sip, "medium", "Папки", f"Папка «{name}» открыта на чтение всем",
                    f"Сетевая папка \\\\{sip}\\{name} доступна без пароля на "
                    "чтение — любой в вашей сети может скачать её содержимое.",
                    "Включите вход по паролю для этой папки или ограничьте доступ "
                    "конкретным пользователям.")
            n += 1

    if total == 0:
        db.add_finding(
            None, "info", "Папки", "Открытых сетевых папок не найдено",
            f"Проверено устройств с общим доступом: {len(hosts)}. Папок, "
            "доступных без пароля, не обнаружено.",
            "Хорошо. Держите общий доступ под паролем.")
        n += 1

    _set(jid, summary=(f"Открытых папок без пароля: {total}" if total
                       else "Открытых папок не найдено"))
    return n


# ---- open cameras / unauthenticated video streams --------------------------
# A camera whose RTSP stream or snapshot is reachable with NO password means
# anyone on the network can watch your home. We flag RTSP (554/8554) and common
# HTTP snapshot endpoints that answer without authentication. We send only a
# read request (DESCRIBE / GET) and NEVER try any credentials — if the device
# asks for a password (401) that's the good case. Own network only.

_RTSP_PORTS = (554, 8554)
_RTSP_PATHS = ["/", "/live", "/live.sdp", "/stream1", "/h264", "/video",
               "/11", "/cam/realmonitor?channel=1&subtype=0",
               "/Streaming/Channels/101", "/onvif1", "/ch0_0.h264"]
_SNAP_PORTS = (80, 81, 8080, 8081, 8000)
_SNAP_PATHS = ["/snapshot.jpg", "/snapshot.cgi", "/image/jpeg.cgi",
               "/videostream.cgi", "/axis-cgi/jpg/image.cgi",
               "/cgi-bin/snapshot.cgi", "/onvif-http/snapshot", "/tmpfs/auto.jpg"]


def _rtsp_describe(ip: str, port: int, path: str) -> str | None:
    """Send one RTSP DESCRIBE, return the status line (e.g. 'RTSP/1.0 200 OK')
    or None if the socket failed."""
    url = f"rtsp://{ip}:{port}{path}"
    req = (f"DESCRIBE {url} RTSP/1.0\r\nCSeq: 2\r\n"
           "User-Agent: NetAuditor\r\nAccept: application/sdp\r\n\r\n")
    try:
        with socket.create_connection((ip, port), timeout=4) as sk:
            sk.sendall(req.encode("ascii", "ignore"))
            data = sk.recv(1024).decode("latin-1", "replace")
    except OSError:
        return None
    return data.split("\r\n", 1)[0] if data else None


def _rtsp_open_path(ip: str, port: int) -> str | None:
    """Return a path whose stream is served WITHOUT auth, '__auth__' if the
    camera requires a password, or None if no open stream was found."""
    saw_auth = False
    for path in _RTSP_PATHS:
        _check_cancel()
        line = _rtsp_describe(ip, port, path)
        if not line or "RTSP/" not in line:
            continue
        code = line.split()[1] if len(line.split()) > 1 else ""
        if code == "200":
            return path
        if code in ("401", "403"):
            saw_auth = True
    return "__auth__" if saw_auth else None


def _http_snapshot_open(ip: str, port: int) -> str | None:
    """Return a path serving an image WITHOUT auth, '__auth__' if protected,
    or None."""
    saw_auth = False
    scheme = "http"
    for path in _SNAP_PATHS:
        _check_cancel()
        url = f"{scheme}://{ip}:{port}{path}"
        req = urllib.request.Request(url, headers={"User-Agent": "NetAuditor"})
        try:
            with urllib.request.urlopen(req, timeout=4) as r:
                ct = (r.headers.get("Content-Type") or "").lower()
                blob = r.read(4)
                if "image" in ct or "multipart" in ct or blob[:3] == b"\xff\xd8\xff":
                    return path
        except urllib.error.HTTPError as e:
            if e.code in (401, 403):
                saw_auth = True
        except (urllib.error.URLError, OSError, ValueError):
            pass
    return "__auth__" if saw_auth else None


def _camera_targets() -> list[dict]:
    """Hosts worth probing: classified cameras, plus anything with an RTSP port
    open. Returns [{ip, ports:set}]."""
    svc_by_ip: dict[str, set] = {}
    for s in db.list_services():
        svc_by_ip.setdefault(s["ip"], set()).add(s.get("port"))
    out = []
    for h in db.list_hosts():
        ip = h["ip"]
        ports = svc_by_ip.get(ip, set())
        is_cam = (h.get("dtype") == "camera")
        has_rtsp = bool(ports & set(_RTSP_PORTS))
        if is_cam or has_rtsp:
            out.append({"ip": ip, "ports": ports, "cam": is_cam})
    return out


def _cameras_scan(jid: str, target: str | None = None) -> int:
    db.clear_findings("Камеры")
    log.log("Проверка камер: доступ к RTSP/снимкам без пароля", "cameras")
    targets = ([{"ip": target, "ports": set(_RTSP_PORTS) | set(_SNAP_PORTS),
                 "cam": True}] if target else _camera_targets())
    if not targets:
        db.add_finding(
            None, "info", "Камеры", "Камеры в сети не найдены",
            "Среди известных устройств нет камер и открытых RTSP-портов (554). "
            "Возможно, сеть ещё не просканирована или камер нет.",
            "Запустите «Сканировать сеть», затем повторите проверку.")
        _set(jid, summary="Камеры не найдены")
        return 1

    n = 0
    open_cnt = 0
    for i, t in enumerate(targets):
        ip = t["ip"]
        _check_cancel()
        _set(jid, step=f"Проверка камеры {ip}…",
             progress=10 + int(80 * i / max(1, len(targets))))
        ports = t["ports"] or set()
        rtsp_ports = (ports & set(_RTSP_PORTS)) or ({554} if t["cam"] else set())
        snap_ports = (ports & set(_SNAP_PORTS)) or ({80} if t["cam"] else set())

        open_here = False
        protected = False
        for port in sorted(rtsp_ports):
            res = _rtsp_open_path(ip, port)
            if res and res != "__auth__":
                open_cnt += 1
                open_here = True
                db.add_finding(
                    ip, "high", "Камеры", "Видеопоток камеры открыт без пароля",
                    f"RTSP-поток rtsp://{ip}:{port}{res} отдаётся без пароля — "
                    "любой в вашей сети может смотреть камеру в реальном времени.",
                    "Включите на камере обязательную авторизацию (логин и "
                    "пароль) для RTSP и смените пароль по умолчанию.")
                n += 1
            elif res == "__auth__":
                protected = True

        for port in sorted(snap_ports):
            res = _http_snapshot_open(ip, port)
            if res and res != "__auth__":
                open_cnt += 1
                open_here = True
                db.add_finding(
                    ip, "high", "Камеры", "Снимок с камеры доступен без пароля",
                    f"Кадр с камеры по адресу http://{ip}:{port}{res} отдаётся "
                    "без пароля — изображение с камеры видно любому в сети.",
                    "Включите на камере обязательную авторизацию для веб-доступа "
                    "и смените пароль по умолчанию.")
                n += 1
            elif res == "__auth__":
                protected = True

        if not open_here and protected:
            db.add_finding(
                ip, "info", "Камеры", "Камера защищена паролем",
                f"Камера {ip} запрашивает пароль для доступа к видео — это верно.",
                "Убедитесь, что пароль не заводской.")
            n += 1

    if open_cnt == 0 and n == 0:
        db.add_finding(
            None, "info", "Камеры", "Открытых камер не найдено",
            f"Проверено устройств: {len(targets)}. Потоков и снимков, доступных "
            "без пароля, не обнаружено.",
            "Хорошо. Держите на камерах обязательную авторизацию.")
        n += 1

    _set(jid, summary=(f"Открытых камер: {open_cnt}" if open_cnt
                       else "Открытых камер не найдено"))
    return n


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


# ---- deauth protection (PMF/WPA3 posture + passive deauth detector) --------
#
# Defensive only. Two parts:
#   1) PMF/WPA3 posture — does the network protect its management frames?
#      WPA3 (SAE) and 802.11w (PMF-required) make deauth/disassoc attacks fail.
#      WPA2 without PMF is wide open to them. This shows the client *why* WPA3
#      matters, as a result of analysis — not by performing the attack.
#   2) Passive deauth detector — LISTEN for deauth/disassoc frames in the air
#      (receive only, never transmit) and warn if a burst is seen, which host
#      firewalls / antivirus cannot see (it is L2 Wi-Fi, below the OS). Needs a
#      monitor-mode Wi-Fi adapter; the Pi's onboard radio supports neither
#      monitor mode nor being freed from the appliance's own uplink, so on such
#      hardware this part reports honestly that it needs a USB monitor adapter.


def _wifi_iface() -> str:
    for line in _iw(["dev"]).splitlines():
        s = line.strip()
        if s.startswith("Interface "):
            return s.split()[1]
    return "wlan0"


def _iw(args: list[str], timeout: int = 25) -> str:
    if not IW:
        return ""
    try:
        p = subprocess.run([IW, *args], capture_output=True, text=True,
                           timeout=timeout)
        return p.stdout or ""
    except (OSError, subprocess.SubprocessError):
        return ""


def _current_ap(iface: str):
    """(bssid, ssid) of the AP we're associated with, or (None, None)."""
    bssid = ssid = None
    for raw in _iw(["dev", iface, "link"]).splitlines():
        s = raw.strip()
        if s.lower().startswith("connected to"):
            bssid = s.split()[2].lower()
        elif s.startswith("SSID:"):
            ssid = s.split(":", 1)[1].strip()
    return bssid, ssid


def _ap_rsn(iface: str, bssid: str | None) -> dict:
    """Read RSN posture (SAE / PMF) of the associated AP from the cached scan.

    `scan dump` returns NetworkManager's last scan — no new scan, so it never
    fights NM for the radio."""
    info = {"sae": False, "mfp_capable": False, "mfp_required": False,
            "found": False}
    target = bssid.lower() if bssid else None
    want = False
    for raw in _iw(["dev", iface, "scan", "dump"]).splitlines():
        if raw.startswith("BSS "):
            b = raw[4:].split("(")[0].strip().lower()
            assoc = "associated" in raw.lower()
            want = (b == target) if target else assoc
            continue
        if not want:
            continue
        line = raw.strip()
        if "Authentication suites:" in line:
            info["found"] = True
            if "SAE" in line:
                info["sae"] = True
        if "MFP-capable" in line:
            info["found"] = True
            info["mfp_capable"] = True
        if "MFP-required" in line:
            info["found"] = True
            info["mfp_required"] = True
    return info


def _conn_security(iface: str) -> dict:
    """Active connection's key-mgmt + PMF setting via nmcli."""
    out = {"keymgmt": "", "pmf": None, "name": ""}
    if not NMCLI:
        return out
    try:
        act = subprocess.run(
            [NMCLI, "-t", "-f", "NAME,DEVICE,TYPE", "connection", "show", "--active"],
            capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        return out
    name = ""
    for line in act.splitlines():
        f = _split_nmcli(line)
        if len(f) >= 3 and f[1] == iface and f[2] == "802-11-wireless":
            name = f[0]
            break
    if not name:
        return out
    out["name"] = name
    try:
        det = subprocess.run(
            [NMCLI, "-t", "-f",
             "802-11-wireless-security.key-mgmt,802-11-wireless-security.pmf",
             "connection", "show", name],
            capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        return out
    for line in det.splitlines():
        if line.startswith("802-11-wireless-security.key-mgmt:"):
            out["keymgmt"] = line.split(":", 1)[1].strip()
        elif line.startswith("802-11-wireless-security.pmf:"):
            v = line.split(":", 1)[1].strip()
            try:
                out["pmf"] = int(v.split()[0])
            except (ValueError, IndexError):
                out["pmf"] = None
    return out


# ---- WPS on Wi-Fi ----------------------------------------------------------
# WPS (Wi-Fi Protected Setup) with a PIN method is one of the oldest reliable
# ways to break into WPA2: the 8-digit PIN is brute-forced in hours regardless
# of how strong the Wi-Fi password is. We only READ beacons from the cached
# NetworkManager scan (no new scan fighting the radio, no transmission) and
# parse the WPS information element. Passive and own-network only.

# PIN-based config methods (brute-forceable): Label | Display | Keypad.
# PushButton (0x0080) is interactive and far less risky.
_WPS_PIN_METHODS = 0x0004 | 0x0008 | 0x0100


def _parse_wps_scan(dump: str) -> list[dict]:
    """One entry per BSS from `iw scan dump`: bssid, ssid, wps(bool),
    configured(bool|None), methods(int|None), associated(bool)."""
    out: list[dict] = []
    cur: dict | None = None
    in_wps = False
    for raw in dump.splitlines():
        if raw.startswith("BSS "):
            if cur:
                out.append(cur)
            b = raw[4:].split("(")[0].strip().lower()
            cur = {"bssid": b, "ssid": "", "wps": False, "configured": None,
                   "methods": None, "associated": "associated" in raw.lower()}
            in_wps = False
            continue
        if cur is None:
            continue
        s = raw.strip()
        if s.startswith("SSID:"):
            cur["ssid"] = s.split(":", 1)[1].strip()
        elif "WPS:" in raw:
            cur["wps"] = True
            in_wps = True
        elif in_wps and "Wi-Fi Protected Setup State:" in s:
            cur["configured"] = "Configured" in s
        elif in_wps and "Config methods:" in s:
            try:
                cur["methods"] = int(s.split(":", 1)[1].strip().split()[0], 16)
            except (ValueError, IndexError):
                pass
        elif in_wps and s and not s.startswith("*"):
            in_wps = False  # left the WPS information element
    if cur:
        out.append(cur)
    return out


def _wps_scan(jid: str, target: str | None = None) -> int:
    db.clear_findings("WPS")
    log.log("Проверка WPS: читаю WPS-признак из эфира (пассивно)", "wps")
    if not IW:
        db.add_finding(
            None, "info", "WPS", "Проверка WPS недоступна",
            "На приборе не найдена утилита iw, поэтому прочитать признак WPS из "
            "эфира нельзя.",
            "Установите пакет iw (sudo apt install iw).")
        return 1
    iface = _wifi_iface()
    _set(jid, step="Обновляю список сетей…", progress=25)
    if NMCLI:
        try:
            subprocess.run([NMCLI, "dev", "wifi", "rescan"],
                           capture_output=True, timeout=30)
            time.sleep(1.5)
        except (OSError, subprocess.SubprocessError):
            pass
    _check_cancel()
    _set(jid, step="Читаю эфир…", progress=55)
    bssid, ssid = _current_ap(iface)
    entries = _parse_wps_scan(_iw(["dev", iface, "scan", "dump"]))
    _set(jid, step="Анализ WPS…", progress=85)

    def is_ours(e: dict) -> bool:
        return (bool(ssid) and e["ssid"] == ssid) or \
               (bool(bssid) and e["bssid"] == bssid) or e["associated"]

    ours = [e for e in entries if is_ours(e)]
    our_wps = [e for e in ours if e["wps"]]
    n = 0

    if not ours:
        db.add_finding(
            None, "info", "WPS", "Не удалось определить вашу сеть",
            "Прибор не связан с Wi-Fi или сеть не попала в последний скан эфира, "
            "поэтому проверить WPS именно вашей сети не удалось.",
            "Запустите проверку, когда прибор подключён к вашему Wi-Fi.")
        n += 1
    elif our_wps:
        pin = any((e["methods"] or 0) & _WPS_PIN_METHODS for e in our_wps)
        name = ssid or (our_wps[0]["ssid"] or "ваша сеть")
        if pin:
            db.add_finding(
                None, "high", "WPS", "WPS с PIN включён на вашей сети",
                f"На сети «{name}» включён WPS с PIN-методом. 8-значный PIN "
                "подбирается за несколько часов, и тогда пароль Wi-Fi "
                "становится известен независимо от его сложности.",
                "Отключите WPS в настройках роутера (раздел Wi-Fi / WPS). Если "
                "нужен быстрый коннект — оставьте только кнопку WPS (PBC), но "
                "лучше выключить полностью.")
        else:
            db.add_finding(
                None, "medium", "WPS", "WPS включён на вашей сети",
                f"На сети «{name}» включён WPS (режим кнопки). Это слабее, чем "
                "PIN, но всё равно расширяет поверхность атаки.",
                "Если постоянно не пользуетесь кнопкой подключения — отключите "
                "WPS в настройках роутера.")
        n += 1
    else:
        db.add_finding(
            None, "info", "WPS", "WPS выключен на вашей сети — хорошо",
            f"На сети «{ssid or 'вашей'}» WPS не обнаружен в эфире. Это верная "
            "настройка: исключён подбор WPS-PIN.",
            "Оставьте WPS выключенным.")
        n += 1

    neigh = [e for e in entries if e["wps"] and not is_ours(e)]
    if neigh:
        db.add_finding(
            None, "info", "WPS", f"WPS включён у соседних сетей: {len(neigh)}",
            "Рядом видно сети с включённым WPS. Это не ваша проблема, но полезно "
            "знать, что соседние точки уязвимы к подбору WPS-PIN.",
            "На всякий случай убедитесь, что к вашим устройствам нет доступа из "
            "этих сетей.")
        n += 1

    _set(jid, summary=("WPS: включён на вашей сети" if our_wps
                       else "WPS: на вашей сети выключен"))
    return n


def _deauth_scan(jid: str, target: str | None = None) -> int:
    db.clear_findings("Deauth")
    log.log("Проверка защиты от deauth: смотрю PMF/WPA3 и слушаю эфир", "deauth")
    _set(jid, step="Проверка защиты Wi-Fi (PMF/WPA3)…", progress=25)
    n = _pmf_check(jid)
    _set(jid, step="Поиск монитор-адаптера…", progress=70)
    n += _deauth_listen(jid)
    _set(jid, progress=97)
    return n


def _pmf_check(jid: str) -> int:
    if not IW:
        db.add_finding(None, "info", "Deauth", "Проверка PMF недоступна",
                       "На приборе нет утилиты «iw» для чтения параметров Wi-Fi.",
                       "Установите пакет iw: sudo apt install iw.")
        return 1
    iface = _wifi_iface()
    bssid, ssid = _current_ap(iface)
    if not ssid:
        db.add_finding(None, "info", "Deauth", "Прибор не подключён к Wi-Fi",
                       "Не удалось определить активную Wi-Fi сеть (возможно, "
                       "прибор подключён по кабелю) — проверить защиту эфира нельзя.",
                       "Подключите прибор к проверяемой сети по Wi-Fi.")
        return 1
    rsn = _ap_rsn(iface, bssid)
    sec = _conn_security(iface)
    km = (sec.get("keymgmt") or "").lower()
    pmf = sec.get("pmf")
    label = f"«{ssid}»"
    # Explain what deauth is, once, in the detail text.
    about = ("Deauth-атака рассылает поддельные кадры «отключения», выбивая "
             "устройства из Wi-Fi. Защита кадров управления (PMF/802.11w, "
             "обязательная в WPA3) делает такие кадры недействительными.")

    protected = (km == "sae") or (pmf == 3) or rsn.get("mfp_required")
    log.log(f"{ssid}: авторизация роутера={'SAE+PSK' if rsn.get('sae') else 'PSK'}, "
            f"MFP={'required' if rsn.get('mfp_required') else ('capable' if rsn.get('mfp_capable') else 'нет')}, "
            f"подключение прибора={km or '?'}, pmf={pmf}", "deauth")

    if protected:
        db.add_finding(
            None, "info", "Deauth", "Сеть защищена от deauth (PMF/WPA3)",
            f"Сеть {label}: подключение использует "
            + ("WPA3 (SAE)" if km == "sae" else "обязательную защиту кадров (PMF)")
            + f". {about} Здесь она включена — deauth не сработает.",
            "Действий не требуется. Держите режим WPA3 / обязательный PMF.")
        return 1
    if rsn.get("sae") or rsn.get("mfp_capable"):
        db.add_finding(
            None, "medium", "Deauth",
            "Сеть уязвима к deauth, хотя роутер умеет WPA3/PMF",
            f"Сеть {label}: роутер поддерживает WPA3/защиту кадров "
            f"(MFP-capable), но текущее подключение идёт по WPA2-PSK без "
            f"обязательного PMF (key-mgmt={km or '?'}). {about} Сейчас устройства "
            "можно выбить из сети.",
            "Включите на роутере режим «WPA3» или «WPA2/WPA3» с обязательным PMF "
            "(802.11w = required); на приборе и клиентах подключайтесь по WPA3.")
        return 1
    db.add_finding(
        None, "high", "Deauth", "Сеть уязвима к deauth (нет WPA3/PMF)",
        f"Сеть {label}: ни WPA3 (SAE), ни защиты кадров управления (PMF) не "
        f"обнаружено. {about} Любой в радиусе действия может принудительно "
        "отключать ваши устройства от Wi-Fi.",
        "Переключите роутер на WPA3 (или WPA2 с обязательным PMF/802.11w), если "
        "оборудование поддерживает.")
    return 1


def _monitor_iface(uplink: str):
    """Find a Wi-Fi interface usable for passive sniffing: not the appliance's
    own uplink, and either already in monitor mode or monitor-capable. Returns
    (iface, already_monitor) or (None, False). On the Pi's onboard-only radio
    this is always None, so the detector degrades gracefully."""
    ifaces = []
    cur = None
    for raw in _iw(["dev"]).splitlines():
        s = raw.strip()
        if s.startswith("Interface "):
            cur = {"name": s.split()[1], "type": "", "phy": ""}
            ifaces.append(cur)
        elif cur is not None and s.startswith("type "):
            cur["type"] = s.split(None, 1)[1].strip()
        elif cur is not None and s.startswith("wiphy "):
            cur["phy"] = "phy" + s.split()[1]
    for it in ifaces:
        if it["name"] == uplink:
            continue
        if it["type"] == "monitor":
            return it["name"], True
        modes = _iw(["phy", it["phy"], "info"]) if it["phy"] else ""
        if "* monitor" in modes:
            return it["name"], False
    return None, False


def _deauth_listen(jid: str) -> int:
    """Passively count deauth/disassoc frames on a monitor-capable adapter.

    Receive-only: never transmits. Needs a monitor-mode Wi-Fi adapter separate
    from the uplink; if none, reports that honestly."""
    uplink = _wifi_iface()
    iface, ready = _monitor_iface(uplink)
    if not iface or not TCPDUMP:
        why = []
        if not iface:
            why.append("нет Wi-Fi адаптера с режимом мониторинга (встроенный "
                       "радиомодуль его не поддерживает и занят связью прибора)")
        if not TCPDUMP:
            why.append("не установлен tcpdump для перехвата")
        log.log("Живой перехват deauth недоступен: " + "; ".join(why), "deauth")
        db.add_finding(
            None, "info", "Deauth", "Живой перехват deauth-атак недоступен",
            "Пассивное прослушивание эфира требует отдельного USB Wi-Fi адаптера "
            "с режимом мониторинга: " + "; ".join(why) + ". Проверка PMF/WPA3 "
            "выше уже показывает, уязвима ли сеть к deauth.",
            "Чтобы ловить сами атаки в реальном времени, подключите к прибору "
            "USB Wi-Fi адаптер с поддержкой monitor-режима и установите tcpdump.")
        return 1
    secs = 20
    log.log(f"Слушаю эфир на {iface} {secs}с (только приём, deauth/disassoc)…",
            "deauth")
    restore = False
    try:
        if not ready:
            subprocess.run([IP or "ip", "link", "set", iface, "down"], timeout=10)
            _iw(["dev", iface, "set", "type", "monitor"])
            subprocess.run([IP or "ip", "link", "set", iface, "up"], timeout=10)
            restore = True
        count = _count_deauth(iface, secs)
    finally:
        if restore:
            subprocess.run([IP or "ip", "link", "set", iface, "down"], timeout=10)
            _iw(["dev", iface, "set", "type", "managed"])
            subprocess.run([IP or "ip", "link", "set", iface, "up"], timeout=10)
    if count is None:
        db.add_finding(None, "info", "Deauth", "Не удалось прослушать эфир",
                       f"Перехват на {iface} не запустился.",
                       "Проверьте адаптер и tcpdump.")
        return 1
    log.log(f"Эфир: deauth/disassoc кадров за {secs}с — {count}", "deauth")
    if count >= 10:
        db.add_finding(
            None, "high", "Deauth", "Похоже на идущую deauth-атаку",
            f"За {secs}с в эфире поймано {count} кадров «отключения» "
            "(deauth/disassoc) — это признак того, что кто-то выбивает устройства "
            "из Wi-Fi. Такую атаку не видят ни антивирус, ни файрвол на ПК.",
            "Если вы не запускали тест сами: включите WPA3/обязательный PMF — "
            "он нейтрализует атаку; найдите источник по уровню сигнала и примите "
            "меры. Единичные кадры при переключении устройств — норма.")
        return 1
    db.add_finding(
        None, "info", "Deauth", "Deauth-атак в эфире не замечено",
        f"За {secs}с поймано {count} кадров «отключения» — в пределах нормы "
        "(штатные переключения устройств).",
        "Запускайте проверку периодически, особенно если устройства сами "
        "отваливаются от Wi-Fi.")
    return 1


def _count_deauth(iface: str, seconds: int):
    """Count 802.11 deauth/disassoc frames via tcpdump. Receive-only."""
    if not TCPDUMP:
        return None
    flt = "type mgt subtype deauth or type mgt subtype disassoc"
    try:
        p = subprocess.run([TCPDUMP, "-i", iface, "-nn", "-l", flt],
                           capture_output=True, text=True, timeout=seconds)
        out = p.stdout
    except subprocess.TimeoutExpired as e:  # expected: we stop it by timeout
        out = e.stdout.decode() if isinstance(e.stdout, bytes) else (e.stdout or "")
    except (OSError, subprocess.SubprocessError):
        return None
    return sum(1 for ln in out.splitlines() if "Deauth" in ln or "Disassoc" in ln)


# ---- MITM protection (ARP-spoof / gateway integrity, rogue DHCP, DNS) ------
#
# Defensive, LAN-local. Three passive/standard-client checks that catch a
# man-in-the-middle on the home network — attacks a host firewall/antivirus
# cannot see because they happen below the OS (L2/L3 on the wire):
#   1) ARP / gateway integrity — has the gateway's MAC changed (ARP spoofing),
#      and does any single MAC answer for several IPs (classic ARP poisoning)?
#   2) Rogue DHCP — a standard DHCPDISCOVER (what every device sends on connect,
#      never a REQUEST, so no lease is taken) and flag any DHCP server that is
#      not the gateway.
#   3) DNS integrity — which resolvers the network hands out, and whether a
#      well-known public domain resolves to a LAN/loopback address (hijack).


def _run_ip(args: list[str], timeout: int = 10) -> str:
    if not IP:
        return ""
    try:
        return subprocess.run([IP, *args], capture_output=True, text=True,
                              timeout=timeout).stdout or ""
    except (OSError, subprocess.SubprocessError):
        return ""


def _ip_neigh() -> list[tuple[str, str, str]]:
    """(ip, mac, state) from the live neighbour (ARP) table."""
    res = []
    for ln in _run_ip(["neigh", "show"]).splitlines():
        p = ln.split()
        if "lladdr" in p:
            try:
                res.append((p[0], p[p.index("lladdr") + 1].lower(), p[-1]))
            except (ValueError, IndexError):
                pass
    return res


def _is_private(ip: str) -> bool:
    try:
        o = [int(x) for x in ip.split(".")]
    except ValueError:
        return False
    if len(o) != 4:
        return False
    return (o[0] == 10 or (o[0] == 172 and 16 <= o[1] <= 31)
            or (o[0] == 192 and o[1] == 168) or (o[0] == 169 and o[1] == 254)
            or o[0] == 127)


def _mitm_scan(jid: str, target: str | None = None) -> int:
    db.clear_findings("MITM")
    log.log("Проверка защиты от MITM: ARP/шлюз, DHCP, DNS", "mitm")
    n = 0
    _set(jid, step="Проверка ARP и MAC шлюза…", progress=20)
    n += _mitm_arp(jid)
    _check_cancel()
    _set(jid, step="Поиск посторонних DHCP-серверов…", progress=55)
    n += _mitm_dhcp(jid)
    _check_cancel()
    _set(jid, step="Проверка целостности DNS…", progress=85)
    n += _mitm_dns(jid)
    _set(jid, progress=97)
    return n


def _mitm_arp(jid: str) -> int:
    gw = netinfo.guess_gateway()
    if not IP:
        db.add_finding(None, "info", "MITM", "Проверка ARP недоступна",
                       "На приборе нет утилиты «ip» для чтения ARP-таблицы.",
                       "Установите пакет iproute2.")
        return 1
    neigh = _ip_neigh()
    gw_macs = sorted({m for ip, m, st in neigh if ip == gw})
    if not gw_macs and PING:  # table may be cold — poke the gateway once
        try:
            subprocess.run([PING, "-c", "1", "-W", "1", gw],
                           capture_output=True, timeout=5)
        except (OSError, subprocess.SubprocessError):
            pass
        neigh = _ip_neigh()
        gw_macs = sorted({m for ip, m, st in neigh if ip == gw})

    added = 0
    # 1) gateway MAC vs stored baseline
    base = db.get_state("gw_mac_baseline") or ""
    cur = gw_macs[0] if gw_macs else None
    if not cur:
        db.add_finding(None, "info", "MITM", "MAC шлюза не определён",
                       f"Не удалось прочитать MAC шлюза {gw} из ARP-таблицы.",
                       "Убедитесь, что прибор в той же сети, что и шлюз.")
        added += 1
    elif len(gw_macs) > 1:
        db.add_finding(
            None, "high", "MITM", "У шлюза несколько MAC-адресов",
            f"Шлюз {gw} отвечает с разных MAC: {', '.join(gw_macs)}. Это сильный "
            "признак ARP-спуфинга — кто-то выдаёт себя за ваш роутер, чтобы "
            "перехватывать трафик.",
            "Отключите подозрительные устройства; на роутере/ПК включите "
            "статические ARP-записи для шлюза; смените пароль Wi-Fi.")
        added += 1
    elif not base:
        db.set_state("gw_mac_baseline", cur)
        db.add_finding(
            None, "info", "MITM", "Эталон MAC шлюза сохранён",
            f"Запомнил MAC шлюза {gw}: {cur}. При следующих проверках прибор "
            "сравнит текущий MAC с этим эталоном и предупредит о подмене.",
            "Действий не требуется.")
        added += 1
    elif cur != base:
        db.add_finding(
            None, "high", "MITM", "MAC шлюза изменился — возможен ARP-спуфинг",
            f"MAC шлюза {gw} сейчас {cur}, а в эталоне был {base}. Смена MAC "
            "шлюза — типичный признак атаки «человек посередине».",
            "Если вы меняли роутер — нажмите «Очистить историю» в этом модуле и "
            "запустите проверку снова (эталон перезапишется). Иначе найдите "
            "постороннее устройство и отключите его.")
        added += 1
    else:
        db.add_finding(
            None, "info", "MITM", "MAC шлюза не менялся",
            f"MAC шлюза {gw} ({cur}) совпадает с эталоном — подмены не видно.",
            "Действий не требуется.")
        added += 1

    # 2) one MAC answering for several IPs — ARP poisoning signature.
    # Guard against false positives: a phone with MAC randomization cycling
    # DHCP leases leaves several STALE entries under one locally-administered
    # MAC — that's benign, not a spoofer. Only flag when the gateway is involved,
    # or when the duplicate is on a real (non-randomized) MAC with entries that
    # are actively present now (not merely STALE).
    live = {"REACHABLE", "DELAY", "PROBE"}
    mac_ips: dict[str, list] = {}
    for ip, m, st in neigh:
        mac_ips.setdefault(m, []).append((ip, st))
    for m, entries in mac_ips.items():
        ips = {ip for ip, _ in entries}
        if len(ips) < 2:
            continue
        gw_in = gw in ips
        active = sum(1 for _, st in entries if st in live)
        if not gw_in and (_is_local_mac(m) or active < 2):
            continue  # randomized client MAC / only stale leases → benign
        sev = "high" if gw_in else "medium"
        db.add_finding(
            None, sev, "MITM", "Один MAC выдаёт себя за несколько адресов",
            f"MAC {m} отвечает сразу за адреса: {', '.join(sorted(ips))}"
            + (" (включая шлюз)" if gw_in else "")
            + ". Так ведёт себя ARP-спуфер, перенаправляющий чужой трафик "
            "через себя.",
            "Найдите устройство с этим MAC и отключите его; включите защиту "
            "от ARP-спуфинга на роутере, если она есть.")
        added += 1
    return added


def _is_local_mac(mac: str) -> bool:
    """True for a locally-administered (usually privacy-randomized) MAC."""
    oc = _mac_octets(mac)
    if not oc:
        return False
    try:
        return bool(int(oc[0], 16) & 0x02)
    except ValueError:
        return False


def _mitm_dhcp(jid: str) -> int:
    gw = netinfo.guess_gateway()
    xid = secrets.token_bytes(4)
    mac = bytes([0x02]) + secrets.token_bytes(5)  # locally-administered random
    pkt = bytearray()
    pkt += b"\x01\x01\x06\x00"            # op=BOOTREQUEST, htype=eth, hlen=6
    pkt += xid
    pkt += b"\x00\x00\x80\x00"            # secs=0, flags=broadcast
    pkt += b"\x00" * 16                   # ciaddr/yiaddr/siaddr/giaddr
    pkt += mac + b"\x00" * 10             # chaddr (16)
    pkt += b"\x00" * 192                  # sname(64)+file(128)
    pkt += b"\x63\x82\x53\x63"            # magic cookie
    pkt += b"\x35\x01\x01"                # opt53 = DHCPDISCOVER
    pkt += b"\x37\x03\x01\x03\x06"        # opt55 = subnet, router, DNS
    pkt += b"\xff"                        # end

    s = None
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        s.bind(("", 68))
        s.sendto(bytes(pkt), ("255.255.255.255", 67))
        s.settimeout(1.5)
        servers: dict[str, int] = {}
        deadline = time.time() + 5
        while time.time() < deadline:
            try:
                data, _ = s.recvfrom(2048)
            except socket.timeout:
                break
            except OSError:
                break
            sid = _dhcp_offer_server(data, xid)
            if sid:
                servers[sid] = servers.get(sid, 0) + 1
    except PermissionError:
        db.add_finding(None, "info", "MITM", "Проверка DHCP недоступна",
                       "Нет прав для проверки DHCP (нужен запуск от root).",
                       "Служба должна работать от root — проверьте установку.")
        return 1
    except OSError:
        db.add_finding(
            None, "info", "MITM", "Проверку DHCP выполнить не удалось",
            "Порт 68 занят системным DHCP-клиентом или недоступен, поэтому "
            "опросить сеть на лишние DHCP-серверы сейчас нельзя.",
            "Повторите проверку позже; если прибор с постоянным IP — это ожидаемо.")
        return 1
    finally:
        if s:
            s.close()

    # The system DHCP client usually holds port 68 and swallows the broadcast
    # replies, so also read which server actually leased THIS device its address
    # (reliable, passive). If a rogue beat the real server, our own lease shows it.
    lease = _dhcp_lease_server()
    all_servers = set(servers)
    if lease:
        all_servers.add(lease)

    if not all_servers:
        db.add_finding(
            None, "info", "MITM", "DHCP-сервер определить не удалось",
            "Ни активный опрос, ни текущая аренда адреса не дали DHCP-сервера "
            "(возможно, у прибора статический IP или запрос отфильтрован).",
            "Если устройства получают адреса автоматически — повторите проверку.")
        return 1
    rogue = sorted(x for x in all_servers if x != gw)
    if rogue:
        via = f" (ваш адрес выдал {lease})" if lease and lease != gw else ""
        db.add_finding(
            None, "high", "MITM", "Обнаружен посторонний DHCP-сервер",
            f"Адреса в сети раздаёт не только шлюз {gw}, но и: {', '.join(rogue)}"
            f"{via}. Чужой DHCP-сервер может подсунуть устройствам свой шлюз и "
            "DNS и завернуть весь трафик через себя (MITM).",
            "Найдите и отключите постороннее устройство; на управляемом "
            "коммутаторе включите DHCP-snooping; смените пароль Wi-Fi.")
        return 1
    how = "опрос сети и текущая аренда" if servers else "текущая аренда адреса"
    db.add_finding(
        None, "info", "MITM", "Посторонних DHCP-серверов не найдено",
        f"Адреса раздаёт только ваш шлюз {gw} ({how}) — лишних DHCP-серверов "
        "не видно.",
        "Действий не требуется.")
    return 1


def _dhcp_lease_server() -> str | None:
    """The DHCP server that leased THIS device its address, via NetworkManager."""
    if not NMCLI:
        return None
    try:
        act = subprocess.run([NMCLI, "-t", "-f", "NAME", "connection", "show",
                              "--active"], capture_output=True, text=True,
                             timeout=10).stdout or ""
    except (OSError, subprocess.SubprocessError):
        return None
    for name in (l.strip() for l in act.splitlines() if l.strip()):
        try:
            out = subprocess.run([NMCLI, "-t", "-f", "DHCP4.OPTION",
                                  "connection", "show", name],
                                 capture_output=True, text=True,
                                 timeout=10).stdout or ""
        except (OSError, subprocess.SubprocessError):
            continue
        for ln in out.splitlines():
            if "dhcp_server_identifier" in ln:
                val = ln.split("=")[-1].strip()
                if val:
                    return val
    return None


def _dhcp_offer_server(data: bytes, xid: bytes) -> str | None:
    if len(data) < 240 or data[0] != 2 or data[4:8] != xid:
        return None
    if data[236:240] != b"\x63\x82\x53\x63":
        return None
    opts = data[240:]
    i = 0
    msgtype = sid = None
    while i < len(opts):
        t = opts[i]
        if t == 255:
            break
        if t == 0:
            i += 1
            continue
        if i + 1 >= len(opts):
            break
        ln = opts[i + 1]
        v = opts[i + 2:i + 2 + ln]
        if t == 53 and ln >= 1:
            msgtype = v[0]
        elif t == 54 and ln == 4:
            sid = ".".join(str(b) for b in v)
        i += 2 + ln
    if msgtype != 2:            # only DHCPOFFER
        return None
    if sid:
        return sid
    si = ".".join(str(b) for b in data[20:24])  # fall back to siaddr
    return si if si != "0.0.0.0" else None


def _dns_servers() -> list[str]:
    res = []
    try:
        with open("/etc/resolv.conf", encoding="utf-8", errors="replace") as f:
            for ln in f:
                ln = ln.strip()
                if ln.startswith("nameserver"):
                    parts = ln.split()
                    if len(parts) >= 2:
                        res.append(parts[1])
    except OSError:
        pass
    seen, out = set(), []
    for s in res:
        if s not in seen:
            seen.add(s)
            out.append(s)
    return out


def _resolve_a(dom: str, timeout: float = 4.0):
    """getaddrinfo with a hard time cap. getaddrinfo ignores socket timeouts, so
    run it in a daemon thread and give up if a dead/hijacked resolver stalls —
    the scan thread never blocks for the full system resolver timeout."""
    box = {}

    def work():
        try:
            box["v"] = socket.getaddrinfo(dom, None, socket.AF_INET)
        except (socket.gaierror, OSError):
            box["v"] = []

    t = threading.Thread(target=work, daemon=True)
    t.start()
    t.join(timeout)
    return box.get("v")   # None if it timed out (thread still running)


def _mitm_dns(jid: str) -> int:
    gw = netinfo.guess_gateway()
    servers = _dns_servers()
    added = 0

    # 1) resolver inventory — any LAN resolver that isn't the gateway is odd
    for srv in servers:
        if _is_private(srv) and srv != gw and not srv.startswith("127."):
            db.add_finding(
                None, "medium", "MITM", "DNS-сервер — не ваш шлюз",
                f"Прибор получает DNS-сервер {srv} внутри локальной сети, и это "
                f"не шлюз {gw}. Посторонний DNS может незаметно подменять адреса "
                "сайтов.",
                "Проверьте, кто раздаёт этот DNS; верните DNS на роутер или "
                "доверенный публичный сервис.")
            added += 1

    # 2) hijack test — a public domain must never resolve to a LAN/loopback IP
    bad = []
    for dom in ("example.com", "cloudflare.com", "wikipedia.org"):
        _check_cancel()
        infos = _resolve_a(dom, timeout=4.0)  # bounded: dead DNS can't hang us
        if not infos:
            continue
        for ai in infos:
            ip = ai[4][0]
            if _is_private(ip) or ip == "0.0.0.0":
                bad.append(f"{dom} → {ip}")
                break
    if bad:
        db.add_finding(
            None, "high", "MITM", "Похоже на подмену DNS",
            "Публичные домены указывают на локальные адреса: " + "; ".join(bad)
            + ". Так выглядит перехват DNS — трафик к сайтам заворачивается на "
            "устройство в вашей сети.",
            "Проверьте настройки DNS на роутере и устройствах; смените пароли "
            "роутера и Wi-Fi; при необходимости сбросьте роутер к заводским.")
        added += 1
    elif not added:
        shown = ", ".join(servers) if servers else "неизвестны"
        db.add_finding(
            None, "info", "MITM", "DNS в порядке",
            f"Используемые DNS-серверы: {shown}. Публичные домены разрешаются в "
            "нормальные внешние адреса — подмены DNS не видно.",
            "Действий не требуется.")
        added += 1
    return added


# ---- DNS hygiene (resolver trust, DNSSEC, encrypted DNS) -------------------
# DNS is the backbone of all traffic: a hijacked or plaintext resolver silently
# sends you to phishing and leaks your whole browsing history. The MITM module
# detects ACTIVE tampering; this module checks POSTURE — is the resolver one you
# trust, does it validate DNSSEC, is encrypted DNS (DoT) available. All probes
# are small read-only DNS/TLS requests to the resolver the network already uses.

# Well-known public resolvers (benign if configured on purpose).
_TRUSTED_DNS = {
    "1.1.1.1": "Cloudflare", "1.0.0.1": "Cloudflare",
    "8.8.8.8": "Google", "8.8.4.4": "Google",
    "9.9.9.9": "Quad9", "149.112.112.112": "Quad9",
    "208.67.222.222": "OpenDNS", "208.67.220.220": "OpenDNS",
    "94.140.14.14": "AdGuard", "94.140.15.15": "AdGuard",
    "76.76.2.0": "Control D", "76.76.10.0": "Control D",
}


def _dns_query(server: str, name: str, qtype: int = 1,
               timeout: float = 4.0) -> tuple[int | None, int]:
    """Minimal DNS/UDP query to a SPECIFIC server. Returns (rcode, ancount),
    or (None, 0) on failure/timeout."""
    tid = secrets.token_bytes(2)
    header = tid + b"\x01\x00" + b"\x00\x01" + b"\x00\x00" * 3  # RD set, qd=1
    q = b""
    for part in name.strip(".").split("."):
        try:
            label = part.encode("ascii")
        except UnicodeEncodeError:
            label = part.encode("idna")
        q += bytes([len(label)]) + label
    q += b"\x00" + qtype.to_bytes(2, "big") + b"\x00\x01"       # class IN
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(timeout)
            s.sendto(header + q, (server, 53))
            data, _ = s.recvfrom(1024)
    except OSError:
        return None, 0
    if len(data) < 12 or data[:2] != tid:
        return None, 0
    return data[3] & 0x0F, int.from_bytes(data[6:8], "big")


def _dot_available(server: str, timeout: float = 4.0) -> bool:
    """True if the resolver answers a TLS handshake on 853 (DNS-over-TLS)."""
    ctx = ssl._create_unverified_context()   # reachability only, not cert trust
    try:
        with socket.create_connection((server, 853), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=server):
                return True
    except (OSError, ssl.SSLError, ValueError):
        return False


def _dns_scan(jid: str, target: str | None = None) -> int:
    db.clear_findings("DNS")
    log.log("Проверка DNS: доверие резолверам, DNSSEC, шифрование (DoT)", "dns")
    gw = netinfo.guess_gateway()
    servers = _dns_servers()
    n = 0
    if not servers:
        db.add_finding(
            None, "info", "DNS", "DNS-серверы не определены",
            "В /etc/resolv.conf нет ни одного nameserver.",
            "Проверьте сетевые настройки прибора.")
        _set(jid, summary="DNS-серверы не определены")
        return 1

    _set(jid, step="Проверяю резолверы…", progress=30)
    external = [s for s in servers
                if not _is_private(s) and not s.startswith("127.")]
    for s in external:
        if s in _TRUSTED_DNS:
            db.add_finding(
                s, "info", "DNS", f"Публичный DNS: {_TRUSTED_DNS[s]}",
                f"Сеть использует известный публичный DNS {s} ({_TRUSTED_DNS[s]}).",
                "Если вы настраивали его сами — всё в порядке.")
        else:
            db.add_finding(
                s, "low", "DNS", "DNS направлен на неизвестный сервер",
                f"Запросы имён идут на внешний DNS {s}, который не входит в список "
                "известных публичных сервисов. Если вы его не настраивали — это "
                "может быть перенаправление DNS.",
                "Убедитесь, что этот DNS задали вы (на роутере или устройстве). "
                "Иначе верните DNS на роутер или доверенный сервис.")
        n += 1

    # pick a resolver to test against (prefer a non-loopback one)
    primary = next((s for s in servers if not s.startswith("127.")), servers[0])

    _check_cancel()
    _set(jid, step="Проверка DNSSEC…", progress=60)
    rcode, _an = _dns_query(primary, "dnssec-failed.org")
    if rcode == 0:
        db.add_finding(
            primary, "low", "DNS", "DNSSEC не проверяется",
            f"Резолвер {primary} выдал ответ для заведомо «сломанного» по подписи "
            "домена dnssec-failed.org — значит, он не проверяет подписи DNSSEC и "
            "не отсекает поддельные ответы.",
            "Используйте резолвер с проверкой DNSSEC (например, 1.1.1.1 или "
            "9.9.9.9) или включите DNSSEC на роутере.")
        n += 1
    elif rcode == 2:
        db.add_finding(
            primary, "info", "DNS", "DNSSEC проверяется — хорошо",
            f"Резолвер {primary} отклонил домен с неверной подписью "
            "(dnssec-failed.org) — проверка DNSSEC работает.",
            "Действий не требуется.")
        n += 1

    _check_cancel()
    _set(jid, step="Проверка шифрования DNS…", progress=85)
    if _dot_available(primary):
        db.add_finding(
            primary, "info", "DNS", "Доступно шифрование DNS (DoT)",
            f"Резолвер {primary} принимает DNS-over-TLS (порт 853) — запросы "
            "можно отправлять в зашифрованном виде.",
            "Включите DoT/DoH в настройках роутера или устройств, чтобы запросы "
            "имён не были видны в сети и провайдеру.")
    else:
        db.add_finding(
            primary, "info", "DNS", "Шифрование DNS не подтверждено",
            f"Резолвер {primary} не ответил на DNS-over-TLS (порт 853): либо он "
            "не поддерживает шифрование, либо порт 853 закрыт в вашей сети. "
            "Если шифрования нет, обычные DNS-запросы видны на пути трафика и "
            "провайдеру.",
            "Рассмотрите публичный резолвер с DoT/DoH (1.1.1.1, 9.9.9.9) и "
            "включите шифрование DNS на роутере или устройствах.")
    n += 1

    _set(jid, summary=f"DNS: проверок {n}")
    return n


# ---- external exposure (what is reachable from the internet) ---------------
# The single most important home-security question: is my router admin / RDP /
# camera reachable from the whole internet. Manual-only and opt-in: it learns
# the public IP via STUN (a NAT binding only — no identity, no HTTP "what is my
# IP" service) and tests reachability of sensitive ports against that public
# address. Only ever our OWN public IP. No third-party scanner is used.

# port -> (human label, severity if reachable from outside)
_EXPOSE_PORTS = {
    21: ("FTP", "high"), 22: ("SSH", "high"), 23: ("Telnet", "high"),
    80: ("веб-админка", "medium"), 443: ("веб-админка HTTPS", "medium"),
    445: ("SMB / файлы", "high"), 554: ("RTSP-камера", "high"),
    3389: ("RDP (удалённый рабочий стол)", "high"),
    8080: ("веб-интерфейс", "medium"), 8443: ("веб-панель", "medium"),
}


def _is_cgnat(ip: str) -> bool:
    """Carrier-grade NAT range 100.64.0.0/10 — a provider NAT, not a routable
    public address."""
    try:
        a, b = (int(x) for x in ip.split(".")[:2])
    except (ValueError, IndexError):
        return False
    return a == 100 and 64 <= b <= 127


def _stun_parse(data: bytes, txid: bytes) -> str | None:
    if len(data) < 20 or data[0:2] != b"\x01\x01":   # Binding Success Response
        return None
    cookie = b"\x21\x12\xa4\x42"
    i = 20
    while i + 4 <= len(data):
        atype = int.from_bytes(data[i:i + 2], "big")
        alen = int.from_bytes(data[i + 2:i + 4], "big")
        val = data[i + 4:i + 4 + alen]
        if atype == 0x0020 and len(val) >= 8 and val[1] == 0x01:  # XOR-MAPPED
            xip = bytes(b ^ c for b, c in zip(val[4:8], cookie))
            return ".".join(str(x) for x in xip)
        if atype == 0x0001 and len(val) >= 8 and val[1] == 0x01:  # MAPPED
            return ".".join(str(b) for b in val[4:8])
        i += 4 + alen + ((4 - alen % 4) % 4)          # 32-bit alignment
    return None


def _stun_public_ip(timeout: float = 4.0) -> str | None:
    servers = [("stun.l.google.com", 19302), ("stun1.l.google.com", 19302),
               ("stun.cloudflare.com", 3478)]
    req = b"\x00\x01\x00\x00" + b"\x21\x12\xa4\x42" + secrets.token_bytes(12)
    txid = req[8:20]
    for host, port in servers:
        _check_cancel()
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(timeout)
                s.sendto(req, (host, port))
                data, _ = s.recvfrom(1024)
        except OSError:
            continue
        ip = _stun_parse(data, txid)
        if ip:
            return ip
    return None


def _tcp_open(ip: str, port: int, timeout: float = 3.0) -> bool:
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return True
    except OSError:
        return False


def _exposure_scan(jid: str, target: str | None = None) -> int:
    db.clear_findings("Экспозиция")
    log.log("Проверка внешней экспозиции: публичный IP (STUN) + порты", "exposure")
    _set(jid, step="Определяю публичный IP…", progress=20)
    pub = _stun_public_ip()
    if not pub:
        db.add_finding(
            None, "info", "Экспозиция", "Публичный IP определить не удалось",
            "Не удалось узнать публичный адрес через STUN (возможно, UDP наружу "
            "ограничен). Без него проверить внешнюю доступность нельзя.",
            "Повторите позже или проверьте доступ в интернет.")
        _set(jid, summary="Публичный IP не определён")
        return 1

    if _is_private(pub) or _is_cgnat(pub):
        kind = ("частный адрес" if _is_private(pub)
                else "адрес NAT провайдера (CGNAT)")
        db.add_finding(
            pub, "info", "Экспозиция", "Прямой доступности из интернета нет",
            f"Внешний адрес вашей сети — {pub} ({kind}). Устройства не видны из "
            "интернета напрямую: входящие подключения невозможны без участия "
            "провайдера.",
            "Это хорошо для безопасности. Действий не требуется.")
        _set(jid, summary="Прямой экспозиции нет (за NAT)")
        return 1

    db.add_finding(
        pub, "info", "Экспозиция", "У сети публичный IP-адрес",
        f"Роутер имеет маршрутизируемый публичный адрес {pub}. Любые "
        "проброшенные порты и удалённый доступ будут видны из интернета.",
        "Проверьте ниже, какие порты реально открыты наружу.")
    n = 1

    _set(jid, step="Проверяю доступность портов из интернета…", progress=55)
    exposed = []
    items = list(_EXPOSE_PORTS.items())
    for i, (port, (label, sev)) in enumerate(items):
        _check_cancel()
        _set(jid, progress=55 + int(40 * i / max(1, len(items))))
        if _tcp_open(pub, port):
            exposed.append(port)
            db.add_finding(
                pub, sev, "Экспозиция",
                f"Порт {port} ({label}) открыт из интернета",
                f"Порт {port} на вашем публичном адресе {pub} отвечает снаружи — "
                f"{label} доступен из интернета. Это прямая цель для ботов и "
                "сканеров.",
                f"Если доступ к этому сервису извне не нужен — отключите проброс "
                f"порта {port} и удалённый доступ в настройках роутера.")
            n += 1

    if not exposed:
        db.add_finding(
            pub, "info", "Экспозиция", "Открытых портов из интернета не найдено",
            f"На публичном адресе {pub} проверенные порты снаружи не отвечают. "
            "Важно: некоторые роутеры не дают обращаться к своему внешнему "
            "адресу изнутри сети (hairpin), поэтому это не стопроцентная "
            "гарантия.",
            "Для полной уверенности проверьте снаружи — например, с телефона по "
            "мобильному интернету.")
        n += 1

    _set(jid, summary=(f"Открыто портов наружу: {len(exposed)}" if exposed
                       else "Открытых портов наружу не найдено"))
    return n


# ---- internet speed / quality ---------------------------------------------
# Manual-only module (never part of full/scheduled scans — it uses real traffic
# and reaches an external server). Measures latency/jitter/loss to a public
# resolver and throughput against Cloudflare's speed-test backend. All findings
# are "info": line quality is not a security issue and must not move the score.
# Reads are streamed in chunks and discarded so a 512 MB Pi never buffers the
# whole transfer; both directions are time-boxed. No user/device identity is
# sent — only a generic User-Agent and the throughput bytes themselves.

_SPEED_DOWN = "https://speed.cloudflare.com/__down?bytes="  # + size (cap <100MB)
_SPEED_DOWN_SIZE = 25_000_000                               # 25 MB/request (200 OK)
_SPEED_UP = "https://speed.cloudflare.com/__up"
_SPEED_UA = {"User-Agent": "NetAuditor"}


def _speed_latency(host: str = "1.1.1.1") -> dict:
    """RTT (avg), jitter (mdev) and packet loss via ping. ICMP to a public
    resolver only — no payload, no identity."""
    out = {"host": host, "avg": None, "jitter": None, "loss": None}
    if not PING:
        return out
    try:
        _check_cancel()
        r = subprocess.run([PING, "-n", "-c", "10", "-i", "0.2", "-W", "1", host],
                           capture_output=True, text=True, timeout=20)
        txt = r.stdout or ""
    except (OSError, subprocess.SubprocessError):
        return out
    for line in txt.splitlines():
        if "packet loss" in line:
            for tok in line.split(","):
                if "packet loss" in tok:
                    try:
                        out["loss"] = float(tok.strip().split("%")[0])
                    except ValueError:
                        pass
        if "rtt" in line and "=" in line:
            try:
                nums = line.split("=", 1)[1].strip().split()[0].split("/")
                out["avg"] = float(nums[1])
                out["jitter"] = float(nums[3])
            except (ValueError, IndexError):
                pass
    return out


def _speed_down_once(url: str) -> tuple[int, float]:
    """Download one body, discarding 64 KB chunks. Returns (bytes, read_time) —
    the timer starts after the response headers so TLS/connect setup doesn't
    count against throughput."""
    req = urllib.request.Request(url, headers=_SPEED_UA)
    with urllib.request.urlopen(req, timeout=15) as r:
        t0 = time.monotonic()
        n = 0
        while True:
            _check_cancel()
            chunk = r.read(65536)
            if not chunk:
                break
            n += len(chunk)
        return n, time.monotonic() - t0


def _speed_download(seconds: float = 8.0) -> float | None:
    """Mbps down. Repeated 25 MB downloads (Cloudflare caps __down below 100 MB)
    until the time budget is up; the first is a discarded warm-up so TCP
    slow-start doesn't drag the number down."""
    url = _SPEED_DOWN + str(_SPEED_DOWN_SIZE)
    try:
        _speed_down_once(url)                # warm-up
        start = time.monotonic()
        total = 0
        dur = 0.0
        while time.monotonic() - start < seconds:
            _check_cancel()
            b, t = _speed_down_once(url)
            if not b:
                break
            total += b
            dur += t
        if dur <= 0 or total <= 0:
            return None
        return total * 8 / dur / 1e6
    except _Cancelled:
        raise
    except Exception:
        return None


def _speed_post_once(block: bytes) -> float | None:
    req = urllib.request.Request(
        _SPEED_UP, data=block, method="POST",
        headers={**_SPEED_UA, "Content-Type": "application/octet-stream"})
    t0 = time.monotonic()
    with urllib.request.urlopen(req, timeout=15) as r:
        r.read()
    return time.monotonic() - t0


def _speed_upload(seconds: float = 6.0) -> float | None:
    """Mbps up. Repeated 4 MB POSTs (discarded server-side) until the time
    budget is up; the first POST is a warm-up and is not counted."""
    block = b"\x00" * (4 * 1024 * 1024)
    try:
        _check_cancel()
        _speed_post_once(block)              # warm-up
        start = time.monotonic()
        total = 0
        dur = 0.0
        while time.monotonic() - start < seconds:
            _check_cancel()
            t = _speed_post_once(block)
            if t is None:
                break
            total += len(block)
            dur += t
        if dur <= 0 or total <= 0:
            return None
        return total * 8 / dur / 1e6
    except _Cancelled:
        raise
    except Exception:
        return None


def _speed_scan(jid: str, target: str | None = None) -> int:
    db.clear_findings("Скорость")
    log.log("Тест скорости: пинг, загрузка, отдача (внешний сервер Cloudflare)",
            "speed")
    _set(jid, step="Задержка до интернета…", progress=10)
    lat = _speed_latency()
    _set(jid, step="Измеряю загрузку…", progress=35)
    dl = _speed_download()
    _set(jid, step="Измеряю отдачу…", progress=70)
    ul = _speed_upload()
    _set(jid, step="Готово", progress=95)
    log.log(f"Скорость: down={dl}, up={ul}, ping={lat.get('avg')}, "
            f"loss={lat.get('loss')}", "speed")

    parts = []
    if dl:
        parts.append(f"загрузка {dl:.1f} Мбит/с")
    if ul:
        parts.append(f"отдача {ul:.1f} Мбит/с")
    if lat.get("avg") is not None:
        parts.append(f"пинг {lat['avg']:.0f} мс")
    summary = ", ".join(parts) if parts else "нет данных"
    _set(jid, summary=f"Скорость: {summary}")

    n = 0
    if not dl and not ul and lat.get("avg") is None:
        db.add_finding(
            None, "info", "Скорость", "Нет доступа к интернету",
            "Не удалось измерить скорость: интернет недоступен или тест-сервер "
            "не отвечает.",
            "Проверьте, есть ли у прибора выход в интернет.")
        return 1

    # Persist the structured numbers so the speed page can draw gauges/bars and
    # a trend chart (findings keep only the human-readable text).
    db.save_speed({
        "ts": time.time(),
        "down": round(dl, 1) if dl else None,
        "up": round(ul, 1) if ul else None,
        "ping": round(lat["avg"], 1) if lat.get("avg") is not None else None,
        "jitter": round(lat["jitter"], 1) if lat.get("jitter") is not None else None,
        "loss": round(lat["loss"], 1) if lat.get("loss") is not None else None,
    })

    extra = ""
    if lat.get("jitter") is not None:
        extra += f" Джиттер {lat['jitter']:.0f} мс."
    if lat.get("loss") is not None:
        extra += f" Потери пакетов {lat['loss']:.0f}%."
    db.add_finding(
        None, "info", "Скорость", "Скорость интернета",
        f"Измерено: {summary}.{extra} Тест выполнялся до внешнего сервера "
        "Cloudflare. Это справочная оценка качества канала, а не проблема "
        "безопасности.",
        "Запускайте по необходимости — модуль использует реальный трафик и не "
        "входит в общий/плановый анализ.")
    n += 1

    loss = lat.get("loss") or 0
    avg = lat.get("avg")
    if loss >= 2:
        db.add_finding(
            None, "info", "Скорость", "Потери пакетов до интернета",
            f"При пинге до {lat['host']} потеряно {loss:.0f}% пакетов — канал "
            "нестабилен (возможны обрывы в звонках и играх).",
            "Проверьте Wi-Fi/кабель и загрузку канала; при повторении — "
            "обратитесь к провайдеру.")
        n += 1
    elif avg is not None and avg >= 100:
        db.add_finding(
            None, "info", "Скорость", "Высокая задержка до интернета",
            f"Средний пинг до {lat['host']} — {avg:.0f} мс.",
            "Высокий пинг заметен в играх и видеозвонках; часто связан с Wi-Fi "
            "или перегрузкой канала.")
        n += 1
    return n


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
