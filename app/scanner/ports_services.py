# Автор: Гудрат Мехдиев
# Версия проекта: см. app/__init__.py
"""Скан портов/сервисов, IoT-пробы (MQTT/ADB), UDP, проверка рисков, сетевые шары, принтеры и камеры."""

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

from .. import db, hw, log, netinfo, oui
from ..i18n import tr
from ._core import NMAP, _check_cancel, _nmap, _parse_hosts, _scan_targets, _set
from .discovery import _classify_hosts

# ---- скан портов / сервисов ---------------------------------------------------

def _scan_ports(jid: str, target: str | None, fast: bool = False) -> int:
    targets = _scan_targets(target)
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
        db.prune_services(ip, [s["port"] for s in services])  # убираем теперь закрытые порты
        ports_open = ", ".join(str(p) for p in sorted(s["port"] for s in services))
        log.log(tr(f"{ip}: открыты порты [{ports_open}]", f"{ip}: open ports [{ports_open}]")
                if services
                else tr(f"{ip}: открытых портов нет", f"{ip}: no open ports"), "порты")
        _set(jid, step=tr(f"Порты: {ip}", f"Ports: {ip}"), progress=45 + int(40 * (i + 1) / total))
    return total


# Флаги nmap намеренно лёгкие: это работает на 512 МБ Pi рядом с браузером,
# поэтому тяжёлое определение версий по многим хостам ушло бы в своп до смерти.
_SCAN_LIMITS = ["-T4", "--max-retries", "1", "--host-timeout", "90s"]


def _nmap_services(ip: str) -> list[dict]:
    # -sV с низкой интенсивностью версий: несколько проб, не полный набор.
    # -O (определение ОС) - опционально по настройке: точнее, но на каждый хост
    # уходит заметно больше времени (калибровка таймингов + доп. зонды), поэтому по умолчанию выключено.
    args = ["-sV", "--version-intensity", "2", "--top-ports", "100"]
    if db.get_settings().get("nmap_os_detect"):
        args.append("-O")
    xml = _nmap([*args, *_SCAN_LIMITS, "-oX", "-", ip])
    out = []
    for host in _parse_hosts(xml):
        out.extend(host.get("services", []))
        db.set_host_os(ip, host.get("os"))
    return out


def _nmap_ports_fast(ip: str) -> list[dict]:
    # Только проверка открытых портов (без определения версий) — дёшево, для детекции изменений.
    xml = _nmap(["--top-ports", "100", *_SCAN_LIMITS, "-oX", "-", ip])
    out = []
    for host in _parse_hosts(xml):
        out.extend(host.get("services", []))
    return out


def _nmap_services_deep(ip: str) -> list[dict]:
    # Полный диапазон TCP (-p-): ловит бэкдоры/админ-панели на нестандартных портах,
    # которые скан топ-100 пропускает. version-intensity 0 всё равно называет стандартные порты без
    # медленного полного набора проб; больший лимит на хост, чем у скана топ-100.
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
    targets = _scan_targets(target)
    total = max(len(targets), 1)
    for i, ip in enumerate(targets):
        if not ip:
            continue
        _check_cancel()
        _set(jid, step=tr(f"Глубокий скан портов: {ip}", f"Deep port scan: {ip}"),
             progress=int(90 * (i + 1) / total))
        services = _nmap_services_deep(ip) if NMAP else _mock_services(ip)
        for s in services:
            db.upsert_service(ip, s["port"], s.get("proto", "tcp"),
                              s.get("name"), s.get("product"), s.get("version"))
        db.prune_services(ip, [s["port"] for s in services])
        ports_open = ", ".join(str(p) for p in sorted(s["port"] for s in services))
        log.log(tr(f"{ip}: глубокий скан — порты [{ports_open}]",
                   f"{ip}: deep scan — ports [{ports_open}]") if services
                else tr(f"{ip}: глубокий скан — открытых портов нет",
                        f"{ip}: deep scan — no open ports"), "порты")
    _classify_hosts()
    _risk_review()  # заново оцениваем опасные сервисы по полному набору портов
    _set(jid, progress=100, summary=tr(f"Глубокий скан портов: хостов {total}",
                                        f"Deep port scan: {total} hosts"))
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


# ---- экспозиция IoT: брокер MQTT + отладочный мост ADB ---------------------
# Этих TCP-портов нет в скане топ-100, поэтому пробуем их напрямую минимальным
# рукопожатием протокола. Только обнаружение — команды устройству не шлём никогда.

_IOT_CONNECT = 1.5  # таймаут подключения сокета (с)
_IOT_READ = 2.5     # таймаут чтения ответа (с)


def _probe_mqtt(ip: str, port: int, tls: bool) -> str | None:
    """'anon' if the MQTT broker accepts an anonymous CONNECT, 'auth' if it
    answers but refuses, None if nothing MQTT is listening."""
    # MQTT 3.1.1 CONNECT: чистая сессия, без учётных данных, client id «netauditor».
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
    # CONNACK: byte0 0x20, byte3 = код возврата/причины (0 = принято). Работает
    # и для MQTT 3.1.1, и для 5.0 (5.0 добавляет свойства после, но byte3 остаётся).
    if len(resp) >= 4 and resp[0] == 0x20:
        return "anon" if resp[3] == 0 else "auth"
    return None


def _probe_adb(ip: str, port: int = 5555) -> str | None:
    """'open' if an ADB daemon on 5555 accepts us (CNXN), 'auth' if it requires
    key pairing (AUTH), None otherwise."""
    data = b"host::\x00"
    # ADB A_CNXN: версия, maxdata, длина нагрузки, её контрольная сумма (сумма байт),
    # magic (команда XOR 0xffffffff), всё little-endian.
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
        if cmd == 0x4e584e43:  # CNXN — устройство приняло подключение
            return "open"
        if cmd == 0x48545541:  # AUTH — устройство требует сопряжения по ключу
            return "auth"
    return None


def _mqtt_adb_scan(jid: str, target: str | None = None) -> int:
    """Check every host for an exposed MQTT broker (1883/8883) or ADB debug
    bridge (5555) — both give an attacker control of IoT/Android devices."""
    db.clear_findings("IoT")
    targets = _scan_targets(target)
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
            db.add_finding(ip, "high", "IoT",
                tr("MQTT-брокер без пароля", "MQTT broker with no password"),
                tr("К брокеру MQTT можно подключиться без логина и пароля — любой в сети "
                   "способен читать данные и слать команды устройствам умного дома.",
                   "The MQTT broker accepts connections with no login or password — "
                   "anyone on the network can read data and send commands to smart-home devices."),
                tr("Включите аутентификацию и ACL на брокере; не пробрасывайте порт наружу.",
                   "Enable authentication and ACLs on the broker; don't forward the port outward."))
        elif mq == "auth":
            found += 1
            db.add_finding(ip, "info", "IoT",
                tr("Открыт MQTT-брокер", "MQTT broker open"),
                tr("Найден брокер MQTT; подключение требует логин/пароль — это нормально.",
                   "An MQTT broker was found; connecting requires a login/password — this is fine."),
                tr("Убедитесь, что порт 1883/8883 не доступен из интернета.",
                   "Make sure port 1883/8883 isn't reachable from the internet."))
        adb = _probe_adb(ip)
        if adb == "open":
            found += 1
            db.add_finding(ip, "high", "IoT",
                tr("Открыт ADB (отладка Android)", "ADB open (Android debugging)"),
                tr("Порт 5555 принимает подключение по ADB без подтверждения — это полный "
                   "удалённый доступ к устройству (shell, установка приложений).",
                   "Port 5555 accepts ADB connections without confirmation — this is full "
                   "remote access to the device (shell, installing apps)."),
                tr("Отключите «Отладку по сети» / ADB over TCP на устройстве.",
                   "Turn off \"Wireless debugging\" / ADB over TCP on the device."))
        elif adb == "auth":
            found += 1
            db.add_finding(ip, "medium", "IoT",
                tr("Доступен ADB (требует сопряжения)", "ADB available (requires pairing)"),
                tr("Порт 5555 отвечает по протоколу ADB, но запрашивает сопряжение ключом.",
                   "Port 5555 responds to ADB but requests key pairing."),
                tr("Отключите ADB over TCP, если им не пользуетесь.",
                   "Turn off ADB over TCP if you don't use it."))
    _set(jid, summary=tr(f"MQTT/ADB: проверено {total}, найдено {found}",
                         f"MQTT/ADB: {total} checked, {found} found"))
    log.log(tr(f"MQTT/ADB: проверено {total}, найдено {found}",
               f"MQTT/ADB: {total} checked, {found} found"), "iot")
    return found


# ---- целевой UDP-скан (вручную) -------------------------------------------

_UDP_PORTS = "53,67,68,161,1900"
_UDP_NAMES = {53: "DNS", 161: "SNMP", 1900: "UPnP/SSDP"}
_UDP_NAMES_TR = {67: ("DHCP-сервер", "DHCP server"), 68: ("DHCP-клиент", "DHCP client")}


def _udp_scan(jid: str, target: str | None = None) -> int:
    """Manual nmap -sU on key UDP ports (TCP scans miss these). Only ports that
    actually reply (state 'open') are reported — 'open|filtered' (no answer) is
    dropped by the parser, so no false alarms. Needs root (the service runs as root)."""
    db.clear_findings("UDP")
    if not NMAP:
        _set(jid, summary=tr("UDP-скан недоступен (нет nmap)", "UDP scan unavailable (no nmap)"))
        return 0
    targets = _scan_targets(target)
    total = max(len(targets), 1)
    found = 0
    for i, ip in enumerate(targets):
        if not ip:
            continue
        _check_cancel()
        _set(jid, step=tr(f"UDP-порты: {ip}", f"UDP ports: {ip}"), progress=int(95 * (i + 1) / total))
        xml = _nmap(["-sU", "-p", _UDP_PORTS, "-T4", "--max-retries", "1",
                     "--host-timeout", "120s", "-oX", "-", ip])
        for host in _parse_hosts(xml):
            for s in host.get("services", []):
                if s.get("proto") != "udp":
                    continue
                found += 1
                nm = (_UDP_NAMES.get(s["port"])
                      or (tr(*_UDP_NAMES_TR[s["port"]]) if s["port"] in _UDP_NAMES_TR
                          else (s.get("name") or "")))
                db.add_finding(ip, "info", "UDP",
                    tr(f"Открыт UDP-порт {s['port']} ({nm})", f"Open UDP port {s['port']} ({nm})"),
                    tr("Порт отвечает на запросы по UDP.", "The port responds to UDP requests."),
                    tr("Убедитесь, что служба нужна и не доступна из интернета.",
                       "Make sure the service is needed and not reachable from the internet."))
                log.log(tr(f"{ip}: открыт UDP {s['port']} ({nm})",
                           f"{ip}: open UDP {s['port']} ({nm})"), "порты")
    _set(jid, summary=tr(f"UDP-скан: проверено {total}, открыто {found}",
                         f"UDP scan: {total} checked, {found} open"))
    return found


# ---- проверка рисков (правила по обнаруженным сервисам) ----------------------

# Значения: (severity, (title_ru, title_en), (detail_ru, detail_en), (rec_ru, rec_en)).
# Перевод делается при выводе через tr(), а не здесь: язык задаётся в начале скана.
_RISK_RULES = {
    "telnet": ("high",
               ("Открыт Telnet", "Telnet open"),
               ("Telnet передаёт пароли в открытом виде.",
                "Telnet sends passwords in plain text."),
               ("Отключите Telnet, используйте SSH.", "Disable Telnet, use SSH.")),
    "ftp": ("medium",
            ("Открыт FTP", "FTP open"),
            ("Классический FTP передаёт данные без шифрования.",
             "Classic FTP transfers data without encryption."),
            ("Используйте SFTP/FTPS или отключите, если не нужен.",
             "Use SFTP/FTPS or disable it if not needed.")),
    "microsoft-ds": ("medium",
                     ("Открыт SMB", "SMB open"),
                     ("Файловый доступ SMB доступен по сети. Для NAS/общих папок в "
                      "локальной сети это ожидаемо; опасно, если порт виден из "
                      "интернета или включён старый SMBv1.",
                      "SMB file sharing is reachable over the network. For a NAS/shares "
                      "on the LAN this is expected; dangerous if the port is visible from "
                      "the internet or old SMBv1 is enabled."),
                     ("Не пробрасывайте порт 445 на роутере (доступ только из "
                      "локальной сети) и используйте SMBv2/3. Если на устройстве уже "
                      "выключен SMBv1 — дополнительно делать ничего не нужно.",
                      "Don't forward port 445 on the router (LAN access only) and use "
                      "SMBv2/3. If SMBv1 is already off on the device, nothing more is needed.")),
    "netbios-ssn": ("low",
                    ("Открыт NetBIOS", "NetBIOS open"),
                    ("Устаревший протокол (SMB поверх NetBIOS и разрешение имён).",
                     "Legacy protocol (SMB over NetBIOS and name resolution)."),
                    ("Можно отключить: сетевые диски Windows работают через SMB "
                     "(порт 445), NetBIOS (порт 139) им не нужен — доступ к папкам "
                     "не потеряется. Отключайте, если нет старых устройств.",
                     "Can be disabled: Windows network drives work over SMB (port 445); "
                     "NetBIOS (port 139) isn't needed — share access won't be lost. "
                     "Disable it unless you have old devices.")),
    "ms-wbt-server": ("high",
                      ("Открыт RDP", "RDP open"),
                      ("Удалённый рабочий стол доступен по сети.",
                       "Remote Desktop is reachable over the network."),
                      ("Ограничьте доступ, включите NLA и сложный пароль.",
                       "Restrict access, enable NLA and a strong password.")),
    "upnp": ("medium",
             ("Активен UPnP", "UPnP active"),
             ("UPnP может сам открывать порты наружу.",
              "UPnP can open ports outward by itself."),
             ("Отключите UPnP на роутере, если не требуется.",
              "Disable UPnP on the router if not needed.")),
    "rtsp": ("low",
             ("Открыт RTSP (камера)", "RTSP open (camera)"),
             ("Видеопоток камеры доступен по сети.",
              "The camera video stream is reachable over the network."),
             ("Смените пароль камеры, ограничьте доступ.",
              "Change the camera password, restrict access.")),
}
# Известные порты сопоставляются по НОМЕРУ, а не по имени сервиса nmap — имя
# ненадёжный признак SMB против NetBIOS. На NAS nmap -sV сообщает сервис Samba
# на порту 445 с ИМЕНЕМ сервиса «netbios-ssn», из-за чего 445 иначе показывался как
# "Открыт NetBIOS" with dangerous "можно отключить" advice — disabling 445 kills
# SMB. Для них номер порта важнее имени.
_RISK_PORTS = {3389: "ms-wbt-server", 445: "microsoft-ds", 139: "netbios-ssn"}


def _risk_review() -> None:
    db.clear_findings()
    for s in db.list_services():
        name = (s.get("name") or "").lower()
        key = _RISK_PORTS.get(s.get("port")) or (name if name in _RISK_RULES else None)
        if key and key in _RISK_RULES:
            sev, title, detail, rec = _RISK_RULES[key]
            title, detail, rec = tr(*title), tr(*detail), tr(*rec)
            db.add_finding(s["ip"], sev, "Опасный сервис",
                           tr(f"{title} — порт {s['port']}", f"{title} — port {s['port']}"),
                           detail, rec)


# ---- открытые сетевые шары (анонимный SMB) -----------------------------------
# «Порт 445 открыт» — не то же, что «данные раскрыты». Шара, которую нулевая/гостевая
# сессия может ЧИТАТЬ (или хуже — ПИСАТЬ), означает, что любой в LAN может скачать —
# или изменить/удалить — ваши файлы. Очень часто на домашних NAS/ПК с настройками
# шар по умолчанию. Перечисляем анонимный доступ через nmap (уже есть), только чтение,
# своя сеть. Административные шары (IPC$/ADMIN$/*$) пропускаем — они
# нормальны и не являются утечкой пользовательских данных.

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
        # хост в LAN перечисляет и ipv4, и mac-адреса в произвольном порядке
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


# ---- сетевые принтеры ------------------------------------------------------
# Офисные принтеры часто открывают raw-печать (9100), LPD (515) и IPP (631) без
# аутентификации, так что любой в LAN может печатать, а на многих моделях — читать или
# менять сохранённые задания и настройки. Мы лишь читаем сохранённый список портов из прошлого
# скана сети — без доп. проб — и помечаем открытые службы печати.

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
            None, "info", "Принтеры",
            tr("Принтеров не найдено", "No printers found"),
            tr("В сохранённом списке нет устройств с портами печати (9100/515/631). "
               "Возможно, сеть ещё не просканирована.",
               "The saved list has no devices with printing ports (9100/515/631). "
               "The network may not be scanned yet."),
            tr("Запустите «Сканировать сеть» или «Полное сканирование», затем "
               "повторите проверку.",
               "Run \"Scan network\" or \"Full scan\", then repeat the check."))
        _set(jid, summary=tr("Принтеров не найдено", "No printers found"))
        return 1

    issues = 0
    for i, ip in enumerate(cands):
        _check_cancel()
        h = hosts.get(ip, {})
        name = h.get("name") or h.get("hostname") or h.get("vendor") or ip
        ports = ports_by_ip.get(ip, set())
        _set(jid, step=tr(f"Принтеры: {ip}…", f"Printers: {ip}…"),
             progress=15 + int(75 * i / max(1, len(cands))))
        if 9100 in ports:
            db.add_finding(
                ip, "medium", "Принтеры",
                tr("Открытая печать без пароля (RAW/JetDirect) — порт 9100",
                   "Open printing with no password (RAW/JetDirect) — port 9100"),
                tr(f"{name}: принтер принимает задания на порт 9100 без пароля — "
                   "любой в сети может печатать, а на многих моделях читать или "
                   "менять сохранённые задания и настройки.",
                   f"{name}: the printer accepts jobs on port 9100 with no password — "
                   "anyone on the network can print, and on many models read or change "
                   "stored jobs and settings."),
                tr("Ограничьте доступ к порту 9100 (брандмауэр/ACL) или включите "
                   "защищённую печать на принтере.",
                   "Restrict access to port 9100 (firewall/ACL) or enable secure "
                   "printing on the printer."))
            issues += 1
        if 515 in ports:
            db.add_finding(
                ip, "low", "Принтеры",
                tr("Устаревший протокол печати LPD — порт 515",
                   "Legacy LPD printing protocol — port 515"),
                tr(f"{name}: открыт старый протокол печати LPD (515), обычно без "
                   "аутентификации.",
                   f"{name}: the old LPD printing protocol (515) is open, usually "
                   "without authentication."),
                tr("Отключите LPD, если не используется.", "Disable LPD if not used."))
            issues += 1
        if 631 in ports:
            db.add_finding(
                ip, "low", "Принтеры",
                tr("IPP открыт — порт 631", "IPP open — port 631"),
                tr(f"{name}: доступна печать по IPP (631). Проверьте, что печать и "
                   "веб-администрирование CUPS/принтера закрыты паролем.",
                   f"{name}: IPP printing (631) is available. Make sure printing and "
                   "the CUPS/printer web admin are password-protected."),
                tr("Включите аутентификацию IPP или ограничьте доступ к порту 631.",
                   "Enable IPP authentication or restrict access to port 631."))
            issues += 1
        if h.get("dtype") == "printer" and ({80, 443} & ports) and not (9100 in ports):
            db.add_finding(
                ip, "low", "Принтеры",
                tr("Веб-панель принтера доступна", "Printer web panel reachable"),
                tr(f"{name}: открыта веб-панель управления принтером.",
                   f"{name}: the printer's management web panel is open."),
                tr("Убедитесь, что вход в панель защищён паролем.",
                   "Make sure the panel login is password-protected."))
            issues += 1

    if issues == 0:
        db.add_finding(
            None, "info", "Принтеры",
            tr("Проблем с принтерами не найдено", "No printer problems found"),
            tr(f"Проверено принтеров: {len(cands)}. Открытых служб печати без "
               "пароля не обнаружено.",
               f"Printers checked: {len(cands)}. No open printing services without "
               "a password were found."),
            tr("Хорошо. Держите печать и веб-панель под паролем.",
               "Good. Keep printing and the web panel password-protected."))
    _set(jid, summary=(tr(f"Принтеры: проблем {issues}", f"Printers: {issues} issues") if issues
                       else tr("Принтеры: проблем не найдено", "Printers: no issues found")))
    return max(issues, 1)


def _shares_scan(jid: str, target: str | None = None) -> int:
    db.clear_findings("Папки")
    log.log(tr("Проверка сетевых папок: анонимный доступ к SMB (пассивно)",
               "Network shares check: anonymous SMB access (passive)"), "shares")
    if not NMAP:
        db.add_finding(
            None, "info", "Папки",
            tr("Проверка недоступна", "Check unavailable"),
            tr("На приборе не найден nmap, поэтому проверить доступ к сетевым "
               "папкам нельзя.",
               "nmap wasn't found on the device, so network-share access can't be checked."),
            tr("Установите nmap (sudo apt install nmap).",
               "Install nmap (sudo apt install nmap)."))
        return 1
    hosts = [target] if target else _smb_hosts()
    if not hosts:
        db.add_finding(
            None, "info", "Папки",
            tr("Устройств с общим доступом не найдено", "No devices with shares found"),
            tr("В сохранённом списке нет устройств с открытым SMB (порт 445 или "
               "139). Возможно, сеть ещё не просканирована.",
               "The saved list has no devices with open SMB (port 445 or 139). "
               "The network may not be scanned yet."),
            tr("Запустите «Сканировать сеть», затем повторите проверку папок.",
               "Run \"Scan network\", then repeat the shares check."))
        _set(jid, summary=tr("Сетевых папок с доступом не найдено",
                             "No accessible network shares found"))
        return 1

    n = 0
    total = 0
    for i, ip in enumerate(hosts):
        _check_cancel()
        _set(jid, step=tr(f"Проверка папок {ip}…", f"Checking shares {ip}…"),
             progress=15 + int(75 * i / max(1, len(hosts))))
        xml = _nmap(["-p", "445", *_SCAN_LIMITS, "--script", "smb-enum-shares",
                     "-oX", "-", ip])
        for sip, name, access in _parse_smb_shares(xml):
            total += 1
            if access == "READ/WRITE":
                db.add_finding(
                    sip, "high", "Папки",
                    tr(f"Папка «{name}» открыта на запись всем",
                       f"Folder \"{name}\" is open to everyone for writing"),
                    tr(f"Сетевая папка \\\\{sip}\\{name} доступна без пароля на "
                       "чтение И запись — любой в вашей сети может скачать, изменить "
                       "или удалить файлы в ней.",
                       f"Network share \\\\{sip}\\{name} is accessible without a password "
                       "for read AND write — anyone on your network can download, change "
                       "or delete the files in it."),
                    tr("Закройте анонимный доступ: включите вход по паролю для этой "
                       "папки или уберите её из общего доступа.",
                       "Close anonymous access: require a password login for this share "
                       "or remove it from sharing."))
            else:
                db.add_finding(
                    sip, "medium", "Папки",
                    tr(f"Папка «{name}» открыта на чтение всем",
                       f"Folder \"{name}\" is open to everyone for reading"),
                    tr(f"Сетевая папка \\\\{sip}\\{name} доступна без пароля на "
                       "чтение — любой в вашей сети может скачать её содержимое.",
                       f"Network share \\\\{sip}\\{name} is accessible without a password "
                       "for reading — anyone on your network can download its contents."),
                    tr("Включите вход по паролю для этой папки или ограничьте доступ "
                       "конкретным пользователям.",
                       "Require a password login for this share or restrict access to "
                       "specific users."))
            n += 1

    if total == 0:
        db.add_finding(
            None, "info", "Папки",
            tr("Открытых сетевых папок не найдено", "No open network shares found"),
            tr(f"Проверено устройств с общим доступом: {len(hosts)}. Папок, "
               "доступных без пароля, не обнаружено.",
               f"Devices with sharing checked: {len(hosts)}. No folders accessible "
               "without a password were found."),
            tr("Хорошо. Держите общий доступ под паролем.",
               "Good. Keep sharing password-protected."))
        n += 1

    _set(jid, summary=(tr(f"Открытых папок без пароля: {total}",
                          f"Open shares without password: {total}") if total
                       else tr("Открытых папок не найдено", "No open shares found")))
    return n


# ---- открытые камеры / видеопотоки без аутентификации --------------------------
# Камера, чей RTSP-поток или снимок доступен БЕЗ пароля, означает, что
# любой в сети может смотреть за вашим домом. Помечаем RTSP (554/8554) и типичные
# HTTP-эндпоинты снимков, отвечающие без аутентификации. Шлём только
# запрос чтения (DESCRIBE / GET) и НИКОГДА не пробуем учётные данные — если устройство
# просит пароль (401) — это хороший случай. Только своя сеть.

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
    log.log(tr("Проверка камер: доступ к RTSP/снимкам без пароля",
               "Camera check: RTSP/snapshot access without a password"), "cameras")
    targets = ([{"ip": target, "ports": set(_RTSP_PORTS) | set(_SNAP_PORTS),
                 "cam": True}] if target else _camera_targets())
    if not targets:
        db.add_finding(
            None, "info", "Камеры",
            tr("Камеры в сети не найдены", "No cameras found on the network"),
            tr("Среди известных устройств нет камер и открытых RTSP-портов (554). "
               "Возможно, сеть ещё не просканирована или камер нет.",
               "Among known devices there are no cameras and no open RTSP ports (554). "
               "The network may not be scanned yet, or there are no cameras."),
            tr("Запустите «Сканировать сеть», затем повторите проверку.",
               "Run \"Scan network\", then repeat the check."))
        _set(jid, summary=tr("Камеры не найдены", "No cameras found"))
        return 1

    n = 0
    open_cnt = 0
    for i, t in enumerate(targets):
        ip = t["ip"]
        _check_cancel()
        _set(jid, step=tr(f"Проверка камеры {ip}…", f"Checking camera {ip}…"),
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
                    ip, "high", "Камеры",
                    tr("Видеопоток камеры открыт без пароля",
                       "Camera video stream open without a password"),
                    tr(f"RTSP-поток rtsp://{ip}:{port}{res} отдаётся без пароля — "
                       "любой в вашей сети может смотреть камеру в реальном времени.",
                       f"The RTSP stream rtsp://{ip}:{port}{res} is served without a "
                       "password — anyone on your network can watch the camera live."),
                    tr("Включите на камере обязательную авторизацию (логин и "
                       "пароль) для RTSP и смените пароль по умолчанию.",
                       "Require authentication (login and password) for RTSP on the "
                       "camera and change the default password."))
                n += 1
            elif res == "__auth__":
                protected = True

        for port in sorted(snap_ports):
            res = _http_snapshot_open(ip, port)
            if res and res != "__auth__":
                open_cnt += 1
                open_here = True
                db.add_finding(
                    ip, "high", "Камеры",
                    tr("Снимок с камеры доступен без пароля",
                       "Camera snapshot available without a password"),
                    tr(f"Кадр с камеры по адресу http://{ip}:{port}{res} отдаётся "
                       "без пароля — изображение с камеры видно любому в сети.",
                       f"A camera frame at http://{ip}:{port}{res} is served without a "
                       "password — the camera image is visible to anyone on the network."),
                    tr("Включите на камере обязательную авторизацию для веб-доступа "
                       "и смените пароль по умолчанию.",
                       "Require authentication for web access on the camera and change "
                       "the default password."))
                n += 1
            elif res == "__auth__":
                protected = True

        if not open_here and protected:
            db.add_finding(
                ip, "info", "Камеры",
                tr("Камера защищена паролем", "Camera is password-protected"),
                tr(f"Камера {ip} запрашивает пароль для доступа к видео — это верно.",
                   f"Camera {ip} asks for a password to access the video — this is correct."),
                tr("Убедитесь, что пароль не заводской.",
                   "Make sure the password isn't the factory default."))
            n += 1

    if open_cnt == 0 and n == 0:
        db.add_finding(
            None, "info", "Камеры",
            tr("Открытых камер не найдено", "No open cameras found"),
            tr(f"Проверено устройств: {len(targets)}. Потоков и снимков, доступных "
               "без пароля, не обнаружено.",
               f"Devices checked: {len(targets)}. No streams or snapshots accessible "
               "without a password were found."),
            tr("Хорошо. Держите на камерах обязательную авторизацию.",
               "Good. Keep authentication required on cameras."))
        n += 1

    _set(jid, summary=(tr(f"Открытых камер: {open_cnt}", f"Open cameras: {open_cnt}") if open_cnt
                       else tr("Открытых камер не найдено", "No open cameras found")))
    return n

__all__ = ['_IOT_CONNECT', '_IOT_READ', '_PRINT_PORTS', '_RISK_PORTS', '_RISK_RULES', '_RTSP_PATHS', '_RTSP_PORTS', '_SCAN_LIMITS', '_SNAP_PATHS', '_SNAP_PORTS', '_UDP_NAMES', '_UDP_PORTS', '_camera_targets', '_cameras_scan', '_deep_ports_scan', '_http_snapshot_open', '_mock_services', '_mqtt_adb_scan', '_nmap_ports_fast', '_nmap_services', '_nmap_services_deep', '_parse_smb_shares', '_printers_scan', '_probe_adb', '_probe_mqtt', '_risk_review', '_rtsp_describe', '_rtsp_open_path', '_scan_ports', '_shares_scan', '_smb_hosts', '_udp_scan']
