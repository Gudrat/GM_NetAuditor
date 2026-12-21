# Автор: Гудрат Мехдиев
# Версия проекта: см. app/__init__.py
"""Скан уязвимостей (NSE) и гигиена роутера/шлюза (TLS, SNMP, UPnP)."""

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
from ._core import NMAP, OPENSSL, _check_cancel, _nmap, _scan_targets, _set
from .discovery import _discover
from .passwords import _creds_from_output
from .ports_services import _SCAN_LIMITS, _mock_services, _nmap_ports_fast, _risk_review, _scan_ports

# ---- скан уязвимостей (NSE-скрипты обнаружения) ----------------------------

# Безопасные NSE-скрипты только для обнаружения (без эксплуатации и брутфорса). nmap
# запускает каждый лишь против портов, где совпадает сервис, поэтому передать весь
# набор нормально. `vulners` (онлайн-поиск CVE) намеренно не включён — он
# отправил бы версии сервисов на внешний сайт.
_VULN_SCRIPTS = ",".join([
    "ssl-enum-ciphers", "ssh2-enum-algos", "ftp-anon",
    "smb-protocols", "smb-security-mode", "smb2-security-mode",
    "smb-vuln-ms17-010", "rdp-enum-encryption", "http-methods", "vnc-info",
])

# Порты / имена сервисов, с которыми скрипты выше реально могут работать. Хост, чьи
# открытые порты не совпадают ни с одним из них, скриптам нечего дать, поэтому мы его пропускаем,
# а не жжём таймаут на хост — главное ускорение на IoT-устройствах, которые
# открывают лишь один нестандартный высокий порт. Совпадение по порту ИЛИ по имени сервиса, которое
# -sV скана портов уже определил, так что известный сервис на необычном порту тоже считается.
_VULN_PORTS = {21, 22, 80, 139, 443, 445, 3389, 5900, 5901,
               8000, 8008, 8080, 8081, 8181, 8443, 8888, 993, 995}
_VULN_SVCS = {"ssh", "ftp", "microsoft-ds", "netbios-ssn", "ms-wbt-server",
              "rdp", "vnc", "http", "https", "http-proxy", "http-alt", "ssl"}


def _vuln_scan(jid: str, target: str | None) -> int:
    # Убеждаемся, что есть что сканировать: обнаружение + скан портов, если БД пуста.
    hosts = db.list_hosts()
    if not hosts:
        _set(jid, step=tr("Обнаружение устройств…", "Discovering devices…"), progress=8)
        _discover(target or netinfo.guess_subnet(), jid)
        hosts = db.list_hosts()
    if not db.list_services():
        _set(jid, step=tr("Сканирование портов…", "Scanning ports…"), progress=25)
        _scan_ports(jid, None)

    # Базовые находки по правилам сервисов (это стирает старые находки); находки
    # NSE добавляются следом, чтобы оба вида показывались вместе.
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
    targets = _scan_targets(target)
    total = max(len(targets), 1)
    found = 0
    for i, ip in enumerate(targets):
        if not ip:
            continue
        _check_cancel()
        # Только порты, с которыми могут работать скрипты — остальные (и целые хосты
        # без таких) пропускаем, чтобы не тратить таймаут хоста на, например, одинокий порт 7070.
        ports = sorted({s["port"] for s in db.list_services(ip)
                        if s["port"] in _VULN_PORTS
                        or (s.get("name") or "").lower() in _VULN_SVCS})
        if not ports:
            continue
        _set(jid, step=tr(f"Проверка уязвимостей: {ip}", f"Vulnerability check: {ip}"),
             progress=40 + int(55 * i / total))
        # NSE-скрипты бывают медленными; ограничиваем каждый хост, чтобы один застрявший не связал
        # весь скан уязвимостей на минуты (180с — NSE нужно больше, чем 90с,
        # используемые для обычных сканов портов). version-intensity 2 совпадает со сканом портов:
        # достаточно для скриптов, намного быстрее дефолта -sV (7).
        xml = _nmap(["-sV", "--version-intensity", "2", "-T4", "--max-retries", "1",
                     "--host-timeout", "180s", "--script", _VULN_SCRIPTS,
                     "-p", ",".join(str(p) for p in ports), "-oX", "-", ip])
        found += _parse_vuln(xml)
        # Гигиена TLS-сертификатов на HTTPS-портах (срок / самоподписанный), через openssl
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
        # Собираем (порт, id-скрипта, вывод) из port- и host-скриптов.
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
            where = (tr(f" — порт {portid}", f" — port {portid}") if portid else "")
            # Роутеры/точки TP-Link держат SSH (22) только для приложения Tether и не
            # дают менять его SSH-алгоритмы, поэтому находка о слабом алгоритме там
            # информационная, а не исправимая проблема низкой важности.
            if portid == 22 and sid == "ssh2-enum-algos" and "tp-link" in vendors.get(ip, "").lower():
                sev = "info"
                detail += tr(" Порт 22 на устройствах TP-Link зарезервирован для приложения Tether.",
                             " Port 22 on TP-Link devices is reserved for the Tether app.")
                rec = tr("Действий не требуется: порт 22 обслуживает приложение TP-Link Tether, его настройки SSH изменить нельзя.",
                         "No action needed: port 22 serves the TP-Link Tether app and its SSH settings can't be changed.")
            db.add_finding(ip, sev, "Уязвимость", f"{title}{where}", detail, rec)
            added += 1
    return added


def _vuln_finding(sid: str, out: str) -> tuple[str, str, str, str] | None:
    """Map one script id + output to a finding, or None if nothing notable."""
    low = out.lower()

    # Любой скрипт *-vuln-*, подтверждающий уязвимость: общая находка высокой важности.
    if "vulnerable" in low and "not vulnerable" not in low:
        snippet = " ".join(out.split())[:200]
        return ("high",
                tr(f"Подтверждённая уязвимость ({sid})", f"Confirmed vulnerability ({sid})"),
                snippet,
                tr("Обновите прошивку/ПО устройства до актуальной версии.",
                   "Update the device firmware/software to the current version."))

    if sid == "ssl-enum-ciphers":
        weak = [w for w in ("sslv3", "tlsv1.0", "tlsv1.1", "rc4", "export",
                            " md5", "des-cbc") if w in low]
        grade_weak = any(f"least strength: {g}" in low for g in ("c", "d", "e", "f"))
        if weak or grade_weak:
            weak_list = ", ".join(sorted(set(weak)))
            return ("medium",
                    tr("Слабое шифрование TLS/SSL", "Weak TLS/SSL encryption"),
                    tr("Поддерживаются устаревшие протоколы или слабые шифры: "
                       + (weak_list or "низкая оценка стойкости") + ".",
                       "Outdated protocols or weak ciphers are supported: "
                       + (weak_list or "low strength grade") + "."),
                    tr("Отключите SSLv3/TLS 1.0/1.1 и слабые шифры, оставьте TLS 1.2+.",
                       "Disable SSLv3/TLS 1.0/1.1 and weak ciphers, keep TLS 1.2+."))
        return None

    if sid == "ssh2-enum-algos":
        weak = [w for w in ("diffie-hellman-group1-sha1", "ssh-rsa", "arcfour",
                            "hmac-md5", "hmac-sha1", "-cbc") if w in low]
        if weak:
            weak_list = ", ".join(sorted(set(weak)))
            return ("low",
                    tr("Устаревшие алгоритмы SSH", "Outdated SSH algorithms"),
                    tr("Сервер SSH поддерживает слабые алгоритмы: " + weak_list + ".",
                       "The SSH server supports weak algorithms: " + weak_list + "."),
                    tr("Отключите устаревшие алгоритмы в настройках SSH-сервера.",
                       "Disable outdated algorithms in the SSH server settings."))
        return None

    if sid == "ftp-anon" and "anonymous ftp login allowed" in low:
        return ("high",
                tr("Анонимный вход по FTP", "Anonymous FTP login"),
                tr("FTP-сервер разрешает вход без пароля (anonymous).",
                   "The FTP server allows login without a password (anonymous)."),
                tr("Запретите анонимный доступ или отключите FTP.",
                   "Disable anonymous access or turn off FTP."))

    if sid in ("smb-security-mode", "smb2-security-mode") and (
            "signing: disabled" in low or "not required" in low
            or "message signing enabled but not required" in low):
        return ("medium",
                tr("SMB без обязательной подписи", "SMB without required signing"),
                tr("Подпись SMB не требуется — возможны атаки «человек посередине».",
                   "SMB signing isn't required — man-in-the-middle attacks are possible."),
                tr("Включите обязательную подпись SMB.", "Require SMB signing."))

    if sid == "smb-protocols" and ("smbv1" in low or "nt lm 0.12" in low):
        return ("high",
                tr("Включён устаревший SMBv1", "Legacy SMBv1 is enabled"),
                tr("Протокол SMBv1 небезопасен (EternalBlue и др.).",
                   "The SMBv1 protocol is insecure (EternalBlue and others)."),
                tr("Отключите SMBv1, используйте SMBv2/3.", "Disable SMBv1, use SMBv2/3."))

    if sid == "rdp-enum-encryption" and ("ssl: false" in low
            or "security layer: rdp" in low or "native rdp" in low):
        return ("medium",
                tr("Слабое шифрование RDP", "Weak RDP encryption"),
                tr("RDP использует устаревший уровень безопасности без TLS.",
                   "RDP uses an outdated security layer without TLS."),
                tr("Включите уровень безопасности TLS/NLA для RDP.",
                   "Enable the TLS/NLA security layer for RDP."))

    if sid == "http-methods":
        risky = [m for m in ("put", "delete", "trace", "connect") if m in low]
        if "potentially risky methods" in low or risky:
            methods = ", ".join(m.upper() for m in risky)
            return ("low",
                    tr("Опасные HTTP-методы", "Risky HTTP methods"),
                    tr("Веб-сервер допускает методы: " + (methods or "см. детали") + ".",
                       "The web server allows methods: " + (methods or "see details") + "."),
                    tr("Отключите неиспользуемые HTTP-методы на сервере.",
                       "Disable unused HTTP methods on the server."))
        return None

    if sid == "vnc-info":
        return ("medium",
                tr("Открыт VNC", "VNC open"),
                tr("Удалённый рабочий стол VNC доступен по сети.",
                   "VNC remote desktop is reachable over the network."),
                tr("Ограничьте доступ к VNC, задайте сложный пароль или отключите.",
                   "Restrict VNC access, set a strong password, or disable it."))

    return None


def _mock_vuln() -> None:
    """Demo findings when nmap is absent, so the UI has believable data."""
    hosts = db.list_hosts()
    if not hosts:
        return
    ips = [h["ip"] for h in hosts]
    samples = [
        (0, "high",
         tr("Подтверждённая уязвимость (smb-vuln-ms17-010) — порт 445",
            "Confirmed vulnerability (smb-vuln-ms17-010) — port 445"),
         "State: VULNERABLE (MS17-010, EternalBlue).",
         tr("Обновите Windows, отключите SMBv1.", "Update Windows, disable SMBv1.")),
        (1, "medium",
         tr("Слабое шифрование TLS/SSL — порт 443", "Weak TLS/SSL encryption — port 443"),
         tr("Поддерживаются устаревшие протоколы: tlsv1.0, rc4.",
            "Outdated protocols are supported: tlsv1.0, rc4."),
         tr("Отключите TLS 1.0/1.1 и слабые шифры, оставьте TLS 1.2+.",
            "Disable TLS 1.0/1.1 and weak ciphers, keep TLS 1.2+.")),
        (2, "high",
         tr("Анонимный вход по FTP — порт 21", "Anonymous FTP login — port 21"),
         tr("FTP-сервер разрешает вход без пароля (anonymous).",
            "The FTP server allows login without a password (anonymous)."),
         tr("Запретите анонимный доступ или отключите FTP.",
            "Disable anonymous access or turn off FTP.")),
        (3, "low",
         tr("Устаревшие алгоритмы SSH — порт 22", "Outdated SSH algorithms — port 22"),
         tr("Сервер SSH поддерживает слабые алгоритмы: hmac-sha1, ssh-rsa.",
            "The SSH server supports weak algorithms: hmac-sha1, ssh-rsa."),
         tr("Отключите устаревшие алгоритмы в настройках SSH-сервера.",
            "Disable outdated algorithms in the SSH server settings.")),
    ]
    for idx, sev, title, detail, rec in samples:
        db.add_finding(ips[idx % len(ips)], sev, "Уязвимость", title, detail, rec)


# ---- гигиена роутера / шлюза ---------------------------------------------------

# Открытые порты, важные именно на шлюзе.
# Значения: (severity, (title_ru, title_en), (detail_ru, detail_en), (rec_ru, rec_en)).
_ROUTER_PORT_RULES = {
    23:   ("high",
           ("Telnet на роутере", "Telnet on the router"),
           ("Управление роутером по Telnet идёт без шифрования.",
            "Router management over Telnet is unencrypted."),
           ("Отключите Telnet на роутере.", "Disable Telnet on the router.")),
    21:   ("medium",
           ("FTP на роутере", "FTP on the router"),
           ("На роутере открыт FTP.", "FTP is open on the router."),
           ("Отключите FTP на роутере, если не используете.",
            "Disable FTP on the router if you don't use it.")),
    80:   ("low",
           ("Веб-панель роутера по HTTP", "Router web panel over HTTP"),
           ("Админка роутера доступна по незашифрованному HTTP.",
            "The router admin panel is reachable over unencrypted HTTP."),
           ("Открывайте админку роутера только по HTTPS.",
            "Access the router admin panel over HTTPS only.")),
    1900: ("medium",
           ("UPnP на роутере", "UPnP on the router"),
           ("UPnP позволяет устройствам самим открывать порты наружу.",
            "UPnP lets devices open ports outward by themselves."),
           ("Отключите UPnP на роутере, если он не нужен.",
            "Disable UPnP on the router if not needed.")),
}


def _http_redirects_to_https(ip: str, timeout: float = 4.0) -> bool:
    """True if the device's plain-HTTP port (80) only redirects to HTTPS, so the
    admin panel isn't actually served unencrypted (common on routers with
    «Local Management via HTTPS» on — port 80 stays open just for the redirect)."""
    try:
        c = http.client.HTTPConnection(ip, 80, timeout=timeout)
        c.request("GET", "/")
        r = c.getresponse()                       # http.client никогда не следует за редиректами сам
        loc = (r.getheader("Location") or "").lower()
        c.close()
        return r.status in (301, 302, 303, 307, 308) and loc.startswith("https")
    except (OSError, http.client.HTTPException):
        return False


def _router_check(jid: str, target: str | None = None) -> int:
    gw = target or netinfo.guess_gateway()
    db.clear_findings("Роутер")
    if not gw:
        db.add_finding(None, "info", "Роутер",
                       tr("Шлюз не определён", "Gateway not determined"),
                       tr("Не удалось определить адрес роутера.",
                          "Could not determine the router address."),
                       tr("Проверьте подключение прибора к сети.",
                          "Check the device's network connection."))
        _set(jid, progress=90)
        return 0

    _set(jid, step=tr(f"Сканирование роутера {gw}…", f"Scanning router {gw}…"), progress=25)
    db.upsert_host(gw)
    services = _nmap_ports_fast(gw) if NMAP else _mock_services(gw)
    for s in services:
        db.upsert_service(gw, s["port"], s.get("proto", "tcp"),
                          s.get("name"), s.get("product"), s.get("version"))
    db.prune_services(gw, [s["port"] for s in services])  # убираем теперь закрытые порты

    found = 0
    seen = {s["port"] for s in services}
    for port, (sev, title, detail, rec) in _ROUTER_PORT_RULES.items():
        if port in seen:
            if port == 80 and _http_redirects_to_https(gw):
                continue  # порт 80 только перенаправляет на HTTPS — панель не на обычном HTTP
            title, detail, rec = tr(*title), tr(*detail), tr(*rec)
            db.add_finding(gw, sev, "Роутер",
                           tr(f"{title} — порт {port}", f"{title} — port {port}"),
                           detail, rec)
            found += 1

    ports = sorted(seen)
    if NMAP and ports:
        _set(jid, step=tr("Проверки роутера…", "Router checks…"), progress=60)
        xml = _nmap(["-sV", "--version-intensity", "2", *_SCAN_LIMITS,
                     "--script", "http-default-accounts,ssl-enum-ciphers,http-methods",
                     "-p", ",".join(str(p) for p in ports), "-oX", "-", gw])
        found += _parse_router_nse(gw, xml)

    _check_cancel()
    _set(jid, step=tr("Проверка SNMP…", "Checking SNMP…"), progress=78)
    found += _snmp_check(gw)
    _check_cancel()
    _set(jid, step=tr("Аудит проброса портов (UPnP)…", "Port-forwarding audit (UPnP)…"), progress=88)
    found += _upnp_check(gw)

    if not found:
        db.add_finding(gw, "info", "Роутер",
                       tr("Явных проблем на роутере не найдено",
                          "No obvious router problems found"),
                       tr(f"Базовые проверки роутера {gw} пройдены.",
                          f"Basic checks of router {gw} passed."),
                       tr("Регулярно обновляйте прошивку роутера.",
                          "Update the router firmware regularly."))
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
                            gw, "high", "Роутер",
                            tr("Заводской пароль на роутере", "Default password on the router"),
                            tr(f"Веб-панель роутера {dev}принимает заводской вход ({pair}).",
                               f"The router web panel {dev}accepts the default login ({pair})."),
                            tr("Срочно смените логин и пароль роутера.",
                               "Change the router login and password immediately."))
                        added += 1
                else:
                    f = _vuln_finding(sid, out)
                    if f:
                        sev, title, detail, rec = f
                        db.add_finding(gw, sev, "Роутер",
                                       tr(f"{title} — порт {portid}", f"{title} — port {portid}"),
                                       detail, rec)
                        added += 1
    return added


# ---- доп. целевые проверки: SNMP-community, TLS-сертификаты, карты портов UPnP -------

def _ber(tag: int, content: bytes) -> bytes:
    return bytes([tag, len(content)]) + content  # короткая форма длины (все < 128)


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
        return bool(data) and data[:1] == b"\x30"       # получен ответ SNMP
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
    rw = tr(" (включая 'private' — возможна и запись настроек!)",
            " (including 'private' — settings may be writable too!)") if "private" in weak else ""
    db.add_finding(
        gw, "high", "Роутер",
        tr("Открыт SNMP со стандартным паролем", "SNMP open with a default password"),
        tr(f"Роутер {gw} отвечает по SNMP на заводские строки доступа: "
           f"{', '.join(weak)}{rw}. Через SNMP можно вычитать (а иногда и менять) "
           "настройки устройства по сети.",
           f"Router {gw} answers SNMP on default community strings: "
           f"{', '.join(weak)}{rw}. SNMP can read (and sometimes change) the device "
           "settings over the network."),
        tr("Отключите SNMP, если он не нужен; иначе смените community-строки на "
           "сложные и ограничьте доступ к порту 161/UDP.",
           "Disable SNMP if not needed; otherwise change the community strings to "
           "complex ones and restrict access to port 161/UDP."))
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
                ip, "medium", "Уязвимость",
                tr(f"Просроченный TLS-сертификат — порт {port}",
                   f"Expired TLS certificate — port {port}"),
                tr(f"Сертификат HTTPS на {ip}:{port} истёк ({not_after}). Браузеры "
                   "будут ругаться, а устаревший сертификат проще подделать.",
                   f"The HTTPS certificate on {ip}:{port} has expired ({not_after}). "
                   "Browsers will complain, and an expired certificate is easier to forge."),
                tr("Обновите/перевыпустите сертификат устройства.",
                   "Renew/reissue the device certificate."))
            added += 1
        elif days < 30:
            db.add_finding(
                ip, "low", "Уязвимость",
                tr(f"TLS-сертификат скоро истечёт — порт {port}",
                   f"TLS certificate expiring soon — port {port}"),
                tr(f"Сертификат HTTPS на {ip}:{port} истекает через {days} дн. "
                   f"({not_after}).",
                   f"The HTTPS certificate on {ip}:{port} expires in {days} days "
                   f"({not_after})."),
                tr("Перевыпустите сертификат заранее.", "Reissue the certificate in advance."))
            added += 1
    if issuer and subject and issuer == subject:
        db.add_finding(
            ip, "info", "Уязвимость",
            tr(f"Самоподписанный TLS-сертификат — порт {port}",
               f"Self-signed TLS certificate — port {port}"),
            tr(f"HTTPS на {ip}:{port} использует самоподписанный сертификат "
               "(издатель совпадает с владельцем). Для домашних роутеров/NAS это "
               "обычное дело, но соединение невозможно проверить на подлинность.",
               f"HTTPS on {ip}:{port} uses a self-signed certificate (issuer equals "
               "subject). For home routers/NAS this is common, but the connection's "
               "authenticity can't be verified."),
            tr("По возможности установите доверенный сертификат; на своих "
               "устройствах принимайте такой сертификат осознанно.",
               "Install a trusted certificate if possible; on your own devices accept "
               "such a certificate knowingly."))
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
    for host, url in found:               # предпочитаем собственный IGD шлюза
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
        return None          # SpecifiedArrayIndexInvalid → за последней записью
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
            gw, "low", "Роутер",
            tr("UPnP включён (проброшенных портов нет)",
               "UPnP enabled (no forwarded ports)"),
            tr(f"Роутер {gw} разрешает устройствам открывать порты наружу через "
               "UPnP, но сейчас проброшенных портов нет. UPnP опасен тем, что любая "
               "программа может молча открыть порт в интернет.",
               f"Router {gw} lets devices open ports outward via UPnP, but there are "
               "no forwarded ports right now. UPnP is dangerous because any program "
               "can silently open a port to the internet."),
            tr("Отключите UPnP на роутере, если он не нужен.",
               "Disable UPnP on the router if not needed."))
        return 1
    lines = []
    for m in maps[:20]:
        lines.append(f"{m['proto']} :{m['ext']} → {m['client']}:{m['iport']}"
                     + (f" ({m['desc']})" if m['desc'] else ""))
    db.add_finding(
        gw, "high", "Роутер",
        tr(f"Порты открыты наружу через UPnP: {len(maps)}",
           f"Ports opened outward via UPnP: {len(maps)}"),
        tr(f"Роутер {gw} пробрасывает из интернета внутрь сети: " + "; ".join(lines)
           + ". Каждый такой порт — вход в вашу сеть снаружи, часто открытый "
           "устройством автоматически без вашего ведома.",
           f"Router {gw} forwards from the internet into the network: " + "; ".join(lines)
           + ". Each such port is a way into your network from outside, often opened "
           "by a device automatically without your knowledge."),
        tr("Проверьте каждый проброс: ненужные удалите на роутере; если не "
           "пользуетесь пробросом портов — отключите UPnP полностью.",
           "Review each forward: remove unneeded ones on the router; if you don't use "
           "port forwarding, disable UPnP entirely."))
    return 1

__all__ = ['_ROUTER_PORT_RULES', '_VULN_PORTS', '_VULN_SCRIPTS', '_VULN_SVCS', '_ber', '_between', '_cert_days_left', '_http_redirects_to_https', '_mock_vuln', '_parse_router_nse', '_parse_vuln', '_router_check', '_snmp_check', '_snmp_open', '_ssdp_igd', '_tls_cert_findings', '_upnp_check', '_upnp_get_mapping', '_upnp_wan_service', '_vuln_finding', '_vuln_nse', '_vuln_scan', '_xml_val']
