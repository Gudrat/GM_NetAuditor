# Автор: Гудрат Мехдиев
# Версия проекта: см. app/__init__.py
"""Защита от MITM: ARP/шлюз, чужой DHCP, целостность и гигиена DNS."""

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
from ._core import IP, NMCLI, PING, _check_cancel, _set
from .wifi import _mac_octets

# ---- защита от MITM (ARP-спуф / целостность шлюза, чужой DHCP, DNS) ------
#
# Защитно, в пределах LAN. Три пассивные/клиентские проверки, ловящие
# «человека посередине» в домашней сети — атаки, которые хостовый фаервол/антивирус
# не видит, потому что они идут ниже ОС (L2/L3 на проводе):
#   1) ARP / целостность шлюза — изменился ли MAC шлюза (ARP-спуфинг)
#      и отвечает ли один MAC за несколько IP (классическое ARP-отравление)?
#   2) Чужой DHCP — обычный DHCPDISCOVER (который шлёт каждое устройство при подключении,
#      никогда не REQUEST, поэтому аренда не берётся) и помечаем любой DHCP-сервер,
#      не являющийся шлюзом.
#   3) Целостность DNS — какие резолверы раздаёт сеть и не разрешается ли
#      известный публичный домен в LAN/loopback-адрес (перехват).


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
    log.log(tr("Проверка защиты от MITM: ARP/шлюз, DHCP, DNS",
               "MITM protection check: ARP/gateway, DHCP, DNS"), "mitm")
    n = 0
    _set(jid, step=tr("Проверка ARP и MAC шлюза…", "Checking ARP and gateway MAC…"), progress=20)
    n += _mitm_arp(jid)
    _check_cancel()
    _set(jid, step=tr("Поиск посторонних DHCP-серверов…", "Looking for rogue DHCP servers…"), progress=55)
    n += _mitm_dhcp(jid)
    _check_cancel()
    _set(jid, step=tr("Проверка целостности DNS…", "Checking DNS integrity…"), progress=85)
    n += _mitm_dns(jid)
    _set(jid, progress=97)
    return n


def _mitm_arp(jid: str) -> int:
    gw = netinfo.guess_gateway()
    if not IP:
        db.add_finding(None, "info", "MITM",
                       tr("Проверка ARP недоступна", "ARP check unavailable"),
                       tr("На приборе нет утилиты «ip» для чтения ARP-таблицы.",
                          "The device has no \"ip\" tool to read the ARP table."),
                       tr("Установите пакет iproute2.", "Install the iproute2 package."))
        return 1
    neigh = _ip_neigh()
    gw_macs = sorted({m for ip, m, st in neigh if ip == gw})
    if not gw_macs and PING:  # таблица может быть пустой — пингуем шлюз один раз
        try:
            subprocess.run([PING, "-c", "1", "-W", "1", gw],
                           capture_output=True, timeout=5)
        except (OSError, subprocess.SubprocessError):
            pass
        neigh = _ip_neigh()
        gw_macs = sorted({m for ip, m, st in neigh if ip == gw})

    added = 0
    # 1) MAC шлюза против сохранённого эталона
    base = db.get_state("gw_mac_baseline") or ""
    cur = gw_macs[0] if gw_macs else None
    if not cur:
        db.add_finding(None, "info", "MITM",
                       tr("MAC шлюза не определён", "Gateway MAC not determined"),
                       tr(f"Не удалось прочитать MAC шлюза {gw} из ARP-таблицы.",
                          f"Could not read the gateway MAC {gw} from the ARP table."),
                       tr("Убедитесь, что прибор в той же сети, что и шлюз.",
                          "Make sure the device is on the same network as the gateway."))
        added += 1
    elif len(gw_macs) > 1:
        db.add_finding(
            None, "high", "MITM",
            tr("У шлюза несколько MAC-адресов", "The gateway has several MAC addresses"),
            tr(f"Шлюз {gw} отвечает с разных MAC: {', '.join(gw_macs)}. Это сильный "
               "признак ARP-спуфинга — кто-то выдаёт себя за ваш роутер, чтобы "
               "перехватывать трафик.",
               f"Gateway {gw} answers from different MACs: {', '.join(gw_macs)}. This is a "
               "strong sign of ARP spoofing — someone is impersonating your router to "
               "intercept traffic."),
            tr("Отключите подозрительные устройства; на роутере/ПК включите "
               "статические ARP-записи для шлюза; смените пароль Wi-Fi.",
               "Disconnect suspicious devices; set static ARP entries for the gateway "
               "on the router/PC; change the Wi-Fi password."))
        added += 1
    elif not base:
        db.set_state("gw_mac_baseline", cur)
        db.add_finding(
            None, "info", "MITM",
            tr("Эталон MAC шлюза сохранён", "Gateway MAC baseline saved"),
            tr(f"Запомнил MAC шлюза {gw}: {cur}. При следующих проверках прибор "
               "сравнит текущий MAC с этим эталоном и предупредит о подмене.",
               f"Recorded the gateway MAC {gw}: {cur}. On future checks the device "
               "will compare the current MAC with this baseline and warn about spoofing."),
            tr("Действий не требуется.", "No action needed."))
        added += 1
    elif cur != base:
        db.add_finding(
            None, "high", "MITM",
            tr("MAC шлюза изменился — возможен ARP-спуфинг",
               "Gateway MAC changed — possible ARP spoofing"),
            tr(f"MAC шлюза {gw} сейчас {cur}, а в эталоне был {base}. Смена MAC "
               "шлюза — типичный признак атаки «человек посередине».",
               f"The gateway MAC {gw} is now {cur}, baseline was {base}. A changed "
               "gateway MAC is a typical sign of a man-in-the-middle attack."),
            tr("Если вы меняли роутер — нажмите «Очистить историю» в этом модуле и "
               "запустите проверку снова (эталон перезапишется). Иначе найдите "
               "постороннее устройство и отключите его.",
               "If you changed the router, tap \"Clear history\" in this module and "
               "run the check again (the baseline is rewritten). Otherwise find the "
               "foreign device and disconnect it."))
        added += 1
    else:
        db.add_finding(
            None, "info", "MITM",
            tr("MAC шлюза не менялся", "Gateway MAC unchanged"),
            tr(f"MAC шлюза {gw} ({cur}) совпадает с эталоном — подмены не видно.",
               f"The gateway MAC {gw} ({cur}) matches the baseline — no spoofing visible."),
            tr("Действий не требуется.", "No action needed."))
        added += 1

    # 2) один MAC отвечает за несколько IP — признак ARP-отравления.
    # Защита от ложных срабатываний: телефон с рандомизацией MAC, перебирающий
    # аренды DHCP, оставляет несколько записей STALE под одним локально-администрируемым
    # MAC — это безвредно, не спуфер. Помечаем только когда задействован шлюз
    # или когда дубликат на настоящем (не рандомизированном) MAC с записями,
    # которые активны сейчас (а не просто STALE).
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
            continue  # рандомизированный MAC клиента / только устаревшие аренды → безвредно
        sev = "high" if gw_in else "medium"
        db.add_finding(
            None, sev, "MITM",
            tr("Один MAC выдаёт себя за несколько адресов",
               "One MAC impersonates several addresses"),
            tr(f"MAC {m} отвечает сразу за адреса: {', '.join(sorted(ips))}"
               + (" (включая шлюз)" if gw_in else "")
               + ". Так ведёт себя ARP-спуфер, перенаправляющий чужой трафик "
               "через себя.",
               f"MAC {m} answers for several addresses at once: {', '.join(sorted(ips))}"
               + (" (including the gateway)" if gw_in else "")
               + ". This is how an ARP spoofer behaves, routing others' traffic "
               "through itself."),
            tr("Найдите устройство с этим MAC и отключите его; включите защиту "
               "от ARP-спуфинга на роутере, если она есть.",
               "Find the device with this MAC and disconnect it; enable ARP-spoofing "
               "protection on the router if available."))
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
    mac = bytes([0x02]) + secrets.token_bytes(5)  # локально-администрируемый случайный
    pkt = bytearray()
    pkt += b"\x01\x01\x06\x00"            # op=BOOTREQUEST, htype=eth, hlen=6
    pkt += xid
    pkt += b"\x00\x00\x80\x00"            # secs=0, flags=broadcast
    pkt += b"\x00" * 16                   # ciaddr/yiaddr/siaddr/giaddr
    pkt += mac + b"\x00" * 10             # chaddr (16)
    pkt += b"\x00" * 192                  # sname(64)+file(128)
    pkt += b"\x63\x82\x53\x63"            # магическая метка (magic cookie)
    pkt += b"\x35\x01\x01"                # opt53 = DHCPDISCOVER
    pkt += b"\x37\x03\x01\x03\x06"        # opt55 = подсеть, маршрутизатор, DNS
    pkt += b"\xff"                        # конец (opt255)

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
        db.add_finding(None, "info", "MITM",
                       tr("Проверка DHCP недоступна", "DHCP check unavailable"),
                       tr("Нет прав для проверки DHCP (нужен запуск от root).",
                          "No permission to check DHCP (requires running as root)."),
                       tr("Служба должна работать от root — проверьте установку.",
                          "The service must run as root — check the installation."))
        return 1
    except OSError:
        db.add_finding(
            None, "info", "MITM",
            tr("Проверку DHCP выполнить не удалось", "Could not run the DHCP check"),
            tr("Порт 68 занят системным DHCP-клиентом или недоступен, поэтому "
               "опросить сеть на лишние DHCP-серверы сейчас нельзя.",
               "Port 68 is busy with the system DHCP client or unavailable, so the "
               "network can't be probed for rogue DHCP servers right now."),
            tr("Повторите проверку позже; если прибор с постоянным IP — это ожидаемо.",
               "Try again later; expected if the device has a static IP."))
        return 1
    finally:
        if s:
            s.close()

    # Системный DHCP-клиент обычно держит порт 68 и поглощает широковещательные
    # ответы, поэтому также читаем, какой сервер реально выдал ЭТОМУ устройству адрес
    # (надёжно, пассивно). Если чужой опередил настоящий сервер, наша же аренда это покажет.
    lease = _dhcp_lease_server()
    all_servers = set(servers)
    if lease:
        all_servers.add(lease)

    if not all_servers:
        db.add_finding(
            None, "info", "MITM",
            tr("DHCP-сервер определить не удалось", "Could not determine the DHCP server"),
            tr("Ни активный опрос, ни текущая аренда адреса не дали DHCP-сервера "
               "(возможно, у прибора статический IP или запрос отфильтрован).",
               "Neither the active probe nor the current lease revealed a DHCP server "
               "(the device may have a static IP, or the request was filtered)."),
            tr("Если устройства получают адреса автоматически — повторите проверку.",
               "If devices get addresses automatically, run the check again."))
        return 1
    rogue = sorted(x for x in all_servers if x != gw)
    if rogue:
        via = tr(f" (ваш адрес выдал {lease})", f" (your address was leased by {lease})") \
            if lease and lease != gw else ""
        db.add_finding(
            None, "high", "MITM",
            tr("Обнаружен посторонний DHCP-сервер", "Rogue DHCP server detected"),
            tr(f"Адреса в сети раздаёт не только шлюз {gw}, но и: {', '.join(rogue)}"
               f"{via}. Чужой DHCP-сервер может подсунуть устройствам свой шлюз и "
               "DNS и завернуть весь трафик через себя (MITM).",
               f"Addresses on the network are handed out not only by gateway {gw}, but "
               f"also by: {', '.join(rogue)}{via}. A rogue DHCP server can push its own "
               "gateway and DNS to devices and route all traffic through itself (MITM)."),
            tr("Найдите и отключите постороннее устройство; на управляемом "
               "коммутаторе включите DHCP-snooping; смените пароль Wi-Fi.",
               "Find and disconnect the foreign device; enable DHCP snooping on a "
               "managed switch; change the Wi-Fi password."))
        return 1
    how = tr("опрос сети и текущая аренда", "network probe and current lease") if servers \
        else tr("текущая аренда адреса", "current address lease")
    db.add_finding(
        None, "info", "MITM",
        tr("Посторонних DHCP-серверов не найдено", "No rogue DHCP servers found"),
        tr(f"Адреса раздаёт только ваш шлюз {gw} ({how}) — лишних DHCP-серверов "
           "не видно.",
           f"Only your gateway {gw} hands out addresses ({how}) — no extra DHCP "
           "servers visible."),
        tr("Действий не требуется.", "No action needed."))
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
    if msgtype != 2:            # только DHCPOFFER
        return None
    if sid:
        return sid
    si = ".".join(str(b) for b in data[20:24])  # откат на siaddr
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
    return box.get("v")   # None, если истёк таймаут (поток ещё работает)


def _mitm_dns(jid: str) -> int:
    gw = netinfo.guess_gateway()
    servers = _dns_servers()
    added = 0

    # 1) инвентарь резолверов — любой LAN-резолвер, не являющийся шлюзом, подозрителен
    for srv in servers:
        if _is_private(srv) and srv != gw and not srv.startswith("127."):
            db.add_finding(
                None, "medium", "MITM",
                tr("DNS-сервер — не ваш шлюз", "DNS server isn't your gateway"),
                tr(f"Прибор получает DNS-сервер {srv} внутри локальной сети, и это "
                   f"не шлюз {gw}. Посторонний DNS может незаметно подменять адреса "
                   "сайтов.",
                   f"The device gets DNS server {srv} inside the LAN, and it isn't "
                   f"the gateway {gw}. A foreign DNS can silently spoof site addresses."),
                tr("Проверьте, кто раздаёт этот DNS; верните DNS на роутер или "
                   "доверенный публичный сервис.",
                   "Check who hands out this DNS; point DNS back to the router or a "
                   "trusted public service."))
            added += 1

    # 2) тест перехвата — публичный домен не должен разрешаться в LAN/loopback IP
    bad = []
    for dom in ("example.com", "cloudflare.com", "wikipedia.org"):
        _check_cancel()
        infos = _resolve_a(dom, timeout=4.0)  # ограничено: мёртвый DNS не подвесит нас
        if not infos:
            continue
        for ai in infos:
            ip = ai[4][0]
            if _is_private(ip) or ip == "0.0.0.0":
                bad.append(f"{dom} → {ip}")
                break
    if bad:
        db.add_finding(
            None, "high", "MITM",
            tr("Похоже на подмену DNS", "Looks like DNS tampering"),
            tr("Публичные домены указывают на локальные адреса: " + "; ".join(bad)
               + ". Так выглядит перехват DNS — трафик к сайтам заворачивается на "
               "устройство в вашей сети.",
               "Public domains resolve to local addresses: " + "; ".join(bad)
               + ". This is what DNS hijacking looks like — traffic to sites is "
               "redirected to a device on your network."),
            tr("Проверьте настройки DNS на роутере и устройствах; смените пароли "
               "роутера и Wi-Fi; при необходимости сбросьте роутер к заводским.",
               "Check DNS settings on the router and devices; change the router and "
               "Wi-Fi passwords; reset the router to factory defaults if needed."))
        added += 1
    elif not added:
        shown = ", ".join(servers) if servers else tr("неизвестны", "unknown")
        db.add_finding(
            None, "info", "MITM",
            tr("DNS в порядке", "DNS is fine"),
            tr(f"Используемые DNS-серверы: {shown}. Публичные домены разрешаются в "
               "нормальные внешние адреса — подмены DNS не видно.",
               f"DNS servers in use: {shown}. Public domains resolve to normal "
               "external addresses — no DNS tampering visible."),
            tr("Действий не требуется.", "No action needed."))
        added += 1
    return added


# ---- гигиена DNS (доверие резолверу, DNSSEC, шифрованный DNS) -------------------
# DNS — основа всего трафика: перехваченный или открытый резолвер незаметно
# отправляет вас на фишинг и сливает всю историю посещений. Модуль MITM
# обнаруживает АКТИВНОЕ вмешательство; этот модуль проверяет СОСТОЯНИЕ — доверяете ли вы
# резолверу, валидирует ли он DNSSEC, доступен ли шифрованный DNS (DoT). Все пробы —
# небольшие read-only DNS/TLS-запросы к резолверу, который сеть уже использует.

# Известные публичные резолверы (безвредны, если настроены намеренно).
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
    ctx = ssl._create_unverified_context()   # только достижимость, не доверие сертификату
    try:
        with socket.create_connection((server, 853), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=server):
                return True
    except (OSError, ssl.SSLError, ValueError):
        return False


def _dns_scan(jid: str, target: str | None = None) -> int:
    db.clear_findings("DNS")
    log.log(tr("Проверка DNS: доверие резолверам, DNSSEC, шифрование (DoT)",
               "DNS check: resolver trust, DNSSEC, encryption (DoT)"), "dns")
    gw = netinfo.guess_gateway()
    servers = _dns_servers()
    n = 0
    if not servers:
        db.add_finding(
            None, "info", "DNS",
            tr("DNS-серверы не определены", "No DNS servers found"),
            tr("В /etc/resolv.conf нет ни одного nameserver.",
               "There is no nameserver in /etc/resolv.conf."),
            tr("Проверьте сетевые настройки прибора.",
               "Check the device's network settings."))
        _set(jid, summary=tr("DNS-серверы не определены", "DNS servers not determined"))
        return 1

    _set(jid, step=tr("Проверяю резолверы…", "Checking resolvers…"), progress=30)
    external = [s for s in servers
                if not _is_private(s) and not s.startswith("127.")]
    for s in external:
        if s in _TRUSTED_DNS:
            db.add_finding(
                s, "info", "DNS",
                tr(f"Публичный DNS: {_TRUSTED_DNS[s]}", f"Public DNS: {_TRUSTED_DNS[s]}"),
                tr(f"Сеть использует известный публичный DNS {s} ({_TRUSTED_DNS[s]}).",
                   f"The network uses a known public DNS {s} ({_TRUSTED_DNS[s]})."),
                tr("Если вы настраивали его сами — всё в порядке.",
                   "If you set it up yourself, all is well."))
        else:
            db.add_finding(
                s, "low", "DNS",
                tr("DNS направлен на неизвестный сервер", "DNS points to an unknown server"),
                tr(f"Запросы имён идут на внешний DNS {s}, который не входит в список "
                   "известных публичных сервисов. Если вы его не настраивали — это "
                   "может быть перенаправление DNS.",
                   f"Name queries go to an external DNS {s}, which isn't among the known "
                   "public services. If you didn't set it up, this may be DNS redirection."),
                tr("Убедитесь, что этот DNS задали вы (на роутере или устройстве). "
                   "Иначе верните DNS на роутер или доверенный сервис.",
                   "Make sure you set this DNS (on the router or device). Otherwise "
                   "point DNS back to the router or a trusted service."))
        n += 1

    # выбираем резолвер для проверки (предпочтительно не loopback)
    primary = next((s for s in servers if not s.startswith("127.")), servers[0])

    _check_cancel()
    _set(jid, step=tr("Проверка DNSSEC…", "Checking DNSSEC…"), progress=60)
    rcode, _an = _dns_query(primary, "dnssec-failed.org")
    if rcode == 0:
        db.add_finding(
            primary, "low", "DNS",
            tr("DNSSEC не проверяется", "DNSSEC is not validated"),
            tr(f"Резолвер {primary} выдал ответ для заведомо «сломанного» по подписи "
               "домена dnssec-failed.org — значит, он не проверяет подписи DNSSEC и "
               "не отсекает поддельные ответы.",
               f"Resolver {primary} returned an answer for the deliberately "
               "signature-broken domain dnssec-failed.org — so it doesn't validate "
               "DNSSEC signatures and won't filter out forged answers."),
            tr("Используйте резолвер с проверкой DNSSEC (например, 1.1.1.1 или "
               "9.9.9.9) или включите DNSSEC на роутере.",
               "Use a resolver that validates DNSSEC (e.g. 1.1.1.1 or 9.9.9.9) or "
               "enable DNSSEC on the router."))
        n += 1
    elif rcode == 2:
        db.add_finding(
            primary, "info", "DNS",
            tr("DNSSEC проверяется — хорошо", "DNSSEC is validated — good"),
            tr(f"Резолвер {primary} отклонил домен с неверной подписью "
               "(dnssec-failed.org) — проверка DNSSEC работает.",
               f"Resolver {primary} rejected a domain with an invalid signature "
               "(dnssec-failed.org) — DNSSEC validation works."),
            tr("Действий не требуется.", "No action needed."))
        n += 1

    _check_cancel()
    _set(jid, step=tr("Проверка шифрования DNS…", "Checking DNS encryption…"), progress=85)
    if _dot_available(primary):
        db.add_finding(
            primary, "info", "DNS",
            tr("Доступно шифрование DNS (DoT)", "DNS encryption available (DoT)"),
            tr(f"Резолвер {primary} принимает DNS-over-TLS (порт 853) — запросы "
               "можно отправлять в зашифрованном виде.",
               f"Resolver {primary} accepts DNS-over-TLS (port 853) — queries can be "
               "sent encrypted."),
            tr("Включите DoT/DoH в настройках роутера или устройств, чтобы запросы "
               "имён не были видны в сети и провайдеру.",
               "Enable DoT/DoH in the router or device settings so name queries aren't "
               "visible on the network or to the provider."))
    else:
        db.add_finding(
            primary, "info", "DNS",
            tr("Шифрование DNS не подтверждено", "DNS encryption not confirmed"),
            tr(f"Резолвер {primary} не ответил на DNS-over-TLS (порт 853): либо он "
               "не поддерживает шифрование, либо порт 853 закрыт в вашей сети. "
               "Если шифрования нет, обычные DNS-запросы видны на пути трафика и "
               "провайдеру.",
               f"Resolver {primary} didn't answer DNS-over-TLS (port 853): either it "
               "doesn't support encryption, or port 853 is blocked on your network. "
               "Without encryption, plain DNS queries are visible along the traffic "
               "path and to the provider."),
            tr("Рассмотрите публичный резолвер с DoT/DoH (1.1.1.1, 9.9.9.9) и "
               "включите шифрование DNS на роутере или устройствах.",
               "Consider a public resolver with DoT/DoH (1.1.1.1, 9.9.9.9) and enable "
               "DNS encryption on the router or devices."))
    n += 1

    _set(jid, summary=tr(f"DNS: проверок {n}", f"DNS: {n} checks"))
    return n

__all__ = ['_TRUSTED_DNS', '_dhcp_lease_server', '_dhcp_offer_server', '_dns_query', '_dns_scan', '_dns_servers', '_dot_available', '_ip_neigh', '_is_local_mac', '_is_private', '_mitm_arp', '_mitm_dhcp', '_mitm_dns', '_mitm_scan', '_resolve_a', '_run_ip']
