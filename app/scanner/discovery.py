# Автор: Гудрат Мехдиев
# Версия проекта: см. app/__init__.py
"""Обнаружение устройств, классификация и SNMP-примитивы."""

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
from concurrent.futures import ThreadPoolExecutor
import urllib.error
import urllib.parse
import urllib.request
import uuid
import xml.etree.ElementTree as ET
from html.parser import HTMLParser

from .. import db, dhcp, hw, log, netinfo, oui
from ..i18n import tr
from ._core import NMAP, _check_cancel, _nmap, _parse_hosts, _set, _valid_target

# ---- обнаружение -------------------------------------------------------------

def _discover_one(subnet: str) -> list[dict]:
    """Discover one subnet and upsert its hosts (no online/offline bookkeeping)."""
    hosts = _nmap_discover(subnet) if NMAP else _mock_discover(subnet)
    for h in hosts:
        vendor = h.get("vendor") or oui.lookup(h.get("mac"))
        db.upsert_host(h["ip"], h.get("mac"), vendor, h.get("hostname"))
    return hosts


def _finalize_discovery(all_hosts: list[dict], jid: str) -> list[dict]:
    db.set_hosts_online([h["ip"] for h in all_hosts])
    _resolve_names(all_hosts)
    _classify_hosts()
    _mark_self()                 # после classify: тип «self» не перетирается _guess_dtype
    _flag_unknown_devices()      # после mark_self: прибор known=1, не попадёт в «чужие»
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
            if _valid_target(tok):      # имя хоста/диапазон, который nmap всё же примет
                out.append(tok)
        if len(out) >= 5:               # shortcut: максимум 5 подсетей, поднять, если офисам нужно больше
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
    more_ru = f" и ещё {len(unknown) - 20}" if len(unknown) > 20 else ""
    more_en = f" and {len(unknown) - 20} more" if len(unknown) > 20 else ""
    db.add_finding(
        None, "medium", "Устройство",
        tr(f"Неизвестные устройства в сети: {len(unknown)}",
           f"Unknown devices on the network: {len(unknown)}"),
        tr(f"Не отмечены как свои: {names}{more_ru}. "
           "Чужое устройство в сети может перехватывать трафик или искать уязвимости.",
           f"Not marked as yours: {names}{more_en}. "
           "A foreign device on the network can intercept traffic or probe for vulnerabilities."),
        tr("Откройте «Устройства»: пометьте свои как доверенные, незнакомые — "
           "отключите от сети или выясните, чьи они.",
           "Open \"Devices\": mark yours as trusted; disconnect unknown ones "
           "or find out whose they are."))


# ---- проверка SNMP «public» ---------------------------------------------------
# Многие офисные коммутаторы, принтеры и ИБП поставляются с открытым SNMP v1/v2c и
# заводской community-строкой «public», что раскрывает конфигурацию устройства и карту
# сети любому в LAN. Шлём один read-only GET sysDescr.0 с community-строкой
# «public»; любой корректный ответ означает, что «public» работает. Чистый stdlib:
# пакет SNMP собирается и разбирается вручную (BER/ASN.1) через UDP-сокет.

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
        if tag in (0x30, 0xA0, 0xA1, 0xA2, 0xA3):     # составной тип → рекурсия
            _collect_octets(data, i, i + ln, out)
        elif tag == 0x04:                              # OCTET STRING (строка октетов)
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
        _set(jid, step=tr(f"SNMP: проверка {ip}…", f"SNMP: checking {ip}…"),
             progress=int(95 * i / max(1, len(hosts))))
        desc = _snmp_probe(ip)
        if desc is None:
            continue
        found += 1
        name = h.get("name") or h.get("hostname") or h.get("vendor") or ip
        model_ru = "" if desc == "(отвечает на SNMP)" else f" Модель: {desc}."
        model_en = "" if desc == "(отвечает на SNMP)" else f" Model: {desc}."
        db.add_finding(
            ip, "medium", "SNMP",
            tr("SNMP открыт с паролем «public» — порт 161/UDP",
               "SNMP open with \"public\" community — port 161/UDP"),
            tr(f"{name}: устройство отвечает на SNMP с заводским сообществом "
               f"«public».{model_ru} Это раскрывает настройки устройства и карту сети "
               "любому в локальной сети.",
               f"{name}: the device answers SNMP with the default \"public\" "
               f"community.{model_en} This exposes the device settings and network "
               "map to anyone on the LAN."),
            tr("Смените SNMP-community или отключите SNMP v1/v2c; по возможности "
               "перейдите на SNMPv3 с аутентификацией.",
               "Change the SNMP community or disable SNMP v1/v2c; move to SNMPv3 "
               "with authentication if possible."))
    log.log(tr(f"SNMP «public»: проверено {len(hosts)}, найдено {found}",
               f"SNMP \"public\": {len(hosts)} checked, {found} found"), "snmp")
    _set(jid, summary=(tr(f"SNMP «public»: найдено {found}", f"SNMP \"public\": {found} found")
                       if found else tr("SNMP «public» не найден", "SNMP \"public\" not found")))
    return found


# ---- определение имён (NetBIOS + mDNS) ----------------------------------------
# В домашней сети обычно нет обратного DNS, поэтому у многих хостов нет hostname и
# остаётся лишь вендор по MAC (а у рандомизированных MAC и его нет). NetBIOS (137)
# даёт имя Windows/SMB-машин, обратный mDNS (5353) — .local-имя устройств с
# Bonjour/Avahi (телефоны, принтеры, NAS, ТВ). Чистый stdlib, только локальная сеть.

def _nbns_name(ip: str, timeout: float = 0.6) -> str | None:
    """Имя узла по NetBIOS node status (UDP 137)."""
    enc = bytearray([0x20])                       # first-level encoding имени "*"
    for b in (b"\x2a" + b"\x00" * 15):
        enc.append((b >> 4) + 0x41)
        enc.append((b & 0x0F) + 0x41)
    enc.append(0x00)
    pkt = (b"\xab\xcd\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00"
           + bytes(enc) + b"\x00\x21\x00\x01")    # NBSTAT, IN
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(pkt, (ip, 137))
        data, _ = s.recvfrom(2048)
    except OSError:
        return None
    finally:
        s.close()
    try:
        num = data[56]                            # 12 заголовок + 34 имя + 10 полей
        off = 57
        for _ in range(num):
            name = data[off:off + 15].decode("ascii", "replace").strip()
            suffix = data[off + 15]
            group = bool(int.from_bytes(data[off + 16:off + 18], "big") & 0x8000)
            if suffix == 0x00 and not group and name and name != "*":
                return name
            off += 18
    except (IndexError, UnicodeDecodeError):
        return None
    return None


def _dns_read_name(data: bytes, off: int) -> tuple[str, int]:
    """Прочитать DNS-имя со сжатием (указатели 0xC0); вернуть (имя, смещение после)."""
    labels, jumped, nxt = [], False, off
    for _ in range(128):                          # предел от зацикливания указателей
        if off >= len(data):
            break
        ln = data[off]
        if ln == 0:
            off += 1
            break
        if ln & 0xC0 == 0xC0:                     # указатель сжатия
            if not jumped:
                nxt = off + 2
            off = ((ln & 0x3F) << 8) | data[off + 1]
            jumped = True
            continue
        labels.append(data[off + 1:off + 1 + ln].decode("utf-8", "replace"))
        off += 1 + ln
    return ".".join(labels), (nxt if jumped else off)


def _mdns_name(ip: str, timeout: float = 1.0) -> str | None:
    """Обратный mDNS-запрос PTR (UDP 5353 multicast) → .local-имя."""
    q = bytearray()
    for lab in ip.split(".")[::-1] + ["in-addr", "arpa"]:
        q.append(len(lab))
        q += lab.encode()
    q.append(0)
    pkt = b"\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00" + bytes(q) + b"\x00\x0c\x00\x01"
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.settimeout(timeout)
    try:
        s.sendto(pkt, ("224.0.0.251", 5353))
        end = time.time() + timeout
        while time.time() < end:
            try:
                data, _ = s.recvfrom(4096)
            except socket.timeout:
                break
            name = _parse_mdns_ptr(data)
            if name:
                return name
    except OSError:
        return None
    finally:
        s.close()
    return None


def _parse_mdns_ptr(data: bytes) -> str | None:
    """Вернуть имя из первого PTR-ответа mDNS (первая метка, без .local)."""
    try:
        qd = int.from_bytes(data[4:6], "big")
        an = int.from_bytes(data[6:8], "big")
        off = 12
        for _ in range(qd):
            _, off = _dns_read_name(data, off)
            off += 4
        for _ in range(an):
            _, off = _dns_read_name(data, off)
            rtype = int.from_bytes(data[off:off + 2], "big")
            rdlen = int.from_bytes(data[off + 8:off + 10], "big")
            rdoff = off + 10
            off = rdoff + rdlen
            if rtype == 12:                       # PTR
                target, _ = _dns_read_name(data, rdoff)
                host = target.split(".")[0]
                if host:
                    return host
    except (IndexError, ValueError):
        return None
    return None


def _ssdp_header(data: bytes, name: str) -> str | None:
    """Значение HTTP-заголовка из SSDP-ответа (без учёта регистра)."""
    name = name.lower()
    for line in data.decode("utf-8", "replace").split("\r\n"):
        k, sep, v = line.partition(":")
        if sep and k.strip().lower() == name:
            return v.strip()
    return None


def _xml_tag(xml: str, tag: str) -> str | None:
    """Содержимое первого <tag>…</tag> (без регулярок); схлопывает пробелы."""
    low = xml.lower()
    a = low.find("<" + tag + ">")
    if a < 0:
        return None
    a += len(tag) + 2
    b = low.find("</" + tag + ">", a)
    if b < 0:
        return None
    return " ".join(xml[a:b].split()) or None


def _ssdp_names(timeout: float = 2.0) -> dict:
    """IP → friendlyName устройств по SSDP/UPnP (ТВ, медиа, принтеры, часть IoT).
    Один M-SEARCH multicast на всю сеть, затем чтение описания каждого устройства."""
    msg = ("M-SEARCH * HTTP/1.1\r\n"
           "HOST: 239.255.255.250:1900\r\n"
           'MAN: "ssdp:discover"\r\n'
           "MX: 1\r\n"
           "ST: ssdp:all\r\n\r\n").encode()
    locations: dict = {}                            # ip → первый LOCATION
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
    s.settimeout(timeout)
    try:
        s.sendto(msg, ("239.255.255.250", 1900))
        end = time.time() + timeout
        while time.time() < end:
            try:
                data, addr = s.recvfrom(2048)
            except socket.timeout:
                break
            ip = addr[0]
            if ip not in locations:
                loc = _ssdp_header(data, "location")
                if loc:
                    locations[ip] = loc
    except OSError:
        pass
    finally:
        s.close()
    if not locations:
        return {}

    def fetch(item):
        ip, url = item
        try:
            with urllib.request.urlopen(url, timeout=2.5) as r:   # noqa: S310 (локальная сеть)
                xml = r.read(8192).decode("utf-8", "replace")
            return ip, _xml_tag(xml, "friendlyname")
        except Exception:                          # noqa: BLE001
            return ip, None

    out: dict = {}
    with ThreadPoolExecutor(max_workers=8) as ex:
        for ip, name in ex.map(fetch, list(locations.items())):
            if name:
                out[ip] = name[:48]
    return out


def _resolve_names(hosts: list[dict]) -> None:
    """Дозапросить имена хостов без hostname: SSDP/UPnP (приоритет), NetBIOS, mDNS."""
    todo = [h["ip"] for h in hosts if h.get("ip") and not h.get("hostname")]
    if not todo:
        return
    macs = {h["ip"]: h.get("mac") for h in hosts}   # для имён, услышанных по DHCP
    ssdp = _ssdp_names()                            # один multicast даёт имена сразу многих устройств

    def one(ip):
        try:
            # приоритет: DHCP (имя от самого устройства) → SSDP → NetBIOS → mDNS
            return ip, (dhcp.name_for_mac(macs.get(ip)) or ssdp.get(ip)
                        or _nbns_name(ip) or _mdns_name(ip))
        except Exception:                          # noqa: BLE001
            return ip, None

    with ThreadPoolExecutor(max_workers=10) as ex:
        for ip, name in ex.map(one, todo):
            if name:
                db.upsert_host(ip, None, None, name)


def _mark_self() -> None:
    """Пометить сам прибор среди хостов: имя, тип «self», доверенный («своё»)."""
    ip = netinfo.get_lan_ip()
    if not ip or ip.startswith("127."):
        return
    cur = next((h for h in db.list_hosts() if h["ip"] == ip), None)
    if cur is None:
        return
    db.set_host_meta(ip, known=1, dtype="self")
    if not cur.get("name"):
        db.set_host_meta(ip, name="GM NetAuditor (этот прибор)")


# ---- классификация устройств --------------------------------------------------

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

__all__ = ['_SNMP_SYSDESCR', '_VENDOR_HINTS', '_ber_int', '_ber_len', '_ber_parse_len', '_ber_tlv', '_classify_hosts', '_collect_octets', '_discover', '_discover_all', '_discover_one', '_dns_read_name', '_finalize_discovery', '_flag_unknown_devices', '_guess_dtype', '_mark_self', '_mdns_name', '_mock_discover', '_nbns_name', '_nmap_discover', '_parse_mdns_ptr', '_parse_subnets', '_resolve_names', '_snmp_get', '_snmp_probe', '_snmp_scan', '_ssdp_header', '_ssdp_names', '_subnet_list', '_xml_tag']
