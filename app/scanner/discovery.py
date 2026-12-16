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
import urllib.error
import urllib.parse
import urllib.request
import uuid
import xml.etree.ElementTree as ET
from html.parser import HTMLParser

from .. import db, hw, log, netinfo, oui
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
    more = f" и ещё {len(unknown) - 20}" if len(unknown) > 20 else ""
    db.add_finding(
        None, "medium", "Устройство",
        f"Неизвестные устройства в сети: {len(unknown)}",
        f"Не отмечены как свои: {names}{more}. "
        "Чужое устройство в сети может перехватывать трафик или искать уязвимости.",
        "Откройте «Устройства»: пометьте свои как доверенные, незнакомые — "
        "отключите от сети или выясните, чьи они.")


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

__all__ = ['_SNMP_SYSDESCR', '_VENDOR_HINTS', '_ber_int', '_ber_len', '_ber_parse_len', '_ber_tlv', '_classify_hosts', '_collect_octets', '_discover', '_discover_all', '_discover_one', '_finalize_discovery', '_flag_unknown_devices', '_guess_dtype', '_mock_discover', '_nmap_discover', '_parse_subnets', '_snmp_get', '_snmp_probe', '_snmp_scan', '_subnet_list']
