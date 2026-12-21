# Автор: Гудрат Мехдиев
# Версия проекта: см. app/__init__.py
"""Внешняя экспозиция (что доступно из интернета)."""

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
from ._core import _check_cancel, _set
from .mitm import _is_private

# ---- внешняя экспозиция (что доступно из интернета) ---------------------------
# Самый важный вопрос домашней безопасности: доступны ли из всего интернета админка
# роутера / RDP / камера. Только вручную и по согласию: узнаёт
# публичный IP через STUN (только NAT-привязка — без личности, без HTTP-сервиса «какой у
# меня IP») и проверяет достижимость чувствительных портов по этому публичному
# адресу. Только наш СОБСТВЕННЫЙ публичный IP. Сторонний сканер не используется.

# порт -> (читаемая подпись, важность, если доступен снаружи)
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
    if len(data) < 20 or data[0:2] != b"\x01\x01":   # ответ Binding Success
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
        i += 4 + alen + ((4 - alen % 4) % 4)          # выравнивание по 32 битам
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
    log.log(tr("Проверка внешней экспозиции: публичный IP (STUN) + порты",
               "External exposure check: public IP (STUN) + ports"), "exposure")
    _set(jid, step=tr("Определяю публичный IP…", "Determining public IP…"), progress=20)
    pub = _stun_public_ip()
    if not pub:
        db.add_finding(
            None, "info", "Экспозиция",
            tr("Публичный IP определить не удалось", "Could not determine the public IP"),
            tr("Не удалось узнать публичный адрес через STUN (возможно, UDP наружу "
               "ограничен). Без него проверить внешнюю доступность нельзя.",
               "Could not learn the public address via STUN (outbound UDP may be "
               "restricted). External reachability can't be checked without it."),
            tr("Повторите позже или проверьте доступ в интернет.",
               "Try again later or check internet access."))
        _set(jid, summary=tr("Публичный IP не определён", "Public IP not determined"))
        return 1

    if _is_private(pub) or _is_cgnat(pub):
        kind = tr("частный адрес", "private address") if _is_private(pub) \
            else tr("адрес NAT провайдера (CGNAT)", "carrier NAT address (CGNAT)")
        db.add_finding(
            pub, "info", "Экспозиция",
            tr("Прямой доступности из интернета нет", "No direct reachability from the internet"),
            tr(f"Внешний адрес вашей сети — {pub} ({kind}). Устройства не видны из "
               "интернета напрямую: входящие подключения невозможны без участия "
               "провайдера.",
               f"Your network's external address is {pub} ({kind}). Devices aren't "
               "visible from the internet directly: inbound connections are "
               "impossible without the provider."),
            tr("Это хорошо для безопасности. Действий не требуется.",
               "This is good for security. No action needed."))
        _set(jid, summary=tr("Прямой экспозиции нет (за NAT)",
                             "No direct exposure (behind NAT)"))
        return 1

    db.add_finding(
        pub, "info", "Экспозиция",
        tr("У сети публичный IP-адрес", "The network has a public IP address"),
        tr(f"Роутер имеет маршрутизируемый публичный адрес {pub}. Любые "
           "проброшенные порты и удалённый доступ будут видны из интернета.",
           f"The router has a routable public address {pub}. Any forwarded ports "
           "and remote access will be visible from the internet."),
        tr("Проверьте ниже, какие порты реально открыты наружу.",
           "Check below which ports are actually open to the outside."))
    n = 1

    _set(jid, step=tr("Проверяю доступность портов из интернета…",
                      "Checking port reachability from the internet…"), progress=55)
    exposed = []
    items = list(_EXPOSE_PORTS.items())
    for i, (port, (label, sev)) in enumerate(items):
        _check_cancel()
        _set(jid, progress=55 + int(40 * i / max(1, len(items))))
        if _tcp_open(pub, port):
            exposed.append(port)
            db.add_finding(
                pub, sev, "Экспозиция",
                tr(f"Порт {port} ({label}) открыт из интернета",
                   f"Port {port} ({label}) is open from the internet"),
                tr(f"Порт {port} на вашем публичном адресе {pub} отвечает снаружи — "
                   f"{label} доступен из интернета. Это прямая цель для ботов и "
                   "сканеров.",
                   f"Port {port} on your public address {pub} answers from outside — "
                   f"{label} is reachable from the internet. This is a direct target "
                   "for bots and scanners."),
                tr(f"Если доступ к этому сервису извне не нужен — отключите проброс "
                   f"порта {port} и удалённый доступ в настройках роутера.",
                   f"If external access to this service isn't needed, disable port "
                   f"forwarding for {port} and remote access in the router settings."))
            n += 1

    if not exposed:
        db.add_finding(
            pub, "info", "Экспозиция",
            tr("Открытых портов из интернета не найдено", "No ports open from the internet"),
            tr(f"На публичном адресе {pub} проверенные порты снаружи не отвечают. "
               "Важно: некоторые роутеры не дают обращаться к своему внешнему "
               "адресу изнутри сети (hairpin), поэтому это не стопроцентная "
               "гарантия.",
               f"On public address {pub} the checked ports don't answer from outside. "
               "Note: some routers don't allow reaching their own external address "
               "from inside the network (hairpin), so this isn't a 100% guarantee."),
            tr("Для полной уверенности проверьте снаружи — например, с телефона по "
               "мобильному интернету.",
               "For full certainty check from outside — e.g. from a phone on mobile data."))
        n += 1

    _set(jid, summary=(tr(f"Открыто портов наружу: {len(exposed)}",
                          f"Ports open to the outside: {len(exposed)}") if exposed
                       else tr("Открытых портов наружу не найдено",
                               "No ports open to the outside found")))
    return n

__all__ = ['_EXPOSE_PORTS', '_exposure_scan', '_is_cgnat', '_stun_parse', '_stun_public_ip', '_tcp_open']
