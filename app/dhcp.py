# Автор: Гудрат Мехдиев
# Версия проекта: см. app/__init__.py
"""Пассивный перехват имён устройств из DHCP.

Устройство при входе в сеть (и при продлении аренды) шлёт широковещательный
DHCP-запрос, где в опции 12 указывает своё имя (hostname) — то же, что видит
роутер. Прибор всё время включён и может это слушать: мы НЕ отвечаем и ничего
не рассылаем (чистое прослушивание на UDP 67), только запоминаем имя по MAC и
проставляем его хостам, у которых имени ещё нет.

Только стандартная библиотека. Порт 67 на приборе свободен (он не DHCP-сервер);
если занят или нет прав — слушатель просто не стартует, без падения.
"""

import socket
import threading

from . import db, log
from .i18n import tr

_NAMES: dict = {}          # mac (lower) -> hostname из DHCP
_lock = threading.Lock()
_started = False


def name_for_mac(mac: str | None) -> str | None:
    """Имя, услышанное по DHCP для данного MAC, или None."""
    if not mac:
        return None
    with _lock:
        return _NAMES.get(mac.lower())


def _parse_dhcp(data: bytes):
    """(mac, hostname, ip|None) из DHCP-пакета, если в нём есть имя (опция 12)."""
    if len(data) < 240 or data[236:240] != b"\x63\x82\x53\x63":   # magic cookie
        return None
    ciaddr = socket.inet_ntoa(data[12:16])
    mac = ":".join(f"{b:02X}" for b in data[28:34])
    opts = data[240:]
    hostname = reqip = None
    i = 0
    while i < len(opts):
        code = opts[i]
        if code == 255:                         # конец опций
            break
        if code == 0:                           # pad
            i += 1
            continue
        if i + 1 >= len(opts):
            break
        ln = opts[i + 1]
        val = opts[i + 2:i + 2 + ln]
        if code == 12 and val:                  # Host Name
            hostname = val.decode("utf-8", "replace").strip().strip("\x00")
        elif code == 50 and ln == 4:            # Requested IP Address
            reqip = socket.inet_ntoa(val)
        i += 2 + ln
    if not hostname:
        return None
    ip = reqip or (ciaddr if ciaddr != "0.0.0.0" else None)
    return mac, hostname, ip


def _apply(mac: str, hostname: str, ip: str | None) -> None:
    """Проставить имя хосту с этим MAC (или IP), если у него ещё нет имени."""
    try:
        for h in db.list_hosts():
            if (h.get("mac") or "").upper() == mac.upper() or (ip and h["ip"] == ip):
                if not (h.get("name") or h.get("hostname")):
                    db.upsert_host(h["ip"], None, None, hostname)  # COALESCE не трогает заданное
                return
    except Exception:                           # noqa: BLE001
        pass


def _listen() -> None:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    except OSError:
        pass
    try:
        s.bind(("", 67))                        # DHCP-сервер слушает 67; приём широковещаний клиентов
    except OSError as e:
        log.log(tr(f"DHCP-перехват имён не запущен: {e}",
                   f"DHCP name capture not started: {e}"), "dhcp")
        return
    log.log(tr("DHCP-перехват имён активен (UDP 67, пассивно)",
               "DHCP name capture active (UDP 67, passive)"), "dhcp")
    while True:
        try:
            data, _ = s.recvfrom(2048)
        except OSError:
            continue
        r = _parse_dhcp(data)
        if not r:
            continue
        mac, hostname, ip = r
        with _lock:
            _NAMES[mac.lower()] = hostname
        _apply(mac, hostname, ip)


def start() -> None:
    """Запустить фоновый слушатель один раз."""
    global _started
    if _started:
        return
    _started = True
    threading.Thread(target=_listen, daemon=True, name="dhcp-listen").start()
