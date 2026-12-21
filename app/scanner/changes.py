# Автор: Гудрат Мехдиев
# Версия проекта: см. app/__init__.py
"""Детекция изменений относительно сохранённого эталона."""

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
from ._core import _set
from .discovery import _classify_hosts, _discover_all
from .ports_services import _scan_ports

# ---- детекция изменений (относительно сохранённого эталона) ------------------

def _changes_scan(jid: str, target: str | None = None) -> None:
    subnet = target or netinfo.guess_subnet()
    _set(jid, step=tr(f"Обнаружение устройств в {subnet}…",
                      f"Discovering devices on {subnet}…"), progress=10)
    _discover_all(target, jid)
    _set(jid, step=tr("Сканирование портов…", "Scanning ports…"), progress=45)
    _scan_ports(jid, None, fast=True)  # только открытые порты — легко для прибора
    _classify_hosts()
    _set(jid, step=tr("Сравнение с базовой линией…", "Comparing with baseline…"), progress=90)

    current = _snapshot()
    db.clear_findings("Изменение")
    raw = db.get_state("baseline")
    if not raw:
        db.set_state("baseline", json.dumps(current))
        db.add_finding(
            None, "info", "Изменение",
            tr("Базовая линия сети сохранена", "Network baseline saved"),
            tr(f"Запомнено устройств: {len(current['hosts'])}. "
               "Повторный запуск покажет, что изменилось.",
               f"Devices recorded: {len(current['hosts'])}. "
               "Run again to see what changed."),
            tr("Запускайте периодически, чтобы замечать чужие устройства и новые порты.",
               "Run periodically to catch unknown devices and new ports."))
        _set(jid, summary=tr(f"База сохранена: {len(current['hosts'])} устройств",
                             f"Baseline saved: {len(current['hosts'])} devices"))
        return

    try:
        base = json.loads(raw)
    except (ValueError, TypeError):
        base = {"hosts": {}, "services": {}}
    n = _diff_findings(base, current)
    db.set_state("baseline", json.dumps(current))  # продвигаем эталон вперёд
    _set(jid, summary=(tr(f"Изменений: {n}", f"Changes: {n}") if n
                       else tr("Изменений нет", "No changes")))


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
        mac = f" MAC {info['mac']}." if info.get("mac") else ""
        db.add_finding(
            ip, "medium", "Изменение",
            tr("Новое устройство в сети", "New device on the network"),
            tr(f"Устройство появилось в сети впервые.{mac}",
               f"Device appeared on the network for the first time.{mac}"),
            tr("Убедитесь, что это ваше устройство; чужое — заблокируйте на роутере.",
               "Make sure it's yours; if not, block it on the router."))
        added += 1

    for ip in sorted(base_hosts - cur_hosts):
        db.add_finding(
            ip, "info", "Изменение",
            tr("Устройство пропало из сети", "Device disappeared from the network"),
            tr("Больше не отвечает.", "No longer responding."),
            tr("Норма, если устройство выключено.", "Normal if the device is powered off."))
        added += 1

    base_s, cur_s = base.get("services", {}), cur.get("services", {})
    for ip in sorted(cur_hosts & base_hosts):
        new_ports = set(cur_s.get(ip, [])) - set(base_s.get(ip, []))
        for port in sorted(new_ports):
            db.add_finding(
                ip, "medium", "Изменение",
                tr(f"Новый открытый порт {port}", f"New open port {port}"),
                tr(f"Открылся порт {port}, которого раньше не было.",
                   f"Port {port} opened that wasn't there before."),
                tr("Проверьте, что сервис запущен вами; незнакомый порт может быть "
                   "признаком вредоноса.",
                   "Make sure you started this service; an unknown port can be "
                   "a sign of malware."))
            added += 1
    return added

__all__ = ['_changes_scan', '_diff_findings', '_snapshot']
