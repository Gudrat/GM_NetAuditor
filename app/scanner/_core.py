# Автор: Гудрат Мехдиев
# Версия проекта: см. app/__init__.py
"""Общее ядро движка: состояние заданий, запуск nmap и низкоуровневые помощники для всех модулей."""

import base64
import hashlib
import http.client
import http.cookiejar
import ipaddress
import json
import os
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

NMAP = shutil.which("nmap")
NMCLI = shutil.which("nmcli")
OPENSSL = shutil.which("openssl")   # используется для AES в обработчике входа TP-Link
# iw / tcpdump лежат в /usr/sbin, которого нет в PATH сервиса systemd.
_SBIN = "/usr/sbin:/sbin:/usr/bin:/bin"
IW = shutil.which("iw") or shutil.which("iw", path=_SBIN)
TCPDUMP = shutil.which("tcpdump") or shutil.which("tcpdump", path=_SBIN)
IP = shutil.which("ip") or shutil.which("ip", path=_SBIN)
PING = shutil.which("ping") or shutil.which("ping", path=_SBIN)

# ---- реестр заданий ----------------------------------------------------------

_JOBS: dict[str, dict] = {}
_PROCS: dict[str, subprocess.Popen] = {}   # живой процесс nmap на задание (для остановки)
_JLOCK = threading.Lock()
_CUR = threading.local()                   # id текущего задания выполняющегося потока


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


# ---- вспомогательные функции nmap ----------------------------------------------

def _nmap_tuning() -> list[str]:
    """Флаги ограничения нагрузки nmap из настроек (чтобы не грузить слабый прибор)."""
    s = db.get_settings()
    flags: list[str] = []
    try:
        mp = int(s.get("nmap_max_parallelism", 0))
        if mp > 0:
            flags += ["--max-parallelism", str(mp)]
        mr = int(s.get("nmap_max_retries", 0))
        if mr > 0:
            flags += ["--max-retries", str(mr)]
        ht = int(s.get("nmap_host_timeout", 0))
        if ht > 0:
            flags += ["--host-timeout", f"{ht}s"]
    except (ValueError, TypeError):
        pass
    return flags


def _self_ip() -> str | None:
    ip = netinfo.get_lan_ip()
    return None if (not ip or ip.startswith("127.")) else ip


def _scan_targets(target: str | None = None) -> list[str]:
    """IP для сканирования: одна цель — или все хосты, КРОМЕ самого прибора.
    Прибор остаётся в списке устройств (обнаружение его видит), но на него не тратится
    время сканов портов/уязвимостей/паролей — сканировать себя бессмысленно."""
    if target:
        return [target]
    me = _self_ip()
    return [h["ip"] for h in db.list_hosts() if h["ip"] != me]


def _nmap(args: list[str]) -> str:
    jid = getattr(_CUR, "jid", None)
    _check_cancel()
    # nice(10): снижаем приоритет nmap, чтобы во время скана не отбирать CPU у
    # кионска (cog) и у самого HTTP-сервера — иначе зависает отклик на касания.
    proc = subprocess.Popen([NMAP, *_nmap_tuning(), *args], stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, text=True,
                            preexec_fn=(lambda: os.nice(10)) if hasattr(os, "nice") else None)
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
    _check_cancel()  # остановка во время выполнения завершает процесс → выходим здесь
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
        os_guess = None
        osmatch = host.find("os/osmatch")   # первый — самый точный (nmap сортирует по accuracy)
        if osmatch is not None:
            os_guess = f"{osmatch.get('name')} ({osmatch.get('accuracy')}%)"
        if ip:
            hosts.append({"ip": ip, "mac": mac, "vendor": vendor,
                          "hostname": hostname, "services": services, "os": os_guess})
    return hosts

__all__ = ['IP', 'IW', 'NMAP', 'NMCLI', 'OPENSSL', 'PING', 'TCPDUMP', '_CUR', '_Cancelled', '_JLOCK', '_JOBS', '_PROCS', '_SBIN', '_cancelled', '_check_cancel', '_nmap', '_nmap_tuning', '_parse_hosts', '_scan_targets', '_self_ip', '_set', '_valid_target', 'active_job', 'any_running', 'get_job', 'request_stop']
