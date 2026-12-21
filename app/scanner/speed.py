# Автор: Гудрат Мехдиев
# Версия проекта: см. app/__init__.py
"""Измерение скорости/качества интернета."""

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
from ._core import PING, _Cancelled, _check_cancel, _set

# ---- скорость / качество интернета ---------------------------------------------
# Только ручной модуль (никогда не входит в полный/плановый скан — использует реальный трафик
# и обращается к внешнему серверу). Измеряет задержку/джиттер/потери до публичного
# резолвера и пропускную способность против бэкенда speed-test Cloudflare. Все находки —
# «info»: качество линии не вопрос безопасности и не должно двигать оценку.
# Чтения идут порциями и отбрасываются, чтобы 512 МБ Pi никогда не буферизовал
# всю передачу; оба направления ограничены по времени. Личность пользователя/устройства не
# отправляется — только обобщённый User-Agent и сами байты для измерения скорости.

_SPEED_DOWN = "https://speed.cloudflare.com/__down?bytes="  # + размер (лимит <100МБ)
_SPEED_DOWN_SIZE = 25_000_000                               # 25 МБ/запрос (200 OK)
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
        _speed_down_once(url)                # прогрев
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
        _speed_post_once(block)              # прогрев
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
    log.log(tr("Тест скорости: пинг, загрузка, отдача (внешний сервер Cloudflare)",
               "Speed test: ping, download, upload (external Cloudflare server)"),
            "speed")
    _set(jid, step=tr("Задержка до интернета…", "Latency to the internet…"), progress=10)
    lat = _speed_latency()
    _set(jid, step=tr("Измеряю загрузку…", "Measuring download…"), progress=35)
    dl = _speed_download()
    _set(jid, step=tr("Измеряю отдачу…", "Measuring upload…"), progress=70)
    ul = _speed_upload()
    _set(jid, step=tr("Готово", "Done"), progress=95)
    log.log(tr("Скорость", "Speed") + f": down={dl}, up={ul}, ping={lat.get('avg')}, "
            f"loss={lat.get('loss')}", "speed")

    parts = []
    if dl:
        parts.append(tr(f"загрузка {dl:.1f} Мбит/с", f"download {dl:.1f} Mbps"))
    if ul:
        parts.append(tr(f"отдача {ul:.1f} Мбит/с", f"upload {ul:.1f} Mbps"))
    if lat.get("avg") is not None:
        parts.append(tr(f"пинг {lat['avg']:.0f} мс", f"ping {lat['avg']:.0f} ms"))
    summary = ", ".join(parts) if parts else tr("нет данных", "no data")
    _set(jid, summary=tr(f"Скорость: {summary}", f"Speed: {summary}"))

    n = 0
    if not dl and not ul and lat.get("avg") is None:
        db.add_finding(
            None, "info", "Скорость",
            tr("Нет доступа к интернету", "No internet access"),
            tr("Не удалось измерить скорость: интернет недоступен или тест-сервер "
               "не отвечает.",
               "Couldn't measure speed: the internet is unavailable or the test "
               "server isn't responding."),
            tr("Проверьте, есть ли у прибора выход в интернет.",
               "Check whether the device has internet access."))
        return 1

    # Сохраняем структурированные числа, чтобы страница скорости рисовала датчики/полосы и
    # график динамики (находки хранят только человекочитаемый текст).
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
        extra += tr(f" Джиттер {lat['jitter']:.0f} мс.", f" Jitter {lat['jitter']:.0f} ms.")
    if lat.get("loss") is not None:
        extra += tr(f" Потери пакетов {lat['loss']:.0f}%.", f" Packet loss {lat['loss']:.0f}%.")
    db.add_finding(
        None, "info", "Скорость",
        tr("Скорость интернета", "Internet speed"),
        tr(f"Измерено: {summary}.{extra} Тест выполнялся до внешнего сервера "
           "Cloudflare. Это справочная оценка качества канала, а не проблема "
           "безопасности.",
           f"Measured: {summary}.{extra} The test ran against the external Cloudflare "
           "server. This is a reference estimate of link quality, not a security issue."),
        tr("Запускайте по необходимости — модуль использует реальный трафик и не "
           "входит в общий/плановый анализ.",
           "Run as needed — the module uses real traffic and isn't part of the "
           "general/scheduled analysis."))
    n += 1

    loss = lat.get("loss") or 0
    avg = lat.get("avg")
    if loss >= 2:
        db.add_finding(
            None, "info", "Скорость",
            tr("Потери пакетов до интернета", "Packet loss to the internet"),
            tr(f"При пинге до {lat['host']} потеряно {loss:.0f}% пакетов — канал "
               "нестабилен (возможны обрывы в звонках и играх).",
               f"Pinging {lat['host']} lost {loss:.0f}% of packets — the link is "
               "unstable (calls and games may drop)."),
            tr("Проверьте Wi-Fi/кабель и загрузку канала; при повторении — "
               "обратитесь к провайдеру.",
               "Check Wi-Fi/cable and link load; if it recurs, contact your provider."))
        n += 1
    elif avg is not None and avg >= 100:
        db.add_finding(
            None, "info", "Скорость",
            tr("Высокая задержка до интернета", "High latency to the internet"),
            tr(f"Средний пинг до {lat['host']} — {avg:.0f} мс.",
               f"Average ping to {lat['host']} is {avg:.0f} ms."),
            tr("Высокий пинг заметен в играх и видеозвонках; часто связан с Wi-Fi "
               "или перегрузкой канала.",
               "High ping is noticeable in games and video calls; often related to "
               "Wi-Fi or a congested link."))
        n += 1
    return n

__all__ = ['_SPEED_DOWN', '_SPEED_DOWN_SIZE', '_SPEED_UA', '_SPEED_UP', '_speed_down_once', '_speed_download', '_speed_latency', '_speed_post_once', '_speed_scan', '_speed_upload']
