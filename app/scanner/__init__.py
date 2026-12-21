# Автор: Гудрат Мехдиев
# Версия проекта: см. app/__init__.py
"""Движок сканирования.

У каждого типа скана есть настоящая реализация, вызывающая `nmap`, и
заглушка-резерв на случай, когда nmap не установлен (например, при разработке
на ноутбуке), чтобы интерфейсу всегда было что показать.

Сканы выполняются как фоновые задания в реестре в памяти; результаты
сохраняются в базу данных SQLite."""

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
from .. import i18n

from ._core import *
from .changes import *
from .discovery import *
from .exposure import *
from .mitm import *
from .passwords import *
from .ports_services import *
from .speed import *
from .vuln_router import *
from .wifi import *

def start_job(jtype: str, target: str | None = None) -> tuple[str, bool]:
    """Start a scan. Returns (job_id, started). If a scan is already running,
    does NOT start a second one (would swap a 512 MB Pi to death) — returns the
    running job's id with started=False so the caller can say "уже идёт". The
    check-and-insert is atomic under the lock to avoid a race between clients."""
    if target and not _valid_target(target):
        log.log(f"Отклонён недопустимый target «{target}» — сканируем сеть целиком",
                "скан")
        target = None
    with _JLOCK:
        running = next((j for j in _JOBS.values()
                        if j.get("status") == "running"), None)
        if running:
            return running["id"], False
        jid = uuid.uuid4().hex[:8]
        _JOBS[jid] = {
            "id": jid, "type": jtype, "target": target, "status": "running",
            "progress": 0, "step": "Запуск…", "started": time.time(),
            "finished": None, "summary": "", "nmap": bool(NMAP), "cancel": False,
        }
        # Ограничиваем память на приборе 24/7: убираем самые старые завершённые задания, чтобы
        # реестр не рос без предела за месяцы плановых сканирований.
        if len(_JOBS) > 60:
            old = [k for k, v in _JOBS.items() if v.get("status") != "running"]
            for k in old[:len(_JOBS) - 50]:
                _JOBS.pop(k, None)
    threading.Thread(target=_run_job, args=(jid,), daemon=True).start()
    return jid, True


def _run_job(jid: str) -> None:
    _CUR.jid = jid
    job = get_job(jid)
    try:
        i18n.set_lang(db.get_settings().get("lang", "ru"))  # находки — на языке интерфейса
        jtype = job["type"]
        target = job["target"]
        log.log(f"Запуск анализа «{jtype}»" + (f" ({target})" if target else ""), "скан")
        if jtype == "full":
            _job_full(jid, target)
        elif jtype == "full_reset":
            # «Полное сканирование»: wipe everything found so far (all findings,
            # все устройства и их порты), затем по порядку запускаем все безопасные модули.
            db.clear_findings()
            db.clear_devices()
            _job_full_all(jid, target)
        elif jtype == "discovery":
            hosts = _discover_all(target, jid)
            _set(jid, summary=f"Найдено устройств: {len(hosts)}")
        elif jtype == "ports":
            n = _scan_ports(jid, target)
            _set(jid, summary=f"Просканировано хостов: {n}")
        elif jtype == "vuln":
            n = _vuln_scan(jid, target)
            _set(jid, summary=f"Проверок уязвимостей: {n}")
        elif jtype == "passwords":
            n = _password_check(jid, target)
            _set(jid, summary=(f"Найдено заводских паролей: {n}" if n
                               else "Заводских паролей не найдено"))
        elif jtype == "changes":
            _changes_scan(jid, target)  # задаёт свою сводку
        elif jtype == "router":
            n = _router_check(jid, target)
            _set(jid, summary=f"Проверок роутера: {n}")
        elif jtype == "wifi":
            # Объединённый модуль Wi-Fi: безопасность радио + WPS + защита от deauth, каждый
            # пишет свою категорию находок (Wi-Fi/WPS/Deauth), показываемую вместе.
            n = _wifi_scan(jid, target)
            _check_cancel()
            n += _wps_scan(jid, target)
            _check_cancel()
            n += _deauth_scan(jid, target)
            _set(jid, summary=f"Wi-Fi: проверок {n}")
        elif jtype == "shares":
            n = _shares_scan(jid, target)
            _set(jid, summary=get_job(jid).get("summary") or f"Папки: проверок {n}")
        elif jtype == "cameras":
            n = _cameras_scan(jid, target)
            _set(jid, summary=get_job(jid).get("summary") or f"Камеры: проверок {n}")
        elif jtype == "dns":
            n = _dns_scan(jid, target)
            _set(jid, summary=get_job(jid).get("summary") or f"DNS: проверок {n}")
        elif jtype == "exposure":
            n = _exposure_scan(jid, target)
            _set(jid, summary=get_job(jid).get("summary") or f"Экспозиция: проверок {n}")
        elif jtype == "mitm":
            n = _mitm_scan(jid, target)
            _set(jid, summary=f"Защита от MITM: проверок {n}")
        elif jtype == "snmp":
            n = _snmp_scan(jid, target)
            _set(jid, summary=get_job(jid).get("summary") or f"SNMP: проверок {n}")
        elif jtype == "printers":
            n = _printers_scan(jid, target)
            _set(jid, summary=get_job(jid).get("summary") or f"Принтеры: проверок {n}")
        elif jtype == "speed":
            n = _speed_scan(jid, target)
            _set(jid, summary=get_job(jid).get("summary") or "Тест скорости завершён")
        elif jtype == "iot":
            n = _mqtt_adb_scan(jid, target)
            _set(jid, summary=get_job(jid).get("summary") or f"MQTT/ADB: находок {n}")
        elif jtype == "deep_ports":
            n = _deep_ports_scan(jid, target)
            _set(jid, summary=get_job(jid).get("summary") or f"Глубокий скан: хостов {n}")
        elif jtype == "udp_scan":
            n = _udp_scan(jid, target)
            _set(jid, summary=get_job(jid).get("summary") or f"UDP-скан: открыто {n}")
        else:
            raise ValueError(f"Неизвестный тип анализа: {jtype}")
        _set(jid, status="done", step="Готово")
        log.log(f"Анализ «{jtype}» завершён: {get_job(jid).get('summary') or 'готово'}", "скан")
        try:
            if db.get_settings().get("sound_done"):
                hw.beep("done")        # звуковой сигнал «анализ завершён»
        except Exception:
            pass
    except _Cancelled:
        _set(jid, status="cancelled", step="Остановлено",
             summary="Сканирование остановлено")
        log.log(f"Анализ «{jtype}» остановлен пользователем", "скан")
    except Exception as e:  # noqa: BLE001 - показать любую ошибку движка в интерфейсе
        _set(jid, status="error", step="Ошибка", summary=str(e))
        log.log(f"Анализ «{jtype}» — ошибка: {e}", "скан")
    finally:
        with _JLOCK:
            _PROCS.pop(jid, None)
        _set(jid, progress=100, finished=time.time())
        db.record_scan(get_job(jid))
        try:
            db.snapshot_score()   # пополняем динамику оценки безопасности
        except Exception:  # noqa: BLE001 - учёт не должен срывать скан
            pass


# ---- полный цепочечный скан -------------------------------------------------

def _job_full(jid: str, target: str | None) -> None:
    subnet = target or netinfo.guess_subnet()
    _set(jid, step=f"Обнаружение устройств в {subnet}…", progress=5)
    hosts = _discover_all(target, jid)
    _set(jid, step="Сканирование портов…", progress=45)
    _scan_ports(jid, None)
    _classify_hosts()  # уточняем типы устройств теперь, когда порты известны
    _set(jid, step="Анализ рисков…", progress=85)
    _risk_review()
    _set(jid, summary=f"Устройств: {len(hosts)}; анализ завершён")


# Modules run, in order, by «Полное сканирование». Each clears only its own
# категорию находок, поэтому они безопасно идут после проверки рисков (которая стирает
# все находки). Исключены намеренно: пароли (могут заблокировать устройства — по согласию)
# и скорость (реальный внешний трафик) остаются ручными. Экспозиция ТЕПЕРЬ включена
# (она обращается к внешнему STUN-серверу за публичным IP — подтверждение полного скана
# dialog warns about this) and SNMP «public» too. «Изменения» is excluded: a full
# скан стирает всё и заново обнаруживает, поэтому сравнение с сохранённым эталоном здесь
# бессмысленно (и он лишний раз перезапускает обнаружение+порты). Остаётся
# отдельной, намеренной проверкой.
# Порядок важен: быстрые проверки первыми, чтобы находки появлялись быстро, а медленный
# скан уязвимостей (nmap --script vuln по всем хостам) идёт последним, чтобы он
# никогда не создавал впечатление «зависшего» скана до появления результатов.
_FULL_MODULES = [
    ("Роутер", lambda jid: _router_check(jid, None)),
    ("Wi-Fi", lambda jid: _wifi_scan(jid, None)),
    ("WPS", lambda jid: _wps_scan(jid, None)),
    ("DNS-гигиена", lambda jid: _dns_scan(jid, None)),
    ("Защита от MITM", lambda jid: _mitm_scan(jid, None)),
    ("Сетевые папки", lambda jid: _shares_scan(jid, None)),
    ("Сетевые принтеры", lambda jid: _printers_scan(jid, None)),
    ("Открытые камеры", lambda jid: _cameras_scan(jid, None)),
    ("Защита от deauth", lambda jid: _deauth_scan(jid, None)),
    ("IoT: MQTT/ADB", lambda jid: _mqtt_adb_scan(jid, None)),
    ("SNMP «public»", lambda jid: _snmp_scan(jid, None)),
    ("Внешняя экспозиция", lambda jid: _exposure_scan(jid, None)),
    # только NSE (без проверки рисков), чтобы не стереть находки выше.
    ("Уязвимости", lambda jid: _vuln_nse(jid, None)),
]


def _job_full_all(jid: str, target: str | None) -> None:
    """«Полное сканирование»: network discovery + risk review, then every safe
    module in sequence. Device inventory and findings were wiped by the caller."""
    subnet = target or netinfo.guess_subnet()
    # `phase` — отдельное поле, которое модульные сканы никогда не перезаписывают (они задают
    # только `step`), поэтому интерфейс всегда может показать «3/10 · WPS», даже пока модуль
    # обновляет свой step — прибор никогда не выглядит зависшим на одном долгом модуле.
    _set(jid, phase="Подготовка", step=f"Обнаружение устройств в {subnet}…",
         progress=2)
    hosts = _discover_all(target, jid)
    _set(jid, step="Сканирование портов…", progress=12)
    _scan_ports(jid, None)
    _classify_hosts()
    _set(jid, step="Анализ рисков…", progress=22)
    _risk_review()

    total = len(_FULL_MODULES)
    for i, (label, fn) in enumerate(_FULL_MODULES):
        _check_cancel()
        _set(jid, phase=f"{i + 1}/{total} · {label}", step=f"{label}…",
             summary="", progress=25 + int(70 * i / total))
        try:
            fn(jid)
        except _Cancelled:
            raise
        except Exception as e:  # noqa: BLE001 - один модуль не должен прерывать остальные
            log.log(f"Полное сканирование: «{label}» — ошибка: {e}", "скан")
    _set(jid, phase="", step="Готово", progress=97,
         summary=f"Полное сканирование: устройств {len(hosts)}")
