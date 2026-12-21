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
from ..i18n import tr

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
    i18n.set_lang(db.get_settings().get("lang", "ru"))  # метки/логи — на языке интерфейса
    if target and not _valid_target(target):
        log.log(tr(f"Отклонён недопустимый target «{target}» — сканируем сеть целиком",
                   f"Rejected invalid target \"{target}\" — scanning the whole network"),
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
            "progress": 0, "step": tr("Запуск…", "Starting…"), "started": time.time(),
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
        log.log(tr(f"Запуск анализа «{jtype}»", f"Starting analysis \"{jtype}\"")
                + (f" ({target})" if target else ""), "скан")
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
            _set(jid, summary=tr(f"Найдено устройств: {len(hosts)}",
                                 f"Devices found: {len(hosts)}"))
        elif jtype == "ports":
            n = _scan_ports(jid, target)
            _set(jid, summary=tr(f"Просканировано хостов: {n}", f"Hosts scanned: {n}"))
        elif jtype == "vuln":
            n = _vuln_scan(jid, target)
            _set(jid, summary=tr(f"Проверок уязвимостей: {n}", f"Vulnerability checks: {n}"))
        elif jtype == "passwords":
            n = _password_check(jid, target)
            _set(jid, summary=(tr(f"Найдено заводских паролей: {n}",
                                  f"Factory passwords found: {n}") if n
                               else tr("Заводских паролей не найдено",
                                       "No factory passwords found")))
        elif jtype == "changes":
            _changes_scan(jid, target)  # задаёт свою сводку
        elif jtype == "router":
            n = _router_check(jid, target)
            _set(jid, summary=tr(f"Проверок роутера: {n}", f"Router checks: {n}"))
        elif jtype == "wifi":
            # Объединённый модуль Wi-Fi: безопасность радио + WPS + защита от deauth, каждый
            # пишет свою категорию находок (Wi-Fi/WPS/Deauth), показываемую вместе.
            n = _wifi_scan(jid, target)
            _check_cancel()
            n += _wps_scan(jid, target)
            _check_cancel()
            n += _deauth_scan(jid, target)
            _set(jid, summary=tr(f"Wi-Fi: проверок {n}", f"Wi-Fi: {n} checks"))
        elif jtype == "shares":
            n = _shares_scan(jid, target)
            _set(jid, summary=get_job(jid).get("summary")
                 or tr(f"Папки: проверок {n}", f"Shares: {n} checks"))
        elif jtype == "cameras":
            n = _cameras_scan(jid, target)
            _set(jid, summary=get_job(jid).get("summary")
                 or tr(f"Камеры: проверок {n}", f"Cameras: {n} checks"))
        elif jtype == "dns":
            n = _dns_scan(jid, target)
            _set(jid, summary=get_job(jid).get("summary")
                 or tr(f"DNS: проверок {n}", f"DNS: {n} checks"))
        elif jtype == "exposure":
            n = _exposure_scan(jid, target)
            _set(jid, summary=get_job(jid).get("summary")
                 or tr(f"Экспозиция: проверок {n}", f"Exposure: {n} checks"))
        elif jtype == "mitm":
            n = _mitm_scan(jid, target)
            _set(jid, summary=tr(f"Защита от MITM: проверок {n}", f"MITM protection: {n} checks"))
        elif jtype == "snmp":
            n = _snmp_scan(jid, target)
            _set(jid, summary=get_job(jid).get("summary")
                 or tr(f"SNMP: проверок {n}", f"SNMP: {n} checks"))
        elif jtype == "printers":
            n = _printers_scan(jid, target)
            _set(jid, summary=get_job(jid).get("summary")
                 or tr(f"Принтеры: проверок {n}", f"Printers: {n} checks"))
        elif jtype == "speed":
            n = _speed_scan(jid, target)
            _set(jid, summary=get_job(jid).get("summary")
                 or tr("Тест скорости завершён", "Speed test finished"))
        elif jtype == "iot":
            n = _mqtt_adb_scan(jid, target)
            _set(jid, summary=get_job(jid).get("summary")
                 or tr(f"MQTT/ADB: находок {n}", f"MQTT/ADB: {n} findings"))
        elif jtype == "deep_ports":
            n = _deep_ports_scan(jid, target)
            _set(jid, summary=get_job(jid).get("summary")
                 or tr(f"Глубокий скан: хостов {n}", f"Deep scan: {n} hosts"))
        elif jtype == "udp_scan":
            n = _udp_scan(jid, target)
            _set(jid, summary=get_job(jid).get("summary")
                 or tr(f"UDP-скан: открыто {n}", f"UDP scan: {n} open"))
        else:
            raise ValueError(f"Неизвестный тип анализа: {jtype}")
        _set(jid, status="done", step=tr("Готово", "Done"))
        log.log(tr(f"Анализ «{jtype}» завершён: {get_job(jid).get('summary') or 'готово'}",
                   f"Analysis \"{jtype}\" finished: {get_job(jid).get('summary') or 'done'}"), "скан")
        try:
            if db.get_settings().get("sound_done"):
                hw.beep("done")        # звуковой сигнал «анализ завершён»
        except Exception:
            pass
    except _Cancelled:
        _set(jid, status="cancelled", step=tr("Остановлено", "Stopped"),
             summary=tr("Сканирование остановлено", "Scan stopped"))
        log.log(tr(f"Анализ «{jtype}» остановлен пользователем",
                   f"Analysis \"{jtype}\" stopped by the user"), "скан")
    except Exception as e:  # noqa: BLE001 - показать любую ошибку движка в интерфейсе
        _set(jid, status="error", step=tr("Ошибка", "Error"), summary=str(e))
        log.log(tr(f"Анализ «{jtype}» — ошибка: {e}", f"Analysis \"{jtype}\" — error: {e}"), "скан")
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
    _set(jid, step=tr(f"Обнаружение устройств в {subnet}…",
                      f"Discovering devices on {subnet}…"), progress=5)
    hosts = _discover_all(target, jid)
    _set(jid, step=tr("Сканирование портов…", "Scanning ports…"), progress=45)
    _scan_ports(jid, None)
    _classify_hosts()  # уточняем типы устройств теперь, когда порты известны
    _set(jid, step=tr("Анализ рисков…", "Risk analysis…"), progress=85)
    _risk_review()
    _set(jid, summary=tr(f"Устройств: {len(hosts)}; анализ завершён",
                         f"Devices: {len(hosts)}; analysis finished"))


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
# Метки — пары (ru, en); переводятся через tr(*label) при показе (phase/step).
_FULL_MODULES = [
    (("Роутер", "Router"), lambda jid: _router_check(jid, None)),
    (("Wi-Fi", "Wi-Fi"), lambda jid: _wifi_scan(jid, None)),
    (("WPS", "WPS"), lambda jid: _wps_scan(jid, None)),
    (("DNS-гигиена", "DNS hygiene"), lambda jid: _dns_scan(jid, None)),
    (("Защита от MITM", "MITM protection"), lambda jid: _mitm_scan(jid, None)),
    (("Сетевые папки", "Network shares"), lambda jid: _shares_scan(jid, None)),
    (("Сетевые принтеры", "Network printers"), lambda jid: _printers_scan(jid, None)),
    (("Открытые камеры", "Open cameras"), lambda jid: _cameras_scan(jid, None)),
    (("Защита от deauth", "Deauth protection"), lambda jid: _deauth_scan(jid, None)),
    (("IoT: MQTT/ADB", "IoT: MQTT/ADB"), lambda jid: _mqtt_adb_scan(jid, None)),
    (("SNMP «public»", "SNMP \"public\""), lambda jid: _snmp_scan(jid, None)),
    (("Внешняя экспозиция", "External exposure"), lambda jid: _exposure_scan(jid, None)),
    # только NSE (без проверки рисков), чтобы не стереть находки выше.
    (("Уязвимости", "Vulnerabilities"), lambda jid: _vuln_nse(jid, None)),
]


def _job_full_all(jid: str, target: str | None) -> None:
    """«Полное сканирование»: network discovery + risk review, then every safe
    module in sequence. Device inventory and findings were wiped by the caller."""
    subnet = target or netinfo.guess_subnet()
    # `phase` — отдельное поле, которое модульные сканы никогда не перезаписывают (они задают
    # только `step`), поэтому интерфейс всегда может показать «3/10 · WPS», даже пока модуль
    # обновляет свой step — прибор никогда не выглядит зависшим на одном долгом модуле.
    _set(jid, phase=tr("Подготовка", "Preparing"),
         step=tr(f"Обнаружение устройств в {subnet}…", f"Discovering devices on {subnet}…"),
         progress=2)
    hosts = _discover_all(target, jid)
    _set(jid, step=tr("Сканирование портов…", "Scanning ports…"), progress=12)
    _scan_ports(jid, None)
    _classify_hosts()
    _set(jid, step=tr("Анализ рисков…", "Risk analysis…"), progress=22)
    _risk_review()

    total = len(_FULL_MODULES)
    for i, (pair, fn) in enumerate(_FULL_MODULES):
        _check_cancel()
        label = tr(*pair)
        _set(jid, phase=f"{i + 1}/{total} · {label}", step=f"{label}…",
             summary="", progress=25 + int(70 * i / total))
        try:
            fn(jid)
        except _Cancelled:
            raise
        except Exception as e:  # noqa: BLE001 - один модуль не должен прерывать остальные
            log.log(tr(f"Полное сканирование: «{label}» — ошибка: {e}",
                       f"Full scan: \"{label}\" — error: {e}"), "скан")
    _set(jid, phase="", step=tr("Готово", "Done"), progress=97,
         summary=tr(f"Полное сканирование: устройств {len(hosts)}",
                    f"Full scan: {len(hosts)} devices"))
