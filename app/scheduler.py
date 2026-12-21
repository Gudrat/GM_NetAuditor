# Автор: Гудрат Мехдиев
# Версия проекта: см. app/__init__.py
"""Фоновый планировщик периодических сканирований и уведомлений.

Работает как демон-поток внутри процесса сервера (без отдельного юнита systemd).
Включается по желанию и настраивается на экране «Настройки»; цикл перечитывает
настройки на каждом тике, поэтому изменения применяются без перезапуска сервиса.
"""

import threading
import time

from . import db, notify, scanner
from .i18n import tr

_CHECK_SEC = 30       # как часто перепроверять, не пора ли запускать скан
_WAIT_TICKS = 150     # ограничение ожидания запланированного скана ~15 мин (150*6с)

_started = False
_lock = threading.Lock()


def start() -> None:
    """Запустить фоновый поток планировщика один раз (повторные вызовы игнорируются)."""
    global _started
    with _lock:
        if _started:                       # уже запущен — ничего не делаем
            return
        _started = True
    # Не запускаем скан сразу после загрузки прибора: отсчитываем интервал от
    # старта приложения, а не от прошлого запуска (иначе после перезагрузки скан
    # срабатывал бы на первом же тике).
    try:
        db.set_state("last_sched_run", str(time.time()))
    except Exception:  # noqa: BLE001 - старт планировщика не должен падать из-за БД
        pass
    threading.Thread(target=_loop, daemon=True).start()


def note_saved() -> None:
    """Сбросить отсчёт автоскана при сохранении настроек: следующий скан — через
    полный интервал от момента «Сохранить», а не от прошлого запуска."""
    try:
        db.set_state("last_sched_run", str(time.time()))
    except Exception:  # noqa: BLE001
        pass


def _loop() -> None:
    """Бесконечный цикл: каждые _CHECK_SEC секунд вызывать _tick, не давая потоку упасть."""
    while True:
        try:
            _tick()
        except Exception:  # noqa: BLE001 - планировщик не должен умирать ни при какой ошибке
            pass
        time.sleep(_CHECK_SEC)


def _tick() -> None:
    """Один тик: если автоскан включён и подошёл срок — запустить проверку и, при нужде, уведомить."""
    s = db.get_settings()
    if not s.get("sched_enabled"):         # автосканирование выключено в настройках
        return

    interval = max(5, int(s.get("sched_interval_min") or 180)) * 60
    now = time.time()
    try:
        last = float(db.get_state("last_sched_run") or 0)
    except (TypeError, ValueError):
        last = 0.0
    if now - last < interval:              # срок ещё не подошёл
        return
    if scanner.any_running():
        return  # не копим сканы на слабом приборе

    db.set_state("last_sched_run", str(now))
    # По расписанию всегда выполняется лёгкая проверка изменений. Более тяжёлые
    # типы (full/vuln) и особенно «passwords» (риск блокировки устройств) никогда
    # не должны идти без присмотра, поэтому планировщик игнорирует sched_type.
    jid, _ = scanner.start_job("changes")

    for _ in range(_WAIT_TICKS):           # ждём завершения скана, но не дольше лимита
        job = scanner.get_job(jid)
        if not job or job.get("status") in ("done", "error"):
            break
        time.sleep(6)

    if not s.get("notify_enabled"):        # уведомления выключены — выходим
        return
    findings = db.findings_since(now, s.get("notify_min_sev") or "medium")
    if findings:                           # есть новые находки нужной важности — шлём уведомление
        notify.notify(s, tr("GM NetAuditor: обнаружены события в сети",
                            "GM NetAuditor: network events detected"), findings)
