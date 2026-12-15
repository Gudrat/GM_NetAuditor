"""Background scheduler for periodic scans + notifications.

Runs as a daemon thread inside the server process (no extra systemd unit).
Opt-in and configurable from the Settings screen; the loop re-reads settings
every tick, so changes apply without restarting the service.
"""

import threading
import time

from . import db, notify, scanner

_CHECK_SEC = 30       # how often to re-check whether a scan is due
_WAIT_TICKS = 150     # cap the wait for a scheduled scan at ~15 min (150*6s)

_started = False
_lock = threading.Lock()


def start() -> None:
    global _started
    with _lock:
        if _started:
            return
        _started = True
    threading.Thread(target=_loop, daemon=True).start()


def _loop() -> None:
    while True:
        try:
            _tick()
        except Exception:  # noqa: BLE001 - never let the scheduler die
            pass
        time.sleep(_CHECK_SEC)


def _tick() -> None:
    s = db.get_settings()
    if not s.get("sched_enabled"):
        return

    interval = max(5, int(s.get("sched_interval_min") or 180)) * 60
    now = time.time()
    try:
        last = float(db.get_state("last_sched_run") or 0)
    except (TypeError, ValueError):
        last = 0.0
    if now - last < interval:
        return
    if scanner.any_running():
        return  # don't pile scans up on a weak device

    db.set_state("last_sched_run", str(now))
    # Scheduled scans are always the light change-detection pass. Heavier types
    # (full/vuln) and especially "passwords" (device-lockout risk) must never run
    # unattended, so the scheduler ignores sched_type and never trusts it.
    jid, _ = scanner.start_job("changes")

    for _ in range(_WAIT_TICKS):
        job = scanner.get_job(jid)
        if not job or job.get("status") in ("done", "error"):
            break
        time.sleep(6)

    if not s.get("notify_enabled"):
        return
    findings = db.findings_since(now, s.get("notify_min_sev") or "medium")
    if findings:
        notify.notify(s, "NetAuditor: обнаружены события в сети", findings)
