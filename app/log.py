"""In-memory ring buffer of scan log lines, also echoed to stdout (journald).

Gives a visible trace of what a scan actually did — which host/port it probed,
what it found there, and why it skipped a panel — so behaviour can be checked
on devices other than the one it was first tested on. Never logs passwords.
"""

import threading
import time
from collections import deque

_LINES: deque = deque(maxlen=1000)
_LOCK = threading.Lock()


def log(msg: str, cat: str = "") -> None:
    ts = time.strftime("%H:%M:%S")
    with _LOCK:
        _LINES.append({"t": ts, "cat": cat, "msg": str(msg)})
    print(f"[{ts}] {cat + ': ' if cat else ''}{msg}", flush=True)


def recent(n: int = 300) -> list[dict]:
    with _LOCK:
        items = list(_LINES)
    return items[-max(1, n):]


def clear() -> None:
    with _LOCK:
        _LINES.clear()
