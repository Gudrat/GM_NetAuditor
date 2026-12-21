# Автор: Гудрат Мехдиев
# Версия проекта: см. app/__init__.py
"""Кольцевой буфер строк журнала сканирования в памяти, с дублированием в stdout (journald).

Даёт наглядный след того, что реально делал скан — какой хост/порт проверял,
что там нашёл и почему пропустил модуль, — чтобы поведение можно было проверять
и на других устройствах, а не только на том, где его отлаживали впервые.
Пароли в журнал никогда не пишутся.
"""

import threading
import time
from collections import deque

_LINES: deque = deque(maxlen=1000)
_LOCK = threading.Lock()


def log(msg: str, cat: str = "") -> None:
    """Добавить строку в журнал (метка времени + категория) и вывести её в stdout."""
    ts = time.strftime("%H:%M:%S")
    with _LOCK:
        _LINES.append({"t": ts, "cat": cat, "msg": str(msg)})
    print(f"[{ts}] {cat + ': ' if cat else ''}{msg}", flush=True)


def recent(n: int = 300) -> list[dict]:
    """Вернуть последние n строк журнала."""
    with _LOCK:
        items = list(_LINES)
    return items[-max(1, n):]


def clear() -> None:
    """Очистить журнал."""
    with _LOCK:
        _LINES.clear()
