# Автор: Гудрат Мехдиев
# Версия проекта: см. app/__init__.py
"""Оффлайн-определение производителя по MAC-адресу.

nmap поставляет базу префиксов производителей (`nmap-mac-prefixes`); мы её
переиспользуем, чтобы показывать изготовителя устройства даже когда поле vendor
из ARP-ответа nmap пустое. Полностью оффлайн — ничего не покидает прибор.
"""

import os
import threading

_PATHS = [
    "/usr/share/nmap/nmap-mac-prefixes",
    "/usr/local/share/nmap/nmap-mac-prefixes",
    "/opt/homebrew/share/nmap/nmap-mac-prefixes",
]

_map: dict[str, str] | None = None
_lock = threading.Lock()


def _load() -> None:
    """Загрузить базу префиксов из первого найденного пути в словарь _map."""
    global _map
    _map = {}
    for path in _PATHS:
        if not os.path.isfile(path):       # путь не существует — пробуем следующий
            continue
        try:
            with open(path, encoding="utf-8", errors="ignore") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#"):   # пустая строка/комментарий — пропуск
                        continue
                    parts = line.split(None, 1)
                    if len(parts) == 2:    # строка вида «ПРЕФИКС Производитель»
                        _map[parts[0].upper()] = parts[1]
        except OSError:
            pass
        break                              # берём только первый существующий файл


def lookup(mac: str | None) -> str | None:
    """Вернуть производителя по MAC-адресу или None, если префикс неизвестен."""
    if not mac:
        return None
    global _map
    if _map is None:                       # ленивая загрузка базы при первом вызове
        with _lock:
            if _map is None:               # двойная проверка под блокировкой
                _load()
    prefix = mac.replace(":", "").replace("-", "").upper()[:6]
    return (_map or {}).get(prefix)
