# Автор: Гудрат Мехдиев
# Версия проекта: см. app/__init__.py
"""Помощники по локальной сети: определить LAN-IP прибора и его подсеть /24."""

import socket


def get_lan_ip() -> str:
    """LAN-адрес IPv4 этого устройства по лучшей оценке (пакеты наружу не отправляются)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        # Подключение UDP-сокета не шлёт пакетов; оно лишь выбирает исходящий
        # интерфейс, который ОС использовала бы для доступа к публичному адресу.
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def guess_subnet(ip: str | None = None) -> str:
    """Определить локальную подсеть /24 (например, 192.168.0.0/24) по LAN-IP."""
    ip = ip or get_lan_ip()
    parts = ip.split(".")
    # loopback (нет сети) — весь 127.0.0.0/8 висит на lo, скан дал бы 254 «localhost»
    if len(parts) != 4 or parts[0] == "127":
        return "192.168.0.0/24"
    return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"


def guess_gateway(ip: str | None = None) -> str:
    """Типичный адрес шлюза для локальной /24 (x.y.z.1)."""
    ip = ip or get_lan_ip()
    parts = ip.split(".")
    if len(parts) != 4 or parts[0] == "127":  # нет сети — отдаём типовой дефолт, не loopback
        return "192.168.0.1"
    return f"{parts[0]}.{parts[1]}.{parts[2]}.1"
