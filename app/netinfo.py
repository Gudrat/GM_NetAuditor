"""Local network helpers: find this device's LAN IP and guess its /24 subnet."""

import socket


def get_lan_ip() -> str:
    """Best-effort LAN IPv4 of this device (no traffic actually sent)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        # Connecting a UDP socket does not send packets; it just picks the
        # outbound interface the OS would use to reach a public address.
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def guess_subnet(ip: str | None = None) -> str:
    """Guess the local /24 (e.g. 192.168.0.0/24) from the LAN IP."""
    ip = ip or get_lan_ip()
    parts = ip.split(".")
    if len(parts) != 4:
        return "192.168.0.0/24"
    return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"


def guess_gateway(ip: str | None = None) -> str:
    """Typical gateway address for the local /24 (x.y.z.1)."""
    ip = ip or get_lan_ip()
    parts = ip.split(".")
    if len(parts) != 4:
        return "192.168.0.1"
    return f"{parts[0]}.{parts[1]}.{parts[2]}.1"
