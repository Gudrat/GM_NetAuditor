"""Offline MAC → vendor lookup.

nmap ships a vendor-prefix database (`nmap-mac-prefixes`); we reuse it so a
device's manufacturer can be shown even when nmap's own ARP vendor field is
empty. Fully offline — nothing leaves the device.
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
    global _map
    _map = {}
    for path in _PATHS:
        if not os.path.isfile(path):
            continue
        try:
            with open(path, encoding="utf-8", errors="ignore") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    parts = line.split(None, 1)
                    if len(parts) == 2:
                        _map[parts[0].upper()] = parts[1]
        except OSError:
            pass
        break


def lookup(mac: str | None) -> str | None:
    """Return the vendor for a MAC address, or None if unknown."""
    if not mac:
        return None
    global _map
    if _map is None:
        with _lock:
            if _map is None:
                _load()
    prefix = mac.replace(":", "").replace("-", "").upper()[:6]
    return (_map or {}).get(prefix)
