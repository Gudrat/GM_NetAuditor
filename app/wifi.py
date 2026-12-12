"""Wi-Fi connection management via nmcli.

Lets the appliance join a Wi-Fi network from its own touch UI instead of the
Raspberry Pi OS settings. The service runs as root, so nmcli can change the
system connection. This is device self-configuration on the user's own
network — the user types their own Wi-Fi password on the on-screen keyboard.
"""

import shutil
import subprocess

NMCLI = shutil.which("nmcli")


def available() -> bool:
    return bool(NMCLI)


def _split(line: str) -> list[str]:
    """Split one `nmcli -t` line on unescaped ':' (escaped as '\\:')."""
    out, cur, i = [], "", 0
    while i < len(line):
        c = line[i]
        if c == "\\" and i + 1 < len(line):
            cur += line[i + 1]
            i += 2
            continue
        if c == ":":
            out.append(cur)
            cur = ""
            i += 1
            continue
        cur += c
        i += 1
    out.append(cur)
    return out


def _run(args: list[str], timeout: int = 20) -> subprocess.CompletedProcess | None:
    if not NMCLI:
        return None
    try:
        return subprocess.run([NMCLI, *args], capture_output=True,
                              text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return None


def status() -> dict:
    """The current Wi-Fi connection, if any."""
    out = {"connected": False, "ssid": "", "signal": 0, "ip": ""}
    if not NMCLI:
        return out
    r = _run(["-t", "-f", "ACTIVE,SSID,SIGNAL", "dev", "wifi"], timeout=10)
    if r:
        for line in r.stdout.splitlines():
            f = _split(line)
            if len(f) >= 3 and f[0] == "yes" and f[1]:
                out["ssid"] = f[1]
                out["signal"] = int(f[2]) if f[2].isdigit() else 0
                out["connected"] = True
                break
    r = _run(["-t", "-f", "IP4.ADDRESS", "dev", "show"], timeout=10)
    if r:
        for line in r.stdout.splitlines():
            if line.startswith("IP4.ADDRESS") and ":" in line:
                ip = line.split(":", 1)[1].split("/")[0].strip()
                if ip:
                    out["ip"] = ip
                    break
    return out


def scan() -> list[dict]:
    """Nearby networks, deduped by SSID, strongest signal first."""
    if not NMCLI:
        return []
    _run(["dev", "wifi", "rescan"], timeout=30)
    r = _run(["-t", "-f", "ACTIVE,SSID,SIGNAL,SECURITY", "dev", "wifi", "list"],
             timeout=30)
    if not r:
        return []
    best: dict[str, dict] = {}
    for line in r.stdout.splitlines():
        f = _split(line)
        if len(f) < 4 or not f[1]:
            continue
        active, ssid, sig, sec = f[0], f[1], f[2], f[3]
        try:
            signal = int(sig)
        except ValueError:
            signal = 0
        secured = bool(sec and sec not in ("", "--"))
        cur = best.get(ssid)
        if cur is None or signal > cur["signal"]:
            best[ssid] = {"ssid": ssid, "signal": signal,
                          "secured": secured, "active": active == "yes"}
    return sorted(best.values(), key=lambda n: n["signal"], reverse=True)


def connect(ssid: str, password: str = "") -> dict:
    """Join a network. Returns {ok, error}."""
    if not NMCLI:
        return {"ok": False, "error": "nmcli недоступен"}
    if not ssid:
        return {"ok": False, "error": "не указана сеть"}
    cmd = ["dev", "wifi", "connect", ssid]
    if password:
        cmd += ["password", password]
    r = _run(cmd, timeout=50)
    if r is None:
        return {"ok": False, "error": "не удалось запустить nmcli"}
    if r.returncode == 0:
        return {"ok": True}
    err = (r.stderr or r.stdout or "").strip()
    err = err.replace("Error:", "").strip() or "не удалось подключиться"
    return {"ok": False, "error": err[:200]}
