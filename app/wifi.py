# Автор: Гудрат Мехдиев
# Версия проекта: см. app/__init__.py
"""Управление подключением к Wi-Fi через nmcli.

Позволяет прибору присоединиться к сети Wi-Fi со своего сенсорного интерфейса,
а не из настроек Raspberry Pi OS. Сервис работает от root, поэтому nmcli может
менять системное подключение. Это самонастройка устройства в собственной сети
пользователя — он сам вводит свой пароль Wi-Fi на экранной клавиатуре.
"""

import shutil
import subprocess

NMCLI = shutil.which("nmcli")


def available() -> bool:
    """True, если в системе есть nmcli (значит, Wi-Fi можно настраивать)."""
    return bool(NMCLI)


def _split(line: str) -> list[str]:
    """Разбить одну строку вывода `nmcli -t` по неэкранированным ':' (экранированные — как '\\:')."""
    out, cur, i = [], "", 0
    while i < len(line):
        c = line[i]
        if c == "\\" and i + 1 < len(line):   # экранированный символ — берём следующий как есть
            cur += line[i + 1]
            i += 2
            continue
        if c == ":":                           # разделитель полей
            out.append(cur)
            cur = ""
            i += 1
            continue
        cur += c
        i += 1
    out.append(cur)
    return out


def _run(args: list[str], timeout: int = 20) -> subprocess.CompletedProcess | None:
    """Запустить nmcli с аргументами; None, если nmcli нет или запуск не удался."""
    if not NMCLI:
        return None
    try:
        return subprocess.run([NMCLI, *args], capture_output=True,
                              text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return None


def status() -> dict:
    """Текущее подключение Wi-Fi, если есть: {connected, ssid, signal, ip}."""
    out = {"connected": False, "ssid": "", "signal": 0, "ip": ""}
    if not NMCLI:
        return out
    r = _run(["-t", "-f", "ACTIVE,SSID,SIGNAL", "dev", "wifi"], timeout=10)
    if r:
        for line in r.stdout.splitlines():
            f = _split(line)
            if len(f) >= 3 and f[0] == "yes" and f[1]:   # активная сеть с непустым SSID
                out["ssid"] = f[1]
                out["signal"] = int(f[2]) if f[2].isdigit() else 0
                out["connected"] = True
                break
    r = _run(["-t", "-f", "IP4.ADDRESS", "dev", "show"], timeout=10)
    if r:
        for line in r.stdout.splitlines():
            if line.startswith("IP4.ADDRESS") and ":" in line:   # строка с IPv4-адресом
                ip = line.split(":", 1)[1].split("/")[0].strip()
                if ip:
                    out["ip"] = ip
                    break
    return out


def scan() -> list[dict]:
    """Соседние сети, без дублей по SSID, сильнейший сигнал первым."""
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
        if len(f) < 4 or not f[1]:         # неполная строка или пустой SSID — пропуск
            continue
        active, ssid, sig, sec = f[0], f[1], f[2], f[3]
        try:
            signal = int(sig)
        except ValueError:
            signal = 0
        secured = bool(sec and sec not in ("", "--"))
        cur = best.get(ssid)
        if cur is None or signal > cur["signal"]:   # оставляем самый сильный экземпляр SSID
            best[ssid] = {"ssid": ssid, "signal": signal,
                          "secured": secured, "active": active == "yes"}
    return sorted(best.values(), key=lambda n: n["signal"], reverse=True)


def channels() -> list[dict]:
    """Все соседние точки по BSSID (без дедупа) с каналом — для статистики эфира 2.4 ГГц.
    Отличается от scan(): там один экземпляр на SSID, здесь каждая точка занимает свой канал."""
    if not NMCLI:
        return []
    _run(["dev", "wifi", "rescan"], timeout=30)
    r = _run(["-t", "-f", "ACTIVE,SSID,BSSID,CHAN,SIGNAL,SECURITY", "dev", "wifi", "list"],
             timeout=30)
    if not r:
        return []
    out = []
    for line in r.stdout.splitlines():
        f = _split(line)
        if len(f) < 6:
            continue
        try:
            chan = int(f[3])
        except ValueError:                     # без канала строка для статистики бесполезна
            continue
        try:
            signal = int(f[4])
        except ValueError:
            signal = 0
        out.append({"ssid": f[1], "bssid": f[2].upper(), "chan": chan,
                    "signal": signal, "secured": bool(f[5] and f[5] not in ("", "--")),
                    "active": f[0] == "yes"})
    return out


def connect(ssid: str, password: str = "") -> dict:
    """Подключиться к сети. Возвращает {ok, error}."""
    if not NMCLI:
        return {"ok": False, "error": "nmcli недоступен"}
    if not ssid:
        return {"ok": False, "error": "не указана сеть"}
    cmd = ["dev", "wifi", "connect", ssid]
    if password:                           # пароль добавляем, только если он задан
        cmd += ["password", password]
    r = _run(cmd, timeout=50)
    if r is None:
        return {"ok": False, "error": "не удалось запустить nmcli"}
    if r.returncode == 0:
        return {"ok": True}
    err = (r.stderr or r.stdout or "").strip()
    err = err.replace("Error:", "").strip() or "не удалось подключиться"
    return {"ok": False, "error": err[:200]}
