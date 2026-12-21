# Автор: Гудрат Мехдиев
# Версия проекта: см. app/__init__.py
"""Аудит Wi-Fi: радиоэфир, WPS и защита от deauth."""

import base64
import hashlib
import http.client
import http.cookiejar
import ipaddress
import json
import random
import secrets
import shutil
import socket
import ssl
import struct
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import xml.etree.ElementTree as ET
from html.parser import HTMLParser

from .. import db, hw, log, netinfo, oui
from ..i18n import tr
from ._core import IP, IW, NMCLI, TCPDUMP, _check_cancel, _set

# ---- аудит радиоэфира Wi-Fi ----------------------------------------------------

def _wifi_scan(jid: str, target: str | None = None) -> int:
    db.clear_findings("Wi-Fi")
    _set(jid, step=tr("Поиск Wi-Fi сетей…", "Searching for Wi-Fi networks…"), progress=20)
    nets = _nmcli_wifi() if NMCLI else _mock_wifi()
    _set(jid, step=tr("Анализ эфира…", "Analyzing the air…"), progress=70)
    return _wifi_findings(nets)


def _split_nmcli(line: str) -> list[str]:
    """Split one `nmcli -t` line on unescaped ':' (colons in BSSIDs are '\\:')."""
    out, cur, i = [], "", 0
    while i < len(line):
        ch = line[i]
        if ch == "\\" and i + 1 < len(line):
            cur += line[i + 1]
            i += 2
            continue
        if ch == ":":
            out.append(cur)
            cur = ""
            i += 1
            continue
        cur += ch
        i += 1
    out.append(cur)
    return out


def _nmcli_wifi() -> list[dict]:
    try:
        subprocess.run([NMCLI, "dev", "wifi", "rescan"],
                       capture_output=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        pass
    try:
        proc = subprocess.run(
            [NMCLI, "-t", "-f", "IN-USE,SSID,BSSID,CHAN,SIGNAL,SECURITY",
             "dev", "wifi", "list"],
            capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return []
    nets = []
    for line in proc.stdout.splitlines():
        if not line.strip():
            continue
        f = _split_nmcli(line)
        if len(f) < 6:
            continue
        nets.append({
            "inuse": f[0].strip() in ("*", "yes"),
            "ssid": f[1].strip(),
            "bssid": f[2].strip().upper(),
            "chan": f[3].strip(),
            "signal": f[4].strip(),
            "security": f[5].strip(),
        })
    return nets


def _mock_wifi() -> list[dict]:
    time.sleep(0.6)
    return [
        {"inuse": True, "ssid": "HomeNet", "bssid": "AA:BB:CC:00:00:01",
         "chan": "6", "signal": "82", "security": "WPA2"},
        {"inuse": False, "ssid": "HomeNet", "bssid": "66:77:88:99:00:FF",
         "chan": "11", "signal": "47", "security": ""},
        {"inuse": False, "ssid": "Guest-Open", "bssid": "AA:BB:CC:00:00:02",
         "chan": "1", "signal": "60", "security": ""},
    ]


def _wifi_is_open(sec: str) -> bool:
    s = (sec or "").strip().upper()
    return s in ("", "--", "NONE") or s == "OPEN"


def _gateway_vendor() -> str | None:
    return (_gateway_host() or {}).get("vendor")


def _gateway_mac() -> str | None:
    return (_gateway_host() or {}).get("mac")


def _gateway_host() -> dict | None:
    gw = netinfo.guess_gateway()
    for h in db.list_hosts():
        if h["ip"] == gw:
            return h
    return None


def _mac_octets(mac: str | None) -> list[str] | None:
    if not mac:
        return None
    parts = mac.replace("-", ":").upper().split(":")
    return parts if len(parts) == 6 else None


def _same_radio(a: str | None, b: str | None) -> bool:
    """True if two BSSIDs almost certainly belong to the same physical AP.

    Multi-BSSID routers emit several BSSIDs that share the middle octets and
    differ only in the first octet (locally-administered bit) and/or the last
    octet — e.g. 5C:A6:E6:DA:75:58 and 7A:A6:E6:DA:75:50. Matching the four
    middle octets is an extremely strong signal of the same hardware.
    """
    oa, ob = _mac_octets(a), _mac_octets(b)
    if not oa or not ob:
        return False
    return oa[1:5] == ob[1:5]


def _same_brand(a: str | None, b: str | None) -> bool:
    """True if two vendor strings look like the same manufacturer."""
    if not a or not b:
        return False
    norm = lambda s: s.lower().split()[0].strip(",.")
    return norm(a) == norm(b)


def _signal_hint(sig: str) -> str:
    try:
        s = int(str(sig).strip())
    except (TypeError, ValueError):
        return ""
    if s >= 70:
        return tr("источник очень близко", "source is very close")
    if s >= 45:
        return tr("источник рядом", "source is nearby")
    return tr("источник, вероятно, поодаль", "source is probably farther away")


def _evil_twin_rec() -> str:
    return tr(
        "Защита (НЕ пытайтесь глушить чужую точку — это незаконно и не помогает): "
        "1) включите на роутере WPA3 + защиту кадров управления (PMF/802.11w) — "
        "тогда ваши устройства не перейдут на слабый двойник; "
        "2) на телефонах/ПК «забудьте» открытые сети с этим именем и отключите "
        "автоподключение к открытым сетям; "
        "3) найдите источник по уровню сигнала и производителю (см. детали) и "
        "обесточьте его; если он подключён к вашей сети — заблокируйте его MAC "
        "на роутере.",
        "Protection (do NOT try to jam the other AP — it's illegal and doesn't help): "
        "1) enable WPA3 + management frame protection (PMF/802.11w) on the router — "
        "then your devices won't switch to a weak twin; "
        "2) on phones/PCs \"forget\" open networks with this name and turn off "
        "auto-connect to open networks; "
        "3) locate the source by signal level and vendor (see details) and power it "
        "off; if it's connected to your network, block its MAC on the router.")


def _wifi_findings(nets: list[dict]) -> int:
    added = 0
    ours = next((n for n in nets if n["inuse"]), None)
    our_ssid = ours["ssid"] if ours else None

    if ours:
        sec = ours["security"].upper()
        label = f"«{our_ssid}»"
        if _wifi_is_open(sec):
            db.add_finding(None, "high", "Wi-Fi",
                           tr("Ваш Wi-Fi без пароля", "Your Wi-Fi has no password"),
                           tr(f"Сеть {label} открыта — к ней может подключиться любой.",
                              f"Network {label} is open — anyone can connect to it."),
                           tr("Включите шифрование WPA2/WPA3 с надёжным паролем.",
                              "Enable WPA2/WPA3 encryption with a strong password."))
            added += 1
        elif "WEP" in sec:
            db.add_finding(None, "high", "Wi-Fi",
                           tr("Ваш Wi-Fi на устаревшем WEP", "Your Wi-Fi uses outdated WEP"),
                           tr(f"Сеть {label} использует WEP — он взламывается за минуты.",
                              f"Network {label} uses WEP — it's cracked in minutes."),
                           tr("Переключите роутер на WPA2/WPA3.", "Switch the router to WPA2/WPA3."))
            added += 1
        elif "WPA3" in sec:
            db.add_finding(None, "info", "Wi-Fi",
                           tr("Ваш Wi-Fi защищён (WPA3)", "Your Wi-Fi is secure (WPA3)"),
                           tr(f"Сеть {label} использует WPA3 — это хорошо.",
                              f"Network {label} uses WPA3 — this is good."),
                           tr("Отдельных действий не требуется.", "No separate action needed."))
            added += 1
        elif "WPA1" in sec and "WPA2" not in sec:
            db.add_finding(None, "medium", "Wi-Fi",
                           tr("Ваш Wi-Fi на старом WPA/TKIP", "Your Wi-Fi uses old WPA/TKIP"),
                           tr(f"Сеть {label} использует WPA1/TKIP.",
                              f"Network {label} uses WPA1/TKIP."),
                           tr("Переключите роутер на WPA2 или WPA3 (AES).",
                              "Switch the router to WPA2 or WPA3 (AES)."))
            added += 1
        else:  # WPA2 без WPA3
            db.add_finding(None, "low", "Wi-Fi",
                           tr("Ваш Wi-Fi без WPA3", "Your Wi-Fi without WPA3"),
                           tr(f"Сеть {label} защищена WPA2. WPA3 надёжнее.",
                              f"Network {label} is protected with WPA2. WPA3 is stronger."),
                           tr("Если роутер умеет WPA3 — включите режим WPA2/WPA3.",
                              "If the router supports WPA3, enable WPA2/WPA3 mode."))
            added += 1

    # Проверка «злого двойника»: другой BSSID, рекламирующий наш SSID. Обогащаем
    # производителем двойника (оффлайн-OUI), каналом и сигналом, и пытаемся отличить «свой
    # mesh/повторитель» (тот же производитель, что наша точка/роутер) от чужой точки.
    if ours and our_ssid:
        our_oui = oui.lookup(ours["bssid"])
        gw_vendor = _gateway_vendor()
        gw_mac = _gateway_mac()
        for n in nets:
            if n["ssid"] != our_ssid or n["bssid"] == ours["bssid"]:
                continue
            tw_vendor = oui.lookup(n["bssid"])
            open_twin = _wifi_is_open(n["security"])
            # Тот же физический роутер (виртуальный BSSID) или тот же производитель → ваш.
            mine = (_same_radio(n["bssid"], ours["bssid"])
                    or _same_radio(n["bssid"], gw_mac)
                    or _same_brand(tw_vendor, our_oui)
                    or _same_brand(tw_vendor, gw_vendor))
            chan = n.get("chan") or "?"
            sig = n.get("signal") or "?"
            vlabel = tw_vendor or tr("производитель неизвестен", "vendor unknown")
            hint = _signal_hint(sig)
            sec_lbl = n['security'] or tr("открытая", "open")
            det = tr(
                f"BSSID {n['bssid']} ({vlabel}), канал {chan}, сигнал {sig}%"
                + (f" — {hint}" if hint else "")
                + f". Шифрование: {sec_lbl}.",
                f"BSSID {n['bssid']} ({vlabel}), channel {chan}, signal {sig}%"
                + (f" — {hint}" if hint else "")
                + f". Encryption: {sec_lbl}.")
            if open_twin:
                db.add_finding(
                    None, "high", "Wi-Fi",
                    tr("Открытый двойник вашей Wi-Fi сети", "Open twin of your Wi-Fi network"),
                    det + tr(" Открытая точка с вашим именем — классический «злой "
                             "двойник»: устройства могут подключиться к ней автоматически "
                             "и трафик пойдёт через чужой роутер.",
                             " An open AP with your name is a classic \"evil twin\": "
                             "devices may connect to it automatically and traffic will "
                             "go through a foreign router."),
                    _evil_twin_rec())
            elif mine:
                db.add_finding(
                    None, "info", "Wi-Fi",
                    tr("Вторая точка вашей сети (похоже, ваш роутер/репитер)",
                       "Second AP of your network (likely your router/repeater)"),
                    det + tr(" Это тот же роутер (другой диапазон или гостевая сеть) "
                             "либо ваш mesh/репитер — как правило, норма.",
                             " It's the same router (another band or guest network) or "
                             "your mesh/repeater — usually normal."),
                    tr("Если вы не ставили репитер/точку с этим именем — отнеситесь к "
                       "ней как к чужой: ",
                       "If you didn't set up a repeater/AP with this name, treat it as "
                       "foreign: ") + _evil_twin_rec())
            else:
                db.add_finding(
                    None, "medium", "Wi-Fi",
                    tr("Вторая точка с именем вашей сети (не распознана как ваша)",
                       "Second AP with your network name (not recognized as yours)"),
                    det + tr(" Производитель не совпадает с вашим роутером — возможно "
                             "поддельная точка (evil twin), через которую могут красть "
                             "данные.",
                             " The vendor doesn't match your router — possibly a fake AP "
                             "(evil twin) that could steal data."),
                    _evil_twin_rec())
            added += 1

    if not ours:
        db.add_finding(None, "info", "Wi-Fi",
                       tr("Активная Wi-Fi сеть не определена", "Active Wi-Fi network not determined"),
                       tr("Не удалось понять, к какой сети подключён прибор "
                          "(возможно, он по кабелю).",
                          "Couldn't tell which network the device is connected to "
                          "(it may be on a cable)."),
                       tr("Для аудита эфира подключите прибор по Wi-Fi.",
                          "Connect the device over Wi-Fi to audit the airwaves."))
        added += 1
    return added


# ---- защита от deauth (состояние PMF/WPA3 + пассивный детектор deauth) ---------
#
# Только защита. Две части:
#   1) Состояние PMF/WPA3 — защищает ли сеть свои управляющие кадры?
#      WPA3 (SAE) и 802.11w (PMF-required) заставляют атаки deauth/disassoc проваливаться.
#      WPA2 без PMF полностью им открыт. Это показывает клиенту, *почему* WPA3
#      важен, как результат анализа — а не выполнением атаки.
#   2) Пассивный детектор deauth — СЛУШАЕМ кадры deauth/disassoc в эфире
#      (только приём, без передачи) и предупреждаем при всплеске, который хостовые
#      фаерволы / антивирусы не видят (это L2 Wi-Fi, ниже ОС). Нужен
#      Wi-Fi-адаптер в режиме монитора; встроенное радио Pi не поддерживает ни
#      режим монитора, ни освобождение от собственного аплинка прибора, поэтому на таком
#      железе эта часть честно сообщает, что нужен USB-адаптер с режимом монитора.


def _wifi_iface() -> str:
    for line in _iw(["dev"]).splitlines():
        s = line.strip()
        if s.startswith("Interface "):
            return s.split()[1]
    return "wlan0"


def _iw(args: list[str], timeout: int = 25) -> str:
    if not IW:
        return ""
    try:
        p = subprocess.run([IW, *args], capture_output=True, text=True,
                           timeout=timeout)
        return p.stdout or ""
    except (OSError, subprocess.SubprocessError):
        return ""


def _current_ap(iface: str):
    """(bssid, ssid) of the AP we're associated with, or (None, None)."""
    bssid = ssid = None
    for raw in _iw(["dev", iface, "link"]).splitlines():
        s = raw.strip()
        if s.lower().startswith("connected to"):
            bssid = s.split()[2].lower()
        elif s.startswith("SSID:"):
            ssid = s.split(":", 1)[1].strip()
    return bssid, ssid


def _ap_rsn(iface: str, bssid: str | None) -> dict:
    """Read RSN posture (SAE / PMF) of the associated AP from the cached scan.

    `scan dump` returns NetworkManager's last scan — no new scan, so it never
    fights NM for the radio."""
    info = {"sae": False, "mfp_capable": False, "mfp_required": False,
            "found": False}
    target = bssid.lower() if bssid else None
    want = False
    for raw in _iw(["dev", iface, "scan", "dump"]).splitlines():
        if raw.startswith("BSS "):
            b = raw[4:].split("(")[0].strip().lower()
            assoc = "associated" in raw.lower()
            want = (b == target) if target else assoc
            continue
        if not want:
            continue
        line = raw.strip()
        if "Authentication suites:" in line:
            info["found"] = True
            if "SAE" in line:
                info["sae"] = True
        if "MFP-capable" in line:
            info["found"] = True
            info["mfp_capable"] = True
        if "MFP-required" in line:
            info["found"] = True
            info["mfp_required"] = True
    return info


def _conn_security(iface: str) -> dict:
    """Active connection's key-mgmt + PMF setting via nmcli."""
    out = {"keymgmt": "", "pmf": None, "name": ""}
    if not NMCLI:
        return out
    try:
        act = subprocess.run(
            [NMCLI, "-t", "-f", "NAME,DEVICE,TYPE", "connection", "show", "--active"],
            capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        return out
    name = ""
    for line in act.splitlines():
        f = _split_nmcli(line)
        if len(f) >= 3 and f[1] == iface and f[2] == "802-11-wireless":
            name = f[0]
            break
    if not name:
        return out
    out["name"] = name
    try:
        det = subprocess.run(
            [NMCLI, "-t", "-f",
             "802-11-wireless-security.key-mgmt,802-11-wireless-security.pmf",
             "connection", "show", name],
            capture_output=True, text=True, timeout=10).stdout
    except (OSError, subprocess.SubprocessError):
        return out
    for line in det.splitlines():
        if line.startswith("802-11-wireless-security.key-mgmt:"):
            out["keymgmt"] = line.split(":", 1)[1].strip()
        elif line.startswith("802-11-wireless-security.pmf:"):
            v = line.split(":", 1)[1].strip()
            try:
                out["pmf"] = int(v.split()[0])
            except (ValueError, IndexError):
                out["pmf"] = None
    return out


# ---- WPS в Wi-Fi ----------------------------------------------------------
# WPS (Wi-Fi Protected Setup) с методом PIN — один из старейших надёжных
# способов взлома WPA2: 8-значный PIN подбирается за часы независимо
# от того, насколько силён пароль Wi-Fi. Мы только ЧИТАЕМ маяки из кэшированного
# скана NetworkManager (без нового скана, конфликтующего с радио, без передачи) и
# разбираем информационный элемент WPS. Пассивно и только в своей сети.

# PIN-методы настройки (поддаются подбору): Label | Display | Keypad.
# PushButton (0x0080) интерактивен и куда менее рискован.
_WPS_PIN_METHODS = 0x0004 | 0x0008 | 0x0100


def _parse_wps_scan(dump: str) -> list[dict]:
    """One entry per BSS from `iw scan dump`: bssid, ssid, wps(bool),
    configured(bool|None), methods(int|None), associated(bool)."""
    out: list[dict] = []
    cur: dict | None = None
    in_wps = False
    for raw in dump.splitlines():
        if raw.startswith("BSS "):
            if cur:
                out.append(cur)
            b = raw[4:].split("(")[0].strip().lower()
            cur = {"bssid": b, "ssid": "", "wps": False, "configured": None,
                   "methods": None, "associated": "associated" in raw.lower()}
            in_wps = False
            continue
        if cur is None:
            continue
        s = raw.strip()
        if s.startswith("SSID:"):
            cur["ssid"] = s.split(":", 1)[1].strip()
        elif "WPS:" in raw:
            cur["wps"] = True
            in_wps = True
        elif in_wps and "Wi-Fi Protected Setup State:" in s:
            cur["configured"] = "Configured" in s
        elif in_wps and "Config methods:" in s:
            try:
                cur["methods"] = int(s.split(":", 1)[1].strip().split()[0], 16)
            except (ValueError, IndexError):
                pass
        elif in_wps and s and not s.startswith("*"):
            in_wps = False  # вышли из информационного элемента WPS
    if cur:
        out.append(cur)
    return out


def _wps_scan(jid: str, target: str | None = None) -> int:
    db.clear_findings("WPS")
    log.log(tr("Проверка WPS: читаю WPS-признак из эфира (пассивно)",
               "WPS check: reading the WPS flag from the air (passive)"), "wps")
    if not IW:
        db.add_finding(
            None, "info", "WPS",
            tr("Проверка WPS недоступна", "WPS check unavailable"),
            tr("На приборе не найдена утилита iw, поэтому прочитать признак WPS из "
               "эфира нельзя.",
               "The iw tool wasn't found on the device, so the WPS flag can't be read "
               "from the air."),
            tr("Установите пакет iw (sudo apt install iw).",
               "Install the iw package (sudo apt install iw)."))
        return 1
    iface = _wifi_iface()
    _set(jid, step=tr("Обновляю список сетей…", "Refreshing network list…"), progress=25)
    if NMCLI:
        try:
            subprocess.run([NMCLI, "dev", "wifi", "rescan"],
                           capture_output=True, timeout=30)
            time.sleep(1.5)
        except (OSError, subprocess.SubprocessError):
            pass
    _check_cancel()
    _set(jid, step=tr("Читаю эфир…", "Reading the air…"), progress=55)
    bssid, ssid = _current_ap(iface)
    entries = _parse_wps_scan(_iw(["dev", iface, "scan", "dump"]))
    _set(jid, step=tr("Анализ WPS…", "Analyzing WPS…"), progress=85)

    def is_ours(e: dict) -> bool:
        return (bool(ssid) and e["ssid"] == ssid) or \
               (bool(bssid) and e["bssid"] == bssid) or e["associated"]

    ours = [e for e in entries if is_ours(e)]
    our_wps = [e for e in ours if e["wps"]]
    n = 0

    if not ours:
        db.add_finding(
            None, "info", "WPS",
            tr("Не удалось определить вашу сеть", "Couldn't determine your network"),
            tr("Прибор не связан с Wi-Fi или сеть не попала в последний скан эфира, "
               "поэтому проверить WPS именно вашей сети не удалось.",
               "The device isn't on Wi-Fi, or the network wasn't in the last air scan, "
               "so WPS for your network couldn't be checked."),
            tr("Запустите проверку, когда прибор подключён к вашему Wi-Fi.",
               "Run the check when the device is connected to your Wi-Fi."))
        n += 1
    elif our_wps:
        pin = any((e["methods"] or 0) & _WPS_PIN_METHODS for e in our_wps)
        name = ssid or (our_wps[0]["ssid"] or tr("ваша сеть", "your network"))
        if pin:
            db.add_finding(
                None, "high", "WPS",
                tr("WPS с PIN включён на вашей сети", "WPS with PIN enabled on your network"),
                tr(f"На сети «{name}» включён WPS с PIN-методом. 8-значный PIN "
                   "подбирается за несколько часов, и тогда пароль Wi-Fi "
                   "становится известен независимо от его сложности.",
                   f"Network \"{name}\" has WPS with the PIN method enabled. The 8-digit "
                   "PIN is cracked within hours, after which the Wi-Fi password becomes "
                   "known regardless of its strength."),
                tr("Отключите WPS в настройках роутера (раздел Wi-Fi / WPS). Если "
                   "нужен быстрый коннект — оставьте только кнопку WPS (PBC), но "
                   "лучше выключить полностью.",
                   "Disable WPS in the router settings (Wi-Fi / WPS section). If you "
                   "need quick connect, leave only the WPS button (PBC), but turning it "
                   "off entirely is better."))
        else:
            db.add_finding(
                None, "medium", "WPS",
                tr("WPS включён на вашей сети", "WPS enabled on your network"),
                tr(f"На сети «{name}» включён WPS (режим кнопки). Это слабее, чем "
                   "PIN, но всё равно расширяет поверхность атаки.",
                   f"Network \"{name}\" has WPS enabled (button mode). This is weaker "
                   "than PIN but still widens the attack surface."),
                tr("Если постоянно не пользуетесь кнопкой подключения — отключите "
                   "WPS в настройках роутера.",
                   "If you don't regularly use the connect button, disable WPS in the "
                   "router settings."))
        n += 1
    else:
        db.add_finding(
            None, "info", "WPS",
            tr("WPS выключен на вашей сети — хорошо", "WPS disabled on your network — good"),
            tr(f"На сети «{ssid or 'вашей'}» WPS не обнаружен в эфире. Это верная "
               "настройка: исключён подбор WPS-PIN.",
               f"No WPS was detected in the air for network \"{ssid or 'yours'}\". This is "
               "the right setting: WPS-PIN guessing is ruled out."),
            tr("Оставьте WPS выключенным.", "Keep WPS disabled."))
        n += 1

    neigh = [e for e in entries if e["wps"] and not is_ours(e)]
    if neigh:
        db.add_finding(
            None, "info", "WPS",
            tr(f"WPS включён у соседних сетей: {len(neigh)}",
               f"WPS enabled on neighboring networks: {len(neigh)}"),
            tr("Рядом видно сети с включённым WPS. Это не ваша проблема, но полезно "
               "знать, что соседние точки уязвимы к подбору WPS-PIN.",
               "Nearby networks have WPS enabled. This isn't your problem, but it's "
               "useful to know those APs are vulnerable to WPS-PIN guessing."),
            tr("На всякий случай убедитесь, что к вашим устройствам нет доступа из "
               "этих сетей.",
               "Just in case, make sure your devices aren't accessible from those networks."))
        n += 1

    _set(jid, summary=(tr("WPS: включён на вашей сети", "WPS: enabled on your network") if our_wps
                       else tr("WPS: на вашей сети выключен", "WPS: disabled on your network")))
    return n


def _deauth_scan(jid: str, target: str | None = None) -> int:
    db.clear_findings("Deauth")
    log.log(tr("Проверка защиты от deauth: смотрю PMF/WPA3 и слушаю эфир",
               "Deauth protection check: looking at PMF/WPA3 and listening to the air"), "deauth")
    _set(jid, step=tr("Проверка защиты Wi-Fi (PMF/WPA3)…", "Checking Wi-Fi protection (PMF/WPA3)…"), progress=25)
    n = _pmf_check(jid)
    _set(jid, step=tr("Поиск монитор-адаптера…", "Looking for a monitor adapter…"), progress=70)
    n += _deauth_listen(jid)
    _set(jid, progress=97)
    return n


def _pmf_check(jid: str) -> int:
    if not IW:
        db.add_finding(None, "info", "Deauth",
                       tr("Проверка PMF недоступна", "PMF check unavailable"),
                       tr("На приборе нет утилиты «iw» для чтения параметров Wi-Fi.",
                          "The device has no \"iw\" tool to read Wi-Fi parameters."),
                       tr("Установите пакет iw: sudo apt install iw.",
                          "Install the iw package: sudo apt install iw."))
        return 1
    iface = _wifi_iface()
    bssid, ssid = _current_ap(iface)
    if not ssid:
        db.add_finding(None, "info", "Deauth",
                       tr("Прибор не подключён к Wi-Fi", "Device isn't connected to Wi-Fi"),
                       tr("Не удалось определить активную Wi-Fi сеть (возможно, "
                          "прибор подключён по кабелю) — проверить защиту эфира нельзя.",
                          "Couldn't determine the active Wi-Fi network (the device may be "
                          "on a cable) — air protection can't be checked."),
                       tr("Подключите прибор к проверяемой сети по Wi-Fi.",
                          "Connect the device to the network under test over Wi-Fi."))
        return 1
    rsn = _ap_rsn(iface, bssid)
    sec = _conn_security(iface)
    km = (sec.get("keymgmt") or "").lower()
    pmf = sec.get("pmf")
    label = f"«{ssid}»"
    # Объясняем, что такое deauth, один раз, в тексте подробностей.
    about = tr("Deauth-атака рассылает поддельные кадры «отключения», выбивая "
               "устройства из Wi-Fi. Защита кадров управления (PMF/802.11w, "
               "обязательная в WPA3) делает такие кадры недействительными.",
               "A deauth attack sends forged \"disconnect\" frames, knocking devices "
               "off Wi-Fi. Management frame protection (PMF/802.11w, mandatory in WPA3) "
               "makes such frames invalid.")

    protected = (km == "sae") or (pmf == 3) or rsn.get("mfp_required")
    mfp_lbl = ("required" if rsn.get("mfp_required")
               else ("capable" if rsn.get("mfp_capable") else tr("нет", "no")))
    log.log(tr(f"{ssid}: авторизация роутера={'SAE+PSK' if rsn.get('sae') else 'PSK'}, "
               f"MFP={mfp_lbl}, подключение прибора={km or '?'}, pmf={pmf}",
               f"{ssid}: router auth={'SAE+PSK' if rsn.get('sae') else 'PSK'}, "
               f"MFP={mfp_lbl}, device connection={km or '?'}, pmf={pmf}"), "deauth")

    if protected:
        km_label = tr("WPA3 (SAE)", "WPA3 (SAE)") if km == "sae" \
            else tr("обязательную защиту кадров (PMF)", "mandatory frame protection (PMF)")
        db.add_finding(
            None, "info", "Deauth",
            tr("Сеть защищена от deauth (PMF/WPA3)", "Network protected from deauth (PMF/WPA3)"),
            tr(f"Сеть {label}: подключение использует {km_label}"
               + f". {about} Здесь она включена — deauth не сработает.",
               f"Network {label}: the connection uses {km_label}"
               + f". {about} It's enabled here — deauth won't work."),
            tr("Действий не требуется. Держите режим WPA3 / обязательный PMF.",
               "No action needed. Keep WPA3 / mandatory PMF."))
        return 1
    if rsn.get("sae") or rsn.get("mfp_capable"):
        db.add_finding(
            None, "medium", "Deauth",
            tr("Сеть уязвима к deauth, хотя роутер умеет WPA3/PMF",
               "Network vulnerable to deauth though the router supports WPA3/PMF"),
            tr(f"Сеть {label}: роутер поддерживает WPA3/защиту кадров "
               f"(MFP-capable), но текущее подключение идёт по WPA2-PSK без "
               f"обязательного PMF (key-mgmt={km or '?'}). {about} Сейчас устройства "
               "можно выбить из сети.",
               f"Network {label}: the router supports WPA3/frame protection "
               f"(MFP-capable), but the current connection uses WPA2-PSK without "
               f"mandatory PMF (key-mgmt={km or '?'}). {about} Devices can be knocked "
               "off the network right now."),
            tr("Включите на роутере режим «WPA3» или «WPA2/WPA3» с обязательным PMF "
               "(802.11w = required); на приборе и клиентах подключайтесь по WPA3.",
               "Enable \"WPA3\" or \"WPA2/WPA3\" mode with mandatory PMF (802.11w = "
               "required) on the router; connect the device and clients over WPA3."))
        return 1
    db.add_finding(
        None, "high", "Deauth",
        tr("Сеть уязвима к deauth (нет WPA3/PMF)", "Network vulnerable to deauth (no WPA3/PMF)"),
        tr(f"Сеть {label}: ни WPA3 (SAE), ни защиты кадров управления (PMF) не "
           f"обнаружено. {about} Любой в радиусе действия может принудительно "
           "отключать ваши устройства от Wi-Fi.",
           f"Network {label}: neither WPA3 (SAE) nor management frame protection (PMF) "
           f"was found. {about} Anyone in range can forcibly disconnect your devices "
           "from Wi-Fi."),
        tr("Переключите роутер на WPA3 (или WPA2 с обязательным PMF/802.11w), если "
           "оборудование поддерживает.",
           "Switch the router to WPA3 (or WPA2 with mandatory PMF/802.11w) if the "
           "hardware supports it."))
    return 1


def _monitor_iface(uplink: str):
    """Find a Wi-Fi interface usable for passive sniffing: not the appliance's
    own uplink, and either already in monitor mode or monitor-capable. Returns
    (iface, already_monitor) or (None, False). On the Pi's onboard-only radio
    this is always None, so the detector degrades gracefully."""
    ifaces = []
    cur = None
    for raw in _iw(["dev"]).splitlines():
        s = raw.strip()
        if s.startswith("Interface "):
            cur = {"name": s.split()[1], "type": "", "phy": ""}
            ifaces.append(cur)
        elif cur is not None and s.startswith("type "):
            cur["type"] = s.split(None, 1)[1].strip()
        elif cur is not None and s.startswith("wiphy "):
            cur["phy"] = "phy" + s.split()[1]
    for it in ifaces:
        if it["name"] == uplink:
            continue
        if it["type"] == "monitor":
            return it["name"], True
        modes = _iw(["phy", it["phy"], "info"]) if it["phy"] else ""
        if "* monitor" in modes:
            return it["name"], False
    return None, False


def _deauth_listen(jid: str) -> int:
    """Passively count deauth/disassoc frames on a monitor-capable adapter.

    Receive-only: never transmits. Needs a monitor-mode Wi-Fi adapter separate
    from the uplink; if none, reports that honestly."""
    uplink = _wifi_iface()
    iface, ready = _monitor_iface(uplink)
    if not iface or not TCPDUMP:
        why = []
        if not iface:
            why.append(tr("нет Wi-Fi адаптера с режимом мониторинга (встроенный "
                          "радиомодуль его не поддерживает и занят связью прибора)",
                          "no Wi-Fi adapter with monitor mode (the built-in radio "
                          "doesn't support it and is busy with the device's link)"))
        if not TCPDUMP:
            why.append(tr("не установлен tcpdump для перехвата",
                          "tcpdump isn't installed for capture"))
        log.log(tr("Живой перехват deauth недоступен: ", "Live deauth capture unavailable: ")
                + "; ".join(why), "deauth")
        db.add_finding(
            None, "info", "Deauth",
            tr("Живой перехват deauth-атак недоступен", "Live deauth capture unavailable"),
            tr("Пассивное прослушивание эфира требует отдельного USB Wi-Fi адаптера "
               "с режимом мониторинга: " + "; ".join(why) + ". Проверка PMF/WPA3 "
               "выше уже показывает, уязвима ли сеть к deauth.",
               "Passive air sniffing needs a separate USB Wi-Fi adapter with monitor "
               "mode: " + "; ".join(why) + ". The PMF/WPA3 check above already shows "
               "whether the network is vulnerable to deauth."),
            tr("Чтобы ловить сами атаки в реальном времени, подключите к прибору "
               "USB Wi-Fi адаптер с поддержкой monitor-режима и установите tcpdump.",
               "To catch attacks live, attach a USB Wi-Fi adapter with monitor-mode "
               "support to the device and install tcpdump."))
        return 1
    secs = 20
    log.log(tr(f"Слушаю эфир на {iface} {secs}с (только приём, deauth/disassoc)…",
               f"Listening on {iface} for {secs}s (receive-only, deauth/disassoc)…"),
            "deauth")
    restore = False
    try:
        if not ready:
            subprocess.run([IP or "ip", "link", "set", iface, "down"], timeout=10)
            _iw(["dev", iface, "set", "type", "monitor"])
            subprocess.run([IP or "ip", "link", "set", iface, "up"], timeout=10)
            restore = True
        count = _count_deauth(iface, secs)
    finally:
        if restore:
            subprocess.run([IP or "ip", "link", "set", iface, "down"], timeout=10)
            _iw(["dev", iface, "set", "type", "managed"])
            subprocess.run([IP or "ip", "link", "set", iface, "up"], timeout=10)
    if count is None:
        db.add_finding(None, "info", "Deauth",
                       tr("Не удалось прослушать эфир", "Couldn't sniff the air"),
                       tr(f"Перехват на {iface} не запустился.",
                          f"Capture on {iface} didn't start."),
                       tr("Проверьте адаптер и tcpdump.", "Check the adapter and tcpdump."))
        return 1
    log.log(tr(f"Эфир: deauth/disassoc кадров за {secs}с — {count}",
               f"Air: deauth/disassoc frames in {secs}s — {count}"), "deauth")
    if count >= 10:
        db.add_finding(
            None, "high", "Deauth",
            tr("Похоже на идущую deauth-атаку", "Looks like an ongoing deauth attack"),
            tr(f"За {secs}с в эфире поймано {count} кадров «отключения» "
               "(deauth/disassoc) — это признак того, что кто-то выбивает устройства "
               "из Wi-Fi. Такую атаку не видят ни антивирус, ни файрвол на ПК.",
               f"In {secs}s, {count} \"disconnect\" frames (deauth/disassoc) were caught "
               "in the air — a sign that someone is knocking devices off Wi-Fi. Neither "
               "antivirus nor a PC firewall sees such an attack."),
            tr("Если вы не запускали тест сами: включите WPA3/обязательный PMF — "
               "он нейтрализует атаку; найдите источник по уровню сигнала и примите "
               "меры. Единичные кадры при переключении устройств — норма.",
               "If you didn't run the test yourself: enable WPA3/mandatory PMF — it "
               "neutralizes the attack; locate the source by signal level and act. A "
               "few frames during device switching are normal."))
        return 1
    db.add_finding(
        None, "info", "Deauth",
        tr("Deauth-атак в эфире не замечено", "No deauth attacks seen in the air"),
        tr(f"За {secs}с поймано {count} кадров «отключения» — в пределах нормы "
           "(штатные переключения устройств).",
           f"In {secs}s, {count} \"disconnect\" frames were caught — within normal "
           "range (routine device switching)."),
        tr("Запускайте проверку периодически, особенно если устройства сами "
           "отваливаются от Wi-Fi.",
           "Run the check periodically, especially if devices drop off Wi-Fi on their own."))
    return 1


def _count_deauth(iface: str, seconds: int):
    """Count 802.11 deauth/disassoc frames via tcpdump. Receive-only."""
    if not TCPDUMP:
        return None
    flt = "type mgt subtype deauth or type mgt subtype disassoc"
    try:
        p = subprocess.run([TCPDUMP, "-i", iface, "-nn", "-l", flt],
                           capture_output=True, text=True, timeout=seconds)
        out = p.stdout
    except subprocess.TimeoutExpired as e:  # ожидаемо: мы останавливаем его по таймауту
        out = e.stdout.decode() if isinstance(e.stdout, bytes) else (e.stdout or "")
    except (OSError, subprocess.SubprocessError):
        return None
    return sum(1 for ln in out.splitlines() if "Deauth" in ln or "Disassoc" in ln)

__all__ = ['_WPS_PIN_METHODS', '_ap_rsn', '_conn_security', '_count_deauth', '_current_ap', '_deauth_listen', '_deauth_scan', '_evil_twin_rec', '_gateway_host', '_gateway_mac', '_gateway_vendor', '_iw', '_mac_octets', '_mock_wifi', '_monitor_iface', '_nmcli_wifi', '_parse_wps_scan', '_pmf_check', '_same_brand', '_same_radio', '_signal_hint', '_split_nmcli', '_wifi_findings', '_wifi_iface', '_wifi_is_open', '_wifi_scan', '_wps_scan']
