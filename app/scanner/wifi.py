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
from ._core import IP, IW, NMCLI, TCPDUMP, _check_cancel, _set

# ---- аудит радиоэфира Wi-Fi ----------------------------------------------------

def _wifi_scan(jid: str, target: str | None = None) -> int:
    db.clear_findings("Wi-Fi")
    _set(jid, step="Поиск Wi-Fi сетей…", progress=20)
    nets = _nmcli_wifi() if NMCLI else _mock_wifi()
    _set(jid, step="Анализ эфира…", progress=70)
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
        return "источник очень близко"
    if s >= 45:
        return "источник рядом"
    return "источник, вероятно, поодаль"


def _evil_twin_rec() -> str:
    return (
        "Защита (НЕ пытайтесь глушить чужую точку — это незаконно и не помогает): "
        "1) включите на роутере WPA3 + защиту кадров управления (PMF/802.11w) — "
        "тогда ваши устройства не перейдут на слабый двойник; "
        "2) на телефонах/ПК «забудьте» открытые сети с этим именем и отключите "
        "автоподключение к открытым сетям; "
        "3) найдите источник по уровню сигнала и производителю (см. детали) и "
        "обесточьте его; если он подключён к вашей сети — заблокируйте его MAC "
        "на роутере."
    )


def _wifi_findings(nets: list[dict]) -> int:
    added = 0
    ours = next((n for n in nets if n["inuse"]), None)
    our_ssid = ours["ssid"] if ours else None

    if ours:
        sec = ours["security"].upper()
        label = f"«{our_ssid}»"
        if _wifi_is_open(sec):
            db.add_finding(None, "high", "Wi-Fi", "Ваш Wi-Fi без пароля",
                           f"Сеть {label} открыта — к ней может подключиться любой.",
                           "Включите шифрование WPA2/WPA3 с надёжным паролем.")
            added += 1
        elif "WEP" in sec:
            db.add_finding(None, "high", "Wi-Fi", "Ваш Wi-Fi на устаревшем WEP",
                           f"Сеть {label} использует WEP — он взламывается за минуты.",
                           "Переключите роутер на WPA2/WPA3.")
            added += 1
        elif "WPA3" in sec:
            db.add_finding(None, "info", "Wi-Fi", "Ваш Wi-Fi защищён (WPA3)",
                           f"Сеть {label} использует WPA3 — это хорошо.",
                           "Отдельных действий не требуется.")
            added += 1
        elif "WPA1" in sec and "WPA2" not in sec:
            db.add_finding(None, "medium", "Wi-Fi", "Ваш Wi-Fi на старом WPA/TKIP",
                           f"Сеть {label} использует WPA1/TKIP.",
                           "Переключите роутер на WPA2 или WPA3 (AES).")
            added += 1
        else:  # WPA2 без WPA3
            db.add_finding(None, "low", "Wi-Fi", "Ваш Wi-Fi без WPA3",
                           f"Сеть {label} защищена WPA2. WPA3 надёжнее.",
                           "Если роутер умеет WPA3 — включите режим WPA2/WPA3.")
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
            vlabel = tw_vendor or "производитель неизвестен"
            hint = _signal_hint(sig)
            det = (f"BSSID {n['bssid']} ({vlabel}), канал {chan}, сигнал {sig}%"
                   + (f" — {hint}" if hint else "")
                   + f". Шифрование: {n['security'] or 'открытая'}.")
            if open_twin:
                db.add_finding(
                    None, "high", "Wi-Fi", "Открытый двойник вашей Wi-Fi сети",
                    det + " Открытая точка с вашим именем — классический «злой "
                    "двойник»: устройства могут подключиться к ней автоматически "
                    "и трафик пойдёт через чужой роутер.",
                    _evil_twin_rec())
            elif mine:
                db.add_finding(
                    None, "info", "Wi-Fi",
                    "Вторая точка вашей сети (похоже, ваш роутер/репитер)",
                    det + " Это тот же роутер (другой диапазон или гостевая сеть) "
                    "либо ваш mesh/репитер — как правило, норма.",
                    "Если вы не ставили репитер/точку с этим именем — отнеситесь к "
                    "ней как к чужой: " + _evil_twin_rec())
            else:
                db.add_finding(
                    None, "medium", "Wi-Fi",
                    "Вторая точка с именем вашей сети (не распознана как ваша)",
                    det + " Производитель не совпадает с вашим роутером — возможно "
                    "поддельная точка (evil twin), через которую могут красть "
                    "данные.",
                    _evil_twin_rec())
            added += 1

    if not ours:
        db.add_finding(None, "info", "Wi-Fi", "Активная Wi-Fi сеть не определена",
                       "Не удалось понять, к какой сети подключён прибор "
                       "(возможно, он по кабелю).",
                       "Для аудита эфира подключите прибор по Wi-Fi.")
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
    log.log("Проверка WPS: читаю WPS-признак из эфира (пассивно)", "wps")
    if not IW:
        db.add_finding(
            None, "info", "WPS", "Проверка WPS недоступна",
            "На приборе не найдена утилита iw, поэтому прочитать признак WPS из "
            "эфира нельзя.",
            "Установите пакет iw (sudo apt install iw).")
        return 1
    iface = _wifi_iface()
    _set(jid, step="Обновляю список сетей…", progress=25)
    if NMCLI:
        try:
            subprocess.run([NMCLI, "dev", "wifi", "rescan"],
                           capture_output=True, timeout=30)
            time.sleep(1.5)
        except (OSError, subprocess.SubprocessError):
            pass
    _check_cancel()
    _set(jid, step="Читаю эфир…", progress=55)
    bssid, ssid = _current_ap(iface)
    entries = _parse_wps_scan(_iw(["dev", iface, "scan", "dump"]))
    _set(jid, step="Анализ WPS…", progress=85)

    def is_ours(e: dict) -> bool:
        return (bool(ssid) and e["ssid"] == ssid) or \
               (bool(bssid) and e["bssid"] == bssid) or e["associated"]

    ours = [e for e in entries if is_ours(e)]
    our_wps = [e for e in ours if e["wps"]]
    n = 0

    if not ours:
        db.add_finding(
            None, "info", "WPS", "Не удалось определить вашу сеть",
            "Прибор не связан с Wi-Fi или сеть не попала в последний скан эфира, "
            "поэтому проверить WPS именно вашей сети не удалось.",
            "Запустите проверку, когда прибор подключён к вашему Wi-Fi.")
        n += 1
    elif our_wps:
        pin = any((e["methods"] or 0) & _WPS_PIN_METHODS for e in our_wps)
        name = ssid or (our_wps[0]["ssid"] or "ваша сеть")
        if pin:
            db.add_finding(
                None, "high", "WPS", "WPS с PIN включён на вашей сети",
                f"На сети «{name}» включён WPS с PIN-методом. 8-значный PIN "
                "подбирается за несколько часов, и тогда пароль Wi-Fi "
                "становится известен независимо от его сложности.",
                "Отключите WPS в настройках роутера (раздел Wi-Fi / WPS). Если "
                "нужен быстрый коннект — оставьте только кнопку WPS (PBC), но "
                "лучше выключить полностью.")
        else:
            db.add_finding(
                None, "medium", "WPS", "WPS включён на вашей сети",
                f"На сети «{name}» включён WPS (режим кнопки). Это слабее, чем "
                "PIN, но всё равно расширяет поверхность атаки.",
                "Если постоянно не пользуетесь кнопкой подключения — отключите "
                "WPS в настройках роутера.")
        n += 1
    else:
        db.add_finding(
            None, "info", "WPS", "WPS выключен на вашей сети — хорошо",
            f"На сети «{ssid or 'вашей'}» WPS не обнаружен в эфире. Это верная "
            "настройка: исключён подбор WPS-PIN.",
            "Оставьте WPS выключенным.")
        n += 1

    neigh = [e for e in entries if e["wps"] and not is_ours(e)]
    if neigh:
        db.add_finding(
            None, "info", "WPS", f"WPS включён у соседних сетей: {len(neigh)}",
            "Рядом видно сети с включённым WPS. Это не ваша проблема, но полезно "
            "знать, что соседние точки уязвимы к подбору WPS-PIN.",
            "На всякий случай убедитесь, что к вашим устройствам нет доступа из "
            "этих сетей.")
        n += 1

    _set(jid, summary=("WPS: включён на вашей сети" if our_wps
                       else "WPS: на вашей сети выключен"))
    return n


def _deauth_scan(jid: str, target: str | None = None) -> int:
    db.clear_findings("Deauth")
    log.log("Проверка защиты от deauth: смотрю PMF/WPA3 и слушаю эфир", "deauth")
    _set(jid, step="Проверка защиты Wi-Fi (PMF/WPA3)…", progress=25)
    n = _pmf_check(jid)
    _set(jid, step="Поиск монитор-адаптера…", progress=70)
    n += _deauth_listen(jid)
    _set(jid, progress=97)
    return n


def _pmf_check(jid: str) -> int:
    if not IW:
        db.add_finding(None, "info", "Deauth", "Проверка PMF недоступна",
                       "На приборе нет утилиты «iw» для чтения параметров Wi-Fi.",
                       "Установите пакет iw: sudo apt install iw.")
        return 1
    iface = _wifi_iface()
    bssid, ssid = _current_ap(iface)
    if not ssid:
        db.add_finding(None, "info", "Deauth", "Прибор не подключён к Wi-Fi",
                       "Не удалось определить активную Wi-Fi сеть (возможно, "
                       "прибор подключён по кабелю) — проверить защиту эфира нельзя.",
                       "Подключите прибор к проверяемой сети по Wi-Fi.")
        return 1
    rsn = _ap_rsn(iface, bssid)
    sec = _conn_security(iface)
    km = (sec.get("keymgmt") or "").lower()
    pmf = sec.get("pmf")
    label = f"«{ssid}»"
    # Объясняем, что такое deauth, один раз, в тексте подробностей.
    about = ("Deauth-атака рассылает поддельные кадры «отключения», выбивая "
             "устройства из Wi-Fi. Защита кадров управления (PMF/802.11w, "
             "обязательная в WPA3) делает такие кадры недействительными.")

    protected = (km == "sae") or (pmf == 3) or rsn.get("mfp_required")
    log.log(f"{ssid}: авторизация роутера={'SAE+PSK' if rsn.get('sae') else 'PSK'}, "
            f"MFP={'required' if rsn.get('mfp_required') else ('capable' if rsn.get('mfp_capable') else 'нет')}, "
            f"подключение прибора={km or '?'}, pmf={pmf}", "deauth")

    if protected:
        db.add_finding(
            None, "info", "Deauth", "Сеть защищена от deauth (PMF/WPA3)",
            f"Сеть {label}: подключение использует "
            + ("WPA3 (SAE)" if km == "sae" else "обязательную защиту кадров (PMF)")
            + f". {about} Здесь она включена — deauth не сработает.",
            "Действий не требуется. Держите режим WPA3 / обязательный PMF.")
        return 1
    if rsn.get("sae") or rsn.get("mfp_capable"):
        db.add_finding(
            None, "medium", "Deauth",
            "Сеть уязвима к deauth, хотя роутер умеет WPA3/PMF",
            f"Сеть {label}: роутер поддерживает WPA3/защиту кадров "
            f"(MFP-capable), но текущее подключение идёт по WPA2-PSK без "
            f"обязательного PMF (key-mgmt={km or '?'}). {about} Сейчас устройства "
            "можно выбить из сети.",
            "Включите на роутере режим «WPA3» или «WPA2/WPA3» с обязательным PMF "
            "(802.11w = required); на приборе и клиентах подключайтесь по WPA3.")
        return 1
    db.add_finding(
        None, "high", "Deauth", "Сеть уязвима к deauth (нет WPA3/PMF)",
        f"Сеть {label}: ни WPA3 (SAE), ни защиты кадров управления (PMF) не "
        f"обнаружено. {about} Любой в радиусе действия может принудительно "
        "отключать ваши устройства от Wi-Fi.",
        "Переключите роутер на WPA3 (или WPA2 с обязательным PMF/802.11w), если "
        "оборудование поддерживает.")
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
            why.append("нет Wi-Fi адаптера с режимом мониторинга (встроенный "
                       "радиомодуль его не поддерживает и занят связью прибора)")
        if not TCPDUMP:
            why.append("не установлен tcpdump для перехвата")
        log.log("Живой перехват deauth недоступен: " + "; ".join(why), "deauth")
        db.add_finding(
            None, "info", "Deauth", "Живой перехват deauth-атак недоступен",
            "Пассивное прослушивание эфира требует отдельного USB Wi-Fi адаптера "
            "с режимом мониторинга: " + "; ".join(why) + ". Проверка PMF/WPA3 "
            "выше уже показывает, уязвима ли сеть к deauth.",
            "Чтобы ловить сами атаки в реальном времени, подключите к прибору "
            "USB Wi-Fi адаптер с поддержкой monitor-режима и установите tcpdump.")
        return 1
    secs = 20
    log.log(f"Слушаю эфир на {iface} {secs}с (только приём, deauth/disassoc)…",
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
        db.add_finding(None, "info", "Deauth", "Не удалось прослушать эфир",
                       f"Перехват на {iface} не запустился.",
                       "Проверьте адаптер и tcpdump.")
        return 1
    log.log(f"Эфир: deauth/disassoc кадров за {secs}с — {count}", "deauth")
    if count >= 10:
        db.add_finding(
            None, "high", "Deauth", "Похоже на идущую deauth-атаку",
            f"За {secs}с в эфире поймано {count} кадров «отключения» "
            "(deauth/disassoc) — это признак того, что кто-то выбивает устройства "
            "из Wi-Fi. Такую атаку не видят ни антивирус, ни файрвол на ПК.",
            "Если вы не запускали тест сами: включите WPA3/обязательный PMF — "
            "он нейтрализует атаку; найдите источник по уровню сигнала и примите "
            "меры. Единичные кадры при переключении устройств — норма.")
        return 1
    db.add_finding(
        None, "info", "Deauth", "Deauth-атак в эфире не замечено",
        f"За {secs}с поймано {count} кадров «отключения» — в пределах нормы "
        "(штатные переключения устройств).",
        "Запускайте проверку периодически, особенно если устройства сами "
        "отваливаются от Wi-Fi.")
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
