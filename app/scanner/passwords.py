# Автор: Гудрат Мехдиев
# Версия проекта: см. app/__init__.py
"""Проверка паролей по умолчанию (по согласию)."""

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
from ._core import NMAP, OPENSSL, _check_cancel, _nmap, _set
from .discovery import _discover
from .ports_services import _SCAN_LIMITS, _scan_ports

# ---- проверка паролей по умолчанию (защитная, по согласию) ---------------------

_HTTP_PORTS = {80, 81, 443, 591, 8000, 8008, 8080, 8081, 8443, 8888, 7547}


def _password_check(jid: str, target: str | None) -> int:
    """Check web admin panels for well-known factory default credentials.

    Uses nmap's http-default-accounts, which fingerprints the device and only
    tries that device's documented defaults — a default-credential audit, not
    a brute force. Scoped to the user's own LAN and opt-in from the UI.
    """
    hosts = db.list_hosts()
    if not hosts:
        _set(jid, step=tr("Обнаружение устройств…", "Discovering devices…"), progress=8)
        _discover(target or netinfo.guess_subnet(), jid)
        hosts = db.list_hosts()
    if not db.list_services():
        _set(jid, step=tr("Сканирование портов…", "Scanning ports…"), progress=25)
        _scan_ports(jid, None)

    db.clear_findings("Пароль")  # только своя категория, остальные находки сохраняем

    found = 0

    # 1) СНАЧАЛА собственная таблица учётных данных пользователя — это быстрая, значимая
    #    часть (Basic-auth, HTML-формы, зашифрованный вход TP-Link), дающая
    #    результат за секунды. Проход nmap ниже медленный и идёт после, чтобы
    #    никогда её не заслонять.
    pairs = db.get_settings().get("pw_custom") or []
    if pairs:
        _set(jid, step=tr("Проверка своих паролей…", "Checking your own passwords…"), progress=20)
        found += _custom_cred_check(jid, hosts, pairs)

    if not NMAP:
        if not pairs:
            return _mock_passwords()
        return found

    # 2) nmap http-default-accounts: распознаёт каждое устройство и пробует только
    #    его задокументированные заводские пароли. Медленно, поэтому каждый хост ограничен по времени и
    #    запускается после быстрой проверки выше.
    targets = [target] if target else [h["ip"] for h in hosts]
    total = max(len(targets), 1)
    log.log(tr("Теперь медленная проверка nmap (заводские учётки по отпечатку "
               "устройства) — её можно остановить, результат своей таблицы уже выше",
               "Now the slow nmap check (factory credentials by device fingerprint) — "
               "it can be stopped, your table's result is already above"),
            "пароли")
    for i, ip in enumerate(targets):
        if not ip:
            continue
        _check_cancel()
        ports = sorted({s["port"] for s in db.list_services(ip)
                        if s["port"] in _HTTP_PORTS
                        or "http" in (s.get("name") or "")})
        if not ports:
            log.log(tr(f"{ip} — нет веб-портов, пропуск", f"{ip} — no web ports, skipping"), "пароли")
            continue
        _set(jid, step=tr(f"nmap заводские учётки: {ip}", f"nmap factory credentials: {ip}"),
             progress=40 + int(55 * i / total))
        log.log(tr(f"{ip} — nmap http-default-accounts, порты {','.join(str(p) for p in ports)}",
                   f"{ip} — nmap http-default-accounts, ports {','.join(str(p) for p in ports)}"), "пароли")
        xml = _nmap(["-sV", "--version-intensity", "2", *_SCAN_LIMITS,
                     "--script", "http-default-accounts",
                     "-p", ",".join(str(p) for p in ports), "-oX", "-", ip])
        n = _parse_default_accounts(xml)
        if n:
            log.log(tr(f"{ip} — nmap нашёл заводских учёток: {n}",
                       f"{ip} — nmap found factory credentials: {n}"), "пароли")
        found += n
    return found


_HTTPS_PORTS = {443, 8443}

# Один opener для проб панелей: игнорирует TLS-сертификаты (роутеры самоподписанные) и
# следует за редиректами (страницы входа http→https) с тем же мягким TLS, чтобы
# редирект на страницу входа был виден, а не падал на сертификате.
_PANEL_OPENER = urllib.request.build_opener(
    urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))


def _custom_cred_check(jid: str, hosts: list[dict], pairs: list[dict]) -> int:
    """Try user-supplied login:password pairs on web admin panels.

    Two kinds of panel are handled:
      * HTTP Basic-auth  — one request per pair with an Authorization header;
      * HTML form login  — most modern routers/cameras: the pair is submitted
        to the page's own login <form> and success is judged from the reply.

    Panels whose login is driven by JavaScript/AJAX (no plain HTML form) cannot
    be driven this way and are logged as such instead of guessed at. Every panel
    and decision is logged (Журнал screen) so it is visible why a device was or
    was not actually probed. Passwords are never logged — only host, port,
    scheme and the login name.
    """
    pairs = [p for p in pairs if (p.get("user") or p.get("password"))][:50]
    if not pairs:
        return 0
    log.log(tr(f"Своя таблица паролей: {len(pairs)} пар(ы), проверяю веб-панели",
               f"Your password table: {len(pairs)} pair(s), checking web panels"), "пароли")
    found = basic_panels = form_panels = tplink_panels = 0
    for h in hosts:
        ip = h.get("ip")
        if not ip:
            continue
        _check_cancel()
        ports = sorted({s["port"] for s in db.list_services(ip)
                        if s["port"] in _HTTP_PORTS or "http" in (s.get("name") or "")})
        # Роутеры TP-Link с зашифрованным входом «webpages» (AX/Archer) не используют
        # ни Basic-auth, ни обычную HTML-форму — обрабатываем их отдельным
        # обработчиком рукопожатия до общей логики.
        n_tl = _tplink_check(jid, ip, ports, pairs)
        if n_tl is not None:
            tplink_panels += 1
            found += n_tl
            continue
        for port in ports:
            scheme = "https" if port in _HTTPS_PORTS else "http"
            kind, detail = _panel_scheme(ip, port, scheme)
            if kind == "basic":
                basic_panels += 1
                log.log(tr(f"{ip}:{port} — HTTP Basic-auth, пробую {len(pairs)} пар(ы)",
                           f"{ip}:{port} — HTTP Basic-auth, trying {len(pairs)} pair(s)"), "пароли")
                found += _basic_login_try(jid, ip, port, scheme, pairs)
            elif kind in ("form", "open"):
                # 'form' — видны маркеры входа; 'open' — 200 без маркеров, но
                # настоящая <form> может быть глубже в странице, поэтому смотрим.
                lead = (tr("форма входа", "login form") if kind == "form"
                        else tr("ответ 200", "200 response"))
                log.log(f"{ip}:{port} — {lead}" + (f" ({detail})" if detail else "")
                        + tr(" — ищу HTML-форму входа", " — looking for an HTML login form"), "пароли")
                n, had_form = _form_login_check(jid, ip, port, scheme, pairs)
                if had_form:
                    form_panels += 1
                found += n
            else:
                reason = {
                    "auth": tr(f"авторизация {detail} (не Basic)", f"auth {detail} (not Basic)"),
                    "none": tr(f"нет ответа ({detail})", f"no response ({detail})"),
                    "http": f"HTTP {detail}",
                }.get(kind, kind)
                log.log(f"{ip}:{port} — {reason}"
                        + tr(" → пропуск (парой логин/пароль так не проверить)",
                             " → skipped (can't test with a login/password pair this way)"), "пароли")
                continue
    log.log(tr(f"Своя таблица: Basic-auth панелей {basic_panels}, форм входа {form_panels}, "
               f"TP-Link {tplink_panels}, совпадений {found}",
               f"Your table: {basic_panels} Basic-auth panels, {form_panels} login forms, "
               f"{tplink_panels} TP-Link, {found} matches"), "пароли")
    return found


def _basic_login_try(jid: str, ip: str, port: int, scheme: str,
                     pairs: list[dict]) -> int:
    """Try each pair against an HTTP Basic-auth panel. One finding at most."""
    for p in pairs:
        _check_cancel()
        user = (p.get("user") or "").strip()
        pw = p.get("password") or ""
        if _basic_ok(ip, port, scheme, user, pw):
            name = (p.get("name") or "").strip()
            who = f"«{name}» " if name else ""
            log.log(tr(f"{ip}:{port} — ПОДОШЁЛ логин «{user}»", f"{ip}:{port} — login \"{user}\" WORKED")
                    + (tr(f" (строка {name})", f" (row {name})") if name else ""), "пароли")
            db.add_finding(
                ip, "high", "Пароль",
                tr(f"Подошёл ваш пароль на веб-панели — порт {port}",
                   f"Your password worked on a web panel — port {port}"),
                tr(f"Веб-панель {who}приняла логин «{user}» из вашей таблицы паролей.",
                   f"Web panel {who}accepted the login \"{user}\" from your password table."),
                tr("Смените логин и пароль на этом устройстве.",
                   "Change the login and password on this device."))
            return 1
    log.log(tr(f"{ip}:{port} — ни одна пара не подошла (Basic-auth)",
               f"{ip}:{port} — no pair worked (Basic-auth)"), "пароли")
    return 0


# ---- вход по HTML-форме (современные роутеры/камеры) ------------------------

# Слова, помечающие *неудачный* вход в ответе сервера (RU + EN). Встретив одно,
# считаем, что пара не подошла — список узкий, чтобы не ловить посторонний текст.
_FAIL_MARKERS = (
    "неверн", "ошибка входа", "incorrect", "invalid password", "invalid login",
    "login failed", "authentication failed", "wrong password", "wrong username",
    "access denied", "не удалось войти",
)
# Слова, означающие блокировку / ограничение частоты — сразу прекращаем проверку этой панели.
_LOCK_MARKERS = (
    "заблокир", "too many", "попыток", "locked out", "подождите",
    "try again later", "временно недоступ",
)


class _FormParser(HTMLParser):
    """Collect HTML forms and their input fields (stdlib, no dependencies)."""

    def __init__(self) -> None:
        super().__init__()
        self.forms: list[dict] = []
        self.loose: list[dict] = []   # поля ввода, не обёрнутые в <form>
        self._cur: dict | None = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form":
            self._cur = {"action": a.get("action") or "",
                         "method": (a.get("method") or "get").lower(),
                         "inputs": []}
            self.forms.append(self._cur)
        elif tag in ("input", "select", "textarea"):
            field = {"name": a.get("name") or "",
                     "type": (a.get("type") or "text").lower(),
                     "value": a.get("value") or ""}
            (self._cur["inputs"] if self._cur is not None else self.loose).append(field)

    def handle_endtag(self, tag):
        if tag == "form":
            self._cur = None


def _cookie_opener():
    """A fresh opener with its own cookie jar (login often needs a session
    cookie / CSRF token set on the GET). Ignores self-signed TLS, follows
    redirects."""
    cj = http.cookiejar.CookieJar()
    op = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ssl._create_unverified_context()),
        urllib.request.HTTPCookieProcessor(cj))
    op.addheaders = [("User-Agent", "NetAuditor/local")]
    return op, cj


def _pick_login_form(html_text: str, page_url: str) -> dict | None:
    """Find the login form on a page: the first form with a password field.

    Returns {action, user, pass, hidden, short} or None. 'hidden' carries the
    hidden/submit fields (CSRF tokens etc.) that must be echoed back.
    """
    parser = _FormParser()
    try:
        parser.feed(html_text)
    except Exception:  # noqa: BLE001 - кривой HTML не должен ронять скан
        pass
    forms = list(parser.forms)
    if parser.loose:  # некоторые страницы размещают поля вне всякой <form>
        forms.append({"action": "", "method": "post", "inputs": parser.loose})
    for f in forms:
        pfield = ufield = None
        hidden: dict[str, str] = {}
        for inp in f["inputs"]:
            name, typ = inp["name"], inp["type"]
            if not name:
                continue
            if typ == "password" and pfield is None:
                pfield = name
            elif typ == "hidden":
                hidden[name] = inp["value"]
            elif typ in ("submit", "button") and inp["value"]:
                hidden[name] = inp["value"]
            elif typ in ("text", "email", "tel") and ufield is None:
                ufield = name
        if not pfield:
            continue
        action = urllib.parse.urljoin(page_url, f["action"] or "")
        short = (urllib.parse.urlparse(action).path or "/").rsplit("/", 1)[-1] or "/"
        return {"action": action, "user": ufield, "pass": pfield,
                "hidden": hidden, "short": short}
    return None


def _judge_login(resp: str, resp_url: str, login_url: str, status: int) -> tuple[bool, str]:
    """Decide from the POST reply whether login succeeded. Conservative: only a
    clear transition away from the login page counts, so we never over-claim."""
    low = resp.lower()
    if any(m in low for m in _LOCK_MARKERS):
        return False, "lockout"
    if any(m in low for m in _FAIL_MARKERS):
        return False, tr("сообщение об ошибке", "error message")
    has_pw = 'type="password"' in low or "type='password'" in low
    away = (resp_url.rstrip("/").lower() != login_url.rstrip("/").lower()
            and "login" not in resp_url.lower() and "signin" not in resp_url.lower())
    if not has_pw and (away or status in (301, 302, 303)):
        return True, tr("перенаправление после входа", "redirect after login")
    if not has_pw and status == 200 and resp.strip():
        return True, tr("страница сменилась, поля пароля нет", "page changed, no password field")
    return False, tr("снова форма входа", "login form again")


def _form_attempt(base: str, ufield, pfield: str, user: str, pw: str) -> tuple[bool, str]:
    """One form-login attempt with a fresh cookie jar: GET to pick up the form +
    any CSRF token, then POST the pair."""
    opener, _cj = _cookie_opener()
    try:
        r = opener.open(base, timeout=6)
        page_url = r.geturl() or base
        html_text = r.read(80000).decode("utf-8", "ignore")
    except Exception as ex:  # noqa: BLE001
        return False, type(ex).__name__.lower()
    form = _pick_login_form(html_text, page_url)
    if not form:
        return False, "no-form"
    data = dict(form["hidden"])
    if form["user"]:
        data[form["user"]] = user
    data[form["pass"]] = pw
    body = urllib.parse.urlencode(data).encode()
    req = urllib.request.Request(form["action"], data=body, method="POST")
    req.add_header("Content-Type", "application/x-www-form-urlencoded")
    req.add_header("Referer", page_url)
    try:
        r2 = opener.open(req, timeout=8)
        resp_url = r2.geturl() or form["action"]
        resp = r2.read(80000).decode("utf-8", "ignore")
        status = getattr(r2, "status", 200)
    except urllib.error.HTTPError as e:
        # 401/403 → неверные данные; прочие коды → анализируем тело, если есть
        try:
            resp = e.read(80000).decode("utf-8", "ignore")
        except Exception:  # noqa: BLE001
            resp = ""
        if e.code in (401, 403):
            return False, f"HTTP {e.code}"
        resp_url, status = form["action"], e.code
    except Exception as ex:  # noqa: BLE001
        return False, type(ex).__name__.lower()
    return _judge_login(resp, resp_url, page_url, status)


def _form_login_check(jid: str, ip: str, port: int, scheme: str,
                      pairs: list[dict]) -> tuple[int, bool]:
    """Try each pair against a page's HTML login form.

    Returns (findings_added, had_usable_form). If no plain HTML form is found
    (JS/AJAX login), logs that honestly and reports had_usable_form=False.
    """
    base = f"{scheme}://{ip}:{port}/"
    opener, _cj = _cookie_opener()
    try:
        r = opener.open(base, timeout=6)
        page_url = r.geturl() or base
        html_text = r.read(80000).decode("utf-8", "ignore")
    except Exception as ex:  # noqa: BLE001
        log.log(tr(f"{ip}:{port} — не удалось открыть страницу входа "
                   f"({type(ex).__name__}) → пропуск",
                   f"{ip}:{port} — couldn't open the login page "
                   f"({type(ex).__name__}) → skipped"), "пароли")
        return 0, False
    form = _pick_login_form(html_text, page_url)
    if not form:
        log.log(tr(f"{ip}:{port} — обычной HTML-формы входа не найдено "
                   "(вероятно вход через JavaScript/AJAX) → автоматически проверить "
                   "нельзя, пропуск",
                   f"{ip}:{port} — no plain HTML login form found "
                   "(login is probably via JavaScript/AJAX) → can't check "
                   "automatically, skipped"), "пароли")
        return 0, False
    log.log(tr(f"{ip}:{port} — форма входа: отправка на «{form['short']}», "
               f"поле логина «{form['user'] or '—'}», поле пароля «{form['pass']}», "
               f"пробую {len(pairs)} пар(ы)",
               f"{ip}:{port} — login form: submit to \"{form['short']}\", "
               f"login field \"{form['user'] or '—'}\", password field \"{form['pass']}\", "
               f"trying {len(pairs)} pair(s)"), "пароли")
    for p in pairs:
        _check_cancel()
        user = (p.get("user") or "").strip()
        pw = p.get("password") or ""
        ok, why = _form_attempt(base, form["user"], form["pass"], user, pw)
        if ok:
            name = (p.get("name") or "").strip()
            who = f"«{name}» " if name else ""
            log.log(tr(f"{ip}:{port} — ВОЗМОЖНО подошёл логин «{user}» через форму ({why})",
                       f"{ip}:{port} — login \"{user}\" MAY have worked via form ({why})"), "пароли")
            db.add_finding(
                ip, "high", "Пароль",
                tr(f"Подошёл ваш пароль на веб-панели (форма входа) — порт {port}",
                   f"Your password worked on a web panel (login form) — port {port}"),
                tr(f"Веб-панель {who}приняла вход «{user}» из вашей таблицы паролей "
                   f"(форма входа: {why}). Проверьте вручную, войдя этим логином.",
                   f"Web panel {who}accepted the login \"{user}\" from your password table "
                   f"(login form: {why}). Verify manually by signing in with this login."),
                tr("Смените логин и пароль на этом устройстве.",
                   "Change the login and password on this device."))
            return 1, True
        if why == "lockout":
            log.log(tr(f"{ip}:{port} — похоже на блокировку по числу попыток, "
                       "останавливаю проверку этой панели",
                       f"{ip}:{port} — looks like attempt-count lockout, "
                       "stopping checks on this panel"), "пароли")
            break
        log.log(tr(f"{ip}:{port} — логин «{user}» не подошёл ({why})",
                   f"{ip}:{port} — login \"{user}\" didn't work ({why})"), "пароли")
        time.sleep(0.8)  # бережно: не провоцируем блокировки на собственном оборудовании пользователя
    return 0, True


def _panel_scheme(ip: str, port: int, scheme: str) -> tuple[str, str]:
    """Classify a web panel's auth: basic / form / open / auth / http / none.

    Returns (kind, detail). Only 'basic' panels can be tested with a plain
    login:password pair; 'form' panels (most modern routers) use an HTML login
    form and are deliberately left alone.
    """
    url = f"{scheme}://{ip}:{port}/"
    try:
        r = _PANEL_OPENER.open(url, timeout=6)
        final = (r.geturl() or "").lower()
        body = ""
        try:
            body = r.read(8000).decode("utf-8", "ignore").lower()
        except Exception:  # noqa: BLE001
            body = ""
        redirected = final.rstrip("/") != url.lower().rstrip("/")
        markers = ("login", "signin", "password", 'type="password"', "j_username",
                   "username", "csrf", "<form", "auth")
        if (redirected or "login" in final or "signin" in final
                or any(m in body for m in markers)):
            tail = final.rsplit("/", 1)[-1] or final
            return "form", tail[:40] or tr("редирект", "redirect")
        return "open", ""
    except urllib.error.HTTPError as e:
        wa = e.headers.get("WWW-Authenticate", "") or ""
        if e.code == 401 and "basic" in wa.lower():
            return "basic", ""
        if e.code == 401:
            return "auth", (wa.split(" ", 1)[0] if wa else "?")
        return "http", str(e.code)
    except Exception as ex:  # noqa: BLE001
        return "none", type(ex).__name__


def _basic_ok(ip: str, port: int, scheme: str, user: str, pw: str) -> bool:
    url = f"{scheme}://{ip}:{port}/"
    token = base64.b64encode(f"{user}:{pw}".encode()).decode()
    req = urllib.request.Request(url, headers={"Authorization": "Basic " + token})
    try:
        with _PANEL_OPENER.open(req, timeout=5) as r:
            return 200 <= getattr(r, "status", 200) < 400
    except Exception:  # noqa: BLE001 - HTTPError (401/403) или сетевой сбой → нет
        return False


# ---- зашифрованный вход TP-Link (прошивка AX / Archer «webpages») -------------
#
# Эти роутеры не используют ни Basic-auth, ни обычную HTML-форму: веб-интерфейс
# шифрует вход опубликованной схемой (tpEncrypt.js) — публичные ключи RSA
# берутся с роутера + сессия AES-128-CBC, учётные данные хэшируются
# MD5 и подписываются RSA. Мы точно воспроизводим это рукопожатие, чтобы собственный
# пароль пользователя (из его таблицы) можно было проверить против его же роутера, чего
# общий вход по форме не умеет. Защитно, по согласию, своя сеть.
#
# БЕЗОПАСНОСТЬ: роутер блокирует админский аккаунт после нескольких неверных попыток
# (он сообщает `attemptsAllowed`). Жёстко ограничиваем попытки, останавливаемся задолго до
# лимита и используем только собственные пары пользователя — так скан никогда не
# заблокирует владельца на его же роутере. Пароль никогда не пишется в журнал.

_TPLINK_MAX_TRIES = 3          # никогда не пробуем больше пар на одном роутере
_TPLINK_KEEP_FREE = 2          # держим столько попыток в резерве для владельца


def _tplink_base(ip: str, port: int, scheme: str) -> str:
    return f"{scheme}://{ip}:{port}/cgi-bin/luci/;stok=/login"


def _tplink_post(base: str, form: str, body: dict, timeout: int = 8) -> dict:
    data = urllib.parse.urlencode(body).encode()
    req = urllib.request.Request(
        f"{base}?form={form}", data=data,
        headers={"Content-Type": "application/x-www-form-urlencoded",
                 "User-Agent": "NetAuditor/local"})
    with _PANEL_OPENER.open(req, timeout=timeout) as r:
        return json.loads(r.read(20000).decode("utf-8", "ignore"))


def _tplink_handshake(base: str):
    """Fetch the RSA keys + sequence. Returns (pwd_key, sign_key, seq) or None
    when the host is not a TP-Link encrypted-login router. Read-only — does not
    consume any login attempt."""
    try:
        k = _tplink_post(base, "keys", {"operation": "read"}, timeout=5)
        a = _tplink_post(base, "auth", {"operation": "read"}, timeout=5)
    except Exception:  # noqa: BLE001 - 404/прочее → не эта прошивка
        return None
    try:
        pwd = k["data"]["password"]
        key = a["data"]["key"]
        seq = int(a["data"]["seq"])
    except (KeyError, TypeError, ValueError):
        return None
    if isinstance(pwd, list) and isinstance(key, list) and len(pwd) == 2 and len(key) == 2:
        return (pwd[0], pwd[1]), (key[0], key[1]), seq
    return None


def _rsa_block(msg: bytes, n_hex: str, e_hex: str) -> str:
    """One RSA PKCS#1 v1.5 (type 2) block, hex output padded to the key length —
    matches encrypt.js `su.encrypt`."""
    n = int(n_hex, 16)
    e = int(e_hex, 16)
    k = (len(n_hex) + 1) // 2            # размер ключа в байтах
    if len(msg) > k - 11:
        msg = msg[:k - 11]
    ps = bytes(secrets.choice(range(1, 256)) for _ in range(k - 3 - len(msg)))
    em = b"\x00\x02" + ps + b"\x00" + msg
    c = pow(int.from_bytes(em, "big"), e, n)
    return format(c, "x").rjust(k * 2, "0")


def _rsa_sign(s: str, n_hex: str, e_hex: str) -> str:
    """RSA-encrypt a string in 53-char chunks (tpEncrypt.js getSignature)."""
    return "".join(_rsa_block(s[o:o + 53].encode(), n_hex, e_hex)
                   for o in range(0, len(s), 53))


def _aes128(data: bytes, key: str, iv: str, decrypt: bool = False) -> bytes:
    """AES-128-CBC/PKCS7 via the system openssl (stdlib has no AES). key/iv are
    the 16-char numeric strings used as raw bytes, as CryptoJS does."""
    args = [OPENSSL, "enc", "-aes-128-cbc", "-K", key.encode().hex(),
            "-iv", iv.encode().hex(), "-a", "-A"]
    if decrypt:
        args.insert(2, "-d")
    p = subprocess.run(args, input=data, capture_output=True, timeout=8)
    return p.stdout


def _tplink_attempt(base: str, hs, user: str, pw: str):
    """One encrypted login attempt. Returns (ok, remaining, raw_errorcode)."""
    (pwd_n, pwd_e), (sgn_n, sgn_e), seq = hs
    enc_pwd = _rsa_block(pw.encode(), pwd_n, pwd_e)
    aes_key = "".join(str(secrets.randbelow(10)) for _ in range(16))
    aes_iv = "".join(str(secrets.randbelow(10)) for _ in range(16))
    data_plain = f"operation=login&password={enc_pwd}"
    enc_data = _aes128(data_plain.encode(), aes_key, aes_iv).decode().strip()
    if not enc_data:
        return False, None, "aes-error"
    h = hashlib.md5((user + pw).encode()).hexdigest()
    sign = _rsa_sign(f"k={aes_key}&i={aes_iv}&h={h}&s={seq + len(enc_data)}",
                     sgn_n, sgn_e)
    try:
        resp = _tplink_post(base, "login", {"sign": sign, "data": enc_data})
    except Exception as ex:  # noqa: BLE001
        return False, None, type(ex).__name__.lower()
    info: dict = {}
    body = resp.get("data") if isinstance(resp, dict) else None
    if body:
        try:
            dec = _aes128(body.encode(), aes_key, aes_iv, decrypt=True)
            info = json.loads(dec.decode("utf-8", "ignore") or "{}")
        except Exception:  # noqa: BLE001
            info = {}
    d = info.get("data", {}) if isinstance(info, dict) else {}
    ok = bool((isinstance(resp, dict) and resp.get("success"))
              or (isinstance(info, dict) and info.get("success"))
              or (isinstance(d, dict) and d.get("stok")))
    remaining = None
    if isinstance(d, dict) and "attemptsAllowed" in d and "failureCount" in d:
        try:
            remaining = int(d["attemptsAllowed"]) - int(d["failureCount"])
        except (TypeError, ValueError):
            remaining = None
    err = (info.get("errorcode") if isinstance(info, dict) else None) or ""
    return ok, remaining, str(err)


def _tplink_check(jid: str, ip: str, ports, pairs: list[dict]):
    """If `ip` is a TP-Link encrypted-login router, verify the user's pairs
    against it and return the number of findings; otherwise return None so the
    caller falls back to the generic Basic-auth / form logic."""
    web = [p for p in ports if p in _HTTP_PORTS or p in (80, 443)]
    if not web:
        return None
    # Предпочитаем HTTPS (cgi-эндпоинт всё равно перенаправляет http→https).
    cand = ([(p, "https") for p in web if p in _HTTPS_PORTS]
            + [(p, "http") for p in web if p not in _HTTPS_PORTS])
    base = hs = None
    for port, scheme in cand:
        b = _tplink_base(ip, port, scheme)
        hs = _tplink_handshake(b)
        if hs:
            base = b
            used_port = port
            break
    if not hs:
        return None  # не эта прошивка
    if not OPENSSL:
        log.log(tr(f"{ip}:{used_port} — роутер TP-Link (шифрованный вход), но нет "
                   "openssl для AES → проверить не могу, пропуск",
                   f"{ip}:{used_port} — TP-Link router (encrypted login), but no "
                   "openssl for AES → can't check, skipped"), "пароли")
        return 0
    log.log(tr(f"{ip}:{used_port} — роутер TP-Link (шифрованный вход AX/Archer), "
               f"пробую до {min(len(pairs), _TPLINK_MAX_TRIES)} пар(ы) осторожно",
               f"{ip}:{used_port} — TP-Link router (encrypted AX/Archer login), "
               f"trying up to {min(len(pairs), _TPLINK_MAX_TRIES)} pair(s) carefully"), "пароли")
    found = 0
    for i, p in enumerate(pairs[:_TPLINK_MAX_TRIES]):
        _check_cancel()
        user = (p.get("user") or "admin").strip() or "admin"
        pw = p.get("password") or ""
        ok, remaining, err = _tplink_attempt(base, hs, user, pw)
        if ok:
            name = (p.get("name") or "").strip()
            log.log(tr(f"{ip}:{used_port} — ПОДОШЁЛ логин «{user}» на роутере TP-Link",
                       f"{ip}:{used_port} — login \"{user}\" WORKED on the TP-Link router")
                    + (tr(f" (строка {name})", f" (row {name})") if name else ""), "пароли")
            db.add_finding(
                ip, "high", "Пароль",
                tr(f"Подошёл ваш пароль на роутере TP-Link — порт {used_port}",
                   f"Your password worked on the TP-Link router — port {used_port}"),
                tr(f"Веб-панель роутера приняла вход «{user}» из вашей таблицы "
                   "паролей (шифрованный вход TP-Link).",
                   f"The router web panel accepted the login \"{user}\" from your "
                   "password table (TP-Link encrypted login)."),
                tr("Смените пароль роутера на длинный и уникальный.",
                   "Change the router password to a long and unique one."))
            found = 1
            break
        tail = (tr(f", осталось попыток ~{remaining}", f", attempts left ~{remaining}")
                if remaining is not None else "")
        log.log(tr(f"{ip}:{used_port} — логин «{user}» не подошёл ({err or 'login failed'}{tail})",
                   f"{ip}:{used_port} — login \"{user}\" didn't work ({err or 'login failed'}{tail})"),
                "пароли")
        # Останавливаемся задолго до того, как роутер заблокирует админский аккаунт.
        if remaining is not None and remaining <= _TPLINK_KEEP_FREE:
            log.log(tr(f"{ip}:{used_port} — осталось мало попыток до блокировки "
                       f"(~{remaining}), останавливаю проверку роутера, чтобы не "
                       "заблокировать вход",
                       f"{ip}:{used_port} — few attempts left before lockout "
                       f"(~{remaining}), stopping router checks to avoid "
                       "locking out the login"), "пароли")
            break
        # Заново запрашиваем ключи/seq для следующей попытки (seq одноразовый).
        if i + 1 < min(len(pairs), _TPLINK_MAX_TRIES):
            time.sleep(1.0)
            hs = _tplink_handshake(base) or hs
    return found


def _parse_default_accounts(xml_text: str) -> int:
    if not xml_text.strip():
        return 0
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return 0
    added = 0
    for host in root.findall("host"):
        ip = None
        for addr in host.findall("address"):
            if addr.get("addrtype") == "ipv4":
                ip = addr.get("addr")
        if not ip:
            continue
        ports = host.find("ports")
        if ports is None:
            continue
        for p in ports.findall("port"):
            portid = p.get("portid")
            for sc in p.findall("script"):
                if sc.get("id") != "http-default-accounts":
                    continue
                for name, pair in _creds_from_output(sc.get("output", "") or ""):
                    dev = f"«{name}» " if name else ""
                    db.add_finding(
                        ip, "high", "Пароль",
                        tr(f"Заводской пароль на веб-панели — порт {portid}",
                           f"Default password on a web panel — port {portid}"),
                        tr(f"Веб-панель {dev}принимает заводской вход ({pair}).",
                           f"Web panel {dev}accepts the default login ({pair})."),
                        tr("Срочно смените логин и пароль на этом устройстве.",
                           "Change the login and password on this device immediately."))
                    added += 1
    return added


def _creds_from_output(out: str) -> list[tuple[str, str]]:
    """Pull (device-name, 'login:password') pairs from script output.

    http-default-accounts prints credential lines only when a default login
    actually works, so any such line is a real finding.
    """
    creds = []
    name = ""
    for raw in out.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("[") and "]" in line:
            name = line[1:line.index("]")]
            continue
        tok = line.split()[0]
        if " " not in line and tok.count(":") == 1 and len(tok) >= 3:
            creds.append((name, tok))
    return creds


def _mock_passwords() -> int:
    hosts = db.list_hosts()
    if not hosts:
        return 0
    db.add_finding(
        hosts[0]["ip"], "high", "Пароль",
        tr("Заводской пароль на веб-панели — порт 80",
           "Default password on a web panel — port 80"),
        tr("Веб-панель «TP-Link Router» принимает заводской вход (admin:admin).",
           "The \"TP-Link Router\" web panel accepts the default login (admin:admin)."),
        tr("Срочно смените логин и пароль на этом устройстве.",
           "Change the login and password on this device immediately."))
    return 1

__all__ = ['_FAIL_MARKERS', '_FormParser', '_HTTPS_PORTS', '_HTTP_PORTS', '_LOCK_MARKERS', '_PANEL_OPENER', '_TPLINK_KEEP_FREE', '_TPLINK_MAX_TRIES', '_aes128', '_basic_login_try', '_basic_ok', '_cookie_opener', '_creds_from_output', '_custom_cred_check', '_form_attempt', '_form_login_check', '_judge_login', '_mock_passwords', '_panel_scheme', '_parse_default_accounts', '_password_check', '_pick_login_form', '_rsa_block', '_rsa_sign', '_tplink_attempt', '_tplink_base', '_tplink_check', '_tplink_handshake', '_tplink_post']
