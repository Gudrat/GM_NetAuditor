# Автор: Гудрат Мехдиев
# Версия проекта: см. app/__init__.py
"""HTTP-сервер на стандартной библиотеке: отдаёт сенсорный веб-интерфейс и JSON API.

Слушает 0.0.0.0, поэтому один и тот же интерфейс доступен и с экрана самого
прибора (киоск), и из любого браузера в локальной сети по http://<ip-прибора>:<порт>.
"""

import json
import os
import time
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

import subprocess

from . import (__version__, calib, db, dhcp, hw, i18n, log, netinfo, notify,
               report, scanner, scheduler, wifi)

WEB_DIR = os.path.join(os.path.dirname(__file__), "web")

_CTYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".ico": "image/x-icon",
    ".json": "application/json; charset=utf-8",
}


class Handler(BaseHTTPRequestHandler):
    server_version = "NetAuditor"

    def log_message(self, *args):  # не засоряем консоль логами запросов
        pass

    # -- вспомогательные методы ----------------------------------------------

    def _send_json(self, obj, code=200):
        """Отправить ответ JSON (без кэширования)."""
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_file(self, path):
        """Отдать файл с диска с типом содержимого по расширению; 404, если его нет."""
        ext = os.path.splitext(path)[1].lower()
        try:
            with open(path, "rb") as f:
                body = f.read()
        except FileNotFoundError:
            self._send_json({"error": "not found"}, 404)
            return
        self.send_response(200)
        self.send_header("Content-Type", _CTYPES.get(ext, "application/octet-stream"))
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_html(self, text, code=200):
        """Отправить ответ HTML (без кэширования)."""
        body = text.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self):
        """Прочитать и разобрать JSON-тело запроса; {} при пустом/битом/слишком большом теле."""
        length = int(self.headers.get("Content-Length", 0) or 0)
        if length <= 0:
            return {}
        if length > 1_000_000:        # ничего из принимаемого не близко к 1 МБ — отвергаем
            self.close_connection = True   # не читаем огромное тело в память
            return {}
        try:
            return json.loads(self.rfile.read(length).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return {}

    # -- аутентификация ------------------------------------------------------

    def _client_is_local(self):
        """True, если запрос пришёл с самого прибора (loopback-адрес)."""
        return self.client_address[0] in ("127.0.0.1", "::1", "::ffff:127.0.0.1")

    def _authed(self):
        """Локальные клиенты (киоск на приборе) доверенные всегда; остальным в сети
        нужно предъявить cookie с PIN."""
        if self._client_is_local():
            return True
        try:
            ck = cookies.SimpleCookie(self.headers.get("Cookie", ""))
        except cookies.CookieError:
            return False
        tok = ck["na_auth"].value if "na_auth" in ck else ""
        return bool(tok) and tok == db.get_api_pin()

    # -- маршрутизация -------------------------------------------------------

    def do_GET(self):
        """Маршрут GET: главная страница, защищённое API или статический файл из web/."""
        path = urlparse(self.path).path
        if path == "/" or path == "/index.html":
            self._send_file(os.path.join(WEB_DIR, "index.html"))
            return
        if path.startswith("/api/"):
            if not self._authed():
                self._send_json({"error": "auth"}, 401)
                return
            self._api_get(path)
            return
        # статические файлы из web/, защита от выхода за каталог (path traversal)
        rel = path.lstrip("/")
        full = os.path.normpath(os.path.join(WEB_DIR, rel))
        if full.startswith(os.path.abspath(WEB_DIR)) and os.path.isfile(full):
            self._send_file(full)
        else:
            self._send_json({"error": "not found"}, 404)

    def do_POST(self):
        """Маршрут POST: вход по PIN, затем (только для авторизованных) действия API."""
        path = urlparse(self.path).path
        if path == "/api/auth":
            data = self._read_json()
            if str(data.get("pin", "")).strip() == db.get_api_pin():
                body = json.dumps({"ok": True}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Set-Cookie",
                                 f"na_auth={db.get_api_pin()}; HttpOnly; "
                                 "SameSite=Strict; Path=/; Max-Age=2592000")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                self._send_json({"ok": False}, 401)
            return
        if not self._authed():
            self._send_json({"error": "auth"}, 401)
            return
        if path == "/api/scan":
            data = self._read_json()
            jtype = data.get("type", "full")
            target = data.get("target") or None
            jid, started = scanner.start_job(jtype, target)
            self._send_json({"job_id": jid, "busy": not started})
            return
        if path.startswith("/api/jobs/") and path.endswith("/stop"):
            jid = path[len("/api/jobs/"):-len("/stop")]
            self._send_json({"ok": scanner.request_stop(jid)})
            return
        if path == "/api/calib":
            data = self._read_json()
            points = data.get("points") or []
            w = float(data.get("screen", [0, 0])[0] or 0)
            h = float(data.get("screen", [0, 0])[1] or 0)
            if not points or w <= 0 or h <= 0:   # без точек или размеров калибровать нечем
                self._send_json({"error": i18n.tr("нет точек калибровки",
                                                   "no calibration points")}, 400)
                return
            try:
                self._send_json(calib.apply(points, w, h))
            except ValueError as e:
                self._send_json({"error": str(e)}, 400)
            return
        if path == "/api/calib/reset":
            self._send_json(calib.reset())
            return
        if path == "/api/report/save":
            res = _save_report_to_usb()
            self._send_json(res, 200 if res.get("ok") else 400)
            return
        if path == "/api/beep":
            data = self._read_json()
            kind = (data.get("kind") or "click").strip()
            gate = {"click": "sound_click", "done": "sound_done",
                    "boot": "sound_boot"}.get(kind)
            enabled = bool(gate and db.get_settings().get(gate))   # звук включён в настройках?
            ok = hw.beep(kind) if enabled else False
            self._send_json({"ok": ok, "enabled": enabled})
            return
        if path == "/api/reboot":
            # Самостоятельная перезагрузка прибора (сервис работает от root). Запуск без ожидания.
            try:
                subprocess.Popen(["reboot"])
                self._send_json({"ok": True})
            except OSError as e:
                self._send_json({"ok": False, "error": str(e)}, 500)
            return
        if path == "/api/poweroff":
            # Корректное выключение перед снятием питания тумблером (сервис работает от root).
            try:
                subprocess.Popen(["poweroff"])
                self._send_json({"ok": True})
            except OSError as e:
                self._send_json({"ok": False, "error": str(e)}, 500)
            return
        if path == "/api/settings":
            saved = db.set_settings(self._read_json())
            scheduler.note_saved()   # «Сохранить» перезапускает отсчёт автоскана
            self._send_json(saved)
            return
        if path == "/api/notify/test":
            s = db.get_settings()
            sample = [{
                "severity": "medium", "ip": netinfo.get_lan_ip(),
                "title": i18n.tr("Тестовое уведомление GM NetAuditor", "GM NetAuditor test notification"),
                "detail": i18n.tr("Если вы это видите — канал уведомлений настроен верно.",
                                  "If you see this, the notification channel is set up correctly."),
            }]
            ok, err = notify.notify(s, i18n.tr("GM NetAuditor: проверка уведомлений",
                                               "GM NetAuditor: notification test"), sample)
            self._send_json({"ok": ok, "error": err}, 200 if ok else 400)
            return
        if path == "/api/logs/clear":
            log.clear()
            self._send_json({"ok": True})
            return
        if path == "/api/findings/clear":
            data = self._read_json()
            cat = (data.get("category") or "").strip() or None
            db.clear_findings(cat)
            # очистка истории MITM заново берёт эталон MAC шлюза (например, после
            # того как пользователь законно сменил роутер)
            if cat in (None, "MITM"):
                db.set_state("gw_mac_baseline", "")
            self._send_json({"ok": True})
            return
        if path == "/api/devices/clear":
            db.clear_devices()
            self._send_json({"ok": True})
            return
        if path == "/api/wifi/connect":
            data = self._read_json()
            res = wifi.connect(data.get("ssid", ""), data.get("password", ""))
            self._send_json(res, 200 if res.get("ok") else 400)
            return
        if path.startswith("/api/hosts/"):
            ip = path.rsplit("/", 1)[-1]
            data = self._read_json()
            db.set_host_meta(
                ip,
                name=data.get("name"),
                known=data.get("known"),
                note=data.get("note"),
            )
            self._send_json({"ok": True})
            return
        self._send_json({"error": "not found"}, 404)

    def _api_get(self, path):
        """Обработать защищённые GET-запросы API (сведения, данные, статусы)."""
        if path == "/api/info":
            ip = netinfo.get_lan_ip()
            info = {
                "name": "NetAuditor",
                "version": __version__,
                "ip": ip,
                "port": self.server.server_address[1],
                "subnet": netinfo.guess_subnet(ip),
                "gateway": netinfo.guess_gateway(ip),
                "nmap": bool(scanner.NMAP),
                "wifi": bool(scanner.NMCLI),
            }
            if self._client_is_local():   # PIN показываем только на экране прибора
                info["pin"] = db.get_api_pin()
            self._send_json(info)
        elif path == "/api/settings":
            self._send_json(db.get_settings())
        elif path == "/api/hosts":
            self._send_json(db.list_hosts())
        elif path == "/api/services":
            self._send_json(db.list_services())
        elif path == "/api/findings":
            self._send_json(db.list_findings())
        elif path == "/api/active":
            self._send_json({"job": scanner.active_job()})
        elif path == "/api/usb":
            self._send_json(_usb_storage())
        elif path == "/api/battery":
            self._send_json(hw.battery())
        elif path == "/api/health":
            self._send_json(hw.health())
        elif path == "/api/score":
            self._send_json({**db.security_score(),
                             "history": db.score_history()})
        elif path == "/api/speed":
            self._send_json(db.get_speed())
        elif path == "/api/report":
            i18n.set_lang(db.get_settings().get("lang", "ru"))  # отчёт — на языке интерфейса
            self._send_html(report.build_html(self._client_is_local()))
        elif path == "/api/scans":
            self._send_json(db.list_scans())
        elif path == "/api/logs":
            self._send_json({"lines": log.recent(400)})
        elif path == "/api/wifi/status":
            self._send_json(wifi.status())
        elif path == "/api/wifi/list":
            self._send_json({"networks": wifi.scan()})
        elif path == "/api/wifi/channels":
            self._send_json({"networks": wifi.channels()})
        elif path == "/api/calib":
            self._send_json({"matrix": calib.read_current()})
        elif path.startswith("/api/jobs/"):
            jid = path.rsplit("/", 1)[-1]
            job = scanner.get_job(jid)
            self._send_json(job or {"error": "unknown job"}, 200 if job else 404)
        else:
            self._send_json({"error": "not found"}, 404)


import threading


def _usb_storage():
    """Найти подключённую съёмную USB-флешку и её точку монтирования, если есть.
    Читает sysfs, поэтому работает без udisks/автомонтирования: вставленная
    флешка видна как /sys/block/sd* с removable=1 и ненулевым размером."""
    info = {"present": False, "name": "", "mount": ""}
    base = "/sys/block"
    try:
        devs = sorted(os.listdir(base))
    except OSError:
        return info
    for dev in devs:
        if not dev.startswith("sd"):       # не SCSI/USB-диск — пропускаем
            continue
        try:
            with open(os.path.join(base, dev, "removable")) as f:
                if f.read().strip() != "1":   # не съёмное устройство
                    continue
            with open(os.path.join(base, dev, "size")) as f:
                if int((f.read().strip() or "0")) <= 0:   # нулевой размер — нет носителя
                    continue
        except (OSError, ValueError):
            continue
        info["present"] = True
        info["name"] = dev
        try:
            with open("/proc/mounts") as f:
                for line in f:
                    parts = line.split()
                    if len(parts) >= 2 and parts[0].startswith("/dev/" + dev):
                        info["mount"] = bytes(parts[1], "utf-8").decode("unicode_escape")
                        break
        except OSError:
            pass
        break
    return info


def _first_partition(dev):
    """Первый раздел блочного устройства (sda -> sda1), иначе сам диск."""
    base = "/sys/block/" + dev
    try:
        parts = sorted(p for p in os.listdir(base) if p.startswith(dev))
        if parts:
            return parts[0]
    except OSError:
        pass
    return dev


def _save_report_to_usb():
    """Записать текущий HTML-отчёт прямо на вставленную в прибор USB-флешку
    (диалог печати на киоске cog не работает). Если флешка не смонтирована
    автоматически — монтируем её первый раздел на запись во временный каталог,
    пишем, сбрасываем на диск и размонтируем, чтобы её можно было безопасно
    извлечь. Запускается пользователем (нажатием кнопки), только локально на
    приборе — наружу в сеть ничего не уходит."""
    info = _usb_storage()
    if not info["present"]:
        return {"ok": False, "error": i18n.tr("USB-флешка не обнаружена", "USB drive not detected")}
    mount = info["mount"]
    mounted_by_us = False
    try:
        if not mount:                      # флешка не смонтирована — монтируем сами
            part = _first_partition(info["name"])
            mount = "/mnt/netauditor_usb"
            os.makedirs(mount, exist_ok=True)
            r = subprocess.run(["mount", "-o", "rw", "/dev/" + part, mount],
                               capture_output=True, text=True, timeout=25)
            if r.returncode != 0:
                return {"ok": False,
                        "error": i18n.tr("не удалось смонтировать флешку: ",
                                         "failed to mount the USB drive: ")
                                 + (r.stderr or r.stdout or "").strip()[:150]}
            mounted_by_us = True
        fname = "netauditor-report-" + time.strftime("%Y%m%d-%H%M%S") + ".html"
        with open(os.path.join(mount, fname), "w", encoding="utf-8") as f:
            f.write(report.build_html())
        os.sync()
        return {"ok": True, "file": fname, "mount": mount}
    except Exception as e:
        return {"ok": False, "error": str(e)[:150]}
    finally:
        if mounted_by_us:                  # размонтируем только то, что сами смонтировали
            try:
                subprocess.run(["umount", mount], capture_output=True, timeout=25)
            except Exception:
                pass


_MAX_WORKERS = 24   # ограничиваем число потоков-обработчиков, чтобы всплеск запросов не
                    # исчерпал 512 МБ Pi; лишние соединения кратко ждут в очереди


class _BoundedServer(ThreadingHTTPServer):
    daemon_threads = True            # потоки запросов не должны мешать остановке
    _sem = threading.BoundedSemaphore(_MAX_WORKERS)

    def process_request(self, request, client_address):
        self._sem.acquire()          # создаём обратное давление в цикле приёма соединений
        try:
            super().process_request(request, client_address)
        except Exception:
            self._sem.release()      # поток не стартовал — не теряем слот
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._sem.release()


def serve(host="0.0.0.0", port=8080):
    """Запустить планировщик и HTTP-сервер и обслуживать запросы до остановки."""
    i18n.set_lang(db.get_settings().get("lang", "ru"))  # фоновые логи — на языке интерфейса
    scheduler.start()  # периодические сканы + уведомления (включаются в настройках)
    dhcp.start()       # пассивный перехват имён устройств из DHCP (UDP 67)
    httpd = _BoundedServer((host, port), Handler)
    ip = netinfo.get_lan_ip()
    print(f"NetAuditor v{__version__}  —  nmap: {'yes' if scanner.NMAP else 'MOCK'}")
    print(f"  on device:  http://localhost:{port}")
    print(f"  on LAN:     http://{ip}:{port}")
    try:
        if db.get_settings().get("sound_boot"):
            hw.beep("boot")            # звуковой сигнал «система запущена»
    except Exception:
        pass
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        httpd.shutdown()
