"""Standard-library HTTP server: serves the touch web UI and the JSON API.

Bound to 0.0.0.0 so the same interface is reachable from the device's own
screen (kiosk) and from any browser on the LAN by http://<device-ip>:<port>.
"""

import json
import os
import time
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

import subprocess

from . import (__version__, calib, db, hw, log, netinfo, notify, report,
               scanner, scheduler, wifi)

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

    def log_message(self, *args):  # keep the console quiet
        pass

    # -- helpers -------------------------------------------------------------

    def _send_json(self, obj, code=200):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_file(self, path):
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
        body = text.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        if length <= 0:
            return {}
        if length > 1_000_000:        # nothing we accept is near 1 MB; refuse
            self.close_connection = True   # don't read a huge body into RAM
            return {}
        try:
            return json.loads(self.rfile.read(length).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return {}

    # -- auth ----------------------------------------------------------------

    def _client_is_local(self):
        return self.client_address[0] in ("127.0.0.1", "::1", "::ffff:127.0.0.1")

    def _authed(self):
        """Local clients (the on-device kiosk) are always trusted; anyone else
        on the LAN must present the PIN cookie."""
        if self._client_is_local():
            return True
        try:
            ck = cookies.SimpleCookie(self.headers.get("Cookie", ""))
        except cookies.CookieError:
            return False
        tok = ck["na_auth"].value if "na_auth" in ck else ""
        return bool(tok) and tok == db.get_api_pin()

    # -- routing -------------------------------------------------------------

    def do_GET(self):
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
        # static files under web/, path-traversal safe
        rel = path.lstrip("/")
        full = os.path.normpath(os.path.join(WEB_DIR, rel))
        if full.startswith(os.path.abspath(WEB_DIR)) and os.path.isfile(full):
            self._send_file(full)
        else:
            self._send_json({"error": "not found"}, 404)

    def do_POST(self):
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
            if not points or w <= 0 or h <= 0:
                self._send_json({"error": "нет точек калибровки"}, 400)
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
            enabled = bool(gate and db.get_settings().get(gate))
            ok = hw.beep(kind) if enabled else False
            self._send_json({"ok": ok, "enabled": enabled})
            return
        if path == "/api/reboot":
            # Appliance self-reboot (service runs as root). Fire and forget.
            try:
                subprocess.Popen(["reboot"])
                self._send_json({"ok": True})
            except OSError as e:
                self._send_json({"ok": False, "error": str(e)}, 500)
            return
        if path == "/api/settings":
            self._send_json(db.set_settings(self._read_json()))
            return
        if path == "/api/notify/test":
            s = db.get_settings()
            sample = [{
                "severity": "medium", "ip": netinfo.get_lan_ip(),
                "title": "Тестовое уведомление NetAuditor",
                "detail": "Если вы это видите — канал уведомлений настроен верно.",
            }]
            ok, err = notify.notify(s, "NetAuditor: проверка уведомлений", sample)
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
            # clearing MITM history re-arms the gateway-MAC baseline (e.g. after
            # the user legitimately replaced their router)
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
            if self._client_is_local():   # PIN shown only on the device's screen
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
        elif path == "/api/score":
            self._send_json({**db.security_score(),
                             "history": db.score_history()})
        elif path == "/api/speed":
            self._send_json(db.get_speed())
        elif path == "/api/report":
            self._send_html(report.build_html(self._client_is_local()))
        elif path == "/api/scans":
            self._send_json(db.list_scans())
        elif path == "/api/logs":
            self._send_json({"lines": log.recent(400)})
        elif path == "/api/wifi/status":
            self._send_json(wifi.status())
        elif path == "/api/wifi/list":
            self._send_json({"networks": wifi.scan()})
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
    """Detect a removable USB mass-storage device, and its mount point if any.
    Reads sysfs so it works without udisks/auto-mount: a plugged stick shows up
    as /sys/block/sd* with removable=1 and a non-zero size."""
    info = {"present": False, "name": "", "mount": ""}
    base = "/sys/block"
    try:
        devs = sorted(os.listdir(base))
    except OSError:
        return info
    for dev in devs:
        if not dev.startswith("sd"):
            continue
        try:
            with open(os.path.join(base, dev, "removable")) as f:
                if f.read().strip() != "1":
                    continue
            with open(os.path.join(base, dev, "size")) as f:
                if int((f.read().strip() or "0")) <= 0:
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
    """First partition dir under the block device (sda -> sda1), else the disk."""
    base = "/sys/block/" + dev
    try:
        parts = sorted(p for p in os.listdir(base) if p.startswith(dev))
        if parts:
            return parts[0]
    except OSError:
        pass
    return dev


def _save_report_to_usb():
    """Write the current HTML report straight onto the USB stick plugged into
    the appliance (the on-device print dialog doesn't work on the cog kiosk).
    If the stick isn't auto-mounted, mount its first partition read-write to a
    scratch dir, write, sync, then unmount so it's safe to pull. User-initiated
    (button press), local device only — no network exposure."""
    info = _usb_storage()
    if not info["present"]:
        return {"ok": False, "error": "USB-флешка не обнаружена"}
    mount = info["mount"]
    mounted_by_us = False
    try:
        if not mount:
            part = _first_partition(info["name"])
            mount = "/mnt/netauditor_usb"
            os.makedirs(mount, exist_ok=True)
            r = subprocess.run(["mount", "-o", "rw", "/dev/" + part, mount],
                               capture_output=True, text=True, timeout=25)
            if r.returncode != 0:
                return {"ok": False,
                        "error": "не удалось смонтировать флешку: "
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
        if mounted_by_us:
            try:
                subprocess.run(["umount", mount], capture_output=True, timeout=25)
            except Exception:
                pass


_MAX_WORKERS = 24   # cap concurrent request threads so a burst can't exhaust the
                    # 512 MB Pi; extra connections queue briefly instead


class _BoundedServer(ThreadingHTTPServer):
    daemon_threads = True            # don't let request threads block shutdown
    _sem = threading.BoundedSemaphore(_MAX_WORKERS)

    def process_request(self, request, client_address):
        self._sem.acquire()          # backpressure in the accept loop
        try:
            super().process_request(request, client_address)
        except Exception:
            self._sem.release()      # thread never started — don't leak a slot
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._sem.release()


def serve(host="0.0.0.0", port=8080):
    scheduler.start()  # periodic scans + notifications (opt-in via settings)
    httpd = _BoundedServer((host, port), Handler)
    ip = netinfo.get_lan_ip()
    print(f"NetAuditor v{__version__}  —  nmap: {'yes' if scanner.NMAP else 'MOCK'}")
    print(f"  on device:  http://localhost:{port}")
    print(f"  on LAN:     http://{ip}:{port}")
    try:
        if db.get_settings().get("sound_boot"):
            hw.beep("boot")            # audible "system is up"
    except Exception:
        pass
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        httpd.shutdown()
