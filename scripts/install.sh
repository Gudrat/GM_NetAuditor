#!/usr/bin/env bash
# NetAuditor installer for a clean Raspberry Pi OS (Wayland/labwc).
# Run from the project directory:   sudo bash scripts/install.sh
set -euo pipefail

# --- resolve paths and the desktop user ------------------------------------
APP_DIR="$(cd "$(dirname "$0")/.." && pwd)"
RUN_USER="${SUDO_USER:-$(id -un)}"
USER_HOME="$(getent passwd "$RUN_USER" | cut -d: -f6)"
echo "App dir:   $APP_DIR"
echo "Desktop user: $RUN_USER ($USER_HOME)"

if [ "$(id -u)" -ne 0 ]; then
  echo "Please run with sudo: sudo bash scripts/install.sh" >&2
  exit 1
fi

# --- system packages --------------------------------------------------------
echo ">> Installing system packages (nmap, arp-scan, chromium, curl)…"
apt-get update
apt-get install -y nmap arp-scan curl chromium || apt-get install -y nmap arp-scan curl chromium-browser

# --- data dir ---------------------------------------------------------------
mkdir -p "$APP_DIR/data"
chown -R "$RUN_USER":"$RUN_USER" "$APP_DIR/data"
chmod +x "$APP_DIR/kiosk/netauditor-kiosk.sh"

# --- systemd service --------------------------------------------------------
echo ">> Installing systemd service…"
sed "s#__APPDIR__#$APP_DIR#g" "$APP_DIR/systemd/netauditor.service" \
  > /etc/systemd/system/netauditor.service
systemctl daemon-reload
systemctl enable netauditor.service
systemctl restart netauditor.service

# --- kiosk autostart (labwc) ------------------------------------------------
echo ">> Setting up kiosk autostart for $RUN_USER…"
AUTOSTART="$USER_HOME/.config/labwc/autostart"
mkdir -p "$(dirname "$AUTOSTART")"
touch "$AUTOSTART"
LINE="( sleep 3; DISPLAY=:0 $APP_DIR/kiosk/netauditor-kiosk.sh >/tmp/netauditor-kiosk.log 2>&1 ) &"
if ! grep -qF "netauditor-kiosk.sh" "$AUTOSTART"; then
  echo "$LINE" >> "$AUTOSTART"
fi
chown -R "$RUN_USER":"$RUN_USER" "$(dirname "$AUTOSTART")"

# --- done -------------------------------------------------------------------
IP="$(hostname -I | awk '{print $1}')"
echo
echo "Done. NetAuditor is running."
echo "  On the device screen: starts in kiosk after reboot."
echo "  From your LAN:        http://$IP:8080"
echo
echo "Reboot to launch the on-screen kiosk:  sudo reboot"
