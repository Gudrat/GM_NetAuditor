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
echo ">> Installing system packages (nmap, arp-scan, cog, curl)…"
apt-get update
# cog (WPE WebKit) is the kiosk browser — light enough for a 512 MB Pi Zero 2 W.
apt-get install -y nmap arp-scan curl cog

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
LINE="( sleep 3; $APP_DIR/kiosk/netauditor-kiosk.sh ) &"
if ! grep -qF "netauditor-kiosk.sh" "$AUTOSTART"; then
  echo "$LINE" >> "$AUTOSTART"
fi
chown -R "$RUN_USER":"$RUN_USER" "$(dirname "$AUTOSTART")"

# --- labwc fullscreen rule for the cog window -------------------------------
echo ">> Ensuring labwc fullscreens the cog (NetAuditor) window…"
RC="$USER_HOME/.config/labwc/rc.xml"
mkdir -p "$(dirname "$RC")"
if [ ! -f "$RC" ]; then
  cat > "$RC" <<'XML'
<?xml version="1.0"?>
<openbox_config xmlns="http://openbox.org/3.4/rc">
	<windowRules>
		<windowRule identifier="com.igalia.Cog" serverDecoration="no">
			<action name="ToggleFullscreen"/>
		</windowRule>
	</windowRules>
</openbox_config>
XML
elif ! grep -q "com.igalia.Cog" "$RC"; then
  # Insert the rule just before the closing tag, preserving existing config.
  sed -i 's#</openbox_config>#\t<windowRules>\n\t\t<windowRule identifier="com.igalia.Cog" serverDecoration="no">\n\t\t\t<action name="ToggleFullscreen"/>\n\t\t</windowRule>\n\t</windowRules>\n</openbox_config>#' "$RC"
fi
# Deliver real touch events to the browser (not emulated mouse) so finger
# scrolling works in the UI.
if grep -q 'mouseEmulation="yes"' "$RC"; then
  sed -i 's/mouseEmulation="yes"/mouseEmulation="no"/' "$RC"
fi
chown -R "$RUN_USER":"$RUN_USER" "$(dirname "$RC")"

# --- done -------------------------------------------------------------------
IP="$(hostname -I | awk '{print $1}')"
echo
echo "Done. NetAuditor is running."
echo "  On the device screen: starts in kiosk after reboot."
echo "  From your LAN:        http://$IP:8080"
echo
echo "Reboot to launch the on-screen kiosk:  sudo reboot"
