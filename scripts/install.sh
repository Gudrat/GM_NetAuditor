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

# --- SSH hardening: drop legacy SHA-1 / 64-bit MAC algorithms ---------------
# Stock sshd still offers hmac-sha1* and umac-64* MACs, which security audits
# flag as outdated. Keep only strong AEAD/ETM MACs. Ciphers, key exchange and
# host keys are already modern on current Raspberry Pi OS, so only MACs need it.
echo ">> Hardening sshd (removing SHA-1 MACs)…"
cat > /etc/ssh/sshd_config.d/99-hardening.conf <<'EOF'
# NetAuditor: drop legacy SHA-1 and 64-bit MACs; keep strong AEAD/ETM MACs.
MACs hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,umac-128-etm@openssh.com,hmac-sha2-256,hmac-sha2-512,umac-128@openssh.com
EOF
if sshd -t 2>/dev/null; then
  # reload (not restart) so an in-progress SSH session isn't dropped
  systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true
else
  echo "   sshd config check failed — reverting SSH hardening" >&2
  rm -f /etc/ssh/sshd_config.d/99-hardening.conf
fi

# --- trim background services for speed/RAM (512 MB Pi) ---------------------
# This device is a single-purpose appliance, so a lot of the stock Raspberry
# Pi OS background stack is dead weight. Disabling it speeds boot and frees
# RAM/swap. All reversible (systemctl enable …). Set SKIP_TRIM=1 to skip.
if [ "${SKIP_TRIM:-0}" != "1" ]; then
  echo ">> Trimming unneeded services/timers (set SKIP_TRIM=1 to skip)…"
  # services this appliance does not use
  systemctl disable --now cups.service cups.socket cups.path 2>/dev/null || true
  systemctl disable --now rpcbind.service rpcbind.socket 2>/dev/null || true
  systemctl disable --now nfs-blkmap.service 2>/dev/null || true
  systemctl disable --now bluetooth.service 2>/dev/null || true
  systemctl disable --now wayvnc-control.service 2>/dev/null || true
  systemctl disable --now avahi-daemon.service avahi-daemon.socket 2>/dev/null || true
  # don't block boot waiting for the network; drop background apt/man-db work
  systemctl disable NetworkManager-wait-online.service 2>/dev/null || true
  systemctl disable --now apt-daily.timer apt-daily-upgrade.timer man-db.timer 2>/dev/null || true
  # cloud-init is pointless on a standalone appliance
  touch /etc/cloud/cloud-init.disabled 2>/dev/null || true
  systemctl disable cloud-init-main.service cloud-init-local.service \
    cloud-init-network.service cloud-config.service cloud-final.service 2>/dev/null || true
  # drop the desktop panel / file manager from the labwc session (keep kanshi)
  SYS_AU="/etc/xdg/labwc/autostart"
  if [ -f "$SYS_AU" ] && grep -qE 'wf-panel-pi|pcmanfm' "$SYS_AU"; then
    [ -f "$SYS_AU.netauditor.bak" ] || cp "$SYS_AU" "$SYS_AU.netauditor.bak"
    grep -vE 'wf-panel-pi|pcmanfm' "$SYS_AU" > "$SYS_AU.tmp" && mv "$SYS_AU.tmp" "$SYS_AU"
  fi

  # --- quiet the boot log: no camera, no audio on this appliance -------------
  # Stop the camera + onboard-audio kernel modules loading (they only print
  # "staging directory" warnings here). The display (vc4-kms-v3d/DRM) and the
  # touch panel (ads7846) are NOT affected. config.txt knobs alone don't unload
  # them (the VideoCore stack pulls them in), so blacklist the modules too.
  echo ">> Disabling camera/audio modules and PipeWire (no camera/speakers)…"
  CFG=/boot/firmware/config.txt; [ -f "$CFG" ] || CFG=/boot/config.txt
  if [ -f "$CFG" ]; then
    [ -f "$CFG.netauditor.bak" ] || cp -a "$CFG" "$CFG.netauditor.bak"
    sed -i 's/^camera_auto_detect=1/camera_auto_detect=0/; s/^dtparam=audio=on/dtparam=audio=off/' "$CFG"
  fi
  cat > /etc/modprobe.d/netauditor-disable.conf <<'EOF'
# NetAuditor appliance: no camera, audio unused — keep these out of the kernel.
# Removes "module is from the staging directory" warnings at boot. The display
# (vc4-kms-v3d) and touch (ads7846) do not depend on any of these.
blacklist bcm2835_v4l2
blacklist bcm2835_isp
blacklist bcm2835_codec
blacklist snd_bcm2835
EOF
  # Audio userspace: the UI makes no sound (the buzzer is driven over GPIO), so
  # mask the PipeWire stack — otherwise it just logs RTKit/BlueZ/UPower errors.
  systemctl --global mask pipewire.service pipewire-pulse.service \
    wireplumber.service pipewire.socket pipewire-pulse.socket 2>/dev/null || true
  # netplan config shouldn't be world-readable (quiets a boot-time warning).
  [ -f /lib/netplan/00-network-manager-all.yaml ] && \
    chmod 600 /lib/netplan/00-network-manager-all.yaml 2>/dev/null || true
fi

# --- done -------------------------------------------------------------------
IP="$(hostname -I | awk '{print $1}')"
echo
echo "Done. NetAuditor is running."
echo "  On the device screen: starts in kiosk after reboot."
echo "  From your LAN:        http://$IP:8080"
echo "  System trimmed for speed/RAM (re-run with SKIP_TRIM=1 to keep it stock)."
echo
echo "Reboot to launch the on-screen kiosk:  sudo reboot"
