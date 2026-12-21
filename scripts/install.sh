#!/usr/bin/env bash
# Автор: Гудрат Мехдиев
# Версия проекта: см. app/__init__.py
# Установщик NetAuditor для чистой Raspberry Pi OS (Wayland/labwc).
# Запуск из каталога проекта:   sudo bash scripts/install.sh
set -euo pipefail

# --- определяем пути и пользователя рабочего стола -------------------------
APP_DIR="$(cd "$(dirname "$0")/.." && pwd)"
RUN_USER="${SUDO_USER:-$(id -un)}"
USER_HOME="$(getent passwd "$RUN_USER" | cut -d: -f6)"
echo "App dir:   $APP_DIR"
echo "Desktop user: $RUN_USER ($USER_HOME)"

if [ "$(id -u)" -ne 0 ]; then
  echo "Please run with sudo: sudo bash scripts/install.sh" >&2
  exit 1
fi

# --- системные пакеты -------------------------------------------------------
echo ">> Installing system packages (nmap, arp-scan, cog, curl)…"
apt-get update
# cog (WPE WebKit) — киоск-браузер, достаточно лёгкий для 512 МБ Pi Zero 2 W.
apt-get install -y nmap arp-scan curl cog

# --- каталог данных ---------------------------------------------------------
mkdir -p "$APP_DIR/data"
chown -R "$RUN_USER":"$RUN_USER" "$APP_DIR/data"
chmod +x "$APP_DIR/kiosk/netauditor-kiosk.sh"

# --- сервис systemd ---------------------------------------------------------
echo ">> Installing systemd service…"
sed "s#__APPDIR__#$APP_DIR#g" "$APP_DIR/systemd/netauditor.service" \
  > /etc/systemd/system/netauditor.service
systemctl daemon-reload
systemctl enable netauditor.service
systemctl restart netauditor.service

# --- шина I2C для датчика заряда MAX17043 (GPIO2/3) -------------------------
# На чистой Raspberry Pi OS строка закомментирована, поэтому /dev/i2c-1 не
# появляется и датчик не читается. Включаем безусловно; применится после ребута.
echo ">> Enabling I2C (battery gauge MAX17043 on GPIO2/3)…"
CFG=/boot/firmware/config.txt; [ -f "$CFG" ] || CFG=/boot/config.txt
if [ -f "$CFG" ]; then
  [ -f "$CFG.netauditor.bak" ] || cp -a "$CFG" "$CFG.netauditor.bak"
  if grep -q '^#dtparam=i2c_arm=on' "$CFG"; then
    sed -i 's/^#dtparam=i2c_arm=on/dtparam=i2c_arm=on/' "$CFG"
  elif ! grep -q '^dtparam=i2c_arm=on' "$CFG"; then
    echo 'dtparam=i2c_arm=on' >> "$CFG"
  fi
fi

# --- загрузочный сплэш Plymouth ---------------------------------------------
# Брендированный экран вместо чёрного фона на время загрузки (~25-30 с).
echo ">> Installing boot splash (Plymouth)…"
if command -v plymouth-set-default-theme >/dev/null 2>&1; then
  rm -rf /usr/share/plymouth/themes/netauditor
  cp -r "$APP_DIR/plymouth/themes/netauditor" /usr/share/plymouth/themes/netauditor
  cp "$APP_DIR/docs/header.png" /usr/share/plymouth/themes/netauditor/logo.png
  chown -R root:root /usr/share/plymouth/themes/netauditor
  plymouth-set-default-theme -R netauditor || true   # -R пересобирает initramfs
else
  echo "   plymouth не установлен — сплэш пропущен."
fi

# --- автозапуск киоска (labwc) ----------------------------------------------
echo ">> Setting up kiosk autostart for $RUN_USER…"
AUTOSTART="$USER_HOME/.config/labwc/autostart"
mkdir -p "$(dirname "$AUTOSTART")"
touch "$AUTOSTART"
LINE="( sleep 3; $APP_DIR/kiosk/netauditor-kiosk.sh ) &"
if ! grep -qF "netauditor-kiosk.sh" "$AUTOSTART"; then
  echo "$LINE" >> "$AUTOSTART"
fi
chown -R "$RUN_USER":"$RUN_USER" "$(dirname "$AUTOSTART")"

# --- правило labwc: окно cog на весь экран ----------------------------------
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
  # Вставляем правило прямо перед закрывающим тегом, сохраняя имеющуюся конфигурацию.
  sed -i 's#</openbox_config>#\t<windowRules>\n\t\t<windowRule identifier="com.igalia.Cog" serverDecoration="no">\n\t\t\t<action name="ToggleFullscreen"/>\n\t\t</windowRule>\n\t</windowRules>\n</openbox_config>#' "$RC"
fi
# Доставляем в браузер настоящие события касания (а не эмуляцию мыши), чтобы
# прокрутка пальцем работала в интерфейсе.
if grep -q 'mouseEmulation="yes"' "$RC"; then
  sed -i 's/mouseEmulation="yes"/mouseEmulation="no"/' "$RC"
fi
chown -R "$RUN_USER":"$RUN_USER" "$(dirname "$RC")"

# --- усиление SSH: убираем устаревшие SHA-1 / 64-битные MAC-алгоритмы --------
# Штатный sshd всё ещё предлагает MAC hmac-sha1* и umac-64*, которые аудиты
# безопасности помечают как устаревшие. Оставляем только сильные AEAD/ETM MAC.
# Шифры, обмен ключами и ключи хоста на текущей Raspberry Pi OS уже современные,
# поэтому править нужно только MAC.
echo ">> Hardening sshd (removing SHA-1 MACs)…"
cat > /etc/ssh/sshd_config.d/99-hardening.conf <<'EOF'
# NetAuditor: убираем устаревшие SHA-1 и 64-битные MAC; оставляем сильные AEAD/ETM MAC.
MACs hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,umac-128-etm@openssh.com,hmac-sha2-256,hmac-sha2-512,umac-128@openssh.com
EOF
if sshd -t 2>/dev/null; then
  # reload (а не restart), чтобы не оборвать активную SSH-сессию
  systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || true
else
  echo "   sshd config check failed — reverting SSH hardening" >&2
  rm -f /etc/ssh/sshd_config.d/99-hardening.conf
fi

# --- урезаем фоновые сервисы ради скорости/ОЗУ (512 МБ Pi) ------------------
# Этот прибор узкоспециализированный, поэтому большая часть штатного фонового
# стека Raspberry Pi OS — лишний груз. Его отключение ускоряет загрузку и
# освобождает ОЗУ/подкачку. Всё обратимо (systemctl enable …). Задайте SKIP_TRIM=1,
# чтобы пропустить.
if [ "${SKIP_TRIM:-0}" != "1" ]; then
  echo ">> Trimming unneeded services/timers (set SKIP_TRIM=1 to skip)…"
  # сервисы, которые этот прибор не использует
  systemctl disable --now cups.service cups.socket cups.path 2>/dev/null || true
  systemctl disable --now rpcbind.service rpcbind.socket 2>/dev/null || true
  systemctl disable --now nfs-blkmap.service 2>/dev/null || true
  systemctl disable --now bluetooth.service 2>/dev/null || true
  systemctl disable --now wayvnc-control.service 2>/dev/null || true
  systemctl disable --now avahi-daemon.service avahi-daemon.socket 2>/dev/null || true
  # не блокируем загрузку ожиданием сети; убираем фоновую работу apt/man-db
  systemctl disable NetworkManager-wait-online.service 2>/dev/null || true
  systemctl disable --now apt-daily.timer apt-daily-upgrade.timer man-db.timer 2>/dev/null || true
  # cloud-init бессмыслен на отдельно стоящем приборе
  touch /etc/cloud/cloud-init.disabled 2>/dev/null || true
  systemctl disable cloud-init-main.service cloud-init-local.service \
    cloud-init-network.service cloud-config.service cloud-final.service 2>/dev/null || true
  # убираем панель рабочего стола / файловый менеджер из сессии labwc (kanshi оставляем)
  SYS_AU="/etc/xdg/labwc/autostart"
  if [ -f "$SYS_AU" ] && grep -qE 'wf-panel-pi|pcmanfm' "$SYS_AU"; then
    [ -f "$SYS_AU.netauditor.bak" ] || cp "$SYS_AU" "$SYS_AU.netauditor.bak"
    grep -vE 'wf-panel-pi|pcmanfm' "$SYS_AU" > "$SYS_AU.tmp" && mv "$SYS_AU.tmp" "$SYS_AU"
  fi

  # --- тише в логе загрузки: ни камеры, ни звука на этом приборе -------------
  # Не даём грузиться модулям ядра камеры и встроенного звука (здесь они лишь
  # печатают предупреждения "staging directory"). Дисплей (vc4-kms-v3d/DRM) и
  # сенсорная панель (ads7846) НЕ затрагиваются. Одни параметры config.txt их не
  # выгружают (их тянет стек VideoCore), поэтому заносим модули в чёрный список.
  echo ">> Disabling camera/audio modules and PipeWire (no camera/speakers)…"
  CFG=/boot/firmware/config.txt; [ -f "$CFG" ] || CFG=/boot/config.txt
  if [ -f "$CFG" ]; then
    [ -f "$CFG.netauditor.bak" ] || cp -a "$CFG" "$CFG.netauditor.bak"
    sed -i 's/^camera_auto_detect=1/camera_auto_detect=0/; s/^dtparam=audio=on/dtparam=audio=off/' "$CFG"
  fi
  cat > /etc/modprobe.d/netauditor-disable.conf <<'EOF'
# Прибор NetAuditor: камеры нет, звук не используется — держим эти модули вне ядра.
# Убирает предупреждения "module is from the staging directory" при загрузке.
# Дисплей (vc4-kms-v3d) и сенсор (ads7846) ни от одного из них не зависят.
blacklist bcm2835_v4l2
blacklist bcm2835_isp
blacklist bcm2835_codec
blacklist snd_bcm2835
EOF
  # Звуковое userspace: интерфейс не издаёт звуков (зуммер управляется через GPIO),
  # поэтому маскируем стек PipeWire — иначе он просто сыплет ошибками RTKit/BlueZ/UPower.
  systemctl --global mask pipewire.service pipewire-pulse.service \
    wireplumber.service pipewire.socket pipewire-pulse.socket 2>/dev/null || true
  # конфиг netplan не должен быть доступен на чтение всем (убирает предупреждение при загрузке).
  [ -f /lib/netplan/00-network-manager-all.yaml ] && \
    chmod 600 /lib/netplan/00-network-manager-all.yaml 2>/dev/null || true
fi

# --- готово -----------------------------------------------------------------
IP="$(hostname -I | awk '{print $1}')"
echo
echo "Done. NetAuditor is running."
echo "  On the device screen: starts in kiosk after reboot."
echo "  From your LAN:        http://$IP:8080"
echo "  System trimmed for speed/RAM (re-run with SKIP_TRIM=1 to keep it stock)."
echo
if [ "${SKIP_REBOOT:-0}" = "1" ]; then
  echo "Reboot to apply I2C/splash and launch the on-screen kiosk:  sudo reboot"
else
  echo "Rebooting in 5 s to apply everything and launch the kiosk… (SKIP_REBOOT=1 to stay up)"
  sleep 5
  reboot
fi
