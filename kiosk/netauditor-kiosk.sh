#!/bin/sh
# Автор: Гудрат Мехдиев
# Версия проекта: см. app/__init__.py
# Показывает интерфейс NetAuditor на весь экран сенсорного дисплея через cog (WPE WebKit).
# cog достаточно лёгкий для 512 МБ Pi Zero 2 W, в отличие от Chromium.
# Запускается из автостарта labwc, поэтому наследует окружение сессии Wayland.

URL="http://localhost:8080"
LOG="/tmp/netauditor-kiosk.log"

export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
export WAYLAND_DISPLAY="${WAYLAND_DISPLAY:-wayland-0}"
# Принудительно включаем программный рендеринг Mesa (llvmpipe). Путь VideoCore EGL
# заставляет платформу Wayland в cog падать в on_export_wl_egl_image; программный GL
# отлично рисует этот простой интерфейс и обходит тот сбой. Заодно держит
# предсказуемым расход ОЗУ/GPU.
export LIBGL_ALWAYS_SOFTWARE=1
export GALLIUM_DRIVER=llvmpipe

# Брендированная заставка на фоне, пока поднимается cog и бэкенд — чтобы вместо
# чёрного экрана пользователь видел логотип и понимал, что система грузится.
# swaybg остаётся слоем под cog; при перезапуске cog чёрный экран тоже не мелькает.
LOGO="/usr/share/plymouth/themes/netauditor/logo.png"
if command -v swaybg >/dev/null 2>&1 && [ -f "$LOGO" ]; then
  swaybg -c 0b1017 -i "$LOGO" -m center >/dev/null 2>&1 &
fi

# Ждём, пока бэкенд ответит, прежде чем показать интерфейс.
i=0
while [ "$i" -lt 30 ]; do
  curl -sf "$URL/api/info" >/dev/null 2>&1 && break
  i=$((i + 1)); sleep 1
done

# Держим киоск запущенным: если cog когда-нибудь завершится — перезапускаем его.
while true; do
  echo "[kiosk] starting cog $(date)" >> "$LOG"
  cog -P wl --webprocess-failure=restart --bg-color="#0b1017ff" "$URL" >> "$LOG" 2>&1
  echo "[kiosk] cog exited, relaunch in 2s $(date)" >> "$LOG"
  sleep 2
done
