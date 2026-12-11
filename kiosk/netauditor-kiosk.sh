#!/bin/sh
# Show the NetAuditor UI fullscreen on the touchscreen using cog (WPE WebKit).
# cog is light enough for a 512 MB Pi Zero 2 W, unlike Chromium.
# Launched from the labwc autostart, so it inherits the Wayland session env.

URL="http://localhost:8080"
LOG="/tmp/netauditor-kiosk.log"

export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
export WAYLAND_DISPLAY="${WAYLAND_DISPLAY:-wayland-0}"
# Force Mesa software rendering (llvmpipe). The VideoCore EGL path makes cog's
# Wayland platform abort in on_export_wl_egl_image; software GL renders this
# simple UI fine and avoids that crash. Keeps RAM/GPU use predictable too.
export LIBGL_ALWAYS_SOFTWARE=1
export GALLIUM_DRIVER=llvmpipe

# Wait until the backend answers before showing the UI.
i=0
while [ "$i" -lt 30 ]; do
  curl -sf "$URL/api/info" >/dev/null 2>&1 && break
  i=$((i + 1)); sleep 1
done

# Keep the kiosk up: if cog ever exits, relaunch it.
while true; do
  echo "[kiosk] starting cog $(date)" >> "$LOG"
  cog -P wl --webprocess-failure=restart --bg-color="#0b1017ff" "$URL" >> "$LOG" 2>&1
  echo "[kiosk] cog exited, relaunch in 2s $(date)" >> "$LOG"
  sleep 2
done
