#!/bin/sh
# Open the NetAuditor UI fullscreen on the touchscreen (Chromium kiosk).
# Launched from the labwc autostart (see labwc-autostart.example).

URL="http://localhost:8080"

# Pick whichever Chromium binary this OS ships.
BIN=""
for c in chromium chromium-browser; do
  if command -v "$c" >/dev/null 2>&1; then BIN="$c"; break; fi
done
[ -z "$BIN" ] && { echo "chromium not found" >&2; exit 1; }

# Wait until the backend answers before showing the UI.
i=0
while [ "$i" -lt 30 ]; do
  if curl -sf "$URL/api/info" >/dev/null 2>&1; then break; fi
  i=$((i + 1)); sleep 1
done

exec "$BIN" \
  --kiosk --app="$URL" \
  --noerrdialogs --disable-infobars --incognito \
  --disable-session-crashed-bubble \
  --disable-pinch --overscroll-history-navigation=0 \
  --check-for-update-interval=31536000
