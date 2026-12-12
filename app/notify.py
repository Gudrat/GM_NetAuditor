"""Outbound notifications for scheduled scans.

Two channels, both opt-in and configured by the user from the Settings
screen: a Telegram bot (the user's own bot token + chat id) or a generic
webhook (the user's own URL). Standard-library only (urllib).

Privacy: alerts describe the user's own network and are sent only to the
destination the user configured. Nothing is sent unless notifications are
enabled and a destination is filled in.
"""

import json
import urllib.request

_TIMEOUT = 15


def _post(url: str, payload: dict) -> bool:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url, data=data, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=_TIMEOUT) as r:
        return 200 <= getattr(r, "status", 200) < 300


def _telegram(token: str, chat: str, text: str) -> bool:
    return _post(
        f"https://api.telegram.org/bot{token}/sendMessage",
        {"chat_id": chat, "text": text, "disable_web_page_preview": True},
    )


def _format(title: str, findings: list[dict]) -> str:
    lines = [title, ""]
    for f in findings[:15]:
        sev = (f.get("severity") or "").upper()
        ip = f.get("ip") or ""
        tail = f" · {ip}" if ip else ""
        lines.append(f"[{sev}] {f.get('title', '')}{tail}")
    if len(findings) > 15:
        lines.append(f"…и ещё {len(findings) - 15}")
    return "\n".join(lines)


def notify(settings: dict, title: str, findings: list[dict]) -> tuple[bool, str | None]:
    """Send one alert via the configured channel. Returns (ok, error)."""
    channel = settings.get("notify_channel") or "telegram"
    text = _format(title, findings)
    try:
        if channel == "telegram":
            token = (settings.get("notify_telegram_token") or "").strip()
            chat = (settings.get("notify_telegram_chat") or "").strip()
            if not token or not chat:
                return False, "Не заданы токен бота и chat_id Telegram"
            return _telegram(token, chat, text), None
        if channel == "webhook":
            url = (settings.get("notify_webhook_url") or "").strip()
            if not url:
                return False, "Не задан URL вебхука"
            return _post(url, {"title": title, "text": text,
                               "findings": findings[:50]}), None
        return False, "Канал уведомлений не выбран"
    except Exception as e:  # noqa: BLE001 - surface any network error to the UI
        return False, str(e)
