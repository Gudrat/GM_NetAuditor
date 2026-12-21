# Автор: Гудрат Мехдиев
# Версия проекта: см. app/__init__.py
"""Исходящие уведомления о запланированных сканированиях.

Два канала, оба включаются по желанию и настраиваются пользователем на экране
«Настройки»: Telegram-бот (собственные токен и chat id пользователя) или
обобщённый вебхук (собственный URL). Только стандартная библиотека (urllib).

Приватность: уведомления описывают собственную сеть пользователя и уходят только
на заданный им адрес. Ничего не отправляется, пока уведомления не включены и не
заполнен адрес назначения.
"""

import json
import urllib.request

from .i18n import tr

_TIMEOUT = 15


def _post(url: str, payload: dict) -> bool:
    """Отправить POST с JSON-телом на URL; True при ответе со статусом 2xx."""
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url, data=data, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=_TIMEOUT) as r:
        return 200 <= getattr(r, "status", 200) < 300


def _telegram(token: str, chat: str, text: str) -> bool:
    """Отправить текст сообщения через Telegram Bot API (метод sendMessage)."""
    return _post(
        f"https://api.telegram.org/bot{token}/sendMessage",
        {"chat_id": chat, "text": text, "disable_web_page_preview": True},
    )


def _format(title: str, findings: list[dict]) -> str:
    """Собрать текст уведомления: заголовок и строки по первым 15 находкам."""
    lines = [title, ""]
    for f in findings[:15]:
        sev = (f.get("severity") or "").upper()
        ip = f.get("ip") or ""
        tail = f" · {ip}" if ip else ""
        lines.append(f"[{sev}] {f.get('title', '')}{tail}")
    if len(findings) > 15:                  # остальные находки сворачиваем в одну строку
        lines.append(tr(f"…и ещё {len(findings) - 15}", f"…and {len(findings) - 15} more"))
    return "\n".join(lines)


def notify(settings: dict, title: str, findings: list[dict]) -> tuple[bool, str | None]:
    """Отправить одно уведомление выбранным каналом. Возвращает (успех, ошибка)."""
    channel = settings.get("notify_channel") or "telegram"
    text = _format(title, findings)
    try:
        if channel == "telegram":
            token = (settings.get("notify_telegram_token") or "").strip()
            chat = (settings.get("notify_telegram_chat") or "").strip()
            if not token or not chat:       # канал Telegram не настроен до конца
                return False, tr("Не заданы токен бота и chat_id Telegram",
                                 "Telegram bot token and chat_id not set")
            return _telegram(token, chat, text), None
        if channel == "webhook":
            url = (settings.get("notify_webhook_url") or "").strip()
            if not url:                     # вебхук не настроен
                return False, tr("Не задан URL вебхука", "Webhook URL not set")
            return _post(url, {"title": title, "text": text,
                               "findings": findings[:50]}), None
        return False, tr("Канал уведомлений не выбран", "No notification channel selected")
    except Exception as e:  # noqa: BLE001 - любую сетевую ошибку показываем в интерфейсе
        return False, str(e)
