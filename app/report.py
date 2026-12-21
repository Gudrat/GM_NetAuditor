# Автор: Гудрат Мехдиев
# Версия проекта: см. app/__init__.py
"""Самодостаточный HTML-отчёт о безопасности, пригодный для печати.

Строится из текущего состояния БД (оценка, находки, устройства) со встроенным
CSS, поэтому открывается и печатается где угодно — без внешних ресурсов.
Отдаётся по GET /api/report; пользователь может посмотреть его, распечатать или
сохранить в PDF.
"""

import html
import json
import time

from . import __version__, db, netinfo
from .i18n import get_lang, tr

# метки важности: (ru, en, цвет)
_SEV = {
    "high": ("Критично", "Critical", "#dc2626"),
    "medium": ("Важно", "Important", "#ea580c"),
    "low": ("Низкое", "Low", "#0284c7"),
    "info": ("Инфо", "Info", "#475569"),
}
_CATS = ["Уязвимость", "Пароль", "Опасный сервис", "IoT", "SNMP", "Роутер", "Wi-Fi",
         "Deauth", "MITM", "Устройство", "Принтеры", "DNS", "UDP", "Изменение"]
# перевод названий категорий (ключ БД → английское название)
_CAT_EN = {
    "Уязвимость": "Vulnerability", "Пароль": "Password", "Опасный сервис": "Risky service",
    "IoT": "IoT", "SNMP": "SNMP", "Роутер": "Router", "Wi-Fi": "Wi-Fi", "Deauth": "Deauth",
    "MITM": "MITM", "Устройство": "Device", "Принтеры": "Printers", "DNS": "DNS",
    "UDP": "UDP", "Изменение": "Change", "Камеры": "Cameras", "Папки": "Shares",
    "Экспозиция": "Exposure", "WPS": "WPS", "Прочее": "Other",
}
_GRADE_EN = {"Отлично": "Excellent", "Хорошо": "Good", "Средне": "Fair",
             "Слабо": "Weak", "Критично": "Critical"}


def _esc(s) -> str:
    """Экранировать значение для безопасной вставки в HTML (защита от XSS)."""
    return html.escape(str(s or ""))


def _grade_color(score: int) -> str:
    """Цвет для числовой оценки: зелёный/оранжевый/красный по порогам."""
    if score >= 75:
        return "#16a34a"
    if score >= 50:
        return "#ea580c"
    return "#dc2626"


def _usb_script() -> str:
    """USB-скрипт отчёта со строками на языке интерфейса."""
    s = {
        "ready": tr("USB готова: ", "USB ready: "),
        "detected": tr("USB-флешка обнаружена", "USB drive detected"),
        "none": tr("USB-флешка не вставлена", "No USB drive inserted"),
        "saving": tr("Сохраняю на флешку…", "Saving to USB…"),
        "saved": tr("Сохранено на флешку: ", "Saved to USB: "),
        "err": tr("Ошибка: ", "Error: "),
        "failed": tr("не удалось сохранить", "failed to save"),
        "neterr": tr("Ошибка сети при сохранении", "Network error while saving"),
    }
    return """<script>
(function(){
  var b=document.getElementById('usbSaveBtn'), h=document.getElementById('usbHint');
  var S=%s;
  function poll(){
    fetch('/api/usb').then(function(r){return r.json();}).then(function(u){
      var present = !!(u && u.present);
      b.disabled = !present;
      if(present){
        h.textContent = u.mount ? (S.ready+u.mount) : S.detected;
        h.className='usb-hint ok';
      } else {
        h.textContent=S.none;
        h.className='usb-hint';
      }
    }).catch(function(){});
  }
  b.addEventListener('click', function(){
    if(b.disabled) return;
    b.disabled=true; h.textContent=S.saving; h.className='usb-hint';
    fetch('/api/report/save', {method:'POST'}).then(function(r){return r.json();}).then(function(res){
      if(res && res.ok){ h.textContent=S.saved+res.file; h.className='usb-hint ok'; }
      else { h.textContent=S.err+((res && res.error) || S.failed); h.className='usb-hint err'; }
      setTimeout(poll, 1500);
    }).catch(function(){ h.textContent=S.neterr; h.className='usb-hint err'; setTimeout(poll, 1500); });
  });
  poll(); setInterval(poll, 4000);
})();
</script>""" % json.dumps(s)


def build_html(local: bool = False) -> str:
    """Собрать полный HTML-отчёт из текущих данных БД. local=True — вид на самом
    приборе (кнопка сохранения на USB), иначе — кнопка печати/PDF для браузера в сети."""
    sc = db.security_score()
    score, grade, counts = sc["score"], sc["grade"], sc["counts"]
    findings = db.list_findings()
    hosts = db.list_hosts()
    ip = netinfo.get_lan_ip()
    now = time.strftime("%d.%m.%Y %H:%M")

    # группируем находки по категориям в привычном порядке
    groups = {}
    for f in findings:
        groups.setdefault(f.get("category") or "Прочее", []).append(f)
    ordered = [c for c in _CATS if c in groups] + \
              [c for c in groups if c not in _CATS]

    chips = "".join(
        f'<span class="chip" style="background:{_SEV[s][2]}">'
        f'{tr(_SEV[s][0], _SEV[s][1])}: {counts.get(s, 0)}</span>'
        for s in ("high", "medium", "low", "info"))

    blocks = []
    for cat in ordered:
        items = groups[cat]
        rows = []
        for f in items:
            sv = _SEV.get(f.get("severity"))
            label = tr(sv[0], sv[1]) if sv else "—"
            color = sv[2] if sv else "#475569"
            where = f' · {_esc(f.get("ip"))}' if f.get("ip") else ""
            rec = f.get("recommendation")
            rows.append(
                f'<div class="f"><div class="f-h">'
                f'<span class="sev" style="background:{color}">{label}</span>'
                f'<b>{_esc(f.get("title"))}</b><span class="where">{where}</span>'
                f'</div><div class="f-d">{_esc(f.get("detail"))}</div>'
                + (f'<div class="f-r"><u>{tr("Рекомендация:", "Recommendation:")}</u> {_esc(rec)}</div>'
                   if rec else "")       # блок рекомендации — только если она есть
                + "</div>")
        blocks.append(
            f'<h2>{_esc(tr(cat, _CAT_EN.get(cat, cat)))} <span class="cnt">{len(items)}</span></h2>'
            + "".join(rows))
    findings_html = "".join(blocks) or f"<p class='ok'>{tr('Находок нет.', 'No findings.')}</p>"

    host_rows = []
    for h in sorted(hosts, key=lambda x: db._ip_sort_key(x["ip"])):
        if not h.get("online"):           # офлайн-хосты в отчёт не включаем
            continue
        name = h.get("name") or h.get("hostname") or ""
        host_rows.append(
            f"<tr><td>{_esc(h['ip'])}</td><td>{_esc(h.get('mac'))}</td>"
            f"<td>{_esc(h.get('vendor'))}</td><td>{_esc(name)}</td></tr>")
    hosts_html = ("".join(host_rows)
                  or f"<tr><td colspan=4>{tr('Устройства не обнаружены', 'No devices found')}</td></tr>")

    # Панель инструментов зависит от того, где смотрят отчёт: на приборе (киоск)
    # печать не работает, поэтому предлагаем «Сохранить на флешку»; из браузера в
    # сети USB нет, поэтому предлагаем «Печать / Сохранить в PDF». Кнопки «назад»
    # нет — навигацией занимается нижнее меню приложения.
    if local:
        bar = ('<div class="bar">'
               f'<button id="usbSaveBtn" disabled>{tr("Сохранить на флешку", "Save to USB")}</button>'
               f'<span id="usbHint" class="usb-hint">{tr("USB-флешка не вставлена", "No USB drive inserted")}</span>'
               '</div>')
        usb_script = _usb_script()
    else:
        bar = ('<div class="bar">'
               f'<button onclick="window.print()">{tr("Печать / Сохранить в PDF", "Print / Save as PDF")}</button>'
               '</div>')
        usb_script = ""

    lang = get_lang()
    grade_t = tr(grade, _GRADE_EN.get(grade, grade))
    title_t = tr("отчёт", "report")
    return f"""<!DOCTYPE html>
<html lang="{lang}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>GM NetAuditor — {title_t} {now}</title>
<style>
  * {{ box-sizing: border-box; }}
  body {{ font-family: -apple-system, Segoe UI, Roboto, Arial, sans-serif;
         color: #0f172a; margin: 0; padding: 28px; background: #fff; }}
  header {{ display: flex; justify-content: space-between; align-items: flex-start;
           border-bottom: 2px solid #e2e8f0; padding-bottom: 16px; }}
  h1 {{ margin: 0; font-size: 22px; }}
  .sub {{ color: #64748b; font-size: 13px; margin-top: 4px; }}
  .score {{ text-align: center; min-width: 140px; }}
  .score .n {{ font-size: 46px; font-weight: 800; line-height: 1;
              color: {_grade_color(score)}; }}
  .score .g {{ font-weight: 700; color: {_grade_color(score)}; }}
  .chips {{ margin: 16px 0; }}
  .chip {{ color: #fff; border-radius: 999px; padding: 4px 11px; font-size: 12px;
          font-weight: 700; margin-right: 6px; display: inline-block; }}
  h2 {{ font-size: 16px; margin: 22px 0 8px; border-left: 4px solid #6366f1;
        padding-left: 9px; }}
  .cnt {{ color: #94a3b8; font-weight: 600; font-size: 13px; }}
  .f {{ border: 1px solid #e2e8f0; border-radius: 8px; padding: 10px 12px;
        margin-bottom: 8px; }}
  .f-h {{ display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }}
  .sev {{ color: #fff; border-radius: 5px; padding: 1px 8px; font-size: 11px;
         font-weight: 700; }}
  .where {{ color: #94a3b8; font-size: 12px; }}
  .f-d {{ color: #334155; font-size: 13px; margin-top: 5px; }}
  .f-r {{ color: #475569; font-size: 13px; margin-top: 5px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ text-align: left; padding: 6px 8px; border-bottom: 1px solid #eef2f7; }}
  th {{ color: #64748b; }}
  .ok {{ color: #16a34a; }}
  footer {{ margin-top: 26px; color: #94a3b8; font-size: 12px;
           border-top: 1px solid #e2e8f0; padding-top: 10px; }}
  .bar {{ display: flex; gap: 10px; margin-bottom: 18px; }}
  .bar a, .bar button {{ font: inherit; font-size: 15px; font-weight: 600;
    cursor: pointer; border-radius: 10px; padding: 10px 18px; text-decoration: none;
    border: 1px solid #cbd5e1; background: #f1f5f9; color: #0f172a; }}
  .bar a.primary {{ background: #6366f1; border-color: #6366f1; color: #fff; }}
  .bar button:disabled {{ opacity: .5; cursor: default; }}
  .usb-hint {{ align-self: center; font-size: 13px; color: #64748b; }}
  .usb-hint.ok {{ color: #16a34a; }}
  .usb-hint.err {{ color: #dc2626; }}
  @media print {{ body {{ padding: 0; }} .f {{ break-inside: avoid; }}
    .bar {{ display: none; }} }}
</style></head><body>
{bar}
<header>
  <div><h1>GM NetAuditor — {tr("отчёт о безопасности сети", "network security report")}</h1>
    <div class="sub">{tr("Сеть", "Network")} {_esc(netinfo.guess_subnet(ip))} · {tr("прибор", "device")} {_esc(ip)}
      · {now}</div></div>
  <div class="score"><div class="n">{score}</div>
    <div class="g">{_esc(grade_t)}</div>
    <div class="sub">{tr("из 100", "out of 100")}</div></div>
</header>
<div class="chips">{chips}</div>
<h2 style="border:none;padding:0;margin-top:18px">{tr("Находки", "Findings")}</h2>
{findings_html}
<h2>{tr("Устройства в сети", "Devices on the network")}</h2>
<table><thead><tr><th>IP</th><th>MAC</th><th>{tr("Производитель", "Vendor")}</th>
<th>{tr("Имя", "Name")}</th></tr></thead><tbody>{hosts_html}</tbody></table>
<footer>{tr("Сформировано", "Generated by")} GM NetAuditor v{_esc(__version__)} · {now}.
{tr("Отчёт отражает состояние на момент последнего сканирования каждого модуля.",
    "The report reflects the state as of each module's last scan.")}</footer>
{usb_script}
</body></html>"""
