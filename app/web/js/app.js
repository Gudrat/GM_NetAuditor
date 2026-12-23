// Автор: Гудрат Мехдиев
// Версия проекта: см. app/__init__.py
"use strict";

/* ---------- встроенные иконки (в стиле feather) ---------- */
const I = {
  shield: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="M9 12h6"/><path d="M12 9v6"/></svg>',
  shieldhouse: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="M9 12.6 12 10l3 2.6"/><path d="M9.8 12.1V15.3h4.4V12.1"/></svg>',
  trash: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 6h18M8 6V4h8v2M19 6l-1 14H6L5 6M10 11v6M14 11v6"/></svg>',
  radar: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M19.07 4.93A10 10 0 0 0 6.99 3.34"/><path d="M4 6h.01"/><path d="M2.29 9.62a10 10 0 1 0 19.02-1.27"/><path d="M16.24 7.76a6 6 0 1 0-8.01 8.91"/><path d="M12 18h.01"/><path d="M17.99 11.66a6 6 0 0 1-2.22 5.01"/><circle cx="12" cy="12" r="2"/><path d="m13.41 10.59 5.66-5.66"/></svg>',
  devices: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M5 4a2 2 0 0 1 2-2h12a2 2 0 0 1 2 2v16a2 2 0 0 1-2 2h-4.4"/><path d="M7 18h.01"/><rect x="3" y="8" width="8" height="14" rx="2"/></svg>',
  ports: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M10 8v1"/><path d="M14 8v1"/><path d="M18 8v1"/><path d="M19 17a2 2 0 0 0-1.765 1.059l-.47.882A2 2 0 0 1 15 20H9a2 2 0 0 1-1.765-1.059l-.47-.882A2 2 0 0 0 5 17H4a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2z"/><path d="M6 8v1"/></svg>',
  bug: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 20v-9"/><path d="M14 7a4 4 0 0 1 4 4v3a6 6 0 0 1-12 0v-3a4 4 0 0 1 4-4z"/><path d="M14.12 3.88 16 2"/><path d="M21 21a4 4 0 0 0-3.81-4"/><path d="M21 5a4 4 0 0 1-3.55 3.97"/><path d="M22 13h-4"/><path d="M3 21a4 4 0 0 1 3.81-4"/><path d="M3 5a4 4 0 0 0 3.55 3.97"/><path d="M6 13H2"/><path d="m8 2 1.88 1.88"/><path d="M9 7.13V6a3 3 0 1 1 6 0v1.13"/></svg>',
  alert: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3"/><path d="M12 9v4"/><path d="M12 17h.01"/></svg>',
  diff: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M22 17a2 2 0 0 1-2 2H6.828a2 2 0 0 0-1.414.586l-2.202 2.202A.71.71 0 0 1 2 21.286V5a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2z"/><path d="M10 15h4"/><path d="M10 9h4"/><path d="M12 7v4"/></svg>',
  cpu: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 20v2"/><path d="M12 2v2"/><path d="M17 20v2"/><path d="M17 2v2"/><path d="M2 12h2"/><path d="M2 17h2"/><path d="M2 7h2"/><path d="M20 12h2"/><path d="M20 17h2"/><path d="M20 7h2"/><path d="M7 20v2"/><path d="M7 2v2"/><rect x="4" y="4" width="16" height="16" rx="2"/><rect x="8" y="8" width="8" height="8" rx="1"/></svg>',
  listrestart: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 6H3"/><path d="M7 12H3"/><path d="M7 18H3"/><path d="M12 18a5 5 0 0 0 9-3 4.5 4.5 0 0 0-4.5-4.5c-1.33 0-2.54.54-3.41 1.41L11 14"/><path d="M11 10v4h4"/></svg>',
  router: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect width="20" height="8" x="2" y="14" rx="2"/><path d="M6.01 18H6"/><path d="M10.01 18H10"/><path d="M15 10v4"/><path d="M17.84 7.17a4 4 0 0 0-5.66 0"/><path d="M20.66 4.34a8 8 0 0 0-11.31 0"/></svg>',
  key: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M2.586 17.414A2 2 0 0 0 2 18.828V21a1 1 0 0 0 1 1h3a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h1a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h.172a2 2 0 0 0 1.414-.586l.814-.814a6.5 6.5 0 1 0-4-4z"/><circle cx="16.5" cy="7.5" r=".5" fill="currentColor"/></svg>',
  target: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="3"/><path d="M12 1v3M12 20v3M1 12h3M20 12h3"/></svg>',
  info: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 8h.01"/></svg>',
  check: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20 6 9 17l-5-5"/></svg>',
  chevron: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><path d="M9 18l6-6-6-6"/></svg>',
  gear: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>',
  wifi: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 20h.01"/><path d="M2 8.82a15 15 0 0 1 20 0"/><path d="M5 12.859a10 10 0 0 1 14 0"/><path d="M8.5 16.429a5 5 0 0 1 7 0"/></svg>',
  pencil: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 20h9"/><path d="M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4z"/></svg>',
  lock: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg>',
  power: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2v10"/><path d="M18.36 6.64a9 9 0 1 1-12.73 0"/></svg>',
  refresh: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12a9 9 0 1 1-2.64-6.36M21 3v6h-6"/></svg>',
  list: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01"/></svg>',
  shieldalert: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="M12 8v4"/><path d="M12 16h.01"/></svg>',
  gauge: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m12 14 4-4"/><path d="M3.34 19a10 10 0 1 1 17.32 0"/></svg>',
  chart: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 3v16a2 2 0 0 0 2 2h16"/><path d="M18 17V9"/><path d="M13 17V5"/><path d="M8 17v-3"/></svg>',
  filetext: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M6 22a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h8a2.4 2.4 0 0 1 1.704.706l3.588 3.588A2.4 2.4 0 0 1 20 8v12a2 2 0 0 1-2 2z"/><path d="M14 2v5a1 1 0 0 0 1 1h5"/><path d="M10 9H8"/><path d="M16 13H8"/><path d="M16 17H8"/></svg>',
  activity: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M22 12h-2.48a2 2 0 0 0-1.93 1.46l-2.35 8.36a.25.25 0 0 1-.48 0L9.24 2.18a.25.25 0 0 0-.48 0l-2.35 8.36A2 2 0 0 1 4.49 12H2"/></svg>',
  volume: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M11 4.7 6.7 9H3v6h3.7l4.3 4.3z"/><path d="M15.5 8.5a5 5 0 0 1 0 7"/><path d="M18.5 5.5a9 9 0 0 1 0 13"/></svg>',
  folder: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9L9.6 3.9A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2z"/></svg>',
  camera: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M14.5 4h-5L7 7H4a2 2 0 0 0-2 2v9a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2V9a2 2 0 0 0-2-2h-3z"/><circle cx="12" cy="13" r="3"/></svg>',
  globe: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20"/><path d="M2 12h20"/></svg>',
  // иконки lucide.dev (ISC)
  printer: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M6 18H4a2 2 0 0 1-2-2v-5a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v5a2 2 0 0 1-2 2h-2"/><path d="M6 9V3a1 1 0 0 1 1-1h10a1 1 0 0 1 1 1v6"/><rect x="6" y="14" width="12" height="8" rx="1"/></svg>',
  folderkey: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M13 20H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h3.9a2 2 0 0 1 1.69.9l.81 1.2a2 2 0 0 0 1.67.9H20a2 2 0 0 1 2 2v1.36"/><path d="M19 12v6"/><path d="M19 14h2"/><circle cx="19" cy="20" r="2"/></svg>',
  folderusers: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M5.254 20H4a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h3.9a2 2 0 0 1 1.69.9l.81 1.2a2 2 0 0 0 1.67.9H20a2 2 0 0 1 2 2v1.255"/><circle cx="13" cy="15" r="3"/><path d="M17 22a4 4 0 0 0-8 0"/><path d="M22 22a4 4 0 0 0-1.76-3.314 1 1 0 0 1-.14-1.543 3 3 0 0 0-.6-4.741"/></svg>',
  cctv: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M16.75 12h3.632a1 1 0 0 1 .894 1.447l-2.034 4.069a1 1 0 0 1-1.708.134l-2.124-2.97"/><path d="M17.106 9.053a1 1 0 0 1 .447 1.341l-3.106 6.211a1 1 0 0 1-1.342.447L3.61 12.3a2.92 2.92 0 0 1-1.3-3.91L3.69 5.6a2.92 2.92 0 0 1 3.92-1.3z"/><path d="M2 19h3.76a2 2 0 0 0 1.8-1.1L9 15"/><path d="M2 21v-4"/><path d="M7 9h.01"/></svg>',
  globecheck: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m15 6 2 2 4-4"/><path d="M2 12h20A10 10 0 1 1 12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 4-10"/></svg>',
};

/* ---------- i18n: русская строка = ключ, EN — перевод ----------
   t(s) -> EN-перевод при lang==="en", иначе сама русская строка.
   Новый модуль добавляет свои строки сюда (один словарь) + оборачивает их в t(). */
const I18N_EN = {
  // теги-каналы журнала
  "скан": "scan", "пароли": "passwords", "порты": "ports", "находка": "finding",
  // словесная оценка безопасности
  "Отлично": "Excellent", "Хорошо": "Good", "Средне": "Fair", "Слабо": "Weak", "Критично": "Critical",
  "Сменить язык": "Change language",
  "Результаты поиска записаны на текущем языке и будут сброшены. Запустите сканирование заново после смены языка.":
    "Scan results are stored in the current language and will be reset. Run a new scan after changing the language.",
  "Сбросить и сменить": "Reset and switch",
  // модули (плитки)
  "Устройства": "Devices", "Кто в сети": "Who's online",
  "Порты и сервисы": "Ports & services", "Какие порты открыты": "Which ports are open",
  "Уязвимости": "Vulnerabilities", "Известные дыры": "Known holes",
  "Опасные сервисы": "Risky services",
  "Изменения": "Changes", "Новые хосты/порты": "New hosts/ports",
  "Роутер": "Router", "Гигиена шлюза": "Gateway hygiene",
  "Эфир, WPS и защита от атак": "Airwaves, WPS & attack defense",
  "Каналы Wi-Fi": "Wi-Fi channels", "Загрузка эфира 2.4 ГГц": "2.4 GHz airwave load",
  "Сетевые папки": "Network shares", "Открытый доступ без пароля": "Open access, no password",
  "Открытые камеры": "Open cameras", "Видео без пароля (RTSP/снимки)": "Video with no password (RTSP/snapshots)",
  "DNS-гигиена": "DNS hygiene", "Доверие, DNSSEC, шифрование": "Trust, DNSSEC, encryption",
  "Внешняя экспозиция": "External exposure", "Что видно из интернета": "What's visible from the internet",
  "Защита от MITM": "MITM defense", "ARP-спуфинг, чужой DHCP, подмена DNS": "ARP spoofing, rogue DHCP, DNS tampering",
  "SNMP «public»": "SNMP \"public\"", "Открытый доступ к настройкам устройств": "Open access to device settings",
  "Открытый брокер MQTT и отладка ADB": "Open MQTT broker & ADB debug",
  "Сетевые принтеры": "Network printers", "Печать без пароля (9100/LPD/IPP)": "Printing with no password (9100/LPD/IPP)",
  "Пароли": "Passwords", "Заводские пароли": "Default passwords",
  "Скорость интернета": "Internet speed", "Пинг, загрузка, отдача": "Ping, download, upload",
  // предупреждения перед сканом
  "Проверка определит ваш публичный IP (через внешний STUN-сервер) и проверит доступность портов из интернета. Наружу уходит только запрос публичного адреса — без имени и данных. Запустить?":
    "This check determines your public IP (via an external STUN server) and tests whether ports are reachable from the internet. Only a public-address request leaves the network — no name or data. Run it?",
  "Проверка пробует заводские логины производителя на веб-панелях ваших устройств. В редких случаях устройство может временно заблокировать вход. Запускать только в своей сети. Продолжить?":
    "This check tries the vendor's default logins on your devices' web panels. In rare cases a device may temporarily lock out logins. Run only on your own network. Continue?",
  "Тест использует реальный трафик и обращается к внешнему серверу (Cloudflare) для измерения скорости. Запустить?":
    "The test uses real traffic and contacts an external server (Cloudflare) to measure speed. Run it?",
  // вкладки
  "Обзор": "Overview", "Отчёт": "Report", "Настройки": "Settings", "Прибор": "Device",
  // типы устройств
  "роутер": "router", "камера": "camera", "принтер": "printer", "ПК": "PC",
  "медиа": "media", "телефон": "phone", "устройство": "device", "это мы": "this is us",
  // дашборд / скан
  "Запуск…": "Starting…", "Остановить сканирование": "Stop scan",
  "Сканировать сеть": "Scan network", "нажмите на иконку": "tap the icon",
  "Запустить сканирование сети": "Start network scan", "Полное сканирование": "Full scan",
  "Полное": "Full", "сканирование": "scan",
  "Критич.": "Critical", "Важно": "Major", "Низк.": "Low", "Инфо": "Info",
  // устройства
  "Устройств пока нет": "No devices yet",
  "Запустите сканирование сети на экране «Обзор».": "Run a network scan on the Overview screen.",
  "Устройство": "Device", "своё": "mine", "Изменить": "Edit", "онлайн": "online",
  "Очистить список": "Clear list",
  // порты
  "Идёт сканирование…": "Scanning…", "Пересканировать порты": "Rescan ports", "Сканировать порты": "Scan ports",
  "Порты ещё не проверялись": "Ports not scanned yet",
  "Нажмите «Сканировать порты», чтобы проверить открытые порты найденных устройств.":
    "Tap \"Scan ports\" to check open ports on discovered devices.",
  "Назад": "Back", "проверить открытые порты устройств": "check devices' open ports",
  "Глубокий анализ": "Deep scan",
  // настройки
  "Подключение к Wi-Fi": "Wi-Fi connection", "Не подключено": "Not connected",
  "Wi-Fi недоступен на приборе": "Wi-Fi unavailable on device",
  "Выбрать сеть": "Choose network", "подключить прибор к Wi-Fi": "connect the device to Wi-Fi",
  "Автосканирование": "Auto-scan", "Включить по расписанию": "Enable on a schedule",
  "Интервал": "Interval", "30 минут": "30 minutes", "1 час": "1 hour", "3 часа": "3 hours",
  "6 часов": "6 hours", "12 часов": "12 hours", "24 часа": "24 hours",
  "По расписанию выполняется лёгкая проверка изменений (новые хосты/порты). Полный аудит, уязвимости и пароли запускаются только вручную.":
    "The schedule runs a light changes check (new hosts/ports). Full audit, vulnerabilities and passwords run manually only.",
  "Оповещать о неизвестных устройствах": "Alert on unknown devices",
  "Поднимает находку, когда в сети есть устройства, не отмеченные как «свои». Сначала пометьте свои устройства на вкладке «Устройства».":
    "Raises a finding when the network has devices not marked as \"mine\". First mark your devices on the Devices tab.",
  "Доп. подсети (через запятую)": "Extra subnets (comma-separated)",
  "Кроме локальной сети прибор также обойдёт эти подсети при обзоре, полном скане и проверке изменений (для офисов с несколькими сетями/VLAN).":
    "Besides the local network, the device will also scan these subnets during overview, full scan and changes check (for offices with several networks/VLANs).",
  "Уведомления": "Notifications", "Присылать уведомления": "Send notifications",
  "Канал": "Channel", "Telegram-бот": "Telegram bot", "Вебхук (URL)": "Webhook (URL)",
  "Токен бота": "Bot token", "URL вебхука": "Webhook URL",
  "Минимальная важность": "Minimum severity", "Любая": "Any", "Низкая и выше": "Low and up",
  "Средняя и выше": "Medium and up", "Только высокая": "High only",
  "Текстовые поля удобнее заполнять с телефона или ПК по адресу прибора (см. вкладку «Прибор»).":
    "Text fields are easier to fill from a phone or PC at the device's address (see the Device tab).",
  "Отправить тест": "Send test",
  "Свои заводские пароли": "Custom default passwords",
  "При проверке паролей прибор также пробует эти пары на веб-панелях устройств (HTTP Basic-auth, по одной попытке). Добавляйте сюда дефолтные логины новых устройств — без изменения кода.":
    "During the password check the device also tries these pairs on device web panels (HTTP Basic-auth, one attempt each). Add default logins of new devices here — no code changes.",
  "Логин": "Login", "Пароль": "Password", "+ Добавить строку": "+ Add row",
  "Пока пусто — добавьте строку ниже.": "Empty — add a row below.", "Удалить": "Delete",
  "Звук": "Sound",
  "Активный buzzer на приборе (GPIO18). Каждый сигнал — свой ритм, чтобы отличать на слух.":
    "Active buzzer on the device (GPIO18). Each signal has its own rhythm to tell apart by ear.",
  "Звук при нажатии": "Sound on tap", "Звук о завершении сканирования": "Sound when a scan finishes",
  "Звук загрузки системы": "Boot sound",
  "Параметры сканера (nmap)": "Scanner settings (nmap)",
  "Ограничения нагрузки под мощность прибора. Меньше — легче и бережнее к слабому железу, но медленнее. 0 — без ограничения (по умолчанию nmap).":
    "Load limits matched to the device's power. Lower = lighter and gentler on weak hardware, but slower. 0 = no limit (nmap default).",
  "Макс. параллелизм (одновременные пробы)": "Max parallelism (concurrent probes)",
  "Макс. повторов зонда": "Max probe retries", "Таймаут на хост, сек (0 — без)": "Per-host timeout, s (0 = none)",
  "Определение ОС": "OS detection",
  "nmap -O: точнее тип устройства, но заметно дольше на каждый хост (доп. зонды и калибровка таймингов). По умолчанию выключено.":
    "nmap -O: a more accurate device type, but noticeably slower per host (extra probes and timing calibration). Off by default.",
  "Сохранить": "Save", "Калибровка экрана": "Screen calibration",
  "Нужна один раз — если касание промахивается мимо точки. Запуск только по нажатию на иконку, чтобы не задеть случайно при сохранении настроек.":
    "Needed once — if touch misses the spot. Starts only by tapping the icon, so it isn't triggered by accident when saving settings.",
  "Запустить калибровку экрана": "Start screen calibration",
  "Калибровка тача": "Touch calibration", "5 точек · нажмите на иконку": "5 points · tap the icon",
  "Экран перейдёт в режим калибровки: 5 точек касания. Продолжить?": "The screen will enter calibration mode: 5 touch points. Continue?",
  "Начать": "Start", "Выбрать сеть Wi-Fi": "Choose a Wi-Fi network",
  "Язык": "Language", "Язык интерфейса": "Interface language",
  // сохранение/тест
  "Сохранено.": "Saved.", "Ошибка сохранения.": "Save failed.",
  "Отправка теста…": "Sending test…", "Тест отправлен — проверьте канал.": "Test sent — check the channel.",
  "Не удалось: ": "Failed: ", "ошибка": "error", "Не удалось отправить тест.": "Could not send test.",
  // правка устройства
  "Имя устройства": "Device name", "например, Телефон Ани": "e.g. Anna's phone",
  "Это моё устройство (доверенное)": "This is my device (trusted)", "Отмена": "Cancel",
  // находки
  "Высокий": "High", "Средний": "Medium", "Низкий": "Low",
  "Проблем не найдено": "No problems found", "Запустите анализ, чтобы проверить сеть.": "Run a scan to check the network.",
  "Находки": "Findings", "Прочее": "Other",
  // категории находок (для заголовков групп)
  "Уязвимость": "Vulnerability", "Опасный сервис": "Risky service", "Папки": "Shares",
  "Принтеры": "Printers", "Камеры": "Cameras", "Экспозиция": "Exposure", "Скорость": "Speed",
  "Изменение": "Change",
  // модуль
  "Пересканировать": "Rescan", "Сканировать": "Scan", "Пока нет данных": "No data yet",
  "Нажмите «Сканировать», чтобы проверить.": "Tap \"Scan\" to check.",
  "Очистить историю": "Clear history", "UDP-скан портов": "UDP port scan",
  // скорость
  "Пинг": "Ping", "Джиттер": "Jitter", "Потери": "Loss",
  "Загрузка ↓": "Download ↓", "Отдача ↑": "Upload ↑", "Динамика": "Trend",
  "загрузка": "download", "отдача": "upload", "Последний замер: ": "Last measured: ",
  "только что": "just now", "Мбит/с": "Mbps", "мс": "ms",
  // Wi-Fi подключение
  "сигнал ": "signal ", "выберите сеть ниже": "choose a network below",
  "Поиск сетей…": "Searching for networks…", "Сети не найдены": "No networks found",
  "Нажмите «Обновить», чтобы искать снова.": "Tap \"Refresh\" to search again.",
  "пароль сети": "network password", "Открытая сеть — пароль не нужен.": "Open network — no password needed.",
  "Подключение…": "Connecting…", "Подключиться": "Connect",
  "подключено · ": "connected · ", "открытая": "open",
  "Обновить список": "Refresh list", "Не удалось получить список сетей": "Could not get the network list",
  "нет связи с прибором": "no connection to device", "Wi-Fi подключён": "Wi-Fi connected",
  // каналы
  "Каналы Wi-Fi 2.4 ГГц": "Wi-Fi channels 2.4 GHz", "Сканирование эфира…": "Scanning airwaves…",
  "Обновить": "Refresh", "Нет связи с прибором": "No connection to device",
  "Сети 2.4 ГГц не найдены": "No 2.4 GHz networks found",
  "Рядом только сети 5 ГГц — прибор их не видит.": "Only 5 GHz networks nearby — the device can't see them.",
  "Нажмите «Обновить».": "Tap \"Refresh\".", "(скрытая)": "(hidden)", "вы здесь": "you are here",
  "Высота столбца — число сетей на канале. ": "Bar height = networks on the channel. ",
  "фиолетовый": "purple", "зелёный": "green",
  " — ваш, ": " — yours, ", " — рекомендуемый.": " — recommended.",
  "Нагрузка 1 / 6 / 11 (с перекрытием)": "Load on 1 / 6 / 11 (with overlap)",
  "Всего сетей 2.4 ГГц": "Total 2.4 GHz networks", "Сети по каналам": "Networks by channel",
  // журнал
  "Журнал пуст": "Log is empty",
  "Запустите любой анализ — здесь появятся подробности: какие панели и порты проверялись и что обнаружено.":
    "Run any scan — details will appear here: which panels and ports were checked and what was found.",
  "Журнал анализа": "Scan log", "Очистить": "Clear",
  // о приборе
  "О приборе": "About the device", "Открыть с телефона или ПК в этой сети:": "Open from a phone or PC on this network:",
  "PIN для доступа из сети:": "PIN for network access:", "Автор": "Author", "Версия": "Version",
  "Движок": "Engine", "демо (нет nmap)": "demo (no nmap)", "Сеть Wi-Fi": "Wi-Fi network",
  "что прибор делал и что обнаружил": "what the device did and found",
  "Выключить прибор": "Shut down device", "корректно завершить перед снятием питания": "shut down cleanly before cutting power",
  "Оборонительный аудит только своей сети.": "Defensive audit of your own network only.",
  // калибровка
  "Коснитесь центра прицела пальцем": "Touch the center of the crosshair with a finger",
  "Расчёт калибровки…": "Computing calibration…", "Калибровка сохранена.": "Calibration saved.",
  "Ошибка калибровки.": "Calibration error.", "Готово": "Done", "Ошибка": "Error",
  "Перезагрузить прибор": "Reboot device", "Повторить": "Retry", "Закрыть": "Close",
  "Перезагрузка…": "Rebooting…",
  // сканы / тосты
  "Нет подключения к сети": "No network connection", "Уже идёт сканирование — показываю его": "A scan is already running — showing it",
  "Ошибка запуска анализа": "Failed to start scan", "Останавливаю…": "Stopping…",
  "Отчёт будет доступен после сканирования": "The report will be available after the scan",
  "История очищена": "History cleared", "Не удалось очистить": "Could not clear",
  "Список очищен": "List cleared", "Прибор выключается…": "Device shutting down…",
  // подтверждения (заголовки + тексты)
  "Стереть все найденные данные по всем пунктам (устройства, порты и находки) и выполнить новое полное сканирование сети? Включает проверку внешней экспозиции — прибор узнает ваш публичный IP через внешний STUN-сервер (наружу уходит только запрос адреса, без имени и данных).":
    "Erase all discovered data across every section (devices, ports and findings) and run a fresh full network scan? Includes the external-exposure check — the device learns your public IP via an external STUN server (only an address request leaves, no name or data).",
  "Глубокий анализ портов": "Deep port scan",
  "Проверит все 65535 TCP-портов на каждом устройстве — находит бэкдоры и админки на нестандартных портах. Идёт заметно дольше обычного скана и обновляет находки «Опасные сервисы». Запустить?":
    "Checks all 65535 TCP ports on each device — finds backdoors and admin panels on non-standard ports. Takes noticeably longer than a normal scan and updates \"Risky services\" findings. Run it?",
  "Удалить все найденные устройства и их открытые порты? Список заполнится заново при следующем сканировании сети.":
    "Delete all discovered devices and their open ports? The list refills on the next network scan.",
  "Корректно завершить работу и выключить прибор? Когда экран погаснет, можно снять питание тумблером.":
    "Shut down and power off the device cleanly? When the screen goes dark you can cut power with the switch.",
  "Проверить": "Run",
  // клавиатура
  "пробел": "space",
  // PIN
  "Введите PIN для доступа к GM NetAuditor (показан на экране прибора, вкладка «Прибор»):":
    "Enter the PIN to access GM NetAuditor (shown on the device screen, Device tab):",
  // статус-строка
  "нет связи с прибором": "no connection to device", "сканирование…": "scanning…",
  "нет подключения к сети": "no network connection", "запуск сетевых функций…": "starting network…",
  "демо-режим (нет nmap)": "demo mode (no nmap)", "готов": "ready",
  // настройки/подтверждения
  "Подключено": "Connected", "например, 123456789": "e.g. 123456789",
  "Запустить": "Run", "Выключить": "Shut down",
  // здоровье/батарея
  "Аккумулятор": "Battery", "В": "V", "МБ": "MB", "дн": "d", "ч": "h", "мин": "min",
};
function t(s) { return (state.lang === "en" && I18N_EN[s] != null) ? I18N_EN[s] : s; }

/* тип устройства → подпись (через t, чтобы переводилась) */
const DTYPE_RU = { router: "роутер", camera: "камера", printer: "принтер", pc: "ПК", nas: "NAS", media: "медиа", phone: "телефон", device: "устройство", self: "это мы" };
function dtypeRu(key) { const v = DTYPE_RU[key]; return v ? t(v) : ""; }

/* ---------- плитки модулей ---------- */
// go  — плитка открывает готовый экран (устройства);
// cat — плитка открывает страницу модуля с последними находками этой категории
//       и кнопкой «Сканировать/Пересканировать» (scan — тип анализа).
const MODULES = [
  { key: "devices", title: "Устройства", sub: "Кто в сети", accent: "var(--sky)", icon: "devices", go: "devices" },
  { key: "ports", title: "Порты и сервисы", sub: "Какие порты открыты", accent: "var(--violet)", icon: "ports", go: "ports" },
  { key: "vuln", title: "Уязвимости", sub: "Известные дыры", accent: "var(--red)", icon: "bug", scan: "vuln", cat: "Уязвимость" },
  { key: "risky", title: "Опасные сервисы", sub: "Telnet, FTP, SMB, NetBIOS, RDP, UPnP, RTSP", accent: "var(--orange)", icon: "alert", scan: "full", cat: "Опасный сервис" },
  { key: "changes", title: "Изменения", sub: "Новые хосты/порты", accent: "var(--green)", icon: "listrestart", scan: "changes", cat: "Изменение" },
  { key: "router", title: "Роутер", sub: "Гигиена шлюза", accent: "var(--cyan)", icon: "router", scan: "router", cat: "Роутер" },
  { key: "wifi", title: "Wi-Fi", sub: "Эфир, WPS и защита от атак", accent: "var(--sky)", icon: "wifi", scan: "wifi", cat: "Wi-Fi", cats: ["Wi-Fi", "WPS", "Deauth"] },
  { key: "channels", title: "Каналы Wi-Fi", sub: "Загрузка эфира 2.4 ГГц", accent: "var(--cyan)", icon: "chart", go: "channels" },
  { key: "shares", title: "Сетевые папки", sub: "Открытый доступ без пароля", accent: "var(--violet)", icon: "folderusers", scan: "shares", cat: "Папки" },
  { key: "cameras", title: "Открытые камеры", sub: "Видео без пароля (RTSP/снимки)", accent: "var(--red)", icon: "cctv", scan: "cameras", cat: "Камеры" },
  { key: "dns", title: "DNS-гигиена", sub: "Доверие, DNSSEC, шифрование", accent: "var(--cyan)", icon: "globe", scan: "dns", cat: "DNS", cats: ["DNS", "UDP"] },
  { key: "exposure", title: "Внешняя экспозиция", sub: "Что видно из интернета", accent: "var(--orange)", icon: "globecheck", scan: "exposure", cat: "Экспозиция", warn: "Проверка определит ваш публичный IP (через внешний STUN-сервер) и проверит доступность портов из интернета. Наружу уходит только запрос публичного адреса — без имени и данных. Запустить?" },
  { key: "mitm", title: "Защита от MITM", sub: "ARP-спуфинг, чужой DHCP, подмена DNS", accent: "var(--orange)", icon: "shieldalert", scan: "mitm", cat: "MITM" },
  { key: "snmp", title: "SNMP «public»", sub: "Открытый доступ к настройкам устройств", accent: "var(--orange)", icon: "folderkey", scan: "snmp", cat: "SNMP" },
  { key: "iot", title: "IoT: MQTT/ADB", sub: "Открытый брокер MQTT и отладка ADB", accent: "var(--red)", icon: "cpu", scan: "iot", cat: "IoT" },
  { key: "printers", title: "Сетевые принтеры", sub: "Печать без пароля (9100/LPD/IPP)", accent: "var(--violet)", icon: "printer", scan: "printers", cat: "Принтеры" },
  { key: "passwords", title: "Пароли", sub: "Заводские пароли", accent: "var(--pink)", icon: "key", scan: "passwords", cat: "Пароль", warn: "Проверка пробует заводские логины производителя на веб-панелях ваших устройств. В редких случаях устройство может временно заблокировать вход. Запускать только в своей сети. Продолжить?" },
  { key: "speed", title: "Скорость интернета", sub: "Пинг, загрузка, отдача", accent: "var(--green)", icon: "gauge", scan: "speed", cat: "Скорость", warn: "Тест использует реальный трафик и обращается к внешнему серверу (Cloudflare) для измерения скорости. Запустить?" },
];

const TABS = [
  { key: "dashboard", title: "Обзор", icon: "radar" },
  { key: "devices", title: "Устройства", icon: "devices" },
  { key: "report", title: "Отчёт", icon: "filetext" },
  { key: "settings", title: "Настройки", icon: "gear" },
  { key: "about", title: "Прибор", icon: "info" },
];

const state = { lang: "ru", info: null, hosts: [], findings: [], services: [], settings: null, score: null, battery: null, health: null, scanning: false, tab: "dashboard", module: null, currentJob: null,
  speed: { last: null, history: [] },
  wifi: { status: null, nets: [], loading: false, sel: null, busy: false, msg: "", err: false },
  channels: { nets: [], loading: false, loaded: false, err: false },
  logs: [], logsLoading: false };

const $ = (s) => document.querySelector(s);
const esc = (s) => String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
async function api(path, opts) {
  let r = await fetch(path, opts);
  if (r.status === 401) { await ensureAuth(); r = await fetch(path, opts); }
  return r.json();
}

// На экране прибора это не срабатывает никогда (localhost доверенный); из другого
// браузера в сети PIN спрашивается один раз и хранится в cookie. Синглтон:
// посекундные опросы при первой загрузке все разом получают 401, поэтому должны делить
// один запрос, а не копить по диалогу на каждый.
let _authInFlight = null;
function ensureAuth() {
  if (_authInFlight) return _authInFlight;
  _authInFlight = (async () => {
    for (;;) {
      const pin = window.prompt(t("Введите PIN для доступа к GM NetAuditor (показан на экране прибора, вкладка «Прибор»):"));
      if (pin === null) throw new Error("auth cancelled");
      const r = await fetch("/api/auth", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ pin: pin.trim() }),
      });
      if (r.ok) return;
    }
  })().finally(() => { _authInFlight = null; });
  return _authInFlight;
}

/* ---------- защита от нажатия: отменяем клик, который на деле был прокруткой/перетаскиванием ---------- */
function installTapGuard() {
  // 10px было слишком строго для резистивного тача (XPT2046): на старте касания
  // координата часто «прыгает» на несколько пикселей, пока давление не стабилизируется,
  // и клик отменялся без повтора - касание выглядело как «не сработавшее». Реальная
  // прокрутка списка - это десятки пикселей, так что порог можно смело поднять.
  const TH = 28;             // пикселей движения пальца, считающихся прокруткой
  let sx = 0, sy = 0, moved = false;

  const start = (x, y) => { sx = x; sy = y; moved = false; };
  const track = (x, y) => { if (Math.abs(x - sx) > TH || Math.abs(y - sy) > TH) moved = true; };

  document.addEventListener("touchstart", (e) => { const t = e.touches[0]; if (t) start(t.clientX, t.clientY); }, true);
  document.addEventListener("touchmove", (e) => { const t = e.touches[0]; if (t) track(t.clientX, t.clientY); }, true);
  document.addEventListener("pointerdown", (e) => start(e.clientX, e.clientY), true);
  document.addEventListener("pointermove", (e) => { if (e.pressure > 0 || e.buttons) track(e.clientX, e.clientY); }, true);
  // Раньше здесь была ещё и 350мс "пауза" после любой прокрутки (на случай, если жест
  // закончится прямо на большой кнопке). Все кликабельные места теперь - маленькие
  // иконки (.scan-hit/.row-hit/.switch-tap), а не целые строки/кнопки, так что шанс
  // случайно попасть по ним прокруткой исчезающе мал - задержка того не стоит.

  // Фаза перехвата + stopPropagation: клик не доходит до кнопки.
  document.addEventListener("click", (e) => {
    if (moved) { e.stopPropagation(); e.preventDefault(); }
    moved = false;
  }, true);
}

/* ---------- запуск ---------- */
async function boot() {
  installTapGuard();
  installKeyboard();
  $("#brandIcon").innerHTML = I.shieldhouse;
  renderTabs();
  installClickBeep();
  tick(); setInterval(tick, 1000);
  pollBattery(); setInterval(pollBattery, 15000);
  pollHealth(); setInterval(pollHealth, 15000);
  try {
    state.info = await api("/api/info");
    setStatus();
    pollNetwork();   // если сеть ещё не поднялась — ждём её в фоне и обновим статус
    if (state.info && state.info.wifi) {
      api("/api/wifi/status").then((s) => { state.wifi.status = s; }).catch(() => { /* игнорируем */ });
    }
  } catch { setStatus("err"); }
  await refreshData();
  _dataSig = dataSig();
  state.lang = (state.settings && state.settings.lang) === "en" ? "en" : "ru";
  document.documentElement.lang = state.lang;
  renderTabs();           // перерисовать вкладки на выбранном языке
  show("dashboard");
  syncActive();           // сразу подхватываем уже идущий скан (опрос в простое замедляется)
}

function tick() {
  _tickN++;
  const d = new Date();
  $("#clock").textContent = d.toTimeString().slice(0, 8);
  // Во время скана опрашиваем сервер каждую секунду; в простое замедляемся до ~3 с, чтобы
  // ЦП Pi отдыхал между тиками (часы выше всё равно обновляются каждую секунду).
  if (state.scanning || _tickN % 3 === 0) syncActive();
}

/* ---------- индикатор заряда (рядом с часами) ---------- */
function batteryIcon(pct) {
  const fill = Math.max(2, Math.round(pct / 100 * 16));  // внутренняя полоса, 0..16px из диапазона 4..20
  const col = pct > 50 ? "var(--green)" : (pct > 20 ? "var(--orange)" : "var(--red)");
  return `<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
    <rect x="2" y="7" width="18" height="10" rx="2"/><path d="M22 11v2"/>
    <rect x="4" y="9" width="${fill}" height="6" rx="1" fill="${col}" stroke="none"/></svg>`;
}

function renderBattery() {
  const el = $("#batt");
  if (!el) return;
  const b = state.battery;
  if (!b || !b.present) { el.innerHTML = ""; el.removeAttribute("title"); return; }
  el.innerHTML = batteryIcon(b.percent) + `<span>${b.percent}%</span>`;
  el.title = `${t("Аккумулятор")} ${b.percent}%` + (b.volts ? ` · ${b.volts} ${t("В")}` : "");
}

async function pollBattery() {
  try { state.battery = await api("/api/battery"); } catch { /* оставляем прежнее */ }
  renderBattery();
}

function healthIcon(path) {
  return `<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">${path}</svg>`;
}
function fmtUptime(sec) {
  if (sec == null) return "?";
  const d = Math.floor(sec / 86400), h = Math.floor((sec % 86400) / 3600), m = Math.floor((sec % 3600) / 60);
  if (d) return `${d} ${t("дн")} ${h} ${t("ч")}`;
  if (h) return `${h} ${t("ч")} ${m} ${t("мин")}`;
  return `${m} ${t("мин")}`;
}
function renderHealth() {
  const el = $("#health");
  if (!el) return;
  const h = state.health;
  if (!h || (h.cpu_temp == null && h.mem_free_mb == null)) { el.innerHTML = ""; el.removeAttribute("title"); return; }
  let parts = "";
  if (h.cpu_temp != null) {
    const col = h.cpu_temp >= 70 ? "var(--red)" : (h.cpu_temp >= 60 ? "var(--orange)" : "var(--muted)");
    parts += `<span style="color:${col}">${healthIcon('<path d="M14 4v10.54a4 4 0 1 1-4 0V4a2 2 0 0 1 4 0Z"/>')}${h.cpu_temp}°</span>`;
  }
  if (h.mem_free_mb != null) {
    const col = h.mem_free_mb < 60 ? "var(--red)" : "var(--muted)";
    parts += `<span style="color:${col}">${healthIcon('<rect x="4" y="4" width="16" height="16" rx="2"/><rect x="9" y="9" width="6" height="6"/><path d="M9 2v2M15 2v2M9 20v2M15 20v2M2 9h2M2 15h2M20 9h2M20 15h2"/>')}${h.mem_free_mb} ${t("МБ")}</span>`;
  }
  el.innerHTML = parts;
  el.title = state.lang === "en"
    ? `CPU ${h.cpu_temp ?? "?"}°C · RAM free ${h.mem_free_mb ?? "?"}/${h.mem_total_mb ?? "?"} MB · uptime ${fmtUptime(h.uptime)}`
    : `CPU ${h.cpu_temp ?? "?"}°C · ОЗУ свободно ${h.mem_free_mb ?? "?"}/${h.mem_total_mb ?? "?"} МБ · аптайм ${fmtUptime(h.uptime)}`;
}
async function pollHealth() {
  try { state.health = await api("/api/health"); } catch { /* оставляем прежнее */ }
  renderHealth();
}

/* ---------- звук щелчка зуммера ---------- */
let _lastBeep = 0;
function installClickBeep() {
  // Фаза всплытия: клики-прокрутки/перетаскивания уже отменены в обработчике перехвата
  // защиты от нажатий, поэтому сюда доходят только настоящие касания элементов.
  document.addEventListener("click", (e) => {
    if (!(state.settings && state.settings.sound_click)) return;
    if (!e.target.closest('button, .tab, [role="button"], .net, .pw-add, .pw-del')) return;
    const now = Date.now();
    if (now - _lastBeep < 120) return;   // ограничиваем частые двойные касания
    _lastBeep = now;
    fetch("/api/beep", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ kind: "click" }) }).catch(() => { /* игнорируем */ });
  });
}

/* ---------- общее живое состояние (все клиенты видят одно и то же) ---------- */
let _syncBusy = false;
let _tickN = 0;
let _dataSig = "";

function dataSig() {
  const f = state.findings || [];
  let s = 0;
  for (const x of f) s += (x.id || 0);
  return [state.hosts.length, state.services.length, f.length, s].join(",");
}

async function refreshScanData() {
  try {
    const [h, f, s, sc] = await Promise.all([
      api("/api/hosts"), api("/api/findings"), api("/api/services"), api("/api/score"),
    ]);
    state.hosts = h; state.findings = f; state.services = s; state.score = sc;
  } catch { return false; }
  const sig = dataSig();
  if (sig !== _dataSig) { _dataSig = sig; return true; }
  return false;
}

function updateProgress(job) {
  const fill = $("#pfill"), lbl = $("#plbl");
  if (fill) fill.style.width = (job.progress || 0) + "%";
  if (lbl) lbl.textContent = (job.phase ? job.phase + " · " : "") + (job.step || "") + (job.summary ? " · " + job.summary : "");
}

// Опрашиваем общее состояние скана; подхватываем скан с любого клиента, подгружаем
// его результаты и завершаем/переходим, когда он заканчивается.
async function syncActive() {
  if (_syncBusy) return;
  _syncBusy = true;
  try {
    const r = await api("/api/active");
    const job = r && r.job;
    if (job) {
      state.currentJob = job.id;
      if (!state.scanning) {           // скан только что появился (возможно, на другом клиенте)
        state.scanning = true; setStatus();
        if (state.tab === "report") show("dashboard");  // уходим с теперь заблокированного отчёта
        if (isScanTab() && !isInteracting()) liveRerender();
      } else if (_tickN % 2 === 0) {   // подгружаем результаты (~каждые 2с)
        const changed = await refreshScanData();
        if (changed && isScanTab() && !isInteracting()) liveUpdate();
        // живой хвост журнала: смотрим, как скан наполняет лог в реальном времени
        if (state.tab === "logs" && !isInteracting()) loadLogs();
      }
      updateProgress(job);
    } else if (state.scanning) {        // скан завершился
      await finishScan();
    } else if (_tickN % 12 === 0) {     // простой: ловим изменения извне (~12с)
      // отслеживаем обрыв/возврат сети, чтобы серые кнопки и статус реагировали
      const wasDown = netDown();
      try { state.info = await api("/api/info"); } catch { /* keep */ }
      const down = netDown();
      if (down !== wasDown) { state.netGaveUp = down; setStatus(); if (!isInteracting()) liveRerender(); }
      const changed = await refreshScanData();
      if (changed && isScanTab() && !isInteracting()) liveUpdate();
    }
  } catch { /* оставляем последнее известное состояние */ }
  finally { _syncBusy = false; }
}

async function finishScan() {
  let fin = null;
  if (state.currentJob) { try { fin = await api("/api/jobs/" + state.currentJob); } catch { /* игнорируем */ } }
  const after = state.afterRoute, type = state.afterType;
  state.scanning = false; state.currentJob = null;
  state.afterRoute = null; state.afterType = null;
  await refreshData(); _dataSig = dataSig(); setStatus();
  _reportStale = true;                  // находки/оценка изменились → обновляем отчёт
  if (state.tab === "report") showReport();
  if (fin && fin.status === "error") toast("Ошибка: " + (fin.summary || ""));
  else if (fin && fin.status === "cancelled") toast("Сканирование остановлено");
  if (after != null || type) {         // этот клиент запустил скан → переходим
    if (after === "module" && state.module) show("module");
    else if (after === "ports") show("ports");
    else if (type === "discovery" || type === "full") show("devices");
    else show("dashboard");
  } else if (!isInteracting()) {       // другой клиент → просто обновляем на месте
    liveRerender();
  }
}

// Нет сети — сканировать нечего: блокируем кнопки скана. Признак отсутствия сети —
// loopback-адрес: get_lan_ip() отдаёт 127.0.0.1, когда нет маршрута наружу.
function netDown() {
  const ip = state.info && state.info.ip;
  return !!(state.info && (!ip || ip.indexOf("127.") === 0));
}

function setStatus(forced) {
  // Отчёт строится из находок, которые скан перезаписывает (проверка рисков стирает
  // их по ходу), поэтому блокируем вкладку «Отчёт» во время скана и освобождаем после.
  const rt = document.querySelector('#tabbar .tab[data-tab="report"]');
  if (rt) rt.classList.toggle("disabled", !!state.scanning);
  const dot = $("#statusDot"), txt = $("#statusText");
  if (forced === "err") { dot.className = "dot err"; txt.textContent = t("нет связи с прибором"); return; }
  if (state.scanning) { dot.className = "dot scan"; txt.textContent = t("сканирование…"); return; }
  // Сеть на приборе поднимается ещё несколько секунд после старта (NetworkManager),
  // а интерфейс уже доступен — показываем это, чтобы не было похоже на зависание и
  // чтобы можно было пока зайти в настройки. Как только появился IP — «готов».
  if (netDown()) {
    if (state.netGaveUp) { dot.className = "dot err"; txt.textContent = t("нет подключения к сети"); return; }
    dot.className = "dot scan"; txt.textContent = t("запуск сетевых функций…"); return;
  }
  if (state.info && !state.info.nmap) { dot.className = "dot mock"; txt.textContent = t("демо-режим (нет nmap)"); return; }
  dot.className = "dot ok"; txt.textContent = t("готов");
}

// Пока у прибора нет IP (сеть ещё поднимается после загрузки), опрашиваем
// /api/info и обновляем статус. Сдаёмся через ~минуту и показываем «сеть
// недоступна», чтобы перестать обещать то, чего нет.
function pollNetwork() {
  if (state.info && !netDown()) return;   // сеть уже готова
  let tries = 0;
  const id = setInterval(async () => {
    tries++;
    try { state.info = await api("/api/info"); } catch { /* сохраняем прежнее */ }
    if (state.info && !netDown()) { clearInterval(id); state.netGaveUp = false; if (!isInteracting()) liveRerender(); }
    else if (tries >= 20) { clearInterval(id); state.netGaveUp = true; if (!isInteracting()) liveRerender(); }   // ~60с (20×3с)
    setStatus();
  }, 3000);
}

async function refreshData() {
  try {
    [state.hosts, state.findings, state.services, state.settings, state.score, state.speed] = await Promise.all([
      api("/api/hosts"), api("/api/findings"), api("/api/services"), api("/api/settings"), api("/api/score"), api("/api/speed"),
    ]);
  } catch { /* оставляем прежнее */ }
}

/* ---------- навигация ---------- */
function renderTabs() {
  $("#tabbar").innerHTML = TABS.map((tb) =>
    `<button class="tab" data-tab="${tb.key}">${I[tb.icon]}<span>${t(tb.title)}</span></button>`).join("");
  $("#tabbar").querySelectorAll(".tab").forEach((b) =>
    b.addEventListener("click", () => show(b.dataset.tab)));
}

function renderView() {
  const tab = state.tab;
  const v = $("#view");
  if (tab === "dashboard") v.innerHTML = viewDashboard();
  else if (tab === "devices") v.innerHTML = viewDevices();
  else if (tab === "ports") v.innerHTML = viewPorts();
  else if (tab === "findings") v.innerHTML = viewFindings();
  else if (tab === "report") v.innerHTML = "";  // отчёт — это постоянный фрейм #reportHost
  else if (tab === "settings") v.innerHTML = viewSettings();
  else if (tab === "module") v.innerHTML = viewModule(state.module);
  else if (tab === "wifinet") v.innerHTML = viewWifiNet();
  else if (tab === "channels") v.innerHTML = viewChannels();
  else if (tab === "logs") v.innerHTML = viewLogs();
  else if (tab === "about") v.innerHTML = viewAbout();
  wire();
}

let _reportLoaded = false, _reportStale = false;
// Загружаем отчёт один раз и держим фрейм живым; перезагружаем только при изменении
// данных (после скана или очистки), чтобы повторное открытие вкладки «Отчёт» было мгновенным.
function showReport() {
  const host = $("#reportHost");
  if (!host) return;
  if (!_reportLoaded || _reportStale) {
    host.src = "/api/report"; _reportLoaded = true; _reportStale = false;
  }
}

function show(tab) {
  if (tab === "report" && state.scanning) { toast(t("Отчёт будет доступен после сканирования")); return; }
  state.tab = tab;
  $("#tabbar").querySelectorAll(".tab").forEach((b) =>
    b.classList.toggle("active", b.dataset.tab === tab));
  const host = $("#reportHost"), view = $("#view");
  if (tab === "report") {              // постоянный фрейм, не перестраивается в #view
    showReport();
    if (host) host.classList.add("show");
    if (view) view.style.display = "none";
    return;
  }
  if (host) host.classList.remove("show");
  if (view) view.style.display = "";
  renderView();
  if (view) view.scrollTop = 0;
}

// Перерисовываем текущий вид на месте, сохраняя прокрутку — для живых обновлений
// во время скана, чтобы результаты появлялись, не дёргая пользователя наверх.
function liveRerender() {
  const v = $("#view");
  const top = v ? v.scrollTop : 0;
  renderView();
  const nv = $("#view");
  if (nv) nv.scrollTop = top;
}

// По возможности предпочитаем точечное обновление полной перестройке, чтобы избежать
// мерцания / переподключения обработчиков на дашборде (экран, видимый во время сканов).
function liveUpdate() {
  if (state.tab === "dashboard" && patchDashboard()) return;
  liveRerender();
}

// Обновляем карточку оценки и бейджи модулей на дашборде на месте. Возвращает false
// (→ вызывающий делает полную перерисовку), если бейдж должен появиться/исчезнуть или
// карточки нет, поскольку это меняет структуру DOM.
function patchDashboard() {
  const card = document.querySelector(".scorecard");
  if (!card) return false;
  const sc = state.score;
  if (sc) {
    const col = scoreColor(sc.score);
    const num = card.querySelector(".sc-num");
    if (num && num.firstChild) { num.firstChild.nodeValue = sc.score; num.style.color = col; }
    const grade = card.querySelector(".sc-grade");
    if (grade && grade.lastChild) { grade.lastChild.nodeValue = t(sc.grade); grade.style.color = col; }
    const chips = card.querySelectorAll(".sc-chip");
    const c = sc.counts || {};
    const vals = [["Критич.", c.high], ["Важно", c.medium], ["Низк.", c.low], ["Инфо", c.info]];
    if (chips.length === vals.length) chips.forEach((ch, i) => { ch.textContent = `${t(vals[i][0])} ${vals[i][1] || 0}`; });
  }
  let ok = true;
  document.querySelectorAll(".row").forEach((row) => {
    const hit = row.querySelector(".row-hit");
    const m = hit && MODULES.find((x) => x.key === hit.dataset.mod);
    if (!m) return;
    const n = m.go ? (m.key === "devices" ? state.hosts.length : m.key === "ports" ? state.services.length : 0)
                   : modFindings(m).length;
    const badge = row.querySelector(".row-badge");
    if (n && badge) badge.textContent = n;
    else if ((n && !badge) || (!n && badge)) ok = false;  // структура изменилась → полная перерисовка
  });
  return ok;
}

const LIVE_TABS = ["dashboard", "devices", "ports", "findings", "module"];
function isScanTab() { return LIVE_TABS.includes(state.tab); }
function isInteracting() {
  // не перестраиваем DOM под пальцами пользователя
  return document.body.classList.contains("kb-open") || !!window._modalOpen;
}

/* ---------- виды ---------- */
// Одна плитка модуля для списка на дашборде. Целью нажатия является только левая
// плашка (.row-hit) — остальная часть строки неактивна, чтобы палец мог прокручивать список
// без запуска модуля.
// Плитка может владеть несколькими категориями находок (объединённая плитка Wi-Fi охватывает
// Wi-Fi, WPS и Deauth); modFindings возвращает находки по всем из них.
function modCats(m) { return m.cats || (m.cat ? [m.cat] : []); }
function modFindings(m) { const cs = modCats(m); return state.findings.filter((f) => cs.includes(f.category)); }

function moduleRow(m) {
  let badge = "";
  if (m.go) {
    const n = m.key === "devices" ? state.hosts.length : m.key === "ports" ? state.services.length : 0;
    if (n) badge = `<span class="row-badge">${n}</span>`;
  } else if (modCats(m).length) {
    const n = modFindings(m).length;
    if (n) badge = `<span class="row-badge">${n}</span>`;
  }
  return `<div class="row" style="--accent:${m.accent}">
    <button class="row-hit" data-mod="${m.key}" aria-label="${esc(t(m.title))}">
      <span class="ico">${I[m.icon]}</span>
    </button>
    <div class="row-text">
      <span class="t-title">${esc(t(m.title))}</span>
      <span class="t-sub">${esc(t(m.sub))}</span>
    </div>
    ${badge}
    <span class="row-go">${I.chevron}</span>
  </div>`;
}

function viewDashboard() {
  const prog = state.scanning
    ? `<div class="progress"><div class="bar"><div class="fill" id="pfill"></div></div><div class="lbl" id="plbl">${t("Запуск…")}</div><button class="stopbtn" id="stopBtn">${t("Остановить сканирование")}</button></div>`
    : "";
  // «Изменения» поднята наверх, прямо под кнопки скана; остальные модули
  // сохраняют свой порядок ниже.
  const changesMod = MODULES.find((m) => m.key === "changes");
  const changesRow = changesMod ? moduleRow(changesMod) : "";
  const tiles = MODULES.filter((m) => m.key !== "changes").map(moduleRow).join("");
  const dis = (state.scanning || netDown()) ? "is-disabled" : "";
  return `<div class="wrap">
    ${scoreCard()}
    <div class="scan-row">
    <div class="hero hero-iconclick scan-main ${dis}" id="scanBtn">
      <span class="ic scan-hit" id="scanIcon" role="button" tabindex="0" aria-label="${esc(t("Запустить сканирование сети"))}">${I.radar}</span>
      <span>${t("Сканировать сеть")}<span class="sub">${state.info ? esc(state.info.subnet) : "…"} · ${t("нажмите на иконку")}</span></span>
    </div>
    <div class="hero hero-iconclick scan-full ${dis}" id="fullBtn">
      <span class="ic scan-hit" id="fullIcon" role="button" tabindex="0" aria-label="${esc(t("Полное сканирование"))}">${I.radar}</span>
      <span>${t("Полное")}<br>${t("сканирование")}</span>
    </div>
    </div>
    ${prog}
    <div class="modlist">${changesRow}${tiles}</div>
  </div>`;
}

function scoreColor(n) {
  return n >= 75 ? "var(--green)" : (n >= 50 ? "var(--orange)" : "var(--red)");
}

function sparkline(hist) {
  if (!hist || hist.length < 2) return "";
  const w = 300, h = 42, pad = 3;
  const n = hist.length;
  const xs = hist.map((_, i) => pad + i * (w - 2 * pad) / (n - 1));
  const ys = hist.map((p) => pad + (100 - (p.score || 0)) * (h - 2 * pad) / 100);
  const pts = xs.map((x, i) => `${x.toFixed(1)},${ys[i].toFixed(1)}`).join(" ");
  const last = hist[n - 1].score || 0;
  return `<svg class="spark" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none">
    <polyline points="${pts}" fill="none" stroke="${scoreColor(last)}" stroke-width="2.5" stroke-linejoin="round" stroke-linecap="round"/></svg>`;
}

function scoreCard() {
  const sc = state.score;
  if (!sc) return "";
  const c = sc.counts || {};
  const col = scoreColor(sc.score);
  const chips = [["high", "Критич.", "var(--red)"], ["medium", "Важно", "var(--orange)"],
                 ["low", "Низк.", "var(--sky)"], ["info", "Инфо", "var(--muted)"]]
    .map(([k, lbl, cc]) => `<span class="sc-chip" style="--c:${cc}">${t(lbl)} ${c[k] || 0}</span>`).join("");
  return `<div class="scorecard">
    <div class="sc-main">
      <div class="sc-num" style="color:${col}">${sc.score}<span>/100</span></div>
      <div class="sc-meta">
        <div class="sc-grade" style="color:${col}"><span class="ic">${I.gauge}</span>${esc(t(sc.grade))}</div>
        <div class="sc-chips">${chips}</div>
      </div>
    </div>
    ${sparkline(sc.history)}
  </div>`;
}

function viewDevices() {
  if (!state.hosts.length) return emptyBlock(I.devices, t("Устройств пока нет"), t("Запустите сканирование сети на экране «Обзор»."));
  const hosts = [...state.hosts].sort((a, b) =>
    (b.dtype === "self" ? 1 : 0) - (a.dtype === "self" ? 1 : 0)
    || (b.online ? 1 : 0) - (a.online ? 1 : 0));
  const cards = hosts.map((h) => {
    const isSelf = h.dtype === "self";
    const title = h.name || h.hostname || h.vendor || t("Устройство");
    const online = !!h.online;
    const dt = dtypeRu(h.dtype);
    const accent = isSelf ? "var(--violet)" : (h.known ? "var(--green)" : "var(--sky)");
    return `<div class="card dev" style="--accent:${accent}">
      <span class="lead">${I.devices}<span class="odot ${online ? "on" : "off"}"></span></span>
      <div class="body">
        <div class="l1">${esc(title)}${dt ? `<span class="dtype">${esc(dt)}</span>` : ""}${(!isSelf && h.known) ? `<span class="kbadge">${t("своё")}</span>` : ""}</div>
        <div class="l2">${esc(h.ip)}${h.mac ? " · " + esc(h.mac) : ""}${h.vendor ? " · " + esc(h.vendor) : ""}${h.os_guess ? " · " + esc(h.os_guess) : ""}</div>
      </div>
      <button class="dev-edit" data-edit="${esc(h.ip)}" aria-label="${esc(t("Изменить"))}">${I.pencil}</button>
    </div>`;
  }).join("");
  const onCount = hosts.filter((h) => h.online).length;
  const clearBtn = state.scanning
    ? ""
    : `<button class="btn-sec dev-clear" id="devClear"><span class="ic">${I.trash}</span><span>${t("Очистить список")}</span></button>`;
  return `<div class="wrap"><div class="section-title">${I.devices}<span>${t("Устройства")} — ${state.hosts.length} (${t("онлайн")} ${onCount})</span></div>${clearBtn}${cards}</div>`;
}

// Страница портов: открытые порты по каждому устройству, с кнопкой запуска (или повтора)
// скана портов. Открывается с плитки «Порты»; отличается от списка устройств.
function viewPorts() {
  const scanning = state.scanning;
  const withPorts = state.hosts
    .map((h) => ({ h, ports: state.services.filter((s) => s.ip === h.ip).sort((a, b) => a.port - b.port) }))
    .filter((x) => x.ports.length);
  const btnLbl = scanning ? t("Идёт сканирование…") : (withPorts.length ? t("Пересканировать порты") : t("Сканировать порты"));
  const cards = withPorts.length
    ? withPorts.map(({ h, ports }) => {
        const title = h.name || h.hostname || h.vendor || t("Устройство");
        const rows = ports.map((s) => `<span class="port-chip">${s.port}${s.name ? `<i>${esc(s.name)}</i>` : ""}</span>`).join("");
        return `<div class="card dev" style="--accent:var(--violet)">
          <span class="lead">${I.ports}</span>
          <div class="body">
            <div class="l1">${esc(title)}</div>
            <div class="l2">${esc(h.ip)}</div>
            <div class="ports-wrap">${rows}</div>
          </div>
        </div>`;
      }).join("")
    : `<div class="empty">${I.ports}<div style="font-size:17px;font-weight:700;margin-top:10px">${t("Порты ещё не проверялись")}</div><div style="margin-top:6px">${t("Нажмите «Сканировать порты», чтобы проверить открытые порты найденных устройств.")}</div></div>`;
  return `<div class="wrap">
    <div class="mod-top">
      <button class="mod-back" id="modBack" aria-label="${esc(t("Назад"))}">${I.chevron}</button>
      <div class="section-title" style="margin:0">${I.ports}<span>${t("Порты и сервисы")}${withPorts.length ? ` — ${withPorts.length}` : ""}</span></div>
    </div>
    <div class="mod-actions">
      <button class="hero" id="portScan" ${(scanning || netDown()) ? "disabled" : ""}><span class="ic">${I.radar}</span><span>${btnLbl}<span class="sub">${t("проверить открытые порты устройств")}</span></span></button>
      <button class="btn-sec" id="deepScan" ${(scanning || netDown()) ? "disabled" : ""}><span class="ic">${I.radar}</span><span>${t("Глубокий анализ")}</span></button>
    </div>
    ${cards}
  </div>`;
}

function viewSettings() {
  const s = state.settings || {};
  const iv = (v, txt) => `<option value="${v}" ${String(s.sched_interval_min) === String(v) ? "selected" : ""}>${txt}</option>`;
  const opt = (field, v, txt) => `<option value="${v}" ${s[field] === v ? "selected" : ""}>${txt}</option>`;
  const tgShown = (s.notify_channel || "telegram") === "telegram";
  const ws = state.wifi.status;
  const wline = ws && ws.connected
    ? `${t("Подключено")}: ${esc(ws.ssid)}${ws.signal ? ` · ${ws.signal}%` : ""}`
    : (state.info && state.info.wifi ? t("Не подключено") : t("Wi-Fi недоступен на приборе"));
  return `<div class="wrap">
    <div class="section-title">${I.gear}<span>${t("Настройки")}</span></div>

    <div class="set-section">
      <div class="set-head">${I.globe}<span>${t("Язык интерфейса")}</span></div>
      <div class="lang-row">
        <button class="lang-btn ${state.lang === "ru" ? "on" : ""}" data-lang="ru">Русский</button>
        <button class="lang-btn ${state.lang === "en" ? "on" : ""}" data-lang="en">English</button>
      </div>
    </div>

    <div class="set-section">
      <div class="set-head">${I.wifi}<span>${t("Подключение к Wi-Fi")}</span></div>
      <div class="hint">${wline}</div>
      <div class="hero hero-iconclick" id="wifiBtn" style="margin-top:4px">
        <span class="ic scan-hit" id="wifiIcon" role="button" tabindex="0" aria-label="${esc(t("Выбрать сеть Wi-Fi"))}">${I.wifi}</span>
        <span>${t("Выбрать сеть")}<span class="sub">${t("подключить прибор к Wi-Fi")} · ${t("нажмите на иконку")}</span></span>
      </div>
    </div>

    <div class="set-section">
      <div class="set-head">${I.radar}<span>${t("Автосканирование")}</span></div>
      <div class="switch-row"><span>${t("Включить по расписанию")}</span><label class="switch-tap"><input type="checkbox" id="schedEnabled" ${s.sched_enabled ? "checked" : ""}><span class="switch"></span></label></div>
      <div class="field"><label>${t("Интервал")}</label><select id="schedInterval">
        ${iv(30, t("30 минут"))}${iv(60, t("1 час"))}${iv(180, t("3 часа"))}${iv(360, t("6 часов"))}${iv(720, t("12 часов"))}${iv(1440, t("24 часа"))}
      </select></div>
      <div class="hint">${t("По расписанию выполняется лёгкая проверка изменений (новые хосты/порты). Полный аудит, уязвимости и пароли запускаются только вручную.")}</div>
      <div class="switch-row"><span>${t("Оповещать о неизвестных устройствах")}</span><label class="switch-tap"><input type="checkbox" id="alertUnknown" ${s.alert_unknown ? "checked" : ""}><span class="switch"></span></label></div>
      <div class="hint">${t("Поднимает находку, когда в сети есть устройства, не отмеченные как «свои». Сначала пометьте свои устройства на вкладке «Устройства».")}</div>
      <div class="field"><label>${t("Доп. подсети (через запятую)")}</label><input type="text" id="scanSubnets" value="${esc(s.scan_subnets || "")}" placeholder="10.0.0.0/24, 192.168.1.0/24"></div>
      <div class="hint">${t("Кроме локальной сети прибор также обойдёт эти подсети при обзоре, полном скане и проверке изменений (для офисов с несколькими сетями/VLAN).")}</div>
    </div>

    <div class="set-section">
      <div class="set-head">${I.alert}<span>${t("Уведомления")}</span></div>
      <div class="switch-row"><span>${t("Присылать уведомления")}</span><label class="switch-tap"><input type="checkbox" id="notifyEnabled" ${s.notify_enabled ? "checked" : ""}><span class="switch"></span></label></div>
      <div class="field"><label>${t("Канал")}</label><select id="notifyChannel">
        ${opt("notify_channel", "telegram", t("Telegram-бот"))}${opt("notify_channel", "webhook", t("Вебхук (URL)"))}
      </select></div>
      <div id="tgFields" style="${tgShown ? "" : "display:none"}">
        <div class="field"><label>${t("Токен бота")}</label><input type="text" id="tgToken" value="${esc(s.notify_telegram_token || "")}" placeholder="123456:ABC-DEF…"></div>
        <div class="field"><label>Chat ID</label><input type="text" id="tgChat" value="${esc(s.notify_telegram_chat || "")}" placeholder="${esc(t("например, 123456789"))}"></div>
      </div>
      <div id="whFields" style="${tgShown ? "display:none" : ""}">
        <div class="field"><label>${t("URL вебхука")}</label><input type="text" id="whUrl" value="${esc(s.notify_webhook_url || "")}" placeholder="https://…"></div>
      </div>
      <div class="field"><label>${t("Минимальная важность")}</label><select id="notifyMinSev">
        ${opt("notify_min_sev", "info", t("Любая"))}${opt("notify_min_sev", "low", t("Низкая и выше"))}${opt("notify_min_sev", "medium", t("Средняя и выше"))}${opt("notify_min_sev", "high", t("Только высокая"))}
      </select></div>
      <div class="hint">${t("Текстовые поля удобнее заполнять с телефона или ПК по адресу прибора (см. вкладку «Прибор»).")}</div>
      <button class="btn-sec" id="setTest" style="width:100%;margin-top:12px"><span class="ic">${I.alert}</span>${t("Отправить тест")}</button>
    </div>

    <div class="set-section">
      <div class="set-head">${I.key}<span>${t("Свои заводские пароли")}</span></div>
      <div class="hint">${t("При проверке паролей прибор также пробует эти пары на веб-панелях устройств (HTTP Basic-auth, по одной попытке). Добавляйте сюда дефолтные логины новых устройств — без изменения кода.")}</div>
      <div class="pw-head"><span>${t("Устройство")}</span><span>${t("Логин")}</span><span>${t("Пароль")}</span><span></span></div>
      <div id="pwTable">${pwRows(s.pw_custom || [])}</div>
      <button class="pw-add" id="pwAdd">${t("+ Добавить строку")}</button>
    </div>

    <div class="set-section">
      <div class="set-head">${I.volume}<span>${t("Звук")}</span></div>
      <div class="hint">${t("Активный buzzer на приборе (GPIO18). Каждый сигнал — свой ритм, чтобы отличать на слух.")}</div>
      <div class="switch-row"><span>${t("Звук при нажатии")}</span><label class="switch-tap"><input type="checkbox" id="soundClick" ${s.sound_click ? "checked" : ""}><span class="switch"></span></label></div>
      <div class="switch-row"><span>${t("Звук о завершении сканирования")}</span><label class="switch-tap"><input type="checkbox" id="soundDone" ${s.sound_done ? "checked" : ""}><span class="switch"></span></label></div>
      <div class="switch-row"><span>${t("Звук загрузки системы")}</span><label class="switch-tap"><input type="checkbox" id="soundBoot" ${s.sound_boot ? "checked" : ""}><span class="switch"></span></label></div>
    </div>

    <div class="set-section">
      <div class="set-head">${I.radar}<span>${t("Параметры сканера (nmap)")}</span></div>
      <div class="hint">${t("Ограничения нагрузки под мощность прибора. Меньше — легче и бережнее к слабому железу, но медленнее. 0 — без ограничения (по умолчанию nmap).")}</div>
      <div class="field"><label>${t("Макс. параллелизм (одновременные пробы)")}</label><input type="number" id="nmapParallelism" min="0" max="256" value="${esc(s.nmap_max_parallelism)}"></div>
      <div class="field"><label>${t("Макс. повторов зонда")}</label><input type="number" id="nmapRetries" min="0" max="10" value="${esc(s.nmap_max_retries)}"></div>
      <div class="field"><label>${t("Таймаут на хост, сек (0 — без)")}</label><input type="number" id="nmapHostTimeout" min="0" max="3600" value="${esc(s.nmap_host_timeout)}"></div>
      <div class="switch-row"><span>${t("Определение ОС")}</span><label class="switch-tap"><input type="checkbox" id="nmapOsDetect" ${s.nmap_os_detect ? "checked" : ""}><span class="switch"></span></label></div>
      <div class="hint">${t("nmap -O: точнее тип устройства, но заметно дольше на каждый хост (доп. зонды и калибровка таймингов). По умолчанию выключено.")}</div>
    </div>

    <div class="btn-row">
      <button class="hero" id="setSave" style="width:auto;padding:14px 22px">${t("Сохранить")}</button>
    </div>
    <div id="setMsg" class="set-msg"></div>

    <div class="set-section" style="margin-top:14px">
      <div class="set-head">${I.target}<span>${t("Калибровка экрана")}</span></div>
      <div class="hint">${t("Нужна один раз — если касание промахивается мимо точки. Запуск только по нажатию на иконку, чтобы не задеть случайно при сохранении настроек.")}</div>
      <div class="hero hero-iconclick" id="calibBtn" style="margin-top:10px;background:linear-gradient(135deg,#7c3aed,#db2777);box-shadow:0 10px 30px rgba(219,39,119,.25)">
        <span class="ic scan-hit" id="calibIcon" role="button" tabindex="0" aria-label="${esc(t("Запустить калибровку экрана"))}">${I.target}</span>
        <span>${t("Калибровка тача")}<span class="sub">${t("5 точек · нажмите на иконку")}</span></span>
      </div>
    </div>
  </div>`;
}

function pwRows(list) {
  if (!list || !list.length) return `<div class="pw-empty">${t("Пока пусто — добавьте строку ниже.")}</div>`;
  return list.map((e, i) => `<div class="pw-row" data-i="${i}">
    <input type="text" class="pw-name" value="${esc(e.name || "")}" placeholder="${esc(t("роутер X"))}">
    <input type="text" class="pw-user" value="${esc(e.user || "")}" placeholder="admin">
    <input type="text" class="pw-pass" value="${esc(e.password || "")}" placeholder="admin">
    <button class="pw-del" data-i="${i}" aria-label="${esc(t("Удалить"))}">✕</button>
  </div>`).join("");
}

function collectSettings() {
  const val = (id) => { const e = $("#" + id); return e ? e.value : undefined; };
  const chk = (id) => { const e = $("#" + id); return e ? e.checked : undefined; };
  const pw_custom = [...document.querySelectorAll(".pw-row")].map((r) => ({
    name: r.querySelector(".pw-name").value.trim(),
    user: r.querySelector(".pw-user").value.trim(),
    password: r.querySelector(".pw-pass").value,
  })).filter((e) => e.user || e.password);
  return {
    lang: state.lang,
    sched_enabled: chk("schedEnabled"),
    sched_interval_min: parseInt(val("schedInterval"), 10),
    notify_enabled: chk("notifyEnabled"),
    notify_channel: val("notifyChannel"),
    notify_telegram_token: val("tgToken"),
    notify_telegram_chat: val("tgChat"),
    notify_webhook_url: val("whUrl"),
    notify_min_sev: val("notifyMinSev"),
    alert_unknown: chk("alertUnknown"),
    scan_subnets: val("scanSubnets"),
    nmap_max_parallelism: parseInt(val("nmapParallelism"), 10) || 0,
    nmap_max_retries: parseInt(val("nmapRetries"), 10) || 0,
    nmap_host_timeout: parseInt(val("nmapHostTimeout"), 10) || 0,
    nmap_os_detect: chk("nmapOsDetect"),
    sound_click: chk("soundClick"),
    sound_done: chk("soundDone"),
    sound_boot: chk("soundBoot"),
    pw_custom,
  };
}

// Читаем строки паролей из DOM, НЕ выбрасывая пустые (путь редактирования).
function pwRowsRaw() {
  return [...document.querySelectorAll(".pw-row")].map((r) => ({
    name: r.querySelector(".pw-name").value,
    user: r.querySelector(".pw-user").value,
    password: r.querySelector(".pw-pass").value,
  }));
}

// Добавление/удаление строк паролей: сначала захватываем всю форму, чтобы несохранённые
// правки в других полях пережили перерисовку, затем меняем список и перерисовываем.
function pwAdd() {
  const s = collectSettings();
  s.pw_custom = [...pwRowsRaw(), { name: "", user: "", password: "" }];
  state.settings = { ...state.settings, ...s };
  show("settings");
}
function pwDel(i) {
  const s = collectSettings();
  const arr = pwRowsRaw();
  arr.splice(i, 1);
  s.pw_custom = arr;
  state.settings = { ...state.settings, ...s };
  show("settings");
}

function setMsg(t, cls) { const e = $("#setMsg"); if (e) { e.textContent = t; e.className = "set-msg " + (cls || ""); } }

async function saveSettings() {
  try {
    state.settings = await api("/api/settings", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify(collectSettings()),
    });
    setMsg(t("Сохранено."), "ok");
    return true;
  } catch { setMsg(t("Ошибка сохранения."), "err"); return false; }
}

async function testNotify() {
  if (!(await saveSettings())) return;
  setMsg(t("Отправка теста…"), "");
  try {
    const r = await api("/api/notify/test", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" });
    if (r.ok) setMsg(t("Тест отправлен — проверьте канал."), "ok");
    else setMsg(t("Не удалось: ") + (r.error || t("ошибка")), "err");
  } catch { setMsg(t("Не удалось отправить тест."), "err"); }
}

// Переключение языка из настроек: сохранить, обновить всё без перезагрузки.
async function setLang(lang) {
  if (lang === state.lang) return;
  // Находки пишутся в БД на языке интерфейса (перевод при сканировании), поэтому
  // смена языка оставила бы старые находки на прежнем языке — сбрасываем их.
  if (state.findings.length) {
    confirmRun(
      t("Сменить язык"),
      t("Результаты поиска записаны на текущем языке и будут сброшены. Запустите сканирование заново после смены языка."),
      () => applyLang(lang, true),
      t("Сбросить и сменить"));
    return;
  }
  applyLang(lang, false);
}

async function applyLang(lang, resetFindings) {
  const cur = collectSettings();           // сохранить несохранённые правки формы
  cur.lang = lang;
  state.lang = lang;
  state.settings = { ...state.settings, ...cur };
  document.documentElement.lang = lang;
  try {
    await api("/api/settings", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify(cur),
    });
    if (resetFindings) {
      await api("/api/findings/clear", { method: "POST" });  // без категории — все
      await refreshData();
    }
  } catch { /* язык всё равно применён в интерфейсе */ }
  _reportStale = true;                     // отчёт (iframe) перегенерировать на новом языке
  renderTabs();
  show("settings");                        // перерисовать настройки на новом языке
  setStatus(); renderBattery(); renderHealth();
}

function editDevice(ip) {
  const h = state.hosts.find((x) => x.ip === ip) || { ip };
  const ov = document.createElement("div");
  ov.style.cssText = "position:fixed;inset:0;z-index:90;background:rgba(6,10,16,.72);display:flex;align-items:center;justify-content:center;padding:24px";
  ov.innerHTML = `
    <div style="background:#141c2b;border:1px solid #2b3a57;border-radius:16px;max-width:460px;width:100%;padding:22px;display:flex;flex-direction:column;gap:14px">
      <div style="font-size:18px;font-weight:800;color:var(--sky)">${esc(h.name || h.hostname || h.ip)}</div>
      <div class="field"><label>${t("Имя устройства")}</label><input type="text" id="edName" value="${esc(h.name || "")}" placeholder="${esc(h.hostname || h.vendor || t("например, Телефон Ани"))}"></div>
      <div class="switch-row"><span>${t("Это моё устройство (доверенное)")}</span><label class="switch-tap"><input type="checkbox" id="edKnown" ${h.known ? "checked" : ""}><span class="switch"></span></label></div>
      <div style="font-size:13px;color:var(--muted)">${esc(h.ip)}${h.mac ? " · " + esc(h.mac) : ""}${h.vendor ? " · " + esc(h.vendor) : ""}</div>
      <div style="display:flex;gap:12px;justify-content:flex-end;margin-top:4px">
        <button class="hero" id="edCancel" style="width:auto;padding:12px 20px;background:#1b2536;box-shadow:none">${t("Отмена")}</button>
        <button class="hero" id="edSave" style="width:auto;padding:12px 20px">${t("Сохранить")}</button>
      </div>
    </div>`;
  document.body.appendChild(ov);
  ov.querySelector("#edCancel").addEventListener("click", () => ov.remove());
  ov.querySelector("#edSave").addEventListener("click", async () => {
    const name = ov.querySelector("#edName").value;
    const known = ov.querySelector("#edKnown").checked;
    try {
      await api("/api/hosts/" + encodeURIComponent(ip), {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name, known }),
      });
    } catch { /* игнорируем */ }
    ov.remove();
    await refreshData();
    show("devices");
  });
}

function devName(ip) {
  const h = state.hosts.find((x) => x.ip === ip);
  if (!h) return "";
  if (h.name || h.hostname) return h.name || h.hostname;
  return h.dtype && h.dtype !== "device" ? dtypeRu(h.dtype) : "";  // запасной вариант — тип устройства
}

function findingCard(f) {
  const sev = ["high", "medium", "low"].includes(f.severity) ? f.severity : "low";
  const name = f.severity === "info" ? t("Инфо") : t({ high: "Высокий", medium: "Средний", low: "Низкий" }[sev]);
  const dn = f.ip ? devName(f.ip) : "";
  const head = (dn ? `<b style="color:var(--sky)">${esc(dn)}</b> · ` : "") + (f.ip ? esc(f.ip) + " · " : "");
  return `<div class="card sev ${sev}">
    <div class="body">
      <div style="display:flex;align-items:center;gap:10px;margin-bottom:4px">
        <span class="sev-tag ${sev}">${name}</span>
        <span class="l1">${esc(f.title)}</span>
      </div>
      <div class="l2" style="white-space:normal">${head}${esc(f.detail || "")}</div>
      ${f.recommendation ? `<div class="rec">→ ${esc(f.recommendation)}</div>` : ""}
    </div>
  </div>`;
}

// Находки сгруппированы под заголовком по категориям, чтобы каждая была привязана к
// модулю, из которого пришла.
const FIND_ORDER = ["Уязвимость", "Пароль", "Опасный сервис", "IoT", "SNMP", "Роутер", "Wi-Fi", "WPS", "Deauth", "MITM", "Устройство", "Папки", "Принтеры", "Камеры", "DNS", "UDP", "Экспозиция", "Скорость", "Изменение"];
const FIND_ICON = { "Уязвимость": "bug", "Пароль": "key", "Опасный сервис": "alert", "IoT": "bug", "SNMP": "folderkey", "Роутер": "router", "Wi-Fi": "wifi", "WPS": "lock", "Deauth": "shield", "MITM": "shieldalert", "Устройство": "devices", "Папки": "folderusers", "Принтеры": "printer", "Камеры": "cctv", "DNS": "globe", "UDP": "globe", "Экспозиция": "globecheck", "Скорость": "activity", "Изменение": "diff" };

function viewFindings() {
  if (!state.findings.length) return emptyBlock(I.check, t("Проблем не найдено"), t("Запустите анализ, чтобы проверить сеть."));
  const groups = {};
  state.findings.forEach((f) => { const c = f.category || "Прочее"; (groups[c] = groups[c] || []).push(f); });
  const cats = [...FIND_ORDER.filter((c) => groups[c]), ...Object.keys(groups).filter((c) => !FIND_ORDER.includes(c))];
  const html = cats.map((c) =>
    `<div class="find-group"><div class="find-head">${I[FIND_ICON[c]] || I.alert}<span>${esc(t(c))} — ${groups[c].length}</span></div>${groups[c].map(findingCard).join("")}</div>`).join("");
  return `<div class="wrap"><div class="section-title">${I.alert}<span>${t("Находки")} — ${state.findings.length}</span></div>${html}</div>`;
}

function openModule(key) { state.module = key; show("module"); }

async function clearModuleHistory(cats) {
  const list = Array.isArray(cats) ? cats : [cats];
  try {
    for (const c of list)
      await api("/api/findings/clear", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ category: c }),
      });
    toast(t("История очищена"));
  } catch { toast(t("Не удалось очистить")); }
  await refreshData();
  _reportStale = true;
  if (state.tab === "module") show("module");
}

// Очищаем весь список устройств И порты этих устройств — без устройств сохранённый
// список портов бессмыслен. Заполняется заново сканированием сети.
async function clearDevices() {
  try {
    await api("/api/devices/clear", { method: "POST" });
    toast(t("Список очищен"));
  } catch { toast(t("Не удалось очистить")); }
  await refreshData();
  _reportStale = true;
  if (state.tab === "devices") show("devices");
}

/* ---------- визуализация скорости интернета ---------- */
// относительное время, кратко по-русски, из секунд эпохи
function fmtAgo(ts) {
  if (!ts) return "";
  const s = Math.max(0, Math.floor(Date.now() / 1000 - ts));
  if (s < 60) return t("только что");
  const m = Math.floor(s / 60);
  if (m < 60) return `${m} ${t("мин назад")}`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h} ${t("ч назад")}`;
  const d = Math.floor(h / 24);
  return `${d} ${t("дн назад")}`;
}

// цвет качества для плиток задержки
function speedQuality(kind, v) {
  if (v == null) return "var(--muted)";
  if (kind === "ping")   return v < 30 ? "var(--green)" : (v < 80 ? "var(--orange)" : "var(--red)");
  if (kind === "jitter") return v < 10 ? "var(--green)" : (v < 30 ? "var(--orange)" : "var(--red)");
  if (kind === "loss")   return v < 1  ? "var(--green)" : (v < 3  ? "var(--orange)" : "var(--red)");
  return "var(--muted)";
}

// округляем шкалу полос вверх до читаемого потолка (Мбит/с)
function niceScale(v) {
  const steps = [10, 25, 50, 100, 200, 300, 500, 750, 1000];
  for (const s of steps) if (v <= s) return s;
  return Math.ceil(v / 500) * 500;
}

function speedBar(label, val, unit, color, scale) {
  const pct = (val != null && scale > 0) ? Math.max(2, Math.min(100, val / scale * 100)) : 0;
  const txt = (val != null) ? val.toFixed(1) : "—";
  return `<div class="spd-bar">
    <div class="spd-bar-head"><span>${label}</span><span class="spd-val" style="color:${color}">${txt}<small>${unit}</small></span></div>
    <div class="spd-track"><div class="spd-fill" style="width:${pct}%;background:${color}"></div></div>
    <div class="spd-scale"><span>0</span><span>${scale} ${unit}</span></div>
  </div>`;
}

// сгруппированные полосы приём/передача по последним запускам
function speedHistChart(hist) {
  const h = (hist || []).filter((e) => e.down != null || e.up != null).slice(-14);
  if (h.length < 2) return "";
  const maxV = Math.max(...h.flatMap((e) => [e.down || 0, e.up || 0]), 1);
  const W = 300, H = 92, pad = 4;
  const slot = (W - 2 * pad) / h.length;
  const bw = Math.max(3, slot / 2 - 2);
  let bars = "";
  h.forEach((e, i) => {
    const x = pad + i * slot + (slot / 2 - bw - 1);
    const dh = (e.down || 0) / maxV * (H - 2 * pad);
    const uh = (e.up || 0) / maxV * (H - 2 * pad);
    bars += `<rect x="${x.toFixed(1)}" y="${(H - pad - dh).toFixed(1)}" width="${bw.toFixed(1)}" height="${Math.max(0, dh).toFixed(1)}" rx="1.5" fill="var(--green)"/>`;
    bars += `<rect x="${(x + bw + 1).toFixed(1)}" y="${(H - pad - uh).toFixed(1)}" width="${bw.toFixed(1)}" height="${Math.max(0, uh).toFixed(1)}" rx="1.5" fill="var(--sky)"/>`;
  });
  return `<svg class="spd-hist" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none">${bars}</svg>`;
}

function speedPanel() {
  const sp = state.speed || {};
  const last = sp.last;
  const hist = sp.history || [];
  if (!last) return "";
  const allV = [...hist, last].flatMap((e) => [e.down || 0, e.up || 0]);
  const scale = niceScale(Math.max(...allV, 1));
  const tiles = [
    ["Пинг", last.ping, t("мс"), speedQuality("ping", last.ping)],
    ["Джиттер", last.jitter, t("мс"), speedQuality("jitter", last.jitter)],
    ["Потери", last.loss, "%", speedQuality("loss", last.loss)],
  ].map(([l, v, u, c]) =>
    `<div class="spd-tile"><div class="spd-tile-v" style="color:${c}">${v != null ? v : "—"}<small>${u}</small></div><div class="spd-tile-l">${t(l)}</div></div>`).join("");
  const chart = speedHistChart(hist);
  const mbit = t("Мбит/с");
  return `<div class="spd-panel">
    ${speedBar(t("Загрузка ↓"), last.down, mbit, "var(--green)", scale)}
    ${speedBar(t("Отдача ↑"), last.up, mbit, "var(--sky)", scale)}
    <div class="spd-tiles">${tiles}</div>
    ${chart ? `<div class="spd-chart-wrap"><div class="spd-chart-head"><span>${t("Динамика")}</span><div class="spd-legend"><span><i style="background:var(--green)"></i>${t("загрузка")}</span><span><i style="background:var(--sky)"></i>${t("отдача")}</span></div></div>${chart}</div>` : ""}
    ${last.ts ? `<div class="spd-when">${t("Последний замер: ")}${fmtAgo(last.ts)}</div>` : ""}
  </div>`;
}

// Страница модуля: показывает ПОСЛЕДНИЕ результаты этого модуля и кнопку запуска
// (или повтора) его скана — нажатие на плитку никогда не запускает скан неожиданно.
function viewModule(key) {
  const m = MODULES.find((x) => x.key === key);
  if (!m) return viewDashboard();
  const items = modFindings(m);
  const scanning = state.scanning;
  const btn = scanning
    ? `<span class="ic">${I.radar}</span><span>${t("Идёт сканирование…")}</span>`
    : `<span class="ic">${I.radar}</span><span>${items.length ? t("Пересканировать") : t("Сканировать")}<span class="sub">${esc(t(m.sub))}</span></span>`;
  const panel = (key === "speed") ? speedPanel() : "";
  const body = items.length
    ? panel + items.map(findingCard).join("")
    : (panel || `<div class="empty">${I[m.icon]}<div style="font-size:17px;font-weight:700;margin-top:10px">${t("Пока нет данных")}</div><div style="margin-top:6px">${t("Нажмите «Сканировать», чтобы проверить.")}</div></div>`);
  const clearBtn = (items.length && !scanning)
    ? `<button class="btn-sec" id="modClear"><span class="ic">${I.trash}</span><span>${t("Очистить историю")}</span></button>`
    : "";
  const udpBtn = (key === "dns" && !scanning)
    ? `<button class="btn-sec" id="udpScan" ${netDown() ? "disabled" : ""}><span class="ic">${I.radar}</span><span>${t("UDP-скан портов")}</span></button>`
    : "";
  return `<div class="wrap">
    <div class="mod-top">
      <button class="mod-back" id="modBack" aria-label="${esc(t("Назад"))}">${I.chevron}</button>
      <div class="section-title" style="margin:0">${I[m.icon]}<span>${esc(t(m.title))}${items.length ? ` — ${items.length}` : ""}</span></div>
    </div>
    <div class="mod-actions">
      <button class="hero" id="modScan" ${(scanning || netDown()) ? "disabled" : ""}>${btn}</button>
      ${udpBtn}
      ${clearBtn}
    </div>
    ${body}
  </div>`;
}

/* ---------- страница подключения Wi-Fi ---------- */
function openWifiNet() {
  state.wifi.sel = null; state.wifi.msg = ""; state.wifi.err = false;
  show("wifinet");
  loadWifi();
}

async function loadWifi() {
  state.wifi.loading = true;
  if (state.tab === "wifinet") show("wifinet");
  try {
    const [st, ls] = await Promise.all([api("/api/wifi/status"), api("/api/wifi/list")]);
    state.wifi.status = st;
    state.wifi.nets = (ls && ls.networks) || [];
  } catch { state.wifi.msg = t("Не удалось получить список сетей"); state.wifi.err = true; }
  state.wifi.loading = false;
  if (state.tab === "wifinet") show("wifinet");
}

function signalBars(signal) {
  const n = Math.max(1, Math.min(4, Math.ceil((signal || 0) / 25)));
  let b = "";
  for (let i = 1; i <= 4; i++) b += `<i class="${i <= n ? "on" : ""}" style="height:${4 + i * 3}px"></i>`;
  return `<span class="net-bars">${b}</span>`;
}

function viewWifiNet() {
  const w = state.wifi;
  const ws = w.status;
  const statusBlock = `<div class="wifi-status">
    <span class="ws-dot ${ws && ws.connected ? "on" : "off"}"></span>
    <div class="ws-text">
      <b>${ws && ws.connected ? esc(ws.ssid) : t("Не подключено")}</b>
      <span>${ws && ws.connected ? `${t("сигнал ")}${ws.signal}%${ws.ip ? " · " + esc(ws.ip) : ""}` : t("выберите сеть ниже")}</span>
    </div>
  </div>`;
  const msg = w.msg ? `<div class="set-msg ${w.err ? "err" : "ok"}">${esc(w.msg)}</div>` : "";
  let list;
  if (w.loading) {
    list = `<div class="empty">${I.wifi}<div style="margin-top:10px">${t("Поиск сетей…")}</div></div>`;
  } else if (!w.nets.length) {
    list = `<div class="empty">${I.wifi}<div style="font-size:17px;font-weight:700;margin-top:10px">${t("Сети не найдены")}</div><div style="margin-top:6px">${t("Нажмите «Обновить», чтобы искать снова.")}</div></div>`;
  } else {
    list = w.nets.map((n) => {
      if (w.sel === n.ssid) {
        return `<div class="net-connect">
          <div class="nc-title">${esc(n.ssid)}</div>
          ${n.secured
            ? `<input type="password" id="wifiPass" placeholder="${esc(t("пароль сети"))}" autocomplete="off">`
            : `<div class="hint">${t("Открытая сеть — пароль не нужен.")}</div>`}
          <div class="btn-row" style="margin:0">
            <button class="hero" id="wifiGo" ${w.busy ? "disabled" : ""} style="width:auto;padding:12px 20px">${w.busy ? t("Подключение…") : t("Подключиться")}</button>
            <button class="hero" id="wifiCancel" style="width:auto;padding:12px 20px;background:#1b2536;box-shadow:none">${t("Отмена")}</button>
          </div>
        </div>`;
      }
      return `<button class="net ${n.active ? "active" : ""}" data-ssid="${esc(n.ssid)}" data-sec="${n.secured ? 1 : 0}">
        <span class="net-ssid">${esc(n.ssid)}</span>
        <span class="net-meta">${n.active ? t("подключено · ") : ""}${n.secured ? `<span class="net-lock">${I.lock}</span>` : t("открытая")}${signalBars(n.signal)}</span>
      </button>`;
    }).join("");
  }
  return `<div class="wrap">
    <div class="mod-top">
      <button class="mod-back" id="wifiBack" aria-label="${esc(t("Назад"))}">${I.chevron}</button>
      <div class="section-title" style="margin:0">${I.wifi}<span>${t("Подключение к Wi-Fi")}</span></div>
    </div>
    ${statusBlock}
    ${msg}
    <button class="hero" id="wifiRefresh" ${w.loading ? "disabled" : ""} style="margin:4px 0 12px;background:#334155;box-shadow:none"><span class="ic">${I.refresh}</span><span>${t("Обновить список")}</span></button>
    ${list}
  </div>`;
}

function selectNet(ssid, secured) {
  state.wifi.sel = ssid; state.wifi.msg = ""; state.wifi.err = false;
  show("wifinet");
  if (secured) { const p = $("#wifiPass"); if (p) p.focus(); }
  else connectWifi(ssid, "");
}

async function connectWifi(ssid, password) {
  state.wifi.busy = true; state.wifi.msg = ""; state.wifi.err = false;
  show("wifinet");
  let r;
  try {
    r = await api("/api/wifi/connect", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ssid, password }),
    });
  } catch { r = { ok: false, error: t("нет связи с прибором") }; }
  state.wifi.busy = false;
  if (r && r.ok) {
    state.wifi.sel = null;
    state.wifi.msg = state.lang === "en" ? `Connected to "${ssid}".` : "Подключено к «" + ssid + "».";
    state.wifi.err = false;
    toast(t("Wi-Fi подключён"));
    await loadWifi();           // обновляем статус + список
    await refreshData();        // подсеть/ip могли измениться
  } else {
    state.wifi.msg = (state.lang === "en" ? "Failed to connect: " : "Не удалось подключиться: ") + ((r && r.error) || t("ошибка"));
    state.wifi.err = true;
    show("wifinet");
  }
}

/* ---------- журнал сканирования ---------- */
function openLogs() { show("logs"); loadLogs(); }

async function loadLogs() {
  state.logsLoading = true;
  try {
    const r = await api("/api/logs");
    state.logs = (r && r.lines) || [];
  } catch { /* оставляем прежнее */ }
  state.logsLoading = false;
  if (state.tab === "logs") { show("logs"); const v = $("#view"); if (v) v.scrollTop = v.scrollHeight; }
}

async function clearLogs() {
  try { await api("/api/logs/clear", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" }); } catch { /* игнорируем */ }
  state.logs = [];
  if (state.tab === "logs") show("logs");
}

function openChannels() {
  state.channels.loaded = false;
  show("channels");
  loadChannels();
}

async function loadChannels() {
  state.channels.loading = true;
  if (state.tab === "channels") show("channels");
  try {
    const r = await api("/api/wifi/channels");
    state.channels.nets = (r && r.networks) || [];
    state.channels.err = false;
  } catch { state.channels.nets = []; state.channels.err = true; }
  state.channels.loading = false;
  state.channels.loaded = true;
  if (state.tab === "channels") show("channels");
}

function viewChannels() {
  const c = state.channels;
  const back = `<div class="mod-top">
      <button class="mod-back" id="chanBack" aria-label="${esc(t("Назад"))}">${I.chevron}</button>
      <div class="section-title" style="margin:0">${I.chart}<span>${t("Каналы Wi-Fi 2.4 ГГц")}</span></div>
    </div>`;
  const refresh = `<button class="hero" id="chanRefresh" ${c.loading ? "disabled" : ""} style="margin:4px 0 12px;background:#334155;box-shadow:none"><span class="ic">${I.refresh}</span><span>${c.loading ? t("Сканирование эфира…") : t("Обновить")}</span></button>`;
  if (c.loading && !c.nets.length) {
    return `<div class="wrap">${back}${refresh}<div class="empty">${I.chart}<div style="margin-top:10px">${t("Сканирование эфира…")}</div></div></div>`;
  }
  if (c.err) {
    return `<div class="wrap">${back}${refresh}<div class="empty">${I.chart}<div style="font-size:17px;font-weight:700;margin-top:10px">${t("Нет связи с прибором")}</div></div></div>`;
  }
  const nets24 = c.nets.filter((n) => n.chan >= 1 && n.chan <= 14);
  if (!nets24.length) {
    return `<div class="wrap">${back}${refresh}<div class="empty">${I.chart}<div style="font-size:17px;font-weight:700;margin-top:10px">${t("Сети 2.4 ГГц не найдены")}</div><div style="margin-top:6px">${c.nets.length ? t("Рядом только сети 5 ГГц — прибор их не видит.") : t("Нажмите «Обновить».")}</div></div></div>`;
  }
  const byCh = {};
  nets24.forEach((n) => { byCh[n.chan] = (byCh[n.chan] || 0) + 1; });
  const ourCh = (nets24.find((n) => n.active) || {}).chan || null;
  const maxCount = Math.max(...Object.values(byCh), 1);
  const load = {};
  [1, 6, 11].forEach((cc) => { load[cc] = nets24.filter((n) => Math.abs(n.chan - cc) <= 4).length; });
  const best = [1, 6, 11].reduce((a, b) => (load[b] < load[a] ? b : a), 1);
  let rec, warn;
  const en = state.lang === "en";
  if (![1, 6, 11].includes(ourCh)) {
    rec = en
      ? `The device is on channel ${ourCh ?? "?"} — it overlaps with neighbors. In the router settings (2.4 GHz) pick channel ${best}, it's the least busy now.`
      : `Прибор на канале ${ourCh ?? "?"} — он перекрывается с соседними. В настройках роутера (2.4 ГГц) выберите канал ${best}, сейчас он наименее занят.`;
    warn = true;
  } else if (ourCh !== best && load[ourCh] - load[best] >= 2) {
    rec = en
      ? `Channel ${best} is freer than your ${ourCh} right now — you can switch the router to it.`
      : `Канал ${best} сейчас свободнее вашего ${ourCh} — можно переключить роутер на него.`;
    warn = true;
  } else {
    rec = en
      ? `Channel ${ourCh} is a good choice — no need to change.`
      : `Канал ${ourCh} выбран удачно — менять не нужно.`;
    warn = false;
  }
  const recColor = warn ? "var(--orange)" : "var(--green)";
  const bars = [];
  for (let ch = 1; ch <= 13; ch++) {
    const n = byCh[ch] || 0;
    const h = n ? Math.round(14 + 86 * n / maxCount) : 4;
    const isOur = ch === ourCh;
    const col = isOur ? "var(--violet)" : (ch === best ? "var(--green)" : "var(--sky)");
    bars.push(`<div class="chan-col"><div class="chan-bar-wrap"><div class="chan-bar" style="height:${h}%;background:${col}">${n ? `<span class="chan-n">${n}</span>` : ""}</div></div><div class="chan-x ${isOur ? "our" : ""}">${ch}</div></div>`);
  }
  const triple = [1, 6, 11].map((cc) => `${cc}: ${load[cc]}`).join("  ·  ");
  const sorted = [...nets24].sort((a, b) => a.chan - b.chan || b.signal - a.signal);
  const rows = sorted.map((n) => `<div class="chan-net ${n.active ? "our" : ""}"><span class="cn-ch">${n.chan}</span><span class="cn-ssid">${esc(n.ssid || t("(скрытая)"))}${n.active ? ` <span class="cn-badge">${t("вы здесь")}</span>` : ""}</span><span class="cn-sig">${signalBars(n.signal)}</span></div>`).join("");
  return `<div class="wrap">
    ${back}
    ${refresh}
    <div style="border:1px solid ${recColor};background:color-mix(in srgb, ${recColor} 12%, transparent);color:#e7edf5;border-radius:12px;padding:12px 14px;margin:0 0 14px;font-size:14.5px">${esc(rec)}</div>
    <div class="chan-chart">${bars.join("")}</div>
    <div class="hint" style="text-align:center;margin:2px 0 14px">${t("Высота столбца — число сетей на канале. ")}<span style="color:var(--violet)">${t("фиолетовый")}</span>${t(" — ваш, ")}<span style="color:var(--green)">${t("зелёный")}</span>${t(" — рекомендуемый.")}</div>
    <div class="card" style="flex-direction:column;align-items:stretch;gap:2px;margin-bottom:14px">
      <div class="info-row"><span>${t("Нагрузка 1 / 6 / 11 (с перекрытием)")}</span><b>${triple}</b></div>
      <div class="info-row" style="border:none"><span>${t("Всего сетей 2.4 ГГц")}</span><b>${nets24.length}</b></div>
    </div>
    <div class="section-title" style="font-size:16px">${I.wifi}<span>${t("Сети по каналам")}</span></div>
    <div class="chan-list">${rows}</div>
  </div>`;
}

function viewLogs() {
  const lines = state.logs.length
    ? state.logs.map((l) =>
        `<div class="log-line"><span class="log-t">${esc(l.t)}</span>${l.cat ? `<span class="log-cat">${esc(t(l.cat))}</span>` : ""}<span class="log-msg">${esc(l.msg)}</span></div>`).join("")
    : `<div class="empty">${I.list}<div style="font-size:17px;font-weight:700;margin-top:10px">${t("Журнал пуст")}</div><div style="margin-top:6px">${t("Запустите любой анализ — здесь появятся подробности: какие панели и порты проверялись и что обнаружено.")}</div></div>`;
  return `<div class="wrap">
    <div class="mod-top">
      <button class="mod-back" id="logBack" aria-label="${esc(t("Назад"))}">${I.chevron}</button>
      <div class="section-title" style="margin:0">${I.list}<span>${t("Журнал анализа")}</span></div>
    </div>
    <div class="btn-row" style="margin:4px 0 12px">
      <button class="hero" id="logRefresh" style="width:auto;padding:12px 18px;background:#334155;box-shadow:none"><span class="ic">${I.refresh}</span><span>${t("Обновить")}</span></button>
      <button class="hero" id="logClear" style="width:auto;padding:12px 18px;background:#1b2536;box-shadow:none">${t("Очистить")}</button>
    </div>
    <div class="logbox">${lines}</div>
  </div>`;
}

function viewAbout() {
  const i = state.info || {};
  const ws = state.wifi.status;
  return `<div class="wrap">
    <div class="section-title">${I.info}<span>${t("О приборе")}</span></div>
    <div class="card" style="flex-direction:column;align-items:flex-start;gap:10px">
      <div>${t("Открыть с телефона или ПК в этой сети:")}</div>
      <div class="addr">http://${esc(i.ip || "—")}:${esc(i.port || "")}</div>
      ${i.pin ? `<div style="margin-top:6px">${t("PIN для доступа из сети:")}</div><div class="addr">${esc(i.pin)}</div>` : ""}
    </div>
    <div class="card" style="flex-direction:column;align-items:stretch">
	  <div class="info-row"><span>${t("Автор")}</span><b>Gudrat Mehdiyev</b></div>
      <div class="info-row"><span>${t("Версия")}</span><b>${esc(i.version || "—")}</b></div>
      <div class="info-row"><span>${t("Движок")}</span><b>${i.nmap ? "nmap" : t("демо (нет nmap)")}</b></div>
      <div class="info-row" style="border:none"><span>${t("Сеть Wi-Fi")}</span><b>${ws && ws.connected ? esc(ws.ssid) : "—"}</b></div>
    </div>
    <button class="hero" id="logsBtn" style="background:#334155;box-shadow:none"><span class="ic">${I.list}</span><span>${t("Журнал анализа")}<span class="sub">${t("что прибор делал и что обнаружил")}</span></span></button>
    <button class="hero" id="poweroffBtn" style="margin-top:4px;background:linear-gradient(135deg,#b91c1c,#7f1d1d);box-shadow:0 10px 30px rgba(185,28,28,.25)"><span class="ic">${I.power}</span><span>${t("Выключить прибор")}<span class="sub">${t("корректно завершить перед снятием питания")}</span></span></button>
    <div class="empty" style="padding:16px">${t("Оборонительный аудит только своей сети.")}</div>
  </div>`;
}

function emptyBlock(icon, title, sub) {
  return `<div class="wrap"><div class="empty">${icon}<div style="font-size:17px;font-weight:700;margin-top:10px">${title}</div><div style="margin-top:6px">${sub}</div></div></div>`;
}

/* ---------- подключение обработчиков ---------- */
function wire() {
  const scanIcon = $("#scanIcon");
  if (scanIcon) {
    const runScan = () => { if (!state.scanning) startScan("discovery"); };
    scanIcon.addEventListener("click", runScan);
    scanIcon.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); runScan(); } });
  }
  const fullIcon = $("#fullIcon");
  if (fullIcon) {
    const runFull = () => {
      if (state.scanning) return;
      confirmRun(t("Полное сканирование"),
        t("Стереть все найденные данные по всем пунктам (устройства, порты и находки) и выполнить новое полное сканирование сети? Включает проверку внешней экспозиции — прибор узнает ваш публичный IP через внешний STUN-сервер (наружу уходит только запрос адреса, без имени и данных)."),
        () => startScan("full_reset"), t("Сканировать"));
    };
    fullIcon.addEventListener("click", runFull);
    fullIcon.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); runFull(); } });
  }
  document.querySelectorAll(".row-hit").forEach((t) => t.addEventListener("click", () => {
    const m = MODULES.find((x) => x.key === t.dataset.mod);
    if (!m) return;
    if (m.key === "channels") { openChannels(); return; }
    if (m.go) { show(m.go); return; }
    openModule(m.key);   // открываем страницу модуля с последними данными; скан внутри
  }));
  const calibIcon = $("#calibIcon");
  if (calibIcon) {
    const askCalib = () => confirmRun(t("Калибровка тача"),
      t("Экран перейдёт в режим калибровки: 5 точек касания. Продолжить?"),
      startCalibration, t("Начать"));
    calibIcon.addEventListener("click", askCalib);
    calibIcon.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); askCalib(); } });
  }

  // элементы настроек (только на вкладке настроек)
  const ch = $("#notifyChannel");
  if (ch) ch.addEventListener("change", () => {
    const tg = ch.value === "telegram";
    const tgf = $("#tgFields"), whf = $("#whFields");
    if (tgf) tgf.style.display = tg ? "" : "none";
    if (whf) whf.style.display = tg ? "none" : "";
  });
  document.querySelectorAll(".lang-btn").forEach((b) =>
    b.addEventListener("click", () => setLang(b.dataset.lang)));
  const sv = $("#setSave"); if (sv) sv.addEventListener("click", saveSettings);
  const ts = $("#setTest"); if (ts) ts.addEventListener("click", testNotify);
  const pa = $("#pwAdd"); if (pa) pa.addEventListener("click", pwAdd);
  document.querySelectorAll(".pw-del").forEach((b) =>
    b.addEventListener("click", () => pwDel(parseInt(b.dataset.i, 10))));

  // кнопка скана на странице портов
  const ps = $("#portScan"); if (ps) ps.addEventListener("click", () => { if (state.scanning) return; startScan("ports", "ports"); });
  const ds = $("#deepScan"); if (ds) ds.addEventListener("click", () => {
    if (state.scanning) return;
    confirmRun(t("Глубокий анализ портов"),
      t("Проверит все 65535 TCP-портов на каждом устройстве — находит бэкдоры и админки на нестандартных портах. Идёт заметно дольше обычного скана и обновляет находки «Опасные сервисы». Запустить?"),
      () => startScan("deep_ports", "ports"), t("Запустить"));
  });

  // кнопки правки устройства (только на вкладке устройств)
  document.querySelectorAll(".dev-edit").forEach((b) =>
    b.addEventListener("click", () => editDevice(b.dataset.edit)));
  const dc = $("#devClear"); if (dc) dc.addEventListener("click", () => {
    if (state.scanning) return;
    confirmRun(t("Очистить список"),
      t("Удалить все найденные устройства и их открытые порты? Список заполнится заново при следующем сканировании сети."),
      clearDevices, t("Очистить"));
  });

  // страница модуля: назад + скан/пересканировать
  const mb = $("#modBack"); if (mb) mb.addEventListener("click", () => show("dashboard"));
  const mscan = $("#modScan"); if (mscan) mscan.addEventListener("click", () => {
    if (state.scanning) return;
    const m = MODULES.find((x) => x.key === state.module);
    if (!m) return;
    if (m.warn) { confirmRun(m.title, m.warn, () => startScan(m.scan, "module")); return; }
    startScan(m.scan, "module");
  });
  const udp = $("#udpScan"); if (udp) udp.addEventListener("click", () => {
    if (state.scanning) return;
    startScan("udp_scan", "module");
  });
  const mclr = $("#modClear"); if (mclr) mclr.addEventListener("click", () => {
    if (state.scanning) return;
    const m = MODULES.find((x) => x.key === state.module);
    if (!m || !modCats(m).length) return;
    confirmRun(t("Очистить историю"),
      state.lang === "en"
        ? `Delete the findings of the "${t(m.title)}" module? Data returns on the next scan.`
        : `Удалить найденные записи модуля «${m.title}»? Данные вернутся при следующем сканировании.`,
      () => clearModuleHistory(modCats(m)), t("Очистить"));
  });

  // кнопка остановки (видна во время скана)
  const stop = $("#stopBtn"); if (stop) stop.addEventListener("click", stopScan);

  // журнал сканирования
  const lo = $("#logsBtn"); if (lo) lo.addEventListener("click", openLogs);
  const po = $("#poweroffBtn");
  if (po) po.addEventListener("click", () => confirmRun(
    t("Выключить прибор"),
    t("Корректно завершить работу и выключить прибор? Когда экран погаснет, можно снять питание тумблером."),
    async () => {
      try { await api("/api/poweroff", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" }); } catch {}
      toast(t("Прибор выключается…"));
    }, t("Выключить")));
  const lbk = $("#logBack"); if (lbk) lbk.addEventListener("click", () => show("about"));
  const lrf = $("#logRefresh"); if (lrf) lrf.addEventListener("click", loadLogs);
  const lcl = $("#logClear"); if (lcl) lcl.addEventListener("click", clearLogs);

  // подключение Wi-Fi
  const wo = $("#wifiIcon");
  if (wo) {
    wo.addEventListener("click", openWifiNet);
    wo.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); openWifiNet(); } });
  }
  const wb = $("#wifiBack"); if (wb) wb.addEventListener("click", () => show("settings"));
  const wr = $("#wifiRefresh"); if (wr) wr.addEventListener("click", () => { if (!state.wifi.loading) loadWifi(); });
  const cb = $("#chanBack"); if (cb) cb.addEventListener("click", () => show("dashboard"));
  const cr = $("#chanRefresh"); if (cr) cr.addEventListener("click", () => { if (!state.channels.loading) loadChannels(); });
  document.querySelectorAll(".net").forEach((b) =>
    b.addEventListener("click", () => selectNet(b.dataset.ssid, b.dataset.sec === "1")));
  const wc = $("#wifiCancel"); if (wc) wc.addEventListener("click", () => { state.wifi.sel = null; kbHide(); show("wifinet"); });
  const wg = $("#wifiGo"); if (wg) wg.addEventListener("click", () => {
    if (state.wifi.busy) return;
    const p = $("#wifiPass");
    kbHide();
    connectWifi(state.wifi.sel, p ? p.value : "");
  });
}

/* ---------- калибровка сенсора ---------- */
const CALIB_POINTS = [[0.12, 0.15], [0.88, 0.15], [0.88, 0.85], [0.12, 0.85], [0.5, 0.5]];

function startCalibration() {
  const W = window.innerWidth, H = window.innerHeight;
  const targets = CALIB_POINTS.map(([fx, fy]) => [Math.round(fx * W), Math.round(fy * H)]);
  const collected = [];
  let idx = 0;

  const ov = document.createElement("div");
  ov.id = "calib";
  ov.style.cssText = "position:fixed;inset:0;z-index:100;background:#0a0f18;color:#e7edf5;touch-action:none;overflow:hidden";
  document.body.appendChild(ov);

  function paintTarget() {
    const [x, y] = targets[idx];
    ov.innerHTML = `
      <div style="position:absolute;top:0;left:0;right:0;text-align:center;padding:22px 16px">
        <div style="font-size:19px;font-weight:700">${t("Калибровка тача")}</div>
        <div style="color:#8ea0b8;margin-top:6px">${t("Коснитесь центра прицела пальцем")}</div>
        <div style="color:#38bdf8;font-weight:700;margin-top:8px">${idx + 1} / ${targets.length}</div>
      </div>
      <div style="position:absolute;left:${x}px;top:${y}px;transform:translate(-50%,-50%);width:64px;height:64px">
        <div style="position:absolute;inset:0;border:2px solid #38bdf8;border-radius:50%;opacity:.5"></div>
        <div style="position:absolute;left:50%;top:50%;width:12px;height:12px;background:#f472b6;border-radius:50%;transform:translate(-50%,-50%);box-shadow:0 0 12px #f472b6"></div>
        <div style="position:absolute;left:50%;top:-14px;bottom:-14px;width:2px;background:#38bdf8;transform:translateX(-50%);opacity:.6"></div>
        <div style="position:absolute;top:50%;left:-14px;right:-14px;height:2px;background:#38bdf8;transform:translateY(-50%);opacity:.6"></div>
      </div>`;
  }

  function onDown(e) {
    e.preventDefault();
    collected.push({ measured: [e.clientX, e.clientY], target: targets[idx] });
    idx++;
    if (idx < targets.length) paintTarget();
    else { ov.removeEventListener("pointerdown", onDown); submit(); }
  }

  async function submit() {
    ov.innerHTML = `<div style="position:absolute;inset:0;display:flex;align-items:center;justify-content:center;color:#8ea0b8">${t("Расчёт калибровки…")}</div>`;
    let res;
    try {
      res = await api("/api/calib", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ points: collected, screen: [W, H] }),
      });
    } catch { res = { error: t("Нет связи с прибором") }; }
    showResult(res);
  }

  function showResult(res) {
    const ok = res && !res.error;
    const note = ok ? (res.note || t("Калибровка сохранена.")) : (res.error || t("Ошибка калибровки."));
    ov.innerHTML = `
      <div style="position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:18px;padding:24px;text-align:center">
        <div style="font-size:22px;font-weight:800;color:${ok ? "#34d399" : "#f87171"}">${ok ? t("Готово") : t("Ошибка")}</div>
        <div style="color:#c3d0e0;max-width:520px">${note}</div>
        <div style="display:flex;gap:12px;flex-wrap:wrap;justify-content:center">
          ${ok ? `<button class="hero" id="cbReboot" style="width:auto;padding:14px 22px">${t("Перезагрузить прибор")}</button>` : ""}
          <button class="hero" id="cbRetry" style="width:auto;padding:14px 22px;background:#334155;box-shadow:none">${t("Повторить")}</button>
          <button class="hero" id="cbClose" style="width:auto;padding:14px 22px;background:#1b2536;box-shadow:none">${t("Закрыть")}</button>
        </div>
      </div>`;
    const by = (id) => ov.querySelector(id);
    if (by("#cbReboot")) by("#cbReboot").addEventListener("click", async () => {
      by("#cbReboot").textContent = t("Перезагрузка…");
      try { await api("/api/reboot", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" }); } catch {}
    });
    by("#cbRetry").addEventListener("click", () => { ov.remove(); startCalibration(); });
    by("#cbClose").addEventListener("click", () => ov.remove());
  }

  ov.addEventListener("pointerdown", onDown);
  paintTarget();
}

/* ---------- сканирование ---------- */
async function startScan(type, after) {
  if (state.scanning) return;
  if (netDown()) { toast(t("Нет подключения к сети")); return; }
  state.afterRoute = after || null;
  state.afterType = type;
  // Остаёмся на текущем экране и показываем состояние скана на месте — не дёргаем
  // пользователя на дашборд. Он может перемещаться через нижнюю навигацию.
  state.scanning = true; setStatus();
  if (state.tab === "report") show("dashboard");  // отчёт заблокирован во время скана
  liveRerender();
  try {
    const { job_id, busy } = await api("/api/scan", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ type }),
    });
    state.currentJob = job_id;
    if (busy) { toast(t("Уже идёт сканирование — показываю его")); state.afterRoute = null; state.afterType = null; }
    // Общий пульс (syncActive) теперь ведёт прогресс, подгружает результаты
    // и завершает/переходит, когда задача заканчивается — так следуют и другие клиенты.
  } catch {
    toast(t("Ошибка запуска анализа"));
    state.scanning = false; state.afterRoute = null; state.afterType = null;
    setStatus(); liveRerender();
  }
}

async function stopScan() {
  if (!state.currentJob) return;
  const b = $("#stopBtn");
  if (b) { b.disabled = true; b.textContent = t("Останавливаю…"); }
  try {
    await api("/api/jobs/" + state.currentJob + "/stop", {
      method: "POST", headers: { "Content-Type": "application/json" }, body: "{}",
    });
  } catch { /* игнорируем */ }
}

/* ---------- диалог подтверждения (для чувствительных действий) ---------- */
function confirmRun(title, text, onOk, okLabel) {
  const ov = document.createElement("div");
  ov.style.cssText = "position:fixed;inset:0;z-index:90;background:rgba(6,10,16,.72);display:flex;align-items:center;justify-content:center;padding:24px";
  ov.innerHTML = `
    <div style="background:#141c2b;border:1px solid #2b3a57;border-radius:16px;max-width:520px;padding:22px;display:flex;flex-direction:column;gap:14px">
      <div style="font-size:18px;font-weight:800;color:#f472b6">${esc(title)}</div>
      <div style="color:#c3d0e0;line-height:1.5">${esc(text)}</div>
      <div style="display:flex;gap:12px;justify-content:flex-end;margin-top:4px">
        <button class="hero" id="cfCancel" style="width:auto;padding:12px 20px;background:#1b2536;box-shadow:none">${t("Отмена")}</button>
        <button class="hero" id="cfOk" style="width:auto;padding:12px 20px">${esc(okLabel || t("Проверить"))}</button>
      </div>
    </div>`;
  document.body.appendChild(ov);
  window._modalOpen = true;
  const close = () => { ov.remove(); window._modalOpen = false; };
  ov.querySelector("#cfCancel").addEventListener("click", close);
  ov.querySelector("#cfOk").addEventListener("click", () => { close(); onOk(); });
}

/* ---------- экранная клавиатура (у прибора нет физической клавиатуры) ---------- */
const KB = { el: null, target: null, lang: "en", shift: false, mode: "alpha" };
const KB_LAYOUTS = {
  en: [
    ["q", "w", "e", "r", "t", "y", "u", "i", "o", "p"],
    ["a", "s", "d", "f", "g", "h", "j", "k", "l"],
    ["z", "x", "c", "v", "b", "n", "m"],
  ],
  ru: [
    ["й", "ц", "у", "к", "е", "н", "г", "ш", "щ", "з", "х", "ъ"],
    ["ф", "ы", "в", "а", "п", "р", "о", "л", "д", "ж", "э"],
    ["я", "ч", "с", "м", "и", "т", "ь", "б", "ю"],
  ],
  sym: [
    ["1", "2", "3", "4", "5", "6", "7", "8", "9", "0"],
    ["-", "_", ":", "/", ".", "@", "#", "%", "+"],
    ["=", ",", "?", "!", "*", "(", ")", "\""],
  ],
};

function isTextField(el) {
  if (!el || !el.tagName) return false;
  if (el.tagName === "TEXTAREA") return true;
  if (el.tagName !== "INPUT") return false;
  const t = (el.type || "text").toLowerCase();
  return ["text", "password", "search", "url", "email", "tel"].includes(t);
}

function installKeyboard() {
  const el = document.createElement("div");
  el.id = "kb";
  el.className = "kb hidden";
  document.body.appendChild(el);
  KB.el = el;
  // Обрабатываем клавиши на pointerdown + preventDefault, чтобы поле не теряло фокус
  // (резистивный тач порождает pointer-события).
  el.addEventListener("pointerdown", (e) => {
    const k = e.target.closest("[data-k]");
    if (!k) return;
    e.preventDefault();
    kbKey(k.dataset.k);
  });
  document.addEventListener("focusin", (e) => { if (isTextField(e.target)) kbShow(e.target); });
  document.addEventListener("focusout", () => {
    setTimeout(() => { if (!isTextField(document.activeElement)) kbHide(); }, 60);
  });
}

function kbShow(target) {
  KB.target = target;
  KB.el.classList.remove("hidden");
  document.body.classList.add("kb-open");
  kbRender();
  setTimeout(() => { try { target.scrollIntoView({ block: "center" }); } catch (e) { /* игнорируем */ } }, 40);
}
function kbHide() {
  if (!KB.el) return;
  KB.el.classList.add("hidden");
  KB.target = null;
  document.body.classList.remove("kb-open");
}

function kbRender() {
  const rows = KB.mode === "sym" ? KB_LAYOUTS.sym : KB_LAYOUTS[KB.lang];
  const cap = (c) => (KB.mode === "alpha" && KB.shift ? c.toUpperCase() : c);
  let html = rows.map((r) =>
    `<div class="kb-row">${r.map((c) => `<button class="kb-key" data-k="${esc(cap(c))}">${esc(cap(c))}</button>`).join("")}</div>`
  ).join("");
  const shiftCls = KB.shift ? "kb-key kb-fn on" : "kb-key kb-fn";
  const modeLbl = KB.mode === "sym" ? "АБВ" : "?123";
  html += `<div class="kb-row">
    ${KB.mode === "alpha"
      ? `<button class="${shiftCls}" data-k="__shift" style="flex:1.4">⇧</button>`
      : `<span class="kb-gap" style="flex:1.4"></span>`}
    <button class="kb-key kb-fn" data-k="__mode" style="flex:1.6">${modeLbl}</button>
    <button class="kb-key kb-fn" data-k="__lang" style="flex:1.4">${KB.lang === "en" ? "RU" : "EN"}</button>
    <button class="kb-key" data-k=" " style="flex:4">${t("пробел")}</button>
    <button class="kb-key kb-fn" data-k="__bs" style="flex:1.6">⌫</button>
    <button class="kb-key kb-fn kb-done" data-k="__done" style="flex:1.8">${t("Готово")}</button>
  </div>`;
  KB.el.innerHTML = html;
}

function kbKey(k) {
  if (k === "__shift") { KB.shift = !KB.shift; kbRender(); return; }
  if (k === "__mode") { KB.mode = KB.mode === "sym" ? "alpha" : "sym"; kbRender(); return; }
  if (k === "__lang") { KB.lang = KB.lang === "en" ? "ru" : "en"; KB.mode = "alpha"; kbRender(); return; }
  if (k === "__bs") { kbEdit("bs"); return; }
  if (k === "__done") { const t = KB.target; kbHide(); if (t) t.blur(); return; }
  kbEdit("ins", k);
  if (KB.shift && KB.mode === "alpha") { KB.shift = false; kbRender(); }  // однократный shift
}

function kbEdit(op, ch) {
  const el = KB.target;
  if (!el) return;
  let s = el.selectionStart, e = el.selectionEnd;
  if (s === null || s === undefined) { s = e = el.value.length; }
  if (op === "ins") {
    el.value = el.value.slice(0, s) + ch + el.value.slice(e);
    s += ch.length;
  } else {  // backspace
    if (s === e && s > 0) s -= 1;
    el.value = el.value.slice(0, s) + el.value.slice(e);
  }
  try { el.setSelectionRange(s, s); } catch (err) { /* некоторые типы это запрещают */ }
  el.dispatchEvent(new Event("input", { bubbles: true }));
}

/* ---------- всплывающее уведомление ---------- */
let toastTimer;
function toast(msg) {
  let el = $("#toast");
  if (!el) {
    el = document.createElement("div");
    el.id = "toast";
    el.style.cssText = "position:fixed;left:50%;bottom:70px;transform:translateX(-50%);background:#1b2536;border:1px solid #2b3a57;color:#e7edf5;padding:11px 16px;border-radius:12px;font-size:14px;box-shadow:0 10px 30px rgba(0,0,0,.4);z-index:50;max-width:88%;text-align:center";
    document.body.appendChild(el);
  }
  el.textContent = msg;
  el.style.opacity = "1";
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { el.style.transition = "opacity .4s"; el.style.opacity = "0"; }, 2600);
}

boot();
