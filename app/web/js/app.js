"use strict";

/* ---------- inline icons (feather-style) ---------- */
const I = {
  shield: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>',
  radar: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="4"/><path d="M12 12l7-4"/></svg>',
  devices: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="4" width="14" height="10" rx="2"/><path d="M2 20h18"/><rect x="18" y="9" width="4" height="11" rx="1"/></svg>',
  ports: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="3" width="18" height="18" rx="2"/><path d="M8 3v4M16 3v4M3 8h4M3 16h4M17 3v4M21 8h-4M21 16h-4M16 21v-4M8 21v-4"/></svg>',
  bug: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="8" y="6" width="8" height="12" rx="4"/><path d="M12 6V3M5 9H2M22 9h-3M5 15H2M22 15h-3M5 4l3 3M19 4l-3 3"/></svg>',
  alert: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M10.3 3.2 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.2a2 2 0 0 0-3.4 0z"/><path d="M12 9v4M12 17h.01"/></svg>',
  diff: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3v18M5 8l7-5 7 5M5 16l7 5 7-5"/></svg>',
  router: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 17h.01M11 17h.01M12 9a4 4 0 0 1 4 4M12 5a8 8 0 0 1 8 8"/></svg>',
  key: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="8" cy="15" r="4"/><path d="M11 12l9-9M17 6l2 2M15 8l2 2"/></svg>',
  target: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="3"/><path d="M12 1v3M12 20v3M1 12h3M20 12h3"/></svg>',
  info: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 8h.01"/></svg>',
  check: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20 6 9 17l-5-5"/></svg>',
  chevron: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><path d="M9 18l6-6-6-6"/></svg>',
};

/* ---------- module tiles ---------- */
const MODULES = [
  { key: "devices", title: "Устройства", sub: "Кто в сети", accent: "var(--sky)", icon: "devices", go: "devices" },
  { key: "ports", title: "Порты и сервисы", sub: "Что открыто", accent: "var(--violet)", icon: "ports", go: "devices" },
  { key: "vuln", title: "Уязвимости", sub: "Известные дыры", accent: "var(--red)", icon: "bug", scan: "vuln" },
  { key: "risky", title: "Опасные сервисы", sub: "Telnet, SMB, RDP…", accent: "var(--orange)", icon: "alert", go: "findings" },
  { key: "changes", title: "Изменения", sub: "Новые хосты/порты", accent: "var(--green)", icon: "diff", scan: "changes" },
  { key: "router", title: "Роутер", sub: "Гигиена шлюза", accent: "var(--cyan)", icon: "router", scan: "router" },
  { key: "passwords", title: "Пароли", sub: "Заводские пароли", accent: "var(--pink)", icon: "key", scan: "passwords", warn: "Проверка пробует заводские логины производителя на веб-панелях ваших устройств. В редких случаях устройство может временно заблокировать вход. Запускать только в своей сети. Продолжить?" },
];

const TABS = [
  { key: "dashboard", title: "Обзор", icon: "radar" },
  { key: "devices", title: "Устройства", icon: "devices" },
  { key: "findings", title: "Находки", icon: "alert" },
  { key: "about", title: "Прибор", icon: "info" },
];

const state = { info: null, hosts: [], findings: [], services: [], scanning: false, tab: "dashboard" };

const $ = (s) => document.querySelector(s);
const esc = (s) => String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
async function api(path, opts) { const r = await fetch(path, opts); return r.json(); }

/* ---------- tap guard: cancel a click that was really a scroll/drag ---------- */
function installTapGuard() {
  const TH = 10;             // px of finger movement that counts as a scroll
  const SCROLL_GRACE = 350;  // ms: ignore clicks right after a scroll
  let sx = 0, sy = 0, moved = false, lastScroll = 0;

  const start = (x, y) => { sx = x; sy = y; moved = false; };
  const track = (x, y) => { if (Math.abs(x - sx) > TH || Math.abs(y - sy) > TH) moved = true; };

  document.addEventListener("touchstart", (e) => { const t = e.touches[0]; if (t) start(t.clientX, t.clientY); }, true);
  document.addEventListener("touchmove", (e) => { const t = e.touches[0]; if (t) track(t.clientX, t.clientY); }, true);
  document.addEventListener("pointerdown", (e) => start(e.clientX, e.clientY), true);
  document.addEventListener("pointermove", (e) => { if (e.pressure > 0 || e.buttons) track(e.clientX, e.clientY); }, true);
  document.addEventListener("scroll", () => { lastScroll = Date.now(); }, true);

  // Capture phase + stopPropagation: the click never reaches the button.
  document.addEventListener("click", (e) => {
    if (moved || Date.now() - lastScroll < SCROLL_GRACE) { e.stopPropagation(); e.preventDefault(); }
    moved = false;
  }, true);
}

/* ---------- boot ---------- */
async function boot() {
  installTapGuard();
  $("#brandIcon").innerHTML = I.shield;
  renderTabs();
  tick(); setInterval(tick, 1000);
  try {
    state.info = await api("/api/info");
    setStatus();
  } catch { setStatus("err"); }
  await refreshData();
  show("dashboard");
}

function tick() {
  const d = new Date();
  $("#clock").textContent = d.toTimeString().slice(0, 8);
}

function setStatus(forced) {
  const dot = $("#statusDot"), txt = $("#statusText");
  if (forced === "err") { dot.className = "dot err"; txt.textContent = "нет связи с прибором"; return; }
  if (state.scanning) { dot.className = "dot scan"; txt.textContent = "сканирование…"; return; }
  if (state.info && !state.info.nmap) { dot.className = "dot mock"; txt.textContent = "демо-режим (нет nmap)"; return; }
  dot.className = "dot ok"; txt.textContent = "готов · nmap";
}

async function refreshData() {
  try {
    [state.hosts, state.findings, state.services] = await Promise.all([
      api("/api/hosts"), api("/api/findings"), api("/api/services"),
    ]);
  } catch { /* keep old */ }
}

/* ---------- navigation ---------- */
function renderTabs() {
  $("#tabbar").innerHTML = TABS.map((t) =>
    `<button class="tab" data-tab="${t.key}">${I[t.icon]}<span>${t.title}</span></button>`).join("");
  $("#tabbar").querySelectorAll(".tab").forEach((b) =>
    b.addEventListener("click", () => show(b.dataset.tab)));
}

function show(tab) {
  state.tab = tab;
  $("#tabbar").querySelectorAll(".tab").forEach((b) =>
    b.classList.toggle("active", b.dataset.tab === tab));
  const v = $("#view");
  if (tab === "dashboard") v.innerHTML = viewDashboard();
  else if (tab === "devices") v.innerHTML = viewDevices();
  else if (tab === "findings") v.innerHTML = viewFindings();
  else if (tab === "about") v.innerHTML = viewAbout();
  wire();
  v.scrollTop = 0;
}

/* ---------- views ---------- */
function viewDashboard() {
  const prog = state.scanning
    ? `<div class="progress"><div class="bar"><div class="fill" id="pfill"></div></div><div class="lbl" id="plbl">Запуск…</div></div>`
    : "";
  const tiles = MODULES.map((m) => {
    let badge = "";
    if (m.soon) badge = `<span class="row-badge soon">${m.soon}</span>`;
    else if (m.key === "devices" || m.key === "ports") {
      const n = m.key === "devices" ? state.hosts.length : state.services.length;
      if (n) badge = `<span class="row-badge">${n}</span>`;
    } else if (m.key === "risky" || m.key === "vuln") {
      if (state.findings.length) badge = `<span class="row-badge">${state.findings.length}</span>`;
    }
    // Only the left plate (.row-hit) is a tap target — the rest of the row is
    // inert so a finger can scroll the list without triggering a module.
    return `<div class="row" style="--accent:${m.accent}">
      <button class="row-hit" data-mod="${m.key}" aria-label="${esc(m.title)}">
        <span class="ico">${I[m.icon]}</span>
      </button>
      <div class="row-text">
        <span class="t-title">${m.title}</span>
        <span class="t-sub">${m.sub}</span>
      </div>
      ${badge}
      <span class="row-go">${I.chevron}</span>
    </div>`;
  }).join("");
  return `<div class="wrap">
    <button class="hero" id="scanBtn" ${state.scanning ? "disabled" : ""}>
      <span class="ic">${I.radar}</span>
      <span>Сканировать сеть<span class="sub">${state.info ? esc(state.info.subnet) : "…"}</span></span>
    </button>
    ${prog}
    <div class="modlist">${tiles}</div>
  </div>`;
}

function viewDevices() {
  if (!state.hosts.length) return emptyBlock(I.devices, "Устройств пока нет", "Запустите сканирование сети на экране «Обзор».");
  const cards = state.hosts.map((h) => {
    const svc = state.services.filter((s) => s.ip === h.ip);
    const ports = svc.map((s) => s.port).sort((a, b) => a - b).join(", ");
    return `<div class="card" style="--accent:var(--sky)">
      <span class="lead">${I.devices}</span>
      <div class="body">
        <div class="l1">${esc(h.hostname || h.vendor || "Устройство")}</div>
        <div class="l2">${esc(h.ip)}${h.mac ? " · " + esc(h.mac) : ""}${h.vendor ? " · " + esc(h.vendor) : ""}</div>
        ${ports ? `<div class="l2">порты: ${esc(ports)}</div>` : ""}
      </div>
    </div>`;
  }).join("");
  return `<div class="wrap"><div class="section-title">${I.devices}<span>Устройства в сети — ${state.hosts.length}</span></div>${cards}</div>`;
}

function viewFindings() {
  if (!state.findings.length) return emptyBlock(I.check, "Проблем не найдено", "Запустите анализ, чтобы проверить сеть.");
  const cards = state.findings.map((f) => {
    const sev = ["high", "medium", "low"].includes(f.severity) ? f.severity : "low";
    const name = f.severity === "info" ? "Инфо" : { high: "Высокий", medium: "Средний", low: "Низкий" }[sev];
    return `<div class="card sev ${sev}">
      <div class="body">
        <div style="display:flex;align-items:center;gap:10px;margin-bottom:4px">
          <span class="sev-tag ${sev}">${name}</span>
          <span class="l1">${esc(f.title)}</span>
        </div>
        <div class="l2" style="white-space:normal">${f.ip ? esc(f.ip) + " · " : ""}${esc(f.detail || "")}</div>
        ${f.recommendation ? `<div class="rec">→ ${esc(f.recommendation)}</div>` : ""}
      </div>
    </div>`;
  }).join("");
  return `<div class="wrap"><div class="section-title">${I.alert}<span>Находки — ${state.findings.length}</span></div>${cards}</div>`;
}

function viewAbout() {
  const i = state.info || {};
  return `<div class="wrap">
    <div class="section-title">${I.info}<span>О приборе</span></div>
    <div class="card" style="flex-direction:column;align-items:flex-start;gap:10px">
      <div>Открыть с телефона или ПК в этой сети:</div>
      <div class="addr">http://${esc(i.ip || "—")}:${esc(i.port || "")}</div>
    </div>
    <div class="card" style="flex-direction:column;align-items:stretch">
      <div class="info-row"><span>Версия</span><b>${esc(i.version || "—")}</b></div>
      <div class="info-row"><span>Движок</span><b>${i.nmap ? "nmap" : "демо (нет nmap)"}</b></div>
      <div class="info-row"><span>Подсеть</span><b>${esc(i.subnet || "—")}</b></div>
      <div class="info-row" style="border:none"><span>Шлюз</span><b>${esc(i.gateway || "—")}</b></div>
    </div>
    <button class="hero" id="calibBtn" style="background:linear-gradient(135deg,#7c3aed,#db2777);box-shadow:0 10px 30px rgba(219,39,119,.25)">
      <span class="ic">${I.target}</span>
      <span>Калибровка тача<span class="sub">если касание промахивается мимо точки</span></span>
    </button>
    <div class="empty" style="padding:16px">Оборонительный аудит только своей сети.</div>
  </div>`;
}

function emptyBlock(icon, title, sub) {
  return `<div class="wrap"><div class="empty">${icon}<div style="font-size:17px;font-weight:700;margin-top:10px">${title}</div><div style="margin-top:6px">${sub}</div></div></div>`;
}

/* ---------- wiring ---------- */
function wire() {
  const btn = $("#scanBtn");
  if (btn) btn.addEventListener("click", () => startScan("full"));
  document.querySelectorAll(".row-hit").forEach((t) => t.addEventListener("click", () => {
    const m = MODULES.find((x) => x.key === t.dataset.mod);
    if (!m) return;
    if (m.soon) { toast(`Модуль «${m.title}» появится в ${m.soon}`); return; }
    if (m.warn) { confirmRun(m.title, m.warn, () => startScan(m.scan)); return; }
    if (m.scan) { startScan(m.scan); return; }
    show(m.go);
  }));
  const cb = $("#calibBtn");
  if (cb) cb.addEventListener("click", startCalibration);
}

/* ---------- touch calibration ---------- */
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
        <div style="font-size:19px;font-weight:700">Калибровка тача</div>
        <div style="color:#8ea0b8;margin-top:6px">Коснитесь центра прицела пальцем</div>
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
    ov.innerHTML = `<div style="position:absolute;inset:0;display:flex;align-items:center;justify-content:center;color:#8ea0b8">Расчёт калибровки…</div>`;
    let res;
    try {
      res = await api("/api/calib", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ points: collected, screen: [W, H] }),
      });
    } catch { res = { error: "Нет связи с прибором" }; }
    showResult(res);
  }

  function showResult(res) {
    const ok = res && !res.error;
    const note = ok ? (res.note || "Калибровка сохранена.") : (res.error || "Ошибка калибровки.");
    ov.innerHTML = `
      <div style="position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:18px;padding:24px;text-align:center">
        <div style="font-size:22px;font-weight:800;color:${ok ? "#34d399" : "#f87171"}">${ok ? "Готово" : "Ошибка"}</div>
        <div style="color:#c3d0e0;max-width:520px">${note}</div>
        <div style="display:flex;gap:12px;flex-wrap:wrap;justify-content:center">
          ${ok ? `<button class="hero" id="cbReboot" style="width:auto;padding:14px 22px">Перезагрузить прибор</button>` : ""}
          <button class="hero" id="cbRetry" style="width:auto;padding:14px 22px;background:#334155;box-shadow:none">Повторить</button>
          <button class="hero" id="cbClose" style="width:auto;padding:14px 22px;background:#1b2536;box-shadow:none">Закрыть</button>
        </div>
      </div>`;
    const by = (id) => ov.querySelector(id);
    if (by("#cbReboot")) by("#cbReboot").addEventListener("click", async () => {
      by("#cbReboot").textContent = "Перезагрузка…";
      try { await api("/api/reboot", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" }); } catch {}
    });
    by("#cbRetry").addEventListener("click", () => { ov.remove(); startCalibration(); });
    by("#cbClose").addEventListener("click", () => ov.remove());
  }

  ov.addEventListener("pointerdown", onDown);
  paintTarget();
}

/* ---------- scanning ---------- */
async function startScan(type) {
  if (state.scanning) return;
  state.scanning = true; setStatus(); show("dashboard");
  try {
    const { job_id } = await api("/api/scan", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ type }),
    });
    await pollJob(job_id);
  } catch { toast("Ошибка запуска анализа"); }
  state.scanning = false;
  await refreshData();
  setStatus();
  show(type === "full" ? "devices" : ["vuln", "passwords", "changes", "router"].includes(type) ? "findings" : "dashboard");
}

async function pollJob(jid) {
  while (true) {
    const j = await api("/api/jobs/" + jid);
    const fill = $("#pfill"), lbl = $("#plbl");
    if (fill) fill.style.width = (j.progress || 0) + "%";
    if (lbl) lbl.textContent = (j.step || "") + (j.summary ? " · " + j.summary : "");
    if (j.status === "done" || j.status === "error" || !j.status) {
      if (j.status === "error") toast("Ошибка: " + (j.summary || ""));
      return;
    }
    await new Promise((r) => setTimeout(r, 900));
  }
}

/* ---------- confirm dialog (for sensitive actions) ---------- */
function confirmRun(title, text, onOk) {
  const ov = document.createElement("div");
  ov.style.cssText = "position:fixed;inset:0;z-index:90;background:rgba(6,10,16,.72);display:flex;align-items:center;justify-content:center;padding:24px";
  ov.innerHTML = `
    <div style="background:#141c2b;border:1px solid #2b3a57;border-radius:16px;max-width:520px;padding:22px;display:flex;flex-direction:column;gap:14px">
      <div style="font-size:18px;font-weight:800;color:#f472b6">${esc(title)}</div>
      <div style="color:#c3d0e0;line-height:1.5">${esc(text)}</div>
      <div style="display:flex;gap:12px;justify-content:flex-end;margin-top:4px">
        <button class="hero" id="cfCancel" style="width:auto;padding:12px 20px;background:#1b2536;box-shadow:none">Отмена</button>
        <button class="hero" id="cfOk" style="width:auto;padding:12px 20px">Проверить</button>
      </div>
    </div>`;
  document.body.appendChild(ov);
  ov.querySelector("#cfCancel").addEventListener("click", () => ov.remove());
  ov.querySelector("#cfOk").addEventListener("click", () => { ov.remove(); onOk(); });
}

/* ---------- toast ---------- */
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
