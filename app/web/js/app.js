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
  info: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="9"/><path d="M12 11v5M12 8h.01"/></svg>',
  check: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20 6 9 17l-5-5"/></svg>',
};

/* ---------- module tiles ---------- */
const MODULES = [
  { key: "devices", title: "Устройства", sub: "Кто в сети", accent: "var(--sky)", icon: "devices", go: "devices" },
  { key: "ports", title: "Порты и сервисы", sub: "Что открыто", accent: "var(--violet)", icon: "ports", go: "devices" },
  { key: "vuln", title: "Уязвимости", sub: "Известные дыры", accent: "var(--red)", icon: "bug", go: "findings" },
  { key: "risky", title: "Опасные сервисы", sub: "Telnet, SMB, RDP…", accent: "var(--orange)", icon: "alert", go: "findings" },
  { key: "changes", title: "Изменения", sub: "Новые хосты/порты", accent: "var(--green)", icon: "diff", soon: "v1" },
  { key: "router", title: "Роутер", sub: "Гигиена шлюза", accent: "var(--cyan)", icon: "router", soon: "v1" },
  { key: "passwords", title: "Пароли", sub: "Заводские пароли", accent: "var(--pink)", icon: "key", soon: "v1.1" },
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

/* ---------- boot ---------- */
async function boot() {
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
    if (m.soon) badge = `<span class="badge soon">${m.soon}</span>`;
    else if (m.key === "devices" || m.key === "ports") {
      const n = m.key === "devices" ? state.hosts.length : state.services.length;
      if (n) badge = `<span class="badge">${n}</span>`;
    } else if (m.key === "risky" || m.key === "vuln") {
      if (state.findings.length) badge = `<span class="badge">${state.findings.length}</span>`;
    }
    return `<button class="tile" data-mod="${m.key}" style="--accent:${m.accent}">
      ${badge}
      <span class="ico">${I[m.icon]}</span>
      <span class="t-title">${m.title}</span>
      <span class="t-sub">${m.sub}</span>
    </button>`;
  }).join("");
  return `<div class="wrap">
    <button class="hero" id="scanBtn" ${state.scanning ? "disabled" : ""}>
      <span class="ic">${I.radar}</span>
      <span>Сканировать сеть<span class="sub">${state.info ? esc(state.info.subnet) : "…"}</span></span>
    </button>
    ${prog}
    <div class="grid">${tiles}</div>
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
    const name = { high: "Высокий", medium: "Средний", low: "Низкий" }[sev];
    return `<div class="card sev ${sev}">
      <div class="body">
        <div style="display:flex;align-items:center;gap:10px;margin-bottom:4px">
          <span class="sev-tag ${sev}">${name}</span>
          <span class="l1">${esc(f.title)}</span>
        </div>
        <div class="l2" style="white-space:normal">${esc(f.ip || "")} · ${esc(f.detail || "")}</div>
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
  document.querySelectorAll(".tile").forEach((t) => t.addEventListener("click", () => {
    const m = MODULES.find((x) => x.key === t.dataset.mod);
    if (!m) return;
    if (m.soon) { toast(`Модуль «${m.title}» появится в ${m.soon}`); return; }
    show(m.go);
  }));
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
  show(type === "full" ? "devices" : "dashboard");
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
