// wHawk dashboard — vanilla JS, SSE live updates, no build step.
"use strict";

const $ = (s) => document.querySelector(s);

/* Re-rendering a list replaces the row/button the user just clicked, so the
   browser loses its scroll anchor and jumps to the top — remember the scroll
   offset around the render and put it back. */
function keepScroll(render) {
  const y = window.scrollY;
  render();
  if (Math.abs(window.scrollY - y) > 1) window.scrollTo(0, y);
}
const SEVS = ["critical", "high", "medium", "low", "info"];
let status = null;
let alerts = [];
let alertFilter = { sev: "", hideAcked: true, state: "", check: "", window: "session", sort: "new" };
let whawkStartedAt = Date.now() / 1000;
const openEvidenceIds = new Set();
let seenIds = new Set();
let permissionData = null;
let sensitiveData = null;
let portsData = null;
let portSort = { key: "local", direction: "asc" };
let exclusions = []; // [{app, watchdog, live, app_access}] — server-persisted
let alertAppFilter = "";
let guardrailsOff = false; // 🛡 Guardrails toggle: when true, remediation
// actions skip the Apple/system target checks server-side (expert mode).

// theme ------------------------------------------------------------------
(() => {
  let t = localStorage.getItem("whawk.theme");
  if (!t) t = matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
  document.documentElement.dataset.theme = t;
  $("#themeBtn").textContent = t === "dark" ? "☀️" : "🌙";
})();
$("#themeBtn").addEventListener("click", () => {
  const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
  document.documentElement.dataset.theme = next;
  localStorage.setItem("whawk.theme", next);
  $("#themeBtn").textContent = next === "dark" ? "☀️" : "🌙";
});

// helpers ----------------------------------------------------------------
const guardrailsOffWarning =
  "🛡 Guardrails are OFF — wHawk will no longer refuse actions against " +
  "Apple-owned launchd items, macOS system firewall entries, or com.apple.* " +
  "TCC grants. Deleting or changing those can break macOS; re-enable " +
  "Guardrails when the expert operation is done.";

const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const timeOf = (ts) => {
  if (!ts) return "—";
  const d = new Date(ts * 1000);
  const today = new Date().toDateString() === d.toDateString();
  return today ? d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" })
    : d.toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" });
};

// Where this page's own server lives. Opened in AppDeck's tab the page is
// served from /embed/<app>/ on the launcher's origin, where a bare "/api/x"
// is the launcher's route first (its /api/permissions answered for ours, and
// the Exclusions tab rendered nothing). Resolved against the document, the
// same path stays on this app there and is "/api/x" everywhere else.
const API_BASE = new URL(".", document.baseURI).href;
const apiURL = (path) => API_BASE + String(path).replace(/^\//, "");

// alert-filter preferences survive reloads and launcher restarts the way the
// theme does. Only static choices (severity, silencing state, sort, time
// window, hide-acked, app) are stored; the app/check dropdowns
// re-validate their persisted values against the fetched alerts anyway.
const ALERT_PREFS_KEY = "whawk.alertPrefs";
function saveAlertPrefs() {
  try {
    localStorage.setItem(ALERT_PREFS_KEY, JSON.stringify({
      sev: alertFilter.sev, hideAcked: alertFilter.hideAcked, state: alertFilter.state,
      check: alertFilter.check, window: alertFilter.window,
      sort: alertFilter.sort, app: alertAppFilter,
    }));
  } catch { /* private mode: filters just don't persist */ }
}
function loadAlertPrefs() {
  try {
    const p = JSON.parse(localStorage.getItem(ALERT_PREFS_KEY) || "{}");
    for (const k of ["sev", "state", "check", "window", "sort", "app"]) {
      if (typeof p[k] === "string") {
        if (k === "app") alertAppFilter = p.app;
        else alertFilter[k] = p[k];
      }
    }
    if (typeof p.hideAcked === "boolean") alertFilter.hideAcked = p.hideAcked;
  } catch { /* corrupt value: defaults stand */ }
}

async function api(path, opts) {
  const r = await fetch(apiURL(path), opts);
  if (!r.ok) {
    // wHawk's own failures say why ("POST required", a path it refuses);
    // anything else answering gives nothing usable
    let why = "";
    try { why = (await r.json())?.error || ""; } catch { /* not wHawk's answer */ }
    throw new Error(path + " -> " + r.status + (why ? ": " + why : ""));
  }
  return r.json();
}

// The App Access inventory and the Live Access rows — arrays from this
// server. Anything else (an older server, another app's answer) counts as
// "nothing known" instead of throwing mid-render.
const permissionApps = () => (Array.isArray(permissionData?.apps) ? permissionData.apps : []);
const sensitiveAccess = () => (Array.isArray(sensitiveData?.access) ? sensitiveData.access : []);

// beeper -----------------------------------------------------------------
let audioCtx = null;
function beep(sev) {
  if (sev !== "critical" && sev !== "high") return;
  try {
    audioCtx = audioCtx || new (window.AudioContext || window.webkitAudioContext)();
    const o = audioCtx.createOscillator(), g = audioCtx.createGain();
    o.type = "sine"; o.frequency.value = sev === "critical" ? 880 : 660;
    g.gain.setValueAtTime(0.12, audioCtx.currentTime);
    g.gain.exponentialRampToValueAtTime(0.0001, audioCtx.currentTime + 0.7);
    o.connect(g).connect(audioCtx.destination);
    o.start(); o.stop(audioCtx.currentTime + 0.7);
  } catch { /* autoplay restrictions */ }
}

// rendering ----------------------------------------------------------------
function renderTiles() {
  const by = (status.alerts && status.alerts.by_severity) || {};
  const unacked = status.alerts ? status.alerts.unacked : 0;
  $("#tiles").innerHTML = SEVS.map((s) => {
    const n = by[s] || 0;
    return `<div class="tile ${s}" data-sev="${s}">
      <h3>${s}</h3><div class="n">${n}</div></div>`;
  }).join("") + `<div class="tile info" data-sev="">
      <h3>unacked</h3><div class="n">${unacked}</div></div>`;
  document.querySelectorAll(".tile").forEach((t) =>
    t.addEventListener("click", () => {
      const sev = t.dataset.sev;
      $("#sevFilter").value = ["critical", "high", "medium", "low"].includes(sev) ? sev : "";
      alertFilter.sev = $("#sevFilter").value;
      saveAlertPrefs();
      renderAlerts();
    }));
}

function renderStatus() {
  if (typeof status.uptime_s === "number") {
    whawkStartedAt = (Date.now() / 1000) - status.uptime_s;
  }
  $("#platform").textContent = `${status.os}/${status.arch} · uptime ${Math.floor(status.uptime_s / 60)}m`;
  const mon = status.wtower || {};
  const m = $("#wtowerState");
  m.textContent = mon.up ? "wTower ✓" : "wTower ✕";
  m.className = "pill pill-link " + (mon.up ? "on" : "off");
  m.title = mon.url ? `Open wTower (${mon.url})` : "wTower peer status";
  m.onclick = () => { if (mon.url) window.open(mon.url, "_blank", "noopener"); };

  const intel = status.wgrid || {};
  const i = $("#wgridState");
  i.hidden = !intel.up;
  const nets = intel.networks || 0;
  const netsFmt = nets >= 1000 ? `${(nets / 1000).toFixed(1)}k` : String(nets);
  i.textContent = intel.up ? `wGrid ${netsFmt}` : "wGrid ✕";
  i.className = "pill pill-link " + (intel.up ? "on" : "off");
  i.title = intel.url ? `Open wGrid (${intel.url}) · ${nets} networks` : "wGrid peer status";
  i.onclick = () => { if (intel.url) window.open(intel.url, "_blank", "noopener"); };

  const sel = $("#scanInterval");
  if (sel && status.tick_seconds) {
    const val = String(status.tick_seconds);
    if (![...sel.options].some((o) => o.value === val)) {
      const opt = document.createElement("option");
      opt.value = val;
      opt.textContent = `Scan ${val}s`;
      sel.appendChild(opt);
    }
    sel.value = val;
  }

  const health = $("#setupHealth");
  if (health) {
    const issues = [];
    if (!mon.up) {
      issues.push("<strong>wTower offline</strong> — live connection tracking and auto-blocking are paused (start wTower from AppDeck).");
    }
    if (!intel.up) {
      issues.push("<strong>wGrid offline</strong> — known-provider calming and threat-feed elevation are paused.");
    }
    health.hidden = issues.length === 0;
    health.innerHTML = issues.length
      ? `<span>⚠️ ${issues.join(" ")}</span><button class="btn ghost small" type="button" id="healthOpenPosture">Posture &amp; rules →</button>`
      : "";
    $("#healthOpenPosture")?.addEventListener("click", () => selectView("settings"));
  }

  renderChecks();
  renderMonitor();
}

function renderChecks() {
  $("#checkList").innerHTML = (status.checks || []).map((c) => `
    <div class="check">
      <span class="dot ${c.status}" title="${esc(c.status)}"></span>
      <div><span class="name">${esc(c.name)}</span>
        ${c.status === "unavailable" ? `<div class="desc">${esc(c.reason || "")}</div>` : `<div class="desc">${esc(c.description)}</div>`}
      </div>
      <span class="ms">${c.last_ms != null ? c.last_ms + "ms" : ""}</span>
    </div>`).join("");
}

function renderPorts() {
  if (!portsData) return;
  const rows = (portsData.ports || []).map((p) => ({
    local_ip: p.local_ip,
    local_port: p.port,
    remote_ip: p.remote_ip || "",
    remote_port: p.remote_port || 0,
    app: p.process || (p.pid ? `Unknown process (PID ${p.pid})` : "Process name unavailable"),
    pid: p.pid,
    protocol: p.protocol,
    state: p.state,
    exposure: p.exposure,
    risk: p.risk,
    remote_type: p.remote_type || "",
    service: p.service,
    purpose: p.purpose,
    advice: p.advice,
    source: "Local socket scan",
  }));
  for (const c of portsData.connections || []) {
    rows.push({
      local_ip: c.local_ip,
      local_port: c.local_port,
      remote_ip: c.remote_ip,
      remote_port: c.remote_port,
      app: c.app || (c.pid ? `Unknown process (PID ${c.pid})` : "App name unavailable"),
      pid: c.pid,
      protocol: c.protocol,
      state: c.state || "connection",
      exposure: c.local_ip ? (c.local_ip === "127.0.0.1" || c.local_ip === "::1" ? "loopback" : "network_interface") : "unknown",
      risk: c.risk,
      remote_type: c.remote_type,
      service: c.remote_type === "public" ? "External connection" : "Local network connection",
      purpose: `Remote address is ${c.remote_type || "unclassified"}`,
      advice: c.remote_type === "public"
        ? "A public remote address is not proof of a threat. Check whether this app and destination are expected."
        : "Review the app and destination if this connection is unexpected.",
      source: c.source || "Connection monitor",
    });
  }
  const normalizeState = (state) => String(state || "").trim().toLowerCase().replace(/^estab$/, "established");
  const stateSelect = $("#portState");
  const selectedState = stateSelect.value;
  const states = [...new Set(rows.map((p) => normalizeState(p.state)).filter(Boolean))];
  if (selectedState && !states.includes(selectedState)) states.push(selectedState);
  states.sort((a, b) => a.localeCompare(b));
  stateSelect.innerHTML = `<option value="">All states</option>` +
    states.map((state) => `<option value="${esc(state)}">${esc(state.replace(/_/g, " "))}</option>`).join("");
  stateSelect.value = selectedState;

  const summary = [
    `<div class="port-scan-state ${portsData.complete ? "complete" : "incomplete"}">${portsData.complete ? "Socket scan complete" : "Socket scan incomplete"}</div>`,
    `<div class="muted small">${esc(portsData.method || "local scanner")} · ${(portsData.ports || []).length} local sockets · ${(portsData.connections || []).length} active connections · ${timeOf(portsData.scanned_at)}</div>`,
  ];
  $("#portSummary").innerHTML = summary.join("");

  const warnings = [];
  if (!portsData.complete) {
    warnings.push(`<div class="permission-warning"><strong>Inventory may be partial:</strong> ${esc(portsData.error || "The scanner could not inspect all socket tables.")} Check the platform tool and permissions; do not treat this result as complete.</div>`);
  }
  for (const note of portsData.warnings || []) {
    warnings.push(`<div class="permission-warning">${esc(note)}</div>`);
  }
  if (!portsData.connections_available) {
    warnings.push(`<div class="permission-warning">Active remote endpoints and per-connection app names are provided by wTower and are unavailable while it is offline. Local socket ownership is still shown when the OS permits it.</div>`);
  }
  $("#portWarnings").innerHTML = warnings.join("");

  const appQuery = $("#portAppFilter").value.trim().toLowerCase();
  const remoteQuery = $("#portRemoteFilter").value.trim().toLowerCase();
  const proto = $("#portProtocol").value;
  const state = stateSelect.value;
  const exposure = $("#portExposure").value;
  const risk = $("#portRisk").value;
  const filtered = rows.filter((p) => {
    const remote = [p.remote_ip, p.remote_port].join(":").toLowerCase();
    return (!appQuery || p.app.toLowerCase().includes(appQuery)) &&
      (!remoteQuery || remote.includes(remoteQuery)) &&
      (!proto || p.protocol === proto) &&
      (!state || normalizeState(p.state) === state) &&
      (!exposure || p.exposure === exposure) &&
      (!risk || p.risk === risk);
  });
  const riskOrder = { critical: 0, high: 1, medium: 2, low: 3, info: 4, unknown: 5 };
  const sortValue = (p) => {
    if (portSort.key === "local") return [p.local_ip, p.local_port].join(":");
    if (portSort.key === "app") return p.app;
    if (portSort.key === "protocol") return p.protocol;
    if (portSort.key === "remote") return [p.remote_ip, p.remote_port].join(":");
    if (portSort.key === "risk") return String(riskOrder[p.risk] ?? 6).padStart(2, "0");
    return normalizeState(p.state);
  };
  const direction = portSort.direction === "desc" ? -1 : 1;
  filtered.sort((a, b) => String(sortValue(a)).localeCompare(String(sortValue(b)), undefined, { numeric: true, sensitivity: "base" }) * direction);
  if (!filtered.length) {
    $("#portList").innerHTML = `<p class="muted">${rows.length ? "No ports match these filters." : "No local TCP listeners or bound UDP ports were found."}</p>`;
    return;
  }
  const address = (ip, port) => ip ? `${ip}${port ? `:${port}` : ""}` : "—";
  const remoteTypeLabel = (type) => ({
    public: "external · public",
    private: "internal · private",
    loopback: "internal · loopback",
    linklocal: "internal · link-local",
    cgnat: "shared address",
    multicast: "multicast",
    reserved: "reserved",
    invalid: "unclassified",
    unknown: "unclassified",
  }[type] || type);
  const sortHeader = (key, label) => `<button type="button" class="port-sort-head" data-sort-key="${key}" aria-label="Sort by ${label}" aria-sort="${portSort.key === key ? (portSort.direction === "asc" ? "ascending" : "descending") : "none"}">${label}<span aria-hidden="true">${portSort.key === key ? (portSort.direction === "asc" ? "▴" : "▾") : ""}</span></button>`;
  $("#portList").innerHTML = `<div class="port-table-wrap"><table class="port-table">
    <thead><tr><th>${sortHeader("local", "Local IP : port")}</th><th>${sortHeader("app", "App / process")}</th><th>${sortHeader("protocol", "Type")}</th><th>${sortHeader("remote", "Remote endpoint")}</th><th>${sortHeader("risk", "Threat")}</th><th>${sortHeader("state", "State / guidance")}</th></tr></thead>
    <tbody>${filtered.map((p) => {
      const remote = address(p.remote_ip, p.remote_port);
      const remoteType = p.remote_ip ? ` <span class="tag">${esc(remoteTypeLabel(p.remote_type))}</span>` : "";
      const blockBtn = p.remote_ip && p.remote_type === "public" && status?.wtower?.up
        ? `<div><button type="button" class="btn ghost small port-block-ip" data-ip="${esc(p.remote_ip)}" title="Queue a firewall block for ${esc(p.remote_ip)} in wTower">⛔ Block IP</button></div>`
        : "";
      return `<tr>
        <td class="mono port-address">${esc(address(p.local_ip, p.local_port))}</td>
        <td><strong>${esc(p.app)}</strong>${p.pid ? `<div class="muted small">PID ${esc(p.pid)}</div>` : ""}</td>
        <td><span class="tag">${esc(String(p.protocol || "unknown").toUpperCase())}</span><div class="muted small">${esc(p.source)}</div></td>
        <td class="mono">${esc(remote)}${remoteType}${blockBtn}</td>
        <td><span class="permission-status port-risk-${esc(p.risk)}">${esc(p.risk)} risk</span></td>
        <td><strong>${esc(p.state)}</strong>${p.service ? `<div class="muted small">${esc(p.service)} · ${esc(p.purpose)}</div>` : ""}
          <div class="port-advice">${esc(p.advice)}</div></td>
      </tr>`;
    }).join("")}</tbody>
  </table></div>`;
  document.querySelectorAll("#portList .port-block-ip").forEach((b) =>
    b.addEventListener("click", () => blockIPInWTower(b.dataset.ip, b)));
}

// verdictLabel renders the plain-English badge ("safe" / "suspicious" /
// "info") that the engine stamps on every finding.
function verdictLabel(v) {
  return v === "safe" ? "✓ safe" : v === "suspicious" ? "⚠ suspicious" : "ℹ info";
}

function renderMonitor() {
  const m = status.wtower || {};
  $("#monitorPanel").innerHTML = `
    <div class="row"><span class="k">URL</span><span class="mono">${esc(m.url || "")}</span></div>
    <div class="row"><span class="k">state</span><span>${m.up ? "🟢 connected" : "🔴 " + esc(m.last_error || "offline")}</span></div>
    <div class="row"><span class="k">recent events</span><span>${m.events ?? 0}</span></div>
    <div class="row"><span class="k">connections</span><span>${m.connections ?? 0}</span></div>
    <div class="row"><span class="k">last poll</span><span>${timeOf(m.last_poll)}</span></div>
    ${intelRow()}`;
}

// intelRow renders the wGrid line (known-IP intelligence) under the
// monitor summary; hidden while the optional app is not running.
function intelRow() {
  const intel = status.wgrid || {};
  if (!intel.up) return "";
  const provs = (intel.providers || []).join(", ");
  return `<div class="row"><span class="k">wgrid</span>
    <span title="Known-network intelligence from wGrid: ${esc(provs)}">🚔 ${intel.networks} networks ·
    ${(intel.providers || []).length} providers · ${timeOf(intel.updated_at)}</span></div>`;
}

// evidenceApp is the app an alert is about (matching the server's findingApp).
function evidenceApp(a) {
  return String(a.evidence?.app || a.evidence?.name || "");
}

// silencingOf classifies an alert by how its app is currently silenced:
//   excluded — watchdog exclusion: future findings are never recorded
//   autoack  — auto-ack exclusion: recorded but pre-acked, never a popup
//   notify   — nothing silenced; this app's alerts will notify
// Appless alerts (mitm, firewall) have no app to silence → notify.
function silencingOf(a) {
  const app = evidenceApp(a);
  if (!app) return "notify";
  const x = exclusionFor(app);
  if (x?.watchdog) return "excluded";
  if (x?.auto_ack) return "autoack";
  return "notify";
}

function renderAlerts() {
  // app dropdown: distinct alert apps, current selection preserved across
  // the frequent SSE-triggered reloads
  const apps = [...new Set(alerts.map(evidenceApp).filter(Boolean))]
    .sort((a, b) => a.localeCompare(b, undefined, { sensitivity: "base" }));
  const sel = $("#alertApp");
  sel.innerHTML = `<option value="">all apps</option>` +
    apps.map((a) => `<option value="${esc(a)}">${esc(a)}</option>`).join("");
  if (apps.includes(alertAppFilter)) sel.value = alertAppFilter;
  else { alertAppFilter = sel.value; }

  // check dropdown: distinct detector names, selection preserved likewise
  const checks = [...new Set(alerts.map((a) => a.check).filter(Boolean))].sort();
  const checkSel = $("#alertCheck");
  checkSel.innerHTML = `<option value="">all checks</option>` +
    checks.map((c) => `<option value="${esc(c)}">${esc(c)}</option>`).join("");
  if (checks.includes(alertFilter.check)) checkSel.value = alertFilter.check;
  else { alertFilter.check = checkSel.value; }

  // static selects restore straight from the persisted filter state
  $("#sevFilter").value = alertFilter.sev;
  $("#alertState").value = alertFilter.state;
  $("#alertTime").value = alertFilter.window;
  $("#alertSort").value = alertFilter.sort;
  $("#hideAcked").checked = alertFilter.hideAcked;
  if ($("#clearAlertFilters")) {
    const isDefault = !alertAppFilter && !alertFilter.sev && !alertFilter.check &&
      !alertFilter.state && alertFilter.window === "session" && alertFilter.sort === "new" && alertFilter.hideAcked;
    $("#clearAlertFilters").disabled = isDefault;
  }

  const appNeedle = alertAppFilter.toLowerCase();
  const isSession = alertFilter.window === "session";
  const windowSecs = isSession ? 0 : (Number(alertFilter.window) || 0);
  const now = Date.now() / 1000;
  const list = alerts.filter((a) =>
    (!alertFilter.sev || SEVS.indexOf(a.severity) <= SEVS.indexOf(alertFilter.sev)) &&
    (!alertFilter.check || a.check === alertFilter.check) &&
    (!alertFilter.state || silencingOf(a) === alertFilter.state) &&
    (!appNeedle || evidenceApp(a).toLowerCase().includes(appNeedle)) &&
    (!isSession || a.ts >= whawkStartedAt) &&
    (!windowSecs || a.ts >= now - windowSecs) &&
    (!alertFilter.hideAcked || !a.acked));
  if (!list.length) {
    const why = alertFilter.sev ? " at this severity" : "";
    const when = isSession ? " since start" : (windowSecs ? " in this window" : "");
    $("#alertList").innerHTML = `<p class="muted">No alerts${why}${when} — wHawk is watching.</p>`;
    return;
  }
  const sorters = {
    new: (a, b) => b.ts - a.ts,
    old: (a, b) => a.ts - b.ts,
    // SEVS is critical-first, so its index already ranks severity descending
    sev: (a, b) => (SEVS.indexOf(a.severity) - SEVS.indexOf(b.severity)) || (b.ts - a.ts),
    sev_asc: (a, b) => (SEVS.indexOf(b.severity) - SEVS.indexOf(a.severity)) || (b.ts - a.ts),
    hits: (a, b) => (b.count - a.count) || (b.ts - a.ts),
  };
  list.sort(sorters[alertFilter.sort] || sorters.new);

  $("#alertList").innerHTML = list.map((a) => `
    <div class="alert ${esc(a.severity)} ${a.acked ? "acked" : ""}" data-id="${a.id}">
      <div class="alert-head">
        <div class="alert-badges">
          <span class="sev">${esc(a.severity)}</span>
          ${a.verdict ? `<span class="tag verdict-${esc(a.verdict)}">${verdictLabel(a.verdict)}</span>` : ""}
        </div>
        <div class="alert-actions">
          ${alertTowerLink(a.evidence)}
          ${alertBlockBtn(a.evidence)}
          ${alertRollbackBtn(a)}
          ${evidenceApp(a) ? alertExcludeBtn(evidenceApp(a)) + alertAutoAckBtn(evidenceApp(a)) : ""}
          <button class="btn ghost small ack" data-id="${a.id}">${a.acked ? "✓" : "ack"}</button>
          <button class="btn ghost small del" data-id="${a.id}" title="delete this alert">🗑</button>
        </div>
      </div>
      <div class="title">${esc(a.title)}</div>
      <div class="detail">${esc(a.detail)}</div>
      ${a.plain ? `<div class="detail plain">${esc(a.plain)}</div>` : ""}
      <div class="meta">
        <span>#${a.id}</span><span>${esc(a.check)}</span>
        <span>×${a.count}</span><span>${timeOf(a.first_ts)} → ${timeOf(a.ts)}</span>
      </div>
      ${a.evidence ? `<details class="evid-wrap" data-id="${a.id}"${openEvidenceIds.has(a.id) ? " open" : ""}><summary>Evidence</summary><pre class="evid">${esc(JSON.stringify(a.evidence, null, 1))}</pre></details>` : ""}
    </div>`).join("");
  document.querySelectorAll(".alert details.evid-wrap").forEach((d) =>
    d.addEventListener("toggle", () => {
      const id = Number(d.dataset.id);
      if (d.open) openEvidenceIds.add(id);
      else openEvidenceIds.delete(id);
    }));
  document.querySelectorAll(".alert button.ack").forEach((b) =>
    b.addEventListener("click", async () => {
      await api("/api/ack", { method: "POST", body: JSON.stringify({ id: Number(b.dataset.id) }) });
      loadAlerts();
    }));
  document.querySelectorAll(".alert button.del").forEach((b) =>
    b.addEventListener("click", async () => {
      await api("/api/alerts", { method: "DELETE", body: JSON.stringify({ id: Number(b.dataset.id) }) });
      loadAlerts();
    }));
  // toggleExclusion flips one exclusion scope for an app (watchdog silence
  // or auto-ack); both alert-row buttons share it
  const toggleExclusion = async (b, field, what) => {
    const app = b.dataset.app;
    const on = !!(exclusionFor(app)?.[field]);
    try {
      const d = await api("/api/exclusions", {
        method: "POST",
        body: JSON.stringify({ app, field, value: !on }),
      });
      exclusions = d.exclusions || [];
      renderAlerts(); // button flips to its new state
      loadAlerts();   // silencing applies server-side — refresh the rows
    } catch (e) {
      alert(`Could not save ${what}: ` + e.message);
    }
  };
  document.querySelectorAll(".alert button.excl").forEach((b) =>
    b.addEventListener("click", () => toggleExclusion(b, "watchdog", "exclusion")));
  // auto-ack: future alerts from this app are recorded pre-acked — history
  // and hit counts only, never a popup; existing unacked rows are acked too
  document.querySelectorAll(".alert button.aack").forEach((b) =>
    b.addEventListener("click", () => toggleExclusion(b, "auto_ack", "auto-ack")));
  // the AppScope bridge: queue a block rule for a remote IP in the running
  // monitor (it validates again; its Grant flow enforces it)
  document.querySelectorAll(".alert button.asblock").forEach((b) =>
    b.addEventListener("click", () => blockIPInWTower(b.dataset.ip, b)));
  document.querySelectorAll(".alert button.asunblock").forEach((b) =>
    b.addEventListener("click", async () => {
      b.disabled = true;
      try {
        await api("/api/wtower/unblock", {
          method: "POST",
          body: JSON.stringify({
            alert_id: Number(b.dataset.id),
            rule_id: Number(b.dataset.rule),
            kind: b.dataset.kind || "ip",
          }),
        });
        loadAlerts();
      } catch (e) {
        alert("Could not rollback block in wTower: " + e.message);
        b.disabled = false;
      }
    }));
}

function alertTowerLink(ev) {
  const url = status?.wtower?.url;
  if (!url || !ev) return "";
  const ip = ev.remote || ev.remote_ip || ev.ip;
  const app = ev.app || ev.proc;
  if (!ip && !app) return "";
  return `<a class="btn ghost small" href="${esc(url)}" target="_blank" rel="noopener" title="Inspect in wTower">↗ wTower</a>`;
}

function alertRollbackBtn(a) {
  const ar = a?.evidence?.auto_response;
  if (!ar) return "";
  if (ar.rolled_back) return '<span class="tag">rolled back</span>';
  if (ar.status === "dry_run") return '<span class="tag">dry-run</span>';
  if (ar.status === "applied" && ar.rule_id > 0) {
    return `<button class="btn ghost small asunblock" data-id="${a.id}" data-rule="${ar.rule_id}" data-kind="${esc(ar.kind || "ip")}" title="Remove auto-applied block in wTower">↩ rollback</button>`;
  }
  return "";
}

// alertExcludeBtn is the one-click watchdog silence on an alert row: the app
// the alert is about (its evidence) goes straight into the exclusion list —
// no digging through every installed app in the Exclusions tab.
function alertExcludeBtn(app) {
  const on = !!(exclusionFor(app)?.watchdog);
  return `<button class="btn ghost small excl ${on ? "on" : ""}" data-app="${esc(app)}"
    title="${on
      ? `Watchdog exclusion active for ${esc(app)} — click to remove it`
      : `Stop all alerts and notifications for ${esc(app)} (adds a Watchdog exclusion)`}"
    >${on ? "🔕 excluded" : "🔕 exclude"}</button>`;
}

// alertAutoAckBtn sets the auto_ack scope: the app keeps alerting into
// history (counts preserved) but every alert lands pre-acked — no popup,
// and it stops showing under "hide acked".
function alertAutoAckBtn(app) {
  const on = !!(exclusionFor(app)?.auto_ack);
  return `<button class="btn ghost small aack ${on ? "on" : ""}" data-app="${esc(app)}"
    title="${on
      ? `Auto-ack active for ${esc(app)} — its alerts land pre-acked; click to turn it off`
      : `Record future alerts for ${esc(app)} pre-acked (history only, no popup, existing rows acked)`}"
    >${on ? "🤫 auto-ack on" : "🤫 auto-ack"}</button>`;
}

// evidenceRemoteIP pulls the blockable public IPv4 out of an alert's
// evidence (privacy_exfil carries "remote": "ip:port"; others "ip" or
// "remote_ip"). Empty when the alert has no blockable endpoint.
function evidenceRemoteIP(evidence) {
  if (!evidence) return "";
  for (const key of ["ip", "remote_ip", "remote"]) {
    const v = String(evidence[key] || "").trim();
    if (!v) continue;
    const ip = key === "remote" ? v.split(":")[0] : v;
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) return ip;
  }
  return "";
}

async function blockIPInWTower(ip, btn) {
  if (!ip) return;
  if (!confirm(`Queue a firewall block for ${ip} in wTower?\n\n` +
      `The rule appears in wTower's Blocked panel; if its blocking ` +
      `grant is installed it enforces immediately, otherwise click ` +
      `grant there once.`)) {
    return;
  }
  if (btn) btn.disabled = true;
  try {
    const d = await api("/api/wtower/block", {
      method: "POST",
      body: JSON.stringify({ ip }),
    });
    const st = d.monitor?.status || "queued";
    alert(`Block rule for ${ip} saved in wTower (status: ${st}).`);
  } catch (e) {
    alert("Could not reach wTower: " + e.message);
  } finally {
    if (btn) btn.disabled = false;
  }
}

// alertBlockBtn — "wHawk finds it, you approve it, wTower cuts it":
// queues an IP block rule in the running wTower over loopback
// (the rule lands behind wTower's own Grant/Validation guardrails).
function alertBlockBtn(evidence) {
  const ip = evidenceRemoteIP(evidence);
  if (!ip) return "";
  return `<button class="btn ghost small asblock" data-ip="${esc(ip)}"
    title="Queue a firewall block for ${esc(ip)} in wTower (lands as a queued rule in its Blocked panel)"
    >⛔ AppScope</button>`;
}

function appMetaText(app) {
  return [app.identifier, app.path && app.path !== app.identifier ? app.path : ""]
    .filter(Boolean)
    .join(" · ");
}

function renderPermissions() {
  if (!permissionData) return;
  updateRemovalHelp(permissionData.platform);
  const apps = permissionApps().map((app) => ({
    ...app,
    permissions: (app.permissions || []).filter((p) => !isFirewallPermission(p)),
  }));
  const accesses = apps.flatMap((app) => app.permissions || []);
  const granted = accesses.filter((p) => p.status === "granted").length;
  const declared = accesses.filter((p) => p.status === "declared").length;
  const unknown = accesses.filter((p) => p.status === "unknown").length;
  const stale = accesses.filter((p) => p.stale).length;
  $("#permissionSummary").innerHTML = `
    <button class="permission-stat" type="button" data-permission-status=""><strong>${apps.length}</strong><span>apps found</span></button>
    <button class="permission-stat ${$("#permissionStatus").value === "granted" ? "active" : ""}" type="button" data-permission-status="granted" title="Show apps with reported granted access"><strong>${granted}</strong><span>reported grants</span></button>
    <button class="permission-stat ${$("#permissionStatus").value === "declared" ? "active" : ""}" type="button" data-permission-status="declared"><strong>${declared}</strong><span>declared capabilities</span></button>
    <button class="permission-stat ${$("#permissionStatus").value === "unknown" ? "active" : ""}" type="button" data-permission-status="unknown"><strong>${unknown}</strong><span>unknown states</span></button>
    <button class="permission-stat ${$("#permissionStatus").value === "leftover" ? "active" : ""}" type="button" data-permission-status="leftover" title="Show grants left behind by apps that are no longer installed"><strong>${stale}</strong><span>leftover grants</span></button>
    <span class="muted small">Scanned ${timeOf(permissionData.scanned_at)} · ${esc(permissionData.platform || "")}</span>`;

  const categories = [...new Set(accesses.map((p) => p.category).filter(Boolean))].sort();
  const sources = [...new Set(apps.map((a) => a.source)
    .filter((source) => source && !source.toLowerCase().includes("firewall")))].sort();
  const category = $("#permissionCategory").value;
  const source = $("#permissionSource").value;
  $("#permissionCategory").innerHTML = `<option value="">All categories</option>` +
    categories.map((c) => `<option value="${esc(c)}">${esc(c)}</option>`).join("");
  $("#permissionSource").innerHTML = `<option value="">All sources</option>` +
    sources.map((s) => `<option value="${esc(s)}">${esc(s)}</option>`).join("");
  if (categories.includes(category)) $("#permissionCategory").value = category;
  if (sources.includes(source)) $("#permissionSource").value = source;

  $("#permissionWarnings").innerHTML = (guardrailsOff ? [guardrailsOffWarning] : [])
    .concat((Array.isArray(permissionData.warnings) ? permissionData.warnings : [])
      .filter((warning) => !String(warning || "").toLowerCase().includes("firewall")))
    .map((warning) => `<div class="permission-warning">${esc(warning)}</div>`).join("");
  renderFirewall();

  const query = $("#permissionSearch").value.trim().toLowerCase();
  const selectedCategory = $("#permissionCategory").value;
  const selectedStatus = $("#permissionStatus").value;
  const selectedSource = $("#permissionSource").value;
  const hasFilters = Boolean(query || selectedCategory || selectedStatus || selectedSource);
  $("#clearPermissionFilters").disabled = !hasFilters;
  const filtered = apps.map((app) => {
    const appMatches = !query || [app.name, app.identifier, app.path].some((value) =>
      String(value || "").toLowerCase().includes(query));
    const permissions = (app.permissions || []).filter((p) =>
      (!selectedCategory || p.category === selectedCategory) &&
      (!selectedStatus || (selectedStatus === "leftover" ? p.stale : p.status === selectedStatus) ||
        (selectedStatus === "limited" && p.status === "restricted")) &&
      (!query || appMatches || [p.category, p.name, p.status, p.scope, p.detail]
        .some((value) => String(value || "").toLowerCase().includes(query))));
    return { app, permissions, appMatches };
  }).filter(({ app, permissions, appMatches }) =>
    (!selectedSource || app.source === selectedSource) &&
    (appMatches || permissions.length > 0) &&
    (permissions.length > 0 || (!selectedCategory && !selectedStatus)));

  if (!filtered.length) {
    $("#permissionList").innerHTML = `<p class="muted">No apps match these filters.</p>`;
    return;
  }
  // App Access groups mirror Live Access: start collapsed, remember their
  // open state across re-renders; a fresh filter opens its matches once and
  // collapse/expand stays available afterwards.
  const permAppKey = (app) => String(app.identifier || app.name);
  const filterKey = [query, selectedCategory, selectedStatus, selectedSource].join("\x1f");
  if (filterKey !== lastPermFilterKey) {
    lastPermFilterKey = filterKey;
    openPermissionApps.clear();
    for (const { app, permissions } of filtered) {
      if (permissions.length) openPermissionApps.add(permAppKey(app));
    }
  }
  const collapsible = filtered.filter(({ permissions }) => permissions.length > 0);
  const anyCollapsed = collapsible.some(({ app }) => !openPermissionApps.has(permAppKey(app)));
  const tbtn = $("#togglePermissionGroups");
  if (tbtn) {
    tbtn.disabled = !collapsible.length;
    tbtn.textContent = anyCollapsed ? "Expand all" : "Collapse all";
  }
  $("#permissionList").innerHTML = filtered.map(({ app, permissions }) => {
    const key = permAppKey(app);
    const open = openPermissionApps.has(key);
    const rows = `<div class="permission-rows">${permissions.map((p) => `
        <div class="permission-row">
          <span class="permission-category">${esc(p.category)}</span>
          <span class="permission-name">${esc(p.name)}</span>
          <span class="permission-side">
            <span class="permission-status ${esc(p.status)}">${esc(p.status)}</span>
            ${permissionRowActions(app, p)}
            ${p.stale ? `<span class="permission-stale" title="This app is no longer installed — leftover grant">leftover</span>` : ""}
            ${p.scope ? `<span class="permission-scope">${esc(p.scope)}</span>` : ""}
          </span>
          <span class="permission-last-used">Last accessed: ${p.last_accessed ? esc(timeOf(p.last_accessed)) : "Not reported"}</span>
          ${p.detail ? `<div class="permission-detail">${esc(p.detail)}</div>` : ""}
        </div>`).join("")}</div>`;
    if (!permissions.length) {
      return `
    <article class="permission-app">
      <div class="permission-app-head">
        <div><h3>${esc(app.name)}</h3>
          <div class="permission-app-meta">${esc(appMetaText(app))}</div></div>
        <span class="tag">${esc(app.source || "unknown source")}</span>
      </div>
      <p class="muted small no-permissions">No permission grants reported by this platform source.</p>
    </article>`;
    }
    return `
    <article class="permission-app">
      <button class="permission-app-head sens-app-toggle perm-app-toggle" type="button"
        data-app="${esc(key)}" aria-expanded="${open}"
        title="${open ? "Collapse" : "Expand"} ${esc(app.name)}'s permissions">
        <span class="sens-head-left">
          <span class="chevron" aria-hidden="true">▸</span>
          <span class="sens-app-title">
            <span class="sens-app-name">${esc(app.name)}</span>
            <span class="permission-app-meta">${esc(appMetaText(app))}</span>
          </span>
        </span>
        <span class="perm-head-right">
          <span class="tag">${esc(app.source || "unknown source")}</span>
          <span class="tag">${permissions.length} grant${permissions.length > 1 ? "s" : ""}</span>
        </span>
      </button>
      ${open ? rows : ""}
    </article>`;
  }).join("");
  wirePermissionActions("#permissionList");
  wirePermissionGroups();
}

// App Access open/closed groups, remembered across the summary/filter-driven
// re-renders (same pattern as Live Access). lastPermFilterKey re-opens the
// matches whenever the filter combo changes.
const openPermissionApps = new Set();
let lastPermFilterKey = "\x00";

function wirePermissionGroups() {
  document.querySelectorAll("#permissionList .perm-app-toggle").forEach((b) =>
    b.addEventListener("click", () => {
      const key = b.dataset.app;
      if (openPermissionApps.has(key)) openPermissionApps.delete(key);
      else openPermissionApps.add(key);
      keepScroll(renderPermissions);
    }));
}

function isFirewallPermission(permission) {
  return String(permission.source || "").toLowerCase().includes("firewall");
}

function renderFirewall() {
  if (!permissionData) return;
  const apps = permissionApps().map((app) => ({
    ...app,
    permissions: (app.permissions || []).filter(isFirewallPermission),
  })).filter((app) => app.permissions.length);
  const accesses = apps.flatMap((app) => app.permissions);
  const statuses = [...new Set(accesses.map((p) => p.status).filter(Boolean))].sort();
  const sources = [...new Set(accesses.map((p) => p.source).filter(Boolean))].sort();
  const selectedStatus = $("#firewallStatus").value;
  const selectedSource = $("#firewallSource").value;
  $("#firewallStatus").innerHTML = `<option value="">All statuses</option>` +
    statuses.map((s) => `<option value="${esc(s)}">${esc(s)}</option>`).join("");
  $("#firewallSource").innerHTML = `<option value="">All sources</option>` +
    sources.map((s) => `<option value="${esc(s)}">${esc(s)}</option>`).join("");
  if (statuses.includes(selectedStatus)) $("#firewallStatus").value = selectedStatus;
  if (sources.includes(selectedSource)) $("#firewallSource").value = selectedSource;

  $("#firewallWarnings").innerHTML = (guardrailsOff ? [guardrailsOffWarning] : [])
    .concat((Array.isArray(permissionData.warnings) ? permissionData.warnings : [])
      .filter((warning) => String(warning || "").toLowerCase().includes("firewall")))
    .map((warning) => `<div class="permission-warning">${esc(warning)}</div>`).join("");

  const query = $("#firewallSearch").value.trim().toLowerCase();
  const statusFilter = $("#firewallStatus").value;
  const sourceFilter = $("#firewallSource").value;
  const directionFilter = $("#firewallDirection").value;
  const hasFilters = Boolean(query || statusFilter || sourceFilter || directionFilter);
  $("#clearFirewallFilters").disabled = !hasFilters;
  const filtered = apps.map((app) => {
    const appMatches = !query || [app.name, app.identifier, app.path].some((value) =>
      String(value || "").toLowerCase().includes(query));
    const permissions = app.permissions.filter((p) =>
      (!statusFilter || p.status === statusFilter) &&
      (!sourceFilter || p.source === sourceFilter) &&
      (!directionFilter || p.dir === directionFilter) &&
      (!query || appMatches || [p.category, p.name, p.status, p.scope, p.detail, p.dir]
        .some((value) => String(value || "").toLowerCase().includes(query))));
    return { app, permissions };
  }).filter(({ permissions }) => permissions.length);

  if (!filtered.length) {
    $("#firewallList").innerHTML = `<p class="muted">${accesses.length ? "No firewall rules match these filters." : "No firewall rules reported for this platform."}</p>`;
    return;
  }
  const bundleRoot = (path) => {
    const s = String(path || "");
    const idx = s.indexOf(".app/");
    if (idx !== -1) return s.slice(0, idx + 4);
    return s.endsWith(".app") ? s : "";
  };
  const groups = [];
  const byKey = new Map();
  for (const { app, permissions } of filtered) {
    const root = bundleRoot(app.path);
    const key = root
      ? `bundle:${root.toLowerCase()}`
      : `name:${String(app.name || app.identifier || app.path).toLowerCase()}`;
    let g = byKey.get(key);
    if (!g) {
      g = { app, root, entries: [] };
      byKey.set(key, g);
      groups.push(g);
    } else if (root && app.path === root) {
      g.app = app;
    }
    for (const p of permissions) g.entries.push({ app, p });
  }
  $("#firewallList").innerHTML = groups.map((g) => {
    const distinctPaths = new Set(g.entries.map((e) => e.app.path).filter(Boolean));
    const multiPath = distinctPaths.size > 1;
    const headerMeta = g.root || (multiPath ? `${distinctPaths.size} paths` : appMetaText(g.app));
    const src = g.entries[0].p.source || g.app.source || "unknown source";
    return `
    <article class="permission-app">
      <div class="permission-app-head">
        <div><h3>${esc(g.app.name)}</h3>
          <div class="permission-app-meta">${esc(headerMeta)}</div></div>
        <span class="tag">${esc(src)}</span>
      </div>
      <div class="permission-rows">${g.entries.map(({ app, p }) => {
        const canRemove = app.path && (p.source === "macOS firewall" ||
          (p.source === "Windows firewall" && app.identifier !== "windows.defender.firewall"));
        const guarded = p.source === "macOS firewall" && !guardrailsOff && systemPathProtected(app.path);
        const dir = p.dir === "out" ? "out" : "in";
        const showPath = multiPath && app.path;
        const detailHtml = showPath || p.detail
          ? `<div class="permission-detail">${showPath ? `<span class="mono">${esc(app.path)}</span>${p.detail ? " — " : ""}` : ""}${esc(p.detail || "")}</div>`
          : "";
        return `
        <div class="permission-row">
          <span class="permission-category">${canRemove ? `<label class="fw-pick" title="${guarded ? "Blocked by Guardrails (macOS system software)" : "Select for bulk removal"}"><input type="checkbox" class="fw-select" data-path="${esc(app.path)}" data-dir="${dir}" data-name="${esc(app.name)}" ${guarded ? "disabled" : ""}> ${esc(p.category)}</label>` : esc(p.category)}</span>
          <span class="permission-name">${esc(p.name)}</span>
          <span class="permission-side">
            <span class="permission-status ${esc(p.status)}">${esc(p.status)}</span>
            ${p.dir ? `<span class="permission-scope">${p.dir === "out" ? "Outgoing" : "Incoming"}</span>` : ""}
            ${permissionRowActions(app, p)}
            ${p.scope ? `<span class="permission-scope">${esc(p.scope)}</span>` : ""}
          </span>
          ${detailHtml}
        </div>`;
      }).join("")}</div>
    </article>`;
  }).join("");
  wirePermissionActions("#firewallList");
  wireFirewallBulk();
}

function updateFirewallBulkUI() {
  const boxes = [...document.querySelectorAll("#firewallList .fw-select:not(:disabled)")];
  const checked = boxes.filter((b) => b.checked);
  const rmBtn = $("#fwRemoveSelected");
  const selBtn = $("#fwSelectVisible");
  if (rmBtn) {
    rmBtn.hidden = checked.length === 0;
    rmBtn.textContent = `Remove selected (${checked.length})`;
  }
  const bulkBar = $("#fwBulkBar");
  if (bulkBar) {
    bulkBar.hidden = checked.length === 0;
    const cnt = $("#fwBulkCount");
    if (cnt) cnt.textContent = `${checked.length} firewall rule${checked.length === 1 ? "" : "s"} selected`;
    const bulkRm = $("#fwBulkRemove");
    if (bulkRm) bulkRm.textContent = `Remove selected (${checked.length})`;
  }
  if (selBtn) {
    selBtn.disabled = boxes.length === 0;
    selBtn.textContent = boxes.length > 0 && checked.length === boxes.length ? "Clear selection" : "Select visible";
  }
}

function wireFirewallBulk() {
  document.querySelectorAll("#firewallList .fw-select").forEach((cb) =>
    cb.addEventListener("change", updateFirewallBulkUI));
  updateFirewallBulkUI();
}

// Live Access ---------------------------------------------------------------
const SENS_KINDS = {
  camera: "🎥 camera",
  microphone: "🎤 microphone",
  password_manager: "🔑 password manager",
  sensitive_file: "📄 sensitive file",
  watched: "👁 watched path",
};

// App groups start collapsed and remember their open state across the
// fast-tick re-renders (the whole list is re-rendered on every scan).
const openSensitiveApps = new Set();
// last filter combo Live Access rendered with — a change re-opens the
// matches once; the user's collapses then survive scan refreshes
let lastSensFilterKey = "\x00";

const sensKindWord = {
  camera: "camera", microphone: "microphone",
  password_manager: "password manager", sensitive_file: "sensitive file",
  watched: "watched path",
};

function groupSummary(items) {
  const byKind = {};
  for (const a of items) byKind[a.kind] = (byKind[a.kind] || 0) + 1;
  return Object.entries(byKind).map(([k, n]) =>
    `${n} ${sensKindWord[k] || k}${n > 1 ? "s" : ""}`).join(" · ");
}

function renderSensitive() {
  if (!sensitiveData) return;
  const access = sensitiveAccess();
  const counts = { camera: 0, microphone: 0, password_manager: 0, sensitive_file: 0, watched: 0 };
  let live = 0;
  for (const a of access) {
    if (counts[a.kind] != null) counts[a.kind]++;
    if (a.live) live++;
  }
  const kindSel = $("#sensitiveKind").value;
  const appSel = $("#sensitiveApp").value;
  const query = $("#sensitiveSearch").value.trim().toLowerCase();
  const kind = $("#sensitiveKind").value;
  const app = $("#sensitiveApp").value;
  const liveOnly = $("#sensitiveLiveOnly").checked;
  const apps = [...new Set(access.map((a) => a.app))].sort((a, b) =>
    a.localeCompare(b, undefined, { sensitivity: "base" }));
  // rebuild the app dropdown each refresh, keeping the current selection
  $("#sensitiveApp").innerHTML = `<option value="">All apps</option>` +
    apps.map((a) => `<option value="${esc(a)}">${esc(a)}</option>`).join("");
  if (apps.includes(appSel)) $("#sensitiveApp").value = appSel;
  $("#sensitiveSummary").innerHTML = `
    <button class="permission-stat ${kindSel === "" ? "active" : ""}" type="button" data-sens-kind=""><strong>${new Set(access.map((a) => a.app)).size}</strong><span>apps</span></button>
    <button class="permission-stat ${kindSel === "camera" ? "active" : ""}" type="button" data-sens-kind="camera"><strong>${counts.camera}</strong><span>camera</span></button>
    <button class="permission-stat ${kindSel === "microphone" ? "active" : ""}" type="button" data-sens-kind="microphone"><strong>${counts.microphone}</strong><span>microphone</span></button>
    <button class="permission-stat ${kindSel === "password_manager" ? "active" : ""}" type="button" data-sens-kind="password_manager"><strong>${counts.password_manager}</strong><span>password managers</span></button>
    <button class="permission-stat ${kindSel === "sensitive_file" ? "active" : ""}" type="button" data-sens-kind="sensitive_file"><strong>${counts.sensitive_file}</strong><span>sensitive files</span></button>
    <button class="permission-stat ${kindSel === "watched" ? "active" : ""}" type="button" data-sens-kind="watched" title="Paths you asked to be told about — these alert on their own"><strong>${counts.watched}</strong><span>watched paths</span></button>
    <button class="permission-stat ${liveOnly ? "active" : ""}" type="button" data-sens-live="1"
      title="Show only accesses held right now (toggles the live-only filter)"><strong>${live}</strong><span>live right now</span></button>
    <span class="muted small">Scanned ${timeOf(sensitiveData.scanned_at)} · ${esc(sensitiveData.platform || "")}</span>`;

  const notes = (sensitiveData.unavailable ? [sensitiveData.unavailable] : [])
    .concat(Array.isArray(sensitiveData.notes) ? sensitiveData.notes : []);
  $("#sensitiveNotes").innerHTML = notes
    .map((n) => `<div class="permission-warning">${esc(n)}</div>`).join("");

  $("#clearSensitiveFilters").disabled = !(query || kind || app || liveOnly);
  const rows = access.filter((a) =>
    (!kind || a.kind === kind) &&
    (!app || a.app === app) &&
    (!liveOnly || a.live) &&
    (!query || [a.app, a.target, a.kind, a.detail, a.source]
      .some((v) => String(v || "").toLowerCase().includes(query))));

  if (!rows.length) {
    const tb0 = $("#toggleSensitiveGroups");
    if (tb0) tb0.disabled = true;
    $("#sensitiveList").innerHTML = `<p class="muted">${access.length
      ? "No live access matches these filters."
      : "No app is currently holding a camera/mic device, password-manager data or a sensitive file this scan can see."}</p>`;
    return;
  }
  const byApp = new Map();
  for (const a of rows) {
    if (!byApp.has(a.app)) byApp.set(a.app, []);
    byApp.get(a.app).push(a);
  }
  // A fresh filter opens its matches once; collapse/expand stays available
  // after that — groups the user closes stay closed until filters change.
  const filterKey = [query, kind, app, liveOnly].join("\x1f");
  if (filterKey !== lastSensFilterKey) {
    lastSensFilterKey = filterKey;
    openSensitiveApps.clear();
    for (const a of rows) openSensitiveApps.add(a.app);
  }
  const anyCollapsed = [...byApp.keys()].some((a) => !openSensitiveApps.has(a));
  const tbtn = $("#toggleSensitiveGroups");
  if (tbtn) {
    tbtn.disabled = !rows.length;
    tbtn.textContent = anyCollapsed ? "Expand all" : "Collapse all";
  }
  $("#sensitiveList").innerHTML = [...byApp.entries()].map(([appName, items]) => {
    const open = openSensitiveApps.has(appName);
    return `
    <article class="permission-app">
      <button class="permission-app-head sens-app-toggle" type="button"
        data-app="${esc(appName)}" aria-expanded="${open}"
        title="${open ? "Collapse" : "Expand"} ${esc(appName)}'s accesses">
        <span class="sens-head-left">
          <span class="chevron" aria-hidden="true">▸</span>
          <span class="sens-app-title">
            <span class="sens-app-name">${esc(appName)}</span>
            <span class="permission-app-meta">pid ${items[0].pid || "?"} · ${esc(items[0].source || "")} · ${esc(groupSummary(items))}</span>
          </span>
        </span>
        <span class="tag">${items.length} access${items.length > 1 ? "es" : ""}</span>
      </button>
      ${open ? `<div class="permission-rows">${items.map((a) => `
        <div class="permission-row">
          <span class="permission-category sens-kind-${esc(a.kind)}">${SENS_KINDS[a.kind] || esc(a.kind)}</span>
          <span class="permission-name mono">${esc(a.target || "")}</span>
          <span class="permission-side">
            ${a.live ? `<span class="permission-status granted">live</span>` : `<span class="permission-status">recent</span>`}
            ${a.denied ? `<span class="permission-status denied" title="The app keeps requesting access while the OS answers Deny">denied attempts</span>` : ""}
            ${a.source ? `<span class="permission-scope" title="How wHawk knows this — the source is the sensor that reported the access, not the app using it">via ${esc(a.source)}</span>` : ""}
            ${a.target ? sensExcludeBtn(a) : ""}
          </span>
          <span class="permission-last-used">${a.live ? "Held at scan time" : a.last_used ? `Last used: ${esc(timeOf(a.last_used))}` : "—"}</span>
          ${a.detail ? `<div class="permission-detail">${esc(a.detail)}</div>` : ""}
        </div>`).join("")}</div>` : ""}
    </article>`;
  }).join("");
  wireSensitiveGroups();
}

function wireSensitiveGroups() {
  document.querySelectorAll("#sensitiveList .sens-app-toggle").forEach((b) =>
    b.addEventListener("click", () => {
      const name = b.dataset.app;
      if (openSensitiveApps.has(name)) openSensitiveApps.delete(name);
      else openSensitiveApps.add(name);
      keepScroll(renderSensitive);
    }));
  wireSensitiveExcludes();
}

// targetExclusionFor finds the per-target exclusion entry (one file/device of
// one app), if any. App matched like exclusionFor; target matched on the full
// string, case-insensitive.
function targetExclusionFor(app, target) {
  const lT = String(target || "").toLowerCase();
  if (!lT) return null;
  for (const x of exclusions) {
    if (!namesOverlap(x.app, app)) continue;
    const hit = (x.targets || []).find((t) => String(t.target || "").toLowerCase() === lT);
    if (hit) return hit;
  }
  return null;
}

// sensExcludeBtn is the per-row popup switch: it silences alerts for this one
// app+target pair only — an app holding two sensitive files keeps alerting on
// the other one.
function sensExcludeBtn(a) {
  const on = !!(targetExclusionFor(a.app, a.target)?.watchdog);
  return `<button class="btn ghost small row-action sens-exclude ${on ? "on" : ""}"
    data-app="${esc(a.app)}" data-target="${esc(a.target)}"
    title="${on
      ? "Popups are OFF for this app touching this one target — click to turn them back on"
      : "Turn popups OFF for this app touching this one target only — other targets of the same app still alert"}"
    >${on ? "🔕 popup off" : "🔔 popup on"}</button>`;
}

function wireSensitiveExcludes() {
  document.querySelectorAll("#sensitiveList .sens-exclude").forEach((b) =>
    b.addEventListener("click", async () => {
      const on = !!targetExclusionFor(b.dataset.app, b.dataset.target)?.watchdog;
      try {
        const d = await api("/api/exclusions", {
          method: "POST",
          body: JSON.stringify({ app: b.dataset.app, target: b.dataset.target, field: "watchdog", value: !on }),
        });
        exclusions = d.exclusions || [];
        renderSensitive();
      } catch (e) {
        alert("Could not save the per-file exclusion: " + e.message);
      }
    }));
}

// Exclusions -----------------------------------------------------------------
// The tab lists every app wHawk has seen anywhere — alert evidence, the
// Live Access snapshot and the App Access inventory — with a checkbox per
// scope. Toggles POST to /api/exclusions; the server persists them and its
// checks enforce them at scan time (watchdog: no alert, no notification).

// prettyAppName collapses raw identifiers (binary paths from lsof/monitor
// evidence, bundle paths) to the name a person recognises: the basename of a
// path, minus a .app extension. Exclusion matching is substring-based on the
// server, so the short form still covers the long one.
function prettyAppName(name) {
  let sName = String(name || "").trim();
  if (sName.startsWith("/")) {
    sName = sName.split("/").filter(Boolean).pop() || sName;
    sName = sName.replace(/\.app$/i, "");
  }
  return sName;
}

function containsAppTerm(haystack, needle) {
  const lh = String(haystack || "").trim().toLowerCase();
  const ln = String(needle || "").trim().toLowerCase();
  if (!lh || !ln) return false;
  if (lh === ln) return true;
  for (let off = 0; off <= lh.length - ln.length;) {
    const idx = lh.indexOf(ln, off);
    if (idx < 0) return false;
    if (idx === 0 || !/[a-z0-9]/i.test(lh[idx - 1])) return true;
    off = idx + 1;
  }
  return false;
}

function mergeExclusions(matches) {
  if (!matches.length) return null;
  return matches.reduce((acc, x) => ({
    app: acc.app || x.app,
    watchdog: acc.watchdog || !!x.watchdog,
    auto_ack: acc.auto_ack || !!x.auto_ack,
    live: acc.live || !!x.live,
    app_access: acc.app_access || !!x.app_access,
    targets: [...acc.targets, ...(x.targets || [])],
  }), { app: "", watchdog: false, auto_ack: false, live: false, app_access: false, targets: [] });
}

function exclusionFor(app) {
  return mergeExclusions(exclusions.filter((x) => namesOverlap(x.app, app)));
}

// namesOverlap mirrors the server's containment match: either name
// containing the other at a word/segment start boundary (case-insensitive)
// counts as the same app.
function namesOverlap(a, b) {
  return containsAppTerm(a, b) || containsAppTerm(b, a);
}

async function loadExclusions() {
  $("#exclusionList").innerHTML = `<p class="muted">Loading apps…</p>`;
  try {
    try { exclusions = (await api("/api/exclusions")).exclusions || []; } catch { /* server pre-dating the endpoint */ }
    // the app list needs the inventory + live snapshot; fetch what's missing
    if (!permissionData) {
      try { permissionData = await api("/api/permissions"); } catch { /* optional */ }
    }
    if (!sensitiveData) {
      try { sensitiveData = await api("/api/sensitive"); } catch { /* optional */ }
    }
    renderExclusions();
  } catch (e) {
    // a render error used to leave the placeholder on screen for good
    $("#exclusionList").innerHTML = `<p class="permission-warning">Could not load exclusions: ${esc(e.message)}</p>`;
  }
}

// appSeenNow reports whether an app appears in a CURRENT scan — the Live
// Access snapshot or the App Access inventory (leftover/stale TCC grants of
// uninstalled apps don't count: their permissions are all flagged stale).
// Rows that fail this are likely uninstalled apps whose exclusion rows
// lingered on.
function appSeenNow(name) {
  if (!String(name || "").trim()) return false;
  const overlaps = (v) => namesOverlap(v, name);
  if ((sensitiveData?.access || []).some((a) => overlaps(a.app))) return true;
  const papp = permissionApps().find((a) => overlaps(a.name) || overlaps(a.identifier));
  if (!papp) return false;
  const perms = papp.permissions || [];
  return perms.length === 0 || perms.some((p) => !p.stale);
}

// uninstalledExcludedApps lists the persisted exclusion rows whose apps no
// current scan sees — the dead weight Remove not-installed deletes. Rows
// hidden by their own live/app_access exclusion are not "uninstalled" (the
// exclusion itself hides them from the scans) and stay out of this list.
function uninstalledExcludedApps() {
  const out = [];
  for (const x of exclusions) {
    const name = prettyAppName(x.app);
    if (!name || x.live || x.app_access || appSeenNow(name)) continue;
    out.push({ name, raw: String(x.app || "").trim() });
  }
  return out;
}

function renderExclusions() {
  const byKey = new Map();
  const add = (raw, scope) => {
    const name = prettyAppName(raw);
    if (!name) return;
    const key = name.toLowerCase();
    const row = byKey.get(key) || { name, full: String(raw || "").trim(), scopes: new Set() };
    if (scope) row.scopes.add(scope);
    if (name.length < row.name.length) row.name = name; // shortest form wins
    byKey.set(key, row);
  };
  for (const a of alerts) add(evidenceApp(a), "watchdog");
  for (const a of sensitiveAccess()) add(a.app, "live");
  for (const app of permissionApps()) {
    // inventory entries without a live permission grant have nothing to
    // exclude — no App Access rows to hide, no evidence they even run — so
    // they are skipped rather than padding the list with every installed app
    if (!(app.permissions || []).some((p) => !p.stale)) continue;
    add(app.name, "app_access");
    // path-form identifiers add nothing once the name row exists
    if (app.identifier && !String(app.identifier).startsWith("/") &&
        app.identifier.toLowerCase() !== String(app.name).toLowerCase()) {
      add(app.identifier, "");
    }
  }
  for (const x of exclusions) add(x.app, ""); // keep persisted rows visible

  // One row per app: names that overlap — the same bidirectional containment
  // the server matches exclusions with — group onto one line, because they
  // already share one effective exclusion state. One app seen under several
  // names ("ZCode", "ZCode Helper", "dev.zcode.app", a persisted "Code") used
  // to render as several rows all showing the same ticks. Overlap is not
  // transitive ("a"⊂"ab"⊂"abc" but "a"⊄"abc"), so group pairwise union-find
  // instead of keying on one name.
  const members = [...byKey.values()];
  const parent = members.map((_, i) => i);
  const root = (i) => (parent[i] === i ? i : (parent[i] = root(parent[i])));
  for (let i = 0; i < members.length; i++)
    for (let j = i + 1; j < members.length; j++)
      if (namesOverlap(members[i].name, members[j].name)) parent[root(j)] = root(i);
  const grouped = new Map();
  for (let i = 0; i < members.length; i++) {
    const g = grouped.get(root(i)) || { names: [], scopes: new Set() };
    g.names.push(members[i].name);
    for (const s of members[i].scopes) g.scopes.add(s);
    grouped.set(root(i), g);
  }
  const rowsRaw = [...grouped.values()].map((g) => {
    g.names.sort((a, b) => a.length - b.length || a.localeCompare(b));
    g.name = g.names[0]; // shortest form leads; the rest render as aliases
    g.full = g.names.join(" · ");
    return g;
  });

  const query = $("#exclusionSearch").value.trim().toLowerCase();
  const scopeSel = $("#exclusionScope").value;
  const stateSel = $("#exclusionState").value;
  // Exclusion state is looked up across every name the row covers — the
  // server matches any of them, so the row must reflect the union.
  const rowExclusion = (r) =>
    mergeExclusions(exclusions.filter((x) => r.names.some((n) => namesOverlap(x.app, n))));
  // apps the watchdog is alerting on lead the list — they are the ones the
  // user is here to silence; the full app inventory follows after them
  const firing = (r) => alerts.some((a) => !a.acked &&
    r.names.some((n) => namesOverlap(evidenceApp(a), n)));
  const alerted = (r) => alerts.some((a) =>
    r.names.some((n) => namesOverlap(evidenceApp(a), n)));
  const rank = (r) => firing(r) ? 0 : alerted(r) ? 1 : 2;
  // Apps no current scan sees are dead weight here (probably uninstalled):
  // their rows are hidden — the exclusion itself keeps working, and the app's
  // return to a scan brings the row back. Exception: a live/app_access
  // exclusion hides the app from those very scans, so such rows must stay
  // visible or they could never be unticked. The "Not seen (uninstalled)"
  // state filter is the reveal switch for reviewing what's hidden.
  const selfHidden = (r) => {
    const x = rowExclusion(r);
    return !!x && (x.live || x.app_access);
  };
  const notSeenNow = (r) => !selfHidden(r) && !r.names.some(appSeenNow);
  const anyTick = (x) => !!x && (x.watchdog || x.auto_ack || x.live || x.app_access ||
    (x.targets || []).some((t) => t.watchdog || t.live));
  const matchesScope = (r) => {
    if (!scopeSel) return true;
    const x = rowExclusion(r);
    if (scopeSel === "none") return !anyTick(x);
    if (scopeSel === "watchdog") return !!x?.watchdog || (x?.targets || []).some((t) => t.watchdog);
    if (scopeSel === "auto_ack") return !!x?.auto_ack;
    if (scopeSel === "live") return !!x?.live || (x?.targets || []).some((t) => t.live);
    if (scopeSel === "app_access") return !!x?.app_access;
    return true;
  };
  const matchesState = (r) => {
    if (stateSel === "firing") return firing(r);
    if (stateSel === "excluded") return anyTick(rowExclusion(r));
    if (stateSel === "unexcluded") return !anyTick(rowExclusion(r));
    if (stateSel === "notseen") return notSeenNow(r);
    return true;
  };
  const notseenView = stateSel === "notseen";
  const rows = rowsRaw
    .filter(matchesScope)
    .filter(matchesState)
    .filter((r) => !query || r.names.some((n) => n.toLowerCase().includes(query)))
    .filter((r) => notseenView || selfHidden(r) || r.names.some(appSeenNow))
    .sort((a, b) => rank(a) - rank(b) ||
      a.name.localeCompare(b.name, undefined, { sensitivity: "base" }));
  const hasFilters = Boolean(query || scopeSel || stateSel);
  $("#clearExclusionFilters").disabled = !hasFilters;

  const notSeen = uninstalledExcludedApps();
  const cbtn = $("#exclusionCleanup");
  if (cbtn) {
    cbtn.disabled = !notSeen.length;
    cbtn.textContent = notSeen.length
      ? `🗑 Remove not-installed (${notSeen.length})`
      : "🗑 Remove not-installed";
    cbtn.title = notSeen.length
      ? `Delete the exclusion rows of ${notSeen.length} app(s) no current scan sees — probably uninstalled.`
      : "No exclusion rows for apps that current scans can't see.";
  }

  if (!rows.length) {
    $("#exclusionList").innerHTML = `<p class="muted">${hasFilters
      ? "No apps match these filters."
      : "No apps seen in current scans — anything else here is uninstalled or hidden by exclusions. Purge hidden rows with Remove not-installed."}</p>`;
    return;
  }
  const scopeLabel = (scopes) => [...scopes].map((x) => x === "watchdog" ? "alerts"
    : x === "auto_ack" ? "auto-ack"
    : x === "live" ? "live access" : x === "app_access" ? "app access" : x).join(" · ")
    || "seen in exclusions";
  const box = (app, field, x, aliases) => `
    <input type="checkbox" data-app="${esc(app)}" data-aliases="${esc(JSON.stringify(aliases))}" data-field="${field}"
      title="${field === "watchdog" ? "No alerts or notifications for this app"
        : field === "auto_ack" ? "This app's alerts are recorded pre-acked — history only, never a popup"
        : field === "live" ? "Hide this app from the Live Access tab"
        : "Hide this app from the App Access tab"}"
      ${x?.[field === "app_access" ? "app_access" : field] ? "checked" : ""}>`;
  const targetRows = (x, aliases) => {
    // one row per app, so the matched exclusion's targets always render here
    if (!x || !(x.targets || []).length) return "";
    const app = x.app;
    const targets = x.targets || [];
    const aliasesAttr = esc(JSON.stringify(aliases || []));
    return `<tr class="ex-targets"><td colspan="6">
      <div class="muted small ex-target-head">Per-target exclusions — apply to this app touching this one path only:</div>
      ${targets.map((t) => `
        <div class="ex-target">
          <span class="ex-target-path mono" title="${esc(t.target)}">${esc(t.target)}</span>
          <label class="chk" title="No popup when this app touches this one path">
            <input type="checkbox" class="ex-target-box" data-app="${esc(app)}" data-aliases="${aliasesAttr}" data-target="${esc(t.target)}" data-field="watchdog" ${t.watchdog ? "checked" : ""}> no popup</label>
          <label class="chk" title="Hide this one row from the Live Access tab">
            <input type="checkbox" class="ex-target-box" data-app="${esc(app)}" data-aliases="${aliasesAttr}" data-target="${esc(t.target)}" data-field="live" ${t.live ? "checked" : ""}> hide row</label>
          <button class="btn ghost small row-action danger ex-target-del" data-app="${esc(app)}"
            data-aliases="${aliasesAttr}" data-target="${esc(t.target)}"
            title="Remove this per-target exclusion (the app's other rows are untouched)">🗑</button>
        </div>`).join("")}
    </td></tr>`;
  };
  $("#exclusionList").innerHTML = `
    <table class="exclusion-table">
      <thead><tr><th>App name</th><th>Watchdog</th><th>Auto-ack</th><th>Live Access</th><th>App Access</th><th class="ex-del-cell" aria-label="Delete"></th></tr></thead>
      <tbody>${rows.map((r) => {
        const x = rowExclusion(r);
        return `<tr>
          <td><div class="ex-app-line">
            <div class="ex-app-wrap" title="${esc(r.full)}">
              <div class="ex-app">${esc(r.name)}
                ${firing(r) ? `<span class="permission-status denied" title="This app has unacked watchdog alerts right now — ticking Watchdog (or the alert's 🔕 button) silences them">watchdog firing</span>` : ""}</div>
              <div class="ex-sub muted small">${esc(scopeLabel(r.scopes))}</div>
              ${r.names.length > 1 ? `<div class="ex-sub muted small">also seen as: ${r.names.slice(1).map(esc).join(", ")}</div>` : ""}
            </div>
          </div>
            ${notSeenNow(r) ? `<div class="permission-stale" title="No current scan sees this app — probably uninstalled, or only present in older alert history. Remove not-installed purges rows that carry a stored exclusion.">not seen in current scans</div>` : ""}</td>
          <td>${box(r.name, "watchdog", x, r.names)}</td>
          <td>${box(r.name, "auto_ack", x, r.names)}</td>
          <td>${box(r.name, "live", x, r.names)}</td>
          <td>${box(r.name, "app_access", x, r.names)}</td>
          <td class="ex-del-cell"><button class="btn ghost small row-action danger ex-del" data-app="${esc(r.name)}" data-aliases="${esc(JSON.stringify(r.names))}"
            title="Delete this exclusion row entirely (scopes and per-target entries)">🗑</button></td>
        </tr>${targetRows(x, r.names)}`;
      }).join("")}</tbody>
    </table>`;
  wireExclusions();
}

function wireExclusions() {
  const parseAliases = (el) => {
    try { return JSON.parse(el.dataset.aliases || "[]"); } catch { return []; }
  };
  document.querySelectorAll("#exclusionList input[type='checkbox']").forEach((b) =>
    b.addEventListener("change", async () => {
      const body = { app: b.dataset.app, aliases: parseAliases(b), field: b.dataset.field, value: b.checked };
      if (b.classList.contains("ex-target-box")) body.target = b.dataset.target;
      try {
        const d = await api("/api/exclusions", { method: "POST", body: JSON.stringify(body) });
        exclusions = d.exclusions || [];
        renderExclusions();
        // per-target "hide row" changes what Live Access shows — refresh it too
        if (body.target && body.field === "live") loadSensitive();
      } catch (e) {
        alert("Could not save exclusion: " + e.message);
        b.checked = !b.checked;
      }
    }));
  document.querySelectorAll("#exclusionList .ex-del").forEach((b) =>
    b.addEventListener("click", async () => {
      if (!confirm(`Delete the exclusion row for ${b.dataset.app}?\n\nIts scope ticks and per-target entries are removed. This does not change the app itself.`)) return;
      try {
        const d = await api("/api/exclusions", { method: "POST", body: JSON.stringify({ app: b.dataset.app, aliases: parseAliases(b), remove: true }) });
        exclusions = d.exclusions || [];
        renderExclusions();
      } catch (e) {
        alert("Could not delete exclusion: " + e.message);
      }
    }));
  document.querySelectorAll("#exclusionList .ex-target-del").forEach((b) =>
    b.addEventListener("click", async () => {
      try {
        const d = await api("/api/exclusions", {
          method: "POST",
          body: JSON.stringify({ app: b.dataset.app, aliases: parseAliases(b), target: b.dataset.target, remove: true }),
        });
        exclusions = d.exclusions || [];
        renderExclusions();
        loadSensitive();
      } catch (e) {
        alert("Could not delete the per-target exclusion: " + e.message);
      }
    }));
  const cbtn = $("#exclusionCleanup");
  if (cbtn && !cbtn.dataset.wired) {
    cbtn.dataset.wired = "1";
    cbtn.addEventListener("click", async () => {
      const dead = uninstalledExcludedApps();
      if (!dead.length) {
        alert("Nothing to remove — every exclusion row belongs to an app a current scan still sees.\n\n" +
          "Apps that show up only through old alert history carry no exclusion row, so there is nothing " +
          "stored to delete: they are hidden from this list automatically and only reappear if a scan " +
          "sees them again.");
        return;
      }
      const names = dead.map((d) => d.name);
      if (!confirm(`Delete exclusion rows for ${names.length} app(s) no current scan sees (probably uninstalled)?\n\n${names.join(", ")}`)) return;
      let removed = 0;
      for (const d of dead) {
        try {
          const resp = await api("/api/exclusions", { method: "POST", body: JSON.stringify({ app: d.raw, remove: true }) });
          exclusions = resp.exclusions || exclusions;
          removed++;
        } catch { /* keep going through the list */ }
      }
      if (removed < dead.length) alert(`Removed ${removed} of ${dead.length} rows — the rest failed; try again.`);
      renderExclusions();
    });
  }
}


async function loadSensitive() {
  // refreshes (SSE-triggered or manual) must not yank the reader back to
  // the top: remember the scroll position and restore it after re-render
  const refreshing = sensitiveData !== null;
  const scrollY = refreshing ? window.scrollY : 0;
  if (!refreshing) $("#sensitiveList").innerHTML = `<p class="muted">Scanning live access…</p>`;
  try {
    // the per-row popup switches read the exclusion state — keep it fresh
    try { exclusions = (await api("/api/exclusions")).exclusions || exclusions; } catch { /* older server */ }
    sensitiveData = await api("/api/sensitive");
    renderSensitive();
    if (refreshing) window.scrollTo(0, scrollY);
  } catch (e) {
    if (!refreshing) {
      $("#sensitiveList").innerHTML = `<p class="permission-warning">Could not load live access: ${esc(e.message)}</p>`;
    }
  }
}


// permissionRowActions returns the remediation buttons for one permission row:
// Remove for macOS TCC grants, Block/Allow/Remove-rule for firewall rules
// (macOS: incoming only; Windows: incoming + outgoing), and Unload & delete
// for third-party root daemons/helpers.
function permissionRowActions(app, p) {
  if (p.source === "macOS TCC" && p.service) {
    const canRemove = p.db === "system" ||
      (p.db === "user" && permissionData.can_modify_tcc);
    const readOnlyReason = p.db === "system"
      ? "Remove this system grant using the macOS administrator authorization prompt."
      : "This process cannot write to the user TCC database. Grant wHawk's terminal Full Disk Access to enable removal.";
    const title = p.db === "system"
      ? "Remove this system grant after administrator authorization (backup saved first)"
      : canRemove ? "Remove this grant from the TCC database (backup saved first)" : readOnlyReason;
    return `<button class="btn ghost small row-action danger" data-kind="tcc"
      data-client="${esc(app.identifier)}" data-service="${esc(p.service)}"
      data-label="${esc(p.name)}" title="${title}"
      ${canRemove ? "" : "disabled"}>Remove</button>`;
  }
  if (p.source === "System daemon/helper" && app.path) {
    const target = p.target || app.path;
    const unloads = target.endsWith(".plist") || target.endsWith(".service");
    return `<button class="btn ghost small row-action warn" data-kind="daemon"
      data-path="${esc(target)}"
      title="${unloads ? "Disable the unit and delete this file" : "Delete this autostart entry"} — administrator approval on macOS, sudo on Linux">${unloads ? "Unload & delete" : "Delete"}</button>`;
  }
  if (p.source === "macOS firewall" && app.path) {
    const guarded = !guardrailsOff && systemPathProtected(app.path);
    return fwBtn(p.status === "block" ? "allow" : "block", "in", app, guarded) +
      fwBtn("remove", "in", app, guarded);
  }
  if (p.source === "Windows firewall" && app.path &&
      app.identifier !== "windows.defender.firewall") {
    const dir = p.dir === "out" ? "out" : "in";
    return fwBtn(p.status === "block" ? "allow" : "block", dir, app, false) +
      fwBtn("remove", dir, app, false);
  }
  return "";
}

function fwBtn(action, dir, app, guarded) {
  const label = { block: "Block", allow: "Allow", remove: "Remove rule" }[action];
  const guardNote = guarded
    ? " — blocked by Guardrails (macOS system software); turn Guardrails off to proceed"
    : "";
  return `<button class="btn ghost small row-action ${action === "remove" ? "danger" : ""}"
    data-kind="fw" data-action="${action}" data-dir="${dir}" data-path="${esc(app.path)}"
    data-name="${esc(app.name)}" title="${esc(label + guardNote)}"
    ${guarded ? "disabled" : ""}>${label}</button>`;
}

// systemPathProtected mirrors remediation.go's systemPathPrefixes so the UI
// can disable firewall buttons for macOS system software before the server
// refuses them.
const SYSTEM_PATH_PREFIXES = ["/System", "/usr", "/bin", "/sbin", "/private/var/db"];
function systemPathProtected(path) {
  const p = String(path || "");
  return SYSTEM_PATH_PREFIXES.some((pre) => p === pre || p.startsWith(pre + "/"));
}

function wirePermissionActions(container) {
  document.querySelectorAll(`${container} .row-action`).forEach((b) =>
    b.addEventListener("click", async () => {
      const kind = b.dataset.kind;
      const url = kind === "tcc" ? "/api/permissions/remove"
        : kind === "daemon" ? "/api/daemon/remove" : "/api/firewall/rule";
      const body = kind === "tcc"
        ? { client: b.dataset.client, service: b.dataset.service }
        : kind === "daemon"
          ? { path: b.dataset.path }
          : { action: b.dataset.action, dir: b.dataset.dir, path: b.dataset.path };
      body.override = guardrailsOff;
      const dirWord = body.dir === "out" ? "outgoing" : "incoming";
      const question = (kind === "tcc"
        ? `Remove the ${b.dataset.label} grant for ${b.dataset.client}?\n\n` +
          "This deletes the row from the TCC database (a backup row is saved first)."
        : kind === "daemon"
          ? `Unload and delete ${b.dataset.path}?\n\n` +
            (status?.os === "darwin"
              ? "Administrator approval will be requested. The file is deleted permanently."
              : "The unit is disabled first, then the file is removed via sudo (non-interactive) when not running as root. The file is deleted permanently.")
          : `${{ block: "Block", allow: "Allow", remove: "Remove the firewall rule for" }[body.action]} ` +
            `${dirWord} connections for ${b.dataset.name}?\n\n` +
            "You will be prompted for administrator approval (macOS password dialog / Windows UAC).") +
        (guardrailsOff ? "\n\n⚠️ Guardrails are OFF: Apple/system targets will not be refused." : "");
      if (!confirm(question)) return;
      try {
        const resp = await fetch(apiURL(url), { method: "POST", body: JSON.stringify(body) });
        const data = await resp.json().catch(() => ({}));
        if (!resp.ok || data.error) {
          alert("Failed: " + (data.error || resp.status));
          return;
        }
        alert(data.message || "Done — refresh shows the change.");
        loadPermissions();
      } catch (e) {
        alert("Request failed: " + e.message);
      }
    }));
}

// updateRemovalHelp fills the terminal-commands panel once, per platform —
// every button's equivalent command, so nothing is UI-only.
let removalHelpFilled = false;
function updateRemovalHelp(platform) {
  if (removalHelpFilled || !platform) return;
  removalHelpFilled = true;
  const os = String(platform).split("/")[0];
  const darwin = `Terminal equivalents for every action the buttons take.

REMOVE (TCC grant rows) — deletes the row from the TCC database; the terminal
itself needs Full Disk Access for this:
  sqlite3 "$HOME/Library/Application Support/com.apple.TCC/TCC.db" \\
    "delete from access where client='<bundle-id>' and service='<kTCCService…>';"
System-wide grants live in the root-owned database:
  sudo sqlite3 "/Library/Application Support/com.apple.TCC/TCC.db" \\
    "delete from access where client='<bundle-id>' and service='<kTCCService…>';"

tccutil — only works for apps LaunchServices still knows (uninstalled apps
fail with -10814; use the sqlite3 commands above for those):
  tccutil reset <ServiceName> <bundle-id>     # e.g. SystemPolicyAllFiles com.example.app
NOTE: reset WITHOUT a bundle id cannot target a single app — it resets ALL
apps' preferences for that service (they re-prompt on next use).
The system TCC database is SIP-protected: the sudo sqlite3 delete above only
works with SIP disabled (Recovery OS), even as root.

BLOCK / ALLOW / REMOVE RULE (firewall rows) — incoming only on macOS:
  sudo /usr/libexec/ApplicationFirewall/socketfilterfw --blockapp "/Applications/App.app"
  sudo /usr/libexec/ApplicationFirewall/socketfilterfw --unblockapp "/Applications/App.app"
  sudo /usr/libexec/ApplicationFirewall/socketfilterfw --remove "/Applications/App.app"

UNLOAD & DELETE (LaunchDaemons / LaunchAgents) — unload, then remove the file:
  sudo launchctl bootout system /Library/LaunchDaemons/<name>.plist   # system daemons
  launchctl bootout gui/$(id -u) /Library/LaunchAgents/<name>.plist   # per-user agents
  sudo rm /Library/LaunchDaemons/<name>.plist

DELETE (PrivilegedHelperTools binaries — plain files, nothing to unload):
  sudo rm /Library/PrivilegedHelperTools/<name>`;
  const windows = `Terminal equivalents for every action the buttons take
(elevated PowerShell).

BLOCK / ALLOW / REMOVE RULE (firewall rows):
  New-NetFirewallRule -DisplayName "wHawk block <name> (in)" -Direction Inbound -Action Block -Program "C:\\path\\app.exe"
  New-NetFirewallRule -DisplayName "wHawk allow <name> (in)" -Direction Inbound -Action Allow -Program "C:\\path\\app.exe"
  New-NetFirewallRule -DisplayName "wHawk block <name> (out)" -Direction Outbound -Action Block -Program "C:\\path\\app.exe"
  Remove-NetFirewallRule -DisplayName "wHawk block <name> (in)","wHawk allow <name> (out)"

Profiles and their default allow/block policies (the "allow all in/out" switches):
  wf.msc`;
  const other = `Firewall inspection and manual rules — packet filters match ports
and interfaces, not applications, so there are no per-app rules.

UNLOAD & DELETE (systemd units / autostart entries):
  systemctl disable --now "<name>.service"          # system unit
  sudo rm "/etc/systemd/system/<name>.service"
  systemctl --user disable --now "<name>.service"   # user unit
  rm "$HOME/.config/systemd/user/<name>.service"
  rm "$HOME/.config/autostart/<name>.desktop"       # autostart entries

Linux:
  ufw status verbose
  sudo ufw deny in from any to any port <port>
  sudo ufw allow out <port>
  sudo nft list ruleset          # or: sudo iptables -L -n -v
BSD:
  sudo pfctl -s info
  sudo pfctl -s rules`;
  const text = os === "darwin" ? darwin : os === "windows" ? windows : other;
  $("#removalHelpBody").textContent = text;
}

async function loadPermissions() {
  $("#permissionList").innerHTML = `<p class="muted">Loading app access inventory…</p>`;
  $("#firewallList").innerHTML = `<p class="muted">Loading firewall rules…</p>`;
  try {
    permissionData = await api("/api/permissions");
    renderPermissions();
  } catch (e) {
    $("#permissionList").innerHTML = `<p class="permission-warning">Could not load app access inventory: ${esc(e.message)}</p>`;
    $("#firewallList").innerHTML = `<p class="permission-warning">Could not load firewall rules: ${esc(e.message)}</p>`;
  }
}

function selectView(view) {
  const permissions = view === "permissions";
  const firewall = view === "firewall";
  const sensitive = view === "sensitive";
  const exclusions = view === "exclusions";
  const ports = view === "ports";
  const resources = view === "resources";
  const settings = view === "settings";
  const activity = sensitive || ports || permissions;
  const rulesGrp = firewall || exclusions;
  const overview = !activity && !rulesGrp && !settings && !resources;

  $("#dashboardView").hidden = !overview;
  $("#settingsView").hidden = !settings;
  $("#resourcesView").hidden = !resources;
  $("#portsView").hidden = !ports;
  $("#permissionsView").hidden = !permissions;
  $("#firewallView").hidden = !firewall;
  $("#sensitiveView").hidden = !sensitive;
  $("#exclusionsView").hidden = !exclusions;

  if ($("#activitySubNav")) $("#activitySubNav").hidden = !activity;
  if ($("#rulesSubNav")) $("#rulesSubNav").hidden = !rulesGrp;

  $("#dashboardTab").classList.toggle("selected", overview);
  $("#resourcesTab")?.classList.toggle("selected", resources);
  $("#activityTab")?.classList.toggle("selected", activity);
  $("#rulesTab")?.classList.toggle("selected", rulesGrp);
  $("#settingsTab").classList.toggle("selected", settings);
  $("#portsTab").classList.toggle("selected", ports);
  $("#permissionsTab").classList.toggle("selected", permissions);
  $("#firewallTab").classList.toggle("selected", firewall);
  $("#sensitiveTab").classList.toggle("selected", sensitive);
  $("#exclusionsTab").classList.toggle("selected", exclusions);

  $("#dashboardTab").setAttribute("aria-selected", String(overview));
  $("#resourcesTab")?.setAttribute("aria-selected", String(resources));
  $("#activityTab")?.setAttribute("aria-selected", String(activity));
  $("#rulesTab")?.setAttribute("aria-selected", String(rulesGrp));
  $("#settingsTab").setAttribute("aria-selected", String(settings));
  $("#portsTab").setAttribute("aria-selected", String(ports));
  $("#permissionsTab").setAttribute("aria-selected", String(permissions));
  $("#firewallTab").setAttribute("aria-selected", String(firewall));
  $("#sensitiveTab").setAttribute("aria-selected", String(sensitive));
  $("#exclusionsTab").setAttribute("aria-selected", String(exclusions));

  if ((permissions || firewall) && !permissionData) loadPermissions();
  if (sensitive) loadSensitive();
  if (exclusions) loadExclusions();
  if (ports) loadPorts();
  if (resources) loadResources();
  if (settings) {
    loadPosture();
    loadNotify();
    loadWatchPaths();
  }
  const nextHash = overview ? "#overview" : `#${view}`;
  if (location.hash !== nextHash) history.replaceState(null, "", nextHash);
}

// Resources: what is eating CPU and memory. The two tables take the top
// of each list from one scan's snapshot; the threshold card saves the
// moment its button is pressed, and the answer redraws the inputs.
let resourcesData = null;
let resourcesCardDrawn = false; // the threshold card has been drawn from the server

function fmtMB(mb) {
  if (mb >= 1024) return (mb / 1024).toFixed(1) + " GB";
  return mb.toFixed(1) + " MB";
}

function resTable(rows, sortBy) {
  const top = [...rows].sort((a, b) => (b[sortBy] || 0) - (a[sortBy] || 0)).slice(0, 12);
  const body = top.map((r) => {
    const cpu = (r.cpu_pct || 0).toFixed(1);
    return `<tr><td class="res-name" title="${esc(r.name)}">${esc(r.name)}</td>` +
      `<td class="num">${r.pid}</td>` +
      `<td class="num"${(r.cpu_pct || 0) > 100 ? ' title="more than one core"' : ""}>${cpu}%</td>` +
      `<td class="num">${fmtMB(r.mem_mb || 0)}</td></tr>`;
  }).join("");
  return `<table class="res-table"><thead><tr><th>Process</th><th class="num">PID</th>` +
    `<th class="num">CPU</th><th class="num">Memory</th></tr></thead>` +
    `<tbody>${body || '<tr><td colspan="4" class="muted">Nothing sampled yet</td></tr>'}</tbody></table>`;
}

// renderAlertThresholds draws the threshold card from what the server has
// in force. Only the first load of the tab and a save call it — never the
// periodic refresh, which would wipe a number the user is still typing.
function renderAlertThresholds() {
  const cfg = (resourcesData && resourcesData.alert) || {};
  $("#resAlertEnabled").checked = !!cfg.enabled;
  $("#resAlertCpu").value = cfg.cpu_pct || "";
  $("#resAlertMem").value = cfg.mem_mb || "";
}

function renderResources() {
  if (!$("#resourcesView") || !resourcesData) return;
  const rows = Array.isArray(resourcesData.procs) ? resourcesData.procs : [];
  $("#resCpuTable").innerHTML = resTable(rows, "cpu_pct");
  $("#resMemTable").innerHTML = resTable(rows, "mem_mb");
  const notes = (resourcesData.notes || []).map((n) => esc(n)).join(" ");
  const mem = resourcesData.total_mem_mb ? ` · ${fmtMB(resourcesData.total_mem_mb)} RAM` : "";
  const at = resourcesData.scanned_at ? `Scanned ${timeOf(resourcesData.scanned_at)}` : "Not sampled yet";
  $("#resMeta").textContent =
    `${at} · ${rows.length} processes${mem}${notes ? " · " + notes : ""}`;
}

async function loadResources() {
  if (!$("#resourcesView") || $("#resourcesView").hidden) return;
  try {
    resourcesData = await api("/api/resources");
    renderResources();
    // the card is drawn from the server once, when the tab opens; after
    // that only a save redraws it, so a refresh cannot wipe an unsaved edit
    if (!resourcesCardDrawn) {
      renderAlertThresholds();
      resourcesCardDrawn = true;
    }
  } catch (e) {
    $("#resMeta").textContent = "Could not load resources: " + e.message;
  }
}

$("#resAlertSave")?.addEventListener("click", async () => {
  const btn = $("#resAlertSave");
  const state = $("#resAlertState");
  btn.disabled = true;
  try {
    const body = { enabled: $("#resAlertEnabled").checked };
    const cpu = parseFloat($("#resAlertCpu").value);
    const mem = parseFloat($("#resAlertMem").value);
    if (!Number.isNaN(cpu)) body.cpu_pct = cpu;
    if (!Number.isNaN(mem)) body.mem_mb = mem;
    const d = await api("/api/resources/alerts", { method: "POST", body: JSON.stringify(body) });
    resourcesData = { ...resourcesData, alert: d.alert };
    renderAlertThresholds();
    const a = d.alert || {};
    state.textContent = a.enabled
      ? `Saved — alerting over ${a.cpu_pct}% CPU or ${fmtMB(a.mem_mb || 0)} of memory`
      : "Saved — threshold alerts are off";
  } catch (e) {
    state.textContent = "Could not save: " + e.message;
  } finally {
    btn.disabled = false;
  }
});

// Notifications: what wHawk itself pops up. Every box saves the moment it
// changes, and the server answers with what it stored — drawn again here,
// so a failed save leaves the boxes showing what is really in force.
const SEV_NAMES = { critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Info" };
let notifyData = null;

function renderNotify(d) {
  if (!$("#notifyBox")) return;
  notifyData = d || {};
  $("#notifyDesktop").checked = !!notifyData.desktop;
  $("#notifySound").checked = !!notifyData.sound;
  // the sound is the pop-up's: nothing to switch while pop-ups are off
  $("#notifySound").disabled = !notifyData.desktop;
  const picked = new Set(Array.isArray(notifyData.severities) ? notifyData.severities : []);
  document.querySelectorAll("#notifySevs input").forEach((c) => { c.checked = picked.has(c.value); });
  const n = notifyData.notifier;
  const also = Array.isArray(n?.also) ? n.also : [];
  $("#notifyMethod").textContent = !n ? "" : n.available
    ? `Shown with ${n.name}${also.length ? `, or failing that ${also.join(", ")}` : ""}`
    : "No notification tool found on this system";
  renderNotifyMute();
}

// The snooze: notifications hold their peace until mute_until passes, while
// alerts keep recording. Rendered from the server's clock answer; while
// muted a one-minute timer keeps the remaining time honest.
let muteTimer = null;

function fmtMuteLeft() {
  const until = Number(notifyData.mute_until) || 0;
  const left = Math.max(0, until * 1000 - Date.now());
  const m = Math.round(left / 60000);
  return m >= 60 ? `${Math.floor(m / 60)} h ${m % 60} min` : `${m} min`;
}

function renderNotifyMute() {
  const muted = !!notifyData.muted;
  $("#notifyMute").hidden = muted;
  $("#notifyUnmute").hidden = !muted;
  $("#notifyMuteFor").hidden = muted;
  $("#notifyMuteState").textContent = muted
    ? `Muted — pop-ups and webhooks are silent for the next ${fmtMuteLeft()} (alerts still record).`
    : "";
  clearTimeout(muteTimer);
  if (muted) muteTimer = setTimeout(renderNotifyMute, 30 * 1000);
}

async function setMute(minutes) {
  const state = $("#notifyMuteState");
  try {
    const d = await api("/api/notify", {
      method: "POST",
      body: JSON.stringify({ mute_minutes: minutes }),
    });
    renderNotify(d);
    state.textContent = minutes > 0 ? "Silenced." : "Unmuted.";
  } catch (err) {
    state.textContent = "Could not save: " + err.message;
  }
}

$("#notifyMute")?.addEventListener("click", () =>
  setMute(Number($("#notifyMuteFor").value) || 30));
$("#notifyUnmute")?.addEventListener("click", () => setMute(0));

async function loadNotify() {
  if (!$("#notifyBox")) return;
  try {
    renderNotify(await api("/api/notify"));
  } catch { /* server pre-dating the endpoint */ }
}

async function saveNotify(change) {
  const state = $("#notifyState");
  try {
    const d = await api("/api/notify", { method: "POST", body: JSON.stringify(change) });
    renderNotify(d);
    if (!change.severities) {
      state.textContent = "Saved";
    } else {
      const picked = (d.severities || []).map((s) => SEV_NAMES[s] || s);
      state.textContent = picked.length
        ? `Saved — you are told about ${picked.join(", ")}`
        : "Saved — no severity is chosen, so nothing is sent";
    }
  } catch (err) {
    state.textContent = "Could not save: " + err.message;
  }
}

$("#notifyDesktop")?.addEventListener("change", (e) => saveNotify({ desktop: e.target.checked }));
$("#notifySound")?.addEventListener("change", (e) => saveNotify({ sound: e.target.checked }));
document.querySelectorAll("#notifySevs input").forEach((c) =>
  c.addEventListener("change", () => {
    saveNotify({
      severities: [...document.querySelectorAll("#notifySevs input:checked")].map((x) => x.value),
    });
  }));
// The test button reports what happened, including a tool that refused and
// what it said — that is how a permission switched off in the system
// settings becomes visible.
const NOTIFIER_WHO = { "Notification Center (osascript)": "Script Editor", "terminal-notifier": "terminal-notifier" };
function refusalsOf(list) {
  return (Array.isArray(list) ? list : [])
    .map((x) => `${x.method}: ${String(x?.output || "").replace(/\s+/g, " ").trim()}`)
    .filter((line) => !line.endsWith(":"));
}
$("#notifyTest")?.addEventListener("click", async () => {
  const btn = $("#notifyTest");
  const state = $("#notifyState");
  btn.disabled = true;
  state.textContent = "Sending…";
  try {
    const r = await fetch(apiURL("/api/notify/test"), { method: "POST" });
    const d = await r.json().catch(() => ({}));
    const refused = refusalsOf(d.refused);
    if (r.ok && d.ok) {
      const who = NOTIFIER_WHO[d.method] || "it";
      state.textContent = `Sent with ${d.method}. No banner or sound? A Focus / Do Not Disturb mode mutes pop-ups ` +
        "until it ends — they wait in the notification list (click the clock). Still nothing there? Check that the " +
        `system allows notifications for ${who}.` +
        (refused.length ? ` ${refused.join(" ")}` : "");
    } else {
      state.textContent = `Not sent — ${d.error || `HTTP ${r.status}`}.` +
        (refused.length ? ` ${refused.join(" ")}` : "");
    }
  } catch (err) {
    state.textContent = "The test could not be sent: " + err.message;
  } finally {
    btn.disabled = false;
  }
});

// Watched paths -------------------------------------------------------------
// watch_paths: the folders and files the user wants to be told about. It has
// its own endpoint, so saving leaves the rest of rules.user.json untouched.
// The examples and the wTower hint in this server's own terms: paths are
// written with "\" on Windows, and the monitor's file watcher is enabled a
// different way on each system.
const WATCH_BY_OS = {
  darwin: {
    example: "/Users/you/.ssh\n~/Documents/Invoices\n/Volumes/USB-Stick",
    hint: "in wTower, click <strong>Grant</strong> on the Files chip and add these folders to its watched folders.",
  },
  windows: {
    example: "C:\\Users\\you\\.ssh\n~\\Documents\\Invoices\nD:\\USB-Stick",
    hint: "in wTower, add these folders to its watched folders, run it as Administrator and enable " +
      "<code>openfiles /local on</code> — without that it reports a change but not the program behind it.",
  },
  linux: {
    example: "~/.ssh\n~/Documents/Invoices\n/media/you/USB-Stick",
    hint: "in wTower, add these folders to its watched folders and run it with sudo and auditd for full " +
      "detail — without root it only reports files still open.",
  },
};
WATCH_BY_OS.other = WATCH_BY_OS.linux;

async function loadWatchPaths() {
  if (!$("#watchPaths")) return;
  // until the status has named the system, the page's own (macOS) wording stands
  const byOs = status?.os && (WATCH_BY_OS[status.os] || WATCH_BY_OS.other);
  if (byOs) {
    $("#watchPaths").placeholder = byOs.example;
    $("#watchHint").innerHTML = byOs.hint;
  }
  try {
    const d = await api("/api/watch");
    $("#watchPaths").value = (d.watch_paths || []).join("\n");
    $("#watchState").textContent = "";
  } catch { /* server pre-dating the endpoint */ }
}
$("#watchSave")?.addEventListener("click", async () => {
  const paths = $("#watchPaths").value.split("\n").map((s) => s.trim()).filter(Boolean);
  const btn = $("#watchSave");
  btn.disabled = true;
  try {
    const d = await api("/api/watch", { method: "POST", body: JSON.stringify({ paths }) });
    const saved = d.watch_paths || [];
    $("#watchPaths").value = saved.join("\n");
    $("#watchState").textContent = `${saved.length} watched — Live Access and alerts follow from the next scan`;
    if (!$("#sensitiveView").hidden) loadSensitive();
  } catch (e) {
    $("#watchState").textContent = "Could not save: " + e.message;
  } finally {
    btn.disabled = false;
  }
});

async function loadPosture() {
  try {
    const d = await api("/api/posture");
    const mode = d.posture || "monitor";
    if ($("#postureTag")) $("#postureTag").textContent = mode;
    document.querySelectorAll(".posture-card").forEach((c) => {
      c.classList.toggle("active", c.dataset.posture === mode);
    });
  } catch { /* non-fatal */ }
}

// data loading -------------------------------------------------------------
async function loadStatus() {
  status = await api("/api/status");
  renderTiles();
  renderStatus();
}

async function loadAlerts() {
  const d = await api("/api/alerts");
  alerts = d.alerts || [];
  renderAlerts();
}

async function loadPorts() {
  $("#portList").innerHTML = `<p class="muted">Loading local port inventory…</p>`;
  try {
    portsData = await api("/api/ports");
    renderPorts();
  } catch (e) {
    $("#portList").innerHTML = `<p class="permission-warning">Could not load local port inventory: ${esc(e.message)}</p>`;
  }
}

// events --------------------------------------------------------------------
$("#sevFilter").addEventListener("change", (e) => { alertFilter.sev = e.target.value; saveAlertPrefs(); renderAlerts(); });
$("#alertApp").addEventListener("change", (e) => { alertAppFilter = e.target.value; saveAlertPrefs(); renderAlerts(); });
$("#hideAcked").addEventListener("change", (e) => { alertFilter.hideAcked = e.target.checked; saveAlertPrefs(); renderAlerts(); });
$("#alertTime").addEventListener("change", (e) => { alertFilter.window = e.target.value; saveAlertPrefs(); renderAlerts(); });
$("#alertSort").addEventListener("change", (e) => { alertFilter.sort = e.target.value; saveAlertPrefs(); renderAlerts(); });
$("#dashboardTab").addEventListener("click", () => selectView("dashboard"));
$("#resourcesTab")?.addEventListener("click", () => selectView("resources"));
$("#refreshResources")?.addEventListener("click", () => loadResources());
$("#activityTab")?.addEventListener("click", () => selectView("sensitive"));
$("#rulesTab")?.addEventListener("click", () => selectView("firewall"));
$("#portsTab").addEventListener("click", () => selectView("ports"));
$("#sensitiveTab").addEventListener("click", () => selectView("sensitive"));
$("#permissionsTab").addEventListener("click", () => selectView("permissions"));
$("#firewallTab").addEventListener("click", () => selectView("firewall"));
$("#exclusionsTab").addEventListener("click", () => selectView("exclusions"));
$("#settingsTab").addEventListener("click", () => selectView("settings"));
document.querySelectorAll(".posture-card").forEach((c) =>
  c.addEventListener("click", async () => {
    await api("/api/posture", { method: "POST", body: JSON.stringify({ posture: c.dataset.posture }) });
    loadPosture();
  }));
  $("#refreshExclusions").addEventListener("click", loadExclusions);
  $("#exclusionSearch").addEventListener("input", renderExclusions);
  $("#exclusionScope").addEventListener("change", renderExclusions);
  $("#exclusionState").addEventListener("change", renderExclusions);
  $("#clearExclusionFilters").addEventListener("click", () => {
    $("#exclusionSearch").value = "";
    $("#exclusionScope").value = "";
    $("#exclusionState").value = "";
    renderExclusions();
  });
$("#refreshPermissions").addEventListener("click", loadPermissions);
$("#refreshFirewall").addEventListener("click", loadPermissions);
$("#refreshSensitive").addEventListener("click", loadSensitive);
$("#refreshPorts").addEventListener("click", loadPorts);
$("#scanPorts").addEventListener("click", async (e) => {
  const button = e.currentTarget;
  button.disabled = true;
  try {
    await api("/api/scan", { method: "POST" });
    $("#portWarnings").innerHTML = `<div class="permission-warning">A full wHawk scan was requested. This view updates when the scan completes.</div>`;
  } catch (err) {
    $("#portWarnings").innerHTML = `<div class="permission-warning">Could not request a scan: ${esc(err.message)}</div>`;
  } finally {
    button.disabled = false;
  }
});
$("#portAppFilter").addEventListener("input", renderPorts);
$("#portRemoteFilter").addEventListener("input", renderPorts);
$("#portProtocol").addEventListener("change", renderPorts);
$("#portState").addEventListener("change", renderPorts);
$("#portExposure").addEventListener("change", renderPorts);
$("#portRisk").addEventListener("change", renderPorts);
$("#portList").addEventListener("click", (event) => {
  const button = event.target.closest("[data-sort-key]");
  if (!button) return;
  const key = button.dataset.sortKey;
  if (portSort.key === key) {
    portSort.direction = portSort.direction === "asc" ? "desc" : "asc";
  } else {
    portSort = { key, direction: "asc" };
  }
  renderPorts();
});
$("#clearPortFilters").addEventListener("click", () => {
  $("#portAppFilter").value = "";
  $("#portRemoteFilter").value = "";
  $("#portProtocol").value = "";
  $("#portState").value = "";
  $("#portExposure").value = "";
  $("#portRisk").value = "";
  portSort = { key: "local", direction: "asc" };
  renderPorts();
});
$("#sensitiveSearch").addEventListener("input", renderSensitive);
$("#sensitiveApp").addEventListener("change", renderSensitive);
$("#sensitiveKind").addEventListener("change", renderSensitive);
$("#sensitiveLiveOnly").addEventListener("change", renderSensitive);
$("#sensitiveSummary").addEventListener("click", (e) => {
  const liveBtn = e.target.closest("[data-sens-live]");
  if (liveBtn) {
    const box = $("#sensitiveLiveOnly");
    box.checked = !box.checked;
    renderSensitive();
    return;
  }
  const button = e.target.closest("[data-sens-kind]");
  if (!button) return;
  $("#sensitiveKind").value = button.dataset.sensKind || "";
  renderSensitive();
});
$("#clearSensitiveFilters").addEventListener("click", () => {
  $("#sensitiveSearch").value = "";
  $("#sensitiveApp").value = "";
  $("#sensitiveKind").value = "";
  $("#sensitiveLiveOnly").checked = false;
  renderSensitive();
});
$("#toggleSensitiveGroups").addEventListener("click", () => {
  if (!sensitiveData) return;
  const apps = [...new Set(sensitiveAccess().map((a) => a.app))];
  if (apps.some((a) => !openSensitiveApps.has(a))) {
    apps.forEach((a) => openSensitiveApps.add(a));
  } else {
    openSensitiveApps.clear();
  }
  keepScroll(renderSensitive);
});
$("#togglePermissionGroups").addEventListener("click", () => {
  if (!permissionData) return;
  const keys = permissionApps()
    .filter((a) => (a.permissions || []).some((p) => !isFirewallPermission(p)))
    .map((a) => String(a.identifier || a.name));
  if (keys.some((k) => !openPermissionApps.has(k))) {
    keys.forEach((k) => openPermissionApps.add(k));
  } else {
    openPermissionApps.clear();
  }
  keepScroll(renderPermissions);
});
document.querySelectorAll(".guardrail-toggle").forEach((b) =>
  b.addEventListener("click", () => {
    guardrailsOff = !guardrailsOff;
    document.querySelectorAll(".guardrail-toggle").forEach((t) => {
      t.textContent = guardrailsOff ? "⚠️ Guardrails off" : "🛡 Guardrails on";
      t.classList.toggle("guard-off", guardrailsOff);
      t.setAttribute("aria-pressed", String(!guardrailsOff));
    });
    renderPermissions();
  }));
$("#permissionSearch").addEventListener("input", renderPermissions);
$("#permissionCategory").addEventListener("change", renderPermissions);
$("#permissionStatus").addEventListener("change", renderPermissions);
$("#permissionSource").addEventListener("change", renderPermissions);
$("#firewallSearch").addEventListener("input", renderFirewall);
$("#firewallStatus").addEventListener("change", renderFirewall);
$("#firewallSource").addEventListener("change", renderFirewall);
$("#firewallDirection").addEventListener("change", renderFirewall);
$("#fwSelectVisible")?.addEventListener("click", () => {
  const boxes = [...document.querySelectorAll("#firewallList .fw-select:not(:disabled)")];
  const allChecked = boxes.length > 0 && boxes.every((b) => b.checked);
  boxes.forEach((b) => { b.checked = !allChecked; });
  updateFirewallBulkUI();
});
$("#fwBulkClear")?.addEventListener("click", () => {
  document.querySelectorAll("#firewallList .fw-select").forEach((b) => { b.checked = false; });
  updateFirewallBulkUI();
});
const runFirewallBatch = async (action) => {
  const checked = [...document.querySelectorAll("#firewallList .fw-select:checked:not(:disabled)")];
  if (!checked.length) return;
  const items = checked.map((b) => ({ path: b.dataset.path, dir: b.dataset.dir || "in" }));
  const preview = checked.slice(0, 6).map((b) => `• ${b.dataset.name} (${b.dataset.path})`).join("\n");
  const more = checked.length > 6 ? `\n…and ${checked.length - 6} more` : "";
  const verb = { allow: "Allow incoming connections for", block: "Block incoming connections for", remove: "Remove" }[action];
  if (!confirm(`${verb} ${checked.length} firewall rule(s)?\n\n${preview}${more}\n\n` +
      (status?.os === "darwin" ? "Administrator approval will be requested once for the batch." : ""))) return;
  const btns = [$("#fwRemoveSelected"), $("#fwBulkAllow"), $("#fwBulkBlock"), $("#fwBulkRemove")].filter(Boolean);
  btns.forEach((b) => { b.disabled = true; });
  try {
    await api("/api/firewall/batch", {
      method: "POST",
      body: JSON.stringify({ action, items, override: guardrailsOff }),
    });
    loadPermissions();
  } catch (e) {
    alert("Failed: " + e.message);
  } finally {
    btns.forEach((b) => { b.disabled = false; });
  }
};
$("#fwRemoveSelected")?.addEventListener("click", () => runFirewallBatch("remove"));
$("#fwBulkRemove")?.addEventListener("click", () => runFirewallBatch("remove"));
$("#fwBulkAllow")?.addEventListener("click", () => runFirewallBatch("allow"));
$("#fwBulkBlock")?.addEventListener("click", () => runFirewallBatch("block"));
$("#permissionSummary").addEventListener("click", (e) => {
  const button = e.target.closest("[data-permission-status]");
  if (!button) return;
  if (button.dataset.permissionStatus) {
    $("#permissionStatus").value = button.dataset.permissionStatus;
  } else {
    $("#permissionSearch").value = "";
    $("#permissionCategory").value = "";
    $("#permissionStatus").value = "";
    $("#permissionSource").value = "";
  }
  renderPermissions();
  $("#permissionList").scrollIntoView({ behavior: "smooth", block: "start" });
});
$("#clearPermissionFilters").addEventListener("click", () => {
  $("#permissionSearch").value = "";
  $("#permissionCategory").value = "";
  $("#permissionStatus").value = "";
  $("#permissionSource").value = "";
  renderPermissions();
});
$("#clearFirewallFilters").addEventListener("click", () => {
  $("#firewallSearch").value = "";
  $("#firewallStatus").value = "";
  $("#firewallSource").value = "";
  $("#firewallDirection").value = "";
  renderFirewall();
});
$("#alertCheck").addEventListener("change", (e) => { alertFilter.check = e.target.value; saveAlertPrefs(); renderAlerts(); });
$("#alertState").addEventListener("change", (e) => { alertFilter.state = e.target.value; saveAlertPrefs(); renderAlerts(); });
$("#clearAlertFilters")?.addEventListener("click", () => {
  alertAppFilter = "";
  alertFilter = { sev: "", state: "", check: "", window: "session", sort: "new", hideAcked: true };
  saveAlertPrefs();
  renderAlerts();
});
$("#scanNow")?.addEventListener("click", async () => {
  const btn = $("#scanNow");
  if (!btn) return;
  btn.disabled = true;
  const orig = btn.textContent;
  btn.textContent = "Scanning…";
  try {
    await api("/api/scan", { method: "POST" });
    await Promise.all([loadStatus(), loadAlerts()]);
  } catch (e) {
    alert("Scan failed: " + e.message);
  } finally {
    btn.textContent = orig;
    btn.disabled = false;
  }
});
$("#ackAll").addEventListener("click", async () => {
  await api("/api/ack", { method: "POST", body: JSON.stringify({ all: true }) });
  loadAlerts();
});
$("#delAcked").addEventListener("click", async () => {
  if (!confirm("Delete every acked alert? This cannot be undone (export first if needed).")) return;
  await api("/api/alerts", { method: "DELETE", body: JSON.stringify({ allAcked: true }) });
  loadStatus();
  loadAlerts();
});
$("#scanInterval")?.addEventListener("change", async (e) => {
  const tick_seconds = Number(e.target.value);
  try {
    await api("/api/scan/interval", {
      method: "POST",
      body: JSON.stringify({ tick_seconds }),
    });
    loadStatus();
  } catch (err) {
    alert("Could not update scan interval: " + err.message);
  }
});

// A download is saved by whatever shows this page: the browser when wHawk is
// opened alone, the launcher when the page sits in one of its tabs — under
// the launcher's own folder permissions. In a frame, then, wHawk writes the
// file itself, into its own data folder, and shows where; nothing is asked
// of the launcher.
const IN_A_FRAME = (() => {
  try {
    return window.parent !== window;
  } catch {
    return true;
  }
})();
const showWord = /Mac/.test(navigator.platform || "") ? "Show in Finder" : "Show folder";

$("#exportBtn").addEventListener("click", async () => {
  const btn = $("#exportBtn");
  const note = $("#exportNote");
  btn.disabled = true;
  try {
    if (IN_A_FRAME) {
      const d = await api("/api/export/save", { method: "POST" });
      note.hidden = false;
      note.textContent = "Saved to ";
      const where = document.createElement("code");
      where.textContent = d.display || d.path;
      note.appendChild(where);
      note.appendChild(document.createTextNode(" "));
      const reveal = document.createElement("button");
      reveal.className = "btn small";
      reveal.textContent = showWord;
      reveal.addEventListener("click", async () => {
        reveal.disabled = true;
        try {
          await api("/api/export/reveal", { method: "POST", body: JSON.stringify({ path: d.path }) });
        } catch (err) {
          note.textContent = "Could not show the file: " + err.message;
        }
        reveal.disabled = false;
      });
      note.appendChild(reveal);
      return;
    }
    const res = await fetch(apiURL("/api/export"));
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `whawk-alerts-${new Date().toISOString().slice(0, 19).replace(/[:T]/g, "-")}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  } catch (err) {
    note.hidden = false;
    note.textContent = "Export failed: " + err.message;
  } finally {
    btn.disabled = false;
  }
});
$("#resetBase").addEventListener("click", async () => {
  if (!confirm("Forget all learned baselines (gateway, DNS, endpoints, persistence, TCC grants)?")) return;
  await api("/api/baseline", { method: "POST" });
  loadStatus();
});
$("#editRules").addEventListener("click", async () => {
  const rules = await api("/api/rules");
  $("#rulesText").value = JSON.stringify(rules, null, 2);
  $("#rulesDlg").showModal();
});
$("#rulesClose").addEventListener("click", () => $("#rulesDlg").close());
$("#rulesSave").addEventListener("click", async () => {
  try {
    const parsed = JSON.parse($("#rulesText").value);
    await api("/api/rules", { method: "POST", body: JSON.stringify(parsed) });
    $("#rulesDlg").close();
    loadStatus();
  } catch (e) { alert("Invalid JSON: " + e.message); }
});

// SSE -----------------------------------------------------------------------
function connectSSE() {
  const es = new EventSource(apiURL("/api/stream"));
  es.onmessage = (ev) => {
    let msg;
    try { msg = JSON.parse(ev.data); } catch { return; }
    if (msg.type === "alert") {
      if (!seenIds.has(msg.alert.id)) {
        seenIds.add(msg.alert.id);
        if (msg.alert.count === 1) beep(msg.alert.severity);
      }
      loadAlerts();
      loadStatus();
    } else if (msg.type === "scan" || msg.type === "ack") {
      loadStatus();
      if (msg.type === "ack") loadAlerts();
      // Live Access mirrors the fast scan cadence while its tab is open
      if (msg.type === "scan" && !$("#sensitiveView").hidden) loadSensitive();
      if (msg.type === "scan" && !$("#portsView").hidden) loadPorts();
      if (msg.type === "scan" && !$("#resourcesView").hidden) loadResources();
    }
  };
  es.onerror = () => { es.close(); setTimeout(connectSSE, 4000); };
}

const VALID_VIEWS = new Set(["overview", "dashboard", "resources", "sensitive", "ports", "permissions", "firewall", "exclusions", "settings"]);
function viewFromHash() {
  const v = location.hash.replace(/^#/, "");
  return VALID_VIEWS.has(v) ? v : "overview";
}
window.addEventListener("hashchange", () => selectView(viewFromHash()));

// boot ----------------------------------------------------------------------
(async () => {
  loadAlertPrefs();
  await loadStatus();
  selectView(viewFromHash());
  await loadAlerts();
  // exclusion state for the alert rows' 🔕 buttons (light fetch; the
  // Exclusions tab loads the full inventory on open as before)
  api("/api/exclusions").then((d) => { exclusions = d.exclusions || []; renderAlerts(); }).catch(() => {});
  connectSSE();
  setInterval(loadStatus, 30000);
})().catch((e) => {
  document.body.innerHTML = `<p style="padding:40px">wHawk API unreachable: ${esc(e.message)}</p>`;
});
