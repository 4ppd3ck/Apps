function energyMethodBadge(d) {
  const [label, title] = ENERGY_METHOD_LABELS[d.method] || ["waiting…", ""];
  const measured = d.method === "powermetrics" || d.method === "rapl";
  $("energy-method").textContent = label;
  $("energy-method").title = title;
  $("energy-method").className = "tag" + (measured ? " tag-ok" : d.method ? " tag-est" : "");
}

/* SVG drain chart: battery % across the window as a line, with the spans
   that drained ≥10%/h highlighted and labelled with their rate. Hand-rolled
   like drawChart (no chart library). */
function drawEnergyChart(d) {
  const el = $("energy-chart");
  const pts = (d.timeline || []).filter((p) => p.percent != null);
  const W = Math.max(480, Math.floor(el.clientWidth ? el.clientWidth - 28 : 1100));
  const H = 130, padL = 32, padR = 10, padT = 14, padB = 18;
  if (pts.length < 2) {
    el.innerHTML = '<div class="empty">no battery readings in this window yet ' +
      '(samples arrive every minute)</div>';
    return;
  }
  const since = Date.now() / 1000 - d.hours * 3600;
  const x = (ts) => padL + (Math.max(ts, since) - since) / (d.hours * 3600) * (W - padL - padR);
  const y = (p) => padT + (100 - p) / 100 * (H - padT - padB);
  const line = pts.map((p, i) => `${i ? "L" : "M"}${x(p.ts).toFixed(1)},${y(p.percent).toFixed(1)}`).join("");
  // steep-drain spans: a shaded band under the segment plus its rate label
  const spans = (d.steep_spans || []).map((s) => {
    const x1 = Math.max(x(s.ts), padL), x2 = Math.min(x(s.end), W - padR);
    if (x2 - x1 < 1) return "";
    const label = `${s.rate}%/h`;
    return `<rect class="steep" x="${x1.toFixed(1)}" y="${padT}" width="${(x2 - x1).toFixed(1)}" ` +
      `height="${H - padT - padB}"></rect>` +
      `<text x="${((x1 + x2) / 2).toFixed(1)}" y="${padT - 3}" text-anchor="middle">${label}</text>`;
  }).join("");
  const grid = [0, 25, 50, 75, 100].map((p) =>
    `<line class="axis" x1="${padL}" x2="${W - padR}" y1="${y(p).toFixed(1)}" y2="${y(p).toFixed(1)}"></line>` +
    `<text x="${padL - 4}" y="${(y(p) + 3).toFixed(1)}" text-anchor="end">${p}%</text>`).join("");
  // time labels every quarter of the window
  const ticks = [0, 0.25, 0.5, 0.75, 1].map((f) => {
    const t = new Date((since + f * d.hours * 3600) * 1000);
    const label = d.hours > 24
      ? t.toLocaleDateString(undefined, { weekday: "short" }) + " " + t.toLocaleTimeString(undefined, { hour: "2-digit" })
      : t.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
    return `<text x="${(padL + f * (W - padL - padR)).toFixed(1)}" y="${H - 4}" ` +
      `text-anchor="${f === 0 ? "start" : f === 1 ? "end" : "middle"}">${label}</text>`;
  }).join("");
  el.innerHTML = `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="battery charge over the last ${d.hours} hours">` +
    grid + spans + `<path class="drain-line" d="${line}"></path>` + ticks + `</svg>`;
}

const DOW_NAMES = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];

/* Weekday×hour heatmap: rows = days, columns = local hours; each cell is
   the total per-app energy of that hour, tooltip names the top app. */
function drawEnergyHeatmap(d) {
  const el = $("energy-heatmap");
  const dayFilter = $("energy-heat-days")?.value || "all";
  const q = ($("filter-energy-heat")?.value || "").trim().toLowerCase();
  const dows = dayFilter === "weekdays" ? [1, 2, 3, 4, 5]
    : dayFilter === "weekends" ? [6, 0]
    : [1, 2, 3, 4, 5, 6, 0];
  const cells = ((d && d.heatmap) || []).filter((c) => dows.includes(c.dow));
  if (!cells.length) {
    el.style.gridTemplateColumns = "";
    el.innerHTML = '<div class="empty">' + (q ? 'no matching hours for that app in this window'
      : 'no energy samples in this window yet (the history fills in as wTower runs)') + '</div>';
    return;
  }
  const byCell = new Map(cells.map((c) => [c.dow * 24 + c.hour, c]));
  let max = 0;
  for (const c of cells) if (c.power > max) max = c.power;
  const head = `<span></span>` +
    [...Array(24).keys()].map((h) => `<span class="hm-hour">${h}</span>`).join("");
  const rows = dows.map((dow) => {
    const cellsHtml = [...Array(24).keys()].map((h) => {
      const c = byCell.get(dow * 24 + h);
      if (!c) return '<span class="hm-cell"></span>';
      const pct = Math.max(12, Math.round((c.power / max) * 100));
      const bg = `background:color-mix(in srgb, var(--accent) ${pct}%, var(--inset))`;
      const hour = String(h).padStart(2, "0");
      const title = `${DOW_NAMES[dow]} ${hour}:00–${String((h + 1) % 24).padStart(2, "0")}:00 · ` +
        `top app: ${c.top_app || "—"}`;
      return `<span class="hm-cell" style="${bg}" title="${esc(title)}"></span>`;
    }).join("");
    return `<span class="hm-app" title="${DOW_NAMES[dow]}">${DOW_NAMES[dow]}</span>${cellsHtml}`;
  }).join("");
  el.style.gridTemplateColumns = `minmax(34px, 44px) repeat(24, minmax(14px, 1fr))`;
  el.innerHTML = head + rows;
}

function renderEnergyTable() {
  const d = state.energyData;
  const tb = $("tbl-energy").tBodies[0];
  if (!d) return;
  const q = ($("filter-energy")?.value || "").trim().toLowerCase();
  const hasBattery = d.has_battery;
  const { col, dir } = state.sortEnergy;
  const apps = (d.apps || []).filter((a) => !q || (a.app || "").toLowerCase().includes(q));
  apps.sort((a, b) => {
    if (col === "app") return dir * String(a.app || "").localeCompare(String(b.app || ""));
    const av = a[col] ?? -1;
    const bv = b[col] ?? -1;
    return av === bv ? String(a.app || "").localeCompare(String(b.app || "")) : dir * (av - bv);
  });
  tb.innerHTML = apps.map((a) => {
    const pct = Math.min(100, Math.max(0, a.share || 0));
    const shareCell = `<span class="energy-share-cell">` +
      `<span class="energy-share-track"><span class="energy-share-bar" style="width:${pct.toFixed(1)}%"></span></span>` +
      `<span class="energy-share-val">${a.share}%</span></span>`;
    const drain = hasBattery
      ? (a.drain_pct != null ? `${a.drain_pct}%` : "—") : "n/a";
    return `<tr><td title="${esc(a.app)}">${esc(a.app)}</td>` +
      `<td class="num">${shareCell}</td>` +
      `<td class="num">${drain}</td>` +
      `<td class="num dim">${fmtDuration(a.cpu || 0)}</td></tr>`;
  }).join("") || `<tr><td colspan="4" class="dim">${q ? "no matching apps" : "no energy samples in this window yet"}</td></tr>`;
}

async function loadEnergy() {
  const panels = [$("energy-panel"), $("energy-apps-panel"), $("energy-heatmap-panel")];
  const hours = parseInt($("energy-range").value, 10) || 24;
  const heatApp = ($("filter-energy-heat")?.value || "").trim();
  const qs = `hours=${hours}` + (heatApp ? `&heat_app=${encodeURIComponent(heatApp)}` : "");
  let d;
  try {
    d = await getJSON(`/api/energy?${qs}`);
  } catch (e) {
    panels.forEach((p) => { if (p) p.style.display = ""; });
    $("energy-chart").innerHTML = `<div class="empty">energy history unavailable: ${esc(e.message)}</div>`;
    return;
  }
  // the panels earn their place once the collector has a sample; they stay
  // hidden on machines where it never produces one (unless already shown
  // for a wider window, so switching to 1h/3h/6h doesn't hide the controls)
  const lead = panels[0];
  if (d.available) lead.dataset.seen = "1";
  if (!d.available && !lead.dataset.seen) {
    panels.forEach((p) => { if (p) p.style.display = "none"; });
    return;
  }
  panels.forEach((p) => { if (p) p.style.display = ""; });
  energyMethodBadge(d);

  const now = d.battery_now || {};
  $("energy-now").textContent = d.has_battery
    ? `battery ${now.percent ?? "?"}% ${now.state || ""}`
    : "no battery on this machine";
  $("energy-drain").textContent = d.drain_rate > 0
    ? `draining ${d.drain_rate}%/h while on battery`
    : "no battery drain recorded in this window";

  drawEnergyChart(d);
  drawEnergyHeatmap(d);

  state.energyData = d;
  applySortIndicators("tbl-energy", state.sortEnergy);
  renderEnergyTable();

  // the footnote states the method the numbers actually came from, and
  // says what the elevated leg would add when this run is not on it
  const title = (ENERGY_METHOD_LABELS[d.method] || [])[1] || "";
  $("energy-foot").textContent = (title ? `${title}. ` : "") +
    "Battery share splits the measured drain by each app's share of that energy; " +
    "samples every minute, kept for the retention window." +
    (!d.elevated ? " Measured per-process power needs the elevated leg " +
      "(AppDeck 🔓 Elevated on Linux, sudo on macOS)." : "");
}

function syncEnergyRange(src) {
  for (const id of ["energy-range", "energy-apps-range", "energy-heat-range"]) {
    const el = $(id);
    if (el && el !== src) el.value = src.value;
  }
  loadEnergy();
}
$("energy-range").addEventListener("change", () => syncEnergyRange($("energy-range")));
$("energy-apps-range").addEventListener("change", () => syncEnergyRange($("energy-apps-range")));
$("energy-heat-range")?.addEventListener("change", () => syncEnergyRange($("energy-heat-range")));
$("energy-heat-days")?.addEventListener("change", () => drawEnergyHeatmap(state.energyData));
let energyHeatTimer = null;
$("filter-energy-heat")?.addEventListener("input", () => {
  clearTimeout(energyHeatTimer);
  energyHeatTimer = setTimeout(loadEnergy, 200);
});
$("filter-energy").addEventListener("input", renderEnergyTable);
clickSort("tbl-energy", state.sortEnergy, renderEnergyTable, ["app", "share", "drain_pct", "cpu"]);

// ---------------------------------------------------------- site visits ----

/* Reconstructed visits: one app's sockets to one site merged while the
   network gap stays small; closed when the last connection ends. */
async function loadVisits() {
  const hours = parseInt($("visits-range").value, 10) || 24;
  const gap = parseInt($("visits-gap").value, 10) || 300;
  let d;
  try {
    d = await getJSON(`/api/visits?hours=${hours}&gap=${gap}`);
  } catch (e) {
    $("tbl-visits").tBodies[0].innerHTML =
      `<tr><td colspan="9" class="dim">visits unavailable: ${esc(e.message)}</td></tr>`;
    return;
  }
  state.visits = d.visits || [];
  refreshVisitsOptions();
  renderVisits();
}

/* rebuild a plain <select>, keeping the current selection while it still
   applies (visits panel dropdowns stay single-select) */
function keepSelectSelection(select, rebuild) {
  const selected = select.value;
  rebuild();
  if ([...select.options].some((o) => o.value === selected)) select.value = selected;
}

/* app + site dropdowns for the visits panel, rebuilt from the loaded data
   (selection preserved across the frequent reloads, like the sites panel) */
function refreshVisitsOptions() {
  const apps = [...new Set((state.visits || []).map((v) => v.app))]
    .sort((a, b) => a.localeCompare(b));
  keepSelectSelection($("visits-app"), () => {
    $("visits-app").innerHTML = '<option value="">All apps</option>' +
      apps.map((a) => `<option value="${esc(a)}">${esc(a)}</option>`).join("");
  });
  // Deduplicate by display name (v.label || v.domain) so multi-IP orgs like
  // Alibaba.com LLC appear once instead of once per IP.
  const siteNames = [...new Set((state.visits || []).map((v) => v.label || v.domain))]
    .sort((a, b) => a.localeCompare(b));
  keepSelectSelection($("visits-site"), () => {
    $("visits-site").innerHTML = '<option value="">All sites</option>' +
      siteNames.map((name) =>
        `<option value="${esc(name)}">${esc(name)}</option>`).join("");
  });
}

function visitNameHTML(v) {
  const name = v.label || v.domain;
  const domainTag = v.label && v.label !== v.domain
    ? `<span class="dest-domain">${esc(v.domain)}</span>` : "";
  const cc = v.cc ? flagImgHTML(v.cc) + " " : "";
  return `${cc}<span class="connection-app">${esc(name)}</span>${domainTag}`;
}

function renderVisits() {
  if (!state.expandedVisitGroups) state.expandedVisitGroups = new Set();
  const query = $("filter-visits").value.trim().toLowerCase();
  const app = $("visits-app").value;
  const site = $("visits-site").value;
  const rows = (state.visits || []).filter((v) =>
    (!app || v.app === app) &&
    (!site || (v.label || v.domain) === site) &&
    (!query || `${v.domain} ${v.label || ""} ${v.app} ${v.country || ""}`
      .toLowerCase().includes(query)));
  const visitsBtn = $("visits-expand-all");
  if (visitsBtn) {
    visitsBtn.textContent =
      rows.some((v) => state.expandedVisitGroups.has(v.label || v.domain))
        ? "Collapse all" : "Expand all";
  }

  const groupMap = new Map();
  for (const v of rows) {
    const key = v.label || v.domain;
    let g = groupMap.get(key);
    if (!g) {
      g = {
        key,
        domain: key,
        cc: v.cc || "",
        apps: new Set(),
        started: v.started,
        ended: v.ended ?? v.last,
        open: !!v.open,
        span: 0,
        active: 0,
        bytes_in: 0,
        bytes_out: 0,
        connections: 0,
        visits: [],
      };
      groupMap.set(key, g);
    }
    if (!g.cc && v.cc) g.cc = v.cc;
    if (v.app) g.apps.add(v.app);
    if (v.started < g.started) g.started = v.started;
    const vEnd = v.ended ?? v.last;
    if (vEnd > g.ended) g.ended = vEnd;
    if (v.open) g.open = true;
    g.span += v.span || 0;
    g.active += v.active || 0;
    g.bytes_in += v.bytes_in || 0;
    g.bytes_out += v.bytes_out || 0;
    g.connections += v.connections || 0;
    g.visits.push(v);
  }
  const groups = [...groupMap.values()].map((g) => ({
    ...g,
    app: g.apps.size === 1 ? [...g.apps][0] : `${g.apps.size} apps`,
    vstarted: g.started,
    vended: g.open ? Number.MAX_SAFE_INTEGER : g.ended,
  }));
  const sortedGroups = sortRowsBy(groups, state.sortVisits);

  $("tbl-visits").tBodies[0].innerHTML = sortedGroups.map((g) => {
    const expanded = state.expandedVisitGroups.has(g.key);
    const expandBtn = `<button class="connection-expand" type="button" ` +
      `data-visit-group="${esc(encodeURIComponent(g.key))}" aria-expanded="${expanded}" ` +
      `title="${expanded ? "Hide" : "Show"} site visits">${expanded ? "−" : "+"}</button>`;
    const cc = g.cc ? flagImgHTML(g.cc) + " " : "";
    const visitBadge = g.visits.length > 1
      ? ` <span class="dim">(${g.visits.length} visits)</span>` : "";
    const closed = g.open
      ? '<span class="badge b-allow" title="a connection of this visit is still up">still open</span>'
      : `<span class="dim">${fmtTime(g.ended)}</span>`;
    const summaryRow = `<tr class="connection-process-row">` +
      `<td class="connection-app-cell">${expandBtn}${cc}<span class="connection-app">${esc(g.key)}</span>${visitBadge}</td>` +
      `<td class="dim" title="${esc([...g.apps].join(", "))}">${esc(g.app)}</td>` +
      `<td class="dim">${fmtTime(g.started)}</td>` +
      `<td>${closed}</td>` +
      `<td class="dim">${fmtDuration(g.span)}</td>` +
      `<td class="dim">${fmtDuration(g.active)}</td>` +
      `<td class="mono">${fmtBytes(g.bytes_in)}</td>` +
      `<td class="mono">${fmtBytes(g.bytes_out)}</td>` +
      `<td>${g.connections}</td>` +
      `</tr>`;
    if (!expanded) return summaryRow;
    const childRows = sortRowsBy(g.visits, state.sortVisits).map((v) => {
      const vClosed = v.open
        ? '<span class="badge b-allow" title="a connection of this visit is still up — the network has not closed yet">still open</span>'
        : `<span class="dim">${fmtTime(v.ended ?? v.last)}</span>`;
      const ips = (v.ips || []).join("\n");
      const ccFlag = v.cc ? flagImgHTML(v.cc) + " " : "";
      const endpoint = v.domain && v.domain !== g.key ? v.domain : ((v.ips && v.ips[0]) || v.domain || "—");
      return `<tr>` +
        `<td class="mono" title="${esc(ips)}">${ccFlag}${esc(endpoint)}</td>` +
        `<td class="dim">${esc(v.app)}</td>` +
        `<td class="dim">${fmtTime(v.started)}</td>` +
        `<td>${vClosed}</td>` +
        `<td class="dim" title="wall clock from first to last network activity">${fmtDuration(v.span)}</td>` +
        `<td class="dim" title="summed connection lifetimes (no idle gaps)">${fmtDuration(v.active)}</td>` +
        `<td class="mono" title="${ips ? "per-connection counters of this visit" : ""}">${fmtBytes(v.bytes_in)}</td>` +
        `<td class="mono">${fmtBytes(v.bytes_out)}</td>` +
        `<td>${v.connections}</td>` +
        `</tr>`;
    }).join("");
    const detail = `<tr class="connection-detail-row"><td colspan="9"><div class="tbl-wrap"><table>` +
      `<thead><tr><th>Endpoint / IP</th><th>App</th><th>Started</th><th>Closed</th>` +
      `<th>Span</th><th>Active</th><th>&darr; In</th><th>&uarr; Out</th><th>Conns</th></tr></thead>` +
      `<tbody>${childRows}</tbody></table></div></td></tr>`;
    return summaryRow + detail;
  }).join("") ||
    '<tr><td colspan="9" class="dim">no site visits in this window — ' +
    'open some pages and come back (history keeps what the retention window holds)</td></tr>';
}

$("tbl-visits")?.addEventListener("click", (e) => {
  const btn = e.target.closest("[data-visit-group]");
  if (!btn) return;
  if (!state.expandedVisitGroups) state.expandedVisitGroups = new Set();
  const key = decodeURIComponent(btn.dataset.visitGroup);
  if (state.expandedVisitGroups.has(key)) state.expandedVisitGroups.delete(key);
  else state.expandedVisitGroups.add(key);
  keepScroll(renderVisits);
});

$("visits-expand-all")?.addEventListener("click", () => {
  if (!state.expandedVisitGroups) state.expandedVisitGroups = new Set();
  const keys = (state.visits || []).map((v) => v.label || v.domain);
  if (keys.some((k) => state.expandedVisitGroups.has(k))) {
    state.expandedVisitGroups.clear();
  } else {
    for (const k of keys) state.expandedVisitGroups.add(k);
  }
  keepScroll(renderVisits);
});

const VISIT_COLS = ["domain", "app", "vstarted", "vended", "span", "active",
  "bytes_in", "bytes_out", "connections"];
clickSort("tbl-visits", state.sortVisits, renderVisits, VISIT_COLS);
$("filter-visits").addEventListener("input", renderVisits);
$("visits-app").addEventListener("change", renderVisits);
$("visits-site").addEventListener("change", renderVisits);
$("clear-visits-filters").addEventListener("click", () => {
  $("filter-visits").value = "";
  $("visits-app").value = "";
  $("visits-site").value = "";
  renderVisits();
});
$("visits-range").addEventListener("change", loadVisits);
$("visits-gap").addEventListener("change", loadVisits);

// ------------------------------------------------------------- retention ----

async function loadRetention() {
  try {
    const d = await getJSON("/api/retention");
    const select = $("retention-days");
    const days = String(d.days ?? 7);
    if ([...select.options].some((o) => o.value === days)) select.value = days;
  } catch (e) { console.warn("retention", e); }
}

$("retention-days").addEventListener("change", async (e) => {
  const days = parseInt(e.target.value, 10);
  const label = days === 0 ? "forever" : `${days} day${days === 1 ? "" : "s"}`;
  if (days > 0 && !confirm(`Automatically purge stored events older than ${label}?`)) {
    loadRetention();
    return;
  }
  try {
    const r = await fetch("/api/retention", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ days }),
    });
    const d = await r.json();
    const msg = $("purge-msg");
    msg.textContent = d.ok ? `history kept for ${label}` : `error: ${d.error}`;
    msg.style.color = d.ok ? "var(--green)" : "var(--red)";
    setTimeout(() => { msg.textContent = ""; }, 6000);
  } catch (err) {
    $("purge-msg").textContent = `error: ${err}`;
  }
});

/* --------------------------------------------------------- report view ----
   The "Report" header switch swaps the dashboard grid for a usage-report
   page (GlassWire's Usage tab is the benchmark): donut charts for time and
   data by app / site / country / protocol, sortable + filterable tables, a
   daily-usage chart, and section checkboxes. Screen time diffs the
   appfocus collector's app_switch events; site time is connection
   lifecycles; byte buckets come from the usage_daily rollup. */

const REPORT_SECTION_LABELS = {
  screen: "Screen time",
  sites: "Site time",
  usage: "Data per day",
  byapp: "Data by app",
  protos: "Traffic types",
};

/* Header view switcher: four dashboard tabs (PANEL_VIEWS keys, each showing
   its own panel subset) plus the usage-report page. The server-side /api/view
   preference keeps its coarse dashboard|report contract; which dashboard tab
   was last active is a best-effort localStorage hint (the launcher wipes
   localStorage, so a wiped browser just lands on Dashboard). */
function setView(view, persist = true) {
  const report = view === "report";
  const settings = view === "settings";
  state.mainView = view;
  $("report-view").hidden = !report;
  if ($("settings-view")) $("settings-view").hidden = !settings;
  $("dashboard-layout").hidden = report || settings;
  // dashboard-only chrome (summary cards, toolbar with panel menus) makes
  // no sense over the report or settings page
  const hideCards = report || settings;
  document.querySelector(".cards").style.display = hideCards ? "none" : "";
  if ($("layout-edit-toggle")) $("layout-edit-toggle").hidden = hideCards;
  if ($("layout-default")) $("layout-default").hidden = hideCards || state.layoutEditing !== true;
  const hideHist = view === "system" || view === "heatmaps" || report || settings;
  if ($("hist-range-wrap")) $("hist-range-wrap").style.display = hideHist ? "none" : "";
  if ($("hist-range-sep")) $("hist-range-sep").style.display = hideHist ? "none" : "";
  for (const button of document.querySelectorAll("#view-switch .view-btn")) {
    const active = button.id === `view-${view}`;
    button.classList.toggle("active", active);
    button.setAttribute("aria-pressed", String(active));
  }
  applyPanelDisplay();
  if (view === "system" && state.energyData) drawEnergyChart(state.energyData);
  if (persist) {
    try { localStorage.setItem("wtower.view", view); } catch { /* private mode */ }
    fetch("/api/view", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ view: report ? "report" : "dashboard" }),
    }).catch(() => {});
  }
  if (report) loadReport();
  if (settings) renderSettingsView();
}

async function loadViewPref() {
  let report = false;
  try {
    const d = await getJSON("/api/view");
    report = d.view === "report";
  } catch {
    // server preference unavailable — still honour the local tab hint below
  }
  if (report) {
    setView("report", false);
    return;
  }
  let tab = "dashboard";
  try {
    const saved = localStorage.getItem("wtower.view");
    if (saved && (PANEL_VIEWS[saved] || saved === "settings")) tab = saved;
  } catch { /* localStorage unavailable */ }
  setView(tab, false);
}

// reportParams builds the /api/report query for the selected period:
// hour presets, day presets, or the custom from/to range — plus the network
