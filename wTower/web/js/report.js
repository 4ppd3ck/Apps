// scope lens shared by the report's network sections. Returns null while a
// custom range is half-picked.
function reportParams() {
  const p = new URLSearchParams();
  p.set("scope", $("report-scope").value);
  if (state.reportHours > 0) {
    p.set("hours", String(state.reportHours));
    return p;
  }
  if (state.reportFrom && state.reportTo) {
    const since = new Date(state.reportFrom).getTime() / 1000;
    const until = new Date(state.reportTo).getTime() / 1000;
    if (!(since > 0 && until > since)) return null;
    p.set("since", String(Math.floor(since)));
    p.set("until", String(Math.ceil(until)));
    return p;
  }
  p.set("days", String(state.reportDays));
  return p;
}

async function loadReport() {
  if (state.mainView !== "report") return;
  const req = ++state.reportRequest;
  const params = reportParams();
  if (!params) return; // custom range still incomplete
  let d;
  try {
    d = await getJSON(`/api/report?${params}`);
  } catch (error) {
    $("report-window").textContent = `could not load report: ${error.message}`;
    return;
  }
  if (req !== state.reportRequest) return; // a newer load superseded this one
  state.report = d;
  if (d.sections) {
    const first = !state.reportSectionsBuilt;
    state.reportSections = d.sections;
    if (first) {
      state.reportSectionsBuilt = true;
      buildReportSectionMenu();
    } else {
      syncReportSectionMenu();
    }
  }
  renderReport(d);
}

function renderReport(d) {
  applyReportSections();
  for (const table of Object.keys(REPORT_SECTION_LABELS)) {
    applyReportTableHidden(table);
  }
  let win;
  if (state.reportFrom && state.reportTo) {
    win = `${esc(state.reportFrom.replace("T", " "))} &rarr; ${esc(state.reportTo.replace("T", " "))}`;
  } else if (d.day) {
    win = `day ${esc(d.day)}`;
  } else if (d.hours) {
    win = `last ${d.hours} ${d.hours === 1 ? "hour" : "hours"}`;
  } else {
    win = d.days === 1 ? "today" : `last ${d.days} days`;
  }
  const cov = d.first_event
    ? ` · app switches ${fmtTime(d.first_event)} &rarr; ${fmtTime(d.last_event)}` : "";
  const scopeLabel = { external: "internet", lan: "LAN", loopback: "loopback" }[d.scope];
  $("report-window").innerHTML = win +
    (scopeLabel ? ` · <span class="dim">${scopeLabel} only</span>` : "") + cov;
  renderScreenTime(d.screen_time);
  renderSiteTime(d);
  renderUsage(d);
  renderUsageApps(d.usage_by_app || []);
  renderProtos(d.protos || []);
}

/* ---- sections (which panels the report shows; persisted server-side) ---- */

function applyReportSections() {
  for (const panel of document.querySelectorAll("#report-view .panel[data-section]")) {
    panel.hidden = state.reportSections[panel.dataset.section] === false;
  }
}

function reportSectionInputs() {
  return [...$("report-section-options").querySelectorAll("input[data-section]")];
}

function syncReportSectionMenu() {
  for (const input of reportSectionInputs()) {
    input.checked = state.reportSections[input.dataset.section] !== false;
  }
  updateReportSectionAll();
}

function updateReportSectionAll() {
  const inputs = reportSectionInputs();
  const all = $("report-section-options").querySelector("[data-all]");
  all.checked = inputs.length > 0 && inputs.every((i) => i.checked);
  all.indeterminate = inputs.some((i) => i.checked) && inputs.some((i) => !i.checked);
}

function buildReportSectionMenu() {
  const holder = $("report-section-options");
  // the popover is position:fixed (it would be clipped by the panel's
  // overflow:hidden) — anchor it under the Sections button on every open
  const menuDetails = $("report-section-menu").closest("details");
  menuDetails.addEventListener("toggle", () => {
    if (!menuDetails.open) {
      holder.style.left = "-10000px";
      return;
    }
    const rect = $("report-section-menu").getBoundingClientRect();
    holder.style.top =
      `${Math.min(rect.bottom + 6, window.innerHeight - holder.offsetHeight - 8)}px`;
    holder.style.left = `${Math.max(8, rect.right - holder.offsetWidth)}px`;
  });
  document.addEventListener("click", (e) => {
    if (menuDetails.open && !menuDetails.contains(e.target)) menuDetails.open = false;
  });
  holder.innerHTML = `<label class="visibility-all"><input type="checkbox" data-all="true"> All</label>` +
    Object.entries(REPORT_SECTION_LABELS).map(([key, label]) =>
      `<label><input type="checkbox" data-section="${key}" ` +
      `${state.reportSections[key] !== false ? "checked" : ""}> ${label}</label>`).join("");
  const updateAll = () => updateReportSectionAll();
  updateAll();
  holder.querySelectorAll("input").forEach((input) => {
    input.addEventListener("change", async () => {
      const changes = input.dataset.all === "true"
        ? Object.fromEntries(Object.keys(REPORT_SECTION_LABELS).map((k) => [k, input.checked]))
        : { [input.dataset.section]: input.checked };
      const previous = { ...state.reportSections };
      Object.assign(state.reportSections, changes);
      syncReportSectionMenu();
      applyReportSections();
      if (state.report) renderReport(state.report);
      try {
        const response = await fetch("/api/report-sections", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ sections: changes }),
        });
        if (!response.ok) {
          const result = await response.json();
          throw new Error(result.error || "could not save sections");
        }
      } catch (error) {
        console.warn("report sections", error);
        state.reportSections = previous;
        syncReportSectionMenu();
        applyReportSections();
        if (state.report) renderReport(state.report);
      }
    });
  });
}

/* ---- table filters (donut segments and legend entries click-filter too) -- */

function reportFiltered(items, table) {
  const q = (state.reportFilters[table] || "").trim().toLowerCase();
  if (!q) return items;
  return items.filter((it) => JSON.stringify(it).toLowerCase().includes(q));
}

function setReportFilter(table, value) {
  state.reportFilters[table] = value;
  const input = $("report-filter-" + table);
  if (input) input.value = value;
  if (state.report) renderReport(state.report);
}

const reportEmptyRow = (cols, text) =>
  `<tr><td colspan="${cols}" class="dim">${text}</td></tr>`;

// report tables show the top REPORT_ROW_CAP rows until expanded — the site
// table alone can carry hundreds of domains
const REPORT_ROW_CAP = 15;

function reportTableFoot(table, total, shown) {
  const hidden = !!state.reportTableHidden[table];
  const toggleLabel = hidden
    ? (total > 0 ? `expand table (${total})` : "expand table")
    : "collapse table";
  let html = `<button class="purge-btn" data-report-table-toggle="${table}">${toggleLabel}</button>`;
  if (!hidden && total > REPORT_ROW_CAP) {
    html = `<button class="purge-btn" data-report-expand="${table}">` +
      `${state.reportExpanded[table] ? "Show top " + REPORT_ROW_CAP : "Show all " + total + " rows"}</button>` + html;
  }
  return html;
}

function reportCap(table, rows) {
  return state.reportExpanded[table] ? rows : rows.slice(0, REPORT_ROW_CAP);
}

// apply the collapsed state to one report table: the whole table folds
// away (header included) — the foot button is the way back
function applyReportTableHidden(table) {
  const tbl = $("tbl-report-" + (table === "daily" ? "usage" : table));
  if (!tbl) return;
  const hidden = !!state.reportTableHidden[table];
  tbl.closest(".tbl-wrap")?.classList.toggle("table-collapsed", hidden);
  const panel = tbl.closest(".panel");
  if (panel) {
    panel.classList.toggle("table-collapsed-panel", hidden);
    if (hidden) {
      panel.style.removeProperty("height");
      panel.style.removeProperty("min-height");
    } else if (panel.dataset.layoutHeight) {
      panel.style.minHeight = `${panel.dataset.layoutHeight}px`;
    }
  }
}

/* ---- donut charts (hand-rolled SVG; click a segment or legend entry to
   filter the matching table — the GlassWire click-through) ----------------- */

const DONUT_PALETTE = ["--accent", "--green", "--purple", "--amber",
  "#4dd0e1", "#f06292", "#7986cb", "#aed581", "#4db6ac", "#e57373",
  "#ffd54f", "#9575cd"];

function donutColor(i) {
  const raw = getComputedStyle(document.documentElement)
    .getPropertyValue(DONUT_PALETTE[i % DONUT_PALETTE.length]).trim();
  return raw || "#7f8ea3";
}

function renderDonut(containerId, items, opts = {}) {
  const el = $(containerId);
  if (!el) return;
  const format = opts.format || fmtBytes;
  const size = opts.size || 190;
  // a selection (a table filter) HIGHLIGHTS its slice and dims the rest —
  // the donut always shows the full distribution so there is always a way back
  const selected = opts.selected || "";
  const isSel = (it) => it.key === selected || (selected && it.cc === selected);
  const usable = (items || []).filter((it) => it.value > 0);
  const total = usable.reduce((s, it) => s + it.value, 0);
  if (!usable.length || total <= 0) {
    el.innerHTML = '<div class="empty">nothing to chart in this window</div>';
    return;
  }
  // keep the first nine slices and anything big enough to read (>=2%); the
  // tail folds into one grey "more" slice — a huge bucket like idle must
  // never disappear into it
  const shown = [];
  let restVal = 0;
  for (let i = 0; i < usable.length; i++) {
    if (shown.length < 9 &&
        (usable[i].value / total >= 0.02 || shown.length === 0)) {
      shown.push(usable[i]);
    } else {
      restVal += usable[i].value;
    }
  }
  const segs = [...shown];
  if (restVal > 0) {
    segs.push({ key: "__rest", label: `${usable.length - shown.length} more`, value: restVal });
  }
  const r = 59, cx = 75, cy = 75, circ = 2 * Math.PI * r;
  let acc = 0;
  const attr = (s) => String(s).replace(/"/g, "&quot;");
  const circles = segs.map((it, i) => {
    const frac = it.value / total;
    const offset = -acc * circ;
    acc += frac;
    const dim = selected && !isSel(it) ? " donut-dim" : "";
    return `<circle class="donut-seg${it.key === "__rest" ? " donut-rest" : ""}${dim}"` +
      ` data-key="${attr(it.key)}" data-cc="${attr(it.cc || "")}" r="${r}" cx="${cx}" cy="${cy}" fill="none"` +
      ` stroke="${donutColor(i)}" stroke-width="24"` +
      ` stroke-dasharray="${(frac * circ).toFixed(2)} ${(circ - frac * circ).toFixed(2)}"` +
      ` stroke-dashoffset="${offset.toFixed(2)}">` +
      `<title>${esc(it.label)}: ${format(it.value)} (${Math.round(frac * 100)}%)</title></circle>`;
  }).join("");
  const pctOf = (v) => {
    const p = (v / total) * 100;
    return p > 0 && p < 10 ? p.toFixed(1) : Math.round(p) + "";
  };
  // Grafana-style aligned table: label left, value + share right in tabular
  // columns — no ragged gaps
  const legend = segs.map((it, i) => {
    const cls = [it.key === "__rest" ? "donut-rest" : "",
      selected ? (isSel(it) ? "donut-sel" : "donut-dim") : ""].join(" ").trim();
    return `
    <li data-key="${attr(it.key)}"${cls ? ` class="${cls}"` : ""}>
      <i style="background:${donutColor(i)}"></i>
      <span class="donut-key" title="${esc(it.label)}">${esc(it.label)}</span>
      <span class="donut-val">${format(it.value)}</span>
      <span class="donut-pct">${pctOf(it.value)}%</span>
    </li>`;
  }).join("");
  el.innerHTML = `
    <div class="donut-plot" style="width:${size}px;height:${size}px">
      <svg viewBox="0 0 150 150" style="width:${size}px;height:${size}px"
           role="img" aria-label="${esc(opts.aria || "share chart")}">
        <g transform="rotate(-90 ${cx} ${cy})">${circles}</g>
      </svg>
      <div class="donut-center">${opts.centerLabel ? esc(opts.centerLabel) : ""}</div>
    </div>
    <ul class="donut-legend">${legend}</ul>`;
  if (opts.onClick) {
    el.querySelectorAll("[data-key]").forEach((node) => {
      node.addEventListener("click", () => {
        const key = node.dataset.key;
        if (key !== "__rest") opts.onClick(key);
      });
    });
  }
  // hover sync: a legend row or a slice highlights its counterpart and dims
  // the rest (Grafana's legend behaviour)
  const setHot = (key) => {
    el.querySelectorAll(".donut-seg").forEach((seg) => {
      seg.style.opacity = key == null || seg.dataset.key === key ? "" : "0.25";
      seg.style.strokeWidth = key && seg.dataset.key === key ? "29" : "";
    });
    el.querySelectorAll(".donut-legend li").forEach((li) => {
      li.classList.toggle("donut-hot", key != null && li.dataset.key === key);
    });
  };
  for (const node of el.querySelectorAll("[data-key]")) {
    node.addEventListener("mouseenter", () => setHot(node.dataset.key));
    node.addEventListener("mouseleave", () => setHot(null));
  }
}

/* ---- screen time --------------------------------------------------------- */

function renderScreenTime(st) {
  const bars = $("report-screen-bars");
  const tbl = $("tbl-report-screen").querySelector("tbody");
  const all = (st && st.apps) || [];
  if (!all.length) {
    bars.innerHTML = '<div class="empty">no app switches recorded in this window &mdash; ' +
      "is the appfocus collector active?</div>";
    tbl.innerHTML = reportEmptyRow(4, "no app_switch events in this window");
    $("report-donut-screen").innerHTML = "";
    $("report-screen-idle").textContent = "";
    $("report-foot-screen").innerHTML = reportTableFoot("screen", 0, 0);
    return;
  }
  const rows = sortRowsBy(reportFiltered(all, "screen"), state.reportSort.screen);
  const total = all.reduce((s, a) => s + a.seconds, 0) + (st.idle_seconds || 0);
  const max = Math.max(...rows.map((a) => a.seconds), 1);
  const donutAll = [...all].sort((a, b) => b.seconds - a.seconds);
  bars.innerHTML = rows.length
    ? rows.slice(0, 12).map((a) => `
    <div class="row">
      <div class="name"><span>${esc(a.app)}</span><span>${fmtDuration(a.seconds)}</span></div>
      <div class="bar"><i class="in" style="width:${(a.seconds / max) * 100}%"></i></div>
    </div>`).join("")
    : '<div class="empty">nothing matches the filter</div>';
  const shownApps = reportCap("screen", rows);
  tbl.innerHTML = shownApps.map((a) => `
    <tr>
      <td>${esc(a.app)}</td>
      <td data-v="${a.seconds}">${fmtDuration(a.seconds)}</td>
      <td data-v="${a.sessions}">${a.sessions}</td>
      <td data-v="${total ? a.seconds / total : 0}">${total ? Math.round((a.seconds / total) * 100) : 0}%</td>
    </tr>`).join("") || reportEmptyRow(4, "nothing matches the filter");
  $("report-foot-screen").innerHTML = reportTableFoot("screen", rows.length, shownApps.length);
  // the donut includes the idle bucket (grey) — honest about the gaps
  const donutItems = donutAll.map((a) => ({ key: a.app, label: a.app, value: a.seconds }));
  if (st.idle_seconds > 0) {
    donutItems.push({ key: "__idle", label: "idle / unattributed", value: st.idle_seconds });
  }
  renderDonut("report-donut-screen", donutItems, {
    format: fmtDuration,
    centerLabel: fmtDuration(donutAll.reduce((s, a) => s + a.seconds, 0)),
    aria: "screen time share by app",
    selected: state.reportFilters.screen,
    onClick: (key) =>
      setReportFilter("screen", state.reportFilters.screen === key ? "" : key),
  });
  $("report-screen-idle").textContent =
    (st.idle_seconds > 60
      ? `idle / unattributed: ${fmtDuration(st.idle_seconds)} — `
      : "") +
    "one stretch on an app counts at most 1 h; the excess is idle or sleep " +
    "(the monitor has no sleep/wake signal)";
}

/* ---- site time + countries ---------------------------------------------- */

function renderSiteTime(d) {
  const bars = $("report-site-bars");
  const tbl = $("tbl-report-sites").querySelector("tbody");
  const all = d.sites || [];
  const rows = sortRowsBy(reportFiltered(all, "sites"), state.reportSort.sites);
  const active = rows.filter((s) => s.seconds > 0);
  const max = Math.max(...active.slice(0, 12).map((s) => s.seconds), 1);
  bars.innerHTML = active.length
    ? active.slice(0, 12).map((s) => `
    <div class="row">
      <div class="name"><span>${esc(s.label || s.domain)}${s.cc ? " " + ccToFlag(s.cc) : ""}</span>
        <span>${fmtDuration(s.seconds)}</span></div>
      <div class="bar"><i class="in" style="width:${(s.seconds / max) * 100}%"></i></div>
    </div>`).join("")
    : '<div class="empty">no external connections in this window</div>';
  const shownSites = reportCap("sites", rows);
  tbl.innerHTML = shownSites.map((s) => {
    const apps = (s.top_apps || []).slice(0, 3).map((a) => esc(a.app)).join(", ");
    return `
    <tr>
      <td>${esc(s.label || s.domain)}${s.cc ? " " + ccToFlag(s.cc) : ""}
        <span class="dim">${esc(s.cc || "")}</span></td>
      <td data-v="${s.seconds}">${fmtDuration(s.seconds)}</td>
      <td data-v="${s.connections}">${s.connections}</td>
      <td data-v="${s.bytes_in}">${fmtBytes(s.bytes_in)}</td>
      <td data-v="${s.bytes_out}">${fmtBytes(s.bytes_out)}</td>
      <td>${apps}</td>
    </tr>`;
  }).join("") || reportEmptyRow(6, "no external connections in this window");
  $("report-foot-sites").innerHTML = reportTableFoot("sites", rows.length, shownSites.length);
  // site + country donuts always show the FULL distribution (a selection
  // dims the rest instead of collapsing the chart to it)
  const mode = state.siteDonutMode;
  const siteDonutItems = all.map((s) => ({
    key: s.domain, label: s.label || s.domain, cc: s.cc,
    value: mode === "time" ? s.seconds : s.bytes_in + s.bytes_out,
  })).sort((a, b) => b.value - a.value);
  renderDonut("report-donut-sites", siteDonutItems, {
    format: mode === "time" ? fmtDuration : fmtBytes,
    centerLabel: mode === "time" ? "time" : "data",
    aria: `${mode} share by site`,
    selected: state.reportFilters.sites,
    onClick: (key) =>
      setReportFilter("sites", state.reportFilters.sites === key ? "" : key),
  });
  renderDonut("report-donut-countries",
    (d.countries || []).map((c) => ({
      key: c.cc, label: `${ccToFlag(c.cc)} ${c.cc}`, value: c.bytes_in + c.bytes_out,
    })).sort((a, b) => b.value - a.value), {
      format: fmtBytes,
      centerLabel: "by country",
      aria: "data share by country",
      selected: state.reportFilters.sites,
      onClick: (key) =>
        setReportFilter("sites", state.reportFilters.sites === key ? "" : key),
    });
}

/* ---- daily data usage ---------------------------------------------------- */

function renderUsage(d) {
  const days = d.usage_by_day || [];
  drawReportUsage(days);
  const rows = sortRowsBy(reportFiltered(days, "daily"), state.reportSort.daily);
  const tblEl = $("tbl-report-usage");
  const tbl = tblEl.querySelector("tbody");
  const tfoot = tblEl.querySelector("tfoot");
  const totIn = days.reduce((s, r) => s + r.bytes_in, 0);
  const totOut = days.reduce((s, r) => s + r.bytes_out, 0);
  if ($("report-usage-total")) $("report-usage-total").textContent = "";
  const shownDays = reportCap("daily", rows);
  tbl.innerHTML = shownDays.map((r) => `
    <tr data-day="${esc(r.day)}"${r.day === state.reportDaySel ? ' class="hl"' : ""}>
      <td>${esc(r.day)}</td>
      <td data-v="${r.bytes_in}">${fmtBytes(r.bytes_in)}</td>
      <td data-v="${r.bytes_out}">${fmtBytes(r.bytes_out)}</td>
      <td data-v="${r.bytes_in + r.bytes_out}">${fmtBytes(r.bytes_in + r.bytes_out)}</td>
    </tr>`).join("") ||
    reportEmptyRow(4, days.length
      ? "nothing matches the filter"
      : "the daily rollup fills as the monitor records traffic (it starts with this version)");
  if (tfoot) {
    tfoot.innerHTML = days.length
      ? `<tr class="total-row"><td>Total</td><td>${fmtBytes(totIn)}</td><td>${fmtBytes(totOut)}</td><td>${fmtBytes(totIn + totOut)}</td></tr>`
      : "";
  }
  $("report-foot-usage").innerHTML = reportTableFoot("daily", rows.length, shownDays.length);
  applyReportTableHidden("daily");
}

/* daily-usage bar chart: stacked in (accent) / out (green) per local day,
   click a bar to highlight its table row — the light version of GlassWire's
   graph-spike click-through */
const reportPad = { l: 60, r: 12, t: 10, b: 22 };

function drawReportUsage(days) {
  const cv = $("report-usage-chart");
  if (!cv) return;
  const w = cv.clientWidth || 600, h = 150;
  const dpr = window.devicePixelRatio || 1;
  cv.width = w * dpr; cv.height = h * dpr;
  const g = cv.getContext("2d");
  g.scale(dpr, dpr);
  g.clearRect(0, 0, w, h);
  const styles = getComputedStyle(document.documentElement);
  const accent = styles.getPropertyValue("--accent").trim();
  const green = styles.getPropertyValue("--green").trim();
  if (!days.length) {
    g.fillStyle = styles.getPropertyValue("--dim").trim();
    g.font = "12px sans-serif"; g.textAlign = "center";
    g.fillText("no daily data yet — the rollup fills as traffic is recorded",
      w / 2, h / 2);
    return;
  }
  const max = Math.max(...days.map((r) => r.bytes_in + r.bytes_out), 1);
  const inner = w - reportPad.l - reportPad.r;
  const base = h - reportPad.b;
  const bw = Math.min(46, (inner / days.length) * 0.6);
  g.strokeStyle = styles.getPropertyValue("--line").trim();
  g.fillStyle = styles.getPropertyValue("--dim").trim();
  g.font = "10px sans-serif"; g.textAlign = "right";
  for (let i = 0; i <= 3; i++) {
    const v = (max / 3) * i;
    const y = base - (v / max) * (h - reportPad.t - reportPad.b);
    g.beginPath(); g.moveTo(reportPad.l, y); g.lineTo(w - reportPad.r, y); g.stroke();
    g.fillText(fmtBytes(v), reportPad.l - 6, y + 3);
  }
  g.textAlign = "center";
  days.forEach((r, i) => {
    const cx = reportPad.l + (i + 0.5) * (inner / days.length);
    const inH = (r.bytes_in / max) * (base - reportPad.t);
    const outH = (r.bytes_out / max) * (base - reportPad.t);
    g.fillStyle = accent;
    g.fillRect(cx - bw / 2, base - inH, bw, inH);
    g.fillStyle = green;
    g.fillRect(cx - bw / 2, base - inH - outH, bw, outH);
    g.fillStyle = styles.getPropertyValue("--dim").trim();
    g.fillText(String(r.day).slice(5), cx, h - 8);
    if (r.day === state.reportDaySel) {
      g.strokeStyle = accent;
      g.strokeRect(cx - bw / 2 - 2, reportPad.t, bw + 4, base - reportPad.t);
    }
  });
  cv.onclick = (ev) => {
    const rect = cv.getBoundingClientRect();
    const i = Math.floor((ev.clientX - rect.left - reportPad.l) /
      (inner / days.length));
    if (i >= 0 && i < days.length) {
      state.reportDaySel = days[i].day;
      drawReportUsage(days);
      renderUsage(state.report);
    }
  };
}

/* ---- data by app --------------------------------------------------------- */

function renderUsageApps(rows) {
  const all = rows;
  rows = sortRowsBy(reportFiltered(all, "byapp"), state.reportSort.byapp);
  const bars = $("report-usage-apps");
  const tbl = $("tbl-report-byapp").querySelector("tbody");
  if (!rows.length) {
    bars.innerHTML = '<div class="empty">no daily rollup yet — per-app buckets ' +
      "start with this version; the sites table still totals the window</div>";
    tbl.innerHTML = reportEmptyRow(4, "the daily rollup fills as the monitor records traffic");
    $("report-donut-byapp").innerHTML = "";
    $("report-foot-byapp").innerHTML = reportTableFoot("byapp", 0, 0);
    return;
  }
  const max = Math.max(...rows.map((r) => r.bytes_in + r.bytes_out), 1);
  bars.innerHTML = rows.slice(0, 12).map((r) => `
    <div class="row">
      <div class="name"><span>${esc(r.key)}</span>
        <span>&darr;${fmtBytes(r.bytes_in)} &uarr;${fmtBytes(r.bytes_out)}</span></div>
      <div class="bar">
        <i class="in" style="width:${(r.bytes_in / max) * 100}%"></i>
        <i class="out" style="width:${(r.bytes_out / max) * 100}%"></i>
      </div>
    </div>`).join("");
  const shownByApp = reportCap("byapp", rows);
  tbl.innerHTML = shownByApp.map((r) => `
    <tr>
      <td>${esc(r.key)}</td>
      <td data-v="${r.bytes_in}">${fmtBytes(r.bytes_in)}</td>
      <td data-v="${r.bytes_out}">${fmtBytes(r.bytes_out)}</td>
      <td data-v="${r.bytes_in + r.bytes_out}">${fmtBytes(r.bytes_in + r.bytes_out)}</td>
    </tr>`).join("");
  $("report-foot-byapp").innerHTML = reportTableFoot("byapp", rows.length, shownByApp.length);
  renderDonut("report-donut-byapp",
    all.map((r) => ({ key: r.key, label: r.key, value: r.bytes_in + r.bytes_out }))
      .sort((a, b) => b.value - a.value), {
      format: fmtBytes,
      centerLabel: fmtBytes(all.reduce((s, r) => s + r.bytes_in + r.bytes_out, 0)),
      aria: "data share by app",
      selected: state.reportFilters.byapp,
      onClick: (key) =>
        setReportFilter("byapp", state.reportFilters.byapp === key ? "" : key),
    });
}

/* ---- traffic types ------------------------------------------------------- */

function renderProtos(protos) {
  const rows = sortRowsBy(reportFiltered(protos, "protos"), state.reportSort.protos);
  const tbl = $("tbl-report-protos").querySelector("tbody");
  const shownProtos = reportCap("protos", rows);
  tbl.innerHTML = shownProtos.map((p) => `
    <tr>
      <td>${esc(p.proto)}</td>
      <td data-v="${p.connections}">${p.connections}</td>
      <td data-v="${p.seconds}">${fmtDuration(p.seconds)}</td>
      <td data-v="${p.bytes_in + p.bytes_out}">${fmtBytes(p.bytes_in + p.bytes_out)}</td>
    </tr>`).join("") ||
    reportEmptyRow(4, "no external connections in this window");
  $("report-foot-protos").innerHTML = reportTableFoot("protos", rows.length, shownProtos.length);
  renderDonut("report-donut-protos",
    [...protos].map((p) => ({
      key: p.proto, label: p.proto, value: p.bytes_in + p.bytes_out,
    })), {
      format: fmtBytes,
      centerLabel: fmtBytes(protos.reduce((s, p) => s + p.bytes_in + p.bytes_out, 0)),
      aria: "data share by protocol",
      selected: state.reportFilters.protos,
      onClick: (key) =>
        setReportFilter("protos", state.reportFilters.protos === key ? "" : key),
    });
}

/* ---- report panel arrangement (mirrors the dashboard's Edit layout mode:
   one toolbar toggle shows each panel's drag grip and width choice, the
   corner handle resizes, collapse persists, all protected by the global
   lock — persisted server-side) ------------------------------------------ */

const REPORT_PANEL_IDS = ["report-screen-panel", "report-protos-panel",
  "report-sites-panel", "report-usage-panel", "report-byapp-panel"];

function defaultReportLayout() {
  const widths = Object.fromEntries(REPORT_PANEL_IDS.map((id) => [id, 12]));
  widths["report-screen-panel"] = 6;
  widths["report-protos-panel"] = 6;
  widths["report-usage-panel"] = 6;
  widths["report-byapp-panel"] = 6;
  return {
    order: [...REPORT_PANEL_IDS], widths, heights: {},
    locked: false,
    collapsed: Object.fromEntries(REPORT_PANEL_IDS.map((id) => [id, false])),
  };
}

function reportLayoutLocked() {
  return state.reportEditing !== true;
}

function applyReportLayout(layout) {
  const container = $("report-view");
  const validPanels = [...container.querySelectorAll(":scope > .panel[data-section]")];
  const byId = new Map(validPanels.map((panel) => [panel.id, panel]));
  const seen = new Set();
  const ordered = [];
  for (const id of layout.order || []) {
    const panel = byId.get(id);
    if (panel && !seen.has(id)) { ordered.push(panel); seen.add(id); }
  }
  for (const panel of validPanels) {
    if (!seen.has(panel.id)) ordered.push(panel);
  }
  if (ordered.some((panel, i) => reportPanelsInDom()[i] !== panel)) {
    for (const panel of ordered) container.append(panel);
  }
  for (const panel of validPanels) {
    const saved = layout.widths?.[panel.id];
    applyPanelWidth(panel, typeof saved === "string" ? LEGACY_WIDTHS[saved] : saved);
    const height = Number(layout.heights?.[panel.id]);
    if (Number.isFinite(height) && height >= 180 && height <= 1200) {
      panel.dataset.layoutHeight = String(height);
      panel.style.minHeight = `${height}px`;
      panel.style.removeProperty("height");
      panel.style.removeProperty("overflow");
    }
  }
  state.reportLayout = {
    ...layout,
    locked: false,
  };
  setLayoutEditing($("report-view"));
  for (const panel of validPanels) {
    setPanelCollapsed(panel, layout.collapsed?.[panel.id] === true);
    syncWidthSelect(panel);
  }
}

function reportPanelsInDom() {
  return [...$("report-view").querySelectorAll(":scope > .panel[data-section]")];
}

async function saveReportLayout() {
  const panels = reportPanelsInDom();
  const layout = state.reportLayout || defaultReportLayout();
  layout.order = panels.map((panel) => panel.id);
  layout.widths = Object.fromEntries(panels.map((panel) => [panel.id, panelSpan(panel)]));
  // heights ride along — the corner handle only sets dataset.layoutHeight,
  // so without collecting them here report height edits were lost on reload
  layout.heights = Object.fromEntries(panels.filter((panel) => panel.dataset.layoutHeight)
    .map((panel) => [panel.id, Number(panel.dataset.layoutHeight)]));
  try {
    const response = await fetch("/api/report-layout", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ layout }),
    });
    if (!response.ok) {
      const result = await response.json();
      throw new Error(result.error || "could not save report layout");
    }
  } catch (error) {
    console.warn("report layout", error);
  }
}

async function loadReportLayout() {
  try {
    applyReportLayout(await getJSON("/api/report-layout"));
  } catch (error) {
    console.warn("report layout", error);
    applyReportLayout(defaultReportLayout());
  }
}

function setReportPanelCollapsed(panel, collapsed) {
  panel.classList.toggle("panel-collapsed", collapsed);
  const button = panel.querySelector(".panel-collapse");
  if (button) button.setAttribute("aria-expanded", String(!collapsed));
}

function setupReportLayoutControls() {
  const container = $("report-view");
  for (const panel of reportPanelsInDom()) {
    const head = panel.querySelector(".panel-head");
    if (!head || head.querySelector(".layout-controls")) continue;
    // collapse toggle (own save target — the dashboard's collapse saves there)
    const title = head.querySelector("h2");
    if (title && !title.querySelector(".panel-collapse")) {
      const button = document.createElement("button");
      button.type = "button";
      button.className = "panel-collapse";
      button.title = "Collapse / expand panel";
      button.setAttribute("aria-expanded", "true");
      button.setAttribute("aria-controls", panel.id);
      button.textContent = "▾";
      button.addEventListener("click", () => {
        const collapsed = !panel.classList.contains("panel-collapsed");
        setReportPanelCollapsed(panel, collapsed);
        state.reportLayout = state.reportLayout || defaultReportLayout();
        state.reportLayout.collapsed = state.reportLayout.collapsed || {};
        state.reportLayout.collapsed[panel.id] = collapsed;
        saveReportLayout();
      });
      title.prepend(button);
    }
    // edit-mode-only controls, pinned right in the head: drag grip + width
    // choice (CSS shows them only while the container carries .layout-editing)
    const controls = document.createElement("div");
    controls.className = "layout-controls";
    controls.innerHTML = `<button type="button" class="layout-drag" draggable="true" ` +
      `title="Drag to rearrange section" aria-label="Drag to rearrange section">⠿</button>` +
      `<select class="filter panel-width" title="section width">` +
      WIDTH_PRESETS.map(([span, label]) =>
        `<option value="${span}">${label}</option>`).join("") +
      `</select>`;
    head.append(controls);
    const select = controls.querySelector("select");
    syncWidthSelect(panel);
    select.addEventListener("change", () => {
      applyPanelWidth(panel, Number(select.value));
      saveReportLayout();
    });
    const handle = document.createElement("div");
    handle.className = "panel-resize-handle";
    handle.hidden = true;   // setLayoutEditing reveals it in edit mode
    setupPanelResize(panel, handle, saveReportLayout);
    panel.append(handle);
    const drag = controls.querySelector(".layout-drag");
    drag.addEventListener("dragstart", (event) => {
      if (reportLayoutLocked()) {
        event.preventDefault();
        return;
      }
      event.dataTransfer.setData("text/plain", panel.id);
      event.dataTransfer.effectAllowed = "move";
      panel.classList.add("panel-dragging");
    });
    drag.addEventListener("dragend", () => {
      panel.classList.remove("panel-dragging");
      saveReportLayout();
    });
    panel.addEventListener("dragover", (event) => event.preventDefault());
    panel.addEventListener("drop", (event) => {
      event.preventDefault();
      const dragged = reportPanelsInDom()
        .find((p) => p.id === event.dataTransfer.getData("text/plain")) || null;
      if (!dragged || dragged === panel || reportLayoutLocked()) return;
      const rect = panel.getBoundingClientRect();
      const horizontal = Math.abs(event.clientX - (rect.left + rect.width / 2)) >
        Math.abs(event.clientY - (rect.top + rect.height / 2));
      const before = horizontal
        ? event.clientX < rect.left + rect.width / 2
        : event.clientY < rect.top + rect.height / 2;
      if (horizontal) {
        for (const item of [dragged, panel]) applyPanelWidth(item, 6);
      }
      container.insertBefore(dragged, before ? panel : panel.nextElementSibling);
    });
  }
  const editToggle = $("report-edit-toggle");
  if (editToggle && !editToggle.dataset.wired) {
    editToggle.dataset.wired = "true";
    editToggle.addEventListener("click", () => {
      state.reportEditing = !state.reportEditing;
      setLayoutEditing($("report-view"));
    });
  }
}

/* ---- wiring -------------------------------------------------------------- */

$("report-view").addEventListener("click", (e) => {
  const clear = e.target.closest("[data-filter-clear]");
  if (clear) {
    setReportFilter(clear.dataset.filterClear, "");
    return;
  }
  const toggle = e.target.closest("[data-report-table-toggle]");
  if (toggle) {
    const table = toggle.dataset.reportTableToggle;
    state.reportTableHidden[table] = !state.reportTableHidden[table];
    applyReportTableHidden(table);
    if (state.report) keepScroll(() => renderReport(state.report));
    return;
  }
  const btn = e.target.closest("[data-report-expand]");
  if (!btn) return;
  const table = btn.dataset.reportExpand;
  state.reportExpanded[table] = !state.reportExpanded[table];
  if (state.report) keepScroll(() => renderReport(state.report));
});
for (const view of [...Object.keys(DEFAULT_PANEL_VIEWS), "report", "settings"]) {
  $(`view-${view}`)?.addEventListener("click", () => setView(view));
}
const Now = () => Date.now() / 1000; // epoch seconds, matching the server
const dtLocalValue = (ts) => {
  const d = new Date(ts * 1000);
  const pad = (n) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}` +
    `T${pad(d.getHours())}:${pad(d.getMinutes())}`;
};
$("report-period").addEventListener("change", (e) => {
  const v = e.target.value;
  state.reportDaySel = "";
  state.reportHours = 0;
  state.reportFrom = state.reportTo = "";
  if (v === "custom") {
    // sensible defaults: last 24 hours, pre-filled so one click works
    $("report-from").value = dtLocalValue(Now() - 86400);
    $("report-to").value = dtLocalValue(Now());
    $("report-from").hidden = $("report-to").hidden = false;
    $("report-range-sep").hidden = false;
    state.reportFrom = $("report-from").value;
    state.reportTo = $("report-to").value;
    loadReport();
    return;
  }
  $("report-from").hidden = $("report-to").hidden = true;
  $("report-range-sep").hidden = true;
  if (v.startsWith("h")) {
    state.reportHours = parseInt(v.slice(1), 10) || 1;
  } else {
    state.reportDays = parseInt(v, 10) || 1;
  }
  loadReport();
});
for (const id of ["report-from", "report-to"]) {
  $(id).addEventListener("change", (e) => {
    state.reportFrom = $("report-from").value;
    state.reportTo = $("report-to").value;
    state.reportDaySel = "";
    loadReport();
  });
}
$("report-scope").addEventListener("change", loadReport);
const reportCsvUrl = (table) => {
  const p = new URLSearchParams({ table });
  const q = reportParams();
  if (!q) return null; // custom range still half-picked
  for (const [k, v] of q) p.set(k, v);
  return `/api/report.csv?${p}`;
};
// Export saves the CSV through a blob anchor instead of pointing
// window.location at the endpoint: that navigation leaves the dashboard
// for the bare server response (white screen when the window has no
// rows to show) instead of staying on the report.
const downloadReportCsv = async (table) => {
  const url = reportCsvUrl(table);
  if (!url) {
    alert("Pick a complete custom range first.");
    return;
  }
  let res;
  try {
    res = await fetch(url);
  } catch (e) {
    alert("Export failed: " + e.message);
    return;
  }
  if (!res.ok) {
    const d = await res.json().catch(() => null);
    alert("Export failed: " + ((d && d.error) || res.statusText));
    return;
  }
  const name = (res.headers.get("Content-Disposition") || "").match(/filename="?([^";]+)"?/);
  const a = document.createElement("a");
  a.href = URL.createObjectURL(await res.blob());
  a.download = name ? name[1] : `wtower-${table}.csv`;
  a.click();
  URL.revokeObjectURL(a.href);
};
$("report-csv-apps").addEventListener("click", () => downloadReportCsv("apps"));
$("report-csv-domains").addEventListener("click", () => downloadReportCsv("domains"));
$("report-csv-daily").addEventListener("click", () => downloadReportCsv("daily"));
for (const key of Object.keys(REPORT_SECTION_LABELS)) {
  const input = $(`report-filter-${key}`);
  if (!input) continue; // a section without its filter box still wires the rest
  input.addEventListener("input", (e) => {
    state.reportFilters[key] = e.target.value;
    if (state.report) renderReport(state.report);
  });
}
$("report-site-donut-mode").addEventListener("click", (e) => {
  const btn = e.target.closest("button[data-mode]");
  if (!btn) return;
  state.siteDonutMode = btn.dataset.mode;
  $("report-site-donut-mode").querySelectorAll("button").forEach((b) =>
    b.classList.toggle("active", b === btn));
  if (state.report) renderReport(state.report);
});
// sortable report tables (headers are static in the HTML)
setupReportLayoutControls();
loadReportLayout();
clickSort("tbl-report-screen", state.reportSort.screen,
  () => state.report && renderReport(state.report), ["name", "seconds", "sessions"]);
clickSort("tbl-report-sites", state.reportSort.sites,
  () => state.report && renderReport(state.report),
  ["name", "seconds", "connections", "bytes_in", "bytes_out"]);
clickSort("tbl-report-usage", state.reportSort.daily,
  () => state.report && renderReport(state.report),
  ["day", "bytes_in", "bytes_out", "bytes_total"]);
clickSort("tbl-report-byapp", state.reportSort.byapp,
  () => state.report && renderReport(state.report),
  ["name", "bytes_in", "bytes_out", "bytes_total"]);
clickSort("tbl-report-protos", state.reportSort.protos,
  () => state.report && renderReport(state.report),
  ["name", "connections", "seconds", "bytes_total"]);
window.addEventListener("resize", () => {
  if (state.mainView === "report" && state.report) {
    drawReportUsage(state.report.usage_by_day || []);
  }
});

const poll = (fn) => () => { if (!state.paused && !document.hidden) fn(); };
setInterval(poll(updatePrivacyCard), 1000);   // keep "Xs ago" ticking between events
setInterval(tickConnectionDurations, 1000);   // live connection durations tick from the DOM
setInterval(tickExpiryCells, 1000);           // temporary-rule TTL countdowns tick from the DOM
setInterval(poll(loadLiveConnections), 3000);
setInterval(poll(loadTraffic), 3000);
setInterval(poll(loadDestinations), 10000);
setInterval(poll(loadBattery), 5000);
setInterval(poll(loadBlocks), 5000);
setInterval(poll(refreshFilterOptions), 30000);
setInterval(poll(loadSummary), 10000);
setInterval(poll(loadStatus), 15000);
setInterval(poll(loadDNS), 5000);   // DNS shield stats + list state
setInterval(poll(loadAllHeatmaps), 60000);   // slow-moving hour buckets
setInterval(poll(loadEnergy), 60000);    // per-minute energy samples
setInterval(poll(loadVisits), 45000);    // reconstructed site visits
setInterval(poll(loadReport), 60000);    // report view refresh (no-op off-view)
loadDNS();
loadAllHeatmaps();
loadEnergy();
loadVisits();
// loadWifiTune is defined in settings_boot.js (a later script) and started there
loadUIPrefs();
loadRetention();
loadViewPref();

function setPanelTitleText(panelId, label) {
  const panel = $(panelId);
  if (!panel) return;
  const h2 = panel.querySelector(".panel-head h2");
  if (!h2) return;
  let span = h2.querySelector(".panel-title-text");
  if (!span) {
    for (const node of [...h2.childNodes]) {
      if (node.nodeType === Node.TEXT_NODE && node.textContent.trim()) {
        span = document.createElement("span");
        span.className = "panel-title-text";
        span.textContent = node.textContent.trim();
        node.replaceWith(span);
        break;
      }
    }
  }
  if (span) span.textContent = label;
}

const DEFAULT_TAB_ORDER = ["dashboard", "network", "recon", "events", "protection", "system", "heatmaps", "report"];

function applyUIPrefs(prefs) {
  state.uiPrefs = prefs || { tab_names: {}, panel_names: {}, panel_tabs: {}, tab_order: [], hidden_tabs: {} };
  const tabNames = state.uiPrefs.tab_names || {};
  const panelNames = state.uiPrefs.panel_names || {};
  const panelTabs = state.uiPrefs.panel_tabs || {};
  const savedOrder = Array.isArray(state.uiPrefs.tab_order) ? state.uiPrefs.tab_order : [];
  const order = [
    ...savedOrder.filter((t) => DEFAULT_TAB_ORDER.includes(t)),
    ...DEFAULT_TAB_ORDER.filter((t) => !savedOrder.includes(t)),
  ];

  const nav = $("view-switch");
  if (nav) {
    for (const tabId of [...order, "settings"]) {
      const btn = $(`view-${tabId}`);
      if (btn) nav.append(btn);
    }
  }

  for (const [tabId, defLabel] of Object.entries(DEFAULT_PANEL_VIEW_LABELS)) {
    const lbl = tabNames[tabId] || defLabel;
    PANEL_VIEW_LABELS[tabId] = lbl;
    const btn = $(`view-${tabId}`);
    if (btn) btn.textContent = lbl;
  }

  for (const [panelId, defLabel] of Object.entries(DEFAULT_VISIBILITY_LABELS)) {
    const lbl = panelNames[panelId] || defLabel;
    VISIBILITY_LABELS[panelId] = lbl;
    setPanelTitleText(panelId, lbl);
  }
  for (const [panelId, defLabel] of Object.entries(DEFAULT_REPORT_PANEL_LABELS)) {
    setPanelTitleText(panelId, panelNames[panelId] || defLabel);
  }

  for (const tabId of Object.keys(DEFAULT_PANEL_VIEWS)) {
    PANEL_VIEWS[tabId] = [];
  }
  for (const [defTab, ids] of Object.entries(DEFAULT_PANEL_VIEWS)) {
    for (const id of ids) {
      const target = panelTabs[id] && PANEL_VIEWS[panelTabs[id]] ? panelTabs[id] : defTab;
      PANEL_VIEWS[target].push(id);
    }
  }

  renderTableVisibilityMenu();
  applyPanelDisplay();
}

async function loadUIPrefs() {
  try {
    const d = await getJSON("/api/ui-prefs");
    state.customDefault = d.has_custom_default ? d.custom_default : null;
    applyUIPrefs(d.prefs);
  } catch (e) { console.warn("ui-prefs", e); }
}

