async function loadTraffic() {
  try {
    const t = await getJSON("/api/traffic");
    const hist = t.history || [];
    state.trafficHistory = hist;
    // loopback counters are platform-dependent (Windows reports none), so the
    // Local box is only tickable while the chart window holds some
    $("traffic-series-local").disabled = !hist.some(hasLocalTraffic);
    if (hist.length) {
      const latest = hist[hist.length - 1];
      $("card-rx").textContent = fmtRate(latest.in);
      $("card-tx").textContent = fmtRate(latest.out);
    }
    if (state.trafficTotals === null) {
      state.trafficTotals = t.totals || null;
      renderTrafficTotals();
    }
    drawChart(hist, chartHover);
    state.trafficSnapshot = t;
    renderTopApps();
  } catch (e) {
    console.warn("traffic", e);
    if (state.trafficTotals === null) {
      $("traffic-totals-body").innerHTML =
        `<tr><td colspan="4" class="dim">could not load transfer totals: ${esc(e.message)}</td></tr>`;
    }
  }
}

function renderTrafficTotals() {
  const range = $("traffic-range").value;
  const names = {
    hour: "Last hour", six_hours: "Last 6 hours", day: "Last 24 hours",
    since_boot: "Since boot",
    session: "Since this session", retained: "All recorded",
  };
  const total = state.trafficTotals && state.trafficTotals[range];
  const available = total && total.available === true;
  const coverage = available
    ? range === "since_boot" ? "Interface counters; may reset on adapter restart"
      : `Since ${fmtTime(total.since)}`
    : `No baseline available for ${names[range]}`;
  $("traffic-totals-body").innerHTML =
    `<tr><td>${names[range]}</td><td>${available ? fmtBytes(total.rx) : "—"}</td>` +
    `<td>${available ? fmtBytes(total.tx) : "—"}</td><td class="dim">${esc(coverage)}</td></tr>`;
}

$("traffic-range").addEventListener("change", async () => {
  try {
    const totals = await getJSON("/api/traffic");
    state.trafficTotals = totals.totals || null;
    renderTrafficTotals();
  } catch (error) {
    console.warn("traffic totals", error);
    $("traffic-totals-body").innerHTML =
      `<tr><td colspan="4" class="dim">could not load transfer totals: ${esc(error.message)}</td></tr>`;
  }
});

function scopedTrafficMap(allMap, byScope, scope, isRate) {
  if (!scope) return allMap || {};
  const src = byScope || {};
  if (scope !== "internal") return src[scope] || {};
  const merged = {};
  for (const part of [src.lan || {}, src.loopback || {}]) {
    for (const [app, val] of Object.entries(part)) {
      if (isRate) {
        const cur = merged[app] || { in: 0, out: 0 };
        merged[app] = { in: cur.in + (val.in || 0), out: cur.out + (val.out || 0) };
      } else {
        merged[app] = (merged[app] || 0) + val;
      }
    }
  }
  return merged;
}

function renderTopApps() {
  const t = state.trafficSnapshot || {};
  const scope = $("scope-top-apps")?.value || "";
  const rates = scopedTrafficMap(t.app_rates, t.app_rates_by_scope, scope, true);
  const appConnections = scopedTrafficMap(t.app_connections, t.app_connections_by_scope, scope, false);
  const rows = Object.entries(rates)
    .map(([app, r]) => [app, (r.in || 0) + (r.out || 0), r])
    .filter((r) => r[1] > 0)
    .sort((a, b) => b[1] - a[1]).slice(0, 10);
  if (!rows.length && Object.keys(appConnections).length) {
    const connectionRows = Object.entries(appConnections)
      .sort((a, b) => b[1] - a[1]).slice(0, 10);
    const note = scope
      ? `no active ${scope} byte throughput right now; showing apps by active connections`
      : state.platform === "windows"
        ? "per-process byte counters are unavailable on Windows; showing apps by active connections"
        : "no active byte throughput right now; showing apps by active connections";
    $("top-apps").innerHTML =
      `<div class="empty">${note}</div>` +
      connectionRows.map(([app, count]) => `
        <div class="row">
          <div class="name"><span>${esc(app)}</span>
            <span>${count} active connection${count === 1 ? "" : "s"}</span></div>
          <div class="bar"><i class="in" style="width:0%"></i></div>
        </div>`).join("");
    return;
  }
  const max = Math.max(...rows.map((r) => r[1]), 1);
  const el = $("top-apps");
  if (!rows.length) {
    el.innerHTML = scope
      ? `<div class="empty">no ${esc(scope)} per-process traffic right now</div>`
      : state.platform === "windows"
        ? '<div class="empty">no per-process traffic data on Windows</div>'
        : '<div class="empty">no active per-process traffic right now</div>';
    return;
  }
  el.innerHTML = rows.map(([app, total, r]) => `
    <div class="row">
      <div class="name"><span>${esc(app)}</span>
        <span>↓${fmtRate(r.in || 0)} ↑${fmtRate(r.out || 0)}</span></div>
      <div class="bar">
        <i class="in" style="width:${((r.in || 0) / max) * 100}%"></i>
        <i class="out" style="width:${((r.out || 0) / max) * 100}%"></i>
      </div>
    </div>`).join("");
}
$("scope-top-apps")?.addEventListener("change", renderTopApps);
$("scope-conn-summary")?.addEventListener("change", renderConnectionSummary);

async function loadSummary() {
  try {
    const s = await getJSON(`/api/summary?minutes=${state.histMinutes}`);
    let n = 0;
    for (const kinds of Object.values(s.counts)) for (const v of Object.values(kinds)) n += v;
    $("card-events").textContent = n;
    $("card-events-label").textContent =
      `Events (last ${RANGE_LABELS[state.histMinutes] || state.histMinutes + " min"})`;
    const top = s.top_apps.slice(0, 3).map(([a]) => a).join(", ");
    $("card-events-sub").textContent = top ? `top: ${top}` : "privacy + files + network";
  } catch (e) { console.warn("summary", e); }
}

// live events keep the summary card counting between the periodic refreshes
function bumpEventCard() {
  const card = $("card-events");
  const n = Number(card.textContent);
  if (Number.isFinite(n)) card.textContent = n + 1;
}

/* -------------------------------------------------------------- chart -- */
const CHART_HEIGHT = 130;
const chartPad = { l: 60, r: 12, t: 10, b: 20 };

/* The chart's series, each behind one head checkbox whose swatch is its
   legend entry. The y-scale, the lines and the hover chip all follow the
   ticked set; "local" is loopback (dashed, no fill). */
const CHART_SERIES = [
  { box: "traffic-series-down", readout: "↓", css: "--accent", keys: ["in"], filled: true },
  { box: "traffic-series-up", readout: "↑", css: "--green", keys: ["out"], filled: true },
  { box: "traffic-series-local", readout: "local", css: "--dim", keys: ["local_in", "local_out"] },
];

const hasLocalTraffic = (point) => (point.local_in || 0) > 0 || (point.local_out || 0) > 0;

/* The ticked set survives refreshes and app restarts: the launcher's WebView
   keeps localStorage (the same store the view switch reads back). */
const SERIES_STORE_KEY = "wtower.traffic-series";

function saveChartSeries() {
  try {
    localStorage.setItem(SERIES_STORE_KEY, JSON.stringify(
      Object.fromEntries(CHART_SERIES.map((s) => [s.box, $(s.box).checked]))));
  } catch { /* private mode */ }
}

function loadChartSeries() {
  try {
    const saved = JSON.parse(localStorage.getItem(SERIES_STORE_KEY) || "{}");
    for (const s of CHART_SERIES) {
      if (typeof saved[s.box] === "boolean") $(s.box).checked = saved[s.box];
    }
  } catch { /* missing or corrupt: keep the defaults */ }
}
loadChartSeries();

function chartSeriesShown(series) {
  const box = $(series.box);
  return box.checked && !box.disabled;
}

// a series reads as one number in the hover chip: its sample keys summed
function chartSeriesValue(point, series) {
  return series.keys.reduce((sum, key) => sum + (point[key] || 0), 0);
}

function withAlpha(color, alpha) {
  if (/^#[0-9a-f]{6}$/i.test(color)) {
    const r = parseInt(color.slice(1, 3), 16);
    const g = parseInt(color.slice(3, 5), 16);
    const b = parseInt(color.slice(5, 7), 16);
    return `rgba(${r},${g},${b},${alpha})`;
  }
  return color; // unexpected format: use solid
}

function fmtClock(ts) {
  return new Date(ts * 1000).toLocaleTimeString(undefined,
    { hour: "2-digit", minute: "2-digit", hour12: false });
}

function chartGeometry(hist) {
  const cv = $("chart");
  const w = cv.clientWidth, h = CHART_HEIGHT;
  // the y-scale follows the ticked series only: hiding Local (loopback can
  // dwarf internet traffic) lets download/upload use the full height
  const keys = [];
  for (const series of CHART_SERIES) {
    if (chartSeriesShown(series)) keys.push(...series.keys);
  }
  const max = Math.max(...hist.map((p) =>
    Math.max(...keys.map((key) => p[key] || 0))), 1);
  const X = (i) => chartPad.l + (i / Math.max(1, hist.length - 1)) * (w - chartPad.l - chartPad.r);
  const Y = (v) => h - chartPad.b - (v / max) * (h - chartPad.t - chartPad.b);
  return { cv, w, h, max, X, Y };
}

function drawChart(hist, hoverIndex = -1) {
  hist = hist || [];
  const { cv, w, h, max, X, Y } = chartGeometry(hist);
  const dpr = window.devicePixelRatio || 1;
  cv.width = w * dpr; cv.height = h * dpr;
  const g = cv.getContext("2d");
  g.scale(dpr, dpr);
  g.clearRect(0, 0, w, h);
  if (hist.length < 2) return;
  const styles = getComputedStyle(document.documentElement);
  // horizontal grid + rate labels
  g.strokeStyle = styles.getPropertyValue("--line").trim();
  g.fillStyle = styles.getPropertyValue("--dim").trim();
  g.font = "10px sans-serif"; g.textAlign = "right";
  for (let i = 0; i <= 3; i++) {
    const v = (max / 3) * i, y = Y(v);
    g.beginPath(); g.moveTo(chartPad.l, y); g.lineTo(w - chartPad.r, y); g.stroke();
    g.fillText(fmtRate(v), chartPad.l - 6, y + 3);
  }
  // time ticks on the x axis (clamped so edge labels stay inside the plot)
  g.textAlign = "center";
  const ticks = Math.min(4, hist.length - 1);
  for (let i = 0; i <= ticks; i++) {
    const idx = Math.round((i / ticks) * (hist.length - 1));
    const lx = Math.min(Math.max(X(idx), chartPad.l + 18), w - chartPad.r - 18);
    g.fillText(fmtClock(hist[idx].ts), lx, h - 6);
  }
  const shown = CHART_SERIES.filter(chartSeriesShown);
  if (!shown.length) {
    g.fillStyle = styles.getPropertyValue("--dim").trim();
    g.font = "12px sans-serif"; g.textAlign = "center";
    g.fillText("no series ticked — tick Download, Upload or Local above", w / 2, h / 2);
    return;
  }
  // one polyline per sample key: internet series get a soft area fill + line,
  // loopback dashed thin lines
  const trace = (key) => {
    g.beginPath();
    hist.forEach((p, i) => i ? g.lineTo(X(i), Y(p[key] || 0))
                            : g.moveTo(X(0), Y(p[key] || 0)));
  };
  for (const series of shown) {
    const color = styles.getPropertyValue(series.css).trim();
    g.save();
    g.lineJoin = "round"; g.lineCap = "round";
    g.setLineDash(series.filled ? [] : [4, 4]);
    for (const key of series.keys) {
      if (series.filled) {
        const baseline = h - chartPad.b;
        const grad = g.createLinearGradient(0, chartPad.t, 0, baseline);
        grad.addColorStop(0, withAlpha(color, 0.22));
        grad.addColorStop(1, withAlpha(color, 0));
        trace(key);
        g.lineTo(X(hist.length - 1), baseline);
        g.lineTo(X(0), baseline);
        g.closePath();
        g.fillStyle = grad;
        g.fill();
      }
      trace(key);
      g.strokeStyle = color; g.lineWidth = series.filled ? 1.6 : 1;
      g.stroke();
    }
    g.restore();
  }
  // hover crosshair + sample points
  if (hoverIndex >= 0 && hoverIndex < hist.length) {
    g.strokeStyle = styles.getPropertyValue("--dim").trim();
    g.setLineDash([3, 3]);
    g.beginPath();
    g.moveTo(X(hoverIndex), chartPad.t);
    g.lineTo(X(hoverIndex), h - chartPad.b);
    g.stroke();
    g.setLineDash([]);
    for (const series of shown) {
      g.fillStyle = styles.getPropertyValue(series.css).trim();
      for (const key of series.keys) {
        g.beginPath();
        g.arc(X(hoverIndex), Y(hist[hoverIndex][key] || 0), 3, 0, Math.PI * 2);
        g.fill();
      }
    }
  }
}

// hover tooltip: crosshair on canvas, values in a floating chip
const chartCanvas = $("chart");
const chartTooltip = document.createElement("div");
chartTooltip.className = "chart-tooltip";
chartTooltip.hidden = true;
chartCanvas.parentElement.append(chartTooltip);
let chartHover = -1;

chartCanvas.addEventListener("pointermove", (event) => {
  const hist = state.trafficHistory;
  if (hist.length < 2) return;
  const shown = CHART_SERIES.filter(chartSeriesShown);
  if (!shown.length) return; // nothing ticked: no crosshair, no chip
  const rect = chartCanvas.getBoundingClientRect();
  const usable = rect.width - chartPad.l - chartPad.r;
  if (usable <= 0) return;
  const index = Math.max(0, Math.min(hist.length - 1,
    Math.round((event.clientX - rect.left - chartPad.l) / usable * (hist.length - 1))));
  if (index === chartHover) return;
  chartHover = index;
  drawChart(hist, index);
  const point = hist[index];
  chartTooltip.innerHTML = `<b>${fmtClock(point.ts)}</b>` + shown.map((series) =>
    ` <span style="color:var(${series.css})">${series.readout} ${esc(fmtRate(chartSeriesValue(point, series)))}</span>`).join("");
  chartTooltip.hidden = false;
  const { cv, X, Y } = chartGeometry(hist);
  const half = chartTooltip.offsetWidth / 2;
  chartTooltip.style.left = `${Math.max(half + 2, Math.min(cv.clientWidth - half - 2, X(index)))}px`;
  // keep the chip inside the panel: peaks flip it below the sample point
  // (Y() is canvas-relative; the tooltip is positioned within the panel). It
  // rides the highest internet line, or the loopback ones if neither is ticked
  const internet = shown.filter((series) => series.filled);
  const pointY = cv.offsetTop + (internet.length
    ? Math.min(...internet.map((series) => Y(chartSeriesValue(point, series))))
    : Y(chartSeriesValue(point, shown[0])));
  const flip = pointY - chartTooltip.offsetHeight - 12 < 0;
  chartTooltip.style.top = `${flip ? pointY + 16 : pointY - 10}px`;
  chartTooltip.style.transform = flip ? "translate(-50%, 0)" : "translate(-50%, -100%)";
});
chartCanvas.addEventListener("pointerleave", () => {
  chartHover = -1;
  chartTooltip.hidden = true;
  drawChart(state.trafficHistory, -1);
});
// the head checkboxes pick the chart's series (session-only, like the other
// panel filters); a toggle redraws from the samples already in hand
for (const series of CHART_SERIES) {
  $(series.box).addEventListener("change", () => {
    saveChartSeries();
    drawChart(state.trafficHistory, chartHover);
  });
}

// redraw on window resize instead of waiting for the next traffic poll
let chartResizeFrame = 0;
window.addEventListener("resize", () => {
  cancelAnimationFrame(chartResizeFrame);
  chartResizeFrame = requestAnimationFrame(() => {
    drawChart(state.trafficHistory, chartHover);
    if (state.energyData && state.mainView === "system") {
      drawEnergyChart(state.energyData);
    }
  });
});

/* ---------------------------------------------------------------- SSE -- */
let sse = null;
function connectSSE() {
  if (sse) sse.close();
  sse = new EventSource("/api/stream");
  sse.onopen = () => { $("sse-state").className = "dot dot-on"; $("footer-text").textContent = "live"; };
  sse.onmessage = (m) => {
    try {
      const msg = JSON.parse(m.data);
      if (msg.type === "event" && !state.paused) {
        handleEvent(msg.data);
        bumpEventCard();
      }
    } catch (e) { /* ignore */ }
  };
  sse.onerror = () => { $("sse-state").className = "dot dot-off"; $("footer-text").textContent = "reconnecting…"; };
}
$("pause").addEventListener("change", (e) => {
  state.paused = e.target.checked;
  if (!state.paused) refreshLiveViews();
});

/* ------------------------------------------------------------- battery -- */
function levelClass(pct, lowAt) {
  // battery-style thresholds pass lowAt as "batt" (20), utilization uses 60/85
  if (lowAt === "batt") return pct > 50 ? "ok" : pct > 20 ? "warn" : "low";
  return pct < 60 ? "ok" : pct < 85 ? "warn" : "low";
}

function setGauge(id, pct) {
  const val = $(`g-${id}-v`);
  if (pct == null) {
    $(`vg-${id}`).classList.add("hidden");
    return;
  }
  $(`vg-${id}`).classList.remove("hidden");
  const fill = $(`g-${id}`);
  fill.style.height = Math.max(2, Math.min(100, pct)) + "%";
  fill.className = "vfill " + levelClass(
    pct, id === "batt" ? "batt" : "util");
  val.textContent = Math.round(pct) + "%";
}

/* fmtUptime renders seconds as "3d 4h" / "4h 12m" / "38m" for the panel. */
function fmtUptime(sec) {
  const d = Math.floor(sec / 86400), h = Math.floor((sec % 86400) / 3600),
        m = Math.floor((sec % 3600) / 60);
  return d > 0 ? `${d}d ${h}h` : h > 0 ? `${h}h ${m}m` : `${m}m`;
}

async function loadBattery() {
  try {
    const b = await getJSON("/api/battery");
    const panel = $("battery-panel");
    if (!b.available) { panel.style.display = "none"; return; }
    panel.style.display = "";
    setGauge("batt", b.percent);
    setGauge("cpu", b.cpu_percent);
    setGauge("mem", b.mem_percent);
    setGauge("disk", b.disk_percent);
    const vgBatt = $("vg-batt");
    vgBatt.title = b.percent != null
      ? `battery ${b.percent}% · ${b.state || "?"}` +
        (b.time_remaining ? ` · ${b.time_remaining}` : "")
      : "no battery on this machine";
    $("g-disk").title = b.disk_used
      ? `${b.disk_used} of ${b.disk_total} used` : "";
    $("g-mem").title = b.mem_used ? `${b.mem_used} of ${b.mem_total} in use` : "";
    const battLine = b.percent != null
      ? `${b.percent}% ${b.state || "?"}` +
        (b.time_remaining ? ` · ${b.time_remaining}` : "") +
        (b.low_power_mode ? " · low power" : "")
      : "none";
    $("vd-batt").textContent = battLine;
    $("vd-ram").textContent = b.mem_used ? `${b.mem_used} / ${b.mem_total}` : "–";
    $("vd-disk").textContent = b.disk_used ? `${b.disk_used} / ${b.disk_total}` : "–";
    const load = b.load_avg || [];
    $("vd-load").textContent = load.length === 3
      ? load.map((v) => v.toFixed(2)).join(" · ") : "–";
    $("vd-sys").textContent = b.uptime_sec != null || b.procs != null
      ? [b.uptime_sec != null ? `up ${fmtUptime(b.uptime_sec)}` : null,
         b.procs != null ? `${b.procs} procs` : null,
         b.cores != null ? `${b.cores} cores` : null]
        .filter(Boolean).join(" · ") : "–";
    renderThermal(b.thermal);
    // mounted volumes (external drives, USB, other partitions)
    const vols = b.volumes || [];
    $("volumes-list").innerHTML = vols.map((v) => {
      const lvl = v.percent < 60 ? "ok" : v.percent < 85 ? "warn" : "low";
      return `<div class="vol-row" title="${esc(v.path)}">
        <div class="vol-top"><span class="vol-name">${esc(v.name)}` +
        `${v.boot ? ' <span class="vol-boot">boot</span>' : ""}</span>` +
        `<span class="vol-pct">${v.percent}%</span></div>
        <div class="vol-bar"><div class="vol-fill ${lvl}" style="width:${v.percent}%"></div></div>
        <div class="vol-sub dim">${esc(v.used)} / ${esc(v.total)}</div>
      </div>`;
    }).join("") || '<div class="dim" style="font-size:11px">no volumes</div>';
    $("battery-assertions").innerHTML = (b.assertions || []).map((a) =>
      `<span class="chip chip-mini" title="${esc(a.detail || "")}">` +
      `<b>${esc(a.app)}</b> ${esc(a.type)}</span>`).join("") ||
      '<span class="dim" style="font-size:11px">no sleep-prevention assertions active</span>';
    state.powerApps = b.top_apps || [];
    renderPowerTable();
  } catch (e) { console.warn("battery", e); }
}

/* Power table re-filters from the cached rows on keystroke. */
function renderPowerTable() {
  const q = ($("filter-power")?.value || "").trim().toLowerCase();
  const rows = (state.powerApps || []).filter((a) =>
    !q || String(a.app || "").toLowerCase().includes(q));
  const tb = $("tbl-power").tBodies[0];
  tb.innerHTML = rows.map((a) =>
    `<tr><td>${esc(a.app)}</td><td class="num">${a.cpu}</td>` +
    `<td class="num mono dim">${esc(a.runtime || "-")}</td></tr>`).join("") ||
    (q ? '<tr><td colspan="3" class="dim">no apps match this filter</td></tr>'
       : '<tr><td colspan="3" class="dim">no significant power consumers right now</td></tr>');
}

/* Thermal readout: a "temp" detail row plus a banner when the machine
   needs to cool down (hot status from the collector: high temperature,
   recorded thermal warning, or active CPU throttling). */
function renderThermal(thermal) {
  const parts = [];
  if (thermal && thermal.battery_temp_c != null) {
    parts.push(`battery ${thermal.battery_temp_c}°C`);
  }
  if (thermal && thermal.cpu_temp_c != null) {
    parts.push(`${thermal.zone || "cpu"} ${thermal.cpu_temp_c}°C`);
  }
  if (thermal && thermal.throttle_percent != null &&
      thermal.throttle_percent < 100) {
    parts.push(`CPU throttled to ${thermal.throttle_percent}%`);
  }
  // battery-less desktops have no °C sensors on macOS, but the OS-level
  // thermal state is always there and is the cooling-down signal
  if (thermal && thermal.thermal_state_name) {
    parts.push(`machine ${thermal.thermal_state_name}`);
  }
  if (thermal && thermal.zones && thermal.zones.length > 1) {
    $("vd-temp").title = thermal.zones
      .map((z) => `${z.zone}: ${z.temp_c}°C`).join("\n");
  }
  $("vd-temp").textContent = parts.join(" · ") || "n/a";

  const alert = $("thermal-alert");
  const status = thermal && thermal.status;
  if (status === "hot") {
    alert.hidden = false;
    alert.className = "thermal-alert thermal-hot";
    alert.textContent = "🔥 Machine needs to cool down — " +
      (parts.join(", ") || "throttling active") +
      ". Close heavy apps, improve airflow, or let it idle.";
  } else if (status === "warm") {
    alert.hidden = false;
    alert.className = "thermal-alert thermal-warm";
    alert.textContent = "🌡 Temperatures elevated — " +
      (parts.join(", ") || "watching");
  } else {
    alert.hidden = true;
    alert.textContent = "";
  }
}

// gauge style selector (persisted per browser)
const gaugeStyleSel = $("gauge-style");
function applyGaugeStyle(s) {
  $("vgauges").className = "vgauges " + s;
}
// Gauge style persists in the app's config.json (inside the deck data
// folder) via /api/gauge-style — localStorage does not survive the launcher
// reopening app windows.
getJSON("/api/gauge-style").then(function (s) {
  if (s && s.style) {
    gaugeStyleSel.value = s.style;
    applyGaugeStyle(s.style);
  }
}).catch(function () {});
gaugeStyleSel.addEventListener("change", () => {
  applyGaugeStyle(gaugeStyleSel.value);
  fetch("/api/gauge-style", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ style: gaugeStyleSel.value }),
  }).catch(function () {});
});

/* ---------------------------------------------------------------- init -- */
async function loadPanel(t) {
  const since = Date.now() / 1000 - panelMinutes(t) * 60;
  try {
    const data = await getJSON(
      `/api/events?category=${t}&limit=${MAX_ROWS}&since=${since.toFixed(3)}`);
    $(`tbl-${t}`).tBodies[0].innerHTML = "";
    for (const ev of data.events.slice().reverse()) handleEvent(ev);
  } catch (e) { console.warn(t, e); }
  refreshFilterOptions();
}

async function loadHistory() {
  for (const cat of FILTER_TABLES) await loadPanel(cat);
}

$("hist-range").addEventListener("change", (e) => {
  state.histMinutes = parseInt(e.target.value, 10) || 60;
  // global range: applies to every panel and syncs their dropdowns
  for (const t of FILTER_TABLES) {
    state.panelMinutes[t] = state.histMinutes;
    const sel = $(`hist-${t}`);
    if (sel) sel.value = String(state.histMinutes);
  }
  loadHistory();
  loadSummary();
});

$("purge-btn").addEventListener("click", async () => {
  const choice = $("purge-range").value;
  const labels = { 1: "1 hour", 6: "6 hours", 24: "24 hours", 168: "7 days",
                   all: "EVERYTHING" };
  const label = labels[choice] || choice;
  if (!confirm(`Permanently delete ${choice === "all"
      ? "ALL stored events" : `events older than ${label}`}?`)) return;
  const body = choice === "all" ? { all: true } : { hours: parseInt(choice, 10) };
  try {
    const r = await fetch("/api/data/delete", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    const d = await r.json();
    const msg = $("purge-msg");
    msg.textContent = d.ok ? `deleted ${d.deleted} events` : `error: ${d.error}`;
    msg.style.color = d.ok ? "var(--green)" : "var(--red)";
    setTimeout(() => { msg.textContent = ""; }, 6000);
    loadHistory();
    loadSummary();
  } catch (e) {
    $("purge-msg").textContent = `error: ${e}`;
  }
});

/* ------------------------------------------------------------- blocking -- */

/* "Expires" cell for the firewall/DNS rule tables: an em-dash for permanent
   rules, a ticking countdown for temporary ones (tickExpiryCells rewrites
