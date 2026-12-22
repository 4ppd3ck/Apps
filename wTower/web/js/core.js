/* wTower dashboard */
"use strict";

const $ = (id) => document.getElementById(id);
/* sort registries shared by every sortable table (declared first: the
   clickSort registrations below run during script evaluation) */
const DEST_COLS = ["name", "ip", "apps", "ips", "connections", "open",
  "seconds", "bytes_in", "bytes_out", "last_seen"];
const NUMERIC_SORT_COLS = new Set(["ips", "connections", "open", "seconds",
  "bytes_in", "bytes_out", "last_seen", "pid", "established", "ok", "closed",
  "internal", "external", "count", "ts", "started", "duration_secs",
  "vstarted", "vended", "span", "active", "sessions", "bytes_total",
  "share", "drain_pct", "cpu", "expires"]);
/* sub-table (detail) column lists: declared with the other sort registries
   because the clickSubSort registrations below run during script evaluation */
const IP_SUB_COLS = [["geo", "Geo"], ["ip", "IP"], ["apps", "Apps"],
  ["connections", "Connections"], ["open", "Active"],
  ["seconds", "Time connected"], ["bytes_in", "↓ In"], ["bytes_out", "↑ Out"],
  ["last_seen", "Last seen"]];
const SITE_SUB_COLS = [["name", "Site"], ["ips", "IPs"],
  ["connections", "Connections"], ["open", "Active"],
  ["seconds", "Time connected"], ["bytes_in", "↓ In"], ["bytes_out", "↑ Out"],
  ["last_seen", "Last seen"]];
const HISTORY_SUB_COLS = [["started", "First observed"], ["status", "Status"],
  ["protocol", "Protocol"], ["state", "State"], ["local", "Local endpoint"],
  ["remote", "Remote endpoint"], ["geo", "Geo"], ["duration_secs", "Duration"],
  ["scope", "Scope"], ["last_seen", "Last seen"]];
const LIVE_SUB_COLS = [["app", "App"], ["pid", "PID"], ["user", "User"],
  ["proto", "Protocol"], ["remote", "Remote"], ["service", "Service / Host"],
  ["local", "Local"], ["geo", "Geo"], ["duration", "Duration"],
  ["bytes_in", "↓ In"], ["bytes_out", "↑ Out"], ["state", "State"], ["", "Block"]];

const state = {
  paused: false,
  lastPrivacy: null,   // {ts, text} for the camera/mic card
  histMinutes: 60,     // default/global history window
  panelMinutes: {},    // per event panel override
  scopeConns: "",
  scopeNetwork: "",
  protocolConns: "",
  statusConns: "",
  liveConnections: [],
  liveGroupBy: "app",  // "app": one expandable row per process, "flat": one row per connection
  expandedLiveGroups: new Set(),
  visibleLiveGroupKeys: [],
  destinations: { countries: [], sites: [], apps: [] },
  destinationsRequest: 0,
  ownCountry: "",
  sitesGroupBy: "site",
  expandedDestGroups: new Set(),
  visibleSiteGroupKeys: [],
  countriesMode: "country",
  expandedCountryGroups: new Set(),
  visibleCountryGroupKeys: [],
  sortGeo: { col: "bytes_in", dir: -1 },
  sortGeoSub: { col: "bytes_in", dir: -1 },    // IP rows inside a country group
  sortSites: { col: "bytes_in", dir: -1 },
  sortSitesSub: { col: "bytes_in", dir: -1 },  // detail rows inside a site/app group
  sortLive: { col: null, dir: 1 },
  sortLiveSub: { col: null, dir: 1 },          // connections inside a live app group
  sortBlocks: { col: "ts", dir: -1 },
  sortDnsRules: { col: "ts", dir: -1 },
  blocksRules: [],           // last /api/blocks rules (re-filtered on keystroke)
  dnsRules: [], dnsLists: [], // last /api/dns payload rows (same)
  powerApps: [],             // last battery top_apps rows
  sortVisits: { col: "vstarted", dir: -1 },
  sortEnergy: { col: "share", dir: -1 },
  energyData: null,
  sortConnSummary: { col: null, dir: 1 },
  sortHistory: { col: "last", dir: -1 },
  sortHistorySub: { col: "last_seen", dir: -1 }, // observations inside a process group
  tableVisibility: {},
  dashboardLayout: null,
  layoutEditing: false,      // dashboard "Edit layout" toggle (session-only)
  reportEditing: false,      // report "Edit layout" toggle (session-only)
  mainView: "dashboard",     // header switcher tab: dashboard|tables|system|report
  trafficTotals: null,
  trafficHistory: [],  // last chart sample set (redrawn on resize/hover)
  connectionHistory: [],
  connectionHistoryRequest: 0,
  expandedConnectionGroups: new Set(),
  filters: {},         // per event table: {app, kind, user}
  report: null,              // last /api/report payload
  reportRequest: 0,
  reportDays: 1,             // 1 | 7 | 30
  reportHours: 0,            // 1 | 3 | 6 | 12 (hour presets; 0 = day mode)
  reportFrom: "",            // custom range start ("2026-11-06T14:00")
  reportTo: "",              // custom range end
  reportDaySel: "",          // day bar clicked in the usage chart
  reportSections: {},        // which report sections show (server-persisted)
  reportSectionsBuilt: false,
  reportFilters: { screen: "", sites: "", daily: "", byapp: "", protos: "" },
  reportSort: {
    screen: { col: "seconds", dir: -1 },
    sites: { col: "seconds", dir: -1 },
    daily: { col: "day", dir: 1 },
    byapp: { col: "bytes_total", dir: -1 },
    protos: { col: "bytes_total", dir: -1 },
  },
  siteDonutMode: "data",     // site donut colours: "time" | "data"
  reportExpanded: {},        // per report table: show all rows (vs top cap)
  reportTableHidden: { daily: true }, // start Data usage per day collapsed to graph-only
};

const RANGE_OPTS = [[5, "5 min"], [15, "15 min"], [30, "30 min"],
                    [60, "1 hr"], [720, "12 hrs"], [1440, "24 hrs"]];
const RANGE_LABELS = Object.fromEntries(RANGE_OPTS);

// app / kind / user dropdowns for the event tables (columns are consistent:
// 0 time, 1 kind, 2 app, 3 user)
const FILTER_DEFS = [
  { key: "app", col: 2, label: "All apps" },
  { key: "kind", col: 1, label: "All kinds" },
  { key: "user", col: 3, label: "All users" },
];
const FILTER_TABLES = ["privacy", "file", "network", "system"];

// Detail-only text filters: tables with a `detail-<t>` input, mapped to the
// index of their Detail column (file: time,kind,app,user,path,detail;
// network: time,kind,app,user,protocol,remote,scope,detail).
const DETAIL_FILTER_COLS = { file: 5, network: 7 };

/* ---- multi-select checkbox filters ---------------------------------------
   Categorical filters whose option lists grow with the data (apps, states,
   countries, cities) use a checkbox popover instead of a <select>: several
   values can be picked at once, and an empty checked set means "no filter",
   the role the old empty <option> played. The summary button mirrors the
   pick: "All apps", the single chosen value, or "N selected". */
const multiFilters = {};   // id → instance; refresh and clear functions use these

document.addEventListener("click", (event) => {
  for (const open of document.querySelectorAll("details.filter-multi[open]")) {
    if (!open.contains(event.target)) open.open = false;
  }
});
document.addEventListener("keydown", (event) => {
  if (event.key !== "Escape") return;
  for (const open of document.querySelectorAll("details.filter-multi[open]")) {
    open.open = false;
  }
});

/* The option popovers would be clipped by their panel's overflow:hidden
   (the report Sections menu had the same problem), so while one is open it
   is re-anchored in viewport coordinates: pinned under its button, flipped
   above when the viewport bottom is too close, clamped to both side edges.
   toggle does not bubble, hence capture; the rAF runs after the instance's
   own toggle handler has rendered the option list, so the measured height
   is the populated one. */
function placeFilterMultiPopover(root) {
  const options = root.querySelector(".filter-multi-options");
  if (!options) return;
  const rect = root.querySelector("summary").getBoundingClientRect();
  options.style.position = "fixed";
  let top = rect.bottom + 5;
  if (top + options.offsetHeight > window.innerHeight - 8 &&
      rect.top - options.offsetHeight - 5 >= 0) {
    top = rect.top - options.offsetHeight - 5;
  }
  options.style.top = `${Math.max(8, top)}px`;
  options.style.left =
    `${Math.min(Math.max(8, rect.left), window.innerWidth - options.offsetWidth - 8)}px`;
}

document.addEventListener("toggle", (event) => {
  const details = event.target;
  if (!(details instanceof HTMLDetailsElement) ||
      !details.matches("details.filter-multi")) return;
  if (details.open) {
    requestAnimationFrame(() => placeFilterMultiPopover(details));
  } else {
    const options = details.querySelector(".filter-multi-options");
    if (options) {
      options.style.position = "";
      options.style.top = "";
      options.style.left = "";
    }
  }
}, true);

/* an open popover follows its button when the page scrolls or resizes */
function repositionOpenFilterPopovers() {
  for (const open of document.querySelectorAll("details.filter-multi[open]")) {
    placeFilterMultiPopover(open);
  }
}
addEventListener("scroll", repositionOpenFilterPopovers, true);
addEventListener("resize", repositionOpenFilterPopovers);

/* Builds one checkbox filter. When an element with `id` exists it is replaced
   in place (static filter bars in index.html); without one the caller appends
   the returned root manually (event-table bars are built entirely in JS). */
function createMultiFilter(id, { allLabel, onChange, live }) {
  const root = document.createElement("details");
  root.className = "filter-multi";
  root.dataset.multiId = id;
  root.innerHTML =
    `<summary class="filter" title="filter by ` +
    `${esc(allLabel.replace(/^All /, "").toLowerCase())} — several allowed">` +
      `<span class="filter-multi-label">${esc(allLabel)}</span>` +
      `<span class="filter-multi-caret">▾</span></summary>` +
    `<div class="filter-multi-options">` +
      `<label class="filter-multi-all" title="select every value">` +
        `<input type="checkbox"><span>All</span></label>` +
      `<input class="filter filter-multi-search" placeholder="search&hellip;">` +
      `<div class="filter-multi-list"></div>` +
    `</div>`;
  const mount = document.getElementById(id);
  if (mount) mount.replaceWith(root);

  const allBox = root.querySelector(".filter-multi-all input");
  const search = root.querySelector(".filter-multi-search");
  const list = root.querySelector(".filter-multi-list");
  const label = root.querySelector(".filter-multi-label");
  const checked = new Set();
  let options = [];    // [{value, label}]
  let deferred = null; // options that arrived while the popover was open

  const labelOf = (value) =>
    (options.find((o) => o.value === value) || { label: value }).label;

  function syncHeader() {
    search.style.display = options.length > 8 ? "" : "none";
    allBox.checked = checked.size === 0;
    allBox.indeterminate = checked.size > 0 && checked.size < options.length;
    label.textContent = checked.size === 0 ? allLabel
      : checked.size === 1 ? labelOf([...checked][0])
      : `${checked.size} selected`;
  }

  function renderList(filterText = "") {
    const q = filterText.trim().toLowerCase();
    const shown = q
      ? options.filter((o) => o.label.toLowerCase().includes(q) ||
          o.value.toLowerCase().includes(q))
      : options;
    list.innerHTML = shown.map((o) =>
      `<label class="filter-multi-item${o.stale ? " filter-multi-stale" : ""}" ` +
      `title="${esc(o.label)}${o.stale ? " — no longer in the live connections" : ""}">` +
        `<input type="checkbox" value="${esc(o.value)}"` +
        `${checked.has(o.value) ? " checked" : ""}>` +
        `<span>${esc(o.label)}</span>` +
        `${o.stale ? '<span class="filter-multi-gone">0 live</span>' : ""}</label>`).join("") ||
      '<div class="dim filter-multi-empty">no matches</div>';
    syncHeader();
  }

  // All: from an empty set it selects every value (so a few can be unchecked);
  // otherwise it falls back to "no filter".
  allBox.addEventListener("change", () => {
    if (checked.size === 0) {
      for (const o of options) checked.add(o.value);
    } else {
      checked.clear();
    }
    renderList(search.value);
    if (onChange) onChange();
  });
  list.addEventListener("change", (event) => {
    const box = event.target;
    if (box.tagName !== "INPUT") return;
    if (box.checked) checked.add(box.value); else checked.delete(box.value);
    syncHeader();
    if (onChange) onChange();
  });
  search.addEventListener("input", () => renderList(search.value));
  // reopening replays the search and bakes in options that arrived meanwhile
  root.addEventListener("toggle", () => {
    if (!root.open) return;
    if (deferred) { options = deferred; deferred = null; }
    search.value = "";
    renderList("");
  });

  return {
    root, checked,
    /* merge the new values with still-checked ones that have left the data, so
       a stale pick stays visible and can be unchecked; while the popover is
       open the rebuild waits for the next open (keeps scroll/search stable).
       With `live`, stale picks are marked "0 live" (a checked country whose
       connections all dropped must not read as current data); datasets that
       span the past (history, destinations) omit the flag — an option absent
       from the current window still exists in the past. */
    setOptions(next) {
      const merged = [...next];
      const present = new Set(merged.map((o) => o.value));
      for (const value of checked) {
        if (!present.has(value)) merged.push({ value, label: value, stale: live });
      }
      if (root.open) { deferred = merged; return; }
      options = merged;
      renderList(search.value);
    },
    clear() { checked.clear(); syncHeader(); },
  };
}

/* country checkbox lists shared by the live-connections and destination
   views: "CC — Name" labels, optional "No geo / pending" sentinel last */
function countryOptionList(countries, sentinel) {
  const opts = [...countries.entries()]
    .sort(([aCc, aName], [bCc, bName]) => (aName || aCc).localeCompare(bName || bCc))
    .map(([cc, name]) => ({ value: cc, label: cc + (name ? ` — ${name}` : "") }));
  if (sentinel) opts.push({ value: sentinel, label: "No geo / pending" });
  return opts;
}

function panelMinutes(t) {
  return state.panelMinutes[t] || state.histMinutes;
}

function initFilterSelects() {
  for (const t of FILTER_TABLES) {
    state.filters[t] = { app: new Set(), kind: new Set(), user: new Set() };
    const holder = $("fc-" + t);
    if (!holder) continue;
    const hist = document.createElement("select");
    hist.className = "filter";
    hist.id = `hist-${t}`;
    hist.title = "history range for this panel";
    hist.innerHTML = RANGE_OPTS.map(([v, l]) =>
      `<option value="${v}"${v === panelMinutes(t) ? " selected" : ""}>${l}</option>`).join("");
    hist.addEventListener("change", () => {
      state.panelMinutes[t] = parseInt(hist.value, 10) || 60;
      loadPanel(t);
    });
    holder.prepend(hist);
    for (const def of FILTER_DEFS.slice().reverse()) {
      const multi = createMultiFilter(`f-${t}-${def.key}`, {
        allLabel: def.label,
        onChange: () => {
          for (const tr of $(`tbl-${t}`).tBodies[0].rows) applyFilter(`tbl-${t}`, tr);
        },
      });
      // the filter state IS the instance's checked set (one shared Set)
      state.filters[t][def.key] = multi.checked;
      multiFilters[`f-${t}-${def.key}`] = multi;
      holder.prepend(multi.root);
    }
    addClearFiltersButton(holder, () => clearEventTableFilters(t));
  }
}

function addClearFiltersButton(holder, onClear) {
  const button = document.createElement("button");
  button.type = "button";
  button.className = "purge-btn clear-filters-btn";
  button.textContent = "Clear";
  button.title = "clear filters without changing the selected time range";
  button.addEventListener("click", onClear);
  holder.append(button);
}

function clearEventTableFilters(table) {
  for (const definition of FILTER_DEFS) {
    const multi = multiFilters[`f-${table}-${definition.key}`];
    if (multi) multi.clear();
  }
  const query = $(`filter-${table}`);
  if (query) query.value = "";
  const detail = $(`detail-${table}`);
  if (detail) detail.value = "";
  if (table === "network") {
    state.scopeNetwork = "";
    $("scope-network").value = "";
  }
  const tableId = `tbl-${table}`;
  for (const row of $(`${tableId}`).tBodies[0].rows) applyFilter(tableId, row);
}

function refreshFilterOptions() {
  for (const t of FILTER_TABLES) {
    const tbody = $(`tbl-${t}`)?.tBodies[0];
    if (!tbody) continue;
    for (const def of FILTER_DEFS) {
      const multi = multiFilters[`f-${t}-${def.key}`];
      if (!multi) continue;
      const values = new Set();
      for (const tr of tbody.rows) {
        const v = tr.children[def.col] ? tr.children[def.col].textContent.trim() : "";
        if (v && v !== "–" && v !== "-") values.add(v);
        if (values.size > 200) break;
      }
      // checked values that left the table stay visible via setOptions' merge
      multi.setOptions([...values].sort((a, b) => a.localeCompare(b))
        .map((v) => ({ value: v, label: v })));
    }
  }
}

/* ------------------------------------------------------------- format -- */
function fmtBytes(n) {
  if (n == null || isNaN(n)) return "–";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let i = 0;
  n = Number(n);
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
  return (i === 0 ? n.toFixed(0) : n.toFixed(1)) + " " + units[i];
}
function fmtRate(n) { return fmtBytes(n) + "/s"; }
function fmtTime(ts) {
  const d = new Date(ts * 1000);
  const time = d.toLocaleTimeString(undefined, { hour12: false });
  if (d.toDateString() === new Date().toDateString()) return time;
  return d.toLocaleDateString(undefined, { month: "short", day: "numeric" })
    + " " + time;
}
function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g,
    (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

/* Re-rendering a table replaces the row the user just clicked, so the
   browser loses its scroll anchor and jumps to the top of the page —
   remember the scroll offset around the render and put it back. */
function keepScroll(render) {
  const y = window.scrollY;
  render();
  if (Math.abs(window.scrollY - y) > 1) window.scrollTo(0, y);
}

/* ------------------------------------------------------------- themes -- */
let appliedThemeKeys = [];
let themeMessageTimer = 0;
let themeList = [];
/* the follow-the-system theme: resolved client-side, re-applied when the
   OS flips light/dark while the dashboard is open */
const autoSchemeMQ = window.matchMedia("(prefers-color-scheme: light)");

function resolveAutoTheme() {
  const auto = themeList.find((t) => t.id === "auto");
  const want = autoSchemeMQ.matches ? "light" : "dark";
  return (themeList.find((t) => t.id === want) ||
    { id: want, color_scheme: want, colors: {} });
}

function applyTheme(theme) {
  let colors = theme.colors || {};
  let scheme = theme.color_scheme || "";
  if (theme.auto || theme.id === "auto") {
    const resolved = resolveAutoTheme();
    colors = resolved.colors || {};
    scheme = resolved.color_scheme || "dark";
  }
  for (const key of appliedThemeKeys) {
    document.documentElement.style.removeProperty(key);
  }
  appliedThemeKeys = [];
  for (const [key, value] of Object.entries(colors)) {
    document.documentElement.style.setProperty(key, value);
    appliedThemeKeys.push(key);
  }
  document.documentElement.dataset.theme = theme.id;
  // native controls (selects, checkboxes, scrollbars) must match the
  // palette — the old hardcoded "dark" left them dark on the Light theme
  document.documentElement.style.colorScheme = scheme || "dark";
}

autoSchemeMQ.addEventListener("change", () => {
  if (state.activeTheme === "auto") applyTheme({ id: "auto", auto: true });
});

function showThemeMessage(message, isError = false) {
  const msg = $("theme-msg");
  clearTimeout(themeMessageTimer);
  msg.classList.toggle("error", isError);
  msg.textContent = message;
  if (!isError) {
    themeMessageTimer = setTimeout(() => {
      msg.textContent = "";
    }, 2200);
  }
}

async function loadThemes() {
  const data = await getJSON("/api/themes");
  themeList = data.themes || [];
  const active = data.active;
  const select = $("theme-select");
  select.innerHTML = themeList.map((theme) =>
    `<option value="${esc(theme.id)}"${theme.id === active ? " selected" : ""}>` +
    `${esc(theme.name)}</option>`).join("");
  const theme = themeList.find((item) => item.id === active);
  if (theme) {
    state.activeTheme = theme.id;
    applyTheme(theme);
  }
}

$("theme-select").addEventListener("change", async (event) => {
  const select = event.currentTarget;
  const previousTheme = state.activeTheme;
  select.disabled = true;
  showThemeMessage("Applying theme…");
  try {
    const response = await fetch("/api/theme", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ theme: event.target.value }),
    });
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || `Theme change failed (${response.status})`);
    applyTheme(result.theme);
    state.activeTheme = result.theme.id;
    showThemeMessage(`${result.theme.name} theme applied`);
  } catch (error) {
    showThemeMessage(error.message, true);
    if (previousTheme) select.value = previousTheme;
    console.warn("theme change", error);
  } finally {
    select.disabled = false;
  }
});

/* ------------------------------------------------------------- tables -- */
const MAX_ROWS = 300;
function addRow(tblId, cells, scope = "") {
  const tbody = $(tblId).tBodies[0];
  const tr = document.createElement("tr");
  if (scope) tr.dataset.scope = scope;
  tr.innerHTML = cells.map((c) => `<td${c.cls ? ` class="${c.cls}"` : ""}>${c.html}</td>`).join("");
  tbody.prepend(tr);
  while (tbody.rows.length > MAX_ROWS) tbody.deleteRow(-1);
  applyFilter(tblId, tr);
}
const TAB_MAX_LEN = 18;
const PANEL_MAX_LEN = 36;
const DEFAULT_VISIBILITY_LABELS = {
  "traffic-panel": "Traffic chart",
  "traffic-totals-panel": "Data transferred",
  "live-connections-panel": "Live connections",
  "geo-countries-panel": "Connections by country",
  "sites-panel": "Destinations (sites & apps)",
  "lan-devices-panel": "LAN devices",
  "wifi-tune-panel": "Wi-Fi Tuner",
  "connections-panel": "Connection history",
  "top-apps-panel": "Top apps",
  "connection-summary-panel": "Protocols & states",
  "heatmap-panel": "Connections by hour",
  "data-heatmap-panel": "Data usage by hour",
  "energy-apps-heatmap-panel": "App energy by hour",
  "events-heatmap-panel": "Privacy & file activity by hour",
  "domains-heatmap-panel": "Top domains by day",
  "visits-panel": "Site visits",
  "battery-panel": "System vitals & power",
  "energy-panel": "Battery drain",
  "energy-apps-panel": "Per-app energy",
  "energy-heatmap-panel": "Energy by weekday & hour",
  "privacy-panel": "Privacy events",
  "files-panel": "File events",
  "network-panel": "Network events",
  "system-panel": "System events",
  "blocks-panel": "Firewall rules (block / allow)",
  "dns-panel": "DNS shield",
};
const DEFAULT_REPORT_PANEL_LABELS = {
  "report-screen-panel": "Screen time",
  "report-protos-panel": "Traffic types",
  "report-sites-panel": "Site time",
  "report-usage-panel": "Data usage per day",
  "report-byapp-panel": "Data by app",
};
const VISIBILITY_LABELS = { ...DEFAULT_VISIBILITY_LABELS };

/* Header tab -> the panels it shows. Every VISIBILITY_LABELS id belongs to
   exactly one tab; each tab's order is the panel's position in the saved
   dashboard layout order (one flat list server-side, filtered per tab), so
   an arrangement saved before the tabs existed keeps its relative order in
   each tab. The visibility menu below groups its checkboxes by this map. */
const DEFAULT_PANEL_VIEWS = {
  dashboard: ["traffic-totals-panel", "traffic-panel", "live-connections-panel",
    "top-apps-panel", "connection-summary-panel"],
  network: ["geo-countries-panel", "sites-panel", "connections-panel", "visits-panel"],
  recon: ["lan-devices-panel", "wifi-tune-panel"],
  events: ["privacy-panel", "files-panel", "network-panel", "system-panel"],
  protection: ["blocks-panel", "dns-panel"],
  system: ["energy-panel", "battery-panel", "energy-apps-panel"],
  heatmaps: ["heatmap-panel", "data-heatmap-panel", "energy-apps-heatmap-panel",
    "events-heatmap-panel", "domains-heatmap-panel", "energy-heatmap-panel"],
};
const DEFAULT_PANEL_VIEW_LABELS = {
  dashboard: "Dashboard", network: "Network", recon: "Recon", events: "Events",
  protection: "Protection", system: "Battery & Power", heatmaps: "Heatmaps",
  report: "Report", settings: "Settings",
};
const PANEL_VIEWS = Object.fromEntries(
  Object.entries(DEFAULT_PANEL_VIEWS).map(([k, v]) => [k, [...v]]),
);
const PANEL_VIEW_LABELS = { ...DEFAULT_PANEL_VIEW_LABELS };

