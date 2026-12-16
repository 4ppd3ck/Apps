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

function renderTableVisibilityMenu() {
  const holder = $("table-visibility-options");
  if (!holder) return;
  holder.innerHTML = `<label class="visibility-all"><input type="checkbox" data-all="true"> All</label>` +
    Object.entries(PANEL_VIEWS).map(([view, ids]) =>
    `<div class="visibility-group">` +
    `<div class="visibility-group-head"><span>${esc(PANEL_VIEW_LABELS[view])}</span>` +
    `<span class="visibility-group-count">${ids.length}</span></div>` +
    ids.map((id) =>
    `<label><input type="checkbox" data-panel="${id}" ` +
    `${state.tableVisibility[id] !== false ? "checked" : ""}> ${esc(VISIBILITY_LABELS[id])}</label>`).join("") +
    `</div>`).join("");
  const updateAll = () => {
    const inputs = [...holder.querySelectorAll("input[data-panel]")];
    const all = holder.querySelector("[data-all]");
    all.checked = inputs.length > 0 &&
      inputs.every((input) => input.checked);
    all.indeterminate =
      inputs.some((input) => input.checked) && inputs.some((input) => !input.checked);
  };
  updateAll();
  holder.querySelectorAll("input").forEach((input) => {
    input.addEventListener("change", async () => {
      const changes = input.dataset.all === "true"
        ? Object.fromEntries(Object.keys(VISIBILITY_LABELS).map((id) => [id, input.checked]))
        : { [input.dataset.panel]: input.checked };
      const previous = { ...state.tableVisibility };
      Object.assign(state.tableVisibility, changes);
      for (const checkbox of holder.querySelectorAll("input[data-panel]")) {
        checkbox.checked = state.tableVisibility[checkbox.dataset.panel] !== false;
      }
      applyPanelDisplay();
      updateAll();
      try {
        const response = await fetch("/api/table-visibility", {
          method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ visibility: changes }),
        });
        const result = await response.json();
        if (!response.ok) throw new Error(result.error || "Could not save table visibility");
        $("visibility-msg").textContent = "";
      } catch (error) {
        console.warn("table visibility", error);
        $("visibility-msg").textContent = `Could not save visibility: ${error.message}`;
        state.tableVisibility = previous;
        for (const checkbox of holder.querySelectorAll("input[data-panel]")) {
          checkbox.checked = state.tableVisibility[checkbox.dataset.panel] !== false;
        }
        applyPanelDisplay();
        updateAll();
      }
    });
  });
}

async function loadTableVisibility() {
  try {
    const data = await getJSON("/api/table-visibility");
    state.tableVisibility = data.visibility || {};
    renderTableVisibilityMenu();
    applyPanelDisplay();
  } catch (error) {
    console.warn("table visibility", error);
    if ($("visibility-msg")) $("visibility-msg").textContent = `Could not load visibility: ${error.message}`;
  }
}

/* Per-panel display state combines two sources, both via the `hidden`
   attribute (the .panel[hidden] CSS rule does the rest): the per-panel
   visibility checkboxes (persisted server-side by panel id) and the active
   header tab — a panel belongs to exactly one tab and hides outside it.
   Loaders keep running on their cadence for hidden panels; only the paint
   is skipped by the browser. */
function applyPanelDisplay() {
  const viewPanels = PANEL_VIEWS[state.mainView] || null;
  const hiddenTabs = state.uiPrefs?.hidden_tabs || {};
  let visibleCount = 0;
  for (const [id] of Object.entries(VISIBILITY_LABELS)) {
    const panel = $(id);
    if (panel) {
      panel.hidden = state.tableVisibility[id] === false ||
        (viewPanels ? !viewPanels.includes(id) : false);
      if (!panel.hidden && (!viewPanels || viewPanels.includes(id))) visibleCount++;
    }
  }
  const emptyMsg = $("empty-tab-msg");
  if (emptyMsg) {
    emptyMsg.hidden = !viewPanels || visibleCount > 0;
  }
  // Hide any tab whose panels are all disabled/moved away, or explicitly hidden
  for (const tabId of Object.keys(DEFAULT_PANEL_VIEWS)) {
    const btn = $(`view-${tabId}`);
    if (!btn) continue;
    const hasVisiblePanel = (PANEL_VIEWS[tabId] || []).some((id) => state.tableVisibility[id] !== false);
    btn.hidden = !!hiddenTabs[tabId] || !hasVisiblePanel;
  }
  const repBtn = $("view-report");
  if (repBtn) repBtn.hidden = !!hiddenTabs.report;
  // If the active tab just became hidden, switch to the first visible tab
  const curBtn = $(`view-${state.mainView}`);
  if (curBtn && curBtn.hidden && state.mainView !== "settings") {
    const firstVis = [...document.querySelectorAll("#view-switch .view-btn")]
      .find((b) => !b.hidden && b.id !== "view-settings");
    if (firstVis) {
      const nextView = firstVis.id.replace("view-", "");
      setView(nextView, false);
    }
  }
}

/* Panel widths are column spans on the 12-column grid (1–12): the select
   offers the Full/Half/Third presets and the corner resize handle can set
   any span, which the select then shows as a dynamic "Custom" option.
   Widths saved by older builds as "full"/"half"/"third" map to the
   12/6/4 spans. */
const WIDTH_PRESETS = [[12, "Full"], [6, "Half"], [4, "Third"]];
const LEGACY_WIDTHS = { full: 12, half: 6, third: 4 };

function clampSpan(span) {
  const n = Math.round(Number(span));
  if (!Number.isFinite(n)) return 12;
  return Math.max(1, Math.min(12, n));
}

function panelSpan(panel) {
  return clampSpan(panel.dataset.layoutWidth);
}

function syncWidthSelect(panel) {
  const select = panel.querySelector(".panel-width");
  if (!select) return;
  const span = String(panelSpan(panel));
  for (const option of [...select.options]) {
    if (!WIDTH_PRESETS.some(([value]) => String(value) === option.value)) {
      option.remove();
    }
  }
  if (!select.querySelector(`option[value="${span}"]`)) {
    const option = document.createElement("option");
    option.value = span;
    option.textContent = `Custom · ${span} cols`;
    select.append(option);
  }
  select.value = span;
}

function applyPanelWidth(panel, span) {
  panel.dataset.layoutWidth = String(clampSpan(span));
  panel.style.setProperty("--span", panelSpan(panel));
  syncWidthSelect(panel);
}

/* Corner drag resizes both axes: vertical is free-form pixels clamped like
   the old height-only handle, horizontal snaps to the 12-column grid so the
   panel keeps playing well with its neighbours. */
function setupPanelResize(panel, handle, save) {
  handle.title = "Drag to resize panel (height and width)";
  handle.setAttribute("role", "separator");
  handle.setAttribute("aria-label", "Resize panel height and width");
  handle.addEventListener("pointerdown", (event) => {
    event.preventDefault();
    const startX = event.clientX;
    const startY = event.clientY;
    const startHeight = panel.getBoundingClientRect().height;
    const startWidth = panel.getBoundingClientRect().width;
    const grid = panel.parentElement;
    const style = getComputedStyle(grid);
    const gap = parseFloat(style.columnGap) || 12;
    const inner = grid.clientWidth -
      parseFloat(style.paddingLeft) - parseFloat(style.paddingRight);
    const col = (inner - 11 * gap) / 12;
    // capture keeps the drag alive when the cursor leaves the handle; some
    // environments refuse it for synthetic pointers, so fall back to
    // window-level listeners (idempotent end() covers both delivery paths)
    try { handle.setPointerCapture(event.pointerId); } catch { /* keep going */ }
    const move = (moveEvent) => {
      const height = Math.max(180, Math.min(1200, startHeight + moveEvent.clientY - startY));
      panel.style.height = `${height}px`;
      panel.style.overflow = "auto";
      panel.dataset.layoutHeight = String(Math.round(height));
      const span = clampSpan((startWidth + moveEvent.clientX - startX + gap) / (col + gap));
      if (String(span) !== panel.dataset.layoutWidth) applyPanelWidth(panel, span);
    };
    const end = () => {
      window.removeEventListener("pointermove", move);
      window.removeEventListener("pointerup", end);
      window.removeEventListener("pointercancel", end);
      save();
    };
    window.addEventListener("pointermove", move);
    window.addEventListener("pointerup", end, { once: true });
    window.addEventListener("pointercancel", end, { once: true });
  });
  handle.addEventListener("dblclick", (event) => {
    event.preventDefault();
    delete panel.dataset.layoutHeight;
    panel.style.removeProperty("height");
    panel.style.removeProperty("min-height");
    panel.style.removeProperty("overflow");
    save();
  });
}

async function saveDashboardLayout() {
  const panels = [...$("dashboard-layout").querySelectorAll(":scope > .panel")];
  const layout = {
    order: panels.map((panel) => panel.id),
    widths: Object.fromEntries(panels.map((panel) => [panel.id, panelSpan(panel)])),
    heights: Object.fromEntries(panels.filter((panel) => panel.dataset.layoutHeight)
      .map((panel) => [panel.id, Number(panel.dataset.layoutHeight)])),
    locked: state.dashboardLayout?.locked === true,
    collapsed: Object.fromEntries(panels.map((panel) =>
      [panel.id, panel.classList.contains("panel-collapsed")])),
  };
  state.dashboardLayout = layout;
  try {
    const response = await fetch("/api/dashboard-layout", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ layout }),
    });
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || "Could not save dashboard layout");
    $("visibility-msg").textContent = "";
  } catch (error) {
    console.warn("dashboard layout", error);
    $("visibility-msg").textContent = `Could not save dashboard layout: ${error.message}`;
  }
}

function applyDashboardLayout(layout) {
  const container = $("dashboard-layout");
  const validPanels = [...container.querySelectorAll(":scope > .panel")];
  const byId = new Map(validPanels.map((panel) => [panel.id, panel]));
  // desired order: saved order first, any unlisted panels keep DOM order after
  const seen = new Set();
  const ordered = [];
  for (const id of layout.order || []) {
    const panel = byId.get(id);
    if (panel && !seen.has(id)) { ordered.push(panel); seen.add(id); }
  }
  for (const panel of validPanels) {
    if (!seen.has(panel.id)) ordered.push(panel);
  }
  // only touch the DOM when something actually moves — re-appending would
  // restart the panel entrance animation on every lock/apply call
  if (ordered.some((panel, i) => container.children[i] !== panel)) {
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
  state.dashboardLayout = {
    ...layout,
    locked: false,
  };
  setLayoutEditing(container);
  for (const panel of validPanels) {
    setPanelCollapsed(panel, layout.collapsed?.[panel.id] === true);
  }
}

/* Per-panel collapse toggle: a chevron inside the panel title hides the
   body and keeps the head as a one-line strip. Collapse is a viewing aid,
   so it works even while the layout is locked; the state persists in the
   dashboard layout's "collapsed" map. */
function setupPanelCollapse(panel, head) {
  const title = head.querySelector("h2");
  if (!title || title.querySelector(".panel-collapse")) return;
  const button = document.createElement("button");
  button.type = "button";
  button.className = "panel-collapse";
  button.title = "Collapse / expand panel";
  button.setAttribute("aria-expanded", "true");
  button.setAttribute("aria-controls", panel.id);
  button.textContent = "▾";
  button.addEventListener("click", () => {
    const collapsed = !panel.classList.contains("panel-collapsed");
    setPanelCollapsed(panel, collapsed);
    saveDashboardLayout();
  });
  title.prepend(button);
}

function setPanelCollapsed(panel, collapsed) {
  panel.classList.toggle("panel-collapsed", collapsed);
  const button = panel.querySelector(".panel-collapse");
  if (button) button.setAttribute("aria-expanded", String(!collapsed));
}

/* Edit layout mode: one toolbar toggle per view (dashboard and report), the
   single replacement for the old per-panel Move button, arrows and Layout
   menu. While editing, each panel shows its drag grip, width choice and
   corner resize handle; outside edit mode all of that hides. The toolbar
   lock stays the real protection — it disables the toggle, and locking
   while editing drops out of edit mode (see applyDashboardLayout). */
function setLayoutEditing(container) {
  const dashboard = container.id === "dashboard-layout";
  const editing = dashboard ? state.layoutEditing === true : state.reportEditing === true;
  container.classList.toggle("layout-editing", editing);
  const button = $(dashboard ? "layout-edit-toggle" : "report-edit-toggle");
  if (button) {
    button.setAttribute("aria-pressed", String(editing === true));
    button.textContent = editing ? "Done editing" : "Edit layout";
  }
  if (dashboard && $("layout-default")) {
    $("layout-default").hidden = !editing;
  }
  for (const handle of container.querySelectorAll(".panel-resize-handle")) {
    handle.hidden = !editing;
  }
}

function setupDashboardLayoutControls() {
  const container = $("dashboard-layout");
  for (const panel of container.querySelectorAll(":scope > .panel")) {
    const head = panel.querySelector(".panel-head");
    if (!head) continue;
    setupPanelCollapse(panel, head);
    // edit-mode-only controls, pinned right in the head: a drag grip to
    // rearrange and a width choice (CSS shows them only while the container
    // carries .layout-editing)
    const controls = document.createElement("div");
    controls.className = "layout-controls";
    controls.innerHTML = `<button type="button" class="layout-drag" draggable="true" ` +
      `title="Drag to rearrange panel" aria-label="Drag to rearrange panel">⠿</button>` +
      `<select class="filter panel-width" title="panel width">` +
      WIDTH_PRESETS.map(([span, label]) =>
        `<option value="${span}">${label}</option>`).join("") +
      `</select>`;
    head.append(controls);
    const select = controls.querySelector("select");
    syncWidthSelect(panel);
    select.addEventListener("change", () => {
      applyPanelWidth(panel, Number(select.value));
      saveDashboardLayout();
    });
    const handle = document.createElement("div");
    handle.className = "panel-resize-handle";
    handle.hidden = true;   // setLayoutEditing reveals it in edit mode
    setupPanelResize(panel, handle, saveDashboardLayout);
    panel.append(handle);
    const drag = controls.querySelector(".layout-drag");
    drag.addEventListener("dragstart", (event) => {
      if (layoutLocked()) {
        event.preventDefault();
        return;
      }
      event.dataTransfer.setData("text/plain", panel.id);
      event.dataTransfer.effectAllowed = "move";
      panel.classList.add("panel-dragging");
    });
    drag.addEventListener("dragend", () => {
      panel.classList.remove("panel-dragging");
      saveDashboardLayout();
    });
    panel.addEventListener("dragover", (event) => event.preventDefault());
    panel.addEventListener("drop", (event) => {
      event.preventDefault();
      const dragged = byPanelId(event.dataTransfer.getData("text/plain"));
      if (!dragged || dragged === panel || layoutLocked()) return;
      const rect = panel.getBoundingClientRect();
      const horizontal = Math.abs(event.clientX - (rect.left + rect.width / 2)) >
        Math.abs(event.clientY - (rect.top + rect.height / 2));
      const before = horizontal
        ? event.clientX < rect.left + rect.width / 2
        : event.clientY < rect.top + rect.height / 2;
      if (horizontal) {
        for (const item of [dragged, panel]) applyPanelWidth(item, 6);
      }
      // both panels are on the active tab (only those are visible to drop
      // on) — splice them within the tab's slots of the flat panel order
      reorderPanelInOrder(dragged, panel, before);
    });
  }
}

function layoutLocked() {
  return state.layoutEditing !== true;
}

/* Move `panel` to sit before/after `target` inside the active tab's panel
   sequence, splicing only that tab's slots in the flat panel order — panels
   belonging to other tabs (and their relative order) stay put. */
function reorderPanelInOrder(panel, target, before) {
  const container = $("dashboard-layout");
  const view = PANEL_VIEWS[state.mainView];
  const all = [...container.querySelectorAll(":scope > .panel")];
  const inView = view ? all.filter((item) => view.includes(item.id)) : all;
  if (!inView.includes(panel) || !inView.includes(target)) return;
  inView.splice(inView.indexOf(panel), 1);
  const tpos = inView.indexOf(target); // target's index after the removal
  inView.splice(before ? tpos : tpos + 1, 0, panel);
  let vi = 0;
  const ordered = all.map((item) =>
    view && !view.includes(item.id) ? item : inView[vi++]);
  if (ordered.some((item, i) => container.children[i] !== item)) {
    for (const item of ordered) container.append(item);
  }
}

function byPanelId(id) {
  return [...$("dashboard-layout").querySelectorAll(":scope > .panel")]
    .find((panel) => panel.id === id) || null;
}

async function loadDashboardLayout() {
  try {
    const layout = await getJSON("/api/dashboard-layout");
    applyDashboardLayout(layout);
    for (const panel of $("dashboard-layout").querySelectorAll(":scope > .panel")) {
      syncWidthSelect(panel);
    }
  } catch (error) {
    console.warn("dashboard layout", error);
    $("visibility-msg").textContent = `Could not load dashboard layout: ${error.message}`;
  }
}

$("layout-edit-toggle").addEventListener("click", () => {
  state.layoutEditing = !state.layoutEditing;
  setLayoutEditing($("dashboard-layout"));
});

$("layout-default").addEventListener("click", async () => {
  const custom = state.customDefault;
  if (custom && custom.dashboard_layout) {
    applyDashboardLayout(custom.dashboard_layout);
    for (const panel of $("dashboard-layout").querySelectorAll(":scope > .panel")) {
      syncWidthSelect(panel);
      if (!custom.dashboard_layout.heights?.[panel.id]) {
        delete panel.dataset.layoutHeight;
        panel.style.removeProperty("height");
        panel.style.removeProperty("min-height");
        panel.style.removeProperty("overflow");
      }
    }
    saveDashboardLayout();
    if (custom.ui_prefs) {
      applyUIPrefs(custom.ui_prefs);
      postJSON("/api/ui-prefs", { prefs: custom.ui_prefs }).catch(() => {});
    }
    if (custom.table_visibility) {
      state.tableVisibility = { ...custom.table_visibility };
      applyPanelDisplay();
      fetch("/api/table-visibility", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ visibility: state.tableVisibility }),
      }).catch(() => {});
    }
    return;
  }
  const layout = defaultDashboardLayout();
  applyDashboardLayout(layout);
  for (const panel of $("dashboard-layout").querySelectorAll(":scope > .panel")) {
    syncWidthSelect(panel);
    if (!layout.heights[panel.id]) {
      delete panel.dataset.layoutHeight;
      panel.style.removeProperty("height");
      panel.style.removeProperty("min-height");
      panel.style.removeProperty("overflow");
    }
  }
  saveDashboardLayout();
});

function defaultDashboardLayout() {
  const widths = Object.fromEntries(Object.keys(VISIBILITY_LABELS).map((id) => [id, 12]));
  widths["top-apps-panel"] = 6;
  widths["connection-summary-panel"] = 6;
  return {
    order: defaultPanelOrder(),
    widths,
    heights: {},
    locked: false,
    collapsed: Object.fromEntries(Object.keys(VISIBILITY_LABELS).map((id) => [id, false])),
  };
}

function defaultPanelOrder() {
  return ["traffic-totals-panel", "traffic-panel", "live-connections-panel",
    "geo-countries-panel", "sites-panel", "lan-devices-panel", "wifi-tune-panel",
    "connections-panel", "top-apps-panel", "connection-summary-panel",
    "heatmap-panel", "data-heatmap-panel", "energy-apps-heatmap-panel",
    "events-heatmap-panel", "domains-heatmap-panel", "visits-panel", "energy-panel", "battery-panel",
    "energy-apps-panel", "energy-heatmap-panel",
    "privacy-panel", "files-panel", "network-panel", "system-panel", "blocks-panel",
    "dns-panel"];
}

function badge(category, kind) {
  const cls = { privacy: "b-priv", file: "b-file", network: "b-net",
                devices: "b-dev", logins: "b-login", appfocus: "b-sys",
                system: "b-sys" }[category] || "b-sys";
  return `<span class="badge ${cls}">${esc(kind)}</span>`;
}
function applyFilter(tblId, tr) {
  const q = $("filter-" + tblId.replace("tbl-", "")).value.toLowerCase();
  let ok = !q || tr.textContent.toLowerCase().includes(q);
  if (ok) {
    const t = tblId.replace("tbl-", "");
    const detailCol = DETAIL_FILTER_COLS[t];
    if (detailCol != null) {
      const dq = ($(`detail-${t}`)?.value || "").trim().toLowerCase();
      if (dq && !(tr.children[detailCol]?.textContent || "").toLowerCase().includes(dq)) ok = false;
    }
    const scope = t === "network" ? state.scopeNetwork : "";
    if (scope && tr.dataset.scope !== scope) ok = false;
    const f = state.filters[t];
    if (f) {
      for (const def of FILTER_DEFS) {
        const want = f[def.key];
        if (want && want.size &&
            !want.has(tr.children[def.col].textContent.trim())) {
          ok = false;
          break;
        }
      }
    }
  }
  tr.style.display = ok ? "" : "none";
}
for (const name of ["privacy", "file", "network", "system"]) {
  $("filter-" + name).addEventListener("input", () => {
    const tblId = "tbl-" + name;
    for (const tr of $(tblId).tBodies[0].rows) applyFilter(tblId, tr);
  });
}
for (const name of Object.keys(DETAIL_FILTER_COLS)) {
  $(`detail-${name}`).addEventListener("input", () => {
    const tblId = "tbl-" + name;
    for (const tr of $(tblId).tBodies[0].rows) applyFilter(tblId, tr);
  });
}

/* -------------------------------------------------------- event route -- */
function blockBtnHtml(remote) {
  if (!remote || typeof remote !== "string") return "";
  const ip = remote.split(":")[0];
  if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) return "";
  return ` <button class="mini-btn" data-bip="${esc(ip)}"
    title="block all traffic to/from ${esc(ip)}" aria-label="block all traffic to/from ${esc(ip)}">&#9940;</button>`;
}

// allowIpBtnHtml is blockBtnHtml's green twin: an allow exception for the
// IP (overrides any broader block rule it would match, e.g. a country)
function allowIpBtnHtml(remote) {
  if (!remote || typeof remote !== "string") return "";
  const ip = remote.split(":")[0];
  if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) return "";
  return ` <button class="mini-btn allow-btn" data-aip="${esc(ip)}"
    title="allow all traffic to/from ${esc(ip)} (overrides block rules)"
    aria-label="allow all traffic to/from ${esc(ip)}">&#9989;</button>`;
}

// dnsBlockBtnHtml renders the name-layer twin of the IP block button: the
// host is fed to the DNS shield's custom blocklist, so every lookup for it
// answers NXDOMAIN (ads/trackers die at the name — no IP snapshot churn).
function dnsBlockBtnHtml(connection) {
  const host = connection && connection.host;
  if (!host || typeof host !== "string" || !host.includes(".") ||
      /^\d{1,3}(\.\d{1,3}){3}$/.test(host)) return "";
  const blocked = (state.dnsCustomDomains || []).includes(host.toLowerCase());
  return ` <button class="mini-btn${blocked ? " allow-btn" : ""}" data-dnsblock="${esc(host)}"
    title="${blocked ? "remove" : "add"} ${esc(host)} ${blocked ? "from" : "in"} the DNS shield's custom blocklist (lookups answer NXDOMAIN)"
    aria-label="block the domain ${esc(host)} via DNS">${blocked ? "&#9989;" : "&#127760;"}</button>`;
}

// freshBadge marks destinations first seen within the last week — "is this
// new?" at a glance in the live and destination tables.
function freshBadge(ts) {
  if (!ts) return "";
  const age = Date.now() / 1000 - Number(ts);
  if (age > 7 * 86400) return "";
  const when = age < 90 ? "just now"
    : age < 3600 ? `${Math.max(1, Math.round(age / 60))} min ago`
    : age < 86400 ? `${Math.round(age / 3600)} h ago`
    : `${Math.round(age / 86400)} d ago`;
  return ` <span class="badge b-allow" title="first seen ${esc(when)} — this destination is new this week">new</span>`;
}

function handleEvent(ev) {
  const t = { cls: "dim", html: fmtTime(ev.ts) };
  if (ev.category === "privacy") {
    addRow("tbl-privacy", [
      t, { html: badge("privacy", ev.kind) },
      { html: esc(ev.app ?? "") }, { html: esc(ev.user ?? "") },
      { html: esc(ev.device ?? "") },
      { html: esc(ev.detail ?? ""), cls: "dim" },
    ]);
    if (/camera|mic/.test(ev.kind)) {
      state.lastPrivacy = { ts: ev.ts, kind: ev.kind, app: ev.app, user: ev.user };
      updatePrivacyCard();
    }
  } else if (ev.category === "file") {
    addRow("tbl-file", [
      t, { html: badge("file", ev.kind) },
      { html: esc(ev.app || "unknown app") }, { html: esc(ev.user || "") },
      { html: `<span class="mono">${esc(ev.path || "path unavailable")}</span>` },
      { html: esc(ev.detail ?? ""), cls: "dim" },
    ]);
  } else if (ev.category === "network") {
    const scope = eventScope(ev.remote);
    addRow("tbl-network", [
      t, { html: badge("network", ev.kind) },
      { html: esc(ev.app ?? "") }, { html: esc(ev.user ?? "") },
      { html: esc(ev.proto ?? "") },
      { html: `<span class="mono">${esc(ev.remote ?? "")}</span>${blockBtnHtml(ev.remote)}${allowIpBtnHtml(ev.remote)}` },
      { html: esc(scope) },
      { html: esc(ev.detail ?? ""), cls: "dim" },
    ], scope);
  } else if (["devices", "logins", "system", "appfocus"].includes(ev.category)) {
    addRow("tbl-system", [
      t, { html: badge(ev.category, ev.kind) },
      { html: esc(ev.app ?? "") }, { html: esc(ev.user ?? "") },
      { html: `<span class="mono">${esc(ev.device ?? ev.path ?? "")}</span>` },
      { html: esc(ev.detail ?? ""), cls: "dim" },
    ]);
  }
  function eventScope(remote) {
    if (!remote) return "unknown";
    let host = String(remote).trim();
    if (host.startsWith("[")) host = host.slice(1, host.indexOf("]"));
    else if ((host.match(/:/g) || []).length === 1) host = host.slice(0, host.lastIndexOf(":"));
    const octets = host.split(".").map(Number);
    if (octets.length === 4 && octets.every((n) => Number.isInteger(n) && n >= 0 && n <= 255)) {
      const [a, b] = octets;
      if (a === 10 || a === 127 || (a === 169 && b === 254) ||
          (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)) return "internal";
      if (a >= 224 || a === 0) return "other";
      return "external";
    }
    const ipv6 = host.toLowerCase();
    if (ipv6 === "::1" || ipv6.startsWith("fc") || ipv6.startsWith("fd") ||
        ipv6.startsWith("fe80:") || ipv6.startsWith("::ffff:127.")) return "internal";
    if (ipv6.includes(":")) return "external";
    return "unknown";
  }
}
function fmtAgo(ts) {
  const s = Math.max(0, Math.round(Date.now() / 1000 - ts));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ${s % 60}s ago`;
  const h = Math.floor(s / 3600);
  return `${h}h ${Math.floor((s % 3600) / 60)}m ago`;
}
/* "4m 12s" / "2h" — seconds span between two epoch timestamps */
function fmtDuration(seconds) {
  const s = Math.max(0, Math.floor(seconds));
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ${s % 60}s`;
  const h = Math.floor(m / 60);
  if (h < 24) return m % 60 === 0 ? `${h}h` : `${h}h ${m % 60}m`;
  const d = Math.floor(h / 24);
  return `${d}d ${h % 24}h`;
}
/* ISO alpha-2 -> emoji flag via regional-indicator symbol pairs. Kept as a
   text fallback (and for tooltips): Windows renders the pair as plain
   letters, so every flag SPOT in the UI uses the bundled SVG sprite
   (web/flags/<cc>.svg — flag-icons, MIT, vendored; see flags/LICENSE)
   through flagImgHTML instead. */
function ccToFlag(cc) {
  if (!/^[a-z]{2}$/i.test(cc)) return "";
  const base = 0x1f1e6; // REGIONAL INDICATOR SYMBOL LETTER A
  return String.fromCodePoint(
    base + cc.toUpperCase().charCodeAt(0) - 65,
    base + cc.toUpperCase().charCodeAt(1) - 65);
}

/* Inline flag image for the SVG sprite served from /flags/<cc>.svg. All
   ISO 3166-1 alpha-2 codes are bundled; a miss (a geo source handing out a
   non-ISO code) falls back to the emoji pair / bare letters. */
const flagImgCache = new Set();

function flagImgHTML(cc) {
  if (!/^[a-z]{2}$/i.test(cc)) return "";
  const low = cc.toLowerCase();
  if (!flagImgCache.size) {
    // Probe once per page load: on a miss, hide the broken <img> and keep
    // the ISO code text that every call site renders next to the flag.
    const probe = new Image();
    probe.onerror = () => flagImgCache.add("!");
    probe.src = `web/flags/us.svg`;
    flagImgCache.add("ok");
  }
  const hide = flagImgCache.has("!") ? ` style="display:none"` : "";
  return `<img class="flag" src="web/flags/${low}.svg" alt="" width="21" height="15" loading="lazy"${hide}>`;
}
/* flag + ISO code + country for an external connection; "…" while the async
   geo lookup is pending, "—" for anything that isn't external */
function geoCellHTML(connection) {
  if (connectionScope(connection) !== "external") return '<span class="dim">—</span>';
  if (connection.geo_cc) {
    const place = [connection.geo_country, connection.geo_city].filter(Boolean).join(", ");
    return `<span class="geo-cell" title="${esc(place || connection.geo_cc)}">` +
      `${flagImgHTML(connection.geo_cc)} ${esc(connection.geo_cc)}` +
      (connection.geo_country ? ` ${esc(connection.geo_country)}` : "") + "</span>";
  }
  return '<span class="geo-cell dim" title="geo lookup pending">…</span>';
}
function updatePrivacyCard() {
  const p = state.lastPrivacy;
  if (!p) return;
  const what = p.kind.startsWith("camera") ? "Camera" : "Microphone";
  $("card-privacy").textContent = what;
  $("card-privacy").style.color = p.kind.endsWith("_start")
    ? "var(--red)" : p.kind.endsWith("_access") ? "var(--amber)" : "var(--text)";
  $("card-privacy-sub").textContent = `${p.app || "unknown app"} · ${fmtAgo(p.ts)}` +
    (p.user ? ` · ${p.user}` : "");
}

/* ------------------------------------------------------------ loaders -- */
async function getJSON(url) {
  const r = await fetch(url);
  if (!r.ok) throw new Error(`${url}: ${r.status}`);
  return r.json();
}

async function postJSON(url, body) {
  const r = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body || {}),
  });
  if (!r.ok) throw new Error(`${url}: ${r.status}`);
  return r.json();
}

async function loadStatus() {
  try {
    const s = await getJSON("/api/status");
    state.platform = s.platform || "";
    $("hostline").innerHTML =
      `<b>${esc(s.hostname)}</b> · ${esc(s.platform)} · user <b>${esc(s.user)}</b>` +
      (s.root ? ' · <span style="color:var(--amber)">elevated</span>' : "");
    const chips = s.collectors.map((c) => {
      const st = c.status.state;
      const dot = st === "active" ? "dot-on" : st === "degraded" ? "dot-deg"
        : st === "idle" ? "dot-deg" : st === "error" ? "dot-err" : "dot-off";
      const title = `${c.name} (${st})\n${c.description}` +
        (c.status.detail ? `\n${c.status.detail}` : "") +
        (c.enabled ? "\n\nclick to turn OFF" : "\n\nclick to turn ON");
      // a privilege-blocked files chip offers the one-time grant instead of
      // a plain toggle (clicking it again would just fail the same way)
      const unpriv = s.platform === "darwin" && c.name === "files-macos" &&
        st === "unavailable" && /fs_usage|needs root/.test(c.status.detail || "");
      return `<span class="chip ${c.enabled ? "" : "chip-off"}" role="button" tabindex="0" ` +
        `data-category="${esc(c.category)}" data-enabled="${c.enabled}" ` +
        (unpriv ? `data-files-grant="1" ` : "") +
        `title="${esc(title)}">` +
        `<span class="dot ${dot}"></span><b>${esc(c.name)}</b></span>`;
    });
    for (const d of s.android_devices || []) {
      chips.push(`<span class="chip"><span class="dot dot-on"></span><b>android</b> ${esc(d)}</span>`);
    }
    $("status-chips").innerHTML = chips.join("");
    for (const el of document.querySelectorAll("#status-chips .chip[data-category]")) {
      el.addEventListener("click", () => {
        if (el.dataset.filesGrant === "1") {
          grantFileTracing(el.dataset.category);
          return;
        }
        toggleCollector(el.dataset.category, el.dataset.enabled !== "true");
      });
    }
    const allOn = s.collectors.every((c) => c.enabled);
    // on-demand file tracing padlock (File access panel head)
    const fl = $("file-lock-btn");
    if (fl) {
      const g = s.files_grant;
      if (g && g.supported) {
        fl.style.display = "";
        fl.dataset.installed = g.installed ? "1" : "0";
        fl.textContent = g.installed
          ? "\u{1F512} TRACING ON" : "\u{1F513} TRACING OFF";
        fl.className = "state-pill " + (g.installed ? "state-on" : "state-off");
        fl.title = g.installed
          ? "file tracing is ON (fs_usage via a passwordless grant)\n" +
            "click to make it on-demand — tracing stops and the grant is removed"
          : "file tracing is OFF (no fs_usage grant)\n" +
            "click to grant — macOS asks for your password once, tracing starts";
        fl.setAttribute("aria-label", "file tracing is " +
          (g.installed ? "on" : "off") + " — click to toggle");
      } else {
        fl.style.display = "none";
      }
    }
    const master = $("master-toggle");
    master.textContent = allOn ? "\u25A4 pause all" : "\u25B6 resume all";
    master.classList.toggle("master-off", !allOn);
    master.onclick = () => toggleCollector("all", !allOn);
  } catch (e) { console.warn("status", e); }
}

async function toggleCollector(target, enabled) {
  try {
    await fetch("/api/collectors", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target, enabled }),
    });
  } catch (e) { console.warn("toggle", e); }
  loadStatus();
}

// chips act as buttons: let Enter/Space activate them from the keyboard
// (delegated on the container — chips are re-rendered on every status poll)
$("status-chips").addEventListener("keydown", (event) => {
  if (event.key !== "Enter" && event.key !== " ") return;
  const chip = event.target.closest(".chip[role='button']");
  if (!chip) return;
  event.preventDefault();
  chip.click();
});

// one-time grant for file tracing on macOS: installs the read-only
// fs_usage sudoers entry via the OS password dialog, then enables the chip
async function grantFileTracing(category) {
  if (!confirm("File tracing needs one narrow grant: permission to run " +
      "/usr/bin/fs_usage as root (read-only tracing, nothing else).\n\n" +
      "Grant it now? macOS will ask for your password once.")) {
    toggleCollector(category, false);
    return;
  }
  try {
    const r = await fetch("/api/files/grant", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action: "grant" }),
    });
    const d = await r.json();
    if (!d.ok) {
      if (!d.canceled) alert("Grant failed: " + (d.error || "unknown"));
    }
  } catch (e) {
    alert("Grant failed: " + e);
  }
  toggleCollector(category, true);
}

// the File access panel's padlock: grant = start tracing (password once),
// revoke = stop tracing and remove the grant (on-demand)
$("file-lock-btn").addEventListener("click", async () => {
  const btn = $("file-lock-btn");
  const installed = btn.dataset.installed === "1";
  const action = installed ? "revoke" : "grant";
  if (installed && !confirm("Make file tracing on-demand?\n\nTracing stops " +
      "now and the passwordless fs_usage grant is removed. The padlock " +
      "grants it again any time (one password prompt).")) {
    return;
  }
  btn.disabled = true;
  try {
    const r = await fetch("/api/files/grant", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action }),
    });
    const d = await r.json();
    if (!d.ok && !d.canceled) {
      alert((installed ? "Revoke" : "Grant") + " failed: " + (d.error || "unknown"));
    }
  } catch (e) {
    alert((installed ? "Revoke" : "Grant") + " failed: " + e);
  }
  btn.disabled = false;
  loadStatus();
});

async function loadConnectionHistory() {
  const requestId = ++state.connectionHistoryRequest;
  try {
    const minutes = parseInt($("connections-range").value, 10) || 15;
    const since = Date.now() / 1000 - minutes * 60;
    const data = await getJSON(`/api/connection-history?since=${since.toFixed(3)}&limit=2000`);
    if (requestId !== state.connectionHistoryRequest) return;
    state.connectionHistory = data.connections || [];
    refreshConnectionAppOptions();
    renderConnectionHistory();
  } catch (e) {
    if (requestId !== state.connectionHistoryRequest) return;
    console.warn("connection history", e);
    $("connections-list").innerHTML =
      `<div class="empty">could not load connection history: ${esc(e.message)}</div>`;
  }
}

function renderConnectionHistory() {
  const groups = new Map();
  for (const connection of state.connectionHistory) {
    const app = connection.app || "Unknown";
    const pid = connection.pid || "—";
    const key = `${pid}\u0000${app}`;
    if (!groups.has(key)) groups.set(key, { app, pid, connections: [] });
    groups.get(key).connections.push(connection);
  }
  const query = $("filter-conns").value.trim().toLowerCase();
  const appSel = multiFilters["app-conns"].checked;
  const visibleGroups = [...groups.values()].filter((group) => {
    if (appSel.size && !appSel.has(group.app)) return false;
    group.visibleConnections = group.connections.filter((connection) => {
      if (state.scopeConns && connection.scope !== state.scopeConns) return false;
      if (state.protocolConns &&
          String(connection.protocol || "").toUpperCase() !== state.protocolConns) return false;
      if (state.statusConns && connectionStatus(connection) !== state.statusConns) return false;
      return !query || JSON.stringify(connection).toLowerCase().includes(query) ||
        group.app.toLowerCase().includes(query) || String(group.pid).includes(query);
    }).sort((a, b) => b.last_seen - a.last_seen);
    group.latestSeen = Math.max(...group.visibleConnections.map((connection) => connection.last_seen));
    return group.visibleConnections.length > 0;
  }).sort((a, b) => b.latestSeen - a.latestSeen);

  // sortable groups: roll each group's counts up before rendering so the
  // header clicks can order by any column
  for (const group of visibleGroups) {
    group.totals = { established: 0, ok: 0, info: 0, closed: 0,
                     internal: 0, external: 0 };
    for (const connection of group.visibleConnections) {
      group.totals[connectionStatus(connection)]++;
      if (connection.scope === "internal") group.totals.internal++;
      if (connection.scope === "external") group.totals.external++;
    }
    group.sortName = group.app.toLowerCase();
  }
  sortRowsBy(visibleGroups, state.sortHistory);
  const total = visibleGroups.reduce((count, group) => count + group.visibleConnections.length, 0);
  $("connections-summary-count").textContent =
    `${total} observation${total === 1 ? "" : "s"} · ${visibleGroups.length} process${visibleGroups.length === 1 ? "" : "es"}`;
  state.visibleConnectionGroups = visibleGroups;
  const rows = visibleGroups.map((group, index) => {
    const counts = group.totals || { established: 0, ok: 0, info: 0, closed: 0 };
    const internal = counts.internal || 0;
    const external = counts.external || 0;
    const groupKey = JSON.stringify([group.pid, group.app]);
    const expanded = state.expandedConnectionGroups.has(groupKey);
    const detailRows = sortRowsBy(group.visibleConnections, state.sortHistorySub)
      .map((connection) => {
      const status = connectionStatus(connection);
      const protocol = String(connection.protocol || "—").toUpperCase();
      const observedState = String(connection.state || "—").toUpperCase();
      const lastSeenTitle = `Last observed ${fmtTime(connection.last_seen)}`;
      // duration = first seen -> last seen (or the close timestamp)
      const duration = fmtDuration(
        (connection.ended_at ?? connection.last_seen) - connection.started_at);
      return `<tr class="history-${status}"><td>${fmtTime(connection.started_at)}</td>` +
        `<td><span class="connection-status status-${status}" title="${status === "closed" ? "Closed after two missed snapshots" : ""}">` +
        `${status}</span></td><td><span class="protocol-label">${esc(protocol)}</span></td>` +
        `<td>${esc(observedState)}</td>` +
        `<td class="mono">${esc(connection.local || "—")}</td>` +
        `<td class="mono">${esc(connection.remote || "—")}</td>` +
        `<td>${geoCellHTML(connection)}</td>` +
        `<td>${duration}</td>` +
        `<td><span class="scope-label scope-${esc(connection.scope || "other")}">` +
        `${esc(connection.scope || "other")}</span></td>` +
        `<td title="${esc(lastSeenTitle)}">${fmtAgo(connection.last_seen)}</td></tr>`;
    }).join("");
    const summary = `<tr class="connection-process-row">` +
      `<td class="connection-app-cell"><button class="connection-expand" type="button" ` +
      `data-group="${esc(encodeURIComponent(groupKey))}" aria-expanded="${expanded}" ` +
      `title="${expanded ? "Hide" : "Show"} connection observations" ` +
      `aria-label="${expanded ? "Hide" : "Show"} connection observations">` +
      `${expanded ? "−" : "+"}</button><span class="connection-app">${esc(group.app)}</span></td>` +
      `<td class="mono">${esc(group.pid)}</td><td title="${esc(fmtTime(group.latestSeen))}">` +
      `${fmtAgo(group.latestSeen)}</td><td>${counts.established || 0}</td><td>${counts.ok || 0}</td>` +
      `<td>${counts.closed || 0}</td><td>${internal}</td><td>${external}</td></tr>`;
    const expandedContent = expanded
      ? `<tr class="connection-detail-row"><td colspan="8"><div class="tbl-wrap"><table>` +
        subHeadHTML(HISTORY_SUB_COLS, state.sortHistorySub) +
        `<tbody>${detailRows}</tbody></table></div></td></tr>` : "";
    return summary + expandedContent;
  }).join("");
  $("connections-list").innerHTML = visibleGroups.length
    ? `<div class="tbl-wrap connection-history-table-wrap"><table class="connection-history-table">` +
      `<colgroup><col class="connection-col-app"><col class="connection-col-pid">` +
      `<col class="connection-col-last"><col><col><col><col><col></colgroup>` +
      `<thead><tr>` +
      `<th class="sortable" data-sort="name">App name</th>` +
      `<th class="sortable" data-sort="pid">PID</th>` +
      `<th class="sortable" data-sort="last">Last active</th>` +
      `<th class="sortable" data-sort="established">Established</th>` +
      `<th class="sortable" data-sort="ok">OK</th>` +
      `<th class="sortable" data-sort="closed">Closed</th>` +
      `<th class="sortable" data-sort="internal">Internal</th>` +
      `<th class="sortable" data-sort="external">External</th></tr></thead>` +
      `<tbody>${rows}</tbody></table></div>`
    : '<div class="empty">No saved connections match the selected time range and filters.</div>';
  applySortIndicators("connections-list", state.sortHistory);
}

$("connections-list").addEventListener("click", (event) => {
  const button = event.target.closest(".connection-expand");
  if (!button) return;
  const groupKey = decodeURIComponent(button.dataset.group);
  if (state.expandedConnectionGroups.has(groupKey)) {
    state.expandedConnectionGroups.delete(groupKey);
  } else {
    state.expandedConnectionGroups.add(groupKey);
  }
  renderConnectionHistory();
});
function connectionStatus(connection) {
  if (connection.ended_at || String(connection.state || "").toUpperCase() === "CLOSED") return "closed";
  if (String(connection.protocol || "").toUpperCase() === "TCP" &&
      String(connection.state || "").toUpperCase() === "ESTABLISHED") return "established";
  if (String(connection.protocol || "").toUpperCase() === "TCP" &&
      String(connection.state || "").toUpperCase() === "LISTEN") return "ok";
  return "info";
}

function refreshConnectionAppOptions() {
  const multi = multiFilters["app-conns"];
  if (!multi) return;
  const apps = [...new Set(state.connectionHistory.map((c) => c.app).filter(Boolean))]
    .sort((a, b) => a.localeCompare(b));
  // apps picked but idle in this window stay listed (setOptions merge) so the
  // choice can be seen and unchecked
  multi.setOptions(apps.map((a) => ({ value: a, label: a })));
}

$("filter-conns").addEventListener("input", renderConnectionHistory);
$("connections-range").addEventListener("change", loadConnectionHistory);
$("refresh-conns-btn").addEventListener("click", loadConnectionHistory);
$("clear-connection-filters").addEventListener("click", () => {
  multiFilters["app-conns"].clear();
  state.scopeConns = "";
  state.protocolConns = "";
  state.statusConns = "";
  $("scope-conns").value = "";
  $("protocol-conns").value = "";
  $("status-conns").value = "";
  $("filter-conns").value = "";
  renderConnectionHistory();
});
$("scope-conns").addEventListener("change", (e) => {
  state.scopeConns = e.target.value;
  renderConnectionHistory();
});
multiFilters["app-conns"] = createMultiFilter("app-conns", {
  allLabel: "All apps", onChange: renderConnectionHistory });
$("protocol-conns").addEventListener("change", (e) => {
  state.protocolConns = e.target.value;
  renderConnectionHistory();
});
$("status-conns").addEventListener("change", (e) => {
  state.statusConns = e.target.value;
  renderConnectionHistory();
});
$("filter-live-conns").addEventListener("input", renderLiveConnections);
$("live-group").addEventListener("change", () => {
  state.liveGroupBy = $("live-group").value === "flat" ? "flat" : "app";
  renderLiveConnections();
});
// expand/collapse one app group in the live connections table
$("tbl-live-conns").addEventListener("click", (event) => {
  const button = event.target.closest(".connection-expand");
  if (!button) return;
  const key = decodeURIComponent(button.dataset.group || "");
  if (state.expandedLiveGroups.has(key)) {
    state.expandedLiveGroups.delete(key);
  } else {
    state.expandedLiveGroups.add(key);
  }
  renderLiveConnections();
});
multiFilters["app-live-conns"] = createMultiFilter("app-live-conns", {
  allLabel: "All apps", live: true, onChange: renderLiveConnections });
$("scope-live-conns").addEventListener("change", renderLiveConnections);
$("protocol-live-conns").addEventListener("change", renderLiveConnections);
$("filter-blocks").addEventListener("input", renderBlocks);
$("clear-blocks-filters").addEventListener("click", () => {
  $("filter-blocks").value = "";
  renderBlocks();
});
$("filter-dns").addEventListener("input", () => {
  renderDNSRules(state.dnsRules || []);
  renderDNSLists(state.dnsLists || []);
});
$("clear-dns-filters").addEventListener("click", () => {
  $("filter-dns").value = "";
  renderDNSRules(state.dnsRules || []);
  renderDNSLists(state.dnsLists || []);
});
$("filter-power").addEventListener("input", renderPowerTable);
multiFilters["geo-live-conns"] = createMultiFilter("geo-live-conns", {
  allLabel: "All countries", live: true,
  onChange: () => { refreshLiveCityOptions(); renderLiveConnections(); } });
multiFilters["geo-city-live-conns"] = createMultiFilter("geo-city-live-conns", {
  allLabel: "All cities", live: true, onChange: renderLiveConnections });
multiFilters["state-live-conns"] = createMultiFilter("state-live-conns", {
  allLabel: "All states", live: true, onChange: renderLiveConnections });
multiFilters["geo-countries-country"] = createMultiFilter("geo-countries-country", {
  allLabel: "All countries", onChange: renderGeoCountries });
$("geo-countries-mode").addEventListener("change", () => {
  state.countriesMode =
    $("geo-countries-mode").value === "flat" ? "flat" : "country";
  renderGeoCountries();
});
multiFilters["geo-countries-app"] = createMultiFilter("geo-countries-app", {
  allLabel: "All apps", onChange: renderGeoCountries });
$("geo-countries-active").addEventListener("change", renderGeoCountries);
$("filter-geo-countries").addEventListener("input", renderGeoCountries);
$("tbl-geo-countries").addEventListener("click", (event) => {
  const blockBtn = event.target.closest("button[data-bcc]");
  if (blockBtn) {
    const cc = blockBtn.dataset.bcc;
    const name = blockBtn.dataset.bname || cc;
    let msg = `Block ALL traffic to/from ${name} (${cc})?\n\nEvery public ` +
      `IP range of the country will be dropped in both directions — ` +
      `thousands of networks, including any site merely hosted there.`;
    if (state.ownCountry === cc) {
      msg += `\n\n⚠ ${cc} appears to be YOUR OWN country — this can cut ` +
        `your connectivity entirely.`;
    }
    if (confirm(msg + "\n\nProceed?")) {
      addBlock({ type: "country", cc, confirm: true });
    }
    return;
  }
  const button = event.target.closest(".connection-expand");
  if (!button) return;
  const key = decodeURIComponent(button.dataset.group || "");
  if (state.expandedCountryGroups.has(key)) {
    state.expandedCountryGroups.delete(key);
  } else {
    state.expandedCountryGroups.add(key);
  }
  renderGeoCountries();
});
clickSort("tbl-live-conns", state.sortLive, renderLiveConnections,
  ["app", "pid", "user", "proto", "remote", "service", "local", "geo",
   "duration", "bytes_in", "bytes_out", "state"]);
clickSort("tbl-connection-summary", state.sortConnSummary,
  renderConnectionSummary, ["proto", "state", "count"]);
clickSort("tbl-blocks", state.sortBlocks, loadBlocks,
  ["ts", "type", "target", "status", "detail"]);
clickSort("tbl-dns-rules", state.sortDnsRules, loadDNS,
  ["ts", "action", "type", "value", "domains", "detail"]);
clickSortDelegated("connections-list", state.sortHistory,
  renderConnectionHistory,
  ["name", "pid", "last", "established", "ok", "closed", "internal", "external"]);
clickSort("tbl-geo-countries", state.sortGeo, renderGeoCountries, DEST_COLS);
// sub-table (detail) sorts: clicking a detail header re-sorts every detail
// table of that parent, independent of the summary-row sort above
clickSubSort("tbl-live-conns", state.sortLiveSub, renderLiveConnections,
  LIVE_SUB_COLS.map(([key]) => key).filter(Boolean));
clickSubSort("connections-list", state.sortHistorySub, renderConnectionHistory,
  HISTORY_SUB_COLS.map(([key]) => key));
clickSubSort("tbl-sites", state.sortSitesSub, renderSites,
  [...new Set([...IP_SUB_COLS, ...SITE_SUB_COLS].map(([key]) => key))]);
clickSubSort("tbl-geo-countries", state.sortGeoSub, renderGeoCountries,
  IP_SUB_COLS.map(([key]) => key));
// expand/collapse all groups (visible groups after filtering; the buttons
// hide themselves while a table is in a flat mode)
wireGroupToggles("live-expand-all", "live-collapse-all",
  () => state.visibleLiveGroupKeys, state.expandedLiveGroups,
  renderLiveConnections);
wireGroupToggles("geo-expand-all", "geo-collapse-all",
  () => state.visibleCountryGroupKeys, state.expandedCountryGroups,
  renderGeoCountries);
wireGroupToggles("sites-expand-all", "sites-collapse-all",
  () => state.visibleSiteGroupKeys, state.expandedDestGroups, renderSites);
wireGroupToggles("history-expand-all", "history-collapse-all",
  () => (state.visibleConnectionGroups || [])
    .map((group) => JSON.stringify([group.pid, group.app])),
  state.expandedConnectionGroups, renderConnectionHistory);
// paint the default-order arrows (destination tables ship pre-sorted by ↓ In)
applySortIndicators("tbl-geo-countries", state.sortGeo);
applySortIndicators("tbl-sites", state.sortSites);
applySortIndicators("tbl-blocks", state.sortBlocks);
$("clear-geo-countries-filters").addEventListener("click", () => {
  multiFilters["geo-countries-country"].clear();
  multiFilters["geo-countries-app"].clear();
  $("geo-countries-active").checked = false;
  $("filter-geo-countries").value = "";
  renderGeoCountries();
});
$("filter-sites").addEventListener("input", renderSites);
$("scope-dest").addEventListener("change", loadDestinations);
$("sites-group").addEventListener("change", () => {
  const value = $("sites-group").value;
  state.sitesGroupBy =
    value === "app" || value === "flat" ? value : "site";
  renderSites();
});
multiFilters["sites-app"] = createMultiFilter("sites-app", {
  allLabel: "All apps", onChange: renderSites });
$("sites-active").addEventListener("change", renderSites);
clickSort("tbl-sites", state.sortSites, renderSites);
$("tbl-sites").addEventListener("click", (event) => {
  const button = event.target.closest(".connection-expand");
  if (!button) return;
  const key = decodeURIComponent(button.dataset.group || "");
  if (state.expandedDestGroups.has(key)) {
    state.expandedDestGroups.delete(key);
  } else {
    state.expandedDestGroups.add(key);
  }
  renderSites();
});
$("clear-sites-filters").addEventListener("click", () => {
  multiFilters["sites-app"].clear();
  $("sites-active").checked = false;
  $("filter-sites").value = "";
  renderSites();
});
$("clear-live-connection-filters").addEventListener("click", () => {
  $("filter-live-conns").value = "";
  $("scope-live-conns").value = "";
  $("protocol-live-conns").value = "";
  for (const id of ["app-live-conns", "geo-live-conns",
                    "geo-city-live-conns", "state-live-conns"]) {
    multiFilters[id].clear();
  }
  refreshLiveCityOptions();
  renderLiveConnections();
});
$("scope-network").addEventListener("change", (e) => {
  state.scopeNetwork = e.target.value;
  for (const tr of $("tbl-network").tBodies[0].rows) applyFilter("tbl-network", tr);
});

async function loadLiveConnections() {
  try {
    const data = await getJSON("/api/connections");
    state.liveConnections = data.connections || [];
    $("card-conns").textContent = state.liveConnections.length;
    refreshLiveAppOptions();
    refreshLiveGeoOptions();
    refreshLiveStateOptions();
    renderLiveConnections();
    renderConnectionSummary();
  } catch (error) {
    console.warn("live connections", error);
    $("tbl-live-conns").tBodies[0].innerHTML =
      `<tr><td colspan="13" class="dim">could not load live connections: ${esc(error.message)}</td></tr>`;
  }
}

function renderConnectionSummary() {
  const scope = $("scope-conn-summary")?.value || "";
  const counts = new Map();
  for (const connection of state.liveConnections || []) {
    if (scope === "internal") {
      if (connection.scope !== "lan" && connection.scope !== "loopback") continue;
    } else if (scope && connection.scope !== scope) {
      continue;
    }
    const protocol = String(connection.proto || "Other").toUpperCase();
    const stateName = String(connection.state || "Info").toUpperCase();
    const key = `${protocol}\u0000${stateName}`;
    counts.set(key, (counts.get(key) || 0) + 1);
  }
  const rows = [...counts.entries()].map(([key, count]) => {
    const [protocol, stateName] = key.split("\u0000");
    return { proto: protocol, state: stateName, count,
             sortName: protocol.toLowerCase() };
  });
  const sorted = sortRowsBy(rows, state.sortConnSummary);
  $("tbl-connection-summary").tBodies[0].innerHTML = sorted.length
    ? sorted.map((row) => {
      return `<tr><td>${esc(row.proto)}</td><td>${esc(row.state)}</td>` +
        `<td>${row.count}</td></tr>`;
    }).join("")
    : '<tr><td colspan="3" class="dim">no active endpoints</td></tr>';
}

function refreshLiveAppOptions() {
  const apps = [...new Set((state.liveConnections || []).map((c) => c.app).filter(Boolean))]
    .sort((a, b) => a.localeCompare(b));
  multiFilters["app-live-conns"].setOptions(apps.map((a) => ({ value: a, label: a })));
}

function refreshLiveStateOptions() {
  const states = [...new Set((state.liveConnections || [])
    .map((c) => NormalizeLiveConnState(c)).filter(Boolean))]
    .sort((a, b) => a.localeCompare(b));
  multiFilters["state-live-conns"].setOptions(
    states.map((s) => ({ value: s, label: s })));
}

/* Geo checkbox filters list the countries/cities currently present on live
   rows and keep the checked set across refetches while it still applies. The
   geo cache resolves asynchronously, so options appear as lookups land;
   liveNoGeo catches rows without a resolved country (pending lookup or not
   external). City options list the union of the countries picked — or all
   cities when none is picked. */
const liveNoGeo = "__nogeo__";

function refreshLiveGeoOptions() {
  const countries = new Map();
  for (const connection of state.liveConnections || []) {
    if (connection.geo_cc && !countries.has(connection.geo_cc)) {
      countries.set(connection.geo_cc, connection.geo_country || "");
    }
  }
  multiFilters["geo-live-conns"].setOptions(countryOptionList(countries, liveNoGeo));
  refreshLiveCityOptions();
}

function refreshLiveCityOptions() {
  const countries = multiFilters["geo-live-conns"].checked;
  const cities = [...new Set((state.liveConnections || [])
    .filter((c) => c.geo_city &&
      (!countries.size || countries.has(c.geo_cc)))
    .map((c) => c.geo_city))]
    .sort((a, b) => a.localeCompare(b));
  multiFilters["geo-city-live-conns"].setOptions(
    cities.map((city) => ({ value: city, label: city })));
}

/* ---- Connections by country / Sites & apps --------------------------------
   Persisted destination views: connection lifecycles from the history store
   (so closed connections still count) plus bytes accumulated per (app, IP)
   from the live per-socket counters. */

async function loadDestinations() {
  const requestId = ++state.destinationsRequest;
  try {
    const scope = $("scope-dest").value;
    const data = await getJSON(`/api/destinations?scope=${encodeURIComponent(scope)}`);
    if (requestId !== state.destinationsRequest) return;
    state.destinations = {
      countries: data.countries || [],
      sites: data.sites || [],
      apps: data.apps || [],
      scope: data.scope ?? scope,
    };
    refreshGeoCountriesCountryOptions();
    refreshGeoCountriesAppOptions();
    refreshSitesAppOptions();
    refreshBlockCountryOptions();
    renderGeoCountries();
    renderSites();
  } catch (error) {
    if (requestId !== state.destinationsRequest) return;
    console.warn("destinations", error);
    $("tbl-geo-countries").tBodies[0].innerHTML =
      `<tr><td colspan="9" class="dim">could not load destinations: ${esc(error.message)}</td></tr>`;
  }
}

function refreshGeoCountriesCountryOptions() {
  const countries = new Map();
  for (const row of state.destinations.countries) {
    if (row.cc && !countries.has(row.cc)) countries.set(row.cc, row.country || "");
  }
  multiFilters["geo-countries-country"].setOptions(
    countryOptionList(countries, liveNoGeo));
}

function refreshGeoCountriesAppOptions() {
  const apps = new Set();
  for (const row of state.destinations.countries) {
    (row.apps || []).forEach((a) => apps.add(a));
  }
  multiFilters["geo-countries-app"].setOptions(
    [...apps].sort((a, b) => a.localeCompare(b))
      .map((a) => ({ value: a, label: a })));
}

function refreshSitesAppOptions() {
  const apps = [...new Set((state.destinations.apps || [])
    .map((a) => a.app))].sort((a, b) => a.localeCompare(b));
  multiFilters["sites-app"].setOptions(
    apps.map((a) => ({ value: a, label: a })));
}

/* ---- column sorting (click a header: numeric columns start descending,
   text columns ascending; the arrow rides on the active header) ---------- */


function sortValueOf(row, col) {
  switch (col) {
    case "name": return String(row.sortName ?? row.app ?? row.host ??
      row.ip ?? "").toLowerCase();
    case "apps":
      if (typeof row.apps === "number") return row.apps; // sites count in app mode
      return (row.apps || []).join(", ").toLowerCase();
    // live-connection columns
    case "app": return String(row.app ?? "").toLowerCase();
    case "pid": {
      const n = Number(row.pid);
      return Number.isFinite(n) && String(row.pid).trim() !== "" ? n : row.pid;
    }
    case "user": return String(row.user ?? "").toLowerCase();
    case "proto": return String(row.proto ?? "").toUpperCase();
    case "remote": return String(row.remote_ip ?? row.remote ?? "").toLowerCase();
    case "service": return String(row.service ?? row.host ?? "").toLowerCase();
    case "local": return String(row.local_ip ?? row.local ?? "").toLowerCase();
    case "geo": return String(row.geo_cc ?? row.cc ?? "").toLowerCase();
    case "duration": return row.first_seen; // cumulative age: smaller = newer
    case "state": return String(row.state ?? "").toLowerCase();
    // blocks columns
    case "ts": return row.ts;
    case "expires": return row.expires_at ?? 0;
    case "action": return String(row.action ?? "block").toLowerCase();
    case "type": return String(row.type ?? "").toLowerCase();
    case "target": return String(row.value ?? "").toLowerCase();
    case "status": return String(row.status ?? "").toLowerCase();
    case "detail": return String(row.status_detail ?? "").toLowerCase();
    // report view columns
    case "bytes_total": return (row.bytes_in ?? 0) + (row.bytes_out ?? 0);
    case "day": return String(row.day ?? "");
    case "sessions": return row.sessions ?? 0;
    // site-visit session columns
    case "vstarted": return row.started;
    case "vended": return row.endedNum ?? row.last;
    // connection-history group columns
    case "last": return row.latestSeen;
    case "established": return row.totals?.established ?? 0;
    case "ok": return row.totals?.ok ?? 0;
    case "closed": return row.totals?.closed ?? 0;
    case "internal": return row.totals?.internal ?? 0;
    case "external": return row.totals?.external ?? 0;
    case "count": return row.count ?? 0;
    // detail (sub-table) rows: saved connection observations
    case "started": return row.started_at;
    case "status": return connectionStatus(row);
    case "protocol": return String(row.protocol ?? "").toUpperCase();
    case "duration_secs": {
      const v = (row.ended_at ?? row.last_seen) - row.started_at;
      return Number.isFinite(v) ? v : null;
    }
    case "scope": return String(row.scope ?? "").toLowerCase();
    default: return row[col];
  }
}

function cmpSortValues(a, b) {
  if (a == null || b == null) return a == null && b == null ? 0 : a == null ? 1 : -1;
  if (typeof a === "number" && typeof b === "number") return a - b;
  return String(a).localeCompare(String(b));
}

function sortRowsBy(rows, sort) {
  if (!sort.col) return rows;
  const dir = sort.dir;
  return [...rows].sort((a, b) => {
    const va = sortValueOf(a, sort.col);
    const vb = sortValueOf(b, sort.col);
    // rows without the value (e.g. bytes omitted) always sink to the bottom
    if (va == null || vb == null) {
      return va == null && vb == null ? 0 : va == null ? 1 : -1;
    }
    return dir * cmpSortValues(va, vb);
  });
}

function clickSort(tableId, sortState, rerender, cols) {
  const allowed = cols || DEST_COLS;
  $(tableId).tHead.addEventListener("click", (event) => {
    const th = event.target.closest("th.sortable");
    if (!th) return;
    applySortClick(th, sortState, allowed);
    applySortIndicators(tableId, sortState);
    rerender();
  });
}

// clickSortDelegated is clickSort for tables whose thead is regenerated on
// every render (the connection history groups) — the listener lives on the
// stable container instead. Sub-table headers (th.sub-sortable) carry their
// own sort and are skipped here.
function clickSortDelegated(containerId, sortState, rerender, cols) {
  $(containerId).addEventListener("click", (event) => {
    const th = event.target.closest("th.sortable");
    if (!th || th.classList.contains("sub-sortable")) return;
    const col = th.dataset.sort;
    if (!cols.includes(col)) return;
    applySortClick(th, sortState, cols);
    applySortIndicators(containerId, sortState);
    rerender();
  });
}

function applySortClick(th, sortState, allowed) {
  const col = th.dataset.sort;
  if (!allowed.includes(col)) return false;
  if (sortState.col === col) {
    sortState.dir = -sortState.dir;
  } else {
    sortState.col = col;
    sortState.dir = NUMERIC_SORT_COLS.has(col) ? -1 : 1;
  }
  return true;
}

// applySortIndicators paints the ▲/▼ on the sorted header of a table (and
// clears the rest) — also used to show a table's default order at load.
// Sub-table headers paint their own arrows inline (they are rebuilt on
// every render), so they are excluded here.
function applySortIndicators(root, sort) {
  const el = typeof root === "string" ? $(root) : root;
  if (!el) return;
  el.querySelectorAll("th.sortable:not(.sub-sortable)").forEach((th) => {
    if (th.dataset.sort === sort.col) {
      th.dataset.dir = sort.dir === 1 ? "asc" : "desc";
    } else {
      delete th.dataset.dir;
    }
  });
}

/* ---- sub-table sorting: the detail tables inside an expanded group (IPs
   under a site, sites under an app, observations under a process, …) toggle
   asc/desc on their own headers — one shared sort per parent table,
   independent of the summary-row sort. The headers are rebuilt on every
   render, so the arrow is painted inline and clicks are delegated to the
   stable table/container. */
function subHeadHTML(cols, sort) {
  const cells = cols.map(([key, label]) => {
    if (!key) return `<th>${label}</th>`;
    const dir = sort.col === key ? ` data-dir="${sort.dir === 1 ? "asc" : "desc"}"` : "";
    return `<th class="sortable sub-sortable" data-sort="${key}"${dir}>${label}</th>`;
  }).join("");
  return `<thead><tr>${cells}</tr></thead>`;
}

function clickSubSort(targetId, sortState, rerender, cols) {
  $(targetId).addEventListener("click", (event) => {
    const th = event.target.closest("th.sub-sortable");
    if (!th) return;
    if (!applySortClick(th, sortState, cols)) return;
    rerender();
  });
}

/* Expand all / collapse all for the groupable tables. Expand affects the
   groups currently visible after filtering (each render stashes their
   keys in state); collapse clears the whole set. The buttons hide while a
   table is in a flat (ungrouped) mode. */
function wireGroupToggles(expandId, collapseId, keySource, expandedSet, rerender) {
  $(expandId).addEventListener("click", () => {
    for (const key of keySource()) expandedSet.add(key);
    rerender();
  });
  $(collapseId).addEventListener("click", () => {
    expandedSet.clear();
    rerender();
  });
}

function setGroupTogglesVisible(expandId, collapseId, visible) {
  $(expandId).hidden = !visible;
  $(collapseId).hidden = !visible;
}

function countryCellHTML(row) {
  if (!row.cc) return '<span class="geo-cell dim" title="geo lookup pending">…</span>';
  const tip = [row.country, row.org].filter(Boolean).join(" · ");
  return `<span class="geo-cell"${tip ? ` title="${esc(tip)}"` : ""}>` +
    `${flagImgHTML(row.cc)} ${esc(row.cc)}` +
    (row.country ? ` ${esc(row.country)}` : "") + "</span>";
}

function activeCellHTML(count) {
  return count ? String(count) : '<span class="dim">—</span>';
}

function bytesCellHTML(total) {
  return total ? fmtBytes(total) : '<span class="dim">—</span>';
}

function lastSeenCellHTML(ts) {
  if (!ts) return '<span class="dim">—</span>';
  return `<span title="${esc(fmtTime(ts))}">${fmtAgo(ts)}</span>`;
}

/* Connections by country: grouped mode rolls the per-IP rows up into one
   summary row per country (expand for the IPs — some users prefer the flat
   list, which is the other mode); flat mode is one row per IP. */
function countryBlockBtnHTML(cc) {
  return ` <button class="mini-btn" data-bcc="${esc(cc)}" ` +
    `data-bname="${esc(blockCountryLabel(cc))}" title="block all traffic ` +
    `to/from ${esc(cc)}" aria-label="block all traffic to/from ${esc(cc)}">&#9940;</button>`;
}

/* name for an IP row: geo/rDNS hostname when known, else the owning org,
   else the bare IP (title always carries the IP so nothing is hidden) */
function ipNameCellHTML(row) {
  const tip = [row.ip, row.reverse, row.org].filter(Boolean).join(" · ");
  if (row.reverse && row.reverse !== row.ip) {
    return `<span title="${esc(tip)}">${esc(row.reverse)}</span> ` +
      `<span class="dest-domain mono">${esc(row.ip)}</span>`;
  }
  const orgTag = row.org ? ` <span class="dest-domain">${esc(row.org)}</span>` : "";
  return `<span class="mono" title="${esc(tip)}">${esc(row.ip)}</span>${orgTag}`;
}

function countryFlatRowHTML(row) {
  return `<tr><td>${countryCellHTML(row)}${row.cc ? countryBlockBtnHTML(row.cc) : ""}</td>` +
    `<td>${ipNameCellHTML(row)}${freshBadge(row.first_seen)}</td>` +
    `<td class="dim">${esc((row.apps || []).join(", ") || "—")}</td>` +
    `<td>${row.connections || 0}</td>` +
    `<td>${activeCellHTML(row.open)}</td>` +
    `<td class="dim" title="summed across connection lifecycles">${fmtDuration(row.seconds || 0)}</td>` +
    `<td class="mono">${bytesCellHTML(row.bytes_in)}</td>` +
    `<td class="mono">${bytesCellHTML(row.bytes_out)}</td>` +
    `<td class="dim">${lastSeenCellHTML(row.last_seen)}</td></tr>`;
}

/* per-IP detail row inside an expanded country (Connections by country) or
   site (Sites & apps) group — columns mirror IP_SUB_COLS */
function ipSubRowHTML(row) {
  return `<tr><td>${countryCellHTML(row)}</td>` +
    `<td>${ipNameCellHTML(row)}${freshBadge(row.first_seen)}</td>` +
    `<td class="dim">${esc((row.apps || []).join(", ") || "—")}</td>` +
    `<td>${row.connections || 0}</td>` +
    `<td>${activeCellHTML(row.open)}</td>` +
    `<td class="dim" title="summed across connection lifecycles">${fmtDuration(row.seconds || 0)}</td>` +
    `<td class="mono">${bytesCellHTML(row.bytes_in)}</td>` +
    `<td class="mono">${bytesCellHTML(row.bytes_out)}</td>` +
    `<td class="dim">${lastSeenCellHTML(row.last_seen)}</td></tr>`;
}

function renderGeoCountries() {
  const countrySel = multiFilters["geo-countries-country"].checked;
  const appSel = multiFilters["geo-countries-app"].checked;
  const activeOnly = $("geo-countries-active").checked;
  const query = $("filter-geo-countries").value.trim().toLowerCase();
  const rows = (state.destinations.countries || []).filter((row) => {
    if (countrySel.size &&
        !(row.cc ? countrySel.has(row.cc) : countrySel.has(liveNoGeo))) {
      return false;
    }
    if (appSel.size && !(row.apps || []).some((a) => appSel.has(a))) return false;
    if (activeOnly && !row.open) return false;
    return !query || JSON.stringify(row).toLowerCase().includes(query);
  });

  const body = $("tbl-geo-countries").tBodies[0];
  if (state.countriesMode === "flat") {
    setGroupTogglesVisible("geo-expand-all", "geo-collapse-all", false);
    body.innerHTML = sortRowsBy(rows, state.sortGeo)
      .map((row) => countryFlatRowHTML(row)).join("") ||
      '<tr><td colspan="9" class="dim">no external destinations match these filters</td></tr>';
    const total = state.destinations.countries.length;
    $("geo-countries-count").textContent =
      `${rows.length} of ${total} IP${total === 1 ? "" : "s"}`;
    return;
  }
  setGroupTogglesVisible("geo-expand-all", "geo-collapse-all", true);

  // grouped: one summary row per country, expandable to a sortable IP table
  const groups = new Map();
  for (const row of rows) {
    const key = row.cc || "__nogeo__";
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(row);
  }
  const aggregates = sortRowsBy([...groups.entries()].map(([cc, group]) => {
    const agg = {
      cc: cc === "__nogeo__" ? "" : cc,
      country: cc === "__nogeo__" ? "" : group[0].country,
      sortName: (cc === "__nogeo__" ? "" :
        group[0].country || cc).toLowerCase() || "no geo",
      ip: group.length, // "Remote IP" column sorts by IP count when grouped
      ips: group.length,
      connections: 0, open: 0, seconds: 0, bytes_in: 0, bytes_out: 0,
      last_seen: 0, apps: new Set(), ip_rows: group,
    };
    for (const r of group) {
      agg.connections += r.connections || 0;
      agg.open += r.open || 0;
      agg.seconds += r.seconds || 0;
      agg.bytes_in += r.bytes_in || 0;
      agg.bytes_out += r.bytes_out || 0;
      if (r.last_seen > agg.last_seen) agg.last_seen = r.last_seen;
      (r.apps || []).forEach((a) => agg.apps.add(a));
    }
    agg.apps = [...agg.apps];
    return agg;
  }), state.sortGeo);
  state.visibleCountryGroupKeys =
    aggregates.map((agg) => `country\u0000${agg.cc || "__nogeo__"}`);

  body.innerHTML = aggregates.map((agg) => {
    const key = `country\u0000${agg.cc || "__nogeo__"}`;
    const expanded = state.expandedCountryGroups.has(key);
    const expandButton = `<button class="connection-expand" type="button" ` +
      `data-group="${esc(encodeURIComponent(key))}" aria-expanded="${expanded}" ` +
      `title="${expanded ? "Hide" : "Show"} the IPs of this country" ` +
      `aria-label="${expanded ? "Hide" : "Show"} IPs">${expanded ? "−" : "+"}</button>`;
    const appsShown = agg.apps.slice(0, 3).join(", ") +
      (agg.apps.length > 3 ? ` +${agg.apps.length - 3}` : "");
    const summary = `<tr class="connection-process-row">` +
      `<td class="connection-app-cell">${expandButton}${countryCellHTML(agg)}${agg.cc ? countryBlockBtnHTML(agg.cc) : ""}</td>` +
      `<td class="mono" title="${esc(agg.ip_rows.map((r) => r.ip).join("\n"))}">${agg.ips} IP${agg.ips === 1 ? "" : "s"}</td>` +
      `<td class="dim" title="${esc(agg.apps.join(", "))}">${esc(appsShown || "—")}</td>` +
      `<td>${agg.connections}</td>` +
      `<td>${activeCellHTML(agg.open)}</td>` +
      `<td class="dim" title="summed across connection lifecycles">${fmtDuration(agg.seconds)}</td>` +
      `<td class="mono">${bytesCellHTML(agg.bytes_in)}</td>` +
      `<td class="mono">${bytesCellHTML(agg.bytes_out)}</td>` +
      `<td class="dim">${lastSeenCellHTML(agg.last_seen)}</td></tr>`;
    const details = expanded
      ? `<tr class="connection-detail-row"><td colspan="9"><div class="tbl-wrap"><table>` +
        subHeadHTML(IP_SUB_COLS, state.sortGeoSub) +
        `<tbody>${sortRowsBy(agg.ip_rows, state.sortGeoSub)
          .map(ipSubRowHTML).join("")}</tbody></table></div></td></tr>`
      : "";
    return summary + details;
  }).join("") ||
    '<tr><td colspan="9" class="dim">no external destinations match these filters</td></tr>';

  const allRows = state.destinations.countries;
  const allCountries = new Set(allRows.map((r) => r.cc || "__nogeo__")).size;
  $("geo-countries-count").textContent = `${aggregates.length} of ${allCountries} countr${allCountries === 1 ? "y" : "ies"} · ${rows.length} IP${rows.length === 1 ? "" : "s"}`;
}

/* Sites & apps rows mirror the connection history panel: one summary row
   per group (site or app) with a +/− expand revealing the detail rows —
   per-IP under a site, per-site under an app. Grouping key lives in
   state.sitesGroupBy; expanded groups survive re-renders in a Set. */
function siteNameHTML(group) {
  const name = group.label || group.host;
  const domainTag = group.label && group.label !== group.host
    ? `<span class="dest-domain">${esc(group.host)}</span>` : "";
  return `<span class="connection-app">${esc(name)}</span>${domainTag}${freshBadge(group.first_seen)}`;
}

function renderSites() {
  const groupBy = state.sitesGroupBy; // site | app | flat
  const appSel = multiFilters["sites-app"].checked;
  const activeOnly = $("sites-active").checked;
  const query = $("filter-sites").value.trim().toLowerCase();
  const matches = (text) => !query || String(text).toLowerCase().includes(query);

  const body = $("tbl-sites").tBodies[0];
  let html = "";
  let visible = 0;

  if (groupBy === "flat") {
    // one row per app + site — for users who prefer no expand/collapse
    setGroupTogglesVisible("sites-expand-all", "sites-collapse-all", false);
    let rows = [];
    for (const app of state.destinations.apps || []) {
      for (const sub of app.sites || []) {
        rows.push({
          app: app.app, sortName: (sub.label || sub.host || "").toLowerCase(),
          host: sub.host, label: sub.label, ips: sub.ips,
          connections: sub.connections, open: sub.open, seconds: sub.seconds,
          bytes_in: sub.bytes_in, bytes_out: sub.bytes_out,
          last_seen: sub.last_seen, first_seen: sub.first_seen,
        });
      }
    }
    rows = rows.filter((row) => {
      if (appSel.size && !appSel.has(row.app)) return false;
      if (activeOnly && !row.open) return false;
      return !query || matches(row.host) || matches(row.label) || matches(row.app);
    });
    rows = sortRowsBy(rows, state.sortSites);
    visible = rows.length;
    html = rows.map((row) =>
      `<tr><td>${siteNameHTML(row)}</td>` +
      `<td class="dim">${esc(row.app)}</td>` +
      `<td>${row.ips || 0}</td>` +
      `<td>${row.connections || 0}</td>` +
      `<td>${activeCellHTML(row.open)}</td>` +
      `<td class="dim" title="summed across connection lifecycles">${fmtDuration(row.seconds || 0)}</td>` +
      `<td class="mono" title="per-socket TCP counters">${bytesCellHTML(row.bytes_in)}</td>` +
      `<td class="mono" title="per-socket TCP counters">${bytesCellHTML(row.bytes_out)}</td>` +
      `<td class="dim">${lastSeenCellHTML(row.last_seen)}</td></tr>`).join("");
  } else {
    setGroupTogglesVisible("sites-expand-all", "sites-collapse-all", true);
    const groups = [];
    for (const site of state.destinations.sites || []) {
      if (groupBy !== "site") continue;
      if (appSel.size && !(site.apps || []).some((a) => appSel.has(a))) continue;
      if (activeOnly && !site.open) continue;
      const children = (site.ip_rows || []).filter((row) =>
        matches(row.ip) || matches((row.apps || []).join(" ")) || matches(site.host));
      const groupText = `${site.host} ${site.label || ""} ${(site.apps || []).join(" ")}`;
      if (query && !matches(groupText) && children.length === 0) continue;
      groups.push({
        key: `site\u0000${site.host}`,
        summary: { ...site, sortName: (site.label || site.host || "").toLowerCase() },
        // spread the stats onto the wrapper: the sort reads them at the top
        // level (ips, connections, seconds, bytes_in, ...)
        ...site, sortName: (site.label || site.host || "").toLowerCase(),
        isSite: true, children,
      });
    }
    for (const app of state.destinations.apps || []) {
      if (groupBy !== "app") continue;
      if (appSel.size && !appSel.has(app.app)) continue;
      if (activeOnly && !app.open) continue;
      const children = (app.sites || []).filter((site) =>
        matches(site.host) || matches(site.label) || matches(app.app));
      if (query && !matches(app.app) && children.length === 0) continue;
      const summary = {
        app: app.app, sortName: app.app.toLowerCase(),
        apps: (app.sites || []).length, // "Apps / sites" column sorts by this
        ips: (app.sites || []).reduce((n, s) => n + (s.ips || 0), 0),
        connections: app.connections, open: app.open, seconds: app.seconds,
        bytes_in: app.bytes_in, bytes_out: app.bytes_out,
        bytes_in_local: app.bytes_in_local, bytes_out_local: app.bytes_out_local,
        last_seen: app.last_seen, sites: app.sites || [],
      };
      groups.push({
        key: `app\u0000${app.app}`,
        summary,
        ...summary, // top-level stats for the sort
        isSite: false, children,
      });
    }
    const sorted = sortRowsBy(groups, state.sortSites);
    visible = sorted.length;
    state.visibleSiteGroupKeys = sorted.map(({ key }) => key);
    html = sorted.map(({ key, summary, isSite, children }) => {
      const expanded = state.expandedDestGroups.has(key);
      const name = isSite ? siteNameHTML(summary) :
        `<span class="connection-app">${esc(summary.app)}</span>`;
      const secondCell = isSite
        ? `<td class="dim">${esc((summary.apps || []).join(", ") || "—")}</td>`
        : `<td class="dim">${(summary.apps || 0)} site${summary.apps === 1 ? "" : "s"}</td>`;
      const ipCount = summary.ips || 0;
      const expandButton = `<button class="connection-expand" type="button" ` +
        `data-group="${esc(encodeURIComponent(key))}" aria-expanded="${expanded}" ` +
        `title="${expanded ? "Hide" : "Show"} ${isSite ? "IPs" : "sites"}" ` +
        `aria-label="${expanded ? "Hide" : "Show"} ${isSite ? "IPs" : "sites"}">` +
        `${expanded ? "−" : "+"}</button>`;
      // on the All lens the app bytes are process totals (include local
      // traffic) — show the loopback+LAN share so the headline can't be
      // mistaken for internet usage; scoped lenses are socket-attributed
      const scoped = !!state.destinations.scope;
      const bytesTitle = isSite
        ? 'title="per-socket TCP counters"'
        : scoped
          ? 'title="per-socket TCP counters (scoped lens)"'
          : 'title="per-process totals (TCP+UDP) — includes local loopback/LAN traffic; the +local suffix shows that share"';
      const localSuffix = (inOut) => {
        if (scoped || inOut <= 0) return "";
        return ` <span class="dim">+${esc(fmtBytes(inOut))} local</span>`;
      };
      const summaryRow = `<tr class="connection-process-row">` +
        `<td class="connection-app-cell">${expandButton}${name}</td>` +
        secondCell +
        `<td>${ipCount}</td>` +
        `<td>${summary.connections || 0}</td>` +
        `<td>${activeCellHTML(summary.open)}</td>` +
        `<td class="dim" title="summed across connection lifecycles">${fmtDuration(summary.seconds || 0)}</td>` +
        `<td class="mono" ${bytesTitle}>${bytesCellHTML(summary.bytes_in)}${localSuffix((summary.bytes_in_local || 0) + (summary.bytes_out_local || 0))}</td>` +
        `<td class="mono" ${bytesTitle}>${bytesCellHTML(summary.bytes_out)}</td>` +
        `<td class="dim">${lastSeenCellHTML(summary.last_seen)}</td></tr>`;

      let detailRowsHTML = "";
      let detailCols;
      if (isSite) {
        detailCols = IP_SUB_COLS;
        detailRowsHTML = sortRowsBy(children, state.sortSitesSub)
          .map(ipSubRowHTML).join("");
      } else {
        detailCols = SITE_SUB_COLS;
        detailRowsHTML = sortRowsBy(children, state.sortSitesSub).map((sub) =>
          `<tr><td>${siteNameHTML(sub)}</td>` +
          `<td>${sub.ips || 0}</td>` +
          `<td>${sub.connections || 0}</td>` +
          `<td>${activeCellHTML(sub.open)}</td>` +
          `<td class="dim">${fmtDuration(sub.seconds || 0)}</td>` +
          `<td class="mono" title="per-socket TCP counters">${bytesCellHTML(sub.bytes_in)}</td>` +
          `<td class="mono" title="per-socket TCP counters">${bytesCellHTML(sub.bytes_out)}</td>` +
          `<td class="dim">${lastSeenCellHTML(sub.last_seen)}</td></tr>`).join("");
      }
      const detail = expanded
        ? `<tr class="connection-detail-row"><td colspan="9"><div class="tbl-wrap"><table>` +
          subHeadHTML(detailCols, state.sortSitesSub) +
          `<tbody>${detailRowsHTML}</tbody></table></div></td></tr>`
        : "";
      return summaryRow + detail;
    }).join("");
  }

  body.innerHTML = html ||
    '<tr><td colspan="9" class="dim">no sites match these filters</td></tr>';
  const unit = groupBy === "site" ? "site"
    : groupBy === "app" ? "app" : "destination";
  const total = groupBy === "site"
    ? state.destinations.sites.length
    : groupBy === "app" ? state.destinations.apps.length
    : (state.destinations.apps || []).reduce((n, a) => n + (a.sites || []).length, 0);
  $("sites-count").textContent =
    `${visible} of ${total} ${unit}${total === 1 ? "" : "s"}`;
}

function connectionScope(connection) {
  if (connection.scope === "external") return "external";
  if (connection.scope === "lan" || connection.scope === "loopback") return "internal";
  return "other";
}

// Mirrors the backend's connStateAliases (netstate.go): collapses each
// platform's spelling onto one canonical name so the state dropdown groups
// rows consistently even if a raw spelling slips through un-normalised.
const liveConnStateAliases = {
  ESTAB: "ESTABLISHED", SYNSENT: "SYN_SENT", SYNRCVD: "SYN_RECV",
  SYNRECV: "SYN_RECV", SYNRECEIVED: "SYN_RECV", FINWAIT1: "FIN_WAIT_1",
  FINWAIT2: "FIN_WAIT_2", CLOSEWAIT: "CLOSE_WAIT", LASTACK: "LAST_ACK",
  TIMEWAIT: "TIME_WAIT",
};

function NormalizeLiveConnState(connection) {
  const raw = String(connection.state || "").toUpperCase();
  if (!raw) return "";
  return liveConnStateAliases[raw.replace(/[-_]/g, "")] || raw;
}

/* one flat live-connection row (used by the flat list and by the detail
   tables inside expanded app groups) */
function liveConnRowHTML(connection) {
  const remote = endpoint(connection.remote_ip, connection.remote_port);
  const local = endpoint(connection.local_ip, connection.local_port);
  const blockButton = connection.remote_ip
    ? `<button class="mini-btn" data-btype="ip" data-bip="${esc(connection.remote_ip)}" ` +
      `title="block all traffic to/from ${esc(connection.remote_ip)}" ` +
      `aria-label="block all traffic to/from ${esc(connection.remote_ip)}">&#9940;</button>` : "";  const allowButton = connection.remote_ip
    ? `<button class="mini-btn allow-btn" data-btype="allowip" data-aip="${esc(connection.remote_ip)}" ` +
      `title="allow all traffic to/from ${esc(connection.remote_ip)} (overrides block rules)" ` +
      `aria-label="allow all traffic to/from ${esc(connection.remote_ip)}">&#9989;</button>` : "";
  const appButton = connection.app
    ? `<button class="mini-btn" data-btype="app" data-bapp="${esc(connection.app)}" ` +
      `data-bpid="${esc(connection.pid ?? "")}" title="block this app" ` +
      `aria-label="block the app ${esc(connection.app)}">&#128683;</button>` : "";
  const duration = connection.first_seen == null
    ? '<span class="dim">—</span>'
    : `<span class="conn-duration" data-first-seen="${Number(connection.first_seen)}">…</span>`;
  return `<tr><td>${esc(connection.app || "Unknown")}</td>` +
    `<td>${esc(connection.pid ?? "—")}</td><td>${esc(connection.user || "—")}</td>` +
    `<td>${esc(String(connection.proto || "—").toUpperCase())}</td>` +
    `<td class="mono">${esc(remote || "—")} ` +
      `<span class="scope scope-${esc(connection.scope || "other")}">${esc(connection.scope === "lan" || connection.scope === "loopback" ? connection.scope : connectionScope(connection))}</span>${freshBadge(connection.dest_first_seen)}</td>` +
    `<td class="dim">${esc(connection.service || "")}` +
    `${connection.host ? ` · ${esc(connection.host)}` :
      connection.geo_reverse ? ` · ${esc(connection.geo_reverse)}` :
      connection.geo_org ? ` · ${esc(connection.geo_org)}` : ""}</td>` +
    `<td class="mono dim">${esc(local || "—")}</td>` +
    `<td>${geoCellHTML(connection)}</td>` +
    `<td class="dim">${duration}</td>` +
    `<td class="mono">${connection.bytes_in == null ? "—" : fmtBytes(connection.bytes_in)}</td>` +
    `<td class="mono">${connection.bytes_out == null ? "—" : fmtBytes(connection.bytes_out)}</td>` +
    `<td class="dim">${esc(connection.state || "—")}</td>` +
    `<td class="blockcell">${dnsBlockBtnHtml(connection)}${blockButton}${allowButton}${appButton}</td></tr>`;
}

/* compact cell text: the first items joined, then "+N" for the rest */
function joinLimited(items, max) {
  if (!items.length) return "";
  const shown = items.slice(0, max).join(" · ");
  return items.length > max ? `${shown} +${items.length - max}` : shown;
}

/* app-level block button for a grouped live-connections summary row */
function appBlockBtnHTML(group) {
  return `<button class="mini-btn" data-btype="app" data-bapp="${esc(group.app)}" ` +
    `data-bpid="${esc(group.pids[0] ?? "")}" title="block this app" ` +
    `aria-label="block the app ${esc(group.app)}">&#128683;</button>`;
}

function renderLiveConnections() {
  const query = $("filter-live-conns").value.trim().toLowerCase();
  const appSel = multiFilters["app-live-conns"].checked;
  const scope = $("scope-live-conns").value;
  const geoSel = multiFilters["geo-live-conns"].checked;
  const citySel = multiFilters["geo-city-live-conns"].checked;
  const stateSel = multiFilters["state-live-conns"].checked;
  const rows = (state.liveConnections || []).filter((connection) => {
    if (appSel.size && !appSel.has(connection.app)) return false;
    // "lan"/"loopback" match the raw ClassifyIP scope; "internal" keeps the
    // collapsed meaning (either of the two)
    if (scope && (scope === "internal"
        ? connectionScope(connection) !== "internal"
        : connection.scope !== scope)) return false;
    const protoSel = $("protocol-live-conns").value;
    if (protoSel && String(connection.proto || "").toUpperCase() !== protoSel) return false;
    if (geoSel.size &&
        !(connection.geo_cc ? geoSel.has(connection.geo_cc)
                            : geoSel.has(liveNoGeo))) {
      return false;
    }
    if (citySel.size && !citySel.has(connection.geo_city)) return false;
    if (stateSel.size &&
        !stateSel.has(NormalizeLiveConnState(connection))) return false;
    return !query || JSON.stringify(connection).toLowerCase().includes(query);
  });
  const body = $("tbl-live-conns").tBodies[0];
  if (state.liveGroupBy !== "app") {
    setGroupTogglesVisible("live-expand-all", "live-collapse-all", false);
    body.innerHTML = sortRowsBy(rows, state.sortLive).map(liveConnRowHTML).join("") ||
      '<tr><td colspan="13" class="dim">no live connections match these filters</td></tr>';
    tickConnectionDurations();
    return;
  }

  // grouped by app name: one summary row per app with rolled-up counts, the
  // app's connections in an expandable detail table
  const groups = new Map();
  for (const connection of rows) {
    const name = connection.app || "Unknown";
    if (!groups.has(name)) groups.set(name, []);
    groups.get(name).push(connection);
  }
  const groupRows = [...groups.entries()].map(([name, conns]) => {
    const distinct = (pick) =>
      [...new Set(conns.map(pick).filter(Boolean))];
    const pids = distinct((c) => String(c.pid ?? ""));
    const users = distinct((c) => c.user);
    const protos = distinct((c) => String(c.proto || "").toUpperCase());
    const services = distinct((c) => String(c.service || c.host || "").trim());
    const remotes = distinct((c) => c.remote_ip);
    const ccs = distinct((c) => c.geo_cc);
    const states = distinct((c) => NormalizeLiveConnState(c) ||
      String(c.state || "").toUpperCase());
    let bytesIn = 0, bytesOut = 0, firstSeen = null;
    for (const c of conns) {
      bytesIn += c.bytes_in || 0;
      bytesOut += c.bytes_out || 0;
      if (c.first_seen != null &&
          (firstSeen == null || c.first_seen < firstSeen)) firstSeen = c.first_seen;
    }
    return {
      key: name, app: name, conns, pids, users, protos, services, remotes, ccs, states,
      // rolled-up sort values for the main header clicks
      pid: pids.length,            // PID column sorts by process count
      user: users.join(", "),
      proto: protos.join(" · "),
      remote_ip: remotes.length,   // Remote shows the connection count
      service: services.join(" · "),
      geo_cc: ccs.join(","),
      state: states.join(" · "),
      first_seen: firstSeen, bytes_in: bytesIn, bytes_out: bytesOut,
    };
  });
  state.visibleLiveGroupKeys = groupRows.map((group) => group.key);
  setGroupTogglesVisible("live-expand-all", "live-collapse-all", true);
  body.innerHTML = sortRowsBy(groupRows, state.sortLive).map((group) => {
    const expanded = state.expandedLiveGroups.has(group.key);
    const expandButton = `<button class="connection-expand" type="button" ` +
      `data-group="${esc(encodeURIComponent(group.key))}" aria-expanded="${expanded}" ` +
      `title="${expanded ? "Hide" : "Show"} the connections of this app" ` +
      `aria-label="${expanded ? "Hide" : "Show"} connections">${expanded ? "−" : "+"}</button>`;
    const pidLabel = group.pids.length > 1
      ? `${group.pids.length} pids` : (group.pids[0] || "—");
    const flags = group.ccs.slice(0, 4).map(flagImgHTML).join(" ");
    const duration = group.first_seen == null
      ? '<span class="dim">—</span>'
      : `<span class="conn-duration" data-first-seen="${Number(group.first_seen)}">…</span>`;
    const summary = `<tr class="connection-process-row">` +
      `<td class="connection-app-cell">${expandButton}` +
      `<span class="connection-app">${esc(group.app)}</span></td>` +
      `<td class="mono" title="${esc(group.pids.join(", "))}">${esc(pidLabel)}</td>` +
      `<td class="dim" title="${esc(group.users.join(", "))}">${esc(joinLimited(group.users, 2)) || "—"}</td>` +
      `<td class="dim">${esc(joinLimited(group.protos, 3)) || "—"}</td>` +
      `<td title="${group.conns.length} connection${group.conns.length === 1 ? "" : "s"} · ` +
      `${group.remotes.length} remote endpoint${group.remotes.length === 1 ? "" : "s"}">` +
      `<span class="conn-count">${group.conns.length}</span> <span class="dim">conn</span></td>` +
      `<td class="dim" title="${esc(group.services.join(" · "))}">${esc(joinLimited(group.services, 2)) || "—"}</td>` +
      `<td class="dim">—</td>` +
      `<td title="${esc(group.ccs.join(", "))}">${flags || '<span class="dim">—</span>'}</td>` +
      `<td class="dim">${duration}</td>` +
      `<td class="mono">${group.bytes_in ? fmtBytes(group.bytes_in) : "—"}</td>` +
      `<td class="mono">${group.bytes_out ? fmtBytes(group.bytes_out) : "—"}</td>` +
      `<td class="dim" title="${esc(group.states.join(", "))}">${esc(joinLimited(group.states, 2)) || "—"}</td>` +
      `<td class="blockcell">${group.app === "Unknown" ? "" : appBlockBtnHTML(group)}</td></tr>`;
    const details = expanded
      ? `<tr class="connection-detail-row"><td colspan="13"><div class="tbl-wrap"><table>` +
        subHeadHTML(LIVE_SUB_COLS, state.sortLiveSub) +
        `<tbody>${sortRowsBy(group.conns, state.sortLiveSub)
          .map(liveConnRowHTML).join("")}</tbody></table></div></td></tr>`
      : "";
    return summary + details;
  }).join("") || '<tr><td colspan="13" class="dim">no live connections match these filters</td></tr>';
  tickConnectionDurations();
}

/* Live connection durations tick every second straight from the DOM — no
   refetch needed; the first-seen timestamp rides on each cell. */
function tickConnectionDurations() {
  if (state.paused || document.hidden) return;
  const now = Date.now() / 1000;
  for (const cell of $("tbl-live-conns").querySelectorAll(".conn-duration[data-first-seen]")) {
    cell.textContent = fmtDuration(now - parseFloat(cell.dataset.firstSeen));
  }
}

function endpoint(address, port) {
  if (!address) return "";
  return port == null || port === "" ? String(address) : `${address}:${port}`;
}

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
   the text every second from data-expires; the absolute deadline rides in
   the tooltip). */
function expiryCellHTML(r) {
  if (!r.expires_at || r.expires_at <= 0) return '<td class="dim">&mdash;</td>';
  const remain = r.expires_at - Date.now() / 1000;
  return `<td class="conn-duration" data-expires="${r.expires_at}"` +
    ` title="expires ${esc(fmtTime(r.expires_at))}">` +
    `${remain <= 0 ? "lifting\u2026" : fmtDuration(remain)}</td>`;
}

/* Temporary-rule countdowns tick every second straight from the DOM — same
   trick as tickConnectionDurations; the 5s loadBlocks/loadDNS polls
   reconcile the rows themselves (the reaper lifts them server-side). */
function tickExpiryCells() {
  if (document.hidden) return;
  const now = Date.now() / 1000;
  for (const cell of document.querySelectorAll(".conn-duration[data-expires]")) {
    const remain = parseFloat(cell.dataset.expires) - now;
    cell.textContent = remain <= 0 ? "lifting\u2026" : fmtDuration(remain);
  }
}

/* provenance badge for auto-added (whawk) rules — the tooltip carries the
   reason/alert context the API stored with the rule */
function ruleSourceBadge(r) {
  if (r.source !== "whawk") return "";
  const tip = "added by wHawk" +
    (r.reason ? " — " + r.reason : "") +
    (r.alert_id ? ` (alert ${r.alert_id})` : "");
  return `<span class="badge b-file" title="${esc(tip)}">whawk</span> `;
}

let lanDevicesCache = [];

function renderLANDevices() {
  const tb = $("tbl-lan-devices")?.tBodies[0];
  if (!tb) return;
  // An open inline rename owns the table: a background reload must not wipe
  // the field while the user is typing. The edit re-renders when it ends.
  if (tb.querySelector(".lan-rename-form")) return;
  const st = $("lan-status-filter")?.value || "all";
  const q = ($("lan-search")?.value || "").trim().toLowerCase();
  const list = lanDevicesCache.filter((d) => {
    if (st === "online" && !d.online) return false;
    if (st === "offline" && d.online) return false;
    if (!q) return true;
    return [d.ip, d.mac, d.hostname, d.custom_name, d.vendor, d.role]
      .some((v) => String(v || "").toLowerCase().includes(q));
  });
  if ($("lan-devices-count")) $("lan-devices-count").textContent = String(list.length);
  tb.innerHTML = list.map((d) => {
    const disp = d.custom_name || d.hostname || "—";
    const macBadge = d.randomized_mac ? ' <span class="badge b-priv" title="Randomized / private MAC">priv</span>' : "";
    const roleBadge = d.role === "gateway" ? '<span class="badge b-net">gateway</span>'
      : d.role === "self" ? '<span class="badge b-file">this host</span>' : '<span class="dim">—</span>';
    const dot = d.online ? '<span style="color:var(--green)" title="online">●</span> ' : '<span class="dim" title="offline">○</span> ';
    // Rows found by probing carry no hardware address (their key is "ip:<addr>")
    const macCell = d.mac.startsWith("ip:")
      ? '<span class="dim" title="found by probing — macOS hides its hardware address until Local Network access is allowed">unknown</span>' : esc(d.mac);
    return `<tr>
      <td title="${esc(d.hostname || d.custom_name)}">${dot}<b>${esc(disp)}</b></td>
      <td class="mono">${esc(d.ip)}</td>
      <td class="mono">${macCell}${macBadge}</td>
      <td>${esc(d.vendor || "—")}</td>
      <td>${roleBadge}</td>
      <td class="dim">${esc(fmtTime(d.first_seen))}</td>
      <td class="dim">${esc(fmtTime(d.last_seen))}</td>
      <td>
        <button class="purge-btn lan-rename" data-mac="${esc(d.mac)}" data-cur="${esc(d.custom_name)}" data-host="${esc(d.hostname)}">rename</button>
        <button class="purge-btn lan-forget" data-mac="${esc(d.mac)}">forget</button>
      </td>
    </tr>`;
  }).join("") || '<tr><td colspan="8" class="dim">no matching LAN devices</td></tr>';
  for (const b of tb.querySelectorAll(".lan-rename")) {
    b.addEventListener("click", () => startLANRename(b));
  }
  for (const b of tb.querySelectorAll(".lan-forget")) {
    b.addEventListener("click", async () => {
      await postJSON("/api/lan/devices", { action: "forget", mac: b.dataset.mac });
      loadLANDevices();
    });
  }
}

// Rename edits the name in place. It must not use prompt(): the native
// launcher window (WKWebView) implements no JS text-input panel, so prompt()
// returns null there and the rename would silently do nothing.
function startLANRename(btn) {
  const label = btn.closest("tr")?.cells[0]?.querySelector("b");
  if (!label) return;
  const { mac } = btn.dataset;
  // The field holds the custom name only; the host name is the placeholder,
  // so saving it empty means "go back to the host name".
  label.hidden = true;
  const form = document.createElement("form");
  form.className = "lan-rename-form";
  form.innerHTML = `<input aria-label="Device name" maxlength="64" value="${esc(btn.dataset.cur || "")}" placeholder="${esc(btn.dataset.host || "")}">
    <button type="submit" class="purge-btn">save</button>
    <button type="button" class="purge-btn lan-rename-cancel">cancel</button>`;
  label.insertAdjacentElement("afterend", form);
  const input = form.querySelector("input");
  const close = () => {
    form.remove();
    label.hidden = false;
    renderLANDevices();
  };
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const name = input.value.trim();
    form.remove();
    label.hidden = false;
    try {
      await postJSON("/api/lan/devices", { action: "rename", mac, name });
    } finally {
      loadLANDevices();
    }
  });
  form.querySelector(".lan-rename-cancel").addEventListener("click", close);
  input.addEventListener("keydown", (e) => {
    if (e.key === "Escape") close();
  });
  input.focus();
  input.select();
}

async function loadLANDevices() {
  if (!$("tbl-lan-devices")) return;
  try {
    const d = await getJSON("/api/lan/devices");
    lanDevicesCache = d.devices || [];
    if ($("lan-note-new")) $("lan-note-new").checked = !!d.note_new_devices;
    showLANMacNotice(!!d.mac_hidden);
    renderLANDevices();
  } catch { /* non-fatal */ }
}

// macOS withholds the neighbor table — and with it every MAC — until the app
// that launched wTower is allowed Local Network access. The backend flags it
// (mac_hidden) and rescans on its own once the grant lands, right after the
// Allow prompt, so while the flag is up the table is simply re-read.
let lanHiddenPoll = null;

function showLANMacNotice(hidden) {
  if ($("lan-mac-notice")) $("lan-mac-notice").hidden = !hidden;
  if (!hidden) { stopLANHiddenPoll(); return; }
  if (lanHiddenPoll !== null || !$("tbl-lan-devices")) return;
  const startedAt = Date.now();
  lanHiddenPoll = setInterval(() => {
    // the backend stops waiting after three minutes; so does this
    if (Date.now() - startedAt > 210000) stopLANHiddenPoll();
    else loadLANDevices();
  }, 3000);
}

function stopLANHiddenPoll() {
  if (lanHiddenPoll !== null) clearInterval(lanHiddenPoll);
  lanHiddenPoll = null;
}

$("lan-mac-notice-open")?.addEventListener("click", () => {
  postJSON("/api/lan/devices", { action: "open_lan_settings" }).catch(() => {});
});

$("lan-scan-btn")?.addEventListener("click", async () => {
  const btn = $("lan-scan-btn");
  // a scan rebuilds the list from scratch: devices it doesn't see are dropped
  // until they answer again, while custom names follow the device back
  if (!confirm("Scan the LAN?\n\nThe list is rebuilt from scratch — devices " +
      "the scan doesn't see are dropped until they answer again. Your custom " +
      "names are kept and follow the devices.")) return;
  const label = btn.textContent;
  btn.disabled = true;
  btn.textContent = "scanning\u2026";
  try {
    const d = await postJSON("/api/lan/devices", { action: "scan" });
    lanDevicesCache = d.devices || [];
    showLANMacNotice(!!d.mac_hidden);
    renderLANDevices();
  } finally {
    btn.disabled = false;
    btn.textContent = label;
  }
});
$("lan-status-filter")?.addEventListener("change", renderLANDevices);
$("lan-search")?.addEventListener("input", renderLANDevices);
$("lan-note-new")?.addEventListener("change", async (e) => {
  await postJSON("/api/lan/devices", { action: "note_new", enabled: !!e.target.checked });
});

async function loadProfiles() {
  const wrap = $("profiles-list");
  if (!wrap) return;
  try {
    const d = await getJSON("/api/profiles");
    const active = d.active || "home";
    wrap.innerHTML = (d.profiles || []).map((p) => {
      const isAct = p.name === active;
      const count = (p.block_count || 0) + (p.dns_count || 0);
      const cls = isAct ? "purge-btn active" : "purge-btn";
      const del = !p.builtin && !isAct
        ? `<span class="profile-del" data-del-profile="${esc(p.name)}" title="delete profile" style="margin-left:4px;opacity:.7">&times;</span>`
        : "";
      return `<button type="button" class="${cls}" data-profile="${esc(p.name)}" ` +
        `title="${esc(p.description || p.label)} (${p.block_count} firewall, ${p.dns_count} DNS)" ` +
        `style="${isAct ? "border-color:var(--accent);color:var(--accent);font-weight:600" : ""}">` +
        `${esc(p.label)} <span class="dim">(${count})</span>${del}</button>`;
    }).join("");
    for (const btn of wrap.querySelectorAll("[data-profile]")) {
      btn.addEventListener("click", async (e) => {
        const delEl = e.target.closest("[data-del-profile]");
        if (delEl) {
          e.stopPropagation();
          await postJSON("/api/profiles/delete", { name: delEl.dataset.delProfile });
          loadProfiles();
          return;
        }
        const name = btn.dataset.profile;
        await postJSON("/api/profiles/activate", { name });
        await Promise.all([loadProfiles(), loadBlocks(), loadDNS()]);
      });
    }
  } catch { /* non-fatal */ }
}

$("profile-save-as")?.addEventListener("click", async () => {
  const label = prompt("Save current firewall & DNS rules as profile:", "");
  if (!label || !label.trim()) return;
  await postJSON("/api/profiles/save", { name: label.trim(), label: label.trim() });
  loadProfiles();
});

async function loadBlocks() {
  try {
    const d = await getJSON("/api/blocks");
    const st = $("blocks-status");
    const mode = d.enforcement?.mode;
    const lockBtn = $("block-lock-btn");
    const pauseBtn = $("block-pause-btn");
    if (d.paused) {
      pauseBtn.textContent = "\u25B6 resume blocking";
      pauseBtn.className = "purge-btn pill-paused";
      pauseBtn.title = "blocking is PAUSED — stored rules stay unenforced; " +
        "click to re-apply everything";
      st.textContent = "paused";
      st.style.color = "var(--amber)";
      st.title = "every enforced rule was lifted; resume re-applies them";
    } else {
      pauseBtn.textContent = "\u23F8 pause blocking";
      pauseBtn.className = "purge-btn";
      pauseBtn.title = "lift every enforced rule at once (a safety valve " +
        "for when a block cuts your own connectivity); resume re-applies";
      if (mode) {
        st.textContent = "enforcing";
        st.style.color = "var(--green)";
        st.title = d.enforcement.reason || "";
      } else {
        const reason = d.enforcement?.reason || "no privilege";
        st.textContent = "queued only";
        st.style.color = "var(--amber)";
        st.title = reason;
      }
    }
    lockBtn.dataset.enforcing = mode && !d.paused ? "1" : "0";
    if (mode && !d.paused) {
      // closed padlock: the firewall is actually dropping traffic; click
      // to revoke the grant and stop enforcing
      lockBtn.textContent = "\u{1F512} ENFORCED";
      lockBtn.className = "state-pill state-on";
      lockBtn.title = "blocking is ENFORCED (" + (d.enforcement.reason || "") +
        ")\n\nclick to remove the grant \u2014 applied rules are lifted and " +
        "stored rules go back to queued";
      lockBtn.style.display = "";
    } else if (!d.paused) {
      const reason = d.enforcement?.reason || "no privilege";
      // open padlock: rules are stored but nothing is dropped yet; click
      // to run the one-time grant (password once)
      lockBtn.textContent = "\u{1F513} NOT ENFORCED";
      lockBtn.className = "state-pill state-off";
      lockBtn.title = reason + "\n\nclick to enforce \u2014 one-time privileged " +
        "install, the OS asks for your password once";
      lockBtn.style.display =
        d.enforcement?.grant_supported === false ? "none" : "";
    } else {
      // paused: the grant itself stays installed — the pill would lie
      lockBtn.style.display = "none";
    }
    lockBtn.setAttribute("aria-label",
      "blocking is " + (d.paused ? "paused" : mode ? "enforced" : "queued only") +
      " — click to toggle");
    state.ownCountry = d.wgrid?.own_country || "";
    state.countryCIDRs = d.country_cidrs || {};
    // allow rules need the helper's allow verbs; surface the reinstall
    // button while the installed helper predates them
    $("block-helper-update").style.display = d.helper_outdated ? "" : "none";
    state.blocksRules = d.rules || [];
    renderBlocks();
  } catch (e) { console.warn("blocks", e); }
}

/* The firewall rules table renders from the cached /api/blocks rows, so the
   search box re-filters on every keystroke without refetching. */
function blocksRuleMatches(r) {
  const q = $("filter-blocks").value.trim().toLowerCase();
  if (!q) return true;
  return [r.value, r.type, r.action, r.status, r.status_detail, r.app_path]
    .some((v) => String(v || "").toLowerCase().includes(q));
}

function renderBlocks() {
  const sortedRules = sortRowsBy((state.blocksRules || []).filter(blocksRuleMatches),
    state.sortBlocks);
    const statusBadge = (status) => {
      const cls = status === "enforced" ? "b-login"
        : status === "queued" ? "b-file"
        : status === "paused" ? "b-sys" : "b-priv";
      return `<span class="badge ${cls}">${esc(status)}</span>`;
    };
    const countryTarget = (r) => {
      const n = state.countryCIDRs[r.value];
      const label = blockCountryLabel(r.value);
      return `${flagImgHTML(r.value)} ${esc(r.value)}` +
        (label !== r.value ? ` <span class="dim">${esc(label)}</span>` : "") +
        (n ? ` <span class="tag tag-net">${n} CIDRs</span>` : "");
    };
    const tb = $("tbl-blocks").tBodies[0];
    tb.innerHTML = sortedRules.map((r) => `
      <tr>
        <td class="dim">${fmtTime(r.ts)}</td>
        <td>${r.action === "allow"
          ? '<span class="badge b-allow" title="exception: permits this target even when a broader block matches">allow</span>'
          : '<span class="badge b-priv">block</span>'}</td>
        <td>${badge("network", r.type)}</td>
        <td class="mono">${r.type === "country" ? countryTarget(r) :
          r.type === "list" ? `${esc(r.value)} <span class="dim" ` +
            `title="${esc(r.app_path || "")}">${esc(r.app_path || "")}</span>` :
          esc(r.value)}</td>
        ${expiryCellHTML(r)}
        <td>${statusBadge(r.status)}</td>
        <td class="dim">${ruleSourceBadge(r)}${esc(r.status_detail || "")}</td>
        <td><button class="mini-btn" data-unblock="${r.id}"
              title="remove this rule" aria-label="remove this rule">&#10006;</button></td>
      </tr>`).join("") ||
      '<tr><td colspan="8" class="dim">no rules yet — use the ⛔ block buttons ' +
      'on connections or the form above (an allow rule is an exception that ' +
      'overrides broader blocks)</td></tr>';
}

/* Resolves true once the rule is stored (enforced or still queued). The form
   resets its TTL choice on that, so one "1 hour" pick never silently leaks
   into the next block added from it. */
async function addBlock(payload) {
  try {
    const r = await fetch("/api/blocks", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action: "add", ...payload }),
    });
    const d = await r.json();
    if (!d.ok) {
      alert((payload.action === "allow" ? "Allow rule failed: " : "Block failed: ") +
        (d.error || d.detail || "unknown"));
      return false;
    }
    if (d.status !== "enforced") {
      alert(`Rule saved but not yet enforced (${d.status}).\n${d.detail || ""}`);
    }
    loadBlocks();
loadProfiles();
loadLANDevices();
    return true;
  } catch (e) { alert("Block failed: " + e); return false; }
}

// Row buttons use event delegation so rerendering a live snapshot is safe.
$("connections-list").addEventListener("click", (e) => {
  const btn = e.target.closest("button[data-btype]");
  if (!btn) return;
  if (btn.dataset.btype === "allowip") {
    if (confirm(`Allow ALL traffic to/from ${btn.dataset.aip}, overriding any ` +
        `block rule it matches?`))
      addBlock({ type: "ip", action: "allow", ip: btn.dataset.aip });
  } else if (btn.dataset.btype === "ip") {
    if (confirm(`Block ALL traffic to/from ${btn.dataset.bip}?`))
      addBlock({ type: "ip", ip: btn.dataset.bip });
  } else {
    if (confirm(`Block the app "${btn.dataset.bapp || "this app"}" (all its ` +
        `network traffic)?`))
      addBlock({ type: "app", pid: btn.dataset.bpid, app: btn.dataset.bapp });
  }
});
$("tbl-live-conns").addEventListener("click", (e) => {
  const dnsBtn = e.target.closest("button[data-dnsblock]");
  if (dnsBtn) {
    const domain = dnsBtn.dataset.dnsblock;
    const removing = (state.dnsCustomDomains || []).includes(domain.toLowerCase());
    if (removing) {
      if (confirm(`Remove ${domain} from the DNS shield's custom blocklist?\n\n` +
          `Lookups for it resolve normally again.`))
        dnsPost({ action: "unblock_domain", domain });
    } else if (confirm(`NXDOMAIN the domain ${domain} in the DNS shield?\n\n` +
        `Every lookup for it (and its subdomains) is refused at the name ` +
        `layer — added to the custom blocklist, removable from the DNS ` +
        `panel. Requires the shield to be routed (system DNS → 127.0.0.1).`)) {
      dnsPost({ action: "block_domain", domain });
    }
    return;
  }
  const btn = e.target.closest("button[data-btype]");
  if (!btn) return;
  if (btn.dataset.btype === "allowip") {
    if (confirm(`Allow ALL traffic to/from ${btn.dataset.aip}, overriding any ` +
        `block rule it matches?`))
      addBlock({ type: "ip", action: "allow", ip: btn.dataset.aip });
  } else if (btn.dataset.btype === "ip") {
    if (confirm(`Block ALL traffic to/from ${btn.dataset.bip}?`))
      addBlock({ type: "ip", ip: btn.dataset.bip });
  } else if (confirm(`Block the app "${btn.dataset.bapp || "this app"}" (all its network traffic)?`)) {
    addBlock({ type: "app", pid: btn.dataset.bpid, app: btn.dataset.bapp });
  }
});
$("tbl-network").addEventListener("click", (e) => {
  const allowBtn = e.target.closest("button[data-aip]");
  if (allowBtn) {
    if (confirm(`Allow ALL traffic to/from ${allowBtn.dataset.aip}, overriding ` +
        `any block rule it matches?`))
      addBlock({ type: "ip", action: "allow", ip: allowBtn.dataset.aip });
    return;
  }
  const btn = e.target.closest("button.mini-btn[data-bip]");
  if (!btn) return;
  if (confirm(`Block ALL traffic to/from ${btn.dataset.bip}?`))
    addBlock({ type: "ip", ip: btn.dataset.bip });
});

$("block-type").addEventListener("change", (e) => {
  const t = e.target.value;
  $("block-ip").style.display =
    t === "app" || t === "country" || t === "list" || t === "provider" ||
    t === "paste" ? "none" : "";
  $("block-port").style.display = t === "connection" ? "" : "none";
  $("block-app").style.display = t === "app" ? "" : "none";
  $("block-country").style.display = t === "country" ? "" : "none";
  $("block-list").style.display = t === "list" ? "" : "none";
  $("block-provider").style.display = t === "provider" ? "" : "none";
  $("block-paste").style.display = t === "paste" ? "" : "none";
  $("block-paste-name").style.display = t === "paste" ? "" : "none";
  if (t === "country") refreshBlockCountryOptions();
  if (t === "provider") refreshBlockProviderOptions();
});
$("block-form-toggle")?.addEventListener("click", () => {
  const form = $("block-add-form");
  if (form) form.style.display = form.style.display === "none" ? "" : "none";
});
$("block-form-cancel")?.addEventListener("click", () => {
  const form = $("block-add-form");
  if (form) form.style.display = "none";
});
$("dns-form-toggle")?.addEventListener("click", () => {
  const form = $("dns-add-form");
  if (form) form.style.display = form.style.display === "none" ? "" : "none";
});
$("dns-form-cancel")?.addEventListener("click", () => {
  const form = $("dns-add-form");
  if (form) form.style.display = "none";
});
$("block-add").addEventListener("click", async () => {
  const type = $("block-type").value;
  const ruleAction = $("block-action").value === "allow" ? "allow" : "block";
  const payload = { type, action: ruleAction };
  // the confirm dialogs below are the destructive warnings for BLOCK rules
  // (an allow only ever permits, so it needs none)
  if (type === "country") {
    const cc = $("block-country").value;
    if (!cc) { alert("Pick a country first."); return; }
    payload.cc = cc;
    if (ruleAction === "block") {
      payload.confirm = true; // the dialog below is the confirmation
      const own = state.ownCountry === cc ? "\n\n⚠ " + cc +
        " appears to be YOUR OWN country — blocking it can cut your " +
        "connectivity entirely." : "";
      if (!confirm(`Block ALL traffic to/from ${blockCountryLabel(cc)} (${cc})?\n\n` +
          `Every public IP range of the country will be dropped in both ` +
          `directions — that can be thousands of networks, and it also ` +
          `blocks sites merely hosted there.${own}\n\nProceed?`)) {
        return;
      }
    }
  } else if (type === "list") {
    const path = $("block-list").value.trim();
    if (!path) { alert("Enter the path of your list file first."); return; }
    payload.list = path;
    if (ruleAction === "block" && !confirm(
        `Block ALL traffic to/from the addresses in\n${path}?\n\n` +
        `The file is re-read on every re-apply/restart — edits take ` +
        `effect without re-adding the rule. When WGrid is running, the ` +
        `file is also registered there as a source.\n\nProceed?`)) {
      return;
    }
  } else if (type === "provider") {
    const provider = $("block-provider").value;
    if (!provider) { alert("Pick an WGrid list first."); return; }
    payload.provider = provider;
    if (ruleAction === "block" && !confirm(
        `Block ALL traffic to/from the ranges of the WGrid list\n` +
        `"${provider}"?\n\nThe ranges are re-fetched on every ` +
        `re-apply/restart — manage the list in WGrid; the block follows ` +
        `it.\n\nProceed?`)) {
      return;
    }
  } else if (type === "paste") {
    const text = $("block-paste").value.trim();
    if (!text) { alert("Paste some IP addresses or CIDRs first."); return; }
    payload.list_text = text;
    payload.name = $("block-paste-name").value.trim() || "uploaded";
    if (ruleAction === "block" && !confirm(
        `Block ALL traffic to/from the pasted addresses?\n\n` +
        `They are saved to the app's data folder as a blocklist file ` +
        `(and registered in WGrid when it is running).\n\nProceed?`)) {
      return;
    }
  } else if (type !== "app") {
    payload.ip = $("block-ip").value.trim();
    if (type === "connection") payload.port = $("block-port").value.trim();
  } else {
    if (ruleAction === "allow") {
      alert("Allow rules only make sense as exceptions to block rules — " +
        "remove the app block instead.");
      return;
    }
    payload.app = $("block-app").value.trim();
  }
  const ttl = $("block-ttl").value;
  if (ttl) payload.ttl = ttl;
  if (await addBlock(payload)) $("block-ttl").value = "";
});

// the installed helper predates the allow verbs: reinstall it (password
// once), then everything re-applies through the fresh helper
$("block-helper-update").addEventListener("click", async () => {
  if (!confirm("Reinstall the firewall helper so allow rules can enforce?\n\n" +
      "The OS asks for your password once; enforced blocks stay in place " +
      "and every rule re-applies afterwards.")) {
    return;
  }
  const btn = $("block-helper-update");
  btn.disabled = true;
  try {
    const r = await fetch("/api/block/grant", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action: "grant" }),
    });
    const d = await r.json();
    if (!d.ok && !d.canceled) alert("Helper update failed: " + (d.error || "unknown"));
  } catch (e) {
    alert("Helper update failed: " + e);
  }
  btn.disabled = false;
  loadBlocks();
loadProfiles();
loadLANDevices();
});

/* country dropdown for the block form: every country seen in the geo data */
function refreshBlockCountryOptions() {
  const select = $("block-country");
  const seen = new Map();
  for (const row of state.destinations.countries || []) {
    if (row.cc && !seen.has(row.cc)) seen.set(row.cc, row.country || "");
  }
  const selected = select.value;
  select.innerHTML = '<option value="">— pick a country —</option>' +
    [...seen.entries()]
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([cc, name]) =>
        `<option value="${esc(cc)}">${esc(cc)}${name ? " — " + esc(name) : ""}</option>`)
      .join("");
  if ([...select.options].some((o) => o.value === selected)) select.value = selected;
}

function blockCountryLabel(cc) {
  for (const row of state.destinations.countries || []) {
    if (row.cc === cc && row.country) return row.country;
  }
  return cc;
}

/* WGrid list (provider) dropdown: fetched from WGrid when the option
   is picked — country/* and list/* feeds are monitor-managed and excluded */
async function refreshBlockProviderOptions() {
  const select = $("block-provider");
  select.innerHTML = '<option value="">— loading WGrid lists… —</option>';
  try {
    const d = await getJSON("/api/wgrid/providers");
    if (d.error) {
      select.innerHTML =
        `<option value="">WGrid offline (${esc(d.error)})</option>`;
      return;
    }
    if (!(d.providers || []).length) {
      select.innerHTML = '<option value="">no WGrid lists yet — add a ' +
        'source in WGrid (Databases)</option>';
      return;
    }
    select.innerHTML = '<option value="">— pick an WGrid list —</option>' +
      d.providers.map((p) => `<option value="${esc(p)}">${esc(p)}</option>`).join("");
  } catch (e) {
    select.innerHTML = '<option value="">WGrid offline</option>';
  }
}
$("block-reapply").addEventListener("click", async () => {
  await fetch("/api/blocks", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ action: "reconcile" }),
  });
  loadBlocks();
loadProfiles();
loadLANDevices();
});
// global safety valve: one click lifts every enforced rule, one click
// restores them (stored rules are never touched)
$("block-pause-btn").addEventListener("click", async () => {
  const pausing = !$("block-pause-btn").textContent.includes("resume");
  const msg = pausing
    ? "Pause ALL blocking?\n\nEvery enforced rule is lifted from the firewall " +
      "at once (rules stay stored, the grant stays installed). Useful when a " +
      "block cuts the machine's own connectivity. Resume re-applies everything."
    : "Resume blocking?\n\nEvery stored rule re-applies through the firewall " +
      "(the previously paused status returns to enforced or queued).";
  if (!confirm(msg)) return;
  const btn = $("block-pause-btn");
  btn.disabled = true;
  try {
    const r = await fetch("/api/blocks", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action: pausing ? "pause" : "resume" }),
    });
    const d = await r.json();
    if (!d.ok) alert("Pause/resume failed: " + (d.error || "unknown"));
  } catch (e) {
    alert("Pause/resume failed: " + e);
  }
  btn.disabled = false;
  loadBlocks();
loadProfiles();
loadLANDevices();
});
// the lock icon is both the state display and the enforce/remove control
$("block-lock-btn").addEventListener("click", async () => {
  const btn = $("block-lock-btn");
  const enforcing = btn.dataset.enforcing === "1";
  const action = enforcing ? "revoke" : "grant";
  if (enforcing && !confirm("Remove the blocking grant?\n\nThe installed " +
      "helper, its passwordless entry and every applied firewall rule are " +
      "removed; stored rules go back to queued until you enforce again.")) {
    return;
  }
  btn.disabled = true;
  const label = btn.textContent;
  btn.textContent = "\u2026";
  try {
    const r = await fetch("/api/block/grant", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action }),
    });
    const d = await r.json();
    if (!d.ok) {
      if (d.canceled) { /* password sheet dismissed -- nothing to say */ }
      else alert((enforcing ? "Revoke" : "Grant") + " failed: " +
        (d.error || "unknown"));
    } else if (!enforcing && !d.mode) {
      alert("Privilege was granted but blocking is still not active:\n" +
        (d.reason || d.warning || "unknown"));
    }
    loadBlocks();
loadProfiles();
loadLANDevices();
  } catch (e) {
    alert((enforcing ? "Revoke" : "Grant") + " failed: " + e);
  }
  btn.disabled = false;
  btn.textContent = label;
});
$("tbl-blocks").addEventListener("click", (e) => {
  const btn = e.target.closest("button[data-unblock]");
  if (!btn) return;
  if (confirm("Remove this block rule?")) {
    fetch("/api/blocks", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ action: "remove", id: parseInt(btn.dataset.unblock, 10) }),
    }).then(loadBlocks);
  }
});

initFilterSelects();
setupDashboardLayoutControls();
loadDashboardLayout();
loadTableVisibility();
loadThemes().catch((e) => {
  $("theme-msg").classList.add("error");
  $("theme-msg").textContent = e.message;
});
loadStatus();
loadLiveConnections();
loadConnectionHistory();
loadDestinations();
loadTraffic();
loadSummary();
loadBattery();
loadBlocks();
loadProfiles();
loadLANDevices();
loadHistory();
connectSSE();

// ------------------------------------------------------------- DNS shield ----

async function loadDNS() {
  let d;
  try {
    d = await getJSON("/api/dns");
  } catch (e) {
    $("dns-stats").innerHTML = '<span class="dim">dns shield: ' + e + "</span>";
    return;
  }
  // the live-connections domain-block button reads this for its state
  state.dnsCustomDomains = (d.custom_domains || []).map((x) => String(x).toLowerCase());
  const tag = $("dns-status-tag");
  tag.textContent = d.running ? ("on · :" + d.port) : "off";
  const btn = $("dns-toggle");
  btn.textContent = d.running ? "stop" : "start";
  const route = $("dns-route-btn");
  const modeSel = $("dns-route-mode");
  route.style.display = d.supported ? "" : "none";
  modeSel.style.display = d.supported ? "" : "none";
  const mode = d.route_mode || "auto";
  if (modeSel.value !== mode) modeSel.value = mode;
  route.textContent = d.routed === "on" ? "unroute system DNS" : "route system DNS";
  route.dataset.routed = d.routed === "on" ? "1" : "";
  route.title = d.routed === "on"
    ? (mode === "auto"
      ? "lift the redirect — the helper restores the DNS servers it recorded"
      : "lift the redirect — set your system DNS back yourself")
    : (mode === "auto"
      ? "the helper records your current DNS servers, points the system " +
        "resolver at the shield (127.0.0.1), and verifies a real lookup — " +
        "no System Settings edits"
      : "install the loopback port-53 redirect; you point system DNS at " +
        "127.0.0.1 yourself");
  // auto-revert banner: the route auto-lifted after failed health checks
  const banner = $("dns-banner");
  if (d.auto_reverted) {
    banner.style.display = "";
    banner.innerHTML = `<span class="badge b-priv">auto-reverted</span> ` +
      `${fmtTime(d.auto_reverted.ts)} — ${esc(d.auto_reverted.reason)}`;
  } else {
    banner.style.display = "none";
    banner.innerHTML = "";
  }
  // opt-in query log toggle: ON gives the site-visit panel its exact names
  const logBtn = $("dns-log-btn");
  const logOn = !!d.log_enabled;
  logBtn.textContent = logOn ? "\u{1F4DD} log ON" : "\u{1F4DD} log queries";
  logBtn.title = logOn
    ? "query log is ON — asked names + resolved IPs are remembered in memory " +
      "only; click to turn it off (both are wiped)"
    : "record asked domain names and their resolved IPs (memory only, wiped " +
      "when turned off) — this is what names the Site visits panel precisely";
  logBtn.style.borderColor = logOn ? "var(--accent)" : "";
  if (d.running) {
    $("dns-stats").textContent = "";
    const up = document.createElement("span");
    up.className = "dim";
    up.textContent = " · upstream: " + (d.upstreams || []).join(", ");
    let logInfo = "";
    if (logOn) logInfo = ` · log: ${d.log_entries ?? 0} queries, ${d.answers ?? 0} names`;
    $("dns-stats").append(
      `queries ${d.stats.queries} · blocked ${d.stats.blocked} · forwarded ${d.stats.forwarded}` +
      ` · ${d.domains} domains on ${d.lists.length} list(s)` + logInfo);
    $("dns-stats").appendChild(up);
    if (d.error) $("dns-stats").append(" · last error: " + d.error);
  } else {
    $("dns-stats").textContent = d.error ? ("last error: " + d.error) : "shield is off";
  }
  renderDNSRules(d.rules || []);
  renderDNSLists(d.lists || []);
}

/* One search box serves both DNS tables (rules and bulk lists); rendering
   reads the cached rows so keystrokes re-filter without refetching. */
function dnsFilterQ() {
  return $("filter-dns").value.trim().toLowerCase();
}

function dnsRuleMatches(r, q) {
  return [r.value, r.type, r.action, r.status_detail, r.detail]
    .some((v) => String(v || "").toLowerCase().includes(q));
}

function dnsListMatches(l, q) {
  const kind = l.allow ? "allowlist" : "blocklist";
  return [l.name, kind].some((v) =>
    String(v || "").toLowerCase().includes(q));
}

/* DNS rules: the dns_rules rows with live load state — the firewall-rules
   analogue for the name layer. Rows carry status_detail so the existing
   sortValueOf cases cover every sortable column. */
function renderDNSRules(rules) {
  state.dnsRules = rules;
  const q = dnsFilterQ();
  const tb = $("tbl-dns-rules").querySelector("tbody");
  const sorted = sortRowsBy(rules.filter((r) => dnsRuleMatches(r, q)).map((r) => ({
    ...r,
    status_detail: r.error ? "⚠ " + r.error : (r.detail ?? ""),
  })), state.sortDnsRules);
  tb.innerHTML = sorted.map((r) => `
    <tr>
      <td class="dim">${fmtTime(r.ts)}</td>
      <td>${r.action === "allow"
        ? '<span class="badge b-allow" title="exception: permits this name even when a block matches">allow</span>'
        : '<span class="badge b-priv">block</span>'}</td>
      <td>${badge("file", r.type)}</td>
      <td class="mono">${esc(r.value)}</td>
      ${expiryCellHTML(r)}
      <td>${r.domains ?? 0}</td>
      <td class="dim">${ruleSourceBadge(r)}${esc(r.status_detail)}</td>
      <td><button class="mini-btn" data-dnsrule="${r.id}"
            title="remove this rule" aria-label="remove this rule">&#10006;</button></td>
    </tr>`).join("") ||
    (q ? '<tr><td colspan="8" class="dim">no DNS rules match this filter</td></tr>'
       : '<tr><td colspan="8" class="dim">no DNS rules yet — add one above, or ' +
         'paste a bulk list below (an allow rule is an exception that overrides ' +
         'broader blocks)</td></tr>');
}

/* WGrid provider dropdown for DNS rules: same registry as the firewall's,
   same offline handling. */
async function refreshDnsProviderOptions() {
  const select = $("dns-rule-provider");
  select.innerHTML = '<option value="">— loading WGrid lists… —</option>';
  try {
    const d = await getJSON("/api/wgrid/providers");
    if (d.error) {
      select.innerHTML =
        `<option value="">WGrid offline (${esc(d.error)})</option>`;
      return;
    }
    if (!(d.providers || []).length) {
      select.innerHTML = '<option value="">no WGrid lists yet — add a ' +
        'source in WGrid (Databases)</option>';
      return;
    }
    select.innerHTML = '<option value="">— pick an WGrid list —</option>' +
      d.providers.map((p) => `<option value="${esc(p)}">${esc(p)}</option>`).join("");
  } catch (e) {
    select.innerHTML = '<option value="">WGrid offline</option>';
  }
}

function renderDNSLists(lists) {
  state.dnsLists = lists;
  const tbody = $("tbl-dns-lists").querySelector("tbody");
  const q = dnsFilterQ();
  const filtered = lists.filter((l) => dnsListMatches(l, q));
  tbody.textContent = "";
  if (!filtered.length) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 4;
    td.className = "dim";
    td.textContent = q
      ? "no domain lists match this filter"
      : "no domain lists yet — paste one above (the MVPS HOSTS file works as-is)";
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }
  for (const l of filtered) {
    const tr = document.createElement("tr");
    const name = document.createElement("td");
    name.textContent = l.name;
    const kind = document.createElement("td");
    kind.textContent = l.allow ? "allowlist" : "blocklist";
    const count = document.createElement("td");
    count.textContent = l.domains;
    const act = document.createElement("td");
    const btn = document.createElement("button");
    btn.className = "purge-btn";
    btn.textContent = "remove";
    btn.dataset.dnsList = l.name;
    act.appendChild(btn);
    tr.append(name, kind, count, act);
    tbody.appendChild(tr);
  }
}

async function dnsPost(payload) {
  try {
    const r = await fetch("/api/dns", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    const d = await r.json();
    if (!d.ok) { alert("DNS shield: " + (d.error || "unknown error")); }
  } catch (e) { alert("DNS shield: " + e); }
  loadDNS();
}

$("dns-toggle").addEventListener("click", () => {
  dnsPost({ action: $("dns-status-tag").textContent === "off" ? "start" : "stop" });
});
$("dns-route-btn").addEventListener("click", () => {
  const on = $("dns-route-btn").dataset.routed === "1";
  const auto = $("dns-route-mode").value !== "manual";
  const msg = on
    ? (auto
      ? "Lift the system DNS route? The pf redirect is removed and the DNS " +
        "servers the helper recorded are restored exactly."
      : "Remove the pf redirect? The system resolver will bypass the DNS " +
        "shield again — set your system DNS back yourself.")
    : (auto
      ? "Route system DNS through the shield?\n\nThe helper records your " +
        "current DNS servers, points the system resolver at the shield " +
        "(127.0.0.1), and verifies a real lookup end-to-end before " +
        "reporting success. Nothing to edit in System Settings — and if " +
        "lookups ever fail, health checks lift the route and restore your " +
        "previous servers automatically."
      : "Install the loopback port-53 redirect?\n\nAfter this, set your " +
        "system DNS to 127.0.0.1 (System Settings → your network → DNS " +
        "servers). The shield health-checks the path and lifts the " +
        "redirect for you if it breaks.");
  if (confirm(msg)) dnsPost({ action: "route", enabled: !on });
});
$("dns-route-mode").addEventListener("change", () => {
  const manual = $("dns-route-mode").value === "manual";
  const msg = manual
    ? "Switch to manual routing?\n\nYou will point system DNS at 127.0.0.1 " +
      "yourself (System Settings → your network → DNS servers). The shield " +
      "still verifies the path and lifts the redirect if it breaks."
    : "Switch to auto-managed routing?\n\nThe helper will point system DNS " +
      "at the shield for you when you route, and restore your previous " +
      "servers when you unroute.";
  if (confirm(msg)) dnsPost({ action: "route_mode", mode: $("dns-route-mode").value });
});
$("dns-rule-type").addEventListener("change", () => {
  const t = $("dns-rule-type").value;
  $("dns-rule-domain").style.display = t === "domain" ? "" : "none";
  $("dns-rule-list").style.display = t === "list" ? "" : "none";
  $("dns-rule-provider").style.display = t === "provider" ? "" : "none";
  if (t === "provider") refreshDnsProviderOptions();
});
$("dns-rule-add").addEventListener("click", () => {
  const t = $("dns-rule-type").value;
  const action = $("dns-rule-action").value;
  let value = "";
  if (t === "domain") {
    value = $("dns-rule-domain").value.trim();
    if (!value) { alert("Type a domain to match, e.g. 4life.com."); return; }
    const verb = action === "allow" ? "ALLOW" : "BLOCK";
    if (!confirm(`${verb} "${value}" at the DNS level?` +
      (action === "allow"
        ? "\n\nAllow wins over blocks: queries for this name (and its " +
          "subdomains) resolve normally again."
        : "\n\nQueries for this name and its subdomains get NXDOMAIN — " +
          "nothing resolves it while the shield runs."))) return;
  } else if (t === "list") {
    value = $("dns-rule-list").value.trim();
    if (!value) { alert("Give the absolute path of a domains file."); return; }
    if (!confirm(`Use "${value}" as a DNS ${action} list?\n\nOne domain per ` +
      "line (or a HOSTS file); the file is re-read on every reload.")) return;
  } else {
    value = $("dns-rule-provider").value;
    if (!value) { alert("Pick an WGrid list first."); return; }
    if (!confirm(`DNS-${action} the domains of the WGrid list "${value}"?\n\n` +
      "The list's domain lines sync every 5 minutes while WGrid runs; a " +
      "mixed list also keeps feeding the firewall's IP rules. Manage the " +
      "list in WGrid — the shield follows it.")) return;
  }
  const payload = { action: "add_rule", type: t, rule_action: action, value };
  const ttl = $("dns-rule-ttl").value;
  if (ttl) payload.ttl = ttl;
  dnsPost(payload);
  $("dns-rule-domain").value = "";
  $("dns-rule-list").value = "";
  $("dns-rule-ttl").value = "";
});
$("tbl-dns-rules").addEventListener("click", (e) => {
  const btn = e.target.closest("button[data-dnsrule]");
  if (!btn) return;
  if (confirm("Remove this DNS rule?")) dnsPost({ action: "remove_rule", id: btn.dataset.dnsrule });
});
$("dns-add-list").addEventListener("click", () => {
  const name = $("dns-list-name").value.trim();
  const text = $("dns-list-text").value;
  if (!name || !text.trim()) { alert("Give the list a name and paste some domains."); return; }
  dnsPost({ action: "add_list", name, text });
  $("dns-list-name").value = "";
  $("dns-list-text").value = "";
});
$("dns-log-btn").addEventListener("click", () => {
  const on = $("dns-log-btn").textContent.includes("log ON");
  const msg = on
    ? "Turn OFF the query log?\n\nThe remembered query names and resolved IPs are wiped now."
    : "Turn ON the query log?\n\nRecords every domain this machine asks for and the IPs it " +
      "resolves to (memory only — never written to disk, wiped when turned off or on " +
      "restart). The Site visits panel uses it to name visits with the exact domain.";
  if (confirm(msg)) dnsPost({ action: "log", enabled: !on });
});
$("tbl-dns-lists").addEventListener("click", (e) => {
  const btn = e.target.closest("button[data-dns-list]");
  if (!btn) return;
  if (confirm(`Remove the domain list "${btn.dataset.dnsList}"?`))
    dnsPost({ action: "remove_list", name: btn.dataset.dnsList });
});

// ------------------------------------------------------- activity heatmaps ---

/* Shared matrix heatmap renderer: rows = apps/domains, cols = hours (0..23) or
   calendar days. Supports log1p vs linear scaling so heavy-tailed byte/energy
   spikes do not wash out quieter apps. */
function renderMatrixHeatmap(elId, {
  cols, colLabel, rowsMap, totals, filterQ, limit, scale, emptyMsg,
  formatVal, formatTotal, cellTitle, totalHeader = "Total", totalTitle = "Total",
  colMinWidth = "20px", labelWidth = "minmax(120px, 180px)", totalWidth = "4.8em",
}) {
  const el = $(elId);
  if (!el) return;
  const q = (filterQ || "").trim().toLowerCase();
  let keys = [...totals.entries()]
    .filter(([k, v]) => v > 0 && (!q || k.toLowerCase().includes(q)))
    .sort((a, b) => b[1] - a[1])
    .map(([k]) => k);
  if (limit > 0) keys = keys.slice(0, limit);
  if (!keys.length) {
    el.style.gridTemplateColumns = "";
    el.innerHTML = `<div class="empty">${q ? "no matching entries in this window" : esc(emptyMsg)}</div>`;
    return;
  }
  let max = 0;
  for (const k of keys) {
    const arr = rowsMap.get(k);
    for (let i = 0; i < cols.length; i++) {
      if (arr[i] > max) max = arr[i];
    }
  }
  const useLog = scale !== "linear";
  const denom = useLog ? Math.log1p(max) : max;
  const head = `<span></span>` +
    cols.map((c, i) => `<span class="hm-hour" title="${esc(colLabel(c, i))}">${esc(String(c))}</span>`).join("") +
    `<span class="hm-hour" style="text-align:right" title="${esc(totalTitle)}">${esc(totalHeader)}</span>`;
  const rowsHtml = keys.map((k) => {
    const arr = rowsMap.get(k);
    const cells = cols.map((c, i) => {
      const v = arr[i] || 0;
      const ratio = v > 0 && denom > 0 ? (useLog ? Math.log1p(v) / denom : v / denom) : 0;
      const pct = v > 0 ? Math.max(12, Math.round(ratio * 100)) : 0;
      const bg = v > 0 ? `background:color-mix(in srgb, var(--accent) ${pct}%, var(--inset))` : "";
      const tip = cellTitle ? cellTitle(k, c, i, v) : `${k} · ${colLabel(c, i)} · ${formatVal(v)}`;
      return `<span class="hm-cell" style="${bg}" title="${esc(tip)}"></span>`;
    }).join("");
    const tot = totals.get(k) || 0;
    const totStr = formatTotal ? formatTotal(tot) : formatVal(tot);
    return `<span class="hm-app" title="${esc(k)}">${esc(k)}</span>${cells}` +
      `<span class="hm-total" title="${esc(k + ": " + totStr)}">${esc(totStr)}</span>`;
  });
  el.style.gridTemplateColumns = `${labelWidth} repeat(${cols.length}, minmax(${colMinWidth}, 1fr)) ${totalWidth}`;
  el.innerHTML = head + rowsHtml.join("");
}

const HOURS_24 = [...Array(24).keys()];
const hourRangeLabel = (h) => `${String(h).padStart(2, "0")}:00–${String((h + 1) % 24).padStart(2, "0")}:00`;

function buildAppHourMatrix(buckets, valFn) {
  const rowsMap = new Map();
  const totals = new Map();
  for (const b of buckets || []) {
    const app = b.app || "Unknown";
    const h = b.hour;
    if (h < 0 || h > 23) continue;
    const v = valFn(b);
    if (!(v > 0)) continue;
    if (!rowsMap.has(app)) rowsMap.set(app, new Array(24).fill(0));
    rowsMap.get(app)[h] += v;
    totals.set(app, (totals.get(app) || 0) + v);
  }
  return { rowsMap, totals };
}

async function loadHeatmap() {
  const hours = parseInt($("heatmap-range").value, 10) || 24;
  const scope = $("heatmap-scope")?.value || "external";
  try {
    state.heatmapData = await getJSON(`/api/heatmap?metric=connections&hours=${hours}&scope=${encodeURIComponent(scope)}`);
  } catch (e) {
    $("heatmap").innerHTML = `<div class="empty">heatmap unavailable: ${esc(e.message)}</div>`;
    return;
  }
  renderHeatmap();
}

function renderHeatmap() {
  const d = state.heatmapData;
  if (!d) return;
  const { rowsMap, totals } = buildAppHourMatrix(d.buckets, (b) => b.count || 0);
  renderMatrixHeatmap("heatmap", {
    cols: HOURS_24,
    colLabel: hourRangeLabel,
    rowsMap,
    totals,
    filterQ: $("filter-heatmap")?.value,
    limit: parseInt($("heatmap-limit")?.value ?? "12", 10),
    scale: $("heatmap-scale")?.value || "log",
    emptyMsg: "no connections recorded in this window and scope yet",
    formatVal: (n) => `${n} connection${n === 1 ? "" : "s"}`,
    formatTotal: (n) => `${n} conn${n === 1 ? "" : "s"}`,
    totalHeader: "Conns",
    totalTitle: "Total connections in window",
    totalWidth: "5.4em",
  });
}

async function loadDataHeatmap() {
  const hours = parseInt($("data-heatmap-range")?.value, 10) || 24;
  const scope = $("data-heatmap-scope")?.value || "external";
  try {
    state.dataHeatmapData = await getJSON(`/api/heatmap?metric=bytes&hours=${hours}&scope=${encodeURIComponent(scope)}`);
  } catch (e) {
    if ($("data-heatmap")) $("data-heatmap").innerHTML = `<div class="empty">data heatmap unavailable: ${esc(e.message)}</div>`;
    return;
  }
  renderDataHeatmap();
}

function renderDataHeatmap() {
  const d = state.dataHeatmapData;
  if (!d) return;
  const dir = $("data-heatmap-dir")?.value || "total";
  const pick = (b) => dir === "in" ? (b.bytes_in || 0) : dir === "out" ? (b.bytes_out || 0) : ((b.bytes_in || 0) + (b.bytes_out || 0));
  const detailMap = new Map();
  for (const b of d.buckets || []) {
    const app = b.app || "Unknown";
    if (!detailMap.has(app)) detailMap.set(app, Array.from({ length: 24 }, () => ({ in: 0, out: 0 })));
    const slot = detailMap.get(app)[b.hour];
    if (slot) { slot.in += b.bytes_in || 0; slot.out += b.bytes_out || 0; }
  }
  const { rowsMap, totals } = buildAppHourMatrix(d.buckets, pick);
  renderMatrixHeatmap("data-heatmap", {
    cols: HOURS_24,
    colLabel: hourRangeLabel,
    rowsMap,
    totals,
    filterQ: $("filter-data-heatmap")?.value,
    limit: parseInt($("data-heatmap-limit")?.value ?? "12", 10),
    scale: $("data-heatmap-scale")?.value || "log",
    emptyMsg: "no per-app byte buckets recorded in this window yet (fills every 30s)",
    formatVal: (n) => fmtBytes(n),
    cellTitle: (app, h, i, v) => {
      const s = detailMap.get(app)?.[i] || { in: 0, out: 0 };
      return `${app} · ${hourRangeLabel(h)} · ${fmtBytes(v)} (↓ ${fmtBytes(s.in)} / ↑ ${fmtBytes(s.out)})`;
    },
    totalHeader: "Data",
    totalTitle: "Total bytes transferred in window",
    totalWidth: "5.2em",
  });
}

async function loadEnergyAppsHeatmap() {
  const hours = parseInt($("energy-apps-heatmap-range")?.value, 10) || 24;
  try {
    state.energyAppsHeatmapData = await getJSON(`/api/heatmap?metric=energy&hours=${hours}`);
  } catch (e) {
    if ($("energy-apps-heatmap")) $("energy-apps-heatmap").innerHTML = `<div class="empty">app energy heatmap unavailable: ${esc(e.message)}</div>`;
    return;
  }
  renderEnergyAppsHeatmap();
}

function renderEnergyAppsHeatmap() {
  const d = state.energyAppsHeatmapData;
  if (!d) return;
  const hasPower = (d.buckets || []).some((b) => (b.power || 0) > 0);
  const valFn = (b) => hasPower ? (b.power || 0) : (b.cpu || 0);
  const measured = state.energyData?.method === "powermetrics" || state.energyData?.method === "rapl";
  const unit = hasPower ? (measured ? "pwr·s" : "impact") : "CPU·s";
  const shortUnit = hasPower ? (measured ? "pwr·s" : "imp") : "CPU·s";
  const fmtE = (v) => v >= 100 ? Math.round(v) : v >= 10 ? v.toFixed(1) : v.toFixed(2);
  const { rowsMap, totals } = buildAppHourMatrix(d.buckets, valFn);
  renderMatrixHeatmap("energy-apps-heatmap", {
    cols: HOURS_24,
    colLabel: hourRangeLabel,
    rowsMap,
    totals,
    filterQ: $("filter-energy-apps-heatmap")?.value,
    limit: parseInt($("energy-apps-heatmap-limit")?.value ?? "12", 10),
    scale: $("energy-apps-heatmap-scale")?.value || "log",
    emptyMsg: "no per-app energy samples in this window yet",
    formatVal: (v) => `${fmtE(v)} ${unit}`,
    formatTotal: (v) => `${fmtE(v)} ${shortUnit}`,
    totalHeader: hasPower ? "Energy" : "CPU",
    totalTitle: hasPower ? `Total energy (${unit})` : "Total CPU seconds",
    totalWidth: "6em",
  });
}

async function loadEventsHeatmap() {
  const hours = parseInt($("events-heatmap-range")?.value, 10) || 24;
  const cat = $("events-heatmap-category")?.value || "privacy";
  try {
    state.eventsHeatmapData = await getJSON(`/api/heatmap?metric=events&hours=${hours}&category=${encodeURIComponent(cat)}`);
  } catch (e) {
    if ($("events-heatmap")) $("events-heatmap").innerHTML = `<div class="empty">event heatmap unavailable: ${esc(e.message)}</div>`;
    return;
  }
  renderEventsHeatmap();
}

function renderEventsHeatmap() {
  const d = state.eventsHeatmapData;
  if (!d) return;
  const { rowsMap, totals } = buildAppHourMatrix(d.buckets, (b) => b.count || 0);
  renderMatrixHeatmap("events-heatmap", {
    cols: HOURS_24,
    colLabel: hourRangeLabel,
    rowsMap,
    totals,
    filterQ: $("filter-events-heatmap")?.value,
    limit: parseInt($("events-heatmap-limit")?.value ?? "12", 10),
    scale: $("events-heatmap-scale")?.value || "log",
    emptyMsg: "no matching events recorded in this window yet",
    formatVal: (n) => `${n} event${n === 1 ? "" : "s"}`,
    formatTotal: (n) => `${n} ev`,
    totalHeader: "Events",
    totalTitle: "Total events in window",
    totalWidth: "4.6em",
  });
}

async function loadDomainsHeatmap() {
  const days = parseInt($("domains-heatmap-days")?.value, 10) || 14;
  try {
    state.domainsHeatmapData = await getJSON(`/api/heatmap?metric=domains&days=${days}`);
  } catch (e) {
    if ($("domains-heatmap")) $("domains-heatmap").innerHTML = `<div class="empty">domain heatmap unavailable: ${esc(e.message)}</div>`;
    return;
  }
  renderDomainsHeatmap();
}

function renderDomainsHeatmap() {
  const d = state.domainsHeatmapData;
  if (!d) return;
  const days = d.columns || [];
  if (!days.length) return;
  const dayIdx = new Map(days.map((day, i) => [day, i]));
  const shortCols = days.map((day) => day.slice(5)); // MM-DD
  const dir = $("domains-heatmap-dir")?.value || "total";
  const pick = (b) => dir === "in" ? (b.bytes_in || 0) : dir === "out" ? (b.bytes_out || 0) : ((b.bytes_in || 0) + (b.bytes_out || 0));
  const rowsMap = new Map();
  const detailMap = new Map();
  const totals = new Map();
  for (const b of d.buckets || []) {
    const dom = b.domain || "Unknown";
    const idx = dayIdx.get(b.day);
    if (idx === undefined) continue;
    const v = pick(b);
    if (!(v > 0)) continue;
    if (!rowsMap.has(dom)) {
      rowsMap.set(dom, new Array(days.length).fill(0));
      detailMap.set(dom, Array.from({ length: days.length }, () => ({ in: 0, out: 0 })));
    }
    rowsMap.get(dom)[idx] += v;
    detailMap.get(dom)[idx].in += b.bytes_in || 0;
    detailMap.get(dom)[idx].out += b.bytes_out || 0;
    totals.set(dom, (totals.get(dom) || 0) + v);
  }
  renderMatrixHeatmap("domains-heatmap", {
    cols: shortCols,
    colLabel: (_, i) => days[i],
    rowsMap,
    totals,
    filterQ: $("filter-domains-heatmap")?.value,
    limit: parseInt($("domains-heatmap-limit")?.value ?? "12", 10),
    scale: $("domains-heatmap-scale")?.value || "log",
    emptyMsg: "no domain traffic recorded in this window yet",
    formatVal: (n) => fmtBytes(n),
    cellTitle: (dom, _, i, v) => {
      const s = detailMap.get(dom)?.[i] || { in: 0, out: 0 };
      return `${dom} · ${days[i]} · ${fmtBytes(v)} (↓ ${fmtBytes(s.in)} / ↑ ${fmtBytes(s.out)})`;
    },
    totalHeader: "Data",
    totalTitle: "Total bytes transferred in window",
    colMinWidth: days.length > 14 ? "26px" : "34px",
    labelWidth: "minmax(140px, 220px)",
    totalWidth: "5.2em",
  });
}

function loadAllHeatmaps() {
  loadHeatmap();
  loadDataHeatmap();
  loadEnergyAppsHeatmap();
  loadEventsHeatmap();
  loadDomainsHeatmap();
}

$("heatmap-range").addEventListener("change", loadHeatmap);
$("heatmap-scope")?.addEventListener("change", loadHeatmap);
$("heatmap-limit")?.addEventListener("change", renderHeatmap);
$("heatmap-scale")?.addEventListener("change", renderHeatmap);
$("filter-heatmap")?.addEventListener("input", renderHeatmap);

$("data-heatmap-range")?.addEventListener("change", loadDataHeatmap);
$("data-heatmap-scope")?.addEventListener("change", loadDataHeatmap);
$("data-heatmap-dir")?.addEventListener("change", renderDataHeatmap);
$("data-heatmap-limit")?.addEventListener("change", renderDataHeatmap);
$("data-heatmap-scale")?.addEventListener("change", renderDataHeatmap);
$("filter-data-heatmap")?.addEventListener("input", renderDataHeatmap);

$("energy-apps-heatmap-range")?.addEventListener("change", loadEnergyAppsHeatmap);
$("energy-apps-heatmap-limit")?.addEventListener("change", renderEnergyAppsHeatmap);
$("energy-apps-heatmap-scale")?.addEventListener("change", renderEnergyAppsHeatmap);
$("filter-energy-apps-heatmap")?.addEventListener("input", renderEnergyAppsHeatmap);

$("events-heatmap-range")?.addEventListener("change", loadEventsHeatmap);
$("events-heatmap-category")?.addEventListener("change", loadEventsHeatmap);
$("events-heatmap-limit")?.addEventListener("change", renderEventsHeatmap);
$("events-heatmap-scale")?.addEventListener("change", renderEventsHeatmap);
$("filter-events-heatmap")?.addEventListener("input", renderEventsHeatmap);

$("domains-heatmap-days")?.addEventListener("change", loadDomainsHeatmap);
$("domains-heatmap-dir")?.addEventListener("change", renderDomainsHeatmap);
$("domains-heatmap-limit")?.addEventListener("change", renderDomainsHeatmap);
$("domains-heatmap-scale")?.addEventListener("change", renderDomainsHeatmap);
$("filter-domains-heatmap")?.addEventListener("input", renderDomainsHeatmap);

// ------------------------------------------------------ energy usage ----

/* Which apps drain the battery, and when: persisted per-minute energy
   samples (energy_samples + hour buckets) rendered as a battery drain
   chart, a ranked app table, and a weekday×hour heatmap. The measurement
   method badge says where the numbers come from -- the OS's per-process
   energy impact (no elevation) or its own accounting (powermetrics/RAPL,
   elevated) -- and never pretends an estimate is a measurement. */
const ENERGY_METHOD_LABELS = {
  "powermetrics": ["measured · powermetrics", "per-process energy from the OS's own accounting (elevated)"],
  "rapl": ["measured · RAPL", "package energy counter deltas × CPU share (elevated)"],
  "energy-impact": ["energy impact", "the OS's relative per-process energy score, like Activity Monitor's Energy tab"],
  "cpu-share": ["estimate · CPU share", "no per-process energy metric here: battery use is split by CPU share"],
};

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
  renderVisits();
});

$("visits-expand-all")?.addEventListener("click", () => {
  if (!state.expandedVisitGroups) state.expandedVisitGroups = new Set();
  for (const v of state.visits || []) state.expandedVisitGroups.add(v.label || v.domain);
  renderVisits();
});

$("visits-collapse-all")?.addEventListener("click", () => {
  if (state.expandedVisitGroups) state.expandedVisitGroups.clear();
  renderVisits();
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
    if (state.report) renderReport(state.report);
    return;
  }
  const btn = e.target.closest("[data-report-expand]");
  if (!btn) return;
  const table = btn.dataset.reportExpand;
  state.reportExpanded[table] = !state.reportExpanded[table];
  if (state.report) renderReport(state.report);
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
loadWifiTune();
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

function renderSettingsView() {
  const tabsEl = $("settings-tabs-list");
  const panelsEl = $("settings-panels-list");
  if (!tabsEl || !panelsEl) return;
  const prefs = state.uiPrefs || { tab_names: {}, panel_names: {}, panel_tabs: {} };
  const tabNames = prefs.tab_names || {};
  const panelNames = prefs.panel_names || {};
  const panelTabs = prefs.panel_tabs || {};

  const bindCounter = (input, maxLen) => {
    const counter = input.parentElement.querySelector(".settings-char");
    const update = () => {
      const len = input.value.trim().length;
      counter.textContent = `${len}/${maxLen}`;
      counter.classList.toggle("near-max", len >= maxLen - 2);
    };
    input.addEventListener("input", update);
    update();
  };

  const savedTabOrder = Array.isArray(prefs.tab_order) ? prefs.tab_order : [];
  const curTabOrder = [
    ...savedTabOrder.filter((t) => DEFAULT_TAB_ORDER.includes(t)),
    ...DEFAULT_TAB_ORDER.filter((t) => !savedTabOrder.includes(t)),
  ];
  const hiddenTabs = prefs.hidden_tabs || {};

  tabsEl.className = "settings-tabs-grid";
  tabsEl.innerHTML = curTabOrder.map((tabId) => {
    const defLabel = DEFAULT_PANEL_VIEW_LABELS[tabId];
    const val = tabNames[tabId] || defLabel;
    const checked = !hiddenTabs[tabId];
    return `<div class="settings-row settings-row-tab" data-settings-tab="${esc(tabId)}">` +
      `<button type="button" class="settings-drag" draggable="true" title="Drag to reorder tab">&#8942;&#8942;</button>` +
      `<input type="checkbox" class="settings-chk" data-tab-visible="${esc(tabId)}" title="Show or hide this tab"${checked ? " checked" : ""}>` +
      `<input class="filter settings-input" type="text" maxlength="${TAB_MAX_LEN}" ` +
      `data-tab-name="${esc(tabId)}" value="${esc(val)}" placeholder="${esc(defLabel)}" title="Default: ${esc(defLabel)}">` +
      `<span class="settings-char">0/${TAB_MAX_LEN}</span>` +
      `<span class="settings-move"><button type="button" data-tab-up="${esc(tabId)}" title="Move tab earlier">&uarr;</button><button type="button" data-tab-dn="${esc(tabId)}" title="Move tab later">&darr;</button></span>` +
      `</div>`;
  }).join("");
  tabsEl.querySelectorAll("input[data-tab-name]").forEach((inp) => bindCounter(inp, TAB_MAX_LEN));
  tabsEl.querySelectorAll("[data-tab-up]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const row = btn.closest(".settings-row-tab");
      const prev = row?.previousElementSibling;
      if (row && prev) tabsEl.insertBefore(row, prev);
    });
  });
  tabsEl.querySelectorAll("[data-tab-dn]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const row = btn.closest(".settings-row-tab");
      const next = row?.nextElementSibling;
      if (row && next) tabsEl.insertBefore(next, row);
    });
  });
  let draggedTabRow = null;
  tabsEl.querySelectorAll(".settings-drag").forEach((grip) => {
    const row = grip.closest(".settings-row-tab");
    grip.addEventListener("dragstart", (e) => {
      draggedTabRow = row;
      row.classList.add("settings-row-dragging");
      e.dataTransfer.effectAllowed = "move";
      e.dataTransfer.setData("text/plain", row.dataset.settingsTab);
    });
    grip.addEventListener("dragend", () => {
      row.classList.remove("settings-row-dragging");
      draggedTabRow = null;
    });
  });
  tabsEl.querySelectorAll(".settings-row-tab").forEach((row) => {
    row.addEventListener("dragover", (e) => {
      if (!draggedTabRow || draggedTabRow === row) return;
      e.preventDefault();
      const rect = row.getBoundingClientRect();
      const before = e.clientY < rect.top + rect.height / 2 || e.clientX < rect.left + rect.width / 2;
      tabsEl.insertBefore(draggedTabRow, before ? row : row.nextElementSibling);
    });
  });

  const tabOptions = Object.keys(DEFAULT_PANEL_VIEWS);
  const domOrder = [...$("dashboard-layout").querySelectorAll(":scope > .panel")].map((p) => p.id);
  const movableIds = [
    ...domOrder.filter((id) => DEFAULT_VISIBILITY_LABELS[id]),
    ...Object.keys(DEFAULT_VISIBILITY_LABELS).filter((id) => !domOrder.includes(id)),
  ];
  const byTab = Object.fromEntries(tabOptions.map((t) => [t, []]));
  for (const id of movableIds) {
    const defTab = Object.entries(DEFAULT_PANEL_VIEWS).find(([, ids]) => ids.includes(id))?.[0] || "dashboard";
    const curTab = panelTabs[id] && byTab[panelTabs[id]] ? panelTabs[id] : defTab;
    byTab[curTab].push({ id, defLabel: DEFAULT_VISIBILITY_LABELS[id], curTab, movable: true });
  }
  const reportDomOrder = [...$("report-view").querySelectorAll(":scope > .panel[data-section]")].map((p) => p.id);
  const reportIds = [
    ...reportDomOrder.filter((id) => DEFAULT_REPORT_PANEL_LABELS[id]),
    ...Object.keys(DEFAULT_REPORT_PANEL_LABELS).filter((id) => !reportDomOrder.includes(id)),
  ];
  const groups = [
    ...tabOptions.map((tabId) => ({
      tabId,
      title: PANEL_VIEW_LABELS[tabId] || DEFAULT_PANEL_VIEW_LABELS[tabId],
      movableTab: true,
      items: byTab[tabId],
    })),
    {
      tabId: "report",
      title: PANEL_VIEW_LABELS.report || DEFAULT_PANEL_VIEW_LABELS.report,
      movableTab: false,
      items: reportIds.map((id) =>
        ({ id, defLabel: DEFAULT_REPORT_PANEL_LABELS[id], curTab: "report", movable: false })),
    },
  ];

  const renderPanelRow = ({ id, defLabel, curTab, movable }) => {
    const val = panelNames[id] || defLabel;
    const dragCtrl = `<button type="button" class="settings-drag" draggable="true" title="Drag to reorder">&#8942;&#8942;</button>`;
    const visCtrl = movable
      ? `<input type="checkbox" class="settings-chk" data-panel-visible="${esc(id)}" title="Show or hide this panel"${state.tableVisibility[id] !== false ? " checked" : ""}>`
      : `<span></span>`;
    const tabCtrl = movable
      ? `<select class="filter" data-panel-tab="${esc(id)}">` +
        tabOptions.map((t) => `<option value="${esc(t)}"${t === curTab ? " selected" : ""}>${esc(PANEL_VIEW_LABELS[t] || DEFAULT_PANEL_VIEW_LABELS[t])}</option>`).join("") +
        `</select>`
      : `<span class="settings-fixed">Report</span>`;
    const moveCtrl = `<span class="settings-move"><button type="button" data-move-up="${esc(id)}" title="Move up">&uarr;</button><button type="button" data-move-dn="${esc(id)}" title="Move down">&darr;</button></span>`;
    return `<div class="settings-row settings-row-panel" data-settings-panel="${esc(id)}" data-movable="${movable ? "1" : "0"}">` +
      dragCtrl +
      visCtrl +
      `<input class="filter settings-input" type="text" maxlength="${PANEL_MAX_LEN}" ` +
      `data-panel-name="${esc(id)}" value="${esc(val)}" placeholder="${esc(defLabel)}" title="Default: ${esc(defLabel)}">` +
      `<span class="settings-char">0/${PANEL_MAX_LEN}</span>` +
      tabCtrl +
      moveCtrl +
      `</div>`;
  };

  panelsEl.className = "settings-panels-groups";
  panelsEl.innerHTML = groups.map((g) => `
    <div class="settings-tab-group" data-settings-group="${esc(g.tabId)}">
      <div class="settings-tab-group-head">
        <span class="settings-tab-group-title">
          ${g.movableTab ? `<input type="checkbox" class="settings-chk" data-group-all="${esc(g.tabId)}" title="Show or hide all panels in this tab">` : ""}
          <span>${esc(g.title)}</span>
        </span>
        <span class="visibility-group-count">${g.items.length}</span>
      </div>
      ${g.items.length ? g.items.map(renderPanelRow).join("") : '<div class="settings-empty dim" style="font-size:11.5px;padding:4px 0">No panels in this tab</div>'}
    </div>`).join("");

  const syncGroupCountsAndChecks = () => {
    panelsEl.querySelectorAll(".settings-tab-group").forEach((grp) => {
      const rows = [...grp.querySelectorAll(".settings-row-panel")];
      const cnt = grp.querySelector(".visibility-group-count");
      if (cnt) cnt.textContent = String(rows.length);
      const emptyEl = grp.querySelector(".settings-empty");
      if (rows.length === 0 && !emptyEl) {
        const div = document.createElement("div");
        div.className = "settings-empty dim";
        div.style.cssText = "font-size:11.5px;padding:4px 0";
        div.textContent = "No panels in this tab";
        grp.append(div);
      } else if (rows.length > 0 && emptyEl) {
        emptyEl.remove();
      }
      const allChk = grp.querySelector("input[data-group-all]");
      if (allChk) {
        const chks = [...grp.querySelectorAll("input[data-panel-visible]")];
        allChk.checked = chks.length > 0 && chks.every((c) => c.checked);
        allChk.indeterminate = chks.some((c) => c.checked) && chks.some((c) => !c.checked);
        allChk.disabled = chks.length === 0;
      }
    });
  };
  syncGroupCountsAndChecks();

  panelsEl.querySelectorAll("input[data-panel-name]").forEach((inp) => bindCounter(inp, PANEL_MAX_LEN));
  panelsEl.querySelectorAll("input[data-panel-visible]").forEach((chk) => {
    chk.addEventListener("change", async () => {
      const id = chk.dataset.panelVisible;
      const previous = { ...state.tableVisibility };
      state.tableVisibility[id] = chk.checked;
      applyPanelDisplay();
      syncGroupCountsAndChecks();
      try {
        await postJSON("/api/table-visibility", { visibility: { [id]: chk.checked } });
      } catch (e) {
        state.tableVisibility = previous;
        chk.checked = state.tableVisibility[id] !== false;
        applyPanelDisplay();
        syncGroupCountsAndChecks();
        if ($("settings-msg")) {
          $("settings-msg").textContent = `Could not save visibility: ${e.message}`;
          $("settings-msg").style.color = "var(--red)";
        }
      }
    });
  });

  panelsEl.querySelectorAll("input[data-group-all]").forEach((allChk) => {
    allChk.addEventListener("change", async () => {
      const grp = allChk.closest(".settings-tab-group");
      const chks = [...grp.querySelectorAll("input[data-panel-visible]")];
      const changes = {};
      const previous = { ...state.tableVisibility };
      for (const c of chks) {
        c.checked = allChk.checked;
        changes[c.dataset.panelVisible] = allChk.checked;
        state.tableVisibility[c.dataset.panelVisible] = allChk.checked;
      }
      applyPanelDisplay();
      syncGroupCountsAndChecks();
      try {
        await postJSON("/api/table-visibility", { visibility: changes });
      } catch (e) {
        state.tableVisibility = previous;
        for (const c of chks) c.checked = state.tableVisibility[c.dataset.panelVisible] !== false;
        applyPanelDisplay();
        syncGroupCountsAndChecks();
      }
    });
  });

  const syncDomOrderFromSettings = (isReport = false) => {
    if (isReport) {
      const container = $("report-view");
      const rIds = [...panelsEl.querySelectorAll('[data-settings-group="report"] [data-settings-panel]')]
        .map((row) => row.dataset.settingsPanel);
      for (const id of rIds) {
        const p = $(id);
        if (p) container.append(p);
      }
      saveReportLayout();
      return;
    }
    const container = $("dashboard-layout");
    const ids = [...panelsEl.querySelectorAll('[data-movable="1"]')]
      .map((row) => row.dataset.settingsPanel)
      .filter((id) => DEFAULT_VISIBILITY_LABELS[id]);
    for (const id of ids) {
      const p = $(id);
      if (p) container.append(p);
    }
    saveDashboardLayout();
  };

  panelsEl.querySelectorAll("[data-move-up]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const row = btn.closest(".settings-row-panel");
      const prev = row?.previousElementSibling;
      if (row && prev && prev.dataset.settingsPanel) {
        row.parentElement.insertBefore(row, prev);
        syncDomOrderFromSettings(row.dataset.movable !== "1");
      }
    });
  });
  panelsEl.querySelectorAll("[data-move-dn]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const row = btn.closest(".settings-row-panel");
      const next = row?.nextElementSibling;
      if (row && next && next.dataset.settingsPanel) {
        row.parentElement.insertBefore(next, row);
        syncDomOrderFromSettings(row.dataset.movable !== "1");
      }
    });
  });

  let draggedRow = null;
  panelsEl.querySelectorAll(".settings-drag").forEach((grip) => {
    const row = grip.closest(".settings-row-panel");
    grip.addEventListener("dragstart", (e) => {
      draggedRow = row;
      row.classList.add("settings-row-dragging");
      e.dataTransfer.effectAllowed = "move";
      e.dataTransfer.setData("text/plain", row.dataset.settingsPanel);
    });
    grip.addEventListener("dragend", () => {
      row.classList.remove("settings-row-dragging");
      panelsEl.querySelectorAll(".settings-tab-group.drag-over").forEach((g) => g.classList.remove("drag-over"));
      const wasReport = row.dataset.movable !== "1";
      draggedRow = null;
      syncGroupCountsAndChecks();
      syncDomOrderFromSettings(wasReport);
    });
  });
  panelsEl.querySelectorAll(".settings-row-panel").forEach((row) => {
    row.addEventListener("dragover", (e) => {
      if (!draggedRow || draggedRow === row) return;
      const sameFamily = draggedRow.dataset.movable === row.dataset.movable;
      if (!sameFamily) return;
      e.preventDefault();
      const targetGrp = row.closest(".settings-tab-group");
      if (draggedRow.dataset.movable === "1" && targetGrp) {
        const sel = draggedRow.querySelector("select[data-panel-tab]");
        if (sel && targetGrp.dataset.settingsGroup && sel.value !== targetGrp.dataset.settingsGroup) {
          sel.value = targetGrp.dataset.settingsGroup;
        }
      }
      const rect = row.getBoundingClientRect();
      const before = e.clientY < rect.top + rect.height / 2;
      row.parentElement.insertBefore(draggedRow, before ? row : row.nextElementSibling);
      syncGroupCountsAndChecks();
    });
  });
  panelsEl.querySelectorAll(".settings-tab-group").forEach((grp) => {
    grp.addEventListener("dragover", (e) => {
      if (!draggedRow || draggedRow.dataset.movable !== "1" || grp.dataset.settingsGroup === "report") return;
      e.preventDefault();
      grp.classList.add("drag-over");
      if (draggedRow.parentElement !== grp && !e.target.closest(".settings-row-panel")) {
        grp.append(draggedRow);
        const sel = draggedRow.querySelector("select[data-panel-tab]");
        if (sel) sel.value = grp.dataset.settingsGroup;
        syncGroupCountsAndChecks();
      }
    });
    grp.addEventListener("dragleave", (e) => {
      if (!grp.contains(e.relatedTarget)) grp.classList.remove("drag-over");
    });
  });

  const applyFilter = () => {
    const q = ($("settings-panel-filter")?.value || "").trim().toLowerCase();
    panelsEl.querySelectorAll(".settings-tab-group").forEach((grp) => {
      let shown = 0;
      grp.querySelectorAll(".settings-row-panel").forEach((row) => {
        const name = (row.querySelector("input[data-panel-name]")?.value || "").toLowerCase();
        const defName = (row.querySelector("input[data-panel-name]")?.placeholder || "").toLowerCase();
        const hit = !q || name.includes(q) || defName.includes(q);
        row.hidden = !hit;
        if (hit) shown++;
      });
      grp.hidden = q !== "" && shown === 0;
    });
  };
  const filterInput = $("settings-panel-filter");
  if (filterInput) {
    filterInput.oninput = applyFilter;
    applyFilter();
  }
}

function collectSettingsFormPrefs() {
  const tab_names = {};
  const tab_order = [];
  const hidden_tabs = {};
  document.querySelectorAll("#settings-tabs-list .settings-row-tab").forEach((row) => {
    const id = row.dataset.settingsTab;
    if (id) tab_order.push(id);
    const inp = row.querySelector("input[data-tab-name]");
    const val = inp?.value.trim() || "";
    if (val && val !== DEFAULT_PANEL_VIEW_LABELS[id]) tab_names[id] = val;
    const chk = row.querySelector("input[data-tab-visible]");
    if (chk && !chk.checked) hidden_tabs[id] = true;
  });
  const panel_names = {};
  document.querySelectorAll("#settings-panels-list input[data-panel-name]").forEach((inp) => {
    const id = inp.dataset.panelName;
    const val = inp.value.trim();
    const def = DEFAULT_VISIBILITY_LABELS[id] || DEFAULT_REPORT_PANEL_LABELS[id];
    if (val && val !== def) panel_names[id] = val;
  });
  const panel_tabs = {};
  document.querySelectorAll("#settings-panels-list select[data-panel-tab]").forEach((sel) => {
    const id = sel.dataset.panelTab;
    const defTab = Object.entries(DEFAULT_PANEL_VIEWS).find(([, ids]) => ids.includes(id))?.[0];
    if (sel.value && sel.value !== defTab) panel_tabs[id] = sel.value;
  });
  return { tab_names, panel_names, panel_tabs, tab_order, hidden_tabs };
}

$("settings-apply")?.addEventListener("click", () => {
  const msg = $("settings-msg");
  applyUIPrefs(collectSettingsFormPrefs());
  renderSettingsView();
  if ($("settings-discard")) $("settings-discard").hidden = false;
  if (msg) {
    msg.textContent = "Preview active (unsaved — click Save to keep)";
    msg.style.color = "var(--amber)";
  }
});

$("settings-discard")?.addEventListener("click", async () => {
  const msg = $("settings-msg");
  await loadUIPrefs();
  renderSettingsView();
  if ($("settings-discard")) $("settings-discard").hidden = true;
  if (msg) {
    msg.textContent = "Preview discarded";
    msg.style.color = "var(--dim)";
    setTimeout(() => { msg.textContent = ""; }, 3000);
  }
});

$("settings-save")?.addEventListener("click", async () => {
  const msg = $("settings-msg");
  try {
    const res = await postJSON("/api/ui-prefs", { prefs: collectSettingsFormPrefs() });
    applyUIPrefs(res.prefs);
    renderSettingsView();
    if ($("settings-discard")) $("settings-discard").hidden = true;
    if (msg) {
      msg.textContent = "Saved";
      msg.style.color = "var(--green)";
      setTimeout(() => { msg.textContent = ""; }, 4000);
    }
  } catch (e) {
    if (msg) {
      msg.textContent = e.message;
      msg.style.color = "var(--red)";
    }
  }
});

$("settings-save-default")?.addEventListener("click", async () => {
  const msg = $("settings-msg");
  try {
    await postJSON("/api/ui-prefs", { prefs: collectSettingsFormPrefs() });
    const res = await postJSON("/api/ui-prefs", { save_default: true });
    state.customDefault = res.has_custom_default ? res.custom_default : null;
    applyUIPrefs(res.prefs);
    renderSettingsView();
    if ($("settings-discard")) $("settings-discard").hidden = true;
    if (msg) {
      msg.textContent = "Saved as your default arrangement";
      msg.style.color = "var(--green)";
      setTimeout(() => { msg.textContent = ""; }, 4000);
    }
  } catch (e) {
    if (msg) {
      msg.textContent = e.message;
      msg.style.color = "var(--red)";
    }
  }
});

$("settings-reset")?.addEventListener("click", async () => {
  if (!confirm("Reset all tab names, panel names, tab placements, and custom default back to shipped defaults?")) {
    return;
  }
  const msg = $("settings-msg");
  try {
    const res = await postJSON("/api/ui-prefs", { reset: true });
    state.customDefault = null;
    applyUIPrefs(res.prefs);
    renderSettingsView();
    if ($("settings-discard")) $("settings-discard").hidden = true;
    if (msg) {
      msg.textContent = "Restored shipped defaults";
      msg.style.color = "var(--green)";
      setTimeout(() => { msg.textContent = ""; }, 4000);
    }
  } catch (e) {
    if (msg) {
      msg.textContent = e.message;
      msg.style.color = "var(--red)";
    }
  }
});

let wifiTunePollTimer = null;

async function loadWifiTune() {
  try {
    const d = await getJSON("/api/wifi-tune");
    renderWifiTune(d);
    if (d.running && !wifiTunePollTimer) {
      wifiTunePollTimer = setInterval(loadWifiTune, 3000);
    } else if (!d.running && wifiTunePollTimer) {
      clearInterval(wifiTunePollTimer);
      wifiTunePollTimer = null;
    }
  } catch (e) { console.warn("wifi-tune", e); }
}

function renderWifiTune(d) {
  const btn = $("wifi-tune-run");
  const statusEl = $("wifi-tune-status");
  if (btn) {
    btn.disabled = !!d.running;
    btn.textContent = d.running ? "Running test…" : "Run Wi-Fi test";
  }
  if (statusEl) {
    if (d.running) {
      statusEl.style.display = "";
      statusEl.className = "tag tag-est";
      statusEl.textContent = "testing (~30–90s)…";
    } else if (d.last_error) {
      statusEl.style.display = "";
      statusEl.className = "tag tag-err";
      statusEl.textContent = d.last_error;
    } else {
      statusEl.style.display = "none";
    }
  }
  const recsEl = $("wifi-tune-recs");
  if (recsEl) {
    const recs = d.recommendations || [];
    recsEl.innerHTML = recs.length
      ? recs.map((r, i) => `<div class="rec-item">${i === 0 ? "<b>Advice:</b> " : "• "}${esc(r)}</div>`).join("")
      : "";
  }
  const rows = d.rows || [];
  if ($("wifi-tune-clear")) $("wifi-tune-clear").hidden = rows.length === 0;
  if ($("wifi-tune-count")) {
    $("wifi-tune-count").textContent = rows.length ? `${rows.length} run${rows.length === 1 ? "" : "s"}` : "";
  }
  const tbl = $("tbl-wifi-tune")?.querySelector("tbody");
  if (!tbl) return;
  if (!rows.length) {
    tbl.innerHTML = '<tr><td colspan="14" class="dim">no Wi-Fi tuner runs yet &mdash; click Run Wi-Fi test</td></tr>';
    return;
  }
  const bestTime = d.best?.time || "";
  tbl.innerHTML = rows.map((r) => {
    const isBest = bestTime && r.time === bestTime && r.score === d.best.score;
    return `<tr class="${isBest ? "wifi-best" : ""}">` +
      `<td>${esc(r.time)}${isBest ? ' <span class="tag tag-ok">best</span>' : ""}</td>` +
      `<td>${esc(r.os)}/${esc(r.arch)}</td>` +
      `<td>${esc(r.band)}</td>` +
      `<td>${r.channel}</td>` +
      `<td>${r.width} MHz</td>` +
      `<td>${r.signal} dBm</td>` +
      `<td>${Number(r.router_ms).toFixed(1)}</td>` +
      `<td>${Number(r.jitter_ms).toFixed(1)} ms</td>` +
      `<td>${Number(r.loss_pct).toFixed(1)}%</td>` +
      `<td>${Number(r.down_mbps).toFixed(1)} Mbps</td>` +
      `<td>${Number(r.up_mbps).toFixed(1)} Mbps</td>` +
      `<td>${r.rpm}</td>` +
      `<td><b>${Number(r.score).toFixed(1)}</b></td>` +
      `<td><button type="button" class="filter-x" data-wifi-del="${esc(r.time)}" title="Delete this run">&times;</button></td>` +
      `</tr>`;
  }).join("");
}

$("wifi-tune-run")?.addEventListener("click", async () => {
  try {
    await postJSON("/api/wifi-tune/run", {});
  } catch (e) { console.warn("wifi-tune run", e); }
  loadWifiTune();
});

$("wifi-tune-clear")?.addEventListener("click", async () => {
  if (!confirm("Delete all Wi-Fi tuner history?")) return;
  try {
    const d = await postJSON("/api/wifi-tune/delete", { all: true });
    renderWifiTune(d);
  } catch (e) { console.warn("wifi-tune clear", e); }
});

$("tbl-wifi-tune")?.addEventListener("click", async (e) => {
  const btn = e.target.closest("[data-wifi-del]");
  if (!btn) return;
  try {
    const d = await postJSON("/api/wifi-tune/delete", { time: btn.dataset.wifiDel });
    renderWifiTune(d);
  } catch (err) { console.warn("wifi-tune delete", err); }
});

function refreshLiveViews() {
  updatePrivacyCard();
  loadLiveConnections();
  loadTraffic();
  loadDestinations();
  loadBattery();
  loadEnergy();
  loadBlocks();
loadProfiles();
loadLANDevices();
  loadSummary();
  loadStatus();
}
document.addEventListener("visibilitychange", () => {
  if (!document.hidden && !state.paused) refreshLiveViews();
});
