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
  keepScroll(renderConnectionHistory);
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
  keepScroll(renderLiveConnections);
});
multiFilters["app-live-conns"] = createMultiFilter("app-live-conns", {
  allLabel: "All apps", live: true, onChange: renderLiveConnections });
$("scope-live-conns").addEventListener("change", renderLiveConnections);
$("protocol-live-conns").addEventListener("change", renderLiveConnections);
// the *Blocks / DNS / power renderers live in later scripts (lan_blocks.js,
// traffic.js, dns_heatmaps.js): reference them lazily, never by value here
$("filter-blocks").addEventListener("input", () => renderBlocks());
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
$("filter-power").addEventListener("input", () => renderPowerTable());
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
  keepScroll(renderGeoCountries);
});
clickSort("tbl-live-conns", state.sortLive, renderLiveConnections,
  ["app", "pid", "user", "proto", "remote", "service", "local", "geo",
   "duration", "bytes_in", "bytes_out", "state"]);
clickSort("tbl-connection-summary", state.sortConnSummary,
  renderConnectionSummary, ["proto", "state", "count"]);
clickSort("tbl-blocks", state.sortBlocks, () => loadBlocks(),
  ["ts", "type", "target", "status", "detail"]);
clickSort("tbl-dns-rules", state.sortDnsRules, () => loadDNS(),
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
// hide themselves while a table is in a flat mode). The registry lives here,
// above the wire calls, so the wiring at load time can reach it.
const groupToggleSync = {};
wireGroupToggles("live-expand-all",
  () => state.visibleLiveGroupKeys, state.expandedLiveGroups,
  renderLiveConnections);
wireGroupToggles("geo-expand-all",
  () => state.visibleCountryGroupKeys, state.expandedCountryGroups,
  renderGeoCountries);
wireGroupToggles("sites-expand-all",
  () => state.visibleSiteGroupKeys, state.expandedDestGroups, renderSites);
wireGroupToggles("history-expand-all",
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
  keepScroll(renderSites);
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

/* Expand all / collapse all for the groupable tables, as a single button
   that flips its label: "Collapse all" while any visible group is expanded,
   "Expand all" otherwise. Expand affects the groups currently visible after
   filtering (each render stashes their keys in state); collapse clears the
   whole set. The button hides while a table is in a flat (ungrouped) mode. */
function wireGroupToggles(btnId, keySource, expandedSet, rerender) {
  const btn = $(btnId);
  btn.addEventListener("click", () => {
    const keys = keySource();
    if (keys.some((k) => expandedSet.has(k))) expandedSet.clear();
    else for (const key of keys) expandedSet.add(key);
    keepScroll(rerender);
  });
  groupToggleSync[btnId] = () => {
    btn.textContent = keySource().some((k) => expandedSet.has(k))
      ? "Collapse all" : "Expand all";
  };
  groupToggleSync[btnId]();
}

function setGroupTogglesVisible(btnId, visible) {
  $(btnId).hidden = !visible;
  if (visible && groupToggleSync[btnId]) groupToggleSync[btnId]();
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
    setGroupTogglesVisible("geo-expand-all", false);
    body.innerHTML = sortRowsBy(rows, state.sortGeo)
      .map((row) => countryFlatRowHTML(row)).join("") ||
      '<tr><td colspan="9" class="dim">no external destinations match these filters</td></tr>';
    const total = state.destinations.countries.length;
    $("geo-countries-count").textContent =
      `${rows.length} of ${total} IP${total === 1 ? "" : "s"}`;
    return;
  }
  setGroupTogglesVisible("geo-expand-all", true);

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
    setGroupTogglesVisible("sites-expand-all", false);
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
    setGroupTogglesVisible("sites-expand-all", true);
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
    setGroupTogglesVisible("live-expand-all", false);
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
  setGroupTogglesVisible("live-expand-all", true);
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

