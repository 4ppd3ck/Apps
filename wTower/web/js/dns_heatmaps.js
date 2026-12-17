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

