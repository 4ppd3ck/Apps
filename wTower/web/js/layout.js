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
        if ($("visibility-msg")) $("visibility-msg").textContent = "";
      } catch (error) {
        console.warn("table visibility", error);
        if ($("visibility-msg")) $("visibility-msg").textContent = `Could not save visibility: ${error.message}`;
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
    if ($("visibility-msg")) $("visibility-msg").textContent = "";
  } catch (error) {
    console.warn("dashboard layout", error);
    if ($("visibility-msg")) $("visibility-msg").textContent = `Could not save dashboard layout: ${error.message}`;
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
    if ($("visibility-msg")) $("visibility-msg").textContent = `Could not load dashboard layout: ${error.message}`;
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

