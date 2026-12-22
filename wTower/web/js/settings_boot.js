function renderSettingsView() {
  const tabsEl = $("settings-tabs-list");
  const panelsEl = $("settings-panels-list");
  if (!tabsEl || !panelsEl) return;
  const prefs = state.uiPrefs || { tab_names: {}, panel_names: {}, panel_tabs: {} };
  const tabNames = prefs.tab_names || {};
  const panelNames = prefs.panel_names || {};
  const panelTabs = prefs.panel_tabs || {};

  const bindNameValidation = (input, maxLen) => {
    const check = () => {
      const val = input.value;
      const tooLong = val.trim().length > maxLen;
      const badChar = /[^a-zA-Z0-9 _.\-&()/]/.test(val.trim());
      const invalid = tooLong || badChar;
      input.classList.toggle("input-invalid", invalid);
      input.setCustomValidity(
        tooLong ? `Max ${maxLen} characters` : (badChar ? "Unsupported character" : "")
      );
    };
    input.addEventListener("input", check);
    check();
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
      `<input class="filter settings-input" type="text" ` +
      `data-tab-name="${esc(tabId)}" value="${esc(val)}" placeholder="${esc(defLabel)}" title="Default: ${esc(defLabel)}">` +
      `</div>`;
  }).join("");
  tabsEl.querySelectorAll("input[data-tab-name]").forEach((inp) => bindNameValidation(inp, TAB_MAX_LEN));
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
      : `<span class="settings-chk-spacer"></span>`;
    const tabCtrl = movable
      ? `<select class="filter" data-panel-tab="${esc(id)}">` +
        tabOptions.map((t) => `<option value="${esc(t)}"${t === curTab ? " selected" : ""}>${esc(PANEL_VIEW_LABELS[t] || DEFAULT_PANEL_VIEW_LABELS[t])}</option>`).join("") +
        `</select>`
      : `<span class="settings-fixed">Report</span>`;
    return `<div class="settings-row settings-row-panel" data-settings-panel="${esc(id)}" data-movable="${movable ? "1" : "0"}">` +
      dragCtrl +
      visCtrl +
      `<input class="filter settings-input" type="text" ` +
      `data-panel-name="${esc(id)}" value="${esc(val)}" placeholder="${esc(defLabel)}" title="Default: ${esc(defLabel)}">` +
      tabCtrl +
      `</div>`;
  };

  const COLLAPSE_KEY = "wtower_settings_collapsed_groups";
  const loadCollapsedGroups = () => {
    try {
      const raw = localStorage.getItem(COLLAPSE_KEY);
      return new Set(raw ? JSON.parse(raw) : []);
    } catch {
      return new Set();
    }
  };
  const saveCollapsedGroups = (set) => {
    try { localStorage.setItem(COLLAPSE_KEY, JSON.stringify([...set])); } catch {}
  };
  const collapsedGroups = loadCollapsedGroups();

  panelsEl.className = "settings-panels-groups";
  panelsEl.innerHTML = groups.map((g) => `
    <div class="settings-tab-group" data-settings-group="${esc(g.tabId)}">
      <div class="settings-tab-group-head" role="button" tabindex="0" aria-expanded="true">
        <span class="settings-tab-group-title">
          <button type="button" class="settings-group-toggle" tabindex="-1" aria-hidden="true">&#9662;</button>
          ${g.movableTab ? `<input type="checkbox" class="settings-chk" data-group-all="${esc(g.tabId)}" title="Show or hide all panels in this tab">` : ""}
          <span>${esc(g.title)}</span>
        </span>
        <span class="settings-group-head-right">
          <span class="visibility-group-count">${g.items.length}</span>
        </span>
      </div>
      ${g.items.length ? g.items.map(renderPanelRow).join("") : '<div class="settings-empty dim" style="font-size:11.5px;padding:4px 0">No panels in this tab</div>'}
    </div>`).join("");

  const toggleAllBtn = $("settings-panels-toggle-all");
  const isFiltered = () => (($("settings-panel-filter")?.value || "").trim() !== "");
  const syncCollapseUI = () => {
    const filtering = isFiltered();
    const visibleGroups = [...panelsEl.querySelectorAll(".settings-tab-group")].filter((g) => !g.hidden);
    panelsEl.querySelectorAll(".settings-tab-group").forEach((grp) => {
      const collapsed = !filtering && collapsedGroups.has(grp.dataset.settingsGroup);
      grp.classList.toggle("collapsed", collapsed);
      const head = grp.querySelector(".settings-tab-group-head");
      if (head) head.setAttribute("aria-expanded", collapsed ? "false" : "true");
    });
    if (toggleAllBtn) {
      const allCollapsed = !filtering && visibleGroups.length > 0 && visibleGroups.every((g) => collapsedGroups.has(g.dataset.settingsGroup));
      toggleAllBtn.textContent = allCollapsed ? "Expand all" : "Collapse all";
      toggleAllBtn.disabled = filtering || visibleGroups.length === 0;
    }
  };
  const toggleGroup = (grp) => {
    const id = grp.dataset.settingsGroup;
    if (!id) return;
    if (collapsedGroups.has(id)) collapsedGroups.delete(id);
    else collapsedGroups.add(id);
    saveCollapsedGroups(collapsedGroups);
    syncCollapseUI();
  };
  panelsEl.querySelectorAll(".settings-tab-group-head").forEach((head) => {
    const grp = head.closest(".settings-tab-group");
    head.addEventListener("click", (e) => {
      if (e.target.closest("input[data-group-all]")) return;
      toggleGroup(grp);
    });
    head.addEventListener("keydown", (e) => {
      if (e.target.closest("input[data-group-all]")) return;
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        toggleGroup(grp);
      }
    });
  });
  if (toggleAllBtn) {
    toggleAllBtn.onclick = () => {
      if (isFiltered()) return;
      const visibleGroups = [...panelsEl.querySelectorAll(".settings-tab-group")].filter((g) => !g.hidden);
      const allCollapsed = visibleGroups.length > 0 && visibleGroups.every((g) => collapsedGroups.has(g.dataset.settingsGroup));
      for (const g of visibleGroups) {
        if (allCollapsed) collapsedGroups.delete(g.dataset.settingsGroup);
        else collapsedGroups.add(g.dataset.settingsGroup);
      }
      saveCollapsedGroups(collapsedGroups);
      syncCollapseUI();
    };
  }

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

  panelsEl.querySelectorAll("input[data-panel-name]").forEach((inp) => bindNameValidation(inp, PANEL_MAX_LEN));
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
    syncCollapseUI();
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
// the Wi-Fi tuning poller is defined here, so it is booted here (report.js used
// to start it while this file had not loaded yet)
loadWifiTune();
