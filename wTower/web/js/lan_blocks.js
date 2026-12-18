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

