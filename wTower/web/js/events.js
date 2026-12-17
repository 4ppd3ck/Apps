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

