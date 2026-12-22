'use strict';
/* wPurge dashboard — talks to the local Go server. The client only ever
   sends rule IDs / app paths that the server itself enumerated; all paths
   are derived and re-validated server-side. Scanning runs as a background
   job; the UI polls /api/scan/poll and renders the full report when done. */

const $ = s => document.querySelector(s);
const esc = t => String(t ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
function keepScroll(render) {
  const y = window.scrollY;
  render();
  if (Math.abs(window.scrollY - y) > 1) window.scrollTo(0, y);
}
const CAT_ICON = { Caches: '🗃️', Development: '🛠️', Logs: '📜', System: '⚙️', Trash: '🗑️', Downloads: '📥', Docker: '🐳', AI: '🤖', Custom: '📁' };
const OS_NAME = { darwin: 'macOS', windows: 'Windows', linux: 'Linux' };
let report = null;
let info = null; // /api/info payload — the header line and the summary panel's composition bar read its disk figures
const selected = new Set();
let tab = localStorage.getItem('wpurge.tab') || 'buildup';
let pollTimer = null;
let onboardShown = false; // assigned in initOnboarding; must be declared — this is a strict-mode script

function appResource(path) {
  return new URL(path.replace(/^\/+/, ''), document.baseURI).href;
}

function fmtBytes(n) {
  if (!n) return '0 B';
  const u = ['B','KB','MB','GB','TB'];
  const i = Math.min(u.length - 1, Math.floor(Math.log(n) / Math.log(1024)));
  return (n / Math.pow(1024, i)).toFixed(i ? 1 : 0) + ' ' + u[i];
}

// api calls the JSON API: POST with a body by default, or another method
// when given (api('/api/folders', {path}, 'DELETE')). Errors carry the
// response payload (step logs ride along).
async function api(path, body, method) {
  const opt = { method: method || (body ? 'POST' : 'GET') };
  if (body) {
    opt.headers = { 'Content-Type': 'application/json' };
    opt.body = JSON.stringify(body);
  }
  const r = await fetch(appResource(path), opt);
  const data = await r.json().catch(() => ({}));
  if (!r.ok) {
    const err = new Error(data.error || ('HTTP ' + r.status));
    err.payload = data; // error payloads can carry the operation's step log
    throw err;
  }
  return data;
}

function toast(msg, isErr) {
  toastAction(msg, null, isErr);
}

// toastAction shows a message with an optional inline action button
// (label + fn), e.g. the post-clean Undo. Auto-dismisses a little faster
// when an action is pending so the choice stays timely.
function toastAction(msg, action, isErr) {
  const t = $('#toast');
  t.innerHTML = '';
  const span = document.createElement('span');
  span.textContent = msg;
  t.appendChild(span);
  if (action && action.label && action.fn) {
    const b = document.createElement('button');
    b.className = 'btn small ghost toast-act';
    b.textContent = action.label;
    b.addEventListener('click', () => {
      clearTimeout(t._h);
      t.hidden = true;
      action.fn();
    });
    t.appendChild(b);
  }
  t.classList.toggle('err', !!isErr);
  t.hidden = false;
  clearTimeout(t._h);
  t._h = setTimeout(() => { t.hidden = true; }, action ? 9000 : 4200);
}

function showError(msg) {
  const el = $('#error');
  el.textContent = '⚠️ ' + msg;
  el.hidden = false;
}

/* ---------- theme ---------- */

function setTheme(t) {
  document.documentElement.dataset.theme = t;
  localStorage.setItem('wpurge.theme', t);
  $('#themeBtn').textContent = t === 'dark' ? '☀️' : '🌙';
}
$('#themeBtn').addEventListener('click', () =>
  setTheme(document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark'));

/* ---------- guardrails ---------- */

let guardrails = true;

function renderGuardBtn() {
  const b = $('#guardBtn');
  b.textContent = guardrails ? '🛡️ Guardrails' : '⚠️ Guardrails off';
  b.classList.toggle('off', !guardrails);
  b.title = guardrails
    ? 'Guardrails are on: system and shared locations (Library roots, Containers, standard user folders) are never proposed or deleted. Click to turn off for expert use.'
    : 'Expert mode: protected locations are NOT blocked. Only proceed if you know exactly what you are deleting. Click to turn guardrails back on.';
}

$('#guardBtn').addEventListener('click', async () => {
  const target = !guardrails;
  if (!target && !confirm('Turn off guardrails?\n\n' +
    'wPurge will no longer block protected system locations (Library roots, Containers, standard user folders) in scans and deletions.\n\n' +
    'Only do this if you know exactly what you are deleting. The home folder itself and its parents stay protected either way.')) return;
  try {
    const r = await api('/api/guardrails', { enabled: target });
    guardrails = r.guardrails;
    renderGuardBtn();
    toast(guardrails
      ? 'Guardrails on — protected locations are blocked again.'
      : 'Guardrails off — expert mode. Protected locations are no longer blocked.', !guardrails);
  } catch (e) { toast(e.message, true); }
});

// one-line warning injected into every delete dialog while expert mode is on
function expertNote() {
  return guardrails ? '' :
    '<div class="p"><span class="amber">⚠️ Expert mode — guardrails are off; protected locations are not blocked.</span></div>';
}

/* ---------- onboarding ---------- */

function initOnboarding(info) {
  // The dismissed flag lives server-side too: embedded webviews may not
  // keep localStorage between launches, which made the banner reappear.
  let seen = false;
  try { seen = !!localStorage.getItem('wpurge.onboarded'); } catch (e) {}
  if (info && info.onboarded) seen = true;
  if (seen) return;
  $('#onboard').hidden = false;
  onboardShown = true;
  $('#onboardOk').addEventListener('click', () => {
    $('#onboard').hidden = true;
    onboardShown = false;
    try { localStorage.setItem('wpurge.onboarded', '1'); } catch (e) {}
    api('/api/onboarded', {}).catch(() => {}); // best-effort; banner stays hidden this session regardless
  });
}

/* ---------- wLens hand-off ---------- */

// Hand-off from wLens (it opens wPurge with ?handoff=<path>; the in-app
// Analyze view this once served is now the standalone wLens app): the
// path itself is NOT deleted here — destructive work stays behind the
// guarded cleanup endpoints. The note plus a buildup scan points the
// operator at the right tools.
window.wpurgeHandToClean = function (path) {
  showTab('buildup');
  const note = $('#handoffNote');
  note.innerHTML =
    `<span class="grow">🗺️ Handed off from <b>wLens</b>: <span class="mono">${esc(path)}</span> — ` +
    `pick a matching cleanup rule below, or use <b>🧹 Traces</b> for leftovers of apps that are already gone.</span>` +
    `<button class="btn small ghost" id="handoffDismiss">Dismiss</button>`;
  note.hidden = false;
  $('#handoffDismiss').addEventListener('click', () => { note.hidden = true; });
  if (!report) scan(); // straight into the existing guarded buildup scan
};

/* ---------- tabs ---------- */

function showTab(t) {
  if (t === 'exclusions') { // the old top-level tab became a Traces sub-tab
    t = 'traces';
    localStorage.setItem('wpurge.tracesPane', 'exclusions');
  }
  if (!['buildup', 'uninstall', 'traces', 'startup'].includes(t)) t = 'buildup';
  tab = t;
  localStorage.setItem('wpurge.tab', t);
  document.querySelectorAll('.tabs button').forEach(b => b.classList.toggle('on', b.dataset.tab === t));
  for (const name of ['buildup', 'uninstall', 'traces', 'startup']) {
    document.getElementById('tab-' + name).hidden = name !== t;
  }
  $('#cleanbar').hidden = t !== 'buildup' || !report;
  if (t === 'uninstall') loadApps();
  if (t === 'traces') showTracePane(localStorage.getItem('wpurge.tracesPane') || 'cleanup');
  if (t === 'startup') loadStartup();
}

document.querySelectorAll('.tabs button').forEach(b =>
  b.addEventListener('click', () => showTab(b.dataset.tab)));

/* sub-tabs inside Traces: Cleanup (the scan) and Exclusions */

function showTracePane(pane) {
  if (pane !== 'exclusions') pane = 'cleanup'; // self-heal stale/garbage stored values
  localStorage.setItem('wpurge.tracesPane', pane);
  document.querySelectorAll('.subtabs button').forEach(b => b.classList.toggle('on', b.dataset.pane === pane));
  $('#pane-traces-cleanup').hidden = pane !== 'cleanup';
  $('#pane-traces-exclusions').hidden = pane !== 'exclusions';
  if (pane === 'cleanup') loadTraces();
  else loadExclusions();
}

document.querySelectorAll('.subtabs button').forEach(b =>
  b.addEventListener('click', () => showTracePane(b.dataset.pane)));

// 📂 — show a trace/exclusion folder in the system file manager
async function revealPath(path) {
  try {
    await api('/api/reveal', { path });
  } catch (e) { toast('Could not open the folder: ' + e.message, true); }
}

/* ---------- Buildup: scanning (background job + polling) ---------- */

// renderMachine writes the header block from the cached /api/info payload:
// the machine line on top, then disk free/used and the rules/version line.
function renderMachine() {
  const osName = OS_NAME[info.os] || info.os;
  const bits = [info.osVersion ? `${osName} · ${info.osVersion}` : osName, info.archLabel].filter(Boolean);
  // A known total means the disk was measured — and 0 free on a measured
  // disk is a full one, exactly the line worth showing, not hiding.
  if (info.diskTotalBytes) {
    const free = info.diskFreeBytes || 0;
    const pct = Math.max(0, Math.min(100, Math.round((1 - free / info.diskTotalBytes) * 100)));
    bits.push(`${fmtBytes(free)} free of ${fmtBytes(info.diskTotalBytes)} (${pct}% used)`);
  }
  $('#machine').textContent = `${bits.join(' · ')}\n${info.rulesActive} active rules · ${info.rulesSigned ? 'rules signed' : 'rules unsigned'} · v${info.version}`;
}

// refreshDisk re-reads /api/info with every scan, so the free-space
// figures follow the disk since the page loaded (emptying the Trash frees
// space, and a scan follows it). The scan's own render may draw the panel
// before or after this answers, so an already-drawn bar is patched here.
async function refreshDisk() {
  try {
    info = await api('/api/info');
  } catch (e) { return; } // best-effort: the previous figures stay up
  renderMachine();
  const disk = $('#sumDisk');
  if (disk) {
    disk.innerHTML = compBarHTML();
    disk.hidden = !disk.innerHTML;
  }
}

async function init() {
  info = null;
  try {
    info = await api('/api/info');
    renderMachine();
    const rulesNames = `wpurge-${info.os}-rules.json + wpurge-${info.os}-extra-rules.json`;
    $('#rulesFileNote').textContent = `rules/${rulesNames}`;
    $('#trustRulesFiles').textContent = `rules/${rulesNames}`;
    if (info.os === 'windows') {
      $('#startupNote').textContent = 'These are Windows autostart entries: your user Run key (HKCU\\…\\Run) and the Startup folder. Deactivating a Run-key entry stores its value and removes it (reversible via Activate); Startup-folder items are renamed. 📂 shows a Startup-folder shortcut in Explorer; Delete moves it to the Trash (restorable) without touching the program it starts. Machine-wide HKLM entries are read-only — they need an administrator.';
    } else if (info.os === 'linux') {
      $('#startupNote').textContent = 'These are XDG autostart entries — programs your desktop starts when you log in (~/.config/autostart/*.desktop). Deactivating renames the entry to .desktop.disabled (reversible, no admin needed); activating restores it. 📂 shows the entry in your file manager; Delete moves it to the Trash (restorable) without touching the program it starts. System-wide entries in /etc/xdg/autostart are read-only: they need an administrator.';
    }
    $('#trustJournal').textContent = info.os === 'windows'
      ? info.home + '\\.wpurge\\journal.json'
      : info.home + '/.wpurge/journal.json';
    $('#trustSigned').textContent = info.rulesSigned
      ? 'A signature file is present and verified against the public key embedded in this build.'
      : 'No signature file — running in unsigned local mode (add one with `wpurge rules sign`).';
    guardrails = info.guardrails !== false; // older servers have no toggle: protected
    renderGuardBtn();
  } catch (e) { showError('Could not reach the wPurge server: ' + e.message); }
  initOnboarding(info);
  showTab(tab); // restores the stored Clean tab
  if (tab === 'buildup') pollScan(); // picks up an in-flight job after reload
  // wLens hand-off: its 🧹 Hand to Clean button opens wPurge with the
  // scanned path in the query string
  try {
    const h = new URLSearchParams(location.search).get('handoff');
    if (h) window.wpurgeHandToClean(h);
  } catch (e) {}
}

function scan() {
  $('#error').hidden = true;
  $('#results').hidden = true;
  $('#stats').hidden = true;
  $('#buildupFilter').hidden = true;
  $('#buildupFilter').value = '';
  $('#scanBtn').disabled = true;
  if (pollTimer) clearInterval(pollTimer);
  refreshDisk();
  api('/api/scan', {})
    .then(() => { pollTimer = setInterval(pollScan, 350); pollScan(); })
    .catch(e => { showError('Scan failed: ' + e.message); $('#scanBtn').disabled = false; });
}

// Friendly phase names for the scan progress line — derived from how far
// through the rule list the background job is, the way Leftover narrates
// its scan instead of a bare fraction.
function scanPhase(done, total) {
  const pct = total ? done / total : 0;
  if (done === 0) return 'Getting ready…';
  if (pct < 0.55) return 'Checking caches and tools…';
  if (pct < 0.9) return 'Measuring what was found…';
  return 'Finishing up…';
}

async function pollScan() {
  let d;
  try { d = await api('/api/scan/poll'); }
  catch (e) { return; }
  if (d.running) {
    $('#scanProgress').hidden = false;
    $('#buildupFilter').hidden = true;
    $('#scanBar').style.width = (d.total ? Math.round(d.done * 100 / d.total) : 0) + '%';
    const partialBytes = (d.completed || []).reduce((n, r) => n + (r.sizeBytes || 0), 0);
    $('#scanMeta').textContent = `${scanPhase(d.done, d.total)} ${d.done}/${d.total} rules` +
      (partialBytes ? ` · ${fmtBytes(partialBytes)} found so far` : '');
    return;
  }
  clearInterval(pollTimer);
  pollTimer = null;
  $('#scanProgress').hidden = true;
  $('#scanMeta').textContent = '';
  $('#scanBtn').disabled = false;
  if (d.report) {
    report = d.report;
    selected.clear();
    render();
    loadJournalCount();
  }
}

/* ---------- Buildup: rendering ---------- */

function cardHTML(res) {
  const blocked = res.status === 'blocked';
  const verdict = res.regen === 'rebuild' ? 'rebuilds locally'
    : res.regen === 'redownload' ? 're-downloads' : '';
  const chips = [
    `<span class="chip ${esc(res.safety)}">${esc(res.safety)}</span>`,
    verdict ? `<span class="chip verdict">${verdict}</span>` : '',
    `<span class="chip">${CAT_ICON[res.category] || '•'} ${esc(res.category || '')}</span>`,
    (res.action === 'delete' || res.permanent) ? `<span class="chip review">permanent</span>` : '',
    blocked ? `<span class="chip review">can’t see inside</span>`
      : res.status === 'ok' ? `<span class="chip size">${fmtBytes(res.sizeBytes)} · ${res.fileCount} files</span>` : ''
  ].join('');
  // the card shows the biggest four; the detail dialog shows them all
  const samples = (res.samples || []).slice(0, 4).map(s =>
    `<li><span title="${esc(s.name)}">${esc(s.name)}</span><span>${fmtBytes(s.sizeBytes)}</span></li>`).join('');

  let control, dim = false;
  if (res.status === 'ok') {
    const checked = res.safety === 'safe';
    if (checked) selected.add(res.id);
    control = `<input type="checkbox" data-rule="${esc(res.id)}" ${checked ? 'checked' : ''}>`;
  } else if (res.status === 'command') {
    control = `<input type="checkbox" data-rule="${esc(res.id)}">`;
  } else {
    const icon = { skipped: '⏸️', unavailable: '🚫', disabled: '⛔', blocked: '🙈' }[res.status] || '•';
    control = `<span class="sticon" title="${esc(res.status)}">${icon}</span>`;
    dim = true;
  }

  return `
  <div class="card${dim ? ' dim' : ''}${blocked ? ' blocked' : ''}" role="button" tabindex="0"
       data-rule-card="${esc(res.id)}" data-search="${esc((res.title + ' ' + (res.category || '')).toLowerCase())}"
       title="Click for details — what this is, where it comes from, how it comes back">
    <label class="row">
      ${control}
      <span><span class="t">${esc(res.title)}</span>
        <div class="chips">${chips}</div></span>
    </label>
    <p class="desc">${esc(res.description)}</p>
    ${res.status !== 'ok' ? `<p class="desc">— <b>${esc(res.status)}</b>${res.reason ? ': ' + esc(res.reason) : ''}</p>` : ''}
    ${samples ? `<ul class="samples">${samples}</ul>` : ''}
  </div>`;
}

// render draws the full report: stats, blocked banner, safe/review groups,
// skipped details — then wires checkboxes, group toggles, the text filter
// and the per-rule detail dialog.
// groupOf assigns each result its display group: the safe tier splits by
// verdict — rebuilds locally (build output, indexes) vs re-downloads
// (fetched caches) — with a generic safe group for rules that regenerate
// in neither way (crash reports and other one-off artifacts).
function groupOf(r) {
  if (r.safety !== 'safe' || r.status !== 'ok') return 'review';
  if (r.regen === 'rebuild') return 'rebuild';
  if (r.regen === 'redownload') return 'download';
  return 'safe';
}

const GROUP_LABEL = {
  rebuild: '⚙️ Rebuilds locally',
  download: '⬇️ Re-downloads',
  safe: 'Safe to purge',
  review: 'Review before touching',
};

// collapsible verdict groups: default open for content groups, closed for
// the skipped details; the operator's choice persists per group
const VGROUP_DEFAULT = { rebuild: true, download: true, safe: true, review: true, skipped: false };

function vgroupOpen(g) {
  try {
    const v = localStorage.getItem('wpurge.vg.' + g);
    if (v === 'open' || v === 'closed') return v === 'open';
  } catch (e) {}
  return !!VGROUP_DEFAULT[g];
}

function setAllVGroups(open) {
  document.querySelectorAll('details[data-vgroup]').forEach(d => { d.open = open; });
}

// compBarHTML is the summary panel's composition bar: what wPurge can
// reclaim, split by verdict (rebuilds / re-downloads / review), plus the
// disk's remaining free space as the fourth segment — buildup shown next
// to the room cleaning it would free. Segments are shares of the bar's own
// whole (reclaimable + free): the disk's remaining "in use, keep" space is
// left out, because at full-disk scale it dwarfs the buildup and left every
// useful segment a sliver; the header line carries the free-of-total
// context instead.
function compBarHTML() {
  if (!report) return '';
  const free = info && info.diskFreeBytes ? info.diskFreeBytes : 0;
  const segs = [];
  if (report.rebuildBytes > 0) segs.push({ cls: 'seg-rebuild', label: 'Rebuilds locally', bytes: report.rebuildBytes });
  if (report.downloadBytes > 0) segs.push({ cls: 'seg-download', label: 'Re-downloads', bytes: report.downloadBytes });
  if (report.reviewBytes > 0) segs.push({ cls: 'seg-review', label: 'Review only', bytes: report.reviewBytes });
  const classified = segs.reduce((n, s) => n + s.bytes, 0);
  // the bin is not reclaimable buildup — it is what cleaning (and the
  // operator) already threw away — but it is disk the Empty bin button
  // can free, so it gets its own segment. Left out when unmeasured.
  const bin = report.bin;
  const trash = bin && bin.readable && bin.bytes > 0 ? bin.bytes : 0;
  if (trash) segs.push({ cls: 'seg-trash', label: '🗑️ In the ' + bin.noun, bytes: trash });
  if (!classified && !trash) return '';
  if (free > 0) segs.push({ cls: 'seg-free', label: 'Free space', bytes: free });
  const barTotal = classified + trash + free;
  const shareOf = b => b * 100 / barTotal;
  const basis = ['reclaimable', trash ? 'the ' + bin.noun : '', free > 0 ? 'free space' : ''].filter(Boolean).join(' + ');
  const trashPart = trash ? ` + ${fmtBytes(trash)} in the ${bin.noun}` : '';
  const intro = free > 0
    ? `Reclaimable ${fmtBytes(classified)}${trashPart} + ${fmtBytes(free)} free: `
    : `Reclaimable ${fmtBytes(classified)}${trashPart}: `;
  return `
    <div class="diskbar" role="img"
         aria-label="${intro}${segs.map(s => `${s.label} ${fmtBytes(s.bytes)}`).join(', ')}">
      ${segs.map(s => `<span class="${s.cls}" style="width:${shareOf(s.bytes)}%" title="${s.label} · ${fmtBytes(s.bytes)} (${shareOf(s.bytes).toFixed(0)}% of ${basis})"></span>`).join('')}
    </div>
    <div class="legend">
      ${segs.map(s => `<span class="li"><i class="dot ${s.cls}"></i>${esc(s.label)} ${fmtBytes(s.bytes)}</span>`).join('')}
    </div>`;
}

function render() {
  const isForeign = r => r.status === 'unavailable' && (r.reason || '').includes('different OS/arch');
  // the bin rule is the bar's Empty bin button, never a card
  const rules = report.rules.filter(r => !isBinRule(r));
  const ok = rules.filter(r => r.status === 'ok' || r.status === 'command');
  const groups = { rebuild: [], download: [], safe: [], review: [] };
  ok.forEach(r => groups[groupOf(r)].push(r));
  const blocked = rules.filter(r => r.status === 'blocked');
  // Rules for another OS are config, not skips — keep them out of the UI.
  const others = rules.filter(r => r.status !== 'ok' && r.status !== 'command' && r.status !== 'blocked' && !isForeign(r));

  // One summary panel: the composition bar on top (compBarHTML — verdict
  // segments plus the disk's free space), the reclaimable hero line, then
  // the two selectable verdict buttons.
  const compbar = compBarHTML();

  const vbtn = (g, icon, title, sub, bytes) => bytes > 0 ? `
    <button class="vbtn" data-stat-group="${g}" title="Click to select everything in this group">
      <span class="vi">${icon}</span>
      <span class="vb"><b>${esc(title)} · ${fmtBytes(bytes)}</b><span class="vs">${esc(sub)}</span><span class="vsel">select all ↗</span></span>
    </button>` : '';
  const verdicts = vbtn('rebuild', '⚙️', 'Rebuilds locally', 'recreated on this machine — the next build is slower', report.rebuildBytes) +
    vbtn('download', '⬇️', 'Re-downloads', 'fetched again from the internet when your tools need it', report.downloadBytes);

  $('#stats').hidden = false;
  $('#stats').innerHTML = `<div class="sumpanel">
    ${compbar ? `<div class="sum-disk" id="sumDisk">${compbar}</div>` : ''}
    <div class="sumhero">
      <span class="v">${fmtBytes(report.totalBytes)}</span>
      <span class="k">reclaimable · ${report.totalFiles.toLocaleString()} files · ${ok.length} rule${ok.length === 1 ? '' : 's'} with buildup</span>
    </div>
    ${verdicts ? `<div class="sum-verdicts">${verdicts}</div>` : ''}
  </div>`;

  let html = '';
  if (blocked.length) {
    // Not folded into "skipped": a blocked rule is invisible buildup, and
    // one of them (Empty the Trash) is permanent-delete — it must be loud.
    html += `<div class="banner warn" id="blockedBanner">
      🙈 ${blocked.length} rule${blocked.length > 1 ? 's' : ''} point${blocked.length > 1 ? '' : 's'} at folders this app can’t read — sizes unknown, cleaning refused until access is fixed.
      ${navigator.platform.includes('Mac') ? 'Grant the app that launches wPurge <b>Full Disk Access</b> (System Settings › Privacy & Security), then rescan.' : 'Check folder permissions (or run elevated), then rescan.'}
    </div>`;
    html += `<h2>Blocked — access needed — ${blocked.length} rule${blocked.length > 1 ? 's' : ''}</h2><div class="grid">${blocked.map(cardHTML).join('')}</div>`;
  }
  const groupTools = g => `
    <button class="btn small ghost" data-grp="${g}" data-on="1">all</button>
    <button class="btn small ghost" data-grp="${g}" data-on="0">none</button>`;
  // every verdict group renders as a collapsible <details> — the summary
  // carries the count and the group's total, and the collapsed/expanded
  // state is remembered per group in localStorage
  const groupBytes = list => list.reduce((n, r) => n + (r.sizeBytes || 0), 0);
  const vgroup = (g, list) => `
    <details class="vgroup" data-vgroup="${g}" ${vgroupOpen(g) ? 'open' : ''}>
      <summary>${esc(GROUP_LABEL[g])} — ${list.length} rule${list.length > 1 ? 's' : ''} · ${fmtBytes(groupBytes(list))}
        <span class="vtools">${groupTools(g)}</span></summary>
      <div class="grid">${list.map(cardHTML).join('')}</div>
    </details>`;
  for (const g of ['rebuild', 'download', 'safe']) {
    if (groups[g].length) html += vgroup(g, groups[g]);
  }
  if (groups.review.length) {
    html += vgroup('review', groups.review);
  }
  if (others.length) {
    html += `<details class="vgroup" data-vgroup="skipped" ${vgroupOpen('skipped') ? 'open' : ''}>
      <summary>Skipped / not applicable — ${others.length} rules</summary>
      <div class="grid">${others.map(cardHTML).join('')}</div></details>`;
  }
  if (!groups.rebuild.length && !groups.download.length && !groups.safe.length && !groups.review.length && !blocked.length) {
    html += `<div class="banner okbanner">✨ All clean here — nothing reclaimable found. Scan again later, or check the 🧹 Traces tab for leftovers of apps that are already gone.</div>`;
  }
  $('#results').innerHTML = html;
  $('#results').hidden = false;
  $('#buildupFilter').hidden = rules.length === 0;
  $('#vgToggleAll').hidden = rules.length === 0;
  syncVGroupToggle();
  applyBuildupFilter();

  // remember each group's collapsed/expanded state across renders
  document.querySelectorAll('details[data-vgroup]').forEach(d =>
    d.addEventListener('toggle', () => {
      try { localStorage.setItem('wpurge.vg.' + d.dataset.vgroup, d.open ? 'open' : 'closed'); } catch (e) {}
      syncVGroupToggle();
    }));

  document.querySelectorAll('input[data-rule]').forEach(cb =>
    cb.addEventListener('change', () => {
      const r = report.rules.find(x => x.id === cb.dataset.rule);
      if (cb.checked && r && (r.action === 'delete' || r.permanent)) {
        // Permanent rules run alone — checking one clears everything else.
        document.querySelectorAll('input[data-rule]').forEach(o => { if (o !== cb) o.checked = false; });
        selected.clear();
        selected.add(cb.dataset.rule);
        toast('"' + r.title + '" is permanent — it runs alone, nothing else is selected.', true);
      } else if (cb.checked) {
        for (const id of [...selected]) {
          const pr = report.rules.find(x => x.id === id);
          if (pr && (pr.action === 'delete' || pr.permanent)) {
            selected.delete(id);
            const el = document.querySelector('input[data-rule="' + id + '"]');
            if (el) el.checked = false;
            toast('Deselected "' + pr.title + '" — permanent rules run alone.', false);
          }
        }
        selected.add(cb.dataset.rule);
      } else {
        selected.delete(cb.dataset.rule);
      }
      updateBar();
    }));
  document.querySelectorAll('[data-grp]').forEach(b =>
    b.addEventListener('click', (e) => {
      // the buttons live inside the collapsible <summary> — keep the click
      // from also toggling the group open/closed
      e.preventDefault();
      e.stopPropagation();
      setGroupSelection(b.dataset.grp, b.dataset.on === '1');
    }));
  // the verdict stat blocks double as select-this-group buttons
  document.querySelectorAll('[data-stat-group]').forEach(el => {
    const pick = () => setGroupSelection(el.dataset.statGroup, true);
    el.addEventListener('click', pick);
    el.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); pick(); } });
  });
  // card click (not the checkbox) opens the detail dialog — the
  // explain-first pattern: what it is, source, how it comes back
  document.querySelectorAll('[data-rule-card]').forEach(card => {
    card.addEventListener('click', (e) => {
      if (e.target.closest('input')) return;
      openRuleDialog(card.dataset.ruleCard);
    });
    card.addEventListener('keydown', (e) => {
      if ((e.key === 'Enter' || e.key === ' ') && !e.target.closest('input')) {
        e.preventDefault();
        openRuleDialog(card.dataset.ruleCard);
      }
    });
  });
  updateBar();
}

// setGroupSelection checks or clears every rule in one verdict group —
// the per-group "all / none" buttons and the clickable stat blocks.
function setGroupSelection(g, on) {
  report.rules.forEach(r => {
    if (groupOf(r) === g && !(r.action === 'delete' || r.permanent)) {
      const cb = document.querySelector('input[data-rule="' + r.id + '"]');
      if (cb) cb.checked = on;
      if (on) selected.add(r.id); else selected.delete(r.id);
    }
  });
  updateBar();
}

// applyBuildupFilter hides result cards whose title/category don't match
// the filter box; hidden cards keep their checkbox state.
function applyBuildupFilter() {
  const q = ($('#buildupFilter').value || '').trim().toLowerCase();
  let visible = 0, total = 0;
  document.querySelectorAll('[data-rule-card]').forEach(card => {
    total++;
    const hit = !q || card.dataset.search.includes(q);
    card.style.display = hit ? '' : 'none';
    if (hit) visible++;
  });
  if (q && total) $('#scanMeta').textContent = `${visible} of ${total} rules shown`;
}

function openRuleDialog(id) {
  const res = report && report.rules.find(x => x.id === id);
  if (!res) return;
  $('#ruleDlgTitle').textContent = res.title;
  $('#ruleDlgChips').innerHTML =
    `<span class="chip ${esc(res.safety)}">${esc(res.safety)}</span>` +
    (res.regen ? `<span class="chip verdict">${esc(res.regen === 'rebuild' ? 'rebuilds locally' : 're-downloads')}</span>` : '') +
    `<span class="chip">${CAT_ICON[res.category] || '•'} ${esc(res.category || '')}</span>` +
    (res.status === 'ok' ? `<span class="chip size">${fmtBytes(res.sizeBytes)} · ${res.fileCount} files</span>` : '') +
    ((res.action === 'delete' || res.permanent) ? '<span class="chip review">permanent</span>' : '');
  $('#ruleDlgDesc').textContent = res.description || '';
  const comeback = $('#ruleDlgComeback');
  if (res.comeback) {
    $('#ruleDlgComebackText').textContent = res.comeback;
    comeback.hidden = false;
  } else { comeback.hidden = true; }
  const src = $('#ruleDlgSource');
  if (res.source) {
    const a = $('#ruleDlgSourceLink');
    a.href = res.source;
    a.textContent = res.source;
    src.hidden = false;
  } else { src.hidden = true; }
  const wrap = $('#ruleDlgSamplesWrap');
  if ((res.samples || []).length) {
    $('#ruleDlgSamples').innerHTML = res.samples.map(s =>
      `<li><span title="${esc(s.name)}">${esc(s.name)}</span><span>${fmtBytes(s.sizeBytes)}</span></li>`).join('');
    wrap.hidden = false;
  } else { wrap.hidden = true; }
  const dlg = $('#ruleDialog');
  dlg.returnValue = '';
  dlg.showModal();
}

function updateBar() {
  let bytes = 0, n = 0;
  for (const id of selected) {
    const r = report && report.rules.find(x => x.id === id);
    if (r && (r.status === 'ok' || r.status === 'command')) { bytes += r.sizeBytes; n++; }
  }
  // the bar stays up after any scan, so Empty bin is reachable with
  // nothing selected (e.g. right after a clean, when the space is still
  // sitting in the bin)
  $('#cleanbar').hidden = tab !== 'buildup' || !report;
  const bin = (report && report.bin) || {};
  $('#cleanSummary').textContent = `${n} rule${n === 1 ? '' : 's'} selected · ${fmtBytes(bytes)} · ${binInfoText()}`;
  // the full access hint rides on hover — it is too long for the bar
  $('#cleanSummary').title = (!bin.readable && bin.reason) || '';
}

// The bin has its own button on the bar and stays out of the rule cards:
// it is permanent, and its content is mostly what earlier cleans moved.
const isBinRule = r => r.category === 'Trash' && (r.action === 'delete' || r.permanent);
const binNoun = () => navigator.platform.includes('Win') ? 'Recycle Bin' : 'Trash';

// binInfoText is the bar's bin segment: the size when the bin could be
// measured, otherwise why not.
function binInfoText() {
  const b = report && report.bin;
  if (!b || !b.noun) return '';
  if (b.readable) return `${fmtBytes(b.bytes)} in the ${esc(b.noun)}`;
  if (/Recycle/.test(b.noun)) return esc(b.noun);
  return `${esc(b.noun)} unreadable`;
}

function openEmptyBin() {
  const btn = $('#emptyBinBtn');
  btn.disabled = true;
  api('/api/trash/empty', { confirm: false })
    .then(({ plan: p }) => {
      if (p.status === 'ok' && !p.fileCount) { toast(`The ${binNoun()} is already empty.`); return; }
      document.querySelectorAll('.ebNoun').forEach(el => { el.textContent = binNoun(); });
      $('#ebAmount').textContent = p.status === 'command'
        ? 'everything it holds'
        : `${p.fileCount.toLocaleString()} item${p.fileCount === 1 ? '' : 's'} · ${fmtBytes(p.sizeBytes)}`;
      $('#ebScope').textContent = p.status === 'command' ? `It runs: ${p.reason.replace(/^runs: /, '')}` : '';
      const dlg = $('#emptyBinDialog');
      dlg.returnValue = '';
      dlg.showModal();
    })
    .catch(e => toast('Empty bin: ' + e.message, true))
    .finally(() => { btn.disabled = false; });
}

async function doEmptyBin() {
  const btn = $('#emptyBinBtn');
  btn.disabled = true;
  const box = logOpen(`Emptying the ${binNoun()}…`);
  try {
    const res = await api('/api/trash/empty', { confirm: true });
    logRender(box, res.log);
    const failed = (res.failed || []).length;
    let msg = `Emptied the ${binNoun()}`;
    if (res.files) msg += ` · ${res.files} items · ${fmtBytes(res.bytes)} permanently deleted`;
    if (res.husks) msg += ` · ${res.husks} empty folder${res.husks === 1 ? '' : 's'} removed`;
    if (failed) msg += ` · ${failed} failed`;
    logDone(failed ? 'Empty bin finished (with failures)' : 'Empty bin finished', box, msg);
    toast(msg, failed > 0);
    loadJournalCount();
    scan();
  } catch (e) {
    if (e.payload && e.payload.log) logRender(box, e.payload.log);
    logDone('Empty bin failed', box, e.message);
    toast('Empty bin failed: ' + e.message, true);
  } finally {
    btn.disabled = false;
  }
}

function deselectAll() {
  selected.clear();
  document.querySelectorAll('input[data-rule]').forEach(cb => { cb.checked = false; });
  updateBar();
}

function openConfirm() {
  const ids = [...selected];
  if (!ids.length) return;
  api('/api/clean', { rules: ids, confirm: false })
    .then(plan => {
      $('#planList').innerHTML = plan.plan.map(p => `
        <div class="p"><span>${esc(p.title)}${(p.action === 'delete' || p.permanent) ? ' <b class="amber">(permanent)</b>' : ''}</span>
        <span>${fmtBytes(p.sizeBytes)} · ${p.fileCount} files</span></div>`).join('');
      // per-category summary of what is about to move, plus the two
      // warnings worth seeing before a confirm: review-tier items and
      // large re-downloadable piles
      const byCat = {};
      let reviewSelected = 0;
      for (const p of plan.plan) {
        if (p.status !== 'ok') continue;
        byCat[p.category || 'other'] = (byCat[p.category || 'other'] || 0) + p.sizeBytes;
        if (p.safety !== 'safe') reviewSelected += p.sizeBytes;
      }
      const catLine = Object.entries(byCat)
        .sort((a, b) => b[1] - a[1])
        .map(([c, n]) => `${CAT_ICON[c] || '•'} ${esc(c)} ${fmtBytes(n)}`)
        .join(' · ');
      let warns = '';
      if (catLine) warns += `<div class="p muted small"><span>${catLine}</span></div>`;
      if (reviewSelected > 0) warns += `<div class="p"><span class="amber">⚠️ Includes ${fmtBytes(reviewSelected)} of review-tier content — it does not regenerate on its own. Make sure you can let it go.</span></div>`;
      if (plan.totalBytes >= 1 << 30) warns += `<div class="p"><span class="amber">⬇️ Over 1 GB selected — much of it will be downloaded or rebuilt the next time the tools that own it run.</span></div>`;
      $('#planWarn').innerHTML = warns;
      const dlg = $('#confirmDialog');
      dlg.returnValue = '';
      dlg.showModal();
      $('#confirmClean').onclick = () => { dlg.close('yes'); doClean(ids); };
    })
    .catch(e => toast(e.message, true));
}

async function doClean(ids) {
  $('#cleanBtn').disabled = true;
  const box = logOpen('Cleaning…');
  try {
    const res = await api('/api/clean', { rules: ids, confirm: true });
    logRender(box, res.log);
    const failed = (res.failed || []).length;
    let msg = `Cleaned ${res.files} files · ${fmtBytes(res.bytes)} → Trash`;
    if (res.husks) msg += ` · ${res.husks} empty folder${res.husks === 1 ? '' : 's'} removed`;
    if ((res.commands || []).length) msg += ' · command ran';
    if (failed) msg += ` · ${failed} failed`;
    msg += ' — space frees when the Trash is emptied';
    logDone(failed ? 'Clean finished (with failures)' : 'Clean finished', box, msg);
    // Undo right after cleaning: restores this session's journal entry.
    toastAction(msg, failed ? null : {
      label: 'Undo',
      fn: async () => {
        try {
          const r = await api('/api/restore', { id: res.journalId });
          toast(`Restored ${r.restored} file(s) (${r.skipped} skipped, ${r.failed} failed)`, r.failed > 0);
          loadJournalCount();
          scan();
        } catch (e) { toast('Undo failed: ' + e.message, true); }
      }
    }, failed > 0);
    scan();
  } catch (e) {
    if (e.payload && e.payload.log) logRender(box, e.payload.log);
    logDone('Clean failed', box, e.message);
    toast('Clean failed: ' + e.message, true);
  } finally {
    $('#cleanBtn').disabled = false;
  }
}

async function loadJournalCount() {
  try {
    const j = await api('/api/journal');
    $('#journalCount').textContent = j.entries.length ? `(${j.entries.length})` : '(empty)';
    $('#journal').innerHTML = j.entries.length
      ? j.entries.slice().reverse().map(e => `
      <div class="entry">
        <div class="meta">
          <span>${esc((e.at || '').replace('T', ' ').replace('Z', ' UTC'))}</span>
          <span class="pill">${esc(e.action || 'clean')}${e.name ? ' · ' + esc(e.name) : ''}</span>
          <span>${e.restored ? '↩️ restored' : ''}</span>
          ${e.action === 'clean' && e.complete === false ? '<span class="chip review" title="The app was interrupted mid-clean — everything recorded here has already moved and is still restorable.">interrupted — still restorable</span>' : ''}
          <span><b>${fmtBytes(e.bytes)}</b> · ${e.files} files</span>
          <span class="muted">${esc((e.rules || []).join(', '))}</span>
          ${!e.restored && e.items && e.items.length ? `<button class="btn small ghost" data-restore="${esc(e.id)}">Restore</button>` : ''}
        </div>
      </div>`).join('')
      : '<p class="muted">Nothing yet — wPurge hasn’t changed anything on this machine. Every clean lands here first, restorable.</p>';
    document.querySelectorAll('[data-restore]').forEach(b =>
      b.addEventListener('click', () => restoreEntry(b.dataset.restore)));
  } catch (e) { /* journal is best-effort */ }
}

// restoreEntry puts one journal entry back — the journal's Restore buttons,
// and the Undo a delete toast offers.
async function restoreEntry(id) {
  try {
    const r = await api('/api/restore', { id });
    toast(`Restored ${r.restored} files (${r.skipped} skipped, ${r.failed} failed)`, r.failed > 0);
    loadJournalCount();
  } catch (e) { toast(e.message, true); }
}

/* ---------- Uninstall tab ---------- */

let appsCache = null;
const leftoversCache = new Map();
// The Uninstall tab splits by install scope: "system" (/Applications,
// ~/Applications) and "appdeck" (AppDeck-managed apps). The choice persists.
let uninstallScope = localStorage.getItem('wpurge.uninstallScope') === 'appdeck'
  ? 'appdeck' : 'system';

function setUninstallScope(scope) {
  uninstallScope = scope;
  localStorage.setItem('wpurge.uninstallScope', scope);
  document.querySelectorAll('#uninstallSubtabs button').forEach(b =>
    b.classList.toggle('on', b.dataset.scope === scope));
  $('#appDetail').hidden = true; // the open detail card may belong to the other scope
  appSelected.clear();           // selections never span scopes
  renderApps();
  renderFootprint();
}

// Batch selection: a Set of app paths (never spans scopes; AppDeck apps
// selected here are skipped by the batch endpoint with a pointer back to
// the launcher, since those uninstalls are permanent).
const appSelected = new Set();

/* ---------- Disk Footprint strip ---------- */
// Proportional bars (Balanced) or a single stacked bar (Linear) of installed
// applications' install sizes (the backend's /api/app/footprint walks each
// install location once, cached server-side). Click a row/block to inspect
// the app, Ctrl+Click to add it to the batch selection — the same verbs the
// cards below offer. The strip follows the System/AppDeck sub-tab and is
// purely decorative on failure.

let footprintCache = null;
let footprintAt = 0;
let fpMode = localStorage.getItem('wpurge.fpMode') === 'linear' ? 'linear' : 'balanced';
let fpOrder = localStorage.getItem('wpurge.fpOrder') === 'asc' ? 'asc' : 'desc';

function setFpMode(m) {
  fpMode = m;
  localStorage.setItem('wpurge.fpMode', m);
  $('#fpBalanced').classList.toggle('on', m === 'balanced');
  $('#fpLinear').classList.toggle('on', m === 'linear');
  renderFootprint();
}

async function loadFootprint(force) {
  if (footprintCache && !force && Date.now() - footprintAt < 60000) {
    renderFootprint();
    return;
  }
  try {
    footprintCache = await api('/api/app/footprint');
    footprintAt = Date.now();
    renderFootprint();
  } catch (e) { /* the strip is a visual aid — the app list still works without it */ }
}

// fpPalette: a stable color per app name (6 tint classes in the CSS).
function fpPalette(name) {
  let h = 0;
  for (let i = 0; i < name.length; i++) h = (h * 31 + name.charCodeAt(i)) >>> 0;
  return h % 6;
}

function renderFootprint() {
  const box = $('#footprintBox');
  if (!appsCache || !footprintCache) return;
  // Scoped like the cards below: selections never span scopes, so neither
  // does the strip.
  const all = (footprintCache.apps || []).filter(a => (a.scope || 'system') === uninstallScope);
  const sized = all.filter(a => a.bytes > 0);
  box.hidden = sized.length === 0;
  if (box.hidden) return;
  const total = sized.reduce((s, a) => s + a.bytes, 0);
  const unsized = all.length - sized.length;

  // Only as many apps as fit readably: 5, 10 or 15 by the strip's width,
  // in the chosen order; everything else is summarized in a separate "Other"
  // chip below the map so it never crowds or swamps the proportional view.
  sized.sort((a, b) => fpOrder === 'asc' ? a.bytes - b.bytes : b.bytes - a.bytes);
  const avail = (box.clientWidth || 960) - 30;
  const fit = avail >= 1400 ? 15 : avail >= 720 ? 10 : 5;
  const shown = sized.slice(0, fit);
  const restCount = sized.length - shown.length;
  const restBytes = total - shown.reduce((s, a) => s + a.bytes, 0);
  $('#fpMeta').textContent =
    `· ${fmtBytes(total)} across ${sized.length} app${sized.length === 1 ? '' : 's'}` +
    (restCount > 0 ? ` · ${fpOrder === 'asc' ? 'least' : 'top'} ${shown.length}` : '') +
    (unsized > 0 ? ` · ${unsized} without a measurable folder` : '');
  const map = $('#fpMap');
  map.classList.toggle('linear', fpMode === 'linear');
  if (fpMode === 'linear') {
    const shownTotal = shown.reduce((s, a) => s + a.bytes, 0) || 1;
    let cx = 0;
    map.innerHTML = shown.map(a => {
      const w = a.bytes / shownTotal * 100;
      const x = cx;
      cx += w;
      return `
        <div class="fp-block fp-c${fpPalette(a.name)}${appSelected.has(a.path) ? ' selected' : ''}"
             style="left:${x}%;top:0;width:${w}%;height:100%"
             data-app="${esc(a.path || '')}"
             title="${esc(a.name)} - ${fmtBytes(a.bytes)}">
          <span class="fp-label">${esc(a.name)} - ${fmtBytes(a.bytes)}</span>
        </div>`;
    }).join('');
  } else {
    const maxBytes = Math.max(...shown.map(a => a.bytes), 1);
    map.innerHTML = shown.map(a => {
      const pct = Math.max(a.bytes / maxBytes * 100, 1.5);
      return `
        <div class="fp-row${appSelected.has(a.path) ? ' selected' : ''}"
             data-app="${esc(a.path || '')}"
             title="${esc(a.name)} - ${fmtBytes(a.bytes)}">
          <span class="fp-bar-fill fp-c${fpPalette(a.name)}" style="width:${pct}%"></span>
          <span class="fp-label">${esc(a.name)} - ${fmtBytes(a.bytes)}</span>
        </div>`;
    }).join('');
  }
  const otherEl = $('#fpOther');
  if (restCount > 0) {
    otherEl.hidden = false;
    otherEl.innerHTML = `<button type="button" class="fp-other-chip" title="Click to jump to the app list">Other ${restCount} app${restCount === 1 ? '' : 's'} · ${fmtBytes(restBytes)}</button>`;
  } else {
    otherEl.hidden = true;
    otherEl.innerHTML = '';
  }
}

let fpCollapsed = localStorage.getItem('wpurge.fpCollapsed') === '1';

function setFpCollapsed(c) {
  fpCollapsed = c;
  localStorage.setItem('wpurge.fpCollapsed', c ? '1' : '0');
  $('#footprintBox').classList.toggle('collapsed', c);
  $('#fpToggle').textContent = c ? '▸' : '▾';
  $('#fpToggle').setAttribute('aria-expanded', String(!c));
}

// Click = inspect (openApp), Ctrl/Cmd+Click = toggle batch selection —
// mirroring the card grid below; the "Other" chip jumps to the list.
$('#fpMap').addEventListener('click', (e) => {
  const block = e.target.closest('.fp-block, .fp-row');
  if (!block) return;
  const path = block.dataset.app;
  if (!path) return;
  if (e.ctrlKey || e.metaKey) {
    if (appSelected.has(path)) appSelected.delete(path);
    else appSelected.add(path);
    renderApps();
    updateAppsBar();
    syncAppDetailFromSelection();
  } else {
    openApp(path);
  }
});
$('#fpOther').addEventListener('click', (e) => {
  if (!e.target.closest('.fp-other-chip')) return;
  $('#appsList').scrollIntoView({ behavior: 'smooth', block: 'start' });
});
$('#fpBalanced').addEventListener('click', () => setFpMode('balanced'));
$('#fpLinear').addEventListener('click', () => setFpMode('linear'));
$('#fpOrder').value = fpOrder;
$('#fpOrder').addEventListener('change', () => {
  fpOrder = $('#fpOrder').value;
  localStorage.setItem('wpurge.fpOrder', fpOrder);
  renderFootprint();
});
// How many apps fit depends on the strip's width.
let fpResizeTimer;
window.addEventListener('resize', () => {
  clearTimeout(fpResizeTimer);
  fpResizeTimer = setTimeout(renderFootprint, 150);
});
$('#fpToggle').addEventListener('click', () => setFpCollapsed(!fpCollapsed));
setFpMode(fpMode);
setFpCollapsed(fpCollapsed);

function updateAppsBar() {
  const bar = $('#appsBar');
  const n = appSelected.size;
  bar.hidden = n === 0;
  $('#appsBarText').textContent = n === 1 ? '1 application selected' : `${n} applications selected`;
  $('#appsUninstall').disabled = n === 0;
}

document.querySelectorAll('#uninstallSubtabs button').forEach(b =>
  b.addEventListener('click', () => setUninstallScope(b.dataset.scope)));

async function loadApps(force) {
  loadFootprint(force); // fire-and-forget: the strip updates when its data lands
  if (appsCache && !force) { renderApps(); return; }
  $('#appsMeta').textContent = 'listing installed applications…';
  try {
    const d = await api('/api/apps');
    if (d.note && (!d.apps || !d.apps.length)) {
      appsCache = [];
      $('#appsList').innerHTML = `<p class="muted note">${esc(d.note)}</p>`;
      $('#appsMeta').textContent = '';
      return;
    }
    appsCache = d.apps;
  } catch (e) { toast('Could not list applications: ' + e.message, true); }
  document.querySelectorAll('#uninstallSubtabs button').forEach(b =>
    b.classList.toggle('on', b.dataset.scope === uninstallScope));
  renderApps();
}

function appIcon(a, big) {
  return `<span class="appicon${big ? ' big' : ''}">
    <img src="${esc(appResource('/api/app/icon?path=' + encodeURIComponent(a.path)))}" alt="" loading="lazy"
         onerror="this.remove(); this.parentNode.textContent='📦'"></span>`;
}

function renderApps() {
  const q = ($('#appSearch').value || '').trim().toLowerCase();
  const list = (appsCache || []).filter(a =>
    (a.scope || 'system') === uninstallScope &&
    (!q || a.name.toLowerCase().includes(q) || (a.id || '').toLowerCase().includes(q)));
  const inScope = (appsCache || []).filter(a => (a.scope || 'system') === uninstallScope).length;
  $('#appsMeta').textContent = appsCache
    ? `${list.length} of ${inScope} application${inScope === 1 ? '' : 's'}${q ? ` matching “${q}”` : ''}`
    : '';
  $('#appsList').innerHTML = list.map(a => `
    <div class="card app-card${appSelected.has(a.path) ? ' selected' : ''}" role="button" tabindex="0" data-app="${esc(a.path)}">
      <input type="checkbox" class="app-check" data-app="${esc(a.path)}" ${appSelected.has(a.path) ? 'checked' : ''}
             aria-label="Select ${esc(a.name)} for batch uninstall">
      ${appIcon(a)}
      <span class="grow"><span class="t">${esc(a.name)}</span>${a.running ? ' <span class="chip review">running</span>' : ''}
      ${a.source === 'registry' ? ' <span class="chip review" title="Registered in AppDeck\'s apps.json — AppDeck refuses to uninstall it; remove its entry there first">registry</span>' : ''}
      <br><span class="muted small mono">${esc(a.id || 'no bundle id')}${a.version ? ' · v' + esc(a.version) : ''}</span></span>
    </div>`).join('') ||
    `<p class="muted">No ${uninstallScope === 'appdeck' ? 'AppDeck ' : ''}applications match.</p>`;
  document.querySelectorAll('#appsList .app-card').forEach(el => {
    el.addEventListener('click', (e) => {
      if (e.target.closest('.app-check')) return; // the checkbox selects, never opens
      openApp(el.dataset.app);
    });
    el.addEventListener('keydown', (e) => {
      if ((e.key === 'Enter' || e.key === ' ') && !e.target.closest('.app-check')) {
        e.preventDefault();
        openApp(el.dataset.app);
      }
    });
  });
  document.querySelectorAll('#appsList .app-check').forEach(cb =>
    cb.addEventListener('change', () => {
      if (cb.checked) appSelected.add(cb.dataset.app);
      else appSelected.delete(cb.dataset.app);
      cb.closest('.app-card').classList.toggle('selected', cb.checked);
      const all = document.querySelectorAll('#appsList .app-check');
      $('#appsAll').checked = all.length > 0 && [...all].every(c => c.checked);
      updateAppsBar();
      syncAppDetailFromSelection();
    }));
  $('#appsAll').checked = list.length > 0 && list.every(a => appSelected.has(a.path));
  updateAppsBar();
  renderFootprint(); // the strip needs both its sizes and this list — whichever lands last draws it
}

let appDetailSeq = 0;

function syncAppDetailFromSelection() {
  if (appSelected.size === 0) {
    appDetailSeq++;
    $('#appDetail').hidden = true;
    $('#appDetail').innerHTML = '';
    return;
  }
  if (appSelected.size === 1) {
    const [onlyPath] = appSelected;
    openApp(onlyPath);
    return;
  }
  keepScroll(renderMultiAppDetail);
}

async function fetchAppLeftovers(path) {
  if (leftoversCache.has(path)) return leftoversCache.get(path);
  const d = await api('/api/app/leftovers', { path });
  if (!Array.isArray(d.leftovers)) d.leftovers = [];
  leftoversCache.set(path, d);
  return d;
}

function appFilesForDetail(d) {
  const bundlePath = d.bundlePath || d.app.path;
  return [{ path: bundlePath, kind: 'application', sizeBytes: d.bundleBytes }, ...d.leftovers];
}

const multiAppCollapsed = new Set();

async function renderMultiAppDetail() {
  const seq = ++appDetailSeq;
  const sel = [...appSelected]
    .map(p => (appsCache || []).find(a => a.path === p))
    .filter(Boolean);
  if (sel.length < 2) { syncAppDetailFromSelection(); return; }
  const wasHidden = $('#appDetail').hidden;

  const draw = (loading) => {
    let totalBytes = 0;
    let totalFiles = 0;
    const sections = sel.map(a => {
      const chips = [
        a.running ? '<span class="chip review">running (will be skipped)</span>' : '',
        a.scope === 'appdeck' && a.kind === 'appdeck' ? '<span class="chip review">AppDeck (use launcher)</span>' : '',
        a.kind === 'winapp' ? '<span class="chip review">interactive uninstaller</span>' : '',
      ].filter(Boolean).join(' ');
      const d = leftoversCache.get(a.path);
      let body = '';
      let appSizeChip = '';
      let appCountChip = '';
      if (d) {
        const files = appFilesForDetail(d);
        const eligible = !a.running && !(a.scope === 'appdeck' && a.kind === 'appdeck') && a.kind !== 'winapp';
        if (eligible) {
          totalBytes += d.totalBytes || 0;
          totalFiles += files.length;
        }
        appCountChip = `<span class="chip">${files.length} location${files.length === 1 ? '' : 's'}</span>`;
        appSizeChip = `<span class="chip size">${fmtBytes(d.totalBytes || 0)}</span>`;
        body = files.map(l => `
          <div class="rowline">
            <span class="mono grow" title="${esc(l.path)}">${esc(l.path)}</span>
            <span class="chip">${esc(l.kind)}</span>
            <span class="chip size">${fmtBytes(l.sizeBytes)}</span>
          </div>`).join('');
      } else if (loading) {
        body = '<p class="muted small" style="margin:6px 0">Hunting leftovers…</p>';
      } else {
        body = `<div class="rowline"><span class="mono grow" title="${esc(a.path)}">${esc(a.path)}</span><span class="chip">application</span></div>`;
      }
      const isOpen = !multiAppCollapsed.has(a.path);
      return `
        <details class="multi-app-group" data-app="${esc(a.path)}" ${isOpen ? 'open' : ''}>
          <summary>
            ${appIcon(a)}
            <span class="grow">
              <span class="t">${esc(a.name)}</span> ${a.version ? '<span class="muted small">v' + esc(a.version) + '</span>' : ''} ${chips}
              <br><span class="muted small mono">${esc(a.id || a.path)}</span>
            </span>
            ${appCountChip}
            ${appSizeChip}
            <button type="button" class="btn small ghost" data-unselect="${esc(a.path)}" title="Remove from selection">✕</button>
          </summary>
          <div class="multi-app-files">${body}</div>
        </details>`;
    }).join('');

    const sizeLabel = totalBytes > 0 ? ` (${fmtBytes(totalBytes)})` : '';
    const metaParts = [`${sel.length} applications selected`];
    if (totalFiles > 0) metaParts.push(`${totalFiles} location(s)`);
    if (totalBytes > 0) metaParts.push(`total ${fmtBytes(totalBytes)}`);

    $('#appDetail').hidden = false;
    $('#appDetail').innerHTML = `
      <div class="panel">
        <div class="detail-head">
          <h3>${metaParts.join(' · ')}</h3>
          <span style="margin-left:auto;display:flex;gap:8px;flex-wrap:wrap">
            <button class="btn small ghost" id="multiToggleAll" title="Expand or collapse every selected application">▾ Expand all</button>
            <button class="btn small ghost" id="detailBack">← All applications</button>
          </span>
        </div>
        <p class="muted small">Each eligible app moves to the Trash with its leftovers — one restorable journal entry per app. Running apps, AppDeck apps, and interactive Windows installers are skipped.</p>
        <div id="multiAppList">${sections}</div>
        <div class="dialog-actions">
          <button class="btn danger" id="multiUninstallBtn">🗑️ Uninstall ${sel.length} applications${sizeLabel}</button>
          <button class="btn ghost" id="multiDeselectBtn">Deselect all</button>
        </div>
      </div>`;
    $('#detailBack').addEventListener('click', () => { $('#appDetail').hidden = true; });
    const multiGroups = () => [...document.querySelectorAll('#multiAppList details.multi-app-group')];
    const syncMultiToggle = () => {
      $('#multiToggleAll').textContent = multiGroups().some(el => !el.open)
        ? '▾ Expand all' : '▴ Collapse all';
    };
    $('#multiToggleAll').addEventListener('click', () => {
      const expand = multiGroups().some(el => !el.open);
      multiGroups().forEach(el => {
        el.open = expand;
        if (expand) multiAppCollapsed.delete(el.dataset.app);
        else multiAppCollapsed.add(el.dataset.app);
      });
      syncMultiToggle();
    });
    document.querySelectorAll('#multiAppList details.multi-app-group').forEach(el =>
      el.addEventListener('toggle', () => {
        if (el.open) multiAppCollapsed.delete(el.dataset.app);
        else multiAppCollapsed.add(el.dataset.app);
        syncMultiToggle();
      }));
    syncMultiToggle();
    $('#multiUninstallBtn').addEventListener('click', uninstallBatchFlow);
    $('#multiDeselectBtn').addEventListener('click', () => $('#appsDeselect').click());
    document.querySelectorAll('#multiAppList [data-unselect]').forEach(btn =>
      btn.addEventListener('click', (e) => {
        e.preventDefault();
        e.stopPropagation();
        const p = btn.dataset.unselect;
        appSelected.delete(p);
        multiAppCollapsed.delete(p);
        const cb = [...document.querySelectorAll('#appsList .app-check')].find(c => c.dataset.app === p);
        if (cb) {
          cb.checked = false;
          cb.closest('.app-card').classList.remove('selected');
        }
        const all = document.querySelectorAll('#appsList .app-check');
        $('#appsAll').checked = all.length > 0 && [...all].every(c => c.checked);
        updateAppsBar();
        syncAppDetailFromSelection();
      }));
  };

  const missing = sel.filter(a => !leftoversCache.has(a.path));
  draw(missing.length > 0);
  if (wasHidden) $('#appDetail').scrollIntoView({ behavior: 'smooth', block: 'start' });
  if (missing.length === 0) return;

  await Promise.allSettled(missing.map(a => fetchAppLeftovers(a.path)));
  if (seq !== appDetailSeq) return;
  draw(false);
}

async function openApp(path) {
  const seq = ++appDetailSeq;
  const a = (appsCache || []).find(x => x.path === path);
  const wasHidden = $('#appDetail').hidden;
  $('#appDetail').hidden = false;
  if (!leftoversCache.has(path)) {
    $('#appDetail').innerHTML = '<p class="muted">Hunting leftovers…</p>';
  }
  if (wasHidden) $('#appDetail').scrollIntoView({ behavior: 'smooth', block: 'start' });
  try {
    const d = await fetchAppLeftovers(path);
    if (seq !== appDetailSeq) return;
    renderAppDetail(d);
  } catch (e) {
    if (seq !== appDetailSeq) return;
    $('#appDetail').innerHTML = '';
    // registry apps on an older backend still get their uninstaller card
    if (a && a.kind === 'winapp') { renderWinDetail(a); return; }
    toast(e.message, true);
  }
}

function renderWinDetail(a) {
  $('#appDetail').hidden = false;
  $('#appDetail').innerHTML = `
    <div class="panel">
      <div class="detail-head">
        ${appIcon(a, true)}
        <h3>${esc(a.name)} ${a.version ? '<span class="muted">v' + esc(a.version) + '</span>' : ''}</h3>
        <button class="btn small ghost" id="detailBack" style="margin-left:auto">← All applications</button>
      </div>
      <p class="muted small">Registered uninstaller (from the registry):</p>
      <p class="mono">${esc(a.uninstallString || '(none)')}</p>
      <div class="dialog-actions">
        <button class="btn danger" id="winUninstall" ${a.uninstallString ? '' : 'disabled'}>Run uninstaller</button>
      </div>
      <p class="muted small">The app's own uninstaller opens in its own window. After it finishes, rescan for leftovers it may have left behind.</p>
    </div>`;
  $('#detailBack').addEventListener('click', () => { $('#appDetail').hidden = true; });
  $('#winUninstall').addEventListener('click', async () => {
    try {
      const res = await api('/api/app/uninstall', { path: a.path, confirm: true });
      toast('Uninstaller launched: ' + (res.app || a.name));
      loadJournalCount();
    } catch (e) { toast(e.message, true); }
  });
}

function renderAppDetail(d) {
  if (!Array.isArray(d.leftovers)) d.leftovers = []; // older servers send null when an app has none
  const bundlePath = d.bundlePath || d.app.path; // AppDeck apps: the launcher-managed folder, not the .app inside it
  const rows = [{ path: bundlePath, kind: 'application', sizeBytes: d.bundleBytes }, ...d.leftovers]
    .map(l => `
    <label class="rowline">
      <input type="checkbox" checked data-leftover="${esc(l.path)}">
      <span class="mono grow" title="${esc(l.path)}">${esc(l.path)}</span>
      <span class="chip">${esc(l.kind)}</span>
      <span class="chip size">${fmtBytes(l.sizeBytes)}</span>
    </label>`).join('');
  const isWin = d.app.kind === 'winapp';
  // AppDeck uninstalls delegate to the launcher, which stops a running app
  // itself — only native apps must be quit first.
  const mustQuit = d.app.running && d.app.scope !== 'appdeck';
  const uninstallBtn = isWin
    ? `<button class="btn danger" id="winUninstall" ${d.app.uninstallString ? '' : 'disabled'}>Run uninstaller</button>`
    : `<button class="btn danger" id="uninstallBtn" ${mustQuit ? 'disabled' : ''}>
         ${mustQuit ? 'Quit the app first' : `🗑️ Uninstall ${esc(d.app.name)} (${fmtBytes(d.totalBytes)})`}
       </button>`;
  const delBtn = d.leftovers.length
    ? `<button class="btn" id="deleteLeftoversBtn" title="move the checked folders to the Trash — the application itself stays installed">
         🧹 Delete checked leftovers (${fmtBytes(d.leftoverBytes)})</button>`
    : '';
  $('#appDetail').innerHTML = `
    <div class="panel">
      <div class="detail-head">
        ${appIcon(d.app, true)}
        <h3>${esc(d.app.name)} ${d.app.version ? '<span class="muted">v' + esc(d.app.version) + '</span>' : ''}
          ${d.app.running ? '<span class="chip review">running</span>' : ''}</h3>
        <button class="btn small ghost" id="detailBack" style="margin-left:auto">← All applications</button>
      </div>
      <p class="muted small mono">${esc(d.app.id || (isWin ? 'registry entry' : 'no bundle id'))} — ${d.leftovers.length} leftover location(s) · total ${fmtBytes(d.totalBytes)}</p>
      <div id="leftoverList">${rows}</div>
      ${isWin ? `<p class="muted small">Registered uninstaller: <span class="mono">${esc(d.app.uninstallString || '(none)')}</span></p>` : ''}
      ${d.app.scope === 'appdeck' ? `<p class="muted small">AppDeck app: uninstalling runs AppDeck's own uninstall (it stops the app and removes the app folder permanently); the checked leftovers above still move to the Trash.${d.app.source === 'registry' ? ' <b class="amber">This one is registered in AppDeck\'s apps.json — AppDeck will refuse until its entry is removed there.</b>' : ''}</p>` : ''}
      <div class="dialog-actions">
        ${uninstallBtn}
        ${delBtn}
      </div>
    </div>`;
  $('#detailBack').addEventListener('click', () => { $('#appDetail').hidden = true; });
  if (isWin) {
    const wu = $('#winUninstall');
    if (wu) wu.addEventListener('click', async () => {
      try {
        const res = await api('/api/app/uninstall', { path: d.app.path, confirm: true });
        toast(res.note || ('Uninstaller launched: ' + (res.app || d.app.name)));
        loadJournalCount();
      } catch (e) { toast(e.message, true); }
    });
  } else {
    $('#uninstallBtn').addEventListener('click', () => uninstallFlow(d));
  }
  const del = $('#deleteLeftoversBtn');
  if (del) del.addEventListener('click', () => deleteLeftoversFlow(d));
}

// delete checked leftover folders without uninstalling anything — the
// "the uninstaller already ran / the app was dragged away, its folders
// remain" case, on every OS
function deleteLeftoversFlow(d) {
  const checked = [...document.querySelectorAll('#leftoverList input:checked')]
    .map(cb => cb.dataset.leftover)
    .filter(p => p !== (d.bundlePath || d.app.path));
  if (!checked.length) { toast('No leftover folders checked.', true); return; }
  const chosen = d.leftovers.filter(l => checked.includes(l.path));
  $('#udTitle').textContent = `Delete ${chosen.length} leftover location(s) of ${d.app.name}?`;
  $('#udList').innerHTML = chosen.map(l => `
    <div class="p"><span>${esc(l.path)}</span><span>${fmtBytes(l.sizeBytes)}</span></div>`).join('') + expertNote();
  const dlg = $('#uninstallDialog');
  dlg.returnValue = '';
  dlg.showModal();
  $('#udGo').onclick = async () => {
    dlg.close('yes');
    const box = logOpen(`Deleting leftovers of ${d.app.name}…`);
    try {
      const res = await api('/api/app/leftovers/delete', { path: d.app.path, paths: checked });
      logRender(box, res.log);
      const failed = (res.failed || []).length;
      const skipped = (res.skipped || []).length;
      let summary = `${res.removed} location(s) · ${fmtBytes(res.bytes)} → Trash` +
        `${failed ? ' · ' + failed + ' failed' : ''}${skipped ? ' · ' + skipped + ' skipped' : ''}`;
      if (res.logPath) summary += ` · log: ${res.logPath}`;
      logDone('Leftovers deleted', box, summary);
      toast(`Deleted ${summary}`, failed > 0);
      leftoversCache.delete(d.app.path);
      loadJournalCount();
      openApp(d.app.path);
    } catch (e) {
      if (e.payload && e.payload.log) logRender(box, e.payload.log);
      logDone('Delete failed', box, e.message);
      toast('Delete failed: ' + e.message, true);
    }
  };
}

// operation log modal — shows the timestamped step trail the backend now
// returns for uninstall / leftover deletion, styled like the deck's import log
function logOpen(title) {
  $('#logTitle').textContent = title;
  const box = $('#logLines');
  box.innerHTML = '<div class="log-line"><span class="log-msg">working…</span></div>';
  $('#logClose').disabled = true;
  $('#logDialog').showModal();
  return box;
}
function logRender(box, steps) {
  box.innerHTML = (steps || []).map(s => {
    // Success lines end in ", 0 failed"/"0 skipped" — a bare word match turned
    // every one of them red. Real problems carry uppercase FAILED/REFUSED/
    // SKIPPED markers, or a non-zero count before the word.
    const bad = /\b(FAILED|REFUSED|SKIPPED)\b/.test(s.msg) ||
      /\b[1-9]\d* (failed|skipped)\b/i.test(s.msg);
    const ok = /^ok\b/.test(s.msg);
    return `<div class="log-line${bad ? ' is-bad' : ok ? ' is-ok' : ''}">` +
      `<span class="log-time">${esc(s.at)}</span><span class="log-msg">${esc(s.msg)}</span></div>`;
  }).join('') || '<div class="log-line"><span class="log-msg">(no step log — older server)</span></div>';
  box.scrollTop = box.scrollHeight;
}
function logDone(title, box, summary) {
  $('#logTitle').textContent = title;
  if (summary) {
    box.insertAdjacentHTML('beforeend', `<div class="log-line log-summary"><span class="log-msg">${esc(summary)}</span></div>`);
    box.scrollTop = box.scrollHeight;
  }
  $('#logClose').disabled = false;
}
function failuresToLine(failed) {
  const f = failed || [];
  if (!f.length) return '';
  const first = f[0].error ? ` — ${f[0].path}: ${f[0].error}` : '';
  return `${f.length} failed${first}`;
}

function uninstallFlow(d) {
  const checked = [...document.querySelectorAll('#leftoverList input:checked')].map(cb => cb.dataset.leftover);
  if (!checked.length) { toast('Nothing selected.', true); return; }
  $('#udTitle').textContent = `Uninstall ${d.app.name}?`;
  $('#udList').innerHTML = `
    <div class="p"><span>${esc(d.bundlePath || d.app.path)}</span><span>${fmtBytes(d.bundleBytes)}</span></div>
    ${d.leftovers.filter(l => checked.includes(l.path)).map(l => `
      <div class="p"><span>${esc(l.path)}</span><span>${fmtBytes(l.sizeBytes)}</span></div>`).join('')}
    ${expertNote()}`;
  const dlg = $('#uninstallDialog');
  dlg.returnValue = '';
  dlg.showModal();
  $('#udGo').onclick = async () => {
    dlg.close('yes');
    const box = logOpen(`Uninstalling ${d.app.name}…`);
    try {
      const res = await api('/api/app/uninstall', { path: d.app.path, confirm: true });
      logRender(box, res.log);
      const failed = (res.failed || []).length;
      let summary = `${res.files} items · ${fmtBytes(res.bytes)} → Trash${failed ? ' · ' + failuresToLine(res.failed) : ''}`;
      if (res.logPath) summary += ` · log: ${res.logPath}`;
      logDone(`Uninstalled ${res.app}`, box, summary);
      toast(`Uninstalled ${res.app}: ${summary}`, failed > 0);
      appSelected.delete(d.app.path);
      leftoversCache.delete(d.app.path);
      appsCache = null;
      $('#appDetail').hidden = true;
      loadApps(true);
      loadJournalCount();
    } catch (e) {
      if (e.payload && e.payload.log) logRender(box, e.payload.log);
      logDone('Uninstall failed', box, e.message);
      toast('Uninstall failed: ' + e.message, true);
    }
  };
}

/* ---------- batch uninstall ---------- */

// One confirmed dialog, one POST, per-app results streamed into the log.
// AppDeck apps are skipped server-side with a pointer back to the launcher
// (their uninstall is permanent — never bundled into a Trash-restorable
// batch), and running apps are skipped with a quit-it-first note.
function uninstallBatchFlow() {
  const sel = [...appSelected]
    .map(p => (appsCache || []).find(a => a.path === p))
    .filter(Boolean);
  if (!sel.length) { toast('Nothing selected.', true); return; }
  $('#udTitle').textContent = `Uninstall ${sel.length} application${sel.length === 1 ? '' : 's'}?`;
  $('#udList').innerHTML =
    sel.map(a => {
      const d = leftoversCache.get(a.path);
      const header = `<div class="p"><span><b>${esc(a.name)}</b></span><span class="muted">${d ? fmtBytes(d.totalBytes || 0) : esc(a.id || '')}${a.running ? ' · running (will be skipped)' : ''}</span></div>`;
      if (!d || a.running) return header;
      const files = appFilesForDetail(d).map(l =>
        `<div class="p muted small"><span style="padding-left:12px">${esc(l.path)}</span><span>${fmtBytes(l.sizeBytes)}</span></div>`).join('');
      return header + files;
    }).join('') +
    `<div class="p muted small">Each app moves to the Trash with its leftovers — one restorable
      journal entry per app. AppDeck apps are skipped: uninstall those from the launcher
      (permanent there).</div>
     ${expertNote()}`;
  const dlg = $('#uninstallDialog');
  dlg.returnValue = '';
  dlg.showModal();
  $('#udGo').onclick = async () => {
    dlg.close('yes');
    const box = logOpen(`Uninstalling ${sel.length} applications…`);
    try {
      const res = await api('/api/apps/uninstall', { paths: sel.map(a => a.path) });
      logRender(box, res.log);
      const skipped = (res.skipped || []).length;
      let summary = `${res.uninstalled} app${res.uninstalled === 1 ? '' : 's'} · ${fmtBytes(res.bytes)} → Trash` +
        (skipped ? ` · ${skipped} skipped` : '');
      if (res.logPath) summary += ` · log: ${res.logPath}`;
      logDone('Batch uninstall finished', box, summary);
      toast(`Uninstalled ${res.uninstalled} app${res.uninstalled === 1 ? '' : 's'}: ${summary}`, res.uninstalled === 0);
      appSelected.clear();
      leftoversCache.clear();
      appsCache = null;
      $('#appDetail').hidden = true;
      loadApps(true);
      loadJournalCount();
    } catch (e) {
      if (e.payload && e.payload.log) logRender(box, e.payload.log);
      logDone('Batch uninstall failed', box, e.message);
      toast('Batch uninstall failed: ' + e.message, true);
    }
  };
}

/* ---------- Traces tab ---------- */

let tracesCache = null;

async function loadTraces() {
  $('#tracesMeta').textContent = 'scanning…';
  try {
    const d = await api('/api/traces');
    tracesCache = d;
    renderTraces(d);
  } catch (e) {
    $('#tracesMeta').textContent = '';
    toast('Trace scan failed: ' + e.message, true);
  }
}

function renderTraces(d) {
  if (!Array.isArray(d.traces)) d.traces = []; // older servers send null when nothing is found
  $('#tracesNote').textContent = d.note || $('#tracesNote').textContent;
  $('#tracesMeta').textContent = d.traces.length
    ? `${d.traces.length} trace(s) · ${fmtBytes(d.bytes)} total`
    : 'no traces — every leftover location belongs to an installed app';
  $('#tracesSearch').hidden = d.traces.length === 0;
  $('#tracesKind').hidden = d.traces.length === 0;
  // A rescan (or a scan finishing while the user was already working)
  // rebuilds the table — preserve their checked paths and filter state.
  const prevChecked = new Set(
    [...document.querySelectorAll('.trace-check:checked')].map(cb => cb.dataset.trace));
  const prevSearch = $('#tracesSearch').value;
  const prevKind = $('#tracesKind').value;
  const kinds = [...new Set(d.traces.map(t => t.kind))].sort();
  $('#tracesKind').innerHTML = '<option value="">All kinds</option>' +
    kinds.map(k => `<option value="${esc(k)}">${esc(k)}</option>`).join('');
  const tb = $('#tbl-traces').tBodies[0];
  tb.innerHTML = d.traces.map((t) => `
    <tr class="trace-row" data-search="${esc(t.path.toLowerCase())}" data-kind="${esc(t.kind)}">
      <td><input type="checkbox" class="trace-check" data-trace="${esc(t.path)}" data-size="${t.sizeBytes}"></td>
      <td class="mono" title="${esc(t.path)}">${esc(t.path)}</td>
      <td title="${esc(t.kind)}"><span class="chip">${esc(t.kind)}</span></td>
      <td><span class="chip size">${fmtBytes(t.sizeBytes)}</span></td>
      <td class="actions">
        <button class="btn small ghost icon" data-reveal="${esc(t.path)}" title="Show this folder in your file manager">📂</button>
        <button class="btn small ghost icon" data-exclude="${esc(t.path)}" title="Never scan or delete this folder">🚫</button>
      </td>
    </tr>`).join('') ||
    '<tr><td colspan="5" class="muted">nothing to clean</td></tr>';
  document.querySelectorAll('.trace-check').forEach(cb => {
    cb.checked = prevChecked.has(cb.dataset.trace);
    cb.addEventListener('change', updateTracesSelection);
  });
  tb.querySelectorAll('[data-exclude]').forEach(b =>
    b.addEventListener('click', () => excludeTrace(b.dataset.exclude)));
  tb.querySelectorAll('[data-reveal]').forEach(b =>
    b.addEventListener('click', () => revealPath(b.dataset.reveal)));
  $('#tracesSearch').value = prevSearch;
  $('#tracesKind').value = prevKind;
  applyTraceFilters();
  updateTracesSelection();
}

/* ---------- trace exclusions (never scan / never delete) ---------- */

// The Exclusions tab: everything currently on the never-scan list, each
// row with a one-click restore back into the scannable world.
async function loadExclusions() {
  const tb = $('#tbl-exclusions').tBodies[0];
  try {
    const d = await api('/api/traces/exclusions');
    // {"exclusions": ["<path>", …]} in entered spelling
    const list = Array.isArray(d.exclusions) ? d.exclusions : Object.keys(d.exclusions || {});
    list.sort();
    $('#exclMeta').textContent = list.length
      ? `${list.length} folder(s) excluded`
      : 'nothing excluded — every leftover location is scanned';
    $('#exclAll').hidden = list.length === 0;
    $('#exclRestore').hidden = list.length === 0;
    tb.innerHTML = list.map(p => `
      <tr class="excl-row">
        <td><input type="checkbox" class="excl-check" data-excl="${esc(p)}"></td>
        <td class="mono" title="${esc(p)}">${esc(p)}</td>
        <td class="actions">
          <button class="btn small ghost icon" data-reveal="${esc(p)}" title="Show this folder in your file manager">📂</button>
          <button class="btn small ghost icon" data-unexclude="${esc(p)}" title="Restore to the scan — this folder becomes visible to Cleanup again">↩️</button>
        </td>
      </tr>`).join('') ||
      '<tr><td colspan="3" class="muted">no exclusions — use the 🚫 button next to a trace, or check traces and choose “Exclude selected”</td></tr>';
    $('#exclAll').checked = false;
    $('#exclRestore').disabled = true;
    tb.querySelectorAll('.excl-check').forEach(cb =>
      cb.addEventListener('change', updateExclSelection));
    tb.querySelectorAll('[data-reveal]').forEach(b =>
      b.addEventListener('click', () => revealPath(b.dataset.reveal)));
    tb.querySelectorAll('[data-unexclude]').forEach(b =>
      b.addEventListener('click', async () => {
        try {
          await api('/api/traces/exclusions/remove', { path: b.dataset.unexclude });
          toast('Restored to scan: ' + b.dataset.unexclude);
          loadExclusions();
        } catch (err) { toast(err.message, true); }
      }));
  } catch (e) {
    $('#exclMeta').textContent = '';
    toast('Could not load the exclusion list: ' + e.message, true);
  }
}

function updateExclSelection() {
  const checked = [...document.querySelectorAll('.excl-check:checked')];
  $('#exclRestore').disabled = !checked.length;
  $('#exclAll').checked = checked.length > 0 &&
    checked.length === document.querySelectorAll('.excl-check').length;
}

// Batch restore: remove every checked exclusion in one pass, then reload.
$('#exclRestore').addEventListener('click', async () => {
  const checked = [...document.querySelectorAll('.excl-check:checked')]
    .map(cb => cb.dataset.excl);
  if (!checked.length) return;
  let ok = 0, failed = 0;
  for (const p of checked) {
    try {
      await api('/api/traces/exclusions/remove', { path: p });
      ok++;
    } catch (e) { failed++; }
  }
  toast(`Restored ${ok} folder(s) to the scan${failed ? ` · ${failed} failed` : ''}.`, failed > 0);
  loadExclusions();
});

$('#exclAll').addEventListener('change', e => {
  document.querySelectorAll('.excl-check').forEach(cb => { cb.checked = e.target.checked; });
  updateExclSelection();
});

$('#exclReload').addEventListener('click', loadExclusions);

async function excludeTrace(path) {
  try {
    await api('/api/traces/exclusions/add', { path });
    toast('Excluded from future scans: ' + path);
    loadTraces();
  } catch (e) { toast(e.message, true); }
}

// The live path search and the kind filter share one pass; hidden rows keep
// any checked state so clearing a filter restores exactly what was selected.
function applyTraceFilters() {
  const q = $('#tracesSearch').value.trim().toLowerCase();
  const kind = $('#tracesKind').value;
  let visible = 0;
  document.querySelectorAll('.trace-row').forEach(tr => {
    const hit = (!q || tr.dataset.search.includes(q)) && (!kind || tr.dataset.kind === kind);
    tr.style.display = hit ? '' : 'none';
    if (hit) visible++;
  });
  const total = document.querySelectorAll('.trace-row').length;
  if (!tracesCache) return;
  $('#tracesMeta').textContent = (q || kind)
    ? `${visible} of ${total} shown`
    : `${total} trace(s) · ${fmtBytes(tracesCache.bytes)} total`;
}

$('#tracesSearch').addEventListener('input', applyTraceFilters);
$('#tracesKind').addEventListener('change', applyTraceFilters);

function updateTracesSelection() {
  const checked = [...document.querySelectorAll('.trace-check:checked')];
  $('#tracesDelete').disabled = !checked.length;
  $('#tracesExclude').disabled = !checked.length;
  $('#tracesAll').checked = checked.length > 0 &&
    checked.length === document.querySelectorAll('.trace-check').length;
  const bytes = checked.reduce((n, cb) => n + (parseInt(cb.dataset.size, 10) || 0), 0);
  $('#tracesMeta').textContent = checked.length
    ? `${checked.length} selected · ${fmtBytes(bytes)}`
    : `${tracesCache ? tracesCache.traces.length : 0} trace(s) · ${fmtBytes(tracesCache ? tracesCache.bytes : 0)} total`;
}

$('#tracesAll').addEventListener('change', (e) => {
  // with an active filter, select-all covers the visible rows only
  document.querySelectorAll('.trace-row').forEach(tr => {
    if (tr.style.display !== 'none') {
      tr.querySelector('.trace-check').checked = e.target.checked;
    }
  });
  updateTracesSelection();
});

$('#tracesReload').addEventListener('click', loadTraces);

// Batch exclude: move every checked trace to the never-scan list in one
// round trip, then reload so they disappear from the scan.
$('#tracesExclude').addEventListener('click', async () => {
  const checked = [...document.querySelectorAll('.trace-check:checked')]
    .map(cb => cb.dataset.trace);
  if (!checked.length) return;
  let ok = 0, failed = 0;
  for (const p of checked) {
    try {
      await api('/api/traces/exclusions/add', { path: p });
      ok++;
    } catch (e) { failed++; }
  }
  toast(`Excluded ${ok} folder(s)${failed ? ` · ${failed} failed` : ''} — they no longer appear in the Cleanup scan.`, failed > 0);
  loadTraces();
});

$('#tracesDelete').addEventListener('click', () => {
  const checked = [...document.querySelectorAll('.trace-check:checked')]
    .map(cb => cb.dataset.trace);
  if (!checked.length) return;
  const chosen = (tracesCache.traces || []).filter(t => checked.includes(t.path));
  $('#udTitle').textContent = `Delete ${checked.length} trace(s)?`;
  $('#udList').innerHTML = chosen.map(t => `
    <div class="p"><span>${esc(t.path)}</span><span>${fmtBytes(t.sizeBytes)}</span></div>`).join('') + expertNote();
  const dlg = $('#uninstallDialog');
  dlg.returnValue = '';
  dlg.showModal();
  $('#udGo').onclick = async () => {
    dlg.close('yes');
    try {
      const res = await api('/api/traces/delete', { paths: checked });
      const failures = res.failed || [];
      const failed = failures.length;
      const skipped = (res.skipped || []).length;
      const failureDetails = failures.map(f => `${f.path}: ${f.error}`).join(' · ');
      toast(`Deleted ${res.removed} trace(s) · ${fmtBytes(res.bytes)} → Trash` +
        `${failed ? ' · ' + failed + ' failed: ' + failureDetails : ''}${skipped ? ' · ' + skipped + ' skipped' : ''}`,
        failed > 0);
      loadJournalCount();
      loadTraces();
    } catch (e) { toast('Delete failed: ' + e.message, true); }
  };
});

/* ---------- Startup tab ---------- */

$('#startupReload').addEventListener('click', loadStartup);

// what the "program not found" chip means, for its tooltip
const STARTUP_MISSING_HINT = 'The file this item starts no longer exists — usually an agent left behind by an app you removed. (An app that runs from quarantine registers a temporary path that is rewritten when it next launches.)';

async function loadStartup() {
  try {
    const d = await api('/api/startup');
    const user = d.items.filter(i => i.scope === 'user');
    const sys = d.items.filter(i => i.scope !== 'user');
    const row = i => {
      const admin = i.scope !== 'user';
      return `
      <div class="rowline card-row">
        <span class="grow"><b>${esc(i.label)}</b>
          ${i.active ? '<span class="chip safe">enabled at startup</span>' : '<span class="chip review">disabled at startup</span>'}
          ${i.programMissing ? `<span class="chip review" title="${esc(STARTUP_MISSING_HINT)}">⚠️ program not found</span>` : ''}
          ${i.runAtLoad ? '<span class="chip">RunAtLoad</span>' : ''}
          ${i.keepAlive ? '<span class="chip">KeepAlive</span>' : ''}
          <span class="muted small mono">${esc(i.program || '')}</span></span>
        ${i.canReveal ? `<button class="btn small ghost icon" data-reveal="${esc(i.path)}" title="Show this file in your file manager">📂</button>` : ''}
        ${i.deleteBlocked
          ? (admin ? `<span class="chip" title="${esc(i.deleteBlocked)}">${i.protected ? 'Apple · protected' : 'read-only'}</span>` : '')
          : `<button class="btn small ghost" data-startup-delete="${esc(i.path)}" title="Move this file to the Trash — the program it starts is not touched${admin ? '. macOS asks for your administrator password' : ''}">Delete</button>`}
        ${!admin
          ? `<button class="btn small ${i.active ? 'ghost' : 'primary'}" data-toggle="${esc(i.path)}" data-activate="${i.active ? '0' : '1'}">${i.active ? 'Deactivate' : 'Activate'}</button>`
          : ''}
      </div>`;
    };
    $('#uaList').innerHTML = user.map(row).join('') || '<p class="muted">No user launch agents.</p>';
    $('#saList').innerHTML = sys.map(row).join('') || '<p class="muted">None found.</p>';
    document.querySelectorAll('#uaList [data-reveal], #saList [data-reveal]').forEach(b =>
      b.addEventListener('click', () => revealPath(b.dataset.reveal)));
    document.querySelectorAll('#uaList [data-startup-delete], #saList [data-startup-delete]').forEach(b =>
      b.addEventListener('click', () => confirmStartupDelete(d.items.find(i => i.path === b.dataset.startupDelete))));
    document.querySelectorAll('[data-toggle]').forEach(b =>
      b.addEventListener('click', async () => {
        try {
          const r = await api('/api/startup/toggle', { path: b.dataset.toggle, activate: b.dataset.activate === '1' });
          toast(r.active ? 'Activated.' : 'Deactivated. ' + (r.output || ''));
        } catch (e) { toast(e.message, true); }
        loadStartup();
      }));
    // Weekly reminder (macOS only)
    try {
      const n = await api('/api/nudge');
      $('#nudgeRow').hidden = !n.supported;
      const btn = $('#nudgeBtn');
      btn.textContent = n.installed ? 'Remove' : 'Install';
      btn.onclick = async () => {
        try {
          await api('/api/nudge', { install: !n.installed });
          toast(n.installed ? 'Weekly reminder removed.' : 'Weekly reminder installed — Mondays at 10:00.');
          loadStartup();
        } catch (e) { toast(e.message, true); }
      };
    } catch (e) { $('#nudgeRow').hidden = true; }
  } catch (e) { toast('Could not list startup items: ' + e.message, true); }
}

// Delete one startup item: only its own file (the plist, autostart entry or
// shortcut) moves to the Trash and is journalled — the program it starts is
// not touched. A system-wide agent goes through macOS's administrator
// password dialog, and so does the Undo on its way back.
function confirmStartupDelete(i) {
  if (!i) return;
  const admin = i.scope !== 'user';
  const noun = i.kind === 'launchagent'
    ? (/\/LaunchDaemons\//.test(i.path) ? 'launch daemon' : 'launch agent')
    : { autostart: 'autostart entry', startupfolder: 'Startup-folder shortcut' }[i.kind] || 'startup item';
  $('#udTitle').textContent = `Delete ${noun} “${i.label}”?`;
  $('#udText').textContent = `Only the ${noun}’s own file moves to the Trash — restorable from the journal. The program it starts is not touched.` +
    (admin ? ' macOS will ask for your administrator password.' : '');
  $('#udList').innerHTML = `
    <div class="p"><span>${esc(i.path)}</span><span>→ Trash</span></div>` +
    (i.program ? `<div class="p"><span class="muted" title="The program this item starts — not touched">starts ${esc(i.program)}</span><span></span></div>` : '') +
    expertNote();
  $('#udGo').textContent = 'Move to Trash';
  const dlg = $('#uninstallDialog');
  dlg.returnValue = '';
  dlg.showModal();
  $('#udGo').onclick = async () => {
    dlg.close('yes');
    try {
      const r = await api('/api/startup/delete', { path: i.path });
      toastAction(`Deleted “${i.label}” — moved to the Trash.`, {
        label: 'Undo', fn: async () => { await restoreEntry(r.id); loadStartup(); } });
      loadJournalCount();
    } catch (e) { toast(e.message, true); }
    loadStartup();
  };
}

/* ---------- settings dialog (downloads age, extra rules, import/export) ---------- */

let dlAgeCurrent = 30;
let settingsSaved = null; // last applied state: { days, disabled: [ids] } — pending edits compare against it
let extraRulesCache = [];

function renderDlAge(days) {
  dlAgeCurrent = days;
  const presets = ['1', '5', '15', '30'];
  const s = $('#dlAge');
  if (presets.includes(String(days))) {
    s.value = String(days);
    $('#dlAgeCustom').hidden = true;
    $('#dlAgeCustom').value = '';
  } else {
    s.value = 'custom';
    $('#dlAgeCustom').hidden = false;
    $('#dlAgeCustom').value = days;
  }
}

function renderExtraRules(extraRules) {
  extraRulesCache = extraRules;
  const box = $('#extraRuleList');
  const boxWrap = $('#extraRuleWrap');
  // Only rules with targets on this machine get a checkbox — a rule for a
  // tool that was never installed is dormant (its scan reports "not
  // present"), and toggling it would be noise. The exception: an imported
  // rule that replaced a built-in keeps its checkbox even when dormant,
  // because unchecking it changes what the default built-in does.
  const saved = new Set(settingsSaved ? settingsSaved.disabled : []);
  const active = extraRules.filter(r => r.available || r.overriding);
  const dormant = extraRules.filter(r => !r.available && !r.overriding);
  $('#extraRuleMeta').textContent = extraRules.length
    ? `${active.filter(r => r.available).length} of ${extraRules.length} extra rule(s) have targets on this machine`
    : '';
  box.innerHTML = active.length
    ? active.map(r => `
      <label class="rowline extra-rule">
        <input type="checkbox" data-extra="${esc(r.id)}" ${saved.has(r.id) ? '' : 'checked'}>
        <span class="grow"><b>${esc(r.title)}</b>
          <span class="chip">${CAT_ICON[r.category] || '•'} ${esc(r.category || '')}</span>
          ${r.origin === 'user' ? '<span class="chip">imported</span>' : '<span class="chip">extra</span>'}
          ${r.overriding ? '<span class="chip review" title="This imported rule replaces a built-in with the same id — unchecking falls back to that built-in">replaces built-in</span>'
            : (!r.available ? '<span class="chip">no data here yet</span>' : '')}</span>
      </label>`).join('')
    : `<p class="muted small">No extra rule has targets on this machine — nothing to toggle yet. Rules appear here once their tool writes data (e.g. after the first <span class="mono">ollama pull</span>).</p>`;
  box.querySelectorAll('input[data-extra]').forEach(cb =>
    cb.addEventListener('change', markSettingsDirty));
  const d = $('#dormantRuleList');
  if (d) {
    d.innerHTML = dormant.length
      ? dormant.map(r => `
        <div class="rowline extra-rule dormant">
          <span class="grow muted"><b>${esc(r.title)}</b>
            <span class="chip">${CAT_ICON[r.category] || '•'} ${esc(r.category || '')}</span>
            <span class="muted small">tool not on this machine — nothing to clean</span></span>
        </div>`).join('')
      : '';
    $('#dormantWrap').hidden = dormant.length === 0;
    $('#dormantMeta').textContent = dormant.length ? `— ${dormant.length}` : '';
  }
  boxWrap.hidden = active.length === 0;
}

// pending-edit plumbing: the age choice and the extra-rule checkboxes are
// local until Apply; Close (or Esc) discards them.
function currentDlAge() {
  const v = $('#dlAge').value;
  return v === 'custom' ? parseInt($('#dlAgeCustom').value, 10) : parseInt(v, 10);
}

function currentRetention(id) {
  const v = parseInt($(id).value, 10);
  return Number.isNaN(v) ? 30 : v;
}

function currentLogRetention() {
  return currentRetention('#logRetention');
}

function currentJournalRetention() {
  return currentRetention('#journalRetention');
}

function renderRetentionSettings(selId, metaId, btnId, retentionDays, count, singular) {
  const sel = $(selId);
  const val = String(retentionDays);
  if ([...sel.options].some(o => o.value === val)) sel.value = val;
  else sel.value = '30';
  $(metaId).textContent = count ? `(${count} ${singular}${count === 1 ? '' : singular.endsWith('y') ? '' : 's'})` : '(empty)';
  if (count && singular === 'entry') {
    $(metaId).textContent = `(${count} ${count === 1 ? 'entry' : 'entries'})`;
  }
  $(btnId).disabled = count === 0;
}

function renderLogSettings(retentionDays, count) {
  renderRetentionSettings('#logRetention', '#logsMeta', '#logsClearBtn', retentionDays, count, 'file');
}

function renderJournalSettings(retentionDays, count) {
  renderRetentionSettings('#journalRetention', '#journalMeta', '#journalClearBtn', retentionDays, count, 'entry');
}

async function clearLogsNow() {
  if (!confirm('Delete all operation logs in logs/ now?')) return;
  try {
    const res = await api('/api/logs', null, 'DELETE');
    const n = res.deleted || 0;
    toast(n ? `Deleted ${n} log file${n === 1 ? '' : 's'}.` : 'No log files to delete.');
    renderLogSettings(currentLogRetention(), 0);
  } catch (e) {
    toast('Could not delete logs: ' + e.message, true);
  }
}

async function clearJournalNow() {
  if (!confirm('Clear all Cleaning journal entries in ~/.wpurge/journal.json now? Past cleans will no longer be restorable from wPurge.')) return;
  try {
    const res = await api('/api/journal', null, 'DELETE');
    const n = res.deleted || 0;
    toast(n ? `Cleared ${n} journal ${n === 1 ? 'entry' : 'entries'}.` : 'No journal entries to clear.');
    renderJournalSettings(currentJournalRetention(), 0);
    loadJournalCount();
  } catch (e) {
    toast('Could not clear journal: ' + e.message, true);
  }
}

function currentDisabledExtras() {
  return [...document.querySelectorAll('#extraRuleList input[data-extra]')]
    .filter(cb => !cb.checked)
    .map(cb => cb.dataset.extra);
}

function settingsDirty() {
  if (!settingsSaved) return false;
  if (currentDlAge() !== settingsSaved.days) return true;
  if (currentLogRetention() !== settingsSaved.logRetentionDays) return true;
  if (currentJournalRetention() !== settingsSaved.journalRetentionDays) return true;
  return currentDisabledExtras().slice().sort().join(',') !==
    settingsSaved.disabled.slice().sort().join(',');
}

function markSettingsDirty() {
  const dirty = settingsDirty();
  $('#settingsApply').disabled = !dirty;
  $('#settingsDirtyNote').hidden = !dirty;
}

function applySettings() {
  const days = currentDlAge();
  if (!days || days < 1 || days > 3650) {
    toast('Age must be between 1 and 3650 days.', true);
    return;
  }
  api('/api/settings', {
    downloadsMinAgeDays: days,
    logRetentionDays: currentLogRetention(),
    journalRetentionDays: currentJournalRetention(),
    disabledExtras: currentDisabledExtras(),
  })
    .then(() => {
      toast('Settings applied — rescanning…');
      $('#settingsDialog').close();
      loadJournalCount();
      scan();
    })
    .catch(e => toast(e.message, true));
}

async function openSettings() {
  let s;
  try {
    s = await api('/api/settings');
  } catch (e) {
    // a failed load must not open a dialog bound to stale/empty state
    toast('Could not load settings: ' + e.message, true);
    return;
  }
  settingsSaved = {
    days: s.downloadsMinAgeDays || 30,
    logRetentionDays: s.logRetentionDays != null ? s.logRetentionDays : 30,
    journalRetentionDays: s.journalRetentionDays != null ? s.journalRetentionDays : 30,
    disabled: s.disabledExtras || [],
  };
  renderDlAge(settingsSaved.days);
  renderLogSettings(settingsSaved.logRetentionDays, s.logCount || 0);
  renderJournalSettings(settingsSaved.journalRetentionDays, s.journalCount || 0);
  renderExtraRules(s.extraRules || []);
  renderCustomFolders(s.customFolders || []);
  $('#rulesClearBtn').hidden = !(s.extraRules || []).some(r => r.origin === 'user');
  $('#rulesImportNote').textContent = (s.extraRules || []).some(r => r.origin === 'user')
    ? 'Imported rules are in effect. They are not signature-pinned (you author them) — the guardrails still apply, and a rule id matching a built-in replaces it.'
    : 'No imported ruleset. Imported rules are not signature-pinned (you author them) — the guardrails still apply, and a rule id matching a built-in replaces it.';
  markSettingsDirty();
  $('#settingsDialog').showModal();
}

/* ---------- folders to scan (custom folders) ---------- */

function renderCustomFolders(folders) {
  const box = $('#customFolderList');
  box.innerHTML = folders.length
    ? folders.map(p => `
      <div class="rowline extra-rule">
        <span class="grow mono" title="${esc(p)}">${esc(p)}</span>
        ${info && info.home && p.startsWith(info.home) ? `<button class="btn small ghost icon" data-reveal="${esc(p)}" title="Show this folder in your file manager">📂</button>` : ''}
        <button class="btn small ghost icon" data-unfolder="${esc(p)}" title="Stop scanning this folder (deletes nothing)">🗑️</button>
      </div>`).join('')
    : '<p class="muted small">No extra folders — the rules above define what is scanned.</p>';
  box.querySelectorAll('[data-reveal]').forEach(b =>
    b.addEventListener('click', () => revealPath(b.dataset.reveal)));
  box.querySelectorAll('[data-unfolder]').forEach(b =>
    b.addEventListener('click', async () => {
      try {
        const data = await api('/api/folders', { path: b.dataset.unfolder }, 'DELETE');
        toast(data.note || 'Removed from the scan — nothing was deleted from disk.');
        openSettings();
        scan();
      } catch (e) { toast(e.message, true); }
    }));
}

// Native picker: the SERVER opens the OS dialog (Finder / Explorer /
// zenity) and returns the picked path, which goes through the same
// validation as any rule. The request blocks while the dialog is open,
// so the button shows that state.
async function pickCustomFolder() {
  const btn = $('#customFolderPick');
  btn.disabled = true;
  const old = btn.textContent;
  btn.textContent = '…pick in the dialog';
  try {
    const data = await api('/api/folders/pick', {});
    if (data.cancelled) { toast('No folder chosen.'); return; }
    toast(data.note || 'Folder added — rescanning…');
    openSettings();
    scan();
  } catch (e) { toast(e.message, true); }
  finally { btn.disabled = false; btn.textContent = old; }
}

// Import/clear are discrete file operations and take effect immediately
// (with their own rescan); the age and checkbox edits wait for Apply.
function discardSettingsIfDirty() {
  if (settingsSaved && settingsDirty() &&
    !confirm('Discard unsaved settings changes?\n\nThe age choice and extra-rule toggles you changed were not applied yet.')) {
    return false;
  }
  return true;
}

function downloadRulesExport() {
  fetch(appResource('/api/rules/export'))
    .then(r => { if (!r.ok) throw new Error('HTTP ' + r.status); return r.blob(); })
    .then(blob => {
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = 'wpurge-rules-export.json';
      a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 2000);
      toast('Rules exported — import them into any wPurge under ⚙️ Settings.');
    })
    .catch(e => toast('Export failed: ' + e.message, true));
}

async function importRulesFile(file) {
  let text;
  try { text = await file.text(); }
  catch (e) { toast('Could not read the file: ' + e.message, true); return; }
  let parsed;
  try { parsed = JSON.parse(text); }
  catch (e) { toast('Not valid JSON: ' + e.message, true); return; }
  try {
    const data = await api('/api/rules/user', parsed, 'PUT');
    toast(`Imported ${data.count} rule(s) — takes effect on the next scan.`);
    openSettings();
    scan();
  } catch (e) { toast('Import failed: ' + e.message, true); }
}

async function clearImportedRules() {
  if (!confirm('Remove the imported ruleset?\n\nAny rule that replaced a built-in falls back to that built-in; rules you added disappear from scans. This cannot be undone.')) return;
  try {
    await api('/api/rules/user', null, 'DELETE');
    toast('Imported rules cleared — the built-in per-OS set is in effect.');
    openSettings();
    scan();
  } catch (e) { toast(e.message, true); }
}

/* ---------- Excel-style column resize (traces + exclusions) ---------- */

// The .tbl-wrap tables keep the design system's fixed layout + ellipsis:
// long paths truncate and the full text stays in the cell's title tooltip.
// These edge handles add the Excel behavior — drag a header's right edge
// to widen that one column (the others keep their frozen widths and the
// table grows past the panel, where .tbl-wrap's horizontal scrollbar takes
// over) or narrow it; double-click resets the table to its default widths.
// The first column is skipped everywhere: it is the fixed-width checkbox
// gutter and holds nothing to reveal.
for (const id of ['#tbl-traces', '#tbl-exclusions']) {
  const table = $(id);
  const cells = [...table.tHead.rows[0].cells];
  const defWidths = cells.map((t) => t.style.width); // design defaults (some are inline styles)
  const ths = cells.slice(1);
  ths.forEach((th) => {
    const handle = document.createElement('span');
    handle.className = 'col-resizer';
    handle.title = 'drag to resize this column · double-click to reset';
    handle.addEventListener('pointerdown', (e) => {
      e.preventDefault();
      // freeze every column at its current width so only the dragged one moves
      cells.forEach((t) => { t.style.width = t.offsetWidth + 'px'; });
      const startX = e.clientX;
      const startW = th.offsetWidth;
      const onMove = (ev) => {
        th.style.width = Math.max(48, startW + ev.clientX - startX) + 'px';
      };
      const onUp = () => {
        document.removeEventListener('pointermove', onMove);
        document.removeEventListener('pointerup', onUp);
        document.body.classList.remove('col-resizing');
      };
      document.addEventListener('pointermove', onMove);
      document.addEventListener('pointerup', onUp);
      document.body.classList.add('col-resizing');
    });
    handle.addEventListener('dblclick', () => {
      cells.forEach((t, i) => { t.style.width = defWidths[i]; });
    });
    th.appendChild(handle);
  });
}

/* ---------- boot ---------- */

$('#scanBtn').addEventListener('click', scan);
$('#cleanBtn').addEventListener('click', openConfirm);
$('#deselectAll').addEventListener('click', deselectAll);
$('#emptyBinBtn').addEventListener('click', openEmptyBin);
$('#ebCancel').addEventListener('click', () => $('#emptyBinDialog').close());
$('#ebGo').addEventListener('click', () => { $('#emptyBinDialog').close(); doEmptyBin(); });
$('#cancelClean').addEventListener('click', () => $('#confirmDialog').close());
$('#confirmDialog').addEventListener('cancel', e => e.target.close());
$('#udCancel').addEventListener('click', () => $('#uninstallDialog').close());
// the startup-delete flow rewords the shared dialog: put the stock wording
// back on close, so the uninstall and trace flows find it as they left it
const udDefaults = { go: $('#udGo').textContent, text: $('#udText').textContent };
$('#uninstallDialog').addEventListener('close', () => {
  $('#udGo').textContent = udDefaults.go;
  $('#udText').textContent = udDefaults.text;
});
$('#logClose').addEventListener('click', () => $('#logDialog').close());
$('#appSearch').addEventListener('input', renderApps);
$('#appsReload').addEventListener('click', () => { appsCache = null; leftoversCache.clear(); appSelected.clear(); loadApps(true); });
$('#appsAll').addEventListener('change', () => {
  const on = $('#appsAll').checked;
  document.querySelectorAll('#appsList .app-check').forEach(cb => {
    cb.checked = on;
    if (on) appSelected.add(cb.dataset.app); else appSelected.delete(cb.dataset.app);
    cb.closest('.app-card').classList.toggle('selected', on);
  });
  updateAppsBar();
  syncAppDetailFromSelection();
});
$('#appsDeselect').addEventListener('click', () => {
  appSelected.clear();
  document.querySelectorAll('#appsList .app-check').forEach(cb => { cb.checked = false; cb.closest('.app-card').classList.remove('selected'); });
  $('#appsAll').checked = false;
  updateAppsBar();
  syncAppDetailFromSelection();
});
$('#appsUninstall').addEventListener('click', uninstallBatchFlow);
$('#trustBtn').addEventListener('click', () => $('#trustDialog').showModal());
$('#trustClose').addEventListener('click', () => $('#trustDialog').close());

// rule detail dialog
$('#ruleDlgClose').addEventListener('click', () => $('#ruleDialog').close());
$('#ruleDialog').addEventListener('cancel', e => e.target.close());

// settings dialog
$('#settingsBtn').addEventListener('click', openSettings);
$('#settingsApply').addEventListener('click', applySettings);
$('#settingsClose').addEventListener('click', () => {
  if (!discardSettingsIfDirty()) return;
  $('#settingsDialog').close();
});
$('#settingsDialog').addEventListener('cancel', (e) => {
  if (!discardSettingsIfDirty()) e.preventDefault();
});
$('#dlAge').addEventListener('change', () => {
  $('#dlAgeCustom').hidden = $('#dlAge').value !== 'custom';
  if (!$('#dlAgeCustom').hidden) $('#dlAgeCustom').focus();
  markSettingsDirty();
});
$('#dlAgeCustom').addEventListener('input', markSettingsDirty);
$('#logRetention').addEventListener('change', markSettingsDirty);
$('#logsClearBtn').addEventListener('click', clearLogsNow);
$('#journalRetention').addEventListener('change', markSettingsDirty);
$('#journalClearBtn').addEventListener('click', clearJournalNow);
$('#rulesExportBtn').addEventListener('click', downloadRulesExport);
$('#rulesImportBtn').addEventListener('click', () => $('#rulesImportFile').click());
$('#rulesImportFile').addEventListener('change', (e) => {
  const f = e.target.files && e.target.files[0];
  e.target.value = '';
  if (f) importRulesFile(f);
});
$('#rulesClearBtn').addEventListener('click', clearImportedRules);

// folders to scan
$('#customFolderPick').addEventListener('click', pickCustomFolder);

// expand / collapse all verdict groups (one button, label flips with state)
function syncVGroupToggle() {
  const btn = $('#vgToggleAll');
  if (!btn || btn.hidden) return;
  btn.textContent = [...document.querySelectorAll('details[data-vgroup]')]
    .some(d => !d.open) ? '▾ Expand all' : '▴ Collapse all';
}
$('#vgToggleAll').addEventListener('click', () => {
  setAllVGroups([...document.querySelectorAll('details[data-vgroup]')].some(d => !d.open));
  syncVGroupToggle();
});

// buildup filter
$('#buildupFilter').addEventListener('input', applyBuildupFilter);

// keyboard: ⌘R / Ctrl+R scans, / focuses the filter (unless typing)
document.addEventListener('keydown', (e) => {
  const typing = /^(input|textarea|select)$/i.test(e.target.tagName);
  if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'r') {
    e.preventDefault();
    if (!$('#scanBtn').disabled) scan();
  } else if (e.key === '/' && !typing && tab === 'buildup' && !$('#buildupFilter').hidden) {
    e.preventDefault();
    $('#buildupFilter').focus();
  }
});

init();
