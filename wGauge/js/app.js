/* wGauge — canvas sunburst / treemap / bars disk explorer. Vanilla JS,
   no deps. Click a segment → focus that folder; right-click → select for
   trash; click the middle → go up. */

const $ = (s) => document.querySelector(s);

/* Re-rendering a view replaces the button the user just clicked, so the
   browser loses its scroll anchor and jumps to the top — remember the
   scroll offset around the redraw and put it back. */
function keepScroll(render) {
  const y = window.scrollY;
  render();
  if (Math.abs(window.scrollY - y) > 1) window.scrollTo(0, y);
}
const api = async (path, body) => {
  const opt = body ? { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) } : {};
  const r = await fetch(path, opt);
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.error || ('HTTP ' + r.status));
  return data;
};

let tree = null;          // root Node of the last finished scan
let focus = null;         // node currently in the middle
let _huedFocus = null;    // last focus node whose branch hues were assigned
let hover = null;         // node under the cursor
let allBiggest = [];      // full top-K biggest files from last scan
let verifiedHashes = null; // Map path -> sha256 hex for duplicate verification
let pollTimer = null;
let view = 'sun';         // sun | treemap | bars
let colorMode = 'branch'; // branch | age
let branchPalette = 'default'; // default | cb | hc
let sideTab = 'big';      // big | types | dupes
let bigScope = 'all';     // all | focus
let pendingRoots = [];    // multi-scan list shown as chips
let lastRoots = [];       // last scanned roots (rescan after trash)
let restoreFocusPath = null;
const selected = new Map(); // path -> { name, size }
let pendingTrash = [];
const PICK = '__pick__';
const CUSTOM = '__custom__';
const rootSel = $('#rootSel');

function fmtBytes(n) {
  if (n == null) return '—';
  const u = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
  let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return (i === 0 ? n : n.toFixed(1)) + ' ' + u[i];
}
function fmtNum(n) { return (n || 0).toLocaleString('en-US'); }
function esc(s) { return String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])); }
function toast(msg) {
  const t = $('#toast'); t.textContent = msg; t.hidden = false;
  clearTimeout(t._h); t._h = setTimeout(() => { t.hidden = true; }, 3800);
}

function fmtAge(mtime) {
  if (!mtime) return '';
  const diff = Math.max(0, Math.floor(Date.now() / 1000) - mtime);
  if (diff < 86400) return 'today';
  const days = Math.floor(diff / 86400);
  if (days < 30) return days + 'd ago';
  const months = Math.floor(days / 30);
  if (months < 12) return months + 'mo ago';
  return Math.floor(days / 365) + 'y ago';
}

function splitPath(p) {
  const idx = Math.max(p.lastIndexOf('/'), p.lastIndexOf('\\'));
  if (idx < 0) return { name: p, dir: '' };
  return { name: p.slice(idx + 1) || p, dir: p.slice(0, idx) || '/' };
}

/* ---------- theme: dark → light → auto cycle ---------- */

const themeMq = window.matchMedia ? matchMedia('(prefers-color-scheme: light)') : null;

function themeMode() {
  let m = null;
  try { m = localStorage.getItem('spacelens.theme'); } catch { }
  return m === 'dark' || m === 'light' || m === 'auto' ? m : 'dark';
}

function applyTheme(mode) {
  const resolved = mode === 'auto'
    ? (themeMq && themeMq.matches ? 'light' : 'dark') : mode;
  document.body.classList.toggle('light', resolved === 'light');
  $('#themeBtn').textContent = mode === 'dark' ? '🌙' : mode === 'light' ? '☀️' : '🌗';
  $('#themeBtn').title = mode === 'dark' ? 'Dark theme — click for light'
    : mode === 'light' ? 'Light theme — click to follow this device\'s appearance'
    : 'Follows this device\'s appearance — click for dark';
  try { localStorage.setItem('spacelens.theme', mode); } catch { }
}
$('#themeBtn').addEventListener('click', () => applyTheme(
  themeMode() === 'dark' ? 'light' : themeMode() === 'light' ? 'auto' : 'dark'));
if (themeMq) themeMq.addEventListener
  ? themeMq.addEventListener('change', () => { if (themeMode() === 'auto') applyTheme('auto'); })
  : themeMq.addListener(() => { if (themeMode() === 'auto') applyTheme('auto'); });
try { applyTheme(themeMode()); } catch { }

/* ---------- color ---------- */

const DEFAULT_AGE_CFG = {
  days: [7, 30, 180],
  colors: ['#e4572e', '#e09f3e', '#38a3a5', '#3e6b9c']
};
let ageCfg = { days: [...DEFAULT_AGE_CFG.days], colors: [...DEFAULT_AGE_CFG.colors] };
let excludedFolders = [];

function hexToHsl(hex) {
  let m = /^#?([0-9a-f]{6})$/i.exec((hex || '').trim());
  if (!m) return { h: 215, s: 46, l: 46 };
  const n = parseInt(m[1], 16);
  const r = ((n >> 16) & 255) / 255, g = ((n >> 8) & 255) / 255, b = (n & 255) / 255;
  const max = Math.max(r, g, b), min = Math.min(r, g, b), d = max - min;
  let h = 0, s = 0, l = (max + min) / 2;
  if (d > 0) {
    s = l > 0.5 ? d / (2 - max - min) : d / (max + min);
    if (max === r) h = ((g - b) / d + (g < b ? 6 : 0)) / 6;
    else if (max === g) h = ((b - r) / d + 2) / 6;
    else h = ((r - g) / d + 4) / 6;
  }
  return { h: Math.round(h * 360), s: Math.round(s * 100), l: Math.round(l * 100) };
}

function hueOf(node) {
  let h = 0;
  for (const ch of (node.name || '')) h = (h * 31 + ch.charCodeAt(0)) >>> 0;
  return h % 360;
}

function ageHsl(mtime, depth) {
  if (!mtime) return { h: 215, s: 18, l: 42 };
  const days = Math.max(0, (Date.now() / 1000 - mtime) / 86400);
  const [d0, d1, d2] = ageCfg.days;
  let idx = 3;
  if (days < d0) idx = 0;
  else if (days < d1) idx = 1;
  else if (days < d2) idx = 2;
  const base = hexToHsl(ageCfg.colors[idx]);
  const l = Math.max(24, Math.min(64, base.l - depth * 3));
  return { h: base.h, s: base.s, l };
}

const CB_HUES = [202, 38, 160, 52, 210, 18, 326, 260];

function colorParts(node, depth) {
  if (colorMode === 'age') return ageHsl(node.mtime, depth);
  const h = node._hue != null ? node._hue : hueOf(node);
  if (branchPalette === 'hc') {
    const l = Math.max(24, Math.min(60, 54 - depth * 5));
    return { h, s: 88, l };
  }
  const l = Math.max(26, Math.min(62, 58 - depth * 5));
  const s = (branchPalette === 'cb' ? 72 : 62) - depth * 3;
  return { h, s, l };
}

function colorFor(node, depth) {
  const { h, s, l } = colorParts(node, depth);
  return `hsl(${h} ${s}% ${l}%)`;
}

function assignHues(node, hue, depth, parentSize) {
  if (depth === 0) { node._hue = hueOf(node); }
  else node._hue = hue;
  const kids = node.children || [];
  const fanDominant = depth >= 1 && depth <= 3 && parentSize > 0 && (node.size / parentSize) > 0.65 && kids.length > 1;
  kids.forEach((c, i) => {
    if (depth === 0 || fanDominant) {
      const idx = i + (fanDominant ? 1 : 0);
      const nextHue = branchPalette === 'cb'
        ? CB_HUES[idx % CB_HUES.length]
        : (node._hue + idx * 137) % 360;
      assignHues(c, nextHue, depth + 1, node.size);
    } else {
      assignHues(c, hue, depth + 1, node.size);
    }
  });
}

function renderAgeLegend() {
  const el = $('#ageLegend');
  if (colorMode !== 'age') { el.hidden = true; return; }
  el.hidden = false;
  const [d0, d1, d2] = ageCfg.days;
  const labels = [`< ${d0}d`, `< ${d1}d`, `< ${d2}d`, `≥ ${d2}d`];
  el.innerHTML = labels.map((lbl, i) =>
    `<span class="age-leg-item"><span class="age-swatch" style="background:${ageCfg.colors[i]}"></span>${lbl}</span>`
  ).join('');
}

$('#colorModeBtn').addEventListener('click', () => {
  colorMode = colorMode === 'branch' ? 'age' : 'branch';
  $('#colorModeBtn').textContent = colorMode === 'branch' ? '🎨 Branch' : '🕒 Age';
  renderAgeLegend();
  draw();
});

/* ---------- sunburst ---------- */

const canvas = $('#sun');
const ctx = canvas.getContext('2d');
const MAXRINGS = 8;

function goUp() {
  if (!focus || !focus._parent) return false;
  focus = focus._parent;
  hover = null;
  keepScroll(() => { draw(); renderSel(); renderSideActive(); });
  return true;
}

function draw() {
  const upBtn = $('#upBtn');
  if (upBtn) {
    const canUp = !!(focus && focus._parent);
    upBtn.hidden = !canUp;
    if (canUp) upBtn.title = `Go up to ${focus._parent.name || focus._parent.path || '/'} (Backspace)`;
  }
  if (focus && focus !== _huedFocus) {
    _huedFocus = focus;
    assignHues(focus, 0, 0);
  }
  if (view === 'bars') { renderBarsView(); return; }
  $('#bars').hidden = true;
  canvas.hidden = false;
  if (view === 'treemap') { $('#center').hidden = true; drawTreemap(); }
  else drawSun();
  if (focus) renderCrumbs(crumbsOf(focus));
}

function drawEmptyState(x, y) {
  const cs = getComputedStyle(document.documentElement);
  ctx.textAlign = 'center'; ctx.textBaseline = 'middle';
  ctx.fillStyle = cs.getPropertyValue('--text').trim();
  ctx.font = '600 16px system-ui';
  ctx.fillText(tree ? 'scan finished' : '① Pick a location   ② Press Scan', x, y - 12);
  ctx.fillStyle = cs.getPropertyValue('--muted').trim();
  ctx.font = '12.5px system-ui';
  ctx.fillText('dropdown ends with 📁 Choose folder or volume… for anything custom', x, y + 14);
}

function prepCanvas() {
  const dpr = window.devicePixelRatio || 1;
  const size = canvas.clientWidth || 900;
  canvas.width = size * dpr; canvas.height = size * dpr;
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, size, size);
  return size;
}

function clipText(s, maxW) {
  if (maxW <= 10) return '';
  if (ctx.measureText(s).width <= maxW) return s;
  while (s.length > 1 && ctx.measureText(s + '…').width > maxW) s = s.slice(0, -1);
  return s.length > 1 ? s + '…' : '';
}

function drawSun() {
  const size = prepCanvas();
  const cx = size / 2, cy = size / 2;
  const rMax = size / 2 - 6;
  const rMin = rMax * 0.22;
  const ringW = (rMax - rMin) / MAXRINGS;
  const bg = getComputedStyle(document.documentElement).getPropertyValue('--bg').trim();

  if (!focus) {
    drawEmptyState(cx, cy);
    return;
  }
  const total = focus.size || 1;
  const base = -Math.PI / 2;

  const setOff = (node, off) => {
    node._off = off;
    let acc = 0;
    for (const c of (node.children || [])) { setOff(c, off + acc); acc += c.size; }
  };
  setOff(focus, 0);

  const drawRing = (node, depth, a0, a1) => {
    const span = a1 - a0;
    if (span <= 0) return;
    const r0 = rMin + depth * ringW;
    if (depth > 0) {
      const parts = colorParts(node, depth);
      ctx.beginPath();
      ctx.arc(cx, cy, r0 + ringW - 1.5, a0, a1);
      ctx.arc(cx, cy, r0, a1, a0, true);
      ctx.closePath();
      ctx.fillStyle = node === hover ? `hsl(${parts.h} 82% 68%)` : `hsl(${parts.h} ${parts.s}% ${parts.l}%)`;
      ctx.fill();
      ctx.strokeStyle = bg;
      ctx.lineWidth = 1;
      ctx.stroke();

      // inline curved label clipped to the segment wedge
      const midR = r0 + (ringW - 1.5) * 0.5;
      const arcLen = span * midR;
      if (depth <= 4 && arcLen > 44 && ringW > 18) {
        const midA = (a0 + a1) / 2;
        ctx.save();
        ctx.clip(); // clip to the segment path defined above
        ctx.font = '600 10.5px system-ui';
        ctx.textAlign = 'center';
        ctx.textBaseline = 'middle';
        ctx.fillStyle = (node === hover || parts.l > 54) ? '#0f172a' : '#ffffff';
        const lbl = clipText(node.name, arcLen - 12);
        if (lbl) {
          const widths = [...lbl].map(ch => ctx.measureText(ch).width);
          const totalW = widths.reduce((a, b) => a + b, 0);
          const totalAng = totalW / midR;
          const flip = midA > 0 && midA < Math.PI;
          let curA = flip ? midA + totalAng / 2 : midA - totalAng / 2;
          for (let i = 0; i < lbl.length; i++) {
            const cw = widths[i];
            const step = cw / midR;
            const ca = flip ? curA - step / 2 : curA + step / 2;
            ctx.save();
            ctx.translate(cx + Math.cos(ca) * midR, cy + Math.sin(ca) * midR);
            ctx.rotate(ca + (flip ? -Math.PI / 2 : Math.PI / 2));
            ctx.fillText(lbl[i], 0, 0);
            ctx.restore();
            curA += flip ? -step : step;
          }
        }
        ctx.restore();
      }
    } else {
      const parts = colorParts(node, 0);
      ctx.beginPath();
      ctx.arc(cx, cy, r0 + ringW - 1.5, 0, 2 * Math.PI);
      ctx.fillStyle = `hsl(${parts.h} ${parts.s}% 42%)`;
      ctx.fill();
    }
    if (span < 0.0004 || depth >= MAXRINGS - 1) return;
    for (const c of (node.children || [])) {
      const ca0 = base + (c._off - node._off) / total * 2 * Math.PI;
      const ca1 = ca0 + c.size / total * 2 * Math.PI;
      drawRing(c, depth + 1, ca0, ca1);
    }
  };
  drawRing(focus, 0, base, base + 2 * Math.PI);

  const center = $('#center');
  center.hidden = false;
  const centerL = colorParts(focus, 0).l;
  center.style.color = centerL > 54 ? '#0f172a' : '#ffffff';
  $('#centerName').textContent = focus.name || focus.path || '/';
  $('#centerSize').textContent = fmtBytes(focus.size);
  $('#centerHint').textContent = focus._parent ? 'click middle: up one level' : 'top of scan';
}

function crumbsOf(node) {
  const path = [];
  let p = node;
  while (p) { path.unshift(p); p = p._parent; }
  return path;
}

function nodeAt(mx, my) {
  if (!focus) return null;
  const rect = canvas.getBoundingClientRect();
  const size = rect.width;
  const cx = size / 2, cy = size / 2;
  const dx = mx - cx, dy = my - cy;
  const dist = Math.hypot(dx, dy);
  const rMax = size / 2 - 6, rMin = rMax * 0.22;
  const ringW = (rMax - rMin) / MAXRINGS;
  if (dist <= rMin + ringW) return focus;
  if (dist > rMax) return null;
  const depth = Math.min(MAXRINGS - 1, Math.floor((dist - rMin) / ringW));
  let ang = Math.atan2(dy, dx) + Math.PI / 2;
  if (ang < 0) ang += 2 * Math.PI;
  const total = focus.size || 1;
  const find = (node, d, base) => {
    for (const c of (node.children || [])) {
      const a0 = base + (c._off - node._off) / total * 2 * Math.PI;
      const a1 = a0 + c.size / total * 2 * Math.PI;
      if (ang >= a0 && ang < a1) {
        if (d + 1 === depth) return c;
        return find(c, d + 1, a0);
      }
    }
    return null;
  };
  return find(focus, 0, 0);
}

/* ---------- treemap ---------- */

const TM_DEPTH = 4;
let tmCells = [];

function tmAt(mx, my) {
  for (let i = tmCells.length - 1; i >= 0; i--) {
    const c = tmCells[i];
    if (mx >= c.x && mx < c.x + c.w && my >= c.y && my < c.y + c.h) return c.node;
  }
  return null;
}

function worstRatio(row, side) {
  const s = row.reduce((a, c) => a + c.area, 0);
  const thick = s / side;
  let worst = 0;
  for (const c of row) {
    const len = c.area / thick;
    worst = Math.max(worst, Math.max(len / thick, thick / len));
  }
  return worst;
}

function squarifyLayout(items, x, y, w, h) {
  const out = [];
  let i = 0;
  while (i < items.length) {
    if (w <= 0 || h <= 0) break;
    const across = w <= h;
    const span = across ? w : h;
    let row = [items[i]];
    let sum = items[i].area;
    let worst = worstRatio(row, span);
    i++;
    while (i < items.length) {
      const nrow = row.concat(items[i]);
      const nworst = worstRatio(nrow, span);
      if (nworst > worst) break;
      row = nrow; sum += items[i].area; worst = nworst; i++;
    }
    const thick = sum / span;
    if (thick <= 0 || !isFinite(thick)) break;
    let off = 0;
    for (const it of row) {
      const len = it.area / thick;
      if (across) out.push({ x: x + off, y, w: len, h: thick, node: it.node });
      else out.push({ x, y: y + off, w: thick, h: len, node: it.node });
      off += len;
    }
    if (across) { y += thick; h -= thick; } else { x += thick; w -= thick; }
  }
  return out;
}

function layoutTreemap(node, x, y, w, h, depth) {
  const kids = (node.children || []).filter(c => c.size > 0);
  if (!kids.length || depth >= TM_DEPTH || w < 8 || h < 8) {
    tmCells.push({ x, y, w, h, node, depth });
    return;
  }
  kids.sort((a, b) => b.size - a.size);
  const total = kids.reduce((s, c) => s + c.size, 0) || 1;
  const items = kids.map(c => ({ node: c, area: c.size / total * w * h }));
  for (const r of squarifyLayout(items, x, y, w, h)) {
    r.depth = depth;
    tmCells.push(r);
    if (r.node.isDir && !r.node.residual && depth + 1 < TM_DEPTH && r.w > 8 && r.h > 8 &&
        (r.node.children || []).some(c => c.size > 0)) {
      layoutTreemap(r.node, r.x + 1, r.y + 1, r.w - 2, r.h - 2, depth + 1);
    }
  }
}

function drawTreemap() {
  const size = prepCanvas();
  if (!focus) {
    drawEmptyState(size / 2, size / 2);
    return;
  }
  tmCells = [];
  layoutTreemap(focus, 0, 0, size, size, 0);
  ctx.textAlign = 'left'; ctx.textBaseline = 'alphabetic';
  for (const c of tmCells) {
    const cw = Math.max(0.5, c.w - 1), ch = Math.max(0.5, c.h - 1);
    const parts = colorParts(c.node, c.depth + 1);
    const isHover = c.node === hover;
    ctx.fillStyle = isHover ? `hsl(${parts.h} 82% 68%)` : `hsl(${parts.h} ${parts.s}% ${parts.l}%)`;
    if (c.node.residual) ctx.globalAlpha = 0.55;
    ctx.fillRect(c.x, c.y, cw, ch);
    ctx.globalAlpha = 1;
    if (isHover) {
      ctx.strokeStyle = getComputedStyle(document.documentElement).getPropertyValue('--accent').trim();
      ctx.lineWidth = 2;
      ctx.strokeRect(c.x + 1, c.y + 1, cw - 2, ch - 2);
    }
    if (c.w > 42 && c.h > 16) {
      const darkText = isHover || parts.l > 54;
      ctx.fillStyle = darkText ? '#0f172a' : '#ffffff';
      if (!darkText) {
        ctx.shadowColor = 'rgba(0,0,0,.55)'; ctx.shadowBlur = 2; ctx.shadowOffsetY = 1;
      }
      ctx.font = '600 11px system-ui';
      ctx.fillText(clipText(c.node.name, c.w - 8), c.x + 4, c.y + 13);
      if (c.h > 30) {
        ctx.font = '10px ui-monospace, monospace';
        ctx.fillText(fmtBytes(c.node.size), c.x + 4, c.y + 27);
      }
      ctx.shadowColor = 'transparent'; ctx.shadowBlur = 0; ctx.shadowOffsetY = 0;
    }
  }
}

/* ---------- bars view ---------- */

let barsKids = [];

function renderBarsView() {
  canvas.hidden = true;
  $('#center').hidden = true;
  const host = $('#bars');
  host.hidden = false;
  if (focus) renderCrumbs(crumbsOf(focus));
  if (!focus) { host.innerHTML = '<p class="muted">Scan a folder first.</p>'; return; }
  barsKids = [...(focus.children || [])].sort((a, b) => b.size - a.size);
  const max = barsKids.length ? barsKids[0].size : 0;
  const selectable = barsKids.filter(c => !!c.path);
  const allChecked = selectable.length > 0 && selectable.every(c => selected.has(c.path));
  host.innerHTML =
    `<div class="bars-head">` +
    `<label class="pick-row" style="padding:0"><input type="checkbox" id="barsAll" ${allChecked ? 'checked' : ''} ${selectable.length ? '' : 'disabled'}> <b>${esc(focus.name || focus.path || '/')}</b></label>` +
    `<span class="muted">${fmtBytes(focus.size)} · ${fmtNum(barsKids.length)} item(s)</span></div>` +
    (barsKids.length ? barsKids.map((c, i) => `
    <div class="bar-row" data-i="${i}">
      <input type="checkbox" class="pick" data-path="${esc(c.path || '')}" data-name="${esc(c.name)}" data-size="${c.size || 0}"
             aria-label="Select ${esc(c.name)}"
             ${c.path && selected.has(c.path) ? 'checked' : ''} ${c.path ? '' : 'disabled title="aggregate of smaller items"'}>
      <button class="b-name" type="button" title="${esc(c.path || c.name)}">${esc(c.name)}</button>
      <span class="b-track"><span class="b-fill${c.residual ? ' res' : ''}" style="width:${max ? (c.size / max * 100).toFixed(2) : 0}%;${c.residual ? '' : 'background:' + colorFor(c, 1)}"></span></span>
      <span class="b-size">${fmtBytes(c.size)}</span>
    </div>`).join('') : '<p class="muted">No items inside — this is a single file.</p>');
  const allCb = $('#barsAll');
  if (allCb) allCb.addEventListener('change', () => {
    for (const c of selectable) toggleSelect(c.path, c.name, allCb.checked, c.size);
  });
  wireBars(host);
  bindPicks(host);
}

function wireBars(host) {
  host.querySelectorAll('.bar-row .b-name').forEach(button => {
    button.addEventListener('click', () => {
      const row = button.closest('.bar-row');
      const c = barsKids[+row.dataset.i];
      if (!c) return;
      if (c.isDir || c.residual) { focus = c; hover = null; keepScroll(() => { draw(); renderSel(); renderSideActive(); }); }
      else if (c.path) revealPath(c.path);
    });
  });
}

/* ---------- canvas interactions ---------- */

canvas.addEventListener('mousemove', (e) => {
  const rect = canvas.getBoundingClientRect();
  const mx = e.clientX - rect.left, my = e.clientY - rect.top;
  const n = view === 'treemap' ? tmAt(mx, my) : nodeAt(mx, my);
  hover = n;
  const tip = $('#tip');
  if (n && n !== focus) {
    tip.hidden = false;
    const age = n.mtime ? ` · ${fmtAge(n.mtime)}` : '';
    tip.innerHTML = `<b>${esc(n.name)}</b><br>${fmtBytes(n.size)} · ${fmtNum(n.files)} file(s)${age}`;
    const x = Math.min(e.clientX + 14, window.innerWidth - tip.offsetWidth - 10);
    const y = Math.min(e.clientY + 14, window.innerHeight - tip.offsetHeight - 10);
    tip.style.left = Math.max(8, x) + 'px';
    tip.style.top = Math.max(8, y) + 'px';
    canvas.style.cursor = 'pointer';
  } else {
    tip.hidden = true;
    canvas.style.cursor = 'default';
  }
  draw();
});
canvas.addEventListener('mouseleave', () => { hover = null; $('#tip').hidden = true; draw(); });

function closeCtxMenu() {
  $('#ctxMenu').hidden = true;
}
document.addEventListener('click', (e) => {
  if (!$('#ctxMenu').contains(e.target)) closeCtxMenu();
});

canvas.addEventListener('contextmenu', (e) => {
  const rect = canvas.getBoundingClientRect();
  const mx = e.clientX - rect.left, my = e.clientY - rect.top;
  const n = view === 'treemap' ? tmAt(mx, my) : nodeAt(mx, my);
  if (!n || n === focus) return;
  e.preventDefault();
  const menu = $('#ctxMenu');
  const isSel = n.path && selected.has(n.path);
  const items = [];
  if (n.isDir || n.residual) items.push({ label: '🔍 Zoom in', act: () => { focus = n; hover = null; draw(); renderSel(); renderSideActive(); } });
  if (n.path) items.push({ label: isSel ? '☑ Deselect' : '☐ Select for Trash', act: () => toggleSelect(n.path, n.name, !isSel, n.size) });
  if (n.path) items.push({ label: '📂 Reveal in file manager', act: () => revealPath(n.path) });
  if (n.isDir && n.path) items.push({ label: '🚫 Exclude this folder', act: () => {
    if (!excludedFolders.includes(n.path)) {
      excludedFolders.push(n.path);
      saveExcludes();
      renderExcludedFolders();
    }
    toast(`Excluded ${n.name} from future scans`);
  }});
  if (n.path) items.push({ label: '🗑 Move to Trash…', danger: true, act: () => openTrashConfirmation([n.path]) });
  if (!items.length) return;
  menu.innerHTML = items.map((it, i) =>
    `<button class="ctx-item${it.danger ? ' danger' : ''}" data-ci="${i}" type="button" role="menuitem">${it.label}</button>`
  ).join('');
  menu.hidden = false;
  const x = Math.min(e.clientX, window.innerWidth - menu.offsetWidth - 8);
  const y = Math.min(e.clientY, window.innerHeight - menu.offsetHeight - 8);
  menu.style.left = Math.max(8, x) + 'px';
  menu.style.top = Math.max(8, y) + 'px';
  menu.querySelectorAll('.ctx-item').forEach(btn => {
    btn.addEventListener('click', () => { closeCtxMenu(); items[+btn.dataset.ci].act(); });
  });
});

canvas.addEventListener('click', (e) => {
  const rect = canvas.getBoundingClientRect();
  const mx = e.clientX - rect.left, my = e.clientY - rect.top;
  if (view === 'treemap') {
    const n = tmAt(mx, my);
    if (!n) return;
    hover = null;
    if (n.isDir || n.residual) { focus = n; draw(); renderSel(); renderSideActive(); }
    else if (n.path) revealPath(n.path);
    return;
  }
  const size = rect.width;
  const dx = mx - size / 2, dy = my - size / 2;
  const rMax = size / 2 - 6, rMin = rMax * 0.22;
  const ringW = (rMax - rMin) / MAXRINGS;
  if (Math.hypot(dx, dy) < rMin + ringW - 1.5) {
    goUp();
    return;
  }
  if (hover && hover !== focus) { focus = hover; hover = null; draw(); renderSel(); renderSideActive(); }
});

document.querySelectorAll('#views button').forEach(b =>
  b.addEventListener('click', () => setView(b.dataset.view)));
$('#upBtn').addEventListener('click', () => goUp());
$('#views').addEventListener('keydown', (e) => {
  const tabs = [...$('#views').querySelectorAll('[role="tab"]')];
  const current = tabs.indexOf(document.activeElement);
  let next = current;
  if (e.key === 'ArrowRight') next = (current + 1) % tabs.length;
  else if (e.key === 'ArrowLeft') next = (current - 1 + tabs.length) % tabs.length;
  else if (e.key === 'Home') next = 0;
  else if (e.key === 'End') next = tabs.length - 1;
  else return;
  e.preventDefault();
  tabs[next].focus();
  setView(tabs[next].dataset.view);
});
function setView(v) {
  view = v;
  document.querySelectorAll('#views button').forEach(b => {
    const active = b.dataset.view === v;
    b.classList.toggle('active', active);
    b.setAttribute('aria-selected', String(active));
    b.tabIndex = active ? 0 : -1;
  });
  const activeTab = document.querySelector(`#views [data-view="${CSS.escape(v)}"]`);
  if (activeTab) $('#chartPanel').setAttribute('aria-labelledby', activeTab.id);
  hover = null; $('#tip').hidden = true;
  draw();
}

/* ---------- keyboard shortcuts ---------- */

document.addEventListener('keydown', (e) => {
  const tag = (document.activeElement && document.activeElement.tagName) || '';
  if (tag === 'INPUT' || tag === 'SELECT' || tag === 'TEXTAREA') {
    if (e.key === 'Escape') document.activeElement.blur();
    return;
  }
  if (e.key === '/' && !e.metaKey && !e.ctrlKey) {
    e.preventDefault();
    $('#searchInput').focus();
  } else if (e.key === '1') { setView('sun'); }
  else if (e.key === '2') { setView('treemap'); }
  else if (e.key === '3') { setView('bars'); }
  else if ((e.key === 'Backspace' || e.key === 'Escape')) {
    if (!$('#ctxMenu').hidden) { closeCtxMenu(); return; }
    if (goUp()) e.preventDefault();
  }
});

/* ---------- side pane & details ---------- */

function renderCrumbs(path) {
  $('#crumbs').innerHTML = path.map((n, i) =>
    `<button data-i="${i}">${esc(n.name)}</button>`).join(' <span class="muted">›</span> ');
  document.querySelectorAll('#crumbs button').forEach(b =>
    b.addEventListener('click', () => {
      focus = path[+b.dataset.i];
      draw(); renderSel(); renderSideActive();
    }));
}

function renderSel() {
  const n = focus;
  if (!n) return;
  const share = tree && n.size ? (n.size / tree.size * 100) : 0;
  const canReveal = !!n.path;
  const canExpand = n.residual && n._parent && n._parent.path;
  $('#sel').innerHTML = `
    <div class="card">
      <div class="mono">${esc(n.path || n.name)}</div>
      <div class="row"><span class="k">Size</span><span class="mono">${fmtBytes(n.size)} (${share.toFixed(1)}% of scan)</span></div>
      <div class="row"><span class="k">Files</span><span class="mono">${fmtNum(n.files)}</span></div>
      <div class="row"><span class="k">Folders</span><span class="mono">${fmtNum(n.dirs)}</span></div>
      ${n.mtime ? `<div class="row"><span class="k">Modified</span><span class="mono">${fmtAge(n.mtime)}</span></div>` : ''}
      ${n.errs ? `<div class="row"><span class="k">Unreadable</span><span class="mono">${fmtNum(n.errs)}</span></div>` : ''}
      ${n.residual ? '<p class="muted small" style="margin:6px 0 0">Aggregated smaller items hidden for readability.</p>' : ''}
      ${n.path ? `<label class="pick-row"><input type="checkbox" class="pick" data-path="${esc(n.path)}" data-name="${esc(n.name)}" data-size="${n.size || 0}" ${selected.has(n.path) ? 'checked' : ''}> Select for trash</label>` : ''}
      ${(canReveal || canExpand) ? `<div class="actions">
        ${canExpand ? '<button class="btn small" id="expandBtn">📂 Load remaining items</button>' : ''}
        ${canReveal ? '<button class="btn ghost small" id="revealBtn" title="Open in the OS file manager">📂 Reveal</button>' : ''}
        ${(canReveal && n.isDir) ? '<button class="btn ghost small" id="cleanBtn" title="Open wPurge\'s Clean view">🧹 Hand to Clean</button>' : ''}
        ${canReveal ? '<button class="btn danger-ghost small" id="trashBtn" title="Move this to the OS Trash — recoverable">🗑 Move to Trash</button>' : ''}
      </div>` : ''}
    </div>`;
  bindPicks($('#sel'));
  const ex = $('#expandBtn');
  if (ex) ex.addEventListener('click', () => expandResidual(n));
  const rv = $('#revealBtn');
  if (rv) rv.addEventListener('click', async () => {
    const target = n.residual ? (n._parent ? n._parent.path : '') : n.path;
    await revealPath(target);
  });
  const cb = $('#cleanBtn');
  if (cb) cb.addEventListener('click', async () => {
    const target = n.residual ? (n._parent ? n._parent.path : '') : n.path;
    await handToClean(target);
  });
  const tv = $('#trashBtn');
  if (tv) tv.addEventListener('click', () => openTrashConfirmation([n.path]));
}

async function expandResidual(resNode) {
  const parent = resNode._parent;
  if (!parent || !parent.path) return;
  try {
    const d = await api('/api/expand', { path: parent.path });
    const more = d.children || [];
    parent.children = (parent.children || []).filter(c => c !== resNode).concat(more);
    const link = (node, p) => { node._parent = p; for (const c of (node.children || [])) link(c, node); };
    link(parent, parent._parent);
    _huedFocus = null;
    focus = parent;
    draw(); renderSel(); renderSideActive();
    toast(`Loaded ${more.length} additional item(s)`);
  } catch (e) { toast('Expand failed: ' + e.message); }
}

async function revealPath(p) {
  if (!p) return;
  try {
    await api('/api/reveal', { path: p });
    toast('Opened in file manager');
  } catch (e) { toast('Reveal failed: ' + e.message); }
}

async function handToClean(path) {
  if (!path) return;
  try {
    const d = await api('/api/peer');
    if (!d.url) { toast('wPurge not found — is it installed?'); return; }
    window.open(d.url + '/?handoff=' + encodeURIComponent(path), '_blank');
    toast('Opened wPurge — pick a matching cleanup rule there');
  } catch (e) { toast('Handoff failed: ' + e.message); }
}

/* ---------- side tabs: Biggest / File types / Duplicates ---------- */

document.querySelectorAll('#sideTabs .side-tab').forEach(btn => {
  btn.addEventListener('click', () => {
    sideTab = btn.dataset.tab;
    document.querySelectorAll('#sideTabs .side-tab').forEach(b => {
      const on = b === btn;
      b.classList.toggle('active', on);
      b.setAttribute('aria-selected', String(on));
    });
    renderSideActive();
  });
});

$('#bigScopeBtn').addEventListener('click', () => {
  bigScope = bigScope === 'all' ? 'focus' : 'all';
  $('#bigScopeBtn').textContent = bigScope === 'all' ? 'All scan' : 'Current folder';
  renderSideActive();
});

$('#searchInput').addEventListener('input', () => renderSideActive());

function renderSideActive() {
  $('#bigList').hidden = sideTab !== 'big';
  $('#typesList').hidden = sideTab !== 'types';
  $('#dupesList').hidden = sideTab !== 'dupes';
  $('#bigScopeBtn').hidden = !(sideTab === 'big' && tree && focus && focus !== tree && focus.path);
  if (sideTab === 'big') renderBig();
  else if (sideTab === 'types') renderTypes();
  else renderDupes();
}

function searchTreeNodes(q) {
  if (!tree || !q) return [];
  const out = [];
  const walk = (n) => {
    if (!n.residual && n.path && n.name.toLowerCase().includes(q)) out.push(n);
    for (const c of (n.children || [])) {
      if (out.length >= 60) return;
      walk(c);
    }
  };
  walk(tree);
  return out.sort((a, b) => b.size - a.size).slice(0, 30);
}

function renderBig() {
  const q = ($('#searchInput').value || '').trim().toLowerCase();
  let list = allBiggest;
  if (bigScope === 'focus' && focus && focus.path) {
    const p = focus.path;
    list = list.filter(b => b.path === p || b.path.startsWith(p + '/') || b.path.startsWith(p + '\\'));
  }
  if (q) list = list.filter(b => b.path.toLowerCase().includes(q));

  const folderMatches = q ? searchTreeNodes(q).filter(n => n.isDir) : [];
  $('#bigMeta').textContent = list.length ? `(${list.length})` : '';

  const folderHtml = folderMatches.map((n, i) => {
    const sp = splitPath(n.path);
    return `
      <div class="big-item folder-hit" data-fi="${i}">
        <input type="checkbox" class="pick" data-path="${esc(n.path)}" data-name="${esc(n.name)}" data-size="${n.size || 0}" ${selected.has(n.path) ? 'checked' : ''} aria-label="Select ${esc(n.path)}">
        <div class="path-col" title="${esc(n.path)}">
          <span class="fname">📁 ${esc(sp.name)}</span>
          <span class="fdir">${esc(sp.dir)}</span>
        </div>
        <div class="meta-col">
          <span class="s">${fmtBytes(n.size)}</span>
          <span class="age">${fmtAge(n.mtime)}</span>
        </div>
        <button class="reveal-small focus-hit" type="button">Zoom</button>
      </div>`;
  }).join('');

  const fileHtml = list.map((b, i) => {
    const sp = splitPath(b.path);
    return `
      <div class="big-item">
        <input type="checkbox" class="pick" data-path="${esc(b.path)}" data-name="${esc(sp.name)}" data-size="${b.size || 0}" ${selected.has(b.path) ? 'checked' : ''} aria-label="Select ${esc(b.path)} for Trash">
        <div class="path-col" title="${esc(b.path)}">
          <span class="fname">${esc(sp.name)}</span>
          <span class="fdir">${esc(sp.dir)}</span>
        </div>
        <div class="meta-col">
          <span class="s">${fmtBytes(b.size)}</span>
          <span class="age">${fmtAge(b.mtime)}</span>
        </div>
        <button class="reveal-small file-reveal" data-i="${i}" type="button">Reveal</button>
      </div>`;
  }).join('');

  const host = $('#bigList');
  if (!folderHtml && !fileHtml) {
    host.innerHTML = `<p class="muted small">${tree ? 'No matching items found.' : 'Scan a location to see the largest files here.'}</p>`;
    return;
  }
  const bulkTargets = [
    ...folderMatches.map(n => ({ path: n.path, name: n.name, size: n.size || 0 })),
    ...list.map(b => ({ path: b.path, name: splitPath(b.path).name, size: b.size || 0 }))
  ];
  const bulkHtml = bulkTargets.length > 1 ? `
    <div class="bulk-row">
      <span class="muted">${bulkTargets.length} shown</span>
      <div>
        <button class="reveal-small" id="bigSelAll" type="button">Select all</button> ·
        <button class="reveal-small" id="bigSelClear" type="button">Clear</button>
      </div>
    </div>` : '';
  host.innerHTML = bulkHtml + folderHtml + fileHtml;
  const selAllBtn = $('#bigSelAll');
  if (selAllBtn) selAllBtn.addEventListener('click', () => {
    for (const t of bulkTargets) toggleSelect(t.path, t.name, true, t.size);
  });
  const selClearBtn = $('#bigSelClear');
  if (selClearBtn) selClearBtn.addEventListener('click', () => {
    for (const t of bulkTargets) toggleSelect(t.path, t.name, false, t.size);
  });
  host.querySelectorAll('.file-reveal').forEach(btn =>
    btn.addEventListener('click', () => revealPath(list[+btn.dataset.i].path)));
  host.querySelectorAll('.focus-hit').forEach(btn => {
    const idx = +btn.closest('.folder-hit').dataset.fi;
    btn.addEventListener('click', () => {
      focus = folderMatches[idx];
      keepScroll(() => { draw(); renderSel(); renderSideActive(); });
    });
  });
  bindPicks(host);
}

const CATS = [
  { name: 'Video & Audio', color: '#f97316', exts: new Set(['mp4','mov','mkv','avi','webm','m4v','mp3','wav','flac','aac','m4a']) },
  { name: 'Archives & Disk Images', color: '#a855f7', exts: new Set(['zip','tar','gz','tgz','bz2','xz','7z','rar','dmg','iso','pkg','img']) },
  { name: 'Dev & Caches', color: '#38bdf8', exts: new Set(['js','ts','tsx','go','py','rs','c','cpp','java','class','o','a','wasm','map','lock','log','sqlite','db']) },
  { name: 'Images & Design', color: '#ec4899', exts: new Set(['png','jpg','jpeg','gif','webp','svg','psd','fig','sketch','heic','raw','tiff']) },
  { name: 'Documents', color: '#22c55e', exts: new Set(['pdf','doc','docx','xls','xlsx','ppt','pptx','txt','md','csv','json','xml','yaml']) },
  { name: 'Apps & Binaries', color: '#eab308', exts: new Set(['app','exe','dll','so','dylib','bin','apk','ipa']) },
];

function classifyFile(name) {
  const dot = name.lastIndexOf('.');
  if (dot > 0) {
    const ext = name.slice(dot + 1).toLowerCase();
    for (const c of CATS) if (c.exts.has(ext)) return c;
  }
  return { name: 'Other', color: '#64748b' };
}

function renderTypes() {
  const host = $('#typesList');
  if (!tree) { host.innerHTML = '<p class="muted small">Scan a location to see file type breakdown.</p>'; return; }
  const totals = new Map();
  const root = focus || tree;
  const walk = (n) => {
    if (!n.isDir && !n.residual) {
      const cat = classifyFile(n.name || '');
      const cur = totals.get(cat.name) || { name: cat.name, color: cat.color, size: 0, count: 0 };
      cur.size += n.size || 0; cur.count++;
      totals.set(cat.name, cur);
      return;
    }
    if (n.residual) {
      const cur = totals.get('Other (unexpanded)') || { name: 'Other (unexpanded)', color: '#64748b', size: 0, count: n.files || 0 };
      cur.size += n.size || 0;
      totals.set('Other (unexpanded)', cur);
      return;
    }
    for (const c of (n.children || [])) walk(c);
  };
  walk(root);
  const rows = [...totals.values()].sort((a, b) => b.size - a.size);
  const max = rows.length ? rows[0].size : 1;
  host.innerHTML = rows.map(r => `
    <div class="type-row">
      <div class="type-top"><span>${esc(r.name)}</span><span class="mono">${fmtBytes(r.size)}</span></div>
      <span class="type-track"><span class="type-fill" style="width:${(r.size / max * 100).toFixed(1)}%;background:${r.color}"></span></span>
    </div>`).join('') || '<p class="muted small">No files to classify.</p>';
}

function renderDupes() {
  const host = $('#dupesList');
  if (!allBiggest.length) {
    $('#dupeMeta').textContent = '';
    host.innerHTML = '<p class="muted small">Scan a location to detect same-size large files (≥ 1 MB).</p>';
    return;
  }
  const q = ($('#searchInput').value || '').trim().toLowerCase();
  const byKey = new Map();
  for (const b of allBiggest) {
    if (q && !b.path.toLowerCase().includes(q)) continue;
    const h = verifiedHashes && verifiedHashes.get(b.path);
    const key = verifiedHashes ? (h ? `${b.size}|${h}` : `unverified|${b.path}`) : String(b.size);
    const arr = byKey.get(key) || [];
    arr.push(b);
    byKey.set(key, arr);
  }
  const groups = [...byKey.entries()]
    .filter(([, arr]) => arr.length >= 2)
    .map(([, arr]) => ({ size: arr[0].size, arr, wasted: arr[0].size * (arr.length - 1), exact: !!verifiedHashes }))
    .sort((a, b) => b.wasted - a.wasted);
  $('#dupeMeta').textContent = groups.length ? `(${groups.length})` : '';
  const candidatePaths = [];
  if (!verifiedHashes) {
    const tmp = new Map();
    for (const b of allBiggest) {
      const a = tmp.get(b.size) || [];
      a.push(b.path);
      tmp.set(b.size, a);
    }
    for (const a of tmp.values()) if (a.length >= 2) candidatePaths.push(...a);
  }
  const verifyBar = (!verifiedHashes && candidatePaths.length) ? `
    <div class="bulk-row">
      <span class="muted">Grouped by identical size</span>
      <button class="btn ghost small-btn" id="verifyDupesBtn" type="button">🔍 Verify exact (SHA-256)</button>
    </div>` : (verifiedHashes ? `
    <div class="bulk-row">
      <span class="muted">SHA-256 verified exact matches</span>
    </div>` : '');

  if (!groups.length) {
    host.innerHTML = verifyBar + `<p class="muted small">${verifiedHashes ? 'No exact byte-identical duplicates found.' : 'No same-size large files found in top-K.'}</p>`;
    wireVerifyBtn(candidatePaths);
    return;
  }
  host.innerHTML = verifyBar + groups.map(g => `
    <div class="dupe-group">
      <div class="dupe-head"><span>${g.arr.length} × ${fmtBytes(g.size)}${g.exact ? ' · exact' : ''}</span><span class="muted">~${fmtBytes(g.wasted)} extra</span></div>
      ${g.arr.map(f => {
        const sp = splitPath(f.path);
        return `
          <div class="dupe-file">
            <input type="checkbox" class="pick" data-path="${esc(f.path)}" data-name="${esc(sp.name)}" data-size="${f.size}" ${selected.has(f.path) ? 'checked' : ''}>
            <span class="dp" title="${esc(f.path)}">${esc(sp.name)} — ${esc(sp.dir)}</span>
            <button class="reveal-small dupe-rev" data-path="${esc(f.path)}" type="button">Reveal</button>
          </div>`;
      }).join('')}
    </div>`).join('');
  wireVerifyBtn(candidatePaths);
  host.querySelectorAll('.dupe-rev').forEach(btn =>
    btn.addEventListener('click', () => revealPath(btn.dataset.path)));
  bindPicks(host);
}

function wireVerifyBtn(paths) {
  const btn = $('#verifyDupesBtn');
  if (!btn) return;
  btn.addEventListener('click', async () => {
    btn.disabled = true;
    btn.textContent = 'Hashing…';
    try {
      const slice = paths.slice(0, 60);
      const d = await api('/api/hash', { paths: slice });
      verifiedHashes = new Map(Object.entries(d.hashes || {}));
      renderDupes();
    } catch (e) {
      toast('Hash check failed: ' + e.message);
      btn.disabled = false;
      btn.textContent = '🔍 Verify exact (SHA-256)';
    }
  });
}

/* ---------- export ---------- */

$('#exportBtn').addEventListener('click', () => {
  if (!allBiggest.length && !tree) return;
  const rows = [['Type', 'Path', 'SizeBytes', 'Size', 'Modified']];
  for (const c of (focus ? focus.children || [] : [])) {
    rows.push([c.isDir ? 'folder' : 'file', c.path || c.name, c.size, fmtBytes(c.size), fmtAge(c.mtime)]);
  }
  for (const b of allBiggest) {
    rows.push(['biggest_file', b.path, b.size, fmtBytes(b.size), fmtAge(b.mtime)]);
  }
  const csv = rows.map(r => r.map(v => `"${String(v ?? '').replace(/"/g, '""')}"`).join(',')).join('\n');
  const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'wgauge-scan.csv';
  a.click();
  URL.revokeObjectURL(a.href);
  toast('Exported wgauge-scan.csv');
});

/* ---------- selection & trash ---------- */

function toggleSelect(path, name, on, size) {
  if (!path) return;
  if (on) selected.set(path, { name: name || path, size: Number(size) || 0 });
  else selected.delete(path);
  renderDelbar();
  document.querySelectorAll(`input.pick[data-path="${CSS.escape(path)}"]`).forEach(cb => {
    if (cb.checked !== on) cb.checked = on;
  });
}

function syncChecksAll() {
  document.querySelectorAll('input.pick[data-path]').forEach(cb => {
    cb.checked = !!cb.dataset.path && selected.has(cb.dataset.path);
  });
}

function bindPicks(root) {
  root.querySelectorAll('input.pick').forEach(cb => {
    cb.addEventListener('click', e => e.stopPropagation());
    cb.addEventListener('change', () =>
      toggleSelect(cb.dataset.path, cb.dataset.name, cb.checked, cb.dataset.size));
  });
}

function renderDelbar() {
  const bar = $('#delbar');
  bar.hidden = selected.size === 0;
  let total = 0;
  for (const v of selected.values()) total += v.size || 0;
  $('#delCount').textContent = `${selected.size} selected · ${fmtBytes(total)}`;
}

$('#delClear').addEventListener('click', () => {
  selected.clear(); renderDelbar(); syncChecksAll();
});

$('#delBtn').addEventListener('click', () => {
  openTrashConfirmation([...selected.keys()]);
});

function openTrashConfirmation(paths) {
  pendingTrash = [...paths];
  if (!pendingTrash.length) return;
  $('#delList').innerHTML = pendingTrash.map(p => `<li>${esc(p)}</li>`).join('');
  $('#delGo').textContent = `Trash ${pendingTrash.length} item${pendingTrash.length === 1 ? '' : 's'}`;
  $('#confirmDlg').showModal();
}

$('#delCancel').addEventListener('click', () => $('#confirmDlg').close());

$('#delGo').addEventListener('click', async () => {
  const paths = [...pendingTrash];
  if (!paths.length) return;
  $('#delGo').disabled = true;
  $('#delCancel').disabled = true;
  try {
    const r = await api('/api/delete', { paths });
    const results = r.results || [];
    const bad = results.filter(x => !x.ok);
    const trashed = results.filter(x => x.ok).map(x => x.path);
    for (const path of trashed) selected.delete(path);
    if (bad.length) toast(`Trashed ${trashed.length}, failed ${bad.length} — first: ${bad[0].error}`);
    else toast(`Moved ${paths.length} item(s) to the OS Trash`);
    pendingTrash = [];
    $('#confirmDlg').close();
    renderDelbar();
    syncChecksAll();
    if (trashed.length && lastRoots.length) {
      restoreFocusPath = focus ? focus.path : null;
      startScan(lastRoots);
    }
  } catch (e) {
    toast('Delete failed: ' + e.message);
  } finally {
    $('#delGo').disabled = false;
    $('#delCancel').disabled = false;
  }
});

/* ---------- settings, exclusions & persisted roots ---------- */

function syncSettingsUI() {
  for (let i = 0; i < 4; i++) $('#ageC' + i).value = ageCfg.colors[i];
  for (let i = 0; i < 3; i++) $('#ageD' + i).value = ageCfg.days[i];
  $('#ageD3Label').textContent = String(ageCfg.days[2]);
}

function loadAgeCfg() {
  try {
    const saved = JSON.parse(localStorage.getItem('spacelens.ageConfig') || 'null');
    if (saved && Array.isArray(saved.days) && saved.days.length === 3 &&
        Array.isArray(saved.colors) && saved.colors.length === 4) {
      ageCfg = {
        days: saved.days.map((d, i) => Math.max(1, Number(d) || DEFAULT_AGE_CFG.days[i])),
        colors: saved.colors.map((c, i) => c || DEFAULT_AGE_CFG.colors[i])
      };
    }
  } catch { }
  syncSettingsUI();
}

function saveAgeCfg() {
  ageCfg.colors = [0, 1, 2, 3].map(i => $('#ageC' + i).value);
  const d0 = Math.max(1, Number($('#ageD0').value) || 7);
  const d1 = Math.max(d0 + 1, Number($('#ageD1').value) || 30);
  const d2 = Math.max(d1 + 1, Number($('#ageD2').value) || 180);
  ageCfg.days = [d0, d1, d2];
  $('#ageD3Label').textContent = String(d2);
  try { localStorage.setItem('spacelens.ageConfig', JSON.stringify(ageCfg)); } catch { }
  renderAgeLegend();
  if (colorMode === 'age') draw();
}

function loadPalette() {
  try {
    const p = localStorage.getItem('spacelens.palette');
    if (p === 'default' || p === 'cb' || p === 'hc') branchPalette = p;
  } catch { }
  $('#branchPalette').value = branchPalette;
}
$('#branchPalette').addEventListener('change', () => {
  branchPalette = $('#branchPalette').value;
  try { localStorage.setItem('spacelens.palette', branchPalette); } catch { }
  if (tree) { _huedFocus = null; if (colorMode === 'branch') draw(); }
});

for (let i = 0; i < 4; i++) $('#ageC' + i).addEventListener('input', saveAgeCfg);
for (let i = 0; i < 3; i++) $('#ageD' + i).addEventListener('change', () => { saveAgeCfg(); syncSettingsUI(); });

function renderExcludedFolders() {
  const host = $('#exFolderChips');
  host.hidden = excludedFolders.length === 0;
  host.innerHTML = excludedFolders.map((p, i) =>
    `<span class="chip" title="${esc(p)}"><span>${esc(p)}</span><button type="button" data-i="${i}" aria-label="Remove excluded folder ${esc(p)}">×</button></span>`).join('');
  host.querySelectorAll('button').forEach(b =>
    b.addEventListener('click', () => {
      excludedFolders.splice(+b.dataset.i, 1);
      saveExcludes();
      renderExcludedFolders();
    }));
}

function loadExcludes() {
  try {
    const saved = JSON.parse(localStorage.getItem('spacelens.excludes') || 'null');
    if (saved && Array.isArray(saved.presets)) {
      document.querySelectorAll('.ex-preset').forEach(cb => {
        cb.checked = saved.presets.includes(cb.value);
      });
    }
    if (saved && typeof saved.custom === 'string') $('#excludeInput').value = saved.custom;
    if (saved && Array.isArray(saved.folders)) {
      excludedFolders = saved.folders.filter(p => typeof p === 'string' && p.trim());
    }
  } catch { }
  renderExcludedFolders();
}
function saveExcludes() {
  const presets = [...document.querySelectorAll('.ex-preset:checked')].map(cb => cb.value);
  const custom = $('#excludeInput').value;
  try { localStorage.setItem('spacelens.excludes', JSON.stringify({ presets, custom, folders: excludedFolders })); } catch { }
}
function getExcludes() {
  const presets = [...document.querySelectorAll('.ex-preset:checked')].map(cb => cb.value);
  const custom = ($('#excludeInput').value || '').split(',').map(s => s.trim()).filter(Boolean);
  return [...new Set([...presets, ...custom, ...excludedFolders])];
}

$('#settingsBtn').addEventListener('click', () => $('#settingsDlg').showModal());
$('#excludeBtn').addEventListener('click', () => {
  $('#settingsDlg').showModal();
  $('#settingsExcludes').scrollIntoView({ block: 'nearest' });
});
$('#settingsClose').addEventListener('click', () => $('#settingsDlg').close());
$('#settingsReset').addEventListener('click', () => {
  ageCfg = { days: [...DEFAULT_AGE_CFG.days], colors: [...DEFAULT_AGE_CFG.colors] };
  branchPalette = 'default';
  $('#branchPalette').value = 'default';
  syncSettingsUI();
  try {
    localStorage.setItem('spacelens.ageConfig', JSON.stringify(ageCfg));
    localStorage.setItem('spacelens.palette', 'default');
  } catch { }
  renderAgeLegend();
  if (tree) assignHues(tree, 0, 0);
  draw();
  toast('Reset colors and thresholds to defaults');
});

$('#exPickBtn').addEventListener('click', async () => {
  try {
    const d = await api('/api/pick', {});
    let added = 0;
    for (const p of (d.paths || [])) {
      const t = (p || '').trim();
      if (t && !excludedFolders.includes(t)) { excludedFolders.push(t); added++; }
    }
    saveExcludes();
    renderExcludedFolders();
    toast(added ? `Excluded ${added} folder${added === 1 ? '' : 's'}` : 'No folder chosen');
  } catch (e) { toast('Picker failed: ' + e.message); }
});

document.querySelectorAll('.ex-preset').forEach(cb => cb.addEventListener('change', saveExcludes));
$('#excludeInput').addEventListener('input', saveExcludes);

function savePendingRoots() {
  try { localStorage.setItem('spacelens.roots', JSON.stringify(pendingRoots)); } catch { }
}
function loadPendingRoots() {
  try {
    const saved = JSON.parse(localStorage.getItem('spacelens.roots') || '[]');
    if (Array.isArray(saved) && saved.length) {
      pendingRoots = saved.filter(p => typeof p === 'string' && p.trim());
      renderChips();
    }
  } catch { }
}

/* ---------- scan lifecycle ---------- */

async function loadRoots() {
  try {
    const d = await api('/api/roots');
    const opts = d.roots.map(r => `<option value="${esc(r.path)}">${esc(r.name)} — ${esc(r.path)}</option>`).join('');
    rootSel.innerHTML =
      `<optgroup label="Locations">${opts}</optgroup>` +
      `<optgroup label="Custom">` +
      `<option value="${CUSTOM}" hidden disabled>Custom scan</option>` +
      `<option value="${PICK}">📁 Choose folder or volume…</option>` +
      `</optgroup>`;
    syncCustomRootOption(pendingRoots.length > 0);
    renderScanScope();
  } catch { }
}

function syncCustomRootOption(selectCustom) {
  const customOpt = rootSel.querySelector(`option[value="${CUSTOM}"]`);
  const hasQueued = pendingRoots.length > 0;
  if (customOpt) {
    customOpt.hidden = !hasQueued;
    customOpt.disabled = !hasQueued;
  }
  if (hasQueued && selectCustom) {
    rootSel.value = CUSTOM;
  } else if (!hasQueued && rootSel.value === CUSTOM) {
    const first = [...rootSel.options].find(o => o.value !== PICK && o.value !== CUSTOM);
    rootSel.value = first ? first.value : '';
  }
}

function renderChips() {
  const host = $('#chips');
  host.hidden = pendingRoots.length === 0;
  host.innerHTML = pendingRoots.map((p, i) =>
    `<span class="chip" title="${esc(p)}"><span>${esc(p)}</span><button data-i="${i}" aria-label="Remove ${esc(p)}">×</button></span>`).join('');
  host.querySelectorAll('button').forEach(b =>
    b.addEventListener('click', () => {
      pendingRoots.splice(+b.dataset.i, 1);
      savePendingRoots();
      renderChips();
    }));
  syncCustomRootOption(false);
  renderScanScope();
}

function renderScanScope(extra) {
  const scope = $('#scanScope');
  const scanBtn = $('#scanBtn');
  let base = '';
  if (pendingRoots.length) {
    const count = pendingRoots.length;
    base = `${count} location${count === 1 ? '' : 's'} queued`;
    scanBtn.textContent = `Scan ${count} location${count === 1 ? '' : 's'}`;
  } else if (rootSel.value && rootSel.value !== PICK && rootSel.value !== CUSTOM) {
    const option = rootSel.selectedOptions[0];
    base = `Scan location: ${option ? option.textContent : rootSel.value}`;
    scanBtn.textContent = 'Scan';
  } else {
    base = 'Choose a location to scan.';
    scanBtn.textContent = 'Scan';
  }
  scope.textContent = extra ? `${base} · ${extra}` : base;
}

function addRoots(paths) {
  let added = 0;
  for (const p of paths || []) {
    const t = (p || '').trim();
    if (t && !pendingRoots.includes(t)) { pendingRoots.push(t); added++; }
  }
  savePendingRoots();
  renderChips();
  if (pendingRoots.length) syncCustomRootOption(true);
  return added;
}

$('#addBtn').addEventListener('click', () => {
  const v = rootSel.value;
  if (!v || v === PICK || v === CUSTOM) { toast('Choose a location first'); return; }
  addRoots([v]);
});

rootSel.addEventListener('change', async () => {
  if (rootSel.value !== PICK) { renderScanScope(); return; }
  try {
    const d = await api('/api/pick', {});
    const n = addRoots(d.paths || []);
    toast(n ? `Added ${n} location${n === 1 ? '' : 's'} — Scan to start` : 'No folder chosen');
  } catch (e) { toast('Picker failed: ' + e.message); }
  if (pendingRoots.length) {
    syncCustomRootOption(true);
  } else {
    const first = [...rootSel.options].find(o => o.value !== PICK && o.value !== CUSTOM);
    rootSel.value = first ? first.value : '';
  }
  renderScanScope();
});

function findNodeByPath(root, target) {
  if (!root || !target) return null;
  if (root.path === target) return root;
  for (const c of (root.children || [])) {
    if (c.path === target || (c.path && (target.startsWith(c.path + '/') || target.startsWith(c.path + '\\')))) {
      const hit = findNodeByPath(c, target);
      if (hit) return hit;
    }
  }
  return root.path && (target.startsWith(root.path + '/') || target.startsWith(root.path + '\\')) ? root : null;
}

function startScan(roots) {
  lastRoots = [...roots];
  api('/api/scan', { roots, excludes: getExcludes() }).then(() => {
    $('#cancelBtn').hidden = false;
    $('#scanBtn').disabled = true;
    $('#scanBar').hidden = false;
    if (pollTimer) clearInterval(pollTimer);
    pollTimer = setInterval(poll, 400);
    poll();
  }).catch(e => toast('Scan failed: ' + e.message));
}

$('#scanBtn').addEventListener('click', () => {
  let roots;
  if (pendingRoots.length) {
    roots = [...pendingRoots];
  } else {
    const v = rootSel.value;
    if (!v || v === PICK || v === CUSTOM) { toast('Choose a folder to scan'); return; }
    roots = [v];
  }
  restoreFocusPath = null;
  startScan(roots);
});
$('#cancelBtn').addEventListener('click', () => api('/api/scan/cancel', {}).catch(() => {}));
window.addEventListener('resize', draw);

function renderDiskGauge(total, free) {
  const gauge = $('#diskGauge');
  if (!total || total <= 0) { gauge.hidden = true; return; }
  gauge.hidden = false;
  const usedPct = Math.max(0, Math.min(100, Math.round(((total - free) / total) * 100)));
  $('#diskText').textContent = `Disk: ${fmtBytes(free)} free of ${fmtBytes(total)} (${usedPct}% used)`;
  $('#diskFill').style.width = usedPct + '%';
}

function recordHistoryDelta(roots, bytes, started) {
  if (!roots || !roots.length) return '';
  const key = roots.join('|');
  try {
    const hist = JSON.parse(localStorage.getItem('spacelens.history') || '{}');
    const prev = hist[key];
    let deltaText = '';
    if (prev && prev.started !== started) {
      const diff = bytes - prev.bytes;
      if (Math.abs(diff) >= 1024) {
        deltaText = (diff > 0 ? '+' : '-') + fmtBytes(Math.abs(diff)) + ' vs prev';
      }
    }
    if (!prev || prev.started !== started) {
      hist[key] = { bytes, started };
      localStorage.setItem('spacelens.history', JSON.stringify(hist));
    }
    return deltaText;
  } catch { return ''; }
}

function poll() {
  api('/api/scan/poll').then(p => {
    if (p.running) {
      $('#cancelBtn').hidden = false;
      $('#scanBtn').disabled = true;
      $('#scanBar').hidden = false;
      if (!pollTimer) pollTimer = setInterval(poll, 400);
      renderScanScope(`scanning ${fmtNum(p.files)} files · ${fmtBytes(p.bytes)}`);
      renderDiskGauge(p.diskTotal, p.diskFree);
      return;
    }
    clearInterval(pollTimer); pollTimer = null;
    $('#cancelBtn').hidden = true;
    $('#scanBtn').disabled = false;
    $('#scanBar').hidden = true;
    if (!p.done || !p.tree) { renderScanScope(); return; }
    const roots = (p.roots && p.roots.length) ? p.roots : (p.root ? [p.root] : []);
    if (roots.length) lastRoots = roots;
    tree = p.tree;
    const link = (n, parent) => { n._parent = parent; for (const c of (n.children || [])) link(c, n); };
    link(tree, null);
    focus = (restoreFocusPath && findNodeByPath(tree, restoreFocusPath)) || tree;
    restoreFocusPath = null;
    _huedFocus = null;
    allBiggest = p.biggest || [];
    verifiedHashes = null;
    $('#exportBtn').hidden = false;
    draw(); renderSel(); renderSideActive();
    renderDiskGauge(p.diskTotal, p.diskFree);
    const delta = recordHistoryDelta(roots, p.bytes, p.started);
    renderScanScope(
      `${fmtNum(p.files)} files · ${fmtBytes(p.bytes)} · ${p.durationS.toFixed(1)}s` +
      (delta ? ` · ${delta}` : '') +
      (p.errs ? ` · ${fmtNum(p.errs)} unreadable` : '')
    );
  }).catch(() => { });
}

(async function init() {
  loadPalette();
  loadAgeCfg();
  renderAgeLegend();
  loadExcludes();
  loadPendingRoots();
  await loadRoots();
  renderSideActive();
  poll();
})();
