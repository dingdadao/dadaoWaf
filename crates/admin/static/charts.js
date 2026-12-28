/* ============================================================================
   HomeWAF Console — Theme-Aware SVG Charts, KPIs, Donuts & GeoIP Maps
   ========================================================================== */

function cssVar(name, fallback) {
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim() || fallback;
}

function chartPalette() {
  return {
    c1: cssVar('--chart-1', '#2563eb'),
    c2: cssVar('--chart-2', '#dc2626'),
    c3: cssVar('--chart-3', '#16a34a'),
    c4: cssVar('--chart-4', '#d97706'),
    c5: cssVar('--chart-5', '#64748b'),
    list: [
      cssVar('--chart-1', '#2563eb'),
      cssVar('--chart-3', '#16a34a'),
      cssVar('--chart-2', '#dc2626'),
      cssVar('--chart-4', '#d97706'),
      cssVar('--chart-5', '#64748b'),
      '#0891b2', '#7c3aed', '#64748b',
    ],
  };
}

// -------------------- Number Count-Up & KPI Grid --------------------
function countUp(el, target, opts = {}) {
  if (!el) return;
  const decimals = opts.decimals || 0, suffix = opts.suffix || '';
  const fmt = (v) => (decimals ? v.toFixed(decimals) : Math.round(v).toLocaleString('zh-CN')) + suffix;
  const prev = el._lastValue ?? 0;
  el._lastValue = target;
  if (window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
    el.textContent = fmt(target);
    return;
  }
  if (prev === target) { el.textContent = fmt(target); return; }
  const dur = 360, start = performance.now();
  const step = (now) => {
    const p = Math.min(1, (now - start) / dur);
    const ease = 1 - Math.pow(1 - p, 3);
    el.textContent = fmt(prev + (target - prev) * ease);
    if (p < 1) requestAnimationFrame(step);
  };
  requestAnimationFrame(step);
}

function renderKpis(el, items) {
  if (!el) return;
  const sig = items.map(it => (it.cls || '') + '|' + it.label).join('\x1f');
  if (el._kpiSig !== sig) {
    el._kpiSig = sig;
    el.innerHTML = items.map(it => `<div class="kpi ${it.cls || ''}">
      <div class="kpi-label">${esc(it.label)}</div>
      <div class="kpi-value">0</div>
      <div class="kpi-sub"></div>
    </div>`).join('');
  }
  items.forEach((it, i) => {
    const card = el.children[i];
    if (!card) return;
    countUp(card.querySelector('.kpi-value'), it.value || 0, { decimals: it.decimals || 0, suffix: it.suffix || '' });
    const sub = card.querySelector('.kpi-sub');
    if (sub) sub.textContent = it.sub || '';
  });
}

// -------------------- Line Chart --------------------
function niceMax(v) {
  if (!(v > 0)) return 1;
  const exp = Math.floor(Math.log10(v));
  const base = Math.pow(10, exp);
  const f = v / base;
  return (f <= 1 ? 1 : f <= 2 ? 2 : f <= 5 ? 5 : 10) * base;
}

function smoothPath(pts) {
  if (!pts.length) return '';
  if (pts.length === 1) return `M${pts[0].x.toFixed(2)},${pts[0].y.toFixed(2)}`;
  let d = `M${pts[0].x.toFixed(2)},${pts[0].y.toFixed(2)}`;
  for (let i = 0; i < pts.length - 1; i++) {
    const p0 = pts[i - 1] || pts[i], p1 = pts[i], p2 = pts[i + 1], p3 = pts[i + 2] || p2;
    const c1x = p1.x + (p2.x - p0.x) / 6, c1y = p1.y + (p2.y - p0.y) / 6;
    const c2x = p2.x - (p3.x - p1.x) / 6, c2y = p2.y - (p3.y - p1.y) / 6;
    d += ` C${c1x.toFixed(2)},${c1y.toFixed(2)} ${c2x.toFixed(2)},${c2y.toFixed(2)} ${p2.x.toFixed(2)},${p2.y.toFixed(2)}`;
  }
  return d;
}

function lineChart(el, series, opts = {}) {
  if (!el) return;
  const rows = (series || []).filter(s => s.points && s.points.length);
  if (!rows.length) { el.innerHTML = '<div class="empty">该范围内暂无数据</div>'; return; }
  const W = Math.max(320, Math.round(el.clientWidth || 640));
  const H = opts.height || 210;
  const pad = { l: 44, r: 14, t: 14, b: 24 };
  const iw = W - pad.l - pad.r, ih = H - pad.t - pad.b;
  const count = Math.max(...rows.map(s => s.points.length));
  const max = niceMax(Math.max(1, ...rows.flatMap(s => s.points.map(p => p.v || 0))));
  const X = (i) => pad.l + (count <= 1 ? iw / 2 : (i / (count - 1)) * iw);
  const Y = (v) => pad.t + ih - (Math.min(v || 0, max) / max) * ih;
  const uid = (el.id || 'ch') + '-' + Math.floor(Math.random() * 1e5);

  const yFmt = (v) => (max < 4 ? (Number.isInteger(v) ? String(v) : String(Number(v.toFixed(2)))) : fmtAxis(v));
  const grid = [0, 0.25, 0.5, 0.75, 1].map(f => {
    const gy = pad.t + ih * (1 - f);
    return `<line x1="${pad.l}" y1="${gy.toFixed(1)}" x2="${W - pad.r}" y2="${gy.toFixed(1)}" class="grid"/>`
      + `<text x="${pad.l - 8}" y="${(gy + 3).toFixed(1)}" class="axis" text-anchor="end">${yFmt(max * f)}</text>`;
  }).join('');

  const defs = rows.map((s, i) => `<linearGradient id="${uid}-g${i}" x1="0" y1="0" x2="0" y2="1">
    <stop offset="0" stop-color="${s.color}" stop-opacity=".22"/>
    <stop offset="1" stop-color="${s.color}" stop-opacity="0"/></linearGradient>`).join('');

  const paths = rows.map((s, i) => {
    const pts = s.points.map((p, j) => ({ x: X(j), y: Y(p.v) }));
    const d = smoothPath(pts);
    const area = `${d} L${pts[pts.length - 1].x.toFixed(2)},${pad.t + ih} L${pts[0].x.toFixed(2)},${pad.t + ih} Z`;
    return `<path d="${area}" fill="url(#${uid}-g${i})"/>`
      + `<path d="${d}" fill="none" stroke="${s.color}" stroke-width="${rows.length > 2 ? 1.6 : 2}" stroke-linecap="round"/>`;
  }).join('');

  const dots = count <= 24 ? rows.map(s => s.points.map((p, j) =>
    `<circle cx="${X(j).toFixed(1)}" cy="${Y(p.v).toFixed(1)}" r="2.5" fill="${s.color}"><title>${esc(s.name || '')}: ${fmtNum(p.v || 0)}</title></circle>`).join('')).join('') : '';

  const tsList = rows[0].points.map(p => p.ts || 0);
  const range = typeof STATS !== 'undefined' ? STATS.range : 86400;
  const tickFmt = opts.tickFormatter || ((ts) => (range <= 86400 ? hhmm(ts) : dayLabel(ts)));
  const idxs = [...new Set([0, 0.25, 0.5, 0.75, 1].map(f => Math.round(f * (tsList.length - 1))))];
  const xlabels = idxs.map(i => `<text x="${X(i).toFixed(1)}" y="${H - 6}" class="axis"
    text-anchor="${i === 0 ? 'start' : i === tsList.length - 1 ? 'end' : 'middle'}">${esc(tickFmt(tsList[i]))}</text>`).join('');

  el.innerHTML = `<svg viewBox="0 0 ${W} ${H}" class="chart-svg">${defs}${grid}${paths}${dots}${xlabels}</svg>`;
}

// -------------------- Donut Chart --------------------
function arcPath(cx, cy, R, r, a1, a2) {
  const large = a2 - a1 > Math.PI ? 1 : 0;
  const pt = (rad, a) => [cx + rad * Math.cos(a), cy + rad * Math.sin(a)];
  const [x1, y1] = pt(R, a1), [x2, y2] = pt(R, a2), [x3, y3] = pt(r, a2), [x4, y4] = pt(r, a1);
  return `M${x1.toFixed(2)},${y1.toFixed(2)} A${R},${R} 0 ${large} 1 ${x2.toFixed(2)},${y2.toFixed(2)}`
    + ` L${x3.toFixed(2)},${y3.toFixed(2)} A${r},${r} 0 ${large} 0 ${x4.toFixed(2)},${y4.toFixed(2)} Z`;
}

function donut(el, items, opts = {}) {
  if (!el) return;
  const rows = (items || []).filter(i => i.count > 0);
  const total = rows.reduce((n, i) => n + i.count, 0);
  if (!total) { el.innerHTML = '<div class="empty">暂无数据</div>'; return; }
  const colors = opts.colors || chartPalette().list;
  const cx = 68, cy = 68, R = 54, r = 38;
  let arcs = '';
  if (rows.length === 1) {
    arcs = `<circle cx="${cx}" cy="${cy}" r="${(R + r) / 2}" fill="none" stroke="${colors[0]}" stroke-width="${R - r}"/>`;
  } else {
    let a = -Math.PI / 2;
    rows.forEach((it, i) => {
      const a2 = a + (it.count / total) * Math.PI * 2;
      arcs += `<path d="${arcPath(cx, cy, R, r, a, a2)}" fill="${colors[i % colors.length]}"><title>${esc(it.name)} ${fmtNum(it.count)}</title></path>`;
      a = a2;
    });
  }
  el.innerHTML = `<div class="donut-wrap">
    <svg viewBox="0 0 136 136" width="136" height="136">${arcs}
      <text x="${cx}" y="${cy + 1}" text-anchor="middle" class="donut-num">${fmtNum(total)}</text>
      <text x="${cx}" y="${cy + 18}" text-anchor="middle" class="donut-label">${esc(opts.center || '总计')}</text>
    </svg>
    <div class="donut-legend">${rows.map((it, i) => `<div class="legendrow">
      <i style="background:${colors[i % colors.length]}"></i>
      <span class="nm" title="${esc(it.name)}">${esc(it.name)}</span>
      <span class="num">${fmtNum(it.count)}</span>
      <span class="pct">${(it.count / total * 100).toFixed(1)}%</span>
    </div>`).join('')}</div>
  </div>`;
}

// -------------------- Rank List --------------------
function rankList(el, items, opts = {}) {
  if (!el) return;
  if (!items || !items.length) { el.innerHTML = '<div class="empty">暂无数据</div>'; return; }
  const max = Math.max(1, ...items.map(i => i.count));
  const label = opts.label || ((n) => n);
  el.innerHTML = `<div class="ranklist">${items.map((it, i) => `<div class="rankrow">
    <span class="idx">${i + 1}</span>
    <span class="nm-wrap">
      <span class="nm" title="${esc(it.name)}">${esc(label(it.name))}</span>
      ${it.sub ? `<span class="nm-sub" title="${esc(it.sub)}">${esc(it.sub)}</span>` : ''}
    </span>
    <span class="track"><span class="fill" style="width:${Math.max(2, it.count / max * 100)}%"></span></span>
    <span class="num">${fmtNum(it.count)}</span>
  </div>`).join('')}</div>`;
}

// -------------------- GeoIP Dot / Arc Map --------------------
const WORLD_POLYS = [
  [[-168,66],[-140,70],[-120,72],[-95,74],[-80,73],[-60,60],[-55,50],[-65,45],[-70,42],[-75,35],[-80,26],[-87,30],[-97,26],[-105,22],[-115,30],[-125,40],[-130,52],[-140,60]],
  [[-81,12],[-70,12],[-60,10],[-50,0],[-35,-6],[-38,-22],[-48,-30],[-58,-40],[-65,-50],[-72,-54],[-75,-45],[-71,-30],[-70,-18],[-80,-5]],
  [[-17,15],[-5,36],[10,37],[32,32],[35,15],[43,12],[51,12],[42,-2],[40,-15],[35,-25],[25,-34],[18,-34],[12,-18],[9,4],[-8,5]],
  [[-10,36],[0,44],[10,45],[20,40],[28,36],[30,45],[40,48],[60,60],[45,70],[30,70],[10,70],[5,58],[-5,48]],
  [[30,45],[45,42],[60,38],[75,35],[60,25],[75,20],[80,8],[90,20],[100,10],[110,5],[122,10],[127,30],[140,45],[142,55],[160,60],[180,66],[180,74],[140,74],[100,78],[60,70],[40,60]],
  [[113,-22],[130,-12],[142,-11],[153,-26],[150,-38],[140,-38],[130,-32],[115,-34]],
  [[-45,60],[-20,70],[-20,83],[-60,83],[-55,70]],
  [[130,31],[136,35],[141,41],[145,44],[142,39],[138,34],[132,31]],
  [[-8,50],[-4,58],[2,58],[0,51]],
  [[108.7,19.2],[110.5,20.1],[111.5,18.3],[108.8,18.2]],
  [[120,25.3],[121.9,25],[121.5,22.2],[120.2,22.6]],
];
const CN_POLYS = [
  [[73.5,39.5],[76,40],[80,42],[85,45],[88,48],[90,47.5],[95,49],[98,52],[105,51],[110,49],[116,50],[120,53],[126,53],[130,49],[134,48],[135,45],[130,42],[124,41],[122,37],[121,31],[122,29],[120,25],[117,23],[110,21],[108,21],[106,22],[104,22],[101,21],[99,22],[97,24],[98,27],[95,28],[92,28],[88,28],[85,29],[81,30],[79,32],[78,35],[75,37]],
  [[108.7,19.2],[110.5,20.1],[111.5,18.3],[108.8,18.2]],
  [[121,25.5],[122,25],[121.5,22],[120.2,22.5]],
];
const SCS_DASHES = [[27,7,32,10],[32,10,35,15],[35,15,36,22],[36,22,35,30],[35,30,32,39],[32,39,27,47],[27,47,21,53],[21,53,14,57]];
const SCS_ISLANDS = [[10,13],[13,11],[15,19],[12,22],[17,26],[13,29],[20,34],[16,37],[22,41],[15,43],[19,47],[13,48],[23,50],[17,52],[25,54]];

function pointInPoly(lon, lat, poly) {
  let inside = false;
  for (let i = 0, j = poly.length - 1; i < poly.length; j = i++) {
    const [xi, yi] = poly[i], [xj, yj] = poly[j];
    if ((yi > lat) !== (yj > lat) && lon < (xj - xi) * (lat - yi) / (yj - yi) + xi) inside = !inside;
  }
  return inside;
}

const MAP_CFG_CACHE = {};
function mapConfig(region) {
  if (!MAP_CFG_CACHE[region]) {
    MAP_CFG_CACHE[region] = region === 'cn'
      ? { lon0: 73, lon1: 135, lat0: 54, lat1: 18, step: 1.1, W: 600, H: 349, polys: CN_POLYS }
      : { lon0: -180, lon1: 180, lat0: 84, lat1: -56, step: 3, W: 600, H: 233, polys: WORLD_POLYS };
  }
  return MAP_CFG_CACHE[region];
}

const MAP_DOTS = {};
function mapDots(region) {
  if (MAP_DOTS[region]) return MAP_DOTS[region];
  const cfg = mapConfig(region);
  let d = '';
  for (let lon = cfg.lon0; lon <= cfg.lon1; lon += cfg.step) {
    for (let lat = cfg.lat1; lat <= cfg.lat0; lat += cfg.step) {
      if (!cfg.polys.some(poly => pointInPoly(lon, lat, poly))) continue;
      const x = (lon - cfg.lon0) / (cfg.lon1 - cfg.lon0) * cfg.W;
      const y = (cfg.lat0 - lat) / (cfg.lat0 - cfg.lat1) * cfg.H;
      d += `M${x.toFixed(1)} ${y.toFixed(1)}h1.7v1.7h-1.7z`;
    }
  }
  MAP_DOTS[region] = `<path class="map-land" d="${d}"/>`;
  return MAP_DOTS[region];
}

const MAP_DOT_LISTS = {};
function mapDotList(region) {
  if (MAP_DOT_LISTS[region]) return MAP_DOT_LISTS[region];
  const cfg = mapConfig(region);
  const out = [];
  for (let lon = cfg.lon0; lon <= cfg.lon1; lon += cfg.step) {
    for (let lat = cfg.lat1; lat <= cfg.lat0; lat += cfg.step) {
      if (!cfg.polys.some(poly => pointInPoly(lon, lat, poly))) continue;
      out.push([(lon - cfg.lon0) / (cfg.lon1 - cfg.lon0) * cfg.W, (cfg.lat0 - lat) / (cfg.lat0 - cfg.lat1) * cfg.H]);
    }
  }
  MAP_DOT_LISTS[region] = out;
  return out;
}

function mapNotes(geo) {
  const internal = geo && geo.available && !geo.resolved_ips && geo.total_ips > 0;
  const note = geo && geo.available === false
    ? `<div class="map-note">未启用 GeoIP 地理库 <button type="button" class="btn btn-sm" onclick="closeScreen();gotoPage('system');switchSystemTab('geo')">前往配置</button></div>`
    : internal
      ? `<div class="map-note">来源均为内网 / 保留地址（共 ${fmtNum(geo.total_ips)} 个 IP）</div>`
      : '';
  const badge = geo && geo.available ? `<div class="map-badge">已解析 ${fmtNum(geo.resolved_ips)} IP</div>` : '';
  return note + badge;
}

function scsInsetSvg(cfg) {
  const w = cfg.W * 0.075, h = cfg.H * 0.32;
  const x = cfg.W - w - cfg.W * 0.012, y = cfg.H - h - cfg.H * 0.035;
  const sx = w / 40, sy = h / 64;
  const dashes = SCS_DASHES.map(([x1, y1, x2, y2]) =>
    `<line x1="${(x1 * sx).toFixed(1)}" y1="${(y1 * sy).toFixed(1)}" x2="${(x2 * sx).toFixed(1)}" y2="${(y2 * sy).toFixed(1)}"/>`).join('');
  const isls = SCS_ISLANDS.map(([ix, iy]) =>
    `<rect x="${(ix * sx - 1).toFixed(1)}" y="${(iy * sy - 1).toFixed(1)}" width="2" height="2"/>`).join('');
  return `<g transform="translate(${x.toFixed(1)},${y.toFixed(1)})"><rect x="0" y="0" width="${w.toFixed(1)}" height="${h.toFixed(1)}" class="scs-box"/>`
    + `<g class="scs-line">${dashes}</g><g class="scs-dot">${isls}</g>`
    + `<text x="${(w / 2).toFixed(1)}" y="${(h - 3).toFixed(1)}" text-anchor="middle" class="scs-label">南海诸岛</text></g>`;
}

function drawScsInset(ctx, x, y, w, h, c) {
  const sx = w / 40, sy = h / 64;
  ctx.save(); ctx.translate(x, y);
  ctx.fillStyle = c.insetBg; ctx.fillRect(0, 0, w, h);
  ctx.strokeStyle = c.insetBorder; ctx.lineWidth = 1; ctx.strokeRect(0.5, 0.5, w - 1, h - 1);
  ctx.strokeStyle = c.insetLine; ctx.lineWidth = Math.max(1, sx * 0.7);
  ctx.setLineDash([sx * 2.4, sx * 1.8]);
  for (const [x1, y1, x2, y2] of SCS_DASHES) { ctx.beginPath(); ctx.moveTo(x1 * sx, y1 * sy); ctx.lineTo(x2 * sx, y2 * sy); ctx.stroke(); }
  ctx.setLineDash([]); ctx.fillStyle = c.insetLine;
  for (const [ix, iy] of SCS_ISLANDS) ctx.fillRect(ix * sx - 1, iy * sy - 1, 2, 2);
  ctx.fillStyle = c.insetLabel; ctx.font = `${Math.max(7, sy * 1.1).toFixed(0)}px sans-serif`; ctx.textAlign = 'center';
  ctx.fillText('南海诸岛', w / 2, h - sy * 1.2);
  ctx.restore();
}

function mapHtml(region, geo, hot, style) {
  if (style === 'arc') return `<canvas class="arc-canvas"></canvas>${mapNotes(geo)}`;
  const cfg = mapConfig(region);
  const pts = ((geo && geo.points) || []).filter(p =>
    p.longitude >= cfg.lon0 && p.longitude <= cfg.lon1 && p.latitude >= cfg.lat1 && p.latitude <= cfg.lat0);
  const max = Math.max(1, ...pts.map(p => p.count || 1));
  const pins = pts.map(p => {
    const x = (p.longitude - cfg.lon0) / (cfg.lon1 - cfg.lon0) * cfg.W;
    const y = (cfg.lat0 - p.latitude) / (cfg.lat0 - cfg.lat1) * cfg.H;
    const r = (2 + Math.sqrt((p.count || 1) / max) * 5.5).toFixed(1);
    return `<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="${r}" class="geo-point${hot ? ' hot' : ''}"><title>${esc(p.name ? p.name + ' · ' : '')}${fmtNum(p.count || 0)} 次</title></circle>`;
  }).join('');
  return `<svg viewBox="0 0 ${cfg.W} ${cfg.H}">${mapDots(region)}${pins}${scsInsetSvg(cfg)}</svg>${mapNotes(geo)}`;
}

const ARC_MAPS = {};
function createArcMap(canvas, region, geo, hot) {
  const ctx = canvas.getContext('2d');
  const TAU = Math.PI * 2;
  const reduce = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const st = { region, geo, hot: !!hot, hover: -1, raf: 0, W: 0, H: 0, dpr: 0, s: 1, ox: 0, oy: 0, base: null, baseKey: '', view: null };
  const tip = document.createElement('div');
  tip.className = 'map-tip hidden';
  canvas.parentElement.appendChild(tip);

  const isLight = () => {
    const shell = canvas.closest('.screen-shell');
    if (shell) return shell.classList.contains('light');
    return currentTheme() === 'light';
  };
  const palette = () => isLight()
    ? {
        bg1: '#f8fafc', bg2: '#eef2f6', grid: 'rgba(15,23,42,.05)',
        dot: 'rgba(100,116,139,.38)', dotHi: 'rgba(30,41,59,.62)',
        arcRGB: '37,99,235', destRGB: '22,163,74',
        insetBg: 'rgba(255,255,255,.88)', insetBorder: 'rgba(15,23,42,.14)',
        insetLine: 'rgba(100,116,139,.45)', insetLabel: '#64748b',
      }
    : {
        bg1: '#0f172a', bg2: '#0b0f17', grid: 'rgba(148,163,184,.06)',
        dot: 'rgba(148,163,184,.28)', dotHi: 'rgba(226,232,240,.6)',
        arcRGB: '96,165,250', destRGB: '74,222,128',
        insetBg: 'rgba(15,23,42,.82)', insetBorder: 'rgba(148,163,184,.22)',
        insetLine: 'rgba(148,163,184,.4)', insetLabel: '#94a3b8',
      };

  function fit() {
    const dpr = window.devicePixelRatio || 1;
    const w = canvas.clientWidth || 520, h = canvas.clientHeight || 300;
    if (st.W !== w || st.H !== h || st.dpr !== dpr) {
      canvas.width = Math.round(w * dpr); canvas.height = Math.round(h * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      st.W = w; st.H = h; st.dpr = dpr;
      const cfg = mapConfig(st.region);
      st.s = Math.min(w / cfg.W, h / cfg.H);
      st.ox = (w - cfg.W * st.s) / 2;
      st.oy = (h - cfg.H * st.s) / 2;
      st.baseKey = '';
    }
    return { W: st.W, H: st.H };
  }
  function proj(lon, lat) {
    const cfg = mapConfig(st.region);
    return [st.ox + (lon - cfg.lon0) / (cfg.lon1 - cfg.lon0) * cfg.W * st.s, st.oy + (cfg.lat0 - lat) / (cfg.lat0 - cfg.lat1) * cfg.H * st.s];
  }
  function baseLayer(pal) {
    const key = `${st.region}|${st.W}x${st.H}@${st.dpr}|${isLight()}`;
    if (st.base && st.baseKey === key) return st.base;
    const off = document.createElement('canvas');
    off.width = canvas.width; off.height = canvas.height;
    const b = off.getContext('2d'); b.setTransform(st.dpr, 0, 0, st.dpr, 0, 0);
    const g = b.createLinearGradient(0, 0, 0, st.H); g.addColorStop(0, pal.bg1); g.addColorStop(1, pal.bg2);
    b.fillStyle = g; b.fillRect(0, 0, st.W, st.H);
    b.strokeStyle = pal.grid; b.lineWidth = 1;
    for (let x = 44; x < st.W; x += 44) { b.beginPath(); b.moveTo(x, 0); b.lineTo(x, st.H); b.stroke(); }
    for (let y = 44; y < st.H; y += 44) { b.beginPath(); b.moveTo(0, y); b.lineTo(st.W, y); b.stroke(); }
    const dots = mapDotList(st.region);
    for (let i = 0; i < dots.length; i++) {
      const bright = (((i * 2654435761) >>> 0) / 4294967295) > 0.82;
      b.fillStyle = bright ? pal.dotHi : pal.dot;
      b.fillRect(st.ox + dots[i][0] * st.s, st.oy + dots[i][1] * st.s, bright ? 1.8 : 1.3, bright ? 1.8 : 1.3);
    }
    const iw = Math.max(34, st.W * 0.07), ih = Math.max(58, st.H * 0.30);
    drawScsInset(b, st.W - iw - st.W * 0.012, st.H - ih - st.H * 0.035, iw, ih, pal);
    st.base = off; st.baseKey = key; return off;
  }
  function qPt(x1, y1, cx, cy, x2, y2, t) {
    const u = 1 - t;
    return [u * u * x1 + 2 * u * t * cx + t * t * x2, u * u * y1 + 2 * u * t * cy + t * t * y2];
  }
  function draw(ts) {
    const { W, H } = fit();
    const pal = palette();
    const rgb = st.hot ? '220,38,38' : pal.arcRGB;
    ctx.drawImage(baseLayer(pal), 0, 0, W, H);
    const cfg = mapConfig(st.region);
    const pts = ((st.geo && st.geo.points) || []).filter(p =>
      p.longitude >= cfg.lon0 && p.longitude <= cfg.lon1 && p.latitude >= cfg.lat1 && p.latitude <= cfg.lat0)
      .sort((a, b) => (b.count || 0) - (a.count || 0));
    const max = Math.max(1, ...pts.map(p => p.count || 1));
    st.view = pts;
    const [dx, dy] = proj((st.geo && st.geo.dest_lon) ?? 116.4074, (st.geo && st.geo.dest_lat) ?? 39.9042);

    const arcN = Math.min(pts.length, 36);
    for (let i = 0; i < arcN; i++) {
      const p = pts[i], [x1, y1] = proj(p.longitude, p.latitude);
      const vx = dx - x1, vy = dy - y1, dist = Math.hypot(vx, vy) || 1;
      const lift = Math.min(0.32, 22 / dist + 0.14);
      const cx = (x1 + dx) / 2 - vy * lift, cy = (y1 + dy) / 2 + vx * lift;
      const wgt = Math.sqrt((p.count || 1) / max), isH = i === st.hover;
      ctx.strokeStyle = `rgba(${rgb},${(isH ? 0.92 : 0.25 + 0.42 * wgt).toFixed(3)})`;
      ctx.lineWidth = (isH ? 2.4 : 1.1) + 1.4 * wgt;
      ctx.beginPath(); ctx.moveTo(x1, y1); ctx.quadraticCurveTo(cx, cy, dx, dy); ctx.stroke();
      const t = reduce ? 0.5 : (ts / 2600 + i * 0.17) % 1;
      const [hx, hy] = qPt(x1, y1, cx, cy, dx, dy, t);
      ctx.fillStyle = `rgba(${rgb},.95)`;
      ctx.beginPath(); ctx.arc(hx, hy, isH ? 3.4 : 2.2, 0, TAU); ctx.fill();
    }
    for (let i = 0; i < Math.min(pts.length, 100); i++) {
      const p = pts[i], [x, y] = proj(p.longitude, p.latitude);
      const r = 2 + Math.sqrt((p.count || 1) / max) * 3.8;
      ctx.fillStyle = `rgba(${rgb},${i === st.hover ? 1 : .82})`;
      ctx.beginPath(); ctx.arc(x, y, r, 0, TAU); ctx.fill();
    }
    // Destination marker
    const dRGB = pal.destRGB;
    const halo = ctx.createRadialGradient(dx, dy, 0, dx, dy, 20);
    halo.addColorStop(0, `rgba(${dRGB},.38)`); halo.addColorStop(1, `rgba(${dRGB},0)`);
    ctx.fillStyle = halo; ctx.beginPath(); ctx.arc(dx, dy, 20, 0, TAU); ctx.fill();
    ctx.fillStyle = `rgba(${dRGB},1)`; ctx.beginPath(); ctx.arc(dx, dy, 4, 0, TAU); ctx.fill();
    ctx.font = '11px sans-serif'; ctx.textAlign = 'center';
    ctx.fillStyle = `rgba(${dRGB},.95)`; ctx.fillText('本地入口', dx, dy + 22);
  }
  function nearest(mx, my) {
    let best = -1, bestD = 225;
    (st.view || []).slice(0, 100).forEach((p, i) => {
      const [x, y] = proj(p.longitude, p.latitude), d = (x - mx) ** 2 + (y - my) ** 2;
      if (d < bestD) { bestD = d; best = i; }
    });
    return best;
  }
  canvas.addEventListener('pointermove', (e) => {
    const r = canvas.getBoundingClientRect(), mx = e.clientX - r.left, my = e.clientY - r.top;
    const idx = nearest(mx, my);
    st.hover = idx;
    if (idx >= 0) {
      const p = st.view[idx];
      tip.innerHTML = `<div class="t1">${esc(p.name || `${p.latitude.toFixed(2)}, ${p.longitude.toFixed(2)}`)}</div><div class="t2">${fmtNum(p.count || 0)} 次访问</div>`;
      tip.classList.remove('hidden'); tip.classList.toggle('flip', mx > st.W - 160);
      tip.style.left = mx + 'px'; tip.style.top = Math.min(Math.max(my, 24), st.H - 24) + 'px';
    } else tip.classList.add('hidden');
    if (reduce) draw(performance.now());
  });
  canvas.addEventListener('pointerleave', () => { st.hover = -1; tip.classList.add('hidden'); });

  function frame(ts) {
    st.raf = 0;
    if (!canvas.isConnected || canvas.offsetParent === null) return;
    draw(ts);
    if (!reduce) st.raf = requestAnimationFrame(frame);
  }
  function resume() {
    if (!canvas.isConnected) return;
    if (!st.raf) st.raf = requestAnimationFrame(frame);
  }
  return {
    canvas,
    set(region, geo, hot) {
      if (region !== st.region) { st.baseKey = ''; st.W = 0; }
      st.region = region; st.geo = geo; st.hot = !!hot;
    },
    redraw() { st.baseKey = ''; draw(performance.now()); },
    resume,
  };
}

function mountArc(key, el, region, geo, hot) {
  const old = ARC_MAPS[key];
  if (old && old.canvas.isConnected && el.contains(old.canvas)) {
    old.set(region, geo, hot); old.resume();
    el.querySelectorAll('.map-note,.map-badge').forEach(n => n.remove());
    el.insertAdjacentHTML('beforeend', mapNotes(geo));
    return old;
  }
  const canvas = el.querySelector('canvas.arc-canvas');
  if (!canvas) return null;
  const inst = createArcMap(canvas, region, geo, hot);
  ARC_MAPS[key] = inst; inst.resume(); return inst;
}

function renderMapInto(el, key, region, geo, hot, style) {
  if (!el) return;
  if (style === 'arc' && mountArc(key, el, region, geo, hot)) return;
  el.innerHTML = mapHtml(region, geo, hot, style);
  if (style === 'arc') mountArc(key, el, region, geo, hot);
}

function refreshChartsForTheme() {
  Object.values(ARC_MAPS).forEach(m => { if (m && m.canvas.isConnected) m.redraw(); });
  if (currentPage === 'overview' && typeof loadOverview === 'function' && adminToken()) loadOverview();
  if (currentPage === 'statistics' && typeof loadStatistics === 'function' && adminToken()) loadStatistics();
}
