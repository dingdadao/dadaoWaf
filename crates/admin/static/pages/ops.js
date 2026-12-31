/* ============================================================================
   HomeWAF Console — Events (Merged Attack + Events), Bans, Logs & System Settings
   ========================================================================== */

// ==================== 1. Security Events ====================
let eventPage = 0;
const EVENT_PAGE_SIZE = 20;
let eventCache = [];
let eventsAutoTimer = null;
let eventsOverviewOpen = false;

const RISK_TAG_LABEL = {
  automation_reported: '自报自动化', fingerprint_forged: '指纹伪造', fingerprint_missing: '指纹缺失',
  fingerprint_replay: '指纹复用', headless_ua: '无头 UA', ua_ch_mismatch: 'UA 矛盾',
  challenge_failed: '验证失败', cc_burst: 'CC 突发', slider_failed: '滑块失败',
};
const riskTagsHtml = (raw) => !raw ? '—' : raw.split(',').filter(Boolean).map(t => `<span class="tag">${esc(RISK_TAG_LABEL[t] || t)}</span>`).join(' ');

function eventParams(withWindow = true) {
  const params = new URLSearchParams();
  const app = document.getElementById('ev-app')?.value || '';
  const kind = document.getElementById('ev-kind')?.value || '';
  const action = document.getElementById('ev-action')?.value || '';
  const ip = (document.getElementById('ev-ip')?.value || '').trim();
  const q = (document.getElementById('ev-q')?.value || '').trim();
  const range = parseInt(document.getElementById('ev-range')?.value || '86400', 10);
  if (app) params.set('app', app);
  if (kind) params.set('kind', kind);
  if (action) params.set('action', action);
  if (ip) params.set('ip', ip);
  if (q) params.set('q', q);
  if (withWindow && range > 0) {
    const now = Math.floor(Date.now() / 1000);
    params.set('since', String(now - range));
    params.set('until', String(now + 1));
  }
  return params;
}

async function loadEventsPage() {
  await ensureAppNames();
  await ensureRuleNames();
  const el = document.getElementById('events'), pager = document.getElementById('events-pager');
  const range = parseInt(document.getElementById('ev-range')?.value || '86400', 10) || 86400;
  const ovParams = eventParams(false); ovParams.set('range', String(range));
  const evParams = eventParams(true); evParams.set('limit', String(EVENT_PAGE_SIZE)); evParams.set('offset', String(eventPage * EVENT_PAGE_SIZE));

  try {
    const [overview, res] = await Promise.all([api('/attack/overview?' + ovParams), api('/events?' + evParams)]);
    const t = overview.totals || {};
    renderKpis(document.getElementById('ev-kpis'), [
      { label: '安全事件', value: t.events || 0, cls: 'acc', sub: rangeLabel(range) },
      { label: '拦截次数', value: t.blocked || 0, cls: (t.blocked || 0) > 0 ? 'hot' : '', sub: `拦截率 ${fmtPct(t.events ? t.blocked / t.events * 100 : 0)}` },
      { label: '攻击来源 IP', value: t.attack_ips || 0, cls: (t.attack_ips || 0) > 0 ? 'hot' : '', sub: `受影响应用 ${fmtNum(t.apps || 0)}` },
      { label: '当前封禁', value: t.banned || 0, sub: '封禁表生效中' },
    ]);

    if (eventsOverviewOpen) {
      const pal = chartPalette();
      const series = (overview.series || []).filter(p => p.ts);
      lineChart(document.getElementById('ev-trend'), [
        { name: '全部事件', color: pal.c1, points: series.map(p => ({ ts: p.ts, v: p.total })) },
        { name: '拦截', color: pal.c2, points: series.map(p => ({ ts: p.ts, v: p.blocked })) },
      ], { height: 200, tickFormatter: (ts) => (range > 86400 ? dayLabel(ts) : hhmm(ts)) });
      donut(document.getElementById('ev-kinds'), (overview.kinds || []).map(k => ({ name: kindLabel(k.name), count: k.count })), { center: '事件' });
    }

    const { events = [], total = 0 } = res || {};
    document.getElementById('ev-total').textContent = `共 ${fmtNum(total)} 条`;
    eventCache = events;
    if (!events.length) { el.innerHTML = '<div class="empty">没有符合条件的事件</div>'; pager.innerHTML = ''; return; }
    el.innerHTML = `<table>
      <thead><tr><th>时间</th><th>类型</th><th>来源 IP</th><th>域名 / 应用</th><th>请求</th><th>命中规则</th><th>风险</th><th>分值</th><th>处置</th><th style="width:120px">操作</th></tr></thead>
      <tbody>${events.map((e, i) => `<tr>
        <td class="mono muted nowrap">${esc(fmtTime(e.ts))}</td>
        <td><span class="tag">${esc(kindLabel(e.kind))}</span></td>
        <td class="mono nowrap">${esc(e.client_ip)}${e.geo ? `<div class="cell-sub" title="${esc(geoTitle(e.geo))}">${esc(geoText(e.geo))}</div>` : ''}</td>
        <td><div class="mono">${esc(e.host || '—')}</div><div class="cell-sub">${esc(appLabel(e.app))}</div></td>
        <td><span class="tag">${esc(e.method || '—')}</span> <code class="req-path" title="${esc((e.path || '') + (e.query ? '?' + e.query : ''))}">${esc((e.path || '—') + (e.query ? '?' + e.query : ''))}</code></td>
        <td title="${esc(ruleLabel(e.rule_names || e.rules))}">${esc(ruleLabel(e.rule_names || e.rules))}</td>
        <td>${riskTagsHtml(e.risk_tags)}</td>
        <td class="num">${e.score ?? 0}</td>
        <td><span class="tag ${esc(e.action)}">${esc(actionLabel(e.action))}</span></td>
        <td class="nowrap">
          <button type="button" class="btn btn-sm" onclick="showEventDetail(${i})">详情</button>
          <button type="button" class="btn btn-sm btn-danger" onclick="quickBanIp('${esc(e.client_ip)}')">封禁</button>
        </td>
      </tr>`).join('')}</tbody></table>`;

    const pages = Math.max(1, Math.ceil(total / EVENT_PAGE_SIZE));
    pager.innerHTML = `<button type="button" class="btn btn-sm" ${eventPage === 0 ? 'disabled' : ''} onclick="eventPage--;loadEventsPage()">上一页</button>
      <span>第 ${eventPage + 1} / ${pages} 页 · 共 ${fmtNum(total)} 条</span>
      <button type="button" class="btn btn-sm" ${eventPage + 1 >= pages ? 'disabled' : ''} onclick="eventPage++;loadEventsPage()">下一页</button>`;
  } catch (e) { el.innerHTML = `<div class="empty">加载失败：${esc(e.message)}</div>`; pager.innerHTML = ''; }
}

function toggleEventsOverview() {
  eventsOverviewOpen = !eventsOverviewOpen;
  document.getElementById('ev-overview-box').style.display = eventsOverviewOpen ? '' : 'none';
  document.getElementById('ev-ov-btn').textContent = eventsOverviewOpen ? '收起趋势' : '展开趋势';
  if (eventsOverviewOpen) loadEventsPage();
}
function toggleEventsAuto() {
  const on = document.getElementById('ev-auto').checked;
  if (eventsAutoTimer) { clearInterval(eventsAutoTimer); eventsAutoTimer = null; }
  if (on) eventsAutoTimer = setInterval(() => { if (currentPage === 'events') loadEventsPage(); }, 10000);
}
function exportEvents() { download('/api/events/export?' + eventParams(true).toString(), 'homewaf-events.csv'); }
async function quickBanIp(ip) {
  const minsStr = await uiPrompt(`封禁 IP：${ip}`, '封禁时长（分钟，填 0 或留空为取消）', '60', { type: 'number', okText: '执行封禁' });
  const mins = parseInt(minsStr || '', 10);
  if (!mins || mins <= 0) return;
  try {
    await api('/bans', { method: 'POST', body: JSON.stringify({ ip, duration_secs: mins * 60, reason: 'manual' }) });
    showMsg(`已封禁 ${ip}（${mins} 分钟）`); loadEventsPage();
  } catch (e) { showMsg('封禁失败：' + e.message, 'error'); }
}

async function showEventDetail(i) {
  const e = eventCache[i]; if (!e) return;
  showDetail('事件详情', [
    ['时间', esc(fmtTime(e.ts))],
    ['类型 / 处置', `${esc(kindLabel(e.kind))} · <span class="tag ${esc(e.action)}">${esc(actionLabel(e.action))}</span>`],
    ['来源 IP', `<code>${esc(e.client_ip || '—')}</code>`],
    ['归属地', e.geo ? esc(geoText(e.geo)) : '—'],
    ['运营商 / ASN', e.geo ? esc([e.geo.isp, e.geo.asn].filter(Boolean).join(' · ') || '—') : '—'],
    ['域名 / 应用', `<code>${esc(e.host || '—')}</code> · ${esc(appLabel(e.app))}`],
    ['请求', `<span class="tag">${esc(e.method || '—')}</span> <code>${esc(e.path || '—')}</code>`],
    ['查询串', e.query ? `<code>${esc(e.query)}</code>` : '—'],
    ['User-Agent', esc(e.user_agent || '—')],
    ['命中规则', `${esc(ruleLabel(e.rule_names || e.rules))} ${e.rules ? `<code>${esc(e.rules)}</code>` : ''}`],
    ['风险标签', riskTagsHtml(e.risk_tags)],
    ['请求头', '<span id="ev-detail-headers" class="muted">加载中…</span>'],
    ['请求 ID', e.request_id ? `<code>${esc(e.request_id)}</code> <button type="button" class="btn btn-sm" onclick="gotoLogsByReq('${esc(e.request_id)}','${esc(e.app || '')}')">查看日志</button>` : '—'],
  ]);
  try {
    const full = await api(`/events/${e.id}`);
    const box = document.getElementById('ev-detail-headers'); if (!box) return;
    box.innerHTML = full?.headers ? `<pre style="max-height:220px">${esc(full.headers)}</pre>` : '—';
  } catch { const box = document.getElementById('ev-detail-headers'); if (box) box.textContent = '加载失败'; }
}
function gotoLogsByReq(req, app) {
  hideDetail(); gotoPage('logs');
  document.getElementById('log-q').value = req;
  if (app) document.getElementById('log-app').value = app;
  loadLogs();
}

// ==================== 2. Bans ====================
let BANS = [];
async function loadBans() {
  try { BANS = await api('/bans'); renderBans(); }
  catch (e) { document.getElementById('bans').innerHTML = `<div class="empty">加载失败：${esc(e.message)}</div>`; }
}
function renderBans() {
  const active = BANS.filter(b => b.active);
  const permanent = BANS.filter(b => b.permanent && b.active);
  renderKpis(document.getElementById('ban-stats'), [
    { label: '生效中', value: active.length, cls: active.length ? 'hot' : '' },
    { label: '永久封禁', value: permanent.length, cls: permanent.length ? 'warn' : '' },
    { label: '历史记录', value: BANS.length - active.length },
    { label: '累计封禁次数', value: BANS.reduce((n, b) => n + (b.offenses || 0), 0) },
  ]);
  const navBans = document.getElementById('nav-bans');
  if (navBans) { navBans.textContent = active.length; navBans.className = 'badge' + (active.length ? ' alert' : ''); }

  const filter = document.getElementById('ban-filter').value;
  const q = document.getElementById('ban-q').value.trim().toLowerCase();
  const rows = BANS.filter(b => (filter === 'all' || (filter === 'active' ? b.active : !b.active)) && (!q || String(b.ip).toLowerCase().includes(q) || String(b.reason || '').toLowerCase().includes(q)));
  const el = document.getElementById('bans');
  if (!rows.length) { el.innerHTML = `<div class="empty">${BANS.length ? '没有符合条件的记录' : '暂无封禁记录'}</div>`; return; }
  el.innerHTML = `<table>
    <thead><tr><th>IP</th><th>状态</th><th>次数</th><th>时长</th><th>剩余</th><th>来源</th><th>原因</th><th>时间</th><th style="width:160px">操作</th></tr></thead>
    <tbody>${rows.map(b => {
      const state = b.revoked ? '<span class="tag">已解封</span>' : (b.permanent && b.active ? '<span class="tag deny-strong">永久</span>' : (b.active ? '<span class="tag deny">封禁中</span>' : '<span class="tag">已过期</span>'));
      return `<tr>
        <td><code>${esc(b.ip)}</code></td><td>${state}</td><td class="num">${b.offenses}</td>
        <td>${b.duration_secs == null ? '永久' : fmtDuration(b.duration_secs)}</td>
        <td>${!b.active ? '—' : (b.permanent ? '永久' : fmtDuration(b.remaining_secs))}</td>
        <td>${b.manual ? '手动' : '自动'}</td><td><code>${esc(b.reason || '—')}</code></td>
        <td class="nowrap muted">${b.created_at ? fmtTime(b.created_at) : '—'}</td>
        <td class="nowrap">
          ${b.active ? `<button type="button" class="btn btn-sm btn-danger" onclick="unban('${esc(b.ip)}')">解封</button>` : ''}
          ${!(b.permanent && b.active) ? `<button type="button" class="btn btn-sm" onclick="banForever('${esc(b.ip)}')">转永久</button>` : ''}
        </td>
      </tr>`;
    }).join('')}</tbody></table>`;
}
function syncBanForm() {
  const perm = document.getElementById('ban-permanent').checked;
  const mins = document.getElementById('ban-mins'); mins.disabled = perm; if (perm) mins.value = '';
  document.getElementById('ban-hint').textContent = perm ? '永久封禁不会自动到期，只能手动解封。' : '';
}
async function submitBan(ev) {
  ev.preventDefault();
  const ip = document.getElementById('ban-ip').value.trim(), permanent = document.getElementById('ban-permanent').checked;
  const mins = parseInt(document.getElementById('ban-mins').value || '', 10), reason = document.getElementById('ban-reason').value.trim();
  if (!ip) return;
  if (!permanent && (!mins || mins <= 0)) return showMsg('请填写时长或勾选永久封禁', 'error');
  const body = { ip, permanent }; if (!permanent) body.duration_secs = mins * 60; if (reason) body.reason = reason;
  try {
    await api('/bans', { method: 'POST', body: JSON.stringify(body) });
    showMsg(permanent ? `已永久封禁 ${ip}` : `已封禁 ${ip}（${mins} 分钟）`);
    document.getElementById('ban-ip').value = ''; document.getElementById('ban-reason').value = '';
    loadBans();
  } catch (e) { showMsg('封禁失败：' + e.message, 'error'); }
}
async function banForever(ip) {
  const ok = await uiConfirm(`将 ${ip} 改为永久封禁？之后只能手动解封。`, { title: '永久封禁', okText: '确认', danger: true });
  if (!ok) return;
  try { await api('/bans', { method: 'POST', body: JSON.stringify({ ip, permanent: true }) }); showMsg(`已永久封禁 ${ip}`); loadBans(); }
  catch (e) { showMsg('操作失败：' + e.message, 'error'); }
}
async function unban(ip) {
  const ok = await uiConfirm(`确定解封 ${ip}？`, { title: '解除封禁', okText: '解封' });
  if (!ok) return;
  try { await api('/bans/' + encodeURIComponent(ip), { method: 'DELETE' }); showMsg(`已解封 ${ip}`); loadBans(); }
  catch (e) { showMsg('解封失败：' + e.message, 'error'); }
}

// ==================== 3. Logs ====================
async function loadLogs() {
  await ensureAppNames();
  const view = document.getElementById('logview'), meta = document.getElementById('log-meta');
  const kind = document.getElementById('log-kind').value, app = document.getElementById('log-app').value;
  const q = document.getElementById('log-q').value.trim(), limit = document.getElementById('log-limit').value;
  document.getElementById('log-app').disabled = kind === 'error';
  view.innerHTML = '<div class="empty">加载中…</div>';
  try {
    const params = new URLSearchParams({ kind, limit });
    if (q) params.set('q', q); if (app && kind !== 'error') params.set('app', app);
    const res = await api('/logs?' + params);
    const sel = document.getElementById('log-app');
    const names = Array.isArray(res.apps) ? res.apps : Object.keys(res.apps || {});
    sel.innerHTML = '<option value="">全部应用（聚合）</option>' + names.map(id => `<option value="${esc(id)}" ${id === app ? 'selected' : ''}>${esc(appLabel(id))}</option>`).join('');
    meta.textContent = res.file ? `${app ? appLabel(app) : '全部应用'} · ${res.file} · 匹配 ${res.total} 条 · 显示 ${res.lines.length} 条` : '暂无日志文件';
    const rows = res.lines.map(l => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean);
    view.innerHTML = rows.length ? renderLogTable(kind, rows) : '<div class="empty">没有匹配的日志</div>';
  } catch (e) { view.innerHTML = `<div class="empty">加载失败：${esc(e.message)}</div>`; meta.textContent = ''; }
}
function renderLogTable(kind, rows) {
  if (kind === 'access') {
    return `<table class="logtable"><thead><tr><th>时间</th><th>方法</th><th>主机 / 路径</th><th>状态</th><th>上游</th><th class="num">耗时</th><th>来源 IP</th><th>说明</th><th>ID</th></tr></thead>
      <tbody>${rows.map((o, i) => {
        const f = o.fields || {}, st = f.status ?? 0, id = `acc-${i}`;
        const note = [f.acl && f.acl !== '-' ? f.acl : '', f.rules || ''].filter(Boolean).join(' · ');
        return `<tr onclick="toggleRaw('${id}')"><td class="mono muted nowrap">${timeOnly(o.timestamp)}</td><td>${esc(f.method || '')}</td>
          <td class="mono"><div class="muted" style="font-size:11px">${esc(f.host || '—')}</div><div>${esc(f.path || '')}${f.query ? '?' + esc(f.query) : ''}</div></td>
          <td><span class="status ${statusCls(st)}">${st || '—'}</span></td><td class="mono muted">${esc(f.upstream || '—')}</td>
          <td class="num">${f.latency_us ? f.latency_us + ' μs' : '—'}</td><td class="mono nowrap">${esc(f.client_ip || '—')}</td>
          <td class="mono">${esc(note || '—')}</td><td class="mono req">${esc(f.req || '')}</td></tr>
          <tr class="rawrow hidden" id="raw-${id}"><td colspan="9"><pre>${esc(JSON.stringify(o, null, 2))}</pre></td></tr>`;
      }).join('')}</tbody></table>`;
  }
  if (kind === 'upstream') {
    return `<table class="logtable"><thead><tr><th>时间</th><th>上游</th><th>状态</th><th class="num">耗时</th><th>备份</th><th>错误</th><th>ID</th></tr></thead>
      <tbody>${rows.map((o, i) => {
        const f = o.fields || {}, st = f.status ?? 0, id = `up-${i}`;
        return `<tr onclick="toggleRaw('${id}')"><td class="mono muted nowrap">${timeOnly(o.timestamp)}</td><td class="mono">${esc(f.upstream || '—')}</td>
          <td><span class="status ${statusCls(st)}">${st || '—'}</span></td><td class="num">${f.latency_us ? f.latency_us + ' μs' : '—'}</td>
          <td>${f.backup ? '<span class="tag log">备份</span>' : '—'}</td><td class="mono" style="color:var(--danger)">${esc(f.error || '')}</td>
          <td class="mono req">${esc(f.req || '')}</td></tr>
          <tr class="rawrow hidden" id="raw-${id}"><td colspan="7"><pre>${esc(JSON.stringify(o, null, 2))}</pre></td></tr>`;
      }).join('')}</tbody></table>`;
  }
  if (kind === 'security') {
    return `<table class="logtable"><thead><tr><th>时间</th><th>事件</th><th>来源 IP</th><th>规则</th><th class="num">分数</th><th>应用</th><th>ID</th></tr></thead>
      <tbody>${rows.map((o, i) => {
        const f = o.fields || {}, id = `sec-${i}`, isBan = (f.message || '').includes('封禁');
        return `<tr onclick="toggleRaw('${id}')"><td class="mono muted nowrap">${timeOnly(o.timestamp)}</td>
          <td><span class="tag ${isBan ? 'deny' : 'log'}">${isBan ? '封禁' : '检测'}</span> ${esc(f.message || '')}</td>
          <td class="mono">${esc(f.client_ip || '—')}</td><td class="mono">${esc(f.rules ? String(f.rules).replace(/[\[\]"]/g, '') : '—')}</td>
          <td class="num">${f.score ?? '—'}</td><td>${esc(f.app || '—')}</td><td class="mono req">${esc(f.req || '')}</td></tr>
          <tr class="rawrow hidden" id="raw-${id}"><td colspan="7"><pre>${esc(JSON.stringify(o, null, 2))}</pre></td></tr>`;
      }).join('')}</tbody></table>`;
  }
  return `<table class="logtable"><thead><tr><th>时间</th><th>级别</th><th>消息</th><th>ID</th></tr></thead>
    <tbody>${rows.map((o, i) => {
      const f = o.fields || {}, id = `gen-${i}`, lvl = o.level || '';
      return `<tr onclick="toggleRaw('${id}')"><td class="mono muted nowrap">${fullTime(o.timestamp)}</td>
        <td><span class="tag ${lvl === 'ERROR' ? 'deny' : 'log'}">${esc(lvl)}</span></td><td>${esc(f.message || '')}</td>
        <td class="mono req">${esc(f.req || '')}</td></tr>
        <tr class="rawrow hidden" id="raw-${id}"><td colspan="4"><pre>${esc(JSON.stringify(o, null, 2))}</pre></td></tr>`;
    }).join('')}</tbody></table>`;
}

// ==================== 4. System Settings ====================
const SYSTEM = { tab: 'protect', cache: null };
const toggleSelect = (id, val) => `<select id="${id}">
  <option value="" ${!val ? 'selected' : ''}>跟随预设</option>
  <option value="off" ${val === 'off' ? 'selected' : ''}>关闭</option>
  <option value="monitor" ${val === 'monitor' ? 'selected' : ''}>仅记录</option>
  <option value="block" ${val === 'block' ? 'selected' : ''}>拦截</option></select>`;

const REALIP_PRESET_HEADERS = {
  cloudflare: 'CF-Connecting-IP, True-Client-IP, X-Forwarded-For',
  'aliyun-cdn': 'Ali-Cdn-Real-Ip, X-Forwarded-For',
  'tencent-cdn': 'X-Real-IP, X-Forwarded-For',
  cloudfront: 'CloudFront-Viewer-Address, X-Forwarded-For',
  frp: 'X-Forwarded-For, X-Real-IP',
};
function onRealIpPresetChange() {
  const h = REALIP_PRESET_HEADERS[document.getElementById('set-realip-preset')?.value];
  if (h) document.getElementById('set-headers').value = h;
}
function setSettingsDirty(flag) {
  dirtyState.settings = !!flag;
  const hint = document.getElementById('settings-sticky-hint');
  if (hint) hint.innerHTML = dirtyState.settings ? '<span class="dirty-dot">存在未保存的更改</span>' : '配置修改后点击保存立即热加载生效';
}

function switchSystemTab(tab) {
  SYSTEM.tab = tab;
  document.querySelectorAll('#system-tabs a').forEach(a => a.classList.toggle('active', a.dataset.systemtab === tab));
  document.querySelectorAll('.page[data-page="system"] .tab-panel').forEach(p => p.classList.toggle('active', p.dataset.systemtab === tab));
  document.getElementById('settings-sticky-bar').style.display = ['protect', 'network', 'geo'].includes(tab) ? 'flex' : 'none';
  if (['protect', 'network', 'geo'].includes(tab) && !SYSTEM.cache) loadSettings();
  if (tab === 'security') loadSecurityTab();
  if (tab === 'audit') loadAuditLogs();
  if (tab === 'leichi') loadLeichiPage();
  if (tab === 'ops') loadSystemInfo();
}
function loadSystemPage() { switchSystemTab(SYSTEM.tab || 'protect'); }

async function loadSettings(reset = false) {
  try {
    if (!SYSTEM.cache || reset) { SYSTEM.cache = await api('/settings'); renderSettings(SYSTEM.cache); }
    setSettingsDirty(false);
    if (reset) showMsg('已重置为已保存配置');
  } catch (e) { showMsg('读取设置失败：' + e.message, 'error'); }
}

function renderSettings(s) {
  const p = s.protection || {}, acl = s.acl || {}, ab = acl.auto_ban || {}, pn = acl.private_network || {};
  const ri = s.real_ip || {}, rl = s.ratelimit || {}, ch = s.challenge || {};

  document.getElementById('settings-protect').innerHTML = `
    <section class="card"><header><h2>基础防护策略</h2></header><div class="card-body">
      <div class="check-row" style="margin-top:0;margin-bottom:14px">
        <label class="check"><input type="checkbox" id="set-observe" ${p.observe_mode?.enabled ? 'checked' : ''}> 全局观察模式（只记录不拦截，建议首次上线开启）</label>
      </div>
      <div class="form-grid cols-4">
        <div class="field"><label for="set-threshold">拦截阈值（分）</label><input type="number" id="set-threshold" min="1" max="100" value="${p.block_threshold ?? 50}"></div>
        <div class="field"><label for="set-sqli">SQL 注入</label>${toggleSelect('set-sqli', p.sqli)}</div>
        <div class="field"><label for="set-xss">XSS</label>${toggleSelect('set-xss', p.xss)}</div>
        <div class="field"><label for="set-cmdi">命令注入</label>${toggleSelect('set-cmdi', p.cmdi)}</div>
        <div class="field"><label for="set-traversal">路径穿越</label>${toggleSelect('set-traversal', p.path_traversal)}</div>
      </div>
    </div></section>
    <section class="card"><header><h2>自动封禁</h2></header><div class="card-body">
      <div class="check-row" style="margin-top:0;margin-bottom:14px">
        <label class="check"><input type="checkbox" id="set-autoban" ${ab.enabled ? 'checked' : ''}> 启用自动封禁</label>
      </div>
      <div class="form-grid cols-4">
        <div class="field"><label for="set-trigger">触发分数</label><input type="number" id="set-trigger" min="1" max="500" value="${ab.trigger_score ?? 50}"></div>
        <div class="field"><label for="set-ipv6">IPv6 聚合前缀</label><input type="number" id="set-ipv6" min="0" max="128" value="${acl.ipv6_prefix_match ?? 64}"></div>
        <div class="field"><label for="set-private">内网网段策略</label><select id="set-private">
          <option value="allow" ${pn.action === 'allow' ? 'selected' : ''}>直接放行</option>
          <option value="normal" ${pn.action === 'normal' ? 'selected' : ''}>正常检测</option>
          <option value="deny" ${pn.action === 'deny' ? 'selected' : ''}>直接拒绝</option></select></div>
      </div>
      <p class="form-foot">封禁递增档位：${esc((ab.durations || []).join(' → ') || '未配置')}</p>
    </div></section>
    <section class="card"><header><h2>CC 防护（限流）与人机验证</h2></header><div class="card-body">
      <div class="check-row" style="margin-top:0;margin-bottom:14px">
        <label class="check"><input type="checkbox" id="set-rl-enabled" ${rl.enabled ? 'checked' : ''}> 启用 CC 限流（默认关闭，防止影响内网大流量传输）</label>
      </div>
      <div class="form-grid cols-4">
        <div class="field"><label for="set-rl-action">超限处置</label><select id="set-rl-action">
          <option value="block" ${rl.action === 'block' ? 'selected' : ''}>直接拒绝（429）</option>
          <option value="challenge" ${rl.action === 'challenge' ? 'selected' : ''}>人机验证</option>
          <option value="log" ${rl.action === 'log' ? 'selected' : ''}>仅记录</option></select></div>
        <div class="field"><label for="set-gqps">全局 QPS（0 不限）</label><input type="number" id="set-gqps" min="0" value="${rl.global_qps ?? 2000}"></div>
        <div class="field"><label for="set-iqps">单 IP QPS</label><input type="number" id="set-iqps" min="0" value="${rl.per_ip_qps ?? 100}"></div>
        <div class="field"><label for="set-urlqps">单 URL QPS</label><input type="number" id="set-urlqps" min="0" value="${rl.per_url_qps ?? 200}"></div>
        <div class="field"><label for="set-conn">单 IP 并发连接</label><input type="number" id="set-conn" min="0" value="${rl.per_ip_conn ?? 64}"></div>
        <div class="field"><label for="set-ch-difficulty">人机验证难度（1-8）</label><input type="number" id="set-ch-difficulty" min="1" max="8" value="${ch.difficulty ?? 4}"></div>
        <div class="field"><label for="set-ch-ttl">免验证时长（秒）</label><input type="number" id="set-ch-ttl" min="30" value="${durationToSecs(ch.ttl ?? '30m')}"></div>
        <div class="field"><label for="set-ch-risk-challenge">风险挑战阈值</label><input type="number" id="set-ch-risk-challenge" min="1" max="100" value="${ch.risk_challenge_threshold ?? 30}"></div>
        <div class="field"><label for="set-ch-risk-block">风险拦截阈值</label><input type="number" id="set-ch-risk-block" min="2" max="100" value="${ch.risk_block_threshold ?? 60}"></div>
      </div>
      <div class="check-row"><label class="check"><input type="checkbox" id="set-ch-slider" ${ch.slider ? 'checked' : ''}> 预留滑块轨迹验证开关</label></div>
    </div></section>`;

  document.getElementById('settings-network').innerHTML = `
    <section class="card"><header><h2>真实 IP 还原（CDN / 反向代理 / frp）</h2></header><div class="card-body">
      <div class="check-row" style="margin-top:0;margin-bottom:14px">
        <label class="check"><input type="checkbox" id="set-realip" ${ri.enabled ? 'checked' : ''}> 启用真实 IP 还原</label>
        <label class="check"><input type="checkbox" id="set-realip-private" ${ri.trust_private_source ? 'checked' : ''}> 私有网段来源自动可信</label>
        <label class="check"><input type="checkbox" id="set-realip-require-trusted" ${ri.require_trusted_source ? 'checked' : ''}> 拒绝不可信来源直连（防绕 CDN）</label>
        <label class="check"><input type="checkbox" id="set-realip-any" ${ri.trust_any_source ? 'checked' : ''}> 信任所有来源（不推荐）</label>
      </div>
      <div class="form-grid">
        <div class="field"><label for="set-realip-preset">CDN 预设</label><select id="set-realip-preset" onchange="onRealIpPresetChange()">
          <option value="" ${ri.preset ? '' : 'selected'}>手工配置</option>
          <option value="aliyun-cdn" ${ri.preset === 'aliyun-cdn' ? 'selected' : ''}>阿里云 CDN</option>
          <option value="tencent-cdn" ${ri.preset === 'tencent-cdn' ? 'selected' : ''}>腾讯云 CDN</option>
          <option value="cloudflare" ${ri.preset === 'cloudflare' ? 'selected' : ''}>Cloudflare</option>
          <option value="cloudfront" ${ri.preset === 'cloudfront' ? 'selected' : ''}>AWS CloudFront</option>
          <option value="frp" ${ri.preset === 'frp' ? 'selected' : ''}>frp / 本机反代</option></select></div>
        <div class="field"><label for="set-realip-untrusted">不可信来源带转发头时</label><select id="set-realip-untrusted">
          <option value="ignore" ${ri.on_untrusted_header === 'reject' ? '' : 'selected'}>忽略头部，用直连 IP</option>
          <option value="reject" ${ri.on_untrusted_header === 'reject' ? 'selected' : ''}>直接拒绝（400）</option></select></div>
        <div class="field wide"><label for="set-trusted">可信代理网段（逗号分隔）</label><input id="set-trusted" value="${esc((ri.trusted_proxies || []).join(', '))}" placeholder="127.0.0.1/32, 10.0.0.0/8"></div>
        <div class="field wide"><label>可信代理订阅组</label>
          <div class="ms" data-empty="未选择订阅组"><button type="button" class="ms-btn" onclick="msToggle(event, this)"><span>未选择订阅组</span></button><div class="ms-menu"></div><select id="set-trusted-groups" multiple hidden></select></div></div>
        <div class="field wide"><label for="set-headers">头部优先级（逗号分隔）</label><input id="set-headers" value="${esc((ri.header_priority || []).join(', '))}" placeholder="CF-Connecting-IP, Ali-Cdn-Real-Ip, X-Forwarded-For"></div>
        <div class="field"><label for="set-realip-secret-header">回源标记头名</label><input id="set-realip-secret-header" value="${esc(ri.secret_header || '')}" placeholder="X-Origin-Verify"></div>
        <div class="field"><label for="set-realip-secret">回源标记头值（留空 = 头名即密钥）</label><input id="set-realip-secret" type="password" value="${esc(ri.secret || '')}"></div>
      </div>
    </div></section>`;

  document.getElementById('settings-geo').innerHTML = `
    <section class="card"><header><h2>地理信息（GeoIP）与地图汇聚点</h2></header><div class="card-body">
      <div class="form-grid">
        <div class="field wide"><label for="set-geoip">GeoLite2-City.mmdb 路径</label>
          <div class="input-group">
            <input id="set-geoip" value="${esc(s.geoip_db || '')}" placeholder="/path/to/GeoLite2-City.mmdb（留空禁用）">
            <button type="button" class="btn" id="set-geoip-download" onclick="downloadGeoip()">一键下载默认库</button>
          </div>
          <p class="form-foot">仅在管理面统计时查询，不影响代理转发性能。</p></div>
        <div class="field wide"><label for="set-map-dest">连线地图汇聚点（纬度,经度）</label><input id="set-map-dest" value="${esc(s.map_dest || '')}" placeholder="39.9042,116.4074（留空默认北京）"></div>
      </div>
    </div></section>`;

  fillTrustedGroups(ri.trusted_proxy_groups || []);
  ['settings-protect', 'settings-network', 'settings-geo'].forEach(id => {
    const box = document.getElementById(id);
    if (box) { box.oninput = () => setSettingsDirty(true); box.onchange = () => setSettingsDirty(true); }
  });
}

async function fillTrustedGroups(selected) {
  const sel = document.getElementById('set-trusted-groups'); if (!sel) return;
  const picked = new Set(selected || []);
  let items = []; try { items = (await api('/subscriptions')).items || []; } catch { /* ignore */ }
  const groups = items.filter(i => i.kind === 'ip_list');
  sel.innerHTML = groups.length ? groups.map(g => `<option value="${esc(g.name)}"${picked.has(g.name) ? ' selected' : ''}>${esc(g.display_name)}</option>`).join('') : '<option value="" disabled>暂无 IP 组订阅</option>';
  msRender('set-trusted-groups');
}

async function saveSettings() {
  if (!SYSTEM.cache) return;
  const btn = document.getElementById('save-settings'); btn.disabled = true; btn.textContent = '保存中…';
  const num = (id) => parseInt(document.getElementById(id).value, 10) || 0;
  const list = (id) => document.getElementById(id).value.split(',').map(s => s.trim()).filter(Boolean);
  try {
    const p = { ...SYSTEM.cache.protection, observe_mode: { ...(SYSTEM.cache.protection?.observe_mode || {}), enabled: document.getElementById('set-observe').checked }, block_threshold: num('set-threshold'), sqli: document.getElementById('set-sqli').value || null, xss: document.getElementById('set-xss').value || null, cmdi: document.getElementById('set-cmdi').value || null, path_traversal: document.getElementById('set-traversal').value || null };
    const acl = { ...SYSTEM.cache.acl }; delete acl.rules;
    acl.auto_ban = { ...(acl.auto_ban || {}), enabled: document.getElementById('set-autoban').checked, trigger_score: num('set-trigger') };
    acl.ipv6_prefix_match = num('set-ipv6');
    acl.private_network = { ...(acl.private_network || {}), action: document.getElementById('set-private').value };
    const ri = { ...SYSTEM.cache.real_ip, enabled: document.getElementById('set-realip').checked, trusted_proxies: list('set-trusted'), header_priority: list('set-headers'), preset: document.getElementById('set-realip-preset').value || null, on_untrusted_header: document.getElementById('set-realip-untrusted').value, secret_header: document.getElementById('set-realip-secret-header').value.trim() || null, secret: document.getElementById('set-realip-secret').value.trim() || null, require_trusted_source: document.getElementById('set-realip-require-trusted').checked, trust_private_source: document.getElementById('set-realip-private').checked, trust_any_source: document.getElementById('set-realip-any').checked };
    const tg = document.getElementById('set-trusted-groups');
    if (tg && [...tg.options].some(o => !o.disabled)) ri.trusted_proxy_groups = [...tg.selectedOptions].map(o => o.value);
    const rl = { ...SYSTEM.cache.ratelimit, enabled: document.getElementById('set-rl-enabled').checked, action: document.getElementById('set-rl-action').value, global_qps: num('set-gqps'), per_ip_qps: num('set-iqps'), per_url_qps: num('set-urlqps'), per_ip_conn: num('set-conn') };
    const rc = Math.max(1, num('set-ch-risk-challenge'));
    const ch = { ...SYSTEM.cache.challenge, difficulty: Math.min(8, Math.max(1, num('set-ch-difficulty'))), ttl: Math.max(30, num('set-ch-ttl')) + 's', slider: document.getElementById('set-ch-slider').checked, risk_challenge_threshold: rc, risk_block_threshold: Math.max(rc + 1, num('set-ch-risk-block')) };

    await api('/settings/protection', { method: 'PUT', body: JSON.stringify(p) });
    await api('/settings/acl', { method: 'PUT', body: JSON.stringify(acl) });
    await api('/settings/real_ip', { method: 'PUT', body: JSON.stringify(ri) });
    await api('/settings/ratelimit', { method: 'PUT', body: JSON.stringify(rl) });
    await api('/settings/challenge', { method: 'PUT', body: JSON.stringify(ch) });
    await api('/settings/geoip_db', { method: 'PUT', body: JSON.stringify(document.getElementById('set-geoip').value.trim()) });
    await api('/settings/map_dest', { method: 'PUT', body: JSON.stringify(document.getElementById('set-map-dest').value.trim()) });

    SYSTEM.cache = await api('/settings');
    setSettingsDirty(false);
    showMsg('设置已保存并立即生效');
  } catch (e) { showMsg('保存失败：' + e.message, 'error'); }
  finally { btn.disabled = false; btn.textContent = '保存全部设置'; }
}

async function downloadGeoip() {
  const btn = document.getElementById('set-geoip-download'); btn.disabled = true; btn.textContent = '下载中…';
  try {
    const r = await api('/geoip/download', { method: 'POST' });
    showMsg(`地理信息库已就绪：${r.path}`);
    document.getElementById('set-geoip').value = r.path || '';
    SYSTEM.cache = await api('/settings');
  } catch (e) { showMsg('下载失败：' + e.message, 'error'); }
  finally { btn.disabled = false; btn.textContent = '一键下载默认库'; }
}

// ---------- Security, Alerts, Lockdown & Audit ----------
async function loadSecurityTab() {
  const box = document.getElementById('settings-security');
  if (!box) return;
  try {
    const [sec, notify, ld] = await Promise.all([
      api('/admin/security'),
      api('/notify'),
      api('/lockdown'),
    ]);
    const ev = notify.events || {};
    box.innerHTML = `
      <section class="card" style="${ld.enabled ? 'border-color:var(--danger)' : ''}">
        <header>
          <div>
            <h2>应急熔断（一键切断公网）</h2>
            <p class="card-sub">怀疑遭受 AI 自动化入侵或数据泄露时，立即拒绝所有非白名单流量（返回 503），保留内网/VPN 管理通道。</p>
          </div>
          <span class="tag ${ld.enabled ? 'deny' : 'allow'}">${ld.enabled ? '熔断中' : '正常'}</span>
        </header>
        <div class="card-body">
          <div class="form-grid">
            <div class="field wide"><label for="ld-cidrs">允许通行的白名单网段（逗号分隔）</label><input id="ld-cidrs" value="${esc((ld.allow_cidrs || []).join(', '))}" placeholder="10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 127.0.0.0/8"></div>
            <div class="field wide"><label for="ld-reason">熔断原因备注</label><input id="ld-reason" value="${esc(ld.reason || '')}" placeholder="例如：发现异常扫描，临时切断公网排查"></div>
          </div>
          <div class="btn-row" style="margin-top:12px">
            <button type="button" class="btn ${ld.enabled ? 'btn-primary' : 'btn-danger'}" onclick="toggleLockdown(${!ld.enabled})">${ld.enabled ? '解除熔断并恢复公网' : '立即开启应急熔断'}</button>
            <button type="button" class="btn" onclick="saveLockdownCidrs(${!!ld.enabled})">仅保存白名单网段</button>
          </div>
        </div>
      </section>

      <section class="card">
        <header>
          <div>
            <h2>控制台安全策略与会话</h2>
            <p class="card-sub">当前活跃会话数：<b>${fmtNum(sec.active_sessions || 0)}</b></p>
          </div>
          <button type="button" class="btn btn-sm btn-danger-outline" onclick="revokeAllSessions()">注销全部会话</button>
        </header>
        <div class="card-body">
          <div class="check-row" style="margin-top:0;margin-bottom:14px">
            <label class="check"><input type="checkbox" id="sec-totp-all" ${sec.require_totp_everywhere ? 'checked' : ''}> 全来源强制动态口令（含内网与 VPN，防内网横向移动；开启前请确保已绑定 TOTP）</label>
          </div>
          <div class="form-grid cols-3">
            <div class="field"><label for="sec-ttl">会话绝对有效期（小时）</label><input type="number" id="sec-ttl" min="1" max="720" value="${Math.max(1, Math.round((sec.session_ttl_secs || 86400) / 3600))}"></div>
            <div class="field"><label for="sec-idle">会话空闲超时（分钟，0 不限）</label><input type="number" id="sec-idle" min="0" max="10080" value="${Math.round((sec.session_idle_secs || 0) / 60)}"></div>
            <div class="field wide"><label for="sec-token-cidrs">API Token 允许来源网段（逗号分隔，留空不限）</label><input id="sec-token-cidrs" value="${esc((sec.api_token_allowed_cidrs || []).join(', '))}" placeholder="例如仅允许 Certd：10.0.0.14/32"></div>
          </div>
          <div class="btn-row" style="margin-top:12px">
            <button type="button" class="btn btn-primary" onclick="saveAdminSecurity()">保存安全策略</button>
          </div>
        </div>
      </section>

      <section class="card">
        <header>
          <div>
            <h2>实时告警通知</h2>
            <p class="card-sub">内置去重限频窗口，防止扫描风暴刷屏；秘钥字段已脱敏，留空保留原值。</p>
          </div>
          <div class="btn-row">
            <button type="button" class="btn btn-sm" onclick="sendTestNotify()">发送测试告警</button>
            <button type="button" class="btn btn-sm btn-primary" onclick="saveNotifySettings()">保存告警配置</button>
          </div>
        </header>
        <div class="card-body">
          <div class="check-row" style="margin-top:0;margin-bottom:14px">
            <label class="check"><input type="checkbox" id="nf-enabled" ${notify.enabled ? 'checked' : ''}> 启用实时告警推送</label>
          </div>
          <div class="form-grid cols-4">
            <div class="field"><label for="nf-channel">通知渠道</label><select id="nf-channel" onchange="onNotifyChannelChange()">
              <option value="webhook" ${notify.channel === 'webhook' ? 'selected' : ''}>通用 Webhook (JSON)</option>
              <option value="wecom" ${notify.channel === 'wecom' ? 'selected' : ''}>企业微信机器人</option>
              <option value="dingtalk" ${notify.channel === 'dingtalk' ? 'selected' : ''}>钉钉机器人</option>
              <option value="telegram" ${notify.channel === 'telegram' ? 'selected' : ''}>Telegram Bot</option>
            </select></div>
            <div class="field"><label for="nf-severity">最低告警级别</label><select id="nf-severity">
              <option value="critical" ${notify.min_severity === 'critical' ? 'selected' : ''}>仅严重（Critical）</option>
              <option value="high" ${notify.min_severity === 'high' ? 'selected' : ''}>高危及以上（High+）</option>
              <option value="info" ${notify.min_severity === 'info' ? 'selected' : ''}>全部（Info+）</option>
            </select></div>
            <div class="field"><label for="nf-dedup">去重窗口（秒）</label><input type="number" id="nf-dedup" min="10" max="86400" value="${notify.dedup_window_secs ?? 300}"></div>
          </div>
          <div id="nf-webhook-fields" class="form-grid" style="margin-top:12px">
            <div class="field wide"><label for="nf-url">Webhook 地址 ${notify.webhook_url_set ? `<span class="muted">（已配置：${esc(notify.webhook_url_masked)}）</span>` : ''}</label><input id="nf-url" type="password" placeholder="${notify.webhook_url_set ? '留空保留已保存地址' : 'https://...'}"></div>
            <div class="field"><label for="nf-hdr-name">自定义请求头名（可选）</label><input id="nf-hdr-name" value="${esc(notify.secret_header_name || '')}" placeholder="Authorization 或 X-Webhook-Secret"></div>
            <div class="field"><label for="nf-hdr-val">自定义请求头值 ${notify.secret_header_value_set ? '<span class="muted">（已配置）</span>' : ''}</label><input id="nf-hdr-val" type="password" placeholder="${notify.secret_header_value_set ? '留空保留已保存值' : ''}"></div>
          </div>
          <div id="nf-tg-fields" class="form-grid" style="margin-top:12px">
            <div class="field"><label for="nf-tg-token">Telegram Bot Token ${notify.telegram_bot_token_set ? '<span class="muted">（已配置）</span>' : ''}</label><input id="nf-tg-token" type="password" placeholder="${notify.telegram_bot_token_set ? '留空保留已保存 Token' : '123456:ABC...'}"></div>
            <div class="field"><label for="nf-tg-chat">Telegram Chat ID</label><input id="nf-tg-chat" value="${esc(notify.telegram_chat_id || '')}" placeholder="-1001234567890"></div>
          </div>
          <div class="check-row" style="margin-top:14px;flex-wrap:wrap">
            <label class="check"><input type="checkbox" id="nf-ev-lockout" ${ev.login_failure_lockout !== false ? 'checked' : ''}> 登录爆破锁定</label>
            <label class="check"><input type="checkbox" id="nf-ev-newip" ${ev.login_new_ip !== false ? 'checked' : ''}> 新 IP / 公网登录</label>
            <label class="check"><input type="checkbox" id="nf-ev-token" ${ev.auth_token_failure !== false ? 'checked' : ''}> API Token 失败</label>
            <label class="check"><input type="checkbox" id="nf-ev-config" ${ev.config_change !== false ? 'checked' : ''}> 关键配置变更</label>
            <label class="check"><input type="checkbox" id="nf-ev-tamper" ${ev.tamper_alert !== false ? 'checked' : ''}> 防篡改告警</label>
            <label class="check"><input type="checkbox" id="nf-ev-ban" ${ev.ban_spike !== false ? 'checked' : ''}> 封禁突增</label>
            <label class="check"><input type="checkbox" id="nf-ev-lockdown" ${ev.lockdown_toggle !== false ? 'checked' : ''}> 应急熔断切换</label>
          </div>
        </div>
      </section>`;
    onNotifyChannelChange();
  } catch (e) { box.innerHTML = `<div class="empty">加载失败：${esc(e.message)}</div>`; }
}

function onNotifyChannelChange() {
  const ch = document.getElementById('nf-channel')?.value || 'webhook';
  const wh = document.getElementById('nf-webhook-fields');
  const tg = document.getElementById('nf-tg-fields');
  if (wh) wh.style.display = ch === 'telegram' ? 'none' : '';
  if (tg) tg.style.display = ch === 'telegram' ? '' : 'none';
}

function collectNotifyPayload() {
  return {
    enabled: !!document.getElementById('nf-enabled')?.checked,
    channel: document.getElementById('nf-channel')?.value || 'webhook',
    webhook_url: document.getElementById('nf-url')?.value.trim() || '',
    telegram_bot_token: document.getElementById('nf-tg-token')?.value.trim() || '',
    telegram_chat_id: document.getElementById('nf-tg-chat')?.value.trim() || '',
    secret_header_name: document.getElementById('nf-hdr-name')?.value.trim() || '',
    secret_header_value: document.getElementById('nf-hdr-val')?.value.trim() || '',
    dedup_window_secs: parseInt(document.getElementById('nf-dedup')?.value || '300', 10) || 300,
    min_severity: document.getElementById('nf-severity')?.value || 'high',
    events: {
      login_failure_lockout: !!document.getElementById('nf-ev-lockout')?.checked,
      login_new_ip: !!document.getElementById('nf-ev-newip')?.checked,
      auth_token_failure: !!document.getElementById('nf-ev-token')?.checked,
      config_change: !!document.getElementById('nf-ev-config')?.checked,
      tamper_alert: !!document.getElementById('nf-ev-tamper')?.checked,
      ban_spike: !!document.getElementById('nf-ev-ban')?.checked,
      lockdown_toggle: !!document.getElementById('nf-ev-lockdown')?.checked,
    },
  };
}

async function saveNotifySettings() {
  try {
    await api('/notify', { method: 'PUT', body: JSON.stringify(collectNotifyPayload()) });
    showMsg('告警配置已保存');
    loadSecurityTab();
  } catch (e) { showMsg('保存告警配置失败：' + e.message, 'error'); }
}

async function sendTestNotify() {
  try {
    await api('/notify/test', { method: 'POST', body: JSON.stringify(collectNotifyPayload()) });
    showMsg('测试告警已发送，请检查接收端');
  } catch (e) { showMsg('测试发送失败：' + e.message, 'error'); }
}

async function saveAdminSecurity() {
  const ttlHours = parseInt(document.getElementById('sec-ttl')?.value || '24', 10) || 24;
  const idleMins = parseInt(document.getElementById('sec-idle')?.value || '120', 10) || 0;
  const cidrs = (document.getElementById('sec-token-cidrs')?.value || '').split(',').map(s => s.trim()).filter(Boolean);
  const payload = {
    require_totp_everywhere: !!document.getElementById('sec-totp-all')?.checked,
    session_ttl_secs: ttlHours * 3600,
    session_idle_secs: idleMins > 0 ? idleMins * 60 : 0,
    api_token_allowed_cidrs: cidrs,
  };
  try {
    await api('/admin/security', { method: 'PUT', body: JSON.stringify(payload) });
    showMsg('控制台安全策略已保存');
    loadSecurityTab();
  } catch (e) { showMsg('保存失败：' + e.message, 'error'); }
}

async function revokeAllSessions() {
  const ok = await uiConfirm('将注销包括当前浏览器在内的全部活跃会话，需重新登录。确认继续？', { title: '注销全部会话', okText: '确认注销', danger: true });
  if (!ok) return;
  try {
    await api('/logout-all', { method: 'POST' });
    localStorage.removeItem(TOKEN_KEY);
    location.reload();
  } catch (e) { showMsg('操作失败：' + e.message, 'error'); }
}

async function toggleLockdown(enable) {
  const cidrs = (document.getElementById('ld-cidrs')?.value || '').split(',').map(s => s.trim()).filter(Boolean);
  const reason = document.getElementById('ld-reason')?.value.trim() || '';
  const msg = enable
    ? '开启后所有非白名单/非 VPN 流量将立即收到 503，确定开启应急熔断？'
    : '确认解除应急熔断并恢复正常公网访问？';
  const ok = await uiConfirm(msg, { title: enable ? '开启应急熔断' : '解除应急熔断', okText: enable ? '确认熔断' : '恢复访问', danger: enable });
  if (!ok) return;
  try {
    await api('/lockdown', { method: 'POST', body: JSON.stringify({ enabled: enable, allow_cidrs: cidrs, reason }) });
    showMsg(enable ? '应急熔断已开启' : '应急熔断已解除');
    if (typeof refreshLockdownStatus === 'function') refreshLockdownStatus();
    loadSecurityTab();
  } catch (e) { showMsg('熔断切换失败：' + e.message, 'error'); }
}

async function saveLockdownCidrs(enabled) {
  const cidrs = (document.getElementById('ld-cidrs')?.value || '').split(',').map(s => s.trim()).filter(Boolean);
  const reason = document.getElementById('ld-reason')?.value.trim() || '';
  try {
    await api('/lockdown', { method: 'POST', body: JSON.stringify({ enabled, allow_cidrs: cidrs, reason }) });
    showMsg('熔断白名单网段已保存');
    loadSecurityTab();
  } catch (e) { showMsg('保存失败：' + e.message, 'error'); }
}

async function loadAuditLogs() {
  const el = document.getElementById('audit-list');
  if (!el) return;
  const result = document.getElementById('audit-result')?.value || '';
  const q = document.getElementById('audit-q')?.value.trim() || '';
  const params = new URLSearchParams({ limit: '200' });
  if (result) params.set('result', result);
  if (q) params.set('q', q);
  try {
    const res = await api('/audit-logs?' + params);
    const rows = res.items || [];
    if (!rows.length) { el.innerHTML = '<div class="empty">暂无审计记录</div>'; return; }
    el.innerHTML = `<table>
      <thead><tr><th>时间</th><th>操作者</th><th>来源 IP</th><th>动作</th><th>目标</th><th>结果</th><th>详情</th></tr></thead>
      <tbody>${rows.map(r => `<tr>
        <td class="mono muted nowrap">${esc(fmtTime(r.ts))}</td>
        <td>${esc(r.actor || '—')}</td>
        <td class="mono">${esc(r.source_ip || '—')}</td>
        <td><code>${esc(r.action)}</code></td>
        <td class="mono">${esc(r.target || '—')}</td>
        <td><span class="tag ${r.result === 'ok' ? 'allow' : 'deny'}">${esc(r.result)}</span></td>
        <td>${esc(r.detail || '')}</td>
      </tr>`).join('')}</tbody></table>`;
  } catch (e) { el.innerHTML = `<div class="empty">加载失败：${esc(e.message)}</div>`; }
}

// ---------- System Info & Backup ----------
const sysField = (label, value) => `<div><span>${esc(label)}</span><b>${value}</b></div>`;
async function loadSystemInfo() {
  const el = document.getElementById('system-info'); if (!el) return;
  try {
    const s = await api('/system/info');
    el.innerHTML = `<div class="sys-info-grid">
      ${sysField('版本', `<code>${esc(s.version)}</code>`)}
      ${sysField('进程 PID', `<code>${s.pid}</code>`)}
      ${sysField('启动时间', esc(fmtTime(s.started_at)))}
      ${sysField('已运行', esc(fmtDuration(s.uptime_secs || 0)))}
      ${sysField('防护应用', fmtNum(s.apps))}
      ${sysField('检测规则', fmtNum(s.detection_rules))}
      ${sysField('ACL 规则', fmtNum(s.acl_rules))}
      ${sysField('自定义规则', fmtNum(s.custom_rules))}
      ${sysField('上游节点', fmtNum(s.upstreams))}
      ${sysField('事件总数', fmtNum(s.events))}
      ${sysField('当前封禁', fmtNum(s.active_bans))}
      ${sysField('Worker 线程', s.workers ? String(s.workers) : '自动')}
    </div>`;
    const rows = [...(s.listen || []).map(a => ({ kind: 'HTTP', addr: a })), ...(s.tls_listen || []).map(a => ({ kind: 'HTTPS', addr: a }))];
    document.getElementById('system-listen').innerHTML = rows.length ? `<table><thead><tr><th>协议</th><th>监听地址</th></tr></thead><tbody>${rows.map(r => `<tr><td><span class="tag acc">${r.kind}</span></td><td><code>${esc(r.addr)}</code></td></tr>`).join('')}</tbody></table>` : '<div class="empty">未配置监听地址</div>';
    document.getElementById('sys-admin-listen').value = s.admin_listen || '';
  } catch (e) { el.innerHTML = `<div class="empty">加载失败：${esc(e.message)}</div>`; }
}
function downloadBackup() { download('/api/system/backup', 'homewaf.db'); }
async function pruneEvents() {
  const days = parseInt(document.getElementById('sys-prune-days').value || '30', 10);
  if (!days || days < 1) return showMsg('请输入有效的保留天数', 'error');
  const ok = await uiConfirm(`将永久删除 ${days} 天之前的全部安全事件记录，确定继续？`, { title: '清理过期事件', okText: '确认清理', danger: true });
  if (!ok) return;
  try { const res = await api('/system/prune', { method: 'POST', body: JSON.stringify({ days }) }); showMsg(`已清理 ${res.removed} 条过期事件`); loadSystemInfo(); }
  catch (e) { showMsg('清理失败：' + e.message, 'error'); }
}

// ---------- SafeLine / Leichi Sync ----------
async function loadLeichiPage() {
  try {
    const cfg = await api('/leichi/config');
    const urlEl = document.getElementById('leichi-url'), tokenEl = document.getElementById('leichi-token');
    if (urlEl && !urlEl.value) urlEl.value = cfg.url || 'https://10.0.0.14:9443';
    if (tokenEl && !tokenEl.value) tokenEl.value = cfg.token || '';
    renderLeichiReport(cfg.last);
  } catch (e) { showMsg('读取雷池配置失败：' + e.message, 'error'); }
}
const leichiStat = (label, s) => sysField(label, s ? `${s.imported}/${s.total}${s.skipped ? `（跳过 ${s.skipped}）` : ''}` : '—');
function renderLeichiReport(r) {
  const el = document.getElementById('leichi-report'); if (!el) return;
  if (!r || (!r.apps && !r.rules)) { el.innerHTML = '<div class="empty">尚未同步</div>'; return; }
  const items = (r.items || []).slice(0, 100), warnings = r.warnings || [];
  el.innerHTML = `<div class="card-body" style="border-top:1px solid var(--border)"><div class="sys-info-grid">
    ${sysField('数据源', `<code>${esc(r.source || '—')}</code>`)}
    ${sysField('模式', r.preview ? '预览（未写库）' : '已写入并热重载')}
    ${sysField('耗时', `${fmtNum(r.duration_ms || 0)} ms`)}
    ${leichiStat('应用', r.apps)}${leichiStat('规则', r.rules)}${leichiStat('证书', r.certs)}${leichiStat('IP 组订阅', r.ip_groups)}
  </div></div>
  ${items.length ? `<div class="table-wrap"><table><thead><tr><th>同步明细</th></tr></thead><tbody>${items.map(i => `<tr><td>${esc(i)}</td></tr>`).join('')}</tbody></table></div>` : ''}
  ${warnings.length ? `<div class="vh-warn"><b>警告 ${warnings.length} 条：</b>${warnings.map(w => esc(w)).join('；')}</div>` : ''}`;
}
async function runLeichiSync(preview) {
  const url = document.getElementById('leichi-url').value.trim(), token = document.getElementById('leichi-token').value.trim();
  if (!url || !token) return showMsg('请先填写雷池地址与 API Token', 'error');
  document.getElementById('leichi-report').innerHTML = `<div class="empty">${preview ? '正在生成预览…' : '正在同步…'}</div>`;
  try {
    const r = await api('/leichi/sync', { method: 'POST', body: JSON.stringify({ url, token, preview: !!preview }) });
    renderLeichiReport(r); showMsg(preview ? '预览完成' : `同步完成：应用 ${r.apps.imported} 个、规则 ${r.rules.imported} 条`);
  } catch (e) { document.getElementById('leichi-report').innerHTML = `<div class="empty">同步失败：${esc(e.message)}</div>`; showMsg('同步失败', 'error'); }
}

document.addEventListener('DOMContentLoaded', () => {
  document.getElementById('system-tabs')?.addEventListener('click', (e) => {
    const a = e.target.closest('a[data-systemtab]'); if (a) switchSystemTab(a.dataset.systemtab);
  });
});
