/* ============================================================================
   HomeWAF Console — Domain Vhosts, Protected Apps & SSL Certificates
   ========================================================================== */

let vhostCache = null;
let appsCache = [];
let appsViewMode = 'cards';
let currentApp = null;
let appDetailTab = 'basicInfo';
let appDetailNew = false;
let appDetailStats = null;
let appDetailHealth = [];
let certsCache = [];

const certStateLabel = (s) => ({ exact: '精确证书', wildcard: '通配证书', default: '默认证书', none: '缺证书' }[s] || s);
const certStateTag = (s) => ({ exact: 'allow', wildcard: 'allow', default: 'warn', none: 'deny' }[s] || '');
const accessModeLabel = (m) => ({ proxy: '反向代理', static: '静态站点', redirect: '重定向' }[m] || '反向代理');
const appObserve = (a) => a?.policy?.observe_mode?.enabled === true;
const appFeatures = (a) => ({ attack: true, cc: true, bot: false, challenge: false, auth: false, ...(a?.features || {}) });
const featureLabel = (k) => ({ attack: '攻击防护', cc: 'CC 防护', bot: 'BOT 防护', challenge: '人机验证' }[k] || k);

function splitUpstream(u) {
  let addr = (u?.addr || '').trim();
  let scheme = u?.scheme || 'http';
  let port = u?.port ?? '';
  const m = addr.match(/^([a-z]+):\/\/(.*)$/i);
  if (m) { scheme = m[1].toLowerCase(); addr = m[2]; }
  const idx = addr.lastIndexOf(':');
  if (idx > 0 && /^\d+$/.test(addr.slice(idx + 1))) {
    if (!port) port = addr.slice(idx + 1);
    addr = addr.slice(0, idx);
  }
  return { addr, port, scheme };
}
function upstreamKey(u) {
  const p = splitUpstream(u);
  return `${p.addr.toLowerCase()}|${p.port === '' || p.port == null ? '' : p.port}|${p.scheme}`;
}

function vhostPortCounts() {
  const out = {};
  (vhostCache?.groups || []).forEach(g => {
    if (g.port !== 'any') out[g.port] = { count: g.domains.length, protocol: g.protocol };
  });
  return out;
}

async function loadVhosts() {
  try {
    vhostCache = await api('/vhosts');
    return vhostCache;
  } catch { return null; }
}

// ==================== 1. Domain Vhosts Page ====================
async function loadVhostsPage() {
  const box = document.getElementById('vh-groups');
  if (box) box.innerHTML = '<div class="card"><div class="empty">加载中…</div></div>';
  const d = await loadVhosts();
  if (!d) {
    if (box) box.innerHTML = '<div class="card"><div class="empty">加载域名转发信息失败</div></div>';
    return;
  }
  const s = d.summary || {};
  renderKpis(document.getElementById('vh-kpis'), [
    { label: '接入域名', value: s.domains || 0, cls: 'acc', sub: `${fmtNum(s.enabled_apps || 0)} 个启用应用` },
    { label: '监听端口', value: s.ports || 0, sub: `${fmtNum(s.shared_ports || 0)} 个共端口多域` },
    { label: '单端口最多域名', value: s.max_domains_per_port || 0, sub: '按 Host / SNI 自动分流' },
    { label: '可用证书', value: s.cert_count || 0, cls: (s.cert_count || 0) > 0 ? 'ok' : 'warn', sub: s.has_sni ? 'SNI 多证书已启用' : '暂未挂载 SNI 证书' },
  ]);

  const portSel = document.getElementById('vh-port-filter');
  if (portSel) {
    const prev = portSel.value;
    portSel.innerHTML = '<option value="">全部端口</option>' +
      (d.groups || []).map(g => `<option value="${esc(g.port)}">${g.port === 'any' ? '任意端口' : ':' + esc(g.port)}（${g.domains.length}）</option>`).join('');
    if (prev) portSel.value = prev;
  }
  renderVhostsPage();
}

function renderVhostsPage() {
  const box = document.getElementById('vh-groups');
  if (!box || !vhostCache) return;
  const q = (document.getElementById('vh-q')?.value || '').trim().toLowerCase();
  const portFilter = document.getElementById('vh-port-filter')?.value || '';
  const groups = (vhostCache.groups || []).filter(g => !portFilter || g.port === portFilter);

  const html = groups.map(g => {
    const rows = (g.domains || []).filter(e => !q ||
      [e.host, e.app_name, e.app_id, e.upstream].filter(Boolean).join(' ').toLowerCase().includes(q));
    if (!rows.length && q) return '';
    const title = g.port === 'any' ? '任意端口（未指定）' : `端口 :${g.port}`;
    return `<section class="card">
      <header>
        <div class="vh-group-meta">
          <h2>${esc(title)}</h2>
          <span class="tag acc">${esc(g.kind)}</span>
          <span class="tag">${esc(g.protocol)}</span>
          <span class="muted">${rows.length} 个域名</span>
        </div>
        ${g.port !== 'any' ? `<button type="button" class="btn btn-sm" onclick="openForwardModal({ports:'${esc(g.port)}'})">+ 在此端口添加</button>` : ''}
      </header>
      ${g.tls_warning ? `<div class="vh-warn">${esc(g.tls_warning)}</div>` : ''}
      ${!g.expanded_any && g.reachable_any > 0 ? `<div class="vh-warn" style="background:var(--info-bg);color:var(--text-2);border-color:var(--border)">另有 ${g.reachable_any} 个「任意端口」域名也可通过此端口访问。</div>` : ''}
      <div class="table-wrap">${rows.length ? `<table>
        <thead><tr><th>域名</th><th>类型</th><th>所属应用</th><th>转发目标</th><th>证书状态</th><th style="width:180px">操作</th></tr></thead>
        <tbody>${rows.map(e => `<tr>
          <td><code class="mono">${esc(e.host)}</code></td>
          <td><span class="tag">${esc(e.host_kind)}</span></td>
          <td><a href="#" onclick="event.preventDefault();gotoPage('apps');setTimeout(()=>openAppDetail('${esc(e.app_id)}','forwardingRule'),30)">${esc(e.app_name || e.app_id)}</a>
            <div class="cell-sub">${esc(accessModeLabel(e.access_mode))}${e.routes ? ` · ${e.routes} 条路由` : ''}</div></td>
          <td><code class="mono">${esc(e.upstream || '—')}</code>
            ${e.dedicated_upstream ? '<div class="cell-sub"><span class="tag acc">域名专属</span></div>' : '<div class="cell-sub">跟随应用默认</div>'}</td>
          <td><span class="tag ${certStateTag(e.cert_state)}" title="${esc(e.cert || '')}">${esc(certStateLabel(e.cert_state))}</span></td>
          <td class="nowrap">
            <button type="button" class="btn btn-sm" onclick="openForwardModal({host:'${esc(e.host)}',upstream:'${esc(e.dedicated_upstream ? e.upstream : '')}',app_id:'${esc(e.app_id)}',ports:'${esc((e.listen_ports || []).join(', '))}'})">编辑</button>
            <button type="button" class="btn btn-sm btn-danger" onclick="deleteDomainForward('${esc(e.host)}')">摘除</button>
          </td>
        </tr>`).join('')}</tbody></table>` : '<div class="empty">该端口下暂无域名</div>'}</div>
    </section>`;
  }).filter(Boolean).join('');

  box.innerHTML = html || '<div class="card"><div class="empty">没有匹配的域名转发规则</div></div>';
}

function openForwardModal(preset = {}) {
  document.getElementById('fwd-modal-title').textContent = preset.host ? '编辑域名转发' : '快速添加域名转发';
  document.getElementById('fwd-host').value = preset.host || '';
  document.getElementById('fwd-host').readOnly = !!preset.host;
  document.getElementById('fwd-upstream').value = preset.upstream || '';
  document.getElementById('fwd-ports').value = preset.ports || '';
  document.getElementById('fwd-app-id').value = preset.app_id || '';
  document.getElementById('fwd-modal').classList.add('show');
  setTimeout(() => document.getElementById(preset.host ? 'fwd-upstream' : 'fwd-host')?.focus(), 30);
}
function closeForwardModal() {
  document.getElementById('fwd-modal').classList.remove('show');
}

async function submitForwardModal(ev) {
  ev.preventDefault();
  const host = document.getElementById('fwd-host').value.trim();
  const upstream = document.getElementById('fwd-upstream').value.trim();
  const ports = document.getElementById('fwd-ports').value.split(',').map(s => parseInt(s.trim(), 10)).filter(n => n > 0 && n <= 65535);
  const app_id = document.getElementById('fwd-app-id').value.trim();
  if (!host) return showMsg('请输入域名', 'error');
  const btn = document.getElementById('fwd-submit');
  btn.disabled = true; btn.textContent = '保存中…';
  try {
    await api('/vhosts/forward', { method: 'POST', body: JSON.stringify({ app_id, host, upstream, listen_ports: ports }) });
    showMsg(`域名转发已生效：${host}`);
    closeForwardModal();
    if (currentPage === 'vhosts') loadVhostsPage();
    else if (currentPage === 'overview') loadOverview();
    else if (currentPage === 'apps') loadApps();
  } catch (e) {
    showMsg('保存失败：' + e.message, 'error');
  } finally {
    btn.disabled = false; btn.textContent = '保存并生效';
  }
}

async function deleteDomainForward(host) {
  const ok = await uiConfirm(`将域名 ${host} 从 WAF 摘除？若所属应用只有这一个域名，整个应用也会一并删除。`, { title: '摘除域名转发', okText: '摘除', danger: true });
  if (!ok) return;
  try {
    await api('/vhosts/forward/delete', { method: 'POST', body: JSON.stringify({ host }) });
    showMsg(`已摘除 ${host}`);
    loadVhostsPage();
  } catch (e) {
    showMsg('摘除失败：' + e.message, 'error');
  }
}

// ==================== 2. Protected Apps Page ====================
function targetSummary(a) {
  if (a.access_mode === 'static') return `<code>${esc(a.static_site?.root || '—')}</code>`;
  if (a.access_mode === 'redirect') return `<code>${esc(a.redirect?.target || '—')}</code>`;
  return (a.upstreams || []).map(u => {
    const p = splitUpstream(u);
    return `<code>${esc(p.port ? `${p.addr}:${p.port}` : p.addr)}</code>`;
  }).join(' ') || '—';
}

async function loadApps() {
  const el = document.getElementById('apps');
  if (!el) return;
  try {
    await Promise.all([ensureCerts(true), loadVhosts()]);
    appsCache = await api('/apps');
    appNames = Object.fromEntries((appsCache || []).map(a => [a.id, a.name || a.id]));
    renderAppList();
  } catch (e) {
    el.innerHTML = `<div class="card"><div class="empty">加载失败：${esc(e.message)}</div></div>`;
  }
}

function renderAppList() {
  const el = document.getElementById('apps');
  if (!el) return;
  const q = (document.getElementById('apps-q')?.value || '').trim().toLowerCase();
  const st = document.getElementById('apps-status-filter')?.value || '';
  const list = appsCache.filter(a => {
    if (st === 'enabled' && !a.enabled) return false;
    if (st === 'disabled' && a.enabled) return false;
    if (st === 'observe' && (!a.enabled || !appObserve(a))) return false;
    if (!q) return true;
    return [a.id, a.name, a.description, a.group, a.domains?.primary,
      ...(a.domains?.aliases || []), ...(a.listen_ports || []),
      ...(a.upstreams || []).map(u => u.addr)]
      .filter(Boolean).join(' ').toLowerCase().includes(q);
  });

  if (!list.length) {
    el.innerHTML = `<div class="card"><div class="empty">${appsCache.length ? '没有匹配的应用' : '还没有防护应用，点击右上角「+ 添加应用」或前往「域名转发」快速接入'}</div></div>`;
    return;
  }

  const counts = vhostPortCounts();
  if (appsViewMode === 'table') {
    el.innerHTML = `<section class="card"><div class="table-wrap"><table>
      <thead><tr><th>应用</th><th>域名</th><th>端口</th><th>目标</th><th>防护状态</th><th style="width:200px">操作</th></tr></thead>
      <tbody>${list.map(a => {
        const domains = [a.domains?.primary, ...(a.domains?.aliases || [])].filter(Boolean);
        const f = appFeatures(a);
        return `<tr>
          <td><b>${esc(a.name || a.id)}</b><div class="cell-sub">${esc(accessModeLabel(a.access_mode))} · <code>${esc(a.id)}</code></div></td>
          <td>${domains.map(d => `<code class="mono">${esc(d)}</code>`).join(' ')}</td>
          <td class="mono">${esc((a.listen_ports || []).join(', ') || '任意')}</td>
          <td>${targetSummary(a)}</td>
          <td>
            <span class="tag ${a.enabled ? (appObserve(a) ? 'warn' : 'allow') : 'deny'}">${a.enabled ? (appObserve(a) ? '观察' : '防护') : '禁用'}</span>
            ${f.attack ? '<span class="tag">攻击</span>' : ''} ${f.cc ? '<span class="tag">CC</span>' : ''} ${f.bot ? '<span class="tag">BOT</span>' : ''}
          </td>
          <td class="nowrap">
            <button type="button" class="btn btn-sm" onclick="openAppDetail('${esc(a.id)}')">配置</button>
            <button type="button" class="btn btn-sm" onclick="toggleApp('${esc(a.id)}', ${!a.enabled})">${a.enabled ? '禁用' : '启用'}</button>
            <button type="button" class="btn btn-sm btn-danger" onclick="deleteApp('${esc(a.id)}')">删除</button>
          </td>
        </tr>`;
      }).join('')}</tbody></table></div></section>`;
    return;
  }

  el.innerHTML = `<div class="app-grid">${list.map(a => {
    const domains = [a.domains?.primary, ...(a.domains?.aliases || [])].filter(Boolean);
    const portList = a.listen_ports || [];
    const shared = portList.map(p => counts[String(p)]).filter(x => x && x.count > 1);
    const shareTag = shared.length ? ` <span class="tag acc">共端口 ${Math.max(...shared.map(x => x.count))} 域</span>` : '';
    const f = appFeatures(a);
    const observing = appObserve(a);
    const idJs = esc(a.id);
    return `<article class="app-card ${a.enabled ? '' : 'disabled'}">
      <div class="app-card-head">
        <div>
          <div class="app-name">${esc(a.name || a.id)}</div>
          <div class="app-sub">${esc(accessModeLabel(a.access_mode))}${a.group ? ' · ' + esc(a.group) : ''} · <code>${idJs}</code></div>
        </div>
        <span class="tag ${a.enabled ? (observing ? 'warn' : 'allow') : 'deny'}">${a.enabled ? (observing ? '观察中' : '防护中') : '已禁用'}</span>
      </div>
      <div class="app-cols">
        <div class="app-col"><span>域名</span><b>${domains.slice(0, 3).map(d => esc(d)).join('<br>') || '—'}${domains.length > 3 ? `<br><span class="muted">+${domains.length - 3} 个</span>` : ''}</b></div>
        <div class="app-col"><span>监听端口</span><b>${esc(portList.join(' / ') || '任意')}${shareTag}</b></div>
        <div class="app-col"><span>上游 / 目标</span><b>${targetSummary(a)}</b></div>
        <div class="app-col"><span>路由 / 域名映射</span><b>${a.routes?.length || 0} 条 · ${(a.domain_upstreams || []).length} 映射</b></div>
      </div>
      <div class="app-card-foot">
        <div class="btn-row">
          <button type="button" class="chip ${f.attack ? 'on' : 'off'}" onclick="toggleFeature('${idJs}','attack')">攻击 ${f.attack ? '开' : '关'}</button>
          <button type="button" class="chip ${f.cc ? 'on' : 'off'}" onclick="toggleFeature('${idJs}','cc')">CC ${f.cc ? '开' : '关'}</button>
          <button type="button" class="chip ${f.bot ? 'on' : 'off'}" onclick="toggleFeature('${idJs}','bot')">BOT ${f.bot ? '开' : '关'}</button>
          <button type="button" class="chip ${f.challenge ? 'on' : 'off'}" onclick="toggleFeature('${idJs}','challenge')">验证 ${f.challenge ? '开' : '关'}</button>
        </div>
        <div class="btn-row">
          <button type="button" class="btn btn-sm" onclick="openAppDetail('${idJs}')">配置</button>
          <button type="button" class="btn btn-sm btn-danger" onclick="deleteApp('${idJs}')">删除</button>
        </div>
      </div>
    </article>`;
  }).join('')}</div>`;
}

async function toggleFeature(id, key) {
  const app = appsCache.find(a => a.id === id); if (!app) return;
  const features = appFeatures(app); features[key] = !features[key];
  try {
    await api(`/apps/${encodeURIComponent(id)}/features`, { method: 'POST', body: JSON.stringify(features) });
    showMsg(`${app.name || id} 已${features[key] ? '开启' : '关闭'}${featureLabel(key)}`);
    loadApps();
  } catch (e) { showMsg('操作失败：' + e.message, 'error'); }
}

async function toggleApp(id, enabled) {
  try {
    await api(`/apps/${encodeURIComponent(id)}/enabled`, { method: 'POST', body: JSON.stringify({ enabled }) });
    showMsg(`${id} 已${enabled ? '启用' : '禁用'}`);
    loadApps();
  } catch (e) { showMsg('操作失败：' + e.message, 'error'); }
}

async function deleteApp(id) {
  const ok = await uiConfirm(`删除应用 ${id}？该域名将立即停止转发。`, { title: '删除应用', okText: '确认删除', danger: true });
  if (!ok) return;
  try {
    await api('/apps/' + encodeURIComponent(id), { method: 'DELETE' });
    showMsg(`已删除 ${id}`);
    if (currentApp?.id === id) closeAppDetail();
    loadApps();
  } catch (e) { showMsg('删除失败：' + e.message, 'error'); }
}

// -------------------- App Detail Editor --------------------
function setAppDirty(flag) {
  dirtyState.app = !!flag;
  const badge = document.getElementById('app-dirty-badge');
  if (badge) badge.style.display = dirtyState.app ? '' : 'none';
}

function blankApp() {
  return {
    id: '', name: '', enabled: true, description: '', group: '',
    domains: { primary: '', aliases: [] }, listen_ports: [], upstreams: [], domain_upstreams: [], routes: [],
    tls: { mode: 'auto', cert_id: null }, policy: {},
    lb: { algorithm: 'round_robin', sticky: false },
    timeouts: { connect: '5s', read: '60s', write: '60s', idle: '75s', request: null },
    health_check: {}, retry: { enabled: false, attempts: 2 },
    headers: {}, websocket: false, expires_at: null,
    features: { attack: true, cc: true, bot: false, challenge: false, auth: false },
    tamper: { enabled: false, paths: [], action: 'block' },
    access_mode: 'proxy',
    static_site: { root: '', index: 'index.html', spa_fallback: false },
    redirect: { target: '', status: 302 },
  };
}

function showAppDetailView() {
  setAppDirty(false);
  document.getElementById('apps-list-view').style.display = 'none';
  document.getElementById('apps-detail-view').style.display = 'block';
  document.getElementById('app-detail-title').textContent = appDetailNew ? '新建防护应用' : `${currentApp.name || currentApp.id}`;
  document.getElementById('app-detail-save').textContent = appDetailNew ? '创建应用' : '保存更改';
  document.getElementById('app-detail-head-ops').innerHTML = appDetailNew ? '' :
    `<button type="button" class="btn btn-sm" onclick="detailToggleEnabled()">${currentApp.enabled ? '禁用应用' : '启用应用'}</button>
     <button type="button" class="btn btn-sm btn-danger" onclick="deleteApp('${esc(currentApp.id)}')">删除</button>`;
  document.querySelectorAll('#app-tabs a').forEach(a => a.classList.toggle('active', a.dataset.apptab === appDetailTab));
  renderAppDetailActions();
  renderAppDetail();
}

function renderAppDetailActions() {
  const el = document.getElementById('app-detail-actions');
  if (!el) return;
  const a = currentApp;
  if (!a || appDetailNew) { el.innerHTML = '<span class="muted">创建保存后可在上方快捷切换各防护模块</span>'; return; }
  const f = appFeatures(a), observing = appObserve(a);
  el.innerHTML = `<span class="muted">快捷开关：</span>
    <button type="button" class="chip ${a.enabled ? (observing ? 'warn' : 'on') : 'off'}" onclick="detailToggleObserve()">${a.enabled ? (observing ? '观察模式' : '防护模式') : '已禁用'}</button>
    <button type="button" class="chip ${f.attack ? 'on' : 'off'}" onclick="detailToggleFeature('attack')">攻击防护 ${f.attack ? '开' : '关'}</button>
    <button type="button" class="chip ${f.cc ? 'on' : 'off'}" onclick="detailToggleFeature('cc')">CC 防护 ${f.cc ? '开' : '关'}</button>
    <button type="button" class="chip ${f.bot ? 'on' : 'off'}" onclick="detailToggleFeature('bot')">BOT 防护 ${f.bot ? '开' : '关'}</button>
    <button type="button" class="chip ${f.challenge ? 'on' : 'off'}" onclick="detailToggleFeature('challenge')">人机验证 ${f.challenge ? '开' : '关'}</button>`;
}

async function detailToggleFeature(key) {
  if (!currentApp || appDetailNew) return;
  const features = appFeatures(currentApp); features[key] = !features[key];
  try {
    await api(`/apps/${encodeURIComponent(currentApp.id)}/features`, { method: 'POST', body: JSON.stringify(features) });
    currentApp.features = features; renderAppDetailActions(); showMsg(`${featureLabel(key)}已${features[key] ? '开启' : '关闭'}`);
  } catch (e) { showMsg('操作失败：' + e.message, 'error'); }
}

async function detailToggleObserve() {
  if (!currentApp || appDetailNew) return;
  if (!collectAppDetail()) return;
  currentApp.policy = currentApp.policy || {};
  currentApp.policy.observe_mode = { enabled: !appObserve(currentApp) };
  try {
    await api('/apps', { method: 'POST', body: JSON.stringify(currentApp) });
    renderAppDetailActions(); showMsg(`已切换为${appObserve(currentApp) ? '观察' : '防护'}模式`);
  } catch (e) { showMsg('保存失败：' + e.message, 'error'); }
}

async function detailToggleEnabled() {
  if (!currentApp || appDetailNew) return;
  const id = currentApp.id;
  await toggleApp(id, !currentApp.enabled);
  openAppDetail(id, appDetailTab);
}

async function openAppDetail(id, tab) {
  try {
    await ensureCerts(false);
    const data = await api('/apps/' + encodeURIComponent(id));
    currentApp = data.app; appDetailStats = data.stats; appDetailHealth = data.health || [];
    appDetailNew = false; appDetailTab = tab || 'basicInfo';
    showAppDetailView();
  } catch (e) { showMsg('加载应用失败：' + e.message, 'error'); }
}
function openAppEditor(app) {
  currentApp = app ? JSON.parse(JSON.stringify(app)) : blankApp();
  appDetailStats = null; appDetailHealth = [];
  appDetailNew = !app; appDetailTab = 'basicInfo';
  showAppDetailView();
}
function closeAppDetail() {
  setAppDirty(false);
  document.getElementById('apps-detail-view').style.display = 'none';
  document.getElementById('apps-list-view').style.display = 'block';
  currentApp = null;
  loadApps();
}
async function tryCloseAppDetail() {
  if (dirtyState.app) {
    const ok = await uiConfirm('当前应用有未保存的更改，确定放弃并返回列表？', { title: '放弃未保存更改？', okText: '放弃并返回', danger: true });
    if (!ok) return;
  }
  closeAppDetail();
}

function renderAppDetail() {
  const a = currentApp, el = document.getElementById('app-detail');
  if (!a || !el) return;

  if (appDetailTab === 'basicInfo') {
    const health = (appDetailHealth || []).map(h => `<span class="tag ${h.healthy ? 'allow' : 'deny'}">${esc(h.addr)} · ${h.healthy ? '健康' : '异常'}</span>`).join(' ') || '<span class="muted">暂无运行时健康数据</span>';
    el.innerHTML = `<div class="form-grid">
      ${appDetailNew
        ? `<div class="field"><label>应用 ID</label><div class="form-note" style="margin:0;height:36px;display:flex;align-items:center">保存后自动生成</div></div>`
        : `<div class="field"><label for="ad-id">应用 ID（只读）</label><input id="ad-id" value="${esc(a.id)}" readonly></div>`}
      <div class="field"><label for="ad-name">应用名称</label><input id="ad-name" value="${esc(a.name || '')}" placeholder="NAS / Blog"></div>
      <div class="field"><label for="ad-group">分组</label><input id="ad-group" value="${esc(a.group || '')}" placeholder="家庭服务"></div>
      <div class="field"><label for="ad-status">状态</label><select id="ad-status">
        <option value="true" ${a.enabled ? 'selected' : ''}>启用</option>
        <option value="false" ${!a.enabled ? 'selected' : ''}>禁用</option></select></div>
      <div class="field wide"><label for="ad-desc">描述</label><input id="ad-desc" value="${esc(a.description || '')}" placeholder="备注用途"></div>
      <div class="field"><label for="ad-domain">主域名</label><input id="ad-domain" value="${esc(a.domains?.primary || '')}" placeholder="nas.home.lan"></div>
      <div class="field"><label for="ad-aliases">别名域名（逗号分隔）</label><input id="ad-aliases" value="${esc((a.domains?.aliases || []).join(', '))}" placeholder="a.example.com, b.example.com"></div>
      <div class="field"><label for="ad-ports">监听端口（逗号分隔，空 = 任意）</label><input id="ad-ports" value="${(a.listen_ports || []).join(', ')}" placeholder="443, 80"></div>
      <div class="field"><label for="ad-mode">接入方式</label><select id="ad-mode" onchange="collectAppDetail();setAppDirty(true);renderAppDetail()">
        <option value="proxy" ${a.access_mode === 'proxy' ? 'selected' : ''}>反向代理</option>
        <option value="static" ${a.access_mode === 'static' ? 'selected' : ''}>静态站点</option>
        <option value="redirect" ${a.access_mode === 'redirect' ? 'selected' : ''}>重定向</option></select></div>
      <div class="field wide"><label>运行健康</label><div>${health}</div></div>
      ${appDetailStats ? `<div class="field wide"><label>最近 24 小时统计</label>
        <div class="app-metrics">
          <div><span>请求</span><b>${fmtNum(appDetailStats.requests || 0)}</b></div>
          <div><span>拦截</span><b>${fmtNum(appDetailStats.blocked || 0)}</b></div>
          <div><span>攻击 IP</span><b>${fmtNum(appDetailStats.attack_ips || 0)}</b></div>
          <div><span>独立 IP</span><b>${fmtNum(appDetailStats.unique_ips || 0)}</b></div>
        </div></div>` : ''}
    </div>`;
    return;
  }

  if (appDetailTab === 'forwardingRule') {
    if (a.access_mode === 'static') {
      el.innerHTML = `<div class="form-grid">
        <div class="field wide"><label for="ad-root">站点根目录</label><input id="ad-root" value="${esc(a.static_site?.root || '')}" placeholder="/var/www/site"></div>
        <div class="field"><label for="ad-index">首页文件</label><input id="ad-index" value="${esc(a.static_site?.index || 'index.html')}"></div>
        <div class="field" style="justify-content:flex-end"><label class="check"><input type="checkbox" id="ad-spa" ${a.static_site?.spa_fallback ? 'checked' : ''}> 单页应用（SPA）回退到首页</label></div>
      </div>`;
      return;
    }
    if (a.access_mode === 'redirect') {
      el.innerHTML = `<div class="form-grid">
        <div class="field wide"><label for="ad-target">重定向目标</label><input id="ad-target" value="${esc(a.redirect?.target || '')}" placeholder="https://example.com{path}"></div>
        <div class="field"><label for="ad-redir-status">状态码</label><select id="ad-redir-status">
          ${[301, 302, 303, 307, 308].map(s => `<option value="${s}" ${a.redirect?.status === s ? 'selected' : ''}>${s}</option>`).join('')}</select></div>
        <p class="form-foot wide">支持 <code>{path}</code> 与 <code>{query}</code> 占位符。</p>
      </div>`;
      return;
    }
    const ups = a.upstreams?.length ? a.upstreams : [{ addr: '', port: null, scheme: 'http', weight: 1, backup: false, max_conns: 128 }];
    const duRows = (a.domain_upstreams || []).map((r, i) => domainUpstreamRow(r, i)).join('');
    el.innerHTML = `
      <div class="fw-sec">
        <div class="fw-sec-head"><b>应用默认上游</b><span class="muted">未单独指定域名映射时走这里</span></div>
        <div class="table-wrap"><table id="app-upstreams">
          <thead><tr><th>地址</th><th style="width:96px">端口</th><th style="width:96px">协议</th><th style="width:76px">权重</th><th style="width:54px">备份</th><th style="width:96px">最大连接</th><th style="width:64px"></th></tr></thead>
          <tbody>${ups.map((u, i) => upstreamRow(u, i)).join('')}</tbody>
        </table></div>
        <div class="fw-sec-foot"><button type="button" class="btn btn-sm" onclick="addUpstreamRow()">+ 添加上游</button></div>
      </div>

      <div class="fw-sec">
        <div class="fw-sec-head"><b>按域名转发</b><span class="muted">不同别名域名转发到不同后端；留空即回落默认上游</span></div>
        <div class="table-wrap"><table id="app-domain-upstreams">
          <thead><tr><th style="width:32%">域名</th><th>地址</th><th style="width:96px">端口</th><th style="width:96px">协议</th><th style="width:64px"></th></tr></thead>
          <tbody>${duRows || '<tr class="empty-row"><td colspan="5" class="muted" style="text-align:center;padding:18px">暂无域名专属映射</td></tr>'}</tbody>
        </table></div>
        <datalist id="app-domain-list">${[a.domains?.primary, ...(a.domains?.aliases || [])].filter(Boolean).map(d => `<option value="${esc(d)}"></option>`).join('')}</datalist>
        <div class="fw-sec-foot"><button type="button" class="btn btn-sm" onclick="addDomainUpstreamRow()">+ 添加域名映射</button></div>
      </div>

      <div class="fw-sec">
        <div class="fw-sec-head"><b>负载均衡与健康检查</b></div>
        <div class="fw-sec-body">
          <div class="form-grid cols-4">
            <div class="field"><label for="ad-lb">负载均衡算法</label><select id="ad-lb">
              ${[['round_robin', '轮询'], ['weighted', '加权'], ['least_conn', '最少连接'], ['ip_hash', 'IP 哈希'], ['consistent_hash', '一致性哈希']].map(([v, t]) => `<option value="${v}" ${a.lb?.algorithm === v ? 'selected' : ''}>${t}</option>`).join('')}</select></div>
            <div class="field" style="justify-content:flex-end"><label class="check"><input type="checkbox" id="ad-sticky" ${a.lb?.sticky ? 'checked' : ''}> 会话保持</label></div>
            <div class="field" style="justify-content:flex-end"><label class="check"><input type="checkbox" id="ad-hc" onchange="syncHealthCheckFields()" ${a.health_check?.active?.enabled ? 'checked' : ''}> 主动健康检查</label></div>
            <div class="field" style="justify-content:flex-end"><label class="check"><input type="checkbox" id="ad-pc" ${a.health_check?.passive?.enabled !== false ? 'checked' : ''}> 被动健康检查</label></div>
            <div class="field"><label for="ad-hc-path">检查路径</label><input id="ad-hc-path" value="${esc(a.health_check?.active?.path || '/')}" placeholder="/"></div>
            <div class="field"><label for="ad-hc-interval">检查间隔</label><input id="ad-hc-interval" value="${esc(a.health_check?.active?.interval || '10s')}" placeholder="10s"></div>
          </div>
        </div>
      </div>`;
    syncHealthCheckFields();
    return;
  }

  if (appDetailTab === 'proxyConfig') {
    const t = a.timeouts || {};
    const extraPolicy = Object.fromEntries(Object.entries(a.policy || {}).filter(([k, v]) => v != null && !['preset', 'block_threshold', 'max_body_size', 'allow_methods'].includes(k)));
    el.innerHTML = `
      <div class="section-title">TLS 与证书</div>
      <div class="form-grid">
        <div class="field"><label for="ad-tls">证书模式</label><select id="ad-tls">
          ${[['auto', '自动（按域名 SNI 匹配）'], ['manual', '手动指定'], ['off', '关闭']].map(([v, n]) => `<option value="${v}" ${a.tls?.mode === v ? 'selected' : ''}>${n}</option>`).join('')}</select></div>
        <div class="field"><label for="ad-cert">绑定证书</label><select id="ad-cert">
          <option value="">跟随默认证书</option>
          ${certsCache.map(c => `<option value="${c.id}" ${String(a.tls?.cert_id || '') === String(c.id) ? 'selected' : ''}>${esc(c.name)}（${esc((c.domains || []).join(', '))}）</option>`).join('')}</select></div>
      </div>
      <div class="section-title">超时与重试</div>
      <div class="form-grid cols-4">
        <div class="field"><label for="ad-connect">连接超时</label><input id="ad-connect" value="${esc(t.connect || '5s')}"></div>
        <div class="field"><label for="ad-read">读取超时</label><input id="ad-read" value="${esc(t.read || '60s')}"></div>
        <div class="field"><label for="ad-write">写入超时</label><input id="ad-write" value="${esc(t.write || '60s')}"></div>
        <div class="field"><label for="ad-idle">空闲超时</label><input id="ad-idle" value="${esc(t.idle || '75s')}"></div>
      </div>
      <div class="check-row">
        <label class="check"><input type="checkbox" id="ad-retry" ${a.retry?.enabled ? 'checked' : ''}> 启用失败重试</label>
        <label class="inline-field">次数 <input id="ad-attempts" type="number" min="0" style="width:72px" value="${a.retry?.attempts ?? 2}"></label>
        <label class="check"><input type="checkbox" id="ad-ws" ${a.websocket ? 'checked' : ''}> 允许 WebSocket</label>
      </div>
      <div class="section-title">请求头改写</div>
      <div id="ad-headers-kv"></div>
      <div class="section-title">策略覆盖</div>
      <div class="form-grid cols-4">
        <div class="field"><label for="ad-pol-preset">防护预设</label><select id="ad-pol-preset">
          <option value="">跟随全局</option>
          ${[['strict', '严格'], ['balanced', '均衡'], ['permissive', '宽松']].map(([p, n]) => `<option value="${p}" ${a.policy?.preset === p ? 'selected' : ''}>${n}</option>`).join('')}</select></div>
        <div class="field"><label for="ad-pol-threshold">拦截阈值</label><input type="number" id="ad-pol-threshold" min="0" max="100" value="${a.policy?.block_threshold ?? ''}" placeholder="全局默认"></div>
        <div class="field"><label for="ad-pol-bodysize">最大请求体</label><input id="ad-pol-bodysize" value="${esc(a.policy?.max_body_size || '')}" placeholder="10MB"></div>
        <div class="field"><label for="ad-pol-methods">允许方法（逗号分隔）</label><input id="ad-pol-methods" value="${esc((a.policy?.allow_methods || []).join(', '))}" placeholder="GET, POST"></div>
      </div>
      <details class="help-box" style="margin-top:12px" ${Object.keys(extraPolicy).length ? 'open' : ''}>
        <summary>高级：直接编辑额外策略 JSON（ratelimit / allow_cidr / deny_cidr 等）</summary>
        <div class="help-body"><textarea id="ad-policy" rows="4" class="mono" placeholder='{"ratelimit": {...}}'>${esc(Object.keys(extraPolicy).length ? JSON.stringify(extraPolicy, null, 2) : '')}</textarea></div>
      </details>`;
    renderHeaderKv(document.getElementById('ad-headers-kv'), a.headers || {});
    return;
  }

  if (appDetailTab === 'tamper') {
    const t = a.tamper || { enabled: false, paths: [], action: 'block' };
    const isStatic = a.access_mode === 'static';
    el.innerHTML = `<div class="form-grid">
      <div class="field wide"><p class="form-note" style="margin:0">锁定网站文件基线。文件被改动、新增或删除时按策略拦截或记录告警。</p></div>
      <div class="field" style="justify-content:center"><label class="check"><input type="checkbox" id="ad-tamper-enabled" ${t.enabled ? 'checked' : ''}> 开启网页防篡改</label></div>
      <div class="field"><label for="ad-tamper-action">发现变更时</label><select id="ad-tamper-action">
        <option value="block" ${t.action !== 'log' ? 'selected' : ''}>拦截访问</option>
        <option value="log" ${t.action === 'log' ? 'selected' : ''}>仅记录</option></select></div>
      <div class="field wide"><label for="ad-tamper-paths">${isStatic ? '保护目录（每行一个，留空 = 整站）' : '本机监控目录（每行一个绝对路径）'}</label>
        <textarea id="ad-tamper-paths" rows="3" placeholder="${isStatic ? '留空保护整个站点根目录' : '/var/www/site'}">${esc((t.paths || []).join('\n'))}</textarea></div>
      <div class="field wide"><div id="ad-tamper-status" class="muted">加载中…</div></div>
      <div class="field wide"><div class="btn-row">
        <button type="button" class="btn btn-primary" onclick="buildTamperBaseline()">建立 / 重建基线</button>
        <button type="button" class="btn" onclick="scanTamper()">立即检查</button>
      </div></div>
      <div class="field wide" id="ad-tamper-result"></div>
    </div>`;
    if (!appDetailNew) loadTamperStatus();
    return;
  }

  if (appDetailTab === 'logs') {
    el.innerHTML = `<div class="toolbar in-card" style="margin:-16px -18px 0">
      <select id="ad-log-kind" onchange="loadAppLogs()">
        <option value="access">访问日志</option><option value="upstream">反代日志</option><option value="security">安全日志</option>
      </select>
      <input id="ad-log-q" placeholder="关键字 / 请求 ID" onkeydown="if(event.key==='Enter')loadAppLogs()">
      <select id="ad-log-limit" onchange="loadAppLogs()"><option value="100">100 条</option><option value="200" selected>200 条</option><option value="500">500 条</option></select>
      <button type="button" class="btn btn-sm btn-primary" onclick="loadAppLogs()">刷新</button>
    </div>
    <div id="ad-log-meta" class="log-meta" style="margin:0 -18px"></div>
    <div id="ad-logview" class="table-wrap" style="margin:0 -18px -16px"></div>`;
    if (!appDetailNew) loadAppLogs();
    return;
  }

  // Routes Editor (fixed: uses upstreamKey instead of addr alone!)
  renderRoutesEditor(el, a.routes || []);
}

function upstreamRow(u, i) {
  const p = splitUpstream(u);
  return `<tr data-up="${i}">
    <td><input data-f="addr" value="${esc(p.addr)}" placeholder="192.168.1.5"></td>
    <td><input data-f="port" type="number" min="1" max="65535" value="${p.port}" placeholder="80"></td>
    <td><select data-f="scheme">${['http', 'https', 'ws', 'wss', 'grpc'].map(v => `<option value="${v}" ${p.scheme === v ? 'selected' : ''}>${v}</option>`).join('')}</select></td>
    <td><input data-f="weight" type="number" min="1" value="${u.weight ?? 1}"></td>
    <td style="text-align:center"><input data-f="backup" type="checkbox" ${u.backup ? 'checked' : ''}></td>
    <td><input data-f="max_conns" type="number" min="1" value="${u.max_conns ?? 128}"></td>
    <td><button type="button" class="btn btn-sm btn-danger" onclick="this.closest('tr').remove();setAppDirty(true)">删除</button></td>
  </tr>`;
}
function addUpstreamRow() {
  document.querySelector('#app-upstreams tbody')?.insertAdjacentHTML('beforeend', upstreamRow({ addr: '', port: null, scheme: 'http', weight: 1, backup: false, max_conns: 128 }, Date.now()));
  setAppDirty(true);
}
function domainUpstreamRow(rule, i) {
  const first = splitUpstream((rule.upstreams || [])[0] || {});
  const extra = (rule.upstreams || []).slice(1);
  return `<tr data-du="${i}" data-extra="${esc(JSON.stringify(extra))}">
    <td><input data-duf="domains" list="app-domain-list" value="${esc((rule.domains || []).join(', '))}" placeholder="api.example.com"></td>
    <td><input data-duf="addr" value="${esc(first.addr)}" placeholder="10.0.0.14"></td>
    <td><input data-duf="port" type="number" min="1" max="65535" value="${first.port}"></td>
    <td><select data-duf="scheme">${['http', 'https', 'ws', 'wss', 'grpc'].map(v => `<option value="${v}" ${first.scheme === v ? 'selected' : ''}>${v}</option>`).join('')}</select></td>
    <td><button type="button" class="btn btn-sm btn-danger" onclick="this.closest('tr').remove();setAppDirty(true)">删除</button></td>
  </tr>`;
}
function addDomainUpstreamRow() {
  const tbody = document.querySelector('#app-domain-upstreams tbody');
  if (!tbody) return;
  tbody.querySelector('.empty-row')?.remove();
  tbody.insertAdjacentHTML('beforeend', domainUpstreamRow({ domains: [], upstreams: [] }, Date.now()));
  setAppDirty(true);
}
function syncHealthCheckFields() {
  const on = !!document.getElementById('ad-hc')?.checked;
  ['ad-hc-path', 'ad-hc-interval'].forEach(id => { const el = document.getElementById(id); if (el) el.disabled = !on; });
}

function routeRowHtml(r, i) {
  const mode = r.upstreams?.length ? 'upstreams' : (r.rewrite ? 'hostpath' : 'upstreams');
  const pickedKeys = new Set((r.upstreams || []).map(upstreamKey));
  const upOpts = (currentApp.upstreams || []).map(u => {
    const p = splitUpstream(u), key = upstreamKey(u);
    const label = `${p.scheme}://${p.addr}${p.port ? ':' + p.port : ''}`;
    return `<option value="${esc(key)}" ${pickedKeys.has(key) ? 'selected' : ''}>${esc(label)}</option>`;
  }).join('');
  const rw = r.rewrite || {};
  return `<div class="route-card" data-route="${i}">
    <div class="route-head"><span class="route-num">路由规则</span>
      <button type="button" class="btn btn-sm btn-danger" onclick="this.closest('.route-card').remove();setAppDirty(true)">删除</button></div>
    <div class="route-grid">
      <div class="field"><label>匹配路径（前缀）</label><input data-rf="path" value="${esc(r.path || '/')}" placeholder="/api"></div>
      <div class="field"><label>转发方式</label><select data-rf="mode" onchange="this.closest('.route-card').querySelector('.route-target').dataset.mode=this.value;setAppDirty(true)">
        <option value="upstreams" ${mode === 'upstreams' ? 'selected' : ''}>指定上游（支持同 IP 多端口）</option>
        <option value="hostpath" ${mode === 'hostpath' ? 'selected' : ''}>路径改写</option></select></div>
    </div>
    <div class="route-target" data-mode="${mode}">
      <div class="field" data-rf-group="upstreams">
        <label>选择上游（按 Ctrl/⌘ 多选）</label>
        <select data-rf="upstreams" multiple size="${Math.min(4, Math.max(2, (currentApp.upstreams || []).length))}">${upOpts}</select>
      </div>
      <div data-rf-group="hostpath"><div class="route-grid">
        <div class="field"><label>改写方式</label><select data-rf="rwmode">
          <option value="strip_prefix" ${(rw.mode || 'prefix') === 'strip_prefix' ? 'selected' : ''}>去掉匹配前缀</option>
          <option value="add_prefix" ${(rw.mode || 'prefix') === 'add_prefix' ? 'selected' : ''}>添加前缀</option>
          <option value="prefix" ${(rw.mode || 'prefix') === 'prefix' ? 'selected' : ''}>替换前缀</option></select></div>
        <div class="field"><label>目标路径</label><input data-rf="rwvalue" value="${esc(rw.value || '')}" placeholder="/v2"></div>
      </div></div>
    </div>
  </div>`;
}
function renderRoutesEditor(el, routes) {
  el.innerHTML = `<p class="form-note">按路径将请求分发到指定上游（精确区分地址、端口与协议）或执行路径前缀改写。</p>
    <div id="route-list">${routes.map((r, i) => routeRowHtml(r, i)).join('')}</div>
    <button type="button" class="btn btn-sm" onclick="addRouteRow()">+ 添加路由</button>`;
}
function addRouteRow() {
  document.getElementById('route-list')?.insertAdjacentHTML('beforeend', routeRowHtml({ path: '/', upstreams: [] }, Date.now()));
  setAppDirty(true);
}

function kvRowHtml(group, k, v) {
  return `<div class="kv-row" data-kv-group="${group}">
    <input data-kv="key" value="${esc(k || '')}" placeholder="头名，如 X-Real-IP">
    <span class="kv-eq">=</span>
    <input data-kv="value" value="${esc(v ?? '')}" placeholder="${group === 'remove' ? '留空即可' : '值，如 $remote_addr'}">
    <button type="button" class="btn btn-sm btn-danger" onclick="this.closest('.kv-row').remove();setAppDirty(true)">删</button>
  </div>`;
}
function renderHeaderKv(el, headers) {
  if (!el) return;
  const req = headers.request || {};
  const block = (group, title, obj) => `<div class="kv-block"><label>${title}</label>
    ${Object.entries(obj || {}).map(([k, v]) => kvRowHtml(group, k, v)).join('')}
    <div data-kv-list="${group}"></div>
    <button type="button" class="btn btn-sm" onclick="addKvRow('${group}')">+ 添加</button></div>`;
  el.innerHTML = block('set', '设置请求头（覆盖）', req.set)
    + block('add', '添加请求头（追加）', req.add)
    + block('remove', '删除请求头（只填头名）', Object.fromEntries((req.remove || []).map(k => [k, ''])));
}
function addKvRow(group) {
  document.querySelector(`[data-kv-list="${group}"]`)?.insertAdjacentHTML('beforeend', kvRowHtml(group, '', ''));
  setAppDirty(true);
}
function collectHeaderKv() {
  const grab = (group) => {
    const out = {};
    document.querySelectorAll(`[data-kv-group="${group}"]`).forEach(row => {
      const k = row.querySelector('[data-kv="key"]').value.trim();
      if (k) out[k] = row.querySelector('[data-kv="value"]').value;
    });
    return out;
  };
  const set = grab('set'), add = grab('add'), remove = Object.keys(grab('remove'));
  const headers = { ...(currentApp.headers || {}) };
  if (Object.keys(set).length || Object.keys(add).length || remove.length) headers.request = { set, add, remove };
  else delete headers.request;
  return headers;
}

// Fixed: returns boolean so invalid JSON aborts save instead of silently saving!
function collectAppDetail() {
  const a = currentApp;
  if (!a) return false;
  const val = (id) => document.getElementById(id)?.value ?? '';
  const bool = (id) => !!document.getElementById(id)?.checked;

  if (appDetailTab === 'basicInfo') {
    if (appDetailNew) a.id = '';
    a.name = val('ad-name').trim();
    a.group = val('ad-group').trim();
    a.description = val('ad-desc').trim();
    a.enabled = val('ad-status') === 'true';
    a.domains = { primary: val('ad-domain').trim(), aliases: val('ad-aliases').split(',').map(s => s.trim()).filter(Boolean) };
    a.listen_ports = val('ad-ports').split(',').map(s => parseInt(s.trim(), 10)).filter(p => p > 0 && p <= 65535);
    a.access_mode = val('ad-mode') || 'proxy';
    return true;
  }
  if (appDetailTab === 'forwardingRule') {
    if (a.access_mode === 'static') { a.static_site = { root: val('ad-root').trim(), index: val('ad-index').trim() || 'index.html', spa_fallback: bool('ad-spa') }; return true; }
    if (a.access_mode === 'redirect') { a.redirect = { target: val('ad-target').trim(), status: parseInt(val('ad-redir-status'), 10) || 302 }; return true; }
    const old = a.upstreams || [];
    a.upstreams = [...document.querySelectorAll('#app-upstreams tbody tr[data-up]')].map(tr => {
      const f = (n) => tr.querySelector(`[data-f="${n}"]`);
      const addr = f('addr').value.trim(), port = f('port').value.trim(), scheme = f('scheme').value;
      const prev = old.find(u => upstreamKey(u) === upstreamKey({ addr, port: port || null, scheme })) || {};
      return { ...prev, addr, port: port ? parseInt(port, 10) : null, scheme, weight: parseInt(f('weight').value, 10) || 1, backup: f('backup').checked, max_conns: parseInt(f('max_conns').value, 10) || 128 };
    }).filter(u => u.addr);
    a.domain_upstreams = [...document.querySelectorAll('#app-domain-upstreams tbody tr[data-du]')].map(tr => {
      const f = (n) => tr.querySelector(`[data-duf="${n}"]`);
      const domains = (f('domains')?.value || '').split(',').map(s => s.trim()).filter(Boolean);
      const addr = (f('addr')?.value || '').trim(), portRaw = (f('port')?.value || '').trim();
      let extra = []; try { extra = JSON.parse(tr.dataset.extra || '[]'); } catch { extra = []; }
      const upstreams = addr ? [{ addr, port: portRaw ? parseInt(portRaw, 10) : null, scheme: f('scheme')?.value || 'http', weight: 1, backup: false, max_conns: 128 }, ...extra] : extra;
      return { domains, upstreams };
    }).filter(r => r.domains.length);
    a.lb = { ...(a.lb || {}), algorithm: val('ad-lb') || 'round_robin', sticky: bool('ad-sticky') };
    const hc = a.health_check || {};
    a.health_check = { ...hc, active: { ...(hc.active || {}), enabled: bool('ad-hc'), path: val('ad-hc-path') || '/', interval: val('ad-hc-interval') || '10s' }, passive: { ...(hc.passive || {}), enabled: bool('ad-pc') } };
    return true;
  }
  if (appDetailTab === 'proxyConfig') {
    const certId = val('ad-cert').trim() || null;
    a.tls = { ...(a.tls || {}), mode: certId && val('ad-tls') === 'auto' ? 'manual' : (val('ad-tls') || 'auto'), cert_id: certId };
    a.timeouts = { ...(a.timeouts || {}), connect: val('ad-connect').trim() || '5s', read: val('ad-read').trim() || '60s', write: val('ad-write').trim() || '60s', idle: val('ad-idle').trim() || '75s' };
    a.retry = { ...(a.retry || {}), enabled: bool('ad-retry'), attempts: parseInt(val('ad-attempts'), 10) || 0 };
    a.websocket = bool('ad-ws');
    a.headers = collectHeaderKv();
    const policy = {};
    if (val('ad-pol-preset').trim()) policy.preset = val('ad-pol-preset').trim();
    if (val('ad-pol-threshold').trim()) policy.block_threshold = parseInt(val('ad-pol-threshold').trim(), 10);
    if (val('ad-pol-bodysize').trim()) policy.max_body_size = val('ad-pol-bodysize').trim();
    const methods = val('ad-pol-methods').split(',').map(s => s.trim().toUpperCase()).filter(Boolean);
    if (methods.length) policy.allow_methods = methods;
    const advEl = document.getElementById('ad-policy');
    const advRaw = (advEl?.value || '').trim();
    if (advRaw) {
      try {
        Object.assign(policy, JSON.parse(advRaw));
        advEl?.classList.remove('invalid');
      } catch (e) {
        advEl?.classList.add('invalid');
        showMsg('高级策略 JSON 格式错误：' + e.message, 'error');
        return false;
      }
    }
    a.policy = policy;
    return true;
  }
  if (appDetailTab === 'tamper') {
    a.tamper = { enabled: bool('ad-tamper-enabled'), paths: val('ad-tamper-paths').split('\n').map(s => s.trim()).filter(Boolean), action: val('ad-tamper-action') || 'block' };
    return true;
  }
  if (appDetailTab === 'logs') return true;

  // Routes — match by upstreamKey (addr|port|scheme)
  a.routes = [...document.querySelectorAll('#route-list .route-card')].map(card => {
    const f = (n) => card.querySelector(`[data-rf="${n}"]`);
    const path = (f('path')?.value || '').trim() || '/';
    const mode = f('mode')?.value || 'upstreams';
    const route = { path };
    if (mode === 'upstreams') {
      const keys = new Set([...(f('upstreams')?.selectedOptions || [])].map(o => o.value));
      route.upstreams = (a.upstreams || []).filter(u => keys.has(upstreamKey(u)));
      if (!route.upstreams.length) delete route.upstreams;
    } else {
      const rwvalue = (f('rwvalue')?.value || '').trim();
      if (rwvalue) route.rewrite = { mode: f('rwmode')?.value || 'prefix', value: rwvalue };
    }
    return route;
  }).filter(r => r.upstreams || r.rewrite || r.path !== '/');
  return true;
}

async function saveAppDetail() {
  if (!currentApp || !collectAppDetail()) return;
  const a = currentApp;
  if (!a.domains.primary) return showMsg('主域名不能为空', 'error');
  const own = new Set([a.domains.primary, ...(a.domains.aliases || [])].map(d => String(d).trim().toLowerCase()));
  const bad = (a.domain_upstreams || []).flatMap(r => r.domains).find(d => !own.has(String(d).trim().toLowerCase()));
  if (bad) return showMsg(`域名 ${bad} 不在本应用主域名/别名中，请先在「基本信息」添加别名`, 'error');
  if (a.access_mode === 'proxy' && !a.upstreams.length) return showMsg('反向代理至少需要一个上游', 'error');
  if (a.access_mode === 'static' && !a.static_site.root) return showMsg('静态站点必须填写根目录', 'error');
  if (a.access_mode === 'redirect' && !a.redirect.target) return showMsg('重定向必须填写目标地址', 'error');

  const btn = document.getElementById('app-detail-save');
  btn.disabled = true; btn.textContent = '保存中…';
  try {
    const r = await api('/apps', { method: 'POST', body: JSON.stringify(a) });
    const savedId = r?.id || a.id;
    showMsg(r?.created ? `已创建 ${savedId}` : `已保存 ${savedId}`);
    setAppDirty(false);
    appDetailNew = false;
    await openAppDetail(savedId, appDetailTab);
  } catch (e) { showMsg('保存失败：' + e.message, 'error'); }
  finally { btn.disabled = false; btn.textContent = appDetailNew ? '创建应用' : '保存更改'; }
}

async function loadTamperStatus() {
  const el = document.getElementById('ad-tamper-status');
  if (!el || !currentApp || appDetailNew) return;
  try {
    const s = await api(`/apps/${encodeURIComponent(currentApp.id)}/tamper`);
    el.innerHTML = !s.enabled ? '尚未开启：勾选上方开关并保存后生效。'
      : !s.baseline ? '<span style="color:var(--warn)">已开启，尚未建立基线，请点击「建立 / 重建基线」。</span>'
      : `已保护 <b>${s.baseline}</b> 个文件 · 范围：${(s.roots || []).map(esc).join('、') || '整个站点'}`;
  } catch (e) { el.textContent = '状态读取失败：' + e.message; }
}
async function buildTamperBaseline() {
  if (!currentApp || appDetailNew) return showMsg('请先保存应用', 'error');
  if (!collectAppDetail()) return;
  try {
    await api('/apps', { method: 'POST', body: JSON.stringify(currentApp) });
    const r = await api(`/apps/${encodeURIComponent(currentApp.id)}/tamper/baseline`, { method: 'POST' });
    showMsg(`基线已建立：${r.baseline} 个文件`);
    loadTamperStatus();
  } catch (e) { showMsg('建立基线失败：' + e.message, 'error'); }
}
async function scanTamper() {
  if (!currentApp || appDetailNew) return showMsg('请先保存应用', 'error');
  const box = document.getElementById('ad-tamper-result');
  try {
    const r = await api(`/apps/${encodeURIComponent(currentApp.id)}/tamper/scan`, { method: 'POST' });
    if (!r.changes?.length) { box.innerHTML = '<div class="muted">未发现文件变更</div>'; return showMsg('检查完成：未发现变更'); }
    const lbl = { modified: '已修改', added: '新增', deleted: '已删除' };
    box.innerHTML = r.changes.map(c => `<div style="margin:4px 0"><span class="tag ${c.kind === 'added' ? 'warn' : 'deny'}">${lbl[c.kind] || esc(c.kind)}</span> <code>${esc(c.path)}</code></div>`).join('');
    showMsg(`发现 ${r.changes.length} 处变更`);
  } catch (e) { showMsg('检查失败：' + e.message, 'error'); }
}

async function loadAppLogs() {
  const view = document.getElementById('ad-logview'), meta = document.getElementById('ad-log-meta');
  if (!view || !currentApp) return;
  const kind = document.getElementById('ad-log-kind').value;
  const q = document.getElementById('ad-log-q').value.trim();
  const limit = document.getElementById('ad-log-limit').value;
  view.innerHTML = '<div class="empty">加载中…</div>';
  try {
    const params = new URLSearchParams({ kind, limit, app: currentApp.id });
    if (q) params.set('q', q);
    const res = await api('/logs?' + params);
    meta.textContent = res.file ? `${res.file} · 匹配 ${res.total} 条 · 显示 ${res.lines.length} 条` : '暂无日志文件';
    const rows = res.lines.map(l => { try { return JSON.parse(l); } catch { return null; } }).filter(Boolean);
    view.innerHTML = rows.length ? renderLogTable(kind, rows) : '<div class="empty">没有匹配的日志</div>';
  } catch (e) { view.innerHTML = `<div class="empty">加载失败：${esc(e.message)}</div>`; }
}

// ==================== 3. SSL Certificates ====================
async function ensureCerts(force = false) {
  if (certsCache.length && !force) return certsCache;
  try { const data = await api('/certs'); certsCache = data.certs || []; } catch { certsCache = []; }
  return certsCache;
}

async function loadCerts() {
  const el = document.getElementById('certs'); if (!el) return;
  await ensureCerts(true);
  const now = Math.floor(Date.now() / 1000);
  const expiring = certsCache.filter(c => !c.expired && c.not_after && c.not_after - now < 30 * 86400);
  const missingKey = certsCache.filter(c => c.has_key === false);
  const expired = certsCache.filter(c => c.expired);
  renderKpis(document.getElementById('cert-kpis'), [
    { label: '证书总数', value: certsCache.length, cls: 'acc', sub: '支持 SNI 自动匹配' },
    { label: '正常可用', value: certsCache.length - expired.length - missingKey.length, cls: 'ok', sub: '已含私钥且有效' },
    { label: '30 天内过期', value: expiring.length, cls: expiring.length ? 'warn' : '', sub: '建议尽快续期' },
    { label: '缺私钥 / 已过期', value: missingKey.length + expired.length, cls: (missingKey.length + expired.length) ? 'hot' : '', sub: `缺私钥 ${missingKey.length} · 过期 ${expired.length}` },
  ]);
  const badBadge = document.getElementById('nav-certs');
  const badTotal = expiring.length + missingKey.length + expired.length;
  if (badBadge) { badBadge.textContent = badTotal; badBadge.style.display = badTotal > 0 ? '' : 'none'; }

  el.innerHTML = !certsCache.length ? '<div class="empty">还没有证书，点击右上角「+ 上传证书」</div>'
    : `<table><thead><tr><th>名称 / ID</th><th>域名</th><th>有效期</th><th>签发者</th><th>状态</th><th>默认</th><th style="width:140px">操作</th></tr></thead>
      <tbody>${certsCache.map(c => {
        const daysLeft = c.not_after ? Math.ceil((c.not_after - now) / 86400) : null;
        const expTag = c.expired ? '<span class="tag deny">已过期</span>'
          : (daysLeft !== null && daysLeft < 30 ? `<span class="tag warn">剩 ${Math.max(0, daysLeft)} 天</span>` : '');
        return `<tr>
          <td><b>${esc(c.name)}</b><div class="cell-sub"><code>#${c.id}</code></div></td>
          <td>${(c.domains || []).map(d => `<code class="mono">${esc(d)}</code>`).join(' ') || '—'}</td>
          <td class="nowrap">${fmtTime(c.not_before)} ~ ${fmtTime(c.not_after)} ${expTag}</td>
          <td class="muted">${esc(c.issuer || '—')}</td>
          <td>${c.has_key === false ? '<span class="tag deny">缺私钥</span>' : (c.expired ? '<span class="tag deny">不可用</span>' : '<span class="tag allow">可用</span>')}</td>
          <td>${c.is_default ? '<span class="tag allow">默认</span>' : `<button type="button" class="btn btn-sm" onclick="setDefaultCert(${c.id})">设为默认</button>`}</td>
          <td class="nowrap">
            <button type="button" class="btn btn-sm" onclick="openCertEditor(${c.id})">更新</button>
            <button type="button" class="btn btn-sm btn-danger" onclick="deleteCert(${c.id})">删除</button>
          </td>
        </tr>`;
      }).join('')}</tbody></table>`;
  loadApiToken();
}

function openCertEditor(id = null) {
  const card = document.getElementById('cert-editor-card'); card.style.display = '';
  document.getElementById('cert-editor-title').textContent = id ? `更新证书 #${id}` : '上传证书';
  document.getElementById('cert-edit-id').value = id || '';
  document.getElementById('cert-name').value = id ? (certsCache.find(x => x.id === id)?.name || '') : '';
  document.getElementById('cert-pem').value = '';
  document.getElementById('cert-key').value = '';
  card.scrollIntoView({ behavior: 'smooth', block: 'start' });
}
function closeCertEditor() { document.getElementById('cert-editor-card').style.display = 'none'; }

async function saveCert() {
  const id = document.getElementById('cert-edit-id').value;
  const certPem = document.getElementById('cert-pem').value;
  if (!certPem.trim()) return showMsg('请粘贴证书 PEM', 'error');
  try {
    await api(id ? `/certs/${id}` : '/certs', { method: id ? 'PUT' : 'POST', body: JSON.stringify({ name: document.getElementById('cert-name').value.trim() || null, cert_pem: certPem, key_pem: document.getElementById('cert-key').value }) });
    showMsg(id ? '证书已更新并热加载' : '证书已上传并热加载');
    closeCertEditor(); loadCerts();
  } catch (e) { showMsg('保存失败：' + e.message, 'error'); }
}
async function setDefaultCert(id) {
  try { await api(`/certs/${id}/default`, { method: 'POST' }); showMsg('已设为默认证书'); loadCerts(); }
  catch (e) { showMsg('设置失败：' + e.message, 'error'); }
}
async function deleteCert(id) {
  const ok = await uiConfirm(`删除证书 #${id}？绑定该证书的域名将回落到默认证书。`, { title: '删除证书', okText: '确认删除', danger: true });
  if (!ok) return;
  try { await api(`/certs/${id}`, { method: 'DELETE' }); showMsg('证书已删除'); loadCerts(); }
  catch (e) { showMsg('删除失败：' + e.message, 'error'); }
}

async function loadApiToken() {
  try { const d = await api('/api-token'); document.getElementById('api-token').value = d.token || ''; } catch { /* ignore */ }
}
function toggleTokenMask() {
  const input = document.getElementById('api-token'), btn = document.getElementById('token-mask-btn');
  const show = input.type === 'password';
  input.type = show ? 'text' : 'password';
  btn.textContent = show ? '隐藏' : '显示';
}
async function copyApiToken() {
  const val = document.getElementById('api-token').value;
  if (!val) return showMsg('尚未生成 Token', 'warn');
  try { await navigator.clipboard.writeText(val); showMsg('已复制到剪贴板'); }
  catch { showMsg('复制失败，请点击「显示」后手动复制', 'error'); }
}
async function rotateApiToken() {
  const ok = await uiConfirm('重新生成后旧 Token 立即失效，第三方推送脚本需同步更新。确定继续？', { title: '重新生成 API Token', okText: '重新生成', danger: true });
  if (!ok) return;
  try {
    const d = await api('/api-token', { method: 'POST' });
    document.getElementById('api-token').value = d.token || '';
    showMsg('已生成新 Token');
  } catch (e) { showMsg('生成失败：' + e.message, 'error'); }
}

// Wire App Detail events
document.addEventListener('DOMContentLoaded', () => {
  document.getElementById('apps-view-mode')?.addEventListener('click', (e) => {
    const b = e.target.closest('button[data-view]'); if (!b) return;
    appsViewMode = b.dataset.view;
    document.querySelectorAll('#apps-view-mode button').forEach(x => x.classList.toggle('on', x === b));
    renderAppList();
  });
  document.getElementById('app-tabs')?.addEventListener('click', (e) => {
    const a = e.target.closest('a[data-apptab]'); if (!a || !currentApp) return;
    if (!collectAppDetail()) return;
    appDetailTab = a.dataset.apptab;
    document.querySelectorAll('#app-tabs a').forEach(x => x.classList.toggle('active', x === a));
    renderAppDetail();
  });
  document.getElementById('app-detail')?.addEventListener('input', () => { if (appDetailTab !== 'logs') setAppDirty(true); });
  document.getElementById('app-detail')?.addEventListener('change', () => { if (appDetailTab !== 'logs') setAppDirty(true); });
});
