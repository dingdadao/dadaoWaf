/* ============================================================================
   HomeWAF Console — Unified Security Policies
   Tabs: ACL Rules / Custom Detect / Built-in Catalog / Whitelist / Subscriptions
   ========================================================================== */

let policyTab = 'rules';
let ruleCtx = { apps: [], groups: [] };
let ruleCache = [];
let editingRule = null;
let ruleTab = '0';

let drCache = [];
let editingDr = null;
let catalogCache = [];
let wlCtx = { apps: [], rules: [] };
let subsCache = [];
let editingSub = null;

// Fixed: includes action 4 (硬封 / hard block)!
const RULE_FIELD_LABEL = {
  src_ip: '源 IP', ip_group: 'IP 组', path: '路径', url: 'URL', host: 'Host',
  method: '请求方法', user_agent: 'User-Agent', header: '请求头', query: '查询参数', ja4: 'JA4 指纹',
};
const RULE_OP_LABEL = {
  eq: '等于', ne: '不等于', contain: '包含', not_contain: '不包含',
  prefix: '前缀', suffix: '后缀', regex: '正则',
};
const RULE_ACTION = {
  0: { text: '放行', cls: 'allow' },
  1: { text: '拦截', cls: 'deny' },
  2: { text: '人机验证', cls: 'log' },
  3: { text: '仅记录', cls: 'log' },
  4: { text: '硬封', cls: 'deny-strong' },
};

const DR_TARGETS = [
  ['path', '路径'], ['query', '查询参数'], ['body', '请求体'],
  ['header', '请求头'], ['cookie', 'Cookie'], ['user_agent', 'User-Agent'],
];
const DR_CATEGORIES = [
  ['custom', '自定义'], ['sqli', 'SQL 注入'], ['xss', 'XSS'], ['cmdi', '命令注入'],
  ['traversal', '路径穿越'], ['ssrf', 'SSRF'], ['xxe', 'XXE'], ['ssti', '模板注入'],
  ['nosql', 'NoSQL 注入'], ['ldap', 'LDAP/XPath'], ['webshell', 'Webshell'],
  ['scanner', '扫描器'], ['deserialization', '反序列化'], ['crlf', 'CRLF 注入'],
  ['upload', '恶意上传'], ['bruteforce', '暴力破解'], ['leak', '信息泄露'],
];
const DR_SEVERITY = [['low', '低（10 分）'], ['medium', '中（25 分）'], ['high', '高（50 分）'], ['critical', '严重（80 分）']];
const DR_SCORE = { low: 10, medium: 25, high: 50, critical: 80 };
const DR_CATEGORY_LABEL = Object.fromEntries(DR_CATEGORIES);
const DR_TARGET_LABEL = Object.fromEntries(DR_TARGETS);

const SUB_STATUS = { ok: { text: '正常', cls: 'allow' }, error: { text: '异常', cls: 'deny' }, pending: { text: '待拉取', cls: 'log' }, disabled: { text: '已停用', cls: '' } };
const SUB_ACTION_LABEL = { allow: '放行', block: '拒绝', challenge: '人机验证', log: '仅记录' };
const RULE_SOURCE_LABEL = { remote: '远端', cache: '缓存', none: '不可用', disabled: '已停用' };

function switchPolicyTab(tab) {
  policyTab = tab;
  document.querySelectorAll('#policy-tabs a').forEach(a => a.classList.toggle('active', a.dataset.ptab === tab));
  document.querySelectorAll('.page[data-page="policies"] .tab-panel').forEach(p => p.classList.toggle('active', p.dataset.ptab === tab));
  if (tab === 'rules') loadRules();
  else if (tab === 'detect') loadDetectRules();
  else if (tab === 'catalog') loadRuleCatalog();
  else if (tab === 'whitelist') loadWhitelist();
  else if (tab === 'subs') loadSubs();
}
function loadPoliciesPage() { switchPolicyTab(policyTab || 'rules'); }

// ==================== 1. ACL Rules (黑白名单) ====================
const condText = (c) => `${RULE_FIELD_LABEL[c.k] || c.k}${c.sub_k ? `(${c.sub_k})` : ''} ${RULE_OP_LABEL[c.op] || c.op} ${(c.v || []).join('、')}`;
const ruleSummary = (rule) => {
  const groups = (rule.pattern || []).filter(g => g.length);
  return groups.map(g => g.map(condText).join(' 且 ')).join(rule.match_mode === 'all' ? ' 且 ' : ' 或 ');
};
const ruleApplies = (rule) => !rule.scope?.length ? '<span class="muted">全部应用</span>'
  : rule.scope.map(id => esc(ruleCtx.apps.find(a => a.id === id)?.name || id)).join('、');

async function loadAclMode() {
  const el = document.getElementById('acl-mode'); if (!el) return;
  try { const r = await api('/acl/mode'); if (r?.mode) el.value = r.mode; } catch { /* ignore */ }
}
async function setAclMode(mode) {
  const el = document.getElementById('acl-mode');
  try {
    await api('/acl/mode', { method: 'POST', body: JSON.stringify({ mode }) });
    showMsg(mode === 'whitelist' ? '已切到白名单模式：仅放行白名单与内网' : '已切到黑名单模式：未命中规则正常放行');
  } catch (e) { if (el) el.value = mode === 'whitelist' ? 'blacklist' : 'whitelist'; showMsg('切换失败：' + e.message, 'error'); }
}

async function loadRules() {
  const el = document.getElementById('rules');
  loadAclMode();
  try {
    const data = await api('/rules');
    ruleCtx = { apps: data.apps || [], groups: data.ip_groups || [] };
    ruleCache = data.rules || [];
    updateRuleCounts();
    renderRules();
  } catch (e) { el.innerHTML = `<div class="empty">加载失败：${esc(e.message)}</div>`; }
}
function updateRuleCounts() {
  const set = (id, n) => { const el = document.getElementById(id); if (el) el.textContent = n; };
  set('cnt-0', ruleCache.filter(r => r.action === 0).length);
  set('cnt-1', ruleCache.filter(r => r.action === 1 || r.action === 4).length);
  set('cnt-other', ruleCache.filter(r => r.action === 2 || r.action === 3).length);
}
function tabFilter(r) {
  if (ruleTab === 'other') return r.action === 2 || r.action === 3;
  if (ruleTab === '1') return r.action === 1 || r.action === 4;
  return r.action === Number(ruleTab);
}
function renderRules() {
  const el = document.getElementById('rules');
  const q = (document.getElementById('rule-q')?.value || '').trim().toLowerCase();
  const rows = ruleCache.filter(tabFilter).filter(r => !q
    || (r.name || '').toLowerCase().includes(q) || r.id.toLowerCase().includes(q) || ruleSummary(r).toLowerCase().includes(q));
  if (!rows.length) { el.innerHTML = `<div class="empty">${ruleCache.length ? '该分类下暂无规则' : '还没有规则，点击右上角「+ 新建规则」'}</div>`; return; }

  el.innerHTML = `<table>
    <thead><tr><th style="width:60px">序号</th><th>规则名称</th><th>动作</th><th style="width:66px">启用</th><th style="width:72px">匹配</th><th>条件</th><th>生效应用</th><th style="width:130px">操作</th></tr></thead>
    <tbody>${rows.map(r => {
      const m = RULE_ACTION[r.action] || RULE_ACTION[1];
      return `<tr>
        <td class="mono muted">${r.seq || '—'}</td>
        <td><b>${esc(r.name || r.id)}</b><div class="cell-sub"><code>${esc(r.id)}</code></div></td>
        <td><span class="tag ${m.cls}">${m.text}</span></td>
        <td><label class="rswitch"><input type="checkbox" ${r.is_enabled !== false ? 'checked' : ''} onchange="toggleRule('${esc(r.id)}', this.checked)"><span></span></label></td>
        <td>${r.match_mode === 'all' ? '全部' : '任意'}</td>
        <td style="max-width:380px">${esc(ruleSummary(r)) || '—'}</td>
        <td>${ruleApplies(r)}</td>
        <td class="nowrap">
          <button type="button" class="btn btn-sm" onclick="showRuleForm('${esc(r.id)}')">编辑</button>
          <button type="button" class="btn btn-sm btn-danger" onclick="deleteRule('${esc(r.id)}')">删除</button>
        </td>
      </tr>`;
    }).join('')}</tbody></table>`;
}

function condRowHtml(c) {
  const field = c.k || 'src_ip', op = c.op || 'eq';
  const opts = Object.entries(RULE_FIELD_LABEL).map(([k, l]) => `<option value="${k}"${k === field ? ' selected' : ''}>${l}</option>`).join('');
  const ops = Object.entries(RULE_OP_LABEL).map(([k, l]) => `<option value="${k}"${k === op ? ' selected' : ''}>${l}</option>`).join('');
  return `<div class="cond-row">
    <select class="cond-k" style="width:130px" onchange="this.closest('.cond-row').querySelector('.cond-sub').style.display=this.value==='header'?'':'none'">${opts}</select>
    <select class="cond-op" style="width:105px">${ops}</select>
    <input class="cond-sub" style="width:110px;display:${field === 'header' ? '' : 'none'}" placeholder="头名" value="${esc(c.sub_k || '')}">
    <input class="cond-v" style="flex:1;min-width:140px" placeholder="匹配值，多个逗号分隔" value="${esc((c.v || []).join(', '))}">
    <button type="button" class="btn btn-sm btn-danger" onclick="this.closest('.cond-row').remove()">×</button>
  </div>`;
}
function renderCondEditor(pattern) {
  document.getElementById('rule-conds').innerHTML = pattern.map((g, gi) =>
    `<div class="cond-group"><div class="cond-group-head">条件组 ${gi + 1}</div>${g.map(condRowHtml).join('')}</div>`).join('');
}
function addOrCond() {
  document.getElementById('rule-conds').insertAdjacentHTML('beforeend', `<div class="cond-group"><div class="cond-group-head">条件组</div>${condRowHtml({ k: 'src_ip', op: 'eq', v: [''] })}</div>`);
  document.querySelectorAll('#rule-conds .cond-group-head').forEach((el, i) => el.textContent = `条件组 ${i + 1}`);
}
function addAndCond() {
  const gs = document.querySelectorAll('#rule-conds .cond-group');
  if (!gs.length) return addOrCond();
  gs[gs.length - 1].insertAdjacentHTML('beforeend', condRowHtml({ k: 'src_ip', op: 'eq', v: [''] }));
}
function showRuleForm(id) {
  editingRule = id ? ruleCache.find(r => r.id === id) : null;
  const r = editingRule || { id: '', name: '', action: Number(ruleTab === 'other' ? 2 : ruleTab), match_mode: 'any', is_enabled: true, scope: [], pattern: [[{ k: 'src_ip', op: 'eq', v: [''] }]] };
  document.getElementById('rule-modal-title').innerHTML = editingRule ? `编辑规则 <code>${esc(r.id)}</code>` : '新建规则';
  document.getElementById('rule-name').value = r.name || '';
  document.querySelectorAll('input[name="rule-action"]').forEach(el => el.checked = Number(el.value) === Number(r.action ?? 1));
  document.getElementById('rule-match-mode').value = r.match_mode === 'all' ? 'all' : 'any';
  document.getElementById('rule-enabled').checked = r.is_enabled !== false;
  const sel = document.getElementById('rule-scope');
  const picked = new Set(r.scope || []);
  sel.innerHTML = ruleCtx.apps.length ? ruleCtx.apps.map(a => `<option value="${esc(a.id)}"${picked.has(a.id) ? ' selected' : ''}>${esc(a.name || a.id)}</option>`).join('') : '<option value="" disabled>暂无应用</option>';
  msRender('rule-scope');
  renderCondEditor(r.pattern?.length ? r.pattern : [[{ k: 'src_ip', op: 'eq', v: [''] }]]);
  document.getElementById('rule-modal').classList.add('show');
  setTimeout(() => document.getElementById('rule-name')?.focus(), 30);
}
function hideRuleForm() { document.getElementById('rule-modal').classList.remove('show'); editingRule = null; }

async function submitRule(e) {
  e.preventDefault();
  const pattern = [...document.querySelectorAll('#rule-conds .cond-group')].map(g =>
    [...g.querySelectorAll('.cond-row')].map(row => {
      const k = row.querySelector('.cond-k').value, op = row.querySelector('.cond-op').value;
      const sub = row.querySelector('.cond-sub').value.trim();
      const v = row.querySelector('.cond-v').value.split(',').map(s => s.trim()).filter(Boolean);
      const c = { k, op, v }; if (k === 'header' && sub) c.sub_k = sub; return c;
    }).filter(c => c.v.length)).filter(g => g.length);
  const action = document.querySelector('input[name="rule-action"]:checked');
  const rule = {
    id: editingRule ? editingRule.id : '',
    name: document.getElementById('rule-name').value.trim(),
    is_enabled: document.getElementById('rule-enabled').checked,
    action: action ? Number(action.value) : 1,
    match_mode: document.getElementById('rule-match-mode').value,
    scope: [...document.getElementById('rule-scope').selectedOptions].map(o => o.value),
    expires_at: editingRule?.expires_at ?? null, seq: editingRule?.seq ?? 0, created_at: editingRule?.created_at ?? null, pattern,
  };
  if (!rule.name) return showMsg('请填写规则名称', 'error');
  if (!rule.pattern.length) return showMsg('至少需要一个有效匹配条件', 'error');
  if (rule.pattern.some(g => g.some(c => c.k === 'header' && !c.sub_k))) return showMsg('请求头条件必须填写头名', 'error');
  const btn = document.getElementById('rule-submit'); btn.disabled = true;
  try {
    await api('/rules', { method: 'POST', body: JSON.stringify(rule) });
    showMsg(`规则「${rule.name}」已保存`); hideRuleForm(); loadRules();
  } catch (err) { showMsg('保存失败：' + err.message, 'error'); }
  finally { btn.disabled = false; }
}
async function toggleRule(id, enabled) {
  const r = ruleCache.find(x => x.id === id); if (!r) return;
  try { await api('/rules', { method: 'POST', body: JSON.stringify({ ...r, is_enabled: enabled }) }); showMsg(`${r.name || id} 已${enabled ? '启用' : '停用'}`); loadRules(); }
  catch (e) { showMsg('操作失败：' + e.message, 'error'); loadRules(); }
}
async function deleteRule(id) {
  const r = ruleCache.find(x => x.id === id);
  const ok = await uiConfirm(`删除规则「${r ? (r.name || id) : id}」？`, { title: '删除规则', okText: '确认删除', danger: true });
  if (!ok) return;
  try { await api('/rules/' + encodeURIComponent(id), { method: 'DELETE' }); showMsg('已删除'); loadRules(); }
  catch (e) { showMsg('删除失败：' + e.message, 'error'); }
}

function exportCustomRules() { download('/api/custom-rules/export', 'homewaf-custom-rules.json'); }
async function readRulesFile(input) {
  const file = input.files?.[0]; if (!file) return;
  try {
    const data = JSON.parse(await file.text());
    const append = await uiConfirm('要如何导入这份规则 JSON？', { title: '导入规则', okText: '追加到现有规则', cancelText: '整体替换' });
    const res = await api('/custom-rules' + (append ? '?mode=append' : ''), { method: 'POST', body: JSON.stringify(data) });
    showMsg(`导入成功，当前共 ${res.count} 条规则`);
    loadRules();
  } catch (e) { showMsg('导入失败：' + e.message, 'error'); }
  finally { input.value = ''; }
}

// ==================== 2. Custom Detect Rules ====================
async function loadDetectRules() {
  const el = document.getElementById('detect-rules');
  try { const data = await api('/detect-rules'); drCache = data.rules || []; renderDetectRules(); }
  catch (e) { el.innerHTML = `<div class="empty">加载失败：${esc(e.message)}</div>`; }
}
function renderDetectRules() {
  const el = document.getElementById('detect-rules');
  const q = (document.getElementById('dr-q')?.value || '').trim().toLowerCase();
  const rows = drCache.filter(r => !q || (r.name || '').toLowerCase().includes(q) || (r.pattern || '').toLowerCase().includes(q) || r.id.toLowerCase().includes(q));
  if (!rows.length) { el.innerHTML = `<div class="empty">${drCache.length ? '没有匹配的规则' : '还没有自定义检测规则'}</div>`; return; }

  // Fixed: includes Action column (拦截 vs 仅记录)!
  el.innerHTML = `<table>
    <thead><tr><th>规则名称</th><th>匹配正则</th><th>作用对象</th><th>分类</th><th>动作</th><th>分值</th><th style="width:66px">启用</th><th style="width:130px">操作</th></tr></thead>
    <tbody>${rows.map(r => `<tr>
      <td><b>${esc(r.name || r.id)}</b><div class="cell-sub"><code>${esc(r.id)}</code>${r.note ? ' · ' + esc(r.note) : ''}</div></td>
      <td style="max-width:300px"><code style="word-break:break-all">${esc(r.pattern)}</code>${r.keywords?.length ? `<div class="cell-sub">关键词：${esc(r.keywords.join(', '))}</div>` : ''}</td>
      <td>${(r.targets || []).map(t => `<span class="tag">${esc(DR_TARGET_LABEL[t] || t)}</span>`).join(' ')}</td>
      <td>${esc(DR_CATEGORY_LABEL[r.category] || r.category)}</td>
      <td><span class="tag ${r.action === 'log' ? 'log' : 'deny'}">${r.action === 'log' ? '仅记录' : '拦截'}</span></td>
      <td><span class="tag ${r.severity === 'critical' || r.severity === 'high' ? 'deny' : 'log'}">${DR_SCORE[r.severity] || 0}</span></td>
      <td><label class="rswitch"><input type="checkbox" ${r.enabled !== false ? 'checked' : ''} onchange="toggleDetectRule('${esc(r.id)}', this.checked)"><span></span></label></td>
      <td class="nowrap">
        <button type="button" class="btn btn-sm" onclick="showDetectForm('${esc(r.id)}')">编辑</button>
        <button type="button" class="btn btn-sm btn-danger" onclick="deleteDetectRule('${esc(r.id)}')">删除</button>
      </td>
    </tr>`).join('')}</tbody></table>`;
}
function showDetectForm(id) {
  editingDr = id ? drCache.find(r => r.id === id) : null;
  const r = editingDr || { id: '', name: '', enabled: true, pattern: '', keywords: [], targets: ['path', 'query', 'body'], category: 'custom', severity: 'high', action: 'block', note: '' };
  document.getElementById('dr-modal-title').textContent = editingDr ? '编辑检测规则' : '新建检测规则';
  document.getElementById('dr-id').value = r.id || ''; document.getElementById('dr-id').readOnly = !!editingDr;
  document.getElementById('dr-name').value = r.name || '';
  document.getElementById('dr-pattern').value = r.pattern || '';
  document.getElementById('dr-keywords').value = (r.keywords || []).join(', ');
  document.getElementById('dr-action').value = r.action === 'log' ? 'log' : 'block';
  document.getElementById('dr-note').value = r.note || '';
  document.getElementById('dr-test').value = '';
  document.getElementById('dr-test-result').textContent = '';
  document.getElementById('dr-targets').innerHTML = DR_TARGETS.map(([v, l]) => `<label class="check"><input type="checkbox" class="dr-target" value="${v}" ${(r.targets || []).includes(v) ? 'checked' : ''}> ${l}</label>`).join('');
  document.getElementById('dr-category').innerHTML = DR_CATEGORIES.map(([v, l]) => `<option value="${v}" ${v === r.category ? 'selected' : ''}>${l}</option>`).join('');
  document.getElementById('dr-severity').innerHTML = DR_SEVERITY.map(([v, l]) => `<option value="${v}" ${v === r.severity ? 'selected' : ''}>${l}</option>`).join('');
  document.getElementById('dr-modal').classList.add('show');
  setTimeout(() => document.getElementById('dr-name')?.focus(), 30);
}
function hideDetectForm() { document.getElementById('dr-modal').classList.remove('show'); editingDr = null; }
async function submitDetectRule(e) {
  e.preventDefault();
  const rule = {
    id: editingDr ? editingDr.id : document.getElementById('dr-id').value.trim(),
    name: document.getElementById('dr-name').value.trim(),
    enabled: editingDr ? editingDr.enabled !== false : true,
    pattern: document.getElementById('dr-pattern').value.trim(),
    keywords: document.getElementById('dr-keywords').value.split(',').map(s => s.trim()).filter(Boolean),
    targets: [...document.querySelectorAll('#dr-targets .dr-target:checked')].map(el => el.value),
    category: document.getElementById('dr-category').value,
    severity: document.getElementById('dr-severity').value,
    action: document.getElementById('dr-action').value,
    note: document.getElementById('dr-note').value.trim(),
  };
  if (!rule.name || !rule.pattern) return showMsg('请填写规则名称与正则', 'error');
  if (!rule.targets.length) return showMsg('请至少选择一个作用对象', 'error');
  const btn = document.getElementById('dr-submit'); btn.disabled = true;
  try {
    await api('/detect-rules', { method: 'POST', body: JSON.stringify(rule) });
    showMsg(`检测规则「${rule.name}」已保存`); hideDetectForm(); loadDetectRules(); ruleNames = null;
  } catch (err) { showMsg('保存失败：' + err.message, 'error'); }
  finally { btn.disabled = false; }
}
async function toggleDetectRule(id, enabled) {
  const r = drCache.find(x => x.id === id); if (!r) return;
  try { await api('/detect-rules', { method: 'POST', body: JSON.stringify({ ...r, enabled }) }); showMsg(`${r.name || id} 已${enabled ? '启用' : '停用'}`); loadDetectRules(); }
  catch (e) { showMsg('操作失败：' + e.message, 'error'); loadDetectRules(); }
}
async function deleteDetectRule(id) {
  const r = drCache.find(x => x.id === id);
  const ok = await uiConfirm(`删除检测规则「${r ? (r.name || id) : id}」？`, { title: '删除检测规则', okText: '确认删除', danger: true });
  if (!ok) return;
  try { await api('/detect-rules/' + encodeURIComponent(id), { method: 'DELETE' }); showMsg('已删除'); loadDetectRules(); ruleNames = null; }
  catch (e) { showMsg('删除失败：' + e.message, 'error'); }
}
async function testDetectPattern() {
  const pattern = document.getElementById('dr-pattern').value.trim();
  const sample = document.getElementById('dr-test').value;
  const out = document.getElementById('dr-test-result');
  if (!pattern) { out.textContent = '请先输入正则'; return; }
  try {
    const r = await api('/detect-rules/test', { method: 'POST', body: JSON.stringify({ pattern, sample }) });
    out.style.color = r.matched ? 'var(--ok)' : 'var(--muted)';
    out.textContent = r.matched ? `命中（归一化后：${r.normalized || sample}）` : '未命中';
  } catch (e) { out.style.color = 'var(--danger)'; out.textContent = '正则错误：' + e.message; }
}

// ==================== 3. Built-in Rule Catalog (Wired /api/rule-catalog!) ====================
async function loadRuleCatalog(force = false) {
  const el = document.getElementById('rule-catalog');
  if (!catalogCache.length || force) {
    try {
      const c = await api('/rule-catalog');
      catalogCache = c.rules || [];
      ruleNames = Object.fromEntries(catalogCache.map(r => [r.id, r.name]));
      const srcSel = document.getElementById('cat-source');
      if (srcSel) {
        const sources = [...new Set(catalogCache.map(r => r.source).filter(Boolean))];
        srcSel.innerHTML = '<option value="">全部来源</option>' + sources.map(s => `<option value="${esc(s)}">${esc(s)}</option>`).join('');
      }
    } catch (e) { el.innerHTML = `<div class="empty">加载失败：${esc(e.message)}</div>`; return; }
  }
  renderRuleCatalog();
}
function renderRuleCatalog() {
  const el = document.getElementById('rule-catalog');
  const q = (document.getElementById('cat-q')?.value || '').trim().toLowerCase();
  const src = document.getElementById('cat-source')?.value || '';
  const rows = catalogCache.filter(r => (!src || r.source === src) && (!q || [r.id, r.name, r.category, catLabel(r.category)].join(' ').toLowerCase().includes(q)));
  if (!rows.length) { el.innerHTML = '<div class="empty">没有匹配的规则</div>'; return; }
  el.innerHTML = `<table>
    <thead><tr><th>规则名称</th><th>规则 ID</th><th>分类</th><th>来源</th><th style="width:120px">操作</th></tr></thead>
    <tbody>${rows.map(r => `<tr>
      <td><b>${esc(r.name || r.id)}</b></td>
      <td><code>${esc(r.id)}</code></td>
      <td><span class="tag">${esc(catLabel(r.category))}</span></td>
      <td><span class="tag acc">${esc(r.source || 'builtin')}</span></td>
      <td><button type="button" class="btn btn-sm" onclick="quickExemptRule('${esc(r.id)}')">加白豁免</button></td>
    </tr>`).join('')}</tbody></table>`;
}
async function quickExemptRule(ruleId) {
  switchPolicyTab('whitelist');
  await loadWhitelist();
  showWlForm(ruleId);
}

// ==================== 4. Whitelist (误报豁免) ====================
async function loadWhitelist() {
  const el = document.getElementById('whitelist');
  try {
    const [rows, apps, catalog] = await Promise.all([api('/whitelist'), api('/apps'), api('/rule-catalog')]);
    wlCtx = { apps: apps || [], rules: catalog?.rules || [] };
    if (!rows.length) { el.innerHTML = '<div class="empty">暂无误报豁免。正常业务被误拦时，在此针对具体应用/路径/规则添加豁免。</div>'; return; }
    el.innerHTML = `<table>
      <thead><tr><th>ID</th><th>应用</th><th>路径前缀</th><th>豁免规则</th><th>备注</th><th style="width:84px">操作</th></tr></thead>
      <tbody>${rows.map(w => `<tr>
        <td><code>${esc(w.id)}</code></td>
        <td>${w.app ? esc(wlCtx.apps.find(x => x.id === w.app)?.name || w.app) : '<span class="muted">全部</span>'}</td>
        <td>${w.path ? `<code>${esc(w.path)}</code>` : '<span class="muted">不限</span>'}</td>
        <td>${w.rule_id ? esc(wlCtx.rules.find(x => x.id === w.rule_id)?.name || w.rule_id) : '<span class="tag log">跳过全部检测</span>'}</td>
        <td>${esc(w.note || '—')}</td>
        <td><button type="button" class="btn btn-sm btn-danger" onclick="deleteWl('${esc(w.id)}')">删除</button></td>
      </tr>`).join('')}</tbody></table>`;
  } catch (e) { el.innerHTML = `<div class="empty">加载失败：${esc(e.message)}</div>`; }
}
function showWlForm(presetRuleId = '') {
  document.getElementById('wl-form').style.display = '';
  document.getElementById('wl-path').value = '';
  document.getElementById('wl-note').value = '';
  document.getElementById('wl-app').innerHTML = '<option value="">全部应用</option>' + wlCtx.apps.map(a => `<option value="${esc(a.id)}">${esc(a.name || a.id)}</option>`).join('');
  document.getElementById('wl-rule').innerHTML = '<option value="">跳过全部检测</option>' + wlCtx.rules.map(r => `<option value="${esc(r.id)}" ${r.id === presetRuleId ? 'selected' : ''}>${esc(r.name || r.id)}（${esc(r.id)}）</option>`).join('');
  document.getElementById('wl-app').focus();
}
function hideWlForm() { document.getElementById('wl-form').style.display = 'none'; }
async function submitWl(e) {
  e.preventDefault();
  const app = document.getElementById('wl-app').value.trim();
  const path = document.getElementById('wl-path').value.trim();
  const ruleId = document.getElementById('wl-rule').value.trim();
  const note = document.getElementById('wl-note').value.trim();
  if (!app && !path && !ruleId) return showMsg('至少填写应用、路径或规则之一', 'error');
  if (path && !path.startsWith('/')) return showMsg('路径前缀必须以 / 开头', 'error');
  const btn = document.getElementById('wl-submit'); btn.disabled = true;
  try {
    await api('/whitelist', { method: 'POST', body: JSON.stringify({ app: app || null, path: path || null, rule_id: ruleId || null, note: note || null }) });
    showMsg('豁免已添加'); hideWlForm(); loadWhitelist();
  } catch (err) { showMsg('添加失败：' + err.message, 'error'); }
  finally { btn.disabled = false; }
}
async function deleteWl(id) {
  const ok = await uiConfirm(`删除白名单豁免 ${id}？`, { title: '删除豁免', okText: '确认删除', danger: true });
  if (!ok) return;
  try { await api('/whitelist/' + encodeURIComponent(id), { method: 'DELETE' }); showMsg('已删除'); loadWhitelist(); }
  catch (e) { showMsg('删除失败：' + e.message, 'error'); }
}

// ==================== 5. Subscriptions ====================
function defaultSubConfig(kind) {
  if (kind === 'ip_list') return { name: '', label: '', enabled: true, source: { kind: 'http', url: '', format: 'auto', interval: '1h', timeout: '15s', headers: {} }, action: 'block', scope: [], expires: '24h', guards: {}, on_failure: 'keep-last' };
  return { name: '', label: '', url: '', enabled: true, channel: 'stable', auto_update: true, check_interval: '6h', update_window: null, timeout: '20s', max_size: '4MB', headers: {}, require_signature: true, public_key: null, shadow_period: null, rollback_on_error: true, pinned_version: null };
}
async function loadSubs() {
  const el = document.getElementById('subs');
  try {
    const data = await api('/subscriptions');
    subsCache = data.items || [];
    if (!subsCache.length) { el.innerHTML = '<div class="empty">暂无订阅源，点击右上角「+ 添加订阅」</div>'; return; }
    el.innerHTML = `<table>
      <thead><tr><th>名称</th><th>类型</th><th>地址</th><th>条目</th><th>状态</th><th>最近更新</th><th style="width:210px">操作</th></tr></thead>
      <tbody>${subsCache.map(s => {
        const st = SUB_STATUS[s.status] || { text: s.status, cls: '' };
        const detail = s.kind === 'ip_list' ? (s.action ? `命中${SUB_ACTION_LABEL[s.action] || s.action}` : '') : (s.source ? `来源 ${RULE_SOURCE_LABEL[s.source] || s.source}` : '');
        return `<tr>
          <td><b>${esc(s.display_name)}</b><div class="cell-sub"><code>${esc(s.name)}</code></div>${s.error ? `<div class="cell-sub" style="color:var(--danger)">${esc(s.error)}</div>` : ''}</td>
          <td><span class="tag">${esc(s.kind_label)}</span></td>
          <td style="max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${esc(s.url)}"><code>${esc(s.url)}</code></td>
          <td>${fmtNum(s.entries)}${detail ? `<div class="cell-sub">${esc(detail)}</div>` : ''}</td>
          <td><span class="tag ${st.cls}">${st.text}</span></td>
          <td class="nowrap">${s.last_fetch ? fmtTime(s.last_fetch) : '—'}${s.next_check ? `<div class="cell-sub">下次 ${fmtTime(s.next_check)}</div>` : ''}</td>
          <td class="nowrap">
            <button type="button" class="btn btn-sm" onclick="editSub('${esc(s.kind)}','${esc(s.name)}')">编辑</button>
            <button type="button" class="btn btn-sm" onclick="refreshSub('${esc(s.kind)}','${esc(s.name)}',false)">刷新</button>
            ${s.kind === 'ip_list' ? `<button type="button" class="btn btn-sm" onclick="forceRefreshSub('${esc(s.kind)}','${esc(s.name)}')">强制</button>` : ''}
            <button type="button" class="btn btn-sm btn-danger" onclick="deleteSub('${esc(s.kind)}','${esc(s.name)}')">删除</button>
          </td>
        </tr>`;
      }).join('')}</tbody></table>`;
  } catch (e) { el.innerHTML = `<div class="empty">加载失败：${esc(e.message)}</div>`; }
}
function syncSubKind() {
  const kind = document.getElementById('sf-kind').value;
  document.querySelectorAll('#sub-form .kind-ip').forEach(el => el.style.display = kind === 'ip_list' ? '' : 'none');
  document.querySelectorAll('#sub-form .kind-rule').forEach(el => el.style.display = kind === 'rule_pack' ? '' : 'none');
  document.getElementById('sf-version').disabled = kind !== 'rule_pack' || document.getElementById('sf-channel').value !== 'pinned';
  document.getElementById('sub-hint').textContent = kind === 'ip_list' ? 'IP 组拉取 CIDR 列表，命中后按设定动作处理。' : '规则包需 Ed25519 验签，影子期内只记录不拦截。';
  syncSubSource();
}
function syncSubSource() {
  const esa = document.getElementById('sf-source-kind').value === 'aliyun_esa';
  document.querySelectorAll('#sub-form .src-esa').forEach(el => el.style.display = esa ? '' : 'none');
  document.getElementById('sf-url').disabled = esa; document.getElementById('sf-url').required = !esa;
  document.getElementById('sf-url-row').style.display = esa && document.getElementById('sf-kind').value === 'ip_list' ? 'none' : '';
}
function onSubKindChange() {
  if (!editingSub) {
    const isIp = document.getElementById('sf-kind').value === 'ip_list';
    document.getElementById('sf-interval').value = isIp ? '1h' : '6h';
    document.getElementById('sf-timeout').value = isIp ? '15s' : '20s';
  }
  syncSubKind();
}
async function showSubForm(sub) {
  editingSub = sub || null;
  const kind = sub ? sub.kind : 'ip_list';
  const cfg = sub ? JSON.parse(JSON.stringify(sub.config)) : defaultSubConfig(kind);
  document.getElementById('sub-form').style.display = '';
  document.getElementById('sf-kind').value = kind; document.getElementById('sf-kind').disabled = !!sub;
  const set = (id, v) => document.getElementById(id).value = v ?? '';
  set('sf-label', cfg.label); set('sf-name', cfg.name); set('sf-url', kind === 'ip_list' ? cfg.source?.url : cfg.url);
  set('sf-source-kind', kind === 'ip_list' ? (cfg.source?.kind || 'http') : 'http');
  set('sf-esa-ak', cfg.source?.aliyun?.access_key_id); set('sf-esa-sk', cfg.source?.aliyun?.access_key_secret);
  set('sf-esa-site', cfg.source?.aliyun?.site_id); set('sf-esa-region', cfg.source?.aliyun?.region || 'cn-hangzhou');
  set('sf-interval', kind === 'ip_list' ? cfg.source?.interval : cfg.check_interval);
  set('sf-timeout', kind === 'ip_list' ? cfg.source?.timeout : cfg.timeout);
  set('sf-action', cfg.action || 'block'); set('sf-channel', cfg.channel || 'stable');
  set('sf-version', cfg.pinned_version); set('sf-shadow', cfg.shadow_period);
  set('sf-window', cfg.update_window); set('sf-maxsize', cfg.max_size || '4MB'); set('sf-key', cfg.public_key);
  document.getElementById('sf-name').readOnly = !!sub;
  document.getElementById('sf-enabled').checked = cfg.enabled !== false;
  document.getElementById('sf-auto').checked = cfg.auto_update !== false;
  document.getElementById('sf-sig').checked = cfg.require_signature !== false;
  document.getElementById('sf-rollback').checked = cfg.rollback_on_error !== false;
  document.getElementById('sf-submit').textContent = sub ? '保存并拉取' : '添加并拉取';
  const sel = document.getElementById('sf-scope'), picked = new Set(cfg.scope || []);
  let apps = []; try { apps = await api('/apps'); } catch { /* ignore */ }
  sel.innerHTML = apps.length ? apps.map(a => `<option value="${esc(a.id)}"${picked.has(a.id) ? ' selected' : ''}>${esc(a.name || a.id)}</option>`).join('') : '<option value="" disabled>暂无应用</option>';
  msRender('sf-scope');
  syncSubKind();
}
function hideSubForm() { document.getElementById('sub-form').style.display = 'none'; document.getElementById('sf-kind').disabled = false; editingSub = null; }
function editSub(kind, name) { const s = subsCache.find(x => x.kind === kind && x.name === name); if (s) showSubForm(s); }
async function submitSub(e) {
  e.preventDefault();
  const kind = document.getElementById('sf-kind').value, name = document.getElementById('sf-name').value.trim();
  const label = document.getElementById('sf-label').value.trim(), url = document.getElementById('sf-url').value.trim();
  const srcKind = kind === 'ip_list' ? document.getElementById('sf-source-kind').value : 'http';
  if (!/^[A-Za-z0-9_-]{1,64}$/.test(name)) return showMsg('标识仅限字母、数字、横线与下划线', 'error');
  if (srcKind === 'http' && !url.startsWith('https://')) return showMsg('订阅地址必须使用 HTTPS', 'error');
  const cfg = editingSub ? JSON.parse(JSON.stringify(editingSub.config)) : defaultSubConfig(kind);
  cfg.name = name; cfg.label = label; cfg.enabled = document.getElementById('sf-enabled').checked;
  if (kind === 'ip_list') {
    cfg.source = { ...(cfg.source || {}), kind: srcKind, interval: document.getElementById('sf-interval').value.trim() || '1h', timeout: document.getElementById('sf-timeout').value.trim() || '15s', format: cfg.source?.format || 'auto', headers: cfg.source?.headers || {} };
    if (srcKind === 'aliyun_esa') {
      const ak = document.getElementById('sf-esa-ak').value.trim(), sk = document.getElementById('sf-esa-sk').value.trim(), site = document.getElementById('sf-esa-site').value.trim();
      if (!ak || !sk || !site) return showMsg('请补全阿里云 ESA 凭证与站点 ID', 'error');
      cfg.source.url = ''; cfg.source.aliyun = { access_key_id: ak, access_key_secret: sk, site_id: site, region: document.getElementById('sf-esa-region').value.trim() || 'cn-hangzhou' };
    } else { cfg.source.url = url; delete cfg.source.aliyun; }
    cfg.action = document.getElementById('sf-action').value;
    cfg.scope = [...document.getElementById('sf-scope').selectedOptions].map(o => o.value);
  } else {
    const channel = document.getElementById('sf-channel').value, version = document.getElementById('sf-version').value.trim();
    const key = document.getElementById('sf-key').value.trim(), sig = document.getElementById('sf-sig').checked;
    if (channel === 'pinned' && !version) return showMsg('固定版本需填版本号', 'error');
    if (sig && !key) return showMsg('强制验签需填 Ed25519 公钥', 'error');
    Object.assign(cfg, { url, channel, pinned_version: channel === 'pinned' ? version : null, check_interval: document.getElementById('sf-interval').value.trim() || '6h', timeout: document.getElementById('sf-timeout').value.trim() || '20s', max_size: document.getElementById('sf-maxsize').value.trim() || '4MB', shadow_period: document.getElementById('sf-shadow').value.trim() || null, update_window: document.getElementById('sf-window').value.trim() || null, public_key: key || null, require_signature: sig, auto_update: document.getElementById('sf-auto').checked, rollback_on_error: document.getElementById('sf-rollback').checked });
  }
  const btn = document.getElementById('sf-submit'); btn.disabled = true; btn.textContent = '拉取中…';
  try {
    const res = await api('/subscriptions', { method: 'POST', body: JSON.stringify({ kind, config: cfg }) });
    showMsg(res?.warning || `订阅「${label || name}」已保存`, res?.warning ? 'warn' : 'ok');
    hideSubForm(); loadSubs();
  } catch (err) { showMsg('保存失败：' + err.message, 'error'); }
  finally { btn.disabled = false; btn.textContent = editingSub ? '保存并拉取' : '添加并拉取'; }
}
async function refreshSub(kind, name, force) {
  try {
    const res = await api(`/subscriptions/${kind}/${encodeURIComponent(name)}/refresh${force ? '?force=true' : ''}`, { method: 'POST' });
    showMsg(res?.warning || `${name} 已${force ? '强制更新' : '刷新'}`, res?.warning ? 'warn' : 'ok');
    loadSubs();
  } catch (e) { showMsg('刷新失败：' + e.message, 'error'); }
}
async function forceRefreshSub(kind, name) {
  const ok = await uiConfirm('强制更新会跳过「变更幅度超 50%」保护，直接应用最新列表。确定继续？', { title: '强制更新订阅', okText: '强制更新', danger: true });
  if (ok) refreshSub(kind, name, true);
}
async function deleteSub(kind, name) {
  const ok = await uiConfirm(`删除订阅 ${name}？其规则将立即失效。`, { title: '删除订阅', okText: '确认删除', danger: true });
  if (!ok) return;
  try { await api(`/subscriptions/${kind}/${encodeURIComponent(name)}`, { method: 'DELETE' }); showMsg('已删除'); loadSubs(); }
  catch (e) { showMsg('删除失败：' + e.message, 'error'); }
}

document.addEventListener('DOMContentLoaded', () => {
  document.getElementById('policy-tabs')?.addEventListener('click', (e) => {
    const a = e.target.closest('a[data-ptab]'); if (a) switchPolicyTab(a.dataset.ptab);
  });
  document.getElementById('rule-tabs')?.addEventListener('click', (e) => {
    const a = e.target.closest('a[data-ruletab]'); if (!a) return;
    ruleTab = a.dataset.ruletab;
    document.querySelectorAll('#rule-tabs a').forEach(x => x.classList.toggle('active', x === a));
    renderRules();
  });
});
