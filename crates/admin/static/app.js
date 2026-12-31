/* ============================================================================
   HomeWAF Console — Core Utilities, Theme, Auth, Router & In-App Modals
   ========================================================================== */

const TOKEN_KEY = 'homewaf.admin.session';
const THEME_KEY = 'homewaf.admin.theme';

const adminToken = () => localStorage.getItem(TOKEN_KEY) || '';

// -------------------- Theme (Light / Dark) --------------------
const SUN_ICON = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M4.93 19.07l1.41-1.41M17.66 6.34l1.41-1.41"/></svg>';
const MOON_ICON = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/></svg>';

function currentTheme() {
  return document.documentElement.getAttribute('data-theme') || 'light';
}

function applyTheme(theme) {
  const t = theme === 'dark' ? 'dark' : 'light';
  document.documentElement.setAttribute('data-theme', t);
  localStorage.setItem(THEME_KEY, t);
  const icon = t === 'dark' ? SUN_ICON : MOON_ICON;
  ['theme-btn', 'login-theme-btn'].forEach(id => {
    const el = document.getElementById(id);
    if (el) el.innerHTML = icon;
  });
  // Refresh active chart colors when switching themes
  if (typeof refreshChartsForTheme === 'function') refreshChartsForTheme();
}

function toggleTheme() {
  applyTheme(currentTheme() === 'dark' ? 'light' : 'dark');
}

applyTheme(localStorage.getItem(THEME_KEY) || 'light');

// -------------------- Mobile Nav --------------------
function toggleMobileNav(open) {
  document.getElementById('sidebar')?.classList.toggle('open', !!open);
  document.getElementById('sidebar-scrim')?.classList.toggle('open', !!open);
}

// -------------------- API & Downloads --------------------
function errorText(status, raw, fallback) {
  const text = (raw || '').trim();
  const html = !text || text.startsWith('<');
  if (html) {
    if (status === 502 || status === 503) return `管理面暂时不可达（${status}）：请检查代理与管理端口连通性`;
    if (status === 504) return '管理面响应超时（504）';
    return `请求失败（${status}）${fallback ? ' · ' + fallback : ''}`;
  }
  const t = text.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
  return t.length > 220 ? t.slice(0, 220) + '…' : t;
}

const api = async (path, opts = {}) => {
  const headers = { 'Content-Type': 'application/json', ...(opts.headers || {}) };
  const token = adminToken();
  if (token) headers.Authorization = 'Bearer ' + token;
  const res = await fetch('/api' + path, { ...opts, headers });
  if (res.status === 401) {
    showLogin('登录已失效，请重新登录');
    throw new Error('需要认证');
  }
  if (!res.ok) throw new Error(errorText(res.status, await res.text(), res.statusText));
  return res.status === 204 ? null : res.json();
};

async function download(url, fallback = 'export') {
  const headers = {};
  const token = adminToken();
  if (token) headers.Authorization = 'Bearer ' + token;
  try {
    const res = await fetch(url, { headers });
    if (res.status === 401) { showLogin('登录已失效，请重新登录'); return; }
    if (!res.ok) { showMsg('下载失败：' + (await res.text()), 'error'); return; }
    const cd = res.headers.get('content-disposition') || '';
    const m = cd.match(/filename\*?=(?:UTF-8'')?["']?([^"';]+)/i);
    const name = m ? decodeURIComponent(m[1]) : fallback;
    const a = document.createElement('a');
    a.href = URL.createObjectURL(await res.blob());
    a.download = name;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 10000);
  } catch (e) {
    showMsg('下载失败：' + e.message, 'error');
  }
}

// -------------------- Toasts --------------------
function showMsg(text, kind = 'ok') {
  const region = document.getElementById('toast-region');
  if (!region) return;
  const toast = document.createElement('div');
  toast.className = 'toast ' + kind;
  toast.textContent = text;
  region.appendChild(toast);
  setTimeout(() => {
    toast.style.opacity = '0';
    toast.style.transition = 'opacity 180ms';
    setTimeout(() => toast.remove(), 200);
  }, kind === 'error' ? 5000 : 3200);
}

// -------------------- In-App Confirm / Prompt Modals --------------------
let _confirmResolver = null;
function uiConfirm(message, opts = {}) {
  return new Promise(resolve => {
    _confirmResolver = resolve;
    document.getElementById('confirm-title').textContent = opts.title || '确认操作';
    document.getElementById('confirm-message').textContent = message;
    const okBtn = document.getElementById('confirm-ok-btn');
    okBtn.textContent = opts.okText || '确定';
    okBtn.className = 'btn ' + (opts.danger ? 'btn-danger' : 'btn-primary');
    document.getElementById('confirm-cancel-btn').textContent = opts.cancelText || '取消';
    document.getElementById('confirm-modal').classList.add('show');
    setTimeout(() => okBtn.focus(), 20);
  });
}
function resolveConfirm(val) {
  document.getElementById('confirm-modal').classList.remove('show');
  const r = _confirmResolver;
  _confirmResolver = null;
  if (r) r(!!val);
}

let _promptResolver = null;
function uiPrompt(title, label, defaultValue = '', opts = {}) {
  return new Promise(resolve => {
    _promptResolver = resolve;
    document.getElementById('prompt-title').textContent = title;
    document.getElementById('prompt-label').textContent = label;
    const input = document.getElementById('prompt-input');
    input.type = opts.type || 'text';
    input.value = defaultValue;
    input.placeholder = opts.placeholder || '';
    document.getElementById('prompt-ok-btn').textContent = opts.okText || '确定';
    document.getElementById('prompt-modal').classList.add('show');
    setTimeout(() => { input.focus(); input.select(); }, 20);
  });
}
function resolvePrompt(val) {
  document.getElementById('prompt-modal').classList.remove('show');
  const r = _promptResolver;
  _promptResolver = null;
  if (r) r(val);
}

// -------------------- Formatters & Shared Lookups --------------------
const esc = (s) => String(s ?? '').replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
const fmtNum = (n) => Number(n ?? 0).toLocaleString('zh-CN');
const fmtPct = (v, digits = 2) => `${(Number(v) || 0).toFixed(digits)}%`;
const fmtAxis = (v) => v >= 1e6 ? (v / 1e6).toFixed(v >= 1e7 ? 0 : 1) + 'M'
  : v >= 1e3 ? (v / 1e3).toFixed(v >= 1e4 ? 0 : 1) + 'k' : String(Math.round(v));
const fmtDuration = (secs) => {
  const s = Number(secs || 0);
  if (s >= 86400) return `${Math.floor(s / 86400)} 天 ${Math.floor((s % 86400) / 3600)} 小时`;
  if (s >= 3600) return `${Math.floor(s / 3600)} 小时 ${Math.floor((s % 3600) / 60)} 分`;
  if (s >= 60) return `${Math.floor(s / 60)} 分钟`;
  return `${s} 秒`;
};
const fmtTime = (ts) => ts ? new Date(ts * 1000).toLocaleString('zh-CN', { hour12: false }) : '—';
const hhmm = (ts) => ts ? new Date(ts * 1000).toLocaleTimeString('zh-CN', { hour: '2-digit', minute: '2-digit', hour12: false }) : '';
const dayLabel = (ts) => ts ? new Date(ts * 1000).toLocaleDateString('zh-CN', { month: '2-digit', day: '2-digit' }) : '';
const timeOnly = (ts) => ts ? new Date(ts).toLocaleTimeString('zh-CN', { hour12: false }) : '';
const fullTime = (ts) => ts ? new Date(ts).toLocaleString('zh-CN', { hour12: false }) : '';
const statusCls = (s) => s >= 500 ? 'st-5' : s >= 400 ? 'st-4' : s >= 300 ? 'st-3' : 'st-2';
const durationToSecs = (d) => {
  const m = String(d).trim().match(/^(\d+)(s|m|h|d)?$/);
  if (!m) return 1800;
  return parseInt(m[1], 10) * ({ s: 1, m: 60, h: 3600, d: 86400 }[m[2] || 's'] || 1);
};

const actionLabel = (a) => ({
  allow: '放行', block: '拦截', challenge: '人机验证', log: '仅记录',
  observe: '观察', issue: '下发挑战', pass: '验证通过', fail: '验证失败', ban: '封禁',
}[a] || a || '—');
const kindLabel = (k) => ({
  detect: '检测', ban: '封禁', acl: 'ACL', ratelimit: 'CC 限流', challenge: '人机验证',
}[k] || k || '—');
const CAT_LABELS = {
  sqli: 'SQL 注入', xss: 'XSS', cmdi: '命令注入', traversal: '路径穿越', ssrf: 'SSRF',
  xxe: 'XXE', ssti: 'SSTI', nosql: 'NoSQL 注入', ldap: 'LDAP/XPath', webshell: 'WebShell',
  scanner: '扫描器', deserialization: '反序列化', crlf: 'CRLF 注入', file_upload: '恶意上传',
  bruteforce: '暴力破解', sensitive_leak: '敏感信息', custom: '自定义', cc: 'CC 限流', other: '其他',
};
const catLabel = (n) => CAT_LABELS[n] || n || '其他';

const ISP_SHORT = [
  [/UNICOM|CNCGROUP|CHINA169/i, '联通'], [/TELECOM|CHINANET/i, '电信'], [/MOBILE|CMNET/i, '移动'],
  [/CERNET/i, '教育网'], [/TENCENT/i, '腾讯'], [/ALIBABA|ALIYUN/i, '阿里'], [/AMAZON|\bAWS\b/i, 'AWS'],
  [/GOOGLE/i, 'Google'], [/MICROSOFT|AZURE/i, '微软'], [/BAIDU/i, '百度'], [/HUAWEI/i, '华为'],
];
const ispShort = (g) => {
  const s = (g && (g.isp || g.asn)) || '';
  if (!s) return '';
  for (const [re, name] of ISP_SHORT) if (re.test(s)) return name;
  return g.isp || '';
};
const geoText = (g) => {
  if (!g) return '—';
  const parts = [g.country, g.province, g.city].filter(Boolean);
  const isp = ispShort(g);
  if (isp) parts.push(isp);
  return parts.length ? parts.join(' / ') : '—';
};
const geoTitle = (g) => (g ? [g.isp, g.asn].filter(Boolean).join(' · ') : '');

let appNames = {};
let ruleNames = null;
async function ensureAppNames(force = false) {
  if (!force && Object.keys(appNames).length) return appNames;
  try {
    const apps = await api('/apps');
    appNames = Object.fromEntries((apps || []).map(a => [a.id, a.name || a.id]));
  } catch { /* fallback to id */ }
  return appNames;
}
const appLabel = (id) => (id && appNames[id]) || id || '—';

async function ensureRuleNames(force = false) {
  if (!force && ruleNames) return ruleNames;
  try {
    const c = await api('/rule-catalog');
    ruleNames = Object.fromEntries((c.rules || []).map(r => [r.id, r.name]));
  } catch { ruleNames = {}; }
  return ruleNames;
}
const ruleLabel = (raw) => {
  if (!raw) return '—';
  return String(raw).split(',').filter(Boolean)
    .map(s => (ruleNames && ruleNames[s]) || s).join(', ');
};

async function populateAppSelect(selId, allLabel = '全部应用') {
  const sel = document.getElementById(selId);
  if (!sel) return;
  const current = sel.value;
  try {
    const apps = await api('/apps');
    appNames = Object.fromEntries((apps || []).map(a => [a.id, a.name || a.id]));
    sel.innerHTML = `<option value="">${esc(allLabel)}</option>` +
      (apps || []).map(a => {
        const display = a.name && a.name !== a.id ? `${a.name}（${a.id}）` : a.id;
        return `<option value="${esc(a.id)}">${esc(display)}</option>`;
      }).join('');
    if (current) sel.value = current;
  } catch { /* ignore */ }
}

function showDetail(title, rows) {
  document.getElementById('detail-title').textContent = title;
  document.getElementById('detail-body').innerHTML = `<table class="kvtable">${rows.map(([k, v]) =>
    `<tr><th>${esc(k)}</th><td>${v}</td></tr>`).join('')}</table>`;
  document.getElementById('detail-modal').classList.add('show');
}
function hideDetail() { document.getElementById('detail-modal').classList.remove('show'); }

function toggleRaw(id) {
  document.getElementById('raw-' + id)?.classList.toggle('hidden');
}

// -------------------- Multi-Select Dropdown --------------------
function msRender(id) {
  const sel = document.getElementById(id);
  const box = sel && sel.closest('.ms');
  if (!box) return;
  const opts = [...sel.options].filter(o => !o.disabled);
  box.querySelector('.ms-menu').innerHTML = opts.length
    ? opts.map(o => `<label class="ms-opt"><input type="checkbox" data-v="${esc(o.value)}"${o.selected ? ' checked' : ''}>${esc(o.textContent)}</label>`).join('')
    : '<div class="ms-opt muted">（没有可选项）</div>';
  box.querySelectorAll('input[type="checkbox"]').forEach(cb => {
    cb.onchange = () => {
      const opt = [...sel.options].find(o => o.value === cb.dataset.v);
      if (opt) opt.selected = cb.checked;
      msSyncLabel(id);
    };
  });
  msSyncLabel(id);
}
function msSyncLabel(id) {
  const sel = document.getElementById(id);
  const box = sel && sel.closest('.ms');
  if (!box) return;
  const picked = [...sel.selectedOptions].map(o => o.textContent);
  box.querySelector('.ms-btn span').textContent = picked.length ? picked.join('、') : (box.dataset.empty || '未选择');
}
function msToggle(ev, btn) {
  ev.stopPropagation();
  const box = btn.closest('.ms');
  const willOpen = !box.classList.contains('open');
  document.querySelectorAll('.ms.open').forEach(b => b.classList.remove('open'));
  box.classList.toggle('open', willOpen);
}
document.addEventListener('click', (ev) => {
  if (!ev.target.closest('.ms')) document.querySelectorAll('.ms.open').forEach(b => b.classList.remove('open'));
});

// -------------------- Top Status & Hot Reload --------------------
function updateTopStatus(s) {
  if (!s) return;
  const mode = document.getElementById('top-mode');
  if (mode) {
    mode.textContent = s.observe_mode ? '观察模式' : '拦截模式';
    mode.className = 'status-pill ' + (s.observe_mode ? 'mode-observe' : 'mode-block');
  }
  const rules = document.getElementById('top-rules');
  if (rules) rules.textContent = s.detect_rules ?? '–';
  const bans = document.getElementById('top-bans');
  if (bans) bans.textContent = s.active_bans ?? '–';
  const navBans = document.getElementById('nav-bans');
  if (navBans) {
    navBans.textContent = s.active_bans ?? 0;
    navBans.className = 'badge' + ((s.active_bans || 0) > 0 ? ' alert' : '');
  }
}

async function updateCertBadge() {
  try {
    const data = await api('/certs');
    const certs = data.certs || [];
    const now = Math.floor(Date.now() / 1000);
    const bad = certs.filter(c => c.has_key === false || c.expired || (c.not_after && c.not_after - now < 30 * 86400)).length;
    const badge = document.getElementById('nav-certs');
    if (badge) {
      badge.textContent = bad;
      badge.style.display = bad > 0 ? '' : 'none';
    }
  } catch { /* ignore */ }
}

async function triggerReload() {
  try {
    await api('/reload', { method: 'POST' });
    showMsg('已触发热重载，新配置正在后台生效');
  } catch (e) {
    showMsg('热重载失败：' + e.message, 'error');
  }
}

// -------------------- Auth Flow --------------------
let pendingLogin = null;

function showLogin(msg) {
  document.body.classList.add('logged-out');
  const form = document.getElementById('login-form');
  const panel = document.getElementById('bind-panel');
  if (form) form.style.display = '';
  if (panel) panel.style.display = 'none';
  showLoginError(msg || '');
  setTimeout(() => document.getElementById('login-password')?.focus(), 40);
}
function showLoginError(msg) {
  const err = document.getElementById('login-error');
  if (!err) return;
  err.textContent = msg || '';
  err.style.display = msg ? '' : 'none';
}
function showBindError(msg) {
  const err = document.getElementById('bind-error');
  if (!err) return;
  err.textContent = msg || '';
  err.style.display = msg ? '' : 'none';
}

async function submitLogin(ev) {
  if (ev) ev.preventDefault();
  const username = (document.getElementById('login-username').value || '').trim() || 'admin';
  const pwdInput = document.getElementById('login-password');
  const password = pwdInput?.value || '';
  const totpInput = document.getElementById('login-totp');
  const totp = (totpInput?.value || '').replace(/\s+/g, '');
  if (!password) { showLoginError('请输入密码'); return; }
  pendingLogin = { username, password };
  const btn = document.getElementById('login-submit');
  if (btn) { btn.disabled = true; btn.textContent = '登录中…'; }
  try {
    const res = await fetch('/api/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password, totp }),
    });
    if (res.status === 429) { showLoginError('尝试次数过多，请 10 分钟后再试'); return; }
    if (!res.ok) {
      const msg = (await res.text()) || '登录失败';
      showLoginError(msg);
      if (msg.includes('动态验证码')) {
        document.getElementById('login-totp-row').style.display = '';
        totpInput?.focus();
      } else if (msg.includes('密码')) {
        pwdInput?.select();
      }
      return;
    }
    const data = await res.json();
    if (data.must_bind_totp) { showBindPanel(data); return; }
    localStorage.setItem(TOKEN_KEY, data.token);
    location.reload();
  } catch (e) {
    showLoginError('登录失败：' + e.message);
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = '登录控制台'; }
  }
}

function showBindPanel(reply) {
  document.getElementById('login-form').style.display = 'none';
  document.getElementById('bind-panel').style.display = '';
  showLoginError('');
  showBindError('');
  document.getElementById('bind-secret').textContent = reply.secret || '';
  renderQr(document.getElementById('bind-qr'), reply.otpauth || '');
  const input = document.getElementById('bind-totp');
  if (input) { input.value = ''; setTimeout(() => input.focus(), 40); }
}

async function skipBind() {
  if (!pendingLogin) { showBindError('登录状态已过期，请重新输入密码'); return; }
  await finishBind({ ...pendingLogin, skip_bind: true });
}
async function confirmBind() {
  const code = (document.getElementById('bind-totp')?.value || '').replace(/\s+/g, '');
  if (code.length !== 6) { showBindError('请输入身份验证器上的 6 位数字'); return; }
  if (!pendingLogin) { showBindError('登录状态已过期，请重新输入密码'); return; }
  await finishBind({ ...pendingLogin, totp: code });
}
async function finishBind(payload) {
  const btn = document.getElementById('bind-submit');
  if (btn) { btn.disabled = true; btn.textContent = '处理中…'; }
  try {
    const res = await fetch('/api/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    if (res.status === 429) { showBindError('尝试次数过多，请 10 分钟后再试'); return; }
    if (!res.ok) { showBindError((await res.text()) || '绑定失败'); return; }
    const data = await res.json();
    localStorage.setItem(TOKEN_KEY, data.token);
    location.reload();
  } catch (e) {
    showBindError('绑定失败：' + e.message);
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = '完成绑定'; }
  }
}

function renderQr(el, text) {
  if (!el) return;
  if (typeof qrcode !== 'function') { el.textContent = '二维码库加载失败，请使用下方手动密钥'; return; }
  try {
    const qr = qrcode(0, 'M');
    qr.addData(text);
    qr.make();
    el.innerHTML = qr.createSvgTag({ cellSize: 5, margin: 2, scalable: true });
    const svg = el.querySelector('svg');
    if (svg) { svg.style.width = '100%'; svg.style.height = 'auto'; }
  } catch {
    el.textContent = '二维码生成失败，请使用下方手动密钥';
  }
}

async function refreshSecurityBanner() {
  const banner = document.getElementById('security-banner');
  if (!banner || !adminToken()) return;
  let st;
  try { st = await api('/auth'); } catch { return; }
  const tips = [];
  if (st.must_change_password) tips.push('当前仍在使用初始密码 admin，请尽快修改。');
  if (!st.totp_enabled) tips.push('尚未绑定动态口令，公网登录将无法完成二次验证。');
  document.getElementById('security-banner-text').textContent = tips.length ? '安全提示：' + tips.join(' ') : '';
  banner.style.display = tips.length ? 'flex' : 'none';
  document.getElementById('banner-pwd-btn').style.display = st.must_change_password ? '' : 'none';
  document.getElementById('banner-totp-btn').style.display = st.totp_enabled ? 'none' : '';
  const inPwd = document.getElementById('pwd-totp-btn');
  if (inPwd) inPwd.style.display = st.totp_enabled ? 'none' : '';
}

function openPasswordModal() {
  ['pwd-old', 'pwd-new', 'pwd-new2'].forEach(id => document.getElementById(id).value = '');
  document.getElementById('pwd-error').style.display = 'none';
  document.getElementById('password-modal').classList.add('show');
  setTimeout(() => document.getElementById('pwd-old').focus(), 30);
}
function hidePasswordModal() { document.getElementById('password-modal').classList.remove('show'); }

async function submitPasswordChange(ev) {
  ev.preventDefault();
  const oldPwd = document.getElementById('pwd-old').value;
  const newPwd = document.getElementById('pwd-new').value;
  const again = document.getElementById('pwd-new2').value;
  const err = document.getElementById('pwd-error');
  const fail = (m) => { err.textContent = m; err.style.display = ''; };
  if (newPwd.length < 8) return fail('新密码至少 8 位');
  if (newPwd !== again) return fail('两次输入的新密码不一致');
  const btn = document.getElementById('pwd-submit');
  btn.disabled = true;
  try {
    await api('/auth/password', { method: 'POST', body: JSON.stringify({ old: oldPwd, new_password: newPwd }) });
    hidePasswordModal();
    showMsg('密码已更新，其它设备会话已失效');
    refreshSecurityBanner();
  } catch (e) { fail('修改失败：' + e.message); }
  finally { btn.disabled = false; }
}

async function openTotpBind() {
  document.getElementById('totp-code').value = '';
  document.getElementById('totp-error').style.display = 'none';
  try {
    const data = await api('/totp/start', { method: 'POST' });
    document.getElementById('totp-secret').textContent = data.secret || '';
    renderQr(document.getElementById('totp-qr'), data.otpauth || '');
    document.getElementById('totp-modal').classList.add('show');
    setTimeout(() => document.getElementById('totp-code').focus(), 30);
  } catch (e) { showMsg('获取绑定二维码失败：' + e.message, 'error'); }
}
function hideTotpModal() { document.getElementById('totp-modal').classList.remove('show'); }

async function confirmTotpBind() {
  const code = (document.getElementById('totp-code').value || '').replace(/\s+/g, '');
  const err = document.getElementById('totp-error');
  if (code.length !== 6) { err.textContent = '请输入 6 位数字'; err.style.display = ''; return; }
  const btn = document.getElementById('totp-submit');
  btn.disabled = true;
  try {
    await api('/totp/confirm', { method: 'POST', body: JSON.stringify({ totp: code }) });
    hideTotpModal();
    showMsg('动态口令已启用');
    refreshSecurityBanner();
  } catch (e) { err.textContent = '绑定失败：' + e.message; err.style.display = ''; }
  finally { btn.disabled = false; }
}

async function logout() {
  const token = adminToken();
  localStorage.removeItem(TOKEN_KEY);
  try {
    if (token) await fetch('/api/logout', { method: 'POST', headers: { Authorization: 'Bearer ' + token } });
  } catch { /* ignore */ }
  location.reload();
}

// -------------------- Navigation & Dirty-State Guard --------------------
const PAGE_TITLES = {
  overview: '总览',
  statistics: '统计报表',
  vhosts: '域名转发',
  apps: '防护应用',
  certs: '证书管理',
  policies: '防护策略',
  events: '安全事件',
  bans: '封禁管理',
  logs: '运行日志',
  system: '系统设置',
};

let currentPage = 'overview';
const dirtyState = { app: false, settings: false };

async function gotoPage(page) {
  const link = document.querySelector(`#nav a[data-page="${page}"]`);
  if (!link) return;
  if (currentPage === 'apps' && dirtyState.app && page !== 'apps') {
    const ok = await uiConfirm('当前应用有未保存的更改，离开后将丢失这些更改。', { title: '放弃未保存更改？', okText: '放弃并离开', danger: true });
    if (!ok) return;
    dirtyState.app = false;
  }
  if (currentPage === 'system' && dirtyState.settings && page !== 'system') {
    const ok = await uiConfirm('系统设置有未保存的更改，离开后将丢失这些更改。', { title: '放弃未保存更改？', okText: '放弃并离开', danger: true });
    if (!ok) return;
    dirtyState.settings = false;
  }
  toggleMobileNav(false);
  currentPage = page;
  document.querySelectorAll('#nav a').forEach(a => a.classList.toggle('active', a === link));
  document.querySelectorAll('.page').forEach(p => p.classList.toggle('active', p.dataset.page === page));
  document.getElementById('page-title').textContent = PAGE_TITLES[page] || page;

  const loaders = {
    overview: () => loadOverview(),
    statistics: () => { populateAppSelect('stats-app'); loadStatistics(); },
    vhosts: () => loadVhostsPage(),
    apps: () => loadApps(),
    certs: () => loadCerts(),
    policies: () => loadPoliciesPage(),
    events: () => { populateAppSelect('ev-app'); loadEventsPage(); },
    bans: () => loadBans(),
    logs: () => loadLogs(),
    system: () => loadSystemPage(),
  };
  (loaders[page] || (() => {}))();
}

// -------------------- Keyboard Shortcuts --------------------
document.addEventListener('keydown', (e) => {
  if (e.key !== 'Escape') return;
  if (document.getElementById('confirm-modal')?.classList.contains('show')) return resolveConfirm(false);
  if (document.getElementById('prompt-modal')?.classList.contains('show')) return resolvePrompt(null);
  if (document.getElementById('fwd-modal')?.classList.contains('show')) return closeForwardModal();
  if (document.getElementById('rule-modal')?.classList.contains('show')) return hideRuleForm();
  if (document.getElementById('dr-modal')?.classList.contains('show')) return hideDetectForm();
  if (document.getElementById('detail-modal')?.classList.contains('show')) return hideDetail();
  if (document.getElementById('password-modal')?.classList.contains('show')) return hidePasswordModal();
  if (document.getElementById('totp-modal')?.classList.contains('show')) return hideTotpModal();
  if (document.getElementById('screen-overlay')?.classList.contains('show')) return closeScreen();
});

// -------------------- Bootstrap --------------------
document.addEventListener('DOMContentLoaded', () => {
  document.getElementById('nav')?.addEventListener('click', (e) => {
    const link = e.target.closest('a[data-page]');
    if (link) gotoPage(link.dataset.page);
  });

  const authed = !!adminToken();
  document.getElementById('logout-btn').style.display = authed ? '' : 'none';
  document.getElementById('security-btn').style.display = authed ? '' : 'none';

  if (authed) {
    document.body.classList.remove('logged-out');
    refreshSecurityBanner();
    refreshLockdownStatus();
    updateCertBadge();
    loadOverview();
  } else {
    showLogin('');
  }

  // Light polling on Overview / Statistics
  setInterval(() => {
    if (!adminToken()) return;
    refreshLockdownStatus();
    if (currentPage === 'overview') loadOverview();
    else if (currentPage === 'statistics' && typeof STATS !== 'undefined' && STATS.tab !== 'reports') loadStatistics();
  }, 30000);
});

async function refreshLockdownStatus() {
  if (!adminToken()) return;
  try {
    const ld = await api('/lockdown');
    const btn = document.getElementById('lockdown-btn');
    const banner = document.getElementById('lockdown-banner');
    const text = document.getElementById('lockdown-banner-text');
    if (btn) {
      btn.style.display = '';
      btn.textContent = ld.enabled ? '熔断中' : '应急熔断';
      btn.className = ld.enabled ? 'btn btn-sm btn-danger hide-xs' : 'btn btn-sm btn-danger-outline hide-xs';
    }
    if (banner) {
      banner.style.display = ld.enabled ? 'flex' : 'none';
      if (ld.enabled && text) {
        const reason = ld.reason ? `（原因：${ld.reason}）` : '';
        text.textContent = `应急熔断已开启${reason}：公网流量已返回 503，仅白名单/VPN 网段可访问。`;
      }
    }
  } catch { /* ignore */ }
}
