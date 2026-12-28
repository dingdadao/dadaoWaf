/* ============================================================================
   HomeWAF Console — Overview, Statistics (Traffic/Security/Reports) & Screen
   ========================================================================== */

const STATS = {
  tab: 'traffic', range: 86400, app: '',
  mapRegion: 'world', mapMode: 'all', geoCache: {}, mapStyle: 'arc',
  reports: [], reportDay: null,
  screenTimer: null, screenLight: false, screenRegion: 'world', screenGeo: null, screenMapStyle: 'arc',
};

const rangeLabel = (r) => ({
  3600: '最近 1 小时', 21600: '最近 6 小时', 86400: '最近 24 小时',
  604800: '最近 7 天', 2592000: '最近 30 天',
}[r] || '所选范围');

// ==================== 1. Overview (Home Control Center) ====================
async function loadOverview() {
  try {
    const [stats, vhosts, certsData, eventsData, auth, settings] = await Promise.all([
      api('/stats?range=86400'),
      api('/vhosts').catch(() => null),
      api('/certs').catch(() => ({ certs: [] })),
      api('/events?limit=6&offset=0').catch(() => ({ events: [] })),
      api('/auth').catch(() => ({})),
      api('/settings').catch(() => ({})),
    ]);
    await ensureAppNames();
    await ensureRuleNames();

    updateTopStatus(stats);
    const t = stats.traffic || {};
    const req = t.requests || 0;
    const blocked = t.blocked || 0;
    const certs = certsData.certs || [];
    const now = Math.floor(Date.now() / 1000);
    const badCerts = certs.filter(c => c.has_key === false || c.expired || (c.not_after && c.not_after - now < 30 * 86400));

    renderKpis(document.getElementById('ov-kpis'), [
      { label: '24h 请求次数', value: req, cls: 'acc', sub: `活跃连接 ${fmtNum(stats.active_conns || 0)}` },
      { label: '24h 拦截次数', value: blocked, cls: blocked > 0 ? 'hot' : '', sub: `拦截率 ${fmtPct(req ? blocked / req * 100 : 0)}` },
      { label: '当前封禁 IP', value: stats.active_bans || 0, cls: (stats.active_bans || 0) > 0 ? 'hot' : '', sub: `累计事件 ${fmtNum(stats.events_total || 0)}` },
      { label: '在线应用 / 域名', value: vhosts?.summary?.enabled_apps ?? stats.apps ?? 0, cls: 'ok', sub: `${fmtNum(vhosts?.summary?.domains ?? 0)} 个域名 · ${fmtNum(stats.detect_rules || 0)} 条规则` },
    ]);

    const pal = chartPalette();
    const series = t.series || [];
    lineChart(document.getElementById('ov-trend'), [
      { name: '请求', color: pal.c1, points: series.map(p => ({ ts: p.ts, v: p.requests })) },
      { name: '拦截', color: pal.c2, points: series.map(p => ({ ts: p.ts, v: p.blocked })) },
    ], { height: 220, tickFormatter: hhmm });

    // Protection health summary
    const health = [
      { lbl: '运行模式', desc: stats.observe_mode ? '当前仅记录不拦截' : '正常拦截攻击请求', ok: !stats.observe_mode, badge: stats.observe_mode ? '观察模式' : '拦截模式', act: () => { gotoPage('system'); switchSystemTab('protect'); } },
      { lbl: '自动封禁', desc: `触发分数 ${settings.acl?.auto_ban?.trigger_score ?? 50}`, ok: !!settings.acl?.auto_ban?.enabled, badge: settings.acl?.auto_ban?.enabled ? '已开启' : '未开启', act: () => { gotoPage('system'); switchSystemTab('protect'); } },
      { lbl: 'CC 防护（限流）', desc: `单 IP ${settings.ratelimit?.per_ip_qps ?? 0} QPS`, ok: !!settings.ratelimit?.enabled, badge: settings.ratelimit?.enabled ? '已开启' : '已关闭', act: () => { gotoPage('system'); switchSystemTab('protect'); } },
      { lbl: 'GeoIP 地理库', desc: settings.geoip_db ? '来源归属地解析可用' : '未配置 mmdb 路径', ok: !!settings.geoip_db, badge: settings.geoip_db ? '已启用' : '未配置', act: () => { gotoPage('system'); switchSystemTab('geo'); } },
      { lbl: '控制台安全', desc: auth.must_change_password ? '仍使用初始密码' : (!auth.totp_enabled ? '未绑定动态口令' : '已修改密码并绑定 2FA'), ok: !auth.must_change_password && !!auth.totp_enabled, badge: auth.must_change_password ? '待改密' : (!auth.totp_enabled ? '建议绑 2FA' : '良好'), act: () => openPasswordModal() },
    ];
    const hBox = document.getElementById('ov-health');
    hBox.innerHTML = `<div class="health-list">${health.map((it, i) => `
      <div class="health-item" style="cursor:pointer" data-hi="${i}">
        <div><div class="lbl">${esc(it.lbl)}</div><div class="desc">${esc(it.desc)}</div></div>
        <span class="tag ${it.ok ? 'allow' : 'warn'}">${esc(it.badge)}</span>
      </div>`).join('')}</div>`;
    hBox.querySelectorAll('[data-hi]').forEach(el => el.addEventListener('click', () => health[Number(el.dataset.hi)].act()));

    // Actionable Alerts
    const alerts = [];
    if (auth.must_change_password) alerts.push({ text: '仍在用初始密码 admin，存在越权风险', btn: '立即改密', cls: 'deny', fn: () => openPasswordModal() });
    if (!auth.totp_enabled) alerts.push({ text: '未绑定 TOTP 动态口令（公网登录必需）', btn: '绑定', cls: 'warn', fn: () => openTotpBind() });
    badCerts.forEach(c => {
      const msg = c.has_key === false ? `证书「${c.name}」缺少私钥，无法用于 TLS`
        : c.expired ? `证书「${c.name}」已过期`
        : `证书「${c.name}」将在 ${Math.max(1, Math.ceil((c.not_after - now) / 86400))} 天内过期`;
      alerts.push({ text: msg, btn: '处理', cls: c.expired || c.has_key === false ? 'deny' : 'warn', fn: () => gotoPage('certs') });
    });
    if ((stats.apps || 0) === 0) alerts.push({ text: '还没有接入任何防护应用或域名转发', btn: '添加转发', cls: 'acc', fn: () => openForwardModal() });

    const alCount = document.getElementById('ov-alerts-count');
    if (alCount) alCount.textContent = alerts.length ? `${alerts.length} 项` : '全部正常';
    const alBox = document.getElementById('ov-alerts');
    if (!alerts.length) {
      alBox.innerHTML = '<div class="empty">当前没有待处理的告警或配置隐患</div>';
    } else {
      alBox.innerHTML = `<div class="alert-list">${alerts.map((a, i) => `
        <div class="alert-row">
          <div style="display:flex;align-items:center;gap:8px;min-width:0">
            <span class="tag ${a.cls}">${a.cls === 'deny' ? '严重' : a.cls === 'warn' ? '提醒' : '引导'}</span>
            <span>${esc(a.text)}</span>
          </div>
          <button type="button" class="btn btn-sm" data-ai="${i}">${esc(a.btn)}</button>
        </div>`).join('')}</div>`;
      alBox.querySelectorAll('[data-ai]').forEach(btn => btn.addEventListener('click', () => alerts[Number(btn.dataset.ai)].fn()));
    }

    // Recent Events
    const evs = eventsData.events || [];
    const evBox = document.getElementById('ov-events');
    if (!evs.length) {
      evBox.innerHTML = '<div class="empty">最近暂无安全事件</div>';
    } else {
      evBox.innerHTML = `<div class="table-wrap"><table>
        <thead><tr><th>时间</th><th>来源 IP</th><th>路径 / 规则</th><th>处置</th></tr></thead>
        <tbody>${evs.map(e => `<tr>
          <td class="mono muted nowrap">${esc(hhmm(e.ts))}</td>
          <td class="mono nowrap">${esc(e.client_ip)}</td>
          <td style="max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap" title="${esc(e.path || '')}">${esc(e.path || '—')}<div class="cell-sub">${esc(ruleLabel(e.rule_names || e.rules))}</div></td>
          <td><span class="tag ${esc(e.action)}">${esc(actionLabel(e.action))}</span></td>
        </tr>`).join('')}</tbody></table></div>`;
    }

    // Update certs sidebar badge
    const badBadge = document.getElementById('nav-certs');
    if (badBadge) { badBadge.textContent = badCerts.length; badBadge.style.display = badCerts.length > 0 ? '' : 'none'; }
  } catch (e) {
    showMsg('加载总览失败：' + e.message, 'error');
  }
}

// ==================== 2. Statistics ====================
async function loadStatistics() {
  if (!document.querySelector('.page[data-page="statistics"]')?.classList.contains('active')) return;
  if (STATS.tab === 'traffic') await loadTraffic();
  else if (STATS.tab === 'security') await loadSecurity();
  else await loadReports();
}

async function loadTraffic() {
  const qs = new URLSearchParams({ range: String(STATS.range) });
  if (STATS.app) qs.set('app', STATS.app);
  try {
    const s = await api('/stats?' + qs.toString());
    updateTopStatus(s);
    const t = s.traffic || {};
    const statuses = t.statuses || [];
    const sumStatus = (p) => statuses.filter(x => String(x.name).startsWith(p)).reduce((a, b) => a + b.count, 0);
    const c4 = sumStatus('4'), c5 = sumStatus('5');
    const req = t.requests || 0;

    // Balanced 8-card (4x2) KPI grid — zero orphan slots!
    renderKpis(document.getElementById('traffic-kpis'), [
      { label: '请求次数', value: req, cls: 'acc', sub: rangeLabel(STATS.range) + (STATS.app ? ' · ' + appLabel(STATS.app) : '') },
      { label: '实时连接', value: s.active_conns || 0, cls: 'live', sub: '当前活跃 TCP 连接' },
      { label: 'PV / 浏览量', value: t.pv || 0, sub: `UV ${fmtNum(t.uv || 0)}（IP + UA）` },
      { label: '独立 IP', value: t.unique_ips || 0, sub: '含放行与拦截' },
      { label: '拦截次数', value: t.blocked || 0, cls: (t.blocked || 0) > 0 ? 'hot' : '', sub: `拦截率 ${fmtPct(req ? t.blocked / req * 100 : 0)}` },
      { label: '攻击 IP', value: t.attack_ips || 0, cls: (t.attack_ips || 0) > 0 ? 'hot' : '', sub: '被拦截来源去重' },
      { label: '4xx 错误率', value: req ? c4 / req * 100 : 0, decimals: 2, suffix: '%', sub: `${fmtNum(c4)} 次客户端错误` },
      { label: '5xx 错误率', value: req ? c5 / req * 100 : 0, decimals: 2, suffix: '%', sub: `${fmtNum(c5)} 次服务端错误` },
    ]);

    const pal = chartPalette();
    const series = t.series || [];
    lineChart(document.getElementById('traffic-trend'), [
      { name: '请求', color: pal.c1, points: series.map(p => ({ ts: p.ts, v: p.requests })) },
      { name: '拦截', color: pal.c2, points: series.map(p => ({ ts: p.ts, v: p.blocked })) },
    ]);

    const groups = [
      { name: '2xx 成功', count: sumStatus('2'), color: pal.c3 },
      { name: '3xx 跳转', count: sumStatus('3'), color: pal.c5 },
      { name: '4xx 客户端', count: sumStatus('4'), color: pal.c4 },
      { name: '5xx 服务端', count: sumStatus('5'), color: pal.c2 },
    ].filter(g => g.count > 0);
    const missing = Math.max(0, req - groups.reduce((n, g) => n + g.count, 0));
    if (missing > 0) groups.push({ name: '其他 / 未记录', count: missing, color: '#94a3b8' });
    donut(document.getElementById('traffic-status'), groups, { colors: groups.map(g => g.color), center: '状态码' });

    rankList(document.getElementById('top-hosts'), (t.hosts || []).slice(0, 8));
    rankList(document.getElementById('top-paths'), (t.paths || []).slice(0, 8));
    rankList(document.getElementById('top-referers'), (t.referer_hosts || []).slice(0, 8));
    rankList(document.getElementById('traffic-os'), t.os || []);
    rankList(document.getElementById('traffic-browsers'), t.browsers || []);
    renderTrafficMap();
  } catch (e) {
    showMsg('加载流量分析失败：' + e.message, 'error');
  }
}

async function fetchGeo(mode) {
  const qs = new URLSearchParams({ range: String(STATS.range) });
  if (STATS.app) qs.set('app', STATS.app);
  if (mode === 'blocked') qs.set('mode', 'blocked');
  return api('/stats/geo?' + qs.toString());
}
async function ensureGeo(mode) {
  const key = `${mode}|${STATS.range}|${STATS.app}`;
  if (!STATS.geoCache[key]) STATS.geoCache[key] = await fetchGeo(mode);
  return STATS.geoCache[key];
}
async function renderTrafficMap() {
  const el = document.getElementById('traffic-map');
  if (!el) return;
  try {
    const geo = await ensureGeo(STATS.mapMode);
    renderMapInto(el, 'traffic', STATS.mapRegion, geo, STATS.mapMode === 'blocked', STATS.mapStyle);
    renderGeoList(geo);
  } catch (e) {
    el.innerHTML = `<div class="empty">地图加载失败：${esc(e.message)}</div>`;
  }
}
function renderGeoList(geo) {
  const el = document.getElementById('traffic-geo-list');
  if (!geo || !geo.available) {
    el.innerHTML = `<div class="empty">${geo && geo.error ? 'GeoIP 加载失败：' + esc(geo.error) : '尚未启用 GeoIP 地理库'}<div style="margin-top:10px"><button type="button" class="btn btn-sm" onclick="gotoPage('system');switchSystemTab('geo')">前往配置 / 一键下载</button></div></div>`;
    return;
  }
  if (!geo.resolved_ips) {
    el.innerHTML = geo.total_ips
      ? `<div class="empty">来源 IP 均为内网 / 保留地址（共 ${fmtNum(geo.total_ips)} 个）</div>`
      : '<div class="empty">该范围内没有来源 IP</div>';
    return;
  }
  const block = (title, items) => {
    if (!items || !items.length) return '';
    const max = Math.max(1, ...items.map(i => i.count));
    return `<div class="rank-h">${esc(title)}</div><div class="ranklist">${items.map((it, i) => `<div class="rankrow">
      <span class="idx">${i + 1}</span><span class="nm" title="${esc(it.name)}">${esc(it.name)}</span>
      <span class="track"><span class="fill" style="width:${Math.max(2, it.count / max * 100)}%"></span></span>
      <span class="num">${fmtNum(it.count)}</span></div>`).join('')}</div>`;
  };
  el.innerHTML = block('国家 Top', (geo.countries || []).slice(0, 7))
    + block('省份 Top', (geo.provinces || []).slice(0, 6))
    + block('城市 Top', (geo.cities || []).slice(0, 4))
    || '<div class="empty">没有可解析的来源 IP</div>';
}

// ---------- 安全态势 ----------
async function loadSecurity() {
  try {
    await ensureAppNames();
    const d = await api('/security?range=' + STATS.range);
    const tot = d.totals || {};
    renderKpis(document.getElementById('sec-kpis'), [
      { label: '安全事件', value: tot.events || 0, cls: 'acc', sub: rangeLabel(STATS.range) },
      { label: '拦截次数', value: tot.blocked || 0, cls: (tot.blocked || 0) > 0 ? 'hot' : '', sub: '已处置拦截/验证' },
      { label: '攻击来源 IP', value: tot.attack_ips || 0, cls: (tot.attack_ips || 0) > 0 ? 'hot' : '', sub: '被拦截来源去重' },
      { label: '拦截占比', value: tot.events ? tot.blocked / tot.events * 100 : 0, decimals: 1, suffix: '%', sub: '拦截 / 安全事件' },
    ]);
    const pal = chartPalette();
    const points = d.series || [];
    const keys = [
      { key: 'detect', name: '检测', color: pal.c1 },
      { key: 'ban', name: '封禁', color: pal.c2 },
      { key: 'acl', name: '名单命中', color: pal.c4 },
      { key: 'ratelimit', name: 'CC 限流', color: pal.c5 },
      { key: 'challenge', name: '人机验证', color: pal.c3 },
    ].filter(k => points.some(p => (p[k.key] || 0) > 0));
    lineChart(document.getElementById('sec-trend'),
      keys.map(k => ({ name: k.name, color: k.color, points: points.map(p => ({ ts: p.ts, v: p[k.key] || 0 })) })));
    document.getElementById('sec-trend-legend').innerHTML =
      keys.map(k => `<span><i style="background:${k.color}"></i>${k.name}</span>`).join('');

    donut(document.getElementById('sec-categories'),
      (d.categories || []).map(c => ({ name: catLabel(c.name), count: c.count })), { center: '攻击类型' });
    rankList(document.getElementById('sec-acl'), d.acl_reasons || [], { label: catLabel });
    rankList(document.getElementById('sec-rules'), d.rules || []);

    document.getElementById('sec-ips').innerHTML = ipTable(d.top_ips);
    const recent = d.recent || [];
    document.getElementById('sec-recent').innerHTML = recent.length
      ? `<table><thead><tr><th>时间</th><th>类型</th><th>来源 IP</th><th>域名</th><th>应用</th><th>路径</th><th>处置</th></tr></thead>
        <tbody>${recent.map(e => `<tr>
          <td class="mono muted nowrap">${esc(fmtTime(e.ts))}</td>
          <td><span class="tag">${esc(kindLabel(e.kind))}</span></td>
          <td class="mono nowrap">${esc(e.client_ip)}${e.geo ? `<div class="cell-sub" title="${esc(geoTitle(e.geo))}">${esc(geoText(e.geo))}</div>` : ''}</td>
          <td class="mono">${esc(e.host || '—')}</td>
          <td>${esc(appLabel(e.app))}</td>
          <td class="mono"><span class="req-path" title="${esc(e.path || '')}">${esc(e.path || '—')}</span></td>
          <td><span class="tag ${esc(e.action)}">${esc(actionLabel(e.action))}</span></td>
        </tr>`).join('')}</tbody></table>`
      : '<div class="empty">该范围内没有安全事件</div>';
  } catch (e) {
    showMsg('加载安全态势失败：' + e.message, 'error');
  }
}

function ipTable(ips) {
  if (!ips || !ips.length) return '<div class="empty">暂无数据</div>';
  return `<div class="table-wrap"><table><thead><tr><th>来源 IP</th><th>归属地</th><th class="num">次数</th></tr></thead>
    <tbody>${ips.map(ip => `<tr>
      <td class="mono">${esc(ip.ip)}</td><td class="muted" title="${esc(geoTitle(ip.geo))}">${esc(geoText(ip.geo))}</td>
      <td class="num">${fmtNum(ip.count)}</td></tr>`).join('')}</tbody></table></div>`;
}

// ---------- 防护报告 ----------
async function loadReports() {
  const el = document.getElementById('report-list');
  try {
    const d = await api('/reports?days=30');
    STATS.reports = d.reports || [];
    if (!STATS.reports.length) { el.innerHTML = '<div class="empty">还没有日报数据</div>'; return; }
    el.innerHTML = STATS.reports.map(r => `<div class="report-item ${r.id === STATS.reportDay ? 'active' : ''}" data-day="${r.id}">
      <div>
        <div class="date">${esc(r.date)}</div>
        <div class="sub">请求 ${fmtNum(r.requests)} · 拦截 ${fmtNum(r.blocked)} · 事件 ${fmtNum(r.events)}</div>
      </div>
      <div class="rate">${fmtPct(r.block_rate)}</div>
    </div>`).join('');
    if (!STATS.reportDay || !STATS.reports.some(r => r.id === STATS.reportDay)) {
      STATS.reportDay = STATS.reports[0].id;
      document.querySelectorAll('#report-list .report-item').forEach(it => it.classList.toggle('active', Number(it.dataset.day) === STATS.reportDay));
    }
    loadReport(STATS.reportDay);
  } catch (e) {
    el.innerHTML = `<div class="empty">加载失败：${esc(e.message)}</div>`;
  }
}

async function loadReport(day) {
  const box = document.getElementById('report-detail');
  const qs = STATS.app ? '?app=' + encodeURIComponent(STATS.app) : '';
  box.innerHTML = '<div class="empty">加载中…</div>';
  try {
    const r = await api(`/reports/${day}${qs}`);
    document.getElementById('report-title').textContent = `${r.date} 防护日报` + (r.app ? ' · ' + appLabel(r.app) : '');
    document.getElementById('report-csv').disabled = false;
    const t = r.totals || {};
    box.innerHTML = `<div class="report-body">
      <div class="report-kpis">
        <div class="kpi acc"><div class="kpi-label">请求次数</div><div class="kpi-value">${fmtNum(t.requests)}</div></div>
        <div class="kpi"><div class="kpi-label">PV / 独立 IP</div><div class="kpi-value">${fmtNum(t.pv)}</div><div class="kpi-sub">独立 IP ${fmtNum(t.unique_ips)}</div></div>
        <div class="kpi hot"><div class="kpi-label">拦截次数</div><div class="kpi-value">${fmtNum(t.blocked)}</div><div class="kpi-sub">拦截率 ${fmtPct(r.block_rate)}</div></div>
        <div class="kpi"><div class="kpi-label">UV</div><div class="kpi-value">${fmtNum(t.unique_visitors)}</div></div>
        <div class="kpi"><div class="kpi-label">4xx 错误</div><div class="kpi-value">${fmtNum(t.status_4xx)}</div><div class="kpi-sub">${fmtPct(r.four_xx_rate)}</div></div>
        <div class="kpi"><div class="kpi-label">5xx 错误</div><div class="kpi-value">${fmtNum(t.status_5xx)}</div><div class="kpi-sub">${fmtPct(r.five_xx_rate)}</div></div>
      </div>
      <div class="chart" id="report-trend"></div>
      <div class="report-grid2">
        <div class="report-block"><h3>攻击类型分布</h3><div id="report-categories"></div></div>
        <div class="report-block"><h3>处置类型</h3><div id="report-kinds"></div></div>
      </div>
      <div class="report-grid2">
        <div class="report-block"><h3>名单命中</h3><div id="report-acl"></div></div>
        <div class="report-block"><h3>规则命中</h3><div id="report-rules"></div></div>
      </div>
      <div class="report-block"><h3>攻击来源 IP</h3><div id="report-ips"></div></div>
    </div>`;
    const pal = chartPalette();
    const series = r.series || [];
    lineChart(document.getElementById('report-trend'), [
      { name: '请求', color: pal.c1, points: series.map(p => ({ ts: p.ts, v: p.requests })) },
      { name: '拦截', color: pal.c2, points: series.map(p => ({ ts: p.ts, v: p.blocked })) },
    ], { height: 190 });
    donut(document.getElementById('report-categories'),
      (r.categories || []).map(c => ({ name: catLabel(c.name), count: c.count })), { center: '攻击类型' });
    rankList(document.getElementById('report-kinds'), (r.kinds || []).map(k => ({ name: kindLabel(k.name), count: k.count })));
    rankList(document.getElementById('report-acl'), r.acl_reasons || []);
    rankList(document.getElementById('report-rules'), r.rules || []);
    document.getElementById('report-ips').innerHTML = ipTable(r.top_ips);
  } catch (e) {
    box.innerHTML = `<div class="empty">加载失败：${esc(e.message)}</div>`;
  }
}

async function downloadReportCsv() {
  if (!STATS.reportDay) return;
  const qs = STATS.app ? '?app=' + encodeURIComponent(STATS.app) : '';
  const day = new Date(STATS.reportDay * 1000).toISOString().slice(0, 10);
  await download(`/api/reports/${STATS.reportDay}/csv${qs}`, `homewaf-report-${day}.csv`);
}

// ==================== 3. Fullscreen Security Screen ====================
async function openScreen() {
  document.getElementById('screen-overlay').classList.add('show');
  document.body.style.overflow = 'hidden';
  // Sync initial screen theme with main console theme
  STATS.screenLight = currentTheme() === 'light';
  syncScreenThemeBtn();
  await loadScreen();
  if (STATS.screenTimer) clearInterval(STATS.screenTimer);
  STATS.screenTimer = setInterval(loadScreen, 10000);
}
function closeScreen() {
  document.getElementById('screen-overlay')?.classList.remove('show');
  document.body.style.overflow = '';
  if (STATS.screenTimer) { clearInterval(STATS.screenTimer); STATS.screenTimer = null; }
}
function syncScreenThemeBtn() {
  document.getElementById('screen-shell')?.classList.toggle('light', STATS.screenLight);
  const btn = document.getElementById('screen-theme-btn');
  if (btn) btn.textContent = STATS.screenLight ? '深色主题' : '浅色主题';
}

async function loadScreen() {
  try {
    const d = await api('/screen');
    STATS.screenGeo = d.geo;
    document.getElementById('screen-sub').textContent =
      `今日 ${new Date(d.today * 1000).toLocaleDateString('zh-CN')} · 更新于 ${new Date(d.generated_at * 1000).toLocaleTimeString('zh-CN', { hour12: false })}`;
    const k = d.kpi || {};
    const kpis = [
      { label: '今日请求数', value: k.requests || 0, cls: '' },
      { label: '今日拦截', value: k.blocked || 0, cls: 'hot', sub: `拦截率 ${fmtPct(k.block_rate)}` },
      { label: '今日攻击 IP', value: k.attack_ips || 0, cls: 'hot' },
      { label: '今日独立 IP', value: k.unique_ips || 0, cls: 'green' },
      { label: '实时 QPS', value: k.qps || 0, decimals: 1, cls: 'green', sub: `峰值 ${k.peak_qps || 0}` },
    ];
    document.getElementById('screen-kpis').innerHTML = kpis.map((it, i) => `<div class="skpi ${it.cls}">
      <div class="skpi-label">${esc(it.label)}</div>
      <div class="skpi-value" id="skpi-${i}">0</div>
      ${it.sub ? `<div class="skpi-label" style="margin-top:4px">${esc(it.sub)}</div>` : ''}
    </div>`).join('');
    kpis.forEach((it, i) => countUp(document.getElementById('skpi-' + i), it.value, { decimals: it.decimals || 0 }));

    const sc1 = STATS.screenLight ? '#2563eb' : '#60a5fa';
    const sc2 = STATS.screenLight ? '#dc2626' : '#f87171';
    const scAcc = STATS.screenLight ? '#16a34a' : '#4ade80';
    const trend = d.trend || [];
    lineChart(document.getElementById('screen-trend'), [
      { name: '请求', color: sc1, points: trend.map(p => ({ ts: p.ts, v: p.requests })) },
      { name: '拦截', color: sc2, points: trend.map(p => ({ ts: p.ts, v: p.blocked })) },
    ], { height: 220, tickFormatter: dayLabel });

    const ops = d.ops || [];
    lineChart(document.getElementById('screen-ops'), [
      { name: 'QPS', color: scAcc, points: ops.map((v, i) => ({ ts: d.generated_at - (ops.length - i) + 1, v })) },
    ], { height: 220, tickFormatter: (ts) => new Date(ts * 1000).toLocaleTimeString('zh-CN', { minute: '2-digit', second: '2-digit', hour12: false }) });

    renderMapInto(document.getElementById('screen-map'), 'screen', STATS.screenRegion, d.geo, false, STATS.screenMapStyle);

    const cats = d.categories || [];
    document.getElementById('screen-categories').innerHTML = cats.length
      ? `<table><thead><tr><th>攻击分类</th><th class="num">数量</th></tr></thead>
        <tbody>${cats.map(c => `<tr><td>${esc(catLabel(c.name))}</td><td class="num">${fmtNum(c.count)}</td></tr>`).join('')}</tbody></table>`
      : '<div class="empty">今日暂无拦截记录</div>';

    const ips = d.top_ips || [];
    document.getElementById('screen-ips').innerHTML = ips.length
      ? `<table><thead><tr><th>来源 IP</th><th>归属地</th><th class="num">次数</th></tr></thead>
        <tbody>${ips.map(ip => `<tr><td class="mono">${esc(ip.ip)}</td><td class="geo" title="${esc(geoTitle(ip.geo))}">${esc(geoText(ip.geo))}</td><td class="num">${fmtNum(ip.count)}</td></tr>`).join('')}</tbody></table>`
      : '<div class="empty">今日暂无攻击来源</div>';
  } catch (e) {
    document.getElementById('screen-sub').textContent = '加载失败：' + e.message;
  }
}

document.addEventListener('DOMContentLoaded', () => {
  document.getElementById('stats-tabs')?.addEventListener('click', (e) => {
    const a = e.target.closest('a[data-tab]');
    if (!a) return;
    STATS.tab = a.dataset.tab;
    document.querySelectorAll('#stats-tabs a').forEach(x => x.classList.toggle('active', x === a));
    document.querySelectorAll('.page[data-page="statistics"] .tab-panel').forEach(p => p.classList.toggle('active', p.dataset.tab === STATS.tab));
    loadStatistics();
  });
  document.getElementById('stats-range')?.addEventListener('change', (e) => { STATS.range = parseInt(e.target.value, 10) || 86400; STATS.geoCache = {}; loadStatistics(); });
  document.getElementById('stats-app')?.addEventListener('change', (e) => { STATS.app = e.target.value; STATS.geoCache = {}; loadStatistics(); });
  document.getElementById('stats-refresh')?.addEventListener('click', () => { STATS.geoCache = {}; loadStatistics(); });
  document.getElementById('stats-screen-btn')?.addEventListener('click', openScreen);
  document.getElementById('map-mode')?.addEventListener('click', (e) => {
    const b = e.target.closest('button[data-mode]'); if (!b) return;
    STATS.mapMode = b.dataset.mode;
    document.querySelectorAll('#map-mode button').forEach(x => x.classList.toggle('on', x === b));
    renderTrafficMap();
  });
  document.getElementById('map-region')?.addEventListener('click', (e) => {
    const b = e.target.closest('button[data-region]'); if (!b) return;
    STATS.mapRegion = b.dataset.region;
    document.querySelectorAll('#map-region button').forEach(x => x.classList.toggle('on', x === b));
    renderTrafficMap();
  });
  document.getElementById('map-style')?.addEventListener('click', (e) => {
    const b = e.target.closest('button[data-style]'); if (!b) return;
    STATS.mapStyle = b.dataset.style;
    document.querySelectorAll('#map-style button').forEach(x => x.classList.toggle('on', x === b));
    renderTrafficMap();
  });
  document.getElementById('report-list')?.addEventListener('click', (e) => {
    const item = e.target.closest('.report-item'); if (!item) return;
    STATS.reportDay = Number(item.dataset.day);
    document.querySelectorAll('#report-list .report-item').forEach(it => it.classList.toggle('active', Number(it.dataset.day) === STATS.reportDay));
    loadReport(STATS.reportDay);
  });
  document.getElementById('report-csv')?.addEventListener('click', downloadReportCsv);
  document.getElementById('screen-close-btn')?.addEventListener('click', closeScreen);
  document.getElementById('screen-theme-btn')?.addEventListener('click', () => {
    STATS.screenLight = !STATS.screenLight;
    syncScreenThemeBtn();
    loadScreen();
  });
  const renameScreen = async () => {
    const el = document.getElementById('screen-title');
    const t = await uiPrompt('自定义大屏标题', '大屏标题', el.textContent);
    if (t && t.trim()) el.textContent = t.trim();
  };
  document.getElementById('screen-rename-btn')?.addEventListener('click', renameScreen);
  document.getElementById('screen-title')?.addEventListener('click', renameScreen);
  document.getElementById('screen-map-region')?.addEventListener('click', (e) => {
    const b = e.target.closest('button[data-region]'); if (!b) return;
    STATS.screenRegion = b.dataset.region;
    document.querySelectorAll('#screen-map-region button').forEach(x => x.classList.toggle('on', x === b));
    if (STATS.screenGeo) renderMapInto(document.getElementById('screen-map'), 'screen', STATS.screenRegion, STATS.screenGeo, false, STATS.screenMapStyle);
  });
  document.getElementById('screen-map-style')?.addEventListener('click', (e) => {
    const b = e.target.closest('button[data-style]'); if (!b) return;
    STATS.screenMapStyle = b.dataset.style;
    document.querySelectorAll('#screen-map-style button').forEach(x => x.classList.toggle('on', x === b));
    if (STATS.screenGeo) renderMapInto(document.getElementById('screen-map'), 'screen', STATS.screenRegion, STATS.screenGeo, false, STATS.screenMapStyle);
  });
});
