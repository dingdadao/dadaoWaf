//! 上游选择与被动健康检查。
//!
//! 之前只用第一个上游，配了多个也不生效——这是静默的功能失效，比没有功能更糟。
//!
//! 设计取舍：
//! - **被动健康检查优先**：不主动探测，靠真实请求的失败累积判断。家用场景上游少、
//!   流量低，主动探测的心跳包反而增加负担。
//! - **半开恢复**：标记 down 后不永久剔除，超过 `window` 后放行一次试探，
//!   成功则恢复。否则上游修好了也永远回不来。
//! - **备份上游最后用**：只有主池全不可用才启用，避免主备混用导致流量倾斜。

use std::net::IpAddr;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering};

use homewaf_config::{Application, LbAlgorithm, PassiveHealthCheck, Route, Upstream};

const HEALTHY: u8 = 0;
const DOWN: u8 = 1;

/// 一次选择的结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Selection {
    /// 上游地址 `host:port`
    pub addr: String,
    /// 是否 TLS 回源
    pub tls: bool,
    /// TLS 回源的 SNI（IP 上游直接用 IP 字符串）
    pub sni: String,
    /// TLS 回源是否校验证书
    pub verify: bool,
    /// 在池内的下标，用于回写健康状态
    pub slot: usize,
    /// 是否来自备份池
    pub backup: bool,
}

/// 单个上游的运行时状态。
#[derive(Debug)]
struct Slot {
    addr: String,
    tls: bool,
    /// TLS 回源的 SNI（IP 上游直接用 IP 字符串，否则握手会失败）
    sni: String,
    /// TLS 回源是否校验证书
    verify: bool,
    weight: u32,
    backup: bool,
    state: AtomicU8,
    failures: AtomicU32,
    successes: AtomicU32,
    /// 正在处理的请求数（least_conn 用）
    active: AtomicUsize,
    /// 标记 down 的时间（Unix 毫秒），用于半开恢复
    down_since_ms: AtomicU64,
    /// 连续主动探测成功次数
    active_ok: AtomicU32,
    /// 连续主动探测失败次数
    active_fail: AtomicU32,
}

impl Slot {
    fn new(u: &Upstream) -> Option<Self> {
        // 像 IP 却不是合法 IP（多一段、超范围）：DNS 解析必然失败，
        // pingora 的 HttpPeer::new 会 unwrap 直接 panic 掉 worker，
        // 必须在进池前就剔除。
        if homewaf_config::looks_like_broken_ip(&u.addr) {
            tracing::error!(
                addr = %u.addr,
                "上游地址看起来像 IP 但格式非法，已跳过（否则连接时会 panic）"
            );
            return None;
        }

        // 用 target() 统一解析：addr 里可能写的是完整 URL
        let target = match u.target() {
            Ok(t) => t,
            Err(e) => {
                tracing::warn!(addr = %u.addr, error = %e, "上游地址非法，已跳过");
                return None;
            }
        };

        let tls = matches!(
            target.scheme,
            homewaf_config::Scheme::Https | homewaf_config::Scheme::Wss
        );
        // SNI 不能留空：rustls 解析空域名会直接握手失败；IP 上游用 IP 作 ServerName
        let sni = u
            .tls
            .as_ref()
            .and_then(|t| t.sni.clone())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| target.host.clone());
        // 未显式配置时沿用默认（校验），内网自签上游需要显式关闭
        let verify = u.tls.as_ref().map(|t| t.verify).unwrap_or(true);

        Some(Self {
            addr: format!("{}:{}", target.host, target.port),
            tls,
            sni: if tls { sni } else { String::new() },
            verify,
            weight: u.weight.max(1) as u32,
            backup: u.backup,
            state: AtomicU8::new(HEALTHY),
            failures: AtomicU32::new(0),
            successes: AtomicU32::new(0),
            active: AtomicUsize::new(0),
            down_since_ms: AtomicU64::new(0),
            active_ok: AtomicU32::new(0),
            active_fail: AtomicU32::new(0),
        })
    }

    /// 当前是否可选。
    ///
    /// down 状态超过 `window` 后返回 true（半开），允许试探一次。
    fn is_available(&self, now_ms: u64, hc: &PassiveHealthCheck) -> bool {
        if self.state.load(Ordering::Relaxed) == HEALTHY {
            return true;
        }
        let window = hc.window.0.as_millis() as u64;
        let since = self.down_since_ms.load(Ordering::Relaxed);
        now_ms.saturating_sub(since) >= window
    }

    fn mark_failure(&self, now_ms: u64, hc: &PassiveHealthCheck) {
        self.successes.store(0, Ordering::Relaxed);
        let failures = self.failures.fetch_add(1, Ordering::Relaxed) + 1;
        if failures >= hc.fail_threshold {
            self.state.store(DOWN, Ordering::Relaxed);
            self.down_since_ms.store(now_ms, Ordering::Relaxed);
        }
    }

    fn mark_success(&self, hc: &PassiveHealthCheck) {
        self.failures.store(0, Ordering::Relaxed);
        if self.state.load(Ordering::Relaxed) == DOWN {
            let successes = self.successes.fetch_add(1, Ordering::Relaxed) + 1;
            if successes >= hc.recover_threshold {
                self.state.store(HEALTHY, Ordering::Relaxed);
                self.successes.store(0, Ordering::Relaxed);
            }
        }
    }

    fn is_down(&self) -> bool {
        self.state.load(Ordering::Relaxed) == DOWN
    }
}

/// 一组上游（应用默认或某条路由专属）。
#[derive(Debug)]
struct UpstreamSet {
    slots: Vec<Slot>,
    /// 加权轮询序列：按权重重复下标
    order: Vec<usize>,
    /// 轮询游标
    cursor: AtomicU64,
    algorithm: LbAlgorithm,
}

impl UpstreamSet {
    fn new(upstreams: &[Upstream], algorithm: LbAlgorithm) -> Self {
        let slots: Vec<Slot> = upstreams.iter().filter_map(Slot::new).collect();

        // 权重展开。单个权重上限 100，避免畸形配置把序列撑爆
        let mut order = Vec::new();
        for (idx, slot) in slots.iter().enumerate() {
            if slot.backup {
                continue;
            }
            let repeat = slot.weight.min(100) as usize;
            for _ in 0..repeat {
                order.push(idx);
            }
        }
        // 全备份的池：备份也进入轮询序列，否则永远选不到
        if order.is_empty() {
            for idx in 0..slots.len() {
                order.push(idx);
            }
        }

        Self {
            slots,
            order,
            cursor: AtomicU64::new(0),
            algorithm,
        }
    }

    fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    /// 在候选集中按算法挑一个。
    fn pick(&self, candidates: &[usize], client_ip: IpAddr) -> Option<usize> {
        if candidates.is_empty() {
            return None;
        }
        if candidates.len() == 1 {
            return Some(candidates[0]);
        }

        match self.algorithm {
            LbAlgorithm::LeastConn => candidates.iter().copied().min_by_key(|&idx| {
                // 按权重归一化：连接数 / 权重，权重高的容忍更多连接
                let active = self.slots[idx].active.load(Ordering::Relaxed) as u64;
                let weight = self.slots[idx].weight.max(1) as u64;
                active * 1000 / weight
            }),
            LbAlgorithm::IpHash | LbAlgorithm::ConsistentHash => {
                let hash = hash_ip(client_ip);
                Some(candidates[(hash % candidates.len() as u64) as usize])
            }
            // RoundRobin / Weighted：都走加权序列，权重全 1 时等价于轮询
            LbAlgorithm::RoundRobin | LbAlgorithm::Weighted => {
                let start = self.cursor.fetch_add(1, Ordering::Relaxed) as usize;
                let len = self.order.len();
                for offset in 0..len {
                    let idx = self.order[(start + offset) % len];
                    if candidates.contains(&idx) {
                        return Some(idx);
                    }
                }
                candidates.first().copied()
            }
        }
    }

    fn select(&self, client_ip: IpAddr, now_ms: u64, hc: &PassiveHealthCheck) -> Option<Selection> {
        self.select_avoiding(client_ip, now_ms, hc, &[])
    }

    /// 与 [`select`] 相同，但跳过 `avoid` 里的槽位。
    fn select_avoiding(
        &self,
        client_ip: IpAddr,
        now_ms: u64,
        hc: &PassiveHealthCheck,
        avoid: &[usize],
    ) -> Option<Selection> {
        let available: Vec<usize> = self
            .slots
            .iter()
            .enumerate()
            .filter(|(_, s)| s.is_available(now_ms, hc))
            .filter(|(i, _)| !avoid.contains(i))
            .map(|(i, _)| i)
            .collect();

        if available.is_empty() {
            return None;
        }

        // 优先主池，主池全不可用才用备份
        let primary: Vec<usize> = available
            .iter()
            .copied()
            .filter(|&i| !self.slots[i].backup)
            .collect();
        let pool = if primary.is_empty() {
            &available
        } else {
            &primary
        };

        let idx = self.pick(pool, client_ip)?;
        let slot = &self.slots[idx];
        Some(Selection {
            addr: slot.addr.clone(),
            tls: slot.tls,
            sni: slot.sni.clone(),
            verify: slot.verify,
            slot: idx,
            backup: slot.backup,
        })
    }
}

/// 按优先级取某个请求要用的上游集：**路由专属 > 域名专属 > 应用默认**。
///
/// 「空池」按回落处理：某条域名规则的上游全部非法/为空时，该域名走应用默认上游，
/// 而不是直接 503——非法地址在进池时已被剔除并记 error 日志，
/// 这里再回落到默认，至少保证站点还能服务。
///
/// 抽成自由函数是因为 `select` / `select_retry` / `acquire` / `release` /
/// 健康检查回写都要用同一套寻址逻辑——一旦某处不一致，
/// 就会出现"挑的是 A 的上游、记的却是 B 的健康度"这类难查的错配。
fn set_of_in(
    app: &AppPool,
    route_index: Option<usize>,
    domain_index: Option<usize>,
) -> &UpstreamSet {
    let route_set = route_index
        .and_then(|i| app.routes.get(i))
        .and_then(|o| o.as_ref())
        .filter(|s| !s.is_empty());
    if let Some(set) = route_set {
        return set;
    }
    let domain_set = domain_index
        .and_then(|i| app.domain_upstreams.get(i))
        .and_then(|o| o.as_ref())
        .filter(|s| !s.is_empty());
    domain_set.unwrap_or(&app.default)
}

/// 整个代理的上游池，按应用与路由组织。
#[derive(Debug)]
pub struct UpstreamPool {
    apps: Vec<AppPool>,
}

#[derive(Debug)]
struct AppPool {
    default: UpstreamSet,
    /// 与 `domain_upstreams` 下标对齐；`None` 表示该条规则没写上游
    domain_upstreams: Vec<Option<UpstreamSet>>,
    /// 与路由下标对齐；`None` 表示该路由用默认上游
    routes: Vec<Option<UpstreamSet>>,
    /// 被动健康检查参数
    health: PassiveHealthCheck,
    /// 主动健康检查参数
    active: Option<homewaf_config::ActiveHealthCheck>,
}

impl UpstreamPool {
    /// 从配置构建。
    pub fn build(apps: &[Application]) -> Self {
        let apps = apps
            .iter()
            .map(|app| {
                let health = app.health_check.passive.clone().unwrap_or_default();
                let default = UpstreamSet::new(&app.upstreams, app.lb.algorithm);
                let domain_upstreams = app
                    .domain_upstreams
                    .iter()
                    .map(|d: &homewaf_config::DomainUpstream| {
                        if d.upstreams.is_empty() {
                            None
                        } else {
                            Some(UpstreamSet::new(&d.upstreams, app.lb.algorithm))
                        }
                    })
                    .collect();
                let routes = app
                    .routes
                    .iter()
                    .map(|r: &Route| {
                        r.upstreams
                            .as_ref()
                            .map(|ups| UpstreamSet::new(ups, app.lb.algorithm))
                    })
                    .collect();
                AppPool {
                    default,
                    domain_upstreams,
                    routes,
                    health,
                    active: app.health_check.active.clone(),
                }
            })
            .collect();
        Self { apps }
    }

    /// 选一个上游。
    ///
    /// 三个层次按优先级取：**路由专属 > 域名专属 > 应用默认**。
    /// 域名维度让同一应用内不同域名各自回源（一个端口承载多个 API 域名），
    /// 路由维度用于按路径再细分源站；两者都为空时回到应用默认上游。
    pub fn select(
        &self,
        app_index: usize,
        route_index: Option<usize>,
        domain_index: Option<usize>,
        client_ip: IpAddr,
        now_ms: u64,
    ) -> Option<Selection> {
        let app = self.apps.get(app_index)?;
        let set = set_of_in(app, route_index, domain_index);
        set.select(client_ip, now_ms, &app.health)
    }

    /// 选一个上游，并跳过本次请求已经试过的上游。
    ///
    /// 重试时用：坏上游 + 好上游的场景下，第一次尝试的槽位即使还没被
    /// 被动健康检查标记为 down，也不应该再选中一次。
    pub fn select_retry(
        &self,
        app_index: usize,
        route_index: Option<usize>,
        domain_index: Option<usize>,
        client_ip: IpAddr,
        now_ms: u64,
        tried: &[usize],
    ) -> Option<Selection> {
        let app = self.apps.get(app_index)?;
        let set = set_of_in(app, route_index, domain_index);

        // 先排除已试过的；都试过了再退回普通选择，至少再试一次
        set.select_avoiding(client_ip, now_ms, &app.health, tried)
            .or_else(|| set.select(client_ip, now_ms, &app.health))
    }

    /// 标记某次请求失败（连接失败或 5xx）。
    pub fn mark_failure(
        &self,
        app_index: usize,
        route_index: Option<usize>,
        domain_index: Option<usize>,
        slot: usize,
        now_ms: u64,
    ) {
        if let Some(s) = self.set_of(app_index, route_index, domain_index) {
            if let Some(sl) = s.slots.get(slot) {
                sl.mark_failure(now_ms, &self.apps[app_index].health);
            }
        }
    }

    /// 标记某次请求成功。
    pub fn mark_success(
        &self,
        app_index: usize,
        route_index: Option<usize>,
        domain_index: Option<usize>,
        slot: usize,
    ) {
        if let Some(s) = self.set_of(app_index, route_index, domain_index) {
            if let Some(sl) = s.slots.get(slot) {
                sl.mark_success(&self.apps[app_index].health);
            }
        }
    }

    /// 请求开始：增加活跃连接数。
    pub fn acquire(
        &self,
        app_index: usize,
        route_index: Option<usize>,
        domain_index: Option<usize>,
        slot: usize,
    ) {
        if let Some(s) = self.set_of(app_index, route_index, domain_index) {
            if let Some(sl) = s.slots.get(slot) {
                sl.active.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// 请求结束：减少活跃连接数。
    pub fn release(
        &self,
        app_index: usize,
        route_index: Option<usize>,
        domain_index: Option<usize>,
        slot: usize,
    ) {
        if let Some(s) = self.set_of(app_index, route_index, domain_index) {
            if let Some(sl) = s.slots.get(slot) {
                // 用 CAS 做 saturating 减法：不用 fetch_update（1.82 可用但已弃用），
                // 也不用 try_update（需要 1.95，超出 MSRV）
                let mut current = sl.active.load(Ordering::Relaxed);
                while current > 0 {
                    match sl.active.compare_exchange_weak(
                        current,
                        current - 1,
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                    ) {
                        Ok(_) => break,
                        Err(actual) => current = actual,
                    }
                }
            }
        }
    }

    fn set_of(
        &self,
        app_index: usize,
        route_index: Option<usize>,
        domain_index: Option<usize>,
    ) -> Option<&UpstreamSet> {
        let app = self.apps.get(app_index)?;
        Some(set_of_in(app, route_index, domain_index))
    }

    /// 上游总数（用于启动日志）。
    pub fn total_upstreams(&self) -> usize {
        self.apps
            .iter()
            .map(|a| {
                a.default.slots.len()
                    + a.domain_upstreams
                        .iter()
                        .flatten()
                        .map(|s| s.slots.len())
                        .sum::<usize>()
                    + a.routes
                        .iter()
                        .flatten()
                        .map(|s| s.slots.len())
                        .sum::<usize>()
            })
            .sum()
    }

    /// 某应用当前不可用的上游数（供健康状态展示）。
    pub fn down_count(&self, app_index: usize) -> usize {
        self.apps
            .get(app_index)
            .map(|a| a.default.slots.iter().filter(|s| s.is_down()).count())
            .unwrap_or(0)
    }

    /// 收集需要主动探测的上游。
    ///
    /// 默认池和每个路由专属池（route-specific）都要探：select 优先选路由池，
    /// 路由池里的死节点如果跳过不探，只能靠被动失败累积摘除，主动检查就形同虚设。
    pub fn probe_targets(&self) -> Vec<ProbeTarget> {
        let mut out = Vec::new();
        for (app_index, app) in self.apps.iter().enumerate() {
            let Some(hc) = &app.active else { continue };
            if !hc.enabled {
                continue;
            }
            // 默认池
            for (slot, s) in app.default.slots.iter().enumerate() {
                out.push(ProbeTarget {
                    app_index,
                    route_index: None,
                    domain_index: None,
                    slot,
                    addr: s.addr.clone(),
                    tls: s.tls,
                    verify: s.verify,
                    path: hc.path.clone(),
                    timeout_ms: hc.timeout.0.as_millis() as u64,
                    expect_status: hc.expect_status.clone(),
                });
            }
            // 域名专属池：每个域名一组上游，死节点同样要能被主动检查摘除
            for (domain_index, domain_set) in app.domain_upstreams.iter().enumerate() {
                let Some(set) = domain_set else { continue };
                for (slot, s) in set.slots.iter().enumerate() {
                    out.push(ProbeTarget {
                        app_index,
                        route_index: None,
                        domain_index: Some(domain_index),
                        slot,
                        addr: s.addr.clone(),
                        tls: s.tls,
                        verify: s.verify,
                        path: hc.path.clone(),
                        timeout_ms: hc.timeout.0.as_millis() as u64,
                        expect_status: hc.expect_status.clone(),
                    });
                }
            }
            // 路由专属池
            for (route_index, route_set) in app.routes.iter().enumerate() {
                let Some(set) = route_set else { continue };
                for (slot, s) in set.slots.iter().enumerate() {
                    out.push(ProbeTarget {
                        app_index,
                        route_index: Some(route_index),
                        domain_index: None,
                        slot,
                        addr: s.addr.clone(),
                        tls: s.tls,
                        verify: s.verify,
                        path: hc.path.clone(),
                        timeout_ms: hc.timeout.0.as_millis() as u64,
                        expect_status: hc.expect_status.clone(),
                    });
                }
            }
        }
        out
    }

    /// 写回主动探测结果。
    ///
    /// 与被动检查共用同一个 `state`：主动探测说健康就恢复，说不健康就下线。
    /// 两者都只是"证据"，最终状态取最近一次结论。
    /// `route_index` 对应 `probe_targets` 里的来源池，必须一致寻址，否则会写错后端。
    /// 按探测目标写回健康结果。
    ///
    /// `expected_addr` 是探测时快照里的上游地址。写回前用它校验：
    /// 探测拿到 target 后、写回前若发生热重载改了上游列表（增删/换序），
    /// 纯按 `(app_index, route_index, slot)` 索引会把健康结论写到错误后端，
    /// 甚至误摘健康节点。用地址校验，不一致就按地址在池里重新定位，
    /// 地址已不在池中（真被删了）才放弃——把跨重载错位的风险挡在写回前。
    pub fn set_active_health(&self, t: &ProbeTarget, healthy: bool) {
        let Some(set) = self.set_of(t.app_index, t.route_index, t.domain_index) else {
            return;
        };
        // 先按索引找；命中但地址不符说明重载改过列表，改按地址线性定位
        let s = match set.slots.get(t.slot) {
            Some(s) if s.addr == t.addr => s,
            _ => {
                let Some(found) = set.slots.iter().find(|s| s.addr == t.addr) else {
                    // 地址已不在池里（重载删了这个上游），写回无意义
                    return;
                };
                found
            }
        };
        // 阈值是应用级配置（与具体哪个池无关），从 app 上取
        let Some(app) = self.apps.get(t.app_index) else {
            return;
        };
        // 连续阈值：单次探测抖动（例如负载下的 3s 超时）不应该直接摘除应用
        let (ok_need, fail_need) = match &app.active {
            Some(hc) => (hc.healthy_threshold.max(1), hc.unhealthy_threshold.max(1)),
            None => (1, 1),
        };

        if healthy {
            s.active_fail.store(0, Ordering::Relaxed);
            let ok = s.active_ok.fetch_add(1, Ordering::Relaxed) + 1;
            if ok >= ok_need {
                s.state.store(HEALTHY, Ordering::Relaxed);
                s.failures.store(0, Ordering::Relaxed);
                s.active_ok.store(0, Ordering::Relaxed);
            }
        } else {
            s.active_ok.store(0, Ordering::Relaxed);
            let fail = s.active_fail.fetch_add(1, Ordering::Relaxed) + 1;
            if fail >= fail_need {
                s.state.store(DOWN, Ordering::Relaxed);
                s.down_since_ms.store(now_ms(), Ordering::Relaxed);
            }
        }
    }

    /// 探测间隔：取所有启用主动检查的应用里最小的那个。
    pub fn probe_interval(&self) -> Option<std::time::Duration> {
        self.apps
            .iter()
            .filter_map(|a| a.active.as_ref())
            .filter(|hc| hc.enabled)
            .map(|hc| hc.interval.0)
            .min()
    }

    /// 所有上游的当前健康快照，供控制台展示。
    pub fn health_snapshot(&self) -> Vec<(String, bool)> {
        self.apps
            .iter()
            .flat_map(|a| {
                a.default
                    .slots
                    .iter()
                    .map(|s| (s.addr.clone(), !s.is_down()))
            })
            .collect()
    }

    /// 单个应用的默认上游健康状态，供应用详情页展示。
    pub fn health_for_app(&self, app_index: usize) -> Vec<(String, bool)> {
        self.apps
            .get(app_index)
            .map(|a| {
                a.default
                    .slots
                    .iter()
                    .map(|s| (s.addr.clone(), !s.is_down()))
                    .collect()
            })
            .unwrap_or_default()
    }
}

/// 一个待探测的上游。
#[derive(Debug, Clone)]
pub struct ProbeTarget {
    pub app_index: usize,
    /// 来源池：None = 应用默认池，Some(i) = 第 i 条路由的专属池。
    /// 必须与 `UpstreamPool::set_of` 的寻址一致，否则健康结论会写错后端。
    pub route_index: Option<usize>,
    /// 来源池：None = 不是域名专属池，Some(i) = 第 i 条域名级上游规则。
    /// 与 `route_index` 互斥（同一时刻只属于一个池）。
    pub domain_index: Option<usize>,
    pub slot: usize,
    pub addr: String,
    pub tls: bool,
    /// TLS 探测是否校验证书（自签上游必须关闭，否则永远判为不健康）
    pub verify: bool,
    pub path: String,
    pub timeout_ms: u64,
    pub expect_status: Vec<u16>,
}

/// 探测单个上游。返回是否健康。
///
/// 默认只做 **TCP 端口连通性探测**：绝大多数家用上游只要求"端口通、能建连"即算活着，
/// 强行发 HTTP 请求反而会因为路径 404 / 返回非 2xx 把健康节点误判下线。
/// 只有用户显式配置了检查路径（`path` 非空）才升级成 HTTP 探测并按状态码判定。
pub fn probe(t: &ProbeTarget) -> bool {
    if t.path.trim().is_empty() {
        return probe_tcp(t);
    }
    probe_http(t)
}

/// TCP connect 探测：能建连即健康，与上层协议无关（HTTP/HTTPS/gRPC/数据库都适用）。
fn probe_tcp(t: &ProbeTarget) -> bool {
    use std::net::TcpStream;
    let timeout = std::time::Duration::from_millis(t.timeout_ms.max(100));
    // `addr` 形如 `host:port`。字面 SocketAddr（IP:端口）直接连；
    // 域名先经 DNS 解析成候选 IP，任一能建连即算健康。
    match t.addr.parse::<std::net::SocketAddr>() {
        Ok(sa) => TcpStream::connect_timeout(&sa, timeout).is_ok(),
        Err(_) => match t.addr.rsplit_once(':') {
            Some((host, port)) => {
                let Ok(port) = port.parse::<u16>() else {
                    return false;
                };
                let host = host.trim_matches(|c| c == '[' || c == ']');
                match std::net::ToSocketAddrs::to_socket_addrs(&(host, port)) {
                    Ok(mut addrs) => {
                        addrs.any(|sa| TcpStream::connect_timeout(&sa, timeout).is_ok())
                    }
                    Err(_) => false,
                }
            }
            None => false,
        },
    }
}

/// HTTP(S) 探测：只有用户配置了检查路径时才走这条。
fn probe_http(t: &ProbeTarget) -> bool {
    let scheme = if t.tls { "https" } else { "http" };
    let path = if t.path.starts_with('/') {
        t.path.clone()
    } else if t.path.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", t.path)
    };
    let url = format!("{scheme}://{}{path}", t.addr);

    let builder = ureq::Agent::config_builder().timeout_global(Some(
        std::time::Duration::from_millis(t.timeout_ms.max(100)),
    ));
    let builder = if t.tls && !t.verify {
        builder.tls_config(
            ureq::tls::TlsConfig::builder()
                .disable_verification(true)
                .build(),
        )
    } else {
        builder
    };
    let agent: ureq::Agent = builder.build().into();

    match agent.get(&url).call() {
        Ok(resp) => healthy_status(resp.status().as_u16(), &t.expect_status),
        // ureq 把 4xx/5xx 当成 Err(StatusCode)，不能一律判成不可达——
        // 上游返回 404 说明它活着，只是没有这个路径。
        Err(ureq::Error::StatusCode(code)) => healthy_status(code, &t.expect_status),
        Err(_) => false,
    }
}

/// 探测拿到状态码后是否算健康。
///
/// `expect_status` 为空表示"任意非 5xx 都算可达"；配置了列表就严格比对。
fn healthy_status(code: u16, expect: &[u16]) -> bool {
    if expect.is_empty() {
        code < 500
    } else {
        expect.contains(&code)
    }
}

/// 把 `host:port` 解析成 SocketAddr。
///
/// 为什么不让 pingora 自己解析：`HttpPeer::new()` 内部是
/// `address.to_socket_addrs().unwrap()`，域名解析失败会 **panic 整个 worker**，
/// systemd 随后重启进程——一个写错的上游地址就能把服务打挂。
/// 这里先自己解析，失败返回 `None`，由调用方转成正常的 502。
pub fn resolve_peer_addr(addr: &str) -> Option<std::net::SocketAddr> {
    use std::net::ToSocketAddrs;
    let mut addrs = addr.to_socket_addrs().ok()?;
    addrs.next()
}

/// 当前 Unix 毫秒。
pub fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// FNV-1a 哈希，用于 IP 哈希。分布够用且不引入依赖。
fn hash_ip(ip: IpAddr) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let bytes: Vec<u8> = match ip {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    };
    for b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

#[cfg(test)]
mod tests {
    use super::*;
    use homewaf_config::{Application, Domains, LbAlgorithm, Scheme, TlsModeConfig, Upstream};

    fn upstream(addr: &str, port: u16) -> Upstream {
        Upstream {
            addr: addr.to_string(),
            port: Some(port),
            scheme: Scheme::Http,
            weight: 1,
            backup: false,
            max_conns: 128,
            tls: None,
        }
    }

    /// 按池里实际的 (app, route, slot) 构造一个 ProbeTarget，地址从池里读出，
    /// 与 `set_active_health` 按地址校验的寻址方式保持一致。
    fn probe_target_for(
        pool: &UpstreamPool,
        app_index: usize,
        route_index: Option<usize>,
        slot: usize,
    ) -> ProbeTarget {
        let addr = pool
            .set_of(app_index, route_index, None)
            .and_then(|s| s.slots.get(slot))
            .map(|s| s.addr.clone())
            .unwrap_or_else(|| "0.0.0.0:0".to_string());
        ProbeTarget {
            app_index,
            route_index,
            domain_index: None,
            slot,
            addr,
            tls: false,
            verify: true,
            path: String::new(),
            timeout_ms: 1000,
            expect_status: vec![],
        }
    }

    fn upstream_with_tls(addr: &str, port: u16, verify: bool) -> Upstream {
        let mut u = upstream(addr, port);
        u.tls = Some(homewaf_config::UpstreamTlsConfig {
            verify,
            ..Default::default()
        });
        u
    }

    #[test]
    fn https_upstream_gets_sni_and_verify_flag() {
        // IP 上游：SNI 用 IP 字符串，否则 rustls 解析空域名会握手失败
        let ip = Slot::new(&upstream_with_tls("https://10.0.0.14:9443", 9443, false)).unwrap();
        assert!(ip.tls);
        assert_eq!(ip.sni, "10.0.0.14");
        assert!(!ip.verify);

        // 域名上游：默认用主机名做 SNI，并保持证书校验
        let host = Slot::new(&upstream_with_tls("https://nas.home.lan", 443, true)).unwrap();
        assert_eq!(host.sni, "nas.home.lan");
        assert!(host.verify);

        // 明文上游不带 SNI
        let plain = Slot::new(&upstream("http://10.0.0.4:5666", 5666)).unwrap();
        assert!(!plain.tls);
        assert!(plain.sni.is_empty());
    }

    fn app_with(upstreams: Vec<Upstream>, algorithm: LbAlgorithm) -> Application {
        Application {
            id: "a".to_string(),
            name: "a".to_string(),
            enabled: true,
            domains: Domains {
                primary: "a.home.lan".to_string(),
                aliases: vec![],
            },
            listen_ports: Vec::new(),
            upstreams,
            domain_upstreams: Vec::new(),
            routes: vec![],
            tls: TlsModeConfig::default(),
            policy: Default::default(),
            lb: homewaf_config::LbConfig {
                algorithm,
                sticky: false,
            },
            timeouts: Default::default(),
            health_check: Default::default(),
            retry: Default::default(),
            headers: Default::default(),
            websocket: false,
            expires_at: None,
            description: String::new(),
            group: String::new(),
            access_mode: Default::default(),
            static_site: Default::default(),
            redirect: Default::default(),
            features: Default::default(),
            tamper: Default::default(),
        }
    }

    fn broken_upstream(addr: &str, port: u16) -> Upstream {
        Upstream {
            addr: addr.to_string(),
            port: Some(port),
            scheme: homewaf_config::Scheme::Http,
            weight: 1,
            backup: false,
            max_conns: 128,
            tls: None,
        }
    }

    fn ip() -> IpAddr {
        "203.0.113.9".parse().unwrap()
    }

    const NOW: u64 = 1_000_000;

    #[test]
    fn round_robin_cycles_through_all() {
        let pool = UpstreamPool::build(&[app_with(
            vec![upstream("10.0.0.1", 80), upstream("10.0.0.2", 80)],
            LbAlgorithm::RoundRobin,
        )]);

        let mut seen = Vec::new();
        for _ in 0..4 {
            let s = pool.select(0, None, None, ip(), NOW).unwrap();
            seen.push(s.addr);
        }
        assert_eq!(
            seen,
            vec!["10.0.0.1:80", "10.0.0.2:80", "10.0.0.1:80", "10.0.0.2:80"]
        );
    }

    #[test]
    fn weighted_respects_weights() {
        let mut a = upstream("10.0.0.1", 80);
        a.weight = 3;
        let mut b = upstream("10.0.0.2", 80);
        b.weight = 1;

        let pool = UpstreamPool::build(&[app_with(vec![a, b], LbAlgorithm::Weighted)]);

        let mut counts = std::collections::HashMap::new();
        for _ in 0..8 {
            let s = pool.select(0, None, None, ip(), NOW).unwrap();
            *counts.entry(s.addr).or_insert(0) += 1;
        }
        // 权重 3:1，8 次请求应约 6:2
        assert_eq!(counts.get("10.0.0.1:80"), Some(&6));
        assert_eq!(counts.get("10.0.0.2:80"), Some(&2));
    }

    #[test]
    fn least_conn_prefers_idle() {
        let pool = UpstreamPool::build(&[app_with(
            vec![upstream("10.0.0.1", 80), upstream("10.0.0.2", 80)],
            LbAlgorithm::LeastConn,
        )]);

        // 给第一个压 5 个活跃请求
        for _ in 0..5 {
            pool.acquire(0, None, None, 0);
        }
        let s = pool.select(0, None, None, ip(), NOW).unwrap();
        assert_eq!(s.addr, "10.0.0.2:80");
    }

    #[test]
    fn ip_hash_is_sticky() {
        let pool = UpstreamPool::build(&[app_with(
            vec![upstream("10.0.0.1", 80), upstream("10.0.0.2", 80)],
            LbAlgorithm::IpHash,
        )]);

        let first = pool.select(0, None, None, ip(), NOW).unwrap();
        for _ in 0..10 {
            let again = pool.select(0, None, None, ip(), NOW).unwrap();
            assert_eq!(again.addr, first.addr, "同一 IP 应固定命中同一上游");
        }
    }

    #[test]
    fn failure_marks_down_after_threshold() {
        let mut a = upstream("10.0.0.1", 80);
        a.weight = 1;
        let app = app_with(vec![a, upstream("10.0.0.2", 80)], LbAlgorithm::RoundRobin);
        let hc = app.health_check.passive.clone().unwrap_or_default();
        let threshold = hc.fail_threshold;

        let pool = UpstreamPool::build(&[app]);
        for _ in 0..threshold {
            pool.mark_failure(0, None, None, 0, NOW);
        }

        // 第一个已 down，之后只应选到第二个
        for _ in 0..5 {
            let s = pool.select(0, None, None, ip(), NOW).unwrap();
            assert_eq!(s.addr, "10.0.0.2:80");
        }
        assert_eq!(pool.down_count(0), 1);
    }

    #[test]
    fn all_down_returns_none() {
        let app = app_with(vec![upstream("10.0.0.1", 80)], LbAlgorithm::RoundRobin);
        let hc = app.health_check.passive.clone().unwrap_or_default();
        let pool = UpstreamPool::build(&[app]);

        for _ in 0..hc.fail_threshold {
            pool.mark_failure(0, None, None, 0, NOW);
        }
        assert!(pool.select(0, None, None, ip(), NOW).is_none());
    }

    #[test]
    fn recovers_after_window() {
        let app = app_with(vec![upstream("10.0.0.1", 80)], LbAlgorithm::RoundRobin);
        let hc = app.health_check.passive.clone().unwrap_or_default();
        let window_ms = hc.window.0.as_millis() as u64;
        let pool = UpstreamPool::build(&[app]);

        for _ in 0..hc.fail_threshold {
            pool.mark_failure(0, None, None, 0, NOW);
        }
        assert!(pool.select(0, None, None, ip(), NOW).is_none());

        // 超过 window 后允许半开试探
        let later = NOW + window_ms + 1;
        assert!(pool.select(0, None, None, ip(), later).is_some());
    }

    #[test]
    fn success_restores_health() {
        let app = app_with(vec![upstream("10.0.0.1", 80)], LbAlgorithm::RoundRobin);
        let hc = app.health_check.passive.clone().unwrap_or_default();
        let window_ms = hc.window.0.as_millis() as u64;
        let pool = UpstreamPool::build(&[app]);

        for _ in 0..hc.fail_threshold {
            pool.mark_failure(0, None, None, 0, NOW);
        }

        // 半开试探成功若干次后恢复
        let later = NOW + window_ms + 1;
        for _ in 0..hc.recover_threshold {
            pool.mark_success(0, None, None, 0);
        }
        assert_eq!(pool.down_count(0), 0);
        assert!(pool.select(0, None, None, ip(), later).is_some());
    }

    #[test]
    fn backup_used_only_when_primary_down() {
        let mut backup = upstream("10.0.0.9", 80);
        backup.backup = true;

        let app = app_with(
            vec![upstream("10.0.0.1", 80), backup],
            LbAlgorithm::RoundRobin,
        );
        let hc = app.health_check.passive.clone().unwrap_or_default();
        let pool = UpstreamPool::build(&[app]);

        // 主上游健康时不应选备份
        for _ in 0..4 {
            let s = pool.select(0, None, None, ip(), NOW).unwrap();
            assert!(!s.backup, "主上游可用时不该用备份");
        }

        // 主上游全挂后启用备份
        for _ in 0..hc.fail_threshold {
            pool.mark_failure(0, None, None, 0, NOW);
        }
        let s = pool.select(0, None, None, ip(), NOW).unwrap();
        assert!(s.backup, "主池全挂应回落到备份");
        assert_eq!(s.addr, "10.0.0.9:80");
    }

    #[test]
    fn route_upstreams_override_default() {
        let mut app = app_with(vec![upstream("10.0.0.1", 80)], LbAlgorithm::RoundRobin);
        app.routes = vec![Route {
            path: "/other".to_string(),
            upstreams: Some(vec![upstream("10.0.0.2", 80)]),
            rewrite: None,
            policy: None,
            allow_methods: None,
            cache: None,
        }];

        let pool = UpstreamPool::build(&[app]);
        assert_eq!(
            pool.select(0, None, None, ip(), NOW).unwrap().addr,
            "10.0.0.1:80"
        );
        assert_eq!(
            pool.select(0, Some(0), None, ip(), NOW).unwrap().addr,
            "10.0.0.2:80"
        );
    }

    #[test]
    fn domain_upstreams_override_default_and_yield_to_route() {
        let mut app = app_with(vec![upstream("10.0.0.1", 80)], LbAlgorithm::RoundRobin);
        app.domains.aliases = vec!["api2.niao.fun".to_string()];
        app.domain_upstreams = vec![
            homewaf_config::DomainUpstream {
                domains: vec!["api1.niao.fun".to_string()],
                upstreams: vec![upstream("10.0.0.11", 7863)],
            },
            homewaf_config::DomainUpstream {
                domains: vec!["api2.niao.fun".to_string()],
                upstreams: vec![upstream("10.0.0.12", 7862)],
            },
        ];
        app.routes = vec![Route {
            path: "/special".to_string(),
            upstreams: Some(vec![upstream("10.0.0.99", 9000)]),
            rewrite: None,
            policy: None,
            allow_methods: None,
            cache: None,
        }];

        let pool = UpstreamPool::build(&[app]);

        // 应用默认
        assert_eq!(
            pool.select(0, None, None, ip(), NOW).unwrap().addr,
            "10.0.0.1:80"
        );
        // 域名专属：同一应用内两个域名各去各的源站
        assert_eq!(
            pool.select(0, None, Some(0), ip(), NOW).unwrap().addr,
            "10.0.0.11:7863"
        );
        assert_eq!(
            pool.select(0, None, Some(1), ip(), NOW).unwrap().addr,
            "10.0.0.12:7862"
        );
        // 路由专属优先于域名专属
        assert_eq!(
            pool.select(0, Some(0), Some(1), ip(), NOW).unwrap().addr,
            "10.0.0.99:9000"
        );
        // 域名规则没写上游时回落到默认
        assert_eq!(
            pool.select(0, None, Some(9), ip(), NOW).unwrap().addr,
            "10.0.0.1:80"
        );
    }

    #[test]
    fn broken_ip_upstream_is_skipped_not_panicking() {
        // 真实事故：域名映射写成 10.0.0.0.4，pingora 的 HttpPeer::new
        // 在解析失败时 unwrap，直接 panic 掉 worker、进程被 systemd 重启。
        // 进池前必须剔除，只留下合法的那个。
        let mut app = app_with(
            vec![
                upstream("10.0.0.1", 80),
                broken_upstream("10.0.0.0.4", 3065),
            ],
            LbAlgorithm::RoundRobin,
        );
        app.domain_upstreams = vec![homewaf_config::DomainUpstream {
            domains: vec!["api.niao.fun".to_string()],
            upstreams: vec![broken_upstream("10.0.0.0.4", 3065)],
        }];
        let pool = UpstreamPool::build(&[app]);

        // 默认池只剩合法上游
        assert_eq!(pool.total_upstreams(), 1, "非法地址不应进池");
        for _ in 0..3 {
            assert_eq!(
                pool.select(0, None, None, ip(), NOW).unwrap().addr,
                "10.0.0.1:80"
            );
        }
        // 域名维度只有一个非法上游 → 该池为空 → 回落应用默认上游（不会 panic）
        let sel = pool.select(0, None, Some(0), ip(), NOW).unwrap();
        assert_eq!(
            sel.addr, "10.0.0.1:80",
            "非法域名上游应回落默认，而不是打挂进程"
        );
    }

    #[test]
    fn resolve_peer_addr_rejects_broken_host() {
        assert!(
            resolve_peer_addr("10.0.0.0.4:3065").is_none(),
            "非法 IP 不应解析成功"
        );
        assert!(resolve_peer_addr("127.0.0.1:80").is_some());
        assert!(resolve_peer_addr("[::1]:80").is_some());
    }

    #[test]
    fn domain_upstream_https_selects_tls_peer() {
        // 域名映射里选了 https，选出来的 peer 必须是 TLS 回源、SNI 用后端主机名。
        // 这条是「协议有没有效果」的最小证据：只改 scheme 字段，其余不变。
        let mut app = app_with(vec![upstream("10.0.0.1", 80)], LbAlgorithm::RoundRobin);
        app.domain_upstreams = vec![homewaf_config::DomainUpstream {
            domains: vec!["secure.niao.fun".to_string()],
            upstreams: vec![homewaf_config::Upstream {
                addr: "backend.internal".to_string(),
                port: Some(8443),
                scheme: homewaf_config::Scheme::Https,
                weight: 1,
                backup: false,
                max_conns: 128,
                tls: None,
            }],
        }];
        let pool = UpstreamPool::build(&[app]);

        // 默认上游仍然是明文
        let plain = pool.select(0, None, None, ip(), NOW).unwrap();
        assert!(!plain.tls, "应用默认上游是 http，不应走 TLS");

        // 命中域名映射 → TLS 回源
        let tls = pool.select(0, None, Some(0), ip(), NOW).unwrap();
        assert!(tls.tls, "https 上游必须走 TLS");
        assert_eq!(tls.addr, "backend.internal:8443");
        assert_eq!(tls.sni, "backend.internal", "SNI 应为后端主机名");
    }

    #[test]
    fn domain_upstream_weight_and_backup_are_honored() {
        // 域名映射写多个上游时，负载均衡与备份标记要照常生效，
        // 不能因为走了「域名」这条新维度就退化成只用第一个。
        let mut backup = upstream("10.0.0.9", 80);
        backup.backup = true;
        let mut app = app_with(vec![upstream("10.0.0.1", 80)], LbAlgorithm::RoundRobin);
        app.domain_upstreams = vec![homewaf_config::DomainUpstream {
            domains: vec!["api.niao.fun".to_string()],
            upstreams: vec![upstream("10.0.0.11", 7863), backup],
        }];
        let hc = app.health_check.passive.clone().unwrap_or_default();
        let pool = UpstreamPool::build(&[app]);

        // 主上游健康时只用主上游
        for _ in 0..4 {
            let s = pool.select(0, None, Some(0), ip(), NOW).unwrap();
            assert_eq!(s.addr, "10.0.0.11:7863");
            assert!(!s.backup);
        }
        // 主上游挂掉后，域名维度的备份上游接管
        for _ in 0..hc.fail_threshold {
            pool.mark_failure(0, None, Some(0), 0, NOW);
        }
        let s = pool.select(0, None, Some(0), ip(), NOW).unwrap();
        assert!(s.backup, "主上游全挂应回落到该域名的备份上游");
        assert_eq!(s.addr, "10.0.0.9:80");
    }

    #[test]
    fn domain_upstream_health_is_tracked_separately() {
        let mut app = app_with(vec![upstream("10.0.0.1", 80)], LbAlgorithm::RoundRobin);
        app.domain_upstreams = vec![homewaf_config::DomainUpstream {
            domains: vec!["api.niao.fun".to_string()],
            upstreams: vec![upstream("10.0.0.11", 7863)],
        }];
        let hc = app.health_check.passive.clone().unwrap_or_default();
        let pool = UpstreamPool::build(&[app]);

        // 把域名专属上游打成不健康：该域名选不到，但应用默认上游不受影响
        for _ in 0..hc.fail_threshold {
            pool.mark_failure(0, None, Some(0), 0, NOW);
        }
        assert!(pool.select(0, None, Some(0), ip(), NOW).is_none());
        assert!(
            pool.select(0, None, None, ip(), NOW).is_some(),
            "域名级上游故障不能拖累应用默认上游"
        );
    }

    #[test]
    fn active_count_never_underflows() {
        let pool = UpstreamPool::build(&[app_with(
            vec![upstream("10.0.0.1", 80)],
            LbAlgorithm::LeastConn,
        )]);
        // 没 acquire 就 release，不应 panic 或回绕
        pool.release(0, None, None, 0);
        pool.release(0, None, None, 0);
        pool.acquire(0, None, None, 0);
        assert!(pool.select(0, None, None, ip(), NOW).is_some());
    }

    // ============================================================
    // 主动健康检查
    // ============================================================

    #[test]
    fn active_probe_marks_down() {
        let pool = UpstreamPool::build(&[app_with(
            vec![upstream("10.0.0.1", 80)],
            LbAlgorithm::RoundRobin,
        )]);

        assert_eq!(pool.down_count(0), 0);
        pool.set_active_health(&probe_target_for(&pool, 0, None, 0), false);
        assert_eq!(pool.down_count(0), 1, "探测失败应标记不健康");
        assert!(
            pool.select(0, None, None, ip(), now_ms()).is_none(),
            "唯一上游不健康时应选不到"
        );
    }

    #[test]
    fn active_probe_recovers() {
        let pool = UpstreamPool::build(&[app_with(
            vec![upstream("10.0.0.1", 80)],
            LbAlgorithm::RoundRobin,
        )]);

        pool.set_active_health(&probe_target_for(&pool, 0, None, 0), false);
        assert!(pool.select(0, None, None, ip(), now_ms()).is_none());

        pool.set_active_health(&probe_target_for(&pool, 0, None, 0), true);
        assert_eq!(pool.down_count(0), 0, "探测成功应恢复");
        assert!(pool.select(0, None, None, ip(), now_ms()).is_some());
    }

    #[test]
    fn active_probe_picks_healthy_one() {
        let pool = UpstreamPool::build(&[app_with(
            vec![upstream("10.0.0.1", 80), upstream("10.0.0.2", 80)],
            LbAlgorithm::RoundRobin,
        )]);

        pool.set_active_health(&probe_target_for(&pool, 0, None, 0), false);
        // 只剩第二个健康，无论轮询游标在哪都该选到它
        for _ in 0..5 {
            let s = pool.select(0, None, None, ip(), now_ms()).unwrap();
            assert_eq!(s.addr, "10.0.0.2:80");
        }
    }

    #[test]
    fn health_snapshot_reports_all() {
        let pool = UpstreamPool::build(&[app_with(
            vec![upstream("10.0.0.1", 80), upstream("10.0.0.2", 80)],
            LbAlgorithm::RoundRobin,
        )]);

        pool.set_active_health(&probe_target_for(&pool, 0, None, 1), false);
        let snap = pool.health_snapshot();
        assert_eq!(snap.len(), 2);
        assert!(snap.iter().any(|(a, ok)| a == "10.0.0.1:80" && *ok));
        assert!(snap.iter().any(|(a, ok)| a == "10.0.0.2:80" && !*ok));
    }

    #[test]
    fn probe_targets_only_for_enabled_apps() {
        // 没配 active 的应用不产生探测目标
        let pool = UpstreamPool::build(&[app_with(
            vec![upstream("10.0.0.1", 80)],
            LbAlgorithm::RoundRobin,
        )]);
        assert!(pool.probe_targets().is_empty());
    }

    #[test]
    fn upstream_url_forms_are_parsed() {
        // addr 支持完整 URL，端口与协议从 URL 推导
        let mut a = upstream("http://10.0.0.1", 0);
        a.port = None;
        let b = Upstream {
            addr: "https://nas.lan".to_string(),
            port: None,
            ..upstream("x", 1)
        };
        let pool = UpstreamPool::build(&[app_with(vec![a, b], LbAlgorithm::RoundRobin)]);
        let snap = pool.health_snapshot();
        assert!(
            snap.iter().any(|(addr, _)| addr == "10.0.0.1:80"),
            "实际: {snap:?}"
        );
        assert!(
            snap.iter().any(|(addr, _)| addr == "nas.lan:443"),
            "https 默认 443，实际: {snap:?}"
        );
    }

    #[test]
    fn probe_status_semantics() {
        // 空列表 = 任意非 5xx 都算可达（雷池同步来的上游常只有 404 首页）
        assert!(healthy_status(404, &[]));
        assert!(healthy_status(200, &[]));
        assert!(!healthy_status(500, &[]));
        // 显式配置了列表就严格比对
        assert!(healthy_status(404, &[404]));
        assert!(!healthy_status(200, &[404]));
    }

    #[test]
    fn active_probe_honors_thresholds() {
        let mut app = app_with(vec![upstream("10.0.0.1", 80)], LbAlgorithm::RoundRobin);
        app.health_check.active = Some(homewaf_config::ActiveHealthCheck {
            enabled: true,
            interval: homewaf_config::Duration::from_secs(5),
            timeout: homewaf_config::Duration::from_secs(3),
            path: "/".to_string(),
            method: "GET".to_string(),
            expect_status: Vec::new(),
            healthy_threshold: 2,
            unhealthy_threshold: 3,
        });
        let pool = UpstreamPool::build(&[app]);

        // 连续两次失败还不够下线
        pool.set_active_health(&probe_target_for(&pool, 0, None, 0), false);
        pool.set_active_health(&probe_target_for(&pool, 0, None, 0), false);
        assert_eq!(pool.down_count(0), 0, "未达 unhealthy_threshold 不该下线");
        pool.set_active_health(&probe_target_for(&pool, 0, None, 0), false);
        assert_eq!(pool.down_count(0), 1, "达到阈值应下线");

        // 恢复同样要连续两次成功
        pool.set_active_health(&probe_target_for(&pool, 0, None, 0), true);
        assert_eq!(pool.down_count(0), 1, "未达 healthy_threshold 不该恢复");
        pool.set_active_health(&probe_target_for(&pool, 0, None, 0), true);
        assert_eq!(pool.down_count(0), 0, "达到阈值应恢复");
    }

    #[test]
    fn retry_selection_skips_tried_slot() {
        let pool = UpstreamPool::build(&[app_with(
            vec![upstream("10.0.0.1", 80), upstream("10.0.0.2", 80)],
            LbAlgorithm::RoundRobin,
        )]);
        let first = pool.select(0, None, None, ip(), NOW).unwrap();
        let second = pool
            .select_retry(0, None, None, ip(), NOW, &[first.slot])
            .unwrap();
        assert_ne!(first.addr, second.addr, "重试应换一个上游");
    }
}
