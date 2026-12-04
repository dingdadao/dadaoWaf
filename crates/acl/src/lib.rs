//! IP 访问控制。
//!
//! 判定顺序固定，第一条命中即返回：
//!
//! | 顺序 | 阶段 | 命中结果 | 能否被下一阶段推翻 |
//! |---|---|---|---|
//! | 0 | 硬封（`action: block`） | 直接拒绝 | 不能，白名单也救不了 |
//! | 1 | 应用白名单 | 放行并跳过检测 | — |
//! | 2 | 应用黑名单 | 403 | — |
//! | 3 | 全局白名单 | 放行并跳过检测 | — |
//! | 4 | 全局黑名单 | 403 | — |
//! | 5 | 内网网段 | 按 `private_network.action` | — |
//! | 6 | 订阅黑名单 | 403（内网除外） | — |
//! | 7 | 默认策略 | `acl.mode` 决定放行或拒绝 | — |
//!
//! 为什么硬封排在最前：它是"这台机器已经失陷/正在打你"的最终结论，
//! 管理员不会希望它被一条顺手加的白名单救回来。普通黑名单（`deny`）
//! 仍然让位于白名单——那是日常运维里更常见的诉求。
//!
//! `acl.mode: whitelist` 时第 7 步改为拒绝：不想维护黑名单的部署只写白名单，
//! 其余来源连检测都不必做。内网与白名单照常放行。
//!
//! 内网网段不参与订阅黑名单：公共订阅源常把 `10.0.0.0/8` 这类 bogon
//! 整段收进来，会误伤内网回源与健康检查。管理员手写的黑名单仍然生效，
//! 所以"内网放行"不是无条件的——只是不让外部订阅决定内网命运。

pub mod aliyun;
pub mod ban;
pub mod feed;
pub mod http;
pub mod prefix;

pub use ban::{
    is_permanent, BanEntry, BanOutcome, BanStatus, BanTable, PERMANENT_UNTIL,
};
pub use feed::{apply_guards, parse as parse_feed, FeedError, GuardOutcome, ParsedFeed};
pub use http::{fetch as fetch_feed, FetchError};
pub use prefix::PrefixMap;

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::Path;

use homewaf_config::{AclConfig, AclMode, PrivateNetworkAction};
use ipnet::IpNet;

/// 规则动作。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleAction {
    Allow,
    Deny,
    /// 硬封：最先判定，白名单不能推翻
    Block,
}

/// 一条 ACL 规则。通常来自数据库，而不是配置文件。
#[derive(Debug, Clone)]
pub struct AclRule {
    /// 规则标识，写入日志便于追溯"是谁封的"
    pub id: String,
    pub cidr: IpNet,
    pub action: RuleAction,
    /// 生效应用；`None` 表示全局
    pub scope: Option<String>,
    /// 到期时间（Unix 秒）；`None` 表示永久
    pub expires_at: Option<i64>,
    pub note: Option<String>,
    /// 是否由 IP 组订阅生成。订阅覆盖全网，难免把内网段误收进来，
    /// 所以内网网段不适用订阅黑名单，只适用手动规则。
    pub from_feed: bool,
}

impl AclRule {
    pub fn allow(id: impl Into<String>, cidr: IpNet) -> Self {
        Self {
            id: id.into(),
            cidr,
            action: RuleAction::Allow,
            scope: None,
            expires_at: None,
            note: None,
            from_feed: false,
        }
    }

    pub fn deny(id: impl Into<String>, cidr: IpNet) -> Self {
        Self {
            id: id.into(),
            cidr,
            action: RuleAction::Deny,
            scope: None,
            expires_at: None,
            note: None,
            from_feed: false,
        }
    }

    /// 硬封规则：最先判定，白名单不能推翻。
    pub fn block(id: impl Into<String>, cidr: IpNet) -> Self {
        Self {
            id: id.into(),
            cidr,
            action: RuleAction::Block,
            scope: None,
            expires_at: None,
            note: None,
            from_feed: false,
        }
    }

    /// 标记为订阅生成的规则。
    pub fn from_feed(mut self) -> Self {
        self.from_feed = true;
        self
    }

    pub fn with_scope(mut self, app: impl Into<String>) -> Self {
        self.scope = Some(app.into());
        self
    }

    pub fn with_expiry(mut self, ts: i64) -> Self {
        self.expires_at = Some(ts);
        self
    }

    fn is_expired(&self, now: i64) -> bool {
        self.expires_at.is_some_and(|ts| ts <= now)
    }
}

/// 命中的规则引用（只保留日志需要的字段）。
#[derive(Debug, Clone)]
pub struct RuleRef {
    pub id: String,
    pub prefix_len: u8,
}

/// 判定结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// 放行且跳过检测（白名单 / 内网放行）
    Allow(Reason),
    /// 拒绝
    Deny(Reason),
    /// 走正常检测流程
    Normal,
}

impl Decision {
    pub fn is_allowed(&self) -> bool {
        matches!(self, Decision::Allow(_))
    }

    pub fn is_denied(&self) -> bool {
        matches!(self, Decision::Deny(_))
    }
}

/// 判定原因，写入日志与事件。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reason {
    /// 手动白名单
    ManualAllow { rule: String },
    /// 手动黑名单
    ManualDeny { rule: String },
    /// 硬封：最高优先级，白名单不能推翻
    HardBlock { rule: String },
    /// 内网网段
    PrivateNetwork,
    /// 白名单模式下没有任何规则命中
    NotAllowlisted,
}

impl Reason {
    pub fn describe(&self) -> String {
        match self {
            Reason::ManualAllow { rule } => format!("白名单规则 {rule}"),
            Reason::ManualDeny { rule } => format!("黑名单规则 {rule}"),
            Reason::HardBlock { rule } => format!("硬封规则 {rule}"),
            Reason::PrivateNetwork => "内网网段".to_string(),
            Reason::NotAllowlisted => "不在白名单内（acl.mode=whitelist）".to_string(),
        }
    }

    /// 是否属于「直接断开、不留检测余地」的处置。
    pub fn is_hard_block(&self) -> bool {
        matches!(self, Reason::HardBlock { .. })
    }
}

/// 单个作用域的规则集合。
#[derive(Debug, Clone, Default)]
struct ScopeRules {
    allow: PrefixMap<RuleRef>,
    /// 手动黑名单
    deny: PrefixMap<RuleRef>,
    /// 硬封：判定顺序在所有规则之前
    block: PrefixMap<RuleRef>,
    /// 订阅生成的黑名单，单独存放：内网网段需要能跳过它
    feed_deny: PrefixMap<RuleRef>,
}

impl ScopeRules {
    fn insert(&mut self, rule: &AclRule) {
        let reference = RuleRef {
            id: rule.id.clone(),
            prefix_len: rule.cidr.prefix_len(),
        };
        match rule.action {
            RuleAction::Allow => {
                self.allow.insert(rule.cidr, reference);
            }
            RuleAction::Block => {
                self.block.insert(rule.cidr, reference);
            }
            RuleAction::Deny if rule.from_feed => {
                self.feed_deny.insert(rule.cidr, reference);
            }
            RuleAction::Deny => {
                self.deny.insert(rule.cidr, reference);
            }
        }
    }

    /// 硬封命中。
    fn check_block(&self, ip: IpAddr) -> Option<Decision> {
        self.block
            .lookup(ip)
            .map(|r| Decision::Deny(Reason::HardBlock { rule: r.id.clone() }))
    }

    /// 白名单命中。
    fn check_allow(&self, ip: IpAddr) -> Option<Decision> {
        self.allow
            .lookup(ip)
            .map(|r| Decision::Allow(Reason::ManualAllow { rule: r.id.clone() }))
    }

    /// 手动黑名单命中。
    fn check_deny(&self, ip: IpAddr) -> Option<Decision> {
        self.deny
            .lookup(ip)
            .map(|r| Decision::Deny(Reason::ManualDeny { rule: r.id.clone() }))
    }

    /// 订阅黑名单命中。
    fn check_feed_deny(&self, ip: IpAddr) -> Option<Decision> {
        self.feed_deny
            .lookup(ip)
            .map(|r| Decision::Deny(Reason::ManualDeny { rule: r.id.clone() }))
    }

    fn len(&self) -> usize {
        self.allow.len() + self.deny.len() + self.block.len() + self.feed_deny.len()
    }
}

/// IP 访问控制。
#[derive(Debug, Clone)]
pub struct Acl {
    global: ScopeRules,
    by_app: HashMap<String, ScopeRules>,
    private: Vec<IpNet>,
    private_action: PrivateNetworkAction,
    ipv6_prefix_match: u8,
    mode: AclMode,
}

impl Acl {
    /// 从配置构建（只含静态规则）。
    pub fn from_config(config: &AclConfig, now: i64) -> Self {
        let rules = rules_from_config(config);
        Self::build(config, &rules, now)
    }

    /// 用当前时间从配置构建。
    pub fn from_config_now(config: &AclConfig) -> Self {
        Self::from_config(config, now_unix())
    }

    /// 从配置与规则构建。`now` 用于过滤已过期规则。
    pub fn build(config: &AclConfig, rules: &[AclRule], now: i64) -> Self {
        let mut global = ScopeRules::default();
        let mut by_app: HashMap<String, ScopeRules> = HashMap::new();

        for rule in rules {
            if rule.is_expired(now) {
                continue;
            }
            match &rule.scope {
                None => global.insert(rule),
                Some(app) => by_app.entry(app.clone()).or_default().insert(rule),
            }
        }

        Self {
            global,
            by_app,
            private: config.private_network.cidrs.clone(),
            private_action: config.private_network.action,
            ipv6_prefix_match: config.ipv6_prefix_match,
            mode: config.mode,
        }
    }

    /// 判定某个 IP 在某个应用下的处置。
    ///
    /// 顺序见模块文档：硬封 → 白名单 → 黑名单 → 内网 → 订阅 → 默认策略。
    pub fn check(&self, ip: IpAddr, app_id: Option<&str>) -> Decision {
        let ip = normalize(ip);
        let private = self.is_private(ip);

        // 0. 硬封：应用级 + 全局，白名单不能推翻
        if let Some(app) = app_id {
            if let Some(rules) = self.by_app.get(app) {
                if let Some(d) = rules.check_block(ip) {
                    return d;
                }
            }
        }
        if let Some(d) = self.global.check_block(ip) {
            return d;
        }

        // 1/2. 应用专属规则优先（更具体）
        if let Some(app) = app_id {
            if let Some(rules) = self.by_app.get(app) {
                if let Some(d) = rules.check_allow(ip) {
                    return d;
                }
                if let Some(d) = rules.check_deny(ip) {
                    return d;
                }
                // 内网网段不吃订阅黑名单（手动黑名单已在上面生效）
                if !private {
                    if let Some(d) = rules.check_feed_deny(ip) {
                        return d;
                    }
                }
            }
        }

        // 3/4. 全局白名单 → 全局手动黑名单
        if let Some(d) = self.global.check_allow(ip) {
            return d;
        }
        if let Some(d) = self.global.check_deny(ip) {
            return d;
        }

        // 5. 内网网段策略：公共订阅覆盖全网，不能让它决定内网流量的命运
        if private {
            match self.private_action {
                PrivateNetworkAction::Allow => return Decision::Allow(Reason::PrivateNetwork),
                PrivateNetworkAction::Deny => return Decision::Deny(Reason::PrivateNetwork),
                // 内网「不特殊处理」时要继续落到默认策略：
                // 黑名单模式下是放行，白名单模式下是拒绝
                PrivateNetworkAction::Normal => {}
            }
        }

        // 6. 订阅黑名单
        if let Some(d) = self.global.check_feed_deny(ip) {
            return d;
        }

        // 7. 默认策略：白名单模式下不命中即拒绝
        match self.mode {
            AclMode::Whitelist => Decision::Deny(Reason::NotAllowlisted),
            AclMode::Blacklist => Decision::Normal,
        }
    }

    /// 路由前的硬封判定。
    ///
    /// 此时还没解析 Host，拿不到应用 id，所以只看全局硬封规则；
    /// 应用级硬封由 `check` 在路由之后补判。命中的请求连域名解析、
    /// 路由匹配、日志字段拼装都不做，直接断开。
    pub fn precheck(&self, ip: IpAddr) -> Option<Reason> {
        match self.global.check_block(normalize(ip)) {
            Some(Decision::Deny(reason)) => Some(reason),
            _ => None,
        }
    }

    /// 当前默认策略。
    pub fn mode(&self) -> AclMode {
        self.mode
    }

    fn is_private(&self, ip: IpAddr) -> bool {
        self.private.iter().any(|net| net.contains(&ip))
    }

    /// 自动封禁时使用的键。
    ///
    /// IPv6 按 `ipv6_prefix_match`（默认 /64）聚合——隐私扩展会让同一台设备
    /// 不断更换后缀，按 /128 封禁等于没封。
    pub fn ban_key(&self, ip: IpAddr) -> IpAddr {
        match normalize(ip) {
            IpAddr::V6(v6) => {
                let len = self.ipv6_prefix_match.min(128);
                if len == 0 {
                    IpAddr::V6(v6)
                } else {
                    let raw = u128::from(v6);
                    let masked = raw & (!0u128 << (128 - len));
                    IpAddr::V6(masked.into())
                }
            }
            v4 => v4,
        }
    }

    /// 规则总数（含应用专属）。
    pub fn rule_count(&self) -> usize {
        self.global.len() + self.by_app.values().map(ScopeRules::len).sum::<usize>()
    }

    pub fn app_count(&self) -> usize {
        self.by_app.len()
    }
}

/// 把配置里的静态规则转成运行时规则。
pub fn rules_from_config(config: &AclConfig) -> Vec<AclRule> {
    config
        .rules
        .iter()
        .enumerate()
        .map(|(i, r)| AclRule {
            id: r.id.clone().unwrap_or_else(|| format!("static-{i}")),
            cidr: r.cidr,
            action: match r.action {
                homewaf_config::AclRuleAction::Allow => RuleAction::Allow,
                homewaf_config::AclRuleAction::Block => RuleAction::Block,
                homewaf_config::AclRuleAction::Deny => RuleAction::Deny,
            },
            scope: r.scope.clone(),
            expires_at: r.expires_at,
            note: r.note.clone(),
            from_feed: false,
        })
        .collect()
}

/// 读取 `acl.rule_files` 里的外部名单。
///
/// 之所以把名单放在独立文件里：封禁表动辄上千行，塞进 YAML 既难 review
/// 也没法让脚本直接覆盖。文件格式复用订阅解析（一行一个 CIDR，`#` / `;` 注释，
/// 裸 IP 自动补 `/32`），所以导出/搬运订阅源的流程可以直接套用。
///
/// `base` 是相对路径的基准目录：配置文件模式传配置文件所在目录，
/// 数据库模式传进程工作目录。
///
/// 文件读不到直接返回错误——名单是安全边界，静默当成空名单等于悄悄放行。
pub fn load_rule_files(
    files: &[homewaf_config::AclRuleFileConfig],
    base: &Path,
) -> Result<Vec<AclRule>, String> {
    let mut out = Vec::new();

    for (file_index, file) in files.iter().enumerate() {
        if !file.enabled {
            continue;
        }
        let raw = Path::new(file.path.trim());
        let path = if raw.is_absolute() {
            raw.to_path_buf()
        } else {
            base.join(raw)
        };
        let text = std::fs::read_to_string(&path)
            .map_err(|e| format!("名单文件 {} 读取失败：{e}", path.display()))?;
        let parsed = feed::parse(&text, file.format)
            .map_err(|e| format!("名单文件 {} 解析失败：{e}", path.display()))?;

        let mut kept = 0usize;
        let mut skipped_prefix = 0usize;
        for (i, net) in parsed.entries.iter().enumerate() {
            // /0 在名单文件里几乎总是格式错误（或订阅源投毒），
            // 白名单 /0 等于关防护，硬封 /0 等于关站，一律丢弃。
            if net.prefix_len() == 0 {
                skipped_prefix += 1;
                continue;
            }
            out.push(AclRule {
                id: format!("file:{file_index}:{i}"),
                cidr: *net,
                action: match file.action {
                    homewaf_config::AclRuleAction::Allow => RuleAction::Allow,
                    homewaf_config::AclRuleAction::Block => RuleAction::Block,
                    homewaf_config::AclRuleAction::Deny => RuleAction::Deny,
                },
                scope: file.scope.clone(),
                expires_at: None,
                note: file.note.clone(),
                from_feed: false,
            });
            kept += 1;
        }

        if parsed.skipped > 0 || skipped_prefix > 0 {
            tracing::warn!(
                file = %path.display(),
                skipped = parsed.skipped,
                skipped_prefix,
                "名单文件存在无法解析或被丢弃的条目"
            );
        }
        tracing::info!(file = %path.display(), rules = kept, "外部名单已加载");
    }

    Ok(out)
}

/// 订阅状态的读写接口。
///
/// 由调用方实现（proxy 用 SQLite），`acl` 本身不依赖存储层——
/// 保持它可以纯逻辑测试，不必拖着数据库。
pub trait FeedState {
    /// 上次成功导入的条目。没有记录时返回空，表示首次导入。
    fn previous(&self, group: &str) -> Vec<ipnet::IpNet>;
    /// 记录本次成功导入的条目。
    fn remember(&self, group: &str, entries: &[ipnet::IpNet]);
    /// 上次成功导入的时间（Unix 秒）。实现方不保存时间时返回 `None`，
    /// 表示每次重载都重新拉取。
    fn updated_at(&self, _group: &str) -> Option<i64> {
        None
    }
}

/// 不做状态保存的实现，用于纯内存模式。
pub struct NoFeedState;

impl FeedState for NoFeedState {
    fn previous(&self, _group: &str) -> Vec<ipnet::IpNet> {
        Vec::new()
    }
    fn remember(&self, _group: &str, _entries: &[ipnet::IpNet]) {}
}

/// 拉取并转换一个 IP 组订阅。
///
/// `previous` 是上次成功导入的条目，用于变更幅度校验。首次导入传空。
pub fn load_group(
    group: &homewaf_config::IpGroup,
    previous: &[ipnet::IpNet],
    skip_delta_check: bool,
) -> Result<(Vec<AclRule>, Vec<ipnet::IpNet>), String> {
    let max_bytes = group.guards.max_response_bytes.as_bytes() as usize;
    let (text, format) = match group.source.kind {
        homewaf_config::IpGroupSourceKind::Http => (
            http::fetch(
                &group.source.url,
                group.source.timeout.0,
                max_bytes,
                &group.source.headers,
            ),
            group.source.format,
        ),
        // ESA 返回的是 JSON，这里先转成一行一个 CIDR 的文本，
        // 后续解析与护栏完全复用普通订阅的路径。
        homewaf_config::IpGroupSourceKind::AliyunEsa => (
            aliyun::fetch_origin_ips(&group.source.aliyun, group.source.timeout.0, max_bytes),
            homewaf_config::FeedFormat::Cidr,
        ),
    };
    let text = text.map_err(|e| format!("拉取失败：{e}"))?;

    let parsed = feed::parse(&text, format).map_err(|e| format!("解析失败：{e}"))?;

    // 强制更新：仅跳过「变更幅度」这道软护栏（防止上游列表大幅正常变动被误拦），
    // 但保留 /0、最小前缀、条目数上限等硬安全边界——这些防的是投毒，不能被绕过。
    let guards = if skip_delta_check {
        homewaf_config::IpGroupGuards {
            max_delta_ratio: f32::INFINITY,
            ..group.guards.clone()
        }
    } else {
        group.guards.clone()
    };

    let entries = match feed::apply_guards(parsed.entries, previous, &guards) {
        feed::GuardOutcome::Accepted(v) => v,
        feed::GuardOutcome::PartiallyAccepted { entries, dropped } => {
            tracing::warn!(group = %group.name, dropped, "部分条目前缀过短，已丢弃");
            entries
        }
        feed::GuardOutcome::Rejected(reason) => {
            return Err(format!("护栏拒绝：{reason}"));
        }
    };

    let rules = feed::rules_from_group(group, &entries);
    Ok((rules, entries))
}

/// 加载全部启用的订阅，返回规则与失败列表。
///
/// 单个订阅失败不影响其余订阅，也不会让调用方整体失败。
/// 成功导入的条目会写回 `state`，供下次变更幅度校验使用。
///
/// 两个避免拖慢重载的处理：
/// - 未到 `interval` 且已有上次结果时，直接用上次条目生成规则，不联网；
/// - 拉取失败且 `on_failure = keep-last` 时，沿用上次条目而不是丢掉整组。
pub fn load_enabled_groups(
    groups: &[homewaf_config::IpGroup],
    state: &dyn FeedState,
    force_name: Option<&str>,
) -> (Vec<AclRule>, Vec<(String, String)>) {
    let mut rules = Vec::new();
    let mut failures = Vec::new();
    let now = now_unix();

    for group in groups.iter().filter(|g| g.enabled) {
        let previous = state.previous(&group.name);
        // 强制更新：只对指定组生效——无视检查间隔立即联网，并跳过变更幅度软护栏
        let force = force_name == Some(group.name.as_str());

        let due = force
            || match state.updated_at(&group.name) {
                Some(at) => now.saturating_sub(at) >= group.source.interval.as_secs() as i64,
                None => true,
            };
        if !due && !previous.is_empty() {
            rules.extend(feed::rules_from_group(group, &previous));
            continue;
        }

        match load_group(group, &previous, force) {
            Ok((r, entries)) => {
                tracing::info!(
                    group = %group.name,
                    rules = r.len(),
                    previous = previous.len(),
                    "订阅加载成功"
                );
                // 只有校验通过才写回，被拒绝的批次不能污染基线
                state.remember(&group.name, &entries);
                rules.extend(r);
            }
            Err(e) => {
                tracing::warn!(group = %group.name, error = %e, "订阅加载失败");
                failures.push((group.name.clone(), e));
                if group.on_failure == homewaf_config::OnFailure::KeepLast && !previous.is_empty() {
                    let r = feed::rules_from_group(group, &previous);
                    tracing::warn!(
                        group = %group.name,
                        rules = r.len(),
                        "沿用上次成功内容（keep-last）"
                    );
                    rules.extend(r);
                }
            }
        }
    }

    (rules, failures)
}

/// 把 IPv4-mapped IPv6 归一化为 IPv4。
fn normalize(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => ip,
        },
        IpAddr::V4(_) => ip,
    }
}

/// 当前 Unix 秒。
pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    fn config() -> AclConfig {
        AclConfig::default()
    }

    #[test]
    fn empty_acl_returns_normal() {
        let acl = Acl::build(&config(), &[], 0);
        assert_eq!(acl.check(ip("203.0.113.9"), None), Decision::Normal);
        assert_eq!(acl.rule_count(), 0);
    }

    #[test]
    fn manual_deny_blocks() {
        let rules = vec![AclRule::deny("ban-1", net("203.0.113.0/24"))];
        let acl = Acl::build(&config(), &rules, 0);
        let d = acl.check(ip("203.0.113.9"), None);
        assert!(d.is_denied());
        assert_eq!(
            d,
            Decision::Deny(Reason::ManualDeny {
                rule: "ban-1".to_string()
            })
        );
    }

    #[test]
    fn whitelist_beats_blacklist() {
        let rules = vec![
            AclRule::deny("ban-wide", net("203.0.113.0/24")),
            AclRule::allow("allow-host", net("203.0.113.9/32")),
        ];
        let acl = Acl::build(&config(), &rules, 0);
        // 同一 IP 同时在黑名单段和白名单精确条目中，白名单优先
        assert!(acl.check(ip("203.0.113.9"), None).is_allowed());
        assert!(acl.check(ip("203.0.113.10"), None).is_denied());
    }

    #[test]
    fn private_network_default_allow() {
        let acl = Acl::build(&config(), &[], 0);
        let d = acl.check(ip("192.168.1.50"), None);
        assert_eq!(d, Decision::Allow(Reason::PrivateNetwork));
    }

    #[test]
    fn private_network_can_be_normal() {
        let mut cfg = config();
        cfg.private_network.action = PrivateNetworkAction::Normal;
        let acl = Acl::build(&cfg, &[], 0);
        assert_eq!(acl.check(ip("192.168.1.50"), None), Decision::Normal);
    }

    #[test]
    fn manual_rule_beats_private_network() {
        let rules = vec![AclRule::deny("ban-internal", net("192.168.1.66/32"))];
        let acl = Acl::build(&config(), &rules, 0);
        // 内网默认放行，但显式黑名单优先
        assert!(acl.check(ip("192.168.1.66"), None).is_denied());
        assert!(acl.check(ip("192.168.1.67"), None).is_allowed());
    }

    #[test]
    fn feed_deny_does_not_block_private_network() {
        // 公共订阅常把 10.0.0.0/8 整段收进来，不能让它拦住内网
        let rules = vec![AclRule::deny("feed:pub-firehol:0:global", net("10.0.0.0/8")).from_feed()];
        let acl = Acl::build(&config(), &rules, 0);
        assert_eq!(
            acl.check(ip("10.0.0.31"), None),
            Decision::Allow(Reason::PrivateNetwork)
        );

        // 公网地址不受影响
        let rules =
            vec![AclRule::deny("feed:pub-firehol:1:global", net("203.0.113.0/24")).from_feed()];
        let acl = Acl::build(&config(), &rules, 0);
        assert!(acl.check(ip("203.0.113.9"), None).is_denied());
    }

    #[test]
    fn feed_deny_app_scope_skips_private_network() {
        let rules = vec![AclRule::deny("feed:pub:0:nas", net("10.0.0.0/8"))
            .from_feed()
            .with_scope("nas")];
        let acl = Acl::build(&config(), &rules, 0);
        assert_eq!(
            acl.check(ip("10.0.0.31"), Some("nas")),
            Decision::Allow(Reason::PrivateNetwork)
        );
    }

    #[test]
    fn manual_deny_wins_over_feed_deny_on_private_network() {
        let rules = vec![
            AclRule::deny("feed:pub-firehol:0:global", net("10.0.0.0/8")).from_feed(),
            AclRule::deny("ban-internal", net("10.0.0.31/32")),
        ];
        let acl = Acl::build(&config(), &rules, 0);
        // 订阅黑名单跳过，但管理员手写的条目仍然生效
        assert_eq!(
            acl.check(ip("10.0.0.31"), None),
            Decision::Deny(Reason::ManualDeny {
                rule: "ban-internal".to_string()
            })
        );
        assert_eq!(
            acl.check(ip("10.0.0.32"), None),
            Decision::Allow(Reason::PrivateNetwork)
        );
        assert_eq!(acl.rule_count(), 2);
    }

    #[test]
    fn app_scoped_rule_beats_global() {
        let rules = vec![
            AclRule::deny("global-deny", net("203.0.113.0/24")),
            AclRule::allow("app-allow", net("203.0.113.9/32")).with_scope("nas"),
        ];
        let acl = Acl::build(&config(), &rules, 0);

        // 在 nas 应用下：应用白名单优先
        assert!(acl.check(ip("203.0.113.9"), Some("nas")).is_allowed());
        // 其他应用：全局黑名单生效
        assert!(acl.check(ip("203.0.113.9"), Some("photos")).is_denied());
        // 不指定应用：只有全局规则
        assert!(acl.check(ip("203.0.113.9"), None).is_denied());
        assert_eq!(acl.app_count(), 1);
    }

    #[test]
    fn expired_rule_is_ignored() {
        let rules = vec![AclRule::deny("temp", net("203.0.113.9/32")).with_expiry(1_000)];
        // now 在到期时间之后
        let acl = Acl::build(&config(), &rules, 2_000);
        assert_eq!(acl.rule_count(), 0);
        assert_eq!(acl.check(ip("203.0.113.9"), None), Decision::Normal);

        // now 在到期之前仍然生效
        let acl2 = Acl::build(&config(), &rules, 500);
        assert!(acl2.check(ip("203.0.113.9"), None).is_denied());
    }

    #[test]
    fn ipv6_ban_key_aggregates_to_64() {
        let acl = Acl::build(&config(), &[], 0);
        let key = acl.ban_key(ip("2001:db8:1:2:aaaa:bbbb:cccc:dddd"));
        assert_eq!(key, ip("2001:db8:1:2::"));
    }

    #[test]
    fn ipv6_ban_key_respects_config() {
        let mut cfg = config();
        cfg.ipv6_prefix_match = 48;
        let acl = Acl::build(&cfg, &[], 0);
        let key = acl.ban_key(ip("2001:db8:1:2::1"));
        assert_eq!(key, ip("2001:db8:1::"));
    }

    #[test]
    fn ipv4_ban_key_unchanged() {
        let acl = Acl::build(&config(), &[], 0);
        assert_eq!(acl.ban_key(ip("203.0.113.9")), ip("203.0.113.9"));
    }

    #[test]
    fn ipv4_mapped_ipv6_normalized() {
        let rules = vec![AclRule::deny("ban", net("203.0.113.9/32"))];
        let acl = Acl::build(&config(), &rules, 0);
        // ::ffff:203.0.113.9 应被识别为 IPv4 并命中规则
        assert!(acl.check(ip("::ffff:203.0.113.9"), None).is_denied());
    }

    struct MemFeedState {
        entries: std::collections::HashMap<String, Vec<IpNet>>,
        at: std::collections::HashMap<String, i64>,
    }

    impl FeedState for MemFeedState {
        fn previous(&self, group: &str) -> Vec<IpNet> {
            self.entries.get(group).cloned().unwrap_or_default()
        }
        fn remember(&self, _group: &str, _entries: &[IpNet]) {}
        fn updated_at(&self, group: &str) -> Option<i64> {
            self.at.get(group).copied()
        }
    }

    fn feed_group(url: &str, action: homewaf_config::IpGroupAction) -> homewaf_config::IpGroup {
        use homewaf_config::*;
        IpGroup {
            name: "g".to_string(),
            label: "测试 IP 组".to_string(),
            enabled: true,
            source: IpGroupSource {
                url: url.to_string(),
                kind: Default::default(),
                aliyun: Default::default(),
                format: FeedFormat::Cidr,
                interval: Duration::from_secs(3600),
                timeout: Duration::from_secs(2),
                headers: Default::default(),
            },
            action,
            scope: Vec::new(),
            expires: Duration::from_secs(86_400),
            guards: IpGroupGuards::default(),
            on_failure: OnFailure::KeepLast,
        }
    }

    #[test]
    fn not_due_reuses_cached_entries_without_network() {
        let mut state = MemFeedState {
            entries: Default::default(),
            at: Default::default(),
        };
        state
            .entries
            .insert("g".to_string(), vec![net("1.2.3.0/24")]);
        state.at.insert("g".to_string(), now_unix());
        // 不可达地址：只要不联网就不会变慢
        let groups = vec![feed_group(
            "https://127.0.0.1:9/none",
            homewaf_config::IpGroupAction::Block,
        )];
        let started = std::time::Instant::now();
        let (rules, failures) = load_enabled_groups(&groups, &state, None);
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
        assert!(failures.is_empty());
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].cidr, net("1.2.3.0/24"));
        assert_eq!(rules[0].action, RuleAction::Deny);
    }

    #[test]
    fn hard_block_beats_whitelist() {
        let rules = vec![
            AclRule::allow("allow-office", net("203.0.113.9/32")),
            AclRule::block("kill-switch", net("203.0.113.0/24")),
        ];
        let acl = Acl::build(&config(), &rules, 0);
        // 硬封排在最前：这条机器已经被判定为失陷/攻击源，白名单救不回来
        assert_eq!(
            acl.check(ip("203.0.113.9"), None),
            Decision::Deny(Reason::HardBlock {
                rule: "kill-switch".to_string()
            })
        );
        assert_eq!(
            acl.precheck(ip("203.0.113.9")),
            Some(Reason::HardBlock {
                rule: "kill-switch".to_string()
            })
        );
    }

    #[test]
    fn precheck_ignores_allow_and_deny() {
        let rules = vec![
            AclRule::allow("allow", net("203.0.113.9/32")),
            AclRule::deny("ban", net("203.0.113.10/32")),
        ];
        let acl = Acl::build(&config(), &rules, 0);
        // 路由前只关心硬封，白名单/黑名单都要拿到 Host 之后才能判
        assert_eq!(acl.precheck(ip("203.0.113.9")), None);
        assert_eq!(acl.precheck(ip("203.0.113.10")), None);
    }

    #[test]
    fn app_scoped_block_only_hits_that_app() {
        let rules = vec![
            AclRule::allow("global-allow", net("203.0.113.9/32")),
            AclRule::block("nas-kill", net("203.0.113.9/32")).with_scope("nas"),
        ];
        let acl = Acl::build(&config(), &rules, 0);
        assert!(acl.check(ip("203.0.113.9"), Some("nas")).is_denied());
        assert!(acl.check(ip("203.0.113.9"), Some("photos")).is_allowed());
        // 应用级硬封不在路由前判定：那时还不知道是哪个应用
        assert_eq!(acl.precheck(ip("203.0.113.9")), None);
    }

    #[test]
    fn whitelist_mode_denies_unlisted() {
        let mut cfg = config();
        cfg.mode = AclMode::Whitelist;
        let rules = vec![AclRule::allow("allow-home", net("203.0.113.9/32"))];
        let acl = Acl::build(&cfg, &rules, 0);

        assert!(acl.check(ip("203.0.113.9"), None).is_allowed());
        assert_eq!(
            acl.check(ip("198.51.100.7"), None),
            Decision::Deny(Reason::NotAllowlisted)
        );
    }

    #[test]
    fn whitelist_mode_still_allows_private_network() {
        let mut cfg = config();
        cfg.mode = AclMode::Whitelist;
        let acl = Acl::build(&cfg, &[], 0);
        // 内网优先于默认拒绝：家庭/办公内网不该被白名单模式挡在门外
        assert_eq!(
            acl.check(ip("192.168.1.50"), None),
            Decision::Allow(Reason::PrivateNetwork)
        );
        // 内网关闭自动放行后，同样落到默认拒绝
        cfg.private_network.action = PrivateNetworkAction::Normal;
        let acl = Acl::build(&cfg, &[], 0);
        assert_eq!(
            acl.check(ip("192.168.1.50"), None),
            Decision::Deny(Reason::NotAllowlisted)
        );
    }

    #[test]
    fn whitelist_mode_still_honours_manual_deny() {
        let mut cfg = config();
        cfg.mode = AclMode::Whitelist;
        let rules = vec![
            AclRule::allow("allow-office", net("203.0.113.9/32")),
            AclRule::deny("ban-one", net("203.0.113.10/32")),
        ];
        let acl = Acl::build(&cfg, &rules, 0);
        assert!(acl.check(ip("203.0.113.9"), None).is_allowed());
        assert_eq!(
            acl.check(ip("203.0.113.10"), None),
            Decision::Deny(Reason::ManualDeny {
                rule: "ban-one".to_string()
            })
        );
        // 剩下的既不在白名单也不在黑名单 → 默认拒绝
        assert_eq!(
            acl.check(ip("203.0.113.11"), None),
            Decision::Deny(Reason::NotAllowlisted)
        );
    }

    #[test]
    fn rule_file_is_loaded_with_comments_and_bare_ips() {
        let dir = std::env::temp_dir().join(format!("homewaf-acl-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("block.txt");
        std::fs::write(
            &path,
            "# 攻击源\n203.0.113.0/24\n198.51.100.7 ; 裸 IP 自动补 /32\n0.0.0.0/0\n",
        )
        .unwrap();

        let files = vec![homewaf_config::AclRuleFileConfig {
            path: "block.txt".to_string(),
            action: homewaf_config::AclRuleAction::Block,
            scope: None,
            format: homewaf_config::FeedFormat::Auto,
            enabled: true,
            note: Some("测试名单".to_string()),
        }];
        let rules = load_rule_files(&files, &dir).unwrap();
        // /0 被丢弃，其余两条保留
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[0].cidr, net("203.0.113.0/24"));
        assert_eq!(rules[1].cidr, net("198.51.100.7/32"));
        assert!(rules.iter().all(|r| r.action == RuleAction::Block));

        let acl = Acl::build(&config(), &rules, 0);
        assert!(acl.check(ip("203.0.113.5"), None).is_denied());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_rule_file_is_an_error() {
        let files = vec![homewaf_config::AclRuleFileConfig {
            path: "definitely-missing-list.txt".to_string(),
            action: homewaf_config::AclRuleAction::Deny,
            scope: None,
            format: homewaf_config::FeedFormat::Auto,
            enabled: true,
            note: None,
        }];
        assert!(load_rule_files(&files, Path::new(".")).is_err());
    }

    #[test]
    fn keep_last_falls_back_when_fetch_fails() {
        let mut state = MemFeedState {
            entries: Default::default(),
            at: Default::default(),
        };
        state
            .entries
            .insert("g".to_string(), vec![net("4.5.6.0/24")]);
        // 记录很久以前，强制进入拉取分支；本机端口未监听会立刻失败
        state.at.insert("g".to_string(), 1);
        let groups = vec![feed_group(
            "http://127.0.0.1:1/none",
            homewaf_config::IpGroupAction::Allow,
        )];
        let (rules, failures) = load_enabled_groups(&groups, &state, None);
        assert_eq!(failures.len(), 1);
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].cidr, net("4.5.6.0/24"));
        assert_eq!(rules[0].action, RuleAction::Allow);
    }
}
