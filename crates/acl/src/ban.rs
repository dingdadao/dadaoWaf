//! 自动封禁。
//!
//! 检测命中累加分数，超过阈值就封禁来源 IP，封禁时长随重犯次数递增。
//!
//! 三个设计要点：
//! - **分数会衰减**：窗口内没再得分就清零，避免"一个月前踩过两次线"被永久盯上
//! - **封禁时长递增但有上限**：重犯加重，但封顶在配置的最后一项
//! - **IPv6 按前缀聚合**：隐私扩展会让同一设备不断换后缀，按 /128 封等于没封

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::RwLock;

use homewaf_config::AutoBanConfig;

/// 分数衰减窗口：超过这个时间没再得分，累计分数清零。
const SCORE_WINDOW_SECS: u64 = 600;

/// 封禁过期后保留记录的时长，用于重犯时递增时长。
const RETENTION_SECS: u64 = 7 * 86_400;

/// 永久封禁的截止时间。
///
/// 取 `i64::MAX` 而不是 `u64::MAX`：落库要转 `i64`，`u64::MAX as i64` 会变成 -1，
/// 存进去就成了「1970 年就过期了」。用 i64 上界，任何 `until > now` 判断都成立。
pub const PERMANENT_UNTIL: u64 = i64::MAX as u64;

/// 判断某个截止时间是否代表永久封禁。
pub fn is_permanent(until: u64) -> bool {
    until >= PERMANENT_UNTIL
}

/// 封禁状态。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BanStatus {
    /// 剩余秒数
    pub remaining_secs: u64,
    /// 第几次被封
    pub offenses: u32,
    /// 永久封禁
    pub permanent: bool,
}

/// 内存中一条封禁记录的快照，供控制台展示。
///
/// 存在的理由：封禁是「先落内存、异步落库」，且落库可能要等批量事务。
/// 控制台只读数据库时，刚封的 IP 会有一小段空窗期看不到，攻击正在进行
/// 却像什么都没发生。这里把内存态一起暴露出去。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BanEntry {
    /// 已经按 IPv6 前缀归一化后的封禁键
    pub ip: IpAddr,
    /// 封禁截止时间（Unix 秒）
    pub until: u64,
    /// 第几次被封
    pub offenses: u32,
    /// 累计分数（封禁后清零，所以通常为 0）
    pub score: u32,
    /// 手动封禁
    pub manual: bool,
    /// 永久封禁
    pub permanent: bool,
    /// 首次被封的时间（重犯不清零），用于展示「这个 IP 缠了多久」
    pub created_at: u64,
    /// 本次封禁开始时间，`until - banned_at` 就是本次封禁时长
    pub banned_at: u64,
}

/// 一次得分的结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BanOutcome {
    /// 本次是否触发了封禁
    pub banned: bool,
    /// 封禁截止时间（Unix 秒）
    pub until: u64,
    /// 本次封禁时长（秒），未封禁时为 0
    pub duration_secs: u64,
    /// 累计分数（封禁后清零）
    pub score: u32,
    /// 第几次被封
    pub offenses: u32,
}

#[derive(Debug, Default)]
struct Entry {
    score: u32,
    last_score_at: u64,
    until: u64,
    offenses: u32,
    /// 手动封禁：即使自动封禁关闭也必须生效
    manual: bool,
    /// 首次被封时间（重犯不清零）
    created_at: u64,
    /// 最近一次封禁的起始时间
    banned_at: u64,
}

/// 可热更新的封禁参数。
///
/// 与条目分开存：改配置不应该清空已有的封禁记录，
/// 否则用户调一下阈值就把所有攻击者放了出来。
#[derive(Debug, Clone)]
struct Settings {
    enabled: bool,
    trigger_score: u32,
    /// 各档封禁时长（秒）
    durations: Vec<u64>,
    ipv6_prefix: u8,
}

impl Settings {
    fn from_config(config: &AutoBanConfig, ipv6_prefix: u8) -> Self {
        let mut durations: Vec<u64> = config.durations.iter().map(|d| d.0.as_secs()).collect();
        if durations.is_empty() {
            durations.push(300);
        }
        Self {
            enabled: config.enabled,
            trigger_score: config.trigger_score.max(1),
            durations,
            ipv6_prefix,
        }
    }
}

/// 自动封禁表。
pub struct BanTable {
    inner: RwLock<HashMap<IpAddr, Entry>>,
    settings: RwLock<Settings>,
}

impl BanTable {
    pub fn new(config: &AutoBanConfig, ipv6_prefix: u8) -> Self {
        Self {
            inner: RwLock::new(HashMap::new()),
            settings: RwLock::new(Settings::from_config(config, ipv6_prefix)),
        }
    }

    /// 热重载时更新参数，保留已有封禁记录。
    pub fn update_settings(&self, config: &AutoBanConfig, ipv6_prefix: u8) {
        if let Ok(mut s) = self.settings.write() {
            *s = Settings::from_config(config, ipv6_prefix);
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.settings.read().map(|s| s.enabled).unwrap_or(false)
    }

    fn settings_snapshot(&self) -> Option<Settings> {
        self.settings.read().ok().map(|s| s.clone())
    }

    /// 查询某 IP 是否处于封禁中。
    pub fn check(&self, ip: IpAddr, now: u64) -> Option<BanStatus> {
        let settings = self.settings_snapshot()?;
        let key = ban_key(ip, settings.ipv6_prefix);
        let map = self.inner.read().ok()?;
        let entry = map.get(&key)?;

        // 手动封禁不受 auto_ban.enabled 影响，否则关掉自动封禁时手动操作会失效
        if !settings.enabled && !entry.manual {
            return None;
        }

        if entry.until > now {
            Some(BanStatus {
                remaining_secs: entry.until.saturating_sub(now),
                offenses: entry.offenses,
                permanent: is_permanent(entry.until),
            })
        } else {
            None
        }
    }

    /// 记录一次检测得分。返回 `Some` 表示本次触发了封禁。
    ///
    /// 即使未触发封禁也会返回 `None`，分数已在内部累加。
    pub fn record(&self, ip: IpAddr, score: u32, now: u64) -> Option<BanOutcome> {
        let settings = self.settings_snapshot()?;
        if !settings.enabled || score == 0 {
            return None;
        }

        let key = ban_key(ip, settings.ipv6_prefix);
        let mut map = self.inner.write().ok()?;
        let entry = map.entry(key).or_default();

        // 已经在永久封禁中就不再累加：否则一次自动判定会把永久封禁
        // 覆盖成有限时长，等于给永久封禁开了个后门。
        if is_permanent(entry.until) && entry.until > now {
            return None;
        }

        // 分数衰减：窗口内没再得分，重新计
        if now.saturating_sub(entry.last_score_at) > SCORE_WINDOW_SECS {
            entry.score = 0;
        }
        entry.last_score_at = now;
        entry.score = entry.score.saturating_add(score);

        if entry.score < settings.trigger_score {
            return None;
        }

        // 触发封禁
        entry.offenses = entry.offenses.saturating_add(1);
        let duration = duration_for(&settings.durations, entry.offenses);
        entry.until = now.saturating_add(duration);
        entry.score = 0;
        entry.banned_at = now;
        if entry.created_at == 0 {
            entry.created_at = now;
        }

        Some(BanOutcome {
            banned: true,
            until: entry.until,
            duration_secs: duration,
            score: settings.trigger_score,
            offenses: entry.offenses,
        })
    }

    /// 从持久化恢复一条封禁。
    ///
    /// 启动时调用。**已经过期的记录也会恢复 `offenses`**：重犯次数是「下次封多久」
    /// 的唯一依据，丢掉它等于让重启变成攻击者的洗白手段——刚被按 30 分钟封过的人，
    /// 重启后再来又只判 5 分钟。恢复后 `until` 停留在过去，`check()` 自然不会拦，
    /// 但下一次 `record()` 会接着往上跳档。
    ///
    /// `last_score_at` 一并刷成当前时间，否则 `cleanup()` 会立刻把它当成
    /// 「分数早已衰减」的陈旧条目删掉，重犯历史又丢了。
    pub fn restore(&self, ip: IpAddr, until: u64, offenses: u32, created_at: u64, now: u64) {
        // 超出保留期的老账没有参考价值，不必占内存
        if !is_permanent(until) && until.saturating_add(RETENTION_SECS) < now {
            return;
        }
        let Some(settings) = self.settings_snapshot() else {
            return;
        };
        let key = ban_key(ip, settings.ipv6_prefix);
        if let Ok(mut map) = self.inner.write() {
            let entry = map.entry(key).or_default();
            // 取较晚的截止时间与较多的重犯次数：DB 里的旧值不能把内存中
            // 刚发生的封禁缩短或降档
            entry.until = entry.until.max(until);
            entry.offenses = entry.offenses.max(offenses);
            entry.last_score_at = now;
            entry.created_at = if entry.created_at == 0 {
                created_at
            } else {
                entry.created_at.min(created_at)
            };
        }
    }

    /// 手动封禁。不受自动封禁开关影响，重犯时长由调用方决定。
    pub fn manual_ban(&self, ip: IpAddr, until: u64, offenses: u32, now: u64) {
        if until <= now {
            return;
        }
        let Some(settings) = self.settings_snapshot() else {
            return;
        };
        let key = ban_key(ip, settings.ipv6_prefix);
        if let Ok(mut map) = self.inner.write() {
            let entry = map.entry(key).or_default();
            entry.until = until;
            entry.offenses = offenses;
            entry.manual = true;
            entry.last_score_at = now;
            entry.banned_at = now;
            if entry.created_at == 0 {
                entry.created_at = now;
            }
        }
    }

    /// 手动解封。返回是否确实解除了一个封禁。
    pub fn unban(&self, ip: IpAddr) -> bool {
        let Some(settings) = self.settings_snapshot() else {
            return false;
        };
        let key = ban_key(ip, settings.ipv6_prefix);
        match self.inner.write() {
            Ok(mut map) => match map.get_mut(&key) {
                Some(entry) => {
                    let was_banned = entry.until > 0;
                    entry.until = 0;
                    was_banned
                }
                None => false,
            },
            Err(_) => false,
        }
    }

    /// 清理长期无活动的记录，避免内存无限增长。
    ///
    /// 只删除"封禁已过期且分数已衰减"的条目；封禁中的条目必须保留。
    pub fn cleanup(&self, now: u64) -> usize {
        let Ok(mut map) = self.inner.write() else {
            return 0;
        };
        let before = map.len();
        map.retain(|_, e| {
            let ban_expired = e.until == 0 || e.until.saturating_add(RETENTION_SECS) < now;
            let score_stale = now.saturating_sub(e.last_score_at) > RETENTION_SECS;
            !(ban_expired && score_stale)
        });
        before - map.len()
    }

    /// 把任意 IP 归一化成封禁键（IPv6 按配置前缀聚合）。
    ///
    /// 落库时也要用它：内存里存的是归一化键，库里若存原始地址，
    /// 同一个 IPv6 会以「完整地址」和「/64 前缀」两种形态各占一行，
    /// 控制台看着像两个人，解封时也删不干净。
    pub fn key_of(&self, ip: IpAddr) -> IpAddr {
        match self.settings_snapshot() {
            Some(s) => ban_key(ip, s.ipv6_prefix),
            None => ip,
        }
    }

    /// 当前封禁中的条目（含手动封禁），供控制台展示内存态。
    ///
    /// 与 `active_count` 的区别是带出明细。只返回 `until > now` 的：
    /// 已过期但仍保留着重犯计数的条目不该出现在封禁列表里。
    pub fn snapshot(&self, now: u64) -> Vec<BanEntry> {
        let Ok(map) = self.inner.read() else {
            return Vec::new();
        };
        map.iter()
            .filter(|(_, e)| e.until > now)
            .map(|(ip, e)| BanEntry {
                ip: *ip,
                until: e.until,
                offenses: e.offenses,
                score: e.score,
                manual: e.manual,
                permanent: is_permanent(e.until),
                created_at: e.created_at,
                banned_at: e.banned_at,
            })
            .collect()
    }

    /// 某 IP 的历史累计封禁次数（含已过期的记录）。
    ///
    /// 与 `snapshot()` 的区别：快照只给封禁中的条目，而手动封禁
    /// 需要接着过期记录往下数，否则把「已封过 3 次」重置成 1 次，
    /// 下次自动封禁又从第一档时长开始。
    pub fn offenses_of(&self, ip: IpAddr) -> u32 {
        let Some(settings) = self.settings_snapshot() else {
            return 0;
        };
        let key = ban_key(ip, settings.ipv6_prefix);
        match self.inner.read() {
            Ok(map) => map.get(&key).map(|e| e.offenses).unwrap_or(0),
            Err(_) => 0,
        }
    }

    /// 当前封禁中的 IP 数量。
    pub fn active_count(&self, now: u64) -> usize {
        match self.inner.read() {
            Ok(map) => map.values().filter(|e| e.until > now).count(),
            Err(_) => 0,
        }
    }

    /// 当前累计分数的 IP 数量（含未封禁的）。
    pub fn tracked_count(&self) -> usize {
        self.inner.read().map(|m| m.len()).unwrap_or(0)
    }
}

/// 按重犯次数选择封禁时长。超出列表长度时取最后一项。
fn duration_for(durations: &[u64], offenses: u32) -> u64 {
    if durations.is_empty() {
        return 300;
    }
    let idx = (offenses.saturating_sub(1) as usize).min(durations.len() - 1);
    durations[idx]
}

/// 把 IP 归一化为封禁键。IPv6 按配置前缀聚合。
fn ban_key(ip: IpAddr, ipv6_prefix: u8) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => {
            let len = ipv6_prefix.min(128);
            if len == 0 {
                return IpAddr::V6(v6);
            }
            let raw = u128::from(v6);
            let masked = raw & (!0u128 << (128 - len));
            IpAddr::V6(masked.into())
        }
        v4 => v4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use homewaf_config::Duration as CfgDuration;

    fn config() -> AutoBanConfig {
        AutoBanConfig {
            enabled: true,
            trigger_score: 50,
            durations: vec![
                CfgDuration::from_secs(300),
                CfgDuration::from_secs(1_800),
                CfgDuration::from_secs(7_200),
            ],
        }
    }

    fn table() -> BanTable {
        BanTable::new(&config(), 64)
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    const NOW: u64 = 1_000_000;

    #[test]
    fn below_threshold_does_not_ban() {
        let t = table();
        assert!(t.record(ip("203.0.113.9"), 25, NOW).is_none());
        assert!(t.check(ip("203.0.113.9"), NOW).is_none());
        assert_eq!(t.tracked_count(), 1);
    }

    #[test]
    fn reaching_threshold_bans() {
        let t = table();
        assert!(t.record(ip("203.0.113.9"), 25, NOW).is_none());
        let out = t.record(ip("203.0.113.9"), 25, NOW).expect("应触发封禁");

        assert!(out.banned);
        assert_eq!(out.duration_secs, 300, "首次封禁应为第一档时长");
        assert_eq!(out.offenses, 1);

        let status = t.check(ip("203.0.113.9"), NOW).unwrap();
        assert_eq!(status.remaining_secs, 300);
    }

    #[test]
    fn single_critical_hit_bans_immediately() {
        let t = table();
        // Critical 一条就是 80 分，超过阈值 50
        let out = t
            .record(ip("203.0.113.9"), 80, NOW)
            .expect("单次高分应直接封禁");
        assert!(out.banned);
    }

    #[test]
    fn repeated_offense_escalates_duration() {
        let t = table();
        let addr = ip("203.0.113.9");

        let first = t.record(addr, 50, NOW).unwrap();
        assert_eq!(first.duration_secs, 300);

        // 解封后再犯
        t.unban(addr);
        let second = t.record(addr, 50, NOW + 400).unwrap();
        assert_eq!(second.offenses, 2);
        assert_eq!(second.duration_secs, 1_800);
    }

    #[test]
    fn duration_caps_at_last_entry() {
        let t = table();
        let addr = ip("203.0.113.9");

        for i in 0..10 {
            let out = t.record(addr, 50, NOW + i * 1000).unwrap();
            if i >= 2 {
                assert_eq!(out.duration_secs, 7_200, "超出列表应取最后一档");
            }
        }
    }

    #[test]
    fn ban_expires() {
        let t = table();
        let addr = ip("203.0.113.9");
        t.record(addr, 50, NOW).unwrap();

        assert!(t.check(addr, NOW + 299).is_some());
        assert!(t.check(addr, NOW + 301).is_none(), "过期后应解封");
    }

    #[test]
    fn score_decays_after_window() {
        let t = table();
        let addr = ip("203.0.113.9");

        t.record(addr, 25, NOW);
        // 超过窗口再得分，前面的分数应清零
        let out = t.record(addr, 25, NOW + SCORE_WINDOW_SECS + 1);
        assert!(out.is_none(), "分数应已衰减，25 分不足以封禁");
    }

    #[test]
    fn score_accumulates_within_window() {
        let t = table();
        let addr = ip("203.0.113.9");

        t.record(addr, 25, NOW);
        // 窗口内累加
        let out = t.record(addr, 25, NOW + 60);
        assert!(out.is_some(), "窗口内累计应触发封禁");
    }

    #[test]
    fn ipv6_aggregates_to_prefix() {
        let t = table();
        // 同一个 /64 下的两个不同地址
        let a = ip("2001:db8:1:2::1");
        let b = ip("2001:db8:1:2:ffff::9");

        t.record(a, 50, NOW).unwrap();
        assert!(t.check(b, NOW).is_some(), "同一 /64 内的其他地址也应被封");

        // 不同 /64 不受影响
        let c = ip("2001:db8:1:3::1");
        assert!(t.check(c, NOW).is_none());
    }

    #[test]
    fn manual_unban_works() {
        let t = table();
        let addr = ip("203.0.113.9");
        t.record(addr, 50, NOW).unwrap();
        assert!(t.check(addr, NOW).is_some());

        assert!(t.unban(addr));
        assert!(t.check(addr, NOW).is_none());
        assert!(!t.unban(addr), "重复解封应返回 false");
    }

    #[test]
    fn disabled_table_never_bans() {
        let mut cfg = config();
        cfg.enabled = false;
        let t = BanTable::new(&cfg, 64);

        assert!(t.record(ip("203.0.113.9"), 100, NOW).is_none());
        assert!(t.check(ip("203.0.113.9"), NOW).is_none());
    }

    #[test]
    fn settings_update_keeps_existing_bans() {
        // 热重载只更新参数，不能把已有封禁清掉
        let t = table();
        let addr = ip("203.0.113.9");
        t.record(addr, 50, NOW).unwrap();
        assert!(t.check(addr, NOW).is_some());

        let mut new_cfg = config();
        new_cfg.trigger_score = 100;
        t.update_settings(&new_cfg, 64);

        assert!(t.check(addr, NOW).is_some(), "改配置不应解除已有封禁");
    }

    #[test]
    fn settings_update_takes_effect() {
        let t = table();
        let addr = ip("203.0.113.9");

        // 把阈值调高后，50 分不再触发
        let mut new_cfg = config();
        new_cfg.trigger_score = 100;
        t.update_settings(&new_cfg, 64);

        assert!(t.record(addr, 50, NOW).is_none());
        assert!(t.record(addr, 60, NOW).is_some());
    }

    #[test]
    fn cleanup_removes_stale_entries() {
        let t = table();
        t.record(ip("203.0.113.9"), 25, NOW);
        assert_eq!(t.tracked_count(), 1);

        // 很久以后清理
        let removed = t.cleanup(NOW + RETENTION_SECS + 10);
        assert_eq!(removed, 1);
        assert_eq!(t.tracked_count(), 0);
    }

    #[test]
    fn cleanup_keeps_active_bans() {
        let t = table();
        let addr = ip("203.0.113.9");
        t.record(addr, 50, NOW).unwrap();

        // 封禁 300 秒，在封禁期内清理不应删除
        let removed = t.cleanup(NOW + 100);
        assert_eq!(removed, 0);
        assert!(t.check(addr, NOW + 100).is_some());
    }

    #[test]
    fn active_count_only_counts_banned() {
        let t = table();
        t.record(ip("203.0.113.1"), 50, NOW).unwrap();
        t.record(ip("203.0.113.2"), 10, NOW); // 未达阈值

        assert_eq!(t.active_count(NOW), 1);
        assert_eq!(t.tracked_count(), 2);
    }

    #[test]
    fn zero_score_is_ignored() {
        let t = table();
        assert!(t.record(ip("203.0.113.9"), 0, NOW).is_none());
        assert_eq!(t.tracked_count(), 0);
    }

    // ============================================================
    // 控制台可见性：内存快照
    // ============================================================

    #[test]
    fn snapshot_lists_only_active_bans() {
        let t = table();
        t.record(ip("203.0.113.1"), 50, NOW).unwrap(); // 封禁
        t.record(ip("203.0.113.2"), 10, NOW); // 只有分数，没封

        let snap = t.snapshot(NOW);
        assert_eq!(snap.len(), 1, "未达阈值的条目不该出现在封禁列表");
        assert_eq!(snap[0].ip, ip("203.0.113.1"));
        assert_eq!(snap[0].until, NOW + 300);
        assert_eq!(snap[0].offenses, 1);

        // 过期后列表应为空
        assert!(t.snapshot(NOW + 301).is_empty());
    }

    #[test]
    fn snapshot_normalizes_ipv6_like_check() {
        // 控制台显示的应该是归一化后的键，否则同一 /64 会刷出一堆不同行
        let t = table();
        t.record(ip("2001:db8:1:2::1"), 50, NOW).unwrap();
        let snap = t.snapshot(NOW);
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].ip, ban_key(ip("2001:db8:1:2::1"), 64));
    }

    // ============================================================
    // 重犯次数跨重启保留
    // ============================================================

    #[test]
    fn restore_keeps_offenses_after_expiry() {
        // 模拟：第一次封 5 分钟，过期，进程重启，同一 IP 再来
        let t = table();
        let addr = ip("203.0.113.9");
        t.record(addr, 50, NOW).unwrap();

        // 重启后从库里恢复（此时记录已过期）
        let restarted = table();
        restarted.restore(addr, NOW + 300, 1, NOW, NOW + 400);

        // 过期记录不该被拦
        assert!(restarted.check(addr, NOW + 400).is_none(), "过期后不该继续封");

        // 但再犯必须升档到第二档，而不是又从 5 分钟开始
        let out = restarted.record(addr, 50, NOW + 400).unwrap();
        assert_eq!(out.offenses, 2, "重犯次数应跨重启保留");
        assert_eq!(out.duration_secs, 1_800, "应当按第二档时长封禁");
    }

    #[test]
    fn restore_does_not_shorten_active_ban() {
        // DB 里的旧记录不能把内存中刚发生的封禁降档或缩短
        let t = table();
        let addr = ip("203.0.113.9");
        let out = t.record(addr, 50, NOW).unwrap();
        assert_eq!(out.duration_secs, 300);

        t.restore(addr, NOW + 10, 1, NOW, NOW);
        let status = t.check(addr, NOW).unwrap();
        assert_eq!(status.remaining_secs, 300, "取更晚的截止时间");
    }

    #[test]
    fn restore_drops_records_beyond_retention() {
        // 超出保留期的老账直接丢弃，避免内存被无意义的历史撑大
        let t = table();
        t.restore(ip("203.0.113.9"), 1_000, 3, 1_000, NOW);
        assert_eq!(t.tracked_count(), 0);
    }

    #[test]
    fn restored_expired_entry_survives_cleanup() {
        // 恢复的过期条目若没刷新 last_score_at，会被 cleanup 当成陈旧数据删掉，
        // 重犯历史随即丢失
        let t = table();
        let addr = ip("203.0.113.9");
        t.restore(addr, NOW + 300, 1, NOW, NOW + 400);
        assert_eq!(t.tracked_count(), 1);

        t.cleanup(NOW + 401);
        assert_eq!(t.tracked_count(), 1, "保留期内不该被清理");
    }

    // ============================================================
    // 永久封禁
    // ============================================================

    #[test]
    fn permanent_marker_boundary() {
        assert!(is_permanent(PERMANENT_UNTIL));
        assert!(!is_permanent(PERMANENT_UNTIL - 1));
        // 必须落在 i64 正区间，否则落库会变成负数
        assert!(PERMANENT_UNTIL <= i64::MAX as u64);
    }

    #[test]
    fn manual_ban_can_be_permanent() {
        let t = table();
        let addr = ip("203.0.113.9");
        t.manual_ban(addr, PERMANENT_UNTIL, 1, NOW);

        let status = t.check(addr, NOW + 10 * 365 * 86_400).unwrap();
        assert!(status.permanent);
        assert_eq!(status.offenses, 1);
    }

    #[test]
    fn permanent_ban_survives_restore_retention() {
        // 永久封禁没有「保留期」概念，几十年前的时间戳也必须恢复
        let t = table();
        t.restore(ip("203.0.113.9"), PERMANENT_UNTIL, 2, NOW, NOW);
        assert_eq!(t.tracked_count(), 1);
        assert!(t.check(ip("203.0.113.9"), NOW + 1).unwrap().permanent);
    }

    #[test]
    fn auto_ban_does_not_downgrade_permanent() {
        // 关键回归：永久封禁中的 IP 再次触发自动判定，不能被改写成有限时长
        let t = table();
        let addr = ip("203.0.113.9");
        t.manual_ban(addr, PERMANENT_UNTIL, 1, NOW);

        assert!(t.record(addr, 50, NOW + 10).is_none(), "不该再产生新的有限封禁");
        let status = t.check(addr, NOW + 10).unwrap();
        assert!(status.permanent, "永久封禁必须保持");
    }

    #[test]
    fn permanent_ban_is_not_cleaned_up() {
        let t = table();
        let addr = ip("203.0.113.9");
        t.manual_ban(addr, PERMANENT_UNTIL, 1, NOW);

        // 很久以后清理，永久封禁仍在
        t.cleanup(NOW + RETENTION_SECS * 3);
        assert_eq!(t.tracked_count(), 1);
        assert_eq!(t.snapshot(NOW + RETENTION_SECS * 3).len(), 1);
    }

    #[test]
    fn unban_releases_permanent_ban() {
        let t = table();
        let addr = ip("203.0.113.9");
        t.manual_ban(addr, PERMANENT_UNTIL, 1, NOW);
        assert!(t.unban(addr));
        assert!(t.check(addr, NOW).is_none());
    }

    // ============================================================
    // 快照字段（控制台展示用）
    // ============================================================

    #[test]
    fn snapshot_reports_fields_for_console() {
        let t = table();
        let addr = ip("203.0.113.9");
        let out = t.record(addr, 50, NOW).unwrap();

        let snap = t.snapshot(NOW + 60);
        assert_eq!(snap.len(), 1);
        let e = &snap[0];
        assert_eq!(e.until, out.until);
        assert_eq!(e.offenses, 1);
        assert!(!e.permanent);
        assert!(!e.manual);
        // 首次封禁：创建时间与本次封禁起始时间一致
        assert_eq!(e.created_at, NOW);
        assert_eq!(e.banned_at, NOW);
        // 本次封禁时长 = until - banned_at
        assert_eq!(e.until - e.banned_at, 300);
    }

    #[test]
    fn created_at_survives_repeat_offense() {
        // 重犯只刷新 banned_at，created_at 保留首次封禁时间
        let t = table();
        let addr = ip("203.0.113.9");
        t.record(addr, 50, NOW).unwrap();
        let second = t.record(addr, 50, NOW + 1_000).unwrap();
        assert_eq!(second.offenses, 2);

        let snap = t.snapshot(NOW + 1_000);
        assert_eq!(snap[0].created_at, NOW, "首次封禁时间不该被重犯覆盖");
        assert_eq!(snap[0].banned_at, NOW + 1_000);
        assert_eq!(snap[0].until - snap[0].banned_at, 1_800);
    }

    #[test]
    fn restore_keeps_earliest_created_at() {
        let t = table();
        t.restore(ip("203.0.113.9"), NOW + 300, 1, NOW + 200, NOW + 400);
        let snap = t.snapshot(NOW + 100);
        assert_eq!(snap[0].created_at, NOW + 200);

        // 另一条更早的记录进来，created_at 取更早的
        t.restore(ip("203.0.113.9"), NOW + 300, 1, NOW, NOW + 400);
        let snap = t.snapshot(NOW + 100);
        assert_eq!(snap[0].created_at, NOW);
    }
}
