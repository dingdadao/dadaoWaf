//! 访问日志的写入策略（保错不保好，但总量也要有界）。
//!
//! 真实流量下逐条落盘毫无压力（家里一天两万多请求也就 7MB），但一旦被刷站，
//! 16k QPS × 450B ≈ 7MB/s：几十秒就能把一个小容器的页缓存和写回打满，
//! 连同 sshd 一起卡死（2026-11-01 的压测就是这么把整台机器顶掉的）。
//!
//! 四条闸，分开计数，互不抢占：
//!
//! | 类别 | 判定 | 每秒上限 |
//! |---|---|---|
//! | 异常 | 4xx/5xx、被拦截、命中规则 | [`DEFAULT_MAX_ERROR_RPS`] |
//! | 平淡 | 其余 2xx/3xx | [`DEFAULT_MAX_RPS`] |
//! | 反代 | `homewaf.upstream` 全部 | [`DEFAULT_MAX_UPSTREAM_RPS`] |
//! | 安全 | `homewaf.security` 全部 | [`DEFAULT_MAX_SECURITY_RPS`] |
//! | 错误 | WARN 及以上（含 pingora 的写失败） | [`DEFAULT_MAX_ERROR_RPS_GLOBAL`] |
//!
//! **反代与安全日志必须也有闸**：2026-11-02 复测发现 620 QPS 的压测里，每条
//! 请求产出约 3 行日志（upstream + access + pingora 的写失败 ERROR）；换成
//! 1.5 万 QPS 就是每秒四万多行灌进 stdout，journald 直接被顶死。access 有闸、
//! 其余没闸，等于白设。
//!
//! 为什么异常也要设上限：刷站最省事的方式就是满屏 404/401，如果异常不封顶，
//! 那道闸等于没设。2000 条/秒已经远高于正常峰值（真实全站峰值 163 QPS），
//! 证据不会丢；真被狂刷时先保住前 2000 条/秒，剩下的交给事件表（拦截类事件
//! 是另一条路径，落库不受这里影响）。
//!
//! 丢的是日志，不是请求：请求照常走完，只是不再留痕。累计丢弃数见 [`dropped`]。
//!
//! 阈值用环境变量调整（日志配置本来就在启动时确定，见 `cli/src/logging.rs`）：
//! - `HOMEWAF_ACCESS_MAX_RPS`：平淡请求每秒上限，`0` = 不限制
//! - `HOMEWAF_ACCESS_MAX_ERROR_RPS`：异常请求每秒上限，`0` = 不限制
//! - `HOMEWAF_UPSTREAM_MAX_RPS`：反代日志每秒上限，`0` = 不限制
//! - `HOMEWAF_SECURITY_MAX_RPS`：安全日志每秒上限，`0` = 不限制
//! - `HOMEWAF_ERROR_MAX_RPS`：错误日志（WARN+）每秒上限，`0` = 不限制
//! - `HOMEWAF_ACCESS_LOG=all`：所有上限都关掉（排障时用）

use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

/// 平淡（2xx/3xx）每秒最多写多少条。
pub const DEFAULT_MAX_RPS: u32 = 200;
/// 异常（4xx/5xx、拦截、命中规则）每秒最多写多少条。
pub const DEFAULT_MAX_ERROR_RPS: u32 = 2_000;
/// 反代日志每秒最多写多少条。只记走了上游的请求，正常峰值也就几百。
pub const DEFAULT_MAX_UPSTREAM_RPS: u32 = 1_000;
/// 安全日志每秒最多写多少条。被刷时 ACL 拒绝会以攻击速率产生日志，
/// 但拦截事件已经完整落库，这里少记几条不损失证据。
pub const DEFAULT_MAX_SECURITY_RPS: u32 = 500;
/// 错误日志（WARN 及以上，全局一份）每秒最多写多少条。
///
/// 这道闸挡的主要是 pingora 的 `Fail to proxy: Downstream WriteError`：
/// 每个客户端提前断开都会打一条，压测实测 6 秒就刷出 3600 多条。
pub const DEFAULT_MAX_ERROR_RPS_GLOBAL: u32 = 1_000;

/// 是否启用限速（0 = 全记）。
static ENABLED: AtomicU32 = AtomicU32::new(1);
static MAX_RPS: AtomicU32 = AtomicU32::new(DEFAULT_MAX_RPS);
static MAX_ERROR_RPS: AtomicU32 = AtomicU32::new(DEFAULT_MAX_ERROR_RPS);
static MAX_UPSTREAM_RPS: AtomicU32 = AtomicU32::new(DEFAULT_MAX_UPSTREAM_RPS);
static MAX_SECURITY_RPS: AtomicU32 = AtomicU32::new(DEFAULT_MAX_SECURITY_RPS);
static MAX_ERROR_GLOBAL_RPS: AtomicU32 = AtomicU32::new(DEFAULT_MAX_ERROR_RPS_GLOBAL);
static DROPPED: AtomicU64 = AtomicU64::new(0);

/// 一秒长的计数窗口。
///
/// 并发下窗口切换不是原子的：CAS 成功的线程把计数清零，另一个线程可能正好
/// 在这一刻递增又被清掉。误差最多几条，对这个用途完全够用——
/// 这条路径每请求都要走，上锁的代价比这点误差大得多。
struct Window {
    sec: AtomicU64,
    cnt: AtomicU32,
}

impl Window {
    const fn new() -> Self {
        Self {
            sec: AtomicU64::new(0),
            cnt: AtomicU32::new(0),
        }
    }

    /// 占用当前秒的一个名额；名额耗尽返回 false。
    fn take(&self, now: i64, max: u32) -> bool {
        let now = now as u64;
        let cur = self.sec.load(Ordering::Relaxed);
        if cur != now
            && self
                .sec
                .compare_exchange(cur, now, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        {
            self.cnt.store(0, Ordering::Relaxed);
        }
        self.cnt.fetch_add(1, Ordering::Relaxed) < max
    }

    #[cfg(test)]
    fn reset(&self) {
        self.sec.store(0, Ordering::Relaxed);
        self.cnt.store(0, Ordering::Relaxed);
    }
}

static BORING: Window = Window::new();
static INTERESTING: Window = Window::new();
static UPSTREAM: Window = Window::new();
static SECURITY: Window = Window::new();
static ERRORS: Window = Window::new();

/// 配置限速。`0` 表示该类不限制；`enabled = false` 表示全部不限制。
pub fn configure(
    max_rps: u32,
    max_error_rps: u32,
    max_upstream_rps: u32,
    max_security_rps: u32,
    max_error_global_rps: u32,
    enabled: bool,
) {
    MAX_RPS.store(max_rps, Ordering::Relaxed);
    MAX_ERROR_RPS.store(max_error_rps, Ordering::Relaxed);
    MAX_UPSTREAM_RPS.store(max_upstream_rps, Ordering::Relaxed);
    MAX_SECURITY_RPS.store(max_security_rps, Ordering::Relaxed);
    MAX_ERROR_GLOBAL_RPS.store(max_error_global_rps, Ordering::Relaxed);
    ENABLED.store(u32::from(enabled), Ordering::Relaxed);
}

/// 累计被限速丢弃的条数。
pub fn dropped() -> u64 {
    DROPPED.load(Ordering::Relaxed)
}

/// 反代日志（`homewaf.upstream`）这条要不要写。
pub fn allow_upstream() -> bool {
    allow_kind_at(
        &UPSTREAM,
        MAX_UPSTREAM_RPS.load(Ordering::Relaxed),
        homewaf_acl::now_unix(),
    )
}

/// 安全日志（`homewaf.security`）这条要不要写。
pub fn allow_security() -> bool {
    allow_kind_at(
        &SECURITY,
        MAX_SECURITY_RPS.load(Ordering::Relaxed),
        homewaf_acl::now_unix(),
    )
}

/// 错误日志（WARN 及以上，全局一份）这条要不要写。
pub fn allow_error() -> bool {
    allow_kind_at(
        &ERRORS,
        MAX_ERROR_GLOBAL_RPS.load(Ordering::Relaxed),
        homewaf_acl::now_unix(),
    )
}

fn allow_kind_at(window: &Window, max: u32, now: i64) -> bool {
    if ENABLED.load(Ordering::Relaxed) == 0 || max == 0 {
        return true;
    }
    if window.take(now, max) {
        return true;
    }
    DROPPED.fetch_add(1, Ordering::Relaxed);
    false
}

/// 这条访问日志要不要写。
///
/// `blocked` 为被拦截的请求，`has_rules` 为命中规则（含 ACL / 检测 / 自定义规则）。
pub fn should_log(status: u16, blocked: bool, has_rules: bool) -> bool {
    should_log_at(homewaf_acl::now_unix(), status, blocked, has_rules)
}

fn should_log_at(now: i64, status: u16, blocked: bool, has_rules: bool) -> bool {
    if ENABLED.load(Ordering::Relaxed) == 0 {
        return true;
    }
    let interesting = blocked || has_rules || status >= 400;
    let (window, max) = if interesting {
        (&INTERESTING, MAX_ERROR_RPS.load(Ordering::Relaxed))
    } else {
        (&BORING, MAX_RPS.load(Ordering::Relaxed))
    };
    if max == 0 || window.take(now, max) {
        return true;
    }
    DROPPED.fetch_add(1, Ordering::Relaxed);
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// 用例改的是全局状态，必须串行。
    static LOCK: Mutex<()> = Mutex::new(());

    fn setup(max_rps: u32, max_err: u32) {
        setup_kinds(max_rps, max_err, 0, 0)
    }

    fn setup_kinds(max_rps: u32, max_err: u32, upstream: u32, security: u32) {
        configure(max_rps, max_err, upstream, security, 0, true);
        BORING.reset();
        INTERESTING.reset();
        UPSTREAM.reset();
        SECURITY.reset();
        ERRORS.reset();
        DROPPED.store(0, Ordering::Relaxed);
    }

    #[test]
    fn boring_requests_are_capped_per_second() {
        let _g = LOCK.lock().unwrap();
        setup(3, 100);
        let kept = (0..100).filter(|_| should_log_at(1000, 200, false, false)).count();
        assert_eq!(kept, 3, "同一秒内只应放行 3 条平淡日志");
        assert_eq!(dropped(), 97);
    }

    #[test]
    fn errors_have_their_own_larger_budget() {
        let _g = LOCK.lock().unwrap();
        setup(1, 5);
        // 平淡名额被打光，异常仍然按自己的额度走
        for _ in 0..10 {
            let _ = should_log_at(1000, 200, false, false);
        }
        let kept = (0..50)
            .filter(|_| should_log_at(1000, 404, false, false))
            .count();
        assert_eq!(kept, 5, "异常走独立额度，不受平淡名额影响");
    }

    #[test]
    fn blocked_and_rule_hits_count_as_errors() {
        let _g = LOCK.lock().unwrap();
        setup(1, 2);
        let _ = should_log_at(1000, 200, false, false); // 用掉平淡名额
        assert!(should_log_at(1000, 200, true, false), "被拦截的必须记");
        assert!(should_log_at(1000, 200, false, true), "命中规则的必须记");
        assert!(!should_log_at(1000, 200, true, false), "异常额度也只有 2 条");
    }

    #[test]
    fn next_second_refills_the_window() {
        let _g = LOCK.lock().unwrap();
        setup(2, 2);
        assert!(should_log_at(1000, 200, false, false));
        assert!(should_log_at(1000, 200, false, false));
        assert!(!should_log_at(1000, 200, false, false));
        assert!(should_log_at(1001, 200, false, false), "下一秒重新给名额");
        assert!(should_log_at(1001, 200, false, false));
        assert!(!should_log_at(1001, 200, false, false));
    }

    #[test]
    fn zero_means_unlimited() {
        let _g = LOCK.lock().unwrap();
        setup(0, 0);
        for _ in 0..1000 {
            assert!(should_log_at(1000, 200, false, false));
            assert!(should_log_at(1000, 500, false, false));
        }
        assert_eq!(dropped(), 0);
    }

    #[test]
    fn upstream_and_security_have_their_own_budget() {
        // 回归：压测时 access 有闸、upstream/security 没闸，日志量照样按请求数线性涨
        let _g = LOCK.lock().unwrap();
        setup_kinds(1, 1, 3, 2);

        // 平淡与异常名额被打光
        assert!(should_log_at(1000, 200, false, false));
        assert!(!should_log_at(1000, 200, false, false));
        assert!(should_log_at(1000, 500, false, false));
        assert!(!should_log_at(1000, 500, false, false));

        // 反代日志仍按自己的额度走
        let kept = (0..10)
            .filter(|_| allow_kind_at(&UPSTREAM, 3, 1000))
            .count();
        assert_eq!(kept, 3);

        // 安全日志同理，且与反代互不抢占
        let kept = (0..10)
            .filter(|_| allow_kind_at(&SECURITY, 2, 1000))
            .count();
        assert_eq!(kept, 2);

        // 下一秒重新给名额
        assert!(allow_kind_at(&UPSTREAM, 3, 1001));
    }

    #[test]
    fn kinds_can_be_disabled_individually() {
        let _g = LOCK.lock().unwrap();
        // 0 = 该类不限速，其它类照旧
        setup_kinds(1, 1, 0, 0);
        for _ in 0..100 {
            assert!(allow_kind_at(&UPSTREAM, 0, 1000));
            assert!(allow_kind_at(&SECURITY, 0, 1000));
        }
        assert!(should_log_at(1000, 200, false, false));
        assert!(!should_log_at(1000, 200, false, false), "其它类仍受限");
    }
}
