//! HomeWAF 代理层。
//!
//! 基于 Pingora 的反向代理，负责：
//! - 监听与 TLS 终结（按 SNI 从证书库选择证书，支持 HTTP/2）
//! - 用 [`homewaf_router::Router`] 按 Host/`:authority` 匹配域名、按路径匹配路由并选上游
//! - 还原真实客户端 IP 并注入转发头
//! - 请求/响应生命周期钩子（ACL、检测、限流、人机验证、统计与日志）

pub mod access_log;
pub mod bot;
pub mod challenge;
pub mod custom_rule;
pub mod headers;
pub mod ja4;
pub mod metrics;
pub mod policy;
pub mod realip;
pub mod reload;
pub mod risk;
pub mod rulefeed;
mod server;
pub mod tamper;
pub mod tls;
pub mod upstream;

pub use challenge::{ChallengeService, Solution, CHALLENGE_PATH, COOKIE_NAME};
pub use custom_rule::{evaluate as evaluate_custom_rules, CustomDecision, RuleRequest};
pub use headers::ForwardedCtx;
pub use metrics::{
    BucketSnapshot, Count as TrafficCount, DashboardData as TrafficDashboard, HistoricalBucket,
    Point as TrafficPoint, TrafficMetrics, TrafficSample,
};
pub use policy::{EffectivePolicy, PolicySet};
pub use realip::{ClientIp, IpSource};
pub use reload::{
    load_state, load_state_from_db, load_state_from_db_force_feed, load_state_from_db_with,
    open_store, shared, spawn_watcher, RuntimeState, SharedState, SqliteFeedState,
};
pub use rulefeed::{
    load_rule_feed_configs, rule_feeds_due, HttpRuleFeedFetcher, NoRuleFeedCache, RuleFeedCache,
    RuleFeedLoad, RuleFeedStatus, StoreRuleFeedCache, RULE_FEEDS_SETTING,
};
pub use server::{run, ProxySettings, WafProxy};
pub use upstream::{Selection, UpstreamPool};
