//! 异步安全告警通知（通用 Webhook / 企业微信 / Telegram / 钉钉）。
//!
//! 设计约束：
//! - **零新增依赖**：复用 `ureq = "3"`。
//! - **高信噪比**：内置按 `category:title` 的内存去重/限频窗口，窗口内只累计次数并在下次放行时附带 `suppressed`。
//! - **密钥脱敏**：管理面 GET 永不回传完整 Webhook URL（可能含 token/query）、Telegram Bot Token 或密钥请求头值；
//!   保存时留空保留旧值，日志与错误信息不打印任何密钥。
//! - **非阻塞**：`send_async` 独立线程投递，超时 5s，绝不拖慢控制台请求或代理转发。

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use homewaf_acl::now_unix;
use homewaf_store::Store;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub const NOTIFY_SETTING_KEY: &str = "notify";

/// 告警级别，顺序决定最小阈值过滤（Info < High < Critical）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }

    pub fn label_zh(self) -> &'static str {
        match self {
            Severity::Info => "提示",
            Severity::High => "高危",
            Severity::Critical => "严重",
        }
    }

    pub fn parse_min(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "info" => Severity::Info,
            "critical" => Severity::Critical,
            _ => Severity::High,
        }
    }
}

/// 各类事件告警开关（默认全部开启）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NotifyEvents {
    pub login_failure_lockout: bool,
    pub login_new_ip: bool,
    pub auth_token_failure: bool,
    pub config_change: bool,
    pub tamper_alert: bool,
    pub ban_spike: bool,
    pub lockdown_toggle: bool,
}

impl Default for NotifyEvents {
    fn default() -> Self {
        Self {
            login_failure_lockout: true,
            login_new_ip: true,
            auth_token_failure: true,
            config_change: true,
            tamper_alert: true,
            ban_spike: true,
            lockdown_toggle: true,
        }
    }
}

/// 持久化在 SQLite `settings.notify` 中的告警配置。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NotifyConfig {
    pub enabled: bool,
    /// `webhook` / `wecom` / `telegram` / `dingtalk`
    pub channel: String,
    pub webhook_url: String,
    pub telegram_bot_token: String,
    pub telegram_chat_id: String,
    pub secret_header_name: String,
    pub secret_header_value: String,
    pub dedup_window_secs: u64,
    /// `info` / `high` / `critical`
    pub min_severity: String,
    pub events: NotifyEvents,
}

impl Default for NotifyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            channel: "webhook".to_string(),
            webhook_url: String::new(),
            telegram_bot_token: String::new(),
            telegram_chat_id: String::new(),
            secret_header_name: String::new(),
            secret_header_value: String::new(),
            dedup_window_secs: 300,
            min_severity: "high".to_string(),
            events: NotifyEvents::default(),
        }
    }
}

/// 返回给控制台的脱敏视图（不含任何秘钥明文）。
#[derive(Debug, Clone, Serialize)]
pub struct NotifyConfigView {
    pub enabled: bool,
    pub channel: String,
    pub webhook_url_set: bool,
    pub webhook_url_masked: String,
    pub telegram_bot_token_set: bool,
    pub telegram_chat_id: String,
    pub secret_header_name: String,
    pub secret_header_value_set: bool,
    pub dedup_window_secs: u64,
    pub min_severity: String,
    pub events: NotifyEvents,
}

impl NotifyConfig {
    pub fn masked(&self) -> NotifyConfigView {
        NotifyConfigView {
            enabled: self.enabled,
            channel: self.channel.clone(),
            webhook_url_set: !self.webhook_url.trim().is_empty(),
            webhook_url_masked: mask_url(&self.webhook_url),
            telegram_bot_token_set: !self.telegram_bot_token.trim().is_empty(),
            telegram_chat_id: self.telegram_chat_id.clone(),
            secret_header_name: self.secret_header_name.clone(),
            secret_header_value_set: !self.secret_header_value.trim().is_empty(),
            dedup_window_secs: self.dedup_window_secs,
            min_severity: self.min_severity.clone(),
            events: self.events.clone(),
        }
    }

    /// 合并前端提交的配置：非秘钥字段直接覆盖，秘钥字段仅在非空时更新。
    pub fn merge_from(&mut self, incoming: &NotifyConfig) {
        self.enabled = incoming.enabled;
        self.channel = incoming.channel.trim().to_ascii_lowercase();
        self.telegram_chat_id = incoming.telegram_chat_id.trim().to_string();
        self.secret_header_name = incoming.secret_header_name.trim().to_string();
        self.dedup_window_secs = incoming.dedup_window_secs;
        self.min_severity = incoming.min_severity.trim().to_ascii_lowercase();
        self.events = incoming.events.clone();
        if !incoming.webhook_url.trim().is_empty() {
            self.webhook_url = incoming.webhook_url.trim().to_string();
        }
        if !incoming.telegram_bot_token.trim().is_empty() {
            self.telegram_bot_token = incoming.telegram_bot_token.trim().to_string();
        }
        if !incoming.secret_header_value.trim().is_empty() {
            self.secret_header_value = incoming.secret_header_value.trim().to_string();
        }
    }

    pub fn event_enabled(&self, category: &str) -> bool {
        match category {
            "login_lockout" => self.events.login_failure_lockout,
            "login_new_ip" => self.events.login_new_ip,
            "auth_token_failure" => self.events.auth_token_failure,
            "config_change" => self.events.config_change,
            "tamper" => self.events.tamper_alert,
            "ban_spike" => self.events.ban_spike,
            "lockdown" => self.events.lockdown_toggle,
            "test" => true,
            _ => true,
        }
    }
}

/// 仅保留 `scheme://host/…`，隐藏可能含密钥的路径、查询参数与 userinfo。
fn mask_url(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let Some(i) = trimmed.find("://") else {
        return "…".to_string();
    };
    let scheme = &trimmed[..i];
    let rest = &trimmed[i + 3..];
    let host_end = rest
        .find(['/', '?', '#'])
        .unwrap_or(rest.len());
    let host = &rest[..host_end];
    let host = host.rsplit_once('@').map(|(_, h)| h).unwrap_or(host);
    if host.is_empty() {
        return format!("{scheme}://…");
    }
    format!("{scheme}://{host}/…")
}

fn validate_core(cfg: &NotifyConfig) -> Result<(), String> {
    let channel = cfg.channel.trim().to_ascii_lowercase();
    match channel.as_str() {
        "webhook" | "wecom" | "dingtalk" => {
            let url = cfg.webhook_url.trim();
            if url.is_empty() {
                return Err("Webhook 地址不能为空".to_string());
            }
            if !(url.starts_with("https://") || url.starts_with("http://")) {
                return Err("Webhook 地址必须以 http:// 或 https:// 开头".to_string());
            }
        }
        "telegram" => {
            if cfg.telegram_bot_token.trim().is_empty() {
                return Err("Telegram Bot Token 不能为空".to_string());
            }
            if cfg.telegram_chat_id.trim().is_empty() {
                return Err("Telegram Chat ID 不能为空".to_string());
            }
        }
        _ => return Err("不支持的告警渠道（可选：webhook / wecom / telegram / dingtalk）".to_string()),
    }
    if !cfg.secret_header_name.trim().is_empty() && !is_valid_header_name(cfg.secret_header_name.trim()) {
        return Err("自定义请求头名称不合法".to_string());
    }
    if !cfg.secret_header_value.trim().is_empty()
        && !is_valid_header_value(cfg.secret_header_value.trim())
    {
        return Err("自定义请求头值不合法".to_string());
    }
    if !(10..=86400).contains(&cfg.dedup_window_secs) {
        return Err("去重窗口必须在 10 到 86400 秒之间".to_string());
    }
    Ok(())
}

pub fn validate_config(cfg: &NotifyConfig) -> Result<(), String> {
    if !cfg.enabled {
        return Ok(());
    }
    validate_core(cfg)
}

pub fn load_config(store: &Store) -> NotifyConfig {
    store
        .get_setting::<NotifyConfig>(NOTIFY_SETTING_KEY)
        .ok()
        .flatten()
        .unwrap_or_default()
}

fn is_valid_header_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

fn is_valid_header_value(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| (0x20..=0x7e).contains(&b) || b == b'\t')
}

static DEDUP_MAP: OnceLock<Mutex<HashMap<String, (Instant, u32)>>> = OnceLock::new();

fn dedup_map() -> &'static Mutex<HashMap<String, (Instant, u32)>> {
    DEDUP_MAP.get_or_init(|| Mutex::new(HashMap::new()))
}

/// 窗口内去重：允许发送时返回 `Some(自上次发送以来被抑制的次数)`，否则返回 `None`。
fn check_dedup(
    key: &str,
    window: Duration,
    now: Instant,
    map: &mut HashMap<String, (Instant, u32)>,
) -> Option<u32> {
    let window = window.max(Duration::from_secs(1));
    if map.len() > 256 {
        map.retain(|_, (last, _)| {
            now.checked_duration_since(*last)
                .map(|d| d < window)
                .unwrap_or(false)
        });
    }
    if let Some((last, suppressed)) = map.get_mut(key) {
        match now.checked_duration_since(*last) {
            Some(d) if d < window => {
                *suppressed = suppressed.saturating_add(1);
                return None;
            }
            _ => {
                let prev = *suppressed;
                *last = now;
                *suppressed = 0;
                return Some(prev);
            }
        }
    }
    map.insert(key.to_string(), (now, 0));
    Some(0)
}

fn format_markdown(
    severity: Severity,
    category: &str,
    title: &str,
    detail: &str,
    suppressed: u32,
    ts: i64,
) -> String {
    let mut text = format!(
        "**[HomeWAF · {}] {}**\n- 类型：`{}`\n- 时间：`{}`",
        severity.label_zh(),
        title,
        category,
        ts
    );
    if !detail.trim().is_empty() {
        text.push_str(&format!("\n- 详情：{}", detail.trim()));
    }
    if suppressed > 0 {
        text.push_str(&format!("\n- 窗口内合并重复告警：{suppressed} 条"));
    }
    text
}

pub fn build_payload(
    cfg: &NotifyConfig,
    severity: Severity,
    category: &str,
    title: &str,
    detail: &str,
    suppressed: u32,
    ts: i64,
) -> Value {
    match cfg.channel.trim().to_ascii_lowercase().as_str() {
        "wecom" => json!({
            "msgtype": "markdown",
            "markdown": {
                "content": format_markdown(severity, category, title, detail, suppressed, ts),
            }
        }),
        "dingtalk" => json!({
            "msgtype": "markdown",
            "markdown": {
                "title": format!("[HomeWAF] {title}"),
                "text": format_markdown(severity, category, title, detail, suppressed, ts),
            }
        }),
        "telegram" => json!({
            "chat_id": cfg.telegram_chat_id.trim(),
            "text": format_markdown(severity, category, title, detail, suppressed, ts),
        }),
        _ => json!({
            "product": "homewaf",
            "severity": severity.as_str(),
            "category": category,
            "title": title,
            "detail": detail,
            "suppressed": suppressed,
            "ts": ts,
        }),
    }
}

pub fn send_blocking(
    cfg: &NotifyConfig,
    severity: Severity,
    category: &str,
    title: &str,
    detail: &str,
    suppressed: u32,
) -> Result<(), String> {
    let channel = cfg.channel.trim().to_ascii_lowercase();
    let (url, is_webhook) = match channel.as_str() {
        "webhook" => (cfg.webhook_url.trim().to_string(), true),
        "wecom" | "dingtalk" => (cfg.webhook_url.trim().to_string(), false),
        "telegram" => {
            let token = cfg.telegram_bot_token.trim();
            if token.is_empty() {
                return Err("Telegram Bot Token 未配置".to_string());
            }
            if cfg.telegram_chat_id.trim().is_empty() {
                return Err("Telegram Chat ID 未配置".to_string());
            }
            (
                format!("https://api.telegram.org/bot{token}/sendMessage"),
                false,
            )
        }
        _ => return Err("不支持的告警渠道".to_string()),
    };
    if !(url.starts_with("https://") || url.starts_with("http://")) {
        return Err("告警目标地址无效".to_string());
    }

    let payload = build_payload(cfg, severity, category, title, detail, suppressed, now_unix());
    let body = serde_json::to_string(&payload).map_err(|_| "告警内容序列化失败".to_string())?;
    let agent_config = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(5)))
        .http_status_as_error(false)
        .build();
    let agent: ureq::Agent = agent_config.into();
    let mut req = agent.post(&url).header("Content-Type", "application/json");
    if is_webhook {
        let name = cfg.secret_header_name.trim();
        let val = cfg.secret_header_value.trim();
        if !name.is_empty() && !val.is_empty() {
            if !is_valid_header_name(name) || !is_valid_header_value(val) {
                return Err("自定义请求头配置无效".to_string());
            }
            req = req.header(name, val);
        }
    }
    let resp = req
        .send(body.as_bytes())
        .map_err(|_| "告警请求发送失败（请检查网络与目标地址）".to_string())?;
    let status = resp.status().as_u16();
    if !(200..300).contains(&status) {
        return Err(format!("告警渠道返回 HTTP {status}"));
    }
    Ok(())
}

pub fn send_test(cfg: &NotifyConfig) -> Result<(), String> {
    validate_core(cfg)?;
    send_blocking(
        cfg,
        Severity::Info,
        "test",
        "HomeWAF 告警通道测试",
        "这是一条测试告警，用于验证告警渠道配置是否可用。",
        0,
    )
}

pub fn send_async(
    store: Arc<Store>,
    severity: Severity,
    category: &'static str,
    title: String,
    detail: String,
) {
    let cfg = load_config(&store);
    if !cfg.enabled || severity < Severity::parse_min(&cfg.min_severity) || !cfg.event_enabled(category) {
        return;
    }
    let window = Duration::from_secs(cfg.dedup_window_secs.clamp(10, 86400));
    let key = format!("{category}:{title}");
    let suppressed = {
        let mut guard = match dedup_map().lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        match check_dedup(&key, window, Instant::now(), &mut guard) {
            Some(n) => n,
            None => return,
        }
    };
    if let Err(e) = std::thread::Builder::new()
        .name("homewaf-notify".to_string())
        .spawn(move || {
            if let Err(err) = send_blocking(&cfg, severity, category, &title, &detail, suppressed) {
                tracing::warn!(
                    category = category,
                    severity = severity.as_str(),
                    error = %err,
                    "告警发送失败"
                );
            }
        })
    {
        tracing::warn!(error = %e, "创建告警投递线程失败");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_ordering_and_parse() {
        assert!(Severity::Info < Severity::High);
        assert!(Severity::High < Severity::Critical);
        assert_eq!(Severity::parse_min("info"), Severity::Info);
        assert_eq!(Severity::parse_min("CRITICAL"), Severity::Critical);
        assert_eq!(Severity::parse_min("unknown"), Severity::High);
    }

    #[test]
    fn merge_from_preserves_existing_secrets_when_blank() {
        let mut current = NotifyConfig {
            enabled: false,
            channel: "webhook".into(),
            webhook_url: "https://hooks.example.com/secret/path?k=1".into(),
            telegram_bot_token: "123:ABC".into(),
            secret_header_value: "old-secret".into(),
            ..Default::default()
        };
        let incoming = NotifyConfig {
            enabled: true,
            channel: "telegram".into(),
            webhook_url: "   ".into(),
            telegram_bot_token: "".into(),
            telegram_chat_id: "-100123".into(),
            secret_header_name: "X-Token".into(),
            secret_header_value: "".into(),
            dedup_window_secs: 120,
            min_severity: "info".into(),
            events: NotifyEvents {
                config_change: false,
                ..Default::default()
            },
        };
        current.merge_from(&incoming);
        assert!(current.enabled);
        assert_eq!(current.channel, "telegram");
        assert_eq!(current.telegram_chat_id, "-100123");
        assert_eq!(current.dedup_window_secs, 120);
        assert_eq!(current.min_severity, "info");
        assert!(!current.events.config_change);
        assert_eq!(
            current.webhook_url,
            "https://hooks.example.com/secret/path?k=1"
        );
        assert_eq!(current.telegram_bot_token, "123:ABC");
        assert_eq!(current.secret_header_value, "old-secret");
    }

    #[test]
    fn masked_hides_secret_url_path_query_and_tokens() {
        let cfg = NotifyConfig {
            enabled: true,
            channel: "webhook".into(),
            webhook_url: "https://user:pass@hooks.example.com:8443/hook/xyz?token=supersecret".into(),
            telegram_bot_token: "999999:SECRET".into(),
            telegram_chat_id: "12345".into(),
            secret_header_name: "Authorization".into(),
            secret_header_value: "Bearer topsecret".into(),
            ..Default::default()
        };
        let view = cfg.masked();
        let json = serde_json::to_string(&view).unwrap();
        assert!(view.webhook_url_set);
        assert_eq!(view.webhook_url_masked, "https://hooks.example.com:8443/…");
        assert!(view.telegram_bot_token_set);
        assert!(view.secret_header_value_set);
        for leak in ["user:pass", "supersecret", "hook/xyz", "999999:SECRET", "topsecret"] {
            assert!(!json.contains(leak), "脱敏视图泄露了敏感字段：{leak}");
        }
    }

    #[test]
    fn validate_config_checks_channel_and_window() {
        let mut cfg = NotifyConfig {
            enabled: false,
            channel: "invalid".into(),
            dedup_window_secs: 1,
            ..Default::default()
        };
        assert!(validate_config(&cfg).is_ok());

        cfg.enabled = true;
        assert!(validate_config(&cfg).is_err());

        cfg.channel = "webhook".into();
        cfg.dedup_window_secs = 300;
        cfg.webhook_url = "ftp://example.com/hook".into();
        assert!(validate_config(&cfg).is_err());

        cfg.webhook_url = "https://example.com/hook".into();
        assert!(validate_config(&cfg).is_ok());

        cfg.dedup_window_secs = 5;
        assert!(validate_config(&cfg).is_err());

        cfg.channel = "telegram".into();
        cfg.dedup_window_secs = 60;
        assert!(validate_config(&cfg).is_err());
        cfg.telegram_bot_token = "123:ABC".into();
        cfg.telegram_chat_id = "456".into();
        assert!(validate_config(&cfg).is_ok());
    }

    #[test]
    fn check_dedup_suppresses_and_rolls_over_count() {
        let mut map = HashMap::new();
        let t0 = Instant::now();
        let w = Duration::from_secs(60);
        assert_eq!(check_dedup("login_lockout:x", w, t0, &mut map), Some(0));
        assert_eq!(
            check_dedup("login_lockout:x", w, t0 + Duration::from_secs(10), &mut map),
            None
        );
        assert_eq!(
            check_dedup("login_lockout:x", w, t0 + Duration::from_secs(20), &mut map),
            None
        );
        assert_eq!(
            check_dedup("login_lockout:x", w, t0 + Duration::from_secs(60), &mut map),
            Some(2)
        );
        assert_eq!(
            check_dedup("login_lockout:x", w, t0 + Duration::from_secs(61), &mut map),
            None
        );
    }

    #[test]
    fn build_payload_formats_all_channels() {
        let mut cfg = NotifyConfig {
            telegram_chat_id: "-10042".into(),
            ..Default::default()
        };
        cfg.channel = "webhook".into();
        let p = build_payload(&cfg, Severity::Critical, "lockdown", "熔断开启", "公网暂停", 3, 1000);
        assert_eq!(p["product"], "homewaf");
        assert_eq!(p["severity"], "critical");
        assert_eq!(p["suppressed"], 3);

        cfg.channel = "wecom".into();
        let p = build_payload(&cfg, Severity::High, "tamper", "防篡改", "index.html", 0, 1000);
        assert_eq!(p["msgtype"], "markdown");
        assert!(p["markdown"]["content"].as_str().unwrap().contains("防篡改"));

        cfg.channel = "dingtalk".into();
        let p = build_payload(&cfg, Severity::High, "tamper", "防篡改", "index.html", 0, 1000);
        assert_eq!(p["msgtype"], "markdown");
        assert!(p["markdown"]["title"].as_str().unwrap().contains("HomeWAF"));

        cfg.channel = "telegram".into();
        let p = build_payload(&cfg, Severity::Info, "test", "测试", "ok", 0, 1000);
        assert_eq!(p["chat_id"], "-10042");
        assert!(p["text"].as_str().unwrap().contains("测试"));
    }

    #[test]
    fn send_blocking_rejects_invalid_channel_without_network() {
        let cfg = NotifyConfig {
            enabled: true,
            channel: "sms".into(),
            ..Default::default()
        };
        assert!(send_blocking(&cfg, Severity::High, "test", "t", "d", 0).is_err());
    }
}
