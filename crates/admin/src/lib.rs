//! HomeWAF 管理 API 与 Web 控制台。
//!
//! 设计取舍：
//! - **API 与前端同一个 crate**，前端是嵌入二进制的静态文件，没有构建步骤
//! - **认证用登录密码换取的会话令牌**，未配置密码时只允许回环访问（家用默认安全）
//! - **写操作后显式触发重载**，这是 DB 模式补回热重载的唯一途径

pub mod certs;
pub mod geoip;
pub mod leichi;
pub mod notify;

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::net::SocketAddr;
use std::sync::Arc;

use axum::{
    body::Bytes,
    extract::ConnectInfo,
    extract::Request,
    extract::{Path, Query, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{delete, get, post, put},
    Json, Router,
};
use homewaf_acl::BanTable;
use homewaf_config::{Application, RealIpConfig};
use homewaf_proxy::{
    HistoricalBucket, RuntimeState, SharedState, TrafficDashboard, TrafficMetrics,
};
use homewaf_store::{CertificateRow, Store};
use serde::{Deserialize, Serialize};

/// 热重载防抖窗口：窗口内多次保存只触发一次全量重建，避免连续点保存时
/// 每次都跑一遍昂贵的全量 load（拉规则包 + 重建引擎 + 全库读取）。
const RELOAD_DEBOUNCE: std::time::Duration = std::time::Duration::from_millis(500);

/// 防抖重载的共享调度器。挂在静态上而不是 `AdminState`，是因为 `AdminState`
/// 在单测里手工构造，加字段会牵连一大片测试；重载调度是进程级资源，静态更贴切。
static RELOAD_SCHEDULER: std::sync::OnceLock<ReloadScheduler> = std::sync::OnceLock::new();

/// 重载合并器：一扇防抖窗口 + 一把互斥锁 + 一个"是否已有后台任务在跑"标志。
///
/// 三个问题一起解决：
/// - 保存接口同步全量重建（拉规则包 + 重建检测引擎 + 全库读取）放在 axum 请求线程里，
///   规则包一多就卡几秒 → 现在只写入 DB 并登记一次"延迟生效"，立即返回，实际重载丢到后台。
/// - 连续保存（比如批量改规则）每次都全量重建 → 防抖窗口内合并成一次。
/// - 并发写没有互斥 → 互斥锁让并发保存串行，且同一时间只有一个后台重载在跑，
///   其余请求只置位 `pending`，由在跑的任务收尾时补一刀，不会漏也不会重。
struct ReloadScheduler {
    mutex: tokio::sync::Mutex<()>,
    timer: std::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    running: std::sync::atomic::AtomicBool,
    pending: std::sync::atomic::AtomicBool,
    force: std::sync::atomic::AtomicBool,
}

fn reload_scheduler() -> &'static ReloadScheduler {
    RELOAD_SCHEDULER.get_or_init(|| ReloadScheduler {
        mutex: tokio::sync::Mutex::new(()),
        timer: std::sync::Mutex::new(None),
        running: std::sync::atomic::AtomicBool::new(false),
        pending: std::sync::atomic::AtomicBool::new(false),
        force: std::sync::atomic::AtomicBool::new(false),
    })
}

/// 生成一个进程内唯一、适合当主键的短 id（如 `rule-9f1c2a-7`）。
///
/// 之前的规则 id 用秒级时间戳，同一秒建两条规则就撞车互相覆盖；应用 id 也靠手填。
/// 这里用「纳秒时间戳 + 随机数 + 原子自增」三重打散，同一毫秒并发也撞不了：
/// - 纳秒时间戳保证单调大趋势且区分秒级/毫秒级并发；
/// - 随机数兜住多线程同一纳秒抢到的极端情况；
/// - 原子计数是最后一道闸，单进程内绝不重复。
fn gen_unique_id(prefix: &str) -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    // 进程内伪随机：地址熵 + 计数，够用且不需要额外依赖
    let rand = (nanos ^ ((&COUNTER as *const _ as u64) << 17).wrapping_mul(0x9E37_79B9_7F4A_7C15))
        % 0xFFFF;
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    format!("{prefix}-{nanos:x}-{rand:x}{seq:x}")
}

/// 管理服务的共享状态。
pub struct AdminState {
    pub store: Arc<Store>,
    pub shared: SharedState,
    pub bans: Arc<BanTable>,
    pub metrics: Arc<TrafficMetrics>,
    /// GeoIP 查询器。只在控制台聚合快照时使用，代理热路径不查库
    pub geoip: Arc<geoip::GeoIp>,
    pub allow_regex: bool,
    /// 登录后的会话：令牌 -> 过期时间（Unix 秒）。只存内存，重启即失效
    pub sessions: Arc<std::sync::Mutex<std::collections::HashMap<String, i64>>>,
    /// 登录失败记录：来源 -> (次数, 窗口起点)，用于限制密码爆破
    pub login_failures: Arc<std::sync::Mutex<std::collections::HashMap<String, (u32, i64)>>>,
    /// 最近一次通过的 TOTP 时间步，防止同一个验证码被重放
    pub totp_last: Arc<std::sync::Mutex<i64>>,
    /// 日志根目录，用于控制台的日志查看
    pub log_dir: std::path::PathBuf,
    /// 数据目录，GeoIP 默认库下载到这里
    pub data_dir: std::path::PathBuf,
    /// 进程启动时间（Unix 秒），用于系统页展示运行时长
    pub started_at: i64,
    /// 实际生效的明文监听地址（命令行覆盖后的值）
    pub listen: Vec<String>,
    /// 实际生效的 TLS 监听地址（命令行覆盖后的值）
    pub tls_listen: Vec<String>,
    /// 实际生效的管理面监听地址（命令行覆盖后的值）。
    ///
    /// 不能从运行时状态里取：热重载会用数据库里的配置覆盖 `server.admin`，
    /// 命令行传入的地址会"消失"，端口校验就会漏判。
    pub admin_addr: String,
}

type Ctx = Arc<AdminState>;

/// 统一错误类型。
type ApiError = (StatusCode, String);

fn internal(e: impl std::fmt::Display) -> ApiError {
    (StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
}

fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, "Bearer")],
        "需要认证",
    )
        .into_response()
}

/// 管理面安全响应头。公网暴露或反代时降低点击劫持、MIME 嗅探与缓存泄露风险。
async fn security_headers(req: Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    let headers = res.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; \
             script-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; \
             base-uri 'none'; form-action 'self'",
        ),
    );
    headers.insert(
        header::HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("geolocation=(), microphone=(), camera=()"),
    );
    headers
        .entry(header::CACHE_CONTROL)
        .or_insert(HeaderValue::from_static("no-store"));
    headers
        .entry(header::HeaderName::from_static(
            "x-permitted-cross-domain-policies",
        ))
        .or_insert(HeaderValue::from_static("none"));
    res
}

/// 管理面安全策略（持久化在 `settings.admin_security`）。
const ADMIN_SECURITY_KEY: &str = "admin_security";
const LOCKDOWN_KEY: &str = "lockdown";

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default)]
struct AdminSecurityConfig {
    /// 全来源强制 TOTP（含内网与 VPN）。默认 false 避免升级瞬间锁死未绑定设备，建议在控制台开启。
    require_totp_everywhere: bool,
    /// 会话绝对有效期（秒，默认 24h，范围 300..=30d）
    session_ttl_secs: i64,
    /// 会话空闲超时（秒，默认 2h；0 表示不限制）
    session_idle_secs: i64,
    /// 允许使用 X-SLCE-API-Token 调用开放证书接口的来源网段（空表示不限制）
    api_token_allowed_cidrs: Vec<String>,
}

impl Default for AdminSecurityConfig {
    fn default() -> Self {
        Self {
            require_totp_everywhere: false,
            session_ttl_secs: SESSION_TTL,
            session_idle_secs: SESSION_IDLE,
            api_token_allowed_cidrs: Vec::new(),
        }
    }
}

fn load_admin_security(store: &Store) -> AdminSecurityConfig {
    let mut cfg = store
        .get_setting::<AdminSecurityConfig>(ADMIN_SECURITY_KEY)
        .ok()
        .flatten()
        .unwrap_or_default();
    cfg.session_ttl_secs = cfg.session_ttl_secs.clamp(300, 30 * 86_400);
    cfg.session_idle_secs = if cfg.session_idle_secs <= 0 {
        0
    } else {
        cfg.session_idle_secs.clamp(60, 7 * 86_400)
    };
    cfg
}

fn validate_admin_security(cfg: &AdminSecurityConfig) -> Result<(), String> {
    if !(300..=30 * 86_400).contains(&cfg.session_ttl_secs) {
        return Err("会话有效期必须在 300 秒到 30 天之间".to_string());
    }
    if cfg.session_idle_secs != 0 && !(60..=7 * 86_400).contains(&cfg.session_idle_secs) {
        return Err("会话空闲超时必须为 0 或 60 秒到 7 天之间".to_string());
    }
    for raw in &cfg.api_token_allowed_cidrs {
        let s = raw.trim();
        if s.is_empty() {
            continue;
        }
        s.parse::<ipnet::IpNet>()
            .map_err(|e| format!("API Token 允许网段 `{s}` 非法：{e}"))?;
    }
    Ok(())
}

/// 进程内会话最近活跃时间，用于实现空闲超时。
fn session_last_seen() -> &'static std::sync::Mutex<std::collections::HashMap<String, i64>> {
    static MAP: std::sync::OnceLock<std::sync::Mutex<std::collections::HashMap<String, i64>>> =
        std::sync::OnceLock::new();
    MAP.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

/// 进程内已知登录 IP（用于检测新公网/陌生 IP 登录并告警）。
fn seen_login_ips() -> &'static std::sync::Mutex<std::collections::HashSet<String>> {
    static SET: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<String>>> =
        std::sync::OnceLock::new();
    SET.get_or_init(|| std::sync::Mutex::new(std::collections::HashSet::new()))
}

/// 记录管理面与开放接口操作审计（持久化到 SQLite + 输出 `homewaf.security` 结构化日志）。
fn record_audit(
    ctx: &AdminState,
    actor: &str,
    src: &str,
    action: &str,
    target: &str,
    result: &str,
    detail: &str,
) {
    let entry = homewaf_store::AuditLog::new(
        homewaf_acl::now_unix(),
        actor,
        src,
        action,
        target,
        result,
        detail,
    );
    if let Err(e) = ctx.store.insert_audit(&entry) {
        tracing::warn!(error = %e, action, "写入审计日志失败");
    }
    tracing::info!(
        target: "homewaf.security",
        actor,
        source_ip = src,
        action,
        target,
        result,
        detail,
        "审计记录"
    );
}

fn peer_from_ext(ext: &axum::http::Extensions) -> Option<IpAddr> {
    ext.get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip())
}

/// 校验请求是否被允许：必须有未过期、未空闲超时的登录会话。
fn authorized(state: &AdminState, headers: &HeaderMap) -> bool {
    let Some(token) = bearer(headers) else {
        return false;
    };
    let now = homewaf_acl::now_unix();
    let sec = load_admin_security(&state.store);
    let Ok(mut sessions) = state.sessions.lock() else {
        return false;
    };
    sessions.retain(|_, exp| *exp > now);
    if !sessions.contains_key(token) {
        return false;
    }
    if sec.session_idle_secs > 0 {
        if let Ok(mut seen) = session_last_seen().lock() {
            seen.retain(|k, _| sessions.contains_key(k));
            if let Some(last) = seen.get(token).copied() {
                if now - last > sec.session_idle_secs {
                    sessions.remove(token);
                    seen.remove(token);
                    return false;
                }
            }
            seen.insert(token.to_string(), now);
        }
    }
    true
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
}

/// 默认会话绝对有效期：24 小时（可在「系统设置 → 安全与审计」中调整）。
const SESSION_TTL: i64 = 24 * 3_600;
/// 默认会话空闲超时：2 小时。
const SESSION_IDLE: i64 = 2 * 3_600;
/// 同一来源连续失败多少次后暂时拒绝登录
const LOGIN_MAX_FAILS: u32 = 5;
/// 失败计数窗口（秒）
const LOGIN_WINDOW: i64 = 600;
/// TOTP 时间步长（秒）
const TOTP_STEP: i64 = 30;

/// 判断直连来源是否属于可信代理（仅可信代理才有权通过转发头传递真实客户端 IP）。
///
/// 防御关键：若不校验 `peer`，任何公网直连客户端只需伪造 `X-Forwarded-For: 127.0.0.1`
/// 即可同时绕过 TOTP 动态口令与登录防爆破锁定。
fn is_trusted_proxy_peer(real_ip: &RealIpConfig, headers: &HeaderMap, peer: IpAddr) -> bool {
    // 配置了回源标记头时，必须先通过标记头校验（常量时间比较）。
    if let Some(secret_header) = real_ip.secret_header.as_deref() {
        let name = secret_header.trim();
        if !name.is_empty() {
            let Some(val) = headers.get(name).and_then(|v| v.to_str().ok()) else {
                return false;
            };
            if let Some(expected) = real_ip.secret.as_deref() {
                if !expected.is_empty() && !ct_eq(val.trim().as_bytes(), expected.trim().as_bytes()) {
                    return false;
                }
            }
            return true;
        }
    }
    if real_ip.trust_any_source {
        return true;
    }
    if real_ip.trusted_proxies.iter().any(|net| net.contains(&peer)) {
        return true;
    }
    real_ip.trust_private_source && is_lan(Some(peer))
}

/// 还原客户端来源 IP。
///
/// - 当传入 `peer` 且其**不是**可信代理时，直接忽略所有转发头，防止伪造 IP 绕过 TOTP / 限流。
/// - 仅在可信代理（或未提供 `peer` 的纯头部解析单测）场景下，按 `real_ip.header_priority` 解析转发头。
fn source_ip(real_ip: &RealIpConfig, headers: &HeaderMap, peer: Option<IpAddr>) -> Option<IpAddr> {
    if let Some(p) = peer {
        if !is_trusted_proxy_peer(real_ip, headers, p) {
            return Some(p);
        }
    }
    let names = if real_ip.header_priority.is_empty() {
        homewaf_config::default_real_ip_headers()
    } else {
        real_ip.header_priority.clone()
    };
    for name in &names {
        let Some(value) = headers.get(name.as_str()).and_then(|v| v.to_str().ok()) else {
            continue;
        };
        if let Some(ip) = value
            .rsplit(',')
            .next()
            .and_then(|v| v.trim().parse::<IpAddr>().ok())
        {
            return Some(ip);
        }
    }
    peer
}

/// 是否属于局域网/回环。取不到来源时按局域网处理（只可能是本机直连）。
fn is_lan(ip: Option<IpAddr>) -> bool {
    let Some(ip) = ip else {
        return true;
    };
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_loopback() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            if v6.is_loopback()
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|v4| v4.is_private() || v4.is_loopback() || v4.is_link_local())
            {
                return true;
            }
            let head = v6.segments()[0];
            (head & 0xfe00) == 0xfc00 || (head & 0xffc0) == 0xfe80
        }
    }
}

/// 解析 base32 编码的 TOTP 密钥（兼容空格、连字符与补位 `=`）。
pub fn decode_totp_secret(input: &str) -> Option<Vec<u8>> {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = Vec::with_capacity(input.len() * 5 / 8);
    let mut buf: u32 = 0;
    let mut bits = 0u32;
    for ch in input.chars() {
        let c = ch.to_ascii_uppercase() as u8;
        if matches!(c, b'=' | b' ' | b'-') {
            continue;
        }
        let idx = ALPHABET.iter().position(|&a| a == c)? as u32;
        buf = (buf << 5) | idx;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1u32 << bits) - 1;
        }
    }
    (!out.is_empty()).then_some(out)
}

/// RFC 6238 的 HOTP 计算（HMAC-SHA1，取 6 位）。
fn totp_code(secret: &[u8], counter: u64) -> u32 {
    use ring::hmac;
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret);
    let tag = hmac::sign(&key, &counter.to_be_bytes());
    let bytes = tag.as_ref();
    let off = (bytes[bytes.len() - 1] & 0x0f) as usize;
    let bin = u32::from_be_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]])
        & 0x7fff_ffff;
    bin % 1_000_000
}

/// 校验 TOTP：允许前后各一个时间步的时钟偏差，且同一时间步只能通过一次。
fn verify_totp(secret: &[u8], code: &str, now: i64, last: &std::sync::Mutex<i64>) -> bool {
    let code = code.trim();
    if code.len() != 6 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let step = now / TOTP_STEP;
    let Some(offset) = [0i64, -1, 1]
        .into_iter()
        .filter(|d| step + d >= 0)
        .find(|d| format!("{:06}", totp_code(secret, (step + d) as u64)) == code)
    else {
        return false;
    };
    let counter = step + offset;
    let Ok(mut last) = last.lock() else {
        return false;
    };
    if counter <= *last {
        return false;
    }
    *last = counter;
    true
}

fn login_blocked(state: &AdminState, src: &str, now: i64) -> Option<i64> {
    let fails = state.login_failures.lock().ok()?;
    let (count, start) = *fails.get(src)?;
    if now - start >= LOGIN_WINDOW {
        return None;
    }
    (count >= LOGIN_MAX_FAILS).then(|| LOGIN_WINDOW - (now - start))
}

fn record_login_failure(state: &AdminState, src: &str, now: i64) {
    let Ok(mut fails) = state.login_failures.lock() else {
        return;
    };
    if fails.len() > 1_024 {
        fails.retain(|_, (_, start)| now - *start < LOGIN_WINDOW);
    }
    let entry = fails.entry(src.to_string()).or_insert((0, now));
    if now - entry.1 >= LOGIN_WINDOW {
        *entry = (0, now);
    }
    entry.0 += 1;
}

/// 定长比较，避免按字节提前返回泄露密码前缀。
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

// ============================================================
// 管理员凭据（保存在 SQLite settings 表，默认 admin/admin）
// ============================================================

const ADMIN_AUTH_KEY: &str = "admin_auth";
const DEFAULT_ADMIN_USER: &str = "admin";
const DEFAULT_ADMIN_PASSWORD: &str = "admin";
const PBKDF2_ITER: u32 = 120_000;

#[derive(Debug, Clone, Deserialize, Serialize)]
struct AdminAuth {
    username: String,
    /// 存储格式：pbkdf2$<迭代数>$<salt hex>$<hash hex>
    password_hash: String,
    /// TOTP 密钥（base32）。`totp_enabled=false` 时只是待绑定的临时密钥
    totp_secret: Option<String>,
    totp_enabled: bool,
    /// 仍在使用初始密码，用于首次登录引导
    must_change_password: bool,
}

impl AdminAuth {
    fn default_admin() -> Self {
        Self {
            username: DEFAULT_ADMIN_USER.to_string(),
            password_hash: hash_password(DEFAULT_ADMIN_PASSWORD, &random_bytes(16)),
            totp_secret: None,
            totp_enabled: false,
            must_change_password: true,
        }
    }
}

fn random_bytes(len: usize) -> Vec<u8> {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut buf = vec![0u8; len];
    SystemRandom::new()
        .fill(&mut buf)
        .expect("系统随机数不可用");
    buf
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

fn hash_password(password: &str, salt: &[u8]) -> String {
    let mut out = [0u8; 32];
    ring::pbkdf2::derive(
        ring::pbkdf2::PBKDF2_HMAC_SHA256,
        std::num::NonZeroU32::new(PBKDF2_ITER).expect("迭代数非零"),
        salt,
        password.as_bytes(),
        &mut out,
    );
    format!(
        "pbkdf2${PBKDF2_ITER}${}${}",
        hex_encode(salt),
        hex_encode(&out)
    )
}

fn verify_password(stored: &str, password: &str) -> bool {
    let mut parts = stored.split('$');
    if parts.next() != Some("pbkdf2") {
        return false;
    }
    let Some(iter) = parts
        .next()
        .and_then(|v| v.parse::<u32>().ok())
        .and_then(std::num::NonZeroU32::new)
    else {
        return false;
    };
    let Some(salt) = parts.next().and_then(hex_decode) else {
        return false;
    };
    let Some(expected) = parts.next().and_then(hex_decode) else {
        return false;
    };
    let mut out = vec![0u8; expected.len()];
    ring::pbkdf2::derive(
        ring::pbkdf2::PBKDF2_HMAC_SHA256,
        iter,
        &salt,
        password.as_bytes(),
        &mut out,
    );
    ct_eq(&expected, &out)
}

/// 读管理员凭据；首次运行时创建 admin/admin 并落库，保证后续能改密码。
fn load_admin_auth(store: &Store) -> AdminAuth {
    match store.get_setting::<AdminAuth>(ADMIN_AUTH_KEY) {
        Ok(Some(auth)) => auth,
        Ok(None) => {
            let auth = AdminAuth::default_admin();
            if let Err(e) = save_admin_auth(store, &auth) {
                tracing::error!(error = %e, "初始化管理员凭据失败");
            }
            auth
        }
        Err(e) => {
            tracing::error!(error = %e, "读取管理员凭据失败，本次回退到初始账号");
            AdminAuth::default_admin()
        }
    }
}

fn save_admin_auth(store: &Store, auth: &AdminAuth) -> Result<(), String> {
    store
        .set_setting(ADMIN_AUTH_KEY, auth, homewaf_acl::now_unix())
        .map_err(|e| e.to_string())
}

fn base32_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::with_capacity(bytes.len().div_ceil(5) * 8);
    let mut buf: u32 = 0;
    let mut bits = 0u32;
    for &b in bytes {
        buf = (buf << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((buf >> bits) & 0x1f) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((buf << (5 - bits)) & 0x1f) as usize] as char);
    }
    out
}

fn new_totp_secret() -> String {
    base32_encode(&random_bytes(20))
}

fn otpauth_uri(username: &str, secret: &str) -> String {
    format!(
        "otpauth://totp/HomeWAF:{username}?secret={secret}&issuer=HomeWAF&algorithm=SHA1&digits=6&period=30"
    )
}

#[derive(Deserialize)]
struct LoginBody {
    #[serde(default)]
    username: String,
    password: String,
    /// 已绑定动态口令时必填（公网）；未绑定时填入即为绑定确认
    #[serde(default)]
    totp: String,
    /// 局域网可跳过首次绑定，公网不允许
    #[serde(default)]
    skip_bind: bool,
}

#[derive(Serialize)]
struct LoginReply {
    token: String,
    expires_in: i64,
    #[serde(skip_serializing_if = "is_false")]
    must_change_password: bool,
}

fn is_false(v: &bool) -> bool {
    !*v
}

#[derive(Serialize)]
struct BindReply {
    must_bind_totp: bool,
    username: String,
    otpauth: String,
    secret: String,
}

fn text(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, msg.into()).into_response()
}

fn issue_session(ctx: &AdminState, now: i64) -> Result<(String, i64), String> {
    let token = random_token()?;
    let ttl = load_admin_security(&ctx.store).session_ttl_secs;
    if let Ok(mut sessions) = ctx.sessions.lock() {
        sessions.retain(|_, exp| *exp > now);
        sessions.insert(token.clone(), now + ttl);
    }
    if let Ok(mut seen) = session_last_seen().lock() {
        seen.insert(token.clone(), now);
    }
    Ok((token, ttl))
}

enum BindStep {
    /// 需要先扫码：把二维码信息返回前端
    Pending(Response),
    /// 密码/验证码错误或公网不允许跳过
    Failed(Response),
    Done,
}

/// 未绑定动态口令时的处理：发二维码等扫码，或校验绑定码后正式启用。
fn bind_step(
    ctx: &AdminState,
    auth: &mut AdminAuth,
    body: &LoginBody,
    lan: bool,
    now: i64,
) -> BindStep {
    if body.skip_bind {
        if !lan {
            return BindStep::Failed(text(
                StatusCode::FORBIDDEN,
                "公网访问必须先绑定动态口令才能登录",
            ));
        }
        return BindStep::Done;
    }

    if body.totp.trim().is_empty() {
        if auth.totp_secret.is_none() {
            auth.totp_secret = Some(new_totp_secret());
            if let Err(e) = save_admin_auth(&ctx.store, auth) {
                return BindStep::Failed(internal(e).into_response());
            }
        }
        let secret = auth.totp_secret.clone().unwrap_or_default();
        return BindStep::Pending(
            Json(BindReply {
                must_bind_totp: true,
                username: auth.username.clone(),
                otpauth: otpauth_uri(&auth.username, &secret),
                secret,
            })
            .into_response(),
        );
    }

    let Some(secret) = auth.totp_secret.as_deref().and_then(decode_totp_secret) else {
        auth.totp_secret = Some(new_totp_secret());
        let _ = save_admin_auth(&ctx.store, auth);
        return BindStep::Failed(text(StatusCode::CONFLICT, "请先扫码获取密钥后再提交验证码"));
    };
    if !verify_totp(&secret, &body.totp, now, &ctx.totp_last) {
        return BindStep::Failed(text(StatusCode::UNAUTHORIZED, "动态验证码错误或已过期"));
    }
    auth.totp_enabled = true;
    if let Err(e) = save_admin_auth(&ctx.store, auth) {
        return BindStep::Failed(internal(e).into_response());
    }
    BindStep::Done
}

/// 管理面登录：账号密码换会话；未绑定动态口令时先引导扫码绑定。
async fn login(
    State(ctx): State<Ctx>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<LoginBody>,
) -> Response {
    let now = homewaf_acl::now_unix();
    let real_ip = ctx.shared.load_full().real_ip.clone();
    let sec = load_admin_security(&ctx.store);
    // 仅当直连来源是可信代理时才采信转发头，否则强制使用 TCP peer.ip()
    let ip = source_ip(&real_ip, &headers, Some(peer.ip())).unwrap_or(peer.ip());
    let lan = is_lan(Some(ip));
    let src = ip.to_string();
    if let Some(wait) = login_blocked(&ctx, &src, now) {
        record_audit(
            &ctx,
            &body.username,
            &src,
            "login_lockout",
            "console",
            "denied",
            "登录失败次数过多，来源已临时锁定",
        );
        notify::send_async(
            ctx.store.clone(),
            notify::Severity::Critical,
            "login_lockout",
            "控制台登录触发爆破锁定".to_string(),
            format!("来源 IP：{src}，锁定剩余 {wait} 秒"),
        );
        let retry = wait
            .max(1)
            .to_string()
            .parse()
            .unwrap_or(HeaderValue::from_static("600"));
        let mut res = (
            StatusCode::TOO_MANY_REQUESTS,
            "密码错误次数过多，请稍后再试",
        )
            .into_response();
        res.headers_mut().insert(header::RETRY_AFTER, retry);
        return res;
    }

    let mut auth = load_admin_auth(&ctx.store);
    let username = if body.username.trim().is_empty() {
        auth.username.clone()
    } else {
        body.username.trim().to_string()
    };
    if !ct_eq(auth.username.as_bytes(), username.as_bytes())
        || !verify_password(&auth.password_hash, &body.password)
    {
        record_login_failure(&ctx, &src, now);
        record_audit(
            &ctx,
            &username,
            &src,
            "login",
            "console",
            "denied",
            "账号或密码错误",
        );
        if login_blocked(&ctx, &src, now).is_some() {
            notify::send_async(
                ctx.store.clone(),
                notify::Severity::Critical,
                "login_lockout",
                "控制台登录连续失败已锁定".to_string(),
                format!("来源 IP：{src}，连续失败达 {LOGIN_MAX_FAILS} 次"),
            );
        }
        return text(StatusCode::UNAUTHORIZED, "账号或密码错误");
    }

    if auth.totp_enabled {
        // 开启 require_totp_everywhere 后，内网与 VPN 同样必须校验动态口令
        if !lan || sec.require_totp_everywhere {
            let Some(secret) = auth.totp_secret.as_deref().and_then(decode_totp_secret) else {
                return internal("动态口令密钥损坏，请在控制台中重新绑定").into_response();
            };
            if body.totp.trim().is_empty() {
                // 没填不算一次失败，只是提示前端补填
                return text(
                    StatusCode::UNAUTHORIZED,
                    if sec.require_totp_everywhere {
                        "已开启全来源强制验证，请输入动态验证码"
                    } else {
                        "公网登录需要动态验证码"
                    },
                );
            }
            if !verify_totp(&secret, &body.totp, now, &ctx.totp_last) {
                record_login_failure(&ctx, &src, now);
                record_audit(
                    &ctx,
                    &username,
                    &src,
                    "login",
                    "console",
                    "denied",
                    "动态验证码错误或已过期",
                );
                return text(StatusCode::UNAUTHORIZED, "动态验证码错误或已过期");
            }
        }
    } else {
        match bind_step(&ctx, &mut auth, &body, lan && !sec.require_totp_everywhere, now) {
            BindStep::Pending(res) => return res,
            BindStep::Failed(res) => {
                record_login_failure(&ctx, &src, now);
                record_audit(
                    &ctx,
                    &username,
                    &src,
                    "totp_bind",
                    "console",
                    "denied",
                    "动态口令绑定校验失败",
                );
                return res;
            }
            BindStep::Done => {}
        }
    }

    if let Ok(mut fails) = ctx.login_failures.lock() {
        fails.remove(&src);
    }
    let (token, expires_in) = match issue_session(&ctx, now) {
        Ok(v) => v,
        Err(e) => return internal(e).into_response(),
    };
    let is_new_ip = seen_login_ips()
        .lock()
        .map(|mut set| set.insert(src.clone()))
        .unwrap_or(false);
    record_audit(
        &ctx,
        &username,
        &src,
        "login",
        "console",
        "ok",
        if lan { "局域网登录成功" } else { "公网登录成功" },
    );
    if !lan || is_new_ip {
        notify::send_async(
            ctx.store.clone(),
            if lan {
                notify::Severity::High
            } else {
                notify::Severity::Critical
            },
            "login_new_ip",
            if lan {
                "控制台检测到新内网 IP 登录".to_string()
            } else {
                "控制台检测到公网登录".to_string()
            },
            format!("账号：{username}，来源 IP：{src}"),
        );
    }
    Json(LoginReply {
        token,
        expires_in,
        must_change_password: auth.must_change_password,
    })
    .into_response()
}

/// 退出登录：丢弃当前会话令牌。
async fn logout(State(ctx): State<Ctx>, headers: HeaderMap) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }
    if let Some(token) = bearer(&headers) {
        if let Ok(mut sessions) = ctx.sessions.lock() {
            sessions.remove(token);
        }
        if let Ok(mut seen) = session_last_seen().lock() {
            seen.remove(token);
        }
    }
    record_audit(&ctx, "admin", "", "logout", "console", "ok", "退出登录");
    StatusCode::NO_CONTENT.into_response()
}

/// 注销全部活跃会话（包括当前浏览器），怀疑令牌泄露时一键踢下线。
async fn logout_all(State(ctx): State<Ctx>, headers: HeaderMap) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }
    let count = ctx
        .sessions
        .lock()
        .map(|mut s| {
            let n = s.len();
            s.clear();
            n
        })
        .unwrap_or(0);
    if let Ok(mut seen) = session_last_seen().lock() {
        seen.clear();
    }
    record_audit(
        &ctx,
        "admin",
        "",
        "logout_all",
        "console",
        "ok",
        &format!("已强制注销 {count} 个会话"),
    );
    notify::send_async(
        ctx.store.clone(),
        notify::Severity::High,
        "config_change",
        "控制台已注销全部会话".to_string(),
        format!("共注销 {count} 个活跃会话"),
    );
    Json(serde_json::json!({"ok": true, "revoked": count})).into_response()
}

#[derive(Serialize)]
struct AuthStatus {
    username: String,
    totp_enabled: bool,
    must_change_password: bool,
}

/// 当前登录态与引导状态，控制台据此展示「改密码 / 绑定动态口令」提示。
async fn auth_status(State(ctx): State<Ctx>, headers: HeaderMap) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }
    let auth = load_admin_auth(&ctx.store);
    Json(AuthStatus {
        username: auth.username.clone(),
        totp_enabled: auth.totp_enabled,
        must_change_password: auth.must_change_password,
    })
    .into_response()
}

#[derive(Deserialize)]
struct PasswordBody {
    old: String,
    new_password: String,
}

/// 修改管理密码；改完让其它设备上的会话失效，只保留当前浏览器。
async fn change_password(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Json(body): Json<PasswordBody>,
) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }
    let mut auth = load_admin_auth(&ctx.store);
    if !verify_password(&auth.password_hash, &body.old) {
        return text(StatusCode::UNAUTHORIZED, "当前密码错误");
    }
    let new_password = body.new_password.trim();
    if new_password.chars().count() < 8 {
        return text(StatusCode::BAD_REQUEST, "新密码至少 8 位");
    }
    if new_password == DEFAULT_ADMIN_PASSWORD {
        return text(StatusCode::BAD_REQUEST, "不能继续使用初始密码");
    }
    auth.password_hash = hash_password(new_password, &random_bytes(16));
    auth.must_change_password = false;
    if let Err(e) = save_admin_auth(&ctx.store, &auth) {
        return internal(e).into_response();
    }
    let now = homewaf_acl::now_unix();
    let ttl = load_admin_security(&ctx.store).session_ttl_secs;
    if let Some(token) = bearer(&headers).map(str::to_string) {
        if let Ok(mut sessions) = ctx.sessions.lock() {
            sessions.clear();
            sessions.insert(token.clone(), now + ttl);
        }
        if let Ok(mut seen) = session_last_seen().lock() {
            seen.clear();
            seen.insert(token, now);
        }
    }
    record_audit(&ctx, &auth.username, "", "change_password", "console", "ok", "已修改管理密码并踢出其他会话");
    notify::send_async(
        ctx.store.clone(),
        notify::Severity::High,
        "config_change",
        "控制台管理密码已修改".to_string(),
        "其他活跃会话已被注销".to_string(),
    );
    StatusCode::NO_CONTENT.into_response()
}

#[derive(Serialize)]
struct TotpStartReply {
    otpauth: String,
    secret: String,
}

/// 已登录用户补绑定动态口令：生成待绑定密钥并返回二维码内容。
async fn totp_start(State(ctx): State<Ctx>, headers: HeaderMap) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }
    let mut auth = load_admin_auth(&ctx.store);
    if auth.totp_enabled {
        return text(StatusCode::CONFLICT, "动态口令已绑定");
    }
    if auth.totp_secret.is_none() {
        auth.totp_secret = Some(new_totp_secret());
        if let Err(e) = save_admin_auth(&ctx.store, &auth) {
            return internal(e).into_response();
        }
    }
    let secret = auth.totp_secret.clone().unwrap_or_default();
    Json(TotpStartReply {
        otpauth: otpauth_uri(&auth.username, &secret),
        secret,
    })
    .into_response()
}

#[derive(Deserialize)]
struct TotpConfirmBody {
    totp: String,
}

/// 校验一次动态码，通过后 TOTP 才真正启用。
async fn totp_confirm(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Json(body): Json<TotpConfirmBody>,
) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }
    let mut auth = load_admin_auth(&ctx.store);
    if auth.totp_enabled {
        return text(StatusCode::CONFLICT, "动态口令已绑定");
    }
    let Some(secret) = auth.totp_secret.as_deref().and_then(decode_totp_secret) else {
        return text(StatusCode::CONFLICT, "请先获取二维码后再提交验证码");
    };
    if !verify_totp(&secret, &body.totp, homewaf_acl::now_unix(), &ctx.totp_last) {
        return text(StatusCode::UNAUTHORIZED, "动态验证码错误或已过期");
    }
    auth.totp_enabled = true;
    if let Err(e) = save_admin_auth(&ctx.store, &auth) {
        return internal(e).into_response();
    }
    record_audit(&ctx, &auth.username, "", "totp_bind", "console", "ok", "已启用动态口令");
    notify::send_async(
        ctx.store.clone(),
        notify::Severity::High,
        "config_change",
        "控制台已启用动态口令（TOTP）".to_string(),
        format!("账号：{}", auth.username),
    );
    StatusCode::NO_CONTENT.into_response()
}

/// 静态文本资源响应（内嵌二进制，零构建步骤，禁用缓存避免升级后浏览器读旧文件）。
fn static_asset(content_type: &'static str, body: &'static str) -> Response {
    (
        [
            (header::CONTENT_TYPE, content_type),
            (header::CACHE_CONTROL, "no-store"),
        ],
        body,
    )
        .into_response()
}

/// 控制台内嵌的二维码生成库（离线可用，不走外部 CDN）。
async fn qrcode_js() -> Response {
    static_asset(
        "application/javascript; charset=utf-8",
        include_str!("../static/qrcode.js"),
    )
}

async fn styles_css() -> Response {
    static_asset(
        "text/css; charset=utf-8",
        include_str!("../static/styles.css"),
    )
}

async fn app_js() -> Response {
    static_asset(
        "application/javascript; charset=utf-8",
        include_str!("../static/app.js"),
    )
}

async fn charts_js() -> Response {
    static_asset(
        "application/javascript; charset=utf-8",
        include_str!("../static/charts.js"),
    )
}

async fn page_overview_js() -> Response {
    static_asset(
        "application/javascript; charset=utf-8",
        include_str!("../static/pages/overview.js"),
    )
}

async fn page_traffic_js() -> Response {
    static_asset(
        "application/javascript; charset=utf-8",
        include_str!("../static/pages/traffic.js"),
    )
}

async fn page_security_js() -> Response {
    static_asset(
        "application/javascript; charset=utf-8",
        include_str!("../static/pages/security.js"),
    )
}

async fn page_ops_js() -> Response {
    static_asset(
        "application/javascript; charset=utf-8",
        include_str!("../static/pages/ops.js"),
    )
}

/// 构造路由。
pub fn router(state: Ctx) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/qrcode.js", get(qrcode_js))
        .route("/styles.css", get(styles_css))
        .route("/app.js", get(app_js))
        .route("/charts.js", get(charts_js))
        .route("/pages/overview.js", get(page_overview_js))
        .route("/pages/traffic.js", get(page_traffic_js))
        .route("/pages/security.js", get(page_security_js))
        .route("/pages/ops.js", get(page_ops_js))
        // 登录/退出：登录本身不需要认证，其余接口都要有效会话
        .route("/api/login", post(login))
        .route("/api/logout", post(logout))
        .route("/api/logout-all", post(logout_all))
        .route("/api/auth", get(auth_status))
        .route("/api/auth/password", post(change_password))
        .route("/api/totp/start", post(totp_start))
        .route("/api/totp/confirm", post(totp_confirm))
        .route(
            "/api/admin/security",
            get(get_admin_security).put(put_admin_security),
        )
        .route("/api/audit-logs", get(list_audit_logs))
        .route("/api/notify", get(get_notify).put(put_notify))
        .route("/api/notify/test", post(test_notify))
        .route("/api/lockdown", get(get_lockdown).post(set_lockdown))
        .route("/api/stats", get(stats))
        .route("/api/stats/geo", get(geo_stats))
        .route("/api/security", get(security))
        .route("/api/reports", get(list_reports))
        .route("/api/reports/{day}", get(report_detail))
        .route("/api/reports/{day}/csv", get(report_csv))
        .route("/api/screen", get(screen))
        .route("/api/attack/overview", get(attack_overview))
        .route("/api/geoip", get(geoip_status))
        .route("/api/geoip/download", post(download_geoip))
        .route("/api/apps", get(list_apps).post(upsert_app))
        .route("/api/vhosts", get(vhost_routes))
        .route("/api/vhosts/forward", post(set_domain_forward))
        .route("/api/vhosts/forward/delete", post(delete_domain_forward))
        .route("/api/apps/{id}", get(get_app).delete(delete_app))
        .route("/api/apps/{id}/enabled", post(set_app_enabled))
        .route("/api/apps/{id}/features", post(set_app_features))
        .route("/api/apps/{id}/tamper", get(get_app_tamper))
        .route(
            "/api/apps/{id}/tamper/baseline",
            post(build_app_tamper_baseline),
        )
        .route("/api/apps/{id}/tamper/scan", post(scan_app_tamper))
        .route("/api/rules", get(list_rules).post(upsert_rule))
        .route(
            "/api/detect-rules",
            get(list_detect_rules).post(upsert_detect_rule),
        )
        .route("/api/detect-rules/{id}", delete(delete_detect_rule))
        .route("/api/detect-rules/test", post(test_detect_rule))
        .route("/api/rule-catalog", get(list_rule_catalog))
        .route("/api/rules/{id}", delete(delete_rule))
        .route("/api/bans", get(list_bans).post(create_ban))
        .route("/api/bans/{ip}", delete(unban))
        .route("/api/events", get(list_events))
        .route("/api/events/export", get(export_events))
        .route("/api/events/{id}", get(get_event))
        .route("/api/logs", get(list_logs))
        .route("/api/feeds", get(list_feeds).post(upsert_feed))
        .route("/api/feeds/{name}", delete(delete_feed))
        .route("/api/feeds/{name}/refresh", post(refresh_feed))
        .route(
            "/api/subscriptions",
            get(list_subscriptions).post(upsert_subscription),
        )
        .route(
            "/api/subscriptions/{kind}/{name}",
            delete(delete_subscription),
        )
        .route(
            "/api/subscriptions/{kind}/{name}/refresh",
            post(refresh_subscription),
        )
        .route(
            "/api/rule-feeds",
            get(list_rule_feeds).post(upsert_rule_feed),
        )
        .route("/api/rule-feeds/{name}", delete(delete_rule_feed))
        .route("/api/rule-feeds/{name}/refresh", post(refresh_rule_feed))
        .route("/api/whitelist", get(list_whitelist).post(upsert_whitelist))
        .route("/api/whitelist/{id}", delete(delete_whitelist))
        .route("/api/certs", get(list_certs).post(create_cert))
        .route("/api/certs/{id}", put(update_cert).delete(delete_cert))
        .route("/api/certs/{id}/default", post(set_default_cert))
        .route("/api/api-token", get(get_api_token).post(rotate_api_token))
        // 兼容长亭雷池的远程证书部署接口（第三方用 X-SLCE-API-Token 鉴权）
        .route(
            "/api/CertAPI",
            get(slce_list_certs).delete(slce_delete_cert),
        )
        .route("/api/UploadSSLCertAPI", post(slce_upload_cert))
        // 雷池开放接口：主从配置同步/第三方脚本按雷池文档直接对接
        .route("/api/open/health", get(open_health))
        .route(
            "/api/open/cert",
            get(open_list_certs).post(open_upsert_cert),
        )
        .route(
            "/api/open/cert/{id}",
            get(open_get_cert).delete(open_delete_cert),
        )
        .route("/api/settings", get(get_all_settings))
        .route("/api/settings/{key}", get(get_setting).put(put_setting))
        // 一键切换 ACL 默认策略：白名单模式 = 只放行白名单与内网，不用再维护黑名单
        .route("/api/acl/mode", get(get_acl_mode).post(set_acl_mode))
        .route("/api/system/info", get(system_info))
        .route("/api/system/backup", get(system_backup))
        .route("/api/system/prune", post(system_prune))
        .route(
            "/api/custom-rules",
            get(list_custom_rules).post(import_custom_rules),
        )
        .route("/api/custom-rules/export", get(export_custom_rules))
        // 从雷池（SafeLine）开放接口同步应用、规则、IP 组与证书
        .route("/api/leichi/sync", post(leichi_sync))
        .route("/api/leichi/last", get(leichi_last))
        .route("/api/leichi/config", get(leichi_config))
        .route("/api/reload", post(reload))
        .layer(middleware::from_fn(security_headers))
        .with_state(state)
}

/// 启动管理服务（独立线程 + 独立 tokio runtime）。
pub fn spawn(state: AdminState, listen: String) -> anyhow::Result<()> {
    // 管理面始终需要登录（初始账号 admin/admin，存 SQLite 并可在线修改）。
    // 非回环监听时只做提醒：首次登录会引导改密码与绑定动态口令。
    let addr: SocketAddr = listen
        .parse()
        .map_err(|e| anyhow::anyhow!("管理面监听地址非法：{listen}（{e}）"))?;
    if !addr.ip().is_loopback() {
        tracing::warn!(
            listen = %listen,
            "管理面在非回环地址监听，若仍在用初始账号 admin/admin，请登录后立即修改密码并绑定动态口令"
        );
    }

    // 启动前加载 GeoIP。失败只告警，不影响控制台其它功能
    state.geoip.reload_from_store(&state.store);
    // 在线归属地补充（运营商 / ASN / 城市补全）的持久化缓存，重启不重复请求
    state.geoip.set_online_cache(&state.data_dir);
    let geo = state.geoip.status();
    match (&geo.error, geo.enabled) {
        (Some(err), _) => tracing::warn!(path = %geo.path, error = %err, "GeoIP 数据库加载失败"),
        (None, true) => tracing::info!(path = %geo.path, "GeoIP 数据库已加载"),
        (None, false) => {}
    }

    let ctx = Arc::new(state);
    std::thread::Builder::new()
        .name("homewaf-admin".to_string())
        .spawn(move || {
            let rt = match tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    tracing::error!(error = %e, "创建管理面 runtime 失败");
                    return;
                }
            };

            rt.block_on(async move {
                spawn_rule_feed_scheduler(ctx.clone());

                let listener = match tokio::net::TcpListener::bind(&listen).await {
                    Ok(l) => l,
                    Err(e) => {
                        tracing::error!(listen, error = %e, "管理面绑定失败");
                        return;
                    }
                };
                tracing::info!(listen, "控制台已启动");
                // 需要 TCP 直连地址：没有转发头时用它判断来源是否公网，并作为登录限速的 key
                if let Err(e) = axum::serve(
                    listener,
                    router(ctx).into_make_service_with_connect_info::<SocketAddr>(),
                )
                .await
                {
                    tracing::error!(error = %e, "管理面退出");
                }
            });
        })?;

    Ok(())
}

// ============================================================
// 页面
// ============================================================

/// 控制台单页。禁止缓存，升级二进制后浏览器才会拿到新界面。
async fn index() -> Response {
    (
        [(axum::http::header::CACHE_CONTROL, "no-store")],
        Html(include_str!("../static/index.html")),
    )
        .into_response()
}

// ============================================================
// 概览
// ============================================================

#[derive(Serialize)]
struct Stats {
    apps: usize,
    upstreams: usize,
    acl_rules: usize,
    /// ACL 默认策略：blacklist（只拦黑名单）或 whitelist（只放白名单+内网）
    acl_mode: homewaf_config::AclMode,
    active_bans: usize,
    events_total: usize,
    events_blocked: usize,
    detect_rules: usize,
    observe_mode: bool,
    /// 当前活跃连接总数（实时，含不限流的应用）。`limiter` 进程级共享，reload 不清零。
    active_conns: usize,
    /// 最近 24 小时按小时聚合：时间戳、总数、拦截数
    hourly: Vec<HourBucket>,
    /// 最近 24 小时的攻击类型分布
    categories: Vec<CategoryCount>,
    /// 本次查询的时间范围（秒）
    range: i64,
    /// 本次查询的应用过滤
    app: Option<String>,
    /// 流量看板完整数据，供统计报表「流量分析」页签使用
    traffic: homewaf_proxy::TrafficDashboard,
}

#[derive(Serialize)]
struct HourBucket {
    ts: i64,
    total: usize,
    blocked: usize,
}

#[derive(Serialize)]
struct CategoryCount {
    name: String,
    count: usize,
}

async fn stats(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Query(q): Query<RangeQuery>,
) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }

    let state = ctx.shared.load_full();
    let now = homewaf_acl::now_unix();
    let range = q.range.unwrap_or(86_400).clamp(60, 86_400);
    let app = norm_app(&q.app);

    let events_blocked = ctx
        .store
        .query_events(&homewaf_store::EventFilter {
            limit: 0,
            action: Some("block".to_string()),
            ..Default::default()
        })
        .map(|(_, total)| total)
        .unwrap_or(0);

    let now_hour = now - now.rem_euclid(3_600);
    let start = now_hour - 23 * 3_600;
    let mut hourly: Vec<HourBucket> = (0..24)
        .map(|i| HourBucket {
            ts: start + i * 3_600,
            total: 0,
            blocked: 0,
        })
        .collect();

    // 分桶统计交给 SQLite，避免每 5 秒轮询都把上万条事件搬进内存。
    for (ts, total, blocked) in ctx.store.hourly_event_counts(start).unwrap_or_default() {
        let idx = ((ts - start) / 3_600).clamp(0, 23) as usize;
        hourly[idx].total += total;
        hourly[idx].blocked += blocked;
    }

    let categories = attack_categories(&state, &ctx.store, start, now + 1);
    let traffic = merged_traffic(&ctx, range, app, now);

    Json(Stats {
        apps: state.router.len(),
        upstreams: state.upstream_count(),
        acl_rules: state.rule_count(),
        acl_mode: state.acl.mode(),
        active_bans: ctx.bans.active_count(now.max(0) as u64),
        events_total: ctx.store.event_count().unwrap_or(0),
        events_blocked,
        detect_rules: state.detection_rule_count(),
        observe_mode: state.engine.is_observe_mode(),
        active_conns: state.limiter.connection_table().total_conns(),
        hourly,
        categories,
        range,
        app: app.map(str::to_string),
        traffic,
    })
    .into_response()
}

// ============================================================
// GeoIP / 地理分布
// ============================================================

#[derive(Deserialize)]
struct RangeQuery {
    /// 时间范围（秒），默认 24 小时
    #[serde(default)]
    range: Option<i64>,
    #[serde(default)]
    app: Option<String>,
    /// 地理聚合口径：`blocked` 只看被拦截的来源，其它值按全部请求
    #[serde(default)]
    mode: Option<String>,
}

/// 统一去掉空白的应用过滤，`""` 视为不过滤。
fn norm_app(app: &Option<String>) -> Option<&str> {
    app.as_deref().map(str::trim).filter(|s| !s.is_empty())
}

/// 合并「启动前已落库的分钟」与「当前进程内存」，让控制台各项统计同口径。
///
/// 只读取 `minute < 启动分钟` 的历史行，避免与内存里的同一分钟重复计数；
/// 历史行的明细（状态码、Top、来源 IP）随明细列一起落库，因此重启后
/// 请求数、状态码分布和地图仍能互相对得上。
fn merged_traffic(ctx: &AdminState, range: i64, app: Option<&str>, now: i64) -> TrafficDashboard {
    let now_minute = now - now.rem_euclid(60);
    let start = now_minute - (range / 60).max(1) * 60 + 60;
    let boundary = (ctx.started_at - ctx.started_at.rem_euclid(60)).min(now_minute + 60);

    let history: Vec<HistoricalBucket> = if start < boundary {
        ctx.store
            .traffic_details(start, boundary, app)
            .unwrap_or_default()
            .into_iter()
            .map(Into::into)
            .collect()
    } else {
        Vec::new()
    };

    ctx.metrics
        .dashboard_merged(range, app, now, &history, boundary)
}

#[derive(Debug, Clone, Serialize)]
struct NameCount {
    name: String,
    count: usize,
}

#[derive(Serialize)]
struct IpRow {
    ip: String,
    count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    geo: Option<geoip::GeoInfo>,
}

/// 安全态势趋势点：按事件类型分列。
#[derive(Default, Serialize)]
struct KindPoint {
    ts: i64,
    detect: usize,
    ban: usize,
    acl: usize,
    ratelimit: usize,
    challenge: usize,
}

/// 把事件命中的规则 id 映射成攻击类型分布。
///
/// 映射表取自当前生效的检测规则集，订阅规则也能正确归类。
fn attack_categories(
    state: &homewaf_proxy::RuntimeState,
    store: &Store,
    since: i64,
    until: i64,
) -> Vec<CategoryCount> {
    let matcher = state.engine.matcher();
    let rule_categories: std::collections::HashMap<&str, &str> = matcher
        .metas()
        .map(|r| (r.id.as_str(), r.category.as_str()))
        .collect();

    let mut counts: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
    for rules in store
        .event_rule_strings_between(since, until, 50_000)
        .unwrap_or_default()
    {
        for rule in rules.split(',').filter(|s| !s.is_empty()) {
            let category = rule_categories.get(rule).copied().unwrap_or_else(|| {
                if rule.starts_with("cc-") {
                    "cc"
                } else {
                    "other"
                }
            });
            *counts.entry(category).or_insert(0) += 1;
        }
    }

    let mut out: Vec<CategoryCount> = counts
        .into_iter()
        .map(|(name, count)| CategoryCount {
            name: name.to_string(),
            count,
        })
        .collect();
    out.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.name.cmp(&b.name)));
    out.truncate(8);
    out
}

/// 规则命中排行。一个事件可能同时命中多条规则，逐条计数。
///
/// 事件里存的是规则 id，展示时换成规则名（内置规则与自定义检测规则都在
/// matcher 的元数据里）；查不到名字的（例如订阅规则）保留 id。
fn rule_hits(
    state: &homewaf_proxy::RuntimeState,
    store: &Store,
    since: i64,
    until: i64,
    limit: usize,
) -> Vec<NameCount> {
    let matcher = state.engine.matcher();
    let names: std::collections::HashMap<&str, &str> = matcher
        .metas()
        .map(|m| (m.id.as_str(), m.name.as_str()))
        .collect();
    let mut counts: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for rules in store
        .event_rule_strings_between(since, until, 50_000)
        .unwrap_or_default()
    {
        for rule in rules.split(',').filter(|s| !s.is_empty()) {
            let label = names.get(rule).copied().unwrap_or(rule);
            *counts.entry(label.to_string()).or_insert(0) += 1;
        }
    }
    let mut out: Vec<NameCount> = counts
        .into_iter()
        .map(|(name, count)| NameCount { name, count })
        .collect();
    out.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.name.cmp(&b.name)));
    out.truncate(limit);
    out
}

/// 回源密钥头名（`real_ip.secret_header`），上游归属地头的信任判据之一。
fn secret_header_of(ctx: &AdminState) -> String {
    ctx.shared
        .load_full()
        .real_ip
        .secret_header
        .clone()
        .unwrap_or_default()
}

/// 从事件 headers 快照反解每个 IP 的上游归属地（`ali-ip-*`），
/// 只留可信来源（密钥头或 `cdn-loop: esa`）解析出的结果。
fn upstream_geos(
    ctx: &AdminState,
    ips: &[String],
    since: i64,
    until: i64,
) -> std::collections::HashMap<String, geoip::GeoInfo> {
    let secret = secret_header_of(ctx);
    let mut out = std::collections::HashMap::new();
    for (ip, headers) in ctx
        .store
        .latest_geo_headers(ips, since, until)
        .unwrap_or_default()
    {
        if let Some(g) = geoip::upstream_geo(&headers, &secret) {
            out.insert(ip, g);
        }
    }
    out
}

/// 给来源 IP 排行补上归属地（含运营商 / ASN 机房）。可信的上游 CDN 归属地头
/// （`ali-ip-*`）优先覆盖 mmdb / 在线结果——边缘按真实客户端 IP 查库，比
/// mmdb 的国内 IPv6 城市准。查库与在线补充发生在控制台请求路径，不在代理
/// 热路径；在线结果有持久化缓存，冷启动才发请求。
fn ip_rows(ctx: &AdminState, pairs: &[(String, usize)], since: i64, until: i64) -> Vec<IpRow> {
    let parsed: Vec<Option<IpAddr>> = pairs.iter().map(|(ip, _)| ip.parse().ok()).collect();
    let query: Vec<IpAddr> = parsed.iter().flatten().copied().collect();
    // 只读缓存，在线补充交给后台线程——不能在请求路径上等 ip-api.com
    let mut geos = ctx.geoip.lookup_cached_batch(&query).into_iter();
    ctx.geoip.request_enrichment(&query);
    let ips: Vec<String> = pairs.iter().map(|(ip, _)| ip.clone()).collect();
    let upstream = upstream_geos(ctx, &ips, since, until);
    pairs
        .iter()
        .zip(parsed)
        .map(|((ip, count), p)| IpRow {
            ip: ip.clone(),
            count: *count,
            geo: geoip::overlay_upstream(
                p.and_then(|_| geos.next().flatten()),
                upstream.get(ip).cloned(),
            ),
        })
        .collect()
}

/// 给事件列表补上 IP 归属地（含运营商 / ASN 机房），逐条挂到 JSON 的 `geo` 字段。
/// 事件 headers 里可信的上游 CDN 归属地头（`ali-ip-*`）优先于 mmdb / 在线结果。
///
/// 一页最多 200 条事件，去重后一批在线查询即可，失败时静默降级。
fn events_with_geo(ctx: &AdminState, events: Vec<homewaf_store::Event>) -> Vec<serde_json::Value> {
    let secret = secret_header_of(ctx);
    let parsed: Vec<Option<IpAddr>> = events.iter().map(|e| e.client_ip.parse().ok()).collect();
    let query: Vec<IpAddr> = parsed.iter().flatten().copied().collect();
    let mut geos = ctx.geoip.lookup_cached_batch(&query).into_iter();
    ctx.geoip.request_enrichment(&query);
    events
        .into_iter()
        .zip(parsed)
        .map(|(e, p)| {
            let base = p.and_then(|_| geos.next().flatten());
            // 先用完整 headers 提取上游 geo 信息，再把它从返回体里剔除：
            // headers 是完整请求头快照（可能很大），列表/摘要根本用不到，
            // 只有点进详情才按 id 单独拉（见 get_event_by_id + /api/events/{id}）。
            let upstream = geoip::upstream_geo(&e.headers, &secret);
            let geo = geoip::overlay_upstream(base, upstream);
            let mut value = serde_json::to_value(&e).unwrap_or(serde_json::Value::Null);
            if let (Some(obj), Some(geo)) = (value.as_object_mut(), geo) {
                obj.insert(
                    "geo".to_string(),
                    serde_json::to_value(geo).unwrap_or(serde_json::Value::Null),
                );
            }
            if let Some(obj) = value.as_object_mut() {
                obj.remove("headers");
            }
            value
        })
        .collect()
}

/// 把 `(ip, 次数)` 转成地图聚合结果。
fn geo_stats_from(geoip: &geoip::GeoIp, pairs: &[(String, usize)]) -> geoip::GeoStats {
    let parsed: Vec<(IpAddr, u32)> = pairs
        .iter()
        .filter_map(|(ip, n)| ip.parse::<IpAddr>().ok().map(|ip| (ip, *n as u32)))
        .collect();
    geoip.resolve(&parsed)
}

/// 连线目的地坐标：设置项 `map_dest`（`纬度,经度`），空 / 非法回落默认（北京）。
fn map_dest_of(store: &Store) -> (f64, f64) {
    let raw = store
        .get_setting::<serde_json::Value>(geoip::MAP_DEST_SETTING)
        .ok()
        .flatten()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default();
    geoip::parse_dest(&raw)
}

/// 给地图聚合结果挂上连线目的地（覆盖 resolve 内置的默认值）。
fn with_dest(mut stats: geoip::GeoStats, store: &Store) -> geoip::GeoStats {
    let (lat, lon) = map_dest_of(store);
    stats.dest_lat = lat;
    stats.dest_lon = lon;
    stats
}

/// 百分比，保留两位小数；分母为 0 时返回 0。
fn rate(part: u64, total: u64) -> f64 {
    if total == 0 {
        return 0.0;
    }
    ((part as f64) * 10_000.0 / (total as f64)).round() / 100.0
}

/// Unix 秒转本地（UTC+8）`YYYY-MM-DD`，报表的「某一天」标签。
fn date_of(ts: i64) -> String {
    format_local(ts).chars().take(10).collect()
}

async fn geoip_status(State(ctx): State<Ctx>, headers: HeaderMap) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }
    Json(ctx.geoip.status()).into_response()
}

/// 下载默认地理信息库（jsDelivr 上的 GeoLite2-City.gz），解压后写入设置。
///
/// 下载与解压都是阻塞 IO，放到 `spawn_blocking`，不占控制台的异步线程。
async fn download_geoip(State(ctx): State<Ctx>, headers: HeaderMap) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }

    let dir = ctx.data_dir.clone();
    let downloaded = tokio::task::spawn_blocking(move || geoip::download_default(&dir)).await;
    let path = match downloaded {
        Ok(Ok(path)) => path,
        Ok(Err(e)) => return (StatusCode::BAD_GATEWAY, e).into_response(),
        Err(e) => return internal(e).into_response(),
    };
    let path = path.display().to_string();

    if let Err(e) = ctx.store.set_setting(
        geoip::GEOIP_SETTING,
        &serde_json::Value::String(path.clone()),
        homewaf_acl::now_unix(),
    ) {
        return internal(e).into_response();
    }

    ctx.geoip.load(&path);
    let status = ctx.geoip.status();
    if let Some(err) = status.error {
        return (StatusCode::BAD_REQUEST, err).into_response();
    }

    Json(serde_json::json!({
        "ok": true,
        "path": path,
        "source": geoip::DEFAULT_DOWNLOAD_URL,
        "status": status,
    }))
    .into_response()
}

/// 把指标快照里的 IP 批量解析成国家/城市/经纬度。
///
/// 查询发生在控制台请求路径上，不在代理热路径；结果只保留聚合值。
async fn geo_stats(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Query(q): Query<RangeQuery>,
) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }
    let range = q.range.unwrap_or(86_400).clamp(60, 86_400);
    let app = norm_app(&q.app);
    let now = homewaf_acl::now_unix();
    // 「仅拦截」口径取事件表里的攻击来源；与内存快照不同，它天然带着处置结果，
    // 也不受应用过滤影响（事件归属应用，但地图只看来源地区）。
    let stats = if q.mode.as_deref() == Some("blocked") {
        let pairs = ctx
            .store
            .top_event_ips(now - range + 1, now + 1, Some("block"), 500)
            .unwrap_or_default();
        geo_stats_from(&ctx.geoip, &pairs)
    } else {
        ctx.geoip
            .resolve(&merged_traffic(&ctx, range, app, now).ips)
    };
    Json(with_dest(stats, &ctx.store)).into_response()
}

// ============================================================
// 安全态势
// ============================================================

/// 安全态势最多回看 30 天，避免一张页面把整库扫一遍。
const SECURITY_MAX_RANGE: i64 = 30 * 86_400;

#[derive(Serialize)]
struct SecurityTotals {
    events: usize,
    blocked: usize,
    attack_ips: usize,
}

#[derive(Serialize)]
struct SecurityStats {
    generated_at: i64,
    range: i64,
    totals: SecurityTotals,
    /// 事件类型分布：detect / ban / acl / ratelimit / challenge
    kinds: Vec<NameCount>,
    /// 按类型拆分的趋势，供多线折线图
    series: Vec<KindPoint>,
    /// 按攻击类型（规则分类）分布
    categories: Vec<CategoryCount>,
    /// ACL 命中原因：黑名单、CIDR、方法限制等
    acl_reasons: Vec<NameCount>,
    /// 规则命中排行
    rules: Vec<NameCount>,
    /// 攻击来源排行（带归属地）
    top_ips: Vec<IpRow>,
    /// 实时事件流（已带 IP 归属地 `geo`）
    recent: Vec<serde_json::Value>,
}

async fn security(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Query(q): Query<RangeQuery>,
) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }

    let now = homewaf_acl::now_unix();
    let range = q.range.unwrap_or(86_400).clamp(60, SECURITY_MAX_RANGE);
    let since = now - range + 1;
    let until = now + 1;

    let kinds: Vec<NameCount> = ctx
        .store
        .event_kind_counts(since, until, None)
        .unwrap_or_default()
        .into_iter()
        .map(|(name, count)| NameCount { name, count })
        .collect();
    let blocked: usize = ctx
        .store
        .event_kind_counts(since, until, Some("block"))
        .unwrap_or_default()
        .iter()
        .map(|(_, n)| n)
        .sum();
    let events: usize = kinds.iter().map(|k| k.count).sum();
    let attack_ips = ctx
        .store
        .event_ip_count(since, until, Some("block"))
        .unwrap_or(0);

    let group = if range <= 3_600 {
        60
    } else if range <= 21_600 {
        300
    } else {
        3_600
    };
    let mut points: std::collections::BTreeMap<i64, KindPoint> = std::collections::BTreeMap::new();
    for (ts, kind, n) in ctx
        .store
        .event_series_by_kind(since, until, group)
        .unwrap_or_default()
    {
        let p = points.entry(ts).or_insert_with(|| KindPoint {
            ts,
            ..Default::default()
        });
        match kind.as_str() {
            "detect" => p.detect += n,
            "ban" => p.ban += n,
            "acl" => p.acl += n,
            "ratelimit" => p.ratelimit += n,
            "challenge" => p.challenge += n,
            _ => {}
        }
    }

    let state = ctx.shared.load_full();
    let categories = attack_categories(&state, &ctx.store, since, until);
    let acl_reasons = ctx
        .store
        .acl_reason_counts(since, until, 10)
        .unwrap_or_default()
        .into_iter()
        .map(|(name, count)| NameCount { name, count })
        .collect();
    let rules = rule_hits(&state, &ctx.store, since, until, 10);
    let top = ctx
        .store
        .top_event_ips(since, until, None, 10)
        .unwrap_or_default();
    let top_ips = ip_rows(&ctx, &top, since, until);
    let recent = events_with_geo(
        &ctx,
        ctx.store
            .query_events(&homewaf_store::EventFilter {
                limit: 20,
                since: Some(since),
                ..Default::default()
            })
            .map(|(events, _)| events)
            .unwrap_or_default(),
    );

    Json(SecurityStats {
        generated_at: now,
        range,
        totals: SecurityTotals {
            events,
            blocked,
            attack_ips,
        },
        kinds,
        series: points.into_values().collect(),
        categories,
        acl_reasons,
        rules,
        top_ips,
        recent,
    })
    .into_response()
}

// ============================================================
// 攻击防护
// ============================================================

#[derive(Serialize)]
struct AttackTotals {
    events: usize,
    blocked: usize,
    attack_ips: usize,
    apps: usize,
    banned: usize,
}

#[derive(Serialize)]
struct AttackPoint {
    ts: i64,
    total: usize,
    blocked: usize,
}

#[derive(Serialize)]
struct AttackOverview {
    generated_at: i64,
    range: i64,
    totals: AttackTotals,
    series: Vec<AttackPoint>,
    /// 事件类型分布
    kinds: Vec<NameCount>,
    /// 处置动作分布
    actions: Vec<NameCount>,
    /// 攻击来源排行
    top_ips: Vec<IpRow>,
    /// 被攻击应用排行
    top_apps: Vec<NameCount>,
    /// 命中规则排行
    rules: Vec<NameCount>,
}

async fn attack_overview(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Query(q): Query<RangeQuery>,
) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }

    let now = homewaf_acl::now_unix();
    let range = q.range.unwrap_or(86_400).clamp(60, SECURITY_MAX_RANGE);
    let since = now - range + 1;
    let until = now + 1;

    let kinds: Vec<NameCount> = ctx
        .store
        .event_kind_counts(since, until, None)
        .unwrap_or_default()
        .into_iter()
        .map(|(name, count)| NameCount { name, count })
        .collect();
    let events: usize = kinds.iter().map(|k| k.count).sum();
    let blocked = ctx
        .store
        .event_kind_counts(since, until, Some("block"))
        .unwrap_or_default()
        .iter()
        .map(|(_, n)| *n)
        .sum();
    let attack_ips = ctx
        .store
        .event_ip_count(since, until, Some("block"))
        .unwrap_or(0);

    let group = if range <= 3_600 {
        60
    } else if range <= 21_600 {
        300
    } else {
        3_600
    };
    let series = ctx
        .store
        .event_series_counts(since, until, group)
        .unwrap_or_default()
        .into_iter()
        .map(|(ts, total, blocked)| AttackPoint { ts, total, blocked })
        .collect::<Vec<_>>();
    let actions = ctx
        .store
        .event_action_counts(since, until)
        .unwrap_or_default()
        .into_iter()
        .map(|(name, count)| NameCount { name, count })
        .collect();
    let top = ctx
        .store
        .top_event_ips(since, until, None, 10)
        .unwrap_or_default();
    let top_ips = ip_rows(&ctx, &top, since, until);
    let app_counts = ctx
        .store
        .event_app_counts(since, until, None, 10)
        .unwrap_or_default();
    let apps = app_counts.len();
    let top_apps = app_counts
        .into_iter()
        .map(|(name, count)| NameCount { name, count })
        .collect();
    let state = ctx.shared.load_full();
    let rules = rule_hits(&state, &ctx.store, since, until, 10);
    // 内存态比数据库准：刚封的还没落盘，已过期的可能还留着记录
    let banned = ctx.bans.active_count(now.max(0) as u64);

    Json(AttackOverview {
        generated_at: now,
        range,
        totals: AttackTotals {
            events,
            blocked,
            attack_ips,
            apps,
            banned,
        },
        series,
        kinds,
        actions,
        top_ips,
        top_apps,
        rules,
    })
    .into_response()
}

// ============================================================
// 防护报告
// ============================================================

#[derive(Deserialize)]
struct ReportsQuery {
    /// 回看天数，默认 30
    #[serde(default)]
    days: Option<i64>,
}

#[derive(Deserialize)]
struct ReportQuery {
    #[serde(default)]
    app: Option<String>,
}

#[derive(Serialize)]
struct ReportSummary {
    /// 报告 id 就是当天 00:00 的 Unix 时间戳
    id: i64,
    date: String,
    requests: u64,
    blocked: u64,
    events: usize,
    block_rate: f64,
}

#[derive(Serialize)]
struct ReportDetail {
    id: i64,
    date: String,
    app: Option<String>,
    generated_at: i64,
    totals: homewaf_store::TrafficTotals,
    block_rate: f64,
    four_xx_rate: f64,
    five_xx_rate: f64,
    /// 按小时拆分的请求 / 拦截趋势
    series: Vec<homewaf_store::TrafficPoint>,
    kinds: Vec<NameCount>,
    categories: Vec<CategoryCount>,
    acl_reasons: Vec<NameCount>,
    rules: Vec<NameCount>,
    top_ips: Vec<IpRow>,
    geo: geoip::GeoStats,
}

async fn list_reports(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Query(q): Query<ReportsQuery>,
) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }

    let days = q.days.unwrap_or(30).clamp(1, 365);
    let now = homewaf_acl::now_unix();
    let since = now - days * 86_400;

    let mut by_day: std::collections::BTreeMap<i64, ReportSummary> =
        std::collections::BTreeMap::new();
    for d in ctx.store.traffic_days(since, 400).unwrap_or_default() {
        let entry = by_day.entry(d.day).or_insert(ReportSummary {
            id: d.day,
            date: date_of(d.day),
            requests: 0,
            blocked: 0,
            events: 0,
            block_rate: 0.0,
        });
        entry.requests = d.requests;
        entry.blocked = d.blocked;
    }
    for (day, _kind, n) in ctx.store.daily_event_counts(since).unwrap_or_default() {
        let entry = by_day.entry(day).or_insert(ReportSummary {
            id: day,
            date: date_of(day),
            requests: 0,
            blocked: 0,
            events: 0,
            block_rate: 0.0,
        });
        entry.events += n;
    }

    let mut reports: Vec<ReportSummary> = by_day.into_values().collect();
    for r in &mut reports {
        r.block_rate = rate(r.blocked, r.requests);
    }
    reports.sort_by_key(|a| std::cmp::Reverse(a.id));

    Json(serde_json::json!({"reports": reports})).into_response()
}

/// 汇总某一天的报告数据。`day` 会向下对齐到本地自然日（UTC+8）。
fn build_report(
    ctx: &AdminState,
    day: i64,
    app: Option<&str>,
) -> Result<ReportDetail, homewaf_store::StoreError> {
    let day = homewaf_store::local_day_start(day);
    let until = day + 86_400;
    let totals = ctx.store.traffic_totals(day, until, app)?;
    let series = ctx.store.traffic_series(day, until, app, 3_600)?;
    let kinds: Vec<NameCount> = ctx
        .store
        .event_kind_counts(day, until, None)?
        .into_iter()
        .map(|(name, count)| NameCount { name, count })
        .collect();
    let state = ctx.shared.load_full();
    let categories = attack_categories(&state, &ctx.store, day, until);
    let acl_reasons = ctx
        .store
        .acl_reason_counts(day, until, 10)?
        .into_iter()
        .map(|(name, count)| NameCount { name, count })
        .collect();
    let rules = rule_hits(&state, &ctx.store, day, until, 10);
    let top = ctx.store.top_event_ips(day, until, None, 50)?;
    let top_ips = ip_rows(ctx, &top, day, until);
    let geo = with_dest(
        geo_stats_from(&ctx.geoip, &ctx.store.top_event_ips(day, until, None, 200)?),
        &ctx.store,
    );

    Ok(ReportDetail {
        id: day,
        date: date_of(day),
        app: app.map(str::to_string),
        generated_at: homewaf_acl::now_unix(),
        block_rate: rate(totals.blocked, totals.requests),
        four_xx_rate: rate(totals.status_4xx, totals.requests),
        five_xx_rate: rate(totals.status_5xx, totals.requests),
        totals,
        series,
        kinds,
        categories,
        acl_reasons,
        rules,
        top_ips,
        geo,
    })
}

async fn report_detail(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Path(day): Path<i64>,
    Query(q): Query<ReportQuery>,
) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }
    let app = norm_app(&q.app);
    match build_report(&ctx, day, app) {
        Ok(report) => Json(report).into_response(),
        Err(e) => internal(e).into_response(),
    }
}

/// 报告导出为 CSV，包含汇总、趋势、攻击类型、来源、规则与名单命中。
async fn report_csv(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Path(day): Path<i64>,
    Query(q): Query<ReportQuery>,
) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }
    let app = norm_app(&q.app);
    let Ok(r) = build_report(&ctx, day, app) else {
        return internal("生成报告失败").into_response();
    };

    let mut out = String::with_capacity(4_096);
    out.push('\u{feff}');
    out.push_str(&format!(
        "防护报告,{},{}\r\n\r\n",
        r.date,
        r.app.as_deref().unwrap_or("全部应用")
    ));
    out.push_str("指标,值\r\n");
    out.push_str(&format!("请求数,{}\r\n", r.totals.requests));
    out.push_str(&format!("页面浏览量,{}\r\n", r.totals.pv));
    out.push_str(&format!("独立 IP,{}\r\n", r.totals.unique_ips));
    out.push_str(&format!("独立访客,{}\r\n", r.totals.unique_visitors));
    out.push_str(&format!("拦截数,{}\r\n", r.totals.blocked));
    out.push_str(&format!("拦截率,{:.2}%\r\n", r.block_rate));
    out.push_str(&format!("4xx 数,{}\r\n", r.totals.status_4xx));
    out.push_str(&format!("4xx 率,{:.2}%\r\n", r.four_xx_rate));
    out.push_str(&format!("5xx 数,{}\r\n", r.totals.status_5xx));
    out.push_str(&format!("5xx 率,{:.2}%\r\n\r\n", r.five_xx_rate));

    out.push_str("小时,请求数,拦截数\r\n");
    for p in &r.series {
        out.push_str(&format!(
            "{},{},{}\r\n",
            format_local(p.ts),
            p.requests,
            p.blocked
        ));
    }
    out.push_str("\r\n");

    out.push_str("事件类型,数量\r\n");
    for k in &r.kinds {
        out.push_str(&format!("{},{}\r\n", csv_field(&k.name), k.count));
    }
    out.push_str("\r\n攻击类型,数量\r\n");
    for c in &r.categories {
        out.push_str(&format!("{},{}\r\n", csv_field(&c.name), c.count));
    }
    out.push_str("\r\n命中规则,数量\r\n");
    for x in &r.rules {
        out.push_str(&format!("{},{}\r\n", csv_field(&x.name), x.count));
    }
    out.push_str("\r\n名单/策略命中,数量\r\n");
    for x in &r.acl_reasons {
        out.push_str(&format!("{},{}\r\n", csv_field(&x.name), x.count));
    }
    out.push_str("\r\n来源 IP,事件数,国家,省市,城市\r\n");
    for row in &r.top_ips {
        let (country, region, city) = match &row.geo {
            Some(g) => (
                g.country.as_str(),
                format!("{} {}", g.province, g.city),
                g.city.as_str(),
            ),
            None => ("", String::new(), ""),
        };
        out.push_str(&format!(
            "{},{},{},{},{}\r\n",
            csv_field(&row.ip),
            row.count,
            csv_field(country),
            csv_field(region.trim()),
            csv_field(city),
        ));
    }

    let filename = format!("homewaf-report-{}.csv", r.date);
    (
        [
            (
                axum::http::header::CONTENT_TYPE,
                "text/csv; charset=utf-8".to_string(),
            ),
            (
                axum::http::header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{filename}\""),
            ),
            (axum::http::header::CACHE_CONTROL, "no-store".to_string()),
        ],
        out,
    )
        .into_response()
}

// ============================================================
// 防护大屏
// ============================================================

#[derive(Serialize)]
struct ScreenKpi {
    requests: u64,
    pv: u64,
    blocked: u64,
    unique_ips: u64,
    unique_visitors: u64,
    attack_ips: usize,
    block_rate: f64,
    /// 最近 60 秒平均每秒请求数
    qps: f64,
    /// 最近 60 秒峰值
    peak_qps: u32,
}

#[derive(Serialize)]
struct ScreenData {
    generated_at: i64,
    today: i64,
    kpi: ScreenKpi,
    /// 最近 60 秒每秒请求数
    ops: Vec<u32>,
    /// 最近 30 天请求 / 拦截趋势
    trend: Vec<homewaf_store::TrafficPoint>,
    /// 最近 30 天事件量趋势
    attack_trend: Vec<NameCount>,
    kinds: Vec<NameCount>,
    categories: Vec<CategoryCount>,
    blocked_rules: Vec<NameCount>,
    top_ips: Vec<IpRow>,
    /// 最近 24 小时访问来源地图
    geo: geoip::GeoStats,
    /// 最近 30 天攻击来源地图
    attack_geo: geoip::GeoStats,
    /// 最近事件（已带 IP 归属地 `geo`）
    recent: Vec<serde_json::Value>,
}

async fn screen(State(ctx): State<Ctx>, headers: HeaderMap) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }

    let now = homewaf_acl::now_unix();
    // 「今天」按本地自然日（UTC+8），否则凌晨 0~8 点看到的是昨天的数据
    let today = homewaf_store::local_day_start(now);
    let totals = ctx
        .store
        .traffic_totals(today, today + 86_400, None)
        .unwrap_or_default();

    // 实时 QPS 用最近 60 秒桶计算，不用瞬时单秒值，避免动画抖动
    let realtime = ctx.metrics.dashboard(60, None, now);
    let qps = if realtime.ops.is_empty() {
        0.0
    } else {
        realtime.ops.iter().map(|v| *v as f64).sum::<f64>() / realtime.ops.len() as f64
    };
    let peak_qps = realtime.ops.iter().copied().max().unwrap_or(0);

    let kinds: Vec<NameCount> = ctx
        .store
        .event_kind_counts(today, now + 1, None)
        .unwrap_or_default()
        .into_iter()
        .map(|(name, count)| NameCount { name, count })
        .collect();
    let attack_ips = ctx
        .store
        .event_ip_count(today, now + 1, Some("block"))
        .unwrap_or(0);

    let state = ctx.shared.load_full();
    let categories = attack_categories(&state, &ctx.store, today, now + 1);
    let blocked_rules = rule_hits(&state, &ctx.store, today, now + 1, 10);
    let top = ctx
        .store
        .top_event_ips(today, now + 1, None, 10)
        .unwrap_or_default();
    let top_ips = ip_rows(&ctx, &top, today, now + 1);

    let since_30d = now - 30 * 86_400;
    let trend = ctx
        .store
        .traffic_series(since_30d, now + 86_400, None, 86_400)
        .unwrap_or_default();
    let mut daily: std::collections::BTreeMap<i64, usize> = std::collections::BTreeMap::new();
    for (day, _kind, n) in ctx.store.daily_event_counts(since_30d).unwrap_or_default() {
        *daily.entry(day).or_insert(0) += n;
    }
    let attack_trend: Vec<NameCount> = daily
        .into_iter()
        .map(|(day, count)| NameCount {
            name: date_of(day),
            count,
        })
        .collect();

    // 访问来源取合并快照（24 小时），攻击来源取事件表（30 天）
    let geo = with_dest(
        ctx.geoip
            .resolve(&merged_traffic(&ctx, 86_400, None, now).ips),
        &ctx.store,
    );
    let attack_pairs = ctx
        .store
        .top_event_ips(since_30d, now + 1, Some("block"), 500)
        .unwrap_or_default();
    let attack_geo = with_dest(geo_stats_from(&ctx.geoip, &attack_pairs), &ctx.store);

    let recent = events_with_geo(
        &ctx,
        ctx.store
            .query_events(&homewaf_store::EventFilter {
                limit: 20,
                ..Default::default()
            })
            .map(|(events, _)| events)
            .unwrap_or_default(),
    );

    Json(ScreenData {
        generated_at: now,
        today,
        kpi: ScreenKpi {
            requests: totals.requests,
            pv: totals.pv,
            blocked: totals.blocked,
            unique_ips: totals.unique_ips,
            unique_visitors: totals.unique_visitors,
            attack_ips,
            block_rate: rate(totals.blocked, totals.requests),
            qps: (qps * 10.0).round() / 10.0,
            peak_qps,
        },
        ops: realtime.ops,
        trend,
        attack_trend,
        kinds,
        categories,
        blocked_rules,
        top_ips,
        geo,
        attack_geo,
        recent,
    })
    .into_response()
}

// ============================================================
// 应用
// ============================================================

// ============================================================
// 域名转发（vhost）：把「同端口多域名」的实时生效关系摊开给控制台
// ============================================================

/// 一条域名转发关系：Host → 应用 → 上游/目标 → 证书。
#[derive(Debug, Clone, Serialize)]
struct VhostEntry {
    host: String,
    /// 主域名 / 别名 / 通配子域 / 正则
    host_kind: String,
    app_id: String,
    app_name: String,
    enabled: bool,
    access_mode: String,
    tls_mode: String,
    /// 上游或目标摘要（域名专属上游优先）
    upstream: String,
    /// 应用默认上游（清空域名专属上游后回落到这里）
    default_upstream: String,
    /// 该域名是否配了自己的源站（false = 走应用默认上游）
    dedicated_upstream: bool,
    /// 该域名实际生效的监听端口（用于「新增转发」回填）
    listen_ports: Vec<u16>,
    /// 该域名握手时会用到的证书说明
    cert: String,
    cert_state: String,
    routes: usize,
}

#[derive(Debug, Serialize)]
struct VhostGroup {
    /// "80" / "443" / "8443" / "any"
    port: String,
    /// 静态 HTTP / 静态 HTTPS / 动态端口 / 任意端口
    kind: String,
    protocol: String,
    /// 同一动态端口混用 HTTPS 与纯 HTTP 时的提示
    tls_warning: Option<String>,
    /// 该端口上「监听端口留空」的应用也按 Host 可达的数量
    reachable_any: usize,
    /// 这些条目是否已展开进 `domains`（静态端口展开，动态端口只给计数）
    expanded_any: bool,
    domains: Vec<VhostEntry>,
}

#[derive(Debug, Serialize)]
struct VhostSummary {
    apps: usize,
    enabled_apps: usize,
    domains: usize,
    ports: usize,
    shared_ports: usize,
    max_domains_per_port: usize,
    cert_count: usize,
    has_sni: bool,
    http_listen: Vec<String>,
    tls_listen: Vec<String>,
}

#[derive(Debug, Serialize)]
struct VhostData {
    summary: VhostSummary,
    groups: Vec<VhostGroup>,
}

fn host_kind(domain: &str, is_primary: bool) -> String {
    if let Some(rest) = domain.strip_prefix("*.") {
        let _ = rest;
        "通配子域".to_string()
    } else if domain.starts_with('~') {
        "正则".to_string()
    } else if is_primary {
        "主域名".to_string()
    } else {
        "别名".to_string()
    }
}

fn upstream_label(app: &Application) -> String {
    match app.access_mode {
        homewaf_config::AccessMode::Static => {
            format!("静态目录 {}", app.static_site.root)
        }
        homewaf_config::AccessMode::Redirect => {
            format!("→ {}", app.redirect.target)
        }
        _ => app
            .upstreams
            .iter()
            .map(|u| match u.target() {
                Ok(t) => format!("{}://{}:{}", scheme_label(t.scheme), t.host, t.port),
                Err(_) => u.addr.clone(),
            })
            .collect::<Vec<_>>()
            .join(", "),
    }
}

fn scheme_label(s: homewaf_config::Scheme) -> &'static str {
    use homewaf_config::Scheme;
    match s {
        Scheme::Http => "http",
        Scheme::Https => "https",
        Scheme::Grpc => "grpc",
        Scheme::Ws => "ws",
        Scheme::Wss => "wss",
    }
}

fn access_label(m: homewaf_config::AccessMode) -> &'static str {
    use homewaf_config::AccessMode;
    match m {
        AccessMode::Proxy => "反向代理",
        AccessMode::Static => "静态站点",
        AccessMode::Redirect => "重定向",
    }
}

fn tls_label(m: homewaf_config::TlsMode) -> &'static str {
    use homewaf_config::TlsMode;
    match m {
        TlsMode::Auto => "自动(按域名)",
        TlsMode::Manual => "手动指定",
        TlsMode::Off => "关闭",
    }
}

/// 证书按域名匹配（与 `CertMap::resolve` 同样的精确 → 一级通配 → 默认优先级）。
fn cert_for_domain(domain: &str, certs: &[CertificateRow]) -> (String, String) {
    let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    // 精确
    for row in certs {
        if split_domains(&row.domains)
            .iter()
            .any(|x| x.trim().trim_end_matches('.').to_ascii_lowercase() == d)
        {
            return (row.name.clone(), "exact".to_string());
        }
    }
    // 一级通配
    if let Some(pos) = d.find('.') {
        let wildcard = format!("*{}", &d[pos..]);
        for row in certs {
            if split_domains(&row.domains)
                .iter()
                .any(|x| x.trim().trim_end_matches('.').to_ascii_lowercase() == wildcard)
            {
                return (row.name.clone(), "wildcard".to_string());
            }
        }
    }
    // 默认证书
    if let Some(row) = certs
        .iter()
        .find(|r| r.is_default && !r.key_pem.trim().is_empty())
    {
        return (format!("{}（默认）", row.name), "default".to_string());
    }
    if certs.iter().any(|r| !r.key_pem.trim().is_empty()) {
        return ("默认证书".to_string(), "default".to_string());
    }
    ("未配置".to_string(), "none".to_string())
}

/// 某个域名在该应用内的实际回源目标。
///
/// 优先级与运行时一致：**域名专属上游 > 应用默认上游**（路由专属上游按路径
/// 再细分，域名级展示看不出来，只给数量）。这让「同端口多域名各去各的源站」
/// 在控制台一眼可见，而不是所有域名都显示同一个默认上游。
fn domain_upstream_label(app: &Application, host: &str) -> (String, bool) {
    if !matches!(app.access_mode, homewaf_config::AccessMode::Proxy) {
        return (upstream_label(app), false);
    }
    let host_norm = host.trim().trim_end_matches('.').to_ascii_lowercase();
    let matched = app.domain_upstreams.iter().find(|rule| {
        rule.domains.iter().any(|d| {
            let d_norm = d.trim().trim_end_matches('.').to_ascii_lowercase();
            d_norm == host_norm
                || d_norm.strip_prefix("*.").is_some_and(|suffix| {
                    host_norm.ends_with(suffix) && {
                        // 一级通配：host 只比 suffix 多一段
                        let prefix = &host_norm[..host_norm.len() - suffix.len()];
                        prefix.ends_with('.') && !prefix[..prefix.len() - 1].contains('.')
                    }
                })
        })
    });

    match matched {
        Some(rule) if !rule.upstreams.is_empty() => (upstreams_label(&rule.upstreams), true),
        _ => (upstream_label(app), false),
    }
}

fn upstreams_label(upstreams: &[homewaf_config::Upstream]) -> String {
    upstreams
        .iter()
        .map(|u| match u.target() {
            Ok(t) => format!("{}://{}:{}", scheme_label(t.scheme), t.host, t.port),
            Err(_) => u.addr.clone(),
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// 构造一个应用的全部 Host 条目（主域名 + 别名）。
fn vhost_entries(app: &Application, certs: &[CertificateRow]) -> Vec<VhostEntry> {
    let mut hosts: Vec<(String, bool)> = vec![(app.domains.primary.clone(), true)];
    for alias in &app.domains.aliases {
        hosts.push((alias.clone(), false));
    }
    hosts
        .into_iter()
        .map(|(host, primary)| {
            let (cert, cert_state) = cert_for_domain(&host, certs);
            let (upstream, dedicated) = domain_upstream_label(app, &host);
            VhostEntry {
                host_kind: host_kind(&host, primary),
                host,
                app_id: app.id.clone(),
                app_name: app.name.clone(),
                enabled: app.enabled,
                access_mode: access_label(app.access_mode).to_string(),
                tls_mode: tls_label(app.tls.mode).to_string(),
                upstream,
                default_upstream: upstream_label(app),
                dedicated_upstream: dedicated,
                listen_ports: app.listen_ports.clone(),
                cert,
                cert_state,
                routes: app.routes.len(),
            }
        })
        .collect()
}

/// `GET /api/vhosts`：按端口分组展示域名转发关系。数据来自运行时状态，
/// 因此就是当前真正生效的路由（含热重载后的改动），不是配置文件快照。
async fn vhost_routes(State(ctx): State<Ctx>, headers: HeaderMap) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }

    let state = ctx.shared.load_full();
    let apps: Vec<Application> = state.router.apps().to_vec();
    let certs = ctx.store.list_certificates().unwrap_or_default();

    let http_ports: BTreeSet<u16> = ctx.listen.iter().filter_map(|a| addr_port(a)).collect();
    let tls_ports: BTreeSet<u16> = ctx.tls_listen.iter().filter_map(|a| addr_port(a)).collect();

    Json(build_vhost_data(
        &apps,
        &certs,
        &http_ports,
        &tls_ports,
        !state.tls_certs.is_empty(),
        &ctx.listen,
        &ctx.tls_listen,
    ))
    .into_response()
}

/// 纯函数：把应用列表 + 证书 + 监听端口聚合成控制台用的分组数据。
/// 抽出来便于单测覆盖「同端口多域名」「任意端口」「TLS 混用」等分支。
fn build_vhost_data(
    apps: &[Application],
    certs: &[CertificateRow],
    http_ports: &BTreeSet<u16>,
    tls_ports: &BTreeSet<u16>,
    has_sni: bool,
    http_listen: &[String],
    tls_listen: &[String],
) -> VhostData {
    // 分组：port -> 条目。显式声明端口的应用进对应组；
    // 未声明端口（任意端口）的应用单独进 "any" 组。
    let mut by_port: BTreeMap<u16, Vec<VhostEntry>> = BTreeMap::new();
    let mut any_entries: Vec<VhostEntry> = Vec::new();
    let mut enabled_apps = 0usize;

    for app in apps {
        if !app.enabled {
            continue;
        }
        enabled_apps += 1;
        let entries = vhost_entries(app, certs);
        if app.listen_ports.is_empty() {
            any_entries.extend(entries);
        } else {
            for &p in &app.listen_ports {
                by_port.entry(p).or_default().extend(entries.clone());
            }
        }
    }

    // 静态监听端口即使没有应用显式声明也要建组。
    // 「任意端口」应用在这些静态端口上确实可达，直接展开进组里，
    // 用户才能一眼看到「一个 :80 上挂了 N 个域名」；动态端口不展开，
    // 否则 12 应用 × 9 个声明端口会把页面刷屏。
    let any_count = any_entries.len();
    for &p in http_ports.iter().chain(tls_ports.iter()) {
        by_port
            .entry(p)
            .or_default()
            .extend(any_entries.iter().cloned());
    }

    let mut groups: Vec<VhostGroup> = Vec::new();
    for (p, mut domains) in by_port {
        // 未声明端口的应用在所有监听端口上都可达，标成「跟随任意端口」
        // 但不逐端口复制（否则 12 应用 × 9 端口会刷屏）。用一条提示代替。
        let is_static = http_ports.contains(&p) || tls_ports.contains(&p);
        let kind = if http_ports.contains(&p) && !tls_ports.contains(&p) {
            "静态 HTTP"
        } else if tls_ports.contains(&p) && !http_ports.contains(&p) {
            "静态 HTTPS"
        } else if is_static {
            "静态监听"
        } else {
            "动态端口"
        };

        // 协议只看「监听器怎么绑的」，不看应用 tls.mode：
        // 静态 80 上挂 tls.mode=auto 的应用很常见（auto 仅表示证书按域名自动匹配），
        // 这不等于 :80 跑 TLS；动态端口则由 app_declared_ports 按应用模式整体决定。
        let (has_tls, has_plain) = if is_static {
            (tls_ports.contains(&p), http_ports.contains(&p))
        } else {
            (
                domains.iter().any(|e| e.tls_mode != "关闭"),
                domains.iter().any(|e| e.tls_mode == "关闭"),
            )
        };
        let protocol = if has_tls && has_plain {
            "混合".to_string()
        } else if has_tls {
            "https".to_string()
        } else {
            "http".to_string()
        };
        let tls_warning = if !is_static && has_tls && has_plain {
            Some(format!(
                "端口 {p} 同时有 HTTPS 与纯 HTTP 应用，动态监听器按端口整体绑定 TLS，纯 HTTP 应用收不到明文请求"
            ))
        } else {
            None
        };

        domains.sort_by(|a, b| {
            a.app_id
                .cmp(&b.app_id)
                .then(a.host_kind.cmp(&b.host_kind))
                .then(a.host.cmp(&b.host))
        });
        groups.push(VhostGroup {
            port: p.to_string(),
            kind: kind.to_string(),
            protocol,
            tls_warning,
            // 只有静态端口展开了任意端口应用；动态端口给个计数提示即可
            reachable_any: any_count,
            expanded_any: is_static,
            domains,
        });
    }

    // 只有「完全没有静态监听端口」时才单独列「任意端口」组。
    // 有静态端口时，这些域名已经展开进各静态端口组了，再单列一遍就是同一批域名
    // 在页面上出现两次——用户看到的「同端口 N 域」会翻倍，反而更难读。
    let has_static = http_ports.iter().chain(tls_ports.iter()).next().is_some();
    if !any_entries.is_empty() && !has_static {
        any_entries.sort_by(|a, b| a.app_id.cmp(&b.app_id).then(a.host.cmp(&b.host)));
        groups.push(VhostGroup {
            port: "any".to_string(),
            kind: "任意端口".to_string(),
            protocol: "跟随监听".to_string(),
            tls_warning: None,
            reachable_any: 0,
            expanded_any: false,
            domains: any_entries,
        });
    }

    // 静态端口在前、按端口升序；"any" 放最后
    groups.sort_by_key(|g| {
        let order = if g.port == "any" { u32::MAX } else { 0 };
        let num = g.port.parse::<u32>().unwrap_or(0);
        (order, num)
    });

    let all_domain_count: usize = apps
        .iter()
        .filter(|a| a.enabled)
        .map(|a| 1 + a.domains.aliases.len())
        .sum();
    let shared_ports = groups
        .iter()
        .filter(|g| g.port != "any" && g.domains.len() > 1)
        .count();
    let max_domains_per_port = groups.iter().map(|g| g.domains.len()).max().unwrap_or(0);

    VhostData {
        summary: VhostSummary {
            apps: apps.len(),
            enabled_apps,
            domains: all_domain_count,
            ports: groups.iter().filter(|g| g.port != "any").count(),
            shared_ports,
            max_domains_per_port,
            cert_count: certs.len(),
            has_sni,
            http_listen: http_listen.to_vec(),
            tls_listen: tls_listen.to_vec(),
        },
        groups,
    }
}

/// `POST /api/vhosts/forward`：给一个域名设置转发目标。
///
/// **运营视角的接口**：只要求「域名」和「转发到」两个字段。运营不需要知道
/// 应用、别名、监听端口这些内部概念——
///
/// - 域名已属于某个应用 → 就改那个应用的这条域名映射；
/// - 域名还没被任何应用接管 → 自动建一个应用（id 由域名生成）把它接进来，
///   并同时设成应用默认上游，保证只有一个域名时也立刻可用；
/// - `upstream` 为空 → 取消该域名的专属源站，回落到应用默认上游。
///
/// 之所以允许自动建应用：让运营为了「配一个转发」先去理解应用模型、加别名、
/// 再回来配映射，是把内部结构强加给使用者。这里把这三步压成一步。
#[derive(Debug, serde::Deserialize)]
struct DomainForwardReq {
    /// 归属应用。留空时按域名自动定位或自动创建。
    #[serde(default)]
    app_id: String,
    host: String,
    /// `地址:端口` / `http://地址:端口`；空字符串 = 删除域名专属源站
    #[serde(default)]
    upstream: String,
    /// 这个域名从哪些端口进来；空 = 任意端口（跟随全局监听）
    #[serde(default)]
    listen_ports: Vec<u16>,
}

/// 从域名生成应用 id：只保留小写字母数字与横线。
///
/// `apiproxy.niao.fun` → `apiproxy-niao-fun`。冲突时调用方会加后缀。
fn app_id_from_host(host: &str) -> String {
    let mut id: String = host
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    // 压掉连续横线并去掉首尾横线：应用 id 的校验规则不接受这些
    while id.contains("--") {
        id = id.replace("--", "-");
    }
    let id = id.trim_matches('-').to_string();
    if id.is_empty() {
        "site".to_string()
    } else {
        id
    }
}

async fn set_domain_forward(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Json(req): Json<DomainForwardReq>,
) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }

    let host = req.host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return (StatusCode::BAD_REQUEST, "域名不能为空").into_response();
    }
    if let Err(e) = homewaf_config::validate_domain(&host) {
        return (
            StatusCode::BAD_REQUEST,
            format!("域名 `{host}` 不合法：{e}"),
        )
            .into_response();
    }

    let spec = req.upstream.trim();
    let parsed = if spec.is_empty() {
        None
    } else {
        match parse_upstream_spec(spec) {
            Some(u) => Some(u),
            None => {
                return (
                    StatusCode::BAD_REQUEST,
                    format!("转发地址 `{spec}` 格式不对，应为 地址:端口 或 http://地址:端口"),
                )
                    .into_response()
            }
        }
    };

    let mut apps: Vec<Application> = match ctx.store.list_applications() {
        Ok(a) => a,
        Err(e) => return internal(e).into_response(),
    };

    // 1) 定位应用：显式指定 > 该域名已归属的应用 > 新建
    let explicit = req.app_id.trim();
    let index = if explicit.is_empty() {
        apps.iter().position(|a| {
            std::iter::once(&a.domains.primary)
                .chain(a.domains.aliases.iter())
                .any(|d| d.trim().trim_end_matches('.').eq_ignore_ascii_case(&host))
        })
    } else {
        match apps.iter().position(|a| a.id == explicit) {
            Some(i) => Some(i),
            None => {
                return (StatusCode::NOT_FOUND, format!("应用 {explicit} 不存在")).into_response()
            }
        }
    };

    let mut created = false;
    let index = match index {
        Some(i) => i,
        None => {
            // 新建应用：域名作主域名，转发地址同时作为应用默认上游，
            // 这样即使只有这一个域名，请求也能直接回源。
            let base = app_id_from_host(&host);
            let taken: std::collections::HashSet<&str> =
                apps.iter().map(|a| a.id.as_str()).collect();
            let mut id = base.clone();
            let mut n = 2;
            while taken.contains(id.as_str()) {
                id = format!("{base}-{n}");
                n += 1;
            }
            apps.push(Application {
                id,
                name: host.clone(),
                enabled: true,
                domains: homewaf_config::Domains {
                    primary: host.clone(),
                    aliases: Vec::new(),
                },
                listen_ports: Vec::new(),
                upstreams: parsed.clone().into_iter().collect(),
                domain_upstreams: Vec::new(),
                routes: Vec::new(),
                tls: Default::default(),
                policy: Default::default(),
                lb: Default::default(),
                timeouts: Default::default(),
                health_check: Default::default(),
                retry: Default::default(),
                headers: Default::default(),
                websocket: false,
                expires_at: None,
                description: String::new(),
                group: String::new(),
                access_mode: homewaf_config::AccessMode::Proxy,
                static_site: Default::default(),
                redirect: Default::default(),
                features: Default::default(),
                tamper: Default::default(),
            });
            created = true;
            apps.len() - 1
        }
    };

    let app = &mut apps[index];
    let app_id = app.id.clone();

    // 2) 域名归到这个应用下：不是主域名就补进别名
    let is_primary = app
        .domains
        .primary
        .trim()
        .trim_end_matches('.')
        .eq_ignore_ascii_case(&host);
    if !is_primary {
        let already = app
            .domains
            .aliases
            .iter()
            .any(|d| d.trim().trim_end_matches('.').eq_ignore_ascii_case(&host));
        if !already {
            if app.domains.aliases.len() >= 10 {
                return (
                    StatusCode::BAD_REQUEST,
                    format!("应用 {app_id} 的别名域名已达上限（10 个）"),
                )
                    .into_response();
            }
            app.domains.aliases.push(host.clone());
        }
    }

    // 3) 写域名级上游：先摘掉该域名的旧规则，再按需写入新的一条
    for rule in app.domain_upstreams.iter_mut() {
        rule.domains
            .retain(|d| !d.trim().trim_end_matches('.').eq_ignore_ascii_case(&host));
    }
    app.domain_upstreams.retain(|r| !r.domains.is_empty());

    if let Some(up) = parsed.clone() {
        // 应用只有这一个域名时，直接写默认上游：
        // 少一层 domain_upstreams，配置和界面上都不会出现「专属/默认」两条一样的记录。
        let single = app.domains.aliases.is_empty();
        if single {
            app.upstreams = vec![up];
        } else {
            // 应用还没有默认上游时顺手补上，否则清空该域名映射会变成没有源站
            if app.upstreams.is_empty() {
                app.upstreams = vec![up.clone()];
            }
            app.domain_upstreams.push(homewaf_config::DomainUpstream {
                domains: vec![host.clone()],
                upstreams: vec![up],
            });
        }
    }

    // 4) 监听端口：显式给了就覆盖（一个域名一条规则，运营填什么就是什么）
    if !req.listen_ports.is_empty() {
        app.listen_ports = req.listen_ports.clone();
    }

    if let Err(e) = validate_app(&ctx, app) {
        return (StatusCode::BAD_REQUEST, e).into_response();
    }

    let now = homewaf_acl::now_unix();
    let snapshot = app.clone();
    if let Err(e) = ctx.store.upsert_application(
        &app_id,
        &snapshot.domains.primary,
        snapshot.enabled,
        &snapshot,
        now,
    ) {
        return internal(e).into_response();
    }

    let ctx2 = AdminState {
        store: ctx.store.clone(),
        shared: ctx.shared.clone(),
        bans: ctx.bans.clone(),
        allow_regex: ctx.allow_regex,
        geoip: ctx.geoip.clone(),
        metrics: ctx.metrics.clone(),
        sessions: ctx.sessions.clone(),
        login_failures: ctx.login_failures.clone(),
        totp_last: ctx.totp_last.clone(),
        log_dir: ctx.log_dir.clone(),
        data_dir: ctx.data_dir.clone(),
        started_at: ctx.started_at,
        listen: ctx.listen.clone(),
        tls_listen: ctx.tls_listen.clone(),
        admin_addr: ctx.admin_addr.clone(),
    };
    let rollback_app = snapshot.clone();
    match tokio::task::spawn_blocking(move || reload_state_sync(&ctx2, false)).await {
        Ok(Ok(())) => Json(serde_json::json!({
            "ok": true,
            "app_id": app_id,
            "host": host,
            "upstream": spec,
            "removed": spec.is_empty(),
            "created": created,
        }))
        .into_response(),
        Ok(Err(e)) => {
            // 回滚：新建的应用直接删掉，已有的恢复旧内容
            let _ = if created {
                ctx.store.delete_application(&app_id).map(|_| ())
            } else {
                ctx.store.upsert_application(
                    &rollback_app.id,
                    &rollback_app.domains.primary,
                    rollback_app.enabled,
                    &rollback_app,
                    now,
                )
            };
            let _ = reload_state(&ctx);
            (StatusCode::BAD_REQUEST, format!("配置无效，已回滚：{e}")).into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("重载任务异常：{e}"),
        )
            .into_response(),
    }
}

/// `POST /api/vhosts/forward/delete`：把一个域名从 WAF 上摘掉。
///
/// 语义按运营的理解来：这个域名不再转发。
/// - 应用只有这一个域名 → 删掉整个应用（否则会留下一个没有域名的空壳）；
/// - 应用还有别的域名 → 从别名里摘掉，并清掉它的专属上游；
///   如果摘的是主域名，把第一个别名提升为主域名。
#[derive(Debug, serde::Deserialize)]
struct DomainRemoveReq {
    host: String,
}

async fn delete_domain_forward(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Json(req): Json<DomainRemoveReq>,
) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }
    let host = req.host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return (StatusCode::BAD_REQUEST, "域名不能为空").into_response();
    }

    let apps: Vec<Application> = match ctx.store.list_applications() {
        Ok(a) => a,
        Err(e) => return internal(e).into_response(),
    };
    let Some(mut app) = apps.into_iter().find(|a| {
        std::iter::once(&a.domains.primary)
            .chain(a.domains.aliases.iter())
            .any(|d| d.trim().trim_end_matches('.').eq_ignore_ascii_case(&host))
    }) else {
        return (StatusCode::NOT_FOUND, format!("域名 {host} 没有接入")).into_response();
    };

    let now = homewaf_acl::now_unix();
    let app_id = app.id.clone();
    let remove_whole_app = app.domains.aliases.is_empty();

    if remove_whole_app {
        if let Err(e) = ctx.store.delete_application(&app_id) {
            return internal(e).into_response();
        }
    } else {
        let is_primary = app
            .domains
            .primary
            .trim()
            .trim_end_matches('.')
            .eq_ignore_ascii_case(&host);
        app.domains
            .aliases
            .retain(|d| !d.trim().trim_end_matches('.').eq_ignore_ascii_case(&host));
        if is_primary {
            // 主域名被摘掉：提升第一个别名，避免应用变成没有主域名的非法配置
            if let Some(next) = app.domains.aliases.first().cloned() {
                app.domains.aliases.retain(|d| d != &next);
                app.domains.primary = next;
            }
        }
        for rule in app.domain_upstreams.iter_mut() {
            rule.domains
                .retain(|d| !d.trim().trim_end_matches('.').eq_ignore_ascii_case(&host));
        }
        app.domain_upstreams.retain(|r| !r.domains.is_empty());

        if let Err(e) =
            ctx.store
                .upsert_application(&app.id, &app.domains.primary, app.enabled, &app, now)
        {
            return internal(e).into_response();
        }
    }

    match reload_state(&ctx) {
        Ok(()) => Json(serde_json::json!({
            "ok": true,
            "host": host,
            "app_deleted": remove_whole_app,
            "app_id": app_id,
        }))
        .into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, format!("配置无效：{e}")).into_response(),
    }
}

/// 解析 `地址:端口` / `http://地址:端口` / `https://地址:端口` 简写。
///
/// 控制台里让用户填一行字符串比开一张六列表格现实得多；这里把简写还原成
/// 完整 `Upstream`。IPv6 用方括号（`[::1]:8080`）。
fn parse_upstream_spec(spec: &str) -> Option<homewaf_config::Upstream> {
    let spec = spec.trim();
    if spec.is_empty() {
        return None;
    }
    let (scheme, rest) = match spec.split_once("://") {
        Some((s, r)) => {
            let scheme = match s.to_ascii_lowercase().as_str() {
                "http" => homewaf_config::Scheme::Http,
                "https" => homewaf_config::Scheme::Https,
                "grpc" => homewaf_config::Scheme::Grpc,
                "ws" => homewaf_config::Scheme::Ws,
                "wss" => homewaf_config::Scheme::Wss,
                _ => return None,
            };
            (scheme, r.trim_end_matches('/'))
        }
        None => (homewaf_config::Scheme::Http, spec),
    };

    // IPv6 字面量：host 由方括号包住，端口在括号之后
    let (addr, port) = if let Some(rest6) = rest.strip_prefix('[') {
        let end = rest6.find(']')?;
        let host = &rest6[..end];
        let tail = &rest6[end + 1..];
        let port = tail.strip_prefix(':').and_then(|p| p.parse::<u16>().ok());
        (host.to_string(), port)
    } else {
        match rest.rsplit_once(':') {
            Some((host, port)) => match port.parse::<u16>() {
                Ok(p) => (host.to_string(), Some(p)),
                Err(_) => (rest.to_string(), None),
            },
            None => (rest.to_string(), None),
        }
    };

    if addr.trim().is_empty() {
        return None;
    }
    Some(homewaf_config::Upstream {
        addr,
        port,
        scheme,
        weight: 1,
        backup: false,
        max_conns: 128,
        tls: None,
    })
}

async fn list_apps(State(ctx): State<Ctx>, headers: HeaderMap) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }
    match ctx.store.list_applications::<Application>() {
        Ok(apps) => Json(apps).into_response(),
        Err(e) => internal(e).into_response(),
    }
}

/// 单个应用详情：完整配置 + 上游健康状态 + 最近 24 小时概况。
async fn get_app(State(ctx): State<Ctx>, headers: HeaderMap, Path(id): Path<String>) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }

    let apps: Vec<Application> = match ctx.store.list_applications() {
        Ok(apps) => apps,
        Err(e) => return internal(e).into_response(),
    };
    let Some((index, app)) = apps
        .iter()
        .enumerate()
        .find(|(_, a)| a.id == id)
        .map(|(i, a)| (i, a.clone()))
    else {
        return (StatusCode::NOT_FOUND, "应用不存在").into_response();
    };

    let runtime = ctx.shared.load_full();
    let health = runtime.pool.health_for_app(index);
    let health: Vec<_> = app
        .upstreams
        .iter()
        .enumerate()
        .map(|(i, u)| {
            serde_json::json!({
                "addr": u.addr,
                "healthy": health.get(i).map(|h| h.1).unwrap_or(true),
            })
        })
        .collect();

    let now = homewaf_acl::now_unix();
    let dashboard = merged_traffic(&ctx, 86_400, Some(&app.id), now);
    let stats = serde_json::json!({
        "requests": dashboard.requests,
        "blocked": dashboard.blocked,
        "attack_ips": dashboard.attack_ips,
        "unique_ips": dashboard.unique_ips,
    });

    Json(serde_json::json!({
        "app": app,
        "health": health,
        "stats": stats,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct EnabledInput {
    enabled: bool,
}

/// 启停应用。列表里的开关直接调这个接口，不必整份配置回传。
async fn set_app_enabled(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<EnabledInput>,
) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }
    let mut app: Application = match ctx
        .store
        .list_applications::<Application>()
        .map(|apps| apps.into_iter().find(|a| a.id == id))
    {
        Ok(Some(app)) => app,
        Ok(None) => return (StatusCode::NOT_FOUND, "应用不存在").into_response(),
        Err(e) => return internal(e).into_response(),
    };
    app.enabled = input.enabled;

    let now = homewaf_acl::now_unix();
    if let Err(e) =
        ctx.store
            .upsert_application(&app.id, &app.domains.primary, app.enabled, &app, now)
    {
        return internal(e).into_response();
    }
    match reload_state(&ctx) {
        Ok(()) => Json(serde_json::json!({"ok": true, "enabled": app.enabled})).into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            format!("已写入数据库，但重载失败：{e}"),
        )
            .into_response(),
    }
}

/// 应用级快捷开关（攻击防护 / CC 防护 / BOT 防护）。列表卡片直接调这个接口切换，
/// 不必整份应用配置回传。
async fn set_app_features(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(features): Json<homewaf_config::AppFeatures>,
) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }
    let mut app: Application = match ctx
        .store
        .list_applications::<Application>()
        .map(|apps| apps.into_iter().find(|a| a.id == id))
    {
        Ok(Some(app)) => app,
        Ok(None) => return (StatusCode::NOT_FOUND, "应用不存在").into_response(),
        Err(e) => return internal(e).into_response(),
    };
    app.features = features;

    let now = homewaf_acl::now_unix();
    if let Err(e) =
        ctx.store
            .upsert_application(&app.id, &app.domains.primary, app.enabled, &app, now)
    {
        return internal(e).into_response();
    }
    match reload_state(&ctx) {
        Ok(()) => Json(serde_json::json!({"ok": true, "features": app.features})).into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            format!("已写入数据库，但重载失败：{e}"),
        )
            .into_response(),
    }
}

fn find_app(ctx: &AdminState, id: &str) -> Result<Application, ApiError> {
    match ctx.store.list_applications::<Application>() {
        Ok(apps) => apps
            .into_iter()
            .find(|a| a.id == id)
            .ok_or_else(|| (StatusCode::NOT_FOUND, "应用不存在".to_string())),
        Err(e) => Err(internal(e)),
    }
}

/// 应用防篡改状态：配置、基线文件数与实际保护目录。
async fn get_app_tamper(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }
    let app = match find_app(&ctx, &id) {
        Ok(app) => app,
        Err(e) => return e.into_response(),
    };
    let baseline = match ctx.store.tamper_baseline_count(&id) {
        Ok(n) => n,
        Err(e) => return internal(e).into_response(),
    };
    let roots: Vec<String> = homewaf_proxy::tamper::protected_roots(&app)
        .iter()
        .map(|p| p.display().to_string())
        .collect();
    Json(serde_json::json!({
        "app": id,
        "enabled": app.tamper.enabled,
        "paths": app.tamper.paths,
        "action": app.tamper.action,
        "baseline": baseline,
        "roots": roots,
        "live_check": matches!(app.access_mode, homewaf_config::AccessMode::Static),
    }))
    .into_response()
}

/// 扫描受保护目录并重建基线。
async fn build_app_tamper_baseline(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }
    let app = match find_app(&ctx, &id) {
        Ok(app) => app,
        Err(e) => return e.into_response(),
    };
    let (entries, scan) = match homewaf_proxy::tamper::build_baseline(&app) {
        Ok(v) => v,
        Err(e) => return (StatusCode::BAD_REQUEST, e).into_response(),
    };
    if let Err(e) = ctx
        .store
        .replace_tamper_baseline(&id, &entries, homewaf_acl::now_unix())
    {
        return internal(e).into_response();
    }
    if let Err(e) = reload_state(&ctx) {
        return (
            StatusCode::BAD_REQUEST,
            format!("基线已保存，但热重载失败：{e}"),
        )
            .into_response();
    }
    Json(serde_json::json!({
        "ok": true,
        "baseline": entries.len(),
        "files": scan.files,
        "skipped": scan.skipped,
    }))
    .into_response()
}

/// 与基线对比，返回被修改 / 新增 / 删除的文件，并记录事件。
async fn scan_app_tamper(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }
    let app = match find_app(&ctx, &id) {
        Ok(app) => app,
        Err(e) => return e.into_response(),
    };
    let rows = match ctx.store.tamper_baseline(&id) {
        Ok(rows) if !rows.is_empty() => rows,
        Ok(_) => {
            return (StatusCode::BAD_REQUEST, "尚未建立基线，请先建立基线").into_response();
        }
        Err(e) => return internal(e).into_response(),
    };
    let baseline = homewaf_proxy::tamper::TamperBaseline::from_rows(&rows);
    let scan = match homewaf_proxy::tamper::scan_changes(&app, &baseline) {
        Ok(scan) => scan,
        Err(e) => return (StatusCode::BAD_REQUEST, e).into_response(),
    };

    let action = match app.tamper.action {
        homewaf_config::TamperAction::Block => "block",
        homewaf_config::TamperAction::Log => "log",
    };
    for change in &scan.changes {
        if !homewaf_proxy::tamper::should_record(&id, &change.path) {
            continue;
        }
        let event = homewaf_store::Event::new(
            homewaf_acl::now_unix(),
            homewaf_store::EventKind::Detect,
            "",
        )
        .with_app(id.clone())
        .with_path(change.path.clone())
        .with_rules(format!("tamper-{}", change.kind))
        .with_score(100)
        .with_action(action.to_string());
        if let Err(e) = ctx.store.insert_event(&event) {
            tracing::warn!(error = %e, "写入防篡改扫描事件失败");
        }
    }

    if !scan.changes.is_empty() {
        record_audit(
            &ctx,
            "system",
            "",
            "tamper_alert",
            &id,
            "denied",
            &format!("检测到 {} 处文件变动", scan.changes.len()),
        );
        notify::send_async(
            ctx.store.clone(),
            notify::Severity::Critical,
            "tamper",
            format!("网页防篡改告警：{id}"),
            format!("手动扫描检测到 {} 处文件变动", scan.changes.len()),
        );
    }

    Json(scan).into_response()
}

async fn upsert_app(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Json(mut app): Json<Application>,
) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }

    // 新建（前端 blankApp 传空 id）时由后端生成全局唯一、单调自增的应用 ID。
    // 之前让用户手填 id，填重了 `ON CONFLICT(id) DO UPDATE` 会静默覆盖已有应用——
    // 数据被悄悄改写比报错更糟。现在空 id 走自增，从根上消除撞库覆盖；
    // 非空 id 视为编辑已有应用，保留显式更新能力。
    app.id = app.id.trim().to_string();
    if app.id.is_empty() {
        let existing: Vec<Application> = ctx.store.list_applications().unwrap_or_default();
        let mut n = existing.len() as u64 + 1;
        let taken: std::collections::HashSet<&str> =
            existing.iter().map(|a| a.id.as_str()).collect();
        // `app-{n}` 已被占（例如删过旧应用后 n 回退撞车）就一直往上找到空位，
        // 保证生成的 id 绝不与现存应用冲突。
        while taken.contains(format!("app-{n}").as_str()) {
            n += 1;
        }
        app.id = format!("app-{n}");
    }

    // 先做完整校验再落库。写进去再校验的话，坏数据会留在库里，
    // 下次启动直接起不来。
    if let Err(e) = validate_app(&ctx, &app) {
        return (StatusCode::BAD_REQUEST, e).into_response();
    }

    let now = homewaf_acl::now_unix();
    // 回滚用的旧快照：reload 失败说明这份配置会让整体加载不了，
    // 留在库里会污染后续每一次热重载，必须恢复原状。
    let previous = ctx
        .store
        .list_applications::<Application>()
        .ok()
        .and_then(|list| list.into_iter().find(|a| a.id == app.id));

    if let Err(e) =
        ctx.store
            .upsert_application(&app.id, &app.domains.primary, app.enabled, &app, now)
    {
        return internal(e).into_response();
    }

    // 关键路径：同步重建一次以"校验并生效"，但放到 blocking 线程跑，
    // 不在 async worker 上卡别的请求。`force=false` 走规则包缓存，
    // 校验阶段不触发网络拉取，只在缓存过期时才更新——保存要快。
    // 失败时 `reload_state_sync` 不会替换运行态，这里负责把库里的脏数据回滚掉。
    let ctx2 = AdminState {
        store: ctx.store.clone(),
        shared: ctx.shared.clone(),
        bans: ctx.bans.clone(),
        allow_regex: ctx.allow_regex,
        geoip: ctx.geoip.clone(),
        metrics: ctx.metrics.clone(),
        sessions: ctx.sessions.clone(),
        login_failures: ctx.login_failures.clone(),
        totp_last: ctx.totp_last.clone(),
        log_dir: ctx.log_dir.clone(),
        data_dir: ctx.data_dir.clone(),
        started_at: ctx.started_at,
        listen: ctx.listen.clone(),
        tls_listen: ctx.tls_listen.clone(),
        admin_addr: ctx.admin_addr.clone(),
    };
    let app_id = app.id.clone();
    match tokio::task::spawn_blocking(move || reload_state_sync(&ctx2, false)).await {
        Ok(Ok(())) => {
            Json(serde_json::json!({"ok": true, "id": app.id, "created": previous.is_none()}))
                .into_response()
        }
        Ok(Err(e)) => {
            let rollback = match previous {
                Some(prev) => ctx.store.upsert_application(
                    &prev.id,
                    &prev.domains.primary,
                    prev.enabled,
                    &prev,
                    now,
                ),
                None => ctx.store.delete_application(&app_id).map(|_| ()),
            };
            // 回滚后再在后台重载一次，把运行态拉回可用配置（不阻塞响应）。
            let _ = reload_state(&ctx);
            let mut msg = format!("配置无效，已回滚：{e}");
            if let Err(re) = rollback {
                msg.push_str(&format!("；回滚失败：{re}"));
            }
            (StatusCode::BAD_REQUEST, msg).into_response()
        }
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("重载任务异常：{e}"),
        )
            .into_response(),
    }
}

/// 从监听地址里取端口（`[::]:80` / `0.0.0.0:443`）。
fn addr_port(addr: &str) -> Option<u16> {
    if let Some(rest) = addr.strip_prefix('[') {
        let end = rest.find(']')?;
        return rest[end + 1..].strip_prefix(':')?.parse().ok();
    }
    addr.rsplit_once(':')?.1.parse().ok()
}

/// 解析 `/proc/net/tcp` / `/proc/net/tcp6` 中处于 LISTEN（状态 0A）的本地端口。
fn parse_proc_listen(text: &str) -> std::collections::HashSet<u16> {
    let mut out = std::collections::HashSet::new();
    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 || cols[3] != "0A" {
            continue;
        }
        if let Some((_, hex)) = cols[1].rsplit_once(':') {
            if let Ok(port) = u16::from_str_radix(hex, 16) {
                out.insert(port);
            }
        }
    }
    out
}

/// 主机上已被进程监听的端口。
///
/// 只读 Linux 的 /proc；其他平台返回空集合，避免本地开发被误报拦住。
fn os_listen_ports() -> std::collections::HashSet<u16> {
    let mut out = std::collections::HashSet::new();
    for path in ["/proc/net/tcp", "/proc/net/tcp6"] {
        if let Ok(text) = std::fs::read_to_string(path) {
            out.extend(parse_proc_listen(&text));
        }
    }
    out
}

/// 校验应用要监听的端口是否可用。
///
/// 规则：
/// - 80/443 这类**静态监听端口**是程序内置的默认端口，所有应用共享，重复声明不算冲突；
/// - 管理面端口不能被应用占用；
/// - 其他应用声明过的动态端口：TLS 模式一致就可共享（同一个监听器按 Host/SNI
///   分流多个域名），模式不一致要拒绝——动态端口按端口整体绑定 TLS，混用必有一方连不上；
/// - 其余端口：被系统其他进程占着的，保存时就拒绝并提示，
///   而不是等运行时绑不上、流量悄悄进不来。
///
/// `other_apps` 的值是该端口上已有的 `(应用 id, 是否需要 TLS)` 列表。
/// 共享端口的判定必须先于 `os_ports`：本进程已经为该端口起了动态监听器，
/// `/proc` 里会显示成"被占用"，那时不能把同 WAF 的新应用误判成外部进程。
fn check_listen_ports(
    ports: &[u16],
    reserved: &std::collections::HashSet<u16>,
    admin_port: Option<u16>,
    other_apps: &std::collections::HashMap<u16, Vec<(String, bool)>>,
    own_previous: &std::collections::HashSet<u16>,
    os_ports: &std::collections::HashSet<u16>,
    needs_tls: bool,
) -> Result<(), String> {
    for &port in ports {
        if Some(port) == admin_port {
            return Err(format!("端口 {port} 是管理面端口，不能作为应用监听端口"));
        }
        if reserved.contains(&port) {
            continue;
        }
        if let Some(owners) = other_apps.get(&port) {
            if let Some((owner, other_tls)) = owners.iter().find(|(_, tls)| *tls != needs_tls) {
                let mode = if *other_tls { "HTTPS" } else { "纯 HTTP" };
                let mine = if needs_tls { "HTTPS" } else { "纯 HTTP" };
                return Err(format!(
                    "端口 {port} 已由应用 `{owner}` 以 {mode} 模式占用，与本应用的 {mine} 模式不一致；\
                     动态端口按端口整体绑定 TLS，请统一 tls.mode 或换一个端口"
                ));
            }
            // TLS 模式一致：这是同一端口上的多域名复用，按 Host/SNI 分流即可。
            // 直接放行，跳过后面的系统端口检查（该端口正是本 WAF 自己监听的）。
            continue;
        }
        // 本应用原先声明的端口仍握在自己手里（动态监听不做热卸载），更新时不算冲突
        if own_previous.contains(&port) {
            continue;
        }
        if os_ports.contains(&port) {
            return Err(format!("端口 {port} 已被系统其他进程占用，请换一个端口"));
        }
    }
    Ok(())
}

/// 校验一个待写入的应用。
fn validate_app(ctx: &AdminState, app: &Application) -> Result<(), String> {
    let id = app.id.trim();
    if id.is_empty() {
        return Err("ID 不能为空".into());
    }
    if !id
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        return Err("ID 只能包含小写字母、数字和横线".into());
    }
    if id.starts_with('-') || id.ends_with('-') {
        return Err("ID 不能以横线开头或结尾".into());
    }

    homewaf_config::validate_domain(&app.domains.primary)
        .map_err(|e| format!("主域名非法：{e}"))?;

    if app.domains.aliases.len() > 10 {
        return Err("别名域名最多 10 个".into());
    }
    for (i, alias) in app.domains.aliases.iter().enumerate() {
        homewaf_config::validate_domain(alias).map_err(|e| format!("别名 {} 非法：{e}", i + 1))?;
    }

    if app.listen_ports.contains(&0) {
        return Err("监听端口不能为 0".into());
    }

    // 域名级上游：允许同一应用内不同域名各自回源，但域名必须属于该应用，
    // 且不能重复写（重复时先出现的生效，后写的静默失效比报错更糟）。
    let own_domains: std::collections::HashSet<String> = std::iter::once(&app.domains.primary)
        .chain(app.domains.aliases.iter())
        .map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase())
        .collect();
    let mut seen_du: std::collections::HashMap<String, usize> = Default::default();
    for (i, rule) in app.domain_upstreams.iter().enumerate() {
        if rule.domains.is_empty() {
            return Err(format!("域名级上游 {} 至少要写一个域名", i + 1));
        }
        for (j, domain) in rule.domains.iter().enumerate() {
            homewaf_config::validate_domain(domain)
                .map_err(|e| format!("域名级上游 {} 的域名 {} 非法：{e}", i + 1, j + 1))?;
            let key = domain.trim().trim_end_matches('.').to_ascii_lowercase();
            if !own_domains.contains(&key) {
                return Err(format!(
                    "域名 `{domain}` 不在该应用的主域名/别名里，请先把它加到别名域名"
                ));
            }
            if let Some(prev) = seen_du.insert(key, i) {
                return Err(format!(
                    "域名 `{domain}` 在域名级上游 {} 与 {} 里重复",
                    prev + 1,
                    i + 1
                ));
            }
        }
        for (j, u) in rule.upstreams.iter().enumerate() {
            if u.addr.trim().is_empty() {
                return Err(format!(
                    "域名级上游 {} 的第 {} 个上游地址不能为空",
                    i + 1,
                    j + 1
                ));
            }
            if u.port == Some(0) {
                return Err(format!(
                    "域名级上游 {} 的第 {} 个上游端口不能为 0",
                    i + 1,
                    j + 1
                ));
            }
            if homewaf_config::looks_like_broken_ip(&u.addr) {
                return Err(format!(
                    "域名级上游 {} 的第 {} 个地址 `{}` 看起来像 IP 但格式不对（多段或超范围），请检查",
                    i + 1,
                    j + 1,
                    u.addr
                ));
            }
        }
    }

    match app.access_mode {
        homewaf_config::AccessMode::Proxy => {
            if app.upstreams.is_empty() {
                return Err("反向代理应用至少需要一个上游".into());
            }
            for (i, u) in app.upstreams.iter().enumerate() {
                if u.addr.trim().is_empty() {
                    return Err(format!("上游 {} 的地址不能为空", i + 1));
                }
                if u.port == Some(0) {
                    return Err(format!("上游 {} 的端口不能为 0", i + 1));
                }
            }
        }
        homewaf_config::AccessMode::Static => {
            if app.static_site.root.trim().is_empty() {
                return Err("静态站点必须填写根目录".into());
            }
            let root = std::path::Path::new(app.static_site.root.trim());
            if !root.is_dir() {
                return Err(format!(
                    "静态站点根目录不存在或不是目录：{}",
                    root.display()
                ));
            }
        }
        homewaf_config::AccessMode::Redirect => {
            let target = app.redirect.target.trim();
            if target.is_empty() {
                return Err("重定向必须填写目标地址".into());
            }
            if !(target.starts_with("http://") || target.starts_with("https://")) {
                return Err("重定向目标必须以 http:// 或 https:// 开头".into());
            }
            if ![301, 302, 303, 307, 308].contains(&app.redirect.status) {
                return Err("重定向状态码只能是 301 / 302 / 303 / 307 / 308".into());
            }
        }
    }

    // 域名冲突：主域名与别名都不能和其他应用重复。
    // 不检查的话，DB 的唯一索引会抛一个用户看不懂的 SQL 错误。
    let existing: Vec<Application> = ctx.store.list_applications().unwrap_or_default();
    let mine = |a: &Application| a.id == app.id;

    for other in existing.iter().filter(|a| !mine(a)) {
        let mut theirs = vec![other.domains.primary.as_str()];
        theirs.extend(other.domains.aliases.iter().map(|s| s.as_str()));

        let mut ours = vec![app.domains.primary.as_str()];
        ours.extend(app.domains.aliases.iter().map(|s| s.as_str()));

        for o in &ours {
            if theirs.iter().any(|t| t.eq_ignore_ascii_case(o)) {
                return Err(format!("域名 `{o}` 已被应用 `{}` 使用", other.id));
            }
        }
    }

    // 监听端口占用：静态监听端口是所有应用共享的默认端口；其他应用声明过的
    // 动态端口只要 TLS 模式一致，就是「同端口多域名」的合法复用，按 Host/SNI
    // 分流。TLS 模式不一致或端口被外部进程占着时，保存时就提示，
    // 免得用户以为保存成功、实际流量进不来。
    let reserved: std::collections::HashSet<u16> = ctx
        .listen
        .iter()
        .chain(ctx.tls_listen.iter())
        .filter_map(|addr| addr_port(addr))
        .collect();
    let admin_port = addr_port(&ctx.admin_addr);
    let mut other_ports: std::collections::HashMap<u16, Vec<(String, bool)>> = Default::default();
    let mut own_previous: std::collections::HashSet<u16> = Default::default();
    for other in existing.iter().filter(|a| a.enabled) {
        if mine(other) {
            own_previous.extend(other.listen_ports.iter().copied());
        } else {
            let other_tls = !matches!(other.tls.mode, homewaf_config::TlsMode::Off);
            for &port in &other.listen_ports {
                other_ports
                    .entry(port)
                    .or_default()
                    .push((other.id.clone(), other_tls));
            }
        }
    }
    let needs_tls = !matches!(app.tls.mode, homewaf_config::TlsMode::Off);
    check_listen_ports(
        &app.listen_ports,
        &reserved,
        admin_port,
        &other_ports,
        &own_previous,
        &os_listen_ports(),
        needs_tls,
    )?;

    Ok(())
}

async fn delete_app(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }
    match ctx.store.delete_application(&id) {
        Ok(true) => match reload_state(&ctx) {
            Ok(()) => Json(serde_json::json!({"ok": true})).into_response(),
            Err(e) => (StatusCode::BAD_REQUEST, format!("已删除，但重载失败：{e}")).into_response(),
        },
        Ok(false) => (StatusCode::NOT_FOUND, "应用不存在").into_response(),
        Err(e) => internal(e).into_response(),
    }
}

// ============================================================
// 访问控制规则（雷池式条件规则）
// ============================================================
//
// 规则存在 settings.custom_rules，与雷池的 custom_rule 模型一致：
// 「条件组（外层 OR / 内层 AND） + 动作 + 应用范围」。
// `acl_rules` 表从此只保留订阅生成的规则（id 以 `feed:` 开头），
// 历史遗留的纯 IP 规则在重载时迁移成条件规则，见 `migrate_legacy_acl`。

/// 规则列表 + 编辑表单需要的上下文（应用与 IP 组）。
async fn list_rules(State(ctx): State<Ctx>, headers: HeaderMap) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }
    let mut rules: Vec<homewaf_config::CustomRule> = match ctx
        .store
        .get_setting(leichi::CUSTOM_RULES_KEY)
        .map_err(|e| e.to_string())
    {
        Ok(v) => v.unwrap_or_default(),
        Err(e) => return internal(e).into_response(),
    };
    // 序号大的（新建的）排在最前，与求值顺序一致
    rules.sort_by_key(|r| std::cmp::Reverse(r.seq));

    let apps: Vec<serde_json::Value> = ctx
        .store
        .list_applications::<homewaf_config::Application>()
        .unwrap_or_default()
        .into_iter()
        .map(|a| serde_json::json!({"id": a.id, "name": a.name}))
        .collect();

    let groups: Vec<serde_json::Value> = ctx
        .store
        .list_ip_groups()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|g| serde_json::from_str::<homewaf_config::IpGroup>(&g.body).ok())
        .map(|g| {
            serde_json::json!({
                "name": g.name,
                "label": if g.label.is_empty() { g.name.clone() } else { g.label.clone() },
            })
        })
        .collect();

    Json(serde_json::json!({ "rules": rules, "apps": apps, "ip_groups": groups })).into_response()
}

// ============================================================
// 自定义检测规则（检测黑名单）
// ============================================================
//
// 与黑白名单的区别：这里写的是**内容特征**（正则），命中后计入检测分数，
// 和内置规则一样能触发拦截与自动封禁；黑白名单是按请求元数据直接放行/拦截。

const DETECT_RULES_KEY: &str = "custom_detect_rules";

/// 访问控制在 settings 表里的 key。与 `reload.rs` 的 `load_setting!("acl", ...)` 对应
const ACL_SETTING: &str = "acl";

async fn list_detect_rules(State(ctx): State<Ctx>, headers: HeaderMap) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }
    let rules: Vec<homewaf_config::DetectRule> = ctx
        .store
        .get_setting(DETECT_RULES_KEY)
        .ok()
        .flatten()
        .unwrap_or_default();
    Json(serde_json::json!({ "rules": rules })).into_response()
}

/// 检测规则清单：内置 + 订阅 + 自定义。
///
/// 控制台里要按名称选规则（例如白名单豁免某条规则）就得知道规则 ID 对应什么，
/// 这里直接把引擎当前加载的规则以 id / 名称 / 来源吐出来。
async fn list_rule_catalog(State(ctx): State<Ctx>, headers: HeaderMap) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }
    let state = ctx.shared.load();
    let matcher = state.engine.matcher();
    let rules: Vec<serde_json::Value> = matcher
        .metas()
        .map(|m| {
            serde_json::json!({
                "id": m.id,
                "name": m.name,
                "category": m.category.as_str(),
                "source": m.source.as_str(),
            })
        })
        .collect();
    Json(serde_json::json!({ "rules": rules })).into_response()
}

/// 校验一组检测规则，只返回 custom_detect_rules 下的错误。
fn validate_detect_rule_set(rules: Vec<homewaf_config::DetectRule>) -> Result<(), String> {
    let report = homewaf_config::Config {
        custom_detect_rules: rules,
        ..Default::default()
    }
    .validate();

    let errors: Vec<String> = report
        .errors
        .iter()
        .filter(|e| e.path.starts_with("custom_detect_rules"))
        .map(|e| e.message.clone())
        .collect();
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("；"))
    }
}

async fn upsert_detect_rule(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Json(mut rule): Json<homewaf_config::DetectRule>,
) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }

    rule.id = rule.id.trim().to_string();
    rule.name = rule.name.trim().to_string();
    rule.pattern = rule.pattern.trim().to_string();
    if rule.id.is_empty() {
        // 秒级时间戳同秒撞车会互相覆盖，用 gen_unique_id 的三重打散保证唯一
        rule.id = gen_unique_id("local");
    }
    // 统一加 local- 前缀：避免和内置规则/订阅规则的 id 撞车（撞了整次重载会失败）
    if !rule.id.starts_with("local-") {
        rule.id = format!("local-{}", rule.id);
    }
    if !rule
        .id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return (
            StatusCode::BAD_REQUEST,
            "规则 ID 只能包含字母、数字、横线、下划线和点",
        )
            .into_response();
    }

    let mut rules: Vec<homewaf_config::DetectRule> = ctx
        .store
        .get_setting(DETECT_RULES_KEY)
        .ok()
        .flatten()
        .unwrap_or_default();
    let now = homewaf_acl::now_unix();
    match rules.iter_mut().find(|r| r.id == rule.id) {
        Some(existing) => {
            rule.created_at = existing.created_at.or(Some(now));
            *existing = rule.clone();
        }
        None => {
            rule.created_at = Some(now);
            rules.push(rule.clone());
        }
    }

    if let Err(e) = validate_detect_rule_set(rules.clone()) {
        return (StatusCode::BAD_REQUEST, e).into_response();
    }

    if let Err(e) = ctx.store.set_setting(DETECT_RULES_KEY, &rules, now) {
        return internal(e).into_response();
    }

    match reload_state(&ctx) {
        Ok(()) => Json(serde_json::json!({"ok": true, "id": rule.id})).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, format!("已写入，但重载失败：{e}")).into_response(),
    }
}

/// 用 Rust 的 regex 引擎试跑一条规则。
///
/// 不能用前端 JS 的 RegExp：它不认 `(?i)`、`\p{Han}` 这些 Rust 支持的语法，
/// 会把合法正则误判成非法。测试必须和线上跑的是同一个引擎。
#[derive(Deserialize)]
struct DetectTestInput {
    pattern: String,
    sample: String,
    #[serde(default)]
    keywords: Vec<String>,
}

async fn test_detect_rule(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Json(input): Json<DetectTestInput>,
) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }

    let matched = match homewaf_config::regex_test(&input.pattern, &input.sample) {
        Ok(v) => v,
        Err(e) => return Json(serde_json::json!({"valid": false, "error": e})).into_response(),
    };

    let lower = input.sample.to_lowercase();
    let keyword_hit = input.keywords.is_empty()
        || input
            .keywords
            .iter()
            .any(|k| !k.trim().is_empty() && lower.contains(&k.trim().to_lowercase()));

    Json(serde_json::json!({
        "valid": true,
        "matched": keyword_hit && matched,
        "keyword_hit": keyword_hit,
    }))
    .into_response()
}

async fn delete_detect_rule(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }
    let mut rules: Vec<homewaf_config::DetectRule> = ctx
        .store
        .get_setting(DETECT_RULES_KEY)
        .ok()
        .flatten()
        .unwrap_or_default();
    let before = rules.len();
    rules.retain(|r| r.id != id);
    if rules.len() == before {
        return (StatusCode::NOT_FOUND, "规则不存在").into_response();
    }

    let now = homewaf_acl::now_unix();
    if let Err(e) = ctx.store.set_setting(DETECT_RULES_KEY, &rules, now) {
        return internal(e).into_response();
    }
    match reload_state(&ctx) {
        Ok(()) => Json(serde_json::json!({"ok": true})).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, format!("已删除，但重载失败：{e}")).into_response(),
    }
}

/// 用完整配置校验一条规则：能查出错引用的应用与 IP 组。
fn validate_rule(ctx: &AdminState, rule: &homewaf_config::CustomRule) -> Result<(), String> {
    let mut rules: Vec<homewaf_config::CustomRule> = ctx
        .store
        .get_setting(leichi::CUSTOM_RULES_KEY)
        .ok()
        .flatten()
        .unwrap_or_default();
    match rules.iter_mut().find(|r| r.id == rule.id) {
        Some(existing) => *existing = rule.clone(),
        None => rules.push(rule.clone()),
    }

    let applications = ctx
        .store
        .list_applications::<homewaf_config::Application>()
        .unwrap_or_default();
    let ip_groups: Vec<homewaf_config::IpGroup> = ctx
        .store
        .list_ip_groups()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|g| serde_json::from_str(&g.body).ok())
        .collect();

    let report = homewaf_config::Config {
        custom_rules: rules,
        applications,
        ip_groups,
        ..Default::default()
    }
    .validate();

    let errors: Vec<String> = report
        .errors
        .iter()
        .filter(|e| e.path.starts_with("custom_rules"))
        .map(|e| e.message.clone())
        .collect();
    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.join("；"))
    }
}

async fn upsert_rule(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Json(mut rule): Json<homewaf_config::CustomRule>,
) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }

    rule.id = rule.id.trim().to_string();
    rule.name = rule.name.trim().to_string();
    if rule.id.is_empty() {
        // 秒级时间戳同秒撞车会互相覆盖，纳秒也只取 subsec 仍可能撞；
        // gen_unique_id 用纳秒+随机+原子计数，单进程内绝不重复
        rule.id = gen_unique_id("rule");
    }
    if rule.id.chars().count() > 64
        || !rule
            .id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return (
            StatusCode::BAD_REQUEST,
            "规则 ID 只能包含字母、数字、横线、下划线和点",
        )
            .into_response();
    }

    if let Err(e) = validate_rule(&ctx, &rule) {
        return (StatusCode::BAD_REQUEST, e).into_response();
    }

    let mut rules: Vec<homewaf_config::CustomRule> = ctx
        .store
        .get_setting(leichi::CUSTOM_RULES_KEY)
        .ok()
        .flatten()
        .unwrap_or_default();
    let now = homewaf_acl::now_unix();
    match rules.iter_mut().find(|r| r.id == rule.id) {
        Some(existing) => {
            // 编辑不改变序号与创建时间，否则列表顺序会随编辑跳来跳去
            rule.seq = existing.seq;
            rule.created_at = existing.created_at.or(Some(now));
            *existing = rule.clone();
        }
        None => {
            rule.seq = rules.iter().map(|r| r.seq).max().unwrap_or(0) + 1;
            rule.created_at = Some(now);
            rules.push(rule.clone());
        }
    }
    if let Err(e) = ctx.store.set_setting(leichi::CUSTOM_RULES_KEY, &rules, now) {
        return internal(e).into_response();
    }

    match reload_state(&ctx) {
        Ok(()) => Json(serde_json::json!({"ok": true, "id": rule.id})).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, format!("已写入，但重载失败：{e}")).into_response(),
    }
}

async fn delete_rule(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }

    let mut rules: Vec<homewaf_config::CustomRule> = ctx
        .store
        .get_setting(leichi::CUSTOM_RULES_KEY)
        .ok()
        .flatten()
        .unwrap_or_default();
    let before = rules.len();
    rules.retain(|r| r.id != id);
    if rules.len() == before {
        return (StatusCode::NOT_FOUND, "规则不存在").into_response();
    }

    let now = homewaf_acl::now_unix();
    if let Err(e) = ctx.store.set_setting(leichi::CUSTOM_RULES_KEY, &rules, now) {
        return internal(e).into_response();
    }

    match reload_state(&ctx) {
        Ok(()) => Json(serde_json::json!({"ok": true})).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, format!("已删除，但重载失败：{e}")).into_response(),
    }
}

/// 给没有序号的规则补上序号。
///
/// 序号是雷池界面的「序号」列，也是匹配顺序的依据。历史规则（含迁移来的）
/// 没有这个字段，补成 1..n 而不是留 0，否则列表里显示成 `-`、排序也落到最后。
pub fn normalize_rule_seq(store: &Store) -> Result<(), String> {
    let mut rules: Vec<homewaf_config::CustomRule> = store
        .get_setting(leichi::CUSTOM_RULES_KEY)
        .map_err(|e| e.to_string())?
        .unwrap_or_default();
    if rules.iter().all(|r| r.seq > 0) {
        return Ok(());
    }

    let mut next = 1;
    for rule in rules.iter_mut() {
        if rule.seq <= 0 {
            rule.seq = next;
        }
        next = next.max(rule.seq + 1);
    }
    store
        .set_setting(leichi::CUSTOM_RULES_KEY, &rules, homewaf_acl::now_unix())
        .map_err(|e| e.to_string())?;
    Ok(())
}

/// 把历史遗留的纯 IP ACL 规则迁移成条件规则。
///
/// 访问控制统一到条件规则后，`acl_rules` 表只保留订阅生成的规则。
/// 迁移后删除原行——否则同一条规则会同时被 ACL 与自定义规则执行两次。
pub fn migrate_legacy_acl(store: &Store) -> Result<(), String> {
    let rows = store.list_acl_rules().map_err(|e| e.to_string())?;
    let legacy: Vec<_> = rows
        .into_iter()
        .filter(|r| !r.id.starts_with("feed:"))
        .collect();
    if legacy.is_empty() {
        return Ok(());
    }

    let mut rules: Vec<homewaf_config::CustomRule> = store
        .get_setting(leichi::CUSTOM_RULES_KEY)
        .map_err(|e| e.to_string())?
        .unwrap_or_default();

    for row in &legacy {
        let rule = homewaf_config::CustomRule {
            id: row.id.clone(),
            name: row
                .note
                .clone()
                .filter(|n| !n.trim().is_empty())
                .unwrap_or_else(|| format!("IP 规则 {}", row.cidr)),
            enabled: true,
            // 4 = 硬封（本项目对雷池编码的扩展），迁移时必须保留这一档，
            // 否则「硬封」会被降级成普通拦截，白名单又能推翻它
            action: match row.action.as_str() {
                "allow" => 0,
                "block" => 4,
                _ => 1,
            },
            // 迁移来的规则最老，序号排最后；列表里一眼能看出是历史规则
            match_mode: homewaf_config::MatchMode::Any,
            seq: 0,
            created_at: None,
            scope: row.scope.clone().map(|s| vec![s]).unwrap_or_default(),
            expires_at: row.expires_at,
            pattern: vec![vec![homewaf_config::RuleCondition {
                k: "src_ip".to_string(),
                op: "eq".to_string(),
                v: vec![row.cidr.clone()],
                sub_k: None,
            }]],
        };
        match rules.iter_mut().find(|r| r.id == rule.id) {
            Some(existing) => *existing = rule,
            None => rules.push(rule),
        }
    }

    let now = homewaf_acl::now_unix();
    store
        .set_setting(leichi::CUSTOM_RULES_KEY, &rules, now)
        .map_err(|e| e.to_string())?;
    for row in &legacy {
        let _ = store.delete_acl_rule(&row.id);
    }
    tracing::info!(count = legacy.len(), "历史 IP 规则已迁移为条件规则");
    Ok(())
}

// ============================================================
// 封禁
// ============================================================

#[derive(Serialize)]
struct BanView {
    ip: String,
    until: i64,
    /// 剩余秒数；永久封禁恒为 0，看 `permanent`
    remaining_secs: u64,
    /// 第几次被封
    offenses: u32,
    /// 本次封禁时长（秒）；永久封禁为 null
    duration_secs: Option<u64>,
    reason: String,
    /// 手动封禁
    manual: bool,
    /// 是否仍在封禁中（false = 历史记录）
    active: bool,
    /// 已被手动解封（记录保留）
    revoked: bool,
    /// 永久封禁
    permanent: bool,
    /// 首次被封时间
    created_at: i64,
}

async fn list_bans(State(ctx): State<Ctx>, headers: HeaderMap) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }
    let now = homewaf_acl::now_unix();
    let now_u = now.max(0) as u64;

    let mut view: Vec<BanView> = Vec::new();
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();

    // 库里保留期内的全部记录（含已过期）。带 created_at / updated_at，
    // 才能算出「本次封禁时长」= until - updated_at。
    match ctx.store.list_ban_history(now, 300) {
        Ok(rows) => {
            for r in rows {
                let permanent = homewaf_acl::is_permanent(r.until.max(0) as u64);
                let active = r.until > now && !r.revoked;
                let duration = if permanent {
                    None
                } else {
                    Some((r.until - r.updated_at).max(0) as u64)
                };
                seen.insert(r.ip.clone());
                view.push(BanView {
                    remaining_secs: (r.until - now).max(0) as u64,
                    manual: r.manual,
                    ip: r.ip,
                    until: r.until,
                    offenses: r.offenses,
                    duration_secs: duration,
                    reason: r.reason,
                    active,
                    revoked: r.revoked,
                    permanent,
                    created_at: r.created_at,
                });
            }
        }
        Err(e) => return internal(e).into_response(),
    }

    // 内存中已有、但还没落盘的（异步批量写有延迟），补到最前面
    let mut fresh: Vec<BanView> = ctx
        .bans
        .snapshot(now_u)
        .into_iter()
        .filter(|b| !seen.contains(&b.ip.to_string()))
        .map(|b| BanView {
            ip: b.ip.to_string(),
            until: b.until as i64,
            remaining_secs: b.until.saturating_sub(now_u),
            offenses: b.offenses,
            duration_secs: if b.permanent {
                None
            } else {
                Some(b.until.saturating_sub(b.banned_at))
            },
            reason: if b.manual {
                "manual".to_string()
            } else {
                "自动封禁".to_string()
            },
            manual: b.manual,
            active: true,
            revoked: false,
            permanent: b.permanent,
            created_at: b.created_at as i64,
        })
        .collect();
    fresh.append(&mut view);
    Json(fresh).into_response()
}

async fn unban(State(ctx): State<Ctx>, headers: HeaderMap, Path(ip): Path<String>) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }
    let Ok(addr) = ip.parse::<std::net::IpAddr>() else {
        return (StatusCode::BAD_REQUEST, "IP 格式非法").into_response();
    };

    ctx.bans.unban(addr);
    // 归一化键与原始地址各撤一遍：新数据按 IPv6 /64 前缀落库，
    // 老数据是原始地址，只撤一种会在列表里留下解不掉的残影。
    // 用 revoke 而不是 delete：封禁历史要留着，否则「被处理过几次」就断档了。
    let now = homewaf_acl::now_unix();
    let _ = ctx.store.revoke_ban(&ctx.bans.key_of(addr).to_string(), now);
    match ctx.store.revoke_ban(&ip, now) {
        Ok(_) => Json(serde_json::json!({"ok": true})).into_response(),
        Err(e) => internal(e).into_response(),
    }
}

#[derive(Deserialize)]
struct BanCreate {
    ip: String,
    /// 封禁时长（秒），默认 1 小时
    #[serde(default)]
    duration_secs: Option<u64>,
    /// 永久封禁，优先级高于 `duration_secs`
    #[serde(default)]
    permanent: bool,
    #[serde(default)]
    reason: Option<String>,
}

/// 手动封禁。写入运行时封禁表与数据库，重启后可恢复。
async fn create_ban(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Json(body): Json<BanCreate>,
) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }

    let Ok(addr) = body.ip.trim().parse::<std::net::IpAddr>() else {
        return (StatusCode::BAD_REQUEST, "IP 格式非法").into_response();
    };
    let now = homewaf_acl::now_unix().max(0) as u64;

    let (until, duration): (u64, Option<u64>) = if body.permanent {
        (homewaf_acl::PERMANENT_UNTIL, None)
    } else {
        let d = body.duration_secs.unwrap_or(3_600).clamp(60, 30 * 86_400);
        (now.saturating_add(d), Some(d))
    };

    let reason = body
        .reason
        .map(|r| r.trim().to_string())
        .filter(|r| !r.is_empty())
        .unwrap_or_else(|| "manual".to_string());

    // 重犯次数要接着往下数，否则手动封一个已被封过 3 次的 IP 会把它重置成 1，
    // 下一次自动封禁又从第一档时长开始
    let key = ctx.bans.key_of(addr);
    let offenses = ctx.bans.offenses_of(addr).saturating_add(1);

    ctx.bans.manual_ban(addr, until, offenses, now);
    let record = homewaf_store::BanRecord {
        // 与自动封禁存同一种键，避免同一 IP 在列表里出现两行
        ip: key.to_string(),
        until: until as i64,
        offenses,
        score: 0,
        reason: reason.clone(),
        manual: true,
        created_at: now as i64,
    };
    if let Err(e) = ctx.store.upsert_ban(&record, now as i64) {
        return internal(e).into_response();
    }

    Json(serde_json::json!({
        "ok": true,
        "ip": record.ip,
        "until": until,
        "permanent": body.permanent,
        "duration_secs": duration,
        "offenses": offenses,
        "reason": reason,
    }))
    .into_response()
}

// ============================================================
// 事件
// ============================================================

#[derive(Deserialize)]
struct EventQuery {
    #[serde(default = "default_limit")]
    limit: usize,
    #[serde(default)]
    offset: usize,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    ip: Option<String>,
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    since: Option<i64>,
    #[serde(default)]
    until: Option<i64>,
    #[serde(default)]
    app: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    q: Option<String>,
}

fn default_limit() -> usize {
    50
}

async fn list_events(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Query(q): Query<EventQuery>,
) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }

    let filter = homewaf_store::EventFilter {
        limit: q.limit.min(200),
        offset: q.offset,
        kind: q.kind,
        ip: q.ip,
        action: q.action,
        since: q.since,
        until: q.until,
        app: q.app,
        path: q.path,
        q: q.q,
    };

    match ctx.store.query_events(&filter) {
        Ok((events, total)) => Json(serde_json::json!({
            "events": events_with_geo(&ctx, events),
            "total": total,
            "limit": filter.limit,
            "offset": filter.offset,
        }))
        .into_response(),
        Err(e) => internal(e).into_response(),
    }
}

/// 按 id 取单条完整事件（含请求头快照 + geo）。事件列表为省流量不返回 headers，
/// 点进详情时才按需拉这一条。
async fn get_event(State(ctx): State<Ctx>, headers: HeaderMap, Path(id): Path<i64>) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }
    match ctx.store.get_event_by_id(id) {
        Ok(Some(e)) => {
            // events_with_geo 会用 headers 提上游 geo 后把它剔除；详情要保留 headers，补回去。
            let mut value = events_with_geo(&ctx, vec![e.clone()])
                .into_iter()
                .next()
                .unwrap_or(serde_json::Value::Null);
            if let Some(obj) = value.as_object_mut() {
                obj.insert(
                    "headers".to_string(),
                    serde_json::to_value(&e.headers).unwrap_or(serde_json::Value::Null),
                );
            }
            Json(value).into_response()
        }
        Ok(None) => (StatusCode::NOT_FOUND, "事件不存在").into_response(),
        Err(e) => internal(e).into_response(),
    }
}

/// 事件导出为 CSV。带 UTF-8 BOM，Excel 直接打开不乱码。
async fn export_events(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Query(q): Query<EventQuery>,
) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }

    let filter = homewaf_store::EventFilter {
        limit: if q.limit == default_limit() {
            50_000
        } else {
            q.limit.min(50_000)
        },
        offset: q.offset,
        kind: q.kind,
        ip: q.ip,
        action: q.action,
        since: q.since,
        until: q.until,
        app: q.app,
        path: q.path,
        q: q.q,
    };

    let Ok((events, _)) = ctx.store.query_events(&filter) else {
        return internal("查询事件失败").into_response();
    };

    let mut out = String::with_capacity(64 + events.len() * 120);
    out.push('\u{feff}');
    out.push_str("id,时间,类型,来源 IP,域名,应用,路径,命中规则,评分,动作\r\n");
    for e in &events {
        out.push_str(&format!(
            "{},{},{},{},{},{},{},{},{},{}\r\n",
            e.id,
            csv_field(&format_utc(e.ts)),
            e.kind.as_str(),
            csv_field(&e.client_ip),
            csv_field(&e.host),
            csv_field(&e.app),
            csv_field(&e.path),
            csv_field(&e.rules),
            e.score,
            csv_field(&e.action),
        ));
    }

    let filename = format!("homewaf-events-{}.csv", homewaf_acl::now_unix());
    (
        [
            (
                axum::http::header::CONTENT_TYPE,
                "text/csv; charset=utf-8".to_string(),
            ),
            (
                axum::http::header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{filename}\""),
            ),
            (axum::http::header::CACHE_CONTROL, "no-store".to_string()),
        ],
        out,
    )
        .into_response()
}

fn csv_field(s: &str) -> String {
    // 防 CSV 公式注入：以这些字符开头的单元格会被 Excel 当公式执行
    let guarded = matches!(s.chars().next(), Some('=' | '+' | '-' | '@' | '\t' | '\r'));
    let mut out = if guarded {
        format!("'{s}")
    } else {
        s.to_string()
    };
    if out.contains([',', '"', '\n', '\r']) {
        out = format!("\"{}\"", out.replace('"', "\"\""));
    }
    out
}

/// Unix 秒转 UTC `YYYY-MM-DD HH:MM:SS`。
fn format_utc(ts: i64) -> String {
    let days = ts.div_euclid(86_400);
    let secs = ts.rem_euclid(86_400);
    // Howard Hinnant 的 civil_from_days
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    if month <= 2 {
        year += 1;
    }
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02}",
        secs / 3_600,
        secs % 3_600 / 60,
        secs % 60
    )
}

/// Unix 秒转本地（UTC+8）`YYYY-MM-DD HH:MM:SS`。
/// 固定偏移没有夏令时，给 UTC 时间加上偏移再格式化即可。
fn format_local(ts: i64) -> String {
    format_utc(ts + homewaf_store::TZ_OFFSET_SECS)
}

// ============================================================
// 日志查看
// ============================================================

#[derive(Deserialize)]
struct LogQuery {
    /// access / upstream / security / error
    #[serde(default = "default_log_type")]
    kind: String,
    #[serde(default = "default_log_limit")]
    limit: usize,
    /// 关键字过滤（匹配整行）
    #[serde(default)]
    q: Option<String>,
    /// 按请求 ID 精确过滤——把三个文件的同一条请求串起来
    #[serde(default)]
    req: Option<String>,
    /// 只看某个应用的日志（目录名）；留空表示聚合全部应用
    #[serde(default)]
    app: Option<String>,
}

fn default_log_type() -> String {
    "access".to_string()
}

fn default_log_limit() -> usize {
    200
}

/// 单次读取的字节上限。日志文件按天滚动后可能上百 MB，
/// 只读尾部这一段就够看"最近发生了什么"，不必整文件读进内存。
const LOG_TAIL_BYTES: u64 = 2 * 1024 * 1024;

async fn list_logs(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Query(q): Query<LogQuery>,
) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }

    let kind = match q.kind.as_str() {
        "access" | "upstream" | "security" | "error" => q.kind.as_str(),
        other => {
            return (StatusCode::BAD_REQUEST, format!("未知日志类型 `{other}`")).into_response()
        }
    };

    let base = ctx.log_dir.join(kind);
    // error 是全局单文件，其余按「类型/应用」两级存放
    let apps = if kind == "error" {
        Vec::new()
    } else {
        log_app_dirs(&base)
    };

    // 选定要读的文件：指定应用就读它的最新文件，否则每个应用各读一个
    let mut sources: Vec<(String, std::path::PathBuf)> = Vec::new();
    match q.app.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(app) => {
            // app 参数用于拼路径，必须校验，禁止 `..` 逃出日志目录
            if !is_safe_log_app(app) {
                return (StatusCode::BAD_REQUEST, "非法的应用名").into_response();
            }
            if let Some(file) = latest_log_file(&base.join(app)) {
                sources.push((app.to_string(), file));
            }
        }
        None if kind == "error" => {
            if let Some(file) = latest_log_file(&base) {
                sources.push((String::new(), file));
            }
        }
        None => {
            for app in &apps {
                if let Some(file) = latest_log_file(&base.join(app)) {
                    sources.push((app.clone(), file));
                }
            }
        }
    }

    let needle = q
        .req
        .as_deref()
        .map(|r| r.to_string())
        .or_else(|| q.q.clone())
        .filter(|s| !s.trim().is_empty());

    // 各文件内部按时间升序，合并后统一按时间戳倒序
    let mut merged: Vec<(String, String)> = Vec::new();
    for (_, file) in &sources {
        let lines = match read_tail_lines(file, LOG_TAIL_BYTES) {
            Ok(l) => l,
            Err(e) => return internal(format!("读取日志失败：{e}")).into_response(),
        };
        for line in lines {
            if line.trim().is_empty() {
                continue;
            }
            if let Some(n) = &needle {
                if !line.contains(n.as_str()) {
                    continue;
                }
            }
            merged.push((line_timestamp(&line).to_string(), line));
        }
    }
    merged.sort_by(|a, b| b.0.cmp(&a.0));

    let total = merged.len();
    let take = q.limit.clamp(1, 2000);
    merged.truncate(take);

    // 解析成结构化条目：前端要按列展示，靠正则拆字符串太脆。
    // 解析失败的行保留原文，至少不丢信息。
    let entries: Vec<serde_json::Value> = merged
        .iter()
        .map(
            |(_, line)| match serde_json::from_str::<serde_json::Value>(line) {
                Ok(mut v) => {
                    if let Some(obj) = v.as_object_mut() {
                        obj.insert(
                            "raw".to_string(),
                            serde_json::Value::String(line.to_string()),
                        );
                    }
                    v
                }
                Err(_) => serde_json::json!({ "raw": line }),
            },
        )
        .collect();
    let lines: Vec<&str> = merged.iter().map(|(_, l)| l.as_str()).collect();

    let file_label = match sources.len() {
        0 => None,
        1 => sources[0]
            .1
            .file_name()
            .and_then(|s| s.to_str())
            .map(|s| s.to_string()),
        n => Some(format!("{n} 个应用的最新日志")),
    };

    Json(serde_json::json!({
        "lines": lines,
        "entries": entries,
        "file": file_label,
        "files": sources
            .iter()
            .map(|(app, f)| serde_json::json!({
                "app": app,
                "name": f.file_name().and_then(|s| s.to_str()).unwrap_or(""),
            }))
            .collect::<Vec<_>>(),
        "apps": apps,
        "total": total,
    }))
    .into_response()
}

/// 日志目录名只允许字母数字与 `-_.`，且不能是 `.` / `..`。
fn is_safe_log_app(app: &str) -> bool {
    !app.is_empty()
        && app
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
        && app.chars().any(|c| c != '.')
}

/// 列出某类型下的应用目录（已排序），用于控制台下拉与聚合读取。
fn log_app_dirs(base: &std::path::Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(base) else {
        return Vec::new();
    };
    let mut apps: Vec<String> = entries
        .filter_map(|e| e.ok())
        .filter(|e| e.path().is_dir())
        .filter_map(|e| e.file_name().to_str().map(|s| s.to_string()))
        .collect();
    apps.sort();
    apps
}

/// 读文件末尾最多 `max_bytes` 字节并按行切分。
///
/// 首行可能被截断（从中间开始），直接丢弃，避免解析出半个 JSON。
/// 截断点还可能正好落在**多字节 UTF-8 字符中间**——按字节切开后不能反过来
/// 要求整段是合法 UTF-8（日志里有中文，见「无可用上游」这类 WARN），
/// 所以用 lossy 解码：只坏掉首行的头一个字符，而那行本来就要丢。
fn read_tail_lines(path: &std::path::Path, max_bytes: u64) -> std::io::Result<Vec<String>> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = std::fs::File::open(path)?;
    let len = f.metadata()?.len();
    let truncated = len > max_bytes;
    if truncated {
        f.seek(SeekFrom::Start(len - max_bytes))?;
    }
    let mut buf = Vec::new();
    f.read_to_end(&mut buf)?;
    let text = String::from_utf8_lossy(&buf);
    let mut lines: Vec<String> = text.lines().map(|s| s.to_string()).collect();
    if truncated && !lines.is_empty() {
        lines.remove(0);
    }
    Ok(lines)
}

/// 取一行 JSON 里的 `timestamp` 字段；缺失时返回空串（排在最后）。
fn line_timestamp(line: &str) -> &str {
    const KEY: &str = "\"timestamp\":\"";
    let Some(start) = line.find(KEY) else {
        return "";
    };
    let rest = &line[start + KEY.len()..];
    match rest.find('"') {
        Some(end) => &rest[..end],
        None => "",
    }
}

/// 目录里文件名最大的那个（文件名前缀带日期，字符串序即时间序）。
fn latest_log_file(dir: &std::path::Path) -> Option<std::path::PathBuf> {
    let mut files: Vec<std::path::PathBuf> = std::fs::read_dir(dir)
        .ok()?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.is_file())
        .collect();
    files.sort();
    files.pop()
}

// ============================================================
// 设置
// ============================================================

/// 返回所有设置项的**有效值**：库里有就用库里的，没有就用默认值。
///
/// 前端必须拿到完整结构才能渲染表单——空库时不该让界面显示空白。
async fn get_all_settings(State(ctx): State<Ctx>, headers: HeaderMap) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }

    let defaults = homewaf_config::Config::default();
    let load = |key: &str, default: serde_json::Value| -> serde_json::Value {
        ctx.store
            .get_setting::<serde_json::Value>(key)
            .ok()
            .flatten()
            .unwrap_or(default)
    };

    let mut out = serde_json::Map::new();
    for (key, value) in [
        (
            "protection",
            serde_json::to_value(&defaults.protection).unwrap_or_default(),
        ),
        (
            "acl",
            serde_json::to_value(&defaults.acl).unwrap_or_default(),
        ),
        (
            "real_ip",
            serde_json::to_value(&defaults.real_ip).unwrap_or_default(),
        ),
        (
            "ratelimit",
            serde_json::to_value(defaults.ratelimit).unwrap_or_default(),
        ),
        (
            "challenge",
            serde_json::to_value(defaults.challenge).unwrap_or_default(),
        ),
        (
            "logging",
            serde_json::to_value(&defaults.logging).unwrap_or_default(),
        ),
        (
            "rule_feeds",
            serde_json::to_value(&defaults.rule_feeds).unwrap_or_default(),
        ),
        // GeoIP 数据库路径，空表示未启用
        ("geoip_db", serde_json::Value::String(String::new())),
        // 科技连线地图的目的地坐标（纬度,经度），空表示用默认（北京）
        ("map_dest", serde_json::Value::String(String::new())),
        ("custom_rules", serde_json::Value::Array(Vec::new())),
    ] {
        out.insert(key.to_string(), load(key, value));
    }

    Json(serde_json::Value::Object(out)).into_response()
}

async fn get_setting(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Path(key): Path<String>,
) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }
    match ctx.store.get_setting::<serde_json::Value>(&key) {
        Ok(Some(v)) => Json(v).into_response(),
        Ok(None) => (StatusCode::NOT_FOUND, "设置项不存在").into_response(),
        Err(e) => internal(e).into_response(),
    }
}

async fn put_setting(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Path(key): Path<String>,
    Json(value): Json<serde_json::Value>,
) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }

    // 类型校验：按 key 反序列化成对应结构，失败直接拒绝。
    // 不做这一步的话，一个字段写错就会让服务下次启动失败。
    if let Err(e) = check_setting_type(&key, &value) {
        return (StatusCode::BAD_REQUEST, e).into_response();
    }

    let now = homewaf_acl::now_unix();
    let old = ctx
        .store
        .get_setting::<serde_json::Value>(&key)
        .ok()
        .flatten();

    if let Err(e) = ctx.store.set_setting(&key, &value, now) {
        return internal(e).into_response();
    }

    match reload_state(&ctx) {
        Ok(()) => {
            // GeoIP 路径不属于运行时状态，单独换库
            if key == geoip::GEOIP_SETTING {
                ctx.geoip.reload_from_store(&ctx.store);
                if let Some(err) = ctx.geoip.status().error {
                    return (StatusCode::BAD_REQUEST, err).into_response();
                }
            }
            record_audit(&ctx, "admin", "", "setting_update", &key, "ok", "已更新系统设置");
            if matches!(key.as_str(), "protection" | "acl" | "real_ip" | "lockdown" | "admin_security") {
                notify::send_async(
                    ctx.store.clone(),
                    notify::Severity::High,
                    "config_change",
                    format!("关键配置已变更：{key}"),
                    "请在控制台「审计日志」确认是否为本人操作".to_string(),
                );
            }
            Json(serde_json::json!({"ok": true})).into_response()
        }
        Err(e) => {
            // 重载失败说明业务校验没过（比如阈值非法）。回滚，别把库留在坏状态
            let rolled_back = match &old {
                Some(v) => ctx.store.set_setting(&key, v, now).is_ok(),
                None => ctx.store.delete_setting(&key).is_ok(),
            };
            let hint = if rolled_back {
                "已回滚到修改前"
            } else {
                "回滚失败，请手动检查数据库"
            };
            (StatusCode::BAD_REQUEST, format!("配置不合法，{hint}：{e}")).into_response()
        }
    }
}

/// 读取 ACL 默认策略。
async fn get_acl_mode(State(ctx): State<Ctx>, headers: HeaderMap) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }
    match ctx
        .store
        .get_setting::<homewaf_config::AclConfig>(ACL_SETTING)
    {
        Ok(Some(acl)) => Json(serde_json::json!({"mode": acl.mode})).into_response(),
        Ok(None) => Json(serde_json::json!({
            "mode": homewaf_config::AclConfig::default().mode
        }))
        .into_response(),
        Err(e) => internal(e).into_response(),
    }
}

#[derive(Deserialize)]
struct AclModeInput {
    mode: homewaf_config::AclMode,
}

/// 切换 ACL 默认策略。
///
/// 单独给一个接口，而不是让前端重写整份 `acl` 设置：整份 JSON 里还有
/// 自动封禁、内网网段、外部名单等字段，前端漏传一个就等于悄悄改配置。
async fn set_acl_mode(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Json(input): Json<AclModeInput>,
) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }

    let mut acl: homewaf_config::AclConfig = match ctx.store.get_setting(ACL_SETTING) {
        Ok(Some(v)) => v,
        Ok(None) => Default::default(),
        Err(e) => return internal(e).into_response(),
    };
    if acl.mode == input.mode {
        return Json(serde_json::json!({"ok": true, "mode": acl.mode})).into_response();
    }

    // 切到白名单模式前必须至少有放行来源，否则一次点击就把整站关掉，
    // 而用户此时多半还没写白名单。
    if input.mode == homewaf_config::AclMode::Whitelist {
        let has_allow = acl
            .rules
            .iter()
            .any(|r| r.action == homewaf_config::AclRuleAction::Allow)
            || acl
                .rule_files
                .iter()
                .any(|f| f.enabled && f.action == homewaf_config::AclRuleAction::Allow)
            || acl.private_network.action == homewaf_config::PrivateNetworkAction::Allow;
        if !has_allow {
            return (
                StatusCode::BAD_REQUEST,
                "还没有任何白名单来源：先加白名单规则，或保留 private_network.action=allow",
            )
                .into_response();
        }
    }

    let old = acl.clone();
    acl.mode = input.mode;
    let now = homewaf_acl::now_unix();
    if let Err(e) = ctx.store.set_setting(ACL_SETTING, &acl, now) {
        return internal(e).into_response();
    }
    record_audit(
        &ctx,
        "admin",
        "",
        "acl_mode",
        "acl",
        "ok",
        &format!("ACL 默认模式切换为 {:?}", acl.mode),
    );
    notify::send_async(
        ctx.store.clone(),
        notify::Severity::High,
        "config_change",
        "ACL 默认策略已切换".to_string(),
        format!("当前模式：{:?}", acl.mode),
    );

    match reload_state(&ctx) {
        Ok(()) => Json(serde_json::json!({"ok": true, "mode": acl.mode})).into_response(),
        Err(e) => {
            // 重载失败（例如外部名单文件读不到）就回滚，别把库留在坏状态
            let _ = ctx.store.set_setting(ACL_SETTING, &old, now);
            (StatusCode::BAD_REQUEST, format!("切换失败，已回滚：{e}")).into_response()
        }
    }
}

/// 拒绝「信任所有来源」的真实 IP 配置。
///
/// 填 `0.0.0.0/0` 等于把整条防伪造链路关掉：任何人都能直连源站伪造
/// `X-Forwarded-For`，ACL 封禁、单 IP 限流、自动封禁、GeoIP 会一起失效。
/// CDN 回源 IP 不可知（阿里云/腾讯云 CDN）时，正确做法是用回源密钥头。
///
/// 校验器的 `/0` 规则只在 CLI 和导入时跑，控制台保存是另一条路径，
/// 这里补上同一道闸，避免「命令行拒绝、界面放行」的不一致。
fn check_real_ip_trust(cfg: &homewaf_config::RealIpConfig) -> Result<(), String> {
    if cfg.trusted_proxies.iter().any(|net| net.prefix_len() == 0) {
        return Err(
            "可信代理网段不能是全网段（0.0.0.0/0 或 ::/0）：那等于信任任何来源的转发头，\
             客户端直连源站伪造一个头就能绕过 IP 封禁和限流。CDN 回源 IP 拿不到时，\
             请改用「回源密钥头名 + 密钥值」"
                .to_string(),
        );
    }

    // 与「拒绝不可信来源」互斥：全信之后不存在「不可信来源」，后者永不触发，
    // 用户会以为自己开着防护，实际没有。
    if cfg.trust_any_source && cfg.require_trusted_source {
        return Err(
            "「信任所有来源」与「拒绝不可信来源」互相矛盾：前者让所有来源都算可信，\
             后者永远不会触发。要挡公网直连请关掉「信任所有来源」"
                .to_string(),
        );
    }

    // 「拒绝不可信来源」+ 零可信来源 = 全站拒绝。私有网段自动可信也算一种来源，
    // 那种情况内网还能进，不必拦。这类配置一旦存进库，用户只能改库或停机才能恢复。
    if cfg.require_trusted_source
        && cfg.trusted_proxies.is_empty()
        && cfg.trusted_proxy_groups.is_empty()
        && !cfg.has_secret_header()
        && !cfg.trust_private_source
        && !cfg.trust_any_source
    {
        return Err(
            "开启「拒绝不可信来源」但没有配置任何可信来源（可信网段 / 订阅组 / 回源密钥头 / \
             私有网段自动可信全都不生效），保存后所有请求都会被拒绝。请先填内网网段或回源密钥头名"
                .to_string(),
        );
    }
    Ok(())
}

/// 按 key 校验设置项能否反序列化成对应类型。
fn check_setting_type(key: &str, value: &serde_json::Value) -> Result<(), String> {
    use homewaf_config::*;
    match key {
        "protection" => serde_json::from_value::<ProtectionConfig>(value.clone())
            .map(|_| ())
            .map_err(|e| format!("protection 结构不合法：{e}")),
        "acl" => serde_json::from_value::<AclConfig>(value.clone())
            .map(|_| ())
            .map_err(|e| format!("acl 结构不合法：{e}")),
        "real_ip" => {
            let cfg = serde_json::from_value::<RealIpConfig>(value.clone())
                .map_err(|e| format!("real_ip 结构不合法：{e}"))?;
            check_real_ip_trust(&cfg)
        }
        "ratelimit" => serde_json::from_value::<RateLimitConfig>(value.clone())
            .map(|_| ())
            .map_err(|e| format!("ratelimit 结构不合法：{e}")),
        "challenge" => serde_json::from_value::<ChallengeConfig>(value.clone())
            .map(|_| ())
            .map_err(|e| format!("challenge 结构不合法：{e}")),
        "logging" => serde_json::from_value::<LoggingConfig>(value.clone())
            .map(|_| ())
            .map_err(|e| format!("logging 结构不合法：{e}")),
        "tls" => serde_json::from_value::<TlsConfig>(value.clone())
            .map(|_| ())
            .map_err(|e| format!("tls 结构不合法：{e}")),
        "limits" => serde_json::from_value::<LimitsConfig>(value.clone())
            .map(|_| ())
            .map_err(|e| format!("limits 结构不合法：{e}")),
        "rule_feeds" => serde_json::from_value::<Vec<RuleFeed>>(value.clone())
            .map(|_| ())
            .map_err(|e| format!("rule_feeds 结构不合法：{e}")),
        // 兼容雷池（长亭）导出的自定义规则数组
        "custom_rules" => serde_json::from_value::<Vec<CustomRule>>(value.clone())
            .map(|_| ())
            .map_err(|e| format!("custom_rules 结构不合法：{e}")),
        "geoip_db" => {
            let path = value
                .as_str()
                .ok_or_else(|| "geoip_db 必须是字符串路径".to_string())?;
            geoip::validate_db(path)
        }
        // 科技连线地图的目的地坐标，「纬度,经度」或空（用默认）
        "map_dest" => {
            let raw = value
                .as_str()
                .ok_or_else(|| "map_dest 必须是字符串坐标".to_string())?;
            geoip::validate_dest(raw)
        }
        // 第三方证书部署 token，必须是字符串
        "api_token" => value
            .as_str()
            .map(|_| ())
            .ok_or_else(|| "api_token 必须是字符串".to_string()),
        // 雷池同步连接配置与上次同步报告（报告由同步任务自动写入）
        "leichi_url" => value
            .as_str()
            .map(|_| ())
            .ok_or_else(|| "leichi_url 必须是字符串".to_string()),
        "leichi_token" => value
            .as_str()
            .map(|_| ())
            .ok_or_else(|| "leichi_token 必须是字符串".to_string()),
        "leichi_last_sync" => Ok(()),
        "lockdown" => serde_json::from_value::<homewaf_config::LockdownConfig>(value.clone())
            .map(|_| ())
            .map_err(|e| format!("lockdown 结构不合法：{e}")),
        "admin_security" => serde_json::from_value::<AdminSecurityConfig>(value.clone())
            .map_err(|e| format!("admin_security 结构不合法：{e}"))
            .and_then(|cfg| validate_admin_security(&cfg)),
        // notify 包含秘钥，请使用专用 /api/notify 接口以保留脱敏合并语义
        "notify" => Err("请使用 /api/notify 接口修改告警配置".to_string()),
        // 未知 key 直接拒绝，避免往库里塞垃圾
        other => Err(format!("未知的设置项 `{other}`")),
    }
}

// ============================================================
// 系统设置 / 自定义规则
// ============================================================

const CUSTOM_RULES_KEY: &str = leichi::CUSTOM_RULES_KEY;

fn load_custom_rules(
    store: &Store,
) -> Result<Vec<homewaf_config::CustomRule>, homewaf_store::StoreError> {
    Ok(store
        .get_setting::<Vec<homewaf_config::CustomRule>>(CUSTOM_RULES_KEY)?
        .unwrap_or_default())
}

async fn system_info(State(ctx): State<Ctx>, headers: HeaderMap) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }

    let now = homewaf_acl::now_unix();
    let state = ctx.shared.load_full();
    let apps = ctx
        .store
        .list_applications::<homewaf_config::Application>()
        .map(|v| v.len())
        .unwrap_or(0);
    let acl_rules = ctx.store.list_acl_rules().map(|v| v.len()).unwrap_or(0);
    let custom_rules = load_custom_rules(&ctx.store).map(|v| v.len()).unwrap_or(0);
    let events = ctx.store.event_count().unwrap_or(0);
    let active_bans = ctx.bans.active_count(now.max(0) as u64);

    Json(serde_json::json!({
        "version": env!("CARGO_PKG_VERSION"),
        "pid": std::process::id(),
        "started_at": ctx.started_at,
        "now": now,
        "uptime_secs": (now - ctx.started_at).max(0),
        "listen": &ctx.listen,
        "tls_listen": &ctx.tls_listen,
        "admin_listen": state.server.admin.listen,
        "workers": state.server.workers,
        "apps": apps,
        "acl_rules": acl_rules,
        "custom_rules": custom_rules,
        "detection_rules": state.detection_rule_count(),
        "upstreams": state.upstream_count(),
        "events": events,
        "active_bans": active_bans,
    }))
    .into_response()
}

/// 导出可迁移的配置快照（不含事件与日志）。
async fn system_backup(State(ctx): State<Ctx>, headers: HeaderMap) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }

    let mut settings = serde_json::Map::new();
    for key in [
        "server",
        "tls",
        "protection",
        "real_ip",
        "acl",
        "limits",
        "ratelimit",
        "challenge",
        "logging",
        "storage",
        "rule_feeds",
        CUSTOM_RULES_KEY,
        "geoip_db",
    ] {
        if let Ok(Some(v)) = ctx.store.get_setting::<serde_json::Value>(key) {
            settings.insert(key.to_string(), v);
        }
    }

    let applications: Vec<homewaf_config::Application> =
        ctx.store.list_applications().unwrap_or_default();
    let acl_rules = ctx.store.list_acl_rules().unwrap_or_default();
    let custom_rules = load_custom_rules(&ctx.store).unwrap_or_default();

    let body = serde_json::json!({
        "product": "homewaf",
        "version": env!("CARGO_PKG_VERSION"),
        "exported_at": homewaf_acl::now_unix(),
        "applications": applications,
        "settings": settings,
        "acl_rules": acl_rules,
        "custom_rules": custom_rules,
    });

    let filename = format!("homewaf-backup-{}.json", homewaf_acl::now_unix());
    record_audit(&ctx, "admin", "", "backup_export", &filename, "ok", "已导出配置快照");
    notify::send_async(
        ctx.store.clone(),
        notify::Severity::High,
        "config_change",
        "控制台配置备份已导出".to_string(),
        format!("文件名：{filename}"),
    );
    (
        [
            (
                axum::http::header::CONTENT_TYPE,
                "application/json; charset=utf-8".to_string(),
            ),
            (
                axum::http::header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{filename}\""),
            ),
        ],
        serde_json::to_string_pretty(&body).unwrap_or_default(),
    )
        .into_response()
}

#[derive(Deserialize)]
struct PruneInput {
    /// 保留天数
    days: u32,
}

/// 清理过期事件。只删事件，不动配置与封禁记录。
async fn system_prune(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Json(input): Json<PruneInput>,
) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }
    let days = input.days.clamp(1, 3_650) as i64;
    let before = homewaf_acl::now_unix() - days * 86_400;
    match ctx.store.prune_events(before) {
        Ok(removed) => {
            record_audit(
                &ctx,
                "admin",
                "",
                "events_prune",
                "events",
                "ok",
                &format!("清理 {days} 天前事件共 {removed} 条"),
            );
            notify::send_async(
                ctx.store.clone(),
                notify::Severity::High,
                "config_change",
                "安全事件历史已被清理".to_string(),
                format!("清理 {days} 天前事件，共删除 {removed} 条"),
            );
            Json(serde_json::json!({
                "ok": true,
                "removed": removed,
                "before": before,
            }))
            .into_response()
        }
        Err(e) => internal(e).into_response(),
    }
}

async fn list_custom_rules(State(ctx): State<Ctx>, headers: HeaderMap) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }
    match load_custom_rules(&ctx.store) {
        Ok(rules) => Json(rules).into_response(),
        Err(e) => internal(e).into_response(),
    }
}

async fn export_custom_rules(State(ctx): State<Ctx>, headers: HeaderMap) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }
    let rules = match load_custom_rules(&ctx.store) {
        Ok(rules) => rules,
        Err(e) => return internal(e).into_response(),
    };
    let filename = format!("homewaf-custom-rules-{}.json", homewaf_acl::now_unix());
    (
        [
            (
                axum::http::header::CONTENT_TYPE,
                "application/json; charset=utf-8".to_string(),
            ),
            (
                axum::http::header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{filename}\""),
            ),
        ],
        serde_json::to_string_pretty(&rules).unwrap_or_default(),
    )
        .into_response()
}

/// 兼容雷池导出的三种形态：裸数组、`{"rules": [...]}`、`{"data": [...]}`。
#[derive(Deserialize)]
#[serde(untagged)]
enum RulesPayload {
    List(Vec<homewaf_config::CustomRule>),
    Wrapper {
        #[serde(default)]
        rules: Vec<homewaf_config::CustomRule>,
        #[serde(default)]
        data: Vec<homewaf_config::CustomRule>,
    },
}

#[derive(Deserialize)]
struct ImportQuery {
    /// append 追加（按 id 去重），默认整体替换
    #[serde(default)]
    mode: Option<String>,
}

async fn import_custom_rules(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Query(q): Query<ImportQuery>,
    Json(payload): Json<RulesPayload>,
) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }

    let incoming = match payload {
        RulesPayload::List(v) => v,
        RulesPayload::Wrapper { rules, data } => {
            if !rules.is_empty() {
                rules
            } else {
                data
            }
        }
    };

    let now = homewaf_acl::now_unix();
    let mut rules: Vec<homewaf_config::CustomRule> = Vec::with_capacity(incoming.len());
    for (i, mut rule) in incoming.into_iter().enumerate() {
        if rule.action > 1 {
            return (
                StatusCode::BAD_REQUEST,
                format!(
                    "第 {} 条规则的 action 只能是 0（白名单）或 1（黑名单）",
                    i + 1
                ),
            )
                .into_response();
        }
        rule.pattern.retain(|group| !group.is_empty());
        if rule.pattern.is_empty() {
            return (
                StatusCode::BAD_REQUEST,
                format!("第 {} 条规则的 pattern 不能为空", i + 1),
            )
                .into_response();
        }
        if rule.id.trim().is_empty() {
            rule.id = format!("lei-{now}-{i}");
        }
        if rule.name.trim().is_empty() {
            rule.name = rule.id.clone();
        }
        rules.push(rule);
    }

    let merged = if q.mode.as_deref() == Some("append") {
        let mut existing = load_custom_rules(&ctx.store).unwrap_or_default();
        for rule in rules {
            match existing.iter_mut().find(|r| r.id == rule.id) {
                Some(old) => *old = rule,
                None => existing.push(rule),
            }
        }
        existing
    } else {
        rules
    };

    let value = match serde_json::to_value(&merged) {
        Ok(v) => v,
        Err(e) => return internal(e).into_response(),
    };
    if let Err(e) = ctx.store.set_setting(CUSTOM_RULES_KEY, &value, now) {
        return internal(e).into_response();
    }

    match reload_state(&ctx) {
        Ok(()) => Json(serde_json::json!({"ok": true, "count": merged.len()})).into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            format!("已写入数据库，但重载失败：{e}"),
        )
            .into_response(),
    }
}

// ============================================================
// 雷池（SafeLine）配置同步
// ============================================================

async fn leichi_sync(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Json(req): Json<leichi::SyncRequest>,
) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }
    let preview = req.preview;
    let store = ctx.store.clone();
    // 同步要串行发几十个 HTTP 请求，放到阻塞线程，不占 tokio worker
    let result = tokio::task::spawn_blocking(move || leichi::sync(&store, &req)).await;
    let report = match result {
        Ok(Ok(report)) => report,
        Ok(Err(e)) => return (StatusCode::BAD_REQUEST, e).into_response(),
        Err(e) => return internal(format!("同步任务异常：{e}")).into_response(),
    };

    if !preview {
        if let Err(e) = reload_state(&ctx) {
            return (
                StatusCode::BAD_REQUEST,
                format!("已写入数据库，但重载失败：{e}"),
            )
                .into_response();
        }
    }
    Json(report).into_response()
}

async fn leichi_last(State(ctx): State<Ctx>, headers: HeaderMap) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }
    match leichi::last_report(&ctx.store) {
        Ok(v) => Json(v).into_response(),
        Err(e) => internal(e).into_response(),
    }
}

async fn leichi_config(State(ctx): State<Ctx>, headers: HeaderMap) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }
    let (url, token) = leichi::saved_config(&ctx.store);
    Json(serde_json::json!({
        "url": url,
        "token": token,
        "last": leichi::last_report(&ctx.store).unwrap_or(serde_json::Value::Null),
    }))
    .into_response()
}

// ============================================================
// IP 组订阅
// ============================================================

#[derive(Deserialize)]
struct FeedInput {
    name: String,
    /// 中文名称，仅用于展示
    #[serde(default)]
    label: Option<String>,
    url: String,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    scope: Option<Vec<String>>,
}

/// 把简化输入构造成完整的订阅配置。未提供的字段用默认值。
fn build_group(input: &FeedInput) -> Result<homewaf_config::IpGroup, String> {
    use homewaf_config::*;

    let name = input.name.trim();
    if name.is_empty() {
        return Err("名称不能为空".into());
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err("名称只能包含字母、数字、横线和下划线".into());
    }

    let url = input.url.trim();
    if !url.starts_with("https://") {
        return Err("订阅地址必须是 HTTPS（明文 HTTP 可能被中间人投毒）".into());
    }

    let action = match input.action.as_deref().unwrap_or("block") {
        "allow" => IpGroupAction::Allow,
        "block" => IpGroupAction::Block,
        "challenge" => IpGroupAction::Challenge,
        "log" => IpGroupAction::Log,
        other => {
            return Err(format!(
                "动作 `{other}` 非法（allow / block / challenge / log）"
            ))
        }
    };

    Ok(IpGroup {
        name: name.to_string(),
        label: input.label.as_deref().unwrap_or("").trim().to_string(),
        enabled: input.enabled.unwrap_or(true),
        source: IpGroupSource {
            url: url.to_string(),
            kind: IpGroupSourceKind::Http,
            aliyun: Default::default(),
            format: FeedFormat::Auto,
            interval: Duration::from_secs(3600),
            timeout: Duration::from_secs(15),
            headers: std::collections::BTreeMap::new(),
        },
        action,
        scope: input.scope.clone().unwrap_or_default(),
        expires: Duration::from_secs(86_400),
        guards: IpGroupGuards::default(),
        on_failure: OnFailure::KeepLast,
    })
}

async fn list_feeds(State(ctx): State<Ctx>, headers: HeaderMap) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }
    match ctx.store.list_ip_groups() {
        Ok(groups) => {
            let mut out = Vec::new();
            for g in groups {
                match serde_json::from_str::<homewaf_config::IpGroup>(&g.body) {
                    Ok(mut group) => {
                        group.enabled = g.enabled;
                        out.push(group);
                    }
                    Err(e) => {
                        tracing::warn!(name = %g.name, error = %e, "订阅数据损坏，已跳过");
                    }
                }
            }
            Json(out).into_response()
        }
        Err(e) => internal(e).into_response(),
    }
}

async fn upsert_feed(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Json(input): Json<FeedInput>,
) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }

    let group = match build_group(&input) {
        Ok(g) => g,
        Err(e) => return (StatusCode::BAD_REQUEST, e).into_response(),
    };

    save_ip_group(&ctx, group)
}

/// 写入 IP 组订阅并立即重载。
///
/// 保存成功不代表拉取成功：拉取失败只记在 `feed_failures` 里，
/// 不告诉用户的话，他会以为防护已经生效了。
fn save_ip_group(ctx: &AdminState, group: homewaf_config::IpGroup) -> Response {
    // scope 指向不存在的应用会让整次重载失败，必须在写库之前挡住：
    // 否则会出现"配置已存下、但运行时没生效"的中间态，用户完全看不出来。
    let app_ids = match ctx.store.list_applications::<homewaf_config::Application>() {
        Ok(apps) => apps.into_iter().map(|a| a.id).collect::<Vec<_>>(),
        Err(e) => return internal(e).into_response(),
    };
    if let Err(e) = validate_ip_group(&group, &app_ids) {
        return (StatusCode::BAD_REQUEST, e).into_response();
    }

    let now = homewaf_acl::now_unix();
    if let Err(e) = ctx
        .store
        .upsert_ip_group(&group.name, group.enabled, &group, now)
    {
        return internal(e).into_response();
    }

    match reload_state(ctx) {
        Ok(()) => {
            let snapshot = ctx.shared.load_full();
            if let Some((_, err)) = snapshot
                .feed_failures
                .iter()
                .find(|(n, _)| n == &group.name)
            {
                return Json(serde_json::json!({
                    "ok": true,
                    "name": group.name,
                    "warning": format!("订阅已保存，但首次拉取失败：{err}"),
                }))
                .into_response();
            }
            Json(serde_json::json!({"ok": true, "name": group.name})).into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            format!("已保存，但加载订阅失败：{e}"),
        )
            .into_response(),
    }
}

async fn delete_feed(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }
    match ctx.store.delete_ip_group(&name) {
        Ok(true) => match reload_state(&ctx) {
            Ok(()) => Json(serde_json::json!({"ok": true})).into_response(),
            Err(e) => (StatusCode::BAD_REQUEST, format!("已删除，但重载失败：{e}")).into_response(),
        },
        Ok(false) => (StatusCode::NOT_FOUND, "订阅不存在").into_response(),
        Err(e) => internal(e).into_response(),
    }
}

/// 立即重新拉取。本质就是触发一次重载——`load_state_from_db` 会重新加载所有启用的订阅。
///
/// 注意重载会遵守各自的 `interval`：没到点的组不会联网，直接复用本地快照。
/// 这种情况下要如实告诉用户"没真的去拉"，否则"刷新"就成了假按钮。
async fn refresh_feed(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Query(q): Query<RefreshQuery>,
) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }
    let force = q.force;

    let interval = ctx.store.list_ip_groups().ok().and_then(|rows| {
        rows.iter()
            .find(|r| r.name == name)
            .and_then(|r| serde_json::from_str::<homewaf_config::IpGroup>(&r.body).ok())
            .map(|g| g.source.interval.as_secs() as i64)
    });
    let last = ctx.store.feed_state_updated_at(&name).ok().flatten();
    let now = homewaf_acl::now_unix();
    // 强制更新无视检查间隔；普通刷新仍受 interval 节流（用本地快照，不重复联网）
    let not_due = !force
        && match (interval, last) {
            (Some(interval), Some(last)) => now.saturating_sub(last) < interval,
            _ => false,
        };

    // force 时对该订阅跳过变更幅度软护栏；重载是重活，放 blocking 线程
    let feed_name = if force { Some(name.clone()) } else { None };
    let ctx2 = ctx.clone();
    let reload = tokio::task::spawn_blocking(move || {
        reload_state_sync_feed(&ctx2, force, feed_name.as_deref())
    })
    .await;

    match reload {
        Ok(Ok(())) => {
            let snapshot = ctx.shared.load_full();
            if let Some((_, err)) = snapshot.feed_failures.iter().find(|(n, _)| n == &name) {
                return Json(serde_json::json!({
                    "ok": true,
                    "warning": format!("刷新失败：{err}"),
                }))
                .into_response();
            }
            if not_due {
                let minutes = interval.unwrap_or(0) / 60;
                return Json(serde_json::json!({
                    "ok": true,
                    "warning": format!("距上次拉取不足 {minutes} 分钟，本次未重新联网，仍使用本地快照"),
                }))
                .into_response();
            }
            Json(serde_json::json!({"ok": true})).into_response()
        }
        Ok(Err(e)) => (StatusCode::BAD_REQUEST, e).into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("重载任务异常：{e}"),
        )
            .into_response(),
    }
}

// ============================================================
// 规则包订阅
// ============================================================

#[derive(Serialize)]
struct RuleFeedsView {
    feeds: Vec<homewaf_config::RuleFeed>,
    statuses: Vec<homewaf_proxy::RuleFeedStatus>,
}

async fn list_rule_feeds(State(ctx): State<Ctx>, headers: HeaderMap) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }

    let feeds = match homewaf_proxy::load_rule_feed_configs(&ctx.store) {
        Ok(f) => f,
        Err(e) => return internal(e).into_response(),
    };
    let statuses = ctx.shared.load_full().rule_feeds.clone();
    Json(RuleFeedsView { feeds, statuses }).into_response()
}

/// 复用完整配置校验：规则包订阅的约束和 YAML 模式完全一致。
fn validate_rule_feed(feed: &homewaf_config::RuleFeed) -> Result<(), String> {
    let probe = homewaf_config::Config {
        rule_feeds: vec![feed.clone()],
        ..Default::default()
    };
    let report = probe.validate();
    if report.has_errors() {
        return Err(report
            .errors
            .iter()
            .map(|e| format!("{}: {}", e.path, e.message))
            .collect::<Vec<_>>()
            .join("；"));
    }
    Ok(())
}

/// 把订阅配置写回设置项，返回修改前的值供回滚。
fn save_rule_feed_configs(
    ctx: &AdminState,
    feeds: &[homewaf_config::RuleFeed],
) -> Result<Vec<homewaf_config::RuleFeed>, String> {
    let old = homewaf_proxy::load_rule_feed_configs(&ctx.store)?;
    let value = serde_json::to_value(feeds).map_err(|e| format!("序列化订阅配置失败：{e}"))?;
    let now = homewaf_acl::now_unix();
    ctx.store
        .set_setting(homewaf_proxy::RULE_FEEDS_SETTING, &value, now)
        .map_err(|e| format!("写入订阅配置失败：{e}"))?;
    Ok(old)
}

async fn upsert_rule_feed(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Json(feed): Json<homewaf_config::RuleFeed>,
) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }

    if let Err(e) = validate_rule_feed(&feed) {
        return (StatusCode::BAD_REQUEST, e).into_response();
    }

    save_rule_feed(&ctx, feed)
}

/// 写入规则包订阅并强制拉取一次，让用户立刻看到版本与验签结果。
fn save_rule_feed(ctx: &AdminState, feed: homewaf_config::RuleFeed) -> Response {
    let mut feeds = match homewaf_proxy::load_rule_feed_configs(&ctx.store) {
        Ok(f) => f,
        Err(e) => return internal(e).into_response(),
    };
    match feeds.iter_mut().find(|f| f.name == feed.name) {
        Some(existing) => *existing = feed.clone(),
        None => feeds.push(feed.clone()),
    }

    let old = match save_rule_feed_configs(ctx, &feeds) {
        Ok(old) => old,
        Err(e) => return internal(e).into_response(),
    };

    // 保存后强制拉取一次，让用户立刻看到版本与验签结果
    match reload_state_with(ctx, true) {
        Ok(()) => {
            let snapshot = ctx.shared.load_full();
            if let Some(status) = snapshot.rule_feeds.iter().find(|s| s.name == feed.name) {
                if let Some(err) = &status.error {
                    return Json(serde_json::json!({
                        "ok": true,
                        "warning": format!("订阅已保存，但首次拉取失败：{err}"),
                    }))
                    .into_response();
                }
            }
            Json(serde_json::json!({"ok": true, "name": feed.name})).into_response()
        }
        Err(e) => {
            // 重载失败（比如规则与内置规则冲突）时回滚，避免留下一个起不来的配置
            let _ = save_rule_feed_configs(ctx, &old);
            (StatusCode::BAD_REQUEST, format!("已保存，但加载失败：{e}")).into_response()
        }
    }
}

async fn delete_rule_feed(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }

    let mut feeds = match homewaf_proxy::load_rule_feed_configs(&ctx.store) {
        Ok(f) => f,
        Err(e) => return internal(e).into_response(),
    };
    let before = feeds.len();
    feeds.retain(|f| f.name != name);
    if feeds.len() == before {
        return (StatusCode::NOT_FOUND, "规则包订阅不存在").into_response();
    }

    let old = match save_rule_feed_configs(&ctx, &feeds) {
        Ok(old) => old,
        Err(e) => return internal(e).into_response(),
    };
    // 缓存也要清掉，否则重新添加同名订阅时会先载入旧规则
    let _ = ctx.store.delete_rule_feed_package(&name);

    match reload_state(&ctx) {
        Ok(()) => Json(serde_json::json!({"ok": true})).into_response(),
        Err(e) => {
            let _ = save_rule_feed_configs(&ctx, &old);
            (StatusCode::BAD_REQUEST, format!("已删除，但重载失败：{e}")).into_response()
        }
    }
}

async fn refresh_rule_feed(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }

    let feeds = match homewaf_proxy::load_rule_feed_configs(&ctx.store) {
        Ok(f) => f,
        Err(e) => return internal(e).into_response(),
    };
    if !feeds.iter().any(|f| f.name == name) {
        return (StatusCode::NOT_FOUND, "规则包订阅不存在").into_response();
    }

    match reload_state_with(&ctx, true) {
        Ok(()) => {
            let snapshot = ctx.shared.load_full();
            match snapshot.rule_feeds.iter().find(|s| s.name == name) {
                Some(status) if !status.enabled => {
                    Json(serde_json::json!({"ok": true, "warning": "订阅已停用，未拉取"}))
                        .into_response()
                }
                Some(status) if status.error.is_some() => Json(serde_json::json!({
                    "ok": true,
                    "warning": format!("刷新失败：{}", status.error.as_deref().unwrap_or("")),
                }))
                .into_response(),
                Some(_) => Json(serde_json::json!({"ok": true})).into_response(),
                None => (StatusCode::NOT_FOUND, "订阅未生效").into_response(),
            }
        }
        Err(e) => (StatusCode::BAD_REQUEST, e).into_response(),
    }
}

// ============================================================
// 统一订阅源
// ============================================================
//
// IP 组订阅与规则包订阅在运行时走两条完全不同的路：前者编译成 ACL 规则，
// 后者进检测引擎。但站在用户视角它们是同一件事——填一个 HTTPS 地址、定期拉，
// 拉回来的东西自动生效。所以控制台只暴露一个「订阅源」对象，用 `kind` 区分；
// 存储与校验仍各自独立，合并的是入口，不是语义。

/// IP 组订阅：拉 CIDR 列表，命中后按 IP 放行/拦截。
const KIND_IP_LIST: &str = "ip_list";
/// 规则包订阅：拉签名规则包，补充检测引擎的规则。
const KIND_RULE_PACK: &str = "rule_pack";

fn kind_label(kind: &str) -> &'static str {
    match kind {
        KIND_IP_LIST => "IP 组",
        KIND_RULE_PACK => "检测规则",
        _ => "未知",
    }
}

fn ip_action_str(action: homewaf_config::IpGroupAction) -> &'static str {
    use homewaf_config::IpGroupAction;
    match action {
        IpGroupAction::Allow => "allow",
        IpGroupAction::Block => "block",
        IpGroupAction::Challenge => "challenge",
        IpGroupAction::Log => "log",
    }
}

/// 中文名称为空时回退到机器标识，保证界面上永远有个可读的名字。
fn display_name(label: &str, name: &str) -> String {
    let label = label.trim();
    if label.is_empty() {
        name.to_string()
    } else {
        label.to_string()
    }
}

/// 控制台展示用的订阅视图。
///
/// `config` 原样带回完整配置，编辑表单直接回填，避免前端再维护一套字段映射。
#[derive(Serialize)]
struct SubscriptionView {
    kind: &'static str,
    kind_label: &'static str,
    name: String,
    label: String,
    /// 中文名称（为空时等于 name）
    display_name: String,
    url: String,
    enabled: bool,
    /// 生效条目数：IP 组是 CIDR 条数，规则包是规则条数
    entries: usize,
    /// `ok` / `error` / `pending` / `disabled`
    status: &'static str,
    /// 规则包来源：`remote` / `cache` / `none`
    source: Option<String>,
    /// IP 组：命中动作
    action: Option<&'static str>,
    /// 最近一次成功拉取时间
    last_fetch: Option<i64>,
    next_check: Option<i64>,
    error: Option<String>,
    config: serde_json::Value,
}

/// 状态优先级：停用 > 失败 > 还没拉到东西 > 正常。
fn feed_status(enabled: bool, has_error: bool, entries: usize) -> &'static str {
    if !enabled {
        "disabled"
    } else if has_error {
        "error"
    } else if entries == 0 {
        "pending"
    } else {
        "ok"
    }
}

fn ip_group_views(ctx: &AdminState) -> Result<Vec<SubscriptionView>, String> {
    let rows = ctx.store.list_ip_groups().map_err(|e| e.to_string())?;
    let snapshot = ctx.shared.load_full();
    let mut out = Vec::with_capacity(rows.len());

    for row in rows {
        let mut group: homewaf_config::IpGroup = match serde_json::from_str(&row.body) {
            Ok(g) => g,
            Err(e) => {
                tracing::warn!(name = %row.name, error = %e, "订阅数据损坏，已跳过");
                continue;
            }
        };
        group.enabled = row.enabled;

        let entries = ctx
            .store
            .load_feed_state(&group.name)
            .ok()
            .flatten()
            .map(|s| s.lines().filter(|l| !l.trim().is_empty()).count())
            .unwrap_or(0);
        let last_fetch = ctx.store.feed_state_updated_at(&group.name).ok().flatten();
        let error = snapshot
            .feed_failures
            .iter()
            .find(|(n, _)| n == &group.name)
            .map(|(_, e)| e.clone());
        let config = serde_json::to_value(&group).map_err(|e| e.to_string())?;

        out.push(SubscriptionView {
            kind: KIND_IP_LIST,
            kind_label: kind_label(KIND_IP_LIST),
            name: group.name.clone(),
            label: group.label.clone(),
            display_name: display_name(&group.label, &group.name),
            url: match group.source.kind {
                homewaf_config::IpGroupSourceKind::Http => group.source.url.clone(),
                homewaf_config::IpGroupSourceKind::AliyunEsa => {
                    format!("阿里云 ESA · SiteId {}", group.source.aliyun.site_id)
                }
            },
            enabled: group.enabled,
            entries,
            status: feed_status(group.enabled, error.is_some(), entries),
            source: None,
            action: Some(ip_action_str(group.action)),
            last_fetch,
            next_check: last_fetch.map(|t| t + group.source.interval.as_secs() as i64),
            error,
            config,
        });
    }
    Ok(out)
}

fn rule_feed_views(ctx: &AdminState) -> Result<Vec<SubscriptionView>, String> {
    let feeds = homewaf_proxy::load_rule_feed_configs(&ctx.store)?;
    let snapshot = ctx.shared.load_full();
    let mut out = Vec::with_capacity(feeds.len());

    for feed in feeds {
        let status = snapshot.rule_feeds.iter().find(|s| s.name == feed.name);
        // 运行时的 enabled 还考虑了「缓存缺失且自动更新关闭」的情况，以运行时为准
        let enabled = feed.enabled && status.map(|s| s.enabled).unwrap_or(true);
        let entries = status.map(|s| s.rule_count).unwrap_or(0);
        let error = status.and_then(|s| s.error.clone());
        let config = serde_json::to_value(&feed).map_err(|e| e.to_string())?;

        out.push(SubscriptionView {
            kind: KIND_RULE_PACK,
            kind_label: kind_label(KIND_RULE_PACK),
            name: feed.name.clone(),
            label: feed.label.clone(),
            display_name: display_name(&feed.label, &feed.name),
            url: feed.url.clone(),
            enabled,
            entries,
            status: feed_status(enabled, error.is_some(), entries),
            source: status.map(|s| s.source.clone()),
            action: None,
            last_fetch: status.and_then(|s| s.fetched_at),
            next_check: status.and_then(|s| s.next_check_at),
            error,
            config,
        });
    }
    Ok(out)
}

async fn list_subscriptions(State(ctx): State<Ctx>, headers: HeaderMap) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }

    let mut items = match ip_group_views(&ctx) {
        Ok(v) => v,
        Err(e) => return internal(e).into_response(),
    };
    match rule_feed_views(&ctx) {
        Ok(mut v) => items.append(&mut v),
        Err(e) => return internal(e).into_response(),
    }
    // 先按类型再按标识排序，保证同一类订阅挨在一起
    items.sort_by(|a, b| (a.kind, a.name.as_str()).cmp(&(b.kind, b.name.as_str())));

    Json(serde_json::json!({ "items": items })).into_response()
}

#[derive(Deserialize)]
struct SubscriptionInput {
    kind: String,
    /// 完整配置。用 Value 而不是合并成一个扁平结构：两类的字段差异太大，
    /// 摊平后每个字段都得是 Option，反而更容易写错。
    config: serde_json::Value,
}

async fn upsert_subscription(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Json(input): Json<SubscriptionInput>,
) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }

    match input.kind.as_str() {
        KIND_IP_LIST => {
            let mut group: homewaf_config::IpGroup = match serde_json::from_value(input.config) {
                Ok(g) => g,
                Err(e) => {
                    return (StatusCode::BAD_REQUEST, format!("IP 组配置不合法：{e}"))
                        .into_response()
                }
            };
            group.name = group.name.trim().to_string();
            group.label = group.label.trim().to_string();
            save_ip_group(&ctx, group)
        }
        KIND_RULE_PACK => {
            let mut feed: homewaf_config::RuleFeed = match serde_json::from_value(input.config) {
                Ok(f) => f,
                Err(e) => {
                    return (StatusCode::BAD_REQUEST, format!("规则包配置不合法：{e}"))
                        .into_response()
                }
            };
            feed.name = feed.name.trim().to_string();
            feed.label = feed.label.trim().to_string();
            if let Err(e) = validate_rule_feed(&feed) {
                return (StatusCode::BAD_REQUEST, e).into_response();
            }
            save_rule_feed(&ctx, feed)
        }
        other => (StatusCode::BAD_REQUEST, format!("未知订阅类型 `{other}`")).into_response(),
    }
}

/// IP 组订阅的入口校验。
///
/// `app_ids` 用于确认 `scope` 引用的应用真实存在——这类错误如果留到重载阶段，
/// 表现是"保存成功但没生效"，比直接报错难排查得多。
fn validate_ip_group(group: &homewaf_config::IpGroup, app_ids: &[String]) -> Result<(), String> {
    if group.name.is_empty() {
        return Err("订阅名称不能为空".into());
    }
    if group.name.chars().count() > 64 {
        return Err("订阅名称不能超过 64 个字符".into());
    }
    if !group
        .name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err("订阅名称只能包含字母、数字、横线和下划线".into());
    }
    if group.label.chars().count() > 64 {
        return Err("中文名称不能超过 64 个字符".into());
    }
    match group.source.kind {
        homewaf_config::IpGroupSourceKind::Http => {
            if !group.source.url.starts_with("https://") {
                return Err("订阅地址必须是 HTTPS（明文 HTTP 可能被中间人投毒）".into());
            }
        }
        homewaf_config::IpGroupSourceKind::AliyunEsa => {
            let a = &group.source.aliyun;
            if a.access_key_id.trim().is_empty()
                || a.access_key_secret.trim().is_empty()
                || a.site_id.trim().is_empty()
            {
                return Err("阿里云 ESA 来源需要 AccessKey ID / Secret 和站点 ID".into());
            }
            if a.region.trim().is_empty() {
                return Err("阿里云 ESA 来源需要填写地域".into());
            }
        }
    }
    if group.source.interval.as_secs() < 60 {
        return Err("拉取周期不能短于 60 秒".into());
    }
    if group.source.timeout.as_secs() == 0 {
        return Err("拉取超时不能为 0".into());
    }
    for scope in &group.scope {
        if !app_ids.iter().any(|id| id == scope) {
            return Err(format!("作用域引用了不存在的应用 `{scope}`"));
        }
    }
    Ok(())
}

fn parse_kind(kind: &str) -> Option<&'static str> {
    match kind {
        KIND_IP_LIST => Some(KIND_IP_LIST),
        KIND_RULE_PACK => Some(KIND_RULE_PACK),
        _ => None,
    }
}

async fn delete_subscription(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Path((kind, name)): Path<(String, String)>,
) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }
    match parse_kind(&kind) {
        Some(KIND_IP_LIST) => delete_feed(State(ctx), headers, Path(name)).await,
        Some(KIND_RULE_PACK) => delete_rule_feed(State(ctx), headers, Path(name)).await,
        _ => (StatusCode::BAD_REQUEST, format!("未知订阅类型 `{kind}`")).into_response(),
    }
}

async fn refresh_subscription(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Path((kind, name)): Path<(String, String)>,
    Query(q): Query<RefreshQuery>,
) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }
    match parse_kind(&kind) {
        Some(KIND_IP_LIST) => refresh_feed(State(ctx), headers, Path(name), Query(q)).await,
        Some(KIND_RULE_PACK) => refresh_rule_feed(State(ctx), headers, Path(name)).await,
        _ => (StatusCode::BAD_REQUEST, format!("未知订阅类型 `{kind}`")).into_response(),
    }
}

#[derive(Deserialize)]
struct RefreshQuery {
    /// 强制更新：IP 组订阅无视检查间隔立即联网，并跳过变更幅度软护栏。
    /// 宽松解析：接受 true/false/1/0/yes/no，避免前端或手调 API 传 `1` 时反序列化失败。
    #[serde(default, deserialize_with = "loose_bool")]
    force: bool,
}

/// 宽松 bool 解析：`true/1/yes/on`（不分大小写）为真，其余为假。
fn loose_bool<'de, D>(d: D) -> Result<bool, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let s = String::deserialize(d)?;
    Ok(matches!(
        s.trim().to_ascii_lowercase().as_str(),
        "true" | "1" | "yes" | "on"
    ))
}

/// 定期检查订阅是否需要更新。到点后重建运行时状态，`load_rule_feeds`
/// 会按各自的检查间隔只拉取到期的那几个。
fn spawn_rule_feed_scheduler(ctx: Ctx) {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(std::time::Duration::from_secs(60));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            ticker.tick().await;

            let store = ctx.store.clone();
            let due = tokio::task::spawn_blocking(move || {
                let feeds = homewaf_proxy::load_rule_feed_configs(&store)?;
                let cache = homewaf_proxy::StoreRuleFeedCache::new(&store);
                Ok::<bool, String>(homewaf_proxy::rule_feeds_due(
                    &feeds,
                    &cache,
                    homewaf_acl::now_unix(),
                ))
            })
            .await;

            match due {
                Ok(Ok(true)) => {
                    let reload_ctx = ctx.clone();
                    let result =
                        tokio::task::spawn_blocking(move || reload_state(&reload_ctx)).await;
                    match result {
                        Ok(Ok(())) => tracing::info!("规则包订阅检查完成"),
                        Ok(Err(e)) => tracing::warn!(error = %e, "规则包自动更新失败"),
                        Err(e) => tracing::warn!(error = %e, "规则包更新任务异常退出"),
                    }
                }
                Ok(Ok(false)) => {}
                Ok(Err(e)) => tracing::warn!(error = %e, "读取规则包订阅配置失败"),
                Err(e) => tracing::warn!(error = %e, "规则包检查任务异常退出"),
            }
        }
    });
}

// ============================================================
// 检测白名单
// ============================================================

#[derive(Deserialize)]
struct WhitelistInput {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    app: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    rule_id: Option<String>,
    #[serde(default)]
    note: Option<String>,
}

/// 把空字符串当成"不限制"。
fn non_empty(s: Option<String>) -> Option<String> {
    s.map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

fn build_whitelist(input: &WhitelistInput) -> Result<homewaf_store::WhitelistRow, String> {
    let app = non_empty(input.app.clone());
    let path = non_empty(input.path.clone());
    let rule_id = non_empty(input.rule_id.clone());

    // 三道限制全空等于"对所有请求关闭全部检测"，这是灾难性的配置
    if app.is_none() && path.is_none() && rule_id.is_none() {
        return Err(
            "白名单至少要指定应用、路径或规则之一。三个都空等于对所有请求关闭检测".to_string(),
        );
    }

    // 路径必须以 / 开头，否则前缀匹配会得到意外结果
    if let Some(p) = &path {
        if !p.starts_with('/') {
            return Err("路径必须以 / 开头".to_string());
        }
    }

    Ok(homewaf_store::WhitelistRow {
        id: non_empty(input.id.clone())
            .unwrap_or_else(|| format!("wl-{}", homewaf_acl::now_unix())),
        app,
        path,
        rule_id,
        note: non_empty(input.note.clone()),
    })
}

async fn list_whitelist(State(ctx): State<Ctx>, headers: HeaderMap) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }
    match ctx.store.list_whitelist() {
        Ok(rows) => Json(rows).into_response(),
        Err(e) => internal(e).into_response(),
    }
}

async fn upsert_whitelist(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Json(input): Json<WhitelistInput>,
) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }

    let row = match build_whitelist(&input) {
        Ok(r) => r,
        Err(e) => return (StatusCode::BAD_REQUEST, e).into_response(),
    };

    let now = homewaf_acl::now_unix();
    if let Err(e) = ctx.store.upsert_whitelist(&row, now) {
        return internal(e).into_response();
    }

    match reload_state(&ctx) {
        Ok(()) => Json(serde_json::json!({"ok": true, "id": row.id})).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, format!("已保存，但重载失败：{e}")).into_response(),
    }
}

async fn delete_whitelist(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }
    match ctx.store.delete_whitelist(&id) {
        Ok(true) => match reload_state(&ctx) {
            Ok(()) => Json(serde_json::json!({"ok": true})).into_response(),
            Err(e) => (StatusCode::BAD_REQUEST, format!("已删除，但重载失败：{e}")).into_response(),
        },
        Ok(false) => (StatusCode::NOT_FOUND, "白名单不存在").into_response(),
        Err(e) => internal(e).into_response(),
    }
}

// ============================================================
// 证书管理
// ============================================================

/// 远程部署 API Token 的设置键。第三方用 `X-SLCE-API-Token` 请求头携带。
const API_TOKEN_KEY: &str = "api_token";

#[derive(Debug, Serialize)]
struct CertView {
    id: i64,
    name: String,
    domains: Vec<String>,
    not_before: i64,
    not_after: i64,
    is_default: bool,
    issuer: String,
    serial: String,
    created_at: i64,
    updated_at: i64,
    expired: bool,
    /// 是否有可用私钥。雷池同步来的 ACME 托管证书只有证书链，缺私钥无法用于 TLS
    has_key: bool,
}

fn split_domains(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .collect()
}

fn cert_view(row: &CertificateRow) -> CertView {
    // issuer / serial 不单独存列，展示时从 PEM 现算（证书数量很少）
    let info = certs::parse_cert(&row.cert_pem).ok();
    let domains = if row.domains.trim().is_empty() {
        info.as_ref()
            .map(|i| split_domains(&i.domains))
            .unwrap_or_default()
    } else {
        split_domains(&row.domains)
    };
    let (issuer, serial) = info.map(|i| (i.issuer, i.serial)).unwrap_or_default();
    CertView {
        id: row.id,
        name: row.name.clone(),
        domains,
        not_before: row.not_before,
        not_after: row.not_after,
        is_default: row.is_default,
        issuer,
        serial,
        created_at: row.created_at,
        updated_at: row.updated_at,
        expired: row.not_after > 0 && row.not_after <= homewaf_acl::now_unix(),
        has_key: !row.cert_pem.trim().is_empty() && !row.key_pem.trim().is_empty(),
    }
}

async fn list_certs(State(ctx): State<Ctx>, headers: HeaderMap) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }
    match ctx.store.list_certificates() {
        Ok(rows) => {
            let views: Vec<CertView> = rows.iter().map(cert_view).collect();
            Json(serde_json::json!({"total": views.len(), "certs": views})).into_response()
        }
        Err(e) => internal(e).into_response(),
    }
}

#[derive(Debug, Default, Deserialize)]
struct CertUploadBody {
    name: Option<String>,
    cert_pem: Option<String>,
    key_pem: Option<String>,
    /// 第三方常见命名
    cert: Option<String>,
    key: Option<String>,
}

async fn create_cert(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Json(body): Json<CertUploadBody>,
) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }
    match save_cert(&ctx, None, body) {
        Ok(id) => Json(serde_json::json!({"ok": true, "id": id})).into_response(),
        Err((status, msg)) => (status, msg).into_response(),
    }
}

async fn update_cert(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Json(body): Json<CertUploadBody>,
) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }
    match save_cert(&ctx, Some(id), body) {
        Ok(id) => Json(serde_json::json!({"ok": true, "id": id})).into_response(),
        Err((status, msg)) => (status, msg).into_response(),
    }
}

async fn delete_cert(State(ctx): State<Ctx>, headers: HeaderMap, Path(id): Path<i64>) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }
    match delete_cert_inner(&ctx, id) {
        Ok(()) => Json(serde_json::json!({"ok": true})).into_response(),
        Err((status, msg)) => (status, msg).into_response(),
    }
}

async fn set_default_cert(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Path(id): Path<i64>,
) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }
    match ctx.store.set_default_certificate(id) {
        Ok(true) => match reload_state(&ctx) {
            Ok(()) => Json(serde_json::json!({"ok": true})).into_response(),
            Err(e) => (
                StatusCode::BAD_REQUEST,
                format!("已设置默认证书，但重载失败：{e}"),
            )
                .into_response(),
        },
        Ok(false) => (StatusCode::NOT_FOUND, "证书不存在").into_response(),
        Err(e) => internal(e).into_response(),
    }
}

fn delete_cert_inner(ctx: &AdminState, id: i64) -> Result<(), ApiError> {
    // 证书删除是不可逆的管理动作，先取出名称留审计线索
    let name = ctx
        .store
        .get_certificate(id)
        .map_err(internal)?
        .map(|c| c.name)
        .unwrap_or_default();
    match ctx.store.delete_certificate(id).map_err(internal)? {
        true => {
            tracing::info!(target: "homewaf.security", cert_id = id, name = %name, "证书已删除");
            record_audit(ctx, "admin", "", "cert_delete", &format!("cert:{id}"), "ok", &name);
            // 删掉的正好是默认证书时，重新指定一张，避免没有兜底证书
            let rows = ctx.store.list_certificates().map_err(internal)?;
            if !rows.iter().any(|r| r.is_default) {
                if let Some(first) = rows.first() {
                    let _ = ctx.store.set_default_certificate(first.id);
                }
            }
            reload_state(ctx)
                .map_err(|e| (StatusCode::BAD_REQUEST, format!("已删除，但重载失败：{e}")))
        }
        false => Err((StatusCode::NOT_FOUND, "证书不存在".to_string())),
    }
}

/// 校验并保存一张证书。`id` 为 `Some` 时更新，否则新增。
fn save_cert(ctx: &AdminState, id: Option<i64>, body: CertUploadBody) -> Result<i64, ApiError> {
    let existing = match id {
        Some(i) => ctx.store.get_certificate(i).map_err(internal)?,
        None => None,
    };
    if id.is_some() && existing.is_none() {
        return Err((StatusCode::NOT_FOUND, "证书不存在".to_string()));
    }

    let cert_pem = body
        .cert_pem
        .or(body.cert)
        .unwrap_or_default()
        .trim()
        .to_string();
    if cert_pem.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "缺少证书 PEM".to_string()));
    }

    // 更新时允许不传私钥，沿用原来的
    let key_pem = match body.key_pem.or(body.key) {
        Some(k) if !k.trim().is_empty() => k.trim().to_string(),
        _ => existing
            .as_ref()
            .map(|r| r.key_pem.clone())
            .unwrap_or_default(),
    };
    if key_pem.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "缺少私钥 PEM".to_string()));
    }

    // 先验证证书与私钥匹配：不匹配的证书进了库，只会让整站 TLS 握手失败
    homewaf_proxy::tls::load_certified_key(&cert_pem, &key_pem)
        .map_err(|e| (StatusCode::BAD_REQUEST, e))?;
    let info = certs::parse_cert(&cert_pem).map_err(|e| (StatusCode::BAD_REQUEST, e))?;

    let name = body
        .name
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| existing.as_ref().map(|r| r.name.clone()))
        .or_else(|| {
            info.domains
                .split(',')
                .next()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_else(|| "未命名证书".to_string());

    let now = homewaf_acl::now_unix();
    let saved_id = match id {
        Some(i) => {
            let updated = ctx
                .store
                .update_certificate(
                    i,
                    &name,
                    &cert_pem,
                    &key_pem,
                    &info.domains,
                    info.not_before,
                    info.not_after,
                    now,
                )
                .map_err(internal)?;
            if !updated {
                return Err((StatusCode::NOT_FOUND, "证书不存在".to_string()));
            }
            i
        }
        None => ctx
            .store
            .insert_certificate(
                &name,
                &cert_pem,
                &key_pem,
                &info.domains,
                info.not_before,
                info.not_after,
                now,
            )
            .map_err(internal)?,
    };

    // 第一张证书自动成为默认证书：客户端不带 SNI 时要有兜底
    let rows = ctx.store.list_certificates().map_err(internal)?;
    if !rows.iter().any(|r| r.is_default) {
        ctx.store
            .set_default_certificate(saved_id)
            .map_err(internal)?;
    }

    reload_state(ctx).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            format!("证书已保存，但重载失败：{e}"),
        )
    })?;

    tracing::info!(
        target: "homewaf.security",
        cert_id = saved_id,
        name = %name,
        domains = %info.domains,
        action = if id.is_some() { "更新" } else { "新增" },
        "证书已保存"
    );

    Ok(saved_id)
}

// ============================================================
// 远程部署 API Token
// ============================================================

async fn get_api_token(State(ctx): State<Ctx>, headers: HeaderMap) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }
    let token = ctx
        .store
        .get_setting::<String>(API_TOKEN_KEY)
        .ok()
        .flatten()
        .unwrap_or_default();
    Json(serde_json::json!({
        "token": token,
        "configured": !token.trim().is_empty(),
    }))
    .into_response()
}

async fn rotate_api_token(State(ctx): State<Ctx>, headers: HeaderMap) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }
    let token = match random_token() {
        Ok(t) => t,
        Err(e) => return internal(e).into_response(),
    };
    match ctx
        .store
        .set_setting(API_TOKEN_KEY, &token, homewaf_acl::now_unix())
    {
        Ok(()) => {
            record_audit(&ctx, "admin", "", "api_token_rotate", "api_token", "ok", "已轮换 API Token");
            notify::send_async(
                ctx.store.clone(),
                notify::Severity::High,
                "config_change",
                "HomeWAF API Token 已轮换".to_string(),
                "请及时更新 Certd 或第三方部署脚本中的 Token".to_string(),
            );
            Json(serde_json::json!({"ok": true, "token": token})).into_response()
        }
        Err(e) => internal(e).into_response(),
    }
}

/// 生成高熵随机令牌（fail-closed：系统随机源不可用时直接报错，绝不退回可预测时间戳）。
fn random_token() -> Result<String, String> {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut buf = [0u8; 32];
    SystemRandom::new()
        .fill(&mut buf)
        .map_err(|_| "系统安全随机源不可用，已拒绝生成令牌".to_string())?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

/// 校验第三方请求头里的 API Token（常量时间比较 + 可选来源网段限制 + 审计日志）。
fn api_token_ok_with_peer(
    state: &AdminState,
    headers: &HeaderMap,
    peer: Option<IpAddr>,
    path: &str,
) -> bool {
    let real_ip = state.shared.load_full().real_ip.clone();
    let caller = source_ip(&real_ip, headers, peer).or(peer);
    let caller_str = caller.map(|i| i.to_string()).unwrap_or_default();
    let sec = load_admin_security(&state.store);

    if !sec.api_token_allowed_cidrs.is_empty() {
        let allowed = caller.is_some_and(|ip| {
            sec.api_token_allowed_cidrs
                .iter()
                .filter_map(|s| s.trim().parse::<ipnet::IpNet>().ok())
                .any(|net| net.contains(&ip))
        });
        if !allowed {
            record_audit(
                state,
                "api_token",
                &caller_str,
                "open_api_auth",
                path,
                "denied",
                "来源 IP 不在 api_token_allowed_cidrs 白名单内",
            );
            notify::send_async(
                state.store.clone(),
                notify::Severity::High,
                "auth_token_failure",
                "开放 API 拒绝非白名单来源".to_string(),
                format!("路径：{path}，来源 IP：{caller_str}"),
            );
            return false;
        }
    }

    let Ok(Some(expected)) = state.store.get_setting::<String>(API_TOKEN_KEY) else {
        record_audit(
            state,
            "api_token",
            &caller_str,
            "open_api_auth",
            path,
            "denied",
            "未配置 API Token",
        );
        return false;
    };
    let expected = expected.trim();
    if expected.is_empty() {
        return false;
    }
    let ok = headers
        .get("x-slce-api-token")
        .and_then(|v| v.to_str().ok())
        .map(|t| ct_eq(t.trim().as_bytes(), expected.as_bytes()))
        .unwrap_or(false);
    if !ok {
        record_audit(
            state,
            "api_token",
            &caller_str,
            "open_api_auth",
            path,
            "denied",
            "API Token 缺失或不匹配",
        );
        notify::send_async(
            state.store.clone(),
            notify::Severity::High,
            "auth_token_failure",
            "开放 API Token 鉴权失败".to_string(),
            format!("路径：{path}，来源 IP：{caller_str}"),
        );
    }
    ok
}

// ============================================================
// 安全策略 / 审计日志 / 告警通知 / 应急熔断
// ============================================================

async fn get_admin_security(State(ctx): State<Ctx>, headers: HeaderMap) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }
    let sec = load_admin_security(&ctx.store);
    let active_sessions = ctx.sessions.lock().map(|s| s.len()).unwrap_or(0);
    Json(serde_json::json!({
        "require_totp_everywhere": sec.require_totp_everywhere,
        "session_ttl_secs": sec.session_ttl_secs,
        "session_idle_secs": sec.session_idle_secs,
        "api_token_allowed_cidrs": sec.api_token_allowed_cidrs,
        "active_sessions": active_sessions,
    }))
    .into_response()
}

async fn put_admin_security(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Json(mut cfg): Json<AdminSecurityConfig>,
) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }
    cfg.api_token_allowed_cidrs = cfg
        .api_token_allowed_cidrs
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if let Err(e) = validate_admin_security(&cfg) {
        return text(StatusCode::BAD_REQUEST, e);
    }
    if let Err(e) = ctx
        .store
        .set_setting(ADMIN_SECURITY_KEY, &cfg, homewaf_acl::now_unix())
    {
        return internal(e).into_response();
    }
    record_audit(
        &ctx,
        "admin",
        "",
        "admin_security_update",
        "admin_security",
        "ok",
        &format!(
            "totp_all={}, ttl={}s, idle={}s, token_cidrs={}",
            cfg.require_totp_everywhere,
            cfg.session_ttl_secs,
            cfg.session_idle_secs,
            cfg.api_token_allowed_cidrs.len()
        ),
    );
    notify::send_async(
        ctx.store.clone(),
        notify::Severity::High,
        "config_change",
        "控制台安全策略已更新".to_string(),
        format!(
            "全来源 TOTP：{}，会话有效期：{}s",
            cfg.require_totp_everywhere, cfg.session_ttl_secs
        ),
    );
    Json(serde_json::json!({"ok": true})).into_response()
}

#[derive(Debug, Default, Deserialize)]
struct AuditListQuery {
    since: Option<i64>,
    action: Option<String>,
    result: Option<String>,
    q: Option<String>,
    limit: Option<usize>,
    offset: Option<usize>,
}

async fn list_audit_logs(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Query(q): Query<AuditListQuery>,
) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }
    let query = homewaf_store::AuditQuery {
        since: q.since,
        action: q.action,
        result: q.result,
        keyword: q.q,
        limit: q.limit.unwrap_or(100),
        offset: q.offset.unwrap_or(0),
    };
    match ctx.store.query_audit_logs(&query) {
        Ok((items, total)) => Json(serde_json::json!({
            "items": items,
            "total": total,
        }))
        .into_response(),
        Err(e) => internal(e).into_response(),
    }
}

async fn get_notify(State(ctx): State<Ctx>, headers: HeaderMap) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }
    let cfg = notify::load_config(&ctx.store);
    Json(cfg.masked()).into_response()
}

async fn put_notify(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Json(incoming): Json<notify::NotifyConfig>,
) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }
    let mut cfg = notify::load_config(&ctx.store);
    cfg.merge_from(&incoming);
    if let Err(e) = notify::validate_config(&cfg) {
        return text(StatusCode::BAD_REQUEST, e);
    }
    if let Err(e) = ctx
        .store
        .set_setting(notify::NOTIFY_SETTING_KEY, &cfg, homewaf_acl::now_unix())
    {
        return internal(e).into_response();
    }
    record_audit(
        &ctx,
        "admin",
        "",
        "notify_update",
        "notify",
        "ok",
        &format!("enabled={}, channel={}", cfg.enabled, cfg.channel),
    );
    Json(serde_json::json!({"ok": true, "config": cfg.masked()})).into_response()
}

async fn test_notify(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    body: Option<Json<notify::NotifyConfig>>,
) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }
    let mut cfg = notify::load_config(&ctx.store);
    if let Some(Json(incoming)) = body {
        cfg.merge_from(&incoming);
    }
    let res = tokio::task::spawn_blocking(move || notify::send_test(&cfg)).await;
    match res {
        Ok(Ok(())) => {
            record_audit(&ctx, "admin", "", "notify_test", "notify", "ok", "测试告警发送成功");
            Json(serde_json::json!({"ok": true})).into_response()
        }
        Ok(Err(e)) => text(StatusCode::BAD_REQUEST, e),
        Err(e) => internal(format!("测试任务异常：{e}")).into_response(),
    }
}

async fn get_lockdown(State(ctx): State<Ctx>, headers: HeaderMap) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }
    let cfg = ctx
        .store
        .get_setting::<homewaf_config::LockdownConfig>(LOCKDOWN_KEY)
        .ok()
        .flatten()
        .unwrap_or_default();
    Json(cfg).into_response()
}

#[derive(Debug, Deserialize)]
struct LockdownInput {
    enabled: bool,
    #[serde(default)]
    allow_cidrs: Option<Vec<String>>,
    #[serde(default)]
    reason: Option<String>,
}

async fn set_lockdown(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    Json(input): Json<LockdownInput>,
) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }
    let mut cfg = ctx
        .store
        .get_setting::<homewaf_config::LockdownConfig>(LOCKDOWN_KEY)
        .ok()
        .flatten()
        .unwrap_or_default();
    let old = cfg.clone();
    if let Some(cidrs) = input.allow_cidrs {
        let cleaned: Vec<String> = cidrs
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        for c in &cleaned {
            if let Err(e) = c.parse::<ipnet::IpNet>() {
                return text(StatusCode::BAD_REQUEST, format!("白名单网段 `{c}` 非法：{e}"));
            }
        }
        if input.enabled && cleaned.is_empty() {
            return text(
                StatusCode::BAD_REQUEST,
                "开启应急熔断时必须至少保留一个白名单网段（内网/VPN）",
            );
        }
        cfg.allow_cidrs = cleaned;
    }
    if let Some(reason) = input.reason {
        cfg.reason = reason.trim().to_string();
    }
    cfg.enabled = input.enabled;
    cfg.activated_at = if input.enabled {
        Some(homewaf_acl::now_unix())
    } else {
        None
    };

    let now = homewaf_acl::now_unix();
    if let Err(e) = ctx.store.set_setting(LOCKDOWN_KEY, &cfg, now) {
        return internal(e).into_response();
    }
    if let Err(e) = reload_state(&ctx) {
        let _ = ctx.store.set_setting(LOCKDOWN_KEY, &old, now);
        return internal(format!("熔断切换失败并已回滚：{e}")).into_response();
    }
    let detail = if cfg.enabled {
        format!(
            "已开启应急熔断（白名单 {} 段）{}",
            cfg.allow_cidrs.len(),
            if cfg.reason.is_empty() {
                String::new()
            } else {
                format!("，原因：{}", cfg.reason)
            }
        )
    } else {
        "已解除应急熔断，恢复正常转发".to_string()
    };
    record_audit(&ctx, "admin", "", "lockdown_toggle", "lockdown", "ok", &detail);
    notify::send_async(
        ctx.store.clone(),
        notify::Severity::Critical,
        "lockdown",
        if cfg.enabled {
            "HomeWAF 应急熔断已开启".to_string()
        } else {
            "HomeWAF 应急熔断已解除".to_string()
        },
        detail,
    );
    Json(cfg).into_response()
}

fn slce_ok(data: serde_json::Value) -> Response {
    Json(serde_json::json!({"err": null, "msg": "success", "data": data})).into_response()
}

fn slce_err(status: StatusCode, msg: impl Into<String>) -> Response {
    let msg = msg.into();
    (
        status,
        Json(serde_json::json!({"err": msg.clone(), "msg": msg, "data": null})),
    )
        .into_response()
}

#[derive(Debug, Default, Deserialize)]
struct SlcePageQuery {
    page: Option<usize>,
    page_size: Option<usize>,
}

/// 雷池兼容：`GET /api/CertAPI`
async fn slce_list_certs(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
    Query(q): Query<SlcePageQuery>,
) -> Response {
    if !api_token_ok_with_peer(&ctx, &headers, peer_from_ext(&ext), "/api/CertAPI") {
        return slce_err(
            StatusCode::UNAUTHORIZED,
            "API Token 未配置或无效，请先在「证书管理」页生成",
        );
    }
    let rows = match ctx.store.list_certificates() {
        Ok(r) => r,
        Err(e) => return slce_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let views: Vec<CertView> = rows.iter().map(cert_view).collect();
    let total = views.len();
    let page = q.page.unwrap_or(1).max(1);
    let size = q.page_size.unwrap_or(20).clamp(1, 200);
    let list: Vec<CertView> = views
        .into_iter()
        .skip((page - 1).saturating_mul(size))
        .take(size)
        .collect();
    slce_ok(serde_json::json!({
        "total": total,
        "list": list,
        "page": page,
        "page_size": size,
    }))
}

/// 雷池兼容：`DELETE /api/CertAPI`，请求体 `{"id": 1}`
async fn slce_delete_cert(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
    Json(body): Json<serde_json::Value>,
) -> Response {
    if !api_token_ok_with_peer(&ctx, &headers, peer_from_ext(&ext), "/api/CertAPI") {
        return slce_err(
            StatusCode::UNAUTHORIZED,
            "API Token 未配置或无效，请先在「证书管理」页生成",
        );
    }
    let Some(id) = body.get("id").and_then(|v| v.as_i64()) else {
        return slce_err(StatusCode::BAD_REQUEST, "缺少 id");
    };
    match delete_cert_inner(&ctx, id) {
        Ok(()) => slce_ok(serde_json::Value::Null),
        Err((status, msg)) => slce_err(status, msg),
    }
}

struct ParsedUpload {
    id: Option<i64>,
    body: CertUploadBody,
}

/// 雷池兼容：`POST /api/UploadSSLCertAPI`（multipart 或 JSON）
async fn slce_upload_cert(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
    body: Bytes,
) -> Response {
    if !api_token_ok_with_peer(&ctx, &headers, peer_from_ext(&ext), "/api/UploadSSLCertAPI") {
        return slce_err(
            StatusCode::UNAUTHORIZED,
            "API Token 未配置或无效，请先在「证书管理」页生成",
        );
    }
    let upload = match parse_cert_upload(&headers, &body) {
        Ok(u) => u,
        Err(e) => return slce_err(StatusCode::BAD_REQUEST, e),
    };
    match save_cert(&ctx, upload.id, upload.body) {
        Ok(id) => slce_ok(serde_json::json!({"id": id})),
        Err((status, msg)) => slce_err(status, msg),
    }
}

/// 雷池开放接口鉴权失败时的响应。雷池自身用 `Login required` 提示测试失败，
/// 这里保持一致，便于主从同步页面直接显示原因。
fn open_unauthorized() -> Response {
    slce_err(StatusCode::UNAUTHORIZED, "Login required")
}

/// 雷池兼容：`GET /api/open/health`（主从同步与脚本探活）
async fn open_health(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
) -> Response {
    if !api_token_ok_with_peer(&ctx, &headers, peer_from_ext(&ext), "/api/open/health") {
        return open_unauthorized();
    }
    slce_ok(serde_json::json!({
        "status": "ok",
        "name": "homewaf",
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

fn cert_node(row: &CertificateRow) -> serde_json::Value {
    serde_json::json!({
        "id": row.id,
        "name": row.name,
        "type": 2,
        "domains": split_domains(&row.domains),
        "is_default": row.is_default,
        "not_before": row.not_before,
        "not_after": row.not_after,
        "created_at": row.created_at,
        "updated_at": row.updated_at,
        "has_key": !row.key_pem.trim().is_empty(),
    })
}

fn cert_detail(row: &CertificateRow) -> serde_json::Value {
    serde_json::json!({
        "id": row.id,
        "name": row.name,
        "type": 2,
        "domains": split_domains(&row.domains),
        "manual": {"crt": row.cert_pem, "key": row.key_pem},
        "is_default": row.is_default,
        "not_before": row.not_before,
        "not_after": row.not_after,
        "created_at": row.created_at,
        "updated_at": row.updated_at,
    })
}

/// 雷池兼容：`GET /api/open/cert`（列表，`data.nodes`）
async fn open_list_certs(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
) -> Response {
    if !api_token_ok_with_peer(&ctx, &headers, peer_from_ext(&ext), "/api/open/cert") {
        return open_unauthorized();
    }
    let rows = match ctx.store.list_certificates() {
        Ok(r) => r,
        Err(e) => return slce_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    };
    let nodes: Vec<serde_json::Value> = rows.iter().map(cert_node).collect();
    let total = nodes.len();
    slce_ok(serde_json::json!({"nodes": nodes, "total": total}))
}

/// 雷池兼容：`GET /api/open/cert/{id}`（详情，含 `manual.crt` / `manual.key`）
async fn open_get_cert(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
    Path(id): Path<i64>,
) -> Response {
    if !api_token_ok_with_peer(&ctx, &headers, peer_from_ext(&ext), "/api/open/cert/{id}") {
        return open_unauthorized();
    }
    match ctx.store.get_certificate(id) {
        Ok(Some(row)) => slce_ok(cert_detail(&row)),
        Ok(None) => slce_err(StatusCode::NOT_FOUND, "证书不存在"),
        Err(e) => slce_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

/// 雷池兼容：`DELETE /api/open/cert/{id}`
async fn open_delete_cert(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
    Path(id): Path<i64>,
) -> Response {
    if !api_token_ok_with_peer(&ctx, &headers, peer_from_ext(&ext), "/api/open/cert/{id}") {
        return open_unauthorized();
    }
    match delete_cert_inner(&ctx, id) {
        Ok(()) => slce_ok(serde_json::Value::Null),
        Err((status, msg)) => slce_err(status, msg),
    }
}

#[derive(Debug, Default, Deserialize)]
struct OpenCertManual {
    #[serde(default)]
    crt: Option<String>,
    #[serde(default)]
    cert: Option<String>,
    #[serde(default)]
    key: Option<String>,
    #[serde(default)]
    key_pem: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct OpenCertBody {
    #[serde(default)]
    id: Option<i64>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    manual: Option<OpenCertManual>,
    #[serde(default)]
    crt: Option<String>,
    #[serde(default)]
    cert: Option<String>,
    #[serde(default)]
    cert_pem: Option<String>,
    #[serde(default)]
    key: Option<String>,
    #[serde(default)]
    key_pem: Option<String>,
}

/// 把雷池的 `{"manual":{"crt","key"}}` 或扁平 `{"crt","key"}` 统一成内部上传结构。
fn parse_open_cert_upload(headers: &HeaderMap, body: &[u8]) -> Result<ParsedUpload, String> {
    let content_type = headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if certs::boundary_from_content_type(content_type).is_some() {
        return parse_cert_upload(headers, body);
    }

    let parsed: OpenCertBody =
        serde_json::from_slice(body).map_err(|e| format!("请求体解析失败：{e}"))?;
    let manual = parsed.manual.unwrap_or_default();
    let cert_pem = manual
        .crt
        .or(manual.cert)
        .or(parsed.crt)
        .or(parsed.cert)
        .or(parsed.cert_pem);
    let key_pem = manual
        .key
        .or(manual.key_pem)
        .or(parsed.key)
        .or(parsed.key_pem);
    Ok(ParsedUpload {
        id: parsed.id,
        body: CertUploadBody {
            name: parsed.name,
            cert_pem,
            key_pem,
            cert: None,
            key: None,
        },
    })
}

/// 同一域名的证书视为续期：雷池主从同步/自动续签每次都会 POST 新证书，
/// 不能每次都插一条新记录。
fn find_cert_by_primary_domain(ctx: &AdminState, cert_pem: &str) -> Option<i64> {
    let info = certs::parse_cert(cert_pem).ok()?;
    let primary = info.domains.split(',').next()?.trim().to_string();
    if primary.is_empty() {
        return None;
    }
    ctx.store
        .list_certificates()
        .ok()?
        .into_iter()
        .find(|row| {
            split_domains(&row.domains)
                .iter()
                .any(|d| d.eq_ignore_ascii_case(&primary))
        })
        .map(|row| row.id)
}

/// 雷池兼容：`POST /api/open/cert`（新增或按域名续期更新）
async fn open_upsert_cert(
    State(ctx): State<Ctx>,
    headers: HeaderMap,
    ext: axum::http::Extensions,
    body: Bytes,
) -> Response {
    if !api_token_ok_with_peer(&ctx, &headers, peer_from_ext(&ext), "/api/open/cert") {
        return open_unauthorized();
    }
    let upload = match parse_open_cert_upload(&headers, &body) {
        Ok(u) => u,
        Err(e) => return slce_err(StatusCode::BAD_REQUEST, e),
    };
    let provided = upload
        .id
        .filter(|id| *id > 0 && matches!(ctx.store.get_certificate(*id), Ok(Some(_))));
    let target = provided.or_else(|| {
        upload
            .body
            .cert_pem
            .as_deref()
            .and_then(|pem| find_cert_by_primary_domain(&ctx, pem))
    });
    match save_cert(&ctx, target, upload.body) {
        Ok(id) => slce_ok(serde_json::json!({"id": id})),
        Err((status, msg)) => slce_err(status, msg),
    }
}

fn parse_cert_upload(headers: &HeaderMap, body: &[u8]) -> Result<ParsedUpload, String> {
    let content_type = headers
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    if let Some(boundary) = certs::boundary_from_content_type(content_type) {
        let parts = certs::parse_multipart(body, &boundary)?;
        let mut out = CertUploadBody::default();
        let mut id = None;
        for part in &parts {
            match part.name.as_str() {
                "name" => out.name = Some(part.text()?),
                "id" => id = part.text()?.parse::<i64>().ok(),
                "crt_file" | "cert_file" | "cert" | "crt" | "cert_pem" => {
                    out.cert_pem = Some(part.text()?)
                }
                "key_file" | "private_key" | "key" | "key_pem" => out.key_pem = Some(part.text()?),
                _ => {}
            }
        }
        return Ok(ParsedUpload { id, body: out });
    }

    #[derive(Deserialize)]
    struct JsonUpload {
        id: Option<i64>,
        #[serde(flatten)]
        body: CertUploadBody,
    }
    let parsed: JsonUpload =
        serde_json::from_slice(body).map_err(|e| format!("请求体解析失败：{e}"))?;
    Ok(ParsedUpload {
        id: parsed.id,
        body: parsed.body,
    })
}

// ============================================================
// 重载
// ============================================================

async fn reload(State(ctx): State<Ctx>, headers: HeaderMap) -> Response {
    if !authorized(&ctx, &headers) {
        return unauthorized();
    }
    match reload_state(&ctx) {
        Ok(()) => Json(serde_json::json!({"ok": true})).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, e).into_response(),
    }
}

/// 热重载的唯一对外入口。
///
/// 语义从"同步全量重建"改成"写库后立即返回，重载防抖后台执行"：
/// - 调用方（保存接口）先落库，再调这里；这里不再阻塞在昂贵的全量重建上。
/// - 防抖窗口内（`RELOAD_DEBOUNCE`）的多次调用合并为一次后台重载，连续保存不再卡。
/// - 后台任务拿不到 `AdminState` 引用（它是按请求借来的），所以重建所需的
///   `store`/`shared`/`bans`/`allow_regex` 被克隆进任务里，任务自包含、可安全脱离请求生命周期。
/// - 后台重建失败只记日志、不回滚调用方的写库结果——保存接口已经把数据落库并返回了，
///   运行态最多延迟到下一次成功重载才追平，绝不能用一次失败把已提交的写操作报错成"失败"。
fn reload_state(ctx: &AdminState) -> Result<(), String> {
    let sched = reload_scheduler();
    sched
        .force
        .fetch_or(false, std::sync::atomic::Ordering::Relaxed);

    // 已在跑后台重载：只置 pending + 合并 force，由在跑任务的收尾补跑，立即返回。
    if sched.running.load(std::sync::atomic::Ordering::Relaxed) {
        sched
            .pending
            .store(true, std::sync::atomic::Ordering::Relaxed);
        return Ok(());
    }

    // 已有一个未到期的防抖计时：点亮它让它立即触发，立即返回。
    let mut timer = sched
        .timer
        .lock()
        .map_err(|_| "重载调度器锁中毒".to_string())?;
    if let Some(tx) = timer.take() {
        let _ = tx.send(());
        return Ok(());
    }

    // 第一个进窗口的调用：起一个防抖 + 后台执行的重载任务。
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    *timer = Some(tx);
    drop(timer);

    let store = ctx.store.clone();
    let shared = ctx.shared.clone();
    let bans = ctx.bans.clone();
    let allow_regex = ctx.allow_regex;
    tokio::spawn(async move {
        // 防抖窗口：等一小段时间，把窗口内的连续保存合并成一次重载。
        // 期间又有保存进来会点亮 `tx` 提前结束等待；窗口静默后才真正开跑。
        let _ = tokio::time::timeout(RELOAD_DEBOUNCE, rx).await;
        run_debounced_reload(store, shared, bans, allow_regex).await;
    });
    Ok(())
}

/// 防抖窗口到期后真正跑重载：串行 + 收尾补跑，直到没有新的变更进来。
async fn run_debounced_reload(
    store: Arc<Store>,
    shared: SharedState,
    bans: Arc<BanTable>,
    allow_regex: bool,
) {
    let sched = reload_scheduler();
    // 拿锁串行化后台重载，和请求路径里的 quick 重载互不嵌套，避免死锁。
    let _guard = sched.mutex.lock().await;
    sched
        .running
        .store(true, std::sync::atomic::Ordering::Relaxed);
    sched
        .pending
        .store(false, std::sync::atomic::Ordering::Relaxed);

    loop {
        let force = sched
            .force
            .swap(false, std::sync::atomic::Ordering::Relaxed);
        let ctx = AdminState {
            store: store.clone(),
            shared: shared.clone(),
            bans: bans.clone(),
            allow_regex,
            geoip: Arc::new(geoip::GeoIp::new()),
            metrics: Arc::new(TrafficMetrics::new()),
            sessions: Default::default(),
            login_failures: Default::default(),
            totp_last: Default::default(),
            log_dir: std::env::temp_dir(),
            data_dir: std::env::temp_dir(),
            started_at: homewaf_acl::now_unix(),
            listen: Vec::new(),
            tls_listen: Vec::new(),
            admin_addr: String::new(),
        };
        // 全量重建是重活（拉规则包 + 重建引擎 + 全库读取），放进 blocking 线程，
        // 别占着 async worker 卡别的请求。
        let res = tokio::task::spawn_blocking(move || reload_state_sync(&ctx, force)).await;
        match res {
            Ok(Ok(())) => tracing::info!("配置已重载（防抖后台）"),
            Ok(Err(e)) => {
                tracing::error!(error = %e, "后台热重载失败，运行态未更新，将在下一次保存时重试")
            }
            Err(e) => tracing::error!(error = %e, "后台热重载任务 panic"),
        }

        if !sched
            .pending
            .swap(false, std::sync::atomic::Ordering::Relaxed)
        {
            break;
        }
        tracing::debug!("重载期间又有变更，补跑一次");
    }

    sched
        .running
        .store(false, std::sync::atomic::Ordering::Relaxed);
}

/// 立即同步重建（不走防抖）。手动"立即刷新"、以及需要当场确认生效的场景用；
/// 普通保存接口走 [`reload_state`] 的防抖后台路径，不在请求线程里跑这个重活。
fn reload_state_with(ctx: &AdminState, force_rule_feeds: bool) -> Result<(), String> {
    reload_state_sync(ctx, force_rule_feeds)
}

/// 纯同步的全量重建：迁移 → 读库 → 校验 → 替换共享状态。可安全放进 blocking 线程。
///
/// `force` 为 true 时忽略检查间隔与更新窗口，立即拉取全部规则包。
fn reload_state_sync(ctx: &AdminState, force_rule_feeds: bool) -> Result<(), String> {
    reload_state_sync_feed(ctx, force_rule_feeds, None)
}

/// 同上，`force_feed_name` 命中某个 IP 组订阅时对其强制更新（跳过变更幅度软护栏）。
fn reload_state_sync_feed(
    ctx: &AdminState,
    force_rule_feeds: bool,
    force_feed_name: Option<&str>,
) -> Result<(), String> {
    // 迁移放在重载之前：雷池同步会写 acl_rules，这里顺手转成条件规则，
    // 保证访问控制页面看到的是同一套模型。迁移是幂等的，没有历史行时零成本。
    if let Err(e) = migrate_legacy_acl(&ctx.store) {
        tracing::warn!(error = %e, "历史 IP 规则迁移失败，本次跳过");
    }
    if let Err(e) = normalize_rule_seq(&ctx.store) {
        tracing::warn!(error = %e, "补规则序号失败，本次跳过");
    }

    let mut new_state: RuntimeState = homewaf_proxy::load_state_from_db_force_feed(
        &ctx.store,
        ctx.allow_regex,
        force_rule_feeds,
        force_feed_name,
    )?;

    // CC 计数属于运行时状态，不能因为改了一条 ACL 就被清零
    new_state.limiter = ctx.shared.load().limiter.clone();

    // 封禁参数同步，但保留已有封禁记录
    ctx.bans
        .update_settings(&new_state.auto_ban, new_state.ipv6_prefix);

    tracing::info!(
        apps = new_state.router.len(),
        rules = new_state.rule_count(),
        "配置已重载"
    );

    ctx.shared.store(Arc::new(new_state));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use homewaf_config::{
        AclConfig, Application, AutoBanConfig, Domains, Duration, FeedChannel, RealIpConfig,
        RuleFeed, Scheme, Size, TlsModeConfig, Upstream,
    };

    fn empty_runtime() -> RuntimeState {
        RuntimeState {
            router: homewaf_router::Router::build(vec![], false).unwrap(),
            acl: homewaf_acl::Acl::build(&AclConfig::default(), &[], 0),
            pool: homewaf_proxy::UpstreamPool::build(&[]),
            real_ip: RealIpConfig::default(),
            engine: homewaf_detect::Engine::new(true, 50),
            policies: homewaf_proxy::PolicySet::build(
                &[],
                &Default::default(),
                Default::default(),
                &Default::default(),
            ),
            limiter: Arc::new(homewaf_limit::RateLimiter::new()),
            challenge: Default::default(),
            whitelist: Vec::new(),
            auto_ban: AutoBanConfig::default(),
            ipv6_prefix: 64,
            server: Default::default(),
            tls: Default::default(),
            tls_certs: Default::default(),
            feed_failures: Vec::new(),
            rule_feeds: Vec::new(),
            custom_rules: Vec::new(),
            ip_groups: Default::default(),
            tamper: Vec::new(),
            lockdown: Default::default(),
        }
    }

    fn state() -> AdminState {
        let geoip = Arc::new(geoip::GeoIp::new());
        // 单测禁止在线归属地查询：断言与用例必须与网络状态无关
        geoip.set_online_enabled(false);
        AdminState {
            store: Arc::new(Store::open_memory().unwrap()),
            shared: homewaf_proxy::shared(empty_runtime()),
            bans: Arc::new(BanTable::new(&AutoBanConfig::default(), 64)),
            metrics: Arc::new(TrafficMetrics::new()),
            geoip,
            allow_regex: false,
            sessions: Default::default(),
            login_failures: Default::default(),
            totp_last: Default::default(),
            log_dir: std::env::temp_dir(),
            data_dir: std::env::temp_dir(),
            started_at: 0,
            listen: vec!["0.0.0.0:80".to_string()],
            tls_listen: Vec::new(),
            admin_addr: "127.0.0.1:9443".to_string(),
        }
    }

    fn app(id: &str, domain: &str) -> Application {
        Application {
            id: id.to_string(),
            name: id.to_string(),
            enabled: true,
            domains: Domains {
                primary: domain.to_string(),
                aliases: vec![],
            },
            listen_ports: Vec::new(),
            upstreams: vec![Upstream {
                addr: "192.168.1.5".to_string(),
                port: Some(8080),
                scheme: Scheme::Http,
                weight: 1,
                backup: false,
                max_conns: 128,
                tls: None,
            }],
            domain_upstreams: Vec::new(),
            routes: vec![],
            tls: TlsModeConfig::default(),
            policy: Default::default(),
            lb: Default::default(),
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

    // ============================================================
    // 域名转发聚合
    // ============================================================

    fn vhost_app(id: &str, domain: &str, ports: Vec<u16>) -> Application {
        let mut a = app(id, domain);
        a.listen_ports = ports;
        a
    }

    #[test]
    fn vhost_groups_multiple_domains_under_one_port() {
        let mut a = vhost_app("nas", "nas.home.lan", vec![80, 443]);
        a.domains.aliases = vec!["photo.home.lan".to_string()];
        let b = vhost_app("api", "api.home.lan", vec![80, 443]);
        let mut c = vhost_app("dev", "dev.home.lan", vec![]);
        c.domains.aliases = vec!["*.dev.home.lan".to_string()];

        let http = BTreeSet::from([80u16]);
        let tls = BTreeSet::from([443u16]);
        let data = build_vhost_data(
            &[a, b, c],
            &[],
            &http,
            &tls,
            true,
            &["0.0.0.0:80".to_string()],
            &["0.0.0.0:443".to_string()],
        );

        assert_eq!(data.summary.enabled_apps, 3);
        assert_eq!(data.summary.domains, 5);
        assert_eq!(data.summary.shared_ports, 2, "80/443 各被多个域名共用");
        // 静态端口展开「任意端口」应用的 2 个域名：3 个显式 + 2 个跟随 = 5
        assert_eq!(data.summary.max_domains_per_port, 5);
        assert!(data.summary.has_sni);

        let p80 = data.groups.iter().find(|g| g.port == "80").unwrap();
        assert_eq!(p80.kind, "静态 HTTP");
        assert_eq!(p80.domains.len(), 5);
        assert_eq!(p80.reachable_any, 2);
        assert!(p80.expanded_any);
        let hosts: Vec<&str> = p80.domains.iter().map(|e| e.host.as_str()).collect();
        assert!(hosts.contains(&"nas.home.lan"));
        assert!(hosts.contains(&"photo.home.lan"));
        assert!(hosts.contains(&"api.home.lan"));
        assert!(hosts.contains(&"dev.home.lan"));

        let p443 = data.groups.iter().find(|g| g.port == "443").unwrap();
        assert_eq!(p443.protocol, "https");
        assert_eq!(p443.domains.len(), 5);
        assert!(
            p443.domains.iter().any(|e| e.cert_state == "none"),
            "空证书库应标缺证书"
        );

        // 有静态端口时不再单列「任意端口」组：那批域名已经展开进 :80/:443，
        // 再列一遍会让同一域名在页面上出现两次
        assert!(
            !data.groups.iter().any(|g| g.port == "any"),
            "有静态端口时不应重复列出任意端口组"
        );
        assert!(
            p80.domains.iter().any(|e| e.host_kind == "通配子域"),
            "别名里的 *.dev.home.lan 应标成通配子域"
        );
    }

    #[test]
    fn vhost_any_group_only_without_static_ports() {
        // 没有任何静态监听端口时，「任意端口」应用仍要能看见，否则页面一片空白
        let mut a = vhost_app("dev", "dev.home.lan", vec![]);
        a.domains.aliases = vec!["*.dev.home.lan".into()];
        let data = build_vhost_data(
            &[a],
            &[],
            &BTreeSet::new(),
            &BTreeSet::new(),
            false,
            &[],
            &[],
        );
        assert_eq!(data.groups.len(), 1);
        assert_eq!(data.groups[0].port, "any");
        assert_eq!(data.groups[0].domains.len(), 2);
    }

    #[test]
    fn vhost_flags_mixed_tls_on_dynamic_port_only() {
        let mut a = vhost_app("secure", "a.home.lan", vec![5667]);
        a.tls.mode = homewaf_config::TlsMode::Auto;
        let mut b = vhost_app("plain", "b.home.lan", vec![5667]);
        b.tls.mode = homewaf_config::TlsMode::Off;
        let data = build_vhost_data(
            &[a, b],
            &[],
            &BTreeSet::from([80u16]),
            &BTreeSet::new(),
            false,
            &[],
            &[],
        );
        let dynamic = data.groups.iter().find(|g| g.port == "5667").unwrap();
        assert_eq!(dynamic.kind, "动态端口");
        assert_eq!(dynamic.protocol, "混合");
        assert!(dynamic.tls_warning.is_some());

        // 静态 80 上即使混用也不提示：监听器由启动参数决定，不按应用推导
        let mut a2 = vhost_app("secure", "a.home.lan", vec![80]);
        a2.tls.mode = homewaf_config::TlsMode::Auto;
        let mut b2 = vhost_app("plain", "b.home.lan", vec![80]);
        b2.tls.mode = homewaf_config::TlsMode::Off;
        let data2 = build_vhost_data(
            &[a2, b2],
            &[],
            &BTreeSet::from([80u16]),
            &BTreeSet::new(),
            false,
            &[],
            &[],
        );
        let static_group = data2.groups.iter().find(|g| g.port == "80").unwrap();
        assert_eq!(static_group.kind, "静态 HTTP");
        assert_eq!(
            static_group.protocol, "http",
            "静态 HTTP 端口的协议由监听集合决定"
        );
        assert!(static_group.tls_warning.is_none());
    }

    #[test]
    fn validate_app_rejects_broken_ip_upstream() {
        // 控制台保存时直接拦住 10.0.0.0.4 这种笔误，而不是等线上 503 再查
        let ctx = state();
        let mut app = app("api", "apiproxy.niao.fun");
        app.domain_upstreams = vec![homewaf_config::DomainUpstream {
            domains: vec!["apiproxy.niao.fun".into()],
            upstreams: vec![Upstream {
                addr: "10.0.0.0.4".into(),
                port: Some(3065),
                scheme: Scheme::Http,
                weight: 1,
                backup: false,
                max_conns: 128,
                tls: None,
            }],
        }];
        let err = validate_app(&ctx, &app).unwrap_err();
        assert!(err.contains("看起来像 IP"), "{err}");

        // 改成合法地址后通过
        app.domain_upstreams[0].upstreams[0].addr = "10.0.0.14".into();
        assert!(validate_app(&ctx, &app).is_ok());
    }

    #[test]
    fn validate_app_rejects_domain_upstream_for_foreign_domain() {
        // 控制台保存路径：域名级上游里写了不属于本应用的域名，必须在保存时拦住，
        // 否则用户看到"保存成功"但那条规则永远不生效。
        let ctx = state();

        let mut a = app("api", "apiproxy.niao.fun");
        a.domain_upstreams = vec![homewaf_config::DomainUpstream {
            domains: vec!["other.niao.fun".into()],
            upstreams: vec![Upstream {
                addr: "10.0.0.14".into(),
                port: Some(7862),
                scheme: Scheme::Http,
                weight: 1,
                backup: false,
                max_conns: 128,
                tls: None,
            }],
        }];
        let err = validate_app(&ctx, &a).unwrap_err();
        assert!(err.contains("不在该应用"), "{err}");

        // 域名加进别名后就合法
        a.domains.aliases = vec!["other.niao.fun".into()];
        assert!(validate_app(&ctx, &a).is_ok(), "加进别名后应通过校验");
    }

    #[test]
    fn validate_app_rejects_duplicate_domain_upstream() {
        let ctx = state();
        let mut a = app("api", "apiproxy.niao.fun");
        a.domains.aliases = vec!["apiproxy2.niao.fun".into()];
        let up = Upstream {
            addr: "10.0.0.14".into(),
            port: Some(7862),
            scheme: Scheme::Http,
            weight: 1,
            backup: false,
            max_conns: 128,
            tls: None,
        };
        a.domain_upstreams = vec![
            homewaf_config::DomainUpstream {
                domains: vec!["apiproxy.niao.fun".into()],
                upstreams: vec![up.clone()],
            },
            homewaf_config::DomainUpstream {
                domains: vec!["apiproxy.niao.fun".into()],
                upstreams: vec![up],
            },
        ];
        let err = validate_app(&ctx, &a).unwrap_err();
        assert!(err.contains("重复"), "{err}");
    }

    #[test]
    fn app_id_from_host_is_valid() {
        // 应用 id 的校验规则只允许小写字母、数字、横线
        assert_eq!(app_id_from_host("apiproxy.niao.fun"), "apiproxy-niao-fun");
        assert_eq!(app_id_from_host("API.Example.COM"), "api-example-com");
        assert_eq!(app_id_from_host("a..b"), "a-b");
        assert_eq!(app_id_from_host("___"), "site");
        for host in ["apiproxy.niao.fun", "x.y", "a-b.c_d"] {
            let id = app_id_from_host(host);
            assert!(
                id.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-'),
                "{host} → {id} 含非法字符"
            );
            assert!(
                !id.starts_with('-') && !id.ends_with('-'),
                "{id} 首尾有横线"
            );
        }
    }

    #[test]
    fn parse_upstream_spec_variants() {
        let u = parse_upstream_spec("10.0.0.14:7863").unwrap();
        assert_eq!(u.addr, "10.0.0.14");
        assert_eq!(u.port, Some(7863));
        assert_eq!(u.scheme, homewaf_config::Scheme::Http);

        let u = parse_upstream_spec("https://api.example.com").unwrap();
        assert_eq!(u.addr, "api.example.com");
        assert_eq!(u.port, None);
        assert_eq!(u.scheme, homewaf_config::Scheme::Https);

        let u = parse_upstream_spec("http://[::1]:8080").unwrap();
        assert_eq!(u.addr, "::1");
        assert_eq!(u.port, Some(8080));

        // 无端口、无 scheme：交给下游按协议默认端口处理
        let u = parse_upstream_spec("nas.lan").unwrap();
        assert_eq!(u.addr, "nas.lan");
        assert_eq!(u.port, None);

        assert!(parse_upstream_spec("   ").is_none());
        assert!(parse_upstream_spec("ftp://x:1").is_none());
    }

    #[test]
    fn vhost_entry_shows_dedicated_domain_upstream() {
        // 同端口多域名各去各的源站：控制台必须显示各自的源站并标「专属源站」，
        // 否则用户会以为两个域名都走同一个默认上游。
        let mut a = vhost_app("api", "apiproxy.niao.fun", vec![65352]);
        a.domains.aliases = vec!["apiproxy2.niao.fun".into(), "apiproxy3.niao.fun".into()];
        a.upstreams = vec![Upstream {
            addr: "http://10.0.0.14:7863".into(),
            port: None,
            scheme: Scheme::Http,
            weight: 1,
            backup: false,
            max_conns: 128,
            tls: None,
        }];
        a.domain_upstreams = vec![
            homewaf_config::DomainUpstream {
                domains: vec!["apiproxy.niao.fun".into()],
                upstreams: vec![Upstream {
                    addr: "http://10.0.0.14:7863".into(),
                    port: None,
                    scheme: Scheme::Http,
                    weight: 1,
                    backup: false,
                    max_conns: 128,
                    tls: None,
                }],
            },
            homewaf_config::DomainUpstream {
                domains: vec!["apiproxy2.niao.fun".into()],
                upstreams: vec![Upstream {
                    addr: "http://10.0.0.14:7862".into(),
                    port: None,
                    scheme: Scheme::Http,
                    weight: 1,
                    backup: false,
                    max_conns: 128,
                    tls: None,
                }],
            },
        ];

        let data = build_vhost_data(
            &[a],
            &[],
            &BTreeSet::from([65352u16]),
            &BTreeSet::new(),
            false,
            &["0.0.0.0:65352".to_string()],
            &[],
        );
        let group = data.groups.iter().find(|g| g.port == "65352").unwrap();
        assert_eq!(group.domains.len(), 3, "一个端口三个域名");

        let find = |h: &str| group.domains.iter().find(|e| e.host == h).unwrap();
        assert_eq!(find("apiproxy.niao.fun").upstream, "http://10.0.0.14:7863");
        assert!(find("apiproxy.niao.fun").dedicated_upstream);
        assert_eq!(find("apiproxy2.niao.fun").upstream, "http://10.0.0.14:7862");
        assert!(find("apiproxy2.niao.fun").dedicated_upstream);
        // 没配域名级上游的别名走应用默认
        assert_eq!(find("apiproxy3.niao.fun").upstream, "http://10.0.0.14:7863");
        assert!(!find("apiproxy3.niao.fun").dedicated_upstream);
    }

    #[test]
    fn vhost_static_http_port_stays_http_with_auto_apps() {
        // 生产形态：80 是静态 HTTP 监听，应用 tls.mode=auto 只表示「证书按域名自动匹配」，
        // 不代表 :80 跑 TLS。协议判定必须看静态监听端口，不能只看应用的 tls.mode。
        let app = vhost_app("nas", "nas.home.lan", vec![80]);
        let data = build_vhost_data(
            &[app],
            &[],
            &BTreeSet::from([80u16]),
            &BTreeSet::new(),
            false,
            &["0.0.0.0:80".to_string()],
            &[],
        );
        let group = data.groups.iter().find(|g| g.port == "80").unwrap();
        assert_eq!(group.protocol, "http");
        assert_eq!(group.domains[0].tls_mode, "自动(按域名)");
    }

    #[test]
    fn vhost_cert_matches_exact_wildcard_then_default() {
        use homewaf_store::CertificateRow;
        let exact = CertificateRow {
            id: 1,
            name: "exact-cert".into(),
            cert_pem: String::new(),
            key_pem: "key".into(),
            domains: "a.home.lan".into(),
            not_before: 0,
            not_after: 0,
            is_default: false,
            created_at: 0,
            updated_at: 0,
        };
        let wildcard = CertificateRow {
            id: 2,
            name: "wild-cert".into(),
            cert_pem: String::new(),
            key_pem: "key".into(),
            domains: "*.dev.home.lan".into(),
            not_before: 0,
            not_after: 0,
            is_default: false,
            created_at: 0,
            updated_at: 0,
        };
        let fallback = CertificateRow {
            id: 3,
            name: "default-cert".into(),
            cert_pem: String::new(),
            key_pem: "key".into(),
            domains: String::new(),
            not_before: 0,
            not_after: 0,
            is_default: true,
            created_at: 0,
            updated_at: 0,
        };
        let certs = vec![exact, wildcard, fallback];
        assert_eq!(cert_for_domain("a.home.lan", &certs).1, "exact");
        assert_eq!(cert_for_domain("x.dev.home.lan", &certs).1, "wildcard");
        assert_eq!(cert_for_domain("x.y.dev.home.lan", &certs).1, "default");
        assert_eq!(cert_for_domain("other.lan", &certs).1, "default");
    }

    // ============================================================
    // 监听端口占用校验
    // ============================================================

    #[test]
    fn parses_listen_ports_from_proc() {
        let text = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1
   1: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2
   2: 0100007F:1F91 00000000:0000 01 00000000:00000000 00:00000000 00000000     0        0 3
   3: 00000000:1710 0100007F:0050 01 00000000:00000000 00:00000000 00000000     0        0 4
";
        let ports = parse_proc_listen(text);
        assert!(ports.contains(&80), "0A 状态应被识别（0050 = 80）");
        assert!(ports.contains(&8080), "0A 状态应被识别（1F90 = 8080）");
        assert!(!ports.contains(&8081), "非 LISTEN 状态不应计入");
        assert!(!ports.contains(&5904), "只取本地端口，不看对端");
    }

    #[test]
    fn addr_port_handles_v4_and_v6() {
        assert_eq!(addr_port("[::]:80"), Some(80));
        assert_eq!(addr_port("0.0.0.0:443"), Some(443));
        assert_eq!(addr_port("127.0.0.1:9443"), Some(9443));
        assert_eq!(addr_port("nonsense"), None);
    }

    /// 其他应用声明的端口：port → [(应用 id, 是否 HTTPS)]。
    fn shared(
        port: u16,
        id: &str,
        tls: bool,
    ) -> std::collections::HashMap<u16, Vec<(String, bool)>> {
        std::collections::HashMap::from([(port, vec![(id.to_string(), tls)])])
    }

    #[test]
    fn default_ports_are_shared_and_not_conflicting() {
        let reserved: std::collections::HashSet<u16> = [80u16, 443].into_iter().collect();
        let other = shared(80, "lei-1", true);
        let os: std::collections::HashSet<u16> = [80u16, 443].into_iter().collect();
        assert!(check_listen_ports(
            &[80, 443],
            &reserved,
            Some(9443),
            &other,
            &Default::default(),
            &os,
            false, // 静态端口不走动态监听器，TLS 模式不同也不算冲突
        )
        .is_ok());
    }

    #[test]
    fn same_dynamic_port_shared_by_same_tls_mode_is_allowed() {
        // 同端口多域名的核心用例：两个应用都走 HTTPS，按 SNI/Host 分流。
        // 该端口已被本 WAF 的动态监听器占用，os_ports 里也会有，不能误判成外部进程。
        let other = shared(5667, "site-a", true);
        let os: std::collections::HashSet<u16> = [5667].into_iter().collect();
        assert!(check_listen_ports(
            &[5667],
            &Default::default(),
            None,
            &other,
            &Default::default(),
            &os,
            true,
        )
        .is_ok());
        // 纯 HTTP 共端口同样合法
        let other = shared(5667, "site-a", false);
        assert!(check_listen_ports(
            &[5667],
            &Default::default(),
            None,
            &other,
            &Default::default(),
            &os,
            false,
        )
        .is_ok());
    }

    #[test]
    fn mixed_tls_mode_on_same_dynamic_port_is_rejected() {
        let other = shared(5667, "lei-1", true);
        let err = check_listen_ports(
            &[5667],
            &Default::default(),
            None,
            &other,
            &Default::default(),
            &Default::default(),
            false,
        )
        .unwrap_err();
        assert!(err.contains("lei-1"), "应提示占用者：{err}");
        assert!(err.contains("TLS"), "应说明按端口整体绑定 TLS：{err}");
    }

    #[test]
    fn port_occupied_by_system_is_rejected() {
        let os: std::collections::HashSet<u16> = [8006u16].into_iter().collect();
        let err = check_listen_ports(
            &[8006],
            &Default::default(),
            None,
            &Default::default(),
            &Default::default(),
            &os,
            true,
        )
        .unwrap_err();
        assert!(err.contains("系统其他进程"), "应提示系统占用：{err}");
    }

    #[test]
    fn own_previous_port_is_not_a_conflict() {
        // 更新自己时端口还在本进程手里（动态监听不热卸载），不能误报
        let os: std::collections::HashSet<u16> = [5667u16].into_iter().collect();
        let own: std::collections::HashSet<u16> = [5667u16].into_iter().collect();
        assert!(check_listen_ports(
            &[5667],
            &Default::default(),
            None,
            &Default::default(),
            &own,
            &os,
            true,
        )
        .is_ok());
    }

    #[test]
    fn admin_port_is_rejected() {
        let err = check_listen_ports(
            &[9443],
            &Default::default(),
            Some(9443),
            &Default::default(),
            &Default::default(),
            &Default::default(),
            true,
        )
        .unwrap_err();
        assert!(err.contains("管理面"), "{err}");
    }

    #[test]
    fn auth_always_requires_session() {
        let st = state();
        assert!(!authorized(&st, &HeaderMap::new()), "无会话应拒绝");

        let expiry = homewaf_acl::now_unix() + SESSION_TTL;
        st.sessions
            .lock()
            .unwrap()
            .insert("sess-1".to_string(), expiry);

        let mut h = HeaderMap::new();
        h.insert("authorization", "Bearer sess-1".parse().unwrap());
        assert!(authorized(&st, &h));

        *st.sessions.lock().unwrap().get_mut("sess-1").unwrap() = homewaf_acl::now_unix() - 1;
        assert!(!authorized(&st, &h), "过期会话应拒绝");
    }

    #[test]
    fn default_admin_credentials_work() {
        let auth = AdminAuth::default_admin();
        assert_eq!(auth.username, "admin");
        assert!(auth.must_change_password);
        assert!(!auth.totp_enabled);
        assert!(verify_password(&auth.password_hash, "admin"));
        assert!(!verify_password(&auth.password_hash, "admin2"));
        assert!(!verify_password("garbage", "admin"));
    }

    #[test]
    fn password_hash_roundtrip() {
        let stored = hash_password("s3cret-pass", &random_bytes(16));
        assert!(verify_password(&stored, "s3cret-pass"));
        assert!(!verify_password(&stored, "s3cret-pas"));
        // 同一密码不同 salt 应得到不同哈希
        assert_ne!(stored, hash_password("s3cret-pass", &random_bytes(16)));
    }

    #[test]
    fn admin_auth_persists_to_store() {
        let st = state();
        let auth = load_admin_auth(&st.store);
        assert_eq!(auth.username, DEFAULT_ADMIN_USER);
        let loaded = store_get_auth(&st.store);
        assert_eq!(loaded.username, DEFAULT_ADMIN_USER);
        assert!(verify_password(
            &loaded.password_hash,
            DEFAULT_ADMIN_PASSWORD
        ));
    }

    fn store_get_auth(store: &Store) -> AdminAuth {
        store
            .get_setting::<AdminAuth>(ADMIN_AUTH_KEY)
            .unwrap()
            .unwrap()
    }

    #[test]
    fn login_lockout_after_repeated_failures() {
        let st = state();
        let now = homewaf_acl::now_unix();
        for _ in 0..LOGIN_MAX_FAILS {
            record_login_failure(&st, "1.2.3.4", now);
        }
        assert!(login_blocked(&st, "1.2.3.4", now).is_some());
        assert!(login_blocked(&st, "1.2.3.4", now + LOGIN_WINDOW + 1).is_none());
        assert!(login_blocked(&st, "5.6.7.8", now).is_none());
    }

    #[test]
    fn totp_matches_rfc6238_vector() {
        // RFC 6238 附录 B：ASCII 密钥 "12345678901234567890"，T=59s 时 6 位为 287082
        let secret = decode_totp_secret("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap();
        assert_eq!(secret, b"12345678901234567890");
        assert_eq!(totp_code(&secret, 1), 287_082);
        assert!(decode_totp_secret("not-base32!").is_none());
    }

    #[test]
    fn totp_only_required_outside_lan() {
        assert!(is_lan(None), "无来源头时按本机直连处理");
        assert!(is_lan(Some("10.0.0.5".parse().unwrap())));
        assert!(is_lan(Some("172.16.3.4".parse().unwrap())));
        assert!(is_lan(Some("192.168.1.2".parse().unwrap())));
        assert!(is_lan(Some("127.0.0.1".parse().unwrap())));
        assert!(is_lan(Some("fd00::1".parse().unwrap())));
        assert!(!is_lan(Some("8.8.8.8".parse().unwrap())));
        assert!(!is_lan(Some("2001:4860:4860::8888".parse().unwrap())));
    }

    #[test]
    fn totp_rejects_replay_and_wrong_code() {
        let secret = b"12345678901234567890".to_vec();
        let last: std::sync::Mutex<i64> = Default::default();
        let now = 1_700_000_003;
        let code = format!("{:06}", totp_code(&secret, (now / TOTP_STEP) as u64));
        assert!(verify_totp(&secret, &code, now, &last));
        assert!(
            !verify_totp(&secret, &code, now, &last),
            "同一时间步不能重放"
        );
        assert!(!verify_totp(&secret, "abcdef", now + 60, &last));
    }

    #[test]
    fn base32_encode_roundtrip() {
        let raw = vec![0x01, 0x02, 0x03, 0xff, 0xfe];
        let encoded = base32_encode(&raw);
        assert_eq!(decode_totp_secret(&encoded).unwrap(), raw);

        let secret = new_totp_secret();
        assert_eq!(secret.len(), 32, "20 字节应编码成 32 个 base32 字符");
        assert_eq!(decode_totp_secret(&secret).unwrap().len(), 20);
    }

    #[test]
    fn source_ip_follows_configured_header_priority() {
        // 默认头序：CF-Connecting-IP > True-Client-IP > X-Real-IP > X-Forwarded-For
        let cfg = RealIpConfig::default();
        let mut h = HeaderMap::new();
        h.insert("x-real-ip", "8.8.8.8".parse().unwrap());
        h.insert("x-forwarded-for", "10.0.0.1, 9.9.9.9".parse().unwrap());
        assert_eq!(source_ip(&cfg, &h, None), Some("8.8.8.8".parse().unwrap()));

        let mut h = HeaderMap::new();
        h.insert("x-forwarded-for", "10.0.0.1, 203.0.113.9".parse().unwrap());
        assert_eq!(
            source_ip(&cfg, &h, None),
            Some("203.0.113.9".parse().unwrap())
        );

        // 系统设置里换成自定义头后，admin 也跟着换
        let cfg = RealIpConfig {
            header_priority: vec!["X-Company-Real-IP".to_string()],
            ..Default::default()
        };
        let mut h = HeaderMap::new();
        h.insert("x-real-ip", "8.8.8.8".parse().unwrap());
        h.insert("x-company-real-ip", "198.51.100.7".parse().unwrap());
        assert_eq!(
            source_ip(&cfg, &h, None),
            Some("198.51.100.7".parse().unwrap())
        );
    }

    #[test]
    fn source_ip_rejects_spoofed_headers_from_untrusted_peer() {
        let cfg = RealIpConfig {
            trusted_proxies: vec!["10.0.0.1/32".parse().unwrap()],
            trust_private_source: false,
            trust_any_source: false,
            ..Default::default()
        };
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-for", "127.0.0.1".parse().unwrap());
        h.insert("x-real-ip", "10.0.0.5".parse().unwrap());

        // 公网直连伪造内网头：必须忽略并回退到真实 peer，杜绝绕过 TOTP 与防爆破锁定
        let attacker: IpAddr = "203.0.113.55".parse().unwrap();
        assert_eq!(source_ip(&cfg, &h, Some(attacker)), Some(attacker));
        assert!(!is_lan(source_ip(&cfg, &h, Some(attacker))));

        // 来自可信反代的请求则正常还原真实客户端 IP
        let trusted: IpAddr = "10.0.0.1".parse().unwrap();
        assert_eq!(
            source_ip(&cfg, &h, Some(trusted)),
            Some("10.0.0.5".parse().unwrap())
        );
    }

    #[test]
    fn api_token_enforces_allowed_cidrs_and_logs_failures() {
        let st = state();
        st.store
            .set_setting(API_TOKEN_KEY, &"deadbeef".to_string(), 100)
            .unwrap();
        st.store
            .set_setting(
                ADMIN_SECURITY_KEY,
                &AdminSecurityConfig {
                    api_token_allowed_cidrs: vec!["10.0.0.14/32".to_string()],
                    ..Default::default()
                },
                100,
            )
            .unwrap();
        let mut h = HeaderMap::new();
        h.insert("x-slce-api-token", "deadbeef".parse().unwrap());

        assert!(api_token_ok_with_peer(
            &st,
            &h,
            Some("10.0.0.14".parse().unwrap()),
            "/api/open/cert"
        ));
        assert!(!api_token_ok_with_peer(
            &st,
            &h,
            Some("10.0.0.99".parse().unwrap()),
            "/api/open/cert"
        ));
        let mut bad = HeaderMap::new();
        bad.insert("x-slce-api-token", "wrong".parse().unwrap());
        assert!(!api_token_ok_with_peer(
            &st,
            &bad,
            Some("10.0.0.14".parse().unwrap()),
            "/api/open/cert"
        ));
        let (audits, total) = st
            .store
            .query_audit_logs(&homewaf_store::AuditQuery {
                result: Some("denied".into()),
                limit: 10,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(total, 2);
        assert!(audits.iter().all(|a| !a.detail.contains("deadbeef")));
    }

    // ============================================================
    // 应用校验
    // ============================================================

    #[test]
    fn valid_app_passes() {
        let st = state();
        assert!(validate_app(&st, &app("nas", "nas.home.lan")).is_ok());
    }

    #[test]
    fn empty_id_rejected() {
        let st = state();
        let err = validate_app(&st, &app("", "a.lan")).unwrap_err();
        assert!(err.contains("ID"), "{err}");
    }

    #[test]
    fn uppercase_id_rejected() {
        let st = state();
        let err = validate_app(&st, &app("Nas", "a.lan")).unwrap_err();
        assert!(err.contains("小写"), "{err}");
    }

    #[test]
    fn id_with_trailing_dash_rejected() {
        let st = state();
        assert!(validate_app(&st, &app("nas-", "a.lan")).is_err());
        assert!(validate_app(&st, &app("-nas", "a.lan")).is_err());
    }

    #[test]
    fn invalid_domain_rejected() {
        let st = state();
        let err = validate_app(&st, &app("nas", "bad domain")).unwrap_err();
        assert!(err.contains("域名"), "{err}");
    }

    #[test]
    fn empty_upstreams_rejected() {
        let st = state();
        let mut a = app("nas", "a.lan");
        a.upstreams.clear();
        assert!(validate_app(&st, &a).unwrap_err().contains("上游"));
    }

    #[test]
    fn zero_port_rejected() {
        let st = state();
        let mut a = app("nas", "a.lan");
        a.upstreams[0].port = Some(0);
        assert!(validate_app(&st, &a).unwrap_err().contains("端口"));
    }

    #[test]
    fn duplicate_domain_rejected() {
        let st = state();
        st.store
            .upsert_application(
                "other",
                "nas.home.lan",
                true,
                &app("other", "nas.home.lan"),
                0,
            )
            .unwrap();

        let err = validate_app(&st, &app("nas", "nas.home.lan")).unwrap_err();
        assert!(err.contains("已被应用"), "{err}");
    }

    #[test]
    fn duplicate_alias_rejected() {
        let st = state();
        let mut other = app("other", "other.lan");
        other.domains.aliases = vec!["shared.lan".to_string()];
        st.store
            .upsert_application("other", "other.lan", true, &other, 0)
            .unwrap();

        let mut mine = app("nas", "nas.lan");
        mine.domains.aliases = vec!["shared.lan".to_string()];
        let err = validate_app(&st, &mine).unwrap_err();
        assert!(err.contains("shared.lan"), "{err}");
    }

    #[test]
    fn self_update_does_not_conflict() {
        let st = state();
        let a = app("nas", "nas.home.lan");
        st.store
            .upsert_application("nas", "nas.home.lan", true, &a, 0)
            .unwrap();
        // 更新自己时不应报域名冲突
        assert!(validate_app(&st, &a).is_ok());
    }

    // ============================================================
    // 设置类型校验
    // ============================================================

    #[test]
    fn setting_type_accepts_valid() {
        assert!(check_setting_type("protection", &serde_json::json!({})).is_ok());
        assert!(check_setting_type("acl", &serde_json::json!({})).is_ok());
        assert!(check_setting_type("real_ip", &serde_json::json!({})).is_ok());
        assert!(check_setting_type("ratelimit", &serde_json::json!({})).is_ok());
    }

    #[test]
    fn real_ip_rejects_trust_everything() {
        // 0.0.0.0/0 等于关掉防伪造：客户端直连源站伪造 XFF 就能绕过封禁与限流
        let err = check_setting_type(
            "real_ip",
            &serde_json::json!({ "trusted_proxies": ["0.0.0.0/0"] }),
        )
        .unwrap_err();
        assert!(err.contains("全网段"), "{err}");

        let err = check_setting_type(
            "real_ip",
            &serde_json::json!({ "trusted_proxies": ["::/0"] }),
        )
        .unwrap_err();
        assert!(err.contains("全网段"), "{err}");
    }

    #[test]
    fn real_ip_accepts_narrow_networks_and_secret() {
        assert!(check_setting_type(
            "real_ip",
            &serde_json::json!({
                "trusted_proxies": ["127.0.0.1/32", "10.0.0.0/8"],
                "secret_header": "X-Origin-Verify",
                "secret": "0123456789abcdef",
                "preset": "aliyun-cdn"
            }),
        )
        .is_ok());

        // 不填可信网段、只靠回源密钥，是 CDN 回源 IP 不可知时的推荐做法
        assert!(check_setting_type(
            "real_ip",
            &serde_json::json!({
                "secret_header": "X-Origin-Verify",
                "secret": "0123456789abcdef"
            }),
        )
        .is_ok());
    }

    #[test]
    fn real_ip_require_trusted_source_needs_a_source() {
        // 开了「拒绝不可信来源」却没有任何可信来源 = 全站拒绝，必须在保存前拦住。
        // 注意私有网段自动可信默认开启，要显式关掉才会走到这条错误。
        let err = check_setting_type(
            "real_ip",
            &serde_json::json!({
                "enabled": true,
                "require_trusted_source": true,
                "trust_private_source": false
            }),
        )
        .unwrap_err();
        assert!(err.contains("所有请求都会被拒绝"), "{err}");

        // 私有网段自动可信开着就不用拦：内网还能进
        assert!(check_setting_type(
            "real_ip",
            &serde_json::json!({
                "enabled": true,
                "require_trusted_source": true
            }),
        )
        .is_ok());

        // 配了回源密钥头就允许
        assert!(check_setting_type(
            "real_ip",
            &serde_json::json!({
                "enabled": true,
                "require_trusted_source": true,
                "trust_private_source": false,
                "secret_header": "X-8f3a2b-Real-Forwarded-For"
            }),
        )
        .is_ok());

        // 只配内网网段也允许（源站不对公网开放时就是这种形态）
        assert!(check_setting_type(
            "real_ip",
            &serde_json::json!({
                "enabled": true,
                "require_trusted_source": true,
                "trust_private_source": false,
                "trusted_proxies": ["10.0.0.0/8", "fd00::/8"]
            }),
        )
        .is_ok());
    }

    #[test]
    fn setting_type_rejects_unknown_key() {
        let err = check_setting_type("nonsense", &serde_json::json!({})).unwrap_err();
        assert!(err.contains("未知"), "{err}");
    }

    #[test]
    fn setting_type_rejects_wrong_shape() {
        // protection 期望对象，给个字符串应失败
        assert!(check_setting_type("protection", &serde_json::json!("oops")).is_err());
    }

    #[test]
    fn setting_type_accepts_rule_feeds() {
        assert!(check_setting_type("rule_feeds", &serde_json::json!([])).is_ok());
        assert!(check_setting_type("rule_feeds", &serde_json::json!({})).is_err());
    }

    #[test]
    fn setting_type_accepts_empty_geoip_path() {
        // 留空是合法配置，表示不启用地图
        assert!(check_setting_type("geoip_db", &serde_json::json!("")).is_ok());
        assert!(check_setting_type("geoip_db", &serde_json::json!("  ")).is_ok());
    }

    #[test]
    fn setting_type_rejects_bad_geoip() {
        assert!(check_setting_type("geoip_db", &serde_json::json!(123)).is_err());
        assert!(check_setting_type("geoip_db", &serde_json::json!("/no/such.mmdb")).is_err());
    }

    // ============================================================
    // 规则包订阅
    // ============================================================

    fn rule_feed(name: &str) -> RuleFeed {
        RuleFeed {
            name: name.to_string(),
            label: "官方规则包".to_string(),
            url: "https://rules.example.com/core.hwrule".to_string(),
            enabled: true,
            channel: FeedChannel::Stable,
            auto_update: true,
            check_interval: Duration::from_secs(3_600),
            update_window: None,
            timeout: Duration::from_secs(20),
            max_size: Size::from_bytes(4 * 1024 * 1024),
            headers: std::collections::BTreeMap::new(),
            require_signature: true,
            public_key: Some("ed25519:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".to_string()),
            shadow_period: None,
            rollback_on_error: true,
            pinned_version: None,
        }
    }

    #[test]
    fn valid_rule_feed_passes_admin_validation() {
        assert!(validate_rule_feed(&rule_feed("official")).is_ok());
    }

    #[test]
    fn rule_feed_with_bad_name_rejected_by_admin() {
        assert!(validate_rule_feed(&rule_feed("a b")).is_err());
    }

    #[test]
    fn rule_feed_with_http_url_rejected_by_admin() {
        let mut f = rule_feed("official");
        f.url = "http://rules.example.com/core.hwrule".to_string();
        assert!(validate_rule_feed(&f).unwrap_err().contains("HTTPS"));
    }

    #[test]
    fn rule_feed_without_key_rejected_by_admin() {
        let mut f = rule_feed("official");
        f.public_key = None;
        assert!(validate_rule_feed(&f).unwrap_err().contains("公钥"));
    }

    // ============================================================
    // IP 组订阅构造
    // ============================================================

    fn feed(name: &str, url: &str) -> FeedInput {
        FeedInput {
            name: name.to_string(),
            label: None,
            url: url.to_string(),
            enabled: None,
            action: None,
            scope: None,
        }
    }

    #[test]
    fn feed_defaults_are_sane() {
        let g = build_group(&feed("chaitin", "https://example.com/list")).unwrap();
        assert_eq!(g.name, "chaitin");
        assert!(g.enabled, "默认启用");
        assert_eq!(g.action, homewaf_config::IpGroupAction::Block, "默认拦截");
        assert!(g.scope.is_empty(), "默认全局");
        assert_eq!(g.on_failure, homewaf_config::OnFailure::KeepLast);
    }

    #[test]
    fn feed_requires_https() {
        let err = build_group(&feed("x", "http://example.com/list")).unwrap_err();
        assert!(err.contains("HTTPS"), "{err}");
    }

    #[test]
    fn feed_rejects_empty_name() {
        assert!(build_group(&feed("", "https://a.com/l")).is_err());
    }

    #[test]
    fn feed_rejects_bad_name_chars() {
        assert!(build_group(&feed("a b", "https://a.com/l")).is_err());
        assert!(build_group(&feed("a/b", "https://a.com/l")).is_err());
        assert!(build_group(&feed("a-b_c", "https://a.com/l")).is_ok());
    }

    #[test]
    fn feed_action_parsed() {
        let mut f = feed("x", "https://a.com/l");
        f.action = Some("log".to_string());
        assert_eq!(
            build_group(&f).unwrap().action,
            homewaf_config::IpGroupAction::Log
        );

        f.action = Some("challenge".to_string());
        assert_eq!(
            build_group(&f).unwrap().action,
            homewaf_config::IpGroupAction::Challenge
        );

        f.action = Some("bogus".to_string());
        assert!(build_group(&f).is_err());
    }

    #[test]
    fn feed_scope_preserved() {
        let mut f = feed("x", "https://a.com/l");
        f.scope = Some(vec!["nas".to_string()]);
        assert_eq!(build_group(&f).unwrap().scope, vec!["nas"]);
    }

    // ============================================================
    // 统一订阅源
    // ============================================================

    // ============================================================
    // 历史规则迁移
    // ============================================================

    #[test]
    fn legacy_block_rules_keep_hard_block_after_migration() {
        use homewaf_store::AclRuleRow;

        let store = homewaf_store::Store::open_memory().unwrap();
        store
            .upsert_acl_rule(
                &AclRuleRow {
                    id: "ui-block".into(),
                    cidr: "203.0.113.0/24".into(),
                    action: "block".into(),
                    scope: None,
                    expires_at: None,
                    note: Some("失陷主机".into()),
                },
                0,
            )
            .unwrap();

        migrate_legacy_acl(&store).unwrap();

        let rules: Vec<homewaf_config::CustomRule> =
            store.get_setting("custom_rules").unwrap().unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(
            rules[0].action, 4,
            "block 必须映射成 4（硬封），不能降级成 1"
        );
    }

    #[test]
    fn legacy_acl_rules_are_migrated_to_conditions() {
        use homewaf_store::AclRuleRow;

        let store = homewaf_store::Store::open_memory().unwrap();
        store
            .upsert_acl_rule(
                &AclRuleRow {
                    id: "ui-1".into(),
                    cidr: "10.9.0.0/16".into(),
                    action: "allow".into(),
                    scope: Some("demo".into()),
                    expires_at: None,
                    note: Some("老规则".into()),
                },
                0,
            )
            .unwrap();
        // 订阅生成的规则不能被迁移，它每次重载都会重新生成
        store
            .upsert_acl_rule(
                &AclRuleRow {
                    id: "feed:bad:0:global".into(),
                    cidr: "1.2.3.0/24".into(),
                    action: "deny".into(),
                    scope: None,
                    expires_at: None,
                    note: None,
                },
                0,
            )
            .unwrap();

        migrate_legacy_acl(&store).unwrap();

        let rules: Vec<homewaf_config::CustomRule> =
            store.get_setting("custom_rules").unwrap().unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].id, "ui-1");
        assert_eq!(rules[0].name, "老规则");
        assert_eq!(rules[0].action, 0, "allow 应映射成 0");
        assert_eq!(rules[0].scope, vec!["demo".to_string()]);
        assert_eq!(rules[0].pattern[0][0].k, "src_ip");
        assert_eq!(rules[0].pattern[0][0].v, vec!["10.9.0.0/16".to_string()]);

        let left = store.list_acl_rules().unwrap();
        assert_eq!(left.len(), 1, "订阅规则应保留");
        assert_eq!(left[0].id, "feed:bad:0:global");

        // 幂等：再跑一次不会产生重复规则
        migrate_legacy_acl(&store).unwrap();
        let again: Vec<homewaf_config::CustomRule> =
            store.get_setting("custom_rules").unwrap().unwrap();
        assert_eq!(again.len(), 1);
    }

    #[test]
    fn label_is_kept_and_trimmed() {
        let mut f = feed("chaitin", "https://a.com/l");
        f.label = Some("  长亭恶意 IP 库  ".to_string());
        assert_eq!(build_group(&f).unwrap().label, "长亭恶意 IP 库");
    }

    #[test]
    fn missing_label_is_allowed() {
        // 中文名称是可选的：没填就回退显示标识
        let g = build_group(&feed("chaitin", "https://a.com/l")).unwrap();
        assert!(g.label.is_empty());
        assert_eq!(display_name(&g.label, &g.name), "chaitin");
    }

    #[test]
    fn display_name_prefers_label() {
        assert_eq!(display_name("恶意 IP 库", "chaitin"), "恶意 IP 库");
        assert_eq!(display_name("   ", "chaitin"), "chaitin");
        assert_eq!(display_name("", "chaitin"), "chaitin");
    }

    #[test]
    fn status_priority_is_disabled_then_error() {
        // 停用优先于失败：用户主动关掉的东西不该显示成"异常"
        assert_eq!(feed_status(false, true, 10), "disabled");
        assert_eq!(feed_status(true, true, 10), "error");
        // 拉取成功但一条都没拿到，属于待生效而不是正常
        assert_eq!(feed_status(true, false, 0), "pending");
        assert_eq!(feed_status(true, false, 10), "ok");
    }

    #[test]
    fn kind_labels_are_chinese() {
        assert_eq!(kind_label(KIND_IP_LIST), "IP 组");
        assert_eq!(kind_label(KIND_RULE_PACK), "检测规则");
        assert!(parse_kind(KIND_IP_LIST).is_some());
        assert!(parse_kind("bogus").is_none());
    }

    #[test]
    fn ip_group_validation_rejects_obvious_mistakes() {
        let apps = vec!["nas".to_string()];
        let g = build_group(&feed("chaitin", "https://a.com/l")).unwrap();
        assert!(validate_ip_group(&g, &apps).is_ok());

        let mut bad = g.clone();
        bad.source.url = "http://a.com/l".to_string();
        assert!(validate_ip_group(&bad, &apps)
            .unwrap_err()
            .contains("HTTPS"));

        let mut bad = g.clone();
        bad.name = "a b".to_string();
        assert!(validate_ip_group(&bad, &apps).unwrap_err().contains("字母"));

        let mut bad = g.clone();
        bad.label = "名".repeat(65);
        assert!(validate_ip_group(&bad, &apps).unwrap_err().contains("64"));

        let mut bad = g.clone();
        bad.source.interval = homewaf_config::Duration::from_secs(10);
        assert!(validate_ip_group(&bad, &apps).unwrap_err().contains("60"));
    }

    #[test]
    fn ip_group_scope_must_reference_existing_app() {
        // 引用不存在的应用必须在保存前拦住：留到重载阶段会变成"存了但没生效"
        let mut g = build_group(&feed("chaitin", "https://a.com/l")).unwrap();
        g.scope = vec!["nas".to_string()];
        assert!(validate_ip_group(&g, &["nas".to_string()]).is_ok());
        assert!(validate_ip_group(&g, &[])
            .unwrap_err()
            .contains("不存在的应用"));
    }

    // ============================================================
    // 白名单构造
    // ============================================================

    fn wl(app: Option<&str>, path: Option<&str>, rule: Option<&str>) -> WhitelistInput {
        WhitelistInput {
            id: None,
            app: app.map(|s| s.to_string()),
            path: path.map(|s| s.to_string()),
            rule_id: rule.map(|s| s.to_string()),
            note: None,
        }
    }

    #[test]
    fn whitelist_with_path_is_valid() {
        let row = build_whitelist(&wl(None, Some("/admin/editor"), None)).unwrap();
        assert_eq!(row.path.as_deref(), Some("/admin/editor"));
        assert!(row.rule_id.is_none(), "未指定规则表示跳过全部检测");
        assert!(row.id.starts_with("wl-"));
    }

    #[test]
    fn whitelist_with_only_rule_is_valid() {
        let row = build_whitelist(&wl(None, None, Some("xss-script-tag"))).unwrap();
        assert_eq!(row.rule_id.as_deref(), Some("xss-script-tag"));
    }

    #[test]
    fn whitelist_with_only_app_is_valid() {
        assert!(build_whitelist(&wl(Some("nas"), None, None)).is_ok());
    }

    #[test]
    fn whitelist_all_empty_is_rejected() {
        // 三个都不填等于关闭全部检测，必须拦住
        let err = build_whitelist(&wl(None, None, None)).unwrap_err();
        assert!(err.contains("至少"), "{err}");
    }

    #[test]
    fn whitelist_path_must_start_with_slash() {
        let err = build_whitelist(&wl(None, Some("admin"), None)).unwrap_err();
        assert!(err.contains("/"), "{err}");
    }

    #[test]
    fn whitelist_blank_strings_treated_as_none() {
        let input = WhitelistInput {
            id: Some("  ".to_string()),
            app: Some("  ".to_string()),
            path: Some("/x".to_string()),
            rule_id: Some("".to_string()),
            note: Some("  ".to_string()),
        };
        let row = build_whitelist(&input).unwrap();
        assert!(row.app.is_none(), "空白字符串应视为不限制");
        assert!(row.rule_id.is_none());
        assert!(row.note.is_none());
        assert!(row.id.starts_with("wl-"), "空白 id 应自动生成");
    }

    #[test]
    fn whitelist_explicit_id_kept() {
        let mut input = wl(None, Some("/x"), None);
        input.id = Some("custom-id".to_string());
        assert_eq!(build_whitelist(&input).unwrap().id, "custom-id");
    }

    #[test]
    fn csv_fields_are_quoted_when_needed() {
        assert_eq!(csv_field("plain"), "plain");
        assert_eq!(csv_field("a,b"), "\"a,b\"");
        assert_eq!(csv_field("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(csv_field("line\nbreak"), "\"line\nbreak\"");
    }

    #[test]
    fn csv_formula_injection_is_neutralized() {
        assert_eq!(csv_field("=1+1"), "'=1+1");
        assert_eq!(csv_field("@SUM(A1)"), "'@SUM(A1)");
        assert_eq!(csv_field("+cmd"), "'+cmd");
        assert_eq!(csv_field("-2+3"), "'-2+3");
    }

    #[test]
    fn utc_format_matches_known_timestamps() {
        assert_eq!(format_utc(0), "1970-01-01 00:00:00");
        assert_eq!(format_utc(1_700_000_000), "2023-11-14 22:13:20");
        assert_eq!(format_utc(951_782_400), "2000-02-29 00:00:00");
    }

    // ============================================================
    // 统计报表聚合
    // ============================================================

    #[test]
    fn rate_handles_zero_and_rounding() {
        assert_eq!(rate(0, 0), 0.0);
        assert_eq!(rate(1, 3), 33.33);
        assert_eq!(rate(2, 2), 100.0);
    }

    #[test]
    fn date_of_takes_local_calendar_day() {
        // UTC+8：22:13 UTC 已是次日 06:13 本地
        assert_eq!(date_of(0), "1970-01-01");
        assert_eq!(date_of(1_700_000_000), "2023-11-15");
    }

    #[test]
    fn norm_app_trims_and_drops_empty() {
        assert_eq!(norm_app(&None), None);
        assert_eq!(norm_app(&Some("   ".to_string())), None);
        assert_eq!(norm_app(&Some(" nas ".to_string())), Some("nas"));
    }

    #[test]
    fn report_summarizes_day() {
        let st = state();
        // 本地自然日起点（UTC+8），与 build_report 的日界一致
        let day = homewaf_store::local_day_start(1_700_006_400);
        st.store
            .save_traffic(&[homewaf_store::TrafficBucketRow {
                minute: day + 60,
                app: "nas".to_string(),
                requests: 10,
                pv: 8,
                blocked: 2,
                status_4xx: 3,
                status_5xx: 1,
                unique_ips: 2,
                unique_visitors: 2,
                ips: vec![1, 2],
                visitors: vec![10, 20],
                detail: String::new(),
            }])
            .unwrap();
        st.store
            .insert_event(
                &homewaf_store::Event::new(day + 30, homewaf_store::EventKind::Detect, "1.1.1.1")
                    .with_rules("sqli-union")
                    .with_action("block"),
            )
            .unwrap();

        // 传入一天中间的任意时刻，也会对齐到当天
        let r = build_report(&st, day + 100, None).unwrap();
        assert_eq!(r.id, day);
        assert_eq!(r.date, date_of(day));
        assert_eq!(r.totals.requests, 10);
        assert_eq!(r.totals.blocked, 2);
        assert_eq!(r.block_rate, 20.0);
        assert_eq!(r.four_xx_rate, 30.0);
        assert_eq!(r.kinds.len(), 1);
        assert_eq!(r.top_ips[0].ip, "1.1.1.1");
        assert!(r.top_ips[0].geo.is_none(), "未配置 mmdb 时不做归属地");
    }

    /// 日志按时间倒序读取；截断点落在多字节字符中间时不能报错。
    ///
    /// 真实场景：/opt/homewaf/data/logs 里单个应用的访问日志早就过了 2MB，
    /// 尾部截断的字节偏移正好切在中文（如「无可用上游」）中间时，
    /// 原来用 `read_to_string` 会整体失败 → 控制台「日志」页直接报
    /// 「读取日志失败：stream did not contain valid UTF-8」。
    #[test]
    fn log_tail_survives_multibyte_cut() {
        let dir = std::env::temp_dir().join(format!("hw-log-tail-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("access.2026-11-01.log");

        // 每行 8 个汉字（24 字节），外加换行
        let mut content = String::new();
        for i in 0..200 {
            content.push_str(&format!("{{\"n\":{i},\"msg\":\"无可用上游返回固定错误页\"}}\n"));
        }
        std::fs::write(&file, &content).unwrap();

        // 取一个必然切在字符中间的字节数：总长 - 24*3 - 1（落在汉字内部）
        let total = content.len() as u64;
        let max_bytes = total - 75;
        let lines = read_tail_lines(&file, max_bytes).expect("截断读取不应报错");
        assert!(!lines.is_empty());
        // 首行被丢弃后，剩下的每一行都应是完整 JSON
        for l in &lines {
            assert!(l.ends_with('}'), "尾部行应为完整 JSON：{l}");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 日志接口全链路：鉴权 → 按「类型/应用」两级目录找最新文件 → 合并倒序。
    ///
    /// 这条路径是运维页「日志」标签的唯一样例来源，回归时最容易在
    /// 「目录结构 / 返回字段名」上和前端对不上，所以钉死返回结构。
    #[tokio::test]
    async fn logs_api_reads_split_layout() {
        use axum::body::to_bytes;

        let root = std::env::temp_dir().join(format!("hw-logs-api-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for (app, ts) in [("nas", "2026-11-01T10:00:00Z"), ("blog", "2026-11-01T11:00:00Z")] {
            let dir = root.join("access").join(app);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(
                dir.join("access.2026-11-01.log"),
                format!(
                    "{{\"timestamp\":\"{ts}\",\"fields\":{{\"path\":\"/{app}\",\"status\":200}}}}\n"
                ),
            )
            .unwrap();
        }

        let mut st = state();
        st.log_dir = root.clone();
        let st = Arc::new(st);
        st.sessions
            .lock()
            .unwrap()
            .insert("t".to_string(), homewaf_acl::now_unix() + 3_600);
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            header::HeaderValue::from_static("Bearer t"),
        );

        let res = list_logs(
            State(st.clone()),
            headers,
            Query(LogQuery {
                kind: "access".to_string(),
                limit: 10,
                q: None,
                req: None,
                app: None,
            }),
        )
        .await;
        assert_eq!(res.status(), StatusCode::OK);
        let body = to_bytes(res.into_body(), 1 << 20).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();

        // 前端依赖这几个字段名：lines（原始行）/ file / apps / total
        assert_eq!(v["total"], 2);
        assert_eq!(v["lines"].as_array().unwrap().len(), 2);
        assert_eq!(v["apps"].as_array().unwrap().len(), 2);
        assert_eq!(v["file"], "2 个应用的最新日志");
        // 倒序：11:00 的应用排在前面
        assert!(v["lines"][0]
            .as_str()
            .unwrap()
            .contains("\"timestamp\":\"2026-11-01T11:00:00Z\""));

        let _ = std::fs::remove_dir_all(&root);
    }

    /// 事件接口全链路：会话鉴权 → 查库 → 挂在线补充的归属地（缓存播种，不发网络）。
    #[tokio::test]
    async fn events_api_includes_geo() {
        use axum::body::to_bytes;

        let st = Arc::new(state());
        // 播种在线缓存：1.1.1.1 的运营商 / ASN / 城市补全
        let dir = std::env::temp_dir().join(format!("homewaf-events-geo-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ip: IpAddr = "1.1.1.1".parse().unwrap();
        let mut map = std::collections::HashMap::new();
        map.insert(
            ip,
            serde_json::json!({
                "country": "美国", "country_code": "US", "province": "", "city": "",
                "latitude": 0.0, "longitude": 0.0,
                "isp": "Cloudflare, Inc.", "asn": "AS13335 CLOUDFLARENET"
            }),
        );
        std::fs::write(
            dir.join("geoip_online.json"),
            serde_json::to_string(&map).unwrap(),
        )
        .unwrap();
        st.geoip.set_online_cache(&dir);

        st.store
            .insert_event(
                &homewaf_store::Event::new(
                    homewaf_acl::now_unix(),
                    homewaf_store::EventKind::Detect,
                    "1.1.1.1",
                )
                .with_action("block"),
            )
            .unwrap();

        // 造一个有效会话，走 list_events 的真实鉴权路径
        st.sessions
            .lock()
            .unwrap()
            .insert("test-token".to_string(), homewaf_acl::now_unix() + 3_600);
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            header::HeaderValue::from_static("Bearer test-token"),
        );

        let res = list_events(
            State(st.clone()),
            headers,
            Query(EventQuery {
                limit: 5,
                offset: 0,
                kind: None,
                ip: None,
                action: None,
                since: None,
                until: None,
                app: None,
                path: None,
                q: None,
            }),
        )
        .await;
        assert_eq!(res.status(), StatusCode::OK);
        let body = to_bytes(res.into_body(), 1 << 20).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let ev = &v["events"][0];
        assert_eq!(ev["client_ip"], "1.1.1.1");
        assert_eq!(ev["geo"]["isp"], "Cloudflare, Inc.");
        assert_eq!(ev["geo"]["asn"], "AS13335 CLOUDFLARENET");
        assert_eq!(ev["geo"]["country"], "美国");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 上游 CDN 归属地头（ali-ip-*）优先于 mmdb / 在线结果；直连伪造的同名头
    /// 没有可信证据（无 cdn-loop: esa / 密钥头）不采信。
    #[tokio::test]
    async fn events_api_prefers_upstream_geo_headers() {
        use axum::body::to_bytes;

        let st = Arc::new(state());
        let now = homewaf_acl::now_unix();
        // 经 ESA：cdn-loop 在场，采信边缘按真实客户端 IP 查得的国家 / 城市
        st.store
            .insert_event(
                &homewaf_store::Event::new(
                    now,
                    homewaf_store::EventKind::Detect,
                    "2408:8352:e40:4faa:3c9b:97e0:fc5a:88f9",
                )
                .with_action("block")
                .with_headers("cdn-loop: esa;loop=1\nali-ip-country: CN\nali-ip-city: Changsha"),
            )
            .unwrap();
        // 直连伪造 ali-ip-*：没有 cdn-loop / 密钥头，不采信
        st.store
            .insert_event(
                &homewaf_store::Event::new(now, homewaf_store::EventKind::Detect, "9.9.9.9")
                    .with_action("log")
                    .with_headers("ali-ip-country: US\nali-ip-city: Nowhere"),
            )
            .unwrap();

        // 来源 IP 排行走同一覆盖逻辑
        let rows = ip_rows(
            &st,
            &[("2408:8352:e40:4faa:3c9b:97e0:fc5a:88f9".to_string(), 3)],
            now - 60,
            now + 60,
        );
        let geo = rows[0].geo.as_ref().expect("上游头应给出归属地");
        assert_eq!(geo.city, "Changsha");
        assert_eq!(geo.country_code, "CN");
        assert_eq!(geo.country, "中国", "国家码一致时补展示名");

        st.sessions
            .lock()
            .unwrap()
            .insert("test-token".to_string(), now + 3_600);
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            header::HeaderValue::from_static("Bearer test-token"),
        );
        let res = list_events(
            State(st.clone()),
            headers,
            Query(EventQuery {
                limit: 10,
                offset: 0,
                kind: None,
                ip: None,
                action: None,
                since: None,
                until: None,
                app: None,
                path: None,
                q: None,
            }),
        )
        .await;
        assert_eq!(res.status(), StatusCode::OK);
        let body = to_bytes(res.into_body(), 1 << 20).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let evs = v["events"].as_array().unwrap();
        let upstream_ev = evs
            .iter()
            .find(|e| e["client_ip"] == "2408:8352:e40:4faa:3c9b:97e0:fc5a:88f9")
            .unwrap();
        assert_eq!(upstream_ev["geo"]["city"], "Changsha");
        assert_eq!(upstream_ev["geo"]["country"], "中国");
        let forged_ev = evs.iter().find(|e| e["client_ip"] == "9.9.9.9").unwrap();
        assert!(
            forged_ev.get("geo").is_none(),
            "直连伪造的 ali-ip-* 不应采信"
        );
    }

    #[test]
    fn report_filters_by_app() {
        let st = state();
        let day = homewaf_store::local_day_start(1_700_006_400);
        st.store
            .save_traffic(&[
                homewaf_store::TrafficBucketRow {
                    minute: day + 60,
                    app: "nas".to_string(),
                    requests: 5,
                    ..Default::default()
                },
                homewaf_store::TrafficBucketRow {
                    minute: day + 60,
                    app: "blog".to_string(),
                    requests: 7,
                    ..Default::default()
                },
            ])
            .unwrap();

        assert_eq!(
            build_report(&st, day, Some("nas")).unwrap().totals.requests,
            5
        );
        assert_eq!(build_report(&st, day, None).unwrap().totals.requests, 12);
    }

    #[test]
    fn open_cert_upload_accepts_safeline_and_flat_shapes() {
        let headers = HeaderMap::new();
        let manual = parse_open_cert_upload(
            &headers,
            br#"{"type":2,"manual":{"crt":"CERT","key":"KEY"}}"#,
        )
        .unwrap();
        assert_eq!(manual.body.cert_pem.as_deref(), Some("CERT"));
        assert_eq!(manual.body.key_pem.as_deref(), Some("KEY"));

        let flat = parse_open_cert_upload(&headers, br#"{"name":"a.test","crt":"C2","key":"K2"}"#)
            .unwrap();
        assert_eq!(flat.body.name.as_deref(), Some("a.test"));
        assert_eq!(flat.body.cert_pem.as_deref(), Some("C2"));
        assert_eq!(flat.body.key_pem.as_deref(), Some("K2"));
    }

    // ============================================================
    // 封禁：历史 / 次数 / 永久封禁
    // ============================================================

    /// 造一个带有效会话的状态，走 handler 的真实鉴权路径
    fn auth_state() -> (Arc<AdminState>, HeaderMap) {
        let st = Arc::new(state());
        st.sessions
            .lock()
            .unwrap()
            .insert("t".to_string(), homewaf_acl::now_unix() + 3_600);
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            header::HeaderValue::from_static("Bearer t"),
        );
        (st, headers)
    }

    async fn bans_json(st: &Arc<AdminState>, headers: &HeaderMap) -> serde_json::Value {
        use axum::body::to_bytes;
        let res = list_bans(State(st.clone()), headers.clone()).await;
        assert_eq!(res.status(), StatusCode::OK);
        let body = to_bytes(res.into_body(), 1 << 20).await.unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    #[tokio::test]
    async fn create_permanent_ban_shows_in_list_and_survives_unban_as_history() {
        use axum::body::to_bytes;
        let (st, headers) = auth_state();

        let res = create_ban(
            State(st.clone()),
            headers.clone(),
            Json(BanCreate {
                ip: "203.0.113.9".to_string(),
                duration_secs: None,
                permanent: true,
                reason: Some("攻击控制台".to_string()),
            }),
        )
        .await;
        assert_eq!(res.status(), StatusCode::OK);
        let body = to_bytes(res.into_body(), 1 << 20).await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(v["permanent"], true);
        assert_eq!(v["offenses"], 1);
        assert!(v["duration_secs"].is_null(), "永久封禁没有时长");

        let list = bans_json(&st, &headers).await;
        let row = &list[0];
        assert_eq!(row["ip"], "203.0.113.9");
        assert_eq!(row["permanent"], true);
        assert_eq!(row["active"], true);
        assert_eq!(row["manual"], true);
        assert_eq!(row["offenses"], 1);
        assert!(row["duration_secs"].is_null());

        // 解封后不能再拦，但记录留作历史
        let res = unban(
            State(st.clone()),
            headers.clone(),
            Path("203.0.113.9".to_string()),
        )
        .await;
        assert_eq!(res.status(), StatusCode::OK);
        assert!(
            st.bans.check("203.0.113.9".parse().unwrap(), homewaf_acl::now_unix() as u64)
                .is_none(),
            "解封后应立刻放行"
        );

        let list = bans_json(&st, &headers).await;
        assert_eq!(list.as_array().unwrap().len(), 1, "历史记录要保留");
        assert_eq!(list[0]["active"], false);
        assert_eq!(list[0]["revoked"], true, "标记为已解封");
        assert_eq!(list[0]["permanent"], true, "原本是永久封禁");
    }

    #[tokio::test]
    async fn manual_ban_continues_offense_count() {
        use axum::body::to_bytes;
        let (st, headers) = auth_state();

        for expected in [1, 2, 3] {
            let res = create_ban(
                State(st.clone()),
                headers.clone(),
                Json(BanCreate {
                    ip: "203.0.113.7".to_string(),
                    duration_secs: Some(600),
                    permanent: false,
                    reason: None,
                }),
            )
            .await;
            assert_eq!(res.status(), StatusCode::OK);
            let body = to_bytes(res.into_body(), 1 << 20).await.unwrap();
            let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(v["offenses"], expected, "重犯次数要接着往下数");
        }

        let list = bans_json(&st, &headers).await;
        assert_eq!(list.as_array().unwrap().len(), 1, "同一 IP 只应有一行");
        assert_eq!(list[0]["offenses"], 3);
        assert_eq!(list[0]["duration_secs"], 600);
        assert_eq!(list[0]["manual"], true);
    }

    #[tokio::test]
    async fn ban_list_marks_expired_records_as_history() {
        let (st, headers) = auth_state();
        let now = homewaf_acl::now_unix();
        // 直接落一条已经过期的记录，模拟「封过但期满了」
        st.store
            .upsert_ban(
                &homewaf_store::BanRecord {
                    ip: "203.0.113.5".to_string(),
                    until: now - 10,
                    offenses: 2,
                    score: 50,
                    reason: "sqli".to_string(),
                    manual: false,
                    created_at: now - 3_000,
                },
                now - 3_000,
            )
            .unwrap();

        let list = bans_json(&st, &headers).await;
        assert_eq!(list.as_array().unwrap().len(), 1);
        assert_eq!(list[0]["active"], false, "过期记录标为历史");
        assert_eq!(list[0]["offenses"], 2);
        assert_eq!(list[0]["manual"], false);
        assert_eq!(list[0]["duration_secs"], 2_990, "时长 = until - updated_at");
    }
}
