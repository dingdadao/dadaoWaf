//! HomeWAF 持久化层（SQLite）。
//!
//! 一次解决三个问题：
//! 1. **封禁重启丢失**——内存态封禁在进程退出后清零，攻击者立刻回来
//! 2. **订阅变更幅度失效**——重启后没有"上次列表"可比，护栏形同虚设
//! 3. **事件无处存**——控制台需要历史数据
//!
//! 用 `bundled` 特性把 SQLite 源码编进去，不依赖系统库。

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

use rusqlite::{params, Connection};

mod config_store;

pub use config_store::{AclRuleRow, CertificateRow, IpGroupRow, WhitelistRow};

/// 存储层错误。
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("数据库错误：{0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("数据库被其他线程占用")]
    Poisoned,
    #[error("数据解析失败：{0}")]
    Decode(String),
    #[error("数据序列化失败：{0}")]
    Encode(String),
}

/// 一条封禁记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BanRecord {
    pub ip: String,
    /// 封禁截止时间（Unix 秒）；永久封禁为 `i64::MAX`
    pub until: i64,
    pub offenses: u32,
    pub score: u32,
    pub reason: String,
    /// 手动封禁（控制台操作），与自动封禁区分
    pub manual: bool,
    pub created_at: i64,
}

/// 事件类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EventKind {
    /// 检测命中
    Detect,
    /// 自动封禁
    Ban,
    /// ACL 拒绝
    Acl,
    /// CC 防护（限流 / 并发超限）
    RateLimit,
    /// 人机验证
    Challenge,
}

impl EventKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            EventKind::Detect => "detect",
            EventKind::Ban => "ban",
            EventKind::Acl => "acl",
            EventKind::RateLimit => "ratelimit",
            EventKind::Challenge => "challenge",
        }
    }

    pub fn parse_kind(s: &str) -> Self {
        match s {
            "ban" => EventKind::Ban,
            "acl" => EventKind::Acl,
            "ratelimit" => EventKind::RateLimit,
            "challenge" => EventKind::Challenge,
            _ => EventKind::Detect,
        }
    }
}

/// 一条安全事件。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Event {
    pub id: i64,
    pub ts: i64,
    pub kind: EventKind,
    pub client_ip: String,
    pub app: String,
    /// 请求的 Host 头（不含端口）。未匹配应用的探测打在哪个域名上全靠它。
    #[serde(default)]
    pub host: String,
    pub path: String,
    /// 命中的规则 id，逗号分隔
    pub rules: String,
    /// 命中的规则名称（人类可读），逗号分隔
    pub rule_names: String,
    pub score: u32,
    /// `block` / `log` / `observe` / `ban`
    pub action: String,
    /// 请求 ID，可与访问日志对照
    pub request_id: String,
    pub method: String,
    /// 查询串（不含 `?`）
    pub query: String,
    pub user_agent: String,
    /// 风险标签（逗号分隔），如 `fingerprint_forged,headless_ua`
    pub risk_tags: String,
    /// 原始请求头快照（`name: value` 逐行），供事后溯源
    #[serde(default)]
    pub headers: String,
}

impl Event {
    /// 构造一条待写入的事件（`id` 由数据库分配）。其余字段用 builder 补齐。
    pub fn new(ts: i64, kind: EventKind, client_ip: impl Into<String>) -> Self {
        Self {
            id: 0,
            ts,
            kind,
            client_ip: client_ip.into(),
            app: String::new(),
            host: String::new(),
            path: String::new(),
            rules: String::new(),
            rule_names: String::new(),
            score: 0,
            action: String::new(),
            request_id: String::new(),
            method: String::new(),
            query: String::new(),
            user_agent: String::new(),
            risk_tags: String::new(),
            headers: String::new(),
        }
    }

    pub fn with_request(
        mut self,
        request_id: impl Into<String>,
        method: impl Into<String>,
    ) -> Self {
        self.request_id = request_id.into();
        self.method = method.into();
        self
    }

    pub fn with_query(mut self, query: impl Into<String>) -> Self {
        self.query = query.into();
        self
    }

    pub fn with_user_agent(mut self, ua: impl Into<String>) -> Self {
        self.user_agent = ua.into();
        self
    }

    pub fn with_rule_names(mut self, names: impl Into<String>) -> Self {
        self.rule_names = names.into();
        self
    }

    pub fn with_risk_tags(mut self, tags: impl Into<String>) -> Self {
        self.risk_tags = tags.into();
        self
    }

    pub fn with_app(mut self, app: impl Into<String>) -> Self {
        self.app = app.into();
        self
    }

    pub fn with_host(mut self, host: impl Into<String>) -> Self {
        self.host = host.into();
        self
    }

    pub fn with_headers(mut self, headers: impl Into<String>) -> Self {
        self.headers = headers.into();
        self
    }

    pub fn with_path(mut self, path: impl Into<String>) -> Self {
        self.path = path.into();
        self
    }

    pub fn with_rules(mut self, rules: impl Into<String>) -> Self {
        self.rules = rules.into();
        self
    }

    pub fn with_score(mut self, score: u32) -> Self {
        self.score = score;
        self
    }

    pub fn with_action(mut self, action: impl Into<String>) -> Self {
        self.action = action.into();
        self
    }
}

/// 事件查询条件。`None` 表示不限制该维度。
#[derive(Debug, Clone, Default)]
pub struct EventFilter {
    pub limit: usize,
    pub offset: usize,
    /// detect / ban / acl / ratelimit / challenge
    pub kind: Option<String>,
    /// 精确匹配来源 IP
    pub ip: Option<String>,
    /// block / log / observe / ban
    pub action: Option<String>,
    /// 起始时间（Unix 秒，含）
    pub since: Option<i64>,
    /// 结束时间（Unix 秒，含）
    pub until: Option<i64>,
    /// 精确匹配应用名
    pub app: Option<String>,
    /// 路径包含匹配
    pub path: Option<String>,
    /// 关键字，模糊匹配路径 / 规则 / 来源 IP
    pub q: Option<String>,
}

/// 本地时区偏移（秒）。部署在 UTC+8，没有夏令时，固定偏移即可。
/// 报表的「自然日」按本地日界切分，否则 UTC 日界会让「10-31 日报」
/// 实际覆盖本地 10-31 08:00 ~ 11-01 08:00，白天的数据被切到两天里。
pub const TZ_OFFSET_SECS: i64 = 8 * 3_600;

/// Unix 秒对齐到本地自然日起点（返回的仍是 Unix 秒）。
pub fn local_day_start(ts: i64) -> i64 {
    ts - (ts + TZ_OFFSET_SECS).rem_euclid(86_400)
}

/// u128 哈希列表打包成大端字节流（每 16 字节一个），存 BLOB 列。
fn pack_hashes128(v: &[u128]) -> Vec<u8> {
    let mut out = Vec::with_capacity(v.len() * 16);
    for x in v {
        out.extend_from_slice(&x.to_be_bytes());
    }
    out
}

fn unpack_hashes128(b: &[u8]) -> Vec<u128> {
    b.chunks_exact(16)
        .map(|c| u128::from_be_bytes(c.try_into().expect("16 字节对齐")))
        .collect()
}

fn pack_hashes64(v: &[u64]) -> Vec<u8> {
    let mut out = Vec::with_capacity(v.len() * 8);
    for x in v {
        out.extend_from_slice(&x.to_be_bytes());
    }
    out
}

fn unpack_hashes64(b: &[u8]) -> Vec<u64> {
    b.chunks_exact(8)
        .map(|c| u64::from_be_bytes(c.try_into().expect("8 字节对齐")))
        .collect()
}

/// 老库行没有哈希列时，从明细 JSON 里降级取 IP / 访客。
/// IP 列表在明细里有截断（200 条/分钟），访客哈希是完整的。
#[derive(serde::Deserialize, Default)]
struct DetailUniques {
    #[serde(default)]
    ips: Vec<(String, u32)>,
    #[serde(default)]
    visitors: Vec<u64>,
}

/// 文本形式的 IP 转 u128 哈希（与代理层 `ip_key` 同一编码）。
fn hash_of_ip(s: &str) -> Option<u128> {
    use std::net::IpAddr;
    match s.parse::<IpAddr>().ok()? {
        IpAddr::V4(v4) => Some(u32::from(v4) as u128),
        IpAddr::V6(v6) => Some(u128::from(v6)),
    }
}

/// 一条分钟级流量聚合。
#[derive(Debug, Clone, Default)]
pub struct TrafficBucketRow {
    pub minute: i64,
    pub app: String,
    pub requests: u64,
    pub pv: u64,
    pub blocked: u64,
    pub status_4xx: u64,
    pub status_5xx: u64,
    pub unique_ips: u64,
    pub unique_visitors: u64,
    /// IP 的 u128 形式，落库为哈希集合，供窗口内独立 IP 去重。
    pub ips: Vec<u128>,
    /// (IP, UA) 哈希，落库为哈希集合，供窗口内独立访客去重。
    pub visitors: Vec<u64>,
    /// 明细快照 JSON（状态码分布、Top、来源 IP）。旧库行为空字符串。
    pub detail: String,
}

/// 一条分钟级聚合的明细行，供控制台把历史与当前进程内存合并。
#[derive(Debug, Clone, Default)]
pub struct TrafficDetailRow {
    pub minute: i64,
    pub app: String,
    pub requests: u64,
    pub pv: u64,
    pub blocked: u64,
    pub status_4xx: u64,
    pub status_5xx: u64,
    pub unique_ips: u64,
    pub unique_visitors: u64,
    pub detail: String,
}

/// 一段时间的流量汇总。
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct TrafficTotals {
    pub requests: u64,
    pub pv: u64,
    pub blocked: u64,
    pub status_4xx: u64,
    pub status_5xx: u64,
    pub unique_ips: u64,
    pub unique_visitors: u64,
}

/// 小时/天级趋势点。
#[derive(Debug, Clone, serde::Serialize)]
pub struct TrafficPoint {
    pub ts: i64,
    pub requests: u64,
    pub blocked: u64,
}

/// 报表列表中的一天。
#[derive(Debug, Clone, serde::Serialize)]
pub struct TrafficDay {
    pub day: i64,
    pub requests: u64,
    pub blocked: u64,
}

/// 后台写盘队列容量。打满后入队阻塞等待消费（背压），
/// 攻击洪峰时不会无限吃内存——代价是极端场景下请求线程短暂等待。
const WRITE_QUEUE_CAP: usize = 8192;
/// 批量落盘的最大等待时间。开启后台写盘后，事件最多延迟这么久才对查询可见。
const WRITE_FLUSH_INTERVAL: Duration = Duration::from_millis(200);
/// 单次事务批量写入的上限。攒批换吞吐，但也要限制事务持锁时长。
const WRITE_BATCH_MAX: usize = 512;

/// 后台写盘的任务单元。Box 大包小，避免 enum 尺寸按最大变体对齐
enum WriteOp {
    Event(Box<Event>),
    Ban(BanRecord, i64),
}

/// 在指定连接上写入一条事件（不加锁，调用方持有锁或处于事务内）。
fn insert_event_conn(conn: &Connection, event: &Event) -> Result<i64, StoreError> {
    conn.execute(
        r#"
        INSERT INTO events (ts, kind, client_ip, app, host, path, rules, score, action,
                            request_id, method, query, ua, rule_names, risk_tags, headers)
        VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)
        "#,
        params![
            event.ts,
            event.kind.as_str(),
            event.client_ip,
            event.app,
            event.host,
            event.path,
            event.rules,
            event.score,
            event.action,
            event.request_id,
            event.method,
            event.query,
            event.user_agent,
            event.rule_names,
            event.risk_tags,
            event.headers
        ],
    )?;
    Ok(conn.last_insert_rowid())
}

/// 封禁过期后仍保留记录的时间，用于重犯加重。
///
/// 与 `homewaf_acl::ban` 里的同名保留期保持一致：一边删一边留，
/// 会出现「内存里记得这人犯过、库里已经忘了」的分裂。
pub const BAN_RETENTION_SECS: i64 = 7 * 86_400;

/// 一条封禁历史记录（含已过期但未超出保留期的）。
///
/// 比 [`BanRecord`] 多带 `updated_at`：控制台要算「本次封禁时长」，
/// 而这个值等于 `until - updated_at`，光有 `created_at`（首次被封时间）算不出来。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BanHistoryRow {
    pub ip: String,
    pub until: i64,
    pub offenses: u32,
    pub score: u32,
    pub reason: String,
    /// 手动封禁
    pub manual: bool,
    /// 已被手动解封（记录保留，`until` 仍是原本的截止时间）
    pub revoked: bool,
    /// 首次被封时间
    pub created_at: i64,
    /// 最近一次封禁（或延长）的时间
    pub updated_at: i64,
}

/// 在指定连接上写入或更新一条封禁（不加锁，调用方持有锁或处于事务内）。
fn upsert_ban_conn(conn: &Connection, record: &BanRecord, now: i64) -> Result<(), StoreError> {
    conn.execute(
        r#"
        INSERT INTO bans (ip, until, offenses, score, reason, manual, created_at, updated_at)
        VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7)
        ON CONFLICT(ip) DO UPDATE SET
            until      = excluded.until,
            offenses   = excluded.offenses,
            score      = excluded.score,
            reason     = excluded.reason,
            manual     = excluded.manual,
            -- 新的封禁落下来就意味着「又开始封了」，解封标记必须清掉，
            -- 否则这条记录会一直是 revoked，重启后也不会恢复
            revoked    = 0,
            updated_at = excluded.updated_at
        "#,
        params![
            record.ip,
            record.until,
            record.offenses,
            record.score,
            record.reason,
            record.manual as i32,
            now
        ],
    )?;
    Ok(())
}

/// SQLite 存储。
pub struct Store {
    /// 后台写线程与请求线程共用同一把锁，所以包一层 Arc 让线程可以持有
    conn: Arc<Mutex<Connection>>,
    /// 后台写盘通道。`Some` 时 insert_event / upsert_ban 只入队，
    /// 由专用线程批量落库，不再阻塞请求线程
    writer: Mutex<Option<mpsc::SyncSender<WriteOp>>>,
    /// 已入队但未落盘的条数。退出前 flush_writes 等它归零，避免丢事件
    pending_writes: Arc<AtomicUsize>,
}

/// 后台写盘线程：攒批 + 整事务提交。
///
/// 拦截路径是攻击洪峰时最热的路径，逐条同步 INSERT 会把全局锁竞争
/// 拖回请求线程。攒成一个事务后 SQLite 只写一次 WAL，吞吐高一个量级。
fn writer_loop(
    conn: Arc<Mutex<Connection>>,
    rx: mpsc::Receiver<WriteOp>,
    pending: Arc<AtomicUsize>,
) {
    let mut buf: Vec<WriteOp> = Vec::with_capacity(256);
    loop {
        match rx.recv_timeout(WRITE_FLUSH_INTERVAL) {
            Ok(op) => buf.push(op),
            // 超时只是到点刷盘，不是退出
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            // 通道关闭（进程退出路径）：把剩余的全部写完再退出
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                while let Ok(op) = rx.try_recv() {
                    buf.push(op);
                }
            }
        }
        while buf.len() < WRITE_BATCH_MAX {
            match rx.try_recv() {
                Ok(op) => buf.push(op),
                Err(_) => break,
            }
        }
        if buf.is_empty() {
            // 只有 Disconnected 会走到这（正常路径 recv_timeout 阻塞等待）；
            // pending 里未落盘的条目都还在 rx/buf 里， drain 干净再退出
            match rx.try_recv() {
                Err(mpsc::TryRecvError::Disconnected) => break,
                Ok(op) => buf.push(op),
                Err(mpsc::TryRecvError::Empty) => continue,
            }
        }

        let count = buf.len();
        let result = conn
            .lock()
            .map_err(|_| StoreError::Poisoned)
            .and_then(|c| {
                let tx = c.unchecked_transaction()?;
                for op in &buf {
                    match op {
                        WriteOp::Event(e) => {
                            insert_event_conn(&c, e)?;
                        }
                        WriteOp::Ban(record, now) => {
                            upsert_ban_conn(&c, record, *now)?;
                        }
                    }
                }
                tx.commit()?;
                Ok(())
            });
        if let Err(e) = result {
            tracing::warn!(error = %e, batch = count, "批量落盘失败");
        }
        pending.fetch_sub(count, Ordering::SeqCst);
        buf.clear();
    }
}

impl Store {
    /// 打开（或创建）数据库文件，并初始化表结构。
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let conn = Connection::open(path)?;
        let store = Self {
            conn: Arc::new(Mutex::new(conn)),
            writer: Mutex::new(None),
            pending_writes: Arc::new(AtomicUsize::new(0)),
        };
        store.migrate()?;
        Ok(store)
    }

    /// 内存数据库，用于测试。
    pub fn open_memory() -> Result<Self, StoreError> {
        let conn = Connection::open_in_memory()?;
        let store = Self {
            conn: Arc::new(Mutex::new(conn)),
            writer: Mutex::new(None),
            pending_writes: Arc::new(AtomicUsize::new(0)),
        };
        store.migrate()?;
        Ok(store)
    }

    /// 启用后台异步写盘：此后 insert_event / upsert_ban 只入队，
    /// 由专用线程每 200ms 或攒满 512 条整事务批量落库。
    ///
    /// 拦截路径是攻击洪峰时最热的路径，逐条同步 INSERT 会阻塞请求线程。
    /// 幂等：重复调用直接返回。
    pub fn enable_background_writer(&self) -> Result<(), StoreError> {
        let mut slot = self.writer.lock().map_err(|_| StoreError::Poisoned)?;
        if slot.is_some() {
            return Ok(());
        }
        let (tx, rx) = mpsc::sync_channel(WRITE_QUEUE_CAP);
        let conn = self.conn.clone();
        let pending = self.pending_writes.clone();
        std::thread::Builder::new()
            .name("homewaf-store-writer".to_string())
            .spawn(move || writer_loop(conn, rx, pending))
            .map_err(|e| StoreError::Encode(format!("启动写盘线程失败：{e}")))?;
        *slot = Some(tx);
        tracing::info!("后台写盘已启用");
        Ok(())
    }

    /// 等待队列中的所有写入落盘（最多等 `timeout`）。进程退出前调用，避免丢事件。
    pub fn flush_writes(&self, timeout: Duration) {
        let deadline = std::time::Instant::now() + timeout;
        while self.pending_writes.load(Ordering::SeqCst) > 0
            && std::time::Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// 入队一条写操作；队列满时阻塞等待消费（背压）。
    fn enqueue(&self, tx: &mpsc::SyncSender<WriteOp>, op: WriteOp) {
        self.pending_writes.fetch_add(1, Ordering::SeqCst);
        if tx.send(op).is_err() {
            // 通道已关闭（仅在异常退出路径）：计数回退，数据由调用方决定
            self.pending_writes.fetch_sub(1, Ordering::SeqCst);
        }
    }

    /// 借出连接执行一段操作。给子模块用，避免把 `conn` 暴露成 pub。
    pub(crate) fn with_conn<T>(
        &self,
        f: impl FnOnce(&Connection) -> Result<T, StoreError>,
    ) -> Result<T, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::Poisoned)?;
        f(&conn)
    }

    fn migrate(&self) -> Result<(), StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::Poisoned)?;
        conn.execute_batch(
            r#"
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;

            CREATE TABLE IF NOT EXISTS bans (
                ip         TEXT PRIMARY KEY,
                until      INTEGER NOT NULL,
                offenses   INTEGER NOT NULL DEFAULT 1,
                score      INTEGER NOT NULL DEFAULT 0,
                reason     TEXT NOT NULL DEFAULT '',
                manual     INTEGER NOT NULL DEFAULT 0,
                revoked    INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS events (
                id        INTEGER PRIMARY KEY AUTOINCREMENT,
                ts        INTEGER NOT NULL,
                kind      TEXT NOT NULL,
                client_ip TEXT NOT NULL DEFAULT '',
                app       TEXT NOT NULL DEFAULT '',
                path      TEXT NOT NULL DEFAULT '',
                rules     TEXT NOT NULL DEFAULT '',
                score     INTEGER NOT NULL DEFAULT 0,
                action    TEXT NOT NULL DEFAULT '',
                request_id TEXT NOT NULL DEFAULT '',
                method    TEXT NOT NULL DEFAULT '',
                query     TEXT NOT NULL DEFAULT '',
                ua        TEXT NOT NULL DEFAULT '',
                rule_names TEXT NOT NULL DEFAULT '',
                risk_tags TEXT NOT NULL DEFAULT ''
            );
            CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts DESC);

            CREATE TABLE IF NOT EXISTS feed_state (
                name       TEXT PRIMARY KEY,
                entries    TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            );

            -- 应用：一行一个应用，完整结构序列化成 JSON。
            -- 用 JSON 而不是拆列：应用数量在家庭场景 < 50，全量加载进内存即可，
            -- 拆列会让"加一个字段就要改表"变成常态。
            CREATE TABLE IF NOT EXISTS applications (
                id             TEXT PRIMARY KEY,
                primary_domain TEXT NOT NULL,
                enabled        INTEGER NOT NULL DEFAULT 1,
                body           TEXT NOT NULL,
                created_at     INTEGER NOT NULL,
                updated_at     INTEGER NOT NULL
            );
            CREATE UNIQUE INDEX IF NOT EXISTS idx_app_domain ON applications(primary_domain);

            -- 全局设置：一段 JSON 一个键，如 protection / real_ip / acl / tls
            CREATE TABLE IF NOT EXISTS settings (
                key        TEXT PRIMARY KEY,
                value      TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            );

            -- ACL 静态规则
            CREATE TABLE IF NOT EXISTS acl_rules (
                id         TEXT PRIMARY KEY,
                cidr       TEXT NOT NULL,
                action     TEXT NOT NULL,
                scope      TEXT,
                expires_at INTEGER,
                note       TEXT,
                created_at INTEGER NOT NULL
            );

            -- IP 组订阅
            CREATE TABLE IF NOT EXISTS ip_groups (
                name          TEXT PRIMARY KEY,
                enabled       INTEGER NOT NULL DEFAULT 1,
                body          TEXT NOT NULL,
                updated_at    INTEGER NOT NULL
            );

            -- 网页防篡改基线：一行一个受保护文件
            CREATE TABLE IF NOT EXISTS tamper_baselines (
                app_id     TEXT NOT NULL,
                path       TEXT NOT NULL,
                size       INTEGER NOT NULL,
                digest     TEXT NOT NULL,
                updated_at INTEGER NOT NULL,
                PRIMARY KEY (app_id, path)
            );

            -- TLS 证书：PEM 原文入库，由控制台与代理共享
            CREATE TABLE IF NOT EXISTS certificates (
                id         INTEGER PRIMARY KEY AUTOINCREMENT,
                name       TEXT NOT NULL,
                cert_pem   TEXT NOT NULL,
                key_pem    TEXT NOT NULL,
                domains    TEXT NOT NULL DEFAULT '',
                not_before INTEGER NOT NULL,
                not_after  INTEGER NOT NULL,
                is_default INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );

            -- 检测白名单（误报豁免）
            CREATE TABLE IF NOT EXISTS detect_whitelist (
                id         TEXT PRIMARY KEY,
                app        TEXT,
                path       TEXT,
                rule_id    TEXT,
                note       TEXT,
                created_at INTEGER NOT NULL
            );

            -- 规则包缓存：保存已验签的原始载荷。
            -- 拉取失败时回滚到这份数据，避免一次网络故障让防护退回内置规则。
            CREATE TABLE IF NOT EXISTS rule_feed_packages (
                feed         TEXT PRIMARY KEY,
                payload      TEXT NOT NULL,
                version      TEXT,
                fetched_at   INTEGER NOT NULL,
                shadow_until INTEGER NOT NULL DEFAULT 0,
                signature_ok INTEGER NOT NULL DEFAULT 0,
                rule_count   INTEGER NOT NULL DEFAULT 0
            );

            -- 流量分钟聚合。控制台的 24 小时视图读内存，历史报表读这里。
            CREATE TABLE IF NOT EXISTS traffic_minutes (
                minute          INTEGER NOT NULL,
                app             TEXT NOT NULL,
                requests        INTEGER NOT NULL,
                pv              INTEGER NOT NULL,
                blocked         INTEGER NOT NULL,
                status_4xx      INTEGER NOT NULL,
                status_5xx      INTEGER NOT NULL,
                unique_ips      INTEGER NOT NULL,
                unique_visitors INTEGER NOT NULL,
                -- 明细快照（状态码分布、Top、来源 IP），用于重启后补齐控制台 24 小时视图
                detail          TEXT NOT NULL DEFAULT '',
                PRIMARY KEY (minute, app)
            );
            CREATE INDEX IF NOT EXISTS idx_traffic_minute ON traffic_minutes(minute);

            -- 每天的去重集合（旧口径，v0.3 起只删不写）：窗口去重改用
            -- traffic_minutes 的 ip_hashes/visitor_hashes 列，按分钟存哈希集合。
            CREATE TABLE IF NOT EXISTS traffic_unique (
                day   INTEGER NOT NULL,
                app   TEXT NOT NULL,
                kind  TEXT NOT NULL,
                hash  TEXT NOT NULL,
                PRIMARY KEY (day, app, kind, hash)
            ) WITHOUT ROWID;

            -- 管理面与开放接口操作审计日志（独立于安全事件，便于事后溯源）。
            CREATE TABLE IF NOT EXISTS audit_logs (
                id        INTEGER PRIMARY KEY AUTOINCREMENT,
                ts        INTEGER NOT NULL,
                actor     TEXT NOT NULL DEFAULT '',
                source_ip TEXT NOT NULL DEFAULT '',
                action    TEXT NOT NULL,
                target    TEXT NOT NULL DEFAULT '',
                result    TEXT NOT NULL DEFAULT 'ok',
                detail    TEXT NOT NULL DEFAULT ''
            );
            CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_logs(ts DESC);
            CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_logs(action);
            "#,
        )?;

        // 老库补列：SQLite 没有 `ADD COLUMN IF NOT EXISTS`，只能先查 table_info。
        // 事件表在 v0.2 之后新增了请求方法 / 查询串 / UA / 规则名，
        // 直接 ALTER 失败会让升级后整个服务起不来，所以必须容错。
        for (column, decl) in [
            ("request_id", "TEXT NOT NULL DEFAULT ''"),
            ("method", "TEXT NOT NULL DEFAULT ''"),
            ("query", "TEXT NOT NULL DEFAULT ''"),
            ("ua", "TEXT NOT NULL DEFAULT ''"),
            ("rule_names", "TEXT NOT NULL DEFAULT ''"),
            ("risk_tags", "TEXT NOT NULL DEFAULT ''"),
            ("host", "TEXT NOT NULL DEFAULT ''"),
            ("headers", "TEXT NOT NULL DEFAULT ''"),
        ] {
            ensure_column(&conn, "events", column, decl);
        }
        // 流量分钟表同理：detail 是后加的列，老库必须能平滑升级。
        ensure_column(
            &conn,
            "traffic_minutes",
            "detail",
            "TEXT NOT NULL DEFAULT ''",
        );
        // 窗口去重用的哈希集合列（v0.3 新增）。老行是 NULL，读取时降级用明细 JSON。
        ensure_column(&conn, "traffic_minutes", "ip_hashes", "BLOB");
        ensure_column(&conn, "traffic_minutes", "visitor_hashes", "BLOB");
        // 封禁来源标记：手动封禁与自动封禁要区分，老库补 0 即视为自动封禁。
        ensure_column(&conn, "bans", "manual", "INTEGER NOT NULL DEFAULT 0");
        // 解封标记。不用删除记录的方式解封：历史要留着；也不用把 until 拨到
        // 现在，那样「本来要封到几点」这个信息就没了。单独一列最省事。
        ensure_column(&conn, "bans", "revoked", "INTEGER NOT NULL DEFAULT 0");
        Ok(())
    }

    // ============================================================
    // 封禁
    // ============================================================

    /// 写入或更新一条封禁。
    ///
    /// 后台写盘启用时只入队，最多延迟 WRITE_FLUSH_INTERVAL 落库；
    /// 封禁的内存态（BanTable）立即生效，这里只是重启恢复的持久化副本。
    pub fn upsert_ban(&self, record: &BanRecord, now: i64) -> Result<(), StoreError> {
        if let Some(tx) = self.writer.lock().map_err(|_| StoreError::Poisoned)?.as_ref() {
            self.enqueue(tx, WriteOp::Ban(record.clone(), now));
            return Ok(());
        }
        let conn = self.conn.lock().map_err(|_| StoreError::Poisoned)?;
        upsert_ban_conn(&conn, record, now)
    }

    /// 加载所有未过期的封禁。
    pub fn load_active_bans(&self, now: i64) -> Result<Vec<BanRecord>, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::Poisoned)?;
        let mut stmt = conn.prepare(
            "SELECT ip, until, offenses, score, reason, manual, created_at
             FROM bans WHERE until > ?1 AND revoked = 0 ORDER BY until DESC",
        )?;
        let rows = stmt.query_map(params![now], |row| {
            Ok(BanRecord {
                ip: row.get(0)?,
                until: row.get(1)?,
                offenses: row.get(2)?,
                score: row.get(3)?,
                reason: row.get(4)?,
                manual: row.get::<_, i64>(5)? != 0,
                created_at: row.get(6)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// 删除一条封禁（手动解封）。
    pub fn delete_ban(&self, ip: &str) -> Result<bool, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::Poisoned)?;
        let n = conn.execute("DELETE FROM bans WHERE ip = ?1", params![ip])?;
        Ok(n > 0)
    }

    /// 解除封禁但保留历史记录。
    ///
    /// 控制台「解封」用这个而不是 [`delete_ban`](Self::delete_ban)：
    /// 一删了之会让封禁历史凭空消失，看不出「这个 IP 被处理过几次」。
    /// `until` 保持不动，历史里还能看到「本来要封到几点」。
    pub fn revoke_ban(&self, ip: &str, now: i64) -> Result<bool, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::Poisoned)?;
        let n = conn.execute(
            "UPDATE bans SET revoked = 1 WHERE ip = ?1 AND revoked = 0 AND until > ?2",
            params![ip, now],
        )?;
        Ok(n > 0)
    }

    /// 加载保留期内的封禁记录（含已过期但未超保留期的）。
    ///
    /// 启动恢复必须用这个而不是 [`load_active_bans`](Self::load_active_bans)：
    /// 过期记录的 `offenses` 是下次封多久的唯一依据，只恢复未过期的会让
    /// 重启变成洗白手段。
    pub fn load_bans_history(&self, now: i64) -> Result<Vec<BanRecord>, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::Poisoned)?;
        let mut stmt = conn.prepare(
            "SELECT ip, until, offenses, score, reason, manual, created_at
             FROM bans WHERE until > ?1 AND revoked = 0 ORDER BY until DESC",
        )?;
        let rows = stmt.query_map(params![now - BAN_RETENTION_SECS], |row| {
            Ok(BanRecord {
                ip: row.get(0)?,
                until: row.get(1)?,
                offenses: row.get(2)?,
                score: row.get(3)?,
                reason: row.get(4)?,
                manual: row.get::<_, i64>(5)? != 0,
                created_at: row.get(6)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// 清理超出保留期的封禁记录，返回删除条数。
    ///
    /// 注意不是「一过期就删」：`offenses` 要留着给重犯加重用，
    /// 只清掉过期超过 `BAN_RETENTION_SECS` 的老账。
    pub fn cleanup_bans(&self, now: i64) -> Result<usize, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::Poisoned)?;
        let n = conn.execute(
            "DELETE FROM bans WHERE until <= ?1",
            params![now - BAN_RETENTION_SECS],
        )?;
        Ok(n)
    }

    /// 列出保留期内的全部封禁记录，生效中的排在前面。
    ///
    /// 与 [`load_active_bans`](Self::load_active_bans) 的区别是**不过滤过期**：
    /// 控制台要看到历史，否则一个 IP 被反复封禁也看不出规律。
    pub fn list_ban_history(
        &self,
        now: i64,
        limit: usize,
    ) -> Result<Vec<BanHistoryRow>, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::Poisoned)?;
        let mut stmt = conn.prepare(
            "SELECT ip, until, offenses, score, reason, manual, revoked, created_at, updated_at
             FROM bans
             WHERE until > ?1
             ORDER BY (revoked = 0 AND until > ?2) DESC, updated_at DESC
             LIMIT ?3",
        )?;
        let rows = stmt.query_map(
            params![now - BAN_RETENTION_SECS, now, limit as i64],
            |row| {
                Ok(BanHistoryRow {
                    ip: row.get(0)?,
                    until: row.get(1)?,
                    offenses: row.get(2)?,
                    score: row.get(3)?,
                    reason: row.get(4)?,
                    manual: row.get::<_, i64>(5)? != 0,
                    revoked: row.get::<_, i64>(6)? != 0,
                    created_at: row.get(7)?,
                    updated_at: row.get(8)?,
                })
            },
        )?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// 封禁总数（含已过期）。
    pub fn ban_count(&self) -> Result<usize, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::Poisoned)?;
        let n: i64 = conn.query_row("SELECT COUNT(*) FROM bans", [], |r| r.get(0))?;
        Ok(n as usize)
    }

    // ============================================================
    // 事件
    // ============================================================

    /// 写入一条事件。
    ///
    /// 后台写盘启用时只入队，最多延迟 WRITE_FLUSH_INTERVAL 对查询可见；
    /// 此时返回的 id 是占位值 0（真实 id 由后台生成），调用方不要依赖它。
    pub fn insert_event(&self, event: &Event) -> Result<i64, StoreError> {
        if let Some(tx) = self.writer.lock().map_err(|_| StoreError::Poisoned)?.as_ref() {
            self.enqueue(tx, WriteOp::Event(Box::new(event.clone())));
            return Ok(0);
        }
        let conn = self.conn.lock().map_err(|_| StoreError::Poisoned)?;
        insert_event_conn(&conn, event)
    }

    /// 最近的若干条事件（按时间倒序）。
    pub fn recent_events(&self, limit: usize) -> Result<Vec<Event>, StoreError> {
        let (events, _) = self.query_events(&EventFilter {
            limit,
            ..Default::default()
        })?;
        Ok(events)
    }

    /// 按条件查询事件，返回 (当前页, 总数)。
    ///
    /// 用 `(?1 IS NULL OR col = ?1)` 的模式做可选条件：参数个数固定，
    /// 不需要动态拼 SQL，也就不会有拼接注入的风险。
    pub fn query_events(&self, f: &EventFilter) -> Result<(Vec<Event>, usize), StoreError> {
        self.with_conn(|conn| {
            let total: i64 = conn.query_row(
                r#"
                SELECT COUNT(*) FROM events
                WHERE (?1 IS NULL OR kind = ?1)
                  AND (?2 IS NULL OR client_ip = ?2)
                  AND (?3 IS NULL OR action = ?3)
                  AND (?4 IS NULL OR ts >= ?4)
                  AND (?5 IS NULL OR app = ?5)
                  AND (?6 IS NULL OR ts <= ?6)
                  AND (?7 IS NULL OR path LIKE '%' || ?7 || '%')
                  AND (?8 IS NULL OR path LIKE '%' || ?8 || '%'
                       OR host LIKE '%' || ?8 || '%'
                       OR rules LIKE '%' || ?8 || '%'
                       OR rule_names LIKE '%' || ?8 || '%'
                       OR ua LIKE '%' || ?8 || '%'
                       OR request_id LIKE '%' || ?8 || '%'
                       OR client_ip LIKE '%' || ?8 || '%')
                "#,
                params![
                    f.kind.as_deref(),
                    f.ip.as_deref(),
                    f.action.as_deref(),
                    f.since,
                    f.app.as_deref(),
                    f.until,
                    f.path.as_deref(),
                    f.q.as_deref(),
                ],
                |r| r.get(0),
            )?;

            let mut stmt = conn.prepare(
                r#"
                SELECT id, ts, kind, client_ip, app, host, path, rules, score, action,
                       request_id, method, query, ua, rule_names, risk_tags, headers
                FROM events
                WHERE (?1 IS NULL OR kind = ?1)
                  AND (?2 IS NULL OR client_ip = ?2)
                  AND (?3 IS NULL OR action = ?3)
                  AND (?4 IS NULL OR ts >= ?4)
                  AND (?5 IS NULL OR app = ?5)
                  AND (?6 IS NULL OR ts <= ?6)
                  AND (?7 IS NULL OR path LIKE '%' || ?7 || '%')
                  AND (?8 IS NULL OR path LIKE '%' || ?8 || '%'
                       OR host LIKE '%' || ?8 || '%'
                       OR rules LIKE '%' || ?8 || '%'
                       OR rule_names LIKE '%' || ?8 || '%'
                       OR ua LIKE '%' || ?8 || '%'
                       OR request_id LIKE '%' || ?8 || '%'
                       OR client_ip LIKE '%' || ?8 || '%')
                ORDER BY ts DESC, id DESC
                LIMIT ?9 OFFSET ?10
                "#,
            )?;
            let rows = stmt.query_map(
                params![
                    f.kind.as_deref(),
                    f.ip.as_deref(),
                    f.action.as_deref(),
                    f.since,
                    f.app.as_deref(),
                    f.until,
                    f.path.as_deref(),
                    f.q.as_deref(),
                    f.limit as i64,
                    f.offset as i64
                ],
                |row| {
                    Ok(Event {
                        id: row.get(0)?,
                        ts: row.get(1)?,
                        kind: EventKind::parse_kind(&row.get::<_, String>(2)?),
                        client_ip: row.get(3)?,
                        app: row.get(4)?,
                        host: row.get(5)?,
                        path: row.get(6)?,
                        rules: row.get(7)?,
                        score: row.get(8)?,
                        action: row.get(9)?,
                        request_id: row.get(10)?,
                        method: row.get(11)?,
                        query: row.get(12)?,
                        user_agent: row.get(13)?,
                        rule_names: row.get(14)?,
                        risk_tags: row.get(15)?,
                        headers: row.get(16)?,
                    })
                },
            )?;

            let mut out = Vec::new();
            for r in rows {
                out.push(r?);
            }
            Ok((out, total as usize))
        })
    }

    /// 按 id 取单条完整事件（含 headers 快照）。事件详情按需加载时用——
    /// 列表查询不返回 headers，只有点进详情才拉这一条，避免列表传输被大字段拖垮。
    pub fn get_event_by_id(&self, id: i64) -> Result<Option<Event>, StoreError> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                r#"
                SELECT id, ts, kind, client_ip, app, host, path, rules, score, action,
                       request_id, method, query, ua, rule_names, risk_tags, headers
                FROM events
                WHERE id = ?1
                "#,
            )?;
            let mut rows = stmt.query(params![id])?;
            match rows.next()? {
                Some(row) => Ok(Some(Event {
                    id: row.get(0)?,
                    ts: row.get(1)?,
                    kind: EventKind::parse_kind(&row.get::<_, String>(2)?),
                    client_ip: row.get(3)?,
                    app: row.get(4)?,
                    host: row.get(5)?,
                    path: row.get(6)?,
                    rules: row.get(7)?,
                    score: row.get(8)?,
                    action: row.get(9)?,
                    request_id: row.get(10)?,
                    method: row.get(11)?,
                    query: row.get(12)?,
                    user_agent: row.get(13)?,
                    rule_names: row.get(14)?,
                    risk_tags: row.get(15)?,
                    headers: row.get(16)?,
                })),
                None => Ok(None),
            }
        })
    }

    /// 按小时聚合事件量，返回 `(小时起点, 总数, 拦截数)`，只含 `since` 之后。
    pub fn hourly_event_counts(&self, since: i64) -> Result<Vec<(i64, usize, usize)>, StoreError> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                r#"
                SELECT (ts / 3600) * 3600 AS bucket,
                       COUNT(*),
                       SUM(CASE WHEN action = 'block' THEN 1 ELSE 0 END)
                FROM events
                WHERE ts >= ?1
                GROUP BY bucket
                ORDER BY bucket
                "#,
            )?;
            let rows = stmt.query_map(params![since], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)? as usize,
                    r.get::<_, i64>(2)? as usize,
                ))
            })?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r?);
            }
            Ok(out)
        })
    }

    /// 取一段时间内（检测 + 限流）事件命中的规则串，用于分类统计。
    pub fn event_rule_strings(&self, since: i64, limit: usize) -> Result<Vec<String>, StoreError> {
        self.event_rule_strings_between(since, i64::MAX, limit)
    }

    /// 同上，但带右边界，供按天生成的报告使用。
    pub fn event_rule_strings_between(
        &self,
        since: i64,
        until: i64,
        limit: usize,
    ) -> Result<Vec<String>, StoreError> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                r#"
                SELECT rules FROM events
                WHERE ts >= ?1 AND ts < ?2 AND kind IN ('detect', 'ratelimit') AND rules <> ''
                ORDER BY ts DESC
                LIMIT ?3
                "#,
            )?;
            let rows = stmt.query_map(params![since, until, limit as i64], |r| r.get(0))?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r?);
            }
            Ok(out)
        })
    }

    /// 按事件类型统计，返回 `(类型, 条数)`，按条数倒序。
    ///
    /// `action` 传 `Some("block")` 时只统计被拦截的事件。
    pub fn event_kind_counts(
        &self,
        since: i64,
        until: i64,
        action: Option<&str>,
    ) -> Result<Vec<(String, usize)>, StoreError> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                r#"
                SELECT kind, COUNT(*) FROM events
                WHERE ts >= ?1 AND ts < ?2 AND (?3 IS NULL OR action = ?3)
                GROUP BY kind ORDER BY COUNT(*) DESC
                "#,
            )?;
            let rows = stmt.query_map(params![since, until, action], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as usize))
            })?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r?);
            }
            Ok(out)
        })
    }

    /// 事件趋势：按固定宽度与类型聚合，返回 `(桶起点, 类型, 条数)`。
    pub fn event_series_by_kind(
        &self,
        since: i64,
        until: i64,
        group_secs: i64,
    ) -> Result<Vec<(i64, String, usize)>, StoreError> {
        let group = group_secs.max(60);
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                r#"
                SELECT (ts / ?3) * ?3 AS bucket, kind, COUNT(*) FROM events
                WHERE ts >= ?1 AND ts < ?2
                GROUP BY bucket, kind ORDER BY bucket
                "#,
            )?;
            let rows = stmt.query_map(params![since, until, group], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)? as usize,
                ))
            })?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r?);
            }
            Ok(out)
        })
    }

    /// 事件趋势总量：按固定宽度聚合为 `(桶起点, 总数, 拦截数)`。
    pub fn event_series_counts(
        &self,
        since: i64,
        until: i64,
        group_secs: i64,
    ) -> Result<Vec<(i64, usize, usize)>, StoreError> {
        let group = group_secs.max(60);
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                r#"
                SELECT (ts / ?3) * ?3 AS bucket, COUNT(*),
                       SUM(CASE WHEN action = 'block' THEN 1 ELSE 0 END)
                FROM events
                WHERE ts >= ?1 AND ts < ?2
                GROUP BY bucket ORDER BY bucket
                "#,
            )?;
            let rows = stmt.query_map(params![since, until, group], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)? as usize,
                    r.get::<_, i64>(2)? as usize,
                ))
            })?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r?);
            }
            Ok(out)
        })
    }

    /// 时间范围内去重来源 IP 数。
    pub fn event_ip_count(
        &self,
        since: i64,
        until: i64,
        action: Option<&str>,
    ) -> Result<usize, StoreError> {
        self.with_conn(|conn| {
            let n: i64 = conn.query_row(
                r#"
                SELECT COUNT(DISTINCT client_ip) FROM events
                WHERE ts >= ?1 AND ts < ?2 AND (?3 IS NULL OR action = ?3)
                  AND client_ip <> ''
                "#,
                params![since, until, action],
                |r| r.get(0),
            )?;
            Ok(n as usize)
        })
    }

    /// 来源 IP 排行，`(ip, 事件数)`，按事件数倒序。
    pub fn top_event_ips(
        &self,
        since: i64,
        until: i64,
        action: Option<&str>,
        limit: usize,
    ) -> Result<Vec<(String, usize)>, StoreError> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                r#"
                SELECT client_ip, COUNT(*) FROM events
                WHERE ts >= ?1 AND ts < ?2 AND (?3 IS NULL OR action = ?3)
                  AND client_ip <> ''
                GROUP BY client_ip ORDER BY COUNT(*) DESC, client_ip
                LIMIT ?4
                "#,
            )?;
            let rows = stmt.query_map(params![since, until, action, limit as i64], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as usize))
            })?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r?);
            }
            Ok(out)
        })
    }

    /// 每个 IP 最近一条带上游归属地头（`ali-ip-`）的事件 headers 快照。
    ///
    /// 控制台用它把 CDN 边缘注入的国家 / 城市覆盖到归属地展示上。一个 IP
    /// 可能同时有经 CDN（带头）与直连（不带头）的事件，只取最近一条带头的。
    pub fn latest_geo_headers(
        &self,
        ips: &[String],
        since: i64,
        until: i64,
    ) -> Result<std::collections::HashMap<String, String>, StoreError> {
        let mut out = std::collections::HashMap::new();
        if ips.is_empty() {
            return Ok(out);
        }
        self.with_conn(|conn| {
            // IN 列表受 SQLite 变量数限制，分块查；窗口函数保证每 IP 只回一行
            for chunk in ips.chunks(80) {
                let placeholders = vec!["?"; chunk.len()].join(",");
                let sql = format!(
                    r#"
                    SELECT client_ip, headers FROM (
                        SELECT client_ip, headers,
                               ROW_NUMBER() OVER (
                                   PARTITION BY client_ip ORDER BY ts DESC, id DESC
                               ) AS rn
                        FROM events
                        WHERE ts >= ? AND ts < ?
                          AND headers LIKE '%ali-ip-%'
                          AND client_ip IN ({placeholders})
                    ) WHERE rn = 1
                    "#
                );
                let mut stmt = conn.prepare(&sql)?;
                let mut args: Vec<&dyn rusqlite::types::ToSql> = vec![&since, &until];
                for ip in chunk {
                    args.push(ip);
                }
                let rows = stmt.query_map(args.as_slice(), |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
                })?;
                for row in rows {
                    let (ip, headers) = row?;
                    out.entry(ip).or_insert(headers);
                }
            }
            Ok(())
        })?;
        Ok(out)
    }

    /// 应用维度的事件排行，`(应用, 事件数)`，按事件数倒序。
    pub fn event_app_counts(
        &self,
        since: i64,
        until: i64,
        action: Option<&str>,
        limit: usize,
    ) -> Result<Vec<(String, usize)>, StoreError> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                r#"
                SELECT app, COUNT(*) FROM events
                WHERE ts >= ?1 AND ts < ?2 AND (?3 IS NULL OR action = ?3)
                  AND app <> ''
                GROUP BY app ORDER BY COUNT(*) DESC, app
                LIMIT ?4
                "#,
            )?;
            let rows = stmt.query_map(params![since, until, action, limit as i64], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as usize))
            })?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r?);
            }
            Ok(out)
        })
    }

    /// 处置动作分布，`(动作, 条数)`。
    pub fn event_action_counts(
        &self,
        since: i64,
        until: i64,
    ) -> Result<Vec<(String, usize)>, StoreError> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                r#"
                SELECT action, COUNT(*) FROM events
                WHERE ts >= ?1 AND ts < ?2
                GROUP BY action ORDER BY COUNT(*) DESC
                "#,
            )?;
            let rows = stmt.query_map(params![since, until], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as usize))
            })?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r?);
            }
            Ok(out)
        })
    }

    /// ACL 命中原因分布（黑名单、CIDR、方法限制等），返回 `(原因, 条数)`。
    pub fn acl_reason_counts(
        &self,
        since: i64,
        until: i64,
        limit: usize,
    ) -> Result<Vec<(String, usize)>, StoreError> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                r#"
                SELECT rules, COUNT(*) FROM events
                WHERE ts >= ?1 AND ts < ?2 AND kind = 'acl' AND rules <> ''
                GROUP BY rules ORDER BY COUNT(*) DESC, rules
                LIMIT ?3
                "#,
            )?;
            let rows = stmt.query_map(params![since, until, limit as i64], |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? as usize))
            })?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r?);
            }
            Ok(out)
        })
    }

    /// 事件总数。
    pub fn event_count(&self) -> Result<usize, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::Poisoned)?;
        let n: i64 = conn.query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))?;
        Ok(n as usize)
    }

    /// 删除早于 `before` 的事件，返回删除条数。用于控制库体积。
    pub fn prune_events(&self, before: i64) -> Result<usize, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::Poisoned)?;
        let n = conn.execute("DELETE FROM events WHERE ts < ?1", params![before])?;
        Ok(n)
    }

    // ============================================================
    // 流量统计
    // ============================================================

    /// 写入一批分钟聚合。重复写入同一分钟会覆盖计数与哈希集合——
    /// 代理侧重启时会先种子合并再累加，同一分钟的计数只增不减，覆盖写安全。
    ///
    /// IP / 访客哈希集合随行落库（`ip_hashes`/`visitor_hashes` BLOB），
    /// 短窗口去重时逐行取并集，不再走按天去重的 `traffic_unique`（该表只删不写）。
    pub fn save_traffic(&self, rows: &[TrafficBucketRow]) -> Result<(), StoreError> {
        if rows.is_empty() {
            return Ok(());
        }
        let mut conn = self.conn.lock().map_err(|_| StoreError::Poisoned)?;
        let tx = conn.transaction()?;
        for row in rows {
            tx.execute(
                r#"
                INSERT INTO traffic_minutes
                    (minute, app, requests, pv, blocked, status_4xx, status_5xx,
                     unique_ips, unique_visitors, detail, ip_hashes, visitor_hashes)
                VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
                ON CONFLICT(minute, app) DO UPDATE SET
                    requests        = excluded.requests,
                    pv              = excluded.pv,
                    blocked         = excluded.blocked,
                    status_4xx      = excluded.status_4xx,
                    status_5xx      = excluded.status_5xx,
                    unique_ips      = excluded.unique_ips,
                    unique_visitors = excluded.unique_visitors,
                    detail          = excluded.detail,
                    ip_hashes       = excluded.ip_hashes,
                    visitor_hashes  = excluded.visitor_hashes
                "#,
                params![
                    row.minute,
                    row.app,
                    row.requests as i64,
                    row.pv as i64,
                    row.blocked as i64,
                    row.status_4xx as i64,
                    row.status_5xx as i64,
                    row.unique_ips as i64,
                    row.unique_visitors as i64,
                    row.detail,
                    pack_hashes128(&row.ips),
                    pack_hashes64(&row.visitors),
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// 汇总一段时间。独立 IP / 访客按窗口内逐分钟哈希集合并集去重，
    /// 1 小时窗口不会把当天的独立 IP 全算进来（旧的按天去重口径在短窗口下
    /// 虚高 7~14 倍）。老库行没有哈希列时降级用明细 JSON，截断差额只能近似补回。
    pub fn traffic_totals(
        &self,
        since: i64,
        until: i64,
        app: Option<&str>,
    ) -> Result<TrafficTotals, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::Poisoned)?;
        let (requests, pv, blocked, status_4xx, status_5xx): (i64, i64, i64, i64, i64) = conn
            .query_row(
                r#"
                SELECT COALESCE(SUM(requests), 0), COALESCE(SUM(pv), 0),
                       COALESCE(SUM(blocked), 0), COALESCE(SUM(status_4xx), 0),
                       COALESCE(SUM(status_5xx), 0)
                FROM traffic_minutes
                WHERE minute >= ?1 AND minute < ?2 AND (?3 IS NULL OR app = ?3)
                "#,
                params![since, until, app],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )?;

        let mut stmt = conn.prepare(
            r#"
            SELECT ip_hashes, visitor_hashes, unique_ips, unique_visitors, detail
            FROM traffic_minutes
            WHERE minute >= ?1 AND minute < ?2 AND (?3 IS NULL OR app = ?3)
            "#,
        )?;
        let rows = stmt.query_map(params![since, until, app], |r| {
            Ok((
                r.get::<_, Option<Vec<u8>>>(0)?,
                r.get::<_, Option<Vec<u8>>>(1)?,
                r.get::<_, i64>(2)? as u64,
                r.get::<_, i64>(3)? as u64,
                r.get::<_, String>(4)?,
            ))
        })?;
        let mut ip_set: std::collections::HashSet<u128> = std::collections::HashSet::new();
        let mut vis_set: std::collections::HashSet<u64> = std::collections::HashSet::new();
        // 明细截断导致无法枚举的差额，按行记名额（跨行可能重叠，最多略偏高）
        let mut ip_gap = 0u64;
        let mut vis_gap = 0u64;
        for row in rows {
            let (ip_blob, vis_blob, unique_ips, unique_visitors, detail) = row?;
            let (ips, visitors) = match (ip_blob, vis_blob) {
                (Some(ib), Some(vb)) => (unpack_hashes128(&ib), unpack_hashes64(&vb)),
                _ => {
                    let d: DetailUniques = serde_json::from_str(&detail).unwrap_or_default();
                    (
                        d.ips.iter().filter_map(|(s, _)| hash_of_ip(s)).collect(),
                        d.visitors,
                    )
                }
            };
            ip_gap += unique_ips.saturating_sub(ips.len() as u64);
            vis_gap += unique_visitors.saturating_sub(visitors.len() as u64);
            ip_set.extend(ips);
            vis_set.extend(visitors);
        }

        Ok(TrafficTotals {
            requests: requests as u64,
            pv: pv as u64,
            blocked: blocked as u64,
            status_4xx: status_4xx as u64,
            status_5xx: status_5xx as u64,
            unique_ips: ip_set.len() as u64 + ip_gap,
            unique_visitors: vis_set.len() as u64 + vis_gap,
        })
    }

    /// 读取分钟明细，用于控制台把「重启前已落库的分钟」与「当前进程内存」合并。
    ///
    /// 只返回聚合与明细 JSON，不返回 `traffic_unique` 的哈希集合——合并时
    /// 明细里已经带了来源 IP 与访客哈希。
    pub fn traffic_details(
        &self,
        since: i64,
        until: i64,
        app: Option<&str>,
    ) -> Result<Vec<TrafficDetailRow>, StoreError> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                r#"
                SELECT minute, app, requests, pv, blocked,
                       status_4xx, status_5xx, unique_ips, unique_visitors, detail
                FROM traffic_minutes
                WHERE minute >= ?1 AND minute < ?2 AND (?3 IS NULL OR app = ?3)
                ORDER BY minute
                "#,
            )?;
            let rows = stmt.query_map(params![since, until, app], |r| {
                Ok(TrafficDetailRow {
                    minute: r.get(0)?,
                    app: r.get(1)?,
                    requests: r.get::<_, i64>(2)? as u64,
                    pv: r.get::<_, i64>(3)? as u64,
                    blocked: r.get::<_, i64>(4)? as u64,
                    status_4xx: r.get::<_, i64>(5)? as u64,
                    status_5xx: r.get::<_, i64>(6)? as u64,
                    unique_ips: r.get::<_, i64>(7)? as u64,
                    unique_visitors: r.get::<_, i64>(8)? as u64,
                    detail: r.get(9)?,
                })
            })?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r?);
            }
            Ok(out)
        })
    }

    /// 按固定宽度聚合趋势，供日报/大屏历史曲线使用。
    /// 分组边界按本地时区（UTC+8）对齐，日粒度的点才是真正的本地自然日。
    pub fn traffic_series(
        &self,
        since: i64,
        until: i64,
        app: Option<&str>,
        group_secs: i64,
    ) -> Result<Vec<TrafficPoint>, StoreError> {
        let group = group_secs.max(60);
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                r#"
                SELECT ((minute + ?5) / ?4) * ?4 - ?5 AS bucket,
                       COALESCE(SUM(requests), 0),
                       COALESCE(SUM(blocked), 0)
                FROM traffic_minutes
                WHERE minute >= ?1 AND minute < ?2 AND (?3 IS NULL OR app = ?3)
                GROUP BY bucket ORDER BY bucket
                "#,
            )?;
            let rows = stmt.query_map(params![since, until, app, group, TZ_OFFSET_SECS], |r| {
                Ok(TrafficPoint {
                    ts: r.get(0)?,
                    requests: r.get::<_, i64>(1)? as u64,
                    blocked: r.get::<_, i64>(2)? as u64,
                })
            })?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r?);
            }
            Ok(out)
        })
    }

    /// 有流量数据的日期列表（按本地自然日聚合，倒序）。
    pub fn traffic_days(&self, since: i64, limit: usize) -> Result<Vec<TrafficDay>, StoreError> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                r#"
                SELECT ((minute + ?3) / 86400) * 86400 - ?3 AS day,
                       COALESCE(SUM(requests), 0),
                       COALESCE(SUM(blocked), 0)
                FROM traffic_minutes
                WHERE minute >= ?1
                GROUP BY day ORDER BY day DESC LIMIT ?2
                "#,
            )?;
            let rows = stmt.query_map(params![since, limit as i64, TZ_OFFSET_SECS], |r| {
                Ok(TrafficDay {
                    day: r.get(0)?,
                    requests: r.get::<_, i64>(1)? as u64,
                    blocked: r.get::<_, i64>(2)? as u64,
                })
            })?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r?);
            }
            Ok(out)
        })
    }

    /// 每天每类事件数，供报表列表与安全态势历史使用（本地自然日）。
    pub fn daily_event_counts(&self, since: i64) -> Result<Vec<(i64, String, usize)>, StoreError> {
        self.with_conn(|conn| {
            let mut stmt = conn.prepare(
                r#"
                SELECT ((ts + ?2) / 86400) * 86400 - ?2 AS day, kind, COUNT(*)
                FROM events WHERE ts >= ?1
                GROUP BY day, kind ORDER BY day DESC
                "#,
            )?;
            let rows = stmt.query_map(params![since, TZ_OFFSET_SECS], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)? as usize,
                ))
            })?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r?);
            }
            Ok(out)
        })
    }

    /// 删除早于 `before` 的流量聚合与旧口径去重集合。
    pub fn prune_traffic(&self, before: i64) -> Result<usize, StoreError> {
        let day = local_day_start(before);
        let conn = self.conn.lock().map_err(|_| StoreError::Poisoned)?;
        let n = conn.execute(
            "DELETE FROM traffic_minutes WHERE minute < ?1",
            params![before],
        )?;
        conn.execute("DELETE FROM traffic_unique WHERE day < ?1", params![day])?;
        Ok(n)
    }

    // ============================================================
    // 审计日志
    // ============================================================

    /// 写入一条管理面/开放接口操作审计记录。
    #[allow(clippy::too_many_arguments)]
    pub fn insert_audit(&self, entry: &AuditLog) -> Result<i64, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::Poisoned)?;
        conn.execute(
            r#"
            INSERT INTO audit_logs (ts, actor, source_ip, action, target, result, detail)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
            "#,
            params![
                entry.ts,
                entry.actor,
                entry.source_ip,
                entry.action,
                entry.target,
                entry.result,
                entry.detail,
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// 分页查询审计日志，返回 `(记录列表, 总条数)`。
    pub fn query_audit_logs(&self, q: &AuditQuery) -> Result<(Vec<AuditLog>, usize), StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::Poisoned)?;
        let mut conds: Vec<String> = Vec::new();
        let mut args: Vec<rusqlite::types::Value> = Vec::new();

        if let Some(since) = q.since {
            conds.push("ts >= ?".to_string());
            args.push(since.into());
        }
        if let Some(ref action) = q.action {
            if !action.is_empty() {
                conds.push("action = ?".to_string());
                args.push(action.clone().into());
            }
        }
        if let Some(ref result) = q.result {
            if !result.is_empty() {
                conds.push("result = ?".to_string());
                args.push(result.clone().into());
            }
        }
        if let Some(ref kw) = q.keyword {
            let trimmed = kw.trim();
            if !trimmed.is_empty() {
                let pat = format!("%{trimmed}%");
                conds.push("(actor LIKE ? OR source_ip LIKE ? OR action LIKE ? OR target LIKE ? OR detail LIKE ?)".to_string());
                for _ in 0..5 {
                    args.push(pat.clone().into());
                }
            }
        }

        let where_sql = if conds.is_empty() {
            String::new()
        } else {
            format!("WHERE {}", conds.join(" AND "))
        };
        let count_sql = format!("SELECT COUNT(*) FROM audit_logs {where_sql}");
        let total: i64 = conn.query_row(
            &count_sql,
            rusqlite::params_from_iter(args.iter()),
            |r| r.get(0),
        )?;

        let limit = q.limit.clamp(1, 500) as i64;
        let offset = q.offset as i64;
        let list_sql = format!(
            "SELECT id, ts, actor, source_ip, action, target, result, detail \
             FROM audit_logs {where_sql} ORDER BY ts DESC, id DESC LIMIT {limit} OFFSET {offset}"
        );
        let mut stmt = conn.prepare(&list_sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(args.iter()), |r| {
            Ok(AuditLog {
                id: r.get(0)?,
                ts: r.get(1)?,
                actor: r.get(2)?,
                source_ip: r.get(3)?,
                action: r.get(4)?,
                target: r.get(5)?,
                result: r.get(6)?,
                detail: r.get(7)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok((out, total as usize))
    }

    /// 删除早于 `before` 的审计记录。
    pub fn prune_audit_logs(&self, before: i64) -> Result<usize, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::Poisoned)?;
        let n = conn.execute("DELETE FROM audit_logs WHERE ts < ?1", params![before])?;
        Ok(n)
    }

    // ============================================================
    // 订阅状态
    // ============================================================

    /// 保存订阅上次成功导入的条目（用于变更幅度校验）。
    pub fn save_feed_state(&self, name: &str, entries: &str, now: i64) -> Result<(), StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::Poisoned)?;
        conn.execute(
            r#"
            INSERT INTO feed_state (name, entries, updated_at) VALUES (?1, ?2, ?3)
            ON CONFLICT(name) DO UPDATE SET
                entries = excluded.entries,
                updated_at = excluded.updated_at
            "#,
            params![name, entries, now],
        )?;
        Ok(())
    }

    /// 读取订阅上次的条目。
    pub fn load_feed_state(&self, name: &str) -> Result<Option<String>, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::Poisoned)?;
        let mut stmt = conn.prepare("SELECT entries FROM feed_state WHERE name = ?1")?;
        let mut rows = stmt.query(params![name])?;
        match rows.next()? {
            Some(row) => Ok(Some(row.get(0)?)),
            None => Ok(None),
        }
    }

    /// 上次成功导入的时间。用于判断订阅是否到期，避免每次重载都联网拉取。
    pub fn feed_state_updated_at(&self, name: &str) -> Result<Option<i64>, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::Poisoned)?;
        let mut stmt = conn.prepare("SELECT updated_at FROM feed_state WHERE name = ?1")?;
        let mut rows = stmt.query(params![name])?;
        match rows.next()? {
            Some(row) => Ok(Some(row.get(0)?)),
            None => Ok(None),
        }
    }

    // ============================================================
    // 规则包缓存
    // ============================================================

    pub fn save_rule_feed_package(&self, pkg: &RuleFeedPackageRow) -> Result<(), StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::Poisoned)?;
        conn.execute(
            r#"
            INSERT INTO rule_feed_packages
                (feed, payload, version, fetched_at, shadow_until, signature_ok, rule_count)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
            ON CONFLICT(feed) DO UPDATE SET
                payload = excluded.payload,
                version = excluded.version,
                fetched_at = excluded.fetched_at,
                shadow_until = excluded.shadow_until,
                signature_ok = excluded.signature_ok,
                rule_count = excluded.rule_count
            "#,
            params![
                pkg.feed,
                pkg.payload,
                pkg.version,
                pkg.fetched_at,
                pkg.shadow_until,
                pkg.signature_ok as i64,
                pkg.rule_count as i64
            ],
        )?;
        Ok(())
    }

    pub fn load_rule_feed_package(
        &self,
        feed: &str,
    ) -> Result<Option<RuleFeedPackageRow>, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::Poisoned)?;
        let mut stmt = conn.prepare(
            "SELECT feed, payload, version, fetched_at, shadow_until, signature_ok, rule_count \
             FROM rule_feed_packages WHERE feed = ?1",
        )?;
        let mut rows = stmt.query(params![feed])?;
        match rows.next()? {
            Some(row) => Ok(Some(RuleFeedPackageRow {
                feed: row.get(0)?,
                payload: row.get(1)?,
                version: row.get(2)?,
                fetched_at: row.get(3)?,
                shadow_until: row.get(4)?,
                signature_ok: row.get::<_, i64>(5)? != 0,
                rule_count: row.get::<_, i64>(6)? as usize,
            })),
            None => Ok(None),
        }
    }

    pub fn delete_rule_feed_package(&self, feed: &str) -> Result<bool, StoreError> {
        let conn = self.conn.lock().map_err(|_| StoreError::Poisoned)?;
        let n = conn.execute(
            "DELETE FROM rule_feed_packages WHERE feed = ?1",
            params![feed],
        )?;
        Ok(n > 0)
    }
}

/// 缓存的规则包。`payload` 是验签通过的原始规则文档，不含签名头。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleFeedPackageRow {
    pub feed: String,
    pub payload: String,
    pub version: Option<String>,
    pub fetched_at: i64,
    pub shadow_until: i64,
    pub signature_ok: bool,
    pub rule_count: usize,
}

/// 确保表里有某一列；没有就补上。
///
/// 查不到表结构时按「已存在」处理：宁可少补一列，也不要因为 ALTER 报错让启动失败。
fn ensure_column(conn: &Connection, table: &str, column: &str, decl: &str) {
    let sql = format!("PRAGMA table_info({table})");
    let exists = conn
        .prepare(&sql)
        .and_then(|mut stmt| {
            let names = stmt
                .query_map([], |row| row.get::<_, String>(1))?
                .filter_map(Result::ok)
                .collect::<Vec<_>>();
            Ok(names.iter().any(|n| n == column))
        })
        .unwrap_or(true);
    if !exists {
        let _ = conn.execute(
            &format!("ALTER TABLE {table} ADD COLUMN {column} {decl}"),
            [],
        );
    }
}

/// 管理面/开放接口审计日志记录。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AuditLog {
    pub id: i64,
    pub ts: i64,
    pub actor: String,
    pub source_ip: String,
    pub action: String,
    pub target: String,
    /// `ok` / `denied` / `error`
    pub result: String,
    pub detail: String,
}

impl AuditLog {
    pub fn new(
        ts: i64,
        actor: impl Into<String>,
        source_ip: impl Into<String>,
        action: impl Into<String>,
        target: impl Into<String>,
        result: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            id: 0,
            ts,
            actor: actor.into(),
            source_ip: source_ip.into(),
            action: action.into(),
            target: target.into(),
            result: result.into(),
            detail: detail.into(),
        }
    }
}

/// 审计日志查询条件。
#[derive(Debug, Clone, Default)]
pub struct AuditQuery {
    pub since: Option<i64>,
    pub action: Option<String>,
    pub result: Option<String>,
    pub keyword: Option<String>,
    pub limit: usize,
    pub offset: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> Store {
        Store::open_memory().expect("内存库应可用")
    }

    const NOW: i64 = 1_700_000_000;

    fn ban(ip: &str, until: i64) -> BanRecord {
        BanRecord {
            ip: ip.to_string(),
            until,
            offenses: 1,
            score: 50,
            reason: "sqli".to_string(),
            manual: false,
            created_at: NOW,
        }
    }

    #[test]
    fn schema_is_created() {
        let s = store();
        assert_eq!(s.ban_count().unwrap(), 0);
        assert_eq!(s.event_count().unwrap(), 0);
    }

    #[test]
    fn upsert_and_load_ban() {
        let s = store();
        s.upsert_ban(&ban("203.0.113.9", NOW + 300), NOW).unwrap();

        let bans = s.load_active_bans(NOW).unwrap();
        assert_eq!(bans.len(), 1);
        assert_eq!(bans[0].ip, "203.0.113.9");
        assert_eq!(bans[0].until, NOW + 300);
    }

    #[test]
    fn expired_ban_not_loaded() {
        let s = store();
        s.upsert_ban(&ban("203.0.113.9", NOW - 1), NOW).unwrap();
        assert!(s.load_active_bans(NOW).unwrap().is_empty());
        // 但仍存在库里，等待清理
        assert_eq!(s.ban_count().unwrap(), 1);
    }

    #[test]
    fn upsert_updates_existing() {
        let s = store();
        s.upsert_ban(&ban("203.0.113.9", NOW + 300), NOW).unwrap();

        let mut second = ban("203.0.113.9", NOW + 1800);
        second.offenses = 2;
        s.upsert_ban(&second, NOW + 10).unwrap();

        let bans = s.load_active_bans(NOW).unwrap();
        assert_eq!(bans.len(), 1, "同一 IP 不应产生两条记录");
        assert_eq!(bans[0].offenses, 2);
        assert_eq!(bans[0].until, NOW + 1800);
    }

    #[test]
    fn delete_ban_works() {
        let s = store();
        s.upsert_ban(&ban("203.0.113.9", NOW + 300), NOW).unwrap();
        assert!(s.delete_ban("203.0.113.9").unwrap());
        assert!(!s.delete_ban("203.0.113.9").unwrap(), "重复删除返回 false");
        assert_eq!(s.ban_count().unwrap(), 0);
    }

    #[test]
    fn revoke_ban_keeps_history() {
        // 解封不能把记录删掉：控制台要看到「这个 IP 被处理过」
        let s = store();
        s.upsert_ban(&ban("203.0.113.9", NOW + 300), NOW).unwrap();

        assert!(s.revoke_ban("203.0.113.9", NOW + 60).unwrap());
        assert!(s.load_active_bans(NOW + 60).unwrap().is_empty(), "解封后不再拦");

        let history = s.list_ban_history(NOW + 60, 10).unwrap();
        assert_eq!(history.len(), 1, "历史记录仍在");
        assert!(history[0].revoked);
        assert_eq!(history[0].until, NOW + 300, "原始截止时间要保留");
        assert!(!s.revoke_ban("203.0.113.9", NOW + 60).unwrap(), "重复解封 no-op");

        // 解封记录不该被启动恢复成封禁
        assert!(s.load_bans_history(NOW + 60).unwrap().is_empty());

        // 同一个 IP 再被封时，解封标记必须被清掉
        s.upsert_ban(&ban("203.0.113.9", NOW + 600), NOW + 120)
            .unwrap();
        assert!(!s.list_ban_history(NOW + 120, 10).unwrap()[0].revoked);
        assert_eq!(s.load_active_bans(NOW + 120).unwrap().len(), 1);
    }

    #[test]
    fn manual_flag_round_trips() {
        let s = store();
        let mut record = ban("203.0.113.9", NOW + 300);
        record.manual = true;
        record.reason = "攻击控制台".into();
        s.upsert_ban(&record, NOW).unwrap();

        let row = &s.list_ban_history(NOW, 10).unwrap()[0];
        assert!(row.manual, "手动封禁标记要能落库再读回来");
        assert_eq!(row.reason, "攻击控制台");
        assert!(s.load_active_bans(NOW).unwrap()[0].manual);
    }

    #[test]
    fn cleanup_keeps_recently_expired_bans() {
        // 过期不等于可删：offenses 要留着给重犯加重用，
        // 一过期就删等于让「重启/清理」变成洗白手段
        let s = store();
        s.upsert_ban(&ban("203.0.113.1", NOW - 10), NOW).unwrap();
        s.upsert_ban(&ban("203.0.113.2", NOW + 300), NOW).unwrap();

        let removed = s.cleanup_bans(NOW).unwrap();
        assert_eq!(removed, 0, "刚过期的记录应保留");
        assert_eq!(s.ban_count().unwrap(), 2);
    }

    #[test]
    fn cleanup_removes_bans_beyond_retention() {
        let s = store();
        s.upsert_ban(&ban("203.0.113.1", NOW - BAN_RETENTION_SECS - 1), NOW)
            .unwrap();
        s.upsert_ban(&ban("203.0.113.2", NOW + 300), NOW).unwrap();

        let removed = s.cleanup_bans(NOW).unwrap();
        assert_eq!(removed, 1, "只清超出保留期的");
        assert_eq!(s.ban_count().unwrap(), 1);
    }

    #[test]
    fn history_includes_expired_but_not_ancient() {
        let s = store();
        s.upsert_ban(&ban("203.0.113.1", NOW - 10), NOW).unwrap();
        s.upsert_ban(&ban("203.0.113.2", NOW - BAN_RETENTION_SECS - 1), NOW)
            .unwrap();
        s.upsert_ban(&ban("203.0.113.3", NOW + 300), NOW).unwrap();

        let history = s.load_bans_history(NOW).unwrap();
        let ips: Vec<&str> = history.iter().map(|b| b.ip.as_str()).collect();
        assert!(
            ips.contains(&"203.0.113.1"),
            "过期但在保留期内的记录要恢复重犯次数"
        );
        assert!(ips.contains(&"203.0.113.3"));
        assert!(!ips.contains(&"203.0.113.2"), "超保留期的不该恢复");

        // 与 load_active_bans 的区别：后者只给生效中的
        assert_eq!(s.load_active_bans(NOW).unwrap().len(), 1);
    }

    #[test]
    fn list_ban_history_orders_active_first() {
        let s = store();
        // 过期但在保留期内
        s.upsert_ban(&ban("203.0.113.1", NOW - 10), NOW).unwrap();
        // 生效中，且更新得更晚
        s.upsert_ban(&ban("203.0.113.2", NOW + 300), NOW + 100)
            .unwrap();

        let rows = s.list_ban_history(NOW, 10).unwrap();
        assert_eq!(rows.len(), 2, "过期但在保留期内的也要给控制台看");
        assert_eq!(rows[0].ip, "203.0.113.2", "生效中的排前面");
        assert_eq!(rows[1].ip, "203.0.113.1");
        // updated_at 用于算本次封禁时长
        assert_eq!(rows[0].updated_at, NOW + 100);
    }

    #[test]
    fn list_ban_history_respects_limit_and_retention() {
        let s = store();
        for i in 0..5 {
            s.upsert_ban(&ban(&format!("203.0.113.{i}"), NOW + 300), NOW)
                .unwrap();
        }
        // 超保留期的老账不进历史列表
        s.upsert_ban(
            &ban("198.51.100.1", NOW - BAN_RETENTION_SECS - 1),
            NOW,
        )
        .unwrap();

        assert_eq!(s.list_ban_history(NOW, 3).unwrap().len(), 3, "limit 生效");
        let all = s.list_ban_history(NOW, 100).unwrap();
        assert_eq!(all.len(), 5);
        assert!(!all.iter().any(|r| r.ip == "198.51.100.1"));
    }

    #[test]
    fn insert_and_query_events() {
        let s = store();
        let e = Event::new(NOW, EventKind::Detect, "203.0.113.9")
            .with_app("nas")
            .with_host("nas.home.lan")
            .with_path("/api")
            .with_rules("sqli-union-select")
            .with_score(50)
            .with_action("block")
            .with_risk_tags("fingerprint_forged,challenge_failed")
            .with_headers("host: nas.home.lan\ncookie: a=1\n");
        let id = s.insert_event(&e).unwrap();
        assert!(id > 0);

        let events = s.recent_events(10).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].kind, EventKind::Detect);
        assert_eq!(events[0].client_ip, "203.0.113.9");
        assert_eq!(events[0].score, 50);
        assert_eq!(events[0].risk_tags, "fingerprint_forged,challenge_failed");
        assert_eq!(events[0].host, "nas.home.lan");
        assert_eq!(events[0].headers, "host: nas.home.lan\ncookie: a=1\n");
    }

    #[test]
    fn get_event_by_id_returns_full_including_headers() {
        let s = store();
        let id = s
            .insert_event(
                &Event::new(NOW, EventKind::Detect, "203.0.113.9")
                    .with_headers("host: nas.home.lan\ncookie: a=1\n"),
            )
            .unwrap();

        // 详情按需加载：必须拿到含完整 headers 的单条
        let e = s.get_event_by_id(id).unwrap().expect("应按 id 取到");
        assert_eq!(e.id, id);
        assert_eq!(e.headers, "host: nas.home.lan\ncookie: a=1\n");

        // 不存在的 id 返回 None，不是错误
        assert!(s.get_event_by_id(id + 999).unwrap().is_none());
    }

    #[test]
    fn background_writer_flushes_queued_events_and_bans() {
        let s = store();
        s.enable_background_writer().expect("启用后台写盘");
        // 幂等：重复启用不应再起线程
        s.enable_background_writer().expect("重复启用应无害");

        let e = Event::new(NOW, EventKind::Detect, "203.0.113.7")
            .with_path("/api")
            .with_action("block");
        // 入队即返回，id 是占位值
        assert_eq!(s.insert_event(&e).unwrap(), 0);

        let ban = BanRecord {
            ip: "203.0.113.7".into(),
            until: NOW + 600,
            offenses: 1,
            score: 50,
            reason: "auto".into(),
            manual: false,
            created_at: NOW,
        };
        s.upsert_ban(&ban, NOW).unwrap();

        s.flush_writes(Duration::from_secs(3));

        let events = s.recent_events(10).unwrap();
        assert_eq!(events.len(), 1, "事件应已批量落库");
        assert_eq!(events[0].client_ip, "203.0.113.7");
        assert_eq!(s.ban_count().unwrap(), 1, "封禁应已批量落库");
    }

    #[test]
    fn query_events_matches_host_keyword() {
        let s = store();
        s.insert_event(
            &Event::new(NOW, EventKind::Acl, "1.1.1.1")
                .with_host("apiproxy.niao.fun")
                .with_rules("unknown-host")
                .with_action("block"),
        )
        .unwrap();
        s.insert_event(
            &Event::new(NOW + 1, EventKind::Acl, "2.2.2.2")
                .with_host("home.niao.fun")
                .with_rules("unknown-host")
                .with_action("block"),
        )
        .unwrap();

        // 关键字搜域名：能定位到探测的是哪个域名
        let (events, total) = s
            .query_events(&EventFilter {
                q: Some("apiproxy".to_string()),
                limit: 10,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(total, 1);
        assert_eq!(events[0].host, "apiproxy.niao.fun");
    }

    #[test]
    fn events_ordered_newest_first() {
        let s = store();
        for i in 0..3 {
            s.insert_event(&Event::new(NOW + i, EventKind::Detect, "1.2.3.4"))
                .unwrap();
        }
        let events = s.recent_events(10).unwrap();
        assert_eq!(events[0].ts, NOW + 2, "最新事件应排在最前");
    }

    #[test]
    fn recent_events_respects_limit() {
        let s = store();
        for _ in 0..5 {
            s.insert_event(&Event::new(NOW, EventKind::Ban, "1.2.3.4"))
                .unwrap();
        }
        assert_eq!(s.recent_events(2).unwrap().len(), 2);
    }

    #[test]
    fn prune_events_removes_old() {
        let s = store();
        s.insert_event(&Event::new(NOW - 100, EventKind::Detect, "1.1.1.1"))
            .unwrap();
        s.insert_event(&Event::new(NOW, EventKind::Detect, "2.2.2.2"))
            .unwrap();

        let removed = s.prune_events(NOW - 50).unwrap();
        assert_eq!(removed, 1);
        assert_eq!(s.event_count().unwrap(), 1);
    }

    // ============================================================
    // 事件查询
    // ============================================================

    fn seed_events(s: &Store) {
        // 5 条：3 detect（2 block + 1 log）、2 ban
        for (i, (kind, ip, action)) in [
            (EventKind::Detect, "1.1.1.1", "block"),
            (EventKind::Detect, "1.1.1.1", "log"),
            (EventKind::Detect, "2.2.2.2", "block"),
            (EventKind::Ban, "1.1.1.1", "ban"),
            (EventKind::Ban, "3.3.3.3", "ban"),
        ]
        .iter()
        .enumerate()
        {
            s.insert_event(&Event::new(NOW + i as i64, *kind, *ip).with_action(*action))
                .unwrap();
        }
    }

    #[test]
    fn query_events_paginates() {
        let s = store();
        seed_events(&s);

        let (page1, total) = s
            .query_events(&EventFilter {
                limit: 2,
                offset: 0,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(total, 5, "总数应是全部，不是当前页");
        assert_eq!(page1.len(), 2);
        // 最新的在前
        assert!(page1[0].ts > page1[1].ts);

        let (page3, _) = s
            .query_events(&EventFilter {
                limit: 2,
                offset: 4,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(page3.len(), 1, "最后一页只剩 1 条");
    }

    #[test]
    fn query_events_filters_by_kind() {
        let s = store();
        seed_events(&s);

        let (detect, total) = s
            .query_events(&EventFilter {
                limit: 50,
                kind: Some("detect".to_string()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(total, 3);
        assert!(detect.iter().all(|e| e.kind == EventKind::Detect));

        let (bans, total) = s
            .query_events(&EventFilter {
                limit: 50,
                kind: Some("ban".to_string()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(total, 2);
        assert!(bans.iter().all(|e| e.kind == EventKind::Ban));
    }

    #[test]
    fn query_events_filters_by_ip() {
        let s = store();
        seed_events(&s);

        let (events, total) = s
            .query_events(&EventFilter {
                limit: 50,
                ip: Some("1.1.1.1".to_string()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(total, 3);
        assert!(events.iter().all(|e| e.client_ip == "1.1.1.1"));
    }

    #[test]
    fn query_events_filters_by_action() {
        let s = store();
        seed_events(&s);

        let (_, total) = s
            .query_events(&EventFilter {
                limit: 50,
                action: Some("block".to_string()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(total, 2);
    }

    #[test]
    fn query_events_combines_filters() {
        let s = store();
        seed_events(&s);

        let (events, total) = s
            .query_events(&EventFilter {
                limit: 50,
                kind: Some("detect".to_string()),
                ip: Some("1.1.1.1".to_string()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(total, 2, "detect + 1.1.1.1 应命中 2 条");
        assert!(events
            .iter()
            .all(|e| e.kind == EventKind::Detect && e.client_ip == "1.1.1.1"));
    }

    #[test]
    fn query_events_since_filter() {
        let s = store();
        seed_events(&s);

        // 只要 NOW+3 之后的事件
        let (_, total) = s
            .query_events(&EventFilter {
                limit: 50,
                since: Some(NOW + 3),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(total, 2);
    }

    #[test]
    fn query_events_empty_result() {
        let s = store();
        seed_events(&s);

        let (events, total) = s
            .query_events(&EventFilter {
                limit: 50,
                ip: Some("9.9.9.9".to_string()),
                ..Default::default()
            })
            .unwrap();
        assert!(events.is_empty());
        assert_eq!(total, 0);
    }

    #[test]
    fn feed_state_roundtrip() {
        let s = store();
        assert!(s.load_feed_state("chaitin").unwrap().is_none());

        s.save_feed_state("chaitin", "1.2.3.0/24\n4.5.6.0/24", NOW)
            .unwrap();
        let loaded = s.load_feed_state("chaitin").unwrap().unwrap();
        assert!(loaded.contains("1.2.3.0/24"));
    }

    #[test]
    fn feed_state_overwrites() {
        let s = store();
        s.save_feed_state("g", "old", NOW).unwrap();
        s.save_feed_state("g", "new", NOW + 10).unwrap();
        assert_eq!(s.load_feed_state("g").unwrap().unwrap(), "new");
    }

    #[test]
    fn ban_survives_reopen() {
        // 用临时文件验证真正的持久化
        let dir = std::env::temp_dir();
        let path = dir.join(format!("homewaf-store-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);

        {
            let s = Store::open(&path).unwrap();
            s.upsert_ban(&ban("203.0.113.9", NOW + 300), NOW).unwrap();
        }
        {
            let s = Store::open(&path).unwrap();
            let bans = s.load_active_bans(NOW).unwrap();
            assert_eq!(bans.len(), 1, "重开后封禁应还在");
            assert_eq!(bans[0].ip, "203.0.113.9");
        }

        let _ = std::fs::remove_file(&path);
    }

    // ============================================================
    // 配置读写（DB 作为唯一配置源）
    // ============================================================

    #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
    struct DemoApp {
        name: String,
        port: u16,
        tags: Vec<String>,
    }

    fn demo(name: &str, port: u16) -> DemoApp {
        DemoApp {
            name: name.to_string(),
            port,
            tags: vec!["a".into(), "b".into()],
        }
    }

    #[test]
    fn application_roundtrip() {
        let s = store();
        let app = demo("nas", 8080);
        s.upsert_application("nas", "nas.home.lan", true, &app, NOW)
            .unwrap();

        let apps: Vec<DemoApp> = s.list_applications().unwrap();
        assert_eq!(apps.len(), 1);
        assert_eq!(apps[0], app);
        assert_eq!(s.app_count().unwrap(), 1);
    }

    #[test]
    fn application_upsert_updates() {
        let s = store();
        s.upsert_application("nas", "nas.home.lan", true, &demo("v1", 80), NOW)
            .unwrap();
        s.upsert_application("nas", "nas.home.lan", true, &demo("v2", 81), NOW + 10)
            .unwrap();

        let apps: Vec<DemoApp> = s.list_applications().unwrap();
        assert_eq!(apps.len(), 1, "同 id 不应产生两行");
        assert_eq!(apps[0].name, "v2");
    }

    #[test]
    fn certificate_crud_and_default() {
        let s = store();
        let a = s
            .insert_certificate("a", "CERT-A", "KEY-A", "a.test", 0, 100, NOW)
            .unwrap();
        let b = s
            .insert_certificate("b", "CERT-B", "KEY-B", "b.test", 0, 200, NOW)
            .unwrap();
        assert_eq!(s.list_certificates().unwrap().len(), 2);

        assert!(s
            .update_certificate(
                a,
                "a2",
                "CERT-A2",
                "KEY-A2",
                "a.test,www.a.test",
                0,
                300,
                NOW + 1
            )
            .unwrap());
        let got = s.get_certificate(a).unwrap().unwrap();
        assert_eq!(got.name, "a2");
        assert_eq!(got.domains, "a.test,www.a.test");
        assert_eq!(got.not_after, 300);

        assert!(s.set_default_certificate(b).unwrap());
        let certs = s.list_certificates().unwrap();
        assert!(certs.iter().find(|c| c.id == b).unwrap().is_default);
        assert!(!certs.iter().find(|c| c.id == a).unwrap().is_default);

        assert!(s.delete_certificate(b).unwrap());
        assert!(!s.delete_certificate(b).unwrap());
        assert_eq!(s.list_certificates().unwrap().len(), 1);
    }

    #[test]
    fn application_delete() {
        let s = store();
        s.upsert_application("a", "a.home.lan", true, &demo("a", 80), NOW)
            .unwrap();
        assert!(s.delete_application("a").unwrap());
        assert!(!s.delete_application("a").unwrap());
        assert_eq!(s.app_count().unwrap(), 0);
    }

    #[test]
    fn applications_ordered_by_id() {
        let s = store();
        for id in ["c", "a", "b"] {
            s.upsert_application(id, &format!("{id}.lan"), true, &demo(id, 80), NOW)
                .unwrap();
        }
        let ids: Vec<String> = s
            .list_applications::<DemoApp>()
            .unwrap()
            .into_iter()
            .map(|a| a.name)
            .collect();
        assert_eq!(ids, vec!["a", "b", "c"], "顺序应稳定");
    }

    #[test]
    fn settings_roundtrip() {
        let s = store();
        assert!(s.get_setting::<DemoApp>("protection").unwrap().is_none());

        s.set_setting("protection", &demo("p", 1), NOW).unwrap();
        let got: DemoApp = s.get_setting("protection").unwrap().unwrap();
        assert_eq!(got, demo("p", 1));
        assert_eq!(s.list_setting_keys().unwrap(), vec!["protection"]);
    }

    #[test]
    fn settings_overwrite() {
        let s = store();
        s.set_setting("k", &demo("v1", 1), NOW).unwrap();
        s.set_setting("k", &demo("v2", 2), NOW + 5).unwrap();
        let got: DemoApp = s.get_setting("k").unwrap().unwrap();
        assert_eq!(got.name, "v2");
    }

    #[test]
    fn acl_rule_roundtrip() {
        let s = store();
        let rule = AclRuleRow {
            id: "block-x".to_string(),
            cidr: "203.0.113.0/24".to_string(),
            action: "deny".to_string(),
            scope: Some("nas".to_string()),
            expires_at: Some(NOW + 3600),
            note: Some("测试".to_string()),
        };
        s.upsert_acl_rule(&rule, NOW).unwrap();

        let rules = s.list_acl_rules().unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0], rule);
        assert_eq!(s.acl_rule_count().unwrap(), 1);
    }

    #[test]
    fn acl_rule_delete() {
        let s = store();
        let rule = AclRuleRow {
            id: "r".to_string(),
            cidr: "1.2.3.4/32".to_string(),
            action: "deny".to_string(),
            scope: None,
            expires_at: None,
            note: None,
        };
        s.upsert_acl_rule(&rule, NOW).unwrap();
        assert!(s.delete_acl_rule("r").unwrap());
        assert_eq!(s.acl_rule_count().unwrap(), 0);
    }

    #[test]
    fn ip_group_roundtrip() {
        let s = store();
        s.upsert_ip_group("chaitin", true, &demo("g", 1), NOW)
            .unwrap();

        let groups = s.list_ip_groups().unwrap();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].name, "chaitin");
        assert!(groups[0].enabled);
        let body: DemoApp = serde_json::from_str(&groups[0].body).unwrap();
        assert_eq!(body.name, "g");
    }

    #[test]
    fn corrupted_json_returns_decode_error() {
        let s = store();
        // 直接塞坏数据
        s.with_conn(|conn| {
            conn.execute(
                "INSERT INTO applications (id, primary_domain, enabled, body, created_at, updated_at)
                 VALUES ('x', 'x.lan', 1, 'not-json', 0, 0)",
                [],
            )?;
            Ok(())
        })
        .unwrap();

        let result = s.list_applications::<DemoApp>();
        assert!(result.is_err(), "损坏数据应报错而不是 panic");
    }

    #[test]
    fn hourly_counts_group_by_bucket() {
        let s = store();
        let hour = 3_600;
        for (ts, action) in [(NOW, "block"), (NOW + 10, "log"), (NOW + hour, "block")] {
            s.insert_event(&Event::new(ts, EventKind::Detect, "1.1.1.1").with_action(action))
                .unwrap();
        }

        let buckets = s.hourly_event_counts(NOW).unwrap();
        assert_eq!(buckets.len(), 2);
        assert_eq!(buckets[0].1, 2);
        assert_eq!(buckets[0].2, 1);
        assert_eq!(buckets[1].1, 1);
        assert_eq!(buckets[1].2, 1);
    }

    #[test]
    fn rule_strings_include_detect_and_ratelimit_only() {
        let s = store();
        s.insert_event(&Event::new(NOW, EventKind::Detect, "1.1.1.1").with_rules("xss-script-tag"))
            .unwrap();
        s.insert_event(&Event::new(NOW + 1, EventKind::RateLimit, "1.1.1.1").with_rules("cc-ip"))
            .unwrap();
        s.insert_event(&Event::new(NOW + 2, EventKind::Acl, "1.1.1.1").with_rules("deny"))
            .unwrap();

        let rules = s.event_rule_strings(NOW, 100).unwrap();
        assert_eq!(rules.len(), 2);
        assert!(rules.iter().any(|r| r == "xss-script-tag"));
        assert!(rules.iter().any(|r| r == "cc-ip"));
    }

    #[test]
    fn security_aggregates_by_kind_and_ip() {
        let s = store();
        s.insert_event(&Event::new(NOW, EventKind::Detect, "1.1.1.1").with_action("block"))
            .unwrap();
        s.insert_event(&Event::new(NOW + 1, EventKind::Detect, "1.1.1.1").with_action("log"))
            .unwrap();
        s.insert_event(&Event::new(NOW + 2, EventKind::Challenge, "2.2.2.2").with_action("block"))
            .unwrap();
        s.insert_event(
            &Event::new(NOW + 3, EventKind::Acl, "2.2.2.2").with_rules("黑名单规则 ban-1"),
        )
        .unwrap();

        let kinds = s.event_kind_counts(NOW, NOW + 10, None).unwrap();
        assert_eq!(kinds.iter().find(|(k, _)| k == "detect").unwrap().1, 2);

        let blocked = s.event_kind_counts(NOW, NOW + 10, Some("block")).unwrap();
        assert_eq!(blocked.iter().map(|(_, n)| n).sum::<usize>(), 2);

        let ips = s.top_event_ips(NOW, NOW + 10, None, 10).unwrap();
        assert_eq!(ips[0], ("1.1.1.1".to_string(), 2));
        assert_eq!(s.event_ip_count(NOW, NOW + 10, None).unwrap(), 2);
        assert_eq!(s.event_ip_count(NOW, NOW + 10, Some("block")).unwrap(), 2);

        let series = s.event_series_by_kind(NOW, NOW + 10, 60).unwrap();
        assert!(series.iter().any(|(_, kind, _)| kind == "challenge"));

        let acl = s.acl_reason_counts(NOW, NOW + 10, 10).unwrap();
        assert_eq!(acl[0], ("黑名单规则 ban-1".to_string(), 1));

        assert!(s
            .event_rule_strings_between(NOW, NOW + 2, 10)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn latest_geo_headers_takes_newest_per_ip() {
        let s = store();
        // 1.1.1.1：先不带头（直连），后带头（经 CDN）→ 取后者
        s.insert_event(&Event::new(NOW, EventKind::Detect, "1.1.1.1").with_headers("accept: */*"))
            .unwrap();
        s.insert_event(
            &Event::new(NOW + 1, EventKind::Detect, "1.1.1.1")
                .with_headers("cdn-loop: esa;loop=1\nali-ip-country: CN\nali-ip-city: Changsha"),
        )
        .unwrap();
        // 2.2.2.2：只有不带头的事件 → 不应出现
        s.insert_event(&Event::new(NOW + 2, EventKind::Detect, "2.2.2.2"))
            .unwrap();

        let got = s
            .latest_geo_headers(
                &["1.1.1.1".to_string(), "2.2.2.2".to_string()],
                NOW,
                NOW + 10,
            )
            .unwrap();
        assert_eq!(got.len(), 1, "只返回带 ali-ip- 头的 IP");
        assert!(got["1.1.1.1"].contains("ali-ip-city: Changsha"));
        assert!(s.latest_geo_headers(&[], NOW, NOW + 10).unwrap().is_empty());
    }

    #[test]
    fn rule_feed_package_roundtrip() {
        let s = store();
        assert!(s.load_rule_feed_package("official").unwrap().is_none());

        let pkg = RuleFeedPackageRow {
            feed: "official".to_string(),
            payload: r#"{"rules":[]}"#.to_string(),
            version: Some("2026.10.1".to_string()),
            fetched_at: NOW,
            shadow_until: NOW + 3_600,
            signature_ok: true,
            rule_count: 17,
        };
        s.save_rule_feed_package(&pkg).unwrap();

        let loaded = s.load_rule_feed_package("official").unwrap().unwrap();
        assert_eq!(loaded, pkg);
    }

    #[test]
    fn rule_feed_package_overwrite_and_delete() {
        let s = store();
        let mut pkg = RuleFeedPackageRow {
            feed: "feed".to_string(),
            payload: "old".to_string(),
            version: Some("1".to_string()),
            fetched_at: NOW,
            shadow_until: 0,
            signature_ok: false,
            rule_count: 1,
        };
        s.save_rule_feed_package(&pkg).unwrap();

        pkg.payload = "new".to_string();
        pkg.signature_ok = true;
        pkg.rule_count = 2;
        s.save_rule_feed_package(&pkg).unwrap();
        let loaded = s.load_rule_feed_package("feed").unwrap().unwrap();
        assert_eq!(loaded.payload, "new");
        assert!(loaded.signature_ok);
        assert_eq!(loaded.rule_count, 2);

        assert!(s.delete_rule_feed_package("feed").unwrap());
        assert!(s.load_rule_feed_package("feed").unwrap().is_none());
        assert!(!s.delete_rule_feed_package("feed").unwrap());
    }

    fn traffic_row(minute: i64, app: &str, requests: u64) -> TrafficBucketRow {
        TrafficBucketRow {
            minute,
            app: app.to_string(),
            requests,
            pv: requests.saturating_sub(1),
            blocked: 1,
            status_4xx: 2,
            status_5xx: 0,
            unique_ips: 2,
            unique_visitors: 2,
            ips: vec![1, 2],
            visitors: vec![11, 12],
            detail: String::new(),
        }
    }

    #[test]
    fn traffic_totals_and_filters() {
        let s = store();
        let minute = NOW - NOW.rem_euclid(60);
        s.save_traffic(&[
            traffic_row(minute, "nas", 10),
            traffic_row(minute, "blog", 5),
            traffic_row(minute + 60, "nas", 3),
        ])
        .unwrap();

        let all = s.traffic_totals(minute - 60, minute + 120, None).unwrap();
        assert_eq!(all.requests, 18);
        assert_eq!(all.blocked, 3);
        assert_eq!(all.status_4xx, 6);
        assert_eq!(all.unique_ips, 2, "同一 IP 跨分钟/应用按窗口并集去重");
        assert_eq!(all.unique_visitors, 2);

        let nas = s
            .traffic_totals(minute - 60, minute + 120, Some("nas"))
            .unwrap();
        assert_eq!(nas.requests, 13);
        assert_eq!(nas.unique_ips, 2);
    }

    #[test]
    fn traffic_series_groups_and_days() {
        let s = store();
        let minute = NOW - NOW.rem_euclid(60);
        s.save_traffic(&[
            traffic_row(minute, "nas", 4),
            traffic_row(minute + 60, "nas", 6),
            traffic_row(minute + 120, "blog", 8),
        ])
        .unwrap();

        let points = s.traffic_series(minute, minute + 180, None, 3_600).unwrap();
        assert_eq!(points.len(), 1);
        assert_eq!(points[0].ts, minute - minute.rem_euclid(3_600));
        assert_eq!(points[0].requests, 18);

        let days = s.traffic_days(minute - 86_400, 10).unwrap();
        assert_eq!(days.len(), 1);
        assert_eq!(days[0].requests, 18);
    }

    #[test]
    fn traffic_details_round_trip() {
        let s = store();
        let minute = NOW - NOW.rem_euclid(60);
        let mut row = traffic_row(minute, "nas", 10);
        row.detail = r#"{"statuses":{"200":9,"403":1}}"#.to_string();
        s.save_traffic(&[row]).unwrap();

        let rows = s.traffic_details(minute, minute + 60, Some("nas")).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].requests, 10);
        assert_eq!(rows[0].detail, r#"{"statuses":{"200":9,"403":1}}"#);

        // 重复写入同一分钟会覆盖明细，而不是累加
        let mut again = traffic_row(minute, "nas", 4);
        again.detail = r#"{"statuses":{"200":4}}"#.to_string();
        s.save_traffic(&[again]).unwrap();
        let rows = s.traffic_details(minute, minute + 60, None).unwrap();
        assert_eq!(rows[0].requests, 4);
        assert!(rows[0].detail.contains(r#""200":4"#));
    }

    #[test]
    fn traffic_replay_is_idempotent() {
        let s = store();
        let minute = NOW - NOW.rem_euclid(60);
        let row = traffic_row(minute, "nas", 10);
        s.save_traffic(std::slice::from_ref(&row)).unwrap();
        s.save_traffic(&[row]).unwrap();

        let totals = s.traffic_totals(minute, minute + 60, Some("nas")).unwrap();
        assert_eq!(totals.requests, 10);
        assert_eq!(totals.unique_ips, 2);
    }

    #[test]
    fn prune_traffic_removes_old_rows() {
        let s = store();
        let minute = NOW - NOW.rem_euclid(60);
        s.save_traffic(&[traffic_row(minute, "nas", 2)]).unwrap();
        assert_eq!(s.prune_traffic(minute + 60).unwrap(), 1);
        assert_eq!(
            s.traffic_totals(minute, minute + 60, None)
                .unwrap()
                .requests,
            0
        );
        // 独立 IP 随分钟行一起消失：去重集合不再按天长留，
        // 否则会出现「请求数 0、独立 IP 2」这种对不上的报表
        assert_eq!(
            s.traffic_totals(minute, minute + 60, None)
                .unwrap()
                .unique_ips,
            0
        );
    }

    #[test]
    fn traffic_totals_uniques_are_window_scoped() {
        let s = store();
        let minute = NOW - NOW.rem_euclid(60);
        s.save_traffic(&[traffic_row(minute, "nas", 4)]).unwrap();
        let mut later = traffic_row(minute + 3_600, "nas", 4);
        later.ips = vec![3, 4];
        later.unique_ips = 2;
        later.visitors = vec![33, 44];
        later.unique_visitors = 2;
        s.save_traffic(&[later]).unwrap();

        // 窗口外分钟的 IP 不能算进窗口内（旧的按天去重会虚高）
        let w = s.traffic_totals(minute, minute + 60, None).unwrap();
        assert_eq!(w.unique_ips, 2);
        assert_eq!(w.unique_visitors, 2);

        // 跨小时窗口取并集，重复 IP 只算一次
        let all = s.traffic_totals(minute, minute + 3_660, None).unwrap();
        assert_eq!(all.unique_ips, 4);
        assert_eq!(all.unique_visitors, 4);

        // 同 IP 出现在两分钟，不重复计数
        s.save_traffic(&[traffic_row(minute + 120, "nas", 1)])
            .unwrap();
        let w = s.traffic_totals(minute, minute + 180, None).unwrap();
        assert_eq!(w.unique_ips, 2);
        assert_eq!(w.unique_visitors, 2);
    }

    #[test]
    fn traffic_totals_falls_back_to_detail_for_legacy_rows() {
        let s = store();
        let minute = NOW - NOW.rem_euclid(60);
        let mut row = traffic_row(minute, "nas", 5);
        row.ips = vec![];
        row.visitors = vec![];
        row.unique_ips = 1;
        row.unique_visitors = 1;
        row.detail = r#"{"statuses":{"200":5},"ips":[["8.8.8.8",5]],"visitors":[7]}"#.to_string();
        s.save_traffic(&[row]).unwrap();
        // 模拟老库行：哈希列是 NULL，只有明细 JSON
        {
            let conn = s.conn.lock().unwrap();
            conn.execute(
                "UPDATE traffic_minutes SET ip_hashes = NULL, visitor_hashes = NULL",
                [],
            )
            .unwrap();
        }

        let t = s.traffic_totals(minute, minute + 60, None).unwrap();
        assert_eq!(t.unique_ips, 1, "从明细还原 IP 集合");
        assert_eq!(t.unique_visitors, 1);
    }

    #[test]
    fn audit_logs_insert_query_and_prune() {
        let s = store();
        s.insert_audit(&AuditLog::new(
            NOW - 100,
            "admin",
            "10.0.0.5",
            "login",
            "console",
            "ok",
            "登录成功",
        ))
        .unwrap();
        s.insert_audit(&AuditLog::new(
            NOW - 10,
            "api_token",
            "10.0.0.14",
            "open_api_auth",
            "/api/open/cert",
            "denied",
            "Token 无效",
        ))
        .unwrap();

        let (all, total) = s
            .query_audit_logs(&AuditQuery {
                limit: 10,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(total, 2);
        assert_eq!(all[0].action, "open_api_auth");

        let (denied, dt) = s
            .query_audit_logs(&AuditQuery {
                result: Some("denied".into()),
                keyword: Some("10.0.0.14".into()),
                limit: 10,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(dt, 1);
        assert_eq!(denied[0].target, "/api/open/cert");

        let removed = s.prune_audit_logs(NOW - 50).unwrap();
        assert_eq!(removed, 1);
        let (_, left) = s
            .query_audit_logs(&AuditQuery {
                limit: 10,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(left, 1);
    }
}
