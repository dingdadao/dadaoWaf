//! 日志初始化。
//!
//! 按类型 + 应用两级分目录，各写各的：
//!
//! ```text
//! data/logs/
//! ├── access/{app}/2026-10-22.log       每个请求一行（谁、访问什么、结果）
//! ├── upstream/{app}/2026-10-22.log     反代细节（上游、耗时、重试、失败原因）
//! ├── security/{app}/2026-10-22.log     安全事件（检测命中、封禁、ACL 拒绝）
//! └── error/2026-10-22.log              所有 WARN 及以上，全局一份
//! ```
//!
//! 分应用是为了让控制台"进某个应用只看它自己的日志"时只读一个目录；
//! 全局视图由控制台按需 tail 合并几个小文件，不用每次扫一个越来越大的总文件。
//!
//! **写入是异步的**：每条日志先丢进内存队列，由独立的后台线程批量落盘。
//! 请求线程不会因为磁盘 IO 被卡住——这一点很重要，日志不该成为代理的瓶颈。
//!
//! 代价是进程被强杀（kill -9）时队列里的日志可能丢。正常退出（SIGTERM）
//! 时 guard 会 flush，不丢。

use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use homewaf_config::LoggingConfig;
use tracing_appender::non_blocking::{NonBlocking, WorkerGuard};
use tracing_appender::rolling::{RollingFileAppender, Rotation};
use tracing_subscriber::filter::{filter_fn, LevelFilter};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::Layer;

/// 日志队列的内存上限。超过后丢弃新日志（lossy），不阻塞请求。
const QUEUE_CAPACITY: usize = 64 * 1024;
/// 单个类型下最多缓存多少个应用 writer。应用数量在家庭场景很小，
/// 上限只是防止 app 字段异常时无限建文件。
const MAX_APP_WRITERS: usize = 128;
/// 没有 app 字段（或值为空/`-`）的日志落到这个目录，便于对照排查。
const FALLBACK_APP: &str = "_global";

/// 持有后台写线程的句柄。**必须活到进程结束**，drop 时会 flush 剩余日志。
///
/// 字段本身不会被读取——它的作用纯粹是「别被 drop」，所以标 allow(dead_code)。
pub struct LogGuards(#[allow(dead_code)] Vec<WorkerGuard>);

/// 按应用懒创建 writer。每个 (类型, 应用) 一条后台写线程。
struct AppWriters {
    root: PathBuf,
    kind: &'static str,
    writers: Mutex<HashMap<String, NonBlocking>>,
    /// guard 必须与 writer 一起活着，否则线程退出日志就丢了
    guards: Mutex<Vec<WorkerGuard>>,
    /// writer 数量触顶后只告警一次，避免每行刷屏
    warned: AtomicU64,
}

impl AppWriters {
    fn new(root: &Path, kind: &'static str) -> Self {
        Self {
            root: root.to_path_buf(),
            kind,
            writers: Mutex::new(HashMap::new()),
            guards: Mutex::new(Vec::new()),
            warned: AtomicU64::new(0),
        }
    }

    /// 取（必要时创建）某个应用的 writer。
    fn get(&self, app: &str) -> Option<NonBlocking> {
        let mut map = self.writers.lock().ok()?;
        if let Some(w) = map.get(app) {
            return Some(w.clone());
        }
        if map.len() >= MAX_APP_WRITERS {
            if self.warned.fetch_add(1, Ordering::Relaxed) == 0 {
                eprintln!(
                    "日志 writer 已达到上限 {MAX_APP_WRITERS}（{}），后续应用日志并入 {FALLBACK_APP}",
                    self.kind
                );
            }
            return None;
        }
        let (writer, guard) = non_blocking(&self.root, self.kind, app);
        if let Ok(mut guards) = self.guards.lock() {
            guards.push(guard);
        }
        map.insert(app.to_string(), writer.clone());
        Some(writer)
    }
}

/// 应用 ID 直接做目录名不安全（可能含 `/`、`..` 或空串），统一收敛成安全文件名。
fn sanitize_app(app: &str) -> String {
    let trimmed = app.trim();
    if trimmed.is_empty() || trimmed == "-" {
        return FALLBACK_APP.to_string();
    }
    let cleaned: String = trimmed
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect();
    // `..` / `.` 这类名字不能当目录
    if cleaned.chars().all(|c| c == '.') {
        FALLBACK_APP.to_string()
    } else {
        cleaned
    }
}

/// 从一行 JSON 日志里取出应用标识。
///
/// 访问日志同时有 `app`（策略索引）与 `app_id`（应用 ID），必须优先取后者；
/// 安全/上游日志只有 `app`，其值就是应用 ID。
fn app_of_line(line: &[u8]) -> Option<String> {
    let raw = find_json_string(line, b"\"app_id\":\"")
        .or_else(|| find_json_string(line, b"\"app\":\""))?;
    let cleaned = sanitize_app(std::str::from_utf8(raw).unwrap_or(""));
    Some(cleaned)
}

/// 在字节流里找 `key` 之后直到下一个未转义引号的内容。
fn find_json_string<'a>(line: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
    let start = find_subslice(line, key)? + key.len();
    let rest = &line[start..];
    let mut end = 0;
    while end < rest.len() {
        match rest[end] {
            b'"' => return Some(&rest[..end]),
            b'\\' => end += 1, // 跳过转义字符
            _ => {}
        }
        end += 1;
    }
    None
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// 按行内容把日志分发到「类型/应用」目录的 writer。
#[derive(Clone)]
struct SplitMakeWriter {
    writers: Arc<AppWriters>,
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for SplitMakeWriter {
    type Writer = SplitWriter;

    fn make_writer(&'a self) -> Self::Writer {
        SplitWriter {
            writers: self.writers.clone(),
            buf: Vec::new(),
        }
    }

    fn make_writer_for(&'a self, _meta: &tracing::Metadata<'_>) -> Self::Writer {
        self.make_writer()
    }
}

struct SplitWriter {
    writers: Arc<AppWriters>,
    /// 一行可能分多次写入，攒到换行为止再分发。
    buf: Vec<u8>,
}

impl SplitWriter {
    fn dispatch(&mut self, mut line: &[u8]) {
        if line.ends_with(b"\n") {
            line = &line[..line.len() - 1];
        }
        if line.is_empty() {
            return;
        }
        let app = app_of_line(line).unwrap_or_else(|| FALLBACK_APP.to_string());
        let target = self
            .writers
            .get(&app)
            .or_else(|| self.writers.get(FALLBACK_APP));
        if let Some(mut w) = target {
            let _ = w.write_all(line);
            let _ = w.write_all(b"\n");
        }
    }
}

impl Write for SplitWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let mut rest = buf;
        while let Some(pos) = rest.iter().position(|b| *b == b'\n') {
            self.buf.extend_from_slice(&rest[..pos]);
            let mut line = std::mem::take(&mut self.buf);
            self.dispatch(&line);
            line.clear();
            self.buf = line;
            rest = &rest[pos + 1..];
        }
        self.buf.extend_from_slice(rest);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        if !self.buf.is_empty() {
            let line = std::mem::take(&mut self.buf);
            self.dispatch(&line);
        }
        Ok(())
    }
}

/// 控制台（stdout）默认过滤串的固定后缀。
///
/// 为什么要关掉这几个 target：systemd 下 stdout 就是 journald，同一行日志会被
/// 写两遍（文件一遍、journal 一遍）。access/upstream/security 三类已经按
/// 「类型/应用」完整落盘，再全量灌进 journald 只是白白加倍 IO——2026-11-01 的
/// 压测就是这么把整台机器顶死的：610 QPS 时每条请求平均产出 3 行日志，
/// 换算到 1.5 万 QPS 就是每秒四万多条 syslog 消息。
///
/// `pingora_proxy` 单独关的原因：它的 `Fail to proxy: Downstream WriteError`
/// 是**每个客户端提前断开都打一条 ERROR**（浏览器取消、扫描器半开连接都算），
/// 实测一次 6 秒压测就刷出 3571 条，且不受我们的限速控制。真要看这些错误，
/// `data/logs/error/` 里有全量。
///
/// 其余模块的 INFO 仍然输出——"已从数据库恢复封禁记录"这类运维信息不该丢。
const CONSOLE_OFF_TARGETS: &str =
    "homewaf.access=off,homewaf.upstream=off,homewaf.security=off,pingora_proxy=off";

/// 初始化日志。
pub fn init(config: &LoggingConfig) -> Option<LogGuards> {
    let level = match config.level {
        homewaf_config::LogLevel::Trace => LevelFilter::TRACE,
        homewaf_config::LogLevel::Debug => LevelFilter::DEBUG,
        homewaf_config::LogLevel::Info => LevelFilter::INFO,
        homewaf_config::LogLevel::Warn => LevelFilter::WARN,
        homewaf_config::LogLevel::Error => LevelFilter::ERROR,
    };

    // 控制台始终输出，方便前台调试。优先级：RUST_LOG > HOMEWAF_CONSOLE_FILTER
    // > 内置默认。排障想看全量：RUST_LOG=info（或 HOMEWAF_CONSOLE_FILTER=info）。
    let default_filter = format!("{level},{CONSOLE_OFF_TARGETS}");
    let console_filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .or_else(|_| {
            std::env::var("HOMEWAF_CONSOLE_FILTER")
                .map(|v| tracing_subscriber::EnvFilter::new(v.trim()))
        })
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(default_filter));
    let console = tracing_subscriber::fmt::layer()
        .with_target(false)
        .with_filter(console_filter);

    let dir = config.dir.trim();
    if dir.is_empty() {
        tracing_subscriber::registry().with(console).init();
        return None;
    }

    let root = Path::new(dir);
    for sub in ["access", "upstream", "security", "error"] {
        if let Err(e) = std::fs::create_dir_all(root.join(sub)) {
            eprintln!("创建日志目录 {sub} 失败（{e}），仅输出到控制台");
            tracing_subscriber::registry().with(console).init();
            return None;
        }
    }

    let (error_w, g4) = non_blocking(root, "error", "");

    tracing_subscriber::registry()
        .with(console)
        .with(split_layer(root, "access", "homewaf.access"))
        .with(split_layer(root, "upstream", "homewaf.upstream"))
        .with(split_layer(root, "security", "homewaf.security"))
        // error 目录收所有 WARN 及以上，不看 target。
        // 这道闸主要是挡 pingora 的 `Fail to proxy: Downstream WriteError`——
        // 每个客户端提前断开都打一条，攻击时能到每秒几千条。
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(error_w)
                .with_ansi(false)
                .json()
                .with_filter(LevelFilter::WARN)
                .with_filter(filter_fn(|_| {
                    homewaf_proxy::access_log::allow_error()
                })),
        )
        .init();

    spawn_janitor(root.to_path_buf(), config.retention_days);

    Some(LogGuards(vec![g4]))
}

/// 定期删除超过 `retention_days` 的日志文件。
///
/// 在这之前 `logging.retention_days` 只是个摆设——没有任何代码读它，
/// access/upstream 目录会一直膨胀，迟早把磁盘写满（2026-11-02 已经是 607MB，
/// 被刷一次能再涨几个 G）。启动时先扫一遍，之后每 6 小时一次。
fn spawn_janitor(root: PathBuf, retention_days: u32) {
    let keep = retention_days.max(1) as i64;
    let spawned = std::thread::Builder::new()
        .name("homewaf-log-janitor".to_string())
        .spawn(move || loop {
            let today = homewaf_acl::now_unix() / 86_400;
            let removed = prune_dir(&root, today - keep);
            if removed > 0 {
                tracing::info!(
                    removed,
                    keep_days = keep,
                    dir = %root.display(),
                    "清理过期日志文件"
                );
            }
            std::thread::sleep(std::time::Duration::from_secs(6 * 3_600));
        });
    if spawned.is_err() {
        eprintln!("启动日志清理线程失败，旧日志将不会自动清理");
    }
}

/// 递归删除目录下日期早于 `cutoff_day`（1970-01-01 起的天数）的 `.log` 文件。
fn prune_dir(dir: &Path, cutoff_day: i64) -> usize {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut removed = 0;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            removed += prune_dir(&path, cutoff_day);
            continue;
        }
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        let Some(day) = file_day(name) else {
            continue;
        };
        if day < cutoff_day && std::fs::remove_file(&path).is_ok() {
            removed += 1;
        }
    }
    removed
}

/// 从 `access.2026-11-02.log` 这样的文件名里取出日期天数。
fn file_day(name: &str) -> Option<i64> {
    let stem = name.strip_suffix(".log")?;
    let date = stem.rsplit('.').next()?;
    let mut parts = date.split('-');
    let y: i64 = parts.next()?.parse().ok()?;
    let m: i64 = parts.next()?.parse().ok()?;
    let d: i64 = parts.next()?.parse().ok()?;
    if parts.next().is_some() || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    Some(days_from_civil(y, m, d))
}

/// 公历日期 → 1970-01-01 起的天数（Howard Hinnant 的算法，无时区、无闰年表）。
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// 按 target 过滤后写入「类型/应用」目录。
fn split_layer<S>(root: &Path, kind: &'static str, target: &'static str) -> impl Layer<S>
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
{
    // 反代与安全日志在**事件构造时**先过闸，丢掉的连 JSON 都不拼。
    // 访问日志的闸在 server.rs 更早的地方判（那时连字段都还没取），这里不重复限速。
    //
    // 这两类必须有闸：被刷站时 ACL 拒绝、BOT 命中会以攻击速率产生日志，
    // 反代日志则按请求数线性增长。2026-11-02 实测 620 QPS 就产出 6616 条
    // upstream 日志，换成 1.5 万 QPS 就是每秒上万行写盘。
    let budget: fn() -> bool = match kind {
        "upstream" => homewaf_proxy::access_log::allow_upstream,
        "security" => homewaf_proxy::access_log::allow_security,
        _ => always_log,
    };

    tracing_subscriber::fmt::layer()
        .with_writer(SplitMakeWriter {
            writers: Arc::new(AppWriters::new(root, kind)),
        })
        .with_ansi(false)
        .json()
        .with_filter(filter_fn(move |meta| meta.target() == target && budget()))
}

fn always_log() -> bool {
    true
}

/// 建一个「按天滚动 + 异步写入」的 writer。`sub` 为应用子目录，空串表示直接用类型目录。
fn non_blocking(root: &Path, kind: &str, sub: &str) -> (NonBlocking, WorkerGuard) {
    let dir = if sub.is_empty() {
        root.join(kind)
    } else {
        root.join(kind).join(sub)
    };
    let appender = RollingFileAppender::builder()
        .rotation(Rotation::DAILY)
        .filename_prefix(kind)
        .filename_suffix("log")
        .build(&dir)
        .expect("日志文件初始化失败");

    // lossy：队列满了丢日志而不是阻塞请求线程
    tracing_appender::non_blocking::NonBlockingBuilder::default()
        .buffered_lines_limit(QUEUE_CAPACITY)
        .lossy(true)
        .finish(appender)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_blocking_creates_dir_and_guard() {
        let dir = std::env::temp_dir().join(format!("hw-log-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();

        let (writer, guard) = non_blocking(&dir, "access", "nas");
        drop(writer);
        drop(guard); // flush

        assert!(dir.join("access").join("nas").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn app_name_is_sanitized() {
        assert_eq!(sanitize_app("nas"), "nas");
        assert_eq!(sanitize_app("my.app-1"), "my.app-1");
        assert_eq!(sanitize_app(""), FALLBACK_APP);
        assert_eq!(sanitize_app("   "), FALLBACK_APP);
        assert_eq!(sanitize_app("-"), FALLBACK_APP);
        assert_eq!(sanitize_app("../etc"), ".._etc");
        assert_eq!(sanitize_app("a/b"), "a_b");
        assert_eq!(sanitize_app(".."), FALLBACK_APP);
    }

    #[test]
    fn app_is_preferred_over_policy_index() {
        let line = br#"{"fields":{"app":3,"app_id":"nas"},"target":"homewaf.access"}"#;
        assert_eq!(app_of_line(line).as_deref(), Some("nas"));

        let security = br#"{"fields":{"app":"blog","client_ip":"1.2.3.4"}}"#;
        assert_eq!(app_of_line(security).as_deref(), Some("blog"));

        let none = br#"{"fields":{"path":"/"}}"#;
        assert_eq!(app_of_line(none), None);
    }

    #[test]
    fn file_day_parses_rolling_names() {
        // 2026-11-02 是第 20759 天
        assert_eq!(file_day("access.2026-11-02.log"), Some(20_759));
        assert_eq!(file_day("error.1970-01-01.log"), Some(0));
        // 不是日期的不动
        assert_eq!(file_day("access.log"), None);
        assert_eq!(file_day("notes.txt"), None);
        assert_eq!(file_day("access.2026-13-01.log"), None);
        assert_eq!(file_day("access.2026-11-02-03.log"), None);
    }

    #[test]
    fn days_from_civil_matches_known_dates() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2000, 3, 1), 11_017);
        assert_eq!(days_from_civil(2024, 2, 29), 19_782);
        // 闰年 2 月 29 与 3 月 1 必须相邻
        assert_eq!(
            days_from_civil(2024, 3, 1) - days_from_civil(2024, 2, 29),
            1
        );
    }

    #[test]
    fn prune_removes_only_expired_logs() {
        let root = std::env::temp_dir().join(format!("hw-prune-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let app = root.join("access").join("nas");
        std::fs::create_dir_all(&app).unwrap();
        std::fs::write(app.join("access.2026-11-01.log"), b"old").unwrap();
        std::fs::write(app.join("access.2026-11-02.log"), b"new").unwrap();
        std::fs::write(app.join("keep.txt"), b"not a log").unwrap();

        // 保留日 = 2026-11-02，只该删前一天的
        let removed = prune_dir(&root, file_day("x.2026-11-02.log").unwrap());
        assert_eq!(removed, 1);
        assert!(app.join("access.2026-11-02.log").exists());
        assert!(app.join("keep.txt").exists(), "非日志文件不碰");
        assert!(!app.join("access.2026-11-01.log").exists());

        let _ = std::fs::remove_dir_all(&root);
    }
}
