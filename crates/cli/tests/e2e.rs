//! 端到端集成测试：真正启动 `homewaf serve` 子进程，用裸 TCP 发 HTTP 请求。
//!
//! 为什么需要这层测试：单元测试全绿但服务起不来，本项目已经发生过一次
//! （tokio 1.54 导致 Pingora 启动即 panic）。只有真的把进程跑起来才能拦住。
//!
//! 不引入 HTTP 客户端依赖：请求手写，响应手工解析，够用且零成本。

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

/// 让操作系统分配一个空闲端口。
fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("绑定临时端口失败");
    listener.local_addr().unwrap().port()
}

/// 极简上游：收到请求就回固定响应体。
struct Upstream {
    port: u16,
    stop: Arc<AtomicBool>,
}

impl Upstream {
    fn start(body: &'static str) -> Self {
        // 直接绑定 0 端口并从 listener 读回实际端口：先 free_port() 再 bind 存在
        // 竞争窗口（并行用例可能拿到同一个端口），会让整轮测试随机失败。
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("上游绑定失败");
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let stop_clone = stop.clone();

        thread::spawn(move || {
            while !stop_clone.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        thread::spawn(move || {
                            let mut buf = [0u8; 4096];
                            // 读到请求头结束即可，测试用的都是 GET
                            if stream.read(&mut buf).is_ok() {
                                let resp = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                    body.len(),
                                    body
                                );
                                let _ = stream.write_all(resp.as_bytes());
                            }
                        });
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self { port, stop }
    }
}

impl Drop for Upstream {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// 运行中的 homewaf 子进程，drop 时自动杀掉。
struct Proxy {
    child: Child,
    port: u16,
    db_path: std::path::PathBuf,
}

impl Proxy {
    fn start(config_path: &str) -> Self {
        let port = free_port();

        // 先把 YAML 导入临时数据库，再以数据库为唯一配置源启动
        let db_path =
            std::env::temp_dir().join(format!("homewaf-e2e-{}-{}.db", std::process::id(), port));
        let _ = std::fs::remove_file(&db_path);
        let db = db_path.to_string_lossy().into_owned();

        let import = Command::new(env!("CARGO_BIN_EXE_homewaf"))
            .args(["import", config_path, "--db", &db, "--overwrite"])
            .output()
            .expect("执行 import 失败");
        assert!(
            import.status.success(),
            "导入配置失败: {}",
            String::from_utf8_lossy(&import.stderr)
        );

        let child = Command::new(env!("CARGO_BIN_EXE_homewaf"))
            .args([
                "serve",
                "--db",
                &db,
                "--listen",
                &format!("127.0.0.1:{port}"),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("启动 homewaf 失败");

        let proxy = Self {
            child,
            port,
            db_path,
        };
        proxy.wait_ready();
        proxy
    }

    /// 轮询等待端口可连接。超时说明服务起不来——这正是要测的问题。
    fn wait_ready(&self) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while Instant::now() < deadline {
            if TcpStream::connect(("127.0.0.1", self.port)).is_ok() {
                return;
            }
            thread::sleep(Duration::from_millis(50));
        }
        panic!(
            "homewaf 在 10 秒内未监听 127.0.0.1:{}，服务可能启动失败",
            self.port
        );
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.db_path);
    }
}

/// 发一个 GET 请求，返回完整响应文本。
fn http_get(port: u16, host: &str, path: &str) -> String {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("连接代理失败");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();

    let req = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).expect("发送请求失败");

    let mut resp = String::new();
    stream.read_to_string(&mut resp).expect("读取响应失败");
    resp
}

fn status_of(resp: &str) -> u16 {
    resp.lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

fn body_of(resp: &str) -> &str {
    resp.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("")
}

/// 写一份临时配置，返回路径。
fn write_config(name: &str, content: &str) -> String {
    let path =
        std::env::temp_dir().join(format!("homewaf-e2e-{}-{}.yaml", std::process::id(), name));
    std::fs::write(&path, content).expect("写临时配置失败");
    path.to_string_lossy().into_owned()
}

/// 多子域共用一个监听端口：精确域名 / 别名 / 长通配 / 兜底通配各自回源。
/// 配置里所有应用都不写 `listen_ports`，等价于「接受任意端口」的 vhost 共享。
fn vhost_config(up_exact: u16, up_alias: u16, up_long: u16, up_wild: u16) -> String {
    format!(
        r#"
server:
  listen: ["127.0.0.1:0"]
  admin:
    listen: "127.0.0.1:0"

applications:
  - id: exact
    name: "精确域名"
    domains: {{ primary: "nas.home.lan" }}
    upstreams: [{{ addr: 127.0.0.1, port: {up_exact} }}]
  - id: alias
    name: "别名域名"
    domains:
      primary: "photos.home.lan"
      aliases: ["photo.home.lan"]
    upstreams: [{{ addr: 127.0.0.1, port: {up_alias} }}]
  - id: longwild
    name: "长通配"
    domains:
      primary: "dev.home.lan"
      aliases: ["*.dev.home.lan"]
    upstreams: [{{ addr: 127.0.0.1, port: {up_long} }}]
  - id: wild
    name: "兜底通配"
    domains:
      primary: "home.lan"
      aliases: ["*.home.lan"]
    upstreams: [{{ addr: 127.0.0.1, port: {up_wild} }}]
"#
    )
}

/// 用户场景：一个端口承载多个 API 域名，各自回源到不同源站。
///
/// `apiproxy.niao.fun` 与 `apiproxy2.niao.fun` 都从同一个监听端口进来，
/// 前者去 7863、后者去 7862。两个域名同属一个应用（共享策略/限流/日志），
/// 只有回源目标不同——这就是 domain_upstreams 的用途。
fn domain_upstream_config(port_a: u16, port_b: u16, default_port: u16) -> String {
    format!(
        r#"
server:
  listen: ["127.0.0.1:0"]
  admin:
    listen: "127.0.0.1:0"

applications:
  - id: apiproxy
    name: "API 代理"
    domains:
      primary: "apiproxy.niao.fun"
      aliases: ["apiproxy2.niao.fun", "apiproxy3.niao.fun"]
    upstreams:
      - addr: 127.0.0.1
        port: {default_port}
    domain_upstreams:
      - domains: ["apiproxy.niao.fun"]
        upstreams:
          - addr: 127.0.0.1
            port: {port_a}
      - domains: ["apiproxy2.niao.fun"]
        upstreams:
          - addr: 127.0.0.1
            port: {port_b}
"#
    )
}

/// 优先级链：路由专属上游 > 域名专属上游 > 应用默认上游。
/// 三个回显上游分别代表三种来源，配置里三条都写，验证真跑起来时选的是哪一个。
fn precedence_config(default_port: u16, domain_port: u16, route_port: u16) -> String {
    format!(
        r#"
server:
  listen: ["127.0.0.1:0"]
  admin:
    listen: "127.0.0.1:0"

applications:
  - id: api
    name: "优先级验证"
    domains:
      primary: "api.niao.fun"
      aliases: ["api2.niao.fun"]
    upstreams:
      - addr: 127.0.0.1
        port: {default_port}
    domain_upstreams:
      - domains: ["api.niao.fun"]
        upstreams:
          - addr: 127.0.0.1
            port: {domain_port}
    routes:
      - path: "/special"
        upstreams:
          - addr: 127.0.0.1
            port: {route_port}
"#
    )
}

fn config_for(upstream_port: u16) -> String {
    format!(
        r#"
server:
  listen: ["127.0.0.1:0"]
  admin:
    listen: "127.0.0.1:0"

limits:
  request_timeout: 10s

applications:
  - id: test
    name: "测试"
    domains:
      primary: "nas.home.lan"
      aliases: ["alias.home.lan"]
    upstreams:
      - addr: 127.0.0.1
        port: {upstream_port}
    routes:
      - path: /other
        upstreams:
          - addr: 127.0.0.1
            port: {upstream_port}
"#
    )
}

// ============================================================
// 测试用例
// ============================================================

#[test]
fn proxies_request_to_upstream() {
    let upstream = Upstream::start("hello-from-upstream");
    let cfg = write_config("basic", &config_for(upstream.port));
    let proxy = Proxy::start(&cfg);

    let resp = http_get(proxy.port, "nas.home.lan", "/anything");
    assert_eq!(status_of(&resp), 200, "响应: {resp}");
    assert_eq!(body_of(&resp), "hello-from-upstream");
}

#[test]
fn alias_domain_routes_to_same_upstream() {
    let upstream = Upstream::start("alias-ok");
    let cfg = write_config("alias", &config_for(upstream.port));
    let proxy = Proxy::start(&cfg);

    let resp = http_get(proxy.port, "alias.home.lan", "/x");
    assert_eq!(status_of(&resp), 200);
    assert_eq!(body_of(&resp), "alias-ok");
}

#[test]
fn multiple_domains_share_one_listen_port() {
    let exact = Upstream::start("from-exact");
    let alias = Upstream::start("from-alias");
    let long = Upstream::start("from-long-wildcard");
    let wild = Upstream::start("from-catchall");
    let cfg = write_config(
        "vhost",
        &vhost_config(exact.port, alias.port, long.port, wild.port),
    );
    let proxy = Proxy::start(&cfg);

    // 全部请求打到 proxy.port 这一个端口；分流只靠 Host 头
    for (host, want) in [
        ("nas.home.lan", "from-exact"),
        ("photos.home.lan", "from-alias"),
        ("photo.home.lan", "from-alias"),
        ("api.dev.home.lan", "from-long-wildcard"),
        ("x.home.lan", "from-catchall"),
        ("home.lan", "from-catchall"),
    ] {
        let resp = http_get(proxy.port, host, "/");
        assert_eq!(status_of(&resp), 200, "Host {host} 响应: {resp}");
        assert_eq!(body_of(&resp), want, "Host {host} 应转发到自己的上游");
    }

    // 多级子域不匹配一级通配；未配置域名不透传
    let resp = http_get(proxy.port, "a.b.dev.home.lan", "/");
    assert_eq!(status_of(&resp), 403, "多级通配应被拒绝: {resp}");
    let resp = http_get(proxy.port, "evil.com", "/");
    assert_eq!(status_of(&resp), 403, "未配置域名应被拒绝: {resp}");
}

#[test]
fn unknown_host_is_denied_without_touching_upstream() {
    let upstream = Upstream::start("should-not-appear");
    let cfg = write_config("unknown", &config_for(upstream.port));
    let proxy = Proxy::start(&cfg);

    // 未配置的域名 / 直接用 IP 访问：默认拒绝（403），且不透传到后端
    let resp = http_get(proxy.port, "evil.example.com", "/");
    assert_eq!(status_of(&resp), 403);
    assert!(
        !resp.contains("should-not-appear"),
        "未配置域名不能透传到后端: {resp}"
    );
}

#[test]
fn path_is_normalized_before_forwarding() {
    let upstream = Upstream::start("normalized");
    let cfg = write_config("normalize", &config_for(upstream.port));
    let proxy = Proxy::start(&cfg);

    // 关键安全用例：路由按 /other 匹配，后端必须收到规范化后的路径。
    // 用双斜杠（重复分隔符）触发规范化但不含 `..`——它应被规范化后正常转发。
    let resp = http_get(proxy.port, "nas.home.lan", "//other/secret");
    assert_eq!(status_of(&resp), 200, "响应: {resp}");
    assert_eq!(body_of(&resp), "normalized");

    // 回归（修复 C1）：含 `..` 的穿越路径必须被 WAF 拦截，不能放行到后端。
    // 之前 dot 消解把 `%2e%2e`/`..` 抹掉导致穿越规则检测不到，此用例锁死修复。
    let resp = http_get(proxy.port, "nas.home.lan", "/x/../other/secret");
    assert_eq!(status_of(&resp), 403, "含 .. 的穿越路径应被拦截: {resp}");
}

#[test]
fn server_starts_and_accepts_connections() {
    // 这条测试看似平凡，但它拦的是"编译通过、启动即崩"的问题
    let upstream = Upstream::start("alive");
    let cfg = write_config("alive", &config_for(upstream.port));
    let proxy = Proxy::start(&cfg);

    let resp = http_get(proxy.port, "nas.home.lan", "/health");
    assert!(
        status_of(&resp) > 0,
        "服务未返回任何 HTTP 响应，可能启动后崩溃"
    );
}

#[test]
fn invalid_config_exits_nonzero() {
    let cfg = write_config(
        "invalid",
        r#"
applications:
  - id: BadId
    name: "坏配置"
    domains: { primary: "bad domain" }
    upstreams: [{ addr: 192.168.1.5, port: 80 }]
"#,
    );

    let output = Command::new(env!("CARGO_BIN_EXE_homewaf"))
        .args(["validate", &cfg])
        .output()
        .expect("执行 validate 失败");

    assert!(!output.status.success(), "非法配置应返回非零退出码");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("error") || stderr.contains("失败"),
        "应输出错误信息: {stderr}"
    );
}

#[test]
fn per_domain_upstreams_in_one_app() {
    let a = Upstream::start("to-7863");
    let b = Upstream::start("to-7862");
    let d = Upstream::start("default");
    let cfg = write_config(
        "domain-upstreams",
        &domain_upstream_config(a.port, b.port, d.port),
    );
    let proxy = Proxy::start(&cfg);

    // 同一个监听端口，两个域名各去各的源站
    let resp = http_get(proxy.port, "apiproxy.niao.fun", "/v1/ping");
    assert_eq!(status_of(&resp), 200, "响应: {resp}");
    assert_eq!(body_of(&resp), "to-7863");

    let resp = http_get(proxy.port, "apiproxy2.niao.fun", "/v1/ping");
    assert_eq!(status_of(&resp), 200, "响应: {resp}");
    assert_eq!(body_of(&resp), "to-7862");

    // 没配域名级上游的别名回落应用默认上游
    let resp = http_get(proxy.port, "apiproxy3.niao.fun", "/v1/ping");
    assert_eq!(status_of(&resp), 200, "响应: {resp}");
    assert_eq!(body_of(&resp), "default");

    // 同一端口上的其他 Host 仍然被拒绝，域名分流没放宽 ACL
    let resp = http_get(proxy.port, "evil.com", "/v1/ping");
    assert_eq!(status_of(&resp), 403);
}

#[test]
fn per_domain_upstream_precedence_end_to_end() {
    let default_up = Upstream::start("from-default");
    let domain_up = Upstream::start("from-domain");
    let route_up = Upstream::start("from-route");
    let cfg = write_config(
        "precedence",
        &precedence_config(default_up.port, domain_up.port, route_up.port),
    );
    let proxy = Proxy::start(&cfg);

    // 配了域名专属上游的域名 → 走域名上游
    let resp = http_get(proxy.port, "api.niao.fun", "/");
    assert_eq!(status_of(&resp), 200, "{resp}");
    assert_eq!(body_of(&resp), "from-domain", "域名专属上游应生效");

    // 没配域名专属上游的别名 → 回落应用默认
    let resp = http_get(proxy.port, "api2.niao.fun", "/");
    assert_eq!(status_of(&resp), 200, "{resp}");
    assert_eq!(body_of(&resp), "from-default", "未配域名上游应回落默认");

    // 命中路由专属上游 → 路由优先于域名
    let resp = http_get(proxy.port, "api.niao.fun", "/special");
    assert_eq!(status_of(&resp), 200, "{resp}");
    assert_eq!(body_of(&resp), "from-route", "路由专属上游应优先于域名上游");

    // 同一路径在别的域名上仍然走该域名的上游（路由只覆盖自己的路径）
    let resp = http_get(proxy.port, "api2.niao.fun", "/special");
    assert_eq!(status_of(&resp), 200, "{resp}");
    assert_eq!(body_of(&resp), "from-route", "路由对同一应用的域名都生效");
}
