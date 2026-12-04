# 需求单：基于域名转发（同端口多子域复用）

> 提出时间：2026-11-09
> 状态：**核心能力已具备（既有实现）**，本次补齐 2 处会阻断配置的缺陷 + 3 处文档/CLI 口径修正，并新增可执行的示例配置与端到端回归测试。

## 1. 原始诉求

> 能根据域名转发吗？因为有多个子域名，那么相当于同一个端口可以复用多个域名连接进来，对吗？

**结论：对，而且现在就能用。** 一个 TCP 监听端口（80/443 或任意自定义端口）可以承载任意多个子域名，每个域名转发到各自的上游，互不串流量。

## 2. 原理（为什么同端口能区分域名）

| 层 | 区分依据 | 本项目落点 |
|---|---|---|
| TCP | 只有 `(IP, 端口)`，看不到域名 | `server.listen` / `server.tls_listen` 绑定一个端口，全部应用共享 |
| TLS 握手 | `ClientHello.server_name`（SNI）选证书 | `crates/proxy/src/tls.rs`：`CertMap::resolve` + `SniResolver` |
| HTTP/1.1 | `Host` 请求头 | `crates/proxy/src/server.rs` `extract_host`（优先 URI authority，兼容 HTTP/2 `:authority`） |
| 路由 | 规范化后的 Host → 应用 → 路径 → 上游 | `crates/router/src/domain.rs` `DomainMatcher` + `crates/router/src/lib.rs` `Router::resolve` |

因此「域名分流」发生在应用层，TCP 端口只负责收连接；域名不同就不会争端口。HTTPS 场景里 SNI 负责握手阶段选证书，Host/`:authority` 负责请求阶段选应用，两者各管一段。

## 3. 用户可见行为（验收口径）

1. `server.listen: ["0.0.0.0:80"]` 一个监听地址，配置 N 个应用（N 个子域名）。
2. `Host: a.home.lan`、`Host: b.home.lan` 打到同一 `IP:80`，分别命中各自应用的上游。
3. 每个应用可独立配置：上游池/负载均衡、路径路由、防护策略、限流、证书、日志与统计维度（全部按 `application_id` 聚合）。
4. 未配置的域名 / 直接用 IP 访问 → 403，记 ACL 事件，不透传后端。
5. 域名匹配优先级：**精确（含别名）> 通配（后缀越长越优先）> 正则（需 `--allow-regex`）> 拒绝**。
6. 归一化：大小写不敏感、忽略末尾点、忽略 Host 里的端口、拒绝含 `/`、空白、控制字符的 Host。
7. 通配 `*.home.lan` 只匹配一级子域：`x.home.lan` 命中，`a.b.home.lan` 与裸 `home.lan` 不命中。
8. HTTPS 同一 443 端口按 SNI 返回各域名自己的证书；未命中 SNI/客户端不带 SNI 时回落默认证书。
9. 回源保留原始 Host，并注入 `X-Forwarded-Host` / `X-Forwarded-Proto` / `X-Forwarded-Port` / `X-Real-IP` / `X-Forwarded-For`。

## 4. 现状盘点（改之前就有的能力）

| 能力 | 代码位置 |
|---|---|
| Host → 应用索引（精确/别名/一级通配/正则） | `crates/router/src/domain.rs` |
| 应用级 `listen_ports`；**留空 = 接受任意端口**（多 vhost 共端口的关键） | `crates/router/src/lib.rs:106-112` |
| 请求端口推导（Host 显式端口 > 实际落地端口 > 按 scheme 猜） | `crates/proxy/src/server.rs` `resolve_request_port` |
| 动态端口按应用声明自动起监听（一个端口一个监听器，多应用共享） | `crates/proxy/src/server.rs` `app_declared_ports` / `spawn_listener_server` |
| 多证书 SNI（精确 + 一级通配 + 默认证书，热重载生效） | `crates/proxy/src/tls.rs`、`crates/proxy/src/reload.rs` |
| 域名冲突检测（primary 与 aliases 交叉重复报错） | `crates/config/src/validate.rs`、`crates/admin/src/lib.rs` |
| 控制台「主域名 / 别名域名（逗号分隔）/ 监听端口」表单 | `crates/admin/static/index.html` |
| 路由调试命令 | `homewaf route <yaml> <host> <path> --port N` |

## 5. 本次补齐的差距（都是「配得进去」层面的实缺陷）

### D1 控制台把「同端口多域名」误判为端口冲突

`validate_app` → `check_listen_ports` 原先只要别的应用声明过同一自定义端口就报错「端口 X 已被应用 Y 占用」，并且 `/proc` 里看到本 WAF 自己起的动态监听器也会报「系统其他进程占用」。结果是：80/443 可以共端口，但用户给两个子域配同一个自定义端口（如 5667）时，第二个应用保存不了。

**修复**：
- `check_listen_ports` 的 `other_apps` 改为 `port -> [(app_id, needs_tls)]`，同端口且 TLS 模式一致 → 放行（按 Host/SNI 分流），并跳过 `os_ports` 检查（该端口正是本进程监听的）。
- TLS 模式不一致 → 拒绝并提示「动态端口按端口整体绑定 TLS，请统一 tls.mode 或换一个端口」。
- 管理面端口、外部进程占用、本应用原有端口的规则保持不变。
- 新增/重写 7 个单元测试覆盖：静态端口共享、同模式动态端口共享（HTTPS/HTTP 两种）、混用拒绝、系统占用、自身更新、管理面端口。

### D2 同一动态端口混用 HTTPS 与纯 HTTP 会静默失效

`app_declared_ports()` 的规则是「同一端口只要有一个应用要 TLS，整端口就按 TLS 绑定」。若应用 A `tls.mode: auto`、应用 B `tls.mode: off` 都声明 5667，B 永远收不到明文请求，且保存时无任何提示。

**修复**：`crates/config/src/validate.rs` 新增 `validate_shared_listen_ports()`：
- 按端口汇总 `(has_tls, has_plaintext)`；混用时对声明 `off` 的应用给出带字段路径的 **warning**（不拦启动，保留已有部署兼容），提示统一 `tls.mode` 或让纯 HTTP 应用省略 `listen_ports` 直接用静态 `server.listen`。
- 静态监听端口跳过（`server.listen` / `tls_listen` 由启动参数决定，不参与动态监听器推导）。
- 3 个新单元测试：同模式无警告、混用有警告、静态端口不误报。

### D3 口径/文档与校验修正

- `homewaf route` 未命中时打印 444，但代理实际返回 **403 + ACL 事件**；改为一致。
- `validate_tls` 原先在 `tls_listen` 非空且 `tls.cert/key` 为空时直接报错，与运行时的证书库/SNI 热加载路径冲突（DB 模式下 HTTPS 监听可以先起来再上传证书）；改为只要求 cert/key 成对，新增单测锁住该行为。
- `configs/example.yaml`、`TlsConfig.cert`、`proxy/src/lib.rs`、`proxy/src/reload.rs` 里「多证书 SNI 未实现 / TLS 待接入」的过时注释改为实际行为。
- 同步 `README.md`、`docs/functional-spec.md`、`docs/implementation.md`、`docs/gap-analysis.md`、`docs/PRD.md` 的 444 / 登录页 / 多证书 SNI / 未实现清单口径。
- `crates/router/src/path.rs` 的 `decode_path_raw` 文档注释原先挂在 `normalize_path` 上且触发 `clippy::doc_lazy_continuation`，归位并补空行。
- `configs/domain-vhost.yaml`：新增可直接跑的多子域共端口示例。
- `crates/cli/tests/e2e.rs`：新增 `multiple_domains_share_one_listen_port`，真起进程 + 4 个回显上游，锁死 6 个 Host 的分流结果与 2 个拒绝场景。

### D4 控制台缺少「域名转发」可视化入口

前几轮改动全在后端与文档，用户在 UI 里看不出任何差异。补上：

- 侧栏「防护」组新增 **域名转发** 菜单（带接入域名数徽标），页面按端口分组展示
  `客户端 → :80/:443 → Host / SNI → 应用 → 上游 → 证书` 的完整链路；
  同端口挂多个域名时显示「同端口 N 域」标记，动态端口混用 TLS 模式直接给警示。
- 顶部 KPI：启用应用 / 接入域名 / 共享端口 / 单端口最多域名 / 证书库与 SNI 状态 / 静态监听地址。
- 「任意端口」（`listen_ports` 留空）的应用在静态 80/443 上展开显示，因为它们在那些端口确实可达；
  动态端口只给计数提示，避免 N 应用 × M 端口刷屏。
- 新增 `GET /api/vhosts`，聚合数据来自 `RuntimeState.router.apps()` 与证书库，
  因此展示的是**当前真正生效**的路由（热重载后立刻变），不是配置文件快照；
  域名级证书状态按「精确 SAN → 一级通配 → 默认证书」复刻 `CertMap::resolve` 的判定。
- 「防护应用」卡片在共享端口上追加「同端口 N 域」徽标；页面域名可点击直达对应应用详情。
- 纯函数 `build_vhost_data` 带 3 个单测（同端口多域名、动态端口 TLS 混用、证书匹配优先级）；
  前端渲染用 Node 桩验证 8 项标记；`/api/vhosts` 在本地实例实测返回 7 个域名挂在单个 18080 端口。

## 6. 配置与操作

### YAML（导入用）

见 [`configs/domain-vhost.yaml`](../configs/domain-vhost.yaml)：4 个应用（精确 / 精确+别名 / 长通配 / 兜底通配）共用 `127.0.0.1:18080`，都不写 `listen_ports`。

```bash
homewaf validate configs/domain-vhost.yaml
homewaf route configs/domain-vhost.yaml api.dev.home.lan / --port 18080
homewaf import configs/domain-vhost.yaml --db /tmp/homewaf-vhost.db --overwrite
homewaf serve --db /tmp/homewaf-vhost.db --listen 127.0.0.1:18080 --admin-listen 127.0.0.1:19444
curl -H 'Host: nas.home.lan'     http://127.0.0.1:18080/   # → nas 的上游
curl -H 'Host: api.dev.home.lan' http://127.0.0.1:18080/   # → 长通配应用的上游
curl -H 'Host: evil.com'         http://127.0.0.1:18080/   # → 403
```

### 控制台（运行时配置，推荐）

「防护应用」→ 新建/编辑：
- 主域名填 `nas.home.lan`；多个域名进同一应用时填「别名域名（逗号分隔）」，如 `photo.home.lan, *.dev.home.lan`。
- **监听端口留空**（= 任意端口）。要让多个应用共用一个自定义端口，就给它们填同一个端口并保持「证书模式」一致。
- 「证书管理」上传各域名证书；HTTPS 监听在 `server.tls_listen` 配一次即可，证书按域名自动匹配或手动绑定，变更热生效。

### HTTPS / SNI

控制台「证书管理」上传各域名证书后，`CertMap` 按证书自身的 `domains` 字段建精确/通配索引，默认证书兜底；应用详情页的「证书模式 → 自动（按域名匹配）」即走这条路径，不需要逐应用填 `cert_id`。显式绑定某个证书用「手动指定」（等价下面的 YAML）：

```yaml
server:
  tls_listen: ["0.0.0.0:443"]
applications:
  - id: a
    domains: { primary: "a.example.com" }
    tls: { mode: manual, cert_id: "12" }   # 证书库里的证书 id
  - id: b
    domains: { primary: "b.example.com" }
    tls: { mode: manual, cert_id: "13" }
```

`curl --resolve a.example.com:443:127.0.0.1 https://a.example.com/` 与 `b.example.com` 在同一 443 上各拿各的证书。数据库模式下 `tls.cert/key` 可以留空：证书库为空时 HTTPS 监听器仍会启动并告警，上传证书后立刻生效。

## 7. 边界与约束

1. **通配只匹配一级子域**，需要多级子域时用多个通配条目或正则（`--allow-regex`）。
2. 同一应用内 primary 与 aliases、以及跨应用的域名不能重复（大小不敏感），否则校验报错；通配后缀重叠目前按「精确/长后缀优先」处理，不报错。
3. **同一动态端口上的应用必须统一 TLS 模式**（全 HTTPS 或全 `off`）。纯 HTTP 应用建议省略 `listen_ports`，直接用静态 `server.listen`。
4. 静态 80/443 是全局共享端口，不受上面第 3 条限制。
5. `listen_ports` 非空时还会按端口过滤请求；经过端口映射（公网 443 → 源站 5667）时，端口推导优先用 Host 显式端口，其次用连接实际落地端口，不要只按 scheme 猜。
6. 未配置域名返回 403 而非 404：命中不了应用就没有应用级策略，检测/限流/事件全部失效，用 IP 扫一遍会变成隐形流量。
7. 回源 Host 目前固定 preserve（原始 Host），`X-Forwarded-Host` 同时带上；若上游需要按别的 Host 做 vhost，需要另开「回源 Host 改写」需求（见下）。

## 8. 后续可选增强（不阻塞本需求）

| 优先级 | 项 | 说明 |
|---|---|---|
| P2 | 回源 Host 改写 | `preserve / upstream / rewrite` 三模式，SNI 独立于 Host 配置（PRD FR-RT-022 尚未落地） |
| P3 | 通配域名重叠警告 | 规格 2.6 要求 `*.home.lan` 与 `*.a.home.lan` 重叠给 warning，当前只在运行时按后缀长度排序 |
| P3 | 默认应用 / 兜底页 | 规格 2.4 的 `default_application`，把「未配置域名」从 403 改成统一展示页 |
| P3 | 域名维度看板 | 统计现在按应用聚合；一个应用挂多别名时按 Host 再下钻 |

## 9. 验证记录（本次实跑）

- `cargo build -p homewaf`：`cargo fmt --all` 后通过。
- `homewaf validate configs/domain-vhost.yaml`：`配置有效`，4 应用 / 4 上游 / 无警告；`configs/example.yaml` 同样有效。
- 数据库模式「`tls_listen` 非空 + 无文件证书」配置：`validate` 通过，无警告。
- `homewaf route` 逐域名调试：`nas`→18101、`photos`/`photo`→18102、`api.dev`→18103、`x.home`/`home.lan`→18104，`a.b.dev.home.lan`/`evil.com` 未匹配。
- 端到端（`serve --listen 127.0.0.1:18080` + 4 个本地回显上游，单端口）：

```text
nas.home.lan           HTTP 200  {"port": 18101, "host": "nas.home.lan", "path": "/"}
photos.home.lan        HTTP 200  {"port": 18102, "host": "photos.home.lan", "path": "/"}
photo.home.lan         HTTP 200  {"port": 18102, "host": "photo.home.lan", "path": "/"}
api.dev.home.lan       HTTP 200  {"port": 18103, "host": "api.dev.home.lan", "path": "/"}
x.home.lan             HTTP 200  {"port": 18104, "host": "x.home.lan", "path": "/"}
home.lan               HTTP 200  {"port": 18104, "host": "home.lan", "path": "/"}
a.b.dev.home.lan       HTTP 403
evil.com               HTTP 403
```

- `cargo test --workspace`：**720 通过 / 0 失败**（含新增 `multiple_domains_share_one_listen_port` 端到端用例及 config/admin 的 12+ 条新单测）；`cargo clippy --workspace --all-targets -- -D warnings`：**0 警告**。

---

# 追加：应用内「域名级上游」（2026-11-09 修订）

## 澄清原始诉求

前一轮把需求理解成「域名转发页面/总览」，做出来的是控制台可视化 + 同端口多应用。
真正的诉求是 **一个应用内，多个域名各自映射到不同上游**：

```text
:65352  ← Host: apiproxy.niao.fun   → http://10.0.0.14:7863
        ← Host: apiproxy2.niao.fun  → http://10.0.0.14:7862
```

两个域名**同属一个应用**（同一套检测/限流/封禁/日志/证书策略），
只有回源目标不同。之前 `域名 → 应用 → 上游` 的模型做不到这点：
两个域名只能共用一个 `upstreams` 池。

## 实现

新增应用字段 `domain_upstreams`（`crates/config/src/model.rs`）：

```yaml
applications:
  - id: apiproxy
    name: "API 代理"
    domains:
      primary: "apiproxy.niao.fun"
      aliases: ["apiproxy2.niao.fun"]
    upstreams:                       # 应用默认上游（未单独列出的域名走这里）
      - addr: "http://10.0.0.14:7863"
    domain_upstreams:                # 域名级上游
      - domains: ["apiproxy.niao.fun"]
        upstreams: [{ addr: "http://10.0.0.14:7863" }]
      - domains: ["apiproxy2.niao.fun"]
        upstreams: [{ addr: "http://10.0.0.14:7862" }]
```

**优先级**：路由专属上游 > 域名级上游 > 应用默认上游。

## 落点

| 层 | 改动 |
|---|---|
| 配置模型 | `Application.domain_upstreams: Vec<DomainUpstream>`；`DomainUpstream { domains, upstreams }` |
| 域名匹配 | `crates/router/src/domain.rs` 新增 `DomainUpstreamMatcher`，与应用级匹配同一套优先级（精确 > 长后缀通配 > 正则） |
| 路由结果 | `Resolved.domain_upstream_index`，按 Host 在应用内部再选一次源站 |
| 上游池 | `AppPool.domain_upstreams`；`set_of_in()` 统一「路由 > 域名 > 默认」寻址，`select/select_retry/acquire/release/mark_*` 全部带 `domain_index` |
| 健康检查 | 域名级上游单独成池参与主动/被动检查；某域名源站挂了只影响该域名，不拖累默认上游 |
| 校验 | `validate_domain_upstreams()`：域名必须属于该应用（主域名/别名）、不能重复、上游非空；空上游给 warning 表示回落 |
| 管理面 | `validate_app` 同规则；控制台「转发规则」页新增「按域名指定上游」表格；`/api/vhosts` 每条域名显示自己的源站并标「专属源站」 |
| CLI | `homewaf route <yaml> <host> <path> --port 65352` 打印命中的域名级上游与实际源站；`validate` 的上游计数含域名级上游 |

## 验证

```text
$ homewaf validate configs/domain-upstreams.yaml
配置有效: configs/domain-upstreams.yaml
  应用 1 个 · 上游 3 个 · IP 组订阅 0 个 · 规则包订阅 0 个
  无警告

$ homewaf route configs/domain-upstreams.yaml apiproxy.niao.fun /v1/ping --port 65352
  域名级上游: #1 ← apiproxy.niao.fun
  上游1: http://10.0.0.14:7863 weight=1

$ homewaf route configs/domain-upstreams.yaml apiproxy2.niao.fun /v1/ping --port 65352
  域名级上游: #2 ← apiproxy2.niao.fun
  上游1: http://10.0.0.14:7862 weight=1
```

实跑（`serve --listen 127.0.0.1:65352`，上游 7863/7862 两个本地回显服务）：

```text
apiproxy.niao.fun        200 backend-7863
apiproxy2.niao.fun       200 backend-7862
apiproxy3.niao.fun       200 backend-7863   # 未配域名级上游 → 回落应用默认
evil.com                 403
```

自动化测试：
- `crates/cli/tests/e2e.rs::per_domain_upstreams_in_one_app`：真起进程，锁死上述 4 个结果。
- `crates/router`：`domain_upstream_selects_per_host` / `domain_upstream_wildcard_and_priority` / `empty_domain_upstream_falls_back_to_default`。
- `crates/proxy/src/upstream.rs`：`domain_upstreams_override_default_and_yield_to_route` / `domain_upstream_health_is_tracked_separately`。
- `crates/config`：4 条校验用例（合法、域名不属于应用、重复、空上游警告）。

## 与控制台的关系

「域名转发」页保留，但定位改为**只读总览**：它展示的是当前真正生效的
`客户端 → 端口 → Host/SNI → 应用 → 上游` 关系，域名级上游会在「上游」列
直接显示各自源站并标「专属源站」。配置入口在「防护应用 → 转发规则」。

## 控制台怎么配（本轮补齐的编辑入口）

域名映射的**配置入口在应用里**，总览页只负责看与跳转：

1. 侧栏「防护」→「防护应用」→ 点开目标应用（如 `apiproxy`）。
2. 「基本信息」页签：确认主域名，把要单独回源的域名都填进「别名域名」。
3. 「转发规则」页签：
   - 上半部分是**应用默认上游**（没单独配的域名走这里）；
   - 下半部分「按域名指定上游」表格：一行一个映射，
     域名列支持逗号分隔（可选已有域名，输入框带下拉），上游列写 `地址:端口`
     或 `http://地址:端口`，多上游用逗号分隔。
4. 点「保存」→ 立即热重载，`/api/vhosts` 与真实流量同步生效。

也可以从「域名转发」总览页直达：每个域名条目下都有「配置域名映射 →」，
点击会跳到该应用的「转发规则」页签。总览页里每条域名显示自己的源站，
配了域名级上游的会带「专属源站」标记。

截图：`docs/screenshots/domain-upstreams-editor.png`（编辑表格）、
`docs/screenshots/domain-vhosts-overview.png`（总览页）。

已验证的控制台闭环（无头浏览器实跑）：把 `apiproxy2.niao.fun` 的上游从
`:7862` 改成 `:7863` 保存 → `/api/vhosts` 立刻显示 7863；改回 7862 保存 →
真实请求 `Host: apiproxy2.niao.fun` 回到 `backend-7862`。

## 直接在「域名转发」页改（最新）

之前域名映射只能在「防护应用 → 转发规则」里改，用户反馈「看不到怎么转发」。
现在「域名转发」页本身就是**可编辑的转发规则表**：

```text
进来的域名              监听端口   归属应用    转发到（后端地址）        操作
apiproxy.niao.fun      65352     API 代理    10.0.0.14:7863          保存
apiproxy2.niao.fun     65352     API 代理    10.0.0.14:7862          保存 / 清除
apiproxy3.niao.fun     65352     API 代理    （空=跟随应用默认）        保存
```

- 每行「转发到」是可编辑输入框，填 `地址:端口` 或 `http://地址:端口`，点「保存」立即热重载生效。
- 清空后保存 = 删除该域名的专属源站，回落到应用默认上游（「清除」按钮同效）。
- 右上「+ 新增转发」弹窗：选应用 → 填域名（下拉只列该应用已有的主域名/别名）→ 填后端。
- 下面保留「按端口查看」，用于看 `:端口 → Host → 应用 → 上游 → 证书` 的全貌。

### 新增接口

`POST /api/vhosts/forward`

```json
{ "app_id": "apiproxy", "host": "apiproxy2.niao.fun", "upstream": "10.0.0.14:7862" }
```

`upstream` 为空字符串表示删除该域名的映射。服务端只改 `domain_upstreams`，
应用的其他配置（策略、证书、限流、路由、日志）原样不动；改完立刻
`reload_state_sync` 重建运行态，失败自动回滚到旧配置。

### 实跑验证（无头 Chrome + curl）

- 表格读到 3 行：`apiproxy.niao.fun → 7863`、`apiproxy2.niao.fun → 7862`、
  `apiproxy3.niao.fun → 空（跟随默认 7863）`
- 在表格里把 `apiproxy3.niao.fun` 改成 `127.0.0.1:7863` 点保存 →
  提示「已转发到 127.0.0.1:7863」，`curl -H 'Host: apiproxy3.niao.fun'` 返回 `backend-7863`
- 走接口把 `apiproxy3.niao.fun` 设为 `127.0.0.1:7862` → 立刻返回 `backend-7862`

截图：`docs/screenshots/domain-forward-table.png`、
`docs/screenshots/domain-forward-new.png`。

## 最终形态：转发规则页（运营可直接配）

侧栏「防护 → 转发规则」，一条规则 = 一个域名 + 它要转发到的上游。

```text
域名                  监听端口   转发到（上游）              归属应用              操作
apiproxy.niao.fun     65352     http://10.0.0.14:7863     apiproxy.niao.fun    保存 / 删除
apiproxy2.niao.fun    65352     http://10.0.0.14:7862     apiproxy2.niao.fun   保存 / 删除
```

### 运营操作

1. 点右上「+ 新增转发规则」
2. 填 **域名**（`apiproxy.niao.fun`）
3. 填 **转发到**（`10.0.0.14:7863`）
4. 监听端口可留空（跟随 80/443 全局监听），要指定就填 `65352`
5. 保存 —— 立即生效，**不需要先建应用、不需要加别名**

改上游：直接在表格那一行改「转发到」，点保存。
删规则：点「删除」，该域名不再被转发（自动回收后台应用）。

### 背后做了什么（运营不用关心）

- 域名还没被接管 → 自动建一个应用，`id` 由域名生成（`apiproxy.niao.fun` → `apiproxy-niao-fun`），
  域名作主域名，转发地址同时设为应用默认上游。
- 域名已属于某应用 → 只改该应用的这条域名映射，策略/证书/限流/路由原样保留。
- 删除时：应用只有这一个域名就删整个应用；还有别的域名就摘掉别名并清理它的专属上游。
- 所有写入都走 `validate_app` + `reload_state_sync`，失败自动回滚。

### 接口

```http
POST /api/vhosts/forward
{ "host": "apiproxy2.niao.fun", "upstream": "10.0.0.14:7862", "listen_ports": [65352] }

POST /api/vhosts/forward/delete
{ "host": "apiproxy2.niao.fun" }
```

### 实跑验证

空库（`applications: []`）直接加两条规则：

```text
POST {"host":"apiproxy.niao.fun","upstream":"127.0.0.1:7863"}  → created=true
POST {"host":"apiproxy2.niao.fun","upstream":"127.0.0.1:7862"} → created=true

apiproxy.niao.fun   → backend-7863
apiproxy2.niao.fun  → backend-7862
```

删除 `apiproxy2.niao.fun` → 接口返回 `app_deleted=true`，再请求该域名 403，
`/api/apps` 只剩 `apiproxy-niao-fun`。

页面 DOM 断言：导航「转发规则 2」、表头 `域名 / 监听端口 / 转发到（上游）/ 归属应用`、
弹窗字段 `域名 / 转发到 / 监听端口（可选）`。

截图：`docs/screenshots/forward-rules.png`、`docs/screenshots/forward-rules-new.png`。

## 收敛：只保留应用里的「按域名指定上游」（2026-11-10 修订）

侧边栏那个独立的「转发规则」页已**删除**——它和应用详情里的表格是同一份数据，
两个入口反而让人不知道以哪个为准。现在只有一个配置位置：

**防护应用 → 打开应用 → 转发规则页签**

上半部分「上游服务器（应用默认）」，下半部分「按域名指定上游」，两者字段完全对齐：

| 列 | 说明 |
|---|---|
| 域名（逗号分隔） | 该应用名下的域名，输入框带下拉，列出主域名与别名 |
| 地址 | 上游主机，如 `10.0.0.14` |
| 端口 | 上游端口，如 `7863` |
| 协议 | `http` / `https` / `ws` / `wss` / `grpc` |
| 删除 | 移除这条域名映射 |

说明：

- 历史配置里上游写成 `http://10.0.0.14:7863` 时，页面会自动拆成
  地址 `10.0.0.14` + 端口 `7863` + 协议 `http`，不会出现「地址里带协议」的重复。
- 一条规则挂多个上游（YAML 里配了负载均衡）时，第一个可在界面编辑，
  其余原样保留，保存时带回去，不会被界面悄悄丢掉。
- 侧边栏徽标（应用卡片上的「同端口 N 域」）仍然依赖 `GET /api/vhosts`，
  但该页不再作为配置入口。
- `POST /api/vhosts/forward`、`POST /api/vhosts/forward/delete` 保留为接口能力
  （便于脚本化 / 后续做批量导入），只是当前界面不再调用。

## 排版统一 + 代理效果测试（2026-11-10 晚）

### 排版

「转发规则」页签原来把两张表直接塞进 `fieldset` 栅格，列宽靠内容撑、两张表字段也不一致
（默认上游表地址列显示 `http://10.0.0.14:7863`，域名表却是拆开的）。现在：

- 三个带边框的分区：**应用默认上游** / **按域名转发** / **负载均衡与健康检查**，
  每区一个标题 + 一行说明，底部是「+ 添加…」按钮。
- 两张表共用 `.up-table` 样式与 `table-layout: fixed` + `colgroup`：
  默认表 `地址(自适应) / 端口 104 / 协议 96 / 权重 84 / 备份 64 / 最大连接 104 / 操作 72`，
  域名表 `域名 38% / 地址(自适应) / 端口 104 / 协议 96 / 操作 72`。
- 两张表的地址列都走 `splitUpstream()`：`http://10.0.0.14:7863` 显示成
  地址 `10.0.0.14` + 端口 `7863` + 协议 `http`，不再和协议列重复。
- 保存时用 `upstreamKey()`（地址+端口+协议）找回旧配置，权重/备份/最大连接不会因为
  addr 字符串变形而丢失。
- 空表给占位行，不再是一片空白。

DOM 断言：分区标题 3 个、无横向溢出、列宽 666/104/96/84/64/104/72 与
452/466/104/96/72，唯一「过窄」元素是复选框（13px，正常）。

### 代理效果测试

新增 3 条：

| 位置 | 用例 | 证明什么 |
|---|---|---|
| `crates/proxy/src/upstream.rs` | `domain_upstream_https_selects_tls_peer` | 域名映射选 `https` 时 `Selection.tls=true`、`sni=后端主机名`；默认上游仍是明文 |
| `crates/proxy/src/upstream.rs` | `domain_upstream_weight_and_backup_are_honored` | 域名维度下多上游的权重/备份照常生效，主上游全挂才切备份 |
| `crates/cli/tests/e2e.rs` | `per_domain_upstream_precedence_end_to_end` | 真起进程：`api.niao.fun→域名上游`、`api2.niao.fun→默认上游`、`/special→路由上游` |

加上原有的 `per_domain_upstreams_in_one_app`（两个域名两个上游体）与 router/pool 单测，
「这种代理有没有效果」在单测、集成、端到端三层都有锁。
