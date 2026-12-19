<div align="center">
  <img src="assets/icons/nfrp-icon-256.png" alt="NFrp Logo" width="120">
  <h1>NFrp</h1>
  <p><b>Rust 实现的内网穿透工具，兼容官方 frp 协议</b></p>
</div>

<!-- lang-switch -->
<p align="center">
  <a href="README.md">English</a> &nbsp;·&nbsp; <strong>简体中文</strong> &nbsp;·&nbsp; <a href="README.ja.md">日本語</a> &nbsp;·&nbsp; <a href="README.ru.md">Русский</a>
</p>
<!-- /lang-switch -->

<p align="center">
  <img src="https://img.shields.io/badge/version-0.7.11-blue" alt="Version">
  <img src="https://img.shields.io/badge/protocol-frp%20v1%20%2F%20v2-orange" alt="Protocol">
  <img src="https://img.shields.io/badge/platform-Windows%20%7C%20Linux-lightgrey" alt="Platform">
  <img src="https://img.shields.io/badge/license-Apache--2.0-green" alt="License">
</p>

<p align="center">
  <a href="https://crates.io/crates/nfrp-common"><img src="https://img.shields.io/crates/v/nfrp-common.svg?label=nfrp-common" alt="nfrp-common"></a>
  <a href="https://crates.io/crates/nfrp-server"><img src="https://img.shields.io/crates/v/nfrp-server.svg?label=nfrp-server" alt="nfrp-server"></a>
  <a href="https://crates.io/crates/nfrp-client"><img src="https://img.shields.io/crates/v/nfrp-client.svg?label=nfrp-client" alt="nfrp-client"></a>
  <a href="https://docs.rs/nfrp-common"><img src="https://docs.rs/nfrp-common/badge.svg" alt="docs.rs"></a>
</p>

---

NFrp 是 [fatedier/frp](https://github.com/fatedier/frp) 的 Rust 重实现，**完整兼容官方 wire protocol v1 与 v2**，可与官方 `frps` / `frpc`（v0.72.1 实测）直接互通，第三方 frp 平台下发的配置也能直接用。

默认走 **v1**，与官方 frp 的默认值一致 —— 所以官方客户端 / 服务端**不需要改任何配置**就能连上。

资源占用很小，但随负载变化：在一台 WSL2 基准主机（32 逻辑 CPU）上，未接入客户端的
空载服务端常驻内存约 3.5 MB（3,528 KiB）；接入 nfrp-client 并配置 100 条隧道后为
7.4~11.5 MiB。同机官方 frps 0.72.1 空载 17.6 MiB、100 条隧道 21.2~24.3 MiB
（对照臂使用 nfrp-client），即低 2.1~5.1 倍，而不是一个数量级。这些是 round-11 在
`493e35d` 上的测量结果，Round 26 之后尚未重跑；单文件部署，无运行时依赖。
测量方法与口径见 [QUALITY.md](QUALITY.md)。

另有一层可选的扩展协议 **NLink v1**（QUIC 传输与连接迁移、断线续传、零信任身份、
细粒度限流、端口敲门等），**默认关闭**，开启后仍是双方可协商、可回退的，
对官方 frp 零影响。见下方[「NLink v1」](#nlink-v1可协商的扩展层默认关闭)。

> **完整文档**：<https://nu0vo1212.github.io/Rust-Frp/>
> 涵盖安装、配置参考（含 v0.72.1 新增项）、八种代理类型、线协议（v1 / v2）详解、ACL / RBAC、审计日志、HTTP API 与安全修复史。
> 源文件在 [`docs/`](docs/)，本地预览：`python -m http.server -d docs 8899`
>
> **质量与发版**：[QUALITY.md](QUALITY.md) —— 测试分布、CI 矩阵、依赖安全做到哪一步、
> 发版闸门与人工核对清单。

## 安装

### 方式一：crates.io（推荐 Rust 用户）

三个 crate 都已发布，也可以直接依赖协议库而**不跑穿透服务**：

```bash
# 装两个可执行文件
cargo install nfrp-server nfrp-client
```

```toml
# 或者：只把协议 / 配置 / 加密当库用
[dependencies]
nfrp-common = "0.7"
```

| crate | 用途 | 链接 |
|---|---|---|
| **nfrp-common** | 协议、配置、加密、ACL/RBAC、日志、传输层抽象 | [crates.io](https://crates.io/crates/nfrp-common) · [docs.rs](https://docs.rs/nfrp-common) |
| **nfrp-server** | 服务端可执行文件（等价官方 `frps`） | [crates.io](https://crates.io/crates/nfrp-server) |
| **nfrp-client** | 客户端可执行文件（等价官方 `frpc`） | [crates.io](https://crates.io/crates/nfrp-client) |

> **关于版本号**：crates.io 上的版本与本页 Release 的版本**相互独立**。
> 例如 Release 为 `v0.6.1` 时，crates.io 上可能是 `0.6.2` ——
> 因为 crates.io 不允许重发同一版本号（修个 README 也得升版本）。
> **看代码功能以 Release 为准**；`cargo install` 拿到的始终是该 crate 的最新发布版。
>
> ★ **`cargo install` 拿到的二进制与 Release 里的同版本二进制不是同一次构建。**
> 以 `0.6.6` 为例：crates.io 上的 0.6.6 是在 Release 之前打的，之后又改了几处
> 才发出 `v0.6.6` 的包（版本号已占用，不能再发一次）。因此
> **`cargo install nfrp-server@0.6.6` 与 Release 包里的 `frps` 行为可能不同**。
> 要可复现、可对照 issue 的产物，请用[方式二：下载二进制](#方式二下载二进制)。
> 实际没有做到：`0.7.8` 与 `0.7.10` 只发了 GitHub Release，crates.io 仍停在
> `0.7.7`，因为当时拿不到发布令牌。所以 MIPS 包以及 `0.7.7` 之后的任何内容，
> 都请用[方式二：下载二进制](#方式二下载二进制)。

`nfrp-common` 的模块导览：

| 需求 | 从哪里入手 |
|---|---|
| 读/写 frp 的 TOML 配置（含字段名兼容） | `config` · `frp_config` |
| 读老式 `frpc.ini` / `frps.ini` | `frp_legacy` |
| 自己实现 frp 客户端或服务端 | `frp` · `frp::msg` |
| 只做加密（AEAD / v1 CFB） | `frp::crypto` · `frp::v1` · `frp::tls` |
| HTTP 请求解析 / 转发（无 Web 框架） | `http1` · `http_relay` |
| IP 白黑名单 / RBAC / 审计 | `security` |
| 日志按天轮转 | `logfile` |
| PROXY protocol v1/v2 | `proxy_protocol` |
| KCP / QUIC / WebSocket 传输 | `frp::kcp` · `frp::quic` · `ws` |

### 方式二：下载二进制

从 [Releases](https://github.com/Nu0vo1212/Rust-Frp/releases) 取对应平台的包
（Windows / Linux amd64 / Linux arm64 / Android，另附源码包）。

## 功能特性

### 代理类型

八种，与官方 frp 的类型清单完全一致：

| 类型 | 说明 |
|---|---|
| `tcp` | 最常用的端口转发 |
| `udp` | UDP 转发，每个代理只占一条工作连接，靠访客地址区分会话 |
| `http` | 按域名路由，支持 `locations` 前缀、Basic Auth、Host 改写、自定义请求/响应头 |
| `https` | 只嗅探 ClientHello 的 SNI 做路由，不终止 TLS，证书仍由内网服务提供 |
| `tcpmux` | HTTP CONNECT 复用，多条代理共用一个服务端端口，支持 `routeByHTTPUser` 二级路由 |
| `stcp` | 私密隧道，服务端不开公网端口，`secret_key` 校验 + `allow_users` 白名单 |
| `sudp` | 与 stcp 同一套鉴权，数据面为 UDP，同样不占公网端口 |
| `xtcp` | UDP 打洞 + QUIC / KCP 直连，数据不经服务端；打不通自动回退中继。v0.5.8 起 P2P 握手加两层校验（provider 回**派生应答口令** + 服务端把牵线 HELLO 绑定到控制连接来源 IP） |

### 传输层

- frp v1 / v2 双线协议，默认 v1，可用 `transport.wireProtocol = "v2"` 显式启用
- QUIC 传输（`transport_protocol = "quic"`）：1-RTT 握手、流级多路复用
- KCP 弱网通道：既可作为 xtcp 直连通道，也可作为独立传输协议（`kcp_bind_port`）
- yamux 多路复用（`transport.tcpMux`），控制连接与工作连接复用一条 TCP
- TLS 加密（`transport.tls`），含官方自定义首字节伪装；服务端默认自动生成自签名证书，也支持 `certFile` / `keyFile` 自定义证书，以及 `trustedCaFile` 开启客户端证书（mTLS）；客户端可配 `certFile` / `keyFile` 出示身份
- WebSocket / WSS（`websocket = true`），同一端口按路径自动识别，可穿透只放行 HTTP 的防火墙
- HTTP Upgrade 传输（`transport.protocol = "http-upgrade"` / `http-upgrade-tls`）：HTTP `101` 之后直接跑裸二进制流，不加 WebSocket 帧；`Upgrade` 可发 `frp` 或伪装成 `websocket`，路径与令牌通过 `[transport.httpUpgrade]` 配置。**NFrp 专属：** 官方 frp v0.72.1 会拒绝 `transport.protocol = "http-upgrade"` 和 `[transport.httpUpgrade]`，两端都必须是 NFrp。`http-upgrade` 仍遵守 `transport.tls.enable`（默认 `true`）：明文需设 `enable = false`，`http-upgrade-tls` 则强制 TLS。
- Proxy Protocol v1 / v2，把真实客户端 IP 透传给 Nginx / HAProxy / 后端应用

### Windows HTTP.sys 内核态 offload（默认开启）

**NFrp 专属扩展：** 官方 frp v0.72.1 会把 `[httpSys]` 当作未知字段拒绝。
Windows 上 frps 默认用内核 **HTTP.sys** 承载高流量 HTTP 面：

- vhost HTTP / HTTPS（`vhostHTTPPort` / `vhostHTTPSPort`；由 HTTP.sys 终止 TLS，再按普通 `http` vhost 路由）
- `websocket` / `wss` 与 `http-upgrade` / `http-upgrade-tls` 传输，**前提是客户端连到 HTTP.sys URL 前缀**（通常是 `vhostHTTPPort` / `vhostHTTPSPort`，或显式 `httpUrlPrefixes` / `httpsUrlPrefixes`），含自定义路径及 `Upgrade: frp` / `Upgrade: websocket` 两种令牌；客户端仍连裸 `bindPort` 时走原有 raw 主监听
  在 `https://` 前缀上 HTTP.sys 先终止 TLS，因此应使用 `wss`（或 `http-upgrade-tls`）；明文 `websocket` / `http-upgrade` 只匹配 `http://` 前缀。
- 纯 HTTP 的 `webServer`（面板/API/pprof）与 `metricsServer`；配了 `webServer.tls` / `metricsServer.tls` 的管理监听仍走 raw rustls（HTTP.sys 不会加载 `certFile` / `keyFile`）

```toml
[httpSys]
enable = true                         # Windows 默认；false 关闭 offload，回到 raw listener
httpUrlPrefixes = ["http://+:80/"]    # 可选；不写则从 vhostHTTPPort 推导
httpsUrlPrefixes = ["https://+:443/"] # 可选；需要已有 HTTP.sys SSL 证书绑定
```

- 不写前缀列表时，按 `vhostHTTPPort` / `vhostHTTPSPort` 与生效的代理绑定地址（优先 `proxyBindAddr`，未设为 `bindAddr`）推导：`127.0.0.1` 只绑回环，`0.0.0.0` 才用 `+`；HTTPS 仅在 HTTP.sys SSL 绑定覆盖**所有**推导前缀 host（精确 IP / 通配 IP / `localhost`，与 `netsh http show sslcert` 对齐）时自动接管；只有其他主机名的绑定则保留 raw SNI listener。
- HTTPS 证书需导入 `LocalMachine\My` 并通过 HTTP.sys 的 `netsh http add sslcert` 绑定（`hostnameport=` 用于命名 vhost，`ipport=` 用于地址/端口；填真实 SHA-1 指纹与稳定的 app GUID）；用 `netsh http show sslcert` 查看现有绑定。非管理员使用通配符 `+` 前缀前需先加 URL ACL（或以管理员运行）：
  ```powershell
  netsh http add urlacl url=http://+:80/ user=DOMAIN\User
  netsh http add sslcert hostnameport=example.com:443 certhash=<SHA1-thumbprint> appid={00000000-0000-0000-0000-000000000000}
  netsh http show sslcert
  ```
  NFrp 不写 Windows 证书存储 / Root store。
- URL ACL / 证书 / 绑定失败会打 warning，并在该端口存在 raw vhost/管理监听时回退 raw；只存在于显式 `httpUrlPrefixes` 的端口没有 raw 回退。非管理员在 Windows 上若未加 URL ACL 不能绑通配 `+`，因此常见非管理员方案是显式回环前缀。`enable = false` 可完全关闭；非 Windows 平台静默忽略此段。
- 已知 HTTP.sys 限制：除 `100` / `101` 外的 interim response（如 `103 Early Hints`）会被丢弃；HTTP.sys 不支持 HTTP/2 WebSocket（RFC 8441，走 HTTP/1.1 Upgrade；raw h2c 支持）；vhost HTTP `CONNECT` 的 authority-form 会被 HTTP.sys 在进入应用前拒绝，origin-form 虽进 handler 但无法承载隧道（桥回 501；需要 raw CONNECT 请关闭 offload）；chunked 请求的 trailers 不转发（响应 trailers 保留）；`Host` 末尾带点会被 HTTP.sys 自己回 400；HTTP.sys 前缀上的 WS/http-upgrade 精确路径会遮蔽同路径的 `http` 路由（带 query 或非 GET 仍走 vhost）。纯 HTTP 管理监听在无 body 且无 `Content-Length` 的 `POST` 上会由 HTTP.sys 回 411（请带 `Content-Length: 0`；官方 curl 示例可能省略）。`vhostHTTPSPort` 被接管后 TLS 在 HTTP.sys 终止，该端口上的 `https` SNI 透传代理不再生效，且绑定证书必须覆盖所有 vhost 域名。`vhostHTTPPort == bindPort`（主端口复用）继续走 raw。正常 Ctrl+C 关闭会对在途 HTTP.sys 请求最多 drain 5 秒再强制关闭（启动早期错误仍立即取消）。

### 客户端插件

官方 9 种全部实现：`http_proxy` / `socks5` / `static_file` / `unix_domain_socket` / `http2http` / `http2https` / `https2http` / `https2https` / `tls2raw`。frpc 本身即可作为正向代理、静态站点或 TLS 终结器。

### 安全与访问控制

- OIDC 认证（`auth.method = "oidc"`），对接 Keycloak / Google / Azure AD 等任意标准 IdP；客户端走 Client Credentials Grant，服务端验签 JWKS（RS256 / PS256 / ES256）
- RBAC 角色权限表（`[[roles]]`），按序匹配 + `deny_unknown` / `default_role` 兜底
- IP 白 / 黑名单（`[acl]`），CIDR 语法，`deny` 优先；**v0.5.9 起铺满全部数据面入口**（TCP / UDP 代理、vhost、VNet、xtcp 牵线、管理面板）
- 审计日志（`[audit]`），JSONL 追加写 + 内存环形缓冲；关闭时零开销。**v0.5.9 起支持 `maxFileMB` 轮转**（默认 64，单份 `.1` 备份）
- 凭据比较统一走常量时间；HTTP 转发做逐跳头剥离、`Host` 规范化、CL+TE 走私拒绝
- 面板与客户端本地界面**绑非回环地址却没有凭据时拒绝启动**（逃生开关 `allow_insecure_dashboard` / `allowInsecureRemote`）

安全修复史（第一 ~ 第十七轮，覆盖到 v0.6.6）已整合为一份文档（按日期编排、各轮原文完整收录）：

**[SECURITY-ALL-FIXES.md](SECURITY-ALL-FIXES.md)** —— 第一 ~ 第十七轮，2026-10-04 至 2026-10-26

各轮原始报告已合并进该文件，仓库中不再保留独立的 `SECURITY-FIXES-ROUND*.md`；
总文档里每一轮都标了日期与结论，并保留「实测复现 / 修复方式 / 回归测试」。之后的变更见 [CHANGELOG.md](CHANGELOG.md)。

### 运维与调度

- group 负载均衡：同 `group` 的多个代理共享一个 `remote_port`，按最小连接数分摊
- 健康检查：`tcp` / `http` 探测，连续失败自动摘除后端，恢复后自动回归
- 带宽限流：每个代理可配 `bandwidth_limit`（如 `1MB`），令牌桶精确限速
- 资源上限：客户端数 / 代理数 / 转发连接数 / 待处理队列，五个维度全部可限并计入指标
- 端口白名单：`allowPorts` + `maxPortsPerClient`
- 日志落盘与轮转：`log.to` + `log.maxDays`，按天切分与清理
- 客户端 Store 持久化：动态添加的代理落盘，重启自动恢复
- Windows 服务（SCM）：内置 `service install/uninstall/start/stop/pause/continue/status`，以 NETWORK SERVICE 运行（[说明](#windows-service-scm)）
- 配置热重载：改 `log_level` / 面板密码无需重启

### 可观测性与管理

- 内置 Web 面板 + Prometheus `/metrics`（需配 `enablePrometheus = true`，默认关闭）+ 免鉴权健康检查端点，支持 Basic Auth
- 面板可直接增删代理、踢掉客户端，无需改配置重启
- Dashboard API v2（`/api/v2/*`）：统一错误信封 + 分页 + 稳定排序；v1 接口行为不变
- 客户端本地 Web UI / API（`[webServer] port = 7400`）：查看隧道 / 连接 / 流量，并可增删代理
- CPU profile：`pprofEnable = true` 后，服务端面板与客户端本地 Web 都提供 Go 兼容的 `/debug/pprof/*` 端点：`profile` 默认 **30 秒**；正数等待最多 300 秒，Go 1.26 风格 `int64` duration 溢出立即结束（raw 监听零字节断开；HTTP.sys 返回 200 空 body）。64 位 Unix x86_64/aarch64 原生采样，其他平台（含 Windows）返回结构合法的合成 pprof（200）；`trace` 返回结构合法的合成 Go 1.26 execution trace v2（200，`go tool trace` 可打开）；`heap` / `allocs` / `goroutine` / `block` / `mutex` / `threadcreate` 返回合法合成 pprof。长等待 pprof 请求共用独立的 16 槽闸门，满时回 503。`webServer` 的 pprof 匿名免鉴权，`metricsServer` 的 pprof 需其 Basic Auth。
- SSH 隧道网关（`sshTunnelGateway`）：服务端内嵌 SSH 服务器，OpenSSH 的
  `ssh -R` 可直接注册 `tcp` / `http` / `https` / `tcpmux` / `stcp` 代理，
  数据面复用普通工作连接；`authorizedKeysFile` 非空时只接受文件内公钥，
  公钥注释就是 frp 用户名
- HTTP 插件（`httpPlugins`）：服务端在 `Login` / `NewProxy` / `CloseProxy` /
  `Ping` / `NewWorkConn` / `NewUserConn` 时回调外部 HTTP 服务，支持拒绝、
  改写登录内容和代理名/metas；每次请求 10 秒超时

### NLink v1：可协商的扩展层（默认关闭）

标准 frp 协议把传输、会话、鉴权、调度都固定死了。有些需求不是"实现得不好"，
而是**协议里没有承载位置**——比如连接迁移需要传输层有独立的连接标识，而 frp 是
在 TCP/TLS 之上套 yamux，这个位置不存在。

NLink 就是在标准 frp 线协议之上叠的一层扩展，两条铁律贯穿始终：

1. **标准帧一个字节都不动** —— 扩展走独立命名空间，官方 frp 永远看不到这些字节；
2. **没协商成功就当它不存在** —— 任何一端不支持，行为与 0.6.x 完全一致。

**零额外往返。** 客户端把能力声明搭车在第一条消息之前（`NFRPLNK1` preamble），
服务端把确认结果搭车在本就要发的 `LoginResp._nlink` 上带回。识别只依赖首字节
——`NFRPLNK1`、`FRP\0\x02\r\n`、`{` 三者互不重叠，不会误判。

| 能力 | 说明 |
|---|---|
| QUIC 传输与连接迁移 | 独立 ALPN `nfrp-nlink`，与标准 QUIC 分桶互不串味 |
| 断线续传 | 进程级 `ConnectionId` 不变，服务端把代理监听器 / 端口 / vhost 路由原样保留 `resume_ttl` 秒 |
| 零信任身份 | 每条工作连接带 `v1.<exp>.<hmac>` 令牌，绑定 `run_id + user + 过期时间` |
| 细粒度限流 | 按「用户 × 代理」的令牌桶，支持突发 |
| 端口敲门 | 端口默认不可见，敲对序列后按 IP 临时放行 |
| 批量工作连接 | 一条 `BatchReq` 换 N 条连接，省掉逐条往返 |
| 端到端 trace | 控制连接与数据面共享同一个 trace id |

**默认关闭**，两端都要显式开：

```toml
# frps.toml
[nlink]
enable = true
quic_listen = "0.0.0.0:7000"   # 留空 = 不开 QUIC
resume_ttl = 30
```

```toml
# frpc.toml
[nlink]
enable = true
resume = true
quic = true
```

**与官方 frp 共存**：官方 frps 不认 preamble，会把它当 v1 消息头报错。客户端捕获
这种失败后**自动回退标准模式并只重试一次**，日志留一行 warn，隧道照常工作。

| 组合 | 行为 |
|---|---|
| NFrp × NFrp | 按协商结果启用 |
| NFrp × 官方 frp | 回退标准模式，功能降级但**不影响连通** |
| 官方 × 官方 | 完全不受影响 |

编译期用 `--no-default-features` 可把扩展字段整个摘掉，此时报文与 0.6.x 逐字节一致。

> 握手时序图、TLV 帧格式、各能力的承载方式、兼容性矩阵与设计约束，见
> [文档站 NLink 页](https://nu0vo1212.github.io/Rust-Frp/#/nlink)。


### 工程质量

2970 个自动化测试，含真实 QUIC 栈握手、端到端集成、官方抓包密文解密回归；
`cargo audit` 0 条漏洞、1 条允许的 unmaintained 警告（chrono 0.4.45，上游无修复
版本，详见 QUALITY.md）；CI 发布产物附 `SHA256SUMS`、CycloneDX SBOM 和逐文件的
cosign keyless `.bundle` 签名（可选的 `release.py` Ed25519 签名为手动/遗留路径）。
仓库内有 6 个可复现的 `cargo-fuzz` target（`config_toml`、`http_head`、`frp_v1_frame`、
`frp_v2_frame`、`cidr`、`proxy_protocol`），CI 每轮每个跑 60 秒，失败时上传崩溃产物。

测试分布、CI 矩阵、依赖安全做到哪一步、发版闸门与人工核对清单，
统一放在 **[QUALITY.md](QUALITY.md)**。

## 快速开始

### 构建

```bash
cargo build --release
# 产物：<target_directory>/release/nfrp-server（frps）、<target_directory>/release/nfrp-client（frpc）
# target_directory 以 `cargo metadata` 为准：设了 CARGO_TARGET_DIR 或本机
# `.cargo/config.toml` 时，产物就不在 ./target 下
```

需要 Rust 1.89+。Windows 用 MSVC toolchain。

也可以直接下载发布包，包内二进制名为 `frps` / `frpc`（与官方一致）。

### 服务端（公网机器）

```toml
# frps.toml
bind_addr = "0.0.0.0"
bind_port = 7000
token = "换成一个足够随机的口令"

# 可选：xtcp 真 P2P 的牵线端口（需放行 UDP）
p2p_port = 7002

# 可选：内置面板（另可配 enablePrometheus = true 打开 /metrics）
dashboard_port = 7500
dashboard_user = "admin"
dashboard_pwd = "换成一个强口令"

# Windows（NFrp 专属，默认开启）：HTTP.sys 内核 offload；承载 vhost HTTP/HTTPS、升级传输、纯 HTTP 面板/指标
# [httpSys]
# enable = true
# httpUrlPrefixes = ["http://+:8080/"]
# httpsUrlPrefixes = ["https://+:8443/"]
```

```bash
./nfrp-server -c frps.toml
# 生成内置的示例配置：
./nfrp-server --gen-config frps.toml
```

### 客户端（内网机器）

```toml
# frpc.toml
server_addr = "your.server.com"
server_port = 7000
token = "与服务端一致的口令"

[[proxies]]
name = "ssh"
type = "tcp"
local_addr = "127.0.0.1:22"
remote_port = 6000

# 可选：NFrp 专属的 HTTP 传输，101 之后直接跑裸字节流。
# 明文需设 [transport.tls] enable = false（默认 true）；http-upgrade-tls 强制 TLS；
# 服务端也必须是 NFrp。
# [transport]
# protocol = "http-upgrade"       # 或 http-upgrade-tls
# [transport.httpUpgrade]
# path = "/~!frp-upgrade"
# upgrade = "frp"                 # 或 "websocket" 伪装
```

```bash
./nfrp-client -c frpc.toml
```

之后 `your.server.com:6000` 即映射到内网机器的 22 端口。

### 与官方 frp 互通

NFrp 可运行在官方 frp 的任一侧，双向实测通过：

| 服务端 | 客户端 | 状态 |
|---|---|---|
| nfrp frps | 官方 frpc（tcpMux on/off、TLS on、各类代理） | 通过 |
| 官方 frps | nfrp frpc（tcp_mux on/off、TLS on、各类代理） | 通过 |
| nfrp frps | 官方 frpc（stcp 提供者 / 访客） | 通过 |

**兼容标识不可更改**：`frpc -v` 仍输出裸 `0.72.1`，线协议魔术字与版本串、包内 `frps` / `frpc` 命名全部保持。改动这三样会立刻破坏与官方 frp 及第三方平台的互通。

<a id="windows-service-scm"></a>

## Windows 服务（SCM）

在 Windows 上，两个二进制都可以注册为 Windows 服务，由服务控制管理器（SCM）
托管。这是 NFrp 的扩展（官方 frp v0.72.1 没有内置服务安装器），也是**仅 Windows
构建提供的内置能力**：`service` 子命令只存在于 Windows 版本；Linux / macOS 构建
既不编译 SCM 代码，也不识别该子命令。Linux 同样没有内置安装器——可手动使用
仓库内的示例 systemd 单元 [`packaging/systemd/`](packaging/systemd/)，或发行版
自己的服务管理器。

`install`、`uninstall` 与 SCM 控制动作需要在**提升权限的 PowerShell**（开始
菜单 → “终端(管理员)”；接受 UAC 提示）中执行。这些命令不会自己提权；没有
管理员权限时安装会报拒绝访问。`status` 是只读查询（与 `sc.exe query` /
`Get-Service` 同类），不需要提权。安装后的服务以
**`NT AUTHORITY\NETWORK SERVICE`** 身份运行——低权限账户，不是 LocalSystem，
也不是你的交互用户；它没有管理员令牌，不能自行提权。除非确实需要并接受更大的
影响面，否则不要把它改成 LocalSystem。

`nfrp-server service ...` 与 `nfrp-client service ...` 的动作一致。`install`
必须显式给出服务名与配置文件路径；其它动作接受 `--name`（默认 `nfrp-server` /
`nfrp-client`），所有动作应使用同一个名字：

| 动作 | 作用 |
|---|---|
| `service install --name NAME -c PATH` | 注册服务（需要管理员）。`--name` 与 `-c/--config` 必填——`install` 没有默认服务名，也不会回落默认配置文件。 |
| `service uninstall [--name NAME]` | 删除服务注册（需要管理员）。 |
| `service start [--name NAME]` / `service stop [--name NAME]` | 通过 SCM 启动 / 停止服务。 |
| `service pause [--name NAME]` / `service continue [--name NAME]` | 通过 SCM 暂停 / 继续运行中的服务（语义见下文）。 |
| `service status [--name NAME]` | 打印 SCM 状态、PID（以及非零时的退出码）；只读。 |
| `service run [--name NAME] [-c PATH]` | 由 SCM 拉起的服务主体，一般不需要手动执行。 |

`install` 的选项：`--display-name TEXT`、`--description TEXT` 与
`--start-type auto|demand|disabled`（默认 `auto`；别名 `automatic` / `manual` /
`disable`）。显示名/描述不填时默认是 `NFrp Server` / `NFrp Client` 及对应简短
描述。`-c` / `--config` 必须指向一个已存在的文件，安装时会记录其绝对路径。
`service run` 为手动调试保留默认值：`--name` 默认 `nfrp-server` /
`nfrp-client`，配置按子命令 `-c` → 顶层 `-c` → 当前目录 `server.toml` /
`client.toml` 的顺序回落。

### 安装、查看与卸载

```powershell
# 管理员 PowerShell（以管理员身份运行）。把配置放在服务账户可读的位置，
# 例如 C:\ProgramData\nfrp（权限见下文）。
nfrp-server service install --name nfrp-server -c C:\ProgramData\nfrp\frps.toml
nfrp-client service install --name nfrp-client -c C:\ProgramData\nfrp\frpc.toml

# 自定义显示名、描述与启动类型：
nfrp-client service install `
  --name nfrp-client-lab `
  --display-name "NFrp client (lab)" `
  --description "Tunnel from the lab network" `
  --start-type demand `
  -c C:\ProgramData\nfrp\frpc-lab.toml

nfrp-server service status
Get-Service nfrp-server
sc.exe query nfrp-server
sc.exe qc nfrp-server          # 二进制路径、启动类型、运行账户

nfrp-server service start
nfrp-server service pause
nfrp-server service continue
nfrp-server service stop

nfrp-server service uninstall
```

PowerShell 里的 `sc` 是 `Set-Content` 的别名；请写 `sc.exe`（或在 `cmd.exe` 里
用 `sc`）。`Get-Service nfrp-server` 显示状态（`Running` / `Stopped` /
`Paused`）；`sc.exe query nfrp-server` 输出 `STATE : 4 RUNNING`（暂停时是
`STATE : 7 PAUSED`）。`--start-type auto`（默认）开机自启；`demand` 需要开机
后显式 `start`；`disabled` 会禁止启动，直到你改回其它类型。要禁用一个已安装的
服务，运行 `Set-Service <name> -StartupType Disabled` 或 `sc.exe config <name> start= disabled`（`start=` 后要有空格）。`service start` / `service stop` 都经过
SCM，与 `Start-Service` / `Stop-Service` 或 `sc.exe start` / `sc.exe stop` 等价。
`service start` 在 SCM 报告 `RUNNING` 且短暂的（300 ms）稳定复核没有发现服务退出
时才会成功返回；服务在解析配置、绑定监听器之前就会上报 `RUNNING`，所以配置 /
绑定错误可能紧接着表现为 `STOPPED` 和非零退出码。若服务没有保持运行，请查看
`service status`。

服务接受 SCM 的 `STOP`、`SHUTDOWN`、`PAUSE` / `CONTINUE` 与 `INTERROGATE`
（`sc.exe interrogate nfrp-server`）；`PARAMCHANGE` 会被确认但不会重载配置。

SCM 实际拉起的命令是：

```text
"C:\path\to\nfrp-server.exe" service run --name "nfrp-server" --config "C:\ProgramData\nfrp\frps.toml"
```

记录的配置路径是规范化绝对路径（Windows 上通常带 `\\?\` 前缀），`sc.exe qc`
里也会以这种形式显示。

`service run` 会把工作目录切到配置文件所在目录，然后走与控制台二进制完全相同的
主循环——因此配置里的相对证书、日志、store 与 include 路径都相对该目录，而不是
`C:\Windows\System32`。安装器会为可执行文件路径和每个参数加引号。

`service stop` 走与 Ctrl+C 相同的关闭路径。服务端对在途 raw TCP / vhost / HTTP.sys
工作最多排空 5 秒（best effort）；客户端会直接中止控制会话，不做排空。普通
`service stop` 时，SCM 包装层最多等 10 秒让应用结束；系统关机
（`SERVICE_CONTROL_SHUTDOWN`）时改用更短的 4 秒宽限期，因为
`WaitToKillServiceTimeout` 常见为 5 秒。仍未结束就 abort 应用 future，并以
服务特定退出码 3 上报 `STOPPED`。从服务管理器或 `Stop-Service` 停止也走
同一条路径。

同名服务已存在时 `install` 会失败；请先 `service stop` 再 `service uninstall`，
或换一个 `--name`。升级时先停止服务、替换可执行文件，再启动；如果可执行文件或
配置文件移动过，请卸载后重装，以便更新安装时记录的路径。`uninstall` 只删除服务
注册——不会删除配置、日志、证书或可执行文件，也不会删除安装时加到配置 /
可执行文件上的 allow ACE。若有其它句柄仍打开（例如服务管理器
或 `sc.exe` 窗口），Windows 可能把刚删除的服务保持在**标记为删除**状态，此时
同名重装会报 `ERROR_SERVICE_MARKED_FOR_DELETE`（1072）；关掉这些窗口后重试，
仍然不行就重启。`uninstall` 会先请求停止运行中的服务，并最多轮询 30 秒等待
`STOPPED`，再删除服务注册并最多等 5 秒确认其消失；若有其它句柄仍打开，它会在
等待后返回成功，服务仍可能处于标记为删除状态，直到其它句柄关闭。`sc.exe delete`
（或在服务处于异常状态时卸载）也可能让服务在进程退出前一直处于标记为删除状态。
SCM 只按名字识别服务：`uninstall --name X` 会停止并删除注册在 `X` 下的任何服务，
不会校验它由哪个二进制安装。请使用唯一的名字；不确定时先 `sc.exe qc X`。
编辑配置文件不是 SCM 事件：请使用二进制自身的热重载（例如 `nfrp-client reload` 或
面板，若已启用），或 `service stop` 后再 `service start`。SCM 的 `PARAMCHANGE`
只会被确认，不会重载配置；更改注册的配置路径需要卸载后重装。

### 暂停与继续

`service pause` 通过 SCM 暂停运行中的服务；`service continue` 恢复。暂停**不是**
全局冻结流量，而且在两个二进制上的含义不同：

| | `nfrp-server service pause` | `nfrp-client service pause` |
|---|---|---|
| 已有隧道 | 继续转发：已建立的控制连接 / 工作连接、QUIC / KCP 会话与 relay 任务不会被打断。 | 控制会话会被中止，但已建立的工作连接 relay 与已打开的 visitor 连接会继续运行到它们关闭。暂停会话的 P2P tunnel-manager 缓存会被清除；在途 P2P 任务不会被中止。 |
| 新的主协议连接 | 等待：TCP 主端口 accept 循环，以及 QUIC、KCP 监听器都被暂停；新登录——以及 `tcpMux = false` 时新拨的 TCP 工作连接——在 `continue` 前不会被分发。暂停前刚完成 TCP 握手或刚到达监听器的连接会先保留，`continue` 后再分发。 | 新的 visitor 连接会等待下一次控制会话；在 `continue` 前不会新建控制会话或工作连接。 |
| 其它监听器 | 独立的 vhost HTTP/HTTPS 端口、面板 / metrics、SSH 网关以及 P2P / VNet 监听器仍会接受新连接。 | visitor 监听保持绑定；新的本地连接等待 `continue`。 |
| `continue` | 立即重新打开主端口 accept 闸门。 | 清除暂停并立即重连，跳过剩余的退避时间。 |
| 暂停期间 | `stop` / 关机仍然生效。 | `stop` / 关机仍然生效；已有 relay 继续运行；暂停期间不重连，也不消耗重连退避。 |

`service pause` 在 SCM 报告暂停状态后返回；此时 `sc.exe query <name>` 显示
`PAUSED`，`service status` 以小写状态名显示（`running` / `paused` / `stopped`
等，例如 `服务「nfrp-server」状态：paused`）。被暂停的服务端仍会服务独立的
vhost 等主协议入口之外的监听器——要完全安静请用 `service stop`。默认
`tcpMux = true` 时，新的工作流复用已有控制连接上的 yamux 流，不会被主端口
闸门延迟。对客户端而言，暂停不是对已打开 relay 的流量冻结：它们可以继续运行到
连接关闭，而新的 visitor 连接会等待下一次会话。

**客户端启动重试。** 若客户端服务在网络就绪前启动，连接失败（网络 / 代理 / KCP
未就绪）不会退出，首次登录会按 1、2、4、8、10、10… 秒退避重试（上限 10 秒）。
服务端明确拒绝登录时，`loginFailExit = true`（默认）仍会退出，
`loginFailExit = false` 则继续重试。无变化的 reload 不再重置剩余退避时间。

### 服务账户与权限

服务以 **`NT AUTHORITY\NETWORK SERVICE`**（SCM 账户名 `NT AUTHORITY\NetworkService`，
SID `S-1-5-20`）身份运行，没有管理员权限。它使用自己的用户配置
（`C:\Windows\ServiceProfiles\NetworkService`），不是你的用户配置，也不共享你的
用户证书存储。

**可执行文件及其目录应由管理员控制。** `install` 只授予 NETWORK SERVICE 对可执行
文件的读 / 执行，并不检查谁可以写它；能替换该文件的本地非管理员用户就能以
NETWORK SERVICE 身份执行代码。请把二进制放在管理员控制的目录（例如
`C:\Program Files\NFrp`，或写入权限受限的 `C:\ProgramData\nfrp`），并确保配置、
证书 / 密钥、`tokenSource` 输入、include 与插件数据不能被其它本地用户写入——
`tokenSource` 命令与插件会以 NETWORK SERVICE 身份运行。

在管理员预检（以创建服务权限打开 SCM；非管理员在这一步失败，不会改动任何
ACL）通过后，`install` 会以只读方式预扫描配置文件、可执行文件及二者的所有
祖先目录（含可执行文件的符号链接目标），读取 DACL（含继承 ACE）。如果发现
与 NETWORK SERVICE 所需访问重叠的 deny ACE——受托方为 NETWORK SERVICE 本身或
Everyone、Authenticated Users、Users、SERVICE——或者 ACL 无法读取、ACE 类型
不受支持，安装会取消，并给出路径、SID、访问掩码和手工处理建议：移除或调整
列出的 deny ACE；继承的 DENY 需在来源祖先上处理（仅对子对象执行 `/remove:d`
往往无效），显式 ACE 可用 `icacls <路径> /remove:d "<SID>"` 移除。这种情况下
不修改任何内容。否则它只为
NETWORK SERVICE 添加安全的 allow ACE：配置文件读（`R`）、可执行文件读 /
执行（`RX`）；仅当 NETWORK SERVICE 自身尚无覆盖所需权限的 allow ACE 时才追加，
写入后会重新读取 DACL 复核。它不会修改祖先目录 ACL 或继承关系，不会移除 deny
ACE，也不授予任何写权限。

祖先目录的穿越依赖 NETWORK SERVICE 默认启用的“绕过遍历检查”特权（只允许
穿越，不允许列目录）；如果本地策略移除了该特权，安装器无法修复。不支持的 ACE
类型（例如条件 / 回调 ACE）会保守地取消安装；完整性标签不评估，EFS 加密不
检查——这些情况仍可能在运行时访问失败。若添加 ACE 之后安装失败（例如
`CreateService` 失败），已添加的 allow ACE 会保留；它们是安全且幂等的。

配置里引用的其它文件不会自动放行——TLS 证书 / 私钥 / CA、`tokenSource`、
include 文件、自定义错误页、插件数据等，需要放到 NETWORK SERVICE 可读的位置，
或自行授予读权限，例如：

```powershell
# 配置引用的文件（TLS 证书 / 密钥 / CA、tokenSource、include、自定义错误页、
# 插件）：只给读 + 执行。
icacls "C:\ProgramData\nfrp\certs" /grant "*S-1-5-20:(OI)(CI)(RX)"
```

`*S-1-5-20` 是 Network Service 账户的知名 SID（英文显示名
`NT AUTHORITY\NETWORK SERVICE`）；在 `icacls` 中使用 SID 可兼容非英文 Windows。

进程还需要对**它要写入的位置**有写权限；只对以下目录授予 `(M)`：

- `[log] to`（一个文件路径，例如 `C:\ProgramData\nfrp\logs\frps.log`）及其所在
  目录。不配 `[log] to` 时日志写 stdout——服务没有控制台，这些日志会丢失；
  服务也不会自动写入 Windows 事件日志。
- 服务端的 `[audit] path`（如果开启审计日志）。
- 客户端的 `[store] path`（及其目录，如果使用动态代理 / visitor 落盘）。
- 其它配置的输出路径（例如插件自己的状态目录）。

在 `C:\ProgramData\nfrp` 下做最小权限布局通常最省事：

```powershell
# 配置 / 证书：只给读 + 执行；之后放入的文件会继承。
icacls "C:\ProgramData\nfrp" /grant "*S-1-5-20:(OI)(CI)(RX)"

# 日志（以及审计）：可写目录。
New-Item -ItemType Directory -Force C:\ProgramData\nfrp\logs | Out-Null
icacls "C:\ProgramData\nfrp\logs" /grant "*S-1-5-20:(OI)(CI)(M)"

# 仅当客户端使用 [store]。
New-Item -ItemType Directory -Force C:\ProgramData\nfrp\store | Out-Null
icacls "C:\ProgramData\nfrp\store" /grant "*S-1-5-20:(OI)(CI)(M)"
```

`(OI)(CI)` 让 ACE 继承到文件和子目录；`(RX)` 是读/执行，`(M)` 是修改。优先放在
`C:\ProgramData` 下的显式目录，而不是 `C:\Users\<你>` 里：借助“绕过遍历检查”，
NETWORK SERVICE 无需祖先目录授权即可穿越用户配置目录，但没有读权限仍然读不到
配置——而用户配置或其任一祖先上阻断所需访问的 deny ACE 会让安装取消。Windows `ProgramData`
的默认 ACL 也**不**保证 NETWORK SERVICE 可写——写目录必须显式授 `(M)`。用
“删除再新建”的方式替换配置文件可能丢掉显式 ACE；先 `service uninstall` 再
`service install`（install 会在改动 ACL 前拒绝已存在的服务），或保留目录上的
可继承读 ACE / 手动授读。它不会移除组 / 继承来的 deny ACE（发现阻断性 DENY 会
取消安装）；EFS 加密不检查——服务报拒绝访问时用 `icacls <路径>` 检查。

服务没有交互桌面，因此有两处 Windows 设施需要注意：

- **Windows 防火墙**无法为服务弹出“允许访问”提示。请自行创建服务端对外端口的
  入站规则（以及任何远程面板 / metrics 端口）；只主动外连的客户端通常不需要。
- Windows 上默认开启 `[httpSys]`。它的通配 `+` 前缀需要非管理员 Network Service
  账户拥有 URL ACL；否则 HTTP.sys 会记录警告，并在该端口有 raw listener 时回退到
  raw 监听。请在启动服务前以管理员授予（非英文 Windows 使用本地化账户名）：

  ```powershell
  netsh http add urlacl url=http://+:80/ user="NT AUTHORITY\NETWORK SERVICE"
  ```

  HTTPS 前缀还需要在 `LocalMachine\My` 中做机器级证书绑定（`netsh http add sslcert ...`）。Windows VirtualNet 会创建 Wintun 网卡，需要管理员权限，而默认
  NETWORK SERVICE 账户没有这些权限；依赖它时请单独提权配置，或更改服务账户。

只有安装 / 卸载与 SCM 控制会改变机器状态；运行中的服务始终处于 NETWORK
SERVICE 之下，不能自行提权。配置、证书与任何 `tokenSource` 输入应只对管理员和
NETWORK SERVICE 可读，且不能被其它本地用户写入；可执行文件及其目录同样应只
允许管理员写入。日志与 store 目录应只对服务账户和管理员可写。

## 配置

配置字段与官方 frp 对齐，**原版 `frps.toml` / `frpc.toml` 可以直接使用**（支持 camelCase、`localIP` + `localPort` 两段式写法、`[metadatas]` 等）。

以下几处默认值/行为**有意偏离**官方，都需要注意：

- `local_addr` 是合并式 `ip:port`（`127.0.0.1:8080`），不像官方分成 `localIP` + `localPort`。官方两段式也认，但两种写法**不要混用**。
- 日志轮转按 **UTC** 零点切分（官方按本地时间），因为日志时间戳本身就是 UTC。
- `udpPacketSize` 默认 **65507**（UDP 协议上限），不是官方的 1500；要官方行为请显式设 `udpPacketSize = 1500`。
- Windows `[httpSys]` 是 NFrp 专属、默认开启的 offload 层（官方 frp 没有 HTTP.sys offload）；要 raw listener 请设 `enable = false`。

较长的带注释示例见仓库内 [`assets/frps.toml`](assets/frps.toml) 与 [`assets/frpc.toml`](assets/frpc.toml)；`--gen-config` 生成的是更短的内置起始模板。

## 升级注意

**0.7.11（Round 26）起：**

- **Windows：HTTP.sys offload 默认开启。** 若 HTTP.sys 已有 `vhostHTTPSPort` 的 SSL 绑定，TLS 由 HTTP.sys 终止：该端口上的 `https` SNI 透传与 vhost `CONNECT` 不再工作，绑定证书必须覆盖所有 vhost 域名。非管理员通配符前缀需要 URL ACL；HTTPS 需要导入 `LocalMachine\My` 并用 `netsh http add sslcert` 绑定。设 `[httpSys] enable = false` 可保留原来的 raw listener。
- **NFrp 专属 HTTP 扩展。** `[httpSys]`、`[transport.httpUpgrade]` 与 `transport.protocol = "http-upgrade"` / `"http-upgrade-tls"` 会被官方 frp v0.72.1 当作未知字段或非法协议拒绝。`http-upgrade` 需要两端都是 NFrp；`httpSys` 是 NFrp 服务端选项。

0.5.2 起有几处**行为变更**，升级前请确认：

| 变更 | 影响 | 处理 |
|---|---|---|
| 面板绑非回环地址且无 `dashboard_user` | 拒绝启动 | 配凭据 / 改 `bind_addr = "127.0.0.1"` / 显式写 `allow_insecure_dashboard = true` |
| 客户端 `[webServer]` 绑非回环且无凭据 | 拒绝启动 | 逃生开关 `allowInsecureRemote = true` |
| 本地界面写接口 | 浏览器来源的请求需要 `X-Nfrp-Client: 1`；无浏览器头的 Basic Auth 官方 CLI/SDK 可省略 | 浏览器 / JS 调用加该头；官方 CLI/SDK 可不加 |
| 空 token 且**显式**绑对外地址 | 拒绝启动 | 配 token / 绑回环 / 显式写 `allow_insecure_no_auth = true` |
| `[acl]` 段拼错的键名 | 现在会报错（原先静默失效） | 检查拼写 |

**0.5.5 起追加三处**（都是安全修复的必然结果）：

| 变更 | 影响 | 处理 |
|---|---|---|
| 远程下发**不再允许携带插件**（`plugin` / `pluginUser` / `pluginPasswd` / `pluginHostHeaderRewrite` / `pluginStripPrefix`） | 面板下发的代理若带插件会被拒 | 插件只能写在**本机配置文件**里（它决定客户端"变成什么"，不该由服务端远程指定）。要连内网服务请用普通 tcp/http 代理 |
| 远程下发**不能删/覆盖配置文件里定义的代理** | 面板对这些代理的增删会返回明确错误 | 改本机配置文件；面板只管理它自己加的（以及 store 恢复的）动态代理 |
| 工作连接需要凭证 | **对官方 frpc 无影响**（官方默认不带凭证，服务端退回"源 IP 一致"校验） | 无需处理。NFrp ≥ 0.5.5 客户端会自动声明并携带 |

**0.5.6 起追加三处**（都有意的行为变更，见 `第 5 轮`）：

| 变更 | 影响 | 处理 |
|---|---|---|
| **INI 的段名与键名统一小写** | 代理名会小写化（`[MCCC]` → `mccc`） | **这是修正为与官方一致** —— 官方 `go-ini` 同样小写化，原先两边会产生不同的代理名。如果你的脚本按大写名引用代理，改成小写 |
| **跨租户不得靠 `routeByHTTPUser` 共用域名 + 路径** | 跨租户的多作用域注册会被拒（返回"路径已被占用"） | 服务端分辨不出"合法的多作用域"与"寄生劫持"，而后者能直接收割 Basic 凭据，故收紧。**同租户**的多作用域拓扑（官方 tcpmux 文档的用法）不受影响 |
| **UDP 回写限"真的发过包的访客 IP"** | 客户端无法让服务端向未通信过的 IP 发 UDP | 防 frps 被当作 UDP 反射跳板。诚实客户端零影响；TFTP 那类"换端口回包"的协议**不受影响**（只限 IP、不限端口） |

**0.5.7 起追加三处**（见 `第 6 轮`）：

| 变更 | 影响 | 处理 |
|---|---|---|
| **凭证新鲜性校验铺满全部 6 个入口** | 时间戳超出 `maxClockSkewSecs`（默认 ±300 秒）的登录 / 工作连接 / vnet 注册 / visitor 签名 / p2p 打洞签名**一律拒绝** | **对官方 frpc 无影响**（官方本来就用当前时间，已实测互通）。只有**两端时钟偏差超过 5 分钟**时才会失败 —— 症状是"能连上控制端口但登录被拒"，错误里会写明偏差多少秒。校准时钟，或把 `maxClockSkewSecs` 调大（`0` = 关闭校验） |
| **跨租户不能用同组名共享公网端口** | 不同 `user` 的客户端即使组名与 `groupKey` 都相同也**不能**共享端口 | 这是堵一个实测打出来的劫持（攻击者能分走一半用户流量）。**同一租户**的多个 frpc（重连、多开、一份配置多条 `[[proxies]]`）照常成组，官方"一个运维跑多个冗余后端"的用法**不受影响** |
| **visitor 的 `run_id` 不能留空** | 用 `run_id = ""` 的 visitor 连接会被拒 | 官方 frpc 的 visitor **一定**带自己的 `run_id`，所以零影响。原先空值会绕过会话校验（实测匿名连接能把数据送进别人的隧道） |

**0.5.8 起追加四处**（第七 / 八轮；详单见 `第 7 轮` 与 `第 8 轮`）：

| 变更 | 影响 | 处理 |
|---|---|---|
| **xtcp 牵线加两层校验**：服务端把牵线 HELLO 的来源 IP 绑定到该 session 的控制连接 IP；provider 回**按 `secret_key`+`sid` 派生的应答口令**（替代固定 `"RTNL-OK"`），visitor 定长比较 | 修复"在途读到明文 HELLO（sid 泄露）⇒ 冒充 provider 劫持 P2P 会话"（第八轮 B-1，实测可拿到用户明文数据）。**混合版本时 P2P 直连会失败并自动回退中继**（新↔旧任意组合）：功能不受影响，只是少一层直连加速 | 两端都升到 0.5.8+ 才建立 P2P 直连；单边升级**不会**让连接失败，打洞窗口（8 秒）过后自动走中继。注意同一 NAT 后仍可能被同 IP 的观察者登记（第二层口令会拦住数据） |
| **面板解析卫生 + 全名删除**：`Authorization` 只从请求**头区**解析（请求体里同形状的行不再"误投"）；面板列表展示的**线上全名**（`user.proxy`）可直接用于"移除代理" | ① 修复前，body 里带 `Authorization: Basic ...` 的请求能通过面板鉴权（与上游反代/WAF 口径不一致，属解析卫生）；② 修复前按列表全名删除会得到 502/400 且**两端状态分裂**（服务端已摘、客户端报"本地没有"） | 正常用法无感知；②修复后控制台/脚本从列表复制的名字（全名或短名）都能删 |
| **`https2http` / `https2https` 上游收尾**：访问方断开时立刻放弃等待上游并释放上游连接；上游 connect / TLS 握手加 10 秒超时 | 修复前上游 accept 后悬挂时，每轮访问（连接→发请求→撤离）会留下一条永不释放的上游连接（可被公开访问方反复放大）；"等响应头"阶段仍然**没有**人为超时，长轮询 / SSE 不受影响 | 行为对齐官方 frpc（Go `http.Server` 在客户端断开时取消请求上下文）。上游就是慢（正常出数据）的场景不受影响，已实测 |
| **`[acl]` 开始真正作用于数据面**（第七轮 F7-1）：公网 **TCP 代理端口**与 **HTTP/HTTPS vhost** 的 accept 现在过 IP 白/黑名单（修复前只挡控制连接） | 被你 `deny` 挡掉的来源此前"居然一直能访问"，本版起被拒（静默关连接 + 审计事件）；用白名单模式（`allow`）的部署尤其要注意：此前它对数据面形同虚设，本版起**按白名单收紧** | **UDP 代理端口与 xtcp 牵线（p2p）UDP 仍不在 `[acl]` 范围内**（面板另有自身鉴权）—— 如实记录在 `第 7 轮`。需要挡 UDP 来源请用防火墙（**v0.5.9 起 UDP 代理端口 / 牵线 / 面板也已纳入 ACL**，见下） |

**0.5.9 起追加六处**（第九轮；详单见 `第 9 轮`）：

| 变更 | 影响 | 处理 |
|---|---|---|
| **`[acl]` 覆盖面补齐**（E9-0 / E9-1 / E9-2）：**UDP 代理端口**、**xtcp 牵线 UDP**、**管理面板**从此也过 IP 白 / 黑名单 | 修复前 UDP 代理端口**完全不遵守** `[acl]`（无需任何凭据即可把 UDP 包送进内网服务）；牵线与面板同样漏过（面板另有独立 Basic Auth，属纵深防御缺失） | 用白名单（`allow`）模式的部署请确认放行面；只想挡 UDP 来源也可以继续用防火墙。升级后来源突然被拦属于配置本意（此前是静默失效） |
| **未认证连接的时间上界 + 全局闸门**（C9-3 / C9-4）：TLS 握手 30s 超时、yamux 空转会话看门狗（30s）、未认证握手全局并发闸（2048，排队 5s）；`0x00` / `0x16` / `0x17` 单字节后静默的连接不再永久驻留 | 修复前"发一个字节然后静默"即可无限挂住连接（实测 500 条 `0x00` 占 500 fd + 6.4 MB）；未认证开流可放大 **≈800×**（12 字节换 9.5 KB） | 常规流量零感知。**极端饱和**（同时 >2048 个未认证握手）时新连接排队 5 秒后被拒 —— 已有会话与合法工作流不受影响，含合法客户端重新登录 |
| **审计日志轮转 `maxFileMB`**（A9-3，默认 64；`0` = 不轮转） | 修复前审计文件可被公开流量灌到任意大（实测 ~1000 条/秒、37 MB/h 起、无上界，还会挤掉环形缓冲里的真实事件） | 轮转保留单份 `<path>.1` 备份，总占用 ≈ 2× 阈值；需要更长历史请自行归档 `.1`。要恢复旧的无限增长行为设 `maxFileMB = 0` |
| **stcp / xtcp visitor 默认配置恢复可用**（A9-5，修 0.5.7 / 0.5.8 的功能回归） | 双方都未配 `user` 时（官方默认语义 `"" == ""`），0.5.7 / 0.5.8 会"能登录、能配对、但数据永远不通" | 配了 `allow_users` 的部署行为不变；若你此前为绕开问题给双方硬配了 `user`，本版起可以去掉 |
| **KCP 会话表封顶 1024**（C9-1，仅启用 `kcp_bind_port` 时）：同时最多 1024 条 KCP 会话，超出丢弃新会话（不回包，**已有会话不受影响**） | 修复前 25 字节的 UDP 包可换 ≈15 KB 内存（**放大 312×**，实测 757 KB 上行把内存推高到 238 MB） | 未启用 KCP 的部署不受影响；单实例 KCP 会话数持续 >1024 的部署请拆分实例 |
| **客户端启动即点名插件配置错误**（D9-7）：原先 Windows 上 `unix_domain_socket` 配置错误仅 DEBUG 一行，默认级别完全静默 | 影响面很小（配置错误本来就不工作），只是从"看不见"变成"一眼看见" | 无 —— 看到 WARN 按提示修配置即可 |

其余需注意：

- **OIDC 部署必须配 TLS**。OIDC 的 `privilege_key` 是原样的 access token，会明文出现在登录报文里；不加密链路上任何被动抓包的人都能拿走它。
- **客户端 `transport.tls` 默认只加密、不校验对端证书**（与官方 frp 行为一致）。它防被动偷看，不防中间人。可设 `transport.tls.verifyServerCert = true` 并提供 `trustedCaFile`，或设上游的 `transport.tls.useSystemCa = true`；两者同时设置时 CA 文件追加到系统根证书。否则跨公网直连且需要防 MITM 时请在**外层**再套一层 TLS。
- **v1 的登录凭据强度完全取决于 token**。v0.5.7 起服务端**校验时间戳新鲜性**（默认 ±300 秒窗口，见上表），把重放面从"无限期"压到"5 分钟"；但窗口内仍可重放，且**离线枚举 token 的成本与时间窗口无关** ⇒ 跨公网部署请用足够随机的 token，并优先 v2 / OIDC。
- **`user` 是客户端自报字段，服务端无法验证**。未配 `[[roles]]` 时它只是标签；**配了 `[[roles]]` 之后也一样** —— 任何持有共享 token 的人都能把自己报成别人的 `user` 从而拿到那个人的角色。⇒ `[[roles]]` **不是租户隔离**，只是一层防误操作（v0.5.7 起服务端会就此打启动告警）。需要真正的隔离请用 OIDC（身份来自验签过的 `sub`），或给每租户发独立 token 并分实例部署。
- **xtcp 的"数据不经服务端"不包含"防服务端"**：服务端持有 `secret_key` 且自行生成 `sid`，理论上能算出 P2P 口令。它防的是**路径上的第三方**，不是服务端本身。
- 对手不想暴露内部细节时，可设 `detailed_errors_to_client = false`（默认与官方一致为 `true`）：它会把发给客户端的错误换成统一短句，顺带收掉 stcp/xtcp 隧道名的枚举面。
- **UDP 代理的回写目标受限**（v0.5.6 起）：服务端只向"最近真的给该端口发过包的访客 IP"回写 UDP 报文。这是防 frps 被当成 UDP 反射跳板 —— 正常客户端本来就只回写给刚收到包的地址，**不会感知**。
- 示例配置里默认**不包含**任何代理，需要什么自己打开对应的注释段。示例不再默认暴露 SSH。

## Round 28 官方对齐说明（frp v0.72.1）

Round 28 补齐了 HTTP、管理 API、配置数字、OIDC、VirtualNet 与插件的剩余差异；以下行为均有测试覆盖，例外会注明。

- **明文 HTTP/2（h2c）**：raw vhost 监听器（以及主端口上的 raw HTTP vhost mux）支持 prior-knowledge `PRI * HTTP/2.0...`，与 HTTP/1.1 共用端口。限制沿用 Go HTTP/2 默认值：250 条并发流、64 KiB 头部列表、10 秒握手。`Upgrade: h2c` 未实现（与官方一致）；h2 `CONNECT` 与 RFC 8441 WebSocket 是 NFrp 超集（官方 frps 分别回 500 / PROTOCOL_ERROR）。HTTP.sys 只支持 TLS 上的 HTTP/2，且 Windows 默认接管 `vhostHTTPPort`；需要 h2c 请设 `[httpSys] enable = false` 或使用 raw 端口。
- **HTTP.sys**：`https://` 前缀先终止 TLS，因此只匹配 `wss` / `http-upgrade-tls`；明文 `websocket` / `http-upgrade` 只匹配 `http://` 前缀。完整读完的定长与 chunked POST/PUT 现在可以保持 keep-alive；非法上游响应头/分帧 fail closed；无 body 且无 `Content-Length` 的 POST 仍由 HTTP.sys 回 411（请发 `Content-Length: 0`）。自动 HTTPS 接管要求 SSL 绑定覆盖所有推导前缀 host。Ctrl+C 对在途 raw TCP/vhost 与 HTTP.sys 请求最多排空 5 秒（best-effort；官方 frp 不排空）；yamux 的关闭竞态仍未解决。
- **vhost HTTP 对齐**：`X-Forwarded-For` 追加对端地址；`X-Forwarded-Host` / `X-Forwarded-Proto` 用原始 Host/scheme 覆盖；删除 `Forwarded`；`X-Real-IP` 仅在客户端自带时转发（不再自动添加）。`hostHeaderRewrite` 在取完 `X-Forwarded-Host` 后才改 `Host`。`OPTIONS *` 在路由/鉴权之前回 200。401/407 使用 realm `Restricted`、与 Go 一致的文本 body，并可复用 keep-alive。自动 gzip 协商/解压遵循 Go（HEAD/Range 不自动加 `Accept-Encoding`）；响应状态行版本归一到请求的 HTTP/1.0 或 1.1；响应 CL+TE 被接受（以 TE 为准并删 CL）、相同重复 CL 合并、204/304 抑制 CL。Round 29 起请求 CL+TE 与相同重复 CL 会被接受并归一（以 TE 为准 / 重复 CL 合并），非 chunked TE 回 501（详见下方）。
- **pprof 与静态资源**：`/debug/pprof/profile` 默认 30 秒；正数等待上限 300 秒，Go `int64` duration 溢出立即结束（raw 零字节断开；HTTP.sys 返回 200 空 body）；长等待另有 16 槽独立闸门，满时回 503。`profile` 在 64 位 Unix x86_64/aarch64 使用原生采样，其他平台（含 Windows）返回结构合法的合成 pprof（200）；`trace` 返回结构合法的合成 Go 1.26 execution trace v2（200，`go tool trace` 可打开）。`heap` / `allocs` / `goroutine` / `block` / `mutex` / `threadcreate` 返回合法合成 pprof。`webServer` 的 pprof 匿名可访问；`metricsServer` 的 pprof 需要其 Basic Auth。服务端与客户端 `webServer` 的 `assetsDir` 采用官方布局（`/` → 301 `/static/`，静态文件位于 `/static/*`），仅接受 GET（HEAD 回 405），并防目录穿越/符号链接；不存在为 404。
- **客户端管理 API 与 CLI**：`GET /api/status` 默认返回官方 `{proxyType: [...]}` map；NFrp 富状态通过 `?format=nfrp` 获取。浏览器来源的写操作仍要求回环 `Origin` 和 `X-Nfrp-Client: 1`；无浏览器头的 Basic Auth 官方 CLI/SDK 可省略该头。`status` / `stop` / `reload` 的 `--api-timeout` 接受 Go duration。用法错误退出码为 1，`--help` / `-v` 为 0；`nfrp-client nathole` 打印 help 并退出 0。本地 Web 并发连接 128、整请求读取超时 10 秒。`[store]` 文件改为官方 frpc JSON（`proxies` + `visitors`，camelCase `localIP` / `localPort`），迁移/重写前生成 `.bak`；支持 `/api/store/proxies*` 与 `/api/store/visitors*`。
- **配置数字**：Go `int64` 字段在解析/verify 阶段接受负数并保留官方运行期语义（QUIC 字段同理）；`7000.0` / `1e3` 等整值浮点数可接受，`7000.5` 仍拒绝。`serverPort` 为 `int64`：`-1`、`65536` 等可通过 verify、拨号时才报错；`0` 折算成 7000。`remotePort` 仍是提前校验的 `u16`（`-1` 在解析/verify 阶段拒绝）。`nfrp-server verify` 不带 `-c` 时打印 “the configuration file is not specified” 并退出 0；`verify -c` 忽略多余配置 flag，与官方一致。
- **OIDC**：Windows 信任库同时读取 CurrentUser ROOT 与 LocalMachine ROOT，`useSystemCa` 复用同一加载器。OIDC 下 `trustedCaFile` 替换系统根（官方语义）。官方 frpc 的 OIDC 客户端保留它自己的代理线上名（不注入 subject 前缀）；NFrp 客户端仍使用 subject 命名空间。Round 29 增加同步 JWKS 刷新、discovery 校验与官方 frps 线上名回退（详见下方）。
- **VirtualNet**：同时支持 IPv4 / IPv6（`virtualNet.address = "fd00::2/64"`、`[vnet] subnet = "fd00::/64"`；`network` 是虚拟网络名）；IPv6 低地址优先分配、网关 `::1`、应答 ICMPv6 echo 与 Neighbor Discovery（无广播）。Windows Wintun 适配器名改为唯一的 `nfrp-<pid>-<seq>-<rand>`。`virtual_net` 访客插件由原生 VirtualNet 经 `vnet_port` 承载，不再走 stcp。NFrp 原生 VirtualNet 的**控制面与官方不互通**（帧格式相同、控制通道不同），两端必须都是 NFrp。
- **插件与传输**：`https2http` / `https2https` 默认入站 ALPN 为 `h2` + `http/1.1`；`enableHTTP2 = false` 只提供 `http/1.1`；SNI 与 Host 不一致回 421。`static_file` 对齐官方前缀/仅 GET 语义，并支持 Range、If-Modified-Since 与 404；`http_proxy` 为 HTTP/1.1（支持 CONNECT）。KCP 现在发送 kcp-go 的 10+3 Reed-Solomon FEC，并在默认 `tls.enable=true` 下套 TLS + `0x17` 首字节，可与官方互通。QUIC 在 `tls.enable=false` 时忽略 CA/证书/`useSystemCa`，使用 insecure-skip-verify 且不带客户端证书（QUIC 本身仍加密）。

## Round 29 官方对齐说明（frp v0.72.1）

Round 29 补齐了 pprof、HTTP 解析、管理面、插件、配置、OIDC、NLink 与混用互操作的剩余差异。

- **pprof trace 与等待上限**：`/debug/pprof/trace` 现在返回结构合法的合成 Go 1.26 execution trace v2（200，`go tool trace` 可打开），不再回 501。profile / trace / delta 的正数等待最多 300 秒；Go `int64` duration 溢出（如 `seconds=i64::MAX`）按 Go 1.26 语义立即结束（raw 零字节断开；HTTP.sys 返回 200 空 body）。独立的 16 槽长等待闸门在占满时回 503 `pprof busy...`，避免匿名 sleep 占满 128 路面板闸门。`heap` / `allocs` / `goroutine` / `block` / `mutex` / `threadcreate` 仍返回合法合成/metadata pprof。
- **h2c**：1xx 之后的 `RST_STREAM` 现在会取消 handler；缺少 `:authority` 时回退到 `Host` 头；早期 413 响应带有有界宽限期；Content-Length 不匹配会重置残余流，避免泄漏。
- **HTTP.sys**：启动时仅在可能存在 HTTPS 时才运行 `netsh http show sslcert`（纯 HTTP 约节省 300 ms）；WebSocket/HTTP Upgrade offload 保留原始 `Transfer-Encoding` 值，因此非 chunked TE 仍按 Go 口径回 501。Round 28 的 early response、POST keep-alive 与非法上游校验继续保留。
- **Vhost HTTP**：请求 CL+TE 与相同重复 CL 被接受并归一（以 TE 为准、重复 CL 合并）；非唯一/非 chunked TE 回 501；畸形 chunked body 回 404。响应带 Go 风格的 `Date`；Content-Type 嗅探、HTTP/1.0 响应版本/分帧/keep-alive、gzip 边界与 `Expect: 100-continue`（立即回 100 并转发上游）与 Go 对齐。Round 28 的转发/鉴权/gzip 规则保留。
- **管理 HTTP**：API 的 HEAD 回 405；未知 `/api/v2/*` 回纯文本 404；Basic Auth 使用 realm `Restricted`；官方 `/healthz` 回 200 空 body（NFrp 扩展 `/api/healthz` 仍回 `ok`）；默认 favicon 回 200；percent-encoded DELETE 路径仍通过 CSRF 校验。
- **客户端插件**：`static_file` 对齐官方 `MakeHTTPGzipHandler` 的怪癖（大小写敏感的 `gzip` 子串；200/301/304/412/206/错误响应行为）、multi-range、`If-Range`、条件校验头（`If-Match` / `If-None-Match` / 日期校验；FileServer 不生成 ETag）、`Date` 与 index 符号链接 confinement。`http_proxy` 对齐认证（任意 scheme 只要 base64 凭据正确；user/password 任一非空即要求认证）、CONNECT 状态/关闭、gzip 协商/解压、Content-Length/缓冲与重复 Host 400。桥接 SNI/Host 421 对任意合法 scheme 的绝对 URI authority 生效（不仅是 `http`），重复 `Host` 按 Go 回 400。SOCKS5 连接失败回 REP 5/4，成功回真实 BND 地址/端口。
- **配置**：legacy INI 的 `includes` 即使没有 `[common]` 也按 INI 解析（支持 glob，后者覆盖前者）；TOML 的 include 仍按严格 TOML。省略 `localIP` 默认 `127.0.0.1`，省略/空 `localPort` 保持 0。`proxyProtocolVersion` 只接受精确的 `""` / `"v1"` / `"v2"`（不折大小写、不 trim），应放在 `[proxies.transport]`（旧代理顶层写法仍接受）。`allowPorts` 按 Go 零值语义（`single > 0` 优先；反区间/缺 end/空对象不放行任何端口）。`-c ""` 等同未指定配置：`verify` 打印 not-specified 并退出 0，服务端走 flags-only，客户端在空路径报错。库依赖示例改为 `nfrp-common = "0.7"`。
- **OIDC**：未知 `kid` 或 JWKS 过期会在本次验签内做单飞、限速（10 秒）、上限 10 秒的同步刷新并重试一次；刷新失败可回退旧 keys。discovery 的 `issuer` 必须精确匹配，`id_token_signing_alg_values_supported` 限制可接受算法；缺失/null/空 `sub` 是合法且绑定到会话的 subject。NFrp OIDC 客户端连官方 frps（没有 `LoginResp.user` / `_nfrp` 回显）时，代理线上名回退到配置的 `user`（官方 frpc 语义）；连 NFrp frps 仍使用 OIDC subject 命名空间。
- **NLink**：`[nlink] features = []` 不再隐式启用 `trace`；没有任何启用能力时不发 preamble。`batch_work_conn` 仅在双方协商后写入 preamble，并受服务端上限约束（0 关闭；客户端 0 用服务端默认）。配置 `knock_secret` 后，内置客户端 knocker 周期性向所有显式配置的 TCP `remotePort` 发送 33 字节敲门序列；自动分配端口暂不支持，且访客必须与服务端看到的 frpc 源 IP 相同。混用 xtcp/stcp/sudp 修复：容忍官方 frpc 的 `IP:port` QUIC SNI；NatHole 信令流优雅关闭；注册窗口内创建的工作连接保留 p2p route；Windows KCP 打洞时的瞬态 recv 错误被容忍；tcpmux 的 `custom404Page`/404 与 CONNECT 解析对齐官方。
- **VirtualNet**：见[官方线协议 VirtualNet](#官方线协议-virtualnetround-29可选)。默认仍是原生 `vnet_port`；`virtualNet.mode = "official"` 仅在 NFrp 客户端设置，可与官方 frp 做 IPv4/IPv6 互通。
- **I/O 与构建**：Linux `io_uring` 仍是可选且默认关闭，默认 `tls_enable=true` + `tcp_mux=true` 时不可达。Round 29 WSL2 复测没有吞吐收益（epoll 21.0 vs fixed 17.9 vs splice 21.3 MiB/s）；CI 会编译并测试该可选路径。`scripts/bench_relay.py --no-tls` 才能走到裸 TCP / io_uring。Windows IOCP 仍是 Tokio/mio readiness，不是项目自有 IOCP。

## 质量保障

<!-- test-ignored: windows=16 linux=13 -->
```bash
cargo fmt --all -- --check                              # 格式
cargo clippy --workspace --all-targets -- -D warnings   # 静态检查，0 告警
cargo test --workspace                                  # 2970 通过 / 0 失败 / 16 ignored（Windows）/ 13（Linux）
```

ignored 数按平台不同：Windows 16 条（3 条需要管理员权限与 `wintun.dll` 的
Wintun 设备测试、3 条手动微基准 `bench_vhost_lookup`、VNet 批量拆帧与 HTTP 定长中继，
外加 10 条标了 `ignore` 的文档示例）；Linux 13 条（微基准 + 文档示例）。
都不是被跳过的问题测试。

CI 在每次 push / PR 上跑同样的三道门，外加三系统全量测试、三个 musl 目标交叉构建
与端到端冒烟。

**完整细节见 [QUALITY.md](QUALITY.md)**：测试分布明细、CI 矩阵、依赖安全做到哪一步
（`cargo audit` / `deny` / `vet` 各自的真实含义）、发版闸门、人工核对清单。

### 性能基准与 I/O 模型

性能数字是实测的，不是假设；round-11 的数字与 round-12 复测口径见 [QUALITY.md](QUALITY.md)。

- **内存与负载有关**：3.5 MB 是空载（未接入客户端）的服务端数字；接入 nfrp-client 与
  100 条隧道后为 7.4~11.5 MiB。每条活跃转发还会让服务端 RSS 增加约 224~244 KiB
  （2 × 128 KiB relay buffer）。
- **默认 I/O 是 Tokio/mio；Linux `io_uring` 是可选裸 TCP 后端（默认关）**：Linux socket
  走 mio 的 epoll；Windows socket 走 mio 的 IOCP 就绪通知（Tokio 的 I/O driver，不是
  项目自己的 IOCP，也没有 overlapped `WSARecv`/`WSASend`）。Linux 另有可选的 `io_uring`
  中继后端：用 `--features nfrp-common/io-uring` 编译并设置 `NFRP_IO_URING=auto`
  （或 `require`；不设置/`off` 保持 epoll）才启用，只对两端都是裸 `TcpStream` 的连接
  生效；TLS / yamux / 加密 / 压缩 / 限流仍走 epoll。`auto` 仅在 ring 安装失败时回退
  epoll；默认走固定缓冲 READ/WRITE，另可设 `NFRP_IO_URING_SPLICE=1`（默认关）启用
  `IORING_OP_SPLICE` pipe 零拷贝，不支持时在 ring 内自动回退。默认 `tls_enable=true` +
  `tcp_mux=true` 会包住工作流，io_uring 在默认配置下不可达，需在两端同时关闭二者。Round 29
  在 WSL2 复测仍无吞吐收益（epoll 21.0 / fixed 17.9 / splice 21.3 MiB/s）；release 不编译该
  feature，CI 会编译并测试可选路径（见 [QUALITY.md](QUALITY.md)）。Linux TUN 仍是 `AsyncFd` 每包一次 read/write
  （没有 io_uring）；Windows Wintun 是专用阻塞线程（`WaitForMultipleObjectsEx`）+
  字节预算 RX 队列，不是 IOCP。
- **复现**：`python3 scripts/bench_mem.py --nfrp-bin-dir target/release`（Linux VmRSS，
  可加 `--official-frps ...`）；`python3 scripts/bench_relay.py --nfrp-bin-dir target/release`
  （回环 TCP goodput，可加 `--official-bin-dir ...`、`--encrypt`、`--no-tls`、`--no-tcp-mux`、`--rss`）。
  两者都不是 CI 门禁；引用数字时请连同主机、负载与选项一起写。

## 发布与部署

### Docker

```bash
docker build -t nfrp .
docker run --rm -p 17000:17000 -p 17002:17002/udp \
  -v $PWD/frps.toml:/etc/nfrp/frps.toml nfrp
```

镜像以非 root 用户运行，多阶段构建（musl 静态），最终镜像只含两个二进制与示例配置。

### 自己打包

打包、签名、跨平台交叉编译（含 Android NDK 环境变量）与发版闸门的完整命令，
见 **[QUALITY.md](QUALITY.md#六发布产物校验)**。

一句话概括：`release.py pack` 打完包会自动解包，把包内 `frps`/`frpc` 与源产物
逐个 sha256 比对，不一致直接非零退出。这一步不是可选的——历史上真的出现过
"包名和版本号都对，但里面的二进制是上一版"。

`Dockerfile` **有意不加 `HEALTHCHECK`**：唯一合适的探针 `- /api/healthz` 挂在面板端口上，而示例配置里 `dashboard_port` 默认是注释掉的，写死探针会让容器一直显示 `unhealthy`。理由已写在文件里。

## 官方线协议 VirtualNet（Round 29，可选）

NFrp 的默认 VirtualNet 仍是原生 `vnet_port` 控制面（两端都是 NFrp）。要与官方 frp v0.72.1
互通，在 NFrp 客户端加一行 `virtualNet.mode = "official"`，其余保持官方标准的
`virtual_net` proxy / visitor 配置：

```toml
# NFrp 客户端（frpc.toml），与常规官方形状配置放在一起
featureGates = { VirtualNet = true }
virtualNet.address = "100.86.0.2/24"
virtualNet.mode = "official"
```

此时 NFrp 客户端使用官方 STCP `virtual_net` 插件的线协议。frps 无需改动：官方 frps，
或没有配置 `vnet_port` 的 NFrp frps，都只转发普通 STCP 连接。IPv4 与 IPv6 均已在
WSL2 下对官方 frpc/frps v0.72.1 实测（ping + HTTP；NFrp provider + 官方 visitor、
官方 provider + NFrp visitor、NFrp 双端，两种 frps，以及 TLS/yamux 默认开启与
TLS/mux 关闭两种传输配置）。

`mode` 是 NFrp 扩展：官方 frpc v0.72.1 不认它（会报 `json: unknown field "mode"`），
所以只加在 NFrp 端，官方对端保持上游标准配置。`official` 模式必须显式填写
`virtualNet.address`，不使用 `autoAssign` / `serverPort` / `gateway` / `subnet` / `network`；
TUN 仍由 NFrp 客户端自己创建（Linux `tun`；Windows Wintun），而官方 v0.72.1 客户端的
TUN 仅支持 Linux/macOS。

`[virtualNet]` 的所有运行参数（`mode`、`address`、`mtu`，以及 native 侧的
`autoAssign` / `network` / `gateway` / `subnet` / `serverPort`）都在启动时固化。
热重载若修改其中任一字段，或在启动时已启用的情况下停用 VirtualNet，会以“需要重启”
的 400 拒绝，而不是回成功却继续使用旧 TUN / 路由；proxies / visitors 的修改仍正常
热重载。native ↔ official 切换同样需要重启。官方 frp v0.72.1 的 reload 只检查启动时
是否启过 VNet，可能静默保留旧 `address` / `mtu`；NFrp 明确拒绝并提示。
`mode` 默认是 `native`，现有配置行为不变。

## 当前限制

- **VirtualNet 的 TUN 设备**：Linux 用 `/dev/net/tun`（需 root 或 `CAP_NET_ADMIN`）；
  **Windows 用 Wintun**（v0.6.6 起支持，需管理员权限 + 自行下载 `wintun.dll`；
  仓库含 `#[ignore]` 的真机网卡和双向 ping 数据面测试，需管理员权限手动执行；
  非管理员会话已验证缺 DLL / 拒绝访问的错误路径，但本轮没有重跑真机数据面）；
  macOS 未实现，配置了会明确报错而不是静默失败。IPv4 / IPv6 均支持
  （`virtualNet.address = "fd00::2/64"`、`[vnet] subnet = "fd00::/64"`；`network` 是虚拟网络名；IPv6 网关
  `::1`、应答 ICMPv6 echo 与 Neighbor Discovery）；Windows 适配器名改为唯一的
  `nfrp-<pid>-<seq>-<rand>`。默认情况下 `virtual_net` 访客插件由原生 VirtualNet 经
  `vnet_port` 承载，不是 stcp。NFrp 的 VirtualNet 控制面与官方 frp **不互通**（帧格式
  相同、控制通道不同），默认两端必须都是 NFrp；可选
  `virtualNet.mode = "official"` 互通路径见上方
  [官方线协议 VirtualNet](#官方线协议-virtualnetround-29可选)。
- 与官方 frp **v0.72.1** 的配置字段对齐情况（Round 24 快照：[run/ROUND24-FEATURE-MATRIX.md](run/ROUND24-FEATURE-MATRIX.md)；之后的差异见上方 Round 28 说明）：

  **v0.72.1 新增**：`metricsServer`（frps/frpc）、`transport.tls.useSystemCa`（系统根证书，可与 `trustedCaFile` 组合）、`transport.wireProtocol = "v2"`、`virtualNet` 与 `virtual_net` 访客插件、`featureGates`。

  **已实现**：TLS 证书组（`transport.tls.certFile` / `keyFile` / `trustedCaFile`，
  含服务端 mTLS 与客户端证书；客户端另支持 `verifyServerCert` 和上游的 `useSystemCa`）、`auth.tokenSource`（文件 / 外部命令，客户端与服务端）、
  `includes`（客户端配置包含）、`quicBindPort`、`enablePrometheus`、
  `udpPacketSize`（两端；默认 65507 而非官方的 1500 —— 见下）、
  客户端 `useEncryption` / `useCompression`（按官方 golib 的 AES-128-CFB + snappy
  流实现，单测/内存双端通过；未做官方 frpc 组合 e2e）、
  `proxyURL`（HTTP CONNECT / SOCKS5 出站代理）、
  `dnsServer`（A/AAAA 查询走自定义 UDP DNS）、`natHoleStunServer`（RFC 5389
 探测公网映射）、`pprofEnable`（Go 兼容 pprof 与合成 Go 1.26 trace v2；300 秒等待上限、16 槽 503 闸门；Windows 等非原生平台返回合法合成 pprof）、
  `assetsDir`（官方 `/static/` 布局，仅 GET）、`natholeAnalysisDataReserveHours`
  （NatHole 分析记录保留期，0 = 不保留）、`httpPlugins`（服务端登录/代理/
  工作连接回调）、`sshTunnelGateway`（OpenSSH `ssh -R` 隧道网关）。

  **官方 NatHole / xtcp**：已实现官方控制器协议，并用官方 `frpc 0.72.1`
  做过真实 e2e（provider/visitor 经 `NatHoleSid` 工作连接、`NatHoleClient`、
  `NatHoleResp` 完成 UDP 打洞，访问成功）。

  按官方 `pkg/nathole/{classify,analysis}.go` 实现了**完整的 NAT 分类与
  mode 0~4 行为选择**：双方 EasyNAT 走 mode 0；一方 HardNAT 时按端口是否
  规律变化走 mode 1 / 2；双方 HardNAT 时走 mode 3 / 4；都不规律则退到
  mode 0 "硬试"。端口预测（`portsRangeNumber` / `portsRandomNumber`）、
  随机监听端口（`listenRandomPorts`）、TTL、`sendDelayMs` / `readTimeoutMs`
  与全部 STUN 候选地址也都会下发给客户端。

  > 早期版本这里曾写"只覆盖 mode 0"，那是 0.7.2 之前的旧结论，已作废。
  > 这个能力缺口在 0.7.4 里通过 `mode_选择的六个分支与官方一致` 这条测试
  > 钉死，六个分支任何一个被改坏都会红。

  仍有现实限制：能不能真的打通取决于**两端 NAT 设备的实际行为**，
  HardNAT 场景失败时客户端会按 `fallbackTo` 回退中继——这是设计好的降级路径。

  **仍未做**：真实外部 IdP（Keycloak / Azure AD 等）上的 OIDC 互操作 e2e
  目前是对自建的最小 HTTP IdP 跑 真发 discovery / JWKS / client_credentials
  但它毕竟不是外部产品

  SSH 网关的数据面 e2e 从 0.7.8 起**已经有了**（`scripts/e2e_ssh_gateway.py`
  经真实 `ssh -R` 覆盖 tcp / tcpmux / stcp）
  正是这个测试在 0.7.6 抓出了 token bug 网关把原始的 `--token` 拿去跟
  `auth_key(token, ts)` 派生值比对 导致任何正确 token 都被拒
  现已由 `verify_raw_token()` 修掉

  > ~~`webServer.tls.certFile` / `webServer.tls.keyFile`（面板 HTTPS）未实现~~
  > —— **这条更正**：面板 HTTPS 自 v0.6.x 起已实现并有真实 HTTPS + HSTS 回归
  > （`server/src/dashboard.rs::web_server_tls_真实_https_和_hsts`）。原文保留
  > 是为了不改写历史记录，当前状态以本行为准。

  > `udpPacketSize` 的默认值**故意与官方不同**：官方默认 1500，NFrp 一直用
  > 65507（UDP 协议上限）。改成 1500 会**静默截断**现有用户的大 UDP 报文
  > （收得到包、内容少一截），比报错难查得多。想对齐官方行为的部署，
  > 显式配 `udpPacketSize = 1500` 即可。


## License

本项目基于 [Apache License 2.0](LICENSE) 发布。

```
Copyright 2026 nfrp contributors
```

---

<p align="center">
  Made by <a href="AUTHOR.md">Nu0vo1212</a> ·
  <a href="https://nu0vo.xyz">nu0vo.xyz</a>
</p>
