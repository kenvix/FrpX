# nfrp-server

> NFrp 服务端可执行文件 —— 等价官方 `frps`。
> 用 `cargo install nfrp-server` 安装，或从
> [Releases](https://github.com/Nu0vo1212/Rust-Frp/releases) 下载预编译包。

[![crates.io](https://img.shields.io/crates/v/nfrp-server.svg)](https://crates.io/crates/nfrp-server)
[![license](https://img.shields.io/badge/license-Apache--2.0-green)](https://github.com/Nu0vo1212/Rust-Frp/blob/main/LICENSE)

## 这是什么

[NFrp](https://github.com/Nu0vo1212/Rust-Frp) 是 [fatedier/frp](https://github.com/fatedier/frp)
的 Rust 重实现，**完整兼容官方 wire protocol v1 与 v2**。

本 crate 提供服务端二进制 `nfrp-server`：

* **可与官方 `frpc` 直接互通**（frp 0.72.1 实测）—— 客户端不用改任何配置
* **可直接替换官方 `frps`** —— 配置键名镜像 frp
* 空载常驻内存约 **3.5 MB**（3,528 KiB；round-11 WSL2、32 逻辑 CPU 实测）。
  接入 nfrp-client 与 100 条隧道时约 7.4~11.5 MiB；同机官方 frps 0.72.1 空载
  17.6 MiB、100 条隧道 21.2~24.3 MiB（对照臂用 nfrp-client），即低 2.1~5.1 倍
  （数值随主机与负载变化）。

| crate | 用途 |
|---|---|
| [nfrp-common](https://crates.io/crates/nfrp-common) | 协议 / 配置 / 加密库（可单独当库用） |
| **nfrp-server**（本 crate） | 服务端可执行文件（等价 `frps`） |
| [nfrp-client](https://crates.io/crates/nfrp-client) | 客户端可执行文件（等价 `frpc`） |

## 安装

```bash
cargo install nfrp-server
```

或者直接下预编译二进制（Windows / Linux amd64 / Linux arm64 / Android）：
<https://github.com/Nu0vo1212/Rust-Frp/releases>

## 快速开始

```bash
# 生成一份最小配置
cat > frps.toml <<'EOF'
bind_addr = "0.0.0.0"
bind_port = 7000

[auth]
token = "换成你自己的强口令"
EOF

nfrp-server -c frps.toml
```

带管理面板：

```toml
[webServer]
addr = "127.0.0.1"
port = 7500
user = "admin"
password = "换成强口令"
```

★ 面板绑在非回环地址时**必须**配账号密码，否则服务端拒绝启动。

## 主要能力

| 能力 | 说明 |
|---|---|
| 代理类型 | `tcp` / `udp` / `http` / `https` / `tcpmux` / `stcp` / `sudp` / `xtcp`（与官方清单一致） |
| 传输层 | TCP / KCP / QUIC / WebSocket / HTTP Upgrade，外加 TLS 封装 |
| 访问控制 | `[acl]` IP 白黑名单（CIDR / IPv6），在**认证之前**执行 |
| 鉴权 | token（v1/v2）· **OIDC**（JWKS 验签 + subject 绑定到会话） |
| RBAC | 按用户分配角色，限制代理类型 / 端口范围 / 代理数 / 是否可被管理 |
| 审计 | `[audit]` 独立 JSONL，含管理操作（增 / 删 / 踢） |
| 面板 | 内置 Web 面板 + `/metrics` + v2 API（`/api/v2/...`） |
| 热重载 | 改配置不用重启（部分字段） |

## 兼容性

* 官方 frp **0.72.1** 实测互通
* `nfrp-server -v` 输出裸 `0.72.1`（与官方一致，便于按版本号判断的客户端/面板）
* `nfrp-server -V` 输出 `nfrp-server 0.7.11`
* 配置键名镜像 frp，`frps.toml` 基本可直接用
* Windows 的 `[httpSys]` 与 HTTP Upgrade（`http-upgrade` / `http-upgrade-tls`、`[transport.httpUpgrade]`）是 NFrp 专属扩展；官方 frp 0.72.1 不认识这些字段/协议

## Round 28 官方对齐要点

- **h2c**：raw vhost listener（及 raw 主端口 HTTP vhost mux）支持 prior-knowledge 明文 HTTP/2，与 HTTP/1.1 共用端口；限制为 250 并发流、64 KiB 头部、10 秒握手。HTTP.sys 的 HTTP/2 仅 TLS，Windows 默认接管 `vhostHTTPPort`；需 h2c 时设 `[httpSys] enable = false` 或使用 raw 端口。h2 `CONNECT` 与 RFC 8441 WebSocket 是 NFrp 超集，`Upgrade: h2c` 与官方一样不实现。
- **HTTP.sys**：`https://` 前缀只匹配 `wss` / `http-upgrade-tls`，`http://` 才匹配明文 `websocket` / `http-upgrade`；完整 POST/PUT 保持 keep-alive，非法上游头/分帧 fail closed，无 body 且无 `Content-Length` 的 POST 仍回 411。自动 HTTPS 接管要求 SSL 绑定覆盖所有推导前缀 host；Ctrl+C 最多排空 5 秒（best-effort，官方 frp 不排空）。
- **vhost HTTP**：XFF 追加对端；`X-Forwarded-Host`/`X-Forwarded-Proto` 覆盖；`Forwarded` 删除；不自动添加 `X-Real-IP`；`OPTIONS *` 在路由/鉴权前回 200；401/407 为 `Restricted` realm + Go 同款文本 body + keep-alive；自动 gzip 协商/解压、响应版本归一、响应 CL+TE/重复 CL/204/304 framing 对齐 Go；请求 CL+TE 仍严格。
- **pprof / assets**：`profile` 默认 30 秒；正数等待最多 300 秒、Go `int64` duration 溢出立即返回；长等待共用 16 槽闸门，满时回 503。Windows 等非原生平台返回合法合成 pprof（200）；`trace` 返回合法合成 Go 1.26 execution trace v2（200，`go tool trace` 可打开）。`webServer` pprof 匿名，`metricsServer` 需 Basic Auth。`assetsDir` 使用官方 `/static/` 布局（`/` 301 `/static/`），仅 GET（HEAD 405）。
- **VirtualNet / 关闭**：支持 IPv4/IPv6（`fd00::/64`、ICMPv6/ND）；Windows Wintun 名唯一。NFrp 原生 VirtualNet 控制面与官方不互通。`nfrp-server verify` 无 `-c` 打印 `the configuration file is not specified` 并退出 0；用法错误退出 1，`--help`/`-v` 退出 0。

## Round 29 官方对齐要点

- **h2c / HTTP.sys**：1xx 之后的 `RST_STREAM` 取消 handler；缺 `:authority` 回退 `Host`；早期 413 有有界宽限期；CL 不匹配重置残余流。HTTP.sys 仅在可能存在 HTTPS 时运行 `netsh http show sslcert`（纯 HTTP 约省 300 ms），WebSocket/HTTP Upgrade 保留原始 `Transfer-Encoding` 以保持 Go 的 501 口径。
- **vhost / 管理面**：请求 CL+TE 与相同重复 CL 接受并归一，非 chunked TE 回 501，畸形 chunk 回 404；Date、Content-Type 嗅探、HTTP/1.0 framing/keep-alive、gzip 边界与 `Expect: 100-continue` 对齐 Go。`/healthz` 为 200 空 body；API HEAD 405；未知 `/api/v2/*` 纯文本 404；Basic Auth realm `Restricted`；默认 favicon 200；percent-encoded DELETE 仍过 CSRF。
- **配置 / 互操作**：legacy INI include 无 `[common]` 也可、TOML include 保持 strict、`proxyProtocolVersion` 精确值、`allowPorts` 零值语义、`-c ""`；OIDC 同步 JWKS 刷新与 discovery/claims 校验；官方 frpc 的 `IP:port` QUIC SNI、NatHole 信令优雅关闭、注册窗口 p2p route、Windows KCP 瞬态错误与 tcpmux 404/CONNECT 修复。`trace` 已返回合法合成 Go 1.26 trace v2。

## 安全

安全修复记录（第一 ~ 第十七轮，覆盖 v0.5.5 ~ v0.6.6）见 [SECURITY-ALL-FIXES.md](../SECURITY-ALL-FIXES.md)；
之后的修复记在 [CHANGELOG.md](../CHANGELOG.md)。每项历史修复都带回归测试。
用之前建议至少做两件事：

1. **一定配 `auth.token`** —— 无 token + 绑对外地址会被拒绝启动；
2. 跨公网部署时开 `transport.tls.force = true`。

细节见 [SECURITY-ALL-FIXES.md](../SECURITY-ALL-FIXES.md)。

## 许可

Apache-2.0

## 链接

* 仓库：<https://github.com/Nu0vo1212/Rust-Frp>
* 问题反馈：<https://github.com/Nu0vo1212/Rust-Frp/issues>
