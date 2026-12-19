# nfrp-common

> NFrp 的公共库：frp 协议（v1 / v2）、配置、加密、ACL/RBAC、日志、传输层抽象。
> 这是 [NFrp](https://github.com/Nu0vo1212/Rust-Frp) 三个 crate 里**唯一可以当库用**的那个 ——
> 不跑穿透服务也能直接用它的协议与加密实现。

[![crates.io](https://img.shields.io/crates/v/nfrp-common.svg)](https://crates.io/crates/nfrp-common)
[![docs.rs](https://docs.rs/nfrp-common/badge.svg)](https://docs.rs/nfrp-common)
[![license](https://img.shields.io/badge/license-Apache--2.0-green)](https://github.com/Nu0vo1212/Rust-Frp/blob/main/LICENSE)

## 这是什么

[NFrp](https://github.com/Nu0vo1212/Rust-Frp) 是 [fatedier/frp](https://github.com/fatedier/frp)
的 Rust 重实现，**完整兼容官方 wire protocol v1 与 v2**
（与官方 `frps` / `frpc` v0.72.1 实测互通）。

整个项目由两个可执行文件 + 本库组成：

| crate | 用途 |
|---|---|
| **nfrp-common**（本 crate） | 协议 / 配置 / 加密 / 工具库 |
| [nfrp-server](https://crates.io/crates/nfrp-server) | 服务端可执行文件（等价 `frps`） |
| [nfrp-client](https://crates.io/crates/nfrp-client) | 客户端可执行文件（等价 `frpc`） |

## 安装

```toml
[dependencies]
nfrp-common = "0.7"
```

## 模块导览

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
| KCP / QUIC / WebSocket / HTTP Upgrade 传输 | `frp::kcp` · `frp::quic` · `ws` · `http_upgrade` |
| VirtualNet（TUN 设备） | `vnet` |

## 快速上手

### 解析一份 frps 配置

```rust
use nfrp_common::config::ServerConfig;

let cfg: ServerConfig = toml::from_str(r#"
    bind_port = 7000
    [auth]
    token = "secret"
"#).unwrap();

assert_eq!(cfg.bind_port, Some(7000));      // 注意：Option<u16>
// `effective_auth()` 是 token 的**唯一真源**：
// 新写法 `[auth] token` 优先，回落到旧式顶层 `token`
assert_eq!(cfg.effective_auth().token, "secret");
```

★ 本 crate 用 **snake_case**（`bind_port`），与原版 frp 的 `bindPort` 不同 ——
后者由 `frp_config` 那一层负责兼容。

### v1 控制通道的密钥派生（与官方 frp 字节级一致）

```rust
use nfrp_common::frp::v1::derive_key;

let key = derive_key(b"my-token");
assert_eq!(key.len(), 16); // AES-128
```

## 安全说明（用之前请读）

本库忠实实现 frp 协议，因此**保留了协议本身的历史设计**：

| 项 | 现状 | 说明 |
|---|---|---|
| v1 通道加密 | `PBKDF2-HMAC-SHA1(…, 64 轮) + AES-128-CFB` | 弱，但官方就是它；改了就不通 |
| v1 凭证 | `md5(token + timestamp)` | 这是**线路格式**，不是可选项 |
| 客户端 TLS | **默认不校验服务端证书** | 与官方 frpc 一致；配置 `verifyServerCert` + `trustedCaFile`、`useSystemCa`，或库接口 `frp::tls::client_config_verifying` 可开启 |
| v2 通道加密 | **AES-256-GCM + HKDF-SHA256 + transcript 链** | 强，新部署建议走 v2 |

安全修复记录（第一 ~ 第十七轮，覆盖 v0.5.5 ~ v0.6.6，全部带回归测试）见
[SECURITY-ALL-FIXES.md](../SECURITY-ALL-FIXES.md)；之后的修复记在 [CHANGELOG.md](../CHANGELOG.md)。

## 兼容性

* 与官方 frp **0.72.1** 实测互通（v1 / v2 双版本）
* Windows / Linux 行为一致（平台特定代码全部在 `cfg` 之下）
* MSRV：**1.89**
* CI 里 `cargo audit` 作为门禁，依赖 CVE 会被拦下

## Round 28 要点

- h2c 解析/桥接、VNet IPv6 地址池与 NDP/ICMPv6、KCP kcp-go 10+3 FEC、QUIC TLS 选项、HTTP pprof/assets 路由均以 `common` 库实现；`pprof_http` 提供与 Go 兼容的 `/debug/pprof/*` 响应。
- `pprofEnable`：`profile` 默认 30 秒，正数等待最多 300 秒，Go `int64` duration 溢出立即返回；长等待共用 16 槽闸门，满时回 503；非 64 位 Unix x86_64/aarch64 返回合法合成 pprof（200），`trace` 返回合法合成 Go 1.26 trace v2（200）；`heap`/`allocs`/`goroutine`/`block`/`mutex`/`threadcreate` 返回合法合成 pprof。
- VirtualNet 同时支持 IPv4/IPv6（`fd00::/64`）；其 NFrp 原生控制面与官方 frp **不互通**（帧格式相同，控制通道不同）。KCP FEC 线格式对齐 kcp-go v5.6.73；QUIC 在 `tls.enable=false` 时忽略 CA/证书文件，使用 insecure-skip-verify 且不带客户端证书。

## Round 29 要点

- `pprof_http`：`trace` 返回合法合成 Go 1.26 trace v2（200）；profile/trace/delta 等待上限 300 秒，`int64` 溢出立即返回；16 槽长等待闸门满时 503；heap/allocs/goroutine/block/mutex/threadcreate 为合成/metadata pprof。
- 配置解析：legacy INI include、`localIP`/`localPort` 缺省、`proxyProtocolVersion` 精确校验、`allowPorts` Go 零值语义、`-c ""`；OIDC 同步 JWKS 刷新、discovery issuer/alg 校验与空 `sub` 处理；NLink `batch_work_conn` 协商、`features=[]` 不发 preamble、knock 发送器；VNet `mode = "official"` 客户端使用的官方 STCP wire 实现。
- `kcp` 瞬态 UDP recv 错误容忍（Windows 混用 xtcp）；`quic` 服务端接受官方 frpc 的 `IP:port` SNI；KCP FEC/TLS 与 Round 28 相同。

## 许可

Apache-2.0

## 链接

* 仓库：<https://github.com/Nu0vo1212/Rust-Frp>
* 问题反馈：<https://github.com/Nu0vo1212/Rust-Frp/issues>
* 发布包：<https://github.com/Nu0vo1212/Rust-Frp/releases>
