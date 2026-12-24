# FrpX 公共库

`frpx-common` 提供客户端和服务端共用的配置解析、协议编解码、传输和访问控制功能。

## 读取服务端配置

使用 `parse_server_toml_with_strict` 解析 TOML 文本。第二个参数设为 `true` 时，遇到未知字段会返回错误。解析器支持 `bindPort` 和 `bind_port` 等不同写法。

```rust
use frpx_common::config::parse_server_toml_with_strict;

let config = parse_server_toml_with_strict(
    r#"
    bindPort = 7000
    honeypotEnabled = true
    honeypotTable = "/run/honeypot/table"
    "#,
    true,
).expect("valid server configuration");

assert_eq!(config.bind_port, Some(7000));
assert!(config.honeypot_enabled);
```

解析配置时只读取字段。服务端创建访问控制上下文时才会打开共享封禁表。

## 常用模块

| 模块 | 用途 |
| --- | --- |
| `config` | 解析和校验客户端、服务端、代理和访问者配置 |
| `frp` | 读写 frp v1 和 v2 消息，管理工作连接 |
| `auth` | 处理令牌和 OIDC 身份验证 |
| `security` | 检查 IP 访问规则和角色权限 |
| `httpc` | 发起 HTTP 请求，使用 `connect_happy_eyeballs_with` 连接已解析的候选地址 |
| `http_relay` | 读取 HTTP 消息头并转发请求和响应 |
| `ws` | 完成 WebSocket 握手，按字节流交付数据帧并处理控制帧 |
| `frp::mux` | 管理 yamux 会话、并发流和保活超时 |
| `nlink` | 协商 FrpX 扩展功能 |

## 构建与测试

在仓库根目录执行以下命令。

```text
cargo check --locked -p frpx-common
cargo test --locked -p frpx-common --lib
```

[服务端](../server/README.md) · [客户端](../client/README.md) · [许可证](../LICENSE)
