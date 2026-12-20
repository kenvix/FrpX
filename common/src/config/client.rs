//! 客户端配置结构。
//!
//! 职责：定义 `ClientConfig`、`StoreConfig`、`WebTlsConfig`、`WebServerConfig` 及其 Default/有效值/示例与 `includes` 合并。
//! 并发/所有权契约：配置在解析后只读，无锁、无共享可变状态；`load` / `merge_includes` 只读文件系统。
//! 不变量：serde 默认值只由 `defaults` 模块定义；`token` / `password` / `secret_key` 在 Debug 中必须脱敏。

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::Result;

use super::defaults::{
    default_client_id, default_dial_server_keepalive, default_dial_server_timeout,
    default_heartbeat_interval, default_heartbeat_timeout, default_log_level, default_log_max_days,
    default_nat_hole_stun_server, default_pool_count, default_predict_window,
    default_quic_keepalive_period, default_quic_max_idle_timeout,
    default_quic_max_incoming_streams, default_reconnect_interval, default_server_port,
    default_tcp_mux_keepalive_interval, default_transport_protocol, default_true,
    default_udp_packet_size, default_webserver_addr, default_xtcp_transport, is_http_upgrade,
    is_http_upgrade_tls, is_websocket, is_wss,
};
use super::parse::{finalize_client_config, glob_match, parse_client_decoded, parse_include_file};
use super::protocol::Protocol;
use super::proxy::{ProxyConfig, VisitorConfig};

/// `serverPort` 的 serde 反序列化：显式 `0` 按官方 `ClientCommonConfig.Complete()`
/// 折算成默认 7000。
///
/// 上游 `pkg/config/v1/client.go`：`c.ServerPort = util.EmptyOr(c.ServerPort, 7000)`。
/// serde 的 `default` 只在键**不存在**时生效；显式写 `serverPort = 0`（模板 /
/// 环境变量渲染成 0、面板导出配置的零值很常见）必须在这里归一，否则运行时拿
/// 原始 `u16` 拼出 `host:0` 去拨号，内核直接拒连（Windows 上是
/// `WSAEADDRNOTAVAIL` / os error 10049），永远登录不上。
///
/// 与 `server.rs` 的 `de_bind_port_zero_default` 同一套做法；[`ClientConfig::complete`]
/// 里还会再兜一层，照顾直接构造 `ClientConfig` 的调用方。
///
/// 官方字段是 Go `int`（不是 `uint16`）：`-1` / `65536` / `70000` 在
/// `frpc verify` 都通过，直到真正拨号时 Go 的 `net.Dial` 才报
/// `address -1: invalid port`。所以这里用 `i64` 接收并把范围校验留到拨号期
/// （见 `client/src/dial.rs`），而不是在反序列化阶段提前拒绝。
fn de_server_port_zero_default<'de, D>(deserializer: D) -> std::result::Result<i64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let port = i64::deserialize(deserializer)?;
    Ok(if port == 0 {
        i64::from(super::defaults::DEFAULT_CONTROL_PORT)
    } else {
        port
    })
}

// ---------------------------------------------------------------------------
// 客户端配置
// ---------------------------------------------------------------------------

/// 客户端配置，对应 `client.toml`。
///
/// 手工实现 `Debug`（见文件下方），`token` 与各代理的
/// `secret_key` / `http_pwd` 一律脱敏。
#[derive(Clone, Serialize, Deserialize)]
pub struct ClientConfig {
    /// 服务端地址（域名或 IP，不含端口）。
    ///
    /// 显式空串 / 全空白按官方 `ClientCommonConfig.Complete()` 的零值语义归一
    /// 成回环 `127.0.0.1`（见 [`Self::complete`]；serde 的 `default` 只在键不
    /// 存在时生效，管不到显式写空值）。
    pub server_addr: String,

    /// 服务端控制端口。
    ///
    /// 显式 `0` 按官方 `ClientCommonConfig.Complete()` 折算成默认 7000
    /// （serde 反序列化与 [`Self::complete`] 都会归一）。
    ///
    /// 类型是 `i64` 而非 `u16`：官方 `serverPort` 是 Go `int`，`verify` 接受
    /// `-1` / `65536` / `70000` 这类 int 值，范围错误到拨号时才暴露
    /// （`dial tcp: address 65536: invalid port`）。FrpX 把范围校验放在
    /// `client/src/dial.rs`，与官方一样属于运行期错误。
    #[serde(
        default = "default_server_port",
        deserialize_with = "de_server_port_zero_default"
    )]
    pub server_port: i64,

    /// 服务端工作端口。留空则由服务端在 `LoginResp.work_port` 中下发。
    #[serde(default)]
    pub server_work_port: Option<u16>,

    /// 认证 token，需与服务端一致。
    #[serde(default)]
    pub token: String,

    /// NLink v1 扩展层（默认关闭）。
    #[serde(default)]
    pub nlink: crate::nlink::ClientNLinkConfig,

    /// 客户端标识，用于服务端日志与多客户端区分。
    #[serde(default = "default_client_id")]
    pub client_id: String,

    /// 客户端用户名，对应 frp 顶层的 `user`。
    ///
    /// 官方 frp 用它做 stcp / xtcp 的 `allow_users` 白名单匹配
    /// （服务端比对的是 `Login.User`，不是 visitor 的 `name`）。
    #[serde(default)]
    pub user: String,

    /// 服务端在 `LoginResp.user` 里回显的**实际生效登录身份**（运行时状态）。
    ///
    /// OIDC 下服务端用验签后的 `sub` 覆盖客户端自报的 `Login.user`，并拿它做
    /// `{user}.` 命名空间。客户端配置的 `user` 通常为空（或与 sub 不同），
    /// 所以线上代理名必须用 `wire_user()` 而不是直接读 `user`。`None` 表示
    /// 服务端没有回显（官方 frps / 尚未登录），此时回退到配置里的 `user`。
    ///
    /// 用共享 `Arc<RwLock>` 而不是给每个调用点各传一份：`cfg` 在会话、面板、
    /// visitor、P2P 之间共享，登录成功回写后所有路径立刻看到同一个身份。
    #[serde(skip)]
    pub effective_user: std::sync::Arc<std::sync::RwLock<Option<String>>>,

    /// 附加元数据，原样随 `Login` 消息发给服务端（对应 frp 的 `[metadatas]`）。
    ///
    /// 为什么要有它：很多 frp 平台（LoliaFRP、OpenFrp 之类）不给全局 auth token，
    /// 而是**靠 `metas["token"]` 认出这是哪条隧道**。平台下发的配置长这样：
    ///
    /// ```toml
    /// [metadatas]
    /// token = 'x8p5mo0u8ips3lmohc67r58mejp7uthf'
    /// ```
    ///
    /// 少了这张表，服务端只会回一句没头没尾的「FRPC 配置文件错误」。
    #[serde(default)]
    pub metas: std::collections::HashMap<String, String>,

    /// 心跳间隔（秒，官方 `transport.heartbeatInterval`）。
    ///
    /// 有符号：负数表示关闭心跳；`0` 按 `tcpMux` 回落默认值（`tcpMux = true`
    /// 时是 `-1`，否则 `30`）。解析时由 [`Self::complete`] 归一，与官方
    /// `ClientTransportConfig.Complete()` 对齐。`Default` 构造仍给 30。
    #[serde(default)]
    pub heartbeat_interval: i64,

    /// 多久没收到 Pong 就认为连接已死（秒，官方 `transport.heartbeatTimeout`）。
    ///
    /// 有符号：负数表示关闭超时判定；`0` 按 `tcpMux` 回落默认值（`tcpMux =
    /// true` 时是 `-1`，否则 `90`）。
    #[serde(default)]
    pub heartbeat_timeout: i64,

    /// 控制连接断开后的重连间隔（秒）。
    #[serde(default = "default_reconnect_interval")]
    pub reconnect_interval: u64,

    /// **首次**登录被服务端**明确拒绝**后是否直接退出（对应 frp 的 `loginFailExit`，默认 `true`）。
    ///
    /// # 与官方 0.71 的差异（针对开机自启）
    ///
    /// 官方实现里"连不上"和"认证被拒"都算登录失败，`loginFailExit = true` 时
    /// 第一次失败就退出。开机自启时网络、`proxyURL` 代理、KCP(UDP) 通道往往比
    /// frpc 晚就绪几秒，官方这种一刀切会让进程直接消失且**不再恢复**。
    ///
    /// 所以本项现在**只**管"服务端明确拒绝"（`LoginResp.error` /
    /// `ServerHello.error`：令牌错、用户被禁用、协议不兼容…）。"连不上"
    /// （拨号失败、DNS 未就绪、代理/KCP 通道未起、等待 LoginResp 超时）
    /// 一律按 1/2/4/8/10 秒退避**持续重试**，并在日志里逐次报出真实错误。
    ///
    /// **成功登录过之后**断线仍按 `reconnect_interval` 无限重连，不受本项影响。
    ///
    /// 想让"被拒"时也无限重试就写 `loginFailExit = false`。
    #[serde(default = "default_true")]
    pub login_fail_exit: bool,

    /// 线协议：默认 `frp-v1`（与原版 frp 一致，樱花这类第三方 frps 只认它），
    /// 也可以写 `frp-v2` 或照抄原版 frp 配置里的 `transport.wireProtocol`。
    #[serde(default)]
    pub protocol: Protocol,

    /// frp 模式下预先建立的工作连接数量（0 表示按需建立）。
    #[serde(default = "default_pool_count")]
    pub pool_count: i32,

    /// 是否启用 yamux 多路复用（对应 frp `transport.tcpMux`）。
    ///
    /// 开启后控制连接与所有工作连接复用同一条 TCP，能显著减少连接数。
    /// 需要服务端也允许 yamux。
    #[serde(default = "default_true")]
    pub tcp_mux: bool,

    /// 是否启用 TLS（对应 frp `transport.tls.enable`）。
    ///
    /// 与 frp 一致：默认不校验服务端证书（自签名即可）。
    ///
    /// **加 `tlsEnable` 别名。**
    ///
    /// # 原先为什么是个陷阱
    ///
    /// 这个字段**没有** `rename`，所以 TOML 里只能写 `tls_enable`；
    /// 而**同一个结构体**里紧挨着的两个字段用的是**驼峰**：
    /// `verifyServerCert`（`:1529`）与 `trustedCaFile`（`:1535`）。
    ///
    /// ⇒ 用户照着同一段配置里的风格写 `tlsEnable = true`，
    ///   **serde 静默丢弃**（`deny_unknown_fields` 没开）⇒ `tls_enable` 保持 false
    ///   ⇒ TLS 压根没开。更糟的是它还会让 `verifyServerCert = true` **一起失效**：
    ///   `tls::connect_client` 在 `enable == false` 时**第一行就返回**，
    ///   `verify` 参数被完全忽略。
    ///
    /// # 实测（`tmp/audit7/b_independent/repro_b2_tls.py`，4/4）
    ///
    /// 抓链路首字节：
    ///
    /// | 配置 | 首字节 | 结论 |
    /// |---|---|---|
    /// | `[transport.tls] enable = true` | `17 16 03 01 …` | TLS ✓ |
    /// | **`tlsEnable = true` + `verifyServerCert = true`** | `00 02 …` | **明文** ✗ |
    /// | **只写 `verifyServerCert = true`** | `00 02 …` | **明文** ✗ |
    ///
    /// 明文里直接可见：
    /// ```text
    /// "privilege_key":"35a8601c28fa58a4fdb819c451100ae6"
    /// ```
    /// 而 `privilege_key = md5(token + timestamp)` ⇒ **可直接重放登录**。
    ///
    /// # 修法
    ///
    /// 加 `alias = "tlsEnable"` —— **只放宽、不收紧**：
    /// 原来正确的 `tls_enable` 照常工作，写驼峰的也能生效（并因此真正开启 TLS）。
    /// 这是纯增量的兼容改进，不改变任何既有配置的含义。
    #[serde(default = "default_true", alias = "tlsEnable")]
    pub tls_enable: bool,

    /// TLS 的 SNI / 证书校验用的主机名，留空则用 `server_addr`。
    #[serde(default)]
    pub tls_server_name: String,

    /// 是否**校验服务端证书**。
    ///
    /// 默认 **false** —— 与官方 frp 一致（`InsecureSkipVerify = true`），
    /// 改默认会破坏"官方 frpc 零配置直连"这条承诺。
    ///
    /// # 为什么提供这个开关
    ///
    /// 原先的问题不是"默认不安全"，而是**用户没有选择**：想校验也做不到。
    /// 同仓库的 `httpc`（OIDC 那边）默认就是校验的 —— 两套默认，
    /// 而其中最需要保护的那条（控制通道）反而无法切换。
    ///
    /// # 开启后要注意
    ///
    /// * 服务端用**公开 CA 签发的证书** ⇒ 直接可用；
    /// * 服务端用**自签证书** ⇒ 必须同时把该证书填进 `trustedCaFile`，
    ///   并让 `tlsServerName` 能对上证书里的名字；
    /// * **官方 frpc 不受影响**（它自己那个 `tls.enable` 不带这个字段）——
    ///   但反过来，你开了校验之后，**官方客户端连不上你的服务端**时
    ///   那不是 bug，是它不提供证书。
    #[serde(default, rename = "verifyServerCert")]
    pub tls_verify_server_cert: bool,

    /// 用操作系统根证书校验服务端证书（官方 `transport.tls.useSystemCa`）。
    ///
    /// 与 `verifyServerCert` 不同：这是上游 0.72 的配置项。只要它或
    /// `trustedCaFile` 有一个非空，官方就会校验证书；两者同时设置时，
    /// `trustedCaFile` 是**追加**到系统根证书里的额外信任源。
    #[serde(default, rename = "useSystemCa", alias = "use_system_ca")]
    pub tls_use_system_ca: bool,

    /// 额外信任的 CA（PEM 路径），配合 `verifyServerCert = true` 用。
    ///
    /// 与官方 frp 的 `transport.tls.trustedCaFile` 同名同义。
    #[serde(default, rename = "trustedCaFile")]
    pub tls_trusted_ca_file: String,

    /// 客户端 TLS 证书（PEM，对应官方 `transport.tls.certFile`）。
    ///
    /// 仅用于服务端开启 `trustedCaFile`（mTLS）时出示身份。
    /// 与 `tls_key_file` 必须同时配置。
    #[serde(default, rename = "certFile")]
    pub tls_cert_file: String,

    /// 客户端 TLS 私钥（PEM，对应官方 `transport.tls.keyFile`）。
    #[serde(default, rename = "keyFile")]
    pub tls_key_file: String,

    /// 是否在 TLS 握手前发送 frp 自定义首字节 `0x17`
    /// （对应 frp `transport.tls.disableCustomTLSFirstByte`，这里语义相反）。
    #[serde(default)]
    pub tls_custom_first_byte: bool,

    /// 日志级别。
    #[serde(default = "default_log_level")]
    pub log_level: String,

    /// 日志落盘路径（对应 frp `log.to`）。空 / `console` = 写标准输出（默认）。
    ///
    /// 注意：**配了文件之后 stdout 就没有日志了**（与官方 frpc 一样是
    /// "控制台**或**文件"）。第三方启动器（NetTool 之类）是按行读 stdout 的，
    /// 配了它面板上会看不到日志 —— 这是官方语义，不是 bug。
    #[serde(default)]
    pub log_to: String,

    /// 日志保留天数（对应 frp `log.maxDays`，默认 3）。
    ///
    /// 官方 `LogConfig.Complete()`：`MaxDays = EmptyOr(MaxDays, 3)` —— 显式写
    /// `0` 也会折成默认 3（[`Self::complete`] 对齐）。负值原样保留，表示不清理。
    #[serde(default = "default_log_max_days")]
    pub max_days: i64,

    /// 禁用控制台日志的 ANSI 颜色（对应 frp `log.disablePrintColor`）。
    ///
    /// 默认 false = 跟随官方行为（输出到**终端**才上色，写文件本来就不上色）；
    /// 置 true 后即使输出是终端也不上色。
    #[serde(default)]
    pub disable_print_color: bool,

    // ---- 传输层 ----
    /// 与服务端之间的传输协议：`tcp`（默认）或 `quic`，需与服务端一致。
    #[serde(default = "default_transport_protocol")]
    pub transport_protocol: String,
    /// 数据面加密（官方客户端级 `[transport].useEncryption`）。
    ///
    /// 官方 `GetRealConn` 读的是 `pxy.baseCfg.Transport.UseEncryption`，
    /// `baseCfg` 就是 `ClientCommonConfig` —— 所以这个开关在**客户端级**，
    /// 作用于该客户端的**所有**代理。这一点用真实 e2e 验证过：
    /// 官方 frpc 0.71 只有写在 `[transport]` 下才真的加密数据面。
    #[serde(default, rename = "useEncryption", alias = "use_encryption")]
    pub use_encryption: bool,

    /// 数据面压缩（官方客户端级 `[transport].useCompression`）。同上。
    #[serde(default, rename = "useCompression", alias = "use_compression")]
    pub use_compression: bool,

    /// 连接服务端的超时（秒，对应 frp `dialServerTimeout`，官方默认 10）。
    ///
    /// 控制连接、以及 `tcpMux = false` 时每条新拨的工作连接都走它
    /// （官方 connector 的 `WithTimeout` 对两者同样生效）。
    /// KCP / QUIC 是另一条路，不受它影响（官方同）。
    ///
    /// `0` = 不限（跟随系统默认超时）—— 与项目其它超时项"0 = 关掉这项"
    /// 的约定一致。注意官方把 0 折算成默认 10（`EmptyOr`），这里不复刻该
    /// 折算：写 0 的意图就是明确关掉。
    ///
    /// 有符号（官方 `int64`）：负数在官方会变成 Go `net.Dialer.Timeout < 0`
    /// —— deadline 立即到期、拨号立刻以 `i/o timeout` 失败；FrpX 同样把
    /// 负数视为"立即超时"（`dial_deadline` 返回 `Some(Instant::now())`）。
    #[serde(default = "default_dial_server_timeout")]
    pub dial_server_timeout: i64,

    /// 连接服务端时绑定的本地 IP（对应 frp `connectServerLocalIP`）。
    ///
    /// 多网卡 / 多出口的机器用它指定走哪块网卡。可以只写 IP
    /// （本地端口自动取 0），也可以写 `IP:端口`。官方注释：仅 TCP /
    /// WebSocket 协议有效、KCP 不支持 —— frpx 同样只在 TCP 拨号路径生效。
    #[serde(default)]
    pub connect_server_local_ip: String,

    /// 到服务端的 TCP 连接的 keepalive 空闲时长（秒，对应 frp
    /// `dialServerKeepalive`，官方默认 7200）。
    ///
    /// 官方把它挂在拨号器上（`libnet.WithKeepAlive`），**控制连接与每条新拨的
    /// 工作连接**都生效（`tcp_mux = true` 时只有一条 yamux 载体）。frpx 在
    /// 客户端 `dial_server`（main.rs）建连成功后给 socket 打开 `SO_KEEPALIVE`
    /// 并把空闲时长设为该值 —— 连接空闲这么久后内核开始探活，对端无响应则由
    /// 内核断开。
    ///
    /// `0` 表示**不打开**（内核默认行为）—— 项目约定"0 = 关掉这项"；
    /// 官方把 0 折算成 7200，这里不复刻。
    ///
    /// 官方是 `int64`，注释明确**负数 = 关闭 keep-alive**；FrpX 用 `i64`
    /// 保留原始负值，运行期只对 `> 0` 打开（负数与 0 都等于不打开）。
    ///
    /// 只对 TCP / WebSocket 拨号生效；KCP / QUIC 是 UDP，没有 TCP keepalive。
    #[serde(default = "default_dial_server_keepalive")]
    pub dial_server_keepalive: i64,

    /// yamux 会话的保活间隔（秒，对应 frp `tcpMuxKeepaliveInterval`，官方默认 30）。
    ///
    /// 语义与落法见服务端 [`ServerConfig::tcp_mux_keepalive_interval`] 的说明
    /// （两边同源：官方在 client connector 与 server service 上设置同一个值）。
    /// 客户端侧的不同点：`tcp_mux = false` 时没有 yamux 会话，这一项无意义。
    ///
    /// `0`（以及官方允许的负数）= 关闭看门狗。
    ///
    /// 官方字段是 `int64`；负数会原样交给 Go yamux 的
    /// `KeepAliveInterval`（`time.After(负数)` 立即到期）。FrpX 用 `i64`
    /// 保留负值，运行期按 `<= 0` 统一当"关闭"。
    #[serde(default = "default_tcp_mux_keepalive_interval")]
    pub tcp_mux_keepalive_interval: i64,

    /// QUIC 心跳间隔（秒，官方 `transport.quic.keepalivePeriod`，默认 10）。
    ///
    /// 仅 `transport.protocol = "quic"` 生效；0 按官方 `util.EmptyOr` 语义
    /// 回落默认值 10。官方 `QUICOptions` 三个字段都是 Go `int`（`int64`
    /// 可写负值，`verify` 接受）；FrpX 用 `i64` 保留负值，运行期按 `<= 0`
    /// 当"未设置"回落默认。
    #[serde(default = "default_quic_keepalive_period")]
    pub quic_keepalive_period: i64,

    /// QUIC 连接空闲超时（秒，官方 `transport.quic.maxIdleTimeout`，默认 30）。
    ///
    /// 仅 `transport.protocol = "quic"` 生效；0 回落默认值 30。
    #[serde(default = "default_quic_max_idle_timeout")]
    pub quic_max_idle_timeout: i64,

    /// 一条 QUIC 连接允许对端同时打开的双向流上限（官方
    /// `transport.quic.maxIncomingStreams`，默认 100000）。
    ///
    /// **不能留成 quinn 默认的 100**：1 条控制流 + 99 条工作流就会打满，
    /// 第 100 条之后的新工作连接会一直等流配额。0 回落默认值 100000。
    #[serde(default = "default_quic_max_incoming_streams")]
    pub quic_max_incoming_streams: i64,

    // ---- xtcp 真 P2P ----
    /// 服务端牵线（rendezvous）用的 UDP 端口，需与服务端 `p2p_port` 一致。
    ///
    /// 不配置时 xtcp 只会走中继（与 stcp 相同），不会尝试打洞。
    #[serde(default)]
    pub p2p_port: Option<u16>,
    /// 是否允许 xtcp 尝试 P2P 直连；打洞失败会自动回退到中继。
    #[serde(default = "default_true")]
    pub p2p_enable: bool,

    /// xtcp 直连建好之后跑哪种传输：`quic`（默认）或 `kcp`。
    ///
    /// KCP 的重传更激进（不等 RTO、可跳包重传），在高丢包 / 高延迟链路
    /// （移动网络、跨国）上往往能压出更低延迟；代价是不自带加密 ——
    /// P2P 通道本来就要过一遍应用层口令鉴权，所以这里差别不大。
    ///
    /// 两端不必配置一致：**visitor 的选择会通过牵线服务端同步给 provider**。
    #[serde(default = "default_xtcp_transport")]
    pub xtcp_transport: String,

    /// 对称 NAT 下是否启用端口预测（默认开）。
    ///
    /// 对称 NAT 给"每换一个目的地"分配一个新公网端口，于是服务端看到的端口
    /// 根本不是 peer 之间通信用的端口 —— 官方 frp 到这里就只能回退中继。
    /// 现实里这一类 NAT 大多是**顺序分配**端口的，于是可以先采样几个端口、
    /// 推出步长、预测下一个，再把候选端口全部打一遍。
    ///
    /// 关掉它就退回官方行为（只打牵线下发的那一个地址）。
    #[serde(default = "default_true")]
    pub xtcp_port_predict: bool,

    /// 端口预测的候选窗口（往预测值之后推几个）。
    #[serde(default = "default_predict_window")]
    pub xtcp_predict_window: u16,

    /// 是否在 `Login` 里声明 FrpX 私有能力（默认开）。
    ///
    /// 开了之后，服务端才能在面板上增删本端的代理、以及让 v1 下的 UDP 报文
    /// 走二进制编码。能力**必须经服务端回显**才生效，所以连官方 frps /
    /// 第三方 frps 时对方不会回显，行为与不开完全一致。
    ///
    /// 唯一需要关掉它的场景：遇到一个会**严格校验** `Login` 字段的非 Go 实现
    /// （Go 的 `encoding/json` 会忽略未知字段，绝大多数服务端都是 Go 写的）。
    #[serde(default = "default_true")]
    pub private_caps: bool,

    /// 需要暴露的代理列表。
    #[serde(default)]
    pub proxies: Vec<ProxyConfig>,

    /// 需要接入的访客列表（stcp / xtcp）。
    #[serde(default)]
    pub visitors: Vec<VisitorConfig>,

    /// 只启动列表里点名的代理 / 访客（官方 `start`）。
    ///
    /// 官方语义：空列表 = 全部启动；非空 = 只启动名字在集合里的代理和访客。
    /// `enabled = false` 仍然优先过滤。过滤在 includes 合并之后还会再做一次，
    /// 覆盖 include 文件里带进来的代理。
    #[serde(default)]
    pub start: Vec<String>,

    /// 特性门控（官方 `featureGates`，如 `VirtualNet = true`）。
    ///
    /// 官方 v0.72.1 只认识 `VirtualNet` 这一个门控；未知名字会报错
    /// （`unrecognized feature gate: ...`），而不是静默忽略。
    /// 同时接受 FrpX 风格的 snake_case `feature_gates`。
    #[serde(default, rename = "featureGates", alias = "feature_gates")]
    pub feature_gates: std::collections::HashMap<String, bool>,

    /// 额外配置文件（官方 frpc 的 `includes`）。
    ///
    /// # 官方语义（`pkg/config/load.go` 的 `LoadAdditionalClientConfigs`）
    ///
    /// 每一项是一个**路径或 glob 模式**。加载时逐个处理：
    ///
    /// 1. 取该路径的**目录**，遍历目录下所有普通文件；
    /// 2. 用 `filepath.Match` 拿「目录 + basename」与候选文件比对；
    /// 3. 命中的文件当作一份完整 frpc 配置解析，**只取它的 `proxies` 与
    ///    `visitors`**，追加到主配置的对应列表；
    /// 4. 各文件的其它字段（`serverAddr` / `token`…）**一律忽略**。
    ///
    /// 第 4 点最容易误解：`includes` 不是"配置继承/覆盖"，而是**批量追加
    ///   代理定义**。用一个 `[proxies]` 都没写的文件配进 includes 等于什么也
    ///   不做。
    ///
    /// ```toml
    /// includes = ["conf.d/*.toml"]
    /// ```
    ///
    /// 相对路径按**进程当前工作目录**解析 —— 官方 `LoadAdditionalClientConfigs`
    /// 对原始 include 项执行 `filepath.Abs(filepath.Dir(path))`，所以
    /// `-c /etc/frpx/frpc.toml` 并不会把相对 includes 改到 `/etc/frpx/`；
    /// 它和普通相对路径一样相对 cwd。要按配置目录请写绝对路径。
    #[serde(default, alias = "include", alias = "IncludeConfigFiles")]
    pub includes: Vec<String>,

    /// xtcp 打洞前用来探测公网映射地址的 STUN 服务器（官方 frpc 的
    /// `natHoleStunServer`）。
    ///
    /// 官方先做 `nathole.Prepare([stun], ...)` 拿到自己的
    /// `XOR-MAPPED-ADDRESS`，再把它填进 `NatHoleVisitor.mapped_addrs`
    /// 交给服务端撮合。没有它只能靠"服务端看到的源地址"猜映射 —
    /// 锥形 NAT 下够用，对称 NAT / 多出口时会给错地址，打洞必然失败。
    ///
    /// ```toml
    /// natHoleStunServer = "stun.easyvoip.com:3478"
    /// ```
    ///
    /// 多个用逗号分隔，逐个尝试。官方 `Complete()` 在留空时补
    /// `stun.easyvoip.com:3478`；显式写 `""` 也会回落到该默认值。
    #[serde(
        default = "default_nat_hole_stun_server",
        rename = "natHoleStunServer",
        alias = "nat_hole_stun_server"
    )]
    pub nat_hole_stun_server: String,

    /// 解析服务端域名时用的 DNS 服务器（官方 frpc 的 `dnsServer`）。
    ///
    /// 只影响**本进程**解析服务端地址时用哪个 DNS，
    /// 不动系统设置（官方注释："If this value is empty, the system default
    /// will be used"）。
    ///
    /// 典型场景：服务端域名只在内网 DNS 里有记录，而系统 resolver 指向公网。
    ///
    /// ```toml
    /// dnsServer = "10.0.0.2"        # 端口默认 53
    /// ```
    ///
    /// 必须是 **IP**（可带端口）。用主机名指 DNS 服务器需要先解析它 ——
    /// 那是鸡生蛋问题，这里直接拒绝而不是默默失败。
    #[serde(default, alias = "dnsServer", alias = "dns_server")]
    pub dns_server: String,

    /// 连服务端时走的出站代理（官方 frpc 的 `transport.proxyURL`）。
    ///
    /// 支持 `http://` / `https://` / `socks5://` / `socks5h://`，
    /// 可带 `user:pass@`（HTTP Basic 或 SOCKS5 用户名密码）。
    ///
    /// 作用于**客户端 → 服务端**方向（控制连接与每条工作连接）——
    /// 出网受限、必须经公司代理才能出站的环境靠它。
    ///
    /// ```toml
    /// proxyURL = "socks5://user:pass@10.0.0.1:1080"
    /// ```
    ///
    /// 留空时按官方 `ClientTransportConfig.Complete()` 回落到环境变量
    /// `http_proxy`；环境里也没有才直连。
    ///
    /// ⚠ KCP / QUIC 走 UDP，**不经过**这个代理（官方同样如此）——
    /// HTTP CONNECT / SOCKS5 是 TCP 隧道，接不住 UDP 报文。
    #[serde(default, alias = "proxyURL", alias = "proxy_url")]
    pub proxy_url: String,

    /// UDP 转发的单报文缓冲上限（官方 frpc 的 `udpPacketSize`）。
    ///
    /// 与服务端同名字段同义、同默认（65507，官方默认 1500 但要保持现状
    /// 以免截断现有用户的大报文）。详见 `ServerConfig::udp_packet_size`。
    ///
    /// 官方字段是 `int64`：`-1` 也能通过 `verify`。FrpX 用 `i64` 接收，
    /// 运行期经 [`super::clamp_udp_packet_size`] 把 `<= 0` 当作未设置、
    /// 退回 FrpX 默认的 65507，超限夹到 65507。
    #[serde(
        default = "default_udp_packet_size",
        rename = "udpPacketSize",
        alias = "udp_packet_size"
    )]
    pub udp_packet_size: i64,

    // ================= 扩展配置 =================
    // 同样全部默认关闭，老的 client.toml 行为不变。
    /// 认证配置（`[auth]`）：`method = "token" | "oidc"` + `auth.oidc.*`。
    #[serde(default)]
    pub auth: crate::security::ClientAuthConfig,

    /// 动态代理的持久化（`[store]`）。
    ///
    /// 面板 / 客户端 Web UI 上临时加的代理，默认只活在内存里，进程一重启就没了。
    /// 配了 `store.path` 之后会落盘，重启时自动恢复 —— 这也是官方 frp
    /// `frpc store` 的语义。
    #[serde(default)]
    pub store: StoreConfig,

    /// 客户端自带的 Web 管理界面（`[webServer]`）。
    #[serde(default, rename = "webServer")]
    pub web_server: WebServerConfig,

    /// 独立的健康检查 / 指标监听器（官方 `metricsServer`；默认端口 0 关闭）。
    #[serde(default, rename = "metricsServer", alias = "metrics_server")]
    pub metrics_server: MetricsServerConfig,

    /// WebSocket 传输（`[transport.websocket]`）。
    #[serde(default)]
    pub websocket: crate::ws::WebSocketConfig,

    /// 是否让控制连接走 WebSocket（`transport.websocket.enable` 的等价开关）。
    ///
    /// 有些防火墙只放行 HTTP(S)，裸 TCP 一律丢包；这时把控制连接包进
    /// WebSocket 帧就能过去。走的是**同一个端口**，服务端自动识别，不用改配置。
    #[serde(default, rename = "websocketEnable")]
    pub websocket_enable: bool,

    /// HTTP Upgrade 传输（`[transport.httpUpgrade]` / `[transport.http_upgrade]`）。
    ///
    /// 握手后是裸字节流，没有 WebSocket 帧；`upgrade` 可伪装成 `websocket`。
    /// 是否启用由 `transport.protocol` 是否为 `http-upgrade` / `http-upgrade-tls`
    /// 决定，和 `websocket` 段本身不负责开关一样。
    #[serde(default)]
    pub http_upgrade: crate::http_upgrade::HttpUpgradeConfig,

    /// VirtualNet 虚拟网络（`[virtualNet]`）。
    #[serde(default, rename = "virtualNet")]
    pub virtual_net: crate::vnet::VirtualNetConfig,

    /// 解析时发现的、**官方 frp 支持但 FrpX 未实现**的字段名。
    ///
    /// 纯诊断用（`#[serde(skip)]`，不参与序列化/反序列化）：官方 frp 默认
    /// `--strict-config=true`，未知字段**直接报错**；FrpX 的 serde 不拒绝未知
    /// 字段，于是用户照官方文档写的 `useEncryption = true` 会**无声失效** ——
    /// 以为加密了，实际是明文。把名字记下来，让启动日志能明确告知。
    ///
    /// 填值见 [`crate::frp_config::unsupported_fields`]。
    #[serde(skip)]
    pub unsupported_fields: Vec<String>,

    /// 这份配置是否来自 legacy INI（`is_legacy_ini`）。
    ///
    /// 仅用于 `includes` 的格式判定（官方 `LoadAdditionalClientConfigs` 对
    /// TOML 主配置用 `LoadConfigureFromFile`；legacy 主配置的 include 则由
    /// go-ini 直接拼进同一份 INI 代理段，不要求 `[common]`）。解析期副产物，
    /// 不进配置文件、不参与序列化。
    #[serde(skip)]
    pub legacy_format: bool,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            server_addr: "127.0.0.1".into(),
            server_port: default_server_port(),
            server_work_port: None,
            token: String::new(),
            nlink: crate::nlink::ClientNLinkConfig::default(),
            client_id: default_client_id(),
            user: String::new(),
            effective_user: Default::default(),
            metas: Default::default(),
            heartbeat_interval: default_heartbeat_interval(),
            heartbeat_timeout: default_heartbeat_timeout(),
            reconnect_interval: default_reconnect_interval(),
            login_fail_exit: true,
            protocol: Protocol::default(),
            pool_count: default_pool_count(),
            tcp_mux: true,
            // 官方 0.50 起客户端默认开 TLS（TLSClientConfig.Complete）。
            tls_enable: true,
            tls_server_name: String::new(),
            // 默认**不校验**（与官方 frp 一致，保互通）；
            //   想要校验的用户显式开 verifyServerCert。
            tls_verify_server_cert: false,
            tls_use_system_ca: false,
            tls_trusted_ca_file: String::new(),
            tls_cert_file: String::new(),
            tls_key_file: String::new(),
            // 官方默认 disableCustomTLSFirstByte=true ⇔ FrpX 的
            // tls_custom_first_byte=false（不发送伪装用的 0x17 前缀）。
            tls_custom_first_byte: false,
            log_level: default_log_level(),
            log_to: String::new(),
            max_days: default_log_max_days(),
            disable_print_color: false,
            transport_protocol: default_transport_protocol(),
            dial_server_timeout: default_dial_server_timeout(),
            connect_server_local_ip: String::new(),
            dial_server_keepalive: default_dial_server_keepalive(),
            tcp_mux_keepalive_interval: default_tcp_mux_keepalive_interval(),
            quic_keepalive_period: default_quic_keepalive_period(),
            quic_max_idle_timeout: default_quic_max_idle_timeout(),
            quic_max_incoming_streams: default_quic_max_incoming_streams(),
            p2p_port: None,
            p2p_enable: true,
            xtcp_transport: default_xtcp_transport(),
            xtcp_port_predict: true,
            xtcp_predict_window: default_predict_window(),
            private_caps: true,
            proxies: Vec::new(),
            visitors: Vec::new(),
            start: Vec::new(),
            feature_gates: Default::default(),
            includes: Vec::new(),
            udp_packet_size: default_udp_packet_size(),
            proxy_url: String::new(),
            dns_server: String::new(),
            use_encryption: false,
            use_compression: false,
            nat_hole_stun_server: default_nat_hole_stun_server(),
            auth: Default::default(),
            store: Default::default(),
            web_server: Default::default(),
            metrics_server: Default::default(),
            websocket: Default::default(),
            websocket_enable: false,
            http_upgrade: Default::default(),
            virtual_net: Default::default(),
            unsupported_fields: Vec::new(),
            legacy_format: false,
        }
    }
}

// ---------------------------------------------------------------------------
// 客户端管理相关配置
// ---------------------------------------------------------------------------

/// 动态代理的持久化配置（`[store]`）。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct StoreConfig {
    /// 落盘路径。留空 = 不持久化（与老版本一致）。
    ///
    /// 目录会自动创建。文件内容是 JSON，与 FrpX 自己的格式兼容；
    /// **官方 frp 的 store 是另一套结构**（Go 的 `configmgmt` 序列化），
    /// 两者不通用 —— 换实现时需要重新加一遍代理，这一点在 README 里写明了。
    pub path: String,
}

/// Web 管理界面 TLS 配置（`[webServer.tls]`）。
///
/// 官方 frp 在服务端面板（frps `webServer`）和客户端本地面板（frpc
/// `webServer`）都接受同一组字段。FrpX 旧版只识别但明确报“未实现”；现在
/// 真正加载证书并启动 HTTPS listener。
///
/// `trustedCaFile` / `serverName` 也一并接受，保证官方 TOML 能直接解析；
/// 当前 Web 面板不做客户端证书认证，因此这两个字段不参与服务端监听。
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct WebTlsConfig {
    /// 配置里是否真的出现了 `[...tls]` 表。官方用 `*TLSConfig` 区分“没写”
    /// 与“写了空表”：空表会走校验并因缺 certFile/keyFile 被拒绝。
    #[serde(skip)]
    pub present: bool,

    /// PEM 证书链文件。
    #[serde(rename = "certFile", alias = "cert_file")]
    pub cert_file: String,

    /// PEM 私钥文件（PKCS#8 / PKCS#1 / SEC1）。
    #[serde(rename = "keyFile", alias = "key_file")]
    pub key_file: String,

    /// 可选 CA；仅为官方配置兼容保留。
    #[serde(rename = "trustedCaFile", alias = "trusted_ca_file")]
    pub trusted_ca_file: String,

    /// 可选证书名；仅为官方配置兼容保留。
    #[serde(rename = "serverName", alias = "server_name")]
    pub server_name: String,

    /// 官方共享 `TLSConfig` 中的字段；Web / metrics 监听器只接受它被设为
    /// false（官方校验："仅支持 frpc transport.tls"）。
    #[serde(default, rename = "useSystemCa", alias = "use_system_ca")]
    pub use_system_ca: bool,
}

impl WebTlsConfig {
    /// 是否配置了证书对（用于选择 TLS acceptor）。
    pub fn is_enabled(&self) -> bool {
        !self.cert_file.trim().is_empty() || !self.key_file.trim().is_empty()
    }

    /// serde 输出时是否应完全省略 `tls` 表。`present` 不参与序列化，默认
    /// 配置若仍输出一张空 `tls` 表，回读时它会被当成“显式写了空表”而校验失败。
    fn is_absent(&self) -> bool {
        !self.present
            && !self.is_enabled()
            && !self.use_system_ca
            && self.trusted_ca_file.is_empty()
            && self.server_name.is_empty()
    }

    /// 官方 `TLSConfig != nil` 的等价物：写了空 `[...tls]` 表也算已配置，
    /// 必须校验 certificate/key 成对存在。
    pub fn is_configured(&self) -> bool {
        self.present || self.is_enabled()
    }

    /// 校验 cert/key 必须成对出现。返回 `(cert, key)` 供加载器直接使用。
    pub fn files(&self) -> Result<Option<(&str, &str)>> {
        let cert = self.cert_file.trim();
        let key = self.key_file.trim();
        match (cert.is_empty(), key.is_empty()) {
            (true, true) if self.present => Err(crate::error::Error::Protocol(
                "tls.certFile must be specified when tls is enabled; certFile and keyFile must both be configured"
                    .to_string(),
            )),
            (true, true) => Ok(None),
            (false, false) => Ok(Some((cert, key))),
            _ => Err(crate::error::Error::Protocol(
                "webServer.tls.certFile 与 webServer.tls.keyFile 必须同时配置；\
                 当前只配置了其中一个"
                    .to_string(),
            )),
        }
    }
}

impl std::fmt::Debug for WebTlsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WebTlsConfig")
            .field("cert_file", &self.cert_file)
            .field("key_file", &self.key_file)
            .field("trusted_ca_file", &self.trusted_ca_file)
            .field("server_name", &self.server_name)
            .field("use_system_ca", &self.use_system_ca)
            .field("present", &self.present)
            .finish()
    }
}

/// 官方 `metricsServer`：独立的健康检查 / 指标（/ 可选 profiling）监听器。
///
/// 与 `webServer` 不同，它不提供面板页面或管理 API；`[metricsServer.tls]`
/// 与 `[webServer.tls]` 使用同一套证书字段。
#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct MetricsServerConfig {
    /// 默认仅监听回环（官方 `Complete()`：空值回落到 `127.0.0.1`）。
    pub addr: String,
    /// 0 = 不启用。
    pub port: u16,
    pub user: String,
    pub password: String,
    /// 显式开启 pprof；只保护经鉴权的 pprof 路由，`/healthz` 始终匿名。
    #[serde(
        default,
        rename = "pprofEnable",
        alias = "pprof_enable",
        alias = "PprofEnable",
        alias = "PPROFENABLE"
    )]
    pub pprof_enable: bool,
    /// `[metricsServer.tls]`。未配置时序列化省略整张表，避免空表回读被当作显式启用。
    #[serde(default, skip_serializing_if = "WebTlsConfig::is_absent")]
    pub tls: WebTlsConfig,
}

impl Default for MetricsServerConfig {
    fn default() -> Self {
        Self {
            addr: default_webserver_addr(),
            port: 0,
            user: String::new(),
            password: String::new(),
            pprof_enable: false,
            tls: WebTlsConfig::default(),
        }
    }
}

impl std::fmt::Debug for MetricsServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let pwd = if self.password.is_empty() {
            "<empty>".to_string()
        } else {
            format!("<redacted:{} chars>", self.password.chars().count())
        };
        f.debug_struct("MetricsServerConfig")
            .field("addr", &self.addr)
            .field("port", &self.port)
            .field("user", &self.user)
            .field("password", &pwd)
            .field("pprof_enable", &self.pprof_enable)
            .field("tls", &self.tls)
            .finish()
    }
}

impl MetricsServerConfig {
    pub fn is_enabled(&self) -> bool {
        self.port != 0
    }

    /// 官方 `Complete()`：空地址回落到回环 `127.0.0.1`。
    pub fn effective_addr(&self) -> &str {
        if self.addr.trim().is_empty() {
            "127.0.0.1"
        } else {
            &self.addr
        }
    }
}

/// 客户端 Web 管理界面配置（`[webServer]`）。
///
/// 官方 frpc 也有同名段落，字段名保持一致（`addr` / `port` / `user` / `password`）。
#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct WebServerConfig {
    /// 监听地址。**默认 `127.0.0.1`** —— 这个界面能动态开端口，
    /// 默认暴露到公网等于把内网敞开，需要远程访问请显式写 `0.0.0.0`
    /// 并**务必配上 user/password**。
    pub addr: String,
    /// 监听端口。0 = 不启用。
    pub port: u16,
    /// Basic Auth 用户名。留空表示不鉴权。
    pub user: String,
    /// Basic Auth 密码。
    pub password: String,

    /// 明确同意"管理界面不鉴权且对外监听"。
    ///
    /// 默认 `false` ⇒ 非回环地址 + 无凭据的组合会让客户端**拒绝启动**。
    /// 那条组合下任何能访问该端口的人都能增删隧道、直接停止客户端，
    /// 而原先只打一条 warn 就放行。置 `true` 表示知情自担风险。
    #[serde(default)]
    pub allow_insecure_remote: bool,

    /// 静态资源目录（官方 frpc 的 `webServer.assetsDir`）。
    ///
    /// 官方支持、frpx **未实现**：声明它只是为了"官方配置能解析通过"——
    /// 本结构开了 `deny_unknown_fields`，不声明的话官方配置会**直接解析失败**。
    /// 值不会被使用（FrpX 用内置页面），启动时会明确告警。
    #[serde(default, alias = "assetsDir", alias = "AssetsDir", alias = "ASSETSDIR")]
    pub assets_dir: String,

    /// pprof 性能分析开关（官方 frpc 的 `webServer.pprofEnable`）。
    ///
    /// 与官方路径一致：`/debug/pprof/profile?seconds=N`。实现是 Unix-only
    /// （pprof-rs 依赖 perf 信号与 `ucontext_t`）；Windows 上端点存在但明确
    /// 返回 501，不会静默成功或拖垮整个客户端构建。
    #[serde(
        default,
        alias = "pprofEnable",
        alias = "PprofEnable",
        alias = "PPROFENABLE",
        alias = "pprof_enable"
    )]
    pub pprof_enable: bool,

    /// 面板 HTTPS（官方 frps / frpc 的 `webServer.tls`）。
    ///
    /// 配置 `certFile` + `keyFile` 后，面板直接以 TLS 监听；HTTP 不再被
    /// 接受。客户端本地 Web 和 frps dashboard 共用这一份配置。
    #[serde(default, skip_serializing_if = "WebTlsConfig::is_absent")]
    pub tls: WebTlsConfig,
}

impl std::fmt::Debug for WebServerConfig {
    /// `password` 脱敏（本地管理界面的 Basic Auth 口令）。
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let pwd = if self.password.is_empty() {
            "<empty>".to_string()
        } else {
            format!("<redacted:{} chars>", self.password.chars().count())
        };
        f.debug_struct("WebServerConfig")
            .field("addr", &self.addr)
            .field("port", &self.port)
            .field("user", &self.user)
            .field("password", &pwd)
            .field("allow_insecure_remote", &self.allow_insecure_remote)
            .field("assets_dir", &self.assets_dir)
            .field("tls", &self.tls)
            .finish_non_exhaustive()
    }
}

impl Default for WebServerConfig {
    fn default() -> Self {
        Self {
            addr: default_webserver_addr(),
            port: 0,
            user: String::new(),
            password: String::new(),
            allow_insecure_remote: false,
            assets_dir: String::new(),
            pprof_enable: false,
            tls: WebTlsConfig::default(),
        }
    }
}

impl WebServerConfig {
    pub fn is_enabled(&self) -> bool {
        self.port != 0
    }

    /// 官方 `Complete()`：空地址回落到回环 `127.0.0.1`。
    pub fn effective_addr(&self) -> &str {
        if self.addr.trim().is_empty() {
            "127.0.0.1"
        } else {
            &self.addr
        }
    }
}

impl std::fmt::Debug for ClientConfig {
    /// 所有凭据字段脱敏。
    ///
    /// 客户端配置里含 `token`（顶层）、`webServer.password`，
    /// 以及每条代理的 `secret_key` / `http_pwd`。原来 `#[derive(Debug)]`
    /// 会把它们原样打出来。
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        fn redact(s: &str) -> String {
            if s.is_empty() {
                "<empty>".to_string()
            } else {
                format!("<redacted:{} chars>", s.chars().count())
            }
        }
        f.debug_struct("ClientConfig")
            .field("server_addr", &self.server_addr)
            .field("server_port", &self.server_port)
            .field("token", &redact(&self.token))
            .field("proxies", &self.proxies.len())
            .field("visitors", &self.visitors.len())
            .field("web_server", &self.web_server)
            .field("log_level", &self.log_level)
            .field("login_fail_exit", &self.login_fail_exit)
            .field("auth", &self.auth)
            .finish_non_exhaustive()
    }
}

impl ClientConfig {
    /// 官方 `ClientCommonConfig.Complete()` 的零值归一（Round 21 extra）。
    ///
    /// 上游 `pkg/config/load.go:390-395` 在 includes 合并之后、重名检查与校验
    /// 之前调用 `result.Common.Complete()`；`pkg/config/v1/client.go:86-101`：
    ///
    /// ```text
    /// c.ServerAddr = util.EmptyOr(c.ServerAddr, "0.0.0.0")
    /// c.ServerPort = util.EmptyOr(c.ServerPort, 7000)
    /// ```
    ///
    /// Go 的 `util.EmptyOr` 把**零值**当成未设置，所以官方 frpc 的
    /// `serverPort = 0` 会变成 `7000`、`serverAddr = ""` 会变成 `0.0.0.0`；
    /// FrpX 原先只靠 serde `default`，它只在键**不存在**时生效，显式 0 / 空串
    /// 会原样留下 —— `serverPort = 0` 时拨号地址是 `host:0`，内核直接拒连
    /// （`WSAEADDRNOTAVAIL`，os error 10049），永远登录不上。
    ///
    /// # `serverAddr = ""` 为什么归一成 `127.0.0.1` 而不是字面的 `0.0.0.0`
    ///
    /// 官方 `Complete()` 写的是 `util.EmptyOr(c.ServerAddr, "0.0.0.0")`，但 Go
    /// 的 `net.Dial` 把未指定地址 `0.0.0.0` 解释为**本机**（`net/dial.go`：
    /// "If host is empty or a literal unspecified IP address ... the local
    /// system is assumed"），所以官方 frpc 实际连的是回环。FrpX 的 dial 直接把
    /// `server_addr:server_port` 交给 `resolve_all_with` + TCP connect；在 Windows
    /// 上 `connect(0.0.0.0)` 会报 `WSAEADDRNOTAVAIL`（os error 10049），实测
    /// 不连通。这里取行为等价：空 / 全空白 → `127.0.0.1`，verify 打印与 dial
    /// 目标都能真正连上。
    ///
    /// 用户**显式**写 `serverAddr = "0.0.0.0"` 时保持原样（不擅自改写），该值
    /// 在 Linux 上可连本机，在 Windows 上仍受 `connect(0.0.0.0)` 限制。
    ///
    /// FrpX 对 `dialServerTimeout` / `dialServerKeepalive` /
    /// `tcpMuxKeepaliveInterval` 等的 “0 = 关闭” 语义是刻意的（见各字段文档），
    /// 不能照搬官方 `Complete()` 的全部 0→默认折算（例如 UDP 包长仍保留 FrpX
    /// 自己的默认值 65507）。`log.maxDays = 0` 则与官方一致折成默认 3。
    ///
    /// 由 [`finalize_client_config`] 在【解析收尾】调用：`parse_client` /
    /// `parse_client_toml` / `ClientConfig::load` / `merge_includes` 全覆盖，
    /// 幂等。非空服务器地址会去掉两侧空白（与 `ServerConfig::complete` 同口径），
    /// 避免带着空格去拼 `host:port`。
    pub fn complete(&mut self) {
        if self.server_port == 0 {
            self.server_port = i64::from(super::defaults::DEFAULT_CONTROL_PORT);
        }
        let addr = self.server_addr.trim();
        self.server_addr = if addr.is_empty() {
            "127.0.0.1".to_string()
        } else {
            addr.to_string()
        };
        // 官方 `LogConfig.Complete()` / `ClientTransportConfig.Complete()`：
        // 显式空串分别回落 info / tcp（与“没写”同义）。
        if self.log_level.is_empty() {
            self.log_level = default_log_level();
        }
        // 官方 `LogConfig.Complete()`：`MaxDays = EmptyOr(MaxDays, 3)` ——
        // 显式写 0 也折成默认 3（负值原样保留 = 不清理）。
        if self.max_days == 0 {
            self.max_days = default_log_max_days();
        }
        if self.transport_protocol.is_empty() {
            self.transport_protocol = default_transport_protocol();
        }
        // 官方 `ClientCommonConfig.Complete()`：
        // `c.NatHoleSTUNServer = util.EmptyOr(c.NatHoleSTUNServer, "stun.easyvoip.com:3478")`。
        if self.nat_hole_stun_server.is_empty() {
            self.nat_hole_stun_server = default_nat_hole_stun_server();
        }
        // 官方 `ClientTransportConfig.Complete()`：心跳的 `0`/缺省值按 `tcpMux`
        // 归一 —— `tcpMux` 默认 true 时应用层心跳关闭（`-1`），只有显式关掉
        // `tcpMux` 才回落到 30/90。负数原样保留（官方允许用负数关闭）。
        //
        // serde 缺省给 0，所以这里能区分“没写 / 写了 0”与显式正数；直接构造
        // `ClientConfig::default()` 的调用方拿到的是 30/90，不会被这里改写。
        let (default_interval, default_timeout) = if self.tcp_mux {
            (-1, -1)
        } else {
            (
                super::defaults::DEFAULT_HEARTBEAT_INTERVAL,
                super::defaults::DEFAULT_HEARTBEAT_TIMEOUT,
            )
        };
        if self.heartbeat_interval == 0 {
            self.heartbeat_interval = default_interval;
        }
        if self.heartbeat_timeout == 0 {
            self.heartbeat_timeout = default_timeout;
        }
        // 官方 `ClientTransportConfig.Complete()`：
        //   `c.ProxyURL = util.EmptyOr(c.ProxyURL, os.Getenv("http_proxy"))`
        // 没显式配 `transport.proxyURL` 时跟随环境的 `http_proxy`（Windows 上
        // 环境变量名大小写不敏感，`HTTP_PROXY` 同样会命中；与官方一致）。
        if self.proxy_url.trim().is_empty() {
            if let Some(value) = std::env::var_os("http_proxy") {
                let value = value.to_string_lossy();
                let value = value.trim();
                if !value.is_empty() {
                    self.proxy_url = value.to_string();
                }
            }
        }
    }

    /// 是否让控制连接（以及它上面的工作连接）走 WebSocket 传输。
    ///
    /// 两种写法等价，都认：
    /// - 官方原味：`transport.protocol = "websocket"`（或 `"wss"`）；
    /// - 速记开关：`transport.websocket.enable = true` / `websocketEnable = true`。
    pub fn websocket_enabled(&self) -> bool {
        // 显式选择了 HTTP Upgrade 协议时，协议优先于旧的 websocketEnable 速记。
        if self.http_upgrade_enabled() {
            return false;
        }
        self.websocket_enable
            || is_websocket(&self.transport_protocol)
            || is_wss(&self.transport_protocol)
    }

    /// WebSocket 之前是否要先做 TLS（也就是 `wss`）。
    pub fn websocket_tls(&self) -> bool {
        is_wss(&self.transport_protocol)
    }

    /// 是否走 HTTP Upgrade 传输（明文 `http-upgrade` 或带 TLS 的
    /// `http-upgrade-tls`，含 `httpupgrade` / `httpupgradetls` 别名）。
    ///
    /// 配了 `http-upgrade` 协议时即使同时留着 `websocketEnable = true`，
    /// 也按 HTTP Upgrade 走（显式协议优先于旧速记开关）。
    pub fn http_upgrade_enabled(&self) -> bool {
        is_http_upgrade(&self.transport_protocol) || is_http_upgrade_tls(&self.transport_protocol)
    }

    /// HTTP Upgrade 之前是否必须先做 TLS（也就是 `http-upgrade-tls`）。
    pub fn http_upgrade_tls(&self) -> bool {
        is_http_upgrade_tls(&self.transport_protocol)
    }

    /// 实际生效的共享密钥。
    ///
    /// `[auth] token` 与顶层 `token` 都能写；**新的优先、旧的兜底**，
    /// 与官方 frp 的 `auth.token` 展开式配置兼容。
    pub fn effective_token(&self) -> &str {
        if self.auth.token.is_empty() {
            &self.token
        } else {
            &self.auth.token
        }
    }

    /// 线上全名 `{user}.` 使用的身份前缀。
    ///
    /// 优先取服务端 `LoginResp.user` 回显的实际生效登录身份，其次回退配置
    /// 里的顶层 `user`（官方 frps 不回显时保持原行为）。
    ///
    /// **凡是拼/剥代理全名的地方都必须用它**：OIDC 下服务端以验签后的 `sub`
    /// 覆盖 `Login.user` 并作为 `{user}.` 命名空间；客户端配置 `user` 常为空
    /// （或与 sub 不同），直接读 `cfg.user` 会让客户端按无前缀名字查本地表，
    /// 把服务端回显的 `{sub}.{name}` 误判为"已删除代理"。
    pub fn wire_user(&self) -> String {
        match self.effective_user.read() {
            Ok(g) => g.clone().unwrap_or_else(|| self.user.clone()),
            Err(e) => e.into_inner().clone().unwrap_or_else(|| self.user.clone()),
        }
    }

    /// 记下服务端回显的实际生效登录身份；`None` 退回配置里的 `user`。
    ///
    /// 登录成功后以 `LoginResp.user` 回显为准更新；重连到不回显的官方 frps
    /// 时客户端可以保留启动时从 OIDC token 预读的 sub（发出去的 `{sub}.`
    /// 全名会被官方 frps 原样回显，同样自洽）。
    pub fn set_effective_user(&self, user: Option<String>) {
        match self.effective_user.write() {
            Ok(mut g) => *g = user,
            Err(e) => *e.into_inner() = user,
        }
    }

    /// 按官方 `start` 列表过滤代理与访客（空列表 = 不过滤）。
    ///
    /// 把 `start` 里的名字当成**集合**（顺序无关、重复无害）；只按原始
    /// `name` 比较（与官方一致，不涉及 `user.` 前缀）。
    pub fn apply_start_filter(&mut self) {
        if self.start.is_empty() {
            return;
        }
        let start = &self.start;
        self.proxies.retain(|p| start.iter().any(|s| s == &p.name));
        self.visitors.retain(|v| start.iter().any(|s| s == &v.name));
    }

    /// 摘掉 `enabled = false` 的代理与访客（官方 `FilterClientConfigurers`）。
    ///
    /// 与 [`Self::apply_start_filter`] 一样，必须对 **includes / store 合并后的
    /// 全集**再跑一次：主配置在解析期已经过滤过，但 include 里带进来的
    /// `enabled = false` 条目原先会原样留下并真的注册上线。
    pub fn apply_enabled_filter(&mut self) {
        self.proxies.retain(|p| p.enabled.unwrap_or(true));
        self.visitors.retain(|v| v.enabled.unwrap_or(true));
    }

    /// 校验 `featureGates`，并执行 VirtualNet 门控（官方 `validateFeatureGates`）。
    ///
    /// * 未知门控名 → 报错（官方 `unrecognized feature gate: <name>`）；
    /// * 配了 VirtualNet（`[virtualNet]` 有地址或开 autoAssign）却没开
    ///   `featureGates.VirtualNet = true` → 报错。
    pub fn validate_feature_gates(&self) -> Result<()> {
        const KNOWN_GATES: &[&str] = &["VirtualNet"];
        for name in self.feature_gates.keys() {
            if !KNOWN_GATES.iter().any(|known| known == name) {
                return Err(crate::error::Error::Protocol(format!(
                    "unrecognized feature gate: {name}"
                )));
            }
        }
        if self.virtual_net.is_enabled()
            && !self
                .feature_gates
                .get("VirtualNet")
                .copied()
                .unwrap_or(false)
        {
            return Err(crate::error::Error::Protocol(
                "VirtualNet feature is not enabled; enable it by setting the appropriate feature gate flag"
                    .to_string(),
            ));
        }
        Ok(())
    }

    /// 官方 `validateTransportConfig` 的 `heartbeatTimeout` 约束。
    ///
    /// 只有**两者都为正数**时才比较（任一方 <= 0 表示关闭，官方直接跳过）。
    /// 必须在 [`Self::complete`] 之后调用，这样缺省值/显式 0 已按 `tcpMux`
    /// 归一成官方口径：例如 `tcpMux = true`（默认）且只写
    /// `heartbeatTimeout = 10` 时，heartbeatInterval 已归为 `-1`，不能拿
    /// FrpX 的 30 秒默认去误判超时小于间隔。
    pub fn validate_heartbeat_timeout(&self) -> Result<()> {
        if self.heartbeat_interval > 0
            && self.heartbeat_timeout > 0
            && self.heartbeat_timeout < self.heartbeat_interval
        {
            return Err(crate::error::Error::Protocol(
                "invalid transport.heartbeatTimeout, heartbeat timeout should not less than heartbeat interval"
                    .to_string(),
            ));
        }
        Ok(())
    }

    /// 从配置文件加载（**自动识别 TOML / JSON / YAML / 原版 frpc 的 legacy INI**）。
    ///
    /// 走 [`parse_client`]，因此**原版 frpc 的配置文件可以直接用** ——
    /// 不管是新式 `frpc.toml` 还是老式 `frpc.ini`（樱花这类平台就是按
    /// `frpc -v` 的版本协商结果决定下发哪一种）。
    pub fn load<P: AsRef<Path>>(path: P) -> Result<Self> {
        let raw = std::fs::read_to_string(path.as_ref()).map_err(crate::error::Error::Io)?;
        // 只解码：主配置也要等 includes 合并完再统一过滤 / 校验（见
        // `finalize_client_config`），否则主配置里 `start` 尚未过滤时就把
        // 代理提前删掉了，且 include 里的草稿代理会绕过校验。
        let mut cfg = parse_client_decoded(&raw)?;
        // `includes` 合并（官方 `LoadAdditionalClientConfigs`）
        cfg.merge_includes(path.as_ref())?;
        // `start` / `enabled` 过滤、类型与结构化校验都作用在合并后的全集上
        // （官方 `FilterClientConfigurers` / `ValidateAllClientConfig` 同样如此）。
        // 主配置在 `parse_client` 里会过滤一次；不带 includes 时这里就是那唯一
        // 一次 `finalize`。
        finalize_client_config(&mut cfg)?;
        Ok(cfg)
    }

    /// 把 `includes` 里各文件的 `proxies` / `visitors` 追加进本配置。
    ///
    /// 语义严格对齐官方 `pkg/config/load.go`：
    /// * 每项是路径或 glob（`*` / `?` 由 [`glob_match`] 处理）；
    /// * 只取**目录**下的普通文件参与匹配；
    /// * 命中文件只贡献 `proxies` 与 `visitors`，其它字段全部忽略；
    /// * 相对路径以**进程当前工作目录**为基准（官方 `filepath.Abs` 实际行为；
    ///   不是主配置文件所在目录）。
    ///
    /// 合并完成后会像主配置一样走 [`finalize_client_config`]：先查未知类型与
    /// 重名，再按 `start` / `enabled` 过滤，最后校验留下代理的 tcpmux / 注解。
    /// 因此直接调用本方法拿到的也是"可启动"的全集（`load` 随后再调用一次
    /// 是幂等的）。
    ///
    /// 空列表时直接返回，不碰文件系统 —— 绝大多数部署不走这个分支。
    pub fn merge_includes(&mut self, _main_path: &Path) -> Result<()> {
        if self.includes.is_empty() {
            return Ok(());
        }

        // 官方对原始 include 项做 `filepath.Abs(filepath.Dir(path))`，相对
        // 路径因此落在进程 cwd，而不是主配置文件所在目录。
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        // include 文件按主配置的格式解释（legacy 主配置的 include 是 INI 代理段，
        // TOML 主配置的 include 只能走 TOML/JSON/YAML 解码）。
        let legacy_ini = self.legacy_format;

        // 收集所有待追加的代理 / 访客
        let mut extra_proxies: Vec<ProxyConfig> = Vec::new();
        let mut extra_visitors: Vec<VisitorConfig> = Vec::new();

        for pattern in &self.includes {
            let full = if Path::new(pattern).is_absolute() {
                PathBuf::from(pattern)
            } else {
                cwd.join(pattern)
            };

            // 目录与 basename（glob 只作用在文件名上，与官方 filepath.Match 一致）
            let dir = full
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .map(|p| p.to_path_buf())
                .unwrap_or_else(|| cwd.clone());
            let name_pat = full
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();

            if name_pat.is_empty() {
                return Err(crate::error::Error::Protocol(format!(
                    "includes 里的 [{pattern}] 没有文件名部分"
                )));
            }

            let rd = match std::fs::read_dir(&dir) {
                Ok(r) => r,
                Err(e) => {
                    return Err(crate::error::Error::Protocol(format!(
                        "includes 里的 [{pattern}] 打不开目录 {}：{e}",
                        dir.display()
                    )))
                }
            };

            // 目录内容排序后处理：让"哪个文件先加载"是确定的，
            // 否则两台机器上同名代理的报错顺序都可能不同。
            let mut names: Vec<String> = Vec::new();
            for ent in rd.flatten() {
                if ent.path().is_file() {
                    names.push(ent.file_name().to_string_lossy().into_owned());
                }
            }
            names.sort();

            for fname in names {
                if !glob_match(&name_pat, &fname) {
                    continue;
                }
                let fpath = dir.join(&fname);
                let raw = std::fs::read_to_string(&fpath).map_err(|e| {
                    crate::error::Error::Protocol(format!(
                        "读取 includes 文件 {} 失败：{e}",
                        fpath.display()
                    ))
                })?;
                let sub = parse_include_file(&raw, legacy_ini).map_err(|e| {
                    crate::error::Error::Protocol(format!(
                        "解析 includes 文件 {} 失败：{e}",
                        fpath.display()
                    ))
                })?;
                if legacy_ini {
                    // 官方 legacy `LoadAllProxyConfsFromIni` 用
                    // `proxyConfs[prefix+name] = newConf` 的 map 语义：include
                    // 里与主配置/前面的 include 同名的段 **后者覆盖前者**，
                    // 不报 duplicated（TOML 路径才在 `LoadClientConfigResult`
                    // 里做重名检查）。同名项既可能在 `self.proxies`（主配置），
                    // 也可能已在前一个 include 收集的 `extra_proxies` 里 ——
                    // 两边都要查并替换，否则两个 include 同名会被追加成两条，
                    // 最后被重名检查误拒（Round 30 review P2）。
                    for p in sub.proxies {
                        if let Some(slot) = self.proxies.iter_mut().find(|x| x.name == p.name) {
                            *slot = p;
                        } else if let Some(slot) =
                            extra_proxies.iter_mut().find(|x| x.name == p.name)
                        {
                            *slot = p;
                        } else {
                            extra_proxies.push(p);
                        }
                    }
                    for v in sub.visitors {
                        if let Some(slot) = self.visitors.iter_mut().find(|x| x.name == v.name) {
                            *slot = v;
                        } else if let Some(slot) =
                            extra_visitors.iter_mut().find(|x| x.name == v.name)
                        {
                            *slot = v;
                        } else {
                            extra_visitors.push(v);
                        }
                    }
                } else {
                    extra_proxies.extend(sub.proxies);
                    extra_visitors.extend(sub.visitors);
                }
            }
        }

        self.proxies.append(&mut extra_proxies);
        self.visitors.append(&mut extra_visitors);

        // 合并后的全集与主配置走同一套收尾：未知类型/插件、重名、`start` /
        // `enabled` 过滤、tcpmux / annotations 校验，一个都不能少。
        finalize_client_config(self)?;

        Ok(())
    }

    /// 写入一份带注释的示例配置。
    pub fn write_example<P: AsRef<Path>>(path: P) -> Result<()> {
        std::fs::write(path.as_ref(), Self::example_toml()).map_err(crate::error::Error::Io)?;
        Ok(())
    }

    /// 示例配置文本。
    /// 示例配置（手写的原因同 [`ServerConfig::example_toml`]）。
    pub fn example_toml() -> String {
        r##"# frpx-client 示例配置
# 用法：frpx-client -c client.toml
# 生成：frpx-client --gen-config client.toml

server_addr = "1.2.3.4"
server_port = 7000
token = "your_secret_token"
user = "alice"          # stcp / xtcp 的 allow_users 比对的就是它
log_level = "info"

# ---- 日志落盘（可选）----
# 默认写标准输出；配了 to 就写文件，按天轮转、按 maxDays 清理老备份。
# ★ 配了它之后 stdout 上**就没有日志了**（与官方 frpc 一样是"控制台或文件"），
#   NetTool 这类按行读 stdout 的启动器面板上会看不到日志。
# [log]
# to = "frpc.log"
# maxDays = 3                 # 0/未写 = 默认 3（官方同款）；负数 = 不清理

# ---- 线协议（对应原版 frp 的 `transport.wireProtocol`，默认就是 v1）----
# v1：原版 frp 至今的默认协议，无魔术字、消息体是裸 JSON、登录后套 AES-128-CFB。
#     樱花 / 各类第三方 frps 分支基本只认它 —— 这也是 FrpX 的默认值。
# v2：v0.70 引入的新协议，魔术字 + Hello 协商 + AES-256-GCM AEAD 帧流，
#     需要服务端也支持（frpx-server 会自动识别，无需配置）。
# 写错的表现是"连上就断"，日志里不会告诉你原因，所以拿不准就别写。
# protocol = "frp-v1"
# protocol = "frp-v2"

# ---- HTTP Upgrade 传输（101 后直接裸二进制流，无 WebSocket 帧）----
# 与 WebSocket 一样在主端口按路径自动识别；可穿过只放行 HTTP 的防火墙/代理。
# tls.enable 默认 true：明文请显式 tls.enable=false，或用 http-upgrade-tls 强制 TLS。
# 默认 Upgrade: frp；upgrade = "websocket" 可伪装成 WebSocket 服务。
# [transport]
# protocol = "http-upgrade"       # 或 "http-upgrade-tls"
# [transport.httpUpgrade]
# path = "/~!frp-upgrade"         # 必须与服务端一致
# upgrade = "frp"                 # 或 "websocket" / "ws"

# ---- 启动失败时的行为（对应原版 frp 的 loginFailExit，默认 true）----
# true：**首次**登录被服务端**明确拒绝**（令牌错 / 用户被禁用 / 协议不兼容）
#       时退出（退出码非 0），让启动器把配置错误如实报出来。
#       注意：**连不上**（网络未就绪、proxyURL / KCP(UDP) 通道还没起）不算在内，
#       会自动按 1/2/4/8/10 秒退避持续重试 —— 开机自启不再"10 秒后进程消失"。
# false：被拒绝时也无脑一直重试。手机热点 / 隧道机房抖动等场景更耐操。
# 注意：**成功登录过之后**，断线永远会自动重连，不受这一项影响。
# login_fail_exit = true

# ---- 附加元数据（原版 frp 叫 `[metadatas]`，会原样发给服务端）----
# 大多数场景不需要；但 LoliaFRP / OpenFrp 这类平台靠 metas 里的 token
# 认出隧道，从平台拿到的配置里带这一段，照抄即可。
# [metadatas]
# token = "平台给的隧道令牌"

# ---- xtcp 真 P2P ----
# 必须与服务端 p2p_port 一致；不填则 xtcp 只走中继。
p2p_port = 7002
p2p_enable = true       # 打洞失败会自动回退中继

# ---- 需要暴露出去的内网服务 ----
[[proxies]]
name = "ssh"
type = "tcp"
local_addr = "127.0.0.1:22"
remote_port = 6000

# [[proxies]]
# name = "home-web"
# type = "http"
# local_addr = "127.0.0.1:8080"
# custom_domains = ["home.example.com"]

# ---- 带宽限流（原版 frp 叫 [proxies.transport] bandwidthLimit）----
# 单位是字节/秒，写法 `KB`=1024、`KiB`=1024（与官方一致，非 1000 进制）。留空或 0 表示不限。
# bandwidth_limit = "25MB"
# bandwidth_limit_mode = "server"   # client（默认）/ server：只由该端执行限流，另一端不重复

# ---- 代理级元数据（原版 frp 叫 [proxies.metadatas]）----
# 注意和顶层 [metadatas] 是两回事：顶层那份进登录消息（平台靠它认隧道），
# 这一份随注册单条代理的 NewProxy 一起上报。大多数场景用不到。
# [proxies.metadatas]
# role = "web"

# stcp：不占公网端口，靠密钥接入
# [[proxies]]
# name = "secure-echo"
# type = "stcp"
# local_addr = "127.0.0.1:9000"
# secret_key = "same_on_both_sides"

# xtcp：优先 P2P 直连，打洞失败自动回退中继
# [[proxies]]
# name = "p2p-echo"
# type = "xtcp"
# local_addr = "127.0.0.1:9001"
# secret_key = "same_on_both_sides"

# ---- 作为访客接入别人的 stcp / xtcp ----
# [[visitors]]
# name = "echo-visitor"
# type = "xtcp"
# server_name = "p2p-echo"          # 对端的代理名
# secret_key = "same_on_both_sides"
# bind_addr = "127.0.0.1"
# bind_port = 9001
"##
        .to_string()
    }
}
