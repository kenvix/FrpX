//! frp v2 消息类型（`pkg/msg/msg.go` + `pkg/msg/wire_v2.go`）。
//!
//! 帧负载 = `2 字节大端 type_id` + `JSON`。
//! JSON 字段名与 Go `json:"...,omitempty"` 标签一致，因此这里用
//! `skip_serializing_if` 复刻 omitempty 语义，保证与官方字节兼容。

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::config::ProxyConfig;

// v2 消息 type_id（pkg/msg/wire_v2.go）
pub const TYPE_LOGIN: u16 = 1;
pub const TYPE_LOGIN_RESP: u16 = 2;
pub const TYPE_NEW_PROXY: u16 = 3;
pub const TYPE_NEW_PROXY_RESP: u16 = 4;
pub const TYPE_CLOSE_PROXY: u16 = 5;
pub const TYPE_NEW_WORK_CONN: u16 = 6;
pub const TYPE_REQ_WORK_CONN: u16 = 7;
pub const TYPE_START_WORK_CONN: u16 = 8;
pub const TYPE_NEW_VISITOR_CONN: u16 = 9;
pub const TYPE_NEW_VISITOR_CONN_RESP: u16 = 10;
pub const TYPE_PING: u16 = 11;
pub const TYPE_PONG: u16 = 12;
pub const TYPE_UDP_PACKET: u16 = 13;
/// xtcp 打洞协调用的 5 种消息（`pkg/msg/wire_v2.go` 14~18）。
pub const TYPE_NAT_HOLE_VISITOR: u16 = 14;
pub const TYPE_NAT_HOLE_CLIENT: u16 = 15;
pub const TYPE_NAT_HOLE_RESP: u16 = 16;
pub const TYPE_NAT_HOLE_SID: u16 = 17;
pub const TYPE_NAT_HOLE_REPORT: u16 = 18;
/// UDP 报文的**二进制**编码（v2 握手协商后默认用它）：
/// `pkg/msg/udp_binary.go` 的 `V2TypeUDPPacketBinary`。
pub const TYPE_UDP_PACKET_BINARY: u16 = 19;
/// FrpX 私有的服务端管理命令（面板增删代理）。
///
/// 从 100 起步是故意的：官方 frp 目前只用到 19，留足空间避免将来撞号。
/// 而且它只会出现在**双方都声明了能力**的会话里（见 [`NfrpCaps`]），
/// 官方 frpc 一辈子也不会收到这个 type_id。
pub const TYPE_SERVER_CMD: u16 = 100;
/// [`TYPE_SERVER_CMD`] 的回执。
pub const TYPE_SERVER_CMD_RESP: u16 = 101;

fn is_false(b: &bool) -> bool {
    !*b
}
fn is_zero_u16(v: &u16) -> bool {
    *v == 0
}
fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}
fn is_empty_str(s: &str) -> bool {
    s.is_empty()
}
fn is_empty_map(m: &HashMap<String, String>) -> bool {
    m.is_empty()
}

// ---------------------------------------------------------------------------
// 消息体
// ---------------------------------------------------------------------------

// **手工实现 `Debug`，`privilege_key` 打码**。
//
// 去掉 `derive(Debug)` 是为了不让 `privilege_key` 进日志。它是一条
// **可直接用来重放登录**的凭据（M3 把重放窗口压到 5 分钟，但没有消除重放），
// 一旦被 `tracing::debug!("{login:?}")` 打出来就等于把凭据写进日志文件。
//
// 这是**同一类坑的第三处**：`ServerAuthConfig` 与 `ClientAuthConfig`
//   都因为同样的原因手工实现了 `Debug`（各自带 `不得泄漏_token` 的锁定测试）。
//   本处目前**不可达**（全仓没有生产代码打印 `Login`），所以定 Low ——
//   但"等它能被打出来时再修"就晚了，而且下一个人加一行 debug 日志
//   不会有任何提示。
//
// 参照那两处的做法：敏感字段显示为 `<redacted>`，
//   非敏感字段照常显示（否则排查问题时日志毫无用处）。
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Login {
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub version: String,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub hostname: String,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub os: String,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub arch: String,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub user: String,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub privilege_key: String,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub timestamp: i64,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub run_id: String,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub client_id: String,
    #[serde(default, skip_serializing_if = "is_empty_map")]
    pub metas: HashMap<String, String>,
    #[serde(default)]
    pub pool_count: i32,
    /// 本端**支持**的 FrpX 私有能力（能力清单见 [`NfrpCaps`]）。
    ///
    /// 注意这只是"我支持"，**不等于已启用**：必须由服务端在 `LoginResp` 里
    /// 回显才算协商成功。理由见 [`NfrpCaps`] 的文档。
    #[serde(rename = "_nfrp", default, skip_serializing_if = "Option::is_none")]
    pub nfrp: Option<NfrpCaps>,
}

impl std::fmt::Debug for Login {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Login")
            .field("version", &self.version)
            .field("hostname", &self.hostname)
            .field("os", &self.os)
            .field("arch", &self.arch)
            .field("user", &self.user)
            // 凭据**绝不**进日志。空/非空也区分显示 ——
            //   长度本身是可用信息（能区分"没带凭证"与"带了错的"），
            //   所以只区分"空"与"非空"，不暴露长度。
            .field(
                "privilege_key",
                &if self.privilege_key.is_empty() {
                    "<empty>"
                } else {
                    "<redacted>"
                },
            )
            .field("timestamp", &self.timestamp)
            .field("run_id", &self.run_id)
            .field("client_id", &self.client_id)
            .field("metas", &self.metas)
            .field("pool_count", &self.pool_count)
            .field("nfrp", &self.nfrp)
            .finish()
    }
}

/// FrpX 的**私有能力协商**。
///
/// # 为什么可以往官方消息里塞字段
///
/// 官方 frps / frpc 与市面上所有第三方 frps 都是 Go 写的，解析消息用
/// `encoding/json` —— 它对**未知字段是直接忽略**的，不会因为多了一个键就报错。
/// 所以往 `Login` / `LoginResp` 里挂一个额外字段是零风险的：
///
/// * 对方是官方 frps → 它看不见这个字段，也就**永远不会回显**能力；
///   客户端拿不到回显就不开启，行为与今天完全一致；
/// * 对方是 FrpX 服务端 → 双方协商，开启增强能力。
///
/// 反过来说：**绝不能只看客户端自己声明了就启用**。否则连官方 frps 时
/// 客户端会按"已协商"行事（比如发二进制 UDP），而服务端回的是 JSON，
/// 两边直接鸡同鸭讲。所以必须由**服务端回显**才算数。
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct NfrpCaps {
    /// v1 线协议下也用二进制 UDP 报文编码。
    ///
    /// v2 本来就有（握手协商出来的），v1 官方只支持 JSON —— 而 JSON 版要把
    /// 载荷做 base64，每个包多出 ~33% 的体积加几十字节字段名。UDP 代理在
    /// v1（也就是**默认**协议）下正是最需要省这几个字节的场景。
    #[serde(default, skip_serializing_if = "is_false")]
    pub udp_binary: bool,
    /// v1 线协议下把单条消息长度上限放宽到
    /// [`crate::frp::v1::LARGE_UDP_MAX_MSG_LENGTH`]（66,060 B），让二进制
    /// UDP 报文也能承载完整的 65,507 B 数据报。
    ///
    /// 官方 v1 的 `defaultMaxMsgLength` 是 10,240：纯二进制 UDP 最大只能发
    /// 10,229 B（IPv4 remote-only），JSON 更是只有 7,638 B 左右。这个私有
    /// 能力位**只对 v1 生效**（v2 走自己的 64 KiB 帧上限，不经过 `take_msg`），
    /// 并且必须由服务端在 `LoginResp` 里回显；官方 / 老版 FrpX 对端不回显
    /// 时上限保持 10,240，发送方会按该上限安全截断并告警（见 `conn::send_msg`）。
    #[serde(default, skip_serializing_if = "is_false")]
    pub udp_large: bool,
    /// 支持服务端下发管理命令（面板上增删代理 / 踢人）。
    #[serde(default, skip_serializing_if = "is_false")]
    pub server_cmd: bool,
    /// 本客户端会在**工作连接**上携带 `privilege_key`。
    ///
    /// 为什么需要这个能力位：工作连接原先只凭 `run_id` 接入
    /// （`run_id` 还是明文 `LoginResp` 下发的），于是拿到它的人可以往
    /// 受害者的空闲工作连接池里灌自己的连接 ⇒ 用户流量被中继到攻击者（MITM）。
    ///
    /// 修这个问题有个**互通约束**：官方 frpc 默认**不给工作连接带凭证**
    /// （官方 `pkg/auth/token.go` 的 `SetNewWorkConn`：未配
    /// `additionalScopes = ["NewWorkConns"]` 时直接 `return nil`）。
    /// 实测第一版"一律要求凭证"的修法**把官方 frpc 挡死了**
    /// （服务端日志 `工作连接凭证不符` ⇒ tcp 代理完全不通）。
    ///
    /// 所以用这个能力位来**区分该期待什么**：
    ///
    /// * 客户端声明了它（FrpX ≥ 0.5.5）⇒ 它的工作连接**必须**带正确凭证，
    ///   空凭证也拒。攻击者伪造"我是官方客户端"没有用 ——
    ///   这个位是**受害者自己**登录时声明的，攻击者改不了；
    /// * 没声明（官方 frpc、或老版 FrpX）⇒ 退回"要求源 IP 与控制连接一致"，
    ///   官方 frpc 天然满足，**零兼容代价**。
    ///
    /// 这比"一律要求凭证"精确（不伤互通），也比"只看源 IP"强（有真凭证兜底），
    /// 而且对老版 FrpX 客户端向后兼容（它们不声明 ⇒ 走源 IP 回退）。
    #[serde(default, skip_serializing_if = "is_false")]
    pub work_conn_cred: bool,
}

impl NfrpCaps {
    /// 有没有任何一项被打开；没有就整个字段都不往报文里写。
    pub fn any(&self) -> bool {
        self.udp_binary || self.udp_large || self.server_cmd || self.work_conn_cred
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LoginResp {
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub version: String,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub run_id: String,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub error: String,
    /// 服务端实际生效的登录身份（NFRP 扩展，官方 frps 不回显）。
    ///
    /// OIDC 下服务端以验签后的 `sub` 覆盖 `Login.user`（`resolve_login_identity`），
    /// token 模式下也可能是 `httpPlugins` 改写后的 `user`。客户端配置的
    /// `user` 常为空或与它不同，必须靠这里的回显才能算出与服务端一致的
    /// `{user}.{name}` 线上全名。`None` = 对端未回显，客户端回退配置 `user`。
    ///
    /// 注意要区分 `None`（官方 frps）与 `Some("")`（OIDC 空 `sub`）：后者
    /// 是**已经验证过的空身份**，客户端不能再用自报的 `user` 补前缀。
    ///
    /// Round 28 NS+OC：官方 frpc **不认**这个 NFRP 扩展字段（Go
    /// `encoding/json` 忽略未知字段），线上名只按它自己配置的顶层 `user`
    /// 拼（常为空 ⇒ 无前缀，如 `echo`）。所以 NFRP 服务端不能靠回显给官方
    /// 客户端强加 `{sub}.` 前缀，必须原样接受它发来的线上名，回包也原样
    /// 回显；否则官方客户端会 `StartProxy("subject.echo")` 找不到本地 `echo`
    /// （详见 `server/src/pool.rs` 的 `ClientState::wire_user`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// 服务端**确认**启用的 FrpX 私有能力（见 [`NfrpCaps`]）。
    ///
    /// 只有这里出现了的能力才算协商成功。官方 frps 不会回这个字段。
    #[serde(rename = "_nfrp", default, skip_serializing_if = "Option::is_none")]
    pub nfrp: Option<NfrpCaps>,
    /// NLink v1 的协商结果（见 [`crate::nlink::LoginAck`]）。
    ///
    /// 编译期关掉 `nlink` feature 时这个字段**不存在**，报文与 0.6.x
    /// 逐字节一致；运行期没协商成功时是 `None`，同样不写进 JSON。
    #[cfg(feature = "nlink")]
    #[serde(rename = "_nlink", default, skip_serializing_if = "Option::is_none")]
    pub nlink: Option<crate::nlink::LoginAck>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NewProxy {
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub proxy_name: String,
    /// 客户端为这次 `NewProxy` 尝试生成的关联 ID（可选）。
    ///
    /// `NewProxyResp` 只有代理名、没有请求 ID；服务端（HTTP 插件）可以改写
    /// `proxy_name`，近帧上限的失败回执还会为了装进帧而省略名字。客户端因此
    /// 无法只靠回显名把回执对回在途尝试。带请求 ID 时服务端原样回显，客户端
    /// 就能精确结算；官方 frps / 旧服务端不认识这个字段会忽略它，客户端再退
    /// 回按名字 / 发送顺序的 FIFO 匹配。空串不序列化，报文与旧版逐字节一致。
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub request_id: String,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub proxy_type: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub use_encryption: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub use_compression: bool,
    /// 带宽上限的字符串写法（`1MB` / `500KB` / `25MB`…）。
    ///
    /// 对应官方 frpc `ProxyBaseConfig.MarshalToMsg` 里的
    /// `m.BandwidthLimit = c.Transport.BandwidthLimit.String()` —— 配了才发，
    /// 没配就是空串（`omitempty` 直接省略）。第三方平台会照它做限流校验，
    /// 所以本地配了 `[proxies.transport] bandwidthLimit` 就得原样带上去。
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub bandwidth_limit: String,
    /// 限流在哪一端执行：`client`（默认）/ `server`。
    ///
    /// frps 只有在收到的 `bandwidth_limit_mode == "server"` 且
    /// `bandwidth_limit > 0` 时才建代理级 limiter；空值 / `client` 都交给
    /// frpc 本地限流（官方 `server/proxy/proxy.go` 的 `NewProxy`）。
    ///
    /// 官方 frpc **只在值不等于默认的 `client` 时才发**
    /// （`MarshalToMsg` 里写着 `if c.Transport.BandwidthLimitMode != "client"`）。
    /// 所以发之前必须把 `client` 归一化成空串，否则报文和官方 frpc 不一致。
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub bandwidth_limit_mode: String,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub group: String,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub group_key: String,
    #[serde(default, skip_serializing_if = "is_empty_map")]
    pub metas: HashMap<String, String>,
    /// 注解键值对（frp 0.71 的 `annotations`；官方 `msg.go` 里紧跟 `Metas`）。
    ///
    /// 官方 frps 收下后**只存不查**（`server/` 下没有任何读取点，0.71 实测），
    /// 这里同样只做透传 —— 保持与官方 frpc 的报文逐字段一致。
    /// 客户端侧的键名 / 大小校验见 `config.rs` 的 `reject_bad_annotations`。
    #[serde(default, skip_serializing_if = "is_empty_map")]
    pub annotations: HashMap<String, String>,
    /// 仅 tcp / udp 使用。
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub remote_port: u16,

    // ---- http / https 使用（Go: pkg/msg/msg.go NewProxy）----
    /// 自定义域名列表，对应 frpc 的 `customDomains`。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_domains: Vec<String>,
    /// 泛域名子域前缀，配合服务端 `subdomain_host` 使用。
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub subdomain: String,
    /// 路由前缀（默认 `/`）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub locations: Vec<String>,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub http_user: String,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub http_pwd: String,
    /// 转发时重写 Host 头。
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub host_header_rewrite: String,
    /// 追加的请求头 / 响应头。
    #[serde(default, skip_serializing_if = "is_empty_map")]
    pub headers: HashMap<String, String>,
    #[serde(default, skip_serializing_if = "is_empty_map")]
    pub response_headers: HashMap<String, String>,
    /// 按 HTTP Basic Auth 用户名路由。
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub route_by_http_user: String,

    // ---- tcpmux 使用（Go: NewProxy 的 Multiplexer）----
    /// 多路复用器类型，官方目前只有 `httpconnect` 一种。
    ///
    /// 这是 `tcpmux` 代理**必须有**的字段：`tcpmux` 本身不绑端口，它把工作连接
    /// 挂到服务端 `tcpmuxHTTPConnectPort` 那个 HTTP CONNECT 复用器上，
    /// 由复用器按 CONNECT 的 host 分发。少了它服务端会报
    /// `unknown multiplexer []`（官方 `server/proxy/tcpmux.go` 的 `Run()`）。
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub multiplexer: String,

    // ---- stcp / xtcp / sudp 使用（Go: NewProxy 的 Sk / AllowUsers）----
    /// 共享密钥：visitor 必须提供相同的 `sk` 算出签名才能接入。
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub sk: String,
    /// 允许的访客用户列表；空表示只允许同用户的访客。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow_users: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NewProxyResp {
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub proxy_name: String,
    /// 对应 `NewProxy.request_id` 的回显（可选，NFRP 扩展）。
    ///
    /// 旧服务端 / 官方 frps 不回显时为空，客户端按回显名或发送顺序结算。
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub request_id: String,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub remote_addr: String,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub error: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CloseProxy {
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub proxy_name: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NewWorkConn {
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub run_id: String,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub privilege_key: String,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub timestamp: i64,
    /// NLink 零信任身份令牌（`v1.<exp>.<hmac>`）。
    ///
    /// 只有会话协商了 `CAP_IDENTITY` 才出现；官方 frps 用 Go 的
    /// `encoding/json` 解析，未知字段直接忽略，所以多挂这个键对它零影响。
    ///
    /// 与 [`LoginResp::nlink`] 一样按 feature gating：编译期关掉 `nlink`
    /// 后这个字段不存在，`NewWorkConn` 的 JSON 与 0.6.x 逐字节一致。
    #[cfg(feature = "nlink")]
    #[serde(rename = "_nlink", default, skip_serializing_if = "Option::is_none")]
    pub nlink: Option<String>,
}

#[cfg(not(feature = "nlink"))]
impl NewWorkConn {
    /// 关掉 `nlink` feature 时没有 `nlink` 字段，但调用点仍写
    /// `nlink: Default::default()`。这里提供一个同名的只读访问器，
    /// 让"取令牌"的代码不必到处写 `#[cfg]`。
    pub fn nlink(&self) -> Option<&str> {
        None
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StartWorkConn {
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub proxy_name: String,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub src_addr: String,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub dst_addr: String,
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub src_port: u16,
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub dst_port: u16,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub error: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Ping {
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub privilege_key: String,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub timestamp: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Pong {
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub error: String,
}

// ---------------------------------------------------------------------------
// visitor 连接（stcp / xtcp / sudp 的接入方）
// ---------------------------------------------------------------------------
//
// visitor 与 provider 是**两个不同的 frpc 进程**：
// * provider 注册一条 `stcp` 代理，服务端为它建一个"内部 listener"；
// * visitor 在本地 `bindAddr:bindPort` 监听，每来一个连接就新开一条工作连接，
//   先发 `NewVisitorConn` 表明身份，收到 `NewVisitorConnResp` 成功后
//   **这条连接本身就是裸字节数据通道**（不再有 frp 帧）。

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NewVisitorConn {
    /// visitor 自己的控制会话 run_id（服务端据此找到对应控制连接做校验）。
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub run_id: String,
    /// 目标代理名（provider 注册时用的 `proxy_name`）。
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub proxy_name: String,
    /// `hex(md5(secret_key + timestamp))`，与 token 鉴权算法相同。
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub sign_key: String,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub timestamp: i64,
    #[serde(default, skip_serializing_if = "is_false")]
    pub use_encryption: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub use_compression: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NewVisitorConnResp {
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub proxy_name: String,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub error: String,
}

// ---------------------------------------------------------------------------
// xtcp 打洞协调消息（1:1 对应 Go 的 msg.NatHole*）
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NatHoleVisitor {
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub transaction_id: String,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub proxy_name: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub pre_check: bool,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub protocol: String,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub sign_key: String,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub timestamp: i64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mapped_addrs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assisted_addrs: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NatHoleClient {
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub transaction_id: String,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub proxy_name: String,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub sid: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mapped_addrs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assisted_addrs: Vec<String>,
    /// 发起这次打洞的 visitor 的真实来源地址（NFRP 扩展）。
    ///
    /// 官方 frps / frpc 的 JSON 解码会忽略未知字段，所以对官方互通零影响；
    /// NFRP 服务端把 visitor 控制连接的 peer 填进来，provider 才能在 P2P 直连
    /// 上写出与中继路径一致的 PROXY 协议头 / 插件 XFF 来源地址。
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub src_addr: String,
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub src_port: u16,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub dst_addr: String,
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub dst_port: u16,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PortsRange {
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub from: i64,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub to: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NatHoleDetectBehavior {
    /// `sender` 或 `receiver`。
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub role: String,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub mode: i64,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub ttl: i64,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub send_delay_ms: i64,
    /// 官方 frp 的 JSON 字段名是 `read_timeout`（单位毫秒）。
    ///
    /// 早期 FrpX 自己写成了 `read_timeout_ms`，官方 frpc 收到后只会看到
    /// 未知字段并落到默认值 0 —— 打洞一端会立刻超时。这里以官方字段为准，
    /// 同时保留旧字段名作为反序列化别名，避免已有 FrpX 测试/客户端配置失效。
    #[serde(
        default,
        rename = "read_timeout",
        alias = "read_timeout_ms",
        skip_serializing_if = "is_zero_i64"
    )]
    pub read_timeout_ms: i64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub candidate_ports: Vec<PortsRange>,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub send_random_ports: i64,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub listen_random_ports: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NatHoleResp {
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub transaction_id: String,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub sid: String,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub protocol: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub candidate_addrs: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assisted_addrs: Vec<String>,
    #[serde(default)]
    pub detect_behavior: NatHoleDetectBehavior,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub error: String,
    /// 同 [`NatHoleClient::src_addr`]：NFRP 服务端在发给 provider 的响应里带上
    /// visitor 的 peer，供官方 NatHole provider 写 PROXY 头 / 插件 XFF。
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub src_addr: String,
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub src_port: u16,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub dst_addr: String,
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub dst_port: u16,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NatHoleSid {
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub transaction_id: String,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub sid: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub response: bool,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub nonce: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NatHoleReport {
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub sid: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub success: bool,
}

// ---------------------------------------------------------------------------
// FrpX 私有的服务端管理命令（面板：增删代理 / 踢人）
// ---------------------------------------------------------------------------
//
// 官方 frp 的消息类型表里没有"服务端让客户端加一条代理"这种东西 ——
// 官方的做法要么是改配置文件后热重载，要么是 frpc 自己开一个管理 API。
// 想让**面板**直接下发，就必须有这条消息。
//
// 安全边界很清楚：服务端只会在客户端于 `Login` 里声明了 `server_cmd`
// 能力时才发它（见 [`NfrpCaps`]），官方 frpc 永远不会收到。

/// 面板下发的管理命令：新增一条代理。
pub const CMD_ADD_PROXY: &str = "add_proxy";
/// 面板下发的管理命令：停掉一条代理。
pub const CMD_REMOVE_PROXY: &str = "remove_proxy";

/// 服务端 → 客户端的管理命令。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServerCmd {
    /// 命令 ID，回执里**原样带回**。
    ///
    /// 服务端靠它把 `ServerCmdResp` 对回自己正在等的那条命令 ——
    /// 面板一次只发一条，但控制连接上还跑着心跳、工作连接请求，
    /// 没有 ID 就只能"收到回执就算这条成了"，并发时必然串行出错。
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub id: String,
    /// [`CMD_ADD_PROXY`] / [`CMD_REMOVE_PROXY`]。
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub op: String,
    /// 目标代理名（**不带** `{user}.` 前缀，客户端自己会加）。
    ///
    /// `add_proxy` 时若与 `proxy.name` 不一致，以 `proxy.name` 为准；
    /// 新服务端为省帧空间可以完全省略这个重复字段（`proxy` 里已经有一份
    /// `name`）。`remove_proxy`（含回滚）没有 `proxy`，仍必须携带它。
    /// 统一用 [`ServerCmd::local_proxy_name`] 取实际目标名。
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub proxy_name: String,
    /// `add_proxy` 时携带的整条代理配置（原版 frp `[[proxies]]` 的 JSON 形态）。
    ///
    /// 用 `serde_json::Value` 而不是 `ProxyConfig`：这条消息要能被任何版本的
    /// 客户端解析，配置结构体演进时不该因为一个字段改名就把整条命令打废。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy: Option<serde_json::Value>,
    /// 给人看的理由（会进客户端日志）。
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub reason: String,
    /// 回滚命令专用：失败的那次 `add_proxy` 的 [`ServerCmd::id`]。
    ///
    /// 客户端据此判断"这条回滚针对的是哪次新增"：同一代理名可能有两次
    /// 重叠的面板新增，旧的那次失败回滚不能把后来成功的新条目删掉。
    /// 旧服务端不下发该字段（空串）⇒ 客户端退化为按名字删除的旧行为。
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub rollback_of: String,
    /// 回滚命令专用：服务端是否已经把**覆盖前的旧注册**恢复（或原样保留）。
    ///
    /// `true` ⇒ 客户端应恢复本地快照里的旧动态配置，且**不能**补发
    /// `CloseProxy`（否则会把服务端刚恢复好的旧监听器注销掉）；
    /// `false` ⇒ 普通删除（本来就没有旧配置，或服务端恢复旧注册失败）。
    #[serde(default, skip_serializing_if = "is_false")]
    pub rollback_restore: bool,
}

impl NewProxy {
    pub fn from_config(p: &ProxyConfig, user: &str) -> Self {
        // 线上名字 = `{user}.{name}`，与官方 frpc 的 `wireName` 对齐
        let proxy_name = crate::util::add_user_prefix(user, &p.name);

        // 官方 frpc 只在值**不等于默认的 `client`** 时才发 `bandwidth_limit_mode`
        // （`MarshalToMsg` 里写着 `if c.Transport.BandwidthLimitMode != "client"`），
        // 所以这里把 `client` 归一化成空串，报文才能和官方 frpc 逐字段一致。
        let bandwidth_limit_mode = if p.bandwidth_limit_mode.eq_ignore_ascii_case("client") {
            String::new()
        } else {
            p.bandwidth_limit_mode.clone()
        };

        let mut m = NewProxy {
            proxy_name,
            proxy_type: p.proxy_type.clone(),
            // 带宽上限：官方 frpc 会原样上报，平台拿它做限流校验
            bandwidth_limit: p.bandwidth_limit.clone(),
            bandwidth_limit_mode,
            // 这里放的是**代理级** `[proxies.metadatas]`，不是顶层 `[metadatas]`。
            //   官方 frpc 的 `MarshalToMsg` 写的是 `m.Metas = c.Metadatas`，
            //   顶层那份只进登录消息（`Login.Metas`）。
            metas: p.metas.clone(),
            // 官方 frpc 的 `MarshalToMsg`：`m.Annotations = c.Annotations`
            //   （基础代理配置对所有类型都带）—— 只透传，不解读。
            annotations: p.annotations.clone(),
            // 数据面开关必须上报：服务端靠它决定要不要解密/解压。
            //
            // 漏传的后果是最难查的那种：客户端加密了、服务端当明文
            // 透传，用户看到“能连上但数据全乱”。实测就是这样发现的。
            use_encryption: p.use_encryption,
            use_compression: p.use_compression,
            ..Default::default()
        };

        match p.proxy_type.as_str() {
            "http" | "https" => {
                m.custom_domains = p.custom_domains.clone();
                m.subdomain = p.subdomain.clone();
                m.locations = p.locations.clone();
                m.http_user = p.http_user.clone();
                m.http_pwd = p.http_pwd.clone();
                m.route_by_http_user = p.route_by_http_user.clone();
                m.host_header_rewrite = p.host_header_rewrite.clone();
                // 普通 `http` 代理的 HeaderOperations（官方 HTTPProxyConfig
                // .RequestHeaders/.ResponseHeaders.Set）：服务端 vhost 拿到
                // NewProxy 后按官方顺序应用；此前配置解析层丢弃、这里也没发。
                // ProxyConfig 用 BTreeMap 保序；线上 NewProxy 字段仍是 HashMap。
                m.headers = p.request_headers.clone().into_iter().collect();
                m.response_headers = p.response_headers.clone().into_iter().collect();
                m.group = p.group.clone();
                m.group_key = p.group_key.clone();
            }
            // stcp / xtcp / sudp：不带 remote_port，靠共享密钥 + visitor 接入
            // （sudp 与 stcp 同一套鉴权，只是数据面是 UDP）
            "stcp" | "xtcp" | "sudp" => {
                m.sk = p.secret_key.clone();
                m.allow_users = p.allow_users.clone();
            }
            // tcpmux：和 http 一样靠**域名**路由（服务端那个 CONNECT 复用器按 host 分发），
            // 但没有 `locations` —— 官方 `TCPMuxProxyConfig` 里确实没有这个字段，
            // 多发一个空 `locations` 反而会和官方 frpc 的报文对不上。
            "tcpmux" => {
                m.custom_domains = p.custom_domains.clone();
                m.subdomain = p.subdomain.clone();
                m.multiplexer = p.multiplexer.clone();
                m.http_user = p.http_user.clone();
                m.http_pwd = p.http_pwd.clone();
                m.route_by_http_user = p.route_by_http_user.clone();
                m.group = p.group.clone();
                m.group_key = p.group_key.clone();
            }
            // tcp / udp：remote_port + 负载均衡分组
            _ => {
                m.remote_port = p.remote_port;
                m.group = p.group.clone();
                m.group_key = p.group_key.clone();
            }
        }

        m
    }
}

impl ServerCmd {
    /// 命令实际操作的本地代理名（**不带** `{user}.` 前缀）。
    ///
    /// `add_proxy` 时以 `proxy.name` 为准：新服务端可以省略重复的外层
    /// `proxy_name` 以躲开线协议帧上限；旧服务端两份都带时也按同一口径
    /// （与字段注释里"不一致以 `proxy.name` 为准"一致）。解析不出配置里的
    /// 名字（缺字段 / 类型不对 / 空串）时退回外层字段，至少让错误回执能带上
    /// 原来的名字和 id。
    ///
    /// `remove_proxy` / 回滚没有 `proxy` 字段，直接返回外层 `proxy_name`。
    pub fn local_proxy_name(&self) -> &str {
        if self.op == CMD_ADD_PROXY {
            if let Some(name) = self
                .proxy
                .as_ref()
                .and_then(|p| p.get("name"))
                .and_then(|v| v.as_str())
            {
                if !name.is_empty() {
                    return name;
                }
            }
        }
        &self.proxy_name
    }

    /// 把 `proxy` 字段反序列化成配置类型。
    ///
    /// 放在这里而不是客户端里，是为了让「命令里的 JSON → 代理配置」只有一份实现：
    /// 配置结构体将来改字段名时不用两处改。失败只返回人话错误串 ——
    /// 这条路径的错误是要原样显示到面板上的。
    pub fn proxy_config<T: serde::de::DeserializeOwned>(&self) -> Result<T, String> {
        let v = self
            .proxy
            .clone()
            .ok_or_else(|| "add_proxy 缺少 proxy 配置".to_string())?;
        serde_json::from_value(v).map_err(|e| format!("解析代理配置失败：{e}"))
    }
}

/// 客户端 → 服务端：命令执行结果。
///
/// 面板是同步等这个回包的（超时就当成"已下发但结果未知"），
/// 所以客户端**必须**对每条 `ServerCmd` 回一条，哪怕失败了。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServerCmdResp {
    /// 对应 [`ServerCmd::id`]。
    ///
    /// 服务端按它把回执对回等待中的命令，不依赖 `proxy_name`；超长回执可以
    /// 省略外层 `proxy_name`（见该字段说明）。
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub id: String,
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub op: String,
    /// 目标代理名。
    ///
    /// `add_proxy` 成功且带 `previous_proxy` 时，客户端为节省帧空间可以省略
    /// 这个外层名字（旧 `NewProxy` 里已经有一份）；服务端按等待中的
    /// `add_proxy` 的线上名配对。回执超过帧上限时外层名字本身也可能被省略。
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub proxy_name: String,
    /// 空串表示成功。
    #[serde(default, skip_serializing_if = "is_empty_str")]
    pub error: String,
    /// `add_proxy` 成功时：客户端实际会使用的数据面加密开关。
    ///
    /// 是代理级 `useEncryption` 与客户端级 `[transport].useEncryption` 取或
    /// 之后的结果 —— 服务端只能从客户端这里得知客户端级开关，必须把它写进
    /// 注册的 `NewProxy`，否则客户端加密工作连接、服务端却按明文透传。
    #[serde(default, skip_serializing_if = "is_false")]
    pub use_encryption: bool,
    /// `add_proxy` 成功时：客户端实际会使用的数据面压缩开关（同上）。
    #[serde(default, skip_serializing_if = "is_false")]
    pub use_compression: bool,
    /// `add_proxy` 成功覆盖了已有动态代理时：旧条目的线上 `NewProxy`（含
    /// 客户端级加密/压缩开关）。服务端注册失败回滚时据此原样恢复旧注册。
    ///
    /// 该字段只是**快照缺失时的兜底**：服务端优先用自己保存的
    /// `registered_wires` 快照，并对客户端回报的内容重跑 NewProxy 插件与 RBAC。
    /// 回执要超出当前线协议上限（v2 帧 65,536 / v1 消息体 66,060 或默认
    /// 10,240）时，客户端会依次省略其中的 `proxy_name`（服务端用 pending
    /// 的线上名回填），再不行就整条省略（服务端回退 `registered_wires`）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_proxy: Option<serde_json::Value>,
}

// ---------------------------------------------------------------------------
// UDP 数据包（UDP 代理专用：走**专用工作连接**，一端一个）
// ---------------------------------------------------------------------------

/// 把 IP 归一到 Go `net.IP.To4()` 优先的视角。
///
/// 官方 frp 的 v1 JSON 走 `net.IP.MarshalText`（`IP.String()`），v2 二进制走
/// `validateBinaryUDPAddr` 的 `To4()` 分支：两者都会把 IPv4-mapped IPv6
/// （`::ffff:a.b.c.d`）当作**纯 IPv4**，`::ffff:127.0.0.1` 在线上的形态是
/// `"127.0.0.1"` / family 4，而不是 family 6。
///
/// 双栈 UDP socket（`proxyBindAddr="::"`）收到 IPv4 报文时，内核交给用户态的
/// 恰恰是 `::ffff:a.b.c.d`；不做这层归一就会发出 Go 侧不认可的地址形态：
/// v1 下 frpc 回包会把地址规范化成 `127.0.0.1`，导致 `seen_ips` 字面比较落空；
/// v2 下 `To4()` 非空又带着 zone，触发 `IPv4 zone is forbidden`。
pub fn canonicalize_udp_ip(ip: std::net::IpAddr) -> std::net::IpAddr {
    match ip {
        std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => std::net::IpAddr::V4(v4),
            None => std::net::IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

/// Go `net.UDPAddr` 的 JSON 形态。
///
/// Go 结构体没有 json tag，所以字段名就是 `IP` / `Port` / `Zone`，
/// 且**不带 omitempty**，正常序列化时三个字段都会出现。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UdpAddr {
    #[serde(rename = "IP", default)]
    pub ip: String,
    #[serde(rename = "Port", default)]
    pub port: u16,
    #[serde(rename = "Zone", default)]
    pub zone: String,
}

impl UdpAddr {
    /// 从 socket 地址构造线上形态，字段口径与 Go 的 `sockaddrToUDP` +
    /// `net.IP.MarshalText` / `validateBinaryUDPAddr` 对齐：
    ///
    /// * IPv4-mapped IPv6（双栈 `[::]` socket 上的 IPv4 访客）→ 纯 IPv4，
    ///   zone 恒为空（Go 的 `To4()` 优先；mapped 地址带 zone 在 v2 里非法）；
    /// * IPv6 的 `scope_id == 0` → 空 zone（Go `zoneCache.name(0) == ""`），
    ///   不再写 `"0"`；真正带 scope 的 IPv6 仍保留十进制 scope id。
    pub fn from_socket(addr: &std::net::SocketAddr) -> Self {
        match addr {
            std::net::SocketAddr::V4(v4) => Self {
                ip: v4.ip().to_string(),
                port: v4.port(),
                zone: String::new(),
            },
            std::net::SocketAddr::V6(v6) => {
                if let Some(v4) = v6.ip().to_ipv4_mapped() {
                    return Self {
                        ip: v4.to_string(),
                        port: v6.port(),
                        zone: String::new(),
                    };
                }
                Self {
                    ip: v6.ip().to_string(),
                    port: v6.port(),
                    zone: if v6.scope_id() == 0 {
                        String::new()
                    } else {
                        v6.scope_id().to_string()
                    },
                }
            }
        }
    }

    pub fn to_socket(&self) -> Option<std::net::SocketAddr> {
        let ip: std::net::IpAddr = self.ip.parse().ok()?;
        // mapped 地址统一成 V4：回写（`send_to`）和 `seen_ips` 比较都用
        // 同一个视角，官方 frpc 在 v1 回包里给出的就是 `127.0.0.1`。
        match canonicalize_udp_ip(ip) {
            std::net::IpAddr::V4(v4) => Some(std::net::SocketAddr::V4(
                std::net::SocketAddrV4::new(v4, self.port),
            )),
            std::net::IpAddr::V6(v6) => {
                // Round 25：zone 必须落进 `SocketAddrV6::scope_id`，否则
                // link-local / 带 scope 的 IPv6 `send_to` 无法选择接口。
                // 数字 zone 直接当接口索引；接口名复用 dns 模块的本地接口表
                // （Unix `if_nametoindex`、Windows FriendlyName → IfIndex）。
                // 解析不到时保留旧行为退化为 scope_id=0：`SocketAddr` 装不下
                // 接口名字符串，返回 None 会让带未知 zone 的包在转发中途被丢。
                let scope_id = if self.zone.is_empty() {
                    0
                } else {
                    match crate::dns::parse_scope_id(&self.zone) {
                        Some(id) => id,
                        None => {
                            tracing::trace!(
                                zone = %self.zone,
                                "UDP 地址的 IPv6 zone 无法解析为接口索引，scope_id 退化为 0"
                            );
                            0
                        }
                    }
                };
                Some(std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
                    v6, self.port, 0, scope_id,
                )))
            }
        }
    }

    /// 用作会话 map 的 key（与 frp 的 `UDPAddr.String()` 语义一致）。
    ///
    /// **必须消掉 IPv6 的歧义**。
    ///
    /// 原先直接 `format!("{}:{}", self.ip, self.port)`，而 IPv6 地址**自身
    /// 就含冒号** ⇒ 表示不唯一：
    ///
    /// | 地址 | 拼接结果 | 另一组能拼出同一个串的地址 |
    /// |---|---|---|
    /// | `::1` + 8080 | `::1:8080` | `::1:8080`？也可读成 `::1:80` 带端口 `80`… |
    /// | `2001:db8::1` + 443 | `2001:db8::1:443` | `2001:db8::1:443` + 0 等 |
    ///
    /// 两个后果：
    /// * **会话串访客**：两个不同的 (ip, port) 得到同一个 key ⇒
    ///   后者的 UDP 响应被写回前者（`udp_proxy` 按 key 分发）；
    /// * **会话爆炸**：同一个对端因表示差异产生多个 key，
    ///   每个都建独立 socket，`max_conns` 计数被绕过。
    ///
    /// 修法：**IPv6 一律加方括号**（RFC 3986 的写法），并带上 zone ——
    /// 这样 `[::1]:8080` 只有唯一一种解读。IPv4 保持原样
    /// （`1.2.3.4:80` 本就无歧义，且**不改它**才能与既有 map 语义、
    /// 以及官方 frp 的 v4 行为完全一致）。
    ///
    /// **Round 21**：IPv4-mapped IPv6 按 Go `net.IP.To4()` 的视角归成纯 IPv4
    /// 再拼 key（`::ffff:127.0.0.1` → `127.0.0.1:port`）。否则同一个访客会因
    /// 服务端/官方 frpc 的表示差异得到两个 key（`[::ffff:127.0.0.1]:port` 与
    /// `127.0.0.1:port`），建出两条会话、各开一个本地 socket。
    pub fn key(&self) -> String {
        // 判据用"解析出来的地址是不是 v6"，而不是"串里有没有冒号" ——
        // 后者对畸形输入会误判。畸形输入沿用旧的 IPv4 形态拼接。
        let Ok(ip) = self.ip.parse::<std::net::IpAddr>() else {
            return format!("{}:{}", self.ip, self.port);
        };
        match canonicalize_udp_ip(ip) {
            std::net::IpAddr::V4(v4) => format!("{}:{}", v4, self.port),
            std::net::IpAddr::V6(v6) => {
                if self.zone.is_empty() {
                    format!("[{}]:{}", v6, self.port)
                } else {
                    format!("[{}%{}]:{}", v6, self.zone, self.port)
                }
            }
        }
    }
}

impl std::fmt::Display for UdpAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.zone.is_empty() {
            write!(f, "{}:{}", self.ip, self.port)
        } else {
            write!(f, "{}%{}:{}", self.ip, self.zone, self.port)
        }
    }
}

/// frp `msg.UDPPacket`：`Content []byte` + 两个地址。
///
/// Go 侧 `[]byte` 在 JSON 里是 **base64**，这里用自定义 serde 复刻。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UdpPacket {
    /// 负载（JSON 里是 base64 字符串）。
    #[serde(
        rename = "c",
        default,
        with = "b64_opt",
        skip_serializing_if = "Option::is_none"
    )]
    pub content: Option<Vec<u8>>,
    /// 本地地址（frp 服务端发往客户端时为 None）。
    #[serde(rename = "l", default, skip_serializing_if = "Option::is_none")]
    pub local_addr: Option<UdpAddr>,
    /// 访客地址：服务端 → 客户端方向用于标识"这条报文属于哪个访客"，
    /// 客户端 → 服务端方向用于告诉服务端把响应写回谁。
    #[serde(rename = "r", default, skip_serializing_if = "Option::is_none")]
    pub remote_addr: Option<UdpAddr>,
}

impl UdpPacket {
    pub fn new(payload: &[u8], remote: &std::net::SocketAddr) -> Self {
        Self {
            content: Some(payload.to_vec()),
            local_addr: None,
            remote_addr: Some(UdpAddr::from_socket(remote)),
        }
    }

    pub fn payload(&self) -> &[u8] {
        self.content.as_deref().unwrap_or(&[])
    }

    /// 返回一个载荷被截断到 `max_payload` 字节的副本（其余字段不变）。
    ///
    /// 仅在载荷确实超过当前链路消息上限时由 `conn::send_msg` 使用；
    /// 正常（不超限）路径不复制报文，仍走零拷贝的 headroom 编码。
    pub fn with_payload_truncated(&self, max_payload: usize) -> Self {
        let n = max_payload.min(self.payload().len());
        Self {
            content: Some(self.payload()[..n].to_vec()),
            local_addr: self.local_addr.clone(),
            remote_addr: self.remote_addr.clone(),
        }
    }
}

// ---------------------------------------------------------------------------
// UDP 报文的二进制编码（v2 协商 codec = binary）
// ---------------------------------------------------------------------------
//
// 帧负载 = `type(2, 固定 19)` + body，body 布局：
//
// ```text
// flags(1)   bit0=带本地地址 bit1=带远端地址（远端必须带）
// [local addr]
// remote addr
// payload 长度(2, 大端)
// payload
//
// addr = family(1: 4 或 6) + ip(4/16) + port(2, 大端) + zoneLen(1) + zone
// ```
//
// 相比 JSON 版省掉了 base64 与 JSON 开销，是官方 frp 当前版本的默认选择。

const UDP_BINARY_FLAG_LOCAL: u8 = 1 << 0;
const UDP_BINARY_FLAG_REMOTE: u8 = 1 << 1;
/// 单个 UDP 载荷上限（Go `MaxUDPPayloadSize`）。
pub const MAX_UDP_PAYLOAD_SIZE: usize = 65507;
/// 一个 UDP 地址在二进制编码里的**最坏**字节数：
/// family(1) + IPv6(16) + port(2) + zoneLen(1) + zone(255) = 275。
pub const MAX_UDP_ADDR_WIRE_LEN: usize = 1 + 16 + 2 + 1 + 255;
/// 二进制 UDP 报文体的最大合法长度（不含 v1 的 9 字节帧头 / v2 的类型号）：
/// flags(1) + 两个最坏 IPv6 地址(2 × 275) + 载荷长度(2) + 最大载荷(65,507)
/// = **66,060**。
///
/// v1 的 `udp_large` 能力把单条消息上限放宽到这个值；它与 65,507 B 的最大
/// 数据报严格对齐：正常的 IPv4 remote-only 报文 body 只有 65,518 B，只有
/// 同时带两个 255 字节 zone 的 IPv6 地址这种极端形态才会刚好顶到 66,060 B。
pub const MAX_UDP_BINARY_BODY_SIZE: usize =
    1 + 2 * MAX_UDP_ADDR_WIRE_LEN + 2 + MAX_UDP_PAYLOAD_SIZE;

/// 编码二进制 UDP 报文体（不含 type 前缀）。
pub fn encode_udp_binary(pkt: &UdpPacket) -> Result<Vec<u8>, crate::error::Error> {
    encode_udp_binary_with_headroom(pkt, 0)
}

/// 与 [`encode_udp_binary`] 字节完全相同，但在 body 前面预留 `headroom` 字节。
///
/// 返回的 `Vec` 前 `headroom` 字节是 0，`[headroom..]` 才是报文体；容量按
/// `headroom + 精确 body 长度` 一次分配，不产生 realloc。调用方可以直接在
/// 预留区写 v1/v2 帧头（见 `v1::finish_msg`），省掉编码后的整块拷贝。
///
/// body 精确长度 = `flags(1) + [local addr] + remote addr + payload_len(2) +
/// payload`，其中 IPv4 地址 8 字节、IPv6 地址 `20 + zone.len()` 字节。
pub fn encode_udp_binary_with_headroom(
    pkt: &UdpPacket,
    headroom: usize,
) -> Result<Vec<u8>, crate::error::Error> {
    let mut flags = UDP_BINARY_FLAG_REMOTE;
    if pkt.local_addr.is_some() {
        flags |= UDP_BINARY_FLAG_LOCAL;
    }

    // 先按写入顺序精确算出 body 长度（同时校验地址），一次分配到位。
    // 旧实现按 8 + payload 预留：IPv4 实际至少 11 + payload，IPv6 至少
    // 24 + payload，导致最后追加 payload 时几乎每个包都触发 realloc 和
    // 整块拷贝（65 KiB 载荷时尤其明显）。
    let body_len = udp_binary_body_len(pkt)?;
    let mut body = Vec::with_capacity(headroom + body_len);
    if headroom != 0 {
        body.resize(headroom, 0);
    }
    body.push(flags);
    if let Some(local) = &pkt.local_addr {
        put_udp_addr(&mut body, local)?;
    }
    let remote = pkt
        .remote_addr
        .as_ref()
        .expect("udp_binary_body_len 已校验远端地址");
    put_udp_addr(&mut body, remote)?;
    body.extend_from_slice(&(pkt.payload().len() as u16).to_be_bytes());
    body.extend_from_slice(pkt.payload());
    debug_assert_eq!(body.len(), headroom + body_len);
    Ok(body)
}

/// 二进制 UDP 报文体在载荷之外的开销：`flags + [local addr] + remote addr + 长度`。
///
/// 只校验地址（与编码器同口径）；载荷长度由调用方另行限制。
fn udp_binary_overhead(pkt: &UdpPacket) -> Result<usize, crate::error::Error> {
    use crate::error::Error;
    let remote = pkt
        .remote_addr
        .as_ref()
        .ok_or_else(|| Error::Protocol("UDP 报文缺少远端地址".into()))?;
    let local_len = match &pkt.local_addr {
        Some(local) => udp_addr_wire_len(local)?,
        None => 0,
    };
    let remote_len = udp_addr_wire_len(remote)?;
    Ok(1 + local_len + remote_len + 2)
}

/// 二进制 UDP 报文体的精确长度（不含 headroom），同时校验地址与载荷上限。
pub fn udp_binary_body_len(pkt: &UdpPacket) -> Result<usize, crate::error::Error> {
    use crate::error::Error;
    if pkt.payload().len() > MAX_UDP_PAYLOAD_SIZE {
        return Err(Error::Protocol(format!(
            "UDP 载荷 {} 字节超过上限 {}",
            pkt.payload().len(),
            MAX_UDP_PAYLOAD_SIZE
        )));
    }
    Ok(udp_binary_overhead(pkt)? + pkt.payload().len())
}

/// 在 `limit` 字节的 v1 消息体上限下，这个包的**二进制**编码最多能承载多少载荷。
///
/// `Ok(None)` 表示连空载荷都放不下（地址开销已经超过上限）；`Err` 表示地址
/// 非法（与编码器同口径）。返回值不会超过 [`MAX_UDP_PAYLOAD_SIZE`]。
pub fn max_udp_binary_payload(
    pkt: &UdpPacket,
    limit: usize,
) -> Result<Option<usize>, crate::error::Error> {
    let overhead = udp_binary_overhead(pkt)?;
    Ok(limit
        .checked_sub(overhead)
        .map(|max| max.min(MAX_UDP_PAYLOAD_SIZE)))
}

/// 在 `limit` 字节的 v1 消息体上限下，这个包的 **JSON**（官方 v1 / 未协商
/// 二进制时的编码）最多能承载多少载荷。
///
/// JSON 版把载荷做 base64：固定字段之外每 3 字节变成 4 个字符，且 padding
/// 也占满 4 个字符。这里用空载荷序列化结果作基线，按 `4 * ceil(n / 3)`
/// 反推，与逐字节试出来的边界一致：上限 10,240 时 IPv4 remote-only 为
/// 7,638 B、`[2001:db8::1]:65535`（scope 0 ⇒ 空 zone）为 7,638 B、完整长度
/// IPv6 为 7,617 B。`None` 表示连空载荷都放不下。
///
/// （round-11 探针时 scope 0 被错写成 `"Zone":"0"`，对应值是 7,635 / 7,614；
/// Round 21 归一成 Go 的空 zone 后每个 IPv6 地址的 JSON 少 1 字节，边界随之
/// 抬高到 7,638 / 7,617，与官方 frp 发出的 `"Zone":""` 一致。）
pub fn max_json_udp_payload(pkt: &UdpPacket, limit: usize) -> Option<usize> {
    // 不能直接 clone 整个 pkt：那会把 65,507 B 的载荷也复制一遍（JSON 发送
    // 热路径上每个包都要算一次上限）。只复制地址，载荷留空测固定字段长度。
    let probe = UdpPacket {
        content: Some(Vec::new()),
        local_addr: pkt.local_addr.clone(),
        remote_addr: pkt.remote_addr.clone(),
    };
    let base = serde_json::to_vec(&probe).ok()?.len();
    let budget = limit.checked_sub(base)?;
    // base64 每组 4 字符最多装 3 字节；不足一组也要占满 4 字符（含 padding）。
    Some(((budget / 4) * 3).min(MAX_UDP_PAYLOAD_SIZE))
}

/// 解码二进制 UDP 报文体（不含 type 前缀）。
pub fn decode_udp_binary(body: &[u8]) -> Result<UdpPacket, crate::error::Error> {
    use crate::error::Error;
    if body.len() < 3 {
        return Err(Error::Protocol(format!("UDP 报文体过短：{}", body.len())));
    }
    let flags = body[0];
    if flags & !(UDP_BINARY_FLAG_LOCAL | UDP_BINARY_FLAG_REMOTE) != 0 {
        return Err(Error::Protocol(format!(
            "UDP 保留标志位被置位：0x{flags:02x}"
        )));
    }
    if flags & UDP_BINARY_FLAG_REMOTE == 0 {
        return Err(Error::Protocol("UDP 报文缺少远端地址".into()));
    }

    let mut i = 1;
    let mut pkt = UdpPacket::default();
    if flags & UDP_BINARY_FLAG_LOCAL != 0 {
        pkt.local_addr = Some(take_udp_addr(body, &mut i)?);
    }
    pkt.remote_addr = Some(take_udp_addr(body, &mut i)?);
    if body.len() - i < 2 {
        return Err(Error::Protocol("UDP 载荷长度被截断".into()));
    }
    let len = u16::from_be_bytes([body[i], body[i + 1]]) as usize;
    i += 2;
    if len > MAX_UDP_PAYLOAD_SIZE {
        return Err(Error::Protocol(format!("UDP 载荷长度非法：{len}")));
    }
    if body.len() - i != len {
        return Err(Error::Protocol(format!(
            "UDP 载荷长度不符：声明 {len}，实际 {}",
            body.len() - i
        )));
    }
    pkt.content = Some(body[i..].to_vec());
    Ok(pkt)
}

/// 解码 v2 帧里的二进制 UDP 报文，并按官方 `DecodeUDPPacketBinary` 的口径
/// 校验 `2 + body_len <= MAX_FRAME_PAYLOAD`（2 是帧载荷开头的类型号）。
///
/// v1 私有 `udp_binary` 扩展没有 v2 帧上限，仍使用 [`decode_udp_binary`]。
pub fn decode_udp_binary_v2(body: &[u8]) -> Result<UdpPacket, crate::error::Error> {
    use crate::error::Error;
    let frame_len = 2 + body.len();
    let max = crate::frp::wire::MAX_FRAME_PAYLOAD;
    if frame_len > max {
        return Err(Error::Protocol(format!(
            "v2 帧负载 {frame_len} 字节超过上限 {max}"
        )));
    }
    decode_udp_binary(body)
}

fn put_udp_addr(out: &mut Vec<u8>, addr: &UdpAddr) -> Result<(), crate::error::Error> {
    use crate::error::Error;
    let ip: std::net::IpAddr = addr
        .ip
        .parse()
        .map_err(|_| Error::Protocol(format!("非法 IP：{}", addr.ip)))?;
    // 与官方 `validateBinaryUDPAddr` 一致：先看 `To4()`，IPv4-mapped IPv6
    // 必须写 family 4；此时 zone 必须为空，否则就是官方那句
    // "IPv4 zone is forbidden"。只按 `parse` 的 V4/V6 分支判断会把 mapped
    // 地址写成 family 6 + zone，官方 frpc 重新编码回包时便会报错断连。
    match canonicalize_udp_ip(ip) {
        std::net::IpAddr::V4(v4) => {
            if !addr.zone.is_empty() {
                return Err(Error::Protocol("IPv4 不允许带 zone".into()));
            }
            out.push(4);
            out.extend_from_slice(&v4.octets());
        }
        std::net::IpAddr::V6(v6) => {
            if addr.zone.len() > 255 {
                return Err(Error::Protocol("IPv6 zone 过长".into()));
            }
            out.push(6);
            out.extend_from_slice(&v6.octets());
        }
    }
    out.extend_from_slice(&addr.port.to_be_bytes());
    out.push(addr.zone.len() as u8);
    out.extend_from_slice(addr.zone.as_bytes());
    Ok(())
}

/// 一个地址在线上的精确字节数，并按与 [`put_udp_addr`] 相同的规则校验。
fn udp_addr_wire_len(addr: &UdpAddr) -> Result<usize, crate::error::Error> {
    use crate::error::Error;
    let ip: std::net::IpAddr = addr
        .ip
        .parse()
        .map_err(|_| Error::Protocol(format!("非法 IP：{}", addr.ip)))?;
    // 与 `put_udp_addr` 同一口径（含 mapped → family 4 / zone 校验）。
    match canonicalize_udp_ip(ip) {
        std::net::IpAddr::V4(_) => {
            if !addr.zone.is_empty() {
                return Err(Error::Protocol("IPv4 不允许带 zone".into()));
            }
            // family(1) + ip(4) + port(2) + zone_len(1)
            Ok(8)
        }
        std::net::IpAddr::V6(_) => {
            if addr.zone.len() > 255 {
                return Err(Error::Protocol("IPv6 zone 过长".into()));
            }
            // family(1) + ip(16) + port(2) + zone_len(1) + zone
            Ok(20 + addr.zone.len())
        }
    }
}

fn take_udp_addr(body: &[u8], i: &mut usize) -> Result<UdpAddr, crate::error::Error> {
    use crate::error::Error;
    if *i >= body.len() {
        return Err(Error::Protocol("地址族被截断".into()));
    }
    let family = body[*i];
    *i += 1;
    let ip_len = match family {
        4 => 4usize,
        6 => 16usize,
        other => return Err(Error::Protocol(format!("未知地址族：{other}"))),
    };
    if body.len() - *i < ip_len + 3 {
        return Err(Error::Protocol("地址被截断".into()));
    }
    let ip_bytes = &body[*i..*i + ip_len];
    *i += ip_len;
    let port = u16::from_be_bytes([body[*i], body[*i + 1]]);
    *i += 2;
    let zone_len = body[*i] as usize;
    *i += 1;
    if body.len() - *i < zone_len {
        return Err(Error::Protocol("zone 被截断".into()));
    }
    // 与官方 `readBinaryUDPAddr` 的校验对齐：
    // * IPv4 不允许带 zone（`IPv4 zone is forbidden`）；
    // * zone 必须是合法 UTF-8，不能像旧实现那样 `from_utf8_lossy` 静默替换。
    //   否则 NFRP 会接受官方解码器必拒的报文，并在回程重编码时表现分叉。
    if family == 4 && zone_len != 0 {
        return Err(Error::Protocol("IPv4 不允许带 zone".into()));
    }
    let zone_bytes = &body[*i..*i + zone_len];
    let zone = std::str::from_utf8(zone_bytes)
        .map_err(|_| Error::Protocol("zone 不是合法 UTF-8".to_string()))?
        .to_string();
    *i += zone_len;
    let ip = if family == 4 {
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(
            ip_bytes[0],
            ip_bytes[1],
            ip_bytes[2],
            ip_bytes[3],
        ))
    } else {
        let mut octets = [0u8; 16];
        octets.copy_from_slice(ip_bytes);
        std::net::IpAddr::V6(std::net::Ipv6Addr::from(octets))
    };
    Ok(UdpAddr {
        // 老 NFRP 对端可能发来 family 6 的 mapped 地址；这里也收敛到 V4，
        // 后续 `key()` / `to_socket()` / 再编码的视角一致。
        ip: canonicalize_udp_ip(ip).to_string(),
        port,
        zone,
    })
}

/// Go `[]byte` JSON base64（标准字母表 + 填充）。
mod b64_opt {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
        match v {
            Some(bytes) => s.serialize_str(&STANDARD.encode(bytes)),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
        match Option::<String>::deserialize(d)? {
            Some(text) => STANDARD
                .decode(text.as_bytes())
                .map(Some)
                .map_err(serde::de::Error::custom),
            None => Ok(None),
        }
    }
}

// ---------------------------------------------------------------------------
// 枚举封装
// ---------------------------------------------------------------------------

/// 一条 frp 消息。
///
/// `NewProxy` 明显大于其他变体（HTTP 相关字段多），不过消息一经解出就会立刻
/// 被消费掉，不值得为省这点栈空间在热路径上加一层 `Box`。
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone)]
pub enum FrpMessage {
    Login(Login),
    LoginResp(LoginResp),
    NewProxy(NewProxy),
    NewProxyResp(NewProxyResp),
    CloseProxy(CloseProxy),
    NewWorkConn(NewWorkConn),
    ReqWorkConn,
    StartWorkConn(StartWorkConn),
    NewVisitorConn(NewVisitorConn),
    NewVisitorConnResp(NewVisitorConnResp),
    Ping(Ping),
    Pong(Pong),
    UdpPacket(UdpPacket),
    NatHoleVisitor(NatHoleVisitor),
    NatHoleClient(NatHoleClient),
    NatHoleResp(NatHoleResp),
    NatHoleSid(NatHoleSid),
    NatHoleReport(NatHoleReport),
    ServerCmd(ServerCmd),
    ServerCmdResp(ServerCmdResp),
}

impl FrpMessage {
    /// 对应的 v2 type_id。
    pub fn type_id(&self) -> u16 {
        match self {
            Self::Login(_) => TYPE_LOGIN,
            Self::LoginResp(_) => TYPE_LOGIN_RESP,
            Self::NewProxy(_) => TYPE_NEW_PROXY,
            Self::NewProxyResp(_) => TYPE_NEW_PROXY_RESP,
            Self::CloseProxy(_) => TYPE_CLOSE_PROXY,
            Self::NewWorkConn(_) => TYPE_NEW_WORK_CONN,
            Self::ReqWorkConn => TYPE_REQ_WORK_CONN,
            Self::StartWorkConn(_) => TYPE_START_WORK_CONN,
            Self::NewVisitorConn(_) => TYPE_NEW_VISITOR_CONN,
            Self::NewVisitorConnResp(_) => TYPE_NEW_VISITOR_CONN_RESP,
            Self::Ping(_) => TYPE_PING,
            Self::Pong(_) => TYPE_PONG,
            Self::UdpPacket(_) => TYPE_UDP_PACKET,
            Self::NatHoleVisitor(_) => TYPE_NAT_HOLE_VISITOR,
            Self::NatHoleClient(_) => TYPE_NAT_HOLE_CLIENT,
            Self::NatHoleResp(_) => TYPE_NAT_HOLE_RESP,
            Self::NatHoleSid(_) => TYPE_NAT_HOLE_SID,
            Self::NatHoleReport(_) => TYPE_NAT_HOLE_REPORT,
            Self::ServerCmd(_) => TYPE_SERVER_CMD,
            Self::ServerCmdResp(_) => TYPE_SERVER_CMD_RESP,
        }
    }

    /// 编码**消息体**（纯 JSON，不含任何类型前缀）。
    ///
    /// v1 与 v2 的消息体是同一份 JSON，差别只在外层容器：
    /// * v1 外层是 `[类型字节][i64 长度]`；
    /// * v2 外层是 `[u16 类型号][JSON]` 的帧载荷。
    ///
    /// 所以两套协议共用这一个函数，谁也别自己拼 JSON。
    pub fn encode_body(&self) -> Result<Vec<u8>, crate::error::Error> {
        self.encode_body_with_headroom(0)
    }

    pub(crate) fn encode_body_with_headroom(
        &self,
        headroom: usize,
    ) -> Result<Vec<u8>, crate::error::Error> {
        let mut out = Vec::with_capacity(headroom + 128);
        out.resize(headroom, 0);
        match self {
            Self::Login(m) => serde_json::to_writer(&mut out, m)?,
            Self::LoginResp(m) => serde_json::to_writer(&mut out, m)?,
            Self::NewProxy(m) => serde_json::to_writer(&mut out, m)?,
            Self::NewProxyResp(m) => serde_json::to_writer(&mut out, m)?,
            Self::CloseProxy(m) => serde_json::to_writer(&mut out, m)?,
            Self::NewWorkConn(m) => serde_json::to_writer(&mut out, m)?,
            // Go 侧 `json.Marshal(&msg.ReqWorkConn{})` 产出 `{}` 而不是空串，
            // 官方 frpc 对空 body 会报 "unexpected end of JSON input"，必须保持一致。
            Self::ReqWorkConn => out.extend_from_slice(b"{}"),
            Self::StartWorkConn(m) => serde_json::to_writer(&mut out, m)?,
            Self::NewVisitorConn(m) => serde_json::to_writer(&mut out, m)?,
            Self::NewVisitorConnResp(m) => serde_json::to_writer(&mut out, m)?,
            Self::Ping(m) => serde_json::to_writer(&mut out, m)?,
            Self::Pong(m) => serde_json::to_writer(&mut out, m)?,
            Self::UdpPacket(m) => serde_json::to_writer(&mut out, m)?,
            Self::NatHoleVisitor(m) => serde_json::to_writer(&mut out, m)?,
            Self::NatHoleClient(m) => serde_json::to_writer(&mut out, m)?,
            Self::NatHoleResp(m) => serde_json::to_writer(&mut out, m)?,
            Self::NatHoleSid(m) => serde_json::to_writer(&mut out, m)?,
            Self::NatHoleReport(m) => serde_json::to_writer(&mut out, m)?,
            Self::ServerCmd(m) => serde_json::to_writer(&mut out, m)?,
            Self::ServerCmdResp(m) => serde_json::to_writer(&mut out, m)?,
        }
        Ok(out)
    }

    /// 编码为 v2 消息载荷，前两个字节是消息类型。
    pub fn encode(&self) -> Result<Vec<u8>, crate::error::Error> {
        let mut out = self.encode_body_with_headroom(2)?;
        out[..2].copy_from_slice(&self.type_id().to_be_bytes());
        Ok(out)
    }

    /// 从消息帧负载解码。
    pub fn decode(type_id: u16, body: &[u8]) -> Result<Self, crate::error::Error> {
        let msg = match type_id {
            TYPE_LOGIN => Self::Login(serde_json::from_slice(body)?),
            TYPE_LOGIN_RESP => Self::LoginResp(serde_json::from_slice(body)?),
            TYPE_NEW_PROXY => Self::NewProxy(serde_json::from_slice(body)?),
            TYPE_NEW_PROXY_RESP => Self::NewProxyResp(serde_json::from_slice(body)?),
            TYPE_CLOSE_PROXY => Self::CloseProxy(serde_json::from_slice(body)?),
            TYPE_NEW_WORK_CONN => Self::NewWorkConn(serde_json::from_slice(body)?),
            TYPE_REQ_WORK_CONN => Self::ReqWorkConn,
            TYPE_START_WORK_CONN => Self::StartWorkConn(serde_json::from_slice(body)?),
            TYPE_NEW_VISITOR_CONN => Self::NewVisitorConn(serde_json::from_slice(body)?),
            TYPE_NEW_VISITOR_CONN_RESP => Self::NewVisitorConnResp(serde_json::from_slice(body)?),
            TYPE_PING => Self::Ping(serde_json::from_slice(body)?),
            TYPE_PONG => Self::Pong(serde_json::from_slice(body)?),
            TYPE_UDP_PACKET => Self::UdpPacket(serde_json::from_slice(body)?),
            TYPE_NAT_HOLE_VISITOR => Self::NatHoleVisitor(serde_json::from_slice(body)?),
            TYPE_NAT_HOLE_CLIENT => Self::NatHoleClient(serde_json::from_slice(body)?),
            TYPE_NAT_HOLE_RESP => Self::NatHoleResp(serde_json::from_slice(body)?),
            TYPE_NAT_HOLE_SID => Self::NatHoleSid(serde_json::from_slice(body)?),
            TYPE_NAT_HOLE_REPORT => Self::NatHoleReport(serde_json::from_slice(body)?),
            TYPE_SERVER_CMD => Self::ServerCmd(serde_json::from_slice(body)?),
            TYPE_SERVER_CMD_RESP => Self::ServerCmdResp(serde_json::from_slice(body)?),
            other => {
                return Err(crate::error::Error::Protocol(format!(
                    "未知的 frp 消息 type_id: {other}"
                )))
            }
        };
        Ok(msg)
    }

    /// 人类可读的名字，用于日志。
    pub fn name(&self) -> &'static str {
        match self {
            Self::Login(_) => "Login",
            Self::LoginResp(_) => "LoginResp",
            Self::NewProxy(_) => "NewProxy",
            Self::NewProxyResp(_) => "NewProxyResp",
            Self::CloseProxy(_) => "CloseProxy",
            Self::NewWorkConn(_) => "NewWorkConn",
            Self::ReqWorkConn => "ReqWorkConn",
            Self::StartWorkConn(_) => "StartWorkConn",
            Self::NewVisitorConn(_) => "NewVisitorConn",
            Self::NewVisitorConnResp(_) => "NewVisitorConnResp",
            Self::Ping(_) => "Ping",
            Self::Pong(_) => "Pong",
            Self::UdpPacket(_) => "UdpPacket",
            Self::NatHoleVisitor(_) => "NatHoleVisitor",
            Self::NatHoleClient(_) => "NatHoleClient",
            Self::NatHoleResp(_) => "NatHoleResp",
            Self::NatHoleSid(_) => "NatHoleSid",
            Self::NatHoleReport(_) => "NatHoleReport",
            Self::ServerCmd(_) => "ServerCmd",
            Self::ServerCmdResp(_) => "ServerCmdResp",
        }
    }
}

// ---------------------------------------------------------------------------
// token 鉴权：hex(md5(token + timestamp))
// ---------------------------------------------------------------------------

/// 计算 frp token 鉴权 key，等价于 Go `util.GetAuthKey`。
pub fn auth_key(token: &str, timestamp: i64) -> String {
    use md5::{Digest, Md5};
    let mut h = Md5::new();
    h.update(token.as_bytes());
    h.update(timestamp.to_string().as_bytes());
    let digest = h.finalize();
    let mut s = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// 常量时间字符串比较。
pub fn constant_time_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut acc = 0u8;
    for (x, y) in a.bytes().zip(b.bytes()) {
        acc |= x ^ y;
    }
    acc == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_key_matches_go() {
        // Go: util.GetAuthKey("your_secret_token", 1700000000)
        //   = hex(md5("your_secret_token" + "1700000000"))
        assert_eq!(
            auth_key("your_secret_token", 1_700_000_000),
            "196ac62ac046b172fdd69d748a3583d0"
        );
    }

    #[test]
    fn udp_binary_roundtrip() {
        let pkt = UdpPacket {
            content: Some(b"hello-udp".to_vec()),
            local_addr: None,
            remote_addr: Some(UdpAddr {
                ip: "1.2.3.4".into(),
                port: 5353,
                zone: String::new(),
            }),
        };
        let body = encode_udp_binary(&pkt).unwrap();
        assert_eq!(body[0], 0b10, "只应有远端地址标志位");
        // 精确字节（IPv4 remote-only）：flags + family/ip/port/zoneLen + len + payload。
        assert_eq!(
            body,
            vec![
                0x02, 4, 1, 2, 3, 4, 0x14, 0xe9, 0, 0, 9, b'h', b'e', b'l', b'l', b'o', b'-', b'u',
                b'd', b'p'
            ],
            "二进制 body 必须逐字节保持原格式"
        );
        assert_eq!(body.len(), 20);
        assert_eq!(
            body.capacity(),
            body.len(),
            "应一次精确分配，不能按旧 8+payload 预留后再 realloc"
        );
        assert_eq!(decode_udp_binary(&body).unwrap(), pkt);
    }

    #[test]
    fn udp_binary_ipv6_with_local() {
        let pkt = UdpPacket {
            content: Some(vec![0xde, 0xad]),
            local_addr: Some(UdpAddr {
                ip: "::1".into(),
                port: 1,
                zone: String::new(),
            }),
            remote_addr: Some(UdpAddr {
                ip: "2001:db8::1".into(),
                port: 65535,
                zone: "eth0".into(),
            }),
        };
        let body = encode_udp_binary(&pkt).unwrap();
        assert_eq!(body.len(), 49);
        assert_eq!(body.capacity(), 49, "IPv6+zone 的 body 长度也要精确预留");
        assert_eq!(decode_udp_binary(&body).unwrap(), pkt);
    }

    #[test]
    fn udp_binary_headroom_字节一致且容量精确() {
        let cases = [
            UdpPacket {
                content: Some(vec![0xde, 0xad, 0xbe, 0xef]),
                local_addr: None,
                remote_addr: Some(UdpAddr {
                    ip: "127.0.0.1".into(),
                    port: 65535,
                    zone: String::new(),
                }),
            },
            UdpPacket {
                content: Some(b"hello-udp".to_vec()),
                local_addr: None,
                remote_addr: Some(UdpAddr {
                    ip: "2001:db8::1".into(),
                    port: 5353,
                    zone: "0".into(),
                }),
            },
            UdpPacket {
                content: Some(vec![1, 2, 3]),
                local_addr: Some(UdpAddr {
                    ip: "::1".into(),
                    port: 1,
                    zone: String::new(),
                }),
                remote_addr: Some(UdpAddr {
                    ip: "2001:db8::1".into(),
                    port: 65535,
                    zone: "eth0".into(),
                }),
            },
        ];
        for pkt in &cases {
            let body = encode_udp_binary(pkt).unwrap();
            assert_eq!(
                body.capacity(),
                body.len(),
                "无 headroom 时容量也应精确等于 body 长度"
            );
            for headroom in [0usize, 2, 9, 17] {
                let with = encode_udp_binary_with_headroom(pkt, headroom).unwrap();
                assert_eq!(with.len(), headroom + body.len());
                assert_eq!(
                    with.capacity(),
                    headroom + body.len(),
                    "headroom={headroom} 应一次分配到位"
                );
                assert!(
                    with[..headroom].iter().all(|b| *b == 0),
                    "预留区必须是确定的 0，调用方直接覆写帧头"
                );
                assert_eq!(
                    &with[headroom..],
                    &body[..],
                    "headroom={headroom} 字节必须相同"
                );
                assert_eq!(decode_udp_binary(&with[headroom..]).unwrap(), *pkt);
            }
        }
    }

    #[test]
    fn udp_binary_最大载荷也一次分配且仍按_u16_长度编码() {
        let payload = vec![0x5au8; MAX_UDP_PAYLOAD_SIZE];
        let pkt = UdpPacket {
            content: Some(payload.clone()),
            local_addr: None,
            remote_addr: Some(UdpAddr {
                ip: "127.0.0.1".into(),
                port: 5353,
                zone: String::new(),
            }),
        };
        let body = encode_udp_binary(&pkt).unwrap();
        assert_eq!(body.len(), 1 + 8 + 2 + MAX_UDP_PAYLOAD_SIZE);
        assert_eq!(
            body.capacity(),
            body.len(),
            "65,507 字节载荷不能像旧实现那样容量翻倍到 131,030"
        );
        assert_eq!(
            &body[..11],
            &[0x02, 4, 127, 0, 0, 1, 0x14, 0xe9, 0, 0xff, 0xe3][..]
        );
        assert_eq!(&body[11..], &payload[..]);
        assert_eq!(decode_udp_binary(&body).unwrap(), pkt);

        // 非法地址仍按原错误拒绝（不会因长度预计算绕过校验）。
        let bad = UdpPacket {
            content: Some(vec![1]),
            local_addr: Some(UdpAddr {
                ip: "127.0.0.1".into(),
                port: 1,
                zone: "x".into(),
            }),
            remote_addr: Some(UdpAddr {
                ip: "1.2.3.4".into(),
                port: 2,
                zone: String::new(),
            }),
        };
        assert!(encode_udp_binary(&bad).is_err());
        assert!(encode_udp_binary_with_headroom(&bad, 9).is_err());
    }

    /// Round 12：`_nfrp.udp_large` 只在 true 时序列化；老版 JSON 按 false 解析。
    #[test]
    fn nfrp_caps_udp_large_只在开启时序列化() {
        let off = NfrpCaps::default();
        assert!(!off.any(), "全关时不应把 _nfrp 写进报文");
        assert_eq!(serde_json::to_string(&off).unwrap(), "{}");

        let on = NfrpCaps {
            udp_large: true,
            ..Default::default()
        };
        assert!(on.any());
        let json = serde_json::to_value(&on).unwrap();
        assert_eq!(json["udp_large"], serde_json::json!(true));
        assert!(json.get("udp_binary").is_none(), "false 字段应被省略");

        let back: NfrpCaps = serde_json::from_str(r#"{"udp_large":true}"#).unwrap();
        assert!(back.udp_large);
        // 老版 FrpX 的 Login/LoginResp 没有这个键 ⇒ 默认 false。
        let old: NfrpCaps = serde_json::from_str(r#"{"udp_binary":true}"#).unwrap();
        assert!(old.udp_binary && !old.udp_large);
        // 前向兼容：未知键忽略（和 Go encoding/json 一样）。
        let extra: NfrpCaps = serde_json::from_str(r#"{"udp_large":true,"future":1}"#).unwrap();
        assert!(extra.udp_large);
    }

    /// Round 12 / 21：v1 消息上限下 UDP 载荷的精确边界。
    ///
    /// Round 21 起 scope 0 的 IPv6 地址写成空 zone（Go 口径），因此 IPv6 的
    /// JSON / 二进制边界各比 round-11 探针（当时误写 `"Zone":"0"`）高 1 字节：
    /// 二进制 10,216 → 10,217，JSON 7,635 → 7,638、7,614 → 7,617。
    #[test]
    fn v1_udp_载荷上限边界与_go_规范地址一致() {
        assert_eq!(MAX_UDP_PAYLOAD_SIZE, 65_507);
        assert_eq!(MAX_UDP_BINARY_BODY_SIZE, 66_060);
        assert_eq!(crate::frp::v1::LARGE_UDP_MAX_MSG_LENGTH, 66_060);

        let v4 = UdpPacket::new(b"", &"127.0.0.1:65535".parse().unwrap());
        assert_eq!(max_udp_binary_payload(&v4, 10240).unwrap(), Some(10_229));
        assert_eq!(max_json_udp_payload(&v4, 10240), Some(7_638));

        let v6 = UdpPacket::new(b"", &"[2001:db8::1]:65535".parse().unwrap());
        assert_eq!(v6.remote_addr.as_ref().unwrap().zone, "");
        assert_eq!(max_udp_binary_payload(&v6, 10240).unwrap(), Some(10_217));
        assert_eq!(max_json_udp_payload(&v6, 10240), Some(7_638));

        let v6_full_remote = "[ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]:65535";
        let v6_max = UdpPacket::new(b"", &v6_full_remote.parse().unwrap());
        assert_eq!(max_json_udp_payload(&v6_max, 10240), Some(7_617));

        // 与直接序列化核对：预测值放得下、+1 字节放不下。
        for (remote, max) in [
            ("127.0.0.1:65535", 7_638usize),
            ("[2001:db8::1]:65535", 7_638),
            (v6_full_remote, 7_617),
        ] {
            let addr = remote.parse().unwrap();
            let ok = serde_json::to_vec(&UdpPacket::new(&vec![0x5au8; max], &addr)).unwrap();
            let too = serde_json::to_vec(&UdpPacket::new(&vec![0x5au8; max + 1], &addr)).unwrap();
            assert!(ok.len() <= 10240, "{remote}: {max} 字节应放得下");
            assert!(too.len() > 10240, "{remote}: {} 字节应超限", max + 1);
            assert_eq!(
                max_json_udp_payload(&UdpPacket::new(b"", &addr), 10240),
                Some(max)
            );
        }

        // 65,507 B 满载荷在 udp_large 的 66,060 上限下放得下（IPv4 / IPv6 都不截断）。
        for pkt in [&v4, &v6] {
            assert_eq!(
                max_udp_binary_payload(pkt, 66_060).unwrap(),
                Some(MAX_UDP_PAYLOAD_SIZE)
            );
        }

        // 最坏形态：local + remote 都是 255 字节 zone 的 IPv6 ⇒ body 正好 66,060 B。
        let worst = UdpPacket {
            content: Some(vec![0u8; MAX_UDP_PAYLOAD_SIZE]),
            local_addr: Some(UdpAddr {
                ip: "2001:db8::1".into(),
                port: 1,
                zone: "l".repeat(255),
            }),
            remote_addr: Some(UdpAddr {
                ip: "2001:db8::2".into(),
                port: 65535,
                zone: "r".repeat(255),
            }),
        };
        assert_eq!(udp_binary_body_len(&worst).unwrap(), 66_060);
        assert_eq!(
            max_udp_binary_payload(&worst, 66_060).unwrap(),
            Some(MAX_UDP_PAYLOAD_SIZE)
        );
        assert_eq!(encode_udp_binary(&worst).unwrap().len(), 66_060);
        // 上限再小 1 字节就放不下满载荷：最多 65,506 B。
        assert_eq!(
            max_udp_binary_payload(&worst, 66_059).unwrap(),
            Some(MAX_UDP_PAYLOAD_SIZE - 1)
        );

        // 地址开销本身超过上限时返回 None（调用方丢弃并告警，绝不发超限帧）。
        assert_eq!(max_udp_binary_payload(&v4, 10).unwrap(), None);
        assert_eq!(max_json_udp_payload(&v4, 10), None);

        // 截断副本只改 content，其它字段原样保留。
        let cut = worst.with_payload_truncated(7);
        assert_eq!(cut.payload().len(), 7);
        assert_eq!(cut.local_addr, worst.local_addr);
        assert_eq!(cut.remote_addr, worst.remote_addr);
    }

    /// v1 binary UDP 的零拷贝整帧：body 预留 9 字节后原地补头，容量与
    /// `encode_msg(TYPE_UDP_PACKET, &encode_udp_binary(pkt))` 完全一致。
    #[test]
    fn v1_udp_binary_headroom_整帧与_encode_msg_字节一致且容量精确() {
        use crate::frp::v1;
        for pkt in [
            UdpPacket {
                content: Some(b"hello-udp".to_vec()),
                local_addr: None,
                remote_addr: Some(UdpAddr {
                    ip: "1.2.3.4".into(),
                    port: 5353,
                    zone: String::new(),
                }),
            },
            UdpPacket {
                content: Some(vec![0xde, 0xad]),
                local_addr: Some(UdpAddr {
                    ip: "::1".into(),
                    port: 1,
                    zone: String::new(),
                }),
                remote_addr: Some(UdpAddr {
                    ip: "2001:db8::1".into(),
                    port: 65535,
                    zone: "eth0".into(),
                }),
            },
        ] {
            let body = encode_udp_binary(&pkt).unwrap();
            let expected = v1::encode_msg(v1::TYPE_UDP_PACKET, &body);
            let mut frame = encode_udp_binary_with_headroom(&pkt, 9).unwrap();
            assert_eq!(frame.capacity(), expected.len(), "整帧一次分配到位");
            let framed = v1::finish_msg(&mut frame, v1::TYPE_UDP_PACKET);
            assert_eq!(
                framed,
                expected.as_slice(),
                "原地补头后必须与 encode_msg 逐字节一致"
            );
            assert_eq!(decode_udp_binary(&framed[9..]).unwrap(), pkt);
        }
    }

    #[test]
    fn udp_json_shape_matches_go() {
        let pkt = UdpPacket {
            content: Some(b"hi".to_vec()),
            local_addr: None,
            remote_addr: Some(UdpAddr {
                ip: "1.2.3.4".into(),
                port: 53,
                zone: String::new(),
            }),
        };
        let json = serde_json::to_string(&pkt).unwrap();
        assert!(
            json.contains("\"c\":\"aGk=\""),
            "content 应是 base64：{json}"
        );
        assert!(json.contains("\"IP\":\"1.2.3.4\""), "地址字段名：{json}");
        assert!(json.contains("\"Port\":53"), "端口字段名：{json}");
        let back: UdpPacket = serde_json::from_str(&json).unwrap();
        assert_eq!(back, pkt);
    }

    #[test]
    fn message_roundtrip() {
        let m = FrpMessage::NewProxy(NewProxy {
            proxy_name: "ssh".into(),
            proxy_type: "tcp".into(),
            remote_port: 6000,
            ..Default::default()
        });
        let bytes = m.encode().unwrap();
        assert_eq!(&bytes[..2], &TYPE_NEW_PROXY.to_be_bytes());
        let json = String::from_utf8(bytes[2..].to_vec()).unwrap();
        assert!(json.contains("\"proxy_name\":\"ssh\""));
        assert!(!json.contains("use_encryption"), "omitempty 应省略 false");
    }

    /// 新服务端可以省略 `ServerCmd(add_proxy).proxy_name`（`proxy.name` 已经
    /// 有一份）；客户端解析/回执必须以 `proxy.name` 为准，同时兼容旧服务端
    /// 两份都带（或两份不一致）的报文。`remove_proxy` / 回滚没有 `proxy`，
    /// 仍用外层 `proxy_name`。
    #[test]
    fn server_cmd_add_local_name_prefers_proxy_name_and_accepts_omitted_outer_field() {
        let proxy = crate::config::ProxyConfig {
            name: "from-proxy".into(),
            proxy_type: "tcp".into(),
            local_addr: "127.0.0.1:8080".into(),
            remote_port: 7000,
            ..Default::default()
        };
        let proxy_json = serde_json::to_value(&proxy).unwrap();

        let omitted = ServerCmd {
            id: "cmd-omitted".into(),
            op: CMD_ADD_PROXY.into(),
            proxy: Some(proxy_json.clone()),
            ..Default::default()
        };
        assert_eq!(omitted.local_proxy_name(), "from-proxy");
        let encoded = FrpMessage::ServerCmd(omitted).encode().unwrap();
        let decoded = match FrpMessage::decode(TYPE_SERVER_CMD, &encoded[2..]).unwrap() {
            FrpMessage::ServerCmd(cmd) => cmd,
            other => panic!("应为 ServerCmd，实际 {}", other.name()),
        };
        assert!(decoded.proxy_name.is_empty(), "省略的外层名字应可解码为空");
        assert_eq!(
            decoded.local_proxy_name(),
            "from-proxy",
            "省略外层字段后必须使用 proxy.name"
        );

        // 旧服务端两份都发：即使外层与 proxy.name 不一致，也以 proxy.name 为准。
        let old = ServerCmd {
            id: "cmd-old".into(),
            op: CMD_ADD_PROXY.into(),
            proxy_name: "stale-outer".into(),
            proxy: Some(proxy_json.clone()),
            ..Default::default()
        };
        assert_eq!(old.local_proxy_name(), "from-proxy");

        // 解析不出 proxy.name 时才退回外层字段（错误回执仍带 id / 原名）。
        let fallback = ServerCmd {
            op: CMD_ADD_PROXY.into(),
            proxy_name: "fallback".into(),
            proxy: None,
            ..Default::default()
        };
        assert_eq!(fallback.local_proxy_name(), "fallback");

        // remove / 回滚没有 proxy，外层字段就是目标名。
        let remove = ServerCmd {
            id: "cmd-rm".into(),
            op: CMD_REMOVE_PROXY.into(),
            proxy_name: "target".into(),
            proxy: Some(proxy_json),
            ..Default::default()
        };
        assert_eq!(remove.local_proxy_name(), "target");
    }

    /// stcp 代理注册：`sk` / `allow_users` 的 JSON 字段名必须与 Go 一致。
    #[test]
    fn stcp_newproxy_shape_matches_go() {
        let m = FrpMessage::NewProxy(NewProxy {
            proxy_name: "secret-ssh".into(),
            proxy_type: "stcp".into(),
            sk: "abc123".into(),
            ..Default::default()
        });
        let bytes = m.encode().unwrap();
        let json = String::from_utf8(bytes[2..].to_vec()).unwrap();
        assert!(json.contains("\"sk\":\"abc123\""), "sk 字段名：{json}");
        assert!(!json.contains("allow_users"), "omitempty 应省略空数组");
        assert!(!json.contains("remote_port"), "stcp 没有公网端口");
    }

    /// visitor 连接请求的字段名与 type_id。
    #[test]
    fn new_visitor_conn_shape_matches_go() {
        let m = FrpMessage::NewVisitorConn(NewVisitorConn {
            run_id: "run-1".into(),
            proxy_name: "secret-ssh".into(),
            sign_key: auth_key("abc123", 1_700_000_000),
            timestamp: 1_700_000_000,
            ..Default::default()
        });
        let bytes = m.encode().unwrap();
        assert_eq!(&bytes[..2], &9u16.to_be_bytes(), "v2 里 NewVisitorConn = 9");
        let json = String::from_utf8(bytes[2..].to_vec()).unwrap();
        assert!(json.contains("\"sign_key\""), "字段名：{json}");
        assert!(json.contains("\"run_id\":\"run-1\""), "字段名：{json}");
        // 官方 frpc 用 hex(md5(sk + ts)) 做签名，这里对死一个外部算出来的值
        assert_eq!(
            auth_key("abc123", 1_700_000_000),
            "c7f13d9712607facf2852c93b90a15b5"
        );
    }

    /// nat hole 消息的编号：官方 v2 里是 14~18，UDP 二进制是 19。
    #[test]
    fn nat_hole_type_ids_match_go() {
        assert_eq!(
            FrpMessage::NatHoleVisitor(NatHoleVisitor::default()).type_id(),
            14
        );
        assert_eq!(
            FrpMessage::NatHoleClient(NatHoleClient::default()).type_id(),
            15
        );
        assert_eq!(
            FrpMessage::NatHoleResp(NatHoleResp::default()).type_id(),
            16
        );
        assert_eq!(FrpMessage::NatHoleSid(NatHoleSid::default()).type_id(), 17);
        assert_eq!(
            FrpMessage::NatHoleReport(NatHoleReport::default()).type_id(),
            18
        );
        assert_eq!(TYPE_UDP_PACKET_BINARY, 19);
    }

    /// 服务端回给 visitor 的错误响应能被解出来。
    #[test]
    fn visitor_conn_resp_roundtrip() {
        let m = FrpMessage::NewVisitorConnResp(NewVisitorConnResp {
            proxy_name: "secret-ssh".into(),
            error: "proxy not found".into(),
        });
        let bytes = m.encode().unwrap();
        assert_eq!(&bytes[..2], &10u16.to_be_bytes());
        match FrpMessage::decode(10, &bytes[2..]).unwrap() {
            FrpMessage::NewVisitorConnResp(r) => {
                assert_eq!(r.proxy_name, "secret-ssh");
                assert_eq!(r.error, "proxy not found");
            }
            other => panic!("解出的类型不对：{other:?}"),
        }
    }

    /// nat hole 消息整体 roundtrip（含 detect_behavior 嵌套结构）。
    #[test]
    fn nat_hole_resp_roundtrip() {
        let m = FrpMessage::NatHoleResp(NatHoleResp {
            transaction_id: "tx-1".into(),
            sid: "sid-1".into(),
            protocol: "quic".into(),
            candidate_addrs: vec!["1.2.3.4:5000".into()],
            assisted_addrs: vec![],
            detect_behavior: NatHoleDetectBehavior {
                role: "sender".into(),
                mode: 1,
                ttl: 5,
                send_delay_ms: 20,
                read_timeout_ms: 500,
                candidate_ports: vec![PortsRange {
                    from: 5000,
                    to: 5010,
                }],
                send_random_ports: 0,
                listen_random_ports: 0,
            },
            error: String::new(),
            ..Default::default()
        });
        let bytes = m.encode().unwrap();
        let back = FrpMessage::decode(16, &bytes[2..]).unwrap();
        match back {
            FrpMessage::NatHoleResp(r) => {
                assert_eq!(r.sid, "sid-1");
                assert_eq!(r.detect_behavior.role, "sender");
                assert_eq!(r.detect_behavior.candidate_ports[0].from, 5000);
                assert_eq!(r.detect_behavior.candidate_ports[0].to, 5010);
            }
            other => panic!("解出的类型不对：{other:?}"),
        }
    }

    // ------------------------------------------------------------------
    // UdpAddr:key() 的 IPv6 歧义
    // ------------------------------------------------------------------

    /// IPv6 的 key 必须带方括号，否则不同地址会撞成同一个 key。
    ///
    /// 碰撞的后果是**会话串访客**（UDP 响应写回错误的对端）
    /// 与**会话爆炸**（同一对端多个 key，每个建独立 socket，
    /// 绕过 `max_conns` 计数）。
    #[test]
    fn udp_addr_key_不得有_ipv6_歧义() {
        let mk = |ip: &str, port: u16| UdpAddr {
            ip: ip.into(),
            port,
            zone: String::new(),
        };

        // 原先这两组会拼出**同一个串** `::1:8080`
        let a = mk("::1", 8080);
        let b = mk("::1:8080", 0);
        assert_ne!(
            a.key(),
            b.key(),
            "不同的 (ip,port) 绝不能得到同一个 key：{}",
            a.key()
        );
        assert_eq!(a.key(), "[::1]:8080");

        // 带 zone 的也要唯一
        let z1 = UdpAddr {
            ip: "fe80::1".into(),
            port: 80,
            zone: "eth0".into(),
        };
        let z2 = UdpAddr {
            ip: "fe80::1%eth0".into(),
            port: 80,
            zone: String::new(),
        };
        assert_ne!(z1.key(), z2.key(), "zone 的两种表示不能撞");

        // 反向：IPv4 保持原样（不能改，否则与既有 map 语义 / 官方行为分叉）
        assert_eq!(mk("1.2.3.4", 80).key(), "1.2.3.4:80");
        assert_eq!(mk("0.0.0.0", 0).key(), "0.0.0.0:0");
    }

    /// `key()` 与 `to_socket()` 对 IPv6 的往返要一致。
    #[test]
    fn udp_addr_ipv6_往返一致() {
        let a = UdpAddr {
            ip: "2001:db8::1".into(),
            port: 443,
            zone: String::new(),
        };
        assert_eq!(a.key(), "[2001:db8::1]:443");
        // to_socket 走的是裸 ip 解析，不受 key 的括号影响
        let s = a.to_socket().expect("应能解析");
        assert_eq!(s.port(), 443);
        assert!(s.is_ipv6());
    }

    // ------------------------------------------------------------------
    // Round 21：双栈 UDP 的 IPv4-mapped 地址 / scope 0 归一
    // ------------------------------------------------------------------

    /// 双栈 UDP socket 上的 IPv4 访客（`::ffff:a.b.c.d` + scope 0）必须按官方
    /// Go 的形态编码：v1 JSON 是点分 IPv4 + 空 `Zone`，v2 二进制是 family 4。
    ///
    /// 旧实现会写出 `"IP":"::ffff:127.0.0.1","Zone":"0"` / family 6 + zone，
    /// 官方 frpc 的 v1 回包把地址规范化成 `127.0.0.1`（`net.IP.MarshalText`
    /// 走 `To4()`），与 `seen_ips` 记下的 `V6(::ffff:127.0.0.1)` 字面不等而被丢；
    /// v2 回包时 `To4()!=nil` 又带着 zone，触发 `IPv4 zone is forbidden`。
    #[test]
    fn udp_addr_from_socket_mapped_ipv4_归一为纯_v4_且_scope_0_无_zone() {
        let mapped: std::net::SocketAddr = "[::ffff:127.0.0.1]:36977".parse().unwrap();
        assert!(mapped.is_ipv6(), "前提：解析出来是 V6 mapped 形态");

        let addr = UdpAddr::from_socket(&mapped);
        assert_eq!(
            addr,
            UdpAddr {
                ip: "127.0.0.1".into(),
                port: 36977,
                zone: String::new(),
            },
            "mapped 地址应归成 V4，且 zone 为空（Go To4 优先、zoneCache.name(0)==\"\"）"
        );
        assert_eq!(addr.key(), "127.0.0.1:36977");
        assert_eq!(
            addr.to_socket(),
            Some("127.0.0.1:36977".parse().unwrap()),
            "to_socket 必须回到 V4，seen_ips / send_to 才能用同一视角"
        );

        // v1 JSON：逐字节对照官方 Go `net.UDPAddr`（IP 点分、Zone 空串）。
        let pkt = UdpPacket::new(b"hi", &mapped);
        assert_eq!(
            serde_json::to_string(&pkt).unwrap(),
            r#"{"c":"aGk=","r":{"IP":"127.0.0.1","Port":36977,"Zone":""}}"#
        );

        // v2 二进制：family 4 + 4 字节 IP，不是 family 6 + 16 字节 mapped。
        let body = encode_udp_binary(&pkt).unwrap();
        assert_eq!(
            body,
            vec![0x02, 4, 127, 0, 0, 1, 0x90, 0x71, 0, 0, 2, b'h', b'i']
        );
        assert_eq!(
            decode_udp_binary(&body).unwrap(),
            UdpPacket {
                content: Some(b"hi".to_vec()),
                local_addr: None,
                remote_addr: Some(UdpAddr {
                    ip: "127.0.0.1".into(),
                    port: 36977,
                    zone: String::new(),
                }),
            }
        );
        // 尺寸预算也按 family 4：v1 默认 10,240 上限下可带 10,229 B 载荷。
        assert_eq!(max_udp_binary_payload(&pkt, 10240).unwrap(), Some(10_229));
    }

    /// scope 0 的普通 IPv6 现在发空 zone；真正非零的 scope_id 仍按原样保留。
    #[test]
    fn udp_addr_from_socket_scope_0_为空_非零_scope_仍保留() {
        let v6: std::net::SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let a = UdpAddr::from_socket(&v6);
        assert_eq!(
            a.zone, "",
            "scope_id == 0 对应 Go 的 zoneCache.name(0) == \"\""
        );
        assert_eq!(a.key(), "[2001:db8::1]:443");
        assert_eq!(
            serde_json::to_string(&UdpPacket::new(b"", &v6)).unwrap(),
            r#"{"c":"","r":{"IP":"2001:db8::1","Port":443,"Zone":""}}"#
        );
        // 二进制也按 zone 长度 0 编码：family 6 + 16B IP + port + zoneLen 0。
        let body = encode_udp_binary(&UdpPacket::new(b"", &v6)).unwrap();
        assert_eq!(body.len(), 1 + 20 + 2);
        assert_eq!(body[0], 0x02);
        assert_eq!(body[1], 6);
        assert_eq!(body[18..], [0x01, 0xbb, 0, 0, 0]);

        let scoped = std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
            "fe80::1".parse().unwrap(),
            5353,
            0,
            7,
        ));
        let s = UdpAddr::from_socket(&scoped);
        assert_eq!(s.ip, "fe80::1");
        assert_eq!(s.zone, "7", "非零 scope_id 的既有数字字符串行为不变");
    }

    /// v2 编码器对 mapped 地址同样走 Go `To4()` 分支：family 4；若还带 zone，
    /// 与官方 `validateBinaryUDPAddr` 一样拒绝（`IPv4 zone is forbidden`），
    /// 长度预算与编码器同口径。
    #[test]
    fn udp_binary_mapped_地址按_go_的_to4_编码且_mapped_zone_报错() {
        let mapped = |zone: &str| UdpPacket {
            content: Some(vec![1]),
            local_addr: None,
            remote_addr: Some(UdpAddr {
                ip: "::ffff:203.0.113.7".into(),
                port: 53,
                zone: zone.into(),
            }),
        };
        let pkt = mapped("");
        let body = encode_udp_binary(&pkt).unwrap();
        assert_eq!(
            &body[..9],
            &[0x02, 4, 203, 0, 113, 7, 0, 53, 0],
            "mapped 必须写 family 4 且 zoneLen 为 0"
        );
        assert_eq!(udp_binary_body_len(&pkt).unwrap(), 1 + 8 + 2 + 1);
        assert_eq!(max_udp_binary_payload(&pkt, 10240).unwrap(), Some(10_229));
        assert_eq!(
            decode_udp_binary(&body).unwrap().remote_addr.unwrap(),
            UdpAddr {
                ip: "203.0.113.7".into(),
                port: 53,
                zone: String::new(),
            }
        );

        // Go：`addr.IP.To4() != nil && addr.Zone != ""` → "IPv4 zone is forbidden"。
        for bad in [mapped("0"), mapped("eth0")] {
            let err = encode_udp_binary(&bad).expect_err("mapped + zone 必须报错");
            assert!(err.to_string().contains("IPv4"), "{err}");
            assert!(encode_udp_binary_with_headroom(&bad, 9).is_err());
            assert!(udp_binary_body_len(&bad).is_err());
            assert!(max_udp_binary_payload(&bad, 10240).is_err());
        }

        // 老对端可能仍发来 family 6 的 mapped 地址；解码时收敛成 V4，之后再编码
        // 与 Go 一致地写 family 4。
        let mut raw = vec![0x02, 6];
        raw.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 203, 0, 113, 7]);
        raw.extend_from_slice(&[0, 53, 0, 0, 1, 1]);
        let decoded = decode_udp_binary(&raw).unwrap();
        assert_eq!(decoded.remote_addr.as_ref().unwrap().ip, "203.0.113.7");
        assert_eq!(
            encode_udp_binary(&decoded).unwrap()[..9],
            [0x02, 4, 203, 0, 113, 7, 0, 53, 0]
        );
    }

    /// 官方 `DecodeUDPPacketBinary` 的畸形输入用例：
    /// family 4 带 zone、zone 非 UTF-8、v2 帧超过 65,536 字节都必须拒绝。
    /// 旧实现 `from_utf8_lossy` + 不查 IPv4 zone，会接受前两种官方必拒的报文。
    #[test]
    fn udp_binary_decode_拒绝官方判非法的地址与超限帧() {
        let bad_ipv4_zone = [2u8, 4, 203, 0, 113, 9, 0, 53, 1, b'z', 0, 0];
        let err = decode_udp_binary(&bad_ipv4_zone).expect_err("IPv4 + zone 必须拒绝");
        assert!(err.to_string().contains("IPv4"), "{err}");

        let mut bad_utf8 = vec![2u8, 6];
        bad_utf8.extend_from_slice(&[0u8; 16]);
        bad_utf8.extend_from_slice(&[0, 53, 1, 0xff, 0, 0]);
        let err = decode_udp_binary(&bad_utf8).expect_err("非法 UTF-8 zone 必须拒绝");
        assert!(err.to_string().contains("UTF-8"), "{err}");

        // v2 帧 = 2 字节类型号 + body。最坏形态（两个 255 字节 zone 的 IPv6
        // 地址 + 65,507 B 载荷）body 正好 66,060 B，v1 `udp_large` 可承载，
        // 但 2 + 66,060 > 65,536，v2 必须拒绝（与官方 Encode/Decode 一致）。
        let worst = UdpPacket {
            content: Some(vec![0u8; MAX_UDP_PAYLOAD_SIZE]),
            local_addr: Some(UdpAddr {
                ip: "2001:db8::1".into(),
                port: 1,
                zone: "l".repeat(255),
            }),
            remote_addr: Some(UdpAddr {
                ip: "2001:db8::2".into(),
                port: 65535,
                zone: "r".repeat(255),
            }),
        };
        let body = encode_udp_binary(&worst).unwrap();
        assert_eq!(body.len(), 66_060);
        assert!(
            decode_udp_binary(&body).is_ok(),
            "v1 扩展应能解 66,060 B body"
        );
        let err = decode_udp_binary_v2(&body).expect_err("v2 帧超过 65,536 必须拒绝");
        assert!(err.to_string().contains("超过上限"), "{err}");
    }

    /// `key()` 与 `to_socket()` 对 mapped 地址的归一：mapped 与纯 V4 是同一个
    /// 访客、同一个会话 key（官方 frpc 在 v1 回包里会把它写成 `127.0.0.1`）。
    #[test]
    fn udp_addr_key_与_to_socket_归一_mapped_地址() {
        let mapped = UdpAddr {
            ip: "::ffff:203.0.113.7".into(),
            port: 53,
            zone: "0".into(),
        };
        let v4 = UdpAddr {
            ip: "203.0.113.7".into(),
            port: 53,
            zone: String::new(),
        };
        assert_eq!(mapped.key(), "203.0.113.7:53");
        assert_eq!(mapped.key(), v4.key(), "mapped 与纯 V4 必须共用一个会话");
        assert_eq!(mapped.to_socket(), Some("203.0.113.7:53".parse().unwrap()));
        assert_eq!(v4.to_socket(), Some("203.0.113.7:53".parse().unwrap()));

        // 真正的 IPv6（非 mapped）仍带方括号与 zone，不受影响。
        let v6 = UdpAddr {
            ip: "fe80::1".into(),
            port: 53,
            zone: "eth0".into(),
        };
        assert_eq!(v6.key(), "[fe80::1%eth0]:53");
        assert_eq!(v6.to_socket().unwrap().port(), 53);
        assert!(v6.to_socket().unwrap().is_ipv6());
    }

    /// Round 25：`to_socket()` 必须把 `Zone` 落进 `SocketAddrV6::scope_id`
    /// （旧实现用 `SocketAddr::new` 恒丢成 0，link-local UDP 无法选接口）。
    #[test]
    fn udp_addr_to_socket_保留_scoped_ipv6_的_scope_id() {
        let a: UdpAddr = serde_json::from_str(r#"{"IP":"fe80::1","Port":53,"Zone":"7"}"#).unwrap();
        let s = a.to_socket().expect("link-local + 数字 zone 应能解析");
        let std::net::SocketAddr::V6(v6) = s else {
            panic!("应得到 IPv6 socket 地址：{s:?}");
        };
        assert_eq!(v6.ip().to_string(), "fe80::1");
        assert_eq!(v6.port(), 53);
        assert_eq!(v6.scope_id(), 7, "Zone=7 必须保留为 scope_id=7：{s:?}");

        // 与 from_socket 往返：非零 scope 不能在中转时丢失。
        let scoped = std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
            "fe80::1".parse().unwrap(),
            5353,
            0,
            12,
        ));
        let encoded = UdpAddr::from_socket(&scoped);
        assert_eq!(encoded.zone, "12");
        assert_eq!(encoded.to_socket(), Some(scoped));

        // Zone 为空 / "0" 都对应 scope 0；IPv4 忽略 zone；mapped 地址仍归一成 V4。
        for zone in ["", "0"] {
            let z = UdpAddr {
                ip: "fe80::1".into(),
                port: 1,
                zone: zone.into(),
            };
            let std::net::SocketAddr::V6(v6) = z.to_socket().unwrap() else {
                panic!("应得到 IPv6 socket 地址");
            };
            assert_eq!(v6.scope_id(), 0, "zone={zone:?}");
        }
        let v4 = UdpAddr {
            ip: "203.0.113.7".into(),
            port: 53,
            zone: "7".into(),
        };
        assert_eq!(v4.to_socket(), Some("203.0.113.7:53".parse().unwrap()));
        let mapped = UdpAddr {
            ip: "::ffff:203.0.113.7".into(),
            port: 53,
            zone: "7".into(),
        };
        assert_eq!(mapped.to_socket(), Some("203.0.113.7:53".parse().unwrap()));

        // 查不到的接口名不能丢地址：保留旧行为退化为 scope_id=0。
        let unknown = UdpAddr {
            ip: "fe80::1".into(),
            port: 53,
            zone: "round25-no-such-interface".into(),
        };
        let std::net::SocketAddr::V6(v6) = unknown.to_socket().expect("未知 zone 仍应返回地址")
        else {
            panic!("应得到 IPv6 socket 地址");
        };
        assert_eq!(v6.scope_id(), 0);
    }

    /// 接口名 zone 在能查到本地接口时也要落进 scope_id（数字 zone 的补充）。
    #[test]
    fn udp_addr_to_socket_接口名_zone_解析成_scope_id() {
        #[cfg(windows)]
        let candidate = crate::dns::windows_iface::all().into_iter().next();
        #[cfg(unix)]
        let candidate = ["lo", "lo0"]
            .into_iter()
            .find_map(|name| crate::dns::parse_scope_id(name).map(|id| (name.to_string(), id)));
        #[cfg(not(any(unix, windows)))]
        let candidate: Option<(String, u32)> = None;

        if let Some((name, index)) = candidate {
            let a = UdpAddr {
                ip: "fe80::1".into(),
                port: 53,
                zone: name.clone(),
            };
            let std::net::SocketAddr::V6(v6) =
                a.to_socket().expect("可解析的接口名 zone 应返回地址")
            else {
                panic!("应得到 IPv6 socket 地址");
            };
            assert_eq!(v6.scope_id(), index, "接口名 {name:?} 的 scope_id 不对");
        }
    }

    /// Round 23：`request_id` 是可选扩展字段；空串不序列化（老报文逐字节不变），
    /// 没有该字段的旧 JSON 也能正常解码。
    #[test]
    fn request_id_is_optional_and_roundtrips() {
        let np = NewProxy {
            proxy_name: "alice.x".into(),
            proxy_type: "tcp".into(),
            ..Default::default()
        };
        let json = serde_json::to_string(&np).unwrap();
        assert!(
            !json.contains("request_id"),
            "空 request_id 不应写进报文：{json}"
        );
        let decoded: NewProxy = serde_json::from_str(&json).unwrap();
        assert!(decoded.request_id.is_empty());

        let np = NewProxy {
            request_id: "nfrp-7".into(),
            ..np
        };
        let json = serde_json::to_string(&np).unwrap();
        assert!(json.contains("\"request_id\":\"nfrp-7\""));
        assert_eq!(
            serde_json::from_str::<NewProxy>(&json).unwrap().request_id,
            "nfrp-7"
        );

        let resp = NewProxyResp {
            proxy_name: "alice.x".into(),
            request_id: "nfrp-7".into(),
            ..Default::default()
        };
        let json = serde_json::to_string(&resp).unwrap();
        assert!(json.contains("\"request_id\":\"nfrp-7\""));
        assert_eq!(
            serde_json::from_str::<NewProxyResp>(&json)
                .unwrap()
                .request_id,
            "nfrp-7"
        );
        let decoded: NewProxyResp = serde_json::from_str(r#"{"proxy_name":"alice.x"}"#).unwrap();
        assert!(decoded.request_id.is_empty());
    }
}
