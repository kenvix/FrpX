//! 代理与访客配置结构。
//!
//! 职责：定义 `HttpHeader`、`ProxyTransportConfig`、`ProxyConfig`、`VisitorConfig` 及其 Default/有效值方法。
//! 并发/所有权契约：配置在解析后只读，无锁、无共享可变状态；无 I/O。
//! 不变量：serde 默认值只由 `defaults` 模块定义；`Default::default()` 与反序列化必须得到同一组默认值。

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::defaults::{
    default_health_interval, default_health_max_failed, default_health_timeout, default_proxy_type,
    default_visitor_bind_addr, default_visitor_type,
};

/// 一个 HTTP 请求头键值对，用于健康检查探测。
///
/// 对应官方 frp 的 `pkg/config/v1/proxy.go`：
///
/// ```go
/// type HTTPHeader struct {
///     Name  string `json:"name"`
///     Value string `json:"value"`
/// }
/// ```
///
/// 字段名保持一致（`name` / `value`），所以官方配置可以直接搬过来。
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct HttpHeader {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub value: String,
}

/// 单个代理的传输层配置（官方 frp 的 `[proxies.transport]`）。
///
/// 只放**真正实现了**的项。没实现的（`useEncryption` / `useCompression`）
/// 故意不在这里声明 —— 声明了却不生效，等于给用户一个"我加密了"的假象，
/// 那比配置报错危险得多。至今为止它们是"未知字段被忽略"，行为不变。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProxyTransportConfig {
    /// 与顶层 `proxyProtocolVersion` 是同一件事，两种写法都认
    /// （官方 frp 放这里，老式 INI 放代理顶层）。
    #[serde(
        default,
        rename = "proxyProtocolVersion",
        skip_serializing_if = "String::is_empty"
    )]
    pub proxy_protocol_version: String,
}

impl ProxyTransportConfig {
    fn is_empty(&self) -> bool {
        self.proxy_protocol_version.is_empty()
    }
}

/// 单个代理的配置。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProxyConfig {
    /// 代理名，全局唯一（服务端用它匹配工作连接）。
    pub name: String,
    /// 代理类型：`tcp`（默认）/ `udp` / `http` / `https`。
    #[serde(rename = "type", default = "default_proxy_type")]
    pub proxy_type: String,
    /// 内网服务地址，形如 `127.0.0.1:22`。
    pub local_addr: String,
    /// 希望服务端开放的公网端口（tcp / udp 必填）。
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub remote_port: u16,

    // ---- http / https 专用 ----
    /// 自定义域名（http / https 必填其一，或配合 `subdomain`）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_domains: Vec<String>,
    /// 泛域名子域前缀，配合服务端 `subdomain_host`。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub subdomain: String,
    /// 路由前缀列表（留空等价于 `/`）。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub locations: Vec<String>,
    /// HTTP Basic Auth 用户名 / 密码。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub http_user: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub http_pwd: String,
    /// 数据面加密（官方 transport.useEncryption）。配了之后这条代理的业务
    /// 数据会套一层 AES-128-CFB（密钥由 token 派生，与控制通道同一套 pbkdf2）。
    /// 格式与官方逐字节对齐（16 字节明文 IV + CFB 流），所以两端必须一致。
    #[serde(
        default,
        rename = "useEncryption",
        alias = "use_encryption",
        skip_serializing_if = "is_false"
    )]
    pub use_encryption: bool,

    /// 数据面压缩（官方 transport.useCompression）。Snappy **framing** 格式，
    /// 位于加密的外层（写：先压缩再加密；读：先解密再解压）。默认关闭。
    #[serde(
        default,
        rename = "useCompression",
        alias = "use_compression",
        skip_serializing_if = "is_false"
    )]
    pub use_compression: bool,

    /// 改写发给内网服务的 Host 头。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub host_header_rewrite: String,
    /// 普通 `http` 代理转发前要设置/覆盖的请求头（官方 `requestHeaders.set`）。
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub request_headers: BTreeMap<String, String>,
    /// 普通 `http` 代理返回给访客前要设置/覆盖的响应头（官方 `responseHeaders.set`）。
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub response_headers: BTreeMap<String, String>,
    /// 按 HTTP Basic Auth 的**用户名**路由（官方 `routeByHTTPUser`）。
    ///
    /// 作用：让多条代理共用一个域名 + 路径，只按访问者用的用户名区分。
    /// http / https / tcpmux 都用得上 —— tcpmux 那个 CONNECT 复用器尤其依赖它，
    /// 因为 CONNECT 请求没有路径，域名撞车时只剩用户名这一个区分维度。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub route_by_http_user: String,

    // ---- tcpmux 专用 ----
    /// 多路复用器类型（官方 `multiplexer`）。官方只有 `httpconnect` 一种。
    ///
    /// `tcpmux` 代理不绑端口：若干条 tcpmux 代理共用服务端的
    /// `tcpmuxHTTPConnectPort`，靠 CONNECT 请求里的 host 分发。所以这个字段
    /// **是必填的**，留空服务端会报 `unknown multiplexer`。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub multiplexer: String,

    // ---- 带宽限流 ----
    /// 带宽上限，形如 `1MB` / `500KB`；留空或 `0` 表示不限。
    ///
    /// 单位是**字节/秒**（与官方 frp 的 `types.go` 一致：`KB = 1024`、
    /// `MB = 1024 * 1024`；`KiB` / `MiB` 也按 1024 进制）。
    /// 防止某一条代理把整条上行链路吃满。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub bandwidth_limit: String,
    /// 限流在哪一端执行：`client`（默认，等价于不写）/ `server`。
    ///
    /// 对应 frp 的 `transport.bandwidthLimitMode`。这个值会**原样上报给服务端**
    /// （见 [`crate::frp::msg::NewProxy`]）。
    ///
    /// 语义与官方一致，两端**恰好只有一端**执行限流：
    /// * 空值 / `client`：frpc 在本地建限流器，frps 不重复限流；
    /// * `server`：frpc 跳过本地限流，由 frps 的代理级 limiter 执行。
    ///
    /// 官方 frpc 只在值不是 `client` 时才发这个字段。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub bandwidth_limit_mode: String,

    // ---- 代理级元数据 ----
    /// 随 `NewProxy` 消息带给服务端的键值对（官方 frp 的 `metadatas`）。
    ///
    /// 和顶层 `[metadatas]` 不是一回事：
    /// - 顶层 `[metadatas]` → `Login.metas`，登录时就发了，平台靠它认账号/隧道；
    /// - 这里的 `[proxies.metadatas]` → `NewProxy.metas`，注册单条代理时才发。
    ///
    /// 官方 frpc 发的是**这一份**（`MarshalToMsg` 里的 `m.Metas = c.Metadatas`），
    /// 所以别把登录用的 metas 塞进来 —— 那会让报文和官方 frpc 不一致。
    #[serde(default, skip_serializing_if = "std::collections::HashMap::is_empty")]
    pub metas: std::collections::HashMap<String, String>,

    // ---- 启用开关 / 注解（frp 0.71 的 ProxyBaseConfig）----
    /// 是否启用这条代理（对应 frp `enabled`；`None` / `true` = 启用，`false` = 禁用）。
    ///
    /// 官方语义（`pkg/config/load.go` 的 `FilterClientConfigurers`）：`enabled = false`
    /// 的代理 / 访客在**加载期**就被摘掉，之后完全等同于"没配" —— 不注册、
    /// 不进本地表、不进面板。frpx 在 [`parse_client`] 里做同一件事。
    ///
    /// 用 `Option<bool>` 而不是 `bool` + `serde(default = "true")`：
    /// `ProxyConfig` 有 `#[derive(Default)]`，bool 版本会让"程序内构造"与
    /// "从配置反序列化"得到**两个不同的默认值**。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,

    /// 注解键值对（对应 frp `annotations`）。
    ///
    /// 官方语义：随 `NewProxy` 消息带给服务端（`m.Annotations = c.Annotations`，
    /// `pkg/config/v1/proxy.go:176`），官方 frps 0.71 只把它存进代理对象、
    /// **不做任何解读**（`server/` 下没有任何读取点）。
    /// 客户端侧做与官方 [`crate::config`] 内同款校验（Kubernetes 风格键名 +
    /// 总大小 ≤256 KiB，见 `reject_bad_annotations`）。
    #[serde(default, skip_serializing_if = "std::collections::HashMap::is_empty")]
    pub annotations: std::collections::HashMap<String, String>,

    // ---- 负载均衡分组 ----
    /// 组名：同名组的多个代理可以**共享同一个 remote_port**，
    /// 服务端把用户连接按轮询分摊到组内各后端（官方 frp 的 `loadBalancer.group`）。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub group: String,
    /// 组密钥（官方 frp 的 `groupKey`），同组代理保持一致即可，可留空。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub group_key: String,

    // ---- Proxy Protocol ----
    /// 转发到内网服务时先发一个 PROXY 协议头，把**真实客户端 IP** 告诉后端。
    ///
    /// 为什么需要：隧道会在中间插一段，后端看到的对端地址永远变成
    /// `127.0.0.1`（客户端侧）—— 于是按 IP 做限流、审计、风控的功能全废。
    /// PROXY 协议就是在业务数据前多一段固定格式的头，把这个信息带过去。
    ///
    /// 取值（与官方 frp 的 `proxyProtocolVersion` 一致）：
    /// - `""`（默认）：不发，行为完全不变；
    /// - `"v1"`：文本格式 `PROXY TCP4 <src> <dst> <sport> <dport>`；
    /// - `"v2"`：二进制格式，支持 TLV 扩展、必须能塞进一个 TCP 段。
    ///
    /// **后端必须支持它**（Nginx `proxy_protocol`、HAProxy `accept-proxy`、
    /// MySQL 8.0.29+ 等）。后端不认识时会把这段头当业务数据处理 ——
    /// 表现是"连上了但协议报错"，所以两端要一起改。
    #[serde(
        default,
        rename = "proxyProtocolVersion",
        skip_serializing_if = "String::is_empty"
    )]
    pub proxy_protocol_version: String,

    /// 官方 frp 的写法：`[proxies.transport] proxyProtocolVersion = "v2"`。
    #[serde(default, skip_serializing_if = "ProxyTransportConfig::is_empty")]
    pub transport: ProxyTransportConfig,

    /// 官方 xtcp 代理的 `[proxies.natTraversal]`。
    ///
    /// 当前只承载 `disableAssistedAddrs`：开启后官方 NatHole 的 Prepare 不再
    /// 把本机网卡 IPv4（同监听 UDP 端口）作为 assisted address 放进
    /// `NatHoleClient`。FrpX 私有的 RTNL 打洞没有 assisted-address 概念，
    /// 该开关在那里没有额外效果。
    #[serde(
        default,
        rename = "natTraversal",
        alias = "nat_traversal",
        skip_serializing_if = "NatTraversalConfig::is_default"
    )]
    pub nat_traversal: NatTraversalConfig,

    // ---- 健康检查 ----
    /// 健康检查类型：`tcp` / `http`；留空表示不检查。
    ///
    /// 连续失败达到 `health_check_max_failed` 次后，客户端会**停止为该代理
    /// 提供工作连接**（表现为用户连不上），探测恢复后自动重新服务 ——
    /// 这样坏掉的后端不会再把请求吞掉。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub health_check_type: String,
    /// 单次探测的超时秒数。
    #[serde(default = "default_health_timeout")]
    pub health_check_timeout_s: u64,
    /// 连续失败多少次才判定为不健康（避免一次抖动就下线）。
    #[serde(default = "default_health_max_failed")]
    pub health_check_max_failed: u32,
    /// 探测间隔秒数。
    #[serde(default = "default_health_interval")]
    pub health_check_interval_s: u64,
    /// `http` 检查用的路径，例如 `/healthz`；留空则用 `/`。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub health_check_url: String,
    /// `http` 检查时额外发送的请求头（对应官方 `healthCheck.httpHeaders`）。
    ///
    /// 官方 `pkg/config/v1/proxy.go` 的 `HealthCheckConfig.HTTPHeaders` 就是
    /// 这个字段。需要鉴权的健康检查端点（带 `Authorization`、内部
    /// `X-Health-Token` 等）靠它才能探测通。
    ///
    /// ```toml
    /// [[proxies.healthCheck.httpHeaders]]
    /// name = "Authorization"
    /// value = "Bearer xxx"
    /// ```
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub health_check_http_headers: Vec<HttpHeader>,

    // ---- 客户端插件 ----
    /// 插件类型：`http_proxy` / `socks5` / `static_file` / `unix_domain_socket`。
    ///
    /// 配了插件就不再连 `local_addr`，而是把工作连接接到插件上 ——
    /// 于是 frpc 本身就能当正向代理 / 静态文件服务器用。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub plugin: String,
    /// 插件的本地路径：`static_file` 的目录、`unix_domain_socket` 的套接字路径。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub plugin_local_path: String,
    /// `static_file` 插件：回源时剥掉的路径前缀。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub plugin_strip_prefix: String,
    /// `socks5` / `http_proxy` 插件的用户名（留空 = 不要求认证）。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub plugin_user: String,
    /// `socks5` / `http_proxy` 插件的密码。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub plugin_passwd: String,
    /// 插件的**上游地址**（官方 `plugin.localAddr`）。
    ///
    /// `http2http` / `http2https` / `https2http` / `https2https` / `tls2raw` 用它，
    /// 与 [`Self::local_addr`] 的区别是：配了插件之后工作连接不再直连 `local_addr`，
    /// 由插件自己去连 `plugin_local_addr`。两者都留着是有意的 —— 用户把插件删掉时
    /// `local_addr` 还在，不用重新填一遍。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub plugin_local_addr: String,
    /// `https2http` / `https2https` / `tls2raw`：frpc 侧**终止** TLS 用的证书链。
    ///
    /// 注意这与 https 代理相反 —— 那种是服务端只嗅探 SNI、不终止 TLS。
    /// 这三个插件是 frpc 自己当 TLS 服务端，所以证书得由用户给。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub plugin_crt_path: String,
    /// 与 [`Self::plugin_crt_path`] 配套的私钥。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub plugin_key_path: String,
    /// 回源时把 `Host` 改写成什么（官方 `plugin.hostHeaderRewrite`）。
    ///
    /// 留空 = 原样透传客户端发来的 `Host`（与官方一致）。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub plugin_host_header_rewrite: String,
    /// 回源时额外设置/覆盖的请求头（官方 `requestHeaders.set`）。
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub plugin_request_headers: BTreeMap<String, String>,
    /// `https2http` / `https2https` 的 `enableHTTP2`（官方默认 true）。
    ///
    /// `None` / `Some(true)`：入站 TLS 的 ALPN 同时提供 `h2` 与 `http/1.1`，
    /// 客户端协商到 `h2` 时按 HTTP/2 处理；`Some(false)`：只提供
    /// `http/1.1`（与官方 `httpsserver.New` 清空 `TLSNextProto` 一致）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plugin_enable_http2: Option<bool>,

    // ---- stcp / xtcp 专用 ----
    /// 共享密钥（frpc 里叫 `secretKey`）。provider 与 visitor 必须一致。
    ///
    /// `sk` 是官方 INI 配置里的写法，这里一并接受：TOML 下 serde **不拒绝未知字段**，
    /// 用户照 INI 习惯写 `sk` 会被静默忽略，`secret_key` 于是为空，
    /// 直到服务端报「必须配置 secret_key」才暴露 —— 加个别名就消掉了这个静默失败。
    #[serde(
        default,
        alias = "secretKey",
        alias = "sk",
        skip_serializing_if = "String::is_empty"
    )]
    pub secret_key: String,
    /// 允许接入的访客用户列表（对应 frpc 的 `allowUsers`）。
    ///
    /// 与官方 frp 一致：比对的是**访问方 frpc 的顶层 `user`**（`client.user`），
    /// 不是 `[[visitors]]` 的 `name`。留空 = 允许所有访客。
    #[serde(default, alias = "allowUsers", skip_serializing_if = "Vec::is_empty")]
    pub allow_users: Vec<String>,
}

impl ProxyConfig {
    /// 实际生效的 PROXY 协议版本。
    ///
    /// 官方 frp 把它放在 `[proxies.transport]` 下，老式 INI 与早期 TOML 放在
    /// 代理顶层 —— 两种都认，`transport` 优先。
    ///
    /// 只认 `"v1"` / `"v2"`；**其它任何值都当"不启用"**（含空串）。
    /// 官方 `validateProxyBaseConfigForClient` 用大小写**精确**的
    /// `slices.Contains([]string{"", "v1", "v2"}, c.Transport.ProxyProtocolVersion)`
    /// 校验：`"V2"`、`" v1 "`、`"2"` 在 `verify` 阶段就被拒（实测 v0.72.1）。
    pub fn proxy_protocol_version(&self) -> Option<&'static str> {
        let raw = if self.transport.proxy_protocol_version.trim().is_empty() {
            self.proxy_protocol_version.trim()
        } else {
            self.transport.proxy_protocol_version.trim()
        };
        match raw.to_ascii_lowercase().as_str() {
            "" => None,
            "v1" => Some("v1"),
            "v2" => Some("v2"),
            _ => None,
        }
    }

    /// 是否配置了 PROXY 协议但写的是个不认识的值（启动时用来警告）。
    pub fn has_invalid_proxy_protocol_version(&self) -> Option<&str> {
        // 与官方 `slices.Contains([]string{"", "v1", "v2"}, raw)` 一致：
        // 大小写敏感、不 trim（带空格的 `" v1 "` 官方也拒绝）。
        let raw = if self.transport.proxy_protocol_version.is_empty() {
            self.proxy_protocol_version.as_str()
        } else {
            self.transport.proxy_protocol_version.as_str()
        };
        if raw.is_empty() || raw == "v1" || raw == "v2" {
            None
        } else {
            Some(raw)
        }
    }
}

/// 官方 `NatTraversalConfig`（`[proxies.natTraversal]` / `[visitors.natTraversal]`）。
///
/// frp v0.72.1 的 xtcp proxy 与 xtcp visitor 共用这一张表，目前只有一个
/// `disableAssistedAddrs` 开关。`NatTraversal` 本身在官方是可选指针（nil 与
/// 全 false 等价），这里用默认全 false 的结构体承载。
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct NatTraversalConfig {
    /// 官方 `nathole.PrepareOptions.DisableAssistedAddrs`：开启后
    /// `Prepare` 返回的 `AssistedAddrs` 为空（默认 false：发送本机网卡地址）。
    #[serde(
        default,
        rename = "disableAssistedAddrs",
        alias = "disable_assisted_addrs"
    )]
    pub disable_assisted_addrs: bool,
}

impl NatTraversalConfig {
    /// 与全 false 的默认值相等（序列化时省略整张表）。
    pub fn is_default(&self) -> bool {
        !self.disable_assisted_addrs
    }
}

/// 一个 visitor（访客）的配置，对应 frpc 的 `[[visitors]]` 段。///
/// visitor 是 stcp / xtcp 的**接入方**：它在本地监听一个端口，
/// 把连上来的流量通过服务端送到远端的 provider，最后到达 provider 的内网服务。
/// 官方访客的 `[visitors.transport]`：只影响 visitor -> frps 这一条连接。
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct VisitorTransportConfig {
    #[serde(default, rename = "useEncryption", alias = "use_encryption")]
    pub use_encryption: bool,
    #[serde(default, rename = "useCompression", alias = "use_compression")]
    pub use_compression: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VisitorConfig {
    /// visitor 自己的名字（仅本地使用，可与 provider 的代理名不同）。
    ///
    /// 注意：provider 的 `allow_users` 比对的是本客户端顶层的 `user`，**不是**这个名字。
    pub name: String,
    /// 类型：`stcp` 或 `xtcp`。
    #[serde(rename = "type", default = "default_visitor_type")]
    pub visitor_type: String,
    /// 目标 provider 注册的代理名（frpc 里叫 `serverName`）。
    #[serde(default, alias = "serverName")]
    pub server_name: String,
    /// 目标 provider 所属客户端的 user（frpc 里叫 `serverUser`）。
    ///
    /// 留空则用**本客户端**的顶层 `user`。目标名会按官方规则拼成
    /// `"{server_user|本客户端 user}.{server_name}"`。
    #[serde(default, alias = "serverUser")]
    pub server_user: String,
    /// 共享密钥，必须与 provider 的 `secret_key` 相同。
    ///
    /// 同 [`ProxyConfig::secret_key`]：`sk`（官方 INI 写法）一并接受，
    /// 否则它会被 serde 静默忽略，表现为"密钥永远对不上"。
    #[serde(default, alias = "secretKey", alias = "sk")]
    pub secret_key: String,
    /// 官方 `[visitors.transport] useEncryption/useCompression`。
    #[serde(default)]
    pub transport: VisitorTransportConfig,
    /// 本地监听地址。
    ///
    /// 默认值改为 **`127.0.0.1`**。
    ///
    /// 原先这里复用了服务端的 `DEFAULT_BIND_ADDR`（`"0.0.0.0"`），
    /// 于是同一份配置出现**三个口径、两个答案**：
    ///
    /// | 来源 | 默认 `bind_addr` |
    /// |---|---|
    /// | TOML 解析路径（本行，原样） | **`0.0.0.0`** |
    /// | INI 解析路径（`frp_legacy.rs`，有锁定测试） | `127.0.0.1` |
    /// | 官方示例配置里写的 | `127.0.0.1` |
    ///
    /// **根因**是复用了一个语义不同的常量：服务端的 `0.0.0.0` 是
    /// "对外提供服务"（正确），而 visitor 的监听口是**本机入口**，
    /// 默认对外没有任何理由。
    ///
    /// 为什么是 Low：`VisitorConfig` 强制要求 `secret_key`，且每条连接
    /// 都要过服务端签名校验 ⇒ 未持密钥者用不了这条隧道。
    /// 残余风险是"不必要地暴露端口 + 可被指纹识别 + DoS 面"。
    ///
    /// 与 INI 路径对齐后，"TOML 不写 bind_addr"与"INI 不写"行为一致。
    #[serde(default = "default_visitor_bind_addr")]
    pub bind_addr: String,
    /// 本地监听端口。
    ///
    /// **`<= 0` 表示不监听本地端口**（仅用于给别的 visitor 做 fallback 目标）。
    ///
    /// 这里必须是**有符号**类型。官方 frp 的文档与自带示例都用 `-1` 表达同一件事
    /// （`conf/frpc_full_example.toml` 的 `vnet-visitor` 就是 `bindPort = -1`），
    /// 官方代码的判据是 `if cfg.BindPort > 0 { listen }` —— 写成 `u16` 会让整份
    /// 官方配置在解析阶段就 `invalid value: integer -1, expected u16` 直接失败。
    #[serde(default, alias = "bindPort")]
    pub bind_port: i32,

    /// 官方 xtcp visitor 的 `fallbackTo`：P2P 打洞失败或超时后，把本地用户连接
    /// 转交给**同一客户端进程内**名叫这个的另一个 visitor（通常是 `stcp`）。
    ///
    /// 官方 frps 只为 `stcp` / `sudp` 代理注册 visitor listener；`xtcp` 代理在
    /// 打洞失败时不能退回 `NewVisitorConn` 到 xtcp 名字，必须走这条本地转交路径。
    /// 被指向的 visitor 通常配置 `bindPort = -1`（只做 fallback 目标，不监听端口）。
    #[serde(
        default,
        rename = "fallbackTo",
        alias = "fallback_to",
        skip_serializing_if = "String::is_empty"
    )]
    pub fallback_to: String,
    /// 官方 xtcp visitor 的 `fallbackTimeoutMs`：P2P 建立超过该毫秒数仍未成功时
    /// 回退到 [`Self::fallback_to`]。
    ///
    /// `0` / 负值沿用上游默认 `1000` 毫秒（见 [`Self::effective_fallback_timeout`]）。
    #[serde(default, rename = "fallbackTimeoutMs", alias = "fallback_timeout_ms")]
    pub fallback_timeout_ms: i64,

    /// 官方 xtcp visitor 的 `protocol`：打洞协议，只认 `kcp` / `quic`（留空 =
    /// 官方 `Complete()` 默认的 `quic`）。
    ///
    /// FrpX 的 xtcp visitor 用它覆盖顶层的 `xtcp_transport`（FrpX 私有扩展，
    /// 同时配置 provider/visitor 两侧）；留空时沿用 `xtcp_transport`（其默认
    /// 值也是 `quic`，与官方 `Complete()` 一致）。官方
    /// `validateXTCPVisitorConfig` 会校验取值，`verify` 必须与官方一样拒绝
    /// 非法值。STCP / SUDP visitor 没有该字段，strict 解码会报 unknown field。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub protocol: String,

    /// 官方 xtcp visitor 的 `keepTunnelOpen`：即使没有本地连接进来，也在后台
    /// 主动建立并周期性探测 P2P 隧道。
    ///
    /// 探测间隔见 [`Self::effective_min_retry_interval`]；失败重试还受
    /// [`Self::effective_max_retries_an_hour`] 的令牌桶限制。官方默认 false。
    #[serde(
        default,
        rename = "keepTunnelOpen",
        alias = "keep_tunnel_open",
        skip_serializing_if = "crate::config::proxy::is_false"
    )]
    pub keep_tunnel_open: bool,

    /// 官方 xtcp visitor 的 `maxRetriesAnHour`：`keepTunnelOpen` 失败重试的
    /// 每小时上限（令牌桶容量/回填速率）。`0` / 缺省按官方 `Complete()` 取 8。
    #[serde(
        default,
        rename = "maxRetriesAnHour",
        alias = "max_retries_an_hour",
        skip_serializing_if = "crate::config::proxy::is_zero_i64"
    )]
    pub max_retries_an_hour: i64,

    /// 官方 xtcp visitor 的 `minRetryInterval`：`keepTunnelOpen` 健康探测 /
    /// 重试的间隔秒数。`0` / 缺省按官方 `Complete()` 取 90 秒。
    #[serde(
        default,
        rename = "minRetryInterval",
        alias = "min_retry_interval",
        skip_serializing_if = "crate::config::proxy::is_zero_i64"
    )]
    pub min_retry_interval: i64,

    /// 官方 xtcp visitor 的 `[visitors.natTraversal]`。
    ///
    /// `disableAssistedAddrs = true` 时官方 NatHole 的 Prepare 不再发送本机
    /// 网卡 IPv4（assisted addresses）；默认 false 发送（由 `p2p::official_prepare`
    /// 按此开关决定）。
    #[serde(
        default,
        rename = "natTraversal",
        alias = "nat_traversal",
        skip_serializing_if = "NatTraversalConfig::is_default"
    )]
    pub nat_traversal: NatTraversalConfig,

    /// 是否启用这个 visitor（对应 frp `enabled`；`None` / `true` = 启用）。
    ///
    /// 语义与 [`ProxyConfig::enabled`] 相同：官方 `FilterClientConfigurers`
    /// 对访客同样过滤，禁用条目在加载期直接摘掉。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,

    /// 访客插件类型（官方 `[visitors.plugin] type`）。
    ///
    /// 官方 v0.72.1 目前只有一种访客插件：`virtual_net`。FrpX 的 VirtualNet
    /// 由原生 `[virtualNet]` + 服务端 `vnet_port` 承载，因此这里保存插件语义、
    /// 由 `visitor::run` 分派（不再把它当成普通 stcp visitor 静默跳过）。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub plugin: String,

    /// `virtual_net` 访客插件的目标地址（官方 `[visitors.plugin] destinationIP`）。
    ///
    /// 官方用它做 `/32` 主机路由。FrpX 原生 VirtualNet 按网段路由，这里仍严格
    /// 校验该字段（官方插件构造时也要求非空且为合法 IP），并在启动日志中说明。
    #[serde(
        default,
        alias = "pluginDestinationIP",
        alias = "destinationIP",
        skip_serializing_if = "String::is_empty"
    )]
    pub plugin_destination_ip: String,
}

impl Default for VisitorConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            visitor_type: default_visitor_type(),
            server_name: String::new(),
            server_user: String::new(),
            secret_key: String::new(),
            transport: VisitorTransportConfig::default(),
            // 与 serde 的 `#[serde(default)]` 保持一致 ——
            //   两处都必须用 visitor 专用的默认值，否则"不写 bind_addr"
            //   在 `Default::default()` 与反序列化两条路径下会得到不同结果。
            bind_addr: default_visitor_bind_addr(),
            bind_port: 0,
            fallback_to: String::new(),
            fallback_timeout_ms: 0,
            protocol: String::new(),
            keep_tunnel_open: false,
            max_retries_an_hour: 0,
            min_retry_interval: 0,
            nat_traversal: NatTraversalConfig::default(),
            // 与 serde 保持一致：`None` / `true` = 启用
            enabled: None,
            plugin: String::new(),
            plugin_destination_ip: String::new(),
        }
    }
}

impl VisitorConfig {
    /// 访客是否声明了 `virtual_net` 插件（`virtual_net` / `virtualnet` 两种写法都认）。
    pub fn is_virtual_net_plugin(&self) -> bool {
        self.plugin.trim().to_ascii_lowercase().replace('_', "") == "virtualnet"
    }

    /// P2P 失败后回退到 [`Self::fallback_to`] 的有效超时；未配置 fallback 时为 `None`。
    ///
    /// 对齐上游 `XTCPVisitorConfig.Complete()`：字段缺省 / `0` 时用 `1000` ms。
    pub fn effective_fallback_timeout(&self) -> Option<std::time::Duration> {
        if self.fallback_to.trim().is_empty() {
            return None;
        }
        let ms = if self.fallback_timeout_ms > 0 {
            self.fallback_timeout_ms
        } else {
            1000
        };
        Some(std::time::Duration::from_millis(ms as u64))
    }

    /// `keepTunnelOpen` 失败重试的每小时上限（官方 `Complete()` 把 0 补成 8）。
    ///
    /// 负数在官方 Go 里会原样进 `rate.NewLimiter`，行为未定义；这里按 1 处理，
    /// 避免构造出负速率/零突发的令牌桶。
    pub fn effective_max_retries_an_hour(&self) -> u32 {
        let value = if self.max_retries_an_hour == 0 {
            8
        } else {
            self.max_retries_an_hour
        };
        value.clamp(1, i64::from(u32::MAX)) as u32
    }

    /// `keepTunnelOpen` 探测/重试间隔（官方 `Complete()` 把 0 补成 90 秒）。
    pub fn effective_min_retry_interval(&self) -> std::time::Duration {
        let secs = if self.min_retry_interval == 0 {
            90
        } else {
            self.min_retry_interval
        };
        std::time::Duration::from_secs(secs.clamp(1, 365 * 24 * 3600) as u64)
    }

    /// xtcp visitor 有效打洞协议：显式 `protocol` 优先，留空时沿用 FrpX 的
    /// `xtcp_transport`（默认 `quic`）。只认 `kcp`，其余值按上游默认 `quic`。
    pub fn effective_protocol<'a>(&'a self, fallback: &'a str) -> &'a str {
        let configured = self.protocol.trim();
        if configured.is_empty() {
            fallback.trim()
        } else {
            configured
        }
    }
}

fn is_false(value: &bool) -> bool {
    !*value
}

fn is_zero_i64(value: &i64) -> bool {
    *value == 0
}

fn is_zero_u16(value: &u16) -> bool {
    *value == 0
}

#[cfg(test)]
mod visitor_fallback_tests {
    use super::*;

    #[test]
    fn visitor_parses_official_fallback_fields() {
        let cfg: VisitorConfig = toml::from_str(
            r#"
            name = "xtcp-visitor"
            type = "xtcp"
            serverName = "xtcp-proxy"
            secretKey = "sk"
            bindPort = 9002
            fallbackTo = "stcp-visitor"
            fallbackTimeoutMs = 250
            "#,
        )
        .expect("官方 fallbackTo/fallbackTimeoutMs 必须能解析");
        assert_eq!(cfg.fallback_to, "stcp-visitor");
        assert_eq!(cfg.fallback_timeout_ms, 250);
        assert_eq!(
            cfg.effective_fallback_timeout(),
            Some(std::time::Duration::from_millis(250))
        );
    }

    #[test]
    fn visitor_fallback_defaults_are_upstream_compatible() {
        let cfg: VisitorConfig = toml::from_str(
            r#"
            name = "xtcp-visitor"
            type = "xtcp"
            serverName = "xtcp-proxy"
            secretKey = "sk"
            bindPort = 9002
            fallbackTo = "stcp-visitor"
            "#,
        )
        .unwrap();
        assert_eq!(cfg.fallback_timeout_ms, 0);
        assert_eq!(
            cfg.effective_fallback_timeout(),
            Some(std::time::Duration::from_millis(1000)),
            "上游 Complete() 把 0 补成 1000ms"
        );

        let plain: VisitorConfig = toml::from_str(
            r#"
            name = "stcp-visitor"
            type = "stcp"
            serverName = "stcp-proxy"
            secretKey = "sk"
            bindPort = -1
            "#,
        )
        .unwrap();
        assert!(plain.fallback_to.is_empty());
        assert_eq!(plain.effective_fallback_timeout(), None);
    }

    #[test]
    fn visitor_fallback_snake_case_aliases_work() {
        let cfg: VisitorConfig = toml::from_str(
            r#"
            name = "xtcp-visitor"
            type = "xtcp"
            server_name = "xtcp-proxy"
            secret_key = "sk"
            bind_port = 9002
            fallback_to = "stcp-visitor"
            fallback_timeout_ms = 300
            "#,
        )
        .unwrap();
        assert_eq!(cfg.fallback_to, "stcp-visitor");
        assert_eq!(cfg.fallback_timeout_ms, 300);
    }

    #[test]
    fn visitor_xtcp_tuning_fields_parse_and_default_like_upstream_complete() {
        let mut cfg: VisitorConfig = toml::from_str(
            r#"
            name = "xtcp-visitor"
            type = "xtcp"
            serverName = "xtcp-proxy"
            secretKey = "sk"
            bindPort = 9002
            protocol = "kcp"
            keepTunnelOpen = true
            maxRetriesAnHour = 4
            minRetryInterval = 15
            [natTraversal]
            disableAssistedAddrs = true
            "#,
        )
        .expect("xtcp visitor 调优字段应能直接反序列化");
        assert_eq!(cfg.protocol, "kcp");
        assert!(cfg.keep_tunnel_open);
        assert_eq!(cfg.max_retries_an_hour, 4);
        assert_eq!(cfg.min_retry_interval, 15);
        assert!(cfg.nat_traversal.disable_assisted_addrs);
        assert_eq!(cfg.effective_protocol("quic"), "kcp");

        // 留空 protocol 时沿用 FrpX 顶层 xtcp_transport（默认 quic）。
        cfg.protocol.clear();
        assert_eq!(cfg.effective_protocol("kcp"), "kcp");
        assert_eq!(cfg.effective_protocol("quic"), "quic");
        // 显式 quic 覆盖 xtcp_transport=kcp。
        cfg.protocol = "quic".into();
        assert_eq!(cfg.effective_protocol("kcp"), "quic");

        let default: VisitorConfig = toml::from_str(
            r#"
            name = "xtcp-visitor"
            type = "xtcp"
            serverName = "xtcp-proxy"
            secretKey = "sk"
            bindPort = 9002
            "#,
        )
        .unwrap();
        assert!(!default.keep_tunnel_open);
        assert!(!default.nat_traversal.disable_assisted_addrs);
        assert_eq!(default.effective_max_retries_an_hour(), 8);
        assert_eq!(
            default.effective_min_retry_interval(),
            std::time::Duration::from_secs(90)
        );
    }

    #[test]
    fn visitor_xtcp_tuning_snake_case_aliases_work() {
        let cfg: VisitorConfig = toml::from_str(
            r#"
            name = "xtcp-visitor"
            type = "xtcp"
            serverName = "xtcp-proxy"
            secretKey = "sk"
            bindPort = 9002
            keep_tunnel_open = true
            max_retries_an_hour = 2
            min_retry_interval = 30
            [nat_traversal]
            disable_assisted_addrs = true
            "#,
        )
        .expect("snake_case 别名应能解析");
        assert!(cfg.keep_tunnel_open);
        assert_eq!(cfg.max_retries_an_hour, 2);
        assert_eq!(cfg.min_retry_interval, 30);
        assert!(cfg.nat_traversal.disable_assisted_addrs);
    }
}
