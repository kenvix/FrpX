//! 动态代理 / 访客的落盘（`[store]`）。
//!
//! # 解决什么问题
//!
//! 面板上点"添加代理"加出来的隧道**只活在内存里**：客户端一重启就没了。
//! 而这类隧道往往是用户临时开给别人用的，不一定记得回来补进配置文件。
//! 配了 `[store] path` 之后它们会落盘，重启自动恢复。
//!
//! # 只存"动态"的那些
//!
//! 这是本模块最关键的一条约定：落盘文件里**只放面板/API 加进来的代理**，
//! 配置文件中写的代理一个都不进去。
//!
//! 反过来（把整张表都写进去）看着更简单，但会立刻出问题：
//! 用户从配置文件里删掉一条隧道 → 重启后它又从 store 里复活了，
//! 而且用户翻遍配置文件也找不到它在哪。配置文件必须始终是"我写了什么"的
//! 唯一真相，store 只是补上动态那部分的记忆。
//!
//! # 文件格式：与官方 frp v0.72.1 双向兼容
//!
//! 官方（`pkg/config/source/store.go`）的 `[store] path` 文件长这样：
//!
//! ```json
//! {
//!   "proxies": [ { "name": "x", "type": "tcp", "localIP": "127.0.0.1",
//!                   "localPort": 8080, "remotePort": 6000 } ],
//!   "visitors": [ { "name": "v", "type": "stcp", "serverName": "x",
//!                    "secretKey": "s", "bindPort": 1234 } ]
//! }
//! ```
//!
//! 即 `TypedProxyConfig` / `TypedVisitorConfig` 的 camelCase 平铺字段（没有
//! `version`），代理的本地地址在 v0.72.1 已拆成 `localIP` + `localPort`。
//! 官方解码用标准 `encoding/json`，**默认忽略未知字段**：所以 NFRP 在官方
//! 形状上额外写入的 `version`、每条记录的 `origin`（来源标记）以及官方
//! 尚未建模的字段都不会影响官方 frpc 读取。
//!
//! NFRP 自己此前写的是 snake_case 的 `ProxyConfig` 平铺（`local_addr` /
//! `remote_port`）。这种**旧 NFRP 格式仍然能读**：按条目检测（存在
//! `local_addr` 或访客存在 snake_case 字段）走旧解码，升级后第一次改写就
//! 自动迁移成官方形状；迁移前会先备份原文件（见下）。
//!
//! 写入时统一写官方形状。NFRP 侧独有、官方不认识的内容：
//!
//! * 顶层 `version`：给未来 NFRP 迁移留的版本号（官方忽略）；
//! * 每条记录的 `origin`（`local` / `remote`）：恢复时的安全校验口径；
//! * 官方存在、但 NFRP 尚未建模的字段（如 HTTP 代理的 `requestHeaders` /
//!   `responseHeaders` 等）：原样保留并写回。
//!
//! # 不丢数据
//!
//! * 解析失败 / 版本比本程序新 / 旧 NFRP 格式 / 含未建模字段 / 有无法转换的
//!   条目时，下一次覆盖前先把旧文件备份成 `<path>.bak`（已存在则 `.bak.1` …）；
//! * 官方形状但 NFRP 解不出来的条目（例如未来新增的代理类型）原样留在
//!   `proxies` / `visitors` 数组里，不因为一次无关的增删被抹掉；
//! * 写文件仍是"临时文件 + rename"原子写，并在 Unix / Windows 上收紧权限。

use std::collections::{BTreeMap, HashMap};
use std::hash::{Hash, Hasher};
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use anyhow::{anyhow, bail, Context, Result};
use nfrp_common::config::{
    ClientConfig, HttpHeader, NatTraversalConfig, ProxyConfig, VisitorConfig,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use tracing::{debug, info, warn};

/// 落盘文件的当前版本号（写入官方形状时作为官方忽略的顶层扩展字段）。
const STORE_VERSION: u32 = 1;

/// 动态代理 / 访客的**来源**：决定恢复时用哪套校验规则。
///
/// 同一个 store 文件里混着两种来源，信任级别不同：
/// * [`StoreOrigin::Remote`] —— 服务端 `ServerCmd{add_proxy}` 下发的，内容不可信，
///   必须过 `validate_remote_proxy(_, true)`（禁插件 / 本机资源字段 / 非回环 local_addr）；
/// * [`StoreOrigin::Local`] —— 本机 Web API 添加的，本就通过了
///   `validate_remote_proxy(_, false)`（本机用户有权指定插件与任意内网地址）。
///
/// 早先恢复时所有条目都按 Remote 校验，于是"本机 API 加得进去、重启后却消失"。
/// 老 store 文件没有这个字段，缺省是 [`StoreOrigin::Unmarked`]：恢复时先按
/// Remote 严格校验，不通过再按 Local 本机口径兜底（兼容升级前本机添加的
/// 插件 / 非回环 `local_addr` 代理；真正远程下发的条目本来就过了严格校验）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StoreOrigin {
    /// 升级前的老文件 / 官方 frpc 写出的文件：没有 `origin` 字段。
    #[default]
    Unmarked,
    /// 服务端命令下发（不可信）。
    Remote,
    /// 本机管理界面 / Web API 添加。
    Local,
}

impl StoreOrigin {
    fn is_unmarked(&self) -> bool {
        matches!(self, Self::Unmarked)
    }
}

/// 官方 store 条目里 NFRP **没有建模**、但原样透传的字段。
///
/// 官方 `json.Unmarshal` 忽略未知字段；NFRP 把不认识的字段原样写回，这样
/// "官方写 → NFRP 改一条别的 → 官方读" 不会把官方后续版本新增的字段或
/// NFRP 尚未实现的字段（如 HTTP 代理的 `requestHeaders` / `responseHeaders`、
/// 插件里 NFRP 没建模的子字段）丢掉。
#[derive(Debug, Clone, Default)]
struct StoreExtras {
    /// 条目顶层的未知字段。
    fields: BTreeMap<String, Value>,
    /// `transport` 里的未知字段。
    transport: BTreeMap<String, Value>,
    /// `loadBalancer` 里的未知字段。
    load_balancer: BTreeMap<String, Value>,
    /// `healthCheck` 里的未知字段。
    health_check: BTreeMap<String, Value>,
    /// `plugin` 里的未知字段（官方该插件类型没有 / 未来新增的子字段）。
    plugin: BTreeMap<String, Value>,
    /// `natTraversal` 里的未知字段。
    nat_traversal: BTreeMap<String, Value>,
}

impl StoreExtras {
    fn is_empty(&self) -> bool {
        self.fields.is_empty()
            && self.transport.is_empty()
            && self.load_balancer.is_empty()
            && self.health_check.is_empty()
            && self.plugin.is_empty()
            && self.nat_traversal.is_empty()
    }

    /// 把 `other` 里非空的未知字段合并进来：`other` 的已有键覆盖 `self`。
    fn merge_from(&mut self, other: &StoreExtras) {
        merge_map(&mut self.fields, &other.fields);
        merge_map(&mut self.transport, &other.transport);
        merge_map(&mut self.load_balancer, &other.load_balancer);
        merge_map(&mut self.health_check, &other.health_check);
        merge_map(&mut self.nat_traversal, &other.nat_traversal);
    }
}

fn merge_map(dst: &mut BTreeMap<String, Value>, src: &BTreeMap<String, Value>) {
    for (k, v) in src {
        dst.insert(k.clone(), v.clone());
    }
}

/// store 里的一条动态代理：代理配置 + 来源标记 + 官方未建模字段。
///
/// 序列化时用 `flatten` 把 `origin` 平铺在代理字段旁边，对老文件保持兼容
/// （老条目没有 `origin` → 缺省 `Unmarked`，恢复时走"先严格后本机"的兜底）。
/// 新写入的 Remote / Local 都会显式落盘，升级后不再和来源未知的条目混淆。
///
/// 注意：这里的 `Serialize` / `Deserialize` 只用于**旧 NFRP 格式**的读写；
/// 新格式的官方 camelCase 转换在 [`proxy_to_official_value`] /
/// [`decode_official_proxy`] 里手工完成。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredProxy {
    #[serde(flatten)]
    pub proxy: ProxyConfig,
    /// 来源标记。仅 Unmarked（老文件缺省值）省略。
    #[serde(default, skip_serializing_if = "StoreOrigin::is_unmarked")]
    pub origin: StoreOrigin,
    /// 官方 store 里 NFRP 未建模、原样保留的字段（不参与旧格式序列化）。
    #[serde(skip)]
    extras: StoreExtras,
}

impl StoredProxy {
    /// 服务端下发来源（严格校验）。
    pub fn remote(proxy: ProxyConfig) -> Self {
        Self {
            proxy,
            origin: StoreOrigin::Remote,
            extras: StoreExtras::default(),
        }
    }

    /// 本机 Web API 添加来源（本机校验）。
    pub fn local(proxy: ProxyConfig) -> Self {
        Self {
            proxy,
            origin: StoreOrigin::Local,
            extras: StoreExtras::default(),
        }
    }
}

impl From<ProxyConfig> for StoredProxy {
    /// 裸 `ProxyConfig` 没有来源信息 → 按最保守的 Remote 处理。
    fn from(proxy: ProxyConfig) -> Self {
        Self::remote(proxy)
    }
}

/// 校验一条从 store 恢复的条目，并返回校正后的来源。
///
/// * `Remote` → 严格口径（与 `ServerCmd` 同一道闸门，禁插件 / 本机资源字段 /
///   非回环 `local_addr`）；
/// * `Local` → 本机口径（本机用户有权指定插件与任意内网地址）；
/// * `Unmarked`（升级前的老文件 / 官方 frpc 写的文件）→ **先严格**；不通过再
///   退回本机口径兜底。老版本把所有 store 条目都按严格口径校验，导致本机
///   Web API 添加的插件 / 非回环代理"加得进去、重启即丢"；而旧 `ServerCmd`
///   条目本来就过了严格校验，所以先严格不会放松真正的远程条目。
fn validate_restored(p: &ProxyConfig, origin: StoreOrigin) -> Result<StoreOrigin> {
    match origin {
        StoreOrigin::Remote => {
            nfrp_common::config::validate_remote_proxy(p, true).map_err(|e| anyhow!("{e}"))?;
            Ok(StoreOrigin::Remote)
        }
        StoreOrigin::Local => {
            nfrp_common::config::validate_remote_proxy(p, false).map_err(|e| anyhow!("{e}"))?;
            Ok(StoreOrigin::Local)
        }
        StoreOrigin::Unmarked => {
            if nfrp_common::config::validate_remote_proxy(p, true).is_ok() {
                Ok(StoreOrigin::Remote)
            } else {
                nfrp_common::config::validate_remote_proxy(p, false).map_err(|e| anyhow!("{e}"))?;
                Ok(StoreOrigin::Local)
            }
        }
    }
}

impl Deref for StoredProxy {
    type Target = ProxyConfig;

    fn deref(&self) -> &Self::Target {
        &self.proxy
    }
}

/// store 里的一条动态访客。
///
/// 官方 store 的 `visitors` 与代理同等重要：stcp / xtcp / sudp visitor 丢了，
/// 对应隧道就整个不通。字段布局与 [`StoredProxy`] 一致（`origin` 平铺 + 未知
/// 字段透传），旧 NFRP 文件虽然从未写过 visitors，但手写 / 未来的 snake_case
/// visitors 也能按旧格式读。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredVisitor {
    #[serde(flatten)]
    pub visitor: VisitorConfig,
    /// 来源标记。仅 Unmarked 省略。
    #[serde(default, skip_serializing_if = "StoreOrigin::is_unmarked")]
    pub origin: StoreOrigin,
    /// 官方 store 里 NFRP 未建模、原样保留的字段。
    #[serde(skip)]
    extras: StoreExtras,
}

impl StoredVisitor {
    /// 服务端下发来源。
    pub fn remote(visitor: VisitorConfig) -> Self {
        Self {
            visitor,
            origin: StoreOrigin::Remote,
            extras: StoreExtras::default(),
        }
    }

    /// 本机 Web API 添加来源。
    pub fn local(visitor: VisitorConfig) -> Self {
        Self {
            visitor,
            origin: StoreOrigin::Local,
            extras: StoreExtras::default(),
        }
    }
}

impl From<VisitorConfig> for StoredVisitor {
    fn from(visitor: VisitorConfig) -> Self {
        Self::remote(visitor)
    }
}

impl Deref for StoredVisitor {
    type Target = VisitorConfig;

    fn deref(&self) -> &Self::Target {
        &self.visitor
    }
}

/// 恢复前的访客结构校验。
///
/// 官方 `validateVisitorBaseConfig` 要求 name / serverName / bindPort 非空；
/// 与代理不同，访客没有"远程不可信"的本机资源字段，但插件类型仍必须是
/// NFRP 实现了的（`virtual_net`）。被 `enabled = false` 的条目在官方流程里
/// 先被过滤再校验，因此这里对禁用条目只做解码类检查。
fn validate_restored_visitor(v: &VisitorConfig) -> Result<()> {
    if v.name.trim().is_empty() {
        bail!("访客名为空");
    }
    let ty = v.visitor_type.trim().to_ascii_lowercase();
    if !nfrp_common::config::is_visitor_type(&ty) {
        bail!("不支持的访客类型 {:?}", v.visitor_type);
    }
    if !v.plugin.trim().is_empty() && !nfrp_common::config::visitor_plugin_type_supported(&v.plugin)
    {
        bail!("不支持的访客插件 {:?}", v.plugin);
    }
    if v.enabled.unwrap_or(true) {
        if v.server_name.trim().is_empty() {
            bail!("serverName 为空");
        }
        if v.bind_port == 0 {
            bail!("bindPort 为 0");
        }
        if ty == "xtcp" && !v.protocol.is_empty() && v.protocol != "kcp" && v.protocol != "quic" {
            bail!("xtcp protocol 只能是 kcp / quic，实际 {:?}", v.protocol);
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 旧 NFRP snake_case 格式的兼容解码
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct LegacyStoredProxy {
    #[serde(flatten)]
    proxy: ProxyConfig,
    #[serde(default)]
    origin: StoreOrigin,
}

#[derive(Deserialize)]
struct LegacyStoredVisitor {
    #[serde(flatten)]
    visitor: VisitorConfig,
    #[serde(default)]
    origin: StoreOrigin,
}

/// 旧 NFRP 代理条目可能出现的全部键（含 serde alias）。
///
/// 不在这张表里的键会进 `extras.fields`：旧文件里若混着官方字段 / 未来字段，
/// 改成官方形状写回时仍会原样保留。
const LEGACY_PROXY_KEYS: &[&str] = &[
    "name",
    "type",
    "local_addr",
    "remote_port",
    "custom_domains",
    "subdomain",
    "locations",
    "http_user",
    "http_pwd",
    "use_encryption",
    "useEncryption",
    "use_compression",
    "useCompression",
    "host_header_rewrite",
    "route_by_http_user",
    "multiplexer",
    "bandwidth_limit",
    "bandwidth_limit_mode",
    "metas",
    "enabled",
    "annotations",
    "group",
    "group_key",
    "proxy_protocol_version",
    "proxyProtocolVersion",
    "transport",
    "nat_traversal",
    "natTraversal",
    "health_check_type",
    "health_check_timeout_s",
    "health_check_max_failed",
    "health_check_interval_s",
    "health_check_url",
    "health_check_http_headers",
    "plugin",
    "plugin_local_path",
    "plugin_strip_prefix",
    "plugin_user",
    "plugin_passwd",
    "plugin_local_addr",
    "plugin_crt_path",
    "plugin_key_path",
    "plugin_host_header_rewrite",
    "plugin_enable_http2",
    "plugin_request_headers",
    "secret_key",
    "secretKey",
    "sk",
    "allow_users",
    "allowUsers",
    "origin",
];

const LEGACY_VISITOR_KEYS: &[&str] = &[
    "name",
    "type",
    "server_name",
    "serverName",
    "server_user",
    "serverUser",
    "secret_key",
    "secretKey",
    "sk",
    "transport",
    "bind_addr",
    "bindAddr",
    "bind_port",
    "bindPort",
    "fallback_to",
    "fallbackTo",
    "fallback_timeout_ms",
    "fallbackTimeoutMs",
    "protocol",
    "keep_tunnel_open",
    "keepTunnelOpen",
    "max_retries_an_hour",
    "maxRetriesAnHour",
    "min_retry_interval",
    "minRetryInterval",
    "nat_traversal",
    "natTraversal",
    "enabled",
    "plugin",
    "plugin_destination_ip",
    "pluginDestinationIP",
    "destinationIP",
    "origin",
];

// ---------------------------------------------------------------------------
// 官方 camelCase 格式的字段表
// ---------------------------------------------------------------------------

/// 官方代理条目里 NFRP **建模**了的全部字段（各代理类型并集）。
///
/// NFRP 的 `ProxyConfig` 是扁平结构（类型专属字段也都存在），所以这里按
/// **并集**消费并写回：官方按类型解码时忽略不属于该类型的字段，行为不变；
/// NFRP 自己则不会因为类型切换 / 历史数据丢掉这些值。
///
/// 故意**不在**表里的官方字段（它们进 `extras` 原样保留）：
/// * `requestHeaders` / `responseHeaders`（HTTP 代理的请求/响应头改写，
///   NFRP 尚未实现，配置解析层也是丢弃）；
/// * `localAddr`（v0.72.1 之前官方 / 第三方旧工具写的合并式地址，见读取逻辑）。
const OFFICIAL_PROXY_KEYS: &[&str] = &[
    "name",
    "type",
    "enabled",
    "annotations",
    "metadatas",
    "transport",
    "loadBalancer",
    "healthCheck",
    "localIP",
    "localPort",
    "plugin",
    "remotePort",
    "customDomains",
    "subdomain",
    "locations",
    "httpUser",
    "httpPassword",
    "hostHeaderRewrite",
    "requestHeaders",
    "responseHeaders",
    "routeByHTTPUser",
    "multiplexer",
    "secretKey",
    "allowUsers",
    "natTraversal",
    "origin",
];

const OFFICIAL_TRANSPORT_KEYS: &[&str] = &[
    "useEncryption",
    "useCompression",
    "bandwidthLimit",
    "bandwidthLimitMode",
    "proxyProtocolVersion",
];

const OFFICIAL_LOAD_BALANCER_KEYS: &[&str] = &["group", "groupKey"];

const OFFICIAL_HEALTH_CHECK_KEYS: &[&str] = &[
    "type",
    "timeoutSeconds",
    "maxFailed",
    "intervalSeconds",
    "path",
    "httpHeaders",
];

const OFFICIAL_NAT_TRAVERSAL_KEYS: &[&str] = &["disableAssistedAddrs"];

/// 官方访客条目里 NFRP 建模了的全部字段（stcp / xtcp / sudp 并集）。
const OFFICIAL_VISITOR_KEYS: &[&str] = &[
    "name",
    "type",
    "enabled",
    "transport",
    "secretKey",
    "serverUser",
    "serverName",
    "bindAddr",
    "bindPort",
    "plugin",
    "protocol",
    "keepTunnelOpen",
    "maxRetriesAnHour",
    "minRetryInterval",
    "fallbackTo",
    "fallbackTimeoutMs",
    "natTraversal",
    "origin",
];

const OFFICIAL_VISITOR_PLUGIN_KEYS: &[&str] = &["type", "destinationIP"];

// ---------------------------------------------------------------------------
// JSON 字段读取小工具（类型不对就给可读错误，条目退回 opaque 保留）
// ---------------------------------------------------------------------------

fn json_kind(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// 取字段；JSON `null` 与缺失等价（Go 解码到非指针字段时也是零值语义）。
fn field<'a>(obj: &'a Map<String, Value>, key: &str) -> Option<&'a Value> {
    match obj.get(key) {
        None | Some(Value::Null) => None,
        Some(v) => Some(v),
    }
}

fn take_string(obj: &Map<String, Value>, key: &str) -> Result<String> {
    match field(obj, key) {
        None => Ok(String::new()),
        Some(Value::String(s)) => Ok(s.clone()),
        Some(v) => bail!("字段 `{key}` 应为字符串，实际是 {}", json_kind(v)),
    }
}

fn take_opt_string(obj: &Map<String, Value>, key: &str) -> Result<Option<String>> {
    match field(obj, key) {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(v) => bail!("字段 `{key}` 应为字符串，实际是 {}", json_kind(v)),
    }
}

fn take_bool(obj: &Map<String, Value>, key: &str) -> Result<bool> {
    match field(obj, key) {
        None => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(v) => bail!("字段 `{key}` 应为 bool，实际是 {}", json_kind(v)),
    }
}

fn take_opt_bool(obj: &Map<String, Value>, key: &str) -> Result<Option<bool>> {
    match field(obj, key) {
        None => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(v) => bail!("字段 `{key}` 应为 bool，实际是 {}", json_kind(v)),
    }
}

fn take_i64(obj: &Map<String, Value>, key: &str) -> Result<i64> {
    match field(obj, key) {
        None => Ok(0),
        Some(Value::Number(n)) => n
            .as_i64()
            .ok_or_else(|| anyhow!("字段 `{key}` 不是 64 位整数")),
        Some(v) => bail!("字段 `{key}` 应为整数，实际是 {}", json_kind(v)),
    }
}

fn take_opt_i64(obj: &Map<String, Value>, key: &str) -> Result<Option<i64>> {
    match field(obj, key) {
        None => Ok(None),
        Some(Value::Number(n)) => n
            .as_i64()
            .map(Some)
            .ok_or_else(|| anyhow!("字段 `{key}` 不是 64 位整数")),
        Some(v) => bail!("字段 `{key}` 应为整数，实际是 {}", json_kind(v)),
    }
}

fn take_opt_u64(obj: &Map<String, Value>, key: &str) -> Result<Option<u64>> {
    match field(obj, key) {
        None => Ok(None),
        Some(Value::Number(n)) => n
            .as_u64()
            .map(Some)
            .ok_or_else(|| anyhow!("字段 `{key}` 应为非负整数")),
        Some(v) => bail!("字段 `{key}` 应为整数，实际是 {}", json_kind(v)),
    }
}

fn take_string_vec(obj: &Map<String, Value>, key: &str) -> Result<Vec<String>> {
    match field(obj, key) {
        None => Ok(Vec::new()),
        Some(Value::Array(items)) => items
            .iter()
            .map(|v| match v {
                Value::String(s) => Ok(s.clone()),
                // Go: JSON null 解到 []string 的元素得到零值 ""。
                Value::Null => Ok(String::new()),
                other => bail!(
                    "字段 `{key}` 的数组元素应为字符串，实际是 {}",
                    json_kind(other)
                ),
            })
            .collect(),
        Some(v) => bail!("字段 `{key}` 应为字符串数组，实际是 {}", json_kind(v)),
    }
}

fn take_string_map(obj: &Map<String, Value>, key: &str) -> Result<HashMap<String, String>> {
    match field(obj, key) {
        None => Ok(HashMap::new()),
        Some(Value::Object(fields)) => fields
            .iter()
            .map(|(k, v)| match v {
                Value::String(s) => Ok((k.clone(), s.clone())),
                Value::Null => Ok((k.clone(), String::new())),
                other => bail!("字段 `{key}.{k}` 应为字符串，实际是 {}", json_kind(other)),
            })
            .collect(),
        Some(v) => bail!("字段 `{key}` 应为对象，实际是 {}", json_kind(v)),
    }
}

fn take_object<'a>(
    obj: &'a Map<String, Value>,
    key: &str,
) -> Result<Option<&'a Map<String, Value>>> {
    match field(obj, key) {
        None => Ok(None),
        Some(Value::Object(m)) => Ok(Some(m)),
        Some(v) => bail!("字段 `{key}` 应为对象，实际是 {}", json_kind(v)),
    }
}

fn take_http_headers(obj: &Map<String, Value>, key: &str) -> Result<Vec<HttpHeader>> {
    match field(obj, key) {
        None => Ok(Vec::new()),
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| {
                let Some(h) = item.as_object() else {
                    bail!(
                        "字段 `{key}` 的数组元素应为对象，实际是 {}",
                        json_kind(item)
                    );
                };
                Ok(HttpHeader {
                    name: take_string(h, "name")?,
                    value: take_string(h, "value")?,
                })
            })
            .collect(),
        Some(v) => bail!("字段 `{key}` 应为数组，实际是 {}", json_kind(v)),
    }
}

/// `requestHeaders` / `responseHeaders` 的 `{ "set": {k: v} }` 形状 → map。
fn take_header_ops(obj: &Map<String, Value>, key: &str) -> Result<BTreeMap<String, String>> {
    let Some(ops) = take_object(obj, key)? else {
        return Ok(BTreeMap::new());
    };
    let Some(set) = field(ops, "set") else {
        return Ok(BTreeMap::new());
    };
    let Some(set) = set.as_object() else {
        bail!("字段 `{key}.set` 应为对象，实际是 {}", json_kind(set));
    };
    set.iter()
        .map(|(k, v)| match v {
            Value::String(s) => Ok((k.clone(), s.clone())),
            Value::Null => Ok((k.clone(), String::new())),
            other => bail!(
                "字段 `{key}.set.{k}` 应为字符串，实际是 {}",
                json_kind(other)
            ),
        })
        .collect()
}

fn take_nat_traversal(
    obj: &Map<String, Value>,
    key: &str,
    target: &mut NatTraversalConfig,
    extra: &mut BTreeMap<String, Value>,
) -> Result<()> {
    if let Some(nt) = take_object(obj, key)? {
        target.disable_assisted_addrs = take_bool(nt, "disableAssistedAddrs")?;
        *extra = unknown_fields(nt, OFFICIAL_NAT_TRAVERSAL_KEYS);
    }
    Ok(())
}

fn unknown_fields(obj: &Map<String, Value>, known: &[&str]) -> BTreeMap<String, Value> {
    obj.iter()
        .filter(|(k, _)| {
            !known
                .iter()
                .any(|known_key| known_key.eq_ignore_ascii_case(k))
        })
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect()
}

fn remove_ci(map: &mut BTreeMap<String, Value>, key: &str) {
    if let Some(actual) = map.keys().find(|k| k.eq_ignore_ascii_case(key)).cloned() {
        map.remove(&actual);
    }
}

fn origin_from_obj(obj: &Map<String, Value>) -> Result<StoreOrigin> {
    match field(obj, "origin") {
        None => Ok(StoreOrigin::Unmarked),
        Some(Value::String(s)) => match s.as_str() {
            "remote" => Ok(StoreOrigin::Remote),
            "local" => Ok(StoreOrigin::Local),
            "unmarked" | "" => Ok(StoreOrigin::Unmarked),
            other => bail!("未知的 origin 值 {other:?}"),
        },
        Some(v) => bail!("字段 `origin` 应为字符串，实际是 {}", json_kind(v)),
    }
}

fn plugin_key(raw: &str) -> String {
    raw.trim().to_ascii_lowercase().replace('_', "")
}

// ---------------------------------------------------------------------------
// 官方 JSON → 内部配置
// ---------------------------------------------------------------------------

fn decode_official_plugin(
    pl: &Map<String, Value>,
    p: &mut ProxyConfig,
    ex: &mut StoreExtras,
) -> Result<()> {
    let kind = take_string(pl, "type")?.trim().to_string();
    if kind.is_empty() {
        bail!("plugin.type 为空");
    }
    p.plugin = kind.clone();
    let mut consumed: Vec<&str> = vec!["type"];
    match plugin_key(&kind).as_str() {
        "http2https" | "http2http" | "https2http" | "https2https" => {
            p.plugin_local_addr = take_string(pl, "localAddr")?;
            consumed.push("localAddr");
            p.plugin_host_header_rewrite = take_string(pl, "hostHeaderRewrite")?;
            consumed.push("hostHeaderRewrite");
            p.plugin_request_headers = take_header_ops(pl, "requestHeaders")?;
            consumed.push("requestHeaders");
            if matches!(plugin_key(&kind).as_str(), "https2http" | "https2https") {
                p.plugin_crt_path = take_string(pl, "crtPath")?;
                consumed.push("crtPath");
                p.plugin_key_path = take_string(pl, "keyPath")?;
                consumed.push("keyPath");
                // 官方 `https2*` 插件的 `enableHTTP2`（`Complete()` 默认 true）。
                p.plugin_enable_http2 = take_opt_bool(pl, "enableHTTP2")?;
                consumed.push("enableHTTP2");
            }
        }
        "http_proxy" => {
            p.plugin_user = take_string(pl, "httpUser")?;
            consumed.push("httpUser");
            p.plugin_passwd = take_string(pl, "httpPassword")?;
            consumed.push("httpPassword");
        }
        "socks5" => {
            p.plugin_user = take_string(pl, "username")?;
            consumed.push("username");
            p.plugin_passwd = take_string(pl, "password")?;
            consumed.push("password");
        }
        "staticfile" => {
            p.plugin_local_path = take_string(pl, "localPath")?;
            consumed.push("localPath");
            p.plugin_strip_prefix = take_string(pl, "stripPrefix")?;
            consumed.push("stripPrefix");
            p.plugin_user = take_string(pl, "httpUser")?;
            consumed.push("httpUser");
            p.plugin_passwd = take_string(pl, "httpPassword")?;
            consumed.push("httpPassword");
        }
        "unixdomainsocket" => {
            p.plugin_local_path = take_string(pl, "unixPath")?;
            consumed.push("unixPath");
        }
        "tls2raw" => {
            p.plugin_local_addr = take_string(pl, "localAddr")?;
            consumed.push("localAddr");
            p.plugin_crt_path = take_string(pl, "crtPath")?;
            consumed.push("crtPath");
            p.plugin_key_path = take_string(pl, "keyPath")?;
            consumed.push("keyPath");
        }
        _ => {}
    }
    ex.plugin = unknown_fields(pl, &consumed);
    Ok(())
}

fn format_local_addr(host: &str, port: u16) -> String {
    let host = host.trim();
    if host.is_empty() {
        return format!("127.0.0.1:{port}");
    }
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn decode_official_proxy(raw: &Value) -> Result<(ProxyConfig, StoreExtras)> {
    let Some(obj) = raw.as_object() else {
        bail!("代理条目不是 JSON 对象");
    };
    let name = take_string(obj, "name")?;
    let mut proxy_type = take_string(obj, "type")?.trim().to_ascii_lowercase();
    if proxy_type.is_empty() {
        proxy_type = "tcp".to_string();
    }
    if !matches!(
        proxy_type.as_str(),
        "tcp" | "udp" | "http" | "https" | "tcpmux" | "stcp" | "xtcp" | "sudp"
    ) {
        bail!("不支持的代理类型 {proxy_type:?}");
    }
    let mut p = ProxyConfig {
        name,
        proxy_type,
        ..Default::default()
    };
    let mut ex = StoreExtras::default();

    p.enabled = take_opt_bool(obj, "enabled")?;
    p.annotations = take_string_map(obj, "annotations")?;
    p.metas = take_string_map(obj, "metadatas")?;

    if let Some(tr) = take_object(obj, "transport")? {
        p.use_encryption = take_bool(tr, "useEncryption")?;
        p.use_compression = take_bool(tr, "useCompression")?;
        p.bandwidth_limit = take_string(tr, "bandwidthLimit")?;
        p.bandwidth_limit_mode = take_string(tr, "bandwidthLimitMode")?;
        p.proxy_protocol_version = take_string(tr, "proxyProtocolVersion")?;
        ex.transport = unknown_fields(tr, OFFICIAL_TRANSPORT_KEYS);
    }
    if let Some(lb) = take_object(obj, "loadBalancer")? {
        p.group = take_string(lb, "group")?;
        p.group_key = take_string(lb, "groupKey")?;
        ex.load_balancer = unknown_fields(lb, OFFICIAL_LOAD_BALANCER_KEYS);
    }
    if let Some(hc) = take_object(obj, "healthCheck")? {
        p.health_check_type = take_string(hc, "type")?;
        // 缺省值与 NFRP 配置解析（serde default）一致；显式的 0 原样保留。
        p.health_check_timeout_s = take_opt_u64(hc, "timeoutSeconds")?.unwrap_or(3);
        p.health_check_max_failed = u32::try_from(take_opt_u64(hc, "maxFailed")?.unwrap_or(1))
            .context("healthCheck.maxFailed 超出 u32")?;
        p.health_check_interval_s = take_opt_u64(hc, "intervalSeconds")?.unwrap_or(10);
        p.health_check_url = take_string(hc, "path")?;
        p.health_check_http_headers = take_http_headers(hc, "httpHeaders")?;
        ex.health_check = unknown_fields(hc, OFFICIAL_HEALTH_CHECK_KEYS);
    }
    if let Some(pl) = take_object(obj, "plugin")? {
        decode_official_plugin(pl, &mut p, &mut ex)?;
    }

    // v0.72.1 的 localIP + localPort；同时兼容旧官方 / 第三方写的 localAddr。
    let local_ip = take_string(obj, "localIP")?;
    let local_port_raw = take_opt_i64(obj, "localPort")?.unwrap_or(0);
    if !(0..=65535).contains(&local_port_raw) {
        bail!("localPort 超出 0..=65535：{local_port_raw}");
    }
    let local_port = local_port_raw as u16;
    let mut used_local_addr = false;
    let mut addr = String::new();
    if local_ip.trim().is_empty() && local_port == 0 {
        if let Some(a) = take_opt_string(obj, "localAddr")? {
            addr = a;
            used_local_addr = true;
        }
    }
    if !used_local_addr {
        // 官方 Complete() 把空 localIP 补成 127.0.0.1；这里直接记账成等价地址，
        // 免得留下只有主机、没有端口的 `local_addr`（NFRP 的连接代码要求 ip:port）。
        addr = format_local_addr(&local_ip, local_port);
    }
    p.local_addr = addr;

    p.remote_port = match take_opt_i64(obj, "remotePort")? {
        None => 0,
        Some(v) if (0..=65535).contains(&v) => v as u16,
        Some(v) => bail!("remotePort 超出 0..=65535：{v}"),
    };
    p.custom_domains = take_string_vec(obj, "customDomains")?;
    p.subdomain = take_string(obj, "subdomain")?;
    p.locations = take_string_vec(obj, "locations")?;
    p.http_user = take_string(obj, "httpUser")?;
    p.http_pwd = take_string(obj, "httpPassword")?;
    p.host_header_rewrite = take_string(obj, "hostHeaderRewrite")?;
    p.request_headers = take_header_ops(obj, "requestHeaders")?;
    p.response_headers = take_header_ops(obj, "responseHeaders")?;
    p.route_by_http_user = take_string(obj, "routeByHTTPUser")?;
    p.multiplexer = take_string(obj, "multiplexer")?;
    p.secret_key = take_string(obj, "secretKey")?;
    p.allow_users = take_string_vec(obj, "allowUsers")?;
    take_nat_traversal(
        obj,
        "natTraversal",
        &mut p.nat_traversal,
        &mut ex.nat_traversal,
    )?;

    ex.fields = unknown_fields(obj, OFFICIAL_PROXY_KEYS);
    if used_local_addr {
        remove_ci(&mut ex.fields, "localAddr");
    }
    Ok((p, ex))
}

fn decode_official_visitor(raw: &Value) -> Result<(VisitorConfig, StoreExtras)> {
    let Some(obj) = raw.as_object() else {
        bail!("访客条目不是 JSON 对象");
    };
    let name = take_string(obj, "name")?;
    let mut visitor_type = take_string(obj, "type")?.trim().to_ascii_lowercase();
    if visitor_type.is_empty() {
        visitor_type = "stcp".to_string();
    }
    if !nfrp_common::config::is_visitor_type(&visitor_type) {
        bail!("不支持的访客类型 {visitor_type:?}");
    }
    let mut v = VisitorConfig {
        name,
        visitor_type,
        ..Default::default()
    };
    let mut ex = StoreExtras::default();

    v.enabled = take_opt_bool(obj, "enabled")?;
    if let Some(tr) = take_object(obj, "transport")? {
        v.transport.use_encryption = take_bool(tr, "useEncryption")?;
        v.transport.use_compression = take_bool(tr, "useCompression")?;
        ex.transport = unknown_fields(tr, &["useEncryption", "useCompression"]);
    }
    v.secret_key = take_string(obj, "secretKey")?;
    v.server_user = take_string(obj, "serverUser")?;
    v.server_name = take_string(obj, "serverName")?;
    if let Some(addr) = take_opt_string(obj, "bindAddr")? {
        if !addr.trim().is_empty() {
            v.bind_addr = addr;
        }
    }
    v.bind_port = i32::try_from(take_i64(obj, "bindPort")?).context("bindPort 超出 i32")?;
    v.protocol = take_string(obj, "protocol")?;
    v.keep_tunnel_open = take_bool(obj, "keepTunnelOpen")?;
    v.max_retries_an_hour = take_i64(obj, "maxRetriesAnHour")?;
    v.min_retry_interval = take_i64(obj, "minRetryInterval")?;
    v.fallback_to = take_string(obj, "fallbackTo")?;
    v.fallback_timeout_ms = take_i64(obj, "fallbackTimeoutMs")?;
    take_nat_traversal(
        obj,
        "natTraversal",
        &mut v.nat_traversal,
        &mut ex.nat_traversal,
    )?;
    if let Some(pl) = take_object(obj, "plugin")? {
        let kind = take_string(pl, "type")?;
        if !kind.trim().is_empty() {
            v.plugin = kind;
        }
        v.plugin_destination_ip = take_string(pl, "destinationIP")?;
        ex.plugin = unknown_fields(pl, OFFICIAL_VISITOR_PLUGIN_KEYS);
    }
    ex.fields = unknown_fields(obj, OFFICIAL_VISITOR_KEYS);
    Ok((v, ex))
}

// ---------------------------------------------------------------------------
// 内部配置 → 官方 JSON
// ---------------------------------------------------------------------------

fn insert_nonempty(m: &mut Map<String, Value>, key: &str, value: &str) {
    if !value.is_empty() {
        m.insert(key.to_string(), Value::String(value.to_string()));
    }
}

fn insert_nonempty_vec(m: &mut Map<String, Value>, key: &str, values: &[String]) {
    if !values.is_empty() {
        m.insert(
            key.to_string(),
            Value::Array(values.iter().cloned().map(Value::String).collect()),
        );
    }
}

fn merge_extra_fields(m: &mut Map<String, Value>, extra: &BTreeMap<String, Value>) {
    for (k, v) in extra {
        if !m.contains_key(k) {
            m.insert(k.clone(), v.clone());
        }
    }
}

fn header_ops_value(headers: &BTreeMap<String, String>) -> Value {
    let mut set = Map::new();
    for (k, v) in headers {
        set.insert(k.clone(), Value::String(v.clone()));
    }
    let mut ops = Map::new();
    ops.insert("set".to_string(), Value::Object(set));
    Value::Object(ops)
}

fn plugin_to_official_value(p: &ProxyConfig, extra: &BTreeMap<String, Value>) -> Value {
    let mut m = Map::new();
    m.insert("type".to_string(), Value::String(p.plugin.clone()));
    let key = plugin_key(&p.plugin);
    insert_nonempty(&mut m, "localAddr", &p.plugin_local_addr);
    if !p.plugin_local_path.is_empty() {
        let path_key = if key == "unixdomainsocket" {
            "unixPath"
        } else {
            "localPath"
        };
        m.insert(
            path_key.to_string(),
            Value::String(p.plugin_local_path.clone()),
        );
    }
    insert_nonempty(&mut m, "stripPrefix", &p.plugin_strip_prefix);
    if !p.plugin_user.is_empty() {
        let user_key = if key == "socks5" {
            "username"
        } else {
            "httpUser"
        };
        m.insert(user_key.to_string(), Value::String(p.plugin_user.clone()));
    }
    if !p.plugin_passwd.is_empty() {
        let pass_key = if key == "socks5" {
            "password"
        } else {
            "httpPassword"
        };
        m.insert(pass_key.to_string(), Value::String(p.plugin_passwd.clone()));
    }
    insert_nonempty(&mut m, "crtPath", &p.plugin_crt_path);
    insert_nonempty(&mut m, "keyPath", &p.plugin_key_path);
    insert_nonempty(&mut m, "hostHeaderRewrite", &p.plugin_host_header_rewrite);
    if matches!(key.as_str(), "https2http" | "https2https") {
        if let Some(enable) = p.plugin_enable_http2 {
            m.insert("enableHTTP2".to_string(), Value::Bool(enable));
        }
    }
    if !p.plugin_request_headers.is_empty() {
        m.insert(
            "requestHeaders".to_string(),
            header_ops_value(&p.plugin_request_headers),
        );
    }
    // 官方该插件类型没有的字段也照写（官方忽略未知字段，但 NFRP 下次还能读回）。
    merge_extra_fields(&mut m, extra);
    Value::Object(m)
}

fn proxy_to_official_value(entry: &StoredProxy) -> Value {
    let p = &entry.proxy;
    let ex = &entry.extras;
    let mut m = Map::new();
    insert_nonempty(&mut m, "name", &p.name);
    insert_nonempty(&mut m, "type", &p.proxy_type);
    if let Some(enabled) = p.enabled {
        m.insert("enabled".to_string(), Value::Bool(enabled));
    }

    let mut tr = Map::new();
    if p.use_encryption {
        tr.insert("useEncryption".to_string(), Value::Bool(true));
    }
    if p.use_compression {
        tr.insert("useCompression".to_string(), Value::Bool(true));
    }
    // 官方 `BandwidthQuantity` 自定义 MarshalJSON，空值也会写成 `""`。
    tr.insert(
        "bandwidthLimit".to_string(),
        Value::String(p.bandwidth_limit.clone()),
    );
    insert_nonempty(&mut tr, "bandwidthLimitMode", &p.bandwidth_limit_mode);
    let ppv = if p.transport.proxy_protocol_version.is_empty() {
        &p.proxy_protocol_version
    } else {
        &p.transport.proxy_protocol_version
    };
    insert_nonempty(&mut tr, "proxyProtocolVersion", ppv);
    merge_extra_fields(&mut tr, &ex.transport);
    m.insert("transport".to_string(), Value::Object(tr));

    let mut lb = Map::new();
    lb.insert("group".to_string(), Value::String(p.group.clone()));
    insert_nonempty(&mut lb, "groupKey", &p.group_key);
    merge_extra_fields(&mut lb, &ex.load_balancer);
    m.insert("loadBalancer".to_string(), Value::Object(lb));

    let mut hc = Map::new();
    hc.insert(
        "type".to_string(),
        Value::String(p.health_check_type.clone()),
    );
    if p.health_check_timeout_s != 0 {
        hc.insert(
            "timeoutSeconds".to_string(),
            Value::from(p.health_check_timeout_s),
        );
    }
    if p.health_check_max_failed != 0 {
        hc.insert(
            "maxFailed".to_string(),
            Value::from(p.health_check_max_failed),
        );
    }
    hc.insert(
        "intervalSeconds".to_string(),
        Value::from(p.health_check_interval_s),
    );
    insert_nonempty(&mut hc, "path", &p.health_check_url);
    if !p.health_check_http_headers.is_empty() {
        let headers: Vec<Value> = p
            .health_check_http_headers
            .iter()
            .map(|h| {
                let mut item = Map::new();
                item.insert("name".to_string(), Value::String(h.name.clone()));
                item.insert("value".to_string(), Value::String(h.value.clone()));
                Value::Object(item)
            })
            .collect();
        hc.insert("httpHeaders".to_string(), Value::Array(headers));
    }
    merge_extra_fields(&mut hc, &ex.health_check);
    m.insert("healthCheck".to_string(), Value::Object(hc));

    if !p.annotations.is_empty() {
        let mut ann = Map::new();
        for (k, v) in &p.annotations {
            ann.insert(k.clone(), Value::String(v.clone()));
        }
        m.insert("annotations".to_string(), Value::Object(ann));
    }
    if !p.metas.is_empty() {
        let mut metas = Map::new();
        for (k, v) in &p.metas {
            metas.insert(k.clone(), Value::String(v.clone()));
        }
        m.insert("metadatas".to_string(), Value::Object(metas));
    }

    // 本地地址：官方 v0.72.1 是 localIP + localPort。
    write_local_fields(&mut m, &p.local_addr);

    if p.plugin.trim().is_empty() {
        // 官方字段类型是 struct（非指针），零值也序列化为 null。
        m.insert("plugin".to_string(), Value::Null);
    } else {
        m.insert(
            "plugin".to_string(),
            plugin_to_official_value(p, &ex.plugin),
        );
    }

    if p.remote_port != 0 {
        m.insert("remotePort".to_string(), Value::from(p.remote_port));
    }
    insert_nonempty_vec(&mut m, "customDomains", &p.custom_domains);
    insert_nonempty(&mut m, "subdomain", &p.subdomain);
    insert_nonempty_vec(&mut m, "locations", &p.locations);
    insert_nonempty(&mut m, "httpUser", &p.http_user);
    insert_nonempty(&mut m, "httpPassword", &p.http_pwd);
    insert_nonempty(&mut m, "hostHeaderRewrite", &p.host_header_rewrite);
    if !p.request_headers.is_empty() {
        m.insert(
            "requestHeaders".to_string(),
            header_ops_value(&p.request_headers),
        );
    }
    if !p.response_headers.is_empty() {
        m.insert(
            "responseHeaders".to_string(),
            header_ops_value(&p.response_headers),
        );
    }
    insert_nonempty(&mut m, "routeByHTTPUser", &p.route_by_http_user);
    insert_nonempty(&mut m, "multiplexer", &p.multiplexer);
    insert_nonempty(&mut m, "secretKey", &p.secret_key);
    insert_nonempty_vec(&mut m, "allowUsers", &p.allow_users);
    if p.nat_traversal.disable_assisted_addrs {
        let mut nt = Map::new();
        nt.insert("disableAssistedAddrs".to_string(), Value::Bool(true));
        merge_extra_fields(&mut nt, &ex.nat_traversal);
        m.insert("natTraversal".to_string(), Value::Object(nt));
    }

    // 官方存在但 NFRP 未建模的字段（requestHeaders / responseHeaders / 未来字段）。
    merge_extra_fields(&mut m, &ex.fields);
    write_origin(&mut m, entry.origin);
    Value::Object(m)
}

fn visitor_to_official_value(entry: &StoredVisitor) -> Value {
    let v = &entry.visitor;
    let ex = &entry.extras;
    let mut m = Map::new();
    insert_nonempty(&mut m, "name", &v.name);
    insert_nonempty(&mut m, "type", &v.visitor_type);
    if let Some(enabled) = v.enabled {
        m.insert("enabled".to_string(), Value::Bool(enabled));
    }
    let mut tr = Map::new();
    if v.transport.use_encryption {
        tr.insert("useEncryption".to_string(), Value::Bool(true));
    }
    if v.transport.use_compression {
        tr.insert("useCompression".to_string(), Value::Bool(true));
    }
    merge_extra_fields(&mut tr, &ex.transport);
    m.insert("transport".to_string(), Value::Object(tr));

    insert_nonempty(&mut m, "secretKey", &v.secret_key);
    insert_nonempty(&mut m, "serverUser", &v.server_user);
    insert_nonempty(&mut m, "serverName", &v.server_name);
    insert_nonempty(&mut m, "bindAddr", &v.bind_addr);
    if v.bind_port != 0 {
        m.insert("bindPort".to_string(), Value::from(v.bind_port));
    }
    if v.plugin.trim().is_empty() {
        m.insert("plugin".to_string(), Value::Null);
    } else {
        let mut pl = Map::new();
        pl.insert("type".to_string(), Value::String(v.plugin.clone()));
        insert_nonempty(&mut pl, "destinationIP", &v.plugin_destination_ip);
        merge_extra_fields(&mut pl, &ex.plugin);
        m.insert("plugin".to_string(), Value::Object(pl));
    }
    insert_nonempty(&mut m, "protocol", &v.protocol);
    if v.keep_tunnel_open {
        m.insert("keepTunnelOpen".to_string(), Value::Bool(true));
    }
    if v.max_retries_an_hour != 0 {
        m.insert(
            "maxRetriesAnHour".to_string(),
            Value::from(v.max_retries_an_hour),
        );
    }
    if v.min_retry_interval != 0 {
        m.insert(
            "minRetryInterval".to_string(),
            Value::from(v.min_retry_interval),
        );
    }
    insert_nonempty(&mut m, "fallbackTo", &v.fallback_to);
    if v.fallback_timeout_ms != 0 {
        m.insert(
            "fallbackTimeoutMs".to_string(),
            Value::from(v.fallback_timeout_ms),
        );
    }
    if v.nat_traversal.disable_assisted_addrs {
        let mut nt = Map::new();
        nt.insert("disableAssistedAddrs".to_string(), Value::Bool(true));
        merge_extra_fields(&mut nt, &ex.nat_traversal);
        m.insert("natTraversal".to_string(), Value::Object(nt));
    }
    merge_extra_fields(&mut m, &ex.fields);
    write_origin(&mut m, entry.origin);
    Value::Object(m)
}

fn write_origin(m: &mut Map<String, Value>, origin: StoreOrigin) {
    let text = match origin {
        StoreOrigin::Remote => "remote",
        StoreOrigin::Local => "local",
        StoreOrigin::Unmarked => return,
    };
    m.insert("origin".to_string(), Value::String(text.to_string()));
}

fn split_local_addr(addr: &str) -> Option<(String, u16)> {
    let a = addr.trim();
    if a.is_empty() {
        return None;
    }
    if let Some(rest) = a.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        let port = tail.strip_prefix(':')?.trim().parse::<u16>().ok()?;
        return Some((host.to_string(), port));
    }
    if a.parse::<std::net::Ipv6Addr>().is_ok() {
        return Some((a.to_string(), 0));
    }
    let (host, port) = a.rsplit_once(':')?;
    let port: u16 = port.trim().parse().ok()?;
    Some((host.trim().to_string(), port))
}

fn write_local_fields(m: &mut Map<String, Value>, local_addr: &str) {
    let addr = local_addr.trim();
    if addr.is_empty() {
        return;
    }
    match split_local_addr(addr) {
        Some((host, port)) => {
            insert_nonempty(m, "localIP", &host);
            if port != 0 {
                m.insert("localPort".to_string(), Value::from(port));
            }
        }
        // 不是 host:port（例如只写了主机名）：localIP 原样写，localPort 缺省 0。
        None => {
            m.insert("localIP".to_string(), Value::String(addr.to_string()));
        }
    }
}

// ---------------------------------------------------------------------------
// Store 状态 / 读取 / 原子写
// ---------------------------------------------------------------------------

#[derive(Default)]
struct StoreState {
    dynamic: BTreeMap<String, StoredProxy>,
    visitors: BTreeMap<String, StoredVisitor>,
    /// 官方形状但 NFRP 解不出来 / 过不了校验的条目：原样写回，不因一次无关
    /// 增删被抹掉（官方仍然能读；NFRP 下次启动会再尝试一遍）。
    opaque_proxies: Vec<Value>,
    opaque_visitors: Vec<Value>,
    /// 顶层未知字段（官方忽略；NFRP 原样写回）。
    top_extras: Map<String, Value>,
    /// 下一次覆盖前是否必须备份旧文件。
    backup_needed: bool,
    /// 读入时原文件的指纹，用来发现"读完之后被官方 frpc 改过"的并发写。
    loaded_fingerprint: Option<u64>,
}

fn fingerprint(bytes: &[u8]) -> u64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    bytes.hash(&mut hasher);
    hasher.finish()
}

fn value_name(v: &Value) -> &str {
    v.get("name").and_then(Value::as_str).unwrap_or("")
}

fn is_legacy_visitor(obj: &Map<String, Value>) -> bool {
    const LEGACY_MARKERS: &[&str] = &[
        "server_name",
        "server_user",
        "secret_key",
        "bind_addr",
        "bind_port",
        "fallback_to",
        "fallback_timeout_ms",
        "keep_tunnel_open",
        "max_retries_an_hour",
        "min_retry_interval",
        "nat_traversal",
        "plugin_destination_ip",
    ];
    if LEGACY_MARKERS.iter().any(|k| obj.contains_key(*k)) {
        return true;
    }
    if obj.get("plugin").is_some_and(Value::is_string) {
        return true;
    }
    obj.get("transport")
        .and_then(Value::as_object)
        .is_some_and(|t| t.contains_key("use_encryption") || t.contains_key("use_compression"))
}

impl StoreState {
    fn load_from_str(&mut self, raw: &str, path: &Path) {
        let root: Value = match serde_json::from_str(raw) {
            Ok(v) => v,
            Err(e) => {
                warn!(
                    path = %path.display(),
                    error = %e,
                    "store 文件解析失败，已忽略（下次增删时会先备份再用新内容覆盖）"
                );
                self.backup_needed = true;
                return;
            }
        };
        let Some(obj) = root.as_object() else {
            warn!(
                path = %path.display(),
                "store 文件顶层不是 JSON 对象，已忽略（下次增删时会先备份再用新内容覆盖）"
            );
            self.backup_needed = true;
            return;
        };

        let version: u64 = match obj.get("version") {
            None | Some(Value::Null) => 1,
            Some(Value::Number(n)) => match n.as_u64() {
                Some(v) => v,
                None => {
                    warn!(path = %path.display(), value = %n, "store 文件 version 不是非负整数，按 v1 读取");
                    self.backup_needed = true;
                    1
                }
            },
            Some(other) => {
                warn!(path = %path.display(), value = ?other, "store 文件 version 不是整数，按 v1 读取");
                self.backup_needed = true;
                1
            }
        };

        // 顶层未知字段：官方忽略；原样保留。
        self.top_extras = obj
            .iter()
            .filter(|(k, _)| !matches!(k.as_str(), "version" | "proxies" | "visitors"))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        if !self.top_extras.is_empty() {
            self.backup_needed = true;
        }

        let raw_proxies = obj.get("proxies");
        let raw_visitors = obj.get("visitors");

        if version > u64::from(STORE_VERSION) {
            warn!(
                path = %path.display(),
                file_version = version,
                supported = STORE_VERSION,
                "store 文件的版本比本程序新：内容原样保留但不加载（下次增删时会先备份）"
            );
            self.backup_needed = true;
            // 版本新的条目解不动：原样放进 opaque 列表，不丢；改写成当前
            // 版本后官方仍会忽略未知字段 / 未知类型由官方判断。
            if let Some(Value::Array(items)) = raw_proxies {
                self.opaque_proxies.extend(items.iter().cloned());
            }
            if let Some(Value::Array(items)) = raw_visitors {
                self.opaque_visitors.extend(items.iter().cloned());
            }
            return;
        }

        match raw_proxies {
            None | Some(Value::Null) => {}
            Some(Value::Array(items)) => {
                for item in items {
                    self.load_proxy(item, path);
                }
            }
            Some(other) => {
                warn!(
                    path = %path.display(),
                    value = ?other,
                    "store 的 proxies 不是数组，已忽略（下次增删时会先备份）"
                );
                self.backup_needed = true;
            }
        }
        match raw_visitors {
            None | Some(Value::Null) => {}
            Some(Value::Array(items)) => {
                for item in items {
                    self.load_visitor(item, path);
                }
            }
            Some(other) => {
                warn!(
                    path = %path.display(),
                    value = ?other,
                    "store 的 visitors 不是数组，已忽略（下次增删时会先备份）"
                );
                self.backup_needed = true;
            }
        }
    }

    fn load_proxy(&mut self, raw: &Value, path: &Path) {
        let Some(obj) = raw.as_object() else {
            warn!(path = %path.display(), "store 的 proxies 里有非对象条目，已原样保留");
            self.opaque_proxies.push(raw.clone());
            self.backup_needed = true;
            return;
        };

        // 旧 NFRP 格式：有 `local_addr`（snake_case）就按旧格式解。
        if obj.contains_key("local_addr") {
            self.backup_needed = true;
            match serde_json::from_value::<LegacyStoredProxy>(raw.clone()) {
                Ok(entry) => {
                    let p = entry.proxy;
                    if p.name.is_empty() {
                        warn!(path = %path.display(), "store 中的旧格式代理名为空，已跳过");
                        return;
                    }
                    let origin = match validate_restored(&p, entry.origin) {
                        Ok(origin) => origin,
                        Err(e) => {
                            warn!(
                                path = %path.display(),
                                proxy = %p.name,
                                origin = ?entry.origin,
                                error = %e,
                                "store 中的代理未通过安全校验，已跳过（不会进入运行态）"
                            );
                            return;
                        }
                    };
                    let extras = StoreExtras {
                        fields: unknown_fields(obj, LEGACY_PROXY_KEYS),
                        ..StoreExtras::default()
                    };
                    self.dynamic.insert(
                        p.name.clone(),
                        StoredProxy {
                            proxy: p,
                            origin,
                            extras,
                        },
                    );
                }
                Err(e) => warn!(
                    path = %path.display(),
                    error = %e,
                    "store 中的旧格式代理解析失败，已跳过（下次增删时会先备份）"
                ),
            }
            return;
        }

        // 官方格式：先读 origin（NFRP 扩展，官方忽略），再转换。
        let mut origin = match origin_from_obj(obj) {
            Ok(origin) => origin,
            Err(e) => {
                warn!(path = %path.display(), error = %e, "store 条目的 origin 无法识别，按 Unmarked 处理");
                self.backup_needed = true;
                StoreOrigin::Unmarked
            }
        };
        match decode_official_proxy(raw) {
            Ok((p, extras)) => {
                if p.name.is_empty() {
                    warn!(path = %path.display(), "store 中的官方代理名为空，原样保留");
                    self.opaque_proxies.push(raw.clone());
                    self.backup_needed = true;
                    return;
                }
                origin = match validate_restored(&p, origin) {
                    Ok(origin) => origin,
                    Err(e) => {
                        warn!(
                            path = %path.display(),
                            proxy = %p.name,
                            origin = ?origin,
                            error = %e,
                            "store 中的代理未通过安全校验：不进入运行态，但原样保留在文件里"
                        );
                        self.opaque_proxies.push(raw.clone());
                        self.backup_needed = true;
                        return;
                    }
                };
                if !extras.is_empty() {
                    self.backup_needed = true;
                }
                self.dynamic.insert(
                    p.name.clone(),
                    StoredProxy {
                        proxy: p,
                        origin,
                        extras,
                    },
                );
            }
            Err(e) => {
                warn!(
                    path = %path.display(),
                    error = %e,
                    "store 中的官方代理无法转换：不进入运行态，但原样保留在文件里"
                );
                self.opaque_proxies.push(raw.clone());
                self.backup_needed = true;
            }
        }
    }

    fn load_visitor(&mut self, raw: &Value, path: &Path) {
        let Some(obj) = raw.as_object() else {
            warn!(path = %path.display(), "store 的 visitors 里有非对象条目，已原样保留");
            self.opaque_visitors.push(raw.clone());
            self.backup_needed = true;
            return;
        };

        if is_legacy_visitor(obj) {
            self.backup_needed = true;
            match serde_json::from_value::<LegacyStoredVisitor>(raw.clone()) {
                Ok(entry) => {
                    let v = entry.visitor;
                    if v.name.is_empty() {
                        warn!(path = %path.display(), "store 中的旧格式访客名为空，已跳过");
                        return;
                    }
                    if let Err(e) = validate_restored_visitor(&v) {
                        warn!(
                            path = %path.display(),
                            visitor = %v.name,
                            error = %e,
                            "store 中的旧格式访客未通过校验，已跳过"
                        );
                        return;
                    }
                    let extras = StoreExtras {
                        fields: unknown_fields(obj, LEGACY_VISITOR_KEYS),
                        ..StoreExtras::default()
                    };
                    self.visitors.insert(
                        v.name.clone(),
                        StoredVisitor {
                            visitor: v,
                            origin: entry.origin,
                            extras,
                        },
                    );
                }
                Err(e) => warn!(
                    path = %path.display(),
                    error = %e,
                    "store 中的旧格式访客解析失败，已跳过（下次增删时会先备份）"
                ),
            }
            return;
        }

        let mut origin = match origin_from_obj(obj) {
            Ok(origin) => origin,
            Err(e) => {
                warn!(path = %path.display(), error = %e, "store 访客条目的 origin 无法识别，按 Unmarked 处理");
                self.backup_needed = true;
                StoreOrigin::Unmarked
            }
        };
        match decode_official_visitor(raw) {
            Ok((v, extras)) => {
                if v.name.is_empty() {
                    warn!(path = %path.display(), "store 中的官方访客名为空，原样保留");
                    self.opaque_visitors.push(raw.clone());
                    self.backup_needed = true;
                    return;
                }
                if let Err(e) = validate_restored_visitor(&v) {
                    warn!(
                        path = %path.display(),
                        visitor = %v.name,
                        error = %e,
                        "store 中的访客未通过校验：不进入运行态，但原样保留在文件里"
                    );
                    self.opaque_visitors.push(raw.clone());
                    self.backup_needed = true;
                    return;
                }
                if origin.is_unmarked() {
                    // 访客没有本机资源字段，官方写出的条目统一按本机来源对待。
                    origin = StoreOrigin::Local;
                }
                if !extras.is_empty() {
                    self.backup_needed = true;
                }
                self.visitors.insert(
                    v.name.clone(),
                    StoredVisitor {
                        visitor: v,
                        origin,
                        extras,
                    },
                );
            }
            Err(e) => {
                warn!(
                    path = %path.display(),
                    error = %e,
                    "store 中的官方访客无法转换：不进入运行态，但原样保留在文件里"
                );
                self.opaque_visitors.push(raw.clone());
                self.backup_needed = true;
            }
        }
    }

    fn serialize(&self) -> Result<Vec<u8>> {
        let mut root = Map::new();
        root.insert("version".to_string(), Value::from(STORE_VERSION));
        for (k, v) in &self.top_extras {
            if !matches!(k.as_str(), "version" | "proxies" | "visitors") {
                root.insert(k.clone(), v.clone());
            }
        }

        let mut proxies: Vec<Value> = self
            .opaque_proxies
            .iter()
            .filter(|v| {
                let name = value_name(v);
                name.is_empty() || !self.dynamic.contains_key(name)
            })
            .cloned()
            .collect();
        proxies.extend(self.dynamic.values().map(proxy_to_official_value));
        proxies.sort_by(|a, b| value_name(a).cmp(value_name(b)));
        root.insert("proxies".to_string(), Value::Array(proxies));

        let mut visitors: Vec<Value> = self
            .opaque_visitors
            .iter()
            .filter(|v| {
                let name = value_name(v);
                name.is_empty() || !self.visitors.contains_key(name)
            })
            .cloned()
            .collect();
        visitors.extend(self.visitors.values().map(visitor_to_official_value));
        visitors.sort_by(|a, b| value_name(a).cmp(value_name(b)));
        root.insert("visitors".to_string(), Value::Array(visitors));

        serde_json::to_vec_pretty(&Value::Object(root)).context("序列化 store 失败")
    }
}

/// 动态代理 / 访客的持久化。
pub struct Store {
    /// 落盘路径。`None` = 不持久化（默认，与老版本完全一致）。
    path: Option<PathBuf>,
    /// 用 `BTreeMap` 而不是 `Vec`：文件里的顺序稳定，diff 好看，
    /// 测试也不用担心"顺序对不对"这种噪声。
    state: Mutex<StoreState>,
}

impl Store {
    /// 官方 `runClientWithAggregator`：相对 `[store] path` 相对**配置文件所在
    /// 目录**解析（不是进程 cwd）。
    fn resolve_path(raw: &str, config_path: Option<&Path>) -> PathBuf {
        let raw = PathBuf::from(raw);
        if raw.is_absolute() {
            return raw;
        }
        // 官方条件是 `cfgFilePath != "" && !filepath.IsAbs(storePath)`；
        // 裸文件名（parent 为空）与单代理模式（无真实配置文件）都留在 cwd。
        let Some(parent) = config_path
            .and_then(Path::parent)
            .filter(|p| !p.as_os_str().is_empty())
        else {
            return raw;
        };
        parent.join(raw)
    }

    /// 从配置构造，并把已有文件读进来。
    ///
    /// 读失败**不拦启动**：文件损坏或者格式不对时，最合理的做法是带着
    /// 一条响亮的告警继续跑（配置里的代理照常工作），而不是让整个客户端
    /// 起不来 —— 用户此刻可能正在外面用手机远程重启它。
    /// 但文件**不会**被立刻覆盖：只有下一次真的增删代理时才会重写，且重写前
    /// 会先把无法完整识别的旧内容备份成 `<path>.bak`。
    pub fn from_config(cfg: &ClientConfig) -> Result<Self> {
        Self::from_config_with_base(cfg, None)
    }

    /// 读取配置并按其所在文件的目录解析相对 `[store] path`。
    ///
    /// 官方 `cmd/frpc/sub/root.go` 在 `Store.IsEnabled()` 时把相对 store 路径
    /// `filepath.Join(filepath.Dir(cfgFilePath), storePath)`；主启动路径必须用
    /// 这一个，否则 `-c /etc/frp/frpc.toml` 会读写错位置的动态存储。
    pub fn from_config_with_config_path(cfg: &ClientConfig, config_path: &Path) -> Result<Self> {
        Self::from_config_with_base(cfg, Some(config_path))
    }

    fn from_config_with_base(cfg: &ClientConfig, config_path: Option<&Path>) -> Result<Self> {
        let raw_path = cfg.store.path.trim();
        if raw_path.is_empty() {
            return Ok(Self {
                path: None,
                state: Mutex::new(StoreState::default()),
            });
        }
        let path = Self::resolve_path(raw_path, config_path);
        let mut state = StoreState::default();

        if path.exists() {
            match std::fs::read(&path) {
                Ok(bytes) => {
                    state.loaded_fingerprint = Some(fingerprint(&bytes));
                    match String::from_utf8(bytes) {
                        Ok(raw) => state.load_from_str(&raw, &path),
                        Err(e) => {
                            warn!(
                                path = %path.display(),
                                error = %e,
                                "store 文件不是合法 UTF-8，已忽略（下次增删时会先备份）"
                            );
                            state.backup_needed = true;
                        }
                    }
                }
                Err(e) => warn!(path = %path.display(), error = %e, "读取 store 文件失败，已忽略"),
            }
        }

        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("创建 store 目录 {} 失败", parent.display()))?;
            }
        }

        info!(
            path = %path.display(),
            proxies = state.dynamic.len(),
            visitors = state.visitors.len(),
            opaque = state.opaque_proxies.len() + state.opaque_visitors.len(),
            "客户端 Store 已启用：动态代理 / 访客会落盘并在重启后恢复"
        );

        Ok(Self {
            path: Some(path),
            state: Mutex::new(state),
        })
    }

    pub fn is_enabled(&self) -> bool {
        self.path.is_some()
    }

    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// 文件里记着的动态代理（启动时并入代理表）。
    ///
    /// 返回带来源标记的 [`StoredProxy`]，`merge_initial` 据此选校验口径。
    pub fn dynamic(&self) -> Vec<StoredProxy> {
        self.lock().dynamic.values().cloned().collect()
    }

    pub fn dynamic_names(&self) -> Vec<String> {
        self.lock().dynamic.keys().cloned().collect()
    }

    /// 文件里记着的动态访客（启动 / reload 时并入 visitor 列表）。
    pub fn dynamic_visitors(&self) -> Vec<StoredVisitor> {
        self.lock().visitors.values().cloned().collect()
    }

    pub fn visitor_names(&self) -> Vec<String> {
        self.lock().visitors.keys().cloned().collect()
    }

    /// 取一条 store 里的访客（Web API 详情用）。
    pub fn get_visitor(&self, name: &str) -> Option<StoredVisitor> {
        self.lock().visitors.get(name).cloned()
    }

    /// 记下（或更新）一条**服务端下发**的动态代理并落盘。
    ///
    /// 服务端 `ServerCmd` 路径调这个（不改 commands.rs 的调用点）→ 恢复时按
    /// `validate_remote_proxy(true)` 校验。
    pub fn put(&self, p: &ProxyConfig) -> Result<()> {
        self.put_with_origin(p, StoreOrigin::Remote)
    }

    /// 记下（或更新）一条**本机 Web API** 添加的动态代理并落盘。
    ///
    /// 本机添加时已按 `validate_remote_proxy(false)` 放行（允许插件 / 非回环
    /// local_addr），恢复时必须沿用同一口径，否则重启即丢。
    pub fn put_local(&self, p: &ProxyConfig) -> Result<()> {
        self.put_with_origin(p, StoreOrigin::Local)
    }

    fn put_with_origin(&self, p: &ProxyConfig, origin: StoreOrigin) -> Result<()> {
        if self.path.is_none() {
            return Ok(());
        }
        let mut entry = match origin {
            StoreOrigin::Local => StoredProxy::local(p.clone()),
            StoreOrigin::Remote => StoredProxy::remote(p.clone()),
            StoreOrigin::Unmarked => StoredProxy {
                proxy: p.clone(),
                origin: StoreOrigin::Unmarked,
                extras: StoreExtras::default(),
            },
        };
        {
            let mut state = self.lock();
            if let Some(old) = state.dynamic.get(&p.name) {
                // 更新同一条目时保留官方未建模字段（例如 requestHeaders /
                // enableHTTP2）—— 否则一次 Web PUT 就会把它们抹掉。插件类型
                // 变了才丢弃旧的 plugin 专属字段。
                let mut merged = old.extras.clone();
                merged.merge_from(&entry.extras);
                if old.proxy.plugin == p.plugin {
                    for (k, v) in &old.extras.plugin {
                        merged.plugin.entry(k.clone()).or_insert_with(|| v.clone());
                    }
                } else {
                    merged.plugin.clear();
                }
                entry.extras = merged;
            }
            if !p.name.is_empty() {
                state.opaque_proxies.retain(|v| value_name(v) != p.name);
            }
            state.dynamic.insert(p.name.clone(), entry);
        }
        self.flush()
    }

    /// 忘掉一条动态代理并落盘。返回它原本是否在文件里。
    pub fn remove(&self, name: &str) -> Result<bool> {
        if self.path.is_none() {
            return Ok(false);
        }
        let existed = {
            let mut state = self.lock();
            let removed_dynamic = state.dynamic.remove(name).is_some();
            let removed_opaque = if name.is_empty() {
                false
            } else {
                let before = state.opaque_proxies.len();
                state.opaque_proxies.retain(|v| value_name(v) != name);
                state.opaque_proxies.len() != before
            };
            removed_dynamic || removed_opaque
        };
        if existed {
            self.flush()?;
        }
        Ok(existed)
    }

    /// 记下（或更新）一条**服务端下发**的动态访客并落盘。
    #[allow(dead_code)] // Remote 来源的访客写入入口（ServerCmd 侧以后可直接用）
    pub fn put_visitor(&self, v: &VisitorConfig) -> Result<()> {
        self.put_visitor_with_origin(v, StoreOrigin::Remote)
    }

    /// 记下（或更新）一条**本机 Web API** 添加的动态访客并落盘。
    pub fn put_visitor_local(&self, v: &VisitorConfig) -> Result<()> {
        self.put_visitor_with_origin(v, StoreOrigin::Local)
    }

    fn put_visitor_with_origin(&self, v: &VisitorConfig, origin: StoreOrigin) -> Result<()> {
        if self.path.is_none() {
            return Ok(());
        }
        let mut entry = match origin {
            StoreOrigin::Local => StoredVisitor::local(v.clone()),
            StoreOrigin::Remote => StoredVisitor::remote(v.clone()),
            StoreOrigin::Unmarked => StoredVisitor {
                visitor: v.clone(),
                origin: StoreOrigin::Unmarked,
                extras: StoreExtras::default(),
            },
        };
        {
            let mut state = self.lock();
            if let Some(old) = state.visitors.get(&v.name) {
                let mut merged = old.extras.clone();
                merged.merge_from(&entry.extras);
                if old.visitor.plugin == v.plugin {
                    for (k, value) in &old.extras.plugin {
                        merged
                            .plugin
                            .entry(k.clone())
                            .or_insert_with(|| value.clone());
                    }
                } else {
                    merged.plugin.clear();
                }
                entry.extras = merged;
            }
            if !v.name.is_empty() {
                state
                    .opaque_visitors
                    .retain(|val| value_name(val) != v.name);
            }
            state.visitors.insert(v.name.clone(), entry);
        }
        self.flush()
    }

    /// 忘掉一条动态访客并落盘。返回它原本是否在文件里。
    pub fn remove_visitor(&self, name: &str) -> Result<bool> {
        if self.path.is_none() {
            return Ok(false);
        }
        let existed = {
            let mut state = self.lock();
            let removed_dynamic = state.visitors.remove(name).is_some();
            let removed_opaque = if name.is_empty() {
                false
            } else {
                let before = state.opaque_visitors.len();
                state.opaque_visitors.retain(|v| value_name(v) != name);
                state.opaque_visitors.len() != before
            };
            removed_dynamic || removed_opaque
        };
        if existed {
            self.flush()?;
        }
        Ok(existed)
    }

    /// 原子写：先写 `<path>.tmp` 再 rename。
    ///
    /// 直接往目标文件里写，一旦在写一半时进程被 kill / 磁盘满，
    /// 留下的是**半截 JSON** —— 下次启动就解析失败，所有动态隧道一起丢。
    /// rename 在同一文件系统内是原子的，最坏情况只是丢掉这一次改动。
    ///
    /// 覆盖前若旧内容无法被完整识别（旧格式 / 未知字段 / 有 opaque 条目 /
    /// 解析失败），先写一份 `<path>.bak`：新代码有 bug 或用户想回退时，
    /// 原文件还在。另一个进程（例如官方 frpc）在我们读入之后改过文件时，
    /// 也会先备份它当前的内容。
    fn flush(&self) -> Result<()> {
        let Some(path) = self.path.as_ref() else {
            return Ok(());
        };
        let mut state = self.lock();
        let body = state.serialize()?;

        let current = match std::fs::read(path) {
            Ok(bytes) => Some(bytes),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => {
                warn!(path = %path.display(), error = %e, "读取旧 store 失败，无法备份，仍尝试覆盖");
                None
            }
        };
        let current_fp = current.as_deref().map(fingerprint);
        let changed_on_disk = current.is_some() && state.loaded_fingerprint != current_fp;
        if let Some(old_bytes) = current.as_deref() {
            if state.backup_needed || changed_on_disk {
                let backup = backup_path_for(path);
                write_private_atomic(&backup, old_bytes).with_context(|| {
                    format!(
                        "备份旧 store 到 {} 失败（为避免丢数据，已中止覆盖）",
                        backup.display()
                    )
                })?;
                info!(
                    path = %path.display(),
                    backup = %backup.display(),
                    changed_on_disk,
                    "覆盖前已备份旧 store 文件"
                );
            }
        }

        write_private_atomic(path, &body)?;
        state.backup_needed = false;
        state.loaded_fingerprint = Some(fingerprint(&body));
        debug!(
            path = %path.display(),
            proxies = state.dynamic.len(),
            visitors = state.visitors.len(),
            "store 已落盘"
        );
        Ok(())
    }

    /// 锁被 poison 时照用不误：那说明"曾有人持锁 panic 了"，
    /// 不代表这份数据坏了 —— 跟着 panic 只会让动态代理全部失效。
    fn lock(&self) -> std::sync::MutexGuard<'_, StoreState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Store")
            .field("path", &self.path)
            .field("dynamic", &self.dynamic_names())
            .field("visitors", &self.visitor_names())
            .finish()
    }
}

/// 备份路径：`<file>.bak`，已存在则 `<file>.bak.1`、`.bak.2` …（不覆盖旧备份）。
fn backup_path_for(path: &Path) -> PathBuf {
    let file_name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "store".to_string());
    let first = path.with_file_name(format!("{file_name}.bak"));
    if !first.exists() {
        return first;
    }
    for i in 1..=1000u32 {
        let candidate = path.with_file_name(format!("{file_name}.bak.{i}"));
        if !candidate.exists() {
            return candidate;
        }
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    path.with_file_name(format!("{file_name}.bak.{nanos}"))
}

/// 原子写一个私有文件（先 `<path>.tmp`，收紧权限，再 rename）。
fn write_private_atomic(path: &Path, body: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    // 这份文件里装着**完整的代理配置**：`secret_key`、插件密码、
    // `http_pwd` 都在里面。`logfile.rs` 早就按 0600 落盘（注释里也写了
    // "日志里可能有 token"），这里一直漏了 —— 同机其他用户可直接读走密钥。
    //
    // 先删掉同名临时文件：若有人预先把 `xxx.tmp` 做成软链，直接 open
    // 会写到链接指向的地方（TOCTOU）。删一次把"跟着软链走"掐掉。
    let _ = std::fs::remove_file(&tmp);

    // Unix 上显式 0600；Windows 没有这个模式位（靠父目录 ACL），
    // 所以用 cfg 分开建 OpenOptions。
    #[cfg(unix)]
    let opt = {
        use std::os::unix::fs::OpenOptionsExt as _;
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create_new(true).mode(0o600);
        o
    };
    // **Windows 也要收紧权限**。
    //
    // 原先 Windows 分支只是 `create_new`，注释说"靠父目录 ACL"——
    // 这个假设**不成立**：文件默认继承父目录的继承 ACE，而用户目录
    // （`C:\Users\X`）的 ACL 里含 `Users`（所有本地用户）与
    // `Authenticated Users`。⇒ 同机**任何其他用户**都能读走这份
    // `secret_key` / 插件密码 / `http_pwd`。
    //
    // 修法：建好文件后用 `icacls` 把继承**断开**，只留当前用户
    // （`/inheritance:r` 清掉继承来的 ACE，`/grant:r` 只授当前用户）。
    //
    // 为什么用 `icacls` 而不是 `SetSecurityInfo`：后者要引
    //   `windows-sys` 并手写 ACL 结构（几十行 unsafe），而 `icacls`
    //   是每台 Windows 都有的系统命令、语义明确、失败可见。
    //   这里是**低频**操作（只在 store 变化时落盘），起进程的开销可忽略。
    //
    // 失败处理：**不让它阻断落盘**，但要 warn —— 落盘本身是功能，
    //   权限收紧是加固；因为加固失败就丢掉用户的动态代理更糟。
    #[cfg(windows)]
    let opt = {
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create_new(true);
        o
    };
    #[cfg(all(not(unix), not(windows)))]
    let opt = {
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create_new(true);
        o
    };
    {
        use std::io::Write as _;
        let mut f = opt
            .open(&tmp)
            .with_context(|| format!("写临时文件 {} 失败", tmp.display()))?;
        f.write_all(body)
            .with_context(|| format!("写临时文件 {} 失败", tmp.display()))?;
        f.sync_all().ok();
    }

    // Windows 上断开继承、只留当前用户。
    #[cfg(windows)]
    {
        let user = std::env::var("USERNAME").unwrap_or_default();
        if user.is_empty() {
            warn!(
                path = %tmp.display(),
                "拿不到 USERNAME，无法收紧 store 文件权限 —— \
                 同机其他用户可能读到其中的 secret_key，请手工检查该文件 ACL"
            );
        } else {
            match std::process::Command::new("icacls")
                .arg(&tmp)
                .arg("/inheritance:r")
                .arg("/grant:r")
                .arg(format!("{user}:F"))
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
            {
                Ok(s) if s.success() => {
                    debug!(path = %tmp.display(), %user, "store 文件权限已收紧为仅当前用户");
                }
                Ok(s) => warn!(
                    path = %tmp.display(), code = ?s.code(),
                    "icacls 收紧 store 权限失败（非致命）—— 同机其他用户可能读到 secret_key"
                ),
                Err(e) => warn!(
                    path = %tmp.display(), error = %e,
                    "无法执行 icacls 收紧 store 权限（非致命）—— 请手工检查该文件 ACL"
                ),
            }
        }
    }
    std::fs::rename(&tmp, path)
        .with_context(|| format!("把 {} 改名为 {} 失败", tmp.display(), path.display()))?;
    Ok(())
}

/// 把配置里的代理与 store 里的动态代理并成一张初始表。
///
/// **配置文件优先**：同名时以配置文件为准，并告警。
/// 理由是配置文件是用户"我看着它写下的"那份东西，必须说话算数；
/// 而且从配置文件里删掉一条隧道时，用户期待的是它真的消失
/// （如果让 store 优先，它会被 store 里的旧副本复活，且无处可查）。
///
/// 这里按每条记录的**来源**再做一遍 `validate_remote_proxy`：
/// Remote 用严格口径（`is_remote = true`），Local 用本机口径（`false`）；
/// 老文件没有 `origin` 的 Unmarked 条目先试严格口径、失败再按本机口径兜底。
/// `Store::from_config` 才是主入口（已经拦了），但本函数是 public 的、
/// 也是"配置 + 动态"合流的唯一汇聚点 —— 在这儿再挡一次，
/// 保证**任何**未来新增的调用点都不会把未校验的条目送进运行态。
///
/// 参数是泛型的：`Store::dynamic()` 给 `Vec<StoredProxy>`（带来源）；
/// 其它调用方直接传 `Vec<ProxyConfig>` 时按最保守的 Remote 处理
/// （`impl From<ProxyConfig> for StoredProxy`）。
pub fn merge_initial<S>(config: &[ProxyConfig], stored: Vec<S>) -> Vec<ProxyConfig>
where
    S: Into<StoredProxy>,
{
    let mut out: Vec<ProxyConfig> = config.to_vec();
    let mut seen: std::collections::HashSet<String> =
        config.iter().map(|p| p.name.clone()).collect();
    for entry in stored {
        let StoredProxy {
            proxy: p, origin, ..
        } = entry.into();
        if seen.contains(&p.name) {
            warn!(
                proxy = %p.name,
                "store 里的动态代理与配置文件同名，按配置文件为准（store 里那条已忽略）"
            );
            continue;
        }
        // 与 `ServerCmd` / 本机 Web API 各自同口径的安全校验（按来源区分）
        if p.name.is_empty() {
            continue;
        }
        if let Err(e) = validate_restored(&p, origin) {
            warn!(
                proxy = %p.name,
                origin = ?origin,
                error = %e,
                "store 中的代理未通过安全校验，已跳过"
            );
            continue;
        }
        seen.insert(p.name.clone());
        out.push(p);
    }
    out
}

/// 与 [`merge_initial`] 同口径的访客合流：配置文件里的 visitor 优先，同名时以
/// 配置为准并告警；store 里的动态访客按 [`validate_restored_visitor`] 校验后并入。
///
/// 启动路径（`main.rs`）和热重载（`reload.rs`）都应该走这一个函数，保证
/// "store 里恢复的 visitor 也能被启动 / reload 应用"。
pub fn merge_initial_visitors<S>(config: &[VisitorConfig], stored: Vec<S>) -> Vec<VisitorConfig>
where
    S: Into<StoredVisitor>,
{
    let mut out: Vec<VisitorConfig> = config.to_vec();
    let mut seen: std::collections::HashSet<String> =
        config.iter().map(|v| v.name.clone()).collect();
    for entry in stored {
        let StoredVisitor { visitor: v, .. } = entry.into();
        if seen.contains(&v.name) {
            warn!(
                visitor = %v.name,
                "store 里的动态访客与配置文件同名，按配置文件为准（store 里那条已忽略）"
            );
            continue;
        }
        if v.name.trim().is_empty() {
            continue;
        }
        if let Err(e) = validate_restored_visitor(&v) {
            warn!(
                visitor = %v.name,
                error = %e,
                "store 中的访客未通过校验，已跳过"
            );
            continue;
        }
        seen.insert(v.name.clone());
        out.push(v);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg_with_path(path: &Path) -> ClientConfig {
        let mut c = ClientConfig::default();
        c.store.path = path.to_string_lossy().to_string();
        c
    }

    fn proxy(name: &str) -> ProxyConfig {
        ProxyConfig {
            name: name.into(),
            proxy_type: "tcp".into(),
            local_addr: "127.0.0.1:80".into(),
            remote_port: 6000,
            ..Default::default()
        }
    }

    /// 官方 `runClientWithAggregator`：相对 `[store] path` 落在配置文件目录，
    /// 而不是进程 cwd；`-c /somewhere/frpc.toml` 必须读写 `/somewhere/store.json`。
    #[test]
    fn 相对_store_path_按配置文件目录解析() {
        let dir = std::env::temp_dir().join(format!("nfrp-store-relative-{}", std::process::id()));
        let cfg_dir = dir.join("cfg");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&cfg_dir).unwrap();
        let cfg_path = cfg_dir.join("frpc.toml");
        std::fs::write(&cfg_path, "").unwrap();
        let mut c = ClientConfig::default();
        c.store.path = "store.json".into();
        let expected = cfg_dir.join("store.json");

        {
            let s = Store::from_config_with_config_path(&c, &cfg_path).unwrap();
            assert_eq!(s.path(), Some(expected.as_path()));
            s.put(&proxy("relative-store")).unwrap();
        }
        assert!(expected.is_file(), "store 应落在配置文件目录");
        let s2 = Store::from_config_with_config_path(&c, &cfg_path).unwrap();
        assert_eq!(s2.dynamic_names(), vec!["relative-store"]);

        assert_eq!(
            Store::resolve_path("store.json", Some(Path::new("cfg/frpc.toml"))),
            PathBuf::from("cfg/store.json"),
            "相对 cfg 路径应保留父目录"
        );
        assert_eq!(
            Store::resolve_path("store.json", Some(Path::new("frpc.toml"))),
            PathBuf::from("store.json"),
            "裸文件名（无父目录）仍相对 cwd"
        );
        assert_eq!(
            Store::resolve_path("store.json", None),
            PathBuf::from("store.json"),
            "无配置文件（如 single-proxy）仍相对 cwd"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn 默认不落盘() {
        let c = ClientConfig::default();
        let s = Store::from_config(&c).unwrap();
        assert!(!s.is_enabled());
        assert!(s.path().is_none());
        // 关着的时候增删都是空操作，也不该建任何文件
        s.put(&proxy("a")).unwrap();
        assert!(s.dynamic().is_empty());
    }

    #[test]
    fn 落盘并能在新进程里读回() {
        let dir = std::env::temp_dir().join(format!("nfrp-store-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("store.json");
        let c = cfg_with_path(&path);

        {
            let s = Store::from_config(&c).unwrap();
            assert!(s.is_enabled());
            s.put(&proxy("panel-web")).unwrap();
            s.put(&proxy("panel-db")).unwrap();
            assert_eq!(s.dynamic_names(), vec!["panel-db", "panel-web"]);
        }

        // 模拟重启：重新打开同一个路径
        let s2 = Store::from_config(&c).unwrap();
        let names = s2.dynamic_names();
        assert_eq!(names, vec!["panel-db", "panel-web"], "重启后必须能读回");

        // 删掉一条也要落盘
        assert!(s2.remove("panel-web").unwrap());
        let s3 = Store::from_config(&c).unwrap();
        assert_eq!(s3.dynamic_names(), vec!["panel-db"]);
        assert!(!s3.remove("panel-web").unwrap(), "重复删除返回 false");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn 文件损坏不拦启动() {
        let dir = std::env::temp_dir().join(format!("nfrp-store-bad-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("store.json");
        std::fs::write(&path, "{ 这不是 JSON").unwrap();

        let c = cfg_with_path(&path);
        let s = Store::from_config(&c).expect("损坏的 store 不该拦住启动");
        assert!(s.dynamic().is_empty());
        // 而且**不能**因为读失败就把它覆盖掉 —— 用户可能还想去手工抢救
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{ 这不是 JSON");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn 目录不存在会自动创建() {
        let dir = std::env::temp_dir().join(format!("nfrp-store-mk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("deep").join("store.json");
        let c = cfg_with_path(&path);
        let s = Store::from_config(&c).unwrap();
        s.put(&proxy("a")).unwrap();
        assert!(path.exists(), "嵌套目录也要能自动建出来");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn 配置文件优先于_store() {
        let merged = merge_initial(
            &[proxy("web"), proxy("ssh")],
            vec![proxy("web"), proxy("tmp")],
        );
        let names: Vec<String> = merged.iter().map(|p| p.name.clone()).collect();
        assert_eq!(names, vec!["web", "ssh", "tmp"]);
        // web 只出现一次，且来自配置文件
        assert_eq!(merged.iter().filter(|p| p.name == "web").count(), 1);
    }

    // ------------------------------------------------------------------
    // H3：store 恢复路径必须走 validate_remote_proxy
    // ------------------------------------------------------------------

    /// H3 核心回归：显式标注 Remote（`ServerCmd` 写入的新格式）的条目，
    /// 危险的本机资源字段**必须在恢复时被拦下**。
    ///
    /// 威胁模型：store 文件的用途是持久化"服务端面板增删过的代理"，
    /// 所以它的内容与服务端下发的 ServerCmd 属于**同一信任级别**。
    /// 早先这里只查 `name` 非空，于是一份写着
    /// `{"plugin":"static_file","plugin_local_path":"/etc"}` 的 store 文件
    /// 重启后直接生效 ⇒ 任意文件读取，且绕过了此前专门为此写的闸门。
    #[test]
    fn store_里的危险字段必须在恢复时被拦下() {
        let dir = std::env::temp_dir().join(format!("nfrp-store-h3-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("store.json");

        // 手工构造一份含危险字段的 store（模拟被服务端写入 / 被篡改）。
        //
        // Round 9 起，**没有** `origin` 的老条目会先严格校验、失败再按本机
        // 口径兜底（升级前本机添加的插件代理没有来源标记）—— 所以这里必须
        // 显式标 `origin: "remote"`，模拟新格式下 `ServerCmd` 写下的条目，
        // 才能继续锁住"远程条目不许带本机资源字段"这道闸门。
        //
        // 字段名必须是 **snake_case** —— `ProxyConfig` 的 serde 没加 rename。
        // `local_addr` 是 ProxyConfig 的**必填字段**（没有 serde default）：
        //   漏了它会让**整份文件**反序列化失败、落到"解析失败已忽略"分支，
        //   于是条目压根没进内存 —— 测试就会因为这个原因假通过，
        //   而不是因为校验真的拦住了它。我第一版正是这么写错的，
        //   靠"还原旧代码后测试仍绿"才发现（见 tmp/verify_h3_test.py）。
        let evil = r#"{
  "version": 1,
  "proxies": [
    {
      "name": "evil",
      "origin": "remote",
      "type": "tcp",
      "local_addr": "127.0.0.1:9999",
      "plugin": "static_file",
      "plugin_local_path": "/etc",
      "remote_port": 6001
    }
  ]
}"#;
        std::fs::write(&path, evil).unwrap();

        let c = cfg_with_path(&path);
        let s = Store::from_config(&c).unwrap();

        assert!(
            !s.dynamic_names().iter().any(|n| n == "evil"),
            "带 pluginLocalPath 的 store 条目绝不能进入运行态，实际：{:?}",
            s.dynamic_names()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 四种危险字段逐个验证（不止 pluginLocalPath）；同样显式标 `origin: "remote"`。
    #[test]
    fn store_里四种本机资源字段都要拦() {
        let dir = std::env::temp_dir().join(format!("nfrp-store-h3b-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let cases = [
            ("plugin_local_path", "\"plugin_local_path\": \"/etc\""),
            (
                "plugin_local_addr",
                "\"plugin_local_addr\": \"169.254.169.254:80\"",
            ),
            (
                "plugin_crt_path",
                "\"plugin_crt_path\": \"/etc/ssl/private/k.pem\"",
            ),
            (
                "plugin_key_path",
                "\"plugin_key_path\": \"/etc/ssl/private/k.key\"",
            ),
        ];

        for (field, line) in cases {
            let path = dir.join(format!("store-{field}.json"));
            // 必须带齐必填字段（`local_addr`），否则整份文件解析失败 ⇒ 假通过
            let content = format!(
                "{{\"version\":1,\"proxies\":[{{\"name\":\"e\",\"type\":\"tcp\",\
                  \"local_addr\":\"127.0.0.1:9999\",\"origin\":\"remote\",{line}}}]}}"
            );
            std::fs::write(&path, content).unwrap();
            let c = cfg_with_path(&path);
            let s = Store::from_config(&c).unwrap();
            assert!(
                s.dynamic_names().is_empty(),
                "{field} 没被拦住：{:?}",
                s.dynamic_names()
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 干净的 store 仍要正常恢复 —— 修复不能误伤合法用法。
    #[test]
    fn store_里的合法代理仍能恢复() {
        let dir = std::env::temp_dir().join(format!("nfrp-store-h3c-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("store.json");

        // 注意：`ProxyConfig` 的 serde 字段名是 **snake_case**（没加 rename），
        // 所以这里写 `local_addr` / `remote_port` 而不是 camelCase。
        let good = r#"{
  "version": 1,
  "proxies": [
    {"name": "ok", "type": "tcp", "local_addr": "127.0.0.1:8080", "remote_port": 6002}
  ]
}"#;
        std::fs::write(&path, good).unwrap();

        let c = cfg_with_path(&path);
        let s = Store::from_config(&c).unwrap();
        assert!(
            s.dynamic_names().iter().any(|n| n == "ok"),
            "合法条目必须照常恢复，实际：{:?}",
            s.dynamic_names()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `merge_initial` 是合流点，也要挡住危险条目（纵深防御）。
    #[test]
    fn merge_initial_也要挡住危险条目() {
        let mut bad = proxy("bad");
        bad.plugin_local_path = "/etc".into();

        let merged = merge_initial(&[proxy("good")], vec![bad]);
        let names: Vec<String> = merged.iter().map(|p| p.name.clone()).collect();
        assert_eq!(names, vec!["good"], "危险条目不能通过 merge_initial 混进来");
    }

    // ------------------------------------------------------------------
    // Round 8：store 要区分“本机 Web API 添加”与“服务端 ServerCmd 下发”
    // ------------------------------------------------------------------

    /// 本机 Web API 添加的插件代理 / 非回环 local_addr 代理，重启后必须能恢复；
    /// 旧实现恢复时一律按 `is_remote = true` 校验，把两类合法条目全丢掉了。
    #[test]
    fn 本机添加的插件与内网地址代理重启后仍能恢复() {
        let dir = std::env::temp_dir().join(format!("nfrp-store-r8-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("store.json");
        let c = cfg_with_path(&path);

        let mut plugin_proxy = proxy("local-sf");
        plugin_proxy.plugin = "static_file".into();
        plugin_proxy.plugin_local_path = "C:/data/site".into();
        plugin_proxy.plugin_local_addr = "192.168.1.2:80".into();
        let mut lan_proxy = proxy("local-lan");
        lan_proxy.local_addr = "192.168.1.50:80".into();

        {
            let s = Store::from_config(&c).unwrap();
            // web.rs::add_live 落盘走 put_local
            s.put_local(&plugin_proxy).unwrap();
            s.put_local(&lan_proxy).unwrap();
        }

        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(
            raw.contains("\"origin\": \"local\""),
            "本机来源标记必须持久化到 store 文件：{raw}"
        );

        // 模拟重启
        let s2 = Store::from_config(&c).unwrap();
        assert_eq!(
            s2.dynamic_names(),
            vec!["local-lan", "local-sf"],
            "本机添加的插件 / 非回环 local_addr 代理不能在恢复时被丢掉"
        );
        let merged = merge_initial(&[], s2.dynamic());
        let names: Vec<String> = merged.iter().map(|p| p.name.clone()).collect();
        assert_eq!(names, vec!["local-lan", "local-sf"]);
        let restored = merged
            .iter()
            .find(|p| p.name == "local-sf")
            .expect("插件代理必须被恢复");
        assert_eq!(restored.plugin, "static_file");
        assert_eq!(restored.plugin_local_path, "C:/data/site");
        assert_eq!(
            merged
                .iter()
                .find(|p| p.name == "local-lan")
                .unwrap()
                .local_addr,
            "192.168.1.50:80"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 服务端 `ServerCmd` 下发的条目（`Store::put`）仍按严格口径校验：
    /// 带插件字段 / 非回环 local_addr 的远程条目不能借 store 恢复溜进运行态。
    #[test]
    fn 远程来源的条目仍按严格口径校验() {
        let dir = std::env::temp_dir().join(format!("nfrp-store-r8r-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("store.json");
        let c = cfg_with_path(&path);

        let mut plugin_proxy = proxy("remote-sf");
        plugin_proxy.plugin = "static_file".into();
        plugin_proxy.plugin_local_path = "/etc".into();
        let mut lan_proxy = proxy("remote-lan");
        lan_proxy.local_addr = "192.168.1.50:80".into();

        {
            let s = Store::from_config(&c).unwrap();
            // commands.rs::add_proxy_cmd 落盘走 put（默认 Remote）
            s.put(&plugin_proxy).unwrap();
            s.put(&lan_proxy).unwrap();
        }
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(
            !raw.contains("\"origin\": \"local\""),
            "远程条目不应被标成本机来源：{raw}"
        );

        let s2 = Store::from_config(&c).unwrap();
        assert!(
            s2.dynamic_names().is_empty(),
            "远程下发的插件/非回环条目必须仍被严格校验拒掉，实际：{:?}",
            s2.dynamic_names()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `merge_initial` 也必须按来源区分：显式 Local 的条目放行，裸 `ProxyConfig`
    /// （无来源 → Remote）继续拒绝；老文件反序列化出的 Unmarked 则严格失败后
    /// 按本机口径兜底。
    #[test]
    fn merge_initial_按来源选择校验口径() {
        let mut plugin_proxy = proxy("sf");
        plugin_proxy.plugin = "static_file".into();
        plugin_proxy.plugin_local_path = "/srv/www".to_string();

        // Local 来源：放行
        let merged = merge_initial(&[], vec![StoredProxy::local(plugin_proxy.clone())]);
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].plugin, "static_file");

        // Unmarked（老文件）→ 严格失败后按本机口径兜底放行
        let unmarked = StoredProxy {
            proxy: plugin_proxy.clone(),
            origin: StoreOrigin::Unmarked,
            extras: StoreExtras::default(),
        };
        let merged = merge_initial(&[], vec![unmarked]);
        assert_eq!(
            merged.len(),
            1,
            "老文件未标来源的条目应在本机口径兜底后恢复"
        );
        assert_eq!(merged[0].plugin, "static_file");

        // 裸 ProxyConfig → 默认 Remote：拒绝
        let merged = merge_initial(&[], vec![plugin_proxy]);
        assert!(merged.is_empty(), "裸 ProxyConfig 仍按 Remote 严格校验");
    }

    /// 老格式（没有 origin 字段）里能过严格校验的条目按 Remote 恢复；
    /// 回写时也不会莫名其妙给它加上 local 标记。
    #[test]
    fn 老格式条目缺省按_remote_恢复() {
        let dir = std::env::temp_dir().join(format!("nfrp-store-r8old-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("store.json");
        std::fs::write(
            &path,
            r#"{"version":1,"proxies":[{"name":"old","type":"tcp","local_addr":"127.0.0.1:8080","remote_port":7002}]}"#,
        )
        .unwrap();
        let c = cfg_with_path(&path);
        let s = Store::from_config(&c).unwrap();
        assert_eq!(s.dynamic_names(), vec!["old"]);
        assert_eq!(s.dynamic()[0].origin, StoreOrigin::Remote);
        // 再写一次仍能读回
        s.put(&proxy("new")).unwrap();
        let s2 = Store::from_config(&c).unwrap();
        assert_eq!(s2.dynamic_names(), vec!["new", "old"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Round 9 老格式升级：升级前的 store 没有 `origin` 字段，但里面可能躺着
    /// 本机 Web API 添加的插件代理 / 非回环 `local_addr` 代理。旧恢复逻辑一律
    /// 按 Remote 严格校验，于是这些条目在重启时被跳过、下次写盘时被"抹掉"。
    /// 现在 Unmarked 条目严格失败后按本机口径兜底：能恢复、能并进运行表，
    /// 且升级回写时带上正确来源（Local / Remote），下次启动不再需要兜底。
    #[test]
    fn 老格式无_origin_的本机插件与内网代理升级后可恢复并回写来源() {
        let dir = std::env::temp_dir().join(format!("nfrp-store-r9legacy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("store.json");
        let legacy = r#"{
  "version": 1,
  "proxies": [
    {"name":"old-plugin","type":"tcp","local_addr":"127.0.0.1:0","plugin":"static_file","plugin_local_path":"C:/data/site","remote_port":7003},
    {"name":"old-lan","type":"tcp","local_addr":"192.168.1.50:80","remote_port":7004},
    {"name":"old-loop","type":"tcp","local_addr":"127.0.0.1:8080","remote_port":7005},
    {"name":"old-bad","type":"tcp","local_addr":"127.0.0.1:8080","plugin":"totally_made_up","remote_port":7006}
  ]
}"#;
        std::fs::write(&path, legacy).unwrap();
        let c = cfg_with_path(&path);

        let s = Store::from_config(&c).unwrap();
        assert_eq!(
            s.dynamic_names(),
            vec!["old-lan", "old-loop", "old-plugin"],
            "老格式里本机添加的插件 / 内网代理必须恢复；真正非法的插件仍要跳过"
        );
        let origins: Vec<(String, StoreOrigin)> = s
            .dynamic()
            .into_iter()
            .map(|e| (e.proxy.name.clone(), e.origin))
            .collect();
        assert_eq!(
            origins,
            vec![
                ("old-lan".to_string(), StoreOrigin::Local),
                ("old-loop".to_string(), StoreOrigin::Remote),
                ("old-plugin".to_string(), StoreOrigin::Local),
            ],
            "严格校验能过的老条目保持 Remote；靠本机口径兜底恢复的升级为 Local"
        );

        // 并进运行表也不能再被严格口径刷掉
        let merged = merge_initial(&[], s.dynamic());
        let names: Vec<&str> = merged.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, vec!["old-lan", "old-loop", "old-plugin"]);
        let plugin = merged.iter().find(|p| p.name == "old-plugin").unwrap();
        assert_eq!(plugin.plugin, "static_file");
        assert_eq!(plugin.plugin_local_path, "C:/data/site");
        assert_eq!(
            merged
                .iter()
                .find(|p| p.name == "old-lan")
                .unwrap()
                .local_addr,
            "192.168.1.50:80"
        );

        // 升级后落盘：来源标记写清楚，非法条目不再出现
        s.put(&proxy("new-remote")).unwrap();
        let raw = std::fs::read_to_string(&path).unwrap();
        assert!(
            raw.matches("\"origin\": \"local\"").count() >= 2,
            "靠本机兜底恢复的老条目回写时必须标 local：{raw}"
        );
        assert!(
            raw.contains("\"origin\": \"remote\""),
            "严格校验通过的老条目与新条目回写时必须标 remote：{raw}"
        );
        assert!(!raw.contains("old-bad"), "非法条目不应被写回：{raw}");

        // 再重启一次：不再依赖 Unmarked 兜底，仍全部恢复
        let s2 = Store::from_config(&c).unwrap();
        assert_eq!(
            s2.dynamic_names(),
            vec!["new-remote", "old-lan", "old-loop", "old-plugin"]
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    // ==================================================================
    // Round 28：官方 frp v0.72.1 store 文件双向兼容
    // ==================================================================

    fn v_visitor(name: &str, ty: &str) -> VisitorConfig {
        VisitorConfig {
            name: name.into(),
            visitor_type: ty.into(),
            server_name: "server".into(),
            secret_key: "sk".into(),
            bind_port: 19000,
            ..Default::default()
        }
    }

    /// 官方 v0.72.1 store 形状（camelCase TypedProxyConfig / TypedVisitorConfig）的
    /// 富样本：覆盖所有代理类型、访客类型、插件、官方未知字段与 NFRP 未建模字段。
    fn official_rich_store() -> serde_json::Value {
        serde_json::json!({
            "version": 1,
            "futureTop": { "x": 1, "list": [1, 2, 3] },
            "proxies": [
                {
                    "name": "off-tcp",
                    "type": "tcp",
                    "enabled": true,
                    "annotations": { "team": "ops" },
                    "metadatas": { "m": "n" },
                    "transport": {
                        "useEncryption": true,
                        "useCompression": true,
                        "bandwidthLimit": "1MB",
                        "bandwidthLimitMode": "server",
                        "proxyProtocolVersion": "v2"
                    },
                    "loadBalancer": { "group": "g", "groupKey": "gk" },
                    "healthCheck": {
                        "type": "http",
                        "timeoutSeconds": 2,
                        "maxFailed": 3,
                        "intervalSeconds": 5,
                        "path": "/healthz",
                        "httpHeaders": [ { "name": "X-A", "value": "b" } ]
                    },
                    "localIP": "127.0.0.1",
                    "localPort": 18080,
                    "remotePort": 16000,
                    // 官方 tcp 代理不认 requestHeaders / futureField，但 NFRP 会原样保留。
                    "requestHeaders": { "set": { "X-Req": "1" } },
                    "futureField": { "a": [1, 2] }
                },
                {
                    "name": "off-http",
                    "type": "http",
                    "localIP": "127.0.0.1",
                    "localPort": 18081,
                    "customDomains": ["a.example.com"],
                    "subdomain": "sub",
                    "locations": ["/x", "/y"],
                    "httpUser": "u",
                    "httpPassword": "p",
                    "hostHeaderRewrite": "h.example",
                    "routeByHTTPUser": "r",
                    "requestHeaders": { "set": { "X-H": "v" } },
                    "responseHeaders": { "set": { "X-R": "v" } }
                },
                {
                    "name": "off-mux",
                    "type": "tcpmux",
                    "localIP": "127.0.0.1",
                    "localPort": 18082,
                    "customDomains": ["mux.example.com"],
                    "multiplexer": "httpconnect"
                },
                {
                    "name": "off-stcp",
                    "type": "stcp",
                    "localIP": "127.0.0.1",
                    "localPort": 18083,
                    "secretKey": "sk",
                    "allowUsers": ["alice", "bob"]
                },
                {
                    "name": "off-xtcp",
                    "type": "xtcp",
                    "localIP": "127.0.0.1",
                    "localPort": 18084,
                    "secretKey": "sk2",
                    "allowUsers": ["alice"],
                    "natTraversal": { "disableAssistedAddrs": true, "futureNT": 7 }
                },
                {
                    "name": "off-plugin",
                    "type": "tcp",
                    "plugin": {
                        "type": "https2http",
                        "localAddr": "127.0.0.1:8443",
                        "hostHeaderRewrite": "h.example",
                        "requestHeaders": { "set": { "X-P": "1" } },
                        "enableHTTP2": false,
                        "crtPath": "C:/certs/c.pem",
                        "keyPath": "C:/certs/k.pem",
                        "futurePlugin": "keep"
                    }
                }
            ],
            "visitors": [
                {
                    "name": "off-vstcp",
                    "type": "stcp",
                    "transport": { "useEncryption": true },
                    "serverName": "off-stcp",
                    "secretKey": "sk",
                    "bindAddr": "127.0.0.1",
                    "bindPort": 19001,
                    "plugin": null,
                    "futureV": 1
                },
                {
                    "name": "off-vxtcp",
                    "type": "xtcp",
                    "transport": { "useCompression": true },
                    "serverName": "off-xtcp",
                    "secretKey": "sk2",
                    "serverUser": "alice",
                    "bindAddr": "127.0.0.1",
                    "bindPort": 19002,
                    "protocol": "quic",
                    "keepTunnelOpen": true,
                    "maxRetriesAnHour": 5,
                    "minRetryInterval": 30,
                    "fallbackTo": "off-vstcp",
                    "fallbackTimeoutMs": 500,
                    "natTraversal": { "disableAssistedAddrs": true },
                    "plugin": null
                },
                {
                    "name": "off-vnet",
                    "type": "stcp",
                    "serverName": "off-vnet-server",
                    "secretKey": "sk3",
                    "bindPort": -1,
                    "plugin": {
                        "type": "virtual_net",
                        "destinationIP": "100.86.0.1",
                        "futurePlugin": 1
                    }
                }
            ]
        })
    }

    /// 官方 frpc 写出的 store 必须被完整读入：代理、访客、各类型字段、嵌套表、
    /// 官方未建模字段与顶层未知字段都不能丢；改写成官方形状后官方仍能读
    /// （由 `client/tests/store_official_interop.rs` 用真 frpc 再验一遍）。
    #[test]
    fn 官方_store_代理访客与未知字段完整往返() {
        let dir = std::env::temp_dir().join(format!("nfrp-store-r28-rich-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("store.json");
        let original = official_rich_store();
        let original_text = serde_json::to_string_pretty(&original).unwrap();
        std::fs::write(&path, &original_text).unwrap();
        let c = cfg_with_path(&path);

        let s = Store::from_config(&c).expect("官方 store 必须能加载");
        assert_eq!(
            s.dynamic_names(),
            vec![
                "off-http",
                "off-mux",
                "off-plugin",
                "off-stcp",
                "off-tcp",
                "off-xtcp"
            ]
        );
        assert_eq!(
            s.visitor_names(),
            vec!["off-vnet", "off-vstcp", "off-vxtcp"]
        );

        let by_name = |name: &str| {
            s.dynamic()
                .into_iter()
                .find(|e| e.proxy.name == name)
                .unwrap_or_else(|| panic!("缺代理 {name}"))
        };

        let tcp = by_name("off-tcp");
        assert_eq!(tcp.proxy.local_addr, "127.0.0.1:18080");
        assert_eq!(tcp.proxy.remote_port, 16000);
        assert_eq!(tcp.proxy.enabled, Some(true));
        assert!(tcp.proxy.use_encryption);
        assert!(tcp.proxy.use_compression);
        assert_eq!(tcp.proxy.bandwidth_limit, "1MB");
        assert_eq!(tcp.proxy.bandwidth_limit_mode, "server");
        assert_eq!(tcp.proxy.proxy_protocol_version, "v2");
        assert_eq!(tcp.proxy.group, "g");
        assert_eq!(tcp.proxy.group_key, "gk");
        assert_eq!(tcp.proxy.health_check_type, "http");
        assert_eq!(tcp.proxy.health_check_timeout_s, 2);
        assert_eq!(tcp.proxy.health_check_max_failed, 3);
        assert_eq!(tcp.proxy.health_check_interval_s, 5);
        assert_eq!(tcp.proxy.health_check_url, "/healthz");
        assert_eq!(tcp.proxy.health_check_http_headers.len(), 1);
        assert_eq!(tcp.proxy.health_check_http_headers[0].name, "X-A");
        assert_eq!(tcp.proxy.metas.get("m").map(String::as_str), Some("n"));
        assert_eq!(
            tcp.proxy.annotations.get("team").map(String::as_str),
            Some("ops")
        );
        assert_eq!(
            tcp.origin,
            StoreOrigin::Remote,
            "回环 tcp 过严格校验 → Remote"
        );

        let http = by_name("off-http");
        assert_eq!(http.proxy.custom_domains, vec!["a.example.com"]);
        assert_eq!(http.proxy.subdomain, "sub");
        assert_eq!(http.proxy.locations, vec!["/x", "/y"]);
        assert_eq!(http.proxy.http_user, "u");
        assert_eq!(http.proxy.http_pwd, "p");
        assert_eq!(http.proxy.host_header_rewrite, "h.example");
        assert_eq!(http.proxy.route_by_http_user, "r");

        let mux = by_name("off-mux");
        assert_eq!(mux.proxy.multiplexer, "httpconnect");
        assert_eq!(mux.proxy.custom_domains, vec!["mux.example.com"]);

        let stcp = by_name("off-stcp");
        assert_eq!(stcp.proxy.secret_key, "sk");
        assert_eq!(stcp.proxy.allow_users, vec!["alice", "bob"]);

        let xtcp = by_name("off-xtcp");
        assert_eq!(xtcp.proxy.secret_key, "sk2");
        assert!(xtcp.proxy.nat_traversal.disable_assisted_addrs);

        let plugin = by_name("off-plugin");
        assert_eq!(plugin.origin, StoreOrigin::Local, "插件条目按本机口径恢复");
        assert_eq!(plugin.proxy.plugin, "https2http");
        assert_eq!(plugin.proxy.plugin_local_addr, "127.0.0.1:8443");
        assert_eq!(plugin.proxy.plugin_host_header_rewrite, "h.example");
        assert_eq!(plugin.proxy.plugin_crt_path, "C:/certs/c.pem");
        assert_eq!(plugin.proxy.plugin_key_path, "C:/certs/k.pem");
        assert_eq!(plugin.proxy.plugin_enable_http2, Some(false));
        assert_eq!(
            plugin
                .proxy
                .plugin_request_headers
                .get("X-P")
                .map(String::as_str),
            Some("1")
        );

        let vstcp = s.get_visitor("off-vstcp").unwrap();
        assert_eq!(vstcp.visitor.visitor_type, "stcp");
        assert_eq!(vstcp.visitor.server_name, "off-stcp");
        assert_eq!(vstcp.visitor.secret_key, "sk");
        assert_eq!(vstcp.visitor.bind_addr, "127.0.0.1");
        assert_eq!(vstcp.visitor.bind_port, 19001);
        assert!(vstcp.visitor.transport.use_encryption);
        assert_eq!(vstcp.origin, StoreOrigin::Local);

        let vxtcp = s.get_visitor("off-vxtcp").unwrap();
        assert_eq!(vxtcp.visitor.server_user, "alice");
        assert_eq!(vxtcp.visitor.protocol, "quic");
        assert!(vxtcp.visitor.keep_tunnel_open);
        assert_eq!(vxtcp.visitor.max_retries_an_hour, 5);
        assert_eq!(vxtcp.visitor.min_retry_interval, 30);
        assert_eq!(vxtcp.visitor.fallback_to, "off-vstcp");
        assert_eq!(vxtcp.visitor.fallback_timeout_ms, 500);
        assert!(vxtcp.visitor.nat_traversal.disable_assisted_addrs);
        assert!(vxtcp.visitor.transport.use_compression);

        let vnet = s.get_visitor("off-vnet").unwrap();
        assert_eq!(vnet.visitor.plugin, "virtual_net");
        assert_eq!(vnet.visitor.plugin_destination_ip, "100.86.0.1");
        assert_eq!(vnet.visitor.bind_port, -1);

        // 新增一条 NFRP 动态代理触发落盘：官方数据必须原样保留。
        s.put_local(&proxy("nfrp-added")).unwrap();

        let raw_text = std::fs::read_to_string(&path).unwrap();
        let raw: serde_json::Value = serde_json::from_str(&raw_text).unwrap();
        assert_eq!(raw["version"], 1, "保留 NFRP 的版本扩展字段");
        assert_eq!(raw["futureTop"]["x"], 1, "顶层未知字段必须保留");
        assert_eq!(raw["futureTop"]["list"], serde_json::json!([1, 2, 3]));
        assert_eq!(raw["proxies"].as_array().unwrap().len(), 7);
        assert_eq!(raw["visitors"].as_array().unwrap().len(), 3);

        let find = |arr: &str, name: &str| -> serde_json::Value {
            raw[arr]
                .as_array()
                .unwrap()
                .iter()
                .find(|e| e["name"] == name)
                .cloned()
                .unwrap_or_else(|| panic!("落盘文件缺 {arr}/{name}: {raw_text}"))
        };

        let tcp_raw = find("proxies", "off-tcp");
        assert_eq!(tcp_raw["localIP"], "127.0.0.1", "必须写官方字段 localIP");
        assert_eq!(tcp_raw["localPort"], 18080);
        assert_eq!(tcp_raw["remotePort"], 16000);
        assert!(
            tcp_raw.get("local_addr").is_none(),
            "不应再写 snake_case local_addr"
        );
        assert!(tcp_raw.get("remote_port").is_none());
        assert_eq!(tcp_raw["origin"], "remote");
        assert_eq!(tcp_raw["transport"]["bandwidthLimit"], "1MB");
        assert_eq!(tcp_raw["transport"]["proxyProtocolVersion"], "v2");
        assert_eq!(tcp_raw["healthCheck"]["path"], "/healthz");
        assert_eq!(tcp_raw["requestHeaders"]["set"]["X-Req"], "1");
        assert_eq!(tcp_raw["futureField"]["a"], serde_json::json!([1, 2]));

        let http_raw = find("proxies", "off-http");
        assert_eq!(http_raw["httpPassword"], "p");
        assert_eq!(http_raw["requestHeaders"]["set"]["X-H"], "v");
        assert_eq!(http_raw["responseHeaders"]["set"]["X-R"], "v");
        assert_eq!(
            http_raw["customDomains"],
            serde_json::json!(["a.example.com"])
        );

        let plugin_raw = find("proxies", "off-plugin");
        assert_eq!(plugin_raw["plugin"]["type"], "https2http");
        assert_eq!(plugin_raw["plugin"]["localAddr"], "127.0.0.1:8443");
        assert_eq!(plugin_raw["plugin"]["enableHTTP2"], false);
        assert_eq!(plugin_raw["plugin"]["futurePlugin"], "keep");
        assert_eq!(plugin_raw["origin"], "local");

        let xtcp_raw = find("proxies", "off-xtcp");
        assert_eq!(
            xtcp_raw["natTraversal"]["futureNT"], 7,
            "未知嵌套字段也要保留"
        );

        let vstcp_raw = find("visitors", "off-vstcp");
        assert_eq!(vstcp_raw["serverName"], "off-stcp");
        assert_eq!(vstcp_raw["bindPort"], 19001);
        assert_eq!(vstcp_raw["futureV"], 1);
        let vnet_raw = find("visitors", "off-vnet");
        assert_eq!(vnet_raw["plugin"]["type"], "virtual_net");
        assert_eq!(vnet_raw["plugin"]["destinationIP"], "100.86.0.1");
        assert_eq!(vnet_raw["plugin"]["futurePlugin"], 1);

        // 旧文件里有 NFRP 未建模字段 → 覆盖前已备份原始内容。
        let backup = dir.join("store.json.bak");
        assert!(backup.is_file(), "覆盖前必须备份无法完整识别的旧 store");
        assert_eq!(std::fs::read_to_string(&backup).unwrap(), original_text);

        // 重启：所有官方代理 / 访客仍在；再删掉新加的那条触发一次改写，
        // 未建模字段仍不能丢。
        let s2 = Store::from_config(&c).unwrap();
        assert_eq!(s2.dynamic_names(), s.dynamic_names());
        assert_eq!(s2.visitor_names(), s.visitor_names());
        assert!(s2.remove("nfrp-added").unwrap());
        let raw2: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let find2 = |arr: &str, name: &str| -> serde_json::Value {
            raw2[arr]
                .as_array()
                .unwrap()
                .iter()
                .find(|e| e["name"] == name)
                .cloned()
                .unwrap_or_else(|| panic!("二次落盘缺 {arr}/{name}"))
        };
        assert_eq!(
            find2("proxies", "off-tcp")["requestHeaders"]["set"]["X-Req"],
            "1"
        );
        assert_eq!(
            find2("proxies", "off-plugin")["plugin"]["enableHTTP2"],
            false
        );
        assert_eq!(
            find2("proxies", "off-http")["responseHeaders"]["set"]["X-R"],
            "v"
        );
        assert_eq!(find2("visitors", "off-vstcp")["futureV"], 1);
        assert_eq!(find2("visitors", "off-vnet")["plugin"]["futurePlugin"], 1);
        assert_eq!(raw2["proxies"].as_array().unwrap().len(), 6);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 旧 NFRP snake_case 文件仍能读；第一次改写就迁移成官方形状，未知字段
    /// 保留，改前备份；重启可读回。旧测试只验证了"读回名字"，这里锁字段。
    #[test]
    fn 旧_nfrp_store_迁移成官方形状并备份() {
        let dir =
            std::env::temp_dir().join(format!("nfrp-store-r28-migrate-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("store.json");
        let legacy = r#"{
  "version": 1,
  "proxies": [
    {
      "name": "legacy-web",
      "type": "http",
      "local_addr": "127.0.0.1:8080",
      "custom_domains": ["old.example.com"],
      "http_pwd": "pw",
      "origin": "local",
      "futureLegacy": { "z": 0 }
    },
    {
      "name": "legacy-tcp",
      "type": "tcp",
      "local_addr": "127.0.0.1:8081",
      "remote_port": 7801
    }
  ]
}"#;
        std::fs::write(&path, legacy).unwrap();
        let c = cfg_with_path(&path);

        let s = Store::from_config(&c).unwrap();
        assert_eq!(s.dynamic_names(), vec!["legacy-tcp", "legacy-web"]);
        assert_eq!(
            s.dynamic()
                .iter()
                .find(|e| e.proxy.name == "legacy-web")
                .unwrap()
                .origin,
            StoreOrigin::Local
        );

        s.put_local(&proxy("new-one")).unwrap();
        let raw_text = std::fs::read_to_string(&path).unwrap();
        let raw: serde_json::Value = serde_json::from_str(&raw_text).unwrap();
        let web = raw["proxies"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["name"] == "legacy-web")
            .unwrap();
        assert_eq!(web["localIP"], "127.0.0.1");
        assert_eq!(web["localPort"], 8080);
        assert_eq!(web["customDomains"], serde_json::json!(["old.example.com"]));
        assert_eq!(web["httpPassword"], "pw");
        assert_eq!(web["origin"], "local");
        assert_eq!(web["futureLegacy"]["z"], 0, "旧文件里的未知字段不能丢");
        assert!(web.get("local_addr").is_none() && web.get("http_pwd").is_none());
        assert!(!raw_text.contains("local_addr"));

        let backup = dir.join("store.json.bak");
        assert!(backup.is_file(), "旧格式迁移前要备份原文件");
        assert_eq!(std::fs::read_to_string(&backup).unwrap(), legacy);

        let s2 = Store::from_config(&c).unwrap();
        assert_eq!(
            s2.dynamic_names(),
            vec!["legacy-tcp", "legacy-web", "new-one"]
        );
        let web2 = s2
            .dynamic()
            .into_iter()
            .find(|e| e.proxy.name == "legacy-web")
            .unwrap();
        assert_eq!(web2.proxy.local_addr, "127.0.0.1:8080");
        assert_eq!(web2.proxy.http_pwd, "pw");
        assert_eq!(web2.proxy.custom_domains, vec!["old.example.com"]);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 损坏文件 / 未来版本文件：不算当前格式；第一次改写前必须先备份原始内容，
    /// 且未来版本里的条目原样保留（不因升级前的一次增删丢失）。
    #[test]
    fn 损坏与未来版本_store_覆盖前备份且原地保留条目() {
        let dir =
            std::env::temp_dir().join(format!("nfrp-store-r28-backup-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // 1) 损坏 JSON
        let bad_path = dir.join("bad.json");
        let corrupt = "{ 这不是 JSON";
        std::fs::write(&bad_path, corrupt).unwrap();
        let bad_cfg = cfg_with_path(&bad_path);
        let s = Store::from_config(&bad_cfg).unwrap();
        assert!(s.dynamic().is_empty());
        s.put_local(&proxy("after-corrupt")).unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.join("bad.json.bak")).unwrap(),
            corrupt,
            "损坏文件覆盖前必须备份原文"
        );
        let after: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&bad_path).unwrap()).unwrap();
        assert_eq!(after["proxies"][0]["name"], "after-corrupt");
        assert_eq!(after["proxies"][0]["localIP"], "127.0.0.1");

        // 2) version 比本程序新：不解析、但原样保留 + 备份
        let future_path = dir.join("future.json");
        let future = r#"{
  "version": 99,
  "proxies": [ { "name": "future-proxy", "type": "future_type", "newField": 1 } ],
  "visitors": [ { "name": "future-visitor", "type": "future_type", "newField": 2 } ],
  "futureTop": true
}"#;
        std::fs::write(&future_path, future).unwrap();
        let future_cfg = cfg_with_path(&future_path);
        let sf = Store::from_config(&future_cfg).unwrap();
        assert!(sf.dynamic().is_empty(), "新版本内容不加载");
        assert!(sf.visitor_names().is_empty());
        sf.put_local(&proxy("now-known")).unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.join("future.json.bak")).unwrap(),
            future,
            "未来版本文件覆盖前必须备份原文"
        );
        let raw_text = std::fs::read_to_string(&future_path).unwrap();
        let raw: serde_json::Value = serde_json::from_str(&raw_text).unwrap();
        assert_eq!(raw["version"], 1);
        assert_eq!(raw["futureTop"], true);
        let names: Vec<&str> = raw["proxies"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["name"].as_str().unwrap_or(""))
            .collect();
        assert!(
            names.contains(&"future-proxy"),
            "未来条目原样保留: {raw_text}"
        );
        assert!(names.contains(&"now-known"));
        assert_eq!(raw["visitors"][0]["name"], "future-visitor");
        assert!(
            raw_text.contains("\"newField\": 1"),
            "未来条目的字段不动: {raw_text}"
        );

        // 再读：future_type 条目解不动 → 仍在 opaque 里，不进入运行态但也不会被删。
        let sf2 = Store::from_config(&future_cfg).unwrap();
        assert_eq!(sf2.dynamic_names(), vec!["now-known"]);
        sf2.put_local(&proxy("second")).unwrap();
        let raw2_text = std::fs::read_to_string(&future_path).unwrap();
        assert!(
            raw2_text.contains("future-proxy"),
            "无关增删不能抹掉未来条目"
        );
        assert!(raw2_text.contains("future-visitor"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 官方 store 里的访客 CRUD：写入 official 形状、重启恢复、删除；未知字段
    /// 在更新同一条目时保留；`merge_initial_visitors` 配置优先、非法跳过。
    #[test]
    fn 访客_crud_与合并规则() {
        let dir =
            std::env::temp_dir().join(format!("nfrp-store-r28-visitor-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("store.json");
        let c = cfg_with_path(&path);

        let mut v = VisitorConfig {
            name: "v1".into(),
            visitor_type: "xtcp".into(),
            server_name: "provider".into(),
            secret_key: "s3cret".into(),
            bind_addr: "127.0.0.1".into(),
            bind_port: 19010,
            protocol: "quic".into(),
            keep_tunnel_open: true,
            max_retries_an_hour: 7,
            min_retry_interval: 45,
            fallback_to: "v-stcp".into(),
            fallback_timeout_ms: 750,
            ..Default::default()
        };
        v.nat_traversal.disable_assisted_addrs = true;

        {
            let s = Store::from_config(&c).unwrap();
            s.put_visitor_local(&v).unwrap();
            assert_eq!(s.visitor_names(), vec!["v1"]);
            assert_eq!(s.get_visitor("v1").unwrap().visitor.secret_key, "s3cret");
        }
        let raw: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let rv = &raw["visitors"][0];
        assert_eq!(rv["name"], "v1");
        assert_eq!(rv["type"], "xtcp");
        assert_eq!(rv["serverName"], "provider");
        assert_eq!(rv["secretKey"], "s3cret");
        assert_eq!(rv["bindPort"], 19010);
        assert_eq!(rv["protocol"], "quic");
        assert_eq!(rv["keepTunnelOpen"], true);
        assert_eq!(rv["maxRetriesAnHour"], 7);
        assert_eq!(rv["minRetryInterval"], 45);
        assert_eq!(rv["fallbackTo"], "v-stcp");
        assert_eq!(rv["fallbackTimeoutMs"], 750);
        assert_eq!(rv["natTraversal"]["disableAssistedAddrs"], true);
        assert_eq!(rv["origin"], "local");

        // 重启恢复 + 同一条目更新（用旧的 extras 保留未知字段）
        let s2 = Store::from_config(&c).unwrap();
        assert_eq!(s2.visitor_names(), vec!["v1"]);
        let got = s2.get_visitor("v1").unwrap();
        assert_eq!(got.visitor.fallback_to, "v-stcp");
        assert_eq!(got.visitor.max_retries_an_hour, 7);
        let mut changed = got.visitor.clone();
        changed.bind_port = 19011;
        s2.put_visitor_local(&changed).unwrap();
        let raw2: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(raw2["visitors"][0]["bindPort"], 19011);
        assert_eq!(raw2["visitors"][0]["fallbackTo"], "v-stcp");

        // 删除
        assert!(s2.remove_visitor("v1").unwrap());
        assert!(!s2.remove_visitor("v1").unwrap());
        let raw3: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(raw3["visitors"].as_array().unwrap().len(), 0);
        let s3 = Store::from_config(&c).unwrap();
        assert!(s3.visitor_names().is_empty());

        // 官方 visitor 带未知字段 / 插件未知字段：更新同一条目后仍保留。
        let official = r#"{
  "visitors": [
    {
      "name": "keep-extra",
      "type": "stcp",
      "serverName": "p",
      "secretKey": "s",
      "bindPort": 19020,
      "futureV": { "a": 1 },
      "plugin": { "type": "virtual_net", "destinationIP": "100.86.0.1", "futureP": 2 }
    }
  ]
}"#;
        let extra_path = dir.join("extra-visitor.json");
        std::fs::write(&extra_path, official).unwrap();
        let extra_cfg = cfg_with_path(&extra_path);
        let se = Store::from_config(&extra_cfg).unwrap();
        let mut ve = se.get_visitor("keep-extra").unwrap().visitor.clone();
        ve.secret_key = "changed".into();
        se.put_visitor_local(&ve).unwrap();
        let raw_e: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&extra_path).unwrap()).unwrap();
        assert_eq!(raw_e["visitors"][0]["futureV"]["a"], 1);
        assert_eq!(raw_e["visitors"][0]["plugin"]["futureP"], 2);
        assert_eq!(raw_e["visitors"][0]["secretKey"], "changed");

        // merge_initial_visitors：配置优先；store 独有追加；非法跳过；裸 VisitorConfig 按 Remote。
        let mut cfg_v1 = v_visitor("shared", "stcp");
        cfg_v1.secret_key = "from-config".into();
        let mut stored_shared = v_visitor("shared", "stcp");
        stored_shared.secret_key = "from-store".into();
        let mut invalid = v_visitor("bad", "stcp");
        invalid.server_name.clear();
        let merged = merge_initial_visitors(
            &[cfg_v1.clone()],
            vec![
                StoredVisitor::local(stored_shared),
                StoredVisitor::local(v_visitor("only-store", "stcp")),
                StoredVisitor::local(invalid),
            ],
        );
        let names: Vec<&str> = merged.iter().map(|x| x.name.as_str()).collect();
        assert_eq!(names, vec!["shared", "only-store"]);
        assert_eq!(merged[0].secret_key, "from-config");
        assert_eq!(merged[1].server_name, "server");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 官方 v0.72.1 的 localIP/localPort 与旧官方 localAddr 都能读；写回统一用
    /// v0.72.1 的 localIP/localPort。官方 origin=remote 的插件条目仍按严格口径
    /// 校验，不进入运行态但原样保留。
    #[test]
    fn 官方_local_addr_兼容与严格来源校验() {
        let dir = std::env::temp_dir().join(format!("nfrp-store-r28-addr-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("store.json");
        let raw = r#"{
  "proxies": [
    { "name": "old-official", "type": "tcp", "localAddr": "127.0.0.1:18090", "remotePort": 16090 },
    { "name": "remote-plugin", "type": "tcp", "origin": "remote", "localIP": "127.0.0.1", "localPort": 18091,
      "plugin": { "type": "static_file", "localPath": "C:/site" } }
  ]
}"#;
        std::fs::write(&path, raw).unwrap();
        let c = cfg_with_path(&path);

        let s = Store::from_config(&c).unwrap();
        assert_eq!(
            s.dynamic_names(),
            vec!["old-official"],
            "remote 插件条目被严格校验挡住"
        );
        let old = s.dynamic().into_iter().next().unwrap();
        assert_eq!(old.proxy.local_addr, "127.0.0.1:18090");
        assert_eq!(old.proxy.remote_port, 16090);

        // 无关增删触发落盘：remote 插件条目原样保留。
        s.put_local(&proxy("new-one")).unwrap();
        let raw_text = std::fs::read_to_string(&path).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&raw_text).unwrap();
        let old_raw = parsed["proxies"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["name"] == "old-official")
            .unwrap();
        assert_eq!(old_raw["localIP"], "127.0.0.1");
        assert_eq!(old_raw["localPort"], 18090);
        assert!(
            old_raw.get("localAddr").is_none(),
            "consumed localAddr 不应重复写"
        );
        let bad = parsed["proxies"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["name"] == "remote-plugin")
            .unwrap();
        assert_eq!(
            bad["origin"], "remote",
            "被挡住但原样保留的条目 origin 不变"
        );
        assert_eq!(bad["plugin"]["localPath"], "C:/site");

        let s2 = Store::from_config(&c).unwrap();
        assert_eq!(s2.dynamic_names(), vec!["new-one", "old-official"]);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 同一条目被 Web API 更新时，官方未建模字段不能因为 NFRP 不认识就被
    /// 一次普通 PUT 抹掉；插件类型不变时 enableHTTP2 之类仍旧保留。
    #[test]
    fn 更新同一条目时保留官方未建模字段() {
        let dir =
            std::env::temp_dir().join(format!("nfrp-store-r28-update-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("store.json");
        let raw = r#"{
  "proxies": [
    { "name": "web", "type": "http", "localIP": "127.0.0.1", "localPort": 18080,
      "customDomains": ["a.example.com"], "requestHeaders": { "set": { "X-Keep": "1" } } },
    { "name": "plug", "type": "tcp", "plugin": { "type": "https2http", "localAddr": "127.0.0.1:8443",
      "crtPath": "C:/c.pem", "keyPath": "C:/k.pem", "enableHTTP2": true } }
  ]
}"#;
        std::fs::write(&path, raw).unwrap();
        let c = cfg_with_path(&path);
        let s = Store::from_config(&c).unwrap();

        let mut web = s
            .dynamic()
            .into_iter()
            .find(|e| e.proxy.name == "web")
            .unwrap()
            .proxy;
        web.http_user = "alice".into();
        web.http_pwd = "pw".into();
        s.put_local(&web).unwrap();

        let mut plug = s
            .dynamic()
            .into_iter()
            .find(|e| e.proxy.name == "plug")
            .unwrap()
            .proxy;
        plug.plugin_local_addr = "127.0.0.1:9443".into();
        s.put_local(&plug).unwrap();

        let raw_text = std::fs::read_to_string(&path).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&raw_text).unwrap();
        let web_raw = parsed["proxies"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["name"] == "web")
            .unwrap();
        assert_eq!(web_raw["httpUser"], "alice");
        assert_eq!(web_raw["httpPassword"], "pw");
        assert_eq!(
            web_raw["requestHeaders"]["set"]["X-Keep"], "1",
            "同一条目更新不能抹掉 requestHeaders: {raw_text}"
        );
        let plug_raw = parsed["proxies"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["name"] == "plug")
            .unwrap();
        assert_eq!(plug_raw["plugin"]["localAddr"], "127.0.0.1:9443");
        assert_eq!(plug_raw["plugin"]["enableHTTP2"], true);

        // 换插件类型：旧插件专属字段（enableHTTP2）不再适用，丢弃；顶层 extras 仍在。
        let mut static_p = plug.clone();
        static_p.plugin = "static_file".into();
        static_p.plugin_local_addr.clear();
        static_p.plugin_local_path = "C:/site".into();
        static_p.plugin_crt_path.clear();
        static_p.plugin_key_path.clear();
        static_p.plugin_enable_http2 = None;
        s.put_local(&static_p).unwrap();
        let parsed2: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let plug_raw2 = parsed2["proxies"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["name"] == "plug")
            .unwrap();
        assert_eq!(plug_raw2["plugin"]["type"], "static_file");
        assert_eq!(plug_raw2["plugin"]["localPath"], "C:/site");
        assert!(plug_raw2["plugin"].get("enableHTTP2").is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 官方条目里 NFRP 不认识的类型：不能让它导致整份文件加载失败，也不能在
    /// 一次无关改写时把它删掉；同名新条目覆盖时旧的 opaque 条目让位。
    #[test]
    fn 未知代理类型原样保留且同名覆盖时让位() {
        let dir =
            std::env::temp_dir().join(format!("nfrp-store-r28-opaque-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("store.json");
        let raw = r#"{
  "proxies": [
    { "name": "known", "type": "tcp", "localIP": "127.0.0.1", "localPort": 8080, "remotePort": 6000 },
    { "name": "future", "type": "quic-tunnel", "whatever": { "deep": [1, 2] } },
    { "name": "taken", "type": "quic-tunnel", "whatever": 1 }
  ]
}"#;
        std::fs::write(&path, raw).unwrap();
        let c = cfg_with_path(&path);
        let s = Store::from_config(&c).unwrap();
        assert_eq!(s.dynamic_names(), vec!["known"], "未知类型不进入运行态");
        s.put_local(&proxy("taken")).unwrap();
        let parsed: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let names: Vec<&str> = parsed["proxies"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["name"].as_str().unwrap_or(""))
            .collect();
        assert_eq!(names, vec!["future", "known", "taken"]);
        let taken = parsed["proxies"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["name"] == "taken")
            .unwrap();
        assert_eq!(taken["type"], "tcp", "同名新条目覆盖 opaque 旧条目");
        assert_eq!(taken["localIP"], "127.0.0.1");
        let future = parsed["proxies"]
            .as_array()
            .unwrap()
            .iter()
            .find(|e| e["name"] == "future")
            .unwrap();
        assert_eq!(future["type"], "quic-tunnel");
        assert_eq!(future["whatever"]["deep"], serde_json::json!([1, 2]));

        let _ = std::fs::remove_dir_all(&dir);
    }
} // mod tests
