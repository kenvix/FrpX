//! 客户端配置热重载（`nfrp-client reload` / 本地管理界面 `/api/reload`）。
//!
//! 对应官方 frp v0.72.1 的 `frpc reload` 与本地 admin API。官方语义（README
//! "Hot-Reloading frpc configuration"）：读取客户端启动时用的配置文件，让
//! 运行中的实例应用新的 proxies / visitors，**全局参数保持启动时的值**
//! （except `start`）；校验失败则整份拒绝、旧配置继续生效；成功时返回 200。
//!
//! ## 和官方对齐的部分
//!
//! * 配置来源：运行进程启动时的同一份配置文件（`-c`，默认 `./client.toml`），
//!   解析走 [`ClientConfig::load`] —— includes 合并、strict 未知字段、默认值、
//!   类型/字段校验、`start` / `enabled` 过滤全部与启动、verify 一致；
//! * 应用前预检：与启动同口径（tokenSource 的形状与安全门、auth 校验、
//!   `[webServer]` 安全、VirtualNet 预检）；
//! * 只影响 proxies / visitors / `start`：`serverAddr`、`token`、`transport`、
//!   `webServer` 监听参数等启动期固化的全局字段不会被重载修改，和官方
//!   "global client parameters won't be modified except 'start'" 一致；
//!   `[virtualNet]` 的运行时字段（`mode` / `address` / `mtu` / native 字段）
//!   同样只在启动时创建 / 生效：修改它们或在启动时已启用后要停用，会被明确
//!   拒绝并提示重启（不同于官方“只检查是否启用过、静默沿用旧 TUN”的做法）；
//! * 未变化的代理保留原条目（限流器 / 健康检查状态 / 注册状态都不动）；
//!   新增、修改、删除的代理更新进程级 [`ProxyTable`] 后重建一次控制会话完成
//!   注册 / 回收；只有 visitor 变化时不动控制会话，只重启 visitor 任务。
//!
//! ## 为什么由 main 循环而不是会话循环应用
//!
//! 1. 未连接（重连退避期）时 `/api/reload` 也必须成功并更新"待注册"的代理表；
//!    `web::Hub::ask` 走会话通道，断线时会直接报错；
//! 2. 控制连接、`health` 监控、`session_rx` 都归 main 所有；重载跨会话生命周期，
//!    放在会话内 diff 会与重连 / 健康翻转 / 注册超时互相打架。
//!
//! ## 已知取舍
//!
//! * 官方 `strictConfig` 查询参数真正生效：`false` 时按 `--strict-config=false`
//!   的语义忽略未知字段（TOML / JSON / YAML 都走同一个 `load_client_config`）；
//! * 代理集合变化会让控制会话断开并立即重连（官方是选择性重启变化的代理，
//!   未变代理不中断）。NFRP 的控制会话状态机没有 "control handoff"，整段重建
//!   是当前架构下最不容易出半新半旧状态的做法；
//! * 每次成功 reload（包括代理 / visitor 完全没变、`is_noop()` 的情形）都会
//!   强制重读所有入站 TLS 桥接插件（`https2http` / `https2https` / `tls2raw`）
//!   的 `crtPath` / `keyPath` 内容，与官方 reload 调 `Reload()` 对齐：同大小且
//!   mtime 被恢复的证书轮换也会生效；内容未变不会无谓重建 TLS 配置。读取 /
//!   解析失败时保留旧证书、reload 仍成功，错误写入对应代理的
//!   `register_error` 并记 warn；之后 reload 读到合法内容会清掉错误。
//!
//! 本模块同时存放 `/api/config` 的读写：配置路径是进程级状态（启动时的 `-c`），
//! 经 [`install`] 交给 main 安装；web 路由通过 [`reload`]、[`read_config_text`]、
//! [`write_config_text`] 调用，不需要改 `web::Hub` 的构造签名。

use std::{
    collections::{BTreeMap, HashSet},
    path::{Path, PathBuf},
    sync::RwLock,
    time::Duration,
};

use nfrp_common::config::{ClientConfig, ProxyConfig, VisitorConfig};
use nfrp_common::VirtualNetConfig;
use serde::Serialize;
use tokio::sync::{mpsc, oneshot};
use tracing::{debug, info, warn};

use crate::{
    health,
    registry::{ProxyOrigin, ProxyTable},
    store, web,
};

/// `/api/reload` 等主循环应答的最长时间。
///
/// 与官方 `frpc reload --api-timeout` 的默认 30 秒一致；CLI 侧另有自己的
/// `--api-timeout`（`httpc` 超时）会先到。
const RELOAD_WAIT: Duration = Duration::from_secs(30);

/// 一次 reload 请求的分类错误。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReloadErrorKind {
    /// 配置 / 参数不合法（官方映射到 400）。
    InvalidArgument,
    /// 管理状态未安装或通道关闭（内部/生命周期问题）。
    Unavailable,
    /// 应用配置时失败（官方映射到 500）。
    Apply,
}

/// reload 失败的原因。`web` 路由可直接用 [`ReloadError::http_status`] 映射 HTTP 码。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReloadError {
    kind: ReloadErrorKind,
    message: String,
}

impl ReloadError {
    pub fn invalid_argument(message: impl Into<String>) -> Self {
        Self {
            kind: ReloadErrorKind::InvalidArgument,
            message: message.into(),
        }
    }

    pub fn unavailable(message: impl Into<String>) -> Self {
        Self {
            kind: ReloadErrorKind::Unavailable,
            message: message.into(),
        }
    }

    pub fn apply(message: impl Into<String>) -> Self {
        Self {
            kind: ReloadErrorKind::Apply,
            message: message.into(),
        }
    }

    /// 官方 `toHTTPError`：`ErrInvalidArgument` → 400，其余 → 500。
    pub fn http_status(&self) -> u16 {
        match self.kind {
            ReloadErrorKind::InvalidArgument => 400,
            ReloadErrorKind::Unavailable | ReloadErrorKind::Apply => 500,
        }
    }

    #[allow(dead_code)] // 测试与后续路由可能按错误类别分支；HTTP 只用 http_status。
    pub fn kind(&self) -> ReloadErrorKind {
        self.kind
    }

    pub fn message(&self) -> &str {
        &self.message
    }
}

impl std::fmt::Display for ReloadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ReloadError {}

/// 一次热重载的差异与执行结果。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReloadOutcome {
    /// 新增的代理名（已排序）。
    pub added: Vec<String>,
    /// 被移除的代理名（已排序）。
    pub removed: Vec<String>,
    /// 配置有变化、需要重新注册的代理名（已排序）。
    pub changed: Vec<String>,
    /// 未变化、保持原样（不重建限流器 / 不重新探测 / 不重新注册）的代理名。
    pub unchanged: Vec<String>,
    /// visitor 差异（用于日志与测试；三个列表都按名字排序）。
    pub visitors_added: Vec<String>,
    pub visitors_removed: Vec<String>,
    pub visitors_changed: Vec<String>,
    /// visitor 配置有变化：main 需要重启 visitor 任务。
    pub restart_visitors: bool,
    /// 代理集合有变化：main 需要重建控制会话。
    pub restart_session: bool,
    /// 人类可读摘要（日志用；HTTP 成功响应仍按官方返回空 body）。
    pub message: String,
}

impl ReloadOutcome {
    /// 这次 reload 是否什么也没改（代理与 visitor 都相同）。
    pub fn is_noop(&self) -> bool {
        !self.restart_session && !self.restart_visitors
    }
}

/// 交给 main 循环执行的 reload 请求。
pub struct ReloadRequest {
    /// 官方 `strictConfig` 查询参数：`true`（默认）= 未知字段报错；`false` =
    /// 未知字段忽略（与 `--strict-config=false` 同一条解析路径）。
    pub strict: bool,
    pub reply: oneshot::Sender<Result<ReloadOutcome, ReloadError>>,
}

/// main 循环持有的接收端 + web/CLI 侧持有的发送句柄。
#[derive(Clone)]
pub struct ReloadHandle {
    tx: mpsc::UnboundedSender<ReloadRequest>,
}

/// 建一条 reload 请求通道。接收端由 main 的 select 循环持有。
pub fn channel() -> (ReloadHandle, mpsc::UnboundedReceiver<ReloadRequest>) {
    let (tx, rx) = mpsc::unbounded_channel();
    (ReloadHandle { tx }, rx)
}

impl ReloadHandle {
    /// 请求运行中的客户端重载配置，并等待 main 应用完（或报错）。
    pub async fn reload(&self, strict: bool) -> Result<ReloadOutcome, ReloadError> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(ReloadRequest { strict, reply })
            .map_err(|_| ReloadError::unavailable("reload 通道已关闭（客户端正在退出？）"))?;
        match tokio::time::timeout(RELOAD_WAIT, rx).await {
            Ok(Ok(result)) => result,
            Ok(Err(_)) => Err(ReloadError::unavailable(
                "客户端主循环在响应 reload 前退出了",
            )),
            Err(_) => Err(ReloadError::apply(format!(
                "等待客户端应用配置重载超时（{} 秒）",
                RELOAD_WAIT.as_secs()
            ))),
        }
    }
}

/// 进程级管理状态：启动时解析出的配置路径、`--allow-unsafe` 放行列表、reload 句柄。
struct AdminState {
    config_path: PathBuf,
    allow_unsafe: Vec<String>,
    handle: ReloadHandle,
    /// 当前生效的 visitor 配置快照（启动时 = cfg.visitors；reload 成功后更新）。
    /// `/api/visitor/{name}/config` 与 `/api/status` 的 visitor 数必须看这份，
    /// 不能看 `web::Hub::cfg` —— 那是启动时的 Arc，reload 后已过期。
    visitors: Vec<VisitorConfig>,
}

static ADMIN: RwLock<Option<AdminState>> = RwLock::new(None);

/// 安装进程级管理状态（只由 main 在启动时调用一次）。
pub(crate) fn install(
    config_path: PathBuf,
    allow_unsafe: Vec<String>,
    initial_visitors: Vec<VisitorConfig>,
    handle: ReloadHandle,
) {
    let mut g = ADMIN.write().unwrap_or_else(|e| e.into_inner());
    *g = Some(AdminState {
        config_path,
        allow_unsafe,
        handle,
        visitors: initial_visitors,
    });
}

fn admin_snapshot() -> Option<(PathBuf, Vec<String>, ReloadHandle)> {
    ADMIN
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .map(|s| {
            (
                s.config_path.clone(),
                s.allow_unsafe.clone(),
                s.handle.clone(),
            )
        })
}

/// 当前生效的 visitor 配置快照（启动值或最近一次成功 reload 后的值）。
///
/// `web::Hub::cfg.visitors` 是启动时的 Arc，reload 换 visitor 后不会变；官方
/// `/api/visitor/{name}/config` 要返回运行中的那份，所以走这个快照。
pub fn current_visitors() -> Vec<VisitorConfig> {
    ADMIN
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .map(|s| s.visitors.clone())
        .unwrap_or_default()
}

fn set_current_visitors(visitors: Vec<VisitorConfig>) {
    let mut g = ADMIN.write().unwrap_or_else(|e| e.into_inner());
    if let Some(s) = g.as_mut() {
        s.visitors = visitors;
    }
}

/// 当前运行的配置文件路径（给 `/api/config` 的错误信息 / 日志用）。
pub fn config_path_display() -> String {
    admin_snapshot()
        .map(|(p, _, _)| p.display().to_string())
        .unwrap_or_else(|| "(未初始化)".to_string())
}

/// 请求运行中的客户端重载配置（`/api/reload` 的落点）。
///
/// 成功时返回差异摘要；`/api/reload` 的 HTTP 成功响应按官方返回空 body。
pub async fn reload(strict: bool) -> Result<ReloadOutcome, ReloadError> {
    let (_, _, handle) = admin_snapshot()
        .ok_or_else(|| ReloadError::unavailable("客户端管理状态未初始化（reload 不可用）"))?;
    handle.reload(strict).await
}

/// 读取运行进程使用的原始配置文件文本（`GET /api/config`）。
///
/// 与官方 [`ReadConfigFile`] 一致：返回原始字节（按 UTF-8 文本），不做解析或
/// 脱敏；读不到文件按官方口径归为 `InvalidArgument`（400）。
pub fn read_config_text() -> Result<String, ReloadError> {
    let (path, _, _) = admin_snapshot()
        .ok_or_else(|| ReloadError::unavailable("客户端管理状态未初始化（读取配置不可用）"))?;
    std::fs::read_to_string(&path).map_err(|e| {
        ReloadError::invalid_argument(format!("读取配置 {} 失败：{e}", path.display()))
    })
}

/// 覆盖写运行进程使用的配置文件（`PUT /api/config`）。
///
/// 与官方 [`WriteConfigFile`] 一致：只写文件、**不自动 reload**（调用方随后
/// 应调 `/api/reload`）；空 body 报 400；文件权限收紧为 0600（Unix）。
pub fn write_config_text(content: &str) -> Result<(), ReloadError> {
    if content.is_empty() {
        return Err(ReloadError::invalid_argument("body can't be empty"));
    }
    let (path, _, _) = admin_snapshot()
        .ok_or_else(|| ReloadError::unavailable("客户端管理状态未初始化（写入配置不可用）"))?;

    #[cfg(unix)]
    let opts = {
        use std::os::unix::fs::OpenOptionsExt as _;
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create(true).truncate(true).mode(0o600);
        o
    };
    #[cfg(not(unix))]
    let opts = {
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create(true).truncate(true);
        o
    };
    use std::io::Write as _;
    let mut f = opts
        .open(&path)
        .map_err(|e| ReloadError::apply(format!("写入配置 {} 失败：{e}", path.display())))?;
    f.write_all(content.as_bytes())
        .and_then(|_| f.flush())
        .map_err(|e| ReloadError::apply(format!("写入配置 {} 失败：{e}", path.display())))?;
    Ok(())
}

/// 解析 `/api/reload` 的 `strictConfig` 查询参数（官方 `strconv.ParseBool` 口径）。
///
/// 只认 `1` / `t` / `true`（大小写不敏感）为真，其余（含缺省、非法值）为假 ——
/// 与官方忽略 ParseBool 错误后的零值一致。参数名大小写敏感（`url.Values.Get`）。
pub fn parse_strict_config(query: &str) -> bool {
    for pair in query.split('&') {
        let Some((k, raw)) = pair.split_once('=') else {
            continue;
        };
        if k != "strictConfig" {
            continue;
        }
        let v = percent_decode(raw);
        return matches!(v.to_ascii_lowercase().as_str(), "1" | "t" | "true");
    }
    false
}

/// 极简 percent-decode（查询值用；`+` 按 form 语义转空格）。
fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hi = (bytes[i + 1] as char).to_digit(16);
                let lo = (bytes[i + 2] as char).to_digit(16);
                match (hi, lo) {
                    (Some(h), Some(l)) => {
                        out.push((h * 16 + l) as u8);
                        i += 3;
                    }
                    _ => {
                        out.push(b'%');
                        i += 1;
                    }
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// 从 `local_addr`（`host:port` / `[v6]:port`）拆出 `(localIP, localPort)`。
///
/// 官方 `ProxyBaseConfig.Complete()` 把空 `localIP` 补成 `127.0.0.1`；NFRP 内部
/// 只存合并后的 `local_addr`，所以 `/api/proxy/{name}/config` 要还原回官方字段。
/// 解析不出端口时 `localPort = 0`（官方 omitempty 会省略），主机保持原串。
fn split_local_addr(addr: &str) -> (String, u16) {
    let a = addr.trim();
    if let Some(rest) = a.strip_prefix('[') {
        if let Some((host, after)) = rest.split_once(']') {
            if let Some(port) = after.strip_prefix(':').and_then(|p| p.parse::<u16>().ok()) {
                return (host.to_string(), port);
            }
        }
    }
    if let Some((host, port)) = a.rsplit_once(':') {
        if !host.is_empty() && !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) {
            if let Ok(port) = port.parse::<u16>() {
                return (host.to_string(), port);
            }
        }
    }
    (a.to_string(), 0)
}

/// 官方 `TypedClientPluginOptions` 的最小等价物（字段名与官方 plugin 结构对齐）。
fn plugin_definition_json(p: &ProxyConfig) -> serde_json::Value {
    use serde_json::{json, Map, Value};
    if p.plugin.is_empty() {
        return Value::Null;
    }
    let mut obj = Map::new();
    obj.insert("type".into(), Value::String(p.plugin.clone()));
    match p.plugin.as_str() {
        "http_proxy" => {
            if !p.plugin_user.is_empty() {
                obj.insert("httpUser".into(), Value::String(p.plugin_user.clone()));
            }
            if !p.plugin_passwd.is_empty() {
                obj.insert(
                    "httpPassword".into(),
                    Value::String(p.plugin_passwd.clone()),
                );
            }
        }
        "socks5" => {
            if !p.plugin_user.is_empty() {
                obj.insert("username".into(), Value::String(p.plugin_user.clone()));
            }
            if !p.plugin_passwd.is_empty() {
                obj.insert("password".into(), Value::String(p.plugin_passwd.clone()));
            }
        }
        "static_file" => {
            if !p.plugin_local_path.is_empty() {
                obj.insert(
                    "localPath".into(),
                    Value::String(p.plugin_local_path.clone()),
                );
            }
            if !p.plugin_strip_prefix.is_empty() {
                obj.insert(
                    "stripPrefix".into(),
                    Value::String(p.plugin_strip_prefix.clone()),
                );
            }
            if !p.plugin_user.is_empty() {
                obj.insert("httpUser".into(), Value::String(p.plugin_user.clone()));
            }
            if !p.plugin_passwd.is_empty() {
                obj.insert(
                    "httpPassword".into(),
                    Value::String(p.plugin_passwd.clone()),
                );
            }
        }
        "unix_domain_socket" => {
            if !p.plugin_local_path.is_empty() {
                obj.insert(
                    "unixPath".into(),
                    Value::String(p.plugin_local_path.clone()),
                );
            }
        }
        "virtual_net" => {}
        _ => {
            let local_addr = if !p.plugin_local_addr.is_empty() {
                &p.plugin_local_addr
            } else {
                &p.local_addr
            };
            if !local_addr.is_empty() {
                obj.insert("localAddr".into(), Value::String(local_addr.clone()));
            }
            if !p.plugin_host_header_rewrite.is_empty() {
                obj.insert(
                    "hostHeaderRewrite".into(),
                    Value::String(p.plugin_host_header_rewrite.clone()),
                );
            }
            if !p.plugin_request_headers.is_empty() {
                obj.insert(
                    "requestHeaders".into(),
                    json!({ "set": p.plugin_request_headers }),
                );
            }
            if !p.plugin_crt_path.is_empty() {
                obj.insert("crtPath".into(), Value::String(p.plugin_crt_path.clone()));
            }
            if !p.plugin_key_path.is_empty() {
                obj.insert("keyPath".into(), Value::String(p.plugin_key_path.clone()));
            }
            if matches!(p.plugin.as_str(), "https2http" | "https2https") {
                // 官方 `Complete()`：enableHTTP2 默认 true；显式 false 要如实反映。
                obj.insert(
                    "enableHTTP2".into(),
                    Value::Bool(p.plugin_enable_http2.unwrap_or(true)),
                );
            }
        }
    }
    Value::Object(obj)
}

/// 把一条代理配置映射成官方 `Client API ProxyDefinition`：
/// `{ "name": ..., "type": "tcp", "tcp": { ...官方 camelCase 字段... } }`。
///
/// 字段集合按官方 v0.72.1 `ProxyBaseConfig` / 各类型 JSON tag 映射（含默认值：
/// `localIP` 默认 `127.0.0.1`、`bandwidthLimitMode` 默认 `client`、`plugin: null`、
/// `healthCheck` 无检查时 `{"type":"","intervalSeconds":0}`）。NFRP 没有的字段
/// （例如 http 的 requestHeaders/responseHeaders、xtcp visitor 调优）不输出。
/// 这是 `GET /api/proxy/{name}/config` 的响应体。
pub fn proxy_definition_json(p: &ProxyConfig) -> serde_json::Value {
    use serde_json::{json, Map, Value};

    let proxy_type = if p.proxy_type.is_empty() {
        "tcp".to_string()
    } else {
        p.proxy_type.clone()
    };
    let (host, port) = split_local_addr(&p.local_addr);
    let local_ip = if host.trim().is_empty() {
        "127.0.0.1".to_string()
    } else {
        host
    };

    let mut base = Map::new();
    base.insert("name".into(), Value::String(p.name.clone()));
    base.insert("type".into(), Value::String(proxy_type.clone()));
    if let Some(enabled) = p.enabled {
        base.insert("enabled".into(), Value::Bool(enabled));
    }
    if !p.annotations.is_empty() {
        base.insert("annotations".into(), json!(p.annotations));
    }

    let mut transport = Map::new();
    // 官方 `BandwidthQuantity` 是自定义 MarshalJSON：空值也输出成 `""`。
    transport.insert(
        "bandwidthLimit".into(),
        Value::String(p.bandwidth_limit.clone()),
    );
    let mode = p.bandwidth_limit_mode.trim();
    transport.insert(
        "bandwidthLimitMode".into(),
        Value::String(if mode.is_empty() { "client" } else { mode }.to_string()),
    );
    if p.use_encryption {
        transport.insert("useEncryption".into(), Value::Bool(true));
    }
    if p.use_compression {
        transport.insert("useCompression".into(), Value::Bool(true));
    }
    if let Some(v) = p.proxy_protocol_version() {
        transport.insert("proxyProtocolVersion".into(), Value::String(v.to_string()));
    }
    base.insert("transport".into(), Value::Object(transport));

    if !p.metas.is_empty() {
        base.insert("metadatas".into(), json!(p.metas));
    }
    let mut lb = Map::new();
    lb.insert("group".into(), Value::String(p.group.clone()));
    if !p.group_key.is_empty() {
        lb.insert("groupKey".into(), Value::String(p.group_key.clone()));
    }
    base.insert("loadBalancer".into(), Value::Object(lb));

    // 无健康检查时官方输出 `{"type":"","intervalSeconds":0}`（零值字段的
    // omitempty 行为）；启用时按 NFRP 生效值映射。
    let health = if p.health_check_type.trim().is_empty() {
        json!({ "type": "", "intervalSeconds": 0 })
    } else {
        let mut h = Map::new();
        h.insert("type".into(), Value::String(p.health_check_type.clone()));
        h.insert(
            "timeoutSeconds".into(),
            Value::from(p.health_check_timeout_s),
        );
        h.insert("maxFailed".into(), Value::from(p.health_check_max_failed));
        h.insert(
            "intervalSeconds".into(),
            Value::from(p.health_check_interval_s),
        );
        if !p.health_check_url.is_empty() {
            h.insert("path".into(), Value::String(p.health_check_url.clone()));
        }
        if !p.health_check_http_headers.is_empty() {
            h.insert(
                "httpHeaders".into(),
                json!(p
                    .health_check_http_headers
                    .iter()
                    .map(|h| json!({"name": h.name, "value": h.value}))
                    .collect::<Vec<_>>()),
            );
        }
        Value::Object(h)
    };
    base.insert("healthCheck".into(), health);

    base.insert("localIP".into(), Value::String(local_ip));
    if port != 0 {
        base.insert("localPort".into(), Value::from(port));
    }
    base.insert("plugin".into(), plugin_definition_json(p));

    match proxy_type.as_str() {
        "tcp" | "udp" => {
            if p.remote_port != 0 {
                base.insert("remotePort".into(), Value::from(p.remote_port));
            }
        }
        "http" => {
            if !p.custom_domains.is_empty() {
                base.insert("customDomains".into(), json!(p.custom_domains));
            }
            if !p.subdomain.is_empty() {
                base.insert("subdomain".into(), Value::String(p.subdomain.clone()));
            }
            if !p.locations.is_empty() {
                base.insert("locations".into(), json!(p.locations));
            }
            if !p.http_user.is_empty() {
                base.insert("httpUser".into(), Value::String(p.http_user.clone()));
            }
            if !p.http_pwd.is_empty() {
                base.insert("httpPassword".into(), Value::String(p.http_pwd.clone()));
            }
            if !p.host_header_rewrite.is_empty() {
                base.insert(
                    "hostHeaderRewrite".into(),
                    Value::String(p.host_header_rewrite.clone()),
                );
            }
            if !p.request_headers.is_empty() {
                base.insert("requestHeaders".into(), json!({ "set": p.request_headers }));
            }
            if !p.response_headers.is_empty() {
                base.insert(
                    "responseHeaders".into(),
                    json!({ "set": p.response_headers }),
                );
            }
            if !p.route_by_http_user.is_empty() {
                base.insert(
                    "routeByHTTPUser".into(),
                    Value::String(p.route_by_http_user.clone()),
                );
            }
        }
        "https" => {
            if !p.custom_domains.is_empty() {
                base.insert("customDomains".into(), json!(p.custom_domains));
            }
            if !p.subdomain.is_empty() {
                base.insert("subdomain".into(), Value::String(p.subdomain.clone()));
            }
        }
        "tcpmux" => {
            if !p.custom_domains.is_empty() {
                base.insert("customDomains".into(), json!(p.custom_domains));
            }
            if !p.subdomain.is_empty() {
                base.insert("subdomain".into(), Value::String(p.subdomain.clone()));
            }
            if !p.http_user.is_empty() {
                base.insert("httpUser".into(), Value::String(p.http_user.clone()));
            }
            if !p.http_pwd.is_empty() {
                base.insert("httpPassword".into(), Value::String(p.http_pwd.clone()));
            }
            if !p.route_by_http_user.is_empty() {
                base.insert(
                    "routeByHTTPUser".into(),
                    Value::String(p.route_by_http_user.clone()),
                );
            }
            if !p.multiplexer.is_empty() {
                base.insert("multiplexer".into(), Value::String(p.multiplexer.clone()));
            }
        }
        "stcp" | "sudp" | "xtcp" => {
            if !p.secret_key.is_empty() {
                base.insert("secretKey".into(), Value::String(p.secret_key.clone()));
            }
            if !p.allow_users.is_empty() {
                base.insert("allowUsers".into(), json!(p.allow_users));
            }
            if proxy_type == "xtcp" && p.nat_traversal.disable_assisted_addrs {
                base.insert("natTraversal".into(), json!({"disableAssistedAddrs": true}));
            }
        }
        _ => {}
    }

    let mut out = Map::new();
    out.insert("name".into(), Value::String(p.name.clone()));
    out.insert("type".into(), Value::String(proxy_type.clone()));
    out.insert(proxy_type, Value::Object(base));
    Value::Object(out)
}

/// 配置 diff 的结果（只描述差异；应用动作由 [`apply_loaded_config`] 执行）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReloadPlan {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub changed: Vec<String>,
    pub unchanged: Vec<String>,
    pub visitors_added: Vec<String>,
    pub visitors_removed: Vec<String>,
    pub visitors_changed: Vec<String>,
    pub visitors_unchanged: Vec<String>,
}

impl ReloadPlan {
    /// 代理集合是否有变化（需要重建控制会话）。
    pub fn proxies_changed(&self) -> bool {
        !self.added.is_empty() || !self.removed.is_empty() || !self.changed.is_empty()
    }

    /// visitor 集合是否有变化（需要重启 visitor 任务）。
    pub fn visitors_changed(&self) -> bool {
        !self.visitors_added.is_empty()
            || !self.visitors_removed.is_empty()
            || !self.visitors_changed.is_empty()
    }

    pub fn is_noop(&self) -> bool {
        !self.proxies_changed() && !self.visitors_changed()
    }
}

/// 值相等判定：`ProxyConfig` / `VisitorConfig` 没实现 `PartialEq`，按序列化后的
/// JSON 值比较（与 `commands::proxy_config_eq` 同口径：字段新增后自动纳入比较）。
/// `skip_serializing_if` 的字段缺省与显式默认值会被视为相等 —— 与官方
/// `reflect.DeepEqual` 在 `Complete()` 归一之后的行为一致。
fn json_eq<T: Serialize>(a: &T, b: &T) -> bool {
    match (serde_json::to_value(a), serde_json::to_value(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// 计算代理与 visitor 的差异。输入按名字比较；输出全部按名字排序，便于测试与日志。
///
/// 代理带 [`ProxyOrigin`]：同名同配置但来源变化（配置代理 ↔ 动态代理）也算
/// `changed`，因为表里的来源决定远程管理能否增删它，必须落到新表里。
pub fn plan_reload(
    old_proxies: &[(ProxyConfig, ProxyOrigin)],
    new_proxies: &[(ProxyConfig, ProxyOrigin)],
    old_visitors: &[VisitorConfig],
    new_visitors: &[VisitorConfig],
) -> ReloadPlan {
    let old: BTreeMap<&str, (&ProxyConfig, ProxyOrigin)> = old_proxies
        .iter()
        .map(|(p, o)| (p.name.as_str(), (p, *o)))
        .collect();
    let new: BTreeMap<&str, (&ProxyConfig, ProxyOrigin)> = new_proxies
        .iter()
        .map(|(p, o)| (p.name.as_str(), (p, *o)))
        .collect();

    let mut plan = ReloadPlan::default();
    for (name, (old_p, old_o)) in &old {
        match new.get(name) {
            None => plan.removed.push((*name).to_string()),
            Some((new_p, new_o)) => {
                if old_o == new_o && json_eq(*old_p, *new_p) {
                    plan.unchanged.push((*name).to_string());
                } else {
                    plan.changed.push((*name).to_string());
                }
            }
        }
    }
    for name in new.keys() {
        if !old.contains_key(name) {
            plan.added.push((*name).to_string());
        }
    }

    let old_v: BTreeMap<&str, &VisitorConfig> =
        old_visitors.iter().map(|v| (v.name.as_str(), v)).collect();
    let new_v: BTreeMap<&str, &VisitorConfig> =
        new_visitors.iter().map(|v| (v.name.as_str(), v)).collect();
    for (name, old_cfg) in &old_v {
        match new_v.get(name) {
            None => plan.visitors_removed.push((*name).to_string()),
            Some(new_cfg) => {
                if json_eq(*old_cfg, *new_cfg) {
                    plan.visitors_unchanged.push((*name).to_string());
                } else {
                    plan.visitors_changed.push((*name).to_string());
                }
            }
        }
    }
    for name in new_v.keys() {
        if !old_v.contains_key(name) {
            plan.visitors_added.push((*name).to_string());
        }
    }
    plan
}

/// 按官方 `FilterClientConfigurers` 口径，对 reload 后的 visitor 列表做
/// `start` / `enabled` 过滤（`ClientConfig::load` 已经过滤过；这里再兜一层，
/// 也让测试可以直接构造 `ClientConfig` 调本模块）。
#[cfg(test)]
fn effective_visitors(cfg: &ClientConfig) -> Vec<VisitorConfig> {
    filter_visitors(cfg, cfg.visitors.clone())
}

/// reload 时的 visitor 全集：配置里的 visitors + store 里的动态访客。
///
/// 与 [`desired_proxies`] 同口径：同名时配置优先（`merge_initial_visitors`），
/// 合并完再统一套用 `start` / `enabled`（官方：`start` 在所有来源合并之后
/// 评估）。store 里的访客若不在这里并入，`/api/reload` 一次就会把它们停掉。
fn effective_visitors_with_store(cfg: &ClientConfig, store: &store::Store) -> Vec<VisitorConfig> {
    let merged = store::merge_initial_visitors(&cfg.visitors, store.dynamic_visitors());
    filter_visitors(cfg, merged)
}

fn filter_visitors(cfg: &ClientConfig, visitors: Vec<VisitorConfig>) -> Vec<VisitorConfig> {
    visitors
        .into_iter()
        .filter(|v| v.enabled.unwrap_or(true))
        .filter(|v| cfg.start.is_empty() || cfg.start.iter().any(|s| s == &v.name))
        .collect()
}

fn effective_config_proxies(cfg: &ClientConfig) -> Vec<ProxyConfig> {
    cfg.proxies
        .iter()
        .filter(|p| p.enabled.unwrap_or(true))
        .filter(|p| cfg.start.is_empty() || cfg.start.iter().any(|s| s == &p.name))
        .cloned()
        .collect()
}

/// reload 成功后强制刷新所有仍在生效的入站 TLS 桥接插件证书。
///
/// 官方 v0.72.1 的 reload 会对每个运行中的未变化 https2 插件调 `Reload()`：
/// 重读 cert/key **内容**（不看 mtime / size），成功则换新证书、失败则保留旧
/// 证书并把 `reload plugin <type>: ...` 写进代理状态；reload 本身仍返回成功。
/// 这里沿用同一语义：错误只记 warn + 写 `Hub` 的插件 reload 错误表，不改变
/// [`apply_loaded_config`] 的 `Ok` 结果。
fn refresh_bridge_certificates(
    desired: &[(ProxyConfig, ProxyOrigin)],
    hub: Option<&std::sync::Arc<web::Hub>>,
) {
    let proxies: Vec<ProxyConfig> = desired.iter().map(|(p, _)| p.clone()).collect();
    for report in crate::plugin::reload_bridge_certificates(&proxies) {
        match report.error {
            Some(err) => {
                warn!(proxy = %report.proxy, plugin = %report.plugin, "{err}");
                if let Some(h) = hub {
                    h.note_plugin_reload_error(&report.proxy, err);
                }
            }
            None => {
                if let Some(h) = hub {
                    h.clear_plugin_reload_error(&report.proxy);
                }
            }
        }
    }
}

/// 依据新配置、当前代理表与 store 计算 reload 后应当生效的代理全集。
///
/// 规则与官方聚合源（config file + includes + store）后的过滤一致：
/// * 配置来源的代理：以新配置为准（已过滤 `enabled=false` / `start`）；
/// * 动态来源（本机 Web / 面板新增、store 恢复）：保留；store 里存在但当前不在
///   表里的条目（例如先前被 `start` 白名单挡掉的）重新纳入，再统一套用新的
///   `start` / `enabled`（官方："`start` 在所有来源合并之后评估"）；
/// * 同名冲突时配置优先（与 [`store::merge_initial`] / 启动时一致）。
fn desired_proxies(
    new_cfg: &ClientConfig,
    current: &[(ProxyConfig, ProxyOrigin)],
    store: &store::Store,
) -> Vec<(ProxyConfig, ProxyOrigin)> {
    let config_proxies = effective_config_proxies(new_cfg);
    let config_names: HashSet<&str> = config_proxies.iter().map(|p| p.name.as_str()).collect();

    let mut dynamic: BTreeMap<String, ProxyConfig> = BTreeMap::new();
    for (p, origin) in current {
        if *origin == ProxyOrigin::Dynamic && !config_names.contains(p.name.as_str()) {
            dynamic.insert(p.name.clone(), p.clone());
        }
    }
    // store 里已有、当前表里没有的动态条目（例如上次 reload 被 start 过滤掉的）。
    // merge_initial 会按条目来源做 `validate_remote_proxy` 安全校验。
    let merged = store::merge_initial(&config_proxies, store.dynamic());
    for p in merged {
        if config_names.contains(p.name.as_str()) {
            continue;
        }
        dynamic.entry(p.name.clone()).or_insert(p);
    }
    // `start` 与 `enabled` 在合并后的全集上再评估一次（配置代理已在 load 过滤，
    // 这里对配置代理的过滤是幂等的；动态代理必须在这里过滤）。
    if !new_cfg.start.is_empty() {
        dynamic.retain(|name, _| new_cfg.start.iter().any(|s| s == name));
    }
    dynamic.retain(|_, p| p.enabled.unwrap_or(true));

    let mut out: Vec<(ProxyConfig, ProxyOrigin)> = config_proxies
        .into_iter()
        .map(|p| (p, ProxyOrigin::Config))
        .collect();
    out.extend(dynamic.into_values().map(|p| (p, ProxyOrigin::Dynamic)));
    out.sort_by(|a, b| a.0.name.cmp(&b.0.name));
    out
}

/// 从 `ClientConfig::load` 到运行前预检：与启动 / verify 同一条校验路径。
///
/// `allow_unsafe` 是启动时 CLI 的 `--allow-unsafe` 放行列表（reload 时不能重新
/// 传 flag，所以随管理状态保存）；`virtual_net_runtime_enabled` 是启动时是否
/// 已经起了 VNet 运行时（官方 reload 在 "新配置需要 VNet 但运行时未启用" 时
/// 明确报错要求重启）。
fn load_and_validate(
    path: &Path,
    allow_unsafe: &[String],
    virtual_net_runtime_enabled: bool,
    strict: bool,
) -> Result<ClientConfig, ReloadError> {
    let new_cfg = nfrp_common::config::load_client_config(path, strict).map_err(|e| {
        ReloadError::invalid_argument(format!("重载配置 {} 失败：{e:#}", path.display()))
    })?;

    crate::admin::preflight_client_config(&new_cfg, allow_unsafe, virtual_net_runtime_enabled)
        .map_err(|e| ReloadError::invalid_argument(format!("重载配置校验失败：{e:#}")))?;
    Ok(new_cfg)
}

/// 启动时固化、reload 不会重建的 VirtualNet 运行参数（按配置字段名列出）。
///
/// `address` / `mtu` 决定 TUN；`mode` 决定线协议；其余是 native 注册 / 路由参数。
/// 空 `mode` 与 `native` 语义相同，比较时归一化；其余字段按有效值去首尾空白后比较。
fn virtual_net_restart_fields(
    startup: &VirtualNetConfig,
    next: &VirtualNetConfig,
) -> Vec<&'static str> {
    let mut changed = Vec::new();
    if !startup
        .normalized_mode()
        .eq_ignore_ascii_case(next.normalized_mode())
    {
        changed.push("mode");
    }
    if startup.address.trim() != next.address.trim() {
        changed.push("address");
    }
    if startup.auto_assign != next.auto_assign {
        changed.push("autoAssign");
    }
    if startup.network.trim() != next.network.trim() {
        changed.push("network");
    }
    if startup.gateway.trim() != next.gateway.trim() {
        changed.push("gateway");
    }
    if startup.subnet.trim() != next.subnet.trim() {
        changed.push("subnet");
    }
    if startup.mtu != next.mtu {
        changed.push("mtu");
    }
    if startup.server_port != next.server_port {
        changed.push("serverPort");
    }
    changed
}

/// 判断本次 reload 是否改了启动期固化的 VirtualNet 字段；返回给 API 的重试/重启提示。
///
/// 官方 `reloadConfigFromSourcesLocked` 只检查“启动时有 VNet runtime”，并不比较
/// `address` / `mtu`，所以改了这些字段也会回成功、但实际仍是旧 TUN。FrpX 在这里明确
/// 拒绝并让用户重启，避免“配置显示成功、运行值没变”。`mode` 切换（native ↔ official）
/// 同样包含在内，不再单独维护第二套判据。
fn virtual_net_reload_restart_message(
    startup: &VirtualNetConfig,
    next: &VirtualNetConfig,
) -> Option<String> {
    // 启动时没起 VNet 运行时：若新配置启用它，`preflight_client_config` 的
    // `virtual_net_runtime_enabled` 检查会先报“需要重启”；这里不重复报。
    if !startup.is_enabled() {
        return None;
    }
    if !next.is_enabled() {
        return Some(
            "VirtualNet 在启动时已启用，热重载不能停用（TUN / 路由 / 线协议运行时只创建一次）；\
             请重启客户端使停用生效"
                .to_string(),
        );
    }
    let changed = virtual_net_restart_fields(startup, next);
    if changed.is_empty() {
        return None;
    }
    Some(format!(
        "VirtualNet 配置字段 [{}] 在启动时固化，热重载不会重建 TUN / 路由 / 线协议运行时；\
         请重启客户端使新值生效，或将这些字段改回启动时的值",
        changed.join("、")
    ))
}

/// 应用一份已通过校验的新配置到运行态（纯内存操作，不碰网络；测试可直接调）。
///
/// 返回 `(outcome, restart_session, restart_visitors)` 中的 outcome 里带两个
/// `restart_*` 标记；main 据 `ReloadOutcome::restart_*` 决定是否重建会话 / 任务。
fn apply_loaded_config(
    new_cfg: &ClientConfig,
    proxies: &ProxyTable,
    health: &std::sync::Arc<health::Monitor>,
    store: &std::sync::Arc<store::Store>,
    current_visitors: &mut Vec<VisitorConfig>,
    hub: Option<&std::sync::Arc<web::Hub>>,
) -> Result<ReloadOutcome, ReloadError> {
    let current = proxies.snapshot_with_origin();
    let desired = desired_proxies(new_cfg, &current, store);
    let new_visitors = effective_visitors_with_store(new_cfg, store);
    let plan = plan_reload(&current, &desired, current_visitors, &new_visitors);

    let mut outcome = ReloadOutcome {
        added: plan.added.clone(),
        removed: plan.removed.clone(),
        changed: plan.changed.clone(),
        unchanged: plan.unchanged.clone(),
        visitors_added: plan.visitors_added.clone(),
        visitors_removed: plan.visitors_removed.clone(),
        visitors_changed: plan.visitors_changed.clone(),
        restart_session: plan.proxies_changed(),
        restart_visitors: plan.visitors_changed(),
        ..Default::default()
    };

    if outcome.is_noop() {
        debug_assert!(plan.is_noop());
        // 配置文本没变不代表证书文件没变：同大小 / 同 mtime 的轮换只有靠这次
        // 强制内容重读才能发现。必须在早退之前做，否则 reload 就变成空操作。
        refresh_bridge_certificates(&desired, hub);
        outcome.message = "配置未变化，无需重载".to_string();
        debug!(path = %config_path_display(), "reload 未发现代理 / visitor 变化");
        return Ok(outcome);
    }

    let desired_map: std::collections::HashMap<&str, (&ProxyConfig, ProxyOrigin)> = desired
        .iter()
        .map(|(p, o)| (p.name.as_str(), (p, *o)))
        .collect();

    // 先删被移除的，再覆盖 / 新增。表操作本身是原子的（ProxyTable 内部锁），
    // 健康状态要跟着代理生命周期走：删除清掉探测任务与状态，新增 / 修改重置
    // 为“未知 ⇒ 健康”（与面板新增路径一致），未变化的条目一概不动。
    for name in &plan.removed {
        proxies.remove(name);
        health.remove(name);
        if let Some(h) = hub {
            h.forget_proxy(name);
        }
    }
    for name in plan.added.iter().chain(plan.changed.iter()) {
        let Some((p, origin)) = desired_map.get(name.as_str()).copied() else {
            return Err(ReloadError::apply(format!(
                "内部错误：reload 计划里的代理 [{name}] 不在目标配置中"
            )));
        };
        match origin {
            ProxyOrigin::Config => {
                proxies.insert_config(p.clone());
            }
            ProxyOrigin::Dynamic => {
                // `insert` 对已存在条目保留原来源；新增动态条目默认 Dynamic。
                proxies.insert(p.clone());
            }
        }
        health.reset(p);
        if let Some(h) = hub {
            h.forget_proxy(name);
        }
    }

    if plan.visitors_changed() {
        *current_visitors = new_visitors;
    }

    // 代理集合应用完后刷新证书：新增 / 修改 / 未变化的 https2* 与 tls2raw
    // 都重新按文件内容核对一遍（已建立连接仍持有旧的 ServerConfig，不受影响）。
    refresh_bridge_certificates(&desired, hub);
    outcome.message = format_reload_summary(&outcome);
    Ok(outcome)
}

fn format_reload_summary(o: &ReloadOutcome) -> String {
    let mut parts = Vec::new();
    if !o.added.is_empty() {
        parts.push(format!("新增代理 {:?}", o.added));
    }
    if !o.changed.is_empty() {
        parts.push(format!("修改代理 {:?}", o.changed));
    }
    if !o.removed.is_empty() {
        parts.push(format!("删除代理 {:?}", o.removed));
    }
    if !o.visitors_added.is_empty()
        || !o.visitors_changed.is_empty()
        || !o.visitors_removed.is_empty()
    {
        parts.push(format!(
            "访客 新增{:?} 修改{:?} 删除{:?}",
            o.visitors_added, o.visitors_changed, o.visitors_removed
        ));
    }
    if parts.is_empty() {
        return "配置已重载（无实际变化）".to_string();
    }
    let tail = if o.restart_session {
        "；控制会话将重建以应用代理变化"
    } else {
        ""
    };
    format!("配置已热重载：{}{}", parts.join("；"), tail)
}

/// main 侧处理一条 reload 请求时需要的运行态引用。
pub struct ReloadApplyCtx<'a> {
    /// 启动时的配置（全局参数保持这份；只从中取 VNet 运行时是否启用）。
    pub cfg: &'a std::sync::Arc<ClientConfig>,
    pub proxies: &'a ProxyTable,
    pub health: &'a std::sync::Arc<health::Monitor>,
    pub store: &'a std::sync::Arc<store::Store>,
    /// 当前生效的 visitor 配置列表（main 持有并在成功后替换）。
    pub current_visitors: &'a mut Vec<VisitorConfig>,
    pub hub: Option<&'a std::sync::Arc<web::Hub>>,
}

/// 一条 reload 请求的处置结果（给 main 决定是否重启任务）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReloadDisposition {
    pub restart_session: bool,
    pub restart_visitors: bool,
}

/// 处理一条 reload 请求：读盘 → 校验 → diff → 应用到共享运行态 → 回执。
///
/// 不负责 abort/重启会话（由 main 据返回值执行）；调用前 main 已确保：
/// 成功返回 `restart_session=true` 时旧会话仍在运行（随后会被 abort）。
pub async fn handle_request(req: ReloadRequest, ctx: ReloadApplyCtx<'_>) -> ReloadDisposition {
    let ReloadRequest { strict, reply } = req;
    if !strict {
        debug!("reload: strictConfig=false（忽略未知字段）");
    }

    let Some((path, allow_unsafe, _)) = admin_snapshot() else {
        let err = ReloadError::unavailable("客户端管理状态未初始化（reload 不可用）");
        let _ = reply.send(Err(err));
        return ReloadDisposition::default();
    };
    let vnet_runtime = ctx.cfg.virtual_net.is_enabled();

    let loaded = tokio::task::spawn_blocking(move || {
        load_and_validate(&path, &allow_unsafe, vnet_runtime, strict)
    })
    .await;
    let new_cfg = match loaded {
        Ok(Ok(cfg)) => cfg,
        Ok(Err(e)) => {
            warn!("热重载被拒：{e}");
            let _ = reply.send(Err(e));
            return ReloadDisposition::default();
        }
        Err(e) => {
            let err = ReloadError::apply(format!("读取配置任务异常结束：{e}"));
            warn!("热重载失败：{err}");
            let _ = reply.send(Err(err));
            return ReloadDisposition::default();
        }
    };

    // VirtualNet 的 TUN、路由与线协议运行时只在启动时创建一次。reload 既不重建
    // 也不更新它们，所以不是把新文件原样写回就能生效：address / mtu / mode 等任何
    // 字段变化（或停用）都明确拒绝并提示重启，避免回成功但仍旧使用旧 TUN。
    if let Some(message) =
        virtual_net_reload_restart_message(&ctx.cfg.virtual_net, &new_cfg.virtual_net)
    {
        let err = ReloadError::invalid_argument(message);
        warn!("热重载被拒：{err}");
        let _ = reply.send(Err(err));
        return ReloadDisposition::default();
    }

    match apply_loaded_config(
        &new_cfg,
        ctx.proxies,
        ctx.health,
        ctx.store,
        ctx.current_visitors,
        ctx.hub,
    ) {
        Ok(outcome) => {
            let disposition = ReloadDisposition {
                restart_session: outcome.restart_session,
                restart_visitors: outcome.restart_visitors,
            };
            if outcome.restart_visitors {
                set_current_visitors((*ctx.current_visitors).clone());
            }
            if outcome.restart_session {
                info!(added = ?outcome.added, changed = ?outcome.changed, removed = ?outcome.removed, "配置热重载已应用（代理集合变化，将重建控制会话）");
            } else if outcome.restart_visitors {
                info!(
                    added = ?outcome.visitors_added,
                    changed = ?outcome.visitors_changed,
                    removed = ?outcome.visitors_removed,
                    "配置热重载已应用（仅 visitor 变化，重启 visitor 任务）"
                );
            } else {
                info!("配置热重载完成：配置未变化");
            }
            let _ = reply.send(Ok(outcome));
            disposition
        }
        Err(e) => {
            warn!("热重载应用失败：{e}");
            let _ = reply.send(Err(e));
            ReloadDisposition::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    /// 两个 reload 测试都会改写进程级 `ADMIN`，串行执行，避免并行测试互相清掉状态。
    static ADMIN_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    struct ResetAdmin;

    impl Drop for ResetAdmin {
        fn drop(&mut self) {
            *ADMIN.write().unwrap_or_else(|e| e.into_inner()) = None;
        }
    }

    fn proxy(name: &str) -> ProxyConfig {
        ProxyConfig {
            name: name.to_string(),
            proxy_type: "tcp".to_string(),
            local_addr: "127.0.0.1:8080".to_string(),
            remote_port: 6000,
            ..Default::default()
        }
    }

    fn visitor(name: &str) -> VisitorConfig {
        VisitorConfig {
            name: name.to_string(),
            visitor_type: "stcp".to_string(),
            server_name: "echo".to_string(),
            secret_key: "secret".to_string(),
            ..Default::default()
        }
    }

    fn entries(items: &[(&str, ProxyOrigin)]) -> Vec<(ProxyConfig, ProxyOrigin)> {
        items.iter().map(|(n, o)| (proxy(n), *o)).collect()
    }

    #[test]
    fn plan_reports_added_removed_changed_and_unchanged() {
        let old = entries(&[
            ("keep", ProxyOrigin::Config),
            ("edit", ProxyOrigin::Config),
            ("gone", ProxyOrigin::Config),
        ]);
        let mut edited = proxy("edit");
        edited.remote_port = 7001;
        let mut new = vec![
            (proxy("keep"), ProxyOrigin::Config),
            (edited, ProxyOrigin::Config),
            (proxy("fresh"), ProxyOrigin::Config),
        ];
        new.sort_by(|a, b| a.0.name.cmp(&b.0.name));

        let plan = plan_reload(&old, &new, &[], &[]);
        assert_eq!(plan.unchanged, vec!["keep"]);
        assert_eq!(plan.changed, vec!["edit"]);
        assert_eq!(plan.removed, vec!["gone"]);
        assert_eq!(plan.added, vec!["fresh"]);
        assert!(plan.proxies_changed());
        assert!(!plan.is_noop());
    }

    #[test]
    fn plan_treats_origin_change_as_changed() {
        let old = entries(&[("same", ProxyOrigin::Config)]);
        let new = entries(&[("same", ProxyOrigin::Dynamic)]);
        let plan = plan_reload(&old, &new, &[], &[]);
        assert_eq!(plan.changed, vec!["same"]);
        assert!(plan.unchanged.is_empty());
    }

    #[test]
    fn plan_reports_visitor_changes_independently() {
        let old = entries(&[("keep", ProxyOrigin::Config)]);
        let new = entries(&[("keep", ProxyOrigin::Config)]);
        let mut changed = visitor("edit");
        changed.secret_key = "new-secret".into();
        let plan = plan_reload(
            &old,
            &new,
            &[visitor("keep"), visitor("edit"), visitor("gone")],
            &[visitor("keep"), changed, visitor("fresh")],
        );
        assert!(!plan.proxies_changed());
        assert!(plan.visitors_changed());
        assert_eq!(plan.visitors_unchanged, vec!["keep"]);
        assert_eq!(plan.visitors_changed, vec!["edit"]);
        assert_eq!(plan.visitors_removed, vec!["gone"]);
        assert_eq!(plan.visitors_added, vec!["fresh"]);
        assert!(!plan.is_noop());
    }

    #[test]
    fn identical_config_is_noop() {
        let old = entries(&[("a", ProxyOrigin::Config), ("b", ProxyOrigin::Dynamic)]);
        let new = entries(&[("a", ProxyOrigin::Config), ("b", ProxyOrigin::Dynamic)]);
        let plan = plan_reload(&old, &new, &[visitor("v")], &[visitor("v")]);
        assert!(plan.is_noop());
        assert_eq!(plan.unchanged, vec!["a", "b"]);
        assert_eq!(plan.visitors_unchanged, vec!["v"]);
    }

    /// 官方 frpc 0.72.1 对同一条 tcp 代理的真实 `/api/proxy/demo/config` 响应
    /// （2026-12-18 本机 frps+frpc 探针原样）。
    #[test]
    fn proxy_definition_matches_official_tcp_probe() {
        let mut p = proxy("demo");
        p.local_addr = "127.0.0.1:22".into();
        p.remote_port = 17662;
        let got = proxy_definition_json(&p);
        let expected: serde_json::Value = serde_json::from_str(
            r#"{"name":"demo","type":"tcp","tcp":{"name":"demo","type":"tcp",
                "transport":{"bandwidthLimit":"","bandwidthLimitMode":"client"},
                "loadBalancer":{"group":""},
                "healthCheck":{"type":"","intervalSeconds":0},
                "localIP":"127.0.0.1","localPort":22,"plugin":null,"remotePort":17662}}"#,
        )
        .unwrap();
        assert_eq!(got, expected);
    }

    #[test]
    fn proxy_definition_maps_http_and_plugin_fields() {
        let mut p = proxy("web");
        p.proxy_type = "http".into();
        p.local_addr = "[::1]:8080".into();
        p.custom_domains = vec!["example.com".into()];
        p.http_user = "u".into();
        p.http_pwd = "p".into();
        p.route_by_http_user = "u".into();
        p.bandwidth_limit = "4KB".into();
        p.use_encryption = true;
        let v = proxy_definition_json(&p);
        assert_eq!(v["name"], "web");
        assert_eq!(v["type"], "http");
        assert_eq!(v["http"]["localIP"], "::1");
        assert_eq!(v["http"]["localPort"], 8080);
        assert_eq!(
            v["http"]["customDomains"],
            serde_json::json!(["example.com"])
        );
        assert_eq!(v["http"]["httpPassword"], "p");
        assert_eq!(v["http"]["routeByHTTPUser"], "u");
        assert_eq!(v["http"]["transport"]["bandwidthLimit"], "4KB");
        assert_eq!(v["http"]["transport"]["useEncryption"], true);

        let mut plugin = proxy("static");
        plugin.plugin = "static_file".into();
        plugin.plugin_local_path = "/srv/www".into();
        plugin.plugin_strip_prefix = "/assets".into();
        let pv = proxy_definition_json(&plugin);
        assert_eq!(pv["tcp"]["plugin"]["type"], "static_file");
        assert_eq!(pv["tcp"]["plugin"]["localPath"], "/srv/www");
        assert_eq!(pv["tcp"]["plugin"]["stripPrefix"], "/assets");
    }

    #[test]
    fn strict_config_query_is_parsed_like_official_parse_bool() {
        assert!(parse_strict_config("strictConfig=true"));
        assert!(parse_strict_config("strictConfig=1"));
        assert!(parse_strict_config("strictConfig=TRUE"));
        assert!(parse_strict_config("a=1&strictConfig=t&b=2"));
        assert!(!parse_strict_config(""));
        assert!(!parse_strict_config("strictConfig=false"));
        assert!(!parse_strict_config("strictConfig="));
        assert!(!parse_strict_config("strictConfig=yes"));
        assert!(!parse_strict_config("strictconfig=true"));
        // percent-encoded `true`
        assert!(parse_strict_config("strictConfig=%74rue"));
        // 非法百分号编码不 panic
        assert!(!parse_strict_config("strictConfig=%zz"));
    }

    #[test]
    fn desired_proxies_keeps_dynamic_entries_and_applies_start() {
        let mut cfg = ClientConfig {
            start: vec!["cfg-a".into()],
            proxies: vec![proxy("cfg-a"), proxy("cfg-b")],
            ..ClientConfig::default()
        };
        let store = store::Store::from_config(&cfg).expect("store 构造");
        let current = entries(&[
            ("cfg-a", ProxyOrigin::Config),
            ("dyn-keep", ProxyOrigin::Dynamic),
        ]);
        let desired = desired_proxies(&cfg, &current, &store);
        let names: Vec<&str> = desired.iter().map(|(p, _)| p.name.as_str()).collect();
        // cfg-b 不在 start 里；dyn-keep 也不在 start 里 → 只剩 cfg-a。
        assert_eq!(names, vec!["cfg-a"]);

        cfg.start.clear();
        let desired = desired_proxies(&cfg, &current, &store);
        let names: Vec<&str> = desired.iter().map(|(p, _)| p.name.as_str()).collect();
        assert_eq!(names, vec!["cfg-a", "cfg-b", "dyn-keep"]);
        assert_eq!(
            desired
                .iter()
                .find(|(p, _)| p.name == "dyn-keep")
                .map(|(_, o)| *o),
            Some(ProxyOrigin::Dynamic),
            "动态来源在 reload 后仍必须是 Dynamic（远程面板还能删）"
        );
    }

    #[test]
    fn desired_proxies_respects_start_and_enabled_for_visitors() {
        let mut disabled = visitor("v-disabled");
        disabled.enabled = Some(false);
        let mut cfg = ClientConfig {
            start: vec!["v-keep".into()],
            visitors: vec![visitor("v-keep"), visitor("v-other"), disabled],
            ..ClientConfig::default()
        };
        let eff: Vec<String> = effective_visitors(&cfg)
            .into_iter()
            .map(|v| v.name)
            .collect();
        assert_eq!(eff, vec!["v-keep"]);

        cfg.start.clear();
        let eff: Vec<String> = effective_visitors(&cfg)
            .into_iter()
            .map(|v| v.name)
            .collect();
        assert_eq!(eff, vec!["v-keep", "v-other"]);
    }

    /// Round 28：store 文件现在也持久化官方 visitors；reload 必须和代理一样
    /// 把 store 里的动态访客并进当前 visitor 列表（否则一次 `/api/reload`
    /// 就会把 store 恢复的访客停掉），同名时配置优先，合并后再套 start/enabled。
    #[test]
    fn effective_visitors_with_store_merges_store_and_config_wins() {
        let dir =
            std::env::temp_dir().join(format!("nfrp-reload-store-visitors-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut cfg = ClientConfig::default();
        cfg.store.path = dir.join("store.json").display().to_string();
        let store = store::Store::from_config(&cfg).unwrap();

        let mut shared_cfg = visitor("shared");
        shared_cfg.secret_key = "from-config".into();
        cfg.visitors = vec![shared_cfg];

        let mut shared_store = visitor("shared");
        shared_store.bind_port = 19001;
        shared_store.secret_key = "from-store".into();
        let mut only_store = visitor("only-store");
        only_store.bind_port = 19002;
        let mut disabled = visitor("disabled-store");
        disabled.bind_port = 19003;
        disabled.enabled = Some(false);
        store.put_visitor_local(&shared_store).unwrap();
        store.put_visitor_local(&only_store).unwrap();
        store.put_visitor_local(&disabled).unwrap();

        let eff = effective_visitors_with_store(&cfg, &store);
        let names: Vec<&str> = eff.iter().map(|v| v.name.as_str()).collect();
        assert_eq!(names, vec!["shared", "only-store"]);
        assert_eq!(eff[0].secret_key, "from-config", "同名时配置优先");
        assert_eq!(eff[1].bind_port, 19002, "store 独有的访客要恢复");

        cfg.start = vec!["only-store".into()];
        let eff = effective_visitors_with_store(&cfg, &store);
        let names: Vec<&str> = eff.iter().map(|v| v.name.as_str()).collect();
        assert_eq!(
            names,
            vec!["only-store"],
            "start 白名单对 store visitor 同样生效"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn apply_loaded_config_updates_table_and_preserves_unchanged_proxy() {
        let old_cfg = ClientConfig::default();
        let old_store = Arc::new(store::Store::from_config(&old_cfg).unwrap());
        let health = health::Monitor::detached();
        let table = ProxyTable::from_iter([proxy("keep"), proxy("edit"), proxy("gone")]);
        // 给 keep 一个限流器，证明未变化条目原样保留（同一 Arc，不被重建）。
        let mut keep_limited = proxy("keep");
        keep_limited.bandwidth_limit = "4KB".into();
        table.insert_config(keep_limited.clone());
        let keep_limiter = table.bandwidth_limiter("keep");
        assert!(keep_limiter.is_some());

        let mut new_cfg = ClientConfig::default();
        let mut edited = proxy("edit");
        edited.remote_port = 7001;
        new_cfg.proxies = vec![keep_limited, edited, proxy("fresh")];
        let mut current_visitors = Vec::new();

        let outcome = apply_loaded_config(
            &new_cfg,
            &table,
            &health,
            &old_store,
            &mut current_visitors,
            None,
        )
        .expect("apply 应当成功");
        assert_eq!(outcome.added, vec!["fresh"]);
        assert_eq!(outcome.changed, vec!["edit"]);
        assert_eq!(outcome.removed, vec!["gone"]);
        assert_eq!(outcome.unchanged, vec!["keep"]);
        assert!(outcome.restart_session);
        assert!(!outcome.restart_visitors);

        let names: Vec<String> = table.list().into_iter().map(|p| p.name).collect();
        assert_eq!(names, vec!["edit", "fresh", "keep"]);
        assert_eq!(table.get("edit").unwrap().remote_port, 7001);
        assert_eq!(table.get("fresh").unwrap().name, "fresh");
        assert!(table.get("gone").is_none());
        assert_eq!(table.origin_of("fresh"), Some(ProxyOrigin::Config));
        assert_eq!(table.origin_of("keep"), Some(ProxyOrigin::Config));
        assert!(
            Arc::ptr_eq(
                &keep_limiter.unwrap(),
                &table.bandwidth_limiter("keep").unwrap()
            ),
            "未变化代理复用同一限流器 / 同一条目"
        );
        assert!(current_visitors.is_empty());
    }

    #[test]
    fn apply_loaded_config_restarts_visitors_without_touching_session() {
        let cfg = ClientConfig::default();
        let store = Arc::new(store::Store::from_config(&cfg).unwrap());
        let health = health::Monitor::detached();
        let table = ProxyTable::from_iter([proxy("keep")]);
        let mut current_visitors = vec![visitor("v1")];

        let mut changed_v1 = visitor("v1");
        changed_v1.secret_key = "changed".into();
        let mut v2 = visitor("v2");
        v2.bind_port = 12345;
        let new_cfg = ClientConfig {
            proxies: vec![proxy("keep")],
            visitors: vec![changed_v1, v2],
            ..ClientConfig::default()
        };

        let outcome = apply_loaded_config(
            &new_cfg,
            &table,
            &health,
            &store,
            &mut current_visitors,
            None,
        )
        .expect("apply 应当成功");
        assert!(!outcome.restart_session, "代理没变，不应重建控制会话");
        assert!(outcome.restart_visitors);
        assert_eq!(outcome.visitors_added, vec!["v2"]);
        assert!(outcome.visitors_removed.is_empty());
        assert_eq!(outcome.visitors_changed, vec!["v1"]);
        assert_eq!(
            current_visitors
                .iter()
                .map(|v| v.name.as_str())
                .collect::<Vec<_>>(),
            vec!["v1", "v2"]
        );
    }

    /// 生成同一私钥签发、PEM 字节长度相同的两张自签证书（serial 不同）。
    fn same_size_cert_pair() -> (String, String, String) {
        let key = rcgen::KeyPair::generate().unwrap();
        let make = |serial: u8| {
            let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
            params.serial_number = Some(rcgen::SerialNumber::from_slice(&[serial; 8]));
            params.self_signed(&key).unwrap().pem()
        };
        let c1 = make(1);
        let c2 = make(2);
        let target = c1.len().max(c2.len());
        let pad = |mut pem: String| {
            while pem.len() < target {
                pem.push('\n');
            }
            pem
        };
        (pad(c1), pad(c2), key.serialize_pem())
    }

    fn restore_mtime(path: &std::path::Path, modified: std::time::SystemTime) {
        let f = std::fs::OpenOptions::new()
            .write(true)
            .open(path)
            .expect("打开证书文件以恢复 mtime");
        f.set_times(std::fs::FileTimes::new().set_modified(modified))
            .expect("恢复证书文件 mtime");
    }

    fn plugin_tls_arc(p: &ProxyConfig) -> Arc<rustls::ServerConfig> {
        match crate::plugin::Plugin::from_proxy(p)
            .expect("配了插件就要有结果")
            .expect("桥接插件应可构造")
        {
            crate::plugin::Plugin::Bridge(b) => b.inbound_tls().expect("入站 TLS 配置").clone(),
            _ => panic!("应构造出 Bridge 插件"),
        }
    }

    /// Round 27 P1：代理配置文本完全不变时，reload 仍必须按内容重读证书（官方
    /// 对未变化 https2 插件调 `Reload()`）。同时验证坏证书不会被 reload 拒绝，
    /// 旧证书继续生效，错误进入代理状态；恢复合法内容后错误清掉。
    #[test]
    fn reload_refreshes_same_stamp_cert_and_exposes_invalid_cert_in_proxy_status() {
        use std::time::{SystemTime, UNIX_EPOCH};

        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("nfrp-reload-cert-{}-{unique}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let crt = dir.join("crt.pem");
        let key = dir.join("key.pem");
        let (c1, c2, key_pem) = same_size_cert_pair();
        std::fs::write(&crt, &c1).unwrap();
        std::fs::write(&key, &key_pem).unwrap();
        let old_mtime = std::fs::metadata(&crt).unwrap().modified().unwrap();

        let proxy = ProxyConfig {
            name: format!("reload-cert-{unique}"),
            proxy_type: "https".into(),
            plugin: "https2http".into(),
            plugin_local_addr: "127.0.0.1:1".into(),
            plugin_crt_path: crt.to_string_lossy().into_owned(),
            plugin_key_path: key.to_string_lossy().into_owned(),
            ..Default::default()
        };
        let cfg = ClientConfig {
            proxies: vec![proxy.clone()],
            ..ClientConfig::default()
        };
        let store = Arc::new(store::Store::from_config(&cfg).unwrap());
        let health = health::Monitor::detached();
        let table = ProxyTable::from_iter([proxy.clone()]);
        let (_tx, rx) = tokio::sync::watch::channel(None);
        let hub = web::Hub::new(
            Arc::new(cfg.clone()),
            table.clone(),
            store.clone(),
            health.clone(),
            rx,
        );

        let first_tls = plugin_tls_arc(&proxy);
        let mut visitors = Vec::new();

        // 1) cert1 -> cert2：同大小、恢复原 mtime（旧 mtime+size 缓存会命中旧条目）。
        std::fs::write(&crt, &c2).unwrap();
        assert_eq!(std::fs::read(&crt).unwrap().len(), c1.len());
        restore_mtime(&crt, old_mtime);
        let outcome = apply_loaded_config(&cfg, &table, &health, &store, &mut visitors, Some(&hub))
            .expect("配置未变时 reload 也应成功");
        assert_eq!(outcome.unchanged, vec![proxy.name.clone()]);
        assert!(!outcome.restart_session, "仅证书轮换不应重建控制会话");
        assert!(!outcome.restart_visitors);
        assert_eq!(
            hub.plugin_reload_error(&proxy.name),
            None,
            "合法轮换后不应有证书错误"
        );
        let after_swap = plugin_tls_arc(&proxy);
        assert!(
            !Arc::ptr_eq(&first_tls, &after_swap),
            "同大小同 mtime 的证书轮换后必须用新的 TLS 配置"
        );

        // 2) 坏证书：reload 仍成功（不返回 Err），旧证书继续生效，错误进状态。
        let mut invalid = b"not a certificate\n".to_vec();
        invalid.resize(c1.len(), b'\n');
        std::fs::write(&crt, &invalid).unwrap();
        restore_mtime(&crt, old_mtime);
        let outcome = apply_loaded_config(&cfg, &table, &health, &store, &mut visitors, Some(&hub))
            .expect("坏证书不应让 reload 失败（官方仍返回成功）");
        assert!(outcome.is_noop());
        let err = hub
            .plugin_reload_error(&proxy.name)
            .expect("坏证书必须写进代理状态");
        assert!(
            err.contains("reload plugin https2http") && err.contains("PEM"),
            "状态错误要像官方一样带 reload plugin 与解析原因：{err}"
        );
        assert!(
            Arc::ptr_eq(&after_swap, &plugin_tls_arc(&proxy)),
            "坏证书时必须继续使用上一次成功的 TLS 配置"
        );

        // 3) 恢复 cert2：错误清掉；内容与上次成功加载一致 ⇒ 复用原 ServerConfig。
        std::fs::write(&crt, &c2).unwrap();
        restore_mtime(&crt, old_mtime);
        let _ = apply_loaded_config(&cfg, &table, &health, &store, &mut visitors, Some(&hub))
            .expect("恢复合法证书后 reload 应成功");
        assert_eq!(
            hub.plugin_reload_error(&proxy.name),
            None,
            "恢复合法内容后必须清掉证书错误"
        );
        assert!(
            Arc::ptr_eq(&after_swap, &plugin_tls_arc(&proxy)),
            "内容未变应复用旧 ServerConfig（保留 session ticket 密钥）"
        );

        let _ = std::fs::remove_file(&crt);
        let _ = std::fs::remove_file(&key);
        let _ = std::fs::remove_dir(&dir);
    }

    /// 全局 AdminState 的读/写 + reload 通道回环（不碰网络）。
    #[tokio::test]
    async fn admin_state_roundtrip_and_reload_channel() {
        let _admin_guard = ADMIN_TEST_LOCK.lock().await;
        let _reset_admin = ResetAdmin;
        let dir = std::env::temp_dir().join(format!(
            "nfrp-reload-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("client.toml");
        std::fs::write(&path, "serverAddr = \"127.0.0.1\"\n").unwrap();

        let (handle, mut rx) = channel();
        let initial_visitors = vec![visitor("v0")];
        install(path.clone(), Vec::new(), initial_visitors, handle.clone());
        assert_eq!(config_path_display(), path.display().to_string());
        assert_eq!(
            current_visitors()
                .into_iter()
                .map(|v| v.name)
                .collect::<Vec<_>>(),
            vec!["v0"]
        );
        assert_eq!(read_config_text().unwrap(), "serverAddr = \"127.0.0.1\"\n");

        write_config_text("serverAddr = \"127.0.0.2\"\n").unwrap();
        assert_eq!(read_config_text().unwrap(), "serverAddr = \"127.0.0.2\"\n");
        assert!(matches!(
            write_config_text("").unwrap_err().kind(),
            ReloadErrorKind::InvalidArgument
        ));
        assert_eq!(write_config_text("").unwrap_err().http_status(), 400);

        // 假 main：收一条请求并回 Ok；验证 reload() 能拿到结果。
        let task = tokio::spawn(async move {
            let req = rx.recv().await.expect("应当收到 reload 请求");
            let _ = req.reply.send(Ok(ReloadOutcome {
                message: "ok".into(),
                ..Default::default()
            }));
        });
        let out = reload(true).await.expect("reload 应成功");
        assert_eq!(out.message, "ok");
        task.await.unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn virtual_net_restart_fields_compare_all_runtime_fields() {
        let base = VirtualNetConfig {
            address: "100.86.1.1/24".into(),
            ..Default::default()
        };
        assert!(virtual_net_restart_fields(&base, &base).is_empty());

        let mut mode = base.clone();
        mode.mode = "official".into();
        assert_eq!(virtual_net_restart_fields(&base, &mode), vec!["mode"]);

        // `mode` 留空与原生的 `"native"` 等价，不算变化；大小写也不应误报。
        let mut native_explicit = base.clone();
        native_explicit.mode = "native".into();
        assert!(virtual_net_restart_fields(&base, &native_explicit).is_empty());
        let mut official_upper = mode.clone();
        official_upper.mode = "OFFICIAL".into();
        assert!(virtual_net_restart_fields(&mode, &official_upper).is_empty());

        for (field, mutate) in [
            (
                "address",
                (|c: &mut VirtualNetConfig| c.address = "100.86.2.1/24".into())
                    as fn(&mut VirtualNetConfig),
            ),
            ("autoAssign", |c: &mut VirtualNetConfig| {
                c.auto_assign = true
            }),
            ("network", |c: &mut VirtualNetConfig| {
                c.network = "other".into()
            }),
            ("gateway", |c: &mut VirtualNetConfig| {
                c.gateway = "100.86.1.254".into()
            }),
            ("subnet", |c: &mut VirtualNetConfig| {
                c.subnet = "100.86.1.0/24".into()
            }),
            ("mtu", |c: &mut VirtualNetConfig| c.mtu = 1300),
            ("serverPort", |c: &mut VirtualNetConfig| {
                c.server_port = 7003
            }),
        ] {
            let mut next = base.clone();
            mutate(&mut next);
            assert_eq!(
                virtual_net_restart_fields(&base, &next),
                vec![field],
                "{field} 变化必须检出"
            );
        }

        // 同时改 address / mtu 时两个字段都要报出来。
        let mut both = base.clone();
        both.address = "100.86.2.1/24".into();
        both.mtu = 1300;
        assert_eq!(
            virtual_net_restart_fields(&base, &both),
            vec!["address", "mtu"]
        );
    }

    #[test]
    fn virtual_net_restart_message_covers_change_and_disable() {
        let startup = VirtualNetConfig {
            address: "100.86.1.1/24".into(),
            mode: "official".into(),
            ..Default::default()
        };
        assert!(virtual_net_reload_restart_message(&startup, &startup).is_none());

        let mut changed = startup.clone();
        changed.address = "100.86.1.2/24".into();
        changed.mtu = 1300;
        let message = virtual_net_reload_restart_message(&startup, &changed)
            .expect("address/mtu 变化必须被判为需要重启");
        assert!(message.contains("address、mtu"), "{message}");
        assert!(message.contains("重启"), "{message}");
        assert!(message.contains("TUN"), "{message}");

        let disabled = VirtualNetConfig::default();
        let message = virtual_net_reload_restart_message(&startup, &disabled)
            .expect("启动时启用后不能热停用");
        assert!(message.contains("不能停用"), "{message}");
        assert!(message.contains("重启"), "{message}");

        // 启动时没启用：preflight 的 runtime-enabled 检查负责拒绝新启用；
        // 这里不重复报，避免改变原有错误路径。
        assert!(virtual_net_reload_restart_message(&disabled, &startup).is_none());
    }

    /// 回归 R30-07：official 模式的 address / mtu 变化不能回成功却沿用旧 TUN。
    #[tokio::test]
    async fn reload_rejects_official_virtual_net_address_mtu_changes_until_restart() {
        let _admin_guard = ADMIN_TEST_LOCK.lock().await;
        let _reset_admin = ResetAdmin;
        let dir = std::env::temp_dir().join(format!(
            "nfrp-reload-vnet-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("client.toml");
        let config = |address: &str, mtu: u32| {
            format!(
                "serverAddr = \"127.0.0.1\"\n\
                 auth.token = \"test-token\"\n\
                 featureGates = {{ VirtualNet = true }}\n\
                 virtualNet.address = \"{address}\"\n\
                 virtualNet.mode = \"official\"\n\
                 virtualNet.mtu = {mtu}\n"
            )
        };
        std::fs::write(&path, config("100.86.1.1/24", 1400)).unwrap();
        let startup = Arc::new(
            nfrp_common::config::load_client_config(&path, true).expect("启动配置应可加载"),
        );

        let (handle, _rx) = channel();
        install(path.clone(), Vec::new(), Vec::new(), handle);
        let table = ProxyTable::from_iter(std::iter::empty::<ProxyConfig>());
        let store = Arc::new(store::Store::from_config(&startup).unwrap());
        let health = health::Monitor::detached();
        let mut current_visitors = Vec::new();

        // 同一 mode，只改 address + mtu：旧实现会回成功并保留旧 TUN。
        std::fs::write(&path, config("100.86.1.2/24", 1300)).unwrap();
        let (reply, reply_rx) = oneshot::channel();
        let disposition = handle_request(
            ReloadRequest {
                strict: true,
                reply,
            },
            ReloadApplyCtx {
                cfg: &startup,
                proxies: &table,
                health: &health,
                store: &store,
                current_visitors: &mut current_visitors,
                hub: None,
            },
        )
        .await;
        assert_eq!(disposition, ReloadDisposition::default());
        let err = reply_rx
            .await
            .expect("handle_request 应回复")
            .expect_err("address/mtu 变化必须拒绝，不能回成功沿用旧 TUN");
        assert_eq!(err.kind(), ReloadErrorKind::InvalidArgument);
        assert!(err.message().contains("address、mtu"), "{err}");
        assert!(err.message().contains("重启"), "{err}");
        assert!(current_visitors.is_empty());

        // 把字段改回启动值后，同一份配置的 reload 必须恢复正常（不误伤普通
        // 无变化 reload / 仅 proxies/visitors 变化的热重载路径）。
        std::fs::write(&path, config("100.86.1.1/24", 1400)).unwrap();
        let (reply_ok, reply_ok_rx) = oneshot::channel();
        let disposition = handle_request(
            ReloadRequest {
                strict: true,
                reply: reply_ok,
            },
            ReloadApplyCtx {
                cfg: &startup,
                proxies: &table,
                health: &health,
                store: &store,
                current_visitors: &mut current_visitors,
                hub: None,
            },
        )
        .await;
        assert_eq!(disposition, ReloadDisposition::default());
        let outcome = reply_ok_rx
            .await
            .expect("handle_request 应回复")
            .expect("字段与启动值一致时 reload 必须成功");
        assert!(!outcome.restart_session && !outcome.restart_visitors);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
