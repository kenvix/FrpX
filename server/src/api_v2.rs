//! 面板 API v2：版本化路径 + 统一错误信封 + 分页。
//!
//! # 为什么要另起一套
//!
//! v1 的接口是"能用就行"的产物，用久了会疼在三个地方：
//!
//! 1. **路径不带版本**。`/api/status` 里想改个字段名，所有写好的脚本
//!    当天全挂。有了 `/api/v2/` 前缀，就能"v2 加字段、v1 永远保持原样"。
//! 2. **错误格式是散的**。成功回 `{"ok":true,...}`、失败回
//!    `{"ok":false,"error":"人话"}`，客户端得写两套判断；而且错误里只有
//!    文案没有**机器可读的错误码**，脚本没法分支，文案一改就全崩。
//!    现在失败一律 `{"error":{"code","message","details"}}`。
//! 3. **列表不分页**。`/api/status` 一次性把全部客户端塞进一个 JSON，
//!    几千个客户端时面板直接卡死。v2 的列表接口一律 `page` / `page_size`，
//!    并在 `pagination` 里回总条数与总页数。
//!
//! # 硬约束：v1 一个字节都不改
//!
//! 老面板页面、老脚本、Prometheus 抓取全都继续照常工作。v2 只做加法，
//! 所以 [`route`] 对任何非 `/api/v2/` 的路径都返回 `None`，由 v1 的
//! 老代码去处理。

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use nfrp_common::config::{ProxyConfig, ServerConfig};

use crate::{
    admin,
    audit::AuditFilter,
    observability::encode_json,
    registry::{PortProtocol, Registry},
    vhost::VhostKind,
};

/// 所有 v2 路径的前缀。
pub const PREFIX: &str = "/api/v2";

/// 响应顶层回显的 API 版本号。
const API_VERSION: &str = "v2";

/// 单页默认条数。
pub const DEFAULT_PAGE_SIZE: usize = 20;

/// 单页条数上限。
///
/// 设上限是**为了保护服务端**：`?page_size=100000000` 这种请求会让
/// 我们先把全部记录 clone 进一个 Vec 再截断，等于给对方一个免费的
/// 内存放大器。500 对任何面板页面都够用。
pub const MAX_PAGE_SIZE: usize = 500;

/// 机器可读的错误码。
///
/// 这些字符串是**接口契约的一部分**，客户端会拿它们做分支，
/// 因此不能随手改；要改就得开 v3。
pub mod code {
    /// 请求本身有问题（缺字段、类型不对、分页参数非法）。
    pub const BAD_REQUEST: &str = "bad_request";
    /// 资源不存在（比如要操作的客户端不在线）。
    pub const NOT_FOUND: &str = "not_found";
    /// 路径存在，但用的 HTTP 方法不对。
    pub const METHOD_NOT_ALLOWED: &str = "method_not_allowed";
    /// 请求合法，但操作没能完成（客户端拒绝、超时…）。
    pub const ADMIN_FAILED: &str = "admin_failed";
    /// 服务端内部问题。
    pub const INTERNAL: &str = "internal";
}

/// 一次 v2 请求的响应。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub body: String,
}

impl Response {
    fn json(status: u16, body: String) -> Self {
        Self { status, body }
    }
}

/// v2 的错误类型。::to_json 产出的就是统一信封。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiError {
    pub status: u16,
    pub code: &'static str,
    pub message: String,
    pub details: Option<serde_json::Value>,
}

impl ApiError {
    fn new(status: u16, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            details: None,
        }
    }

    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(400, code::BAD_REQUEST, message)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(404, code::NOT_FOUND, message)
    }

    pub fn method_not_allowed(message: impl Into<String>) -> Self {
        Self::new(405, code::METHOD_NOT_ALLOWED, message)
    }

    /// 管理操作没做成：请求没错，是**下游**（客户端）不配合。
    ///
    /// 用 502 而不是 400 是要让调用方能一眼区分"我发错了"和
    /// "对端没干成"—— 前者重试没用，后者值得重试。
    pub fn admin_failed(message: impl Into<String>) -> Self {
        Self::new(502, code::ADMIN_FAILED, message)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(500, code::INTERNAL, message)
    }

    pub fn with_details(mut self, details: serde_json::Value) -> Self {
        self.details = Some(details);
        self
    }

    /// 统一错误信封。
    fn to_json(&self) -> String {
        let mut err = serde_json::json!({
            "code": self.code,
            "message": self.message,
        });
        if let Some(d) = &self.details {
            err["details"] = d.clone();
        }
        serde_json::json!({ "api": API_VERSION, "error": err }).to_string()
    }

    /// 按 `detailedErrorsToClient` 决定是否脱敏。
    ///
    /// * `detailed_errors_to_client = true`（默认，与官方一致）⇒ **逐字不变**
    ///   （仍走 [`Self::to_json`]）；
    /// * `false` ⇒ 只回**状态码 + 错误码**，`message` 换成一句通用文案，
    ///   `details` 整个去掉。
    ///
    /// # 为什么保留错误码
    ///
    /// 错误码（`bad_request` / `not_found` / `admin_failed` …）是**调用方编程用**的，
    /// 不含任何租户信息；去掉它会让关掉详细错误的部署完全无法自动化。
    /// 真正需要脱敏的是 `message` 与 `details` —— 它们才含
    /// "域名已被代理 alice.web 占用"这类**别人的代理名**。
    fn to_json_redacted(&self, cfg: &ServerConfig) -> String {
        if cfg.detailed_errors_to_client {
            return self.to_json();
        }
        serde_json::json!({
            "api": API_VERSION,
            "error": {
                "code": self.code,
                "message": "request failed（detailedErrorsToClient = false，详情见服务端日志）",
            }
        })
        .to_string()
    }
}

/// 解析后的 query string。
pub type Query = BTreeMap<String, String>;

/// 分页参数。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Page {
    /// 从 **1** 开始（不是 0）—— 面板 URL 上写 `?page=0` 会让人以为出错。
    pub page: usize,
    pub size: usize,
}

impl Default for Page {
    fn default() -> Self {
        Self {
            page: 1,
            size: DEFAULT_PAGE_SIZE,
        }
    }
}

impl Page {
    pub fn offset(&self) -> usize {
        self.page.saturating_sub(1).saturating_mul(self.size)
    }

    /// 总页数。空集合也算 1 页（`total_pages: 0` 会让前端的分页器算出 0/0）。
    pub fn total_pages(&self, total: usize) -> usize {
        if self.size == 0 {
            return 1;
        }
        total.div_ceil(self.size).max(1)
    }

    /// 从 query 解析。
    ///
    /// 非法值**直接报错**而不是悄悄退回默认值：面板上写错 `page_size=abc`
    /// 却拿到"看起来正常"的第一页，用户会以为自己翻页成功了。
    pub fn from_query(q: &Query) -> Result<Self, ApiError> {
        let mut p = Self::default();
        if let Some(v) = q.get("page") {
            let t = v.trim();
            if !t.is_empty() {
                let n: usize = t
                    .parse()
                    .map_err(|_| ApiError::bad_request(format!("page 必须是正整数，收到 {t:?}")))?;
                if n == 0 {
                    return Err(ApiError::bad_request("page 从 1 开始"));
                }
                p.page = n;
            }
        }
        // 两种写法都收：下划线是 URL 惯例，驼峰是前端习惯
        if let Some(v) = q.get("page_size").or_else(|| q.get("pageSize")) {
            let t = v.trim();
            if !t.is_empty() {
                let n: usize = t.parse().map_err(|_| {
                    ApiError::bad_request(format!("page_size 必须是正整数，收到 {t:?}"))
                })?;
                if n == 0 {
                    return Err(ApiError::bad_request("page_size 必须大于 0"));
                }
                if n > MAX_PAGE_SIZE {
                    return Err(ApiError::bad_request(format!(
                        "page_size 最大 {MAX_PAGE_SIZE}，收到 {n}"
                    )));
                }
                p.size = n;
            }
        }
        Ok(p)
    }
}

/// 把 `a=1&b=2` 拆成键值对（键与值都做百分号解码）。
///
/// 实现放在 `common::http1` 里，客户端的管理面板用同一份 ——
/// 解析规则各写一遍，迟早会在"`+` 算不算空格"这种细节上漂移。
pub fn parse_query(raw: &str) -> Query {
    nfrp_common::http1::parse_query(raw)
}

/// 只接受 GET 的路径。
const GET_PATHS: &[&str] = &[
    "/version",
    "/status",
    "/clients",
    "/proxies",
    "/visitors",
    "/ports",
    "/audit",
    // 官方 frp v0.72.1 管理 API（见本文件末尾「官方管理 API 兼容层」）
    "/users",
    "/system/info",
];

/// 只接受 POST 的路径（写操作）。
const POST_PATHS: &[&str] = &[
    "/proxies/add",
    "/proxies/remove",
    "/clients/kick",
    "/system/prune",
];

/// 尝试按 v2 处理一条请求。
///
/// 返回 `None` 表示"这不是 v2 的路径"，调用方应当继续走 v1 的老分支 ——
/// 这正是"v1 零行为变化"的实现方式：v2 拦不到的请求一个字节都不碰。
pub async fn route(
    registry: &Arc<Registry>,
    cfg: &Arc<ServerConfig>,
    method: &str,
    path: &str,
    query: &str,
    body: &str,
) -> Option<Response> {
    // 静态路由段按 Go `r.URL.Path` 语义做一次百分号解码（`+` 保留为 `+`），
    // 因此 `/api/%63lients` 与 `/api/clients` 等价。v2 的单条路由用
    // `UseEncodedPath`（见 `official_v2_item_route`），必须看**原始**路径的
    // 参数段：`%2F` 不能提前变成 `/`，否则会被当成路径分隔符。
    let decoded_path = nfrp_common::http1::percent_decode_path(path);
    let rest = decoded_path.strip_prefix(PREFIX)?;
    let raw_path = path;
    let q = parse_query(query);
    Some(
        match dispatch(registry, cfg, method, rest, raw_path, &q, body).await {
            Ok(r) => r,
            // **走 `detailedErrorsToClient` 脱敏**。
            //
            // 原先这里直接回 `e.to_json()` —— 而 v2 的错误文案里含
            // **别的租户的代理名 / 客户端名 / 端口占用情况**
            // （如"域名 x 已被代理 alice.web 占用"）。
            //
            // 同一个错误在 `serve.rs` 的客户端路径上**套了** `cfg.error_to_client()`
            // （那里注释明确写着"详细错误里往往带着别人的代理名 / 端口占用"），
            // 而面板这条路径**没套** —— 又是"同一语义只加固了一半"。
            //
            // 只在 `detailed_errors_to_client = false` 时改变行为；
            //   默认（true，与官方一致）**逐字不变**。
            Err(e) => Response::json(e.status, e.to_json_redacted(cfg)),
        },
    )
}

async fn dispatch(
    registry: &Arc<Registry>,
    cfg: &Arc<ServerConfig>,
    method: &str,
    rest: &str,
    raw_path: &str,
    q: &Query,
    body: &str,
) -> Result<Response, ApiError> {
    let m = method.to_ascii_uppercase();
    let out = match (m.as_str(), rest) {
        // 官方 `/api/v2` 与 `/api/v2/` 未注册路由 ⇒ 404 纯文本（r30）；
        // `/api/v2/version` 仍是 NFRP 扩展，返回版本信封。
        ("GET", "/version") => Ok(version_response()),
        ("GET", "/status") => Ok(status_response(registry)),
        // `/clients` / `/proxies` 与官方 v0.72.1 的 v2 列表同路径：默认回
        // 官方 `{code,msg,data:{total,page,pageSize,items}}`，让不改参数的
        // 官方 SDK / dashboard 直接可用。NFRP 原生形状
        // (`{api,data,pagination}`) 仍可通过 `?format=nfrp` / `?envelope=nfrp`
        // 或任一原生参数（`all`、`page_size`、`client`）显式取得。
        ("GET", "/clients") if wants_native_envelope(q) => clients_response(registry, q),
        ("GET", "/proxies") if wants_native_envelope(q) => proxies_response(registry, q),
        ("GET", "/clients") => Ok(official_v2_clients_list(registry, q)),
        ("GET", "/proxies") => Ok(official_v2_proxies_list(registry, q)),
        ("GET", "/visitors") => visitors_response(registry, q),
        ("GET", "/ports") => ports_response(registry, q),
        ("GET", "/audit") => audit_response(registry, q),
        // 官方 frp v0.72.1 `/api/v2/*` 兼容路由。
        //
        // 这几条与 NFRP 自定义路由**不冲突**，直接返回官方 `{code,msg,data}`
        // 信封；与 NFRP 同路径的 `/clients`、`/proxies` 列表默认也走官方
        // 形状，原生形状用 `?format=nfrp` / `?all=1` 等显式选择。
        ("GET", "/users") => Ok(official_v2_users(registry, q)),
        ("GET", "/system/info") => Ok(official_v2_system_info(registry, cfg)),
        ("POST", "/system/prune") => Ok(official_v2_system_prune(registry, q)),
        ("POST", "/proxies/add") => add_proxy_response(registry, cfg, body).await,
        ("POST", "/proxies/remove") => remove_proxy_response(registry, body).await,
        ("POST", "/clients/kick") => kick_response(registry, body).await,
        _ => {
            // 官方的**单条**路由（`/api/v2/clients/{key}`、
            // `/api/v2/proxies/{name}`、`/api/v2/proxies/{name}/traffic`）
            // 与 NFRP 现有路径不冲突：NFRP 没有 GET 这个形状的同名路由，
            // 所以在这里直接接管。非 GET 不接管 —— `POST /api/v2/clients/kick`、
            // `POST /api/v2/proxies/add|remove` 仍是 NFRP 的写接口。
            // 这些路由在官方是 `UseEncodedPath` 子路由：匹配原始（编码后）
            // 路径，参数再用 `url.PathUnescape` 解码；静态前缀也不做解码。
            if let Some(raw_rest) = raw_path.strip_prefix(PREFIX) {
                if let Some(r) = official_v2_item_route(registry, m.as_str(), raw_rest) {
                    return Ok(r);
                }
            }
            // 路径对但方法不对，要给 405 而不是 404 ——
            // 前者能让调用方立刻发现自己漏了 POST，后者会被误当成"接口写错了"
            if GET_PATHS.contains(&rest) || POST_PATHS.contains(&rest) {
                // 官方 gorilla/mux 的 `Methods` 不匹配：405 + 空 body，无
                // Content-Type（不是 NFRP 的 JSON 信封）。r30 对齐。
                Ok(Response {
                    status: 405,
                    body: String::new(),
                })
            } else {
                // 官方 gorilla/mux 对未注册的 `/api/v2/*` 回 404 纯文本
                // `404 page not found\n`（不是 NFRP 的 JSON 信封）。r29 对齐。
                Ok(Response {
                    status: 404,
                    body: "404 page not found\n".to_string(),
                })
            }
        }
    };
    out
}

// ---------------------------------------------------------------------------
// 读接口
// ---------------------------------------------------------------------------

fn data_response(v: serde_json::Value) -> Response {
    Response::json(
        200,
        serde_json::json!({ "api": API_VERSION, "data": v }).to_string(),
    )
}

fn list_response(items: serde_json::Value, page: Page, total: usize) -> Response {
    Response::json(
        200,
        serde_json::json!({
            "api": API_VERSION,
            "data": items,
            "pagination": {
                "page": page.page,
                "page_size": page.size,
                "total": total,
                "total_pages": page.total_pages(total),
            }
        })
        .to_string(),
    )
}

fn version_response() -> Response {
    data_response(serde_json::json!({
        "api": API_VERSION,
        "server": env!("CARGO_PKG_VERSION"),
        // 本进程能说哪几代 frp 线协议。客户端据此决定要不要降级。
        "wire_protocols": ["v1", "v2"],
        "frp_wire_version": nfrp_common::frp::FRP_WIRE_VERSION,
    }))
}

fn status_response(registry: &Registry) -> Response {
    let snap = registry.metrics_snapshot();
    let clients = registry.clients();
    let proxy_count: usize = clients.iter().map(|c| c.proxies.len()).sum();
    let limits = registry.limits();
    // 指标是手写导出的（`encode_json`），这里转成 Value 嵌进 data 里，
    // 免得同一份指标写两遍序列化逻辑。
    let metrics = serde_json::from_str::<serde_json::Value>(&encode_json(&snap))
        .unwrap_or(serde_json::Value::Null);
    data_response(serde_json::json!({
        "metrics": metrics,
        "counts": {
            "clients": clients.len(),
            "clients_online": snap.clients_active,
            "proxies": proxy_count,
            "visitors": registry.visitors.list().len(),
            "reserved_ports": registry.reserved_port_bindings().len(),
        },
        "limits": {
            "max_clients": limits.max_clients,
            "max_total_conns": limits.max_total_conns,
            "max_conns_per_client": limits.max_conns_per_client,
        },
        "features": {
            "p2p": registry.p2p().is_some(),
            "vnet": registry.vnet_enabled(),
            "vhost": registry.vhosts().is_some(),
            "audit": registry.audit().is_enabled(),
        },
        "audit": {
            "enabled": registry.audit().is_enabled(),
            "buffered": registry.audit().len(),
            "total": registry.audit().total(),
        },
    }))
}

fn clients_response(registry: &Registry, q: &Query) -> Result<Response, ApiError> {
    // 不带过滤条件即全平台枚举 ⇒ 必须显式 ?all=1
    require_explicit_enumeration(q, "/api/v2/clients")?;
    let page = Page::from_query(q)?;
    let user = q.get("user").map(String::as_str).unwrap_or("");
    let needle = q
        .get("q")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    let mut all: Vec<serde_json::Value> = registry
        .clients()
        .into_iter()
        .filter(|c| user.is_empty() || c.user == user)
        .filter(|c| {
            needle.is_empty()
                || c.client_id.to_ascii_lowercase().contains(&needle)
                || c.run_id.to_ascii_lowercase().contains(&needle)
                || c.user.to_ascii_lowercase().contains(&needle)
        })
        .map(|c| {
            serde_json::json!({
                "run_id": c.run_id,
                "client_id": c.client_id,
                "user": c.user,
                "proxies": c.proxies.len(),
                "proxy_names": c.proxies,
                "backlog": c.backlog,
                "idle_work_conns": c.idle_work_conns,
                "managed": c.managed,
            })
        })
        .collect();

    // **必须排序**：注册表是 HashMap，迭代顺序每次都不一样。
    // 不排序的话第 1 页和第 2 页会随机重叠/漏掉条目 —— 分页会变成"看起来能翻"。
    all.sort_by(|a, b| a["run_id"].as_str().cmp(&b["run_id"].as_str()));

    let total = all.len();
    let page_items: Vec<serde_json::Value> = all
        .into_iter()
        .skip(page.offset())
        .take(page.size)
        .collect();
    Ok(list_response(
        serde_json::Value::Array(page_items),
        page,
        total,
    ))
}

/// **枚举门槛**：不带任何过滤条件时，必须显式写 `?all=1`
///
/// # 问题
///
/// `/clients`、`/proxies`、`/visitors`、`/ports`、`/audit` 原先在**不传 `user` 时返回全平台数据**：
///
/// ```text
/// .filter(|c| user.is_empty() || c.user == user)   // user 为空 ⇒ 全部放行
/// ```
///
/// 而 `run_id` / 代理名正是写接口（`POST /clients/kick`、`/proxies/remove`）
/// 的**主键** ⇒ **读接口直接喂出了写接口所需的全部标识**。
///
/// # 影响（诚实定位）
///
/// * 写接口仍受 `allow_manage`（RBAC）拦截 ⇒ **配了 `[[roles]]` 的部署下不构成越权**；
/// * 但**默认配置（无 roles）**下 `role_for` 对任何用户返回 `unrestricted`
///   ⇒ **面板凭据即等于全平台管理权**。
///
/// 另需明确：`api_v2` 挂在面板之下，**需要面板 Basic 凭据** ——
/// 它不是一个未认证接口。所以这不是"匿名可达"，而是
/// "面板凭据的权限边界比使用者以为的更宽"。
///
/// # 修法与其局限（如实说明）
///
/// 要求显式 `?all=1`：**不能阻止**持有面板凭据的人枚举，
/// 但能让"全量导出"成为一个**有意识的选择**而不是默认行为，
/// 也让审计日志 / 反向代理日志里能看出这是一次全量查询。
///
/// 根本解法是给面板引入**只读角色**（面板凭据 → 受限 scope），
///   那是一次接口与配置的扩展，不在本轮范围（已记进 SECURITY-FIXES-ROUND5.md）。
///
/// `/status` 与 `/version` **不适用**本门槛：它们只回聚合计数、
/// 不含任何租户标识。
fn require_explicit_enumeration(q: &Query, what: &str) -> Result<(), ApiError> {
    // 这些键任一非空都算"有过滤条件"（`kind`/`ok` 是 /audit 专有的）
    let has_filter = ["user", "client", "q", "kind", "ok"]
        .iter()
        .any(|k| q.get(*k).is_some_and(|v| !v.trim().is_empty()));
    if has_filter {
        return Ok(());
    }
    // `all=1` / `all=true` / `all=yes` 都认（大小写不敏感）
    let all = q
        .get("all")
        .map(|v| {
            let v = v.trim().to_ascii_lowercase();
            v == "1" || v == "true" || v == "yes"
        })
        .unwrap_or(false);
    if all {
        return Ok(());
    }
    Err(ApiError::bad_request(format!(
        "{what} 的全量枚举需要显式确认：请加过滤条件（?user= / ?client= / ?q=），\
         或显式写 ?all=1 表明你要导出全平台数据。\n\
         注意：面板凭据在全平台范围内有效，默认配置下没有租户隔离。"
    )))
}

fn proxies_response(registry: &Registry, q: &Query) -> Result<Response, ApiError> {
    // 全量枚举要显式确认
    require_explicit_enumeration(q, "/api/v2/proxies")?;
    let page = Page::from_query(q)?;
    let user = q.get("user").map(String::as_str).unwrap_or("");
    let client = q.get("client").map(String::as_str).unwrap_or("");
    let needle = q
        .get("q")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    // 代理名在注册表里是**线上全名**（带 `{user}.` 前缀），因为
    // 那正是服务端内部表的键。这里原样给出，需要配置里那个原始名的话
    // 由调用方自己剥前缀（`util::strip_user_prefix`）。
    let mut all: Vec<serde_json::Value> = Vec::new();
    for c in registry.clients() {
        if !user.is_empty() && c.user != user {
            continue;
        }
        if !client.is_empty() && c.run_id != client && c.client_id != client {
            continue;
        }
        for name in c.proxies {
            if !needle.is_empty() && !name.to_ascii_lowercase().contains(&needle) {
                continue;
            }
            all.push(serde_json::json!({
                "name": name,
                "user": c.user,
                "client_id": c.client_id,
                "run_id": c.run_id,
            }));
        }
    }
    all.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));

    let total = all.len();
    let page_items: Vec<serde_json::Value> = all
        .into_iter()
        .skip(page.offset())
        .take(page.size)
        .collect();
    Ok(list_response(
        serde_json::Value::Array(page_items),
        page,
        total,
    ))
}

fn visitors_response(registry: &Registry, q: &Query) -> Result<Response, ApiError> {
    // 全量枚举要显式确认
    require_explicit_enumeration(q, "/api/v2/visitors")?;
    let page = Page::from_query(q)?;
    let needle = q
        .get("q")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    let mut all: Vec<serde_json::Value> = registry
        .visitors
        .list()
        .into_iter()
        .filter(|v| needle.is_empty() || v.proxy_name.to_ascii_lowercase().contains(&needle))
        .map(|v| {
            serde_json::json!({
                "proxy_name": v.proxy_name,
                "type": v.proxy_type,
                "provider_user": v.provider_user,
                "client_id": v.client_id,
                "allow_users": v.allow_users,
            })
        })
        .collect();
    all.sort_by(|a, b| a["proxy_name"].as_str().cmp(&b["proxy_name"].as_str()));

    let total = all.len();
    let page_items: Vec<serde_json::Value> = all
        .into_iter()
        .skip(page.offset())
        .take(page.size)
        .collect();
    Ok(list_response(
        serde_json::Value::Array(page_items),
        page,
        total,
    ))
}

/// 一个端口后端所属的客户端身份，用于把 `backends` 与 `/clients`、`/proxies` 对齐。
#[derive(Debug, Clone, PartialEq, Eq)]
struct BackendOwner {
    client_id: String,
    run_id: String,
    user: String,
}

/// `/ports` 的单条后端记录。
///
/// `client_id` / `run_id` / `user` 允许为 `None`：无法唯一确认归属时宁可为
/// `null`，也不能把代理名或别的客户端 id 硬塞进来。
#[derive(Debug, Clone, PartialEq, Eq)]
struct PortBackend {
    proxy_name: String,
    client_id: Option<String>,
    run_id: Option<String>,
    user: Option<String>,
    load: usize,
}

/// 在线客户端的 `proxy_name -> 归属` 索引（同一 wire 名可能被多个客户端注册）。
fn proxy_owners(registry: &Registry) -> BTreeMap<String, Vec<BackendOwner>> {
    let mut owners: BTreeMap<String, Vec<BackendOwner>> = BTreeMap::new();
    for c in registry.clients() {
        for name in &c.proxies {
            owners.entry(name.clone()).or_default().push(BackendOwner {
                client_id: c.client_id.clone(),
                run_id: c.run_id.clone(),
                user: c.user.clone(),
            });
        }
    }
    owners
}

/// 解析一个端口组里各后端的真实客户端身份。
///
/// `backend_loads` 只回 `(proxy_name, load)`，真实 `client_id` 在端口组成员的
/// `ClientState` 上。正常情况下用 `clients()` 的 `proxy_name` 索引做唯一 join；
/// 单成员端口以及“同一 wire 名被多个客户端注册”的歧义项，再通过 `pick` 取回
/// 端口组里真正的成员来补全。`pick` 只读选中并推进组内轮询游标，不增加在途计数。
fn resolve_port_backends(
    registry: &Registry,
    proto: PortProtocol,
    port: u16,
    owners: &BTreeMap<String, Vec<BackendOwner>>,
) -> Vec<PortBackend> {
    let loads = registry.backend_loads(proto, port);
    let single = loads.len() == 1;
    let mut out: Vec<PortBackend> = loads
        .into_iter()
        .map(|(proxy_name, load)| {
            let owner = match owners.get(&proxy_name).map(Vec::as_slice) {
                Some([only]) => Some(only.clone()),
                _ => None,
            };
            PortBackend {
                proxy_name,
                client_id: owner.as_ref().map(|o| o.client_id.clone()),
                run_id: owner.as_ref().map(|o| o.run_id.clone()),
                user: owner.as_ref().map(|o| o.user.clone()),
                load,
            }
        })
        .collect();

    // 单成员端口用 `pick` 精确覆盖（即使该客户端不在 `clients()` 里，例如
    // NLink 暂停续传窗口）；多成员里未能唯一 join 的项也用它补全。
    let mut attempts = if single { 1 } else { out.len() };
    while attempts > 0 && (single || out.iter().any(|b| b.client_id.is_none())) {
        attempts -= 1;
        let Some(picked) = registry.pick(proto, port) else {
            break;
        };
        let picked_load = picked.inflight();
        let pending_same_name = out
            .iter()
            .filter(|b| b.client_id.is_none() && b.proxy_name == picked.proxy_name)
            .count();
        let slot = if single || pending_same_name == 1 {
            out.iter_mut()
                .find(|b| (single || b.client_id.is_none()) && b.proxy_name == picked.proxy_name)
        } else {
            out.iter_mut().find(|b| {
                b.client_id.is_none() && b.proxy_name == picked.proxy_name && b.load == picked_load
            })
        };
        if let Some(slot) = slot {
            slot.client_id = Some(picked.client.client_id.clone());
            slot.run_id = Some(picked.client.run_id());
            slot.user = Some(picked.client.user.clone());
        }
    }
    out
}

fn ports_response(registry: &Registry, q: &Query) -> Result<Response, ApiError> {
    // 端口列表会带出完整 wire 代理名（含 user 前缀）、真实 client_id / run_id /
    // user 与公网端口 ⇒ 与 /proxies 一样，全量枚举必须显式 ?all=1 或带过滤条件。
    require_explicit_enumeration(q, "/api/v2/ports")?;
    let user = q.get("user").map(String::as_str).unwrap_or("");
    let client = q.get("client").map(String::as_str).unwrap_or("");
    let needle = q
        .get("q")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let owners = proxy_owners(registry);

    let ports: Vec<serde_json::Value> = registry
        .reserved_port_bindings()
        .into_iter()
        .filter_map(|(proto, p)| {
            // 同 group 的几个代理会共享一个端口，`backends` 就是它们 ——
            // 面板上“这个端口后面挂着谁”全靠它。TCP / UDP 端口空间独立，
            // 同一个数字端口可能各有一条记录，因此必须带上 protocol。
            //
            // 每条 backend 同时给出：
            // * `proxy_name`：线上全名（带 user 前缀，等于 `/proxies` 的 `name`）；
            // * `client_id` / `run_id` / `user`：真实客户端身份，可与 `/clients`、
            //   `/proxies` 的同名字段直接 join。
            //
            // 过滤条件与 /proxies 相同（user / client / q）；被过滤的端口只回
            // 命中的 backend，全部不命中时整个端口不出现。
            let backends: Vec<serde_json::Value> =
                resolve_port_backends(registry, proto, p, &owners)
                    .into_iter()
                    .filter(|b| {
                        (user.is_empty() || b.user.as_deref() == Some(user))
                            && (client.is_empty()
                                || b.run_id.as_deref() == Some(client)
                                || b.client_id.as_deref() == Some(client))
                            && (needle.is_empty()
                                || b.proxy_name.to_ascii_lowercase().contains(&needle))
                    })
                    .map(|b| {
                        serde_json::json!({
                            "proxy_name": b.proxy_name,
                            "client_id": b.client_id,
                            "run_id": b.run_id,
                            "user": b.user,
                            "load": b.load,
                        })
                    })
                    .collect();
            (!backends.is_empty()).then(|| {
                serde_json::json!({
                    "port": p,
                    "protocol": proto.as_str(),
                    "backends": backends,
                })
            })
        })
        .collect();
    Ok(data_response(serde_json::Value::Array(ports)))
}

fn audit_response(registry: &Registry, q: &Query) -> Result<Response, ApiError> {
    // 审计日志含全部租户的 run_id / user / IP ⇒ 全量枚举要显式确认
    require_explicit_enumeration(q, "/api/v2/audit")?;
    let page = Page::from_query(q)?;
    let ok = match q.get("ok") {
        Some(v) if !v.trim().is_empty() => Some(parse_bool(v.trim()).ok_or_else(|| {
            ApiError::bad_request(format!("ok 只能是 true/false/1/0，收到 {v:?}"))
        })?),
        _ => None,
    };
    let filter = AuditFilter {
        kind: q.get("kind").filter(|s| !s.is_empty()).cloned(),
        user: q.get("user").filter(|s| !s.is_empty()).cloned(),
        ok,
        offset: page.offset(),
        limit: page.size,
    };
    let (total, events) = registry.audit().query(&filter);
    // 审计默认是关的。这时 `total` 为 0，前端只会看到空列表 ——
    // 一句"没配 audit"比一片空白有用得多，所以额外带上开关状态。
    let body = serde_json::to_value(&events).unwrap_or(serde_json::Value::Null);
    let mut resp = list_response(body, page, total);
    if !registry.audit().is_enabled() {
        resp.body = serde_json::json!({
            "api": API_VERSION,
            "data": serde_json::Value::Array(vec![]),
            "pagination": {
                "page": page.page,
                "page_size": page.size,
                "total": 0,
                "total_pages": 1,
            },
            "notice": "服务端未启用审计日志（在 [audit] 里配 path）",
        })
        .to_string();
    }
    Ok(resp)
}

fn parse_bool(s: &str) -> Option<bool> {
    match s.to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" => Some(true),
        "false" | "0" | "no" => Some(false),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// 写接口
// ---------------------------------------------------------------------------

fn body_value(body: &str) -> Result<serde_json::Value, ApiError> {
    if body.trim().is_empty() {
        return Ok(serde_json::Value::Null);
    }
    serde_json::from_str(body)
        .map_err(|e| ApiError::bad_request(format!("请求体不是合法 JSON：{e}")))
}

fn str_field(v: &serde_json::Value, k: &str) -> String {
    v.get(k)
        .and_then(|x| x.as_str())
        .unwrap_or_default()
        .to_string()
}

fn action_ok(message: String) -> Response {
    data_response(serde_json::json!({ "message": message }))
}

/// 管理操作的人话错误 → 带错误码的 v2 错误。
///
/// `admin::*` 返回的是给面板直接显示的中文，这里只做**分类**：
/// "没有这个客户端"是 404（路径/资源问题），其余是下游没配合。
fn admin_error(message: String) -> ApiError {
    if message.contains("没有在线客户端") {
        ApiError::not_found(message)
    } else {
        ApiError::admin_failed(message)
    }
}

async fn add_proxy_response(
    registry: &Arc<Registry>,
    cfg: &Arc<ServerConfig>,
    body: &str,
) -> Result<Response, ApiError> {
    let v = body_value(body)?;
    let run_id = str_field(&v, "run_id");
    if run_id.is_empty() {
        return Err(
            ApiError::bad_request("缺少 run_id").with_details(serde_json::json!({
                "hint": "run_id 从 GET /api/v2/clients 拿；client_id 会重复，不能当主键"
            })),
        );
    }
    let proxy = v
        .get("proxy")
        .ok_or_else(|| ApiError::bad_request("缺少 proxy 配置对象"))?;
    let p: ProxyConfig = serde_json::from_value(proxy.clone())
        .map_err(|e| ApiError::bad_request(format!("proxy 配置解析失败：{e}")))?;
    admin::add_proxy(cfg, registry, &run_id, p)
        .await
        .map(action_ok)
        .map_err(admin_error)
}

async fn remove_proxy_response(registry: &Arc<Registry>, body: &str) -> Result<Response, ApiError> {
    let v = body_value(body)?;
    let run_id = str_field(&v, "run_id");
    if run_id.is_empty() {
        return Err(ApiError::bad_request("缺少 run_id"));
    }
    let name = str_field(&v, "name");
    if name.is_empty() {
        return Err(ApiError::bad_request("缺少 name"));
    }
    admin::remove_proxy(registry, &run_id, &name)
        .await
        .map(action_ok)
        .map_err(admin_error)
}

async fn kick_response(registry: &Arc<Registry>, body: &str) -> Result<Response, ApiError> {
    let v = body_value(body)?;
    let run_id = str_field(&v, "run_id");
    if run_id.is_empty() {
        return Err(ApiError::bad_request("缺少 run_id"));
    }
    admin::kick(registry, &run_id, &str_field(&v, "reason"))
        .await
        .map(action_ok)
        .map_err(admin_error)
}

// ---------------------------------------------------------------------------
// 官方 frp v0.72.1 管理 API 兼容层
// ---------------------------------------------------------------------------
//
// 背景见 run/ROUND24-FEATURE-MATRIX.md §8：NFRP 原有的 `/api/status`、
// `/api/v2/*` 是自研形状，官方 frps 的仪表盘 / SDK / 工具认的是另一套路由与
// JSON。这里在**不改动**现有 NFRP 路由（除显式 `?format=official` 的列表）
// 的前提下，按官方 v0.72.1 的 `server/api_router.go`、`server/http/controller*.go`
// 和 `server/http/model/*.go` 复刻路由与响应形状。
//
// 两类信封要分清：
//
// * v1 路由成功时回**裸 JSON**（数组 / 对象），失败时回
//   `{"Code":<status>,"Msg":"..."}`（官方 `GeneralResponse` 没有 json tag，
//   所以键名是大写 —— 这不是笔误，官方实测就是 `{"Code":404,"Msg":...}`）；
// * v2 路由一律 `{"code":<status>,"msg":"...","data":...}`：成功 `code=200`、
//   `msg="success"`；失败 `data=null`。
//
// 数据映射（「在现有数据上尽量对齐」）：
//
// * `totalTrafficIn/Out` ← 全局 `bytes_up`/`bytes_down`（官方是「今日」计数，
//   NFRP 只有进程累计值 —— 语义近似，非逐日重置）；
// * `curConns` ← `conns_active`（聚合）、`curConns`（单代理）← 端口组在途数；
// * `clientCounts` ← `clients_active`；`proxyTypeCount` ← 在线代理按类型计数；
// * 客户端 `key` 按官方 `composeClientKey(user, clientID)` 计算
//   （空 user 时就是 clientID；否则 `user.clientID`）；
// * NFRP 记录里没有「离线代理统计」：`cleared` 恒为 0，`total` 是当前在线数；
// * NFRP 不记单代理流量 / 首连时间 / 客户端版本与主机名：相应字段为 0 / 空；
// * `conf` 由在线注册表（类型、加密/压缩、带宽）+ 端口表（remotePort）+
//   vhost 路由表（域名 / locations / headers / group）拼出，缺的字段按官方
//   `omitempty` 省略。

fn official_v1_json(status: u16, msg: &str) -> Response {
    Response::json(
        status,
        serde_json::json!({ "Code": status, "Msg": msg }).to_string(),
    )
}

fn official_v1_ok(v: serde_json::Value) -> Response {
    Response::json(200, v.to_string())
}

fn official_v1_method_not_allowed() -> Response {
    // 官方 gorilla/mux 的 Methods(...) 不匹配：405 + 空 body（`Content-Length: 0`）。
    // 早先这里回 `{"Code":405,"Msg":"Method Not Allowed"}`，与官方帧不一致。
    Response {
        status: 405,
        body: String::new(),
    }
}

fn official_v2_ok(data: serde_json::Value) -> Response {
    Response::json(
        200,
        serde_json::json!({ "code": 200, "msg": "success", "data": data }).to_string(),
    )
}

fn official_v2_err(status: u16, msg: &str) -> Response {
    Response::json(
        status,
        serde_json::json!({ "code": status, "msg": msg, "data": null }).to_string(),
    )
}

/// NFRP 的 `/api/v2/clients`、`/api/v2/proxies` 与官方列表同路径，默认回
/// 官方 `{code,msg,data:{total,page,pageSize,items}}`。
///
/// NFRP 原生形状（`{api,data,pagination}`，全量枚举要求 `all=1`）仍可选：
/// `?format=nfrp` / `?envelope=nfrp`，或使用原生参数 `all` / `page_size` /
/// `client`（官方 v0.72.1 没有这些拼写）时自动保持原形状。
fn wants_native_envelope(q: &Query) -> bool {
    let is_native = |v: &str| {
        v.eq_ignore_ascii_case("nfrp")
            || v.eq_ignore_ascii_case("native")
            || v.eq_ignore_ascii_case("v2")
    };
    q.get("format").is_some_and(|v| is_native(v))
        || q.get("envelope").is_some_and(|v| is_native(v))
        || q.get("all").is_some()
        || q.get("page_size").is_some()
        || q.get("client").is_some()
}

/// 官方 frp v0.72.1 的 **v1** 管理路由（`/api/serverinfo`、`/api/proxy/{type}`、
/// `/api/proxies/{name}`、`/api/traffic/{name}`、`/api/clients[/{key}]`、
/// `DELETE /api/proxies`）。
///
/// 返回 `None` 表示不是这些路由（或该路径/方法仍归 NFRP 自己管，例如
/// `POST /api/proxies/add|remove`、`POST /api/clients/kick`），调用方继续走
/// 原来的 v1 分发。`/api/v2/*` 的官方路由在 [`dispatch`] 里处理。
pub fn route_official(
    registry: &Arc<Registry>,
    cfg: &Arc<ServerConfig>,
    method: &str,
    path: &str,
    query: &str,
) -> Option<Response> {
    // 官方路由全是 `Methods("GET")` / `Methods("DELETE")`：gorilla/mux 不把
    // HEAD 当 GET —— 实测 `HEAD /api/serverinfo` 是 405 空 body。NFRP 之前
    // 把 HEAD 改写成 GET 回了 200；这里按官方来（NFRP 自己的 `/api/status`
    // 等只读路由仍保留 HEAD 200 的既有语义，不受影响）。
    let m = method.to_ascii_uppercase();
    let m = m.as_str();
    let q = parse_query(query);
    // 官方 v1 路由在 gorilla/mux 的默认（非 `UseEncodedPath`）子路由上匹配
    // `r.URL.Path`：先做一次百分号解码再匹配，`/api/%63lients` 等价于
    // `/api/clients`。`+` 在路径里保留（不是空格），解码后的参数不再二次解码。
    let decoded_path = nfrp_common::http1::percent_decode_path(path);
    let path = decoded_path.as_str();

    if path == "/api/serverinfo" {
        return Some(if m == "GET" {
            official_v1_ok(server_info_json(registry, cfg))
        } else {
            official_v1_method_not_allowed()
        });
    }
    if path == "/api/clients" {
        return Some(if m == "GET" {
            official_v1_clients(registry, &q)
        } else {
            official_v1_method_not_allowed()
        });
    }
    if path == "/api/proxies" {
        return Some(if m == "DELETE" {
            official_v1_delete_offline_proxies(registry, &q)
        } else {
            official_v1_method_not_allowed()
        });
    }
    if let Some(raw) = path.strip_prefix("/api/clients/") {
        // `POST /api/clients/kick` 仍是 NFRP 的写接口。
        if m != "GET" {
            return None;
        }
        // 默认（非 UseEncodedPath）路由按解码后的 URL.Path 匹配：`%2F` 会
        // 变成路径分隔符，多出来的 `/` 使 `{key}` 无法匹配官方路由（404）。
        if raw.is_empty() || raw.contains('/') {
            return Some(official_v1_json(404, &format!("client {raw} not found")));
        }
        return Some(official_v1_client_detail(registry, raw));
    }
    if let Some(raw) = path.strip_prefix("/api/proxies/") {
        // `POST /api/proxies/add|remove` 仍是 NFRP 的写接口。
        if m != "GET" {
            return None;
        }
        let name = raw.to_string();
        if name.is_empty() || name.contains('/') {
            return Some(official_v1_json(404, "no proxy info found"));
        }
        return Some(official_v1_proxy_by_name(registry, &name));
    }
    if let Some(raw) = path.strip_prefix("/api/proxy/") {
        let (type_raw, name_raw) = match raw.split_once('/') {
            Some((t, n)) => (t, Some(n)),
            None => (raw, None),
        };
        if type_raw.is_empty() {
            return None;
        }
        let proxy_type = type_raw.to_string();
        let name = name_raw.map(str::to_string);
        return Some(match (m, name) {
            ("GET", None) => official_v1_proxies_by_type(registry, &proxy_type),
            ("GET", Some(name)) if !name.is_empty() && !name.contains('/') => {
                official_v1_proxy_by_type_and_name(registry, &proxy_type, &name)
            }
            ("GET", Some(_)) => official_v1_json(404, "no proxy info found"),
            _ => official_v1_method_not_allowed(),
        });
    }
    if let Some(raw) = path.strip_prefix("/api/traffic/") {
        if m != "GET" {
            return Some(official_v1_method_not_allowed());
        }
        let name = raw.to_string();
        if name.is_empty() || name.contains('/') {
            return Some(official_v1_json(404, "no proxy info found"));
        }
        return Some(official_v1_traffic(registry, &name));
    }
    None
}

fn official_v1_delete_offline_proxies(registry: &Registry, q: &Query) -> Response {
    match q.get("status").map(String::as_str) {
        Some("offline") => {
            let _ = registry.official_prune_offline_proxies();
            official_v1_ok(serde_json::json!({ "Code": 200, "Msg": "success" }))
        }
        _ => official_v1_json(400, "status only support offline"),
    }
}

// ---------------------------------------------------------------------------
// 官方 v1 读接口
// ---------------------------------------------------------------------------

fn official_v1_clients(registry: &Registry, q: &Query) -> Response {
    let user = q.get("user").map(String::as_str).unwrap_or("");
    let client_id = q
        .get("clientId")
        .or_else(|| q.get("clientID"))
        .map(String::as_str)
        .unwrap_or("");
    let run_id = q
        .get("runId")
        .or_else(|| q.get("runID"))
        .map(String::as_str)
        .unwrap_or("");
    let status = q
        .get("status")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let mut items: Vec<serde_json::Value> = registry
        .official_clients()
        .into_iter()
        .filter(|c| user.is_empty() || c.user == user)
        .filter(|c| client_id.is_empty() || c.client_id == client_id)
        .filter(|c| run_id.is_empty() || c.run_id == run_id)
        .filter(|c| match status.as_str() {
            // 官方 `matchStatusFilter`：未知值按"不过滤"处理。
            "" | "all" => true,
            "online" => c.online,
            "offline" => !c.online,
            _ => true,
        })
        .map(|c| client_info_json(&c))
        .collect();
    items.sort_by(|a, b| {
        let key = |v: &serde_json::Value, k: &str| {
            v.get(k)
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_string()
        };
        key(a, "user")
            .cmp(&key(b, "user"))
            .then_with(|| key(a, "clientID").cmp(&key(b, "clientID")))
            .then_with(|| key(a, "key").cmp(&key(b, "key")))
    });
    official_v1_ok(serde_json::Value::Array(items))
}

fn official_v1_client_detail(registry: &Registry, key: &str) -> Response {
    let clients = registry.official_clients();
    match find_client(&clients, key) {
        Some(c) => official_v1_ok(client_info_json(c)),
        None => official_v1_json(404, &format!("client {key} not found")),
    }
}

fn official_v1_proxies_by_type(registry: &Registry, proxy_type: &str) -> Response {
    let items: Vec<serde_json::Value> = proxy_views(registry)
        .iter()
        .filter(|v| v.proxy_type == proxy_type)
        .map(proxy_stats_json)
        .collect();
    official_v1_ok(serde_json::json!({ "proxies": items }))
}

fn official_v1_proxy_by_type_and_name(
    registry: &Registry,
    proxy_type: &str,
    name: &str,
) -> Response {
    let views = proxy_views(registry);
    match find_proxy(&views, Some(proxy_type), name) {
        Some(v) => official_v1_ok(proxy_stats_json(v)),
        None => official_v1_json(404, "no proxy info found"),
    }
}

fn official_v1_proxy_by_name(registry: &Registry, name: &str) -> Response {
    let views = proxy_views(registry);
    match find_proxy(&views, None, name) {
        Some(v) => official_v1_ok(proxy_stats_json(v)),
        None => official_v1_json(404, "no proxy info found"),
    }
}

fn official_v1_traffic(registry: &Registry, name: &str) -> Response {
    let views = proxy_views(registry);
    let Some(v) = find_proxy(&views, None, name) else {
        return official_v1_json(404, "no proxy info found");
    };
    let (traffic_in, traffic_out) = v1_traffic_arrays(v);
    official_v1_ok(serde_json::json!({
        "name": name,
        "trafficIn": traffic_in,
        "trafficOut": traffic_out,
    }))
}

// ---------------------------------------------------------------------------
// 官方 v2 读 / 写接口
// ---------------------------------------------------------------------------

fn official_v2_users(registry: &Registry, q: &Query) -> Response {
    let (page, page_size) = match official_page_params(q) {
        Ok(p) => p,
        Err(msg) => return official_v2_err(400, &msg),
    };
    let needle = q
        .get("q")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let mut users: BTreeMap<String, (i64, i64)> = BTreeMap::new();
    for c in registry.official_clients() {
        users.entry(c.user).or_default().0 += 1;
    }
    for v in proxy_views(registry) {
        users.entry(v.user).or_default().1 += 1;
    }
    let items: Vec<serde_json::Value> = users
        .into_iter()
        .filter(|(user, _)| needle.is_empty() || user.to_ascii_lowercase().contains(&needle))
        .map(|(user, (client_count, proxy_count))| {
            serde_json::json!({
                "user": user,
                "clientCount": client_count,
                "proxyCount": proxy_count,
            })
        })
        .collect();
    let total = items.len();
    let page_items: Vec<serde_json::Value> = paginate_official(items, page, page_size);
    official_v2_ok(serde_json::json!({
        "total": total,
        "page": page,
        "pageSize": page_size,
        "items": page_items,
    }))
}

fn official_v2_system_info(registry: &Registry, cfg: &ServerConfig) -> Response {
    let mut config = server_config_json(cfg);
    // v2 的 `config` / `status` 字段没有 `omitempty`，两个可选字段要补默认值。
    if config.get("allowPortsStr").is_none() {
        config["allowPortsStr"] = String::new().into();
    }
    if config.get("tlsForce").is_none() {
        config["tlsForce"] = false.into();
    }
    let status = server_status_json(registry);
    official_v2_ok(serde_json::json!({
        "version": nfrp_common::frp::FRP_WIRE_VERSION,
        "config": config,
        "status": status,
    }))
}

fn official_v2_system_prune(registry: &Registry, q: &Query) -> Response {
    let prune_type = q
        .get("type")
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    if prune_type.is_empty() {
        return official_v2_err(400, "type is required");
    }
    if prune_type != "offline_proxies" {
        return official_v2_err(400, "type must be one of offline_proxies");
    }
    let (cleared, total) = registry.official_prune_offline_proxies();
    official_v2_ok(serde_json::json!({
        "type": prune_type,
        "cleared": cleared,
        "total": total,
    }))
}

/// 官方 v2 的**单条**路由；返回 `None` 表示 `rest` 不是这些路径（或不是 GET，
/// 交回 NFRP 的写接口 / 404 逻辑）。
fn official_v2_item_route(registry: &Registry, method: &str, rest: &str) -> Option<Response> {
    if method != "GET" {
        return None;
    }
    if let Some(raw) = rest.strip_prefix("/clients/") {
        if raw.is_empty() {
            return Some(official_v2_err(404, "client  not found"));
        }
        let Some(key) = nfrp_common::http1::path_unescape(raw) else {
            return Some(official_v2_err(400, "invalid client key"));
        };
        return Some(official_v2_client_detail(registry, &key));
    }
    if let Some(raw) = rest.strip_prefix("/proxies/") {
        if let Some(raw_name) = raw.strip_suffix("/traffic") {
            let Some(name) = nfrp_common::http1::path_unescape(raw_name) else {
                return Some(official_v2_err(400, "invalid proxy name"));
            };
            return Some(official_v2_proxy_traffic(registry, &name));
        }
        if raw.is_empty() {
            return Some(official_v2_err(404, "no proxy info found"));
        }
        let Some(name) = nfrp_common::http1::path_unescape(raw) else {
            return Some(official_v2_err(400, "invalid proxy name"));
        };
        return Some(official_v2_proxy_detail(registry, &name));
    }
    None
}

fn official_v2_client_detail(registry: &Registry, key: &str) -> Response {
    let clients = registry.official_clients();
    let Some(client) = find_client(&clients, key) else {
        return official_v2_err(404, &format!("client {key} not found"));
    };
    let views = proxy_views(registry);
    // 官方 `buildV2ClientStatus` 按 user + clientID 聚合（离线客户端 runID 已清空）。
    let owned: Vec<&ProxyView> = views
        .iter()
        .filter(|v| v.user == client.user && v.client_id == client.client_id)
        .collect();
    let cur_conns: i64 = owned.iter().map(|v| v.cur_conns).sum();
    let mut info = client_info_json(client);
    info["status"] = serde_json::json!({
        "phase": if client.online { "online" } else { "offline" },
        "curConns": cur_conns,
        "proxyCount": owned.len(),
    });
    official_v2_ok(info)
}

fn official_v2_proxy_detail(registry: &Registry, name: &str) -> Response {
    let views = proxy_views(registry);
    match find_proxy(&views, None, name) {
        Some(v) => official_v2_ok(v2_proxy_json(v)),
        None => official_v2_err(404, "no proxy info found"),
    }
}

fn official_v2_proxy_traffic(registry: &Registry, name: &str) -> Response {
    let views = proxy_views(registry);
    let Some(v) = find_proxy(&views, None, name) else {
        return official_v2_err(404, "no proxy info found");
    };
    official_v2_ok(v2_proxy_traffic_json(name, v))
}

fn official_v2_clients_list(registry: &Registry, q: &Query) -> Response {
    let (page, page_size) = match official_page_params(q) {
        Ok(p) => p,
        Err(msg) => return official_v2_err(400, &msg),
    };
    let status = match official_v2_status_filter(q) {
        Ok(s) => s,
        Err(msg) => return official_v2_err(400, &msg),
    };
    let user_filter = q.get("user").map(String::as_str);
    let client_id = q.get("clientID").map(String::as_str).unwrap_or("");
    let run_id = q.get("runID").map(String::as_str).unwrap_or("");
    let needle = q
        .get("q")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let mut items: Vec<serde_json::Value> = registry
        .official_clients()
        .into_iter()
        .filter(|c| user_filter.is_none_or(|u| c.user == u))
        .filter(|c| client_id.is_empty() || c.client_id == client_id)
        .filter(|c| run_id.is_empty() || c.run_id == run_id)
        .filter(|c| match status.as_str() {
            "online" => c.online,
            "offline" => !c.online,
            _ => true,
        })
        .map(|c| client_info_json(&c))
        .filter(|v| {
            needle.is_empty()
                || [
                    "key",
                    "user",
                    "clientID",
                    "runID",
                    "version",
                    "wireProtocol",
                    "hostname",
                    "clientIP",
                ]
                .iter()
                .any(|k| {
                    v.get(*k)
                        .and_then(serde_json::Value::as_str)
                        .is_some_and(|s| s.to_ascii_lowercase().contains(&needle))
                })
        })
        .collect();
    items.sort_by(|a, b| {
        let key = |v: &serde_json::Value, k: &str| {
            v.get(k)
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .to_string()
        };
        key(a, "user")
            .cmp(&key(b, "user"))
            .then_with(|| key(a, "clientID").cmp(&key(b, "clientID")))
            .then_with(|| key(a, "key").cmp(&key(b, "key")))
    });
    let total = items.len();
    let page_items = paginate_official(items, page, page_size);
    official_v2_ok(serde_json::json!({
        "total": total,
        "page": page,
        "pageSize": page_size,
        "items": page_items,
    }))
}

fn official_v2_proxies_list(registry: &Registry, q: &Query) -> Response {
    let (page, page_size) = match official_page_params(q) {
        Ok(p) => p,
        Err(msg) => return official_v2_err(400, &msg),
    };
    let status = match official_v2_status_filter(q) {
        Ok(s) => s,
        Err(msg) => return official_v2_err(400, &msg),
    };
    let proxy_type = match official_v2_proxy_type_filter(q) {
        Ok(t) => t,
        Err(msg) => return official_v2_err(400, &msg),
    };
    let user_filter = q.get("user").map(String::as_str);
    let client_id = q.get("clientID").map(String::as_str).unwrap_or("");
    let needle = q
        .get("q")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let mut items: Vec<ProxyView> = proxy_views(registry)
        .into_iter()
        .filter(|v| proxy_type.is_empty() || v.proxy_type == proxy_type)
        .filter(|v| user_filter.is_none_or(|u| v.user == u))
        .filter(|v| client_id.is_empty() || v.client_id == client_id)
        .filter(|v| match status.as_str() {
            "online" => v.online,
            "offline" => !v.online,
            _ => true,
        })
        .filter(|v| needle.is_empty() || v2_proxy_matches(v, &needle))
        .collect();
    items.sort_by(|a, b| {
        a.proxy_type
            .cmp(&b.proxy_type)
            .then_with(|| a.name.cmp(&b.name))
    });
    let total = items.len();
    let page_items: Vec<serde_json::Value> = items
        .iter()
        .skip((page - 1).saturating_mul(page_size))
        .take(page_size)
        .map(v2_proxy_json)
        .collect();
    official_v2_ok(serde_json::json!({
        "total": total,
        "page": page,
        "pageSize": page_size,
        "items": page_items,
    }))
}

// ---------------------------------------------------------------------------
// 官方路由的参数 / 分页校验
// ---------------------------------------------------------------------------

/// 官方 v2 分页默认值（`controller_v2.go`）。
const OFFICIAL_V2_DEFAULT_PAGE_SIZE: usize = 50;
const OFFICIAL_V2_MAX_PAGE_SIZE: usize = 200;
const OFFICIAL_V2_PROXY_TYPES: &[&str] = &[
    "tcp", "udp", "http", "https", "tcpmux", "stcp", "xtcp", "sudp",
];

fn official_page_params(q: &Query) -> Result<(usize, usize), String> {
    fn positive(q: &Query, key: &str, default: usize) -> Result<usize, String> {
        match q.get(key).map(String::as_str) {
            None | Some("") => Ok(default),
            Some(raw) => match raw.parse::<usize>() {
                Ok(v) if v >= 1 => Ok(v),
                _ => Err(format!("{key} must be a positive integer")),
            },
        }
    }
    let page = positive(q, "page", 1)?;
    let page_size = positive(q, "pageSize", OFFICIAL_V2_DEFAULT_PAGE_SIZE)?;
    if page_size > OFFICIAL_V2_MAX_PAGE_SIZE {
        return Err(format!(
            "pageSize must be between 1 and {OFFICIAL_V2_MAX_PAGE_SIZE}"
        ));
    }
    if page > usize::MAX / page_size {
        return Err("page is too large".to_string());
    }
    Ok((page, page_size))
}

fn paginate_official<T>(items: Vec<T>, page: usize, page_size: usize) -> Vec<T> {
    items
        .into_iter()
        .skip((page - 1).saturating_mul(page_size))
        .take(page_size)
        .collect()
}

fn official_v2_status_filter(q: &Query) -> Result<String, String> {
    let status = q
        .get("status")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    match status.as_str() {
        "" | "all" | "online" | "offline" => Ok(status),
        _ => Err("status must be one of all, online, offline".to_string()),
    }
}

fn official_v2_proxy_type_filter(q: &Query) -> Result<String, String> {
    let proxy_type = q
        .get("type")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    if proxy_type.is_empty() || OFFICIAL_V2_PROXY_TYPES.contains(&proxy_type.as_str()) {
        Ok(proxy_type)
    } else {
        Err("type must be one of tcp, udp, http, https, tcpmux, stcp, xtcp, sudp".to_string())
    }
}

fn v2_proxy_matches(v: &ProxyView, needle: &str) -> bool {
    if v.name.to_ascii_lowercase().contains(needle)
        || v.proxy_type.to_ascii_lowercase().contains(needle)
        || v.user.to_ascii_lowercase().contains(needle)
        || v.client_id.to_ascii_lowercase().contains(needle)
        || (if v.online { "online" } else { "offline" }).contains(needle)
    {
        return true;
    }
    if let Some(raw) = v.wire.as_deref() {
        // 官方 `matchV2ProxyQuery` 只看 spec 里实际回显的字段：tcp/udp 的
        // remotePort、http/https/tcpmux 的 customDomains + subdomain。旧实现
        // 还把路由表里补过默认值的 locations 与展开后的域名算进来（例如
        // `q=/` 会命中未配置 locations 的 HTTP 代理），与官方不一致。
        let hit = |s: &str| s.to_ascii_lowercase().contains(needle);
        return match v.proxy_type.as_str() {
            "tcp" | "udp" => v
                .remote_port
                .or(Some(raw.remote_port))
                .is_some_and(|port| port.to_string().contains(needle)),
            "http" | "https" | "tcpmux" => raw
                .custom_domains
                .iter()
                .chain(std::iter::once(&raw.subdomain))
                .any(|s| hit(s)),
            _ => false,
        };
    }
    if let Some(port) = v.remote_port {
        if port.to_string().contains(needle) {
            return true;
        }
    }
    v.vhost
        .domains
        .iter()
        .chain(v.vhost.locations.iter())
        .any(|s| s.to_ascii_lowercase().contains(needle))
}

// ---------------------------------------------------------------------------
// 官方数据形状（serverinfo / clients / proxies）
// ---------------------------------------------------------------------------

#[cfg(test)]
fn client_key(user: &str, client_id: &str, run_id: &str) -> String {
    // 官方 `composeClientKey`：effectiveID = rawClientID，空则回退 runID。
    let id = if client_id.is_empty() {
        run_id
    } else {
        client_id
    };
    match (user.is_empty(), id.is_empty()) {
        (true, _) => id.to_string(),
        (false, true) => user.to_string(),
        (false, false) => format!("{user}.{id}"),
    }
}

fn find_client<'a>(
    clients: &'a [crate::registry::ClientRecord],
    key: &str,
) -> Option<&'a crate::registry::ClientRecord> {
    clients
        .iter()
        .find(|c| c.key == key)
        // NFRP 调用方习惯用 run_id / client_id；官方 key 不中时退一步也认。
        .or_else(|| clients.iter().find(|c| c.run_id == key))
        .or_else(|| clients.iter().find(|c| c.last_run_id == key))
        .or_else(|| clients.iter().find(|c| c.client_id == key))
}

fn client_info_json(c: &crate::registry::ClientRecord) -> serde_json::Value {
    let mut out = serde_json::Map::new();
    out.insert("key".into(), c.key.clone().into());
    out.insert("user".into(), c.user.clone().into());
    out.insert("clientID".into(), c.client_id.clone().into());
    out.insert("runID".into(), c.run_id.clone().into());
    if !c.version.is_empty() {
        out.insert("version".into(), c.version.clone().into());
    }
    if !c.wire_protocol.is_empty() {
        out.insert("wireProtocol".into(), c.wire_protocol.clone().into());
    }
    if !c.client_ip.is_empty() {
        out.insert("clientIP".into(), c.client_ip.clone().into());
    }
    // 官方 `ClientInfoResp` 里 hostname 没有 omitempty（无数据时就是空串）；
    // version / wireProtocol / clientIP 有 omitempty。
    out.insert("hostname".into(), c.hostname.clone().into());
    out.insert("firstConnectedAt".into(), c.first_connected_at.into());
    out.insert("lastConnectedAt".into(), c.last_connected_at.into());
    if c.disconnected_at != 0 {
        out.insert("disconnectedAt".into(), c.disconnected_at.into());
    }
    out.insert("online".into(), c.online.into());
    serde_json::Value::Object(out)
}

fn format_bandwidth_bytes(bytes: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = 1024 * 1024;
    if bytes == 0 {
        return String::new();
    }
    if bytes.is_multiple_of(MB) {
        return format!("{}MB", bytes / MB);
    }
    if bytes.is_multiple_of(KB) {
        return format!("{}KB", bytes / KB);
    }
    let kb = format!("{:.3}", bytes as f64 / KB as f64);
    format!("{}KB", kb.trim_end_matches('0').trim_end_matches('.'))
}

fn effective_bandwidth_mode(mode: &str) -> &str {
    if mode.trim().is_empty() {
        "client"
    } else {
        mode
    }
}

fn allow_ports_string(cfg: &ServerConfig) -> String {
    cfg.allow_ports
        .iter()
        .map(|r| {
            if r.start == r.end {
                r.start.to_string()
            } else {
                format!("{}-{}", r.start, r.end)
            }
        })
        .collect::<Vec<_>>()
        .join(",")
}

fn server_config_json(cfg: &ServerConfig) -> serde_json::Value {
    // 官方 `ServerConfig.Complete()` 把 `maxPoolCount == 0` 折成默认 5；
    // 运行期与 API 共用 `effective_max_pool_count()`，避免"API 显示 5、数据面
    // 按 0（不限）跑"的口径分裂。
    let max_pool_count = cfg.effective_max_pool_count() as i64;
    let mut v = serde_json::json!({
        "bindPort": cfg.frp_bind_port(),
        "vhostHTTPPort": cfg.vhost_http_port.unwrap_or(0),
        "vhostHTTPSPort": cfg.vhost_https_port.unwrap_or(0),
        "tcpmuxHTTPConnectPort": cfg.tcpmux_http_connect_port.unwrap_or(0),
        "kcpBindPort": cfg.kcp_bind_port.unwrap_or(0),
        "quicBindPort": cfg.quic_bind_port.unwrap_or(0),
        "subdomainHost": cfg.subdomain_host,
        "maxPoolCount": max_pool_count,
        "maxPortsPerClient": cfg.max_ports_per_client,
        "heartbeatTimeout": cfg.heartbeat_timeout,
    });
    let allow_ports = allow_ports_string(cfg);
    if !allow_ports.is_empty() {
        v["allowPortsStr"] = allow_ports.into();
    }
    if cfg.tls_force {
        v["tlsForce"] = true.into();
    }
    v
}

fn proxy_type_counts(views: &[ProxyView], seen_types: &BTreeSet<String>) -> BTreeMap<String, i64> {
    let mut counts: BTreeMap<String, i64> = BTreeMap::new();
    for v in views {
        if v.online && !v.proxy_type.is_empty() {
            *counts.entry(v.proxy_type.clone()).or_default() += 1;
        }
    }
    // 官方 `mem.ProxyTypeCounts` 的 key 不随代理下线 / prune 删除：曾经出现
    // 过的类型即使当前在线数为 0 也保留。旧实现只数在线代理，导致类型全部
    // 离线后 key 消失。
    for ty in seen_types {
        counts.entry(ty.clone()).or_insert(0);
    }
    counts
}

fn server_status_json(registry: &Registry) -> serde_json::Value {
    let snap = registry.observ.snapshot();
    let seen_types = registry.metrics().seen_proxy_types();
    let counts = proxy_type_counts(&proxy_views(registry), &seen_types);
    let (total_traffic_in, total_traffic_out) = registry.official_today_traffic();
    serde_json::json!({
        "totalTrafficIn": total_traffic_in,
        "totalTrafficOut": total_traffic_out,
        "curConns": snap.conns_active,
        "clientCounts": snap.clients_active,
        "proxyTypeCount": counts,
    })
}

fn server_info_json(registry: &Registry, cfg: &ServerConfig) -> serde_json::Value {
    let mut v = server_config_json(cfg);
    v["version"] = nfrp_common::frp::FRP_WIRE_VERSION.into();
    let status = server_status_json(registry);
    if let (Some(dst), Some(src)) = (v.as_object_mut(), status.as_object()) {
        for (k, val) in src {
            dst.insert(k.clone(), val.clone());
        }
    }
    v
}

fn string_array(values: &[String]) -> serde_json::Value {
    serde_json::Value::Array(
        values
            .iter()
            .cloned()
            .map(serde_json::Value::String)
            .collect(),
    )
}

fn insert_if_nonempty_vec(
    map: &mut serde_json::Map<String, serde_json::Value>,
    key: &str,
    values: &[String],
) {
    if !values.is_empty() {
        map.insert(key.into(), string_array(values));
    }
}

/// 官方 `ProxyBaseConfig` 的 JSON（v1 `*OutConf` 与 v2 `spec` 共用部分）。
///
/// 官方服务端在 `NewProxyConfigurerFromMsg` 里对收到的 `NewProxy` 调
/// `Complete()`：只补 `localIP = 127.0.0.1` 与 `bandwidthLimitMode = client`。
/// 其余字段原样保留。因此这里直接回显原始 wire 字段（`annotations` /
/// `metadatas` / 带宽字符串原文 / groupKey），不能用路由表派生值。
///
/// `sdup_value_quirk`：官方 `getConfFromConfigurer` 漏了 `*v1.SUDPProxyConfig`
/// 分支，走 `return outBase`（**值**而非指针）。Go 的 `encoding/json` 对不可
/// 寻址值不会调用指针接收者的 `MarshalJSON`，于是 `bandwidthLimit` 变成 `{}`、
/// `plugin` 变成 `{"type":"","ClientPluginOptions":null}`。v0.72.1 实测如此，
/// 为保持 parity 一并复刻（v2 spec 走指针，不受影响）。
fn wire_proxy_base_v1_conf(
    conf: &mut serde_json::Map<String, serde_json::Value>,
    raw: &nfrp_common::frp::msg::NewProxy,
    sudp_value_quirk: bool,
) {
    if !raw.annotations.is_empty() {
        conf.insert("annotations".into(), serde_json::json!(raw.annotations));
    }
    let mut transport = serde_json::Map::new();
    if raw.use_encryption {
        transport.insert("useEncryption".into(), true.into());
    }
    if raw.use_compression {
        transport.insert("useCompression".into(), true.into());
    }
    if sudp_value_quirk {
        transport.insert("bandwidthLimit".into(), serde_json::json!({}));
    } else {
        transport.insert("bandwidthLimit".into(), raw.bandwidth_limit.clone().into());
    }
    transport.insert(
        "bandwidthLimitMode".into(),
        effective_bandwidth_mode(&raw.bandwidth_limit_mode)
            .to_string()
            .into(),
    );
    conf.insert("transport".into(), serde_json::Value::Object(transport));
    if !raw.metas.is_empty() {
        conf.insert("metadatas".into(), serde_json::json!(raw.metas));
    }
    let mut load_balancer = serde_json::Map::new();
    load_balancer.insert("group".into(), raw.group.clone().into());
    if !raw.group_key.is_empty() {
        load_balancer.insert("groupKey".into(), raw.group_key.clone().into());
    }
    conf.insert(
        "loadBalancer".into(),
        serde_json::Value::Object(load_balancer),
    );
    conf.insert(
        "healthCheck".into(),
        serde_json::json!({ "type": "", "intervalSeconds": 0 }),
    );
    conf.insert("localIP".into(), "127.0.0.1".into());
    if sudp_value_quirk {
        conf.insert(
            "plugin".into(),
            serde_json::json!({ "type": "", "ClientPluginOptions": null }),
        );
    } else {
        conf.insert("plugin".into(), serde_json::Value::Null);
    }
}

/// 没有原始 `NewProxy` 时的兜底（单测手工 `add_proxy` / 极旧路径）。
/// 字段取路由表 / 端口表能还原的那部分，shape 仍保持官方默认语义。
fn view_proxy_base_v1_conf(conf: &mut serde_json::Map<String, serde_json::Value>, v: &ProxyView) {
    let vhost = &v.vhost;
    let mut transport = serde_json::Map::new();
    if v.use_encryption {
        transport.insert("useEncryption".into(), true.into());
    }
    if v.use_compression {
        transport.insert("useCompression".into(), true.into());
    }
    transport.insert(
        "bandwidthLimit".into(),
        format_bandwidth_bytes(v.bandwidth_bytes).into(),
    );
    transport.insert(
        "bandwidthLimitMode".into(),
        effective_bandwidth_mode(&v.bandwidth_mode)
            .to_string()
            .into(),
    );
    let mut load_balancer = serde_json::Map::new();
    load_balancer.insert("group".into(), vhost.group.clone().into());
    if !vhost.group_key.is_empty() {
        load_balancer.insert("groupKey".into(), vhost.group_key.clone().into());
    }
    conf.insert("transport".into(), serde_json::Value::Object(transport));
    conf.insert(
        "loadBalancer".into(),
        serde_json::Value::Object(load_balancer),
    );
    conf.insert(
        "healthCheck".into(),
        serde_json::json!({ "type": "", "intervalSeconds": 0 }),
    );
    conf.insert("localIP".into(), "127.0.0.1".into());
    conf.insert("plugin".into(), serde_json::Value::Null);
}

/// 官方 v1 `ProxyStatsInfo.conf`（在线代理）。字段与官方 `model/*OutConf`
/// 对齐：`TCPOutConf` / `UDPOutConf` / `HTTPOutConf` / `HTTPSOutConf` /
/// `TCPMuxOutConf` / `STCPOutConf` / `XTCPOutConf`；`sudp` 走 base 值返回。
///
/// 关键 omitempty 规则（实测 v0.72.1）：
/// * `locations` 没有 omitempty → 未配置时是 `null`（HTTP 专用）；
/// * `hostHeaderRewrite` 没有 omitempty → 未配置时是 `""`（HTTP 专用）；
/// * `multiplexer` / `routeByHTTPUser` 没有 omitempty → 空也是 `""`（tcpmux）；
/// * `HTTPOutConf` **不含** `httpUser` / `httpPassword` / `routeByHTTPUser` /
///   `requestHeaders` / `responseHeaders`（旧实现多发了这些字段）；
/// * `subdomain` 与原始 `customDomains` 来自原始 `NewProxy`。
fn proxy_conf_json(v: &ProxyView) -> serde_json::Value {
    let mut conf = serde_json::Map::new();
    conf.insert("name".into(), v.name.clone().into());
    conf.insert("type".into(), v.proxy_type.clone().into());
    let Some(raw) = v.wire.as_deref() else {
        view_proxy_base_v1_conf(&mut conf, v);
        let mut domains = v.vhost.domains.clone();
        domains.sort();
        match v.proxy_type.as_str() {
            "tcp" | "udp" => {
                if let Some(port) = v.remote_port {
                    conf.insert("remotePort".into(), port.into());
                }
            }
            "http" => {
                insert_if_nonempty_vec(&mut conf, "customDomains", &domains);
                insert_if_nonempty_vec(&mut conf, "locations", &v.vhost.locations);
                conf.insert(
                    "hostHeaderRewrite".into(),
                    v.vhost.host_header_rewrite.clone().into(),
                );
            }
            "https" => insert_if_nonempty_vec(&mut conf, "customDomains", &domains),
            "tcpmux" => {
                insert_if_nonempty_vec(&mut conf, "customDomains", &domains);
                conf.insert("multiplexer".into(), "httpconnect".into());
                conf.insert(
                    "routeByHTTPUser".into(),
                    v.vhost.route_by_http_user.clone().into(),
                );
            }
            _ => {}
        }
        return serde_json::Value::Object(conf);
    };
    wire_proxy_base_v1_conf(&mut conf, raw, v.proxy_type == "sudp");
    match v.proxy_type.as_str() {
        "tcp" | "udp" => {
            // 官方在分配成功后把 `cfg.RemotePort` 改成实际端口；NFRP 的
            // 实际端口在端口表里（`v.remote_port`），拿不到时退回 wire 值。
            let port = v.remote_port.unwrap_or(raw.remote_port);
            conf.insert("remotePort".into(), port.into());
        }
        "http" => {
            insert_if_nonempty_vec(&mut conf, "customDomains", &raw.custom_domains);
            if !raw.subdomain.is_empty() {
                conf.insert("subdomain".into(), raw.subdomain.clone().into());
            }
            if raw.locations.is_empty() {
                conf.insert("locations".into(), serde_json::Value::Null);
            } else {
                conf.insert("locations".into(), string_array(&raw.locations));
            }
            conf.insert(
                "hostHeaderRewrite".into(),
                raw.host_header_rewrite.clone().into(),
            );
        }
        "https" => {
            insert_if_nonempty_vec(&mut conf, "customDomains", &raw.custom_domains);
            if !raw.subdomain.is_empty() {
                conf.insert("subdomain".into(), raw.subdomain.clone().into());
            }
        }
        "tcpmux" => {
            insert_if_nonempty_vec(&mut conf, "customDomains", &raw.custom_domains);
            if !raw.subdomain.is_empty() {
                conf.insert("subdomain".into(), raw.subdomain.clone().into());
            }
            conf.insert("multiplexer".into(), raw.multiplexer.clone().into());
            conf.insert(
                "routeByHTTPUser".into(),
                raw.route_by_http_user.clone().into(),
            );
        }
        _ => {}
    }
    serde_json::Value::Object(conf)
}

fn proxy_stats_json(v: &ProxyView) -> serde_json::Value {
    let mut out = serde_json::Map::new();
    out.insert("name".into(), v.name.clone().into());
    // 官方 `getProxyStatsByType`：离线代理查不到在线对象，`conf` 为 nil。
    out.insert(
        "conf".into(),
        if v.online {
            proxy_conf_json(v)
        } else {
            serde_json::Value::Null
        },
    );
    if !v.user.is_empty() {
        out.insert("user".into(), v.user.clone().into());
    }
    if !v.client_id.is_empty() {
        out.insert("clientID".into(), v.client_id.clone().into());
    }
    out.insert("todayTrafficIn".into(), v.today_traffic_in.into());
    out.insert("todayTrafficOut".into(), v.today_traffic_out.into());
    out.insert("curConns".into(), v.cur_conns.into());
    out.insert(
        "lastStartTime".into(),
        proxy_time_string(v.last_start_at).into(),
    );
    out.insert(
        "lastCloseTime".into(),
        proxy_time_string(v.last_close_at).into(),
    );
    out.insert(
        "status".into(),
        if v.online { "online" } else { "offline" }.into(),
    );
    serde_json::Value::Object(out)
}

fn v2_proxy_json(v: &ProxyView) -> serde_json::Value {
    let mut out = serde_json::Map::new();
    out.insert("name".into(), v.name.clone().into());
    out.insert("user".into(), v.user.clone().into());
    out.insert("clientID".into(), v.client_id.clone().into());
    out.insert("spec".into(), v2_proxy_spec(v));
    let mut status = serde_json::Map::new();
    status.insert(
        "phase".into(),
        if v.online { "online" } else { "offline" }.into(),
    );
    status.insert("todayTrafficIn".into(), v.today_traffic_in.into());
    status.insert("todayTrafficOut".into(), v.today_traffic_out.into());
    status.insert("curConns".into(), v.cur_conns.into());
    if v.last_start_at != 0 {
        status.insert("lastStartAt".into(), v.last_start_at.into());
    }
    if v.last_close_at != 0 {
        status.insert("lastCloseAt".into(), v.last_close_at.into());
    }
    out.insert("status".into(), serde_json::Value::Object(status));
    serde_json::Value::Object(out)
}

fn v2_spec_base_from_wire(
    raw: &nfrp_common::frp::msg::NewProxy,
) -> serde_json::Map<String, serde_json::Value> {
    let mut block = serde_json::Map::new();
    if !raw.annotations.is_empty() {
        block.insert("annotations".into(), serde_json::json!(raw.annotations));
    }
    if !raw.metas.is_empty() {
        block.insert("metadatas".into(), serde_json::json!(raw.metas));
    }
    block.insert(
        "transport".into(),
        serde_json::json!({
            "useEncryption": raw.use_encryption,
            "useCompression": raw.use_compression,
            "bandwidthLimit": raw.bandwidth_limit,
            "bandwidthLimitMode": effective_bandwidth_mode(&raw.bandwidth_limit_mode),
        }),
    );
    block.insert(
        "loadBalancer".into(),
        serde_json::json!({ "group": raw.group.as_str() }),
    );
    block
}

fn v2_spec_base_from_view(v: &ProxyView) -> serde_json::Map<String, serde_json::Value> {
    let mut block = serde_json::Map::new();
    block.insert(
        "transport".into(),
        serde_json::json!({
            "useEncryption": v.use_encryption,
            "useCompression": v.use_compression,
            "bandwidthLimit": format_bandwidth_bytes(v.bandwidth_bytes),
            "bandwidthLimitMode": effective_bandwidth_mode(&v.bandwidth_mode),
        }),
    );
    block.insert(
        "loadBalancer".into(),
        serde_json::json!({ "group": v.vhost.group.as_str() }),
    );
    block
}

fn v2_proxy_spec(v: &ProxyView) -> serde_json::Value {
    let mut spec = serde_json::Map::new();
    spec.insert("type".into(), v.proxy_type.clone().into());
    // 官方 `buildV2ProxySpec(proxyType, nil)`：离线代理没有实时配置，但已知
    // 类型仍会输出一个空的 type 块（如 `"tcp": {}`），而不是整块省略。
    if !v.online {
        let key = match v.proxy_type.as_str() {
            "tcp" | "udp" | "http" | "https" | "tcpmux" | "stcp" | "sudp" | "xtcp" => {
                Some(v.proxy_type.as_str())
            }
            _ => None,
        };
        if let Some(key) = key {
            spec.insert(key.into(), serde_json::json!({}));
        }
        return serde_json::Value::Object(spec);
    }
    if let Some(raw) = v.wire.as_deref() {
        let mut block = v2_spec_base_from_wire(raw);
        match v.proxy_type.as_str() {
            "tcp" | "udp" => {
                // 官方 `RemotePort *int`（omitempty 只省略 nil）：在线代理即使
                // 端口自动分配也会回显实际端口。
                if let Some(port) = v.remote_port.or(Some(raw.remote_port)) {
                    block.insert("remotePort".into(), port.into());
                }
                spec.insert(v.proxy_type.clone(), serde_json::Value::Object(block));
            }
            "http" => {
                insert_if_nonempty_vec(&mut block, "customDomains", &raw.custom_domains);
                if !raw.subdomain.is_empty() {
                    block.insert("subdomain".into(), raw.subdomain.clone().into());
                }
                insert_if_nonempty_vec(&mut block, "locations", &raw.locations);
                if !raw.host_header_rewrite.is_empty() {
                    block.insert(
                        "hostHeaderRewrite".into(),
                        raw.host_header_rewrite.clone().into(),
                    );
                }
                spec.insert("http".into(), serde_json::Value::Object(block));
            }
            "https" => {
                insert_if_nonempty_vec(&mut block, "customDomains", &raw.custom_domains);
                if !raw.subdomain.is_empty() {
                    block.insert("subdomain".into(), raw.subdomain.clone().into());
                }
                spec.insert("https".into(), serde_json::Value::Object(block));
            }
            "tcpmux" => {
                insert_if_nonempty_vec(&mut block, "customDomains", &raw.custom_domains);
                if !raw.subdomain.is_empty() {
                    block.insert("subdomain".into(), raw.subdomain.clone().into());
                }
                if !raw.multiplexer.is_empty() {
                    block.insert("multiplexer".into(), raw.multiplexer.clone().into());
                }
                if !raw.route_by_http_user.is_empty() {
                    block.insert(
                        "routeByHTTPUser".into(),
                        raw.route_by_http_user.clone().into(),
                    );
                }
                spec.insert("tcpmux".into(), serde_json::Value::Object(block));
            }
            "stcp" => {
                spec.insert("stcp".into(), serde_json::Value::Object(block));
            }
            "sudp" => {
                spec.insert("sudp".into(), serde_json::Value::Object(block));
            }
            "xtcp" => {
                spec.insert("xtcp".into(), serde_json::Value::Object(block));
            }
            _ => {}
        }
        return serde_json::Value::Object(spec);
    }
    // 无原始配置的兜底（单测 / 旧路径）：从路由表 + 端口表还原。
    let mut block = v2_spec_base_from_view(v);
    let mut domains = v.vhost.domains.clone();
    domains.sort();
    match v.proxy_type.as_str() {
        "tcp" | "udp" => {
            if let Some(port) = v.remote_port {
                block.insert("remotePort".into(), port.into());
            }
            spec.insert(v.proxy_type.clone(), serde_json::Value::Object(block));
        }
        "http" => {
            insert_if_nonempty_vec(&mut block, "customDomains", &domains);
            insert_if_nonempty_vec(&mut block, "locations", &v.vhost.locations);
            if !v.vhost.host_header_rewrite.is_empty() {
                block.insert(
                    "hostHeaderRewrite".into(),
                    v.vhost.host_header_rewrite.clone().into(),
                );
            }
            spec.insert("http".into(), serde_json::Value::Object(block));
        }
        "https" => {
            insert_if_nonempty_vec(&mut block, "customDomains", &domains);
            spec.insert("https".into(), serde_json::Value::Object(block));
        }
        "tcpmux" => {
            insert_if_nonempty_vec(&mut block, "customDomains", &domains);
            if !v.vhost.route_by_http_user.is_empty() {
                block.insert(
                    "routeByHTTPUser".into(),
                    v.vhost.route_by_http_user.clone().into(),
                );
            }
            block.insert("multiplexer".into(), "httpconnect".into());
            spec.insert("tcpmux".into(), serde_json::Value::Object(block));
        }
        "stcp" => {
            spec.insert("stcp".into(), serde_json::Value::Object(block));
        }
        "sudp" => {
            spec.insert("sudp".into(), serde_json::Value::Object(block));
        }
        "xtcp" => {
            spec.insert("xtcp".into(), serde_json::Value::Object(block));
        }
        _ => {}
    }
    serde_json::Value::Object(spec)
}

/// 官方 v1 `ProxyStatsInfo.lastStartTime/lastCloseTime` 的格式
/// （Go `"01-02 15:04:05"`，服务器**本地时区**）。
fn proxy_time_string(unix_secs: i64) -> String {
    if unix_secs <= 0 {
        return String::new();
    }
    crate::observability::local_time_string(unix_secs)
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// 在线但还没有官方统计的代理：按官方 7 天空数组形状给零值。
fn empty_traffic_history() -> Vec<crate::observability::ProxyTrafficPoint> {
    // 官方 `DateCounter` 按本地日历日分桶；日期字符串也用本地日期，
    // 否则东八区 00:00–08:00 之间会显示成昨天。
    let today = crate::observability::local_day_for(now_unix_secs());
    (0..crate::observability::PROXY_TRAFFIC_DAYS as i64)
        .rev()
        .map(|age| crate::observability::ProxyTrafficPoint {
            day: today - age,
            traffic_in: 0,
            traffic_out: 0,
        })
        .collect()
}

fn v2_proxy_traffic_json(name: &str, v: &ProxyView) -> serde_json::Value {
    let fallback = empty_traffic_history();
    let history = if v.traffic_history.is_empty() {
        &fallback
    } else {
        &v.traffic_history
    };
    let mut points: Vec<serde_json::Value> = Vec::with_capacity(7);
    for point in history {
        points.push(serde_json::json!({
            "date": crate::observability::local_date_string_for_day(point.day),
            "trafficIn": point.traffic_in,
            "trafficOut": point.traffic_out,
        }));
    }
    serde_json::json!({
        "name": name,
        "unit": "bytes",
        "granularity": "day",
        "history": points,
    })
}

/// 官方 v1 `/api/traffic/{name}`：`trafficIn/Out` 从今天往前数（索引 0 = 今天）。
fn v1_traffic_arrays(v: &ProxyView) -> (Vec<u64>, Vec<u64>) {
    let fallback = empty_traffic_history();
    let history = if v.traffic_history.is_empty() {
        &fallback
    } else {
        &v.traffic_history
    };
    let mut traffic_in: Vec<u64> = history.iter().rev().map(|p| p.traffic_in).collect();
    let mut traffic_out: Vec<u64> = history.iter().rev().map(|p| p.traffic_out).collect();
    traffic_in.resize(7, 0);
    traffic_out.resize(7, 0);
    (traffic_in, traffic_out)
}

// ---------------------------------------------------------------------------
// 在线代理视图：把注册表 / 端口表 / vhost 路由表的信息拼成官方 conf 所需数据
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
struct VhostConf {
    kind: Option<VhostKind>,
    domains: Vec<String>,
    locations: Vec<String>,
    host_header_rewrite: String,
    // 官方 v1 HTTPOutConf / v2 spec 都不回显这些字段（HTTPUser/Password、
    // RouteByHTTPUser、请求/响应头）；仍保留登记，便于兜底/后续扩展。
    #[allow(dead_code)]
    http_user: String,
    #[allow(dead_code)]
    http_password: String,
    route_by_http_user: String,
    group: String,
    group_key: String,
    #[allow(dead_code)]
    request_headers: BTreeMap<String, String>,
    #[allow(dead_code)]
    response_headers: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default)]
struct ProxyView {
    name: String,
    proxy_type: String,
    user: String,
    client_id: String,
    run_id: String,
    remote_port: Option<u16>,
    cur_conns: i64,
    /// 当前是否在线（已下线但被官方统计保留的代理为 false）。
    online: bool,
    use_encryption: bool,
    use_compression: bool,
    bandwidth_bytes: u64,
    bandwidth_mode: String,
    vhost: VhostConf,
    /// 官方 `lastStartAt` / `lastCloseAt`（Unix 秒，0 = 未知 / 无）。
    last_start_at: i64,
    last_close_at: i64,
    today_traffic_in: u64,
    today_traffic_out: u64,
    /// 按日流量（旧 → 新，7 天，最后一项为今天）；在线但尚无统计时为空。
    traffic_history: Vec<crate::observability::ProxyTrafficPoint>,
    /// 注册时收到的原始 `NewProxy`（官方 conf/spec 原样回显 `subdomain`、
    /// `annotations`、`metadatas`、未补默认值的 `locations`、`groupKey`、
    /// `bandwidthLimit` 原文等）。`None` 只出现在单测直接 `add_proxy` 的
    /// 旧路径；此时按路由表 / 端口表尽量还原（与官方默认语义一致）。
    wire: Option<Arc<nfrp_common::frp::msg::NewProxy>>,
}

fn find_proxy<'a>(
    views: &'a [ProxyView],
    proxy_type: Option<&str>,
    name: &str,
) -> Option<&'a ProxyView> {
    views
        .iter()
        .find(|v| v.name == name && proxy_type.is_none_or(|t| v.proxy_type == t))
}

fn proxy_views(registry: &Registry) -> Vec<ProxyView> {
    // 官方 `mem.ProxyStatistics`：按代理名保留在线 + 已下线记录，直到 prune。
    // 在线视图来自真实注册表（刷新 user/clientID/类型/配置），离线视图只保留
    // 官方统计里有的字段（类型、归属、流量、启停时间）。
    let mut stats: HashMap<String, crate::observability::ProxyStatsSnapshot> = registry
        .official_proxy_stats()
        .into_iter()
        .map(|stat| (stat.name.clone(), stat))
        .collect();
    // 公网端口（tcp / udp）→ remotePort；在途数只取该客户端自己的后端。
    // 不能按 proxy name 单键：NFRP 允许两个客户端用同一个 wire 名挂在不同
    // 端口（官方 frps 会拒绝重名，NFRP 不会），只按名字会把端口 / curConns
    // 归到错误的客户端。`(run_id, proxy_name)` 才是 NFRP 的真实身份。
    let mut ports: HashMap<(String, String), (u16, &'static str)> = HashMap::new();
    let mut loads: HashMap<(String, String), usize> = HashMap::new();
    for backend in registry.port_backend_loads() {
        let key = (backend.run_id, backend.proxy_name);
        ports
            .entry(key.clone())
            .or_insert((backend.port, backend.proto.as_str()));
        *loads.entry(key).or_default() += backend.load;
    }
    // 非端口代理（http/https/tcpmux/stcp/xtcp/sudp）没有 `backend_loads`；
    // curConns 取 `ConnGuard::for_proxy` 维护的按代理在途连接数。端口代理
    // 仍用端口后端在途数（`backend_loads`，含排队等工作连接的连接）。
    let mut series_conns: HashMap<(String, String), i64> = registry.proxy_active_connections();
    // vhost 路由按 (run_id, proxy_name) 聚合：一个代理可有多个域名 / location。
    let mut vhosts: HashMap<(String, String), VhostConf> = HashMap::new();
    if let Some(table) = registry.vhosts() {
        for route in table.routes() {
            let entry = vhosts
                .entry((route.client.run_id(), route.proxy_name.clone()))
                .or_default();
            entry.kind.get_or_insert(route.kind);
            if !entry.domains.contains(&route.domain) {
                entry.domains.push(route.domain.clone());
            }
            for location in &route.locations {
                if !entry.locations.contains(location) {
                    entry.locations.push(location.clone());
                }
            }
            if entry.host_header_rewrite.is_empty() {
                entry.host_header_rewrite = route.rewrite_host.clone();
            }
            if entry.http_user.is_empty() {
                entry.http_user = route.http_user.clone();
            }
            if entry.http_password.is_empty() {
                entry.http_password = route.http_pwd.clone();
            }
            if entry.route_by_http_user.is_empty() {
                entry.route_by_http_user = route.route_by_http_user.clone();
            }
            if entry.group.is_empty() {
                entry.group = route.group.clone();
            }
            if entry.group_key.is_empty() {
                entry.group_key = route.group_key.clone();
            }
            for (k, v) in &route.req_headers {
                entry.request_headers.insert(k.clone(), v.clone());
            }
            for (k, v) in &route.resp_headers {
                entry.response_headers.insert(k.clone(), v.clone());
            }
        }
    }

    let mut out = Vec::new();
    for client in registry.clients() {
        let state = registry.get(&client.run_id);
        for name in &client.proxies {
            let (mut proxy_type, flags, bandwidth) = match &state {
                Some(s) => (
                    s.proxy_type(name),
                    s.proxy_flags(name),
                    s.proxy_bandwidth(name),
                ),
                None => (String::new(), (false, false), (0, String::new())),
            };
            let vhost = vhosts
                .remove(&(client.run_id.clone(), name.clone()))
                .unwrap_or_default();
            let key = (client.run_id.clone(), name.clone());
            if proxy_type.is_empty() {
                // 兜底：老数据/测试里可能没回填类型，从 vhost 路由或端口协议推断。
                proxy_type = vhost
                    .kind
                    .map(|k| k.label().to_string())
                    .or_else(|| ports.get(&key).map(|(_, t)| (*t).to_string()))
                    .unwrap_or_default();
            }
            let remote_port = if matches!(proxy_type.as_str(), "tcp" | "udp") {
                ports.get(&key).map(|(port, _)| *port)
            } else {
                None
            };
            let cur_conns = if matches!(proxy_type.as_str(), "tcp" | "udp") {
                loads.get(&key).copied().unwrap_or(0) as i64
            } else {
                series_conns
                    .remove(&(name.clone(), proxy_type.clone()))
                    .unwrap_or(0)
                    .max(0)
            };
            let stat = stats.get(name).filter(|stat| stat.proxy_type == proxy_type);
            let wire = state.as_ref().and_then(|s| s.proxy_api_config(name));
            let (last_start_at, last_close_at, today_traffic_in, today_traffic_out, history) =
                match stat {
                    Some(stat) => (
                        stat.last_start_at,
                        stat.last_close_at,
                        stat.today_traffic_in,
                        stat.today_traffic_out,
                        stat.history.clone(),
                    ),
                    None => (0, 0, 0, 0, Vec::new()),
                };
            stats.remove(name);
            out.push(ProxyView {
                name: name.clone(),
                proxy_type,
                user: client.user.clone(),
                client_id: client.client_id.clone(),
                run_id: client.run_id.clone(),
                remote_port,
                cur_conns,
                online: true,
                use_encryption: flags.0,
                use_compression: flags.1,
                bandwidth_bytes: bandwidth.0,
                bandwidth_mode: bandwidth.1,
                vhost,
                last_start_at,
                last_close_at,
                today_traffic_in,
                today_traffic_out,
                traffic_history: history,
                wire,
            });
        }
    }
    // 只有官方统计里才有的条目 = 已下线代理。
    for (name, stat) in stats {
        out.push(ProxyView {
            name,
            proxy_type: stat.proxy_type,
            user: stat.user,
            client_id: stat.client_id,
            online: false,
            last_start_at: stat.last_start_at,
            last_close_at: stat.last_close_at,
            today_traffic_in: stat.today_traffic_in,
            today_traffic_out: stat.today_traffic_out,
            traffic_history: stat.history,
            ..ProxyView::default()
        });
    }
    out.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.run_id.cmp(&b.run_id)));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pool::ClientState;
    use crate::registry::ServerLimits;
    use crate::vhost::VhostTable;

    fn reg() -> Arc<Registry> {
        Arc::new(Registry::unlimited())
    }

    fn cfg() -> Arc<ServerConfig> {
        Arc::new(ServerConfig::default())
    }

    /// 造一个只用于 API 单测的客户端（不建立真实控制连接）。
    fn make_client(user: &str, client_id: &str, run_id: &str) -> Arc<ClientState> {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<crate::CtrlCmd>();
        std::mem::forget(rx);
        let (conn, backlog, proxy) = ServerLimits::default().per_client();
        Arc::new(ClientState::new(
            run_id.into(),
            client_id.into(),
            user.into(),
            tx,
            std::time::Duration::from_secs(60),
            std::time::Duration::from_secs(10),
            Default::default(),
            false,
            nfrp_common::frp::WireVersion::V1,
            conn,
            backlog,
            0,
            proxy,
            "127.0.0.1".parse::<std::net::IpAddr>().unwrap(),
        ))
    }

    /// 登记一个在线客户端，并把它的一条代理挂到真实的 `Registry` 端口表上。
    #[allow(clippy::too_many_arguments)]
    fn register_port(
        reg: &Registry,
        user: &str,
        client_id: &str,
        run_id: &str,
        proxy_name: &str,
        proto: PortProtocol,
        port: u16,
        group: &str,
    ) -> Arc<ClientState> {
        let c = make_client(user, client_id, run_id);
        let slot = reg.insert(c.clone()).expect("登记客户端");
        c.set_limit_guard(Some(slot));
        let permit = c.reserve_proxy().expect("还有代理名额");
        c.add_proxy(proxy_name.to_string(), Some(port), permit);
        reg.note_proxy_started(proxy_name, proto.as_str(), user, client_id);
        reg.reserve_port(proto, port, group, "", proxy_name, c.clone())
            .expect("占用端口");
        c
    }

    async fn ports_data(reg: &Arc<Registry>, query: &str) -> (u16, serde_json::Value) {
        let r = route(reg, &cfg(), "GET", "/api/v2/ports", query, "")
            .await
            .expect("v2 路径");
        (r.status, body_of(&r))
    }

    fn body_of(r: &Response) -> serde_json::Value {
        serde_json::from_str(&r.body).expect("v2 的响应必须是合法 JSON")
    }

    /// v1 的路径必须原样放行 —— 这是"v1 零行为变化"的底线。
    #[tokio::test]
    async fn 非_v2_路径返回_none() {
        for p in [
            "/api/status",
            "/api/status.json",
            "/metrics",
            "/",
            "/api/proxies/add",
            "/api/healthz",
        ] {
            let r = route(&reg(), &cfg(), "GET", p, "", "").await;
            assert!(r.is_none(), "{p} 不该被 v2 拦下");
        }
    }

    #[tokio::test]
    async fn 版本信息带_api_与线协议() {
        let r = route(&reg(), &cfg(), "GET", "/api/v2/version", "", "")
            .await
            .expect("v2 路径");
        assert_eq!(r.status, 200);
        let v = body_of(&r);
        assert_eq!(v["api"], "v2");
        assert_eq!(v["data"]["api"], "v2");
        assert!(v["data"]["server"].is_string());
        assert_eq!(v["data"]["wire_protocols"][0], "v1");
        assert_eq!(v["data"]["wire_protocols"][1], "v2");
    }

    /// 列表接口没数据时也要给出完整的分页元信息。
    #[tokio::test]
    async fn 空列表也有分页元信息() {
        // 全量枚举现在要显式 ?all=1
        let r = route(&reg(), &cfg(), "GET", "/api/v2/clients", "?all=1", "")
            .await
            .expect("v2 路径");
        let v = body_of(&r);
        assert_eq!(v["data"].as_array().unwrap().len(), 0);
        assert_eq!(v["pagination"]["page"], 1);
        assert_eq!(v["pagination"]["page_size"], DEFAULT_PAGE_SIZE);
        assert_eq!(v["pagination"]["total"], 0);
        assert_eq!(v["pagination"]["total_pages"], 1, "空集合也算 1 页");
    }

    #[tokio::test]
    async fn 未知路径是_官方纯文本_404() {
        let r = route(&reg(), &cfg(), "GET", "/api/v2/nope", "", "")
            .await
            .expect("v2 路径");
        assert_eq!(r.status, 404);
        // 官方 gorilla/mux 的未命中路由：纯文本 404，不是 JSON 信封。
        assert_eq!(r.body, "404 page not found\n");
        // 官方 `/api/v2` 与 `/api/v2/` 也未注册（NFRP 以前把它们当 version 别名）。
        for p in ["/api/v2", "/api/v2/"] {
            let r = route(&reg(), &cfg(), "GET", p, "", "")
                .await
                .expect("v2 路径");
            assert_eq!(r.status, 404, "{p}");
            assert_eq!(r.body, "404 page not found\n", "{p}");
        }
    }

    /// 路径对、方法错 → 官方 405 空 body（不是 404，也不是 NFRP JSON 信封）。
    #[tokio::test]
    async fn 方法不对是_405() {
        let r = route(&reg(), &cfg(), "DELETE", "/api/v2/clients", "", "")
            .await
            .expect("v2 路径");
        assert_eq!(r.status, 405);
        assert!(r.body.is_empty(), "官方 v2 405 空 body：{:?}", r.body);
    }

    #[tokio::test]
    async fn 分页参数非法要报错而不是静默用默认值() {
        // 默认官方信封：分页参数拼写是 `page` / `pageSize`，错误也用官方
        // `{code:400,msg,data:null}` 形状。
        for (bad, needle) in [
            ("?page=0", "page must be a positive integer"),
            ("?page=abc", "page must be a positive integer"),
            ("?pageSize=0", "pageSize must be a positive integer"),
            ("?all=1&page=0", "page"),
        ] {
            let r = route(&reg(), &cfg(), "GET", "/api/v2/clients", bad, "")
                .await
                .expect("v2 路径");
            assert_eq!(r.status, 400, "{bad} 应当被拒");
            let v = body_of(&r);
            if bad.starts_with("?all=") {
                assert_eq!(v["error"]["code"], code::BAD_REQUEST, "{bad}: {v}");
            } else {
                assert_eq!(v["code"], 400, "{bad}: {v}");
                assert!(v["msg"].as_str().unwrap().contains(needle), "{bad}: {v}");
                assert!(v["data"].is_null(), "{bad}: {v}");
            }
        }
        // 原生 NFRP 形状（`page_size` 拼写）仍回 NFRP 错误信封。
        for bad in ["?page_size=0", "?page_size=abc"] {
            let r = route(&reg(), &cfg(), "GET", "/api/v2/clients", bad, "")
                .await
                .expect("v2 路径");
            assert_eq!(r.status, 400, "{bad} 应当被拒");
            assert_eq!(body_of(&r)["error"]["code"], code::BAD_REQUEST);
        }
    }

    #[tokio::test]
    async fn page_size_超上限被拒() {
        let r = route(
            &reg(),
            &cfg(),
            "GET",
            "/api/v2/clients",
            &format!("?all=1&page_size={}", MAX_PAGE_SIZE + 1),
            "",
        )
        .await
        .expect("v2 路径");
        assert_eq!(r.status, 400);
        assert!(body_of(&r)["error"]["message"]
            .as_str()
            .unwrap()
            .contains(&MAX_PAGE_SIZE.to_string()));
    }

    /// 驼峰写法也要认（前端习惯）。
    #[test]
    fn page_size_驼峰也能解析() {
        assert_eq!(
            Page::from_query(&parse_query("pageSize=5")).unwrap().size,
            5
        );
        assert_eq!(
            Page::from_query(&parse_query("page_size=5")).unwrap().size,
            5
        );
    }

    #[test]
    fn 分页偏移与总页数() {
        let p = Page { page: 3, size: 20 };
        assert_eq!(p.offset(), 40);
        assert_eq!(p.total_pages(0), 1);
        assert_eq!(p.total_pages(1), 1);
        assert_eq!(p.total_pages(20), 1);
        assert_eq!(p.total_pages(21), 2);
        assert_eq!(p.total_pages(120), 6);
        // page=1 的 offset 必须是 0，否则第一页会凭空少几条
        assert_eq!(Page { page: 1, size: 20 }.offset(), 0);
    }

    #[test]
    fn query_解析与百分号解码() {
        let q = parse_query("user=%E5%BC%A0%E4%B8%89&q=a+b&empty=&flag");
        assert_eq!(q.get("user").unwrap(), "张三");
        assert_eq!(q.get("q").unwrap(), "a b", "`+` 要当空格");
        assert_eq!(q.get("empty").unwrap(), "");
        assert_eq!(q.get("flag").unwrap(), "", "没有 = 的键当作空值");
    }

    /// 非法百分号序列不能被静默吃掉 —— 宁可原样保留，也别改用户的数据。
    /// 非法百分号序列不能被静默吃掉 —— 这条规则现在住在 `common::http1`，
    /// 两个面板共用同一份实现，这里只确认引用接对了。
    #[test]
    fn 非法百分号序列原样保留() {
        use nfrp_common::http1::percent_decode;
        assert_eq!(percent_decode("a%zzb"), "a%zzb");
        assert_eq!(percent_decode("100%"), "100%");
        assert_eq!(percent_decode("%4"), "%4");
    }

    #[tokio::test]
    async fn 写接口缺字段给出带_hint_的_400() {
        let r = route(
            &reg(),
            &cfg(),
            "POST",
            "/api/v2/proxies/add",
            "",
            r#"{"proxy":{"name":"x","type":"tcp"}}"#,
        )
        .await
        .expect("v2 路径");
        assert_eq!(r.status, 400);
        let v = body_of(&r);
        assert_eq!(v["error"]["code"], code::BAD_REQUEST);
        assert!(
            v["error"]["details"]["hint"].is_string(),
            "要给出怎么拿到 run_id"
        );
    }

    #[tokio::test]
    async fn 请求体不是_json_是_400() {
        let r = route(&reg(), &cfg(), "POST", "/api/v2/clients/kick", "", "{不是")
            .await
            .expect("v2 路径");
        assert_eq!(r.status, 400);
        assert_eq!(body_of(&r)["error"]["code"], code::BAD_REQUEST);
    }

    /// 客户端不在线 → 404（资源不存在），不是 400。
    #[tokio::test]
    async fn 客户端不在线归类为_404() {
        let r = route(
            &reg(),
            &cfg(),
            "POST",
            "/api/v2/clients/kick",
            "",
            r#"{"run_id":"nope"}"#,
        )
        .await
        .expect("v2 路径");
        assert_eq!(r.status, 404);
        assert_eq!(body_of(&r)["error"]["code"], code::NOT_FOUND);
    }

    #[tokio::test]
    async fn 状态里带出特性开关() {
        let reg = reg();
        let r = route(&reg, &cfg(), "GET", "/api/v2/status", "", "")
            .await
            .expect("v2 路径");
        let v = body_of(&r);
        assert!(v["data"]["metrics"]["uptime_secs"].is_number());
        assert_eq!(v["data"]["counts"]["clients"], 0);
        assert_eq!(v["data"]["features"]["p2p"], false);
        assert_eq!(v["data"]["features"]["vnet"], false);
        // 审计默认关闭 —— 面板要靠这个字段决定显不显示那一栏
        assert_eq!(v["data"]["features"]["audit"], false);
        assert_eq!(v["data"]["audit"]["enabled"], false);

        // 挂上 vhost 表之后 features 要跟着变
        reg.attach_vhosts(Arc::new(VhostTable::default()));
        let r = route(&reg, &cfg(), "GET", "/api/v2/status", "", "")
            .await
            .expect("v2 路径");
        assert_eq!(body_of(&r)["data"]["features"]["vhost"], true);
    }

    /// 审计默认关闭时，接口不该回一个"空错误"让人以为坏了。
    #[tokio::test]
    async fn 审计关闭时给出说明() {
        // 审计日志含全部租户信息，全量枚举要显式确认
        let r = route(&reg(), &cfg(), "GET", "/api/v2/audit", "?all=1", "")
            .await
            .expect("v2 路径");
        assert_eq!(r.status, 200);
        let v = body_of(&r);
        assert!(v["notice"].as_str().unwrap().contains("audit"));
        assert_eq!(v["data"].as_array().unwrap().len(), 0);
    }

    // ------------------------------------------------------------------
    // 读接口不得默认全量枚举
    // ------------------------------------------------------------------

    /// 不带过滤条件时必须要求显式 `?all=1`。
    ///
    /// 原先 `user` 为空即返回全平台数据，而 `run_id` / 代理名正是
    /// `POST /clients/kick` 与 `/proxies/remove` 的**主键** ——
    /// 读接口直接喂出了写接口所需的全部标识。
    #[tokio::test]
    async fn 读接口不得默认全量枚举() {
        // `/clients`、`/proxies` 现在默认走官方信封：不带参数必须 200，且是
        // `{code,msg,data:{items}}`。原生 NFRP 门禁仍可通过 `?all=1` 选择。
        for path in ["/api/v2/clients", "/api/v2/proxies"] {
            let r = route(&reg(), &cfg(), "GET", path, "", "")
                .await
                .expect("v2 路径");
            assert_eq!(r.status, 200, "{path} 默认应回官方列表");
            let v = body_of(&r);
            assert_eq!(v["code"], 200, "{path} 默认应是官方信封：{v}");
            assert!(v["data"]["items"].is_array(), "{path}: {v}");

            for q in ["?all=1", "?user=alice", "?user=", "?format=nfrp&all=1"] {
                let r = route(&reg(), &cfg(), "GET", path, q, "")
                    .await
                    .expect("v2 路径");
                assert_eq!(r.status, 200, "{path} {q} 应放行原生列表");
            }
        }
        for path in ["/api/v2/visitors", "/api/v2/ports", "/api/v2/audit"] {
            // 不带任何参数 ⇒ 必须 400，并告诉调用方怎么显式确认
            let r = route(&reg(), &cfg(), "GET", path, "", "")
                .await
                .expect("v2 路径");
            assert_eq!(r.status, 400, "{path} 不带参数时应要求显式确认");
            let msg = body_of(&r)["error"]["message"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            assert!(msg.contains("all=1"), "{path} 的提示要点明 ?all=1：{msg}");

            // 显式 ?all=1 ⇒ 放行
            let r = route(&reg(), &cfg(), "GET", path, "?all=1", "")
                .await
                .expect("v2 路径");
            assert_eq!(r.status, 200, "{path} 带 ?all=1 时应放行");

            // 任一过滤条件 ⇒ 放行（不需要 all）
            let r = route(&reg(), &cfg(), "GET", path, "?user=alice", "")
                .await
                .expect("v2 路径");
            assert_eq!(r.status, 200, "{path} 带 ?user= 时应放行");

            // 空值不算过滤条件（`?user=` 与不传等价）
            let r = route(&reg(), &cfg(), "GET", path, "?user=", "")
                .await
                .expect("v2 路径");
            assert_eq!(r.status, 400, "{path} 的 ?user= 为空时仍需显式确认");
        }

        // `/status` 与 `/version` 只回聚合计数 ⇒ **不适用**该门槛；
        // `/ports` 会带出 wire 代理名与真实客户端标识，因此已并入上面的门槛循环。
        for path in ["/api/v2/status", "/api/v2/version"] {
            let r = route(&reg(), &cfg(), "GET", path, "", "")
                .await
                .expect("v2 路径");
            assert_eq!(r.status, 200, "{path} 不含租户标识，不该被门槛挡住");
        }
    }

    /// `?all=` 的取值容错：1/true/yes 都认，大小写不敏感。
    #[tokio::test]
    async fn all_参数的取值容错() {
        for v in ["1", "true", "TRUE", "True", "yes", "YES", " 1 "] {
            let r = route(
                &reg(),
                &cfg(),
                "GET",
                "/api/v2/clients",
                &format!("?all={v}"),
                "",
            )
            .await
            .expect("v2 路径");
            assert_eq!(r.status, 200, "all={v:?} 应被认作确认");
        }
        for v in ["0", "false", "no", "", "x"] {
            let r = route(
                &reg(),
                &cfg(),
                "GET",
                "/api/v2/clients",
                &format!("?all={v}"),
                "",
            )
            .await
            .expect("v2 路径");
            assert_eq!(r.status, 400, "all={v:?} 不该被认作确认");
        }
    }

    // ------------------------------------------------------------------
    // v2 错误文案必须可脱敏
    // ------------------------------------------------------------------

    /// 关掉详细错误后，错误文案里**不得含任何租户标识**。
    ///
    /// 同一个错误在 `serve.rs` 的客户端路径上套了 `cfg.error_to_client()`，
    /// 面板这条路径原先**没套** —— 于是"域名 x 已被代理 alice.web 占用"
    /// 这类**别人的代理名**会被回显给调用方。
    #[tokio::test]
    async fn 关掉详细错误后_v2_不回显租户信息() {
        // 造一个必然报错的请求：页大小超上限
        let q = format!("?all=1&page_size={}", MAX_PAGE_SIZE + 1);

        // (1) 默认 true ⇒ 逐字不变（与官方一致，不能改行为）
        let r = route(&reg(), &cfg(), "GET", "/api/v2/clients", &q, "")
            .await
            .expect("v2 路径");
        assert_eq!(r.status, 400);
        let detailed = body_of(&r)["error"]["message"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(
            detailed.contains(&MAX_PAGE_SIZE.to_string()),
            "detailedErrorsToClient = true 时应回详细原因：{detailed}"
        );

        // (2) 关掉 ⇒ 只回通用文案，不含具体数值
        let mut c = (*cfg()).clone();
        c.detailed_errors_to_client = false;
        let c = Arc::new(c);
        let r = route(&reg(), &c, "GET", "/api/v2/clients", &q, "")
            .await
            .expect("v2 路径");
        assert_eq!(r.status, 400, "状态码不变 —— 调用方仍能区分错误类别");
        let v = body_of(&r);
        let redacted = v["error"]["message"].as_str().unwrap();
        assert!(
            !redacted.contains(&MAX_PAGE_SIZE.to_string()),
            "脱敏后不得再含具体配置值：{redacted}"
        );
        // 错误码必须保留（调用方编程依赖它，且它不含租户信息）
        assert_eq!(
            v["error"]["code"].as_str(),
            Some("bad_request"),
            "错误码要保留，否则关掉详细错误的部署无法自动化"
        );
        assert!(v["error"]["details"].is_null(), "details 整个去掉");
    }

    /// 脱敏开关对**成功响应**零影响（别修得过头）。
    #[tokio::test]
    async fn 脱敏开关不影响成功响应() {
        let mut c = (*cfg()).clone();
        c.detailed_errors_to_client = false;
        let r = route(&reg(), &cfg(), "GET", "/api/v2/version", "", "")
            .await
            .expect("v2 路径");
        assert_eq!(r.status, 200);
        assert_eq!(body_of(&r)["data"]["api"], "v2");
    }

    /// `/ports` 也应要求显式 `?all=1`：它带出 wire 代理名、client_id、user 和端口。
    #[tokio::test]
    async fn 端口列表需显式枚举() {
        let reg = reg();
        let (status, v) = ports_data(&reg, "").await;
        assert_eq!(status, 400);
        let msg = v["error"]["message"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        assert!(msg.contains("all=1"), "提示要点明 ?all=1：{msg}");

        let (status, v) = ports_data(&reg, "?all=1").await;
        assert_eq!(status, 200);
        assert!(v["data"].is_array());
    }

    /// `/ports` 的 `backends` 必须给出真实 `client_id`（不是 wire 代理名），
    /// 并带 `proxy_name` / `run_id` / `user`，能与 `/proxies`、`/clients` 直接 join。
    #[tokio::test]
    async fn 端口后端返回真实客户端标识且可连接其他读接口() {
        let reg = reg();
        register_port(
            &reg,
            "alice",
            "client-alice",
            "run-alice",
            "alice.web",
            PortProtocol::Tcp,
            6000,
            "",
        );
        register_port(
            &reg,
            "bob",
            "client-bob",
            "run-bob",
            "bob.api",
            PortProtocol::Tcp,
            6001,
            "",
        );
        // 同 group 的两个成员共享 6002；各自有独立的 client_id / run_id / 代理名。
        register_port(
            &reg,
            "alice",
            "client-alice-a",
            "run-alice-a",
            "alice.web-a",
            PortProtocol::Tcp,
            6002,
            "web",
        );
        register_port(
            &reg,
            "alice",
            "client-alice-b",
            "run-alice-b",
            "alice.web-b",
            PortProtocol::Tcp,
            6002,
            "web",
        );

        let (status, v) = ports_data(&reg, "?all=1").await;
        assert_eq!(status, 200);
        let ports = v["data"].as_array().unwrap().clone();
        assert_eq!(ports.len(), 3, "6000、6001 与共享的 6002 各一条：{ports:?}");

        let port = |n: u64| {
            ports
                .iter()
                .find(|p| p["port"] == n)
                .unwrap_or_else(|| panic!("缺端口 {n}: {ports:?}"))
        };
        let solo = &port(6000)["backends"][0];
        assert_eq!(solo["proxy_name"], "alice.web");
        assert_eq!(
            solo["client_id"], "client-alice",
            "不能把 wire 代理名当成 client_id"
        );
        assert_eq!(solo["run_id"], "run-alice");
        assert_eq!(solo["user"], "alice");
        assert_eq!(solo["load"], 0);
        assert_eq!(port(6001)["backends"][0]["client_id"], "client-bob");

        let group = port(6002)["backends"].as_array().unwrap();
        assert_eq!(group.len(), 2);
        let mut got: Vec<(&str, &str, &str, &str)> = group
            .iter()
            .map(|b| {
                (
                    b["proxy_name"].as_str().unwrap(),
                    b["client_id"].as_str().unwrap(),
                    b["run_id"].as_str().unwrap(),
                    b["user"].as_str().unwrap(),
                )
            })
            .collect();
        got.sort_unstable();
        assert_eq!(
            got,
            vec![
                ("alice.web-a", "client-alice-a", "run-alice-a", "alice"),
                ("alice.web-b", "client-alice-b", "run-alice-b", "alice"),
            ]
        );

        // 每个 backend 的 (proxy_name, client_id, run_id, user) 都应能在
        // /proxies 与 /clients 中找到同一条记录（一致 join）。
        let proxies = body_of(
            &route(&reg, &cfg(), "GET", "/api/v2/proxies", "?all=1", "")
                .await
                .expect("v2 路径"),
        );
        let clients = body_of(
            &route(&reg, &cfg(), "GET", "/api/v2/clients", "?all=1", "")
                .await
                .expect("v2 路径"),
        );
        let proxy_rows = proxies["data"].as_array().unwrap();
        let client_rows = clients["data"].as_array().unwrap();
        for p in &ports {
            for b in p["backends"].as_array().unwrap() {
                assert!(
                    proxy_rows.iter().any(|row| {
                        row.get("name") == b.get("proxy_name")
                            && row.get("client_id") == b.get("client_id")
                            && row.get("run_id") == b.get("run_id")
                            && row.get("user") == b.get("user")
                    }),
                    "backend {b} 在 /proxies 里应能按同名字段 join"
                );
                assert!(
                    client_rows.iter().any(|row| {
                        row.get("client_id") == b.get("client_id")
                            && row.get("run_id") == b.get("run_id")
                            && row.get("user") == b.get("user")
                            && row
                                .get("proxy_names")
                                .and_then(serde_json::Value::as_array)
                                .is_some_and(|names| {
                                    names.iter().any(|n| Some(n) == b.get("proxy_name"))
                                })
                    }),
                    "backend {b} 在 /clients 里应能 join"
                );
            }
        }
    }

    /// 过滤条件与 `/proxies` 同口径：user / client（run_id 或 client_id）/ q，
    /// 且只回命中的 backend，不能拿一个被忽略的过滤条件绕过 `?all=1`。
    #[tokio::test]
    async fn 端口列表的过滤条件与_proxies_同口径() {
        let reg = reg();
        for args in [
            (
                "alice",
                "client-alice",
                "run-alice",
                "alice.web",
                6000u16,
                "",
            ),
            ("bob", "client-bob", "run-bob", "bob.api", 6001, ""),
            (
                "alice",
                "client-alice-a",
                "run-alice-a",
                "alice.web-a",
                6002,
                "web",
            ),
            (
                "alice",
                "client-alice-b",
                "run-alice-b",
                "alice.web-b",
                6002,
                "web",
            ),
        ] {
            register_port(
                &reg,
                args.0,
                args.1,
                args.2,
                args.3,
                PortProtocol::Tcp,
                args.4,
                args.5,
            );
        }

        let numbers = |v: &serde_json::Value| -> Vec<u64> {
            let mut p: Vec<u64> = v["data"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| x["port"].as_u64().unwrap())
                .collect();
            p.sort_unstable();
            p
        };

        let (status, v) = ports_data(&reg, "?user=alice").await;
        assert_eq!(status, 200);
        assert_eq!(numbers(&v), vec![6000, 6002]);
        assert!(
            v["data"].as_array().unwrap().iter().all(|p| p["backends"]
                .as_array()
                .unwrap()
                .iter()
                .all(|b| b["user"] == "alice")),
            "按 user 过滤后不得混入其他租户"
        );

        let (status, v) = ports_data(&reg, "?client=client-bob").await;
        assert_eq!(status, 200);
        assert_eq!(numbers(&v), vec![6001]);

        // client 参数也接受 run_id（与 /proxies 一致）。
        let (status, v) = ports_data(&reg, "?client=run-bob").await;
        assert_eq!(status, 200);
        assert_eq!(numbers(&v), vec![6001]);

        // 共享端口的 group 成员按 client 过滤只回命中成员。
        let (status, v) = ports_data(&reg, "?client=client-alice-a").await;
        assert_eq!(status, 200);
        assert_eq!(numbers(&v), vec![6002]);
        let members = v["data"][0]["backends"].as_array().unwrap();
        assert_eq!(members.len(), 1);
        assert_eq!(members[0]["client_id"], "client-alice-a");

        // q 对 wire 代理名做大小写不敏感的子串匹配。
        let (status, v) = ports_data(&reg, "?q=WEB").await;
        assert_eq!(status, 200);
        assert_eq!(numbers(&v), vec![6000, 6002]);

        let (status, v) = ports_data(&reg, "?user=bob&q=api").await;
        assert_eq!(status, 200);
        assert_eq!(numbers(&v), vec![6001]);

        let (status, v) = ports_data(&reg, "?user=nobody").await;
        assert_eq!(status, 200);
        assert!(v["data"].as_array().unwrap().is_empty());
    }

    /// 同一 wire 代理名可以被同租户的两个客户端分别注册。不同端口的单成员
    /// 后端仍必须回各自的真实 client_id，不能按名字随便配一个。
    #[tokio::test]
    async fn 同名代理在不同端口上仍各自返回真实客户端标识() {
        let reg = reg();
        register_port(
            &reg,
            "alice",
            "client-one",
            "run-one",
            "alice.web",
            PortProtocol::Tcp,
            6100,
            "",
        );
        register_port(
            &reg,
            "alice",
            "client-two",
            "run-two",
            "alice.web",
            PortProtocol::Tcp,
            6101,
            "",
        );
        let (status, v) = ports_data(&reg, "?all=1").await;
        assert_eq!(status, 200);
        let ports = v["data"].as_array().unwrap();
        let one = ports.iter().find(|p| p["port"] == 6100).unwrap();
        let two = ports.iter().find(|p| p["port"] == 6101).unwrap();
        assert_eq!(one["backends"][0]["proxy_name"], "alice.web");
        assert_eq!(two["backends"][0]["proxy_name"], "alice.web");
        assert_eq!(one["backends"][0]["client_id"], "client-one");
        assert_eq!(two["backends"][0]["client_id"], "client-two");

        // 官方代理 API 同样不能把同名代理的 remotePort / curConns 混为一谈。
        let held = reg
            .pick_and_hold(PortProtocol::Tcp, 6100)
            .expect("6100 端口应能取到后端");
        let (_, v) = v1_resp(&reg, &cfg(), "GET", "/api/proxy/tcp", "");
        let proxies = v["proxies"].as_array().unwrap();
        assert_eq!(proxies.len(), 2);
        let one_v1 = proxies
            .iter()
            .find(|p| p["clientID"] == "client-one")
            .expect("client-one 的代理");
        let two_v1 = proxies
            .iter()
            .find(|p| p["clientID"] == "client-two")
            .expect("client-two 的代理");
        assert_eq!(one_v1["conf"]["remotePort"], 6100);
        assert_eq!(two_v1["conf"]["remotePort"], 6101);
        assert_eq!(one_v1["curConns"], 1);
        assert_eq!(two_v1["curConns"], 0);

        let (_, v) = v2_resp(&reg, &cfg(), "GET", "/api/v2/proxies", "?format=official").await;
        let items = v["data"]["items"].as_array().unwrap();
        assert_eq!(items.len(), 2);
        let one_v2 = items
            .iter()
            .find(|p| p["clientID"] == "client-one")
            .expect("client-one 的代理");
        let two_v2 = items
            .iter()
            .find(|p| p["clientID"] == "client-two")
            .expect("client-two 的代理");
        assert_eq!(one_v2["spec"]["tcp"]["remotePort"], 6100);
        assert_eq!(two_v2["spec"]["tcp"]["remotePort"], 6101);
        assert_eq!(one_v2["status"]["curConns"], 1);
        assert_eq!(two_v2["status"]["curConns"], 0);
        drop(held);

        let (_, v) = v1_resp(&reg, &cfg(), "GET", "/api/proxy/tcp", "");
        assert!(v["proxies"]
            .as_array()
            .unwrap()
            .iter()
            .all(|p| p["curConns"] == 0));
    }

    #[tokio::test]
    async fn 官方_v2_非端口代理_cur_conns_来自连接计数() {
        let reg = reg();
        let client = make_client("bob", "client-bob", "run-bob");
        let slot = reg.insert(client.clone()).expect("登记客户端");
        client.set_limit_guard(Some(slot));
        for (name, proxy_type) in [("bob.secret", "stcp"), ("bob.site", "http")] {
            let permit = client.reserve_proxy().expect("还有代理名额");
            client.add_proxy(name.to_string(), None, permit);
            client.set_proxy_type(name, proxy_type);
            reg.note_proxy_started(name, proxy_type, "bob", "client-bob");
        }
        let stcp = reg.metrics().proxy_series("bob.secret", "stcp");
        stcp.connection_opened();
        let http = reg.metrics().proxy_series("bob.site", "http");
        http.connection_opened();

        let (_, v) = v1_resp(&reg, &cfg(), "GET", "/api/proxy/stcp", "");
        assert_eq!(v["proxies"][0]["curConns"], 1);
        let (_, v) = v1_resp(&reg, &cfg(), "GET", "/api/proxy/http", "");
        assert_eq!(v["proxies"][0]["curConns"], 1);
        let (_, v) = v2_resp(&reg, &cfg(), "GET", "/api/v2/proxies/bob.secret", "").await;
        assert_eq!(v["data"]["status"]["curConns"], 1);
        let (_, v) = v2_resp(&reg, &cfg(), "GET", "/api/v2/proxies/bob.site", "").await;
        assert_eq!(v["data"]["status"]["curConns"], 1);
        let (_, v) = v2_resp(&reg, &cfg(), "GET", "/api/v2/clients/bob.client-bob", "").await;
        assert_eq!(v["data"]["status"]["curConns"], 2);
        assert_eq!(v["data"]["status"]["proxyCount"], 2);

        stcp.connection_closed();
        http.connection_closed();
        let (_, v) = v1_resp(&reg, &cfg(), "GET", "/api/proxy/stcp", "");
        assert_eq!(v["proxies"][0]["curConns"], 0);
        let (_, v) = v1_resp(&reg, &cfg(), "GET", "/api/proxy/http", "");
        assert_eq!(v["proxies"][0]["curConns"], 0);
    }

    /// 客户端进入 NLink 暂停续传窗口后暂时不在 `clients()` 里，但端口组成员
    /// 仍活着；`/ports` 仍应回真实身份，过滤也仍要生效。
    #[tokio::test]
    async fn 暂停续传期间端口仍返回真实客户端身份() {
        let reg = reg();
        register_port(
            &reg,
            "alice",
            "client-alice",
            "run-alice",
            "alice.web",
            PortProtocol::Tcp,
            6200,
            "",
        );
        let detached = reg.detach("run-alice").expect("detach 在线客户端");
        assert!(reg.clients().is_empty(), "暂停后不在在线客户端表里");

        let (status, v) = ports_data(&reg, "?all=1").await;
        assert_eq!(status, 200);
        assert_eq!(v["data"][0]["backends"][0]["client_id"], "client-alice");

        let (status, v) = ports_data(&reg, "?user=alice").await;
        assert_eq!(status, 200);
        assert_eq!(v["data"].as_array().unwrap().len(), 1);
        drop(detached);
    }

    #[test]
    fn 错误信封结构固定() {
        let e = ApiError::bad_request("坏了").with_details(serde_json::json!({"k": 1}));
        let v: serde_json::Value = serde_json::from_str(&e.to_json()).unwrap();
        assert_eq!(v["api"], "v2");
        assert_eq!(v["error"]["code"], "bad_request");
        assert_eq!(v["error"]["message"], "坏了");
        assert_eq!(v["error"]["details"]["k"], 1);
        // 没有 details 时不该出现 null 字段（前端 `if (d)` 判断会误判）
        let bare: serde_json::Value =
            serde_json::from_str(&ApiError::not_found("x").to_json()).unwrap();
        assert!(bare["error"].get("details").is_none());
    }

    // ------------------------------------------------------------------
    // 官方 frp v0.72.1 管理 API 兼容（Round 24，run/ROUND24-FEATURE-MATRIX.md §8）
    // ------------------------------------------------------------------

    use nfrp_common::config::PortRange;

    fn v1_resp(
        reg: &Arc<Registry>,
        c: &Arc<ServerConfig>,
        method: &str,
        path: &str,
        query: &str,
    ) -> (u16, serde_json::Value) {
        let r = route_official(reg, c, method, path, query)
            .unwrap_or_else(|| panic!("{method} {path} 应由官方 v1 兼容路由接管"));
        (r.status, body_of(&r))
    }

    async fn v2_resp(
        reg: &Arc<Registry>,
        c: &Arc<ServerConfig>,
        method: &str,
        path: &str,
        query: &str,
    ) -> (u16, serde_json::Value) {
        let r = route(reg, c, method, path, query, "")
            .await
            .expect("v2 路径");
        (r.status, body_of(&r))
    }

    fn add_unported_proxy(
        reg: &Registry,
        user: &str,
        client_id: &str,
        run_id: &str,
        name: &str,
        proxy_type: &str,
    ) {
        let c = make_client(user, client_id, run_id);
        let slot = reg.insert(c.clone()).expect("登记客户端");
        c.set_limit_guard(Some(slot));
        let permit = c.reserve_proxy().expect("还有代理名额");
        c.add_proxy(name.to_string(), None, permit);
        c.set_proxy_type(name, proxy_type);
        reg.note_proxy_started(name, proxy_type, user, client_id);
    }

    #[tokio::test]
    async fn 官方_serverinfo_与_system_info_映射现有配置与计数() {
        let reg = reg();
        register_port(
            &reg,
            "alice",
            "client-alice",
            "run-alice",
            "alice.web",
            PortProtocol::Tcp,
            8000,
            "",
        );
        let mut c = (*cfg()).clone();
        c.bind_port = Some(7100);
        c.vhost_http_port = Some(7101);
        c.vhost_https_port = Some(7102);
        c.tcpmux_http_connect_port = Some(7103);
        c.kcp_bind_port = Some(7104);
        c.quic_bind_port = Some(7105);
        c.subdomain_host = "example.test".into();
        c.max_pool_count = 7;
        c.max_ports_per_client = 3;
        c.heartbeat_timeout = 55;
        c.allow_ports = vec![
            PortRange {
                start: 8000,
                end: 8100,
            },
            PortRange {
                start: 8200,
                end: 8200,
            },
        ];
        c.tls_force = true;
        let c = Arc::new(c);

        let (status, v) = v1_resp(&reg, &c, "GET", "/api/serverinfo", "");
        assert_eq!(status, 200);
        assert_eq!(v["version"], nfrp_common::frp::FRP_WIRE_VERSION);
        assert_eq!(v["bindPort"], 7100);
        assert_eq!(v["vhostHTTPPort"], 7101);
        assert_eq!(v["vhostHTTPSPort"], 7102);
        assert_eq!(v["tcpmuxHTTPConnectPort"], 7103);
        assert_eq!(v["kcpBindPort"], 7104);
        assert_eq!(v["quicBindPort"], 7105);
        assert_eq!(v["subdomainHost"], "example.test");
        assert_eq!(v["maxPoolCount"], 7);
        assert_eq!(v["maxPortsPerClient"], 3);
        assert_eq!(v["heartbeatTimeout"], 55);
        assert_eq!(v["allowPortsStr"], "8000-8100,8200");
        assert_eq!(v["tlsForce"], true);
        assert_eq!(v["clientCounts"], 1);
        assert_eq!(v["proxyTypeCount"]["tcp"], 1);
        assert!(v["totalTrafficIn"].is_number());
        assert!(v["totalTrafficOut"].is_number());
        assert!(v["curConns"].is_number());
        // 没配 allowPorts / tlsForce 时不输出这两个 omitempty 字段。
        let (status, v) = v1_resp(&reg, &cfg(), "GET", "/api/serverinfo", "");
        assert_eq!(status, 200);
        assert!(v.get("allowPortsStr").is_none());
        assert!(v.get("tlsForce").is_none());
        // 官方 `ServerConfig.Complete()` 把未配置的 maxPoolCount 补成 5；
        // NFRP 数据面默认 0=不限，但管理 API 必须显示官方的有效默认值。
        assert_eq!(v["maxPoolCount"], 5);

        let (status, v) = v2_resp(&reg, &c, "GET", "/api/v2/system/info", "").await;
        assert_eq!(status, 200);
        assert_eq!(v["code"], 200);
        assert_eq!(v["msg"], "success");
        assert_eq!(v["data"]["version"], nfrp_common::frp::FRP_WIRE_VERSION);
        assert_eq!(v["data"]["config"]["bindPort"], 7100);
        assert_eq!(v["data"]["config"]["allowPortsStr"], "8000-8100,8200");
        assert_eq!(v["data"]["config"]["tlsForce"], true);
        assert_eq!(v["data"]["status"]["clientCounts"], 1);
        assert_eq!(v["data"]["status"]["proxyTypeCount"]["tcp"], 1);
        // v2 的 config 没有 omitempty：未配置时也必须存在。
        let (_, v) = v2_resp(&reg, &cfg(), "GET", "/api/v2/system/info", "").await;
        assert_eq!(v["data"]["config"]["allowPortsStr"], "");
        assert_eq!(v["data"]["config"]["tlsForce"], false);
        assert_eq!(v["data"]["config"]["maxPoolCount"], 5);
        // 仍然有那条在线 tcp 代理 → 类型计数不能因为配置默认就被清空。
        assert_eq!(
            v["data"]["status"]["proxyTypeCount"],
            serde_json::json!({"tcp": 1})
        );
    }

    #[tokio::test]
    async fn 官方_v1_代理与客户端接口形状() {
        let reg = reg();
        register_port(
            &reg,
            "alice",
            "client-alice",
            "run-alice",
            "alice.web",
            PortProtocol::Tcp,
            8000,
            "",
        );
        add_unported_proxy(&reg, "bob", "client-bob", "run-bob", "bob.secret", "stcp");

        let (status, v) = v1_resp(&reg, &cfg(), "GET", "/api/proxy/tcp", "");
        assert_eq!(status, 200);
        let proxies = v["proxies"].as_array().unwrap();
        assert_eq!(proxies.len(), 1);
        let p = &proxies[0];
        assert_eq!(p["name"], "alice.web");
        assert_eq!(p["user"], "alice");
        assert_eq!(p["clientID"], "client-alice");
        assert_eq!(p["status"], "online");
        assert_eq!(p["curConns"], 0);
        assert_eq!(p["todayTrafficIn"], 0);
        assert_eq!(p["todayTrafficOut"], 0);
        assert_eq!(p["lastStartTime"].as_str().unwrap().len(), 14);
        assert!(p["lastStartTime"].as_str().unwrap().contains(' '));
        assert_eq!(p["lastCloseTime"], "");
        assert_eq!(p["conf"]["name"], "alice.web");
        assert_eq!(p["conf"]["type"], "tcp");
        assert_eq!(p["conf"]["remotePort"], 8000);
        assert_eq!(p["conf"]["transport"]["bandwidthLimit"], "");
        assert_eq!(p["conf"]["transport"]["bandwidthLimitMode"], "client");
        assert_eq!(p["conf"]["loadBalancer"]["group"], "");
        assert_eq!(p["conf"]["healthCheck"]["type"], "");
        assert_eq!(p["conf"]["healthCheck"]["intervalSeconds"], 0);
        assert_eq!(p["conf"]["localIP"], "127.0.0.1");
        assert!(p["conf"]["plugin"].is_null());
        // 加密/压缩默认 false 时官方 omitempty 省略。
        assert!(p["conf"]["transport"].get("useEncryption").is_none());
        assert!(p["conf"]["transport"].get("useCompression").is_none());

        // 无端口的 stcp：type 过滤与 conf 形状。
        let (status, v) = v1_resp(&reg, &cfg(), "GET", "/api/proxy/stcp", "");
        assert_eq!(status, 200);
        let p = &v["proxies"][0];
        assert_eq!(p["name"], "bob.secret");
        assert_eq!(p["user"], "bob");
        assert_eq!(p["conf"]["type"], "stcp");
        assert!(p["conf"].get("remotePort").is_none());
        // 未知 type 是空列表，不是 404（官方 GetProxiesByType 语义）。
        let (status, v) = v1_resp(&reg, &cfg(), "GET", "/api/proxy/udp", "");
        assert_eq!(status, 200);
        assert_eq!(v["proxies"], serde_json::json!([]));

        let (status, v) = v1_resp(&reg, &cfg(), "GET", "/api/proxy/tcp/alice.web", "");
        assert_eq!(status, 200);
        assert_eq!(v["name"], "alice.web");
        let (status, v) = v1_resp(&reg, &cfg(), "GET", "/api/proxy/stcp/alice.web", "");
        assert_eq!(status, 404);
        assert_eq!(v["Code"], 404);
        assert_eq!(v["Msg"], "no proxy info found");
        let (status, v) = v1_resp(&reg, &cfg(), "GET", "/api/proxy/tcp/nope", "");
        assert_eq!(status, 404);
        assert_eq!(v["Code"], 404);

        let (status, v) = v1_resp(&reg, &cfg(), "GET", "/api/proxies/bob.secret", "");
        assert_eq!(status, 200);
        assert_eq!(v["name"], "bob.secret");
        let (status, v) = v1_resp(&reg, &cfg(), "GET", "/api/proxies/nope", "");
        assert_eq!(status, 404);
        assert_eq!(v["Msg"], "no proxy info found");

        let (status, v) = v1_resp(&reg, &cfg(), "GET", "/api/traffic/alice.web", "");
        assert_eq!(status, 200);
        assert_eq!(v["name"], "alice.web");
        assert_eq!(v["trafficIn"], serde_json::json!([0, 0, 0, 0, 0, 0, 0]));
        assert_eq!(v["trafficOut"], serde_json::json!([0, 0, 0, 0, 0, 0, 0]));
        let (status, _) = v1_resp(&reg, &cfg(), "GET", "/api/traffic/nope", "");
        assert_eq!(status, 404);

        let (status, v) = v1_resp(&reg, &cfg(), "GET", "/api/clients", "");
        assert_eq!(status, 200);
        let clients = v.as_array().unwrap();
        assert_eq!(clients.len(), 2);
        let alice = clients
            .iter()
            .find(|c| c["key"] == "alice.client-alice")
            .expect("alice 的 key 应为 user.clientID");
        assert_eq!(alice["user"], "alice");
        assert_eq!(alice["clientID"], "client-alice");
        assert_eq!(alice["runID"], "run-alice");
        assert_eq!(alice["online"], true);
        assert_eq!(alice["hostname"], "");
        assert!(alice["firstConnectedAt"].as_i64().unwrap() > 0);
        assert!(
            alice["lastConnectedAt"].as_i64().unwrap()
                >= alice["firstConnectedAt"].as_i64().unwrap()
        );
        assert!(alice.get("disconnectedAt").is_none());
        assert_eq!(alice["wireProtocol"], "v1");
        assert_eq!(alice["clientIP"], "127.0.0.1");
        // 空 user 时 key 就是 clientID（官方 composeClientKey）。
        assert_eq!(client_key("", "cid", "rid"), "cid");
        assert_eq!(client_key("u", "cid", "rid"), "u.cid");
        assert_eq!(client_key("", "", "rid"), "rid");

        // v1 过滤：user / clientId / runId / status。
        let (_, v) = v1_resp(&reg, &cfg(), "GET", "/api/clients", "?user=bob");
        assert_eq!(v.as_array().unwrap().len(), 1);
        assert_eq!(v[0]["key"], "bob.client-bob");
        let (_, v) = v1_resp(
            &reg,
            &cfg(),
            "GET",
            "/api/clients",
            "?clientId=client-alice",
        );
        assert_eq!(v.as_array().unwrap().len(), 1);
        let (_, v) = v1_resp(&reg, &cfg(), "GET", "/api/clients", "?runId=run-bob");
        assert_eq!(v.as_array().unwrap().len(), 1);
        let (_, v) = v1_resp(&reg, &cfg(), "GET", "/api/clients", "?status=offline");
        assert_eq!(v.as_array().unwrap().len(), 0);
        let (_, v) = v1_resp(&reg, &cfg(), "GET", "/api/clients", "?status=online");
        assert_eq!(v.as_array().unwrap().len(), 2);

        let (status, v) = v1_resp(&reg, &cfg(), "GET", "/api/clients/alice.client-alice", "");
        assert_eq!(status, 200);
        assert_eq!(v["key"], "alice.client-alice");
        // run_id 兜底查找（NFRP 调用方习惯）。
        let (status, v) = v1_resp(&reg, &cfg(), "GET", "/api/clients/run-alice", "");
        assert_eq!(status, 200);
        assert_eq!(v["key"], "alice.client-alice");
        let (status, v) = v1_resp(&reg, &cfg(), "GET", "/api/clients/nope", "");
        assert_eq!(status, 404);
        assert_eq!(v["Code"], 404);
        assert_eq!(v["Msg"], "client nope not found");

        // 路径参数做 percent-decode。
        register_port(
            &reg,
            "alice",
            "client-space",
            "run-space",
            "alice.my web",
            PortProtocol::Tcp,
            8001,
            "",
        );
        let (status, v) = v1_resp(&reg, &cfg(), "GET", "/api/proxies/alice.my%20web", "");
        assert_eq!(status, 200);
        assert_eq!(v["name"], "alice.my web");

        // 方法不对：官方 gorilla/mux 的 405 是**空 body**（不是 JSON 信封）。
        for (method, path) in [
            ("POST", "/api/serverinfo"),
            ("GET", "/api/proxies"),
            // gorilla/mux 的 Methods("GET") 不认 HEAD：官方 HEAD 也是 405。
            ("HEAD", "/api/serverinfo"),
        ] {
            let r = route_official(&reg, &cfg(), method, path, "")
                .unwrap_or_else(|| panic!("{method} {path} 应由官方 v1 兼容路由接管"));
            assert_eq!(r.status, 405, "{method} {path}");
            assert!(
                r.body.is_empty(),
                "{method} {path} 405 必须空 body：{:?}",
                r.body
            );
        }
    }

    #[tokio::test]
    async fn 官方_delete_离线代理_只认_status_offline() {
        let reg = reg();
        register_port(
            &reg,
            "alice",
            "client-alice",
            "run-alice",
            "alice.web",
            PortProtocol::Tcp,
            8100,
            "",
        );
        let (status, v) = v1_resp(&reg, &cfg(), "DELETE", "/api/proxies", "?status=offline");
        assert_eq!(status, 200);
        assert_eq!(v["Code"], 200);
        assert_eq!(v["Msg"], "success");
        // 缺 status / 非 offline 都是 400（官方 DeleteProxies 语义）。
        for q in ["", "?status=online", "?status="] {
            let (status, v) = v1_resp(&reg, &cfg(), "DELETE", "/api/proxies", q);
            assert_eq!(status, 400, "{q}");
            assert_eq!(v["Code"], 400);
            assert_eq!(v["Msg"], "status only support offline");
        }
        // NFRP 的 POST 写接口不受影响（route_official 返回 None）。
        for (m, p) in [
            ("POST", "/api/proxies/add"),
            ("POST", "/api/proxies/remove"),
            ("POST", "/api/clients/kick"),
        ] {
            assert!(
                route_official(&reg, &cfg(), m, p, "").is_none(),
                "{m} {p} 必须留给 NFRP 原有写接口"
            );
        }
        // 官方 v1 路径不归 api_v2::route 管。
        assert!(route(&reg, &cfg(), "GET", "/api/serverinfo", "", "")
            .await
            .is_none());
        assert!(route_official(&reg, &cfg(), "GET", "/api/status", "").is_none());
        assert!(route_official(&reg, &cfg(), "GET", "/api/v2/status", "").is_none());
    }

    #[tokio::test]
    async fn 官方_v2_users_分页过滤与校验() {
        let reg = reg();
        register_port(
            &reg,
            "alice",
            "client-alice",
            "run-alice",
            "alice.web",
            PortProtocol::Tcp,
            8200,
            "",
        );
        add_unported_proxy(&reg, "bob", "client-bob", "run-bob", "bob.secret", "stcp");
        let c = cfg();

        let (status, v) = v2_resp(&reg, &c, "GET", "/api/v2/users", "").await;
        assert_eq!(status, 200);
        assert_eq!(v["code"], 200);
        assert_eq!(v["msg"], "success");
        assert_eq!(v["data"]["total"], 2);
        assert_eq!(v["data"]["page"], 1);
        assert_eq!(v["data"]["pageSize"], 50);
        assert_eq!(
            v["data"]["items"],
            serde_json::json!([
                {"user": "alice", "clientCount": 1, "proxyCount": 1},
                {"user": "bob", "clientCount": 1, "proxyCount": 1},
            ])
        );

        let (_, v) = v2_resp(&reg, &c, "GET", "/api/v2/users", "?q=ALI").await;
        assert_eq!(v["data"]["total"], 1);
        assert_eq!(v["data"]["items"][0]["user"], "alice");
        let (_, v) = v2_resp(&reg, &c, "GET", "/api/v2/users", "?page=2&pageSize=1").await;
        assert_eq!(v["data"]["total"], 2);
        assert_eq!(v["data"]["page"], 2);
        assert_eq!(v["data"]["items"].as_array().unwrap().len(), 1);
        assert_eq!(v["data"]["items"][0]["user"], "bob");
        let (_, v) = v2_resp(&reg, &c, "GET", "/api/v2/users", "?page=9&pageSize=1").await;
        assert_eq!(v["data"]["items"], serde_json::json!([]));

        // 官方错误文案 + 400 + data:null（不是 NFRP 的 error 信封）。
        for (q, msg) in [
            ("?page=0", "page must be a positive integer"),
            ("?page=abc", "page must be a positive integer"),
            ("?pageSize=0", "pageSize must be a positive integer"),
            ("?pageSize=201", "pageSize must be between 1 and 200"),
        ] {
            let (status, v) = v2_resp(&reg, &c, "GET", "/api/v2/users", q).await;
            assert_eq!(status, 400, "{q}");
            assert_eq!(v["code"], 400, "{q}");
            assert_eq!(v["msg"], msg, "{q}");
            assert!(v["data"].is_null(), "{q}");
            assert!(v.get("error").is_none(), "{q}");
        }
    }

    #[tokio::test]
    async fn 官方_v2_单条客户端代理与流量路由() {
        let reg = reg();
        register_port(
            &reg,
            "alice",
            "client-alice",
            "run-alice",
            "alice.web",
            PortProtocol::Tcp,
            8300,
            "",
        );
        add_unported_proxy(&reg, "bob", "client-bob", "run-bob", "bob.secret", "stcp");
        let c = cfg();

        let (status, v) = v2_resp(&reg, &c, "GET", "/api/v2/clients/alice.client-alice", "").await;
        assert_eq!(status, 200);
        assert_eq!(v["data"]["key"], "alice.client-alice");
        assert_eq!(v["data"]["user"], "alice");
        assert_eq!(v["data"]["status"]["phase"], "online");
        assert_eq!(v["data"]["status"]["proxyCount"], 1);
        assert_eq!(v["data"]["status"]["curConns"], 0);
        let (status, v) = v2_resp(&reg, &c, "GET", "/api/v2/clients/nope", "").await;
        assert_eq!(status, 404);
        assert_eq!(v["code"], 404);
        assert_eq!(v["msg"], "client nope not found");
        assert!(v["data"].is_null());

        let (status, v) = v2_resp(&reg, &c, "GET", "/api/v2/proxies/alice.web", "").await;
        assert_eq!(status, 200);
        assert_eq!(v["data"]["name"], "alice.web");
        assert_eq!(v["data"]["clientID"], "client-alice");
        assert_eq!(v["data"]["spec"]["type"], "tcp");
        assert_eq!(v["data"]["spec"]["tcp"]["remotePort"], 8300);
        assert_eq!(
            v["data"]["spec"]["tcp"]["transport"]["useEncryption"],
            false
        );
        assert_eq!(
            v["data"]["spec"]["tcp"]["transport"]["bandwidthLimitMode"],
            "client"
        );
        assert_eq!(v["data"]["status"]["phase"], "online");
        let (_, v) = v2_resp(&reg, &c, "GET", "/api/v2/proxies/bob.secret", "").await;
        assert_eq!(v["data"]["spec"]["type"], "stcp");
        assert!(v["data"]["spec"].get("stcp").is_some());
        assert!(v["data"]["spec"].get("tcp").is_none());

        let (status, v) = v2_resp(&reg, &c, "GET", "/api/v2/proxies/alice.web/traffic", "").await;
        assert_eq!(status, 200);
        assert_eq!(v["data"]["name"], "alice.web");
        assert_eq!(v["data"]["unit"], "bytes");
        assert_eq!(v["data"]["granularity"], "day");
        let history = v["data"]["history"].as_array().unwrap();
        assert_eq!(history.len(), 7);
        for point in history {
            let date = point["date"].as_str().unwrap();
            assert_eq!(date.len(), 10, "YYYY-MM-DD：{date}");
            assert_eq!(&date[4..5], "-");
            assert_eq!(&date[7..8], "-");
            assert_eq!(point["trafficIn"], 0);
            assert_eq!(point["trafficOut"], 0);
        }
        let (status, v) = v2_resp(&reg, &c, "GET", "/api/v2/proxies/nope/traffic", "").await;
        assert_eq!(status, 404);
        assert_eq!(v["code"], 404);
        assert_eq!(v["msg"], "no proxy info found");
    }

    #[tokio::test]
    async fn 官方_v2_列表默认官方信封且原生形状可显式选择() {
        let reg = reg();
        register_port(
            &reg,
            "alice",
            "client-alice",
            "run-alice",
            "alice.web",
            PortProtocol::Tcp,
            8400,
            "",
        );
        add_unported_proxy(&reg, "bob", "client-bob", "run-bob", "bob.secret", "stcp");
        let c = cfg();

        // 默认：官方形状，官方 SDK / dashboard 不带参数即可直接用。
        let (status, v) = v2_resp(&reg, &c, "GET", "/api/v2/clients", "").await;
        assert_eq!(status, 200);
        assert_eq!(v["code"], 200);
        assert_eq!(v["msg"], "success");
        assert_eq!(v["data"]["items"].as_array().unwrap().len(), 2);
        let (status, v) = v2_resp(&reg, &c, "GET", "/api/v2/proxies", "").await;
        assert_eq!(status, 200);
        assert_eq!(v["code"], 200);
        assert_eq!(v["data"]["total"], 2);

        // 原生 NFRP 形状：?all=1 / ?format=nfrp / ?envelope=nfrp 均可选。
        let (status, v) = v2_resp(&reg, &c, "GET", "/api/v2/clients", "?all=1").await;
        assert_eq!(status, 200);
        assert_eq!(v["api"], "v2");
        assert!(v["data"].is_array());
        assert!(v["pagination"].is_object());
        assert!(v.get("code").is_none());
        let (status, v) = v2_resp(&reg, &c, "GET", "/api/v2/proxies", "?all=1").await;
        assert_eq!(status, 200);
        assert_eq!(v["api"], "v2");
        assert!(v["data"].is_array());
        let (status, v) = v2_resp(&reg, &c, "GET", "/api/v2/clients", "?format=nfrp&all=1").await;
        assert_eq!(status, 200);
        assert_eq!(v["api"], "v2");
        assert!(v["data"].is_array());
        let (status, v) = v2_resp(&reg, &c, "GET", "/api/v2/proxies", "?envelope=nfrp&all=1").await;
        assert_eq!(status, 200);
        assert_eq!(v["api"], "v2");
        // 原生 `?all=1` 仍是全量枚举的确认；缺它时原生入口照旧 400。
        let (status, v) = v2_resp(&reg, &c, "GET", "/api/v2/clients", "?format=nfrp").await;
        assert_eq!(status, 400);
        assert_eq!(v["error"]["code"], code::BAD_REQUEST);

        // 显式 `?format=official` / `?envelope=official` 仍是官方信封的别名
        // （默认已经是官方形状，显式写法保持兼容）。
        let (status, v) = v2_resp(&reg, &c, "GET", "/api/v2/clients", "?format=official").await;
        assert_eq!(status, 200);
        assert_eq!(v["code"], 200);
        assert_eq!(v["msg"], "success");
        assert_eq!(v["data"]["total"], 2);
        assert_eq!(v["data"]["page"], 1);
        assert_eq!(v["data"]["pageSize"], 50);
        assert_eq!(v["data"]["items"].as_array().unwrap().len(), 2);
        assert_eq!(v["data"]["items"][0]["key"], "alice.client-alice");
        let (_, v) = v2_resp(&reg, &c, "GET", "/api/v2/clients", "?format=official&q=ALI").await;
        assert_eq!(v["data"]["total"], 1);
        let (_, v) = v2_resp(
            &reg,
            &c,
            "GET",
            "/api/v2/clients",
            "?format=official&user=bob",
        )
        .await;
        assert_eq!(v["data"]["total"], 1);
        assert_eq!(v["data"]["items"][0]["key"], "bob.client-bob");
        let (status, v) = v2_resp(
            &reg,
            &c,
            "GET",
            "/api/v2/clients",
            "?format=official&status=nope",
        )
        .await;
        assert_eq!(status, 400);
        assert_eq!(v["msg"], "status must be one of all, online, offline");

        let (status, v) = v2_resp(&reg, &c, "GET", "/api/v2/proxies", "?format=official").await;
        assert_eq!(status, 200);
        assert_eq!(v["data"]["total"], 2);
        // 官方按 (spec.type, name) 排序：stcp < tcp。
        assert_eq!(v["data"]["items"][0]["name"], "bob.secret");
        assert_eq!(v["data"]["items"][1]["name"], "alice.web");
        let (_, v) = v2_resp(
            &reg,
            &c,
            "GET",
            "/api/v2/proxies",
            "?format=official&type=tcp",
        )
        .await;
        assert_eq!(v["data"]["total"], 1);
        assert_eq!(v["data"]["items"][0]["name"], "alice.web");
        let (_, v) = v2_resp(
            &reg,
            &c,
            "GET",
            "/api/v2/proxies",
            "?format=official&status=offline",
        )
        .await;
        assert_eq!(v["data"]["items"], serde_json::json!([]));
        let (status, v) = v2_resp(
            &reg,
            &c,
            "GET",
            "/api/v2/proxies",
            "?format=official&type=bogus",
        )
        .await;
        assert_eq!(status, 400);
        assert_eq!(
            v["msg"],
            "type must be one of tcp, udp, http, https, tcpmux, stcp, xtcp, sudp"
        );
        // `envelope=official` 是同一开关的别名。
        let (_, v) = v2_resp(&reg, &c, "GET", "/api/v2/proxies", "?envelope=official").await;
        assert_eq!(v["code"], 200);
    }

    #[tokio::test]
    async fn 官方_v2_system_prune_校验与计数() {
        let reg = reg();
        register_port(
            &reg,
            "alice",
            "client-alice",
            "run-alice",
            "alice.web",
            PortProtocol::Tcp,
            8500,
            "",
        );
        let c = cfg();
        let (status, v) = v2_resp(&reg, &c, "POST", "/api/v2/system/prune", "").await;
        assert_eq!(status, 400);
        assert_eq!(v["code"], 400);
        assert_eq!(v["msg"], "type is required");
        assert!(v["data"].is_null());
        let (status, v) = v2_resp(&reg, &c, "POST", "/api/v2/system/prune", "?type=nope").await;
        assert_eq!(status, 400);
        assert_eq!(v["msg"], "type must be one of offline_proxies");
        for q in ["?type=offline_proxies", "?type=OFFLINE_PROXIES"] {
            let (status, v) = v2_resp(&reg, &c, "POST", "/api/v2/system/prune", q).await;
            assert_eq!(status, 200);
            assert_eq!(v["code"], 200);
            assert_eq!(
                v["data"],
                serde_json::json!({"type": "offline_proxies", "cleared": 0, "total": 1})
            );
        }
        // GET 方法不对：官方 405 空 body（不是 JSON 信封）。
        let r = route(&reg, &c, "GET", "/api/v2/system/prune", "", "")
            .await
            .expect("v2 路径");
        assert_eq!(r.status, 405);
        assert!(r.body.is_empty(), "官方 v2 405 空 body：{:?}", r.body);
    }

    /// 未知 `/api/v2/*` 是官方纯文本 404；官方路由本身仍正常 200。
    #[tokio::test]
    async fn 官方_v2_路径正常且未知路径是纯文本_404() {
        let r = route(&reg(), &cfg(), "GET", "/api/v2/nope", "", "")
            .await
            .expect("v2 路径");
        assert_eq!(r.status, 404);
        assert_eq!(r.body, "404 page not found\n");
        // 但官方路由本身不走 404。
        assert_eq!(
            route(&reg(), &cfg(), "GET", "/api/v2/users", "", "")
                .await
                .unwrap()
                .status,
            200
        );
        assert_eq!(
            route(
                &reg(),
                &cfg(),
                "POST",
                "/api/v2/system/prune",
                "?type=offline_proxies",
                ""
            )
            .await
            .unwrap()
            .status,
            200
        );
    }

    #[tokio::test]
    async fn 官方_离线代理与客户端历史保留并可按日查流量() {
        let reg = reg();
        register_port(
            &reg,
            "alice",
            "client-alice",
            "run-alice",
            "alice.web",
            PortProtocol::Tcp,
            8600,
            "",
        );
        add_unported_proxy(&reg, "bob", "client-bob", "run-bob", "bob.secret", "stcp");
        reg.note_client_login("run-alice", "alice-host", "0.72.1");
        reg.note_client_login("run-bob", "bob-host", "0.72.1");
        reg.metrics()
            .proxy_series("alice.web", "tcp")
            .record_traffic(120, 80);

        // 断开 alice：代理与客户端都从在线表消失，但官方统计仍保留。
        assert!(reg.remove("run-alice").is_some());

        let (status, v) = v1_resp(&reg, &cfg(), "GET", "/api/proxy/tcp", "");
        assert_eq!(status, 200);
        let p = &v["proxies"][0];
        assert_eq!(p["name"], "alice.web");
        assert_eq!(p["status"], "offline");
        assert!(p["conf"].is_null(), "离线代理没有实时 conf：{p}");
        assert_eq!(p["todayTrafficIn"], 120);
        assert_eq!(p["todayTrafficOut"], 80);
        assert_eq!(p["curConns"], 0);
        assert_eq!(p["lastStartTime"].as_str().unwrap().len(), 14);
        assert_eq!(p["lastCloseTime"].as_str().unwrap().len(), 14);

        // 单条 / 按名 / 流量路由在离线后仍可查。
        let (status, v) = v1_resp(&reg, &cfg(), "GET", "/api/proxy/tcp/alice.web", "");
        assert_eq!(status, 200);
        assert_eq!(v["status"], "offline");
        let (status, v) = v1_resp(&reg, &cfg(), "GET", "/api/proxies/alice.web", "");
        assert_eq!(status, 200);
        assert_eq!(v["status"], "offline");
        let (status, v) = v1_resp(&reg, &cfg(), "GET", "/api/traffic/alice.web", "");
        assert_eq!(status, 200);
        assert_eq!(v["trafficIn"][0], 120);
        assert_eq!(v["trafficOut"][0], 80);
        assert_eq!(v["trafficIn"].as_array().unwrap().len(), 7);
        assert_eq!(v["trafficIn"][1], 0);

        let (status, v) = v1_resp(&reg, &cfg(), "GET", "/api/clients", "?status=offline");
        assert_eq!(status, 200);
        let offline = v.as_array().unwrap();
        assert_eq!(offline.len(), 1);
        assert_eq!(offline[0]["key"], "alice.client-alice");
        assert_eq!(offline[0]["runID"], "");
        assert_eq!(offline[0]["hostname"], "alice-host");
        assert_eq!(offline[0]["version"], "0.72.1");
        assert_eq!(offline[0]["online"], false);
        assert!(offline[0]["firstConnectedAt"].as_i64().unwrap() > 0);
        assert!(offline[0]["lastConnectedAt"].as_i64().unwrap() > 0);
        assert!(offline[0]["disconnectedAt"].as_i64().unwrap() > 0);
        let (status, v) = v1_resp(&reg, &cfg(), "GET", "/api/clients/alice.client-alice", "");
        assert_eq!(status, 200);
        assert_eq!(v["online"], false);
        // 离线后仍可按旧 run_id 兜底查。
        let (status, v) = v1_resp(&reg, &cfg(), "GET", "/api/clients/run-alice", "");
        assert_eq!(status, 200);
        assert_eq!(v["key"], "alice.client-alice");

        // v2 官方形状：offline phase、spec 空块、todayTraffic 与启停时间。
        let (status, v) = v2_resp(&reg, &cfg(), "GET", "/api/v2/proxies/alice.web", "").await;
        assert_eq!(status, 200);
        assert_eq!(v["data"]["status"]["phase"], "offline");
        assert_eq!(v["data"]["status"]["todayTrafficIn"], 120);
        assert_eq!(v["data"]["status"]["todayTrafficOut"], 80);
        assert!(v["data"]["status"]["lastStartAt"].as_i64().unwrap() > 0);
        assert!(v["data"]["status"]["lastCloseAt"].as_i64().unwrap() > 0);
        assert_eq!(
            v["data"]["spec"],
            serde_json::json!({"type": "tcp", "tcp": {}})
        );
        let (status, v) =
            v2_resp(&reg, &cfg(), "GET", "/api/v2/proxies/alice.web/traffic", "").await;
        assert_eq!(status, 200);
        let history = v["data"]["history"].as_array().unwrap();
        assert_eq!(history.len(), 7);
        assert_eq!(
            history[6]["date"],
            crate::observability::local_date_string_for_day(crate::observability::local_day_for(
                now_unix_secs()
            ))
        );
        assert_eq!(history[6]["trafficIn"], 120);
        assert_eq!(history[6]["trafficOut"], 80);
        assert_eq!(history[5]["trafficIn"], 0);

        let (status, v) = v2_resp(
            &reg,
            &cfg(),
            "GET",
            "/api/v2/clients",
            "?format=official&status=offline",
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(v["data"]["total"], 1);
        assert_eq!(v["data"]["items"][0]["key"], "alice.client-alice");
        assert_eq!(v["data"]["items"][0]["hostname"], "alice-host");
        assert_eq!(v["data"]["items"][0]["version"], "0.72.1");
        assert_eq!(v["data"]["items"][0]["online"], false);
        let (status, v) = v2_resp(
            &reg,
            &cfg(),
            "GET",
            "/api/v2/clients/alice.client-alice",
            "",
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(v["data"]["status"]["phase"], "offline");
        assert_eq!(v["data"]["status"]["proxyCount"], 1);
        assert_eq!(v["data"]["status"]["curConns"], 0);

        // users 统计含离线客户端 / 离线代理；serverinfo 的在线计数只算在线项。
        let (_, v) = v2_resp(&reg, &cfg(), "GET", "/api/v2/users", "").await;
        let alice = v["data"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|u| u["user"] == "alice")
            .unwrap();
        assert_eq!(alice["clientCount"], 1);
        assert_eq!(alice["proxyCount"], 1);
        let (_, v) = v1_resp(&reg, &cfg(), "GET", "/api/serverinfo", "");
        assert_eq!(v["clientCounts"], 1, "alice 离线后只剩 bob 在线");
        // 官方 `ProxyTypeCounts` 的类型 key 不随离线删除：tcp 曾在线过，
        // 现在计数为 0 但 key 保留。
        assert_eq!(
            v["proxyTypeCount"],
            serde_json::json!({"stcp": 1, "tcp": 0})
        );
        assert_eq!(
            v["totalTrafficIn"], 120,
            "totalTrafficIn 是今日汇总，含离线代理"
        );
        assert_eq!(v["totalTrafficOut"], 80);

        // prune：只清离线代理，返回 (cleared, total-before)。
        let (status, v) = v2_resp(
            &reg,
            &cfg(),
            "POST",
            "/api/v2/system/prune",
            "?type=offline_proxies",
        )
        .await;
        assert_eq!(status, 200);
        assert_eq!(
            v["data"],
            serde_json::json!({"type": "offline_proxies", "cleared": 1, "total": 2})
        );
        assert_eq!(
            v2_resp(&reg, &cfg(), "GET", "/api/v2/proxies/alice.web", "")
                .await
                .0,
            404
        );
        assert_eq!(
            v2_resp(&reg, &cfg(), "GET", "/api/v2/proxies/alice.web/traffic", "")
                .await
                .0,
            404
        );
        let (status, _) = v1_resp(&reg, &cfg(), "GET", "/api/traffic/alice.web", "");
        assert_eq!(status, 404);
        let (_, v) = v2_resp(&reg, &cfg(), "GET", "/api/v2/users", "").await;
        let alice = v["data"]["items"]
            .as_array()
            .unwrap()
            .iter()
            .find(|u| u["user"] == "alice")
            .unwrap();
        assert_eq!(alice["clientCount"], 1);
        assert_eq!(alice["proxyCount"], 0);
        // 离线客户端不随代理 prune 清除。
        let (_, v) = v1_resp(&reg, &cfg(), "GET", "/api/clients", "?status=offline");
        assert_eq!(v.as_array().unwrap().len(), 1);
        // 再 prune 一次：已无离线项。
        let (_, v) = v2_resp(
            &reg,
            &cfg(),
            "POST",
            "/api/v2/system/prune",
            "?type=offline_proxies",
        )
        .await;
        assert_eq!(v["data"]["cleared"], 0);
        assert_eq!(v["data"]["total"], 1);
    }

    #[tokio::test]
    async fn 官方_v1_delete_offline_只清离线代理() {
        let reg = reg();
        register_port(
            &reg,
            "alice",
            "client-alice",
            "run-alice",
            "alice.web",
            PortProtocol::Tcp,
            8700,
            "",
        );
        add_unported_proxy(&reg, "bob", "client-bob", "run-bob", "bob.secret", "stcp");
        reg.remove("run-alice");

        let (_, v) = v1_resp(&reg, &cfg(), "GET", "/api/proxy/tcp", "");
        assert_eq!(v["proxies"].as_array().unwrap().len(), 1);
        assert_eq!(v["proxies"][0]["status"], "offline");
        let (status, v) = v1_resp(&reg, &cfg(), "DELETE", "/api/proxies", "?status=offline");
        assert_eq!(status, 200);
        assert_eq!(v["Code"], 200);
        let (_, v) = v1_resp(&reg, &cfg(), "GET", "/api/proxy/tcp", "");
        assert_eq!(v["proxies"], serde_json::json!([]));
        let (_, v) = v1_resp(&reg, &cfg(), "GET", "/api/proxy/stcp", "");
        assert_eq!(v["proxies"].as_array().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn 官方_客户端离线保留首连时间且无_client_id_的断开即清() {
        let reg = reg();
        // 显式 clientID：离线后保留；同 key 重连保留 firstConnectedAt。
        let c1 = make_client("alice", "client-alice", "run-a1");
        let slot = reg.insert(c1.clone()).expect("登记客户端");
        c1.set_limit_guard(Some(slot));
        reg.note_client_login("run-a1", "host-a", "0.72.1");
        reg.remove("run-a1");
        let first = reg.official_clients()[0].first_connected_at;
        assert!(first > 0);
        let before = reg.official_clients();
        assert_eq!(before.len(), 1);
        assert!(!before[0].online);
        assert_eq!(before[0].run_id, "");
        assert_eq!(before[0].hostname, "host-a");

        let c2 = make_client("alice", "client-alice", "run-a2");
        let slot = reg.insert(c2.clone()).expect("登记客户端");
        c2.set_limit_guard(Some(slot));
        reg.note_client_login("run-a2", "host-a2", "0.72.1");
        let after = reg.official_clients();
        assert_eq!(after.len(), 1, "同 user+clientID 应合并为一条");
        assert!(after[0].online);
        assert_eq!(after[0].run_id, "run-a2");
        assert_eq!(after[0].hostname, "host-a2");
        assert_eq!(after[0].first_connected_at, first);
        assert!(after[0].last_connected_at >= after[0].first_connected_at);
        assert_eq!(after[0].disconnected_at, 0);

        // 空 clientID：断开即删除（官方 setClientOffline 语义）。
        let empty = make_client("carol", "", "run-c1");
        let slot = reg.insert(empty.clone()).expect("登记客户端");
        empty.set_limit_guard(Some(slot));
        assert_eq!(reg.official_clients().len(), 2);
        assert_eq!(
            reg.official_clients()
                .iter()
                .find(|c| c.user == "carol")
                .unwrap()
                .client_id,
            "run-c1"
        );
        reg.remove("run-c1");
        assert!(reg.official_clients().iter().all(|c| c.user != "carol"));
    }

    fn add_wire_proxy(
        reg: &Registry,
        user: &str,
        client_id: &str,
        run_id: &str,
        raw: nfrp_common::frp::msg::NewProxy,
    ) {
        add_unported_proxy(
            reg,
            user,
            client_id,
            run_id,
            &raw.proxy_name,
            &raw.proxy_type,
        );
        reg.get(run_id)
            .expect("客户端已登记")
            .set_proxy_api_config(&raw.proxy_name, &raw);
    }

    fn assert_object_keys(v: &serde_json::Value, expected: &[&str]) {
        let mut got: Vec<&str> = v
            .as_object()
            .unwrap_or_else(|| panic!("不是 JSON 对象：{v}"))
            .keys()
            .map(String::as_str)
            .collect();
        got.sort_unstable();
        let mut want = expected.to_vec();
        want.sort_unstable();
        assert_eq!(got, want, "对象字段集合不符：{v}");
    }

    async fn v2_proxy_spec_json(
        reg: &Arc<Registry>,
        c: &Arc<ServerConfig>,
        name: &str,
    ) -> serde_json::Value {
        let r = v2_resp(reg, c, "GET", &format!("/api/v2/proxies/{name}"), "").await;
        assert_eq!(r.0, 200, "{name}: {}", r.1);
        r.1["data"]["spec"].clone()
    }

    /// Round 28：v1 `conf` 必须从**原始 NewProxy** 回显 `subdomain` /
    /// `annotations` / `metadatas` / 原始 `locations` / groupKey / 带宽原文，
    /// 并按官方 `*OutConf` 的 omitempty 规则输出（不 cookie-cutter 地补路由
    /// 表派生值，也不多发 HTTPUser/routeByHTTPUser/headers 等字段）。
    #[tokio::test]
    async fn 官方_v1_conf_按原始配置回显并遵循官方_omitempty() {
        use nfrp_common::frp::msg::NewProxy;
        let reg = reg();
        let c = cfg();
        let annotations =
            || HashMap::from([("annotation-key".to_string(), "annotation-value".to_string())]);
        let metadatas =
            || HashMap::from([("metadata-key".to_string(), "metadata-value".to_string())]);

        add_wire_proxy(
            &reg,
            "alice",
            "cid-tcp",
            "run-tcp",
            NewProxy {
                proxy_name: "tcp-rich".into(),
                proxy_type: "tcp".into(),
                remote_port: 8100,
                use_encryption: true,
                use_compression: true,
                bandwidth_limit: "10MB".into(),
                bandwidth_limit_mode: "server".into(),
                group: "public-group".into(),
                group_key: "secret-group-key".into(),
                annotations: annotations(),
                metas: metadatas(),
                ..Default::default()
            },
        );
        add_wire_proxy(
            &reg,
            "alice",
            "cid-udp",
            "run-udp",
            NewProxy {
                proxy_name: "udp-min".into(),
                proxy_type: "udp".into(),
                remote_port: 8101,
                ..Default::default()
            },
        );
        add_wire_proxy(
            &reg,
            "alice",
            "cid-http-min",
            "run-http-min",
            NewProxy {
                proxy_name: "http-min".into(),
                proxy_type: "http".into(),
                custom_domains: vec!["min.example.com".into()],
                ..Default::default()
            },
        );
        add_wire_proxy(
            &reg,
            "alice",
            "cid-http-rich",
            "run-http-rich",
            NewProxy {
                proxy_name: "http-rich".into(),
                proxy_type: "http".into(),
                custom_domains: vec!["rich.example.com".into()],
                subdomain: "rich".into(),
                locations: vec!["/api".into(), "/v2".into()],
                host_header_rewrite: "backend.frp.test".into(),
                http_user: "hu".into(),
                http_pwd: "hp".into(),
                route_by_http_user: "route-user".into(),
                headers: HashMap::from([("X-Req".into(), "r".into())]),
                response_headers: HashMap::from([("X-Resp".into(), "s".into())]),
                annotations: annotations(),
                metas: metadatas(),
                ..Default::default()
            },
        );
        add_wire_proxy(
            &reg,
            "alice",
            "cid-https",
            "run-https",
            NewProxy {
                proxy_name: "https-min".into(),
                proxy_type: "https".into(),
                custom_domains: vec!["secure.example.com".into()],
                subdomain: "secure".into(),
                ..Default::default()
            },
        );
        add_wire_proxy(
            &reg,
            "alice",
            "cid-mux-min",
            "run-mux-min",
            NewProxy {
                proxy_name: "mux-min".into(),
                proxy_type: "tcpmux".into(),
                custom_domains: vec!["mux.example.com".into()],
                subdomain: "mux".into(),
                multiplexer: "httpconnect".into(),
                ..Default::default()
            },
        );
        add_wire_proxy(
            &reg,
            "alice",
            "cid-mux-rich",
            "run-mux-rich",
            NewProxy {
                proxy_name: "mux-rich".into(),
                proxy_type: "tcpmux".into(),
                custom_domains: vec!["muxr.example.com".into()],
                subdomain: "muxr".into(),
                multiplexer: "httpconnect".into(),
                route_by_http_user: "mux-user".into(),
                http_user: "mhu".into(),
                http_pwd: "mhp".into(),
                ..Default::default()
            },
        );
        for (ty, name) in [
            ("stcp", "stcp-min"),
            ("xtcp", "xtcp-min"),
            ("sudp", "sudp-min"),
        ] {
            add_wire_proxy(
                &reg,
                "alice",
                &format!("cid-{name}"),
                &format!("run-{name}"),
                NewProxy {
                    proxy_name: name.into(),
                    proxy_type: ty.into(),
                    sk: "sk-secret".into(),
                    allow_users: vec!["bob".into()],
                    ..Default::default()
                },
            );
        }

        let conf = |ty: &str, name: &str| -> serde_json::Value {
            let (status, v) = v1_resp(&reg, &c, "GET", &format!("/api/proxy/{ty}/{name}"), "");
            assert_eq!(status, 200, "{ty}/{name}: {v}");
            v["conf"].clone()
        };
        let base = [
            "name",
            "type",
            "transport",
            "loadBalancer",
            "healthCheck",
            "localIP",
            "plugin",
        ];

        let tcp = conf("tcp", "tcp-rich");
        assert_object_keys(
            &tcp,
            &[
                "name",
                "type",
                "annotations",
                "transport",
                "metadatas",
                "loadBalancer",
                "healthCheck",
                "localIP",
                "plugin",
                "remotePort",
            ],
        );
        assert_eq!(tcp["remotePort"], 8100);
        assert_eq!(tcp["annotations"]["annotation-key"], "annotation-value");
        assert_eq!(tcp["metadatas"]["metadata-key"], "metadata-value");
        assert_eq!(
            tcp["transport"],
            serde_json::json!({
                "useEncryption": true,
                "useCompression": true,
                "bandwidthLimit": "10MB",
                "bandwidthLimitMode": "server",
            })
        );
        assert_eq!(
            tcp["loadBalancer"],
            serde_json::json!({"group": "public-group", "groupKey": "secret-group-key"})
        );
        assert_eq!(
            tcp["healthCheck"],
            serde_json::json!({"type":"","intervalSeconds":0})
        );
        assert_eq!(tcp["localIP"], "127.0.0.1");
        assert!(tcp["plugin"].is_null());

        let udp = conf("udp", "udp-min");
        assert_object_keys(
            &udp,
            &[
                "name",
                "type",
                "transport",
                "loadBalancer",
                "healthCheck",
                "localIP",
                "plugin",
                "remotePort",
            ],
        );
        assert_eq!(udp["remotePort"], 8101);
        assert_eq!(
            udp["transport"],
            serde_json::json!({"bandwidthLimit":"","bandwidthLimitMode":"client"})
        );

        // http-min：locations 未配置 → JSON null；hostHeaderRewrite → ""；
        // 不含 httpUser/httpPassword/routeByHTTPUser/requestHeaders/responseHeaders。
        let http_min = conf("http", "http-min");
        assert_object_keys(
            &http_min,
            &[
                "name",
                "type",
                "transport",
                "loadBalancer",
                "healthCheck",
                "localIP",
                "plugin",
                "customDomains",
                "locations",
                "hostHeaderRewrite",
            ],
        );
        assert_eq!(
            http_min["customDomains"],
            serde_json::json!(["min.example.com"])
        );
        assert!(http_min["locations"].is_null(), "{http_min}");
        assert_eq!(http_min["hostHeaderRewrite"], "");
        assert_eq!(
            http_min["transport"],
            serde_json::json!({"bandwidthLimit":"","bandwidthLimitMode":"client"})
        );

        let http_rich = conf("http", "http-rich");
        assert_object_keys(
            &http_rich,
            &[
                "name",
                "type",
                "annotations",
                "transport",
                "metadatas",
                "loadBalancer",
                "healthCheck",
                "localIP",
                "plugin",
                "customDomains",
                "subdomain",
                "locations",
                "hostHeaderRewrite",
            ],
        );
        assert_eq!(
            http_rich["customDomains"],
            serde_json::json!(["rich.example.com"])
        );
        assert_eq!(http_rich["subdomain"], "rich");
        assert_eq!(http_rich["locations"], serde_json::json!(["/api", "/v2"]));
        assert_eq!(http_rich["hostHeaderRewrite"], "backend.frp.test");
        assert_eq!(
            http_rich["annotations"]["annotation-key"],
            "annotation-value"
        );
        assert_eq!(http_rich["metadatas"]["metadata-key"], "metadata-value");
        for forbidden in [
            "httpUser",
            "httpPassword",
            "routeByHTTPUser",
            "requestHeaders",
            "responseHeaders",
            "user",
            "clientID",
        ] {
            assert!(
                http_rich.get(forbidden).is_none(),
                "{forbidden} 不应在 HTTPOutConf 出现"
            );
        }

        let https = conf("https", "https-min");
        assert_object_keys(
            &https,
            &[
                "name",
                "type",
                "transport",
                "loadBalancer",
                "healthCheck",
                "localIP",
                "plugin",
                "customDomains",
                "subdomain",
            ],
        );
        assert_eq!(
            https["customDomains"],
            serde_json::json!(["secure.example.com"])
        );
        assert_eq!(https["subdomain"], "secure");

        // tcpmux：multiplexer 与 routeByHTTPUser 都**没有** omitempty。
        let mux_min = conf("tcpmux", "mux-min");
        assert_object_keys(
            &mux_min,
            &[
                "name",
                "type",
                "transport",
                "loadBalancer",
                "healthCheck",
                "localIP",
                "plugin",
                "customDomains",
                "subdomain",
                "multiplexer",
                "routeByHTTPUser",
            ],
        );
        assert_eq!(mux_min["multiplexer"], "httpconnect");
        assert_eq!(mux_min["routeByHTTPUser"], "");
        assert_eq!(
            mux_min["customDomains"],
            serde_json::json!(["mux.example.com"])
        );
        assert_eq!(mux_min["subdomain"], "mux");
        let mux_rich = conf("tcpmux", "mux-rich");
        assert_object_keys(
            &mux_rich,
            &[
                "name",
                "type",
                "transport",
                "loadBalancer",
                "healthCheck",
                "localIP",
                "plugin",
                "customDomains",
                "subdomain",
                "multiplexer",
                "routeByHTTPUser",
            ],
        );
        assert_eq!(mux_rich["routeByHTTPUser"], "mux-user");
        assert!(mux_rich.get("httpUser").is_none());
        assert!(mux_rich.get("httpPassword").is_none());

        for (ty, name) in [("stcp", "stcp-min"), ("xtcp", "xtcp-min")] {
            let got = conf(ty, name);
            assert_object_keys(&got, &base);
            assert!(got.get("remotePort").is_none());
            assert!(got.get("secretKey").is_none());
        }
        // 官方 getConfFromConfigurer 漏了 sudp 分支：值返回导致 Go 不调用
        // 指针接收者 MarshalJSON → bandwidthLimit:{}、plugin:{"type":"","ClientPluginOptions":null}。
        let sudp = conf("sudp", "sudp-min");
        assert_object_keys(&sudp, &base);
        assert_eq!(
            sudp["transport"],
            serde_json::json!({"bandwidthLimit":{},"bandwidthLimitMode":"client"})
        );
        assert_eq!(
            sudp["plugin"],
            serde_json::json!({"type":"","ClientPluginOptions":null})
        );
    }

    /// Round 28：v2 `spec.<type>` 从原始配置回显 annotations/metadatas/
    /// subdomain/locations 等，且绝不含敏感字段（httpUser、secretKey 等）。
    #[tokio::test]
    async fn 官方_v2_proxy_spec_按原始配置回显且不泄露敏感字段() {
        use nfrp_common::frp::msg::NewProxy;
        let reg = reg();
        let c = cfg();
        let annotations =
            HashMap::from([("annotation-key".to_string(), "annotation-value".to_string())]);
        let metadatas = HashMap::from([("metadata-key".to_string(), "metadata-value".to_string())]);

        let tcp = NewProxy {
            proxy_name: "tcp-rich".into(),
            proxy_type: "tcp".into(),
            remote_port: 8200,
            use_encryption: true,
            use_compression: true,
            bandwidth_limit: "10MB".into(),
            bandwidth_limit_mode: "server".into(),
            group: "public-group".into(),
            group_key: "secret-group-key".into(),
            annotations: annotations.clone(),
            metas: metadatas.clone(),
            ..Default::default()
        };
        add_wire_proxy(&reg, "alice", "cid-tcp", "run-tcp", tcp);
        add_wire_proxy(
            &reg,
            "alice",
            "cid-udp",
            "run-udp",
            NewProxy {
                proxy_name: "udp-min".into(),
                proxy_type: "udp".into(),
                remote_port: 8201,
                ..Default::default()
            },
        );
        add_wire_proxy(
            &reg,
            "alice",
            "cid-http-min",
            "run-http-min",
            NewProxy {
                proxy_name: "http-min".into(),
                proxy_type: "http".into(),
                custom_domains: vec!["min.example.com".into()],
                locations: vec!["/only".into()],
                host_header_rewrite: "backend.frp.test".into(),
                http_user: "hu".into(),
                http_pwd: "hp".into(),
                route_by_http_user: "route-user".into(),
                headers: HashMap::from([("X-Req".into(), "r".into())]),
                response_headers: HashMap::from([("X-Resp".into(), "s".into())]),
                ..Default::default()
            },
        );
        add_wire_proxy(
            &reg,
            "alice",
            "cid-http-rich",
            "run-http-rich",
            NewProxy {
                proxy_name: "http-rich".into(),
                proxy_type: "http".into(),
                custom_domains: vec!["rich.example.com".into()],
                subdomain: "rich".into(),
                locations: vec!["/api".into(), "/v2".into()],
                host_header_rewrite: "backend.frp.test".into(),
                annotations: annotations.clone(),
                metas: metadatas.clone(),
                ..Default::default()
            },
        );
        add_wire_proxy(
            &reg,
            "alice",
            "cid-https",
            "run-https",
            NewProxy {
                proxy_name: "https-min".into(),
                proxy_type: "https".into(),
                custom_domains: vec!["secure.example.com".into()],
                subdomain: "secure".into(),
                ..Default::default()
            },
        );
        add_wire_proxy(
            &reg,
            "alice",
            "cid-mux-min",
            "run-mux-min",
            NewProxy {
                proxy_name: "mux-min".into(),
                proxy_type: "tcpmux".into(),
                custom_domains: vec!["mux.example.com".into()],
                subdomain: "mux".into(),
                multiplexer: "httpconnect".into(),
                ..Default::default()
            },
        );
        add_wire_proxy(
            &reg,
            "alice",
            "cid-mux-rich",
            "run-mux-rich",
            NewProxy {
                proxy_name: "mux-rich".into(),
                proxy_type: "tcpmux".into(),
                custom_domains: vec!["muxr.example.com".into()],
                subdomain: "muxr".into(),
                multiplexer: "httpconnect".into(),
                route_by_http_user: "mux-user".into(),
                ..Default::default()
            },
        );
        for (ty, name) in [
            ("stcp", "stcp-min"),
            ("xtcp", "xtcp-min"),
            ("sudp", "sudp-min"),
        ] {
            add_wire_proxy(
                &reg,
                "alice",
                &format!("cid-{name}"),
                &format!("run-{name}"),
                NewProxy {
                    proxy_name: name.into(),
                    proxy_type: ty.into(),
                    sk: "sk-secret".into(),
                    allow_users: vec!["bob".into()],
                    ..Default::default()
                },
            );
        }

        let tcp_spec = v2_proxy_spec_json(&reg, &c, "tcp-rich").await;
        assert_object_keys(&tcp_spec, &["type", "tcp"]);
        assert_eq!(tcp_spec["type"], "tcp");
        assert_object_keys(
            &tcp_spec["tcp"],
            &[
                "annotations",
                "metadatas",
                "transport",
                "loadBalancer",
                "remotePort",
            ],
        );
        assert_eq!(tcp_spec["tcp"]["remotePort"], 8200);
        assert_eq!(
            tcp_spec["tcp"]["transport"],
            serde_json::json!({
                "useEncryption": true, "useCompression": true,
                "bandwidthLimit": "10MB", "bandwidthLimitMode": "server",
            })
        );
        assert_eq!(
            tcp_spec["tcp"]["loadBalancer"],
            serde_json::json!({"group": "public-group"})
        );
        assert!(tcp_spec["tcp"].get("groupKey").is_none());
        assert_eq!(
            tcp_spec["tcp"]["annotations"]["annotation-key"],
            "annotation-value"
        );
        assert_eq!(
            tcp_spec["tcp"]["metadatas"]["metadata-key"],
            "metadata-value"
        );
        assert!(tcp_spec["tcp"].get("secretKey").is_none());

        let udp_spec = v2_proxy_spec_json(&reg, &c, "udp-min").await;
        assert_object_keys(
            &udp_spec["udp"],
            &["transport", "loadBalancer", "remotePort"],
        );
        assert_eq!(udp_spec["udp"]["remotePort"], 8201);

        let http_min = v2_proxy_spec_json(&reg, &c, "http-min").await;
        // 官方 omitempty：有值的 locations/hostHeaderRewrite 才输出；敏感字段不出现。
        assert_object_keys(
            &http_min["http"],
            &[
                "transport",
                "loadBalancer",
                "customDomains",
                "locations",
                "hostHeaderRewrite",
            ],
        );
        assert_eq!(http_min["http"]["locations"], serde_json::json!(["/only"]));
        assert_eq!(http_min["http"]["hostHeaderRewrite"], "backend.frp.test");
        for forbidden in [
            "httpUser",
            "httpPassword",
            "routeByHTTPUser",
            "requestHeaders",
            "responseHeaders",
            "secretKey",
            "allowUsers",
        ] {
            assert!(
                http_min["http"].get(forbidden).is_none(),
                "{forbidden} 泄露"
            );
        }

        let http_rich = v2_proxy_spec_json(&reg, &c, "http-rich").await;
        assert_object_keys(
            &http_rich["http"],
            &[
                "annotations",
                "metadatas",
                "transport",
                "loadBalancer",
                "customDomains",
                "subdomain",
                "locations",
                "hostHeaderRewrite",
            ],
        );
        assert_eq!(
            http_rich["http"]["customDomains"],
            serde_json::json!(["rich.example.com"])
        );
        assert_eq!(http_rich["http"]["subdomain"], "rich");
        assert_eq!(
            http_rich["http"]["locations"],
            serde_json::json!(["/api", "/v2"])
        );
        assert_eq!(http_rich["http"]["hostHeaderRewrite"], "backend.frp.test");

        let https = v2_proxy_spec_json(&reg, &c, "https-min").await;
        assert_object_keys(
            &https["https"],
            &["transport", "loadBalancer", "customDomains", "subdomain"],
        );
        assert_eq!(https["https"]["subdomain"], "secure");

        let mux_min = v2_proxy_spec_json(&reg, &c, "mux-min").await;
        assert_object_keys(
            &mux_min["tcpmux"],
            &[
                "transport",
                "loadBalancer",
                "customDomains",
                "subdomain",
                "multiplexer",
            ],
        );
        assert_eq!(mux_min["tcpmux"]["multiplexer"], "httpconnect");
        assert!(mux_min["tcpmux"].get("routeByHTTPUser").is_none());
        let mux_rich = v2_proxy_spec_json(&reg, &c, "mux-rich").await;
        assert_object_keys(
            &mux_rich["tcpmux"],
            &[
                "transport",
                "loadBalancer",
                "customDomains",
                "subdomain",
                "multiplexer",
                "routeByHTTPUser",
            ],
        );
        assert_eq!(mux_rich["tcpmux"]["routeByHTTPUser"], "mux-user");
        assert!(mux_rich["tcpmux"].get("httpUser").is_none());
        assert!(mux_rich["tcpmux"].get("httpPassword").is_none());

        for (ty, name) in [
            ("stcp", "stcp-min"),
            ("xtcp", "xtcp-min"),
            ("sudp", "sudp-min"),
        ] {
            let one = v2_proxy_spec_json(&reg, &c, name).await;
            assert_object_keys(&one, &["type", ty]);
            assert_object_keys(&one[ty], &["transport", "loadBalancer"]);
            // v2 走指针，sudp 的 transport 也是正常字符串（不是 v1 那种值返回怪癖）。
            assert_eq!(
                one[ty]["transport"],
                serde_json::json!({
                    "useEncryption": false, "useCompression": false,
                    "bandwidthLimit": "", "bandwidthLimitMode": "client",
                })
            );
            for forbidden in ["secretKey", "allowUsers", "groupKey", "remotePort"] {
                assert!(one[ty].get(forbidden).is_none(), "{name}: {forbidden} 泄露");
            }
        }
    }

    /// Round 28：官方 v1/v2 路由的路径解码语义 —— 静态段按 `URL.Path` 解码、
    /// `+` 在路径中保留；v2 单条路由按 `UseEncodedPath` 匹配原始路径，参数
    /// 用 `PathUnescape`（`%2B`→`+`、`%2F` 是参数内容而非分隔符）。
    #[tokio::test]
    async fn 官方路由路径解码与重复_query_首次胜出() {
        let reg = reg();
        let c = cfg();
        register_port(
            &reg,
            "alice",
            "cli+d",
            "run-a",
            "plus+proxy",
            PortProtocol::Tcp,
            8300,
            "",
        );
        add_unported_proxy(&reg, "bob", "client-bob", "run-b", "bob.web", "http");

        // 静态段 percent-decode（v1 / v2 list 都走 URL.Path 语义）。
        for (path, want) in [("/api/%63lients", 2usize), ("/api/c%6Cients", 2)] {
            let (status, v) = v1_resp(&reg, &c, "GET", path, "");
            assert_eq!(status, 200, "{path}");
            assert_eq!(v.as_array().unwrap().len(), want, "{path}");
        }
        let (status, v) = v2_resp(&reg, &c, "GET", "/api/v2/%63lients", "").await;
        assert_eq!(status, 200);
        assert_eq!(v["data"]["total"], 2);
        let (status, v) = v2_resp(&reg, &c, "GET", "/api/%76%32/clients", "").await;
        assert_eq!(status, 200);
        assert_eq!(v["data"]["total"], 2);

        // v1 路径参数：一次 URL.Path 解码后 `+` 保留；`%2B` → `+`。
        for path in [
            "/api/clients/alice.cli+d",
            "/api/clients/alice.cli%2Bd",
            "/api/proxies/plus+proxy",
            "/api/proxies/plus%2Bproxy",
            "/api/proxy/tcp/plus+proxy",
            "/api/proxy/%74cp/plus%2Bproxy",
            "/api/proxy/tcp%2Fplus+proxy",
        ] {
            let (status, v) = v1_resp(&reg, &c, "GET", path, "");
            assert_eq!(status, 200, "{path}: {v}");
        }
        let (status, _) = v1_resp(&reg, &c, "GET", "/api/clients/alice.cli%20d", "");
        assert_eq!(status, 404, "%20 解成空格，不应命中含 + 的 key");

        // v2 单条参数：`%2B` 与裸 `+` 都得到 `+`；`%2F` 留在参数里。
        for path in [
            "/api/v2/clients/alice.cli%2Bd",
            "/api/v2/clients/alice.cli+d",
            "/api/v2/proxies/plus%2Bproxy",
            "/api/v2/proxies/plus+proxy",
            "/api/v2/proxies/plus%2Bproxy/traffic",
        ] {
            let (status, v) = v2_resp(&reg, &c, "GET", path, "").await;
            assert_eq!(status, 200, "{path}: {v}");
        }
        // 官方单条路由（UseEncodedPath）命中但参数查不到：JSON 404 信封。
        for path in [
            "/api/v2/clients/alice.cli%20d",
            "/api/v2/clients/alice.cli%2Fd",
            "/api/v2/proxies/plus%2Fproxy",
            "/api/v2/proxies/plus%2Bproxy%2Ftraffic",
        ] {
            let (status, _) = v2_resp(&reg, &c, "GET", path, "").await;
            assert_eq!(status, 404, "{path} 应 404");
        }
        // UseEncodedPath 的静态前缀不做解码：`%63` 不是字面 `c`。未命中任何
        // v2 路由 ⇒ 官方纯文本 404（不再是 JSON 信封）。
        for path in [
            "/api/v2/%63lients/alice.cli+d",
            "/api/%76%32/clients/alice.cli+d",
        ] {
            let r = route(&reg, &c, "GET", path, "", "").await.expect("v2 路径");
            assert_eq!(r.status, 404, "{path} 应 404");
            assert_eq!(r.body, "404 page not found\n", "{path}");
        }
        let (status, v) = v2_resp(&reg, &c, "GET", "/api/v2/proxies/plus%zz", "").await;
        assert_eq!(status, 400, "{v}");
        assert_eq!(v["msg"], "invalid proxy name");

        // 重复 query 参数：官方 URL.Query().Get 首次胜出（旧实现末次胜出）。
        let (_, v) = v1_resp(&reg, &c, "GET", "/api/clients", "?user=bob&user=alice");
        assert_eq!(v.as_array().unwrap().len(), 1);
        assert_eq!(v[0]["user"], "bob");
        let (_, v) = v2_resp(&reg, &c, "GET", "/api/v2/proxies", "?type=http&type=tcp").await;
        assert_eq!(v["data"]["total"], 1);
        assert_eq!(v["data"]["items"][0]["spec"]["type"], "http");
        let (_, v) = v2_resp(
            &reg,
            &c,
            "GET",
            "/api/v2/proxies",
            "?status=offline&status=online",
        )
        .await;
        assert_eq!(v["data"]["total"], 0);
    }

    /// Round 28：代理类型全部离线 / 被 prune 之后，`proxyTypeCount` 仍保留
    /// 0 值类型，`frp_server_proxy_counts*` 仍保留 0 值序列（官方 mem 计数
    /// 与 client_golang GaugeVec 都不删 key）。
    #[tokio::test]
    async fn 离线与_prune_后类型零值与零序列保留() {
        let reg = reg();
        register_port(
            &reg,
            "alice",
            "client-alice",
            "run-alice",
            "alice.web",
            PortProtocol::Tcp,
            8400,
            "",
        );
        add_unported_proxy(&reg, "bob", "client-bob", "run-bob", "bob.secret", "stcp");
        assert!(reg.remove("run-alice").is_some());

        let (_, v) = v1_resp(&reg, &cfg(), "GET", "/api/serverinfo", "");
        assert_eq!(
            v["proxyTypeCount"],
            serde_json::json!({"stcp": 1, "tcp": 0})
        );
        let (_, v) = v2_resp(&reg, &cfg(), "GET", "/api/v2/system/info", "").await;
        assert_eq!(
            v["data"]["status"]["proxyTypeCount"],
            serde_json::json!({"stcp": 1, "tcp": 0})
        );

        let (status, _) = v2_resp(
            &reg,
            &cfg(),
            "POST",
            "/api/v2/system/prune",
            "?type=offline_proxies",
        )
        .await;
        assert_eq!(status, 200);
        // prune 后零值类型仍保留。
        let (_, v) = v1_resp(&reg, &cfg(), "GET", "/api/serverinfo", "");
        assert_eq!(
            v["proxyTypeCount"],
            serde_json::json!({"stcp": 1, "tcp": 0})
        );
        // 两个 `/metrics` 都调用 `registry.metrics_snapshot()`；prune 之后
        // tcp 的 proxy_counts{type} 与 detailed 序列必须仍以 0 输出。
        let snap = reg.metrics_snapshot();
        let out = crate::observability::encode_prometheus(&snap, "nfrp");
        for sample in [
            "frp_server_proxy_counts{type=\"tcp\"} 0\n",
            "frp_server_proxy_counts_detailed{name=\"alice.web\",type=\"tcp\"} 0\n",
        ] {
            assert!(out.contains(sample), "缺 {sample:?}:\n{out}");
        }
    }
}
