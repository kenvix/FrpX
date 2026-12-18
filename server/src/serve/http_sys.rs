//! Windows HTTP.sys（内核态 HTTP/HTTPS）offload 桥。
//!
//! 该模块只在 Windows 编译。它把 HTTP.sys 已解析的请求转换成现有 vhost HTTP
//! 管线（`vhost::handle_http`）和 frp 升级传输（WebSocket / HTTP Upgrade）能
//! 消费的字节流，并在响应侧把 `handle_http` 写出的 HTTP/1.1 响应翻译回
//! HTTP.sys 的响应 API。
//!
//! * TCP/TLS/HTTP/1.1 解析、keep-alive、连接管理由内核 HTTP.sys 完成；
//! * 升级请求（101）走 HTTP.sys 的 OPAQUE 模式，之后直接裸字节双向中继；
//! * 现有 `handle_http` 的鉴权、路由、连接配额、上游池、超时、1xx/101 语义
//!   全部保留，因此行为与 raw vhost listener 尽量一致。
//!
//! 已知 HTTP.sys 约束：
//! * 除 100（内核自动生成）和 101（OPAQUE）外，HTTP.sys 不能发送 103 等
//!   interim response；这类响应会被丢弃并继续等待最终响应。
//! * 101 OPAQUE 响应里 HTTP.sys 固定把已知 `Upgrade` 头写成 `websocket`；若
//!   应用令牌不是 websocket，会额外追加一个 unknown `Upgrade: <token>`。
//! * HTTP/2 WebSocket（RFC 8441）不受支持；WS 升级只能走 HTTP/1.1。
//!
//! 设计上每个请求交给一个 blocking worker（`spawn_blocking` + `Handle::block_on`），
//! 请求体由独立的 blocking 读线程排进有界 channel，响应写入在 worker 线程上
//! 直接调用 HTTP.sys API——不占 Tokio worker 线程做阻塞系统调用。

use std::{
    collections::{BTreeMap, HashSet},
    io,
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
    time::Duration,
};

use nfrp_common::config::ServerConfig;
use nfrp_common::http_relay::{self, HeadParts};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use crate::httpsys_ffi::{HttpSysDispatch, HttpSysQueue, RawHttpRequest};
use crate::registry::Registry;
use crate::vhost::{self, VhostOpts, VhostTable};

/// 一次 request body 读取线程使用的块大小。
const BODY_READ_CHUNK: usize = 64 * 1024;
/// 请求体 channel 容量：有界，让 HTTP.sys 的 body 读取产生背压。
const BODY_CHANNEL_CAPACITY: usize = 8;
/// 响应头最大缓存（防御异常上游 / 错误路径无限积压）。
const MAX_RESPONSE_HEAD: usize = 1024 * 1024;

/// HTTP.sys 成功接管并启动的 URL 组。
///
/// `http_ports` / `https_ports` 为已成功绑定、应跳过对应 raw vhost listener 的
/// 端口。`Drop` 会显式 shutdown 所有请求队列，释放 URL 注册与接收线程。
pub(crate) struct HttpSysBound {
    pub http_ports: Vec<u16>,
    pub https_ports: Vec<u16>,
    queues: Vec<Arc<HttpSysQueue>>,
}

impl HttpSysBound {
    pub(crate) fn empty() -> Self {
        Self {
            http_ports: Vec::new(),
            https_ports: Vec::new(),
            queues: Vec::new(),
        }
    }
}

impl Drop for HttpSysBound {
    fn drop(&mut self) {
        for queue in self.queues.drain(..) {
            queue.shutdown();
        }
    }
}

#[derive(Debug, Clone)]
struct UrlGroup {
    https: bool,
    port: u16,
    urls: Vec<String>,
}

fn parse_url_prefix(raw: &str) -> Result<(bool, u16, String), String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("空 URL 前缀".into());
    }
    let (https, rest) = if let Some(r) = s.strip_prefix("http://") {
        (false, r)
    } else if let Some(r) = s.strip_prefix("https://") {
        (true, r)
    } else {
        return Err("URL 前缀必须以 http:// 或 https:// 开头".into());
    };
    if rest.is_empty() {
        return Err("URL 前缀缺少主机".into());
    }
    if rest
        .chars()
        .any(|c| c.is_whitespace() || c == '\r' || c == '\n' || c == '\0')
    {
        return Err("URL 前缀含空白或控制字符".into());
    }
    let authority_end = rest.find('/').unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let port = if let Some(after_bracket) = authority.strip_prefix('[') {
        let close = after_bracket
            .find(']')
            .ok_or_else(|| "IPv6 URL 前缀缺少 `]`".to_string())?;
        let tail = &after_bracket[close + 1..];
        if tail.is_empty() {
            if https {
                443
            } else {
                80
            }
        } else if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>()
                .ok()
                .filter(|p| *p > 0)
                .ok_or_else(|| format!("URL 前缀端口非法: {p:?}"))?
        } else {
            return Err("URL 前缀 IPv6 地址后有多余字符".into());
        }
    } else if let Some((host, p)) = authority.rsplit_once(':') {
        if host.is_empty() {
            return Err("URL 前缀缺少主机".into());
        }
        p.parse::<u16>()
            .ok()
            .filter(|p| *p > 0)
            .ok_or_else(|| format!("URL 前缀端口非法: {p:?}"))?
    } else {
        if https {
            443
        } else {
            80
        }
    };
    let mut normalized = String::with_capacity(s.len() + 1);
    normalized.push_str(if https { "https://" } else { "http://" });
    normalized.push_str(rest);
    if !normalized.ends_with('/') {
        normalized.push('/');
    }
    Ok((https, port, normalized))
}

/// 读取 HTTP.sys SSL 证书绑定里出现的端口（`netsh http show sslcert`）。
///
/// HTTP.sys HTTPS 的证书只能来自 LocalMachine 上下文；没有绑定时 TLS 握手会
/// 直接失败，所以我们只在能检测到绑定时自动接管 `vhostHTTPSPort`。显式
/// `httpsUrlPrefixes` 也会受此检查保护。
fn ssl_bound_ports() -> HashSet<u16> {
    let mut ports = HashSet::new();
    let output = match std::process::Command::new("netsh")
        .args(["http", "show", "sslcert"])
        .output()
    {
        Ok(out) => out,
        Err(e) => {
            debug!("无法运行 netsh http show sslcert: {e}");
            return ports;
        }
    };
    let text = String::from_utf8_lossy(&output.stdout);
    let bytes = text.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] != b':' {
            continue;
        }
        let mut j = i + 1;
        while j < bytes.len() && bytes[j].is_ascii_digit() {
            j += 1;
        }
        if j == i + 1 {
            continue;
        }
        if let Ok(port) = text[i + 1..j].parse::<u16>() {
            if port > 0 {
                ports.insert(port);
            }
        }
    }
    ports
}

/// 计算本次启动应交给 HTTP.sys 的 URL 组。
///
/// 规则：
/// * 显式 `httpUrlPrefixes` / `httpsUrlPrefixes` 优先；
/// * 为空时，Windows 默认从 `vhostHTTPPort` 派生 `http://+:{port}/`；
/// * HTTPS 默认派生仅在对应端口已存在 HTTP.sys SSL 绑定时启用（否则保留
///   原有 raw SNI 监听，不会因证书未配置导致 443 不可用）；
/// * 与主监听端口（`bindPort`）相同的端口不改由 HTTP.sys 接管，避免两个
///   listener 抢同一端口。
fn effective_groups(
    cfg: &ServerConfig,
    bind_port: u16,
    mux_http: bool,
    mux_https: bool,
) -> Vec<UrlGroup> {
    let mut parsed: Vec<(bool, u16, String)> = Vec::new();
    let mut explicit_https_ports: Vec<u16> = Vec::new();
    let bound_ssl_ports = ssl_bound_ports();

    let mut collect = |list: &[String], expected_https: bool, parsed: &mut Vec<_>| {
        for raw in list {
            match parse_url_prefix(raw) {
                Ok((https, port, url)) => {
                    if https != expected_https {
                        warn!(
                            "httpSys URL 前缀写错段（{} 列表）：{raw}；按实际 scheme 处理",
                            if expected_https {
                                "httpsUrlPrefixes"
                            } else {
                                "httpUrlPrefixes"
                            }
                        );
                    }
                    if https && expected_https {
                        explicit_https_ports.push(port);
                    }
                    parsed.push((https, port, url));
                }
                Err(e) => {
                    warn!("httpSys URL 前缀非法，已忽略 {raw:?}: {e}");
                }
            }
        }
    };
    collect(&cfg.http_sys.http_url_prefixes, false, &mut parsed);
    collect(&cfg.http_sys.https_url_prefixes, true, &mut parsed);

    let explicit_http = !cfg.http_sys.http_url_prefixes.is_empty();
    let explicit_https = !cfg.http_sys.https_url_prefixes.is_empty();

    if !explicit_http && !mux_http {
        if let Some(port) = cfg.vhost_http_port.filter(|p| *p > 0) {
            if port != bind_port {
                parsed.push((false, port, format!("http://+:{port}/")));
            }
        }
    }
    if !explicit_https && !mux_https {
        if let Some(port) = cfg.vhost_https_port.filter(|p| *p > 0) {
            if port != bind_port && bound_ssl_ports.contains(&port) {
                parsed.push((true, port, format!("https://+:{port}/")));
            }
        }
    }

    // 显式 HTTPS 前缀但端口没有 SSL 绑定时给出明确 warning（远端 TLS 必然失败）。
    if explicit_https {
        let mut checked: HashSet<u16> = HashSet::new();
        for port in explicit_https_ports {
            if checked.insert(port) && !bound_ssl_ports.contains(&port) {
                warn!(
                    "httpSys httpsUrlPrefixes 包含端口 {port}，但未发现 HTTP.sys SSL 证书绑定；\
                     请用 netsh http add sslcert ... 绑定到 LocalMachine\\My，否则 HTTPS offload 会回退 raw listener"
                );
            }
        }
    }

    let mut groups: BTreeMap<(bool, u16), Vec<String>> = BTreeMap::new();
    let mut invalid: HashSet<(bool, u16)> = HashSet::new();
    for (https, port, url) in parsed {
        // 与主监听同端口：HTTP.sys URL 组与 raw main listener 抢端口；跳过。
        if port == bind_port {
            warn!(
                "httpSys URL {} 与主监听端口 {bind_port} 冲突，已跳过 HTTP.sys 接管",
                url
            );
            invalid.insert((https, port));
            continue;
        }
        // 无法检测证书绑定的端口（显式 https）不交给 HTTP.sys，保留 raw。
        if https && !bound_ssl_ports.contains(&port) {
            invalid.insert((https, port));
            continue;
        }
        groups.entry((https, port)).or_default().push(url);
    }

    let mut out = Vec::new();
    for ((https, port), urls) in groups {
        if invalid.contains(&(https, port)) {
            continue;
        }
        out.push(UrlGroup { https, port, urls });
    }
    out
}

/// 启动 HTTP.sys offload。返回仍成功绑定并可用的端口集合；任何组的绑定失败
/// 都会 warning 并回退到 raw listener（由调用方按返回端口决定是否启动 raw）。
pub(crate) fn start(
    cfg: &Arc<ServerConfig>,
    registry: &Arc<Registry>,
    table: Arc<VhostTable>,
    http_opts: VhostOpts,
    bind_port: u16,
    mux_http: bool,
    mux_https: bool,
) -> HttpSysBound {
    let mut bound = HttpSysBound::empty();
    if !cfg.http_sys.enable {
        return bound;
    }
    let groups = effective_groups(cfg, bind_port, mux_http, mux_https);
    if groups.is_empty() {
        debug!("httpSys enabled but no effective URL prefixes; using raw listeners");
        return bound;
    }
    let handle = tokio::runtime::Handle::current();
    for group in groups {
        let (outcomes, result) = HttpSysQueue::bind_report(&group.urls);
        let queue = match result {
            Ok(q) => q,
            Err(e) => {
                warn!(
                    "HTTP.sys 绑定 {}:{} 失败，回退 raw TCP listener：{e}",
                    if group.https { "https" } else { "http" },
                    group.port
                );
                continue;
            }
        };
        if outcomes.iter().any(|o| !o.is_bound()) {
            let details = outcomes
                .iter()
                .filter_map(|o| o.error().map(|e| format!("{}: {e}", o.url)))
                .collect::<Vec<_>>()
                .join("; ");
            warn!(
                "HTTP.sys 绑定 {}:{} 部分 URL 失败（回退 raw TCP listener）：{details}",
                if group.https { "https" } else { "http" },
                group.port
            );
            queue.shutdown();
            continue;
        }
        let dispatch = make_dispatch(
            handle.clone(),
            cfg.clone(),
            registry.clone(),
            table.clone(),
            http_opts.clone(),
            group.port,
        );
        match queue.start(dispatch) {
            Ok(()) => {
                info!(
                    "HTTP.sys offload 已启用：{}:{}（{} 个 URL 前缀）",
                    if group.https { "https" } else { "http" },
                    group.port,
                    outcomes.len()
                );
                if group.https {
                    bound.https_ports.push(group.port);
                } else {
                    bound.http_ports.push(group.port);
                }
                bound.queues.push(queue);
            }
            Err(e) => {
                warn!(
                    "HTTP.sys 启动接收线程失败 {}:{}，回退 raw TCP listener：{e}",
                    if group.https { "https" } else { "http" },
                    group.port
                );
                queue.shutdown();
            }
        }
    }
    bound
}

fn make_dispatch(
    handle: tokio::runtime::Handle,
    cfg: Arc<ServerConfig>,
    registry: Arc<Registry>,
    table: Arc<VhostTable>,
    opts: VhostOpts,
    local_port: u16,
) -> HttpSysDispatch {
    Arc::new(move |queue, req| {
        let handle = handle.clone();
        let cfg = cfg.clone();
        let registry = registry.clone();
        let table = table.clone();
        let opts = opts.clone();
        // 回调运行在 HTTP.sys 接收线程上，不能阻塞；把每个请求交给 blocking 池。
        handle.spawn(async move {
            let h = tokio::runtime::Handle::current();
            let _ = tokio::task::spawn_blocking(move || {
                let _ = h.block_on(handle_request(
                    queue, req, cfg, registry, table, opts, local_port,
                ));
            })
            .await;
        });
    })
}

fn target_path(raw_url: &str) -> &str {
    let rest = if let Some(r) = raw_url.strip_prefix("http://") {
        r
    } else if let Some(r) = raw_url.strip_prefix("https://") {
        r
    } else {
        raw_url
    };
    let path = if rest.starts_with('/') {
        rest
    } else if let Some(i) = rest.find('/') {
        &rest[i..]
    } else if rest.contains(' ') {
        "/"
    } else {
        rest
    };
    path.split('?').next().unwrap_or(path)
}

fn method_is_head(method: &str) -> bool {
    method.eq_ignore_ascii_case("HEAD")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyMode {
    None,
    Fixed(u64),
    Chunked,
}

struct SyntheticRequest {
    head: HeadParts,
    target_path: String,
    upgrade: bool,
    is_head: bool,
    body_mode: BodyMode,
    want_body: bool,
}

fn build_synthetic(req: &RawHttpRequest) -> Result<SyntheticRequest, String> {
    let upgrade_header = req.header("upgrade").map(str::trim).unwrap_or("");
    let connection = req.header("connection").unwrap_or("");
    let wants_upgrade = !upgrade_header.is_empty()
        && connection
            .split(',')
            .any(|t| t.trim().eq_ignore_ascii_case("upgrade"));
    let te_chunked = req
        .header("transfer-encoding")
        .map(|v| {
            v.split(',')
                .any(|t| t.trim().eq_ignore_ascii_case("chunked"))
        })
        .unwrap_or(false);
    let cl_orig = req
        .header("content-length")
        .and_then(|v| v.trim().parse::<u64>().ok());
    let has_body = req.has_body || te_chunked || cl_orig.unwrap_or(0) > 0;
    let body_mode = if has_body {
        if te_chunked {
            BodyMode::Chunked
        } else if let Some(n) = cl_orig.filter(|n| *n > 0) {
            BodyMode::Fixed(n)
        } else {
            // HTTP/2 或被 HTTP.sys 解块后没有 CL 的请求：用 chunked 重新分帧。
            BodyMode::Chunked
        }
    } else {
        BodyMode::None
    };
    let want_body = has_body || wants_upgrade;

    let mut headers: Vec<(String, String)> = Vec::with_capacity(req.headers.len() + 3);
    let mut saw_host = false;
    for (name, value) in &req.headers {
        if name.eq_ignore_ascii_case("connection")
            || name.eq_ignore_ascii_case("expect")
            || name.eq_ignore_ascii_case("content-length")
            || name.eq_ignore_ascii_case("transfer-encoding")
        {
            continue;
        }
        if name.eq_ignore_ascii_case("host") {
            saw_host = true;
        }
        headers.push((name.clone(), value.clone()));
    }
    if !saw_host && !req.host.is_empty() {
        headers.push(("Host".to_string(), req.host.clone()));
    }
    headers.push((
        "Connection".to_string(),
        if wants_upgrade {
            "Upgrade".to_string()
        } else {
            "keep-alive".to_string()
        },
    ));
    match body_mode {
        BodyMode::None => {}
        BodyMode::Fixed(n) => headers.push(("Content-Length".to_string(), n.to_string())),
        BodyMode::Chunked => headers.push(("Transfer-Encoding".to_string(), "chunked".to_string())),
    }

    let raw_url = if req.raw_url.is_empty() {
        "/"
    } else {
        req.raw_url.as_str()
    };
    let start_line = format!("{} {} HTTP/1.1", req.method, raw_url);
    let mut lines = Vec::with_capacity(headers.len() + 1);
    lines.push(start_line);
    for (name, value) in &headers {
        lines.push(format!("{name}: {value}"));
    }
    let head = HeadParts::parse(&lines).map_err(|e| e.to_string())?;
    Ok(SyntheticRequest {
        head,
        target_path: target_path(raw_url).to_string(),
        upgrade: wants_upgrade,
        is_head: method_is_head(&req.method),
        body_mode,
        want_body,
    })
}

/// Small helper for errors before/outside `handle_http`.
fn send_plain_response(
    queue: &HttpSysQueue,
    request_id: u64,
    status: u16,
    reason: &str,
    body: &str,
    close: bool,
) {
    let cl = body.len().to_string();
    let headers = [
        ("Content-Type", "text/plain; charset=utf-8"),
        ("Content-Length", cl.as_str()),
    ];
    let more = !body.is_empty() || close;
    if let Err(e) = queue.send_response_head(request_id, status, reason, &headers, more) {
        debug!("HTTP.sys 发送错误响应头失败: {e}");
        return;
    }
    if !body.is_empty() {
        if let Err(e) = queue.send_response_body(request_id, body.as_bytes(), close) {
            debug!("HTTP.sys 发送错误响应体失败: {e}");
        }
    } else if close {
        let _ = queue.finish_response(request_id, true);
    }
}

fn vhost_acl_allows(registry: &Registry, peer: std::net::SocketAddr, port: u16) -> bool {
    let sec = registry.security();
    match sec.check_ip(peer.ip()) {
        Ok(()) => true,
        Err(reason) => {
            registry.audit().record(
                crate::audit::AuditEvent::new(crate::audit::kind::LOGIN_DENIED, false)
                    .ip(peer.ip().to_string())
                    .detail(format!("{reason}（http 端口 {port} HTTP.sys 数据面）")),
            );
            debug!(%peer, "HTTP.sys vhost 数据面 IP ACL 拒绝：{reason}");
            false
        }
    }
}

async fn handle_request(
    queue: Arc<HttpSysQueue>,
    req: RawHttpRequest,
    cfg: Arc<ServerConfig>,
    registry: Arc<Registry>,
    table: Arc<VhostTable>,
    opts: VhostOpts,
    local_port: u16,
) -> io::Result<()> {
    debug!(
        peer = %req.peer,
        method = %req.method,
        raw_url = %req.raw_url,
        host = %req.host,
        is_http2 = req.is_http2,
        has_body = req.has_body,
        headers = ?req.headers,
        "HTTP.sys 收到请求"
    );
    let synthetic = match build_synthetic(&req) {
        Ok(s) => s,
        Err(e) => {
            debug!(peer = %req.peer, "HTTP.sys 请求无法转换为内部 HTTP/1.1：{e}");
            send_plain_response(
                &queue,
                req.request_id,
                400,
                "Bad Request",
                "非法的 HTTP 请求\n",
                true,
            );
            return Ok(());
        }
    };
    let path = synthetic.target_path.as_str();
    debug!(
        peer = %req.peer,
        upgrade = synthetic.upgrade,
        target = %path,
        "HTTP.sys 请求分派"
    );
    let ws_path = cfg.websocket.effective_path();
    let http_upgrade_path = cfg.http_upgrade.effective_path();
    let mut is_ws = path == ws_path;
    let mut is_http_upgrade = path == http_upgrade_path;
    if is_ws && is_http_upgrade {
        // 与 raw 主端口同一口径：同路径时按 Upgrade 令牌消歧。
        use nfrp_common::http_upgrade::UpgradeKind;
        match UpgradeKind::from_token(req.header("upgrade").unwrap_or("")) {
            Some(UpgradeKind::Frp) => {
                is_ws = false;
                is_http_upgrade = true;
            }
            Some(UpgradeKind::WebSocket) => {
                let prefer_hu =
                    cfg.http_upgrade.effective_upgrade() == UpgradeKind::WebSocket.as_token();
                is_ws = !prefer_hu;
                is_http_upgrade = prefer_hu;
            }
            None => {
                is_ws = true;
                is_http_upgrade = false;
            }
        }
    }
    let visitor = HttpSysVisitor::new(
        queue.clone(),
        req.request_id,
        synthetic.head.to_bytes(),
        synthetic.want_body,
        synthetic.is_head,
        synthetic.body_mode == BodyMode::Chunked,
    );

    if is_ws {
        let result = tokio::time::timeout(
            Duration::from_secs(30),
            nfrp_common::ws::accept(visitor.clone()),
        )
        .await;
        match result {
            Ok(Ok(ws)) => {
                let _ = super::conn::handle_stream(
                    Box::pin(ws),
                    req.peer,
                    cfg.clone(),
                    registry.clone(),
                )
                .await;
            }
            Ok(Err(e)) => debug!(peer = %req.peer, "HTTP.sys WebSocket 握手失败：{e}"),
            Err(_) => debug!(peer = %req.peer, "HTTP.sys WebSocket 握手超时"),
        }
        visitor.finish();
        return Ok(());
    }

    if is_http_upgrade {
        let result = tokio::time::timeout(
            Duration::from_secs(30),
            nfrp_common::http_upgrade::accept_with_config(visitor.clone(), &cfg.http_upgrade),
        )
        .await;
        match result {
            Ok(Ok(stream)) => {
                let _ = super::conn::handle_stream(
                    Box::pin(stream),
                    req.peer,
                    cfg.clone(),
                    registry.clone(),
                )
                .await;
            }
            Ok(Err(e)) => debug!(peer = %req.peer, "HTTP.sys HTTP Upgrade 握手失败：{e}"),
            Err(_) => debug!(peer = %req.peer, "HTTP.sys HTTP Upgrade 握手超时"),
        }
        visitor.finish();
        return Ok(());
    }

    if !vhost_acl_allows(&registry, req.peer, local_port) {
        send_plain_response(
            &queue,
            req.request_id,
            403,
            "Forbidden",
            "Forbidden\n",
            true,
        );
        return Ok(());
    }

    let result =
        vhost::handle_http(visitor.clone(), req.peer, table, local_port, opts, registry).await;
    if let Err(e) = result {
        debug!(peer = %req.peer, "HTTP.sys vhost HTTP 请求结束：{e:#}");
    }
    visitor.finish();
    Ok(())
}

// ---------------------------------------------------------------------------
// AsyncRead/AsyncWrite bridge
// ---------------------------------------------------------------------------

#[derive(Debug)]
enum ResponseState {
    /// 响应头尚未完整到达；`buf` 保存已收到的原始字节。
    Head { buf: Vec<u8> },
    /// 已把最终响应头发给 HTTP.sys，正在流式转发 body。
    Streaming { disconnect: bool },
    /// 101 OPAQUE 已发出，后续写入是裸字节。
    Upgraded,
    /// 响应已完整结束。
    Completed,
    /// 发生错误，稍后 finish 发送关闭。
    Failed,
}

impl ResponseState {
    fn take_head_buf(&mut self) -> Vec<u8> {
        match self {
            ResponseState::Head { buf } => std::mem::take(buf),
            _ => Vec::new(),
        }
    }
}

struct VisitorState {
    queue: Arc<HttpSysQueue>,
    request_id: u64,
    /// 合成的 HTTP/1.1 请求头（AsyncRead 先交付它）。
    initial: Vec<u8>,
    initial_pos: usize,
    want_body: bool,
    body_started: bool,
    body_eof: bool,
    body_rx: Option<mpsc::Receiver<io::Result<Vec<u8>>>>,
    body_pending: Vec<u8>,
    body_pending_pos: usize,
    /// 请求体是否需要由桥重新编码为 HTTP/1.1 chunked（HTTP.sys 已把 body
    /// 解块，`handle_http` 看到的合成请求头又声明了 chunked）。
    chunk_body: bool,
    is_head: bool,
    response: ResponseState,
    finished: bool,
}

#[derive(Clone)]
struct HttpSysVisitor {
    state: Arc<Mutex<VisitorState>>,
}

impl HttpSysVisitor {
    fn new(
        queue: Arc<HttpSysQueue>,
        request_id: u64,
        initial: Vec<u8>,
        want_body: bool,
        is_head: bool,
        chunk_body: bool,
    ) -> Self {
        Self {
            state: Arc::new(Mutex::new(VisitorState {
                queue,
                request_id,
                initial,
                initial_pos: 0,
                want_body,
                body_started: false,
                body_eof: false,
                body_rx: None,
                body_pending: Vec::new(),
                body_pending_pos: 0,
                chunk_body,
                is_head,
                response: ResponseState::Head { buf: Vec::new() },
                finished: false,
            })),
        }
    }

    fn finish(&self) {
        let mut state = match self.state.lock() {
            Ok(s) => s,
            Err(poisoned) => poisoned.into_inner(),
        };
        if state.finished {
            return;
        }
        state.finished = true;
        let queue = state.queue.clone();
        let id = state.request_id;
        match &state.response {
            ResponseState::Upgraded => {
                let _ = queue.finish_response(id, true);
            }
            ResponseState::Streaming { disconnect } => {
                let _ = queue.finish_response(id, *disconnect);
            }
            ResponseState::Completed => {}
            ResponseState::Failed => {
                let _ = queue.finish_response(id, true);
            }
            ResponseState::Head { buf } => {
                // 没有完整响应头：如果 handle_http 在异常时一个字都没写，回 502；
                // 否则尽量按连接关闭处理。
                if buf.is_empty() {
                    send_plain_response(
                        &queue,
                        id,
                        502,
                        "Bad Gateway",
                        "后端或桥接处理失败\n",
                        true,
                    );
                } else {
                    let _ = queue.finish_response(id, true);
                }
            }
        }
        state.response = ResponseState::Completed;
        let body_incomplete = state.body_started && !state.body_eof;
        state.body_rx = None;
        if body_incomplete {
            let _ = queue.cancel_request(id);
        }
    }
}

impl VisitorState {
    fn start_body_pump(&mut self) {
        if self.body_started || !self.want_body {
            return;
        }
        self.body_started = true;
        let (tx, rx) = mpsc::channel::<io::Result<Vec<u8>>>(BODY_CHANNEL_CAPACITY);
        self.body_rx = Some(rx);
        let queue = self.queue.clone();
        let request_id = self.request_id;
        let chunk_body = self.chunk_body;
        let spawned = tokio::task::spawn_blocking(move || {
            let mut buf = vec![0u8; BODY_READ_CHUNK];
            let mut first_chunked_read = true;
            loop {
                let read = if chunk_body && first_chunked_read {
                    first_chunked_read = false;
                    queue.read_body_fill(request_id, &mut buf)
                } else {
                    queue.read_body(request_id, &mut buf)
                };
                match read {
                    Ok(0) => {
                        debug!(request_id, chunk_body, "HTTP.sys read_body EOF");
                        if chunk_body {
                            let _ = tx.blocking_send(Ok(b"0\r\n\r\n".to_vec()));
                        }
                        break;
                    }
                    Ok(n) => {
                        debug!(request_id, n, chunk_body, "HTTP.sys read_body chunk");
                        let chunk = if chunk_body {
                            let mut out = Vec::with_capacity(n + 16);
                            out.extend_from_slice(format!("{n:x}\r\n").as_bytes());
                            out.extend_from_slice(&buf[..n]);
                            out.extend_from_slice(b"\r\n");
                            out
                        } else {
                            buf[..n].to_vec()
                        };
                        if tx.blocking_send(Ok(chunk)).is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        debug!(request_id, error = %e, "HTTP.sys read_body error");
                        let _ = tx.blocking_send(Err(e));
                        break;
                    }
                }
            }
        });
        // 线程句柄故意 detach：EOF/取消后线程自行结束；`finish` 会取消未读完
        // 的 request body，避免 early response 时线程挂住。
        drop(spawned);
    }
}

impl AsyncRead for HttpSysVisitor {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut state = match self.state.lock() {
            Ok(s) => s,
            Err(poisoned) => poisoned.into_inner(),
        };
        if state.initial_pos < state.initial.len() {
            let n = (state.initial.len() - state.initial_pos).min(buf.remaining());
            if n > 0 {
                buf.put_slice(&state.initial[state.initial_pos..state.initial_pos + n]);
                state.initial_pos += n;
            }
            return Poll::Ready(Ok(()));
        }
        if state.body_pending_pos < state.body_pending.len() {
            let n = (state.body_pending.len() - state.body_pending_pos).min(buf.remaining());
            if n > 0 {
                buf.put_slice(
                    &state.body_pending[state.body_pending_pos..state.body_pending_pos + n],
                );
                state.body_pending_pos += n;
            }
            if state.body_pending_pos >= state.body_pending.len() {
                state.body_pending.clear();
                state.body_pending_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        if state.body_eof || !state.want_body {
            return Poll::Ready(Ok(()));
        }
        state.start_body_pump();
        let Some(rx) = state.body_rx.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        match Pin::new(rx).poll_recv(cx) {
            Poll::Ready(Some(Ok(data))) => {
                if data.is_empty() {
                    return Poll::Ready(Ok(()));
                }
                let n = data.len().min(buf.remaining());
                buf.put_slice(&data[..n]);
                if n < data.len() {
                    state.body_pending = data;
                    state.body_pending_pos = n;
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Some(Err(e))) => {
                state.body_eof = true;
                Poll::Ready(Err(e))
            }
            Poll::Ready(None) => {
                state.body_eof = true;
                Poll::Ready(Ok(()))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl VisitorState {
    fn fail(&mut self, error: io::Error) -> io::Error {
        self.response = ResponseState::Failed;
        error
    }

    /// 解析响应头；完整时立即送往 HTTP.sys。返回 IO 错误则进入 Failed。
    fn process_response(&mut self) -> io::Result<()> {
        let queue = self.queue.clone();
        let id = self.request_id;
        let is_head = self.is_head;
        let mut buf = self.response.take_head_buf();
        loop {
            let Some(pos) = http_relay::find_subslice(&buf, b"\r\n\r\n") else {
                if buf.len() > MAX_RESPONSE_HEAD {
                    let err = io::Error::new(
                        io::ErrorKind::InvalidData,
                        "HTTP 响应头超过 HTTP.sys 桥上限",
                    );
                    self.response = ResponseState::Failed;
                    return Err(err);
                }
                self.response = ResponseState::Head { buf };
                return Ok(());
            };
            let head_bytes: Vec<u8> = buf.drain(..pos + 4).collect();
            let head_str = String::from_utf8_lossy(&head_bytes[..head_bytes.len() - 4]);
            let lines: Vec<String> = head_str.split("\r\n").map(str::to_string).collect();
            let head = match HeadParts::parse(&lines) {
                Ok(h) => h,
                Err(e) => {
                    let err = io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("HTTP.sys 桥解析上游响应头失败：{e}"),
                    );
                    self.response = ResponseState::Failed;
                    return Err(err);
                }
            };
            let status = head
                .start_token(1)
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(0);
            if status == 0 {
                let err = io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("HTTP 响应状态行非法: {:?}", head.start_line),
                );
                self.response = ResponseState::Failed;
                return Err(err);
            }
            if (100..=199).contains(&status) && status != 101 {
                // HTTP.sys 只能自动发 100；103 等 interim 被丢弃，继续等最终响应。
                debug!("HTTP.sys 丢弃 interim 响应 {status}");
                continue;
            }
            if status == 101 {
                let token = head.get("upgrade").unwrap_or("websocket").trim();
                let extra: Vec<(&str, &str)> = head
                    .headers
                    .iter()
                    .filter(|(k, _)| {
                        !k.eq_ignore_ascii_case("connection") && !k.eq_ignore_ascii_case("upgrade")
                    })
                    .map(|(k, v)| (k.as_str(), v.as_str()))
                    .collect();
                queue.send_101_opaque(id, token, &extra)?;
                if !buf.is_empty() {
                    queue.send_response_body(id, &buf, false)?;
                }
                self.response = ResponseState::Upgraded;
                return Ok(());
            }

            let keep_alive = http_relay::wants_keep_alive(&head);
            let no_body = is_head || http_relay::has_no_body(&head);
            let chunked = http_relay::is_chunked(&head);
            let cl = http_relay::body_length(&head);
            let eof_body = !no_body && !chunked && cl.is_none();

            let mut headers: Vec<(&str, &str)> = head
                .headers
                .iter()
                .filter(|(k, _)| !k.eq_ignore_ascii_case("connection"))
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            if eof_body {
                headers.push(("Connection", "close"));
            } else if !keep_alive {
                headers.push(("Connection", "close"));
            }
            let reason = head
                .start_line
                .splitn(3, ' ')
                .nth(2)
                .unwrap_or("")
                .to_string();
            let reason = if reason.bytes().all(|b| (0x20..=0x7e).contains(&b)) && !reason.is_empty()
            {
                reason
            } else {
                "OK".to_string()
            };

            if no_body || matches!(cl, Some(0)) {
                if keep_alive {
                    queue.send_response_head(id, status, &reason, &headers, false)?;
                } else {
                    queue.send_response_head(id, status, &reason, &headers, true)?;
                    queue.finish_response(id, true)?;
                }
                self.response = ResponseState::Completed;
                return Ok(());
            }

            let disconnect = eof_body || !keep_alive;
            queue.send_response_head(id, status, &reason, &headers, true)?;
            if !buf.is_empty() {
                queue.send_response_body(id, &buf, false)?;
            }
            self.response = ResponseState::Streaming { disconnect };
            return Ok(());
        }
    }
}

impl AsyncWrite for HttpSysVisitor {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let mut state = match self.state.lock() {
            Ok(s) => s,
            Err(poisoned) => poisoned.into_inner(),
        };
        match &mut state.response {
            ResponseState::Upgraded => {
                if let Err(e) = state
                    .queue
                    .send_response_body(state.request_id, data, false)
                {
                    let err = state.fail(e);
                    return Poll::Ready(Err(err));
                }
                Poll::Ready(Ok(data.len()))
            }
            ResponseState::Streaming { .. } => {
                if let Err(e) = state
                    .queue
                    .send_response_body(state.request_id, data, false)
                {
                    let err = state.fail(e);
                    return Poll::Ready(Err(err));
                }
                Poll::Ready(Ok(data.len()))
            }
            ResponseState::Completed => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "HTTP.sys 响应已经完成",
            ))),
            ResponseState::Failed => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "HTTP.sys 响应已失败",
            ))),
            ResponseState::Head { buf } => {
                buf.extend_from_slice(data);
                match state.process_response() {
                    Ok(()) => Poll::Ready(Ok(data.len())),
                    Err(e) => Poll::Ready(Err(e)),
                }
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_url_prefix_handles_common_forms() {
        assert_eq!(
            parse_url_prefix("http://localhost:8080/").unwrap(),
            (false, 8080, "http://localhost:8080/".to_string())
        );
        assert_eq!(
            parse_url_prefix("https://+:443").unwrap(),
            (true, 443, "https://+:443/".to_string())
        );
        assert_eq!(
            parse_url_prefix("http://[::1]:9000/base").unwrap(),
            (false, 9000, "http://[::1]:9000/base/".to_string())
        );
        assert!(parse_url_prefix("ftp://x:1/").is_err());
        assert!(parse_url_prefix("http://:8080/").is_err());
        assert!(parse_url_prefix("http://x:0/").is_err());
    }

    #[test]
    fn target_path_strips_query_and_absolute_form() {
        assert_eq!(target_path("/a/b?x=1"), "/a/b");
        assert_eq!(target_path("http://example.com/a/b?x=1"), "/a/b");
        assert_eq!(target_path("https://example.com/"), "/");
    }

    fn head_for(method: &str, path: &str, headers: &[(&str, &str)]) -> SyntheticRequest {
        let mut req = RawHttpRequest {
            request_id: 1,
            method: method.to_string(),
            raw_url: path.to_string(),
            host: "example.com".to_string(),
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            peer: "127.0.0.1:12345".parse().unwrap(),
            http_version: (1, 1),
            is_http2: false,
            has_body: false,
        };
        if req.header("host").is_none() {
            req.headers.push(("Host".into(), "example.com".into()));
        }
        build_synthetic(&req).unwrap()
    }

    #[test]
    fn synthetic_request_normalizes_chunked_and_hop_headers() {
        let req = head_for(
            "POST",
            "/x",
            &[
                ("Transfer-Encoding", "chunked"),
                ("Content-Length", "999"),
                ("Expect", "100-continue"),
                ("Connection", "keep-alive"),
                ("X-Test", "a"),
            ],
        );
        // RawHttpRequest 里 has_body 为 false，但 TE:chunked 应触发 body 模式。
        assert_eq!(req.body_mode, BodyMode::Chunked);
        assert!(req.want_body);
        assert!(req.head.get("content-length").is_none());
        assert_eq!(req.head.get("transfer-encoding"), Some("chunked"));
        assert_eq!(req.head.get("expect"), None);
        assert_eq!(req.head.get("connection"), Some("keep-alive"));
        assert_eq!(req.head.get("x-test"), Some("a"));
    }

    #[test]
    fn synthetic_upgrade_preserves_upgrade_and_sets_connection_upgrade() {
        let req = head_for(
            "GET",
            "/~!frp",
            &[
                ("Upgrade", "websocket"),
                ("Connection", "Upgrade"),
                ("Sec-WebSocket-Key", "abc"),
            ],
        );
        assert!(req.upgrade);
        assert!(req.want_body);
        assert_eq!(req.head.get("upgrade"), Some("websocket"));
        assert_eq!(req.head.get("connection"), Some("Upgrade"));
        assert_eq!(req.head.get("sec-websocket-key"), Some("abc"));
    }

    #[test]
    fn head_flag_marks_no_body_semantics() {
        let req = head_for("HEAD", "/", &[]);
        assert!(req.is_head);
        assert_eq!(req.body_mode, BodyMode::None);
    }
}
