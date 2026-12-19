//! 官方 `metricsServer` 的 HTTP 监听器实现（v0.72.x）。
//!
//! 只提供 `/healthz`、可选 `/metrics` 与可选 pprof 路由；它**不是**管理
//! 面板，也没有 `/`、`/api/*` 或静态资源。健康检查始终匿名；其余端点仅当
//! `user`/`password` 都为空时匿名，否则使用 Basic Auth。
//!
//! Round 25：官方 `metricsServer` 默认只监听回环地址，但旧实现没有任何
//! Host / Origin 校验，DNS rebinding 可以读走 `/metrics` 或触发 pprof。
//! 现在只要**监听器实际绑定在回环地址上**，就在路由与鉴权之前执行与
//! Round 24 面板同口径的闸门：`Host` 必须是 `localhost` / 回环 IP 字面量
//! （端口可有可无），带 `Origin` 的请求必须与 Host 同源；写方法还要校验
//! `Referer` / `Sec-Fetch-Site`。显式绑定到非回环地址时保持原有行为。

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, warn};

use crate::config::MetricsServerConfig;
use crate::http1;

/// 返回 Prometheus 文本的闭包；server 用它导出业务指标，client 用它导出运行时指标。
pub type MetricsHandler = Arc<dyn Fn() -> String + Send + Sync>;
/// 可选的来源 IP 准入判定（server 传入 `[acl]` 判定；client 指标监听不接 ACL）。
pub type MetricsAcl = Arc<dyn Fn(IpAddr) -> bool + Send + Sync>;

const MAX_CONNS: usize = MAX_METRICS_CONNS;
/// 指标监听的并发上限；HTTP.sys offload 路径复用同一数值。
pub const MAX_METRICS_CONNS: usize = 64;
const READ_TIMEOUT: Duration = Duration::from_secs(10);
const AUTH_FAIL_DELAY: Duration = Duration::from_millis(200);
const METRICS_CONTENT_TYPE: &str = "text/plain; version=0.0.4; charset=utf-8";

/// 启动 metricsServer（明文 HTTP）。
pub async fn run(
    listener: TcpListener,
    cfg: Arc<MetricsServerConfig>,
    metrics: Option<MetricsHandler>,
) {
    run_with_tls(listener, cfg, metrics, None).await;
}

/// 启动 metricsServer；`tls = Some(..)` 时只接受 HTTPS。
pub async fn run_with_tls(
    listener: TcpListener,
    cfg: Arc<MetricsServerConfig>,
    metrics: Option<MetricsHandler>,
    tls: Option<TlsAcceptor>,
) {
    run_with_tls_and_acl(listener, cfg, metrics, tls, None).await;
}

/// [`run_with_tls`] 的可选 ACL 版本；server 用它把 `[acl]` 也铺到 metricsServer。
///
/// 未通过 ACL 的连接与面板 raw listener 一样**静默关闭**（不返回 403，避免向
/// 被拒来源暴露端口用途）；ACL 判定先于并发闸门与 Host/Origin 校验。
pub async fn run_with_tls_and_acl(
    listener: TcpListener,
    cfg: Arc<MetricsServerConfig>,
    metrics: Option<MetricsHandler>,
    tls: Option<TlsAcceptor>,
    acl: Option<MetricsAcl>,
) {
    let local = listener.local_addr().ok();
    let addr = local
        .map(|a| a.to_string())
        .unwrap_or_else(|| format!("{}:{}", cfg.addr, cfg.port));
    // 与面板（Round 24 finding #1）同口径：用**监听器实际绑定的 IP** 判定是否
    // 回环，而不是只看配置里的字符串（`localhost` 解析结果、`0.0.0.0` 等只有
    // bind 之后才确定）。`local_addr` 拿不到时才从严回退到配置值。
    let loopback_only = match local {
        Some(a) => ip_is_loopback(a.ip()),
        None => crate::util::is_loopback_addr(cfg.effective_addr()),
    };
    let scheme = if tls.is_some() { "https" } else { "http" };
    tracing::info!(
        %addr,
        https = tls.is_some(),
        pprof = cfg.pprof_enable,
        loopback_only,
        "指标服务已启动（/healthz、/metrics）"
    );
    let gate = Arc::new(Semaphore::new(MAX_CONNS));
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                if let Some(allowed) = &acl {
                    if !allowed(peer.ip()) {
                        debug!(%peer, "指标服务数据面 IP 访问控制拒绝");
                        drop(stream);
                        continue;
                    }
                }
                let Ok(permit) = gate.clone().try_acquire_owned() else {
                    debug!(%peer, limit = MAX_CONNS, "指标服务并发连接已满，直接关闭");
                    drop(stream);
                    continue;
                };
                let cfg = cfg.clone();
                let metrics = metrics.clone();
                let tls = tls.clone();
                tokio::spawn(async move {
                    let _permit = permit;
                    let result = match tls {
                        Some(acceptor) => match tokio::time::timeout(
                            Duration::from_secs(10),
                            acceptor.accept(stream),
                        )
                        .await
                        {
                            Ok(Ok(stream)) => {
                                handle_connection_inner(
                                    stream,
                                    cfg,
                                    metrics,
                                    scheme,
                                    loopback_only,
                                    true,
                                )
                                .await
                            }
                            Ok(Err(e)) => Err(anyhow::anyhow!("指标服务 TLS 握手失败：{e}")),
                            Err(_) => Err(anyhow::anyhow!("指标服务 TLS 握手超时")),
                        },
                        None => {
                            handle_connection_inner(
                                stream,
                                cfg,
                                metrics,
                                scheme,
                                loopback_only,
                                true,
                            )
                            .await
                        }
                    };
                    if let Err(e) = result {
                        debug!(%peer, "指标服务连接结束：{e:#}");
                    }
                });
            }
            Err(e) => {
                warn!("指标服务 accept 失败：{e}");
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    }
}

pub async fn handle_connection<S>(
    stream: S,
    cfg: Arc<MetricsServerConfig>,
    metrics: Option<MetricsHandler>,
    scheme: &str,
    loopback_only: bool,
) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    handle_connection_inner(stream, cfg, metrics, scheme, loopback_only, false).await
}

/// raw TCP / TLS 连接用：监听客户端断开并取消 pprof 的长等待。
/// HTTP.sys 的 visitor poll_read 在请求体结束后立即返回 0，不能这样监听，
/// 所以 `http_sys.rs` 仍调用 [`handle_connection`]（false）。
async fn handle_connection_inner<S>(
    mut stream: S,
    cfg: Arc<MetricsServerConfig>,
    metrics: Option<MetricsHandler>,
    scheme: &str,
    loopback_only: bool,
    watch_disconnect: bool,
) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let req = match tokio::time::timeout(READ_TIMEOUT, http1::read_request(&mut stream)).await {
        Ok(Ok(req)) => req,
        // 分帧非法：明确回 4xx 而不是直接断连。
        Ok(Err(http1::ReadError::BadRequest { status, message })) => {
            let body = format!("{message}\n");
            respond(
                &mut stream,
                status,
                "text/plain; charset=utf-8",
                body.as_bytes(),
                &[],
            )
            .await?;
            return Ok(());
        }
        Ok(Err(http1::ReadError::Io(e))) => return Err(e.into()),
        Err(_) => {
            respond(
                &mut stream,
                408,
                "text/plain; charset=utf-8",
                b"Request Timeout\n",
                &[],
            )
            .await?;
            return Ok(());
        }
    };
    let head_only = req.method == "HEAD";
    let path = req.path.as_str();

    // Round 25（server-control 附注）：`metricsServer` 与面板一样默认只监听
    // 回环地址，却缺少 Round 24 的 Host / Origin 闸门。回环监听下先做与面板
    // 同口径的校验（Host 必须是 localhost / 回环 IP 字面量；带了 Origin 的
    // 请求必须与 Host 同源），再进入 `/healthz`、Basic Auth 与 pprof 路由。
    // 显式绑定到非回环地址时 `loopback_host_gate` 直接放行，保持原有行为。
    if let Err((status, reason)) = loopback_host_gate(&req, scheme, loopback_only) {
        debug!(%path, status, %reason, "指标服务拒绝了不符合回环 Host 策略的请求");
        let text = format!("{reason}\n");
        let body = if head_only { "" } else { text.as_str() };
        return respond(
            &mut stream,
            status,
            "text/plain; charset=utf-8",
            body.as_bytes(),
            &[],
        )
        .await;
    }

    // gorilla/mux clean-path 301：`//` / `.` / `..`（解码后）→ 空 body、无
    // Content-Type、保留 query，且发生在 healthz / 鉴权之前（官方实测）。
    if let Some(location) = crate::pprof_http::clean_path_redirect(path, req.query.as_str()) {
        return respond_redirect(&mut stream, &location).await;
    }

    if path == "/healthz" {
        return respond(&mut stream, 200, "text/plain; charset=utf-8", b"", &[]).await;
    }

    if path == "/metrics" {
        let Some(handler) = metrics else {
            return respond(
                &mut stream,
                404,
                "text/plain; charset=utf-8",
                b"404 page not found\n",
                &[("X-Content-Type-Options", "nosniff")],
            )
            .await;
        };
        if !authorized(&cfg, &req) {
            return unauthorized(&mut stream).await;
        }
        let body = handler();
        let body = if head_only { "" } else { body.as_str() };
        return respond(&mut stream, 200, METRICS_CONTENT_TYPE, body.as_bytes(), &[]).await;
    }

    // 官方 `metricsServer` 的 pprof 路由是**精确**的 10 条（index / profile /
    // symbol / trace + 6 个命名 profile），没有 cmdline，未知子路径只是普通
    // 404；且全部在 authed subrouter 里（`/healthz` 除外）。路由矩阵与响应
    // 构造和 `webServer` 共用 `pprof_http`，scope 区分两者的差异。
    if cfg.pprof_enable
        && crate::pprof_http::route(crate::pprof_http::PprofScope::MetricsServer, path).is_some()
    {
        // 路由先匹配、再鉴权（官方 mux 的 middleware 只在命中路由时运行：
        // 未知子路径是 404，不是 401）；**必须**在生成响应（可能阻塞/等待
        // seconds 秒）之前鉴权，未授权不能先替对方采 30 秒 CPU。
        if !authorized(&cfg, &req) {
            return unauthorized(&mut stream).await;
        }
        let reply = if watch_disconnect {
            crate::pprof_http::reply_watching_disconnect(
                crate::pprof_http::PprofScope::MetricsServer,
                &req,
                &mut stream,
            )
            .await
        } else {
            crate::pprof_http::reply(crate::pprof_http::PprofScope::MetricsServer, &req).await
        };
        if let Some(reply) = reply {
            // Go write-deadline 溢出：raw 流直接关连接（空响应）；HTTP.sys
            // 用 200 空 body 近似“立即结束、无 profile 数据”。
            if reply.is_silent() {
                if watch_disconnect {
                    let _ = stream.shutdown().await;
                    http1::drain_briefly(&mut stream).await;
                    return Ok(());
                }
                return respond(&mut stream, 200, "text/plain; charset=utf-8", b"", &[]).await;
            }
            let body: &[u8] = if head_only { &[] } else { &reply.body };
            return respond(
                &mut stream,
                reply.status,
                reply.content_type,
                body,
                &reply.headers,
            )
            .await;
        }
    }

    respond(
        &mut stream,
        404,
        "text/plain; charset=utf-8",
        b"404 page not found\n",
        &[("X-Content-Type-Options", "nosniff")],
    )
    .await
}

fn authorized(cfg: &MetricsServerConfig, req: &http1::Request) -> bool {
    // 与官方 NewHTTPAuthMiddleware 一致：**两项都空**才关闭鉴权；只配了
    // 用户名或只配密码时仍要求完整的 `user:password`（空的那一半按空串）。
    if cfg.user.is_empty() && cfg.password.is_empty() {
        return true;
    }
    let Some(provided) = http1::basic_auth(req.authorization().as_deref()) else {
        return false;
    };
    let expected = format!("{}:{}", cfg.user, cfg.password);
    http1::constant_time_eq(&provided, &expected)
}

async fn unauthorized<S>(stream: &mut S) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    tokio::time::sleep(AUTH_FAIL_DELAY).await;
    respond(
        stream,
        401,
        "text/plain; charset=utf-8",
        b"Unauthorized\n",
        &[
            ("WWW-Authenticate", "Basic realm=\"Restricted\""),
            ("X-Content-Type-Options", "nosniff"),
        ],
    )
    .await
}

async fn respond<S>(
    stream: &mut S,
    code: u16,
    content_type: &str,
    body: &[u8],
    extra: &[(&str, &str)],
) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    http1::send(stream, code, content_type, body, extra).await?;
    // 每条响应都要收尾，而不只是 4xx：2xx 之后同样可能还有字节进到接收队列
    // （未声明的尾随 body、响应写出后才到的流水线下一条请求）。带着未读数据
    // close 会触发 Windows RST，把已经写出的 2xx 冲掉（v03-http1-framing：
    // 旧实现只在 code>=400 时 drain，`/healthz` 的 200 会丢成 10053/0 字节）。
    //
    // 响应已由 send 写完并 flush；先 shutdown 写方向，让按 EOF 收尾的客户端
    // 立刻看到响应末尾，不必等满 drain_briefly 的 300ms 空闲窗口；对端正常
    // 关闭时 drain 的下一次 read 直接 EOF，也会马上返回。本服务仍是
    // `Connection: close` 的一请求一连接。
    let _ = stream.shutdown().await;
    http1::drain_briefly(stream).await;
    Ok(())
}

/// gorilla/mux clean-path 301：官方没有 Content-Type / body。
async fn respond_redirect<S>(stream: &mut S, location: &str) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let out = format!(
        "HTTP/1.1 301 {}\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        http1::reason(301)
    );
    tokio::io::AsyncWriteExt::write_all(stream, out.as_bytes()).await?;
    tokio::io::AsyncWriteExt::flush(stream).await?;
    let _ = tokio::io::AsyncWriteExt::shutdown(stream).await;
    http1::drain_briefly(stream).await;
    Ok(())
}

/// 该 IP 是否属于回环地址（含 IPv4-mapped IPv6，如 `[::ffff:127.0.0.1]`）。
fn ip_is_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

/// 取唯一的 `Host` 头。
///
/// 没有 Host 返回 `Ok(None)`；重复但所有值一致返回该值（大小写不敏感）；
/// 重复且不一致返回 `Err(())` —— 否则"我们取第一个、前置代理取最后一个"
/// 会制造来源 / 目标校验分歧。
fn unique_request_host(req: &http1::Request) -> Result<Option<String>, ()> {
    let hosts = req.headers_all("host");
    match hosts.as_slice() {
        [] => Ok(None),
        [only] => Ok(Some(only.clone())),
        rest if rest.iter().all(|h| h.eq_ignore_ascii_case(&rest[0])) => Ok(Some(rest[0].clone())),
        _ => Err(()),
    }
}

/// `Host` 的 hostname 是否只能是 `localhost` 或回环 IP 字面量。
///
/// 支持 `host` / `host:port`、大小写不敏感、IPv6 必须带方括号
/// （`[::1]`、`[::1]:7500`）；末尾根点（`localhost.`）按同一名字处理。
/// 其它一切（`evil.example`、`localhost.evil.example`、`127.0.0.1.evil.example`、
/// 用户信息、路径、空格、非法端口、非回环 IP）都返回 `false`。
/// 端口不做限制：监听端口可以经端口转发 / 反向代理改写，Host 里的端口只
/// 参与后面的 Origin 同源比较（缺省端口按 http 80 归一化）。
fn host_is_loopback(host_header: &str) -> bool {
    let Some((host, _port)) = normalize_authority(host_header, 80) else {
        return false;
    };
    let host = host.strip_suffix('.').unwrap_or(host.as_str());
    host.eq_ignore_ascii_case("localhost") || host.parse::<IpAddr>().is_ok_and(ip_is_loopback)
}

/// 回环监听指标服务的 Host / Origin 闸门（Round 25，对齐 Round 24 面板）。
///
/// 仅当 `loopback_only` 为真（监听器实际绑定在回环地址）时生效：
///
/// * 必须带 `Host`；缺失 → 400；重复且不一致 → 403；
/// * `Host` 的 hostname 必须是 `localhost` / 回环 IP 字面量（端口、IPv6
///   方括号见 [`host_is_loopback`]），否则 403；
/// * 每一条 `Origin` 都必须与这个 Host 同源（scheme 用监听器的实际 scheme），
///   否则 403。GET 也校验：跨源 `fetch` 同样会带 `Origin`；
/// * 写方法（非 GET/HEAD/OPTIONS）再校验 `Referer` 与 `Sec-Fetch-Site`。
///   官方 metricsServer / pprof 没有改状态的管理写接口（`symbol` 支持 POST，
///   但也是只读、官方没有 CSRF 令牌要求），因此**不**强制自定义 CSRF 头；
///   curl / 探针不带 Origin/Referer 仍可用，只有浏览器跨站来源会被拒。
///
/// 返回 `Err((status, reason))`：`status` 为 400（缺 Host）或 403（Host 不可信 /
/// Origin 不同源）。显式非回环监听（`loopback_only == false`）原样放行。
fn loopback_host_gate(
    req: &http1::Request,
    scheme: &str,
    loopback_only: bool,
) -> Result<(), (u16, String)> {
    if !loopback_only {
        return Ok(());
    }
    let host = match unique_request_host(req) {
        Ok(Some(host)) => host,
        Ok(None) => {
            return Err((
                400,
                "请求被拒绝：绑定在回环地址上的指标服务要求请求带 Host 头".to_string(),
            ))
        }
        Err(()) => {
            return Err((
                403,
                "请求被拒绝：Host 头有多个不一致的值，无法确认请求目标".to_string(),
            ))
        }
    };
    if !host_is_loopback(&host) {
        return Err((
            403,
            format!(
                "请求被拒绝：Host {host:?} 不是 localhost 或回环 IP；\
                 指标服务只监听回环地址，不接受任意外部 Host（防止 DNS rebinding）"
            ),
        ));
    }
    for origin in req.headers_all("origin") {
        if !origin_matches_host(&origin, scheme, &host) {
            return Err((
                403,
                format!(
                    "请求被拒绝：来源（Origin {origin:?}）与回环指标服务 {scheme}://{host} 不同源"
                ),
            ));
        }
    }
    if !is_safe_method(&req.method) {
        // pprof 的 `symbol` 等写方法官方没有 CSRF 头要求；没有 Origin 时仍看
        // Referer / Sec-Fetch-Site，挡住跨站表单盲打与旧浏览器。
        for referer in req.headers_all("referer") {
            if !referer_matches_host(&referer, scheme, &host) {
                return Err((
                    403,
                    format!(
                        "写请求被拒绝：跨站来源（Referer {referer:?} 与本指标服务 {scheme}://{host} 不同源）"
                    ),
                ));
            }
        }
        if let Some(site) = req
            .headers_all("sec-fetch-site")
            .iter()
            .find(|s| s.trim().eq_ignore_ascii_case("cross-site"))
        {
            return Err((
                403,
                format!("写请求被拒绝：Sec-Fetch-Site={site:?} 表示这是跨站请求"),
            ));
        }
    }
    Ok(())
}

/// GET / HEAD / OPTIONS 视为只读（RFC 9110 的 safe method）；其余按写方法校验来源。
fn is_safe_method(method: &str) -> bool {
    matches!(method, "GET" | "HEAD" | "OPTIONS")
}

/// `Origin` 是否与本请求的 `Host` + 监听器 `scheme` 同源。
///
/// `Host` 与 `Origin` 都按 RFC 3986 的 authority 规范化后比较：主机名大小写
/// 不敏感，默认端口（http 80 / https 443）缺省与显式写法等价。多一条路径、
/// 用户信息、`Origin: null`、端口不同、scheme 不同都算不同源。
fn origin_matches_host(origin: &str, scheme: &str, host_header: &str) -> bool {
    let Some((origin_scheme, authority)) = origin.trim().split_once("://") else {
        return false;
    };
    if !origin_scheme.eq_ignore_ascii_case(scheme) {
        return false;
    }
    let Some(default_port) = default_port_for_scheme(scheme) else {
        return false;
    };
    let (Some((origin_host, origin_port)), Some((host, host_port))) = (
        normalize_authority(authority, default_port),
        normalize_authority(host_header, default_port),
    ) else {
        return false;
    };
    origin_host.eq_ignore_ascii_case(&host) && origin_port == host_port
}

/// `Referer` 是否与本请求的 `Host` + 监听器 `scheme` 同源。
///
/// `Referer` 是完整 URL（可带路径 / query / fragment），只取其中的 origin
/// 部分按 [`origin_matches_host`] 比较。
fn referer_matches_host(referer: &str, scheme: &str, host_header: &str) -> bool {
    let referer = referer.trim();
    let Some((referer_scheme, rest)) = referer.split_once("://") else {
        return false;
    };
    if !referer_scheme.eq_ignore_ascii_case(scheme) {
        return false;
    }
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    origin_matches_host(
        &format!("{referer_scheme}://{authority}"),
        scheme,
        host_header,
    )
}

/// 某种 scheme 的默认端口。
fn default_port_for_scheme(scheme: &str) -> Option<u16> {
    if scheme.eq_ignore_ascii_case("http") {
        Some(80)
    } else if scheme.eq_ignore_ascii_case("https") {
        Some(443)
    } else {
        None
    }
}

/// 把 `host[:port]` authority 规范化成 `(小写主机名, 端口)`。
///
/// 解析从严：带 `/ ? # @ ,`、空白或控制字符、未加方括号的 IPv6、空端口、
/// 非数字端口一律返回 `None`（调用方按"不同源"拒绝）。
fn normalize_authority(authority: &str, default_port: u16) -> Option<(String, u16)> {
    let authority = authority.trim();
    if authority.is_empty()
        || authority
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
        || authority.contains(['/', '?', '#', '@', ','])
    {
        return None;
    }
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        // IPv6 字面量：`[::1]` / `[::1]:7500`
        let (host, after) = rest.split_once(']')?;
        if !host.contains(':') {
            return None;
        }
        let port = match after {
            "" => default_port,
            _ => after.strip_prefix(':')?.parse::<u16>().ok()?,
        };
        (host, port)
    } else {
        if authority.contains(['[', ']']) {
            return None;
        }
        match authority.rsplit_once(':') {
            Some((host, port)) => {
                // 未加方括号的 IPv6（`::1`）在这里会因 host 含 `:` 被拒。
                if host.contains(':') {
                    return None;
                }
                (host, port.parse::<u16>().ok()?)
            }
            None => (authority, default_port),
        }
    };
    if host.is_empty() {
        return None;
    }
    Some((host.to_ascii_lowercase(), port))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn cfg(user: &str, password: &str, pprof: bool) -> Arc<MetricsServerConfig> {
        Arc::new(MetricsServerConfig {
            addr: "127.0.0.1".into(),
            port: 1,
            user: user.into(),
            password: password.into(),
            pprof_enable: pprof,
            ..Default::default()
        })
    }

    fn basic(user: &str, password: &str) -> String {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        format!("Basic {}", STANDARD.encode(format!("{user}:{password}")))
    }

    async fn call_with(
        cfg: Arc<MetricsServerConfig>,
        req: &str,
        scheme: &'static str,
        loopback_only: bool,
    ) -> String {
        let (mut a, mut b) = tokio::io::duplex(16 * 1024);
        let cfg2 = cfg.clone();
        let task = tokio::spawn(async move {
            let _ = handle_connection(
                &mut b,
                cfg2,
                Some(Arc::new(|| "# HELP test ok\n".into())),
                scheme,
                loopback_only,
            )
            .await;
        });
        a.write_all(req.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        a.read_to_end(&mut out).await.unwrap();
        // 客户端读到 EOF 后关掉自己这一端，服务端 drain 才能立刻看到 EOF。
        drop(a);
        task.await.unwrap();
        String::from_utf8_lossy(&out).into_owned()
    }

    /// 默认按"回环监听 + 明文 HTTP"调用，与 `run` 在线监听时的判定一致。
    async fn call(cfg: Arc<MetricsServerConfig>, req: &str) -> String {
        call_with(cfg, req, "http", true).await
    }

    fn request(path: &str, auth: Option<&str>) -> String {
        let auth = auth
            .map(|a| format!("Authorization: {a}\r\n"))
            .unwrap_or_default();
        format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n{auth}\r\n")
    }

    #[tokio::test]
    async fn healthz_is_anonymous_but_metrics_requires_auth() {
        let c = cfg("monitor", "secret", false);
        let r = call(c.clone(), &request("/healthz", None)).await;
        assert!(r.starts_with("HTTP/1.1 200"), "{r}");
        let r = call(c.clone(), &request("/metrics", None)).await;
        assert!(r.starts_with("HTTP/1.1 401"), "{r}");
        assert!(
            r.contains("WWW-Authenticate: Basic realm=\"Restricted\""),
            "{r}"
        );
        let ok = basic("monitor", "secret");
        let r = call(c.clone(), &request("/metrics", Some(&ok))).await;
        assert!(r.starts_with("HTTP/1.1 200"), "{r}");
        assert!(r.contains("version=0.0.4"), "{r}");
        assert!(r.ends_with("# HELP test ok\n"), "{r}");
        // 只配密码也必须鉴权。
        let c2 = cfg("", "secret", false);
        assert!(call(c2.clone(), &request("/metrics", None))
            .await
            .starts_with("HTTP/1.1 401"));
        let onlypw = basic("", "secret");
        assert!(call(c2, &request("/metrics", Some(&onlypw)))
            .await
            .starts_with("HTTP/1.1 200"));
    }

    #[tokio::test]
    async fn pprof_routes_are_exact_and_opt_in() {
        let c = cfg("", "", true);
        let r = call(c.clone(), &request("/debug/pprof/", None)).await;
        assert!(r.starts_with("HTTP/1.1 200"), "{r}");
        assert!(r.contains("<title>/debug/pprof/</title>"), "{r}");
        // 官方 metricsServer **不**注册 cmdline / unknown / 无尾斜杠的
        // `/debug/pprof` / 带尾斜杠的命名 profile（精确路由）。
        for path in [
            "/debug/pprof",
            "/debug/pprof/cmdline",
            "/debug/pprof/unknown",
            "/debug/pprof/heap/",
        ] {
            let r = call(c.clone(), &request(path, None)).await;
            assert!(r.starts_with("HTTP/1.1 404"), "{path}: {r}");
            assert!(r.contains("404 page not found"), "{path}: {r}");
        }

        // 6 个命名 profile 返回可以喂给 go tool pprof 的数据：默认 octet-stream
        // protobuf，`?debug=1` 是 legacy text/plain（不再是「200 + 说明文字」）。
        for (name, prefix) in [
            ("allocs", "heap profile:"),
            ("block", "--- contention:"),
            ("goroutine", "goroutine profile:"),
            ("heap", "heap profile:"),
            ("mutex", "--- mutex:"),
            ("threadcreate", "threadcreate profile:"),
        ] {
            let r = call(c.clone(), &request(&format!("/debug/pprof/{name}"), None)).await;
            assert!(r.starts_with("HTTP/1.1 200"), "{name}: {r}");
            assert!(
                r.to_ascii_lowercase()
                    .contains("content-type: application/octet-stream"),
                "{name}: {r}"
            );
            assert!(
                r.to_ascii_lowercase().contains(&format!(
                    "content-disposition: attachment; filename=\"{name}\""
                )),
                "{name}: {r}"
            );
            let r = call(
                c.clone(),
                &request(&format!("/debug/pprof/{name}?debug=1"), None),
            )
            .await;
            assert!(r.starts_with("HTTP/1.1 200"), "{name}: {r}");
            assert!(
                r.to_ascii_lowercase().contains("content-type: text/plain"),
                "{name}: {r}"
            );
            assert!(
                r.split("\r\n\r\n").nth(1).unwrap_or("").starts_with(prefix),
                "{name}: {r}"
            );
        }

        // symbol：`num_symbols: 1`，POST raw body 的 `0x...` 也接受。
        let r = call(c.clone(), &request("/debug/pprof/symbol", None)).await;
        assert!(r.starts_with("HTTP/1.1 200"), "{r}");
        assert!(r.ends_with("num_symbols: 1\n"), "{r}");
        let post = "POST /debug/pprof/symbol HTTP/1.1\r\nHost: localhost\r\n\
                    Content-Length: 13\r\n\r\n0x1000+0x2000";
        let r = call(c.clone(), post).await;
        assert!(r.starts_with("HTTP/1.1 200"), "{r}");
        assert!(r.contains("num_symbols: 1"), "{r}");

        // trace：合法的 Go 1.26 合成 trace（go tool trace 可解析）。
        let r = call(c.clone(), &request("/debug/pprof/trace?seconds=0.05", None)).await;
        assert!(r.starts_with("HTTP/1.1 200"), "{r}");
        assert!(
            r.to_ascii_lowercase()
                .contains("content-type: application/octet-stream"),
            "{r}"
        );
        assert!(
            r.to_ascii_lowercase()
                .contains("content-disposition: attachment; filename=\"trace\""),
            "{r}"
        );
        assert!(r
            .split("\r\n\r\n")
            .nth(1)
            .unwrap_or("")
            .starts_with("go 1.26 trace"));

        // 配了凭据时：pprof 全部要 Basic Auth（与官方 metricsServer 一致）；
        // 未知路径在路由匹配阶段就是 404，不挑战凭据。
        let a = cfg("monitor", "secret", true);
        for path in [
            "/debug/pprof/",
            "/debug/pprof/heap",
            "/debug/pprof/symbol",
            "/debug/pprof/trace",
        ] {
            let r = call(a.clone(), &request(path, None)).await;
            assert!(r.starts_with("HTTP/1.1 401"), "{path}: {r}");
        }
        // 鉴权必须在生成响应（delta profile 会 sleep `seconds` 秒）之前：
        // 未授权请求不该替对方等 2 秒。
        let started = std::time::Instant::now();
        let r = call(a.clone(), &request("/debug/pprof/heap?seconds=2", None)).await;
        assert!(r.starts_with("HTTP/1.1 401"), "{r}");
        assert!(
            started.elapsed() < Duration::from_millis(1800),
            "未授权请求不应先生成 2 秒 delta profile：{:?}",
            started.elapsed()
        );
        let ok = basic("monitor", "secret");
        let r = call(a.clone(), &request("/debug/pprof/heap", Some(&ok))).await;
        assert!(r.starts_with("HTTP/1.1 200"), "{r}");
        assert!(
            r.to_ascii_lowercase()
                .contains("content-type: application/octet-stream"),
            "{r}"
        );
        assert!(call(a, &request("/debug/pprof/unknown", None))
            .await
            .starts_with("HTTP/1.1 404"));

        // 未开启 pprof 时 /debug/pprof/ 返回 404。
        let off = cfg("", "", false);
        for path in [
            "/debug/pprof/",
            "/debug/pprof/heap",
            "/debug/pprof/profile?seconds=1",
        ] {
            assert!(
                call(off.clone(), &request(path, None))
                    .await
                    .starts_with("HTTP/1.1 404"),
                "{path}"
            );
        }
        assert!(call(c, &request("/", None))
            .await
            .starts_with("HTTP/1.1 404"));
    }

    /// 回归（v03-http1-framing）：2xx 之后迟到的尾随字节不能把响应冲掉。
    ///
    /// 旧实现只在 `code >= 400` 时 drain；`/healthz` 的 200 在声明
    /// `Content-Length: 0` 之后才收到多余字节时会直接 close → Windows RST
    /// → 客户端只看到 10053 / 0 字节。
    #[tokio::test]
    async fn success_response_survives_late_trailing_bytes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let c = cfg("", "", false);
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let _ =
                handle_connection(&mut stream, c, None, "http", ip_is_loopback(addr.ip())).await;
        });

        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        client
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
        // 等 200 写出（旧实现此时已 close），再发声明之外迟到的 body 字节。
        tokio::time::sleep(Duration::from_millis(20)).await;
        let _ = client.write_all(b"late").await;
        tokio::time::sleep(Duration::from_millis(20)).await;

        let mut out = Vec::new();
        let read = tokio::time::timeout(Duration::from_secs(3), client.read_to_end(&mut out))
            .await
            .expect("读取指标服务响应超时");
        let text = String::from_utf8_lossy(&out);
        assert!(
            read.is_ok(),
            "读取响应失败（Windows 上旧行为是 10053/0 字节）：{read:?}，已收 {} 字节：{text:?}",
            out.len()
        );
        assert!(text.starts_with("HTTP/1.1 200"), "{text}");
        tokio::time::timeout(Duration::from_secs(3), task)
            .await
            .expect("服务端任务应结束")
            .unwrap();
    }

    /// Round 25：回环 Host 白名单与面板（Round 24）同口径 —— 只接受
    /// `localhost` / 回环 IP 字面量；端口可选，IPv6 必须带方括号。
    #[test]
    fn loopback_host_allowlist() {
        for host in [
            "localhost",
            "LOCALHOST:9090",
            "localhost:80",
            "localhost.",
            "localhost.:9090",
            "127.0.0.1",
            "127.0.0.1:9090",
            "127.255.255.254:80",
            "[::1]",
            "[::1]:9090",
            "[0:0:0:0:0:0:0:1]:9090",
            "[::ffff:127.0.0.1]:9090",
        ] {
            assert!(host_is_loopback(host), "应接受本机 Host：{host:?}");
        }

        for host in [
            "evil.example",
            "evil.example:9090",
            "localhost.evil.example",
            "127.0.0.1.evil.example",
            "127.0.0.1@evil.example",
            "localhost:9090@evil.example",
            "[::1].evil.example",
            "0.0.0.0",
            "10.0.0.1:9090",
            "192.168.1.1",
            "[::]",
            "",
            "localhost:notaport",
            "localhost:99999",
            "localhost:9090/evil",
            "localhost, evil.example",
            "[127.0.0.1]",
            "[::1",
            "127.0.0.1:",
            "localhost..",
        ] {
            assert!(!host_is_loopback(host), "应拒绝非本机 Host：{host:?}");
        }
    }

    /// Round 25：回环监听下未知 Host → 400/403；Host 是回环名字时所有 Origin
    /// 仍必须同源；写方法再看 Referer / Sec-Fetch-Site。显式非回环监听保持
    /// 原有放行行为。
    #[test]
    fn loopback_host_gate_requires_loopback_host_and_same_origin() {
        let req = |raw: &str| http1::parse_str(raw);
        let gate = |raw: &str, scheme: &str, loopback: bool| {
            loopback_host_gate(&http1::parse_str(raw), scheme, loopback)
        };

        // 本机 Host（带不带端口、IPv4/IPv6/根点）都放行；不带 Origin 的
        // 脚本/探针请求照旧（/metrics 的 Prometheus 抓取不发 Origin）。
        for host in [
            "localhost",
            "localhost:9090",
            "127.0.0.1",
            "127.0.0.1:9090",
            "[::1]:9090",
            "localhost.",
        ] {
            let ok = format!("GET /metrics HTTP/1.1\r\nHost: {host}\r\n\r\n");
            assert!(gate(&ok, "http", true).is_ok(), "应接受 Host {host:?}");
        }
        assert!(gate(
            "GET /metrics HTTP/1.1\r\nHost: localhost:9090\r\n\
             Origin: http://localhost:9090\r\n\r\n",
            "http",
            true
        )
        .is_ok());
        assert!(gate(
            "GET /metrics HTTP/1.1\r\nHost: localhost\r\nOrigin: http://localhost:80\r\n\r\n",
            "http",
            true
        )
        .is_ok());
        assert!(gate(
            "GET /metrics HTTP/1.1\r\nHost: [::1]:9090\r\nOrigin: http://[::1]:9090\r\n\r\n",
            "http",
            true
        )
        .is_ok());
        assert!(gate(
            "GET /metrics HTTP/1.1\r\nHost: localhost:9090\r\n\
             Origin: https://localhost:9090\r\n\r\n",
            "https",
            true
        )
        .is_ok());

        // DNS rebinding 的典型请求：Host 与 Origin 都是攻击者域名（彼此自洽）。
        for path in ["/healthz", "/metrics", "/debug/pprof/"] {
            let rebind = format!(
                "GET {path} HTTP/1.1\r\nHost: evil.example:9090\r\n\
                 Origin: http://evil.example:9090\r\n\r\n"
            );
            let (status, reason) = gate(&rebind, "http", true).unwrap_err();
            assert_eq!(status, 403, "{path}: {reason}");
            assert!(reason.contains("DNS rebinding"), "{reason}");
        }

        // Host 是回环名字，但 Origin 不同源 → 403（GET 读也拒）。
        for origin in [
            "http://evil.example:9090",
            "http://localhost:9091",
            "https://localhost:9090",
            "http://127.0.0.1:9090",
            "null",
            "http://localhost:9090/path",
        ] {
            let raw = format!(
                "GET /metrics HTTP/1.1\r\nHost: localhost:9090\r\nOrigin: {origin}\r\n\r\n"
            );
            let (status, reason) = gate(&raw, "http", true).unwrap_err();
            assert_eq!(status, 403, "Origin {origin:?}: {reason}");
            assert!(reason.contains("不同源"), "{reason}");
        }
        // TLS 监听器只认 https Origin。
        assert_eq!(
            gate(
                "GET /metrics HTTP/1.1\r\nHost: localhost:9090\r\n\
                 Origin: http://localhost:9090\r\n\r\n",
                "https",
                true
            )
            .unwrap_err()
            .0,
            403
        );
        // 多条 Origin 中有一条跨站 → 拒。
        assert_eq!(
            gate(
                "GET /metrics HTTP/1.1\r\nHost: localhost:9090\r\n\
                 Origin: http://localhost:9090\r\nOrigin: http://evil.example:9090\r\n\r\n",
                "http",
                true
            )
            .unwrap_err()
            .0,
            403
        );

        // 缺 Host → 400；重复一致 → 放行；重复不一致 → 403。
        assert_eq!(
            gate("GET /metrics HTTP/1.1\r\n\r\n", "http", true)
                .unwrap_err()
                .0,
            400
        );
        assert!(gate(
            "GET /metrics HTTP/1.1\r\nHost: localhost:9090\r\nHost: LOCALHOST:9090\r\n\r\n",
            "http",
            true
        )
        .is_ok());
        assert_eq!(
            gate(
                "GET /metrics HTTP/1.1\r\nHost: localhost:9090\r\nHost: evil.example:9090\r\n\r\n",
                "http",
                true
            )
            .unwrap_err()
            .0,
            403
        );

        // 写方法（pprof symbol 支持 POST）：无 Origin 的 curl / 脚本仍可过；
        // 同源 Origin / Referer 可过；跨站 Origin / Referer / Sec-Fetch-Site 拒。
        let post = |extra: &str| {
            format!(
                "POST /debug/pprof/symbol HTTP/1.1\r\nHost: localhost:9090\r\n\
                 {extra}Content-Length: 0\r\n\r\n"
            )
        };
        assert!(gate(&post(""), "http", true).is_ok());
        assert!(gate(&post("Origin: http://localhost:9090\r\n"), "http", true).is_ok());
        assert!(gate(
            &post("Referer: http://localhost:9090/x?y=1\r\n"),
            "http",
            true
        )
        .is_ok());
        assert!(gate(&post("Sec-Fetch-Site: same-origin\r\n"), "http", true).is_ok());

        for extra in [
            "Origin: http://evil.example:9090\r\n",
            "Referer: http://evil.example:9090/attack.html\r\n",
            "Sec-Fetch-Site: cross-site\r\n",
            "Sec-Fetch-Site: same-site\r\nOrigin: http://localhost:9091\r\n",
        ] {
            let (status, _) = gate(&post(extra), "http", true).unwrap_err();
            assert_eq!(status, 403, "写请求 {extra:?} 应被拒");
        }
        // GET 导航即使带 Sec-Fetch-Site: cross-site（外站链接点开本机 URL）
        // 也放行：只读且没有跨站 Origin，不属于 DNS rebinding。
        assert!(gate(
            "GET /healthz HTTP/1.1\r\nHost: localhost:9090\r\n\
             Sec-Fetch-Site: cross-site\r\n\r\n",
            "http",
            true
        )
        .is_ok());

        // 显式非回环监听：保持原有行为，任意 Host / Origin 都放行。
        let rebind = "POST /metrics HTTP/1.1\r\nHost: evil.example:9090\r\n\
                      Origin: http://evil.example:9090\r\nContent-Length: 0\r\n\r\n";
        assert!(loopback_host_gate(&req(rebind), "http", false).is_ok());
    }

    async fn start_metrics(
        listener: TcpListener,
        cfg: Arc<MetricsServerConfig>,
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(run(
            listener,
            cfg,
            Some(Arc::new(|| "# HELP test ok\n".into())),
        ));
        (addr, task)
    }

    async fn raw_http(addr: std::net::SocketAddr, raw: &str) -> String {
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        s.write_all(raw.as_bytes()).await.unwrap();
        let mut out = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut out))
            .await
            .expect("读取指标服务响应超时")
            .unwrap();
        String::from_utf8_lossy(&out).into_owned()
    }

    /// Round 25 回归（走真实 `run` 监听器）：回环 metricsServer 在 `/healthz`、
    /// Basic Auth 与 pprof 之前拒绝 DNS rebinding 的 Host；本机 Host 正常。
    ///
    /// 配置里的 `addr` 故意写成 `0.0.0.0`，证明确实按 `listener.local_addr()`
    /// 判定是否回环，而不是信配置字符串。
    #[tokio::test]
    async fn loopback_listener_blocks_dns_rebinding_before_healthz_auth_and_pprof() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut c = (*cfg("monitor", "secret", true)).clone();
        c.addr = "0.0.0.0".into();
        let (addr, task) = start_metrics(listener, Arc::new(c)).await;
        let port = addr.port();
        let auth = basic("monitor", "secret");

        // 旧实现：这三条（/healthz 匿名、/metrics 带凭据、pprof 开启）都直接 200。
        for path in ["/healthz", "/metrics", "/debug/pprof/"] {
            let raw = format!(
                "GET {path} HTTP/1.1\r\nHost: evil.example:9090\r\n\
                 Authorization: {auth}\r\nConnection: close\r\n\r\n"
            );
            let r = raw_http(addr, &raw).await;
            assert!(r.starts_with("HTTP/1.1 403"), "{path}: {r}");
            assert!(r.contains("DNS rebinding"), "{path}: {r}");
        }

        // localhost（端口可有可无 / 任意）、回环 IP、IPv6 都正常返回指标。
        for host in [
            "localhost",
            "localhost:9090",
            "127.0.0.1",
            "127.0.0.1:9090",
            "[::1]:9090",
        ] {
            let raw = format!(
                "GET /metrics HTTP/1.1\r\nHost: {host}\r\n\
                 Authorization: {auth}\r\nConnection: close\r\n\r\n"
            );
            let r = raw_http(addr, &raw).await;
            assert!(r.starts_with("HTTP/1.1 200"), "{host}: {r}");
            assert!(r.contains("# HELP test ok"), "{host}: {r}");
        }

        // 缺 Host → 400；回环 Host + 跨站 Origin（GET 也拒）→ 403。
        let r = raw_http(addr, "GET /metrics HTTP/1.1\r\nConnection: close\r\n\r\n").await;
        assert!(r.starts_with("HTTP/1.1 400"), "{r}");
        let r = raw_http(
            addr,
            "GET /metrics HTTP/1.1\r\nHost: localhost\r\n\
             Origin: http://evil.example:9090\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 403"), "{r}");
        // 同源 Origin 放行（Host 带端口时必须与 Origin 端口一致）。
        let r = raw_http(
            addr,
            &format!(
                "GET /metrics HTTP/1.1\r\nHost: localhost:{port}\r\n\
                 Origin: http://localhost:{port}\r\nAuthorization: {auth}\r\n\
                 Connection: close\r\n\r\n"
            ),
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 200"), "{r}");

        // 写方法（pprof symbol 支持 POST）：无 Origin 与同源 Origin 放行；
        // 跨站 Origin / Referer / Sec-Fetch-Site 在进入 pprof 之前拒绝。
        let post = |extra: &str| {
            format!(
                "POST /debug/pprof/symbol HTTP/1.1\r\nHost: localhost:{port}\r\n\
                 Authorization: {auth}\r\n{extra}Content-Length: 0\r\n\
                 Connection: close\r\n\r\n"
            )
        };
        let r = raw_http(addr, &post("")).await;
        assert!(r.starts_with("HTTP/1.1 200"), "{r}");
        let r = raw_http(addr, &post(&format!("Origin: http://localhost:{port}\r\n"))).await;
        assert!(r.starts_with("HTTP/1.1 200"), "{r}");
        for extra in [
            "Origin: http://evil.example:9090\r\n",
            "Referer: http://evil.example:9090/x\r\n",
            "Sec-Fetch-Site: cross-site\r\n",
        ] {
            let r = raw_http(addr, &post(extra)).await;
            assert!(r.starts_with("HTTP/1.1 403"), "{extra:?}: {r}");
        }

        task.abort();
    }

    /// Round 25：显式绑定到非回环地址时保持原有行为 —— 自定义 Host、反代改写
    /// 的 Host 与跨源 Origin 都放行。
    #[tokio::test]
    async fn non_loopback_listener_keeps_unrestricted_hosts() {
        // 0.0.0.0 是不可移植到某些受限环境的最小非回环监听；绑定失败就只跑
        // 上面的单元测试（`loopback_host_gate(..., false)` 已覆盖放行逻辑）。
        let Ok(listener) = TcpListener::bind("0.0.0.0:0").await else {
            return;
        };
        let port = listener.local_addr().unwrap().port();
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
        let (_, task) = start_metrics(listener, cfg("", "", true)).await;

        for host in [
            "evil.example:9090",
            "10.0.0.5:9090",
            "0.0.0.0:9090",
            "localhost:9090",
        ] {
            let raw = format!(
                "GET /metrics HTTP/1.1\r\nHost: {host}\r\n\
                 Origin: http://evil.example:9090\r\nConnection: close\r\n\r\n"
            );
            let r = raw_http(addr, &raw).await;
            assert!(r.starts_with("HTTP/1.1 200"), "{host}: {r}");
        }
        let r = raw_http(
            addr,
            "POST /debug/pprof/symbol HTTP/1.1\r\nHost: evil.example\r\n\
             Origin: http://evil.example\r\nContent-Length: 0\r\n\
             Connection: close\r\n\r\n",
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 200"), "{r}");

        task.abort();
    }
}
