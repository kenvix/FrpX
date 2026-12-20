//! 明文 HTTP/2（h2c，prior knowledge）虚拟主机支持。
//!
//! 官方 frps v0.72.1 在 `vhostHTTPPort`（以及 `bindPort` 上的 HTTP vhost mux）使用
//! Go `net/http.Server.Protocols{HTTP1, UnencryptedHTTP2}`：同一条明文 TCP 连接
//! 可以是 HTTP/1.1，也可以以 `PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n` 开头走 h2c。
//! 这里给 FrpX 的 raw HTTP vhost 补上同样能力。
//!
//! # 为什么不重写一份 `handle_http`
//!
//! `http::handle_http` 已经承载了路由、Basic Auth、`hostHeaderRewrite`、
//! `locations`、逐跳头剥离、framing 校验、请求/响应流式转发、上游连接池、
//! WebSocket 升级、CONNECT 等全部语义（而且前几轮修过大量走私/超时边界）。
//! 给 h2 单独重写一份等于把这些修复再做一遍。
//!
//! 做法是**按流合成一条 HTTP/1.1 连接**：每个 h2 stream 建一个
//! `tokio::io::duplex`，把 h2 请求头改写成等价的 HTTP/1.1 请求头写进去，
//! 请求体按 `Content-Length` / chunked 重新分帧；`handle_http` 照常处理，
//! 另一端读它的 HTTP/1.1 响应（含 1xx / chunked / trailer / 101），再翻译回
//! h2 HEADERS / DATA / trailers。这样 h2 与 HTTP/1.1 共用同一套业务逻辑。
//!
//! # 并发与流量控制
//!
//! * h2 连接层每收到一个 stream 就 `tokio::spawn` 一个任务；每个任务内部再
//!   拆成「请求体泵」「`handle_http`」「响应体泵」，三者通过有界 duplex
//!   （64 KiB）串起来。duplex 满时写端等待 ⇒ h2 DATA 读端不再
//!   `release_capacity` ⇒ 对端窗口耗尽，反压自然传回客户端。
//! * 往 h2 写 DATA 用 [`h2_send_data`]：先 `reserve_capacity`，容量不足时
//!   `poll_capacity`，每次最多写 64 KiB；不把整条响应塞进 h2 的无界发送缓冲。
//! * `SETTINGS_MAX_CONCURRENT_STREAMS` 设为 250（Go http2 默认值）；
//!   连接握手 10 秒超时（Go http2 的 preface/settings 超时量级）。
//! * 请求 / 响应体都不整块缓存；SSE 这类「先响应头、后持续推送」场景，
//!   每次读到一块就立刻发一个 DATA（`send_data` 会立刻入队/刷新）。
//! * 取消：`handle_h2c` 用 `JoinSet` 管全部流任务；连接结束/重置时 `abort_all`
//!   并等任务收尾。每个流任务的 `handle_http`、请求体泵、隧道泵都由
//!   [`AbortOnDrop`] 守卫包住——外层 future 被 abort（或提前 `?` 返回）时内层
//!   `JoinHandle` 一并 abort，不会留下继续等上游的 handler。单条流的
//!   `RST_STREAM` 由响应泵通过 `SendResponse/SendStream::poll_reset` 监听并立即
//!   取消 handler；否则 `vhostHTTPTimeout=None` 时上游连接会一直挂着。
//!
//! # 与 `Upgrade: h2c` 的关系
//!
//! 官方 v0.72.1 的 Go `Protocols` 只支持 **prior knowledge**；对
//! `Connection: Upgrade, Upgrade: h2c` 请求按普通 HTTP/1.1 处理（实测返回
//! 200，不是 101）。这里同样只认 preface，不实现 RFC 7540 的 Upgrade 握手。
//!
//! # 范围
//!
//! * 普通 HTTP 方法：GET / HEAD / POST / PUT / PATCH / DELETE / OPTIONS；
//! * 请求体：`Content-Length` 与「无 CL 的流式 body」（合成 chunked）；
//!   支持 h2 request trailers（仅流式 body；带 CL 的 h2 trailers 暂丢弃）；
//! * 响应：1xx、HEAD/204/304、CL、chunked（含 trailers）、EOF 定界；
//! * Authorization / `WWW-Authenticate` 等与 HTTP/1.1 走同一 `handle_http`；
//! * `:method CONNECT` 与 RFC 8441 extended CONNECT（WebSocket）见
//!   [`serve_tunnel_stream`]（101/2xx 之后转裸字节隧道）。
//!
//! **与官方 v0.72.1 的差别**：普通 h2c 行为与官方一致；CONNECT / RFC 8441
//! WebSocket 是 FrpX 的超集（官方 h2 CONNECT 回 500、extended CONNECT 回
//! PROTOCOL_ERROR，实测见 Round 28 报告）。`Upgrade: h2c` 与官方一样不实现。
//!
//! **只在 raw vhost listener 生效**：Windows 默认的 HTTP.sys offload 会接管
//! `vhostHTTPPort`，而 HTTP.sys 的 HTTP/2 只支持 TLS；需要 h2c 时请配置
//! `[httpSys] enable = false`（或使用不走 HTTP.sys 的 raw 端口）。HTTP.sys
//! 开启时 h2c preface 会被当作 HTTP/1.1 请求处理，这是 HTTP.sys 的限制。

use std::{future::poll_fn, net::SocketAddr, sync::Arc, time::Duration};

use anyhow::{anyhow, bail, Context, Result};
use bytes::Bytes;
use frpx_common::{
    frp::stream::PrefixedStream,
    http_relay::{body_length, is_chunked, HeadParts, HttpIo},
};
use h2::{
    server::{self, SendResponse},
    RecvStream, SendStream,
};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode};
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf,
};
use tokio::task::{JoinHandle, JoinSet};
use tracing::debug;

use crate::registry::Registry;

use super::{http::handle_http, listen::VhostOpts, router::VhostTable};

/// RFC 9113 §3.4 的客户端连接前言。
pub(crate) const H2C_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// 每条流合成 HTTP/1.1 时用的 duplex 大小（每个方向最多 64 KiB 缓冲）。
const DUPLEX_BUF: usize = 64 * 1024;
/// 与 Go net/http http2 默认 `MaxConcurrentStreams` 对齐。
const MAX_CONCURRENT_STREAMS: u32 = 250;
/// 与 FrpX HTTP/1.1 的 `MAX_HEAD`（64 KiB）对齐。
const MAX_HEADER_LIST_SIZE: u32 = 64 * 1024;
/// 单流初始接收窗口。Go http2 默认 64 KiB + 动态调整；这里给宽一点，
/// 避免大上传被 64 KiB 窗口来回 WINDOW_UPDATE 拖慢。
const INITIAL_WINDOW_SIZE: u32 = 1 << 20;
/// 连接级初始接收窗口（250 条流共享，避免连接窗口成为瓶颈）。
const INITIAL_CONNECTION_WINDOW_SIZE: u32 = 8 << 20;
/// 握手（读到客户端 SETTINGS）的超时。Go x/net/http2 的对应量级是
/// preface 10s / first SETTINGS 2s；这里取 10s。
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// 合成请求里强制 `Connection: close` 后，handler 完成一次请求即退出。
/// 这里给 handler 收尾的等待上限，避免异常情况下流任务悬挂。
const HANDLER_FINISH_TIMEOUT: Duration = Duration::from_secs(5);

const H2_HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
    "upgrade",
    "te",
    "trailer",
];

#[cfg(test)]
static H2C_MAX_JOINED_STREAMS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// 让内部 `tokio::spawn` 的任务在所属 stream 任务被取消时一并 abort。
///
/// `JoinHandle` 被 drop 只会 detach 任务，不会取消它。`serve_stream` /
/// `serve_tunnel_stream` 在 `handle_http` 之外还 spawn 了请求体泵（隧道路径
/// 还有反向泵）；如果只有外层 stream 任务被 `JoinSet::abort_all` 取消，内层
/// 任务会继续等上游 / 写 duplex，正好复现「连接已断但上游 duplex 仍开着」。
/// 用这个 RAII 守卫包住每个内层 JoinHandle：外层 future 无论正常返回、`?` 提前
/// 返回还是被 abort，drop 时都会把内层任务一并 abort。
struct AbortOnDrop<T> {
    handle: Option<JoinHandle<T>>,
}

impl<T> AbortOnDrop<T> {
    fn new(handle: JoinHandle<T>) -> Self {
        Self {
            handle: Some(handle),
        }
    }

    fn abort(&self) {
        if let Some(handle) = &self.handle {
            handle.abort();
        }
    }

    fn is_finished(&self) -> bool {
        self.handle.as_ref().is_some_and(|h| h.is_finished())
    }

    fn handle_mut(&mut self) -> &mut JoinHandle<T> {
        self.handle.as_mut().expect("AbortOnDrop handle 已被取走")
    }
}

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            handle.abort();
        }
    }
}

/// 请求体在合成 HTTP/1.1 里的 framing。
#[derive(Debug, Clone, Copy)]
enum BodyMode {
    /// 无请求体（含 `Content-Length: 0` / 头表中没有正文）。
    None,
    /// `Content-Length: n`；只向 handler 写 n 字节。
    Fixed(usize),
    /// 无 CL 的 h2 请求体；合成 `Transfer-Encoding: chunked` 流式转发。
    Chunked,
}

/// 入口：先嗅探是否 h2c preface；不是则原样交回 HTTP/1.1 处理。
///
/// 只读取判定所需的最少字节（最多 24 字节），读到的字节经
/// [`PrefixedStream`] 原样回放，HTTP/1.1 路径行为不变。
pub(crate) async fn handle_http_or_h2c<S>(
    mut visitor: S,
    peer: SocketAddr,
    table: Arc<VhostTable>,
    port: u16,
    opts: VhostOpts,
    registry: Arc<Registry>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut pre: Vec<u8> = Vec::with_capacity(H2C_PREFACE.len());
    let mut buf = [0u8; 64];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    let mut maybe_h2c = true;

    while maybe_h2c && pre.len() < H2C_PREFACE.len() {
        let want = (H2C_PREFACE.len() - pre.len()).min(buf.len());
        match tokio::time::timeout_at(deadline, visitor.read(&mut buf[..want])).await {
            Ok(Ok(0)) => {
                maybe_h2c = false;
            }
            Ok(Ok(n)) => {
                pre.extend_from_slice(&buf[..n]);
                if !H2C_PREFACE.starts_with(&pre) {
                    maybe_h2c = false;
                }
            }
            Ok(Err(e)) => return Err(e).context("读取 vhost 连接首部失败"),
            Err(_) => {
                // 与 HTTP/1.1 的 60s 读头超时一致：超时即关连接。
                debug!(%peer, got = pre.len(), "等待 vhost 连接首部超时");
                return Ok(());
            }
        }
    }

    let stream = PrefixedStream::new(pre, visitor);
    // 循环只在两种情况下结束：读满 24 字节且逐字节匹配（maybe_h2c 仍为 true），
    // 或者中途 EOF / 读超时 / 某字节不匹配（maybe_h2c 已置 false）。因此
    // `maybe_h2c == true` 等价于「前缀完整且匹配」。
    if maybe_h2c {
        handle_h2c(stream, peer, table, port, opts, registry).await
    } else {
        handle_http(stream, peer, table, port, opts, registry).await
    }
}

/// 处理一条 h2c 连接：握手后循环接流，每条流一个任务。
async fn handle_h2c<S>(
    visitor: S,
    peer: SocketAddr,
    table: Arc<VhostTable>,
    port: u16,
    opts: VhostOpts,
    registry: Arc<Registry>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut builder = server::Builder::new();
    builder
        .max_concurrent_streams(MAX_CONCURRENT_STREAMS)
        .max_header_list_size(MAX_HEADER_LIST_SIZE)
        .initial_window_size(INITIAL_WINDOW_SIZE)
        .initial_connection_window_size(INITIAL_CONNECTION_WINDOW_SIZE)
        .enable_connect_protocol();

    let mut conn = match tokio::time::timeout(HANDSHAKE_TIMEOUT, builder.handshake(visitor)).await {
        Ok(Ok(conn)) => conn,
        Ok(Err(e)) => return Err(e).context("h2c 握手失败"),
        Err(_) => bail!("h2c 握手超时（客户端未在 {HANDSHAKE_TIMEOUT:?} 内完成 SETTINGS）"),
    };
    debug!(%peer, "h2c 连接已建立");

    // 用 JoinSet 管理每条流：连接断开/重置（或 accept 出错）时，必须把仍在
    // 等上游 / 写响应的流任务取消。旧的 detached `tokio::spawn` 会留在后台，
    // 其 handler 继续等上游响应头（`vhostHTTPTimeout` 默认 60s，`None` 时
    // 永不超时），上游工作连接与 duplex 会一直开着。
    let mut streams: JoinSet<()> = JoinSet::new();
    loop {
        // 给刚 spawn 的流任务一个运行机会：`accept()` 连续就绪时 biased select
        // 不会让出执行权，current-thread 测试/小 worker 下任务会一直排不上。
        tokio::task::yield_now().await;
        // `biased;` 让 `conn.accept()` 优先：若新流连续不断到达，select 的
        // `join_next()` 分支会一直轮不到，已完成的任务会在 JoinSet 里持续积压。
        // 每轮 select 前先无阻塞地把已完成任务全部回收，保证清理不被 accept 饿死。
        reap_finished_streams(&mut streams, peer);
        #[cfg(test)]
        {
            let len = streams.len();
            H2C_MAX_JOINED_STREAMS.fetch_max(len, std::sync::atomic::Ordering::Relaxed);
        }
        tokio::select! {
            biased;
            accepted = conn.accept() => {
                match accepted {
                    Some(Ok((req, respond))) => {
                        let table = table.clone();
                        let opts = opts.clone();
                        let registry = registry.clone();
                        streams.spawn(async move {
                            if let Err(e) =
                                serve_stream(req, respond, peer, table, port, opts, registry).await
                            {
                                debug!(%peer, "h2c 流结束：{e:#}");
                            }
                        });
                    }
                    Some(Err(e)) => {
                        debug!(%peer, "h2c accept 失败：{e}");
                        break;
                    }
                    None => break,
                }
            }
            // 及时回收已结束的流任务，避免 JoinSet 在长连接上无限增长。
            Some(joined) = streams.join_next(), if !streams.is_empty() => {
                if let Err(e) = joined {
                    if !e.is_cancelled() {
                        debug!(%peer, "h2c 流任务异常结束：{e}");
                    }
                }
            }
        }
    }
    // 连接已经结束：先丢掉 h2 Connection（关闭底层 visitor），再取消所有仍在
    // 途的流。abort 会 drop `serve_stream`/`serve_tunnel_stream` future，其内部的
    // `AbortOnDrop` 守卫随之取消 handler_task 与请求/隧道泵，从而释放上游连接。
    drop(conn);
    streams.abort_all();
    while streams.join_next().await.is_some() {}
    Ok(())
}

/// 非阻塞回收已完成的流任务（同时记录 panic 等异常结束）。
fn reap_finished_streams(streams: &mut JoinSet<()>, peer: SocketAddr) {
    while let Some(joined) = streams.try_join_next() {
        if let Err(e) = joined {
            if !e.is_cancelled() {
                debug!(%peer, "h2c 流任务异常结束：{e}");
            }
        }
    }
}

/// 一条 h2 stream 的入口。
async fn serve_stream(
    req: Request<RecvStream>,
    respond: SendResponse<Bytes>,
    peer: SocketAddr,
    table: Arc<VhostTable>,
    port: u16,
    opts: VhostOpts,
    registry: Arc<Registry>,
) -> Result<()> {
    let (parts, recv) = req.into_parts();
    let method = parts.method.clone();
    let protocol = parts
        .extensions
        .get::<h2::ext::Protocol>()
        .map(|p| p.as_str().to_string());
    let authority = parts
        .uri
        .authority()
        .map(|a| a.as_str().to_string())
        // 官方 Go h2 server：`:authority` 缺失但带 `Host:` 头时仍按 Host 路由
        // （Round 29 官方探针：无 :authority + Host: demo.example.com → 200）。
        // `:authority` 存在时以它为准，与 Go 的 req.Host 一致。
        .or_else(|| {
            parts
                .headers
                .get("host")
                .and_then(|v| v.to_str().ok())
                .map(|h| h.trim().to_string())
        })
        .unwrap_or_default();
    let path = parts
        .uri
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());

    let is_extended_connect = method == Method::CONNECT && protocol.is_some();
    let is_connect = method == Method::CONNECT && protocol.is_none();

    // 普通 h2 请求若带 `upgrade: websocket`（非 RFC 8441 的写法），也合成
    // HTTP/1.1 的 Upgrade 头走 WebSocket 升级路径；没有 Connection 头的 h2
    // 客户端本来无法表达 upgrade 意愿，这里做一个兼容的超集。
    let explicit_upgrade = if !is_connect && !is_extended_connect {
        parts
            .headers
            .get("upgrade")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.to_string())
            .filter(|s| !s.is_empty())
    } else {
        None
    };
    let wants_tunnel = is_connect || is_extended_connect || explicit_upgrade.is_some();

    // 合成请求的请求行 / Host。
    let (synth_method, synth_path, upgrade_header): (Method, String, Option<String>) = if is_connect
    {
        // CONNECT 是 authority-form；路由时 host 取 authority、路径按 `/`。
        (method.clone(), authority.clone(), None)
    } else if is_extended_connect {
        let proto = protocol.as_deref().unwrap_or("websocket");
        (Method::GET, path.clone(), Some(proto.to_string()))
    } else if let Some(up) = &explicit_upgrade {
        (method.clone(), path.clone(), Some(up.clone()))
    } else {
        (method.clone(), path.clone(), None)
    };

    // body 分帧：优先沿用原始 Content-Length；没有 CL 且流未结束 ⇒ chunked。
    // 重复/非法 CL 交给 handle_http 400（这里只决定泵怎么读）。
    let body_mode = classify_body_mode(&parts.headers, recv.is_end_stream());

    // CONNECT / extended CONNECT 的 DATA 是隧道字节（或 WebSocket 帧），不是
    // HTTP 请求体；合成头不能加 `Transfer-Encoding: chunked`，否则
    // `handle_http` 的 CONNECT 校验会按「CONNECT 带请求体」回 400。
    let head_body_mode = if wants_tunnel {
        BodyMode::None
    } else {
        body_mode
    };
    let head = build_synthetic_head(
        &synth_method,
        &synth_path,
        &authority,
        &parts.headers,
        head_body_mode,
        upgrade_header.as_deref(),
    )?;

    let is_head = method.as_str() == "HEAD";
    let ctx = StreamTaskCtx {
        peer,
        table,
        port,
        opts,
        registry,
    };

    if wants_tunnel {
        return serve_tunnel_stream(
            ctx,
            head,
            body_mode,
            recv,
            respond,
            is_connect,
            is_extended_connect,
        )
        .await;
    }

    let (bridge, handler_io) = tokio::io::duplex(DUPLEX_BUF);
    let mut handler_task = AbortOnDrop::new(tokio::spawn(handle_http(
        handler_io,
        peer,
        ctx.table.clone(),
        port,
        ctx.opts.clone(),
        ctx.registry.clone(),
    )));
    let (read_half, write_half) = tokio::io::split(bridge);
    let mut req_task = AbortOnDrop::new(tokio::spawn(pump_request(
        write_half, recv, head, body_mode,
    )));

    let mut respond = respond;
    let response_result = pump_response(HttpIo::new(read_half), &mut respond, is_head).await;

    // 正常请求的 handler 在写完响应后应尽快退出（我们强制了 Connection: close）。
    // 响应泵失败（客户端重置/连接断开）时没必要再等 handler 的收尾上限，直接
    // abort；否则给一个上限，避免任务悬挂。
    if response_result.is_ok() {
        if tokio::time::timeout(HANDLER_FINISH_TIMEOUT, handler_task.handle_mut())
            .await
            .is_err()
        {
            handler_task.abort();
        }
    } else {
        handler_task.abort();
    }
    if req_task.is_finished() {
        let _ = req_task.handle_mut().await;
    } else {
        // 早期响应（401/404/413 等）时请求体可能还没传完，或连接已经断：
        // 不必等客户端把 body 送完，直接取消请求体泵并丢弃 RecvStream。
        req_task.abort();
    }

    response_result
}

struct StreamTaskCtx {
    peer: SocketAddr,
    table: Arc<VhostTable>,
    port: u16,
    opts: VhostOpts,
    registry: Arc<Registry>,
}

fn classify_body_mode(headers: &HeaderMap, end_stream: bool) -> BodyMode {
    let vals: Vec<&HeaderValue> = headers.get_all("content-length").iter().collect();
    if vals.is_empty() {
        if end_stream {
            return BodyMode::None;
        }
        return BodyMode::Chunked;
    }
    if vals.len() != 1 {
        // 重复 CL：让 handle_http 的 400 统一处理；这里不泵 body。
        return BodyMode::None;
    }
    let Ok(s) = vals[0].to_str() else {
        return BodyMode::None;
    };
    let s = s.trim();
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return BodyMode::None;
    }
    match s.parse::<usize>() {
        Ok(0) => BodyMode::None,
        Ok(n) => BodyMode::Fixed(n),
        Err(_) => BodyMode::None,
    }
}

/// 把 h2 请求头翻译成等价的 HTTP/1.1 请求头（不含 body）。
///
/// * `Host` 只取 `:authority`（与 Go h2 server 的 `req.Host` 一致）；h2 的
///   普通 `host` 头不重复保留。
/// * 逐跳头（connection / keep-alive / transfer-encoding / te / trailer /
///   upgrade）不原样带入：h2 里它们本身就不该出现；`upgrade` 由调用方按
///   RFC 8441 / 兼容模式重新合成 `Connection: Upgrade` + `Upgrade: ...`。
/// * 多个 `cookie` 头按 RFC 9113 §8.2.3 用 `"; "` 合并成一个（Go h2 也这样做），
///   否则 FrpX 的 HTTP/1.1 去重会把后续 cookie 丢掉。
/// * 请求体统一由本模块重新分帧：有 CL 保留 CL；无 CL 且未 END_STREAM 则
///   合成 `Transfer-Encoding: chunked`。
fn build_synthetic_head(
    method: &Method,
    path: &str,
    authority: &str,
    headers: &HeaderMap,
    body_mode: BodyMode,
    upgrade: Option<&str>,
) -> Result<Vec<u8>> {
    let mut hp = HeadParts {
        start_line: format!("{} {} HTTP/1.1", method.as_str(), path),
        headers: Vec::new(),
    };
    hp.set("host", authority);

    let mut cookies: Vec<String> = Vec::new();
    for name in headers.keys() {
        let n = name.as_str();
        if matches!(
            n,
            "host"
                | "connection"
                | "keep-alive"
                | "proxy-connection"
                | "transfer-encoding"
                | "te"
                | "trailer"
        ) {
            continue;
        }
        if n == "upgrade" && upgrade.is_none() {
            continue;
        }
        if n == "cookie" {
            for v in headers.get_all(name) {
                cookies.push(String::from_utf8_lossy(v.as_bytes()).into_owned());
            }
            continue;
        }
        for v in headers.get_all(name) {
            let value = String::from_utf8_lossy(v.as_bytes()).into_owned();
            hp.headers.push((name.to_string(), value));
        }
    }
    if !cookies.is_empty() {
        hp.headers.push(("cookie".to_string(), cookies.join("; ")));
    }
    if let Some(up) = upgrade {
        hp.set("upgrade", up);
        hp.set("connection", "close, Upgrade");
    } else {
        hp.set("connection", "close");
    }
    if matches!(body_mode, BodyMode::Chunked) {
        hp.set("transfer-encoding", "chunked");
    }
    Ok(hp.to_bytes())
}

/// 请求体泵：把合成请求头 + h2 DATA 按 [`BodyMode`] 写进 duplex。
async fn pump_request(
    mut w: WriteHalf<DuplexStream>,
    mut recv: RecvStream,
    head: Vec<u8>,
    body_mode: BodyMode,
) -> Result<()> {
    if let Err(e) = w.write_all(&head).await {
        debug!("h2c 写合成请求头失败（handler 可能已提前响应）：{e}");
        return Ok(());
    }
    let r = pump_request_body(&mut w, &mut recv, body_mode).await;
    if let Err(e) = &r {
        debug!("h2c 请求体泵结束：{e:#}");
    }
    // 即使 body 泵出错也 shutdown 写端，让 handler 的读侧看到 EOF（而不是干等）。
    let _ = w.shutdown().await;
    r
}

async fn pump_request_body(
    w: &mut WriteHalf<DuplexStream>,
    recv: &mut RecvStream,
    mode: BodyMode,
) -> Result<()> {
    match mode {
        BodyMode::None => {
            drain_recv(recv).await?;
        }
        BodyMode::Fixed(mut remaining) => {
            while remaining > 0 {
                match recv.data().await {
                    Some(Ok(data)) => {
                        let len = data.len();
                        let take = len.min(remaining);
                        if take > 0 {
                            w.write_all(&data[..take]).await.context("写请求体失败")?;
                        }
                        remaining -= take;
                        let _ = recv.flow_control().release_capacity(len);
                        if take < len {
                            debug!(take, len, "h2 请求 DATA 超出 Content-Length，多余字节丢弃");
                        }
                    }
                    Some(Err(e)) => bail!("读取 h2 请求体失败：{e}"),
                    None => bail!("h2 客户端在请求体结束前关闭流（还差 {remaining} 字节）"),
                }
            }
            // CL 已满足：把可能存在的 trailers / 多余 DATA 读掉并释放流控额度。
            drain_recv(recv).await?;
        }
        BodyMode::Chunked => {
            loop {
                match recv.data().await {
                    Some(Ok(data)) => {
                        let len = data.len();
                        if len > 0 {
                            w.write_all(format!("{len:x}\r\n").as_bytes())
                                .await
                                .context("写 chunk 头失败")?;
                            w.write_all(&data).await.context("写 chunk 数据失败")?;
                            w.write_all(b"\r\n").await.context("写 chunk 尾失败")?;
                        }
                        let _ = recv.flow_control().release_capacity(len);
                    }
                    Some(Err(e)) => bail!("读取 h2 请求体失败：{e}"),
                    None => break,
                }
            }
            let trailers = recv
                .trailers()
                .await
                .context("读取 h2 请求 trailers 失败")?;
            w.write_all(b"0\r\n")
                .await
                .context("写 chunked 结束块失败")?;
            if let Some(t) = trailers {
                for (k, v) in &t {
                    w.write_all(k.as_str().as_bytes()).await?;
                    w.write_all(b": ").await?;
                    w.write_all(v.as_bytes()).await?;
                    w.write_all(b"\r\n").await?;
                }
            }
            w.write_all(b"\r\n").await.context("写 chunked 尾部失败")?;
        }
    }
    w.flush().await.context("flush 请求体失败")?;
    Ok(())
}

async fn drain_recv(recv: &mut RecvStream) -> Result<()> {
    loop {
        match recv.data().await {
            Some(Ok(data)) => {
                let _ = recv.flow_control().release_capacity(data.len());
            }
            Some(Err(e)) => bail!("读取 h2 请求体尾部失败：{e}"),
            None => break,
        }
    }
    let _ = recv.trailers().await;
    Ok(())
}

/// 把 `poll_reset` 的返回值转成错误（无重置时它返回 Pending，不会走到这里）。
fn reset_error(result: Result<h2::Reason, h2::Error>) -> anyhow::Error {
    match result {
        Ok(reason) => anyhow!("h2 流被客户端重置：{reason:?}"),
        Err(e) => anyhow!("等待 h2 流重置通知失败：{e}"),
    }
}

/// 等 handler 响应头，同时听客户端 `RST_STREAM`。
///
/// 客户端重置单条流（连接还在）时，handler 可能正无限等上游响应头（
/// `vhostHTTPTimeout=None` 时永远等）；若只靠连接结束的 JoinSet abort，这条流
/// 仍会挂到上游超时。`SendResponse::poll_reset` 在 `send_response` 之前一直可用
/// —— 包括已发送 1xx 之后：h2 的 `send_informational_headers` 不改变 stream 状态，
/// 仍处于 AwaitingHeaders，必须继续监听 RST（否则「103 后卡住 + 客户端 RST」会
/// 让 handler 继续等上游最终响应头）。发完最终响应头后改用 `SendStream::poll_reset`。
async fn read_response_head_or_reset(
    io: &mut HttpIo<ReadHalf<DuplexStream>>,
    respond: &mut SendResponse<Bytes>,
) -> Result<Option<Vec<String>>> {
    tokio::select! {
        biased;
        reset = poll_fn(|cx| respond.poll_reset(cx)) => Err(reset_error(reset)),
        head = io.read_head() => head,
    }
}

/// 读定长 / chunk 数据时同时听发送侧 `RST_STREAM`；重置就立刻退出，让外层
/// 取消 handler 与上游等待。
async fn read_n_or_reset(
    io: &mut HttpIo<ReadHalf<DuplexStream>>,
    send: &mut SendStream<Bytes>,
    n: usize,
    buf: &mut Vec<u8>,
) -> Result<()> {
    tokio::select! {
        biased;
        reset = poll_fn(|cx| send.poll_reset(cx)) => Err(reset_error(reset)),
        res = io.read_n_into(n, buf) => res,
    }
}

async fn read_line_or_reset(
    io: &mut HttpIo<ReadHalf<DuplexStream>>,
    send: &mut SendStream<Bytes>,
    buf: &mut Vec<u8>,
) -> Result<()> {
    tokio::select! {
        biased;
        reset = poll_fn(|cx| send.poll_reset(cx)) => Err(reset_error(reset)),
        res = io.read_line_into(buf) => res,
    }
}

async fn fill_or_reset(
    io: &mut HttpIo<ReadHalf<DuplexStream>>,
    send: &mut SendStream<Bytes>,
) -> Result<usize> {
    tokio::select! {
        biased;
        reset = poll_fn(|cx| send.poll_reset(cx)) => Err(reset_error(reset)),
        n = io.fill() => n,
    }
}

/// 响应泵：读 handler 写出的 HTTP/1.1 响应，翻译成 h2 HEADERS / DATA / trailers。
async fn pump_response(
    mut io: HttpIo<ReadHalf<DuplexStream>>,
    respond: &mut SendResponse<Bytes>,
    is_head: bool,
) -> Result<()> {
    loop {
        // 每次等响应头（含 1xx 之后的下一份）都同时监听 RST_STREAM；1xx 不改变
        // SendResponse 的 AwaitingHeaders 状态，poll_reset 仍然合法。
        let head = read_response_head_or_reset(&mut io, respond).await;
        let Some(lines) = head.context("读取 handler 响应头失败")? else {
            bail!("handler 未返回响应即关闭连接");
        };
        let head = HeadParts::parse(&lines).context("解析 handler 响应头失败")?;
        let code: u16 = head
            .start_token(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| anyhow!("handler 响应状态行缺少状态码：{:?}", head.start_line))?;

        if (100..200).contains(&code) && code != 101 {
            let resp = build_h2_response(&head, code, true, false)?;
            respond
                .send_informational(resp)
                .with_context(|| format!("发送 h2 {code} 信息响应失败"))?;
            continue;
        }
        if code == 101 {
            // 非升级请求收到 101（或普通升级）：按 h2 语义换成 200 + 裸字节。
            let resp = build_101_response(&head)?;
            let mut send = respond.send_response(resp, false)?;
            return pump_raw_tunnel(io, &mut send).await;
        }

        let no_body = is_head || code == 204 || code == 304 || (100..200).contains(&code);
        let chunked = !no_body && is_chunked(&head);
        let resp = build_h2_response(&head, code, false, chunked)?;
        if no_body {
            let _send = respond.send_response(resp, true)?;
            return Ok(());
        }
        let mut send = respond.send_response(resp, false)?;
        if chunked {
            pump_chunked_body(&mut io, &mut send).await?;
        } else if let Some(n) = body_length(&head) {
            pump_fixed_body(&mut io, &mut send, n).await?;
        } else {
            pump_eof_body(&mut io, &mut send).await?;
        }
        return Ok(());
    }
}

/// 过滤响应头并构造 h2 响应（HEADERS 用）。
fn build_h2_response(
    head: &HeadParts,
    code: u16,
    informational: bool,
    chunked: bool,
) -> Result<Response<()>> {
    let status = StatusCode::from_u16(code).with_context(|| format!("非法状态码 {code}"))?;
    let mut builder = Response::builder().status(status);
    let headers = builder.headers_mut().expect("builder headers");
    for (k, v) in &head.headers {
        let lk = k.to_ascii_lowercase();
        if H2_HOP_BY_HOP.contains(&lk.as_str()) {
            continue;
        }
        if informational && lk == "content-length" {
            continue;
        }
        if chunked && lk == "content-length" {
            // chunked 响应不应有 CL；若 handler 意外带了，h2 帧由我们重新定界。
            continue;
        }
        let Ok(name) = HeaderName::from_bytes(k.as_bytes()) else {
            continue;
        };
        let Ok(value) = HeaderValue::from_bytes(v.as_bytes()) else {
            continue;
        };
        headers.append(name, value);
    }
    Ok(builder.body(()).expect("response builder"))
}

/// 101 Switching Protocols → h2 的 200 响应头。
///
/// RFC 8441 的 extended CONNECT 用 200 表示隧道建立，而不是 101。对普通
/// h2 请求上收到的 101 也做同样映射（h2 不能发 101）。
fn build_101_response(head: &HeadParts) -> Result<Response<()>> {
    let mut builder = Response::builder().status(StatusCode::OK);
    let headers = builder.headers_mut().expect("builder headers");
    for (k, v) in &head.headers {
        let lk = k.to_ascii_lowercase();
        if matches!(
            lk.as_str(),
            "connection"
                | "keep-alive"
                | "proxy-connection"
                | "transfer-encoding"
                | "upgrade"
                | "te"
                | "trailer"
        ) {
            continue;
        }
        if lk == "content-length" {
            continue;
        }
        if let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_bytes(v.as_bytes()),
        ) {
            headers.append(name, value);
        }
    }
    Ok(builder.body(()).expect("response builder"))
}

async fn pump_fixed_body(
    io: &mut HttpIo<ReadHalf<DuplexStream>>,
    send: &mut SendStream<Bytes>,
    n: usize,
) -> Result<()> {
    let mut remaining = n;
    while remaining > 0 {
        // 定长响应也要按「当前可读字节」立即转发：旧实现一次等满 64 KiB 或整段
        // CL 才 send_data，后端用 Content-Length 做慢速/长连接流式响应时会一直
        // 攒到 64 KiB 才给客户端第一个 DATA（甚至 CL<64K 时整段等完才发）。
        if io.available() == 0 {
            if fill_or_reset(io, send).await.context("读定长响应体失败")? == 0 {
                bail!("定长响应体在剩余 {remaining} 字节前 EOF");
            }
            continue;
        }
        let take = io.available().min(remaining).min(64 * 1024);
        let mut buf = Vec::with_capacity(take);
        io.read_n_into(take, &mut buf)
            .await
            .context("读取定长响应体失败")?;
        h2_send_data(send, Bytes::from(buf), false).await?;
        remaining -= take;
    }
    send.send_data(Bytes::new(), true)
        .context("发送 END_STREAM 失败")?;
    Ok(())
}

async fn pump_eof_body(
    io: &mut HttpIo<ReadHalf<DuplexStream>>,
    send: &mut SendStream<Bytes>,
) -> Result<()> {
    loop {
        if io.available() > 0 {
            let take = io.available().min(64 * 1024);
            let mut buf = Vec::with_capacity(take);
            io.read_n_into(take, &mut buf).await?;
            h2_send_data(send, Bytes::from(buf), false).await?;
            continue;
        }
        if fill_or_reset(io, send)
            .await
            .context("读 EOF 定界响应体失败")?
            == 0
        {
            break;
        }
    }
    send.send_data(Bytes::new(), true)
        .context("发送 END_STREAM 失败")?;
    Ok(())
}

/// 解析 chunked 响应，逐块作为 h2 DATA 发出；`0` 块后的 trailer 作为
/// h2 trailers 发出（这会结束流）。
async fn pump_chunked_body(
    io: &mut HttpIo<ReadHalf<DuplexStream>>,
    send: &mut SendStream<Bytes>,
) -> Result<()> {
    let mut line_buf: Vec<u8> = Vec::with_capacity(64);
    loop {
        read_line_or_reset(io, send, &mut line_buf)
            .await
            .context("读 chunk 大小行失败")?;
        let size = {
            let line = String::from_utf8_lossy(&line_buf);
            let s = line.split(';').next().unwrap_or("").trim();
            usize::from_str_radix(s, 16).map_err(|_| anyhow!("chunk 大小非法：{s:?}"))?
        };
        if size == 0 {
            let mut trailers = HeaderMap::new();
            loop {
                read_line_or_reset(io, send, &mut line_buf)
                    .await
                    .context("读 chunk trailer 失败")?;
                if line_buf.is_empty() {
                    break;
                }
                let line = String::from_utf8_lossy(&line_buf);
                if let Some((k, v)) = line.split_once(':') {
                    if let (Ok(name), Ok(value)) = (
                        HeaderName::from_bytes(k.trim().as_bytes()),
                        HeaderValue::from_bytes(v.trim().as_bytes()),
                    ) {
                        trailers.append(name, value);
                    }
                }
            }
            if trailers.is_empty() {
                send.send_data(Bytes::new(), true)
                    .context("发送 END_STREAM 失败")?;
            } else {
                send.send_trailers(trailers)
                    .context("发送 h2 trailers 失败")?;
            }
            return Ok(());
        }
        let mut remaining = size;
        while remaining > 0 {
            let take = remaining.min(64 * 1024);
            let mut buf = Vec::with_capacity(take);
            read_n_or_reset(io, send, take, &mut buf)
                .await
                .context("读 chunk 数据失败")?;
            h2_send_data(send, Bytes::from(buf), false).await?;
            remaining -= take;
        }
        let mut crlf = Vec::with_capacity(2);
        read_n_or_reset(io, send, 2, &mut crlf)
            .await
            .context("读 chunk 结尾失败")?;
        if crlf != b"\r\n" {
            bail!("chunk 数据结尾不是 CRLF");
        }
    }
}

/// 带流量控制的 h2 DATA 发送。
///
/// `h2::SendStream::send_data` 不带容量预留时会把数据放进无界发送缓冲；
/// 这里先 `reserve_capacity`，容量不足就 `poll_capacity` 等对端窗口更新，
/// 每次最多发 64 KiB。这样 SSE 每块立刻发出，同时大响应不会把内存打爆。
async fn h2_send_data(send: &mut SendStream<Bytes>, data: Bytes, end: bool) -> Result<()> {
    if data.is_empty() {
        if end {
            send.send_data(Bytes::new(), true)
                .context("发送 END_STREAM 失败")?;
        }
        return Ok(());
    }
    let mut rest = data;
    send.reserve_capacity(rest.len());
    while !rest.is_empty() {
        let cap = send.capacity();
        if cap == 0 {
            match poll_fn(|cx| send.poll_capacity(cx)).await {
                Some(Ok(_)) => continue,
                Some(Err(e)) => return Err(e).context("等待 h2 发送窗口失败"),
                None => bail!("h2 发送窗口等待返回 None（流已关闭）"),
            }
        }
        let take = cap.min(rest.len()).min(64 * 1024);
        let last = end && take == rest.len();
        let chunk = rest.split_to(take);
        send.send_data(chunk, last).context("发送 h2 DATA 失败")?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// CONNECT / RFC 8441 extended CONNECT（WebSocket）/ 101 升级：裸字节隧道
// ---------------------------------------------------------------------------

/// 支持 tunnel 的 stream：CONNECT、RFC 8441 extended CONNECT，以及普通 h2
/// 请求上带 `upgrade: websocket` 的兼容写法。
///
/// 请求仍交给 `handle_http`：它会像 HTTP/1.1 一样把 CONNECT 转发给上游，或在
/// 101 之后进入裸字节中继。本函数在读到上游的 2xx（CONNECT）或 101（升级）
/// 后，把 h2 的 DATA 与 duplex 的裸字节双向对接：
///
/// * h2 DATA → duplex 写端；END_STREAM 后 shutdown 写端（半关闭）；
/// * duplex 读端 → h2 DATA；读端 EOF 后发 END_STREAM。
///
/// 注意：`handle_http` 对 CONNECT 的响应头来自上游（它自己不合成 200），所以
/// 这里解析到上游的 2xx 后才切换裸字节；非 2xx 按普通 HTTP 响应转发。
async fn serve_tunnel_stream(
    ctx: StreamTaskCtx,
    head: Vec<u8>,
    body_mode: BodyMode,
    mut recv: RecvStream,
    mut respond: SendResponse<Bytes>,
    is_connect: bool,
    _is_extended_connect: bool,
) -> Result<()> {
    let (bridge, handler_io) = tokio::io::duplex(DUPLEX_BUF);
    let mut handler_task = AbortOnDrop::new(tokio::spawn(handle_http(
        handler_io,
        ctx.peer,
        ctx.table.clone(),
        ctx.port,
        ctx.opts.clone(),
        ctx.registry.clone(),
    )));
    let (read_half, mut write_half) = tokio::io::split(bridge);

    // 请求头先写进去。CONNECT 没有请求体（BodyMode::None）；extended CONNECT
    // 通常也没有 HTTP body，后续 DATA 是隧道字节（WebSocket 帧）。
    write_half
        .write_all(&head)
        .await
        .context("写 tunnel 合成请求头失败")?;
    write_half.flush().await?;

    // 读响应头；1xx 继续，直到最终响应。
    let mut io = HttpIo::new(read_half);
    let (code, head_parts) = loop {
        let head = read_response_head_or_reset(&mut io, &mut respond).await;
        let Some(lines) = head.context("读取 tunnel 响应头失败")? else {
            bail!("handler 未返回 tunnel 响应即关闭");
        };
        let hp = HeadParts::parse(&lines).context("解析 tunnel 响应头失败")?;
        let code: u16 = hp
            .start_token(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| anyhow!("tunnel 响应状态行非法"))?;
        if (100..200).contains(&code) && code != 101 {
            let resp = build_h2_response(&hp, code, true, false)?;
            respond.send_informational(resp)?;
            continue;
        }
        break (code, hp);
    };

    let tunnel_ok = if is_connect {
        (200..300).contains(&code)
    } else {
        code == 101
    };

    if !tunnel_ok {
        // 非 2xx / 非 101：按普通 HTTP 响应发完；请求体按 HTTP/1.1 语义泵。
        let resp = build_h2_response(&head_parts, code, false, is_chunked(&head_parts))?;
        let is_head = false;
        let _ = is_head;
        let no_body = code == 204 || code == 304;
        if no_body {
            let _send = respond.send_response(resp, true)?;
        } else {
            let mut send = respond.send_response(resp, false)?;
            if is_chunked(&head_parts) {
                pump_chunked_body(&mut io, &mut send).await?;
            } else if let Some(n) = body_length(&head_parts) {
                pump_fixed_body(&mut io, &mut send, n).await?;
            } else {
                pump_eof_body(&mut io, &mut send).await?;
            }
        }
        // 请求体仍按原 mode 泵（CONNECT 无 body；extended CONNECT 错误响应时
        // 可能没有 body）。不等待也可，但尽量把请求侧排空。
        let _ = body_mode;
        let _ = finish_tunnel_tasks(&mut handler_task, recv, write_half).await;
        return Ok(());
    }

    // 成功建立隧道：先发 h2 响应头（CONNECT 2xx / 101→200）。
    let resp = if code == 101 {
        build_101_response(&head_parts)?
    } else {
        build_connect_response(&head_parts, code)?
    };
    let mut send = respond.send_response(resp, false)?;

    // 请求侧剩余的 h2 DATA 是隧道字节（CONNECT 通常没有；extended CONNECT 是
    // WebSocket 帧）。按裸字节泵进 duplex 写端。
    let mut req_task = AbortOnDrop::new(tokio::spawn(async move {
        pump_tunnel_h2_to_duplex(&mut write_half, &mut recv).await
    }));
    // 响应侧：duplex 读端剩余字节（101/CONNECT 头之后）→ h2 DATA。
    let res = pump_raw_tunnel(io, &mut send).await;

    let _ = tokio::time::timeout(HANDLER_FINISH_TIMEOUT, handler_task.handle_mut()).await;
    if !handler_task.is_finished() {
        handler_task.abort();
    }
    if req_task.is_finished() {
        let _ = req_task.handle_mut().await;
    } else {
        req_task.abort();
    }
    res
}

/// CONNECT 2xx 的 h2 响应头：去掉 CL/TE（2xx 之后 DATA 是隧道）。
fn build_connect_response(head: &HeadParts, code: u16) -> Result<Response<()>> {
    let status = StatusCode::from_u16(code)?;
    let mut builder = Response::builder().status(status);
    let headers = builder.headers_mut().expect("builder headers");
    for (k, v) in &head.headers {
        let lk = k.to_ascii_lowercase();
        if matches!(
            lk.as_str(),
            "connection"
                | "keep-alive"
                | "proxy-connection"
                | "transfer-encoding"
                | "upgrade"
                | "te"
                | "trailer"
                | "content-length"
        ) {
            continue;
        }
        if let (Ok(name), Ok(value)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_bytes(v.as_bytes()),
        ) {
            headers.append(name, value);
        }
    }
    Ok(builder.body(()).expect("response builder"))
}

/// h2 DATA（隧道字节）→ duplex 写端，直到 END_STREAM。
async fn pump_tunnel_h2_to_duplex(
    w: &mut WriteHalf<DuplexStream>,
    recv: &mut RecvStream,
) -> Result<()> {
    loop {
        match recv.data().await {
            Some(Ok(data)) => {
                let len = data.len();
                if len > 0 {
                    w.write_all(&data)
                        .await
                        .context("写隧道数据到 handler 失败")?;
                }
                let _ = recv.flow_control().release_capacity(len);
            }
            Some(Err(e)) => bail!("读取 h2 隧道 DATA 失败：{e}"),
            None => break,
        }
    }
    let _ = recv.trailers().await;
    let _ = w.shutdown().await;
    Ok(())
}

/// duplex 读端（隧道字节）→ h2 DATA，直到 EOF。
async fn pump_raw_tunnel(
    mut io: HttpIo<ReadHalf<DuplexStream>>,
    send: &mut SendStream<Bytes>,
) -> Result<()> {
    loop {
        if io.available() > 0 {
            let take = io.available().min(64 * 1024);
            let mut buf = Vec::with_capacity(take);
            io.read_n_into(take, &mut buf).await?;
            h2_send_data(send, Bytes::from(buf), false).await?;
            continue;
        }
        if fill_or_reset(&mut io, send)
            .await
            .context("读隧道字节失败")?
            == 0
        {
            break;
        }
    }
    send.send_data(Bytes::new(), true)
        .context("发送隧道 END_STREAM 失败")?;
    Ok(())
}

/// 非成功 tunnel 响应之后尽量收尾（请求侧泵、handler 等）。
async fn finish_tunnel_tasks(
    handler_task: &mut AbortOnDrop<Result<()>>,
    mut recv: RecvStream,
    mut write_half: WriteHalf<DuplexStream>,
) -> Result<()> {
    let _ = tokio::time::timeout(
        Duration::from_secs(2),
        pump_tunnel_h2_to_duplex(&mut write_half, &mut recv),
    )
    .await;
    let _ = tokio::time::timeout(HANDLER_FINISH_TIMEOUT, handler_task.handle_mut()).await;
    if !handler_task.is_finished() {
        handler_task.abort();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    //! h2c 端到端回归：真实 `handle_http_or_h2c` + `handle_http` + h2 客户端，
    //! 上游用 duplex 模拟（与 `http.rs` 的既有测试同一套 `dummy_client`）。

    use super::*;
    use crate::pool::dummy_client;
    use crate::pool::WorkItem;
    use crate::vhost::router::tests::{route_of, table_with};
    use crate::vhost::router::VhostKind;
    use frpx_common::frp::conn::FrpConn;
    use frpx_common::frp::WireVersion;
    use tokio::io::duplex;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

    async fn read_until(stream: &mut DuplexStream, needle: &[u8], what: &str) -> Vec<u8> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let mut got = Vec::new();
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            assert!(
                !left.is_zero(),
                "等待 {what} 超时：{:?}",
                String::from_utf8_lossy(&got)
            );
            let mut buf = [0u8; 8192];
            match tokio::time::timeout(left, stream.read(&mut buf)).await {
                Ok(Ok(0)) => panic!("等待 {what} 时 EOF：{:?}", String::from_utf8_lossy(&got)),
                Ok(Ok(n)) => {
                    got.extend_from_slice(&buf[..n]);
                    if frpx_common::http_relay::find_subslice(&got, needle).is_some() {
                        return got;
                    }
                }
                Ok(Err(e)) => panic!("等待 {what} 时读失败：{e}"),
                Err(_) => panic!("等待 {what} 超时：{:?}", String::from_utf8_lossy(&got)),
            }
        }
    }

    async fn spawn_h2c_server(
        table: Arc<VhostTable>,
        registry: Arc<Registry>,
        timeout: Option<Duration>,
    ) -> (DuplexStream, tokio::task::JoinHandle<Result<()>>) {
        let (visitor, srv) = duplex(64 * 1024);
        let opts = VhostOpts::new(VhostKind::Http, false).with_timeout(timeout);
        let task = tokio::spawn(async move {
            handle_http_or_h2c(
                srv,
                SocketAddr::from(([127, 0, 0, 1], 5000)),
                table,
                0,
                opts,
                registry,
            )
            .await
        });
        (visitor, task)
    }

    async fn read_h2_body(mut body: h2::RecvStream) -> (Vec<u8>, Option<HeaderMap>) {
        let mut all = Vec::new();
        loop {
            match tokio::time::timeout(Duration::from_secs(5), body.data())
                .await
                .expect("等待 h2 DATA 超时")
            {
                Some(Ok(chunk)) => {
                    let n = chunk.len();
                    let _ = body.flow_control().release_capacity(n);
                    all.extend_from_slice(&chunk);
                }
                Some(Err(e)) => panic!("读取 h2 响应体失败：{e}"),
                None => break,
            }
        }
        let trailers = tokio::time::timeout(Duration::from_secs(2), body.trailers())
            .await
            .expect("等待 trailers 超时")
            .expect("读取 trailers 失败");
        (all, trailers)
    }

    type UpstreamReadResult = Result<Result<usize, std::io::Error>, tokio::time::error::Elapsed>;

    /// 断言上游工作连接在客户端断开后被关闭（EOF；duplex 对端 drop 时也可能是
    /// 读错误，同样视为已关闭）。若仍开着，内部 `timeout(2s)` 返回 Elapsed。
    fn assert_upstream_closed(result: UpstreamReadResult, what: &str) {
        match result {
            Ok(Ok(0)) => {}
            Ok(Ok(n)) => panic!("{what}：上游读到 {n} 字节而不是 EOF"),
            Ok(Err(_)) => {}
            Err(_) => panic!("{what}：上游工作连接未被关闭（仍在等响应/隧道）"),
        }
    }

    /// 对照：HTTP/1.1 请求穿过新入口仍走原 `handle_http`（不是 h2c）。
    #[tokio::test]
    async fn http1_request_still_goes_through_http1_handler() {
        let registry = Arc::new(Registry::unlimited());
        let table = Arc::new(table_with(vec![]));
        let (mut visitor, task) =
            spawn_h2c_server(table, registry, Some(Duration::from_secs(3))).await;
        visitor
            .write_all(b"GET /x HTTP/1.1\r\nHost: no-such-host.test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut buf = vec![0u8; 4096];
        let n = tokio::time::timeout(Duration::from_secs(3), visitor.read(&mut buf))
            .await
            .expect("等待 HTTP/1.1 响应超时")
            .expect("读响应失败");
        let text = String::from_utf8_lossy(&buf[..n]);
        assert!(
            text.starts_with("HTTP/1.1 404"),
            "应回 HTTP/1.1 404，实际：{text:?}"
        );
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    /// h2c GET：`:authority` 参与路由，请求经 `handle_http` 转到上游；
    /// 上游响应头 / body 正确映射到 h2。
    #[tokio::test]
    async fn h2c_get_routes_and_returns_upstream_response() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-h2c-get");
        let (up_srv, mut up_cli) = duplex(64 * 1024);
        client.submit_work(WorkItem::new(FrpConn::new(
            Box::pin(up_srv),
            WireVersion::V1,
        )));
        let table = Arc::new(table_with(vec![route_of(
            &client,
            "web",
            "a.example.com",
            &["/"],
        )]));
        let (visitor, task) = spawn_h2c_server(table, registry, Some(Duration::from_secs(5))).await;

        let (mut send_req, conn) = h2::client::handshake(visitor).await.expect("h2 握手");
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let upstream = tokio::spawn(async move {
            let got = read_until(&mut up_cli, b"\r\n\r\n", "上游收到 GET 请求头").await;
            let text = String::from_utf8_lossy(&got).to_ascii_lowercase();
            assert!(text.contains("get /hello?x=1 http/1.1"), "请求行：{text}");
            assert!(text.contains("host: a.example.com"), "Host 头：{text}");
            up_cli
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nX-Backend: h2c\r\n\r\nhello")
                .await
                .unwrap();
        });

        let req = Request::builder()
            .method(Method::GET)
            .uri("http://a.example.com/hello?x=1")
            .header("x-custom", "abc")
            .body(())
            .unwrap();
        let (resp_fut, _send) = send_req.send_request(req, true).unwrap();
        let resp = tokio::time::timeout(Duration::from_secs(5), resp_fut)
            .await
            .expect("等待 h2 响应超时")
            .expect("h2 响应失败");
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers().get("x-backend").unwrap(), "h2c");
        let (body, _trailers) = read_h2_body(resp.into_body()).await;
        assert_eq!(body, b"hello");
        upstream.await.expect("上游任务 panic");
        let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
    }

    /// 无路由的 h2 请求应得到 h2 404（不是 HTTP/1.1 字节，也不是连接错误）。
    #[tokio::test]
    async fn h2c_unknown_authority_returns_h2_404() {
        let registry = Arc::new(Registry::unlimited());
        let table = Arc::new(table_with(vec![]));
        let (visitor, task) = spawn_h2c_server(table, registry, Some(Duration::from_secs(3))).await;
        let (mut send_req, conn) = h2::client::handshake(visitor).await.expect("h2 握手");
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = Request::builder()
            .method(Method::GET)
            .uri("http://unknown.example.com/")
            .body(())
            .unwrap();
        let (resp_fut, _send) = send_req.send_request(req, true).unwrap();
        let resp = tokio::time::timeout(Duration::from_secs(5), resp_fut)
            .await
            .expect("等待 h2 响应超时")
            .expect("h2 响应失败");
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        let (body, _) = read_h2_body(resp.into_body()).await;
        assert!(String::from_utf8_lossy(&body).contains("找不到对应的 frp 代理"));
        let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
    }

    /// h2 请求 Basic Auth：与 HTTP/1.1 同一套 `handle_http` 鉴权（401 / 放行后转发）。
    #[tokio::test]
    async fn h2c_auth_uses_authorization_header() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-h2c-auth");
        let (up_srv, mut up_cli) = duplex(64 * 1024);
        client.submit_work(WorkItem::new(FrpConn::new(
            Box::pin(up_srv),
            WireVersion::V1,
        )));
        let mut route = route_of(&client, "web", "a.example.com", &["/"]);
        {
            let r = Arc::get_mut(&mut route).expect("唯一 Arc");
            r.http_user = "u".into();
            r.http_pwd = "p".into();
        }
        let table = Arc::new(table_with(vec![route]));
        let (visitor, task) = spawn_h2c_server(table, registry, Some(Duration::from_secs(3))).await;
        let (mut send_req, conn) = h2::client::handshake(visitor).await.expect("h2 握手");
        tokio::spawn(async move {
            let _ = conn.await;
        });

        // 无凭据 ⇒ 401 + WWW-Authenticate。
        let req = Request::builder()
            .method(Method::GET)
            .uri("http://a.example.com/")
            .body(())
            .unwrap();
        let (resp_fut, _s) = send_req.send_request(req, true).unwrap();
        let resp = tokio::time::timeout(Duration::from_secs(5), resp_fut)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
        assert!(resp.headers().get("www-authenticate").is_some());
        let (body, _) = read_h2_body(resp.into_body()).await;
        assert_eq!(body, b"Unauthorized\n");

        // 正确 Authorization ⇒ 鉴权通过并转发到上游（上游也应看到 Authorization）。
        let upstream = tokio::spawn(async move {
            let got = read_until(&mut up_cli, b"\r\n\r\n", "上游收到鉴权通过的请求").await;
            let text = String::from_utf8_lossy(&got).to_ascii_lowercase();
            assert!(
                text.contains("authorization: basic dtpw"),
                "上游应看到 Authorization：{text}"
            );
            up_cli
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nauth-ok")
                .await
                .unwrap();
        });
        let req = Request::builder()
            .method(Method::GET)
            .uri("http://a.example.com/")
            .header("authorization", "Basic dTpw")
            .body(())
            .unwrap();
        let (resp_fut, _s) = send_req.send_request(req, true).unwrap();
        let resp = tokio::time::timeout(Duration::from_secs(5), resp_fut)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "鉴权通过后应转发到上游");
        let (body, _) = read_h2_body(resp.into_body()).await;
        assert_eq!(body, b"auth-ok");
        upstream.await.expect("上游任务 panic");
        let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
    }

    /// 无 CL 的 h2 请求体 ⇒ 合成 chunked 转发；chunked 响应 + trailer 还原为
    /// h2 DATA + trailers。同时验证 h2 `cookie` 头合并（RFC 9113）。
    #[tokio::test]
    async fn h2c_streams_chunked_request_and_response_with_trailers() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-h2c-chunked");
        let (up_srv, mut up_cli) = duplex(64 * 1024);
        client.submit_work(WorkItem::new(FrpConn::new(
            Box::pin(up_srv),
            WireVersion::V1,
        )));
        let table = Arc::new(table_with(vec![route_of(
            &client,
            "web",
            "a.example.com",
            &["/"],
        )]));
        let (visitor, task) =
            spawn_h2c_server(table, registry, Some(Duration::from_secs(10))).await;
        let (mut send_req, conn) = h2::client::handshake(visitor).await.expect("h2 握手");
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let upstream = tokio::spawn(async move {
            // h2 请求头和合成 chunked body 很可能一次 read 就全部到达；直接等终止
            // 块，避免分两次 read 时第一批把 body 也读空、第二次等不到。
            let got = read_until(&mut up_cli, b"0\r\n\r\n", "上游收到完整 chunked 请求").await;
            let text = String::from_utf8_lossy(&got).to_ascii_lowercase();
            assert!(text.contains("post /echo http/1.1"), "{text}");
            assert!(text.contains("transfer-encoding: chunked"), "{text}");
            assert!(text.contains("cookie: a=1; b=2"), "cookie 应合并：{text}");
            assert!(
                !text.contains("connection:"),
                "h2 的 Connection 头不应出现在上游：{text}"
            );
            assert!(text.contains("hello "), "{text}");
            assert!(text.contains("world"), "{text}");
            up_cli
                .write_all(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nX-Backend: chunked\r\n\r\n\
                      5\r\nhello\r\n6\r\n world\r\n0\r\nX-Trailer: yes\r\n\r\n",
                )
                .await
                .unwrap();
        });

        let req = Request::builder()
            .method(Method::POST)
            .uri("http://a.example.com/echo")
            .header("cookie", "a=1")
            .header("cookie", "b=2")
            .body(())
            .unwrap();
        let (resp_fut, mut send) = send_req.send_request(req, false).unwrap();
        send.send_data(Bytes::from_static(b"hello "), false)
            .unwrap();
        send.send_data(Bytes::from_static(b"world"), true).unwrap();

        let resp = tokio::time::timeout(Duration::from_secs(10), resp_fut)
            .await
            .expect("等待 h2 响应超时")
            .expect("h2 响应失败");
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(
            resp.headers().get("transfer-encoding").is_none(),
            "h2 不应有 TE 头"
        );
        let (body, trailers) = read_h2_body(resp.into_body()).await;
        assert_eq!(body, b"hello world");
        let trailers = trailers.expect("应收到 h2 trailers");
        assert_eq!(trailers.get("x-trailer").unwrap(), "yes");
        upstream.await.expect("上游任务 panic");
        let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
    }

    /// 带 Content-Length 的 h2 请求：保留 CL 语义（上游看到 CL 与原始字节）。
    #[tokio::test]
    async fn h2c_content_length_request_keeps_fixed_framing() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-h2c-cl");
        let (up_srv, mut up_cli) = duplex(64 * 1024);
        client.submit_work(WorkItem::new(FrpConn::new(
            Box::pin(up_srv),
            WireVersion::V1,
        )));
        let table = Arc::new(table_with(vec![route_of(
            &client,
            "web",
            "a.example.com",
            &["/"],
        )]));
        let (visitor, task) = spawn_h2c_server(table, registry, Some(Duration::from_secs(5))).await;
        let (mut send_req, conn) = h2::client::handshake(visitor).await.expect("h2 握手");
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let upstream = tokio::spawn(async move {
            let got = read_until(&mut up_cli, b"12345", "上游收到 CL 请求体").await;
            let text = String::from_utf8_lossy(&got).to_ascii_lowercase();
            assert!(text.contains("content-length: 5"), "{text}");
            assert!(!text.contains("transfer-encoding: chunked"), "{text}");
            up_cli
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
        });

        let req = Request::builder()
            .method(Method::POST)
            .uri("http://a.example.com/echo")
            .header("content-length", "5")
            .body(())
            .unwrap();
        let (resp_fut, mut send) = send_req.send_request(req, false).unwrap();
        send.send_data(Bytes::from_static(b"12345"), true).unwrap();
        let resp = tokio::time::timeout(Duration::from_secs(5), resp_fut)
            .await
            .expect("等待 h2 响应超时")
            .expect("h2 响应失败");
        assert_eq!(resp.status(), StatusCode::OK);
        let (body, _) = read_h2_body(resp.into_body()).await;
        assert_eq!(body, b"ok");
        upstream.await.expect("上游任务 panic");
        let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
    }

    /// 回归（review2）：H2 客户端断开后，正在无限等上游响应头的 handler 必须被
    /// 取消；否则 `vhostHTTPTimeout=None` 时上游工作连接会一直开着。
    #[tokio::test]
    async fn h2c_connection_drop_cancels_handler_waiting_upstream_without_timeout() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-h2c-drop-upstream");
        let (up_srv, mut up_cli) = duplex(64 * 1024);
        client.submit_work(WorkItem::new(FrpConn::new(
            Box::pin(up_srv),
            WireVersion::V1,
        )));
        let table = Arc::new(table_with(vec![route_of(
            &client,
            "web",
            "a.example.com",
            &["/"],
        )]));
        // timeout=None：上游不回响应头时 handler 会无限等。
        let (visitor, task) = spawn_h2c_server(table, registry, None).await;
        let (mut send_req, conn) = h2::client::handshake(visitor).await.expect("h2 握手");
        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });

        let (head_tx, head_rx) = tokio::sync::oneshot::channel::<()>();
        let upstream = tokio::spawn(async move {
            let _ = read_until(&mut up_cli, b"\r\n\r\n", "上游收到请求头").await;
            let _ = head_tx.send(());
            let mut buf = [0u8; 64];
            tokio::time::timeout(Duration::from_secs(2), up_cli.read(&mut buf)).await
        });

        let req = Request::builder()
            .method(Method::GET)
            .uri("http://a.example.com/wait")
            .body(())
            .unwrap();
        let (resp_fut, send) = send_req.send_request(req, true).unwrap();
        tokio::time::timeout(Duration::from_secs(3), head_rx)
            .await
            .expect("上游未收到请求头")
            .unwrap();

        // 直接掐断整个 h2 连接（不是逐流 RST）：连接任务被 abort 后底层 duplex
        // 立即关闭；server 的 `conn.accept()` 返回 None。
        conn_task.abort();
        let _ = conn_task.await;
        drop(resp_fut);
        drop(send);
        drop(send_req);

        let eof = tokio::time::timeout(Duration::from_millis(800), upstream)
            .await
            .expect("客户端断开后 800ms 内上游仍未被关闭（handler 未被取消）")
            .expect("上游任务 panic");
        assert_upstream_closed(eof, "普通请求");
        let _ = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("h2c 连接任务未退出");
    }

    /// 回归（review2）：CONNECT 隧道在客户端断开后，handler + 隧道任务要一起
    /// 取消，不能让上游工作连接一直挂着。
    #[tokio::test]
    async fn h2c_connect_tunnel_cancels_on_client_disconnect() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-h2c-connect-drop");
        let (up_srv, mut up_cli) = duplex(64 * 1024);
        client.submit_work(WorkItem::new(FrpConn::new(
            Box::pin(up_srv),
            WireVersion::V1,
        )));
        let table = Arc::new(table_with(vec![route_of(
            &client,
            "web",
            "a.example.com",
            &["/"],
        )]));
        let (visitor, task) = spawn_h2c_server(table, registry, None).await;
        let (mut send_req, conn) = h2::client::handshake(visitor).await.expect("h2 握手");
        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });

        let (head_tx, head_rx) = tokio::sync::oneshot::channel::<()>();
        let upstream = tokio::spawn(async move {
            let got = read_until(&mut up_cli, b"\r\n\r\n", "上游收到 CONNECT").await;
            let text = String::from_utf8_lossy(&got).to_ascii_lowercase();
            assert!(text.contains("connect a.example.com:80 http/1.1"), "{text}");
            up_cli
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
            let _ = head_tx.send(());
            let mut buf = [0u8; 64];
            tokio::time::timeout(Duration::from_secs(2), up_cli.read(&mut buf)).await
        });

        // 保持 send 流不 END_STREAM，模拟一条真正开着的双向 CONNECT 隧道。
        let req = Request::builder()
            .method(Method::CONNECT)
            .uri("a.example.com:80")
            .body(())
            .unwrap();
        let (resp_fut, send) = send_req.send_request(req, false).unwrap();
        let resp = tokio::time::timeout(Duration::from_secs(5), resp_fut)
            .await
            .expect("等待 CONNECT 响应超时")
            .expect("CONNECT 响应失败");
        assert_eq!(resp.status(), StatusCode::OK);
        let body = resp.into_body();
        tokio::time::timeout(Duration::from_secs(3), head_rx)
            .await
            .expect("上游未收到 CONNECT")
            .unwrap();

        conn_task.abort();
        let _ = conn_task.await;
        drop(body);
        drop(send);
        drop(send_req);

        let eof = tokio::time::timeout(Duration::from_millis(800), upstream)
            .await
            .expect("客户端断开后 800ms 内 CONNECT 上游仍未被关闭")
            .expect("上游任务 panic");
        assert_upstream_closed(eof, "CONNECT 隧道");
        let _ = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("h2c 连接任务未退出");
    }

    /// 回归（review2）：RFC 8441 extended CONNECT（WebSocket）隧道在客户端断开后
    /// 也要取消 handler / 隧道泵，并关闭上游工作连接。
    #[tokio::test]
    async fn h2c_websocket_tunnel_cancels_on_client_disconnect() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-h2c-ws-drop");
        let (up_srv, mut up_cli) = duplex(64 * 1024);
        client.submit_work(WorkItem::new(FrpConn::new(
            Box::pin(up_srv),
            WireVersion::V1,
        )));
        let table = Arc::new(table_with(vec![route_of(
            &client,
            "web",
            "a.example.com",
            &["/"],
        )]));
        let (visitor, task) = spawn_h2c_server(table, registry, None).await;
        let (mut send_req, conn) = h2::client::handshake(visitor).await.expect("h2 握手");
        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });

        let (head_tx, head_rx) = tokio::sync::oneshot::channel::<()>();
        let upstream = tokio::spawn(async move {
            let got = read_until(&mut up_cli, b"\r\n\r\n", "上游收到 WS 升级请求").await;
            let text = String::from_utf8_lossy(&got).to_ascii_lowercase();
            assert!(text.contains("get /ws http/1.1"), "{text}");
            assert!(text.contains("upgrade: websocket"), "{text}");
            up_cli
                .write_all(
                    b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
                      Connection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n",
                )
                .await
                .unwrap();
            let _ = head_tx.send(());
            let mut buf = [0u8; 64];
            tokio::time::timeout(Duration::from_secs(2), up_cli.read(&mut buf)).await
        });

        let req = Request::builder()
            .method(Method::CONNECT)
            .uri("http://a.example.com/ws")
            .extension(h2::ext::Protocol::from("websocket"))
            .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
            .header("sec-websocket-version", "13")
            .body(())
            .unwrap();
        let (resp_fut, send) = send_req.send_request(req, false).unwrap();
        let resp = tokio::time::timeout(Duration::from_secs(5), resp_fut)
            .await
            .expect("等待 WS 响应超时")
            .expect("WS 响应失败");
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp.headers().get("sec-websocket-accept").is_some());
        let body = resp.into_body();
        tokio::time::timeout(Duration::from_secs(3), head_rx)
            .await
            .expect("上游未收到 WS 升级请求")
            .unwrap();

        conn_task.abort();
        let _ = conn_task.await;
        drop(body);
        drop(send);
        drop(send_req);

        let eof = tokio::time::timeout(Duration::from_millis(800), upstream)
            .await
            .expect("客户端断开后 800ms 内 WebSocket 上游仍未被关闭")
            .expect("上游任务 panic");
        assert_upstream_closed(eof, "WebSocket 隧道");
        let _ = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("h2c 连接任务未退出");
    }

    /// 回归（review2 延伸）：连接不断、只对单条流发 `RST_STREAM` 时，正在等
    /// 上游响应头的 handler 也必须被取消（否则会挂到 vhostHTTPTimeout / 永久）。
    #[tokio::test]
    async fn h2c_stream_reset_cancels_handler_waiting_upstream_without_timeout() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-h2c-rst-upstream");
        let (up_srv, mut up_cli) = duplex(64 * 1024);
        client.submit_work(WorkItem::new(FrpConn::new(
            Box::pin(up_srv),
            WireVersion::V1,
        )));
        let table = Arc::new(table_with(vec![route_of(
            &client,
            "web",
            "a.example.com",
            &["/"],
        )]));
        let (visitor, task) = spawn_h2c_server(table, registry, None).await;
        let (mut send_req, conn) = h2::client::handshake(visitor).await.expect("h2 握手");
        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });

        let (head_tx, head_rx) = tokio::sync::oneshot::channel::<()>();
        let upstream = tokio::spawn(async move {
            let _ = read_until(&mut up_cli, b"\r\n\r\n", "上游收到请求头").await;
            let _ = head_tx.send(());
            let mut buf = [0u8; 64];
            tokio::time::timeout(Duration::from_secs(2), up_cli.read(&mut buf)).await
        });

        let req = Request::builder()
            .method(Method::GET)
            .uri("http://a.example.com/wait")
            .body(())
            .unwrap();
        let (resp_fut, mut send) = send_req.send_request(req, true).unwrap();
        tokio::time::timeout(Duration::from_secs(3), head_rx)
            .await
            .expect("上游未收到请求头")
            .unwrap();

        // 连接保持打开，只重置这一条流。
        send.send_reset(h2::Reason::CANCEL);
        drop(resp_fut);

        let eof = tokio::time::timeout(Duration::from_millis(800), upstream)
            .await
            .expect("单流 RST_STREAM 后 800ms 内上游仍未被关闭（handler 未被取消）")
            .expect("上游任务 panic");
        assert_upstream_closed(eof, "RST_STREAM");

        conn_task.abort();
        let _ = conn_task.await;
        drop(send);
        drop(send_req);
        let _ = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("h2c 连接任务未退出");
    }

    /// 回归（review2 low）：`biased select` 里 `conn.accept()` 优先时，连续到达
    /// 的流会让 `join_next()` 分支饿死；每轮 select 前必须 `try_join_next` 排空
    /// 已完成任务，否则 JoinSet 在长连接上无限积压。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn h2c_continuous_stream_arrivals_do_not_starve_join_set_cleanup() {
        use std::sync::atomic::Ordering;
        H2C_MAX_JOINED_STREAMS.store(0, Ordering::Relaxed);
        let registry = Arc::new(Registry::unlimited());
        let table = Arc::new(table_with(vec![])); // 空路由表：404 立即完成，不占上游
        let (visitor, task) = spawn_h2c_server(table, registry, Some(Duration::from_secs(5))).await;
        let (mut send_req, conn) = h2::client::handshake(visitor).await.expect("h2 握手");
        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });

        // 一口气发出 64 条请求，让 server 的 accept 持续就绪。
        let mut responses = Vec::with_capacity(64);
        for _ in 0..64 {
            let req = Request::builder()
                .method(Method::GET)
                .uri("http://unknown.example.com/")
                .body(())
                .unwrap();
            let (resp_fut, _send) = send_req.send_request(req, true).unwrap();
            responses.push(resp_fut);
        }
        for resp_fut in responses {
            let resp = tokio::time::timeout(Duration::from_secs(5), resp_fut)
                .await
                .expect("等待 404 响应超时")
                .expect("h2 响应失败");
            assert_eq!(resp.status(), StatusCode::NOT_FOUND);
            let _ = read_h2_body(resp.into_body()).await;
        }

        let max_joined = H2C_MAX_JOINED_STREAMS.load(Ordering::Relaxed);
        assert!(
            max_joined < 32,
            "连续到达 64 条流时 JoinSet 积压到 {max_joined}（已完成任务未被及时回收）"
        );

        conn_task.abort();
        let _ = conn_task.await;
        drop(send_req);
        let _ = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("h2c 连接任务未退出");
    }

    /// 回归（r29 F5）：后端先发 103 Early Hints 后卡住，客户端此时对单条流发
    /// RST_STREAM；响应泵必须继续用 `SendResponse::poll_reset` 监听（1xx 不改变
    /// h2 stream 状态），取消等上游最终响应头的 handler，不能等到整条连接关闭
    /// 或 `vhostHTTPTimeout=None` 永久挂住。
    #[tokio::test]
    async fn h2c_rst_after_103_still_cancels_handler_waiting_upstream() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-h2c-103-rst");
        let (up_srv, mut up_cli) = duplex(64 * 1024);
        client.submit_work(WorkItem::new(FrpConn::new(
            Box::pin(up_srv),
            WireVersion::V1,
        )));
        let table = Arc::new(table_with(vec![route_of(
            &client,
            "web",
            "a.example.com",
            &["/"],
        )]));
        let (visitor, task) = spawn_h2c_server(table, registry, None).await;
        let (mut send_req, conn) = h2::client::handshake(visitor).await.expect("h2 握手");
        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });

        let upstream = tokio::spawn(async move {
            let _ = read_until(&mut up_cli, b"\r\n\r\n", "上游收到请求头").await;
            // 先发 103，然后故意不给最终响应头。
            up_cli
                .write_all(b"HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\n")
                .await
                .unwrap();
            let mut buf = [0u8; 64];
            tokio::time::timeout(Duration::from_secs(2), up_cli.read(&mut buf)).await
        });

        let req = Request::builder()
            .method(Method::GET)
            .uri("http://a.example.com/wait")
            .body(())
            .unwrap();
        let (resp_fut, mut send) = send_req.send_request(req, true).unwrap();
        let mut resp_fut = Box::pin(resp_fut);

        // 等客户端确实收到 103（1xx 之后才发 RST，正是 F5 的窗口）。
        let info = tokio::time::timeout(
            Duration::from_secs(5),
            std::future::poll_fn(|cx| resp_fut.as_mut().get_mut().poll_informational(cx)),
        )
        .await
        .expect("等待 103 信息响应超时")
        .expect("103 响应未到达")
        .expect("103 信息响应失败");
        assert_eq!(info.status().as_u16(), 103, "应收到 103 Early Hints");

        // 连接保持打开，只重置这一条流。
        send.send_reset(h2::Reason::CANCEL);
        drop(resp_fut);

        let eof = tokio::time::timeout(Duration::from_millis(800), upstream)
            .await
            .expect("103 后 RST_STREAM，800ms 内上游仍未被关闭（handler 未被取消）")
            .expect("上游任务 panic");
        assert_upstream_closed(eof, "103 后 RST_STREAM");

        conn_task.abort();
        let _ = conn_task.await;
        drop(send);
        drop(send_req);
        let _ = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("h2c 连接任务未退出");
    }

    /// 回归（r29 F7）：请求没有 `:authority`、只带 `Host: demo.example.com` 时，
    /// 按官方 Go h2 server 的行为用 Host 兜底路由（官方 200；旧实现回 404）。
    #[tokio::test]
    async fn h2c_host_header_fallback_when_authority_absent() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-h2c-host-fallback");
        let (up_srv, mut up_cli) = duplex(64 * 1024);
        client.submit_work(WorkItem::new(FrpConn::new(
            Box::pin(up_srv),
            WireVersion::V1,
        )));
        let table = Arc::new(table_with(vec![route_of(
            &client,
            "web",
            "demo.example.com",
            &["/"],
        )]));
        let (visitor, task) = spawn_h2c_server(table, registry, Some(Duration::from_secs(5))).await;
        let (mut send_req, conn) = h2::client::handshake(visitor).await.expect("h2 握手");
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let upstream = tokio::spawn(async move {
            let got = read_until(&mut up_cli, b"\r\n\r\n", "上游收到 Host 兜底请求").await;
            let text = String::from_utf8_lossy(&got).to_ascii_lowercase();
            assert!(text.contains("host: demo.example.com"), "{text}");
            up_cli
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
        });

        // 相对 URI：h2 client 不会生成 :authority，只发 Host 头。
        let req = Request::builder()
            .method(Method::GET)
            .uri("/")
            .header("host", "demo.example.com")
            .body(())
            .unwrap();
        let (resp_fut, _send) = send_req.send_request(req, true).unwrap();
        let resp = tokio::time::timeout(Duration::from_secs(5), resp_fut)
            .await
            .expect("等待 h2 响应超时")
            .expect("h2 响应失败");
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "无 :authority 时应按 Host 头路由（官方 200）"
        );
        let (body, _) = read_h2_body(resp.into_body()).await;
        assert_eq!(body, b"ok");
        upstream.await.expect("上游任务 panic");
        let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
    }

    /// Round 30：1xx 之后正常到最终响应头不能被 RST 监听改动破坏（F5 回归）。
    #[tokio::test]
    async fn h2c_103_then_200_final_still_forwards_normally() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-h2c-103-final");
        let (up_srv, mut up_cli) = duplex(64 * 1024);
        client.submit_work(WorkItem::new(FrpConn::new(
            Box::pin(up_srv),
            WireVersion::V1,
        )));
        let table = Arc::new(table_with(vec![route_of(
            &client,
            "web",
            "a.example.com",
            &["/"],
        )]));
        let (visitor, task) = spawn_h2c_server(table, registry, Some(Duration::from_secs(5))).await;
        let (mut send_req, conn) = h2::client::handshake(visitor).await.expect("h2 握手");
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let upstream = tokio::spawn(async move {
            let _ = read_until(&mut up_cli, b"\r\n\r\n", "上游收到 103→200 请求").await;
            up_cli
                .write_all(b"HTTP/1.1 103 Early Hints\r\nLink: </app.css>; rel=preload\r\n\r\n")
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
            up_cli
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
        });

        let req = Request::builder()
            .method(Method::GET)
            .uri("http://a.example.com/")
            .body(())
            .unwrap();
        let (resp_fut, _send) = send_req.send_request(req, true).unwrap();
        let mut resp_fut = Box::pin(resp_fut);
        let info = tokio::time::timeout(
            Duration::from_secs(5),
            std::future::poll_fn(|cx| resp_fut.as_mut().get_mut().poll_informational(cx)),
        )
        .await
        .expect("等待 103 超时")
        .expect("103 未到达")
        .expect("103 失败");
        assert_eq!(info.status().as_u16(), 103);
        let resp = tokio::time::timeout(Duration::from_secs(5), resp_fut)
            .await
            .expect("等待最终 200 超时")
            .expect("最终响应失败");
        assert_eq!(resp.status(), StatusCode::OK);
        let (body, _) = read_h2_body(resp.into_body()).await;
        assert_eq!(body, b"ok");
        upstream.await.expect("上游任务 panic");
        let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
    }

    /// Round 30：最终响应头已发、响应体还在等上游时客户端 RST，handler/上游
    /// 也必须被取消（F5 的 final 半场；SendStream::poll_reset 路径）。
    #[tokio::test]
    async fn h2c_rst_during_final_response_body_cancels_upstream() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-h2c-rst-final-body");
        let (up_srv, mut up_cli) = duplex(64 * 1024);
        client.submit_work(WorkItem::new(FrpConn::new(
            Box::pin(up_srv),
            WireVersion::V1,
        )));
        let table = Arc::new(table_with(vec![route_of(
            &client,
            "web",
            "a.example.com",
            &["/"],
        )]));
        let (visitor, task) = spawn_h2c_server(table, registry, None).await;
        let (mut send_req, conn) = h2::client::handshake(visitor).await.expect("h2 握手");
        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });

        let upstream = tokio::spawn(async move {
            let _ = read_until(&mut up_cli, b"\r\n\r\n", "上游收到流式响应请求").await;
            // 必须带 Content-Type：否则 handle_http 会按 Go 语义先 sniff 最多
            // 512 字节来决定 Content-Type（CL=100 时会等满 100 字节才写响应头），
            // 与本测试要验证的 h2c RST/定长流式转发无关。
            up_cli
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 100\r\n\r\n",
                )
                .await
                .unwrap();
            up_cli.write_all(b"a").await.unwrap();
            let mut buf = [0u8; 64];
            tokio::time::timeout(Duration::from_secs(2), up_cli.read(&mut buf)).await
        });

        let req = Request::builder()
            .method(Method::GET)
            .uri("http://a.example.com/stream")
            .body(())
            .unwrap();
        let (resp_fut, mut send) = send_req.send_request(req, true).unwrap();
        let resp = tokio::time::timeout(Duration::from_secs(5), resp_fut)
            .await
            .expect("等待响应头超时")
            .expect("响应头失败");
        assert_eq!(resp.status(), StatusCode::OK);
        let mut body = resp.into_body();
        let first = tokio::time::timeout(Duration::from_secs(5), body.data())
            .await
            .expect("等待首个 DATA 超时")
            .expect("DATA 流提前结束")
            .expect("DATA 错误");
        assert_eq!(&first[..], b"a");
        let _ = body.flow_control().release_capacity(first.len());

        // 最终响应头/首批 body 已到，上游还缺 99 字节 → 客户端 RST。
        send.send_reset(h2::Reason::CANCEL);
        drop(body);
        let eof = tokio::time::timeout(Duration::from_millis(800), upstream)
            .await
            .expect("最终响应体期间 RST，800ms 内上游仍未被关闭")
            .expect("上游任务 panic");
        assert_upstream_closed(eof, "最终响应体期间 RST");

        conn_task.abort();
        let _ = conn_task.await;
        drop(send);
        drop(send_req);
        let _ = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("h2c 连接任务未退出");
    }

    /// Round 30：客户端发 GOAWAY（last_stream_id=0, NO_ERROR）后，已建立的在途
    /// 流仍应完成响应（不能把 GOAWAY 当成连接关闭而立刻 abort 所有流）。
    #[tokio::test]
    async fn h2c_client_goaway_still_completes_inflight_stream() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-h2c-goaway-inflight");
        let (up_srv, mut up_cli) = duplex(64 * 1024);
        client.submit_work(WorkItem::new(FrpConn::new(
            Box::pin(up_srv),
            WireVersion::V1,
        )));
        let table = Arc::new(table_with(vec![route_of(
            &client,
            "web",
            "a.example.com",
            &["/"],
        )]));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, peer) = listener.accept().await.unwrap();
            let opts = VhostOpts::new(VhostKind::Http, false);
            handle_http_or_h2c(stream, peer, table, 0, opts, registry).await
        });
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        // tokio::net::TcpStream 没有 try_clone（1.54），经 std 克隆同一 socket
        // 用于从测试侧注入原始 GOAWAY 帧。
        let std_tcp = tcp.into_std().unwrap();
        let std_inject = std_tcp.try_clone().unwrap();
        let tcp = tokio::net::TcpStream::from_std(std_tcp).unwrap();
        let mut inject = tokio::net::TcpStream::from_std(std_inject).unwrap();
        let (mut send_req, conn) = h2::client::handshake(tcp).await.expect("h2 握手");
        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });

        let (head_tx, head_rx) = tokio::sync::oneshot::channel::<()>();
        let upstream = tokio::spawn(async move {
            let _ = read_until(&mut up_cli, b"\r\n\r\n", "上游收到 GOAWAY 测试请求").await;
            let _ = head_tx.send(());
            tokio::time::sleep(Duration::from_millis(250)).await;
            up_cli
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
        });

        let req = Request::builder()
            .method(Method::GET)
            .uri("http://a.example.com/")
            .body(())
            .unwrap();
        let (resp_fut, _send) = send_req.send_request(req, true).unwrap();
        tokio::time::timeout(Duration::from_secs(3), head_rx)
            .await
            .expect("上游未收到请求头")
            .unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        // GOAWAY: length=8, type=0x7, flags=0, stream=0; last_stream_id=0, NO_ERROR.
        let goaway: [u8; 17] = [0, 0, 8, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        inject.write_all(&goaway).await.unwrap();
        inject.flush().await.unwrap();

        let resp = tokio::time::timeout(Duration::from_secs(5), resp_fut)
            .await
            .expect("GOAWAY 后在途流等待响应超时")
            .expect("GOAWAY 后在途流应仍收到响应（不能当成连接关闭 abort）");
        assert_eq!(resp.status(), StatusCode::OK);
        let (body, _) = read_h2_body(resp.into_body()).await;
        assert_eq!(body, b"ok");
        upstream.await.expect("上游任务 panic");
        conn_task.abort();
        let _ = conn_task.await;
        let _ = tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .expect("h2c server 任务未退出");
    }
}
