//! HTTP 桥接插件：`http2http` / `http2https` / `https2http` / `https2https` / `tls2raw`。
//!
//! 官方 frp 这 5 个插件的实现（`pkg/plugin/client/http_common.go` 等）走的是
//! Go 标准库那套：把工作连接塞进一个假 listener，挂一个 `http.Server`，
//! 再用 `httputil.ReverseProxy` 转发。FrpX 没有现成的 HTTP 服务端框架，
//! 这里按同样的语义手写：**读一条请求 → 改写头 → 转发到上游 → 把响应搬回来**。
//!
//! # 五个插件的差别只有三个开关
//!
//! | 插件 | 入站 TLS | 出站 TLS | 备注 |
//! |---|---|---|---|
//! | `http2http`  | 否 | 否 | |
//! | `http2https` | 否 | 是 | 上游证书不校验（官方 `InsecureSkipVerify`） |
//! | `https2http` | 是 | 否 | frpc 侧终止 TLS；`crtPath` / `keyPath` 可留空（自签） |
//! | `https2https`| 是 | 是 | 同上 |
//! | `tls2raw`    | 是 | —  | **不解析 HTTP**，握手完直接裸对流拷 |
//!
//! 三个入站 TLS 插件对齐上游 `transport.NewServerTLSConfig`：`crtPath` /
//! `keyPath` **任一为空**（都空或只配一个）时忽略两个路径并自动生成自签名
//! 证书；两个都非空才读取 PEM。
//!
//! 注意 `https2*` 与 **https 代理**是两码事：https 代理在服务端只嗅探 SNI、
//! 不终止 TLS、证书由内网服务自己出；而 `https2http` 是 frpc 自己当 TLS 服务端，
//! 不配证书时由 frpc 自动生成一张自签证书。
//!
//! # 三条踩上去很难查的坑（都在下面代码里落实了）
//!
//! 1. **`X-Forwarded-*` 不能瞎补**。官方 `http2http` 是**删掉**它（Go 的
//!    `Rewrite` 语义：防伪造），`http2https` 是**原样透传**客户端那几行，
//!    只有 `https2*` 才调 `SetXForwarded()` 补上。而且它补的时候，
//!    `X-Forwarded-For` 追加的必须是**真实客户端 IP**（来自服务端下发的
//!    `StartWorkConn.src_addr`），不是工作连接的对端 —— 那是 frps 自己，
//!    填进去会让后端看到一屋子 `127.0.0.1`，按 IP 做的风控全部失效。
//! 2. **请求体没有"读到 EOF"这一说**（用 [`relay_request_body`]）。请求既没有
//!    `Content-Length` 也没有 chunked，就是没有体；当成读到 EOF 会死等客户端关连接，
//!    而客户端正等响应 —— 直接死锁。
//! 3. **响应没有框架信息时必须回 `Connection: close`**。否则客户端不知道响应体
//!    到哪结束，只能一直等。
//! 4. **收尾要发 `close_notify`**。`https2*` / `tls2raw` 是 frpc 自己当 TLS 服务端，
//!    处理完直接 drop 只发 FIN、不发 `close_notify`；严格一点的客户端会把它判成
//!    "连接被截断"。所以走 [`Bridge::run`]，无论成败都显式 `shutdown`。
//!
//! # 入站 HTTP/2（官方 v0.72.1 `enableHTTP2`）
//!
//! `https2http` / `https2https` 默认 ALPN 为 `["h2", "http/1.1"]`，协商到 `h2` 时
//! 走 [`Bridge::serve_h2`]（`h2` crate 直接处理帧；上游仍是 HTTP/1.1）。显式
//! `enableHTTP2 = false` 时 ALPN 只提供 `http/1.1`。这两个插件按官方
//! `httpsserver.withMisdirectedRequestCheck` 对 TLS SNI 与 Host 做规范化比较，
//! 不一致回 `421 Misdirected Request`。

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use bytes::Bytes;
use h2::server::SendResponse;
use h2::{RecvStream, SendStream};
use http::{HeaderName, HeaderValue, Response, StatusCode};
use nfrp_common::frp::stream::{BoxStream, PrefixedStream};
use nfrp_common::frp::tls::{client_config, server_config, server_config_from_pem};
use nfrp_common::http_relay::{
    body_length, connection_tokens, has_no_body, is_chunked, relay_body, relay_gzip_body,
    relay_request_body, strip_hop_by_hop, validate_request_framing, validate_response_framing,
    wants_keep_alive, wants_upgrade, GzipDecoder, HeadParts, HttpIo, HOP_BY_HOP,
};
use nfrp_common::util;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tracing::{debug, warn};

use crate::plugin::Ctx;

/// 连接上游 / 与上游做 TLS 握手的超时。
///
/// 原先这两个 `await` 都没有
/// 时限 —— 上游 accept 后保持沉默时，`https2https` 会**永久**卡在上游 TLS
/// 握手上（实测：后端收了 216B ClientHello 后再无动静，frpc 侧 ESTABLISHED
/// 永不释放，每轮访问留一条、无上界）。
///
/// 注意：**"等响应头"阶段故意不加超时** —— 长轮询 / SSE / WebSocket 的上游
/// 合法地可能几分钟才出第一个字节，人为上限会伤到正常业务；那一段的收尾由
/// `wait_upstream` 盯着访问侧负责（访问方撤离 → 立刻放弃）。
#[cfg(not(test))]
const UPSTREAM_DIAL_TIMEOUT: Duration = Duration::from_secs(10);
/// 测试用较小值：比生产的 10 秒短，又能给并行满载时的 DNS 解析 / Happy
/// Eyeballs 回退（错峰 250ms）留足余量 —— 旧值 800ms 在机器忙时会把正常
/// 拨号误判成「连接上游超时」，表现为自定 DNS 用例偶发失败、重跑即过。
/// 超时机制本身照样走同一段代码。
#[cfg(test)]
const UPSTREAM_DIAL_TIMEOUT: Duration = Duration::from_secs(5);

/// Go `http.Server` 对重复 Host 头的 400 响应（official v0.72.1 实测原样）。
const TOO_MANY_HOSTS_RESPONSE: &[u8] =
    b"HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n400 Bad Request";

// ---- 入站 HTTP/2 资源上限 ----
//
// 与 `server/src/vhost/h2c.rs` 的 h2c 路径保持一致（Go net/http http2 默认值
// 量级）：最多 250 条并发流、64 KiB 请求头列表、1 MiB 流级 / 8 MiB 连接级
// 初始窗口；握手 10 秒超时。裸 `h2::server::handshake` 默认流数无上限、头部
// 列表上限 16 MiB，公网访客可以靠大量 stream / 巨大头部把插件内存吃干。
const H2_MAX_CONCURRENT_STREAMS: u32 = 250;
const H2_MAX_HEADER_LIST_SIZE: u32 = 64 * 1024;
const H2_INITIAL_WINDOW_SIZE: u32 = 1 << 20;
const H2_INITIAL_CONNECTION_WINDOW_SIZE: u32 = 8 << 20;
/// 请求体泵失败（例如上游提前 413 后关闭写端）时，再给响应泵的有界收尾时间：
/// 上游已经写出的 413 必须还能转发给客户端，而不是被上传错误直接 reset。
const H2_UPLOAD_ERROR_RESPONSE_GRACE: Duration = Duration::from_secs(2);
/// 带请求体的 stream 在开始搬运 body 之前，先给「只读请求头就回 413/401」的
/// 上游一个很短的提前响应窗口。否则上游可能在未读 body 时立刻 close：
/// Windows 会发 RST，连已经写出的 413 都可能被对端丢掉（高负载并行时实测）。
const H2_EARLY_RESPONSE_WINDOW: Duration = Duration::from_millis(10);
#[cfg(not(test))]
const H2_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
#[cfg(test)]
const H2_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(2);

/// 5 个桥接插件共用的实现。
#[derive(Clone)]
pub struct Bridge {
    /// 入站是否终止 TLS。`Some` 表示 `https2http` / `https2https` / `tls2raw`。
    in_tls: Option<Arc<rustls::ServerConfig>>,
    /// 出站是否走 TLS（`http2https` / `https2https`）。
    out_tls: bool,
    /// `tls2raw`：入站 TLS 终止后不做 HTTP 解析，直接对拷。
    raw: bool,
    /// 上游地址（官方 `plugin.localAddr`）。
    local_addr: String,
    /// 回源时改写的 `Host`；留空 = 透传客户端原值（与官方一致）。
    host_rewrite: String,
    /// 回源时额外设置/覆盖的请求头（官方 `requestHeaders.set`）。
    extra_headers: BTreeMap<String, String>,
    /// 是否按官方的 `SetXForwarded` 补 `X-Forwarded-*`（只有 `https2*` 会）。
    set_x_forwarded: bool,
    /// 官方 `https2http` / `https2https` 的 `enableHTTP2`（默认 true）。
    ///
    /// true：入站 TLS 的 ALPN 提供 `["h2", "http/1.1"]`，协商到 `h2` 时走
    /// [`Bridge::serve_h2`]；false：只提供 `["http/1.1"]`（与官方清空
    /// `TLSNextProto` 的结果一致）。
    enable_http2: bool,
}

/// 插件通用配置：从 `ProxyConfig` 里取，构造时校验一次。
pub struct BridgeConfig {
    pub local_addr: String,
    pub host_rewrite: String,
    pub extra_headers: BTreeMap<String, String>,
    pub crt_path: String,
    pub key_path: String,
    /// `https2http` / `https2https` 的 `enableHTTP2`（`None` 按默认 true 处理）。
    pub enable_http2: bool,
}

/// 入站 TLS 握手后的协商结果：SNI 用于 421 Misdirected Request 检查，
/// ALPN 用于判断是否进入 HTTP/2。
#[derive(Clone, Default)]
struct TlsMeta {
    sni: Option<String>,
    alpn_h2: bool,
}

/// 入站 HTTP/2 请求体的三种形态。
#[derive(Clone, Copy, Debug)]
enum H2BodyKind {
    None,
    Fixed(usize),
    Chunked,
}

/// 出站（上游）响应的三种体形态；`UntilEof` 用于 HTTP/1.0 风格无框架响应。
#[derive(Clone, Copy, Debug)]
enum H2ResponseBody {
    None,
    Fixed(usize),
    Chunked,
    UntilEof,
}

impl Bridge {
    /// `http2http`：明文进、明文出。
    pub fn http2http(c: BridgeConfig) -> Result<Self> {
        Ok(Self::plain(c, false, false))
    }

    /// `http2https`：明文进、TLS 出。
    pub fn http2https(c: BridgeConfig) -> Result<Self> {
        Ok(Self::plain(c, false, true))
    }

    /// `https2http`：TLS 进（本端终止）、明文出。
    pub fn https2http(c: BridgeConfig) -> Result<Self> {
        let tls = load_inbound_tls("https2http", &c)?;
        Ok(Self {
            in_tls: Some(tls),
            ..Self::plain(c, true, false)
        })
    }

    /// `https2https`：TLS 进、TLS 出。
    pub fn https2https(c: BridgeConfig) -> Result<Self> {
        let tls = load_inbound_tls("https2https", &c)?;
        Ok(Self {
            in_tls: Some(tls),
            ..Self::plain(c, true, true)
        })
    }

    /// `tls2raw`：TLS 进，握手完把**明文**原样交给上游（不解析 HTTP）。
    pub fn tls2raw(c: BridgeConfig) -> Result<Self> {
        let tls = load_inbound_tls("tls2raw", &c)?;
        Ok(Self {
            in_tls: Some(tls),
            raw: true,
            set_x_forwarded: false,
            ..Self::plain(c, true, false)
        })
    }

    fn plain(c: BridgeConfig, x_forwarded: bool, out_tls: bool) -> Self {
        let enable_http2 = c.enable_http2;
        Self {
            in_tls: None,
            out_tls,
            raw: false,
            local_addr: c.local_addr,
            host_rewrite: c.host_rewrite,
            extra_headers: c.extra_headers,
            set_x_forwarded: x_forwarded,
            enable_http2,
        }
    }

    /// 仅测试用：取得复用的入站 TLS 配置，用来断言缓存命中的是同一个 `Arc`。
    #[cfg(test)]
    pub(crate) fn inbound_tls(&self) -> Option<&Arc<rustls::ServerConfig>> {
        self.in_tls.as_ref()
    }

    /// 跑一条工作连接。
    pub async fn serve(self, stream: BoxStream, leftover: Vec<u8>, ctx: &Ctx<'_>) -> Result<()> {
        if self.local_addr.trim().is_empty() {
            bail!("插件必须配置 localAddr（要转发的上游地址）");
        }
        // 握手时可能已经把紧随其后的数据读进了缓冲区（`leftover`）：
        // 对 `https2*` / `tls2raw` 来说那是 TLS ClientHello 的开头，
        // 丢了握手必然失败；对 `http2*` 来说是 HTTP 请求的开头。
        // 所以统一**先塞回去**，再决定要不要终止 TLS。
        let stream: BoxStream = if leftover.is_empty() {
            stream
        } else {
            Box::pin(PrefixedStream::new(leftover, stream))
        };
        match self.in_tls.clone() {
            None => self.run(stream, None, ctx).await,
            Some(cfg) => {
                let accepted = tokio::time::timeout(
                    Duration::from_secs(60),
                    TlsAcceptor::from(cfg).accept(stream),
                )
                .await
                .map_err(|_| anyhow!("入站 TLS 握手超时（60 秒）"))?
                .with_context(|| {
                    format!(
                        "代理 [{}] 的入站 TLS 握手失败（客户端是不是没按 TLS 连？）",
                        ctx.proxy_name
                    )
                })?;
                let (_, conn) = accepted.get_ref();
                let tls = TlsMeta {
                    sni: conn.server_name().map(str::to_string),
                    alpn_h2: conn.alpn_protocol() == Some(&b"h2"[..]),
                };
                self.run(accepted, Some(tls), ctx).await
            }
        }
    }

    /// 跑一条"底层已经就绪"的连接（TLS 已终止，或本来就没有 TLS），收尾补优雅关闭。
    ///
    /// **收尾必须显式 `shutdown`**：`https2*` / `tls2raw` 是 frpc 自己当 TLS 服务端，
    /// 处理完直接 drop 掉 rustls 流只会发一个 FIN —— **close_notify 永远发不出去**。
    /// 严格一点的客户端（rustls、Go、node 的 undici）会把这种"没有 close_notify 的
    /// EOF"判成连接被截断，报 `peer closed connection without sending TLS close_notify`；
    /// 用户看到的就是"这个 https 代理时好时坏"。官方 frpc 走 Go 的 `http.Server` +
    /// `tls.Conn`，`Close()` 是带 close_notify 的，行为必须对齐。
    async fn run<S>(self, mut stream: S, tls: Option<TlsMeta>, ctx: &Ctx<'_>) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + 'static,
    {
        let sni = tls.as_ref().and_then(|t| t.sni.clone());
        let use_h2 = self.enable_http2 && tls.as_ref().is_some_and(|t| t.alpn_h2);
        let r = if self.raw {
            self.serve_raw(&mut stream, ctx).await
        } else if use_h2 {
            self.serve_h2(&mut stream, sni.as_deref(), ctx).await
        } else {
            self.serve_http(&mut stream, sni.as_deref(), ctx).await
        };
        // 失败也要关：让对端拿到明确的结束信号，而不是一条半截连接。
        let _ = stream.shutdown().await;
        r
    }

    /// 等一个"上游侧"的步骤完成，同时盯着访问侧是否撤离。
    ///
    /// 返回 `Ok(None)` = 访问侧读到 EOF/出错（访问方走了，别再替它等）；
    /// 返回 `Ok(Some(t))` = 步骤正常完成；步骤自身的错误照常 `Err` 上抛。
    ///
    /// 上游 accept 后保持沉默时，
    /// 原实现只读上游、不感知访问侧 —— 访问方连上来、把请求发完就撤离
    /// （TCP FIN + TLS close_notify）也会被无视，插件替一个已经离开的访问者
    /// 继续等，上游连接**永不释放**；任何能访问该 `remote_port` 的人都可以
    /// "连接 → 发请求 → 撤离"反复放大（每轮留 1 条 ESTABLISHED，上游永久
    /// 沉默则无上界）。官方 frpc 基于 Go `http.Server` —— 客户端连接关闭会
    /// 取消请求上下文、中止上游请求；这里对齐该语义。
    ///
    /// 访问侧在此期间读到的字节由 `HttpIo::watch_closed` 存入缓冲，不会丢
    /// （管道化的下一条请求照常处理）；被 `select!` 取消的那支是取消安全的。
    ///
    /// 这里修好了此前记录的那个 Linux 竞态
    ///
    /// 实测：同一测试在 Linux 上 10 次跑出 **5 通过 / 5 次超时**，
    /// 超时表现为"插件收到连接却从未把请求转给上游"。根因是 `watch_closed`
    /// 用 `read(&mut chunk)` 读进局部数组，被 `select!` 取消时那批字节消失，
    /// 丢的正是请求体开头。
    ///
    /// 两次失败尝试的共同点：都在"每一次 `select!` 都有一路立刻就绪"上翻车
    /// ⇒ 100% CPU 忙等（云端 4 进程各烧 20 分钟 CPU）。
    ///
    /// 现在的写法（两处一起改）：
    /// 1. `HttpIo::watch_closed` 内部走 `read_buf` 写进 `self.buf`，取消不丢字节；
    /// 2. **本函数在进 `select!` 之前**先看 `io.available()`：缓冲里已有数据就
    ///    直接 `fut.await`，根本不再进 `select!`。
    ///
    /// 于是 `select!` 的两路都只会在真正"没事可做"时挂起 —— 没有一路是
    /// 永远就绪的。回归测试：`wait_upstream_不许忙等`（数 poll 次数，不是看时间）。
    ///
    /// 影响面：仅 Linux 上 `http2*` / `https2*` 插件的端到端用例会间歇失败；
    /// Windows 上 21/21 稳定通过。
    async fn wait_upstream<T, S>(
        io: &mut HttpIo<&mut S>,
        fut: impl std::future::Future<Output = Result<T>>,
    ) -> Result<Option<T>>
    where
        S: AsyncRead + Unpin,
    {
        let mut fut = std::pin::pin!(fut);
        loop {
            tokio::select! {
                r = &mut fut => return Ok(Some(r?)),
                n = io.fill() => {
                    if n? == 0 {
                        return Ok(None);
                    }
                    if io.available() > 32 * 1024 * 1024 {
                        bail!("等待上游响应时客户端缓冲超过 32 MiB");
                    }
                    // 读到的字节安全留在 io.buf；继续等上游或 EOF，不会忙等
                    // （fill 直接 read_buf，缓冲区已有数据也不会立即返回）。
                }
            }
        }
    }

    /// `tls2raw`：TLS 已经终止，剩下的是明文裸字节，直接和上游对拷。
    async fn serve_raw<S>(&self, stream: &mut S, ctx: &Ctx<'_>) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + 'static,
    {
        let mut up = self.dial_upstream(ctx.dns_server).await?;
        // 官方 `TLS2RawPlugin.Handle`：TLS 握手完成、拨通 localAddr 之后，先写
        // `connInfo.ProxyProtocolHeader`，再开始对拷。和 `unix_domain_socket`
        // 一样，PROXY 头写向**本地上游**这一侧。
        if let Some(head) = ctx.proxy_header.as_deref() {
            up.write_all(head)
                .await
                .context("向 tls2raw 上游写 PROXY 头失败")?;
            debug!(
                proxy = %ctx.proxy_name,
                bytes = head.len(),
                "已向 tls2raw 上游发送 PROXY 协议头"
            );
        }
        debug!(proxy = %ctx.proxy_name, upstream = %self.local_addr, "tls2raw：TLS 已终止，开始裸对流拷");
        util::relay_between(stream, &mut up).await?;
        Ok(())
    }

    /// 读一条请求 → 改写 → 转发 → 把响应搬回来，直到任一端要求关闭。
    async fn serve_http<S>(&self, stream: &mut S, sni: Option<&str>, ctx: &Ctx<'_>) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + 'static,
    {
        let mut io: HttpIo<&mut S> = HttpIo::new(stream);
        loop {
            let Some(lines) = tokio::time::timeout(Duration::from_secs(60), io.read_head())
                .await
                .context("等待 HTTP 请求头超时")??
            else {
                // 对端干净地关了连接
                return Ok(());
            };
            let mut req = HeadParts::parse(&lines)?;
            // Go `http.Server`：一个请求里出现多个 `Host` 头（origin-form /
            // absolute-form 都一样）→ 400 "too many Host headers"；此前 421
            // 检查只看第一个 Host，第二个 Host 仍会被原样转发给上游。
            if req.count("host") > 1 {
                debug!(proxy = %ctx.proxy_name, "请求带重复 Host 头，回 400");
                io.stream.write_all(TOO_MANY_HOSTS_RESPONSE).await?;
                io.stream.flush().await?;
                return Ok(());
            }
            // 官方 `httpsserver.withMisdirectedRequestCheck`：TLS SNI 与 Host
            // 规范化后不一致 → 421 Misdirected Request（空正文）。`tls2raw` 不走
            // 这里；明文 `http2*` 的 sni 是 None，也不检查。SNI 为空（客户端没发）
            // 时与 Go 一样放行。
            if let Some(sni) = sni {
                // 官方 `r.Host`：绝对形式请求目标的 authority 优先，否则 Host 头。
                // 只看 Host 头会被 `GET http://evil.example/hello` 绕过 421 检查。
                let effective_host = effective_request_host(&req);
                if !host_matches_sni(sni, effective_host) {
                    debug!(
                        proxy = %ctx.proxy_name,
                        %sni,
                        host = %effective_host,
                        "TLS SNI 与 Host 不一致，回 421 Misdirected Request"
                    );
                    io.stream
                        .write_all(
                            b"HTTP/1.1 421 Misdirected Request\r\n\
                              Content-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await?;
                    io.stream.flush().await?;
                    return Ok(());
                }
            }
            let client_keep = wants_keep_alive(&req);
            let client_http_1_0 = req
                .start_token(2)
                .is_some_and(|v| v.eq_ignore_ascii_case("HTTP/1.0"));
            let method_is_head = req
                .start_token(0)
                .is_some_and(|v| v.eq_ignore_ascii_case("HEAD"));
            let upgrading = wants_upgrade(&req);
            // 官方 `httputil.ReverseProxy` 的默认 Transport 自动协商 gzip：
            // 客户端未发 Accept-Encoding、没有 Range、且不是 HEAD 时，Transport
            // 给上游加 `Accept-Encoding: gzip`，并只在“自己加的那次”透明解压。
            // 插件级 requestHeaders 在 Transport 之前应用，若它设置了 AE 就不加。
            let auto_gzip = !method_is_head
                && req
                    .get("accept-encoding")
                    .map(str::trim)
                    .unwrap_or("")
                    .is_empty()
                && req.get("range").map(str::trim).unwrap_or("").is_empty()
                && !self.extra_headers.keys().any(|k| {
                    k.eq_ignore_ascii_case("accept-encoding") || k.eq_ignore_ascii_case("range")
                });
            if auto_gzip {
                req.set("Accept-Encoding", "gzip");
            }

            // **请求侧 framing 校验**。
            //
            // 服务端 `vhost.rs` 早就做了这三项（TE+CL 并存 / 重复 CL /
            // 不支持的 TE），而客户端这条路径**一项都没有** ——
            // "同一语义写了两遍、只加固了一遍"的典型。
            //
            // 危害：`relay_request_body` 用的是弱判据 `body_length()`
            // （此前的 H2 已经把它判定为不够用：只取第一个同名头、
            // 垃圾值静默变 None）⇒ 客户端与上游对"请求体到哪结束"的认知可能
            // 不一致 ⇒ **请求走私**。
            //
            // ⚠️ 可利用性前提（如实说明，不夸大）：服务端**不解析** plugin 路径的
            //    HTTP（plugin 类型走 TCP 透传），所以服务端不会替这里把关；
            //   但要触发它，本机用户得**主动**配 `plugin = "http_proxy"` 之类。
            //   定级因此是 Medium 而非 High。
            if let Err(e) = nfrp_common::http_relay::validate_request_framing(&req) {
                debug!(proxy = %ctx.proxy_name, "请求 framing 非法，按走私风险直接拒绝：{e}");
                let body = format!("{e}\n");
                io.stream
                    .write_all(
                        format!(
                            "HTTP/1.1 400 Bad Request\r\n\
                             Content-Type: text/plain; charset=utf-8\r\n\
                             Content-Length: {}\r\n\
                             Connection: close\r\n\r\n{body}",
                            body.len()
                        )
                        .as_bytes(),
                    )
                    .await?;
                io.stream.flush().await?;
                return Ok(());
            }

            // 客户端在等 100-continue 才肯发请求体。上游那边我们不做中间态转发
            // （那要处理"响应先于请求体"的重排序），直接自己回一个 100 ——
            // 这是各家代理的通行做法，语义上也说得通：我们确实继续了。
            if req
                .get("expect")
                .is_some_and(|v| v.eq_ignore_ascii_case("100-continue"))
            {
                io.stream
                    .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                    .await?;
                io.stream.flush().await?;
                req.remove("expect");
            }

            let head = self.rewrite_request(&mut req, ctx, upgrading);
            // 连上游、等上游响应这两段
            //   都**同时盯着访问侧**（见 `wait_upstream` 的说明）——上游悬挂时
            //   访问方撤离，插件必须立刻收尾，而不是替已经离开的访问者继续等。
            let Some(up) = Self::wait_upstream(&mut io, self.dial_upstream(ctx.dns_server)).await?
            else {
                debug!(proxy = %ctx.proxy_name, "访问方已撤离，放弃连接上游");
                return Ok(());
            };
            let mut up = HttpIo::new(up);
            up.stream.write_all(&head).await?;
            relay_request_body(&mut io, &mut up.stream, &req).await?;
            up.stream.flush().await?;

            let mut resp = loop {
                let Some(resp_head) = Self::wait_upstream(&mut io, up.read_head()).await? else {
                    debug!(
                        proxy = %ctx.proxy_name,
                        "访问方已撤离，释放上游连接（不再替它等响应）"
                    );
                    return Ok(());
                };
                let Some(resp_lines) = resp_head else {
                    bail!("上游 {} 在返回任何响应之前就关闭了连接", self.local_addr);
                };
                let mut r = HeadParts::parse(&resp_lines)?;

                // **上游响应 framing 校验**（Round 23 client-plugins-web finding2）。
                //
                // 服务端 `vhost/http.rs` 早就用 `validate_response_framing` 拒绝
                // 重复 CL / CL+TE / 不支持的 TE；客户端桥接此前只校验了请求侧，
                // 解析完响应头就把上游的 framing 原样透传。而 FrpX 自己按
                // `body_length()`（只取第一个 CL）或 `is_chunked` 读正文 ——
                // 访客与 FrpX 对响应边界的理解可能不同 ⇒ 响应走私 / 连接去同步。
                //
                // 必须**在写这份响应头之前**校验（也在剥逐跳头之前，否则
                // `Connection` 点名的头已经被剥掉，判据看到的不是原始报头）。
                // 失败关闭：回 502 + Connection: close，与 server 路径一致。
                // （1xx/204/304 本来就没有正文，helper 会放行。）
                if let Err(why) = nfrp_common::http_relay::validate_response_framing(&r) {
                    debug!(
                        proxy = %ctx.proxy_name,
                        "上游响应 framing 非法，拒绝转发并回 502：{why}"
                    );
                    let body = format!("上游返回的响应报头不合法（framing 走私风险）：{why}\n");
                    io.stream
                        .write_all(
                            format!(
                                "HTTP/1.1 502 Bad Gateway\r\n\
                                 Content-Type: text/plain; charset=utf-8\r\n\
                                 Content-Length: {}\r\n\
                                 Connection: close\r\n\r\n{body}",
                                body.len()
                            )
                            .as_bytes(),
                        )
                        .await?;
                    io.stream.flush().await?;
                    return Ok(());
                }

                let code = r.start_token(1).unwrap_or("");
                // 1xx 中间响应（103 Early Hints / 102 Processing）不是最终
                // 响应：转发给客户端后继续等同一上游的下一份响应头。
                //
                // Round 24 common-http-runtime 观测：此前这里直接
                // `write_all(&r.to_bytes())`，绕过了下面的 `strip_hop_by_hop`
                // —— 上游 1xx 上的 `Connection: close, X-Hop`、点名的 `X-Hop`、
                // 以及 1xx 不允许出现的 `Content-Length` / `Transfer-Encoding`
                // 全都原样泄漏给访客（server vhost 的 1xx 路径已剥）。
                // 与 server 路径 / RFC 9110 §15.2 / Go 的 `excludedHeadersNoBody`
                // 对齐：1xx 无正文，先剥逐跳头，再删这两个 framing 头。
                // （101 是协议切换的**最终**响应，走下面正常响应路径。）
                if code.starts_with('1') && code != "101" {
                    nfrp_common::http_relay::strip_hop_by_hop(&mut r);
                    r.remove("content-length");
                    r.remove("transfer-encoding");
                    io.stream.write_all(&r.to_bytes()).await?;
                    io.stream.flush().await?;
                    continue;
                }
                break r;
            };
            let cl_values: Vec<String> = resp
                .get_all("content-length")
                .iter()
                .map(|s| s.to_string())
                .collect();
            // 新 common 的 `strip_hop_by_hop` 会按 Go `fixLength` 口径规范化
            // framing（chunked 时删 CL、相同重复 CL 合并、无正文状态删 CL/TE）。
            // 在剥头之前先记下原始语义，后面只补回被 `Connection` 点名剥掉的
            // framing 头，不能把规范化结果又加回去。
            let response_is_chunked = is_chunked(&resp);
            let response_no_body = has_no_body(&resp);
            let response_len = body_length(&resp);

            // 升级（WebSocket 之类）：101 之后这条连接就是**裸字节**，
            // 不再是 HTTP 了，后面只需双向对拷。
            let switched = upgrading && resp.start_token(1) == Some("101");
            let gzip_ce = auto_gzip
                && !switched
                && !response_no_body
                // 与 Go Transport `hasBody := method != HEAD && ContentLength != 0`
                // 对齐：CL0 / 204 / 304 不解压、保留 CE/CL（空 gzip 流会解码失败）。
                && response_len != Some(0)
                && resp
                    .get("content-encoding")
                    .is_some_and(|v| v.trim().eq_ignore_ascii_case("gzip"));
            let gzip_decode = gzip_ce && !method_is_head && !response_no_body && !switched;
            let upgrade_value = resp.get("upgrade").map(str::to_string);

            // 响应既没有 Content-Length、也不是 chunked、也不是 1xx/204/304 时，
            // 只能靠关连接来表示"体到这儿结束"。必须**在写响应头之前**告诉客户端。
            //
            // HEAD 的响应没有正文（即使上游回了 `Content-Length: N`，那描述的是
            // 对应 GET 的正文长度，不是本次要发送的字节数）。Go 的 `ReverseProxy`
            // / `Transport` 也按方法丢弃 HEAD 的正文；把它当普通响应读会等不到
            // 字节（上游没发）并破坏同一条 keep-alive 连接上的下一条响应。
            let framed = method_is_head
                || response_no_body
                || response_is_chunked
                || body_length(&resp).is_some()
                || switched
                || gzip_decode;
            // 访客侧的 keep-alive 只看**访客自己**还想不想复用、以及这条响应
            // 的边界能不能界定，**不看上游响应里的 `Connection`**。
            //
            // 上游那条连接是我们自己用 `Connection: close` 新拨的（见
            // `rewrite_request`），每条请求用完即弃；Go `net/http`、nginx 等
            // 合规后端会照请求回 `Connection: close`。那个 close 只描述**上游
            // 那一跳**，不代表访客也要关。原先的
            // `keep = client_keep && wants_keep_alive(&resp) && framed` 把回显的
            // close 当成访客的意愿，于是每条响应都回 `Connection: close` 并退出
            // 循环，同一访客连接上的第二条请求直接 EOF（官方 frpc 不会）。
            // 自动解压后没有 CL：HTTP/1.1 用 chunked（可保持 keep-alive）；
            // HTTP/1.0 不能 chunked，只能关闭连接定界。
            let gzip_out_chunked = gzip_decode && !client_http_1_0;
            let keep = client_keep && framed && (!gzip_decode || gzip_out_chunked);
            let server_http_1_0 = resp
                .start_token(0)
                .is_some_and(|v| v.eq_ignore_ascii_case("HTTP/1.0"));

            // **响应侧剥逐跳头**。
            //
            // 原先这里只在两个分支里分别 `set("Connection","close")` /
            // `remove("connection")` —— **只处理了 `Connection` 这一个头**。
            // 而 `Connection: keep-alive, X-Secret` 里点名的字段、
            // 以及 `Upgrade` / `Keep-Alive` / `Proxy-*` 等常驻逐跳头
            // 全都**原样泄漏给公网访客**（已实测复现）。
            //
            // 服务端 `vhost.rs` 的响应侧早就用 `HOP_BY_HOP + connection_tokens`
            // 全量剥过了 —— 这又是"两条路径只加固了一条"。
            //
            // 顺序：**先剥、再写我们自己的 `Connection`**（否则刚写的会被剥掉）。
            nfrp_common::http_relay::strip_hop_by_hop(&mut resp);
            if gzip_ce {
                // Go Transport 自己加了 AE 并拿到 CE:gzip 时删掉 CE/CL。
                resp.remove("content-encoding");
                resp.remove("content-length");
            }
            if !response_no_body {
                if gzip_decode {
                    resp.remove("content-length");
                    resp.remove("transfer-encoding");
                    if gzip_out_chunked {
                        resp.set("Transfer-Encoding", "chunked");
                    }
                } else if response_is_chunked {
                    if resp.count("transfer-encoding") == 0 {
                        resp.set("Transfer-Encoding", "chunked");
                    }
                    resp.remove("content-length");
                } else if resp.count("content-length") == 0 && !gzip_ce {
                    if let Some(v) = cl_values.first() {
                        resp.set("Content-Length", v);
                    }
                }
            }
            if switched {
                resp.set("Connection", "Upgrade");
                if let Some(v) = &upgrade_value {
                    resp.set("Upgrade", v);
                }
            } else if !keep {
                resp.set("Connection", "close");
            } else if client_http_1_0 || server_http_1_0 {
                // HTTP/1.0 默认短连接：要复用得显式回 `Connection: keep-alive`
                // （官方 Go `http.Server` 在 1.0 keep-alive 请求上正是这么回的）。
                // 上游若是 1.0 响应，原样转给 1.1 访客时也按 1.0 的规则补上，
                // 否则访客会按 1.0 的默认语义把连接关掉。
                resp.set("Connection", "keep-alive");
            }

            io.stream.write_all(&resp.to_bytes()).await?;
            io.stream.flush().await?;

            if switched {
                debug!(proxy = %ctx.proxy_name, "协议升级成功，转入裸流对拷");
                let early_client = io.take_buffered();
                if !early_client.is_empty() {
                    up.stream.write_all(&early_client).await?;
                }
                let early_upstream = up.take_buffered();
                if !early_upstream.is_empty() {
                    io.stream.write_all(&early_upstream).await?;
                }
                io.stream.flush().await?;
                // `io.stream` 本身是 `&mut S`；传 `&mut io.stream` 会让 A = &mut S
                // （带局部借用的引用，不满足 relay_between 的 'static 类型探测界）。
                // 重借一层拿到 A = S 即可（S: 'static）。
                util::relay_between(&mut *io.stream, &mut up.stream).await?;
                return Ok(());
            }

            if !method_is_head {
                if gzip_decode {
                    relay_gzip_body(
                        &mut up,
                        &mut io.stream,
                        response_is_chunked,
                        response_len,
                        gzip_out_chunked,
                    )
                    .await?;
                } else {
                    relay_body(&mut up, &mut io.stream, &resp).await?;
                }
                io.stream.flush().await?;
            }

            if !keep {
                return Ok(());
            }
        }
    }

    /// 官方 `https2http` / `https2https` 在 ALPN 协商为 `h2` 时的入站路径。
    ///
    /// 入站用 `h2` 直接处理 HTTP/2 帧；每个 stream 在独立任务里复用手写
    /// HTTP/1.1 上游转发逻辑（官方 `httputil.ReverseProxy` 对明文 / 带自定义
    /// `TLSClientConfig` 的 Transport 也是向源站发 HTTP/1.1，不协商上游 h2）。
    /// 所以 `enableHTTP2` 只影响 frpc 这一侧的入站协议。
    async fn serve_h2<S>(&self, stream: &mut S, sni: Option<&str>, ctx: &Ctx<'_>) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + 'static,
    {
        let mut builder = h2::server::Builder::new();
        builder
            .max_concurrent_streams(H2_MAX_CONCURRENT_STREAMS)
            .max_header_list_size(H2_MAX_HEADER_LIST_SIZE)
            .initial_window_size(H2_INITIAL_WINDOW_SIZE)
            .initial_connection_window_size(H2_INITIAL_CONNECTION_WINDOW_SIZE);
        let mut conn = tokio::time::timeout(H2_HANDSHAKE_TIMEOUT, builder.handshake(stream))
            .await
            .map_err(|_| anyhow!("HTTP/2 入站握手超时（{H2_HANDSHAKE_TIMEOUT:?}）"))?
            .context("HTTP/2 入站握手失败（ALPN 已协商 h2）")?;
        // h2 的 `Connection` 必须持续被 poll，所有 stream 的收发才会推进；
        // 这里用 accept 循环轮询它，每个 request 交给独立任务（支持多路复用 /
        // 并发 stream，gRPC 这类长连接必需）。
        let mut tasks: tokio::task::JoinSet<()> = tokio::task::JoinSet::new();
        // `max_concurrent_streams` 是发给对端的 SETTINGS；对不守规矩、超额发流
        // 的客户端再用信号量兜底：最多 250 个 stream 任务同时进入上游转发，
        // 多余的排队等待（仍由 accept 循环继续 poll 连接）。避免任务/上游连接
        // 无界增长。
        let stream_permits = Arc::new(tokio::sync::Semaphore::new(
            H2_MAX_CONCURRENT_STREAMS as usize,
        ));
        loop {
            tokio::select! {
                joined = tasks.join_next(), if !tasks.is_empty() => {
                    if let Some(Err(e)) = joined {
                        if e.is_panic() {
                            debug!(proxy = %ctx.proxy_name, "HTTP/2 stream 任务 panic：{e}");
                        }
                    }
                }
                accepted = conn.accept() => {
                    match accepted {
                        Some(Ok((req, respond))) => {
                            let bridge = self.clone();
                            let proxy_name = ctx.proxy_name.to_string();
                            let src = ctx.src;
                            let dns_server = ctx.dns_server.to_string();
                            let sni = sni.map(str::to_string);
                            let permits = stream_permits.clone();
                            tasks.spawn(async move {
                                let Ok(_permit) = permits.acquire_owned().await else {
                                    return;
                                };
                                let ctx = Ctx {
                                    proxy_name: &proxy_name,
                                    src,
                                    dns_server: &dns_server,
                                    proxy_header: None,
                                };
                                if let Err(e) =
                                    bridge.serve_h2_request(req, respond, sni.as_deref(), &ctx).await
                                {
                                    log_failure(ctx.proxy_name, &e);
                                }
                            });
                        }
                        Some(Err(e)) => {
                            debug!(proxy = %ctx.proxy_name, "HTTP/2 连接错误：{e}");
                            break;
                        }
                        None => break,
                    }
                }
            }
        }
        // 连接已关闭（对端 GOAWAY / EOF）；`JoinSet` 被 drop 时 abort 尚未结束的
        // stream 任务并释放各自的上游连接，避免悬挂上游把任务永久留下。
        Ok(())
    }

    /// 处理一条 HTTP/2 stream：SNI/Host 检查 → 转成 HTTP/1.1 上游请求 →
    /// 把上游 HTTP/1.1 响应转回 HTTP/2 的 HEADERS / DATA / trailers。
    async fn serve_h2_request(
        &self,
        req: http::Request<RecvStream>,
        mut respond: SendResponse<Bytes>,
        sni: Option<&str>,
        ctx: &Ctx<'_>,
    ) -> Result<()> {
        let (parts, mut recv) = req.into_parts();
        let method = parts.method.as_str().to_string();
        let target = parts
            .uri
            .path_and_query()
            .map(|pq| pq.as_str().to_string())
            .unwrap_or_else(|| "/".to_string());
        let authority = parts
            .uri
            .authority()
            .map(|a| a.as_str().to_string())
            .filter(|a| !a.is_empty());
        let host_header = parts
            .headers
            .get(http::header::HOST)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        let mut headers: Vec<(String, String)> = Vec::with_capacity(parts.headers.len() + 1);
        for (name, value) in parts.headers.iter() {
            if name == http::header::HOST {
                continue;
            }
            headers.push((
                name.as_str().to_string(),
                String::from_utf8_lossy(value.as_bytes()).into_owned(),
            ));
        }
        // Go 的 HTTP/2 服务端把 `:authority` 映射成 `r.Host`（没有时才看 `Host`
        // 头）；转发给上游时它表现为一个普通 `Host` 头。
        if let Some(a) = authority {
            headers.push(("Host".to_string(), a));
        } else if let Some(h) = host_header {
            headers.push(("Host".to_string(), h));
        }
        let mut req = HeadParts {
            // 上游这一跳是 HTTP/1.1。
            start_line: format!("{method} {target} HTTP/1.1"),
            headers,
        };

        // 与 H1 路径相同的 421 Misdirected Request 检查。
        if let Some(sni) = sni {
            if !host_matches_sni(sni, req.get("host").unwrap_or("")) {
                debug!(
                    proxy = %ctx.proxy_name,
                    %sni,
                    host = ?req.get("host"),
                    "TLS SNI 与 Host 不一致，回 421 Misdirected Request"
                );
                return send_h2_421(&mut respond).await;
            }
        }

        // RFC 9113：HTTP/2 不用 `Transfer-Encoding` 分帧；它只描述这一跳的
        // chunked 编码，不能原样带到 HTTP/1.1 上游。请求体边界由 Content-Length
        // 或「没有 CL 且 END_STREAM 未置位 → 上游 chunked」决定。
        req.remove("transfer-encoding");
        if let Err(why) = validate_request_framing(&req) {
            debug!(proxy = %ctx.proxy_name, "HTTP/2 请求 framing 非法，回 400：{why}");
            return send_h2_error(&mut respond, StatusCode::BAD_REQUEST, &format!("{why}\n")).await;
        }
        let body_kind = if let Some(n) = body_length(&req) {
            if n == 0 {
                H2BodyKind::None
            } else {
                H2BodyKind::Fixed(n)
            }
        } else if recv.is_end_stream() {
            H2BodyKind::None
        } else {
            H2BodyKind::Chunked
        };
        if matches!(body_kind, H2BodyKind::Chunked) {
            // 与 Go Transport 对未知长度请求体的行为一致：发给 HTTP/1.1 上游时
            // 用 chunked（H2 的 DATA 帧本身没有 Content-Length）。
            req.set("Transfer-Encoding", "chunked");
        }

        // HTTP/2 的 Expect: 100-continue：立刻回 100（Go 的 http2 服务端在
        // handler 读 body 时也会发 100），再把 Expect 从上游请求里摘掉。
        if req
            .get("expect")
            .is_some_and(|v| v.eq_ignore_ascii_case("100-continue"))
        {
            let info = Response::builder().status(StatusCode::CONTINUE).body(())?;
            respond.send_informational(info)?;
            req.remove("expect");
        }

        // Upgrade / Connection 在 HTTP/2 里不是标准机制：按普通请求转发。
        let auto_gzip = !method.eq_ignore_ascii_case("HEAD")
            && req
                .get("accept-encoding")
                .map(str::trim)
                .unwrap_or("")
                .is_empty()
            && req.get("range").map(str::trim).unwrap_or("").is_empty()
            && !self.extra_headers.keys().any(|k| {
                k.eq_ignore_ascii_case("accept-encoding") || k.eq_ignore_ascii_case("range")
            });
        if auto_gzip {
            req.set("Accept-Encoding", "gzip");
        }
        let head = self.rewrite_request(&mut req, ctx, false);
        let up = match self.dial_upstream(ctx.dns_server).await {
            Ok(up) => up,
            Err(e) => {
                // 与 Go ReverseProxy 一致：上游拨号失败回 502，而不是只 reset stream。
                let _ = send_h2_error(&mut respond, StatusCode::BAD_GATEWAY, "Bad Gateway\n").await;
                return Err(e);
            }
        };
        // 把上游拆成读 / 写两半：请求体泵与响应泵必须并发。
        //   * 上游提前回 413 / 401（或 200 全双工 gRPC 响应）时，不能等客户端
        //     把整个请求体送完才去读响应；
        //   * 用 `select!` 同时推进两半：响应完成（含提前拒绝）立即丢掉请求体
        //     泵并半关闭上游写端；请求体先送完则继续等响应。
        let (read_half, mut write_half) = tokio::io::split(up);
        write_half.write_all(&head).await?;
        write_half.flush().await?;
        let mut up_read = HttpIo::new(read_half);
        {
            let upload = relay_h2_request_body(&mut recv, &mut write_half, body_kind);
            tokio::pin!(upload);
            let response = self.serve_h2_response(
                &mut up_read,
                &mut respond,
                method == "HEAD",
                auto_gzip,
                ctx,
            );
            tokio::pin!(response);
            let mut early_done = false;
            if !matches!(body_kind, H2BodyKind::None) {
                // 极短的提前响应窗口：让「读完请求头就回 413/401」的上游在
                // 我们灌入大量 body 之前完成响应，避免上游带未读 body close
                // 发 RST 把响应冲掉。窗口内响应未完整结束时继续下面的并发 select。
                if let Ok(r) = tokio::time::timeout(H2_EARLY_RESPONSE_WINDOW, &mut response).await {
                    r?;
                    early_done = true;
                }
            }
            if !early_done {
                tokio::select! {
                // 响应先就绪时优先采用（含上游提前 413 / 401）；防止两端同时
                // 就绪时随机选中 upload 而把已经拿到的响应拖住。
                biased;
                r = &mut response => {
                    // 响应已结束（包括上游提前 413 / 401）：立刻丢掉 upload future，
                    // 不再等待客户端把剩余的请求体送完。
                    r?;
                }
                upload_result = &mut upload => {
                    match upload_result {
                        Ok(()) => {
                            // 请求体送完了：继续等完整响应（响应也可能已在并发中流出）。
                            response.await?;
                        }
                        Err(upload_err) => {
                            debug!(
                                proxy = %ctx.proxy_name,
                                "HTTP/2 请求体转发失败（继续尝试转发上游响应）：{upload_err:#}"
                            );
                            // 上传失败（常见于上游提前响应后关闭/停止读取写端）：
                            // 不能直接 `r?` 丢掉 response future —— 上游可能已经
                            // 写出 413 / 401。给响应一个有界转发机会；能完整转发
                            // 则以响应为准，否则才上抛上传错误。
                            match tokio::time::timeout(
                                H2_UPLOAD_ERROR_RESPONSE_GRACE,
                                &mut response,
                            )
                            .await
                            {
                                Ok(r) => {
                                    if let Err(e) = &r {
                                        debug!(
                                            proxy = %ctx.proxy_name,
                                            "上传失败后转发上游响应失败：{e:#}"
                                        );
                                    }
                                    r?;
                                }
                                Err(_) => {
                                    debug!(
                                        proxy = %ctx.proxy_name,
                                        "上传失败后等待上游响应超时（{:?}），上抛上传错误",
                                        H2_UPLOAD_ERROR_RESPONSE_GRACE
                                    );
                                    return Err(upload_err);
                                }
                            }
                        }
                    }
                }
                }
            }
        }
        // 提前响应时半关闭上游写端（FIN / TLS close_notify），告诉上游不再有
        // 更多请求体；正常路径此时 upload 已经完成。
        let _ = write_half.shutdown().await;
        Ok(())
    }

    /// 读取上游 HTTP/1.1 响应并转发为 h2；由 [`Self::serve_h2_request`] 与请求体
    /// 泵并发执行（因此上游可以在请求体尚未结束时提前响应或流式全双工响应）。
    async fn serve_h2_response<S>(
        &self,
        up: &mut HttpIo<S>,
        respond: &mut SendResponse<Bytes>,
        method_is_head: bool,
        auto_gzip: bool,
        ctx: &Ctx<'_>,
    ) -> Result<()>
    where
        S: AsyncRead + Unpin,
    {
        let mut resp = loop {
            // 等上游响应时同时盯着这个 h2 stream 是否被客户端 RST_STREAM 取消；
            // 客户端撤离后立刻释放上游连接，不必替它等到上游返回（对齐 H1 路径
            // 的 `wait_upstream` 取消语义，也避免悬挂上游留下任务）。
            let resp_lines = {
                let mut reset = std::pin::pin!(std::future::poll_fn(|cx| respond.poll_reset(cx)));
                tokio::select! {
                    lines = up.read_head() => match lines {
                        Ok(v) => v,
                        Err(e) => {
                            debug!(proxy = %ctx.proxy_name, "等待上游响应失败：{e:#}");
                            return Err(e);
                        }
                    },
                    reset = &mut reset => {
                        match reset {
                            Ok(reason) => {
                                debug!(
                                    proxy = %ctx.proxy_name,
                                    ?reason,
                                    "HTTP/2 stream 被客户端重置，释放上游连接"
                                );
                                return Ok(());
                            }
                            Err(e) => return Err(e.into()),
                        }
                    }
                }
            };
            let Some(resp_lines) = resp_lines else {
                bail!("上游 {} 在返回任何响应之前就关闭了连接", self.local_addr);
            };
            let mut r = HeadParts::parse(&resp_lines)?;
            if let Err(why) = validate_response_framing(&r) {
                debug!(
                    proxy = %ctx.proxy_name,
                    "上游响应 framing 非法，拒绝转发并回 502：{why}"
                );
                let body = format!("上游返回的响应报头不合法（framing 走私风险）：{why}\n");
                let _ = send_h2_error(respond, StatusCode::BAD_GATEWAY, &body).await;
                return Ok(());
            }
            let code = r.start_token(1).unwrap_or("");
            if code.starts_with('1') && code != "101" {
                // 103 Early Hints / 102 Processing 等中间响应：作为 informational
                // HEADERS 发给客户端，继续等同一上游的最终响应。
                strip_hop_by_hop(&mut r);
                r.remove("content-length");
                r.remove("transfer-encoding");
                let info = h2_response_from_head(&r)?;
                respond.send_informational(info)?;
                continue;
            }
            break r;
        };

        let code = resp.start_token(1).unwrap_or("").to_string();
        // HTTP/2 不支持 101 之后的裸字节隧道；把它当无正文的最终响应转给客户端。
        let switched = code == "101";
        let cl_values: Vec<String> = resp
            .get_all("content-length")
            .iter()
            .map(|s| s.to_string())
            .collect();
        let trailer_declaration = resp.get("trailer").map(str::to_string);
        // `strip_hop_by_hop` 会剥掉 `Transfer-Encoding` 之前的 framing 判定必须
        // 用原始头；先把 chunked 状态记下来，否则会被误当成 UntilEof 把
        // chunked 线格式原样塞进 DATA 帧。
        let response_is_chunked = is_chunked(&resp);
        let response_no_body = has_no_body(&resp);
        let response_len = body_length(&resp);
        let gzip_ce = auto_gzip
            && !switched
            && !response_no_body
            // Go Transport 的 `hasBody := method != HEAD && ContentLength != 0`：
            // CL0 / 204 / 304 保留 CE/CL，不尝试解码空 gzip。
            && response_len != Some(0)
            && resp
                .get("content-encoding")
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("gzip"));
        let gzip_decode = gzip_ce && !method_is_head && !switched && !response_no_body;
        // 自动解压前的原始 framing 决定如何从上游读压缩字节，必须在删 CL 前算好。
        let upstream_body_kind = if method_is_head || switched || response_no_body {
            H2ResponseBody::None
        } else if response_is_chunked {
            H2ResponseBody::Chunked
        } else if let Some(n) = response_len {
            if n == 0 {
                H2ResponseBody::None
            } else {
                H2ResponseBody::Fixed(n)
            }
        } else {
            H2ResponseBody::UntilEof
        };
        strip_hop_by_hop(&mut resp);
        // H2 帧自己分帧，不转发 `Transfer-Encoding: chunked`。
        resp.remove("transfer-encoding");
        if gzip_ce {
            // 与 Go Transport 一致：自己加的 AE 换来的 gzip 响应删 CE/CL。
            resp.remove("content-encoding");
            resp.remove("content-length");
        }
        // go 口径：chunked 时 CL 已被规范化删除（不能为 H2 加回去）；无正文状态
        // 没有 CL/TE。只有普通定长响应被 `Connection` 点名剥掉 CL 时才补回。
        if !response_no_body
            && !response_is_chunked
            && !gzip_ce
            && resp.count("content-length") == 0
        {
            if let Some(v) = cl_values.first() {
                resp.headers.push(("Content-Length".to_string(), v.clone()));
            }
        }
        // 官方 H2 响应保留上游的 `Trailer` 声明（Go 的 ReverseProxy 也会把
        // resp.Trailer 的 key 重新声明出来）；这样 gRPC 客户端才知道要读 trailers。
        if let Some(t) = trailer_declaration {
            if resp.get("trailer").is_none() {
                resp.headers.push(("Trailer".to_string(), t));
            }
        }

        let body_kind = upstream_body_kind;
        let mut response = h2_response_from_head(&resp)?;
        if switched {
            // HTTP/2 不能把 101 当作最终状态（RFC 9113 §15.2 / Go h2 行为）。
            // 与 h2c 的 `build_101_response` 同样映射成 200；Upgrade / Connection
            // 已在 `strip_hop_by_hop` 剥掉。本桥接不支持 101 之后的裸字节隧道，
            // 因此以无正文的 200 END_STREAM 结束该 stream。
            *response.status_mut() = StatusCode::OK;
        }
        let end_now = matches!(body_kind, H2ResponseBody::None);
        let mut send = respond.send_response(response, end_now)?;
        if !end_now {
            if gzip_decode {
                relay_h2_gzip_response_body(up, &mut send, body_kind).await?;
            } else {
                relay_h2_response_body(up, &mut send, body_kind).await?;
            }
        }
        Ok(())
    }

    /// 连上游：明文或 TLS（不校验证书，对齐官方的 `InsecureSkipVerify: true`）。
    ///
    /// 连接与**上游 TLS 握手**都套
    /// `UPSTREAM_DIAL_TIMEOUT` —— 悬挂的上游不能把插件永久卡在这里（访问侧
    /// 撤离的即时收尾另由 `wait_upstream` 负责，两道防线互补）。
    async fn dial_upstream(&self, dns_server: &str) -> Result<BoxStream> {
        let upstream = self.local_addr.trim();
        // 与内网目标转发同一条拨号路径：`dnsServer` 感知的全答案解析
        // + 多地址 Happy Eyeballs（首地址黑洞时 250ms 内试下一个）。
        let (_, tcp) = tokio::time::timeout(
            UPSTREAM_DIAL_TIMEOUT,
            crate::dial::connect_resolved(upstream, dns_server, None),
        )
        .await
        .map_err(|_| {
            anyhow!(
                "连接上游 {} 超时（{:?}）—— 对端不可达或未响应",
                self.local_addr,
                UPSTREAM_DIAL_TIMEOUT
            )
        })?
        .with_context(|| {
            format!(
                "连接上游 {} 失败（localAddr 配错了？或 dnsServer 解析失败）",
                self.local_addr
            )
        })?;
        tcp.set_nodelay(true).ok();
        if !self.out_tls {
            return Ok(Box::pin(tcp));
        }
        let host = host_part(&self.local_addr);
        // 与 OIDC / 控制连接共用同一套 ServerName 规则：剥 IPv6 方括号与 `%zone`
        // （scoped IPv6 的 `%` 不是 DNS 名的一部分），并兼容 `idp.123` 这类
        // 末段全数字的合法 DNS 名。
        let name = nfrp_common::httpc::tls_server_name(host)
            .map_err(|e| anyhow!("上游地址 {host} 不能用作 TLS 名字：{e}"))?;
        let conn = tokio::time::timeout(
            UPSTREAM_DIAL_TIMEOUT,
            TlsConnector::from(client_config()?).connect(name, tcp),
        )
        .await
        .map_err(|_| {
            anyhow!(
                "与上游 {} 做 TLS 握手超时（{:?}）—— 对端 accept 后没有完成握手",
                self.local_addr,
                UPSTREAM_DIAL_TIMEOUT
            )
        })?
        .with_context(|| format!("与上游 {} 做 TLS 握手失败", self.local_addr))?;
        Ok(Box::pin(conn))
    }

    /// 把客户端发来的请求改写成"发给上游"的样子，返回序列化后的头字节。
    fn rewrite_request(&self, req: &mut HeadParts, ctx: &Ctx<'_>, upgrading: bool) -> Vec<u8> {
        // Go 的 `r.Host`：绝对形式请求目标的 authority 优先，否则 Host 头。
        // 必须在把请求行改写成 origin-form **之前**取，否则绝对形式信息已丢失。
        let effective_host = effective_request_host(req).to_string();
        let had_absolute_target =
            absolute_target_authority(req.start_token(1).unwrap_or("")).is_some();
        // ---- 1. 请求行：绝对形式 → 原始形式 ----
        // 代理可能按 `GET http://host/path HTTP/1.1` 的绝对形式发过来，
        // 但转发给上游（一个普通源站）必须还原成 `GET /path HTTP/1.1`。
        if let Some(target) = req.start_token(1).map(str::to_string) {
            if let Some(path) = origin_form(&target) {
                let method = req.start_token(0).unwrap_or("GET").to_string();
                let ver = req.start_token(2).unwrap_or("HTTP/1.1").to_string();
                req.start_line = format!("{method} {path} {ver}");
            }
        }

        // ---- 2. X-Forwarded-* ----
        // 先按官方 `httputil.ReverseProxy` 的 `Rewrite` 语义处理：设了 Rewrite
        // 就会先删掉这三个头（防客户端伪造）。
        let client_ip = ctx.src.map(|s| s.ip().to_string());
        if self.set_x_forwarded {
            // https2*：保留客户端传来的 X-Forwarded-For 作为 `prior`，
            // 再把真实客户端 IP 追加进去；Host / Proto 由我们重建。
            let prior: Vec<String> = req
                .get("x-forwarded-for")
                .map(|v| v.split(',').map(|s| s.trim().to_string()).collect())
                .unwrap_or_default();
            match client_ip {
                Some(ip) => {
                    let mut chain = prior;
                    chain.push(ip);
                    req.set("X-Forwarded-For", &chain.join(", "));
                }
                None => req.remove("x-forwarded-for"),
            }
            req.set("X-Forwarded-Host", &effective_host);
            req.set("X-Forwarded-Proto", "https");
        } else if self.in_tls.is_some() {
            // 理论上到不了（https2* 都走上面那个分支），留个兜底免得以后加插件时漏掉。
            req.set("X-Forwarded-Proto", "https");
        } else if self.out_tls {
            // http2https：官方是**原样透传**客户端那几行，不做增删。
        } else {
            // http2http：官方不补，等于删掉。
            //
            // **补上 `Forwarded`**。
            //
            // # 归因校正（我先前的理解与 E 组的说法都过于笼统）
            //
            // E 组报的是"只剥离 3 个 `X-Forwarded-*`，另外 9 个客户端 IP 头原样透传"。
            // 我去查了**本机权威副本** `tmp/frp-0.71.0/pkg/plugin/client/http_common.go:36-51`，
            // 发现官方 `rewriteHTTPPluginRequest` **自己一个头都没删**：
            //
            // ```go
            // func rewriteHTTPPluginRequest(req *http.Request, scheme string, localAddr string, ...) {
            //     req.URL.Scheme = scheme
            //     req.URL.Host = localAddr
            //     if hostHeaderRewrite != "" { req.Host = hostHeaderRewrite }
            //     for k, v := range requestHeaders.Set { req.Header.Set(k, v) }
            // }
            // ```
            //
            // 真正删头的是 Go 的 `httputil.ReverseProxy` —— 它在**调用 `Rewrite` 之前**
            // 就把这些头从 `Out` 移掉了。Go 官方文档原文（pkg.go.dev/net/http/httputil）：
            //
            // > The **Forwarded, X-Forwarded, X-Forwarded-Host, and X-Forwarded-Proto**
            // > headers are removed from the outbound request before Rewrite is called.
            //
            // ⇒ **官方删的是 4 个，不是 3 个**，FrpX 漏的**只有 `Forwarded`**。
            //
            // # 实测（`tmp/audit7/e_independent/repro_e3_forwarded.py`，6/6）
            //
            // 上游实际收到（其余全被正确删除）：
            // ```text
            // forwarded            ← ❌ 未删除（与官方不一致）
            // x-forwarded-for      ← ✅ 已删除
            // x-forwarded-host     ← ✅ 已删除
            // x-forwarded-proto    ← ✅ 已删除
            // ```
            //
            // # 为什么**只**补这一个（不补那 8 个）
            //
            // `X-Real-IP` / `X-Client-IP` / `X-Originating-IP` / `X-Remote-IP` /
            // `X-Remote-Addr` / `True-Client-IP` / `CF-Connecting-IP` / `X-ProxyUser-Ip`
            // —— 这 8 个**官方也不删**（它们不在 Go 的那份清单里）。
            // 删它们会**偏离官方语义**：用户的后端/中间件可能正依赖这些头，
            // 而官方 frp 会把它们透传过去。**那是"修得过头"** ——
            // 已经因为"修得过头把合法的也拒了"返工过一次，不再犯。
            //
            // ⇒ 判据是"**与官方一致**"，而不是"我觉得该删哪些"。
            req.remove("forwarded");
            req.remove("x-forwarded-for");
            req.remove("x-forwarded-host");
            req.remove("x-forwarded-proto");
        }

        // ---- 3. 逐跳头 ----
        // 升级请求要留着 `Connection` / `Upgrade`，否则上游不会给我们 101。
        let extra = connection_tokens(req);
        let drop_it = |k: &str| {
            HOP_BY_HOP.iter().any(|h| h.eq_ignore_ascii_case(k))
                || extra.iter().any(|t| t.eq_ignore_ascii_case(k))
        };
        if !upgrading {
            req.headers.retain(|(k, _)| !drop_it(k));
            // 进出的 `Connection` 语义由我们自己决定：这是一条**全新的**上游连接，
            // 不复用，所以告诉上游可以关（响应边界因此更明确）。
            req.set("Connection", "close");
        }

        // ---- 4. Host 与自定义头 ----
        if !self.host_rewrite.trim().is_empty() {
            req.set("Host", self.host_rewrite.trim());
        } else if had_absolute_target && !effective_host.is_empty() {
            // 官方 `r.Host` 来自绝对形式 URI 的 authority：即使客户端另带了
            // 不一致的 Host 头，转发给上游的也应是 URI authority。
            req.set("Host", &effective_host);
        }
        for (k, v) in &self.extra_headers {
            req.set(k, v);
        }

        let _ = ctx;
        req.to_bytes()
    }
}

/// 把 HTTP/1.1 响应头转成 h2 的 `http::Response<()>`（正文另发 DATA 帧）。
fn h2_response_from_head(parts: &HeadParts) -> Result<Response<()>> {
    let code = parts
        .start_token(1)
        .and_then(|s| s.parse::<u16>().ok())
        .context("HTTP 状态码非法")?;
    let status = StatusCode::from_u16(code).context("HTTP 状态码越界")?;
    let mut response = Response::builder().status(status).body(())?;
    for (k, v) in &parts.headers {
        let name =
            HeaderName::from_bytes(k.as_bytes()).with_context(|| format!("响应头名非法：{k:?}"))?;
        let value = HeaderValue::from_str(v).with_context(|| format!("响应头值非法：{v:?}"))?;
        response.headers_mut().append(name, value);
    }
    Ok(response)
}

/// 421 Misdirected Request：与官方 `w.WriteHeader(421)` 一样空正文、`content-length: 0`。
async fn send_h2_421(respond: &mut SendResponse<Bytes>) -> Result<()> {
    let response = Response::builder()
        .status(StatusCode::MISDIRECTED_REQUEST)
        .header("content-length", "0")
        .body(())?;
    respond.send_response(response, true)?;
    Ok(())
}

/// h2 流上的纯文本错误响应（400 / 502）。把完整正文发完并置 END_STREAM。
async fn send_h2_error(
    respond: &mut SendResponse<Bytes>,
    status: StatusCode,
    body: &str,
) -> Result<()> {
    let response = Response::builder()
        .status(status)
        .header("content-type", "text/plain; charset=utf-8")
        .header("content-length", body.len().to_string())
        .body(())?;
    if body.is_empty() {
        respond.send_response(response, true)?;
        return Ok(());
    }
    let mut send = respond.send_response(response, false)?;
    send_h2_chunk(&mut send, Bytes::copy_from_slice(body.as_bytes()), true).await?;
    Ok(())
}

/// 按 h2 的流控窗口发送一个 DATA chunk；容量不足时等 `poll_capacity`。
///
/// 不能直接用 `send_data` 无脑流式写：按 h2 文档，未 reserve 的缓冲是无界的，
/// 大响应 / 慢客户端会把整条响应堆在内存里。这里与上游读取形成背压。
async fn send_h2_chunk(
    send: &mut SendStream<Bytes>,
    mut data: Bytes,
    end_of_stream: bool,
) -> Result<()> {
    let total = data.len();
    if total == 0 {
        if end_of_stream {
            send.send_data(Bytes::new(), true)?;
        }
        return Ok(());
    }
    let mut offset = 0usize;
    while offset < total {
        let mut cap = send.capacity();
        if cap == 0 {
            send.reserve_capacity(total - offset);
            cap = match std::future::poll_fn(|cx| send.poll_capacity(cx)).await {
                Some(Ok(n)) => n,
                Some(Err(e)) => return Err(e.into()),
                None => bail!("HTTP/2 发送流已被对端关闭"),
            };
        }
        let take = cap.min(total - offset);
        let chunk = data.split_to(take);
        let last = offset + take == total;
        send.send_data(chunk, end_of_stream && last)?;
        offset += take;
    }
    Ok(())
}

/// 把 h2 请求体按 `H2BodyKind` 转发给 HTTP/1.1 上游。
///
/// * `Fixed(n)`：原样写 n 字节（Content-Length 已在上游请求头里）；
/// * `Chunked`：上游请求头带 `Transfer-Encoding: chunked`，每个 DATA chunk
///   编码成一个 HTTP/1.1 chunk；trailers 也按 chunked trailer 行转发；
/// * `None`：不读请求体（END_STREAM 在 HEADERS 上或 CL=0）。
///
/// 每收到一块都 `release_capacity`，否则客户端发送窗口只有 64 KiB，
/// 超过窗口的上传会永久卡住。
async fn relay_h2_request_body<W: AsyncWrite + Unpin>(
    recv: &mut RecvStream,
    up: &mut W,
    kind: H2BodyKind,
) -> Result<()> {
    match kind {
        H2BodyKind::None => Ok(()),
        H2BodyKind::Fixed(mut remaining) => {
            while remaining > 0 {
                let Some(chunk) = recv.data().await else {
                    bail!("HTTP/2 客户端在请求体完整送达前结束了流（还差 {remaining} 字节）");
                };
                let chunk = chunk?;
                let _ = recv.flow_control().release_capacity(chunk.len());
                if chunk.is_empty() {
                    continue;
                }
                let take = chunk.len().min(remaining);
                up.write_all(&chunk[..take]).await?;
                up.flush().await?;
                remaining -= take;
                // 让出一次调度：若上游已经写出 413 / 401，响应泵在下一个
                // select 轮次就能读到并优先转发，而不是被连续就绪的 upload
                // future 一直抢占（Windows 上上游随即 close 可能发 RST，晚读
                // 会连 413 一起丢掉）。
                tokio::task::yield_now().await;
            }
            Ok(())
        }
        H2BodyKind::Chunked => {
            loop {
                match recv.data().await {
                    None => break,
                    Some(Err(e)) => return Err(e.into()),
                    Some(Ok(chunk)) => {
                        let len = chunk.len();
                        let _ = recv.flow_control().release_capacity(len);
                        if len == 0 {
                            continue;
                        }
                        up.write_all(format!("{len:x}\r\n").as_bytes()).await?;
                        up.write_all(&chunk).await?;
                        up.write_all(b"\r\n").await?;
                        up.flush().await?;
                        tokio::task::yield_now().await;
                    }
                }
            }
            let trailers = recv.trailers().await?;
            up.write_all(b"0\r\n").await?;
            if let Some(trailers) = trailers {
                for (name, value) in trailers.iter() {
                    let v = String::from_utf8_lossy(value.as_bytes());
                    let v = v.replace(['\r', '\n'], "");
                    up.write_all(format!("{name}: {v}\r\n").as_bytes()).await?;
                }
            }
            up.write_all(b"\r\n").await?;
            up.flush().await?;
            Ok(())
        }
    }
}

/// 把上游 HTTP/1.1 响应体转成 h2 DATA 帧 / trailers。
async fn relay_h2_response_body<S: AsyncRead + Unpin>(
    up: &mut HttpIo<S>,
    send: &mut SendStream<Bytes>,
    kind: H2ResponseBody,
) -> Result<()> {
    match kind {
        H2ResponseBody::None => Ok(()),
        H2ResponseBody::Fixed(mut remaining) => {
            while remaining > 0 {
                if up.available() == 0 && up.fill().await? == 0 {
                    bail!("上游提前结束（还差 {remaining} 字节）");
                }
                let take = up.available().min(remaining).min(64 * 1024);
                let data = up.take(take);
                remaining -= take;
                send_h2_chunk(send, Bytes::from(data), remaining == 0).await?;
            }
            Ok(())
        }
        H2ResponseBody::UntilEof => loop {
            if up.available() > 0 {
                let take = up.available().min(64 * 1024);
                let data = up.take(take);
                send_h2_chunk(send, Bytes::from(data), false).await?;
                continue;
            }
            if up.fill().await? == 0 {
                send_h2_chunk(send, Bytes::new(), true).await?;
                return Ok(());
            }
        },
        H2ResponseBody::Chunked => {
            // 与 `relay_chunked_stream` 相同的 chunked 解码循环，只是输出变成
            // DATA 帧；终止块后的 trailer 行转成 h2 trailers。
            let mut line_buf: Vec<u8> = Vec::with_capacity(64);
            loop {
                up.read_line_into(&mut line_buf).await?;
                let size = {
                    let line = String::from_utf8_lossy(&line_buf);
                    let size_part = line.split(';').next().unwrap_or("").trim();
                    usize::from_str_radix(size_part, 16)
                        .map_err(|_| anyhow!("chunk 长度非法：{size_part:?}"))?
                };
                if size == 0 {
                    let mut trailers = http::HeaderMap::new();
                    loop {
                        up.read_line_into(&mut line_buf).await?;
                        if line_buf.is_empty() {
                            break;
                        }
                        let line = String::from_utf8_lossy(&line_buf);
                        if let Some((k, v)) = line.split_once(':') {
                            if let (Ok(name), Ok(value)) = (
                                HeaderName::from_bytes(k.trim().as_bytes()),
                                HeaderValue::from_str(v.trim()),
                            ) {
                                trailers.append(name, value);
                            }
                        }
                    }
                    if trailers.is_empty() {
                        send_h2_chunk(send, Bytes::new(), true).await?;
                    } else {
                        send.send_trailers(trailers)?;
                    }
                    return Ok(());
                }
                let mut remaining = size;
                while remaining > 0 {
                    if up.available() == 0 && up.fill().await? == 0 {
                        bail!("上游 chunked 响应提前结束");
                    }
                    let take = up.available().min(remaining).min(64 * 1024);
                    let data = up.take(take);
                    remaining -= take;
                    send_h2_chunk(send, Bytes::from(data), false).await?;
                }
                // 跳过 chunk 末尾的 CRLF（`read_n_into` 在数据不足时会自己 `fill`）。
                let mut crlf: Vec<u8> = Vec::with_capacity(2);
                up.read_n_into(2, &mut crlf).await?;
            }
        }
    }
}

/// 自动 gzip 透明解压后的 H2 响应体：从上游按原始 framing 读压缩字节，
/// 经 [`GzipDecoder`] 解压后以 DATA 帧发出。Go `Transport` 在它为请求加
/// `Accept-Encoding: gzip` 且上游回 `Content-Encoding: gzip` 时就是这样做，
/// 随后把 CE / CL 从响应头里删掉。
async fn relay_h2_gzip_response_body<S: AsyncRead + Unpin>(
    up: &mut HttpIo<S>,
    send: &mut SendStream<Bytes>,
    kind: H2ResponseBody,
) -> Result<()> {
    async fn feed(
        decoder: &mut GzipDecoder,
        data: &[u8],
        send: &mut SendStream<Bytes>,
    ) -> Result<()> {
        let mut out = Vec::new();
        let mut more = decoder.feed(data, &mut out)?;
        if !out.is_empty() {
            send_h2_chunk(send, Bytes::from(std::mem::take(&mut out)), false).await?;
        }
        while more {
            more = decoder.feed(&[], &mut out)?;
            if !out.is_empty() {
                send_h2_chunk(send, Bytes::from(std::mem::take(&mut out)), false).await?;
            }
        }
        Ok(())
    }

    let mut decoder = GzipDecoder::new();
    match kind {
        H2ResponseBody::None => {}
        H2ResponseBody::Fixed(mut remaining) => {
            while remaining > 0 {
                if up.available() == 0 && up.fill().await? == 0 {
                    bail!("上游提前结束（还差 {remaining} 字节）");
                }
                let take = up.available().min(remaining).min(64 * 1024);
                let data = up.take(take);
                remaining -= take;
                feed(&mut decoder, &data, send).await?;
            }
        }
        H2ResponseBody::UntilEof => loop {
            if up.available() == 0 && up.fill().await? == 0 {
                break;
            }
            let take = up.available().min(64 * 1024);
            let data = up.take(take);
            feed(&mut decoder, &data, send).await?;
        },
        H2ResponseBody::Chunked => {
            let mut line_buf: Vec<u8> = Vec::with_capacity(64);
            loop {
                up.read_line_into(&mut line_buf).await?;
                let size = {
                    let line = String::from_utf8_lossy(&line_buf);
                    let size_part = line.split(';').next().unwrap_or("").trim();
                    usize::from_str_radix(size_part, 16)
                        .map_err(|_| anyhow!("chunk 长度非法：{size_part:?}"))?
                };
                if size == 0 {
                    // 上游 trailers 在 gzip 解码响应里不重建（Go Transport 的
                    // 解压 reader 仍保留 Trailer，但插件只保证正文正确）。
                    loop {
                        up.read_line_into(&mut line_buf).await?;
                        if line_buf.is_empty() {
                            break;
                        }
                    }
                    break;
                }
                let mut remaining = size;
                while remaining > 0 {
                    if up.available() == 0 && up.fill().await? == 0 {
                        bail!("上游 chunked 响应提前结束");
                    }
                    let take = up.available().min(remaining).min(64 * 1024);
                    let data = up.take(take);
                    remaining -= take;
                    feed(&mut decoder, &data, send).await?;
                }
                let mut crlf: Vec<u8> = Vec::with_capacity(2);
                up.read_n_into(2, &mut crlf).await?;
            }
        }
    }
    decoder.finish()?;
    send_h2_chunk(send, Bytes::new(), true).await?;
    Ok(())
}

/// 从 `ProxyConfig` 里构造桥接插件（`plugin::Plugin::from_proxy` 用）。
pub fn build(kind: &str, p: &nfrp_common::config::ProxyConfig) -> Result<Bridge> {
    let c = BridgeConfig {
        local_addr: p.plugin_local_addr.clone(),
        host_rewrite: p.plugin_host_header_rewrite.clone(),
        extra_headers: p.plugin_request_headers.clone(),
        crt_path: p.plugin_crt_path.clone(),
        key_path: p.plugin_key_path.clone(),
        enable_http2: p.plugin_enable_http2.unwrap_or(true),
    };
    match kind {
        "http2http" => Bridge::http2http(c),
        "http2https" => Bridge::http2https(c),
        "https2http" => Bridge::https2http(c),
        "https2https" => Bridge::https2https(c),
        "tls2raw" => Bridge::tls2raw(c),
        other => bail!("不是 HTTP 桥接插件：{other}"),
    }
}

/// 这三个插件要在 frpc 侧终止 TLS。证书语义对齐上游 `transport.NewServerTLSConfig`：
///
/// * `crtPath` / `keyPath` **任一为空**（都空或只配一个）→ 自动生成一张自签名
///   证书（进程内缓存，复用 [`nfrp_common::frp::tls::server_config`]）。上游
///   `httpsserver.New` / `tls2raw` 都是 `if crtPath == "" || keyPath == ""`
///   就调 `NewServerTLSConfig`，而后者同样在任一为空时忽略两个路径并生成
///   随机自签。只配一个路径的配置在上游**不会**报错，也不会读取那个路径；
/// * 两个都非空 → 按 PEM 读取（文件不可读 / 格式错才报错）。
fn load_inbound_tls(kind: &str, c: &BridgeConfig) -> Result<Arc<rustls::ServerConfig>> {
    let crt = c.crt_path.trim();
    let key = c.key_path.trim();
    let base = if crt.is_empty() || key.is_empty() {
        // 与上游一致：任一为空就忽略两个路径，自动生成自签名证书。
        // `server_config()` 内部已经按进程缓存了 rcgen 生成的证书 /
        // rustls ServerConfig，多个代理、多次连接共用同一份。
        server_config().with_context(|| format!("生成插件 {kind} 入站 TLS 的自签名证书失败"))?
    } else {
        server_config_from_pem(crt, key)?
    };

    if !matches!(kind, "https2http" | "https2https") {
        // `tls2raw` 不做 HTTP 解析，官方也没有给它的 TLS 配置加 ALPN。
        return Ok(base);
    }
    // 官方 `httpsserver.New`：`http.Server.ServeTLS` 默认把 ALPN 配成
    // `["h2", "http/1.1"]`；只有 `enableHTTP2=false` 时（清空 TLSNextProto）
    // 才退化成只提供 `http/1.1`。
    //
    // 进程级自签 `ServerConfig` 被多个插件/调用方共享，不能原地改
    // `alpn_protocols`，所以 clone 一份（证书与 session ticket 密钥仍是
    // 同一份 Arc，不会重新生成证书或关掉会话复用）。外层缓存按
    // `(指纹, 证书时间戳)` 复用这个 clone 后的 `Arc`。
    let mut cfg = (*base).clone();
    cfg.alpn_protocols = if c.enable_http2 {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    } else {
        vec![b"http/1.1".to_vec()]
    };
    Ok(Arc::new(cfg))
}

/// 从 `host:port` 里取出主机名（IPv6 的方括号也要剥掉）。
fn host_part(addr: &str) -> &str {
    let a = addr.trim();
    if let Some(rest) = a.strip_prefix('[') {
        return rest.split(']').next().unwrap_or(rest);
    }
    a.rsplit_once(':').map(|(h, _)| h).unwrap_or(a)
}

/// 官方 `pkg/util/http.CanonicalHost`：转小写、有端口就剥端口（`hasPort`
/// 用 Go 的同一套启发式：恰好一个冒号，或 `[v6]:port`）、去掉末尾的点。
/// 解析失败时与 Go 忽略 `error` 的零值一致，返回空串。
fn canonical_host(host: &str) -> String {
    let mut h = host.to_ascii_lowercase();
    let colons = h.matches(':').count();
    let has_port = colons == 1 || (colons > 1 && h.starts_with('[') && h.contains("]:"));
    if has_port {
        if h.starts_with('[') {
            let Some(end) = h.find("]:") else {
                return String::new();
            };
            if h[end + 2..].contains(':') {
                return String::new();
            }
            h = h[1..end].to_string();
        } else {
            let Some((hostname, port)) = h.split_once(':') else {
                return String::new();
            };
            if port.contains(':') {
                return String::new();
            }
            h = hostname.to_string();
        }
    }
    if let Some(stripped) = h.strip_suffix('.') {
        h = stripped.to_string();
    }
    h
}

/// TLS SNI 与 Host 是否匹配（官方 `withMisdirectedRequestCheck` 的判据）。
/// SNI 为空 / 规范化后为空时放行；否则必须与规范化后的 Host 完全相等。
fn host_matches_sni(sni: &str, host: &str) -> bool {
    let tls_name = canonical_host(sni);
    if tls_name.is_empty() {
        return true;
    }
    tls_name == canonical_host(host)
}

/// 绝对形式请求目标的 authority（`http://authority/path` → `authority`）。
/// Go 服务端 `r.Host` 对**任何合法 scheme** 的绝对 URI 都取 URI authority
/// （官方 `ftp://evil.example/x`、`ws://...` 同样参与 421 比较）；只有相对
/// 目标（没有 `scheme://`）才回落到 Host 头。
fn absolute_target_authority(target: &str) -> Option<&str> {
    let (_scheme, rest) = split_absolute_target(target)?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let mut authority = &rest[..end];
    // Go 的 `r.Host` / `URL.Host` 不含 userinfo：`http://user:pw@host/` 的
    // authority 是 `host`。RFC 3986 的 userinfo 以最后一个 `@` 分隔。
    if let Some((_userinfo, hostport)) = authority.rsplit_once('@') {
        authority = hostport;
    }
    (!authority.is_empty()).then_some(authority)
}

/// RFC 3986 scheme + `://` 前缀：`ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )`。
fn split_absolute_target(target: &str) -> Option<(&str, &str)> {
    let (scheme, rest) = target.split_once("://")?;
    let mut chars = scheme.chars();
    if !chars.next()?.is_ascii_alphabetic() {
        return None;
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')) {
        return None;
    }
    Some((scheme, rest))
}

/// 有效请求主机，对应 Go 服务端 `r.Host`：绝对形式 URI 的 authority 优先，
/// 否则取 `Host` 头；都没有时为空串。421 检查、`X-Forwarded-Host` 与转发给
/// 上游的 `Host` 都以它为准。
fn effective_request_host(req: &HeadParts) -> &str {
    req.start_token(1)
        .and_then(absolute_target_authority)
        .or_else(|| req.get("host"))
        .unwrap_or("")
}

/// 绝对形式的请求目标 → 原始形式（`http://h/p?q` → `/p?q`）。
///
/// 不是绝对形式就返回 `None`（绝大多数情况）。
pub(crate) fn origin_form(target: &str) -> Option<String> {
    let (_scheme, rest) = split_absolute_target(target)?;
    match rest.find(['/', '?', '#']) {
        Some(i) if rest.as_bytes()[i] == b'/' => {
            let path = &rest[i..];
            Some(path.split('#').next().unwrap_or(path).to_string())
        }
        Some(i) if rest.as_bytes()[i] == b'?' => {
            let query = &rest[i..];
            let query = query.split('#').next().unwrap_or(query);
            Some(format!("/{query}"))
        }
        _ => Some("/".to_string()),
    }
}

/// 一条 `warn!` 的收尾：把插件名和上游写全，方便排查。
pub fn log_failure(proxy_name: &str, e: &anyhow::Error) {
    warn!(proxy = %proxy_name, "插件处理工作连接失败：{e:#}");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parts(v: &[&str]) -> HeadParts {
        HeadParts::parse(&v.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap()
    }

    fn bridge(kind: &str) -> Bridge {
        let c = BridgeConfig {
            local_addr: "127.0.0.1:8080".into(),
            host_rewrite: String::new(),
            extra_headers: BTreeMap::new(),
            crt_path: String::new(),
            key_path: String::new(),
            enable_http2: true,
        };
        match kind {
            "http2http" => Bridge::http2http(c).unwrap(),
            "http2https" => Bridge::http2https(c).unwrap(),
            _ => unreachable!(),
        }
    }

    fn ctx() -> Ctx<'static> {
        Ctx {
            proxy_name: "p",
            src: Some("203.0.113.7:1234".parse().unwrap()),
            dns_server: "",
            proxy_header: None,
        }
    }

    #[test]
    fn 上游主机名解析() {
        assert_eq!(host_part("127.0.0.1:8080"), "127.0.0.1");
        assert_eq!(host_part("example.com:443"), "example.com");
        assert_eq!(host_part("example.com"), "example.com");
        assert_eq!(host_part("[::1]:8080"), "::1");
        assert_eq!(host_part("  a.b:1  "), "a.b");
    }

    /// Round 21 dial-sni + httpc-ipv6：上游 `localAddr` 是 scoped IPv6 时，
    /// TLS 名字必须剥掉 `%zone`（`ServerName` 不认 `%`）；末段全数字的合法域名
    /// 与 OIDC / 控制连接一样走 `httpc::tls_server_name`，不能因 WHATWG 启发式失败。
    #[test]
    fn 上游_tls_名字支持_scoped_ipv6_与数字尾段域名() {
        for (addr, expected, is_ip) in [
            ("[fe80::1%12]:443", "fe80::1", true),
            ("[::1]:8443", "::1", true),
            ("idp.123:443", "idp.123", false),
        ] {
            let name = nfrp_common::httpc::tls_server_name(host_part(addr)).unwrap();
            assert_eq!(name.to_str(), expected, "{addr} 的 TLS 名字不对");
            assert_eq!(
                matches!(name, rustls::pki_types::ServerName::IpAddress(_)),
                is_ip,
                "{addr} 的 ServerName 变体不对"
            );
        }
    }

    #[test]
    fn 绝对形式还原成原始形式() {
        assert_eq!(origin_form("http://a.b/c?d=1"), Some("/c?d=1".to_string()));
        assert_eq!(origin_form("https://a.b"), Some("/".to_string()));
        assert_eq!(
            origin_form("HTTP://user:pw@a.b/c?d=1#frag"),
            Some("/c?d=1".to_string()),
            "scheme 大小写不敏感，userinfo / fragment 要剥掉"
        );
        assert_eq!(origin_form("/c?d=1"), None);
        assert_eq!(origin_form("*"), None);
    }

    // ==================================================================
    // 客户端插件路径补齐服务端已有的防护
    //
    // 这组测试盯的是"同一语义写了两遍、只加固了一遍"这个模式：
    // 服务端 `vhost.rs` 早就做了全套 framing 校验与逐跳头剥离，
    // 客户端 `plugin_bridge.rs` 只做了其中一部分。
    // ==================================================================

    /// **请求 framing 校验**（服务端有、客户端原先一项都没有）。
    ///
    /// 危害是请求走私：`relay_request_body` 用的 `body_length()` 是弱判据
    /// （只取第一个同名头、垃圾值静默变 None），与上游的解读可能不一致。
    #[test]
    fn 客户端插件路径必须做请求_framing_校验() {
        use nfrp_common::http_relay::validate_request_framing as check;

        // 合法请求：三种形态都该放行
        for ok in [
            vec!["POST / HTTP/1.1", "Host: x", "Content-Length: 5"],
            vec!["POST / HTTP/1.1", "Host: x", "Transfer-Encoding: chunked"],
            // `identity, chunked` 是 RFC 允许的（末尾是 chunked）
            vec![
                "POST / HTTP/1.1",
                "Host: x",
                "Transfer-Encoding: identity, chunked",
            ],
            vec!["GET / HTTP/1.1", "Host: x"],
        ] {
            let p = parts(&ok);
            assert!(
                check(&p).is_ok(),
                "合法请求被误拒：{ok:?} -> {:?}",
                check(&p)
            );
        }

        // TE + CL 并存 ⇒ 拒绝（CL.TE 走私）
        let p = parts(&[
            "POST / HTTP/1.1",
            "Host: x",
            "Content-Length: 5",
            "Transfer-Encoding: chunked",
        ]);
        assert!(check(&p).is_err(), "TE 与 CL 并存必须拒绝");

        // 重复的 Content-Length ⇒ 拒绝（CL.CL 走私）
        let p = parts(&[
            "POST / HTTP/1.1",
            "Host: x",
            "Content-Length: 5",
            "Content-Length: 6",
        ]);
        assert!(check(&p).is_err(), "重复的 Content-Length 必须拒绝");

        // 不支持的 TE 形态 ⇒ 拒绝（TE.TE 走私）
        for bad_te in ["chunked, identity", "xchunked", "chunked, gzip"] {
            let p = parts(&[
                "POST / HTTP/1.1",
                "Host: x",
                &format!("Transfer-Encoding: {bad_te}"),
            ]);
            assert!(check(&p).is_err(), "TE={bad_te} 必须拒绝");
        }
    }

    /// **响应侧必须剥掉全部逐跳头**（原先只处理 `connection` 一个）。
    ///
    /// 实测泄漏场景（审计报告给的复现）：内网服务回
    /// `Connection: keep-alive, x-secret` + `x-secret` + `upgrade` + `keep-alive`，
    /// 服务端会全部吸收，而客户端把 `x-secret` 等**原样泄漏给公网访客**。
    #[test]
    fn 客户端响应侧必须剥掉全部逐跳头() {
        use nfrp_common::http_relay::strip_hop_by_hop;

        let mut resp = parts(&[
            "HTTP/1.1 200 OK",
            "Content-Type: text/html",
            "Connection: keep-alive, x-secret",
            "X-Secret: internal-token-abc",
            "Upgrade: h2c",
            "Keep-Alive: timeout=5",
            "Proxy-Authenticate: Basic",
            "Trailer: X-Foo",
            "Te: trailers",
        ]);
        strip_hop_by_hop(&mut resp);

        // 业务头必须留着
        assert_eq!(resp.get("content-type"), Some("text/html"));
        // 常驻逐跳头 + Connection 点名的自定义头，全部不许剩
        for gone in [
            "connection",
            "x-secret", // ← 这就是原先泄漏的那个内部令牌
            "upgrade",
            "keep-alive",
            "proxy-authenticate",
            "trailer",
            "te",
        ] {
            assert!(
                resp.get(gone).is_none(),
                "{gone} 必须被剥掉，实际仍在：{:?}",
                resp.get(gone)
            );
        }
        // 序列化出来也不许含敏感值
        let raw = String::from_utf8(resp.to_bytes())
            .unwrap()
            .to_ascii_lowercase();
        assert!(
            !raw.contains("internal-token-abc"),
            "内网令牌绝不能出现在转发给客户的响应里：{raw}"
        );
    }

    #[test]
    fn http2http_要删掉客户端的_x_forwarded() {
        let b = bridge("http2http");
        let mut req = parts(&[
            "GET / HTTP/1.1",
            "Host: vhost.example.com",
            "X-Forwarded-For: 1.2.3.4",
            "Connection: keep-alive",
        ]);
        let raw = String::from_utf8(b.rewrite_request(&mut req, &ctx(), false)).unwrap();
        assert!(
            !raw.to_ascii_lowercase().contains("x-forwarded-for"),
            "http2http 不该透传伪造的 XFF：{raw}"
        );
        assert!(
            raw.contains("Host: vhost.example.com"),
            "Host 默认透传：{raw}"
        );
        assert!(raw.contains("Connection: close"), "{raw}");
    }

    /// **`http2http` 必须删掉官方删除的完整 4 个头 —— 含 `Forwarded`。**
    ///
    /// # 判据来自官方，不是"我觉得该删哪些"
    ///
    /// 官方 `rewriteHTTPPluginRequest`（`tmp/frp-0.71.0/pkg/plugin/client/http_common.go:36-51`）
    /// **自己一个头都不删**；真正删头的是 Go 的 `httputil.ReverseProxy`，
    /// 它在调用 `Rewrite` **之前**就把这些头移掉。Go 官方文档原文：
    ///
    /// > The **Forwarded, X-Forwarded, X-Forwarded-Host, and X-Forwarded-Proto**
    /// > headers are removed from the outbound request before Rewrite is called.
    ///
    /// ⇒ 官方删 **4 个**；FrpX 原先只删 3 个，**漏了 `Forwarded`**
    ///   （实测 `tmp/audit7/e_independent/repro_e3_forwarded.py`，6/6：
    ///   上游收到了 `forwarded`）。
    ///
    /// # 反向也要锁住：**不该删的不能删**
    ///
    /// `X-Real-IP` / `X-Client-IP` / `CF-Connecting-IP` 等 8 个"客户端 IP 类"头
    /// **官方也不删**（不在那份清单里）。删它们会偏离官方语义、
    /// 破坏依赖这些头的后端 —— 那是"**修得过头**"，
    /// 已经因为"修得过头把合法的也拒了"返工过一次。
    #[test]
    fn http2http_要删掉官方清单里的全部四个头() {
        let b = bridge("http2http");
        let mut req = parts(&[
            "GET / HTTP/1.1",
            "Host: h",
            "Forwarded: for=6.6.6.6",
            "X-Forwarded-For: 6.6.6.6",
            "X-Forwarded-Host: evil.example.com",
            "X-Forwarded-Proto: https",
            // 官方**不删**的两个代表（用来守住"别修得过头"）
            "X-Real-IP: 6.6.6.6",
            "CF-Connecting-IP: 6.6.6.6",
        ]);
        let raw = String::from_utf8(b.rewrite_request(&mut req, &ctx(), false)).unwrap();
        let low = raw.to_ascii_lowercase();

        // ---- ① 官方清单里的 4 个必须全删 ----
        for h in [
            "forwarded",
            "x-forwarded-for",
            "x-forwarded-host",
            "x-forwarded-proto",
        ] {
            assert!(
                !low.contains(&format!("{h}:")),
                "★ `{h}` 必须被删除（Go Rewrite 在调用前就移除它）—— \
                 原先漏了 `Forwarded`，与官方语义不一致（E-3）。实际报文：{raw}"
            );
        }

        // ---- ② 官方不删的不能被误删（防"修得过头"）----
        for h in ["x-real-ip", "cf-connecting-ip"] {
            assert!(
                low.contains(&format!("{h}:")),
                "`{h}` **不该**被删 —— 官方也不删它（不在 Go 那份清单里）。\
                 删掉会偏离官方语义、破坏依赖它的后端。实际报文：{raw}"
            );
        }
    }

    #[test]
    fn http2https_要原样透传_x_forwarded() {
        let b = bridge("http2https");
        let mut req = parts(&["GET / HTTP/1.1", "Host: h", "X-Forwarded-For: 1.2.3.4"]);
        let raw = String::from_utf8(b.rewrite_request(&mut req, &ctx(), false)).unwrap();
        assert!(raw.contains("X-Forwarded-For: 1.2.3.4"), "{raw}");
        // 官方 http2https 不补 X-Forwarded-Proto
        assert!(!raw.contains("X-Forwarded-Proto"), "{raw}");
    }

    #[test]
    fn https2http_要补_x_forwarded_并追加真实客户端_ip() {
        // 直接构造（不加载证书，测的是改写逻辑）
        let b = Bridge {
            in_tls: Some(Arc::new(
                rustls::ServerConfig::builder_with_provider(
                    nfrp_common::frp::tls::crypto_provider(),
                )
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(NoCerts)),
            )),
            out_tls: false,
            raw: false,
            local_addr: "127.0.0.1:8080".into(),
            host_rewrite: String::new(),
            extra_headers: BTreeMap::new(),
            set_x_forwarded: true,
            enable_http2: true,
        };
        let mut req = parts(&[
            "GET / HTTP/1.1",
            "Host: vhost.example.com",
            "X-Forwarded-For: 10.0.0.1",
        ]);
        let raw = String::from_utf8(b.rewrite_request(&mut req, &ctx(), false)).unwrap();
        assert!(
            raw.contains("X-Forwarded-For: 10.0.0.1, 203.0.113.7"),
            "必须追加**真实客户端** IP：{raw}"
        );
        assert!(raw.contains("X-Forwarded-Host: vhost.example.com"), "{raw}");
        assert!(raw.contains("X-Forwarded-Proto: https"), "{raw}");
    }

    #[test]
    fn host_rewrite_与自定义头生效() {
        let mut b = bridge("http2http");
        b.host_rewrite = "backend.internal".into();
        b.extra_headers.insert("X-From-Where".into(), "frp".into());
        let mut req = parts(&["GET /a?b=1 HTTP/1.1", "Host: old"]);
        let raw = String::from_utf8(b.rewrite_request(&mut req, &ctx(), false)).unwrap();
        assert!(raw.starts_with("GET /a?b=1 HTTP/1.1\r\n"), "{raw}");
        assert!(raw.contains("Host: backend.internal"), "{raw}");
        assert!(raw.contains("X-From-Where: frp"), "{raw}");
        assert!(!raw.contains("Host: old"), "{raw}");
    }

    #[test]
    fn 绝对形式请求行会被还原() {
        let b = bridge("http2http");
        let mut req = parts(&["GET http://vhost.example.com/a?b=1 HTTP/1.1", "Host: x"]);
        let raw = String::from_utf8(b.rewrite_request(&mut req, &ctx(), false)).unwrap();
        assert!(raw.starts_with("GET /a?b=1 HTTP/1.1\r\n"), "{raw}");
    }

    #[test]
    fn 升级请求必须留着_connection_和_upgrade() {
        let b = bridge("http2http");
        let mut req = parts(&[
            "GET /ws HTTP/1.1",
            "Host: h",
            "Connection: Upgrade",
            "Upgrade: websocket",
        ]);
        assert!(wants_upgrade(&req));
        let raw = String::from_utf8(b.rewrite_request(&mut req, &ctx(), true)).unwrap();
        assert!(
            raw.to_ascii_lowercase().contains("upgrade: websocket"),
            "{raw}"
        );
        assert!(
            raw.to_ascii_lowercase().contains("connection: upgrade"),
            "{raw}"
        );
        assert!(
            !raw.contains("Connection: close"),
            "升级时不能改成 close：{raw}"
        );
    }

    #[test]
    fn 没有_upgrade_头的_connection_upgrade_不算升级() {
        assert!(!wants_upgrade(&parts(&[
            "GET / HTTP/1.1",
            "Connection: upgrade"
        ])));
        assert!(!wants_upgrade(&parts(&["GET / HTTP/1.1", "Upgrade: h2c"])));
        assert!(wants_upgrade(&parts(&[
            "GET / HTTP/1.1",
            "Connection: TE, Upgrade",
            "Upgrade: h2c"
        ])));
    }

    // ------------------------------------------------------------------
    // 真跑一遍：起一个假上游，内存管道当工作连接，走完整的 `serve` 流程。
    //
    // 上面那些改写断言只能证明"头拼得对"，证明不了"请求真到了上游、
    // 响应真回到了客户端"。尤其**请求体**那条：实现一旦退化成"读到 EOF"，
    // 改写断言照样全绿，只有这种真跑会挂住（由超时抓出来）。
    // ------------------------------------------------------------------

    use std::net::SocketAddr;
    use std::time::Duration;

    use nfrp_common::http_relay::find_subslice;
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// 测试里读 / 写 / 等任务的通用上限。
    ///
    /// 不是生产死线：只用于防挂底。`cargo test --workspace` 并行满载时，
    /// 测试任务可能十几秒才被调度到；旧的 5s 上限会产生「重跑即过」的假失败。
    const TIMEOUT: Duration = Duration::from_secs(30);

    /// 从流里读出一条完整请求：请求头 + 按 `Content-Length` 声明的体。
    async fn read_request<S: AsyncRead + Unpin>(s: &mut S) -> Vec<u8> {
        let mut got = Vec::new();
        let mut b = [0u8; 4096];
        let head_end = loop {
            let n = tokio::time::timeout(TIMEOUT, s.read(&mut b))
                .await
                .expect("上游读请求头超时")
                .expect("上游读请求头出错");
            assert!(
                n > 0,
                "头没读完客户端就断了：{:?}",
                String::from_utf8_lossy(&got)
            );
            got.extend_from_slice(&b[..n]);
            if let Some(i) = find_subslice(&got, b"\r\n\r\n") {
                break i + 4;
            }
        };
        let head = String::from_utf8_lossy(&got[..head_end]).to_ascii_lowercase();
        let want: usize = head
            .lines()
            .find_map(|l| l.strip_prefix("content-length:"))
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(0);
        while got.len() < head_end + want {
            let n = tokio::time::timeout(TIMEOUT, s.read(&mut b))
                .await
                .expect("上游读请求体超时")
                .expect("上游读请求体出错");
            if n == 0 {
                break;
            }
            got.extend_from_slice(&b[..n]);
        }
        got
    }

    /// 上游收一条请求 → 回固定响应 → 把收到的原始请求交回来对账。
    async fn serve_one<S: AsyncRead + AsyncWrite + Unpin>(mut s: S, reply: &[u8]) -> Vec<u8> {
        let got = read_request(&mut s).await;
        s.write_all(reply).await.expect("上游写响应失败");
        s.flush().await.expect("上游 flush 失败");
        got
    }

    /// 明文假上游。
    async fn fake_upstream(reply: &'static [u8]) -> (SocketAddr, tokio::task::JoinHandle<Vec<u8>>) {
        let l = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("绑定假上游失败");
        let addr = l.local_addr().unwrap();
        let h = tokio::spawn(async move {
            let (s, _) = l.accept().await.expect("假上游 accept 失败");
            serve_one(s, reply).await
        });
        (addr, h)
    }

    /// TLS 假上游。出站客户端不校验证书，所以用 frp 那套自签证书就能握上手。
    #[allow(clippy::type_complexity)]
    async fn fake_tls_upstream(
        reply: &'static [u8],
    ) -> (SocketAddr, tokio::task::JoinHandle<Vec<u8>>) {
        let l = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("绑定假上游失败");
        let addr = l.local_addr().unwrap();
        let h = tokio::spawn(async move {
            let (s, _) = l.accept().await.expect("假上游 accept 失败");
            let s = TlsAcceptor::from(nfrp_common::frp::tls::server_config().unwrap())
                .accept(s)
                .await
                .expect("假上游 TLS 握手失败");
            serve_one(s, reply).await
        });
        (addr, h)
    }

    /// 假上游：accept 后**永远沉默**（不回任何字节）。
    ///
    /// - `got`：已经读到对端第一段数据（明文请求 / TLS ClientHello）时汇报
    ///   —— 用例据此确认"插件真的连上并走到了等待点"再撤离访问方；
    /// - `closed`：看守到对端关闭（EOF/RST）时汇报 —— 用例据此断言
    ///   "上游连接真的被释放了"。
    ///
    /// 两个通道都只是观测用，mod 里没有超时就靠 300ms 轮询 + 20 次保底收尾。
    #[allow(clippy::type_complexity)]
    async fn silent_upstream() -> (
        SocketAddr,
        tokio::sync::oneshot::Receiver<()>,
        tokio::sync::oneshot::Receiver<()>,
    ) {
        let l = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("绑定假上游失败");
        let addr = l.local_addr().unwrap();
        let (got_tx, got_rx) = tokio::sync::oneshot::channel();
        let (cls_tx, cls_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.expect("假上游 accept 失败");
            let mut b = [0u8; 4096];
            // 第一段数据（请求 / ClientHello）读到就汇报，之后闭嘴
            if let Ok(Ok(_)) = tokio::time::timeout(TIMEOUT, s.read(&mut b)).await {
                let _ = got_tx.send(());
            }
            let mut idle = 0u32;
            loop {
                match tokio::time::timeout(Duration::from_millis(300), s.read(&mut b)).await {
                    Ok(Ok(0)) | Ok(Err(_)) => break,
                    Ok(Ok(_)) => {}
                    Err(_) => {
                        idle += 1;
                        if idle > 60 {
                            break;
                        }
                    }
                }
            }
            let _ = cls_tx.send(());
        });
        (addr, got_rx, cls_rx)
    }

    /// 假上游：读到请求后**延迟**再回响应（模拟合法的慢上游 / 长轮询）。
    async fn slow_upstream(reply: &'static [u8], delay: Duration) -> SocketAddr {
        let l = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("绑定假上游失败");
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.expect("假上游 accept 失败");
            let _ = read_request(&mut s).await;
            tokio::time::sleep(delay).await;
            let _ = s.write_all(reply).await;
            let _ = s.flush().await;
        });
        addr
    }

    /// 起一个 `Bridge::plain` 并把访问侧端点交给用例（不读响应、不做断言）。
    fn spawn_drive(b: Bridge) -> (tokio::io::DuplexStream, tokio::task::JoinHandle<Result<()>>) {
        let (cli, srv) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(async move {
            let ctx = real_ctx();
            b.serve(Box::pin(srv), Vec::new(), &ctx).await
        });
        (cli, task)
    }

    /// 上游 accept 后悬挂、
    /// 访问方撤离（FIN），插件必须**立刻**释放上游连接 —— 而不是像修复前
    /// 那样替一个已经离开的访问者一直等响应（每轮访问留 1 条 ESTABLISHED，
    /// 公开访问方可反复放大）。
    #[tokio::test]
    async fn 上游悬挂时访问方撤离必须释放上游连接() {
        let (addr, got, closed) = silent_upstream().await;
        let (mut cli, task) = spawn_drive(Bridge::plain(cfg_to(addr), false, false));
        write_req(&mut cli, b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").await;
        // 确认插件已经连上并走到"等响应"再撤离（否则断在别处也算过，测不准）
        tokio::time::timeout(TIMEOUT, got)
            .await
            .expect("上游应当在超时内收到请求")
            .expect("通道不该丢");
        drop(cli); // 访问方撤离
        tokio::time::timeout(TIMEOUT, closed)
            .await
            .expect("访问方撤离后上游连接必须在超时内被释放")
            .expect("通道不该丢");
        let r = tokio::time::timeout(TIMEOUT, task)
            .await
            .expect("插件应当立即收尾")
            .expect("插件任务不 panic");
        assert!(r.is_ok(), "访问方撤离应当安静收尾：{r:?}");
    }

    /// 的「关门测试」：`wait_upstream` **不许忙等**。
    ///
    /// 前两次修复（第十五 / 十七轮）都栽在这里：改成 `read_buf` 之后，
    /// `loop { select! }` 里总有一路立刻就绪，于是 100% CPU 空转
    /// （云端 4 个进程各烧 20 分钟 CPU，本地单进程烧 1288 秒）。
    ///
    /// 所以这里**数 poll 次数**，而不是看耗时：一个永不完成的 fut + 一个沉默
    /// 的对端，等 200ms。正常实现只会被 poll 个位数次；忙等会是几十万次。
    /// 这条测试是这次重构的验收条件 —— 没有它，同样的错误会第三次发生。
    #[tokio::test]
    async fn wait_upstream_不许忙等() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use std::task::{Context, Poll};

        struct Never(Arc<AtomicUsize>);
        impl std::future::Future for Never {
            type Output = Result<()>;
            fn poll(self: std::pin::Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
                let n = self.0.fetch_add(1, Ordering::Relaxed) + 1;
                // 数到 1 万次就**直接 panic**，而不是靠外面那个 200ms 超时：
                //   忙等会把单线程 runtime 占死，连定时器都轮不到，测试会**挂住**
                //   而不是失败（实测：旧写法跑 60s 还没退出）。挂住的测试在 CI 里
                //   只是一条超时，看不出原因；这里让它在毫秒级给出明确断言。
                if n > 10_000 {
                    panic!("wait_upstream 在忙等：已轮询 {n} 次（阈值 10000）");
                }
                Poll::Pending
            }
        }

        let (mut cli, mut srv) = tokio::io::duplex(64);
        let mut io = HttpIo::new(&mut srv);
        // 关键前提：先把**字节灌进缓冲**，模拟"管道化的下一条请求已经到齐"。
        //   这正是前两次翻车的形状 —— 缓冲非空时 `watch_closed` 立刻返回，
        //   `loop { select! }` 就转成了死循环。缓冲空时谁也转不起来，
        //   所以那种测法抓不到忙等（第一版这条测试就写错了）。
        cli.write_all(b"x").await.unwrap();
        io.fill().await.unwrap();
        assert_eq!(io.available(), 1, "前置条件：缓冲里必须有 1 个字节");

        let polls = Arc::new(AtomicUsize::new(0));
        let r = tokio::time::timeout(
            Duration::from_millis(200),
            Bridge::wait_upstream(&mut io, Never(polls.clone())),
        )
        .await;
        assert!(
            r.is_err(),
            "fut 永不完成、对端沉默 ⇒ 应当一直等（200ms 超时）"
        );
        let n = polls.load(Ordering::Relaxed);
        assert!(
            n < 50,
            "wait_upstream 在忙等：200ms 内轮询了 {n} 次（阈值 50）"
        );
    }

    /// 修之前这条路径在 Linux 上 10 次跑出 5 次 5 秒超时
    /// （"插件收到连接却从未把请求转给上游"）。单跑一次抓不住竞态，
    /// 所以连跑 20 次 —— 单次失败概率 50% 时，20 次全过的概率是 1e-6。
    #[tokio::test]
    async fn 端到端_http2http_连跑20次不许偶发挂住() {
        for i in 0..20 {
            let (up, got) = fake_upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
            let b = Bridge::http2http(cfg_to(up)).unwrap();
            let (out, r) = drive(
                b,
                b"POST /a HTTP/1.1\r\nHost: vhost.example.com\r\nContent-Length: 5\r\n\
                  Connection: close\r\n\r\nhello",
            )
            .await;
            r.unwrap_or_else(|e| panic!("第 {i} 轮插件应当正常收尾：{e:?}"));
            let up_req = got
                .await
                .unwrap_or_else(|e| panic!("第 {i} 轮上游任务：{e:?}"));
            assert!(
                up_req.ends_with(b"\r\n\r\nhello"),
                "第 {i} 轮请求体必须完整到达上游：{:?}",
                String::from_utf8_lossy(&up_req)
            );
            assert!(
                out.ends_with(b"ok"),
                "第 {i} 轮响应必须完整搬回：{:?}",
                String::from_utf8_lossy(&out)
            );
        }
    }

    /// HEAD 的响应没有正文：上游即使回了 `Content-Length: 2` + 数据（合法源站
    /// 通常不会再发数据，但这里故意多发，验证我们不会把 HEAD 的 body 转给
    /// 访客），也必须只转响应头；而且访客侧保持 keep-alive，下一条 GET 必须
    /// 在同一连接上正常拿到响应，不能被多出来的 body 字节污染。
    #[tokio::test]
    async fn head_响应不转发上游正文且同一连接可继续发请求() {
        use tokio::io::AsyncWriteExt;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let upstream = tokio::spawn(async move {
            let (mut s1, _) = listener.accept().await.expect("首个上游 accept 失败");
            let req1 = read_request(&mut s1).await;
            s1.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
                .await
                .expect("首个上游写响应失败");
            s1.flush().await.expect("首个上游 flush 失败");
            drop(s1);

            let (mut s2, _) = listener.accept().await.expect("第二个上游 accept 失败");
            let req2 = read_request(&mut s2).await;
            s2.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await
                .expect("第二个上游写响应失败");
            s2.flush().await.expect("第二个上游 flush 失败");
            (req1, req2)
        });

        let (mut cli, task) = spawn_drive(Bridge::http2http(cfg_to(addr)).unwrap());
        write_req(&mut cli, b"HEAD /head HTTP/1.1\r\nHost: x\r\n\r\n").await;

        // 逐字节读到头部结束：若实现把上游的 "OK" 也转给了访客，它仍留在
        // 套接字里，下面的确认读 / 第二次响应会看到它。
        let mut head = Vec::new();
        let mut one = [0u8; 1];
        loop {
            let n = tokio::time::timeout(TIMEOUT, cli.read(&mut one))
                .await
                .expect("HEAD 响应头超时")
                .expect("HEAD 响应头读失败");
            assert!(
                n > 0,
                "HEAD 响应头未完整就 EOF：{:?}",
                String::from_utf8_lossy(&head)
            );
            head.push(one[0]);
            if head.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        let head_text = String::from_utf8_lossy(&head).to_ascii_lowercase();
        assert!(
            head_text.starts_with("http/1.1 200 ok"),
            "HEAD 状态行不对：{head_text:?}"
        );
        assert!(
            head_text.contains("content-length: 2"),
            "HEAD 应保留上游的 Content-Length 元数据：{head_text:?}"
        );

        // 正确实现不会再写任何 body 字节；旧实现会立刻转发上游的 "OK"。
        if let Ok(Ok(n)) =
            tokio::time::timeout(Duration::from_millis(150), cli.read(&mut one)).await
        {
            assert_eq!(
                n,
                0,
                "HEAD 响应后不应有正文，却读到 {:?}（完整头部：{head_text:?}）",
                String::from_utf8_lossy(&one[..n])
            );
        }

        // 同一条访客连接上的第二条请求必须正常。旧实现要么已因 HEAD 等正文
        // 出错关闭连接，要么先发出 "OK" 导致这里的响应前缀被污染。
        write_req(
            &mut cli,
            b"GET /after-head HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
        )
        .await;
        let rest = read_resp(&mut cli).await;
        assert!(
            rest.starts_with(b"HTTP/1.1 200 OK"),
            "HEAD 后的第二条响应起始被污染：{:?}",
            String::from_utf8_lossy(&rest)
        );
        assert!(
            rest.ends_with(b"ok"),
            "第二条响应正文应完整：{:?}",
            String::from_utf8_lossy(&rest)
        );

        let r = tokio::time::timeout(TIMEOUT, task)
            .await
            .expect("HEAD + GET 后插件应在超时内收尾")
            .expect("插件任务不应 panic");
        assert!(r.is_ok(), "HEAD + keep-alive GET 应正常结束：{r:?}");

        let (req1, req2) = tokio::time::timeout(TIMEOUT, upstream)
            .await
            .expect("上游任务应在超时内结束")
            .expect("上游任务不应 panic");
        assert!(
            req1.starts_with(b"HEAD /head HTTP/1.1\r\n"),
            "首个上游请求应是 HEAD：{:?}",
            String::from_utf8_lossy(&req1)
        );
        assert!(
            req2.starts_with(b"GET /after-head HTTP/1.1\r\n"),
            "第二个上游请求应是 GET：{:?}",
            String::from_utf8_lossy(&req2)
        );
    }

    /// （上游 TLS 握手悬挂）：`https2https`
    /// 卡在"与上游握手"时访问方撤离，同样必须**立刻**放弃并释放那条 TCP 连接。
    #[tokio::test]
    async fn 上游tls握手悬挂时访问方撤离必须释放连接() {
        let (addr, got, closed) = silent_upstream().await; // 纯 TCP 沉默，不回应 ClientHello
        let (mut cli, task) = spawn_drive(Bridge::plain(cfg_to(addr), false, true)); // out_tls = true
        write_req(&mut cli, b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").await;
        // 上游收到 ClientHello ⇒ 插件确实卡在握手里
        tokio::time::timeout(TIMEOUT, got)
            .await
            .expect("上游应当在超时内收到 ClientHello")
            .expect("通道不该丢");
        drop(cli);
        tokio::time::timeout(TIMEOUT, closed)
            .await
            .expect("访问方撤离后上游连接必须在超时内被释放")
            .expect("通道不该丢");
        let r = tokio::time::timeout(TIMEOUT, task)
            .await
            .expect("插件应当立即收尾")
            .expect("插件任务不 panic");
        assert!(r.is_ok(), "访问方撤离应当安静收尾：{r:?}");
    }

    /// （上游 TLS 握手无超时）：访问方
    /// 还活着、上游 accept 后沉默时，上游 TLS 握手必须**有界**失败 ——
    /// 修复前会永久卡住（连接永不释放）。测试里把超时缩到 5 秒（生产 10 秒）。
    #[tokio::test]
    async fn 上游tls握手沉默时有界失败() {
        let (addr, _got, _closed) = silent_upstream().await;
        let (mut cli, task) = spawn_drive(Bridge::plain(cfg_to(addr), false, true));
        let t0 = std::time::Instant::now();
        write_req(&mut cli, b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").await;
        let r = tokio::time::timeout(TIMEOUT, task)
            .await
            .expect("上游 TLS 握手必须**有界**失败，不能永久挂住")
            .expect("插件任务不 panic");
        let e = r.expect_err("沉默上游 + 在线访问方：应当报握手超时");
        assert!(format!("{e:#}").contains("超时"), "错误要说清是超时：{e:#}");
        assert!(
            t0.elapsed() < Duration::from_secs(20),
            "应当快速失败（测试上游超时 {:?}），实际 {:?}",
            UPSTREAM_DIAL_TIMEOUT,
            t0.elapsed()
        );
    }

    /// 反向回归（F8T-1 的兼容性约束）：上游只是**慢**（2s 才出响应）时不能
    /// 误伤 —— 访问方在线，响应必须完整送达；"等响应头"阶段故意没有人为
    /// 超时（长轮询 / SSE 的合法等待不能被砍）。
    #[tokio::test]
    async fn 慢响应上游照常送达不误伤() {
        let addr = slow_upstream(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
            Duration::from_millis(2000),
        )
        .await;
        let (mut cli, task) = spawn_drive(Bridge::plain(cfg_to(addr), false, false));
        // 这一条上游回显 `Connection: close`（插件自己按 close 要来的），
        // 而访客没要求关；`read_resp` 靠 EOF 判断响应结束，所以让访客自己
        // `Connection: close`，才能等到插件收尾。
        write_req(
            &mut cli,
            b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
        )
        .await;
        let out = read_resp(&mut cli).await; // TIMEOUT = 5s，2s 的响应在窗口内
        assert!(
            out.starts_with(b"HTTP/1.1 200"),
            "慢上游的响应必须完整送达：{:?}",
            String::from_utf8_lossy(&out)
        );
        assert!(out.ends_with(b"ok"));
        let r = tokio::time::timeout(TIMEOUT, task)
            .await
            .expect("插件应正常收尾")
            .expect("插件任务不 panic");
        assert!(r.is_ok(), "{r:?}");
    }

    /// 生成一对自签证书落盘，返回 `(crtPath, keyPath)` —— 给 `https2*` / `tls2raw` 用。
    fn tmp_cert(tag: &str) -> (String, String) {
        let k = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        // 带上 pid：并行跑多份 cargo test 时不会写同一对 crt/key 文件。
        let dir = std::env::temp_dir().join(format!("nfrp-plugin-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let crt = dir.join("crt.pem");
        let key = dir.join("key.pem");
        std::fs::write(&crt, k.cert.pem()).unwrap();
        std::fs::write(&key, k.key_pair.serialize_pem()).unwrap();
        (
            crt.to_string_lossy().into_owned(),
            key.to_string_lossy().into_owned(),
        )
    }

    fn cfg_to(addr: SocketAddr) -> BridgeConfig {
        BridgeConfig {
            local_addr: addr.to_string(),
            host_rewrite: String::new(),
            extra_headers: BTreeMap::new(),
            crt_path: String::new(),
            key_path: String::new(),
            enable_http2: true,
        }
    }

    fn real_ctx() -> Ctx<'static> {
        Ctx {
            proxy_name: "p",
            src: Some("203.0.113.7:1234".parse().unwrap()),
            dns_server: "",
            proxy_header: None,
        }
    }

    /// 最小 UDP DNS 应答器：A 查询按顺序返回 `a_records`，AAAA 返回空。
    /// 返回监听地址与 A 查询计数（证明桥接上游确实经 `dnsServer` 解析）。
    async fn spawn_mock_dns_a(
        a_records: &'static [&'static str],
    ) -> (SocketAddr, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let seen = std::sync::Arc::new(AtomicUsize::new(0));
        let seen_in_task = seen.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                    break;
                };
                let query = &buf[..n];
                if query.len() < 12 {
                    continue;
                }
                let mut pos = 12;
                while pos < query.len() && query[pos] != 0 {
                    pos += 1 + query[pos] as usize;
                }
                if pos + 5 > query.len() {
                    continue;
                }
                let qtype = u16::from_be_bytes([query[pos + 1], query[pos + 2]]);
                let question = &query[12..pos + 5];
                let records: Vec<Vec<u8>> = if qtype == 1 {
                    seen_in_task.fetch_add(1, Ordering::Relaxed);
                    a_records
                        .iter()
                        .map(|s| s.parse::<std::net::Ipv4Addr>().unwrap().octets().to_vec())
                        .collect()
                } else {
                    Vec::new()
                };
                let mut resp = Vec::new();
                resp.extend_from_slice(&query[..2]);
                resp.extend_from_slice(&0x8180u16.to_be_bytes());
                resp.extend_from_slice(&1u16.to_be_bytes());
                resp.extend_from_slice(&(records.len() as u16).to_be_bytes());
                resp.extend_from_slice(&0u16.to_be_bytes());
                resp.extend_from_slice(&0u16.to_be_bytes());
                resp.extend_from_slice(question);
                for rdata in records {
                    resp.extend_from_slice(&[0xC0, 0x0C]);
                    resp.extend_from_slice(&qtype.to_be_bytes());
                    resp.extend_from_slice(&1u16.to_be_bytes());
                    resp.extend_from_slice(&60u32.to_be_bytes());
                    resp.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
                    resp.extend_from_slice(&rdata);
                }
                let _ = sock.send_to(&resp, peer).await;
            }
        });
        (addr, seen)
    }

    async fn write_req<S: AsyncWrite + Unpin>(s: &mut S, b: &[u8]) {
        tokio::time::timeout(TIMEOUT, s.write_all(b))
            .await
            .expect("写请求超时")
            .expect("写请求失败");
    }

    /// 读到 EOF。超时基本就是"响应没有边界"或请求体那边死锁了。
    async fn read_resp<S: AsyncRead + Unpin>(s: &mut S) -> Vec<u8> {
        let mut out = Vec::new();
        let mut b = [0u8; 4096];
        loop {
            match tokio::time::timeout(TIMEOUT, s.read(&mut b)).await {
                Err(_) => panic!("读响应超时，已读到 {:?}", String::from_utf8_lossy(&out)),
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => out.extend_from_slice(&b[..n]),
                Ok(Err(e)) => panic!("读响应出错：{e}"),
            }
        }
        out
    }

    /// 从流里读出一条完整响应（响应头 + 按 `Content-Length` 声明的体），
    /// **不等 EOF**。
    ///
    /// 用于同一访客连接上连发两条请求的用例：连接被 keep-alive 保留时
    /// `read_resp` 会一直等到 60s 的读头超时，没法判断第一条响应到哪儿结束。
    async fn read_one_response<S: AsyncRead + Unpin>(s: &mut S) -> Vec<u8> {
        let mut got = Vec::new();
        let mut b = [0u8; 4096];
        let head_end = loop {
            if let Some(i) = find_subslice(&got, b"\r\n\r\n") {
                break i + 4;
            }
            let n = tokio::time::timeout(TIMEOUT, s.read(&mut b))
                .await
                .expect("访客读响应头超时")
                .expect("访客读响应头出错");
            assert!(
                n > 0,
                "访客读响应头时遇到 EOF：{:?}",
                String::from_utf8_lossy(&got)
            );
            got.extend_from_slice(&b[..n]);
        };
        let head = String::from_utf8_lossy(&got[..head_end]).to_ascii_lowercase();
        let want: usize = head
            .lines()
            .find_map(|l| l.strip_prefix("content-length:"))
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(0);
        while got.len() < head_end + want {
            let n = tokio::time::timeout(TIMEOUT, s.read(&mut b))
                .await
                .expect("访客读响应体超时")
                .expect("访客读响应体出错");
            assert!(
                n > 0,
                "访客读响应体时遇到 EOF：{:?}",
                String::from_utf8_lossy(&got)
            );
            got.extend_from_slice(&b[..n]);
        }
        got
    }

    /// 连续 accept `count` 条上游连接，每条读一条请求、回固定响应，返回
    /// 每条连接实际收到的原始请求。
    ///
    /// 桥接插件每条请求都新拨一条上游连接（既定设计），所以同一访客连接上
    /// 的 `count` 条请求会对应 `count` 次 accept。
    async fn fake_upstream_many(
        reply: &'static [u8],
        count: usize,
    ) -> (SocketAddr, tokio::task::JoinHandle<Vec<Vec<u8>>>) {
        let l = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("绑定假上游失败");
        let addr = l.local_addr().unwrap();
        let h = tokio::spawn(async move {
            let mut got = Vec::with_capacity(count);
            for _ in 0..count {
                let (s, _) = l.accept().await.expect("假上游 accept 失败");
                got.push(serve_one(s, reply).await);
            }
            got
        });
        (addr, h)
    }

    /// 把桥接插件接到内存管道的一端，喂一段原始请求，返回 `(响应, serve 结果)`。
    async fn drive(b: Bridge, req: &[u8]) -> (Vec<u8>, Result<()>) {
        let (mut cli, srv) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(async move {
            let ctx = real_ctx();
            b.serve(Box::pin(srv), Vec::new(), &ctx).await
        });
        write_req(&mut cli, req).await;
        let out = read_resp(&mut cli).await;
        let r = tokio::time::timeout(TIMEOUT, task)
            .await
            .expect("插件收尾超时")
            .expect("插件任务 panic");
        (out, r)
    }

    #[tokio::test]
    async fn 端到端_http2http_把请求体一起送给上游并把响应搬回来() {
        let (up, got) = fake_upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
        let b = Bridge::http2http(cfg_to(up)).unwrap();
        let (out, r) = drive(
            b,
            b"POST /a?b=1 HTTP/1.1\r\nHost: vhost.example.com\r\n\
              X-Forwarded-For: 1.2.3.4\r\nContent-Length: 5\r\n\
              Connection: close\r\n\r\nhello",
        )
        .await;
        r.expect("插件应当正常收尾");

        let up_req = String::from_utf8(got.await.expect("假上游任务 panic")).unwrap();
        assert!(up_req.starts_with("POST /a?b=1 HTTP/1.1\r\n"), "{up_req}");
        assert!(
            up_req.ends_with("\r\n\r\nhello"),
            "请求体必须完整交给上游（少一个字节上游就会一直等）：{up_req}"
        );
        assert!(
            !up_req.to_ascii_lowercase().contains("x-forwarded-for"),
            "http2http 要删掉伪造的 XFF：{up_req}"
        );
        assert!(up_req.contains("Connection: close"), "{up_req}");

        let resp = String::from_utf8(out).unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "{resp}");
        assert!(resp.ends_with("ok"), "响应体要原样搬回来：{resp}");
    }

    /// Round 23 client-plugins-web finding2：上游响应 framing 非法时，必须在
    /// 转发响应头之前回 502 并关连接，不能把冲突的 CL / TE 原样透传给访客。
    ///
    /// 回归前这里直接 `HeadParts::parse` 后就 `to_bytes()` 转发：FrpX 按
    /// `body_length()`（只取第一个 CL）读正文，访客却同时收到两个 CL 或
    /// CL+TE —— 两边对响应边界的理解分叉，就是响应走私 / 连接去同步。
    ///
    /// 官方 Go `net/http` 口径下仍然非法的响应 framing：取值不同的重复 CL、
    /// 不支持的 TE（未知 token / chunked 不是最后一个 / identity,chunked）。
    /// `CL + TE: chunked` 与「相同重复 CL」已按 Go 口径接受，见后面的用例。
    /// 访客请求特意用 `Connection: keep-alive`，以验证 502 不只是写了
    /// `Connection: close`，而且确实收尾关连接。
    #[tokio::test]
    async fn 上游响应_framing_非法时回_502_且不透传冲突头() {
        for (name, reply) in [
            (
                "重复 Content-Length",
                &b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 10\r\n\
                   Connection: close\r\n\r\nHELLO"[..],
            ),
            (
                "identity, chunked 不是唯一的 chunked",
                &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: identity, chunked\r\n\
                   Connection: close\r\n\r\n5\r\nHELLO\r\n0\r\n\r\n"[..],
            ),
            (
                "未知 Transfer-Encoding",
                &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: xchunked\r\n\
                   Connection: close\r\n\r\n5\r\nHELLO\r\n0\r\n\r\n"[..],
            ),
            (
                "chunked 后还有别的编码",
                &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, gzip\r\n\
                   Connection: close\r\n\r\n5\r\nHELLO\r\n0\r\n\r\n"[..],
            ),
        ] {
            let (up, got) = fake_upstream(reply).await;
            let b = Bridge::http2http(cfg_to(up)).unwrap();
            let (out, r) = drive(
                b,
                b"GET /one HTTP/1.1\r\nHost: x\r\nConnection: keep-alive\r\n\r\n",
            )
            .await;
            r.unwrap_or_else(|e| {
                panic!("{name}: 非法响应应回 502 后正常收尾，不能把错误上抛：{e:#}")
            });

            let text =
                String::from_utf8(out).unwrap_or_else(|_| panic!("{name}: 502 响应不是 UTF-8"));
            let (head, body) = text
                .split_once("\r\n\r\n")
                .unwrap_or_else(|| panic!("{name}: 502 响应头不完整：{text:?}"));
            let low = head.to_ascii_lowercase();

            assert!(
                head.starts_with("HTTP/1.1 502 Bad Gateway\r\n"),
                "{name}: 必须在转发上游响应头之前回 502，实际：{head:?}"
            );
            // 访客只能看到 502 自己的一条 CL，不能看到上游那两条冲突的 CL 或 TE。
            let cl: Vec<&str> = low
                .lines()
                .filter_map(|l| l.strip_prefix("content-length:"))
                .map(str::trim)
                .collect();
            assert_eq!(
                cl.len(),
                1,
                "{name}: 502 应只有一条 Content-Length：{head:?}"
            );
            assert_eq!(
                cl[0].parse::<usize>().unwrap(),
                body.len(),
                "{name}: 502 的 Content-Length 必须等于响应体长度"
            );
            assert!(
                low.contains("connection: close"),
                "{name}: 502 必须声明 Connection: close：{head:?}"
            );
            assert!(
                !low.contains("transfer-encoding"),
                "{name}: 502 不能带上游的 Transfer-Encoding：{head:?}"
            );
            assert!(
                !body.contains("HELLO"),
                "{name}: 上游正文不该被按 FrpX 单方面的 framing 读出来转发：{body:?}"
            );
            assert!(
                body.contains("framing"),
                "{name}: 502 响应体应说明 framing 非法：{body:?}"
            );

            let req = tokio::time::timeout(TIMEOUT, got)
                .await
                .unwrap_or_else(|_| panic!("{name}: 上游没收到请求"))
                .expect("假上游任务 panic");
            assert!(
                String::from_utf8_lossy(&req).starts_with("GET /one HTTP/1.1\r\n"),
                "{name}: 上游应收到访客的请求"
            );
        }
    }

    /// 对照：官方唯一接受的 `Transfer-Encoding: chunked` 不能被误拒，且
    /// 规范化后响应只带 TE（不再同时带 CL）。
    #[tokio::test]
    async fn 上游合法_chunked_响应仍照常转发() {
        for (te, reply) in [(
            "chunked",
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nHELLO\r\n0\r\n\r\n"[..],
        )] {
            let (up, got) = fake_upstream(reply).await;
            let b = Bridge::http2http(cfg_to(up)).unwrap();
            let (out, r) = drive(
                b,
                b"GET /one HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
            )
            .await;
            r.unwrap_or_else(|e| panic!("TE={te}: 合法 chunked 响应应正常转发：{e:#}"));
            let text = String::from_utf8(out).unwrap();
            assert!(
                text.starts_with("HTTP/1.1 200 OK\r\n"),
                "TE={te}: 合法响应被误拒：{text:?}"
            );
            assert!(
                text.to_ascii_lowercase().contains("transfer-encoding:"),
                "TE={te}: Transfer-Encoding 应保留：{text:?}"
            );
            assert!(
                !text.to_ascii_lowercase().contains("content-length:"),
                "TE={te}: chunked 响应规范化后不应再有 CL：{text:?}"
            );
            assert!(
                text.ends_with("5\r\nHELLO\r\n0\r\n\r\n"),
                "TE={te}: chunked 体要原样搬回：{text:?}"
            );
            let req = tokio::time::timeout(TIMEOUT, got)
                .await
                .expect("上游没收到请求")
                .expect("假上游任务 panic");
            assert!(!req.is_empty(), "TE={te}: 上游应收到请求");
        }
    }

    /// 官方 Go `net/http` 口径：`CL + TE: chunked` 合法，TE 覆盖 CL
    /// （`fixLength` 会删掉 CL）。转发给访客时必须只剩 `Transfer-Encoding: chunked`，
    /// 不能把 CL 再带回去（否则 CL 长度与 chunked 解码后的长度可能不一致）。
    #[tokio::test]
    async fn 上游_cl_te_按_go_口径接受且只转发_chunked() {
        let reply: &'static [u8] =
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\
              Connection: close\r\n\r\n5\r\nHELLO\r\n0\r\n\r\n";
        let (up, got) = fake_upstream(reply).await;
        let b = Bridge::http2http(cfg_to(up)).unwrap();
        let (out, r) = drive(
            b,
            b"GET /one HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
        )
        .await;
        r.expect("CL+TE 是官方合法响应，应正常转发");
        let text = String::from_utf8(out).unwrap();
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text:?}");
        let low = text.to_ascii_lowercase();
        let head = low.split_once("\r\n\r\n").unwrap().0;
        assert!(
            head.contains("\r\ntransfer-encoding: chunked\r\n"),
            "{text:?}"
        );
        assert!(
            !head.contains("\r\ncontent-length:"),
            "TE 覆盖 CL：规范化后必须删掉 CL：{text:?}"
        );
        assert!(text.ends_with("5\r\nHELLO\r\n0\r\n\r\n"), "{text:?}");
        let _ = got.await.unwrap();
    }

    /// 官方 `fixLength`：两个取值相同的 `Content-Length` 可以合并（不是走私）；
    /// 转发给访客时必须只剩一条 CL。
    #[tokio::test]
    async fn 上游重复相同_cl_被接受并去重() {
        let reply: &'static [u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 5\r\n\
              Connection: close\r\n\r\nHELLO";
        let (up, got) = fake_upstream(reply).await;
        let b = Bridge::http2http(cfg_to(up)).unwrap();
        let (out, r) = drive(
            b,
            b"GET /one HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
        )
        .await;
        r.expect("相同重复 CL 是官方合法响应，应正常转发");
        let text = String::from_utf8(out).unwrap();
        let head = text.split_once("\r\n\r\n").unwrap().0.to_ascii_lowercase();
        let cl: Vec<&str> = head
            .lines()
            .filter_map(|l| l.strip_prefix("content-length:"))
            .map(str::trim)
            .collect();
        assert_eq!(cl, vec!["5"], "重复相同的 CL 必须合并成一条：{text:?}");
        assert!(text.ends_with("\r\n\r\nHELLO"), "{text:?}");
        let _ = got.await.unwrap();
    }

    /// Round 21 extra（x14-plugin-bridge）：上游按请求回显 `Connection: close`
    /// 时，不能把访客的 keep-alive 一起关掉。
    ///
    /// 回归前 `keep = client_keep && wants_keep_alive(&resp) && framed` 会因
    /// 上游回显 close 变成 false：第一条响应被写上 `Connection: close`，循环
    /// 直接退出，同一访客连接上的第二条请求读到 EOF（官方 frpc 是 200）。
    /// 上游连接本来就是插件按 `Connection: close` 新拨、每条请求用完即弃，
    /// 上游回什么 Connection 都只描述那一跳，不能代表访客。
    ///
    /// 同时覆盖上游**不回** Connection 的对照组，并断言两条上游连接都确实
    /// 收到 `Connection: close`，证明修的只是访客侧判定、没有改上游语义。
    #[tokio::test]
    async fn 上游回显_connection_close_时同一访客连接可以连发两条请求() {
        const ECHO_CLOSE: &[u8] =
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
        const NO_CONNECTION: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";

        for (mode, reply) in [("echo-close", ECHO_CLOSE), ("no-connection", NO_CONNECTION)] {
            let (up, got) = fake_upstream_many(reply, 2).await;
            let b = Bridge::http2http(cfg_to(up)).unwrap();
            let (mut cli, srv) = tokio::io::duplex(64 * 1024);
            let task = tokio::spawn(async move {
                let ctx = real_ctx();
                b.serve(Box::pin(srv), Vec::new(), &ctx).await
            });

            write_req(&mut cli, b"GET /one HTTP/1.1\r\nHost: x\r\n\r\n").await;
            let first = read_one_response(&mut cli).await;
            let first_low = String::from_utf8_lossy(&first).to_ascii_lowercase();
            assert!(
                first.starts_with(b"HTTP/1.1 200 OK\r\n") && first.ends_with(b"\r\n\r\nok"),
                "{mode}: 第一条响应不完整：{:?}",
                String::from_utf8_lossy(&first)
            );
            assert!(
                !first_low.contains("connection: close"),
                "{mode}: 上游回显的 close 不该转给访客：{first_low}"
            );

            write_req(&mut cli, b"GET /two HTTP/1.1\r\nHost: x\r\n\r\n").await;
            let second = read_one_response(&mut cli).await;
            assert!(
                second.starts_with(b"HTTP/1.1 200 OK\r\n") && second.ends_with(b"\r\n\r\nok"),
                "{mode}: 同一访客连接上的第二条请求没拿到完整响应：{:?}",
                String::from_utf8_lossy(&second)
            );

            drop(cli);
            let r = tokio::time::timeout(TIMEOUT, task)
                .await
                .unwrap_or_else(|_| panic!("{mode}: 访客断开后插件应收尾"))
                .expect("插件任务 panic");
            assert!(r.is_ok(), "{mode}: 插件应正常收尾：{r:?}");

            let reqs = tokio::time::timeout(TIMEOUT, got)
                .await
                .unwrap_or_else(|_| panic!("{mode}: 上游没收到两条请求"))
                .expect("假上游任务 panic");
            assert_eq!(reqs.len(), 2, "{mode}");
            for (i, req) in reqs.iter().enumerate() {
                let req = String::from_utf8_lossy(req);
                assert!(
                    req.to_ascii_lowercase().contains("connection: close"),
                    "{mode}: 第 {} 条上游请求仍应是 Connection: close：{req}",
                    i + 1
                );
            }
        }
    }

    /// Round 21 extra：HTTP/1.0 访客显式 `Connection: keep-alive` 时，即使
    /// 上游回显 `Connection: close`，也要能复用同一连接，并且响应里要
    /// **显式**回 `Connection: keep-alive`（HTTP/1.0 默认短连接，不回的话
    /// 访客会按 1.0 语义把连接关掉，与官方 Go `http.Server` 不一致）。
    #[tokio::test]
    async fn http10_keepalive_访客不受上游回显_close_影响() {
        let (up, got) = fake_upstream_many(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
            2,
        )
        .await;
        let b = Bridge::http2http(cfg_to(up)).unwrap();
        let (mut cli, srv) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(async move {
            let ctx = real_ctx();
            b.serve(Box::pin(srv), Vec::new(), &ctx).await
        });

        write_req(
            &mut cli,
            b"GET /one HTTP/1.0\r\nHost: x\r\nConnection: keep-alive\r\n\r\n",
        )
        .await;
        let first = read_one_response(&mut cli).await;
        let first_low = String::from_utf8_lossy(&first).to_ascii_lowercase();
        assert!(
            first.ends_with(b"\r\n\r\nok"),
            "HTTP/1.0 第一条响应不完整：{first_low}"
        );
        assert!(
            first_low.contains("connection: keep-alive"),
            "HTTP/1.0 keep-alive 响应必须显式回 Connection: keep-alive：{first_low}"
        );
        assert!(
            !first_low.contains("connection: close"),
            "HTTP/1.0 keep-alive 响应不能回 Connection: close：{first_low}"
        );

        write_req(
            &mut cli,
            b"GET /two HTTP/1.0\r\nHost: x\r\nConnection: keep-alive\r\n\r\n",
        )
        .await;
        let second = read_one_response(&mut cli).await;
        assert!(
            second.ends_with(b"\r\n\r\nok"),
            "HTTP/1.0 同一连接上的第二条请求失败：{:?}",
            String::from_utf8_lossy(&second)
        );

        drop(cli);
        let r = tokio::time::timeout(TIMEOUT, task)
            .await
            .expect("访客断开后插件应收尾")
            .expect("插件任务 panic");
        assert!(r.is_ok(), "{r:?}");
        let reqs = tokio::time::timeout(TIMEOUT, got)
            .await
            .expect("上游没收到两条请求")
            .expect("假上游任务 panic");
        assert_eq!(reqs.len(), 2);
    }

    /// Round 21 extra：上游回的是 HTTP/1.0 响应时，状态行原样转给 HTTP/1.1
    /// 访客；按 1.0 的规则必须显式 `Connection: keep-alive` 才能复用
    /// （官方 Go `http.Server` 会按访客版本回 1.1 状态行，效果相同）。
    #[tokio::test]
    async fn 上游http10响应回显_close_时向http11访客声明_keepalive() {
        let (up, got) = fake_upstream_many(
            b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
            2,
        )
        .await;
        let b = Bridge::http2http(cfg_to(up)).unwrap();
        let (mut cli, srv) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(async move {
            let ctx = real_ctx();
            b.serve(Box::pin(srv), Vec::new(), &ctx).await
        });

        write_req(&mut cli, b"GET /one HTTP/1.1\r\nHost: x\r\n\r\n").await;
        let first = read_one_response(&mut cli).await;
        let first_low = String::from_utf8_lossy(&first).to_ascii_lowercase();
        assert!(
            first.starts_with(b"HTTP/1.0 200 OK\r\n") && first.ends_with(b"\r\n\r\nok"),
            "第一条响应不完整：{first_low}"
        );
        assert!(
            first_low.contains("connection: keep-alive"),
            "HTTP/1.0 响应给 HTTP/1.1 访客时必须声明 keep-alive：{first_low}"
        );
        assert!(
            !first_low.contains("connection: close"),
            "不能把上游回显的 close 转给访客：{first_low}"
        );

        write_req(&mut cli, b"GET /two HTTP/1.1\r\nHost: x\r\n\r\n").await;
        let second = read_one_response(&mut cli).await;
        assert!(
            second.ends_with(b"\r\n\r\nok"),
            "同一访客连接上的第二条请求失败：{:?}",
            String::from_utf8_lossy(&second)
        );

        drop(cli);
        task.await.unwrap().unwrap();
        let reqs = tokio::time::timeout(TIMEOUT, got)
            .await
            .expect("上游没收到两条请求")
            .expect("假上游任务 panic");
        assert_eq!(reqs.len(), 2);
    }

    /// 桥接插件的 `localAddr` 主机名必须经 `dnsServer` 解析，并且多地址走
    /// Happy Eyeballs（mock DNS 首位是黑洞，250ms 后应回退到 127.0.0.1）。
    #[tokio::test]
    async fn 桥接上游主机名经_dns_server解析并回退() {
        let (up, got) = fake_upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
        let (dns, seen) = spawn_mock_dns_a(&["192.0.2.1", "127.0.0.1"]).await;
        let dns_server = dns.to_string();
        let mut c = cfg_to("127.0.0.1:1".parse().unwrap());
        c.local_addr = format!("bridge-upstream.invalid:{}", up.port());
        let b = Bridge::http2http(c).unwrap();

        let (mut cli, srv) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(async move {
            let ctx = Ctx {
                proxy_name: "bridge-dns",
                src: None,
                dns_server: &dns_server,
                proxy_header: None,
            };
            b.serve(Box::pin(srv), Vec::new(), &ctx).await
        });
        write_req(
            &mut cli,
            b"GET / HTTP/1.1\r\nHost: bridge.example\r\nConnection: close\r\n\r\n",
        )
        .await;
        let out = read_resp(&mut cli).await;
        let r = tokio::time::timeout(TIMEOUT, task)
            .await
            .expect("桥接插件收尾超时")
            .expect("桥接插件任务 panic");
        r.expect("桥接插件应正常收尾");
        let resp = String::from_utf8(out).unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "{resp}");
        assert!(resp.ends_with("ok"), "{resp}");
        let up_req = String::from_utf8(got.await.unwrap()).unwrap();
        assert!(up_req.starts_with("GET / HTTP/1.1\r\n"), "{up_req}");
        assert!(
            seen.load(std::sync::atomic::Ordering::Relaxed) > 0,
            "桥接上游主机名必须经 dnsServer 解析"
        );
    }

    /// `tls2raw` 同时覆盖两条：只配一个证书路径（上游自签语义）和
    /// `localAddr` 主机名经 `dnsServer` 解析。
    #[tokio::test]
    async fn tls2raw_单证书路径且上游主机名经_dns_server解析() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up = l.local_addr().unwrap();
        let got = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut buf = Vec::new();
            s.read_to_end(&mut buf).await.unwrap();
            s.write_all(&buf).await.unwrap();
            s.flush().await.unwrap();
            buf
        });
        let (dns, seen) = spawn_mock_dns_a(&["127.0.0.1"]).await;
        let dns_server = dns.to_string();
        let mut c = cfg_to(up);
        c.local_addr = format!("tls2raw-upstream.invalid:{}", up.port());
        c.crt_path = "/nonexistent/only-crt.pem".into();
        c.key_path = String::new();
        let b = Bridge::tls2raw(c).expect("单证书路径应生成自签配置");

        let (cli, srv) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(async move {
            let ctx = Ctx {
                proxy_name: "tls2raw-dns",
                src: None,
                dns_server: &dns_server,
                proxy_header: None,
            };
            b.serve(Box::pin(srv), Vec::new(), &ctx).await
        });
        let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let tls = TlsConnector::from(nfrp_common::frp::tls::client_config().unwrap())
            .connect(name, cli)
            .await
            .expect("与插件做 TLS 握手失败");
        let mut tls = Box::pin(tls);
        write_req(&mut tls, b"raw-bytes-not-http").await;
        tls.shutdown().await.expect("关掉 TLS 写方向失败");
        let out = read_resp(&mut tls).await;
        let r = tokio::time::timeout(TIMEOUT, task)
            .await
            .expect("tls2raw 收尾超时")
            .expect("tls2raw 任务 panic");
        r.expect("tls2raw 应正常收尾");

        assert_eq!(got.await.unwrap(), b"raw-bytes-not-http");
        assert_eq!(out, b"raw-bytes-not-http");
        assert!(
            seen.load(std::sync::atomic::Ordering::Relaxed) > 0,
            "tls2raw 上游主机名必须经 dnsServer 解析"
        );
    }

    /// `tls2raw` 配了 `proxyProtocolVersion`：TLS 握手完成、拨通 `localAddr`
    /// 之后必须先写 PROXY 头，再转发明文业务字节（官方
    /// `TLS2RawPlugin.Handle` 的行为；此前 NFRP 完全没写）。
    #[tokio::test]
    async fn tls2raw_先写_proxy_头再转发业务字节() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up = l.local_addr().unwrap();

        let src: SocketAddr = "203.0.113.7:4321".parse().unwrap();
        let dst: SocketAddr = "127.0.0.1:18080".parse().unwrap();
        let header = nfrp_common::proxy_protocol::encode(&src, &dst, "v2").unwrap();
        let expected_header = header.clone();
        let expected_len = expected_header.len();
        let payload = b"raw-bytes-not-http";

        let got = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut buf = vec![0u8; expected_len + payload.len()];
            s.read_exact(&mut buf).await.unwrap();
            s.write_all(&buf).await.unwrap();
            s.flush().await.unwrap();
            buf
        });
        let b = Bridge::tls2raw(cfg_to(up)).expect("tls2raw 应可构造");

        let (cli, srv) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(async move {
            let ctx = Ctx {
                proxy_name: "tls2raw-proxy-header",
                src: Some(src),
                dns_server: "",
                proxy_header: Some(header),
            };
            b.serve(Box::pin(srv), Vec::new(), &ctx).await
        });
        let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let tls = TlsConnector::from(nfrp_common::frp::tls::client_config().unwrap())
            .connect(name, cli)
            .await
            .expect("与插件做 TLS 握手失败");
        let mut tls = Box::pin(tls);
        write_req(&mut tls, payload).await;
        tls.shutdown().await.expect("关掉 TLS 写方向失败");
        let out = read_resp(&mut tls).await;
        let r = tokio::time::timeout(TIMEOUT, task)
            .await
            .expect("tls2raw 收尾超时")
            .expect("tls2raw 任务 panic");
        r.expect("tls2raw 应正常收尾");

        let got = got.await.unwrap();
        assert_eq!(
            &got[..expected_len],
            &expected_header[..],
            "tls2raw 上游必须先收到 PROXY v2 头"
        );
        assert_eq!(
            &got[expected_len..],
            &payload[..],
            "PROXY 头之后才是明文业务字节"
        );
        let (decoded, n) = nfrp_common::proxy_protocol::decode_v2(&got).unwrap();
        assert_eq!(n, expected_len);
        assert_eq!(decoded.src(), Some(src));
        assert_eq!(decoded.dst(), Some(dst));
        assert_eq!(out, got, "回显应原样返回");
    }

    #[tokio::test]
    async fn 端到端_http2https_上游握手与响应都通() {
        let (up, got) = fake_tls_upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\ntls").await;
        let b = Bridge::http2https(cfg_to(up)).unwrap();
        let (out, r) = drive(
            b,
            b"GET / HTTP/1.1\r\nHost: vhost\r\nX-Forwarded-For: 1.2.3.4\r\nConnection: close\r\n\r\n",
        )
        .await;
        r.expect("插件应当正常收尾");
        assert!(
            String::from_utf8(got.await.unwrap())
                .unwrap()
                .contains("X-Forwarded-For: 1.2.3.4"),
            "http2https 要原样透传 XFF"
        );
        let resp = String::from_utf8(out).unwrap();
        assert!(resp.ends_with("tls"), "{resp}");
    }

    #[tokio::test]
    async fn 端到端_https2http_终止tls并补真实客户端ip() {
        let (crt, key) = tmp_cert("h2h");
        let (up, got) = fake_upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").await;
        let mut c = cfg_to(up);
        c.crt_path = crt;
        c.key_path = key;
        let b = Bridge::https2http(c).unwrap();

        let (cli, srv) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(async move {
            let ctx = real_ctx();
            b.serve(Box::pin(srv), Vec::new(), &ctx).await
        });
        // 客户端这一侧按 TLS 连（插件是 frpc 侧的 TLS 服务端）。
        let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let tls = TlsConnector::from(nfrp_common::frp::tls::client_config().unwrap())
            .connect(name, cli)
            .await
            .expect("与插件做 TLS 握手失败");
        let mut tls = Box::pin(tls);
        write_req(
            &mut tls,
            b"GET / HTTP/1.1\r\nHost: localhost\r\nX-Forwarded-For: 10.0.0.1\r\nConnection: close\r\n\r\n",
        )
        .await;
        let out = read_resp(&mut tls).await;
        task.await.unwrap().unwrap();

        let up_req = String::from_utf8(got.await.unwrap()).unwrap();
        assert!(
            up_req.contains("X-Forwarded-For: 10.0.0.1, 203.0.113.7"),
            "要追加真实客户端 IP：{up_req}"
        );
        assert!(up_req.contains("X-Forwarded-Proto: https"), "{up_req}");
        assert!(
            up_req.contains("X-Forwarded-Host: localhost"),
            "X-Forwarded-Host 取客户端 Host（SNI=localhost，Host 必须同域）：{up_req}"
        );
        assert!(String::from_utf8(out)
            .unwrap()
            .starts_with("HTTP/1.1 200 OK"));
    }

    /// Round 10：官方配置里 `crtPath` / `keyPath` 都是可选项；两者都不写时
    /// 上游 `httpsserver.New` 会走 `NewServerTLSConfig` 自动生成自签证书。
    /// 此前这里直接报「必须同时配置 crtPath 和 keyPath」，官方合法配置
    /// 每次连接都握手失败（EOF）。
    #[tokio::test]
    async fn 端到端_https2http_未配证书时自动生成自签证书() {
        let (up, got) = fake_upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nHELLO").await;
        let c = cfg_to(up); // crt_path / key_path 都是空
        let b = Bridge::https2http(c).expect("空证书应自动生成自签名配置，而不是报错");
        assert!(b.inbound_tls().is_some(), "必须真的装上了入站 TLS 配置");

        let (cli, srv) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(async move {
            let ctx = real_ctx();
            b.serve(Box::pin(srv), Vec::new(), &ctx).await
        });
        // 客户端默认不校验证书（与官方 frpc 一致），能握手即证明自签证书生效。
        let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let tls = TlsConnector::from(nfrp_common::frp::tls::client_config().unwrap())
            .connect(name, cli)
            .await
            .expect("空证书插件应能完成 TLS 握手");
        let mut tls = Box::pin(tls);
        write_req(
            &mut tls,
            b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        let out = read_resp(&mut tls).await;
        task.await.unwrap().unwrap();

        let up_req = String::from_utf8(got.await.unwrap()).unwrap();
        assert!(up_req.starts_with("GET / HTTP/1.1"), "{up_req}");
        let resp = String::from_utf8(out).unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
        assert!(resp.ends_with("HELLO"), "{resp}");
    }

    /// 三个入站 TLS 插件都支持「任一证书路径为空」；`https2https` / `tls2raw`
    /// 与 `https2http` 共用同一个 `load_inbound_tls` 分支，不能只修一个。
    #[test]
    fn 三个入站tls插件任一证书路径为空时都自动生成自签() {
        for kind in ["https2http", "https2https", "tls2raw"] {
            for (crt, key) in [
                ("", ""),
                // 只配一个路径：上游 `crtPath == "" || keyPath == ""` 同样
                // 生成自签，且**忽略**那个单独配置的路径（不读文件）。
                ("only-crt.pem", ""),
                ("", "only-key.pem"),
            ] {
                let mut c = cfg_to("127.0.0.1:1".parse().unwrap());
                c.crt_path = crt.into();
                c.key_path = key.into();
                let res = match kind {
                    "https2http" => Bridge::https2http(c),
                    "https2https" => Bridge::https2https(c),
                    _ => Bridge::tls2raw(c),
                };
                if let Err(e) = res {
                    panic!("{kind} 的 crtPath={crt:?} keyPath={key:?} 应自动生成自签配置：{e:#}");
                }
            }
        }
    }

    /// 只配其中一个路径时，上游 `NewServerTLSConfig` 走的是自签分支而不是
    /// 读取那个路径（`if certPath == "" || keyPath == ""`）。这里用不存在的
    /// 文件名锁住"不读那个单独路径、仍能构造"的官方语义。
    #[test]
    fn 入站tls只配一个证书路径时也自动生成自签() {
        for (kind, crt_only) in [
            ("https2http", true),
            ("https2http", false),
            ("https2https", true),
            ("tls2raw", false),
        ] {
            let mut c = cfg_to("127.0.0.1:1".parse().unwrap());
            if crt_only {
                c.crt_path = "only-crt.pem".into();
            } else {
                c.key_path = "only-key.pem".into();
            }
            let res = match kind {
                "https2http" => Bridge::https2http(c),
                "https2https" => Bridge::https2https(c),
                _ => Bridge::tls2raw(c),
            };
            assert!(
                res.is_ok(),
                "{kind} 只配一个证书路径时应同上游一样生成自签，而不是报错：{:?}",
                res.err().map(|e| format!("{e:#}"))
            );
        }
    }

    /// 端到端锁住"只配一个证书路径"这个官方合法配置：与都留空一样能完成
    /// TLS 握手并代理请求；那个单独配置的路径在上游语义里被忽略。
    #[tokio::test]
    async fn 端到端_https2http_只配一个证书路径时自动生成自签证书() {
        let (up, got) = fake_upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nHELLO").await;
        let mut c = cfg_to(up);
        c.crt_path = "/nonexistent/only-crt.pem".into();
        c.key_path = String::new();
        let b = Bridge::https2http(c).expect("只配一个路径应自动生成自签名配置，而不是报错");

        let (cli, srv) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(async move {
            let ctx = real_ctx();
            b.serve(Box::pin(srv), Vec::new(), &ctx).await
        });
        let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let tls = TlsConnector::from(nfrp_common::frp::tls::client_config().unwrap())
            .connect(name, cli)
            .await
            .expect("只配一个路径的自签插件应能完成 TLS 握手");
        let mut tls = Box::pin(tls);
        write_req(
            &mut tls,
            b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        let out = read_resp(&mut tls).await;
        task.await.unwrap().unwrap();

        let up_req = String::from_utf8(got.await.unwrap()).unwrap();
        assert!(up_req.starts_with("GET / HTTP/1.1"), "{up_req}");
        let resp = String::from_utf8(out).unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
        assert!(resp.ends_with("HELLO"), "{resp}");
    }

    #[tokio::test]
    async fn 端到端_https2https_两端都是tls() {
        let (crt, key) = tmp_cert("h2hs");
        let (up, got) = fake_tls_upstream(b"HTTP/1.1 204 No Content\r\n\r\n").await;
        let mut c = cfg_to(up);
        c.crt_path = crt;
        c.key_path = key;
        let b = Bridge::https2https(c).unwrap();

        let (cli, srv) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(async move {
            let ctx = real_ctx();
            b.serve(Box::pin(srv), Vec::new(), &ctx).await
        });
        let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let tls = TlsConnector::from(nfrp_common::frp::tls::client_config().unwrap())
            .connect(name, cli)
            .await
            .expect("与插件做 TLS 握手失败");
        let mut tls = Box::pin(tls);
        write_req(
            &mut tls,
            b"GET /x HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        let out = read_resp(&mut tls).await;
        task.await.unwrap().unwrap();
        assert!(String::from_utf8(got.await.unwrap())
            .unwrap()
            .starts_with("GET /x HTTP/1.1"));
        assert!(String::from_utf8(out).unwrap().contains("204 No Content"));
    }

    #[tokio::test]
    async fn 端到端_tls2raw_不解析http直接裸对流拷() {
        // 上游是个"收到 EOF 再回吐"的裸回显服务：能证明过去的是**明文**而不是 HTTP。
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let up = l.local_addr().unwrap();
        let got = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut buf = Vec::new();
            s.read_to_end(&mut buf).await.unwrap();
            s.write_all(&buf).await.unwrap();
            s.flush().await.unwrap();
            buf
        });

        let (crt, key) = tmp_cert("t2r");
        let mut c = cfg_to(up);
        c.crt_path = crt;
        c.key_path = key;
        let b = Bridge::tls2raw(c).unwrap();

        let (cli, srv) = tokio::io::duplex(64 * 1024);
        let task = tokio::spawn(async move {
            let ctx = real_ctx();
            b.serve(Box::pin(srv), Vec::new(), &ctx).await
        });
        let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let tls = TlsConnector::from(nfrp_common::frp::tls::client_config().unwrap())
            .connect(name, cli)
            .await
            .expect("与插件做 TLS 握手失败");
        let mut tls = Box::pin(tls);
        write_req(&mut tls, b"raw-bytes-not-http").await;
        tls.shutdown().await.expect("关掉 TLS 写方向失败");
        let out = read_resp(&mut tls).await;
        task.await.unwrap().unwrap();

        assert_eq!(
            got.await.unwrap(),
            b"raw-bytes-not-http",
            "上游该收到明文原样"
        );
        assert_eq!(out, b"raw-bytes-not-http", "回程也要原样");
    }

    /// Round 24 common-http-runtime 附加观测：客户端桥接转发 1xx 时也必须像
    /// server vhost 那样先剥逐跳头、删掉 1xx 不允许的 framing 头，再写出去。
    ///
    /// 旧实现直接 `write_all(&r.to_bytes())`：`Connection: close, X-Secret`、
    /// 被点名的 `X-Secret`、`Content-Length: 99`、`Transfer-Encoding: chunked`
    /// 全部原样到达访客；访客还可能因 `Connection: close` 提前关连接。
    /// 同时确认 103 之后的最终 200 与响应体仍完整送达。
    #[tokio::test]
    async fn round24_客户端转发_1xx_剥掉逐跳头与_framing_头() {
        const REPLY: &[u8] = b"HTTP/1.1 103 Early Hints\r\n\
            Link: </style.css>; rel=preload\r\n\
            Connection: close, X-Secret\r\n\
            X-Secret: leak\r\n\
            Content-Length: 99\r\n\
            Transfer-Encoding: chunked\r\n\r\n\
            HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";

        let (up, got) = fake_upstream(REPLY).await;
        let b = Bridge::http2http(cfg_to(up)).unwrap();
        let (out, r) = drive(
            b,
            b"GET /one HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
        )
        .await;
        r.expect("1xx 之后的最终 200 应正常转发并收尾");
        let text = String::from_utf8(out).expect("响应应是 UTF-8");
        let (interim, rest) = text
            .split_once("\r\n\r\n")
            .unwrap_or_else(|| panic!("响应头不完整：{text:?}"));
        assert!(
            interim.starts_with("HTTP/1.1 103 Early Hints\r\n"),
            "103 的状态行应原样到达访客：{text:?}"
        );
        assert!(
            interim.ends_with("Link: </style.css>; rel=preload"),
            "103 的 Link 头必须转发：{interim:?}"
        );
        let low = interim.to_ascii_lowercase();
        for banned in [
            "\r\nconnection:",
            "\r\nx-secret:",
            "\r\ncontent-length:",
            "\r\ntransfer-encoding:",
        ] {
            assert!(
                !low.contains(banned),
                "1xx 不应带逐跳头 / framing 头 {banned:?}：{interim:?}"
            );
        }
        assert!(
            !low.contains("leak") && !low.contains("close"),
            "被 Connection 点名的头与 close 不应出现在 1xx 上：{interim:?}"
        );
        let rest_low = rest.to_ascii_lowercase();
        assert!(
            rest_low.starts_with("http/1.1 200 ok\r\n"),
            "103 之后必须继续转发真正的最终 200：{text:?}"
        );
        assert!(
            rest_low.ends_with("\r\n\r\nok"),
            "最终响应体必须完整到达访客：{text:?}"
        );
        // 最终 200 的 framing 仍按原样（唯一 CL=2）转发，body 是 `ok`。
        assert!(rest_low.contains("\r\ncontent-length: 2\r\n"), "{text:?}");
        let req = tokio::time::timeout(TIMEOUT, got)
            .await
            .expect("上游没收到请求")
            .expect("假上游任务 panic");
        assert!(
            String::from_utf8_lossy(&req).starts_with("GET /one HTTP/1.1\r\n"),
            "上游应收到访客请求"
        );
    }

    // ==================================================================
    // 入站 HTTP/2（enableHTTP2 / ALPN h2）与 SNI/Host 421 的回归测试
    // ==================================================================

    fn tls_cfg_with_alpn(alpn: &[&[u8]]) -> Arc<rustls::ClientConfig> {
        let mut cfg = (*nfrp_common::frp::tls::client_config().unwrap()).clone();
        cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        Arc::new(cfg)
    }

    fn https_bridge(up: SocketAddr, enable_http2: bool) -> Bridge {
        let mut c = cfg_to(up);
        c.enable_http2 = enable_http2;
        Bridge::https2http(c).expect("https2http 构造失败")
    }

    fn spawn_bridge_serve(
        b: Bridge,
    ) -> (tokio::io::DuplexStream, tokio::task::JoinHandle<Result<()>>) {
        let (cli, srv) = tokio::io::duplex(256 * 1024);
        let task = tokio::spawn(async move {
            let ctx = real_ctx();
            b.serve(Box::pin(srv), Vec::new(), &ctx).await
        });
        (cli, task)
    }

    /// 连上 TLS 服务端并完成 h2 客户端握手；返回 SendRequest、连接驱动 task、
    /// 协商到的 ALPN 协议名（便于断言）。
    async fn spawn_h2_client(
        cli: tokio::io::DuplexStream,
        sni: &str,
        alpn: &[&[u8]],
    ) -> (
        h2::client::SendRequest<Bytes>,
        tokio::task::JoinHandle<()>,
        String,
    ) {
        let name = rustls::pki_types::ServerName::try_from(sni.to_string()).unwrap();
        let tls = TlsConnector::from(tls_cfg_with_alpn(alpn))
            .connect(name, cli)
            .await
            .expect("h2 客户端 TLS 握手失败");
        let negotiated = tls
            .get_ref()
            .1
            .alpn_protocol()
            .map(|p| String::from_utf8_lossy(p).into_owned())
            .unwrap_or_default();
        let (send, conn) = h2::client::handshake(tls).await.expect("h2 客户端握手失败");
        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });
        (send, conn_task, negotiated)
    }

    struct H2Reply {
        status: u16,
        headers: http::HeaderMap,
        body: Vec<u8>,
        trailers: Option<http::HeaderMap>,
        informational: Vec<(u16, http::HeaderMap)>,
    }

    /// 用一个 h2 连接发一条请求，读完响应体 / trailers / 1xx。
    async fn h2_exchange(
        send: &mut h2::client::SendRequest<Bytes>,
        method: &str,
        authority: &str,
        path: &str,
        extra: &[(&str, &str)],
        body: Option<&[u8]>,
    ) -> H2Reply {
        use std::future::Future;
        let uri = format!("https://{authority}{path}")
            .parse::<http::Uri>()
            .unwrap_or_else(|e| panic!("测试 URI 非法：{e}"));
        let mut builder = http::Request::builder().method(method).uri(uri);
        for (k, v) in extra {
            builder = builder.header(*k, *v);
        }
        let request = builder.body(()).unwrap();
        let mut send = send.clone().ready().await.expect("h2 SendRequest 未就绪");
        let (response_fut, mut stream) = send
            .send_request(request, body.is_none())
            .expect("h2 send_request 失败");
        if let Some(data) = body {
            stream
                .send_data(Bytes::copy_from_slice(data), true)
                .expect("h2 发送请求体失败");
        }

        let mut informational = Vec::new();
        let mut response_fut = std::pin::pin!(response_fut);
        let response = tokio::time::timeout(
            TIMEOUT,
            std::future::poll_fn(|cx| loop {
                match response_fut.as_mut().poll_informational(cx) {
                    std::task::Poll::Ready(Some(Ok(r))) => {
                        informational.push((r.status().as_u16(), r.headers().clone()));
                        continue;
                    }
                    std::task::Poll::Ready(Some(Err(e))) => {
                        return std::task::Poll::Ready(Err(e));
                    }
                    std::task::Poll::Ready(None) | std::task::Poll::Pending => {}
                }
                return response_fut.as_mut().poll(cx);
            }),
        )
        .await
        .expect("等待 h2 响应超时")
        .expect("h2 响应错误");

        let status = response.status().as_u16();
        let headers = response.headers().clone();
        let mut recv = response.into_body();
        let mut body = Vec::new();
        loop {
            match tokio::time::timeout(TIMEOUT, recv.data())
                .await
                .expect("等待 h2 响应体超时")
            {
                Some(Ok(chunk)) => {
                    if !chunk.is_empty() {
                        recv.flow_control()
                            .release_capacity(chunk.len())
                            .expect("release h2 recv capacity");
                        body.extend_from_slice(&chunk);
                    }
                }
                Some(Err(e)) => panic!("h2 读响应体失败：{e}"),
                None => break,
            }
        }
        let trailers = tokio::time::timeout(TIMEOUT, recv.trailers())
            .await
            .expect("等待 h2 trailers 超时")
            .expect("h2 trailers 错误");
        H2Reply {
            status,
            headers,
            body,
            trailers,
            informational,
        }
    }

    /// 客户端主动收尾并等 serve 返回。
    async fn close_h2_client(
        send: h2::client::SendRequest<Bytes>,
        conn: tokio::task::JoinHandle<()>,
        server: tokio::task::JoinHandle<Result<()>>,
    ) {
        drop(send);
        let _ = tokio::time::timeout(TIMEOUT, conn).await;
        let r = tokio::time::timeout(TIMEOUT, server)
            .await
            .expect("h2 serve 收尾超时")
            .expect("h2 serve 任务 panic");
        r.expect("h2 serve 应正常收尾");
    }

    /// 假上游：按 chunked 读请求（H2 无 Content-Length 的请求会被转成 chunked）。
    async fn read_chunked_request<S: AsyncRead + Unpin>(s: &mut S) -> Vec<u8> {
        let mut got = Vec::new();
        let mut buf = [0u8; 4096];
        let head_end = loop {
            if let Some(i) = find_subslice(&got, b"\r\n\r\n") {
                break i + 4;
            }
            let n = tokio::time::timeout(TIMEOUT, s.read(&mut buf))
                .await
                .expect("上游读请求头超时")
                .expect("上游读请求头出错");
            assert!(n > 0, "请求头不完整：{:?}", String::from_utf8_lossy(&got));
            got.extend_from_slice(&buf[..n]);
        };
        loop {
            if find_subslice(&got[head_end..], b"\r\n0\r\n\r\n").is_some()
                || got.ends_with(b"\r\n0\r\n\r\n")
            {
                break;
            }
            let n = tokio::time::timeout(TIMEOUT, s.read(&mut buf))
                .await
                .expect("上游读 chunked 请求体超时")
                .expect("上游读 chunked 请求体出错");
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buf[..n]);
        }
        got
    }

    async fn fake_upstream_chunked_request(
        reply: &'static [u8],
    ) -> (SocketAddr, tokio::task::JoinHandle<Vec<u8>>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let h = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.expect("假上游 accept 失败");
            let got = read_chunked_request(&mut s).await;
            s.write_all(reply).await.expect("上游写响应失败");
            s.flush().await.expect("上游 flush 失败");
            got
        });
        (addr, h)
    }

    #[tokio::test]
    async fn h2_alpn_协商后可以转发_get_并带上_forwarded_头() {
        let (up, got) = fake_upstream(
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nX-Reply: yes\r\nConnection: close\r\n\r\nhello",
        )
        .await;
        let b = https_bridge(up, true);
        assert_eq!(
            b.inbound_tls().unwrap().alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            "默认 enableHTTP2=true 的 ALPN 必须与官方一致"
        );
        let (cli, task) = spawn_bridge_serve(b);
        let (mut send, conn, alpn) = spawn_h2_client(cli, "localhost", &[b"h2", b"http/1.1"]).await;
        assert_eq!(alpn, "h2", "客户端 ALPN 为 h2 时必须协商到 h2");

        let r = h2_exchange(&mut send, "GET", "localhost", "/echo?x=1", &[], None).await;
        assert_eq!(r.status, 200);
        assert_eq!(r.body, b"hello");
        assert_eq!(r.headers.get("x-reply").unwrap(), "yes");
        assert!(
            r.headers.get("transfer-encoding").is_none(),
            "h2 响应不应带 Transfer-Encoding: {:?}",
            r.headers
        );
        assert!(
            r.headers.get("connection").is_none(),
            "h2 响应不应带 Connection: {:?}",
            r.headers
        );

        let up_req = String::from_utf8(got.await.unwrap()).unwrap();
        assert!(up_req.starts_with("GET /echo?x=1 HTTP/1.1\r\n"), "{up_req}");
        assert!(up_req.contains("Host: localhost"), "{up_req}");
        assert!(up_req.contains("X-Forwarded-For: 203.0.113.7"), "{up_req}");
        assert!(up_req.contains("X-Forwarded-Proto: https"), "{up_req}");
        assert!(up_req.contains("X-Forwarded-Host: localhost"), "{up_req}");
        assert!(up_req.contains("Connection: close"), "{up_req}");

        close_h2_client(send, conn, task).await;
    }

    #[tokio::test]
    async fn h2_post_有_content_length_与无_content_length_都完整送达上游() {
        // 有 CL：原样写 CL + body。
        let (up, got) = fake_upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
        let (cli, task) = spawn_bridge_serve(https_bridge(up, true));
        let (mut send, conn, _) = spawn_h2_client(cli, "localhost", &[b"h2"]).await;
        let r = h2_exchange(
            &mut send,
            "POST",
            "localhost",
            "/with-cl",
            &[("content-length", "5")],
            Some(b"hello"),
        )
        .await;
        assert_eq!((r.status, r.body.as_slice()), (200, &b"ok"[..]));
        let up_req = String::from_utf8(got.await.unwrap()).unwrap();
        assert!(up_req.starts_with("POST /with-cl HTTP/1.1\r\n"), "{up_req}");
        assert!(
            up_req.to_ascii_lowercase().contains("content-length: 5"),
            "有 CL 时必须透传 CL：{up_req}"
        );
        assert!(up_req.ends_with("\r\n\r\nhello"), "{up_req}");
        close_h2_client(send, conn, task).await;

        // 无 CL：上游请求必须改成 chunked（与 Go Transport 对未知长度 body 一致）。
        let (up, got) =
            fake_upstream_chunked_request(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
        let (cli, task) = spawn_bridge_serve(https_bridge(up, true));
        let (mut send, conn, _) = spawn_h2_client(cli, "localhost", &[b"h2"]).await;
        let r = h2_exchange(
            &mut send,
            "POST",
            "localhost",
            "/no-cl",
            &[],
            Some(b"hello"),
        )
        .await;
        assert_eq!((r.status, r.body.as_slice()), (200, &b"ok"[..]));
        let up_req = String::from_utf8(got.await.unwrap()).unwrap();
        assert!(up_req.starts_with("POST /no-cl HTTP/1.1\r\n"), "{up_req}");
        assert!(
            up_req
                .to_ascii_lowercase()
                .contains("transfer-encoding: chunked"),
            "无 CL 的 H2 请求体必须用 chunked 发给 HTTP/1.1 上游：{up_req}"
        );
        assert!(
            up_req.ends_with("\r\n\r\n5\r\nhello\r\n0\r\n\r\n"),
            "chunked 线格式必须完整：{up_req:?}"
        );
        close_h2_client(send, conn, task).await;
    }

    #[tokio::test]
    async fn h2_转发上游_chunked_响应与_trailers() {
        let (up, got) = fake_upstream(
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTrailer: X-Up\r\nContent-Length: 11\r\n\
              Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n\
              5\r\nhello\r\n6\r\n world\r\n0\r\nX-Up: yes\r\n\r\n",
        )
        .await;
        let (cli, task) = spawn_bridge_serve(https_bridge(up, true));
        let (mut send, conn, _) = spawn_h2_client(cli, "localhost", &[b"h2"]).await;
        let r = h2_exchange(&mut send, "GET", "localhost", "/chunked", &[], None).await;
        assert_eq!(r.status, 200);
        assert_eq!(r.body, b"hello world");
        assert_eq!(r.headers.get("content-type").unwrap(), "text/plain");
        assert!(
            r.headers.get("transfer-encoding").is_none(),
            "chunked 已在 h2 层解码，不应出现 TE：{:?}",
            r.headers
        );
        assert!(
            r.headers.get("content-length").is_none(),
            "CL+TE 时 TE 覆盖 CL，H2 响应不能再带 CL：{:?}",
            r.headers
        );
        assert_eq!(
            r.headers.get("trailer").map(|v| v.to_str().unwrap()),
            Some("X-Up"),
            "上游 Trailer 声明要保留：{:?}",
            r.headers
        );
        assert_eq!(
            r.trailers
                .as_ref()
                .and_then(|t| t.get("x-up"))
                .map(|v| v.to_str().unwrap()),
            Some("yes"),
            "trailers 必须转成 h2 trailers"
        );
        let _ = got.await.unwrap();
        close_h2_client(send, conn, task).await;
    }

    #[tokio::test]
    async fn h2_转发_1xx_中间响应与_expect_100_continue() {
        // 103 之后继续等最终 200。
        let (up, got) = fake_upstream(
            b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\
              Connection: X-Hop\r\nX-Hop: leak\r\n\r\n\
              HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
        )
        .await;
        let (cli, task) = spawn_bridge_serve(https_bridge(up, true));
        let (mut send, conn, _) = spawn_h2_client(cli, "localhost", &[b"h2"]).await;
        let r = h2_exchange(&mut send, "GET", "localhost", "/interim", &[], None).await;
        assert_eq!(r.status, 200);
        assert_eq!(r.body, b"ok");
        assert_eq!(
            r.informational.iter().map(|(s, _)| *s).collect::<Vec<_>>(),
            vec![103],
            "103 应作为 informational HEADERS 到达客户端"
        );
        let info_headers = &r.informational[0].1;
        assert_eq!(info_headers.get("link").unwrap(), "</a.css>; rel=preload");
        assert!(
            info_headers.get("x-hop").is_none(),
            "逐跳头要剥离：{info_headers:?}"
        );
        let _ = got.await.unwrap();
        close_h2_client(send, conn, task).await;

        // Expect: 100-continue：先回 100，再收 body 并正常得到 200。
        let (up, got) =
            fake_upstream_chunked_request(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
        let (cli, task) = spawn_bridge_serve(https_bridge(up, true));
        let (mut send, conn, _) = spawn_h2_client(cli, "localhost", &[b"h2"]).await;
        let r = h2_exchange(
            &mut send,
            "POST",
            "localhost",
            "/expect",
            &[("expect", "100-continue")],
            Some(b"hello"),
        )
        .await;
        assert_eq!(r.status, 200);
        assert_eq!(
            r.informational.iter().map(|(s, _)| *s).collect::<Vec<_>>(),
            vec![100],
            "Expect: 100-continue 必须先收到 100"
        );
        let up_req = String::from_utf8(got.await.unwrap()).unwrap();
        assert!(
            up_req.ends_with("\r\n\r\n5\r\nhello\r\n0\r\n\r\n"),
            "{up_req:?}"
        );
        assert!(
            !up_req.to_ascii_lowercase().contains("expect:"),
            "Expect 不应转给上游（已本地确认）：{up_req}"
        );
        close_h2_client(send, conn, task).await;
    }

    #[tokio::test]
    async fn h2_按_sni_与_host_规范化比较_不一致回_421() {
        // 三条匹配请求 + 一条 421 之后继续的请求，每条都要独立拨一次上游。
        let (up, got) =
            fake_upstream_many(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", 4).await;
        let (cli, task) = spawn_bridge_serve(https_bridge(up, true));
        let (mut send, conn, _) = spawn_h2_client(cli, "localhost", &[b"h2"]).await;

        // 大小写 / 末尾点 / 端口都按 CanonicalHost 规范化后相等。
        for authority in ["localhost", "LOCALHOST.:9999", "localhost:17003"] {
            let r = h2_exchange(&mut send, "GET", authority, "/ok", &[], None).await;
            assert_eq!(
                r.status, 200,
                "SNI=localhost 与 authority={authority} 应匹配"
            );
            assert_eq!(r.body, b"ok");
        }
        // 不匹配：421、空 body、content-length: 0；同一连接上的下一条仍可继续。
        let r = h2_exchange(&mut send, "GET", "other.test", "/bad", &[], None).await;
        assert_eq!(r.status, 421);
        assert!(r.body.is_empty(), "421 不应有正文");
        assert_eq!(
            r.headers.get("content-length").map(|v| v.to_str().unwrap()),
            Some("0"),
            "421 应带 content-length: 0：{:?}",
            r.headers
        );
        let r = h2_exchange(&mut send, "GET", "localhost", "/again", &[], None).await;
        assert_eq!(r.status, 200, "421 之后的同连接请求应照常处理");
        let _ = got.await.unwrap();
        close_h2_client(send, conn, task).await;

        // SNI=example.test 时，authority=example.test 匹配、localhost 不匹配。
        let (up, got) = fake_upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
        let (cli, task) = spawn_bridge_serve(https_bridge(up, true));
        let (mut send, conn, _) = spawn_h2_client(cli, "example.test", &[b"h2"]).await;
        let r = h2_exchange(&mut send, "GET", "example.test:8443", "/ok", &[], None).await;
        assert_eq!(r.status, 200);
        let r = h2_exchange(&mut send, "GET", "localhost", "/bad", &[], None).await;
        assert_eq!(r.status, 421);
        let _ = got.await.unwrap();
        close_h2_client(send, conn, task).await;
    }

    #[tokio::test]
    async fn h1_回退与_sni_host_421() {
        // enableHTTP2=true（默认）时 ALPN 只提供 http/1.1 的客户端仍走 H1 回退。
        let (up, got) = fake_upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
        let (cli, task) = spawn_bridge_serve(https_bridge(up, true));
        let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let tls = TlsConnector::from(tls_cfg_with_alpn(&[b"http/1.1"]))
            .connect(name, cli)
            .await
            .expect("ALPN=http/1.1 的 TLS 握手失败");
        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"http/1.1"[..]));
        let mut tls = Box::pin(tls);
        write_req(
            &mut tls,
            b"GET /h1 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        let out = read_resp(&mut tls).await;
        assert!(
            out.starts_with(b"HTTP/1.1 200 OK\r\n"),
            "{:?}",
            String::from_utf8_lossy(&out)
        );
        assert!(out.ends_with(b"ok"));
        let up_req = String::from_utf8(got.await.unwrap()).unwrap();
        assert!(up_req.starts_with("GET /h1 HTTP/1.1\r\n"), "{up_req}");
        assert!(task.await.unwrap().is_ok());

        // H1 + SNI/Host 不一致：421、content-length: 0。
        let (up, got) = fake_upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
        let (cli, task) = spawn_bridge_serve(https_bridge(up, true));
        let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let tls = TlsConnector::from(tls_cfg_with_alpn(&[b"http/1.1"]))
            .connect(name, cli)
            .await
            .expect("TLS 握手失败");
        let mut tls = Box::pin(tls);
        write_req(
            &mut tls,
            b"GET / HTTP/1.1\r\nHost: other.test\r\nConnection: close\r\n\r\n",
        )
        .await;
        let out = read_resp(&mut tls).await;
        let text = String::from_utf8_lossy(&out).to_ascii_lowercase();
        assert!(
            text.starts_with("http/1.1 421 misdirected request\r\n"),
            "{text}"
        );
        assert!(text.contains("\r\ncontent-length: 0\r\n"), "{text}");
        assert!(text.ends_with("\r\n\r\n"), "421 不应有正文：{text:?}");
        assert!(!text.contains("\r\n\r\nok"), "上游不该被调用：{text:?}");
        // 421 路径不拨上游，fake_upstream 的 accept 会一直等；直接取消它。
        got.abort();
        assert!(task.await.unwrap().is_ok());
    }

    #[tokio::test]
    async fn enable_http2_false_只协商_http11_而默认同时提供_h2() {
        // false：ALPN 只有 http/1.1，客户端给 h2 也只能选中 http/1.1。
        let (up, got) = fake_upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
        let b = https_bridge(up, false);
        assert_eq!(
            b.inbound_tls().unwrap().alpn_protocols,
            vec![b"http/1.1".to_vec()],
            "enableHTTP2=false 时只能提供 http/1.1"
        );
        let (cli, task) = spawn_bridge_serve(b);
        let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let tls = TlsConnector::from(tls_cfg_with_alpn(&[b"h2", b"http/1.1"]))
            .connect(name, cli)
            .await
            .expect("TLS 握手失败");
        assert_eq!(
            tls.get_ref().1.alpn_protocol(),
            Some(&b"http/1.1"[..]),
            "enableHTTP2=false 时 ALPN 不得选 h2"
        );
        let mut tls = Box::pin(tls);
        write_req(
            &mut tls,
            b"GET /off HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        let out = read_resp(&mut tls).await;
        assert!(out.starts_with(b"HTTP/1.1 200 OK\r\n"));
        assert!(out.ends_with(b"ok"));
        let up_req = String::from_utf8(got.await.unwrap()).unwrap();
        assert!(up_req.starts_with("GET /off HTTP/1.1\r\n"));
        assert!(task.await.unwrap().is_ok());

        // false + 客户端只提供 h2：TLS 握手必须失败（官方是 no_application_protocol alert）。
        let (up, got) = fake_upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
        let (cli, task) = spawn_bridge_serve(https_bridge(up, false));
        let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let res = TlsConnector::from(tls_cfg_with_alpn(&[b"h2"]))
            .connect(name, cli)
            .await;
        assert!(
            res.is_err(),
            "只提供 h2 的客户端在 enableHTTP2=false 时应握手失败"
        );
        got.abort();
        let _ = tokio::time::timeout(TIMEOUT, task).await;
    }

    #[tokio::test]
    async fn h2_大请求体与大响应体走流控不会卡在_64k_窗口() {
        // 上传 200 KiB：服务端每块都 release_capacity 才能走完。
        let body = vec![b'u'; 200 * 1024];
        let (up, got) = fake_upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
        let (cli, task) = spawn_bridge_serve(https_bridge(up, true));
        let (mut send, conn, _) = spawn_h2_client(cli, "localhost", &[b"h2"]).await;
        let r = h2_exchange(
            &mut send,
            "POST",
            "localhost",
            "/upload",
            &[("content-length", "204800")],
            Some(&body),
        )
        .await;
        assert_eq!((r.status, r.body.as_slice()), (200, &b"ok"[..]));
        let up_req = got.await.unwrap();
        let pos = find_subslice(&up_req, b"\r\n\r\n").unwrap() + 4;
        assert_eq!(up_req.len() - pos, body.len(), "上传体长度不对");
        assert!(up_req[pos..].iter().all(|&b| b == b'u'));
        close_h2_client(send, conn, task).await;

        // 下载 200 KiB：服务端必须按 h2 发送窗口分块 + 等 capacity，客户端释放容量。
        let mut reply =
            b"HTTP/1.1 200 OK\r\nContent-Length: 204800\r\nConnection: close\r\n\r\n".to_vec();
        reply.extend(std::iter::repeat_n(b'd', 200 * 1024));
        let reply: &'static [u8] = Box::leak(reply.into_boxed_slice());
        let (up, got) = fake_upstream(reply).await;
        let (cli, task) = spawn_bridge_serve(https_bridge(up, true));
        let (mut send, conn, _) = spawn_h2_client(cli, "localhost", &[b"h2"]).await;
        let r = h2_exchange(&mut send, "GET", "localhost", "/download", &[], None).await;
        assert_eq!(r.status, 200);
        assert_eq!(
            r.headers.get("content-length").map(|v| v.to_str().unwrap()),
            Some("204800")
        );
        assert_eq!(r.body.len(), 200 * 1024);
        assert!(r.body.iter().all(|&b| b == b'd'));
        let _ = got.await.unwrap();
        close_h2_client(send, conn, task).await;
    }

    #[tokio::test]
    async fn h2_同一连接上并发多路_stream() {
        let (up, got) = fake_upstream_many(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
            8,
        )
        .await;
        let (cli, task) = spawn_bridge_serve(https_bridge(up, true));
        let (send, conn, _) = spawn_h2_client(cli, "localhost", &[b"h2"]).await;
        let futs =
            (0..8).map(|i| {
                let mut s = send.clone();
                async move {
                    h2_exchange(&mut s, "GET", "localhost", &format!("/c{i}"), &[], None).await
                }
            });
        let replies = futures::future::join_all(futs).await;
        for r in replies {
            assert_eq!((r.status, r.body.as_slice()), (200, &b"ok"[..]));
        }
        let reqs = got.await.unwrap();
        assert_eq!(reqs.len(), 8);
        let mut paths: Vec<String> = reqs
            .iter()
            .map(|r| {
                String::from_utf8_lossy(r)
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string()
            })
            .collect();
        paths.sort();
        let mut want: Vec<String> = (0..8).map(|i| format!("GET /c{i} HTTP/1.1")).collect();
        want.sort();
        assert_eq!(paths, want, "8 条并发 stream 都应对应到独立上游请求");
        close_h2_client(send, conn, task).await;
    }

    // ==================================================================
    // Round 28 review2：HTTP/2 请求体/响应并发、H1 绝对形式 authority、
    // HTTP/2 服务器资源上限
    // ==================================================================

    /// 只读到请求头（可能顺带读到正文开头），把多余字节一并交回，避免测试
    /// 假上游自己丢正文。
    async fn read_request_head_only<S: AsyncRead + Unpin>(s: &mut S) -> (Vec<u8>, Vec<u8>) {
        let mut got = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            if let Some(i) = find_subslice(&got, b"\r\n\r\n") {
                let split = i + 4;
                return (got[..split].to_vec(), got[split..].to_vec());
            }
            let n = tokio::time::timeout(TIMEOUT, s.read(&mut buf))
                .await
                .expect("上游读请求头超时")
                .expect("上游读请求头出错");
            assert!(
                n > 0,
                "请求头未完整就 EOF：{:?}",
                String::from_utf8_lossy(&got)
            );
            got.extend_from_slice(&buf[..n]);
        }
    }

    #[test]
    fn 有效请求主机优先绝对形式_authority() {
        let absolute = parts(&[
            "GET http://Evil.Example:8080/hello?x=1 HTTP/1.1",
            "Host: good.example",
        ]);
        assert_eq!(
            effective_request_host(&absolute),
            "Evil.Example:8080",
            "Go 服务端 r.Host 对绝对形式请求取 URI authority"
        );
        let userinfo = parts(&[
            "GET HTTP://user:pw@Evil.Example:8080/hello HTTP/1.1",
            "Host: good.example",
        ]);
        assert_eq!(
            effective_request_host(&userinfo),
            "Evil.Example:8080",
            "authority 里的 userinfo 不属于 r.Host，scheme 大小写不敏感"
        );
        let origin = parts(&["GET /hello HTTP/1.1", "Host: good.example:8443"]);
        assert_eq!(effective_request_host(&origin), "good.example:8443");
        assert_eq!(effective_request_host(&parts(&["GET / HTTP/1.1"])), "");
    }

    /// 回归 review2：绝对形式 URI 的 authority 必须参与 H1 的 SNI/Host 检查，
    /// 只看 Host 头会漏掉 `GET http://evil.example/hello` 这类请求。
    #[tokio::test]
    async fn h1_421_按绝对形式_uri_authority_判断() {
        // SNI=good.example，绝对形式 authority=evil.example、Host=good.example -> 421。
        let (up, got) = fake_upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
        let (cli, task) = spawn_bridge_serve(https_bridge(up, true));
        let name = rustls::pki_types::ServerName::try_from("good.example").unwrap();
        let tls = TlsConnector::from(tls_cfg_with_alpn(&[b"http/1.1"]))
            .connect(name, cli)
            .await
            .expect("TLS 握手失败");
        let mut tls = Box::pin(tls);
        write_req(
            &mut tls,
            b"GET HTTP://user:pw@evil.example/hello HTTP/1.1\r\nHost: good.example\r\nConnection: close\r\n\r\n",
        )
        .await;
        let out = read_resp(&mut tls).await;
        let text = String::from_utf8_lossy(&out).to_ascii_lowercase();
        assert!(
            text.starts_with("http/1.1 421 misdirected request\r\n"),
            "{text}"
        );
        assert!(
            !text.contains("\r\n\r\nok"),
            "SNI 与绝对 URI authority 不一致时不该调上游"
        );
        got.abort();
        assert!(task.await.unwrap().is_ok());

        // 反过来：绝对形式 authority=good.example、Host=evil.example -> 200；
        // 上游 Host / X-Forwarded-Host 都取有效 authority（r.Host）。
        let (up, got) = fake_upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
        let (cli, task) = spawn_bridge_serve(https_bridge(up, true));
        let name = rustls::pki_types::ServerName::try_from("good.example").unwrap();
        let tls = TlsConnector::from(tls_cfg_with_alpn(&[b"http/1.1"]))
            .connect(name, cli)
            .await
            .expect("TLS 握手失败");
        let mut tls = Box::pin(tls);
        write_req(
            &mut tls,
            b"GET http://user:pw@good.example/hello HTTP/1.1\r\nHost: evil.example\r\nConnection: close\r\n\r\n",
        )
        .await;
        let out = read_resp(&mut tls).await;
        assert!(
            out.starts_with(b"HTTP/1.1 200 OK\r\n"),
            "{:?}",
            String::from_utf8_lossy(&out)
        );
        let up_req = String::from_utf8(got.await.unwrap()).unwrap();
        assert!(up_req.starts_with("GET /hello HTTP/1.1\r\n"), "{up_req}");
        assert!(
            up_req.contains("Host: good.example"),
            "上游 Host 应取绝对 URI authority：{up_req}"
        );
        assert!(
            up_req.contains("X-Forwarded-Host: good.example"),
            "X-Forwarded-Host 同官方 r.Host：{up_req}"
        );
        assert!(task.await.unwrap().is_ok());
    }

    /// 回归 review2：上游在请求体还没 END_STREAM 时就回 413，插件必须立刻把
    /// 413 送给客户端，不能等客户端把请求体送完（也不能等上游关闭）。
    #[tokio::test]
    async fn h2_上游提前_413_不等请求体_end_stream() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let got_head = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let (head, leftover) = read_request_head_only(&mut s).await;
            s.write_all(
                b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 7\r\nConnection: close\r\n\r\nToo big",
            )
            .await
            .unwrap();
            s.flush().await.unwrap();
            // 先用 FIN 关掉写半部，让 413 可靠送达；随后带着未读的 1MiB
            // 请求体 close（Windows 可能发 RST）制造 upload 写失败。
            let _ = s.shutdown().await;
            (head, leftover)
        });
        let (cli, task) = spawn_bridge_serve(https_bridge(addr, true));
        let (send, conn, _) = spawn_h2_client(cli, "localhost", &[b"h2"]).await;

        let uri = "https://localhost/upload".parse::<http::Uri>().unwrap();
        let request = http::Request::builder()
            .method("POST")
            .uri(uri)
            .header("content-length", "1048576")
            .body(())
            .unwrap();
        let mut ready = send.clone().ready().await.expect("h2 SendRequest 未就绪");
        let (response_fut, mut upload) = ready.send_request(request, false).expect("send_request");
        // 发 1 MiB 且不 END_STREAM：客户端仍在持续上传（holding body open），
        // 同时上游只读了请求头就回 413 并关闭，制造「上传写失败 vs 413」竞态。
        upload
            .send_data(Bytes::from(vec![b'x'; 1024 * 1024]), false)
            .expect("发送 1MiB 请求体");

        let response = tokio::time::timeout(Duration::from_secs(5), response_fut)
            .await
            .expect("上游提前 413 时必须在请求体结束前就收到响应")
            .expect("413 响应错误");
        assert_eq!(response.status().as_u16(), 413);
        let mut recv = response.into_body();
        let mut body = Vec::new();
        while let Some(chunk) = tokio::time::timeout(Duration::from_secs(5), recv.data())
            .await
            .expect("413 响应体超时")
        {
            let chunk = chunk.expect("413 响应体块错误");
            recv.flow_control()
                .release_capacity(chunk.len())
                .expect("release capacity");
            body.extend_from_slice(&chunk);
        }
        assert_eq!(body, b"Too big");
        // 响应已完整收到，但上传流仍未 END_STREAM；丢弃它收尾。
        drop(recv);
        drop(upload);
        drop(ready);

        let (head, _leftover) = got_head.await.unwrap();
        let head_low = String::from_utf8_lossy(&head).to_ascii_lowercase();
        assert!(
            head_low.starts_with("post /upload http/1.1\r\n"),
            "{head_low}"
        );
        assert!(
            head_low.contains("content-length: 1048576"),
            "上游应看到完整请求头（含原始 CL）：{head_low}"
        );
        close_h2_client(send, conn, task).await;
    }

    /// 回归 review2：全双工 / gRPC-like —— 请求体还在一半时，响应头和第一个
    /// DATA 块必须已经能到达客户端；收到后再继续发剩余请求体。
    #[tokio::test]
    async fn h2_短请求体上传失败仍转发提前_413() {
        // 客户端用 chunked（无 CL）短正文并立刻 END_STREAM；上游只读头就回
        // 413 并 close。上传泵可能写失败（RST），但 413 必须仍能到达客户端。
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let got = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let (head, _leftover) = read_request_head_only(&mut s).await;
            s.write_all(
                b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 7\r\nConnection: close\r\n\r\nToo big",
            )
            .await
            .unwrap();
            s.flush().await.unwrap();
            let _ = s.shutdown().await;
            head
        });
        let (cli, task) = spawn_bridge_serve(https_bridge(addr, true));
        let (send, conn, _) = spawn_h2_client(cli, "localhost", &[b"h2"]).await;
        let uri = "https://localhost/short".parse::<http::Uri>().unwrap();
        let request = http::Request::builder()
            .method("POST")
            .uri(uri)
            .body(())
            .unwrap();
        let mut ready = send.clone().ready().await.expect("h2 SendRequest 未就绪");
        let (response_fut, mut upload) = ready.send_request(request, false).expect("send_request");
        upload
            .send_data(Bytes::from_static(b"x"), true)
            .expect("发送短请求体");
        let response = tokio::time::timeout(Duration::from_secs(5), response_fut)
            .await
            .expect("短正文上传失败时仍须收到 413")
            .expect("413 响应错误");
        assert_eq!(response.status().as_u16(), 413);
        let mut recv = response.into_body();
        let mut body = Vec::new();
        while let Some(chunk) = tokio::time::timeout(Duration::from_secs(5), recv.data())
            .await
            .expect("413 响应体超时")
        {
            let chunk = chunk.expect("413 响应体块错误");
            recv.flow_control()
                .release_capacity(chunk.len())
                .expect("release capacity");
            body.extend_from_slice(&chunk);
        }
        assert_eq!(body, b"Too big");
        drop(recv);
        drop(upload);
        drop(ready);
        let _ = got.await.unwrap();
        close_h2_client(send, conn, task).await;
    }

    /// 回归 review2：全双工 / gRPC-like —— 请求体还在一半时，响应头和第一个
    /// DATA 块必须已经能到达客户端；收到后再继续发剩余请求体。
    #[tokio::test]
    async fn h2_全双工响应在请求体结束前开始() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let up_task = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let (head, mut body) = read_request_head_only(&mut s).await;
            // 只读到请求头就立刻回响应头 + 第一块，不等请求体。
            s.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nfirst\r\n",
            )
            .await
            .unwrap();
            s.flush().await.unwrap();
            body.truncate(10);
            if body.len() < 10 {
                let mut rest = vec![0u8; 10 - body.len()];
                s.read_exact(&mut rest).await.expect("读剩余请求体失败");
                body.extend_from_slice(&rest);
            }
            s.write_all(b"6\r\nsecond\r\n0\r\n\r\n").await.unwrap();
            s.flush().await.unwrap();
            (head, body)
        });
        let (cli, task) = spawn_bridge_serve(https_bridge(addr, true));
        let (send, conn, _) = spawn_h2_client(cli, "localhost", &[b"h2"]).await;

        let uri = "https://localhost/duplex".parse::<http::Uri>().unwrap();
        let request = http::Request::builder()
            .method("POST")
            .uri(uri)
            .header("content-length", "10")
            .body(())
            .unwrap();
        let mut ready = send.clone().ready().await.expect("h2 SendRequest 未就绪");
        let (response_fut, mut upload) = ready.send_request(request, false).expect("send_request");
        upload
            .send_data(Bytes::from_static(b"hello"), false)
            .expect("发送前半请求体");

        // 还没有 END_STREAM：响应头必须先到，并且先收到第一块。
        let response = tokio::time::timeout(Duration::from_secs(5), response_fut)
            .await
            .expect("全双工：响应头不能在请求体结束之后才到")
            .expect("200 响应错误");
        assert_eq!(response.status().as_u16(), 200);
        let mut recv = response.into_body();
        let first = tokio::time::timeout(Duration::from_secs(5), recv.data())
            .await
            .expect("全双工：第一个响应块超时")
            .expect("响应块错误")
            .expect("响应块");
        assert_eq!(&first[..], b"first");
        recv.flow_control()
            .release_capacity(first.len())
            .expect("release capacity");

        // 收到第一块之后才送完剩余请求体。
        upload
            .send_data(Bytes::from_static(b"world"), true)
            .expect("发送后半请求体并 END_STREAM");
        let mut rest = Vec::new();
        while let Some(chunk) = tokio::time::timeout(Duration::from_secs(5), recv.data())
            .await
            .expect("全双工：剩余响应块超时")
        {
            let chunk = chunk.expect("响应块错误");
            recv.flow_control()
                .release_capacity(chunk.len())
                .expect("release capacity");
            rest.extend_from_slice(&chunk);
        }
        assert_eq!(rest, b"second");
        drop(recv);
        drop(upload);
        drop(ready);

        let (head, upstream_body) = up_task.await.unwrap();
        assert_eq!(upstream_body, b"helloworld");
        assert!(String::from_utf8_lossy(&head)
            .to_ascii_lowercase()
            .starts_with("post /duplex http/1.1\r\n"));
        close_h2_client(send, conn, task).await;
    }

    /// 回归 review2：上游 101 在 HTTP/2 里不能作为最终状态（RFC 9113）；
    /// 对齐 h2c `build_101_response`，映射成 200 + END_STREAM。
    #[tokio::test]
    async fn h2_上游_101_映射为_200_end_stream() {
        // HTTP/2 不能把 101 当最终状态；对齐 h2c 的 `build_101_response`：
        // 映射成 200 + END_STREAM，并剥掉 Upgrade / Connection。
        let (up, got) = fake_upstream(
            b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nX-Up: keep\r\n\r\n",
        )
        .await;
        let (cli, task) = spawn_bridge_serve(https_bridge(up, true));
        let (mut send, conn, _) = spawn_h2_client(cli, "localhost", &[b"h2"]).await;
        let r = h2_exchange(&mut send, "GET", "localhost", "/ws", &[], None).await;
        assert_eq!(r.status, 200, "h2 中的 101 必须映射成 200");
        assert!(r.body.is_empty(), "101 映射后的响应没有正文");
        assert_eq!(
            r.headers.get("x-up").map(|v| v.to_str().unwrap()),
            Some("keep"),
            "101 的非逐跳头仍应保留：{:?}",
            r.headers
        );
        assert!(r.headers.get("upgrade").is_none(), "{:?}", r.headers);
        assert!(r.headers.get("connection").is_none(), "{:?}", r.headers);
        let _ = got.await.unwrap();
        close_h2_client(send, conn, task).await;
    }

    /// 回归 review2：HTTP/2 服务器必须通告与 h2c 相同的 SETTINGS 上限
    /// （MAX_CONCURRENT_STREAMS=250），并在客户端不发 preface/SETTINGS 时按
    /// 握手超时收尾（测试构建下超时 2 秒）。
    #[tokio::test]
    async fn h2_服务器上限_250_流与握手超时() {
        let (up, got) = fake_upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
        let (cli, task) = spawn_bridge_serve(https_bridge(up, true));
        let (mut send, conn, _) = spawn_h2_client(cli, "localhost", &[b"h2"]).await;
        let r = h2_exchange(&mut send, "GET", "localhost", "/limit", &[], None).await;
        assert_eq!((r.status, r.body.as_slice()), (200, &b"ok"[..]));
        assert_eq!(
            send.current_max_send_streams(),
            250,
            "服务端必须通告 SETTINGS_MAX_CONCURRENT_STREAMS=250（对齐 h2c / Go）"
        );
        let _ = got.await.unwrap();
        close_h2_client(send, conn, task).await;

        // TLS 协商 h2 之后不发送 h2 preface / SETTINGS：握手应在超时后失败。
        let (up, got) = fake_upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
        let (cli, task) = spawn_bridge_serve(https_bridge(up, true));
        let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let tls = TlsConnector::from(tls_cfg_with_alpn(&[b"h2"]))
            .connect(name, cli)
            .await
            .expect("TLS 握手失败");
        let start = std::time::Instant::now();
        let res = tokio::time::timeout(Duration::from_secs(6), task)
            .await
            .expect("h2 握手超时后 serve 应结束")
            .expect("serve 任务 panic");
        let err = res.expect_err("客户端不发 h2 preface 时握手必须超时失败");
        let msg = format!("{err:#}");
        assert!(msg.contains("握手超时"), "错误文案应说明握手超时：{msg}");
        assert!(
            start.elapsed() >= Duration::from_secs(1),
            "不应在超时前立刻失败：{:?}",
            start.elapsed()
        );
        drop(tls);
        got.abort();
    }

    #[test]
    fn 非_http_scheme_绝对形式_authority_与_origin_form() {
        for (target, authority, path) in [
            (
                "ftp://user:pw@Evil.Example:2121/a?q=1#frag",
                "Evil.Example:2121",
                Some("/a?q=1"),
            ),
            ("ws://evil.example/chat", "evil.example", Some("/chat")),
            ("wss://good.example:443/", "good.example:443", Some("/")),
            ("ws://evil.example", "evil.example", Some("/")),
        ] {
            let req = parts(&[&format!("GET {target} HTTP/1.1"), "Host: good.example"]);
            assert_eq!(effective_request_host(&req), authority, "{target}");
            assert_eq!(origin_form(target).as_deref(), path, "{target}");
        }
        assert_eq!(origin_form("/relative?x=1"), None);
        assert_eq!(origin_form("not a uri"), None);
    }

    /// Round 29 security review F2/F3：
    /// 任意合法 scheme 的绝对形式 authority 参与 SNI 421 比较与转发；
    /// 重复 Host 在 SNI 检查前按 Go `http.Server` 回 400。
    #[tokio::test]
    async fn h1_421_ws_ftp_绝对形式与重复_host_回_400() {
        use rustls::pki_types::ServerName;

        // 1) ws://evil + Host good（SNI good）-> 421，不能借非 http scheme 绕过。
        let (up, got) = fake_upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
        let (cli, task) = spawn_bridge_serve(https_bridge(up, true));
        let name = ServerName::try_from("good.example").unwrap();
        let tls = TlsConnector::from(tls_cfg_with_alpn(&[b"http/1.1"]))
            .connect(name, cli)
            .await
            .expect("TLS 握手失败");
        let mut tls = Box::pin(tls);
        write_req(
            &mut tls,
            b"GET ws://evil.example/chat HTTP/1.1\r\nHost: good.example\r\nConnection: close\r\n\r\n",
        )
        .await;
        let out = read_resp(&mut tls).await;
        assert!(
            String::from_utf8_lossy(&out).starts_with("HTTP/1.1 421 Misdirected Request\r\n"),
            "ws 绝对形式 authority 必须参与 421：{}",
            String::from_utf8_lossy(&out)
        );
        drop(tls);
        got.abort();
        let _ = task.await;

        // 2) 重复 Host（origin-form 与 absolute-form 都）-> 官方精确 400。
        for raw in [
            &b"GET /x HTTP/1.1\r\nHost: good.example\r\nHost: evil.example\r\nConnection: close\r\n\r\n"[..],
            &b"GET ftp://good.example/x HTTP/1.1\r\nHost: good.example\r\nHost: evil.example\r\nConnection: close\r\n\r\n"[..],
        ] {
            let (up, got) = fake_upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
            let (cli, task) = spawn_bridge_serve(https_bridge(up, true));
            let name = ServerName::try_from("good.example").unwrap();
            let tls = TlsConnector::from(tls_cfg_with_alpn(&[b"http/1.1"]))
                .connect(name, cli)
                .await
                .expect("TLS 握手失败");
            let mut tls = Box::pin(tls);
            write_req(&mut tls, raw).await;
            let out = read_resp(&mut tls).await;
            assert_eq!(out, TOO_MANY_HOSTS_RESPONSE, "重复 Host 必须回官方 400");
            drop(tls);
            got.abort();
            let _ = task.await;
        }

        // 3) 匹配 SNI 的 ftp://good.example -> 200，上游收到 origin-form 与
        //    URI authority 作为 Host（不是 Host 头里的 ignored）。
        let (up, got) = fake_upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
        let (cli, task) = spawn_bridge_serve(https_bridge(up, true));
        let name = ServerName::try_from("good.example").unwrap();
        let tls = TlsConnector::from(tls_cfg_with_alpn(&[b"http/1.1"]))
            .connect(name, cli)
            .await
            .expect("TLS 握手失败");
        let mut tls = Box::pin(tls);
        write_req(
            &mut tls,
            b"GET ftp://good.example/a?q=1 HTTP/1.1\r\nHost: ignored\r\nConnection: close\r\n\r\n",
        )
        .await;
        let out = read_resp(&mut tls).await;
        assert!(
            String::from_utf8_lossy(&out).starts_with("HTTP/1.1 200 OK\r\n"),
            "{}",
            String::from_utf8_lossy(&out)
        );
        drop(tls);
        let raw = got.await.expect("上游记录任务");
        let text = String::from_utf8_lossy(&raw).to_string();
        let lower = text.to_ascii_lowercase();
        assert!(
            text.starts_with("GET /a?q=1 HTTP/1.1\r\n"),
            "非 http scheme 也要还原 origin-form：{text:?}"
        );
        assert!(
            lower.contains("host: good.example\r\n"),
            "URI authority 应成为上游 Host：{text:?}"
        );
        let _ = task.await;
    }

    /// Round 29：桥接插件（此处 http2http）与官方 ReverseProxy/DefaultTransport
    /// 一样自动协商 gzip：无 AE 时加 `Accept-Encoding: gzip` 并透明解压/删 CE+CL；
    /// 客户端显式发 AE:gzip 时原样透传压缩响应（不二次解压）。
    #[tokio::test]
    async fn h1_桥接自动gzip_与显式_ae_透传() {
        use crate::plugin::static_file::gzip_compress;

        let gz = gzip_compress(b"bridge-gzip-ok");
        let mut reply = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            gz.len()
        )
        .into_bytes();
        reply.extend_from_slice(&gz);
        let reply: &'static [u8] = Box::leak(reply.into_boxed_slice());

        // 1) 客户端无 AE -> 代理加 AE、解压、删 CE/CL。
        let (up, got) = fake_upstream(reply).await;
        let (out, r) = drive(
            Bridge::http2http(cfg_to(up)).expect("Bridge::http2http"),
            b"GET /gzip HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        r.expect("auto gzip 桥接应收尾成功");
        let text = String::from_utf8_lossy(&out).to_string();
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
        assert!(
            !text.to_ascii_lowercase().contains("content-encoding:"),
            "自动解压后应删 CE：{text}"
        );
        assert!(
            !text.to_ascii_lowercase().contains("content-length:"),
            "自动解压后不应保留压缩 CL：{text}"
        );
        assert!(text.contains("bridge-gzip-ok"), "应解压出明文：{text}");
        let raw = got.await.expect("上游记录任务");
        let head = String::from_utf8_lossy(&raw).to_string();
        assert!(
            head.to_ascii_lowercase().contains("accept-encoding: gzip"),
            "上游应看到自动加的 AE：{head}"
        );

        // 2) 客户端显式 AE:gzip -> 不再加、不解压，CE/CL 原样保留。
        let (up, got) = fake_upstream(reply).await;
        let (out, r) = drive(
            Bridge::http2http(cfg_to(up)).expect("Bridge::http2http"),
            b"GET /gzip HTTP/1.1\r\nHost: localhost\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n",
        )
        .await;
        r.expect("显式 AE gzip 桥接应收尾成功");
        let text = String::from_utf8_lossy(&out).to_string();
        assert!(
            text.to_ascii_lowercase().contains("content-encoding: gzip"),
            "{text}"
        );
        assert!(
            text.to_ascii_lowercase()
                .contains(&format!("content-length: {}", gz.len())),
            "{text}"
        );
        assert!(out.ends_with(&gz), "压缩 body 应原样透传");
        let _ = got.await;
    }

    /// Round 29：H2 入站（https2http）同样透明解压自动协商的 gzip。
    #[tokio::test]
    async fn h2_自动gzip_透明解压() {
        use crate::plugin::static_file::gzip_compress;

        let gz = gzip_compress(b"h2-gzip-ok");
        let mut reply = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            gz.len()
        )
        .into_bytes();
        reply.extend_from_slice(&gz);
        let reply: &'static [u8] = Box::leak(reply.into_boxed_slice());
        let (up, got) = fake_upstream(reply).await;
        let (cli, task) = spawn_bridge_serve(https_bridge(up, true));
        let (send, conn, _) = spawn_h2_client(cli, "localhost", &[b"h2"]).await;
        let mut send = send;
        let r = h2_exchange(&mut send, "GET", "localhost", "/gzip", &[], None).await;
        assert_eq!(r.status, 200);
        assert!(
            r.headers.get("content-encoding").is_none(),
            "自动解压后应删 CE：{:?}",
            r.headers
        );
        assert!(
            r.headers.get("content-length").is_none(),
            "自动解压后应删 CL：{:?}",
            r.headers
        );
        assert_eq!(r.body, b"h2-gzip-ok");
        let raw = got.await.expect("上游记录任务");
        let head = String::from_utf8_lossy(&raw).to_string();
        assert!(
            head.to_ascii_lowercase().contains("accept-encoding: gzip"),
            "上游应看到自动加的 AE：{head}"
        );
        close_h2_client(send, conn, task).await;
    }

    /// Round 30 F2：桥接自动 gzip 只在有正文时解码。CL0 / 204 / 304 必须
    /// 保留 CE（200 还保留 CL0），不能让空 gzip 流把响应变成 0 字节/错误。
    #[tokio::test]
    async fn h1_自动gzip_cl0_与_no_body_保留_ce() {
        let cases: [(&str, &'static [u8], bool); 3] = [
            (
                "200 cl0",
                b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                true,
            ),
            (
                "204",
                b"HTTP/1.1 204 No Content\r\nContent-Encoding: gzip\r\nConnection: close\r\n\r\n",
                false,
            ),
            (
                "304",
                b"HTTP/1.1 304 Not Modified\r\nContent-Encoding: gzip\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                false,
            ),
        ];
        for (name, response, keep_cl0) in cases {
            let (up, got) = fake_upstream(response).await;
            let (out, r) = drive(
                Bridge::http2http(cfg_to(up)).expect("Bridge::http2http"),
                b"GET /x HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            )
            .await;
            r.expect("F2 桥接应收尾成功");
            let text = String::from_utf8_lossy(&out).to_string();
            let low = text.to_ascii_lowercase();
            assert!(low.contains("content-encoding: gzip"), "{name}: {text}");
            if keep_cl0 {
                assert!(low.contains("content-length: 0"), "{name}: {text}");
            }
            assert!(text.ends_with("\r\n\r\n"), "{name}: 不应有正文：{text}");
            let raw = got.await.expect("上游记录任务");
            let head = String::from_utf8_lossy(&raw);
            assert!(
                head.to_ascii_lowercase().contains("accept-encoding: gzip"),
                "{name}: {head}"
            );
        }
    }

    #[tokio::test]
    async fn h2_自动gzip_cl0_与_no_body_保留_ce() {
        for (name, response, want_status, keep_cl0) in [
            (
                "200 cl0",
                b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".as_slice(),
                200u16,
                true,
            ),
            (
                "304",
                b"HTTP/1.1 304 Not Modified\r\nContent-Encoding: gzip\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".as_slice(),
                304u16,
                false,
            ),
        ] {
            let reply: &'static [u8] = Box::leak(response.to_vec().into_boxed_slice());
            let (up, got) = fake_upstream(reply).await;
            let (cli, task) = spawn_bridge_serve(https_bridge(up, true));
            let (send, conn, _) = spawn_h2_client(cli, "localhost", &[b"h2"]).await;
            let mut send = send;
            let r = h2_exchange(&mut send, "GET", "localhost", "/x", &[], None).await;
            assert_eq!(r.status, want_status, "{name}");
            assert_eq!(
                r.headers.get("content-encoding").and_then(|v| v.to_str().ok()),
                Some("gzip"),
                "{name}: CE 应保留：{:?}",
                r.headers
            );
            if keep_cl0 {
                assert_eq!(
                    r.headers.get("content-length").and_then(|v| v.to_str().ok()),
                    Some("0"),
                    "{name}: CL0 应保留：{:?}",
                    r.headers
                );
            }
            assert!(r.body.is_empty(), "{name}: 不应有正文");
            let raw = got.await.expect("上游记录任务");
            let head = String::from_utf8_lossy(&raw);
            assert!(
                head.to_ascii_lowercase()
                    .contains("accept-encoding: gzip"),
                "{name}: {head}"
            );
            close_h2_client(send, conn, task).await;
        }
    }
    // ---- 一个"永远不返回证书"的解析器，只为把 ServerConfig 造出来 ----
    #[derive(Debug)]
    struct NoCerts;
    impl rustls::server::ResolvesServerCert for NoCerts {
        fn resolve(
            &self,
            _hello: rustls::server::ClientHello<'_>,
        ) -> Option<Arc<rustls::sign::CertifiedKey>> {
            None
        }
    }
}
