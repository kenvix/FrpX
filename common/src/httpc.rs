//! 极简 HTTP/1.1 客户端 —— 只为 OIDC（拉 JWKS、换 token）和自检用。
//!
//! # 为什么不引 reqwest / hyper
//!
//! 需要的能力只有三件：GET 一个 JSON、POST 一个 form、走 http(s) 代理。
//! 而 `reqwest` 会带进 hyper + tower + 一堆异步抽象，在 `lto + opt-level=s`
//! 的 release profile 下体积代价很大，且这里没有连接池 / 重定向 / cookie 的需求。
//! rustls 本来就在依赖里（frp 的 TLS 传输用它），复用它即可。
//!
//! # 覆盖范围与边界
//!
//! * 支持 `http` / `https`；
//! * 支持 `http://` 与 `https://` 代理（后者用 CONNECT 隧道）；
//! * 支持 `socks5://` / `socks5h://` 代理 —— 复用 [`crate::net_proxy`] 的
//!   SOCKS5 实现（目标域名交给代理解析）；
//! * 支持 `Connection: close` 的一次性请求，支持 `Content-Length` 与 `chunked`；
//! * **不支持** HTTP/2、重定向、cookie —— OIDC 的 token endpoint 与 JWKS
//!   都不需要这些（个别 IdP 的 discovery 文档会 302，那种情况请直接把
//!   `tokenEndpointURL` / `issuer` 写成最终地址）。

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use futures::stream::{FuturesUnordered, StreamExt};
use rustls::pki_types::CertificateDer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::Instant;
use tokio_rustls::TlsConnector;

use crate::frp::stream::BoxStream;
use crate::frp::tls::crypto_provider;

/// 响应体上限，防止对端灌爆内存。
const MAX_BODY: usize = 8 * 1024 * 1024;

/// 一次请求的可选项。
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// 跳过 TLS 证书校验（对应 frp 的 `insecureSkipVerify`，只建议调试时开）。
    pub insecure_skip_verify: bool,
    /// 追加信任的 CA 证书文件（PEM）。
    pub trusted_ca_file: String,
    /// 代理地址，形如 `http://127.0.0.1:8080` / `https://proxy:8443` /
    /// `socks5://127.0.0.1:1080`（也接受 `socks5h://`）。
    pub proxy_url: String,
    /// 解析目标 / HTTP(S) 代理主机名时用的 DNS 服务器（留空 = 系统 resolver）。
    ///
    /// OIDC 客户端会把顶层 `dnsServer`（或 `[auth.oidc] dnsServer`）填进来；
    /// 服务端 OIDC 没有顶层 `dnsServer`，可在 `auth.oidc.dnsServer` 单独指定。
    pub dns_server: String,
    /// 整体超时（秒），0 表示用默认 20 秒。
    pub timeout_secs: u64,
}

/// 一次请求的响应。
#[derive(Debug, Clone)]
pub struct Response {
    pub status: u16,
    pub body: Vec<u8>,
}

impl Response {
    /// 把响应体当 JSON 解析。
    pub fn json(&self) -> Result<serde_json::Value> {
        serde_json::from_slice(&self.body).with_context(|| {
            format!(
                "响应不是合法 JSON（HTTP {}）：{}",
                self.status,
                String::from_utf8_lossy(&self.body[..self.body.len().min(200)])
            )
        })
    }

    /// 2xx 之外的响应一律当失败，并把响应体带进错误信息（IdP 的错误描述都在里面）。
    pub fn ensure_success(&self) -> Result<&Self> {
        if (200..300).contains(&self.status) {
            return Ok(self);
        }
        bail!(
            "HTTP {} ：{}",
            self.status,
            String::from_utf8_lossy(&self.body[..self.body.len().min(400)])
        )
    }
}

/// 发一个 GET（不带 body）。
pub async fn get(url: &str, headers: &[(&str, &str)], opts: &Options) -> Result<Response> {
    request("GET", url, headers, None, opts).await
}

/// 发一个 form 编码的 POST（OIDC 的 client_credentials 就是这个形状）。
pub async fn post_form(
    url: &str,
    form: &[(&str, &str)],
    headers: &[(&str, &str)],
    opts: &Options,
) -> Result<Response> {
    let body = form
        .iter()
        .map(|(k, v)| format!("{}={}", percent_encode(k), percent_encode(v)))
        .collect::<Vec<_>>()
        .join("&");
    let mut hs = headers.to_vec();
    hs.push(("Content-Type", "application/x-www-form-urlencoded"));
    request("POST", url, &hs, Some(body.into_bytes()), opts).await
}

/// 发一个 `application/json` 的 POST。
pub async fn post_json(
    url: &str,
    body: &serde_json::Value,
    headers: &[(&str, &str)],
    opts: &Options,
) -> Result<Response> {
    let mut hs = headers.to_vec();
    hs.push(("Content-Type", "application/json"));
    let raw = serde_json::to_vec(body)?;
    request("POST", url, &hs, Some(raw), opts).await
}

/// 发一个任意方法的请求。
pub async fn request(
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    body: Option<Vec<u8>>,
    opts: &Options,
) -> Result<Response> {
    let target = Url::parse(url)?;
    let timeout = Duration::from_secs(if opts.timeout_secs == 0 {
        20
    } else {
        opts.timeout_secs
    });
    // 整次请求共用一个 deadline：DNS、多地址建连、TLS、读写都从这份预算里扣。
    // 把 deadline 传给 connect_tcp，才能让 Happy Eyeballs 的每次尝试都受
    // “剩余预算”约束，而不是在首地址上等到外层 timeout 把请求整个取消。
    let deadline = Instant::now() + timeout;
    match tokio::time::timeout_at(
        deadline,
        request_inner(method, &target, headers, body, opts, deadline),
    )
    .await
    {
        Ok(r) => r,
        Err(_) => bail!("请求 {url} 超时（{} 秒）", timeout.as_secs()),
    }
}

async fn request_inner(
    method: &str,
    target: &Url,
    headers: &[(&str, &str)],
    body: Option<Vec<u8>>,
    opts: &Options,
    deadline: Instant,
) -> Result<Response> {
    let default_port = if target.tls { 443 } else { 80 };
    let port = target.port.unwrap_or(default_port);
    let hostport = host_port(&target.host, port);
    let via_proxy = !opts.proxy_url.trim().is_empty();
    let proxy = if via_proxy {
        Some(Url::parse(&opts.proxy_url)?)
    } else {
        None
    };
    // 只有 HTTP(S) 代理才有“绝对 URI 请求行 / Proxy-Authorization”这套语义；
    // SOCKS5 是裸 TCP 隧道，请求报文直接发给目标源站。
    let http_proxy = proxy.as_ref().filter(|p| {
        p.raw_scheme.eq_ignore_ascii_case("http") || p.raw_scheme.eq_ignore_ascii_case("https")
    });

    let mut stream: BoxStream = if via_proxy {
        connect_via_proxy(&hostport, target, opts, deadline).await?
    } else {
        Box::pin(connect_tcp(&hostport, opts, deadline).await?)
    };

    if target.tls {
        let name = rustls::pki_types::ServerName::try_from(target.host.clone())
            .map_err(|e| anyhow!("无效的 TLS 主机名 {}：{e:?}", target.host))?;
        let cfg = client_tls_config(opts)?;
        stream = Box::pin(
            TlsConnector::from(cfg)
                .connect(name, stream)
                .await
                .with_context(|| format!("与 {} 的 TLS 握手失败", target.host))?,
        );
    }

    // 请求行：走 HTTP 代理且目标是明文 http 时必须是**绝对 URI**（RFC 7230 §5.3.2）；
    // 直连、HTTP CONNECT 隧道（https 目标）或 SOCKS5 隧道都用相对路径。
    let request_target = if http_proxy.is_some() && !target.tls {
        target.full()
    } else {
        target.path_and_query().to_string()
    };

    // `Connection: close` 是刻意的：读响应体时可以直接读到 EOF，
    // 不用处理 Keep-Alive 的边界（我们也不需要复用连接）。
    let mut req = format!(
        "{method} {request_target} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nAccept: application/json\r\n",
        target.host_header()
    );
    if http_proxy.is_some() && !target.tls {
        if let Some(auth) = proxy.as_ref().and_then(|p| p.proxy_auth_header()) {
            req.push_str(&format!("Proxy-Authorization: {auth}\r\n"));
        }
    }
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some(b) = &body {
        req.push_str(&format!("Content-Length: {}\r\n", b.len()));
    }
    req.push_str("\r\n");

    stream
        .write_all(req.as_bytes())
        .await
        .context("发送请求头失败")?;
    if let Some(b) = &body {
        stream.write_all(b).await.context("发送请求体失败")?;
    }
    stream.flush().await.ok();

    let raw = read_all(stream).await?;
    parse_response(&raw)
}

/// 多地址拨号时相邻两次尝试的错峰间隔（对齐 Go `net.Dialer.FallbackDelay`
/// 的 300ms 量级：既不等前一个的完整超时，也不一窝蜂同时发 SYN）。
pub const HAPPY_EYEBALLS_STAGGER: Duration = Duration::from_millis(250);

/// 一次建连尝试的 future 类型（已装箱，便于 `FuturesUnordered` 并发轮询）。
type DialAttempt = Pin<Box<dyn Future<Output = (SocketAddr, std::io::Result<TcpStream>)> + Send>>;

/// 对**已解析**的地址列表做错峰 Happy Eyeballs 连接。
///
/// * 第一个地址立即尝试；之后每 [HAPPY_EYEBALLS_STAGGER] 启动下一个，
///   任一成功立即返回并取消其余尝试；
/// * 有 `deadline` 时整组尝试共用同一个截止时刻 —— 每个尝试都受**剩余预算**
///   约束，黑洞首地址不会耗尽全部时间让后面的地址没机会；
/// * `deadline = None` 时保留“不设整组超时”语义，但仍然错峰并行。
///
/// 供 `client` 的 VirtualNet / 健康检查等独立出站连接复用（它们各自已有
/// 解析出来的 `SocketAddr` 列表）。
pub async fn connect_happy_eyeballs(
    addrs: &[SocketAddr],
    deadline: Option<Instant>,
) -> Result<TcpStream> {
    connect_happy_eyeballs_with(addrs.to_vec(), deadline, HAPPY_EYEBALLS_STAGGER, |addr| {
        Box::pin(async move { (addr, TcpStream::connect(addr).await) })
    })
    .await
}

/// [`connect_happy_eyeballs`] 的可注入版本：`start` 决定每个地址怎么拨，
/// 单测用它精确模拟“首个地址黑洞、第二个可达”。
async fn connect_happy_eyeballs_with<F>(
    addrs: Vec<SocketAddr>,
    deadline: Option<Instant>,
    stagger: Duration,
    mut start: F,
) -> Result<TcpStream>
where
    F: FnMut(SocketAddr) -> DialAttempt,
{
    let total = addrs.len();
    if total == 0 {
        bail!("没有可连接的地址");
    }
    let mut pending = addrs.into_iter();
    let mut next = pending.next();
    let mut started = 0usize;
    let mut next_start = Instant::now();
    let mut inflight: FuturesUnordered<DialAttempt> = FuturesUnordered::new();
    let mut last_err: Option<anyhow::Error> = None;

    loop {
        // 到点就启动下一个地址（第一个立即启动）。
        if let Some(addr) = next.take() {
            if started == 0 || Instant::now() >= next_start {
                inflight.push(start(addr));
                started += 1;
                next = pending.next();
                next_start = Instant::now() + stagger;
                continue;
            }
            // 还没到错峰时刻：放回去，由下面的 stagger 分支唤醒。
            next = Some(addr);
        }
        if inflight.is_empty() {
            break;
        }

        let stagger_until = next_start;
        let has_next = next.is_some();
        let stagger_sleep = async move {
            if has_next {
                tokio::time::sleep_until(stagger_until).await;
            } else {
                std::future::pending::<()>().await;
            }
        };
        let deadline_sleep = async move {
            match deadline {
                Some(at) => tokio::time::sleep_until(at).await,
                None => std::future::pending::<()>().await,
            }
        };
        tokio::pin!(stagger_sleep);
        tokio::pin!(deadline_sleep);

        tokio::select! {
            biased;
            joined = inflight.next(), if !inflight.is_empty() => {
                match joined {
                    Some((_addr, Ok(stream))) => return Ok(stream),
                    Some((addr, Err(e))) => {
                        last_err = Some(
                            anyhow::Error::new(e).context(format!("连接 {addr} 失败"))
                        );
                        // 快速失败（ECONNREFUSED 等）立刻试下一个，不必等错峰。
                        if next.is_some() {
                            next_start = Instant::now();
                        }
                    }
                    None => {}
                }
            }
            _ = &mut stagger_sleep, if has_next => {}
            _ = &mut deadline_sleep, if deadline.is_some() => {
                let err = last_err.take().unwrap_or_else(|| anyhow!("建连超时"));
                return Err(err.context(format!(
                    "连接超时：已尝试 {started}/{total} 个地址，剩余预算已用完"
                )));
            }
        }
    }

    let err = last_err.unwrap_or_else(|| anyhow!("所有地址都连接失败"));
    Err(err.context(format!("{total} 个解析地址全部连接失败")))
}

/// 直连一个 `host:port`。
///
/// 配了 `dns_server` 就通过自定义 DNS 拿到 **全部** A/AAAA 答案；没配仍走
/// 系统 resolver。多答案交给 [`connect_happy_eyeballs`] 错峰并行，避免黑掉
/// 首地址（典型是先返回不可达的 A）耗尽整个请求超时、后面的可用 AAAA 永远
/// 没机会。所有尝试都受 `deadline` 这一份剩余预算约束。
async fn connect_tcp(hostport: &str, opts: &Options, deadline: Instant) -> Result<TcpStream> {
    let addrs = crate::dns::resolve_all_with(&opts.dns_server, hostport)
        .await
        .with_context(|| format!("解析 {hostport} 失败"))?;
    if addrs.is_empty() {
        bail!("解析 {hostport} 没有返回任何地址");
    }
    let stream = connect_happy_eyeballs(&addrs, Some(deadline))
        .await
        .with_context(|| format!("连接 {hostport} 失败（全部解析地址均不可达或超出剩余预算）"))?;
    stream.set_nodelay(true).ok();
    Ok(stream)
}

/// 连到代理。
///
/// * HTTP(S) 代理 + 目标是 https → 发 `CONNECT` 建隧道，返回隧道流（后面再套 TLS）；
/// * HTTP(S) 代理 + 目标是 http  → 返回裸代理连接，由调用方用**绝对 URI** 发请求；
/// * `socks5` / `socks5h` 代理 → 复用 [`crate::net_proxy::connect`] 建 SOCKS5 隧道。
///
/// 其它 scheme 会**明确报错**而不是悄悄直连 —— 静默直连会绕过用户刻意
/// 配置的网络路径，属于安全上的意外。
async fn connect_via_proxy(
    hostport: &str,
    target: &Url,
    opts: &Options,
    deadline: Instant,
) -> Result<BoxStream> {
    let proxy = Url::parse(&opts.proxy_url)?;
    let scheme = proxy.raw_scheme.as_str();
    if scheme.eq_ignore_ascii_case("socks5") || scheme.eq_ignore_ascii_case("socks5h") {
        // OIDC 的 `proxyURL` 与官方一致也支持 SOCKS5。复用 net_proxy 现有实现
        // （含用户名/密码认证、IPv4/IPv6/域名）；域名交给代理解析。
        let target_port = target.port.unwrap_or(if target.tls { 443 } else { 80 });
        let proxy_port = proxy.port.unwrap_or(1080);
        return crate::net_proxy::connect_with_deadline(
            &opts.proxy_url,
            &target.host,
            target_port,
            None,
            &opts.dns_server,
            Some(deadline),
        )
        .await
        .with_context(|| {
            format!(
                "经 SOCKS5 代理 {}:{} 连接 {}:{} 失败",
                proxy.host, proxy_port, target.host, target_port
            )
        });
    }
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        bail!(
            "暂不支持 {} 代理（只支持 http / https / socks5 / socks5h）：{}",
            scheme,
            opts.proxy_url
        );
    }
    let pport = proxy.port.unwrap_or(if proxy.tls { 443 } else { 80 });
    let mut stream: BoxStream =
        Box::pin(connect_tcp(&host_port(&proxy.host, pport), opts, deadline).await?);
    if proxy.tls {
        let name = rustls::pki_types::ServerName::try_from(proxy.host.clone())
            .map_err(|e| anyhow!("无效的代理主机名 {}：{e:?}", proxy.host))?;
        stream = Box::pin(
            TlsConnector::from(client_tls_config(opts)?)
                .connect(name, stream)
                .await
                .context("与代理的 TLS 握手失败")?,
        );
    }

    if target.tls {
        let auth_line = proxy
            .proxy_auth_header()
            .map(|a| format!("Proxy-Authorization: {a}\r\n"))
            .unwrap_or_default();
        let req = format!("CONNECT {hostport} HTTP/1.1\r\nHost: {hostport}\r\n{auth_line}\r\n");
        stream.write_all(req.as_bytes()).await?;
        stream.flush().await.ok();
        let head = read_until_headers_end(&mut stream).await?;
        let status = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        if status != 200 {
            bail!("代理拒绝 CONNECT {hostport}：HTTP {status}");
        }
    }
    Ok(stream)
}

/// 把 `host` + `port` 拼成 resolver / CONNECT 可接受的字符串（IPv6 加方括号）。
fn host_port(host: &str, port: u16) -> String {
    let host = host.trim();
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// 读满整个响应（到 EOF）。
async fn read_all(mut stream: BoxStream) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut chunk = vec![0u8; 16 * 1024];
    loop {
        let n = stream.read(&mut chunk).await.context("读响应失败")?;
        if n == 0 {
            break;
        }
        out.extend_from_slice(&chunk[..n]);
        if out.len() > MAX_BODY {
            bail!("响应体超过 {MAX_BODY} 字节");
        }
    }
    Ok(out)
}

/// 只读到响应头结束（用于 CONNECT 的 200 响应）。
async fn read_until_headers_end(stream: &mut BoxStream) -> Result<String> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 64 * 1024 {
            break;
        }
    }
    Ok(String::from_utf8_lossy(&buf).to_string())
}

/// 解析 HTTP 响应（headers + body，支持 chunked）。
fn parse_response(raw: &[u8]) -> Result<Response> {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| anyhow!("响应里没有头部结束标记"))?;
    let head = String::from_utf8_lossy(&raw[..sep]).to_string();
    let body_raw = &raw[sep + 4..];

    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| anyhow!("响应状态行无法解析：{}", head.lines().next().unwrap_or("")))?;

    let chunked = header(&head, "transfer-encoding")
        .map(|v| v.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false);
    let body = if chunked {
        decode_chunked(body_raw)?
    } else {
        body_raw.to_vec()
    };
    Ok(Response { status, body })
}

fn header(head: &str, name: &str) -> Option<String> {
    head.lines().skip(1).find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim()
            .eq_ignore_ascii_case(name)
            .then(|| v.trim().to_string())
    })
}

/// 解 chunked 编码。
fn decode_chunked(raw: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut i = 0usize;
    // `i + 1 < raw.len()`：末尾缺 CRLF 时不能让 `raw[i..]` 越界 panic
    while i + 1 < raw.len() {
        // 找这一段的长度行
        let line_end = match raw[i..].windows(2).position(|w| w == b"\r\n") {
            Some(p) => i + p,
            None => break,
        };
        let line = String::from_utf8_lossy(&raw[i..line_end]).to_string();
        let size_text = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|_| anyhow!("chunked 段长度非法：{size_text:?}"))?;
        i = line_end + 2;
        if size == 0 {
            break;
        }
        // 全部改 `checked_add` / `saturating_add`。
        //
        // `size` 来自被访问服务器返回的 chunk 长度（攻击者可控 —— 我们可能正在
        // 访问一个恶意上游，或中间人改过的响应），最大可达 `usize::MAX`。
        // release profile 未开 overflow-checks，裸 `+` 会静默回绕：
        //   * `i + size` 回绕 ⇒ 截断检查被绕过；
        //   * `i += size + 2` 回绕 ⇒ 游标倒退，可能造成死循环或越界切片。
        let end = match i.checked_add(size) {
            Some(e) => e,
            None => bail!("chunked 段长度溢出：{size_text:?}"),
        };
        if raw.len() < end {
            bail!("chunked 数据被截断");
        }
        out.extend_from_slice(&raw[i..end]);
        i = match end.checked_add(2) {
            Some(v) => v, // 跳过数据与结尾 CRLF
            None => break,
        };
        if out.len() > MAX_BODY {
            bail!("chunked 响应体超过 {MAX_BODY} 字节");
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// URL
// ---------------------------------------------------------------------------

/// 够用的 URL 解析（scheme / host / port / path?query）。
#[derive(Debug, Clone)]
pub struct Url {
    raw_scheme: String,
    pub host: String,
    pub port: Option<u16>,
    pub tls: bool,
    path_and_query: String,
    userinfo: Option<String>,
}

impl Url {
    pub fn parse(s: &str) -> Result<Self> {
        let s = s.trim();
        // **先拒控制字符**。
        //
        // 原先 path 被**原样保留**（下面 `&rest[i..]`），而它随后被直接拼进
        // 请求报文（`httpc.rs` 的 `format!("{method} {request_target} HTTP/1.1\r\n…")`）。
        // 于是 URL 里的 `\r\n` 会**注入任意请求头、甚至切出第二个请求**。
        //
        // 实测（审计报告）：输入
        // `http://idp.example.com/a HTTP/1.1\r\nX-Injected: 1\r\n\r\nGET /b`
        // 得到的 path 里 CRLF 原样存活。
        //
        // 危害的诚实定位（不夸大）：`issuer` 来自**本地配置**，不是攻击者
        //   直接输入；要利用得先控制/劫持 IdP（`discovery` 里的 `jwks_uri`
        //   会被原样信任）。所以它**不是**"未认证攻击者直达内网"，
        //   而是"远端可控输入缺少校验"；也**不构成经典请求走私**
        //   （这是对 IdP 的单向 GET、固定 `Connection: close`）。
        //
        // 但仍然必须修：这一层是**通用 URL 解析器**，将来接别的调用方时
        //   不该继承这个坑。按 RFC 3986，控制字符本来就不允许出现在 URL 里。
        if let Some(bad) = s.bytes().find(|b| *b < 0x20 || *b == 0x7f) {
            bail!("URL 含非法控制字符（{bad:#04x}，如 CR/LF/NUL）：{s:?}");
        }
        let (scheme, rest) = s
            .split_once("://")
            .ok_or_else(|| anyhow!("URL 缺少 scheme：{s}"))?;
        let scheme = scheme.to_ascii_lowercase();
        let tls = match scheme.as_str() {
            "https" | "wss" => true,
            "http" | "ws" => false,
            // `proxyURL` 的 SOCKS5 代理地址也走这个解析器；真正的转发由
            // `connect_via_proxy` 交给 net_proxy 完成。
            "socks5" | "socks5h" => false,
            other => bail!("不支持的 scheme {other}（支持 http / https / socks5 / socks5h）"),
        };
        // authority 在首个 `/`、`?`、`#` 处结束；userinfo 的 `@` 只能从
        // authority 内找（path/query 里的 @ 不能把主机名截掉）。
        let split_at = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (authority_full, tail) = rest.split_at(split_at);
        let (userinfo, authority) = match authority_full.rsplit_once('@') {
            Some((u, a)) => (Some(percent_decode(u)), a),
            None => (None, authority_full),
        };
        let owned_path;
        let path = if tail.is_empty() || tail.starts_with('#') {
            "/"
        } else if tail.starts_with('?') {
            owned_path = format!("/{tail}");
            owned_path.as_str()
        } else {
            tail
        };
        let (host, port) = match authority.rsplit_once(':') {
            // 注意 IPv6 是 [::1]:8080 的形式
            Some((h, p)) if !h.ends_with(']') || authority.starts_with('[') => {
                match p.parse::<u16>() {
                    Ok(p) => (
                        h.trim_matches(|c| c == '[' || c == ']').to_string(),
                        Some(p),
                    ),
                    Err(_) => (authority.to_string(), None),
                }
            }
            _ => (authority.to_string(), None),
        };
        if host.is_empty() {
            bail!("URL 里没有主机名：{s}");
        }
        Ok(Self {
            raw_scheme: scheme,
            host,
            port,
            tls,
            path_and_query: if path.is_empty() {
                "/".into()
            } else {
                path.to_string()
            },
            userinfo,
        })
    }

    pub fn proxy_auth_header(&self) -> Option<String> {
        use base64::Engine as _;
        let u = self.userinfo.as_ref()?;
        if u.is_empty() {
            return None;
        }
        Some(format!(
            "Basic {}",
            base64::engine::general_purpose::STANDARD.encode(u.as_bytes())
        ))
    }

    pub fn path_and_query(&self) -> &str {
        &self.path_and_query
    }

    /// `Host:` 头里的值（非默认端口才带端口）。
    pub fn host_header(&self) -> String {
        let dflt = if self.tls { 443 } else { 80 };
        match self.port {
            Some(p) if p != dflt => format!("{}:{}", self.host, p),
            _ => self.host.clone(),
        }
    }

    /// 完整的 URL（http 代理的请求行要用它）。
    pub fn full(&self) -> String {
        let scheme = if self.tls { "https" } else { "http" };
        format!("{}://{}{}", scheme, self.host_header(), self.path_and_query)
    }
}

// ---------------------------------------------------------------------------
// TLS 配置
// ---------------------------------------------------------------------------

/// 构造 OIDC 用的 rustls 客户端配置。
///
/// 与 frp 隧道那条 TLS 不同：这里**默认是要校验证书的**（对面的 IdP 有正经证书），
/// 只有显式配了 `insecureSkipVerify` 才跳过。
fn client_tls_config(opts: &Options) -> Result<Arc<rustls::ClientConfig>> {
    let builder = rustls::ClientConfig::builder_with_provider(crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| anyhow!("TLS 协议版本配置失败：{e}"))?;

    if opts.insecure_skip_verify {
        return Ok(Arc::new(
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(crate::frp::tls::SkipServerVerification))
                .with_no_client_auth(),
        ));
    }

    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if !opts.trusted_ca_file.trim().is_empty() {
        for der in read_pem_certs(&opts.trusted_ca_file)? {
            roots
                .add(der)
                .with_context(|| format!("加载 CA 文件 {} 里的证书失败", opts.trusted_ca_file))?;
        }
    }
    Ok(Arc::new(
        builder.with_root_certificates(roots).with_no_client_auth(),
    ))
}

/// 从 PEM 文件里读出所有 CERTIFICATE 块。
///
/// 实际的 PEM 解析在 [`crate::frp::tls::read_pem_blocks`] —— 客户端插件的
/// `crtPath` / `keyPath` 也走那里，两边不该各有一套"什么算合法 PEM"。
fn read_pem_certs(path: &str) -> Result<Vec<CertificateDer<'static>>> {
    let out: Vec<CertificateDer<'static>> = crate::frp::tls::read_pem_blocks(path)?
        .into_iter()
        .filter(|(label, _)| label.eq_ignore_ascii_case("CERTIFICATE"))
        .map(|(_, der)| CertificateDer::from(der))
        .collect();
    if out.is_empty() {
        bail!("CA 文件 {path} 里没有找到任何 CERTIFICATE 块");
    }
    Ok(out)
}

/// form 编码用的百分号转义（`application/x-www-form-urlencoded`）。
///
/// 也用于 `client_secret_basic` 里 client_id / client_secret 的 URL 转义
/// （与 Go `url.QueryEscape` 一致：空格变成 `+`）。
pub(crate) fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            b' ' => out.push('+'),
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}

/// URL userinfo 的百分号解码（`+` 按字面量保留；userinfo 里没有 form 的 `+` = 空格规则）。
pub(crate) fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push(h * 16 + l);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_解析各种形态() {
        let u = Url::parse("https://idp.example.com/token").unwrap();
        assert!(u.tls);
        assert_eq!(u.host, "idp.example.com");
        assert_eq!(u.port, None);
        assert_eq!(u.path_and_query(), "/token");
        assert_eq!(u.host_header(), "idp.example.com");
        assert_eq!(u.full(), "https://idp.example.com/token");

        let u = Url::parse("http://127.0.0.1:8080/.well-known/openid-configuration").unwrap();
        assert!(!u.tls);
        assert_eq!(u.port, Some(8080));
        assert_eq!(u.host_header(), "127.0.0.1:8080");

        // 非默认端口才带在 Host 头里
        let u = Url::parse("https://idp.example.com:8443/a?b=c").unwrap();
        assert_eq!(u.host_header(), "idp.example.com:8443");
        assert_eq!(u.path_and_query(), "/a?b=c");

        // 没有 path 时补 `/`
        assert_eq!(Url::parse("https://x").unwrap().path_and_query(), "/");
        // userinfo 被丢掉
        assert_eq!(Url::parse("https://u:p@x/y").unwrap().host, "x");
        // 非法 scheme
        assert!(Url::parse("ftp://x/y").is_err());
        assert!(Url::parse("no-scheme").is_err());

        // OIDC 的 proxyURL 也允许 SOCKS5（转发交给 net_proxy）。
        let u = Url::parse("socks5://u:p@127.0.0.1:1080").unwrap();
        assert_eq!(u.raw_scheme, "socks5");
        assert_eq!(u.host, "127.0.0.1");
        assert_eq!(u.port, Some(1080));
        assert!(!u.tls);
        let u = Url::parse("socks5h://proxy.lan:1081/").unwrap();
        assert_eq!(u.raw_scheme, "socks5h");
        assert_eq!(u.host, "proxy.lan");
        assert_eq!(u.port, Some(1081));
    }

    #[test]
    fn form_编码转义正确() {
        assert_eq!(percent_encode("abc-_.~"), "abc-_.~");
        assert_eq!(percent_encode("a b"), "a+b");
        assert_eq!(percent_encode("a/b&c=d"), "a%2Fb%26c%3Dd");
        assert_eq!(percent_encode("中文"), "%E4%B8%AD%E6%96%87");
    }

    #[test]
    fn 响应解析带_content_length() {
        let raw =
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";
        let r = parse_response(raw).unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(r.body, b"{}");
        assert_eq!(r.json().unwrap(), serde_json::json!({}));
    }

    /// IdP 常用 chunked 返回；不会解就会拿到一堆十六进制长度前缀。
    #[test]
    fn 响应解析带_chunked() {
        // 两段：`{"a`(3) + `":1}`(4)，拼起来正好是 7 字节的 `{"a":1}`
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
                    3\r\n{\"a\r\n4\r\n\":1}\r\n0\r\n\r\n";
        let r = parse_response(raw).unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(r.body, b"{\"a\":1}");
    }

    #[test]
    fn 非_2xx_会带出响应体() {
        let raw = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 9\r\n\r\nno_such_u";
        let r = parse_response(raw).unwrap();
        let e = r.ensure_success().unwrap_err().to_string();
        assert!(e.contains("400") && e.contains("no_such_u"), "{e}");
        assert!(parse_response(b"HTTP/1.1 200 OK\r\n\r\n")
            .unwrap()
            .ensure_success()
            .is_ok());
    }

    #[test]
    fn 缺头部结束标记时报错() {
        assert!(parse_response(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n").is_err());
    }

    /// 坏掉的 chunked 要报错，不能悄悄丢掉后半截（那样 JSON 会莫名其妙残缺）。
    #[test]
    fn 截断的_chunked_会报错() {
        // `ff` = 声明 255 字节，实际只跟了 5 字节 —— 必须报错
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nff\r\nshort\r\n";
        assert!(
            parse_response(raw).is_err(),
            "截断的 chunked 不能被当成正常响应"
        );
        assert!(decode_chunked(b"ff\r\nshort\r\n").is_err());
    }

    /// chunk 长度导致 `i + size` / `i += size + 2` 算术回绕。
    ///
    /// `size` 来自被访问服务器的响应（攻击者可控：恶意上游或中间人）。
    /// 旧代码用裸 `+`，在 release（未开 overflow-checks）下会回绕：
    /// `i + size` 回绕会绕过截断检查、`i += size + 2` 回绕会让游标倒退。
    #[test]
    fn chunked_长度回绕不能绕过截断检查() {
        // usize::MAX 的 chunk 长度：i=0 时 0 + MAX 不溢出不报错，
        // 但 i += MAX + 2 会溢出 —— 旧写法在此处回绕成 1，游标倒退。
        let huge = format!("{:x}\r\n", usize::MAX);
        let raw = format!("{huge}AAAA\r\n");
        let r = decode_chunked(raw.as_bytes());
        assert!(
            r.is_err(),
            "巨大 chunk 长度必须报错，实际 {:?}",
            r.map(|v| v.len())
        );

        // 另一种形态：size = usize::MAX - 1，i 非 0 时 i + size 会溢出。
        let near = format!("{:x}\r\n", usize::MAX - 1);
        let raw2 = format!("1\r\nA\r\n{near}BB\r\n");
        assert!(
            decode_chunked(raw2.as_bytes()).is_err(),
            "接近 usize::MAX 的 chunk 长度必须被拒绝"
        );
    }

    // ------------------------------------------------------------------
    // URL 不得含控制字符
    // ------------------------------------------------------------------

    /// URL 里的 CR/LF 必须被拒 —— 否则会注入任意请求头。
    ///
    /// 审计报告的实测用例（CRLF 原样存活、随后被拼进请求报文）。
    /// 危害定位是"远端可控输入缺校验"（`issuer` 来自本地配置，
    /// `jwks_uri` 来自远端 discovery 文档），不是"未认证直达内网"。
    #[test]
    fn url_必须拒绝控制字符() {
        // 报告里的原始 PoC：path 里夹 CRLF 再切出第二个请求
        let poc = "http://idp.example.com/a HTTP/1.1\r\nX-Injected: 1\r\n\r\nGET /b";
        assert!(
            Url::parse(poc).is_err(),
            "带 CRLF 的 URL 必须被拒（头注入）"
        );

        // 各类控制字符都要挡
        for bad in [
            "http://a.b/\rx-injected:1",
            "http://a.b/\nx-injected:1",
            "http://a.b/\0",
            "http://a.b/\x1b[31m",
            "http://a.b/\x7f", // DEL 也要挡
        ] {
            assert!(Url::parse(bad).is_err(), "必须拒绝：{bad:?}");
        }

        // 反向：正常的 URL 照常可用（别修得过头）
        for ok in [
            "https://idp.example.com/.well-known/openid-configuration",
            "http://127.0.0.1:8080/jwks",
            "https://a.b/c?d=1&e=%20", // 百分号编码是合法的
        ] {
            assert!(Url::parse(ok).is_ok(), "正常 URL 被误拒：{ok}");
        }
    }

    // ------------------------------------------------------------------
    // Round 10：多地址 Happy Eyeballs（黑洞首地址 + 错峰 + 共享 deadline）
    // ------------------------------------------------------------------

    /// 最小 UDP DNS 应答器：A 查询返回 `a_records`，AAAA 返回空。
    async fn spawn_mock_dns_a(a_records: &'static [&'static str]) -> SocketAddr {
        use tokio::net::UdpSocket;

        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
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
                    resp.extend_from_slice(&1u16.to_be_bytes()); // IN
                    resp.extend_from_slice(&60u32.to_be_bytes());
                    resp.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
                    resp.extend_from_slice(&rdata);
                }
                let _ = sock.send_to(&resp, peer).await;
            }
        });
        addr
    }

    /// 在 `127.0.0.2:port` 上造一个**真黑洞** TCP 监听：`listen(0)` 的
    /// accept 队列被一条不 accept 的填充连接占满，之后的新 SYN 在 Windows /
    /// Linux 上都会挂到超时（而不是立刻 RST）。
    async fn blackhole_listener(port: u16) -> (tokio::net::TcpListener, TcpStream) {
        let sock = tokio::net::TcpSocket::new_v4().unwrap();
        sock.bind(SocketAddr::from(([127, 0, 0, 2], port))).unwrap();
        let listener = sock.listen(0).unwrap();
        let filler = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        // 让三次握手与 accept 队列占位稳定下来，再让被测代码去连。
        tokio::time::sleep(Duration::from_millis(30)).await;
        (listener, filler)
    }

    /// 回归（Round 10）：DNS 返回「黑洞 A 在前、可用 A 在后」时，旧实现
    /// 在首地址上串行等到整个请求超时（默认 20 秒），第二个地址永远没机会。
    /// 现在 250ms 错峰后必须连上第二个地址并拿到 HTTP 响应。
    #[tokio::test]
    async fn blackhole_first_address_falls_back_to_live_second() {
        let live_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = live_listener.local_addr().unwrap().port();
        let (bh_listener, _filler) = blackhole_listener(port).await;
        let dns = spawn_mock_dns_a(&["127.0.0.2", "127.0.0.1"]).await;

        let server = tokio::spawn(async move {
            let (mut s, _) = live_listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = s.read(&mut buf).await;
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                .await
                .unwrap();
        });

        let opts = Options {
            dns_server: dns.to_string(),
            timeout_secs: 3,
            ..Default::default()
        };
        let url = format!("http://blackhole-first.invalid:{port}/");
        let started = Instant::now();
        let resp = tokio::time::timeout(Duration::from_secs(5), get(&url, &[], &opts))
            .await
            .expect("Happy Eyeballs 不应等到测试外层超时")
            .expect("黑洞首地址后应回退到第二个 A");
        assert_eq!(resp.status, 200);
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_secs(2),
            "首地址黑洞不能拖满 3 秒请求超时（实际 {elapsed:?}）"
        );
        server.await.unwrap();
        drop(bh_listener);
    }

    /// 全是黑洞时整组共享同一个 deadline：必须按剩余预算返回超时，而不是
    /// 每个地址各等一份完整超时（那会远超 deadline），也不能把剩余预算耗尽
    /// 之后才返回。
    #[tokio::test]
    async fn happy_eyeballs_shares_one_deadline_across_addresses() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_for_dial = attempts.clone();
        let addrs: Vec<SocketAddr> = vec![
            "192.0.2.1:65000".parse().unwrap(),
            "192.0.2.2:65000".parse().unwrap(),
            "192.0.2.3:65000".parse().unwrap(),
        ];
        let started = Instant::now();
        let deadline = started + Duration::from_millis(600);
        let err = connect_happy_eyeballs_with(
            addrs,
            Some(deadline),
            HAPPY_EYEBALLS_STAGGER,
            move |addr| {
                attempts_for_dial.fetch_add(1, Ordering::SeqCst);
                Box::pin(async move {
                    // 模拟黑洞：一直不返回，直到整组 deadline 取消。
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    (addr, Ok(TcpStream::connect(addr).await.unwrap()))
                })
            },
        )
        .await
        .expect_err("全黑洞地址必须按共享 deadline 超时");
        let elapsed = started.elapsed();
        let msg = format!("{err:#}");
        assert!(msg.contains("超时"), "错误应说明超时：{msg}");
        assert!(
            elapsed >= Duration::from_millis(500) && elapsed < Duration::from_secs(2),
            "应在共享 deadline 附近返回（实际 {elapsed:?}）"
        );
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            3,
            "错峰应让三个地址都在 deadline 前得到尝试机会"
        );
    }
}
