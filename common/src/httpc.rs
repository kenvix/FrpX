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

use std::collections::HashSet;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use futures::stream::{FuturesUnordered, StreamExt};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::Instant;
use tokio_rustls::TlsConnector;

use crate::frp::stream::BoxStream;
use crate::frp::tls::crypto_provider;

/// 响应体上限，防止对端灌爆内存。
const MAX_BODY: usize = 8 * 1024 * 1024;

/// 单个响应头的上限（含结束标记），与 `http_relay::MAX_HEAD` 对齐。
const MAX_RESPONSE_HEAD: usize = 64 * 1024;

/// 最多跳过的 1xx 中间响应份数。
///
/// 正常只会遇到 0–2 份（`100 Continue` / `102 Processing` / `103 Early Hints`）；
/// 宽上限用于防止恶意对端无限发 1xx 拖住解析（外层请求还有总 deadline）。
const MAX_INTERIM_RESPONSES: usize = 64;

/// TLS 信任根来源策略（见 [`Options::root_policy`]）。
///
/// 默认值保留 `httpc` 自引入以来的历史行为（管理 API、HTTP 插件等现有调用方
/// 不受影响）；OIDC 的调用方使用 [`RootStorePolicy::Oidc`] 对齐官方 frp 0.72.1
/// 的信任库语义（客户端 `pkg/auth/oidc.go` 的 `createOIDCHTTPClient`，服务端
/// 走 Go 默认 HTTP transport / 系统根证书库）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RootStorePolicy {
    /// 历史行为：先装载内置 webpki 公开根证书，再把 `trustedCaFile` **追加**
    /// 进同一个信任库。
    ///
    /// 适合管理 API、HTTP 插件等既有调用方，保持它们原来的信任集合不变。
    #[default]
    BundledThenCustom,
    /// 官方 frp OIDC 语义：
    ///
    /// * `trustedCaFile` 为空 → 只信任**操作系统根证书库**（Unix / macOS 走
    ///   `rustls-native-certs` 的平台实现，Windows 只读合并 CurrentUser ROOT 与
    ///   LocalMachine ROOT 两个系统库；各平台有 `SSL_CERT_FILE` / `SSL_CERT_DIR`
    ///   时都优先按环境变量覆盖），不额外注入 webpki 内置根；
    /// * `trustedCaFile` 非空 → **只**信任该文件里的 CA（替换系统根，也不混入
    ///   内置根）；
    /// * `insecureSkipVerify` 仍由 [`client_tls_config`] 提前短路，此时不读取
    ///   `trustedCaFile`（与官方 `if trustedCAFile != "" && !insecureSkipVerify`
    ///   的分支一致）。
    Oidc,
}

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
    /// TLS 信任根策略；默认是历史行为 [`RootStorePolicy::BundledThenCustom`]。
    ///
    /// OIDC 客户端 / 服务端设为 [`RootStorePolicy::Oidc`] 以对齐官方 frp 的
    /// 系统根 / `trustedCaFile` 替换语义。
    pub root_policy: RootStorePolicy,
}

/// 一次请求的响应。
#[derive(Debug, Clone)]
pub struct Response {
    pub status: u16,
    pub body: Vec<u8>,
    /// 响应头（名称统一转小写）。HTTP 插件用 `Location` 跟随重定向；
    /// 其余调用方可以忽略。
    pub headers: Vec<(String, String)>,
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
        connect_via_proxy(target, opts, deadline).await?
    } else {
        Box::pin(connect_tcp(&hostport, opts, deadline).await?)
    };

    if target.tls {
        let name = tls_server_name(&target.host)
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
async fn connect_via_proxy(target: &Url, opts: &Options, deadline: Instant) -> Result<BoxStream> {
    let target_port = target.port.unwrap_or(if target.tls { 443 } else { 80 });
    let proxy = Url::parse(&opts.proxy_url)?;
    let scheme = proxy.raw_scheme.as_str();
    if scheme.eq_ignore_ascii_case("socks5") || scheme.eq_ignore_ascii_case("socks5h") {
        // OIDC 的 `proxyURL` 与官方一致也支持 SOCKS5。复用 net_proxy 现有实现
        // （含用户名/密码认证、IPv4/IPv6/域名）；域名交给代理解析。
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
        let name = tls_server_name(&proxy.host)
            .map_err(|e| anyhow!("无效的代理主机名 {}：{e:?}", proxy.host))?;
        stream = Box::pin(
            TlsConnector::from(client_tls_config(opts)?)
                .connect(name, stream)
                .await
                .context("与代理的 TLS 握手失败")?,
        );
    }

    if target.tls {
        let connect_authority = authority_host_port(&target.host, target_port);
        let auth_line = proxy
            .proxy_auth_header()
            .map(|a| format!("Proxy-Authorization: {a}\r\n"))
            .unwrap_or_default();
        let req = format!(
            "CONNECT {connect_authority} HTTP/1.1\r\nHost: {connect_authority}\r\n{auth_line}\r\n"
        );
        stream.write_all(req.as_bytes()).await?;
        stream.flush().await.ok();
        let head = read_until_headers_end(&mut stream).await?;
        let status = status_code(&head).unwrap_or(0);
        if status != 200 {
            bail!("代理拒绝 CONNECT {connect_authority}：HTTP {status}");
        }
    }
    Ok(stream)
}

/// 把 URL 主机里 IPv6 zone 的 `%25`（RFC 6874）还原成内部拨号用的 `%`。
///
/// 只在确实出现 `%25` 时做百分号解码：未转义的 `%12` 是原始 zone id，
/// 不能当成百分号转义（否则 `%12` 会变成控制字符）。
pub(crate) fn decode_url_ipv6_zone(host: &str) -> String {
    if host.contains("%25") {
        percent_decode(host)
    } else {
        host.to_string()
    }
}

/// `Host` / `CONNECT` / 代理绝对 URI 里的主机部分。
///
/// * IPv6 字面量加方括号（`::1` → `[::1]`）；
/// * 按 RFC 6874 / Go `net/http` 的 `removeZone`，发出时去掉 `%zone`
///   （zone 只在本地拨号时有意义，代理/对端无法使用）。
pub(crate) fn authority_host(host: &str) -> String {
    let host = host.trim();
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if host.contains(':') {
        let ip = host.split('%').next().unwrap_or(host);
        format!("[{ip}]")
    } else {
        host.to_string()
    }
}

/// `host:port` 形式的 authority（CONNECT 请求目标 / `Host`），IPv6 加方括号并去 zone。
pub(crate) fn authority_host_port(host: &str, port: u16) -> String {
    format!("{}:{port}", authority_host(host))
}

/// 构造 rustls 的 `ServerName`：剥掉 IPv6 方括号与 `%zone`。
///
/// 与 Go `crypto/tls.hostnameInSNI` 一致：IP 字面量交给 rustls 作为
/// `IpAddress`（按证书的 IP SAN 校验；rustls 对 IP 不发 SNI），域名照常发 SNI。
/// rustls 的 `DnsName` / `IpAddr` 都不认识 `[::1]` 或 `fe80::1%eth0`。
///
/// 另外兼容末段全数字的域名（`idp.123` / `idp.corp.10`）：rustls-pki-types 的
/// `DnsName` 按 WHATWG 的“末段全数字 = IPv4”启发式拒绝它们，但 Go / X.509
/// 都接受这种合法 DNS 名并照常发 SNI。见 [`numeric_final_label_server_name`]。
pub fn tls_server_name(
    host: &str,
) -> std::result::Result<ServerName<'static>, rustls::pki_types::InvalidDnsNameError> {
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    let sni = host.split('%').next().unwrap_or(host);
    match ServerName::try_from(sni.to_string()) {
        Ok(name) => Ok(name),
        Err(err) => numeric_final_label_server_name(sni).ok_or(err),
    }
}

/// 最后一个标签是否全数字（允许末尾一个 `.`）。
fn has_numeric_final_label(host: &str) -> bool {
    let body = host.strip_suffix('.').unwrap_or(host);
    let Some(last) = body.rsplit('.').next() else {
        return false;
    };
    !last.is_empty() && last.bytes().all(|b| b.is_ascii_digit())
}

/// 让末段全数字的合法 DNS 名通过 rustls-pki-types 的 `DnsName` 校验。
///
/// `rustls-pki-types 1.15` 的 `DnsName::validate` 把 `idp.123` 当成可能的
/// IPv4（WHATWG URL 主机规则）而拒绝，`ServerName::try_from` 的 IP 回退也
/// 不认它；Go `crypto/tls` 没有这条限制。这里**只绕过最后一条启发式**：
///
/// 1. 把最后一个标签的末位数字临时换成 `a`，先交给 `DnsName::try_from`
///    完成其余全部校验（空标签、长度、非法字符、末尾连字符……）；
/// 2. 拿到 owned `DnsName` 后把该字节改回原数字 —— 长度不变、仍是合法
///    ASCII/UTF-8，`DnsName` 的 `&str` 仍指向同一块堆内存。
///
/// 仅在名字确实以全数字标签结尾（允许末尾一个 `.`）时才会走这里；
/// 真 IPv4 会先被 `ServerName::try_from` 识别成 `IpAddress`，不会进来。
fn numeric_final_label_server_name(host: &str) -> Option<ServerName<'static>> {
    use rustls::pki_types::DnsName;

    if !has_numeric_final_label(host) {
        return None;
    }
    let (body, trailing_dot) = match host.strip_suffix('.') {
        Some(body) => (body, true),
        None => (host, false),
    };
    let last_idx = body.len() - 1;
    let original = body.as_bytes()[last_idx];

    let mut probe = String::with_capacity(host.len());
    probe.push_str(&body[..last_idx]);
    probe.push('a');
    if trailing_dot {
        probe.push('.');
    }
    let dns = DnsName::try_from(probe).ok()?;

    // SAFETY: `DnsName::try_from(String)` 内部是 `String`，我们只把一个
    // ASCII 字节 `a` 原地改成另一个 ASCII 数字；字节长度、堆地址都不变。
    // 此刻没有任何借自 `dns` 的 `&str` 仍在使用（临时 `as_ref()` 已结束），
    // 改完后的 `idp.123` 是合法 DNS 名，只是不满足 pki-types 那条额外启发式。
    unsafe {
        let ptr = dns.as_ref().as_ptr() as *mut u8;
        ptr.add(last_idx).write(original);
    }
    Some(ServerName::DnsName(dns))
}

/// 在 rustls 默认的 `WebPkiServerVerifier` 外再包一层：证书链、有效期、EKU、
/// 普通域名/IP 的主机名校验仍全部由 webpki 完成；只有 webpki 自己也会误拒的
/// “末段全数字 DNS 名”才补做一次 DNS SAN 匹配。
///
/// `rustls-webpki 0.103` 的 `is_valid_dns_id` 和 pki-types 一样，对参考名和
/// 证书 SAN 都拒绝末段全数字；但 RFC 5280 / Go `crypto/x509` 接受 `idp.123`。
#[derive(Debug)]
struct NumericFinalLabelDnsVerifier {
    inner: Arc<dyn ServerCertVerifier>,
}

impl ServerCertVerifier for NumericFinalLabelDnsVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        match self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        ) {
            Ok(verified) => Ok(verified),
            Err(rustls::Error::InvalidCertificate(err))
                if matches!(
                    err,
                    rustls::CertificateError::NotValidForName
                        | rustls::CertificateError::NotValidForNameContext { .. }
                ) =>
            {
                // webpki 的链 / 有效期 / EKU 校验都已通过，只差名字匹配
                // （末段全数字时 webpki 校验参考名必失败）。补做 DNS SAN 匹配。
                if let ServerName::DnsName(dns) = server_name {
                    if has_numeric_final_label(dns.as_ref())
                        && certificate_matches_dns_san(end_entity, dns.as_ref())
                    {
                        return Ok(ServerCertVerified::assertion());
                    }
                }
                Err(rustls::Error::InvalidCertificate(err))
            }
            Err(err) => Err(err),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }

    fn requires_raw_public_keys(&self) -> bool {
        self.inner.requires_raw_public_keys()
    }

    fn root_hint_subjects(&self) -> Option<&[rustls::DistinguishedName]> {
        self.inner.root_hint_subjects()
    }
}

/// 证书里的 DNS SAN 是否与 `host` 匹配。只在末段全数字的兜底路径使用：
/// 精确匹配，或证书最左标签为整段 `*` 的通配；ASCII 大小写不敏感，忽略
/// 参考名 / 展示名末尾的一个 `.`。解析失败时保守返回 false。
fn certificate_matches_dns_san(cert_der: &CertificateDer<'_>, host: &str) -> bool {
    let Some(sans) = certificate_dns_sans(cert_der.as_ref()) else {
        return false;
    };
    let host = host.strip_suffix('.').unwrap_or(host);
    sans.iter().any(|san| dns_name_matches(host, san))
}

fn dns_name_matches(host: &str, presented: &[u8]) -> bool {
    let Ok(presented) = std::str::from_utf8(presented) else {
        return false;
    };
    let presented = presented.strip_suffix('.').unwrap_or(presented);
    if host.is_empty() || presented.is_empty() {
        return false;
    }
    if let Some(suffix) = presented.strip_prefix("*.") {
        // 通配只匹配最左一个标签（与 Go / 常见 X.509 校验一致）。
        match host.split_once('.') {
            Some((first, rest)) => !first.is_empty() && rest.eq_ignore_ascii_case(suffix),
            None => false,
        }
    } else {
        host.eq_ignore_ascii_case(presented)
    }
}

/// 极简 DER TLV 读取器（单字节 tag + 短/长长度），只用于从 X.509 证书里取
/// subjectAltName 的 dNSName；其它结构一律按“不符合预期”保守拒绝。
struct DerReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> DerReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn peek_tag(&self) -> Option<u8> {
        self.data.get(self.pos).copied()
    }

    fn read_tlv(&mut self) -> Option<(u8, &'a [u8])> {
        let tag = *self.data.get(self.pos)?;
        let first = *self.data.get(self.pos + 1)?;
        self.pos += 2;
        let len = if first & 0x80 == 0 {
            first as usize
        } else {
            let n = (first & 0x7f) as usize;
            if n == 0 || n > 4 {
                return None;
            }
            let mut len = 0usize;
            for _ in 0..n {
                len = (len << 8) | (*self.data.get(self.pos)? as usize);
                self.pos += 1;
            }
            len
        };
        let end = self.pos.checked_add(len)?;
        let value = self.data.get(self.pos..end)?;
        self.pos = end;
        Some((tag, value))
    }

    fn read_sequence(&mut self) -> Option<&'a [u8]> {
        let (tag, value) = self.read_tlv()?;
        (tag == 0x30).then_some(value)
    }
}

/// 取出证书 `subjectAltName` 扩展里的全部 `dNSName`（不含其它 GeneralName）。
fn certificate_dns_sans(cert_der: &[u8]) -> Option<Vec<&[u8]>> {
    const SAN_OID: &[u8] = &[0x55, 0x1d, 0x11]; // 2.5.29.17

    let mut cert = DerReader::new(cert_der);
    let cert_seq = cert.read_sequence()?;
    let mut cert_fields = DerReader::new(cert_seq);
    let tbs = cert_fields.read_sequence()?;

    let mut fields = DerReader::new(tbs);
    if fields.peek_tag() == Some(0xa0) {
        fields.read_tlv()?; // version [0] EXPLICIT
    }
    // serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo
    for _ in 0..6 {
        fields.read_tlv()?;
    }

    let mut out = Vec::new();
    while let Some((tag, value)) = fields.read_tlv() {
        if tag != 0xa3 {
            continue; // issuerUniqueID [1] / subjectUniqueID [2]
        }
        let mut explicit = DerReader::new(value);
        let ext_seq = explicit.read_sequence()?; // SEQUENCE OF Extension
        let mut exts = DerReader::new(ext_seq);
        while let Some((ext_tag, ext)) = exts.read_tlv() {
            if ext_tag != 0x30 {
                return None;
            }
            let mut ext_fields = DerReader::new(ext);
            let (oid_tag, oid) = ext_fields.read_tlv()?;
            if oid_tag != 0x06 {
                return None;
            }
            let (mut tag, mut value) = ext_fields.read_tlv()?;
            if tag == 0x01 {
                (tag, value) = ext_fields.read_tlv()?;
            }
            if tag != 0x04 {
                return None;
            }
            if oid == SAN_OID {
                let mut san_wrap = DerReader::new(value);
                let general_names = san_wrap.read_sequence()?;
                let mut names = DerReader::new(general_names);
                while let Some((name_tag, name)) = names.read_tlv() {
                    if name_tag == 0x82 {
                        out.push(name);
                    }
                }
            }
        }
    }
    Some(out)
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

/// 只读到**最终**响应头结束（用于 CONNECT 的 200 响应）。
///
/// 跳过 1xx 中间响应（101 除外）并在同一次调用里继续读下一份响应头；每份头
/// 与累计跳过的份数都有上限，防止恶意代理无限发 1xx 拖住建连。
async fn read_until_headers_end(stream: &mut BoxStream) -> Result<String> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    let mut interim = 0usize;
    loop {
        if let Some(sep) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head_len = sep + 4;
            if head_len > MAX_RESPONSE_HEAD {
                bail!("响应头 {head_len} 字节，超过上限 {MAX_RESPONSE_HEAD}");
            }
            let head = String::from_utf8_lossy(&buf[..sep]).to_string();
            let status = status_code(&head).ok_or_else(|| {
                anyhow!("响应状态行无法解析：{}", head.lines().next().unwrap_or(""))
            })?;
            if !is_interim_status(status) {
                return Ok(head);
            }
            if interim >= MAX_INTERIM_RESPONSES {
                bail!("1xx 中间响应超过 {MAX_INTERIM_RESPONSES} 份");
            }
            interim += 1;
            buf.drain(..head_len);
            continue;
        }
        if buf.len() >= MAX_RESPONSE_HEAD {
            bail!("响应头超过 {MAX_RESPONSE_HEAD} 字节（未见到结束符）");
        }
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            if interim > 0 {
                bail!("收到 {interim} 份 1xx 中间响应后连接关闭，没有最终响应头");
            }
            bail!("读取响应头时连接提前关闭（已读 {} 字节）", buf.len());
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

/// 1xx 中间响应（101 Switching Protocols 除外，它是最终的协议切换响应）。
fn is_interim_status(status: u16) -> bool {
    (100..200).contains(&status) && status != 101
}

/// 状态行取第 2 段并解析成状态码。
fn status_code(head: &str) -> Option<u16> {
    head.lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
}

/// 解析 HTTP 响应（headers + body，支持 chunked）。
///
/// 1xx 中间响应（101 除外）不是最终响应：RFC 9110 §15.2 允许最终响应之前有
/// 多份 1xx（例如 103 Early Hints）。必须逐份跳过它们，并用**最终响应**的
/// 头部判断 framing、取其后的 body。旧实现把第一份头当最终响应：103 之后的
/// 200 被整体当成 body、状态码却是 103，OIDC / HTTP 插件 / CONNECT 全部失败。
fn parse_response(raw: &[u8]) -> Result<Response> {
    let mut rest = raw;
    let mut interim = 0usize;
    loop {
        let sep = rest
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| {
                if interim == 0 {
                    anyhow!("响应里没有头部结束标记")
                } else {
                    anyhow!("收到 {interim} 份 1xx 中间响应后没有最终响应头")
                }
            })?;
        let head_len = sep + 4;
        if head_len > MAX_RESPONSE_HEAD {
            bail!("响应头 {head_len} 字节，超过上限 {MAX_RESPONSE_HEAD}");
        }
        let head = String::from_utf8_lossy(&rest[..sep]).to_string();
        let status = status_code(&head)
            .ok_or_else(|| anyhow!("响应状态行无法解析：{}", head.lines().next().unwrap_or("")))?;
        let body_raw = &rest[head_len..];

        if is_interim_status(status) {
            if interim >= MAX_INTERIM_RESPONSES {
                bail!("1xx 中间响应超过 {MAX_INTERIM_RESPONSES} 份");
            }
            interim += 1;
            rest = body_raw;
            continue;
        }

        let chunked = header(&head, "transfer-encoding")
            .map(|v| v.to_ascii_lowercase().contains("chunked"))
            .unwrap_or(false);
        let body = if chunked {
            decode_chunked(body_raw)?
        } else {
            body_raw.to_vec()
        };
        let headers = response_headers(&head);
        return Ok(Response {
            status,
            body,
            headers,
        });
    }
}

/// 把响应头块解析成小写键值对（重复头保留顺序，调用方按需取第一个）。
fn response_headers(head: &str) -> Vec<(String, String)> {
    head.lines()
        .skip(1)
        .filter_map(|l| {
            let (k, v) = l.split_once(':')?;
            Some((k.trim().to_ascii_lowercase(), v.trim().to_string()))
        })
        .collect()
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
        let (host, port) = parse_host_port(authority)?;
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

    /// `Host:` 头里的值（非默认端口才带端口；IPv6 加方括号并去 `%zone`）。
    pub fn host_header(&self) -> String {
        let host = authority_host(&self.host);
        let dflt = if self.tls { 443 } else { 80 };
        match self.port {
            Some(p) if p != dflt => format!("{host}:{p}"),
            _ => host,
        }
    }

    /// 完整的 URL（http 代理的请求行要用它）。
    pub fn full(&self) -> String {
        let scheme = if self.tls { "https" } else { "http" };
        format!("{}://{}{}", scheme, self.host_header(), self.path_and_query)
    }
}

/// 解析 URL authority 里的 `host[:port]`。
///
/// * `[::1]` / `[::1]:8080` / `[fe80::1%25eth0]:8080`：host 不带方括号，
///   方括号里的 zone 按 RFC 6874 把 `%25` 还原成 `%`（内部拨号用）；
/// * 非方括号：`host[:port]`；也兼容 `::1` / `::1:8080` 这种未加括号的
///   IPv6 写法（按最后一个 `:` 尝试拆端口，与 Go `url.Parse` 一致）；
/// * 端口非法、方括号未闭合或有尾随垃圾时明确报错，而不是把坏主机名
///   悄悄传给 resolver。
fn parse_host_port(authority: &str) -> Result<(String, Option<u16>)> {
    if let Some(rest) = authority.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| anyhow!("URL 的 IPv6 字面量缺少 ]：{authority}"))?;
        let port = match tail {
            "" => None,
            _ => {
                let p = tail
                    .strip_prefix(':')
                    .ok_or_else(|| anyhow!("URL 主机 ] 之后只能是 :port：{authority}"))?;
                if p.is_empty() {
                    None
                } else {
                    Some(
                        p.parse::<u16>()
                            .with_context(|| format!("URL 端口不是数字：{p:?}"))?,
                    )
                }
            }
        };
        let host = decode_url_ipv6_zone(host);
        if host.is_empty() {
            bail!("URL 里没有主机名：{authority}");
        }
        if !is_ipv6_literal(&host) {
            bail!("URL 方括号里的主机不是合法 IPv6 字面量：{authority}");
        }
        return Ok((host, port));
    }

    if let Some((h, p)) = authority.rsplit_once(':') {
        if p.is_empty() && !h.contains(':') {
            return Ok((h.to_string(), None));
        }
        if let Ok(port) = p.parse::<u16>() {
            // `::1` 的最后一段 `1` 也能解析成端口，但整体才是合法 IPv6
            // 字面量（`:` 不是 IPv6）；`::1:8080` 则按最后一个 `:` 拆端口。
            if h.contains(':') && !is_ipv6_literal(h) && is_ipv6_literal(authority) {
                return Ok((decode_url_ipv6_zone(authority), None));
            }
            if h.is_empty() {
                bail!("URL 里没有主机名：{authority}");
            }
            return Ok((decode_url_ipv6_zone(h), Some(port)));
        }
        if is_ipv6_literal(authority) {
            return Ok((decode_url_ipv6_zone(authority), None));
        }
        bail!("URL 端口不是数字：{p:?}（{authority}）");
    }
    Ok((decode_url_ipv6_zone(authority), None))
}

/// IPv6 字面量（允许 `%zone`；`Ipv6Addr` 自己不认识 zone）。
fn is_ipv6_literal(host: &str) -> bool {
    host.split('%')
        .next()
        .unwrap_or(host)
        .parse::<std::net::Ipv6Addr>()
        .is_ok()
}

// ---------------------------------------------------------------------------
// TLS 配置
// ---------------------------------------------------------------------------

/// 构造 OIDC 用的 rustls 客户端配置。
///
/// 与 frp 隧道那条 TLS 不同：这里**默认是要校验证书的**（对面的 IdP 有正经证书），
/// 只有显式配了 `insecureSkipVerify` 才跳过。
fn client_tls_config(opts: &Options) -> Result<Arc<rustls::ClientConfig>> {
    client_tls_config_with_loader(opts, load_native_root_certs)
}

/// [`client_tls_config`] 的可注入版本：`native_loader` 只在需要系统根证书库时
/// 调用，让单测能确定性地模拟“系统根里有什么 / 装载失败”，不依赖宿主机证书库。
fn client_tls_config_with_loader<F>(
    opts: &Options,
    native_loader: F,
) -> Result<Arc<rustls::ClientConfig>>
where
    F: FnOnce() -> std::result::Result<Vec<CertificateDer<'static>>, String>,
{
    let builder = rustls::ClientConfig::builder_with_provider(crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|e| anyhow!("TLS 协议版本配置失败：{e}"))?;

    if opts.insecure_skip_verify {
        // 官方 `pkg/auth/oidc.go` 的 `if trustedCAFile != "" && !insecureSkipVerify`
        // 分支：跳过校验时连 CA 文件都不读。
        return Ok(Arc::new(
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(crate::frp::tls::SkipServerVerification))
                .with_no_client_auth(),
        ));
    }

    let roots = tls_root_store_with_loader(opts, native_loader)?;
    let verifier = server_cert_verifier(roots)?;
    Ok(Arc::new(
        builder
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth(),
    ))
}

/// 按 [`Options::root_policy`] 构造 TLS 信任根集合。
fn tls_root_store_with_loader<F>(opts: &Options, native_loader: F) -> Result<rustls::RootCertStore>
where
    F: FnOnce() -> std::result::Result<Vec<CertificateDer<'static>>, String>,
{
    let mut roots = rustls::RootCertStore::empty();
    let has_custom_ca = !opts.trusted_ca_file.trim().is_empty();
    match opts.root_policy {
        RootStorePolicy::BundledThenCustom => {
            // 历史行为：内置公开根 + trustedCaFile 追加到同一个信任库。
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            if has_custom_ca {
                add_custom_ca_file(&mut roots, &opts.trusted_ca_file)?;
            }
            Ok(roots)
        }
        RootStorePolicy::Oidc => {
            if has_custom_ca {
                // 官方 frp：配了 trustedCaFile 就**替换** RootCAs，只有该文件里的
                // CA 被信任。修复前这里还混入了 webpki 内置根，导致只配私有 CA 时
                // example.com 等公网证书仍被信任（官方是 unknown authority）。
                add_custom_ca_file(&mut roots, &opts.trusted_ca_file)?;
                tracing::debug!(
                    path = %opts.trusted_ca_file,
                    count = roots.len(),
                    "OIDC TLS 只信任 trustedCaFile 中的 CA（不合并系统根或内置 webpki 根）"
                );
                return Ok(roots);
            }
            // 官方 frp 未配 trustedCaFile 时用 Go 默认 transport：信任操作系统
            // 证书库（不是 webpki 内置根）。系统根为空/装载失败时不回退到内置根，
            // 与官方一致。
            let certs = native_loader().map_err(|e| anyhow!("装载操作系统根证书失败：{e}"))?;
            let certs = dedupe_root_certs(certs);
            let (added, ignored) = roots.add_parsable_certificates(certs);
            if added == 0 {
                bail!(
                    "装载操作系统根证书失败：系统根证书库为空或没有可用证书\
                     （OIDC 未配置 trustedCaFile 时只信任操作系统根证书）"
                );
            }
            tracing::debug!(
                count = added,
                ignored,
                "OIDC TLS 已装载操作系统根证书（未配置 trustedCaFile）"
            );
            Ok(roots)
        }
    }
}

/// 把 `trustedCaFile` 里的全部 CERTIFICATE 块加进 `roots`。
fn add_custom_ca_file(roots: &mut rustls::RootCertStore, path: &str) -> Result<()> {
    let certs = read_pem_certs(path)?;
    let count = certs.len();
    for der in certs {
        roots
            .add(der)
            .with_context(|| format!("加载 CA 文件 {path} 里的证书失败"))?;
    }
    tracing::debug!(path = %path, count, "已装载 trustedCaFile 中的 CA");
    Ok(())
}

/// 是否由 `SSL_CERT_FILE` / `SSL_CERT_DIR` 覆盖系统证书库。
///
/// 判定条件与 `rustls-native-certs 0.8.5` 的 `CertPaths::from_env` 一致：
/// `SSL_CERT_FILE` 只要存在（包括空值）就算覆盖；`SSL_CERT_DIR` 按平台路径
/// 分隔符拆分并忽略空条目后，至少要有一个目录才算覆盖。环境变量覆盖优先于
/// Windows 的 CurrentUser / LocalMachine ROOT 读取；集成测试正是靠
/// `SSL_CERT_FILE` 确定性地注入私有根 CA。
fn native_cert_env_override() -> bool {
    native_cert_env_override_from(
        std::env::var_os("SSL_CERT_FILE"),
        std::env::var_os("SSL_CERT_DIR"),
    )
}

fn native_cert_env_override_from(
    cert_file: Option<std::ffi::OsString>,
    cert_dir: Option<std::ffi::OsString>,
) -> bool {
    cert_file.is_some()
        || cert_dir
            .is_some_and(|dirs| std::env::split_paths(&dirs).any(|p| !p.as_os_str().is_empty()))
}

/// 按 DER 字节去重系统根证书，保留首次出现的顺序。
///
/// Windows 的 CurrentUser ROOT 与 LocalMachine ROOT 通常都装有同一批公开根，
/// 同一存储里也可能有重复项。`RootCertStore` 虽然也会忽略重复证书，但装载阶段
/// 先去重能保证返回列表与日志计数稳定，也避免把同一张证书重复传给解析器。
fn dedupe_root_certs(
    certs: impl IntoIterator<Item = CertificateDer<'static>>,
) -> Vec<CertificateDer<'static>> {
    let mut seen = HashSet::new();
    certs
        .into_iter()
        .filter(|cert| seen.insert(cert.clone()))
        .collect()
}

/// 合并 Windows CurrentUser ROOT 与 LocalMachine ROOT 的读取结果。
///
/// 与 `rustls-native-certs` 一样尽力而为：一边失败而另一边仍有证书时只告警并
/// 继续使用；两边都没有证书时才返回带两边原因的错误。
///
/// `#[cfg(any(windows, test))]` 让非 Windows 的单测也能验证合并 / 去重 / 部分
/// 失败逻辑。
#[cfg(any(windows, test))]
fn merge_windows_root_store_results(
    current_user: std::result::Result<Vec<CertificateDer<'static>>, String>,
    local_machine: std::result::Result<Vec<CertificateDer<'static>>, String>,
) -> std::result::Result<Vec<CertificateDer<'static>>, String> {
    let mut certs = Vec::new();
    let mut errors = Vec::new();
    match current_user {
        Ok(found) => certs.extend(found),
        Err(err) => errors.push(format!("CurrentUser ROOT：{err}")),
    }
    match local_machine {
        Ok(found) => certs.extend(found),
        Err(err) => errors.push(format!("LocalMachine ROOT：{err}")),
    }
    let certs = dedupe_root_certs(certs);
    if certs.is_empty() {
        return Err(if errors.is_empty() {
            "Windows CurrentUser ROOT 与 LocalMachine ROOT 证书库均为空".to_string()
        } else {
            errors.join("; ")
        });
    }
    if !errors.is_empty() {
        tracing::warn!(
            errors = ?errors,
            "装载 Windows 系统根证书时有部分错误，继续使用已读取的根证书"
        );
    }
    Ok(certs)
}

/// 只读打开一个 Windows 系统 ROOT 证书库并取出 rustls 可用的根证书。
///
/// 过滤条件与 `rustls-native-certs 0.8.5` 的 Windows 实现相同：只保留支持
/// `serverAuth` EKU（或 EKU 为“所有用途”）且当前时间有效的证书。打开时使用
/// `CERT_STORE_READONLY_FLAG`，不写注册表、不要求管理员权限。
#[cfg(windows)]
fn load_windows_root_store(
    local_machine: bool,
) -> std::result::Result<Vec<CertificateDer<'static>>, String> {
    use schannel::cert_context::ValidUses;
    use schannel::cert_store::CertStoreBuilder;

    const SERVER_AUTH_OID: &str = "1.3.6.1.5.5.7.3.1";
    let store_name = if local_machine {
        "LocalMachine ROOT"
    } else {
        "CurrentUser ROOT"
    };

    let mut builder = CertStoreBuilder::new();
    builder.read_only();
    let store = if local_machine {
        builder.open_local_machine("ROOT")
    } else {
        builder.open_current_user("ROOT")
    }
    .map_err(|e| format!("只读打开 {store_name} 证书库失败：{e}"))?;

    let mut certs = Vec::new();
    let mut skipped = 0usize;
    for cert in store.certs() {
        let uses = match cert.valid_uses() {
            Ok(uses) => uses,
            Err(e) => {
                skipped += 1;
                tracing::warn!(
                    store = store_name,
                    error = %e,
                    "读取系统根证书的用途（EKU）失败，跳过该证书"
                );
                continue;
            }
        };
        let usable = match &uses {
            ValidUses::All => true,
            ValidUses::Oids(oids) => oids.iter().any(|oid| oid == SERVER_AUTH_OID),
        };
        if !usable {
            skipped += 1;
            continue;
        }
        match cert.is_time_valid() {
            Ok(true) => certs.push(CertificateDer::from(cert.to_der().to_vec())),
            Ok(false) => skipped += 1,
            Err(e) => {
                skipped += 1;
                tracing::warn!(
                    store = store_name,
                    error = %e,
                    "检查系统根证书有效期失败，跳过该证书"
                );
            }
        }
    }
    tracing::debug!(
        store = store_name,
        count = certs.len(),
        skipped,
        "已读取 Windows 系统根证书库"
    );
    Ok(certs)
}

/// 读取 Windows CurrentUser ROOT 与 LocalMachine ROOT，合并并去重。
#[cfg(windows)]
fn load_windows_root_certs() -> std::result::Result<Vec<CertificateDer<'static>>, String> {
    let current_user = load_windows_root_store(false);
    let local_machine = load_windows_root_store(true);
    merge_windows_root_store_results(current_user, local_machine)
}

/// 用 `rustls-native-certs` 装载系统根证书（含其 `SSL_CERT_FILE` /
/// `SSL_CERT_DIR` 覆盖逻辑）。Unix / macOS 以及 Windows 的环境变量覆盖分支走这里。
fn load_rustls_native_root_certs() -> std::result::Result<Vec<CertificateDer<'static>>, String> {
    let result = rustls_native_certs::load_native_certs();
    if !result.errors.is_empty() {
        tracing::warn!(
            errors = ?result.errors,
            "装载操作系统根证书时有部分错误，继续使用已读取的根证书"
        );
    }
    if result.certs.is_empty() {
        return Err(if result.errors.is_empty() {
            "操作系统根证书库为空".to_string()
        } else {
            result
                .errors
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("; ")
        });
    }
    Ok(result.certs)
}

/// 装载操作系统根证书库（对应 Go 未指定 `RootCAs` 时的系统信任库）。
///
/// * `SSL_CERT_FILE` / `SSL_CERT_DIR` 存在时，各平台都优先按环境变量指定的
///   PEM 文件 / 目录装载（与 `rustls-native-certs` 和 Go `crypto/x509` 一致），
///   集成测试通过 `SSL_CERT_FILE` 注入私有根 CA；
/// * Windows 未设环境变量时，只读合并 CurrentUser ROOT 与 LocalMachine ROOT
///   两个系统证书库：`rustls-native-certs 0.8.5` 只读 CurrentUser，会漏掉只装在
///   LocalMachine 的企业 / 私有根；
/// * Linux / macOS 未设环境变量时仍走 `rustls-native-certs` 的平台实现。
///
/// 部分错误但仍有可用证书时只记 warning（Go 同样是尽力装载）；完全为空 / 失败
/// 则返回错误文本，由调用方并入 OIDC / TLS 报错，**不会**回退到 webpki 内置根。
///
/// 同时供 `frp::tls` 的 `useSystemCa` 复用，保证 OIDC 与传输层 TLS 的系统根
/// 语义一致（见 [`crate::frp::tls::client_config_verifying_official`]）。
pub(crate) fn load_native_root_certs() -> std::result::Result<Vec<CertificateDer<'static>>, String>
{
    if native_cert_env_override() {
        tracing::debug!(
            "检测到 SSL_CERT_FILE / SSL_CERT_DIR，系统根证书改从环境变量指定的 PEM 文件 / 目录装载"
        );
        return load_rustls_native_root_certs().map(dedupe_root_certs);
    }
    #[cfg(windows)]
    {
        load_windows_root_certs().map(dedupe_root_certs)
    }
    #[cfg(not(windows))]
    {
        load_rustls_native_root_certs().map(dedupe_root_certs)
    }
}

/// 构造支持末段全数字 DNS 名（`idp.123`）的证书校验器。
///
/// 与 rustls 默认一样用 `WebPkiServerVerifier` 校验证书链与主机名，只额外
/// 支持 webpki 自己也会误拒的末段全数字 DNS 名（如 `idp.123`）。
///
/// 供 `httpc` 自己以及 `frp::tls` 的校验型客户端配置复用：
/// `builder.dangerous().with_custom_certificate_verifier(server_cert_verifier(roots)?)`。
pub fn server_cert_verifier(roots: rustls::RootCertStore) -> Result<Arc<dyn ServerCertVerifier>> {
    let inner = rustls::client::WebPkiServerVerifier::builder_with_provider(
        Arc::new(roots),
        crypto_provider(),
    )
    .build()
    .map_err(|e| anyhow!("构造 TLS 证书校验器失败：{e:?}"))?;
    Ok(Arc::new(NumericFinalLabelDnsVerifier { inner }))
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
    use std::net::{IpAddr, Ipv4Addr};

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

    /// Round 24 common-http-runtime F1：1xx（101 除外）是中间响应，必须跳过，
    /// 且 framing / body 只看最终响应。旧实现返回第一份 103 并把后续 200 当 body。
    #[test]
    fn round24_响应解析跳过_1xx_并用最终响应定帧() {
        // 100 + 103（故意带冲突/错误的 framing 头）之后才是最终 200 + chunked。
        // 若沿用 103 的 `Transfer-Encoding: chunked` 去解最终 body 就会报错；
        // 若按 103 的 `Content-Length: 99` 读，body 也会错。
        let raw = b"HTTP/1.1 100 Continue\r\n\r\n\
                    HTTP/1.1 103 Early Hints\r\n\
                    Link: </app.js>; rel=preload\r\n\
                    Content-Length: 99\r\n\
                    Transfer-Encoding: chunked\r\n\r\n\
                    HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                    Transfer-Encoding: chunked\r\n\r\n\
                    3\r\n{\"a\r\n4\r\n\":1}\r\n0\r\n\r\n";
        let r = parse_response(raw).unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(r.body, b"{\"a\":1}");
        assert_eq!(r.json().unwrap(), serde_json::json!({"a": 1}));

        // 最终 200 不是 chunked（103 却声称 chunked）：body 必须原样是最终头之后的内容。
        let raw = b"HTTP/1.1 103 Early Hints\r\nTransfer-Encoding: chunked\r\n\r\n\
                    HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                    Content-Length: 14\r\n\r\n{\"jwks_uri\":1}";
        let r = parse_response(raw).unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(r.body, br#"{"jwks_uri":1}"#);
    }

    /// 101 Switching Protocols 是最终的协议切换响应，不能在它之后继续等下一份
    /// HTTP 响应头（否则会把升级后的裸字节当成响应头解析）。
    #[test]
    fn round24_响应解析把_101_当最终响应() {
        let raw = b"HTTP/1.1 101 Switching Protocols\r\n\
                    Upgrade: websocket\r\nConnection: Upgrade\r\n\r\nraw-bytes";
        let r = parse_response(raw).unwrap();
        assert_eq!(r.status, 101);
        assert_eq!(r.body, b"raw-bytes");

        // 1xx 之后出现 101：停在 101，后续字节全算 body。
        let raw = b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n\
                    HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\nframe";
        let r = parse_response(raw).unwrap();
        assert_eq!(r.status, 101);
        assert_eq!(r.body, b"frame");
    }

    /// 跳过 1xx 必须有界：超过上限就报错；全部是 1xx、没有最终响应也要报错
    /// （不能把最后一份 1xx 悄悄当最终响应，也不能无限循环）。
    #[test]
    fn round24_响应解析_1xx_有界且缺最终响应时报错() {
        let mut raw = Vec::new();
        for _ in 0..=MAX_INTERIM_RESPONSES {
            raw.extend_from_slice(b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n");
        }
        raw.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}");
        let err = parse_response(&raw).unwrap_err().to_string();
        assert!(
            err.contains("1xx") && err.contains("超过"),
            "超过上限应报 1xx 数量错误：{err}"
        );

        let only_interim = b"HTTP/1.1 103 Early Hints\r\nLink: </a>; rel=preload\r\n\r\n";
        let err = parse_response(only_interim).unwrap_err().to_string();
        assert!(err.contains("没有最终响应"), "{err}");

        // 单份响应头超过 64 KiB 也拒绝（与 server vhost 的 MAX_HEAD 一致）。
        let mut huge = b"HTTP/1.1 200 OK\r\nX-Pad: ".to_vec();
        let pad = vec![b'a'; MAX_RESPONSE_HEAD];
        huge.extend_from_slice(&pad);
        huge.extend_from_slice(b"\r\n\r\n");
        let err = parse_response(&huge).unwrap_err().to_string();
        assert!(err.contains("超过上限"), "{err}");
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
    async fn spawn_mock_dns_a(a_records: &[Ipv4Addr]) -> SocketAddr {
        use tokio::net::UdpSocket;

        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let a_records = a_records.to_vec();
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
                    a_records.iter().map(|ip| ip.octets().to_vec()).collect()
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

    /// 选一个本机可绑定的黑洞 IPv4 地址。Linux/Windows 用回环别名
    /// 127.0.0.2；macOS 默认 lo0 只有 127.0.0.1，退回出站网卡的本机地址。
    async fn blackhole_ipv4() -> Option<Ipv4Addr> {
        let alias = Ipv4Addr::new(127, 0, 0, 2);
        if tokio::net::TcpListener::bind((alias, 0)).await.is_ok() {
            return Some(alias);
        }
        let probe = tokio::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
            .await
            .ok()?;
        probe
            .connect((Ipv4Addr::new(192, 0, 2, 1), 80))
            .await
            .ok()?;
        match probe.local_addr().ok()?.ip() {
            IpAddr::V4(ip) if !ip.is_loopback() && !ip.is_unspecified() => Some(ip),
            _ => None,
        }
    }

    /// 在 `ip:port` 上造一个**真黑洞** TCP 监听：`listen(0)` 的 accept 队列
    /// 被一条不 accept 的填充连接占满，之后的新 SYN 会挂到超时而非立刻 RST。
    async fn blackhole_listener(ip: Ipv4Addr, port: u16) -> (tokio::net::TcpListener, TcpStream) {
        let sock = tokio::net::TcpSocket::new_v4().unwrap();
        sock.bind(SocketAddr::new(IpAddr::V4(ip), port)).unwrap();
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
        let Some(blocked_ip) = blackhole_ipv4().await else {
            eprintln!("skip: 本机没有可用于黑洞监听的非回环 IPv4 地址");
            return;
        };
        let live_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = live_listener.local_addr().unwrap().port();
        let (bh_listener, _filler) = blackhole_listener(blocked_ip, port).await;
        let dns = spawn_mock_dns_a(&[blocked_ip, Ipv4Addr::LOCALHOST]).await;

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

    // ------------------------------------------------------------------
    // Round 21：方括号 IPv6 字面量（Host / SNI / 代理 / scope）
    // ------------------------------------------------------------------

    /// 读一个 HTTP 请求头（到 `\r\n\r\n` 为止），原样返回。
    async fn read_request_head<S>(s: &mut S) -> String
    where
        S: tokio::io::AsyncRead + Unpin,
    {
        let mut buf = Vec::new();
        let mut one = [0u8; 512];
        while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = s.read(&mut one).await.expect("读请求头失败");
            assert!(n > 0, "客户端在发完请求头前关闭了连接");
            buf.extend_from_slice(&one[..n]);
        }
        String::from_utf8_lossy(&buf).to_string()
    }

    /// 测试用临时 PEM 文件；Drop 时删掉。
    struct TempPem(std::path::PathBuf);

    impl TempPem {
        fn new(tag: &str, pem: &str) -> Self {
            let uniq = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "frpx-httpc-{tag}-{}-{uniq}.pem",
                std::process::id()
            ));
            std::fs::write(&path, pem).unwrap();
            Self(path)
        }

        fn path_string(&self) -> String {
            self.0.to_string_lossy().into_owned()
        }
    }

    impl Drop for TempPem {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    /// 生成一张带指定 SAN（IP 或 DNS）的服务端证书（由临时 CA 签发），返回
    /// `(ServerConfig, ca_pem, server_cert_der)`。
    fn tls_server_material_full(
        sans: &[&str],
    ) -> (Arc<rustls::ServerConfig>, String, CertificateDer<'static>) {
        use rcgen::{
            BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair,
            KeyUsagePurpose,
        };

        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(vec!["frpx-httpc-test-ca".to_string()]).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();

        let server_key = KeyPair::generate().unwrap();
        let mut server_params =
            CertificateParams::new(sans.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap();
        server_params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::ServerAuth);
        let server_cert = server_params
            .signed_by(&server_key, &ca_cert, &ca_key)
            .unwrap();

        let cfg = rustls::ServerConfig::builder_with_provider(crypto_provider())
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![server_cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(server_key.serialize_der()).into(),
            )
            .expect("构造测试 TLS 服务端配置失败");
        (Arc::new(cfg), ca_cert.pem(), server_cert.der().clone())
    }

    /// 生成一张带指定 SAN（IP 或 DNS）的服务端证书（由临时 CA 签发），返回
    /// `(ServerConfig, ca_pem)`；测试用 `trusted_ca_file` 信任该 CA。
    fn tls_server_material(sans: &[&str]) -> (Arc<rustls::ServerConfig>, String) {
        let (cfg, ca_pem, _cert) = tls_server_material_full(sans);
        (cfg, ca_pem)
    }

    fn ipv6_tls_server_material() -> (Arc<rustls::ServerConfig>, String) {
        tls_server_material(&["::1"])
    }

    /// 纯函数：URL 解析、Host / 绝对 URI、SNI 与 scope 的规范化。
    #[test]
    fn url_ipv6_方括号_host_sni_与_scope_规范化() {
        // 显式端口：Host / 绝对 URI 必须带方括号（修复前是 `::1:53701`）。
        let u = Url::parse("http://[::1]:53701/api/status").unwrap();
        assert_eq!(u.host, "::1");
        assert_eq!(u.port, Some(53701));
        assert_eq!(u.host_header(), "[::1]:53701");
        assert_eq!(u.full(), "http://[::1]:53701/api/status");
        assert_eq!(host_port(&u.host, 53701), "[::1]:53701");

        // 无端口：修复前 host 是 "[::1]"（带方括号），TLS SNI 直接报
        // InvalidDnsNameError。
        let u = Url::parse("https://[::1]/token").unwrap();
        assert_eq!(u.host, "::1");
        assert_eq!(u.port, None);
        assert_eq!(u.host_header(), "[::1]");
        assert_eq!(u.full(), "https://[::1]/token");
        let name = tls_server_name(&u.host).unwrap();
        assert_eq!(name.to_str(), "::1");
        assert!(
            matches!(name, rustls::pki_types::ServerName::IpAddress(_)),
            "IPv6 字面量应作为 IpAddress（按 IP SAN 校验、不发 SNI）"
        );

        // 显式默认端口仍按既有规则省略端口，但方括号不能丢。
        let u = Url::parse("https://[::1]:443/token").unwrap();
        assert_eq!(u.port, Some(443));
        assert_eq!(u.host_header(), "[::1]");
        assert_eq!(u.full(), "https://[::1]/token");
        let u = Url::parse("https://[::1]:8443/token").unwrap();
        assert_eq!(u.host_header(), "[::1]:8443");
        assert_eq!(u.full(), "https://[::1]:8443/token");

        // IPv4-mapped IPv6 也是 IPv6 字面量。
        let u = Url::parse("http://[::ffff:127.0.0.1]:8080/").unwrap();
        assert_eq!(u.host, "::ffff:127.0.0.1");
        assert_eq!(u.host_header(), "[::ffff:127.0.0.1]:8080");

        // RFC 6874 zone：URL 里写 %25，内部拨号用 %；SNI / Host 去 zone。
        let u = Url::parse("http://[fe80::1%25eth0]:8080/x").unwrap();
        assert_eq!(u.host, "fe80::1%eth0");
        assert_eq!(u.host_header(), "[fe80::1]:8080");
        assert_eq!(u.full(), "http://[fe80::1]:8080/x");
        assert_eq!(host_port(&u.host, 8080), "[fe80::1%eth0]:8080");
        assert_eq!(tls_server_name(&u.host).unwrap().to_str(), "fe80::1");
        // `%2512` 解码一次后必须是原始 zone id `%12`，不能把 `%12` 再当转义。
        let u = Url::parse("http://[fe80::1%2512]:8080/x").unwrap();
        assert_eq!(u.host, "fe80::1%12");
        assert_eq!(host_port(&u.host, 8080), "[fe80::1%12]:8080");
        assert_eq!(u.host_header(), "[fe80::1]:8080");
        // 兼容调用方直接给未转义 zone（%eth0）的写法。
        let u = Url::parse("http://[fe80::1%eth0]:8080/x").unwrap();
        assert_eq!(u.host, "fe80::1%eth0");
        assert_eq!(host_port(&u.host, 8080), "[fe80::1%eth0]:8080");

        // 兼容未加方括号的 IPv6（旧实现已能连 `::1:port`，但 Host 缺括号）。
        let u = Url::parse("http://::1:53701/x").unwrap();
        assert_eq!((u.host.as_str(), u.port), ("::1", Some(53701)));
        assert_eq!(u.host_header(), "[::1]:53701");
        let u = Url::parse("http://::1/x").unwrap();
        assert_eq!((u.host.as_str(), u.port), ("::1", None));
        assert_eq!(u.host_header(), "[::1]");

        // 畸形 authority 明确报错（不能把坏主机悄悄交给 resolver）。
        for bad in [
            "http://[::1/",
            "http://[::1]junk/",
            "http://[::1]:abc/",
            "http://[::1]:65536/",
            "http://[not-ipv6]:80/",
            "http://[]/",
            "http://::zz/",
        ] {
            assert!(Url::parse(bad).is_err(), "必须拒绝：{bad}");
        }
    }

    /// x39-httpc：末段全数字的合法 DNS 名（`idp.123`）不能被 pki-types 的
    /// WHATWG 启发式挡住；真 IP 仍走 `IpAddress`，真非法名仍拒绝。
    #[test]
    fn tls_server_name_允许末段全数字的合法域名() {
        for host in ["idp.123", "idp.corp.10", "123", "idp.123."] {
            let name = tls_server_name(host).unwrap_or_else(|e| panic!("{host} 应被接受：{e:?}"));
            assert!(
                matches!(name, rustls::pki_types::ServerName::DnsName(_)),
                "{host} 应为 DnsName（照常发 SNI）：{name:?}"
            );
            assert_eq!(name.to_str(), host);
        }
        for host in [
            "idp.1.example",
            "idp.0x1f",
            "idp.example.com",
            "ip.1.example",
        ] {
            assert!(tls_server_name(host).is_ok(), "{host} 不应被误伤");
        }
        assert!(matches!(
            tls_server_name("127.0.0.1").unwrap(),
            rustls::pki_types::ServerName::IpAddress(_)
        ));
        assert!(matches!(
            tls_server_name("::1").unwrap(),
            rustls::pki_types::ServerName::IpAddress(_)
        ));
        for host in ["idp.123-", "idp..123", "idp.123/x", "idp.123 "] {
            assert!(tls_server_name(host).is_err(), "{host} 应被拒绝");
        }
    }

    /// x39-httpc：构造出的 `DnsName` 能通过真实 webpki 校验（证书 DNS SAN
    /// 就是 `idp.123`）；名字不匹配时仍失败。
    #[test]
    fn 末段全数字域名_按_dns_san_校验证书() {
        let (_cfg, ca_pem, cert_der) = tls_server_material_full(&["idp.123"]);
        let ca = TempPem::new("numeric-verify", &ca_pem);
        let mut roots = rustls::RootCertStore::empty();
        for cert in read_pem_certs(&ca.path_string()).unwrap() {
            roots.add(cert).unwrap();
        }
        let verifier = server_cert_verifier(roots).unwrap();
        let name = tls_server_name("idp.123").unwrap();
        verifier
            .verify_server_cert(
                &cert_der,
                &[],
                &name,
                &[],
                rustls::pki_types::UnixTime::now(),
            )
            .expect("DNS SAN=idp.123 的证书应能通过校验");
        let other = tls_server_name("idp.124").unwrap();
        assert!(
            verifier
                .verify_server_cert(
                    &cert_der,
                    &[],
                    &other,
                    &[],
                    rustls::pki_types::UnixTime::now(),
                )
                .is_err(),
            "名字不匹配时仍应校验失败"
        );
    }

    /// x39-httpc：`https://idp.123:<port>/token` 修复前在 ClientHello 之前就报
    /// InvalidDnsNameError；现在应发出带 `SNI: idp.123` 的 ClientHello。
    ///
    /// （rustls 作服务端时自己的 SNI 解析也沿用同一条 WHATWG 启发式，会拒绝
    /// `idp.123`；Go/OpenSSL 等官方对端则正常，所以这里只抓 ClientHello 验证
    /// 客户端行为，证书校验由上面的 webpki 测试覆盖。）
    #[tokio::test]
    async fn https_末段全数字主机名_会发出含_sni_的_clienthello() {
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let mut filled = 0usize;
            loop {
                let n = tokio::time::timeout(Duration::from_secs(3), s.read(&mut buf[filled..]))
                    .await
                    .expect("应收到 ClientHello")
                    .unwrap();
                assert!(n > 0, "客户端没发 ClientHello 就关了连接");
                filled += n;
                if filled >= 5 {
                    let body_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
                    if filled >= 5 + body_len {
                        break;
                    }
                }
                assert!(filled < buf.len(), "ClientHello 过大");
            }
            buf.truncate(filled);
            buf
        });

        let dns = spawn_mock_dns_a(&[Ipv4Addr::LOCALHOST]).await;
        let opts = Options {
            dns_server: dns.to_string(),
            timeout_secs: 5,
            ..Default::default()
        };
        // 假 server 只抓 ClientHello 就关连接，TLS 握手必然以 EOF 结束；
        // 关键是错误不能再是 ClientHello 之前的“无效的 TLS 主机名”。
        let err = tokio::time::timeout(
            Duration::from_secs(8),
            get(&format!("https://idp.123:{port}/token"), &[], &opts),
        )
        .await
        .expect("请求不应超时")
        .expect_err("只读 ClientHello 的假 server 不会完成握手");
        let msg = format!("{err:#}");
        assert!(msg.contains("TLS 握手失败"), "应进入 TLS 连接阶段：{msg}");
        assert!(!msg.contains("无效的 TLS 主机名"), "{msg}");

        let hello = server.await.unwrap();
        // SNI 扩展 wire 编码是 host_name 长度(2 字节) + 主机名；确认
        // ClientHello 里带 `idp.123`（修复前根本不会发出 ClientHello）。
        let needle = b"idp.123";
        assert!(
            hello.windows(needle.len()).any(|w| w == needle),
            "ClientHello 的 SNI 扩展应包含 idp.123"
        );
    }

    /// 报告里的显式端口复现：`Host: [::1]:port`，请求行仍是 origin-form。
    #[tokio::test]
    async fn ipv6_直连_http_显式端口_host_带方括号() {
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("[::1]:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let head = read_request_head(&mut s).await;
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                .await
                .unwrap();
            s.shutdown().await.ok();
            head
        });

        let opts = Options {
            timeout_secs: 5,
            ..Default::default()
        };
        let resp = tokio::time::timeout(
            Duration::from_secs(8),
            get(&format!("http://[::1]:{port}/api/status"), &[], &opts),
        )
        .await
        .expect("请求不应超时")
        .expect("直连 IPv6 HTTP 应成功");
        assert_eq!(resp.status, 200);
        let head = server.await.unwrap();
        assert!(head.starts_with("GET /api/status HTTP/1.1\r\n"), "{head}");
        assert!(
            head.contains(&format!("\r\nHost: [::1]:{port}\r\n")),
            "Host 必须带方括号：{head}"
        );
    }

    /// 报告里的无端口 HTTPS 复现：按 `https://[::1]/token` 解析，再把 port
    /// 指到本地临时端口（避免测试绑定 443）。修复前 host 为 `[::1]`，TLS SNI
    /// 直接失败；现在应按 IP SAN 校验成功，且与 Go 一样不发 SNI。
    #[tokio::test]
    async fn ipv6_直连_https_无端口_url_的_sni_与_ip_san() {
        use tokio::net::TcpListener;

        let (cfg, ca_pem) = ipv6_tls_server_material();
        let ca = TempPem::new("direct-https", &ca_pem);
        let listener = TcpListener::bind("[::1]:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let acceptor = tokio_rustls::TlsAcceptor::from(cfg);
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.expect("客户端应能完成 TLS 握手");
            let sni = tls.get_ref().1.server_name().map(str::to_string);
            let head = read_request_head(&mut tls).await;
            tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                .await
                .unwrap();
            tls.shutdown().await.ok();
            (sni, head)
        });

        let mut url = Url::parse("https://[::1]/token").unwrap();
        assert_eq!(url.host, "::1");
        assert_eq!(url.port, None);
        url.port = Some(port);

        let opts = Options {
            trusted_ca_file: ca.path_string(),
            timeout_secs: 5,
            ..Default::default()
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        let resp = tokio::time::timeout(
            Duration::from_secs(8),
            request_inner("GET", &url, &[], None, &opts, deadline),
        )
        .await
        .expect("请求不应超时")
        .expect("无端口解析出的 IPv6 target 应能通过 IP SAN 校验并完成 TLS");
        assert_eq!(resp.status, 200);
        let (sni, head) = server.await.unwrap();
        assert_eq!(sni, None, "IP 字面量按 Go 语义不发 SNI");
        assert!(head.starts_with("GET /token HTTP/1.1\r\n"), "{head}");
        assert!(
            head.contains(&format!("\r\nHost: [::1]:{port}\r\n")),
            "{head}"
        );
    }

    /// 无端口 HTTPS 目标经 HTTP CONNECT 代理：`CONNECT [::1]:443` 之后在
    /// 隧道内做 TLS（IP SAN，不发 SNI），Host 为 `[::1]`。不需要绑定 443。
    #[tokio::test]
    async fn ipv6_https_无端口_目标_经_http_connect_代理_tls_正常() {
        use tokio::net::TcpListener;

        let (cfg, ca_pem) = ipv6_tls_server_material();
        let ca = TempPem::new("connect-no-port", &ca_pem);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = listener.local_addr().unwrap().port();
        let acceptor = tokio_rustls::TlsAcceptor::from(cfg);
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let head = read_request_head(&mut s).await;
            assert!(
                head.starts_with("CONNECT [::1]:443 HTTP/1.1\r\n"),
                "CONNECT 目标应带方括号：{head}"
            );
            assert!(head.contains("\r\nHost: [::1]:443\r\n"), "{head}");
            s.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .await
                .unwrap();
            let mut tls = acceptor
                .accept(s)
                .await
                .expect("隧道内到 [::1] 的 TLS 握手应成功");
            let sni = tls.get_ref().1.server_name().map(str::to_string);
            let inner = read_request_head(&mut tls).await;
            tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                .await
                .unwrap();
            tls.shutdown().await.ok();
            (sni, inner)
        });

        let opts = Options {
            trusted_ca_file: ca.path_string(),
            proxy_url: format!("http://127.0.0.1:{proxy_port}"),
            timeout_secs: 5,
            ..Default::default()
        };
        let resp = tokio::time::timeout(
            Duration::from_secs(8),
            get("https://[::1]/token", &[], &opts),
        )
        .await
        .expect("请求不应超时")
        .expect("HTTPS 无端口 IPv6 目标经 CONNECT 代理应成功");
        assert_eq!(resp.status, 200);
        let (sni, inner) = server.await.unwrap();
        assert_eq!(sni, None, "IP 字面量不应发 SNI");
        assert!(inner.starts_with("GET /token HTTP/1.1\r\n"), "{inner}");
        assert!(inner.contains("\r\nHost: [::1]\r\n"), "{inner}");
    }

    /// 明文 HTTP 走 IPv6 HTTP 代理：请求行是带方括号的绝对 URI，Host 带端口。
    #[tokio::test]
    async fn ipv6_http_代理_绝对_uri_与_host_带方括号() {
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("[::1]:0").await.unwrap();
        let proxy_port = listener.local_addr().unwrap().port();
        let target_port = proxy_port.wrapping_add(1);
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let head = read_request_head(&mut s).await;
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                .await
                .unwrap();
            s.shutdown().await.ok();
            head
        });

        let opts = Options {
            proxy_url: format!("http://[::1]:{proxy_port}"),
            timeout_secs: 5,
            ..Default::default()
        };
        let resp = tokio::time::timeout(
            Duration::from_secs(8),
            get(
                &format!("http://[::1]:{target_port}/api/status?x=1"),
                &[],
                &opts,
            ),
        )
        .await
        .expect("请求不应超时")
        .expect("经 IPv6 HTTP 代理的请求应成功");
        assert_eq!(resp.status, 200);
        let head = server.await.unwrap();
        let expected_line = format!("GET http://[::1]:{target_port}/api/status?x=1 HTTP/1.1\r\n");
        assert!(
            head.starts_with(&expected_line),
            "绝对 URI 应为 {expected_line:?}：{head}"
        );
        assert!(
            head.contains(&format!("\r\nHost: [::1]:{target_port}\r\n")),
            "{head}"
        );
    }

    struct HttpsProxyCapture {
        proxy_sni: Option<String>,
        target_sni: Option<String>,
        request_head: String,
    }

    /// 扮演 HTTPS 代理：与客户端完成代理 TLS，读 CONNECT、回 200，再在隧道里
    /// 作为 `[::1]` 目标完成第二次 TLS，读取内层请求。
    async fn serve_https_proxy_ipv6(
        listener: tokio::net::TcpListener,
        cfg: Arc<rustls::ServerConfig>,
        expected_target_port: u16,
    ) -> HttpsProxyCapture {
        let acceptor = tokio_rustls::TlsAcceptor::from(cfg);
        let (tcp, _) = listener.accept().await.expect("代理应收到连接");
        let mut proxy_tls = acceptor
            .accept(tcp)
            .await
            .expect("到 IPv6 代理的 TLS 握手应成功");
        let proxy_sni = proxy_tls.get_ref().1.server_name().map(str::to_string);
        let connect_head = read_request_head(&mut proxy_tls).await;
        let expected = format!("CONNECT [::1]:{expected_target_port} HTTP/1.1\r\n");
        assert!(
            connect_head.starts_with(&expected),
            "CONNECT 应为 {expected:?}：{connect_head}"
        );
        assert!(
            connect_head.contains(&format!("\r\nHost: [::1]:{expected_target_port}\r\n")),
            "代理 CONNECT 的 Host 应带方括号：{connect_head}"
        );
        proxy_tls
            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .await
            .unwrap();
        proxy_tls.flush().await.ok();

        let mut target_tls = acceptor
            .accept(proxy_tls)
            .await
            .expect("隧道内到目标的 TLS 握手应成功");
        let target_sni = target_tls.get_ref().1.server_name().map(str::to_string);
        let request_head = read_request_head(&mut target_tls).await;
        target_tls
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
            .await
            .unwrap();
        target_tls.shutdown().await.ok();
        HttpsProxyCapture {
            proxy_sni,
            target_sni,
            request_head,
        }
    }

    /// HTTPS 代理地址是 `[::1]:port`：到代理的 SNI 必须能解析（IP SAN 校验），
    /// CONNECT 目标与会话内的 Host 都带方括号。
    #[tokio::test]
    async fn ipv6_https_代理_tls_与_connect_目标都带方括号() {
        let (cfg, ca_pem) = ipv6_tls_server_material();
        let ca = TempPem::new("https-proxy", &ca_pem);
        let listener = tokio::net::TcpListener::bind("[::1]:0").await.unwrap();
        let proxy_port = listener.local_addr().unwrap().port();
        let target_port: u16 = 18443;
        let server = tokio::spawn(serve_https_proxy_ipv6(listener, cfg, target_port));

        let opts = Options {
            trusted_ca_file: ca.path_string(),
            proxy_url: format!("https://[::1]:{proxy_port}"),
            timeout_secs: 5,
            ..Default::default()
        };
        let resp = tokio::time::timeout(
            Duration::from_secs(8),
            get(&format!("https://[::1]:{target_port}/token"), &[], &opts),
        )
        .await
        .expect("请求不应超时")
        .expect("HTTPS 代理 + IPv6 目标应成功");
        assert_eq!(resp.status, 200);
        let cap = server.await.unwrap();
        assert_eq!(cap.proxy_sni, None, "代理主机是 IP 字面量，不应发 SNI");
        assert_eq!(cap.target_sni, None, "目标主机是 IP 字面量，不应发 SNI");
        assert!(
            cap.request_head.starts_with("GET /token HTTP/1.1\r\n"),
            "{}",
            cap.request_head
        );
        assert!(
            cap.request_head
                .contains(&format!("\r\nHost: [::1]:{target_port}\r\n")),
            "{}",
            cap.request_head
        );
    }

    /// 无端口 HTTPS 代理 `https://[::1]`（默认 443）：修复前 `Url::parse` 把
    /// host 留成 `[::1]`，到代理的 SNI 直接 `InvalidDnsNameError`。
    /// 环境绑不到 `[::1]:443`（被占用或需要权限）时跳过。
    #[tokio::test]
    async fn ipv6_https_代理_无端口_url_的_sni() {
        let Ok(listener) = tokio::net::TcpListener::bind("[::1]:443").await else {
            eprintln!("跳过：无法绑定 [::1]:443（被占用或需要权限）");
            return;
        };
        let (cfg, ca_pem) = ipv6_tls_server_material();
        let ca = TempPem::new("https-proxy-default", &ca_pem);
        let target_port: u16 = 18443;
        let server = tokio::spawn(serve_https_proxy_ipv6(listener, cfg, target_port));

        let opts = Options {
            trusted_ca_file: ca.path_string(),
            proxy_url: "https://[::1]".to_string(),
            timeout_secs: 5,
            ..Default::default()
        };
        let resp = tokio::time::timeout(
            Duration::from_secs(8),
            get(&format!("https://[::1]:{target_port}/token"), &[], &opts),
        )
        .await
        .expect("请求不应超时")
        .expect("无端口 HTTPS 代理 https://[::1] 的 TLS SNI 应正常");
        assert_eq!(resp.status, 200);
        let cap = server.await.unwrap();
        assert_eq!(cap.proxy_sni, None);
        assert_eq!(cap.target_sni, None);
        assert!(
            cap.request_head.starts_with("GET /token HTTP/1.1\r\n"),
            "{}",
            cap.request_head
        );
    }

    // ------------------------------------------------------------------
    // Round 24 common-http-runtime F1：httpc 的 1xx 中间响应
    // ------------------------------------------------------------------

    /// 真实 TCP 回归（审计的 103→200 JSON 探针）：`get` 必须跳过 103、返回
    /// 最终 200 与 JSON body；103 上故意塞入错误的 CL/TE，确认最终头定帧。
    #[tokio::test]
    async fn round24_get_跳过_103_返回最终_200_json() {
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let head = read_request_head(&mut s).await;
            assert!(
                head.starts_with("GET /.well-known/openid-configuration HTTP/1.1\r\n"),
                "{head}"
            );
            s.write_all(
                b"HTTP/1.1 103 Early Hints\r\n\
                  Link: </app.js>; rel=preload\r\n\
                  Content-Length: 99\r\n\
                  Transfer-Encoding: chunked\r\n\r\n\
                  HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                  Content-Length: 14\r\nConnection: close\r\n\r\n{\"jwks_uri\":1}",
            )
            .await
            .unwrap();
            s.shutdown().await.ok();
        });

        let opts = Options {
            timeout_secs: 5,
            ..Default::default()
        };
        let resp = tokio::time::timeout(
            Duration::from_secs(8),
            get(
                &format!("http://127.0.0.1:{port}/.well-known/openid-configuration"),
                &[],
                &opts,
            ),
        )
        .await
        .expect("请求不应超时")
        .expect("103 之后应返回最终 200，而不是 103");
        assert_eq!(resp.status, 200, "103 不能被当成最终状态码");
        assert_eq!(resp.body, br#"{"jwks_uri":1}"#);
        assert_eq!(resp.json().unwrap()["jwks_uri"], 1);
        server.await.unwrap();
    }

    /// 真实 TLS 回归：HTTP CONNECT 代理先回 103 Early Hints 再回 200
    /// Connection established，隧道必须照常建立、内层 HTTPS 请求成功。
    #[tokio::test]
    async fn round24_connect_代理先回_103_再回_200_时隧道仍建立() {
        use tokio::net::TcpListener;

        let (cfg, ca_pem) = tls_server_material(&["127.0.0.1"]);
        let ca = TempPem::new("connect-103", &ca_pem);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = listener.local_addr().unwrap().port();
        let target_port = proxy_port;
        let acceptor = tokio_rustls::TlsAcceptor::from(cfg);
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let connect_head = read_request_head(&mut s).await;
            assert!(
                connect_head.starts_with(&format!("CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\n")),
                "{connect_head}"
            );
            s.write_all(
                b"HTTP/1.1 103 Early Hints\r\nLink: </x>; rel=preload\r\n\r\n\
                  HTTP/1.1 200 Connection established\r\n\r\n",
            )
            .await
            .unwrap();
            s.flush().await.ok();
            let mut tls = acceptor
                .accept(s)
                .await
                .expect("CONNECT 收到最终 200 后，隧道内 TLS 握手应成功");
            let inner = read_request_head(&mut tls).await;
            tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                .await
                .unwrap();
            tls.shutdown().await.ok();
            inner
        });

        let opts = Options {
            trusted_ca_file: ca.path_string(),
            proxy_url: format!("http://127.0.0.1:{proxy_port}"),
            timeout_secs: 5,
            ..Default::default()
        };
        let resp = tokio::time::timeout(
            Duration::from_secs(8),
            get(
                &format!("https://127.0.0.1:{target_port}/token"),
                &[],
                &opts,
            ),
        )
        .await
        .expect("请求不应超时")
        .expect("CONNECT 代理的 103 之后应继续等到最终 200，并成功进入 TLS 隧道");
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"{}");
        let inner = server.await.unwrap();
        assert!(inner.starts_with("GET /token HTTP/1.1\r\n"), "{inner}");
    }

    /// `read_until_headers_end`（CONNECT 用）必须跳过 1xx、只返回最终头；
    /// 无论 1xx / 最终头如何分片到达。
    #[tokio::test]
    async fn round24_connect_头读取跳过_1xx_只返回最终头() {
        let (mut peer, srv) = tokio::io::duplex(4096);
        let mut stream: BoxStream = Box::pin(srv);
        let writer = tokio::spawn(async move {
            for chunk in [
                &b"HTTP/1.1 100 Continue\r\n\r\n"[..],
                &b"HTTP/1.1 103 Early Hints\r\nLink: </a>; rel=preload\r\n"[..],
                &b"\r\nHTTP/1.1 200 Connection established\r\nProxy-Agent: t\r\n\r\n"[..],
            ] {
                peer.write_all(chunk).await.unwrap();
                peer.flush().await.unwrap();
                tokio::task::yield_now().await;
            }
            peer
        });
        let head =
            tokio::time::timeout(Duration::from_secs(5), read_until_headers_end(&mut stream))
                .await
                .expect("不应挂起")
                .expect("应跳过 1xx 并返回最终 200 头");
        assert!(
            head.starts_with("HTTP/1.1 200 Connection established\r\n"),
            "{head}"
        );
        assert!(head.ends_with("Proxy-Agent: t"), "{head}");
        assert!(!head.contains("103") && !head.contains("100"), "{head}");
        let _keep_alive = writer.await.unwrap();
    }

    /// `read_until_headers_end` 的 1xx 份数与单头大小都有上限：恶意代理不能
    /// 无限发 1xx 或一个永不结束的超长头拖住 CONNECT；只有 1xx 就 EOF 也报错。
    #[tokio::test]
    async fn round24_connect_头读取_1xx_与头大小有上限() {
        // 1xx 份数超过 MAX_INTERIM_RESPONSES：报错而不是继续读。
        let mut raw = Vec::new();
        for _ in 0..=MAX_INTERIM_RESPONSES {
            raw.extend_from_slice(b"HTTP/1.1 103 Early Hints\r\n\r\n");
        }
        raw.extend_from_slice(b"HTTP/1.1 200 OK\r\n\r\n");
        let (mut peer, srv) = tokio::io::duplex(64 * 1024);
        let mut stream: BoxStream = Box::pin(srv);
        let writer = tokio::spawn(async move {
            let _ = peer.write_all(&raw).await;
            peer
        });
        let err = tokio::time::timeout(Duration::from_secs(5), read_until_headers_end(&mut stream))
            .await
            .expect("1xx 超限应快速报错，不能挂起")
            .expect_err("1xx 份数超限必须报错");
        assert!(err.to_string().contains("1xx"), "{err:#}");
        let _keep_alive = writer.await.unwrap();

        // 没有头结束符且超过 64 KiB：报错，不能无限读。
        let (mut peer, srv) = tokio::io::duplex(256 * 1024);
        let mut stream: BoxStream = Box::pin(srv);
        let writer = tokio::spawn(async move {
            let _ = peer.write_all(&vec![b'A'; MAX_RESPONSE_HEAD + 8]).await;
            peer
        });
        let err = tokio::time::timeout(Duration::from_secs(5), read_until_headers_end(&mut stream))
            .await
            .expect("超长头应快速报错，不能挂起")
            .expect_err("超过 64 KiB 的响应头必须报错");
        assert!(err.to_string().contains("超过"), "{err:#}");
        let _keep_alive = writer.await.unwrap();

        // 只有 103 就 EOF：报错并说明没有最终响应头。
        let (mut peer, srv) = tokio::io::duplex(4096);
        let mut stream: BoxStream = Box::pin(srv);
        let writer = tokio::spawn(async move {
            let _ = peer
                .write_all(b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n")
                .await;
            drop(peer);
        });
        let err = tokio::time::timeout(Duration::from_secs(5), read_until_headers_end(&mut stream))
            .await
            .expect("EOF 应快速返回")
            .expect_err("只有 1xx、没有最终响应头必须报错");
        assert!(err.to_string().contains("没有最终响应"), "{err:#}");
        writer.await.unwrap();
    }

    // ------------------------------------------------------------------
    // Round 27：OIDC 信任根策略（官方系统根 / trustedCaFile 单独替换）
    // ------------------------------------------------------------------
    //
    // 官方 frp 0.72.1 `pkg/auth/oidc.go`：
    // * 未配 trustedCaFile → Go 默认 transport 的**操作系统根证书库**；
    // * 配了 trustedCaFile → RootCAs **只**是该文件里的 CA（替换系统根）。
    // 修复前 OIDC 复用 httpc 的“内置 webpki 根 + 追加 trustedCaFile”：
    // 只配一个私有 CA 时 example.com 等公网证书仍被信任，且 OS 信任的私有
    // IdP 在没配 trustedCaFile 时反而不被信任。

    fn oidc_options_with_ca(ca_path: &str) -> Options {
        Options {
            trusted_ca_file: ca_path.to_string(),
            root_policy: RootStorePolicy::Oidc,
            timeout_secs: 5,
            ..Default::default()
        }
    }

    #[test]
    fn oidc_配_trusted_ca_file_时只用该文件的_ca_不混入内置根() {
        let (_cfg_a, ca_pem_a, cert_a) = tls_server_material_full(&["example.com"]);
        let (_cfg_b, ca_pem_b, _cert_b) = tls_server_material_full(&["example.com"]);
        let ca_a = TempPem::new("oidc-ca-a", &ca_pem_a);
        let ca_b = TempPem::new("oidc-ca-b", &ca_pem_b);
        let name = tls_server_name("example.com").unwrap();

        let roots = tls_root_store_with_loader(&oidc_options_with_ca(&ca_a.path_string()), || {
            panic!("OIDC 配了 trustedCaFile 时不应装载系统根")
        })
        .unwrap();
        assert_eq!(
            roots.len(),
            1,
            "OIDC + trustedCaFile 的信任库只能是该文件里的 CA（不能混入 webpki 内置根）"
        );
        assert_eq!(
            roots.len(),
            read_pem_certs(&ca_a.path_string()).unwrap().len()
        );
        let verifier = server_cert_verifier(roots).unwrap();
        verifier
            .verify_server_cert(&cert_a, &[], &name, &[], UnixTime::now())
            .expect("trustedCaFile 里的 CA 必须能验证它签发的证书");

        // 换成另一张私有 CA 文件：A 签发的证书必须被拒 —— 不能用任何内置根
        // 或系统根给它兜底（官方只信任文件里的 CA）。
        let wrong = tls_root_store_with_loader(&oidc_options_with_ca(&ca_b.path_string()), || {
            unreachable!("配了 trustedCaFile 时不应装载系统根")
        })
        .unwrap();
        assert_eq!(wrong.len(), 1);
        let wrong_verifier = server_cert_verifier(wrong).unwrap();
        assert!(
            wrong_verifier
                .verify_server_cert(&cert_a, &[], &name, &[], UnixTime::now())
                .is_err(),
            "trustedCaFile 之外的私有 CA 签发的证书必须验证失败"
        );
    }

    #[test]
    fn 默认策略仍是内置公开根追加_trusted_ca_file() {
        assert_eq!(
            Options::default().root_policy,
            RootStorePolicy::BundledThenCustom,
            "默认策略必须保持历史行为，不能影响管理 API / HTTP 插件等共享调用方"
        );
        let (_cfg, ca_pem, cert) = tls_server_material_full(&["example.com"]);
        let ca = TempPem::new("default-ca", &ca_pem);
        let opts = Options {
            trusted_ca_file: ca.path_string(),
            ..Default::default()
        };
        let roots = tls_root_store_with_loader(&opts, || {
            panic!("默认策略不读系统根，只装内置根 + 追加文件")
        })
        .unwrap();
        assert_eq!(roots.len(), webpki_roots::TLS_SERVER_ROOTS.len() + 1);
        let verifier = server_cert_verifier(roots).unwrap();
        verifier
            .verify_server_cert(
                &cert,
                &[],
                &tls_server_name("example.com").unwrap(),
                &[],
                UnixTime::now(),
            )
            .expect("默认策略仍必须追加信任 trustedCaFile");
    }

    #[test]
    fn oidc_未配_trusted_ca_file_时只用系统根不混入内置根() {
        let (_cfg, ca_pem, cert) = tls_server_material_full(&["example.com"]);
        let ca = TempPem::new("oidc-native", &ca_pem);
        let ca_ders = read_pem_certs(&ca.path_string()).unwrap();
        let opts = Options {
            root_policy: RootStorePolicy::Oidc,
            ..Default::default()
        };
        let called = std::cell::Cell::new(false);
        let roots = tls_root_store_with_loader(&opts, || {
            called.set(true);
            Ok(ca_ders.clone())
        })
        .unwrap();
        assert!(called.get(), "OIDC 无 trustedCaFile 时必须走系统根证书库");
        assert_eq!(
            roots.len(),
            1,
            "只能有系统根；不能在系统根之外再追加 webpki 内置公开根"
        );
        let verifier = server_cert_verifier(roots).unwrap();
        verifier
            .verify_server_cert(
                &cert,
                &[],
                &tls_server_name("example.com").unwrap(),
                &[],
                UnixTime::now(),
            )
            .expect("注入的系统根必须能验证它签发的证书");
    }

    #[test]
    fn oidc_系统根证书库为空或装载失败时明确报错() {
        let opts = Options {
            root_policy: RootStorePolicy::Oidc,
            ..Default::default()
        };
        let err = tls_root_store_with_loader(&opts, || Ok(Vec::new()))
            .expect_err("空系统根证书库必须失败");
        assert!(format!("{err:#}").contains("系统根"), "{err:#}");

        let err = tls_root_store_with_loader(&opts, || Err("模拟系统根装载失败".into()))
            .expect_err("系统根装载失败必须报错");
        let msg = format!("{err:#}");
        assert!(msg.contains("装载操作系统根证书失败"), "{msg}");
        assert!(msg.contains("模拟系统根装载失败"), "{msg}");

        // certs 非空但全部无法解析：add_parsable_certificates 返回 added=0。
        let err =
            tls_root_store_with_loader(&opts, || Ok(vec![CertificateDer::from(vec![0u8; 8])]))
                .expect_err("系统根里没有可用证书时必须失败");
        let msg = format!("{err:#}");
        assert!(msg.contains("没有可用证书"), "{msg}");
    }

    #[test]
    fn oidc_无效_trusted_ca_file_在构造_tls_时即报错且不回退系统根() {
        let missing =
            std::env::temp_dir().join(format!("frpx-oidc-missing-ca-{}.pem", std::process::id()));
        let opts = oidc_options_with_ca(&missing.to_string_lossy());
        let err = tls_root_store_with_loader(&opts, || {
            panic!("trustedCaFile 读不到时不能悄悄改用系统根")
        })
        .expect_err("不存在的 trustedCaFile 必须报错");
        let msg = format!("{err:#}");
        assert!(msg.contains("读取 PEM 文件"), "{msg}");

        // 只有 PRIVATE KEY 块、没有 CERTIFICATE 块的 PEM 文件。
        let bad = TempPem::new(
            "oidc-bad-ca",
            "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
        );
        let opts = oidc_options_with_ca(&bad.path_string());
        let err = tls_root_store_with_loader(&opts, || {
            unreachable!("trustedCaFile 解析失败时不能悄悄改用系统根")
        })
        .expect_err("没有 CERTIFICATE 块的 trustedCaFile 必须报错");
        let msg = format!("{err:#}");
        assert!(msg.contains("CERTIFICATE"), "{msg}");
    }

    #[test]
    fn oidc_insecure_skip_verify_不读_trusted_ca_file() {
        // 官方 `if trustedCAFile != "" && !insecureSkipVerify`：跳过校验时连
        // CA 文件都不读，所以文件不存在也必须能构造出客户端配置。
        let opts = Options {
            insecure_skip_verify: true,
            trusted_ca_file: "文件不存在-但-insecure-时不读.pem".into(),
            root_policy: RootStorePolicy::Oidc,
            ..Default::default()
        };
        client_tls_config_with_loader(&opts, || panic!("insecureSkipVerify 时不应读系统根"))
            .expect("insecureSkipVerify 必须优先于 trustedCaFile 读取");
    }

    // ------------------------------------------------------------------
    // Round 28：Windows 系统根证书库需合并 CurrentUser ROOT 与 LocalMachine ROOT
    // ------------------------------------------------------------------
    //
    // `rustls-native-certs 0.8.5` 的 Windows 实现只读 CurrentUser ROOT；只装在
    // LocalMachine ROOT 的企业 / 私有 CA 会被漏掉。下面覆盖环境变量覆盖条件、
    // 双库合并去重、部分失败尽力而为，以及装载结果的解析行为。

    #[test]
    fn ssl_cert_env_override_判定与_rustls_native_certs_一致() {
        use std::ffi::OsString;
        use std::path::Path;

        assert!(!native_cert_env_override_from(None, None));
        // SSL_CERT_FILE 只要存在（包括空串）就是覆盖，与 rustls-native-certs 相同。
        assert!(native_cert_env_override_from(Some(OsString::new()), None));
        assert!(native_cert_env_override_from(
            Some(OsString::from("ca.pem")),
            None
        ));
        // SSL_CERT_DIR 只有空条目不算覆盖，有任一非空目录才算覆盖。
        assert!(!native_cert_env_override_from(None, Some(OsString::new())));
        let dirs = std::env::join_paths([Path::new("ca-dir")]).unwrap();
        assert!(native_cert_env_override_from(None, Some(dirs)));
        let empty_then_dir = std::env::join_paths([Path::new(""), Path::new("ca-dir")]).unwrap();
        assert!(native_cert_env_override_from(None, Some(empty_then_dir)));
    }

    #[test]
    fn 系统根证书按_der_去重并保留首次出现顺序() {
        let a = CertificateDer::from(vec![1, 2, 3]);
        let b = CertificateDer::from(vec![4]);
        let c = CertificateDer::from(vec![5, 6, 7]);
        assert_eq!(
            dedupe_root_certs([a.clone(), b.clone(), a.clone(), c.clone(), b.clone()]),
            vec![a, b, c]
        );
    }

    #[test]
    fn windows_根证书合并当前用户与本地计算机并去重() {
        let cu_only = CertificateDer::from(vec![1, 2, 3]);
        let shared = CertificateDer::from(vec![4, 5]);
        let lm_only = CertificateDer::from(vec![6]);

        let merged = merge_windows_root_store_results(
            Ok(vec![cu_only.clone(), shared.clone(), shared.clone()]),
            Ok(vec![shared.clone(), lm_only.clone()]),
        )
        .unwrap();
        assert_eq!(merged, vec![cu_only.clone(), shared, lm_only.clone()]);

        // 一边打不开而另一边有证书：尽力而为，继续使用能读到的根。
        let one_sided = merge_windows_root_store_results(
            Err("模拟 CurrentUser 打开失败".into()),
            Ok(vec![lm_only.clone()]),
        )
        .unwrap();
        assert_eq!(one_sided, vec![lm_only]);

        // 两边都失败：错误必须带出两个库及各自原因。
        let err = merge_windows_root_store_results(
            Err("CurrentUser 打开失败".into()),
            Err("LocalMachine 打开失败".into()),
        )
        .unwrap_err();
        assert!(err.contains("CurrentUser ROOT"), "{err}");
        assert!(err.contains("LocalMachine ROOT"), "{err}");
        assert!(err.contains("CurrentUser 打开失败"), "{err}");
        assert!(err.contains("LocalMachine 打开失败"), "{err}");

        let empty = merge_windows_root_store_results(Ok(Vec::new()), Ok(Vec::new())).unwrap_err();
        assert!(empty.contains("均为空"), "{empty}");
    }

    #[test]
    fn oidc_系统根装载去重并忽略无法解析的证书() {
        let (_cfg, ca_pem, cert) = tls_server_material_full(&["example.com"]);
        let ca = TempPem::new("oidc-native-dedupe", &ca_pem);
        let mut injected = read_pem_certs(&ca.path_string()).unwrap();
        let valid = injected[0].clone();
        injected.extend([valid.clone(), valid, CertificateDer::from(vec![0u8; 8])]);

        let opts = Options {
            root_policy: RootStorePolicy::Oidc,
            ..Default::default()
        };
        let roots = tls_root_store_with_loader(&opts, || Ok(injected)).unwrap();
        assert_eq!(
            roots.len(),
            1,
            "重复的根证书只能保留一张，无法解析的证书应被忽略"
        );
        let verifier = server_cert_verifier(roots).unwrap();
        verifier
            .verify_server_cert(
                &cert,
                &[],
                &tls_server_name("example.com").unwrap(),
                &[],
                UnixTime::now(),
            )
            .expect("去重 / 解析后仍必须能验证该 CA 签发的证书");
    }

    #[cfg(windows)]
    #[test]
    fn windows_根加载器只读合并两个_root_并包含公开根() {
        if native_cert_env_override() {
            eprintln!("SSL_CERT_FILE / SSL_CERT_DIR 覆盖系统根，跳过实机 Windows 证书库检查");
            return;
        }
        let loaded = load_native_root_certs().expect("Windows 系统根证书库不应为空");
        let current_user = load_windows_root_store(false).expect("CurrentUser ROOT 应可只读打开");
        let local_machine = load_windows_root_store(true).expect("LocalMachine ROOT 应可只读打开");
        assert!(!local_machine.is_empty(), "LocalMachine ROOT 应包含根证书");
        if current_user.is_empty() {
            // 全新用户配置下 CurrentUser ROOT 可能尚未同步任何根；这不影响合并逻辑。
            eprintln!("CurrentUser ROOT 为空（新用户配置可能尚未同步），只检查 LocalMachine ROOT");
        }

        // 加载结果必须与两个 ROOT 合并去重后的集合完全一致；任一侧被漏掉都会失败。
        let expected = dedupe_root_certs(current_user.into_iter().chain(local_machine));
        assert_eq!(
            loaded, expected,
            "应合并 CurrentUser ROOT 与 LocalMachine ROOT 并按 DER 去重"
        );
        let unique: HashSet<_> = loaded.iter().collect();
        assert_eq!(unique.len(), loaded.len(), "加载器结果不应有重复 DER");

        // 正常 Windows 的 ROOT 存储都装有公开根。先确认加载结果都能被 rustls 解析成
        // TrustAnchor（其 SPKI 表示与 webpki-roots 的 TrustAnchor 一致），再拿 SPKI
        // 与 Mozilla 公开根集合比对，确认读到的是真正的系统公开根，而不是空库或仅私有根。
        let mut parsed = rustls::RootCertStore::empty();
        let (added, ignored) = parsed.add_parsable_certificates(loaded.clone());
        assert_eq!(added, loaded.len(), "Windows 系统根都应能被 rustls 解析");
        assert_eq!(ignored, 0, "Windows 系统根里不应有无法解析的证书");
        let loaded_spkis: HashSet<Vec<u8>> = parsed
            .roots
            .iter()
            .map(|anchor| anchor.subject_public_key_info.as_ref().to_vec())
            .collect();
        let public_matches = webpki_roots::TLS_SERVER_ROOTS
            .iter()
            .filter(|anchor| loaded_spkis.contains(anchor.subject_public_key_info.as_ref()))
            .count();
        assert!(
            public_matches > 0,
            "Windows ROOT 应至少包含一张 Mozilla 公开根（实际 {} 张）",
            loaded.len()
        );
    }
}
