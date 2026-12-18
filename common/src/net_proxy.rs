//! 出站代理：通过 HTTP CONNECT 或 SOCKS5 连到对端（官方 frp 的 `transport.proxyURL`）。
//!
//! # 官方语义
//!
//! `proxyURL` 支持三种 scheme（`libnet.ParseProxyURL`）：
//! * `http://[user:pass@]host:port` —— HTTP CONNECT 隧道；
//! * `https://...` —— 先与代理做 TLS，再 CONNECT；
//! * `socks5://[user:pass@]host:port` —— SOCKS5（用户名/密码认证）。
//!
//! 它作用于**客户端连服务端**的方向（控制连接与工作连接都走它），
//! 也作用于 OIDC 拉 JWKS（那边 `httpc` 已实现）。
//!
//! # 为什么不复用 `httpc`
//!
//! `httpc::connect_via_proxy` 是私有的、且只为 HTTP(S) 服务；而这里需要
//! 一个**通用的"给我一条到 host:port 的字节流"**入口，还要支持 SOCKS5。
//! 两者关注点不同（一个是"发 HTTP 请求"，一个是"建立裸隧道"），
//! 混在一起会让 `httpc` 越来越难读。所以单独一个模块。
//!
//! # 安全约束
//!
//! * 只接受 `http` / `https` / `socks5` / `socks5h` 四种 scheme，
//!   其它一律报错（不"猜"）；
//! * `https` 代理走 rustls，**校验证书**（代理是用户自己的基础设施，
//!   没有"自签"的普遍需求；要自签请用 http 代理或换证书）；
//! * 认证信息只从 URL 的 userinfo 读，**不进日志**（日志里只打 host:port）。

use std::net::SocketAddr;

use anyhow::{anyhow, bail, Context, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use tokio::task::JoinSet;
use tokio::time::Instant;
use tracing::warn;

use crate::frp::stream::BoxStream;

/// 代理侧 TCP 建连的附加选项。
///
/// `connectServerLocalIP` 与 `dialServerKeepalive` 是官方 `libnet` 的
/// `WithLocalAddr` / `WithKeepAlive`：它们约束的是 **frpc 连到 proxy 的那条
/// TCP**，不是隧道目标（目标仍由代理解析）。`0` / `None` 保持旧的默认行为。
#[derive(Debug, Clone, Copy, Default)]
pub struct TcpDialConfig {
    /// 绑定本地出口地址；`None` 表示交给系统选源地址。
    pub local_bind: Option<SocketAddr>,
    /// 建连后开启 SO_KEEPALIVE 的空闲秒数；`0` 表示不显式开启。
    pub keepalive_secs: u64,
}

/// 通过 `proxy_url` 建立一条到 `host:port` 的隧道。
///
/// `proxy_url` 为空时**直连**（不经过任何代理），行为与之前完全一致。
///
/// `dns_server` 是 frpc 的 `dnsServer`：解析 `proxyURL` 的主机名与直连目标
/// 主机名时都走它（空 = 系统 resolver）。代理隧道内的目标域名仍交给代理解析
/// （socks5h 语义，与官方一致）。
pub async fn connect(
    proxy_url: &str,
    host: &str,
    port: u16,
    tls_to_target: Option<&str>,
    dns_server: &str,
) -> Result<BoxStream> {
    connect_with_deadline(proxy_url, host, port, tls_to_target, dns_server, None).await
}

/// 同 [`connect`]，但整次代理建连（DNS + TCP + TLS + CONNECT/SOCKS 握手）
/// 受 `deadline` 的剩余预算约束；多地址拨号同样把 `deadline` 交给
/// Happy Eyeballs，避免黑洞首地址吃光预算。`None` = 不设整组超时。
pub async fn connect_with_deadline(
    proxy_url: &str,
    host: &str,
    port: u16,
    _tls_to_target: Option<&str>,
    dns_server: &str,
    deadline: Option<Instant>,
) -> Result<BoxStream> {
    connect_with_deadline_and_tcp_options(
        proxy_url,
        host,
        port,
        _tls_to_target,
        dns_server,
        deadline,
        TcpDialConfig::default(),
    )
    .await
}

/// 同 [`connect_with_deadline`]，并把 `connectServerLocalIP` /
/// `dialServerKeepalive` 应用到**代理侧**的 TCP 拨号。
///
/// 目标 `host` 只作为 CONNECT / SOCKS5 的目标字符串原样交给代理解析；
/// 客户端本地只解析 `proxyURL` 的主机名（以及空 `proxyURL` 时的直连目标）。
pub async fn connect_with_deadline_and_tcp_options(
    proxy_url: &str,
    host: &str,
    port: u16,
    _tls_to_target: Option<&str>,
    dns_server: &str,
    deadline: Option<Instant>,
    tcp: TcpDialConfig,
) -> Result<BoxStream> {
    let fut = connect_inner(proxy_url, host, port, dns_server, deadline, tcp);
    match deadline {
        Some(at) => match tokio::time::timeout_at(at, fut).await {
            Ok(r) => r,
            Err(_) => Err(anyhow!("经代理连接 {host}:{port} 超时：剩余预算已用完")),
        },
        None => fut.await,
    }
}

async fn connect_inner(
    proxy_url: &str,
    host: &str,
    port: u16,
    dns_server: &str,
    deadline: Option<Instant>,
    tcp: TcpDialConfig,
) -> Result<BoxStream> {
    if proxy_url.trim().is_empty() {
        let stream = connect_target(host, port, dns_server, deadline, "连接", tcp).await?;
        return Ok(Box::pin(stream));
    }

    let (scheme, rest) = proxy_url
        .split_once("://")
        .ok_or_else(|| anyhow!("proxyURL 缺少 scheme（应形如 http://host:port）：{proxy_url}"))?;
    let scheme = scheme.to_ascii_lowercase();

    // 拆 userinfo 与 host:port。userinfo 按 URL 语义做百分号解码（先按冒号
    // 拆用户名/密码再分别解码，编码过的冒号不会被误当成分隔符）。
    let (userinfo, hostport) = match rest.rsplit_once('@') {
        Some((u, h)) => (Some(decode_userinfo(u)), h),
        None => (None, rest),
    };
    let hostport = hostport.trim_end_matches('/');
    let (phost, pport) = split_host_port(hostport, &scheme)?;

    match scheme.as_str() {
        "http" | "https" => {
            let raw =
                connect_target(&phost, pport, dns_server, deadline, "连接代理", tcp).await?;
            let mut stream: BoxStream = Box::pin(raw);
            if scheme == "https" {
                let name = crate::httpc::tls_server_name(&phost)
                    .map_err(|e| anyhow!("无效的代理主机名 {phost}：{e:?}"))?;
                // 官方 `libnet.ParseProxyURL` 对 https 代理用 Go 默认
                // `tls.Config{}`（校验系统根）；不能用跳过校验的 frp
                // 控制通道 client_config()。
                let cfg = crate::frp::tls::client_config_verifying_official(
                    "", "", "", "", true,
                )
                .context("构造 TLS 配置失败（https 代理）")?;
                stream = Box::pin(
                    tokio_rustls::TlsConnector::from(cfg)
                        .connect(name, stream)
                        .await
                        .context("与 https 代理的 TLS 握手失败")?,
                );
            }
            http_connect(stream, &phost, pport, userinfo.as_ref(), host, port).await
        }
        "socks5" | "socks5h" => {
            let stream = connect_target(
                &phost,
                pport,
                dns_server,
                deadline,
                "连接 SOCKS5 代理",
                tcp,
            )
            .await?;
            let boxed: BoxStream = Box::pin(stream);
            socks5_connect(boxed, userinfo.as_ref(), host, port).await
        }
        other => bail!(
            "proxyURL 的 scheme [{other}] 不支持；支持 http / https / socks5 / socks5h（{proxy_url}）"
        ),
    }
}

/// 解析并连接一个 `host:port`：`dnsServer` 感知的全答案 + 错峰 Happy Eyeballs。
///
/// `label` 只用于错误信息（例如“连接代理”）。
async fn connect_target(
    host: &str,
    port: u16,
    dns_server: &str,
    deadline: Option<Instant>,
    label: &str,
    tcp: TcpDialConfig,
) -> Result<TcpStream> {
    let target = host_port(host, port);
    let mut addrs = crate::dns::resolve_all_with(dns_server, &target)
        .await
        .with_context(|| format!("{label}：解析 {target} 失败"))?;
    if addrs.is_empty() {
        bail!("{label}：解析 {target} 没有返回任何地址");
    }
    if let Some(local) = tcp.local_bind {
        // 与 `dial_server` 一致：源地址族必须和候选目标同族。混合 A/AAAA
        // 里只保留同族地址，避免把 v4 本地地址 bind 到 v6 socket 上。
        addrs.retain(|addr| addr.is_ipv4() == local.is_ipv4());
        if addrs.is_empty() {
            bail!("{label}：connectServerLocalIP {local} 与 {target} 的解析地址协议族不一致");
        }
    }
    let stream = match tcp.local_bind {
        Some(local) => connect_happy_eyeballs_bound(&addrs, local, deadline)
            .await
            .with_context(|| {
                format!("{label} {target} 失败（全部解析地址均不可达或超出剩余预算）")
            })?,
        None => crate::httpc::connect_happy_eyeballs(&addrs, deadline)
            .await
            .with_context(|| {
                format!("{label} {target} 失败（全部解析地址均不可达或超出剩余预算）")
            })?,
    };
    let _ = stream.set_nodelay(true);
    if tcp.keepalive_secs > 0 {
        if let Err(e) = crate::util::set_tcp_keepalive(&stream, tcp.keepalive_secs) {
            warn!(
                "设置 TCP keepalive 失败（dialServerKeepalive = {} 秒）：{e}",
                tcp.keepalive_secs
            );
        }
    }
    Ok(stream)
}

/// 绑定指定本地地址的 Happy Eyeballs 拨号，语义与
/// [`crate::httpc::connect_happy_eyeballs`] 一致（按 `HAPPY_EYEBALLS_STAGGER`
/// 错峰，整组共享 `deadline`，任一成功即返回）。
async fn connect_happy_eyeballs_bound(
    addrs: &[SocketAddr],
    local: SocketAddr,
    deadline: Option<Instant>,
) -> Result<TcpStream> {
    let total = addrs.len();
    let mut tasks: JoinSet<(SocketAddr, Result<TcpStream>)> = JoinSet::new();
    let start = Instant::now();
    let mut next = 0usize;
    let mut next_start = start;
    let mut last_err: Option<(SocketAddr, anyhow::Error)> = None;

    loop {
        if next < total && Instant::now() >= next_start {
            let addr = addrs[next];
            next += 1;
            tasks.spawn(async move {
                let result = dial_bound(addr, local).await;
                (addr, result)
            });
            next_start = start + crate::httpc::HAPPY_EYEBALLS_STAGGER * (next as u32);
            continue;
        }
        if tasks.is_empty() && next >= total {
            break;
        }

        let has_next = next < total;
        let stagger_until = next_start;
        let stagger = async move {
            if has_next {
                tokio::time::sleep_until(stagger_until).await;
            } else {
                std::future::pending::<()>().await;
            }
        };
        let timeout = async {
            match deadline {
                Some(at) => tokio::time::sleep_until(at).await,
                None => std::future::pending::<()>().await,
            }
        };
        tokio::pin!(stagger);
        tokio::pin!(timeout);
        tokio::select! {
            biased;
            joined = tasks.join_next(), if !tasks.is_empty() => {
                match joined {
                    Some(Ok((_addr, Ok(stream)))) => return Ok(stream),
                    Some(Ok((addr, Err(e)))) => {
                        last_err = Some((addr, e));
                        if next < total {
                            next_start = Instant::now();
                        }
                    }
                    Some(Err(e)) => {
                        last_err = Some((local, anyhow!("拨号任务异常结束：{e}")));
                    }
                    None => {}
                }
            }
            _ = &mut stagger, if has_next => {}
            _ = &mut timeout, if deadline.is_some() => {
                return Err(anyhow!(
                    "建连超时：已尝试 {next}/{total} 个地址，剩余预算已用完"
                ));
            }
        }
    }

    match last_err {
        Some((addr, e)) => Err(e).with_context(|| {
            format!("连接 {addr} 失败（已尝试全部 {total} 个绑定本地地址 {local} 的候选）")
        }),
        None => Err(anyhow!("没有可用地址完成建连")),
    }
}

async fn dial_bound(addr: SocketAddr, local: SocketAddr) -> Result<TcpStream> {
    let socket = if addr.is_ipv4() {
        TcpSocket::new_v4()
    } else {
        TcpSocket::new_v6()
    }
    .context("创建 TCP socket 失败")?;
    socket
        .bind(local)
        .with_context(|| format!("绑定本地地址 {local} 失败"))?;
    socket.connect(addr).await.map_err(anyhow::Error::from)
}

/// 把 `host` + `port` 拼成可交给 resolver 的字符串（IPv6 需加方括号）。
fn host_port(host: &str, port: u16) -> String {
    let host = normalize_target_host(host);
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// 目标主机规范化：调用方可能把 IPv6 写成 `[::1]`（例如 `serverAddr`），
/// 方括号里的 `%25` 按 RFC 6874 还原成 `%`；裸 `%12` 保持原样。
fn normalize_target_host(host: &str) -> String {
    let host = host.trim();
    match host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        Some(h) => crate::httpc::decode_url_ipv6_zone(h),
        None => host.to_string(),
    }
}

/// 把 URL 的 userinfo 拆成并解码 `(用户名, 密码)`。
///
/// 与 Go `url.Parse` 的语义一致：`%XX` 在拆出用户名/密码之后各自解码，
/// 因此密码里的 `%3A` 变回 `:` 不会影响分隔，用户名里的 `%3A` 也能保留。
fn decode_userinfo(userinfo: &str) -> (String, String) {
    let (user, pass) = match userinfo.split_once(':') {
        Some((u, p)) => (u, p),
        None => (userinfo, ""),
    };
    (
        crate::httpc::percent_decode(user),
        crate::httpc::percent_decode(pass),
    )
}

/// 拆 `host:port`，缺 port 时按 scheme 给默认值。
fn split_host_port(hostport: &str, scheme: &str) -> Result<(String, u16)> {
    // IPv6 字面量：[::1]:8080
    if let Some(rest) = hostport.strip_prefix('[') {
        if let Some((h, tail)) = rest.split_once(']') {
            let p = match tail {
                "" => default_port(scheme),
                _ => {
                    let p = tail
                        .strip_prefix(':')
                        .ok_or_else(|| anyhow!("代理地址 `]` 之后只能是 `:port`：{hostport}"))?;
                    if p.is_empty() {
                        default_port(scheme)
                    } else {
                        p.parse().context("代理端口不是数字")?
                    }
                }
            };
            let host = crate::httpc::decode_url_ipv6_zone(h);
            if host.is_empty() {
                bail!("代理地址里没有主机名：{hostport}");
            }
            return Ok((host, p));
        }
        bail!("代理地址的 IPv6 字面量没有闭合的 `]`：{hostport}");
    }
    match hostport.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() => {
            Ok((h.to_string(), p.parse().context("代理端口不是数字")?))
        }
        Some((h, _)) => Ok((h.to_string(), default_port(scheme))),
        None => Ok((hostport.to_string(), default_port(scheme))),
    }
}

fn default_port(scheme: &str) -> u16 {
    match scheme {
        "https" => 443,
        "socks5" | "socks5h" => 1080,
        _ => 8080,
    }
}

/// 在已连上代理的流上发 `CONNECT`，把隧道交给调用方。
async fn http_connect(
    mut stream: BoxStream,
    phost: &str,
    pport: u16,
    userinfo: Option<&(String, String)>,
    host: &str,
    port: u16,
) -> Result<BoxStream> {
    let target = crate::httpc::authority_host_port(host, port);
    let mut req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");
    if let Some((user, pass)) = userinfo {
        // Basic 认证：base64(user:pass)。这里只编码、不校验 —— 校验是代理的事。
        use base64::Engine as _;
        let cred =
            base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}").as_bytes());
        req.push_str(&format!("Proxy-Authorization: Basic {cred}\r\n"));
    }
    req.push_str("\r\n");

    stream
        .write_all(req.as_bytes())
        .await
        .with_context(|| format!("向代理 {phost}:{pport} 发送 CONNECT 失败"))?;
    stream.flush().await.ok();

    // 读到头结束
    let mut buf = Vec::new();
    let mut one = [0u8; 1024];
    loop {
        let n = stream
            .read(&mut one)
            .await
            .context("读代理 CONNECT 响应失败")?;
        if n == 0 {
            bail!("代理 {phost}:{pport} 在返回 CONNECT 响应前就关闭了连接");
        }
        buf.extend_from_slice(&one[..n]);
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..pos]).to_string();
            let status = head
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|c| c.parse::<u16>().ok())
                .unwrap_or(0);
            if !(200..300).contains(&status) {
                bail!(
                    "代理 {phost}:{pport} 拒绝 CONNECT {target}（HTTP {status}）：{}",
                    head.lines().next().unwrap_or("")
                );
            }
            // CONNECT 之后是裸字节；头之后可能已经带了隧道数据，塞回去
            let leftover = buf[pos + 4..].to_vec();
            if leftover.is_empty() {
                return Ok(stream);
            }
            return Ok(Box::pin(crate::frp::stream::PrefixedStream::new(
                leftover, stream,
            )));
        }
        if buf.len() > 64 * 1024 {
            bail!("代理 {phost}:{pport} 的 CONNECT 响应头超过 64 KiB");
        }
    }
}

/// SOCKS5（RFC 1928 + RFC 1929 用户名/密码认证）。
async fn socks5_connect(
    mut stream: BoxStream,
    userinfo: Option<&(String, String)>,
    host: &str,
    port: u16,
) -> Result<BoxStream> {
    let (user, pass) = match userinfo {
        Some((u, p)) => (Some(u.as_str()), Some(p.as_str())),
        None => (None, None),
    };

    // ① 打招呼：支持 无认证(0x00) 与 用户名密码(0x02)
    let methods: &[u8] = if user.is_some() {
        &[0x00, 0x02]
    } else {
        &[0x00]
    };
    let mut hello = vec![0x05u8, methods.len() as u8];
    hello.extend_from_slice(methods);
    stream.write_all(&hello).await.context("SOCKS5 问候失败")?;

    let mut rep = [0u8; 2];
    stream
        .read_exact(&mut rep)
        .await
        .context("读 SOCKS5 问候响应失败")?;
    if rep[0] != 0x05 {
        bail!("对端不是 SOCKS5（版本字节 {:#x}）", rep[0]);
    }
    match rep[1] {
        0x00 => {} // 无需认证
        0x02 => {
            let u = user.ok_or_else(|| anyhow!("SOCKS5 代理要求用户名密码，但 proxyURL 里没写"))?;
            let p = pass.unwrap_or_default();
            let mut auth = vec![0x01u8, u.len() as u8];
            auth.extend_from_slice(u.as_bytes());
            auth.push(p.len() as u8);
            auth.extend_from_slice(p.as_bytes());
            stream
                .write_all(&auth)
                .await
                .context("SOCKS5 认证发送失败")?;
            let mut ar = [0u8; 2];
            stream
                .read_exact(&mut ar)
                .await
                .context("读 SOCKS5 认证响应失败")?;
            if ar[1] != 0x00 {
                bail!("SOCKS5 用户名密码认证被拒绝");
            }
        }
        0xFF => bail!("SOCKS5 代理不接受我们的任何认证方式"),
        m => bail!("SOCKS5 代理选了未支持的方法 {m:#x}"),
    }

    // ② CONNECT 请求
    let req = socks5_connect_request(host, port)?;
    stream
        .write_all(&req)
        .await
        .context("SOCKS5 CONNECT 发送失败")?;

    // ③ 读回复：VER REP RSV ATYP + 地址 + 端口
    let mut head = [0u8; 4];
    stream
        .read_exact(&mut head)
        .await
        .context("读 SOCKS5 CONNECT 响应失败")?;
    if head[0] != 0x05 {
        bail!("SOCKS5 响应版本不对（{:#x}）", head[0]);
    }
    if head[1] != 0x00 {
        bail!("SOCKS5 CONNECT 被拒绝：{}", socks5_err(head[1]));
    }
    // 按 ATYP 长度把剩余地址读掉
    let rest_len = match head[3] {
        0x01 => 4 + 2,
        0x04 => 16 + 2,
        0x03 => {
            let mut l = [0u8; 1];
            stream
                .read_exact(&mut l)
                .await
                .context("读 SOCKS5 域名长度失败")?;
            l[0] as usize + 2
        }
        a => bail!("SOCKS5 返回了未知地址类型 {a:#x}"),
    };
    let mut rest = vec![0u8; rest_len];
    stream
        .read_exact(&mut rest)
        .await
        .context("读 SOCKS5 绑定地址失败")?;

    Ok(stream)
}

/// SOCKS5 CONNECT 的地址部分（ATYP + ADDR + PORT）。
///
/// 带 `%zone` 的 IPv6 字面量按 IP 发 `ATYP=0x04`：zone 是本地接口概念，
/// SOCKS5 报文里没有它；不剥掉会因 `IpAddr` 解析失败而被错当成域名。
fn socks5_connect_request(host: &str, port: u16) -> Result<Vec<u8>> {
    let host = normalize_target_host(host);
    let mut req = vec![0x05u8, 0x01, 0x00];
    let ip: Option<std::net::IpAddr> = host.parse().ok().or_else(|| {
        let (addr, _zone) = host.split_once('%')?;
        addr.parse().ok()
    });
    match ip {
        Some(std::net::IpAddr::V4(v4)) => {
            req.push(0x01);
            req.extend_from_slice(&v4.octets());
        }
        Some(std::net::IpAddr::V6(v6)) => {
            req.push(0x04);
            req.extend_from_slice(&v6.octets());
        }
        None => {
            // 域名交给代理解析（socks5h 语义；socks5 下 Go 也是这么做的）
            if host.len() > 255 {
                bail!("SOCKS5 目标主机名过长（{} 字节）", host.len());
            }
            req.push(0x03);
            req.push(host.len() as u8);
            req.extend_from_slice(host.as_bytes());
        }
    }
    req.extend_from_slice(&port.to_be_bytes());
    Ok(req)
}

fn socks5_err(code: u8) -> &'static str {
    match code {
        0x01 => "通用失败",
        0x02 => "规则不允许（代理不放行该目标）",
        0x03 => "网络不可达",
        0x04 => "主机不可达",
        0x05 => "连接被拒绝",
        0x06 => "TTL 过期",
        0x07 => "不支持的命令",
        0x08 => "不支持的地址类型",
        _ => "未知错误",
    }
}

fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn 拆_host_port_各种写法() {
        assert_eq!(
            split_host_port("1.2.3.4:8080", "http").unwrap(),
            ("1.2.3.4".into(), 8080)
        );
        assert_eq!(
            split_host_port("proxy.lan", "http").unwrap(),
            ("proxy.lan".into(), 8080)
        );
        assert_eq!(
            split_host_port("proxy.lan", "https").unwrap(),
            ("proxy.lan".into(), 443)
        );
        assert_eq!(
            split_host_port("proxy.lan", "socks5").unwrap(),
            ("proxy.lan".into(), 1080)
        );
        assert_eq!(
            split_host_port("[::1]:9050", "socks5").unwrap(),
            ("::1".into(), 9050)
        );
        assert_eq!(
            split_host_port("[::1]", "https").unwrap(),
            ("::1".into(), 443)
        );
        assert_eq!(
            split_host_port("[::1]:", "https").unwrap(),
            ("::1".into(), 443)
        );
        // RFC 6874 zone：`%25` 还原成内部拨号用的 `%`；原始 `%12` 不变。
        assert_eq!(
            split_host_port("[::1%25eth0]:9050", "socks5").unwrap(),
            ("::1%eth0".into(), 9050)
        );
        assert_eq!(
            split_host_port("[fe80::1%12]:1080", "socks5").unwrap(),
            ("fe80::1%12".into(), 1080)
        );
        assert_eq!(
            split_host_port("1.2.3.4:", "http").unwrap(),
            ("1.2.3.4".into(), 8080)
        );
        assert!(split_host_port("proxy:abc", "http").is_err());
        assert!(split_host_port("[::1]junk", "http").is_err());
        assert!(split_host_port("[]:80", "http").is_err());
    }

    /// 空 proxy_url ⇒ 直连（不走代理）。用本机一个必然拒绝的端口验证
    /// "确实尝试了直连"，而不是悄悄走了别的路径。
    #[tokio::test]
    async fn 空代理地址是直连() {
        // 连一个几乎不可能有人监听的端口：期望拿到连接错误，
        // 而不是"proxyURL 解析失败"之类的错误。
        let msg = match connect("", "127.0.0.1", 1, None, "").await {
            Ok(_) => panic!("连 127.0.0.1:1 不该成功"),
            Err(e) => format!("{e:#}"),
        };
        assert!(!msg.contains("scheme"), "空地址不该走到代理解析分支：{msg}");
    }

    /// 不支持的 scheme 必须明确报错，不能猜。
    #[tokio::test]
    async fn 不支持的_scheme_报错() {
        let msg = match connect("ftp://1.2.3.4:21", "example.com", 80, None, "").await {
            Ok(_) => panic!("不支持的 scheme 不该成功"),
            Err(e) => format!("{e:#}"),
        };
        assert!(msg.contains("不支持"), "要说清不支持：{msg}");
        assert!(msg.contains("ftp"), "要回显用户写的 scheme：{msg}");
    }

    /// URL userinfo 的 `%XX` 要按语义解码（与 Go `url.Parse` 一致），
    /// 但也不能把编码过的 `:` 误当用户名/密码分隔符。
    #[test]
    fn userinfo_按_url_语义百分号解码() {
        assert_eq!(
            decode_userinfo("user:pass"),
            ("user".to_string(), "pass".to_string())
        );
        assert_eq!(
            decode_userinfo("u%40example.com:p%3Ass%2Fword"),
            ("u@example.com".to_string(), "p:ss/word".to_string())
        );
        assert_eq!(
            decode_userinfo("user%3Aname:pass"),
            ("user:name".to_string(), "pass".to_string()),
            "用户名里编码的冒号不能被当成分隔符"
        );
        assert_eq!(decode_userinfo("user"), ("user".to_string(), String::new()));
    }

    /// SOCKS5 用户名密码认证（RFC 1929）要走 URL 解码后的 userinfo：
    /// `u%40x:p%3Ass` 必须认证成 `u@x` / `p:ss`。
    #[tokio::test]
    async fn socks5_用户名密码按_url_解码后认证() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            // ① 问候：客户端应同时提供 无认证 / 用户名密码 两种方法。
            let mut hello = [0u8; 2];
            s.read_exact(&mut hello).await.unwrap();
            let mut methods = vec![0u8; hello[1] as usize];
            s.read_exact(&mut methods).await.unwrap();
            assert!(methods.contains(&0x02), "应提供用户名密码认证：{methods:?}");
            s.write_all(&[0x05, 0x02]).await.unwrap();

            // ② RFC 1929：VER ULEN USER PLEN PASS
            let mut ver_ulen = [0u8; 2];
            s.read_exact(&mut ver_ulen).await.unwrap();
            assert_eq!(ver_ulen[0], 0x01);
            let mut user = vec![0u8; ver_ulen[1] as usize];
            s.read_exact(&mut user).await.unwrap();
            let mut plen = [0u8; 1];
            s.read_exact(&mut plen).await.unwrap();
            let mut pass = vec![0u8; plen[0] as usize];
            s.read_exact(&mut pass).await.unwrap();
            s.write_all(&[0x01, 0x00]).await.unwrap();

            // ③ CONNECT：跳过 ATYP + 地址 + 端口。
            let mut head = [0u8; 4];
            s.read_exact(&mut head).await.unwrap();
            assert_eq!((head[0], head[1]), (0x05, 0x01));
            let skip = match head[3] {
                0x01 => 4 + 2,
                0x04 => 16 + 2,
                0x03 => {
                    let mut len = [0u8; 1];
                    s.read_exact(&mut len).await.unwrap();
                    len[0] as usize + 2
                }
                other => panic!("未知 ATYP {other:#x}"),
            };
            let mut rest = vec![0u8; skip];
            s.read_exact(&mut rest).await.unwrap();
            s.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                .await
                .unwrap();
            // 隧道已建立：回两个字节给调用方确认拿到的是同一条流。
            s.write_all(b"ok").await.unwrap();
            (
                String::from_utf8_lossy(&user).to_string(),
                String::from_utf8_lossy(&pass).to_string(),
            )
        });

        let proxy = format!("socks5://u%40x:p%3Ass@127.0.0.1:{}", addr.port());
        let mut stream = connect(&proxy, "example.com", 80, None, "")
            .await
            .expect("SOCKS5 认证 + CONNECT 应成功");
        let mut got = [0u8; 2];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"ok", "CONNECT 后应拿到隧道里的数据");
        let (user, pass) = server.await.unwrap();
        assert_eq!(user, "u@x", "用户名应做 URL 解码");
        assert_eq!(pass, "p:ss", "密码应做 URL 解码");
    }

    /// SOCKS5 错误码要翻成人话。
    #[test]
    fn socks5_错误码可读() {
        assert_eq!(socks5_err(0x05), "连接被拒绝");
        assert_eq!(socks5_err(0x03), "网络不可达");
    }

    /// 最小 UDP DNS 应答器：A 查询返回 `a_records`，AAAA 返回空。
    async fn spawn_mock_dns_a(a_records: &'static [&'static str]) -> std::net::SocketAddr {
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
                    resp.extend_from_slice(&1u16.to_be_bytes());
                    resp.extend_from_slice(&60u32.to_be_bytes());
                    resp.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
                    resp.extend_from_slice(&rdata);
                }
                let _ = sock.send_to(&resp, peer).await;
            }
        });
        addr
    }

    /// 回归（Round 10）：`proxyURL` 的主机名原先由 `TcpStream::connect`
    /// 走系统 resolver，`dnsServer` 不生效。配了自定义 DNS 时，只在自定义
    /// DNS 里能解析的代理主机名必须能解析并建立隧道。
    #[tokio::test]
    async fn proxy_url_host_uses_configured_dns_server() {
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let proxy_task = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut tmp = [0u8; 512];
            while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = s.read(&mut tmp).await.unwrap();
                assert!(n > 0, "代理客户端在发完 CONNECT 前就关闭了连接");
                buf.extend_from_slice(&tmp[..n]);
            }
            let head = String::from_utf8_lossy(&buf);
            assert!(
                head.starts_with("CONNECT example.com:443 HTTP/1.1\r\n"),
                "应收到 CONNECT 请求，实际：{head}"
            );
            s.write_all(b"HTTP/1.1 200 Connection established\r\n\r\nok")
                .await
                .unwrap();
        });

        let dns = spawn_mock_dns_a(&["127.0.0.1"]).await;
        let proxy = format!("http://proxy-dns-only.invalid:{}", proxy_addr.port());
        let mut stream = connect(&proxy, "example.com", 443, None, &dns.to_string())
            .await
            .expect("proxyURL 主机名应通过 dnsServer 解析并连上 mock 代理");
        let mut got = [0u8; 2];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"ok");
        proxy_task.await.unwrap();
    }

    /// 空 `proxyURL` 的直连分支同样跟随 `dnsServer`（原先用
    /// `TcpStream::connect((host, port))` 走系统 DNS）。
    #[tokio::test]
    async fn direct_target_host_uses_configured_dns_server() {
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            s.write_all(b"hi").await.unwrap();
        });
        let dns = spawn_mock_dns_a(&["127.0.0.1"]).await;
        let mut stream = connect(
            "",
            "direct-dns-only.invalid",
            target.port(),
            None,
            &dns.to_string(),
        )
        .await
        .expect("直连目标主机名应通过 dnsServer 解析");
        let mut got = [0u8; 2];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"hi");
        task.await.unwrap();
    }

    // ------------------------------------------------------------------
    // Round 21：IPv6 目标 / 代理地址（方括号、CONNECT、SOCKS5、scope）
    // ------------------------------------------------------------------

    #[test]
    fn 目标_host_port_保留_scope_并给_ipv6_加方括号() {
        assert_eq!(host_port("fe80::1%eth0", 8080), "[fe80::1%eth0]:8080");
        assert_eq!(host_port("[fe80::1%25eth0]", 8080), "[fe80::1%eth0]:8080");
        assert_eq!(host_port("[::1]", 443), "[::1]:443");
        assert_eq!(host_port("proxy.lan", 8080), "proxy.lan:8080");
    }

    /// SOCKS5 CONNECT 请求的编码：IPv6 用 ATYP=0x04；带 `%zone` 时丢 zone
    /// 但仍按 IP 发送，不能因为 `IpAddr` 不认 `%` 就当成域名。
    #[test]
    fn socks5_请求_ipv6_目标_使用_atyp_0x04() {
        let scoped = socks5_connect_request("fe80::1%eth0", 8080).unwrap();
        assert_eq!(&scoped[..4], &[0x05, 0x01, 0x00, 0x04]);
        assert_eq!(
            &scoped[4..20],
            &"fe80::1".parse::<std::net::Ipv6Addr>().unwrap().octets()
        );
        assert_eq!(&scoped[20..22], &8080u16.to_be_bytes());

        let loopback = socks5_connect_request("[::1]", 443).unwrap();
        assert_eq!(&loopback[..4], &[0x05, 0x01, 0x00, 0x04]);
        assert_eq!(
            &loopback[4..20],
            &"::1".parse::<std::net::Ipv6Addr>().unwrap().octets()
        );

        let v4 = socks5_connect_request("127.0.0.1", 80).unwrap();
        assert_eq!(&v4[..4], &[0x05, 0x01, 0x00, 0x01]);
        let domain = socks5_connect_request("example.com", 443).unwrap();
        assert_eq!(domain[3], 0x03);
        assert_eq!(domain[4] as usize, "example.com".len());
    }

    /// HTTP 代理的 CONNECT 目标 / Host：IPv6 加方括号；zone 按 RFC 6874 /
    /// Go `removeZone` 去掉（代理无法使用本机 zone）。
    #[tokio::test]
    async fn http_connect_的_ipv6_目标与代理都带方括号且去_scope() {
        use tokio::net::TcpListener;

        for (host, expected) in [
            ("::1", "[::1]:443"),
            ("[::1]", "[::1]:443"),
            ("fe80::1%eth0", "[fe80::1]:443"),
            ("[fe80::1%25eth0]", "[fe80::1]:443"),
        ] {
            let listener = TcpListener::bind("[::1]:0").await.unwrap();
            let proxy_port = listener.local_addr().unwrap().port();
            let proxy_task = tokio::spawn(async move {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut buf = Vec::new();
                let mut tmp = [0u8; 512];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = s.read(&mut tmp).await.unwrap();
                    assert!(n > 0, "代理客户端在发完 CONNECT 前就关闭了连接");
                    buf.extend_from_slice(&tmp[..n]);
                }
                let head = String::from_utf8_lossy(&buf).to_string();
                s.write_all(b"HTTP/1.1 200 Connection established\r\n\r\nok")
                    .await
                    .unwrap();
                head
            });

            // 代理自身也写成方括号 IPv6，顺便覆盖 proxyURL 的 IPv6 解析。
            let proxy = format!("http://[::1]:{proxy_port}");
            let mut stream = connect(&proxy, host, 443, None, "")
                .await
                .unwrap_or_else(|e| panic!("经 IPv6 HTTP 代理连接 {host} 失败：{e:#}"));
            let mut got = [0u8; 2];
            stream.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"ok");

            let head = proxy_task.await.unwrap();
            let expected_head = format!("CONNECT {expected} HTTP/1.1\r\n");
            assert!(
                head.starts_with(&expected_head),
                "目标 {host} 的 CONNECT 应为 {expected_head:?}：{head}"
            );
            assert!(
                head.contains(&format!("\r\nHost: {expected}\r\n")),
                "目标 {host}：{head}"
            );
        }
    }

    /// SOCKS5 代理收到 `::1` / 带 scope 的 IPv6 目标时发 ATYP=0x04 + 16 字节
    /// 地址；修复前带 scope 的会被当成域名。
    #[tokio::test]
    async fn socks5_目标_ipv6_以及带_scope_的_ipv6_都发_atyp_0x04() {
        use tokio::net::TcpListener;

        for (host, expected_ip) in [
            ("::1", "::1".parse::<std::net::Ipv6Addr>().unwrap()),
            (
                "fe80::1%eth0",
                "fe80::1".parse::<std::net::Ipv6Addr>().unwrap(),
            ),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let task = tokio::spawn(async move {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut hello = [0u8; 2];
                s.read_exact(&mut hello).await.unwrap();
                let mut methods = vec![0u8; hello[1] as usize];
                s.read_exact(&mut methods).await.unwrap();
                s.write_all(&[0x05, 0x00]).await.unwrap();
                let mut req = [0u8; 4];
                s.read_exact(&mut req).await.unwrap();
                let mut addr = [0u8; 18];
                s.read_exact(&mut addr).await.unwrap();
                s.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                    .await
                    .unwrap();
                s.write_all(b"ok").await.unwrap();
                (req, addr)
            });

            let proxy = format!("socks5://127.0.0.1:{port}");
            let mut stream = connect(&proxy, host, 8080, None, "")
                .await
                .unwrap_or_else(|e| panic!("经 SOCKS5 连接 {host} 失败：{e:#}"));
            let mut got = [0u8; 2];
            stream.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"ok");

            let (req, addr) = task.await.unwrap();
            assert_eq!(&req[..3], &[0x05, 0x01, 0x00]);
            assert_eq!(req[3], 0x04, "IPv6 字面量必须使用 ATYP=0x04（host {host}）");
            assert_eq!(&addr[..16], &expected_ip.octets(), "host {host}");
            assert_eq!(u16::from_be_bytes([addr[16], addr[17]]), 8080);
        }
    }
}
