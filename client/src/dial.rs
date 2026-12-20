//! 出站拨号与底层连接建立（TCP / TLS / WebSocket / HTTP Upgrade / KCP）。
//!
//! 职责：解析服务端地址，按 `dialServerTimeout` / `connectServerLocalIP` /
//! `dialServerKeepalive` 拨号，并套上 TLS / WebSocket / HTTP Upgrade / KCP，供控制连接与工作
//! 连接复用。
//! 并发/所有权契约：全部是无状态函数，每条连接各建一条流；不持有任务、通道或
//! 原子计数。
//! 不变量：整组解析地址共用一个拨号 deadline（`dialServerTimeout` 扣掉给
//! 握手预留的预算；`0` = 不设超时），不再让每个地址各领一份完整超时；
//! 标准 QUIC 控制连接也从同一份登录预算里领取 deadline（否则默认 12.5 秒
//! 重试预算会超过默认 10 秒登录超时）；
//! keepalive 语义必须与官方 frpc 一致（`0` = 不打开）；日志里的代理地址
//! 必须经 `redact_proxy` 脱敏。

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
#[cfg(feature = "kcp")]
use frpx_common::frp;
use frpx_common::{
    config::{is_kcp, ClientConfig},
    frp::{stream::BoxStream, tls},
    http_upgrade, util, ws,
};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use tokio::task::JoinSet;
use tokio::time::Instant;
use tracing::{debug, info, warn};

/// 到 `server` 的出口 IP：连一个 UDP socket（不发包）读本地地址。
///
/// 这是"取默认路由源地址"的常用办法：`connect` 只设置路由与本地端点，
/// 不会真的产生流量，也不需要任何外部服务配合。
pub(crate) async fn outbound_ip(server: std::net::SocketAddr) -> Option<std::net::IpAddr> {
    let any: std::net::SocketAddr = if server.is_ipv4() {
        "0.0.0.0:0".parse().ok()?
    } else {
        "[::]:0".parse().ok()?
    };
    let sock = UdpSocket::bind(any).await.ok()?;
    sock.connect(server).await.ok()?;
    Some(sock.local_addr().ok()?.ip())
}

/// 服务端 QUIC 地址（与 TCP 用同一个端口号，只是走 UDP）。
pub(crate) async fn quic_server_addr(cfg: &ClientConfig) -> Result<std::net::SocketAddr> {
    let s = format!("{}:{}", cfg.server_addr, cfg.server_port);
    // 走 `dnsServer` 感知的解析器；没配就退回系统 resolver（行为不变）。
    frpx_common::dns::resolve_addr_with(&cfg.dns_server, &s)
        .await
        .with_context(|| format!("解析服务端 QUIC 地址 {s} 失败"))
}

/// 由客户端配置构造 `transport.quic.*` 的 quinn 传输参数。
///
/// 官方 `QUICOptions.Complete()` 的默认值为 10s / 30s / 100000；0 也按官方
/// `util.EmptyOr` 语义回落默认值。HTTP.sys/TCP 路径不使用它。
pub(crate) fn quic_transport_options(
    cfg: &ClientConfig,
) -> frpx_common::frp::quic::QuicTransportOptions {
    frpx_common::frp::quic::QuicTransportOptions::from_secs(
        // 官方 QUICOptions 三个字段是 Go int（verify 接受负值）；FrpX 对
        // `<= 0` 统一当"未设置"回落默认（from_secs 的 0 语义）。
        cfg.quic_keepalive_period.max(0) as u64,
        cfg.quic_max_idle_timeout.max(0) as u64,
        cfg.quic_max_incoming_streams.max(0) as u64,
    )
}

/// NLink QUIC 服务端地址：显式 `quic_addr` 优先，否则退回 `server_addr:server_port`。
pub(crate) async fn nlink_quic_server_addr(cfg: &ClientConfig) -> Result<std::net::SocketAddr> {
    let s = if cfg.nlink.quic_addr.trim().is_empty() {
        format!("{}:{}", cfg.server_addr, cfg.server_port)
    } else {
        cfg.nlink.quic_addr.trim().to_string()
    };
    frpx_common::dns::resolve_addr_with(&cfg.dns_server, &s)
        .await
        .with_context(|| format!("解析 NLink QUIC 地址 {s} 失败（检查 [nlink] quic_addr）"))
}

/// 多地址拨号时下一个地址的启动错峰。
///
/// 对齐官方 Go `net.Dialer` 的 `FallbackDelay`（默认 300ms）量级：不等前一个
/// 地址的完整超时，也不一窝蜂同时发 SYN。
const DIAL_STAGGER: Duration = Duration::from_millis(250);

/// 从 `dialServerTimeout` 中预留给后续 TLS / WebSocket / Login 握手的上限。
///
/// 登录阶段（`session.rs`）把「拨号 + 握手」整体包在 `dialServerTimeout` 里。
/// 如果拨号把整段预算吃满，即使 TCP 连上也没时间完成 TLS / Login 握手。
/// 默认 10 秒时拨号用 7 秒、握手留 3 秒；小超时最多对半分（1 秒 → 各 0.5 秒）。
const HANDSHAKE_RESERVE: Duration = Duration::from_secs(3);

/// 拨号阶段可用的共享预算（从 `dialServerTimeout` 里扣掉握手预留）。
fn dial_budget(total: Duration) -> Duration {
    total - HANDSHAKE_RESERVE.min(total / 2)
}

/// 由配置算出整组地址共享的拨号 deadline。
///
/// * `0` = 不设超时（FrpX 既有约定；官方把 0 折算成默认 10 秒）；
/// * 负值 = 立即到期 —— 与官方 `int64 dialServerTimeout` 经
///   `libnet.WithTimeout(负数)` 交给 Go `net.Dialer` 的语义一致：deadline
///   立刻过期，拨号马上报 `i/o timeout`（官方实测 `-1` 不建连、直接失败）；
/// * 正值 = 正常预算（预留 TLS / 登录握手那部分）。
fn dial_deadline(cfg: &ClientConfig) -> Option<Instant> {
    if cfg.dial_server_timeout == 0 {
        None
    } else if cfg.dial_server_timeout < 0 {
        Some(Instant::now())
    } else {
        Some(Instant::now() + dial_budget(Duration::from_secs(cfg.dial_server_timeout as u64)))
    }
}

/// 标准 QUIC 控制连接的拨号 deadline（与 TCP 共用同一份登录预算口径）。
///
/// TCP 路径在 [`dial_budget`] 里给后续 TLS / Login 预留时间；标准 QUIC 的
/// 三次重试也必须塞进同一份预算，否则默认 `3 × 4s + 2 × 250ms = 12.5s`
/// 会超过默认 10 秒登录超时，第三次尝试被外层 timeout 截断，既丢掉换端口
/// 重试的机会，也把 QUIC 专属错误换成通用的“连接服务端超时”。
///
/// `dialServerTimeout = 0` 时外层登录阶段仍按 10 秒兜底
/// （[`crate::login_stage_timeout`]），所以这里也返回 deadline，不能退回
/// QUIC 自己的 12.5 秒默认重试预算；默认配置下 QUIC 拿到 7 秒。
pub(crate) fn quic_dial_deadline(cfg: &ClientConfig) -> Instant {
    Instant::now() + dial_budget(crate::login_stage_timeout(cfg))
}

/// 给定登录阶段总预算时，标准 QUIC 拨号的 deadline。
///
/// 生产调用 [`quic_dial_deadline`]；测试用它注入短总预算，避免真等 7 秒。
#[cfg(test)]
pub(crate) fn quic_dial_deadline_for(login_total: Duration) -> Instant {
    Instant::now() + dial_budget(login_total)
}

/// 单个地址的拨号：按 `connectServerLocalIP` 绑本地出口，建连后打开 keepalive。
///
/// 这里**不**单独设超时：超时由 [`dial_any`] 按整组地址共享的 deadline 统一
/// 施加。以前每个地址各拿一份完整的 `dialServerTimeout`，第一个黑洞地址就会
/// 把登录总预算耗光，后面的地址根本没机会。
async fn dial_server(cfg: &ClientConfig, addr: std::net::SocketAddr) -> Result<TcpStream> {
    let fut = async {
        if cfg.connect_server_local_ip.trim().is_empty() {
            return TcpStream::connect(addr).await.map_err(anyhow::Error::from);
        }
        let local = parse_local_bind(&cfg.connect_server_local_ip)?;
        let socket = match (local, addr) {
            (std::net::SocketAddr::V4(_), std::net::SocketAddr::V4(_)) => TcpSocket::new_v4(),
            (std::net::SocketAddr::V6(_), std::net::SocketAddr::V6(_)) => TcpSocket::new_v6(),
            _ => {
                return Err(anyhow!(
                    "connectServerLocalIP 与远端地址的协议族不一致：本地是 {local}，远端是 {addr}"
                ))
            }
        }?;
        // 本地端口默认取 0（让内核分配），与官方 `ResolveTCPAddr` 缺端口补 0 一致。
        socket
            .bind(local)
            .with_context(|| format!("绑定本地地址 {local} 失败"))?;
        socket.connect(addr).await.map_err(anyhow::Error::from)
    };
    let stream = fut.await?;

    // TCP keepalive：官方挂在拨号器
    // （`libnet.WithKeepAlive`）上，控制连接与每条新拨的工作连接都过这里，
    // 所以放在 `dial_server` 出口处一次覆盖。`0` = 不打开（项目约定）。
    // 官方字段是 `int64`，负数 = 关闭（Go `net.Dialer.KeepAlive < 0`）；
    // FrpX 只对 `> 0` 打开，0 与负数都保持内核默认（不显式开）。
    if cfg.dial_server_keepalive > 0 {
        if let Err(e) = util::set_tcp_keepalive(&stream, cfg.dial_server_keepalive as u64) {
            warn!(
                "设置 TCP keepalive 失败（dialServerKeepalive = {} 秒）：{e}",
                cfg.dial_server_keepalive
            );
        }
    }
    Ok(stream)
}

/// 在一组已解析地址上拨号：Happy Eyeballs 风格的多地址回退。
///
/// * 先试第一个地址；`DIAL_STAGGER` 内没有结果就并行启动下一个；任一地址
///   成功立即返回并取消其余尝试（快速失败时立刻启动下一个，不必等错峰）；
/// * 有超时时，整组地址共用**同一个** deadline（[`dial_deadline`] /
///   [`dial_budget`]）；黑洞首地址不会再让后面的地址没有时间；
/// * `dial_server_timeout = 0` 时保留「不设超时」语义，只错峰并行。
async fn dial_any<F, Fut>(
    addrs: Vec<std::net::SocketAddr>,
    deadline: Option<Instant>,
    dial_server_timeout: i64,
    dial: F,
) -> Result<TcpStream>
where
    F: Fn(std::net::SocketAddr) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<TcpStream>> + Send + 'static,
{
    let total_addrs = addrs.len();
    if addrs.is_empty() {
        bail!("解析服务端地址没有返回任何可用地址");
    }
    // 已过期的 deadline（例如负的 `dialServerTimeout`）必须先于任何建连判定：
    // 否则 Linux 上 127.0.0.1 的即时 ECONNREFUSED 会在 `biased` select 里抢先
    // 返回，把「立即超时」变成连接失败。Go `net.Dialer` 对过期 deadline 也是
    // 不建连、直接 `i/o timeout`。
    if deadline.is_some_and(|at| at <= Instant::now()) {
        bail!(
            "等待建连超时（dialServerTimeout = {dial_server_timeout} 秒；\
             已先为 TLS / 登录握手预留一部分预算）"
        );
    }
    let dial = Arc::new(dial);
    let start = Instant::now();
    let mut tasks: JoinSet<(std::net::SocketAddr, Result<TcpStream>)> = JoinSet::new();
    let mut next = 0usize;
    let mut next_start = start;
    let mut last_err: Option<(std::net::SocketAddr, anyhow::Error)> = None;

    loop {
        // 到点就启动下一个地址（第一个立即启动）。
        if next < total_addrs && Instant::now() >= next_start {
            let addr = addrs[next];
            next += 1;
            let dial = dial.clone();
            tasks.spawn(async move {
                let result = dial(addr).await;
                (addr, result)
            });
            next_start = start + DIAL_STAGGER * (next as u32);
            continue;
        }
        if tasks.is_empty() && next >= total_addrs {
            break;
        }

        // `sleep_until` 需要拥有自己的时刻值：直接借 `next_start` 会在
        // select 分支里改 `next_start` 时和仍然存活的 future 冲突。
        let stagger_until = next_start;
        let stagger = async move {
            if next < total_addrs {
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
                    Some(Ok((addr, Ok(stream)))) => {
                        debug!(%addr, "拨号连通");
                        return Ok(stream);
                    }
                    Some(Ok((addr, Err(e)))) => {
                        // 快速失败（ECONNREFUSED 等）立刻试下一个，不必等错峰。
                        last_err = Some((addr, e));
                        if next < total_addrs {
                            next_start = Instant::now();
                        }
                    }
                    Some(Err(e)) => debug!("拨号任务异常结束：{e}"),
                    None => {}
                }
            }
            _ = &mut stagger => {}
            _ = &mut timeout, if deadline.is_some() => {
                return Err(anyhow!(
                    "等待建连超时（dialServerTimeout = {dial_server_timeout} 秒；\
                     已先为 TLS / 登录握手预留一部分预算）"
                ));
            }
        }
    }

    match last_err {
        Some((addr, e)) => Err(e)
            .with_context(|| format!("连接 {addr} 失败（已尝试全部 {total_addrs} 个解析地址）")),
        None => Err(anyhow!("没有可用地址完成建连")),
    }
}

/// 解析并连接一个普通内网目标地址（`local_addr` / P2P 数据面目标）。
///
/// 与 `dial_any` 的区别：不套 `connectServerLocalIP` / `dialServerKeepalive`
/// （那是连服务端专用的），但同样：
/// * 用 `dnsServer` 感知的 resolver 拿全部 A/AAAA 答案（空 = 系统 resolver）；
/// * 多地址错峰 Happy Eyeballs，首地址黑洞时后面的地址 250ms 内就会启动；
/// * 可选 `deadline` 与剩余预算共享（`None` = 保留原先不设超时的语义）。
///
/// 返回实际连上的地址与流，调用方日志里用前者。
pub(crate) async fn connect_resolved(
    addr: &str,
    dns_server: &str,
    deadline: Option<Instant>,
) -> Result<(std::net::SocketAddr, TcpStream)> {
    let addrs = frpx_common::dns::resolve_all_with(dns_server, addr)
        .await
        .with_context(|| {
            if dns_server.trim().is_empty() {
                format!("解析内网地址 {addr} 失败")
            } else {
                format!("用自定义 DNS {dns_server} 解析内网地址 {addr} 失败")
            }
        })?;
    let first = *addrs
        .first()
        .ok_or_else(|| anyhow!("解析内网地址 {addr} 没有返回任何地址"))?;
    let stream = frpx_common::httpc::connect_happy_eyeballs(&addrs, deadline)
        .await
        .with_context(|| format!("连接内网地址 {addr} 失败（全部解析地址均不可达）"))?;
    stream.set_nodelay(true).ok();
    let chosen = stream.peer_addr().unwrap_or(first);
    Ok((chosen, stream))
}

/// 解析 `connectServerLocalIP`：接受 `IP`（端口补 0）或 `IP:端口`。
///
/// 带方括号的 IPv6（`[::1]:0`）与裸 IPv6（`::1`，按整个字符串当地址解析、
/// 端口 0）都认；解析不出来就报错，不做猜测。
fn parse_local_bind(raw: &str) -> Result<std::net::SocketAddr> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(anyhow!("connectServerLocalIP 是空串"));
    }
    // 先按完整 SocketAddr 解析（`1.2.3.4:0` / `[::1]:0`）
    if let Ok(sa) = s.parse::<std::net::SocketAddr>() {
        return Ok(sa);
    }
    // 再按裸 IP 解析（端口取 0）
    if let Ok(ip) = s.parse::<std::net::IpAddr>() {
        return Ok(std::net::SocketAddr::new(ip, 0));
    }
    Err(anyhow!(
        "connectServerLocalIP {s:?} 不是合法地址（应为 IP 或 IP:端口；\
             IPv6 带端口要写方括号，如 [::1]:0）"
    ))
}

/// 建立一条到服务端的底层连接（TCP，按需 TLS，按需 WebSocket）。
///
/// 套壳顺序与官方 frpc 一致：`TCP -> [TLS] -> [WebSocket]`，
/// yamux 由 [`ServerLink`] 再套在外面。
/// 把代理 URL 里的 `user:pass@` 抹掉，只留 `scheme://host:port`。
///
/// 代理密码写进日志是真实事故（日志会被收集、转发、贴到 issue 里），
/// 所以**每一处**打代理地址的地方都必须过这里。
fn redact_proxy(url: &str) -> String {
    match url.rsplit_once('@') {
        Some((_, rest)) => match url.split_once("://") {
            Some((scheme, _)) => format!("{scheme}://{rest}"),
            None => rest.to_string(),
        },
        None => url.to_string(),
    }
}

/// WebSocket 握手用的 authority：`host:port`，IPv6 字面量加方括号。
///
/// 官方 `DialHookWebsocket` 在未配 host 时取拨号 `addr`（`serverAddr:serverPort`），
/// 它既是 `Host` 头，也是默认 `Origin` 的 authority。官方 frps v0.72.1 的
/// `x/net/websocket.Handler` 要求 `Origin` 非空（缺了直接 403）；这里必须和官方
/// 一样带端口，`http://<authority>` 才是合法的 Origin。
fn ws_host_authority(host: &str, port: i64) -> String {
    // 裸 / 方括号 / 带 `%zone` 的 IPv6 都先规范成无括号无 zone 的地址：
    // Host 与 `Origin` 里的 IPv6 字面量必须加方括号，而 `%zone` 只对本地
    // socket 选接口有意义（Go `url.ParseRequestURI` 也不认 `Host` 里的裸 zone）。
    let host = tls::normalize_server_name(host);
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// 客户端 Upgrade 类握手的 `host`（`Host` 头；WebSocket 伪装时也是默认
/// `Origin` 的 authority）。
///
/// 取值顺序与官方 frpc 对齐：
///
/// * 显式配置了对应传输的 `host`：原样使用（反代按 Host 分流时用）；
/// * TLS 协议（`wss` / `http-upgrade-tls`）：取 `tls.serverName`（留空时退回
///   `serverAddr`），都不带端口；
/// * 明文协议：官方取拨号地址 `serverAddr:serverPort`。
fn upgrade_host_authority(cfg: &ClientConfig, configured: &str, tls_protocol: bool) -> String {
    if !configured.trim().is_empty() {
        return configured.to_string();
    }
    if tls_protocol {
        // 官方 wss 的 websocket Host 取 TLS 的 ServerName（serverAddr 是 IP、
        // tls.serverName 是域名时，必须发域名，否则反代 vhost 404）。
        let host = if cfg.tls_server_name.trim().is_empty() {
            &cfg.server_addr
        } else {
            &cfg.tls_server_name
        };
        // 官方 wss 的 URI host 不带端口；IPv6 字面量仍必须加方括号并剥掉 zone。
        let host = tls::normalize_server_name(host);
        return if host.contains(':') {
            format!("[{host}]")
        } else {
            host.to_string()
        };
    }
    ws_host_authority(&cfg.server_addr, cfg.server_port)
}

/// WebSocket 握手的 `host`（`Host` 头 + `ws::connect` 派生 `Origin` 的 authority）。
fn websocket_host_authority(cfg: &ClientConfig) -> String {
    upgrade_host_authority(cfg, &cfg.websocket.host, cfg.websocket_tls())
}

/// HTTP Upgrade 握手的 `host`（`Host` 头；`upgrade = "websocket"` 时也用于
/// 默认 `Origin` 的 authority）。
fn http_upgrade_host_authority(cfg: &ClientConfig) -> String {
    upgrade_host_authority(cfg, &cfg.http_upgrade.host, cfg.http_upgrade_tls())
}

/// TLS 握手的 SNI / 证书校验名：显式 `tls.serverName` 优先，留空回退 `serverAddr`。
///
/// `serverAddr` 可能是带 `%zone` 的 IPv6 字面量（`fe80::...%55` 或
/// `[fe80::...%55]`）。rustls 的 `ServerName` 既不能带方括号也不认 zone；
/// 交给 [`tls::normalize_server_name`] 剥成普通 IP 后按 IP ServerName 处理
/// （不发 SNI，开启证书校验时按去掉 zone 的 IP SAN 匹配）。
pub(crate) fn tls_server_name_for_connect(cfg: &ClientConfig) -> &str {
    let raw = if cfg.tls_server_name.trim().is_empty() {
        &cfg.server_addr
    } else {
        &cfg.tls_server_name
    };
    tls::normalize_server_name(raw)
}

/// 由配置构造客户端 TLS 选项，并输出与证书校验相关的告警 / 日志。
///
/// 返回值第一项是 `tls_on`：KCP / TCP 由 `transport.tls.enable` 决定；
/// `wss` / `http-upgrade-tls` 强制开启。KCP、TCP、WebSocket、HTTP Upgrade
/// 共用同一份选项，避免某条传输忘记套 TLS（KCP 曾因此与官方默认 TLS 不兼容）。
fn client_tls_options(cfg: &ClientConfig) -> (bool, tls::ClientTlsOptions<'_>) {
    let name = tls_server_name_for_connect(cfg);
    // `wss` / `http-upgrade-tls` 自带 TLS，不用再写一遍 `transport.tls.enable`；
    // 明文 `websocket` / `http-upgrade` / `kcp` / `tcp` 跟随 `transport.tls.enable`。
    let tls_on = cfg.tls_enable || cfg.websocket_tls() || cfg.http_upgrade_tls();

    // **`verifyServerCert = true`
    //    但 TLS 没开时必须显著告警** —— 否则这是"安全配置静默失效"。
    //
    // `tls::connect_client` 第一件事是 `if !enable { return Ok(Box::pin(stream)); }`
    // —— `verify` 参数在 `enable == false` 时被完全忽略。用户配了
    // `verifyServerCert = true` 却以为既加密又校验时，实际两个都没有。
    // 官方 0.72.1：只要 `useSystemCa` 或 `trustedCaFile` 有配置就校验对端证书；
    // 旧的 FrpX `verifyServerCert` 也仍然生效。默认全关 ⇒ 与官方一致不校验。
    let verify_tls = cfg.tls_verify_server_cert
        || cfg.tls_use_system_ca
        || !cfg.tls_trusted_ca_file.trim().is_empty();
    if verify_tls && !tls_on {
        warn!(
            "配置了证书校验（verifyServerCert / useSystemCa / trustedCaFile），但 TLS 没有开启 —— \
             证书校验不会生效，且链路是明文：\
             登录凭据（privilege_key）可被链路上任何人嗅探并重放。\
             请同时配上 TLS：[transport.tls] enable = true（或 tls_enable = true）。"
        );
    }
    if verify_tls && tls_on {
        info!(
            server_name = %name,
            use_system_ca = cfg.tls_use_system_ca,
            trusted_ca = %if cfg.tls_trusted_ca_file.is_empty() {
                if cfg.tls_use_system_ca {
                    "（未配 trustedCaFile，只用系统根证书）".to_string()
                } else {
                    "（未配 trustedCaFile，只用内置根证书）".to_string()
                }
            } else {
                cfg.tls_trusted_ca_file.clone()
            },
            "已开启服务端证书校验"
        );
    }
    // 官方 wss 分支没有 CustomTLSHeadByte 钩子：TLS 必须直接以标准
    // ClientHello(0x16) 开始；即使 transport.tls 里显式写了
    // disableCustomTLSFirstByte=false，wss 也不发 0x17。
    //
    // 明文 `websocket`（非 wss）则相反：官方 `DialHookWebsocket` 优先级 10、
    // `WithTLSConfig` 优先级 MaxUint64 → **先明文 WS 握手，再把 TLS 套在 WS
    // 之上**；CustomTLSHeadByte 钩子也在 WS 之后、TLS 之前（0x17 写在 WS 流里）。
    // KCP / TCP 则是 0x17（可选）→ TLS 的普通顺序。
    let disable_custom_first_byte =
        !cfg.tls_custom_first_byte || cfg.websocket_tls() || cfg.http_upgrade_tls();
    (
        tls_on,
        tls::ClientTlsOptions {
            enable: tls_on,
            server_name: name,
            disable_custom_first_byte,
            verify: cfg.tls_verify_server_cert,
            use_system_ca: cfg.tls_use_system_ca,
            trusted_ca_file: &cfg.tls_trusted_ca_file,
            client_cert_file: &cfg.tls_cert_file,
            client_key_file: &cfg.tls_key_file,
        },
    )
}

pub(crate) async fn raw_connect(cfg: &ClientConfig) -> Result<BoxStream> {
    // 官方 `serverPort` 是 Go `int`：`verify` 接受 -1 / 65536 / 70000，
    // 直到真正拨号时由 `net.Dial` 报 `dial tcp: address -1: invalid port`。
    // FrpX 的 `server_port` 也是 i64，这里在运行期（而非反序列化）校验范围，
    // 报错口径与官方一致属于"拨号失败"（登录循环照常重试）。
    if !(0..=i64::from(u16::MAX)).contains(&cfg.server_port) {
        anyhow::bail!(
            "serverPort = {} 不是合法端口（应在 0..=65535）：无法拨号 {}:{}（官方在拨号时报 invalid port）",
            cfg.server_port,
            cfg.server_addr,
            cfg.server_port
        );
    }
    // 所有传输共用的 TLS 选项（含证书校验告警）。KCP 也要套 TLS：官方 frpc
    // 在 `transport.tls.enable = true`（默认）时对 KCP 流发 TLS ClientHello。
    let (tls_on, tls_opts) = client_tls_options(cfg);
    // KCP 是另一条路：裸 UDP 上的可靠传输，不经代理 / tcpMux；TLS 仍由上面的
    // 选项决定（与官方 `HandleListener` 的 CheckAndEnableTLS 一致）。
    if is_kcp(&cfg.transport_protocol) {
        #[cfg(feature = "kcp")]
        {
            let stream = kcp_connect(cfg).await?;
            return tls::connect_client(stream, &tls_opts).await;
        }
        // 没编 kcp 时必须明确报错：静默回落到 TCP 会让"我明明配了 kcp"
        // 变成一个永远查不出来的谜。
        #[cfg(not(feature = "kcp"))]
        {
            anyhow::bail!("本产物未编译 KCP 传输支持（kcp feature），请改用 tcp / websocket");
        }
    }
    // 在 DNS 解析之前就定好整组地址共享的拨号 deadline：解析耗时也计入
    // 登录总预算，后面的地址不会因为黑洞首地址 / 慢 DNS 而没机会。
    let dial_by = dial_deadline(cfg);
    let server = format!("{}:{}", cfg.server_addr, cfg.server_port);
    // `transport.proxyURL` —— 走出站代理时直接拿到一条已建好的隧道流；
    // 不走代理时保持原样（TcpStream + nodelay）——零回归。
    //
    // 为什么代理路径跳过 `set_nodelay`：那个方法只在 `TcpStream` 上有，
    // 而代理链路上拿到的是 `BoxStream`（可能还包了 TLS）。
    // 代理链路上延迟主要来自代理本身，nodelay 作用有限。
    let stream: BoxStream = if cfg.proxy_url.trim().is_empty() {
        // 配了 `dnsServer` 就用它解析服务端域名（多 A/AAAA 全部保留）；
        // 没配就走系统 resolver（原路径，行为不变）。
        // 走 proxyURL 时**不**在本地解析 serverAddr：目标主机名交给代理
        // （HTTP CONNECT / SOCKS5 域名）解析，与官方 `libnet` 一致；否则
        // 只对代理可见的内网域名会在客户端解析失败。
        let addrs = frpx_common::dns::resolve_all_with(&cfg.dns_server, &server)
            .await
            .with_context(|| {
                if cfg.dns_server.trim().is_empty() {
                    format!("解析服务端地址 {server} 失败")
                } else {
                    format!(
                        "用自定义 DNS {} 解析服务端地址 {server} 失败",
                        cfg.dns_server
                    )
                }
            })?;
        let cfg_for_dial = Arc::new(cfg.clone());
        let s = dial_any(addrs, dial_by, cfg.dial_server_timeout, move |addr| {
            let cfg = cfg_for_dial.clone();
            async move { dial_server(&cfg, addr).await }
        })
        .await
        .with_context(|| format!("连接服务端 {server} 失败"))?;
        s.set_nodelay(true).ok();
        Box::pin(s)
    } else {
        debug!(
            proxy = %redact_proxy(&cfg.proxy_url),
            %server,
            "通过代理连接服务端"
        );
        // 代理主机名同样走 `dnsServer`，并把整组拨号 deadline 交给它做
        // Happy Eyeballs / 剩余预算约束（黑洞首地址不能耗光登录预算）。
        // `connectServerLocalIP` / `dialServerKeepalive` 按官方语义作用于
        // **连到代理的那条 TCP**（目标仍由代理解析）；不传就会静默失效。
        let local_bind = if cfg.connect_server_local_ip.trim().is_empty() {
            None
        } else {
            Some(parse_local_bind(&cfg.connect_server_local_ip)?)
        };
        // 上面已校验过范围；这里只是把 i64 收窄给只收 u16 的代理拨号 API。
        let proxy_target_port = cfg.server_port as u16;
        frpx_common::net_proxy::connect_with_deadline_and_tcp_options(
            &cfg.proxy_url,
            &cfg.server_addr,
            proxy_target_port,
            None,
            &cfg.dns_server,
            dial_by,
            frpx_common::net_proxy::TcpDialConfig {
                local_bind,
                // 官方负数 = 关闭 keepalive；这里只把 >0 的秒数传下去。
                keepalive_secs: cfg.dial_server_keepalive.max(0) as u64,
            },
        )
        .await
        .with_context(|| {
            format!(
                "经代理 {} 连接服务端 {server} 失败",
                redact_proxy(&cfg.proxy_url)
            )
        })?
    };

    if cfg.websocket_enabled() {
        let host = websocket_host_authority(cfg);
        let path = cfg.websocket.effective_path();
        if cfg.websocket_tls() {
            // wss：TLS 在 WS 之前（官方 WithTLSConfigAndPriority(100) 先于 WS 钩子 110）。
            let stream = tls::connect_client(stream, &tls_opts).await?;
            let ws = ws::connect(stream, &host, path, &[])
                .await
                .with_context(|| format!("WebSocket 握手失败（{host}{path}）"))?;
            info!(%host, %path, tls = true, "控制连接改走 WebSocket 传输");
            return Ok(Box::pin(ws));
        }
        // 明文 `websocket`：先做 WS 握手；TLS 开启时再把 TLS 套在 WS 流之上
        // （官方顺序，否则与官方 frpc/frps 的线序相反：双方都会握手失败）。
        let ws = ws::connect(stream, &host, path, &[])
            .await
            .with_context(|| format!("WebSocket 握手失败（{host}{path}）"))?;
        if tls_on {
            let stream = tls::connect_client(ws, &tls_opts).await?;
            info!(%host, %path, tls = true, "控制连接改走 WebSocket 传输");
            return Ok(stream);
        }
        info!(%host, %path, tls = false, "控制连接改走 WebSocket 传输");
        return Ok(Box::pin(ws));
    }

    if cfg.http_upgrade_enabled() {
        // HTTP Upgrade 是 FrpX 扩展：约定 TLS 层（http-upgrade-tls，或
        // http-upgrade + transport.tls.enable）先完成，服务端先终结 TLS 再
        // 嗅探 `GET {path}`，所以不会出现 WebSocket 那种首字节歧义。
        let stream = tls::connect_client(stream, &tls_opts).await?;
        let host = http_upgrade_host_authority(cfg);
        let path = cfg.http_upgrade.effective_path();
        let upgrade = cfg.http_upgrade.effective_upgrade();
        let stream = http_upgrade::connect(stream, &host, &cfg.http_upgrade, &[])
            .await
            .with_context(|| format!("HTTP Upgrade 握手失败（{host}{path}，upgrade={upgrade}）"))?;
        info!(
            %host,
            %path,
            upgrade,
            tls = tls_on,
            "控制连接改走 HTTP Upgrade 传输"
        );
        return Ok(Box::pin(stream));
    }

    let stream = tls::connect_client(stream, &tls_opts).await?;
    Ok(stream)
}

/// 建立一条 KCP 连接（裸 UDP 上的可靠传输）。
///
/// 服务端要开 `kcp_bind_port`，客户端把 `transport.protocol` 设成 `kcp` 即可；
/// 上层照旧套 yamux（`tcp_mux`），所以控制连接和工作连接共用这一条 KCP 会话。
#[cfg(feature = "kcp")]
async fn kcp_connect(cfg: &ClientConfig) -> Result<BoxStream> {
    let server = format!("{}:{}", cfg.server_addr, cfg.server_port);
    // 与 TCP / QUIC 一样走 `dnsServer` 感知的**全答案**解析器：原先 KCP 在
    // `raw_connect` 的 dns_server 分支之前就 early-return，`dnsServer` 完全被忽略。
    let all = frpx_common::dns::resolve_all_with(&cfg.dns_server, &server)
        .await
        .with_context(|| format!("解析服务端 KCP 地址 {server} 失败"))?;
    let first = *all
        .first()
        .ok_or_else(|| anyhow!("解析服务端 KCP 地址 {server} 没有返回任何地址"))?;
    // 一个 UDP socket 只能按一个协议族发包：保留与第一个答案同族的全部候选，
    // 交给 `KcpStream::spawn_candidates` 在锁定对端前逐个尝试（多 A 回退）。
    let candidates: Vec<std::net::SocketAddr> = all
        .into_iter()
        .filter(|a| a.is_ipv4() == first.is_ipv4())
        .collect();
    let sock = Arc::new(
        UdpSocket::bind(if first.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        })
        .await
        .context("绑定本地 UDP 端口失败（KCP 传输需要）")?,
    );
    // conv 由发起方定，服务端从第一个数据报的头里读出来照抄。
    // 用时间戳派生即可，只要保证非零（0 容易被当成无效会话号）。
    let conv = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0)
        | 1;
    let stream = frp::kcp::KcpStream::spawn_candidates(sock, &candidates, conv, None);
    info!(peer = %candidates[0], candidates = candidates.len(), conv, "KCP 传输已建立");
    Ok(Box::pin(stream))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 极端并发（多份客户端单测并行 + 高 test-threads）下的兜底等待上限。
    /// 只防回归时测试永远挂住，不承载生产语义；高负载下调度/定时器可能
    /// 迟好几秒，原来 1–5 秒的 guard 会把“机器忙”误报成功能回归。
    const TEST_GUARD: Duration = Duration::from_secs(60);

    /// `dialServerKeepalive > 0` 时拨号成功返回的 socket 必须真的
    /// 开上 TCP keepalive；`0` 时保持内核默认（不开）。
    ///
    /// `）：
    /// 原先的 accept task **只等一次连接就结束** ——
    ///
    /// ```rust
    /// tokio::spawn(async move { let _ = l.accept().await; });  // ← 只 accept 一次
    /// let s  = dial_server(&cfg,  addr)...;   // 第 1 次 OK
    /// let s2 = dial_server(&cfg0, addr)...;   // 第 2 次：listener 已 drop ⇒ ECONNREFUSED
    /// ```
    ///
    /// 本机（Windows）能过，是因为第 2 次 `connect` 恰好在 listener 被回收前
    /// 完成了三次握手；Linux 上 listener 一 drop 端口立即失效 ⇒ 稳定失败。
    ///
    /// ⇒ 改成**常驻 accept 循环**（与产品 `web::run` / `serve.rs` 的写法一致）。
    ///   本测试要验证的是 keepalive 的 setsockopt 行为，与 accept 次数无关。
    #[tokio::test]
    async fn dial_server_按配置开_keepalive() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            // 常驻：本测试会拨两次号
            while let Ok((stream, _)) = l.accept().await {
                drop(stream);
            }
        });

        let cfg = ClientConfig {
            // 测试只关心 keepalive setsockopt；给足拨号预算，免得高负载下
            // 2.5s 的拨号 deadline 先到而误报。
            dial_server_timeout: 30,
            dial_server_keepalive: 321,
            ..Default::default()
        };
        let s = tokio::time::timeout(TEST_GUARD, dial_server(&cfg, addr))
            .await
            .expect("dial_server 应在测试守护超时内返回")
            .unwrap();
        assert!(
            util::tcp_keepalive_enabled(&s).unwrap(),
            "dialServerKeepalive > 0 时必须开 SO_KEEPALIVE"
        );
        #[cfg(unix)]
        assert_eq!(
            util::tcp_keepalive_idle(&s).unwrap(),
            std::time::Duration::from_secs(321),
            "空闲时长要等于 dialServerKeepalive"
        );

        // 0 = 不打开
        let cfg0 = ClientConfig {
            dial_server_timeout: 30,
            dial_server_keepalive: 0,
            ..Default::default()
        };
        let s2 = tokio::time::timeout(TEST_GUARD, dial_server(&cfg0, addr))
            .await
            .expect("dial_server 应在测试守护超时内返回")
            .unwrap();
        assert!(
            !util::tcp_keepalive_enabled(&s2).unwrap(),
            "dialServerKeepalive = 0 时不得开"
        );
    }

    /// `connectServerLocalIP` 的解析：`IP`、`IP:端口`、带方括号的 IPv6 都要认，
    /// 垃圾输入要明确报错。
    #[test]
    fn connect_server_local_ip_解析() {
        let a = parse_local_bind("192.168.1.5").unwrap();
        assert_eq!(a.ip().to_string(), "192.168.1.5");
        assert_eq!(a.port(), 0);

        let a = parse_local_bind("192.168.1.5:1234").unwrap();
        assert_eq!(a.port(), 1234);

        let a = parse_local_bind("::1").unwrap();
        assert!(a.is_ipv6());
        assert_eq!(a.port(), 0);

        let a = parse_local_bind("[::1]:0").unwrap();
        assert!(a.is_ipv6());
        assert_eq!(a.port(), 0);

        assert!(parse_local_bind("not-an-ip").is_err());
        assert!(parse_local_bind("").is_err());
    }

    /// Round 21 ws-origin：默认明文 `websocket` 的 Host（以及 `ws::connect` 从它
    /// 派生的 Origin authority）必须和官方 frpc 一样是 `serverAddr:serverPort`；
    /// wss 沿用 `tls.serverName`（留空回退 `serverAddr`，官方都不带端口）；
    /// 显式 `transport.websocket.host` 仍优先。IPv6 字面量要加方括号。
    #[test]
    fn websocket_host_authority_matches_official_default() {
        let mut cfg = ClientConfig {
            transport_protocol: "websocket".into(),
            server_addr: "127.0.0.1".into(),
            server_port: 7000,
            ..Default::default()
        };
        assert_eq!(
            websocket_host_authority(&cfg),
            "127.0.0.1:7000",
            "官方 ws 的 host 是拨号地址 serverAddr:serverPort"
        );

        cfg.server_addr = "::1".into();
        assert_eq!(
            websocket_host_authority(&cfg),
            "[::1]:7000",
            "IPv6 authority 必须加方括号，否则 Origin 不是合法 URL"
        );

        let mut wss = ClientConfig {
            transport_protocol: "wss".into(),
            server_addr: "127.0.0.1".into(),
            server_port: 7000,
            tls_server_name: "ws.example.com".into(),
            ..Default::default()
        };
        assert_eq!(
            websocket_host_authority(&wss),
            "ws.example.com",
            "官方 wss 的 Host 取 TLS ServerName，不带端口"
        );
        wss.tls_server_name.clear();
        assert_eq!(
            websocket_host_authority(&wss),
            "127.0.0.1",
            "tls.serverName 留空时官方退回 serverAddr"
        );

        wss.websocket.host = "edge.example.com".into();
        assert_eq!(
            websocket_host_authority(&wss),
            "edge.example.com",
            "显式 transport.websocket.host 优先"
        );

        assert_eq!(ws_host_authority("::1", 7000), "[::1]:7000");
        assert_eq!(ws_host_authority("[::1]", 7000), "[::1]:7000");
        assert_eq!(
            ws_host_authority("fe80::1%55", 7000),
            "[fe80::1]:7000",
            "scoped IPv6 的 Host/Origin authority 要去 zone 并加方括号"
        );
        assert_eq!(ws_host_authority("[fe80::1%55]", 7000), "[fe80::1]:7000");

        let mut wss_v6 = ClientConfig {
            transport_protocol: "wss".into(),
            server_addr: "::1".into(),
            server_port: 7000,
            ..Default::default()
        };
        assert_eq!(
            websocket_host_authority(&wss_v6),
            "[::1]",
            "wss 的 IPv6 Host/Origin 必须加方括号（官方由 uri.Host 派生）"
        );
        wss_v6.server_addr = "fe80::1%55".into();
        assert_eq!(websocket_host_authority(&wss_v6), "[fe80::1]");
        wss_v6.tls_server_name = "[fe80::1%12]".into();
        assert_eq!(websocket_host_authority(&wss_v6), "[fe80::1]");
    }

    /// Round 21 client-dial：默认 TLS 的 SNI / 证书校验名取 `serverAddr`；
    /// 当它是 scoped IPv6 字面量（裸写或带方括号）时必须剥掉方括号和 `%zone`，
    /// 否则 rustls 在发出 ClientHello 之前就报 InvalidDnsNameError。
    /// 显式 `tls.serverName` 仍优先，普通地址 / 域名保持原样。
    #[test]
    fn tls_server_name_strips_scoped_ipv6_and_prefers_tls_server_name() {
        let mut cfg = ClientConfig {
            server_addr: "fe80::bb74:a864:2f8b:7cc9%55".into(),
            ..Default::default()
        };
        assert_eq!(
            tls_server_name_for_connect(&cfg),
            "fe80::bb74:a864:2f8b:7cc9",
            "默认 TLS 回退 serverAddr；zone 必须剥掉，否则 rustls 不认"
        );

        cfg.server_addr = "[fe80::bb74:a864:2f8b:7cc9%55]".into();
        assert_eq!(
            tls_server_name_for_connect(&cfg),
            "fe80::bb74:a864:2f8b:7cc9",
            "带方括号的 scoped IPv6 也要剥成普通 IP"
        );

        cfg.server_addr = "127.0.0.1".into();
        assert_eq!(tls_server_name_for_connect(&cfg), "127.0.0.1");
        cfg.server_addr = "::1".into();
        assert_eq!(tls_server_name_for_connect(&cfg), "::1");

        cfg.tls_server_name = "tls.example.com".into();
        assert_eq!(
            tls_server_name_for_connect(&cfg),
            "tls.example.com",
            "显式 tls.serverName 优先于 serverAddr"
        );
        cfg.tls_server_name = "[fe80::1%12]".into();
        assert_eq!(tls_server_name_for_connect(&cfg), "fe80::1");
    }

    /// 拨号预算必须从 `dialServerTimeout` 里给握手留出时间：默认 10 秒 →
    /// 拨号 7 秒、握手 3 秒；小超时最多对半分。否则 TCP 即使连上，外层
    /// 登录超时也可能在 TLS / Login 握手完成前到期。
    #[test]
    fn dial_budget_leaves_room_for_handshake() {
        assert_eq!(dial_budget(Duration::from_secs(10)), Duration::from_secs(7));
        assert_eq!(dial_budget(Duration::from_secs(4)), Duration::from_secs(2));
        assert_eq!(
            dial_budget(Duration::from_secs(1)),
            Duration::from_millis(500)
        );
    }

    /// Round 21 wire-quic：标准 QUIC 的重试 deadline 必须跟随登录预算，
    /// 默认 10 秒登录超时 → QUIC 只拿 7 秒（留 3 秒给 Login 交换）。
    /// `dialServerTimeout = 0` 时外层登录阶段仍按 10 秒兜底，QUIC 同样不能
    /// 退回 12.5 秒默认重试预算而等外层 timeout 来截。
    #[test]
    fn quic_dial_deadline_fits_default_login_budget() {
        let mut cfg = ClientConfig::default();
        assert_eq!(
            cfg.dial_server_timeout, 10,
            "默认配置应为 dialServerTimeout=10"
        );

        // 用 before / after 夹住 quic_dial_deadline 内部的 Instant::now()：
        // deadline 必须恰好等于「调用瞬间 + dial_budget(登录预算)」。这样
        // 不会因为高负载下线程在取 deadline 与读 Instant::now() 之间被抢占
        // 几百毫秒而误报“剩余不足 6.9 秒”；同时仍钉住预算确实是 7 秒，
        // 不是 QUIC 默认的 12.5 秒。
        let check_budget = |cfg: &ClientConfig, label: &str| {
            let expected = dial_budget(crate::login_stage_timeout(cfg));
            assert_eq!(
                expected,
                Duration::from_secs(7),
                "{label}：QUIC 拨号预算必须是 7 秒（不是 12.5 秒默认重试预算）"
            );
            let before = Instant::now();
            let deadline = quic_dial_deadline(cfg);
            let after = Instant::now();
            assert!(
                deadline >= before + expected,
                "{label}：deadline 不能早于调用前的时刻 + 7 秒"
            );
            assert!(
                deadline <= after + expected,
                "{label}：deadline 不能晚于调用后的时刻 + 7 秒"
            );
        };

        check_budget(&cfg, "默认配置");

        cfg.dial_server_timeout = 0;
        check_budget(&cfg, "dialServerTimeout=0（登录阶段按 10 秒兜底）");
    }

    /// 官方 `dialServerTimeout` 是 `int64`：`-1` 在 `verify` 通过，运行期
    /// Go `net.Dialer{Timeout: -1s}` 的 deadline 立即过期 → 不建连、立刻
    /// `i/o timeout`（实测官方 0 个连接被 accept）。FrpX 用同一个口径：
    /// `dial_deadline` 返回已到期的 deadline，`dial_any` 不再等满默认预算。
    #[test]
    fn negative_dial_server_timeout_is_immediately_expired() {
        let cfg = ClientConfig {
            dial_server_timeout: -1,
            ..Default::default()
        };
        let deadline = dial_deadline(&cfg).expect("负值应当有 deadline（立即到期）");
        assert!(
            deadline <= Instant::now(),
            "负的 dialServerTimeout 必须立刻到期，实际 deadline 在未来"
        );
        // 0 仍保持 FrpX 的“不设超时”约定。
        let cfg_zero = ClientConfig {
            dial_server_timeout: 0,
            ..Default::default()
        };
        assert!(dial_deadline(&cfg_zero).is_none());
    }

    #[tokio::test]
    async fn negative_dial_server_timeout_fails_before_connecting() {
        // 127.0.0.1:1 上没有监听；但即使有，负 timeout 也应当以超时失败。
        let cfg = ClientConfig {
            server_addr: "127.0.0.1".into(),
            server_port: 1,
            dial_server_timeout: -1,
            tls_enable: false,
            ..Default::default()
        };
        let started = Instant::now();
        let err = tokio::time::timeout(TEST_GUARD, raw_connect(&cfg))
            .await
            .expect("负 timeout 不应卡住")
            .err()
            .expect("负 dialServerTimeout 应立即拨号失败");
        let chain = format!("{err:#}");
        assert!(
            chain.contains("dialServerTimeout = -1"),
            "错误应说明是 dialServerTimeout 立即超时：{chain}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "负 timeout 不应等完默认预算"
        );
    }

    /// 官方 `serverPort` 是 Go `int`：`-1` / `65536` / `70000` 通过 `verify`，
    /// 直到 `net.Dial` 才报 `invalid port`。FrpX 解析期接受 i64，运行期在
    /// `raw_connect` 开头校验范围（与官方同属“拨号失败”，不是解析失败）。
    #[tokio::test]
    async fn out_of_range_server_port_fails_at_dial_time() {
        for port in [-1i64, 65536, 70000] {
            let cfg = ClientConfig {
                server_addr: "127.0.0.1".into(),
                server_port: port,
                dial_server_timeout: 2,
                tls_enable: false,
                ..Default::default()
            };
            let err = raw_connect(&cfg)
                .await
                .err()
                .expect("越界 serverPort 应在拨号期失败")
                .to_string();
            assert!(
                err.contains("serverPort") && err.contains("invalid port"),
                "serverPort={port} 的报错应说明端口无效：{err}"
            );
        }
    }

    /// 黑洞首地址 + 可达第二地址：首地址永远不返回时，第二个必须及时被
    /// 尝试并成功（旧实现里每个地址各领一份完整 dialServerTimeout，首地址
    /// 就把登录预算吃光了）。
    #[tokio::test]
    async fn 黑洞首地址不会吃掉多地址拨号预算() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let reachable = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                drop(stream);
            }
        });
        let blackhole: std::net::SocketAddr = "192.0.2.1:65000".parse().unwrap();
        // 20 秒总超时 → 12 秒拨号预算；黑洞休眠 30 秒，仍足以证明首地址
        // 没有独吞整份预算，也留出高负载下调度/定时器的抖动余量。
        let deadline = Instant::now() + dial_budget(Duration::from_secs(20));
        let started = Instant::now();
        let dial = move |addr: std::net::SocketAddr| async move {
            if addr == blackhole {
                // 模拟黑洞：连接一直不返回，直到被整组 deadline 取消。
                tokio::time::sleep(Duration::from_secs(30)).await;
                Err::<TcpStream, _>(anyhow!("黑洞地址不应在预算内返回"))
            } else {
                TcpStream::connect(addr).await.map_err(anyhow::Error::from)
            }
        };
        let stream = tokio::time::timeout(
            TEST_GUARD,
            dial_any(vec![blackhole, reachable], Some(deadline), 20, dial),
        )
        .await
        .expect("多地址拨号应在测试守护超时内返回")
        .expect("第二个地址应能连通");
        assert_eq!(stream.peer_addr().unwrap(), reachable);
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_secs(10),
            "黑洞首地址不应吃掉整个拨号预算（实际 {elapsed:?}）"
        );
    }

    /// 有超时时整组地址共用一个 deadline：单个黑洞地址应在「总预算 - 握手预留」
    /// 处被取消，而不是花满整个 `dialServerTimeout`。
    #[tokio::test]
    async fn 全黑洞地址在共享_deadline_处超时() {
        let blackhole: std::net::SocketAddr = "192.0.2.1:65000".parse().unwrap();
        let started = Instant::now();
        let deadline = started + dial_budget(Duration::from_secs(10)); // 7 秒
        let dial = move |_addr: std::net::SocketAddr| async move {
            tokio::time::sleep(Duration::from_secs(30)).await;
            Err::<TcpStream, _>(anyhow!("不应到达"))
        };
        let err = tokio::time::timeout(
            TEST_GUARD,
            dial_any(vec![blackhole], Some(deadline), 10, dial),
        )
        .await
        .expect("黑洞地址应在测试守护超时内返回")
        .expect_err("黑洞地址必须超时");
        let elapsed = started.elapsed();
        assert!(err.to_string().contains("等待建连超时"), "{err:#}");
        assert!(
            elapsed >= Duration::from_millis(6000),
            "不能过早超时（实际 {elapsed:?}）"
        );
        assert!(
            elapsed < Duration::from_millis(9500),
            "应为握手留出预算、不能花满整个 dialServerTimeout（实际 {elapsed:?}）"
        );
    }

    /// `dialServerTimeout = 0` 的不设超时语义下，多地址仍应错峰尝试：
    /// 首地址黑洞时第二个地址会在 `DIAL_STAGGER` 后启动并连通。
    #[tokio::test]
    async fn 零超时下多地址仍会错峰回退() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let reachable = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                drop(stream);
            }
        });
        let blackhole: std::net::SocketAddr = "192.0.2.1:65000".parse().unwrap();
        let dial = move |addr: std::net::SocketAddr| async move {
            if addr == blackhole {
                std::future::pending::<Result<TcpStream>>().await
            } else {
                TcpStream::connect(addr).await.map_err(anyhow::Error::from)
            }
        };
        let stream = tokio::time::timeout(
            TEST_GUARD,
            dial_any(vec![blackhole, reachable], None, 0, dial),
        )
        .await
        .expect("零超时也不该卡在黑洞首地址（测试守护超时）")
        .expect("零超时也不该卡在黑洞首地址");
        assert_eq!(stream.peer_addr().unwrap(), reachable);
    }

    /// 最小 UDP DNS 应答器：A 返回 [192.0.2.1, 127.0.0.1]、AAAA 返回
    /// [2001:db8::1]；记录 QTYPE 以确认 A 有结果时仍然查询 AAAA。
    async fn spawn_custom_multi_record_dns(
    ) -> (std::net::SocketAddr, Arc<std::sync::Mutex<Vec<u16>>>) {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen_for_task = seen.clone();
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
                seen_for_task.lock().unwrap().push(qtype);

                let records: Vec<Vec<u8>> = match qtype {
                    1 => vec![
                        vec![192, 0, 2, 1], // 黑洞首地址
                        vec![127, 0, 0, 1], // 真实 listener
                    ],
                    28 => vec!["2001:db8::1"
                        .parse::<std::net::Ipv6Addr>()
                        .unwrap()
                        .octets()
                        .to_vec()],
                    _ => Vec::new(),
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

    /// 回归（Round 8）：自定义 DNS 返回多 A + AAAA 时，必须把全部地址交给
    /// 现有的多地址拨号循环。A 记录首个是黑洞地址，旧代码只取第一个地址，
    /// 永远不会尝试第二个 127.0.0.1；现在 250ms 错峰后会回退并连上。
    #[tokio::test]
    async fn 自定义_dns_多_a_与_aaaa_都交给多地址拨号循环() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                drop(stream);
            }
        });
        let (dns_addr, seen) = spawn_custom_multi_record_dns().await;
        let cfg = ClientConfig {
            server_addr: "multi-dns.test".into(),
            server_port: i64::from(live.port()),
            dns_server: dns_addr.to_string(),
            dial_server_timeout: 20,
            tls_enable: false,
            ..Default::default()
        };

        let _stream = tokio::time::timeout(TEST_GUARD, raw_connect(&cfg))
            .await
            .expect("自定义 DNS 多地址回退超时")
            .expect("首个 A 是黑洞时，必须回退到第二个 A 并连通");

        let qtypes = seen.lock().unwrap().clone();
        assert!(
            qtypes.contains(&1),
            "自定义 DNS 应查询 A 记录，实际 QTYPE 序列：{qtypes:?}"
        );
        assert!(
            qtypes.contains(&28),
            "A 有答案时也必须查询 AAAA（旧实现会跳过），实际 QTYPE 序列：{qtypes:?}"
        );
    }

    /// 回归（Round 9）：KCP 走了 `raw_connect` 的 early-return，原先
    /// `dnsServer` 完全被忽略 —— 只在自定义 DNS 里能解析的服务端域名必然失败。
    #[cfg(feature = "kcp")]
    #[tokio::test]
    async fn kcp_传输用_dns_server_解析服务端域名() {
        let (dns_addr, seen) = spawn_custom_multi_record_dns().await;
        let cfg = ClientConfig {
            server_addr: "kcp-dns-only.test".into(),
            server_port: 27973,
            dns_server: dns_addr.to_string(),
            ..Default::default()
        };
        let stream = tokio::time::timeout(TEST_GUARD, kcp_connect(&cfg))
            .await
            .expect("KCP 解析不应超时")
            .expect("KCP 应能通过 dnsServer 解析服务端域名");
        let qtypes = seen.lock().unwrap().clone();
        assert!(
            qtypes.contains(&1),
            "KCP 必须向自定义 DNS 查询 A 记录，实际 QTYPE 序列：{qtypes:?}"
        );
        assert!(
            qtypes.contains(&28),
            "KCP 也必须查询 AAAA 以拿到全部候选，实际 QTYPE 序列：{qtypes:?}"
        );
        drop(stream);
    }

    /// 回归（Round 9）：QUIC 与 NLink QUIC 的地址解析原先走 `util::resolve_addr`
    /// （系统 DNS + 只取第一个答案），`dnsServer` 同样不生效。
    #[tokio::test]
    async fn quic_与_nlink_地址用_dns_server_解析() {
        let (dns_addr, _seen) = spawn_custom_multi_record_dns().await;
        let cfg = ClientConfig {
            server_addr: "quic-dns-only.test".into(),
            server_port: 27974,
            dns_server: dns_addr.to_string(),
            ..Default::default()
        };
        let addr = tokio::time::timeout(TEST_GUARD, quic_server_addr(&cfg))
            .await
            .expect("QUIC DNS 解析等待超时")
            .expect("QUIC 应能通过 dnsServer 解析服务端域名");
        assert_eq!(
            addr,
            "192.0.2.1:27974".parse::<std::net::SocketAddr>().unwrap(),
            "QUIC 应使用 dnsServer 的答案（mock 的第一个 A 记录）"
        );

        // NLink 显式 quic_addr 里的域名也必须走 dnsServer。
        let mut nlink_cfg = ClientConfig {
            server_addr: "server-ignored.test".into(),
            server_port: 1,
            dns_server: dns_addr.to_string(),
            ..Default::default()
        };
        nlink_cfg.nlink.quic_addr = "nlink-dns-only.test:27975".into();
        let nlink_addr = tokio::time::timeout(TEST_GUARD, nlink_quic_server_addr(&nlink_cfg))
            .await
            .expect("NLink QUIC DNS 解析等待超时")
            .expect("NLink QUIC 应能通过 dnsServer 解析 quic_addr");
        assert_eq!(
            nlink_addr,
            "192.0.2.1:27975".parse::<std::net::SocketAddr>().unwrap()
        );

        // quic_addr 留空时退回 server_addr:server_port，同样经 dnsServer。
        let fallback_cfg = ClientConfig {
            server_addr: "nlink-fallback.test".into(),
            server_port: 27976,
            dns_server: dns_addr.to_string(),
            ..Default::default()
        };
        let fallback_addr = tokio::time::timeout(TEST_GUARD, nlink_quic_server_addr(&fallback_cfg))
            .await
            .expect("NLink 回退地址 DNS 解析等待超时")
            .expect("NLink 回退地址也应经 dnsServer 解析");
        assert_eq!(
            fallback_addr,
            "192.0.2.1:27976".parse::<std::net::SocketAddr>().unwrap()
        );
    }

    /// 回归（Round 10）：`proxyURL` 的主机名原先由 net_proxy 用系统 DNS 解析，
    /// `dnsServer` 不生效。mock DNS 返回「黑洞 A 在前、127.0.0.1 在后」，并
    /// 起一个只回 200 的假 HTTP 代理：`raw_connect` 必须经自定义 DNS 连上它。
    #[tokio::test]
    async fn proxy_url_host_uses_dns_server() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = listener.local_addr().unwrap();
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
                head.starts_with("CONNECT "),
                "应收到 CONNECT 请求，实际：{head}"
            );
            s.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .await
                .unwrap();
        });
        let (dns_addr, _seen) = spawn_custom_multi_record_dns().await;
        let cfg = ClientConfig {
            server_addr: "example.com".into(),
            server_port: 7000,
            proxy_url: format!("http://proxy-dns-only.test:{}", proxy.port()),
            dns_server: dns_addr.to_string(),
            // 20 秒总超时 → 12 秒拨号预算：高负载下不因 2 秒预算提前超时。
            dial_server_timeout: 20,
            tls_enable: false,
            ..Default::default()
        };
        let started = Instant::now();
        let _stream = tokio::time::timeout(TEST_GUARD, raw_connect(&cfg))
            .await
            .expect("proxyURL 主机名解析不应超时")
            .expect("proxyURL 主机名应经 dnsServer 解析并连上 mock 代理");
        assert!(
            started.elapsed() < Duration::from_secs(15),
            "黑洞首地址不应吃光代理拨号预算（实际 {:?}）",
            started.elapsed()
        );
        proxy_task.await.unwrap();
    }

    /// 回归（Round 10）：内网 `local_addr` 的主机名同样走 `dnsServer` 感知的
    /// 多地址 Happy Eyeballs（`connect_resolved` 而不是系统 DNS 的首地址）。
    #[tokio::test]
    async fn local_target_host_uses_dns_server_and_falls_back() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                drop(stream);
            }
        });
        let (dns_addr, _seen) = spawn_custom_multi_record_dns().await;
        let (chosen, _stream) = tokio::time::timeout(
            TEST_GUARD,
            connect_resolved(
                &format!("local-dns-only.test:{}", live.port()),
                &dns_addr.to_string(),
                None,
            ),
        )
        .await
        .expect("local_addr 解析不应超时")
        .expect("local_addr 应能经 dnsServer 解析并回退到可达地址");
        assert_eq!(chosen, live);
    }

    /// HTTP Upgrade 的 Host authority 与 WebSocket 同口径：显式 host 优先；
    /// TLS 协议取 tls.serverName（留空回退 serverAddr，不带端口）；明文取
    /// serverAddr:serverPort；IPv6 加方括号并去掉 zone。
    #[test]
    fn http_upgrade_host_authority_matches_websocket_style() {
        let mut cfg = ClientConfig {
            transport_protocol: "http-upgrade".into(),
            server_addr: "127.0.0.1".into(),
            server_port: 7000,
            ..Default::default()
        };
        assert_eq!(http_upgrade_host_authority(&cfg), "127.0.0.1:7000");

        cfg.http_upgrade.host = "edge.example.com".into();
        assert_eq!(http_upgrade_host_authority(&cfg), "edge.example.com");

        cfg.http_upgrade.host.clear();
        cfg.server_addr = "::1".into();
        assert_eq!(http_upgrade_host_authority(&cfg), "[::1]:7000");

        let mut tls = ClientConfig {
            transport_protocol: "http-upgrade-tls".into(),
            server_addr: "127.0.0.1".into(),
            server_port: 7000,
            tls_server_name: "up.example.com".into(),
            ..Default::default()
        };
        assert_eq!(http_upgrade_host_authority(&tls), "up.example.com");
        tls.tls_server_name.clear();
        assert_eq!(http_upgrade_host_authority(&tls), "127.0.0.1");
        tls.server_addr = "fe80::1%55".into();
        assert_eq!(http_upgrade_host_authority(&tls), "[fe80::1]");
    }

    /// `raw_connect` 选到 `http-upgrade` 时：明文发 HTTP/1.1 GET（绝不发
    /// WebSocket 帧），Host/Connection/Upgrade/Sec-WebSocket-* 头齐全，升级后
    /// 返回的是裸字节流（2 KiB 任意字节原样往返）。
    #[tokio::test]
    async fn raw_connect_http_upgrade_uses_http_handshake_and_raw_stream() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let port = addr.port();
        let server = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            let mut chunk = [0u8; 1024];
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = s.read(&mut chunk).await.unwrap();
                assert!(n > 0, "客户端在请求头发完前断开");
                head.extend_from_slice(&chunk[..n]);
            }
            let text = String::from_utf8_lossy(&head).to_string();
            assert!(
                text.starts_with("GET /custom-upgrade HTTP/1.1\r\n"),
                "升级请求行不对（plain 不应先做 TLS/WS）：{text}"
            );
            assert!(
                text.contains(&format!("\r\nHost: 127.0.0.1:{port}\r\n")),
                "{text}"
            );
            assert!(text.contains("\r\nConnection: Upgrade\r\n"), "{text}");
            assert!(text.contains("\r\nUpgrade: websocket\r\n"), "{text}");
            let lower = text.to_ascii_lowercase();
            assert!(lower.contains("\r\nsec-websocket-key: "), "{text}");
            assert!(
                lower.contains("\r\nsec-websocket-version: 13\r\n"),
                "{text}"
            );
            assert!(
                text.contains(&format!("\r\nOrigin: http://127.0.0.1:{port}\r\n")),
                "{text}"
            );
            s.write_all(
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
            )
            .await
            .unwrap();
            // 任意字节（不像合法 WS 帧）都必须原样作为裸流交付。
            let mut payload = [0u8; 2048];
            for (i, b) in payload.iter_mut().enumerate() {
                *b = (i % 251) as u8;
            }
            s.write_all(&payload).await.unwrap();
            s.flush().await.unwrap();
            let mut echoed = [0u8; 2048];
            s.read_exact(&mut echoed).await.unwrap();
            assert_eq!(echoed, payload);
        });

        let cfg = ClientConfig {
            server_addr: "127.0.0.1".into(),
            server_port: i64::from(port),
            tls_enable: false,
            transport_protocol: "http-upgrade".into(),
            http_upgrade: http_upgrade::HttpUpgradeConfig {
                path: "/custom-upgrade".into(),
                upgrade: "websocket".into(),
                ..Default::default()
            },
            ..Default::default()
        };
        let mut stream = tokio::time::timeout(TEST_GUARD, raw_connect(&cfg))
            .await
            .expect("raw_connect 不应超时")
            .expect("raw_connect 应完成 HTTP Upgrade");
        let mut payload = [0u8; 2048];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = (i % 251) as u8;
        }
        let mut back = [0u8; 2048];
        stream.read_exact(&mut back).await.unwrap();
        assert_eq!(back, payload, "升级后应收到服务端 101 之后的裸字节");
        stream.write_all(&payload).await.unwrap();
        stream.flush().await.unwrap();
        server.await.unwrap();
    }

    /// `raw_connect` 的 TLS 套壳顺序：`http-upgrade-tls` 强制 TLS（即使
    /// tls.enable=false）；明文 `http-upgrade` 在 tls.enable=true 时也先 TLS。
    /// 服务端必须先在 TLS 里看到 `GET {path} HTTP/1.1`，再回 101；101 后
    /// 紧跟的字节同样按裸流保留。
    #[tokio::test]
    async fn raw_connect_http_upgrade_tls_orders_tls_then_http_upgrade() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        for (protocol, tls_enable) in [("http-upgrade-tls", false), ("http-upgrade", true)] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (tcp, _) = listener.accept().await.unwrap();
                let acceptor = tokio_rustls::TlsAcceptor::from(
                    frpx_common::frp::tls::server_config().expect("测试 TLS 服务端配置"),
                );
                let mut tls = tokio::time::timeout(Duration::from_secs(10), acceptor.accept(tcp))
                    .await
                    .expect("TLS 服务端握手超时")
                    .expect("客户端必须先做 TLS 握手");
                let mut head = Vec::new();
                let mut chunk = [0u8; 1024];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = tls.read(&mut chunk).await.unwrap();
                    assert!(n > 0, "TLS 里在 HTTP 请求头发完前断开");
                    head.extend_from_slice(&chunk[..n]);
                }
                let text = String::from_utf8_lossy(&head).to_string();
                assert!(
                    text.starts_with("GET /tls-upgrade HTTP/1.1\r\n"),
                    "TLS 解密后的首部应为 HTTP GET：{text}"
                );
                assert!(text.contains("\r\nUpgrade: frp\r\n"), "{text}");
                assert!(!text.to_ascii_lowercase().contains("sec-websocket-key"));
                tls.write_all(
                    b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: frp\r\nConnection: Upgrade\r\n\r\ntls-early",
                )
                .await
                .unwrap();
                tls.flush().await.unwrap();
                let mut tail = [0u8; 4];
                tls.read_exact(&mut tail).await.unwrap();
                assert_eq!(&tail, b"ping");
            });

            let cfg = ClientConfig {
                server_addr: "127.0.0.1".into(),
                server_port: i64::from(addr.port()),
                tls_enable,
                transport_protocol: protocol.into(),
                http_upgrade: http_upgrade::HttpUpgradeConfig {
                    path: "/tls-upgrade".into(),
                    upgrade: "frp".into(),
                    ..Default::default()
                },
                ..Default::default()
            };
            let mut stream = tokio::time::timeout(TEST_GUARD, raw_connect(&cfg))
                .await
                .unwrap_or_else(|_| panic!("{protocol}: raw_connect 超时"))
                .unwrap_or_else(|e| panic!("{protocol}: raw_connect 失败：{e:#}"));
            let mut early = [0u8; 9];
            stream.read_exact(&mut early).await.unwrap();
            assert_eq!(&early, b"tls-early", "{protocol}: 101 后的字节不能丢");
            stream.write_all(b"ping").await.unwrap();
            stream.flush().await.unwrap();
            server.await.unwrap();
        }
    }

    /// F5：走 `proxyURL` 时不在本地解析 `serverAddr`（目标主机名交给代理，
    /// 只对代理可见的内网域名也能连通），同时 `connectServerLocalIP` 必须
    /// 作用在**连到代理的 TCP** 上（官方 `WithLocalAddr` 语义）。
    #[tokio::test]
    async fn proxy_url_defers_target_resolution_and_applies_local_bind() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy = listener.local_addr().unwrap();
        // Linux/Windows 整个 127/8 可用；macOS 默认只配置 127.0.0.1，回环别名
        // 可能绑定失败，此时退回本机回环地址仍能验证 proxyURL 不解析目标主机名。
        let local_ip = if tokio::net::TcpListener::bind("127.0.0.2:0").await.is_ok() {
            "127.0.0.2"
        } else {
            "127.0.0.1"
        };
        let seen_peer = Arc::new(std::sync::Mutex::new(None));
        let seen_peer2 = seen_peer.clone();
        let proxy_task = tokio::spawn(async move {
            let (mut s, peer) = listener.accept().await.unwrap();
            *seen_peer2.lock().unwrap() = Some(peer.ip());
            let mut buf = Vec::new();
            let mut tmp = [0u8; 512];
            while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = s.read(&mut tmp).await.unwrap();
                assert!(n > 0, "代理客户端在发完 CONNECT 前就关闭了连接");
                buf.extend_from_slice(&tmp[..n]);
            }
            let head = String::from_utf8_lossy(&buf).to_string();
            assert!(
                head.starts_with("CONNECT proxy-only-target.invalid:7000 "),
                "CONNECT 必须原样携带目标主机名（不能是本地解析后的地址）：{head}"
            );
            s.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .await
                .unwrap();
            s
        });

        let cfg = ClientConfig {
            server_addr: "proxy-only-target.invalid".into(),
            server_port: 7000,
            proxy_url: format!("http://127.0.0.1:{}", proxy.port()),
            connect_server_local_ip: local_ip.into(),
            dial_server_timeout: 20,
            tls_enable: false,
            ..Default::default()
        };
        let _stream = tokio::time::timeout(TEST_GUARD, raw_connect(&cfg))
            .await
            .expect("proxyURL 路径不应因本地解析目标主机名而卡住")
            .expect("走代理时应成功（目标域名仅代理侧可解析）");
        assert_eq!(
            *seen_peer.lock().unwrap(),
            Some(local_ip.parse::<std::net::IpAddr>().unwrap()),
            "connectServerLocalIP 必须绑定到连代理的 TCP 上（官方 WithLocalAddr 语义）"
        );
        let _proxy_stream = proxy_task.await.unwrap();
    }

    /// F2：`transport.quic.*` 字段按官方 `QUICOptions` 映射到 quinn 参数
    /// （0 按 `util.EmptyOr` 回落默认 10s/30s/100000）。
    #[test]
    fn quic_transport_options_mapping_matches_official() {
        let cfg = ClientConfig {
            quic_keepalive_period: 3,
            quic_max_idle_timeout: 5,
            quic_max_incoming_streams: 7,
            ..Default::default()
        };
        let o = quic_transport_options(&cfg);
        assert_eq!(o.keepalive_period, Duration::from_secs(3));
        assert_eq!(o.max_idle_timeout, Duration::from_secs(5));
        assert_eq!(o.max_incoming_streams, 7);

        let zero = quic_transport_options(&ClientConfig::default());
        assert_eq!(zero.keepalive_period, Duration::from_secs(10));
        assert_eq!(zero.max_idle_timeout, Duration::from_secs(30));
        assert_eq!(zero.max_incoming_streams, 100_000);
    }
}
