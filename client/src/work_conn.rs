//! 工作连接数据面：`StartWorkConn` 之后的内网转发。
//!
//! 职责：按需起一条工作连接（`spawn_work_conn`），握手后按代理类型分流到 UDP
//! 转发器、插件或内网 TCP，并处理 PROXY 头、加密 / 压缩与限速。
//! 并发/所有权契约：每条工作连接是一个独立 `tokio::spawn` 任务，持有
//! `Arc<ServerLink>`、run_id、`ProxyTable` 与健康检查器；任务之间不共享可变缓冲，
//! 连接结束即释放。
//! 不变量：服务端下发的 `proxy_name` 必须经 `resolve_uploaded_proxy` 剥前缀；
//! 启用限流 / 加解密 / 压缩时，握手残留 `leftover` 必须先拼回 work 流，再
//! 统一包 `ProxyStream` 与 `ThrottledStream`（纯明文无限流才允许直写）。

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use frpx_common::{
    frp::{
        conn::{self, FrpConn},
        msg,
        stream::BoxStream,
        v1, wire, WireVersion,
    },
    proxy_protocol, throttle, util,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing::debug;

use crate::{
    health,
    link::ServerLink,
    nlink, plugin, registry,
    session::{current_credential, resolve_uploaded_proxy},
    udp_proxy,
};

pub(crate) fn spawn_work_conn(
    link: Arc<ServerLink>,
    run_id: Arc<String>,
    proxies: registry::ProxyTable,
    health: Arc<health::Monitor>,
    nlink: Arc<nlink::ClientNLink>,
    p2p_route: Option<Arc<crate::p2p::P2PRoute>>,
) {
    tokio::spawn(async move {
        if let Err(e) = work_conn_flow(link, run_id, proxies, health, nlink, p2p_route).await {
            debug!("工作连接结束：{e:#}");
        }
    });
}

/// 客户端（frpc）在这条代理上应执行的带宽限流速率。
///
/// `server` 模式返回 0（由 frps 的代理级 limiter 执行），其余模式
/// （默认空值 / `client`）保持旧行为由 frpc 本地限流。
/// [`registry::ProxyTable`] 在插入代理时用这个入口决定要不要建共享 limiter；
/// work_conn、udp/sudp、插件与 P2P 直连都从表里取同一份。
pub(crate) fn client_bandwidth_limit(proxy: &frpx_common::config::ProxyConfig) -> u64 {
    throttle::client_bandwidth_limit(&proxy.bandwidth_limit, &proxy.bandwidth_limit_mode)
}

/// 给一条工作流套上**代理级共享**限流器（`None` = 不限）。
///
/// 限流器来自 [`registry::ProxyTable::bandwidth_limiter`]，同一条代理的所有
/// 工作连接、UDP/SUDP 数据面、插件流与 P2P 直连拿的是同一个 `Arc`；不能
/// 在这里按连接新建，否则并发 N 条连接时总速率会变成 N × bandwidthLimit。
fn apply_proxy_limiter(
    stream: BoxStream,
    limiter: &Option<Arc<throttle::SharedLimiter>>,
) -> BoxStream {
    match limiter {
        Some(lim) => Box::pin(throttle::ThrottledStream::new(stream, lim.clone())),
        None => stream,
    }
}

/// 数据面加密 / 压缩（官方 `transport.useEncryption` / `useCompression`）。
///
/// 密钥是控制通道 token 派生（官方 `EncryptionKey()`）——只有 P2P 直连的
/// 数据流用 `secretKey`（见 [`crate::p2p::wrap_p2p_data_stream`]），两者别混。
/// 两个开关都没开时原样返回，保证不多走一个字节。
fn wrap_work_stream(stream: BoxStream, eff_enc: bool, eff_comp: bool, token: &str) -> BoxStream {
    if !eff_enc && !eff_comp {
        return stream;
    }
    let key = eff_enc.then(|| v1::derive_key(token.as_bytes()));
    Box::pin(frpx_common::frp::proxy_stream::ProxyStream::new(
        stream, key, eff_comp,
    ))
}

/// 把 `StartWorkConn` 的残留字节并回工作流，套上数据面加密 / 压缩与代理级
/// 限流后，与内网连接双向转发。
///
/// `leftover` 是读 `StartWorkConn` 时随 16 KiB `fill()` 一起读进来的
/// frps → frpc 字节，可能已经是密文 / 压缩流前缀。只要启用了限流或
/// 加密 / 压缩，就必须先拼回工作流，不能直接写给 `local_stream`：
/// * 明文 + 限流：直接写会绕过 `ThrottledStream`，client 模式
///   `bandwidthLimit` 每条工作连接会少扣最多约 16 KiB（Round 21 common-throttle）；
/// * 加密 / 压缩：直接写会把密文 / 压缩前缀当明文喂给内网服务。
///
/// 三者都没启用（无限流、纯明文）时保留旧的直写路径：没有可绕过的包装，且
/// 能让 `relay_between` 继续把两端识别为裸 `TcpStream` 走 io_uring 快路径
/// （前缀未消费的 `PrefixedStream` 会让 `raw_tcp_pair` 退回 epoll）。
async fn relay_work_conn(
    mut local_stream: BoxStream,
    work: BoxStream,
    leftover: Vec<u8>,
    eff_enc: bool,
    eff_comp: bool,
    token: &str,
    limiter: &Option<Arc<throttle::SharedLimiter>>,
) -> std::io::Result<(u64, u64)> {
    if limiter.is_none() && !eff_enc && !eff_comp {
        if !leftover.is_empty() {
            local_stream.write_all(&leftover).await?;
        }
        let mut work = work;
        return util::relay_between(&mut work, &mut local_stream).await;
    }

    let work: BoxStream = if leftover.is_empty() {
        work
    } else {
        Box::pin(frpx_common::frp::stream::PrefixedStream::new(
            leftover, work,
        ))
    };
    // 包装顺序：PrefixedStream → ProxyStream → ThrottledStream（由
    // `relay_throttled_shared` 套上）。限流在最外层，因此 leftover 也会在
    // 被读出时进入同一个共享令牌桶。
    let mut work = wrap_work_stream(work, eff_enc, eff_comp, token);
    match limiter {
        Some(lim) => throttle::relay_throttled_shared(local_stream, work, lim.clone()).await,
        None => util::relay_between(&mut work, &mut local_stream).await,
    }
}

/// 官方 NatHole 信令工作连接上等待 `NatHoleSid` 的上限。
///
/// 服务端在 `StartWorkConn` 之后立即写 `NatHoleSid`（同一条 TCP，两帧可能
/// 粘在一起或分开到达）；沿用原先的 5 秒上限，避免比旧行为更早误判。
/// 中继连接不走这个等待（见 [`nathole_sid_wait`]），有数据时也会立刻结束探测。
const NATHOLE_SID_WAIT: Duration = Duration::from_secs(5);

/// 这条 xtcp 工作连接是否值得等 `NatHoleSid`。
///
/// 官方 NatHole 的 `StartWorkConn` 由 `GetWorkConnFromPool(nil, nil)` 发出，
/// **不带访客地址**；中继路径（`spawn_bridge`）会带 `src_addr`（至少是
/// `0.0.0.0`）。因此中继连接一收到 `StartWorkConn` 就可以直接继续转发，
/// 不必空等 5 秒；即便元数据看起来像 NatHole，只要首帧不是 `NatHoleSid`，
/// [`peek_nat_hole_sid`] 也会把读到的字节原样还回去继续走中继。
fn nathole_sid_wait(start: &msg::StartWorkConn) -> Duration {
    if start.src_addr.trim().is_empty() && start.src_port == 0 {
        NATHOLE_SID_WAIT
    } else {
        Duration::ZERO
    }
}

/// `peek_nat_hole_sid` 的判定结果。
enum NatHolePeek {
    /// 首帧是 `NatHoleSid`：官方 NatHole 信令连接。
    Sid(String),
    /// 不是 `NatHoleSid`：把探测期间读到的字节原样放在 `prefix`，继续中继。
    Relay { stream: BoxStream, prefix: Vec<u8> },
}

/// `buf` 是否以一条 `NatHoleSid` 帧开头。
enum PrefixClass {
    /// 完整且可解析的 `NatHoleSid`。
    Complete(String),
    /// 目前只读到帧头 / 半帧，还可能是 `NatHoleSid`。
    Pending,
    /// 确定不是 `NatHoleSid`。
    No,
}

/// 不消费数据的 `NatHoleSid` 前缀判定（v1 / v2 各自的帧格式）。
///
/// 只有「类型对、长度合法、JSON 也能解析成 `NatHoleSid`」才算完整命中；
/// 其余任何情况都归入 `No`，由调用方把字节还给中继流。
fn classify_nat_hole_prefix(buf: &[u8], wire_version: WireVersion) -> PrefixClass {
    match wire_version {
        WireVersion::V1 => {
            if buf.is_empty() {
                return PrefixClass::Pending;
            }
            if buf[0] != v1::TYPE_NAT_HOLE_SID {
                return PrefixClass::No;
            }
            if buf.len() < 9 {
                return PrefixClass::Pending;
            }
            let mut len_bytes = [0u8; 8];
            len_bytes.copy_from_slice(&buf[1..9]);
            let len = i64::from_be_bytes(len_bytes);
            if !(0..=v1::DEFAULT_MAX_MSG_LENGTH).contains(&len) {
                return PrefixClass::No;
            }
            let len = len as usize;
            if buf.len() < 9 + len {
                return PrefixClass::Pending;
            }
            match serde_json::from_slice::<msg::NatHoleSid>(&buf[9..9 + len]) {
                Ok(sid) => PrefixClass::Complete(sid.sid),
                Err(_) => PrefixClass::No,
            }
        }
        WireVersion::V2 => {
            const HEADER: usize = 8;
            // 帧头：type u16 | flags u16 | length u32，全大端。
            if !buf.is_empty() && buf[0] != (wire::FRAME_MESSAGE >> 8) as u8 {
                return PrefixClass::No;
            }
            if buf.len() >= 2 && buf[1] != (wire::FRAME_MESSAGE & 0xff) as u8 {
                return PrefixClass::No;
            }
            if buf.len() >= 4 && (buf[2] != 0 || buf[3] != 0) {
                return PrefixClass::No;
            }
            if buf.len() < HEADER {
                return PrefixClass::Pending;
            }
            let len = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]) as usize;
            // payload = 消息类型 u16 + JSON；NatHoleSid 的 JSON 很小。
            if !(2..=wire::MAX_FRAME_PAYLOAD).contains(&len) {
                return PrefixClass::No;
            }
            if buf.len() < HEADER + 2 {
                return PrefixClass::Pending;
            }
            if u16::from_be_bytes([buf[HEADER], buf[HEADER + 1]]) != msg::TYPE_NAT_HOLE_SID {
                return PrefixClass::No;
            }
            if buf.len() < HEADER + len {
                return PrefixClass::Pending;
            }
            match serde_json::from_slice::<msg::NatHoleSid>(&buf[HEADER + 2..HEADER + len]) {
                Ok(sid) => PrefixClass::Complete(sid.sid),
                Err(_) => PrefixClass::No,
            }
        }
    }
}

/// 非破坏性地探一下工作连接首帧是不是 `NatHoleSid`。
///
/// * 命中 → `Sid`（官方 NatHole 路径）；
/// * 不是 → `Relay`，`prefix` 是探测期间读到的**全部**字节，必须由调用方
///   拼回流的最前面（加密 / 压缩场景尤其不能丢，否则解出来是坏的）。
///
/// `wait == Duration::ZERO`（中继元数据）时只在 `leftover` 里做纯判定，不额外
/// 阻塞；`wait > 0`（NatHole 元数据）时最多等到 `wait`，一旦已能确定不是
/// `NatHoleSid`（或读到用户数据）就立刻返回中继，不会空等满额。
async fn peek_nat_hole_sid(
    mut stream: BoxStream,
    leftover: Vec<u8>,
    wire_version: WireVersion,
    wait: Duration,
) -> NatHolePeek {
    let mut buf = leftover;
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        match classify_nat_hole_prefix(&buf, wire_version) {
            PrefixClass::Complete(sid) => return NatHolePeek::Sid(sid),
            PrefixClass::No => {
                return NatHolePeek::Relay {
                    stream,
                    prefix: buf,
                }
            }
            PrefixClass::Pending => {
                if tokio::time::Instant::now() >= deadline {
                    return NatHolePeek::Relay {
                        stream,
                        prefix: buf,
                    };
                }
                let mut chunk = [0u8; 1024];
                match tokio::time::timeout_at(deadline, stream.read(&mut chunk)).await {
                    Ok(Ok(0)) | Ok(Err(_)) | Err(_) => {
                        return NatHolePeek::Relay {
                            stream,
                            prefix: buf,
                        };
                    }
                    Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
                }
            }
        }
    }
}

/// 构造要写给内网服务的 PROXY 协议头，并返回解析后的 `(src, dst, header)`。
///
/// `dst_addr` 为空时照抄官方回落 `127.0.0.1`。与 IPv6（或双栈 `::ffff:`）来源
/// 混用时不能报错：`proxy_protocol::encode` 会按 go-proxyproto v0.15 的规则
/// 选 `TCP6`/`AF_INET6`，并把 IPv4 那一侧写成 `::ffff:a.b.c.d`。
async fn build_proxy_header(
    start: &frpx_common::frp::msg::StartWorkConn,
    ver: &str,
    dns_server: &str,
) -> Result<(SocketAddr, SocketAddr, Vec<u8>)> {
    let dst_ip = if start.dst_addr.trim().is_empty() {
        "127.0.0.1".to_string()
    } else {
        start.dst_addr.clone()
    };
    let src = frpx_common::dns::resolve_addr_with(
        dns_server,
        &format!("{}:{}", start.src_addr, start.src_port),
    )
    .await
    .with_context(|| format!("解析 PROXY 头源地址 {} 失败", start.src_addr))?;
    let dst =
        frpx_common::dns::resolve_addr_with(dns_server, &format!("{}:{}", dst_ip, start.dst_port))
            .await
            .with_context(|| format!("解析 PROXY 头目的地址 {dst_ip} 失败"))?;
    let head = proxy_protocol::encode(&src, &dst, ver)
        .with_context(|| format!("生成 PROXY {ver} 头失败"))?;
    Ok((src, dst, head))
}

/// 建立一条工作连接：取流 -> NewWorkConn -> 等 StartWorkConn -> 连内网服务 -> 双向转发。
async fn work_conn_flow(
    link: Arc<ServerLink>,
    run_id: Arc<String>,
    proxies: registry::ProxyTable,
    health: Arc<health::Monitor>,
    nlink: Arc<nlink::ClientNLink>,
    p2p_route: Option<Arc<crate::p2p::P2PRoute>>,
) -> Result<()> {
    let stream = link.connect().await?;

    let ts = util::now_unix_secs() as i64;
    // 每次建工作连接都现取一次凭证：OIDC 的 access token 会过期。
    //   token 模式 → `auth_key(token, ts)`；OIDC 模式 → 原始 JWT。
    //   0.7.6 及以前这里固定用 `link.cfg.token` 派生，OIDC 部署下服务端
    //   会以「不是合法的 JWT」拒掉每一条工作连接。
    let cred = current_credential(&link.cfg, &link.token_source).await?;
    // NLink 身份令牌：协商了才带（`identity()` 为 None 时字段不出现）。
    let identity = nlink.identity();
    let (mut work, mut leftover, start) = conn::client_work_conn_with(
        stream,
        link.wire,
        &run_id,
        &cred,
        ts,
        identity.as_deref(),
        // 握手连接同样继承控制会话协商出的 v1 消息上限：长名代理的
        // `StartWorkConn` 会超过默认 10,240，必须按协商值收发。
        link.v1_max_msg_len(),
    )
    .await?;

    // 服务端下发的名字是**线上全名**（带 `{user}.` 前缀），本地映射表按配置里的
    // 原始 `name` 建 —— 统一走 `resolve_uploaded_proxy`。
    let (proxy_name, proxy) =
        resolve_uploaded_proxy(&link.cfg.wire_user(), &start.proxy_name, &proxies)
            .ok_or_else(|| anyhow!("服务端指定了未知代理：{}", start.proxy_name))?;
    let proxy = proxy.clone();

    // 代理级共享限流器：同一代理的所有工作连接 / UDP·SUDP 数据面 / 插件流 /
    // P2P 直连共用这一份。`server` 模式或未配置限额时是 `None`（客户端不限）。
    let limiter = proxies.bandwidth_limiter(&proxy_name);

    // 数据面加密 / 压缩：客户端级 `[transport]` 开关与 FrpX 代理级开关取或。
    // 必须在 udp / plugin 的提前返回**之前**算好，否则这两个分支既没有限流
    // 也没有加解密。
    let eff_enc = proxy.use_encryption || link.cfg.use_encryption;
    let eff_comp = proxy.use_compression || link.cfg.use_compression;

    // 官方 NatHole：xtcp provider 收到 StartWorkConn 后先读工作连接上的
    // `NatHoleSid`，再在控制连接回 `NatHoleClient`。私有 RTNL 路径
    // （未配置 natHoleStunServer）没有这条消息，保持旧行为。
    //
    // 但 xtcp 也可能回退到中继：中继工作连接只有 `StartWorkConn`，之后
    // 直接是用户字节。必须先**非破坏性**地探首帧；不是 `NatHoleSid` 就把
    // 读到的字节原样拼回流里继续中继，而不是 `bail!`。
    if proxy.proxy_type == "xtcp" && !link.cfg.nat_hole_stun_server.trim().is_empty() {
        if let Some(route) = p2p_route.clone() {
            match peek_nat_hole_sid(work, leftover, link.wire, nathole_sid_wait(&start)).await {
                NatHolePeek::Sid(sid) => {
                    return crate::p2p::official_provider(
                        &route,
                        &link.cfg,
                        &proxy,
                        &sid,
                        &health,
                        &link,
                        &proxy_name,
                        &start,
                        limiter.clone(),
                    )
                    .await;
                }
                NatHolePeek::Relay { stream, prefix } => {
                    debug!(
                        proxy = %start.proxy_name,
                        "xtcp 工作连接首帧不是 NatHoleSid，按中继转发"
                    );
                    work = stream;
                    leftover = prefix;
                }
            }
        }
    }

    // 健康检查不通过：直接拒掉这条工作连接，让用户去连别的后端
    if !health.is_healthy(&proxy_name) {
        anyhow::bail!("代理 [{proxy_name}] 健康检查未通过，暂不提供服务");
    }

    // UDP / SUDP 代理：工作连接上跑的是 UdpPacket 消息，交给专门的转发器。
    // SUDP（secret UDP）的数据面与普通 UDP 完全一致——都是一条专用工作连接
    // 上跑 UdpPacket 帧；差别只在它没有公网端口、访问方走 visitor 通道进来。
    if matches!(proxy.proxy_type.as_str(), "udp" | "sudp") {
        let mut udp_stream: frpx_common::frp::stream::BoxStream = if leftover.is_empty() {
            work
        } else {
            Box::pin(frpx_common::frp::stream::PrefixedStream::new(
                leftover, work,
            ))
        };
        udp_stream = wrap_work_stream(udp_stream, eff_enc, eff_comp, link.cfg.effective_token());
        // 限流套在 UdpPacket 帧流上（原先这里在 limiter 之前就 return，udp /
        // sudp 的 bandwidthLimit 完全不生效）。
        udp_stream = apply_proxy_limiter(udp_stream, &limiter);
        if let Some(lim) = &limiter {
            debug!(
                proxy = %start.proxy_name,
                limit = lim.rate(),
                "UDP 数据面按 {} 字节/秒限速",
                lim.rate()
            );
        }
        let mut udp_conn = FrpConn::new(udp_stream, link.wire);
        // 继承控制会话协商出的 UDP 能力：二进制 codec + v1 `udp_large` 上限。
        link.apply_udp_caps(&mut udp_conn);
        return udp_proxy::run(
            udp_conn,
            proxy.local_addr.clone(),
            proxy_name.to_string(),
            frpx_common::config::clamp_udp_packet_size(link.cfg.udp_packet_size),
            &link.cfg.dns_server,
            // 官方 client/proxy/udp.go 与 sudp.go 都把代理的
            // `transport.proxyProtocolVersion` 交给 UDP Forwarder；普通 udp
            // 与 sudp provider 共用同一条本地 UDP 转发路径。
            proxy.proxy_protocol_version(),
        )
        .await;
    }

    // 插件：工作连接直接接到插件上，不再连内网服务
    if let Some(built) = plugin::Plugin::from_proxy(&proxy) {
        let plug = built.with_context(|| format!("代理 [{}] 的插件配置有误", proxy.name))?;
        debug!(proxy = %start.proxy_name, "工作连接交给插件处理");
        // 真实客户端地址来自服务端下发的 `src_addr/src_port`：只有它能写进
        // `X-Forwarded-For`（工作连接的对端是 frps 自己，那是 `127.0.0.1`）。
        //
        // 配了 `proxyProtocolVersion` 时还要把 PROXY 头一并构造好交给插件：
        // 官方 `HandleTCPWorkConnection` 先建 `connInfo.ProxyProtocolHeader`
        // 再调插件 `Handle`，`unix_domain_socket` / `tls2raw` 会把它写给自己
        // 的本地上游。普通 TCP 转发不会用 Ctx 里的头，后面仍走原来的
        // `build_proxy_header` 分支（两条路径共用同一份编码/解析逻辑）。
        let (src, proxy_header) = if start.src_addr.is_empty() || start.src_port == 0 {
            (None, None)
        } else if let Some(ver) = proxy.proxy_protocol_version() {
            let (src, _dst, head) = build_proxy_header(&start, ver, &link.cfg.dns_server).await?;
            (Some(src), Some(head))
        } else {
            (
                frpx_common::dns::resolve_addr_with(
                    &link.cfg.dns_server,
                    &format!("{}:{}", start.src_addr, start.src_port),
                )
                .await
                .ok(),
                None,
            )
        };
        let ctx = plugin::Ctx {
            proxy_name: &start.proxy_name,
            src,
            dns_server: &link.cfg.dns_server,
            proxy_header,
        };
        // 插件分支同样要经过 leftover 还原、加解密与代理级限流：原先它在
        // 这些步骤之前就 return，插件代理的 bandwidthLimit 等于没配。
        let stream: BoxStream = if leftover.is_empty() {
            work
        } else {
            Box::pin(frpx_common::frp::stream::PrefixedStream::new(
                leftover, work,
            ))
        };
        let stream = wrap_work_stream(stream, eff_enc, eff_comp, link.cfg.effective_token());
        let stream = apply_proxy_limiter(stream, &limiter);
        if let Some(lim) = &limiter {
            debug!(
                proxy = %start.proxy_name,
                limit = lim.rate(),
                "插件数据面按 {} 字节/秒限速",
                lim.rate()
            );
        }
        return plug.serve(stream, Vec::new(), &ctx).await;
    }

    let local_addr = &proxy.local_addr;
    let (local, mut local_stream) =
        crate::dial::connect_resolved(local_addr, &link.cfg.dns_server, None)
            .await
            .with_context(|| format!("连接内网服务 {local_addr} 失败"))?;

    let _forwarded_peer = if proxy.proxy_type == "tcp" {
        crate::reports::track(&local_stream, &start.src_addr, start.src_port)
    } else {
        None
    };
    debug!(proxy = %start.proxy_name, %local, "工作连接已建立，开始转发");

    // ---- PROXY 协议：把真实客户端地址告诉内网服务 ----
    //
    // 不加这一段，后端看到的对端永远是从 frpc 自己发起的连接，来源地址变成
    // `127.0.0.1` —— 于是所有按 IP 做的限流 / 审计 / 风控全部失效。
    //
    // 头**写在内网服务这一侧**（顺序：先 PROXY 头，再真实业务数据），
    // 与官方 frpc 的 `HandleTCPWorkConnection` 完全一致：
    //
    // ```go
    // if baseCfg.Transport.ProxyProtocolVersion != "" && m.SrcAddr != "" && m.SrcPort != 0 {
    //     header := netpkg.BuildProxyProtocolHeaderStruct(connInfo.SrcAddr, connInfo.DstAddr, ...)
    // }
    // ...
    // if connInfo.ProxyProtocolHeader != nil {
    //     connInfo.ProxyProtocolHeader.WriteTo(localConn)
    // }
    // ```
    //
    // dst 的取值也照抄官方：`StartWorkConn.dst_addr` 为空时**回落 `127.0.0.1`**
    // （`if m.DstAddr == "" { m.DstAddr = "127.0.0.1" }`）。别自作聪明改用
    // `local_addr` 里的主机名 —— 官方就是回落到回环地址，后端收到的目的地址
    // 与真 frpc 不一致，会让"和官方行为对拍"这件事失去意义。
    if let Some(ver) = proxy.proxy_protocol_version() {
        if start.src_addr.is_empty() || start.src_port == 0 {
            debug!(
                proxy = %start.proxy_name,
                "服务端没下发来源地址（官方 frps 才有），PROXY 头跳过"
            );
        } else {
            let (src, dst, head) = build_proxy_header(&start, ver, &link.cfg.dns_server).await?;
            local_stream
                .write_all(&head)
                .await
                .context("向内网服务写 PROXY 头失败")?;
            debug!(
                proxy = %start.proxy_name,
                version = ver,
                %src,
                %dst,
                "已向内网服务发送 PROXY 协议头"
            );
        }
    }

    // leftover 是读 StartWorkConn 时多读到的字节，它属于 **frps → frpc** 方向。
    // 只要启用了限流或加密 / 压缩，就必须当作 work 流的前缀拼回去，交给
    // `relay_work_conn` 统一包 `ProxyStream` 和 `ThrottledStream`：
    //   * 明文 + 限流时直接写给内网服务虽然字节正确，但会绕过限流 —— 旧实现
    //     因此让每条工作连接的前 ~16 KiB 免费（Round 21 common-throttle）；
    //   * 加密 / 压缩时它是密文 / 压缩流前缀，直接写会把内网服务破坏成乱码。
    // 三者都没启用（无限流、纯明文）时 helper 保留旧的直写快路径：没有包装可
    // 绕过，也避免未消费前缀使裸 TcpStream 的 io_uring 探测失效。
    //
    // 数据面加密 / 压缩（官方 transport.useEncryption / useCompression）
    // 包在**工作连接**这一侧（`work` = 到 frps 的那条连接），内网服务那一侧
    // （`local_stream`）保持明文 —— 与官方 `wrapWorkConn` 的包装方向一致。
    // 不配时一个字节都不多走：`wrap_work_stream` 原样返回。
    // 官方语义：客户端级 `[transport]` 开关 + FrpX 的代理级开关，取或。
    if eff_enc || eff_comp {
        debug!(
            proxy = %start.proxy_name,
            enc = eff_enc,
            comp = eff_comp,
            "数据面已启用加密/压缩"
        );
    }

    // 带宽限流：只有 `bandwidthLimitMode` 不是 `server` 时由 frpc 执行。
    // 官方语义（client/proxy/proxy.go）：
    // * 空值 / `client`（默认）→ frpc 自己建 `rate.Limiter`；
    // * `server` → frpc 不建 limiter，交给 frps 的代理级 limiter。
    //
    // limiter 挂在 `ProxyTable` 的条目上（每代理一个 Arc），这里不能再按连接
    // 新建；`bandwidth_limiter` 已经按 mode 过滤，server 模式为 None。
    if let Some(lim) = &limiter {
        debug!(
            proxy = %start.proxy_name,
            limit = lim.rate(),
            "按 {} 字节/秒限速",
            lim.rate()
        );
    }
    // 工作连接一侧（`work`，已含 leftover、加密/压缩包装）由 helper 套上共享
    // 令牌桶；无论明文还是加密/压缩，leftover 都从 `ThrottledStream` 读出。
    let r = relay_work_conn(
        Box::pin(local_stream),
        work,
        leftover,
        eff_enc,
        eff_comp,
        link.cfg.effective_token(),
        &limiter,
    )
    .await;
    if let Err(e) = r {
        debug!(proxy = %start.proxy_name, "转发中断：{e}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use frpx_common::frp::{
        msg::{NatHoleSid, StartWorkConn},
        FrpMessage, WireVersion,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn sid_frame(wire_version: WireVersion, sid: &str) -> Vec<u8> {
        let msg = FrpMessage::NatHoleSid(NatHoleSid {
            sid: sid.to_string(),
            ..Default::default()
        });
        match wire_version {
            WireVersion::V1 => {
                let byte = v1::type_byte(msg.type_id()).expect("v1 有 NatHoleSid 类型字节");
                v1::encode_msg(byte, &msg.encode_body().expect("NatHoleSid 可序列化"))
            }
            WireVersion::V2 => wire::encode_frame(wire::FRAME_MESSAGE, &msg.encode().unwrap()),
        }
    }

    async fn restore_and_read(stream: BoxStream, prefix: Vec<u8>) -> Vec<u8> {
        let mut stream = stream;
        let mut out = prefix;
        stream.read_to_end(&mut out).await.expect("读取中继流失败");
        out
    }

    /// 官方 NatHole 信令路径必须仍然可用：不论帧已经在 `leftover` 里，还是
    /// 分两段从流里到达，v1 / v2 都必须识别为 `NatHoleSid`。
    #[tokio::test]
    async fn nathole_sid_is_recognized_for_both_wire_versions() {
        const SID: &str = "0123456789abcdef0123456789abcdef";
        for wire_version in [WireVersion::V1, WireVersion::V2] {
            let frame = sid_frame(wire_version, SID);

            // 1) `StartWorkConn` 和 `NatHoleSid` 粘在同一个 TCP 段里。
            let (writer, reader) = tokio::io::duplex(64);
            drop(writer);
            match peek_nat_hole_sid(
                Box::pin(reader),
                frame.clone(),
                wire_version,
                NATHOLE_SID_WAIT,
            )
            .await
            {
                NatHolePeek::Sid(sid) => assert_eq!(sid, SID),
                NatHolePeek::Relay { .. } => panic!("{wire_version}: 完整 NatHoleSid 被当成中继"),
            }

            // 2) 帧被 TCP 拆成两段：前半截在 leftover，后半截稍后到达。
            let (mut writer, reader) = tokio::io::duplex(256);
            let cut = frame.len() / 2;
            let head = frame[..cut].to_vec();
            let tail = frame[cut..].to_vec();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(10)).await;
                let _ = writer.write_all(&tail).await;
            });
            match peek_nat_hole_sid(Box::pin(reader), head, wire_version, NATHOLE_SID_WAIT).await {
                NatHolePeek::Sid(sid) => assert_eq!(sid, SID),
                NatHolePeek::Relay { .. } => {
                    panic!("{wire_version}: 分段到达的 NatHoleSid 被当成中继")
                }
            }
        }
    }

    /// 不是 `NatHoleSid` 的用户字节必须原样还回中继流：既不能被吞掉，也不能
    /// 被 `bail!` 丢弃这条工作连接。
    #[tokio::test]
    async fn relay_bytes_are_preserved_for_both_wire_versions() {
        let payload = b"GET / HTTP/1.1\r\nHost: relay.example\r\n\r\n".to_vec();
        for wire_version in [WireVersion::V1, WireVersion::V2] {
            // (a) 首包和 StartWorkConn 粘在一起：整段都在 leftover 里。
            let (writer, reader) = tokio::io::duplex(64);
            drop(writer);
            let started = std::time::Instant::now();
            let got = peek_nat_hole_sid(
                Box::pin(reader),
                payload.clone(),
                wire_version,
                NATHOLE_SID_WAIT,
            )
            .await;
            assert!(
                started.elapsed() < Duration::from_millis(500),
                "首包已能确定不是 NatHoleSid 时不该空等"
            );
            let NatHolePeek::Relay { stream, prefix } = got else {
                panic!("{wire_version}: 普通用户字节被当成 NatHoleSid");
            };
            assert_eq!(prefix, payload, "leftover 必须原样还回");
            assert_eq!(restore_and_read(stream, prefix).await, payload);

            // (b) leftover 为空：探测不能消费后续的用户数据。
            let (mut writer, reader) = tokio::io::duplex(256);
            writer.write_all(&payload).await.unwrap();
            drop(writer);
            let got =
                peek_nat_hole_sid(Box::pin(reader), Vec::new(), wire_version, Duration::ZERO).await;
            let NatHolePeek::Relay { stream, prefix } = got else {
                panic!("{wire_version}: 空 leftover 被当成 NatHoleSid");
            };
            assert!(prefix.is_empty());
            assert_eq!(restore_and_read(stream, prefix).await, payload);

            // (c) 元数据看起来像 NatHole（wait > 0）、leftover 为空，但首包
            // 稍后到达且明显不是 NatHoleSid：必须立刻回退中继并保留字节。
            let (mut writer, reader) = tokio::io::duplex(256);
            let late = payload.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(20)).await;
                let _ = writer.write_all(&late).await;
            });
            let started = std::time::Instant::now();
            let got =
                peek_nat_hole_sid(Box::pin(reader), Vec::new(), wire_version, NATHOLE_SID_WAIT)
                    .await;
            assert!(
                started.elapsed() < Duration::from_millis(500),
                "读到非 NatHoleSid 首包后不该继续等满 wait"
            );
            let NatHolePeek::Relay { stream, prefix } = got else {
                panic!("{wire_version}: 迟到的中继首包被当成 NatHoleSid");
            };
            assert_eq!(restore_and_read(stream, prefix).await, payload);
        }
    }

    /// 首字节恰好撞上 NatHoleSid 类型字节 / 帧类型，但内容不是合法帧：必须
    /// 判定为中继并保留全部字节。
    #[tokio::test]
    async fn false_nathole_prefix_is_preserved() {
        // v1：首字节 '5' 是 NatHoleSid 的类型字节，但长度字段是垃圾。
        let v1_payload = b"5----not-a-frame".to_vec();
        let (writer, reader) = tokio::io::duplex(64);
        drop(writer);
        let got = peek_nat_hole_sid(
            Box::pin(reader),
            v1_payload.clone(),
            WireVersion::V1,
            NATHOLE_SID_WAIT,
        )
        .await;
        let NatHolePeek::Relay { stream, prefix } = got else {
            panic!("v1 伪 NatHoleSid 前缀被误判");
        };
        assert_eq!(restore_and_read(stream, prefix).await, v1_payload);
    }

    /// stun 开启（`natHoleStunServer` 非空）且走 xtcp 中继时：中继的
    /// `StartWorkConn` 带 `src_addr`，不能因为配了 STUN 就空等 / 误判成
    /// NatHoleSid；首包必须直接按中继转发。
    #[tokio::test]
    async fn stun_enabled_relay_work_conn_is_not_misclassified() {
        // frpx 的 `spawn_bridge` 发中继 StartWorkConn 时 src_addr="0.0.0.0"。
        let relay_start = StartWorkConn {
            proxy_name: "alice.xtcp".to_string(),
            src_addr: "0.0.0.0".to_string(),
            src_port: 0,
            ..Default::default()
        };
        assert_eq!(
            nathole_sid_wait(&relay_start),
            Duration::ZERO,
            "中继工作连接不该等 NatHoleSid"
        );
        // 官方 NatHole 的 StartWorkConn 由 GetWorkConnFromPool(nil, nil) 发出，
        // src/dst 都是空的，必须继续等 NatHoleSid。
        let nathole_start = StartWorkConn {
            proxy_name: "alice.xtcp".to_string(),
            ..Default::default()
        };
        assert_eq!(nathole_sid_wait(&nathole_start), NATHOLE_SID_WAIT);

        let payload = b"SSH-2.0-OpenSSH_9.0\r\n".to_vec();
        let (mut writer, reader) = tokio::io::duplex(256);
        writer.write_all(&payload).await.unwrap();
        drop(writer);
        let started = std::time::Instant::now();
        let got = peek_nat_hole_sid(
            Box::pin(reader),
            Vec::new(),
            WireVersion::V1,
            nathole_sid_wait(&relay_start),
        )
        .await;
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "中继路径不应空等 NatHoleSid"
        );
        let NatHolePeek::Relay { stream, prefix } = got else {
            panic!("stun 开启时 xtcp 中继被误判成 NatHoleSid");
        };
        assert_eq!(restore_and_read(stream, prefix).await, payload);
    }

    /// Round 5：客户端只在非 `server` 模式本地限流；`server` 模式交给 frps，
    /// 避免与官方 frps / Rust frps 的代理级 limiter 双重限流。
    #[test]
    fn 客户端限流只在非_server_模式生效() {
        use frpx_common::config::ProxyConfig;
        let one_mb = 1024 * 1024;
        let proxy = |mode: &str, limit: &str| ProxyConfig {
            bandwidth_limit: limit.to_string(),
            bandwidth_limit_mode: mode.to_string(),
            ..Default::default()
        };
        for mode in ["", "client", " Client "] {
            assert_eq!(
                client_bandwidth_limit(&proxy(mode, "1MB")),
                one_mb,
                "mode={mode:?} 应保持旧的客户端限流行为"
            );
        }
        for mode in ["server", "SERVER", " server "] {
            assert_eq!(
                client_bandwidth_limit(&proxy(mode, "1MB")),
                0,
                "mode={mode:?} 客户端必须跳过本地限流"
            );
        }
        assert_eq!(client_bandwidth_limit(&proxy("", "0")), 0);
        assert_eq!(client_bandwidth_limit(&proxy("server", "")), 0);
    }

    /// Round 6：工作连接用的限流器必须是 `ProxyTable` 里**按代理共享**的那一个。
    /// 修前是每条 `work_conn_flow` 自己 `relay_throttled` 新建 limiter ⇒ 同一
    /// 代理并发 N 条连接时总速率是 N × bandwidthLimit。
    #[test]
    fn 工作连接取到的是代理级共享限流器() {
        use frpx_common::config::ProxyConfig;

        let proxies = registry::ProxyTable::from_iter([
            ProxyConfig {
                name: "slow".into(),
                bandwidth_limit: "8KB".into(),
                ..Default::default()
            },
            ProxyConfig {
                name: "srv".into(),
                bandwidth_limit: "8KB".into(),
                bandwidth_limit_mode: "server".into(),
                ..Default::default()
            },
        ]);

        let a = proxies
            .bandwidth_limiter("slow")
            .expect("client 模式应建限流器");
        let b = proxies.bandwidth_limiter("slow").expect("第二次取必须还在");
        assert!(Arc::ptr_eq(&a, &b), "同一代理的所有连接必须共用同一个 Arc");
        assert_eq!(a.rate(), 8 * 1024);
        assert!(
            proxies.bandwidth_limiter("srv").is_none(),
            "server 模式由 frps 限流，客户端 limiter 必须为空"
        );
    }

    /// Round 6：`apply_proxy_limiter` 套上共享令牌桶后，读写**真的**会被限速
    /// （udp / sudp / plugin / p2p 分支都靠它）。
    #[tokio::test]
    async fn 套上共享限流器后读写真的被限速() {
        use frpx_common::config::ProxyConfig;

        let proxies = registry::ProxyTable::from_iter([ProxyConfig {
            name: "slow".into(),
            bandwidth_limit: "40KB".into(),
            ..Default::default()
        }]);
        let limiter = proxies.bandwidth_limiter("slow").expect("应有限流器");
        let (server, mut client) = tokio::io::duplex(256 * 1024);
        let mut limited = apply_proxy_limiter(Box::pin(server), &Some(limiter));
        let payload = vec![0x5Au8; 20_000];
        let expected = payload.clone();
        let t0 = tokio::time::Instant::now();
        let writer = tokio::spawn(async move {
            client.write_all(&payload).await.unwrap();
            client.shutdown().await.unwrap();
        });
        let mut got = Vec::new();
        limited.read_to_end(&mut got).await.expect("读取限流流");
        writer.await.unwrap();
        let elapsed = t0.elapsed();
        assert_eq!(got, expected, "限流不能丢字节或改写内容");
        assert!(
            elapsed >= Duration::from_millis(300),
            "40KB/s 读 20KB 应等待约 0.5 秒，实际 {elapsed:?} —— 限流没生效？"
        );
    }

    /// Round 21 common-throttle：构造一条与真实 frps 相同的「`StartWorkConn`
    /// 与首段业务数据粘在同一个 TCP 读里」的工作连接，返回
    /// `client_work_conn_with` 交出的 `(work, leftover)`。
    ///
    /// `eff_enc` / `eff_comp` 开启时，`StartWorkConn` 之后的数据用与服务端相同
    /// 的 `ProxyStream` 包装（加密密钥由 token 派生），这样 `leftover` 就是
    /// 线上真实的密文 / 压缩前缀。
    struct WriteOnly<W>(W);

    impl<W: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for WriteOnly<W> {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::pin::Pin::new(&mut self.0).poll_write(cx, buf)
        }

        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.0).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }

    impl<W: Unpin> tokio::io::AsyncRead for WriteOnly<W> {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    async fn coalesced_start_work_conn(
        eff_enc: bool,
        eff_comp: bool,
        payload: &[u8],
    ) -> (BoxStream, Vec<u8>) {
        const TOKEN: &str = "leftover-throttle-token";
        let start = FrpMessage::StartWorkConn(StartWorkConn {
            proxy_name: "alice.tcp".into(),
            ..Default::default()
        });
        let body = start.encode_body().expect("StartWorkConn 可序列化");
        let type_byte = v1::type_byte(start.type_id()).expect("v1 有 StartWorkConn 类型字节");
        let frame = v1::encode_msg(type_byte, &body);

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let (mut server_read, mut server_write) = tokio::io::split(server_io);
        // 在开始客户端握手之前一次性写入 `StartWorkConn` + 紧随的数据，然后
        // 只关闭服务端写端：`FrpConn::fill()` 的单次 16 KiB 读仍会同时拿到
        // 两者并随后看到 EOF（真实 frps 的半关闭语义）。
        server_write.write_all(&frame).await.unwrap();
        if eff_enc || eff_comp {
            let key = eff_enc.then(|| v1::derive_key(TOKEN.as_bytes()));
            let mut proxy = frpx_common::frp::proxy_stream::ProxyStream::new(
                WriteOnly(server_write),
                key,
                eff_comp,
            );
            proxy.write_all(payload).await.unwrap();
            proxy.flush().await.unwrap();
            proxy.shutdown().await.unwrap();
            drop(proxy);
        } else {
            server_write.write_all(payload).await.unwrap();
            server_write.shutdown().await.unwrap();
            drop(server_write);
        }
        // 服务端读端必须活到客户端把 `NewWorkConn` 写完：提前关闭会让客户端
        // 握手写端报 broken pipe。用后台任务把它读干，客户端关闭写端后自然退出。
        let drain = tokio::spawn(async move {
            let mut scratch = [0u8; 256];
            loop {
                match server_read.read(&mut scratch).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        });

        let (work, leftover, _start) = conn::client_work_conn_with(
            Box::pin(client_io),
            WireVersion::V1,
            "run-bw-leftover",
            &frpx_common::security::Credential::Token(TOKEN.to_string()),
            0,
            None,
            v1::DEFAULT_MAX_MSG_LENGTH,
        )
        .await
        .expect("合并写入的 StartWorkConn 握手应成功");
        drop(drain);
        (work, leftover)
    }

    /// Round 21 common-throttle：`StartWorkConn` 与首段业务字节粘在同一个
    /// `FrpConn::fill()` 读里时，明文路径的 `leftover` 也必须经过
    /// `ThrottledStream`，不能在限流器安装前直接写给内网服务（旧实现会让
    /// 每条工作连接前 ~16 KiB 免费）。加密 / 压缩路径同时验证字节完整，
    /// 并确认 `leftover` 作为密文 / 压缩前缀也被计费。
    #[tokio::test]
    async fn 合并到达的_leftover_也经过限流_明文与加密压缩() {
        const RATE: u64 = 4096;
        const PAYLOAD_LEN: usize = 8192;
        // xorshift 伪随机字节：不可压缩，保证加密 / 压缩后的线上 leftover
        // 仍大于一个限流窗口，且内容校验能发现任何错位。
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let payload: Vec<u8> = (0..PAYLOAD_LEN)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 24) as u8
            })
            .collect();

        for (eff_enc, eff_comp) in [(false, false), (true, false), (false, true), (true, true)] {
            let (work, leftover) = coalesced_start_work_conn(eff_enc, eff_comp, &payload).await;
            assert!(
                !leftover.is_empty(),
                "enc={eff_enc} comp={eff_comp}: 合并写的首段数据应进入 leftover"
            );
            if !eff_enc && !eff_comp {
                assert_eq!(leftover, payload, "明文 leftover 应原样等于业务首段");
            } else {
                assert_ne!(leftover, payload, "加密/压缩后 leftover 应是线上编码字节");
            }

            let (local_frp, mut local_peer) = tokio::io::duplex(64 * 1024);
            let reader = tokio::spawn(async move {
                let mut buf = vec![0u8; 64 * 1024];
                let mut got = Vec::new();
                let mut chunks = Vec::new();
                loop {
                    let n = local_peer.read(&mut buf).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    chunks.push(n);
                    got.extend_from_slice(&buf[..n]);
                }
                (got, chunks)
            });

            let limiter = Some(Arc::new(throttle::SharedLimiter::new(RATE)));
            let started = tokio::time::Instant::now();
            let relayed = tokio::time::timeout(
                Duration::from_secs(10),
                relay_work_conn(
                    Box::pin(local_frp),
                    work,
                    leftover.clone(),
                    eff_enc,
                    eff_comp,
                    "leftover-throttle-token",
                    &limiter,
                ),
            )
            .await
            .expect("限流转发不应挂住")
            .expect("限流转发不应出错");
            let elapsed = started.elapsed();
            let (got, chunks) = reader.await.unwrap();

            assert_eq!(
                got, payload,
                "enc={eff_enc} comp={eff_comp}: leftover 之后的数据必须完整还原"
            );
            assert_eq!(
                relayed,
                (0, PAYLOAD_LEN as u64),
                "enc={eff_enc} comp={eff_comp}: 只有 frps→local 方向有数据"
            );
            if !eff_enc && !eff_comp {
                assert!(
                    chunks.iter().all(|&n| n <= RATE as usize),
                    "明文每次读都不能超过一个限流窗口（rate={RATE}），实际 chunks={chunks:?}"
                );
            }
            assert!(
                elapsed >= Duration::from_millis(700),
                "enc={eff_enc} comp={eff_comp}: leftover 必须被计费；8 KiB @ {RATE} B/s 应等待约 2 s（旧明文直写只需 <0.3 s），实际 {elapsed:?}, chunks={chunks:?}"
            );
        }

        // 无限流 + 无加密 / 压缩：允许走旧的明文直写快路径（保住裸 TcpStream
        // 的 io_uring 识别），但字节顺序与完整性必须不变。
        let (work, leftover) = coalesced_start_work_conn(false, false, &payload).await;
        assert_eq!(leftover, payload, "无限流明文 leftover 应原样保留");
        let (local_frp, local_peer) = tokio::io::duplex(64 * 1024);
        let reader = tokio::spawn(async move {
            let mut got = Vec::new();
            let mut peer = local_peer;
            peer.read_to_end(&mut got).await.unwrap();
            got
        });
        let relayed = tokio::time::timeout(
            Duration::from_secs(5),
            relay_work_conn(
                Box::pin(local_frp),
                work,
                leftover,
                false,
                false,
                "leftover-throttle-token",
                &None,
            ),
        )
        .await
        .expect("无限流明文转发不应挂住")
        .expect("无限流明文转发不应出错");
        assert_eq!(reader.await.unwrap(), payload, "无限流明文 leftover 不能丢");
        assert_eq!(
            relayed,
            (0, 0),
            "无限流明文快路径把 leftover 直接写给 local，不计入 relay_between 的字节数"
        );
    }

    /// 工作连接（中继）的数据面加密 / 压缩用**控制通道 token** 派生密钥（官方
    /// `EncryptionKey()`），与 P2P 直连的 `secretKey` 不是同一套。这里验证
    /// `wrap_work_stream` 仍按 token 派生，且开关全关时明文直通。
    #[tokio::test]
    async fn 工作流加密仍用控制_token_派生密钥() {
        let token = "control-auth-token";
        for compress in [false, true] {
            let (a, b) = tokio::io::duplex(64 * 1024);
            let mut peer = frpx_common::frp::proxy_stream::ProxyStream::new(
                a,
                Some(v1::derive_key(token.as_bytes())),
                compress,
            );
            let mut work = wrap_work_stream(Box::pin(b), true, compress, token);

            peer.write_all(b"hello-work").await.unwrap();
            peer.flush().await.unwrap();
            let mut got = [0u8; 10];
            tokio::time::timeout(Duration::from_secs(2), work.read_exact(&mut got))
                .await
                .expect("work 流解密超时")
                .expect("work 流解密失败");
            assert_eq!(&got, b"hello-work", "compress={compress}");

            work.write_all(b"reply-work").await.unwrap();
            work.flush().await.unwrap();
            let mut back = [0u8; 10];
            tokio::time::timeout(Duration::from_secs(2), peer.read_exact(&mut back))
                .await
                .expect("peer 解密超时")
                .expect("peer 解密失败");
            assert_eq!(&back, b"reply-work", "compress={compress}");
        }

        // 开关全关：原文直通，不加任何包装。
        let (mut a, b) = tokio::io::duplex(1024);
        let mut plain = wrap_work_stream(Box::pin(b), false, false, "unused");
        a.write_all(b"plain").await.unwrap();
        a.flush().await.unwrap();
        let mut got = [0u8; 5];
        plain.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"plain");
    }

    /// Round 8：IPv6 客户端 + 空的 `dst_addr`（回落 127.0.0.1）配
    /// `proxyProtocolVersion` 时，不能因地址族混用报错把工作连接断掉。
    /// v1 必须是 `TCP6 ... ::ffff:127.0.0.1`，v2 必须是 `AF_INET6` + 映射地址。
    #[tokio::test]
    async fn proxy_header_supports_ipv6_src_with_empty_dst() {
        let start = frpx_common::frp::msg::StartWorkConn {
            proxy_name: "alice.tcp".into(),
            src_addr: "2001:db8::1".into(),
            src_port: 1234,
            dst_addr: String::new(),
            dst_port: 443,
            ..Default::default()
        };

        let (src, dst, v1) = build_proxy_header(&start, "v1", "")
            .await
            .expect("IPv6 来源 + 空 dst 必须能编出 v1 头");
        assert_eq!(src, "[2001:db8::1]:1234".parse::<SocketAddr>().unwrap());
        assert_eq!(
            dst,
            "127.0.0.1:443".parse::<SocketAddr>().unwrap(),
            "dst_addr 为空时仍按官方回落 127.0.0.1（编码时才映射成 ::ffff:）"
        );
        assert_eq!(
            String::from_utf8(v1).unwrap(),
            "PROXY TCP6 2001:db8::1 ::ffff:127.0.0.1 1234 443\r\n"
        );

        let (_, _, v2) = build_proxy_header(&start, "v2", "")
            .await
            .expect("IPv6 来源 + 空 dst 必须能编出 v2 头");
        assert_eq!(v2[13], 0x21, "STREAM + AF_INET6");
        let (header, n) = proxy_protocol::decode_v2(&v2).expect("v2 头应可解码");
        assert_eq!(n, v2.len());
        assert_eq!(
            header.src(),
            Some("[2001:db8::1]:1234".parse::<SocketAddr>().unwrap())
        );
        assert_eq!(
            header.dst(),
            Some("[::ffff:127.0.0.1]:443".parse::<SocketAddr>().unwrap())
        );

        // 双栈监听上的 IPv4 客户端（`::ffff:`）与 IPv4 dst 同族：go-proxyproto
        // 视其为 IPv4，编成 TCP4 / AF_INET。
        let mapped = frpx_common::frp::msg::StartWorkConn {
            proxy_name: "alice.tcp".into(),
            src_addr: "::ffff:192.0.2.10".into(),
            src_port: 45678,
            dst_addr: String::new(),
            dst_port: 443,
            ..Default::default()
        };
        let (_, _, v1m) = build_proxy_header(&mapped, "v1", "").await.unwrap();
        assert_eq!(
            String::from_utf8(v1m).unwrap(),
            "PROXY TCP4 192.0.2.10 127.0.0.1 45678 443\r\n"
        );
    }

    /// 最小 UDP DNS 应答器：A 查询返回 `a_records`，AAAA 返回空。
    async fn spawn_mock_dns_a(a_records: &'static [&'static str]) -> SocketAddr {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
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

    /// 回归（Round 10）：PROXY 头里的源 / 目的地址原先走系统 DNS；
    /// 配了 `dnsServer` 后，只在自定义 DNS 里能解析的主机名也必须解析成功。
    #[tokio::test]
    async fn proxy_header_hosts_use_dns_server() {
        let dns = spawn_mock_dns_a(&["127.0.0.1"]).await;
        let start = frpx_common::frp::msg::StartWorkConn {
            proxy_name: "alice.tcp".into(),
            src_addr: "src-only.invalid".into(),
            src_port: 1234,
            dst_addr: "dst-only.invalid".into(),
            dst_port: 443,
            ..Default::default()
        };
        let (src, dst, head) = build_proxy_header(&start, "v1", &dns.to_string())
            .await
            .expect("PROXY 头主机名应通过 dnsServer 解析");
        assert_eq!(src, "127.0.0.1:1234".parse::<SocketAddr>().unwrap());
        assert_eq!(dst, "127.0.0.1:443".parse::<SocketAddr>().unwrap());
        assert_eq!(
            String::from_utf8(head).unwrap(),
            "PROXY TCP4 127.0.0.1 127.0.0.1 1234 443\r\n"
        );
    }

    /// Round 12：控制会话协商出的 UDP 能力（binary codec + v1 `udp_large`）
    /// 必须原样落到 UDP 工作连接上，65,507 B 载荷才能完整收发。
    #[tokio::test]
    async fn udp_work_conn_inherits_v1_udp_large_cap() {
        let cfg = Arc::new(frpx_common::config::ClientConfig {
            tcp_mux: false,
            ..Default::default()
        });
        let link = crate::link::ServerLink::open(cfg, None)
            .await
            .expect("tcpMux=false 时 open 不连网");
        link.udp_binary
            .store(true, std::sync::atomic::Ordering::Relaxed);
        link.udp_large
            .store(true, std::sync::atomic::Ordering::Relaxed);

        // 模拟 `work_conn_flow`：新建 FrpConn 后应用 link 上协商好的能力。
        let (peer, io) = tokio::io::duplex(256 * 1024);
        let mut conn = FrpConn::new(Box::pin(io), WireVersion::V1);
        assert_eq!(conn.v1_max_msg_len(), v1::DEFAULT_MAX_MSG_LENGTH);
        link.apply_udp_caps(&mut conn);
        assert!(conn.udp_is_binary());
        assert!(conn.udp_large_cap());
        assert_eq!(conn.v1_max_msg_len(), v1::LARGE_UDP_MAX_MSG_LENGTH);

        // 未协商时的默认值也要传播：false 不能把已开的开关留着。
        let cfg2 = Arc::new(frpx_common::config::ClientConfig {
            tcp_mux: false,
            ..Default::default()
        });
        let link2 = crate::link::ServerLink::open(cfg2, None).await.unwrap();
        let mut conn2 = FrpConn::new(Box::pin(tokio::io::duplex(1024).1), WireVersion::V1);
        link2.apply_udp_caps(&mut conn2);
        assert!(!conn2.udp_is_binary());
        assert!(!conn2.udp_large_cap());
        assert_eq!(conn2.v1_max_msg_len(), v1::DEFAULT_MAX_MSG_LENGTH);

        // 协商后的工作连接上 65,507 B 载荷完整往返（IPv6 帧 65,540 B）。
        let mut receiver = FrpConn::new(Box::pin(peer), WireVersion::V1);
        receiver.set_v1_udp_binary(true);
        receiver.set_udp_large(true);
        let payload = vec![0x5au8; msg::MAX_UDP_PAYLOAD_SIZE];
        let pkt = msg::UdpPacket::new(&payload, &"[2001:db8::1]:65535".parse().unwrap());
        conn.send_msg(&FrpMessage::UdpPacket(pkt.clone()))
            .await
            .expect("v1 udp_large 应能发 65,507 B 载荷");
        let got = tokio::time::timeout(Duration::from_secs(5), receiver.recv_msg())
            .await
            .expect("接收 65,507 B 超时")
            .expect("接收 65,507 B 失败")
            .expect("应收到 UdpPacket");
        match got {
            FrpMessage::UdpPacket(got) => assert_eq!(got, pkt),
            other => panic!("期望 UdpPacket，收到 {}", other.name()),
        }
    }
}
