//! stcp / xtcp / sudp 的 **visitor**（接入方）实现。
//!
//! 与 provider 相反，visitor 不在公网暴露任何东西：它在**本地**监听一个端口，
//! 每来一个连接就新开一条到服务端的连接，用 `NewVisitorConn` 表明身份，
//! 校验通过后这条连接直接变成指向 provider 内网服务的通道。
//!
//! ```text
//! 本地程序 -> visitor(bind_addr:bind_port)
//!         -> [新建连接 + magic + NewVisitorConn{sk 签名}]
//!         -> nfrp-server（校验 + 与 provider 工作连接配对）
//!         -> provider frpc -> provider 的 local_addr
//! ```
//!
//! 数据面随类型而变：
//! * `stcp` / `xtcp`：**TCP** 裸字节中继（xtcp 打洞失败时自动回退这条中继路径）；
//! * `sudp`：**UDP**。本地开一个 UDP socket，建一条持久 `NewVisitorConn` 工作连接，
//!   帧上跑 `UdpPacket` 消息，按访客地址复用本地回写 socket（与官方 SUDP 一致）。
//!
//! xtcp 会先尝试真 P2P（见 [`crate::p2p`]）：打洞成功则数据直连，
//! 失败自动回退到与 stcp 相同的中继路径。

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use nfrp_common::{
    config::VisitorConfig,
    frp::{
        conn,
        conn::FrpConn,
        msg::{FrpMessage, Ping, UdpPacket},
    },
    util,
};
use tokio::{
    io::AsyncWriteExt,
    net::{TcpListener, TcpStream, UdpSocket},
    sync::watch,
};
use tracing::{debug, info, warn};

use crate::{p2p, ClientSession};

/// 等控制会话就绪（客户端重连期间会短暂等待）。
async fn wait_session(
    session_rx: &mut watch::Receiver<Option<Arc<ClientSession>>>,
) -> Result<Arc<ClientSession>> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    loop {
        if let Some(s) = (*session_rx.borrow()).clone() {
            return Ok(s);
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            bail!("等待控制会话就绪超时（客户端还在重连？）");
        }
        if tokio::time::timeout(remaining, session_rx.changed())
            .await
            .is_err()
        {
            bail!("等待控制会话就绪超时（客户端还在重连？）");
        }
    }
}

// ---------------------------------------------------------------------------
// 本地 visitor 注册表（对应上游 `InternalListener` + `TransferConn`）
// ---------------------------------------------------------------------------
//
// 上游 xtcp visitor 在 P2P 失败时调用 `helper.TransferConn(fallbackTo, userConn)`，
// 把已 accept 的本地用户连接交给**同一 frpc 进程内**同名的另一个 visitor
// （通常是 `stcp`，且它配了 `bindPort = -1` 只做回退目标）。官方 frps 只为
// stcp / sudp 建 visitor listener，直接对 xtcp 名字发 `NewVisitorConn` 会得到
// "custom listener doesn't exist"，所以本地转交是唯一可用的回退方式。
//
// 这里用进程级注册表实现等价语义：每个 `visitor::run` 启动时登记自己的配置
// 与算好的线上目标名；回退时查到目标后，直接把同一条 `TcpStream` 交给该
// visitor 的 `handle_user`（等价于它的内部 accept）。无需额外内部端口。

#[derive(Clone)]
struct LocalVisitor {
    cfg: VisitorConfig,
    /// 已按 serverUser / 顶层 user 拼好的线上全名。
    target: String,
}

fn local_visitors() -> &'static Mutex<HashMap<(String, String), LocalVisitor>> {
    static VISITORS: OnceLock<Mutex<HashMap<(String, String), LocalVisitor>>> = OnceLock::new();
    VISITORS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn register_local_visitor(user: &str, cfg: &VisitorConfig, target: &str) {
    local_visitors()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(
            (user.to_string(), cfg.name.clone()),
            LocalVisitor {
                cfg: cfg.clone(),
                target: target.to_string(),
            },
        );
}

/// 查找本地 fallback visitor；短暂等待启动竞态（main 里各 visitor 是并发 spawn 的）。
async fn lookup_local_visitor(user: &str, name: &str) -> Result<LocalVisitor> {
    let key = (user.to_string(), name.to_string());
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        if let Some(v) = local_visitors()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
            .cloned()
        {
            return Ok(v);
        }
        if tokio::time::Instant::now() >= deadline {
            bail!(
                "fallbackTo 指向的本地 visitor [{name}] 不存在（本客户端的 [[visitors]] 里需要有这个 name）"
            );
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// 启动一个 visitor：在配置的地址上监听，直到监听失败或进程退出。
///
/// 本地监听是**进程级**的（跨重连只绑一次）；具体用哪条控制会话，
/// 每个本地连接到来时从 `session_rx` 里取当前有效的那一份。
pub async fn run(
    session_rx: watch::Receiver<Option<Arc<ClientSession>>>,
    cfg: VisitorConfig,
    user: Arc<String>,
) -> Result<()> {
    if cfg.server_name.is_empty() {
        bail!("visitor [{}] 未配置 server_name（目标代理名）", cfg.name);
    }
    if cfg.secret_key.is_empty() {
        bail!("visitor [{}] 未配置 secret_key", cfg.name);
    }
    // 与官方 frpc 一致：目标代理名带 user 前缀；
    // 优先用 visitor 自己的 `serverUser`，没配才退回本客户端的顶层 `user`。
    let prefix_user = if cfg.server_user.is_empty() {
        user.as_str()
    } else {
        cfg.server_user.as_str()
    };
    let target = util::add_user_prefix(prefix_user, &cfg.server_name);

    // 先登记再决定是否监听：`bindPort = -1` 的 visitor 本身就是给别人做
    // fallback 用的（上游同样保留内部 listener），必须能被 `fallbackTo` 找到。
    register_local_visitor(user.as_str(), &cfg, &target);

    if cfg.bind_port <= 0 {
        // 与官方 frp 一致：`bindPort <= 0` 表示不监听本地端口（只用于给别的 visitor 做 fallback）。
        // 判据必须是 `<= 0` 而不是 `== 0` —— 官方用 `-1` 表达这件事，
        // 只判 0 的话 `-1` 会一路走到 `TcpListener::bind("127.0.0.1:-1")` 报一个看不懂的错。
        info!(
            visitor = %cfg.name,
            bind_port = cfg.bind_port,
            target = %target,
            "bind_port <= 0，visitor 不监听本地端口（可供 fallbackTo 使用）"
        );
        return Ok(());
    }

    let listen = format!("{}:{}", cfg.bind_addr, cfg.bind_port);
    let addr = util::resolve_addr(&listen)
        .await
        .with_context(|| format!("解析 visitor 监听地址 {listen} 失败"))?;

    // **非回环监听要告警**。
    //
    // 原先这里对 `bind_addr` **没有任何检查、也没有告警** ——
    // 配了 `0.0.0.0` 就把本机入口暴露到所有网卡上，而用户无从得知。
    //
    // 为什么只告警不拒绝：`secret_key` 是强制的、且每条连接都要过服务端
    // 签名校验，未持密钥者用不了这条隧道 ⇒ 暴露的残余风险是
    // "可被端口扫描指纹识别 + DoS 面"，不构成越权。
    // 但它**确实**是一个不该默认发生的暴露，所以要说出来。
    if !nfrp_common::util::is_loopback_addr(&cfg.bind_addr) {
        warn!(
            visitor = %cfg.name,
            bind_addr = %cfg.bind_addr,
            %addr,
            "visitor 监听在非回环地址上 —— 该端口对所有能访问到它的主机开放。\
             虽然 secret_key 强制且每条连接都过服务端签名校验，\
             但仍建议改回 127.0.0.1，除非你确实需要从别的机器接入"
        );
    }

    // SUDP：数据面是 UDP。本地开 UDP socket，每个访客地址复用一条持久工作连接。
    if cfg.visitor_type == "sudp" {
        let mut rx = session_rx;
        return run_sudp(&mut rx, cfg, target, addr).await;
    }

    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("visitor [{}] 监听 {addr} 失败（端口可能被占用）", cfg.name))?;

    info!(
        visitor = %cfg.name,
        %addr,
        server_name = %target,
        kind = %cfg.visitor_type,
        "visitor 已开始监听"
    );

    loop {
        let (user_conn, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                warn!(visitor = %cfg.name, "visitor 监听中断：{e}");
                break;
            }
        };
        user_conn.set_nodelay(true).ok();
        let mut rx = session_rx.clone();
        let cfg = cfg.clone();
        let target = target.clone();
        let user = user.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_user(&mut rx, cfg, target, user, user_conn, peer, 0).await {
                debug!(%peer, "visitor 连接结束：{e:#}");
            }
        });
    }
    Ok(())
}

/// SUDP 访问方：本地 UDP 监听 + **一条**持久 visitor 工作连接。
///
/// 与官方 SUDP 行为一致：
/// * 本地开**一个** UDP socket（`bind_addr:bind_port`），收发都用它；
/// * 建**一条** `NewVisitorConn` 工作连接，帧上跑 `UdpPacket` 消息（type 13）；
/// * 服务端的响应按帧里的 `remote_addr` 写回对应访客 —— 注意**必须用监听的那个
///   socket 回**：访客只认自己发往的那个端口，另起一个随机端口的 socket 发出去，
///   对端要么收不到、要么当成陌生来源丢掉（"能发出去"不等于"对端认"）；
/// * 空闲 30 秒没数据就往工作连接发 `Ping` 保活（官方 frps 对 UDP 工作连接设 60s 读超时）；
/// * 工作连接断开后回到外层重新等一个有效会话再重建通道 —— 控制连接重连不该
///   让 visitor 直接死掉。
///
/// 一条持久工作连接 + 一个本地 socket —— 不是"每个报文新建一条连接"。
async fn run_sudp(
    session_rx: &mut watch::Receiver<Option<Arc<ClientSession>>>,
    cfg: VisitorConfig,
    target: String,
    addr: std::net::SocketAddr,
) -> Result<()> {
    let sock = UdpSocket::bind(addr).await.with_context(|| {
        format!(
            "SUDP visitor [{}] 绑定本地 UDP {addr} 失败（端口可能被占用）",
            cfg.name
        )
    })?;
    info!(
        visitor = %cfg.name,
        %addr,
        server_name = %target,
        kind = "sudp",
        "SUDP visitor 已开始监听"
    );

    let mut buf = vec![0u8; 65507];
    loop {
        // 每次（重）建通道都取当前有效会话：控制连接重连后这里会拿到新的那份
        let session = loop {
            match wait_session(session_rx).await {
                Ok(s) => break s,
                Err(e) => {
                    warn!(visitor = %cfg.name, "等待控制会话超时，1 秒后重试：{e:#}");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            }
        };
        let mut udp_conn = match open_sudp_work_conn(&session, &cfg, &target).await {
            Ok(c) => c,
            Err(e) => {
                warn!(visitor = %cfg.name, "SUDP 通道建立失败，2 秒后重试：{e:#}");
                tokio::time::sleep(Duration::from_secs(2)).await;
                continue;
            }
        };
        debug!(visitor = %cfg.name, server_name = %target, "SUDP 通道已建立");

        let mut keepalive = tokio::time::interval(Duration::from_secs(30));
        keepalive.tick().await; // 丢掉立即触发的那次

        // 内层：正常转发，任一侧断开就退出去重连
        loop {
            tokio::select! {
                // 本地 UDP -> 工作连接
                res = sock.recv_from(&mut buf) => {
                    match res {
                        Ok((n, remote)) => {
                            // 直接在工作连接上发 UdpPacket 帧（remote_addr 标识访客）
                            if let Err(e) = udp_conn.send_msg(&FrpMessage::UdpPacket(UdpPacket::new(&buf[..n], &remote))).await {
                                warn!(visitor = %cfg.name, "SUDP 报文写往工作连接失败：{e}");
                                break;
                            }
                        }
                        Err(e) => {
                            warn!(visitor = %cfg.name, "SUDP 本地读取失败：{e}");
                            break;
                        }
                    }
                }
                // 工作连接 -> 本地 socket（响应写回访客）
                msg = udp_conn.recv_msg() => {
                    match msg {
                        Ok(Some(FrpMessage::UdpPacket(pkt))) => {
                            let Some(dst) = pkt.remote_addr.as_ref().and_then(|a| a.to_socket()) else {
                                debug!(visitor = %cfg.name, "SUDP 回包缺少访客地址，丢弃");
                                continue;
                            };
                            if let Err(e) = sock.send_to(pkt.payload(), dst).await {
                                debug!(%dst, "SUDP 回写访客失败：{e}");
                            }
                        }
                        Ok(Some(_)) => {} // Ping 之类控制帧，本端自己消化
                        _ => break,
                    }
                }
                _ = keepalive.tick() => {
                    let _ = udp_conn.send_msg(&FrpMessage::Ping(Ping::default())).await;
                }
            }
        }
        warn!(visitor = %cfg.name, "SUDP 通道断开，准备重建");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// 建 SUDP visitor 的工作连接（`NewVisitorConn` + 签名，握手后返回带帧的 `FrpConn`）。
async fn open_sudp_work_conn(
    session: &ClientSession,
    cfg: &VisitorConfig,
    target: &str,
) -> Result<FrpConn> {
    let (tunnel, leftover) = conn::client_visitor_conn_with_transport(
        session.link.connect().await?,
        session.link.wire,
        &session.run_id,
        target,
        &cfg.secret_key,
        cfg.transport.use_encryption,
        cfg.transport.use_compression,
    )
    .await
    .with_context(|| {
        format!(
            "SUDP visitor [{}] 接入 {target} 失败（密钥不对、user 不在 allow_users、或 provider 未注册？）",
            cfg.name
        )
    })?;
    let mut udp_conn = FrpConn::new(tunnel, session.link.wire);
    // 握手时可能把对端已经发来的第一帧一并读进了缓冲区，必须塞回去。
    // SUDP 是**一条长连接跑所有报文**，丢掉它就是丢一个真实的业务报文
    // （stcp 那种裸字节转发可以直接 write_all 给对端，这里不行）。
    if !leftover.is_empty() {
        udp_conn.push_leftover(leftover, false);
    }
    // UDP 编码要跟控制会话协商值走
    udp_conn.set_udp_codec(
        session
            .link
            .udp_binary
            .load(std::sync::atomic::Ordering::Relaxed),
    );
    Ok(udp_conn)
}

/// 一个本地连接：等控制会话就绪 -> 建 visitor 通道 -> 与本地连接双向转发。
async fn handle_user(
    session_rx: &mut watch::Receiver<Option<Arc<ClientSession>>>,
    cfg: VisitorConfig,
    target: String,
    user_id: Arc<String>,
    mut user_conn: TcpStream,
    peer: std::net::SocketAddr,
    depth: usize,
) -> Result<()> {
    debug!(visitor = %cfg.name, %peer, "收到本地连接，等待控制会话就绪");

    let session = wait_session(session_rx).await?;

    // xtcp 先试真 P2P：打通了数据就不经过服务端，带宽不再受它限制。
    //
    // 能不能直连由 `nlink:policy:decide_direct` **唯一**决定
    //   （服务端、客户端、测试共用同一份判断）。三种结果：
    //   * Direct —— 试打洞；失败时若配了 `fallbackTo` 则转交本地 fallback visitor，
    //     否则退回 xtcp 中继（direct-only 直接报错）；
    //   * Relay  —— 不试直连；配了 `fallbackTo` 时走 fallback，否则走 xtcp 中继；
    //   * Fail   —— 条件不满足；配了 `fallbackTo` 时走 fallback，否则报错。
    //
    // `fallbackTo` 是官方 frps 下唯一可用的回退：官方只为 stcp/sudp 注册
    // visitor listener，往 xtcp 名字发 `NewVisitorConn` 会直接被拒。
    if cfg.visitor_type == "xtcp" {
        use nfrp_common::nlink::policy::{
            decide_direct, DirectContext, DirectDecision, XtcpPolicy,
        };
        let fallback_name = cfg.fallback_to.trim();
        let policy = XtcpPolicy::parse(&session.link.cfg.nlink.xtcp_policy).unwrap_or_default();
        let ctx = DirectContext {
            // 保守估计：没协商过 `xtcp-policy` 就当作官方对端（老行为）。
            peer_has_policy: session
                .link
                .nlink_caps()
                .contains(nfrp_common::nlink::CAP_XTCP_POLICY),
            // 有 P2P hub 才谈得上打洞（否则 xtcp 本来就只能中继）。
            have_public_addr: session.p2p.is_some(),
            // 对称 NAT 只有实际探测才知道，这里不预判；真失败会由打洞返回。
            symmetric: false,
        };
        let decision = decide_direct(policy, ctx);
        match decision {
            DirectDecision::Fail { reason } => {
                if !fallback_name.is_empty() {
                    return transfer_to_fallback(
                        session_rx,
                        &cfg,
                        &user_id,
                        user_conn,
                        peer,
                        depth,
                        "直连策略条件不满足，按 fallbackTo 回退",
                    )
                    .await;
                }
                anyhow::bail!(
                    "xtcp 直连策略为 {}，但当前条件无法直连（{}）——\
                     这是配置要求的结果，不会静默退回中继。改成 auto 可允许回退。",
                    policy,
                    reason.as_str()
                );
            }
            DirectDecision::Direct => {
                if let Some(route) = &session.p2p {
                    debug!(visitor = %cfg.name, %peer, "xtcp 尝试 P2P 直连（策略 {policy}）");
                    let attempt =
                        p2p::try_punch_as_visitor(route, &session.run_id, &target, &cfg.secret_key);
                    // 上游 `fallbackTimeoutMs` 约束的是”等 tunnel 建立”的时长：
                    // 这里整条打洞尝试（STUN / 牵线 / 握手）都套在同一个截止时间里，
                    // 到点立刻回退，而不是让本地用户连接等满 8 秒 PUNCH_TIMEOUT。
                    let punched = match cfg.effective_fallback_timeout() {
                        Some(limit) => match tokio::time::timeout(limit, attempt).await {
                            Ok(r) => r,
                            Err(_) => Err(anyhow::anyhow!(
                                "P2P 打洞超过 {} ms 仍未成功（fallbackTimeoutMs）",
                                limit.as_millis()
                            )),
                        },
                        None => attempt.await,
                    };
                    match punched {
                        Ok(stream) => {
                            // P2P 直连不是中继流：官方 xtcp visitor 的
                            // `wrapVisitorConn` 用 **visitor 的 secretKey** 派生加解密
                            // 密钥（`[]byte(cfg.SecretKey)`），压缩开关同源。原先
                            // 这里直接明文 relay_between，开了 useEncryption 的
                            // xtcp 直连会与 provider 的密文流对不上 / 全乱。
                            let mut stream = p2p::wrap_p2p_data_stream(
                                Box::pin(stream),
                                cfg.transport.use_encryption,
                                cfg.transport.use_compression,
                                &cfg.secret_key,
                            );
                            match util::relay_between(&mut user_conn, &mut stream).await {
                                Ok((up, down)) => {
                                    debug!(visitor = %cfg.name, "P2P 转发结束：上行 {up}B / 下行 {down}B")
                                }
                                Err(e) => debug!(visitor = %cfg.name, "P2P 转发中断：{e}"),
                            }
                            return Ok(());
                        }
                        Err(e) => {
                            if !fallback_name.is_empty() {
                                debug!(
                                    visitor = %cfg.name,
                                    fallback = fallback_name,
                                    "P2P 打洞失败/超时，按 fallbackTo 转交本地 visitor：{e:#}"
                                );
                                return transfer_to_fallback(
                                    session_rx,
                                    &cfg,
                                    &user_id,
                                    user_conn,
                                    peer,
                                    depth,
                                    "P2P 打洞失败/超时",
                                )
                                .await;
                            }
                            if policy == XtcpPolicy::DirectOnly {
                                return Err(e).context(
                                    "xtcp 直连策略为 direct-only，打洞失败且不允许回退中继（日志里能看到失败原因）",
                                );
                            }
                            debug!(visitor = %cfg.name, "P2P 打洞失败，回退中继：{e:#}");
                        }
                    }
                } else if !fallback_name.is_empty() {
                    // 没有 P2P hub（未配 p2p_port）时 xtcp 只能中继；对官方 frps
                    // 来说中继也必须走 fallbackTo 的 stcp visitor，而不是 xtcp 名字。
                    return transfer_to_fallback(
                        session_rx,
                        &cfg,
                        &user_id,
                        user_conn,
                        peer,
                        depth,
                        "没有可用的 P2P 上下文，按 fallbackTo 回退",
                    )
                    .await;
                }
            }
            DirectDecision::Relay { reason } => {
                debug!(
                    visitor = %cfg.name,
                    policy = %policy,
                    reason = reason.as_str(),
                    "按策略走中继"
                );
                if !fallback_name.is_empty() {
                    return transfer_to_fallback(
                        session_rx,
                        &cfg,
                        &user_id,
                        user_conn,
                        peer,
                        depth,
                        "策略要求中继，按 fallbackTo 转交",
                    )
                    .await;
                }
            }
        }
    }

    debug!(visitor = %cfg.name, %peer, "建立 visitor 通道 target={target}");

    let (mut tunnel, leftover) = conn::client_visitor_conn_with_transport(
        session.link.connect().await?,
        session.link.wire,
        &session.run_id,
        &target,
        &cfg.secret_key,
        cfg.transport.use_encryption,
        cfg.transport.use_compression,
    )
    .await
    .with_context(|| {
        format!(
            "visitor [{}] 接入 {target} 失败（密钥不对、user 不在 allow_users、或 provider 未注册？）",
            cfg.name
        )
    })?;

    // 校验通过后本端可能已经开始发数据，残留字节要原样写进去
    if !leftover.is_empty() {
        user_conn.write_all(&leftover).await?;
    }

    match util::relay_between(&mut user_conn, &mut tunnel).await {
        Ok((up, down)) => {
            debug!(visitor = %cfg.name, "visitor 转发结束：上行 {up}B / 下行 {down}B")
        }
        Err(e) => debug!(visitor = %cfg.name, "visitor 转发中断：{e}"),
    }
    Ok(())
}

/// 把已经 accept 的用户连接转交给本进程内名为 `cfg.fallback_to` 的另一个
/// visitor（等价上游 `helper.TransferConn`）。
///
/// 目标 visitor 的配置（`serverName` / `serverUser` / `secretKey`）与线上目标名
/// 在它自己 `run` 时已经算好并登记，这里只负责查表并复用它的 `handle_user`；
/// 不经过额外内部端口，也不要求它监听物理端口（通常 `bindPort = -1`）。
#[allow(clippy::too_many_arguments)]
async fn transfer_to_fallback(
    session_rx: &mut watch::Receiver<Option<Arc<ClientSession>>>,
    cfg: &VisitorConfig,
    user_id: &Arc<String>,
    user_conn: TcpStream,
    peer: std::net::SocketAddr,
    depth: usize,
    why: &str,
) -> Result<()> {
    let name = cfg.fallback_to.trim();
    if name.is_empty() {
        bail!("visitor [{}] 未配置 fallbackTo", cfg.name);
    }
    if name == cfg.name {
        bail!("visitor [{}] 的 fallbackTo 不能指向自己", cfg.name);
    }
    if depth >= 8 {
        bail!(
            "fallbackTo 嵌套超过 8 层（可能形成环）：visitor [{}] -> [{name}]",
            cfg.name
        );
    }
    let target = lookup_local_visitor(user_id.as_str(), name).await?;
    if target.cfg.visitor_type == "sudp" {
        bail!(
            "fallbackTo 指向 sudp visitor [{name}] 不受支持（SUDP 数据面是 UDP）；请指向 stcp/xtcp visitor"
        );
    }
    info!(
        visitor = %cfg.name,
        fallback = %name,
        %why,
        target = %target.target,
        "把本地连接转交给 fallback visitor"
    );
    // 递归 async fn 必须装箱打破无限 future 类型。
    Box::pin(handle_user(
        session_rx,
        target.cfg,
        target.target,
        user_id.clone(),
        user_conn,
        peer,
        depth + 1,
    ))
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unique(prefix: &str) -> String {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        format!("{prefix}-{}-{nanos}", std::process::id())
    }

    /// `bindPort = -1` 的 visitor 不再“启动即消失”：它必须登记成本地 fallback
    /// 目标，`fallbackTo` 才能在 P2P 失败时查到它（上游是 InternalListener）。
    #[tokio::test]
    async fn bind_port_negative_visitor_is_registered_as_fallback_target() {
        let (tx, _rx) = watch::channel::<Option<Arc<ClientSession>>>(None);
        let cfg = VisitorConfig {
            name: unique("stcp-fallback"),
            visitor_type: "stcp".into(),
            server_name: "echo".into(),
            secret_key: "fallback-sk".into(),
            bind_port: -1,
            ..Default::default()
        };
        let user = Arc::new(format!("alice-{}", std::process::id()));
        run(tx.subscribe(), cfg.clone(), user.clone())
            .await
            .expect("bindPort<=0 应只登记、不监听");

        let got = lookup_local_visitor(user.as_str(), &cfg.name)
            .await
            .expect("fallback 目标必须能被查到");
        assert_eq!(got.target, format!("{}.echo", user.as_str()));
        assert_eq!(got.cfg.visitor_type, "stcp");
        assert_eq!(got.cfg.secret_key, "fallback-sk");
        assert_eq!(got.cfg.bind_port, -1);
    }

    /// 上游 `Complete()`：`fallbackTimeoutMs` 未写 / 0 → 1000ms；不配
    /// `fallbackTo` 时没有 fallback 超时（沿用原来的整段 P2P 超时）。
    #[test]
    fn fallback_timeout_matches_upstream_default() {
        let mut cfg = VisitorConfig {
            visitor_type: "xtcp".into(),
            fallback_to: "stcp-visitor".into(),
            ..Default::default()
        };
        assert_eq!(
            cfg.effective_fallback_timeout(),
            Some(Duration::from_millis(1000))
        );
        cfg.fallback_timeout_ms = 250;
        assert_eq!(
            cfg.effective_fallback_timeout(),
            Some(Duration::from_millis(250))
        );
        cfg.fallback_to.clear();
        assert_eq!(cfg.effective_fallback_timeout(), None);
    }
}
