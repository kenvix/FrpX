//! NLink v1 的端到端用例。
//!
//! 这些用例的名字**必须**与 `frpx_common::nlink::policy::MATRIX` 里的
//! `e2e` 字段逐字一致 —— `scripts/nlink_matrix_check.py` 会逐行来这个文件里
//! 找同名的 `#[tokio::test]`，找不到就判 CI 失败。所以"矩阵里写了、其实没测"
//! 这件事没有藏身之处。
//!
//! 覆盖方式：能走真协议的一律走真协议（真起服务端、真握手、真转发）；
//! 只有依赖外部环境的部分（真实对称 NAT、官方 Go 服务端）用"能证明行为一致"
//! 的等价断言，并在 `MATRIX` 的 `note` 里写明限制。

#![cfg(feature = "nlink")]

use std::{
    collections::HashSet,
    net::SocketAddr,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex, OnceLock,
    },
    time::Duration,
};

use frpx_common::{
    config::ServerConfig,
    frp::{
        conn::{self, ConnEvent, FrpConn},
        msg::{FrpMessage, FrpxCaps, NewProxy},
        quic,
        stream::BoxStream,
        WireVersion,
    },
    nlink::{
        frame::{
            FrameKind, Preamble, TAG_BATCH_WORK_CONN, TAG_COUNT, TAG_DETAIL, TAG_IDENTITY, TAG_OK,
            TAG_RESUME_TOKEN, TAG_SESSION, TAG_TRACE_ID,
        },
        knock::{build_knock, send_knock_once, KnockRule},
        parse_features,
        policy::{
            classify, decide_direct, matrix_gaps, probe_plan, ttl_ladder, DirectContext,
            DirectDecision, FailureCode, XtcpPolicy, MATRIX,
        },
        session::{ConnectionId, IdentityKey, TraceId},
        Caps, CAP_BATCH_WORK, CAP_IDENTITY, CAP_RESUME, CAP_RESUME_COMMIT_V2, CAP_RESUME_TOKEN,
        CAP_TRACE, CAP_XTCP_POLICY, FLAG_RESUME,
    },
    security::Credential,
    util,
};
use frpx_server::{serve_on, Registry, ServerLimits};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

const TOKEN: &str = "nlink-e2e-token";

// ---------------------------------------------------------------------------
// 脚手架
// ---------------------------------------------------------------------------

fn empty_metas() -> std::collections::HashMap<String, String> {
    std::collections::HashMap::new()
}

fn base_cfg() -> ServerConfig {
    ServerConfig {
        bind_addr: "127.0.0.1".into(),
        token: TOKEN.to_string(),
        ..Default::default()
    }
}

/// 打开 NLink 并列出能力名。
fn nlink_cfg(features: &[&str]) -> ServerConfig {
    let mut cfg = base_cfg();
    cfg.nlink.enable = true;
    cfg.nlink.features = features.iter().map(|s| s.to_string()).collect();
    cfg
}

fn claimed_ports() -> &'static Mutex<HashSet<u16>> {
    static PORTS: OnceLock<Mutex<HashSet<u16>>> = OnceLock::new();
    PORTS.get_or_init(|| Mutex::new(HashSet::new()))
}

/// TCP / UDP 都空闲的端口（QUIC 与"敲门 + 端口"用例要用）。
fn free_port() -> u16 {
    for _ in 0..512 {
        // 先让 UDP 从 Windows 的 UDP 动态端口范围取号：Windows runner 上
        // Hyper-V/WinNAT 会把大量 TCP 临时端口列为 UDP 排除端口，先绑 TCP
        // 再碰 UDP 时容易连续失败（WSAEACCES）；从 UDP 取号再验证 TCP 同号
        // 通常一次就能命中两边都允许的端口。
        let udp = match std::net::UdpSocket::bind("127.0.0.1:0") {
            Ok(s) => s,
            Err(_) => continue,
        };
        let port = match udp.local_addr() {
            Ok(a) => a.port(),
            Err(_) => continue,
        };
        let tcp = match std::net::TcpListener::bind(("127.0.0.1", port)) {
            Ok(l) => l,
            Err(_) => continue,
        };
        {
            let mut g = claimed_ports().lock().expect("ports");
            if !g.insert(port) {
                continue;
            }
        }
        drop(tcp);
        drop(udp);
        return port;
    }
    panic!("拿不到空闲端口");
}

async fn start_server(cfg: ServerConfig) -> (u16, Arc<Registry>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let registry = Arc::new(Registry::unlimited());
    let reg2 = registry.clone();
    tokio::spawn(async move {
        if let Err(e) = serve_on(listener, Arc::new(cfg), reg2).await {
            eprintln!("服务端退出：{e:#}");
        }
    });
    tokio::time::sleep(Duration::from_millis(80)).await;
    (port, registry)
}

async fn start_server_on(cfg: ServerConfig, port: u16) -> Arc<Registry> {
    let listener = TcpListener::bind(("127.0.0.1", port))
        .await
        .expect("bind 指定端口");
    let registry = Arc::new(Registry::unlimited());
    let reg2 = registry.clone();
    tokio::spawn(async move {
        if let Err(e) = serve_on(listener, Arc::new(cfg), reg2).await {
            eprintln!("服务端退出：{e:#}");
        }
    });
    tokio::time::sleep(Duration::from_millis(80)).await;
    registry
}

async fn echo_service() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.expect("echo bind");
    let addr = l.local_addr().expect("echo addr");
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if s.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    addr
}

/// 带 preamble 登录，返回 `(控制连接, run_id, 协商出的能力位)`。
async fn login_with_preamble(
    port: u16,
    user: &str,
    pre: Option<Preamble>,
) -> anyhow::Result<(FrpConn, String, Caps)> {
    let stream = TcpStream::connect(("127.0.0.1", port)).await?;
    let (conn, run_id, _udp_binary, _caps) = conn::client_handshake_with(
        Box::pin(stream),
        WireVersion::V2,
        &Credential::Token(TOKEN.to_string()),
        "nlink-e2e-client",
        user,
        &empty_metas(),
        0,
        FrpxCaps::default(),
        pre,
    )
    .await?;
    let caps = conn.nlink().map(|s| s.caps).unwrap_or_default();
    Ok((conn, run_id, caps))
}

/// 造一个只声明能力、不带 resume/quic 标志的 preamble。
fn preamble(caps: &[&str]) -> Preamble {
    let bits = parse_features(&caps.iter().map(|s| s.to_string()).collect::<Vec<_>>()).0;
    Preamble::new(bits, ConnectionId::random())
}

async fn register_proxy(
    conn: &mut FrpConn,
    proxy: NewProxy,
) -> frpx_common::frp::msg::NewProxyResp {
    conn.send_msg(&FrpMessage::NewProxy(proxy))
        .await
        .expect("发送 NewProxy");
    loop {
        match conn.recv_msg().await.expect("读消息").expect("连接未关闭") {
            FrpMessage::NewProxyResp(r) => return r,
            _ => continue,
        }
    }
}

fn tcp_proxy(name: &str, port: u16, _local: SocketAddr) -> NewProxy {
    NewProxy {
        proxy_name: name.into(),
        proxy_type: "tcp".into(),
        remote_port: port,
        ..Default::default()
    }
}

/// 不占公网端口的 stcp 代理（用于把续传回执的代理名单撑过单帧上限）。
fn stcp_proxy(name: &str) -> NewProxy {
    NewProxy {
        proxy_name: name.into(),
        proxy_type: "stcp".into(),
        sk: "test-secret".into(),
        ..Default::default()
    }
}

/// 后台响应工作连接请求的"最小 frpc"。
///
/// 同时理解老的 `ReqWorkConn` 与 NLink 的 `BatchReq` —— 后者是
/// `nlink_批量工作连接_一条帧换_n_条连接` 要验的东西。
fn spawn_provider(
    conn: FrpConn,
    port: u16,
    run_id: String,
    local: SocketAddr,
    identity: Option<String>,
    batches: Arc<AtomicUsize>,
) {
    spawn_provider_inner(conn, port, run_id, local, identity, batches, None);
}

/// 同 [`spawn_provider`]，但当 `batch_counts` 为 `Some` 时把每个 `BatchReq`
/// 携带的条数记下来（用于验证客户端请求值与服务端上限的协商结果）。
fn spawn_provider_inner(
    mut conn: FrpConn,
    port: u16,
    run_id: String,
    local: SocketAddr,
    identity: Option<String>,
    batches: Arc<AtomicUsize>,
    batch_counts: Option<Arc<Mutex<Vec<usize>>>>,
) {
    tokio::spawn(async move {
        loop {
            let ev = match conn.recv_event().await {
                Ok(ev) => ev,
                Err(_) => break,
            };
            match ev {
                // `ConnEvent::Msg` 里装的是 `Box<FrpMessage>`（枚举按最大变体
                // 开内存，584 字节的消息装箱后才不会让扩展帧跟着搬运）。
                // 这里要匹配内层变体，所以先绑定再 `matches!`。
                ConnEvent::Msg(m) if matches!(*m, FrpMessage::ReqWorkConn) => {
                    let run = run_id.clone();
                    let id = identity.clone();
                    tokio::spawn(async move {
                        if let Err(e) = serve_work_conn(port, &run, local, id.as_deref()).await {
                            eprintln!("工作连接出错：{e:#}");
                        }
                    });
                }
                ConnEvent::Msg(_) => {}
                ConnEvent::NLink(f) if f.kind == FrameKind::BatchReq => {
                    let n = f.tlvs.get_u32(TAG_COUNT).unwrap_or(1).clamp(1, 64) as usize;
                    batches.fetch_add(1, Ordering::Relaxed);
                    if let Some(counts) = &batch_counts {
                        counts.lock().unwrap_or_else(|e| e.into_inner()).push(n);
                    }
                    for _ in 0..n {
                        let run = run_id.clone();
                        let id = identity.clone();
                        tokio::spawn(async move {
                            if let Err(e) = serve_work_conn(port, &run, local, id.as_deref()).await
                            {
                                eprintln!("批量工作连接出错：{e:#}");
                            }
                        });
                    }
                }
                ConnEvent::NLink(_) => {}
                ConnEvent::Closed => break,
            }
        }
    });
}

async fn serve_work_conn(
    port: u16,
    run_id: &str,
    local: SocketAddr,
    identity: Option<&str>,
) -> anyhow::Result<()> {
    let stream = TcpStream::connect(("127.0.0.1", port)).await?;
    let ts = util::now_unix_secs() as i64;
    let (mut work, leftover, _start) = conn::client_work_conn_with(
        Box::pin(stream),
        WireVersion::V2,
        run_id,
        &Credential::Token(TOKEN.to_string()),
        ts,
        identity,
        frpx_common::frp::v1::DEFAULT_MAX_MSG_LENGTH,
    )
    .await?;
    let mut dst = TcpStream::connect(local).await?;
    if !leftover.is_empty() {
        dst.write_all(&leftover).await?;
    }
    util::relay_between(&mut work, &mut dst).await?;
    Ok(())
}

async fn roundtrip(addr: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut s = TcpStream::connect(addr).await.expect("连接公网端口");
    s.write_all(payload).await.expect("写");
    // 必须**读满** payload.len()：大数据量会被拆成多个 TCP 段，
    // 只 read 一次会拿到半截（限流用例就吃过这个亏）。
    let mut out = Vec::with_capacity(payload.len());
    let mut buf = [0u8; 8192];
    while out.len() < payload.len() {
        let n = s.read(&mut buf).await.expect("读回显");
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    out
}

/// 读下一条事件，带超时（超时也算失败，避免用例挂死）。
async fn next_event(conn: &mut FrpConn, ms: u64) -> anyhow::Result<ConnEvent> {
    tokio::time::timeout(Duration::from_millis(ms), conn.recv_event()).await?
}

// ---------------------------------------------------------------------------
// 1. QUIC 多路复用
// ---------------------------------------------------------------------------

#[tokio::test]
async fn nlink_quic_多路复用_同一条连接跑多条流() {
    let port = free_port();
    let mut cfg = nlink_cfg(&["quic", "trace"]);
    cfg.nlink.quic_listen = format!("127.0.0.1:{port}");
    start_server_on(cfg, port).await;

    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let (endpoint, connection) = quic::connect_with_alpn(&addr, None, frpx_common::nlink::ALPN)
        .await
        .expect("NLink QUIC 应当能连上");

    // 一条 QUIC 连接上并发开 3 条双向流，每条流跑一次完整控制握手。
    let mut run_ids = Vec::new();
    for i in 0..3 {
        let (send, recv) = connection.open_bi().await.expect("开双向流");
        let stream: BoxStream = Box::pin(quic::QuicStream::new(send, recv));
        let mut pre = preamble(&["trace"]);
        pre.tlvs
            .push(TAG_TRACE_ID, TraceId::random().as_bytes().to_vec());
        let (conn, run_id, _udp_binary, _caps) = conn::client_handshake_with(
            stream,
            WireVersion::V2,
            &Credential::Token(TOKEN.to_string()),
            "nlink-quic-client",
            "quic-user",
            &empty_metas(),
            0,
            FrpxCaps::default(),
            Some(pre),
        )
        .await
        .unwrap_or_else(|e| panic!("第 {i} 条流握手失败：{e:#}"));
        assert!(
            conn.nlink().is_some(),
            "第 {i} 条流必须协商出 NLink（否则 preamble 被吃掉了）"
        );
        run_ids.push(run_id);
    }
    let unique: HashSet<&String> = run_ids.iter().collect();
    assert_eq!(unique.len(), 3, "三条流必须是三个独立会话：{run_ids:?}");

    endpoint.close(0u32.into(), b"done");
}

// ---------------------------------------------------------------------------
// 2. QUIC 连接迁移
// ---------------------------------------------------------------------------

#[tokio::test]
async fn nlink_quic_连接迁移后数据不断() {
    let l = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind udp");
    let addr = l.local_addr().expect("addr");
    drop(l);

    let endpoint = quic::listen(&addr).await.expect("监听 QUIC");
    let saddr = endpoint.local_addr().expect("local");
    quic::spawn_stream_acceptor(endpoint, |mut s, _peer| async move {
        let mut buf = [0u8; 4096];
        loop {
            match s.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    let (client_ep, connection) = quic::connect(&saddr, None).await.expect("连接");
    let (mut send, mut recv) = connection.open_bi().await.expect("开流");
    send.write_all(b"before").await.expect("写迁移前数据");
    let mut buf = [0u8; 32];
    let n = recv.read(&mut buf).await.expect("读").expect("有回显");
    assert_eq!(&buf[..n], b"before");

    let before = quic::local_addr(&client_ep).expect("迁移前本地地址");
    // 换一个本地 UDP 端口 —— 相当于 WiFi 切 4G。
    quic::rebind(&client_ep, "127.0.0.1:0".parse().unwrap())
        .await
        .expect("rebind");
    let after = quic::local_addr(&client_ep).expect("迁移后本地地址");
    assert_ne!(before.port(), after.port(), "本地端口必须真的换了");

    // 迁移需要一次 PATH_CHALLENGE/RESPONSE，给一点时间；期间一直重试写。
    let mut ok = false;
    for _ in 0..40 {
        if send.write_all(b"after").await.is_err() {
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        }
        match tokio::time::timeout(Duration::from_millis(300), recv.read(&mut buf)).await {
            Ok(Ok(Some(n))) if &buf[..n] == b"after" => {
                ok = true;
                break;
            }
            _ => tokio::time::sleep(Duration::from_millis(50)).await,
        }
    }
    assert!(ok, "迁移后同一条流必须还能收发数据（连接没断）");
    client_ep.close(0u32.into(), b"bye");
}

// ---------------------------------------------------------------------------
// 3. NAT 探测阶梯
// ---------------------------------------------------------------------------

#[tokio::test]
async fn nlink_nat_探测阶梯与失败原因码() {
    // 阶梯：单调递增、包含最大跳数、超时随 TTL 放大。
    let ladder = ttl_ladder(16);
    assert_eq!(ladder, vec![1, 2, 4, 8, 16]);
    assert!(ladder.windows(2).all(|w| w[0] < w[1]));
    let plan = probe_plan(16, 100);
    assert_eq!(plan.len(), ladder.len());
    assert!(
        plan.windows(2).all(|w| w[0].timeout_ms <= w[1].timeout_ms),
        "越远的跳要给越长的超时：{plan:?}"
    );

    // 真的对一个"没人监听"的本机端口做一次带 TTL 的 UDP 探测：
    // 目的不是"打通"（本来就没有对端），而是确认这条路径**能跑完不报错**，
    // 且无回应时被归类成 peer-unreachable / timeout 而不是 panic。
    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind udp");
    sock.set_ttl(1).expect("设置 TTL");
    sock.send_to(b"frpx-probe", "127.0.0.1:9")
        .await
        .expect("发送探测");
    let results: Vec<(u8, bool)> = vec![(1, false), (2, false)];
    assert_eq!(classify(&results), FailureCode::PeerUnreachable);
    assert_eq!(classify(&[]), FailureCode::Timeout);
    assert_eq!(classify(&[(1, true)]), FailureCode::Ok);

    // 失败原因码必须能稳定地"数字 ↔ 字符串"往返（日志/扩展帧都靠它）。
    for code in 0..=10u8 {
        let fc = FailureCode::from_u8(code).expect("0..=10 都是合法原因码");
        assert_eq!(fc.as_u8(), code);
        assert!(!fc.as_str().is_empty());
    }
    assert_eq!(FailureCode::from_u8(11), None);
}

// ---------------------------------------------------------------------------
// 4. 身份令牌
// ---------------------------------------------------------------------------

#[tokio::test]
async fn nlink_身份令牌_伪造与过期都被拒() {
    let cfg = nlink_cfg(&["identity"]);
    let (port, _reg) = start_server(cfg).await;

    let (mut conn, run_id, caps) =
        login_with_preamble(port, "id-user", Some(preamble(&["identity"])))
            .await
            .expect("登录");
    assert!(caps.contains(CAP_IDENTITY), "必须协商出身份能力：{caps}");

    // 服务端登录后会主动发一张令牌。
    let token = loop {
        match next_event(&mut conn, 2000).await.expect("读事件") {
            ConnEvent::NLink(f) if f.kind == FrameKind::Identity => {
                break f.tlvs.get_str(TAG_IDENTITY).expect("令牌内容");
            }
            ConnEvent::NLink(_) => continue,
            _ => panic!("等 Identity 时收到别的消息"),
        }
    };
    assert!(token.starts_with("v1."), "令牌格式：{token}");

    // ★ 关键理解：TCP 工作连接**不是**登录后就拿到 `StartWorkConn` ——
    //   服务端是在"用户连接 + 工作连接配对"那一刻才下发它。
    //   所以要先注册代理、让一个用户连接排进队列，再拿工作连接去认领。
    let echo = echo_service().await;
    let remote = free_port();
    let resp = register_proxy(&mut conn, tcp_proxy("idp", remote, echo)).await;
    assert!(resp.error.is_empty(), "注册代理失败：{}", resp.error);

    // 1) 正确令牌：用户连接必须被正常转发。
    let user = tokio::spawn(async move {
        let addr: SocketAddr = format!("127.0.0.1:{remote}").parse().unwrap();
        roundtrip(addr, b"with-identity").await
    });
    tokio::time::sleep(Duration::from_millis(150)).await;

    let ts = util::now_unix_secs() as i64;
    let stream = TcpStream::connect(("127.0.0.1", port)).await.expect("连接");
    let (mut work, leftover, start) = tokio::time::timeout(
        Duration::from_secs(5),
        conn::client_work_conn_with(
            Box::pin(stream),
            WireVersion::V2,
            &run_id,
            &Credential::Token(TOKEN.to_string()),
            ts,
            Some(token.as_str()),
            frpx_common::frp::v1::DEFAULT_MAX_MSG_LENGTH,
        ),
    )
    .await
    .expect("正确令牌不应超时（配对成功才会下发 StartWorkConn）")
    .expect("正确令牌必须通过");
    assert!(
        start.proxy_name.ends_with("idp"),
        "StartWorkConn 应指向注册的代理（实际 {}）",
        start.proxy_name
    );
    let mut dst = TcpStream::connect(echo).await.expect("连内网");
    if !leftover.is_empty() {
        dst.write_all(&leftover).await.expect("转发残留");
    }
    let _ = util::relay_between(&mut work, &mut dst).await;
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), user)
            .await
            .expect("用户连接超时")
            .expect("用户任务失败"),
        b"with-identity",
        "带正确令牌的工作连接必须能真的转发数据"
    );

    // 2) 伪造令牌：拒绝。
    let stream = TcpStream::connect(("127.0.0.1", port)).await.expect("连接");
    let forged = tokio::time::timeout(
        Duration::from_secs(5),
        conn::client_work_conn_with(
            Box::pin(stream),
            WireVersion::V2,
            &run_id,
            &Credential::Token(TOKEN.to_string()),
            ts,
            Some("v1.9999999999.deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"),
            frpx_common::frp::v1::DEFAULT_MAX_MSG_LENGTH,
        ),
    )
    .await
    .expect("被拒应当很快返回");
    assert!(forged.is_err(), "伪造令牌必须被拒，实际通过了");

    // 3) 过期令牌：用同一个密钥签发、但 TTL 已经是过去时。
    let key = IdentityKey::derive(TOKEN);
    let expired = key.issue(
        &run_id,
        "id-user",
        Duration::from_secs(1),
        std::time::SystemTime::now() - Duration::from_secs(3600),
    );
    assert!(
        key.verify(&expired, &run_id, "id-user", std::time::SystemTime::now())
            .is_err(),
        "过期令牌在服务端同一套校验下必须失败"
    );
    let stream = TcpStream::connect(("127.0.0.1", port)).await.expect("连接");
    let r = tokio::time::timeout(
        Duration::from_secs(5),
        conn::client_work_conn_with(
            Box::pin(stream),
            WireVersion::V2,
            &run_id,
            &Credential::Token(TOKEN.to_string()),
            ts,
            Some(expired.as_str()),
            frpx_common::frp::v1::DEFAULT_MAX_MSG_LENGTH,
        ),
    )
    .await
    .expect("被拒应当很快返回");
    assert!(r.is_err(), "过期令牌必须被拒");

    // 4) 换一个用户签发的令牌也不能用（绑定 run_id + user）。
    let other = key.issue(
        &run_id,
        "another-user",
        Duration::from_secs(300),
        std::time::SystemTime::now(),
    );
    assert!(
        key.verify(&other, &run_id, "id-user", std::time::SystemTime::now())
            .is_err(),
        "令牌必须绑定用户"
    );
}

// ---------------------------------------------------------------------------
// 5. 细粒度限流
// ---------------------------------------------------------------------------

#[tokio::test]
async fn nlink_限流_按代理令牌桶真的限速() {
    let echo = echo_service().await;
    let remote = free_port();

    let mut cfg = nlink_cfg(&["rate-limit"]);
    cfg.nlink.limits = vec![frpx_common::nlink::ratelimit::RateLimitRule {
        proxy: "web".into(),
        user: "rl-user".into(),
        rate: 64 * 1024,
        burst: 16 * 1024,
    }];
    let (port, registry) = start_server(cfg).await;

    let (mut conn, run_id, caps) =
        login_with_preamble(port, "rl-user", Some(preamble(&["rate-limit"])))
            .await
            .expect("登录");
    assert!(caps.any());
    let resp = register_proxy(&mut conn, tcp_proxy("web", remote, echo)).await;
    assert!(resp.error.is_empty(), "注册失败：{}", resp.error);

    spawn_provider(
        conn,
        port,
        run_id,
        echo,
        None,
        Arc::new(AtomicUsize::new(0)),
    );

    let payload = vec![b'x'; 64 * 1024];
    let started = std::time::Instant::now();
    let addr: SocketAddr = format!("127.0.0.1:{remote}").parse().unwrap();
    let got = roundtrip(addr, &payload).await;
    let elapsed = started.elapsed();

    assert_eq!(got.len(), payload.len(), "限流不能丢数据");
    assert_eq!(got, payload, "限流不能改数据");
    // 64 KiB、突发 16 KiB、速率 64 KiB/s ⇒ 至少要把 48 KiB 摊到 0.75 秒。
    assert!(
        elapsed >= Duration::from_millis(450),
        "实测只用了 {elapsed:?}，限流没有生效"
    );
    let throttled = registry.nlink().limiter.throttled_count();
    assert!(throttled > 0, "令牌桶应当记录到限流等待，实际 {throttled}");
}

// ---------------------------------------------------------------------------
// 6. trace id
// ---------------------------------------------------------------------------

#[tokio::test]
async fn nlink_trace_控制连接与数据面共享同一个_id() {
    let cfg = nlink_cfg(&["trace"]);
    let (port, registry) = start_server(cfg).await;

    let trace = TraceId::random();
    let session = ConnectionId::random();
    let mut pre = Preamble::new(parse_features(&["trace".to_string()]).0, session);
    pre.tlvs.push(TAG_TRACE_ID, trace.as_bytes().to_vec());

    let (_conn, run_id, caps) = login_with_preamble(port, "trace-user", Some(pre))
        .await
        .expect("登录");
    assert!(caps.contains(CAP_TRACE));

    // 服务端会话状态里必须记着**同一个** trace id —— 数据面
    // （工作连接、代理会话）都挂在这个 ClientState 上，所以这一个断言
    // 就等价于"控制与数据面共享同一个 id"。
    let client = registry.get(&run_id).expect("客户端应在注册表里");
    let st = client.nlink().expect("会话应带 NLink 状态");
    assert_eq!(st.trace, trace, "trace id 在两端必须一致");
    assert_eq!(st.session, session, "connection id 也必须一致");
}

// ---------------------------------------------------------------------------
// 7. 批量工作连接
// ---------------------------------------------------------------------------

#[tokio::test]
async fn nlink_批量工作连接_一条帧换_n_条连接() {
    let echo = echo_service().await;
    let remote = free_port();
    let mut cfg = nlink_cfg(&["batch-work-conn"]);
    cfg.nlink.batch_work_conn = 16;
    let (port, _registry) = start_server(cfg).await;

    let (mut conn, run_id, caps) =
        login_with_preamble(port, "batch-user", Some(preamble(&["batch-work-conn"])))
            .await
            .expect("登录");
    assert!(caps.contains(CAP_BATCH_WORK));
    let resp = register_proxy(&mut conn, tcp_proxy("batch", remote, echo)).await;
    assert!(resp.error.is_empty(), "{}", resp.error);

    let batches = Arc::new(AtomicUsize::new(0));
    spawn_provider(conn, port, run_id, echo, None, batches.clone());

    // 同时打 24 条用户连接：服务端看到 backlog > 1 就会用一条 BatchReq
    // 换 N 条工作连接，而不是发 N 次 ReqWorkConn。
    let mut handles = Vec::new();
    for i in 0..24u8 {
        handles.push(tokio::spawn(async move {
            let addr: SocketAddr = format!("127.0.0.1:{remote}").parse().unwrap();
            let payload = format!("hello-{i}");
            let got = roundtrip(addr, payload.as_bytes()).await;
            assert_eq!(got, payload.as_bytes(), "第 {i} 条连接的转发结果不对");
        }));
    }
    for h in handles {
        tokio::time::timeout(Duration::from_secs(20), h)
            .await
            .expect("超时")
            .expect("任务失败");
    }

    assert!(
        batches.load(Ordering::Relaxed) > 0,
        "至少应当出现一次 BatchReq（批量能力没生效）"
    );
}

/// 新客户端在 preamble 里请求批量条数时，服务端取
/// `min(客户端请求, 服务端 batch_work_conn)`；旧客户端不带该 TLV 的兼容
/// 路径由上面 `nlink_批量工作连接_一条帧换_n_条连接` 覆盖。
#[tokio::test]
async fn nlink_批量工作连接_按客户端请求与服务端上限取小() {
    for (server_cap, requested) in [(16usize, 2u32), (2usize, 8u32)] {
        let echo = echo_service().await;
        let remote = free_port();
        let mut cfg = nlink_cfg(&["batch-work-conn"]);
        cfg.nlink.batch_work_conn = server_cap;
        let (port, _registry) = start_server(cfg).await;

        let mut pre = preamble(&["batch-work-conn"]);
        pre.tlvs
            .push(TAG_BATCH_WORK_CONN, requested.to_be_bytes().to_vec());
        let (mut conn, run_id, caps) = login_with_preamble(port, "batch-negotiated", Some(pre))
            .await
            .expect("登录");
        assert!(caps.contains(CAP_BATCH_WORK));
        let resp = register_proxy(&mut conn, tcp_proxy("batch-negotiated", remote, echo)).await;
        assert!(resp.error.is_empty(), "{}", resp.error);

        let batches = Arc::new(AtomicUsize::new(0));
        let counts = Arc::new(Mutex::new(Vec::<usize>::new()));
        spawn_provider_inner(
            conn,
            port,
            run_id,
            echo,
            None,
            batches.clone(),
            Some(counts.clone()),
        );

        let mut handles = Vec::new();
        for i in 0..24u8 {
            handles.push(tokio::spawn(async move {
                let addr: SocketAddr = format!("127.0.0.1:{remote}").parse().unwrap();
                let payload = format!("neg-{i}");
                assert_eq!(
                    roundtrip(addr, payload.as_bytes()).await,
                    payload.as_bytes()
                );
            }));
        }
        for h in handles {
            tokio::time::timeout(Duration::from_secs(20), h)
                .await
                .expect("超时")
                .expect("任务失败");
        }
        let counts = counts.lock().unwrap_or_else(|e| e.into_inner()).clone();
        assert!(
            !counts.is_empty(),
            "server_cap={server_cap}, requested={requested}: 未观察到 BatchReq"
        );
        assert!(
            counts
                .iter()
                .all(|&n| n <= requested as usize && n <= server_cap),
            "server_cap={server_cap}, requested={requested}: BatchReq 条数超过协商值：{counts:?}"
        );
        assert!(
            counts
                .iter()
                .any(|&n| n == (requested as usize).min(server_cap)),
            "server_cap={server_cap}, requested={requested}: 未出现 min(请求,上限) 条 BatchReq：{counts:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// 8. 断线续传
// ---------------------------------------------------------------------------

#[tokio::test]
async fn nlink_断线续传_端口与代理状态保留() {
    let echo = echo_service().await;
    let remote = free_port();
    let cfg = nlink_cfg(&["resume"]);
    let (port, registry) = start_server(cfg).await;

    let session = ConnectionId::random();
    let pre = pre2(session);

    let (mut conn, run_id, caps) = login_with_preamble(port, "resume-user", Some(pre.clone()))
        .await
        .expect("第一次登录");
    assert!(caps.contains(CAP_RESUME));
    let token = read_resume_token(&mut conn).await;
    let first = register_proxy(&mut conn, tcp_proxy("resume", remote, echo)).await;
    assert!(first.error.is_empty(), "{}", first.error);
    let old_addr = first.remote_addr.clone();
    // 官方 v0.72.1 的 TCP `remote_addr` 是 `:<实际端口>`（不含 host）；
    // register.rs 已按官方对齐，续传必须原样返回同一个值。
    assert_eq!(old_addr, format!(":{remote}"));
    assert!(registry.reserved_ports().contains(&remote));

    // 断开控制连接：会话应当进入"暂停"而不是被清掉。
    drop(conn);
    let mut saved = false;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        if !registry.nlink().resume.is_empty() {
            saved = true;
            break;
        }
    }
    assert!(saved, "断开后应当写入续传状态");

    // 关键断言①：暂停期间在线表里已经没有它，但**公网端口还在监听**。
    assert!(
        registry.get(&run_id).is_none(),
        "暂停期间不应继续挂在在线表（避免工作连接 / 面板误用旧 run_id）"
    );
    assert!(
        registry.reserved_ports().contains(&remote),
        "暂停期间监听器与端口必须保留，否则续传就等于重连"
    );
    // 真连一下：端口能 accept 才说明监听器活着（此刻没有工作连接，连上即断）。
    let probe = TcpStream::connect(("127.0.0.1", remote))
        .await
        .expect("暂停期间监听器必须仍然绑定在公网端口上");
    drop(probe);

    // 同一个 connection id + FLAG_RESUME 重连：必须命中，并换发新 run_id。
    let (mut conn2, run_id2, caps2) =
        login_with_preamble(port, "resume-user", Some(with_resume_token(pre, &token)))
            .await
            .expect("续传登录");
    assert!(caps2.contains(CAP_RESUME));
    let resp = loop {
        match next_event(&mut conn2, 2000).await.expect("读事件") {
            ConnEvent::NLink(f) if f.kind == FrameKind::ResumeResp => break f,
            ConnEvent::NLink(_) => continue,
            _ => panic!("等 ResumeResp 时收到别的消息"),
        }
    };
    let resumed = resp
        .tlvs
        .get(TAG_OK)
        .and_then(|v| v.first().copied())
        .map(|b| b != 0)
        .unwrap_or(false);
    assert!(resumed, "续传票存在时服务端必须回 ok=1");
    let detail = resp.tlvs.get_str(TAG_DETAIL).unwrap_or_default();
    assert!(
        detail.lines().any(|n| n.ends_with(".resume")),
        "续传回执必须列出恢复的代理，实际：{detail:?}"
    );
    assert_ne!(run_id2, run_id, "续传必须换发新 run_id");

    // 关键断言②：新 run_id 在册、旧 run_id 已消失、代理与端口原样恢复。
    let restored = registry.get(&run_id2).expect("续传后必须重新上线");
    assert!(
        restored
            .proxy_names()
            .iter()
            .any(|n| n.ends_with(".resume")),
        "续传后代理表必须包含原代理：{:?}",
        restored.proxy_names()
    );
    assert!(registry.get(&run_id).is_none(), "旧 run_id 必须已摘除");
    assert!(
        registry.reserved_ports().contains(&remote),
        "续传后端口必须仍是原来那一个"
    );

    // 关键断言③：客户端照常重发 NewProxy 时，同名同配置必须复用原监听器，
    // 而不是重新 bind（否则这里会直接 Address already in use）。
    let again = register_proxy(&mut conn2, tcp_proxy("resume", remote, echo)).await;
    assert!(again.error.is_empty(), "{}", again.error);
    assert_eq!(
        again.remote_addr, old_addr,
        "续传后同名同配置 NewProxy 必须返回原 remote_addr"
    );
    assert!(registry.reserved_ports().contains(&remote));

    // 关键断言④：数据面走的确实是**新控制连接** ——
    // 让 conn2 扮演 frpc 建立工作连接，再从原公网端口回环一次。
    spawn_provider(
        conn2,
        port,
        run_id2,
        echo,
        None,
        Arc::new(AtomicUsize::new(0)),
    );
    let payload = b"resume-state-restored";
    let got = roundtrip(SocketAddr::from(([127, 0, 0, 1], remote)), payload).await;
    assert_eq!(&got, payload, "续传后的原端口必须能正常转发");
}

/// 回归（Round 4）：恢复的代理名列表超过 8192 字节时，ResumeResp 不能发送失败。
///
/// 旧实现把整份名单塞进一帧 `TAG_DETAIL`：`send_nlink` 在帧编码检查处报
/// "扩展帧过大"，而此时客户端已经 `reattach` 进 registry 却还没装
/// `ClientGuard` / 名额 —— 旧 ClientState 无守卫地留在 online 表里，同时
/// max_clients 名额被 drop，后续登录会绕过上限。
#[tokio::test]
async fn nlink_续传回执名单超单帧上限仍能恢复且不泄漏名额() {
    let cfg = nlink_cfg(&["resume"]);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("addr").port();
    let registry = Arc::new(Registry::new(ServerLimits {
        max_clients: 1,
        ..Default::default()
    }));
    let reg2 = registry.clone();
    tokio::spawn(async move {
        let _ = serve_on(listener, Arc::new(cfg), reg2).await;
    });
    tokio::time::sleep(Duration::from_millis(80)).await;

    let session = ConnectionId::random();
    let pre = pre2(session);
    let (mut conn, _run_id, _caps) = login_with_preamble(port, "resume-big", Some(pre.clone()))
        .await
        .expect("第一次登录");
    let token = read_resume_token(&mut conn).await;

    // 100 个长名 stcp 代理（不占公网端口）⇒ 名单远超单帧 8192 字节上限。
    let mut names: Vec<String> = Vec::new();
    for i in 0..100 {
        let short = format!("p{i:03}-{}", "x".repeat(100));
        let resp = register_proxy(&mut conn, stcp_proxy(&short)).await;
        assert!(
            resp.error.is_empty(),
            "注册第 {i} 条代理失败：{}",
            resp.error
        );
        names.push(format!("resume-big.{short}"));
    }
    let expected_len = names.len();
    assert!(
        names.join("\n").len() > frpx_common::nlink::frame::MAX_FRAME,
        "前置：名单必须超过单帧上限才测得到（实际 {} 字节）",
        names.join("\n").len()
    );

    // 断开控制连接 → 进入暂停续传。
    drop(conn);
    let mut saved = false;
    for _ in 0..80 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        if !registry.nlink().resume.is_empty() {
            saved = true;
            break;
        }
    }
    assert!(saved, "断开后应当写入续传状态");

    // 同一 connection id + 身份回来续传：必须收到（未超限的）ResumeResp 并恢复全部代理。
    let (mut conn2, run_id2, _caps2) =
        login_with_preamble(port, "resume-big", Some(with_resume_token(pre, &token)))
            .await
            .expect("超大名单的续传登录不应在握手阶段被 8192 上限打断");
    let resp = loop {
        match next_event(&mut conn2, 2000).await.expect("读事件") {
            ConnEvent::NLink(f) if f.kind == FrameKind::ResumeResp => break f,
            ConnEvent::NLink(_) => continue,
            _ => panic!("等 ResumeResp 时收到别的消息"),
        }
    };
    let resumed = resp
        .tlvs
        .get(TAG_OK)
        .and_then(|v| v.first().copied())
        .map(|b| b != 0)
        .unwrap_or(false);
    assert!(resumed, "续传必须成功（ok=1）");
    assert!(
        resp.encode().len() <= frpx_common::nlink::frame::MAX_FRAME,
        "ResumeResp 整帧必须落在单帧上限内：{} 字节",
        resp.encode().len()
    );
    let detail = resp.tlvs.get_str(TAG_DETAIL).unwrap_or_default();
    assert!(!detail.is_empty(), "被裁剪后仍应保留能放进预算的代理名");
    for line in detail.lines() {
        assert!(
            names.iter().any(|n| n == line),
            "裁剪必须按代理名边界进行，不能切出半个名字：{line:?}"
        );
    }
    assert!(
        detail.lines().count() < expected_len,
        "前置：名单确实超过单帧，detail 应当发生了截断"
    );

    let restored = registry.get(&run_id2).expect("续传后必须重新上线");
    assert_eq!(
        restored.proxy_names().len(),
        expected_len,
        "全部代理必须保留（不能被 8192 上限吞掉）"
    );
    assert!(
        registry.visitors.get(&names[0]).is_some(),
        "原 visitor 记录必须仍在"
    );

    // max_clients=1：名额必须仍被续传会话占着。
    // 若 send_nlink 失败后名额被 drop（旧 bug），第二个客户端会成功登记。
    let (mut other_conn, _other_run, _) = login_with_preamble(port, "resume-other", None)
        .await
        .expect("max_clients 的拒绝在 LoginResp 之后通过 NewProxyResp 下发");
    let ev = next_event(&mut other_conn, 2000)
        .await
        .expect("max_clients=1 时应立刻收到拒绝；超时说明名额泄漏、第二个客户端被登记了");
    match ev {
        ConnEvent::Msg(m) => match *m {
            FrpMessage::NewProxyResp(r) => {
                assert!(
                    r.error.contains("too many clients"),
                    "应收到 max_clients 拒绝，实际：{r:?}"
                );
            }
            other => panic!("期望 NewProxyResp，实际 {}", other.name()),
        },
        _ => panic!("期望 NewProxyResp 拒绝消息"),
    }
    assert_eq!(registry.client_count(), 1, "续传会话必须仍是唯一在线客户端");
}

#[tokio::test]
async fn nlink_断线续传_身份不匹配不能抢会话_删除的代理会释放端口() {
    let echo = echo_service().await;
    let remote = free_port();
    let cfg = nlink_cfg(&["resume"]);
    let (port, registry) = start_server(cfg).await;

    let session = ConnectionId::random();
    let pre = pre2(session);
    let (mut conn, _run_id, _caps) = login_with_preamble(port, "resume-user", Some(pre.clone()))
        .await
        .expect("第一次登录");
    let token = read_resume_token(&mut conn).await;
    let resp = register_proxy(&mut conn, tcp_proxy("victim", remote, echo)).await;
    assert!(resp.error.is_empty(), "{}", resp.error);
    drop(conn);
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        if !registry.nlink().resume.is_empty() {
            break;
        }
    }

    // 攻击者拿到同一个 connection id（例如从日志 / 侧信道），用自己的
    // 合法登录来抢：身份不同必须 ok=0，并且**不能**把受害者的暂停会话
    // 取走或回收 —— 否则这就是一个"知道了 id 就能打断别人隧道"的 DoS。
    let (mut attacker, _arun, _acaps) = login_with_preamble(port, "attacker", Some(pre.clone()))
        .await
        .expect("攻击者登录");
    let aresp = loop {
        match next_event(&mut attacker, 2000).await.expect("读事件") {
            ConnEvent::NLink(f) if f.kind == FrameKind::ResumeResp => break f,
            ConnEvent::NLink(_) => continue,
            _ => panic!("等 ResumeResp 时收到别的消息"),
        }
    };
    let aok = aresp
        .tlvs
        .get(TAG_OK)
        .and_then(|v| v.first().copied())
        .map(|b| b != 0)
        .unwrap_or(false);
    assert!(!aok, "身份不匹配的续传必须被拒绝");
    assert!(
        registry.reserved_ports().contains(&remote),
        "被拒绝的续传不得回收受害者的监听器"
    );
    drop(attacker);
    tokio::time::sleep(Duration::from_millis(150)).await;

    // 受害者带正确 user/client_id 回来：仍然能续上（说明会话没被抢走）。
    let (mut victim, vrun, _vcaps) =
        login_with_preamble(port, "resume-user", Some(with_resume_token(pre, &token)))
            .await
            .expect("受害者续传登录");
    let vresp = loop {
        match next_event(&mut victim, 2000).await.expect("读事件") {
            ConnEvent::NLink(f) if f.kind == FrameKind::ResumeResp => break f,
            ConnEvent::NLink(_) => continue,
            _ => panic!("等 ResumeResp 时收到别的消息"),
        }
    };
    let vok = vresp
        .tlvs
        .get(TAG_OK)
        .and_then(|v| v.first().copied())
        .map(|b| b != 0)
        .unwrap_or(false);
    assert!(vok, "被攻击者尝试过之后，合法客户端仍必须能续传");
    assert!(
        vresp
            .tlvs
            .get_str(TAG_DETAIL)
            .unwrap_or_default()
            .lines()
            .any(|n| n.ends_with(".victim")),
        "合法续传必须拿回原代理"
    );

    // 票是一次性的：同一个 session 已经消费掉了，不能再被第二个登录复用。
    assert!(
        registry
            .take_suspended_if(session, "resume-user", "nlink-e2e-client")
            .is_none(),
        "续传成功后的暂停条目必须已被消费"
    );

    // 续传对账：客户端只报告"最终还在的代理"。这里报空清单，
    // 服务端必须把上次遗留下来、这次配置里已删除的代理回收掉。
    let commit =
        frpx_common::nlink::Frame::new(FrameKind::ResumeCommit).with(TAG_DETAIL, Vec::new());
    victim.send_nlink(&commit).await.expect("发送 ResumeCommit");

    let mut freed = false;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        if !registry.reserved_ports().contains(&remote) {
            freed = true;
            break;
        }
    }
    assert!(freed, "续传对账后，配置里删掉的代理端口必须释放");
    assert!(
        registry
            .get(&vrun)
            .is_some_and(|c| c.proxy_names().is_empty()),
        "续传对账后代理表必须为空：{:?}",
        registry.get(&vrun).map(|c| c.proxy_names())
    );
    // 端口真的回到了内核手里：能重新 bind 才算释放，不只是从表里删掉。
    std::net::TcpListener::bind(("127.0.0.1", remote)).expect("端口释放后必须能重新绑定");
}

/// 0.7.0 及更早的客户端不认识 `ResumeCommit`。它们续传后只重发**还在配置里的**
/// 代理；被删掉的没人提。服务端必须在宽限期后用"代次没刷新"把这类代理回收，
/// 否则旧端口会一直占着，直到进程重启。
#[tokio::test]
async fn nlink_旧客户端续传_宽限期后回收已删除的代理() {
    let echo = echo_service().await;
    let remote = free_port();
    let cfg = nlink_cfg(&["resume"]);
    let (port, registry) = start_server(cfg).await;

    let session = ConnectionId::random();
    // 旧客户端：未协商 resume-token，也不回传令牌 —— 只凭 session_id +
    // user + client_id 的旧式续传必须继续可用。
    let pre = legacy_pre(session);
    let (mut conn, _run, _caps) = login_with_preamble(port, "old-client", Some(pre.clone()))
        .await
        .expect("第一次登录");
    let resp = register_proxy(&mut conn, tcp_proxy("gone", remote, echo)).await;
    assert!(resp.error.is_empty(), "{}", resp.error);
    drop(conn);
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        if !registry.nlink().resume.is_empty() {
            break;
        }
    }

    let (mut conn2, run2, _caps2) = login_with_preamble(port, "old-client", Some(pre))
        .await
        .expect("续传登录");
    let resumed = loop {
        match next_event(&mut conn2, 2000).await.expect("读事件") {
            ConnEvent::NLink(f) if f.kind == FrameKind::ResumeResp => break f,
            ConnEvent::NLink(_) => continue,
            _ => panic!("等 ResumeResp 时收到别的消息"),
        }
    };
    assert_eq!(
        resumed.tlvs.get(TAG_OK).and_then(|v| v.first().copied()),
        Some(1),
        "续传必须成功"
    );

    // 模拟老客户端：**不重发** NewProxy、也**不发** ResumeCommit。
    let mut freed = false;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(500)).await;
        if !registry.reserved_ports().contains(&remote) {
            freed = true;
            break;
        }
    }
    assert!(
        freed,
        "宽限期结束后必须回收没被重新注册的代理端口（run={run2}）"
    );
    assert!(
        registry
            .get(&run2)
            .is_some_and(|c| c.proxy_names().is_empty()),
        "代理表必须被清空"
    );
    std::net::TcpListener::bind(("127.0.0.1", remote)).expect("端口释放后必须能重新绑定");
}

/// 一次性续传令牌：同一张令牌不能续传两次。
///
/// # 这条测试盯着什么
///
/// 0.7.1 的续传身份是 `user + client_id + session_id` 三元组 —— 都是**标识**
/// 而不是凭证。明文链路上抄走 preamble 的观察者可以冒充。
/// 0.7.2 引入一次性令牌：登记在待用表里，**用一次就作废**。
///
/// 所以这里验证两件事：
/// 1. 首次续传成功（带正确令牌）；
/// 2. 同一个 session + 同一张令牌再来一次 —— 必须失败，
///    因为令牌已被消费，而不是"签名对了就放行"。
#[tokio::test]
async fn nlink_续传令牌只能用一次() {
    let echo = echo_service().await;
    let remote = free_port();
    let cfg = nlink_cfg(&["resume"]);
    let (port, registry) = start_server(cfg).await;

    let session = ConnectionId::random();
    let pre = pre2(session);

    // ---- 第一次登录：服务端应当在 ResumeResp 里下发令牌 ----
    //
    // ★ 必须**先读令牌再去注册代理**。`register_proxy` 内部会等待
    //   `NewProxyResp`，而 `ResumeResp` 是先到的 —— 顺带在那一轮里被读走后
    //   这里就再也等不到了（测试会卡到超时）。
    let (mut conn, _run_id, _caps) = login_with_preamble(port, "tok-user", Some(pre.clone()))
        .await
        .expect("首次登录");

    let resp = loop {
        match next_event(&mut conn, 2000).await.expect("读事件") {
            ConnEvent::NLink(f) if f.kind == FrameKind::ResumeResp => break f,
            ConnEvent::NLink(_) => continue,
            _ => panic!("等 ResumeResp 时收到别的消息"),
        }
    };
    let token = resp
        .tlvs
        .get_str(frpx_common::nlink::frame::TAG_RESUME_TOKEN)
        .expect("服务端必须下发一次性续传令牌");

    let _ = register_proxy(&mut conn, tcp_proxy("tok", remote, echo)).await;

    // 断开，等它进入暂停
    drop(conn);
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        if !registry.nlink().resume.is_empty() {
            break;
        }
    }
    assert!(!registry.nlink().resume.is_empty(), "应当写入续传状态");

    // ---- 带令牌续传：应当成功 ----
    let mut pre_2nd = pre.clone();
    pre_2nd.tlvs.push(
        frpx_common::nlink::frame::TAG_RESUME_TOKEN,
        token.clone().into_bytes(),
    );
    let (mut conn2, _run2, _c2) = login_with_preamble(port, "tok-user", Some(pre_2nd.clone()))
        .await
        .expect("带令牌续传登录");
    let resp2 = loop {
        match next_event(&mut conn2, 2000).await.expect("读事件") {
            ConnEvent::NLink(f) if f.kind == FrameKind::ResumeResp => break f,
            ConnEvent::NLink(_) => continue,
            _ => panic!("等 ResumeResp 时收到别的消息"),
        }
    };
    assert!(
        resp2
            .tlvs
            .get(TAG_OK)
            .and_then(|v| v.first().copied())
            .map(|b| b != 0)
            .unwrap_or(false),
        "带正确令牌首次续传必须成功"
    );
    drop(conn2);

    // ---- 用**同一张**令牌再来一次：必须失败 ----
    //
    // 这是防重放的核心断言。失败原因可能是"令牌已被消费"或"没有暂停会话"，
    // 两种都算通过，但令牌**绝不能被再次接受**。
    for _ in 0..20 {
        tokio::time::sleep(Duration::from_millis(30)).await;
        if !registry.nlink().resume.is_empty() {
            break;
        }
    }
    let (mut conn3, _run3, _c3) = login_with_preamble(port, "tok-user", Some(pre_2nd))
        .await
        .expect("第三次登录");
    let resp3 = loop {
        match next_event(&mut conn3, 2000).await.expect("读事件") {
            ConnEvent::NLink(f) if f.kind == FrameKind::ResumeResp => break f,
            ConnEvent::NLink(_) => continue,
            _ => panic!("等 ResumeResp 时收到别的消息"),
        }
    };
    let ok3 = resp3
        .tlvs
        .get(TAG_OK)
        .and_then(|v| v.first().copied())
        .map(|b| b != 0)
        .unwrap_or(false);
    assert!(!ok3, "同一张一次性令牌不能被用来续传第二次（防重放）");
}

/// Round 23 F1/F2：协商 `resume-token` 后，续传必须出示一次性令牌。
///
/// * 缺 `TAG_RESUME_TOKEN` 不能默认放行，也不能因为省略 `resume-token`
///   能力位就降级成“只认 session_id + user + client_id”；
/// * 无令牌的尝试不得取走 / 回收仍待续传的暂停会话（其监听端口继续保留），
///   也不能替受害者当前在线的 session id 签发一张可续传的令牌（服务端换发
///   随机 session id 并通过 `TAG_SESSION` 告知）；
/// * 真正的客户端随后带令牌回来仍必须续传成功并拿回原代理。
#[tokio::test]
async fn nlink_续传令牌_缺少令牌不能凭会话标识续传() {
    let echo = echo_service().await;
    let remote = free_port();
    let cfg = nlink_cfg(&["resume"]);
    let (port, registry) = start_server(cfg).await;

    let ok = |f: &frpx_common::nlink::Frame| {
        f.tlvs
            .get(TAG_OK)
            .and_then(|v| v.first().copied())
            .map(|b| b != 0)
            .unwrap_or(false)
    };

    let session = ConnectionId::random();
    let pre = pre2(session);
    let (mut conn, _run, caps) = login_with_preamble(port, "token-user", Some(pre.clone()))
        .await
        .expect("第一次登录");
    assert!(
        caps.contains(CAP_RESUME_TOKEN),
        "启用 resume 的新客户端必须自动声明 resume-token：{caps}"
    );
    let token = read_resume_token(&mut conn).await;
    let resp = register_proxy(&mut conn, tcp_proxy("guard", remote, echo)).await;
    assert!(resp.error.is_empty(), "{}", resp.error);
    drop(conn);
    wait_resume_saved(&registry).await;

    // 1) 新客户端不带令牌回来（有 FLAG_RESUME、也声明了 resume-token）：拒绝，
    //    不能把暂停会话取走；服务端为这次全新会话换发随机 id 并另行下发令牌。
    let (mut missing, _r1, _c1) = login_with_preamble(port, "token-user", Some(pre.clone()))
        .await
        .expect("无令牌续传登录");
    let resp = read_resume_resp(&mut missing).await;
    assert!(!ok(&resp), "缺少 TAG_RESUME_TOKEN 时不能 ok=1");
    assert!(
        resp.tlvs.get(TAG_DETAIL).is_none(),
        "续传未命中时不能把受害者的代理列表当作续传回执下发"
    );
    let new_session = resp
        .tlvs
        .get(TAG_SESSION)
        .expect("协商 resume-token 时 ResumeResp 应回传实际 session id");
    assert_ne!(
        new_session,
        session.as_bytes(),
        "原 session 已被占用时必须换发新的 session id，不能替它签令牌"
    );
    assert!(
        registry.reserved_ports().contains(&remote),
        "无令牌尝试不得回收仍待续传的暂停会话（监听端口必须保留）"
    );
    assert_eq!(
        registry.suspended_count(),
        1,
        "无令牌尝试后，真正待续传的暂停会话仍应保留"
    );
    drop(missing);

    // 2) 攻击者省略 resume-token 能力位伪装旧客户端，同样不能降级：
    //    该 session 仍登记有待用令牌，缺少 TAG_RESUME_TOKEN 必须拒绝。
    let mut downgraded = pre.clone();
    downgraded.caps = Caps(CAP_RESUME);
    let (mut legacy, _r2, caps2) = login_with_preamble(port, "token-user", Some(downgraded))
        .await
        .expect("省略能力位的续传登录");
    assert!(!caps2.contains(CAP_RESUME_TOKEN), "{caps2}");
    let resp = read_resume_resp(&mut legacy).await;
    assert!(
        !ok(&resp),
        "有待用令牌的 session 不能因省略 resume-token 能力位而降级放行"
    );
    drop(legacy);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        registry.reserved_ports().contains(&remote),
        "降级尝试不得回收 / 取走原暂停会话"
    );

    // 3) 合法客户端带原令牌回来：仍能命中暂停会话并拿回原代理。
    let (mut victim, run, _c3) =
        login_with_preamble(port, "token-user", Some(with_resume_token(pre, &token)))
            .await
            .expect("带令牌续传登录");
    let resp = read_resume_resp(&mut victim).await;
    assert!(ok(&resp), "带正确一次性令牌的续传必须成功");
    assert!(
        resp.tlvs
            .get_str(TAG_DETAIL)
            .unwrap_or_default()
            .lines()
            .any(|n| n.ends_with(".guard")),
        "合法续传必须拿回原代理"
    );
    assert!(
        registry
            .get(&run)
            .is_some_and(|c| c.proxy_names().iter().any(|n| n.ends_with(".guard"))),
        "续传后原代理必须仍在线"
    );
    assert!(registry.reserved_ports().contains(&remote));
}

/// Round 24 F1：0.7.11 旧客户端（未协商 `resume-token`）在服务端升级后仍会
/// 回传旧服务端签发的令牌。该 session 没有待用令牌时必须忽略陈旧令牌、
/// 走旧式会话标识校验完成续传，并补发新令牌让后续续传回到一次性令牌路径。
#[tokio::test]
async fn nlink_round24_旧客户端陈旧令牌_可回退续传并换发新令牌() {
    let echo = echo_service().await;
    let remote = free_port();
    let cfg = nlink_cfg(&["resume"]);
    let (port, registry) = start_server(cfg).await;

    let session = ConnectionId::random();
    // 升级前旧服务端留下的暂停会话：它没有待用令牌。
    let (mut first, _first_run, _c0) =
        login_with_preamble(port, "legacy-stale-user", Some(legacy_pre(session)))
            .await
            .expect("旧客户端首连");
    let first_resp = register_proxy(&mut first, tcp_proxy("legacy-stale", remote, echo)).await;
    assert!(first_resp.error.is_empty(), "{}", first_resp.error);
    drop(first);
    wait_resume_saved(&registry).await;

    // 旧客户端还攥着升级前的旧令牌回来：它已无待用条目，不能永远卡死。
    let stale = "r1.9999999999.00000000000000000000000000000000.00";
    let (mut second, run2, _c2) = login_with_preamble(
        port,
        "legacy-stale-user",
        Some(with_resume_token(legacy_pre(session), stale)),
    )
    .await
    .expect("旧客户端带陈旧令牌续传");
    let resp = read_resume_resp(&mut second).await;
    assert!(
        resume_resp_ok(&resp),
        "无待用令牌时陈旧令牌必须走旧式回退并成功续传"
    );
    assert_eq!(
        resp.tlvs.get(TAG_SESSION),
        Some(session.as_bytes().as_slice()),
        "未发生冲突时 session id 必须保持不变"
    );
    let token = resp
        .tlvs
        .get_str(TAG_RESUME_TOKEN)
        .expect("旧客户端出示过令牌，必须补发新令牌")
        .to_string();
    assert!(
        registry.reserved_ports().contains(&remote),
        "旧式续传必须保留原监听端口"
    );
    assert!(
        registry
            .get(&run2)
            .is_some_and(|c| c.proxy_names().iter().any(|n| n.ends_with(".legacy-stale"))),
        "旧式续传必须拿回原代理"
    );
    drop(second);
    wait_resume_saved(&registry).await;

    // 下一次带补发的新令牌回来：一次性令牌校验成功，且再滚动拿到下一张。
    let (mut third, run3, _c3) = login_with_preamble(
        port,
        "legacy-stale-user",
        Some(with_resume_token(legacy_pre(session), &token)),
    )
    .await
    .expect("旧客户端带新令牌续传");
    let resp = read_resume_resp(&mut third).await;
    assert!(resume_resp_ok(&resp), "补发的新令牌必须能成功续传");
    assert!(
        resp.tlvs.get_str(TAG_RESUME_TOKEN).is_some(),
        "旧客户端续传后必须继续拿到下一轮令牌"
    );
    assert!(registry.reserved_ports().contains(&remote));
    assert!(
        registry
            .get(&run3)
            .is_some_and(|c| c.proxy_names().iter().any(|n| n.ends_with(".legacy-stale"))),
        "带新令牌续传必须仍保留原代理"
    );
    drop(third);
}

/// Round 24 F2：只声明旧式 `CAP_RESUME` 的续传登录不能复用 victim 在线的
/// session id；否则它的 suspend 会占住 victim 的 id，让 victim 断线时反被
/// reclaim，随后有效令牌也续传失败。
#[tokio::test]
async fn nlink_round24_旧客户端不能占用在线会话_防止暂停会话被顶掉() {
    let echo = echo_service().await;
    let remote = free_port();
    let cfg = nlink_cfg(&["resume"]);
    let (port, registry) = start_server(cfg).await;

    let session = ConnectionId::random();
    let pre = pre2(session);
    let (mut victim, victim_run, _caps) =
        login_with_preamble(port, "victim-user", Some(pre.clone()))
            .await
            .expect("victim 登录");
    let token = read_resume_token(&mut victim).await;
    let resp = register_proxy(&mut victim, tcp_proxy("victim-guard", remote, echo)).await;
    assert!(resp.error.is_empty(), "{}", resp.error);
    let victim_client = registry.get(&victim_run).expect("victim 应在线");

    // 旧能力攻击者：CAP_RESUME only、不带令牌，复用 victim session id 并
    // 在断开时 suspend。
    let (mut attacker, attacker_run, attacker_caps) =
        login_with_preamble(port, "victim-user", Some(legacy_pre(session)))
            .await
            .expect("旧式攻击者登录");
    assert!(!attacker_caps.contains(CAP_RESUME_TOKEN), "{attacker_caps}");
    let resp = read_resume_resp(&mut attacker).await;
    assert!(
        !resume_resp_ok(&resp),
        "victim 有待用令牌，旧式无令牌续传必须失败"
    );
    let rerolled = resp
        .tlvs
        .get(TAG_SESSION)
        .expect("旧式登录遇到被占用的 session id 也必须换发并回传新 id")
        .to_vec();
    assert_ne!(
        rerolled.as_slice(),
        session.as_bytes(),
        "victim 仍在线：CAP_RESUME-only 登录必须换发 session id"
    );
    // ResumeResp 在 Registry::insert 之前发送；等攻击者完成登记再断言。
    let mut attacker_session = None;
    for _ in 0..200 {
        if let Some(c) = registry.get(&attacker_run) {
            attacker_session = c.nlink().map(|st| st.session);
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let attacker_session = attacker_session.expect("攻击者应在超时内完成登记");
    assert_eq!(attacker_session.as_bytes(), rerolled.as_slice());
    assert_ne!(attacker_session, session);
    assert!(!victim_client.is_stopped());
    assert_eq!(victim_client.nlink().unwrap().session, session);

    drop(attacker);
    wait_resume_saved(&registry).await;
    assert_eq!(
        registry.suspended_count(),
        1,
        "攻击者应挂在自己换发后的 session id 下"
    );

    drop(victim);
    for _ in 0..100 {
        if registry.suspended_count() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        !victim_client.is_stopped(),
        "victim 的 suspend 不得被后到的旧式会话顶掉并 reclaim"
    );
    assert_eq!(
        registry.suspended_count(),
        2,
        "攻击者与 victim 应各自挂在自己的 session id 下"
    );

    // victim 带原令牌回来：仍能续传成功并拿回原代理。
    let (mut resumed, resumed_run, _c) =
        login_with_preamble(port, "victim-user", Some(with_resume_token(pre, &token)))
            .await
            .expect("victim 带令牌续传");
    let resp = read_resume_resp(&mut resumed).await;
    assert!(resume_resp_ok(&resp), "victim 带有效一次性令牌必须续传成功");
    assert!(
        resp.tlvs
            .get_str(TAG_DETAIL)
            .unwrap_or_default()
            .lines()
            .any(|n| n.ends_with(".victim-guard")),
        "victim 续传必须拿回原代理"
    );
    assert!(
        registry
            .get(&resumed_run)
            .is_some_and(|c| c.proxy_names().iter().any(|n| n.ends_with(".victim-guard"))),
        "victim 续传后原代理必须仍在线"
    );
    assert!(registry.reserved_ports().contains(&remote));
    drop(resumed);
}

/// `ResumeCommit` 分片：代理名多到超过单帧上限时，仍然能完成对账。
///
/// # 这条测试盯着什么
///
/// 0.7.1 把整份名单塞进一帧。超过 8192 字节客户端只能**拒绝发送**，
/// 于是"已删除的代理立即可回收"静默降级成 10 秒宽限期。
/// 0.7.2 分片后不再有名单长度限制。
#[test]
fn nlink_resume_commit_超长名单能分片重组() {
    use frpx_common::nlink::frame::{
        encode_resume_commit, CommitAssembler, CommitEncoding, MAX_FRAME, TAG_CHUNK, TAG_CHUNKS,
        TAG_RESUME_TOKEN,
    };

    // 造一份必然超过单帧上限的名单
    let names: Vec<String> = (0..3000)
        .map(|i| format!("user{}.a-long-enough-proxy-name-{i:05}", i % 7))
        .collect();
    let total_bytes: usize = names.iter().map(|n| n.len() + 1).sum();
    assert!(
        total_bytes > MAX_FRAME,
        "前提：这份名单必须超过单帧上限（{total_bytes} 字节）"
    );

    let frames = encode_resume_commit(&names);
    assert!(frames.len() > 1, "超长名单必须被拆成多帧");

    let mut asm = CommitAssembler::new();
    let mut got: Option<Vec<String>> = None;
    for f in &frames {
        let enc = CommitEncoding::detect(&f.tlvs);
        let part = enc.payload(&f.tlvs);
        if let Some((idx, total)) = f.tlvs.commit_chunk_info() {
            if let Some(all) = asm.push(idx, total, enc, part).expect("分片合法") {
                got = Some(all);
            }
        } else {
            got = Some(
                frpx_common::nlink::frame::decode_commit_names(enc, part).expect("单帧名单合法"),
            );
        }
    }
    assert_eq!(
        got.expect("必须收齐"),
        names,
        "分片重组后的名单必须与原始完全一致"
    );

    // 令牌 TLV 与分片 TLV 不能撞号（两者都在 0x4E00 段里）
    assert_ne!(TAG_RESUME_TOKEN, TAG_CHUNK);
    assert_ne!(TAG_RESUME_TOKEN, TAG_CHUNKS);
}

/// Round 15：`ResumeCommit` 的代理名必须**精确**对账。
///
/// 旧实现把 `TAG_DETAIL` 按 `.lines().map(str::trim)` 切分：名字里带换行 /
/// 回车会被拆成碎片、首尾空白被 trim，永远匹配不上 `client.proxy_names()`，
/// 对账会把代理直接关掉；单个名字超过 `COMMIT_CHUNK_BUDGET` 时旧分片器
/// 也不会切它，帧超过 `MAX_FRAME` 导致 `send_nlink` 失败。
///
/// 新客户端对这类名字改用 v2 长度前缀载荷（超长名字可跨帧），服务端精确解出
/// 原名；本测试走真实控制连接 + 真实 `encode_resume_commit_for_peer` 验证
/// 这些代理在续传对账后仍全部保留。
#[tokio::test]
async fn nlink_resume_commit_特殊名字经_v2_无损对账() {
    use frpx_common::nlink::frame::{
        encode_resume_commit_for_peer, COMMIT_CHUNK_BUDGET, MAX_FRAME,
    };

    let cfg = nlink_cfg(&["resume"]);
    let (port, registry) = start_server(cfg).await;

    let session = ConnectionId::random();
    let pre = pre2(session);
    let (mut conn, _run, _caps) = login_with_preamble(port, "resume-special", Some(pre.clone()))
        .await
        .expect("第一次登录");
    let token = read_resume_token(&mut conn).await;

    // stcp 不占公网端口；名字分别含 `\n`、`\r\n`、首尾空白与超长（必须跨帧）。
    let locals = [
        "a\nb".to_string(),
        "c\r\nd".to_string(),
        " spaced ".to_string(),
        format!("long-{}", "x".repeat(COMMIT_CHUNK_BUDGET * 2)),
    ];
    let mut wire: Vec<String> = Vec::new();
    for (i, local) in locals.iter().enumerate() {
        let resp = register_proxy(&mut conn, stcp_proxy(local)).await;
        assert!(
            resp.error.is_empty(),
            "注册第 {i} 条代理失败：{}",
            resp.error
        );
        wire.push(format!("resume-special.{local}"));
    }

    // 断开控制连接 → 进入暂停续传。
    drop(conn);
    let mut saved = false;
    for _ in 0..80 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        if !registry.nlink().resume.is_empty() {
            saved = true;
            break;
        }
    }
    assert!(saved, "断开后应当写入续传状态");

    // 同一 connection id + 身份回来续传。
    let (mut conn2, run2, caps2) =
        login_with_preamble(port, "resume-special", Some(with_resume_token(pre, &token)))
            .await
            .expect("续传登录");
    let resumed = loop {
        match next_event(&mut conn2, 2000).await.expect("读事件") {
            ConnEvent::NLink(f) if f.kind == FrameKind::ResumeResp => break f,
            ConnEvent::NLink(_) => continue,
            _ => panic!("等 ResumeResp 时收到别的消息"),
        }
    };
    assert_eq!(
        resumed.tlvs.get(TAG_OK).and_then(|v| v.first().copied()),
        Some(1),
        "续传必须成功（ok=1）"
    );

    // 新-新协商：服务端必须回显 `resume-commit-v2`，客户端才会发 v2。
    assert!(
        caps2.contains(CAP_RESUME_COMMIT_V2),
        "新服务端必须回显 CAP_RESUME_COMMIT_V2（实际能力位：{caps2}）"
    );
    assert!(
        caps2.contains(CAP_RESUME),
        "resume 能力本身也必须在交集里：{caps2}"
    );

    // 新客户端编码：特殊名字走 v2，超长名让整份名单被拆成多帧。
    let plan = encode_resume_commit_for_peer(&wire, caps2);
    assert!(plan.skipped.is_empty());
    let frames = plan.frames;
    assert!(
        frames.iter().all(|f| f
            .tlvs
            .get(frpx_common::nlink::frame::TAG_COMMIT_NAMES_V2)
            .is_some()),
        "协商出 v2 后，特殊名字必须走长度前缀编码"
    );
    assert!(frames.len() > 1, "超长名字应让 ResumeCommit 分片");
    for f in &frames {
        assert!(
            f.encode().len() <= MAX_FRAME,
            "ResumeCommit 帧必须能通过 send_nlink 的 MAX_FRAME 检查（{} 字节）",
            f.encode().len()
        );
        conn2.send_nlink(f).await.expect("发送 ResumeCommit");
    }

    // 对账收齐后全部 4 条代理必须仍在（旧实现会全关掉，或超长名卡在发送端）。
    let mut kept = false;
    for _ in 0..80 {
        tokio::time::sleep(Duration::from_millis(25)).await;
        if registry
            .get(&run2)
            .is_some_and(|c| c.proxy_names().len() == wire.len())
        {
            kept = true;
            break;
        }
    }
    let mut names = registry
        .get(&run2)
        .map(|c| c.proxy_names())
        .unwrap_or_default();
    assert!(kept, "特殊名字必须全部保留，实际：{names:?}");
    names.sort();
    let mut expected = wire.clone();
    expected.sort();
    assert_eq!(
        names, expected,
        "对账名单必须与客户端原样一致（不 trim、不拆分）"
    );
}

/// Round 16：`ResumeCommit` v2 必须经 `CAP_RESUME_COMMIT_V2` 协商。
///
/// v0.7.10 服务端只读 `TAG_DETAIL`；如果新客户端在未协商 v2 时发
/// `TAG_COMMIT_NAMES_V2`-only 的帧，旧服务端会读到空名单并关掉该会话的
/// **全部**代理。这里用不带新能力位的 preamble（协商交集里就没有 v2 位）
/// 同时模拟旧对端的协商结果，验证四条路径：
///
/// 1. 新-新协商出 v2：特殊名字走长度前缀编码，已删除代理立即回收；
/// 2. 旧对端未协商 v2 + 特殊名字：客户端整份跳过对账（不发送任何帧），
///    旧对端原样保留全部代理，不会误关；
/// 3. 旧对端未协商 v2 + 全普通名字：照常走 legacy `TAG_DETAIL`，已删除代理回收；
/// 4. 0.7.11 旧客户端不认识该能力位却仍会直发 v2：新服务端照常接收并精确对账。
#[tokio::test]
async fn nlink_resume_commit_v2_仅协商后发送_旧服务端安全回退() {
    use frpx_common::nlink::frame::{
        encode_resume_commit, encode_resume_commit_for_peer, TAG_COMMIT_NAMES_V2,
    };

    let cfg = nlink_cfg(&["resume"]);
    let (port, registry) = start_server(cfg).await;
    let sorted = |mut v: Vec<String>| {
        v.sort();
        v
    };

    // ---- 1) 新-新：resume 自动带上 v2 子能力，特殊名字按 v2 对账 ----
    {
        let session = ConnectionId::random();
        let pre = pre2(session);
        let (mut conn, _run, caps) = login_with_preamble(port, "r16-commit-new", Some(pre.clone()))
            .await
            .expect("第一次登录");
        let token = read_resume_token(&mut conn).await;
        assert!(
            caps.contains(CAP_RESUME_COMMIT_V2),
            "启用 resume 的新服务端必须自动声明 v2 能力位：{caps}"
        );
        for local in ["new\na", "new-gone"] {
            let resp = register_proxy(&mut conn, stcp_proxy(local)).await;
            assert!(resp.error.is_empty(), "注册 {local:?} 失败：{}", resp.error);
        }
        drop(conn);
        wait_resume_saved(&registry).await;

        let (mut conn2, run2, caps2) =
            login_with_preamble(port, "r16-commit-new", Some(with_resume_token(pre, &token)))
                .await
                .expect("续传登录");
        assert!(
            caps2.contains(CAP_RESUME_COMMIT_V2),
            "续传登录也必须协商出 v2 能力位：{caps2}"
        );
        expect_resume_ok(&mut conn2).await;

        let wanted = vec!["r16-commit-new.new\na".to_string()];
        let plan = encode_resume_commit_for_peer(&wanted, caps2);
        assert!(plan.skipped.is_empty());
        assert!(
            !plan.frames.is_empty()
                && plan
                    .frames
                    .iter()
                    .all(|f| f.tlvs.get(TAG_COMMIT_NAMES_V2).is_some()),
            "协商出 v2 后特殊名字必须走长度前缀编码"
        );
        for f in &plan.frames {
            conn2.send_nlink(f).await.expect("发送 ResumeCommit");
        }
        let mut kept = false;
        for _ in 0..80 {
            tokio::time::sleep(Duration::from_millis(25)).await;
            if registry
                .get(&run2)
                .is_some_and(|c| sorted(c.proxy_names()) == sorted(wanted.clone()))
            {
                kept = true;
                break;
            }
        }
        assert!(
            kept,
            "v2 对账后应只保留特殊名字并回收 deleted：{:?}",
            registry.get(&run2).map(|c| c.proxy_names())
        );
    }

    // ---- 2) 旧对端未协商 v2 + 特殊名字：整份跳过对账，不能误关任何代理 ----
    {
        let session = ConnectionId::random();
        let pre = legacy_pre(session);
        let (mut conn, _run, caps) =
            login_with_preamble(port, "r16-commit-oldcap", Some(pre.clone()))
                .await
                .expect("第一次登录");
        assert!(
            caps.contains(CAP_RESUME) && !caps.contains(CAP_RESUME_COMMIT_V2),
            "不带新能力位的 preamble 必须协商成旧服务端的能力交集：{caps}"
        );
        for local in ["old-keep", "old\na", "old-gone"] {
            let resp = register_proxy(&mut conn, stcp_proxy(local)).await;
            assert!(resp.error.is_empty(), "注册 {local:?} 失败：{}", resp.error);
        }
        drop(conn);
        wait_resume_saved(&registry).await;

        let (mut conn2, run2, caps2) = login_with_preamble(port, "r16-commit-oldcap", Some(pre))
            .await
            .expect("续传登录");
        assert!(!caps2.contains(CAP_RESUME_COMMIT_V2), "{caps2}");
        expect_resume_ok(&mut conn2).await;

        // 客户端只报告 old-keep 与 old\na；old-gone 是配置里已删除的代理。
        // 但名单里有旧换行格式承载不了的名字，而旧对端没有 v2 解码器。
        let wanted = vec![
            "r16-commit-oldcap.old-keep".to_string(),
            "r16-commit-oldcap.old\na".to_string(),
        ];
        let plan = encode_resume_commit_for_peer(&wanted, caps2);
        assert!(
            plan.frames.is_empty(),
            "未协商 v2 时绝不能发 v2-only 帧：旧服务端会读成空名单并关掉全部代理"
        );
        assert_eq!(plan.skipped, wanted, "整份名单都应标记为未上报");
        // 什么都不发：旧服务端保守保留该会话的全部旧代理。
        tokio::time::sleep(Duration::from_millis(300)).await;
        let mut names = registry
            .get(&run2)
            .expect("续传会话必须仍在线")
            .proxy_names();
        names.sort();
        let mut expected = vec![
            "r16-commit-oldcap.old-keep".to_string(),
            "r16-commit-oldcap.old-gone".to_string(),
            "r16-commit-oldcap.old\na".to_string(),
        ];
        expected.sort();
        assert_eq!(
            names, expected,
            "旧对端未协商 v2 时必须原样保留全部旧代理，不能因空名单全关"
        );

        // ---- 4) 模拟 0.7.11 旧客户端：未协商新位但直接发 v2，新服务端仍接受 ----
        let old_client_frames = encode_resume_commit(&wanted);
        assert!(
            !old_client_frames.is_empty()
                && old_client_frames
                    .iter()
                    .all(|f| f.tlvs.get(TAG_COMMIT_NAMES_V2).is_some()),
            "旧客户端路径应当发 v2（用于验证服务端兼容）"
        );
        for f in &old_client_frames {
            conn2.send_nlink(f).await.expect("发送旧客户端 v2 帧");
        }
        let mut reconciled = false;
        for _ in 0..80 {
            tokio::time::sleep(Duration::from_millis(25)).await;
            if registry
                .get(&run2)
                .is_some_and(|c| sorted(c.proxy_names()) == sorted(wanted.clone()))
            {
                reconciled = true;
                break;
            }
        }
        assert!(
            reconciled,
            "新服务端必须照常接收旧客户端直发的 v2 帧并精确对账：{:?}",
            registry.get(&run2).map(|c| c.proxy_names())
        );
    }

    // ---- 3) 旧对端未协商 v2 + 全普通名字：legacy TAG_DETAIL 照常对账 ----
    {
        let session = ConnectionId::random();
        let pre = legacy_pre(session);
        let (mut conn, _run, caps) =
            login_with_preamble(port, "r16-commit-legacy", Some(pre.clone()))
                .await
                .expect("第一次登录");
        assert!(!caps.contains(CAP_RESUME_COMMIT_V2), "{caps}");
        for local in ["legacy-keep", "legacy-gone"] {
            let resp = register_proxy(&mut conn, stcp_proxy(local)).await;
            assert!(resp.error.is_empty(), "注册 {local:?} 失败：{}", resp.error);
        }
        drop(conn);
        wait_resume_saved(&registry).await;

        let (mut conn2, run2, caps2) = login_with_preamble(port, "r16-commit-legacy", Some(pre))
            .await
            .expect("续传登录");
        assert!(!caps2.contains(CAP_RESUME_COMMIT_V2), "{caps2}");
        expect_resume_ok(&mut conn2).await;

        let wanted = vec!["r16-commit-legacy.legacy-keep".to_string()];
        let plan = encode_resume_commit_for_peer(&wanted, caps2);
        assert!(plan.skipped.is_empty());
        assert!(
            !plan.frames.is_empty()
                && plan.frames.iter().all(|f| {
                    f.tlvs.get(TAG_DETAIL).is_some() && f.tlvs.get(TAG_COMMIT_NAMES_V2).is_none()
                }),
            "未协商 v2 的普通名单必须仍走 legacy TAG_DETAIL"
        );
        for f in &plan.frames {
            conn2.send_nlink(f).await.expect("发送 legacy ResumeCommit");
        }
        let mut reconciled = false;
        for _ in 0..80 {
            tokio::time::sleep(Duration::from_millis(25)).await;
            if registry
                .get(&run2)
                .is_some_and(|c| sorted(c.proxy_names()) == sorted(wanted.clone()))
            {
                reconciled = true;
                break;
            }
        }
        assert!(
            reconciled,
            "旧对端未协商 v2 时普通名单仍须能立即回收已删除代理：{:?}",
            registry.get(&run2).map(|c| c.proxy_names())
        );
    }
}

/// 同一会话用同一个代理名重新注册（改端口 / 改配置）：旧监听器必须先回收。
///
/// 否则 `add_proxy` 只是覆盖 map 条目，旧 `TcpListener` 的 task 没人 abort，
/// 客户端可以用一个名字反复注册，把 allowPorts 里的端口一个个占住且永不释放。
#[tokio::test]
async fn 同名代理改端口_旧监听器必须释放() {
    let p1 = free_port();
    let p2 = free_port();
    assert_ne!(p1, p2, "需要两个不同端口");
    let echo = echo_service().await;
    let (port, _reg) = start_server(base_cfg()).await;
    let (mut conn, _run, _caps) = login_with_preamble(port, "rebind-user", None)
        .await
        .expect("登录");

    let r1 = register_proxy(&mut conn, tcp_proxy("dup", p1, echo)).await;
    assert!(r1.error.is_empty(), "第一次注册失败：{}", r1.error);
    let r2 = register_proxy(&mut conn, tcp_proxy("dup", p2, echo)).await;
    assert!(r2.error.is_empty(), "改端口后注册失败：{}", r2.error);

    // abort 是异步的，给旧 task 一点时间 drop listener；CI 上可能慢于 200ms，
    // 所以轮询而不是只 sleep 一次，避免把调度抖动误判成泄漏。
    let mut freed = false;
    for _ in 0..20 {
        if std::net::TcpListener::bind(("127.0.0.1", p1)).is_ok() {
            freed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        freed,
        "旧端口必须已释放（否则每次换端口都会泄漏一个监听器）"
    );
    assert!(
        std::net::TcpListener::bind(("127.0.0.1", p2)).is_err(),
        "新端口必须仍在监听"
    );
}

fn pre2(session: ConnectionId) -> Preamble {
    let mut p = Preamble::new(parse_features(&["resume".to_string()]).0, session);
    p.flags |= FLAG_RESUME;
    p
}

/// 只声明旧的 `CAP_RESUME`、不带 `CAP_RESUME_COMMIT_V2` 的 preamble。
///
/// 等价于 0.7.10/0.7.11 对端协商出的能力交集（旧端不认识 v2 位，不会回显）。
fn legacy_pre(session: ConnectionId) -> Preamble {
    let mut p = Preamble::new(Caps(CAP_RESUME), session);
    p.flags |= FLAG_RESUME;
    p
}

/// 等控制连接断开后会话被写入续传表。
async fn wait_resume_saved(registry: &Registry) {
    for _ in 0..100 {
        if !registry.nlink().resume.is_empty() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("断开后应当写入续传状态");
}

/// 读一条 `ResumeResp` 并断言续传成功（`ok=1`）。
async fn expect_resume_ok(conn: &mut FrpConn) -> frpx_common::nlink::Frame {
    loop {
        match next_event(conn, 2000).await.expect("读事件") {
            ConnEvent::NLink(f) if f.kind == FrameKind::ResumeResp => {
                assert_eq!(
                    f.tlvs.get(TAG_OK).and_then(|v| v.first().copied()),
                    Some(1),
                    "续传必须成功（ok=1）"
                );
                return f;
            }
            ConnEvent::NLink(_) => continue,
            _ => panic!("等 ResumeResp 时收到别的消息"),
        }
    }
}

/// 读一条 `ResumeResp`（不校验 `ok`）。
async fn read_resume_resp(conn: &mut FrpConn) -> frpx_common::nlink::Frame {
    loop {
        match next_event(conn, 2000).await.expect("读事件") {
            ConnEvent::NLink(f) if f.kind == FrameKind::ResumeResp => return f,
            ConnEvent::NLink(_) => continue,
            _ => panic!("等 ResumeResp 时收到别的消息"),
        }
    }
}

fn resume_resp_ok(frame: &frpx_common::nlink::Frame) -> bool {
    frame
        .tlvs
        .get(TAG_OK)
        .and_then(|v| v.first().copied())
        .map(|b| b != 0)
        .unwrap_or(false)
}

/// 读下一条 `ResumeResp` 里的一次性续传令牌。
async fn read_resume_token(conn: &mut FrpConn) -> String {
    read_resume_resp(conn)
        .await
        .tlvs
        .get_str(TAG_RESUME_TOKEN)
        .expect("ResumeResp 必须携带一次性续传令牌")
}

/// 给 preamble 挂上一次性续传令牌。
fn with_resume_token(mut pre: Preamble, token: &str) -> Preamble {
    pre.tlvs.push(TAG_RESUME_TOKEN, token.as_bytes().to_vec());
    pre
}

// ---------------------------------------------------------------------------
// 9. 端口敲门
// ---------------------------------------------------------------------------

#[tokio::test]
async fn nlink_端口敲门_不敲门连不上敲门后能连() {
    let echo = echo_service().await;
    let remote = free_port();
    let secret = "knock-secret-e2e";

    let mut cfg = nlink_cfg(&["port-knock"]);
    cfg.nlink.knock = vec![KnockRule {
        port: remote,
        secret: secret.into(),
        window: 10,
    }];
    let (port, _registry) = start_server(cfg).await;

    let (mut conn, run_id, _caps) =
        login_with_preamble(port, "knock-user", Some(preamble(&["port-knock"])))
            .await
            .expect("登录");
    let resp = register_proxy(&mut conn, tcp_proxy("knock", remote, echo)).await;
    assert!(resp.error.is_empty(), "{}", resp.error);
    spawn_provider(
        conn,
        port,
        run_id,
        echo,
        None,
        Arc::new(AtomicUsize::new(0)),
    );

    let target: SocketAddr = format!("127.0.0.1:{remote}").parse().unwrap();

    // 不敲门：连接会被静默关闭，拿不到回显。
    let mut s = TcpStream::connect(target).await.expect("连接端口");
    let _ = s.write_all(b"hello").await;
    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(3), s.read(&mut buf))
        .await
        .expect("读取超时（说明没被当成业务连接）")
        .unwrap_or(0);
    assert_eq!(n, 0, "未敲门的连接不该收到任何业务数据");

    // 敲门：把 33 字节序列发上去，然后关闭这条"敲门连接"。
    let knock = build_knock(
        secret,
        "127.0.0.1".parse().unwrap(),
        remote,
        std::time::SystemTime::now(),
    );
    let mut k = TcpStream::connect(target).await.expect("连接敲门");
    k.write_all(&knock).await.expect("发送敲门序列");
    drop(k);
    tokio::time::sleep(Duration::from_millis(200)).await;

    // 放行窗口内：正常业务连接能通。
    let got = roundtrip(target, b"after-knock").await;
    assert_eq!(got, b"after-knock", "敲门放行后应当能正常转发");
}

/// 客户端内置敲门器（`client/src/nlink.rs`）使用的 `send_knock_once` 必须
/// 能真正通过服务端的同一套 KnockRule + `try_knock` 数据面闸门。
#[tokio::test]
async fn nlink_send_knock_once_能放行服务端端口() {
    let echo = echo_service().await;
    let remote = free_port();
    let secret = "knock-secret-send-helper";

    let mut cfg = nlink_cfg(&["port-knock"]);
    cfg.nlink.knock = vec![KnockRule {
        port: remote,
        secret: secret.into(),
        window: 10,
    }];
    let (port, _registry) = start_server(cfg).await;

    let (mut conn, run_id, _caps) =
        login_with_preamble(port, "knock-helper-user", Some(preamble(&["port-knock"])))
            .await
            .expect("登录");
    let resp = register_proxy(&mut conn, tcp_proxy("knock-helper", remote, echo)).await;
    assert!(resp.error.is_empty(), "{}", resp.error);
    spawn_provider(
        conn,
        port,
        run_id,
        echo,
        None,
        Arc::new(AtomicUsize::new(0)),
    );

    let target: SocketAddr = format!("127.0.0.1:{remote}").parse().unwrap();
    // 未敲门时连接会被闸门当成敲门探测并静默关闭。
    let mut s = TcpStream::connect(target).await.expect("连接端口");
    let _ = s.write_all(b"hello").await;
    let mut buf = [0u8; 16];
    let n = tokio::time::timeout(Duration::from_secs(3), s.read(&mut buf))
        .await
        .expect("读取超时")
        .unwrap_or(0);
    assert_eq!(n, 0, "未敲门的连接不应拿到业务回显");

    send_knock_once(target, secret, Duration::from_secs(2))
        .await
        .expect("send_knock_once 应成功写入敲门序列");
    tokio::time::sleep(Duration::from_millis(200)).await;
    let got = roundtrip(target, b"after-helper-knock").await;
    assert_eq!(got, b"after-helper-knock");
}

// ---------------------------------------------------------------------------
// 10. XTCP 策略
// ---------------------------------------------------------------------------

#[tokio::test]
async fn nlink_xtcp_策略_混合版本下不误判直连() {
    // 先确认"官方对端不会声明能力"这条前提在协议层成立：
    // 不带 preamble 登录时，会话里没有任何能力位。
    let (port, _registry) = start_server(nlink_cfg(&["xtcp-policy"])).await;
    let (_conn, _run_id, caps) = login_with_preamble(port, "xtcp-user", None)
        .await
        .expect("标准登录");
    assert!(!caps.any(), "没协商就不该有能力位（等价于官方对端）");

    // 混合版本：对端不认识策略时必须按保守路径走。
    let official = DirectContext {
        peer_has_policy: false,
        have_public_addr: true,
        symmetric: false,
    };
    assert_eq!(
        decide_direct(XtcpPolicy::Auto, official),
        DirectDecision::Direct,
        "auto + 官方对端 + 有公网地址：保持老行为"
    );
    assert!(
        matches!(
            decide_direct(XtcpPolicy::DirectOnly, official),
            DirectDecision::Fail {
                reason: FailureCode::VersionMismatch
            }
        ),
        "direct-only + 官方对端：必须报错，不能假装直连"
    );

    // 新版本两端：能力协商成功后，direct-only 才允许"真正要求直连"。
    let modern = DirectContext {
        peer_has_policy: true,
        have_public_addr: false,
        symmetric: false,
    };
    assert!(matches!(
        decide_direct(XtcpPolicy::DirectOnly, modern),
        DirectDecision::Fail {
            reason: FailureCode::NoPublicAddr
        }
    ));
    assert!(matches!(
        decide_direct(XtcpPolicy::RelayOnly, modern),
        DirectDecision::Relay {
            reason: FailureCode::PolicyRelayOnly
        }
    ));
    assert_eq!(
        decide_direct(
            XtcpPolicy::Auto,
            DirectContext {
                peer_has_policy: true,
                have_public_addr: true,
                symmetric: false,
            }
        ),
        DirectDecision::Direct
    );

    // 协商层：声明了 xtcp-policy 的对端，服务端必须回显这一位。
    let (_c, _r, caps2) = login_with_preamble(port, "xtcp-user2", Some(preamble(&["xtcp-policy"])))
        .await
        .expect("带 preamble 登录");
    assert!(caps2.contains(CAP_XTCP_POLICY), "能力位必须协商上：{caps2}");
}

// ---------------------------------------------------------------------------
// 11. 兼容边界
// ---------------------------------------------------------------------------

#[tokio::test]
async fn nlink_兼容边界_官方忽略的字段与报错的字段() {
    // ---- A. 官方会**忽略**的字段：多出来的键不能让它解析失败 ----
    //
    // 官方的 `LoginResp` / `NewWorkConn` 用 Go `encoding/json` 解，
    // 默认忽略未知键。这里用"结构体里没有该字段"来模拟官方实现。
    #[derive(serde::Deserialize)]
    struct OfficialLoginResp {
        #[serde(default)]
        run_id: String,
        #[serde(default)]
        error: String,
    }
    let with_nlink = serde_json::json!({
        "run_id": "abc",
        "error": "",
        "_nlink": {"version": 1, "caps": 1, "session": "00", "trace": "11"}
    });
    let parsed: OfficialLoginResp =
        serde_json::from_value(with_nlink).expect("官方实现必须忽略 _nlink");
    assert_eq!(parsed.run_id, "abc");
    assert!(parsed.error.is_empty());

    #[derive(serde::Deserialize)]
    struct OfficialNewWorkConn {
        #[serde(default)]
        run_id: String,
        #[serde(default)]
        #[allow(dead_code)]
        privilege_key: String,
        #[serde(default)]
        timestamp: i64,
    }
    let work = serde_json::json!({
        "run_id": "abc",
        "privilege_key": "k",
        "timestamp": 1,
        "_nlink": "v1.1.deadbeef"
    });
    let w: OfficialNewWorkConn =
        serde_json::from_value(work).expect("官方实现必须忽略工作连接上的 _nlink");
    assert_eq!(w.run_id, "abc");
    assert_eq!(w.timestamp, 1);

    // ---- B. 没协商时**一个字节都不多**：这是"对官方零影响"的硬保证 ----
    let plain = frpx_common::frp::msg::NewWorkConn {
        run_id: "abc".into(),
        privilege_key: "k".into(),
        timestamp: 1,
        nlink: None,
    };
    let json = serde_json::to_value(&plain).expect("序列化");
    assert!(
        json.get("_nlink").is_none(),
        "未协商时不能出现 _nlink 字段：{json}"
    );

    let resp = frpx_common::frp::msg::LoginResp {
        run_id: "abc".into(),
        ..Default::default()
    };
    let json = serde_json::to_value(&resp).expect("序列化");
    assert!(
        json.get("_nlink").is_none(),
        "未协商时 LoginResp 不能出现 _nlink 字段：{json}"
    );

    // ---- C. 官方会**报错**的字段：未知消息类型 / 未知帧类型 ----
    //
    // v1 的未知类型字节：我们的服务端必须断开而不是当没看见
    // （与官方 frps 的 `unknown message type` 对齐）。
    let (port, _registry) = start_server(nlink_cfg(&["trace"])).await;
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.expect("连接");
    // v1 会话：先发一条合法 Login 才能进到"控制消息"阶段太重，
    // 这里直接发一个既不是 v2 魔术字、也不是合法 v1 JSON 开头的东西 ——
    // 服务端应当立刻断开，而不是把它当真。
    s.write_all(b"{\"not\":\"a real login\"}")
        .await
        .expect("写垃圾");
    let mut buf = [0u8; 16];
    let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut buf))
        .await
        .expect("服务端应当有响应或断开")
        .unwrap_or(0);
    assert_eq!(n, 0, "非法 v1 登录必须被断开（官方同样报错）");

    // ---- D. v2 的未知**帧**类型：必须忽略而不是断开（前向兼容） ----
    //
    // 用真正的 v2 握手建会话，然后塞一个没人认识的帧类型，
    // 之后控制会话必须还活着（能继续注册代理）。
    let echo = echo_service().await;
    let remote = free_port();
    let (mut conn, _run_id, _caps) =
        login_with_preamble(port, "compat-user", Some(preamble(&["trace"])))
            .await
            .expect("登录");
    conn.write_frame(0x4D, b"who-knows")
        .await
        .expect("写未知帧");
    let resp = register_proxy(&mut conn, tcp_proxy("compat", remote, echo)).await;
    assert!(
        resp.error.is_empty(),
        "未知帧类型必须被忽略，控制会话还得能用：{}",
        resp.error
    );

    // ---- E. 矩阵与能力位必须一一对应 ----
    let caps = frpx_common::nlink::compiled_caps();
    let gaps = matrix_gaps(caps);
    assert!(gaps.is_empty(), "能力位没有对应的矩阵行：{gaps:?}");
    assert_eq!(MATRIX.len(), 13, "矩阵必须有 13 行");
    for row in MATRIX {
        assert!(!row.e2e.is_empty(), "{} 没有 e2e 用例名", row.feature);
    }
}
