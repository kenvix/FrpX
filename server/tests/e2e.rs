//! 端到端集成测试：进程内起一个**真的** nfrp-server，
//! 再用一个"最小 frp 客户端"按 frp v2 线协议连上来，验证转发是真通的。
//!
//! 为什么要这一层：单元测试再全也只能证明"每个零件符合预期"，
//! 而线上事故几乎都出在**零件之间的时序**上 —— 控制连接建好了但工作连接
//! 要不到、配对成功却没发 StartWorkConn、visitor 校验通过却没取到工作连接。
//! 这些只有在真跑一遍完整协议时才暴露。

use std::{
    collections::HashSet,
    net::SocketAddr,
    sync::{Arc, Mutex, OnceLock},
    time::Duration,
};

#[cfg(feature = "kcp")]
use nfrp_common::frp::{kcp::KcpStream, stream::BoxStream};
use nfrp_common::{
    config::ServerConfig,
    frp::{
        conn::{self, FrpConn},
        msg::{FrpMessage, NewProxy, NewProxyResp, NewWorkConn, UdpPacket},
        v1, WireVersion,
    },
    util,
};
use nfrp_server::{registry::PortProtocol, serve_on, Registry};
#[cfg(feature = "kcp")]
use tokio::net::UdpSocket;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

mod support;

const TOKEN: &str = "e2e-token";

/// 握手用的空 `metas`。
///
/// frp 的 `[metadatas]` 会原样进 `Login.metas`（frp 平台靠 `metas["token"]`
/// 识别隧道）；这些用例走的是自带 token 的模式，不需要附加元数据。
fn empty_metas() -> std::collections::HashMap<String, String> {
    std::collections::HashMap::new()
}

// ---------------------------------------------------------------------------
// 测试脚手架
// ---------------------------------------------------------------------------

/// 起一个真的服务端，返回它监听的端口。
async fn start_server(cfg: ServerConfig) -> u16 {
    start_server_with_registry(cfg).await.0
}

/// 在**指定端口**上起服务端（QUIC 用：端口号得提前挑好，保证 UDP 也能 bind）。
async fn start_server_on(cfg: ServerConfig, port: u16) -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", port))
        .await
        .expect("bind 指定端口");
    let registry = Arc::new(Registry::unlimited());
    tokio::spawn(async move {
        if let Err(e) = serve_on(listener, Arc::new(cfg), registry).await {
            eprintln!("服务端退出：{e:#}");
        }
    });
    tokio::time::sleep(Duration::from_millis(80)).await;
    port
}

/// 与 [`start_server`] 相同，但把 `Registry` 也交出来。
///
/// 有些行为（比如"这个端口背后挂了几个后端"）只能从注册表里读，
/// 光看协议层是看不出来的。
async fn start_server_with_registry(cfg: ServerConfig) -> (u16, Arc<Registry>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("local_addr").port();
    let registry = Arc::new(Registry::unlimited());
    // `serve_on` 不像 `serve_with` 那样从 cfg 安装 HTTP 插件；集成测试里
    // 手动装到 Registry 上，保证走的是与生产入口相同的插件闸。
    if !cfg.http_plugins.is_empty() {
        registry.set_plugins(Arc::new(
            nfrp_common::plugin::PluginManager::from_config(&cfg.http_plugins)
                .expect("测试 HTTP 插件配置非法"),
        ));
    }
    let reg2 = registry.clone();
    tokio::spawn(async move {
        if let Err(e) = serve_on(listener, Arc::new(cfg), reg2).await {
            eprintln!("服务端退出：{e:#}");
        }
    });
    // 等一小会儿，确保 accept 循环已经就绪
    tokio::time::sleep(Duration::from_millis(80)).await;
    (port, registry)
}

fn base_cfg() -> ServerConfig {
    ServerConfig {
        bind_addr: "127.0.0.1".into(),
        token: TOKEN.to_string(),
        ..Default::default()
    }
}

/// 挑一个此刻空闲的端口（给 `remote_port` 用）。
///
/// 端口被释放到再被服务端 bind 之间有一小段窗口，理论上存在竞态；
/// 相比写死端口号（CI 上迟早冲突），这点风险可以接受。
/// 本测试进程已经发出去的端口号。
///
/// `TcpListener::bind("127.0.0.1:0")` 返回的端口在 listener 被 drop 后，
/// 操作系统可以立刻再次分配出去。e2e 用例是并行跑的，两三个测试同时
/// `free_port()` 时就会拿到同一个号，随后一个先 bind 成功、另一个报
/// `Address already in use`。这里把发过的号永久保留，直到测试进程退出，
/// 用一点点地址空间换掉这类随机红灯。
fn claimed_ports() -> &'static Mutex<HashSet<u16>> {
    static PORTS: OnceLock<Mutex<HashSet<u16>>> = OnceLock::new();
    PORTS.get_or_init(|| Mutex::new(HashSet::new()))
}

fn free_port() -> u16 {
    for _ in 0..128 {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .expect("bind ephemeral")
            .local_addr()
            .expect("local_addr")
            .port();
        let mut claimed = claimed_ports().lock().expect("claimed_ports poisoned");
        if claimed.insert(port) {
            return port;
        }
    }
    panic!("试了 128 次都没有拿到未被本进程占用的端口")
}

/// 挑一个**TCP 和 UDP 都 bind 得上**的端口（QUIC / KCP 服务端用）。
///
/// 两个协议空间是独立的：TCP:0 拿到的端口号，UDP 未必能 bind。
/// Windows 上尤其如此 —— Hyper-V 会预留一段 UDP 端口
/// （`netsh interface ipv4 show excludedportrange protocol=udp` 能看到），
/// 落在这段里的号 bind UDP 会直接 `os error 10013`。
/// 早先这里只按 TCP 挑号，测试在本机上就随机红。
///
/// # v0.6.4：消除端口竞态
///
/// 旧实现是 `free_port()`（内部已 drop 掉 TCP listener）之后再 bind UDP：
///
/// ```rust
/// let p = free_port();                                  // TCP listener 已 drop
/// if UdpSocket::bind(("127.0.0.1", p)).is_ok() { ... }   // ← 中间有空窗
/// ```
///
/// 两次 bind 之间没有任何保护，并行测试的另一个线程可能正好抢走这个号，
/// 于是 64 次全撞车并 panic。这是**真实存在**的 flake，不是"偶发环境问题"。
///
/// 现在改成：
/// 1. TCP 与 UDP **同时持有**，两个都绑上了才算这个号可用；
/// 2. 校验通过后登记进 [`claimed_ports`]，本进程内不再发出去；
/// 3. 校验期间 socket 一直被持有，别的测试拿不到这个号。
///
/// 注意：跨**进程**的竞态无法在用户态彻底消除（OS 分配端口的固有性质），
/// 但这里已经把窗口从"两次函数调用之间"压缩到"同一个作用域内"，
/// 并且从根源上去掉了"先放后抢"的写法。
fn free_port_both() -> u16 {
    for _ in 0..128 {
        // TCP 先绑到 0 号，拿一个候选端口；listener **不 drop**
        let tcp = match std::net::TcpListener::bind("127.0.0.1:0") {
            Ok(l) => l,
            Err(_) => continue,
        };
        let p = match tcp.local_addr() {
            Ok(a) => a.port(),
            Err(_) => continue,
        };

        // 在 TCP listener 仍持有的情况下试 UDP：两个都能绑才算数
        let udp = match std::net::UdpSocket::bind(("127.0.0.1", p)) {
            Ok(s) => s,
            Err(_) => continue, // UDP 这个号被占（Windows 预留段常见）→ 换一个
        };

        // 两个 socket 都还活着 ⇒ 这个号真的可用。
        // 立刻登记，防止本进程内其它测试再发出去。
        {
            let mut claimed = claimed_ports().lock().expect("claimed_ports poisoned");
            if !claimed.insert(p) {
                // 本进程已发过这个号：放掉重试
                drop(tcp);
                drop(udp);
                continue;
            }
        }

        // 登记成功后再放掉，交给被测服务端去 bind
        drop(tcp);
        drop(udp);
        return p;
    }
    // 并行跑完整 e2e 时，临时端口分配器会不断给出 UDP 已被别的测试占用的
    // 同号端口；退回到固定高端口区逐个探测，避免偶发 128 次全撞。
    for p in 30000u16..45000 {
        let Ok(tcp) = std::net::TcpListener::bind(("127.0.0.1", p)) else {
            continue;
        };
        let Ok(udp) = std::net::UdpSocket::bind(("127.0.0.1", p)) else {
            continue;
        };
        if !claimed_ports()
            .lock()
            .expect("claimed_ports poisoned")
            .insert(p)
        {
            continue;
        }
        drop(tcp);
        drop(udp);
        return p;
    }
    panic!("试了 128 次都没拿到 TCP/UDP 都能 bind 的端口")
}

/// 带标签的回显服务：回 `{tag}:` + 收到的内容。
///
/// 用来分辨"这一条连接到底是被哪台后端服务的" —— 负载均衡的对错
/// 只能从这个角度看，光看"有没有回包"是看不出来的。
async fn tagged_echo_service(tag: &'static str) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind tagged echo");
    let addr = l.local_addr().expect("tagged echo local_addr");
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let mut out = format!("{tag}:").into_bytes();
                            out.extend_from_slice(&buf[..n]);
                            if s.write_all(&out).await.is_err() {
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

/// 一个会**原样回显**的内网服务，用来假装是 SSH / HTTP 之类的后端。
async fn echo_service() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.expect("bind echo");
    let addr = l.local_addr().expect("echo local_addr");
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

/// 完成一次 frp **v2** 登录（历史用例默认走 v2，保持既有覆盖率）。
async fn login(port: u16, token: &str, user: &str) -> (FrpConn, String) {
    login_with(port, token, user, WireVersion::V2).await
}

/// 指定线协议登录，返回控制连接与服务端分配的 run_id。
///
/// 两套协议的服务端入口是同一个端口 —— 服务端按魔术字自动识别
/// （对应官方 frps 的 `wire.CheckMagic`），所以这里只是发不发魔术字的区别。
async fn login_with(port: u16, token: &str, user: &str, wire: WireVersion) -> (FrpConn, String) {
    let stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("连接服务端");
    let (conn, run_id, _udp_binary, _caps) = conn::client_handshake(
        Box::pin(stream),
        wire,
        &nfrp_common::security::Credential::Token(token.to_string()),
        "e2e-client",
        user,
        &empty_metas(),
        0,
        Default::default(),
    )
    .await
    .expect("frp 握手");
    (conn, run_id)
}

/// 与 [`login_with`] 相同，但**声明 `workConnCred` 能力位**。
///
/// ★ 为什么需要单独一个：`login_with` 传 `Default::default()`（无能力位），
/// 行为**等价于官方 frpc** —— 服务端走的是"源 IP 一致"那条兼容回退。
/// 而 A-1 修复的**强制凭证**分支只在客户端声明了能力位时才生效
/// （FrpX ≥0.5.5 的客户端恒声明，见 `client/src/main.rs`）。
///
/// 两条分支都必须被测到：
/// * 本函数（声明了）⇒ 空凭证**必须被拒**；
/// * [`login_with`]（没声明）⇒ 退回源 IP 校验（互通所必需）。
async fn login_declaring_work_conn_cred(port: u16, token: &str, user: &str) -> (FrpConn, String) {
    let stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("连接服务端");
    let caps = nfrp_common::frp::msg::NfrpCaps {
        work_conn_cred: true,
        ..Default::default()
    };
    let (conn, run_id, _udp_binary, _caps) = conn::client_handshake(
        Box::pin(stream),
        WireVersion::V2,
        &nfrp_common::security::Credential::Token(token.to_string()),
        "e2e-client-cred",
        user,
        &empty_metas(),
        0,
        caps,
    )
    .await
    .expect("frp 握手");
    (conn, run_id)
}

/// 注册一个代理，返回服务端的应答。
///
/// 注意：注册期间服务端**可能**先插进来 ReqWorkConn（填池子），
/// 所以不能发完就死等 Resp，要边读边匹配，这也是真客户端的写法。
///
/// 命名的契约（与官方 frp 一致，别改）：
/// - 客户端 `NewProxy.proxy_name` 发的是**线上全名** `"{user}.{name}"`
///   （官方 frpc 的 `wireName` 就是这么算的：`naming.AddUserPrefix(user, name)`）；
/// - 注册表里的键与 `NewProxyResp.proxy_name` 同样是这个全名；
/// - FrpX 服务端还额外做了层幂等（收到原始名也会补成全名），
///   所以本文件里传原始名进来也能跑通；
/// - 所以 visitor 的 `serverName` 必须自己拼上前缀（`serverUser` 或本机 `user`）。
async fn register_proxy(conn: &mut FrpConn, proxy: NewProxy) -> NewProxyResp {
    conn.send_msg(&FrpMessage::NewProxy(proxy))
        .await
        .expect("发送 NewProxy");
    loop {
        match conn
            .recv_msg()
            .await
            .expect("读取服务端消息")
            .expect("连接未关闭")
        {
            FrpMessage::NewProxyResp(r) => return r,
            other => eprintln!("注册期间忽略消息：{}", other.name()),
        }
    }
}

/// 把控制连接交给后台任务：它只负责响应 ReqWorkConn，
/// 收到一次就开一条工作连接去连 `local`。
fn spawn_provider(conn: FrpConn, port: u16, run_id: String, local: SocketAddr) {
    spawn_provider_with(conn, port, run_id, local, WireVersion::V2);
}

/// 同 [`spawn_provider`]，但显式指定线协议 —— 工作连接必须与控制连接一致。
fn spawn_provider_with(
    mut conn: FrpConn,
    port: u16,
    run_id: String,
    local: SocketAddr,
    wire: WireVersion,
) {
    tokio::spawn(async move {
        while let Ok(Some(msg)) = conn.recv_msg().await {
            if matches!(msg, FrpMessage::ReqWorkConn) {
                let run = run_id.clone();
                tokio::spawn(async move {
                    if let Err(e) = serve_work_conn_with(port, &run, local, wire).await {
                        eprintln!("工作连接出错：{e:#}");
                    }
                });
            }
        }
    });
}

/// 与 [`spawn_provider`] 相同，但工作连接走 QUIC 的新流。
fn spawn_provider_quic(mut conn: FrpConn, q: quinn::Connection, run_id: String, local: SocketAddr) {
    tokio::spawn(async move {
        while let Ok(Some(msg)) = conn.recv_msg().await {
            if matches!(msg, FrpMessage::ReqWorkConn) {
                let run = run_id.clone();
                let q = q.clone();
                tokio::spawn(async move {
                    if let Err(e) = serve_work_conn_quic(q, &run, local).await {
                        eprintln!("QUIC 工作连接出错：{e:#}");
                    }
                });
            }
        }
    });
}

/// 客户端侧的"工作连接"完整流程：NewWorkConn -> StartWorkConn -> 连内网 -> 双向转发。
async fn serve_work_conn_with(
    port: u16,
    run_id: &str,
    local: SocketAddr,
    wire: WireVersion,
) -> anyhow::Result<()> {
    let stream = TcpStream::connect(("127.0.0.1", port)).await?;
    let ts = util::now_unix_secs() as i64;
    let (mut work, leftover, _start) =
        conn::client_work_conn(Box::pin(stream), wire, run_id, TOKEN, ts).await?;
    let mut dst = TcpStream::connect(local).await?;
    if !leftover.is_empty() {
        dst.write_all(&leftover).await?;
    }
    util::relay_between(&mut work, &mut dst).await?;
    Ok(())
}

/// 连到某个公网端口上发一串数据，取回内网服务的回显。
async fn roundtrip(addr: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut s = TcpStream::connect(addr).await.expect("连接公网端口");
    s.write_all(payload).await.expect("写数据");
    let mut buf = [0u8; 1024];
    let n = s.read(&mut buf).await.expect("读回显");
    buf[..n].to_vec()
}

/// 使用裸 HTTP 请求检查有无会话 Cookie 时的响应状态。
async fn http_status(addr: SocketAddr, path: &str, cookie: Option<&str>) -> u16 {
    // 面板是随服务端一起异步起的，给它一点时间；连不上就重试，
    // 免得 CI 上抖动一下就把测试弄红
    let mut ready = None;
    for _ in 0..50 {
        match TcpStream::connect(addr).await {
            Ok(s) => {
                ready = Some(s);
                break;
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
        }
    }
    let mut s = ready.expect("面板端口一直连不上");

    let auth = match cookie {
        Some(cookie) => format!("Cookie: {cookie}\r\n"),
        None => String::new(),
    };
    // 面板监听在回环地址时只接受 localhost / 回环 IP 的 Host（Round 24），
    // 所以这里用实际连接的 `127.0.0.1:<port>`，而不是任意名字。
    let req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\n{auth}Connection: close\r\n\r\n");
    s.write_all(req.as_bytes()).await.expect("写请求");
    let mut resp = Vec::new();
    s.read_to_end(&mut resp).await.expect("读响应");
    String::from_utf8_lossy(&resp)
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0)
}

/// 走 QUIC 传输完成一次登录。
///
/// 返回的 `Endpoint` 必须一路持有到测试结束：它被 drop 时连接会立刻断掉。
async fn login_quic(
    port: u16,
    token: &str,
    user: &str,
) -> (quinn::Endpoint, quinn::Connection, FrpConn, String) {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let (endpoint, conn) = nfrp_common::frp::quic::connect(&addr, None)
        .await
        .expect("QUIC 连接");
    let (send, recv) = conn.open_bi().await.expect("开控制流");
    let stream = Box::pin(nfrp_common::frp::quic::QuicStream::new(send, recv));
    let (frp, run_id, _, _caps) = conn::client_handshake(
        stream,
        WireVersion::V2,
        &nfrp_common::security::Credential::Token(token.to_string()),
        "e2e-quic",
        user,
        &empty_metas(),
        0,
        Default::default(),
    )
    .await
    .expect("frp 握手（QUIC）");
    (endpoint, conn, frp, run_id)
}

/// 在**同一条** QUIC 连接上再开一条流当工作连接 —— 这正是 QUIC 的优势：
/// 每条 frp 连接只是流，不需要重新握手、也不受其它流的丢包影响。
async fn serve_work_conn_quic(
    conn: quinn::Connection,
    run_id: &str,
    local: SocketAddr,
) -> anyhow::Result<()> {
    let (send, recv) = conn.open_bi().await?;
    let ts = util::now_unix_secs() as i64;
    let (mut work, leftover, _start) = conn::client_work_conn(
        Box::pin(nfrp_common::frp::quic::QuicStream::new(send, recv)),
        WireVersion::V2,
        run_id,
        TOKEN,
        ts,
    )
    .await?;
    let mut dst = TcpStream::connect(local).await?;
    if !leftover.is_empty() {
        dst.write_all(&leftover).await?;
    }
    util::relay_between(&mut work, &mut dst).await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// 用例
// ---------------------------------------------------------------------------

#[tokio::test]
async fn tcp_proxy_roundtrip_through_real_wire_protocol() {
    let port = start_server(base_cfg()).await;
    let local = echo_service().await;

    let (mut conn, run_id) = login(port, TOKEN, "alice").await;
    let remote_port = free_port();
    let resp = register_proxy(
        &mut conn,
        NewProxy {
            proxy_name: "ssh".into(),
            proxy_type: "tcp".into(),
            remote_port,
            ..Default::default()
        },
    )
    .await;
    assert!(resp.error.is_empty(), "代理注册失败：{}", resp.error);
    // 这里传的是配置里的原始名 `ssh`，服务端的幂等兜底会把它补成全名 `alice.ssh`。
    // （真客户端会自己先发全名 —— 官方 frpc 的 `wireName` 就带前缀，别被它
    //  `proxy added: [ssh]` 那行日志骗了，那打的是配置原始名。）
    assert_eq!(
        resp.proxy_name, "alice.ssh",
        "注册表名字要带 `{{user}}.` 前缀"
    );

    spawn_provider(conn, port, run_id, local);

    // 用户 -> 公网端口 -> 服务端 -> 工作连接 -> 内网服务 -> 原路返回
    let echoed = roundtrip(
        SocketAddr::from(([127, 0, 0, 1], remote_port)),
        b"hello-frp",
    )
    .await;
    assert_eq!(echoed, b"hello-frp", "数据必须原样往返，不能被截断或改写");
}

#[tokio::test]
async fn wrong_token_is_rejected_at_handshake() {
    let port = start_server(base_cfg()).await;
    let stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let r = conn::client_handshake(
        Box::pin(stream),
        WireVersion::V2,
        &nfrp_common::security::Credential::Token("wrong-token".into()),
        "x",
        "",
        &empty_metas(),
        0,
        Default::default(),
    )
    .await;
    assert!(r.is_err(), "token 不对时必须握手失败，否则等于没有鉴权");
}

/// 用 WebSocket 传输（`GET {path}` 升级后跑 frp v2 线协议）完成一次真实登录。
async fn ws_login(port: u16, token: &str, path: &str) -> anyhow::Result<String> {
    let stream = TcpStream::connect(("127.0.0.1", port)).await?;
    let ws = nfrp_common::ws::connect(stream, "127.0.0.1", path, &[])
        .await
        .map_err(|e| anyhow::anyhow!("WebSocket 握手失败（{path}）：{e}"))?;
    let (conn, run_id, _udp_binary, _caps) = conn::client_handshake(
        Box::pin(ws),
        WireVersion::V2,
        &nfrp_common::security::Credential::Token(token.to_string()),
        "e2e-ws-client",
        "ws-user",
        &empty_metas(),
        0,
        Default::default(),
    )
    .await?;
    drop(conn);
    Ok(run_id)
}

/// Round 21：`[transport.websocket] path` 在服务端必须生效 —— 默认 `/~!frp`
/// 与自定义 path 都要能完成 WebSocket 升级并登录。开启主端口 HTTP vhost mux
/// 时，自定义 path 的升级请求也不能被 `looks_like_http_request` 误分流到
/// HTTP vhost（那条路只会回 404，永远到不了 `ws::accept`）。
#[tokio::test]
async fn websocket_control_login_supports_default_and_custom_paths() {
    async fn start_ws_server(configured_path: &str, http_mux_on_main_port: bool) -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().unwrap().port();
        let cfg = ServerConfig {
            bind_addr: "127.0.0.1".into(),
            bind_port: Some(port),
            vhost_http_port: http_mux_on_main_port.then_some(port),
            // 走 WebSocket 控制连接时不叠加 yamux，直接验 frp 握手。
            tcp_mux: false,
            websocket: nfrp_common::ws::WebSocketConfig {
                path: configured_path.into(),
                ..Default::default()
            },
            token: TOKEN.into(),
            ..Default::default()
        };
        tokio::spawn(async move {
            if let Err(e) = serve_on(listener, Arc::new(cfg), Arc::new(Registry::unlimited())).await
            {
                eprintln!("WS 测试服务端退出：{e:#}");
            }
        });
        tokio::time::sleep(Duration::from_millis(80)).await;
        port
    }

    let cases: [(&str, &str, &str, bool); 5] = [
        (
            "默认路径（服务端 websocket.path 留空）",
            "",
            nfrp_common::ws::FRP_WS_PATH,
            false,
        ),
        ("自定义路径 /custom", "/custom", "/custom", false),
        (
            "比默认前缀更长的自定义路径 /custom/ws/path",
            "/custom/ws/path",
            "/custom/ws/path",
            false,
        ),
        (
            "自定义路径 + 主端口 HTTP vhost mux",
            "/custom/ws/path",
            "/custom/ws/path",
            true,
        ),
        (
            "默认路径 + 主端口 HTTP vhost mux",
            "",
            nfrp_common::ws::FRP_WS_PATH,
            true,
        ),
    ];
    for (name, configured_path, client_path, http_mux_on_main_port) in cases {
        let port = start_ws_server(configured_path, http_mux_on_main_port).await;
        let run_id =
            tokio::time::timeout(Duration::from_secs(5), ws_login(port, TOKEN, client_path))
                .await
                .unwrap_or_else(|_| panic!("{name}: WebSocket 登录超时"))
                .unwrap_or_else(|e| panic!("{name}: WebSocket 登录失败：{e:#}"));
        assert!(!run_id.is_empty(), "{name}: 登录成功应返回非空 run_id");
    }
}

/// Round 21 x06-mux 回归：自定义 WebSocket path 不能在无分隔符的前缀处误吞
/// 普通 HTTP 路由，也不能让比 `GET {path} ` 更短的普通 HTTP 请求等到读头
/// 超时；共享 bindPort 上的真实 HTTP vhost 后端必须收到请求并回 200。
#[tokio::test]
async fn custom_websocket_path_keeps_http_vhost_routes_working_on_shared_bind_port() {
    // 内网 HTTP 回显后端（同 `http_vhost_可复用_bind_port_官方_mux_模式`）。
    let local = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
                    let body = format!("pong:{path}");
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });
        addr
    };

    // 58 字节自定义 path：比最短的 `GET /x` 普通 HTTP 请求（52 字节）还长。
    const LONG_WS_PATH: &str = "/custom/websocket/endpoint/that/is/quite/long/for/mux/test";
    let long_child = format!("{LONG_WS_PATH}/child");
    for (ws_path, prefix_collision) in [("/w", "/w/child".to_string()), (LONG_WS_PATH, long_child)]
    {
        let shared = free_port();
        let mut cfg = base_cfg();
        cfg.bind_port = Some(shared);
        cfg.vhost_http_port = Some(shared);
        cfg.websocket = nfrp_common::ws::WebSocketConfig {
            path: ws_path.into(),
            ..Default::default()
        };
        let _port = start_server_on(cfg, shared).await;

        let (mut conn, run_id) = login(shared, TOKEN, "web-mux-ws").await;
        let resp = register_proxy(
            &mut conn,
            NewProxy {
                proxy_name: "site".into(),
                proxy_type: "http".into(),
                custom_domains: vec!["mux-ws.example.com".into()],
                ..Default::default()
            },
        )
        .await;
        assert!(resp.error.is_empty(), "http 注册失败：{}", resp.error);
        spawn_provider(conn, shared, run_id, local);

        for target in ["/x", prefix_collision.as_str()] {
            let started = std::time::Instant::now();
            let mut s = TcpStream::connect(("127.0.0.1", shared))
                .await
                .expect("连接共享端口");
            let req = format!(
                "GET {target} HTTP/1.1\r\nHost: mux-ws.example.com:{shared}\r\nConnection: close\r\n\r\n"
            );
            s.write_all(req.as_bytes()).await.unwrap();
            let mut raw = Vec::new();
            tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut raw))
                .await
                .unwrap_or_else(|_| {
                    panic!(
                        "ws_path={ws_path:?} target={target:?}: 普通 HTTP 等待 vhost 响应超时（可能被长 WS path 拖住）"
                    )
                })
                .unwrap();
            let text = String::from_utf8_lossy(&raw).to_string();
            assert!(
                text.starts_with("HTTP/1.1 200 OK"),
                "ws_path={ws_path:?} target={target:?}: 普通 HTTP 应进入 vhost 并回 200（不能是 WS 的 400），实际：{text}"
            );
            assert!(
                text.ends_with(&format!("pong:{target}")),
                "ws_path={ws_path:?} target={target:?}: 路径必须原样到达后端：{text}"
            );
            assert!(
                started.elapsed() < Duration::from_secs(2),
                "ws_path={ws_path:?} target={target:?}: 不应等到读头超时：{:?}",
                started.elapsed()
            );
        }

        // 同一配置下自定义 path 的 WebSocket 升级 / 登录仍必须成功。
        let run_id = tokio::time::timeout(Duration::from_secs(5), ws_login(shared, TOKEN, ws_path))
            .await
            .expect("WS 登录超时")
            .unwrap_or_else(|e| panic!("ws_path={ws_path:?}: WS 登录失败：{e:#}"));
        assert!(!run_id.is_empty());
    }
}

/// Stage 4 降级（PSF 不可得）：把“工作连接/visitor 消息误发到控制连接”的
/// 乱序状态喂给真实服务端，要求**不崩、不断线**，且后续合法注册仍能成功。
///
/// 官方 frps 对控制连接上的未知消息也是忽略；这里不把“严格拒绝”当成契约，
/// 只把“不会被乱序消息带崩”当成可重复的门。真正的 PSF 会把每条消息按
/// 状态机建模并枚举转移，本用例只覆盖两个最容易写错的跨状态消息。
#[tokio::test]
async fn out_of_state_messages_do_not_kill_control_session() {
    let port = start_server(base_cfg()).await;
    let (mut conn, _run_id) = login(port, TOKEN, "state-probe").await;

    conn.send_msg(&FrpMessage::NewWorkConn(NewWorkConn {
        run_id: "not-this-session".into(),
        ..Default::default()
    }))
    .await
    .expect("发送乱序 NewWorkConn");

    conn.send_msg(&FrpMessage::NewVisitorConn(
        nfrp_common::frp::msg::NewVisitorConn {
            run_id: "not-this-session".into(),
            proxy_name: "missing".into(),
            ..Default::default()
        },
    ))
    .await
    .expect("发送乱序 NewVisitorConn");

    // 乱序消息应被忽略；控制连接还必须能继续完成一次合法注册。
    let remote = free_port();
    let resp = register_proxy(
        &mut conn,
        NewProxy {
            proxy_name: "after-out-of-state".into(),
            proxy_type: "tcp".into(),
            remote_port: remote,
            ..Default::default()
        },
    )
    .await;
    assert!(
        resp.error.is_empty(),
        "乱序消息之后的合法注册失败：{}",
        resp.error
    );
}

#[tokio::test]
async fn duplicate_remote_port_is_rejected() {
    let port = start_server(base_cfg()).await;

    let (mut conn_a, run_a) = login(port, TOKEN, "a").await;
    let remote = free_port();
    let first = register_proxy(
        &mut conn_a,
        NewProxy {
            proxy_name: "first".into(),
            proxy_type: "tcp".into(),
            remote_port: remote,
            ..Default::default()
        },
    )
    .await;
    assert!(first.error.is_empty(), "{:?}", first.error);
    tokio::spawn(async move { while conn_a.recv_msg().await.ok().flatten().is_some() {} });
    let _ = run_a;

    let (mut conn_b, _run_b) = login(port, TOKEN, "b").await;
    let second = register_proxy(
        &mut conn_b,
        NewProxy {
            proxy_name: "second".into(),
            proxy_type: "tcp".into(),
            remote_port: remote,
            ..Default::default()
        },
    )
    .await;
    assert!(
        second.error.contains("已被占用"),
        "同一个公网端口不能被两个代理抢占，实际返回：{:?}",
        second.error
    );
}

#[tokio::test]
async fn stcp_visitor_is_paired_with_provider() {
    let port = start_server(base_cfg()).await;
    let local = echo_service().await;

    // ---- provider：注册 stcp 代理，允许任何访客 ----
    let (mut provider, provider_run) = login(port, TOKEN, "provider").await;
    let resp = register_proxy(
        &mut provider,
        NewProxy {
            proxy_name: "secret".into(),
            proxy_type: "stcp".into(),
            sk: "my-secret".into(),
            allow_users: vec!["*".into()],
            ..Default::default()
        },
    )
    .await;
    assert!(resp.error.is_empty(), "stcp 注册失败：{}", resp.error);
    assert!(
        resp.remote_addr.is_empty(),
        "stcp 不占公网端口，remote_addr 应为空"
    );
    spawn_provider(provider, port, provider_run, local);

    // ---- visitor：按密钥签名发起接入 ----
    let (mut _visitor_ctrl, visitor_run) = login(port, TOKEN, "guest").await;
    // 控制连接要保持活着（run_id 要对得上），交给后台任务读着
    tokio::spawn(async move { while _visitor_ctrl.recv_msg().await.ok().flatten().is_some() {} });

    let stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let (mut tunnel, leftover) =
        // frp 规则：visitor 的 serverName 要拼上前缀 —— 没写 `serverUser` 时用
        // **本客户端的 user**，这里 provider 的 user 是 "provider"。
        // 服务端存的监听器名就是 `provider.secret`（provider 登录时加的）。
        conn::client_visitor_conn(
            Box::pin(stream),
            WireVersion::V2,
            &visitor_run,
            "provider.secret",
            "my-secret",
        )
            .await
            .expect("visitor 接入");
    assert!(leftover.is_empty());

    tunnel.write_all(b"p2p-or-relay").await.unwrap();
    let mut buf = [0u8; 64];
    let n = tunnel.read(&mut buf).await.expect("读回显");
    assert_eq!(
        &buf[..n],
        b"p2p-or-relay",
        "visitor 到 provider 的链路必须通"
    );
}

#[tokio::test]
async fn stcp_visitor_with_wrong_secret_is_rejected() {
    let port = start_server(base_cfg()).await;

    let (mut provider, provider_run) = login(port, TOKEN, "provider").await;
    let resp = register_proxy(
        &mut provider,
        NewProxy {
            proxy_name: "secret".into(),
            proxy_type: "stcp".into(),
            sk: "real-secret".into(),
            allow_users: vec!["*".into()],
            ..Default::default()
        },
    )
    .await;
    assert!(resp.error.is_empty());
    tokio::spawn(async move { while provider.recv_msg().await.ok().flatten().is_some() {} });
    let _ = provider_run;

    let (_v, visitor_run) = login(port, TOKEN, "guest").await;
    let stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    // 名字按 frp 规则带上 provider 的 user 前缀，确保拒绝的原因是**密钥不对**，
    // 而不是"这个监听器不存在"
    let r = conn::client_visitor_conn(
        Box::pin(stream),
        WireVersion::V2,
        &visitor_run,
        "provider.secret",
        "wrong-secret",
    )
    .await;
    assert!(r.is_err(), "密钥不对时必须拒绝接入，否则 stcp 形同虚设");
}

/// 只服务一次请求的 HTTP 插件桩：返回固定 JSON，并把收到的原始请求交给测试。
///
/// `httpc` 以 `Connection: close` 发一条 Content-Length 请求，所以读到
/// 完整 body 后回一条 JSON 响应即可；不需要额外的 HTTP 依赖。
async fn one_shot_http_plugin(
    response: &'static str,
) -> (SocketAddr, tokio::task::JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind plugin");
    let addr = listener.local_addr().expect("plugin local_addr");
    let handle = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("plugin accept");
        let mut all = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            let n = stream.read(&mut buf).await.expect("plugin read");
            if n == 0 {
                break;
            }
            all.extend_from_slice(&buf[..n]);
            let Some(head_end) = all.windows(4).position(|w| w == b"\r\n\r\n") else {
                continue;
            };
            let head = String::from_utf8_lossy(&all[..head_end]).to_ascii_lowercase();
            let want = head
                .lines()
                .find_map(|l| {
                    l.strip_prefix("content-length:")
                        .and_then(|v| v.trim().parse::<usize>().ok())
                })
                .unwrap_or(0);
            if all.len() >= head_end + 4 + want {
                break;
            }
        }
        let body = response.as_bytes();
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream
            .write_all(head.as_bytes())
            .await
            .expect("plugin write head");
        stream.write_all(body).await.expect("plugin write body");
        let _ = stream.shutdown().await;
        String::from_utf8_lossy(&all).into_owned()
    });
    (addr, handle)
}

/// SUDP 的 provider 侧模拟：工作连接上跑的是 `UdpPacket` 帧而不是裸字节，
/// 这里把收到的每个报文加 `echo:` 前缀、**按原访客地址**发回去 ——
/// 等价于一个内网 UDP 服务，只是省掉了真的去 bind 一个 UDP socket。
///
/// ⚠️ UDP / SUDP 的工作连接握手方向与 TCP **相反**：`StartWorkConn` 是客户端
/// 主动发的（见 `client/src/udp_proxy.rs`），服务端 `handle_work` 收到
/// `NewWorkConn` 后直接把连接丢进池子、**从不回** StartWorkConn。
/// 所以这里不能用 TCP 用的 `conn::client_work_conn`（它会阻塞等服务端那条）。
async fn serve_sudp_work_conn(
    port: u16,
    run_id: &str,
    proxy_name: &str,
    wire: WireVersion,
) -> anyhow::Result<()> {
    let stream = TcpStream::connect(("127.0.0.1", port)).await?;
    let ts = util::now_unix_secs() as i64;
    //
    // ★ 握手方向：工作连接由**服务端**下发 `StartWorkConn` 指定代理名，客户端等待。
    //   这一点对所有代理类型都一样（udp / sudp 也不例外）—— 曾经误以为 UDP 语义下
    //   是客户端主动发，于是把 SUDP 桥写成了"直接开搬"，真机上的症状是
    //   provider 侧报「期望 StartWorkConn，收到 UdpPacket」、上行有字节下行永远 0。
    //   这个用例就是为了锁住这个方向，别再改回去。
    let (stream, leftover, start) =
        conn::client_work_conn(Box::pin(stream), wire, run_id, TOKEN, ts).await?;
    // 服务端下发的一律是**线上全名**（`{user}.{name}`），本地才用原始 name。
    assert!(
        start.proxy_name.ends_with(&format!(".{proxy_name}")),
        "服务端必须用 StartWorkConn 指定这条工作连接服务哪个代理，实际是 {}",
        start.proxy_name
    );
    let mut work = FrpConn::new(stream, wire);
    // 服务端回完 StartWorkConn 就紧接着把 visitor 的第一帧发过来了，所以
    // leftover 通常**不为空** —— 必须塞回读缓冲，否则第一个业务报文被吞。
    work.push_leftover(leftover, false);
    // 编码必须跟服务端给 provider 这条连接设的一致：NFRP 的 v2 握手双方都会
    // 选中 `binary-v1`（`new_client_hello` 声明了它，ServerHello 也回显它），
    // v1 没有 codec 协商、保持 JSON。旧用例写死 false（注释误以为协商结果是
    // JSON）；严格 codec 校验后必须按实际协商值设置。
    work.set_udp_codec(wire == WireVersion::V2);
    while let Ok(Some(msg)) = work.recv_msg().await {
        let FrpMessage::UdpPacket(pkt) = msg else {
            continue;
        };
        let Some(src) = pkt.remote_addr.as_ref().and_then(|a| a.to_socket()) else {
            continue;
        };
        let reply = format!("echo:{}", String::from_utf8_lossy(pkt.payload()));
        if work
            .send_msg(&FrpMessage::UdpPacket(UdpPacket::new(
                reply.as_bytes(),
                &src,
            )))
            .await
            .is_err()
        {
            break;
        }
    }
    Ok(())
}

#[tokio::test]
async fn sudp_visitor_relays_udp_frames_with_remote_addr() {
    let port = start_server(base_cfg()).await;

    // ---- provider：注册 sudp 代理（与 stcp 同一套 sk / allow_users 鉴权）----
    let (mut provider, provider_run) = login(port, TOKEN, "provider").await;
    let resp = register_proxy(
        &mut provider,
        NewProxy {
            proxy_name: "udpsvc".into(),
            proxy_type: "sudp".into(),
            sk: "udp-secret".into(),
            allow_users: vec!["*".into()],
            ..Default::default()
        },
    )
    .await;
    assert!(resp.error.is_empty(), "sudp 注册失败：{}", resp.error);
    assert!(
        resp.remote_addr.is_empty(),
        "sudp 不占公网端口，remote_addr 应为空"
    );

    // provider 的工作连接按 UDP 帧应答（不是裸字节转发，这正是 sudp 与 stcp 的分界线）
    tokio::spawn(async move {
        while let Ok(Some(msg)) = provider.recv_msg().await {
            if matches!(msg, FrpMessage::ReqWorkConn) {
                let run = provider_run.clone();
                tokio::spawn(async move {
                    if let Err(e) =
                        serve_sudp_work_conn(port, &run, "udpsvc", WireVersion::V2).await
                    {
                        eprintln!("SUDP 工作连接出错：{e:#}");
                    }
                });
            }
        }
    });

    // ---- visitor：按密钥签名接入 ----
    let (mut _visitor_ctrl, visitor_run) = login(port, TOKEN, "guest").await;
    tokio::spawn(async move { while _visitor_ctrl.recv_msg().await.ok().flatten().is_some() {} });

    let stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let (tunnel, leftover) = conn::client_visitor_conn(
        Box::pin(stream),
        WireVersion::V2,
        &visitor_run,
        "provider.udpsvc",
        "udp-secret",
    )
    .await
    .expect("sudp visitor 接入");
    assert!(leftover.is_empty());

    let mut v = FrpConn::new(tunnel, WireVersion::V2);
    // visitor 连接的 codec 继承其控制会话：本用例 `login` 是 v2，协商结果
    // 为 `binary-v1`（见 `serve_sudp_work_conn` 的同一说明）。
    v.set_udp_codec(true);

    let peer: SocketAddr = "10.9.9.9:4321".parse().unwrap();
    v.send_msg(&FrpMessage::UdpPacket(UdpPacket::new(b"hello-udp", &peer)))
        .await
        .expect("发送 UdpPacket");

    // 回包必须带着**访客地址**原样回来：访问方要靠它把数据交回正确的对端，
    // 丢掉 remote_addr 的"能通"是假通——UDP 无连接，回包根本没法投递。
    let reply = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match v.recv_msg().await {
                Ok(Some(FrpMessage::UdpPacket(pkt))) => break pkt,
                Ok(Some(_)) => continue, // Ping 之类跳过
                other => panic!("SUDP 读帧失败：{other:?}"),
            }
        }
    })
    .await
    .expect("SUDP 回包超时：服务端没有把 provider 的回包搬回 visitor");

    assert_eq!(
        reply.payload(),
        &b"echo:hello-udp"[..],
        "SUDP 报文必须双向贯通"
    );
    assert_eq!(
        reply.remote_addr.as_ref().and_then(|a| a.to_socket()),
        Some(peer),
        "回包必须带回访客地址，否则访问方无法把数据交回正确的对端"
    );
}

/// SUDP visitor 也必须经过 `NewUserConn` HTTP 插件闸。
///
/// 回归：SUDP 分支绕开 `spawn_bridge` 直接调 `spawn_sudp_bridge`，于是
/// 插件拒绝普通用户连接时，SUDP 访客仍然能拿到工作连接并开始中继。
#[tokio::test]
async fn sudp_visitor_is_rejected_by_new_user_conn_plugin() {
    // 插件只订阅 NewUserConn，收到后回 reject（原因只进日志/审计）。
    let (plugin_addr, plugin_req) = one_shot_http_plugin(
        r#"{"reject":true,"reject_reason":"sudp visitor blocked by policy","unchange":true}"#,
    )
    .await;

    let mut cfg = base_cfg();
    cfg.http_plugins = vec![nfrp_common::config::HttpPluginConfig {
        name: "visitor-gate".into(),
        addr: plugin_addr.to_string(),
        path: "/handler".into(),
        ops: vec![nfrp_common::plugin::OP_NEW_USER_CONN.into()],
        tls_verify: false,
    }];
    let (port, registry) = start_server_with_registry(cfg).await;

    let (mut provider, provider_run) = login(port, TOKEN, "provider").await;
    let resp = register_proxy(
        &mut provider,
        NewProxy {
            proxy_name: "udpsvc".into(),
            proxy_type: "sudp".into(),
            sk: "udp-secret".into(),
            allow_users: vec!["*".into()],
            ..Default::default()
        },
    )
    .await;
    assert!(resp.error.is_empty(), "sudp 注册失败：{}", resp.error);

    // provider 的工作连接：记录它是否拿到了 StartWorkConn（被插件拒绝时不该拿到）。
    let (work_tx, mut work_rx) = tokio::sync::mpsc::channel::<anyhow::Result<()>>(4);
    let provider_run_for_loop = provider_run.clone();
    tokio::spawn(async move {
        while let Ok(Some(msg)) = provider.recv_msg().await {
            if matches!(msg, FrpMessage::ReqWorkConn) {
                let run = provider_run_for_loop.clone();
                let tx = work_tx.clone();
                tokio::spawn(async move {
                    let result = serve_sudp_work_conn(port, &run, "udpsvc", WireVersion::V2).await;
                    let _ = tx.send(result).await;
                });
            }
        }
    });

    let (mut _visitor_ctrl, visitor_run) = login(port, TOKEN, "guest").await;
    tokio::spawn(async move { while _visitor_ctrl.recv_msg().await.ok().flatten().is_some() {} });

    let stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    // Round 6：visitor 连接的真实来源地址（不是占位的 0.0.0.0:0）要进
    // `NewUserConn.remote_addr`，与官方 frps 把 visitor 连接当 userConn 一致。
    let visitor_peer = stream.local_addr().unwrap().to_string();
    let (_tunnel, leftover) = conn::client_visitor_conn(
        Box::pin(stream),
        WireVersion::V2,
        &visitor_run,
        "provider.udpsvc",
        "udp-secret",
    )
    .await
    .expect("visitor 校验通过（插件闸在其后）");
    assert!(leftover.is_empty());

    // 插件必须收到与普通用户连接同形的 NewUserConn 请求。
    let raw = tokio::time::timeout(Duration::from_secs(5), plugin_req)
        .await
        .expect("插件没有收到 NewUserConn 请求（SUDP 绕过了插件闸）")
        .expect("插件任务失败");
    let body = raw
        .split_once("\r\n\r\n")
        .map(|(_, b)| b)
        .expect("插件请求缺少空行");
    let req: serde_json::Value = serde_json::from_str(body).expect("插件请求体是 JSON");
    assert_eq!(req["op"], "NewUserConn");
    assert_eq!(req["content"]["user"]["user"], "provider");
    assert_eq!(req["content"]["user"]["run_id"], provider_run);
    assert_eq!(req["content"]["proxy_name"], "provider.udpsvc");
    assert_eq!(req["content"]["proxy_type"], "sudp");
    assert_eq!(
        req["content"]["remote_addr"], visitor_peer,
        "visitor 的 NewUserConn.remote_addr 必须是 visitor 连接的对端地址，不能是 0.0.0.0:0"
    );

    // 被拒后工作连接不能收到 StartWorkConn（中继没有启动）。
    let work_result = tokio::time::timeout(Duration::from_secs(5), work_rx.recv())
        .await
        .expect("provider 没有收到工作连接请求")
        .expect("工作连接任务通道关闭");
    assert!(
        work_result.is_err(),
        "插件拒绝后 SUDP 中继仍启动（工作连接成功拿到了 StartWorkConn）"
    );

    // 拒绝与普通用户连接同口径：计入 conns_rejected，且不占用活跃连接数。
    assert!(
        registry.metrics().conns_rejected.get() >= 1,
        "NewUserConn 插件拒绝必须计入 conns_rejected"
    );
    assert_eq!(
        registry.metrics().conns_active.get(),
        0,
        "被拒的 SUDP 连接不应创建 ConnGuard"
    );
}

/// 测试用的 KCP 会话号。
///
/// 服务端按**源地址**区分会话（conv 只是该会话内的标识），所以多条流共用
/// 同一个 conv 不会串味 —— 真客户端也用固定 conv，靠 UDP 端口区分连接。
#[cfg(feature = "kcp")]
const KCP_CONV: u32 = 0x5A5A_0001;

/// 起一个服务端：TCP 在 `port`，**KCP 在独立的 `kport`**。
///
/// KCP 与 QUIC 的分工差别就在这一点上：QUIC 复用 `bindPort`，而 KCP 是裸 UDP
/// 上的可靠传输、没有"先握手再分流"的能力，只能另开端口靠源地址区分客户端
/// （对应官方 frps 的 `kcpBindPort`）。
#[cfg(feature = "kcp")]
async fn start_server_kcp(cfg: ServerConfig, port: u16) -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", port))
        .await
        .expect("bind 指定端口");
    let registry = Arc::new(Registry::unlimited());
    tokio::spawn(async move {
        if let Err(e) = serve_on(listener, Arc::new(cfg), registry).await {
            eprintln!("服务端退出：{e:#}");
        }
    });
    tokio::time::sleep(Duration::from_millis(80)).await;
    port
}

/// 建一条 KCP 流：每条 frp 连接（控制 / 工作 / visitor）各占一条。
#[cfg(feature = "kcp")]
async fn kcp_stream(kaddr: SocketAddr) -> BoxStream {
    let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("绑定本地 UDP"));
    Box::pin(KcpStream::connect(sock, kaddr, KCP_CONV).await)
}

/// 在 KCP 传输上完成一次 frp v2 登录。
#[cfg(feature = "kcp")]
async fn login_kcp(kaddr: SocketAddr, token: &str, user: &str) -> (FrpConn, String) {
    let (conn, run_id, _udp_binary, _caps) = conn::client_handshake(
        kcp_stream(kaddr).await,
        WireVersion::V2,
        &nfrp_common::security::Credential::Token(token.to_string()),
        "e2e-kcp-client",
        user,
        &empty_metas(),
        0,
        Default::default(),
    )
    .await
    .expect("KCP 上的 frp 握手");
    (conn, run_id)
}

/// 客户端侧的 KCP 工作连接：`NewWorkConn` -> `StartWorkConn` -> 连内网 -> 双向转发。
#[cfg(feature = "kcp")]
async fn serve_work_conn_kcp(
    kaddr: SocketAddr,
    run_id: &str,
    local: SocketAddr,
) -> anyhow::Result<()> {
    let ts = util::now_unix_secs() as i64;
    let (mut work, leftover, _start) =
        conn::client_work_conn(kcp_stream(kaddr).await, WireVersion::V2, run_id, TOKEN, ts).await?;
    let mut dst = TcpStream::connect(local).await?;
    if !leftover.is_empty() {
        dst.write_all(&leftover).await?;
    }
    util::relay_between(&mut work, &mut dst).await?;
    Ok(())
}

#[cfg(feature = "kcp")]
#[tokio::test]
async fn tcp_proxy_roundtrip_over_kcp_transport() {
    let port = free_port_both();
    let kport = free_port_both();
    let remote_port = free_port();
    let mut cfg = base_cfg();
    cfg.kcp_bind_port = Some(kport);
    start_server_kcp(cfg, port).await;
    let local = echo_service().await;
    let kaddr = SocketAddr::from(([127, 0, 0, 1], kport));

    // 控制连接走 KCP：验证 yamux / QUIC 之外的这条传输层也能跑完整 frp 握手
    let (mut conn, run_id) = login_kcp(kaddr, TOKEN, "kcpuser").await;
    let resp = register_proxy(
        &mut conn,
        NewProxy {
            proxy_name: "kcp".into(),
            proxy_type: "tcp".into(),
            remote_port,
            ..Default::default()
        },
    )
    .await;
    assert!(resp.error.is_empty(), "KCP 上注册代理失败：{}", resp.error);

    // provider 的工作连接也走 KCP（新本地端口 → 服务端的一条新会话）
    tokio::spawn(async move {
        while let Ok(Some(msg)) = conn.recv_msg().await {
            if matches!(msg, FrpMessage::ReqWorkConn) {
                let run = run_id.clone();
                tokio::spawn(async move {
                    if let Err(e) = serve_work_conn_kcp(kaddr, &run, local).await {
                        eprintln!("KCP 工作连接出错：{e:#}");
                    }
                });
            }
        }
    });

    let echoed = roundtrip(SocketAddr::from(([127, 0, 0, 1], remote_port)), b"over-kcp").await;
    assert_eq!(echoed, b"over-kcp", "KCP 传输上的代理数据必须原样往返");
}

#[tokio::test]
async fn http_vhost_routes_by_host_header() {
    // 内网放一个极简 HTTP 服务：无论什么请求都回 `pong:<path>`
    let local = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
                    let body = format!("pong:{path}");
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });
        addr
    };

    let mut cfg = base_cfg();
    cfg.vhost_http_port = Some(free_port());
    let vhost_port = cfg.vhost_http_port.unwrap();
    let port = start_server(cfg).await;

    let (mut conn, run_id) = login(port, TOKEN, "web").await;
    let resp = register_proxy(
        &mut conn,
        NewProxy {
            proxy_name: "site".into(),
            proxy_type: "http".into(),
            custom_domains: vec!["demo.example.com".into()],
            ..Default::default()
        },
    )
    .await;
    assert!(resp.error.is_empty(), "http 注册失败：{}", resp.error);
    spawn_provider(conn, port, run_id, local);

    let mut s = TcpStream::connect(("127.0.0.1", vhost_port))
        .await
        .expect("连接 vhost 端口");
    let req = format!(
        "GET /api/test HTTP/1.1\r\nHost: demo.example.com:{}\r\nConnection: close\r\n\r\n",
        vhost_port
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8_lossy(&raw).to_string();
    assert!(
        text.starts_with("HTTP/1.1 200 OK"),
        "期望 200，实际：{text}"
    );
    assert!(
        text.ends_with("pong:/api/test"),
        "路径必须透传给内网服务：{text}"
    );

    // 换个没注册的域名 -> 404
    let mut s2 = TcpStream::connect(("127.0.0.1", vhost_port)).await.unwrap();
    s2.write_all(
        format!(
            "GET / HTTP/1.1\r\nHost: unknown.example.com:{}\r\nConnection: close\r\n\r\n",
            vhost_port
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut raw2 = Vec::new();
    s2.read_to_end(&mut raw2).await.unwrap();
    let text2 = String::from_utf8_lossy(&raw2).to_string();
    assert!(
        text2.starts_with("HTTP/1.1 404"),
        "未注册域名应回 404：{text2}"
    );
}

/// Round 15：官方 `httpMuxOn` —— `vhostHTTPPort == bindPort`（且
/// `bindAddr == proxyBindAddr`）时，HTTP 虚拟主机**复用主监听端口**。
///
/// 旧实现要么在 `--check` 报端口冲突，要么 startup 对同一端口再 bind 一次
/// 直接 EADDRINUSE。上游 `server/service.go:221-232,311-312` 是把 HTTP vhost
/// 挂到主 listener 上按协议分流。这里验证同一端口既能跑 frp 控制连接，
/// 也能按 `Host` 转发 HTTP 虚拟主机；未注册域名回 404（说明确实进了 vhost）。
#[tokio::test]
async fn http_vhost_可复用_bind_port_官方_mux_模式() {
    // 内网 HTTP 回显后端（与上面非 mux 的 http vhost 用例同款）
    let local = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
                    let body = format!("pong:{path}");
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });
        addr
    };

    let shared = free_port();
    let mut cfg = base_cfg();
    cfg.bind_port = Some(shared);
    cfg.vhost_http_port = Some(shared);
    // 旧实现会先让独立 vhost bind 同一端口失败；新实现在主 accept 循环分流。
    let port = start_server_on(cfg, shared).await;
    assert_eq!(port, shared);

    // 同一端口上的 frp 控制连接必须照常工作。
    let (mut conn, run_id) = login(shared, TOKEN, "web-mux").await;
    let resp = register_proxy(
        &mut conn,
        NewProxy {
            proxy_name: "site".into(),
            proxy_type: "http".into(),
            custom_domains: vec!["mux.example.com".into()],
            ..Default::default()
        },
    )
    .await;
    assert!(resp.error.is_empty(), "http 注册失败：{}", resp.error);
    spawn_provider(conn, shared, run_id, local);

    let mut s = TcpStream::connect(("127.0.0.1", shared))
        .await
        .expect("连接共享端口");
    let req = format!(
        "GET /api/test HTTP/1.1\r\nHost: mux.example.com:{shared}\r\nConnection: close\r\n\r\n"
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8_lossy(&raw).to_string();
    assert!(
        text.starts_with("HTTP/1.1 200 OK"),
        "期望 200，实际：{text}"
    );
    assert!(
        text.ends_with("pong:/api/test"),
        "路径必须透传给内网服务：{text}"
    );

    // 未注册域名由 vhost 回 404（说明该连接确实被分流到 vhost 而非 frp）。
    let mut s2 = TcpStream::connect(("127.0.0.1", shared)).await.unwrap();
    s2.write_all(
        format!(
            "GET / HTTP/1.1\r\nHost: unknown.example.com:{shared}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut raw2 = Vec::new();
    s2.read_to_end(&mut raw2).await.unwrap();
    let text2 = String::from_utf8_lossy(&raw2).to_string();
    assert!(
        text2.starts_with("HTTP/1.1 404"),
        "未注册域名应回 404：{text2}"
    );
}

/// 构造一个带 SNI 的最小 TLS ClientHello（与 `vhost::https` 单测同款）。
fn mux_test_client_hello(sni: &str) -> Vec<u8> {
    let mut name = Vec::new();
    name.extend_from_slice(&((sni.len() + 3) as u16).to_be_bytes());
    name.push(0); // host_name
    name.extend_from_slice(&(sni.len() as u16).to_be_bytes());
    name.extend_from_slice(sni.as_bytes());

    let mut ext = Vec::new();
    ext.extend_from_slice(&0u16.to_be_bytes()); // server_name
    ext.extend_from_slice(&(name.len() as u16).to_be_bytes());
    ext.extend_from_slice(&name);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // version
    body.extend_from_slice(&[0u8; 32]); // random
    body.push(0); // session id len
    body.extend_from_slice(&2u16.to_be_bytes());
    body.extend_from_slice(&[0x13, 0x01]); // cipher suite
    body.push(1);
    body.push(0); // null compression
    body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    body.extend_from_slice(&ext);

    let mut hs = vec![0x01];
    let l = body.len();
    hs.extend_from_slice(&[(l >> 16) as u8, (l >> 8) as u8, l as u8]);
    hs.extend_from_slice(&body);

    let mut rec = vec![0x16, 0x03, 0x01];
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

/// Round 15：官方 `httpsMuxOn` —— `vhostHTTPSPort == bindPort` 时，TLS 首字节
/// `0x16` 的连接分流到 HTTPS 虚拟主机（按 ClientHello SNI 路由并原样透传）。
///
/// 不真的完成 TLS 握手：发一个最小 ClientHello，后端原样回显；收到同样的
/// 字节说明 SNI 被正确解析、路由命中且 ClientHello 被透传给了内网服务。
#[tokio::test]
async fn https_vhost_可复用_bind_port_官方_mux_模式() {
    // 回显后端：把收到的字节原样写回
    let local = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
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
    };

    let shared = free_port();
    let mut cfg = base_cfg();
    cfg.bind_port = Some(shared);
    cfg.vhost_https_port = Some(shared);
    let _ = start_server_on(cfg, shared).await;

    let (mut conn, run_id) = login(shared, TOKEN, "tls-mux").await;
    let resp = register_proxy(
        &mut conn,
        NewProxy {
            proxy_name: "tlssite".into(),
            proxy_type: "https".into(),
            custom_domains: vec!["tls.mux.example.com".into()],
            ..Default::default()
        },
    )
    .await;
    assert!(resp.error.is_empty(), "https 注册失败：{}", resp.error);
    spawn_provider(conn, shared, run_id, local);

    let hello = mux_test_client_hello("tls.mux.example.com");
    let mut s = TcpStream::connect(("127.0.0.1", shared))
        .await
        .expect("连接共享端口");
    s.write_all(&hello).await.unwrap();
    let mut got = vec![0u8; hello.len()];
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut got))
        .await
        .expect("等 HTTPS vhost 回显超时")
        .expect("读回显失败");
    assert_eq!(got, hello, "ClientHello 必须原样透传给内网服务并回显");
}

/// 读一个带 `Content-Length` 的完整 HTTP 响应（同一访客连接上逐条读）。
async fn read_http_response(s: &mut TcpStream) -> (String, Vec<u8>) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    let head_end = loop {
        let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut tmp))
            .await
            .expect("读响应超时")
            .expect("读响应出错");
        assert!(
            n > 0,
            "还没读到完整响应头连接就断了：{:?}",
            String::from_utf8_lossy(&buf)
        );
        buf.extend_from_slice(&tmp[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let cl = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())
                .flatten()
        })
        .expect("响应应带 Content-Length");
    let mut body = buf[head_end..].to_vec();
    while body.len() < cl {
        let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut tmp))
            .await
            .expect("读响应体超时")
            .expect("读响应体出错");
        assert!(n > 0, "响应体提前结束");
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(cl);
    (head, body)
}

/// Round 12（accept-count 回归）：同一条访客 keep-alive 连接上的两条请求，
/// 真实后端只应 `accept()` 一次。
///
/// 旧实现每个 HTTP 请求都重新 `StartWorkConn` + 客户端本地建连 ⇒ backend
/// accepts = 2（Round 11 探针实测）。修复后第一条响应结束即把 work-conn
/// 放回有界池，第二条复用它 ⇒ accepts = 1。
#[tokio::test]
async fn http_vhost_keep_alive_reuses_backend_connection_accept_count_is_1() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let accepts = Arc::new(AtomicUsize::new(0));
    let local = {
        let accepts = accepts.clone();
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                accepts.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    // 同一后端连接上可以连续服务多条请求（HTTP/1.1 keep-alive）。
                    let mut buf: Vec<u8> = Vec::new();
                    let mut tmp = [0u8; 4096];
                    loop {
                        match s.read(&mut tmp).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => buf.extend_from_slice(&tmp[..n]),
                        }
                        while let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            let head = String::from_utf8_lossy(&buf[..end]).to_string();
                            buf.drain(..end + 4);
                            let path = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                            let body = format!("pong:{path}");
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            if s.write_all(resp.as_bytes()).await.is_err() {
                                return;
                            }
                        }
                    }
                });
            }
        });
        addr
    };

    let mut cfg = base_cfg();
    cfg.vhost_http_port = Some(free_port());
    let vhost_port = cfg.vhost_http_port.unwrap();
    let port = start_server(cfg).await;

    let (mut conn, run_id) = login(port, TOKEN, "pool").await;
    let resp = register_proxy(
        &mut conn,
        NewProxy {
            proxy_name: "site".into(),
            proxy_type: "http".into(),
            custom_domains: vec!["pool.example.com".into()],
            ..Default::default()
        },
    )
    .await;
    assert!(resp.error.is_empty(), "http 注册失败：{}", resp.error);
    spawn_provider(conn, port, run_id, local);

    let mut visitor = TcpStream::connect(("127.0.0.1", vhost_port))
        .await
        .expect("连接 vhost 端口");
    for path in ["/one", "/two"] {
        let req = format!("GET {path} HTTP/1.1\r\nHost: pool.example.com:{vhost_port}\r\n\r\n");
        visitor.write_all(req.as_bytes()).await.unwrap();
        let (head, body) = read_http_response(&mut visitor).await;
        assert!(
            head.starts_with("HTTP/1.1 200 OK"),
            "期望 200，实际：{head}"
        );
        assert_eq!(
            String::from_utf8_lossy(&body),
            format!("pong:{path}"),
            "响应体应来自同一个后端"
        );
    }
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        1,
        "两条 keep-alive 请求应只让后端 accept 一次（旧行为是 2）"
    );
}

/// Round 10：http 的 `loadBalancer.group` —— 同组两个成员都应注册成功，并且
/// 请求按轮询落到两个不同的内网后端；group_key 不对的成员被拒。
///
/// 旧实现里 `register_vhost` 从不读 `NewProxy.group`：第二个成员直接报
/// "域名 … 的路径已被占用"，所有请求永远只到第一个后端。
#[tokio::test]
async fn http_vhost_group_load_balances_round_robin() {
    let backend_a = tagged_http_backend("A").await;
    let backend_b = tagged_http_backend("B").await;

    let mut cfg = base_cfg();
    cfg.vhost_http_port = Some(free_port());
    let vhost_port = cfg.vhost_http_port.unwrap();
    let port = start_server(cfg).await;

    let (mut conn, run_id) = login(port, TOKEN, "lb").await;
    let group_proxy = |name: &str, key: &str| NewProxy {
        proxy_name: name.into(),
        proxy_type: "http".into(),
        custom_domains: vec!["group.example.com".into()],
        group: "webgrp".into(),
        group_key: key.into(),
        ..Default::default()
    };
    let first = register_proxy(&mut conn, group_proxy("web-a", "k")).await;
    assert!(
        first.error.is_empty(),
        "首个组成员注册应成功：{}",
        first.error
    );
    let bad = register_proxy(&mut conn, group_proxy("web-bad", "wrong")).await;
    assert!(!bad.error.is_empty(), "group_key 不一致的组成员必须被拒");
    let second = register_proxy(&mut conn, group_proxy("web-b", "k")).await;
    assert!(
        second.error.is_empty(),
        "同组第二个成员应注册成功（旧实现报路径已被占用）：{}",
        second.error
    );

    spawn_provider_multi(
        conn,
        port,
        run_id,
        std::collections::HashMap::from([
            ("web-a".to_string(), backend_a),
            ("web-b".to_string(), backend_b),
        ]),
    );

    let mut tags = Vec::new();
    for _ in 0..6 {
        let mut s = TcpStream::connect(("127.0.0.1", vhost_port))
            .await
            .expect("连接 vhost 端口");
        let req = format!(
            "GET /lb HTTP/1.1\r\nHost: group.example.com:{vhost_port}\r\nConnection: close\r\n\r\n"
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut raw = Vec::new();
        s.read_to_end(&mut raw).await.unwrap();
        let text = String::from_utf8_lossy(&raw).to_string();
        assert!(
            text.starts_with("HTTP/1.1 200 OK"),
            "期望 200，实际：{text}"
        );
        let body = text.split("\r\n\r\n").nth(1).unwrap_or("");
        tags.push(body.chars().next().unwrap_or('?').to_string());
    }
    assert_eq!(
        tags.iter().filter(|t| t.as_str() == "A").count(),
        3,
        "6 次请求应平均分给后端 A：{tags:?}"
    );
    assert_eq!(
        tags.iter().filter(|t| t.as_str() == "B").count(),
        3,
        "6 次请求应平均分给后端 B：{tags:?}"
    );
    for pair in tags.windows(2) {
        assert_ne!(pair[0], pair[1], "连续请求应轮流落到不同后端：{tags:?}");
    }
}

/// Round 21 follow-up：HTTP `loadBalancer.group` 与官方 `HTTPGroup` 对齐 ——
/// 成员可以带不同的 `httpUser` / `httpPassword`（官方只比较 group / domain /
/// location / routeByHTTPUser），整组统一用**首个成员**的凭据认证。
///
/// 官方探针：两个成员都注册成功；首个注册成员的凭据 6 次 200 且交替
/// BACKEND-A/B；第二成员自己的凭据与匿名都是 401。此前把认证字段加进
/// 所有 kind 的组身份后，第二成员会被 `group params invalid` 拒掉。
#[tokio::test]
async fn http_vhost_group_uses_first_member_auth_when_credentials_differ() {
    use base64::{engine::general_purpose::STANDARD, Engine as _};

    let backend_a = tagged_http_backend("A").await;
    let backend_b = tagged_http_backend("B").await;
    let mut cfg = base_cfg();
    cfg.vhost_http_port = Some(free_port());
    let vhost_port = cfg.vhost_http_port.unwrap();
    let port = start_server(cfg).await;
    let domain = "authgrp.example.com";

    let (mut conn, run_id) = login(port, TOKEN, "httpgrp").await;
    let group_proxy = |name: &str, user: &str, pwd: &str| NewProxy {
        proxy_name: name.into(),
        proxy_type: "http".into(),
        custom_domains: vec![domain.into()],
        group: "g".into(),
        group_key: "k".into(),
        http_user: user.into(),
        http_pwd: pwd.into(),
        ..Default::default()
    };
    let first = register_proxy(&mut conn, group_proxy("web-a", "alice", "s3cret")).await;
    assert!(
        first.error.is_empty(),
        "组首成员应注册成功：{}",
        first.error
    );
    let second = register_proxy(&mut conn, group_proxy("web-b", "bob", "b3cret")).await;
    assert!(
        second.error.is_empty(),
        "官方 HTTPGroup 接受成员认证配置不同，第二成员必须注册成功（不能报 group params invalid）：{}",
        second.error
    );
    spawn_provider_multi(
        conn,
        port,
        run_id,
        std::collections::HashMap::from([
            ("web-a".to_string(), backend_a),
            ("web-b".to_string(), backend_b),
        ]),
    );

    async fn get_with_auth(port: u16, domain: &str, cred: Option<&str>) -> (u16, char) {
        let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let auth = match cred {
            Some(c) => format!("Authorization: Basic {c}\r\n"),
            None => String::new(),
        };
        let req =
            format!("GET / HTTP/1.1\r\nHost: {domain}:{port}\r\n{auth}Connection: close\r\n\r\n");
        s.write_all(req.as_bytes()).await.unwrap();
        let mut raw = Vec::new();
        s.read_to_end(&mut raw).await.unwrap();
        let text = String::from_utf8_lossy(&raw).to_string();
        let status = text
            .split_whitespace()
            .nth(1)
            .and_then(|c| c.parse::<u16>().ok())
            .unwrap_or(0);
        let tag = text
            .split("\r\n\r\n")
            .nth(1)
            .and_then(|body| body.chars().next())
            .unwrap_or('?');
        (status, tag)
    }

    let first_cred = STANDARD.encode(b"alice:s3cret");
    let second_cred = STANDARD.encode(b"bob:b3cret");
    let wrong_cred = STANDARD.encode(b"alice:wrong");

    // 首成员凭据：6 次全 200，且轮询仍落到两个不同后端。
    let mut tags = Vec::new();
    for _ in 0..6 {
        let (status, tag) = get_with_auth(vhost_port, domain, Some(&first_cred)).await;
        assert_eq!(status, 200, "首成员凭据应被整组接受：tag={tag}");
        tags.push(tag);
    }
    assert_eq!(
        tags.iter().filter(|t| **t == 'A').count(),
        3,
        "6 次请求应平均分给后端 A：{tags:?}"
    );
    assert_eq!(
        tags.iter().filter(|t| **t == 'B').count(),
        3,
        "6 次请求应平均分给后端 B：{tags:?}"
    );
    for pair in tags.windows(2) {
        assert_ne!(pair[0], pair[1], "连续请求应轮流落到不同后端：{tags:?}");
    }

    // 第二成员自己的凭据：官方 HTTPGroup 用首成员 RouteConfig 认证整组，401。
    for _ in 0..3 {
        let (status, _) = get_with_auth(vhost_port, domain, Some(&second_cred)).await;
        assert_eq!(
            status, 401,
            "HTTP 组按首成员凭据认证，第二成员自己的凭据必须 401"
        );
    }
    // 匿名 / 错误密码：都必须 401，不能因轮询选中另一成员而放行。
    for _ in 0..3 {
        let (status, _) = get_with_auth(vhost_port, domain, None).await;
        assert_eq!(status, 401, "匿名请求必须 401");
    }
    for _ in 0..3 {
        let (status, _) = get_with_auth(vhost_port, domain, Some(&wrong_cred)).await;
        assert_eq!(status, 401, "错误密码必须 401");
    }
}

// ---------------------------------------------------------------------------
// tcpmux（HTTP CONNECT 复用）
// ---------------------------------------------------------------------------

/// 一个"回自己标签"的极简 HTTP 服务：读完一条请求，回 `tag:<请求行>`。
async fn tagged_http_backend(tag: &'static str) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let first = req.lines().next().unwrap_or("").to_string();
                let body = format!("{tag}:{first}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });
    addr
}

/// 模拟 frpc 的 provider：按 `StartWorkConn.proxy_name` 选内网地址。
///
/// ★ 与真实 frpc 一样要**按线上全名反查本地表**：服务端下发的是
/// `{user}.{name}`，本地表是按原始名建的（这一条踩过三次）。
fn spawn_provider_multi(
    mut conn: FrpConn,
    port: u16,
    run_id: String,
    backends: std::collections::HashMap<String, SocketAddr>,
) {
    tokio::spawn(async move {
        while let Ok(Some(msg)) = conn.recv_msg().await {
            if matches!(msg, FrpMessage::ReqWorkConn) {
                let run = run_id.clone();
                let backends = backends.clone();
                tokio::spawn(async move {
                    if let Err(e) = serve_work_conn_named(port, &run, &backends).await {
                        eprintln!("工作连接出错：{e:#}");
                    }
                });
            }
        }
    });
}

async fn serve_work_conn_named(
    port: u16,
    run_id: &str,
    backends: &std::collections::HashMap<String, SocketAddr>,
) -> anyhow::Result<()> {
    let stream = TcpStream::connect(("127.0.0.1", port)).await?;
    let ts = util::now_unix_secs() as i64;
    let (mut work, leftover, start) =
        conn::client_work_conn(Box::pin(stream), WireVersion::V2, run_id, TOKEN, ts).await?;
    let short = start
        .proxy_name
        .rsplit_once('.')
        .map(|(_, n)| n)
        .unwrap_or(&start.proxy_name);
    let local = backends
        .get(short)
        .copied()
        .ok_or_else(|| anyhow::anyhow!("没有名为 {short} 的后端"))?;
    let mut dst = TcpStream::connect(local).await?;
    if !leftover.is_empty() {
        dst.write_all(&leftover).await?;
    }
    util::relay_between(&mut work, &mut dst).await?;
    Ok(())
}

/// 读一个 `\r\n\r\n` 结尾的 HTTP 头块。
async fn read_http_head(s: &mut TcpStream) -> String {
    let mut got = Vec::new();
    let mut b = [0u8; 1024];
    loop {
        let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut b))
            .await
            .expect("读响应超时")
            .expect("读响应出错");
        assert!(
            n > 0,
            "还没读到完整头块连接就断了：{:?}",
            String::from_utf8_lossy(&got)
        );
        got.extend_from_slice(&b[..n]);
        if got.windows(4).any(|w| w == b"\r\n\r\n") {
            return String::from_utf8_lossy(&got).to_string();
        }
    }
}

/// 走一次完整的 CONNECT 隧道：发 CONNECT → 读 200 → 发请求 → 读回响应体。
/// 返回 `(CONNECT 的响应头, 隧道里拿到的响应)`。
async fn tcpmux_roundtrip(port: u16, host: &str, auth: Option<(&str, &str)>) -> (String, String) {
    let mut s = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("连接 tcpmux 端口");
    let auth_line = match auth {
        Some((u, p)) => {
            use base64::{engine::general_purpose::STANDARD, Engine as _};
            format!(
                "Proxy-Authorization: Basic {}\r\n",
                STANDARD.encode(format!("{u}:{p}"))
            )
        }
        None => String::new(),
    };
    s.write_all(format!("CONNECT {host}:80 HTTP/1.1\r\n{auth_line}\r\n").as_bytes())
        .await
        .unwrap();
    let connect_resp = read_http_head(&mut s).await;
    if !connect_resp.starts_with("HTTP/1.1 200") {
        return (connect_resp, String::new());
    }
    s.write_all(format!("GET /x HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).await.unwrap();
    (connect_resp, String::from_utf8_lossy(&raw).to_string())
}

/// ★ tcpmux 的核心：同一个共享端口上，靠 CONNECT 的 **authority** 选域名、
/// 靠 `Proxy-Authorization` 的用户名选**同域名下的哪一条代理**。
///
/// 拓扑照抄官方 e2e（`test/e2e/v1/basic/tcpmux.go` 的 "Route by HTTP user"）：
/// `normal.example.com` 上挂 user1 / user2 两条精确路由 + 一条不限用户的兜底。
#[tokio::test]
async fn tcpmux_routes_by_authority_and_http_user() {
    let foo = tagged_http_backend("foo").await;
    let bar = tagged_http_backend("bar").await;
    let other = tagged_http_backend("other").await;

    let mut cfg = base_cfg();
    cfg.tcpmux_http_connect_port = Some(free_port());
    let mux_port = cfg.tcpmux_http_connect_port.unwrap();
    let port = start_server(cfg).await;

    let (mut conn, run_id) = login(port, TOKEN, "web").await;
    for (name, user) in [("foo", "user1"), ("bar", "user2"), ("catchAll", "")] {
        let resp = register_proxy(
            &mut conn,
            NewProxy {
                proxy_name: name.into(),
                proxy_type: "tcpmux".into(),
                custom_domains: vec!["normal.example.com".into()],
                multiplexer: "httpconnect".into(),
                route_by_http_user: user.into(),
                ..Default::default()
            },
        )
        .await;
        assert!(
            resp.error.is_empty(),
            "tcpmux {name} 注册失败：{}",
            resp.error
        );
        assert!(
            resp.remote_addr.contains("normal.example.com"),
            "remote_addr 该告诉用户域名 + 端口：{}",
            resp.remote_addr
        );
    }
    let mut backends = std::collections::HashMap::new();
    backends.insert("foo".to_string(), foo);
    backends.insert("bar".to_string(), bar);
    backends.insert("catchAll".to_string(), other);
    spawn_provider_multi(conn, port, run_id, backends);

    // user1 / user2 各自命中自己的代理
    let (head, resp) = tcpmux_roundtrip(mux_port, "normal.example.com", Some(("user1", ""))).await;
    assert!(head.starts_with("HTTP/1.1 200"), "隧道没建起来：{head}");
    assert!(resp.contains("foo:GET /x"), "user1 该到 foo：{resp}");

    let (_, resp) = tcpmux_roundtrip(mux_port, "normal.example.com", Some(("user2", ""))).await;
    assert!(resp.contains("bar:GET /x"), "user2 该到 bar：{resp}");

    // 没登记过的用户名 / 不带凭证 -> 落到不限用户的兜底那条
    let (_, resp) = tcpmux_roundtrip(mux_port, "normal.example.com", Some(("user3", ""))).await;
    assert!(resp.contains("other:GET /x"), "user3 该落到兜底：{resp}");
    let (_, resp) = tcpmux_roundtrip(mux_port, "normal.example.com", None).await;
    assert!(resp.contains("other:GET /x"), "不带凭证该落到兜底：{resp}");

    // 没注册的域名 -> 404（而且要在隧道建成**之前**就拒掉）
    let (head, _) = tcpmux_roundtrip(mux_port, "nope.example.com", None).await;
    assert!(
        head.starts_with("HTTP/1.1 404"),
        "未注册域名该回 404：{head}"
    );
}

/// `httpUser` / `httpPassword`：认证不通过就**只回一个 407**，不能先给 200。
///
/// ★ 这里是对官方的**有意偏离**：官方 `Muxer.handle` 先 `successHook`（回 200）
/// 再 `checkAuth`，密码错时会先收到 200、再收到一个 407 —— 对 curl 这类客户端
/// 来说隧道已经"建立成功"，那个 407 会被当成隧道里的数据。协议上应该先拒。
#[tokio::test]
async fn tcpmux_proxy_auth_returns_407_before_ok() {
    let foo = tagged_http_backend("foo").await;
    let mut cfg = base_cfg();
    cfg.tcpmux_http_connect_port = Some(free_port());
    let mux_port = cfg.tcpmux_http_connect_port.unwrap();
    let port = start_server(cfg).await;

    let (mut conn, run_id) = login(port, TOKEN, "web").await;
    let resp = register_proxy(
        &mut conn,
        NewProxy {
            proxy_name: "secure".into(),
            proxy_type: "tcpmux".into(),
            custom_domains: vec!["normal.example.com".into()],
            multiplexer: "httpconnect".into(),
            http_user: "test".into(),
            http_pwd: "test".into(),
            ..Default::default()
        },
    )
    .await;
    assert!(resp.error.is_empty(), "注册失败：{}", resp.error);
    let mut backends = std::collections::HashMap::new();
    backends.insert("secure".to_string(), foo);
    spawn_provider_multi(conn, port, run_id, backends);

    // 不带凭证
    let (head, _) = tcpmux_roundtrip(mux_port, "normal.example.com", None).await;
    assert!(head.starts_with("HTTP/1.1 407"), "没凭证该回 407：{head}");
    assert!(
        head.contains("Proxy-Authenticate"),
        "407 必须带 Proxy-Authenticate：{head}"
    );

    // 密码错
    let (head, _) = tcpmux_roundtrip(mux_port, "normal.example.com", Some(("test", "bad"))).await;
    assert!(head.starts_with("HTTP/1.1 407"), "密码错该回 407：{head}");

    // 对了才放行
    let (head, resp) =
        tcpmux_roundtrip(mux_port, "normal.example.com", Some(("test", "test"))).await;
    assert!(head.starts_with("HTTP/1.1 200"), "凭证对却没过：{head}");
    assert!(resp.contains("foo:GET /x"), "{resp}");
}

/// Round 21：tcpmux `loadBalancer.group` 的 `httpUser` / `httpPassword` 必须
/// 参与组身份，认证门不能随轮询选中哪条成员路由而变化。
///
/// 官方 `TCPMuxGroup` 要求组内成员 username/password 完全相同，不一致的
/// 第二个成员注册失败（`group params invalid`）。修复前 NFRP 把认证字段排除
/// 在组身份之外，成员可以带着不同（甚至空）凭据加入同一组；`handle_tcpmux`
/// 只校验轮询选中成员的凭据，于是匿名 / 错密码的 CONNECT 有一半概率落到
/// 无认证成员上并拿到 200（审计实测 6/12）。
#[tokio::test]
async fn tcpmux_group_rejects_mismatched_http_credentials_and_keeps_auth_uniform() {
    let backend_a = tagged_http_backend("A").await;
    let backend_b = tagged_http_backend("B").await;
    let mut cfg = base_cfg();
    cfg.tcpmux_http_connect_port = Some(free_port());
    let mux_port = cfg.tcpmux_http_connect_port.unwrap();
    let port = start_server(cfg).await;
    let domain = "mux-group.example.com";

    let (mut conn, run_id) = login(port, TOKEN, "muxlb").await;
    let group_proxy = |name: &str, user: &str, pwd: &str| NewProxy {
        proxy_name: name.into(),
        proxy_type: "tcpmux".into(),
        custom_domains: vec![domain.into()],
        multiplexer: "httpconnect".into(),
        group: "muxgrp".into(),
        group_key: "k".into(),
        http_user: user.into(),
        http_pwd: pwd.into(),
        ..Default::default()
    };

    let first = register_proxy(&mut conn, group_proxy("mux-a", "alice", "s3cret")).await;
    assert!(
        first.error.is_empty(),
        "组首成员应注册成功：{}",
        first.error
    );

    // 空凭据 / 不同用户名 / 同用户名不同密码：注册必须失败，不能进入这个组。
    for (name, user, pwd) in [
        ("mux-anon", "", ""),
        ("mux-bad-user", "bob", "s3cret"),
        ("mux-bad-pwd", "alice", "wrong"),
    ] {
        let bad = register_proxy(&mut conn, group_proxy(name, user, pwd)).await;
        assert!(
            bad.error.contains("group params invalid"),
            "{name}: 凭据不一致的 tcpmux 组成员必须被拒（group params invalid）：{}",
            bad.error
        );
    }

    // 凭据一致的第二个成员照常加入同一组，仍按轮询分摊。
    let second = register_proxy(&mut conn, group_proxy("mux-b", "alice", "s3cret")).await;
    assert!(
        second.error.is_empty(),
        "凭据一致的第二成员应注册成功：{}",
        second.error
    );
    spawn_provider_multi(
        conn,
        port,
        run_id,
        std::collections::HashMap::from([
            ("mux-a".to_string(), backend_a),
            ("mux-b".to_string(), backend_b),
        ]),
    );

    // 未带凭据 / 密码错：每次都必须 407，绝不能因轮询选定某成员而放行。
    for _ in 0..6 {
        let (head, _) = tcpmux_roundtrip(mux_port, domain, None).await;
        assert!(
            head.starts_with("HTTP/1.1 407"),
            "匿名 CONNECT 必须 407（不能落到无认证成员）：{head}"
        );
    }
    for _ in 0..6 {
        let (head, _) = tcpmux_roundtrip(mux_port, domain, Some(("alice", "wrong"))).await;
        assert!(
            head.starts_with("HTTP/1.1 407"),
            "错误密码的 CONNECT 必须 407（不能落到另一套凭据的成员）：{head}"
        );
    }

    // 正确凭据：6 次全 200，且轮询仍落到两个不同后端（认证一致、LB 未失效）。
    let mut tags = Vec::new();
    for _ in 0..6 {
        let (head, resp) = tcpmux_roundtrip(mux_port, domain, Some(("alice", "s3cret"))).await;
        assert!(
            head.starts_with("HTTP/1.1 200"),
            "正确凭据的 CONNECT 必须 200：{head}"
        );
        // `resp` 是隧道里后端回的完整 HTTP 响应；标签在响应体首字符
        // （`A:GET /x HTTP/1.1` / `B:GET /x HTTP/1.1`）。
        let body = resp
            .split_once("\r\n\r\n")
            .map(|(_, body)| body)
            .unwrap_or("");
        tags.push(body.chars().next().unwrap_or('?'));
    }
    assert_eq!(
        tags.iter().filter(|t| **t == 'A').count(),
        3,
        "6 次请求应平均分给后端 A：{tags:?}"
    );
    assert_eq!(
        tags.iter().filter(|t| **t == 'B').count(),
        3,
        "6 次请求应平均分给后端 B：{tags:?}"
    );
    for pair in tags.windows(2) {
        assert_ne!(pair[0], pair[1], "连续请求应轮流落到不同后端：{tags:?}");
    }
}

/// Round 21 v14 follow-up：tcpmux 组的 `routeByHTTPUser` 是官方 `TCPMuxGroup`
/// 的组参数。同客户端、同 group、同 groupKey 但 routeByHTTPUser 不同的第二个
/// 成员必须报 `group params invalid`（官方先比较组参数、再比较 groupKey），
/// 不能再按「同租户不同作用域」放行成第二条认证门。
///
/// 官方 0.72.1 实测同配置：第二条代理注册失败 `group params invalid`，bob 的
/// CONNECT 404，只有首成员的 alice 认证门生效。
#[tokio::test]
async fn tcpmux_group_rejects_differing_route_by_http_user() {
    let backend_a = tagged_http_backend("A").await;
    let backend_b = tagged_http_backend("B").await;
    let mut cfg = base_cfg();
    cfg.tcpmux_http_connect_port = Some(free_port());
    let mux_port = cfg.tcpmux_http_connect_port.unwrap();
    let port = start_server(cfg).await;
    let domain = "mux-routeby.example.com";

    let (mut conn, run_id) = login(port, TOKEN, "muxrb").await;
    let group_proxy = |name: &str, route_by: &str, user: &str, pwd: &str| NewProxy {
        proxy_name: name.into(),
        proxy_type: "tcpmux".into(),
        custom_domains: vec![domain.into()],
        multiplexer: "httpconnect".into(),
        group: "muxrbgrp".into(),
        group_key: "k".into(),
        route_by_http_user: route_by.into(),
        http_user: user.into(),
        http_pwd: pwd.into(),
        ..Default::default()
    };

    let first = register_proxy(&mut conn, group_proxy("mux-a", "alice", "alice", "s3cret")).await;
    assert!(
        first.error.is_empty(),
        "tcpmux 组首成员应注册成功：{}",
        first.error
    );

    // routeByHTTPUser 不同（即使凭据也跟着不同）：官方 TCPMuxGroup 报
    // group params invalid，不得把第二条作为独立作用域登记。
    let second = register_proxy(&mut conn, group_proxy("mux-b", "bob", "bob", "b3cret")).await;
    assert!(
        second.error.contains("group params invalid"),
        "同组 routeByHTTPUser 不同的成员必须报 group params invalid：{}",
        second.error
    );

    // routeByHTTPUser 与凭据都与首成员一致的成员照常加入同一组。
    let third = register_proxy(&mut conn, group_proxy("mux-c", "alice", "alice", "s3cret")).await;
    assert!(
        third.error.is_empty(),
        "routeByHTTPUser / 凭据一致的第二个成员应注册成功：{}",
        third.error
    );

    spawn_provider_multi(
        conn,
        port,
        run_id,
        std::collections::HashMap::from([
            ("mux-a".to_string(), backend_a),
            ("mux-c".to_string(), backend_b),
        ]),
    );

    // 首成员认证门下的 CONNECT 都能建隧道，并在两个成员后端间轮询。
    let mut tags = Vec::new();
    for _ in 0..6 {
        let (head, resp) = tcpmux_roundtrip(mux_port, domain, Some(("alice", "s3cret"))).await;
        assert!(
            head.starts_with("HTTP/1.1 200"),
            "正确 routeBy 与凭据的 CONNECT 应 200：{head}"
        );
        let body = resp
            .split_once("\r\n\r\n")
            .map(|(_, body)| body)
            .unwrap_or("");
        tags.push(body.chars().next().unwrap_or('?'));
    }
    assert_eq!(
        tags.iter().filter(|t| **t == 'A').count(),
        3,
        "6 次请求应平均分给后端 A：{tags:?}"
    );
    assert_eq!(
        tags.iter().filter(|t| **t == 'B').count(),
        3,
        "6 次请求应平均分给后端 B：{tags:?}"
    );
    for pair in tags.windows(2) {
        assert_ne!(pair[0], pair[1], "连续请求应轮流落到不同后端：{tags:?}");
    }

    // 被拒的 bob 路由从未进入路由表：没有 alice 的 routeBy 路由，CONNECT 404。
    let (head, _) = tcpmux_roundtrip(mux_port, domain, Some(("bob", "b3cret"))).await;
    assert!(
        head.starts_with("HTTP/1.1 404"),
        "被拒成员的 routeBy 不应存在，CONNECT 应 404：{head}"
    );
}

/// `tcpmuxPassthrough = true`：连 CONNECT 请求本身都转发给内网服务，
/// 由内网服务自己回 200 —— 适合内网本身就是 HTTP 代理的场景。
#[tokio::test]
async fn tcpmux_passthrough_hands_the_connect_request_to_the_backend() {
    // 后端自己读 CONNECT、自己回 200，然后把后面的字节原样回吐
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let backend = l.local_addr().unwrap();
    let seen = Arc::new(tokio::sync::Mutex::new(String::new()));
    let seen_bg = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let seen = seen_bg.clone();
            tokio::spawn(async move {
                let head = read_http_head(&mut s).await;
                *seen.lock().await = head;
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                    .await;
                let mut buf = [0u8; 64];
                let n = s.read(&mut buf).await.unwrap_or(0);
                let _ = s.write_all(&buf[..n]).await;
            });
        }
    });

    let mut cfg = base_cfg();
    cfg.tcpmux_http_connect_port = Some(free_port());
    cfg.tcpmux_passthrough = true;
    let mux_port = cfg.tcpmux_http_connect_port.unwrap();
    let port = start_server(cfg).await;

    let (mut conn, run_id) = login(port, TOKEN, "web").await;
    let resp = register_proxy(
        &mut conn,
        NewProxy {
            proxy_name: "raw".into(),
            proxy_type: "tcpmux".into(),
            custom_domains: vec!["normal.example.com".into()],
            multiplexer: "httpconnect".into(),
            ..Default::default()
        },
    )
    .await;
    assert!(resp.error.is_empty(), "注册失败：{}", resp.error);
    let mut backends = std::collections::HashMap::new();
    backends.insert("raw".to_string(), backend);
    spawn_provider_multi(conn, port, run_id, backends);

    let mut s = TcpStream::connect(("127.0.0.1", mux_port)).await.unwrap();
    s.write_all(b"CONNECT normal.example.com:80 HTTP/1.1\r\n\r\n")
        .await
        .unwrap();
    let head = read_http_head(&mut s).await;
    assert!(
        head.starts_with("HTTP/1.1 200"),
        "后端回的 200 没透回来：{head}"
    );
    s.write_all(b"frp").await.unwrap();
    let mut buf = [0u8; 3];
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut buf))
        .await
        .expect("等回显超时")
        .expect("读回显失败");
    assert_eq!(&buf, b"frp");

    let got = seen.lock().await.clone();
    assert!(
        got.starts_with("CONNECT normal.example.com:80 HTTP/1.1"),
        "透传模式下内网服务该收到原始的 CONNECT 请求：{got:?}"
    );
}

/// 服务端没配 `tcpmuxHTTPConnectPort` 时，注册 tcpmux 代理必须**明确报错**，
/// 而不是"注册成功但永远连不通"。
#[tokio::test]
async fn tcpmux_registration_fails_without_the_server_port() {
    let cfg = base_cfg();
    assert!(cfg.tcpmux_http_connect_port.is_none());
    let port = start_server(cfg).await;
    let (mut conn, _run_id) = login(port, TOKEN, "web").await;
    let resp = register_proxy(
        &mut conn,
        NewProxy {
            proxy_name: "mux".into(),
            proxy_type: "tcpmux".into(),
            custom_domains: vec!["a.example.com".into()],
            multiplexer: "httpconnect".into(),
            ..Default::default()
        },
    )
    .await;
    assert!(
        resp.error.contains("tcpmux_http_connect_port"),
        "报错要说清楚差哪个配置：{}",
        resp.error
    );
}

/// QUIC 传输：同样的 frp 协议，跑在 QUIC 上而不是 TCP 上。
///
/// 这条用例证明 QUIC 真的能承载完整链路（控制连接 + 工作连接 + 数据往返），
/// 而不只是"能连上"。
#[tokio::test]
async fn tcp_proxy_roundtrip_over_quic_transport() {
    let cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        token: TOKEN.to_string(),
        transport_protocol: "quic".to_string(),
        ..Default::default()
    };
    // QUIC 是 UDP：端口号必须先确认 UDP 也能 bind（见 `free_port_both`）
    let port = start_server_on(cfg, free_port_both()).await;
    let local = echo_service().await;

    let (_endpoint, qconn, mut ctrl, run_id) = login_quic(port, TOKEN, "alice").await;
    let remote_port = free_port();
    let resp = register_proxy(
        &mut ctrl,
        NewProxy {
            proxy_name: "quic-ssh".into(),
            proxy_type: "tcp".into(),
            remote_port,
            ..Default::default()
        },
    )
    .await;
    assert!(resp.error.is_empty(), "代理注册失败：{}", resp.error);

    spawn_provider_quic(ctrl, qconn, run_id, local);

    let echoed = roundtrip(
        SocketAddr::from(([127, 0, 0, 1], remote_port)),
        b"hello-over-quic",
    )
    .await;
    assert_eq!(echoed, b"hello-over-quic", "QUIC 传输上的数据必须原样往返");
}

/// **回归**：同 group 的多个客户端共享同一个公网端口做负载均衡。
///
/// 冒烟时暴露的真问题：第二个成员也去 bind 同一个端口，必然
/// `Address already in use`，于是组里永远只剩一个后端 —— 参数配了、日志
/// 也报"注册失败"，但用户看到的只是"配了 group 却完全不均衡"。
///
/// 同时钉住第二件事：轮询到的后端必须让**它自己**的客户端去服务，
/// 也就是 `StartWorkConn` 里带的代理名得是那个成员的 `name`。
///
/// ★ v0.5.7（第六轮审计 D-1）：**两个成员改用同一个 `user`**。
///
/// 原先这里用 `"alice"` / `"bob"` 两个不同的 `user` 登录 —— 那只是"给两个
/// 客户端起个名字"的顺手写法，但 D-1 之后它**恰好就是跨租户寄生**的形状，
/// 会被正确地拒掉。本测试真正要锁的是"**同一个运维**的多个冗余后端
/// 共享端口 + 轮询"，那才是 group 的正当用法，所以用同一个租户名。
///
/// 跨租户必须被拒由 [`跨租户不能用同组名寄生到别人的公网端口`] 单独锁定。
#[tokio::test]
async fn group_members_share_one_port_and_round_robin() {
    let (port, registry) = start_server_with_registry(base_cfg()).await;
    let local_a = tagged_echo_service("alice").await;
    let local_b = tagged_echo_service("bob").await;
    let remote_port = free_port();

    // 同一租户的两个后端（一个运维跑了两份 frpc 做冗余）
    let (mut ctrl_a, run_a) = login(port, TOKEN, "acme").await;
    let resp_a = register_proxy(
        &mut ctrl_a,
        NewProxy {
            proxy_name: "alice.web-a".into(),
            proxy_type: "tcp".into(),
            remote_port,
            group: "web".into(),
            ..Default::default()
        },
    )
    .await;
    assert!(
        resp_a.error.is_empty(),
        "组里第一个成员注册失败：{}",
        resp_a.error
    );

    let (mut ctrl_b, run_b) = login(port, TOKEN, "acme").await;
    let resp_b = register_proxy(
        &mut ctrl_b,
        NewProxy {
            proxy_name: "bob.web-b".into(),
            proxy_type: "tcp".into(),
            remote_port,
            group: "web".into(),
            ..Default::default()
        },
    )
    .await;
    assert!(
        resp_b.error.is_empty(),
        "同 group 的第二个成员必须能共享端口，却被拒了：{}",
        resp_b.error
    );
    assert_eq!(
        registry.backend_count(PortProtocol::Tcp, remote_port),
        2,
        "两个成员都该成为这个端口上的后端"
    );

    spawn_provider(ctrl_a, port, run_a, local_a);
    spawn_provider(ctrl_b, port, run_b, local_b);

    // 轮询：连续几条连接必须把两个后端都轮到
    let target = SocketAddr::from(([127, 0, 0, 1], remote_port));
    let mut seen = std::collections::HashSet::new();
    for i in 0..4 {
        let reply = roundtrip(target, b"ping").await;
        let text = String::from_utf8_lossy(&reply).to_string();
        let tag = text.split(':').next().unwrap_or("").to_string();
        assert!(
            tag == "alice" || tag == "bob",
            "第 {i} 条连接拿到的回包不像我们的后端：{text:?}"
        );
        seen.insert(tag);
    }
    assert!(
        seen.contains("alice") && seen.contains("bob"),
        "4 条连接必须两个后端都轮到，实际只有 {seen:?} —— 负载均衡没生效"
    );
}

/// ★★ v0.5.7 新增（第六轮审计 D-1，**高危**）：**跨租户不能用同组名寄生**。
///
/// # 攻击是什么（端到端实测打出来的）
///
/// `PortGroup` 原先**没有任何归属租户的概念**，加入判定只看 (组名, group_key)。
/// 于是只要知道组名，任何客户端都能把自己的工作连接挂到**别人**的公网端口上，
/// 之后用户连接按轮询分给攻击者 —— 实测 12 条连接里 **6 条**落到了攻击者的
/// 内网服务上（banner 是攻击者进程发出的），也就是用户的请求、
/// Cookie、`Authorization` 全被攻击者看走，回包还能被伪造。
///
/// **最危险的形态是双方都不配 `group_key`**（官方 frp 里 `groupKey` 可选，
/// 只配 `group` 做负载均衡是标准写法）：此时 `constant_time_eq("", "")` 为真，
/// **组名就是唯一凭据，且不需要任何密钥**。
///
/// # 为什么这不是"设计如此"
///
/// 官方 group 是**同一个运维**给一组冗余后端做负载均衡用的，天然假设组内是自己人。
/// 而本项目的注释原话就把 `group_key` 称作"**认证凭据**"，并点名了这个攻击 ——
/// 既然已承认它是跨租户安全边界，就不能只在"双方都配了非空 key"时才成立。
///
/// # 这条测试锁两层
///
/// 1. **行为**：跨租户（不同 `user`）注册同组名 ⇒ 必须被拒，且不产生后端
/// 2. **文案**：拒绝文案不得泄露组名或占用者（否则又是组名枚举预言机）
#[tokio::test]
async fn 跨租户不能用同组名寄生到别人的公网端口() {
    let (port, registry) = start_server_with_registry(base_cfg()).await;
    let remote_port = free_port();

    // 受害者 bob 起了一个负载均衡组（**不配 group_key**，官方常见写法）
    let (mut ctrl_bob, _run_bob) = login(port, TOKEN, "bob").await;
    let resp_bob = register_proxy(
        &mut ctrl_bob,
        NewProxy {
            proxy_name: "bob.victim".into(),
            proxy_type: "tcp".into(),
            remote_port,
            group: "web-lb".into(),
            ..Default::default()
        },
    )
    .await;
    assert!(
        resp_bob.error.is_empty(),
        "受害者的组应当注册成功：{}",
        resp_bob.error
    );
    assert_eq!(registry.backend_count(PortProtocol::Tcp, remote_port), 1);

    // 攻击者 alice：知道组名 `web-lb`，用**自己真实的身份**（不需要伪造 user）
    let (mut ctrl_alice, _run_alice) = login(port, TOKEN, "alice").await;
    let resp_atk = register_proxy(
        &mut ctrl_alice,
        NewProxy {
            proxy_name: "alice.parasite".into(),
            proxy_type: "tcp".into(),
            remote_port,
            group: "web-lb".into(),
            ..Default::default()
        },
    )
    .await;

    assert!(
        !resp_atk.error.is_empty(),
        "跨租户靠组名寄生必须被拒，实际却成功了：{:?}",
        resp_atk
    );
    assert_eq!(
        registry.backend_count(PortProtocol::Tcp, remote_port),
        1,
        "被拒之后端口上不能多出后端（多一个就是流量被分走一份）"
    );
    // 文案不得泄露"组名猜对了"或占用者是谁
    assert!(
        !resp_atk.error.contains("web-lb") && !resp_atk.error.contains("bob"),
        "拒绝文案泄露了组名或占用者：{}",
        resp_atk.error
    );
}

/// 健康探针无需会话，状态接口和指标仍需鉴权。
#[tokio::test]
async fn dashboard_healthz_is_public_but_other_paths_need_auth() {
    let dport = free_port();
    let cfg = ServerConfig {
        dashboard_port: Some(dport),
        dashboard_user: "admin".into(),
        dashboard_pwd: "s3cret".into(),
        ..base_cfg()
    };
    let _frp_port = start_server(cfg).await;
    let panel = SocketAddr::from(([127, 0, 0, 1], dport));

    assert_eq!(
        http_status(panel, "/api/healthz", None).await,
        200,
        "健康探针不该被鉴权拦住（探针带不了凭据）"
    );
    assert_eq!(
        http_status(panel, "/api/status", None).await,
        401,
        "状态接口必须鉴权，否则等于把面板敞开"
    );
    assert_eq!(
        http_status(panel, "/metrics", None).await,
        401,
        "指标含业务信息，必须鉴权"
    );
    for path in ["/", "/static/"] {
        let req = format!("GET {path} HTTP/1.1\r\nHost: {panel}\r\nConnection: close\r\n\r\n");
        let response = support::dashboard_request(panel, &req).await;
        assert!(response.starts_with("HTTP/1.1 200"), "{path}");
        assert!(response.contains("type=\"password\""), "{path}");
    }
    let req = format!("GET /api/status HTTP/1.1\r\nHost: {panel}\r\nConnection: close\r\n\r\n");
    let resp = support::dashboard_request(panel, &req).await;
    let head = resp.split_once("\r\n\r\n").expect("响应头").0;
    assert!(head.starts_with("HTTP/1.1 401"));
    assert!(!head.to_ascii_lowercase().contains("www-authenticate:"));

    let bad_body = r#"{"username":"admin","password":"guess"}"#;
    let good_body = r#"{"password":"s3cret"}"#;
    let login_request = |csrf: &str, body: &str| {
        format!(
            "POST /api/session/login HTTP/1.1\r\nHost: {panel}\r\n{csrf}\
         Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    };
    let resp =
        support::dashboard_request(panel, &login_request("X-Nfrp-Csrf: 1\r\n", bad_body)).await;
    assert!(resp.starts_with("HTTP/1.1 401"), "{resp}");
    let resp = support::dashboard_request(panel, &login_request("", good_body)).await;
    assert!(resp.starts_with("HTTP/1.1 403"), "{resp}");

    let cookie = support::dashboard_login(panel, "admin", "s3cret").await;
    assert_eq!(http_status(panel, "/api/status", Some(&cookie)).await, 200);
    let logout = |csrf: &str| {
        format!(
            "POST /api/session/logout HTTP/1.1\r\nHost: {panel}\r\nCookie: {cookie}\r\n{csrf}\
         Content-Length: 0\r\nConnection: close\r\n\r\n"
        )
    };
    let resp = support::dashboard_request(panel, &logout("")).await;
    assert!(resp.starts_with("HTTP/1.1 403"), "{resp}");
    let resp = support::dashboard_request(panel, &logout("X-Nfrp-Csrf: 1\r\n")).await;
    assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
    assert_eq!(http_status(panel, "/api/status", Some(&cookie)).await, 401);
}

/// Round 22 finding #2：服务端面板 POST 必须严格按 CL/TE 分帧。
///
/// 用真实在线客户端验证：`Content-Length: 0` + 同包 JSON、冲突重复 CL、
/// 非法 CL、CL+TE 的裸 JSON 都只能得到 400 且**踢不掉**客户端；只有精确
/// CL（或 Go 口径下 `Transfer-Encoding: chunked` 的合法分块体）才真正执行。
#[tokio::test]
async fn dashboard_post_enforces_strict_cl_te_framing() {
    let dport = free_port();
    let cfg = ServerConfig {
        dashboard_port: Some(dport),
        dashboard_user: "admin".into(),
        dashboard_pwd: "s3cret".into(),
        ..base_cfg()
    };
    let (port, registry) = start_server_with_registry(cfg).await;
    let panel = SocketAddr::from(([127, 0, 0, 1], dport));
    let (_conn, run_id) = login(port, TOKEN, "alice").await;
    let cookie = support::dashboard_login(panel, "admin", "s3cret").await;

    async fn raw_http(addr: SocketAddr, raw: &[u8]) -> String {
        let mut stream = None;
        for _ in 0..50 {
            match TcpStream::connect(addr).await {
                Ok(s) => {
                    stream = Some(s);
                    break;
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
            }
        }
        let mut s = stream.expect("面板端口一直连不上");
        s.write_all(raw).await.expect("写原始请求");
        // 故意**不半关写端**：审计探针 / 中间层就是单次 sendall 后直接等响应。
        // CL=0 后的同包 JSON 必须被忽略；CL+TE 的裸 JSON 必须在看到首个非
        // hex 的 chunk-size 字节时立刻 400，不能等 EOF 或读超时。
        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut resp))
            .await
            .expect("面板应在 3 秒内回响应（CL+TE 裸 JSON 不得等到 EOF）")
            .expect("读响应");
        String::from_utf8_lossy(&resp).into_owned()
    }

    let post = |cookie: &str, headers: &str, body: &str| -> Vec<u8> {
        format!(
            "POST /api/clients/kick HTTP/1.1\r\nHost: 127.0.0.1:{dport}\r\nCookie: {cookie}\r\nX-Nfrp-Csrf: 1\r\n{headers}\r\n{body}"
        )
        .into_bytes()
    };

    let body = format!("{{\"run_id\":\"{run_id}\",\"reason\":\"framing-live\"}}");

    // ① CL=0 + 同包 JSON：body 必须为空 → 400，且不能踢掉客户端。
    let resp = raw_http(panel, &post(&cookie, "Content-Length: 0\r\n", &body)).await;
    assert!(
        resp.starts_with("HTTP/1.1 400"),
        "CL=0+JSON 必须 400：{resp}"
    );
    assert!(
        resp.contains("缺少 run_id"),
        "CL=0 时 JSON 不得进入处理函数：{resp}"
    );
    assert!(
        registry.client(&run_id).is_some(),
        "Content-Length: 0 之后的 JSON 不得被执行"
    );

    // ② 重复且不一致的 CL：必须 400，不能取第一个。
    let headers = format!("Content-Length: 0\r\nContent-Length: {}\r\n", body.len());
    let resp = raw_http(panel, &post(&cookie, &headers, &body)).await;
    assert!(
        resp.starts_with("HTTP/1.1 400"),
        "重复 CL 不一致必须 400：{resp}"
    );
    assert!(registry.client(&run_id).is_some(), "重复 CL 不一致不得执行");

    // ③ 非法 CL（旧实现 `unwrap_or(0)`）：必须 400。
    let resp = raw_http(panel, &post(&cookie, "Content-Length: nope\r\n", &body)).await;
    assert!(resp.starts_with("HTTP/1.1 400"), "非法 CL 必须 400：{resp}");
    assert!(
        registry.client(&run_id).is_some(),
        "非法 CL 不得当 0 / 当全量 body 执行"
    );

    // ④ CL+TE：CL=0 + TE: chunked，但 body 是裸 JSON → chunked 解帧失败 → 400。
    let resp = raw_http(
        panel,
        &post(
            &cookie,
            "Content-Length: 0\r\nTransfer-Encoding: chunked\r\n",
            &body,
        ),
    )
    .await;
    assert!(
        resp.starts_with("HTTP/1.1 400"),
        "CL+TE 的裸 JSON 必须 400：{resp}"
    );
    assert!(
        registry.client(&run_id).is_some(),
        "CL+TE 的裸 JSON 不得被执行"
    );

    // ⑤ 精确 CL 的合法 POST 仍要能踢人（不能一律拒绝 POST）。
    let headers = format!("Content-Length: {}\r\n", body.len());
    let resp = raw_http(panel, &post(&cookie, &headers, &body)).await;
    assert!(
        resp.starts_with("HTTP/1.1 200"),
        "合法 CL POST 必须照常工作：{resp}"
    );
    assert!(resp.contains("已踢出"), "{resp}");
    assert!(
        registry.client(&run_id).is_none(),
        "合法 CL POST 必须真正踢出客户端"
    );

    // ⑥ Go `fixLength` 口径：CL+TE 以 TE 为准，合法 chunked 体必须执行
    //    （即使 CL 与 chunked 体长度不一致）。
    let (_conn2, run_id2) = login(port, TOKEN, "bob").await;
    let body2 = format!("{{\"run_id\":\"{run_id2}\",\"reason\":\"chunked-live\"}}");
    let chunked = format!("{:X}\r\n{body2}\r\n0\r\n\r\n", body2.len());
    let raw = post(
        &cookie,
        "Content-Length: 1\r\nTransfer-Encoding: chunked\r\n",
        &chunked,
    );
    let resp = raw_http(panel, &raw).await;
    assert!(
        resp.starts_with("HTTP/1.1 200"),
        "合法 chunked+CL 必须 200：{resp}"
    );
    assert!(resp.contains("已踢出"), "{resp}");
    assert!(
        registry.client(&run_id2).is_none(),
        "合法 chunked+CL 必须按 TE 执行"
    );
}

/// Round 23 finding #1：在真实面板监听器（有效会话 Cookie）上，跨站
/// `enctype=text/plain` 表单 POST 不得再踢掉客户端；面板同源 fetch 带的
/// `Origin` + `X-Nfrp-Csrf: 1` 仍必须照常工作。v1 与 v2 都验证。
#[tokio::test]
async fn dashboard_post_rejects_cross_site_form_and_requires_csrf_header() {
    let dport = free_port();
    let cfg = ServerConfig {
        dashboard_port: Some(dport),
        dashboard_user: "admin".into(),
        dashboard_pwd: "s3cret".into(),
        ..base_cfg()
    };
    let (port, registry) = start_server_with_registry(cfg).await;
    let panel = SocketAddr::from(([127, 0, 0, 1], dport));
    let cookie = support::dashboard_login(panel, "admin", "s3cret").await;
    let same_origin = format!("http://127.0.0.1:{dport}");
    // 攻击者页面来自另一来源（即使也在 localhost，端口不同就是跨源）。
    let attacker_origin = "http://localhost:65000";

    async fn raw_http(addr: SocketAddr, raw: &[u8]) -> String {
        let mut stream = None;
        for _ in 0..50 {
            match TcpStream::connect(addr).await {
                Ok(s) => {
                    stream = Some(s);
                    break;
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
            }
        }
        let mut s = stream.expect("面板端口一直连不上");
        s.write_all(raw).await.expect("写原始请求");
        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut resp))
            .await
            .expect("面板应在 3 秒内回响应")
            .expect("读响应");
        String::from_utf8_lossy(&resp).into_owned()
    }

    // 跨站表单：浏览器会带 Origin/Referer 并发送会话 Cookie；
    // HTML 表单加不了自定义头。text/plain 字段拼成合法 JSON（含攻击者常用的
    // `x` 字段，服务端会忽略未知键）。
    let form_post = |path: &str, run_id: &str| -> Vec<u8> {
        let body = format!("{{\"run_id\":\"{run_id}\",\"reason\":\"csrf-form\",\"x\":\"=\"}}\r\n");
        format!(
            "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{dport}\r\n\
             Cookie: {cookie}\r\nContent-Type: text/plain\r\n\
             Origin: {attacker_origin}\r\nReferer: {attacker_origin}/attack.html\r\n\
             Sec-Fetch-Site: cross-site\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    };
    // 面板自己的 fetch：同源 Origin + 自定义 CSRF 头 + JSON。
    let panel_post = |path: &str, run_id: &str, csrf: bool| -> Vec<u8> {
        let body = format!("{{\"run_id\":\"{run_id}\",\"reason\":\"panel-fetch\"}}");
        let csrf_line = if csrf { "X-Nfrp-Csrf: 1\r\n" } else { "" };
        format!(
            "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{dport}\r\n\
             Cookie: {cookie}\r\nOrigin: {same_origin}\r\n\
             Content-Type: application/json\r\n{csrf_line}Content-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    };

    let (_c1, run_v1) = login(port, TOKEN, "csrf-v1").await;
    let (_c2, run_v2) = login(port, TOKEN, "csrf-v2").await;
    let (_c3, run_v1_ok) = login(port, TOKEN, "csrf-v1-ok").await;
    let (_c4, run_v2_ok) = login(port, TOKEN, "csrf-v2-ok").await;
    let (_c5, run_missing) = login(port, TOKEN, "csrf-missing").await;

    // ① 跨站 text/plain 表单打 v1：403，客户端还在。
    let resp = raw_http(panel, &form_post("/api/clients/kick", &run_v1)).await;
    assert!(
        resp.starts_with("HTTP/1.1 403"),
        "v1 跨站表单必须 403：{resp}"
    );
    assert!(
        registry.client(&run_v1).is_some(),
        "v1 跨站表单不得踢掉在线客户端"
    );

    // ② 同一表单打 v2：403 + v2 统一错误信封，客户端还在。
    let resp = raw_http(panel, &form_post("/api/v2/clients/kick", &run_v2)).await;
    assert!(
        resp.starts_with("HTTP/1.1 403"),
        "v2 跨站表单必须 403：{resp}"
    );
    assert!(
        resp.contains("\"api\":\"v2\""),
        "v2 403 仍须是 v2 信封：{resp}"
    );
    assert!(resp.contains("\"code\":\"forbidden\""), "{resp}");
    assert!(
        registry.client(&run_v2).is_some(),
        "v2 跨站表单不得踢掉在线客户端"
    );

    // ③ 同源 Origin 但缺自定义头：403。
    let resp = raw_http(panel, &panel_post("/api/clients/kick", &run_missing, false)).await;
    assert!(
        resp.starts_with("HTTP/1.1 403"),
        "缺 CSRF 头的同源 POST 必须 403：{resp}"
    );
    assert!(
        registry.client(&run_missing).is_some(),
        "缺 CSRF 头的写请求不得执行"
    );

    // ④ 同源 Origin + CSRF 头（面板自己的 fetch）→ v1 正常踢人。
    let resp = raw_http(panel, &panel_post("/api/clients/kick", &run_v1_ok, true)).await;
    assert!(
        resp.starts_with("HTTP/1.1 200"),
        "同源 + CSRF 头的 v1 写请求必须仍可用：{resp}"
    );
    assert!(resp.contains("已踢出"), "{resp}");
    assert!(
        registry.client(&run_v1_ok).is_none(),
        "合法同源 v1 写请求必须真正执行"
    );

    // ⑤ 同源 Origin + CSRF 头 → v2 正常踢人。
    let resp = raw_http(panel, &panel_post("/api/v2/clients/kick", &run_v2_ok, true)).await;
    assert!(
        resp.starts_with("HTTP/1.1 200"),
        "同源 + CSRF 头的 v2 写请求必须仍可用：{resp}"
    );
    assert!(resp.contains("\"api\":\"v2\""), "{resp}");
    assert!(
        registry.client(&run_v2_ok).is_none(),
        "合法同源 v2 写请求必须真正执行"
    );
}

/// 非浏览器会话请求可省略 CSRF 头。浏览器请求必须携带该头，
/// 重复或逗号合并的请求头需要逐项校验。
#[tokio::test]
async fn dashboard_session_writes_and_merged_csrf_headers() {
    let dport = free_port();
    let cfg = ServerConfig {
        dashboard_port: Some(dport),
        dashboard_user: "admin".into(),
        dashboard_pwd: "s3cret".into(),
        ..base_cfg()
    };
    let (port, registry) = start_server_with_registry(cfg).await;
    let panel = SocketAddr::from(([127, 0, 0, 1], dport));
    let cookie = support::dashboard_login(panel, "admin", "s3cret").await;
    let origin = format!("http://127.0.0.1:{dport}");

    async fn raw_http(addr: SocketAddr, raw: &[u8]) -> String {
        let mut stream = None;
        for _ in 0..50 {
            match TcpStream::connect(addr).await {
                Ok(s) => {
                    stream = Some(s);
                    break;
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
            }
        }
        let mut s = stream.expect("面板端口一直连不上");
        s.write_all(raw).await.expect("写原始请求");
        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut resp))
            .await
            .expect("面板应在 3 秒内回响应")
            .expect("读响应");
        String::from_utf8_lossy(&resp).into_owned()
    }

    // ① 官方 v1 写接口 `DELETE /api/proxies?status=offline`：无浏览器元数据、
    //    无 `X-Nfrp-Csrf`，带会话 Cookie → 200。
    let resp = raw_http(
        panel,
        format!(
            "DELETE /api/proxies?status=offline HTTP/1.1\r\nHost: 127.0.0.1:{dport}\r\n\
             Cookie: {cookie}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await;
    assert!(
        resp.starts_with("HTTP/1.1 200") && resp.contains("\"Code\":200"),
        "会话 DELETE /api/proxies 必须可用：{resp}"
    );

    // ② 官方 v2 `POST /api/v2/system/prune`：无浏览器元数据、无 CSRF 头 → 200。
    //    （CL: 0 同时兼容 Windows HTTP.sys；真正无 CL 的形态见 ⑦。）
    let resp = raw_http(
        panel,
        format!(
            "POST /api/v2/system/prune?type=offline_proxies HTTP/1.1\r\n\
             Host: 127.0.0.1:{dport}\r\nCookie: {cookie}\r\n\
             Content-Length: 0\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await;
    assert!(
        resp.starts_with("HTTP/1.1 200") && resp.contains("\"code\":200"),
        "会话 POST /api/v2/system/prune 必须可用：{resp}"
    );

    // ③ 有 body 的非浏览器会话请求同样不需要 CSRF 头。
    let (_c1, run_sdk) = login(port, TOKEN, "sdk-write").await;
    let body = format!("{{\"run_id\":\"{run_sdk}\",\"reason\":\"sdk\"}}");
    let resp = raw_http(
        panel,
        format!(
            "POST /api/v2/clients/kick HTTP/1.1\r\nHost: 127.0.0.1:{dport}\r\n\
             Cookie: {cookie}\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .as_bytes(),
    )
    .await;
    assert!(
        resp.starts_with("HTTP/1.1 200"),
        "非浏览器 body 写请求必须可用：{resp}"
    );
    assert!(
        registry.client(&run_sdk).is_none(),
        "非浏览器 body 写请求必须真正执行"
    );

    // ④ 只有 `Sec-Fetch-Site: same-origin`（浏览器元数据）仍强制 CSRF 头。
    let (_c2, run_sfs) = login(port, TOKEN, "sdk-sfs").await;
    let body = format!("{{\"run_id\":\"{run_sfs}\",\"reason\":\"sfs\"}}");
    let resp = raw_http(
        panel,
        format!(
            "POST /api/clients/kick HTTP/1.1\r\nHost: 127.0.0.1:{dport}\r\n\
             Cookie: {cookie}\r\nSec-Fetch-Site: same-origin\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\n\
             Connection: close\r\n\r\n{body}",
            body.len()
        )
        .as_bytes(),
    )
    .await;
    assert!(
        resp.starts_with("HTTP/1.1 403"),
        "仅带 Sec-Fetch-Site 的浏览器请求仍必须带 CSRF 头：{resp}"
    );
    assert!(registry.client(&run_sfs).is_some());

    // ⑤ 逗号合并的 Sec-Fetch-Site（HTTP.sys 合并重复头的形态）含 cross-site
    //    令牌 → 403，即使带了正确 CSRF 头。
    let (_c3, run_comma) = login(port, TOKEN, "sdk-comma").await;
    let body = format!("{{\"run_id\":\"{run_comma}\",\"reason\":\"comma\"}}");
    let resp = raw_http(
        panel,
        format!(
            "POST /api/clients/kick HTTP/1.1\r\nHost: 127.0.0.1:{dport}\r\n\
             Cookie: {cookie}\r\nOrigin: {origin}\r\n\
             Sec-Fetch-Site: same-origin, cross-site\r\nX-Nfrp-Csrf: 1\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\n\
             Connection: close\r\n\r\n{body}",
            body.len()
        )
        .as_bytes(),
    )
    .await;
    assert!(
        resp.starts_with("HTTP/1.1 403"),
        "逗号合并的 cross-site 令牌必须被拒：{resp}"
    );
    assert!(registry.client(&run_comma).is_some());

    // ⑥ 重复 CSRF 头（raw 两个 `1`；HTTP.sys 合并成 `1, 1`）都接受。
    for (i, csrf_headers) in [
        "X-Nfrp-Csrf: 1\r\nX-Nfrp-Csrf: 1\r\n",
        "X-Nfrp-Csrf: 1, 1\r\n",
    ]
    .into_iter()
    .enumerate()
    {
        let run = format!("sdk-dup-csrf-{i}");
        let (_c, run_id) = login(port, TOKEN, &run).await;
        let body = format!("{{\"run_id\":\"{run_id}\",\"reason\":\"dup-csrf\"}}");
        let resp = raw_http(
            panel,
            format!(
                "POST /api/clients/kick HTTP/1.1\r\nHost: 127.0.0.1:{dport}\r\n\
                 Cookie: {cookie}\r\nOrigin: {origin}\r\n{csrf_headers}\
                 Content-Type: application/json\r\nContent-Length: {}\r\n\
                 Connection: close\r\n\r\n{body}",
                body.len()
            )
            .as_bytes(),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 200"),
            "重复 CSRF 全部为 1 时必须接受（case {i}）：{resp}"
        );
        assert!(registry.client(&run_id).is_none());
    }

    // ⑦ 无请求体且没有 Content-Length 的 POST：
    //    * raw listener（Linux / httpSys 关闭）接受；
    //    * Windows HTTP.sys offload 目前由内核直接回 411（审计 Round 27 已知
    //      限制，应用层拦不到）；至少不能变成 401/403/404/405。
    let resp = raw_http(
        panel,
        format!(
            "POST /api/v2/system/prune?type=offline_proxies HTTP/1.1\r\n\
             Host: 127.0.0.1:{dport}\r\nCookie: {cookie}\r\n\
             Connection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await;
    if cfg!(target_os = "windows") {
        assert!(
            resp.starts_with("HTTP/1.1 411") || resp.starts_with("HTTP/1.1 200"),
            "Windows bodyless POST 应为 HTTP.sys 411（已知）或 200：{resp}"
        );
    } else {
        assert!(
            resp.starts_with("HTTP/1.1 200"),
            "raw 监听下无 Content-Length 的 POST 必须可用：{resp}"
        );
    }
}

/// Round 24 finding #1：面板只监听回环地址时，DNS rebinding（攻击者 Host /
/// Origin 彼此自洽）不得读写无鉴权面板；localhost / 127.0.0.1 / [::1] 仍可用。
#[tokio::test]
async fn dashboard_loopback_rejects_dns_rebinding_host() {
    let dport = free_port();
    let cfg = ServerConfig {
        // 审计复现的配置：bind_addr = 127.0.0.1、开 dashboard_port、无面板凭据。
        bind_addr: "127.0.0.1".into(),
        dashboard_port: Some(dport),
        ..base_cfg()
    };
    let (port, registry) = start_server_with_registry(cfg).await;
    let panel = SocketAddr::from(([127, 0, 0, 1], dport));

    async fn raw_http(addr: SocketAddr, raw: &[u8]) -> String {
        let mut stream = None;
        for _ in 0..50 {
            match TcpStream::connect(addr).await {
                Ok(s) => {
                    stream = Some(s);
                    break;
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
            }
        }
        let mut s = stream.expect("面板端口一直连不上");
        s.write_all(raw).await.expect("写原始请求");
        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut resp))
            .await
            .expect("面板应在 3 秒内回响应")
            .expect("读响应");
        String::from_utf8_lossy(&resp).into_owned()
    }

    let kick = |host: &str, origin: &str, body: &str, csrf: bool| -> Vec<u8> {
        let csrf_line = if csrf { "X-Nfrp-Csrf: 1\r\n" } else { "" };
        format!(
            "POST /api/clients/kick HTTP/1.1\r\nHost: {host}\r\nOrigin: {origin}\r\n\
             {csrf_line}Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    };
    let read = |host: &str, origin: Option<&str>| -> Vec<u8> {
        let origin_line = origin
            .map(|o| format!("Origin: {o}\r\n"))
            .unwrap_or_default();
        format!(
            "GET /api/status HTTP/1.1\r\nHost: {host}\r\n{origin_line}Connection: close\r\n\r\n"
        )
        .into_bytes()
    };

    let (_conn, run_id) = login(port, TOKEN, "rebind-victim").await;
    let body = format!("{{\"run_id\":\"{run_id}\",\"reason\":\"rebind\"}}");
    let evil_host = format!("evil.example:{dport}");
    let evil_origin = format!("http://evil.example:{dport}");
    let local_host = format!("localhost:{dport}");
    let local_origin = format!("http://localhost:{dport}");

    // ① DNS rebinding 读：Host/Origin 都是攻击者域名（旧实现 200 + 状态 JSON）。
    let resp = raw_http(panel, &read(&evil_host, Some(&evil_origin))).await;
    assert!(
        resp.starts_with("HTTP/1.1 403"),
        "rebinding GET /api/status 必须 403：{resp}"
    );
    assert!(
        !resp.contains("\"clients\""),
        "rebinding GET 不得返回状态数据：{resp}"
    );
    // 健康探针也不能绕过 Host 闸门。
    let resp = raw_http(
        panel,
        format!("GET /api/healthz HTTP/1.1\r\nHost: {evil_host}\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )
    .await;
    assert!(
        resp.starts_with("HTTP/1.1 403"),
        "rebinding GET /api/healthz 必须 403：{resp}"
    );

    // ② DNS rebinding 写：旧实现 Host/Origin 自洽 + X-Nfrp-Csrf 即可踢人。
    let resp = raw_http(panel, &kick(&evil_host, &evil_origin, &body, true)).await;
    assert!(
        resp.starts_with("HTTP/1.1 403"),
        "rebinding POST 必须 403：{resp}"
    );
    assert!(
        registry.client(&run_id).is_some(),
        "rebinding POST 不得踢掉在线客户端"
    );

    // ③ 前缀 / 后缀欺骗域名（localhost.evil.example 等）也要拒。
    for host in [
        format!("localhost.evil.example:{dport}"),
        format!("127.0.0.1.evil.example:{dport}"),
        format!("[::1].evil.example:{dport}"),
    ] {
        let resp = raw_http(panel, &read(&host, None)).await;
        // HTTP.sys 的 IPv4 URL 前缀会对 IPv6 字面量 Host（如 `[::1].evil.example`）
        // 直接回 400，而 raw 路径会进 handler 回 403；两者都拒绝，均可接受。
        let rejected = resp.starts_with("HTTP/1.1 403")
            || (cfg!(target_os = "windows") && resp.starts_with("HTTP/1.1 400"));
        assert!(rejected, "伪造 Host {host} 必须 403/400：{resp}");
    }

    // ④ 缺 Host → 400（回环面板不能跳过 Host 校验）。
    let resp = raw_http(
        panel,
        b"GET /api/status HTTP/1.1\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(resp.starts_with("HTTP/1.1 400"), "缺 Host 必须 400：{resp}");

    // ⑤ Host 是 localhost，但 Origin 不同源 → 403。
    let resp = raw_http(panel, &kick(&local_host, &evil_origin, &body, true)).await;
    assert!(
        resp.starts_with("HTTP/1.1 403"),
        "Host 为 localhost 但 Origin 跨站必须 403：{resp}"
    );
    assert!(registry.client(&run_id).is_some());

    // ⑥ 同源 localhost（无鉴权）仍能正常踢人。
    let resp = raw_http(panel, &kick(&local_host, &local_origin, &body, true)).await;
    assert!(
        resp.starts_with("HTTP/1.1 200"),
        "localhost 同源 POST 必须仍可用：{resp}"
    );
    assert!(resp.contains("已踢出"), "{resp}");
    assert!(
        registry.client(&run_id).is_none(),
        "本机同源 POST 必须真正执行"
    );

    // ⑦ Host 为 127.0.0.1 / [::1]（带端口）同样允许，Origin 必须与之同源。
    let (_c4, run_v4) = login(port, TOKEN, "rebind-v4").await;
    let body_v4 = format!("{{\"run_id\":\"{run_v4}\",\"reason\":\"v4\"}}");
    let v4_host = format!("127.0.0.1:{dport}");
    let v4_origin = format!("http://127.0.0.1:{dport}");
    let resp = raw_http(panel, &kick(&v4_host, &v4_origin, &body_v4, true)).await;
    assert!(
        resp.starts_with("HTTP/1.1 200"),
        "127.0.0.1 同源 POST 必须仍可用：{resp}"
    );
    assert!(registry.client(&run_v4).is_none());

    let (_c5, run_v6) = login(port, TOKEN, "rebind-v6").await;
    let body_v6 = format!("{{\"run_id\":\"{run_v6}\",\"reason\":\"v6\"}}");
    let v6_host = format!("[::1]:{dport}");
    let v6_origin = format!("http://[::1]:{dport}");
    let resp = raw_http(panel, &kick(&v6_host, &v6_origin, &body_v6, true)).await;
    if cfg!(target_os = "windows") {
        // Linux raw listener 绑定 127.0.0.1 时仍接受 `Host: [::1]`；Windows
        // HTTP.sys 的 IPv4 前缀会按地址族校验 Host 并回 400。两者都算通过。
        if resp.starts_with("HTTP/1.1 200") {
            assert!(registry.client(&run_v6).is_none());
        } else {
            assert!(resp.starts_with("HTTP/1.1 400"), "v6 Host：{resp}");
        }
    } else {
        assert!(
            resp.starts_with("HTTP/1.1 200"),
            "IPv6 方括号 Host 同源 POST 必须仍可用：{resp}"
        );
        assert!(registry.client(&run_v6).is_none());
    }
}

/// Round 24 finding #1 对照：**显式**把面板绑到非回环地址时不启用 Host 白名单，
/// 反向代理 / 自定义域名（Host 与 Origin 同源）保持原有可用性。
#[tokio::test]
async fn dashboard_explicit_non_loopback_bind_keeps_custom_host_working() {
    use nfrp_common::config::WebServerConfig;

    let dport = free_port();
    let cfg = ServerConfig {
        // 只把面板绑到 0.0.0.0（模拟 `[webServer] addr = "0.0.0.0"`）；
        // 控制面仍由测试监听器绑在 127.0.0.1。
        web_server: WebServerConfig {
            addr: "0.0.0.0".into(),
            port: dport,
            user: "admin".into(),
            password: "s3cret".into(),
            ..Default::default()
        },
        ..base_cfg()
    };
    let (port, registry) = start_server_with_registry(cfg).await;
    let panel = SocketAddr::from(([127, 0, 0, 1], dport));
    let cookie = support::dashboard_login(panel, "admin", "s3cret").await;

    async fn raw_http(addr: SocketAddr, raw: &[u8]) -> String {
        let mut stream = None;
        for _ in 0..50 {
            match TcpStream::connect(addr).await {
                Ok(s) => {
                    stream = Some(s);
                    break;
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
            }
        }
        let mut s = stream.expect("面板端口一直连不上");
        s.write_all(raw).await.expect("写原始请求");
        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut resp))
            .await
            .expect("面板应在 3 秒内回响应")
            .expect("读响应");
        String::from_utf8_lossy(&resp).into_owned()
    }

    // 自定义域名 Host（不是 localhost / 回环 IP）在显式非回环监听下照常工作。
    let host = format!("dash.example.com:{dport}");
    let origin = format!("http://dash.example.com:{dport}");
    let req = format!(
        "GET /api/status HTTP/1.1\r\nHost: {host}\r\nCookie: {cookie}\r\n\
         Connection: close\r\n\r\n"
    );
    let resp = raw_http(panel, req.as_bytes()).await;
    assert!(
        resp.starts_with("HTTP/1.1 200"),
        "显式非回环监听应保留自定义 Host：{resp}"
    );
    assert!(resp.contains("\"clients\""), "{resp}");

    let (_conn, run_id) = login(port, TOKEN, "nonloopback").await;
    let body = format!("{{\"run_id\":\"{run_id}\",\"reason\":\"nonloopback\"}}");
    let req = format!(
        "POST /api/clients/kick HTTP/1.1\r\nHost: {host}\r\nCookie: {cookie}\r\n\
         Origin: {origin}\r\nX-Nfrp-Csrf: 1\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let resp = raw_http(panel, req.as_bytes()).await;
    assert!(
        resp.starts_with("HTTP/1.1 200"),
        "显式非回环监听的同源自定义域名 POST 必须仍可用：{resp}"
    );
    assert!(resp.contains("已踢出"), "{resp}");
    assert!(registry.client(&run_id).is_none());
}

// ---------------------------------------------------------------------------
// v1 线协议（官方默认协议）
// ---------------------------------------------------------------------------
//
// 为什么必须单独测：v1 与 v2 的差别不在"功能"上，而在**每一条字节的排布**上
// —— 有没有魔术字、长度是 8 字节 i64 还是 4 字节 u32、登录之后是 CFB 还是 AEAD。
// 功能测试全绿也证明不了这些：只要两端用的是同一套错误实现，自环测试照样过。
// 所以下面除了自环，还靠 `conn.rs` 里那条"盯着线上字节解密"的测试兜底。

/// 完成一次 frp **v1** 登录并声明 `udp_large`（默认 `privateCaps = true` 的
/// NFRP 客户端在 v1 下协商的就是这个能力位），返回按 66,060 上限工作的控制连接。
async fn login_v1_udp_large(port: u16, user: &str) -> (FrpConn, String) {
    login_v1_udp_large_with(port, user, true).await
}

/// 同 [`login_v1_udp_large`]，但只协商 `udp_large`（UDP 报文仍走 JSON）：
/// 给 SUDP 用例用，`UdpPacket` 内容可直接断言、不受 binary 编码干扰。
async fn login_v1_udp_large_json(port: u16, user: &str) -> (FrpConn, String) {
    login_v1_udp_large_with(port, user, false).await
}

async fn login_v1_udp_large_with(port: u16, user: &str, udp_binary: bool) -> (FrpConn, String) {
    let stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("连接服务端");
    let caps = nfrp_common::frp::msg::NfrpCaps {
        udp_binary,
        udp_large: true,
        ..Default::default()
    };
    let (conn, run_id, negotiated_binary, accepted) = conn::client_handshake(
        Box::pin(stream),
        WireVersion::V1,
        &nfrp_common::security::Credential::Token(TOKEN.to_string()),
        "e2e-client-v1-udp-large",
        user,
        &empty_metas(),
        0,
        caps,
    )
    .await
    .expect("v1 udp_large 登录");
    assert_eq!(
        udp_binary, negotiated_binary,
        "v1 udp_binary 必须按声明回显"
    );
    assert!(
        accepted.udp_large,
        "v1 会话必须回显 udp_large：{accepted:?}"
    );
    assert!(conn.udp_large_cap());
    assert_eq!(
        conn.v1_max_msg_len(),
        v1::LARGE_UDP_MAX_MSG_LENGTH,
        "控制连接必须按协商的 66,060 上限工作"
    );
    (conn, run_id)
}

/// v1 工作连接：`client_work_conn` 的 `udp_large` 版本。
///
/// 默认 10,240 上限的 [`serve_work_conn_with`] 读不了 60 KB 名字的
/// `StartWorkConn`，所以长名用例必须显式传会话协商值。
async fn serve_work_conn_v1_large(
    port: u16,
    run_id: &str,
    local: SocketAddr,
) -> anyhow::Result<()> {
    let stream = TcpStream::connect(("127.0.0.1", port)).await?;
    let ts = util::now_unix_secs() as i64;
    let (mut work, leftover, _start) = conn::client_work_conn_with(
        Box::pin(stream),
        WireVersion::V1,
        run_id,
        &nfrp_common::security::Credential::Token(TOKEN.to_string()),
        ts,
        None,
        v1::LARGE_UDP_MAX_MSG_LENGTH,
    )
    .await?;
    let mut dst = TcpStream::connect(local).await?;
    if !leftover.is_empty() {
        dst.write_all(&leftover).await?;
    }
    util::relay_between(&mut work, &mut dst).await?;
    Ok(())
}

/// 同 [`spawn_provider_with`]，但工作连接按 v1 `udp_large` 上限握手。
fn spawn_provider_v1_large(mut conn: FrpConn, port: u16, run_id: String, local: SocketAddr) {
    tokio::spawn(async move {
        while let Ok(Some(msg)) = conn.recv_msg().await {
            if matches!(msg, FrpMessage::ReqWorkConn) {
                let run = run_id.clone();
                tokio::spawn(async move {
                    if let Err(e) = serve_work_conn_v1_large(port, &run, local).await {
                        eprintln!("v1 udp_large 工作连接出错：{e:#}");
                    }
                });
            }
        }
    });
}

/// v1 `udp_large` 的 SUDP provider 工作连接：等 `StartWorkConn` 后按
/// `UdpPacket` 帧回 `echo:`（同 [`serve_sudp_work_conn`]，但握手按 66,060）。
async fn serve_sudp_work_conn_v1_large(port: u16, run_id: &str) -> anyhow::Result<()> {
    let stream = TcpStream::connect(("127.0.0.1", port)).await?;
    let ts = util::now_unix_secs() as i64;
    let (stream, leftover, start) = conn::client_work_conn_with(
        Box::pin(stream),
        WireVersion::V1,
        run_id,
        &nfrp_common::security::Credential::Token(TOKEN.to_string()),
        ts,
        None,
        v1::LARGE_UDP_MAX_MSG_LENGTH,
    )
    .await?;
    assert!(
        start.proxy_name.len() > 10_000,
        "长名 SUDP 的 StartWorkConn 应带 11 KB+ 的线上全名，实际 {} 字节",
        start.proxy_name.len()
    );
    let mut work = FrpConn::new(stream, WireVersion::V1);
    // StartWorkConn 之后紧跟着 visitor 的第一帧：leftover 不能丢。
    work.push_leftover(leftover, false);
    work.set_udp_codec(false);
    while let Ok(Some(msg)) = work.recv_msg().await {
        let FrpMessage::UdpPacket(pkt) = msg else {
            continue;
        };
        let Some(src) = pkt.remote_addr.as_ref().and_then(|a| a.to_socket()) else {
            continue;
        };
        let reply = format!("echo:{}", String::from_utf8_lossy(pkt.payload()));
        if work
            .send_msg(&FrpMessage::UdpPacket(UdpPacket::new(
                reply.as_bytes(),
                &src,
            )))
            .await
            .is_err()
        {
            break;
        }
    }
    Ok(())
}

/// 同 [`spawn_provider_v1_large`]，但工作连接走 SUDP 的 `UdpPacket` 帧应答。
fn spawn_sudp_provider_v1_large(mut conn: FrpConn, port: u16, run_id: String) {
    tokio::spawn(async move {
        while let Ok(Some(msg)) = conn.recv_msg().await {
            if matches!(msg, FrpMessage::ReqWorkConn) {
                let run = run_id.clone();
                tokio::spawn(async move {
                    if let Err(e) = serve_sudp_work_conn_v1_large(port, &run).await {
                        eprintln!("v1 udp_large SUDP 工作连接出错：{e:#}");
                    }
                });
            }
        }
    });
}

/// v1 上跑完整的 tcp 隧道：登录 -> 注册 -> 工作连接 -> 数据往返。
#[tokio::test]
async fn tcp_proxy_roundtrip_over_wire_v1() {
    let port = start_server(base_cfg()).await;
    let local = echo_service().await;

    let (mut conn, run_id) = login_with(port, TOKEN, "alice", WireVersion::V1).await;
    assert_eq!(conn.version(), WireVersion::V1);
    assert!(conn.is_encrypted(), "v1 登录后控制通道必须已加密");

    let remote_port = free_port();
    let resp = register_proxy(
        &mut conn,
        NewProxy {
            proxy_name: "ssh".into(),
            proxy_type: "tcp".into(),
            remote_port,
            ..Default::default()
        },
    )
    .await;
    assert!(resp.error.is_empty(), "代理注册失败：{}", resp.error);
    assert_eq!(resp.proxy_name, "alice.ssh");

    spawn_provider_with(conn, port, run_id, local, WireVersion::V1);

    let echoed = roundtrip(SocketAddr::from(([127, 0, 0, 1], remote_port)), b"hello-v1").await;
    assert_eq!(echoed, b"hello-v1", "v1 上数据必须原样往返");
}

/// 同一个端口上 v1 与 v2 客户端必须能**共存**。
///
/// 官方 frps 就是靠魔术字自动分流（`wire.CheckMagic`），nfrp-server 同理。
/// 这条测试的价值：证明"接到一个 frp 服务端上，不用问它支持哪一版"。
#[tokio::test]
async fn wire_v1_and_v2_coexist_on_one_port() {
    let port = start_server(base_cfg()).await;
    let local_v1 = tagged_echo_service("v1").await;
    let local_v2 = tagged_echo_service("v2").await;

    // 两条控制连接同时挂在一个端口上，各用一套协议
    let (mut c1, run1) = login_with(port, TOKEN, "one", WireVersion::V1).await;
    let (mut c2, run2) = login_with(port, TOKEN, "two", WireVersion::V2).await;

    let port1 = free_port();
    let resp1 = register_proxy(
        &mut c1,
        NewProxy {
            proxy_name: "p1".into(),
            proxy_type: "tcp".into(),
            remote_port: port1,
            ..Default::default()
        },
    )
    .await;
    assert!(resp1.error.is_empty(), "v1 注册失败：{}", resp1.error);

    let port2 = free_port();
    let resp2 = register_proxy(
        &mut c2,
        NewProxy {
            proxy_name: "p2".into(),
            proxy_type: "tcp".into(),
            remote_port: port2,
            ..Default::default()
        },
    )
    .await;
    assert!(resp2.error.is_empty(), "v2 注册失败：{}", resp2.error);

    spawn_provider_with(c1, port, run1, local_v1, WireVersion::V1);
    spawn_provider_with(c2, port, run2, local_v2, WireVersion::V2);

    // 后端会把 tag 前缀回显出来，所以看回包就能知道**这条链路走到了哪个后端**
    assert_eq!(
        roundtrip(SocketAddr::from(([127, 0, 0, 1], port1)), b"ping").await,
        b"v1:ping",
        "v1 通道应连到 v1 后端"
    );
    assert_eq!(
        roundtrip(SocketAddr::from(([127, 0, 0, 1], port2)), b"ping").await,
        b"v2:ping",
        "v2 通道应连到 v2 后端"
    );
}

/// Round 21 wire-v2：v1 工作连接握手必须继承协商出的 `udp_large` 上限。
///
/// 60 KB 的代理名在控制连接上可以注册成功（协商后上限 66,060），但工作连接是
/// 新建的 `FrpConn`：旧实现用默认 10,240 去读 `StartWorkConn`，客户端报
/// `frp v1 消息长度 ... 超过上限 10240`，隧道一条流量都过不去。这里真起服务端，
/// 用 60 KB 名字走完 登录 → 注册 → 工作连接 → 数据往返。
#[tokio::test]
async fn v1_udp_large_60kb_proxy_name_work_handshake_roundtrip() {
    let port = start_server(base_cfg()).await;
    let local = echo_service().await;
    let long_name = format!("alice.{}", "x".repeat(60_000));
    let remote_port = free_port();

    let (mut ctrl, run_id) = login_v1_udp_large(port, "alice").await;
    let resp = tokio::time::timeout(
        Duration::from_secs(10),
        register_proxy(
            &mut ctrl,
            NewProxy {
                proxy_name: long_name.clone(),
                proxy_type: "tcp".into(),
                remote_port,
                ..Default::default()
            },
        ),
    )
    .await
    .expect("v1 60 KB 名字注册超时");
    assert!(
        resp.error.is_empty(),
        "60 KB 名字应能在 v1 udp_large 下注册：{}",
        resp.error
    );
    assert_eq!(resp.proxy_name, long_name, "回执应保留 60 KB 线上全名");

    spawn_provider_v1_large(ctrl, port, run_id, local);

    let echoed = tokio::time::timeout(
        Duration::from_secs(10),
        roundtrip(
            SocketAddr::from(([127, 0, 0, 1], remote_port)),
            b"hello-v1-long",
        ),
    )
    .await
    .expect("v1 60 KB 名字工作连接数据往返超时");
    assert_eq!(
        echoed, b"hello-v1-long",
        "v1 udp_large 长名代理必须能转发数据（工作连接握手不能仍按 10,240 读）"
    );
}

/// Round 21 wire-v2：v1 visitor 握手（含服务端首条 `NewVisitorConn` 解析）
/// 必须继承协商出的 `udp_large` 上限。
///
/// 60 KB 的 `proxy_name` 会让 `NewVisitorConn` 与 `NewVisitorConnResp` 都超过
/// 默认 10,240；`udp_large` 在控制会话上协商，服务端要在解析 visitor 首条消息
/// 之前按 `run_id` 查到它，客户端也要用同一上限收发握手消息。
#[tokio::test]
async fn v1_udp_large_60kb_proxy_name_visitor_handshake_roundtrip() {
    let port = start_server(base_cfg()).await;
    let local = echo_service().await;
    let long_name = format!("alice.{}", "y".repeat(60_000));
    let secret = "long-name-secret";

    let (mut provider, provider_run) = login_v1_udp_large(port, "alice").await;
    let resp = tokio::time::timeout(
        Duration::from_secs(10),
        register_proxy(
            &mut provider,
            NewProxy {
                proxy_name: long_name.clone(),
                proxy_type: "stcp".into(),
                sk: secret.into(),
                allow_users: vec!["guest".into()],
                ..Default::default()
            },
        ),
    )
    .await
    .expect("v1 60 KB 名字 stcp 注册超时");
    assert!(
        resp.error.is_empty(),
        "60 KB 名字的 stcp 代理应能在 v1 udp_large 下注册：{}",
        resp.error
    );
    assert_eq!(resp.proxy_name, long_name);
    spawn_provider_v1_large(provider, port, provider_run, local);

    let (mut visitor_ctrl, visitor_run) = login_v1_udp_large(port, "guest").await;
    tokio::spawn(async move { while visitor_ctrl.recv_msg().await.ok().flatten().is_some() {} });

    let stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let (mut tunnel, leftover) = tokio::time::timeout(
        Duration::from_secs(10),
        conn::client_visitor_conn_with_transport(
            Box::pin(stream),
            WireVersion::V1,
            &visitor_run,
            &long_name,
            secret,
            false,
            false,
            v1::LARGE_UDP_MAX_MSG_LENGTH,
        ),
    )
    .await
    .expect("v1 60 KB 名字 visitor 握手超时")
    .expect("v1 udp_large 下 60 KB 名字 visitor 应接入成功");
    assert!(leftover.is_empty());
    tunnel.write_all(b"visitor-v1-long").await.unwrap();
    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(Duration::from_secs(10), tunnel.read(&mut buf))
        .await
        .expect("v1 visitor 长名数据读回超时")
        .expect("读回显");
    assert_eq!(
        &buf[..n],
        b"visitor-v1-long",
        "v1 udp_large 长名 visitor 必须能转发数据"
    );
}

/// 反向对照：控制会话**没有**协商 `udp_large` 时，服务端解析 v1 visitor 首条
/// 消息仍必须按默认 10,240 拒绝 60 KB 名字，不能"见到大消息就放行"。
#[tokio::test]
async fn v1_visitor_60kb_name_still_requires_negotiated_udp_large() {
    let port = start_server(base_cfg()).await;
    let long_name = format!("alice.{}", "z".repeat(60_000));

    // 普通 v1 登录（没有 udp_large），控制会话上限是 10,240。
    let (_ctrl, visitor_run) = login_with(port, TOKEN, "guest", WireVersion::V1).await;
    let stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let result = tokio::time::timeout(
        Duration::from_secs(10),
        conn::client_visitor_conn_with_transport(
            Box::pin(stream),
            WireVersion::V1,
            &visitor_run,
            &long_name,
            "any-secret",
            false,
            false,
            // 客户端按 66,060 发，让消息真的到达服务端解析；服务端应因会话
            // 未协商 `udp_large` 而按 10,240 拒绝。
            v1::LARGE_UDP_MAX_MSG_LENGTH,
        ),
    )
    .await
    .expect("未协商 udp_large 时服务端应很快拒绝 60 KB visitor，而不是挂住");
    assert!(
        result.is_err(),
        "控制会话未协商 udp_large 时，60 KB 的 NewVisitorConn 必须被拒"
    );
}

/// Round 21 x08：v1 `udp_large` 的 **SUDP** visitor 链路也必须按协商上限
/// 完成 `NewVisitorConn` / `NewVisitorConnResp` 握手并真正转发 `UdpPacket`。
///
/// 11 KB+ 的代理名越过默认 10,240：控制会话协商了 `udp_large`，服务端解析
/// visitor 首条消息前按 `run_id` 查到 66,060，provider 工作连接也按同一上限
/// 读取长名 `StartWorkConn`。这是 x08 指出的「只测 stcp 不测 SUDP」补口。
#[tokio::test]
async fn v1_udp_large_11kb_proxy_name_sudp_visitor_handshake_relays_frames() {
    let port = start_server(base_cfg()).await;
    let long_name = format!("alice.sudp-{}", "s".repeat(11_000));
    let secret = "long-sudp-secret";

    let (mut provider, provider_run) = login_v1_udp_large_json(port, "alice").await;
    let resp = tokio::time::timeout(
        Duration::from_secs(10),
        register_proxy(
            &mut provider,
            NewProxy {
                proxy_name: long_name.clone(),
                proxy_type: "sudp".into(),
                sk: secret.into(),
                allow_users: vec!["guest".into()],
                ..Default::default()
            },
        ),
    )
    .await
    .expect("v1 11 KB 名字 sudp 注册超时");
    assert!(
        resp.error.is_empty(),
        "11 KB 名字的 sudp 代理应能在 v1 udp_large 下注册：{}",
        resp.error
    );
    assert_eq!(resp.proxy_name, long_name);
    spawn_sudp_provider_v1_large(provider, port, provider_run);

    let (mut visitor_ctrl, visitor_run) = login_v1_udp_large_json(port, "guest").await;
    tokio::spawn(async move { while visitor_ctrl.recv_msg().await.ok().flatten().is_some() {} });

    let stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let (tunnel, leftover) = tokio::time::timeout(
        Duration::from_secs(10),
        conn::client_visitor_conn_with_transport(
            Box::pin(stream),
            WireVersion::V1,
            &visitor_run,
            &long_name,
            secret,
            false,
            false,
            v1::LARGE_UDP_MAX_MSG_LENGTH,
        ),
    )
    .await
    .expect("v1 11 KB 名字 SUDP visitor 握手超时")
    .expect("v1 udp_large 下 11 KB 名字 SUDP visitor 应接入成功");
    assert!(leftover.is_empty());

    let mut v = FrpConn::new(tunnel, WireVersion::V1);
    // 本用例只协商 udp_large，不协商 udp_binary：UdpPacket 仍走 JSON。
    v.set_udp_codec(false);
    let peer: SocketAddr = "10.9.9.9:4321".parse().unwrap();
    v.send_msg(&FrpMessage::UdpPacket(UdpPacket::new(
        b"hello-long-sudp",
        &peer,
    )))
    .await
    .expect("发送 UdpPacket");

    let reply = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match v.recv_msg().await {
                Ok(Some(FrpMessage::UdpPacket(pkt))) => break pkt,
                Ok(Some(_)) => continue,
                other => panic!("SUDP 读帧失败：{other:?}"),
            }
        }
    })
    .await
    .expect("SUDP 回包超时：服务端没有把长名 visitor 的帧搬到 provider");

    assert_eq!(reply.payload(), &b"echo:hello-long-sudp"[..]);
    assert_eq!(
        reply.remote_addr.as_ref().and_then(|a| a.to_socket()),
        Some(peer),
        "回包必须带回访客地址"
    );
}

// ===========================================================================
// v0.5.6 回归（审计总报告 L7）：A-1 工作连接凭证 —— 之前**零 e2e 测试**
//
// 第四轮最高危的修复（工作连接必须带凭证，否则任何人拿到明文下发的
// run_id 就能往受害者的空闲连接池里灌自己的连接 ⇒ 完整 MITM）
// 在 `e2e.rs` 里**一次都没被测过**。而它有两条分支：
//
//   * 客户端**声明**了 `workConnCred` 能力（FrpX ≥0.5.5）⇒ 必须带凭证，空也拒；
//   * 客户端**没声明**（官方 frpc）⇒ 退回"源 IP 与控制连接一致"，以保互通。
//
// 第二条是**兼容回退**、也是整条防线上最弱的一环 —— 它必须被显式锁住，
// 否则某次重构把它放松成"无条件放行"不会有任何测试报警。
// ===========================================================================

/// 手工发一条指定 `privilege_key` 的工作连接，判断服务端**接受还是拒绝**。
///
/// ★ 判据为什么不是"有没有回 `StartWorkConn`"（这是读 `handle_work` 得出的）：
///
/// | 服务端行为 | 连接状态 |
/// |---|---|
/// | 凭证通过 ⇒ 进**空闲池**等待配对 | **保持打开**，且**不回**任何消息 |
/// | 凭证被拒 ⇒ `bail!` | **被关闭** |
///
/// 所以"接受"表现为 `recv_msg()` 一直挂着（直到超时）；
/// "拒绝"表现为 `recv_msg()` 立刻返回 `None`（或一条带 error 的 StartWorkConn）。
///
/// 返回 `Ok(())` = 被接受；`Err(原因)` = 被拒。
///
/// ★ 为什么不用 `conn::client_work_conn`：它内部**自己**按 token 算
/// `auth_key`，没法构造"伪造凭证"的场景。测试要的恰恰是伪造。
async fn try_work_conn(
    port: u16,
    run_id: &str,
    privilege_key: &str,
    ts: i64,
) -> Result<(), String> {
    let stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .map_err(|e| e.to_string())?;
    // 局部变量叫 `wc` 而不是 `conn` —— 本文件顶部 `use ... conn::{self, FrpConn}`，
    // 同名会遮蔽那个模块（别处还要用 `conn::client_handshake`）。
    // ★ 线协议必须与**控制连接**一致（都走 V2），否则会被服务端的
    //   "work connection wire protocol mismatch" 检查拒掉 ——
    //   那是另一个测试（work_conn_wire_protocol_mismatch_is_rejected）覆盖的事。
    let mut wc = FrpConn::new(Box::pin(stream), WireVersion::V2);
    wc.write_magic().await.map_err(|e| e.to_string())?;
    wc.send_msg(&FrpMessage::NewWorkConn(NewWorkConn {
        run_id: run_id.to_string(),
        privilege_key: privilege_key.to_string(),
        timestamp: ts,
        // 这条测试走的是标准 frp 路径（没协商 NLink），令牌留空即可。
        #[cfg(feature = "nlink")]
        nlink: Default::default(),
    }))
    .await
    .map_err(|e| e.to_string())?;

    // 给它 300ms：被拒是**立刻**关连接，被接受则一直安静挂着。
    // （300ms 远小于任何合法路径的延迟，也不会让测试变慢。）
    match tokio::time::timeout(std::time::Duration::from_millis(300), wc.recv_msg()).await {
        // 超时 ⇒ 服务端收下了、进空闲池等配对 ⇒ **接受**
        Err(_elapsed) => Ok(()),
        Ok(Ok(Some(FrpMessage::StartWorkConn(s)))) => {
            if s.error.is_empty() {
                Ok(()) // 立刻配对上用户了 —— 也是接受
            } else {
                Err(s.error)
            }
        }
        // 连接被关 ⇒ **拒绝**
        Ok(Ok(None)) => Err("服务端关闭了工作连接（被拒）".into()),
        Ok(Ok(Some(other))) => Err(format!("收到意外消息 {}", other.name())),
        Ok(Err(e)) => Err(e.to_string()),
    }
}

/// Round 10：用**裸字节**向主端口发一条 `NewWorkConn`（不经过客户端库），
/// 解析服务端回的第一条消息，要求是 `StartWorkConn` 并返回其中的 `error`。
///
/// `wire` 决定编码：v1 = `'w' + i64-be(len) + JSON`，回包 `'s' + len + JSON`；
/// v2 = 魔术字 + 8 字节帧头（`FRAME_MESSAGE`）的 type_id + JSON，回包同样
/// 是 `FRAME_MESSAGE` / `TYPE_START_WORK_CONN`（8）帧。
async fn raw_work_conn_error(port: u16, wire: WireVersion, run_id: &str) -> Result<String, String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut s = TcpStream::connect(("127.0.0.1", port))
        .await
        .map_err(|e| e.to_string())?;
    let body = serde_json::json!({ "run_id": run_id }).to_string();
    let mut req = Vec::new();
    match wire {
        WireVersion::V1 => {
            req.push(b'w');
            req.extend_from_slice(&(body.len() as i64).to_be_bytes());
            req.extend_from_slice(body.as_bytes());
        }
        WireVersion::V2 => {
            req.extend_from_slice(nfrp_common::frp::wire::MAGIC_V2);
            let mut payload = Vec::new();
            payload.extend_from_slice(&nfrp_common::frp::msg::TYPE_NEW_WORK_CONN.to_be_bytes());
            payload.extend_from_slice(body.as_bytes());
            req.extend_from_slice(&nfrp_common::frp::wire::encode_frame(
                nfrp_common::frp::wire::FRAME_MESSAGE,
                &payload,
            ));
        }
    }
    s.write_all(&req).await.map_err(|e| e.to_string())?;
    s.flush().await.map_err(|e| e.to_string())?;

    async fn read_exact_timeout(s: &mut TcpStream, buf: &mut [u8]) -> Result<(), String> {
        tokio::time::timeout(Duration::from_secs(3), s.read_exact(buf))
            .await
            .map_err(|_| "等待 StartWorkConn 回包超时".to_string())?
            .map_err(|e| e.to_string())?;
        Ok(())
    }
    match wire {
        WireVersion::V1 => {
            let mut kind = [0u8; 1];
            read_exact_timeout(&mut s, &mut kind).await?;
            if kind[0] != b's' {
                return Err(format!(
                    "期望 StartWorkConn 类型字节 's'，收到 0x{:02x}",
                    kind[0]
                ));
            }
            let mut len = [0u8; 8];
            read_exact_timeout(&mut s, &mut len).await?;
            let n = i64::from_be_bytes(len);
            if !(0..=64 * 1024).contains(&n) {
                return Err(format!("StartWorkConn 长度不合法：{n}"));
            }
            let mut buf = vec![0u8; n as usize];
            read_exact_timeout(&mut s, &mut buf).await?;
            let v: serde_json::Value = serde_json::from_slice(&buf).map_err(|e| e.to_string())?;
            Ok(v.get("error")
                .and_then(|e| e.as_str())
                .unwrap_or("")
                .to_string())
        }
        WireVersion::V2 => {
            let mut head = [0u8; 8];
            read_exact_timeout(&mut s, &mut head).await?;
            let frame_type = u16::from_be_bytes([head[0], head[1]]);
            if frame_type != nfrp_common::frp::wire::FRAME_MESSAGE {
                return Err(format!("期望 FRAME_MESSAGE 帧，收到帧类型 {frame_type}"));
            }
            let n = u32::from_be_bytes([head[4], head[5], head[6], head[7]]) as usize;
            if n > 64 * 1024 {
                return Err(format!("StartWorkConn 帧过长：{n}"));
            }
            let mut payload = vec![0u8; n];
            read_exact_timeout(&mut s, &mut payload).await?;
            if payload.len() < 2 {
                return Err("StartWorkConn 帧负载过短".into());
            }
            let type_id = u16::from_be_bytes([payload[0], payload[1]]);
            if type_id != nfrp_common::frp::msg::TYPE_START_WORK_CONN {
                return Err(format!("期望 StartWorkConn(8)，收到 type_id {type_id}"));
            }
            let v: serde_json::Value =
                serde_json::from_slice(&payload[2..]).map_err(|e| e.to_string())?;
            Ok(v.get("error")
                .and_then(|e| e.as_str())
                .unwrap_or("")
                .to_string())
        }
    }
}

/// Round 10：被拒的工作连接必须**先回 `StartWorkConn{error}` 再关** —— 裸
/// v1 / v2 都测。旧实现只发 0 字节然后 EOF，官方 frpc 只能打一句笼统的
/// "握手前断开"，分不清 run_id / 凭证 / 插件哪一步拒的。
#[tokio::test]
async fn rejected_work_conn_gets_start_work_conn_error_v1_and_v2() {
    let mut cfg = base_cfg();
    cfg.token = TOKEN.to_string();
    let (port, _registry) = start_server_with_registry(cfg).await;

    for wire in [WireVersion::V1, WireVersion::V2] {
        let err = raw_work_conn_error(port, wire, "no-such-run-r10")
            .await
            .unwrap_or_else(|e| panic!("{wire:?}: 没读到 StartWorkConn 错误帧：{e}"));
        assert!(
            !err.is_empty(),
            "{wire:?}: StartWorkConn.error 不能为空（旧实现是裸 EOF）"
        );
        assert!(
            err.contains("no-such-run-r10"),
            "{wire:?}: detailedErrorsToClient 默认 true，应回完整原因：{err:?}"
        );
    }
}

/// Round 10：`detailedErrorsToClient = false` 时，错误帧只回官方摘要
/// `invalid NewWorkConn`，不把内部 run_id 等细节回给对端。
#[tokio::test]
async fn rejected_work_conn_error_is_redacted_when_detailed_errors_disabled() {
    let mut cfg = base_cfg();
    cfg.token = TOKEN.to_string();
    cfg.detailed_errors_to_client = false;
    let (port, _registry) = start_server_with_registry(cfg).await;

    for wire in [WireVersion::V1, WireVersion::V2] {
        let err = raw_work_conn_error(port, wire, "secret-run-id")
            .await
            .unwrap_or_else(|e| panic!("{wire:?}: 没读到 StartWorkConn 错误帧：{e}"));
        assert_eq!(
            err, "invalid NewWorkConn",
            "{wire:?}: detailedErrorsToClient=false 时只应回官方摘要"
        );
    }
}

/// ★ A-1 正向：**带正确凭证的工作连接必须被接受**（别修得过头 —— 这条
/// 同时是"官方互通没被破坏"的单元级护栏）。
#[tokio::test]
async fn work_conn_with_valid_credential_is_accepted() {
    let mut cfg = base_cfg();
    cfg.token = TOKEN.to_string();
    let (port, _registry) = start_server_with_registry(cfg).await;

    let (mut ctrl, run_id) = login(port, TOKEN, "cred-user").await;
    let remote = free_port();
    let resp = register_proxy(
        &mut ctrl,
        NewProxy {
            proxy_name: "cred-user.ok".into(),
            proxy_type: "tcp".into(),
            remote_port: remote,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(resp.error, "", "注册应成功");

    let ts = util::now_unix_secs() as i64;
    let key = nfrp_common::frp::msg::auth_key(TOKEN, ts);
    let r = try_work_conn(port, &run_id, &key, ts).await;
    assert!(
        r.is_ok(),
        "带正确凭证的工作连接必须被接受（进空闲池）：{r:?}"
    );
}

/// ★★ A-1 核心：**声明了能力位的会话，空凭证必须被拒**。
///
/// 攻击场景：攻击者嗅探到明文 `Login`（含 `run_id`），自己开一条工作连接
/// 灌进受害者的空闲池 ⇒ 之后所有用户流量都从攻击者那里过（完整 MITM）。
#[tokio::test]
async fn work_conn_without_credential_is_rejected() {
    let mut cfg = base_cfg();
    cfg.token = TOKEN.to_string();
    let (port, _registry) = start_server_with_registry(cfg).await;

    // ★ 关键：这个客户端**声明了** workConnCred 能力（等价于 FrpX ≥0.5.5），
    //   所以空凭证必须被拒。若用 `login()`（不声明），服务端会退回源 IP 校验，
    //   而本测试里攻击者与受害者都是 127.0.0.1 ⇒ 那条回退会放行。
    let (mut ctrl, run_id) = login_declaring_work_conn_cred(port, TOKEN, "victim").await;
    let remote = free_port();
    let resp = register_proxy(
        &mut ctrl,
        NewProxy {
            proxy_name: "victim.web".into(),
            proxy_type: "tcp".into(),
            remote_port: remote,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(resp.error, "", "注册应成功");

    // 攻击者：知道 run_id，但**不带凭证**
    let ts = util::now_unix_secs() as i64;
    let r = try_work_conn(port, &run_id, "", ts).await;
    assert!(
        r.is_err(),
        "声明了 workConnCred 的会话，空凭证的工作连接必须被拒（A-1）：{r:?}"
    );
    let msg = r.unwrap_err();
    // ★ 服务端拒绝走的是 `bail!` 路径 ⇒ 直接**关连接**，不一定回一条带原因的
    //   `StartWorkConn`。所以这里只断言"被拒"这个事实，**不**断言错误文案 ——
    //   文案属于服务端日志的职责（见 M14：那里已经保证只写日志、不回显细节）。
    assert!(
        !msg.is_empty(),
        "拒绝必须可被调用方观测到（当前表现为连接被关闭）：{msg}"
    );
}

/// ★ A-1 另一条：**伪造的 `privilege_key`** 同样必须被拒。
///
/// 审计报告实测过四种形态（空 / 错误 / 垃圾 / `ts=-1`）在修复前**全部被接受**。
#[tokio::test]
async fn work_conn_with_forged_credential_is_rejected() {
    let mut cfg = base_cfg();
    cfg.token = TOKEN.to_string();
    let (port, _registry) = start_server_with_registry(cfg).await;

    // 同上：必须声明能力位，才走"强制凭证"分支
    let (mut ctrl, run_id) = login_declaring_work_conn_cred(port, TOKEN, "victim2").await;
    let remote = free_port();
    let resp = register_proxy(
        &mut ctrl,
        NewProxy {
            proxy_name: "victim2.web".into(),
            proxy_type: "tcp".into(),
            remote_port: remote,
            ..Default::default()
        },
    )
    .await;
    assert_eq!(resp.error, "", "注册应成功");

    let ts = util::now_unix_secs() as i64;
    let forged = [
        "0".to_string(),
        "deadbeef".to_string(),
        // 正确的算法、错误的 token
        nfrp_common::frp::msg::auth_key("wrong-token", ts),
        // 正确的 token、错误的 timestamp ⇒ 派生出的 key 也不同
        nfrp_common::frp::msg::auth_key(TOKEN, ts - 3600),
    ];
    for bad in forged {
        let r = try_work_conn(port, &run_id, &bad, ts).await;
        assert!(r.is_err(), "伪造凭证 {bad:?} 必须被拒（A-1）：{r:?}");
    }
}

// ===========================================================================
// v0.5.6 回归（审计总报告 M3）：登录时间戳新鲜性 —— **调用点**覆盖
//
// `security.rs` 里的单测只覆盖了 `check_timestamp()` 这个函数本身；
// 若 `conn.rs` 里那处调用被删掉，那个单测**仍然全绿**。
// 真正挡住"重放一条旧 Login 报文"的，是那处调用 —— 所以必须在这里锁住。
// ===========================================================================

/// 手工发一条带指定 `timestamp` 的登录，返回服务端的回执。
async fn login_with_raw_ts(port: u16, token: &str, ts: i64) -> Result<String, String> {
    let stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .map_err(|e| e.to_string())?;
    let mut lc = FrpConn::new(Box::pin(stream), WireVersion::V2);
    lc.write_magic().await.map_err(|e| e.to_string())?;
    // Round 8：v2 控制连接必须先走 ClientHello / ServerHello 协商，服务端才会
    // 接受 Login（否则回 `missing v2 crypto negotiation`）。这里只为拿 LoginResp
    // 做时间戳断言，不继续升级到 AEAD 帧流。
    let hello = nfrp_common::frp::wire::new_client_hello("tcp", false, false);
    let hello_payload = serde_json::to_vec(&hello).map_err(|e| e.to_string())?;
    lc.write_frame(nfrp_common::frp::wire::FRAME_CLIENT_HELLO, &hello_payload)
        .await
        .map_err(|e| e.to_string())?;
    lc.send_msg(&FrpMessage::Login(nfrp_common::frp::msg::Login {
        version: "0.71.0".into(),
        hostname: "e2e".into(),
        os: "test".into(),
        arch: "test".into(),
        user: "ts-user".into(),
        privilege_key: nfrp_common::frp::msg::auth_key(token, ts),
        timestamp: ts,
        client_id: "e2e-ts".into(),
        ..Default::default()
    }))
    .await
    .map_err(|e| e.to_string())?;

    let (ft, sh_payload) = lc
        .read_frame()
        .await
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "服务端在 ServerHello 之前断开".to_string())?;
    if ft != nfrp_common::frp::wire::FRAME_SERVER_HELLO {
        return Err(format!("期望 ServerHello 帧，实际帧类型 {ft}"));
    }
    let server_hello: nfrp_common::frp::wire::ServerHello =
        serde_json::from_slice(&sh_payload).map_err(|e| e.to_string())?;
    if !server_hello.error.is_empty() {
        return Err(format!("ServerHello 返回错误: {}", server_hello.error));
    }
    nfrp_common::frp::wire::validate_server_hello(&hello, &server_hello)
        .map_err(|e| e.to_string())?;

    match lc.recv_msg().await {
        Ok(Some(FrpMessage::LoginResp(r))) => {
            if r.error.is_empty() {
                Ok(r.run_id)
            } else {
                Err(r.error)
            }
        }
        Ok(Some(other)) => Err(format!("期望 LoginResp，收到 {}", other.name())),
        Ok(None) => Err("服务端在 LoginResp 之前断开".into()),
        Err(e) => Err(e.to_string()),
    }
}

/// ★★ M3 核心：**一小时前抓到的登录报文必须被拒**（即使凭证完全正确）。
///
/// 这就是审计报告描述的重放场景：`Login` 在加密建立**之前**明文发送，
/// 嗅探到它就能原样重放。修复前服务端只重算 `md5(token+ts)` 比对、
/// **不做任何时间校验** ⇒ 无限期可重放。
#[tokio::test]
async fn login_with_stale_timestamp_is_rejected() {
    let mut cfg = base_cfg();
    cfg.token = TOKEN.to_string();
    let (port, _registry) = start_server_with_registry(cfg).await;

    let now = util::now_unix_secs() as i64;

    // 前置：当前时间的登录必须成功（证明凭证与配置都没问题）
    login_with_raw_ts(port, TOKEN, now)
        .await
        .expect("当前时间戳的登录应当成功");

    // ★ 一小时前的报文：凭证**完全正确**，只是时间过期 ⇒ 必须被拒
    let e = login_with_raw_ts(port, TOKEN, now - 3600)
        .await
        .expect_err("一小时前的登录报文必须被时间窗口拦下（M3）");
    assert!(!e.is_empty(), "拒绝必须可观测；实际错误：{e}");

    // 未来时间同样不行
    login_with_raw_ts(port, TOKEN, now + 3600)
        .await
        .expect_err("未来一小时的时间戳同样必须被拒");

    // 极端值（审计报告实测过这些在修复前**能登录成功**）
    for bad in [0i64, -1, i64::MAX, i64::MIN] {
        assert!(
            login_with_raw_ts(port, TOKEN, bad).await.is_err(),
            "ts={bad} 必须被时间窗口拒绝（M3）"
        );
    }
}

/// 反向保护：**窗口内**的时间戳必须照常能登录（别修得过头）。
#[tokio::test]
async fn login_within_clock_skew_is_accepted() {
    let mut cfg = base_cfg();
    cfg.token = TOKEN.to_string();
    let (port, _registry) = start_server_with_registry(cfg).await;

    let now = util::now_unix_secs() as i64;
    for ok in [now, now - 60, now + 60, now - 299, now + 299] {
        login_with_raw_ts(port, TOKEN, ok)
            .await
            .unwrap_or_else(|e| panic!("窗口内 ts={ok} 不该被拒：{e}"));
    }
}

/// 工作连接跟控制连接**协议不一致**时必须被拒。
///
/// 与官方 frps 的 `work connection wire protocol mismatch` 对齐。
/// 不挡的话，后面的 `StartWorkConn` 会用错误的容器发出去，
/// 对端只会看到一句难懂的解析错误，回头看日志根本不知道哪里配错了。
#[tokio::test]
async fn work_conn_wire_protocol_mismatch_is_rejected() {
    let port = start_server(base_cfg()).await;

    // 控制连接走 v1，工作连接故意走 v2
    let (_conn, run_id) = login_with(port, TOKEN, "alice", WireVersion::V1).await;

    let stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let ts = util::now_unix_secs() as i64;
    let r = conn::client_work_conn(Box::pin(stream), WireVersion::V2, &run_id, TOKEN, ts).await;
    assert!(
        r.is_err(),
        "线协议对不上的工作连接必须被拒绝，否则会带着错误的容器一路错下去"
    );
}

// ===========================================================================
// v0.6.5：完整 PSF（Protocol State Fuzzing）状态机枚举
// ===========================================================================
//
// 上一轮只有"降级探针"：把两条跨状态消息喂进去，看服务端不崩。
// 那不能算状态机覆盖 —— 它只验了 2 个 (状态 × 消息) 组合。
//
// 这里做真正的枚举：**3 个协议阶段 × 12 条客户端可发消息**，
// 逐条喂给真实服务端，断言三件事：
//   ① 服务端不崩 —— 每次之后都能用新连接正常登录；
//   ② 不挂住     —— 控制连接必须"要么还活、要么已被关闭"，不能既不响应也不断；
//   ③ 不泄漏     —— 断开后 registry 里不残留该会话的代理。
//
// 为什么"不挂住"是核心：一个既不回 Pong 也不关连接的会话，会把服务端的
// 连接槽位和内存永久占住 —— 这正是最容易写错、也最难靠单测发现的那类问题。

/// 控制连接的协议阶段。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PsfPhase {
    /// 已建立 TCP，还没发 Login。
    PreLogin,
    /// Login 成功，还没注册任何代理。
    PostLogin,
    /// 已成功注册一条 tcp 代理。
    Registered,
}

impl PsfPhase {
    fn label(self) -> &'static str {
        match self {
            Self::PreLogin => "PreLogin",
            Self::PostLogin => "PostLogin",
            Self::Registered => "Registered",
        }
    }
}

/// 客户端"敢发"的各种消息 —— 覆盖 `FrpMessage` 全部 20 个变体。
///
/// 含服务端→客户端方向的那些（`LoginResp` / `Pong` / `StartWorkConn` …）：
/// 客户端发它们就是**协议方向违例**，正是要测的输入。
fn psf_messages() -> Vec<(&'static str, FrpMessage)> {
    use nfrp_common::frp::msg as m;
    vec![
        ("Login", FrpMessage::Login(m::Login::default())),
        ("LoginResp", FrpMessage::LoginResp(m::LoginResp::default())),
        (
            "NewProxy",
            FrpMessage::NewProxy(m::NewProxy {
                proxy_name: "psf-proxy".into(),
                proxy_type: "tcp".into(),
                remote_port: 0,
                ..Default::default()
            }),
        ),
        (
            "NewProxyResp",
            FrpMessage::NewProxyResp(m::NewProxyResp::default()),
        ),
        (
            "CloseProxy",
            FrpMessage::CloseProxy(m::CloseProxy {
                proxy_name: "psf-proxy".into(),
            }),
        ),
        (
            "NewWorkConn",
            FrpMessage::NewWorkConn(m::NewWorkConn {
                run_id: "psf-run".into(),
                ..Default::default()
            }),
        ),
        ("ReqWorkConn", FrpMessage::ReqWorkConn),
        (
            "StartWorkConn",
            FrpMessage::StartWorkConn(m::StartWorkConn::default()),
        ),
        (
            "NewVisitorConn",
            FrpMessage::NewVisitorConn(m::NewVisitorConn {
                run_id: "psf-run".into(),
                proxy_name: "psf-proxy".into(),
                ..Default::default()
            }),
        ),
        (
            "NewVisitorConnResp",
            FrpMessage::NewVisitorConnResp(m::NewVisitorConnResp::default()),
        ),
        ("Ping", FrpMessage::Ping(m::Ping::default())),
        ("Pong", FrpMessage::Pong(m::Pong::default())),
        (
            "UdpPacket",
            FrpMessage::UdpPacket(m::UdpPacket {
                content: Some(b"psf".to_vec()),
                ..Default::default()
            }),
        ),
        (
            "NatHoleVisitor",
            FrpMessage::NatHoleVisitor(m::NatHoleVisitor {
                proxy_name: "psf-proxy".into(),
                ..Default::default()
            }),
        ),
        (
            "NatHoleClient",
            FrpMessage::NatHoleClient(m::NatHoleClient {
                proxy_name: "psf-proxy".into(),
                ..Default::default()
            }),
        ),
        (
            "NatHoleResp",
            FrpMessage::NatHoleResp(m::NatHoleResp::default()),
        ),
        (
            "NatHoleSid",
            FrpMessage::NatHoleSid(m::NatHoleSid::default()),
        ),
        (
            "NatHoleReport",
            FrpMessage::NatHoleReport(m::NatHoleReport::default()),
        ),
        ("ServerCmd", FrpMessage::ServerCmd(m::ServerCmd::default())),
        (
            "ServerCmdResp",
            FrpMessage::ServerCmdResp(m::ServerCmdResp::default()),
        ),
    ]
}

/// 把一条控制连接推进到指定阶段。返回 `None` 表示该阶段没能建立
/// （对 `PreLogin` 之外的阶段意味着"连登录都不通"，那是更严重的问题）。
async fn psf_reach(port: u16, phase: PsfPhase) -> Option<(FrpConn, Option<u16>)> {
    if phase == PsfPhase::PreLogin {
        let stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .ok()?;
        return Some((FrpConn::new(Box::pin(stream), WireVersion::V1), None));
    }

    let (mut conn, _run_id) = login(port, TOKEN, "psf").await;

    let mut probe_port = None;
    if phase == PsfPhase::Registered {
        let remote = free_port();
        let resp = register_proxy(
            &mut conn,
            NewProxy {
                proxy_name: format!("psf-reg-{remote}"),
                proxy_type: "tcp".into(),
                remote_port: remote,
                ..Default::default()
            },
        )
        .await;
        if !resp.error.is_empty() {
            return None;
        }
        probe_port = Some(remote);
    }
    Some((conn, probe_port))
}

/// 服务端"还活着"的最强证据：新起一条连接能正常登录。
async fn psf_assert_alive(port: u16, ctx: &str) {
    let (mut c, _run_id) = login(port, TOKEN, "psf-alive").await;
    let resp = register_proxy(
        &mut c,
        NewProxy {
            proxy_name: format!("psf-alive-{}", free_port()),
            proxy_type: "tcp".into(),
            remote_port: free_port(),
            ..Default::default()
        },
    )
    .await;
    assert!(
        resp.error.is_empty(),
        "[{ctx}] 服务端在收到该消息后已不可用：新连接注册失败 -> {}",
        resp.error
    );
}

/// ★ 完整状态机枚举：3 阶段 × 20 消息。
///
/// 关键断言是 **"不能挂住"**：发消息后 400ms 内，控制连接必须表现出
/// "还能收发" 或 "已被服务端关闭" 二者之一。既不响应也不关闭 = 连接被挂死，
/// 那会永久占住服务端的一个会话槽位。
#[tokio::test]
async fn psf_全状态机枚举_不崩不挂不泄漏() {
    let (port, registry) = start_server_with_registry(base_cfg()).await;
    let phases = [
        PsfPhase::PreLogin,
        PsfPhase::PostLogin,
        PsfPhase::Registered,
    ];

    for phase in phases {
        for (msg_name, msg) in psf_messages() {
            let ctx = format!("{}/{}", phase.label(), msg_name);

            let Some((mut conn, probe_port)) = psf_reach(port, phase).await else {
                // 该阶段建不起来：PreLogin 不该发生，其它阶段说明登录/注册坏了
                panic!("[{ctx}] 无法把连接推进到该阶段");
            };

            // 发出去。某些消息可能让服务端立刻关连接，写失败是允许的。
            let sent = conn.send_msg(&msg).await.is_ok();

            // ① 不挂住：400ms 内要么读到东西（含 EOF），要么能成功再发一条
            let outcome =
                tokio::time::timeout(std::time::Duration::from_millis(400), conn.recv_msg()).await;

            match outcome {
                Ok(Ok(_)) => {
                    // 读到了响应或 EOF —— 两种情况都说明连接没有"半死"
                }
                Ok(Err(_)) => {
                    // 读出错 = 连接已断，可接受
                }
                Err(_) => {
                    // 超时：还没判死刑。可能这条消息本身不产生响应（如 CloseProxy），
                    // 那就看"能不能再写进去" —— 写得进说明连接仍然存活。
                    if sent {
                        let probe = FrpMessage::Ping(nfrp_common::frp::msg::Ping::default());
                        assert!(
                            conn.send_msg(&probe).await.is_ok(),
                            "[{ctx}] 连接既不响应也不关闭，还能探测到挂死状态"
                        );
                    }
                }
            }

            // 主动断开，让服务端走清理路径
            drop(conn);
            // 给服务端一点时间回收
            tokio::time::sleep(std::time::Duration::from_millis(60)).await;

            // ② 服务端不崩
            psf_assert_alive(port, &ctx).await;

            // ③ 不泄漏：断开后端口上的后端计数必须归零。
            //    这里只能查端口（`backend_count`），因为 registry 不按名字暴露列表；
            //    而端口是我们自己挑的、只被这一轮用过，所以计数归零就是"清理干净"。
            if let Some(pp) = probe_port {
                assert_eq!(
                    registry.backend_count(PortProtocol::Tcp, pp),
                    0,
                    "[{ctx}] 断开后端口 {pp} 上仍残留后端（会话未清理）"
                );
            }
        }
    }
}

/// Round 24：官方 frps v0.72.1 的 `frp_server_*` 业务指标必须同时在
/// `webServer /metrics`（`enablePrometheus = true`）与 `metricsServer /metrics`
/// 上以官方名称 / 标签 / 值暴露，同时保留旧的 `nfrp_*` 聚合指标。
///
/// 用真实 tcp 转发验证：`proxy_counts*` 来自在线代理表，`traffic_*` 与
/// `connection_counts` 来自实际转发（负载字节与聚合 `nfrp_bytes_*` 一致）。
#[tokio::test]
async fn official_frp_server_prometheus_metrics_on_web_and_metrics_servers() {
    use base64::{engine::general_purpose::STANDARD, Engine as _};

    async fn fetch(addr: SocketAddr, path: &str, cred: &str) -> Result<String, String> {
        let mut s = TcpStream::connect(addr)
            .await
            .map_err(|e| format!("connect {addr}: {e}"))?;
        let req =
            format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\n{cred}\r\nConnection: close\r\n\r\n");
        s.write_all(req.as_bytes())
            .await
            .map_err(|e| format!("write: {e}"))?;
        let mut resp = Vec::new();
        s.read_to_end(&mut resp)
            .await
            .map_err(|e| format!("read: {e}"))?;
        let text = String::from_utf8_lossy(&resp).into_owned();
        if text.starts_with("HTTP/1.1 200") {
            Ok(text)
        } else {
            Err(text)
        }
    }

    let dport = free_port();
    let msport = free_port();
    let mut cfg = base_cfg();
    cfg.dashboard_port = Some(dport);
    cfg.dashboard_user = "admin".into();
    cfg.dashboard_pwd = "s3cret".into();
    cfg.enable_prometheus = true;
    // metricsServer 与 webServer 同时开：两条 `/metrics` 路径必须同源。
    cfg.metrics_server.port = msport;
    cfg.metrics_server.user = "monitor".into();
    cfg.metrics_server.password = "secret".into();
    let (port, _registry) = start_server_with_registry(cfg).await;

    let local = echo_service().await;
    let (mut conn, run_id) = login(port, TOKEN, "alice").await;
    let remote_port = free_port();
    let resp = register_proxy(
        &mut conn,
        NewProxy {
            proxy_name: "prom-echo".into(),
            proxy_type: "tcp".into(),
            remote_port,
            ..Default::default()
        },
    )
    .await;
    assert!(resp.error.is_empty(), "代理注册失败：{}", resp.error);
    assert_eq!(resp.proxy_name, "alice.prom-echo");
    spawn_provider(conn, port, run_id, local);

    let web = SocketAddr::from(([127, 0, 0, 1], dport));
    let metrics = SocketAddr::from(([127, 0, 0, 1], msport));
    let cookie = support::dashboard_login(web, "admin", "s3cret").await;
    let web_cred = format!("Cookie: {cookie}\r\n");
    let ms_cred = format!(
        "Authorization: Basic {}\r\n",
        STANDARD.encode("monitor:secret")
    );

    // 先等在线代理出现在官方系列里（metricsServer 的监听也可能刚绑定）。
    let body = {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let text = fetch(metrics, "/metrics", &ms_cred)
                .await
                .unwrap_or_default();
            if text.contains("frp_server_proxy_counts{type=\"tcp\"} 1\n")
                && text.contains(
                    "frp_server_proxy_counts_detailed{name=\"alice.prom-echo\",type=\"tcp\"} 1\n",
                )
            {
                break text;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "metricsServer /metrics 5s 内未暴露官方 proxy_counts：\n{text}"
            );
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
    };
    assert!(body.contains("frp_server_client_counts 1\n"), "{body}");
    // 旧指标必须仍在（向后兼容）。
    assert!(body.contains("nfrp_clients_active 1\n"), "{body}");
    assert!(body.contains("nfrp_proxies_active 1\n"), "{body}");
    assert!(body.contains("# TYPE nfrp_conns_active gauge\n"), "{body}");

    let payload = b"hello-prom-metrics";
    assert_eq!(
        roundtrip(SocketAddr::from(([127, 0, 0, 1], remote_port)), payload).await,
        payload,
        "tcp 转发必须仍然正常"
    );
    let len = payload.len();
    let traffic_in =
        format!("frp_server_traffic_in{{name=\"alice.prom-echo\",type=\"tcp\"}} {len}\n");
    let traffic_out =
        format!("frp_server_traffic_out{{name=\"alice.prom-echo\",type=\"tcp\"}} {len}\n");
    let connection_zero =
        "frp_server_connection_counts{name=\"alice.prom-echo\",type=\"tcp\"} 0\n".to_string();

    for (which, addr, cred) in [
        ("webServer", web, web_cred.as_str()),
        ("metricsServer", metrics, ms_cred.as_str()),
    ] {
        let body = {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            loop {
                let text = fetch(addr, "/metrics", cred).await.unwrap_or_default();
                if text.contains(&traffic_in)
                    && text.contains(&traffic_out)
                    && text.contains(&connection_zero)
                {
                    break text;
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "{which} /metrics 5s 内未等到官方 traffic/connection 序列：\n{text}"
                );
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
        };
        // 官方 HELP/TYPE 与标签顺序（Go client 按 label 名字典序）。
        assert!(
            body.contains("# TYPE frp_server_traffic_in counter\n"),
            "{which}:\n{body}"
        );
        assert!(
            body.contains("# TYPE frp_server_connection_counts gauge\n"),
            "{which}:\n{body}"
        );
        assert!(
            body.contains(
                "frp_server_connection_counts{name=\"alice.prom-echo\",type=\"tcp\"} 0\n"
            ),
            "{which}:\n{body}"
        );
        // 官方 traffic 与旧聚合字节计数来自同一次转发，值必须一致。
        assert!(body.contains(&traffic_in), "{which}:\n{body}");
        assert!(body.contains(&traffic_out), "{which}:\n{body}");
        assert!(
            body.contains(&format!("nfrp_bytes_up_total {len}\n")),
            "{which}:\n{body}"
        );
        assert!(
            body.contains(&format!("nfrp_bytes_down_total {len}\n")),
            "{which}:\n{body}"
        );
        // 官方 `traffic_in/out` 与旧 `bytes_up/down` 同口径且包含旧聚合名称。
        assert!(body.contains("nfrp_uptime_seconds "), "{which}:\n{body}");

        // Round 25：两条 `/metrics` 路径都必须附带官方默认 registry 的
        // Go / process / promhttp 自监控族（Rust 近似），HELP/TYPE 对齐
        // client_golang v1.25.0；否则依赖这些名字的官方 dashboard 不显示。
        for expected in [
            "# HELP go_goroutines Number of goroutines that currently exist.\n",
            "# TYPE go_goroutines gauge\n",
            "# HELP go_threads Number of OS threads created.\n",
            "# TYPE go_threads gauge\n",
            "# HELP process_start_time_seconds Start time of the process since unix epoch in seconds.\n",
            "# TYPE process_start_time_seconds gauge\n",
            "# HELP promhttp_metric_handler_requests_total Total number of scrapes by HTTP status code.\n",
            "# TYPE promhttp_metric_handler_requests_total counter\n",
        ] {
            assert!(
                body.contains(expected),
                "{which} 缺运行时 / 进程指标 {expected:?}：\n{body}"
            );
        }
        assert!(
            body.contains("go_info{version=\"rust-nfrp-"),
            "{which} 缺 go_info 的 Rust/NFRP 版本 label：\n{body}"
        );
        assert!(
            body.contains("promhttp_metric_handler_requests_total{code=\"503\"} 0\n"),
            "{which}:\n{body}"
        );
        #[cfg(any(target_os = "linux", windows))]
        for expected in [
            "# HELP process_resident_memory_bytes Resident memory size in bytes.\n",
            "# TYPE process_resident_memory_bytes gauge\n",
            "# HELP process_cpu_seconds_total Total user and system CPU time spent in seconds.\n",
            "# TYPE process_cpu_seconds_total counter\n",
        ] {
            assert!(
                body.contains(expected),
                "{which} 缺进程指标 {expected:?}：\n{body}"
            );
        }
    }
}

/// Round 25：HTTP vhost 的 101 升级（WebSocket）端到端 —— 客户端经真实控制
/// 连接 / 工作连接把 `Upgrade` 请求送到内网 WebSocket 后端，101 之后按裸字节
/// 双向转发。握手头必须保留（不能回 `Connection: keep-alive`、不能丢
/// `Upgrade`），升级后的 WebSocket 帧必须能原样双向往返。
#[tokio::test]
async fn http_vhost_websocket_upgrade_relays_frames_end_to_end() {
    // 内网 WebSocket 回显后端：`ws::accept` 自己校验 Upgrade 握手并生成 101，
    // 收到什么数据帧就原样回什么。
    let local = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = l.accept().await {
                tokio::spawn(async move {
                    let mut ws = match nfrp_common::ws::accept(stream).await {
                        Ok(ws) => ws,
                        Err(e) => {
                            eprintln!("测试 WS 后端握手失败：{e}");
                            return;
                        }
                    };
                    let mut buf = vec![0u8; 8192];
                    loop {
                        match ws.read(&mut buf).await {
                            Ok(0) => break,
                            Ok(n) => {
                                if ws.write_all(&buf[..n]).await.is_err() {
                                    break;
                                }
                            }
                            Err(e) => {
                                eprintln!("测试 WS 后端读失败：{e}");
                                break;
                            }
                        }
                    }
                });
            }
        });
        addr
    };

    let mut cfg = base_cfg();
    cfg.vhost_http_port = Some(free_port());
    let vhost_port = cfg.vhost_http_port.unwrap();
    let port = start_server(cfg).await;

    let (mut conn, run_id) = login(port, TOKEN, "web-ws").await;
    let resp = register_proxy(
        &mut conn,
        NewProxy {
            proxy_name: "ws-site".into(),
            proxy_type: "http".into(),
            custom_domains: vec!["ws.example.com".into()],
            ..Default::default()
        },
    )
    .await;
    assert!(resp.error.is_empty(), "http 注册失败：{}", resp.error);
    spawn_provider(conn, port, run_id, local);

    // (1) 裸握手：逐字检查 101 的 `Connection: Upgrade` / `Upgrade: websocket`
    // （`ws::connect` 只校验状态码与 accept key，不检查这两个头）。
    let mut raw = TcpStream::connect(("127.0.0.1", vhost_port))
        .await
        .expect("连接 vhost 端口");
    raw.write_all(
        b"GET /ws HTTP/1.1\r\nHost: ws.example.com\r\n\
          Upgrade: websocket\r\nConnection: Upgrade\r\n\
          Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
          Sec-WebSocket-Version: 13\r\n\r\n",
    )
    .await
    .unwrap();
    let head = read_http_head(&mut raw).await;
    let lower = head.to_ascii_lowercase();
    assert!(
        head.starts_with("HTTP/1.1 101 Switching Protocols\r\n"),
        "升级应收到 101（旧实现会回 Connection: keep-alive 的普通响应）：{head:?}"
    );
    assert!(
        lower.contains("\r\nconnection: upgrade\r\n"),
        "101 必须回 Connection: Upgrade：{head:?}"
    );
    assert!(
        lower.contains("\r\nupgrade: websocket\r\n"),
        "101 必须保留 Upgrade: websocket：{head:?}"
    );
    assert!(
        !lower.contains("connection: keep-alive"),
        "101 不能是 Connection: keep-alive：{head:?}"
    );
    drop(raw);

    // (2) 真 WebSocket 客户端：握手 + 多帧（含 4 KiB）经 NFRP 转发到内网
    // WebSocket 服务端并原样回显。
    let stream = TcpStream::connect(("127.0.0.1", vhost_port))
        .await
        .expect("连接 vhost 端口");
    let mut ws = tokio::time::timeout(
        Duration::from_secs(5),
        nfrp_common::ws::connect(stream, "ws.example.com", "/ws", &[]),
    )
    .await
    .expect("经 vhost 的 WebSocket 握手超时")
    .expect("经 vhost 的 WebSocket 握手失败");

    let big = vec![b'w'; 4096];
    let payloads: [&[u8]; 3] = [b"hello-websocket", b"second-frame", big.as_slice()];
    for (i, payload) in payloads.iter().enumerate() {
        let payload = *payload;
        tokio::time::timeout(Duration::from_secs(5), ws.write_all(payload))
            .await
            .unwrap_or_else(|_| panic!("第 {i} 帧发送超时"))
            .unwrap_or_else(|e| panic!("第 {i} 帧发送失败：{e}"));
        let mut got = vec![0u8; payload.len()];
        tokio::time::timeout(Duration::from_secs(5), ws.read_exact(&mut got))
            .await
            .unwrap_or_else(|_| panic!("第 {i} 帧回显超时"))
            .unwrap_or_else(|e| panic!("第 {i} 帧读取失败：{e}"));
        assert_eq!(got.as_slice(), payload, "第 {i} 帧必须原样回显");
    }
    drop(ws);
}

// ---------------------------------------------------------------------------
// Round 27：HTTP.sys 边界回归（Expect / pipelining / HTTP1.0 / 方法 / absolute-form）
// ---------------------------------------------------------------------------

#[cfg(target_os = "windows")]
#[tokio::test]
async fn http_sys_expect_continue_pipelining_http10_methods_and_absolute_form() {
    let (local, _accepts) = http_sys_echo_backend().await;
    let vhost_port = free_port();
    let mut cfg = base_cfg();
    cfg.vhost_http_port = Some(vhost_port);
    cfg.http_sys = http_sys_cfg_with_prefix(&format!("http://127.0.0.1:{vhost_port}/"));
    let port = start_server(cfg).await;
    let (mut conn, run_id) = login(port, TOKEN, "web").await;
    let resp = register_proxy(
        &mut conn,
        NewProxy {
            proxy_name: "site".into(),
            proxy_type: "http".into(),
            custom_domains: vec!["demo.example.com".into()],
            ..Default::default()
        },
    )
    .await;
    assert!(resp.error.is_empty(), "http 注册失败：{}", resp.error);
    spawn_provider(conn, port, run_id, local);

    // (1) Expect: 100-continue —— HTTP.sys 自己先回 100，桥剥掉 Expect 后把
    // body 正常送给上游；客户端不能一直等不到 100 而挂住。
    let mut s = TcpStream::connect(("127.0.0.1", vhost_port)).await.unwrap();
    s.write_all(
        b"POST /exp HTTP/1.1\r\nHost: demo.example.com\r\nContent-Length: 5\r\n\
          Expect: 100-continue\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();
    let interim = tokio::time::timeout(Duration::from_secs(3), read_http_head(&mut s))
        .await
        .expect("Expect: 100-continue 后没等到 100 Continue（客户端会一直等）");
    assert!(
        interim.starts_with("HTTP/1.1 100"),
        "应收到 100 Continue：{interim:?}"
    );
    s.write_all(b"hello").await.unwrap();
    let (head, body) = read_http_response(&mut s).await;
    assert!(
        head.starts_with("HTTP/1.1 200 OK"),
        "Expect 后最终响应：{head}"
    );
    assert_eq!(String::from_utf8_lossy(&body), "pong:POST:/exp:hello");
    drop(s);

    // (2) Pipelining：同一连接里一次性发两条请求，必须按序得到两个完整响应。
    let mut s = TcpStream::connect(("127.0.0.1", vhost_port)).await.unwrap();
    s.write_all(
        b"GET /pipe1 HTTP/1.1\r\nHost: demo.example.com\r\n\r\n\
          GET /pipe2 HTTP/1.1\r\nHost: demo.example.com\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut raw))
        .await
        .expect("pipelined 请求没有在第二个响应后关闭连接")
        .unwrap();
    let text = String::from_utf8_lossy(&raw);
    assert_eq!(
        text.matches("HTTP/1.1 200 OK").count(),
        2,
        "两条 pipelined 请求都应得到 200：{text}"
    );
    assert!(
        text.contains("pong:GET:/pipe1:"),
        "第一条响应体丢失：{text}"
    );
    assert!(
        text.contains("pong:GET:/pipe2:"),
        "第二条响应体丢失：{text}"
    );
    let first = text.find("pong:GET:/pipe1:").unwrap();
    let second = text.find("pong:GET:/pipe2:").unwrap();
    assert!(first < second, "pipelined 响应顺序错乱：{text}");
    drop(s);

    // (3) HTTP/1.0：仍然正确路由并回 200。
    let mut s = TcpStream::connect(("127.0.0.1", vhost_port)).await.unwrap();
    s.write_all(b"GET /h10 HTTP/1.0\r\nHost: demo.example.com\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut raw))
        .await
        .expect("HTTP/1.0 响应超时")
        .unwrap();
    let text = String::from_utf8_lossy(&raw);
    assert!(
        text.starts_with("HTTP/1.1 200 OK") || text.starts_with("HTTP/1.0 200 OK"),
        "HTTP/1.0 应 200：{text}"
    );
    assert!(text.contains("pong:GET:/h10:"), "HTTP/1.0 body：{text}");
    drop(s);

    // (4) TRACE / OPTIONS 不应被桥吞掉，按普通 vhost 请求转发。
    for method in ["TRACE", "OPTIONS"] {
        let mut s = TcpStream::connect(("127.0.0.1", vhost_port)).await.unwrap();
        let req =
            format!("{method} /m HTTP/1.1\r\nHost: demo.example.com\r\nConnection: close\r\n\r\n");
        s.write_all(req.as_bytes()).await.unwrap();
        let mut raw = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut raw))
            .await
            .unwrap_or_else(|_| panic!("{method} 响应超时"))
            .unwrap();
        let text = String::from_utf8_lossy(&raw);
        assert!(
            text.starts_with("HTTP/1.1 200 OK") && text.contains(&format!("pong:{method}:/m:")),
            "{method} 应被转发到 vhost 并 200：{text}"
        );
    }

    // (5) absolute-form：按 authority 路由（不再拿 `http://...` 去匹配 `/`
    // 前缀而 404），并且请求目标里的 query 完整保留。
    let mut s = TcpStream::connect(("127.0.0.1", vhost_port)).await.unwrap();
    s.write_all(
        b"GET http://demo.example.com/abs?x=1 HTTP/1.1\r\nHost: demo.example.com\r\n\
          Connection: close\r\n\r\n",
    )
    .await
    .unwrap();
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut raw))
        .await
        .expect("absolute-form 响应超时")
        .unwrap();
    let text = String::from_utf8_lossy(&raw);
    assert!(
        text.starts_with("HTTP/1.1 200 OK"),
        "absolute-form 应按 authority 路由成功：{text}"
    );
    assert!(
        text.contains("/abs?x=1"),
        "absolute-form 的 path+query 必须到达上游：{text}"
    );
    drop(s);
}

#[cfg(target_os = "windows")]
#[tokio::test]
async fn http_sys_rejects_invalid_upstream_framing_and_strips_hop_headers() {
    let local = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let head_end = loop {
                        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break i + 4;
                        }
                        let n = match s.read(&mut tmp).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        buf.extend_from_slice(&tmp[..n]);
                    };
                    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
                    let path = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                    let resp: &[u8] = match path.as_str() {
                        "/clte" => {
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n0\r\n\r\n"
                        }
                        "/dupcl" => {
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok"
                        }
                        "/badte" => {
                            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\nConnection: keep-alive\r\n\r\n0\r\n\r\n"
                        }
                        "/badline" => {
                            b"HTTP/1.1 200 OK\r\nX-Good: 1\r\nNoColonHere\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                        }
                        "/bad103" => {
                            b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\nNoColonHere\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                        }
                        "/bad101" => {
                            b"HTTP/1.1 101 Switching Protocols\r\nBad Header Line\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
                        }
                        "/hop" => {
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive, X-Hop\r\nX-Hop: secret\r\nKeep-Alive: timeout=5\r\nTrailer: X-Trailer\r\n\r\nok"
                        }
                        _ => b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    };
                    let _ = s.write_all(resp).await;
                });
            }
        });
        addr
    };

    let vhost_port = free_port();
    let mut cfg = base_cfg();
    cfg.vhost_http_port = Some(vhost_port);
    cfg.http_sys = http_sys_cfg_with_prefix(&format!("http://127.0.0.1:{vhost_port}/"));
    let port = start_server(cfg).await;
    let (mut conn, run_id) = login(port, TOKEN, "web").await;
    let resp = register_proxy(
        &mut conn,
        NewProxy {
            proxy_name: "site".into(),
            proxy_type: "http".into(),
            custom_domains: vec!["demo.example.com".into()],
            ..Default::default()
        },
    )
    .await;
    assert!(resp.error.is_empty(), "http 注册失败：{}", resp.error);
    spawn_provider(conn, port, run_id, local);

    // Round 28 起 framing 口径对齐 Go 1.26：CL+TE: chunked 与「取值相同的
    // 重复 CL」是合法输入，须被规范化后正常转发（不能误拒）。
    // （vhost 的 strip_hop_by_hop 会去掉被 TE 覆盖的 CL / 合并重复 CL。）
    let mut s = TcpStream::connect(("127.0.0.1", vhost_port)).await.unwrap();
    s.write_all(b"GET /clte HTTP/1.1\r\nHost: demo.example.com\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut raw))
        .await
        .expect("clte 响应超时")
        .unwrap();
    let text = String::from_utf8_lossy(&raw);
    let lower = text.to_ascii_lowercase();
    assert!(
        text.starts_with("HTTP/1.1 200 OK"),
        "CL+TE: chunked 应按 TE 定界并 200：{text}"
    );
    assert!(
        lower.contains("transfer-encoding: chunked"),
        "CL+TE 规范化后必须保留 chunked framing：{text}"
    );
    assert!(
        !lower.contains("content-length:"),
        "CL+TE 规范化后必须删掉被 TE 覆盖的 Content-Length：{text}"
    );
    assert!(
        text.ends_with("0\r\n\r\n"),
        "chunked 终止块必须到达：{text}"
    );

    let mut s = TcpStream::connect(("127.0.0.1", vhost_port)).await.unwrap();
    s.write_all(b"GET /dupcl HTTP/1.1\r\nHost: demo.example.com\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut raw))
        .await
        .expect("dupcl 响应超时")
        .unwrap();
    let text = String::from_utf8_lossy(&raw);
    let lower = text.to_ascii_lowercase();
    assert!(
        text.starts_with("HTTP/1.1 200 OK"),
        "取值相同的重复 CL 应合并后 200：{text}"
    );
    assert_eq!(
        lower.matches("content-length:").count(),
        1,
        "重复 CL 必须合并为一个：{text}"
    );
    assert!(text.ends_with("ok"), "响应体应为 ok：{text}");

    // 真正非法的形态（非唯一 chunked 的 TE / 畸形响应头行 / 畸形 103 / 畸形
    // 101）→ 失败关闭。raw vhost 在 `parse_upstream_head` /
    // `validate_response_framing` 失败时回自己的错误页（当前 404）；若非法
    // 响应真的写到 visitor，桥自己的同口径校验会回 502。两者都算拒绝，
    // 绝不能被当成 200 把含混的边界转发。
    for path in ["/badte", "/badline", "/bad103", "/bad101"] {
        let mut s = TcpStream::connect(("127.0.0.1", vhost_port)).await.unwrap();
        let req =
            format!("GET {path} HTTP/1.1\r\nHost: demo.example.com\r\nConnection: close\r\n\r\n");
        s.write_all(req.as_bytes()).await.unwrap();
        let mut raw = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut raw))
            .await
            .unwrap_or_else(|_| panic!("{path} 的 502 响应超时"))
            .unwrap();
        let text = String::from_utf8_lossy(&raw);
        assert!(
            text.starts_with("HTTP/1.1 404") || text.starts_with("HTTP/1.1 502"),
            "{path}: 非法上游响应头/framing 应被拒绝（404/502）：{text}"
        );
    }

    // 响应侧逐跳头（Connection 点名的 X-Hop、Keep-Alive、Trailer）必须剥掉。
    let mut s = TcpStream::connect(("127.0.0.1", vhost_port)).await.unwrap();
    s.write_all(b"GET /hop HTTP/1.1\r\nHost: demo.example.com\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut raw))
        .await
        .expect("hop 响应超时")
        .unwrap();
    let text = String::from_utf8_lossy(&raw);
    let lower = text.to_ascii_lowercase();
    assert!(text.starts_with("HTTP/1.1 200 OK"), "hop 应 200：{text}");
    assert!(text.ends_with("ok"), "hop body：{text}");
    assert!(
        !lower.contains("x-hop:"),
        "Connection 点名的 X-Hop 泄漏给客户端：{text}"
    );
    assert!(
        !lower.contains("keep-alive:"),
        "Keep-Alive 逐跳头泄漏：{text}"
    );
    assert!(!lower.contains("trailer:"), "Trailer 逐跳头泄漏：{text}");
}

#[cfg(target_os = "windows")]
#[tokio::test]
async fn http_sys_connect_explains_unsupported_tunnel_with_501() {
    let (local, _accepts) = http_sys_echo_backend().await;
    let vhost_port = free_port();
    let mut cfg = base_cfg();
    cfg.vhost_http_port = Some(vhost_port);
    cfg.http_sys = http_sys_cfg_with_prefix(&format!("http://127.0.0.1:{vhost_port}/"));
    let port = start_server(cfg).await;
    let (mut conn, run_id) = login(port, TOKEN, "web").await;
    let resp = register_proxy(
        &mut conn,
        NewProxy {
            proxy_name: "site".into(),
            proxy_type: "http".into(),
            custom_domains: vec!["demo.example.com".into()],
            ..Default::default()
        },
    )
    .await;
    assert!(resp.error.is_empty(), "http 注册失败：{}", resp.error);
    spawn_provider(conn, port, run_id, local);

    // origin-form CONNECT 能到桥：HTTP.sys 不能把 200 之后的字节当隧道数据，
    // 桥明确回 501（而不是先回 200 再丢掉隧道字节）。
    let mut s = TcpStream::connect(("127.0.0.1", vhost_port)).await.unwrap();
    s.write_all(b"CONNECT / HTTP/1.1\r\nHost: demo.example.com\r\n\r\n")
        .await
        .unwrap();
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut raw))
        .await
        .expect("CONNECT 501 响应超时")
        .unwrap();
    let text = String::from_utf8_lossy(&raw);
    assert!(
        text.starts_with("HTTP/1.1 501"),
        "origin-form CONNECT 应明确 501：{text}"
    );
    assert!(
        text.contains("CONNECT"),
        "501 响应应解释 CONNECT 限制：{text}"
    );

    // authority-form CONNECT 在进入 dispatch 前就被 HTTP.sys 以 400 拒绝。
    let mut s = TcpStream::connect(("127.0.0.1", vhost_port)).await.unwrap();
    s.write_all(b"CONNECT demo.example.com:443 HTTP/1.1\r\nHost: demo.example.com:443\r\n\r\n")
        .await
        .unwrap();
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut raw))
        .await
        .expect("authority-form CONNECT 400 响应超时")
        .unwrap();
    let text = String::from_utf8_lossy(&raw);
    assert!(
        text.starts_with("HTTP/1.1 400"),
        "authority-form CONNECT 应由 HTTP.sys 400：{text}"
    );
}

#[cfg(target_os = "windows")]
#[tokio::test]
async fn http_sys_early_response_closes_keepalive_connection() {
    let local = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let head_end = loop {
                        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break i + 4;
                        }
                        let n = match s.read(&mut tmp).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        buf.extend_from_slice(&tmp[..n]);
                    };
                    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
                    let path = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                    if path == "/early413" {
                        // 不等请求体：立刻回 413 且声称 keep-alive。
                        let _ = s
                            .write_all(
                                b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 7\r\nConnection: keep-alive\r\n\r\ntoo big",
                            )
                            .await;
                        // 保持连接，直到客户端断开（模拟上游 keep-alive）。
                        let mut junk = [0u8; 256];
                        loop {
                            match s.read(&mut junk).await {
                                Ok(0) | Err(_) => return,
                                Ok(_) => {}
                            }
                        }
                    }
                    let _ = s
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        )
                        .await;
                });
            }
        });
        addr
    };

    let vhost_port = free_port();
    let mut cfg = base_cfg();
    cfg.vhost_http_port = Some(vhost_port);
    cfg.http_sys = http_sys_cfg_with_prefix(&format!("http://127.0.0.1:{vhost_port}/"));
    let port = start_server(cfg).await;
    let (mut conn, run_id) = login(port, TOKEN, "web").await;
    let resp = register_proxy(
        &mut conn,
        NewProxy {
            proxy_name: "site".into(),
            proxy_type: "http".into(),
            custom_domains: vec!["demo.example.com".into()],
            ..Default::default()
        },
    )
    .await;
    assert!(resp.error.is_empty(), "http 注册失败：{}", resp.error);
    spawn_provider(conn, port, run_id, local);

    // 只发一部分 body（声明 200 字节），上游马上回 413 并保持 keep-alive。
    // 桥必须推断出 early-response，回 `Connection: close` 并在响应后关闭；
    // 否则客户端 keep-alive 复用会把剩余 body 当新请求、或一直等不到结束。
    let mut s = TcpStream::connect(("127.0.0.1", vhost_port)).await.unwrap();
    s.write_all(
        b"POST /early413 HTTP/1.1\r\nHost: demo.example.com\r\nContent-Length: 200\r\n\r\npartial",
    )
    .await
    .unwrap();
    let (head, body) = read_http_response(&mut s).await;
    assert!(head.starts_with("HTTP/1.1 413"), "应保留上游 413：{head}");
    assert!(
        head.to_ascii_lowercase().contains("connection: close"),
        "early response 必须带 Connection: close：{head}"
    );
    assert_eq!(body, b"too big");
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut rest))
        .await
        .expect("early response 后连接应关闭，不能挂住 keep-alive 客户端")
        .unwrap();
    assert!(rest.is_empty(), "413 之后不应有残留字节：{rest:?}");
}

/// Round 28（review finding 1）：正常读完的 POST/PUT 定长请求体不能再被误判为
/// early response；否则每条 POST 响应都会被迫 `Connection: close`，第二次
/// keep-alive 请求失败，而且响应完成后还会 cancel 掉连接。
#[cfg(target_os = "windows")]
#[tokio::test]
async fn http_sys_post_keepalive_survives_complete_fixed_body() {
    use std::sync::atomic::Ordering;

    let (local, accepts) = http_sys_echo_backend().await;
    let vhost_port = free_port();
    let mut cfg = base_cfg();
    cfg.vhost_http_port = Some(vhost_port);
    cfg.http_sys = http_sys_cfg_with_prefix(&format!("http://127.0.0.1:{vhost_port}/"));
    let port = start_server(cfg).await;
    let (mut conn, run_id) = login(port, TOKEN, "web").await;
    let resp = register_proxy(
        &mut conn,
        NewProxy {
            proxy_name: "site".into(),
            proxy_type: "http".into(),
            custom_domains: vec!["demo.example.com".into()],
            ..Default::default()
        },
    )
    .await;
    assert!(resp.error.is_empty(), "http 注册失败：{}", resp.error);
    spawn_provider(conn, port, run_id, local);

    let mut s = TcpStream::connect(("127.0.0.1", vhost_port)).await.unwrap();
    s.write_all(
        b"POST /p1 HTTP/1.1\r\nHost: demo.example.com\r\nContent-Length: 5\r\n\
          Connection: keep-alive\r\n\r\nhello",
    )
    .await
    .unwrap();
    let (head, body) = read_http_response(&mut s).await;
    assert!(head.starts_with("HTTP/1.1 200 OK"), "POST 应 200：{head}");
    assert!(
        !head.to_ascii_lowercase().contains("connection: close"),
        "完整读完的 POST 请求体不能被当成 early response：{head}"
    );
    assert_eq!(String::from_utf8_lossy(&body), "pong:POST:/p1:hello");

    // 同一条客户端连接上的第二条请求必须能正常得到响应。
    s.write_all(
        b"POST /p2 HTTP/1.1\r\nHost: demo.example.com\r\nContent-Length: 5\r\n\
          Connection: close\r\n\r\nworld",
    )
    .await
    .unwrap();
    let (head2, body2) = read_http_response(&mut s).await;
    assert!(
        head2.starts_with("HTTP/1.1 200 OK"),
        "keep-alive POST 的第二条请求应成功：{head2}"
    );
    assert_eq!(String::from_utf8_lossy(&body2), "pong:POST:/p2:world");
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        1,
        "两条 keep-alive POST 应复用同一条 HTTP 上游连接"
    );
}

/// Round 28（review finding 1）：chunked 请求体读到终止块 `0\r\n\r\n` 后也必须
/// 算逻辑完成（handler 通常不会再 poll 一次去观察 channel 关闭）。
#[cfg(target_os = "windows")]
#[tokio::test]
async fn http_sys_post_keepalive_survives_complete_chunked_body() {
    let local = http_sys_chunked_echo_backend().await;
    let vhost_port = free_port();
    let mut cfg = base_cfg();
    cfg.vhost_http_port = Some(vhost_port);
    cfg.http_sys = http_sys_cfg_with_prefix(&format!("http://127.0.0.1:{vhost_port}/"));
    let port = start_server(cfg).await;
    let (mut conn, run_id) = login(port, TOKEN, "web").await;
    let resp = register_proxy(
        &mut conn,
        NewProxy {
            proxy_name: "site".into(),
            proxy_type: "http".into(),
            custom_domains: vec!["demo.example.com".into()],
            ..Default::default()
        },
    )
    .await;
    assert!(resp.error.is_empty(), "http 注册失败：{}", resp.error);
    spawn_provider(conn, port, run_id, local);

    let mut s = TcpStream::connect(("127.0.0.1", vhost_port)).await.unwrap();
    s.write_all(
        b"POST /c1 HTTP/1.1\r\nHost: demo.example.com\r\nTransfer-Encoding: chunked\r\n\
          Connection: keep-alive\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
    )
    .await
    .unwrap();
    let (head, body) = read_http_response(&mut s).await;
    assert!(
        head.starts_with("HTTP/1.1 200 OK"),
        "chunked POST 应 200：{head}"
    );
    assert!(
        !head.to_ascii_lowercase().contains("connection: close"),
        "读完终止块的 chunked POST 不能被当成 early response：{head}"
    );
    assert_eq!(String::from_utf8_lossy(&body), "pong:POST:/c1:hello");

    // 后端只认 chunked 请求体：第二条也用 chunked POST 验证 keep-alive 复用。
    s.write_all(
        b"POST /c2 HTTP/1.1\r\nHost: demo.example.com\r\nTransfer-Encoding: chunked\r\n\
          Connection: close\r\n\r\n5\r\nworld\r\n0\r\n\r\n",
    )
    .await
    .unwrap();
    let (head2, body2) = read_http_response(&mut s).await;
    assert!(
        head2.starts_with("HTTP/1.1 200 OK"),
        "chunked POST 后的 keep-alive 请求应成功：{head2}"
    );
    assert_eq!(String::from_utf8_lossy(&body2), "pong:POST:/c2:world");
}

/// Round 29（r28-remote-protocol parity）：HTTP.sys 桥不能再把任意请求的
/// Transfer-Encoding 统一改写成 `chunked` —— 非唯一 `chunked` 的 TE 形态
/// （`identity, chunked` / `chunked, gzip` / 两个 TE 头）必须和 raw 路径一样
/// 由 handle_http 的 Go 口径校验回 501。
#[cfg(target_os = "windows")]
#[tokio::test]
async fn http_sys_unsupported_transfer_encoding_matches_official_501() {
    let local = http_sys_chunked_echo_backend().await;
    let vhost_port = free_port();
    let mut cfg = base_cfg();
    cfg.vhost_http_port = Some(vhost_port);
    cfg.http_sys = http_sys_cfg_with_prefix(&format!("http://127.0.0.1:{vhost_port}/"));
    let port = start_server(cfg).await;
    let (mut conn, run_id) = login(port, TOKEN, "web").await;
    let resp = register_proxy(
        &mut conn,
        NewProxy {
            proxy_name: "site".into(),
            proxy_type: "http".into(),
            custom_domains: vec!["demo.example.com".into()],
            ..Default::default()
        },
    )
    .await;
    assert!(resp.error.is_empty(), "http 注册失败：{}", resp.error);
    spawn_provider(conn, port, run_id, local);

    for te in ["identity, chunked", "chunked, gzip"] {
        let mut s = TcpStream::connect(("127.0.0.1", vhost_port)).await.unwrap();
        let req = format!(
            "POST /te HTTP/1.1\r\nHost: demo.example.com\r\nTransfer-Encoding: {te}\r\n\
             Connection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut raw = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut raw))
            .await
            .unwrap_or_else(|_| panic!("TE {te:?} 响应超时"))
            .unwrap();
        let text = String::from_utf8_lossy(&raw);
        assert!(
            text.starts_with("HTTP/1.1 501"),
            "Transfer-Encoding: {te} 应与 raw/官方一致返回 501：{text}"
        );
    }
}

// ---------------------------------------------------------------------------
// Round 28：HTTP.sys WS / HTTP Upgrade 传输的**数据面**（不只是登录）
//
// 工作连接登录后会被服务端放进空闲池，`handle_stream` 随即返回；但流（以及
// 里面的 HttpSysVisitor clone）还在池里，之后才被 `StartWorkConn` + 代理数据
// 使用。旧实现 handler 返回时立刻 `visitor.finish()`，把 state 标成 Completed，
// 池里的写就撞上 "HTTP.sys 响应已经完成"。这里用真实 client + http 代理 +
// 回显后端验证数据面。
// ---------------------------------------------------------------------------

#[cfg(target_os = "windows")]
async fn ws_work_conn(
    hs_port: u16,
    run_id: &str,
    local: SocketAddr,
    path: &str,
) -> anyhow::Result<()> {
    let stream = TcpStream::connect(("127.0.0.1", hs_port)).await?;
    let ws = nfrp_common::ws::connect(stream, "127.0.0.1", path, &[])
        .await
        .map_err(|e| anyhow::anyhow!("WS 工作连接握手失败：{e}"))?;
    let ts = util::now_unix_secs() as i64;
    let (mut work, leftover, _start) =
        conn::client_work_conn(Box::pin(ws), WireVersion::V2, run_id, TOKEN, ts).await?;
    let mut dst = TcpStream::connect(local).await?;
    if !leftover.is_empty() {
        dst.write_all(&leftover).await?;
    }
    util::relay_between(&mut work, &mut dst).await?;
    Ok(())
}

#[cfg(target_os = "windows")]
fn spawn_ws_work_provider(
    mut conn: FrpConn,
    hs_port: u16,
    run_id: String,
    local: SocketAddr,
    path: String,
) {
    tokio::spawn(async move {
        while let Ok(Some(msg)) = conn.recv_msg().await {
            if matches!(msg, FrpMessage::ReqWorkConn) {
                let run = run_id.clone();
                let path = path.clone();
                tokio::spawn(async move {
                    if let Err(e) = ws_work_conn(hs_port, &run, local, &path).await {
                        eprintln!("HTTP.sys WS 工作连接出错：{e:#}");
                    }
                });
            }
        }
    });
}

#[cfg(target_os = "windows")]
async fn http_upgrade_work_conn(
    hs_port: u16,
    run_id: &str,
    local: SocketAddr,
    upgrade_cfg: nfrp_common::http_upgrade::HttpUpgradeConfig,
) -> anyhow::Result<()> {
    let stream = TcpStream::connect(("127.0.0.1", hs_port)).await?;
    let upgraded = nfrp_common::http_upgrade::connect(stream, "127.0.0.1", &upgrade_cfg, &[])
        .await
        .map_err(|e| anyhow::anyhow!("HTTP Upgrade 工作连接握手失败：{e}"))?;
    let ts = util::now_unix_secs() as i64;
    let (mut work, leftover, _start) =
        conn::client_work_conn(Box::pin(upgraded), WireVersion::V2, run_id, TOKEN, ts).await?;
    let mut dst = TcpStream::connect(local).await?;
    if !leftover.is_empty() {
        dst.write_all(&leftover).await?;
    }
    util::relay_between(&mut work, &mut dst).await?;
    Ok(())
}

#[cfg(target_os = "windows")]
fn spawn_http_upgrade_work_provider(
    mut conn: FrpConn,
    hs_port: u16,
    run_id: String,
    local: SocketAddr,
    upgrade_cfg: nfrp_common::http_upgrade::HttpUpgradeConfig,
) {
    tokio::spawn(async move {
        while let Ok(Some(msg)) = conn.recv_msg().await {
            if matches!(msg, FrpMessage::ReqWorkConn) {
                let run = run_id.clone();
                let cfg = upgrade_cfg.clone();
                tokio::spawn(async move {
                    if let Err(e) = http_upgrade_work_conn(hs_port, &run, local, cfg).await {
                        eprintln!("HTTP.sys HTTP Upgrade 工作连接出错：{e:#}");
                    }
                });
            }
        }
    });
}

/// 通过 HTTP.sys 的 WS 传输完成控制登录 + 工作连接注册 + http 代理数据面。
/// 覆盖默认与自定义 WS path；同一客户端连接连发两条请求以验证池化工作连接
/// 在整个生命周期里都还能写。
#[cfg(target_os = "windows")]
#[tokio::test]
async fn http_sys_ws_transport_data_path_default_and_custom_path() {
    let (local, _accepts) = http_sys_echo_backend().await;
    for path in [nfrp_common::ws::FRP_WS_PATH, "/r28-ws-custom"] {
        let hs_port = free_port();
        let main_port = free_port();
        let listener = TcpListener::bind(("127.0.0.1", main_port)).await.unwrap();
        let cfg = ServerConfig {
            bind_addr: "127.0.0.1".into(),
            bind_port: Some(main_port),
            vhost_http_port: Some(hs_port),
            tcp_mux: false,
            websocket: nfrp_common::ws::WebSocketConfig {
                path: path.into(),
                ..Default::default()
            },
            http_sys: http_sys_cfg_with_prefix(&format!("http://127.0.0.1:{hs_port}/")),
            token: TOKEN.into(),
            ..Default::default()
        };
        tokio::spawn(async move {
            if let Err(e) = serve_on(listener, Arc::new(cfg), Arc::new(Registry::unlimited())).await
            {
                eprintln!("HTTP.sys WS 数据面测试服务端退出：{e:#}");
            }
        });
        tokio::time::sleep(Duration::from_millis(120)).await;

        let stream = TcpStream::connect(("127.0.0.1", hs_port)).await.unwrap();
        let ws = tokio::time::timeout(
            Duration::from_secs(5),
            nfrp_common::ws::connect(stream, "127.0.0.1", path, &[]),
        )
        .await
        .expect("WS 控制连接握手超时")
        .expect("WS 控制连接握手失败");
        let (mut conn, run_id, _udp, _caps) = conn::client_handshake(
            Box::pin(ws),
            WireVersion::V2,
            &nfrp_common::security::Credential::Token(TOKEN.to_string()),
            "e2e-ws-data",
            "ws-user",
            &empty_metas(),
            0,
            Default::default(),
        )
        .await
        .expect("WS 控制登录失败");
        let resp = register_proxy(
            &mut conn,
            NewProxy {
                proxy_name: "site".into(),
                proxy_type: "http".into(),
                custom_domains: vec!["demo.example.com".into()],
                ..Default::default()
            },
        )
        .await;
        assert!(resp.error.is_empty(), "http 注册失败：{}", resp.error);
        spawn_ws_work_provider(conn, hs_port, run_id, local, path.to_string());

        // 数据面：普通 HTTP vhost 请求要经 WS 池化工作连接到达内网 echo。
        let mut s = TcpStream::connect(("127.0.0.1", hs_port)).await.unwrap();
        s.write_all(
            b"GET /ws-data1 HTTP/1.1\r\nHost: demo.example.com\r\nConnection: keep-alive\r\n\r\n",
        )
        .await
        .unwrap();
        let (head, body) = tokio::time::timeout(Duration::from_secs(5), read_http_response(&mut s))
            .await
            .unwrap_or_else(|_| panic!("WS 数据面（{path}）第一条请求超时"));
        assert!(
            head.starts_with("HTTP/1.1 200 OK"),
            "WS 数据面（{path}）应 200：{head}"
        );
        assert_eq!(String::from_utf8_lossy(&body), "pong:GET:/ws-data1:");

        s.write_all(
            b"GET /ws-data2 HTTP/1.1\r\nHost: demo.example.com\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let (head2, body2) =
            tokio::time::timeout(Duration::from_secs(5), read_http_response(&mut s))
                .await
                .unwrap_or_else(|_| panic!("WS 数据面（{path}）第二条请求超时"));
        assert!(
            head2.starts_with("HTTP/1.1 200 OK"),
            "WS 数据面（{path}）第二条请求应 200：{head2}"
        );
        assert_eq!(String::from_utf8_lossy(&body2), "pong:GET:/ws-data2:");
    }
}

/// 通过 HTTP.sys 的 http-upgrade 传输完成控制登录 + 工作连接注册 + http 代理
/// 数据面（默认 `frp` 令牌 + 自定义 path）。
#[cfg(target_os = "windows")]
#[tokio::test]
async fn http_sys_http_upgrade_transport_data_path() {
    let (local, _accepts) = http_sys_echo_backend().await;
    let hs_port = free_port();
    let main_port = free_port();
    let listener = TcpListener::bind(("127.0.0.1", main_port)).await.unwrap();
    let server_upgrade = nfrp_common::http_upgrade::HttpUpgradeConfig {
        path: "/r28-hu".into(),
        upgrade: "frp".into(),
        ..Default::default()
    };
    let cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        bind_port: Some(main_port),
        vhost_http_port: Some(hs_port),
        tcp_mux: false,
        http_upgrade: server_upgrade.clone(),
        http_sys: http_sys_cfg_with_prefix(&format!("http://127.0.0.1:{hs_port}/")),
        token: TOKEN.into(),
        ..Default::default()
    };
    tokio::spawn(async move {
        if let Err(e) = serve_on(listener, Arc::new(cfg), Arc::new(Registry::unlimited())).await {
            eprintln!("HTTP.sys HTTP Upgrade 数据面测试服务端退出：{e:#}");
        }
    });
    tokio::time::sleep(Duration::from_millis(120)).await;

    let stream = TcpStream::connect(("127.0.0.1", hs_port)).await.unwrap();
    let upgraded = nfrp_common::http_upgrade::connect(stream, "127.0.0.1", &server_upgrade, &[])
        .await
        .expect("HTTP Upgrade 控制连接握手失败");
    let (mut conn, run_id, _udp, _caps) = conn::client_handshake(
        Box::pin(upgraded),
        WireVersion::V2,
        &nfrp_common::security::Credential::Token(TOKEN.to_string()),
        "e2e-hu-data",
        "hu-user",
        &empty_metas(),
        0,
        Default::default(),
    )
    .await
    .expect("HTTP Upgrade 控制登录失败");
    let resp = register_proxy(
        &mut conn,
        NewProxy {
            proxy_name: "site".into(),
            proxy_type: "http".into(),
            custom_domains: vec!["demo.example.com".into()],
            ..Default::default()
        },
    )
    .await;
    assert!(resp.error.is_empty(), "http 注册失败：{}", resp.error);
    spawn_http_upgrade_work_provider(conn, hs_port, run_id, local, server_upgrade);

    let mut s = TcpStream::connect(("127.0.0.1", hs_port)).await.unwrap();
    s.write_all(b"GET /hu-data HTTP/1.1\r\nHost: demo.example.com\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let (head, body) = tokio::time::timeout(Duration::from_secs(5), read_http_response(&mut s))
        .await
        .expect("HTTP Upgrade 数据面请求超时");
    assert!(
        head.starts_with("HTTP/1.1 200 OK"),
        "HTTP Upgrade 数据面应 200：{head}"
    );
    assert_eq!(String::from_utf8_lossy(&body), "pong:GET:/hu-data:");
}

// ---------------------------------------------------------------------------
// Round 26：Windows HTTP.sys offload（vhost HTTP / WS / HTTP Upgrade）
// ---------------------------------------------------------------------------

#[cfg(target_os = "windows")]
fn http_sys_cfg_with_prefix(prefix: &str) -> nfrp_common::config::HttpSysConfig {
    nfrp_common::config::HttpSysConfig {
        enable: true,
        http_url_prefixes: vec![prefix.to_string()],
        https_url_prefixes: Vec::new(),
    }
}

/// 返回一个逐请求回显 `method:path:body` 的 HTTP/1.1 keep-alive 后端，并记录
/// accept 次数（用于验证 HTTP.sys 桥没有破坏 HTTP 上游连接池）。
#[cfg(target_os = "windows")]
async fn http_sys_echo_backend() -> (SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts2 = accepts.clone();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            accepts2.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf: Vec<u8> = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    let head_end = loop {
                        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break i + 4;
                        }
                        let n = match s.read(&mut tmp).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        buf.extend_from_slice(&tmp[..n]);
                    };
                    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
                    let mut it = head.lines().next().unwrap_or("").split_whitespace();
                    let method = it.next().unwrap_or("").to_string();
                    let path = it.next().unwrap_or("/").to_string();
                    let cl = head
                        .lines()
                        .skip(1)
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    while buf.len() < head_end + cl {
                        let n = match s.read(&mut tmp).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        buf.extend_from_slice(&tmp[..n]);
                    }
                    let body = String::from_utf8_lossy(&buf[head_end..head_end + cl]).to_string();
                    buf.drain(..head_end + cl);
                    let out = format!("pong:{method}:{path}:{body}");
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{}",
                        out.len(),
                        out
                    );
                    if s.write_all(resp.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (addr, accepts)
}

/// 只接受 chunked 请求体的 keep-alive 回显后端：逐块解出 body，回
/// `pong:{method}:{path}:{body}`。用于验证 HTTP.sys 桥「重编码 chunked 请求
/// 体」时，终止块被 handler 读到后不会被误判成 early response。
#[cfg(target_os = "windows")]
async fn http_sys_chunked_echo_backend() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf: Vec<u8> = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    let head_end = loop {
                        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break i + 4;
                        }
                        let n = match s.read(&mut tmp).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        buf.extend_from_slice(&tmp[..n]);
                    };
                    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
                    let mut it = head.lines().next().unwrap_or("").split_whitespace();
                    let method = it.next().unwrap_or("").to_string();
                    let path = it.next().unwrap_or("/").to_string();
                    let mut cursor = head_end;
                    let mut body = Vec::new();
                    loop {
                        let line_end = loop {
                            if let Some(i) = buf[cursor..].windows(2).position(|w| w == b"\r\n") {
                                break cursor + i;
                            }
                            let n = match s.read(&mut tmp).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => n,
                            };
                            buf.extend_from_slice(&tmp[..n]);
                        };
                        let line = String::from_utf8_lossy(&buf[cursor..line_end]).to_string();
                        let size =
                            usize::from_str_radix(line.split(';').next().unwrap_or("").trim(), 16)
                                .unwrap_or(0);
                        cursor = line_end + 2;
                        if size == 0 {
                            // 跳过 trailers（含终止 CRLF）。
                            loop {
                                let trailer_end = loop {
                                    if let Some(i) =
                                        buf[cursor..].windows(2).position(|w| w == b"\r\n")
                                    {
                                        break cursor + i;
                                    }
                                    let n = match s.read(&mut tmp).await {
                                        Ok(0) | Err(_) => return,
                                        Ok(n) => n,
                                    };
                                    buf.extend_from_slice(&tmp[..n]);
                                };
                                let empty = trailer_end == cursor;
                                cursor = trailer_end + 2;
                                if empty {
                                    break;
                                }
                            }
                            break;
                        }
                        while buf.len() < cursor + size + 2 {
                            let n = match s.read(&mut tmp).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => n,
                            };
                            buf.extend_from_slice(&tmp[..n]);
                        }
                        body.extend_from_slice(&buf[cursor..cursor + size]);
                        cursor += size + 2;
                    }
                    buf.drain(..cursor);
                    let body_text = String::from_utf8_lossy(&body);
                    let out = format!("pong:{method}:{path}:{body_text}");
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{}",
                        out.len(),
                        out
                    );
                    if s.write_all(resp.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    addr
}

#[cfg(target_os = "windows")]
#[tokio::test]
async fn http_sys_vhost_get_post_keepalive_and_404() {
    use std::sync::atomic::Ordering;

    let (local, accepts) = http_sys_echo_backend().await;
    let vhost_port = free_port();
    let mut cfg = base_cfg();
    cfg.vhost_http_port = Some(vhost_port);
    cfg.http_sys = http_sys_cfg_with_prefix(&format!("http://127.0.0.1:{vhost_port}/"));
    let port = start_server(cfg).await;

    let (mut conn, run_id) = login(port, TOKEN, "web").await;
    let resp = register_proxy(
        &mut conn,
        NewProxy {
            proxy_name: "site".into(),
            proxy_type: "http".into(),
            custom_domains: vec!["demo.example.com".into()],
            ..Default::default()
        },
    )
    .await;
    assert!(resp.error.is_empty(), "http 注册失败：{}", resp.error);
    spawn_provider(conn, port, run_id, local);

    let mut s = TcpStream::connect(("127.0.0.1", vhost_port))
        .await
        .expect("连接 HTTP.sys vhost 端口");
    for (i, path) in ["/a", "/b"].iter().enumerate() {
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: demo.example.com\r\nConnection: keep-alive\r\n\r\n"
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let (head, body) = read_http_response(&mut s).await;
        assert!(
            head.starts_with("HTTP/1.1 200 OK"),
            "第 {i} 条应 200：{head}"
        );
        assert!(
            head.to_ascii_lowercase().contains("microsoft-httpapi"),
            "应由 HTTP.sys 应答：{head}"
        );
        assert_eq!(String::from_utf8_lossy(&body), format!("pong:GET:{path}:"));
    }
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        1,
        "HTTP.sys 桥里的两条 keep-alive 请求应复用同一个 HTTP 上游连接"
    );

    let post = "POST /post HTTP/1.1\r\nHost: demo.example.com\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nhello";
    s.write_all(post.as_bytes()).await.unwrap();
    let (_, body) = read_http_response(&mut s).await;
    assert_eq!(String::from_utf8_lossy(&body), "pong:POST:/post:hello");
    drop(s);

    let mut s404 = TcpStream::connect(("127.0.0.1", vhost_port)).await.unwrap();
    s404.write_all(b"GET / HTTP/1.1\r\nHost: unknown.example.com\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut raw = Vec::new();
    s404.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8_lossy(&raw).to_string();
    assert!(text.starts_with("HTTP/1.1 404"), "未知 Host 应 404：{text}");
}

#[cfg(target_os = "windows")]
#[tokio::test]
async fn http_sys_offload_websocket_transport_custom_path() {
    let hs_port = free_port();
    let main_port = free_port();
    let listener = TcpListener::bind(("127.0.0.1", main_port)).await.unwrap();
    let cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        bind_port: Some(main_port),
        tcp_mux: false,
        websocket: nfrp_common::ws::WebSocketConfig {
            path: "/hs-ws".into(),
            ..Default::default()
        },
        http_sys: http_sys_cfg_with_prefix(&format!("http://127.0.0.1:{hs_port}/")),
        token: TOKEN.into(),
        ..Default::default()
    };
    tokio::spawn(async move {
        if let Err(e) = serve_on(listener, Arc::new(cfg), Arc::new(Registry::unlimited())).await {
            eprintln!("HTTP.sys WS 测试服务端退出：{e:#}");
        }
    });
    tokio::time::sleep(Duration::from_millis(120)).await;

    let run_id = tokio::time::timeout(Duration::from_secs(5), ws_login(hs_port, TOKEN, "/hs-ws"))
        .await
        .expect("HTTP.sys WebSocket 登录超时")
        .expect("HTTP.sys WebSocket 登录失败");
    assert!(!run_id.is_empty());
}

#[cfg(target_os = "windows")]
async fn http_upgrade_login(
    hs_port: u16,
    token: &str,
    upgrade_cfg: &nfrp_common::http_upgrade::HttpUpgradeConfig,
) -> anyhow::Result<String> {
    let stream = TcpStream::connect(("127.0.0.1", hs_port)).await?;
    let upgraded = nfrp_common::http_upgrade::connect(stream, "127.0.0.1", upgrade_cfg, &[])
        .await
        .map_err(|e| anyhow::anyhow!("HTTP Upgrade 握手失败：{e}"))?;
    let (conn, run_id, _udp_binary, _caps) = conn::client_handshake(
        Box::pin(upgraded),
        WireVersion::V2,
        &nfrp_common::security::Credential::Token(token.to_string()),
        "e2e-http-upgrade",
        "hu-user",
        &empty_metas(),
        0,
        Default::default(),
    )
    .await?;
    drop(conn);
    Ok(run_id)
}

#[cfg(target_os = "windows")]
#[tokio::test]
async fn http_sys_offload_http_upgrade_transport_frp_and_ws_tokens() {
    let hs_port = free_port();
    let main_port = free_port();
    let listener = TcpListener::bind(("127.0.0.1", main_port)).await.unwrap();
    let server_upgrade = nfrp_common::http_upgrade::HttpUpgradeConfig {
        path: "/hs-hu".into(),
        upgrade: "frp".into(),
        ..Default::default()
    };
    let cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        bind_port: Some(main_port),
        tcp_mux: false,
        http_upgrade: server_upgrade,
        http_sys: http_sys_cfg_with_prefix(&format!("http://127.0.0.1:{hs_port}/")),
        token: TOKEN.into(),
        ..Default::default()
    };
    tokio::spawn(async move {
        if let Err(e) = serve_on(listener, Arc::new(cfg), Arc::new(Registry::unlimited())).await {
            eprintln!("HTTP.sys HTTP Upgrade 测试服务端退出：{e:#}");
        }
    });
    tokio::time::sleep(Duration::from_millis(120)).await;

    for token in ["frp", "websocket"] {
        let client_cfg = nfrp_common::http_upgrade::HttpUpgradeConfig {
            path: "/hs-hu".into(),
            upgrade: token.into(),
            ..Default::default()
        };
        let run_id = tokio::time::timeout(
            Duration::from_secs(5),
            http_upgrade_login(hs_port, TOKEN, &client_cfg),
        )
        .await
        .unwrap_or_else(|_| panic!("HTTP.sys http-upgrade({token}) 登录超时"))
        .unwrap_or_else(|e| panic!("HTTP.sys http-upgrade({token}) 登录失败：{e:#}"));
        assert!(!run_id.is_empty());
    }
}

#[cfg(target_os = "windows")]
#[tokio::test]
async fn http_sys_ws_path_with_query_and_non_get_still_reaches_vhost() {
    let (local, _accepts) = http_sys_echo_backend().await;
    let vhost_port = free_port();
    let mut cfg = base_cfg();
    cfg.vhost_http_port = Some(vhost_port);
    cfg.websocket.path = "/wsq".into();
    cfg.http_sys = http_sys_cfg_with_prefix(&format!("http://127.0.0.1:{vhost_port}/"));
    let port = start_server(cfg).await;
    let (mut conn, run_id) = login(port, TOKEN, "web").await;
    let resp = register_proxy(
        &mut conn,
        NewProxy {
            proxy_name: "site".into(),
            proxy_type: "http".into(),
            custom_domains: vec!["demo.example.com".into()],
            ..Default::default()
        },
    )
    .await;
    assert!(resp.error.is_empty(), "http 注册失败：{}", resp.error);
    spawn_provider(conn, port, run_id, local);

    // 与 raw 主端口 `GET {path} ` 精确口径一致：带 query / 非 GET 是普通 vhost 请求。
    let mut s = TcpStream::connect(("127.0.0.1", vhost_port)).await.unwrap();
    s.write_all(b"GET /wsq?x=1 HTTP/1.1\r\nHost: demo.example.com\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8_lossy(&raw).to_string();
    assert!(
        text.starts_with("HTTP/1.1 200 OK"),
        "query 路径应走 vhost：{text}"
    );
    assert!(
        text.ends_with("pong:GET:/wsq?x=1:"),
        "query 必须完整转发：{text}"
    );

    let mut s = TcpStream::connect(("127.0.0.1", vhost_port)).await.unwrap();
    s.write_all(
        b"POST /wsq HTTP/1.1\r\nHost: demo.example.com\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
    )
    .await
    .unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8_lossy(&raw).to_string();
    assert!(
        text.starts_with("HTTP/1.1 200 OK"),
        "非 GET 的 /wsq 应走 vhost：{text}"
    );
    assert!(
        text.ends_with("pong:POST:/wsq:hello"),
        "body 必须完整转发：{text}"
    );

    // 精确 `GET /wsq` 且无 Upgrade：仍是 WebSocket 升级入口（与 raw 语义一致）。
    let mut s = TcpStream::connect(("127.0.0.1", vhost_port)).await.unwrap();
    s.write_all(b"GET /wsq HTTP/1.1\r\nHost: demo.example.com\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8_lossy(&raw).to_string();
    assert!(
        text.starts_with("HTTP/1.1 400"),
        "裸 GET /wsq 应由 WS 握手拒绝：{text}"
    );
}

#[cfg(target_os = "windows")]
#[tokio::test]
async fn http_sys_vhost_hop_headers_cl0_truncated_and_many_headers() {
    let local = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let head_end = loop {
                        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break i + 4;
                        }
                        let n = match s.read(&mut tmp).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        buf.extend_from_slice(&tmp[..n]);
                    };
                    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
                    let path = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                    if path == "/trunc" {
                        let _ = s
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\nConnection: keep-alive\r\n\r\nshort",
                            )
                            .await;
                        return;
                    }
                    if path == "/many" {
                        let mut resp = String::from(
                            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n",
                        );
                        for i in 0..300 {
                            resp.push_str(&format!("X-Many-{i}: v\r\n"));
                        }
                        resp.push_str("\r\nok");
                        let _ = s.write_all(resp.as_bytes()).await;
                        return;
                    }
                    // /cl0hop: 回显 X-Hop 是否泄漏 + Content-Length 是否保留。
                    let has_hop = head
                        .lines()
                        .skip(1)
                        .any(|l| l.to_ascii_lowercase().starts_with("x-hop:"));
                    let cl = head
                        .lines()
                        .skip(1)
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().to_string())
                        })
                        .unwrap_or_else(|| "none".into());
                    let out = format!("hop={};cl={cl}", if has_hop { "1" } else { "0" });
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        out.len(),
                        out
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });
        addr
    };

    let vhost_port = free_port();
    let mut cfg = base_cfg();
    cfg.vhost_http_port = Some(vhost_port);
    cfg.http_sys = http_sys_cfg_with_prefix(&format!("http://127.0.0.1:{vhost_port}/"));
    let port = start_server(cfg).await;
    let (mut conn, run_id) = login(port, TOKEN, "web").await;
    let resp = register_proxy(
        &mut conn,
        NewProxy {
            proxy_name: "site".into(),
            proxy_type: "http".into(),
            custom_domains: vec!["demo.example.com".into()],
            ..Default::default()
        },
    )
    .await;
    assert!(resp.error.is_empty(), "http 注册失败：{}", resp.error);
    spawn_provider(conn, port, run_id, local);

    // (1) Connection-nominated hop header 不得泄漏；CL:0 保留给上游。
    let mut s = TcpStream::connect(("127.0.0.1", vhost_port)).await.unwrap();
    s.write_all(
        b"POST /cl0hop HTTP/1.1\r\nHost: demo.example.com\r\n\
          Connection: keep-alive, X-Hop\r\nX-Hop: secret\r\nContent-Length: 0\r\n\r\n",
    )
    .await
    .unwrap();
    let (head, body) = read_http_response(&mut s).await;
    assert!(head.starts_with("HTTP/1.1 200 OK"), "cl0hop 应 200：{head}");
    assert!(
        body == b"hop=0;cl=0",
        "X-Hop 应被剥离、Content-Length:0 应保留：{body:?}"
    );
    drop(s);

    // (2) 上游 CL 未满足就关闭：桥必须关闭连接，不能把 keep-alive 客户端挂住。
    let mut s = TcpStream::connect(("127.0.0.1", vhost_port)).await.unwrap();
    s.write_all(b"GET /trunc HTTP/1.1\r\nHost: demo.example.com\r\nConnection: keep-alive\r\n\r\n")
        .await
        .unwrap();
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut raw))
        .await
        .expect("截断的上游响应把 keep-alive 客户端挂住了")
        .unwrap();
    let text = String::from_utf8_lossy(&raw).to_string();
    assert!(
        text.starts_with("HTTP/1.1 200 OK"),
        "截断响应仍应保留上游 200：{text}"
    );
    assert!(text.ends_with("short"), "已收到的 body 应保留：{text}");

    // (3) 300 个响应头（超过旧的 256 硬上限）必须原样转发。
    let mut s = TcpStream::connect(("127.0.0.1", vhost_port)).await.unwrap();
    s.write_all(b"GET /many HTTP/1.1\r\nHost: demo.example.com\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8_lossy(&raw).to_string();
    assert!(
        text.starts_with("HTTP/1.1 200 OK"),
        "300 headers 应 200：{text}"
    );
    assert!(text.ends_with("ok"), "body 应为 ok");
    assert_eq!(
        text.to_ascii_lowercase().matches("\r\nx-many-").count(),
        300,
        "300 个响应头必须全部到达"
    );
}

/// 回归（review finding #1）：HTTP.sys 桥的 handler/body-reader 曾各占一个
/// Tokio blocking pool 线程，默认 512 线程 ⇒ 256 个慢上传就能把全部 HTTP.sys
/// 流量饿死。现在改用独立 OS 线程；>256 个只发了一半 body 的上传打开时，
/// 新的普通 GET 必须立刻 200。
#[cfg(target_os = "windows")]
#[tokio::test]
async fn http_sys_slow_uploads_beyond_256_do_not_starve_get() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    const SLOW: usize = 280;
    let active = Arc::new(AtomicUsize::new(0));
    let active2 = active.clone();
    let local = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                let active = active2.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let head_end = loop {
                        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break i + 4;
                        }
                        let n = match s.read(&mut tmp).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        buf.extend_from_slice(&tmp[..n]);
                    };
                    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
                    let path = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                    if path == "/normal" {
                        let _ = s
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                            )
                            .await;
                        return;
                    }
                    let cl = head
                        .lines()
                        .skip(1)
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    // 请求头已到、body 不完整：此时占住 handler/body reader。
                    active.fetch_add(1, Ordering::SeqCst);
                    while buf.len() < head_end + cl {
                        let n = match s.read(&mut tmp).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        buf.extend_from_slice(&tmp[..n]);
                    }
                    let _ = s
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndone",
                        )
                        .await;
                });
            }
        });
        addr
    };

    let vhost_port = free_port();
    let mut cfg = base_cfg();
    cfg.vhost_http_port = Some(vhost_port);
    cfg.http_sys = http_sys_cfg_with_prefix(&format!("http://127.0.0.1:{vhost_port}/"));
    let port = start_server(cfg).await;
    let (mut conn, run_id) = login(port, TOKEN, "web").await;
    let resp = register_proxy(
        &mut conn,
        NewProxy {
            proxy_name: "site".into(),
            proxy_type: "http".into(),
            custom_domains: vec!["demo.example.com".into()],
            ..Default::default()
        },
    )
    .await;
    assert!(resp.error.is_empty(), "http 注册失败：{}", resp.error);
    spawn_provider(conn, port, run_id, local);

    let mut slow = Vec::with_capacity(SLOW);
    for _ in 0..SLOW {
        let mut s = TcpStream::connect(("127.0.0.1", vhost_port)).await.unwrap();
        s.write_all(
            b"POST /slow HTTP/1.1\r\nHost: demo.example.com\r\nContent-Length: 11\r\nConnection: close\r\n\r\nhello",
        )
        .await
        .unwrap();
        slow.push(s);
    }
    // 等后端看到所有请求头（即所有 handler 都进入等待 body 的状态）。
    for _ in 0..200 {
        if active.load(Ordering::SeqCst) >= SLOW {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        active.load(Ordering::SeqCst),
        SLOW,
        "所有 {SLOW} 个慢上传都应被 handler 接收"
    );

    let mut fast = TcpStream::connect(("127.0.0.1", vhost_port)).await.unwrap();
    fast.write_all(b"GET /normal HTTP/1.1\r\nHost: demo.example.com\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), fast.read_to_end(&mut raw))
        .await
        .expect("慢上传占满时 GET 被阻塞")
        .unwrap();
    let text = String::from_utf8_lossy(&raw).to_string();
    assert!(
        text.starts_with("HTTP/1.1 200 OK") && text.ends_with("ok"),
        "GET 应 200：{text}"
    );

    for s in &mut slow {
        s.write_all(b" world").await.unwrap();
    }
    for s in &mut slow {
        let (head, body) = read_http_response(s).await;
        assert!(head.starts_with("HTTP/1.1 200 OK") && body == b"done");
    }
}

#[cfg(target_os = "windows")]
#[tokio::test]
async fn http_sys_vhost_handles_chunked_response_and_drops_103_hints() {
    let local = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let head_end = loop {
                        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break i + 4;
                        }
                        let n = match s.read(&mut tmp).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        buf.extend_from_slice(&tmp[..n]);
                    };
                    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
                    let path = head.split_whitespace().nth(1).unwrap_or("/").to_string();
                    if path == "/chunked-req" {
                        loop {
                            if let Some(i) = buf[head_end..]
                                .windows(7)
                                .position(|w| w == b"\r\n0\r\n\r\n")
                            {
                                let wire =
                                    String::from_utf8_lossy(&buf[head_end..head_end + i + 7])
                                        .to_string();
                                let out = format!("chunked-wire:{wire}");
                                let resp = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                    out.len(),
                                    out
                                );
                                let _ = s.write_all(resp.as_bytes()).await;
                                return;
                            }
                            let n = match s.read(&mut tmp).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => n,
                            };
                            buf.extend_from_slice(&tmp[..n]);
                        }
                    }
                    if path == "/early" {
                        let _ = s
                            .write_all(
                                b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\n",
                            )
                            .await;
                        let _ = s
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nfinal",
                            )
                            .await;
                    } else {
                        let _ = s
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n",
                            )
                            .await;
                    }
                });
            }
        });
        addr
    };

    let vhost_port = free_port();
    let mut cfg = base_cfg();
    cfg.vhost_http_port = Some(vhost_port);
    cfg.http_sys = http_sys_cfg_with_prefix(&format!("http://127.0.0.1:{vhost_port}/"));
    let port = start_server(cfg).await;
    let (mut conn, run_id) = login(port, TOKEN, "web").await;
    let resp = register_proxy(
        &mut conn,
        NewProxy {
            proxy_name: "site".into(),
            proxy_type: "http".into(),
            custom_domains: vec!["demo.example.com".into()],
            ..Default::default()
        },
    )
    .await;
    assert!(resp.error.is_empty(), "http 注册失败：{}", resp.error);
    spawn_provider(conn, port, run_id, local);

    let mut s = TcpStream::connect(("127.0.0.1", vhost_port)).await.unwrap();
    s.write_all(b"GET /early HTTP/1.1\r\nHost: demo.example.com\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8_lossy(&raw).to_string();
    assert!(
        text.starts_with("HTTP/1.1 200 OK"),
        "HTTP.sys 端最终响应应为 200：{text}"
    );
    assert!(text.ends_with("final"), "最终响应体必须完整：{text}");
    assert!(
        !text.contains("103 Early Hints"),
        "HTTP.sys 桥应丢弃无法发送的 103：{text}"
    );

    let mut s = TcpStream::connect(("127.0.0.1", vhost_port)).await.unwrap();
    s.write_all(b"GET /chunked HTTP/1.1\r\nHost: demo.example.com\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8_lossy(&raw).to_string();
    assert!(
        text.starts_with("HTTP/1.1 200 OK"),
        "chunked 应 200：{text}"
    );
    assert!(
        text.to_ascii_lowercase()
            .contains("transfer-encoding: chunked"),
        "必须保留 chunked framing：{text}"
    );
    assert!(
        text.contains("5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"),
        "chunked 体必须原样到达：{text}"
    );

    // 反方向：客户端以 chunked 上传，HTTP.sys 解块后由桥重编码成合法 chunked
    // 请求转给现有 handle_http / 上游。
    let mut s = TcpStream::connect(("127.0.0.1", vhost_port)).await.unwrap();
    let chunked_req: &[u8] = b"POST /chunked-req HTTP/1.1\r\nHost: demo.example.com\r\n\
          Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n\
          5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
    s.write_all(chunked_req).await.unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8_lossy(&raw).to_string();
    assert!(
        text.starts_with("HTTP/1.1 200 OK"),
        "chunked 上传应 200：{text}"
    );
    assert!(
        text.contains("chunked-wire:b\r\nhello world\r\n0\r\n\r\n")
            || text.contains("chunked-wire:5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"),
        "HTTP.sys 解块后的 body 必须被桥重新编码成合法 chunked 上游请求：{text}"
    );
}

#[cfg(target_os = "windows")]
#[tokio::test]
async fn http_sys_vhost_upgrade_101_relays_raw_bytes() {
    let local = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let head_end = loop {
                        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break i + 4;
                        }
                        let n = match s.read(&mut tmp).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        buf.extend_from_slice(&tmp[..n]);
                    };
                    let _head = String::from_utf8_lossy(&buf[..head_end]).to_string();
                    let _ = s
                        .write_all(
                            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
                        )
                        .await;
                    let mut got = vec![0u8; 4096];
                    loop {
                        let n = match s.read(&mut got).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        if s.write_all(&got[..n]).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        addr
    };

    let vhost_port = free_port();
    let mut cfg = base_cfg();
    cfg.vhost_http_port = Some(vhost_port);
    cfg.http_sys = http_sys_cfg_with_prefix(&format!("http://127.0.0.1:{vhost_port}/"));
    let port = start_server(cfg).await;
    let (mut conn, run_id) = login(port, TOKEN, "web").await;
    let resp = register_proxy(
        &mut conn,
        NewProxy {
            proxy_name: "site".into(),
            proxy_type: "http".into(),
            custom_domains: vec!["demo.example.com".into()],
            ..Default::default()
        },
    )
    .await;
    assert!(resp.error.is_empty(), "http 注册失败：{}", resp.error);
    spawn_provider(conn, port, run_id, local);

    let mut s = TcpStream::connect(("127.0.0.1", vhost_port)).await.unwrap();
    s.write_all(
        b"GET /ws HTTP/1.1\r\nHost: demo.example.com\r\nUpgrade: websocket\r\n\
          Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
          Sec-WebSocket-Version: 13\r\n\r\n",
    )
    .await
    .unwrap();
    let head = read_http_head(&mut s).await;
    let lower = head.to_ascii_lowercase();
    assert!(
        head.starts_with("HTTP/1.1 101 Switching Protocols\r\n"),
        "vhost 101 失败：{head}"
    );
    assert!(
        lower.contains("\r\nupgrade: websocket\r\n"),
        "101 缺 Upgrade：{head}"
    );
    assert!(
        lower.contains("\r\nconnection: upgrade\r\n"),
        "101 缺 Connection: Upgrade：{head}"
    );
    s.write_all(b"raw-vhost-upgrade-bytes").await.unwrap();
    let mut got = vec![0u8; b"raw-vhost-upgrade-bytes".len()];
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut got))
        .await
        .expect("HTTP.sys vhost 101 裸字节回显超时")
        .expect("HTTP.sys vhost 101 裸字节回显失败");
    assert_eq!(got, b"raw-vhost-upgrade-bytes");

    // 上游也可以在**没有 Upgrade 请求头**的普通 GET 上回 101；桥必须惰性
    // 启动读泵，否则客户端 101 之后发的字节永远到不了上游。
    let mut s = TcpStream::connect(("127.0.0.1", vhost_port)).await.unwrap();
    s.write_all(b"GET /ws HTTP/1.1\r\nHost: demo.example.com\r\nConnection: keep-alive\r\n\r\n")
        .await
        .unwrap();
    let head = read_http_head(&mut s).await;
    assert!(
        head.starts_with("HTTP/1.1 101 Switching Protocols\r\n"),
        "无 Upgrade 的 101 失败：{head}"
    );
    s.write_all(b"PING-AFTER-101").await.unwrap();
    let mut got = vec![0u8; b"PING-AFTER-101".len()];
    tokio::time::timeout(Duration::from_secs(5), s.read_exact(&mut got))
        .await
        .expect("无 Upgrade 101 回显超时")
        .expect("无 Upgrade 101 回显失败");
    assert_eq!(got, b"PING-AFTER-101");
}

#[cfg(target_os = "windows")]
#[tokio::test]
async fn http_sys_invalid_prefix_or_disabled_falls_back_to_raw() {
    // 无效 URL 前缀：HTTP.sys 不接管，raw vhost listener 必须照常工作。
    let local = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                tokio::spawn(async move {
                    let mut b = [0u8; 2048];
                    let n = s.read(&mut b).await.unwrap_or(0);
                    let path = String::from_utf8_lossy(&b[..n])
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or("/")
                        .to_string();
                    let body = format!("raw:{path}");
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });
        addr
    };

    for (label, mut cfg) in [
        ("invalid-prefix", {
            let mut c = base_cfg();
            c.http_sys.http_url_prefixes = vec!["ftp://bad/".into(), "not-a-url".into()];
            c
        }),
        ("disabled", {
            let mut c = base_cfg();
            c.http_sys.enable = false;
            c
        }),
    ] {
        let vhost_port = free_port();
        cfg.vhost_http_port = Some(vhost_port);
        let port = start_server(cfg).await;
        let (mut conn, run_id) = login(port, TOKEN, "web").await;
        let resp = register_proxy(
            &mut conn,
            NewProxy {
                proxy_name: "site".into(),
                proxy_type: "http".into(),
                custom_domains: vec!["demo.example.com".into()],
                ..Default::default()
            },
        )
        .await;
        assert!(
            resp.error.is_empty(),
            "{label}: http 注册失败：{}",
            resp.error
        );
        spawn_provider(conn, port, run_id, local);

        let mut s = TcpStream::connect(("127.0.0.1", vhost_port)).await.unwrap();
        s.write_all(
            b"GET /fallback HTTP/1.1\r\nHost: demo.example.com\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut raw = Vec::new();
        s.read_to_end(&mut raw).await.unwrap();
        let text = String::from_utf8_lossy(&raw).to_string();
        assert!(
            text.starts_with("HTTP/1.1 200 OK"),
            "{label}: raw 回退应成功：{text}"
        );
        assert!(text.ends_with("raw:/fallback"), "{label}: 后端路径：{text}");
        assert!(
            !text.to_ascii_lowercase().contains("microsoft-httpapi"),
            "{label}: 应走 raw listener，而不是 HTTP.sys：{text}"
        );
    }
}

/// HTTP.sys HTTPS + TLS 终止 + HTTP 路由：需要预先用管理员在
/// `LocalMachine\My` 导入证书并 `netsh http add sslcert hostnameport=localhost:PORT`。
/// 没有绑定时测试跳过（记录到 stderr），设置了
/// `NFRP_HTTP_SYS_HTTPS_PORT=PORT` 才执行。
#[cfg(target_os = "windows")]
#[tokio::test]
async fn http_sys_https_offload_when_ssl_bound() {
    let Ok(port_str) = std::env::var("NFRP_HTTP_SYS_HTTPS_PORT") else {
        eprintln!("跳过 HTTP.sys HTTPS 测试：未设置 NFRP_HTTP_SYS_HTTPS_PORT");
        return;
    };
    let Ok(hs_port) = port_str.parse::<u16>() else {
        panic!("NFRP_HTTP_SYS_HTTPS_PORT 非法: {port_str:?}");
    };

    let local = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                tokio::spawn(async move {
                    let mut b = [0u8; 2048];
                    let n = s.read(&mut b).await.unwrap_or(0);
                    let path = String::from_utf8_lossy(&b[..n])
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or("/")
                        .to_string();
                    let body = format!("https-http-sys:{path}");
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });
        addr
    };

    let mut cfg = base_cfg();
    cfg.vhost_http_port = Some(free_port());
    cfg.http_sys = nfrp_common::config::HttpSysConfig {
        enable: true,
        http_url_prefixes: Vec::new(),
        https_url_prefixes: vec![format!("https://localhost:{hs_port}/")],
    };
    let port = start_server(cfg).await;
    let (mut conn, run_id) = login(port, TOKEN, "web").await;
    let resp = register_proxy(
        &mut conn,
        NewProxy {
            proxy_name: "site".into(),
            proxy_type: "http".into(),
            custom_domains: vec!["localhost".into()],
            ..Default::default()
        },
    )
    .await;
    assert!(resp.error.is_empty(), "http 注册失败：{}", resp.error);
    spawn_provider(conn, port, run_id, local);

    let out = tokio::task::spawn_blocking(move || {
        std::process::Command::new("curl.exe")
            .args([
                "-sS",
                "-k",
                "--max-time",
                "10",
                "--resolve",
                &format!("localhost:{hs_port}:127.0.0.1"),
                &format!("https://localhost:{hs_port}/https-test"),
            ])
            .output()
    })
    .await
    .unwrap()
    .expect("运行 curl.exe 失败");
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(
        out.status.success() && text.contains("https-http-sys:/https-test"),
        "HTTP.sys HTTPS 应终止 TLS 并转发 http 路由：stdout={text:?} stderr={:?}",
        String::from_utf8_lossy(&out.stderr)
    );
}
