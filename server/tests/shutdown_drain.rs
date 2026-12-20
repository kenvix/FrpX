//! Round 28：优雅关闭的**有界排空**回归测试。
//!
//! 背景：官方 frp v0.72.1 收到 SIGINT 时由 Go 运行时直接终止进程，并不排空
//! 在途连接；FrpX 的 `serve_on_with` 原先也只是退出主 accept 循环后让
//! `StartupTasks` abort 掉监听任务，detached 的 relay / vhost 连接当场被切。
//! Round 27 给 Windows HTTP.sys 加了 5s drain；这里覆盖同一语义在 raw TCP
//! proxy 与 vhost 上的实现：
//!
//! 1. 收到关闭信号后停止接受新连接（listener 立刻关闭）；
//! 2. 在途 relay / vhost 请求在宽限期内**完整送达**，随后 shutdown 很快返回
//!    （不用等满宽限期）；
//! 3. 宽限期到仍未结束的 relay 被**显式 abort**，shutdown 在宽限期附近返回，
//!    不会挂死；用户连接随之关闭。
//!
//! 测试用 `serve_on_with_shutdown`（`serve_on_with` 的可注入版本）触发关闭，
//! 不向测试进程发真正的 Ctrl+C。生产入口 `serve_on_with` 使用
//! `util::shutdown_signal()` 与 `DRAIN_GRACE`（5s），信号语义与这里一致。

use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant},
};

use frpx_common::{
    config::ServerConfig,
    frp::{
        conn::{self, FrpConn},
        msg::{FrpMessage, NewProxy, NewProxyResp},
        WireVersion,
    },
    util,
};
use frpx_server::{serve_on_with_shutdown, Registry, ServeExtras};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{oneshot, Notify},
    task::JoinHandle,
};

const TOKEN: &str = "shutdown-drain-token";

type ServerHandle = JoinHandle<anyhow::Result<()>>;

fn empty_metas() -> HashMap<String, String> {
    HashMap::new()
}

/// 本测试进程内已经发出去的端口，避免并行用例互相抢同一个号。
fn claimed_ports() -> &'static Mutex<HashSet<u16>> {
    static PORTS: OnceLock<Mutex<HashSet<u16>>> = OnceLock::new();
    PORTS.get_or_init(|| Mutex::new(HashSet::new()))
}

fn free_port() -> u16 {
    for _ in 0..128 {
        let port = std::net::TcpListener::bind(("127.0.0.1", 0))
            .expect("bind ephemeral")
            .local_addr()
            .expect("local_addr")
            .port();
        if claimed_ports().lock().expect("claimed_ports").insert(port) {
            return port;
        }
    }
    panic!("找不到空闲 TCP 端口");
}

fn base_cfg() -> ServerConfig {
    ServerConfig {
        bind_addr: "127.0.0.1".into(),
        token: TOKEN.to_string(),
        // 测试的是 raw listener（vhost / TCP proxy）的排空路径；Windows 上
        // HTTP.sys 默认开启，若不关掉 vhost 端口会被 HTTP.sys 接管，走的
        // 是另一条（Round 27 已覆盖的）drain 路径。
        http_sys: frpx_common::config::HttpSysConfig {
            enable: false,
            ..Default::default()
        },
        ..Default::default()
    }
}

/// 在 `127.0.0.1:0` 上起一个带注入关闭信号的 `serve_on_with_shutdown`。
///
/// 返回 `(主端口, 关闭信号发送端, 服务端任务)`。`drain_grace` 是本次测试
/// 使用的排空宽限期（生产是 5s；测试用较短值保持快且确定）。
async fn start_server(
    cfg: ServerConfig,
    drain_grace: Duration,
) -> (u16, oneshot::Sender<()>, ServerHandle) {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind main listener");
    let port = listener.local_addr().expect("local_addr").port();
    start_server_with_listener(listener, port, cfg, drain_grace).await
}

async fn start_server_on(
    port: u16,
    cfg: ServerConfig,
    drain_grace: Duration,
) -> (u16, oneshot::Sender<()>, ServerHandle) {
    let listener = TcpListener::bind(("127.0.0.1", port))
        .await
        .expect("bind fixed main listener");
    start_server_with_listener(listener, port, cfg, drain_grace).await
}

async fn start_server_with_listener(
    listener: TcpListener,
    port: u16,
    cfg: ServerConfig,
    drain_grace: Duration,
) -> (u16, oneshot::Sender<()>, ServerHandle) {
    let registry = Arc::new(Registry::unlimited());
    let (tx, rx) = oneshot::channel::<()>();
    let handle = tokio::spawn(async move {
        serve_on_with_shutdown(
            listener,
            Arc::new(cfg),
            registry,
            ServeExtras::default(),
            async move {
                // `tx` drop（测试结束）也等价于收到关闭信号，避免遗留任务。
                let _ = rx.await;
            },
            drain_grace,
        )
        .await
    });
    // 给主 accept 循环一点时间真正进入 accept（与 e2e 的既有做法一致）。
    tokio::time::sleep(Duration::from_millis(80)).await;
    (port, tx, handle)
}

async fn login(port: u16, user: &str) -> (FrpConn, String) {
    let stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect server");
    let (conn, run_id, _udp_binary, _caps) = conn::client_handshake(
        Box::pin(stream),
        WireVersion::V2,
        &frpx_common::security::Credential::Token(TOKEN.to_string()),
        "shutdown-drain-client",
        user,
        &empty_metas(),
        0,
        Default::default(),
    )
    .await
    .expect("frp handshake");
    (conn, run_id)
}

/// 注册代理（与 e2e 的同名 helper 同款：注册期间可能先插入 ReqWorkConn）。
async fn register_proxy(conn: &mut FrpConn, proxy: NewProxy) -> NewProxyResp {
    conn.send_msg(&FrpMessage::NewProxy(proxy))
        .await
        .expect("send NewProxy");
    loop {
        if let FrpMessage::NewProxyResp(resp) = conn
            .recv_msg()
            .await
            .expect("read server message")
            .expect("control connection closed")
        {
            return resp;
        }
    }
}

/// 控制连接后台任务：响应 ReqWorkConn，为每条工作连接连到 `local` 并转发。
fn spawn_provider(conn: FrpConn, port: u16, run_id: String, local: SocketAddr) {
    tokio::spawn(async move {
        let mut conn = conn;
        while let Ok(Some(msg)) = conn.recv_msg().await {
            if matches!(msg, FrpMessage::ReqWorkConn) {
                let run_id = run_id.clone();
                tokio::spawn(async move {
                    if let Err(e) = serve_work_conn(port, &run_id, local).await {
                        // 关闭/强制中止时工作连接被切是预期行为，不当作失败。
                        eprintln!("work conn ended: {e:#}");
                    }
                });
            }
        }
    });
}

/// 客户端侧工作连接：NewWorkConn -> StartWorkConn -> 连内网 -> 双向转发。
async fn serve_work_conn(port: u16, run_id: &str, local: SocketAddr) -> anyhow::Result<()> {
    let stream = TcpStream::connect(("127.0.0.1", port)).await?;
    let ts = util::now_unix_secs() as i64;
    let (mut work, leftover, _start) =
        conn::client_work_conn(Box::pin(stream), WireVersion::V2, run_id, TOKEN, ts).await?;
    let mut dst = TcpStream::connect(local).await?;
    if !leftover.is_empty() {
        dst.write_all(&leftover).await?;
    }
    util::relay_between(&mut work, &mut dst).await?;
    Ok(())
}

/// 一个"故意迟到"的 TCP 后端：读到请求字节后 `seen.notify_one()`，等
/// `release.notify_one()` 再写 `reply` 并关闭。
async fn delayed_tcp_backend(reply: &'static [u8]) -> (SocketAddr, Arc<Notify>, Arc<Notify>) {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind backend");
    let addr = listener.local_addr().expect("backend addr");
    let seen = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let seen2 = seen.clone();
    let release2 = release.clone();
    tokio::spawn(async move {
        let Ok((mut s, _)) = listener.accept().await else {
            return;
        };
        let mut buf = [0u8; 64];
        if s.read(&mut buf).await.unwrap_or(0) > 0 {
            seen2.notify_one();
        }
        // 等到测试确认"在途 → 已触发关闭"之后再回包。
        release2.notified().await;
        let _ = s.write_all(reply).await;
        let _ = s.shutdown().await;
    });
    (addr, seen, release)
}

/// 一个"读走请求但不回包"的 TCP 后端：连接一直保持到测试结束。
async fn stuck_tcp_backend() -> (SocketAddr, Arc<Notify>) {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind backend");
    let addr = listener.local_addr().expect("backend addr");
    let seen = Arc::new(Notify::new());
    let seen2 = seen.clone();
    tokio::spawn(async move {
        let Ok((mut s, _)) = listener.accept().await else {
            return;
        };
        let mut buf = [0u8; 64];
        if s.read(&mut buf).await.unwrap_or(0) > 0 {
            seen2.notify_one();
        }
        // 故意既不回包也不关连接：relay 会一直挂到宽限期结束被 abort。
        std::future::pending::<()>().await;
        drop(s);
    });
    (addr, seen)
}

/// 现在是否已经不再接受新连接？
///
/// 注意 Windows 回环：connect 到一个**已关闭**的端口不一定立刻失败 —— 系统
/// 可能 SYN 重试 ~2s 才报错。因此用短 timeout 包住 connect：
/// * 立刻连上（`Ok(Ok(_))`）⇒ listener 还活着、还在 accept；
/// * 报错或 300ms 内连不上 ⇒ 视为已停止接受新连接。
async fn refuses_new_connections(port: u16) -> bool {
    match tokio::time::timeout(
        Duration::from_millis(300),
        TcpStream::connect(("127.0.0.1", port)),
    )
    .await
    {
        Ok(Ok(stream)) => {
            drop(stream);
            false
        }
        Ok(Err(_)) => true,
        Err(_) => true,
    }
}

/// 等到 `port` 不再接受新连接（listener 已被关闭）；超时则 panic。
async fn wait_until_refused(port: u16) {
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        if refuses_new_connections(port).await {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "关闭信号已发出 2s，端口 {port} 仍在接受新连接"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Round 28 核心用例：在途 TCP proxy relay 必须在关闭时**被排空**。
///
/// 触发关闭时后端正握着请求不回包：
/// * 新连接立刻被拒绝（listener 已关闭）；
/// * shutdown 不会提前返回（在途 relay 还没结束）；
/// * 后端回包后，用户完整收到响应，shutdown 随后很快返回（不用等满宽限期）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_drains_inflight_tcp_proxy_response() {
    let grace = Duration::from_secs(3);
    let (port, tx, mut server) = start_server(base_cfg(), grace).await;
    let (mut ctrl, run_id) = login(port, "alice").await;
    let remote_port = free_port();
    let resp = register_proxy(
        &mut ctrl,
        NewProxy {
            proxy_name: "svc".into(),
            proxy_type: "tcp".into(),
            remote_port,
            ..Default::default()
        },
    )
    .await;
    assert!(resp.error.is_empty(), "tcp proxy 注册失败：{}", resp.error);

    let (backend, seen, release) = delayed_tcp_backend(b"PONG-drained").await;
    spawn_provider(ctrl, port, run_id, backend);

    let mut user = TcpStream::connect(("127.0.0.1", remote_port))
        .await
        .expect("connect proxy port");
    user.write_all(b"PING").await.expect("write request");
    // 半关写方向（真实 HTTP / 请求-响应流量常见）：让用户→后端的复制先收尾，
    // 后端仍握着连接、等 release 之后才回包。
    user.shutdown().await.expect("half-close user write");
    tokio::time::timeout(Duration::from_secs(3), seen.notified())
        .await
        .expect("backend never saw the in-flight request");

    let at = Instant::now();
    tx.send(()).expect("send shutdown signal");

    // 1) 停止接受新连接：proxy listener 在排空期间就应关闭。
    wait_until_refused(remote_port).await;
    // 2) 在途 relay 还没结束 → shutdown 不能已经返回。
    let early = tokio::time::timeout(Duration::from_millis(150), &mut server).await;
    assert!(
        early.is_err(),
        "shutdown returned while the in-flight relay was still waiting for its backend"
    );

    // 3) 放行后端；用户应收到完整响应。
    release.notify_one();
    let mut got = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), user.read_to_end(&mut got))
        .await
        .expect("drained response never arrived")
        .expect("read drained response");
    assert_eq!(got, b"PONG-drained", "在途响应必须完整送达，不能被截断");

    // 4) relay 结束后 shutdown 很快收尾（不是等满 3s grace）。
    let result = tokio::time::timeout(Duration::from_secs(2), server)
        .await
        .expect("shutdown did not return after the relay finished")
        .expect("server task panicked");
    result.expect("server should exit cleanly after draining");
    let elapsed = at.elapsed();
    assert!(
        elapsed < Duration::from_millis(2000),
        "排空完成后 shutdown 应很快返回（grace=3s，实际 {elapsed:?}）"
    );
}

/// Round 28 核心用例：卡住的在途连接不能把 Ctrl+C 拖到无限；宽限期到必须
/// 显式中止，并且在有界时间内返回。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_is_bounded_and_aborts_stuck_tcp_relay() {
    let grace = Duration::from_millis(250);
    let (port, tx, server) = start_server(base_cfg(), grace).await;
    let (mut ctrl, run_id) = login(port, "alice").await;
    let remote_port = free_port();
    let resp = register_proxy(
        &mut ctrl,
        NewProxy {
            proxy_name: "stuck".into(),
            proxy_type: "tcp".into(),
            remote_port,
            ..Default::default()
        },
    )
    .await;
    assert!(resp.error.is_empty(), "tcp proxy 注册失败：{}", resp.error);

    let (backend, seen) = stuck_tcp_backend().await;
    spawn_provider(ctrl, port, run_id, backend);

    let mut user = TcpStream::connect(("127.0.0.1", remote_port))
        .await
        .expect("connect proxy port");
    user.write_all(b"PING").await.expect("write request");
    tokio::time::timeout(Duration::from_secs(3), seen.notified())
        .await
        .expect("backend never saw the in-flight request");

    let at = Instant::now();
    tx.send(()).expect("send shutdown signal");
    let result = tokio::time::timeout(Duration::from_secs(3), server)
        .await
        .expect("shutdown must return even when an in-flight relay is stuck")
        .expect("server task panicked");
    result.expect("server should exit cleanly after the grace deadline");
    let elapsed = at.elapsed();
    assert!(
        elapsed >= Duration::from_millis(200),
        "宽限期内不应提前中止在途 relay（grace=250ms，实际 {elapsed:?}）"
    );
    assert!(
        elapsed < Duration::from_millis(2000),
        "宽限期到后 shutdown 必须在有界时间内返回（实际 {elapsed:?}）"
    );

    // abort 之后用户连接必须被关闭（FIN / RST 均可），不能还挂着。
    let mut buf = [0u8; 16];
    match tokio::time::timeout(Duration::from_secs(1), user.read(&mut buf)).await {
        Ok(Ok(0)) | Ok(Err(_)) => {}
        Ok(Ok(n)) => panic!("强制中止后不应再收到数据，实际 {n} 字节"),
        Err(_) => panic!("宽限期过后用户连接仍未被关闭（在途 relay 没被 abort）"),
    }
    assert!(
        refuses_new_connections(remote_port).await,
        "shutdown 返回后监听端口必须已释放、不再接受新连接"
    );
}

/// 没有任何在途连接时，关闭应很快完成（只多一个很短的静默观察窗）。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_with_no_inflight_returns_promptly() {
    let grace = Duration::from_secs(3);
    let (port, tx, server) = start_server(base_cfg(), grace).await;
    let at = Instant::now();
    tx.send(()).expect("send shutdown signal");
    let result = tokio::time::timeout(Duration::from_secs(2), server)
        .await
        .expect("idle shutdown must return promptly")
        .expect("server task panicked");
    result.expect("idle server should exit cleanly");
    let elapsed = at.elapsed();
    assert!(
        elapsed < Duration::from_millis(1500),
        "没有在途连接时不应白等满宽限期（grace=3s，实际 {elapsed:?}）"
    );
    assert!(refuses_new_connections(port).await, "主监听端口应已关闭");
}

/// 一个"故意迟到"的 HTTP 后端：读到请求后等 `release`，再回 200 + `body`。
async fn delayed_http_backend(body: &'static str) -> (SocketAddr, Arc<Notify>, Arc<Notify>) {
    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind http backend");
    let addr = listener.local_addr().expect("backend addr");
    let seen = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let seen2 = seen.clone();
    let release2 = release.clone();
    tokio::spawn(async move {
        let Ok((mut s, _)) = listener.accept().await else {
            return;
        };
        let mut buf = [0u8; 4096];
        if s.read(&mut buf).await.unwrap_or(0) > 0 {
            seen2.notify_one();
        }
        release2.notified().await;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = s.write_all(resp.as_bytes()).await;
        let _ = s.shutdown().await;
    });
    (addr, seen, release)
}

/// Round 28：独立 vhost HTTP 监听上的在途请求也要被排空。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_drains_inflight_vhost_http_request() {
    let grace = Duration::from_secs(3);
    let vhost_port = free_port();
    let mut cfg = base_cfg();
    cfg.vhost_http_port = Some(vhost_port);
    let (port, tx, mut server) = start_server(cfg, grace).await;

    let (mut ctrl, run_id) = login(port, "web").await;
    let resp = register_proxy(
        &mut ctrl,
        NewProxy {
            proxy_name: "site".into(),
            proxy_type: "http".into(),
            custom_domains: vec!["drain.example.com".into()],
            ..Default::default()
        },
    )
    .await;
    assert!(resp.error.is_empty(), "http proxy 注册失败：{}", resp.error);

    let (backend, seen, release) = delayed_http_backend("PONG-vhost").await;
    spawn_provider(ctrl, port, run_id, backend);

    let mut user = TcpStream::connect(("127.0.0.1", vhost_port))
        .await
        .expect("connect vhost port");
    user.write_all(
        format!(
            "GET /slow HTTP/1.1\r\nHost: drain.example.com:{vhost_port}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .expect("write http request");
    tokio::time::timeout(Duration::from_secs(3), seen.notified())
        .await
        .expect("http backend never saw the in-flight request");

    let at = Instant::now();
    tx.send(()).expect("send shutdown signal");
    wait_until_refused(vhost_port).await;
    let early = tokio::time::timeout(Duration::from_millis(150), &mut server).await;
    assert!(
        early.is_err(),
        "shutdown returned while the vhost request was still in flight"
    );

    release.notify_one();
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), user.read_to_end(&mut raw))
        .await
        .expect("drained vhost response never arrived")
        .expect("read vhost response");
    let text = String::from_utf8_lossy(&raw);
    assert!(
        text.starts_with("HTTP/1.1 200 OK") && text.ends_with("PONG-vhost"),
        "在途 vhost 响应必须完整送达：{text:?}"
    );

    let result = tokio::time::timeout(Duration::from_secs(2), server)
        .await
        .expect("shutdown did not return after the vhost request finished")
        .expect("server task panicked");
    result.expect("server should exit cleanly after draining");
    assert!(
        at.elapsed() < Duration::from_millis(2000),
        "vhost 请求结束后 shutdown 应很快返回（实际 {:?}）",
        at.elapsed()
    );
}

/// Round 28：`vhostHTTPPort == bindPort`（官方 httpMuxOn）时，复用主端口的
/// vhost 连接同样要走排空，不能被主 accept 循环退出直接丢掉。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_drains_inflight_muxed_vhost_request() {
    let grace = Duration::from_secs(3);
    let shared = free_port();
    let mut cfg = base_cfg();
    cfg.vhost_http_port = Some(shared);
    let (port, tx, mut server) = start_server_on(shared, cfg, grace).await;
    assert_eq!(port, shared);

    let (mut ctrl, run_id) = login(shared, "web-mux").await;
    let resp = register_proxy(
        &mut ctrl,
        NewProxy {
            proxy_name: "site".into(),
            proxy_type: "http".into(),
            custom_domains: vec!["mux-drain.example.com".into()],
            ..Default::default()
        },
    )
    .await;
    assert!(resp.error.is_empty(), "http proxy 注册失败：{}", resp.error);

    let (backend, seen, release) = delayed_http_backend("PONG-mux").await;
    spawn_provider(ctrl, shared, run_id, backend);

    let mut user = TcpStream::connect(("127.0.0.1", shared))
        .await
        .expect("connect shared port");
    user.write_all(
        format!(
            "GET /slow HTTP/1.1\r\nHost: mux-drain.example.com:{shared}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .expect("write http request");
    tokio::time::timeout(Duration::from_secs(3), seen.notified())
        .await
        .expect("http backend never saw the in-flight request");

    let at = Instant::now();
    tx.send(()).expect("send shutdown signal");
    wait_until_refused(shared).await;
    let early = tokio::time::timeout(Duration::from_millis(150), &mut server).await;
    assert!(
        early.is_err(),
        "shutdown returned while the muxed vhost request was still in flight"
    );

    release.notify_one();
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), user.read_to_end(&mut raw))
        .await
        .expect("drained muxed vhost response never arrived")
        .expect("read muxed vhost response");
    let text = String::from_utf8_lossy(&raw);
    assert!(
        text.starts_with("HTTP/1.1 200 OK") && text.ends_with("PONG-mux"),
        "复用主端口的 vhost 在途响应必须完整送达：{text:?}"
    );

    let result = tokio::time::timeout(Duration::from_secs(2), server)
        .await
        .expect("shutdown did not return after the muxed vhost request finished")
        .expect("server task panicked");
    result.expect("server should exit cleanly after draining");
    assert!(
        at.elapsed() < Duration::from_millis(2000),
        "muxed vhost 请求结束后 shutdown 应很快返回（实际 {:?}）",
        at.elapsed()
    );
}
