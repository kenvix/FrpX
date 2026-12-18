//! Round 27 F2：QUIC `transport.quic.maxIncomingStreams`（默认 100000）必须
//! 真正配置到 quinn 的 `TransportConfig::max_concurrent_bidi_streams`。
//!
//! 修复前 `transport.quic.*` 只被 strict 白名单接受、随后丢弃；quinn 默认
//! 只允许 100 条并发 bidi stream（1 条控制流 + 99 条工作流），第 100 条之后
//! 的 `open_bi()` 会一直等流配额。本测试起真的 `nfrp-server` + QUIC 登录后
//! 一次开 130 条流，验证默认值生效；再用 `quic_max_incoming_streams = 10`
//! 验证配置真的被 listener 使用（第 11 条必须拿不到配额）。

use std::{net::SocketAddr, sync::Arc, time::Duration};

use nfrp_common::{
    config::ServerConfig,
    frp::{self, quic},
    security::Credential,
};
use nfrp_server::{serve_on, Registry};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

const TOKEN: &str = "r27-quic-stream-limit-token";

async fn free_port_both() -> (TcpListener, u16) {
    for _ in 0..128 {
        let tcp = match TcpListener::bind("127.0.0.1:0").await {
            Ok(l) => l,
            Err(_) => continue,
        };
        let port = tcp.local_addr().expect("local_addr").port();
        let udp = match std::net::UdpSocket::bind(("127.0.0.1", port)) {
            Ok(s) => s,
            Err(_) => continue,
        };
        drop(udp);
        return (tcp, port);
    }
    panic!("试了 128 次都没有拿到 TCP/UDP 都空闲的端口");
}

/// 起一个真实 nfrp-server（QUIC listener）并用 v1 Login 登录，返回
/// `(server task, endpoint, quic conn, 控制流 FrpConn)`。
async fn start_and_login(
    mut cfg: ServerConfig,
) -> (
    JoinHandle<()>,
    quinn::Endpoint,
    quinn::Connection,
    nfrp_common::frp::conn::FrpConn,
) {
    let (listener, port) = free_port_both().await;
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().expect("addr");
    cfg.bind_addr = "127.0.0.1".into();
    cfg.bind_port = Some(port);
    cfg.quic_bind_port = Some(port);
    cfg.token = TOKEN.into();
    let server = tokio::spawn(async move {
        let _ = serve_on(listener, Arc::new(cfg), Arc::new(Registry::unlimited())).await;
    });
    tokio::time::sleep(Duration::from_millis(250)).await;
    let (endpoint, conn) = tokio::time::timeout(
        Duration::from_secs(5),
        quic::connect_with_timeout(&addr, None, Duration::from_secs(3)),
    )
    .await
    .expect("QUIC 连接超时")
    .expect("QUIC 连接失败");
    let (send, recv) = tokio::time::timeout(Duration::from_secs(5), conn.open_bi())
        .await
        .expect("开控制流超时")
        .expect("开控制流失败");
    let (frp_conn, _run_id, _udp_binary, _caps) = tokio::time::timeout(
        Duration::from_secs(10),
        frp::conn::client_handshake(
            Box::pin(quic::QuicStream::new(send, recv)),
            frp::WireVersion::V1,
            &Credential::Token(TOKEN.to_string()),
            "r27-quic-stream-limit",
            "user",
            &Default::default(),
            0,
            Default::default(),
        ),
    )
    .await
    .expect("登录超时")
    .expect("登录失败");
    (server, endpoint, conn, frp_conn)
}

/// 默认配置（等价官方 maxIncomingStreams=100000）下，一条 QUIC 连接必须能
/// 同时开 130 条 bidi stream；修复前 101 条就会卡在 quinn 默认 100 上限。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quic_default_allows_more_than_100_work_streams() {
    let (server, endpoint, conn, _frp_conn) = start_and_login(ServerConfig::default()).await;
    let mut held = Vec::new();
    for i in 0..130 {
        let s = tokio::time::timeout(Duration::from_secs(5), conn.open_bi())
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "第 {} 条工作流等不到配额（默认 maxIncomingStreams 没有进 quinn TransportConfig？）",
                    i + 1
                )
            })
            .expect("open_bi");
        held.push(s);
    }
    drop(held);
    drop(conn);
    drop(endpoint);
    server.abort();
    let _ = server.await;
}

/// `quic_max_incoming_streams = 10` 必须被 startup 传给 quinn listener：
/// 1 条控制流 + 9 条 = 10 条 bidi stream 可用，第 11 条必须还在等配额。
/// （若配置仍被忽略，quinn 默认 100000 会让第 11 条立刻成功。）
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quic_max_incoming_streams_config_reaches_listener() {
    let cfg = ServerConfig {
        quic_max_incoming_streams: 10,
        ..Default::default()
    };
    let (server, endpoint, conn, _frp_conn) = start_and_login(cfg).await;
    let mut held = Vec::new();
    for i in 0..9 {
        let s = tokio::time::timeout(Duration::from_secs(3), conn.open_bi())
            .await
            .unwrap_or_else(|_| panic!("第 {} 条工作流应可用", i + 1))
            .expect("open_bi");
        held.push(s);
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(300), conn.open_bi())
            .await
            .is_err(),
        "maxIncomingStreams=10 时第 11 条 stream 不应立刻拿到配额（配置未传到 listener？）"
    );
    drop(held);
    drop(conn);
    drop(endpoint);
    server.abort();
    let _ = server.await;
}
