//! Round 27 F1：`protocol=websocket` + `tls.enable=true` 的线序回归。
//!
//! 官方 frp v0.72.1 的 `websocket` 是「明文 WS 握手 → [0x17 可选] → TLS → yamux/frp」
//! （`client/connector.go` hook 顺序 + 服务端 `CheckAndEnableTLS` 在 WS 之后）。
//! 旧 FrpX 是 `TLS → WS`，两者互不兼容。本测试直接起真的 frpx-server，
//! 用 common 的 ws/tls 模块按两种线序各登录一次（含 0x17 自定义首字节），
//! 不依赖官方二进制，保证 CI 始终覆盖。

use std::{net::SocketAddr, sync::Arc, time::Duration};

use frpx_common::{
    config::ServerConfig,
    frp::{
        self,
        tls::{self, ClientTlsOptions},
    },
    security::Credential,
};
use frpx_server::{serve_on, Registry};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

const TOKEN: &str = "r27-ws-tls-order-token";

async fn start_server() -> (JoinHandle<()>, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("local addr").port();
    let cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        bind_port: Some(port),
        tcp_mux: false,
        token: TOKEN.into(),
        ..Default::default()
    };
    let server = tokio::spawn(async move {
        let _ = serve_on(listener, Arc::new(cfg), Arc::new(Registry::unlimited())).await;
    });
    tokio::time::sleep(Duration::from_millis(150)).await;
    (server, format!("127.0.0.1:{port}").parse().expect("addr"))
}

fn tls_opts(disable_custom_first_byte: bool) -> ClientTlsOptions<'static> {
    ClientTlsOptions {
        enable: true,
        server_name: "127.0.0.1",
        disable_custom_first_byte,
        verify: false,
        trusted_ca_file: "",
        use_system_ca: false,
        client_cert_file: "",
        client_key_file: "",
    }
}

async fn login(stream: frpx_common::frp::stream::BoxStream, tag: &str) -> String {
    let (conn, run_id, _udp_binary, _caps) = tokio::time::timeout(
        Duration::from_secs(10),
        frp::conn::client_handshake(
            stream,
            frp::WireVersion::V1,
            &Credential::Token(TOKEN.to_string()),
            "r27-ws-tls-order",
            "user",
            &Default::default(),
            0,
            Default::default(),
        ),
    )
    .await
    .unwrap_or_else(|_| panic!("{tag}: 登录超时"))
    .unwrap_or_else(|e| panic!("{tag}: 登录失败：{e:#}"));
    drop(conn);
    assert!(!run_id.is_empty(), "{tag}: run_id 不应为空");
    run_id
}

/// 官方线序：明文 WS →（可选 0x17）→ TLS → frp。server 必须在 `ws::accept`
/// 之后再做 TLS 探测（`conn::tls_after_upgrade`）。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn websocket_then_tls_matches_official_order() {
    let (server, addr) = start_server().await;
    for (tag, disable_custom_first_byte) in [("ws-tls", true), ("ws-0x17-tls", false)] {
        let tcp = TcpStream::connect(addr).await.expect("connect");
        let ws = frpx_common::ws::connect(tcp, &addr.to_string(), "/~!frp", &[])
            .await
            .expect("明文 WS 握手（官方顺序）");
        let tls_stream = tls::connect_client(ws, &tls_opts(disable_custom_first_byte))
            .await
            .expect("WS 流上的 TLS 握手");
        login(tls_stream, tag).await;
    }
    server.abort();
    let _ = server.await;
}

/// 旧 FrpX 线序（`wss` 直连 / 旧客户端）：TLS → WS → frp，必须继续可用。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn legacy_tls_then_websocket_order_still_works() {
    let (server, addr) = start_server().await;
    let tcp = TcpStream::connect(addr).await.expect("connect");
    let tls_stream = tls::connect_client(tcp, &tls_opts(true))
        .await
        .expect("先 TLS");
    let ws = frpx_common::ws::connect(tls_stream, &addr.to_string(), "/~!frp", &[])
        .await
        .expect("TLS 里的 WS 握手");
    login(Box::pin(ws), "tls-ws-legacy").await;
    server.abort();
    let _ = server.await;
}
