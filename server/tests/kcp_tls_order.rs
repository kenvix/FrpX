//! Round 28：KCP 传输的 TLS 层（官方 frpc 默认 `transport.tls.enable = true`
//! 时会在 KCP 流上发 TLS ClientHello）。
//!
//! 官方 frps 对所有非 QUIC 连接（TCP / WebSocket / KCP）统一走
//! `HandleListener` → `CheckAndEnableTLS`：KCP 流首字节为 0x16（或自定义
//! 0x17）就升级 TLS，否则按明文处理。NFRP 的 KCP accept 曾经直接
//! `handle_stream`，于是默认 TLS 的官方 frpc 连 KCP 时 NFRP 把 0x16 当 frp
//! 消息类型字节而失败。
//!
//! 本测试直接起真的 nfrp-server（KCP listener），用 `KcpStream` + common 的
//! `tls::connect_client` 按官方线序登录，覆盖：
//!
//! * KCP + TLS（标准 ClientHello 0x16）；
//! * KCP + 自定义首字节（0x17）→ TLS；
//! * 明文 KCP（tls.enable=false）仍可用（`accept_server` 原样回填首字节）。
//!
//! 不依赖官方二进制，CI 始终运行。

#![cfg(feature = "kcp")]

use std::{net::SocketAddr, sync::Arc, time::Duration};

use nfrp_common::{
    config::ServerConfig,
    frp::{
        self,
        kcp::KcpStream,
        tls::{self, ClientTlsOptions},
    },
    security::Credential,
};
use nfrp_server::{serve_on, Registry};
use tokio::net::{TcpListener, UdpSocket};
use tokio::task::JoinHandle;

const TOKEN: &str = "r28-kcp-tls-order-token";

async fn start_server(tls_force: bool) -> (JoinHandle<()>, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind tcp");
    let tcp_port = listener.local_addr().expect("tcp addr").port();
    // 单独取一个 UDP 端口给 KCP；与 TCP 主端口无关。
    let udp = UdpSocket::bind("127.0.0.1:0").await.expect("bind udp");
    let kcp_port = udp.local_addr().expect("udp addr").port();
    drop(udp);
    let cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        bind_port: Some(tcp_port),
        kcp_bind_port: Some(kcp_port),
        tcp_mux: false,
        tls_force,
        token: TOKEN.into(),
        ..Default::default()
    };
    let server = tokio::spawn(async move {
        let _ = serve_on(listener, Arc::new(cfg), Arc::new(Registry::unlimited())).await;
    });
    tokio::time::sleep(Duration::from_millis(250)).await;
    (
        server,
        format!("127.0.0.1:{kcp_port}").parse().expect("kcp addr"),
    )
}

fn tls_opts(tls_on: bool, custom_first_byte: bool) -> ClientTlsOptions<'static> {
    ClientTlsOptions {
        enable: tls_on,
        server_name: "127.0.0.1",
        disable_custom_first_byte: !custom_first_byte,
        verify: false,
        trusted_ca_file: "",
        use_system_ca: false,
        client_cert_file: "",
        client_key_file: "",
    }
}

async fn kcp_login(
    addr: SocketAddr,
    tls_on: bool,
    custom_first_byte: bool,
) -> anyhow::Result<String> {
    let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("client udp"));
    let stream = KcpStream::spawn_candidates(sock, &[addr], 0x0BAD_F00D, None);
    let stream = tls::connect_client(stream, &tls_opts(tls_on, custom_first_byte)).await?;
    let (conn, run_id, _udp_binary, _caps) = tokio::time::timeout(
        Duration::from_secs(10),
        frp::conn::client_handshake(
            stream,
            frp::WireVersion::V1,
            &Credential::Token(TOKEN.to_string()),
            "r28-kcp-tls-order",
            "user",
            &Default::default(),
            0,
            Default::default(),
        ),
    )
    .await
    .map_err(|_| anyhow::anyhow!("KCP 登录超时"))??;
    drop(conn);
    Ok(run_id)
}

/// KCP + 默认 TLS（官方默认）：标准 0x16 ClientHello 与自定义 0x17 首字节都要
/// 被服务端识别并完成 TLS 握手。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn kcp_tls_login_matches_official_order() {
    let (server, addr) = start_server(false).await;
    for (tag, custom_first_byte) in [("kcp-tls", false), ("kcp-0x17-tls", true)] {
        let run_id = tokio::time::timeout(
            Duration::from_secs(15),
            kcp_login(addr, true, custom_first_byte),
        )
        .await
        .unwrap_or_else(|_| panic!("{tag}: KCP+TLS 登录超时"))
        .unwrap_or_else(|e| panic!("{tag}: KCP+TLS 登录失败：{e:#}"));
        assert!(!run_id.is_empty(), "{tag}: run_id 不应为空");
    }
    server.abort();
    let _ = server.await;
}

/// 明文 KCP（`transport.tls.enable = false`）仍必须可用：`accept_server`
/// 看到首字节不是 0x16/0x17 时原样回填给 `handle_stream`。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn kcp_plaintext_login_still_works() {
    let (server, addr) = start_server(false).await;
    let run_id = tokio::time::timeout(Duration::from_secs(15), kcp_login(addr, false, false))
        .await
        .expect("明文 KCP 登录超时")
        .expect("明文 KCP 登录失败");
    assert!(!run_id.is_empty());
    server.abort();
    let _ = server.await;
}

/// `transport.tls.force = true`：KCP + TLS 必须可用，明文 KCP 必须被拒。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn kcp_tls_force_requires_tls() {
    let (server, addr) = start_server(true).await;
    let tls_run = tokio::time::timeout(Duration::from_secs(15), kcp_login(addr, true, false))
        .await
        .expect("force 下 KCP+TLS 登录超时")
        .expect("force 下 KCP+TLS 登录应成功");
    assert!(!tls_run.is_empty());

    // 明文连接在 TLS 探测阶段就被拒；客户端拿不到 LoginResp。
    let plain = tokio::time::timeout(Duration::from_secs(8), kcp_login(addr, false, false)).await;
    assert!(
        !matches!(&plain, Ok(Ok(_))),
        "tls.force=true 时明文 KCP 不应登录成功：{plain:?}"
    );
    server.abort();
    let _ = server.await;
}
