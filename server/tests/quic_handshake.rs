//! Round 21 extra x35-quic：服务端 QUIC 半开握手必须按 quic-go 的 5s
//! `HandshakeIdleTimeout` 关闭，而不是等 quinn 的 60s `max_idle_timeout`。
//!
//! 这里起一个**真的** `frpx-server` QUIC 监听：客户端在证书校验里卡住
//! （只发 ClientHello，迟迟不发 TLS Finished），超过 5s 后再放开。若服务端
//! 没有握手 deadline，放开后握手会正常完成、连接继续保持；有 deadline 时
//! 服务端早已发 CONNECTION_CLOSE，客户端应很快看到连接被关闭。

use std::{
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Condvar, Mutex,
    },
    time::Duration,
};

use frpx_common::{
    config::ServerConfig,
    frp::{self, quic},
};
use frpx_server::{serve_on, Registry};
use tokio::net::{TcpListener, UdpSocket};
use tokio_rustls::rustls::{
    self,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    pki_types::{CertificateDer, ServerName, UnixTime},
    DigitallySignedStruct, SignatureScheme,
};

/// 在 `verify_server_cert` 里阻塞到测试显式 release 的 verifier。
///
/// rustls 的证书校验是同步回调，会占住调用它的 quinn 客户端驱动任务，
/// 因此用例使用多线程 tokio runtime，服务端握手任务才能在另一个 worker 上跑。
#[derive(Debug)]
struct StallVerifier {
    entered: Arc<AtomicBool>,
    release: Arc<(Mutex<bool>, Condvar)>,
}

impl StallVerifier {
    fn new() -> Self {
        Self {
            entered: Arc::new(AtomicBool::new(false)),
            release: Arc::new((Mutex::new(false), Condvar::new())),
        }
    }

    fn entered(&self) -> bool {
        self.entered.load(Ordering::SeqCst)
    }

    fn release(&self) {
        let (lock, cv) = &*self.release;
        *lock.lock().unwrap() = true;
        cv.notify_all();
    }
}

impl ServerCertVerifier for StallVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.entered.store(true, Ordering::SeqCst);
        // 这是同步阻塞回调：不 `block_in_place` 时在多线程 runtime 的 worker 上
        // 空等 Condvar 会占住 worker；Linux 上其余 worker 可能已退化到 condvar
        // 休眠而没人再驱动 timer/wheel，导致本用例 5ms 的轮询 sleep 永不唤醒。
        tokio::task::block_in_place(|| {
            let (lock, cv) = &*self.release;
            let mut released = lock.lock().unwrap();
            while !*released {
                released = cv.wait(released).unwrap();
            }
        });
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _m: &[u8],
        _c: &CertificateDer<'_>,
        _d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _m: &[u8],
        _c: &CertificateDer<'_>,
        _d: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        frp::tls::crypto_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn stalled_client_config(verifier: Arc<StallVerifier>) -> quinn::ClientConfig {
    let mut tls = rustls::ClientConfig::builder_with_provider(frp::tls::crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 配置")
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    tls.alpn_protocols = vec![quic::ALPN.to_vec()];
    quic::client_config_with_rustls(Arc::new(tls), quic::ALPN).expect("卡顿客户端配置")
}

/// 拿一个 TCP + UDP 都空闲的端口（QUIC 需要在同一个端口号上 bind UDP）。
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quic_server_closes_stalled_handshake_after_five_seconds() {
    let (listener, port) = free_port_both().await;
    let cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        bind_port: Some(port),
        quic_bind_port: Some(port),
        token: "e2e-token".into(),
        ..Default::default()
    };
    let server = tokio::spawn(async move {
        if let Err(e) = serve_on(listener, Arc::new(cfg), Arc::new(Registry::unlimited())).await {
            eprintln!("服务端退出：{e:#}");
        }
    });
    // 等 serve_on 走到 QUIC listener 的 bind（通常 1~2ms；给 200ms 余量）。
    tokio::time::sleep(Duration::from_millis(200)).await;
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().expect("地址");

    let verifier = Arc::new(StallVerifier::new());
    let client_cfg = stalled_client_config(verifier.clone());
    let sock = UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("绑定卡顿客户端 UDP");
    let client_ep = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        None,
        sock.into_std().expect("转换客户端 UDP"),
        Arc::new(quinn::TokioRuntime),
    )
    .expect("创建卡顿客户端 endpoint");
    let connecting = client_ep
        .connect_with(client_cfg, addr, quic::SERVER_NAME)
        .expect("发起连接");
    let client_task = tokio::spawn(connecting);

    tokio::time::timeout(Duration::from_secs(5), async {
        while !verifier.entered() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("卡顿客户端应在 5 秒内收到 ServerHello 并进入证书校验");

    // 服务端从收到 Initial 起算 5s；这里多等 1.5s，确保即使调度有延迟，
    // 默认的 5s 握手 deadline 也已触发（但仍远小于 60s idle timeout）。
    tokio::time::sleep(Duration::from_millis(6_500)).await;
    verifier.release();

    let client_result = tokio::time::timeout(Duration::from_secs(4), client_task)
        .await
        .expect("放开证书校验后，卡顿客户端任务应结束")
        .expect("client task join");
    match client_result {
        Ok(conn) => {
            let reason = tokio::time::timeout(Duration::from_secs(4), conn.closed())
                .await
                .expect(
                    "服务端应在 5s 握手 deadline 关闭半开连接（而不是等 60s idle timeout）：\
                     放开后 4 秒内客户端仍未观察到关闭",
                );
            assert!(
                matches!(
                    reason,
                    quinn::ConnectionError::ConnectionClosed(_) | quinn::ConnectionError::TimedOut
                ),
                "客户端应看到服务端关闭或超时，实际：{reason:?}"
            );
        }
        Err(e) => assert!(
            matches!(
                e,
                quinn::ConnectionError::ConnectionClosed(_) | quinn::ConnectionError::TimedOut
            ),
            "卡顿客户端应看到服务端关闭或超时，实际：{e:?}"
        ),
    }

    // 超时只清理半开连接：同一个 listener 之后仍应接受正常 QUIC 客户端。
    let (healthy_ep, healthy_conn) =
        quic::connect_with_timeout(&addr, None, Duration::from_secs(3))
            .await
            .expect("超时后 QUIC listener 仍应接受新的正常客户端");
    assert!(healthy_conn.close_reason().is_none(), "正常握手应保持连接");
    drop(healthy_ep);
    drop(client_ep);
    server.abort();
    let _ = server.await;
}
