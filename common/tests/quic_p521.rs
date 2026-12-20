//! P-521 QUIC 回归：QUIC 复用 `transport.tls` 的证书/信任配置和同一个 rustls
//! provider（x34-tls 指出 QUIC 也受 ring 缺 P-521 影响）。
//!
//! 放在独立集成测试文件里 = 独立进程，可以安装进程全局 `transport.tls` 配置。
//! 这里分别用默认"跳过校验"的 QUIC 客户端和校验 P-521 CA 的 QUIC 客户端各连一次。

use std::time::Duration;

use frpx_common::frp::{quic, tls};

fn fixture(name: &str) -> String {
    format!(
        "{}/tests/fixtures/tls-p521/{name}",
        env!("CARGO_MANIFEST_DIR")
    )
}

#[tokio::test]
async fn p521_certificate_works_for_skip_verify_and_p521_ca_verified_quic_clients() {
    // 官方 frp 的 QUIC 服务端复用 transport.tls 证书；这里用 P-521 服务端私钥。
    tls::configure_server_tls(
        &fixture("server-p521.pem"),
        &fixture("server-p521-sec1.key"),
        "",
    )
    .expect("安装 P-521 的 transport.tls 配置");

    let alpn = b"frp-p521";
    let endpoint = quic::listen_with_alpn(&"127.0.0.1:0".parse().unwrap(), alpn)
        .await
        .expect("P-521 QUIC 服务端监听");
    let addr = quic::local_addr(&endpoint).expect("QUIC 本地地址");

    let server = tokio::spawn(async move {
        for _ in 0..2 {
            let incoming = endpoint.accept().await.expect("accept");
            let conn = incoming.await.expect("P-521 QUIC 服务端握手");
            let (mut send, mut recv) = conn.accept_bi().await.expect("等双向流");
            let mut buf = [0u8; 4];
            recv.read_exact(&mut buf).await.expect("读客户端数据");
            assert_eq!(&buf, b"ping");
            send.write_all(b"pong").await.expect("回写客户端数据");
            send.finish().expect("结束发送方向");
            let _ = send.stopped().await;
        }
        // 留一点时间让客户端读完回程数据，再关闭 endpoint。
        tokio::time::sleep(Duration::from_millis(200)).await;
        drop(endpoint);
    });

    // 1) 默认客户端（跳过校验）：ClientHello 必须带 P-521 签名算法。
    let (_skip_ep, skip_conn) =
        quic::connect_with_timeout_alpn(&addr, None, alpn, Duration::from_secs(10))
            .await
            .expect("默认 QUIC 客户端应能连上 P-521 服务端");
    let (mut send, mut recv) = skip_conn.open_bi().await.expect("开流");
    send.write_all(b"ping").await.expect("发送 ping");
    let mut got = [0u8; 4];
    recv.read_exact(&mut got).await.expect("读回 pong");
    assert_eq!(&got, b"pong");

    // 2) 校验客户端：用 P-521 CA 验证服务端 P-521 证书链与握手签名。
    let verified_cfg =
        tls::client_config_verifying_official(&fixture("ca-p521.pem"), "localhost", "", "", false)
            .expect("P-521 CA 校验配置");
    let (_verified_ep, verified_conn) =
        quic::connect_with_tls(&addr, None, alpn, verified_cfg, "localhost")
            .await
            .expect("校验 P-521 CA 的 QUIC 客户端应能连上服务端");
    let (mut send, mut recv) = verified_conn.open_bi().await.expect("开流");
    send.write_all(b"ping").await.expect("发送 ping");
    let mut got = [0u8; 4];
    recv.read_exact(&mut got).await.expect("读回 pong");
    assert_eq!(&got, b"pong");

    server.await.expect("QUIC 服务端任务");
}
