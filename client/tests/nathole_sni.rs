//! Round 29 interop regression: official frpc's xtcp QUIC SNI is `"IP:port"`.
//!
//! `client/visitor/xtcp.go` calls
//! `transport.NewClientTLSConfig("", "", "", raddr.String())` where `raddr` is
//! the UDP peer address from `nathole.MakeHole`. The resulting TLS SNI is e.g.
//! `"172.20.53.2:58660"` — RFC 6066 only allows a DNS host name, so upstream
//! rustls rejects the ClientHello with
//! `PeerMisbehaved::ServerNameMustContainOneHostName`, while Go's `crypto/tls`
//! (official frps / official provider) accepts and ignores it.
//!
//! The FrpX provider's QUIC server therefore uses a one-hunk local patch of
//! rustls 0.23.46 (`third_party/rustls`, wired via `[patch.crates-io]`) that
//! ignores an invalid SNI like an IP-literal one. Without it the mixed matrix
//! `ONO` / `NNO` (official frpc visitor ↔ FrpX provider) fails at the QUIC
//! handshake even though UDP hole punching succeeded.
//!
//! `data/clienthello_colon_sni.bin` is a real TLS 1.3 ClientHello captured
//! from `openssl s_client -tls1_3 -servername 172.20.53.2:58660` (255 bytes).
//! It is deliberately a static transcript so this test does not need Go.

use std::sync::Arc;

#[test]
fn quic_server_tls_accepts_official_frpc_ip_port_sni() {
    const HELLO: &[u8] = include_bytes!("data/clienthello_colon_sni.bin");
    assert!(
        HELLO
            .windows(b"172.20.53.2:58660".len())
            .any(|w| w == b"172.20.53.2:58660"),
        "fixture must carry the official frpc 'IP:port' SNI"
    );

    let key = rcgen::generate_simple_self_signed(vec!["xtcp.frpx.local".to_string()])
        .expect("生成自签证书");
    let cert = key.cert.der().clone();
    let key_der = key.key_pair.serialize_der();
    let tls = rustls::ServerConfig::builder_with_provider(frpx_common::frp::tls::crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS1.3")
        .with_no_client_auth()
        .with_single_cert(
            vec![cert],
            rustls::pki_types::PrivateKeyDer::try_from(key_der).expect("私钥 DER"),
        )
        .expect("构造服务端 TLS 配置");

    let mut conn = rustls::ServerConnection::new(Arc::new(tls)).expect("TLS 服务端连接");
    conn.read_tls(&mut &HELLO[..]).expect("读 ClientHello");
    let state = conn.process_new_packets().expect(
        "rustls 必须接受官方 frpc 发来的 'IP:port' SNI（不能报 ServerNameMustContainOneHostName）",
    );
    assert!(
        state.tls_bytes_to_write() > 0,
        "接受 ClientHello 后服务端应产生握手输出（ServerHello 等）"
    );
}
