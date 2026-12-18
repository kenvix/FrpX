//! Round 21 extra x34-tls：P-521（secp521r1）ECDSA 证书。
//!
//! 官方 frp 用 Go `crypto/tls`，接受 P-521 服务端私钥、P-521 叶证书和
//! P-521 CA 签名。rustls 的 ring provider 只支持 P-256/P-384（ring 自身
//! 也缺 P-521 验签），所以这里端到端钉住 aws-lc-rs provider 切换后的行为：
//!
//! * SEC1 与 PKCS#8 的 P-521 服务端私钥都能装载（`--check` 的预检路径）
//!   并完成握手；
//! * 默认"不校验"客户端在 ClientHello 里带上 P-521 签名算法，能连 P-521 服务端；
//! * 校验客户端能验证 P-521 CA 签发的 P-521/P-384 叶证书；
//! * mTLS 服务端能验证 P-521 CA 与 P-521 客户端证书；
//! * TLS 1.2 与 TLS 1.3 都覆盖（官方 frp 两种版本都可能协商）。

use std::sync::Arc;

use nfrp_common::frp::tls::{
    client_config, client_config_verifying, client_config_verifying_official, crypto_provider,
    read_pem_blocks, server_config_from_pem, server_config_from_pem_with_ca,
    validate_server_tls_files, SkipServerVerification,
};
use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{version, SignatureScheme};

fn fixture(name: &str) -> String {
    format!(
        "{}/tests/fixtures/tls-p521/{name}",
        env!("CARGO_MANIFEST_DIR")
    )
}

fn load_certs(path: &str) -> Vec<CertificateDer<'static>> {
    read_pem_blocks(path)
        .unwrap_or_else(|e| panic!("读取证书 {path} 失败：{e:#}"))
        .into_iter()
        .filter(|(label, _)| label.eq_ignore_ascii_case("CERTIFICATE"))
        .map(|(_, der)| CertificateDer::from(der))
        .collect()
}

fn load_key(path: &str) -> PrivateKeyDer<'static> {
    let (label, der) = read_pem_blocks(path)
        .unwrap_or_else(|e| panic!("读取私钥 {path} 失败：{e:#}"))
        .into_iter()
        .find(|(label, _)| label.to_ascii_uppercase().contains("PRIVATE KEY"))
        .unwrap_or_else(|| panic!("{path} 里没有 PRIVATE KEY 块"));
    match label.to_ascii_uppercase().as_str() {
        "PRIVATE KEY" => PrivateKeyDer::Pkcs8(der.into()),
        "EC PRIVATE KEY" => PrivateKeyDer::Sec1(der.into()),
        other => panic!("{path} 的私钥块类型 {other} 超出本测试预期"),
    }
}

/// 在内存里对拉 rustls 两端（无 socket/端口），返回握手错误细节。
fn drive(
    client: &mut rustls::ClientConnection,
    server: &mut rustls::ServerConnection,
) -> Result<(), String> {
    let mut c2s = Vec::new();
    let mut s2c = Vec::new();
    for _ in 0..64 {
        c2s.clear();
        while client.wants_write() {
            client
                .write_tls(&mut c2s)
                .map_err(|e| format!("client write_tls: {e}"))?;
        }
        if !c2s.is_empty() {
            let mut r = &c2s[..];
            server
                .read_tls(&mut r)
                .map_err(|e| format!("server read_tls: {e}"))?;
            server
                .process_new_packets()
                .map_err(|e| format!("server process_new_packets: {e:?}"))?;
        }

        s2c.clear();
        while server.wants_write() {
            server
                .write_tls(&mut s2c)
                .map_err(|e| format!("server write_tls: {e}"))?;
        }
        if !s2c.is_empty() {
            let mut r = &s2c[..];
            client
                .read_tls(&mut r)
                .map_err(|e| format!("client read_tls: {e}"))?;
            client
                .process_new_packets()
                .map_err(|e| format!("client process_new_packets: {e:?}"))?;
        }

        if !client.is_handshaking() && !server.is_handshaking() {
            return Ok(());
        }
    }
    Err("TLS 握手在 64 轮内没有完成".to_string())
}

fn handshake(
    client_cfg: Arc<rustls::ClientConfig>,
    server_cfg: Arc<rustls::ServerConfig>,
) -> Result<(), String> {
    let mut server = rustls::ServerConnection::new(server_cfg)
        .map_err(|e| format!("server connection init: {e}"))?;
    let mut client = rustls::ClientConnection::new(
        client_cfg,
        ServerName::try_from("localhost").expect("localhost 是合法 ServerName"),
    )
    .map_err(|e| format!("client connection init: {e}"))?;
    drive(&mut client, &mut server)
}

/// 默认客户端（`InsecureSkipVerify` 等价）必须把 P-521 放进
/// `signature_algorithms`；否则 Go 服务端选不出证书签名算法而回
/// `HandshakeFailure`（x34-tls 的复现 D）。
#[test]
fn default_client_advertises_p521_and_accepts_p521_sec1_and_pkcs8_server_keys() {
    let schemes = SkipServerVerification.supported_verify_schemes();
    assert!(
        schemes.contains(&SignatureScheme::ECDSA_NISTP521_SHA512),
        "跳过校验的客户端也必须通告 P-521 签名算法，实际：{schemes:?}"
    );

    for key_name in ["server-p521-sec1.key", "server-p521.key"] {
        let cert = fixture("server-p521.pem");
        let key = fixture(key_name);

        // 与 `nfrp-server --check` 相同的证书预检路径：此前 P-521 私钥会在
        // ring signer 构造阶段报 "failed to parse private key as RSA, ECDSA, or EdDSA"。
        validate_server_tls_files(&cert, &key, "")
            .unwrap_or_else(|e| panic!("P-521 预检（{key_name}）失败：{e:#}"));
        let server_cfg = server_config_from_pem(&cert, &key)
            .unwrap_or_else(|e| panic!("P-521 服务端证书装载（{key_name}）失败：{e:#}"));

        handshake(client_config().expect("默认客户端配置"), server_cfg)
            .unwrap_or_else(|e| panic!("默认客户端连 P-521 服务端（{key_name}）失败：{e}"));
    }
}

/// 校验客户端必须能验证 P-521 CA 的签名：既包括 P-521 叶证书，也包括
/// P-384 叶证书由 P-521 CA 签发的情形（x34-tls 的复现 E/F）。
#[test]
fn verified_client_accepts_p521_ca_for_p521_and_p384_server_leaves() {
    let ca = fixture("ca-p521.pem");
    for (cert, key) in [
        ("server-p521.pem", "server-p521.key"),
        ("server-p384-by-p521ca.pem", "server-p384.key"),
    ] {
        let cert = fixture(cert);
        let key = fixture(key);

        let legacy_cfg = client_config_verifying(&ca, "localhost", "", "")
            .expect("verifyServerCert 路径的 P-521 校验配置");
        let official_cfg = client_config_verifying_official(&ca, "localhost", "", "", false)
            .expect("官方 trustedCaFile 路径的 P-521 校验配置");

        for (name, client_cfg) in [
            ("verifyServerCert", legacy_cfg),
            ("trustedCaFile", official_cfg),
        ] {
            let server_cfg = server_config_from_pem(&cert, &key)
                .unwrap_or_else(|e| panic!("装载 P-521 CA 签发的服务端证书失败：{e:#}"));
            handshake(client_cfg, server_cfg)
                .unwrap_or_else(|e| panic!("{name} 校验 P-521 CA 链失败：{e}"));
        }
    }
}

/// `rustls::ClientConfig::builder()`（不显式传 provider，例如面板的 HTTPS
/// 测试）也必须能用 P-521。Cargo feature 里只能启用 aws-lc-rs 一个后端；
/// 若同时启用 ring，rustls 无法从 crate feature 自动选出默认 provider（会 panic）。
#[test]
fn rustls_default_builder_uses_p521_capable_provider() {
    let mut roots = rustls::RootCertStore::empty();
    for cert in load_certs(&fixture("ca-p521.pem")) {
        roots.add(cert).expect("装载 P-521 CA");
    }
    let client_cfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server_cfg =
        server_config_from_pem(&fixture("server-p521.pem"), &fixture("server-p521.key"))
            .expect("P-521 服务端配置");
    handshake(Arc::new(client_cfg), server_cfg)
        .unwrap_or_else(|e| panic!("rustls 默认 provider 的 P-521 握手失败：{e}"));
}

/// mTLS：服务端用 P-521 CA 验证客户端，客户端出示 P-521 证书与 P-521 私钥。
/// 覆盖服务端 `WebPkiClientVerifier` 的 P-521 验签、客户端 P-521 签名，
/// 以及缺少客户端证书时仍必须拒绝。
#[test]
fn p521_ca_mtls_accepts_p521_client_identity_and_rejects_no_identity() {
    let ca = fixture("ca-p521.pem");
    let server_cert = fixture("server-p521.pem");
    let server_key = fixture("server-p521.key");
    let client_cert = fixture("client-p521.pem");
    let client_key = fixture("client-p521.key");

    validate_server_tls_files(&server_cert, &server_key, &ca)
        .expect("带 P-521 trustedCaFile 的服务端预检必须通过");

    let server_cfg = server_config_from_pem_with_ca(&server_cert, &server_key, &ca)
        .expect("P-521 mTLS 服务端配置");
    let client_cfg =
        client_config_verifying_official(&ca, "localhost", &client_cert, &client_key, false)
            .expect("P-521 客户端身份 + P-521 CA 校验配置");
    let mut server = rustls::ServerConnection::new(server_cfg).unwrap();
    let mut client =
        rustls::ClientConnection::new(client_cfg, ServerName::try_from("localhost").unwrap())
            .unwrap();
    drive(&mut client, &mut server).unwrap_or_else(|e| panic!("P-521 mTLS 握手应成功：{e}"));
    assert_eq!(
        server.peer_certificates().map(|certs| certs.len()),
        Some(1),
        "服务端应收到客户端出示的 P-521 证书"
    );

    let server_cfg = server_config_from_pem_with_ca(&server_cert, &server_key, &ca)
        .expect("P-521 mTLS 服务端配置");
    let no_identity = client_config_verifying_official(&ca, "localhost", "", "", false)
        .expect("只校验服务端的配置");
    assert!(
        handshake(no_identity, server_cfg).is_err(),
        "mTLS 服务端在客户端没有证书时必须拒绝"
    );
}

/// 官方 frp 的 Go TLS 栈在 TLS 1.2 下同样接受 P-521；这里显式只开 TLS 1.2，
/// 同时验证跳过校验与 P-521 CA 校验两条客户端路径。
#[test]
fn p521_handshake_works_on_tls12() {
    let server_cert = fixture("server-p521.pem");
    let server_key = fixture("server-p521.key");
    let ca = fixture("ca-p521.pem");

    let build_server = || {
        rustls::ServerConfig::builder_with_provider(crypto_provider())
            .with_protocol_versions(&[&version::TLS12])
            .expect("TLS 1.2 服务端版本配置")
            .with_no_client_auth()
            .with_single_cert(load_certs(&server_cert), load_key(&server_key))
            .expect("TLS 1.2 的 P-521 服务端配置")
    };

    let skip_client = rustls::ClientConfig::builder_with_provider(crypto_provider())
        .with_protocol_versions(&[&version::TLS12])
        .expect("TLS 1.2 客户端版本配置")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(SkipServerVerification))
        .with_no_client_auth();
    let mut server = rustls::ServerConnection::new(Arc::new(build_server())).unwrap();
    let mut client = rustls::ClientConnection::new(
        Arc::new(skip_client),
        ServerName::try_from("localhost").unwrap(),
    )
    .unwrap();
    drive(&mut client, &mut server).expect("TLS 1.2 跳过校验的 P-521 握手");
    assert_eq!(
        client.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_2),
        "必须实际协商为 TLS 1.2"
    );

    let mut roots = rustls::RootCertStore::empty();
    for cert in load_certs(&ca) {
        roots.add(cert).expect("装载 P-521 CA");
    }
    let verified_client = rustls::ClientConfig::builder_with_provider(crypto_provider())
        .with_protocol_versions(&[&version::TLS12])
        .expect("TLS 1.2 客户端版本配置")
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut server = rustls::ServerConnection::new(Arc::new(build_server())).unwrap();
    let mut client = rustls::ClientConnection::new(
        Arc::new(verified_client),
        ServerName::try_from("localhost").unwrap(),
    )
    .unwrap();
    drive(&mut client, &mut server).expect("TLS 1.2 校验 P-521 CA 的握手");
    assert_eq!(
        client.protocol_version(),
        Some(rustls::ProtocolVersion::TLSv1_2),
        "必须实际协商为 TLS 1.2"
    );
}
