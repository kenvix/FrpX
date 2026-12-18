//! Round 28 QUIC TLS 审计：官方 `client/connector.go` 在 `tls.enable = false`
//! 时对 QUIC 走 `NewClientTLSConfig("", "", "", sn)`（InsecureSkipVerify、无客户端
//! 证书），**忽略** `trustedCaFile` / `useSystemCa` / `certFile` / `keyFile`。
//! NFRP 的 `client_tls_config_from_options` 过去不看 `enable`，会尝试读取
//! 这些文件并校验证书（与官方行为相反）。

use nfrp_common::frp::tls::{self, ClientTlsOptions};

#[test]
fn disabled_tls_ignores_ca_and_identity_for_quic_like_official() {
    let opts = ClientTlsOptions {
        enable: false,
        server_name: "127.0.0.1",
        disable_custom_first_byte: true,
        verify: true,
        trusted_ca_file: "/nonexistent-r28-ca.pem",
        use_system_ca: false,
        client_cert_file: "/nonexistent-r28-client.crt",
        client_key_file: "/nonexistent-r28-client.key",
    };
    tls::client_tls_config_from_options(&opts)
        .expect("tls.enable=false 时应忽略 CA/证书文件（官方 QUIC 跳过校验语义）");
}

#[test]
fn enabled_tls_still_reads_trusted_ca_file() {
    let opts = ClientTlsOptions {
        enable: true,
        server_name: "127.0.0.1",
        disable_custom_first_byte: true,
        verify: false,
        trusted_ca_file: "/nonexistent-r28-ca.pem",
        use_system_ca: false,
        client_cert_file: "",
        client_key_file: "",
    };
    assert!(
        tls::client_tls_config_from_options(&opts).is_err(),
        "tls.enable=true + 不存在的 trustedCaFile 仍应报错"
    );
}
