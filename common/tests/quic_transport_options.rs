//! `transport.quic.*`（官方 v0.72.1 `QUICOptions`）必须真的读进配置，而不是
//! 只被 strict 白名单放过然后丢弃。
//!
//! 官方默认值来自 `pkg/config/v1/common.go` 的 `QUICOptions.Complete()`：
//! keepalivePeriod=10、maxIdleTimeout=30、maxIncomingStreams=100000。

use nfrp_common::config::{parse_client_toml, parse_server_toml};

#[test]
fn client_transport_quic_options_are_hoisted() {
    let cfg = parse_client_toml(
        r#"
serverAddr = "127.0.0.1"
[transport.quic]
keepalivePeriod = 3
maxIdleTimeout = 5
maxIncomingStreams = 7
"#,
    )
    .expect("官方 transport.quic 配置应可解析");
    assert_eq!(cfg.quic_keepalive_period, 3);
    assert_eq!(cfg.quic_max_idle_timeout, 5);
    assert_eq!(cfg.quic_max_incoming_streams, 7);
}

#[test]
fn server_transport_quic_options_are_hoisted() {
    let cfg = parse_server_toml(
        r#"
bindPort = 7000
[transport.quic]
keepalivePeriod = 4
maxIdleTimeout = 6
maxIncomingStreams = 8
"#,
    )
    .expect("官方 transport.quic 配置应可解析");
    assert_eq!(cfg.quic_keepalive_period, 4);
    assert_eq!(cfg.quic_max_idle_timeout, 6);
    assert_eq!(cfg.quic_max_incoming_streams, 8);
}

#[test]
fn quic_option_defaults_match_official() {
    let c = parse_client_toml("serverAddr = \"127.0.0.1\"\n").expect("解析");
    assert_eq!(c.quic_keepalive_period, 10);
    assert_eq!(c.quic_max_idle_timeout, 30);
    assert_eq!(c.quic_max_incoming_streams, 100_000);
    let s = parse_server_toml("bindPort = 7000\n").expect("解析");
    assert_eq!(s.quic_keepalive_period, 10);
    assert_eq!(s.quic_max_idle_timeout, 30);
    assert_eq!(s.quic_max_incoming_streams, 100_000);
}

#[test]
fn unknown_transport_quic_field_is_still_rejected() {
    let err =
        parse_client_toml("serverAddr = \"127.0.0.1\"\n[transport.quic]\nmaxIncomingStream = 5\n")
            .expect_err("拼错的 transport.quic 字段必须被 strict 拒绝");
    assert!(
        format!("{err}").contains("maxIncomingStream"),
        "错误里应点名拼错的字段：{err}"
    );
}
