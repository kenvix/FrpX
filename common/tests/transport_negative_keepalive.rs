//! F6：官方 keepalive 字段是 `int64`，注释写明“负数 = 关闭 keep-alive”。
//! NFRP 用 `u64`（0 = 关闭）建模，必须仍能读入官方合法的 `-1` 等负值并折成 0。

use nfrp_common::config::{parse_client_toml, parse_server_toml};

#[test]
fn client_negative_keepalive_values_are_accepted_as_disabled() {
    let cfg = parse_client_toml(
        r#"
serverAddr = "127.0.0.1"
transport.dialServerKeepalive = -1
transport.tcpMuxKeepaliveInterval = -1
"#,
    )
    .expect("官方允许的负数 keepalive 必须能解析");
    assert_eq!(cfg.dial_server_keepalive, 0);
    assert_eq!(cfg.tcp_mux_keepalive_interval, 0);

    let cfg = parse_client_toml(
        r#"
serverAddr = "127.0.0.1"
transport.dialServerKeepalive = 321
transport.tcpMuxKeepaliveInterval = 45
"#,
    )
    .expect("正数 keepalive 仍应原样保留");
    assert_eq!(cfg.dial_server_keepalive, 321);
    assert_eq!(cfg.tcp_mux_keepalive_interval, 45);
}

#[test]
fn server_negative_keepalive_values_are_accepted_as_disabled() {
    let cfg = parse_server_toml(
        r#"
bindPort = 7000
transport.tcpKeepalive = -1
transport.tcpMuxKeepaliveInterval = -1
"#,
    )
    .expect("官方允许的负数 keepalive 必须能解析");
    assert_eq!(cfg.tcp_keepalive, 0);
    assert_eq!(cfg.tcp_mux_keepalive_interval, 0);
}
