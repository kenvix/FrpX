//! 官方这些字段是 Go `int` / `int64`，`verify` 接受 `-1` 等负值。
//!
//! Round 27 曾把 keepalive 的负数在反序列化时折成 0（`u64` 字段）。Round 28
//! 按官方类型把字段改成 `i64`，**原始负值原样保留**（等价于官方 `Complete()`
//! 的 `util.EmptyOr` 只替换 0，不碰负数），运行期再按官方语义处理：
//!
//! * `dialServerKeepalive` / `tcpKeepalive`：负数 = 关闭 keep-alive；
//! * `tcpMuxKeepaliveInterval`：负数按关闭看门狗处理；
//! * `dialServerTimeout`：负数 = 立即超时（Go `net.Dialer.Timeout < 0`）；
//! * `vhostHTTPTimeout`：负数回落官方默认 60 秒；
//! * `userConnTimeout`：负数 = 立即超时（Go `time.After(负数)`）；
//! * `natholeAnalysisDataReserveHours`：负数 = 记录立即过期；
//! * `udpPacketSize`：负数 = 未设置（FrpX 不 panic，退回默认 65507）；
//! * `transport.quic.{keepalivePeriod,maxIdleTimeout,maxIncomingStreams}`：
//!   官方同样是不带无符号约束的 Go `int`，负数按未设置回落默认。

use std::time::Duration;

use frpx_common::config::{clamp_udp_packet_size, parse_client_toml, parse_server_toml};

#[test]
fn client_signed_int_fields_keep_official_negative_values() {
    let cfg = parse_client_toml(
        r#"
serverAddr = "127.0.0.1"
serverPort = 7000
transport.dialServerTimeout = -1
transport.dialServerKeepalive = -1
transport.tcpMuxKeepaliveInterval = -1
transport.quic.keepalivePeriod = -1
transport.quic.maxIdleTimeout = -1
transport.quic.maxIncomingStreams = -1
udpPacketSize = -1
"#,
    )
    .expect("官方 verify 接受的负数必须能解析");
    // 负值原样保留（不是折成 0）—— 与官方 `Complete()` 的 `util.EmptyOr`
    // 只把 0 换成默认值、负数保持原样一致。
    assert_eq!(cfg.dial_server_timeout, -1);
    assert_eq!(cfg.dial_server_keepalive, -1);
    assert_eq!(cfg.tcp_mux_keepalive_interval, -1);
    assert_eq!(cfg.udp_packet_size, -1);
    assert_eq!(cfg.quic_keepalive_period, -1);
    assert_eq!(cfg.quic_max_idle_timeout, -1);
    assert_eq!(cfg.quic_max_incoming_streams, -1);

    // 正数仍原样保留。
    let cfg = parse_client_toml(
        r#"
serverAddr = "127.0.0.1"
transport.dialServerTimeout = 15
transport.dialServerKeepalive = 321
transport.tcpMuxKeepaliveInterval = 45
udpPacketSize = 1500
"#,
    )
    .expect("正数应原样保留");
    assert_eq!(cfg.dial_server_timeout, 15);
    assert_eq!(cfg.dial_server_keepalive, 321);
    assert_eq!(cfg.tcp_mux_keepalive_interval, 45);
    assert_eq!(cfg.udp_packet_size, 1500);
}

#[test]
fn server_signed_int_fields_keep_official_negative_values() {
    let cfg = parse_server_toml(
        r#"
bindPort = 7000
vhostHTTPTimeout = -1
userConnTimeout = -1
udpPacketSize = -1
natholeAnalysisDataReserveHours = -1
transport.tcpKeepalive = -1
transport.tcpMuxKeepaliveInterval = -1
transport.quic.keepalivePeriod = -1
transport.quic.maxIdleTimeout = -1
transport.quic.maxIncomingStreams = -1
"#,
    )
    .expect("官方 verify 接受的负数必须能解析");
    assert_eq!(cfg.vhost_http_timeout, -1);
    assert_eq!(cfg.user_conn_timeout, -1);
    assert_eq!(cfg.udp_packet_size, -1);
    assert_eq!(cfg.nathole_analysis_data_reserve_hours, -1);
    assert_eq!(cfg.tcp_keepalive, -1);
    assert_eq!(cfg.tcp_mux_keepalive_interval, -1);
    assert_eq!(cfg.quic_keepalive_period, -1);
    assert_eq!(cfg.quic_max_idle_timeout, -1);
    assert_eq!(cfg.quic_max_incoming_streams, -1);

    // 官方运行期语义：
    // `NewHTTPReverseProxy` 对 <= 0 回落默认 60s；FrpX 保留 0=不限，负值回落 60s。
    assert_eq!(cfg.vhost_http_timeout(), Some(Duration::from_secs(60)));
    // 官方 `time.After(负数 * time.Second)` 立即到期。
    assert_eq!(cfg.user_conn_timeout(), Duration::ZERO);
    // 负数/0 都当未设置 → FrpX 默认 65507（不会像 Go 的负长度 panic）。
    assert_eq!(
        clamp_udp_packet_size(cfg.udp_packet_size),
        frpx_common::config::MAX_UDP_PACKET_SIZE
    );

    let cfg = parse_server_toml(
        r#"
bindPort = 7000
vhostHTTPTimeout = 12
userConnTimeout = 7
udpPacketSize = 1500
natholeAnalysisDataReserveHours = 24
transport.tcpKeepalive = 333
transport.tcpMuxKeepaliveInterval = 44
"#,
    )
    .expect("正数应原样保留");
    assert_eq!(cfg.vhost_http_timeout, 12);
    assert_eq!(cfg.user_conn_timeout, 7);
    assert_eq!(cfg.udp_packet_size, 1500);
    assert_eq!(cfg.nathole_analysis_data_reserve_hours, 24);
    assert_eq!(cfg.tcp_keepalive, 333);
    assert_eq!(cfg.tcp_mux_keepalive_interval, 44);
    assert_eq!(cfg.vhost_http_timeout(), Some(Duration::from_secs(12)));
    assert_eq!(cfg.user_conn_timeout(), Duration::from_secs(7));
}

/// `0` 的既有约定（非官方 `EmptyOr` 折算）不能被这次改动带偏。
#[test]
fn zero_semantics_stay_unchanged() {
    let cfg = parse_server_toml("bindPort = 7000\nvhostHTTPTimeout = 0\nuserConnTimeout = 0\n")
        .expect("0 合法");
    assert_eq!(cfg.vhost_http_timeout, 0);
    assert_eq!(cfg.vhost_http_timeout(), None, "0 = 不限（既有约定）");
    assert_eq!(
        cfg.user_conn_timeout(),
        Duration::from_secs(10),
        "0 按官方 EmptyOr 折算默认 10 秒"
    );
    // 负的 serverPort 不能被 complete() 当 0 折成 7000。
    let cfg = parse_client_toml("serverAddr = \"127.0.0.1\"\nserverPort = -1\n").unwrap();
    assert_eq!(cfg.server_port, -1);
}
