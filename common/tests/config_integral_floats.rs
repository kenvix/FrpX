//! 官方 frp 的 **TOML / YAML** 路径是 TOML/YAML → map[string]any →
//! `json.Marshal` → `encoding/json.Unmarshal` → Go struct：float64(7000) 被
//! 编码成 JSON `7000`（无小数点），Go 的 `int` / `int64` 字段能接收，所以
//! `serverPort = 7000.0` / `1e3` 合法。NFRP 原先直接把 `toml::Value` 交给
//! serde，`7000.0` 是 Float，会被 `expected u16` / `expected i64` 拒绝。
//! `frp_config::normalize_*` 在 TOML/YAML 路径先把整值 float 折成 Integer。
//!
//! **JSON 路径不同**（Round 28 review2 复核）：官方 `json.IsJSONBuffer` 时
//! 直接 `encoding/json.Unmarshal` 原始字节，Go int 字段只认整数字面量 ——
//! `{"serverPort":7000.0}` / `1e3` / `-1.0` 全部报 `cannot unmarshal number
//! 7000.0 into int`。所以 JSON 路径**不能**折算，要留给 serde / `port_text`
//! 拒绝（实测官方 v0.72.1 与源码一致）。
//!
//! 非整值 `7000.5` 在 TOML/YAML/JSON 三种格式里都拒绝；`nan` / `inf` 也都
//! 拒绝（TOML/YAML 在官方 `json.Marshal` 阶段报 unsupported value，JSON 语法
//! 本身不接受 NaN/Infinity 字面量）。

use nfrp_common::config::{parse_client, parse_client_toml, parse_server_toml};

#[test]
fn client_integral_floats_are_accepted_for_go_int_fields() {
    let cfg = parse_client_toml(
        r#"
serverAddr = "127.0.0.1"
serverPort = 7000.0
udpPacketSize = 1500.0
transport.dialServerTimeout = 10.0
transport.dialServerKeepalive = 7200.0
transport.tcpMuxKeepaliveInterval = 30.0
transport.poolCount = 1.0
transport.heartbeatTimeout = -1.0
transport.quic.keepalivePeriod = 10.0
transport.quic.maxIdleTimeout = 30.0
transport.quic.maxIncomingStreams = 100000.0

[webServer]
port = 7405.0

[[proxies]]
name = "p"
type = "tcp"
localPort = 22.0
remotePort = 6000.0
"#,
    )
    .expect("官方 verify 接受的整值 float 必须能解析");
    assert_eq!(cfg.server_port, 7000);
    assert_eq!(cfg.udp_packet_size, 1500);
    assert_eq!(cfg.dial_server_timeout, 10);
    assert_eq!(cfg.dial_server_keepalive, 7200);
    assert_eq!(cfg.tcp_mux_keepalive_interval, 30);
    assert_eq!(cfg.pool_count, 1);
    assert_eq!(cfg.heartbeat_timeout, -1);
    assert_eq!(cfg.quic_keepalive_period, 10);
    assert_eq!(cfg.quic_max_idle_timeout, 30);
    assert_eq!(cfg.quic_max_incoming_streams, 100000);
    assert_eq!(cfg.web_server.port, 7405);
    assert_eq!(cfg.proxies[0].remote_port, 6000);
    assert_eq!(cfg.proxies[0].local_addr, "127.0.0.1:22");
}

#[test]
fn server_integral_floats_are_accepted_for_go_int_fields() {
    let cfg = parse_server_toml(
        r#"
bindPort = 7096.0
kcpBindPort = 0.0
quicBindPort = 0.0
vhostHTTPPort = 0.0
vhostHTTPSPort = 0.0
tcpmuxHTTPConnectPort = 0.0
vhostHTTPTimeout = 60.0
userConnTimeout = 10.0
udpPacketSize = 1500.0
natholeAnalysisDataReserveHours = 168.0
maxPortsPerClient = 2.0
transport.maxPoolCount = 5.0
transport.tcpKeepalive = 7200.0
transport.tcpMuxKeepaliveInterval = 30.0
transport.heartbeatTimeout = -1.0
allowPorts = [{ start = 1000.0, end = 2000.0 }, { single = 8443.0 }]

[webServer]
port = 7405.0

[metricsServer]
port = 7500.0

[log]
maxDays = 3.0
"#,
    )
    .expect("官方 verify 接受的整值 float 必须能解析");
    assert_eq!(cfg.frp_bind_port(), 7096);
    assert_eq!(cfg.kcp_bind_port, None, "0.0 仍按官方语义 = 不启用");
    assert_eq!(cfg.quic_bind_port, None);
    assert_eq!(cfg.vhost_http_port, None);
    assert_eq!(cfg.vhost_https_port, None);
    assert_eq!(cfg.tcpmux_http_connect_port, None);
    assert_eq!(cfg.vhost_http_timeout, 60);
    assert_eq!(cfg.user_conn_timeout, 10);
    assert_eq!(cfg.udp_packet_size, 1500);
    assert_eq!(cfg.nathole_analysis_data_reserve_hours, 168);
    assert_eq!(cfg.max_ports_per_client, 2);
    assert_eq!(cfg.max_pool_count, 5);
    assert_eq!(cfg.tcp_keepalive, 7200);
    assert_eq!(cfg.tcp_mux_keepalive_interval, 30);
    assert_eq!(cfg.heartbeat_timeout, -1);
    assert_eq!(cfg.web_server.port, 7405);
    assert_eq!(cfg.metrics_server.port, 7500);
    assert_eq!(cfg.max_days, 3);
    assert_eq!(cfg.allow_ports.len(), 2);
    assert_eq!(cfg.allow_ports[0].start, 1000);
    assert_eq!(cfg.allow_ports[0].end, 2000);
    assert_eq!(cfg.allow_ports[1].start, 8443);
    assert_eq!(cfg.allow_ports[1].end, 8443);
}

#[test]
fn negative_integral_floats_keep_signed_values() {
    let cfg = parse_client_toml(
        "serverAddr = \"127.0.0.1\"\nserverPort = -1.0\ntransport.dialServerTimeout = -1.0\n",
    )
    .expect("负整值 float 应解成负整数");
    assert_eq!(cfg.server_port, -1);
    assert_eq!(cfg.dial_server_timeout, -1);

    let cfg = parse_server_toml(
        "bindPort = 7000\nvhostHTTPTimeout = -1.0\nuserConnTimeout = -1.0\ntransport.tcpKeepalive = -1.0\nudpPacketSize = -1.0\n",
    )
    .expect("负整值 float 应解成负整数");
    assert_eq!(cfg.vhost_http_timeout, -1);
    assert_eq!(cfg.user_conn_timeout, -1);
    assert_eq!(cfg.tcp_keepalive, -1);
    assert_eq!(cfg.udp_packet_size, -1);
}

/// **格式差异（Round 28 review2 复核）**：只有 TOML / YAML 接受整值 float，
/// JSON 不接受。
///
/// 官方 `LoadConfigure`（`pkg/config/load.go:176-217`）：
/// * TOML：`toml.Unmarshal` → `any` → `json.Marshal` —— float64(7000) 编成
///   JSON `7000`，Go int 字段接受；
/// * YAML（strict）：`yaml.Unmarshal` → `any` → `json.Marshal` —— 同上；
/// * JSON：`json.IsJSONBuffer` 为真时**直接** `encoding/json.Unmarshal(b, c)`，
///   Go 的 int 字段只认整数字面量：`7000.0` / `1e3` / `-1.0` 全部报
///   `cannot unmarshal number 7000.0 into int`。
///
/// 实测官方 frpc/frps v0.72.1 与上述源码一致（保存了探针输出）。
#[test]
fn toml_and_yaml_integral_floats_accepted_but_json_rejects() {
    // YAML：接受（yaml → any → json.Marshal → "7000"）。
    let cfg = parse_client("serverAddr: 127.0.0.1\nserverPort: 7000.0\n")
        .expect("YAML 里的 7000.0 官方能解进 int");
    assert_eq!(cfg.server_port, 7000);
    let cfg = parse_client(
        "serverAddr: 127.0.0.1\ntransport:\n  dialServerTimeout: 10.0\nudpPacketSize: 1500.0\n",
    )
    .expect("YAML 嵌套字段的 10.0 / 1500.0 也应接受");
    assert_eq!(cfg.dial_server_timeout, 10);
    assert_eq!(cfg.udp_packet_size, 1500);
    let cfg = parse_server_toml("bindPort: 7096.0\nwebServer:\n  port: 7405.0\n")
        .expect("YAML 服务端整值 float 应接受");
    assert_eq!(cfg.frp_bind_port(), 7096);
    assert_eq!(cfg.web_server.port, 7405);

    // JSON：整值 float 一律拒绝（Go int 只认整数字面量），客户端与服务端同。
    let client_json = [
        r#"{"serverAddr":"127.0.0.1","serverPort":7000.0}"#,
        r#"{"serverAddr":"127.0.0.1","serverPort":1e3}"#,
        r#"{"serverAddr":"127.0.0.1","serverPort":-1.0}"#,
        r#"{"serverAddr":"127.0.0.1","transport":{"dialServerTimeout":10.0}}"#,
        r#"{"serverAddr":"127.0.0.1","udpPacketSize":1500.0}"#,
        r#"{"serverAddr":"127.0.0.1","transport":{"quic":{"keepalivePeriod":10.0}}}"#,
        r#"{"serverAddr":"127.0.0.1","proxies":[{"name":"p","type":"tcp","localPort":22.0,"remotePort":6000.0}]}"#,
    ];
    for raw in client_json {
        let err = parse_client_toml(raw)
            .expect_err(&format!("JSON 整值 float 应被拒：{raw}"))
            .to_string();
        assert!(
            err.contains("floating point")
                || err.contains("cannot unmarshal")
                || err.contains("localPort"),
            "错误应说明类型不对：{raw} -> {err}"
        );
    }
    let server_json = [
        r#"{"bindPort":7096.0}"#,
        r#"{"vhostHTTPTimeout":60.0}"#,
        r#"{"webServer":{"port":7405.0}}"#,
        r#"{"maxPortsPerClient":2.0}"#,
        r#"{"allowPorts":[{"start":1000.0,"end":2000.0}]}"#,
        r#"{"transport":{"tcpKeepalive":-1.0}}"#,
    ];
    for raw in server_json {
        let err = parse_server_toml(raw)
            .expect_err(&format!("JSON 整值 float 应被拒：{raw}"))
            .to_string();
        assert!(
            err.contains("floating point") || err.contains("cannot unmarshal"),
            "错误应说明类型不对：{raw} -> {err}"
        );
    }

    // JSON 的整数字面量仍正常接受（证明不是把 JSON 整体拒了）。
    let cfg = parse_client_toml(
        r#"{"serverAddr":"127.0.0.1","serverPort":7000,"udpPacketSize":1500,"proxies":[{"name":"p","type":"tcp","localPort":22,"remotePort":6000}]}"#,
    )
    .expect("JSON 整数字面量应照常接受");
    assert_eq!(cfg.server_port, 7000);
    assert_eq!(cfg.udp_packet_size, 1500);
    assert_eq!(cfg.proxies[0].local_addr, "127.0.0.1:22");
    assert_eq!(cfg.proxies[0].remote_port, 6000);
    let cfg = parse_server_toml(r#"{"bindPort":7096,"webServer":{"port":7405}}"#)
        .expect("JSON 整数字面量的服务端配置应接受");
    assert_eq!(cfg.frp_bind_port(), 7096);
    assert_eq!(cfg.web_server.port, 7405);
}

/// NaN / Inf：三条路径都拒绝（TOML/YAML 的 float NaN/Inf 在官方
/// `json.Marshal` 时报 `json: unsupported value: NaN/+Inf`；JSON 语法本身
/// 不允许 NaN/Infinity 字面量，Go 报 `invalid character 'N' ...`）。
/// NFRP 的拒绝路径不同（serde 报 invalid type floating point / JSON 语法错误），
/// 但 verdict 一致：全部 reject。
#[test]
fn nan_inf_are_rejected_in_all_formats() {
    let toml_cases = [
        "serverAddr = \"127.0.0.1\"\nserverPort = nan\n",
        "serverAddr = \"127.0.0.1\"\nserverPort = inf\n",
        "serverAddr = \"127.0.0.1\"\nserverPort = -inf\n",
    ];
    for raw in toml_cases {
        assert!(parse_client_toml(raw).is_err(), "TOML {raw:?} 应被拒");
    }
    let yaml_cases = [
        "serverAddr: 127.0.0.1\nserverPort: .nan\n",
        "serverAddr: 127.0.0.1\nserverPort: .inf\n",
    ];
    for raw in yaml_cases {
        assert!(parse_client(raw).is_err(), "YAML {raw:?} 应被拒");
    }
    for raw in [
        r#"{"serverAddr":"127.0.0.1","serverPort":NaN}"#,
        r#"{"serverAddr":"127.0.0.1","serverPort":Infinity}"#,
    ] {
        assert!(parse_client_toml(raw).is_err(), "JSON {raw} 应被拒");
    }
    for raw in ["bindPort = nan\n", "bindPort = inf\n"] {
        assert!(
            parse_server_toml(raw).is_err(),
            "服务端 TOML {raw:?} 应被拒"
        );
    }
}

#[test]
fn fractional_floats_are_still_rejected() {
    let cases = [
        (
            "client",
            "serverAddr = \"127.0.0.1\"\nserverPort = 7000.5\n",
        ),
        (
            "client",
            "serverAddr = \"127.0.0.1\"\ntransport.dialServerTimeout = 10.5\n",
        ),
        (
            "client",
            "serverAddr = \"127.0.0.1\"\nudpPacketSize = 1500.5\n",
        ),
        ("server", "bindPort = 7096.5\n"),
        ("server", "vhostHTTPTimeout = 60.5\n"),
        ("server", "userConnTimeout = 10.5\n"),
        ("server", "transport.tcpKeepalive = 7200.5\n"),
        ("server", "udpPacketSize = 1500.5\n"),
        ("server", "[webServer]\nport = 7405.5\n"),
    ];
    for (side, raw) in cases {
        let err = if side == "client" {
            parse_client_toml(raw).expect_err(raw).to_string()
        } else {
            parse_server_toml(raw).expect_err(raw).to_string()
        };
        assert!(
            err.contains("floating point") || err.contains("invalid type"),
            "{side} {raw:?}: {err}"
        );
    }
}

/// TOML 的 `1e3` 经 `toml.Unmarshal` 是 float64(1000)，`json.Marshal` 输出
/// `1000` → Go int 接受；`7_096.0` 是 TOML 合法 float 写法。注意 JSON 的
/// `1e3` 不走这条路（见上）。
#[test]
fn exponent_and_underscore_integral_floats() {
    let cfg = parse_client_toml("serverAddr = \"127.0.0.1\"\nserverPort = 1e3\n").unwrap();
    assert_eq!(cfg.server_port, 1000);
    let cfg = parse_server_toml("bindPort = 7_096.0\n").unwrap();
    assert_eq!(cfg.frp_bind_port(), 7096);
}
