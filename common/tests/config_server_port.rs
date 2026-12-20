//! 官方 `serverPort` 是 Go `int`（不是 `uint16`）：
//!
//! * `frpc verify` 接受 `-1` / `65536` / `70000`；
//! * `0` 由 `Complete()` 折算成默认 7000；
//! * 范围错误在 `net.Dial` 才暴露（`dial tcp: address -1: invalid port`），
//!   由 `client/src/dial.rs` 的运行期校验负责。
//!
//! FrpX 原先用 `u16`，这三个值在反序列化时就被拒（`expected u16`）。
//! 现在用 `i64` 接收：解析/verify 通过，越界值运行期报错。

use frpx_common::config::{parse_client, parse_client_toml};

#[test]
fn server_port_accepts_official_int_values_at_parse_time() {
    for (port, expected) in [
        (-1i64, -1),
        (65536, 65536),
        (70000, 70000),
        (0, 7000),
        (1, 1),
        (65535, 65535),
    ] {
        let toml = format!("serverAddr = \"127.0.0.1\"\nserverPort = {port}\n");
        let cfg =
            parse_client_toml(&toml).unwrap_or_else(|e| panic!("TOML serverPort={port}: {e:#}"));
        assert_eq!(
            cfg.server_port, expected,
            "TOML serverPort={port} 应解析为 {expected}"
        );

        let ini = format!("[common]\nserver_addr = 127.0.0.1\nserver_port = {port}\n");
        let cfg = parse_client(&ini).unwrap_or_else(|e| panic!("INI serverPort={port}: {e:#}"));
        assert_eq!(
            cfg.server_port, expected,
            "INI serverPort={port} 应解析为 {expected}"
        );
    }
}

#[test]
fn server_port_accepts_int64_wide_values_like_official_amd64_int() {
    // Go 的 int 在 amd64 上是 64 位；decode 阶段只要求是个 int。
    for port in [2147483648i64, 4294967296, i64::MAX] {
        let cfg = parse_client_toml(&format!(
            "serverAddr = \"127.0.0.1\"\nserverPort = {port}\n"
        ))
        .unwrap_or_else(|e| panic!("serverPort={port}: {e:#}"));
        assert_eq!(cfg.server_port, port);
    }
    // 超过 int64 的 TOML 整数由 toml 解析器报错（官方 TOML 也一样）。
    assert!(
        parse_client_toml("serverAddr = \"127.0.0.1\"\nserverPort = 9223372036854775808\n")
            .is_err()
    );
    // 非整值 float 仍被拒（官方 `cannot unmarshal number 7000.5 into int`）。
    let err = parse_client_toml("serverAddr = \"127.0.0.1\"\nserverPort = 7000.5\n")
        .expect_err("7000.5 不是 int")
        .to_string();
    assert!(err.contains("floating point"), "{err}");
}

#[test]
fn server_port_negative_survives_complete_and_verify_formatting() {
    let cfg = parse_client_toml(
        "serverAddr = \"127.0.0.1\"\nserverPort = -1\ntransport.dialServerTimeout = 1\n",
    )
    .unwrap();
    assert_eq!(cfg.server_port, -1);
    // 运行期拼出来的拨号目标与官方 `net.JoinHostPort(serverAddr, itoa(port))` 一致。
    assert_eq!(
        format!("{}:{}", cfg.server_addr, cfg.server_port),
        "127.0.0.1:-1"
    );
}
