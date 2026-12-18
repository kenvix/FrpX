//! Round 28：VirtualNet 的 IPv6 配置语义（`virtualNet.address` / `[vnet] subnet` /
//! `virtual_net` 访客的 `destinationIP`）。
//!
//! 官方 frp v0.72.1 的 `verify` 只要求 `featureGates.VirtualNet = true` 且
//! `virtualNet.address` 非空；地址在运行期交给 `net.ParseCIDR` / `ipv6.ParseHeader`，
//! 所以 `fd00::2/64` 是合法配置。NFrp 以前校验只接受 IPv4、`destinationIP`
//! 显式拒绝 IPv6；这里锁住修复后的行为，同时确认 IPv4 仍不受影响。

use nfrp_common::config::{
    parse_client_toml, parse_client_toml_with_strict, validate_virtual_net_preflight,
};
use nfrp_common::vnet_config::Subnet;

fn ipv6_vnet_config() -> String {
    r#"
serverAddr = "127.0.0.1"
featureGates = { VirtualNet = true }
virtualNet.address = "fd00::2/64"

[[proxies]]
name = "unused"
type = "tcp"
localPort = 8080
remotePort = 18080

[[visitors]]
name = "vnet-visitor"
type = "stcp"
serverName = "vnet-server"
secretKey = "sk"
bindPort = -1
[visitors.plugin]
type = "virtual_net"
destinationIP = "fd00::1"
"#
    .to_string()
}

#[test]
fn official_ipv6_address_only_config_passes_verify_and_defaults_port() {
    let cfg =
        parse_client_toml(&ipv6_vnet_config()).expect("官方 IPv6 virtualNet.address 必须能解析");
    assert_eq!(cfg.virtual_net.address, "fd00::2/64");
    assert!(cfg.virtual_net.is_enabled());
    assert_eq!(cfg.virtual_net.server_port, 0);
    assert_eq!(
        cfg.virtual_net.effective_server_port(),
        nfrp_common::vnet_config::DEFAULT_VNET_SERVER_PORT
    );
    assert!(
        validate_virtual_net_preflight(&cfg).is_ok(),
        "IPv6 address-only 配置的 verify 预检必须放行"
    );

    // strict 解析同样通过（官方默认 strict）。
    assert!(
        parse_client_toml_with_strict(&ipv6_vnet_config(), true).is_ok(),
        "strict mode 下官方 IPv6 address-only 配置也必须通过"
    );
}

#[test]
fn ipv6_visitor_destination_ip_is_accepted() {
    let cfg = parse_client_toml(&ipv6_vnet_config()).expect("IPv6 destinationIP 必须能解析");
    let visitor = cfg
        .visitors
        .iter()
        .find(|v| v.name == "vnet-visitor")
        .expect("visitor 应存在");
    assert!(visitor.is_virtual_net_plugin());
    assert_eq!(visitor.plugin_destination_ip, "fd00::1");
    assert!(
        validate_virtual_net_preflight(&cfg).is_ok(),
        "IPv6 virtual_net visitor 不能把 verify 弄红"
    );

    // 非法 destinationIP 仍然拒绝（解析期）。
    let bad = ipv6_vnet_config().replace(
        r#"destinationIP = "fd00::1""#,
        r#"destinationIP = "fd00::zz""#,
    );
    let err = parse_client_toml(&bad)
        .expect_err("非法 IPv6 destinationIP 必须被拒")
        .to_string();
    assert!(err.contains("destinationIP"), "{err}");
}

#[test]
fn ipv6_subnet_parses_and_mixed_family_is_rejected() {
    let subnet = Subnet::parse("fd00::/64").expect("IPv6 网段应可解析");
    assert_eq!(subnet.to_string(), "fd00::/64");
    assert!(subnet.is_v6());

    // address 是 IPv6、subnet 是 IPv4：预检必须明确报地址族不一致。
    let mixed = r#"
serverAddr = "127.0.0.1"
featureGates = { VirtualNet = true }
virtualNet.address = "fd00::2/64"
virtualNet.subnet = "100.64.0.0/24"
"#;
    let cfg = parse_client_toml(mixed).expect("解析本身应成功，错误在 validate 阶段报");
    let err = validate_virtual_net_preflight(&cfg)
        .expect_err("地址族混用必须被拒")
        .to_string();
    assert!(err.contains("地址族不一致"), "{err}");
}

#[test]
fn ipv4_virtual_net_semantics_unchanged() {
    let cfg = parse_client_toml(
        r#"
serverAddr = "127.0.0.1"
featureGates = { VirtualNet = true }
virtualNet.address = "100.86.1.1/24"
"#,
    )
    .expect("IPv4 address-only 配置仍应通过");
    assert!(validate_virtual_net_preflight(&cfg).is_ok());
    let subnet = Subnet::parse("100.64.0.0/24").unwrap();
    assert!(subnet.contains("100.64.0.2".parse().unwrap()));
    assert!(!subnet.contains("fd00::2".parse().unwrap()));
}
