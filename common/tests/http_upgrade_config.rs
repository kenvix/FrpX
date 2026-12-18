//! HTTP Upgrade 配置解析回归：`[transport.httpUpgrade]`（camel/underscore）、
//! 协议别名、默认值与非法值校验。

use nfrp_common::{
    config::{parse_client_toml, parse_server_toml, ClientConfig, ServerConfig},
    http_upgrade::{HttpUpgradeConfig, FRP_HTTP_UPGRADE_PATH},
};

fn client_with(extra: &str) -> nfrp_common::Result<ClientConfig> {
    parse_client_toml(&format!("serverAddr = \"127.0.0.1\"\n{extra}\n"))
}

fn server_with(extra: &str) -> nfrp_common::Result<ServerConfig> {
    parse_server_toml(&format!("bindPort = 7000\n{extra}\n"))
}

#[test]
fn defaults_are_the_documented_path_and_upgrade_token() {
    let cfg = HttpUpgradeConfig::default();
    assert_eq!(cfg.path, "/~!frp-upgrade");
    assert_eq!(cfg.path, FRP_HTTP_UPGRADE_PATH);
    assert_eq!(cfg.upgrade, "frp");
    assert_eq!(cfg.host, "");

    let client = ClientConfig::default();
    assert_eq!(client.http_upgrade, cfg);
    // 默认 transport.protocol = tcp：光配 httpUpgrade 段本身不启用。
    assert!(!client.http_upgrade_enabled());
    assert!(!client.http_upgrade_tls());

    let server = ServerConfig::default();
    assert_eq!(server.http_upgrade, cfg);
}

#[test]
fn transport_http_upgrade_table_is_hoisted_for_client_and_server() {
    for table in ["httpUpgrade", "http_upgrade"] {
        let text = format!(
            "[transport]\n\
             protocol = \"http-upgrade\"\n\
             [transport.{table}]\n\
             host = \"upgrade.example.com\"\n\
             path = \"/custom/upgrade\"\n\
             upgrade = \"websocket\"\n"
        );
        let client = client_with(&text).unwrap_or_else(|e| panic!("{table}: client: {e:#}"));
        assert_eq!(client.transport_protocol, "http-upgrade");
        assert_eq!(client.http_upgrade.host, "upgrade.example.com");
        assert_eq!(client.http_upgrade.path, "/custom/upgrade");
        assert_eq!(client.http_upgrade.upgrade, "websocket");
        assert!(client.http_upgrade_enabled());
        assert!(!client.http_upgrade_tls());
        assert!(!client.websocket_enabled());

        let server = server_with(&text).unwrap_or_else(|e| panic!("{table}: server: {e:#}"));
        assert_eq!(server.http_upgrade.host, "upgrade.example.com");
        assert_eq!(server.http_upgrade.path, "/custom/upgrade");
        assert_eq!(server.http_upgrade.upgrade, "websocket");
    }
}

#[test]
fn top_level_camel_and_snake_http_upgrade_fields_are_accepted() {
    for key in ["httpUpgrade", "http_upgrade"] {
        let client = client_with(&format!(
            "[transport]\nprotocol = \"http-upgrade\"\n\
             {key} = {{ host = \"h.example\", path = \"/p\", upgrade = \"frp\" }}\n"
        ))
        .unwrap_or_else(|e| panic!("{key}: {e:#}"));
        assert_eq!(client.http_upgrade.host, "h.example", "{key}");
        assert_eq!(client.http_upgrade.path, "/p", "{key}");
        assert_eq!(client.http_upgrade.upgrade, "frp", "{key}");

        let server = server_with(&format!(
            "{key} = {{ host = \"h.example\", path = \"/p\", upgrade = \"frp\" }}\n"
        ))
        .unwrap_or_else(|e| panic!("{key}: {e:#}"));
        assert_eq!(server.http_upgrade.host, "h.example", "{key}");
        assert_eq!(server.http_upgrade.path, "/p", "{key}");
    }
}

#[test]
fn protocol_names_and_aliases_are_accepted() {
    for (protocol, plain, tls) in [
        ("http-upgrade", true, false),
        ("http_upgrade", true, false),
        ("httpupgrade", true, false),
        ("HTTP-UPGRADE", true, false),
        ("http-upgrade-tls", false, true),
        ("http_upgrade_tls", false, true),
        ("httpupgradetls", false, true),
        ("HTTP-UPGRADE-TLS", false, true),
    ] {
        let client = client_with(&format!("[transport]\nprotocol = \"{protocol}\"\n"))
            .unwrap_or_else(|e| panic!("{protocol}: {e:#}"));
        assert_eq!(
            client.http_upgrade_enabled(),
            plain || tls,
            "{protocol}: 必须识别为 HTTP Upgrade"
        );
        assert_eq!(client.http_upgrade_tls(), tls, "{protocol}");
        assert!(!client.websocket_enabled(), "{protocol}");
        assert!(client.http_upgrade_enabled());

        let server = server_with(&format!("[transport]\nprotocol = \"{protocol}\"\n"))
            .unwrap_or_else(|e| panic!("{protocol}: server: {e:#}"));
        assert_eq!(server.transport_protocol, protocol);
    }

    // 未知协议仍然被拒绝，错误文案要提到 transport.protocol。
    for bad in ["http-upgrad", "httpupgrad", "http-upgrades"] {
        let err = client_with(&format!("[transport]\nprotocol = \"{bad}\"\n"))
            .expect_err(&format!("{bad} 应被拒"))
            .to_string();
        assert!(err.contains("invalid transport.protocol"), "{bad}: {err}");
    }
}

#[test]
fn websocket_shortcut_does_not_steal_http_upgrade_protocol() {
    let cfg =
        client_with("websocketEnable = true\n[transport]\nprotocol = \"http-upgrade\"\n").unwrap();
    assert!(cfg.http_upgrade_enabled());
    assert!(
        !cfg.websocket_enabled(),
        "显式 http-upgrade 必须优先于旧 websocketEnable 速记"
    );
}

#[test]
fn invalid_upgrade_path_token_host_are_rejected() {
    for (field, value) in [
        ("path", "no-leading-slash"),
        ("path", "/has space"),
        ("path", "/has\ttab"),
        ("upgrade", "h2c"),
        ("host", "bad host"),
    ] {
        let client = client_with(&format!(
            "[transport]\nprotocol = \"http-upgrade\"\n[transport.httpUpgrade]\n{field} = {value:?}\n"
        ))
        .expect_err(&format!("client {field}={value:?} 应被拒"))
        .to_string();
        assert!(
            client.contains("transport.httpUpgrade"),
            "client {field}={value:?}: {client}"
        );

        let server = server_with(&format!("[transport.httpUpgrade]\n{field} = {value:?}\n"))
            .expect_err(&format!("server {field}={value:?} 应被拒"))
            .to_string();
        assert!(
            server.contains("transport.httpUpgrade"),
            "server {field}={value:?}: {server}"
        );
    }
}

#[test]
fn unknown_transport_http_upgrade_fields_are_rejected() {
    let err = client_with(
        "[transport]\nprotocol = \"http-upgrade\"\n[transport.httpUpgrade]\nenable = true\n",
    )
    .expect_err("未知字段 enable 应被 strict 拒绝")
    .to_string();
    assert!(err.contains("enable"), "{err}");
}

#[test]
fn empty_or_blank_path_falls_back_to_default_and_ws_alias_is_canonical() {
    let cfg = client_with(
        "[transport]\nprotocol = \"http-upgrade\"\n[transport.httpUpgrade]\npath = \"   \"\nupgrade = \"WS\"\n",
    )
    .unwrap();
    assert_eq!(cfg.http_upgrade.effective_path(), "/~!frp-upgrade");
    assert_eq!(cfg.http_upgrade.effective_upgrade(), "websocket");
}

#[test]
fn use_system_ca_is_allowed_for_http_upgrade_tls_but_not_plain_without_tls() {
    let ok = client_with(
        "[transport]\nprotocol = \"http-upgrade-tls\"\n[transport.tls]\nenable = false\nuseSystemCa = true\n",
    )
    .expect("http-upgrade-tls 自带 TLS，应允许 useSystemCa");
    assert!(ok.http_upgrade_tls());
    assert!(ok.tls_use_system_ca);

    let err = client_with(
        "[transport]\nprotocol = \"http-upgrade\"\n[transport.tls]\nenable = false\nuseSystemCa = true\n",
    )
    .expect_err("明文 http-upgrade + 未开 tls 时 useSystemCa 应拒绝")
    .to_string();
    assert!(err.contains("transport.tls.enable"), "{err}");

    // 明文 http-upgrade 仍可显式开 tls.enable=true 走 TLS（ws 同口径）。
    let tls_on = client_with(
        "[transport]\nprotocol = \"http-upgrade\"\n[transport.tls]\nenable = true\nuseSystemCa = true\n",
    )
    .expect("http-upgrade + tls.enable=true 应允许 useSystemCa");
    assert!(!tls_on.http_upgrade_tls());
    assert!(tls_on.tls_enable);
}
