//! Round 25：官方 `--strict-config`（默认 true）与非严格模式（`=false`）的
//! 配置解析语义。
//!
//! 官方 v0.72.1：strict mode 对未知字段报错；`--strict-config=false` 时
//! TOML / JSON / YAML（含 includes）里的未知字段被忽略，而**已知字段**的
//! 类型/取值校验保持不变。这里锁定 FrpX 的 strict-aware 公开入口。

use std::path::PathBuf;

use frpx_common::config::{
    load_client_config, load_server_config, parse_client, parse_client_toml_with_strict,
    parse_client_with_strict, parse_server, parse_server_toml_with_strict,
    parse_server_with_strict, with_strict_config,
};

fn temp_dir(tag: &str) -> PathBuf {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "frpx-cli-strict-{tag}-{}-{stamp}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn client_unknown_field_strict_rejects_lenient_accepts() {
    let raw = r#"
serverAddr = "127.0.0.1"
serverPort = 7000
totallyUnknownField = 42

[[proxies]]
name = "web"
type = "tcp"
localPort = 22
remotePort = 6000
alsoUnknown = "ignored"
"#;
    let err = parse_client_with_strict(raw, true).expect_err("strict 必须拒绝未知字段");
    assert!(
        err.to_string().contains("unknown field"),
        "错误应说明 unknown field：{err}"
    );

    let cfg = parse_client_with_strict(raw, false).expect("非 strict 应忽略未知字段");
    assert_eq!(cfg.server_port, 7000);
    assert_eq!(cfg.proxies.len(), 1);
    assert_eq!(cfg.proxies[0].name, "web");
    assert_eq!(cfg.proxies[0].remote_port, 6000);

    // 线程局部 strict 开关必须在调用结束后恢复：默认入口仍按 strict 解析。
    assert!(
        parse_client(raw).is_err(),
        "lenient 调用后 strict 默认必须恢复"
    );
    assert!(parse_client_toml_with_strict(raw, false).is_ok());
}

#[test]
fn server_unknown_field_strict_rejects_lenient_accepts() {
    let raw = r#"
bindAddr = "127.0.0.1"
bindPort = 7123
mysteryKnob = true

[transport]
bogus = 1
"#;
    assert!(parse_server_with_strict(raw, true).is_err());
    let cfg = parse_server_with_strict(raw, false).expect("非 strict 应忽略未知字段");
    assert_eq!(cfg.frp_bind_port(), 7123);
    assert_eq!(cfg.bind_addr, "127.0.0.1");

    assert!(parse_server(raw).is_err(), "默认入口仍 strict");
    assert!(parse_server_toml_with_strict(raw, false).is_ok());
}

/// 类型专属字段写错位置（tcp 写 requestHeaders / natTraversal）在官方是
/// unknown field：strict 拒绝，非 strict 忽略。
#[test]
fn wrong_type_fields_are_strict_only() {
    let tcp_nat = r#"
[[proxies]]
name = "x"
type = "tcp"
localPort = 22
remotePort = 6000

[proxies.natTraversal]
disableAssistedAddrs = true
"#;
    assert!(parse_client_toml_with_strict(tcp_nat, true).is_err());
    assert!(parse_client_toml_with_strict(tcp_nat, false).is_ok());

    let http_on_tcp = r#"
[[proxies]]
name = "x"
type = "tcp"
localPort = 22
remotePort = 6000
[proxies.requestHeaders]
set = { a = "b" }
"#;
    assert!(parse_client_toml_with_strict(http_on_tcp, true).is_err());
    assert!(parse_client_toml_with_strict(http_on_tcp, false).is_ok());
}

/// 已知字段的类型错误不受 `--strict-config=false` 影响（官方仍会报错）。
#[test]
fn known_field_type_errors_still_fail_in_lenient_mode() {
    let raw = "serverPort = \"not-a-number\"\n";
    assert!(parse_client_with_strict(raw, true).is_err());
    assert!(parse_client_with_strict(raw, false).is_err());

    let raw = "bindPort = \"not-a-number\"\n";
    assert!(parse_server_with_strict(raw, true).is_err());
    assert!(parse_server_with_strict(raw, false).is_err());
}

/// includes 文件与主配置共用同一个 strict 开关（官方 LoadAdditionalClientConfigs
/// 把 strict 一路传下去）。
#[test]
fn includes_use_the_same_strict_flag() {
    let dir = temp_dir("includes");
    let inc = dir.join("inc.toml");
    std::fs::write(
        &inc,
        "[[proxies]]\nname = \"from-inc\"\ntype = \"tcp\"\nlocalPort = 22\nremotePort = 6001\nbogusInInclude = 1\n",
    )
    .unwrap();
    let main = dir.join("client.toml");
    let inc_path = inc.to_string_lossy().replace('\\', "/");
    std::fs::write(
        &main,
        format!("serverAddr = \"127.0.0.1\"\nincludes = [\"{inc_path}\"]\n"),
    )
    .unwrap();

    assert!(
        load_client_config(&main, true).is_err(),
        "strict 时 include 里的未知字段也要报错"
    );
    let cfg = load_client_config(&main, false).expect("lenient 时 include 里的未知字段应被忽略");
    assert_eq!(cfg.proxies.len(), 1);
    assert_eq!(cfg.proxies[0].name, "from-inc");

    // 服务端 load 入口同样接受 strict 开关。
    let srv = dir.join("server.toml");
    std::fs::write(&srv, "bindPort = 7000\nunknownServerField = 1\n").unwrap();
    assert!(load_server_config(&srv, true).is_err());
    assert!(load_server_config(&srv, false).is_ok());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn with_strict_config_restores_mode_on_error() {
    let raw = "serverAddr = \"127.0.0.1\"\nunknown = 1\n";
    let err = with_strict_config(false, || -> frpx_common::Result<()> {
        assert!(parse_client(raw).is_ok());
        Err(frpx_common::Error::Protocol("boom".into()))
    });
    assert!(err.is_err());
    // 即使闭包返回 Err，模式也要恢复成默认 strict。
    assert!(parse_client(raw).is_err());
}

/// 嵌套子表（webServer / transport / proxy.transport / log）里的未知字段也
/// 跟随同一个 strict 开关：strict 由 serde_ignored 统一捕获并报错，lenient
/// 直接忽略（不依赖 serde 的 `deny_unknown_fields`）。
#[test]
fn nested_unknown_fields_follow_strict_flag() {
    let client_cases = [
        "serverAddr = \"127.0.0.1\"\n[webServer]\naddr = \"127.0.0.1\"\nport = 0\nbogusWeb = 1\n",
        "serverAddr = \"127.0.0.1\"\n[transport]\nbogusTransport = 1\n",
        "serverAddr = \"127.0.0.1\"\n[log]\nbogusLog = 1\n",
        "serverAddr = \"127.0.0.1\"\n[[proxies]]\nname = \"p\"\ntype = \"tcp\"\nlocalPort = 22\nremotePort = 6000\n[proxies.transport]\nbogusProxyTransport = 1\n",
        "serverAddr = \"127.0.0.1\"\n[metricsServer]\nbogusMetrics = 1\n",
    ];
    for raw in client_cases {
        let err = match parse_client_with_strict(raw, true) {
            Ok(_) => panic!("strict 应拒绝：{raw}"),
            Err(e) => e,
        };
        assert!(
            err.to_string().contains("unknown field"),
            "strict 错误应说明 unknown field：{raw}\n{err}"
        );
        parse_client_with_strict(raw, false)
            .unwrap_or_else(|e| panic!("lenient 应接受：{raw}\n{e}"));
    }

    let server_cases = [
        "bindPort = 7000\n[webServer]\naddr = \"127.0.0.1\"\nport = 0\nbogusWeb = 1\n",
        "bindPort = 7000\n[transport]\nbogusTransport = 1\n",
        "bindPort = 7000\n[log]\nbogusLog = 1\n",
        "bindPort = 7000\n[metricsServer]\nbogusMetrics = 1\n",
    ];
    for raw in server_cases {
        let err = match parse_server_with_strict(raw, true) {
            Ok(_) => panic!("strict 应拒绝：{raw}"),
            Err(e) => e,
        };
        assert!(
            err.to_string().contains("unknown field"),
            "strict 错误应说明 unknown field：{raw}\n{err}"
        );
        parse_server_with_strict(raw, false)
            .unwrap_or_else(|e| panic!("lenient 应接受：{raw}\n{e}"));
    }
}
