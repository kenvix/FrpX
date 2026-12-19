//! Round 29 config-surface differential fixes (legacy includes / local defaults /
//! proxyProtocolVersion casing), verified against official frp v0.72.1 probes.

use std::path::PathBuf;

use nfrp_common::config::{parse_client_toml, ClientConfig};

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "nfrp-r29-surface-{tag}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("创建临时目录");
    dir
}

/// INI / TOML 里都可用的绝对路径写法（正斜杠）。
fn slash(p: &std::path::Path) -> String {
    p.to_string_lossy().replace('\\', "/")
}

/// 官方 legacy INI 主配置的 `includes`：`legacy.ParseClientConfig` 用
/// `getIncludeContents` 把 include 文件原文拼进主 INI 缓冲区，再交给
/// `LoadAllProxyConfsFromIni` —— include 里只有代理段，**不要求 `[common]`**。
/// NFRP 原先因 `is_legacy_ini` 要求 `[common]`，把这些 include 当 TOML 解析而
/// 报 `invalid string expected`（官方 verify rc0）。
#[test]
fn legacy_include_files_are_parsed_as_ini_without_common() {
    let dir = temp_dir("legacy-include");
    let main = dir.join("frpc.ini");
    let inc_a = dir.join("inc-a.ini");
    std::fs::write(
        &main,
        format!(
            "[common]\nserver_addr = 127.0.0.1\nserver_port = 7000\nincludes = {}\n",
            slash(&inc_a)
        ),
    )
    .unwrap();
    std::fs::write(
        dir.join("inc-a.ini"),
        "[ssh]\ntype = tcp\nlocal_ip = 127.0.0.1\nlocal_port = 22\nremote_port = 6000\n",
    )
    .unwrap();
    let cfg = ClientConfig::load(&main).expect("legacy INI include（无 [common]）应能加载");
    assert_eq!(cfg.proxies.len(), 1);
    assert_eq!(cfg.proxies[0].name, "ssh");
    assert_eq!(cfg.proxies[0].local_addr, "127.0.0.1:22");
    assert_eq!(cfg.proxies[0].remote_port, 6000);

    // glob 与注释-only include 都按 legacy INI 语义处理。
    std::fs::write(
        &main,
        format!(
            "[common]\nserver_addr = 127.0.0.1\nincludes = {}\n",
            slash(&dir.join("inc-*.ini"))
        ),
    )
    .unwrap();
    std::fs::write(
        dir.join("inc-b.ini"),
        "[web]\ntype = tcp\nlocal_ip = 127.0.0.1\nlocal_port = 23\nremote_port = 6001\n",
    )
    .unwrap();
    std::fs::write(dir.join("inc-c.ini"), "; comment only\n").unwrap();
    let cfg = ClientConfig::load(&main).expect("legacy glob include 应能加载");
    let mut names: Vec<&str> = cfg.proxies.iter().map(|p| p.name.as_str()).collect();
    names.sort();
    assert_eq!(names, vec!["ssh", "web"]);

    // 同名覆盖：官方 legacy 用 map `proxyConfs[name] = newConf`（include 后读，
    // 后者覆盖前者，不报 duplicated）。主配置 [ssh] 与 include [ssh] 应只剩一条，
    // 且以 include 的 remote_port 为准。
    std::fs::write(
        &main,
        format!(
            "[common]\nserver_addr = 127.0.0.1\nincludes = {}\n\n[ssh]\ntype = tcp\nlocal_ip = 127.0.0.1\nlocal_port = 2222\nremote_port = 6666\n",
            slash(&inc_a)
        ),
    )
    .unwrap();
    let cfg = ClientConfig::load(&main).expect("legacy 同名 include 后者覆盖前者");
    assert_eq!(cfg.proxies.len(), 1, "同名只应保留一条");
    assert_eq!(cfg.proxies[0].name, "ssh");
    assert_eq!(cfg.proxies[0].local_addr, "127.0.0.1:22");
    assert_eq!(cfg.proxies[0].remote_port, 6000);

    let _ = std::fs::remove_dir_all(&dir);
}

/// TOML 主配置的 include 走官方 `LoadConfigureFromFile`（TOML/JSON/YAML 解码），
/// **不会**识别 legacy INI：include 里写 `[common]` 在官方 strict 下是未知字段
/// （实测官方报错）。NFRP 原先的 `is_legacy_ini` 特判会放行，现改为只有 legacy
/// 主配置才按 INI 解析 include。
#[test]
fn toml_include_with_legacy_common_is_rejected() {
    let dir = temp_dir("toml-include-common");
    let main = dir.join("frpc.toml");
    let inc_ini = dir.join("inc.ini");
    std::fs::write(
        &main,
        format!(
            "serverAddr = \"127.0.0.1\"\nincludes = [\"{}\"]\n",
            slash(&inc_ini)
        ),
    )
    .unwrap();
    std::fs::write(
        dir.join("inc.ini"),
        "[common]\nserver_addr = 127.0.0.1\n\n[ssh]\ntype = tcp\nlocal_ip = 127.0.0.1\nlocal_port = 22\nremote_port = 6000\n",
    )
    .unwrap();
    let err = ClientConfig::load(&main)
        .expect_err("TOML 主配置的 include 里 [common] 是未知字段（官方同样 reject）")
        .to_string();
    assert!(
        err.contains("common") || err.contains("unknown field"),
        "应报未知字段：{err}"
    );

    // TOML include（官方语法）在同一路径下正常合并。
    std::fs::write(
        dir.join("inc.toml"),
        "[[proxies]]\nname = \"p\"\ntype = \"tcp\"\nlocalPort = 22\nremotePort = 6000\n",
    )
    .unwrap();
    std::fs::write(
        &main,
        format!(
            "serverAddr = \"127.0.0.1\"\nincludes = [\"{}\"]\n",
            slash(&dir.join("inc.toml"))
        ),
    )
    .unwrap();
    let cfg = ClientConfig::load(&main).expect("TOML include 应合并");
    assert_eq!(cfg.proxies.len(), 1);
    assert_eq!(cfg.proxies[0].local_addr, "127.0.0.1:22");
    assert_eq!(cfg.proxies[0].remote_port, 6000);

    let _ = std::fs::remove_dir_all(&dir);
}

/// 官方 `ProxyBackend.Complete()` 把 LocalIP 缺省补齐 127.0.0.1、LocalPort 保持
/// 0；`[[proxies]]` 只写 `name/type/remotePort`（省略 localIP/localPort）是
/// 合法官方配置。NFRP 原先只在插件代理上补 `127.0.0.1:0`，非插件代理报
/// `missing field local_addr`。
#[test]
fn proxy_local_ip_port_defaults_match_official_complete() {
    let cfg = parse_client_toml(
        "serverAddr = \"127.0.0.1\"\n[[proxies]]\nname = \"p\"\ntype = \"tcp\"\nremotePort = 6000\n",
    )
    .expect("省略 localIP/localPort 的官方合法代理应被接受");
    assert_eq!(cfg.proxies[0].local_addr, "127.0.0.1:0");

    let cfg = parse_client_toml(
        "serverAddr = \"127.0.0.1\"\n[[proxies]]\nname = \"p\"\ntype = \"http\"\ncustomDomains = [\"a.example.com\"]\n",
    )
    .expect("http 代理同样可省略本地地址");
    assert_eq!(cfg.proxies[0].local_addr, "127.0.0.1:0");

    let cfg = parse_client_toml(
        "serverAddr = \"127.0.0.1\"\n[[proxies]]\nname = \"p\"\ntype = \"stcp\"\nsecretKey = \"sk\"\n",
    )
    .expect("stcp 代理同样可省略本地地址");
    assert_eq!(cfg.proxies[0].local_addr, "127.0.0.1:0");

    // localIP-only：完整地址是 `<ip>:0`，不是裸 IP；空 localIP 也回落 127.0.0.1:0。
    let cfg = parse_client_toml(
        "serverAddr = \"127.0.0.1\"\n[[proxies]]\nname = \"p\"\ntype = \"tcp\"\nlocalIP = \"127.0.0.1\"\nremotePort = 6000\n",
    )
    .unwrap();
    assert_eq!(cfg.proxies[0].local_addr, "127.0.0.1:0");

    let cfg = parse_client_toml(
        "serverAddr = \"127.0.0.1\"\n[[proxies]]\nname = \"p\"\ntype = \"tcp\"\nlocalIP = \"::1\"\nremotePort = 6000\n",
    )
    .unwrap();
    assert_eq!(cfg.proxies[0].local_addr, "[::1]:0");

    let cfg = parse_client_toml(
        "serverAddr = \"127.0.0.1\"\n[[proxies]]\nname = \"p\"\ntype = \"tcp\"\nlocalIP = \"\"\nremotePort = 6000\n",
    )
    .unwrap();
    assert_eq!(cfg.proxies[0].local_addr, "127.0.0.1:0");

    // localPort-only：保留原行为 127.0.0.1:<port>。
    let cfg = parse_client_toml(
        "serverAddr = \"127.0.0.1\"\n[[proxies]]\nname = \"p\"\ntype = \"tcp\"\nlocalPort = 22\nremotePort = 6000\n",
    )
    .unwrap();
    assert_eq!(cfg.proxies[0].local_addr, "127.0.0.1:22");
}

/// 官方 `validateProxyBaseConfigForClient`：`proxyProtocolVersion` 只接受
/// 大小写精确的 `""` / `"v1"` / `"v2"`。`"V2"` / `" v1 "` 在官方 verify 被拒
/// （实测 v0.72.1）；NFRP 原先 `eq_ignore_ascii_case` + trim 会接受。
#[test]
fn proxy_protocol_version_is_case_and_space_exact() {
    for (value, ok) in [
        ("\"\"", true),
        ("\"v1\"", true),
        ("\"v2\"", true),
        ("\"V2\"", false),
        ("\" v1 \"", false),
        ("\"v3\"", false),
    ] {
        let raw = format!(
            "serverAddr = \"127.0.0.1\"\n[[proxies]]\nname = \"p\"\ntype = \"tcp\"\nlocalPort = 22\nremotePort = 6000\ntransport.proxyProtocolVersion = {value}\n"
        );
        let got = parse_client_toml(&raw);
        assert_eq!(
            got.is_ok(),
            ok,
            "proxyProtocolVersion={value}: {:?}",
            got.err().map(|e| e.to_string())
        );
        if !ok {
            let err = got.unwrap_err().to_string();
            assert!(
                err.contains("not support proxy protocol version"),
                "{value}: {err}"
            );
        }
    }
}
