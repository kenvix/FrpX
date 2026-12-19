//! Round 30 config-edge parity fixes, verified against official frp v0.72.1 probes.
//!
//! Official behaviours probed at v0.72.1:
//! * `sshTunnelGateway.bindPort` is Go `int`: verify accepts -1 / 65536 / 70000
//!   (and integral floats); -1 disables (`> 0`), >65535 fails at listen.
//! * `httpPlugins[].addr` empty / omitted is accepted by verify (runtime HTTP
//!   request on a relative URL fails).
//! * legacy INI unknown `plugin` names are accepted by verify (legacy conversion
//!   only stores `Plugin.Type`; runtime `plugin.Create` reports not registered);
//!   TOML `[proxies.plugin] type = "unknown"` is rejected at decode.
//! * legacy `plugin = virtual_net` without virtualNet runtime passes verify.
//! * `log.maxDays = 0` folds to default 3 (`LogConfig.Complete` EmptyOr).
//! * `transport.maxPoolCount = 0` / unset folds to default 5 (`Complete` EmptyOr)
//!   — API v2 and the data plane must agree.
//! * Retained NFRP divergences (documented): `vhostHTTPTimeout = 0` = unlimited
//!   (official folds 0→60); legacy malformed `allow_ports` errors instead of
//!   official's silent "allow all".

use nfrp_common::config::{
    parse_client, parse_client_toml, parse_server, parse_server_toml, ServerConfig,
};
use nfrp_common::plugin::PluginManager;

#[test]
fn ssh_tunnel_gateway_bind_port_accepts_official_int_values() {
    for (value, expected, enabled) in [
        ("-1", -1i64, false),
        ("0", 0, false),
        ("65535", 65535, true),
        ("65536", 65536, true),
        ("70000", 70000, true),
    ] {
        let raw = format!("bindPort = 7000\n[sshTunnelGateway]\nbindPort = {value}\n");
        let cfg = parse_server_toml(&raw).unwrap_or_else(|e| {
            panic!("官方 verify 接受 sshTunnelGateway.bindPort={value}: {e:#}")
        });
        assert_eq!(cfg.ssh_tunnel_gateway.bind_port, expected);
        assert_eq!(cfg.ssh_tunnel_gateway.enabled(), enabled, "{value}");
    }
    // 官方 TOML 解码把整值 float 归一成 int（实测 verify 接受 7000.0）。
    let cfg = parse_server_toml("bindPort = 7000\n[sshTunnelGateway]\nbindPort = 7000.0\n")
        .expect("整值 float 的 sshTunnelGateway.bindPort 官方接受");
    assert_eq!(cfg.ssh_tunnel_gateway.bind_port, 7000);
}

#[test]
fn http_plugins_empty_addr_is_accepted_like_official() {
    for raw in [
        "bindPort = 7000\nhttpPlugins = [{ name = \"web\", addr = \"\", path = \"/handler\", ops = [\"Login\"] }]\n",
        "bindPort = 7000\nhttpPlugins = [{ name = \"web\", path = \"/handler\", ops = [\"Login\"] }]\n",
        "bindPort = 7000\nhttpPlugins = [{ name = \"web\", addr = \"   \", path = \"/handler\", ops = [\"Login\"] }]\n",
        "bindPort = 7000\nhttpPlugins = [{ name = \"\", addr = \"\", path = \"/h\", ops = [\"Login\"] }]\n",
    ] {
        let cfg = parse_server_toml(raw).unwrap_or_else(|e| panic!("官方 verify 接受空 addr: {e:#}"));
        assert!(
            PluginManager::from_config(&cfg.http_plugins).is_ok(),
            "空 addr 不应在启动/--check 阶段被拒：{raw}"
        );
    }
    // 非空调用行为不变。
    let cfg = parse_server_toml(
        "bindPort = 7000\nhttpPlugins = [{ name = \"web\", addr = \"127.0.0.1:9000\", path = \"/h\", ops = [\"Login\"] }]\n",
    )
    .unwrap();
    assert!(PluginManager::from_config(&cfg.http_plugins).is_ok());
}

#[test]
fn legacy_unknown_plugin_passes_like_official_but_toml_still_rejects() {
    let legacy = "[common]\nserver_addr = 127.0.0.1\nserver_port = 7000\n\n[p]\ntype = tcp\nremote_port = 6000\nplugin = not_a_plugin\nplugin_user = u\n";
    let cfg = parse_client(legacy).expect("官方 legacy verify 接受未知 plugin 名称");
    assert_eq!(cfg.proxies.len(), 1);
    assert_eq!(cfg.proxies[0].plugin, "not_a_plugin");
    assert!(cfg.legacy_format);

    let toml = "serverAddr = \"127.0.0.1\"\n[[proxies]]\nname = \"p\"\ntype = \"tcp\"\nlocalPort = 6000\nremotePort = 6000\n[proxies.plugin]\ntype = \"not_a_plugin\"\n";
    let err = parse_client_toml(toml)
        .expect_err("TOML 路径官方在解码阶段报 unknown plugin type")
        .to_string();
    assert!(err.contains("不认识") || err.contains("plugin"), "{err}");
}

#[test]
fn legacy_virtual_net_plugin_without_runtime_passes_preflight() {
    let legacy = "[common]\nserver_addr = 127.0.0.1\nserver_port = 7000\n\n[p]\ntype = tcp\nremote_port = 6000\nplugin = virtual_net\n";
    let cfg = parse_client(legacy).expect("legacy virtual_net 插件应能解析");
    assert!(
        nfrp_common::config::validate_virtual_net_preflight(&cfg).is_ok(),
        "官方 legacy verify 不要求同时启用 virtualNet 运行时"
    );

    // 现代 TOML 路径仍保留 native 运行时预检（不做静默空转）。
    let toml = "serverAddr = \"127.0.0.1\"\n[[proxies]]\nname = \"p\"\ntype = \"tcp\"\nlocalPort = 6000\nremotePort = 6000\nplugin = \"virtual_net\"\n";
    let cfg = parse_client_toml(toml).expect("virtual_net 插件 TOML 能解析");
    assert!(
        nfrp_common::config::validate_virtual_net_preflight(&cfg).is_err(),
        "现代配置缺 virtualNet 运行时应继续拒绝"
    );
}

#[test]
fn max_days_zero_folds_to_default_three_like_official_complete() {
    let cfg = parse_server_toml("bindPort = 7000\n[log]\nmaxDays = 0\n").unwrap();
    assert_eq!(cfg.max_days, 3, "server maxDays=0 -> 3");
    let cfg = parse_server_toml("bindPort = 7000\n[log]\nmaxDays = 1\n").unwrap();
    assert_eq!(cfg.max_days, 1, "显式非零值原样保留");
    let cfg = parse_server_toml("bindPort = 7000\n[log]\nmaxDays = -1\n").unwrap();
    assert_eq!(cfg.max_days, -1, "负值原样保留 = 不清理");
    let cfg = parse_server_toml("bindPort = 7000\n[log]\nmaxDays = 7\n").unwrap();
    assert_eq!(cfg.max_days, 7);

    let cfg = parse_client_toml("serverAddr = \"127.0.0.1\"\n[log]\nmaxDays = 0\n").unwrap();
    assert_eq!(cfg.max_days, 3, "client maxDays=0 对齐官方 EmptyOr(0,3)");
    let cfg = parse_client_toml("serverAddr = \"127.0.0.1\"\n[log]\nmaxDays = -1\n").unwrap();
    assert_eq!(cfg.max_days, -1);

    // legacy INI `log_max_days = 0` 同样折成 3。
    let cfg = parse_server("[common]\nbind_port = 7000\nlog_max_days = 0\n").unwrap();
    assert_eq!(cfg.max_days, 3);
    let cfg = parse_client("[common]\nserver_addr = 127.0.0.1\nlog_max_days = 0\n").unwrap();
    assert_eq!(cfg.max_days, 3);
}

#[test]
fn max_pool_count_effective_default_is_five_like_official() {
    assert_eq!(
        ServerConfig::default().effective_max_pool_count(),
        5,
        "未配置 maxPoolCount → 官方 Complete 默认 5"
    );
    let cfg = parse_server_toml("bindPort = 7000\n").unwrap();
    assert_eq!(
        cfg.max_pool_count, 0,
        "字段保持 serde 缺省 0（API 展示走 effective）"
    );
    assert_eq!(cfg.effective_max_pool_count(), 5);
    let cfg = parse_server_toml("bindPort = 7000\ntransport.maxPoolCount = 0\n").unwrap();
    assert_eq!(cfg.effective_max_pool_count(), 5);
    let cfg = parse_server_toml("bindPort = 7000\ntransport.maxPoolCount = 4\n").unwrap();
    assert_eq!(cfg.effective_max_pool_count(), 4);
    let cfg = parse_server_toml("bindPort = 7000\ntransport.maxPoolCount = 7\n").unwrap();
    assert_eq!(cfg.effective_max_pool_count(), 7);
}

#[test]
fn documented_divergences_remain_locked() {
    // vhostHTTPTimeout=0：官方 Complete 折成 60；NFRP 文档约定 0 = 不限，保留。
    let cfg = parse_server_toml("bindPort = 7000\nvhostHTTPTimeout = 0\n").unwrap();
    assert_eq!(cfg.vhost_http_timeout, 0);
    assert!(cfg.vhost_http_timeout().is_none(), "NFRP 文档：0 = 不限");
    let cfg = parse_server_toml("bindPort = 7000\nvhostHTTPTimeout = -1\n").unwrap();
    assert_eq!(
        cfg.vhost_http_timeout().map(|d| d.as_secs()),
        Some(60),
        "负值按官方 NewHTTPReverseProxy <=0 回落 60"
    );

    // legacy 写错的 allow_ports：官方吞掉解析错误 → 全端口放开；NFRP 失败关闭。
    let err = parse_server("[common]\nbind_port = 7000\nallow_ports = 3000-2000\n")
        .expect_err("NFRP 对 legacy malformed allow_ports 报错，不静默放开全部端口")
        .to_string();
    assert!(err.contains("allow_ports"), "{err}");
}

/// Round 30 review P2：官方 legacy `LoadAllProxyConfsFromIni` 用
/// `proxyConfs[name] = newConf` 的 map 语义，**两个 include 文件**里的同名
/// 段也是后者覆盖前者（与主配置同名时一样）。NFRP 的 legacy merge 之前只在
/// `self.proxies` 里查重名，已进入 `extra_proxies` 的前一个 include 同名项
/// 查不到 → 两条都追加 → 被重名检查误拒。
#[test]
fn legacy_duplicate_names_across_include_files_last_wins() {
    use nfrp_common::config::ClientConfig;

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "nfrp-r30-legacy-dup-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let slash = |p: &std::path::Path| p.to_string_lossy().replace('\\', "/");
    let main = dir.join("frpc.ini");
    std::fs::write(
        &main,
        format!(
            "[common]\nserver_addr = 127.0.0.1\nserver_port = 7000\nincludes = {}\n",
            slash(&dir.join("inc-*.ini"))
        ),
    )
    .unwrap();
    // 文件名排序：inc-a 先、inc-b 后 ⇒ inc-b 的同名段应覆盖 inc-a（last-wins）。
    std::fs::write(
        dir.join("inc-a.ini"),
        "[p]\ntype = tcp\nlocal_ip = 127.0.0.1\nlocal_port = 22\nremote_port = 6000\n\n\
         [v]\nrole = visitor\ntype = stcp\nserver_name = s\nsk = k\nbind_port = 9000\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("inc-b.ini"),
        "[p]\ntype = tcp\nlocal_ip = 127.0.0.1\nlocal_port = 23\nremote_port = 6001\n\n\
         [v]\nrole = visitor\ntype = stcp\nserver_name = s\nsk = k\nbind_port = 9001\n",
    )
    .unwrap();

    let cfg = ClientConfig::load(&main)
        .expect("两个 legacy include 里的同名 proxy/visitor 应后者覆盖前者，而不是被重名检查拒绝");
    assert_eq!(cfg.proxies.len(), 1, "同名 proxy 只应保留一条");
    assert_eq!(cfg.proxies[0].name, "p");
    assert_eq!(cfg.proxies[0].remote_port, 6001, "后一个 include 胜出");
    assert_eq!(cfg.visitors.len(), 1, "同名 visitor 只应保留一条");
    assert_eq!(cfg.visitors[0].name, "v");
    assert_eq!(cfg.visitors[0].bind_port, 9001, "后一个 include 胜出");

    let _ = std::fs::remove_dir_all(&dir);
}
