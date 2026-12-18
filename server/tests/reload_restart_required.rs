//! Round 23 finding 2 回归：配置热重载必须识别所有启动期固化字段。
//!
//! Round 23 审计用独立探针从 crate 外调用 `reload::apply_dynamic`：只改
//! ACL / roles / auth / audit / NLink / lb_policy / heartbeat_timeout /
//! enable_prometheus 等字段时返回了空的 `fields`，`watch` 于是打印
//! 「配置已热重载」，但运行期仍在用旧安全上下文 / 旧 NLink 状态。
//!
//! 这里从公开 API 再锁一遍：
//! * 只改启动期字段 → `fields` 必须非空并列出对应字段；
//! * 只改真正可热生效的面板凭据 → `fields` 为空（别修得过头）。

use std::sync::{Arc, RwLock};

use nfrp_common::config::ServerConfig;
use nfrp_server::dashboard::DashboardAuth;
use nfrp_server::reload::apply_dynamic;

fn empty_auth() -> DashboardAuth {
    Arc::new(RwLock::new(None))
}

/// 审计探针原样场景：这些字段一个都不能漏报。
#[test]
fn finding2_startup_only_fields_are_reported_as_needing_restart() {
    let old = ServerConfig::default();
    let mut new = ServerConfig::default();

    new.acl.deny.push("10.0.0.0/8".into());
    new.roles.push(Default::default());
    new.audit.enable = true;
    new.audit.path = "/tmp/nfrp-audit.jsonl".into();
    new.nlink.enable = true;
    new.nlink.features.push("resume".into());
    new.enable_prometheus = true;
    new.lb_policy = "leastconn".into();
    new.heartbeat_timeout = 17;

    let pending = apply_dynamic(&old, &new, None, &empty_auth());
    for expected in [
        "acl",
        "roles",
        "audit",
        "nlink",
        "enable_prometheus",
        "lb_policy",
        "heartbeat_timeout",
    ] {
        assert!(
            pending.fields.contains(&expected),
            "{expected} 改动必须报告需重启，实际 fields = {:?}",
            pending.fields
        );
    }
    assert!(
        pending.applied.is_empty(),
        "这些字段都没有热生效，不能出现在 applied 里：{:?}",
        pending.applied
    );
}

/// 其余启动期字段的抽样（auth / TLS / metrics / SSH / 插件 / WS / vnet）。
#[test]
fn finding2_more_startup_only_sections_are_reported() {
    let old = ServerConfig::default();
    let mut new = ServerConfig::default();

    new.auth.oidc.issuer = "https://idp.example".into();
    new.tls_cert_file = "/tmp/nfrp-server.crt".into();
    new.tls_key_file = "/tmp/nfrp-server.key".into();
    new.metrics_server.port = 7600;
    new.ssh_tunnel_gateway.bind_port = 2222;
    new.http_plugins.push(Default::default());
    new.websocket.host = "ws.example.com".into();
    new.vnet.network = "other".into();
    new.web_server.port = 7501;
    new.default_role = "ops".into();
    new.deny_unknown = true;
    new.tcpmux_http_connect_port = Some(8081);
    new.kcp_bind_port = Some(7101);
    new.quic_bind_port = Some(7102);
    new.allow_insecure_no_auth = true;
    new.max_clock_skew_secs = 120;
    new.hot_reload = true;

    let pending = apply_dynamic(&old, &new, None, &empty_auth());
    for expected in [
        "auth",
        "tls_cert_file",
        "tls_key_file",
        "metrics_server",
        "ssh_tunnel_gateway",
        "http_plugins",
        "websocket",
        "vnet",
        "web_server",
        "default_role",
        "deny_unknown",
        "tcpmux_http_connect_port",
        "kcp_bind_port",
        "quic_bind_port",
        "allow_insecure_no_auth",
        "max_clock_skew_secs",
        "hot_reload",
    ] {
        assert!(
            pending.fields.contains(&expected),
            "{expected} 改动必须报告需重启，实际 fields = {:?}",
            pending.fields
        );
    }
}

/// 真的可热生效的字段（面板凭据）不能被误报成需重启。
#[test]
fn finding2_dashboard_credentials_remain_hot() {
    let old = ServerConfig::default();
    let new = ServerConfig {
        dashboard_user: "admin".into(),
        dashboard_pwd: "s3cret".into(),
        ..Default::default()
    };

    let auth = empty_auth();
    let pending = apply_dynamic(&old, &new, None, &auth);
    assert!(
        pending.fields.is_empty(),
        "面板凭据应能热生效，不该要求重启：{:?}",
        pending.fields
    );
    assert!(pending.applied.contains(&"dashboard_creds"));
    assert_eq!(
        auth.read().unwrap().clone(),
        Some(("admin".to_string(), "s3cret".to_string())),
        "面板凭据必须真的写入 DashboardAuth"
    );
}

/// `log_level` 有真实 reload 句柄时属于热字段；但格式非法、没能写进日志
/// 过滤器时不能报成功（`fields` 必须非空，`applied` 里不能有它）。
#[test]
fn finding2_log_level_hot_and_invalid_format_is_not_success() {
    let handle = nfrp_common::util::init_tracing_reloadable("info", "", 3, true)
        .expect("应能初始化可热重载的日志订阅者");
    let old = ServerConfig::default();
    let auth = empty_auth();

    let good = ServerConfig {
        log_level: "debug".into(),
        ..Default::default()
    };
    let pending = apply_dynamic(&old, &good, Some(&handle), &auth);
    assert!(
        pending.fields.is_empty(),
        "合法 log_level 应热生效：{:?}",
        pending.fields
    );
    assert_eq!(pending.applied, vec!["log_level"]);

    let bad = ServerConfig {
        log_level: "nfrp=definitely-not-a-level".into(),
        ..Default::default()
    };
    let pending = apply_dynamic(&old, &bad, Some(&handle), &auth);
    assert!(
        pending.fields.contains(&"log_level"),
        "非法 log_level 没有写进去，不能报告为已热重载：{:?}",
        pending.fields
    );
    assert!(
        pending.applied.is_empty(),
        "非法 log_level 不能算已生效：{:?}",
        pending.applied
    );
}
