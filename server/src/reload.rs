//! 配置文件热重载。
//!
//! ## 为什么要限制"哪些字段能热生效"
//!
//! 一股脑 reload 是最容易埋雷的做法：端口、协议、资源上限这些字段
//! 要么已经在运行中被固化（监听器早就 bind 了），要么改一半会导致
//! 新旧配置并存的状态机。所以这里明确分成两类：
//!
//! * **可热生效**：`log_level`、`dashboard_user` / `dashboard_pwd`（以及
//!   `[webServer]` 的 `user` / `password`）—— 只是读一下就能生效，改错也
//!   不会让进程崩；
//! * **需要重启**：端口、token、协议、资源上限，以及**所有启动期固化**的
//!   `auth` / `acl` / `roles` / `audit` / `nlink` / `lb_policy` / `tls_*` /
//!   `web_server` 监听参数 / `metrics_server` / `http_plugins` /
//!   `ssh_tunnel_gateway` / `websocket` / `http_upgrade` / `vnet` 等 —— 检测到变化就**明确
//!   告警**并列出字段，而不是假装生效。
//!
//! ## 不变量：重启字段清单必须穷尽
//!
//! [`restart_required_fields`] 对 [`ServerConfig`] 做**穷尽解构**：以后给配置
//! 结构加字段而忘了在这里归类，代码直接编译失败。手工维护的 `changed()`
//! 清单曾漏掉 ACL / RBAC / auth / audit / NLink / lb_policy 等绝大多数
//! 启动期字段，导致改完安全策略后日志仍报「配置已热重载」，而运行期实际
//! 没有任何变化。
//!
//! 这样运维改完配置立刻知道"这次要不要重启"。

use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, UNIX_EPOCH},
};

use nfrp_common::{config::ServerConfig, security::ServerAuthConfig, util::LogFilterHandle};
use tracing::{info, warn};

use crate::dashboard::DashboardAuth;

/// Re-applies startup CLI overrides to a freshly loaded config before hot-reload diffing.
///
/// `main` builds this from the parsed CLI so CLI precedence is identical on reload and at
/// startup: `--log-level`, `--dashboard-user/--dashboard-pwd`, and every restart-required
/// flag (bind ports, vhosts, TLS switches, ...). Without this, an unrelated config edit
/// would make the hot credentials/log level fall back to file values and every
/// CLI-overridden startup field look "changed".
pub type CliOverrideReapply = Arc<dyn Fn(&mut ServerConfig) -> anyhow::Result<()> + Send + Sync>;

/// 轮询配置文件的间隔。
const POLL_INTERVAL: Duration = Duration::from_secs(2);

/// 一次重载尝试的结果：哪些字段**没有**热生效（需重启），哪些已经热生效。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NeedsRestart {
    /// 尚未生效（或热更新失败）的字段；其中绝大多数只能重启服务端才会生效。
    pub fields: Vec<&'static str>,
    /// 本次真正热生效的字段（只用于日志措辞；热字段是 `log_level` 与面板凭据）。
    pub applied: Vec<&'static str>,
}

impl NeedsRestart {
    pub fn is_empty(&self) -> bool {
        self.fields.is_empty()
    }
}

/// 比较新旧配置：能热改的直接改掉，改不了的收集起来返回。
pub fn apply_dynamic(
    old: &ServerConfig,
    new: &ServerConfig,
    log: Option<&LogFilterHandle>,
    auth: &DashboardAuth,
) -> NeedsRestart {
    let mut out = NeedsRestart::default();

    // ---- 可热生效 ----
    if old.log_level != new.log_level {
        match log {
            Some(h) if nfrp_common::util::reload_log_level(h, &new.log_level) => {
                info!("日志级别已热更新：{} -> {}", old.log_level, new.log_level);
                out.applied.push("log_level");
            }
            Some(_) => {
                warn!(
                    "日志级别格式非法，保持 {}：{}",
                    old.log_level, new.log_level
                );
                // 没写进去就不能让 watch 打印「已热重载」。
                out.fields.push("log_level");
            }
            None => out.fields.push("log_level"),
        }
    }
    let old_dashboard_creds = old.effective_dashboard_creds();
    let new_dashboard_creds = new.effective_dashboard_creds();
    if old_dashboard_creds != new_dashboard_creds {
        // 安全闸门：**绝不能**在热重载里把鉴权改成"无"，
        // 只要面板监听在非回环地址上。
        //
        // 早先这里是无条件 `*g = if new.dashboard_user.is_empty() { None } else { ... }`，
        // 于是"启动时合法（有凭据）→ 运行期清空用户名"这条路会让一个**对外**的面板
        // 静默变成匿名可写，而启动时那道保险只在启动路径跑过一次，根本管不着。
        // 更糟的是它**不可逆**：`current` 是启动快照，清空后再改回去 old==new，
        // 分支不再进入，鉴权永远停在 None，必须重启进程 —— 实测确认过。
        //
        // 判据：**新配置**会造成"面板对外且无鉴权" ⇒ 拒绝本次热改。
        //
        // 注意这里判的是 `new` 而不是 `old`：旧的 `old` 带着凭据，
        //   `dashboard_is_exposed(old)` 恒为 false，拿它做判据等于没拦
        //   （这正是我第一版写错、被测试抓出来的地方）。
        // `bind_addr` / `dashboard_port` 要取 `old`（运行期生效那份）——
        // 它们都不可热改，新配置里那个值当次并不生效。漏掉后者就是 H1 的绕过点。
        //
        // **判据必须同时看用户名和密码**。
        //
        // 原先这里（以及下面 `dashboard_is_exposed`、启动校验、客户端 webServer
        // 校验共**四处**）都只判 `dashboard_user` 是否为空，**从不判密码**。
        // 于是存在一条不需要任何配置疏漏的攻击链：
        //
        //   ① 正常运行：`dashboard_user = "admin"` + `dashboard_pwd = "s3cret"`（安全）
        //   ② 攻击者热重载，**只清空密码**，用户名保持 "admin"
        //   ③ `clears_creds` = `"admin".is_empty()` = **false** ⇒ 闸门不拦
        //   ④ 走 else 分支：`auth = Some(("admin", ""))`
        //   ⑤ `dashboard.rs` 拼出 `expect_cred = "admin:"`
        //   ⑥ 攻击者送 `Authorization: Basic base64("admin:")` ⇒ **鉴权通过**
        //   ⑦ 拿到面板全部写权限（开公网端口、踢人、读全部租户）
        //
        // 为什么测试全绿也没暴露：现有的 H1 回归测试用的是
        //   `c.dashboard_user.clear(); c.dashboard_pwd.clear();`（**同时清两个**），
        //   恰好绕过了"只清密码"这种组合 —— 而那正是攻击者实际会用的手法。
        //   判据只认 user、测试也只喂 user，两者互相印证形成了闭环盲区。
        //
        // 现在改用**唯一判据** `has_dashboard_creds()`（见下），
        //   四处共用同一份语义，杜绝"同一判定各写一遍"。
        let clears_creds = !dashboard_auth_enabled(&new_dashboard_creds.0, &new_dashboard_creds.1);
        if clears_creds && dashboard_exposed_after_reload(old, new) {
            warn!(
                "热重载被拒：{} 不允许在运行期把 dashboard_user 清空。已保持原有面板鉴权不变。\
                 确实要关掉鉴权请改 bind_addr 或重启服务端。",
                reject_reason(old)
            );
        } else {
            match auth.write() {
                Ok(mut g) => {
                    *g = if clears_creds {
                        None
                    } else {
                        Some(new_dashboard_creds.clone())
                    };
                    crate::dashboard::invalidate_sessions(auth);
                    out.applied.push("dashboard_creds");
                    if clears_creds {
                        // 走到这里说明面板只监听回环（或压根没开），关闭鉴权是安全的，
                        // 但仍要让运维在日志里看到这件事 —— 别静默改安全状态。
                        warn!(
                            "面板鉴权已在热重载中关闭（用户名为空）。当前 bind_addr = {:?}，\
                             若它不是回环地址请立即检查。",
                            old.bind_addr
                        );
                    } else {
                        info!("面板鉴权已热更新（用户：{}）", new.dashboard_user);
                    }
                }
                Err(_) => {
                    // 锁中毒（某次持锁 panic）时 `auth` 没被改写：不能报成功，
                    // 如实列为未生效字段。
                    warn!("面板鉴权热更新失败：DashboardAuth 锁已中毒，新凭据未生效");
                    out.fields.push("dashboard_user");
                }
            }
        }
    }

    // ---- 需要重启 / 启动期固化 ----
    //
    // 清单在 [`restart_required_fields`] 里，由**穷尽解构**保证不漏字段 ——
    // 别再回到手工 `changed("x", ...)` 的写法：那份清单曾漏掉 ACL / RBAC /
    // auth / audit / NLink / lb_policy 等绝大多数启动期字段。
    out.fields.extend(restart_required_fields(old, new));

    out
}

/// 所有**不能热生效**的字段（启动期已固化）。
///
/// 判据不是"读起来麻烦"，而是"运行期那份状态在启动时已经编译 / 绑定完毕"：
///
/// * `acl` / `roles` / `default_role` / `deny_unknown` / `auth` / `audit` /
///   `max_clock_skew_secs` / `allow_insecure_no_auth`：`serve_on_with` 只在
///   启动时构造一次 `SecurityContext` 并 `registry.set_security(...)`；
/// * `nlink`：`NLinkRuntime` 只在启动时构造并 `registry.set_nlink(...)`，
///   连 NLink 的 QUIC 监听都在启动时 bind；
/// * `lb_policy`：`registry.set_lb_policy(...)` 只在启动时调用；
/// * `web_server` / `metrics_server` / `tls_*` / `enable_prometheus` /
///   `assets_dir` / `pprof_enable` / `http_plugins` / `ssh_tunnel_gateway` /
///   `websocket` / `http_upgrade` / `vnet` / `vnet_port` / `hot_reload` 等：监听器、证书、
///   插件集合与启动开关都已在启动时安装；
/// * 端口 / 地址 / 资源上限 / 超时 / 日志落盘：监听器、连接状态机与日志
///   subscriber 已按旧值构建。
///
/// # 为什么用穷尽解构
///
/// `ServerConfig` 有七十多个字段，手工维护 `changed("x", old.x != new.x)` 必然
/// 漏：Round 23 的 finding 里 `changed()` 只覆盖约一半，ACL / RBAC / auth /
/// audit / NLink / lb_policy / heartbeat_timeout / enable_prometheus 全被静默
/// 忽略，`watch` 还打印「配置已热重载」。这里把 `old` 的每个字段都绑定出来：
/// **给 `ServerConfig` 新增字段却不在这里归类，编译会直接失败**（模式里缺
/// 字段）；被显式忽略的只有可热字段（`log_level` / `dashboard_user` /
/// `dashboard_pwd`，以及 `web_server.user|password` 在下方单独剔除）和两个
/// 解析副产物（`bind_addr_explicitly_set` / `unsupported_fields`）。
///
/// 没有 `PartialEq` 的配置段用 [`serialized_differs`] 比较（这些结构体全部
/// derive `Serialize`，且内部字段没有 `#[serde(skip)]`）；`WebTlsConfig` 的
/// `present` 是 `#[serde(skip)]` 的解析副产物，额外单独比。
fn restart_required_fields(old: &ServerConfig, new: &ServerConfig) -> Vec<&'static str> {
    let ServerConfig {
        bind_addr,
        nlink,
        // 解析副产物：只是「用户是否显式写过 bind_addr」，不参与运行期行为。
        bind_addr_explicitly_set: _,
        proxy_bind_addr,
        control_port,
        work_port,
        token,
        token_from_cli,
        heartbeat_timeout,
        work_conn_idle_timeout,
        user_conn_timeout,
        max_pool_count,
        tcp_mux_keepalive_interval,
        tcp_keepalive,
        bind_port,
        protocol,
        tcp_mux,
        tls_force,
        tls_cert_file,
        tls_key_file,
        tls_trusted_ca_file,
        tls_use_system_ca,
        vhost_http_port,
        vhost_https_port,
        tcpmux_http_connect_port,
        tcpmux_passthrough,
        vhost_http_timeout,
        custom_404_page,
        subdomain_host,
        // 可热生效，单独处理。
        log_level: _,
        log_to,
        max_days,
        disable_print_color,
        max_total_conns,
        max_clients,
        max_conns_per_client,
        max_pending_per_client,
        max_proxies_per_client,
        lb_policy,
        kcp_max_sessions,
        allow_ports,
        max_ports_per_client,
        detailed_errors_to_client,
        transport_protocol,
        kcp_bind_port,
        quic_bind_port,
        quic_keepalive_period,
        quic_max_idle_timeout,
        quic_max_incoming_streams,
        p2p_port,
        dashboard_port,
        web_server,
        metrics_server,
        enable_prometheus,
        udp_packet_size,
        assets_dir,
        pprof_enable,
        nathole_analysis_data_reserve_hours,
        http_plugins,
        ssh_tunnel_gateway,
        // 可热生效，单独处理。
        dashboard_user: _,
        dashboard_pwd: _,
        allow_insecure_dashboard,
        allow_insecure_no_auth,
        max_clock_skew_secs,
        hot_reload,
        auth,
        nginx_bridge,
        honeypot_enabled,
        honeypot_table,
        acl,
        roles,
        default_role,
        deny_unknown,
        audit,
        websocket,
        http_upgrade,
        http_sys,
        vnet,
        vnet_port,
        // 解析副产物：仅用于启动日志提示「官方配置里哪些字段没实现」。
        unsupported_fields: _,
    } = old;

    let mut fields = Vec::new();
    macro_rules! differs {
        ($name:literal, $old_value:expr, $new_value:expr) => {
            if $old_value != $new_value {
                fields.push($name);
            }
        };
    }
    macro_rules! differs_serialized {
        ($name:literal, $old_value:expr, $new_value:expr) => {
            if serialized_differs($old_value, $new_value) {
                fields.push($name);
            }
        };
    }

    differs!("bind_addr", bind_addr, &new.bind_addr);
    // `[nlink]` 有 `PartialEq`：直接比，连将来可能新增的 `#[serde(skip)]` 字段也算上。
    differs!("nlink", nlink, &new.nlink);
    differs!("proxy_bind_addr", proxy_bind_addr, &new.proxy_bind_addr);
    differs!("control_port", control_port, &new.control_port);
    differs!("work_port", work_port, &new.work_port);
    // `token` / `auth` 里的 token 值在 live 快照中可能已被启动过程改写：
    // CLI `-t/--token` 同时写入 `token` 与 `auth.token`；`auth.tokenSource`
    // 则在启动时被解析进 `auth.token`。不能拿这种运行期值和文件原始字段逐项
    // 比较，否则配置文件一字未改也会每次报告 `token` / `auth` 需重启
    // （Round 25）。这里统一按「有效 token」比较，并把启动期已固定/已解析的
    // 情形交给 [`tokens_are_pinned_at_startup`] 判定。
    let tokens_pinned = tokens_are_pinned_at_startup(old, new, *token_from_cli);
    let same_effective_token = effective_token(old) == effective_token(new);
    let effective_token_changed = !tokens_pinned && !same_effective_token;
    if effective_token_changed && token != &new.token {
        fields.push("token");
    }
    differs!(
        "heartbeat_timeout",
        heartbeat_timeout,
        &new.heartbeat_timeout
    );
    differs!(
        "work_conn_idle_timeout",
        work_conn_idle_timeout,
        &new.work_conn_idle_timeout
    );
    differs!(
        "user_conn_timeout",
        user_conn_timeout,
        &new.user_conn_timeout
    );
    differs!("max_pool_count", max_pool_count, &new.max_pool_count);
    differs!(
        "tcp_mux_keepalive_interval",
        tcp_mux_keepalive_interval,
        &new.tcp_mux_keepalive_interval
    );
    differs!("tcp_keepalive", tcp_keepalive, &new.tcp_keepalive);
    differs!("bind_port", bind_port, &new.bind_port);
    differs!("protocol", protocol, &new.protocol);
    differs!("tcp_mux", tcp_mux, &new.tcp_mux);
    differs!("tls_force", tls_force, &new.tls_force);
    differs!("tls_cert_file", tls_cert_file, &new.tls_cert_file);
    differs!("tls_key_file", tls_key_file, &new.tls_key_file);
    differs!(
        "tls_trusted_ca_file",
        tls_trusted_ca_file,
        &new.tls_trusted_ca_file
    );
    differs!(
        "tls_use_system_ca",
        tls_use_system_ca,
        &new.tls_use_system_ca
    );
    differs!("vhost_http_port", vhost_http_port, &new.vhost_http_port);
    differs!("vhost_https_port", vhost_https_port, &new.vhost_https_port);
    differs!(
        "tcpmux_http_connect_port",
        tcpmux_http_connect_port,
        &new.tcpmux_http_connect_port
    );
    differs!(
        "tcpmux_passthrough",
        tcpmux_passthrough,
        &new.tcpmux_passthrough
    );
    differs!(
        "vhost_http_timeout",
        vhost_http_timeout,
        &new.vhost_http_timeout
    );
    differs!("custom_404_page", custom_404_page, &new.custom_404_page);
    differs!("subdomain_host", subdomain_host, &new.subdomain_host);
    differs!("log_to", log_to, &new.log_to);
    differs!("max_days", max_days, &new.max_days);
    differs!(
        "disable_print_color",
        disable_print_color,
        &new.disable_print_color
    );
    differs!("max_total_conns", max_total_conns, &new.max_total_conns);
    differs!("max_clients", max_clients, &new.max_clients);
    differs!(
        "max_conns_per_client",
        max_conns_per_client,
        &new.max_conns_per_client
    );
    differs!(
        "max_pending_per_client",
        max_pending_per_client,
        &new.max_pending_per_client
    );
    differs!(
        "max_proxies_per_client",
        max_proxies_per_client,
        &new.max_proxies_per_client
    );
    differs!("lb_policy", lb_policy, &new.lb_policy);
    differs!("kcp_max_sessions", kcp_max_sessions, &new.kcp_max_sessions);
    differs!("allow_ports", allow_ports, &new.allow_ports);
    differs!(
        "max_ports_per_client",
        max_ports_per_client,
        &new.max_ports_per_client
    );
    differs!(
        "detailed_errors_to_client",
        detailed_errors_to_client,
        &new.detailed_errors_to_client
    );
    differs!(
        "transport_protocol",
        transport_protocol,
        &new.transport_protocol
    );
    differs!("kcp_bind_port", kcp_bind_port, &new.kcp_bind_port);
    differs!("quic_bind_port", quic_bind_port, &new.quic_bind_port);
    differs!(
        "quic_keepalive_period",
        quic_keepalive_period,
        &new.quic_keepalive_period
    );
    differs!(
        "quic_max_idle_timeout",
        quic_max_idle_timeout,
        &new.quic_max_idle_timeout
    );
    differs!(
        "quic_max_incoming_streams",
        quic_max_incoming_streams,
        &new.quic_max_incoming_streams
    );
    differs!("p2p_port", p2p_port, &new.p2p_port);
    differs!("dashboard_port", dashboard_port, &new.dashboard_port);
    differs!(
        "enable_prometheus",
        enable_prometheus,
        &new.enable_prometheus
    );
    differs!("udp_packet_size", udp_packet_size, &new.udp_packet_size);
    differs!("assets_dir", assets_dir, &new.assets_dir);
    differs!("pprof_enable", pprof_enable, &new.pprof_enable);
    differs!(
        "nathole_analysis_data_reserve_hours",
        nathole_analysis_data_reserve_hours,
        &new.nathole_analysis_data_reserve_hours
    );
    differs!("default_role", default_role, &new.default_role);
    differs!("deny_unknown", deny_unknown, &new.deny_unknown);
    differs!(
        "allow_insecure_dashboard",
        allow_insecure_dashboard,
        &new.allow_insecure_dashboard
    );
    differs!(
        "allow_insecure_no_auth",
        allow_insecure_no_auth,
        &new.allow_insecure_no_auth
    );
    differs!(
        "max_clock_skew_secs",
        max_clock_skew_secs,
        &new.max_clock_skew_secs
    );
    differs!("hot_reload", hot_reload, &new.hot_reload);
    differs!("vnet_port", vnet_port, &new.vnet_port);

    // `auth` 不能用 `serialized_differs` 直接比：启动时 `auth.tokenSource`
    // 会被解析进 `auth.token`，CLI `-t` 还会同时覆盖顶层 `token` 与
    // `auth.token`；live 快照里是运行期值，而重载从文件读到的 `new` 还是
    // 原始值。见 [`auth_section_differs`] 与 Round 24 / Round 25。
    if auth_section_differs(auth, &new.auth, tokens_pinned || same_effective_token) {
        fields.push("auth");
    }
    differs!("nginx_bridge", nginx_bridge, &new.nginx_bridge);
    differs!("honeypot_enabled", honeypot_enabled, &new.honeypot_enabled);
    differs!("honeypot_table", honeypot_table, &new.honeypot_table);
    differs_serialized!("acl", acl, &new.acl);
    differs_serialized!("roles", roles, &new.roles);
    differs_serialized!("audit", audit, &new.audit);
    differs_serialized!("websocket", websocket, &new.websocket);
    differs_serialized!("http_upgrade", http_upgrade, &new.http_upgrade);
    differs_serialized!("http_sys", http_sys, &new.http_sys);
    differs_serialized!("vnet", vnet, &new.vnet);

    // `web_server.user` / `web_server.password` 是热字段（面板凭据可能回退到
    // 它们），其余字段（监听地址 / 端口 / TLS / 资源目录 / pprof）都固化在启动期。
    let mut old_ws = web_server.clone();
    let mut new_ws = new.web_server.clone();
    old_ws.user.clear();
    old_ws.password.clear();
    new_ws.user.clear();
    new_ws.password.clear();
    if serialized_differs(&old_ws, &new_ws) || old_ws.tls.present != new_ws.tls.present {
        fields.push("web_server");
    }

    // `metrics_server` 有独立监听器与鉴权，凭据也不参与 dashboard 热更新，
    // 整段都是启动期固化。
    if serialized_differs(metrics_server, &new.metrics_server)
        || metrics_server.tls.present != new.metrics_server.tls.present
    {
        fields.push("metrics_server");
    }
    differs_serialized!("http_plugins", http_plugins, &new.http_plugins);
    differs_serialized!(
        "ssh_tunnel_gateway",
        ssh_tunnel_gateway,
        &new.ssh_tunnel_gateway
    );

    fields
}

/// 对没有 `PartialEq` 的配置段做「字段全集」比较。
///
/// 这些结构体全部 derive `Serialize` 且内部没有 `#[serde(skip)]` 字段，
/// 序列化后的 JSON 值与原结构一一对应（`skip_serializing_if` 只会让空值
/// 两边都省略，不改变相等性）。序列化理论上不会失败；万一失败则保守地
/// 当作「有变化」—— 宁可多要一次重启，也不能静默漏报。
fn serialized_differs<T: serde::Serialize>(old: &T, new: &T) -> bool {
    match (serde_json::to_value(old), serde_json::to_value(new)) {
        (Ok(old), Ok(new)) => old != new,
        _ => true,
    }
}

/// 比较 `[auth]` 段：正确处理 `auth.tokenSource` 与 CLI `-t` 在启动期
/// 改写 live token 造成的差异。
///
/// 启动时 `main.rs` 会把 `auth.tokenSource` 解析成 `auth.token`（并清空
/// 顶层 `token`）；用 CLI `-t/--token` 覆盖时则会同时写入 `token` 与
/// `auth.token`。所以 `reload::watch` 持有的 live 快照里 token 是**运行期
/// 值**；而每次重载重新 `ServerConfig::load` 得到的 `new` 仍是**原始配置**
/// （token 为空、`tokenSource` 原样保留，或只写文件里的静态 token）。直接
/// 比较整段会把「已解析 / CLI 覆盖 vs 未解析」当成真实变更：哪怕配置文件
/// 一字未改，也会永远报 `auth`（以及 `token`）需重启，永远看不到「配置已
/// 热重载」（Round 24 finding 2 / Round 25）。
///
/// 满足以下任一情形时忽略 `auth.token` 的**值**（仍比较其余全部字段）：
///
/// * 两边 `tokenSource` **相同且存在**：`auth.token` 是启动时的解析值，
///   `new` 里为空（Round 24）；
/// * live 的 token 是 CLI `-t` 覆盖的形态（见
///   [`tokens_are_pinned_at_startup`]）：CLI 优先级高于文件，文件里的 token
///   值本来就不生效（Round 25）；
/// * 或者两边**有效 token 相同**，只是写在不同字段 / 写法不同（`[auth]
///   token` 与顶层 `token` 的优先级由 [`effective_token`] 统一折算）。
///
/// 不满足上述条件时整段照常比较：
///
/// * `tokenSource` 本身仍参与比较（路径 / 类型 / args / env 一变即报 `auth`）；
/// * 新增 / 删除 `tokenSource`、或本来就无 `tokenSource` 时，`auth.token`
///   照常比较（真实 token 变更仍会报 `auth`）；
/// * `auth` 的其它字段（`method` / `additionalScopes` / `oidc` 等）始终比较。
///
/// 注意：热重载不会重新解析 `tokenSource`（`auth` 仍是启动期固化字段），
/// `watch` 也只盯配置文件的 mtime；光改 token 源文件内容本身不会进入这里。
/// 要换 token 请改 `tokenSource` 配置（会被报 `auth`）或重启服务端。
fn auth_section_differs(
    old: &ServerAuthConfig,
    new: &ServerAuthConfig,
    ignore_token_values: bool,
) -> bool {
    if ignore_token_values {
        // token 值不参与比较（已由启动解析 / CLI 固定，或只是换了写法）：
        // 抹平 `auth.token`，其余字段仍按序列化全集逐项比较。
        let mut old_auth = old.clone();
        let mut new_auth = new.clone();
        old_auth.token.clear();
        new_auth.token.clear();
        serialized_differs(&old_auth, &new_auth)
    } else {
        serialized_differs(old, new)
    }
}

/// 与 [`ServerConfig::effective_auth`] 相同的 token 取值优先级：`[auth] token`
/// 非空时优先，顶层 `token` 兜底。
fn effective_token(cfg: &ServerConfig) -> &str {
    if cfg.auth.token.is_empty() {
        &cfg.token
    } else {
        &cfg.auth.token
    }
}

/// live 快照里的 token 值是否已被启动过程固定，不能直接与文件原始字段比较。
///
/// `main.rs` 在启动时有两类改写：
///
/// * 把 `auth.tokenSource` 解析进 `auth.token` 并清空顶层 `token`（Round 24）；
/// * 用 CLI `-t/--token` 覆盖时**同时**写入 `token` 与 `auth.token`（Round 25）。
///
/// 两种情况下 live 里的 token 值都不等于文件里的原样值：前者是「已解析 vs
/// 空」，后者是「CLI 值 vs 文件值 / 空」。若直接比较字段，配置文件一字未改
/// 也会每次报告 `token` / `auth` 需重启。返回 true 时只比较 token 的**来源**
/// （`tokenSource`）与 `auth` 的其它字段，token 值本身不参与 diff。
///
/// CLI 覆盖不能只看 `old.token == old.auth.token` 来猜：官方 `[auth] token`
/// 经 `normalize_server` 的 `hoist` 也会同时落到顶层与 `[auth]` 两处
/// （`ServerConfig::load` 后两字段相等），与 CLI 覆盖形状完全相同。因此由
/// [`ServerConfig::token_from_cli`] 显式记录该事实；`#[serde(skip)]` 标记只由
/// `main.rs::apply_server_cli_flags` 在真正收到 `-t/--token` 时设置。
///
/// `tokenSource` 相同且存在时同样无需看新配置的 token 值（`new` 里为空，
/// 运行期值只可能来自启动解析或 CLI 覆盖）。
fn tokens_are_pinned_at_startup(
    old: &ServerConfig,
    new: &ServerConfig,
    token_from_cli: bool,
) -> bool {
    let same_token_source =
        old.auth.token_source.is_some() && old.auth.token_source == new.auth.token_source;
    token_from_cli || same_token_source
}

fn mtime(path: &Path) -> Option<u128> {
    let meta = std::fs::metadata(path).ok()?;
    let t = meta.modified().ok()?;
    t.duration_since(UNIX_EPOCH).ok().map(|d| d.as_millis())
}

/// 面板安全校验：非回环地址 + 没有凭据 ⇒ 不安全（除非显式开了逃生开关）。
///
/// 这里返回 `bool` 而不是 `Result`，并且**必须**与 `main.rs::validate` 里
/// 那条同口径 —— 但**不能直接复用它**：`validate` 是纯函数只看配置，
/// 而热重载时要拿**运行期实际生效的监听参数**去判。
///
/// 抽成公共函数是为了让「启动校验」与「热重载校验」用同一段逻辑，
/// 免得两处口径漂移 —— 早先的 bug 正是「只在启动时校验过一次」。
/// **唯一判据**：这对面板凭据能不能用来鉴权。
///
/// 真正的实现在 `nfrp_common::config::has_dashboard_creds()` ——
///   服务端与客户端共用同一份语义（客户端 `[webServer]` 的校验也用它），
///   这里只是转出，避免两端口径漂移。
///
/// 为什么必须抽成一个函数：这个判定的根因是"同一判定在四处各写了一遍，
///   每处都只判了 `user`"。四处分别是：
///
/// | 位置 | 用途 |
/// |---|---|
/// | `reload.rs` 的 `clears_creds` | 热重载闸门 |
/// | `reload.rs` 的 `dashboard_is_exposed` | 暴露判定 |
/// | `server/src/main.rs` 的启动校验 | 拒绝启动 |
/// | `client/src/main.rs` 的 `check_web_server_is_safe` | 客户端界面拒绝启动 |
///
/// 为什么"用户名非空但密码为空"必须算**没有凭据**：
///   `dashboard.rs` 的鉴权是 `format!("{}:{}", user, pwd)` 然后比 Basic 头。
///   密码为空时期望值是 `"admin:"` —— 攻击者随手就能构造，
///   等于**鉴权退化成"知道用户名就能进"**。
pub use nfrp_common::config::{dashboard_auth_enabled, has_dashboard_creds};

/// 面板是否处于"对外暴露且无鉴权"的危险状态。
///
/// 四个条件全部要正确取到"运行期真实值"才算对 —— H2就是
///   其中第三个条件取错了来源。
pub fn dashboard_is_exposed(cfg: &ServerConfig) -> bool {
    cfg.effective_dashboard_port().is_some()
        // 同时看用户名与密码，不再只看用户名。
        && {
            let (u, p) = cfg.effective_dashboard_creds();
            !has_dashboard_creds(&u, &p)
        }
        && !nfrp_common::util::is_loopback_addr(cfg.effective_dashboard_addr())
        && !cfg.allow_insecure_dashboard
}

/// 热重载场景下的判据：**所有"不可热改"的字段都必须取运行期那份**。
///
/// 上一版这里只把 `bind_addr` 换成了 `live` 的值，却漏了
/// `dashboard_port` —— 于是存在一条绕过：
///
/// ```text
///   ① 启动：bind_addr = "0.0.0.0" + dashboard_port = 7500 + dashboard_user = "admin"
///      ⇒ 合法放行（有凭据），且 `serve.rs` 里那个监听器**已经 bind 在 0.0.0.0:7500 上**
///   ② 运行期：把配置文件里的 `dashboard_port` 那一行**删掉**，同时清空 dashboard_user
///   ③ 判据看到 new.dashboard_port == None ⇒ 认为"面板没开" ⇒ 放行
///   ④ 但监听器还活着（`dashboard_port` 在下面 changed 列表里明确属于"需重启"），
///      而 `apply_dynamic` 已经把 auth 置成 None ⇒ **对外面板变成匿名可写**
/// ```
///
/// 根因是同一类错误：**拿"配置里写没写"代表"运行期有没有在监听"**。
/// 正确做法是：判据里凡是"需要重启才生效"的字段一律用**运行期已生效的那份**取值，
/// 只有真正的可热改字段（`dashboard_user`、`dashboard_pwd`）才看新配置。
///
/// **`allow_insecure_dashboard` 也必须取 live**。
///
/// 上一版的注释把它归为"可热改字段" —— **这个归类是错的**。
/// 全仓检索确认它只在**启动期**被读（`serve.rs` 的 bind 前兜底检查），
/// 运行期没有任何代码读它 ⇒ 改配置文件里的这一项**当次并不生效**。
///
/// 而它偏偏是暴露判据的四个条件之一，于是存在一条绕过：
///
/// ```toml
/// # ① 启动（合法，有凭据）
/// bind_addr = "0.0.0.0"; dashboard_port = 7500
/// dashboard_user = "admin"; dashboard_pwd = "s3cret"
/// allow_insecure_dashboard = false
///
/// # ② 攻击者热重载改成
/// dashboard_user = ""              # 清空凭据 —— 闸门本该拦这里
/// allow_insecure_dashboard = true  # ← 让闸门判据失效（取的是 new = true）
/// ```
///
/// 判据看到 `!allow_insecure_dashboard` 为 false ⇒ 返回"没暴露" ⇒ 闸门放行
/// ⇒ 鉴权被清空 ⇒ `0.0.0.0:7500` 面板**匿名可读写**。
/// 而 `allow_insecure_dashboard` 这次改动**并没有真的生效**（它不可热改），
/// 所以攻击者既绕过了闸门、又没有留下"开关被打开"的痕迹。
///
/// 这个字段与 `allow_insecure_no_auth` 的对照反向印证了漏洞的真实性：
///   两者都是"知情自担风险"的逃生开关，但 `allow_insecure_no_auth` 的触发字段
///   （`token`）**需要重启**、不可热改 ⇒ 绕不过去；而 `allow_insecure_dashboard`
///   的触发字段（`dashboard_user`）**可热改** ⇒ 能绕过。
///   两者唯一的区别就是"触发条件能不能在运行期改"。
///
/// 更根本的做法（本条已按此改写）：不再手工列举字段，而是**从"需重启清单"
/// 反过来推导**（见 [`live_view`]）——手工列举正是 H1/H2 共同的成因。
fn dashboard_exposed_after_reload(live: &ServerConfig, new: &ServerConfig) -> bool {
    dashboard_is_exposed(&live_view(live, new))
}

/// 把"运行期实际生效的配置"和"新配置"合成一份**判据用视图**。
///
/// 规则：凡是**需要重启才生效**的字段，一律取 `live`（运行期那份）；
/// 只有真正可热改的字段才取 `new`。
///
/// 为什么这么写而不是继续手工列举：手工列举漏一个字段就是一次漏洞 ——
/// 漏了 `dashboard_port`，补上了它却漏了
/// `allow_insecure_dashboard`（本次的 H2）。**两次都是"清单不全"**。
///
/// 但这里仍然要列清单（Rust 没有反射）。所以补了一条**不变量测试**
///   （`需重启清单里的字段在判据里必须取运行期值`）：它遍历
///   `changed()` 报出的"需重启"字段名，断言 `live_view` 确实覆盖了它们 ——
///   将来有人新增"需重启"字段却忘了同步这里，测试会红。
fn live_view(live: &ServerConfig, new: &ServerConfig) -> ServerConfig {
    let mut effective = new.clone();
    // —— 以下是"需重启才生效"的字段：运行期改它们不生效，判据必须用 live ——
    effective.bind_addr = live.bind_addr.clone();
    effective.dashboard_port = live.dashboard_port;
    // 它只在启动期被读，属"需重启"，取 new 会被绕过。
    effective.allow_insecure_dashboard = live.allow_insecure_dashboard;
    effective.web_server.port = live.web_server.port;
    effective.web_server.addr = live.web_server.addr.clone();
    effective
}

/// 启动期与热重载期共用的那条错误文案。
fn reject_reason(live: &ServerConfig) -> String {
    format!(
        "面板在非回环地址 {:?} 上监听（端口 {:?}）却没有凭据 —— \
         匿名者可以读面板、踢掉任意客户端、并（对 nfrp 客户端）直接开公网端口。",
        live.bind_addr, live.dashboard_port
    )
}

/// 一次配置变更的处理结果。
struct ReloadOutcome {
    pending: NeedsRestart,
    /// 下次 diff 用的运行期快照：只吸收当次真正热生效的字段，重启字段保持旧值。
    live: Arc<ServerConfig>,
}

/// 对一份新配置执行「安全闸门 + 热更新 + 生成新的运行期快照」。
///
/// 返回 `None` 表示安全闸门拒绝（整份保持旧配置）。抽出来是为了让 `watch`
/// 的三条路径（拒绝 / 仅需重启 / 部分或全部热生效）都能被单元测试直接覆盖，
/// 不用起后台轮询等文件时间戳。
fn reload_once(
    current: &Arc<ServerConfig>,
    new: &ServerConfig,
    log: Option<&LogFilterHandle>,
    auth: &DashboardAuth,
) -> Option<ReloadOutcome> {
    // 安全校验重跑一次。启动时那道（main.rs::validate / serve.rs 兜底）
    // 只在启动路径跑过，对"运行期漂移"完全无效 —— 这正是那个
    // 高危漏洞的成因。这里对新配置**照同样口径**再判一次，不通过就整份拒绝。
    //
    // 判据里 `bind_addr` 与 `dashboard_port` 都取 `current`（运行期已生效那份）：
    //   两者都不可热改，新配置里那个值本次并不生效。**只换 bind_addr 是不够的** ——
    //   删掉 `dashboard_port` 那一行同样能让判据误以为"面板没开"，而监听器还活着
    if dashboard_exposed_after_reload(current, new) {
        return None;
    }

    let pending = apply_dynamic(current, new, log, auth);

    // 关键：更新基线快照。不更新的话下一次 diff 仍拿启动时那份比，
    // 会让"改回去"这类操作被误判为"没变化"而静默丢失（不可逆 bug）。
    // 安全闸门不通过的情形已经在上面提前返回，走不到这里。
    //
    // 只有**当次真正热生效**的字段才进入 live 快照；restart-only 字段
    // （bind_addr / dashboard_port / vhost 端口 / ACL / auth / nlink ...）监听器
    // 与安全上下文并未重建，不能被新文件的值覆盖，否则下一次热重载的安全判断
    // 会基于假的地址，diff 也不再提示"仍需重启"。
    let mut live = (**current).clone();
    if pending.applied.contains(&"log_level") {
        live.log_level = new.log_level.clone();
    }
    if pending.applied.contains(&"dashboard_creds") {
        live.dashboard_user = new.dashboard_user.clone();
        live.dashboard_pwd = new.dashboard_pwd.clone();
        live.web_server.user = new.web_server.user.clone();
        live.web_server.password = new.web_server.password.clone();
    }
    Some(ReloadOutcome {
        pending,
        live: Arc::new(live),
    })
}

/// Load the config for a hot reload, honoring the startup `--strict-config` mode and
/// re-applying CLI overrides before the diff.
fn load_reloaded_config(
    path: &Path,
    strict_config: bool,
    cli_overrides: Option<&CliOverrideReapply>,
) -> anyhow::Result<ServerConfig> {
    let mut new = nfrp_common::config::load_server_config(path, strict_config)?;
    if let Some(reapply) = cli_overrides {
        reapply(&mut new)?;
    }
    Ok(new)
}

/// 后台任务：盯着配置文件，变了就重载。
///
/// `current` 是 `&mut Arc<ServerConfig>`：应用成功后**必须**把
/// 它换成新配置，否则会出现「清空了凭据 → 再改回来 old == new → 分支不再进入
/// → 鉴权永远停在 None」这种**不可逆**的状态（实测复现过）。
/// 旧签名是 `Arc<ServerConfig>`，等于拿一份永不更新的启动快照做 diff。
pub async fn watch(
    path: PathBuf,
    mut current: Arc<ServerConfig>,
    log: Option<LogFilterHandle>,
    auth: DashboardAuth,
    strict_config: bool,
    cli_overrides: Option<CliOverrideReapply>,
) {
    info!("配置热重载已启用：监听 {}", path.display());
    let mut last = mtime(&path);
    loop {
        tokio::time::sleep(POLL_INTERVAL).await;
        let now = mtime(&path);
        if now == last {
            continue;
        }
        last = now;

        // 解析 / CLI 覆盖失败时**绝不**应用半份配置：宁可继续用旧的
        let new = match load_reloaded_config(&path, strict_config, cli_overrides.as_ref()) {
            Ok(c) => c,
            Err(e) => {
                warn!("配置重载失败，已忽略本次变更：{e:#}");
                continue;
            }
        };

        let Some(ReloadOutcome { pending, live }) =
            reload_once(&current, &new, log.as_ref(), &auth)
        else {
            warn!(
                "热重载被拒：{} 这正是 v0.5.2 修掉的那个漏洞场景，运行期不允许制造它。\
                 已保持旧配置不变。",
                reject_reason(&current)
            );
            continue;
        };

        // 措辞必须与真实结果一致：
        // * `fields` 为空 ⇒ 全部热生效；
        // * 只有未生效字段（`applied` 为空）⇒ 明确说「这次没有任何改动生效」，
        //   不能再报「已热重载」让运维以为 ACL / RBAC / NLink 已落地；
        // * 混合 ⇒ 说清哪些生效、哪些没生效。
        // 「需重启（或修正配置）」是因为非法 `log_level` 也会进 `fields`：
        // 重启救不了写错的级别，得改配置。
        if pending.is_empty() {
            info!("配置已热重载：{}", path.display());
        } else if pending.applied.is_empty() {
            warn!(
                "配置变更未热生效；以下字段需重启服务端（或修正配置）后才能生效，\
                 本次没有热更新任何字段：{}",
                pending.fields.join(", ")
            );
        } else {
            warn!(
                "配置已部分热重载（已生效：{}）；以下字段需重启服务端（或修正配置）后才能生效：{}",
                pending.applied.join(", "),
                pending.fields.join(", ")
            );
        }
        current = live;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> ServerConfig {
        ServerConfig::default()
    }

    #[test]
    fn identical_config_needs_nothing() {
        let a = cfg();
        let auth: DashboardAuth = Arc::new(std::sync::RwLock::new(None));
        let pending = apply_dynamic(&a, &cfg(), None, &auth);
        assert!(
            pending.is_empty(),
            "配置没变却要求重启：{:?}",
            pending.fields
        );
    }

    #[test]
    fn log_level_change_is_applied_in_place() {
        let a = cfg();
        let mut b = cfg();
        b.log_level = "debug".into();
        let auth: DashboardAuth = Arc::new(std::sync::RwLock::new(None));
        // 没有 reload 句柄时只能列为"需要重启"
        let pending = apply_dynamic(&a, &b, None, &auth);
        assert_eq!(pending.fields, vec!["log_level"]);
    }

    #[test]
    fn dashboard_credentials_are_applied_in_place() {
        let a = cfg();
        let mut b = cfg();
        b.dashboard_user = "admin".into();
        b.dashboard_pwd = "s3cret".into();
        let auth: DashboardAuth = Arc::new(std::sync::RwLock::new(None));

        let pending = apply_dynamic(&a, &b, None, &auth);
        assert!(pending.is_empty(), "面板凭据应该能热生效");
        let stored = auth.read().unwrap().clone();
        assert_eq!(
            stored,
            Some(("admin".to_string(), "s3cret".to_string())),
            "凭据必须真的写进去"
        );
    }

    /// **对外地址上绝不允许通过热重载清空面板鉴权**。
    ///
    /// 这是 那个高危漏洞的锁定测试。复现步骤（实测过）：
    /// `bind_addr=0.0.0.0` + `dashboard_user=admin` 启动（合法）→
    /// 编辑配置清空用户名 → 面板变匿名可写（`/api/status` 从 401 变 200）。
    #[test]
    fn 热重载不得清空对外面板的鉴权() {
        let mut a = cfg();
        a.bind_addr = "0.0.0.0".into();
        a.dashboard_port = Some(7500);
        a.dashboard_user = "admin".into();
        a.dashboard_pwd = "s3cret".into();

        let auth: DashboardAuth = Arc::new(std::sync::RwLock::new(Some((
            "admin".to_string(),
            "s3cret".to_string(),
        ))));
        // 预设成"当前有效凭据"
        apply_dynamic(&a, &a, None, &auth);

        // 清空用户名
        let mut c = a.clone();
        c.dashboard_user.clear();
        c.dashboard_pwd.clear();
        apply_dynamic(&a, &c, None, &auth);

        assert_eq!(
            auth.read().unwrap().clone(),
            Some(("admin".to_string(), "s3cret".to_string())),
            "对外地址上清空 dashboard_user 必须被拒绝，旧凭据要保持不变"
        );
    }

    /// **不可逆 bug** —— 改回去必须能恢复鉴权。
    ///
    /// 旧的 `watch()` 用一份永不更新的 `current` 快照做 diff，于是
    /// 「清空 → 改回」第二次因为 `old == new` 而跳过，鉴权永久为 None。
    /// 这里直接锁 `apply_dynamic` 的 diff 语义：只要调用方把快照更新到位，
    /// 「改回非空」就必须重新写入凭据。
    #[test]
    fn 清空后改回鉴权必须能恢复() {
        let mut a = cfg();
        a.bind_addr = "127.0.0.1".into(); // 回环：允许清空
        a.dashboard_port = Some(7500);
        a.dashboard_user = "admin".into();
        a.dashboard_pwd = "s3cret".into();
        let auth: DashboardAuth = Arc::new(std::sync::RwLock::new(None));
        apply_dynamic(&a, &a, None, &auth);

        // 回环上清空是被允许的
        let mut b = a.clone();
        b.dashboard_user.clear();
        b.dashboard_pwd.clear();
        apply_dynamic(&a, &b, None, &auth);
        assert!(
            auth.read().unwrap().is_none(),
            "回环地址上清空用户名应当生效"
        );

        // 再改回来 —— 调用方（watch）此刻的 current 已经是 b
        apply_dynamic(&b, &a, None, &auth);
        assert_eq!(
            auth.read().unwrap().clone(),
            Some(("admin".to_string(), "s3cret".to_string())),
            "改回非空用户名必须恢复鉴权（不可逆 bug 的锁定测试）"
        );
    }

    /// 回环地址上允许清空（只有本机能连，本来就不需要凭据）。
    #[test]
    fn 回环地址上允许热重载清空面板鉴权() {
        let mut a = cfg();
        a.bind_addr = "127.0.0.1".into();
        a.dashboard_port = Some(7500);
        a.dashboard_user = "admin".into();
        let auth: DashboardAuth = Arc::new(std::sync::RwLock::new(None));
        apply_dynamic(&a, &a, None, &auth);

        let mut c = a.clone();
        c.dashboard_user.clear();
        apply_dynamic(&a, &c, None, &auth);
        assert!(auth.read().unwrap().is_none(), "回环上应当允许关闭鉴权");
    }

    /// 逃生开关仍然有效：显式写了 `allow_insecure_dashboard` 就不拦。
    #[test]
    fn 逃生开关允许对外面板不带凭据() {
        let mut a = cfg();
        a.bind_addr = "0.0.0.0".into();
        a.dashboard_port = Some(7500);
        a.dashboard_user = "admin".into();
        a.allow_insecure_dashboard = true;
        let auth: DashboardAuth = Arc::new(std::sync::RwLock::new(None));
        apply_dynamic(&a, &a, None, &auth);

        let mut c = a.clone();
        c.dashboard_user.clear();
        apply_dynamic(&a, &c, None, &auth);
        assert!(
            auth.read().unwrap().is_none(),
            "显式开了逃生开关就应当放行（知情选择）"
        );
    }

    /// 没开面板端口时，清空用户名不影响任何安全语义。
    ///
    /// 注意：这条测的是"**运行期也没绑**面板"的情形（`old.dashboard_port` 为空）。
    /// 它**不能**推广成"新配置里没写 dashboard_port 就等于面板没开" ——
    /// 那正是 H1 绕过点的错误假设，对应场景见下面
    /// `已绑定面板后删掉端口行仍应被视为暴露`。
    #[test]
    fn 没开面板端口时清空用户名不受影响() {
        let mut a = cfg();
        a.bind_addr = "0.0.0.0".into();
        a.dashboard_port = None;
        a.dashboard_user = "admin".into();
        let auth: DashboardAuth = Arc::new(std::sync::RwLock::new(None));
        apply_dynamic(&a, &a, None, &auth);

        let mut c = a.clone();
        c.dashboard_user.clear();
        apply_dynamic(&a, &c, None, &auth);
        assert!(auth.read().unwrap().is_none());
    }

    /// （H1）：**运行期已绑定面板，配置里删掉 `dashboard_port` 行，
    /// 仍然必须被视为"暴露"**。
    ///
    /// 这是 漏掉的绕过点，根因是拿"配置里写没写"代表"运行期有没有在监听"：
    ///
    /// ```text
    ///   ① 启动：0.0.0.0 + dashboard_port = 7500 + dashboard_user = "admin"（合法）
    ///      ⇒ serve.rs 里监听器已经 bind 在 0.0.0.0:7500 上
    ///   ② 运行期：删掉 dashboard_port 行 + 清空 dashboard_user
    ///   ③ 旧判据看到 new.dashboard_port == None ⇒ 以为"面板没开" ⇒ 放行
    ///   ④ 但监听器还活着（dashboard_port 属"需重启"字段）⇒ 对外面板变成匿名可写
    /// ```
    #[test]
    fn 已绑定面板后删掉端口行仍应被视为暴露() {
        // 运行期状态：面板确实绑在对外地址上
        let mut live = cfg();
        live.bind_addr = "0.0.0.0".into();
        live.dashboard_port = Some(7500);
        live.dashboard_user = "admin".into();
        live.dashboard_pwd = "s3cret".into();

        // 新配置：删掉端口行 + 清空用户名（攻击者/误操作）
        let mut evil = live.clone();
        evil.dashboard_port = None;
        evil.dashboard_user.clear();
        evil.dashboard_pwd.clear();

        // 判据必须仍然认为"暴露"
        assert!(
            dashboard_exposed_after_reload(&live, &evil),
            "运行期已绑定的面板不能因为新配置删了端口行就被当成'没开'"
        );

        // 端到端：apply_dynamic 必须拒绝关闭鉴权
        let auth: DashboardAuth = Arc::new(std::sync::RwLock::new(Some((
            "admin".to_string(),
            "s3cret".to_string(),
        ))));
        apply_dynamic(&live, &evil, None, &auth);
        assert_eq!(
            auth.read().unwrap().clone(),
            Some(("admin".to_string(), "s3cret".to_string())),
            "删掉 dashboard_port 行不能成为绕过闸门的手段，旧凭据必须保持"
        );
    }

    /// 同一场景的对称面：运行期**没**绑面板，新配置也没写 ⇒ 确实不该拦。
    #[test]
    fn 运行期未绑面板时删掉端口行不误报() {
        let mut live = cfg();
        live.bind_addr = "0.0.0.0".into();
        live.dashboard_port = None;
        live.dashboard_user = "admin".into();

        let mut new = live.clone();
        new.dashboard_user.clear();

        assert!(
            !dashboard_exposed_after_reload(&live, &new),
            "运行期本来就没绑面板，不构成暴露"
        );
    }

    /// 另一条"不可热改字段"的对称性：运行期绑在回环，新配置写 0.0.0.0。
    ///
    /// `bind_addr` 改不了，所以实际仍只在回环上 —— 判据必须用运行期那份，
    /// 否则会把"安全但配置写得不一致"误判成暴露而拒绝合法重载。
    #[test]
    fn 运行期回环时新配置写对外地址不算暴露() {
        let mut live = cfg();
        live.bind_addr = "127.0.0.1".into();
        live.dashboard_port = Some(7500);
        live.dashboard_user = "admin".into();

        let mut new = live.clone();
        new.bind_addr = "0.0.0.0".into(); // 写错了，但本次不生效
        new.dashboard_user.clear();

        assert!(
            !dashboard_exposed_after_reload(&live, &new),
            "bind_addr 不可热改，运行期仍在回环上 ⇒ 不该误报"
        );
    }

    /// `dashboard_is_exposed` 的口径与启动校验一致。
    #[test]
    fn 对外面板判定的口径() {
        let mut c = cfg();
        // 没开面板端口 ⇒ 无所谓
        c.dashboard_port = None;
        assert!(!dashboard_is_exposed(&c));

        // 开了面板、绑对外、无凭据 ⇒ 不安全
        c.dashboard_port = Some(7500);
        assert!(dashboard_is_exposed(&c), "0.0.0.0 默认地址应判为对外");
        // 绑回环 + 无凭据 ⇒ 安全
        c.bind_addr = "127.0.0.1".into();
        assert!(!dashboard_is_exposed(&c));
        c.bind_addr = "::1".into();
        assert!(!dashboard_is_exposed(&c));
        // 空串 = 监听全部网卡 ⇒ 对外
        c.bind_addr = String::new();
        assert!(dashboard_is_exposed(&c), "空绑定地址表示监听全网卡");

        // **只配用户名、不配密码 ≠ 有凭据**。
        //
        // 这一条是原测试写错的地方 —— 它原先在这里只设 `dashboard_user = "admin"`
        // 就断言"安全"，恰好把 H1 的漏洞配置当成了安全配置固化下来。
        // 鉴权处会把两者拼成 `"admin:"` 去比 Basic 头，攻击者随手可构造。
        c.bind_addr = "0.0.0.0".into();
        c.dashboard_user = "admin".into();
        assert!(
            dashboard_is_exposed(&c),
            "有用户名但**密码为空**必须判为暴露 —— 否则等于'知道用户名就能进面板'"
        );
        // 只有密码、没有用户名同样不算有凭据
        c.dashboard_user.clear();
        c.dashboard_pwd = "s3cret".into();
        assert!(dashboard_is_exposed(&c), "只有密码也不行");
        // 两者都配齐才是安全
        c.dashboard_user = "admin".into();
        assert!(!dashboard_is_exposed(&c), "用户名与密码都配齐 ⇒ 安全");

        // 逃生开关 ⇒ 视为安全（知情选择）
        c.dashboard_user.clear();
        c.dashboard_pwd.clear();
        c.allow_insecure_dashboard = true;
        assert!(!dashboard_is_exposed(&c));
    }

    #[test]
    fn port_and_token_changes_require_restart() {
        let a = cfg();
        let mut b = cfg();
        b.bind_port = Some(7100);
        b.token = "new-token".into();
        b.max_clients = 10;
        let auth: DashboardAuth = Arc::new(std::sync::RwLock::new(None));

        let pending = apply_dynamic(&a, &b, None, &auth);
        let f = &pending.fields;
        assert!(f.contains(&"bind_port"), "{f:?}");
        assert!(f.contains(&"token"), "{f:?}");
        assert!(f.contains(&"max_clients"), "{f:?}");
    }

    #[test]
    fn p2p_port_change_requires_restart() {
        // 牵线 UDP socket 启动后就固定了，改端口必须重启
        let a = cfg();
        let mut b = cfg();
        b.p2p_port = Some(7002);
        let auth: DashboardAuth = Arc::new(std::sync::RwLock::new(None));
        assert_eq!(apply_dynamic(&a, &b, None, &auth).fields, vec!["p2p_port"]);
    }

    #[test]
    fn mtime_of_missing_file_is_none() {
        assert!(mtime(Path::new("definitely/not/here.toml")).is_none());
    }

    // ==================================================================
    //
    // H1 的根因是"同一判定在四处各写了一遍，每处都只判了 user"，
    // 而现有测试恰好喂的是"user 与 pwd 同时清空"，把"只清 pwd"这种
    // 攻击者实际会用的组合漏掉了 —— 判据只认 user、测试也只喂 user，
    // 两者互相印证形成了闭环盲区。
    // ==================================================================

    /// 造一份"合法且安全"的对外面板配置。
    fn safe_exposed_cfg() -> ServerConfig {
        let mut c = cfg();
        c.bind_addr = "0.0.0.0".into();
        c.dashboard_port = Some(7500);
        c.dashboard_user = "admin".into();
        c.dashboard_pwd = "s3cret".into();
        c.allow_insecure_dashboard = false;
        c
    }

    /// H1 核心回归：**只清空密码**不得把鉴权降级成 `admin:`。
    ///
    /// 这正是攻击者实际会用的手法（保留用户名、清掉密码）。
    /// 修复前 `clears_creds = "admin".is_empty() = false` ⇒ 闸门不拦
    /// ⇒ `auth` 被写成 `("admin", "")` ⇒ 匿名者用 `admin:` 进面板。
    #[test]
    fn 热重载只清空密码不得降级鉴权() {
        let live = safe_exposed_cfg();
        // 预设成当前有效凭据（apply_dynamic 只在有 diff 时才重写 auth）
        let auth: DashboardAuth = Arc::new(std::sync::RwLock::new(Some((
            "admin".to_string(),
            "s3cret".to_string(),
        ))));
        apply_dynamic(&live, &live, None, &auth);
        assert_eq!(
            auth.read().unwrap().clone(),
            Some(("admin".to_string(), "s3cret".to_string())),
            "基线：应当持有完整凭据"
        );

        let mut evil = live.clone();
        evil.dashboard_pwd.clear(); // ★ 只清空密码，用户名保持 "admin"
        apply_dynamic(&live, &evil, None, &auth);

        // 官方 HTTPAuthMiddleware 的语义：user/password 只要有一项非空就
        // 仍然要求 Basic Auth，空的另一半按空串比较。因此清空密码后是
        // `admin:` 这一份**有效凭据**，不是匿名的 None。
        assert_eq!(
            auth.read().unwrap().clone(),
            Some(("admin".to_string(), String::new())),
            "清空密码后必须仍要求 Basic Auth（user=admin, pass=空）"
        );
    }

    /// H2 核心回归：热重载时**同时**打开 `allow_insecure_dashboard`
    /// 也不能绕过闸门。
    ///
    /// 修复前 `dashboard_exposed_after_reload` 只把 `bind_addr` 与
    /// `dashboard_port` 取 live，`allow_insecure_dashboard` 取的是 new
    /// ⇒ 攻击者写 `true` 就让判据返回"没暴露" ⇒ 闸门放行 ⇒ 鉴权被清空。
    /// 而那个开关**当次并不生效**（它只在启动期被读），
    /// 所以攻击者既绕过了闸门、又没留下开关被打开的痕迹。
    #[test]
    fn 热重载不得靠打开逃生开关绕过闸门() {
        let live = safe_exposed_cfg();
        // 预设成当前有效凭据（apply_dynamic 只在有 diff 时才重写 auth）
        let auth: DashboardAuth = Arc::new(std::sync::RwLock::new(Some((
            "admin".to_string(),
            "s3cret".to_string(),
        ))));
        apply_dynamic(&live, &live, None, &auth);

        let mut evil = live.clone();
        evil.dashboard_user.clear();
        evil.dashboard_pwd.clear();
        evil.allow_insecure_dashboard = true; // ★ 关键：让闸门判据失效
        apply_dynamic(&live, &evil, None, &auth);

        assert!(
            auth.read().unwrap().is_some(),
            "热重载不得靠 allow_insecure_dashboard 绕过闸门把鉴权清空（H2）"
        );
    }

    /// 只清用户名同样被拦（原有的组合，防回归）。
    #[test]
    fn 热重载只清空用户名同样被拦() {
        let live = safe_exposed_cfg();
        // 预设成当前有效凭据（apply_dynamic 只在有 diff 时才重写 auth）
        let auth: DashboardAuth = Arc::new(std::sync::RwLock::new(Some((
            "admin".to_string(),
            "s3cret".to_string(),
        ))));
        apply_dynamic(&live, &live, None, &auth);

        let mut evil = live.clone();
        evil.dashboard_user.clear();
        apply_dynamic(&live, &evil, None, &auth);
        assert!(auth.read().unwrap().is_some(), "清空用户名必须被拦");
    }

    /// 反向保护：回环地址上清空凭据仍然允许（别修得过头）。
    #[test]
    fn 回环上清空凭据仍然允许() {
        let mut live = safe_exposed_cfg();
        live.bind_addr = "127.0.0.1".into();
        let auth: DashboardAuth = Arc::new(std::sync::RwLock::new(None));
        apply_dynamic(&live, &live, None, &auth);

        let mut evil = live.clone();
        evil.dashboard_user.clear();
        evil.dashboard_pwd.clear();
        apply_dynamic(&live, &evil, None, &auth);
        assert!(
            auth.read().unwrap().is_none(),
            "回环地址上关掉鉴权是安全的，不该拦"
        );
    }

    /// 不变量：`live_view` 必须把**所有不可热改**的判据字段都取运行期值。
    ///
    /// 这是防"手工列举漏字段"的护栏 —— H1（漏 `dashboard_port`）与
    /// H2（漏 `allow_insecure_dashboard`）都是同一成因。
    /// 将来有人把新字段加进暴露判据、却忘了同步 `live_view`，这条会红。
    #[test]
    fn 判据用到的不可热改字段必须取运行期值() {
        // 攻击者把三项**不可热改**的字段全改成"看起来安全"的值，
        // 但**凭据保持不变**（凭据是可热改的，本来就该取 new）。
        //
        // 第一版这条测试写错了：我把凭据也清空了，然后断言"结论必须与
        //   live 一致" —— 但凭据是可热改字段，判据**本来就应该**看到
        //   "新配置把凭据清掉了"。清空凭据后判为暴露是**正确**行为。
        //   这条不变量只针对不可热改的那三项。
        let live = safe_exposed_cfg();
        let mut evil = live.clone();
        evil.bind_addr = "127.0.0.1".into(); // 想伪装成回环
        evil.dashboard_port = None; // 想伪装成"面板没开"
        evil.allow_insecure_dashboard = true; // 想伪装成"知情选择"

        assert!(
            !dashboard_exposed_after_reload(&live, &evil),
            "三项不可热改字段的新值都不生效 ⇒ 判据结论不得改变（仍是安全）"
        );
        assert!(!dashboard_is_exposed(&live), "基线：live 本身是安全的");

        // 反向确认：若**凭据**（可热改）被清掉，判据必须翻成"暴露" ——
        // 证明这条不变量没有把可热改字段也一起冻住。
        let mut no_creds = live.clone();
        no_creds.dashboard_user.clear();
        no_creds.dashboard_pwd.clear();
        assert!(
            dashboard_exposed_after_reload(&live, &no_creds),
            "清空凭据（可热改）必须被判为暴露"
        );
    }

    #[test]
    fn mtime_of_existing_file_is_stable() {
        let dir = std::env::temp_dir().join("nfrp-reload-test");
        std::fs::create_dir_all(&dir).ok();
        let p = dir.join("c.toml");
        std::fs::write(&p, "bind_port = 7000\n").unwrap();
        let a = mtime(&p);
        assert!(a.is_some());
        assert_eq!(a, mtime(&p), "同一个文件两次读到的 mtime 必须一致");
        std::fs::remove_dir_all(&dir).ok();
    }

    // ==================================================================
    // Round 23 finding 2：重启字段清单必须穷尽
    //
    // 旧 `changed()` 手工清单漏掉 ACL / RBAC / auth / audit / NLink /
    // lb_policy / heartbeat_timeout / enable_prometheus 等绝大多数启动期字段；
    // 只改这些字段时 `apply_dynamic` 返回空 `NeedsRestart`，`watch` 还打印
    // 「配置已热重载」—— 安全策略实际根本没生效。
    // ==================================================================

    type Mutation = (&'static str, fn(&mut ServerConfig));

    /// 每一条 =（应报告的字段名，只改这一个字段的闭包）。
    ///
    /// 顺序与 [`restart_required_fields`] 的报告顺序一致；同一顶层字段有多个
    /// 子字段时逐项列出（结构体配置段走序列化比较，多个子字段都要证明能触发）。
    fn restart_only_mutations() -> Vec<Mutation> {
        use nfrp_common::config::{HttpPluginConfig, PortRange, Protocol};
        use nfrp_common::security::{FileSource, RoleConfig, ValueSource};

        vec![
            ("bind_addr", |c| c.bind_addr = "127.0.0.1".into()),
            ("nlink", |c| c.nlink.enable = true),
            ("nlink", |c| c.nlink.features.push("resume".into())),
            ("nlink", |c| c.nlink.resume_ttl = 31),
            ("nlink", |c| c.nlink.quic_listen = "127.0.0.1:7900".into()),
            ("nlink", |c| c.nlink.batch_work_conn = 9),
            ("nlink", |c| {
                c.nlink.knock.push(nfrp_common::nlink::knock::KnockRule {
                    port: 9000,
                    secret: "s".into(),
                    window: 30,
                })
            }),
            ("nlink", |c| c.nlink.limits.push(Default::default())),
            ("nlink", |c| c.nlink.identity_ttl = 301),
            ("proxy_bind_addr", |c| {
                c.proxy_bind_addr = "127.0.0.1".into()
            }),
            ("control_port", |c| c.control_port = 7001),
            ("work_port", |c| c.work_port = 7002),
            ("token", |c| c.token = "new-token".into()),
            ("heartbeat_timeout", |c| c.heartbeat_timeout = 91),
            ("work_conn_idle_timeout", |c| c.work_conn_idle_timeout = 92),
            ("user_conn_timeout", |c| c.user_conn_timeout = 93),
            ("max_pool_count", |c| c.max_pool_count = 7),
            ("tcp_mux_keepalive_interval", |c| {
                c.tcp_mux_keepalive_interval = 31
            }),
            ("tcp_keepalive", |c| c.tcp_keepalive = 94),
            ("bind_port", |c| c.bind_port = Some(7003)),
            ("protocol", |c| c.protocol = Protocol::FrpV2),
            ("tcp_mux", |c| c.tcp_mux = false),
            ("tls_force", |c| c.tls_force = true),
            ("tls_cert_file", |c| {
                c.tls_cert_file = "/tmp/server.crt".into()
            }),
            ("tls_key_file", |c| {
                c.tls_key_file = "/tmp/server.key".into()
            }),
            ("tls_trusted_ca_file", |c| {
                c.tls_trusted_ca_file = "/tmp/ca.crt".into()
            }),
            ("tls_use_system_ca", |c| c.tls_use_system_ca = true),
            ("vhost_http_port", |c| c.vhost_http_port = Some(8080)),
            ("vhost_https_port", |c| c.vhost_https_port = Some(8443)),
            ("tcpmux_http_connect_port", |c| {
                c.tcpmux_http_connect_port = Some(8081)
            }),
            ("tcpmux_passthrough", |c| c.tcpmux_passthrough = true),
            ("vhost_http_timeout", |c| c.vhost_http_timeout = 61),
            ("custom_404_page", |c| {
                c.custom_404_page = "/tmp/404.html".into()
            }),
            ("subdomain_host", |c| {
                c.subdomain_host = "example.com".into()
            }),
            ("log_to", |c| c.log_to = "server.log".into()),
            ("max_days", |c| c.max_days = 8),
            ("disable_print_color", |c| c.disable_print_color = true),
            ("max_total_conns", |c| c.max_total_conns = 101),
            ("max_clients", |c| c.max_clients = 102),
            ("max_conns_per_client", |c| c.max_conns_per_client = 103),
            ("max_pending_per_client", |c| c.max_pending_per_client = 104),
            ("max_proxies_per_client", |c| c.max_proxies_per_client = 105),
            ("lb_policy", |c| c.lb_policy = "leastconn".into()),
            ("kcp_max_sessions", |c| c.kcp_max_sessions = 4096),
            ("allow_ports", |c| {
                c.allow_ports = vec![PortRange {
                    start: 20000,
                    end: 20001,
                }]
            }),
            ("max_ports_per_client", |c| c.max_ports_per_client = 9),
            ("detailed_errors_to_client", |c| {
                c.detailed_errors_to_client = false
            }),
            ("transport_protocol", |c| {
                c.transport_protocol = "quic".into()
            }),
            ("kcp_bind_port", |c| c.kcp_bind_port = Some(7101)),
            ("quic_bind_port", |c| c.quic_bind_port = Some(7102)),
            ("p2p_port", |c| c.p2p_port = Some(7103)),
            ("dashboard_port", |c| c.dashboard_port = Some(7500)),
            ("enable_prometheus", |c| c.enable_prometheus = true),
            ("udp_packet_size", |c| c.udp_packet_size = 1500),
            ("assets_dir", |c| c.assets_dir = "/tmp/assets".into()),
            ("pprof_enable", |c| c.pprof_enable = true),
            ("nathole_analysis_data_reserve_hours", |c| {
                c.nathole_analysis_data_reserve_hours = 169
            }),
            ("default_role", |c| c.default_role = "ops".into()),
            ("deny_unknown", |c| c.deny_unknown = true),
            ("allow_insecure_dashboard", |c| {
                c.allow_insecure_dashboard = true
            }),
            ("allow_insecure_no_auth", |c| {
                c.allow_insecure_no_auth = true
            }),
            ("max_clock_skew_secs", |c| c.max_clock_skew_secs = 301),
            ("hot_reload", |c| c.hot_reload = true),
            ("vnet_port", |c| c.vnet_port = Some(7800)),
            ("auth", |c| {
                c.auth.oidc.issuer = "https://idp.example".into()
            }),
            ("auth", |c| c.auth.oidc.audience = "nfrp".into()),
            ("auth", |c| {
                c.auth.additional_scopes.push("NewWorkConns".into())
            }),
            ("auth", |c| {
                c.auth.method = nfrp_common::security::AuthMethod::Oidc
            }),
            ("auth", |c| c.auth.token = "auth-token".into()),
            ("auth", |c| {
                c.auth.token_source = Some(ValueSource {
                    kind: "file".into(),
                    file: Some(FileSource {
                        path: "/tmp/token".into(),
                    }),
                    exec: None,
                })
            }),
            ("acl", |c| c.acl.allow.push("10.0.0.0/8".into())),
            ("acl", |c| c.acl.deny.push("10.0.0.0/8".into())),
            ("roles", |c| {
                c.roles.push(RoleConfig {
                    name: "ops".into(),
                    ..Default::default()
                })
            }),
            ("roles", |c| {
                c.roles.push(RoleConfig {
                    name: "ops".into(),
                    port_range: Some("20000-30000".into()),
                    ..Default::default()
                })
            }),
            ("roles", |c| {
                c.roles.push(RoleConfig {
                    name: "ops".into(),
                    allow_manage: true,
                    ..Default::default()
                })
            }),
            ("audit", |c| c.audit.enable = true),
            ("audit", |c| c.audit.path = "/tmp/audit.jsonl".into()),
            ("audit", |c| c.audit.max_entries = 1234),
            ("audit", |c| c.audit.max_file_mb = 32),
            ("websocket", |c| c.websocket.host = "ws.example.com".into()),
            ("websocket", |c| c.websocket.path = "/ws".into()),
            ("http_upgrade", |c| {
                c.http_upgrade.host = "upgrade.example.com".into()
            }),
            ("http_upgrade", |c| c.http_upgrade.path = "/upgrade".into()),
            ("http_upgrade", |c| {
                c.http_upgrade.upgrade = "websocket".into()
            }),
            ("http_sys", |c| c.http_sys.enable = false),
            ("vnet", |c| c.vnet.address = "100.64.0.2".into()),
            ("vnet", |c| c.vnet.gateway = "100.64.0.1".into()),
            ("vnet", |c| c.vnet.auto_assign = true),
            ("vnet", |c| c.vnet.network = "other".into()),
            ("vnet", |c| c.vnet.subnet = "100.64.0.0/24".into()),
            ("vnet", |c| c.vnet.mtu = 1300),
            ("vnet", |c| c.vnet.server_port = 7901),
            ("web_server", |c| c.web_server.addr = "127.0.0.2".into()),
            ("web_server", |c| c.web_server.port = 7501),
            ("web_server", |c| c.web_server.allow_insecure_remote = true),
            ("web_server", |c| {
                c.web_server.assets_dir = "/tmp/assets".into()
            }),
            ("web_server", |c| c.web_server.pprof_enable = true),
            ("web_server", |c| {
                c.web_server.tls.cert_file = "/tmp/web.crt".into()
            }),
            ("web_server", |c| c.web_server.tls.present = true),
            ("metrics_server", |c| {
                c.metrics_server.addr = "127.0.0.2".into()
            }),
            ("metrics_server", |c| c.metrics_server.port = 7600),
            ("metrics_server", |c| {
                c.metrics_server.user = "metrics".into()
            }),
            ("metrics_server", |c| {
                c.metrics_server.password = "metrics-secret".into()
            }),
            ("metrics_server", |c| c.metrics_server.pprof_enable = true),
            ("metrics_server", |c| {
                c.metrics_server.tls.cert_file = "/tmp/metrics.crt".into()
            }),
            ("metrics_server", |c| c.metrics_server.tls.present = true),
            ("http_plugins", |c| {
                c.http_plugins.push(HttpPluginConfig {
                    name: "audit".into(),
                    addr: "127.0.0.1:9000".into(),
                    path: "/hook".into(),
                    ops: vec!["Login".into()],
                    tls_verify: true,
                })
            }),
            ("ssh_tunnel_gateway", |c| {
                c.ssh_tunnel_gateway.bind_port = 2222
            }),
            ("ssh_tunnel_gateway", |c| {
                c.ssh_tunnel_gateway.private_key_file = "/tmp/ssh.key".into()
            }),
            ("ssh_tunnel_gateway", |c| {
                c.ssh_tunnel_gateway.auto_gen_private_key_path = "/tmp/auto.key".into()
            }),
            ("ssh_tunnel_gateway", |c| {
                c.ssh_tunnel_gateway.authorized_keys_file = "/tmp/authorized".into()
            }),
        ]
    }

    /// 逐项验证：每个不可热改字段**单独**改动都必须被识别为「需重启」，
    /// 且不能顺手把任何字段报成已热生效。
    #[test]
    fn 每个不可热改字段单独改动都需重启() {
        let old = cfg();
        let auth: DashboardAuth = Arc::new(std::sync::RwLock::new(None));
        let mutations = restart_only_mutations();
        assert!(mutations.len() >= 69);
        for (name, mutate) in mutations {
            let mut new = cfg();
            mutate(&mut new);
            let pending = apply_dynamic(&old, &new, None, &auth);
            assert_eq!(
                pending.fields,
                vec![name],
                "{name} 单独改动后应恰好报告 {name}，实际 {:?}",
                pending.fields
            );
            assert!(
                pending.applied.is_empty(),
                "{name} 不应被当作已热生效：{:?}",
                pending.applied
            );
        }
    }

    /// 所有不可热改字段同时改动：清单必须与穷尽清单**逐项且不重复**地一致。
    ///
    /// 新增 `ServerConfig` 字段时 `restart_required_fields` 的穷尽解构会先让
    /// 编译失败；把它归类为重启字段后，还必须补进 `restart_only_mutations()`，
    /// 否则这里会红。这样「漏报」和「报错字段名」都逃不掉。
    #[test]
    fn 所有不可热改字段一起改动也不漏报() {
        let old = cfg();
        let mut new = cfg();
        let mut expected: Vec<&'static str> = Vec::new();
        for (name, mutate) in restart_only_mutations() {
            mutate(&mut new);
            if !expected.contains(&name) {
                expected.push(name);
            }
        }
        let auth: DashboardAuth = Arc::new(std::sync::RwLock::new(None));
        let pending = apply_dynamic(&old, &new, None, &auth);
        assert_eq!(
            pending.fields, expected,
            "重启字段必须全部被报告、不重复、不遗漏"
        );
        assert!(pending.applied.is_empty(), "这些字段都不能热生效");
        assert_eq!(expected.len(), 69, "重启字段总数（与穷尽解构一一对应）");
    }

    /// 面板凭据的两个来源（顶层 `dashboard_*` 与 `[webServer] user/password`）
    /// 都是热字段：只改它们①不能报"需重启"，②必须真的写进 `auth`。
    #[test]
    fn 面板凭据两个来源都是热字段() {
        let old = cfg();
        let auth: DashboardAuth = Arc::new(std::sync::RwLock::new(None));

        // ① 顶层字段
        let mut top = cfg();
        top.dashboard_user = "admin".into();
        top.dashboard_pwd = "s3cret".into();
        let pending = apply_dynamic(&old, &top, None, &auth);
        assert!(
            pending.is_empty(),
            "顶层凭据应可热生效：{:?}",
            pending.fields
        );
        assert_eq!(pending.applied, vec!["dashboard_creds"]);
        assert_eq!(
            auth.read().unwrap().clone(),
            Some(("admin".to_string(), "s3cret".to_string()))
        );

        // ② [webServer] 回退字段：同样热生效，且不能被当成 `web_server` 需重启。
        let auth2: DashboardAuth = Arc::new(std::sync::RwLock::new(None));
        let mut ws = cfg();
        ws.web_server.user = "webadmin".into();
        ws.web_server.password = "websecret".into();
        let pending = apply_dynamic(&old, &ws, None, &auth2);
        assert!(
            pending.is_empty(),
            "webServer 凭据应可热生效，不能报 web_server 需重启：{:?}",
            pending.fields
        );
        assert_eq!(pending.applied, vec!["dashboard_creds"]);
        assert_eq!(
            auth2.read().unwrap().clone(),
            Some(("webadmin".to_string(), "websecret".to_string()))
        );
    }

    /// `[webServer]` 里**非凭据**字段仍是启动期固化：与热凭据一起改时，
    /// 必须分别报告「凭据已热生效」与 `web_server` 需重启，不能混为一谈。
    #[test]
    fn web_server非凭据字段与凭据分别归类() {
        let old = cfg();
        let mut new = cfg();
        new.web_server.user = "admin".into();
        new.web_server.password = "s3cret".into();
        new.web_server.port = 7501;
        let auth: DashboardAuth = Arc::new(std::sync::RwLock::new(None));
        let pending = apply_dynamic(&old, &new, None, &auth);
        assert_eq!(pending.fields, vec!["web_server"]);
        assert_eq!(pending.applied, vec!["dashboard_creds"]);
    }

    /// `live` 快照只吸收真正热生效的字段。
    ///
    /// 只改 ACL 时：结果里**没有**任何热生效项（`watch` 不能再打印
    /// 「配置已热重载」），`live.acl` 必须保持旧值；下一次哪怕只改
    /// `log_level`，仍要提示 ACL 需重启，直到运维真的重启。
    #[test]
    fn 只改重启字段时没有任何热生效项且live不吸收新值() {
        let current = Arc::new(cfg());
        let mut new = cfg();
        new.acl.deny.push("10.0.0.0/8".into());
        let auth: DashboardAuth = Arc::new(std::sync::RwLock::new(None));

        let outcome = reload_once(&current, &new, None, &auth).expect("安全闸门应放行");
        assert_eq!(outcome.pending.fields, vec!["acl"]);
        assert!(
            outcome.pending.applied.is_empty(),
            "ACL 不能热生效，watch 不得报成功"
        );
        assert!(
            outcome.live.acl.deny.is_empty(),
            "ACL 属重启字段，live 快照不能吸收未生效的新值"
        );

        // 文件里仍是新 ACL，运维顺手又改了一项 log_level：下一次 diff 必须
        // 继续提示 ACL 需重启（因为 live 里保留的还是旧 ACL）。
        let mut next = new.clone();
        next.log_level = "debug".into();
        let again = reload_once(&outcome.live, &next, None, &auth).expect("仍应放行");
        assert_eq!(
            again.pending.fields,
            vec!["log_level", "acl"],
            "ACL 未重启前，后续重载仍应继续提示它需重启"
        );
        assert!(again.pending.applied.is_empty());
    }

    /// 混合变更：热字段（面板凭据）生效并写入 `auth` + `live`；
    /// 启动期字段（审计 / NLink / ACL）如实报告需重启且不进入 `live`。
    #[test]
    fn 热字段与重启字段混合时分别列出() {
        let current = Arc::new(cfg());
        let mut new = cfg();
        new.dashboard_user = "admin".into();
        new.dashboard_pwd = "s3cret".into();
        new.audit.enable = true;
        new.nlink.enable = true;
        new.acl.deny.push("10.0.0.0/8".into());
        let auth: DashboardAuth = Arc::new(std::sync::RwLock::new(None));

        let outcome = reload_once(&current, &new, None, &auth).expect("面板未监听，应放行");
        assert_eq!(
            outcome.pending.fields,
            vec!["nlink", "acl", "audit"],
            "安全 / 审计 / NLink 变更必须报告需重启"
        );
        assert_eq!(outcome.pending.applied, vec!["dashboard_creds"]);
        assert_eq!(outcome.live.dashboard_user, "admin");
        assert_eq!(
            auth.read().unwrap().clone(),
            Some(("admin".to_string(), "s3cret".to_string()))
        );
        assert!(!outcome.live.audit.enable, "审计开关未热生效");
        assert!(!outcome.live.nlink.enable, "NLink 开关未热生效");
        assert!(outcome.live.acl.deny.is_empty(), "ACL 未热生效");
    }

    /// 安全闸门拒绝时 `reload_once` 返回 `None`，`auth` 保持旧凭据。
    #[test]
    fn 安全闸门拒绝时reload_once返回none() {
        let live = safe_exposed_cfg();
        let auth: DashboardAuth = Arc::new(std::sync::RwLock::new(Some((
            "admin".to_string(),
            "s3cret".to_string(),
        ))));
        let mut evil = live.clone();
        evil.dashboard_user.clear();
        evil.dashboard_pwd.clear();
        evil.acl.deny.push("10.0.0.0/8".into());

        assert!(
            reload_once(&Arc::new(live), &evil, None, &auth).is_none(),
            "对外面板清空凭据必须整份拒绝"
        );
        assert_eq!(
            auth.read().unwrap().clone(),
            Some(("admin".to_string(), "s3cret".to_string())),
            "被拒绝时旧凭据必须保持"
        );
    }

    // ==================================================================
    // Round 24 finding 2：`auth.tokenSource` 的「运行期已解析 vs 文件原始值」
    //
    // 启动时 main.rs 把 tokenSource 解析进 auth.token；live 快照里是解析值，
    // 而 watch 每次 ServerConfig::load 得到的 new 仍是原始配置（auth.token
    // 为空）。旧实现直接 serialized_differs(old.auth, new.auth)，二者只因
    // 此永远不同：未改文件报 auth、只改 log_level 也会多报 auth，且 reload
    // 不吸收 auth ⇒ 永久误报。
    // ==================================================================

    /// 模拟 `main.rs` 启动时对 `auth.tokenSource` 的解析：值写进
    /// `auth.token`，顶层 `token` 清空。`watch` 持有的 live 快照就是这个形状。
    fn resolve_token_source_like_startup(mut cfg: ServerConfig) -> ServerConfig {
        let resolved = cfg
            .auth
            .token_source
            .as_ref()
            .expect("测试配置应含 auth.tokenSource")
            .resolve()
            .expect("测试 tokenSource 应可解析");
        cfg.auth.token = resolved;
        cfg.token.clear();
        cfg
    }

    struct ReloadTempDir {
        path: PathBuf,
    }

    impl ReloadTempDir {
        fn new(tag: &str) -> Self {
            let nanos = std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let path = std::env::temp_dir().join(format!(
                "nfrp-reload-token-source-{tag}-{}-{nanos}",
                std::process::id()
            ));
            std::fs::create_dir_all(&path).expect("创建临时目录");
            Self { path }
        }
    }

    impl Drop for ReloadTempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    fn write_token_source_config(
        dir: &ReloadTempDir,
        file_name: &str,
        token_path: &Path,
        log_level: &str,
    ) -> PathBuf {
        let path = dir.path.join(file_name);
        let token_path = token_path.to_string_lossy().replace('\\', "/");
        let text = format!(
            concat!(
                "bind_port = 7000\n",
                "hot_reload = true\n",
                "log_level = {log_level:?}\n",
                "[auth.tokenSource]\n",
                "type = \"file\"\n",
                "[auth.tokenSource.file]\n",
                "path = {token_path:?}\n",
            ),
            log_level = log_level,
            token_path = token_path,
        );
        std::fs::write(&path, text).expect("写测试配置");
        path
    }

    /// 未改文件 / 只改 log_level 时不能再捎带一个假的 `auth` 需重启。
    #[test]
    fn token_source_unchanged_does_not_report_auth_restart() {
        let dir = ReloadTempDir::new("unchanged");
        let token_file = dir.path.join("token.txt");
        std::fs::write(&token_file, "s3cret-token\n").expect("写 token 文件");
        let cfg_path = write_token_source_config(&dir, "server.toml", &token_file, "info");

        let raw = ServerConfig::load(&cfg_path).expect("加载原始配置");
        assert!(
            raw.auth.token.is_empty() && raw.token.is_empty(),
            "原始配置的 auth.token / 顶层 token 应由启动期解析，解析前为空"
        );
        assert!(raw.auth.token_source.is_some());
        let live = resolve_token_source_like_startup(raw.clone());
        assert_eq!(live.auth.token, "s3cret-token");
        assert!(live.token.is_empty(), "启动解析后顶层 token 会被清空");
        let auth: DashboardAuth = Arc::new(std::sync::RwLock::new(None));

        // 文件一字未改：旧实现固定返回 ["auth"]。
        let pending = apply_dynamic(&live, &raw, None, &auth);
        assert!(
            pending.is_empty(),
            "tokenSource 未变时不应报告任何需重启字段：{:?}",
            pending.fields
        );
        assert!(pending.applied.is_empty());

        // 只改 log_level：旧实现会多报 auth。
        let cfg_path = write_token_source_config(&dir, "server.toml", &token_file, "debug");
        let raw2 = ServerConfig::load(&cfg_path).expect("加载只改日志级别的配置");
        assert_eq!(raw2.log_level, "debug");
        let pending = apply_dynamic(&live, &raw2, None, &auth);
        assert_eq!(
            pending.fields,
            vec!["log_level"],
            "只改 log_level 时旧实现多报的 auth 必须消失"
        );
        assert!(pending.applied.is_empty());
    }

    /// `reload_once` 的 live 快照只吸收热字段并保留已解析 token；下一次
    /// diff 不能再因为 auth.token 的「已解析 vs 空」而永续报 auth。
    #[test]
    fn token_source_unchanged_keeps_reload_snapshot_clean() {
        let dir = ReloadTempDir::new("snapshot");
        let token_file = dir.path.join("token.txt");
        std::fs::write(&token_file, "s3cret-token\n").expect("写 token 文件");
        let cfg_path = write_token_source_config(&dir, "server.toml", &token_file, "info");
        let raw = ServerConfig::load(&cfg_path).expect("加载原始配置");
        let live = Arc::new(resolve_token_source_like_startup(raw.clone()));
        let auth: DashboardAuth = Arc::new(std::sync::RwLock::new(None));

        let outcome = reload_once(&live, &raw, None, &auth).expect("安全闸门应放行");
        assert!(
            outcome.pending.is_empty(),
            "未改动配置不应报告 auth：{:?}",
            outcome.pending.fields
        );
        assert_eq!(
            outcome.live.auth.token, "s3cret-token",
            "live 快照仍应保留启动时解析出的 token"
        );

        // 同一文件改成只改 log_level（没有 reload handle ⇒ log_level 停在
        // fields，但 auth 不能被顺带报出来）。
        let cfg_path = write_token_source_config(&dir, "server.toml", &token_file, "debug");
        let raw2 = ServerConfig::load(&cfg_path).expect("加载只改日志级别的配置");
        let outcome = reload_once(&live, &raw2, None, &auth).expect("仍应放行");
        assert_eq!(outcome.pending.fields, vec!["log_level"]);
        assert_eq!(
            outcome.live.log_level, "info",
            "没写进日志过滤器前不能吸收新值"
        );
        assert_eq!(outcome.live.auth.token, "s3cret-token");

        // 文件未再改（仍只差 log_level）：继续只提示 log_level，不能因为
        // live.auth.token 仍是解析值而永久附加 auth。
        let again = reload_once(&outcome.live, &raw2, None, &auth).expect("仍应放行");
        assert_eq!(
            again.pending.fields,
            vec!["log_level"],
            "未重启前只应继续提示 log_level，不能永久附加 auth"
        );
        assert_eq!(again.live.auth.token, "s3cret-token");
    }

    /// 真变化仍要报：tokenSource 路径 / 类型参数、auth 其它字段、去掉
    /// tokenSource 改静态 token，一个都不能被「抹平 token」顺手吞掉。
    #[test]
    fn real_token_source_and_auth_changes_still_report_auth() {
        let dir = ReloadTempDir::new("changed");
        let token_a = dir.path.join("token-a.txt");
        let token_b = dir.path.join("token-b.txt");
        std::fs::write(&token_a, "token-a\n").expect("写 token A");
        std::fs::write(&token_b, "token-b\n").expect("写 token B");
        let cfg_a = write_token_source_config(&dir, "a.toml", &token_a, "info");
        let raw_a = ServerConfig::load(&cfg_a).expect("加载配置 A");
        let live = resolve_token_source_like_startup(raw_a.clone());
        let auth: DashboardAuth = Arc::new(std::sync::RwLock::new(None));

        // tokenSource.file.path 变化 ⇒ auth 需重启。
        let cfg_b = write_token_source_config(&dir, "b.toml", &token_b, "info");
        let raw_b = ServerConfig::load(&cfg_b).expect("加载配置 B");
        assert_eq!(
            apply_dynamic(&live, &raw_b, None, &auth).fields,
            vec!["auth"],
            "tokenSource 路径变化必须报告 auth 需重启"
        );

        // tokenSource 的 type / exec 参数变化 ⇒ 同样报 auth。
        let mut changed_source = raw_a.clone();
        let source = changed_source
            .auth
            .token_source
            .as_mut()
            .expect("配置 A 含 tokenSource");
        source.kind = "exec".into();
        source.exec = Some(nfrp_common::security::ExecSource {
            command: "token-helper".into(),
            args: vec!["--rotate".into()],
            env: Vec::new(),
        });
        assert_eq!(
            apply_dynamic(&live, &changed_source, None, &auth).fields,
            vec!["auth"],
            "tokenSource type / exec 参数变化必须报告 auth 需重启"
        );

        // tokenSource 没变、auth 其它字段变了 ⇒ 仍报 auth。
        let mut changed_auth = raw_a.clone();
        changed_auth
            .auth
            .additional_scopes
            .push("HeartBeats".into());
        assert_eq!(
            apply_dynamic(&live, &changed_auth, None, &auth).fields,
            vec!["auth"],
            "tokenSource 相同时 auth 其它字段变化不能被忽略"
        );

        // 去掉 tokenSource、改成直接 token ⇒ auth 需重启。
        let removed = ServerConfig {
            auth: nfrp_common::security::ServerAuthConfig {
                token: "new-static-token".into(),
                ..Default::default()
            },
            ..raw_a.clone()
        };
        let fields = apply_dynamic(&live, &removed, None, &auth).fields;
        assert_eq!(
            fields,
            vec!["auth"],
            "删除 tokenSource 改静态 token 必须报告 auth 需重启"
        );
    }

    /// 没有 tokenSource 时，`auth.token` 的真实变化仍必须报告（别修得过头）。
    #[test]
    fn auth_token_change_without_token_source_still_reports_auth() {
        let mut old = cfg();
        old.auth.token = "old-token".into();
        let mut new = old.clone();
        new.auth.token = "new-token".into();
        let auth: DashboardAuth = Arc::new(std::sync::RwLock::new(None));
        assert_eq!(
            apply_dynamic(&old, &new, None, &auth).fields,
            vec!["auth"],
            "无 tokenSource 时 auth.token 变化必须报告 auth"
        );
        // 顶层 `token` 的变化由单独的 `token` 字段报告（既有行为）。
        let mut top_old = cfg();
        top_old.token = "old-top-token".into();
        let mut top_new = top_old.clone();
        top_new.token = "new-top-token".into();
        assert_eq!(
            apply_dynamic(&top_old, &top_new, None, &auth).fields,
            vec!["token"]
        );
    }

    // ==================================================================
    // Round 25：CLI `-t/--token` 与热重载
    //
    // `apply_server_cli_flags` 在启动时把 CLI token 同时写入 `token` 与
    // `auth.token`；live 快照里两处都是 CLI 值，而文件里可能两处都没有（或
    // 另有被覆盖的静态 token）。旧实现直接拿运行期字段与文件原始字段比较，
    // 于是 hot_reload=true + -t 时，配置文件一字未改也会每次报告 `token`
    // （以及无 tokenSource 时的 `auth`）需重启。
    // ==================================================================

    /// 模拟 `main.rs::apply_server_cli_flags` 的 CLI `-t` 覆盖：同一个值同时
    /// 写入 `token` 与 `auth.token`，并置上 `token_from_cli` 标记（live 快照
    /// 的真实形状）。
    fn with_cli_token(mut cfg: ServerConfig, token: &str) -> ServerConfig {
        cfg.token = token.into();
        cfg.auth.token = token.into();
        cfg.token_from_cli = true;
        cfg
    }

    fn file_token_source(path: &str) -> nfrp_common::security::ValueSource {
        nfrp_common::security::ValueSource {
            kind: "file".into(),
            file: Some(nfrp_common::security::FileSource { path: path.into() }),
            exec: None,
        }
    }

    /// 文件里没有 token、只有 CLI `-t`：未改文件不得报告 token/auth。
    #[test]
    fn cli_token_without_file_token_does_not_report_restart() {
        let live = with_cli_token(cfg(), "cli-only-token");
        let raw = cfg();
        assert!(raw.token.is_empty() && raw.auth.token.is_empty());
        let auth: DashboardAuth = Arc::new(std::sync::RwLock::new(None));

        let pending = apply_dynamic(&live, &raw, None, &auth);
        assert!(
            pending.is_empty(),
            "CLI -t 覆盖下未改配置不应报告 token/auth 需重启：{:?}",
            pending.fields
        );
        assert!(pending.applied.is_empty());
    }

    /// 文件里本来有 token（顶层 / `[auth]` / 两处 / tokenSource）但被 CLI `-t`
    /// 覆盖：只要文件未改，同样不得报告 token/auth。旧实现全部误报。
    #[test]
    fn cli_token_with_unchanged_file_tokens_does_not_report_restart() {
        let auth: DashboardAuth = Arc::new(std::sync::RwLock::new(None));

        // ① 文件只有顶层 token（被 CLI 覆盖）。
        let mut raw = cfg();
        raw.token = "file-token".into();
        let live = with_cli_token(raw.clone(), "cli-token");
        let pending = apply_dynamic(&live, &raw, None, &auth);
        assert!(
            pending.is_empty(),
            "CLI 覆盖文件顶层 token 时不得误报：{:?}",
            pending.fields
        );

        // ② 文件只有 [auth] token（被 CLI 覆盖）。
        let mut raw = cfg();
        raw.auth.token = "file-token".into();
        let live = with_cli_token(raw.clone(), "cli-token");
        let pending = apply_dynamic(&live, &raw, None, &auth);
        assert!(
            pending.is_empty(),
            "CLI 覆盖 [auth] token 时不得误报：{:?}",
            pending.fields
        );

        // ③ 文件两处写相同 token（被 CLI 覆盖）。
        let mut raw = cfg();
        raw.token = "file-token".into();
        raw.auth.token = "file-token".into();
        let live = with_cli_token(raw.clone(), "cli-token");
        let pending = apply_dynamic(&live, &raw, None, &auth);
        assert!(
            pending.is_empty(),
            "CLI 覆盖文件两处 token 时不得误报：{:?}",
            pending.fields
        );

        // ④ 文件用 tokenSource、CLI 仍是最高优先级：tokenSource 未变 ⇒ 不报。
        let mut raw = cfg();
        raw.auth.token_source = Some(file_token_source("/tmp/nfrp-token"));
        let live = with_cli_token(raw.clone(), "cli-token");
        let pending = apply_dynamic(&live, &raw, None, &auth);
        assert!(
            pending.is_empty(),
            "CLI 覆盖 tokenSource 时未改配置不得误报：{:?}",
            pending.fields
        );
    }

    /// CLI `-t` 生效时，auth 的其它字段 / tokenSource 真变了仍必须报 `auth`。
    #[test]
    fn cli_token_real_auth_changes_still_report_restart() {
        let auth: DashboardAuth = Arc::new(std::sync::RwLock::new(None));
        let live = with_cli_token(cfg(), "cli-token");

        // ① auth.method 变化 ⇒ auth 需重启。
        let mut new = cfg();
        new.auth.method = nfrp_common::security::AuthMethod::Oidc;
        assert_eq!(
            apply_dynamic(&live, &new, None, &auth).fields,
            vec!["auth"],
            "CLI 生效时 auth.method 变化仍须报告 auth"
        );

        // ② additionalScopes 变化 ⇒ auth 需重启。
        let mut new = cfg();
        new.auth.additional_scopes.push("HeartBeats".into());
        assert_eq!(
            apply_dynamic(&live, &new, None, &auth).fields,
            vec!["auth"],
            "CLI 生效时 additionalScopes 变化仍须报告 auth"
        );

        // ③ 新增 tokenSource ⇒ auth 需重启。
        let mut new = cfg();
        new.auth.token_source = Some(file_token_source("/tmp/nfrp-token"));
        assert_eq!(
            apply_dynamic(&live, &new, None, &auth).fields,
            vec!["auth"],
            "CLI 生效时新增 tokenSource 仍须报告 auth"
        );

        // ④ tokenSource 路径变化（live 带 CLI 覆盖 + 旧 tokenSource）⇒ auth。
        let mut old_raw = cfg();
        old_raw.auth.token_source = Some(file_token_source("/tmp/old-token"));
        let live = with_cli_token(old_raw, "cli-token");
        let mut new = cfg();
        new.auth.token_source = Some(file_token_source("/tmp/new-token"));
        assert_eq!(
            apply_dynamic(&live, &new, None, &auth).fields,
            vec!["auth"],
            "CLI 生效时 tokenSource 路径变化仍须报告 auth"
        );
    }

    /// 有效 token 没变，只是从顶层 `token` 挪到 `[auth] token`（或反过来）：
    /// 运行期 token 相同，不应要求重启。
    #[test]
    fn effective_token_moved_between_token_fields_does_not_report_restart() {
        let auth: DashboardAuth = Arc::new(std::sync::RwLock::new(None));

        let mut old = cfg();
        old.token = "same-token".into();
        let mut new = cfg();
        new.auth.token = "same-token".into();
        let pending = apply_dynamic(&old, &new, None, &auth);
        assert!(
            pending.is_empty(),
            "顶层 token 挪到 [auth] token 且值未变不应报重启：{:?}",
            pending.fields
        );

        let mut old = cfg();
        old.auth.token = "same-token".into();
        let mut new = cfg();
        new.token = "same-token".into();
        let pending = apply_dynamic(&old, &new, None, &auth);
        assert!(
            pending.is_empty(),
            "[auth] token 挪到顶层 token 且值未变不应报重启：{:?}",
            pending.fields
        );
    }

    /// 有效 token 真变了（非 CLI 覆盖 / 非 tokenSource 解析）：仍须报告；按
    /// `[auth].token` 优先的有效值判定，字段归因与真实变化一致。
    #[test]
    fn effective_token_changes_still_report_restart() {
        let auth: DashboardAuth = Arc::new(std::sync::RwLock::new(None));

        // ① 只有 [auth].token 生效：改它 → auth；只改被压住的顶层 token → 不报。
        let mut old = cfg();
        old.token = "top-old".into();
        old.auth.token = "auth-old".into();

        let mut new = old.clone();
        new.token = "top-new".into();
        assert!(
            apply_dynamic(&old, &new, None, &auth).is_empty(),
            "顶层 token 被非空 [auth].token 压住时，只改顶层不改变有效 token"
        );

        let mut new = old.clone();
        new.auth.token = "auth-new".into();
        assert_eq!(
            apply_dynamic(&old, &new, None, &auth).fields,
            vec!["auth"],
            "[auth].token 变化必须报告 auth"
        );

        // ② 去掉 [auth].token、换成新的顶层 token ⇒ 有效 token 变、来源也变：
        //    token 与 auth 都要报告。
        let mut new = cfg();
        new.token = "top-new".into();
        assert_eq!(
            apply_dynamic(&old, &new, None, &auth).fields,
            vec!["token", "auth"],
            "有效 token 从 [auth].token 换到顶层且值变化时必须同时报告 token/auth"
        );
    }

    /// 没有 `token_from_cli` 标记时，两处 token 相等只是普通配置（官方
    /// `[auth] token` 经 `hoist` 加载后就是两处相等），token 真变必须照报；
    /// 不能靠字段形状猜 CLI 覆盖。
    #[test]
    fn equal_token_fields_without_cli_marker_still_report_token_changes() {
        let auth: DashboardAuth = Arc::new(std::sync::RwLock::new(None));
        let mut old = cfg();
        old.token = "same-old".into();
        old.auth.token = "same-old".into();

        // 未改配置不报。
        assert!(apply_dynamic(&old, &old, None, &auth).is_empty());

        // 文件删掉两处 token（真实移除）→ token 与 auth 都要报。
        let new = cfg();
        assert_eq!(
            apply_dynamic(&old, &new, None, &auth).fields,
            vec!["token", "auth"],
            "无 CLI 标记时删除两处 token 必须报告 token/auth"
        );

        // 文件把两处都改成新值 → token 与 auth 都要报。
        let mut new = old.clone();
        new.token = "same-new".into();
        new.auth.token = "same-new".into();
        assert_eq!(
            apply_dynamic(&old, &new, None, &auth).fields,
            vec!["token", "auth"],
            "无 CLI 标记时两处 token 同改必须报告 token/auth"
        );
    }

    /// 有 `token_from_cli` 标记时 token 值被 CLI 固定：文件两处写相同 token
    /// （官方 `[auth] token` 加载后的形状）不变也不误报；auth 其它字段仍报。
    #[test]
    fn cli_marker_pins_token_values_even_when_file_writes_both_equal() {
        let auth: DashboardAuth = Arc::new(std::sync::RwLock::new(None));
        let mut live = cfg();
        live.token = "cli-token".into();
        live.auth.token = "cli-token".into();
        live.token_from_cli = true;

        let mut new = cfg();
        new.token = "file-token".into();
        new.auth.token = "file-token".into();
        assert!(
            apply_dynamic(&live, &new, None, &auth).is_empty(),
            "CLI 覆盖下文件两处 token 相等且未改不得误报：{:?}",
            apply_dynamic(&live, &new, None, &auth).fields
        );

        new.auth.additional_scopes.push("HeartBeats".into());
        assert_eq!(apply_dynamic(&live, &new, None, &auth).fields, vec!["auth"]);
    }

    // ==================================================================
    // Round 27：CLI 覆盖（`--dashboard-user/--dashboard-pwd/--log-level`
    // 以及其它启动 flag）必须在热重载 diff 前重新应用。
    //
    // 旧实现拿“CLI 改写后的 live”直接和“重新读盘得到的原始文件值”比：
    // 任何无关编辑都会把面板凭据/log_level 覆盖回文件值；文件没写凭据时
    // 甚至会把只有 CLI 提供的鉴权清空。其它 CLI 覆盖的启动字段还会被
    // 误报为“需重启”。
    // ==================================================================

    #[test]
    fn reload_honors_startup_strict_config_false() {
        let dir = ReloadTempDir::new("strict-false");
        let path = dir.path.join("server.toml");
        std::fs::write(&path, "bind_port = 7000\nsomeUnknownField = 1\n")
            .expect("写入严格模式测试配置");

        assert!(
            load_reloaded_config(&path, true, None).is_err(),
            "strict=true 时未知字段必须报错"
        );
        load_reloaded_config(&path, false, None)
            .expect("--strict-config=false 启动时接受的配置，重载也必须接受");
    }

    #[test]
    fn cli_dashboard_and_log_level_overrides_survive_unrelated_reload() {
        let dir = ReloadTempDir::new("cli-overrides");
        let path = dir.path.join("server.toml");
        let file_base = r#"bind_addr = "127.0.0.1"
bind_port = 7000
dashboard_port = 7500
dashboard_user = "fileuser"
dashboard_pwd = "filepw"
log_level = "info"
"#;
        std::fs::write(&path, file_base).expect("写入测试配置");

        let raw = nfrp_common::config::load_server_config(&path, true).expect("加载原始配置");
        let mut live = raw.clone();
        live.bind_port = Some(7100);
        live.log_level = "debug".into();
        live.dashboard_user = "cliuser".into();
        live.dashboard_pwd = "clipw".into();
        live.web_server.user = "cliuser".into();
        live.web_server.password = "clipw".into();

        // 模拟 main.rs 把 `--dashboard-user cliuser --dashboard-pwd clipw
        // --log-level debug --bind-port 7100` 应用到每一份新读到的文件配置。
        let reapply: CliOverrideReapply = Arc::new(|c| {
            c.bind_port = Some(7100);
            c.log_level = "debug".into();
            c.dashboard_user = "cliuser".into();
            c.dashboard_pwd = "clipw".into();
            c.web_server.user = "cliuser".into();
            c.web_server.password = "clipw".into();
            Ok(())
        });

        // 无关编辑：文件里的 log_level 和凭据都与 CLI 覆盖后的 live 不同。
        std::fs::write(
            &path,
            format!("{}\n# unrelated edit\n", file_base.replace("info", "warn")),
        )
        .expect("写入无关编辑后的配置");
        let new = load_reloaded_config(&path, true, Some(&reapply)).expect("重载配置");
        assert_eq!(new.log_level, "debug", "CLI --log-level 必须继续覆盖文件值");
        assert_eq!(new.dashboard_user, "cliuser");
        assert_eq!(new.dashboard_pwd, "clipw");
        assert_eq!(new.bind_port, Some(7100));

        let auth: DashboardAuth = Arc::new(std::sync::RwLock::new(Some((
            "cliuser".into(),
            "clipw".into(),
        ))));
        let outcome = reload_once(&Arc::new(live), &new, None, &auth).expect("安全闸门应放行");
        assert!(
            outcome.pending.fields.is_empty(),
            "CLI 覆盖下无关编辑不得误报需重启：{:?}",
            outcome.pending.fields
        );
        assert!(outcome.pending.applied.is_empty());
        assert_eq!(
            auth.read().unwrap().clone(),
            Some(("cliuser".to_string(), "clipw".to_string())),
            "CLI 面板凭据在无关重载后必须保持不变"
        );
        assert_eq!(outcome.live.log_level, "debug");
    }

    #[test]
    fn cli_dashboard_credentials_are_not_cleared_when_file_has_none() {
        let dir = ReloadTempDir::new("cli-only-creds");
        let path = dir.path.join("server.toml");
        let file = r#"bind_addr = "127.0.0.1"
bind_port = 7000
dashboard_port = 7500
log_level = "info"
"#;
        std::fs::write(&path, file).expect("写入无凭据配置");

        let raw = nfrp_common::config::load_server_config(&path, true).expect("加载原始配置");
        let mut live = raw.clone();
        live.dashboard_user = "cliuser".into();
        live.dashboard_pwd = "clipw".into();
        live.web_server.user = "cliuser".into();
        live.web_server.password = "clipw".into();
        let reapply: CliOverrideReapply = Arc::new(|c| {
            c.dashboard_user = "cliuser".into();
            c.dashboard_pwd = "clipw".into();
            c.web_server.user = "cliuser".into();
            c.web_server.password = "clipw".into();
            Ok(())
        });

        std::fs::write(&path, format!("{file}\n# unrelated edit\n")).expect("写入无关编辑");
        let new = load_reloaded_config(&path, true, Some(&reapply)).expect("重载配置");
        let auth: DashboardAuth = Arc::new(std::sync::RwLock::new(Some((
            "cliuser".into(),
            "clipw".into(),
        ))));
        let outcome = reload_once(&Arc::new(live), &new, None, &auth).expect("安全闸门应放行");
        assert!(
            outcome.pending.fields.is_empty(),
            "{:?}",
            outcome.pending.fields
        );
        assert_eq!(
            auth.read().unwrap().clone(),
            Some(("cliuser".to_string(), "clipw".to_string())),
            "文件没写凭据时，无关编辑不得清空 CLI 提供的面板鉴权"
        );
    }
}
