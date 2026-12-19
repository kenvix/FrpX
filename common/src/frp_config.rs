//! 原版 frp（Go 版）TOML 配置兼容层。
//!
//! # 为什么需要
//!
//! NFrp 的目标之一是**能直接顶替原版 frpc / frps**：机器上原来跑的是
//! `frpc -c frpc.toml`，换成 NFrp 之后最好连配置都不用改。但两边的字段名
//! 并不一样：
//!
//! | 语义 | 原版 frp | nfrp |
//! |---|---|---|
//! | 服务端地址 | `serverAddr` / `serverPort` | `server_addr` / `server_port` |
//! | 内网服务 | `localIP` + `localPort`（两段） | `local_addr = "ip:port"`（合并） |
//! | 公网端口 | `remotePort` | `remote_port` |
//! | 认证令牌 | `auth.token`（老写法 `[common] token`） | `token` |
//! | 附加信息 | `[metadatas]`（顶层） / `[proxies.metadatas]`（代理级） | `metas` |
//! | 带宽限流 | `[proxies.transport] bandwidthLimit` | `bandwidth_limit` |
//! | 负载均衡 | `[proxies.loadBalancer] group` | `group` |
//! | 健康检查 | `[proxies.healthCheck] type/path/...` | `health_check_type/...` |
//!
//! 照抄一份 frp 配置过来，NFrp 会在**解析阶段**直接退出，而且报错看不出
//! 「其实是字段名不一样」：
//!
//! ```text
//! Error: 读取配置 frpc.toml 失败
//! Caused by: toml error: TOML parse error at line 8, column 1
//!   8 | [[proxies]]
//!     | ^^^^^^^^^^^
//!   missing field `local_addr`
//! ```
//!
//! 真实现场：NetTool 的「LoliaFRP 本地开启」会把 Lolia 平台（`api.lolia.link`）
//! 下发的 `config` 原样写盘、再拉起 frpc。平台给的就是标准 frp 写法，所以换成
//! NFrp 的 frpc 必然报上面这个错（原版 frpc 则一切正常）。
//!
//! # 做法
//!
//! 解析拆成两步：先把文本读成 [`toml::Value`] 这棵「值树」，把 frp 风格的键
//! **搬到** NFrp 的键名上，再转成结构体。
//!
//! 唯一的原则是 **只补不覆盖**：目标键已经存在（说明写的是 NFrp 原生写法）
//! 就保留原值。于是两种写法可以在同一份文件里混用，NFrp 自己的配置语义
//! 完全不受影响。

use toml::Value;

use crate::error::{Error, Result};

/// 键名搬家表：`(frp 的键, NFrp 的键)`。
type Renames = &'static [(&'static str, &'static str)];

/// 配置 schema 里出现过的全部字段 / 表名（规范拼写）。
///
/// 官方 frp 走 TOML → JSON → Go `encoding/json`，字段匹配用 `strings.EqualFold`
/// （纯 ASCII 大小写折叠）；所以 `[[Proxies]]`、`Name`、`UDPPacketSize` 这些
/// 与文档大小写不同的写法官方都照单全收。NFrp 的 serde 只认精确拼写，strict
/// 解码下线之后这些合法写法反而会报 `unknown field`。
///
/// 这里把官方 v0.72.1 schema 与 NFrp 自己扩展字段的**规范拼写**都收进来；
/// normalize 之前先把已知键折回规范大小写。折叠只按整词大小写匹配，**不折叠
/// 下划线/驼峰**（与 Go 一致：`subDomainHost` 不等于 `subdomainHost` 之外的
/// 写法）；不在表里的键原样保留，仍由 strict 解码报未知字段。
///
/// 命名冲突按「先出现的为准」：`assetsDir`（官方/NFrp 线上名）在前，
/// 后面 `AssetsDir` / `ASSETSDIR` 等 serde 别名只是额外的可
/// 识别写法。
const KNOWN_CONFIG_KEYS: &str = "\
acl additionalEndpointParams additionalScopes additional_scopes addr address allow
allowInsecureIssuer allowManage allowPorts allowUsers allowVisitors allow_insecure_dashboard
allow_insecure_no_auth allow_insecure_remote allow_ports allow_proxy_types allow_users
annotations args assetsDir assets_dir audience audit auth authorizedKeysFile autoAssign
autoGenPrivateKeyPath auto_gen_private_key_path bandwidthLimit bandwidthLimitMode
bandwidth_limit bandwidth_limit_mode batch_work_conn bindAddr bindPort bind_addr bind_port
burst certFile clientID clientSecret client_id command connectServerLocalIP
connect_server_local_ip control_port crtPath custom404Page customDomains custom_404_page
custom_domains dashboard_port dashboard_pwd dashboard_user defaultRole default_role deny denyUnknown
destinationIP detailedErrorsToClient detailed_errors_to_client dialServerKeepalive
dialServerTimeout dial_server_keepalive dial_server_timeout disableAssistedAddrs
disableCustomTLSFirstByte disablePrintColor disable_print_color dnsServer dns_server dst enable
enableHTTP2 enablePrometheus enabled env exec fallbackTimeoutMs fallbackTo fallback_to
featureGates features file force gateway group groupKey group_key header_len healthCheck
health_check_http_headers health_check_interval_s health_check_max_failed
health_check_timeout_s health_check_type health_check_url heartbeatInterval heartbeatTimeout
heartbeat_interval heartbeat_timeout host hostHeaderRewrite host_header_rewrite hot_reload
httpHeaders httpPassword httpPlugins httpUser httpSys http_sys httpUpgrade http_upgrade http_pwd http_user
httpUrlPrefixes http_url_prefixes httpsUrlPrefixes https_url_prefixes identity_ttl includes
insecureSkipVerify intervalSeconds issuer kcpBindPort kcp_bind_port kcp_max_sessions
keepTunnelOpen keepalivePeriod keyFile keyPath knock knock_secret lb_policy level limits
loadBalancer localAddr localIP localPath localPort local_addr locations log log_level log_to
loginFailExit login_fail_exit maxDays maxEntries maxFailed maxFileMB maxIdleTimeout
maxIncomingStreams maxPoolCount maxPortsPerClient maxProxies maxRetriesAnHour max_clients
 max_clock_skew_secs maxClockSkewSecs max_conns_per_client max_days max_pending_per_client max_pool_count
max_ports_per_client max_proxies_per_client max_total_conns metadatas metas method
metricsServer minRetryInterval mtu multiplexer name natHoleStunServer natTraversal
natholeAnalysisDataReserveHours nathole_analysis_data_reserve_hours network nlink oidc ops
p2p_enable p2p_port password path plugin plugin_crt_path plugin_host_header_rewrite
plugin_key_path plugin_local_addr plugin_local_path plugin_passwd plugin_request_headers
plugin_strip_prefix plugin_user poolCount pool_count port portRange pprofEnable pprof_enable
privateKeyFile private_caps protocol proxies proxy proxyBindAddr proxyProtocolVersion proxyURL
 proxy_bind_addr proxy_protocol_version proxy_url quic quicBindPort quic_addr quic_bind_port
 quic_keepalive_period quic_listen quic_max_idle_timeout quic_max_incoming_streams quic_migrate
 rate reconnect_interval remotePort remote_port requestHeaders
responseHeaders resume resume_ttl roles routeByHTTPUser route_by_http_user scope secret
secretKey secret_key serverAddr serverName serverPort serverUser server_addr server_name
server_port server_user server_work_port set skipExpiryCheck skipIssuerCheck src
sshTunnelGateway start store stripPrefix subDomainHost subdomain subdomain_host subnet
tcpKeepalive tcpMux tcpMuxKeepaliveInterval tcp_keepalive tcp_mux tcp_mux_keepalive_interval
tcpmuxHTTPConnectPort tcpmuxPassthrough tcpmux_http_connect_port tcpmux_passthrough
timeoutSeconds tls tlsVerify tls_custom_first_byte tls_enable tls_force tls_server_name to
token tokenEndpointURL tokenSource token_source transport transport_protocol trustedCaFile type
udpPacketSize udp_packet_size unixPath useCompression useEncryption useSystemCa user
userConnTimeout user_conn_timeout username users value verifyServerCert version vhostHTTPPort
vhostHTTPSPort vhostHTTPTimeout vhost_http_port vhost_http_timeout vhost_https_port virtualNet
visitors vnet vnet_port webServer websocket websocketEnable window wireProtocol
work_conn_idle_timeout work_port xtcp_policy xtcp_port_predict xtcp_predict_window
xtcp_transport single end p2pPort p2pEnable IncludeConfigFiles authorized_keys_file cert_file
enable_prometheus fallback_timeout_ms http_plugins include key_file metrics_server
nat_hole_stun_server private_key_file sk ssh_tunnel_gateway tlsEnable tls_verify
trusted_ca_file use_compression use_encryption use_system_ca";

/// 规范键名（大小写不敏感匹配），没收录则返回 `None`。
fn canonical_config_key(key: &str) -> Option<&'static str> {
    KNOWN_CONFIG_KEYS
        .split_ascii_whitespace()
        .find(|known| known.eq_ignore_ascii_case(key))
}

/// 这些字段的值是**用户自定义 map**（`[metadatas]` / `[proxies.annotations]` /
/// `requestHeaders.set` / `featureGates` …），键本身就是数据，不能折叠大小写。
fn is_free_form_map_key(key: &str) -> bool {
    matches!(
        key.to_ascii_lowercase().as_str(),
        "metas"
            | "metadatas"
            | "annotations"
            | "additionalendpointparams"
            | "additional_endpoint_params"
            | "set"
            | "plugin_request_headers"
            | "featuregates"
            | "feature_gates"
    )
}

/// 把整棵配置树里**已知的**键 / 表名统一成规范大小写（原地修改）。
///
/// 仅做 ASCII 大小写折叠；未知键保持原样，后续 strict 解码仍会点名拒绝。
/// 用户 map 的表项保持原样（见 [`is_free_form_map_key`]）。
fn canonicalize_config_keys(value: &mut Value) {
    match value {
        Value::Table(table) => {
            let old = std::mem::take(table);
            for (key, mut val) in old {
                let new_key = canonical_config_key(&key)
                    .map(str::to_string)
                    .unwrap_or(key);
                if !is_free_form_map_key(&new_key) {
                    canonicalize_config_keys(&mut val);
                }
                table.insert(new_key, val);
            }
        }
        Value::Array(items) => {
            for item in items {
                canonicalize_config_keys(item);
            }
        }
        _ => {}
    }
}

/// 官方 `APIMetadata.version`：官方的 `ClientConfig` / `ServerConfig` 都内嵌了
/// 它（`json:"version"`），但 NFrp 的配置结构没有这个纯元数据字段。校验类型后
/// 接受并忽略，保证官方配置里写了 `version` 不会被 strict 误杀。
fn take_version(t: &mut toml::Table, kind: &str) -> Result<()> {
    let Some(actual) = find_key_ci(t, "version") else {
        return Ok(());
    };
    let Some(value) = t.remove(&actual) else {
        return Ok(());
    };
    if !value.is_str() {
        return Err(invalid_field_type(kind, "version"));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 基础操作
// ---------------------------------------------------------------------------

/// 在表里按 frp 的键名找出**实际存在的那个键**，匹配时折叠 ASCII 大小写。
///
/// 为什么必须折叠：官方 frp 读配置走的是 `toml → json → json.Unmarshal`，而 Go 的
/// `encoding/json` 匹配字段名用的是 `strings.EqualFold`（**大小写不敏感**）。所以官方
/// frps 对 `subDomainHost` / `subdomainHost` / `SubDomainHost` 一视同仁 ——
/// `frps_full_example.toml` 里写的正是 `subDomainHost`（大写 D）。
///
/// NFrp 早期只做精确匹配，于是**官方文档里的那种拼写被当成未知键静默丢掉**：
/// 真机对拍表现为客户端报「代理注册失败：客户端用了 subdomain，但服务端未配置
/// subdomain_host」（见 tmp/interop_subdomain.py）。这里对齐 Go 的行为。
///
/// 只折叠大小写，**不折叠下划线**：官方同样不把 `subdomain_host` 当成
/// `subDomainHost`（Go 的 EqualFold 不忽略 `_`）。snake_case 是 NFrp 自己额外
/// 容忍的写法，由 serde 的原生字段直接接住。
fn find_key_ci(t: &toml::Table, name: &str) -> Option<String> {
    // 精确匹配优先，保证"NFrp 原生写法优先"的语义稳定、不引入歧义
    if t.contains_key(name) {
        return Some(name.to_string());
    }
    t.keys()
        .find(|k| k.as_str().eq_ignore_ascii_case(name))
        .cloned()
}

/// 把 `from` 的值搬到 `to`。
///
/// 目标已存在时**保留目标值**（NFrp 原生写法优先），并丢弃来源键 ——
/// 否则两套写法同时出现会让 serde 撞上 "duplicate field"。
fn rename(t: &mut toml::Table, from: &str, to: &str) {
    // 即使 `from == to` 也要继续：官方 Go 的 JSON/TOML 解析对键名大小写
    // 不敏感，`PprofEnable` 与 `pprofEnable` 等价。早退会让这种写法被
    // serde 静默忽略（字段还在，值却是默认值）。
    let Some(actual) = find_key_ci(t, from) else {
        return;
    };
    // 实际键名已经就是目标（只是大小写不同），不用搬
    if actual == to {
        return;
    }
    if t.contains_key(to) {
        t.remove(&actual);
        return;
    }
    if let Some(v) = t.remove(&actual) {
        t.insert(to.to_string(), v);
    }
}

/// 批量搬家。
fn rename_all(t: &mut toml::Table, pairs: Renames) {
    for (from, to) in pairs {
        rename(t, from, to);
    }
}

/// 沿 `path` 逐段下钻取一张子表。
///
/// 路径段同样按 [`find_key_ci`] 折叠大小写：官方 `[transport.tls]` 写
/// `[Transport.TLS]` 也能被 Go 认下来。
fn sub_table_at<'a>(t: &'a toml::Table, path: &[&str]) -> Option<&'a toml::Table> {
    let first = find_key_ci(t, path.first()?)?;
    let mut node = t.get(&first)?;
    for seg in &path[1..] {
        let sub = node.as_table()?;
        let key = find_key_ci(sub, seg)?;
        node = sub.get(&key)?;
    }
    node.as_table()
}

/// 沿 `path` 找到一张子表，把其中 `pairs` 列出的键搬到 `t` 上（不覆盖已有键）。
///
/// 用于 `[proxies.transport]` / `[proxies.healthCheck]` 这类"frp 分子表、
/// NFrp 平铺字段"的差异。任一路径段不存在或不是表则什么都不做。
fn hoist(t: &mut toml::Table, path: &[&str], pairs: Renames) {
    // 先把值 clone 出来，块结束后对 t 的可变借用才不会被读取时的借用挡住
    let picked: Vec<(&'static str, Value)> = match sub_table_at(t, path) {
        Some(sub) => pairs
            .iter()
            .filter_map(|(from, to)| {
                let k = find_key_ci(sub, from)?;
                sub.get(&k).map(|v| (*to, v.clone()))
            })
            .collect(),
        None => return,
    };
    for (to, v) in picked {
        if !t.contains_key(to) {
            t.insert(to.to_string(), v);
        }
    }
}

// ---------------------------------------------------------------------------
// 严格校验辅助：搬走已知键、拒绝未知键
// ---------------------------------------------------------------------------
//
// 为什么需要这一整组函数：官方 frp 解码配置时默认 strict（未知字段直接报错），
// 而 NFrp 的各类结构体原先大多没开 `deny_unknown_fields`；更麻烦的是官方配置
// 里有一批字段是「已知但暂未实现」或「已经搬到平铺字段、原表仍留在树里」的。
// 直接给结构体加 `deny_unknown_fields` 会把官方完整示例里的合法字段全部误杀。
//
// 做法：normalize 阶段把**官方已知的**字段全部搬走 / 显式校验并丢弃，剩余
// 留在树里的未知键交给 `deny_unknown_fields` 或显式报错。这样：
// * `localPorrt` / `useEncyption` / `loclAddr` 这类拼写错误会带着路径报错；
// * `proxies[*].natTraversal.disableAssistedAddrs`、visitor 的 `keepTunnelOpen`
//   等官方支持但 NFrp 没实现的字段仍被接受（与官方配置兼容，不误杀）。

fn invalid_field_type(kind: &str, path: &str) -> Error {
    Error::Protocol(format!("invalid {kind} config: `{path}` has invalid type"))
}

fn unknown_field(kind: &str, path: &str, key: &str) -> Error {
    Error::Protocol(format!(
        "invalid {kind} config: unknown field `{path}.{key}`"
    ))
}

/// 按类型判定的 strict unknown field（与 [`validate_proxy_fields_by_type`]
/// 的报错口径一致，供 normalize 阶段已提前搬走的字段使用）。
fn unknown_typed_field(kind: &str, index: usize, ty: &str, official: &str) -> Error {
    Error::Protocol(format!(
        "invalid client config: {kind}[{index}] (type {ty}): unknown field `{official}`"
    ))
}

/// 把 `name` 子表（大小写不敏感）从 `t` 里摘出来。
///
/// 不存在返回 `Ok(None)`；存在但不是表则明确报错（官方 strict 解码也会因
/// 类型不匹配失败）。
fn take_table_ci(
    t: &mut toml::Table,
    name: &str,
    kind: &str,
    display: &str,
) -> Result<Option<toml::Table>> {
    let Some(actual) = find_key_ci(t, name) else {
        return Ok(None);
    };
    match t.remove(&actual) {
        Some(Value::Table(sub)) => Ok(Some(sub)),
        Some(_) => Err(Error::Protocol(format!(
            "invalid {kind} config: `{display}` must be a table"
        ))),
        None => Ok(None),
    }
}

/// 从 `sub` 里把 `pairs` 列出的键搬到 `t` 上并**删除来源键**（不覆盖已有目标）。
///
/// 与旧 [`hoist`] 的差别：旧实现只 clone 不删除，已知键会以「ignored field」
/// 形式留在 `transport` / `proxies.transport` 表里，strict 就分不清它们和
/// 拼错的键。这里搬完即删，剩下的才是真正未知的字段。
fn hoist_from_table(t: &mut toml::Table, sub: &mut toml::Table, pairs: Renames) {
    for (from, to) in pairs {
        let Some(actual) = find_key_ci(sub, from) else {
            continue;
        };
        let Some(value) = sub.remove(&actual) else {
            continue;
        };
        if !t.contains_key(*to) {
            t.insert((*to).to_string(), value);
        }
    }
}

/// 子表搬完已知键后，只允许 `allowed` 里的键（大小写不敏感）残留。
///
/// `allowed` 用于「同一字段出现多个大小写变体」这种极少数情况：第一个已被
/// [`hoist_from_table`] 搬走，剩下的同义重复键静默丢弃（官方 JSON 解码也是
/// 大小写不敏感、后者覆盖前者）。
fn reject_leftover(table: &toml::Table, allowed: &[&str], kind: &str, path: &str) -> Result<()> {
    // 官方 `--strict-config=false`：已知子表里拼错/未知的字段一律忽略。
    if !crate::config::strict_config_enabled() {
        return Ok(());
    }
    for key in table.keys() {
        if !allowed.iter().any(|a| a.eq_ignore_ascii_case(key)) {
            return Err(unknown_field(kind, path, key));
        }
    }
    Ok(())
}

/// 处理 `[log]`：把官方四个字段 hoist 到平铺字段，然后校验未知键并删表。
fn normalize_log_table(t: &mut toml::Table, kind: &str) -> Result<()> {
    let Some(mut log) = take_table_ci(t, "log", kind, "log")? else {
        return Ok(());
    };
    hoist_from_table(
        t,
        &mut log,
        &[
            ("level", "log_level"),
            ("to", "log_to"),
            ("maxDays", "max_days"),
            ("disablePrintColor", "disable_print_color"),
        ],
    );
    reject_leftover(
        &log,
        &["level", "to", "maxDays", "disablePrintColor"],
        kind,
        "log",
    )
}

/// 官方 `transport.quic.*`（`keepalivePeriod` / `maxIdleTimeout` /
/// `maxIncomingStreams`）搬到顶层 `quic_*` 字段，交给运行时真正设置
/// quinn 的 `TransportConfig`（而不是只接受字段后丢弃）。
fn hoist_quic_table(
    t: &mut toml::Table,
    quic: &mut toml::Table,
    kind: &str,
    path: &str,
) -> Result<()> {
    hoist_from_table(
        t,
        quic,
        &[
            ("keepalivePeriod", "quic_keepalive_period"),
            ("maxIdleTimeout", "quic_max_idle_timeout"),
            ("maxIncomingStreams", "quic_max_incoming_streams"),
        ],
    );
    reject_leftover(
        quic,
        &["keepalivePeriod", "maxIdleTimeout", "maxIncomingStreams"],
        kind,
        path,
    )
}

/// `transport.tls.disableCustomTLSFirstByte`：官方说「禁用自定义首字节」，
/// NFrp 的 `tls_custom_first_byte` 语义相反，需要取反。
fn hoist_disable_custom_first_byte(
    t: &mut toml::Table,
    tls: &mut toml::Table,
    kind: &str,
    path: &str,
) -> Result<()> {
    let Some(actual) = find_key_ci(tls, "disableCustomTLSFirstByte") else {
        return Ok(());
    };
    let Some(value) = tls.remove(&actual) else {
        return Ok(());
    };
    let inverted = match value {
        Value::Boolean(b) => Value::Boolean(!b),
        Value::String(s) => Value::String(s),
        _other => return Err(invalid_field_type(kind, path)),
    };
    if !t.contains_key("tls_custom_first_byte") {
        t.insert("tls_custom_first_byte".to_string(), inverted);
    }
    Ok(())
}

/// NFRP 扩展的 `[transport.websocket]`（`host` / `path` / `enable`）。
///
/// 把它搬成顶层 `websocket` / `websocketEnable`：`ClientConfig` 里的字段本来
/// 就写着 `[transport.websocket]`，但此前 normalize 没做映射，`host`/`path`
/// 与 `enable` 都被静默忽略。现在统一在 normalize 处理（服务端同样接受）。
fn hoist_websocket_table(
    t: &mut toml::Table,
    tr: &mut toml::Table,
    kind: &str,
    server: bool,
) -> Result<()> {
    let path = "transport.websocket";
    let Some(mut ws) = take_table_ci(tr, "websocket", kind, path)? else {
        return Ok(());
    };
    if let Some(actual) = find_key_ci(&ws, "enable") {
        let Some(value) = ws.remove(&actual) else {
            return Ok(());
        };
        let Some(enabled) = value.as_bool() else {
            return Err(invalid_field_type(kind, &format!("{path}.enable")));
        };
        if !server && !t.contains_key("websocketEnable") && !t.contains_key("websocket_enable") {
            t.insert("websocketEnable".to_string(), Value::Boolean(enabled));
        }
    }
    reject_leftover(&ws, &["host", "path", "enable"], kind, path)?;
    rename(&mut ws, "host", "host");
    rename(&mut ws, "path", "path");
    if !ws.is_empty() && !t.contains_key("websocket") {
        t.insert("websocket".to_string(), Value::Table(ws));
    }
    Ok(())
}

/// NFRP 扩展的 `[transport.httpUpgrade]`（`host` / `path` / `upgrade`）。
///
/// 表名同时接受 camelCase `httpUpgrade` 与 snake_case `http_upgrade`；
/// 搬成顶层 `http_upgrade`（serde 字段同名的 snake_case 形式）。
fn hoist_http_upgrade_table(t: &mut toml::Table, tr: &mut toml::Table, kind: &str) -> Result<()> {
    let path = "transport.httpUpgrade";
    let mut hu = match take_table_ci(tr, "httpUpgrade", kind, path)? {
        Some(table) => table,
        None => match take_table_ci(tr, "http_upgrade", kind, "transport.http_upgrade")? {
            Some(table) => table,
            None => return Ok(()),
        },
    };
    reject_leftover(&hu, &["host", "path", "upgrade"], kind, path)?;
    rename(&mut hu, "host", "host");
    rename(&mut hu, "path", "path");
    rename(&mut hu, "upgrade", "upgrade");
    let top_exists =
        find_key_ci(t, "httpUpgrade").is_some() || find_key_ci(t, "http_upgrade").is_some();
    if !hu.is_empty() && !top_exists {
        t.insert("http_upgrade".to_string(), Value::Table(hu));
    }
    Ok(())
}

/// 官方 `transport.quic.*` + NFRP 的 `transport.websocket.*` 与
/// `transport.httpUpgrade.*`。都接受官方/项目已知字段，未知字段照样拒绝。
fn check_transport_extras(
    t: &mut toml::Table,
    tr: &mut toml::Table,
    kind: &str,
    server: bool,
) -> Result<()> {
    if let Some(mut quic) = take_table_ci(tr, "quic", kind, "transport.quic")? {
        hoist_quic_table(t, &mut quic, kind, "transport.quic")?;
    }
    hoist_websocket_table(t, tr, kind, server)?;
    hoist_http_upgrade_table(t, tr, kind)
}

fn normalize_client_transport(t: &mut toml::Table) -> Result<()> {
    let Some(mut tr) = take_table_ci(t, "transport", "client", "transport")? else {
        return Ok(());
    };
    hoist_from_table(
        t,
        &mut tr,
        &[
            ("poolCount", "pool_count"),
            ("tcpMux", "tcp_mux"),
            ("protocol", "transport_protocol"),
            ("wireProtocol", "protocol"),
            ("heartbeatInterval", "heartbeat_interval"),
            ("heartbeatTimeout", "heartbeat_timeout"),
            ("dialServerTimeout", "dial_server_timeout"),
            ("connectServerLocalIP", "connect_server_local_ip"),
            ("dialServerKeepalive", "dial_server_keepalive"),
            ("tcpMuxKeepaliveInterval", "tcp_mux_keepalive_interval"),
            ("useEncryption", "useEncryption"),
            ("useCompression", "useCompression"),
            ("proxyURL", "proxyURL"),
            ("dnsServer", "dnsServer"),
            ("natHoleStunServer", "natHoleStunServer"),
        ],
    );
    if let Some(mut tls) = take_table_ci(&mut tr, "tls", "client", "transport.tls")? {
        hoist_from_table(
            t,
            &mut tls,
            &[
                ("enable", "tls_enable"),
                ("serverName", "tls_server_name"),
                ("trustedCaFile", "trustedCaFile"),
                ("certFile", "certFile"),
                ("keyFile", "keyFile"),
                ("useSystemCa", "useSystemCa"),
            ],
        );
        hoist_disable_custom_first_byte(
            t,
            &mut tls,
            "client",
            "transport.tls.disableCustomTLSFirstByte",
        )?;
        reject_leftover(
            &tls,
            &[
                "enable",
                "disableCustomTLSFirstByte",
                "serverName",
                "trustedCaFile",
                "certFile",
                "keyFile",
                "useSystemCa",
            ],
            "client",
            "transport.tls",
        )?;
    }
    check_transport_extras(t, &mut tr, "client", false)?;
    reject_leftover(
        &tr,
        &[
            "poolCount",
            "tcpMux",
            "protocol",
            "wireProtocol",
            "heartbeatInterval",
            "heartbeatTimeout",
            "dialServerTimeout",
            "connectServerLocalIP",
            "dialServerKeepalive",
            "tcpMuxKeepaliveInterval",
            "useEncryption",
            "useCompression",
            "proxyURL",
            "dnsServer",
            "natHoleStunServer",
        ],
        "client",
        "transport",
    )
}

fn normalize_server_transport(t: &mut toml::Table) -> Result<()> {
    let Some(mut tr) = take_table_ci(t, "transport", "server", "transport")? else {
        return Ok(());
    };
    hoist_from_table(
        t,
        &mut tr,
        &[
            ("tcpMux", "tcp_mux"),
            ("protocol", "transport_protocol"),
            ("wireProtocol", "protocol"),
            ("heartbeatTimeout", "heartbeat_timeout"),
            ("maxPoolCount", "max_pool_count"),
            ("tcpMuxKeepaliveInterval", "tcp_mux_keepalive_interval"),
            ("tcpKeepalive", "tcp_keepalive"),
        ],
    );
    if let Some(mut tls) = take_table_ci(&mut tr, "tls", "server", "transport.tls")? {
        hoist_from_table(
            t,
            &mut tls,
            &[
                ("force", "tls_force"),
                ("certFile", "certFile"),
                ("keyFile", "keyFile"),
                ("trustedCaFile", "trustedCaFile"),
                ("useSystemCa", "useSystemCa"),
            ],
        );
        // 官方 `TLSServerConfig` 内嵌共享 TLSConfig，`serverName` 合法但服务端
        // 监听不用它（与旧行为一致：接受并忽略）。
        reject_leftover(
            &tls,
            &[
                "force",
                "serverName",
                "trustedCaFile",
                "certFile",
                "keyFile",
                "useSystemCa",
            ],
            "server",
            "transport.tls",
        )?;
    }
    check_transport_extras(t, &mut tr, "server", true)?;
    reject_leftover(
        &tr,
        &[
            "tcpMux",
            "protocol",
            "wireProtocol",
            "heartbeatTimeout",
            "maxPoolCount",
            "tcpMuxKeepaliveInterval",
            "tcpKeepalive",
        ],
        "server",
        "transport",
    )
}

/// Go 的 JSON 解码对字段名大小写不敏感；serde 的大小写重命名只认精确拼写。
/// 对官方新增的 `metricsServer` 与已有 `webServer` 统一做大小写折叠，并把
/// 其内层字段搬到规范大小写（包括共享的 tls 子表）。
fn normalize_named_table_ci(
    root: &mut toml::Table,
    section: &str,
    fields: Renames,
    tls_fields: Renames,
) {
    rename(root, section, section);
    let Some(Value::Table(sub)) = root.get_mut(section) else {
        return;
    };
    rename_all(sub, fields);
    rename(sub, "tls", "tls");
    if let Some(Value::Table(tls)) = sub.get_mut("tls") {
        rename_all(tls, tls_fields);
    }
}

fn normalize_web_and_metrics_server_tables(t: &mut toml::Table) {
    const TLS_FIELDS: Renames = &[
        ("certFile", "certFile"),
        ("keyFile", "keyFile"),
        ("trustedCaFile", "trustedCaFile"),
        ("serverName", "serverName"),
        ("useSystemCa", "useSystemCa"),
    ];
    let web_fields: Renames = &[
        ("addr", "addr"),
        ("port", "port"),
        ("user", "user"),
        ("password", "password"),
        ("assetsDir", "assetsDir"),
        ("pprofEnable", "pprofEnable"),
    ];
    let metrics_fields: Renames = &[
        ("addr", "addr"),
        ("port", "port"),
        ("user", "user"),
        ("password", "password"),
        ("pprofEnable", "pprofEnable"),
    ];
    normalize_named_table_ci(t, "webServer", web_fields, TLS_FIELDS);
    normalize_named_table_ci(t, "metricsServer", metrics_fields, TLS_FIELDS);
}

/// 官方 `localPort` 的 Go 类型是 `int`。能否接受 `1.0` 取决于配置格式：
///
/// * **TOML / YAML**：官方先解成 `any` 再 `json.Marshal` —— float64(1.0)
///   编成 JSON `1`，Go int 字段能接收，所以 `localPort = 1.0` 合法；
/// * **JSON**：官方直接 `encoding/json` 解原始 `1.0`，Go 对 int 字段只认
///   整数字面量，`1.0` 会报 `cannot unmarshal number 1.0 into int`。
///
/// 字符串 / 布尔 / 非整浮点两种格式都报错。NFRP 以前用 `port_text` 把任意
/// 字符串也当端口拼进 `local_addr`，导致 `localPort: "22"` / `true` 在官方
/// 被拒而 NFRP 放行；这里按官方类型语义收紧，错误里点名 `localPort` 与类型。
fn port_text(v: &Value, path: &str, integral_floats_allowed: bool) -> Result<String> {
    if let Some(i) = v.as_integer() {
        return Ok(i.to_string());
    }
    if let Some(f) = v.as_float() {
        // JSON 路径：原始 `1.0` 不是 Go int；即便数值是整数也拒。
        if !integral_floats_allowed {
            return Err(crate::error::Error::Protocol(format!(
                "{path}: localPort: cannot unmarshal number {f:?} into int (official localPort is int; JSON only accepts integer literals)"
            )));
        }
        // TOML/YAML 经 json.Marshal 后整值 float 变成无小数点的 JSON 整数；
        // 非整数值（1.5）或非有限值进 int 字段仍会失败。
        if f.is_finite() && f.fract() == 0.0 && f.abs() < 1e21 {
            let text = if f == 0.0 {
                "0".to_string()
            } else {
                format!("{f}")
            };
            return Ok(text);
        }
        return Err(crate::error::Error::Protocol(format!(
            "{path}: localPort: cannot unmarshal number {f} into int (official localPort is int)"
        )));
    }
    Err(crate::error::Error::Protocol(format!(
        "{path}: localPort: cannot unmarshal {} into int (official localPort is int)",
        toml_value_type(v)
    )))
}

/// 官方 `localIP` 的 Go 类型是 `string`；数字 / 布尔 / 数组等进 string 字段
/// 会被 JSON 解码拒绝（NFRP 以前 `as_str().unwrap_or("")` 把它们当空串）。
fn local_ip_text(v: &Value, path: &str) -> Result<String> {
    v.as_str().map(|s| s.trim().to_string()).ok_or_else(|| {
        crate::error::Error::Protocol(format!(
            "{path}: localIP: cannot unmarshal {} into string (official localIP is string)",
            toml_value_type(v)
        ))
    })
}

fn toml_value_type(v: &Value) -> &'static str {
    match v {
        Value::String(_) => "string",
        Value::Integer(_) => "number",
        Value::Float(_) => "number",
        Value::Boolean(_) => "bool",
        Value::Datetime(_) => "string",
        Value::Array(_) => "array",
        Value::Table(_) => "object",
    }
}

/// IPv6 字面量必须带方括号，否则 `::1` + `22` 拼出来的 `::1:22` 没法解析。
fn bracket_if_v6(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{}]", host)
    } else {
        host.to_string()
    }
}

/// `localIP` + `localPort` 两段式 → NFrp 的 `local_addr = "ip:port"` 合并式。
///
/// 只补不覆盖：`local_addr` 已经写了就原样保留（顺手清掉那两个 frp 键，免得留冗余）。
fn merge_local_addr(p: &mut toml::Table, path: &str, integral_floats_allowed: bool) -> Result<()> {
    if p.contains_key("local_addr") {
        p.remove("local_ip");
        p.remove("local_port");
        return Ok(());
    }
    let ip = p.remove("local_ip");
    let port = p.remove("local_port");

    let addr = match (ip, port) {
        (Some(ip_v), Some(port_v)) => {
            let host = local_ip_text(&ip_v, path)?;
            let pt = port_text(&port_v, path, integral_floats_allowed)?;
            if host.is_empty() {
                format!("127.0.0.1:{pt}")
            } else {
                format!("{}:{}", bracket_if_v6(&host), pt)
            }
        }
        // 只给 localIP：官方 `ProxyBackend.Complete()` 把 LocalIP 缺省补成
        // 127.0.0.1、LocalPort 保持 0，所以等价地址是 `<ip>:0`（不是裸 IP）。
        // 空 localIP 也按官方 `EmptyOr` 归一到 127.0.0.1:0。
        (Some(ip_v), None) => {
            let host = local_ip_text(&ip_v, path)?;
            if host.is_empty() {
                "127.0.0.1:0".to_string()
            } else {
                format!("{}:0", bracket_if_v6(&host))
            }
        }
        // frp 的 localIP/localPort 都带默认值（LocalIP=127.0.0.1、LocalPort=0），
        // 可以全省略 —— 官方对非插件代理同样接受（`ValidatePort(0)` 合法）。
        // 以前 NFRP 只在插件代理上补 `127.0.0.1:0`，导致 `[[proxies]]` 省略
        // localIP/localPort 的合法官方配置报 "missing field local_addr"。
        (None, None) => "127.0.0.1:0".to_string(),
        (None, Some(port_v)) => format!(
            "127.0.0.1:{}",
            port_text(&port_v, path, integral_floats_allowed)?
        ),
    };

    p.insert("local_addr".to_string(), Value::String(addr));
    Ok(())
}

/// 把一张已知子表 `name`（如 `loadBalancer` / `healthCheck`）里的字段按 `pairs`
/// 搬到平铺字段，并拒绝子表里任何没被搬走的未知键。
fn normalize_hoisted_table(
    t: &mut toml::Table,
    name: &str,
    path: &str,
    kind: &str,
    pairs: Renames,
) -> Result<()> {
    let full = format!("{path}.{name}");
    let Some(mut sub) = take_table_ci(t, name, kind, &full)? else {
        return Ok(());
    };
    hoist_from_table(t, &mut sub, pairs);
    let allowed: Vec<&str> = pairs.iter().map(|(from, _)| *from).collect();
    reject_leftover(&sub, &allowed, kind, &full)
}

/// 官方 `HeaderOperations`（`requestHeaders` / `responseHeaders`）只有 `set`；
/// NFRP 只为插件实现 `requestHeaders.set`（普通 HTTP 代理的请求/响应头改写
/// 尚未实现），这里负责严格校验后分别返回 `set` 或丢弃。
fn take_header_operations(
    t: &mut toml::Table,
    field: &str,
    kind: &str,
    path: &str,
) -> Result<Option<toml::Table>> {
    let full = format!("{path}.{field}");
    let Some(mut ops) = take_table_ci(t, field, kind, &full)? else {
        return Ok(None);
    };
    reject_leftover(&ops, &["set"], kind, &full)?;
    let Some(actual) = find_key_ci(&ops, "set") else {
        return Ok(None);
    };
    let Some(Value::Table(set)) = ops.remove(&actual) else {
        return Err(Error::Protocol(format!(
            "invalid {kind} config: `{full}.set` must be a table"
        )));
    };
    for (header, value) in &set {
        if !matches!(value, Value::String(_)) {
            return Err(Error::Protocol(format!(
                "invalid {kind} config: `{full}.set.{header}` must be a string"
            )));
        }
    }
    Ok(Some(set))
}

/// 官方 `natTraversal.disableAssistedAddrs`：校验形状后归一成
/// `nat_traversal.disableAssistedAddrs`，交给 [`VisitorConfig`] / [`ProxyConfig`]
/// 保存并在官方 NatHole Prepare 中决定是否发送本机网卡 assisted addresses。
fn normalize_nat_traversal(t: &mut toml::Table, kind: &str, path: &str) -> Result<()> {
    let full = format!("{path}.natTraversal");
    // 两个 rename 表都把它搬成 snake_case；没走 rename_all 的原生写法也是
    // `nat_traversal`，所以这里只按归一后的键取表。
    let Some(mut nt) = take_table_ci(t, "nat_traversal", kind, &full)? else {
        return Ok(());
    };
    let mut normalized = toml::Table::new();
    let actual = find_key_ci(&nt, "disableAssistedAddrs")
        .or_else(|| find_key_ci(&nt, "disable_assisted_addrs"));
    if let Some(actual) = actual {
        let Some(value) = nt.remove(&actual) else {
            unreachable!("find_key_ci 刚找到的键")
        };
        if !value.is_bool() {
            return Err(invalid_field_type(
                kind,
                &format!("{full}.disableAssistedAddrs"),
            ));
        }
        normalized.insert("disableAssistedAddrs".to_string(), value);
    }
    reject_leftover(
        &nt,
        &["disableAssistedAddrs", "disable_assisted_addrs"],
        kind,
        &full,
    )?;
    // 保留整张表（空表也不丢）：serde 的 `NatTraversalConfig` 是全默认结构体。
    t.insert("nat_traversal".to_string(), Value::Table(normalized));
    Ok(())
}

/// 官方插件配置里**出现过的全部字段名**（各插件类型的并集）。
///
/// 官方的 `TypedClientPluginOptions` 会按 `type` 解到不同 struct（strict 模式下
/// 用错类型的字段也会报 unknown field）；NFrp 历来把插件参数平铺成同一组
/// `plugin_*` 字段，既有兼容测试（`config::tests::官方九个插件都能过解析阶段`）
/// 也会给每个插件塞同一组 `localAddr/localPath/crtPath/keyPath`。这里用并集
/// 保留该兼容性：**拼错的字段**（如 `loclAddr`）仍会被拒，真正未知的键也不会漏。
const PLUGIN_OPTION_FIELDS: &[&str] = &[
    "type",
    "localAddr",
    "localPath",
    "unixPath",
    "stripPrefix",
    "username",
    "httpUser",
    "httpPassword",
    "password",
    "crtPath",
    "keyPath",
    "hostHeaderRewrite",
    "requestHeaders",
    "enableHTTP2",
];

/// `[proxies.plugin]` 子表：按插件类型严格校验字段并搬到 NFrp 的 `plugin_*`
/// 平铺字段。
fn normalize_plugin(p: &mut toml::Table, kind: &str, path: &str) -> Result<()> {
    let plugin_path = format!("{path}.plugin");
    // NFRP 原生写法 `plugin = "socks5"`（字符串）不归这里管，留给 serde。
    let Some(actual) = find_key_ci(p, "plugin") else {
        return Ok(());
    };
    if !matches!(p.get(&actual), Some(Value::Table(_))) {
        return Ok(());
    }
    let Some(mut sub) = take_table_ci(p, "plugin", kind, &plugin_path)? else {
        return Ok(());
    };
    let plugin_type = find_key_ci(&sub, "type")
        .and_then(|actual| sub.remove(&actual))
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default();
    let allowed = PLUGIN_OPTION_FIELDS;
    if !plugin_type.is_empty() && !p.contains_key("plugin") {
        p.insert("plugin".to_string(), Value::String(plugin_type));
    }

    let pairs: Renames = &[
        ("localAddr", "plugin_local_addr"),
        ("localPath", "plugin_local_path"),
        ("unixPath", "plugin_local_path"),
        ("stripPrefix", "plugin_strip_prefix"),
        ("username", "plugin_user"),
        ("httpUser", "plugin_user"),
        ("password", "plugin_passwd"),
        ("httpPassword", "plugin_passwd"),
        ("crtPath", "plugin_crt_path"),
        ("keyPath", "plugin_key_path"),
        ("hostHeaderRewrite", "plugin_host_header_rewrite"),
        ("enableHTTP2", "plugin_enable_http2"),
    ];
    for (from, to) in pairs {
        if !allowed.iter().any(|a| a.eq_ignore_ascii_case(from)) {
            continue;
        }
        let Some(actual) = find_key_ci(&sub, from) else {
            continue;
        };
        let Some(value) = sub.remove(&actual) else {
            continue;
        };
        if !p.contains_key(*to) {
            p.insert((*to).to_string(), value);
        }
    }
    if allowed
        .iter()
        .any(|a| a.eq_ignore_ascii_case("requestHeaders"))
    {
        if let Some(set) = take_header_operations(&mut sub, "requestHeaders", kind, &plugin_path)? {
            if !p.contains_key("plugin_request_headers") {
                p.insert("plugin_request_headers".to_string(), Value::Table(set));
            }
        }
    }
    if let Some(extra) = sub
        .keys()
        .next()
        .filter(|_| crate::config::strict_config_enabled())
    {
        return Err(unknown_field(kind, &plugin_path, extra));
    }
    Ok(())
}

fn normalize_proxy_transport(p: &mut toml::Table, path: &str) -> Result<()> {
    let full = format!("{path}.transport");
    let Some(mut tr) = take_table_ci(p, "transport", "client", &full)? else {
        return Ok(());
    };
    hoist_from_table(
        p,
        &mut tr,
        &[
            ("bandwidthLimit", "bandwidth_limit"),
            ("bandwidthLimitMode", "bandwidth_limit_mode"),
            ("useEncryption", "use_encryption"),
            ("useCompression", "use_compression"),
        ],
    );
    let pv = find_key_ci(&tr, "proxyProtocolVersion").and_then(|actual| tr.remove(&actual));
    reject_leftover(
        &tr,
        &[
            "bandwidthLimit",
            "bandwidthLimitMode",
            "useEncryption",
            "useCompression",
            "proxyProtocolVersion",
        ],
        "client",
        &full,
    )?;
    if let Some(value) = pv {
        if !value.is_str() {
            return Err(invalid_field_type(
                "client",
                &format!("{full}.proxyProtocolVersion"),
            ));
        }
        let mut transport = toml::Table::new();
        transport.insert("proxyProtocolVersion".to_string(), value);
        p.insert("transport".to_string(), Value::Table(transport));
    }
    Ok(())
}

fn normalize_proxy_record(
    p: &mut toml::Table,
    index: usize,
    integral_floats_allowed: bool,
) -> Result<()> {
    let path = format!("proxies[{index}]");
    rename_all(p, PROXY_FIELDS);
    // 官方按代理类型分别 unmarshal：`natTraversal` 只属于 xtcp、`requestHeaders`
    // / `responseHeaders` 只属于 http。normalize 会把它们提前搬走/丢弃，所以
    // 必须在搬之前按类型判 unknown field（否则错误类型的配置会被静默忽略）。
    let ty = p
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("tcp")
        .trim()
        .to_ascii_lowercase();
    if crate::config::strict_config_enabled()
        && matches!(
            ty.as_str(),
            "tcp" | "udp" | "http" | "https" | "tcpmux" | "stcp" | "xtcp" | "sudp"
        )
    {
        if ty != "xtcp" && find_key_ci(p, "nat_traversal").is_some() {
            return Err(unknown_typed_field("proxies", index, &ty, "natTraversal"));
        }
        if ty != "http" {
            for official in ["requestHeaders", "responseHeaders"] {
                if find_key_ci(p, official).is_some() {
                    return Err(unknown_typed_field("proxies", index, &ty, official));
                }
            }
        }
    }
    normalize_proxy_transport(p, &path)?;
    normalize_hoisted_table(
        p,
        "loadBalancer",
        &path,
        "client",
        &[("group", "group"), ("groupKey", "group_key")],
    )?;
    normalize_hoisted_table(
        p,
        "healthCheck",
        &path,
        "client",
        &[
            ("type", "health_check_type"),
            ("timeoutSeconds", "health_check_timeout_s"),
            ("maxFailed", "health_check_max_failed"),
            ("intervalSeconds", "health_check_interval_s"),
            ("path", "health_check_url"),
            ("httpHeaders", "health_check_http_headers"),
        ],
    )?;
    normalize_plugin(p, "client", &path)?;
    // 官方普通 `http` 代理的 HeaderOperations：此前只校验后丢弃，导致
    // `requestHeaders.set` / `responseHeaders.set` 配了完全不生效。
    if let Some(set) = take_header_operations(p, "requestHeaders", "client", &path)? {
        if !p.contains_key("request_headers") {
            p.insert("request_headers".to_string(), Value::Table(set));
        }
    }
    if let Some(set) = take_header_operations(p, "responseHeaders", "client", &path)? {
        if !p.contains_key("response_headers") {
            p.insert("response_headers".to_string(), Value::Table(set));
        }
    }
    normalize_nat_traversal(p, "client", &path)?;
    rename(p, "metadatas", "metas");
    merge_local_addr(p, &path, integral_floats_allowed)?;
    Ok(())
}

fn normalize_visitor_record(v: &mut toml::Table, index: usize) -> Result<()> {
    let path = format!("visitors[{index}]");
    rename_all(v, VISITOR_FIELDS);
    // 官方 strict 解码：stcp / sudp visitor 没有 xtcp 的私有字段，写了就是
    // `json: unknown field`。`natTraversal` / `protocol` 等稍后会被搬走，所以
    // 在这里按类型先拦。
    let ty = v
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("stcp")
        .trim()
        .to_ascii_lowercase();
    let is_known_visitor = matches!(ty.as_str(), "stcp" | "xtcp" | "sudp");
    let is_xtcp = ty == "xtcp";
    if crate::config::strict_config_enabled() && is_known_visitor && !is_xtcp {
        for (key, official) in [
            ("protocol", "protocol"),
            ("keep_tunnel_open", "keepTunnelOpen"),
            ("max_retries_an_hour", "maxRetriesAnHour"),
            ("min_retry_interval", "minRetryInterval"),
            ("fallback_to", "fallbackTo"),
            ("fallback_timeout_ms", "fallbackTimeoutMs"),
        ] {
            if v.contains_key(key) {
                return Err(unknown_typed_field("visitors", index, &ty, official));
            }
        }
        if find_key_ci(v, "nat_traversal").is_some() {
            return Err(unknown_typed_field("visitors", index, &ty, "natTraversal"));
        }
    }
    let plugin_path = format!("{path}.plugin");
    // NFRP 原生写法允许平铺 `plugin = "virtual_net"`（与 `ProxyConfig` 一致）；
    // 官方写法是 `[visitors.plugin] type = "virtual_net"` 子表。只有子表才需要
    // 搬字段，平铺字符串留给 serde 直接反序列化。
    let plugin_is_table = find_key_ci(v, "plugin")
        .is_some_and(|actual| matches!(v.get(&actual), Some(Value::Table(_))));
    if plugin_is_table {
        if let Some(mut plugin) = take_table_ci(v, "plugin", "client", &plugin_path)? {
            let plugin_type =
                match find_key_ci(&plugin, "type").and_then(|actual| plugin.remove(&actual)) {
                    Some(Value::String(s)) => s,
                    Some(_) => {
                        return Err(invalid_field_type("client", &format!("{plugin_path}.type")));
                    }
                    None => String::new(),
                };
            let is_virtual_net =
                plugin_type.trim().to_ascii_lowercase().replace('_', "") == "virtualnet";
            let allowed: &[&str] = if is_virtual_net {
                &["type", "destinationIP"]
            } else {
                &["type"]
            };
            if is_virtual_net {
                if let Some(actual) = find_key_ci(&plugin, "destinationIP") {
                    let Some(value) = plugin.remove(&actual) else {
                        unreachable!("find_key_ci 刚找到的键")
                    };
                    let Value::String(destination_ip) = value else {
                        return Err(invalid_field_type(
                            "client",
                            &format!("{plugin_path}.destinationIP"),
                        ));
                    };
                    if !v.contains_key("plugin_destination_ip") {
                        v.insert(
                            "plugin_destination_ip".to_string(),
                            Value::String(destination_ip),
                        );
                    }
                }
            }
            reject_leftover(&plugin, allowed, "client", &plugin_path)?;
            // 关键：以前这里只校验形状就把 `[visitors.plugin]` 整表丢掉，导致
            // 官方 vnet-visitor 被当成普通 `stcp` visitor（bindPort=-1）静默空转。
            // 现在搬到 VisitorConfig 的平铺字段（与 ProxyConfig 的 plugin 一致），
            // 由 visitor 运行时分派。
            if !plugin_type.trim().is_empty() && !v.contains_key("plugin") {
                v.insert("plugin".to_string(), Value::String(plugin_type));
            }
        }
    }
    normalize_nat_traversal(v, "client", &path)?;
    // 官方 xtcp visitor 的调优字段：归一后留给 VisitorConfig 保存，由运行时
    // 真正读取（protocol 的选择、keepTunnelOpen/重试限速、disableAssistedAddrs）。
    // 这里先校验类型，避免拼错的值被静默放过；`protocol` 的取值域校验在前置
    // 过滤之后按官方 `validateXTCPVisitorConfig` 执行（`kcp` / `quic`）。
    for (name, official, expected) in [
        ("protocol", "protocol", "string"),
        ("keep_tunnel_open", "keepTunnelOpen", "bool"),
        ("max_retries_an_hour", "maxRetriesAnHour", "integer"),
        ("min_retry_interval", "minRetryInterval", "integer"),
    ] {
        let Some(actual) = find_key_ci(v, name) else {
            continue;
        };
        let Some(value) = v.get(&actual) else {
            continue;
        };
        let ok = match expected {
            "string" => value.is_str(),
            "bool" => value.is_bool(),
            _ => value.is_integer(),
        };
        if !ok {
            return Err(invalid_field_type("client", &format!("{path}.{official}")));
        }
    }
    Ok(())
}

/// 遍历根表下某个数组表（`[[proxies]]` / `[[visitors]]`）里的每条记录，
/// 把序号一并传给回调（报错路径要用 `proxies[i]`）。
fn for_each_record(
    root: &mut toml::Value,
    key: &str,
    mut f: impl FnMut(&mut toml::Table, usize) -> Result<()>,
) -> Result<()> {
    let Some(t) = root.as_table() else {
        return Ok(());
    };
    let Some(actual) = find_key_ci(t, key) else {
        return Ok(());
    };
    let Some(Value::Array(items)) = root.get_mut(&actual) else {
        return Ok(());
    };
    for (index, item) in items.iter_mut().enumerate() {
        if let Value::Table(t) = item {
            f(t, index)?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 客户端
// ---------------------------------------------------------------------------

/// 官方 frp **支持**、但 nfrp **未实现**的配置字段。
///
/// # 为什么要有这个清单
///
/// 官方 frpc 的解析默认 `--strict-config=true`（见 `frpc --help`）：**未知字段直接
/// 报错**。NFrp 的 serde 不拒绝未知字段，于是用户照官方文档写
/// `useEncryption = true` 会被**静默吞掉** —— 他以为流量加密了，实际走的是明文，
/// 日志里一个字都不说。这比"解析报错"危险得多（报错至少会让人来查），
/// 所以这里把它们挑出来，交给启动日志明说"这一项没生效"。
///
/// # 维护规则（重要）
///
/// **只放"官方 0.71 确认支持、且 NFrp 确实没实现"的字段**，实现后删掉。
/// 判定方法：拿官方 `frpc verify -c <配置>` 逐个测（默认 strict，未知字段会报错）。
///
/// 不要凭印象往里加 —— 实测证明官方 0.71 **没有** `loginFailExitDelay` /
/// `loginRetryInterval` / `multiplexMaxStreams` / `multiplexMaxConns` /
/// `tunnelProxy` / `udpMultiplexer` 这些字段（verify 直接回 `unknown field`）。
/// 把它们列进来，会让用户以为"官方有而 NFrp 缺"，实际是两边都没有。
const UNSUPPORTED_CLIENT_FIELDS: &[&str] = &[
    // 官方 0.71 的客户端顶层 / 代理 / visitor 字段已全部落地。
    // useEncryption、useCompression、proxyURL、tokenSource、udpPacketSize、
    // natHoleStunServer、dnsServer、includes、pprofEnable、assetsDir 均已在
    // 配置层与实际执行路径接通。
];

/// 扫描一份配置里出现的、[`UNSUPPORTED_CLIENT_FIELDS`] 中的字段名。
///
/// 只按**键名**匹配、不看层级：这些名字在官方配置里都是唯一的，
/// 按层级匹配反而会因写法差异（`[proxies.transport] useEncryption` 与
/// 顶层写法）而漏掉。返回去重排序后的字段名。
pub fn unsupported_fields(root: &Value) -> Vec<String> {
    let mut found = Vec::new();
    collect_unsupported(root, &mut found);
    found.sort();
    found.dedup();
    found
}

/// 官方 frps **支持**、但 nfrp **未实现**的服务端配置字段。
///
/// 与 [`UNSUPPORTED_CLIENT_FIELDS`] 同样的道理：`ServerConfig` 的 serde 不拒绝
/// 未知字段，官方 frps 配置里的这些项会被**静默忽略** —— 其中 `tokenSource`
/// （从外部源取 token）、`sshTunnelGateway` / `httpPlugins`（都能开新入口）
/// 都属于"配了不生效"会让人误判的那类，尤其值得留意。
///
/// 维护规则同客户端清单：只放"官方 0.71 确认支持、且 NFrp 确实没实现"的，
/// 实现后删掉。清单按官方 `frps_full_example.toml`（v0.71.0）逐项比对得出。
const UNSUPPORTED_SERVER_FIELDS: &[&str] = &[
    // 官方 0.71 的 frps 顶层字段已全部落地。
    // pprofEnable、natholeAnalysisDataReserveHours、sshTunnelGateway、
    // httpPlugins 均已在配置层与执行路径接通。
    // 唯一仍单独检测的是 `webServer.tls.*`（面板 HTTPS），见下方路径扫描。
];

/// 从 **legacy INI 原文**里扫未实现字段（返回出现的原始键名）。
///
/// INI 不能复用 [`unsupported_fields`]：`frp_legacy::legacy_client_to_value`
/// 只把 nfrp **认识**的键搬进 `toml::Value`，不认识的当场丢掉 ——
/// 扫"转换后的 value"必然一个都扫不到。所以只能读原文。
pub fn unsupported_fields_ini(text: &str) -> Vec<String> {
    scan_ini_keys(text, UNSUPPORTED_CLIENT_FIELDS)
}

/// 扫描一份**服务端**配置里出现的、[`UNSUPPORTED_SERVER_FIELDS`] 中的字段名。
pub fn unsupported_server_fields(root: &Value) -> Vec<String> {
    let mut found = Vec::new();
    collect_named(root, UNSUPPORTED_SERVER_FIELDS, &mut found);
    // 注意：`webServer.tls.certFile` / `keyFile` 已实现（面板 HTTPS），
    // 不能再按路径补扫成“未实现”告警 —— 否则启动日志会和实际行为矛盾。
    found.sort();
    found.dedup();
    found
}

/// 扫描一份**服务端 legacy INI 原文**里的未实现字段。
pub fn unsupported_server_fields_ini(text: &str) -> Vec<String> {
    scan_ini_keys(text, UNSUPPORTED_SERVER_FIELDS)
}

/// 按给定清单递归收集键名。
fn collect_named(v: &Value, list: &[&str], out: &mut Vec<String>) {
    match v {
        Value::Table(t) => {
            for (k, val) in t {
                if list.iter().any(|f| field_matches(f, k)) {
                    out.push(k.clone());
                }
                collect_named(val, list, out);
            }
        }
        Value::Array(a) => {
            for item in a {
                collect_named(item, list, out);
            }
        }
        _ => {}
    }
}

/// 清单里的字段名与配置里读到的键名是否指同一个东西。
///
/// 三种写法都要认：TOML 的 camelCase（`allowPorts`）、官方 legacy INI 的
/// snake_case（`allow_ports` / `use_encryption`），以及**任意大小写变体** ——
/// 官方 frp 走 Go 的 `encoding/json`，字段匹配是按大小写折叠的（`strings.EqualFold`），
/// 所以 `AllowPorts` 在官方那边照样算数，NFrp 的"未实现字段"提示也得跟上。
fn field_matches(f: &str, k: &str) -> bool {
    f == k
        || camel_to_snake(f) == k
        || f.eq_ignore_ascii_case(k)
        || camel_to_snake(f).eq_ignore_ascii_case(k)
}

/// 在 legacy INI 原文里找给定清单中的键名（INI 用 snake_case）。
fn scan_ini_keys(text: &str, list: &[&str]) -> Vec<String> {
    let mut found = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty()
            || line.starts_with(';')
            || line.starts_with('#')
            || line.starts_with('[')
        {
            continue;
        }
        let Some((key, _)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        if list.iter().any(|f| field_matches(f, key)) {
            found.push(key.to_string());
        }
    }
    found.sort();
    found.dedup();
    found
}

/// 客户端版：直接按 [`UNSUPPORTED_CLIENT_FIELDS`] 递归收集。
fn collect_unsupported(v: &Value, out: &mut Vec<String>) {
    collect_named(v, UNSUPPORTED_CLIENT_FIELDS, out);
}

/// `useEncryption` → `use_encryption`（清单按 TOML 的 camelCase 维护，
/// 这里换成官方 legacy INI 的 snake_case 形式一起比对）。
fn camel_to_snake(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for (i, c) in s.chars().enumerate() {
        if c.is_ascii_uppercase() {
            if i > 0 {
                out.push('_');
            }
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

/// 客户端配置的顶层键名映射。
const CLIENT_TOP: Renames = &[
    ("serverAddr", "server_addr"),
    ("serverPort", "server_port"),
    ("serverWorkPort", "server_work_port"),
    ("clientID", "client_id"),
    ("clientId", "client_id"),
    ("logLevel", "log_level"),
    ("transportProtocol", "transport_protocol"),
    ("heartbeatInterval", "heartbeat_interval"),
    ("heartbeatTimeout", "heartbeat_timeout"),
    ("reconnectInterval", "reconnect_interval"),
    ("loginFailExit", "login_fail_exit"),
    ("poolCount", "pool_count"),
    ("tcpMux", "tcp_mux"),
    ("p2pPort", "p2p_port"),
    ("p2pEnable", "p2p_enable"),
    ("httpUpgrade", "http_upgrade"),
    ("http_upgrade", "http_upgrade"),
];

/// `[[proxies]]` 一条记录里的键名映射。
const PROXY_FIELDS: Renames = &[
    ("localIP", "local_ip"),
    ("localPort", "local_port"),
    ("remotePort", "remote_port"),
    ("customDomains", "custom_domains"),
    ("httpUser", "http_user"),
    ("httpPwd", "http_pwd"),
    ("httpPassword", "http_pwd"),
    ("hostHeaderRewrite", "host_header_rewrite"),
    ("secretKey", "secret_key"),
    ("allowUsers", "allow_users"),
    // tcpmux：`multiplexer` 两边同名，但官方是 camelCase 小写开头、TEngine 那种
    // 平台偶尔会写成 `multiplexer`/`Multiplexer` 两种；走搬家表就能统一折叠。
    ("multiplexer", "multiplexer"),
    ("routeByHTTPUser", "route_by_http_user"),
    ("natTraversal", "nat_traversal"),
];

/// `[[visitors]]` 一条记录里的键名映射。
const VISITOR_FIELDS: Renames = &[
    ("serverName", "server_name"),
    ("bindAddr", "bind_addr"),
    ("bindPort", "bind_port"),
    // 官方 xtcp visitor 的 fallback 字段（round 7 client-ssh 已实现运行时）。
    ("fallbackTo", "fallback_to"),
    ("fallbackTimeoutMs", "fallback_timeout_ms"),
    // 官方 xtcp visitor 的调优字段（round 24 已实现运行时）。
    ("keepTunnelOpen", "keep_tunnel_open"),
    ("maxRetriesAnHour", "max_retries_an_hour"),
    ("minRetryInterval", "min_retry_interval"),
    ("natTraversal", "nat_traversal"),
];

/// 把 TOML / YAML 里"整数值的 float"折成整数（原地修改整棵值树）。
///
/// # 为什么需要
///
/// 官方 frp 的解码链路是 **TOML/YAML → map[string]any → `encoding/json` →
/// Go struct**，而不是直接解进结构体。Go 的 `encoding/json` 允许把
/// **整数值** 的 JSON number 解进 `int` / `int64` 字段：
///
/// ```text
/// serverPort = 7000.0   -> map 里是 float64(7000) -> JSON "7000" -> int 7000  ✓
/// serverPort = 7000.5   -> JSON "7000.5" -> cannot unmarshal number 7000.5 into int ✗
/// ```
///
/// # 只对 TOML / YAML 生效（JSON 不行）
///
/// **JSON 格式的配置不走这条链**：官方 `LoadConfigure` 见到 JSON 缓冲就直接
/// `encoding/json.Unmarshal` 原始字节，Go 的 int 字段只认整数字面量 ——
/// `{"serverPort":7000.0}` / `1e3` / `-1.0` 全部报
/// `cannot unmarshal number 7000.0 into int`，**即使数值是整数**。
/// （实测官方 v0.72.1：TOML `serverPort = 7000.0` 与 YAML `serverPort: 7000.0`
/// 经 `json.Marshal` 变成 `"7000"` 后通过；JSON `{"serverPort":7000.0}` 被拒。）
/// 所以调用方只在 TOML/YAML 路径传 `integral_floats_allowed = true`；
/// JSON 路径必须让 Float 原样留给 serde / `port_text` 拒绝。
///
/// NFRP 直接把 `toml::Value` 交给 serde：`7000.0` 是 `Float`，serde 不会为
/// 整型字段做这个折算，于是 `serverPort = 7000.0` / `bindPort = 7096.0` /
/// `vhostHTTPTimeout = 60.0` / `remotePort = 6000.0` / `kcpBindPort = 0.0` /
/// `webServer.port = 7405.0` 这些**官方 verify 都通过**的写法被 NFRP 拒绝。
///
/// 官方配置 schema 里的数字字段（v1 与 legacy 的 `int` / `int64`，包括
/// `types.PortsRange`、插件选项里的整数字段）全部是整数；没有任何 float
/// 字段。因此这里可以统一按"整值 float → integer"归一，不必逐字段维护
/// 白名单。`7000.5` 这种非整值保留为 `Float`，后面 serde 仍报
/// `invalid type: floating point`（官方报 `cannot unmarshal number ... into int`，
/// 两者都归到"类型/范围"错误桶）。
///
/// 注意：调用点必须在 `normalize_*` 的最前面 —— 一些 normalize 逻辑
/// （如 `port_text`、`maxRetriesAnHour` 的整数检查）也会看值类型，先折成
/// 整数才能和 serde 看到的一致。
fn normalize_integral_floats(value: &mut Value) {
    match value {
        Value::Float(f) => {
            // `i64::MAX as f64` 恰是 2^63（向上取整），不能用于闭区间上限；
            // 用 `< 2^63` 保证 `as i64` 不饱和。下界 `i64::MIN as f64` 是
            // 精确的 -2^63，可以取到。
            const I64_UPPER_EXCLUSIVE: f64 = 9_223_372_036_854_775_808.0;
            if f.is_finite()
                && f.fract() == 0.0
                && *f >= i64::MIN as f64
                && *f < I64_UPPER_EXCLUSIVE
            {
                *value = Value::Integer(*f as i64);
            }
        }
        Value::Array(items) => {
            for item in items {
                normalize_integral_floats(item);
            }
        }
        Value::Table(table) => {
            for (_, item) in table.iter_mut() {
                normalize_integral_floats(item);
            }
        }
        _ => {}
    }
}

/// 把一份客户端配置的键名从 frp 风格规范化成 NFrp 风格（原地修改）。
///
/// `integral_floats_allowed`：TOML / YAML 解码路径为 `true`（整值 float 经
/// 官方 `json.Marshal` 会变成整数），JSON 直解路径为 `false`（见
/// [`normalize_integral_floats`] 的格式说明）。
pub fn normalize_client(root: &mut toml::Value, integral_floats_allowed: bool) -> Result<()> {
    // 先折叠所有已知键的大小写：官方 Go 解码按 `strings.EqualFold` 匹配字段，
    // `[[Proxies]]` / `Name` / `UDPPacketSize` 都是合法写法。
    canonicalize_config_keys(root);
    // TOML / YAML 走 map → json.Marshal，整值 float（`7000.0`）变成 JSON
    // 整数，能进 Go int 字段；先折算成 Integer，后面的 normalize / serde
    // 才能按官方语义接收。JSON 直解路径**不能**折算（官方 Go 报 cannot
    // unmarshal number 7000.0 into int）。
    if integral_floats_allowed {
        normalize_integral_floats(root);
    }
    let Some(t) = root.as_table_mut() else {
        return Ok(());
    };

    take_version(t, "client")?;
    rename_all(t, CLIENT_TOP);
    normalize_web_and_metrics_server_tables(t);
    // `[transport]`：frp 把多路复用 / 心跳 / 传输协议都塞在这里，NFrp 是平铺字段。
    // 已知键搬走后 `transport` / `transport.tls` 整个从树里删除；未知键当场报错。
    normalize_client_transport(t)?;

    // 认证令牌：frp 新写法 `auth.token`，老写法 `[common] token`。
    // NFrp 只有顶层 `token` 一个。
    hoist(t, &["auth"], &[("token", "token")]);

    // `[metadatas]` 要**整表透传**（→ `metas` → `Login.metas`）：LoliaFRP 这类
    // 平台就是靠 `metas["token"]` 认出隧道的，丢了它服务端只会回一句
    // 「FRPC 配置文件错误」。
    //
    // 注意这是**顶层**的 `[metadatas]`，只进登录消息；`[[proxies]]` 里那份
    // `[proxies.metadatas]` 是另一回事（进 `NewProxy.metas`），在下面单独搬。
    //
    // 千万别顺手把 `metadatas.token` 当成本地认证 token —— 实测反过来：
    //   frp 里 `metadatas` 只是"随消息带过去的附加信息"，**不参与认证**。
    //   平台给的这份配置没有 `auth.token`，服务端的全局 token 也是空的，
    //   于是官方 frpc 发的是 `md5("" + timestamp)`。我们若拿 `metadatas.token`
    //   去算 privilege_key，服务端会直接回
    //   「token in login doesn't match token from configuration」。
    rename(t, "metadatas", "metas");

    // 日志：`[log] level` 与顶层 `logLevel` 等价；`to` / `maxDays` /
    // `disablePrintColor` 只在 `[log]` 里。同样搬完即删、未知键报错。
    normalize_log_table(t, "client")?;

    for_each_record(root, "proxies", |t, i| {
        normalize_proxy_record(t, i, integral_floats_allowed)
    })?;
    for_each_record(root, "visitors", normalize_visitor_record)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// 服务端
// ---------------------------------------------------------------------------

/// 服务端配置的顶层键名映射。
const SERVER_TOP: Renames = &[
    ("bindAddr", "bind_addr"),
    ("bindPort", "bind_port"),
    ("logLevel", "log_level"),
    ("vhostHTTPPort", "vhost_http_port"),
    ("vhostHTTPSPort", "vhost_https_port"),
    // tcpmux：官方 frps.toml 里是 camelCase，NFrp 里是 snake_case。
    // 少这一行就会**静默忽略** —— 用户配了 tcpmuxHTTPConnectPort 却启动不了
    //   CONNECT 复用器，然后 tcpmux 代理一条都注册不上，报错还指向代理而不是配置。
    ("tcpmuxHTTPConnectPort", "tcpmux_http_connect_port"),
    ("tcpmuxPassthrough", "tcpmux_passthrough"),
    // 虚拟主机 / 端口管控（官方 frps.toml 里都是顶层 camelCase）
    ("vhostHTTPTimeout", "vhost_http_timeout"),
    ("custom404Page", "custom_404_page"),
    // 安全相关：少了这两行，"端口白名单 + 单客户端端口数上限"会**静默失效** ——
    //   用户以为锁住了 22 / 3306，实际任何客户端都能申请。
    ("allowPorts", "allow_ports"),
    ("maxPortsPerClient", "max_ports_per_client"),
    ("detailedErrorsToClient", "detailed_errors_to_client"),
    // 登录时间戳窗口：文档和报错文案写的是 camelCase `maxClockSkewSecs`，
    // 解析器只认 `max_clock_skew_secs`。缺这一行会让按错误提示改配置的用户
    // 直接吃 `unknown field`。两种写法同时出现时保留原生 snake_case。
    ("maxClockSkewSecs", "max_clock_skew_secs"),
    ("subdomainHost", "subdomain_host"),
    ("transportProtocol", "transport_protocol"),
    // 数据面监听地址与"等用户连接配工作连接"的超时（官方顶层键）。
    ("proxyBindAddr", "proxy_bind_addr"),
    ("userConnTimeout", "user_conn_timeout"),
    // 官方 0.71 新增的顶层键（serde 里已经是 camelCase，这里只是为了
    // 折叠大小写：`PprofEnable` / `SSHTunnelGateway` 也要能读）。
    ("assetsDir", "assetsDir"),
    ("pprofEnable", "pprofEnable"),
    (
        "natholeAnalysisDataReserveHours",
        "natholeAnalysisDataReserveHours",
    ),
    ("httpPlugins", "httpPlugins"),
    ("sshTunnelGateway", "sshTunnelGateway"),
    ("httpUpgrade", "http_upgrade"),
    ("http_upgrade", "http_upgrade"),
];

/// 把一份服务端配置的键名从 frp 风格规范化成 NFrp 风格（原地修改）。
///
/// `integral_floats_allowed` 语义同 [`normalize_client`]。
pub fn normalize_server(root: &mut toml::Value, integral_floats_allowed: bool) -> Result<()> {
    canonicalize_config_keys(root);
    if integral_floats_allowed {
        normalize_integral_floats(root);
    }
    let Some(t) = root.as_table_mut() else {
        return Ok(());
    };

    take_version(t, "server")?;
    rename_all(t, SERVER_TOP);
    normalize_web_and_metrics_server_tables(t);

    // frp 的 `bindPort` 表示"控制连接与工作连接共用同一个端口"，NFrp 用
    // `bind_port` 表示同一件事；另外还认一下更老的 `controlPort`。
    if !t.contains_key("bind_port") {
        if let Some(v) = t.remove("controlPort") {
            t.insert("bind_port".to_string(), v);
        }
    }

    // `[transport]` / `[transport.tls]`：已知键搬走后整个删表，未知键报错。
    normalize_server_transport(t)?;

    hoist(t, &["auth"], &[("token", "token")]);
    normalize_log_table(t, "server")?;

    // 内置面板：frp 放在 `[webServer]`
    hoist(
        t,
        &["webServer"],
        &[
            ("port", "dashboard_port"),
            ("user", "dashboard_user"),
            ("password", "dashboard_pwd"),
            // 官方把静态资源与 pprof 开关也放在 [webServer] 下。
            // 少这两行会静默忽略：用户以为开了 pprof / 换了面板，
            // 实际一个字节都没变。
            ("assetsDir", "assetsDir"),
            ("pprofEnable", "pprofEnable"),
        ],
    );
    Ok(())
}

/// Round 23：按代理类型拒绝"不属于该类型"的字段。
///
/// 官方 Go 按代理类型分别 unmarshal，strict 模式会报
/// `json: unknown field "..."`；NFRp 的 `ProxyConfig` 是扁平结构，serde 在
/// 结构体层面认识所有字段 —— 于是 `http` 写 `remotePort`、`tcp` 写
/// `customDomains` 这类"类型用错字段"的配置：官方 `frpc verify` 拒绝，NFRp
/// 却回绿灯并把值静默忽略（Round 22 扩展探针 7 条失配）。
///
/// 这里在 normalize **之后**按规范化键名检查（normalize 已把 camelCase 搬成
/// snake_case、把 `localIP/localPort` 合并成 `local_addr`）。只覆盖官方各类型
/// 的私有字段；基础字段（name/type/enabled/annotations/metas/transport/
/// loadBalancer/healthCheck/plugin/local*）所有类型共用，不受影响。
///
/// legacy INI 的 `ProxyConf` 本来就是 union 结构（官方也不按类型拒绝），
/// 所以只在 TOML 解码路径调用，不改变 INI 行为。
pub fn validate_proxy_fields_by_type(root: &toml::Value) -> Result<()> {
    let Some(proxies) = root.get("proxies").and_then(toml::Value::as_array) else {
        return Ok(());
    };
    for (index, proxy) in proxies.iter().enumerate() {
        let Some(t) = proxy.as_table() else {
            continue;
        };
        let ty = t
            .get("type")
            .and_then(toml::Value::as_str)
            .unwrap_or("tcp")
            .trim()
            .to_ascii_lowercase();
        // (normalize 后的键, 官方字段名 —— 报错用官方拼写，便于用户对照文档)
        let forbidden: &[(&str, &str)] = match ty.as_str() {
            "tcp" | "udp" => &[
                ("custom_domains", "customDomains"),
                ("subdomain", "subdomain"),
                ("locations", "locations"),
                ("http_user", "httpUser"),
                ("http_pwd", "httpPassword"),
                ("host_header_rewrite", "hostHeaderRewrite"),
                ("route_by_http_user", "routeByHTTPUser"),
                ("multiplexer", "multiplexer"),
                ("secret_key", "secretKey"),
                ("allow_users", "allowUsers"),
            ],
            "http" => &[
                ("remote_port", "remotePort"),
                ("multiplexer", "multiplexer"),
                ("secret_key", "secretKey"),
                ("allow_users", "allowUsers"),
            ],
            "https" => &[
                ("remote_port", "remotePort"),
                ("locations", "locations"),
                ("http_user", "httpUser"),
                ("http_pwd", "httpPassword"),
                ("host_header_rewrite", "hostHeaderRewrite"),
                ("route_by_http_user", "routeByHTTPUser"),
                ("multiplexer", "multiplexer"),
                ("secret_key", "secretKey"),
                ("allow_users", "allowUsers"),
            ],
            "tcpmux" => &[
                ("remote_port", "remotePort"),
                ("locations", "locations"),
                ("host_header_rewrite", "hostHeaderRewrite"),
                ("secret_key", "secretKey"),
                ("allow_users", "allowUsers"),
            ],
            "stcp" | "xtcp" | "sudp" => &[
                ("remote_port", "remotePort"),
                ("custom_domains", "customDomains"),
                ("subdomain", "subdomain"),
                ("locations", "locations"),
                ("http_user", "httpUser"),
                ("http_pwd", "httpPassword"),
                ("host_header_rewrite", "hostHeaderRewrite"),
                ("route_by_http_user", "routeByHTTPUser"),
                ("multiplexer", "multiplexer"),
            ],
            _ => continue,
        };
        for (key, official) in forbidden {
            if t.contains_key(*key) {
                return Err(Error::Protocol(format!(
                    "invalid client config: proxies[{index}] (type {ty}): unknown field `{official}`"
                )));
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// 测试
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::{
        CLIENT_TOP, PROXY_FIELDS, UNSUPPORTED_CLIENT_FIELDS, UNSUPPORTED_SERVER_FIELDS,
        VISITOR_FIELDS,
    };
    use crate::config::{parse_client_toml, parse_server_toml};

    // ---- UNSUPPORTED_CLIENT_FIELDS：官方有、NFrp 没实现的字段 ----

    /// 清单里的字段**必须**是 NFrp 真没实现的：一旦某个名字被加进搬家表
    /// （说明开始支持了），这里就红，提醒把它从清单里删掉 —— 否则会给出
    /// 错误的"未实现"提示，比不提示更误导。
    #[test]
    fn 未实现字段清单不得与已支持字段重叠() {
        let known: Vec<&str> = CLIENT_TOP
            .iter()
            .chain(PROXY_FIELDS)
            .chain(VISITOR_FIELDS)
            .map(|(frp, _)| *frp)
            .collect();
        for f in UNSUPPORTED_CLIENT_FIELDS {
            assert!(
                !known.contains(f),
                "{f} 已进搬家表（说明已支持），请从 UNSUPPORTED_CLIENT_FIELDS 删掉"
            );
        }
    }

    /// `useEncryption` / `useCompression` 是最要紧的两个：用户以为加密了，
    /// 实际是明文。TOML 的 camelCase 写法必须能识别出来。
    #[test]
    fn tom_里_use_encryption_已经实现所以不再报未实现() {
        // `useEncryption` / `useCompression` 已经真正实现了
        // （数据面 AES-128-CFB + Snappy framing），所以它们**不该**再出现在
        // "未实现字段"清单里 —— 否则会出现"说没实现而实际能用"的反向假警报。
        let raw = r#"
serverAddr = "127.0.0.1"
[[proxies]]
name = "p"
type = "tcp"
localIP = "127.0.0.1"
localPort = 22
remotePort = 6000
[proxies.transport]
useEncryption = true
useCompression = true
"#;
        let cfg = parse_client_toml(raw).unwrap();
        assert!(
            cfg.unsupported_fields.is_empty(),
            "实现之后不该再报未实现：{:?}",
            cfg.unsupported_fields
        );
        // 值要真的落到配置里
        assert!(cfg.proxies[0].use_encryption, "useEncryption 要读进来");
        assert!(cfg.proxies[0].use_compression, "useCompression 要读进来");
    }

    /// 官方 legacy INI 用的是 snake_case（`use_encryption`），也要认。
    #[test]
    fn ini_里_use_encryption_已经实现所以不再报未实现() {
        // legacy INI 同理：`use_encryption` 现在会真的生效。
        let raw = "\n[common]\nserver_addr = 127.0.0.1\nserver_port = 7000\n\n\
[ssh]\ntype = tcp\nlocal_ip = 127.0.0.1\nlocal_port = 22\nremote_port = 6000\n\
use_encryption = true\nuse_compression = true\n";
        let cfg = crate::config::parse_client(raw).unwrap();
        assert!(
            !cfg.unsupported_fields
                .contains(&"use_encryption".to_string()),
            "实现之后不该再报未实现：{:?}",
            cfg.unsupported_fields
        );
    }

    /// **已支持**的字段不能被误报。`poolCount` 是搬家里有的（→ `pool_count`），
    /// 上一轮排查就因为"没报错就算忽略"把它误判成缺失了。
    #[test]
    fn 已支持字段不得被误报() {
        let raw = r#"
serverAddr = "127.0.0.1"
poolCount = 4
heartbeatInterval = 30
[[proxies]]
name = "p"
type = "tcp"
localIP = "127.0.0.1"
localPort = 22
remotePort = 6000

[[proxies]]
name = "s"
type = "stcp"
localIP = "127.0.0.1"
localPort = 22
secretKey = "sk"
"#;
        let cfg = parse_client_toml(raw).unwrap();
        assert!(
            cfg.unsupported_fields.is_empty(),
            "已支持的配置不该报未实现字段，实际：{:?}",
            cfg.unsupported_fields
        );
        assert_eq!(cfg.pool_count, 4);
        assert_eq!(cfg.heartbeat_interval, 30);
    }

    // ---- UNSUPPORTED_SERVER_FIELDS：官方 frps 有、NFrp 没实现的服务端字段 ----

    /// 与客户端同理：清单里的名字一旦进了搬家表（说明开始支持了）这里就红。
    #[test]
    fn 未实现服务端字段清单不得与已支持字段重叠() {
        for (frp, _) in super::SERVER_TOP {
            assert!(
                !UNSUPPORTED_SERVER_FIELDS.contains(frp),
                "{frp} 已进搬家表（说明已支持），请从 UNSUPPORTED_SERVER_FIELDS 删掉"
            );
        }
    }

    /// `allowPorts` / `maxPortsPerClient` 是**安全相关**：配了不生效比不配更危险
    /// （管理员以为端口被限制住了，实际全放开）。TOML camelCase 必须真读进来。
    #[test]
    fn 服务端的_allow_ports_与_max_ports_per_client_能读进来() {
        let raw = r#"
bindPort = 7000
allowPorts = [
  { start = 2000, end = 3000 },
  { single = 3001 },
]
maxPortsPerClient = 20
"#;
        let cfg = parse_server_toml(raw).unwrap();
        assert!(
            cfg.unsupported_fields.is_empty(),
            "这两项已经实现，不该再报未实现：{:?}",
            cfg.unsupported_fields
        );
        assert_eq!(cfg.allow_ports.len(), 2);
        assert_eq!(cfg.allow_ports[0].to_string(), "2000-3000");
        assert_eq!(cfg.allow_ports[1].to_string(), "3001");
        assert!(cfg.port_allowed(2500));
        assert!(cfg.port_allowed(3001));
        assert!(!cfg.port_allowed(3002), "名单外的端口必须被拒");
        assert!(!cfg.port_allowed(22), "22 不能被放行");
        assert_eq!(cfg.max_ports_per_client, 20);
    }

    /// 官方 frps_full_example 里的字符串写法（legacy `--allow_ports` 的形式）也要认。
    #[test]
    fn 服务端的_allow_ports_也认字符串写法() {
        let raw = r#"
bindPort = 7000
allowPorts = ["20000-30000", "8443"]
"#;
        let cfg = parse_server_toml(raw).unwrap();
        assert_eq!(
            crate::config::format_port_ranges(&cfg.allow_ports),
            "20000-30000,8443"
        );
        assert!(cfg.port_allowed(20000));
        assert!(cfg.port_allowed(8443));
        assert!(!cfg.port_allowed(8442));
    }

    /// 空名单 = 不限制（与官方 `ports.Manager` 一致），不能变成"全禁止"。
    #[test]
    fn 未配_allow_ports_等于不限制() {
        let cfg = parse_server_toml("bindPort = 7000").unwrap();
        assert!(cfg.allow_ports.is_empty());
        assert!(cfg.port_allowed(22));
        assert!(cfg.port_allowed(65535));
    }

    /// 官方 legacy INI 用 snake_case + 逗号串，且必须真的搬过 allow_ports
    /// （INI 转换器只搬认识的键）。
    #[test]
    fn ini能搬服务端的_allow_ports_与端口上限() {
        let raw = r#"
[common]
bind_port = 7000
allow_ports = 2000-3000,3001
max_ports_per_client = 20
vhost_http_timeout = 30
detailed_errors_to_client = false
log_file = /var/log/frps.log
log_max_days = 7
"#;
        let cfg = crate::config::parse_server(raw).unwrap();
        assert!(
            cfg.unsupported_fields.is_empty(),
            "已实现的字段不该报未实现：{:?}",
            cfg.unsupported_fields
        );
        assert_eq!(
            crate::config::format_port_ranges(&cfg.allow_ports),
            "2000-3000,3001"
        );
        assert_eq!(cfg.max_ports_per_client, 20);
        assert_eq!(cfg.vhost_http_timeout, 30);
        assert!(!cfg.detailed_errors_to_client);
        assert_eq!(cfg.log_to, "/var/log/frps.log");
        assert_eq!(cfg.max_days, 7);
    }

    /// 写错的 `allow_ports` 必须报错，不能静默变成"不限制"。
    /// 官方 INI 转换器把解析错误吞掉 → AllowPorts 为空 → **全端口放开**，
    /// 这是"配了安全策略却等于没配"的经典翻车现场。
    #[test]
    fn ini里写错的_allow_ports_要报错而不是放开全部() {
        let raw = "[common]\nbind_port = 7000\nallow_ports = 3000-2000\n";
        let err = crate::config::parse_server(raw).unwrap_err().to_string();
        assert!(err.contains("allow_ports"), "错误里要点名字段：{err}");
    }

    /// 已实现的服务端字段不能被误报。`bindPort` / `logLevel` 都在搬家表里。
    #[test]
    fn 已实现服务端字段不得被误报() {
        let raw = r#"
bindAddr = "0.0.0.0"
bindPort = 7000
logLevel = "info"
transportProtocol = "tcp"
"#;
        let cfg = parse_server_toml(raw).unwrap();
        assert!(
            cfg.unsupported_fields.is_empty(),
            "已支持的服务端配置不该报未实现字段，实际：{:?}",
            cfg.unsupported_fields
        );
        assert_eq!(cfg.frp_bind_port(), 7000);
    }

    /// LoliaFRP 平台真实下发的配置（`GET /user/frpc/config`，Base64 解出来的原文）。
    /// 这份就是线上报 `missing field local_addr` 的那一份，一字未改。
    const LOLIA_FRPC: &str = r#"
serverAddr = 'cn-hz-2.qwq.fan'
serverPort = 30000
user = '2569'

[metadatas]
token = 'x8p5mo0u8ips3lmohc67r58mejp7uthf'

[[proxies]]
name = 'c0462d9ce7e44bce97e626c4ae880905'
type = 'tcp'
localIP = '127.0.0.1'
localPort = 25565
remotePort = 38725

[proxies.transport]
bandwidthLimit = '25MB'
bandwidthLimitMode = 'server'
"#;

    #[test]
    fn 原版_frp_配置应当可以直接解析() {
        let cfg = parse_client_toml(LOLIA_FRPC).unwrap();

        assert_eq!(cfg.server_addr, "cn-hz-2.qwq.fan");
        assert_eq!(cfg.server_port, 30000);
        assert_eq!(cfg.user, "2569");
        // `[metadatas]` 里的 token 不是认证 token（frp 语义：它只随消息带给服务端）
        assert!(cfg.token.is_empty(), "metadatas.token 不该被当成认证 token");
        // 关键：`[metadatas]` 必须原样进 Login.metas / NewProxy.metas，
        //   否则服务端认不出隧道，只会回「FRPC 配置文件错误」
        assert_eq!(
            cfg.metas.get("token").map(String::as_str),
            Some("x8p5mo0u8ips3lmohc67r58mejp7uthf")
        );

        assert_eq!(cfg.proxies.len(), 1);
        let p = &cfg.proxies[0];
        assert_eq!(p.name, "c0462d9ce7e44bce97e626c4ae880905");
        assert_eq!(p.proxy_type, "tcp");
        // 两段式 localIP/localPort 合并成一段
        assert_eq!(p.local_addr, "127.0.0.1:25565");
        assert_eq!(p.remote_port, 38725);
        // [proxies.transport] bandwidthLimit → 平铺的 bandwidth_limit
        assert_eq!(p.bandwidth_limit, "25MB");
        assert_eq!(p.bandwidth_limit_mode, "server");
        // 代理级 metadatas：这份 Lolia 配置里没有，就该是空的（顶层那份不算）
        assert!(
            p.metas.is_empty(),
            "顶层 [metadatas] 不该跑到代理级 metas 里"
        );
    }

    /// 原版 frp 的 `loginFailExit` 也要认，默认值跟随官方取 `true`。
    ///
    /// 这一项直接决定"启动器能不能看出隧道没起来"，见 `ClientConfig::login_fail_exit`。
    #[test]
    fn login_fail_exit_默认跟随官方取_true() {
        // 没写 → 默认 true（官方 `util.EmptyOr(..., lo.ToPtr(true))`）
        assert!(
            parse_client_toml("server_addr = \"x\"")
                .unwrap()
                .login_fail_exit
        );

        // 原版 frp 写法
        let off = parse_client_toml("server_addr = \"x\"\nloginFailExit = false").unwrap();
        assert!(!off.login_fail_exit);

        // NFrp 原生写法，以及"原生优先"规则
        let native = parse_client_toml("server_addr = \"x\"\nlogin_fail_exit = false").unwrap();
        assert!(!native.login_fail_exit);
        let both =
            parse_client_toml("server_addr = \"x\"\nloginFailExit = true\nlogin_fail_exit = false")
                .unwrap();
        assert!(!both.login_fail_exit, "两种写法混用时应以原生字段为准");
    }

    /// 代理级 `[proxies.metadatas]` 与顶层 `[metadatas]` 是两份互不干扰的数据。
    #[test]
    fn 顶层与代理级_metadatas_各归各的() {
        let text = r#"
serverAddr = "x"
user = "alice"

[metadatas]
token = "login-token"

[[proxies]]
name = "p"
type = "tcp"
localIP = "127.0.0.1"
localPort = 1
remotePort = 2

[proxies.metadatas]
role = "proxy-role"
"#;
        let cfg = parse_client_toml(text).unwrap();
        assert_eq!(
            cfg.metas.get("token").map(String::as_str),
            Some("login-token")
        );
        assert_eq!(
            cfg.proxies[0].metas.get("role").map(String::as_str),
            Some("proxy-role")
        );
        // 不能互相串台
        assert!(!cfg.proxies[0].metas.contains_key("token"));
        assert!(!cfg.metas.contains_key("role"));
    }

    #[test]
    fn frp_现代写法的_auth_与_transport_子表也要认() {
        let text = r#"
serverAddr = "example.com"
serverPort = 7000
logLevel = "debug"

[auth]
token = "s3cret"

[transport]
poolCount = 4
tcpMux = false
protocol = "quic"

[transport.tls]
enable = true
serverName = "example.com"
disableCustomTLSFirstByte = true
trustedCaFile = "ca.pem"
certFile = "client.pem"
keyFile = "client-key.pem"

[[proxies]]
name = "web"
type = "http"
localIP = "10.0.0.5"
localPort = 8080
customDomains = ["a.example.com", "b.example.com"]
httpUser = "u"
httpPwd = "p"
hostHeaderRewrite = "backend"

[proxies.loadBalancer]
group = "g1"
groupKey = "k1"

[proxies.healthCheck]
type = "http"
path = "/healthz"
timeoutSeconds = 5
maxFailed = 2
intervalSeconds = 7
"#;
        let cfg = parse_client_toml(text).unwrap();

        assert_eq!(cfg.token, "s3cret");
        assert_eq!(cfg.log_level, "debug");
        assert_eq!(cfg.pool_count, 4);
        assert!(!cfg.tcp_mux);
        assert_eq!(cfg.transport_protocol, "quic");
        assert!(cfg.tls_enable);
        assert_eq!(cfg.tls_server_name, "example.com");
        assert_eq!(cfg.tls_trusted_ca_file, "ca.pem");
        assert_eq!(cfg.tls_cert_file, "client.pem");
        assert_eq!(cfg.tls_key_file, "client-key.pem");
        // frp 说的是"禁用自定义首字节"，NFrp 说的是"启用" —— 语义相反
        assert!(!cfg.tls_custom_first_byte);

        let p = &cfg.proxies[0];
        assert_eq!(p.local_addr, "10.0.0.5:8080");
        assert_eq!(p.custom_domains, vec!["a.example.com", "b.example.com"]);
        assert_eq!(p.http_user, "u");
        assert_eq!(p.http_pwd, "p");
        assert_eq!(p.host_header_rewrite, "backend");
        assert_eq!(p.group, "g1");
        assert_eq!(p.group_key, "k1");
        assert_eq!(p.health_check_type, "http");
        assert_eq!(p.health_check_url, "/healthz");
        assert_eq!(p.health_check_timeout_s, 5);
        assert_eq!(p.health_check_max_failed, 2);
        assert_eq!(p.health_check_interval_s, 7);
    }

    /// 官方：`healthCheck.httpHeaders` 必须被识别。
    ///
    /// 官方 `HealthCheckConfig.HTTPHeaders` 用于需要鉴权的健康检查端点。
    /// 在支持它之前，这类端点一律探测失败 —— 表现为"服务明明活着，
    /// 客户端却判定它不健康、把流量摘掉"。
    #[test]
    fn 官方的_healthcheck_httpheaders_能被解析() {
        let text = r#"
serverAddr = "127.0.0.1"
serverPort = 17000

[[proxies]]
name = "api"
type = "tcp"
localIP = "10.0.0.5"
localPort = 8080

[proxies.healthCheck]
type = "http"
path = "/healthz"
intervalSeconds = 5

[[proxies.healthCheck.httpHeaders]]
name = "Authorization"
value = "Bearer secret-token"

[[proxies.healthCheck.httpHeaders]]
name = "X-Health-Source"
value = "nfrp"
"#;
        let cfg = parse_client_toml(text).expect("官方写法应当能解析");
        let p = &cfg.proxies[0];

        assert_eq!(p.health_check_type, "http");
        assert_eq!(p.health_check_url, "/healthz");
        assert_eq!(
            p.health_check_http_headers.len(),
            2,
            "两个 httpHeaders 都该被搬过来，实际：{:?}",
            p.health_check_http_headers
        );
        assert_eq!(p.health_check_http_headers[0].name, "Authorization");
        assert_eq!(p.health_check_http_headers[0].value, "Bearer secret-token");
        assert_eq!(p.health_check_http_headers[1].name, "X-Health-Source");
        assert_eq!(p.health_check_http_headers[1].value, "nfrp");
    }

    /// Round 29：普通 `http` 代理的 `requestHeaders.set` / `responseHeaders.set`
    /// 不能再在 normalize 后丢弃；要进 ProxyConfig（并由 NewProxy 发到服务端）。
    #[test]
    fn 官方_http_代理的_requestheaders_与_responseheaders_set_被保留() {
        let text = r#"
serverAddr = "127.0.0.1"
serverPort = 17000

[[proxies]]
name = "web"
type = "http"
customDomains = ["example.com"]
localPort = 8080
[proxies.requestHeaders.set]
X-From-Config = "request-value"
[proxies.responseHeaders.set]
X-From-Config = "response-value"
"#;
        let cfg = parse_client_toml(text).expect("官方 HeaderOperations 写法应能解析");
        let p = &cfg.proxies[0];
        assert_eq!(
            p.request_headers.get("X-From-Config").map(String::as_str),
            Some("request-value")
        );
        assert_eq!(
            p.response_headers.get("X-From-Config").map(String::as_str),
            Some("response-value")
        );
        let wire = crate::frp::msg::NewProxy::from_config(p, "");
        assert_eq!(
            wire.headers.get("X-From-Config").map(String::as_str),
            Some("request-value")
        );
        assert_eq!(
            wire.response_headers
                .get("X-From-Config")
                .map(String::as_str),
            Some("response-value")
        );
    }

    /// 不配 `httpHeaders` 时应当是空表，而不是报错。
    #[test]
    fn 没配_httpheaders_时是空表() {
        let text = r#"
serverAddr = "127.0.0.1"
serverPort = 17000

[[proxies]]
name = "api"
type = "tcp"
localIP = "10.0.0.5"
localPort = 8080

[proxies.healthCheck]
type = "http"
path = "/healthz"
"#;
        let cfg = parse_client_toml(text).expect("应当能解析");
        assert!(
            cfg.proxies[0].health_check_http_headers.is_empty(),
            "没配 httpHeaders 时必须是空表"
        );
    }

    #[test]
    fn nfrp_原生写法完全不受影响() {
        let text = r#"
server_addr = "127.0.0.1"
server_port = 17000
token = "t"

[[proxies]]
name = "ssh"
type = "tcp"
local_addr = "127.0.0.1:22"
remote_port = 6000
"#;
        let cfg = parse_client_toml(text).unwrap();
        assert_eq!(cfg.server_addr, "127.0.0.1");
        assert_eq!(cfg.proxies[0].local_addr, "127.0.0.1:22");
    }

    #[test]
    fn 两种写法混用时以_nfrp_原生字段为准() {
        let text = r#"
serverAddr = "frp.example.com"
server_addr = "native.example.com"
serverPort = 7000

[[proxies]]
name = "mix"
type = "tcp"
local_addr = "1.1.1.1:11"
localIP = "2.2.2.2"
localPort = 22
"#;
        let cfg = parse_client_toml(text).unwrap();
        // `server_addr` 已存在 → 保留原生值，丢弃 serverAddr
        assert_eq!(cfg.server_addr, "native.example.com");
        // `local_addr` 已存在 → 保留原生值，忽略 localIP/localPort
        assert_eq!(cfg.proxies[0].local_addr, "1.1.1.1:11");
    }

    #[test]
    fn ipv6_地址合并要加方括号() {
        let text = r#"
server_addr = "x"
[[proxies]]
name = "v6"
type = "tcp"
localIP = "::1"
localPort = 22
remote_port = 1
"#;
        let cfg = parse_client_toml(text).unwrap();
        assert_eq!(cfg.proxies[0].local_addr, "[::1]:22");
    }

    #[test]
    fn visitors_里的_frp_键名也能认() {
        let text = r#"
server_addr = "x"
[[visitors]]
name = "v"
type = "xtcp"
serverName = "p2p-echo"
serverUser = "alice"
secretKey = "sk"
bindAddr = "127.0.0.1"
bindPort = 9001
"#;
        let cfg = parse_client_toml(text).unwrap();
        let v = &cfg.visitors[0];
        assert_eq!(v.server_name, "p2p-echo");
        assert_eq!(v.server_user, "alice");
        assert_eq!(v.secret_key, "sk");
        assert_eq!(v.bind_addr, "127.0.0.1");
        assert_eq!(v.bind_port, 9001);
    }

    /// 回归：官方 `frpc_full_example.toml` 的 `vnet-visitor` 写的是 `bindPort = -1`，
    /// 官方语义为"不监听本地端口"。这里用 `u16` 会让**整份官方配置解析失败**。
    #[test]
    fn visitor_的_bind_port_接受官方的负数写法() {
        let text = r#"
server_addr = "x"
[[visitors]]
name = "vnet-visitor"
type = "stcp"
serverName = "vnet-server"
secretKey = "your-secret-key"
bindPort = -1
"#;
        let cfg = parse_client_toml(text).expect("官方的 bindPort = -1 必须能解析");
        assert_eq!(cfg.visitors[0].bind_port, -1);
        assert!(cfg.visitors[0].bind_port <= 0, "负数表示不监听");
    }

    /// 官方整份 `frpc_full_example.toml` 里 visitor 之外还有 `bindPort = -1` 之外的坑，
    /// 这里只锁"解析阶段不被 u16 拦住"这一条 —— 用官方原文里的那一段做逐字回归。
    #[test]
    fn 官方示例里的_visitors_段能整体解析() {
        let text = r#"
serverAddr = "x"
serverPort = 7000

[[visitors]]
name = "secret_tcp_visitor"
type = "stcp"
serverName = "secret_tcp"
secretKey = "abcdefg"
bindAddr = "127.0.0.1"
bindPort = 9000

[[visitors]]
name = "vnet-visitor"
type = "stcp"
serverName = "vnet-server"
secretKey = "your-secret-key"
bindPort = -1
"#;
        let cfg = parse_client_toml(text).expect("官方 visitors 段必须能整体解析");
        assert_eq!(cfg.visitors.len(), 2);
        let ports: Vec<i32> = cfg.visitors.iter().map(|v| v.bind_port).collect();
        assert_eq!(ports, vec![9000, -1]);
    }

    #[test]
    fn 插件代理省略本机地址时按_frp_默认值补齐() {
        let text = r#"
server_addr = "x"
[[proxies]]
name = "socks"
type = "tcp"
remote_port = 1080
[proxies.plugin]
type = "socks5"
"#;
        let cfg = parse_client_toml(text).unwrap();
        assert_eq!(cfg.proxies[0].plugin, "socks5");
        assert_eq!(cfg.proxies[0].local_addr, "127.0.0.1:0");
    }

    #[test]
    fn 原版_frps_配置的默认写法也要能解析() {
        let text = r#"
bindAddr = "0.0.0.0"
bindPort = 7000
logLevel = "info"
vhostHTTPPort = 8080
subdomainHost = "example.com"

[auth]
token = "st"

[transport.tls]
force = true
certFile = "server.pem"
keyFile = "server-key.pem"
trustedCaFile = "ca.pem"

[webServer]
port = 7500
user = "admin"
password = "pw"
"#;
        let cfg = parse_server_toml(text).unwrap();
        assert_eq!(cfg.bind_addr, "0.0.0.0");
        // frp 的 bindPort 是"控制+工作同端口"，对应 NFrp 的 bind_port
        assert_eq!(cfg.bind_port, Some(7000));
        assert_eq!(cfg.token, "st");
        assert_eq!(cfg.vhost_http_port, Some(8080));
        assert_eq!(cfg.subdomain_host, "example.com");
        assert!(cfg.tls_force);
        assert_eq!(cfg.tls_cert_file, "server.pem");
        assert_eq!(cfg.tls_key_file, "server-key.pem");
        assert_eq!(cfg.tls_trusted_ca_file, "ca.pem");
        assert_eq!(cfg.dashboard_port, Some(7500));
        assert_eq!(cfg.dashboard_user, "admin");
        assert_eq!(cfg.dashboard_pwd, "pw");
    }

    /// 官方文档与 `frps_full_example.toml` 里写的是 `subDomainHost`（大写 D）。
    ///
    /// 官方 frp 读配置是 `toml → json → json.Unmarshal`，Go 的 `encoding/json`
    /// 匹配字段名走 `strings.EqualFold`（**大小写不敏感**），所以这几种写法官方都认。
    /// NFrp 早期只做精确匹配 → 官方写法被当成未知键静默丢掉，真机对拍表现为客户端报
    /// 「代理注册失败：客户端用了 subdomain，但服务端未配置 subdomain_host」
    /// （复现脚本：`tmp/interop_subdomain.py`）。
    #[test]
    fn 官方文档里的_subdomain_host_大小写变体都要认() {
        for key in [
            "subDomainHost",
            "subdomainHost",
            "SubDomainHost",
            "SUBDOMAINHOST",
        ] {
            let text = format!("bindPort = 7000\n{} = \"example.com\"\n", key);
            let cfg = parse_server_toml(&text).unwrap();
            assert_eq!(cfg.subdomain_host, "example.com", "服务端键 {key} 未被识别");
            assert!(
                cfg.unsupported_fields.is_empty(),
                "服务端键 {key} 不该被当成未实现字段"
            );
        }
    }

    /// 两套写法同时出现时，**NFrp 原生键优先**（只补不覆盖），
    /// 且不能撞出 serde 的 "duplicate field"。
    #[test]
    fn 原生键优先于_frp_键的大小写变体() {
        let text = "bindPort = 7000\nsubdomain_host = \"native.com\"\n\
                    subDomainHost = \"frp.com\"\n";
        let cfg = parse_server_toml(text).unwrap();
        assert_eq!(cfg.subdomain_host, "native.com");
    }

    /// 客户端侧的分子表路径（`[transport.tls]`）同样要折叠大小写。
    #[test]
    fn 客户端分子表路径的键名也折叠大小写() {
        let text = r#"
serverAddr = "x"
serverPort = 7000
[Transport]
protocol = "kcp"
[Transport.TLS]
enable = true
"#;
        let cfg = parse_client_toml(text).unwrap();
        assert_eq!(cfg.transport_protocol, "kcp");
        assert!(cfg.tls_enable);
    }

    /// 已实现字段必须能读进来，且**不能**再被误报成“未实现”。
    ///
    /// `PprofEnable` 是官方 `webServer.pprofEnable` 的顶层写法（老版本
    /// frps 也认）；这里同时验证大小写不敏感。历史上 `AllowPorts` /
    /// `ProxyBindAddr` / `QuicBindPort` 也当过这个测试的主角，实现后都应
    /// 从“未实现”清单里删掉 —— 否则会出现反向的假警报。
    #[test]
    fn 已实现字段不再误报未实现且折叠大小写() {
        let text = "bindPort = 7000\nPprofEnable = true\n";
        let cfg = parse_server_toml(text).unwrap();
        assert!(cfg.pprof_enable);
        assert!(
            cfg.unsupported_fields.is_empty(),
            "PprofEnable 已实现，不应再报告未实现：{:?}",
            cfg.unsupported_fields
        );
    }

    /// `quicBindPort` 已实现 —— 必须能真正读进来，
    /// 且**不再**出现在"未实现"清单里。
    ///
    /// 官方语义：配了就开一个**独立** UDP 端口，与 `bindPort` 无关。
    #[test]
    fn quicbindport_已实现且能读进来() {
        // 官方 camelCase 写法
        let cfg = parse_server_toml("bindPort = 7000\nquicBindPort = 7101\n").unwrap();
        assert_eq!(
            cfg.quic_bind_port,
            Some(7101),
            "quicBindPort 必须读进 quic_bind_port"
        );
        assert!(
            cfg.unsupported_fields.is_empty(),
            "实现了就不能再报未实现，实际：{:?}",
            cfg.unsupported_fields
        );

        // NFrp 的 snake_case 写法也要认
        let cfg2 = parse_server_toml("bind_port = 7000\nquic_bind_port = 7102\n").unwrap();
        assert_eq!(cfg2.quic_bind_port, Some(7102));

        // 不配就是 None（旧行为：`transport_protocol = quic` 时才用 bindPort）
        let cfg3 = parse_server_toml("bind_port = 7000\n").unwrap();
        assert_eq!(cfg3.quic_bind_port, None);
    }

    /// 这批客户端字段已实现 —— 既不能再被报"未实现"，
    /// 值也要真的落到配置里（含官方 camelCase 写法）。
    #[test]
    fn 批次1客户端字段读到值且不再报未实现() {
        let raw = r#"
serverAddr = "example.com"
serverPort = 7000

[transport]
dialServerTimeout = 7
connectServerLocalIP = "192.168.1.5"

[log]
disablePrintColor = true

[[proxies]]
name = "p-off"
type = "tcp"
localIP = "127.0.0.1"
localPort = 22
remotePort = 6000
enabled = false

[[proxies]]
name = "p-on"
type = "tcp"
localIP = "127.0.0.1"
localPort = 23
remotePort = 6001
annotations = { "example.com/team" = "infra" }

[[visitors]]
name = "v-off"
type = "stcp"
serverName = "target"
secretKey = "k"
enabled = false
"#;
        let cfg = crate::config::parse_client(raw).unwrap();
        assert!(
            cfg.unsupported_fields.is_empty(),
            "不该再报未实现：{:?}",
            cfg.unsupported_fields
        );
        assert_eq!(cfg.dial_server_timeout, 7);
        assert_eq!(cfg.connect_server_local_ip, "192.168.1.5");
        assert!(cfg.disable_print_color);
        // enabled = false 的代理 / 访客在解析期被摘掉（官方 FilterClientConfigurers）
        assert_eq!(cfg.proxies.len(), 1, "禁用的代理不该留下");
        assert_eq!(cfg.proxies[0].name, "p-on");
        assert_eq!(
            cfg.proxies[0]
                .annotations
                .get("example.com/team")
                .map(String::as_str),
            Some("infra")
        );
        assert!(cfg.visitors.is_empty(), "禁用的访客不该留下");
    }

    /// 服务端四个字段（proxyBindAddr / userConnTimeout /
    /// maxPoolCount / disablePrintColor）同样要读进来且不报未实现。
    #[test]
    fn 批次1服务端字段读到值且不再报未实现() {
        let raw = r#"
bindAddr = "0.0.0.0"
bindPort = 7000
proxyBindAddr = "192.168.1.5"
userConnTimeout = 3

[transport]
maxPoolCount = 4

[log]
disablePrintColor = true
"#;
        let cfg = parse_server_toml(raw).unwrap();
        assert!(
            cfg.unsupported_fields.is_empty(),
            "不该再报未实现：{:?}",
            cfg.unsupported_fields
        );
        assert_eq!(cfg.proxy_bind_addr, "192.168.1.5");
        assert_eq!(cfg.effective_proxy_bind_addr(), "192.168.1.5");
        assert_eq!(cfg.user_conn_timeout(), std::time::Duration::from_secs(3));
        assert_eq!(cfg.max_pool_count, 4);
        assert!(cfg.disable_print_color);
    }

    /// keepalive 组四个字段（客户端 `dialServerKeepalive` /
    /// `tcpMuxKeepaliveInterval`，服务端 `tcpMuxKeepaliveInterval` /
    /// `tcpKeepalive`）既能读官方 camelCase 写法，也不再被报"未实现"。
    #[test]
    fn 批次2keepalive字段读到值且不再报未实现() {
        let c = r#"
serverAddr = "example.com"
serverPort = 7000

[transport]
dialServerKeepalive = 111
tcpMuxKeepaliveInterval = 22
"#;
        let cfg = crate::config::parse_client(c).unwrap();
        assert!(
            cfg.unsupported_fields.is_empty(),
            "不该再报未实现：{:?}",
            cfg.unsupported_fields
        );
        assert_eq!(cfg.dial_server_keepalive, 111);
        assert_eq!(cfg.tcp_mux_keepalive_interval, 22);

        let s = r#"
bindAddr = "0.0.0.0"
bindPort = 7000

[transport]
tcpMuxKeepaliveInterval = 33
tcpKeepalive = 444
"#;
        let cfg = parse_server_toml(s).unwrap();
        assert!(
            cfg.unsupported_fields.is_empty(),
            "不该再报未实现：{:?}",
            cfg.unsupported_fields
        );
        assert_eq!(cfg.tcp_mux_keepalive_interval, 33);
        assert_eq!(cfg.tcp_keepalive, 444);
    }

    /// 默认值取官方（7200 / 30 / 30 / 7200），不写就是这四档；
    /// 显式写 `0` 保持"关闭"的原意，不被折算成官方默认。
    #[test]
    fn 批次2keepalive默认值与零语义() {
        let cfg = crate::config::parse_client("serverAddr = \"x\"\n").unwrap();
        assert_eq!(cfg.dial_server_keepalive, 7200);
        assert_eq!(cfg.tcp_mux_keepalive_interval, 30);

        let cfg = parse_server_toml("bindPort = 7000\n").unwrap();
        assert_eq!(cfg.tcp_mux_keepalive_interval, 30);
        assert_eq!(cfg.tcp_keepalive, 7200);

        // 0 = 关闭（不复刻官方 EmptyOr 的 0→默认 折算）
        let cfg = crate::config::parse_client(
            "serverAddr = \"x\"\n[transport]\ndialServerKeepalive = 0\ntcpMuxKeepaliveInterval = 0\n",
        )
        .unwrap();
        assert_eq!(cfg.dial_server_keepalive, 0);
        assert_eq!(cfg.tcp_mux_keepalive_interval, 0);
        let cfg = parse_server_toml(
            "bindPort = 7000\n[transport]\ntcpMuxKeepaliveInterval = 0\ntcpKeepalive = 0\n",
        )
        .unwrap();
        assert_eq!(cfg.tcp_mux_keepalive_interval, 0);
        assert_eq!(cfg.tcp_keepalive, 0);
    }

    /// 官方 0.71 新增的四个服务端字段：`pprofEnable`、
    /// `natholeAnalysisDataReserveHours`、`[[httpPlugins]]`、
    /// `[sshTunnelGateway]`。它们不只是“能解析”，还必须真的落到运行时字段。
    #[test]
    fn 官方071新增服务端字段全部读入() {
        let raw = r#"
bindAddr = "127.0.0.1"
bindPort = 7000
pprofEnable = true
natholeAnalysisDataReserveHours = 12

[[httpPlugins]]
name = "auth"
addr = "127.0.0.1:9000"
path = "/handler"
ops = ["Login", "NewProxy"]
tlsVerify = true

[sshTunnelGateway]
bindPort = 2200
privateKeyFile = "/tmp/host_key"
autoGenPrivateKeyPath = "/tmp/autogen"
authorizedKeysFile = "/tmp/authorized_keys"
"#;
        let cfg = parse_server_toml(raw).unwrap();
        assert!(cfg.pprof_enable);
        assert_eq!(cfg.nathole_analysis_data_reserve_hours, 12);
        assert_eq!(cfg.http_plugins.len(), 1);
        assert_eq!(cfg.http_plugins[0].name, "auth");
        assert_eq!(cfg.http_plugins[0].ops, vec!["Login", "NewProxy"]);
        assert!(cfg.http_plugins[0].tls_verify);
        assert_eq!(cfg.ssh_tunnel_gateway.bind_port, 2200);
        assert_eq!(
            cfg.ssh_tunnel_gateway.authorized_keys_file,
            "/tmp/authorized_keys"
        );
        assert!(cfg.unsupported_fields.is_empty());
    }

    /// `webServer.pprofEnable` 的旧写法（官方文档把它列在 `[webServer]` 下）
    /// 也要 hoist 到顶层，且大小写不敏感。
    #[test]
    fn web_server_pprof_enable也能读() {
        let cfg = parse_server_toml(
            "bindPort = 7000\n[webServer]\nPprofEnable = true\nassetsDir = \"/srv/www\"\n",
        )
        .unwrap();
        assert!(cfg.pprof_enable);
        assert_eq!(cfg.assets_dir, "/srv/www");
        assert!(cfg.unsupported_fields.is_empty());
    }

    /// `proxyBindAddr` 留空时跟随 `bind_addr`（官方 `Complete()` 语义），
    /// 保证默认配置下行为与老版本完全一致。
    #[test]
    fn 代理绑定地址留空跟随_bind_addr() {
        let cfg = parse_server_toml("bindAddr = \"10.0.0.1\"\nbindPort = 7000\n").unwrap();
        assert_eq!(cfg.proxy_bind_addr, "");
        assert_eq!(cfg.effective_proxy_bind_addr(), "10.0.0.1");
    }

    /// `userConnTimeout = 0` 按官方 `EmptyOr` 口径折算为默认 10 秒（不是"不限"）。
    #[test]
    fn user_conn_timeout_零折算为官方默认() {
        let cfg = parse_server_toml("bindPort = 7000\n").unwrap();
        assert_eq!(cfg.user_conn_timeout(), std::time::Duration::from_secs(10));
        let cfg = parse_server_toml("bindPort = 7000\nuserConnTimeout = 0\n").unwrap();
        assert_eq!(cfg.user_conn_timeout(), std::time::Duration::from_secs(10));
    }

    /// 注解键按官方 `ValidateAnnotations` 口径校验：合法键放行（大写折叠、
    /// 前缀 `x/y` 都算合法），非法键与超限总大小报错。
    #[test]
    fn 注解键按官方口径校验() {
        let ok = r#"
serverAddr = "example.com"
[[proxies]]
name = "p"
type = "tcp"
localIP = "127.0.0.1"
localPort = 22
remotePort = 6000
annotations = { "example.com/Team_Name" = "a", "Key" = "b" }
"#;
        let cfg = crate::config::parse_client(ok).unwrap();
        assert_eq!(cfg.proxies.len(), 1);

        let bad = r#"
serverAddr = "example.com"
[[proxies]]
name = "p"
type = "tcp"
localIP = "127.0.0.1"
localPort = 22
remotePort = 6000
annotations = { "has space" = "x" }
"#;
        let err = crate::config::parse_client(bad).unwrap_err().to_string();
        assert!(err.contains("注解"), "报错应点名注解键：{err}");

        let too_big = format!(
            r#"
serverAddr = "example.com"
[[proxies]]
name = "p"
type = "tcp"
localIP = "127.0.0.1"
localPort = 22
remotePort = 6000
annotations = {{ "k" = "{}" }}
"#,
            "a".repeat(256 * 1024)
        );
        let err = crate::config::parse_client(&too_big)
            .unwrap_err()
            .to_string();
        assert!(err.contains("256"), "超限报错要给出上限：{err}");
    }

    /// 禁用条目的校验时机与官方一致：**解码类**错误（未知类型）照旧报
    /// （官方在解码阶段就拦），**结构化**校验（tcpmux / 注解）跳过
    /// （官方校验发生在 enabled 过滤之后）。
    #[test]
    fn 禁用条目的校验时机与官方一致() {
        // ① 禁用 + 未知代理类型 ⇒ 依然报错
        let raw = r#"
serverAddr = "example.com"
[[proxies]]
name = "p"
type = "tunnel"
localIP = "127.0.0.1"
localPort = 22
enabled = false
"#;
        assert!(
            crate::config::parse_client(raw).is_err(),
            "未知类型在官方解码阶段就报错，enabled = false 不能让它合法"
        );

        // ② 禁用 + tcpmux 缺约束 ⇒ 放行（过滤后才校验）
        let raw = r#"
serverAddr = "example.com"
[[proxies]]
name = "p"
type = "tcpmux"
localIP = "127.0.0.1"
localPort = 22
enabled = false
"#;
        let cfg = crate::config::parse_client(raw).unwrap();
        assert!(cfg.proxies.is_empty(), "禁用条目应被摘掉而不是报错");
    }

    /// 已实现的字段即使写成**别的大小写**也不能再被误报。
    #[test]
    fn 已实现的字段换个大小写也不报未实现() {
        let text = "bindPort = 7000\nAllowPorts = [{ single = 8443 }]\nMaxPortsPerClient = 3\n";
        let cfg = parse_server_toml(text).unwrap();
        assert!(
            cfg.unsupported_fields.is_empty(),
            "实际：{:?}",
            cfg.unsupported_fields
        );
        assert!(cfg.port_allowed(8443));
        assert_eq!(cfg.max_ports_per_client, 3);
    }

    /// `transport.tls.certFile` 已实现，但 `webServer.tls.certFile` 没有；
    /// 两者同名，必须按路径区分，不能因为前者实现就把后者一起“洗白”。
    #[test]
    fn 面板_tls_字段已经实现所以不再报未实现() {
        // `webServer.tls.certFile` / `keyFile` 已经真正实现了
        // （面板 HTTPS：rustls 包装 dashboard / client web 的监听器，
        //   并在 HTTPS 响应上带 HSTS）。
        //
        // 这条测试原来断言"仍要报未实现" —— 实现之后必须反过来，
        // 否则会出现"功能可用却告警说没实现"的反向假警报。
        let cfg = parse_server_toml(
            "[webServer.tls]\ncertFile = \"server.crt\"\nkeyFile = \"server.key\"\n",
        )
        .unwrap();

        assert!(
            !cfg.unsupported_fields
                .iter()
                .any(|f| f.starts_with("webServer.tls.")),
            "实现之后不该再报未实现：{:?}",
            cfg.unsupported_fields
        );

        // 而且值要真的落到配置里（不是"不报错但也没读进去"）
        let (cert, key) = cfg
            .web_tls()
            .files()
            .expect("cert/key 成对，不该报错")
            .expect("两个都配了，应当有值");
        assert_eq!(cert, "server.crt");
        assert_eq!(key, "server.key");
    }

    /// Stage 5 降级（Phaedra 不可得）：定向变异，只要求**不 panic**。
    ///
    /// 这不是覆盖率 fuzz，也不声称发现了多少问题；它只把"解析器遇到
    /// 任意截断/拼接/乱码 TOML 时会不会把进程带崩"变成可重复的门。
    /// 断言故意很弱：`Ok` / `Err` 都接受，panic 就失败。
    #[test]
    fn 定向变异配置不应_panic() {
        let seeds = [
            r#"
serverAddr = "127.0.0.1"
serverPort = 7000
token = "t"
[transport.tls]
enable = true
serverName = "x"
[[proxies]]
name = "web"
type = "tcp"
localIP = "127.0.0.1"
localPort = 8080
remotePort = 18080
"#,
            r#"
bindAddr = "0.0.0.0"
bindPort = 7000
vhostHTTPPort = 8080
[auth]
method = "token"
token = "t"
[transport.tls]
force = true
"#,
            r#"
serverAddr = "x"
[[visitors]]
name = "v"
type = "stcp"
serverName = "s"
secretKey = "k"
bindAddr = "127.0.0.1"
bindPort = 9000
"#,
        ];
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for seed in seeds {
            for _ in 0..400 {
                let mut bytes = seed.as_bytes().to_vec();
                match next() % 3 {
                    0 if !bytes.is_empty() => {
                        let i = (next() as usize) % bytes.len();
                        bytes[i] = (next() % 0x7f) as u8;
                    }
                    1 if !bytes.is_empty() => {
                        let i = (next() as usize) % bytes.len();
                        bytes.remove(i);
                    }
                    _ => {
                        let i = (next() as usize) % (bytes.len() + 1);
                        bytes.insert(i, (next() % 0x7f) as u8);
                    }
                }
                // 只喂合法 UTF-8；非法字节序列由 TOML 解析器直接拒绝，
                // 不在本测试的断言范围内（那属于字节层 fuzz）。
                let text = String::from_utf8_lossy(&bytes);
                let _ = parse_client_toml(&text);
                let _ = parse_server_toml(&text);
            }
        }
    }

    #[test]
    fn use_system_ca_parses_from_official_transport_and_is_validated_like_official() {
        let cfg = parse_client_toml(
            "serverAddr = \"example.com\"\n[transport.tls]\nenable = true\nuseSystemCa = true\n",
        )
        .unwrap();
        assert!(
            cfg.tls_use_system_ca,
            "useSystemCa 必须从 transport.tls 搬到字段并生效"
        );
        assert!(
            cfg.unsupported_fields.is_empty(),
            "已实现的键不能再报未实现"
        );

        // wss 自带 TLS，官方允许 useSystemCa（即便 transport.tls.enable=false）。
        let wss = parse_client_toml(
            "serverAddr = \"example.com\"\n[transport]\nprotocol = \"wss\"\n[transport.tls]\nuseSystemCa = true\n",
        )
        .unwrap();
        assert!(wss.tls_use_system_ca);

        let err = parse_client_toml(
            "serverAddr = \"example.com\"\n[transport.tls]\nenable = false\nuseSystemCa = true\n",
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("useSystemCa"), "{err}");
        assert!(err.contains("transport.tls.enable"), "{err}");

        // 服务端只允许它出现在 frpc 的 transport.tls。
        let err = parse_server_toml("[transport.tls]\nuseSystemCa = true\n")
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("only supported in frpc transport.tls"),
            "{err}"
        );

        let err = parse_client_toml(
            "serverAddr = \"example.com\"\n[webServer.tls]\nuseSystemCa = true\n",
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("webServer.tls.useSystemCa"), "{err}");
    }
}
