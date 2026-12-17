//! 配置解析入口与 frp 兼容层。
//!
//! 职责：`default_config_path`、glob 匹配、`includes` 单文件解析，以及 `parse_client` / `parse_server` / `parse_client_toml` / `parse_server_toml` 与插件类型清单。
//! 并发/所有权契约：纯解析函数，无锁、无共享可变状态；只读传入的文本，不写文件、不改全局状态。
//! 不变量：支持清单与插件判定**只在本模块定义**（`SUPPORTED_*` / `plugin_key`），其他模块必须复用而不是另写一套。

use std::path::{Path, PathBuf};

use crate::error::Result;
use serde::de::DeserializeOwned;

use super::client::{ClientConfig, MetricsServerConfig, WebServerConfig, WebTlsConfig};
use super::server::ServerConfig;
use super::template::render_config_template;
use super::validate::{
    reject_duplicate_names, reject_structured_proxy, reject_unimplemented_types,
};

fn validate_client_tls_trust(cfg: &ClientConfig) -> Result<()> {
    // 官方 0.72.1 `validateTransportConfig`：wss 自始至终启用 TLS，其余
    // 协议必须显式开启 transport.tls.enable 才能要求系统 CA 校验。
    if cfg.tls_use_system_ca
        && !cfg.tls_enable
        && !cfg.transport_protocol.eq_ignore_ascii_case("wss")
    {
        return Err(crate::error::Error::Protocol(
            "transport.tls.useSystemCa requires transport.tls.enable to be true unless transport.protocol is wss"
                .to_string(),
        ));
    }
    if cfg.web_server.tls.use_system_ca {
        return Err(crate::error::Error::Protocol(
            "webServer.tls.useSystemCa is only supported in frpc transport.tls".to_string(),
        ));
    }
    validate_web_and_metrics_server_tls(&cfg.web_server, &cfg.metrics_server)?;
    Ok(())
}

fn validate_server_tls_trust(cfg: &ServerConfig) -> Result<()> {
    if cfg.tls_use_system_ca {
        return Err(crate::error::Error::Protocol(
            "transport.tls.useSystemCa is only supported in frpc transport.tls".to_string(),
        ));
    }
    if cfg.web_server.tls.use_system_ca {
        return Err(crate::error::Error::Protocol(
            "webServer.tls.useSystemCa is only supported in frpc transport.tls".to_string(),
        ));
    }
    validate_web_and_metrics_server_tls(&cfg.web_server, &cfg.metrics_server)?;
    Ok(())
}

fn validate_http_tls_pair(tls: &WebTlsConfig, field: &str) -> Result<()> {
    if tls.is_configured() && (tls.cert_file.trim().is_empty() || tls.key_file.trim().is_empty()) {
        return Err(crate::error::Error::Protocol(format!(
            "{field}.tls.certFile and {field}.tls.keyFile must both be specified when tls is enabled"
        )));
    }
    Ok(())
}

fn validate_web_and_metrics_server_tls(
    web: &WebServerConfig,
    metrics: &MetricsServerConfig,
) -> Result<()> {
    validate_http_tls_pair(&web.tls, "webServer")?;
    if metrics.tls.use_system_ca {
        return Err(crate::error::Error::Protocol(
            "metricsServer.tls.useSystemCa is only supported in frpc transport.tls".to_string(),
        ));
    }
    validate_http_tls_pair(&metrics.tls, "metricsServer")?;
    if metrics.port > 0
        && web.port > 0
        && metrics.port == web.port
        && metrics.effective_addr() == web.effective_addr()
    {
        return Err(crate::error::Error::Protocol(
            "metricsServer.addr:port conflicts with webServer.addr:port".to_string(),
        ));
    }
    Ok(())
}

/// 配置文件默认路径：当前工作目录下的 `file_name`。
///
/// 用 `PathBuf::join` 拼接，不硬编码任何路径分隔符。
pub fn default_config_path(file_name: impl AsRef<Path>) -> PathBuf {
    std::env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join(file_name)
}

// ---------------------------------------------------------------------------
// 带原版 frp 兼容的解析入口
// ---------------------------------------------------------------------------

/// 解析客户端配置文本，**自动识别 TOML / legacy INI**。
///
/// 嗅探顺序与官方 frp 一致（`pkg/config/load.go` 的 `LoadClientConfigResult`）：
/// 先看是不是 legacy INI（能解析出 `[common]` 段），不是才按 TOML 走。
/// 判定逻辑见 [`crate::frp_legacy::is_legacy_ini`]。
///
/// 之所以不能只看扩展名：各种面板 / 启动器把配置写到哪个后缀是它们自己的事
/// （樱花就把同一份隧道同时给 `.ini` 和 `.toml` 两份），而官方 frp 也确实是
/// 按**内容**判定的。
///
/// ---
///
/// shell 风格的通配匹配，语义对齐 Go 的 `filepath.Match`（只处理文件名，不含路径）。
///
/// 支持：
/// * `*` —— 匹配任意长度（含空）的字符序列，**不跨** `/`（这里只看文件名，不含 `/`）；
/// * `?` —— 匹配恰好一个字符；
/// * `[...]` —— 字符集（`[abc]` / `[a-z]` / `[^abc]`），与 Go 一致；
/// * 其余字符按字面匹配。
///
/// 为什么不引 `glob` crate：这里只需要"文件名级"匹配（官方也是
/// `filepath.Match(目录+basename, 候选文件)`，跨目录的递归由调用方遍历完成），
/// 为了这一个函数拉一个新依赖不划算 —— 而且自己写才能精确复刻 Go 的边界行为
/// （比如 `*` 不匹配 `/`、`[` 未闭合时按字面处理）。
pub(super) fn glob_match(pattern: &str, name: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let n: Vec<char> = name.chars().collect();
    glob_inner(&p, &n)
}

/// 官方默认 `strict` 解码：任何被 serde 忽略的字段都必须拒绝。
///
/// normalize 阶段已经把官方已知、但 NFrp 暂未实现 / 需要搬到平铺字段的项
/// 显式校验并摘掉（见 `frp_config` 的 `normalize_*`）；走到这里还剩下的未知
/// 字段，都是真正的拼写错误或未支持字段。
fn deserialize_strict<T: DeserializeOwned>(value: &toml::Value, kind: &str) -> Result<T> {
    let mut ignored = Vec::new();
    let parsed: T = serde_ignored::deserialize(value.clone(), |path| {
        ignored.push(path.to_string());
    })
    .map_err(|e| crate::error::Error::Protocol(format!("{kind} config: {e}")))?;
    if let Some(path) = ignored.first() {
        return Err(crate::error::Error::Protocol(format!(
            "invalid {kind} config: unknown field `{path}`"
        )));
    }
    Ok(parsed)
}

/// 解析一份 `includes` 引用的配置文件。
///
/// # 为什么不能直接用 [`parse_client`]
///
/// `parse_client` 对主配置要求 `serverAddr` 必填（合理的：客户端总得知道连
/// 哪儿）。但 `includes` 文件**通常只写 `[[proxies]]`** —— 按官方语义它的
/// 其它字段本来就该被忽略（`LoadAdditionalClientConfigs` 只取
/// `cfg.Proxies` / `cfg.Visitors`）。
///
/// 所以这里先补一个占位 `serverAddr` 再走正常解析，解析完把占位值连同
/// 其它字段一起丢掉 —— 调用方只取 `proxies` / `visitors`。
///
/// 用"补占位"而不是"另写一套宽松解析器"：`parse_client` 里还有
/// `enabled` 过滤、未实现类型拒绝、结构化校验等一整套逻辑，
/// 复制一份迟早两边走偏（本项目已经吃过"同一语义写两遍只加固一遍"的亏）。
pub(super) fn parse_include_file(raw: &str) -> Result<ClientConfig> {
    // 与上游 `LoadAdditionalClientConfigs` → `LoadConfigureFromFile` 一致：
    // include 文件同样先做 Go 模板渲染，再嗅探 INI / TOML。
    let rendered = render_config_template(raw)?;
    let raw = rendered.as_str();
    // legacy INI 的 includes 由它自己的 `[common]` 段承载，这里只处理 TOML。
    if crate::frp_legacy::is_legacy_ini(raw) {
        // 官方 legacy includes 文件通常只有代理段（如 [ssh]），没有
        // [common]。补一个空的 [common] 头部让它走 legacy 解析，而不是把
        // INI 当 TOML 解析。
        let has_common = raw
            .lines()
            .any(|l| l.trim().eq_ignore_ascii_case("[common]"));
        if has_common {
            return parse_client_rendered(raw);
        }
        return parse_client_rendered(&format!("[common]\n{raw}"));
    }

    let mut value: toml::Value = toml::from_str(raw)?;
    let has_server = value.as_table().is_some_and(|t| {
        t.keys()
            .any(|k| k.eq_ignore_ascii_case("server_addr") || k.eq_ignore_ascii_case("serverAddr"))
    });
    if !has_server {
        if let Some(t) = value.as_table_mut() {
            // 占位值只为过 serde 的必填校验，解析完不会有人用它
            t.insert(
                "server_addr".to_string(),
                toml::Value::String("include-placeholder".to_string()),
            );
        }
    }
    let text = toml::to_string(&value)?;
    parse_client_toml_rendered(&text)
}

fn glob_inner(p: &[char], n: &[char]) -> bool {
    let (mut pi, mut ni) = (0usize, 0usize);
    // 记录最近一个 `*` 的位置，用于失配回溯
    let mut star: Option<(usize, usize)> = None;

    while ni < n.len() {
        if pi < p.len() {
            match p[pi] {
                '*' => {
                    // 连续的多个 `*` 视同一个
                    while pi + 1 < p.len() && p[pi + 1] == '*' {
                        pi += 1;
                    }
                    star = Some((pi, ni));
                    pi += 1;
                    continue;
                }
                '?' => {
                    pi += 1;
                    ni += 1;
                    continue;
                }
                '[' => {
                    if let Some((matched, next_pi)) = match_class(p, pi, n[ni]) {
                        if matched {
                            pi = next_pi;
                            ni += 1;
                            continue;
                        }
                    } else if p[pi] == n[ni] {
                        // `[` 未闭合：Go 报 ErrBadPattern，这里按字面处理（更宽容）
                        pi += 1;
                        ni += 1;
                        continue;
                    }
                }
                c => {
                    if c == n[ni] {
                        pi += 1;
                        ni += 1;
                        continue;
                    }
                }
            }
        }

        // 走到这里说明当前字符不匹配：回溯到上一个 `*`，让它多吃一个字符
        match star {
            Some((sp, sn)) => {
                pi = sp + 1;
                ni = sn + 1;
                star = Some((sp, sn + 1));
            }
            None => return false,
        }
    }

    // 名字吃完后，模式剩下的必须全是 `*`
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// 尝试匹配一个 `[...]` 字符集。
///
/// 返回 `Some((是否匹配, 字符集之后的模式下标))`；
/// 返回 `None` 表示这个 `[` 没有闭合（调用方按字面处理）。
fn match_class(p: &[char], start: usize, c: char) -> Option<(bool, usize)> {
    debug_assert_eq!(p[start], '[');
    let mut i = start + 1;
    let negate = i < p.len() && (p[i] == '^' || p[i] == '!');
    if negate {
        i += 1;
    }
    let mut hit = false;
    let mut first = true;
    while i < p.len() {
        // `]` 作为字符集第一个字符时是字面量（Go 的行为）
        if p[i] == ']' && !first {
            return Some((hit != negate, i + 1));
        }
        first = false;

        // 区间 a-z
        if i + 2 < p.len() && p[i + 1] == '-' && p[i + 2] != ']' {
            let (lo, hi) = (p[i], p[i + 2]);
            if lo <= c && c <= hi {
                hit = true;
            }
            i += 3;
            continue;
        }
        if p[i] == c {
            hit = true;
        }
        i += 1;
    }
    None
}
pub fn parse_client(raw: &str) -> Result<ClientConfig> {
    // 上游 `LoadConfigureFromFile` 先 `RenderWithTemplate` 再解码；文本入口
    // 同样渲染，这样 `parse_client` / `verify` / `load` 三条路行为一致。
    let rendered = render_config_template(raw)?;
    parse_client_rendered(&rendered)
}

/// [`parse_client`] 的内层实现：输入**已经渲染过**的配置文本。
///
/// 模板只渲染一次（与 Go `text/template` 不递归求值一致）：include 文件
/// 由 [`parse_include_file`] 渲染后走这里，避免二次渲染。
fn parse_client_rendered(raw: &str) -> Result<ClientConfig> {
    let mut cfg = if crate::frp_legacy::is_legacy_ini(raw) {
        let value = crate::frp_legacy::legacy_client_to_value(raw)?;
        // 扫**原文**：`legacy_client_to_value` 只搬认识的键，不认识的丢掉了。
        let unsupported = crate::frp_config::unsupported_fields_ini(raw);
        let mut cfg: ClientConfig = value.try_into()?;
        cfg.unsupported_fields = unsupported;
        cfg
    } else {
        parse_client_toml_rendered(raw)?
    };
    // ① 解码类检查（官方在解码阶段就报错的项）：必须跑在 enabled 过滤**之前**
    //    —— `enabled = false` 不能把未知类型变成合法（官方同样如此）。
    reject_unimplemented_types(&cfg)?;
    // ①′ 官方 `featureGates`：只认 VirtualNet，且 VirtualNet 配置需要显式开门。
    //     校验放在过滤之前，与官方 validation 阶段一致。
    cfg.validate_feature_gates()?;
    // ② `enabled = false` 的代理 / 访客在这里摘掉，之后完全等同于"没配"
    //    （官方 `pkg/config/load.go` 的 `FilterClientConfigurers`，对代理和
    //    访客都过滤）。INI 路径没有 enabled 键，这两行是无操作。
    cfg.proxies.retain(|p| p.enabled.unwrap_or(true));
    cfg.visitors.retain(|v| v.enabled.unwrap_or(true));
    // ③ 结构化校验（官方在过滤**之后**做）：tcpmux 约束 + `annotations`。
    //    放这里而不是 ① 里，是为了让"先禁用、之后再补全"的配置块能留在文件里。
    for p in &cfg.proxies {
        reject_structured_proxy(p)?;
    }
    // ③′ 名字必须唯一：官方 frpc 在加载阶段就回
    //    `proxy name [x] is duplicated`。本项目原先只在 includes 合并后检查，
    //    单文件内重名要到运行时才炸，`frpc verify` 却回"配置校验通过" ——
    //    又一个假绿灯（上游差分台的配置语料库就是这么发现的）。
    reject_duplicate_names(&cfg)?;
    // ③″ 官方 `start`：非空时只启动列表里点名的代理 / 访客（与 enabled 过滤
    //     一样放在所有解码/校验之后）。includes 合并后 `ClientConfig::load`
    //     会再调用一次，覆盖 include 文件带进来的代理。
    cfg.apply_start_filter();
    // 逐条把"官方有、NFrp 没实现"的字段名打到日志上（见 UNSUPPORTED_CLIENT_FIELDS）。
    // 这里只是**采集**，打日志交给调用方（库层不该直接往 stdout 写）。
    cfg.unsupported_fields.sort();
    cfg.unsupported_fields.dedup();
    Ok(cfg)
}

/// 解析服务端配置文本，自动识别 TOML / legacy INI。规则同 [`parse_client`]。
pub fn parse_server(raw: &str) -> Result<ServerConfig> {
    let rendered = render_config_template(raw)?;
    parse_server_rendered(&rendered)
}

/// [`parse_server`] 的内层实现：输入**已经渲染过**的配置文本。
fn parse_server_rendered(raw: &str) -> Result<ServerConfig> {
    if crate::frp_legacy::is_legacy_ini(raw) {
        let value = crate::frp_legacy::legacy_server_to_value(raw)?;
        let bind_addr_explicit = value.as_table().is_some_and(|t| {
            t.get("bind_addr")
                .and_then(toml::Value::as_str)
                .is_some_and(|s| !s.is_empty())
        });
        let web_tls_present = has_tls_table(&value, "webServer");
        let metrics_tls_present = has_tls_table(&value, "metricsServer");
        let mut cfg: ServerConfig = value.try_into()?;
        // INI 同样要扫**原文**（转换后的 value 里只剩认识的键）。
        cfg.unsupported_fields = crate::frp_config::unsupported_server_fields_ini(raw);
        cfg.web_server.tls.present = web_tls_present;
        cfg.metrics_server.tls.present = metrics_tls_present;
        cfg.bind_addr_explicitly_set = bind_addr_explicit;
        validate_server_tls_trust(&cfg)?;
        return Ok(cfg);
    }
    parse_server_toml_rendered(raw)
}

/// NFrp 真正实现的代理 / 访客类型。
///
/// 原版 frp 还认 `tcpmux`，NFrp 没实现。**宁可在这里报错，
/// 也不能静默当成 tcp 放过去** —— 静默降级会"看起来连上了"，实际按错的语义
/// 转发用户流量，比启动阶段报一句清楚的话危险得多。
///
/// （官方 frp 对未知 `type` 同样是在解码阶段直接报错，所以这也不算额外收紧。）
///
/// `sudp`（秘密 UDP，SUDP）和 stcp 同一套 `secret_key` / `allow_users` 鉴权，
/// 区别只是数据面是 UDP：provider 侧把一条工作连接桥到本地 UDP 服务，
/// visitor 侧把本地 UDP socket 转发到 secret UDP 通道。
pub(super) const SUPPORTED_PROXY_TYPES: &[&str] = &[
    "tcp", "udp", "http", "https", "tcpmux", "stcp", "xtcp", "sudp",
];
/// 访客类代理的类型清单（**唯一真源** —— 判定请用 [`is_visitor_type`]）。
pub const SUPPORTED_VISITOR_TYPES: &[&str] = &["stcp", "xtcp", "sudp"];

/// **唯一真源**：这个代理类型是不是"访客类"。
///
/// # 为什么必须抽出来
///
/// `sudp` 与 `stcp` 走**同一条 visitor 注册路径**，项目在**三处**都把它
/// 归为访客类：
///
/// | 位置 | 定义 |
/// |---|---|
/// | 本文件的 [`SUPPORTED_VISITOR_TYPES`] | `["stcp","xtcp","sudp"]` |
/// | `frp_legacy.rs` 的 `LEGACY_VISITOR_TYPES` | `["stcp","xtcp","sudp"]` |
/// | `server/src/serve.rs` 的注册分派 | `"sudp" => register_visitor_proxy(...)` |
///
/// 但 RBAC 的 `allowVisitors` 判定**就地硬编码了 `"stcp" | "xtcp"`、漏了 `sudp`**
/// ⇒ 管理员配 `allowVisitors = false` 之后，攻击者把 `type` 换成 `"sudp"`
/// 即可完整绕过该限制。
///
/// 而且危害被放大：`sudp` **不占公网端口**，因此不受 `allowPorts` /
/// `portRange` 约束 ⇒ `allowVisitors` 是管理员**唯一**能关掉它的开关。
///
/// ⇒ 与 `has_dashboard_creds` 同理：**同一判定各写一遍，就一定会漂移**。
///   凡是"某类型属不属于某集合"的判断，一律走这里。
pub fn is_visitor_type(ty: &str) -> bool {
    let t = ty.trim().to_ascii_lowercase();
    SUPPORTED_VISITOR_TYPES.iter().any(|v| *v == t)
}

/// 官方 frp 的客户端插件类型全集（`pkg/config/v1/plugin.go` 的 `UnmarshalJSON` 分支）。
///
/// 放在这里是为了让「支持清单」与「官方全集」的差集能被**自动算出来**：
/// 以后补实现时只改 [`SUPPORTED_PLUGIN_TYPES`]，报错文案和自检结果跟着走，
/// 不会出现"代码支持了但提示还写着不支持"的漂移。
pub const OFFICIAL_PLUGIN_TYPES: &[&str] = &[
    "http_proxy",
    "socks5",
    "static_file",
    "unix_domain_socket",
    "http2http",
    "http2https",
    "https2http",
    "https2https",
    "tls2raw",
];

/// NFrp 真正实现的客户端插件类型。
pub const SUPPORTED_PLUGIN_TYPES: &[&str] = &[
    "http_proxy",
    "socks5",
    "static_file",
    "unix_domain_socket",
    "http2http",
    "http2https",
    "https2http",
    "https2https",
    "tls2raw",
];

/// 插件类型名的归一化键：小写 + 去下划线。
///
/// 官方的类型名只认下划线写法，但 NFrp 历来也认 `staticfile` 这类紧凑写法
/// （见 `client/src/plugin.rs`）。把归一化放在公共层，**列表与匹配用同一个键**，
/// 省得两处各写一套等价判断、慢慢长歪。
pub(super) fn plugin_key(raw: &str) -> String {
    raw.trim().to_ascii_lowercase().replace('_', "")
}

/// 这个插件类型 NFrp 实现了吗。
pub fn plugin_type_supported(raw: &str) -> bool {
    let k = plugin_key(raw);
    SUPPORTED_PLUGIN_TYPES.iter().any(|t| plugin_key(t) == k)
}

/// 「官方有、NFrp 没有」的插件类型（用于把报错话说全）。
pub fn unimplemented_plugin_types() -> Vec<&'static str> {
    OFFICIAL_PLUGIN_TYPES
        .iter()
        .copied()
        .filter(|t| !plugin_type_supported(t))
        .collect()
}

/// 解析客户端配置文本（**仅 TOML**）。
///
/// 解析前先过一遍 [`crate::frp_config::normalize_client`]，所以**原版 frpc 的
/// 配置可以直接拿来用**（`serverAddr` / `localIP` / `localPort` / `auth.token` /
/// 顶层 `[metadatas]` ...）。NFrp 自己的写法同时有效，两种写法混用时原生字段优先。
///
/// 需要"连 legacy INI 一起认"时用 [`parse_client`]（`ClientConfig::load` 走的那个）。
pub fn parse_client_toml(raw: &str) -> Result<ClientConfig> {
    let rendered = render_config_template(raw)?;
    let mut cfg = parse_client_toml_rendered(&rendered)?;
    // 与 `parse_client` 的对外语义保持一致：featureGates 校验 + `start` 过滤。
    // `includes` 文件走 `parse_client_toml_rendered` 直连（不在这里过滤）。
    cfg.validate_feature_gates()?;
    cfg.apply_start_filter();
    Ok(cfg)
}

fn parse_client_toml_rendered(raw: &str) -> Result<ClientConfig> {
    let mut value: toml::Value = toml::from_str(raw)?;
    // 必须在 normalize **之前**扫描：normalize 会按搬家表改键名
    // （`poolCount` → `pool_count` 之类），拿原始键名对照清单才准。
    let unsupported = crate::frp_config::unsupported_fields(&value);
    crate::frp_config::normalize_client(&mut value)?;
    let web_tls_present = has_tls_table(&value, "webServer");
    let metrics_tls_present = has_tls_table(&value, "metricsServer");
    let mut cfg: ClientConfig = deserialize_strict(&value, "client")?;
    cfg.unsupported_fields = unsupported;
    cfg.web_server.tls.present = web_tls_present;
    cfg.metrics_server.tls.present = metrics_tls_present;
    validate_client_tls_trust(&cfg)?;
    Ok(cfg)
}

/// 解析服务端配置文本（**仅 TOML**）。同 [`parse_client_toml`]，兼容原版 `frps.toml` 的字段名。
pub fn parse_server_toml(raw: &str) -> Result<ServerConfig> {
    let rendered = render_config_template(raw)?;
    parse_server_toml_rendered(&rendered)
}

fn parse_server_toml_rendered(raw: &str) -> Result<ServerConfig> {
    let mut value: toml::Value = toml::from_str(raw)?;
    // 与客户端同理：必须在 normalize **之前**扫（normalize 会改键名）。
    let unsupported = crate::frp_config::unsupported_server_fields(&value);
    // 在 normalize **之前**记录"用户有没有显式写过 bind_addr"。
    //
    // normalize 会把官方键名（`bindAddr` 之类）搬成规范名，所以要在它之前看。
    // 两种写法都算"显式写过"。
    let bind_addr_explicit = value
        .as_table()
        .map(|t| {
            t.keys()
                .any(|k| k.eq_ignore_ascii_case("bind_addr") || k.eq_ignore_ascii_case("bindAddr"))
        })
        .unwrap_or(false);
    crate::frp_config::normalize_server(&mut value)?;
    let web_tls_present = has_tls_table(&value, "webServer");
    let metrics_tls_present = has_tls_table(&value, "metricsServer");
    let mut cfg: ServerConfig = deserialize_strict(&value, "server")?;
    cfg.unsupported_fields = unsupported;
    cfg.bind_addr_explicitly_set = bind_addr_explicit;
    cfg.web_server.tls.present = web_tls_present;
    cfg.metrics_server.tls.present = metrics_tls_present;
    validate_server_tls_trust(&cfg)?;
    Ok(cfg)
}

fn has_tls_table(root: &toml::Value, section: &str) -> bool {
    let Some(root) = root.as_table() else {
        return false;
    };
    let Some(toml::Value::Table(sub)) = root.get(section) else {
        return false;
    };
    matches!(sub.get("tls"), Some(toml::Value::Table(_)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ClientConfig, ServerConfig};

    fn env_guard<T>(name: &str, value: &str, f: impl FnOnce() -> T) -> T {
        std::env::set_var(name, value);
        let result = f();
        std::env::remove_var(name);
        result
    }

    fn assert_unknown_client(raw: &str, field: &str) {
        let err = parse_client(raw)
            .err()
            .unwrap_or_else(|| panic!("应拒绝拼写错误 {field}"))
            .to_string();
        assert!(err.contains(field), "错误信息应点名 {field}：{err}");
        assert!(
            err.contains("unknown field") || err.contains("unknown"),
            "应明确说是未知字段：{err}"
        );
    }

    fn assert_unknown_server(raw: &str, field: &str) {
        let err = parse_server(raw)
            .err()
            .unwrap_or_else(|| panic!("应拒绝拼写错误 {field}"))
            .to_string();
        assert!(err.contains(field), "错误信息应点名 {field}：{err}");
        assert!(
            err.contains("unknown field") || err.contains("unknown"),
            "应明确说是未知字段：{err}"
        );
    }

    /// 把一份 TOML 配置里**所有键与表名**改成大写、值原样保留。
    ///
    /// 只用于测试官方 Go 解码大小写不敏感这一行为：`[proxies]` → `[PROXIES]`、
    /// `auth.token` → `AUTH.TOKEN`、`allowPorts` 里的 `{ start = 1 }` →
    /// `{ START = 1 }`。值（含引号内字符串）不动。
    fn uppercase_config_keys(raw: &str) -> String {
        let mut out = String::with_capacity(raw.len());
        for line in raw.lines() {
            let trimmed = line.trim_start();
            if trimmed.starts_with('#') {
                out.push_str(line);
            } else if trimmed.starts_with('[') {
                out.push_str(&line.to_ascii_uppercase());
            } else if let Some(pos) = line.find('=') {
                out.push_str(&line[..pos].to_ascii_uppercase());
                out.push_str(&line[pos..]);
            } else {
                out.push_str(line);
            }
            out.push('\n');
        }
        out
    }

    // ---- 官方 Go 大小写不敏感字段名：Round 8 finding 1 ----

    /// 官方 frpc 走 TOML → JSON → Go `encoding/json`（`strings.EqualFold`），
    /// `[[Proxies]]`、`Name`/`Type`/`Enabled`/`Annotations`、`UDPPacketSize`、
    /// `Includes`、`[Auth] Token`、`[Transport] TCPMux`、`[Log] Level` 都必须
    /// 与规范大小写解析出**相同的配置**。strict 解码仍要拒绝真正的拼写错误。
    #[test]
    fn 官方字段名的混合大小写写法与规范写法等价() {
        let raw = r#"
ServerAddr = "127.0.0.1"
ServerPort = 7000
User = "mixed-user"
ClientID = "mixed-client"
UDPPacketSize = 2048
Includes = []

[Auth]
Token = "mixed-token"

[Transport]
TCPMux = false
HeartbeatInterval = 17

[Log]
Level = "debug"

[WebServer]
Addr = "127.0.0.1"
Port = 7500

[[Proxies]]
Name = "mixed-proxy"
Type = "tcp"
Enabled = true
Annotations = { "Mixed-Key" = "Mixed-Value" }
LocalIP = "127.0.0.1"
LocalPort = 22
RemotePort = 6000
[Proxies.Transport]
UseEncryption = true

[[Visitors]]
Name = "mixed-visitor"
Type = "stcp"
ServerName = "mixed-proxy"
SecretKey = "mixed-secret"
BindPort = 9001
"#;
        let cfg = parse_client_toml(raw).expect("混合大小写的官方字段必须能解析");
        assert_eq!(cfg.server_addr, "127.0.0.1");
        assert_eq!(cfg.server_port, 7000);
        assert_eq!(cfg.user, "mixed-user");
        assert_eq!(cfg.client_id, "mixed-client");
        assert_eq!(cfg.udp_packet_size, 2048);
        assert!(cfg.includes.is_empty());
        assert_eq!(cfg.auth.token, "mixed-token");
        assert_eq!(cfg.effective_token(), "mixed-token");
        assert!(!cfg.tcp_mux);
        assert_eq!(cfg.heartbeat_interval, 17);
        assert_eq!(cfg.log_level, "debug");
        assert_eq!(cfg.web_server.port, 7500);
        assert_eq!(cfg.proxies.len(), 1);
        let p = &cfg.proxies[0];
        assert_eq!(p.name, "mixed-proxy");
        assert_eq!(p.proxy_type, "tcp");
        assert_eq!(p.enabled, Some(true));
        assert_eq!(
            p.annotations.get("Mixed-Key").map(String::as_str),
            Some("Mixed-Value")
        );
        assert_eq!(p.local_addr, "127.0.0.1:22");
        assert_eq!(p.remote_port, 6000);
        assert!(p.use_encryption);
        assert_eq!(cfg.visitors.len(), 1);
        assert_eq!(cfg.visitors[0].name, "mixed-visitor");
        assert_eq!(cfg.visitors[0].server_name, "mixed-proxy");

        // 折叠大小写不等于放过拼写错误：未知字段仍然要点名报错。
        assert_unknown_client("ServerAddr = \"127.0.0.1\"\nNaem = \"x\"\n", "Naem");
        assert_unknown_server(
            "BindAddr = \"127.0.0.1\"\nBindPort = 7000\nEnablePromethus = true\n",
            "EnablePromethus",
        );
    }

    #[test]
    fn 服务端官方字段名的混合大小写写法与规范写法等价() {
        let raw = r#"
BindAddr = "127.0.0.1"
BindPort = 7000
EnablePrometheus = true
UDPPacketSize = 2048
VhostHTTPPort = 8080

[Auth]
Token = "mixed-server-token"

[Transport]
TCPMux = false
[Transport.TLS]
Force = true

[Log]
Level = "warn"

[WebServer]
Addr = "127.0.0.1"
Port = 7500
PprofEnable = true
"#;
        let cfg = parse_server_toml(raw).expect("混合大小写的服务端官方字段必须能解析");
        assert_eq!(cfg.bind_addr, "127.0.0.1");
        assert_eq!(cfg.bind_port, Some(7000));
        assert!(cfg.enable_prometheus);
        assert_eq!(cfg.udp_packet_size, 2048);
        assert_eq!(cfg.vhost_http_port, Some(8080));
        assert_eq!(cfg.auth.token, "mixed-server-token");
        assert!(!cfg.tcp_mux);
        assert!(cfg.tls_force);
        assert_eq!(cfg.log_level, "warn");
        assert_eq!(cfg.web_server.port, 7500);
        assert!(cfg.web_server.pprof_enable);
    }

    /// 把官方完整示例的**每个键 / 表名**都改成大写再解析：这是「官方字段全集
    /// 都大小写不敏感」的回归样本（未被 normalizer 显式处理的字段也会被覆盖）。
    #[test]
    fn 官方完整示例的全部键改成大写仍能解析() {
        let client = uppercase_config_keys(include_str!("testdata/frpc_full_example.toml"));
        let cfg = parse_client_toml(&client).expect("大写键名的官方 frpc_full_example 必须能解析");
        assert_eq!(cfg.server_port, 7000);
        assert!(!cfg.proxies.is_empty());
        assert_eq!(cfg.visitors.len(), 3);

        let server = uppercase_config_keys(include_str!("testdata/frps_full_example.toml"));
        let cfg = parse_server_toml(&server).expect("大写键名的官方 frps_full_example 必须能解析");
        assert_eq!(cfg.frp_bind_port(), 7000);
        assert!(cfg.enable_prometheus);
        assert_eq!(cfg.udp_packet_size, 1500);
        assert_eq!(cfg.http_plugins.len(), 2);
    }

    /// 官方 `APIMetadata.version` 字段在官方 config struct 里存在（`json:"version"`），
    /// 官方 `verify` 接受；NFrp 没有对应语义，但必须接受而不是 strict 拒绝。
    #[test]
    fn 官方_version_元数据字段被接受() {
        let cfg = parse_client_toml("Version = \"0.72.1\"\nServerAddr = \"127.0.0.1\"\n")
            .expect("客户端 version 字段应被接受");
        assert_eq!(cfg.server_port, 7000);
        let cfg = parse_server_toml("Version = \"0.72.1\"\nBindPort = 7000\n")
            .expect("服务端 version 字段应被接受");
        assert_eq!(cfg.bind_port, Some(7000));
    }

    // ---- 严格未知字段：Round 7 finding 1 ----

    /// 官方 frpc verify 会拒绝的几类拼写错误，NFrp 也必须拒绝，并且错误里点名
    /// 真实字段（否则用户看不出该改哪一行）。
    #[test]
    fn 客户端严格模式拒绝代理访客传输与日志拼写错误() {
        let cases: &[(&str, &str)] = &[
            (
                r#"
serverAddr = "127.0.0.1"
[[proxies]]
name = "p"
type = "tcp"
localIP = "127.0.0.1"
localPort = 22
remotePort = 6000
localPorrt = 1234
"#,
                "localPorrt",
            ),
            (
                r#"
serverAddr = "127.0.0.1"
[[proxies]]
name = "q"
type = "tcp"
localIP = "127.0.0.1"
localPort = 22
remotePort = 6000
[proxies.transport]
useEncyption = true
"#,
                "useEncyption",
            ),
            (
                r#"
serverAddr = "127.0.0.1"
[[proxies]]
name = "p"
type = "tcp"
localIP = "127.0.0.1"
localPort = 22
remotePort = 6000
[proxies.plugin]
type = "http2http"
localAddr = "127.0.0.1:8080"
loclAddr = "127.0.0.1:9999"
"#,
                "loclAddr",
            ),
            (
                r#"
serverAddr = "127.0.0.1"
[[proxies]]
name = "p"
type = "tcp"
localIP = "127.0.0.1"
localPort = 22
remotePort = 6000
[proxies.healthCheck]
type = "http"
timeoutSecond = 3
"#,
                "timeoutSecond",
            ),
            (
                r#"
serverAddr = "127.0.0.1"
[[proxies]]
name = "p"
type = "tcp"
localIP = "127.0.0.1"
localPort = 22
remotePort = 6000
[proxies.loadBalancer]
grop = "g"
"#,
                "grop",
            ),
            (
                r#"
serverAddr = "127.0.0.1"
[[proxies]]
name = "p"
type = "http"
localIP = "127.0.0.1"
localPort = 80
customDomains = ["a.example.com"]
[proxies.requestHeaders]
add = "x"
"#,
                "add",
            ),
            (
                r#"
serverAddr = "127.0.0.1"
[[visitors]]
name = "v"
type = "stcp"
serverName = "x"
secretKey = "k"
bindPort = 9001
serverNmae = "y"
"#,
                "serverNmae",
            ),
            (
                r#"
serverAddr = "127.0.0.1"
[transport]
tcpMuxx = false
"#,
                "tcpMuxx",
            ),
            (
                r#"
serverAddr = "127.0.0.1"
[transport.tls]
enabel = true
"#,
                "enabel",
            ),
            (
                r#"
serverAddr = "127.0.0.1"
[log]
levle = "debug"
"#,
                "levle",
            ),
        ];
        for (raw, field) in cases {
            assert_unknown_client(raw, field);
        }
    }

    #[test]
    fn 服务端严格模式拒绝传输日志与插件拼写错误() {
        let cases: &[(&str, &str)] = &[
            (
                r#"
bindAddr = "127.0.0.1"
bindPort = 7000
[transport]
tcpMuxx = false
"#,
                "tcpMuxx",
            ),
            (
                r#"
bindAddr = "127.0.0.1"
bindPort = 7000
[transport.tls]
enabel = true
"#,
                "enabel",
            ),
            (
                r#"
bindAddr = "127.0.0.1"
bindPort = 7000
[log]
levle = "debug"
"#,
                "levle",
            ),
            (
                r#"
bindAddr = "127.0.0.1"
bindPort = 7000
[[httpPlugins]]
name = "p"
addr = "127.0.0.1:9000"
path = "/handler"
ops = ["Login"]
talVerify = true
"#,
                "talVerify",
            ),
            (
                r#"
bindAddr = "127.0.0.1"
bindPort = 7000
[sshTunnelGateway]
bindPort = 2200
authorizedKeyFile = "/tmp/keys"
"#,
                "authorizedKeyFile",
            ),
        ];
        for (raw, field) in cases {
            assert_unknown_server(raw, field);
        }
    }

    /// 官方 full example 是「已知字段全集」的回归样本：strict 不能误杀任何
    /// 官方支持（哪怕 NFrp 暂未实现，如 `transport.quic` / visitor xtcp 选项 /
    /// `natTraversal` / `requestHeaders`）的字段。
    #[test]
    fn 官方完整示例全部可解析() {
        let client = include_str!("testdata/frpc_full_example.toml");
        let cfg = parse_client_toml(client).expect("官方 frpc_full_example.toml 必须能解析");
        assert_eq!(cfg.server_port, 7000);
        assert!(!cfg.proxies.is_empty());
        assert!(!cfg.visitors.is_empty());
        // 已知但未实现的 visitor 选项不应让整份配置报错。
        assert_eq!(cfg.visitors.len(), 3);

        let server = include_str!("testdata/frps_full_example.toml");
        let cfg = parse_server_toml(server).expect("官方 frps_full_example.toml 必须能解析");
        assert_eq!(cfg.frp_bind_port(), 7000);
        assert_eq!(cfg.http_plugins.len(), 2);
    }

    #[test]
    fn 已知但未实现的字段仍被接受且已知字段仍生效() {
        let raw = r#"
serverAddr = "127.0.0.1"
[[proxies]]
name = "http"
type = "http"
localIP = "127.0.0.1"
localPort = 80
customDomains = ["a.example.com"]
requestHeaders.set.x-from-where = "frp"
responseHeaders.set.foo = "bar"
[proxies.healthCheck]
type = "http"
path = "/status"
timeoutSeconds = 3
maxFailed = 3
intervalSeconds = 10
[[proxies.healthCheck.httpHeaders]]
name = "X-Health"
value = "1"
[proxies.loadBalancer]
group = "g"
groupKey = "k"
[[proxies]]
name = "xtcp"
type = "xtcp"
secretKey = "k"
localIP = "127.0.0.1"
localPort = 22
[proxies.natTraversal]
disableAssistedAddrs = false
[transport]
tcpMux = false
[transport.tls]
enable = true
[transport.quic]
keepalivePeriod = 10
maxIdleTimeout = 30
maxIncomingStreams = 100000
[[visitors]]
name = "v"
type = "xtcp"
serverName = "xtcp"
secretKey = "k"
bindPort = 9001
keepTunnelOpen = false
maxRetriesAnHour = 8
minRetryInterval = 90
fallbackTo = "stcp-v"
fallbackTimeoutMs = 500
[visitors.natTraversal]
disableAssistedAddrs = false
[visitors.plugin]
type = "virtual_net"
destinationIP = "100.86.0.1"
"#;
        let cfg = parse_client_toml(raw).expect("官方已知字段不应被 strict 误杀");
        assert!(!cfg.tcp_mux);
        assert!(cfg.tls_enable);
        let http = cfg.proxies.iter().find(|p| p.name == "http").unwrap();
        assert_eq!(http.health_check_timeout_s, 3);
        assert_eq!(http.health_check_http_headers.len(), 1);
        assert_eq!(http.group, "g");
        assert_eq!(http.group_key, "k");
        let visitor = &cfg.visitors[0];
        assert_eq!(visitor.fallback_to, "stcp-v");
        assert_eq!(visitor.fallback_timeout_ms, 500);
    }

    #[test]
    fn 嵌套结构里的拼写错误也会被拒() {
        // healthCheck.httpHeaders 的未知字段（HttpHeader deny_unknown_fields）
        assert_unknown_client(
            r#"
serverAddr = "127.0.0.1"
[[proxies]]
name = "p"
type = "tcp"
localIP = "127.0.0.1"
localPort = 22
remotePort = 6000
[proxies.healthCheck]
type = "http"
[[proxies.healthCheck.httpHeaders]]
naem = "X"
value = "1"
"#,
            "naem",
        );
        // plugin.requestHeaders 里多了一个未知键
        assert_unknown_client(
            r#"
serverAddr = "127.0.0.1"
[[proxies]]
name = "p"
type = "tcp"
localIP = "127.0.0.1"
localPort = 22
remotePort = 6000
[proxies.plugin]
type = "http2http"
localAddr = "127.0.0.1:80"
[proxies.plugin.requestHeaders]
ad = "x"
"#,
            "ad",
        );
    }

    /// NFRP 扩展的 `[transport.websocket]`（host / path / enable）此前被
    /// strict 白名单放过后静默忽略；现在映射到顶层 `websocket` 字段，未知键
    /// 同样拒绝。
    #[test]
    fn transport_websocket_子表被映射到顶层字段() {
        let cfg = parse_client_toml(
            r#"
serverAddr = "127.0.0.1"
[transport]
protocol = "websocket"
[transport.websocket]
host = "ws.example.com"
path = "/custom"
enable = true
"#,
        )
        .expect("transport.websocket 应能解析");
        assert!(cfg.websocket_enabled());
        assert_eq!(cfg.transport_protocol, "websocket");
        assert_eq!(cfg.websocket.host, "ws.example.com");
        assert_eq!(cfg.websocket.path, "/custom");
        assert!(cfg.websocket_enable);

        let cfg = parse_server_toml(
            "bindPort = 7000\n[transport.websocket]\nhost = \"ws.example.com\"\n",
        )
        .expect("服务端 transport.websocket 应能解析");
        assert_eq!(cfg.websocket.host, "ws.example.com");

        let err =
            parse_client_toml("serverAddr = \"127.0.0.1\"\n[transport.websocket]\nhoost = \"x\"\n")
                .unwrap_err()
                .to_string();
        assert!(err.contains("hoost"), "{err}");
    }

    /// NFRP 原生的 `plugin = "..."` 字符串 + 平铺 `plugin_*` 字段写法不能被
    /// 官方的 `[proxies.plugin]` 子表校验误伤（此前 `normalize_plugin` 一律
    /// 要求 plugin 是表）。
    #[test]
    fn nfrp_原生_plugin_字符串写法仍可解析() {
        let cfg = parse_client_toml(
            r#"
serverAddr = "127.0.0.1"
[[proxies]]
name = "p"
type = "tcp"
localIP = "127.0.0.1"
localPort = 22
remotePort = 6000
plugin = "http2http"
plugin_local_addr = "127.0.0.1:8080"
plugin_request_headers = { X-Test = "1" }
"#,
        )
        .expect("原生 plugin 字符串写法应能解析");
        let p = &cfg.proxies[0];
        assert_eq!(p.plugin, "http2http");
        assert_eq!(p.plugin_local_addr, "127.0.0.1:8080");
        assert_eq!(
            p.plugin_request_headers.get("X-Test").map(String::as_str),
            Some("1")
        );
    }

    // ---- 模板渲染：Round 7 finding 2 ----

    #[test]
    fn toml_环境变量_token_被渲染() {
        let cfg = env_guard("NFRP_R7_CFG_TOKEN_TOML", "round07-toml-token", || {
            parse_client(
                r#"
serverAddr = "127.0.0.1"
auth.token = "{{ .Envs.NFRP_R7_CFG_TOKEN_TOML }}"
"#,
            )
        })
        .expect("模板配置应能解析");
        assert_eq!(cfg.effective_token(), "round07-toml-token");
        assert_eq!(cfg.auth.token, "round07-toml-token");
    }

    #[test]
    fn ini_环境变量_token_被渲染() {
        let cfg = env_guard("NFRP_R7_CFG_TOKEN_INI", "round07-ini-token", || {
            parse_client(
                "[common]\nserver_addr = 127.0.0.1\nserver_port = 7000\n\
                 token = {{ .Envs.NFRP_R7_CFG_TOKEN_INI }}\n\
                 [ssh]\ntype = tcp\nlocal_ip = 127.0.0.1\nlocal_port = 22\nremote_port = 6000\n",
            )
        })
        .expect("INI 模板配置应能解析");
        assert_eq!(cfg.effective_token(), "round07-ini-token");
        assert_eq!(cfg.proxies.len(), 1);
    }

    #[test]
    fn toml_环境变量数字插值() {
        let cfg = env_guard("NFRP_R7_CFG_PORT_TOML", "27070", || {
            parse_client(
                "serverAddr = \"127.0.0.1\"\nserverPort = {{ .Envs.NFRP_R7_CFG_PORT_TOML }}\n",
            )
        })
        .expect("数字模板应能解析");
        assert_eq!(cfg.server_port, 27070);
    }

    #[test]
    fn 缺失环境变量按上游渲染为_no_value() {
        // 字符串字段：得到字面量 `<no value>`（与官方 text/template 一致）。
        let cfg = parse_client(
            "serverAddr = \"127.0.0.1\"\ntoken = \"{{ .Envs.NFRP_R7_CFG_ABSENT_TOKEN }}\"\n",
        )
        .expect("字符串字段仍是合法 TOML");
        assert_eq!(cfg.token, "<no value>");
        // 数字字段：渲染成 `<no value>` 后 TOML 语法失败（官方同样失败）。
        let err = parse_client(
            "serverAddr = \"127.0.0.1\"\nserverPort = {{ .Envs.NFRP_R7_CFG_ABSENT_PORT }}\n",
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("toml"), "应报 TOML 解析错误：{err}");
    }

    #[test]
    fn toml_端口区间模板生成多条代理() {
        let raw = r#"
serverAddr = "127.0.0.1"
serverPort = 7000
{{- range $_, $v := parseNumberRangePair "6000-6001,6007" "7000-7001,7008" }}
[[proxies]]
name = "tcp-{{ $v.First }}"
type = "tcp"
localIP = "127.0.0.1"
localPort = {{ $v.First }}
remotePort = {{ $v.Second }}
{{- end }}
"#;
        let cfg = parse_client_toml(raw).expect("官方 range 模板写法应能解析");
        let got: Vec<(&str, String, u16)> = cfg
            .proxies
            .iter()
            .map(|p| (p.name.as_str(), p.local_addr.clone(), p.remote_port))
            .collect();
        assert_eq!(
            got,
            vec![
                ("tcp-6000", "127.0.0.1:6000".to_string(), 7000),
                ("tcp-6001", "127.0.0.1:6001".to_string(), 7001),
                ("tcp-6007", "127.0.0.1:6007".to_string(), 7008),
            ]
        );
    }

    #[test]
    fn ini_端口区间模板生成多条代理() {
        let raw = r#"
[common]
server_addr = 127.0.0.1
server_port = 7000
{{- range $v := parseNumberRange "6000-6001" }}
[p{{ $v }}]
type = tcp
local_ip = 127.0.0.1
local_port = 22
remote_port = {{ $v }}
{{- end }}
"#;
        let cfg = parse_client(raw).expect("INI 的 range 模板应能解析");
        let got: Vec<(&str, u16)> = cfg
            .proxies
            .iter()
            .map(|p| (p.name.as_str(), p.remote_port))
            .collect();
        assert_eq!(got, vec![("p6000", 6000), ("p6001", 6001)]);
    }

    #[test]
    fn 服务端_toml_与_ini_模板都能渲染环境变量() {
        let cfg = env_guard("NFRP_R7_CFG_SRV_PORT", "27080", || {
            parse_server(
                "bindAddr = \"127.0.0.1\"\nbindPort = {{ .Envs.NFRP_R7_CFG_SRV_PORT }}\n\
                 auth.token = \"{{ .Envs.NFRP_R7_CFG_SRV_TOKEN }}\"\n",
            )
        })
        .err();
        // 上一步只设置了 PORT，TOKEN 未设 ⇒ token 是字面量 <no value>，但仍应解析成功。
        assert!(cfg.is_none(), "服务端数字模板应能解析：{cfg:?}");

        let cfg = env_guard("NFRP_R7_CFG_SRV_PORT2", "27081", || {
            env_guard("NFRP_R7_CFG_SRV_TOKEN2", "round07-srv-token", || {
                parse_server(
                    "bindAddr = \"127.0.0.1\"\nbindPort = {{ .Envs.NFRP_R7_CFG_SRV_PORT2 }}\n\
                     auth.token = \"{{ .Envs.NFRP_R7_CFG_SRV_TOKEN2 }}\"\n",
                )
            })
        })
        .expect("服务端 env 模板应能解析");
        assert_eq!(cfg.bind_port, Some(27081));
        assert_eq!(cfg.auth.token, "round07-srv-token");

        let cfg = env_guard("NFRP_R7_CFG_SRV_INI", "27082", || {
            parse_server(&format!(
                "[common]\nbind_addr = 127.0.0.1\nbind_port = {{{{ .Envs.NFRP_R7_CFG_SRV_INI }}}}\n"
            ))
        })
        .expect("服务端 INI 数字模板应能解析");
        assert_eq!(cfg.bind_port, Some(27082));
    }

    #[test]
    fn include_文件也会渲染模板() {
        use std::io::Write;
        let dir = std::env::temp_dir().join(format!(
            "nfrp-r7-config-template-{}-include",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let main = dir.join("frpc.toml");
        let inc = dir.join("inc.toml");
        std::fs::File::create(&main)
            .unwrap()
            .write_all(b"serverAddr = \"127.0.0.1\"\nincludes = [\"inc.toml\"]\n")
            .unwrap();
        std::fs::File::create(&inc)
            .unwrap()
            .write_all(
                b"[[proxies]]\nname = \"inc-{{ .Envs.NFRP_R7_CFG_INC_NAME }}\"\n\
                  type = \"tcp\"\nlocalIP = \"127.0.0.1\"\n\
                  localPort = {{ .Envs.NFRP_R7_CFG_INC_PORT }}\nremotePort = 6000\n",
            )
            .unwrap();
        let cfg = env_guard("NFRP_R7_CFG_INC_NAME", "rendered", || {
            env_guard("NFRP_R7_CFG_INC_PORT", "27071", || {
                ClientConfig::load(&main)
            })
        })
        .expect("include 模板应能加载");
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(cfg.proxies.len(), 1);
        assert_eq!(cfg.proxies[0].name, "inc-rendered");
        assert_eq!(cfg.proxies[0].local_addr, "127.0.0.1:27071");
    }

    #[test]
    fn 服务端_load_也会渲染模板() {
        use std::io::Write;
        let dir = std::env::temp_dir().join(format!(
            "nfrp-r7-config-template-{}-server-load",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("frps.toml");
        std::fs::File::create(&path)
            .unwrap()
            .write_all(b"bindAddr = \"127.0.0.1\"\nbindPort = {{ .Envs.NFRP_R7_CFG_SRV_LOAD }}\n")
            .unwrap();
        let cfg = env_guard("NFRP_R7_CFG_SRV_LOAD", "27083", || {
            ServerConfig::load(&path)
        })
        .expect("服务端 load 应渲染模板");
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(cfg.bind_port, Some(27083));
    }

    /// 模板语法错误是致命的，且错误里要带模板错误文本（含行号）。
    #[test]
    fn 模板错误是致命错误() {
        let err = parse_client("serverAddr = \"x\"\n{{ if .Envs.X }}no end")
            .unwrap_err()
            .to_string();
        assert!(err.contains("config template"), "{err}");
        assert!(err.contains("missing"), "{err}");

        let err = parse_server("bindPort = {{ .Envs.X }")
            .unwrap_err()
            .to_string();
        assert!(err.contains("config template"), "{err}");
    }

    // ---- 官方 start / featureGates：Round 8 finding 3 ----

    #[test]
    fn start_列表只启动点名的代理与访客() {
        let raw = r#"
ServerAddr = "127.0.0.1"
Start = ["keep", "keep-vis"]

[[Proxies]]
Name = "keep"
Type = "tcp"
LocalIP = "127.0.0.1"
LocalPort = 22
RemotePort = 6000

[[Proxies]]
Name = "drop"
Type = "tcp"
LocalIP = "127.0.0.1"
LocalPort = 23
RemotePort = 6001

[[Visitors]]
Name = "keep-vis"
Type = "stcp"
ServerName = "keep"
SecretKey = "k"
BindPort = 9001

[[Visitors]]
Name = "drop-vis"
Type = "stcp"
ServerName = "keep"
SecretKey = "k"
BindPort = 9002
"#;
        let cfg = parse_client_toml(raw).expect("start 列表配置应能解析");
        assert_eq!(cfg.start, vec!["keep".to_string(), "keep-vis".to_string()]);
        assert_eq!(
            cfg.proxies
                .iter()
                .map(|p| p.name.as_str())
                .collect::<Vec<_>>(),
            vec!["keep"]
        );
        assert_eq!(
            cfg.visitors
                .iter()
                .map(|v| v.name.as_str())
                .collect::<Vec<_>>(),
            vec!["keep-vis"]
        );
        // `parse_client`（verify / serve 走的路径）语义相同。
        let cfg = parse_client(raw).expect("parse_client 应同样应用 start");
        assert_eq!(cfg.proxies.len(), 1);
        assert_eq!(cfg.visitors.len(), 1);

        // 空 start = 全部启用（官方语义）。
        let all = parse_client_toml(
            "ServerAddr = \"127.0.0.1\"\n[[Proxies]]\nName = \"a\"\nType = \"tcp\"\nLocalIP = \"127.0.0.1\"\nLocalPort = 22\nRemotePort = 6000\n",
        )
        .expect("没有 start 时全部启用");
        assert_eq!(all.proxies.len(), 1);

        // 官方 legacy INI 的 `[common] start = ...` 同样只启动点名的代理。
        let legacy = "[common]\nserver_addr = 127.0.0.1\nserver_port = 7000\nstart = keep\n\
                      [keep]\ntype = tcp\nlocal_ip = 127.0.0.1\nlocal_port = 22\nremote_port = 6000\n\
                      [drop]\ntype = tcp\nlocal_ip = 127.0.0.1\nlocal_port = 23\nremote_port = 6001\n";
        let cfg = parse_client(legacy).expect("legacy start 应能解析");
        assert_eq!(
            cfg.proxies
                .iter()
                .map(|p| p.name.as_str())
                .collect::<Vec<_>>(),
            vec!["keep"]
        );
    }

    /// `start` 作用在 includes 合并后的全集上（`ClientConfig::load` 是 verify /
    /// serve 共同走的入口）。include 文件里只有被点名的代理会被保留。
    #[test]
    fn start_列表在_includes_合并后仍生效() {
        use std::io::Write;
        let dir = std::env::temp_dir().join(format!(
            "nfrp-r8-config-start-{}-include",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let main = dir.join("frpc.toml");
        let inc = dir.join("inc.toml");
        std::fs::File::create(&main)
            .unwrap()
            .write_all(
                b"serverAddr = \"127.0.0.1\"\nstart = [\"from-include\"]\nincludes = [\"inc.toml\"]\n",
            )
            .unwrap();
        std::fs::File::create(&inc)
            .unwrap()
            .write_all(
                b"[[Proxies]]\nName = \"from-include\"\nType = \"tcp\"\n\
                  LocalIP = \"127.0.0.1\"\nLocalPort = 22\nRemotePort = 6000\n\
                  [[Proxies]]\nName = \"skip\"\nType = \"tcp\"\n\
                  LocalIP = \"127.0.0.1\"\nLocalPort = 23\nRemotePort = 6001\n",
            )
            .unwrap();
        let cfg = ClientConfig::load(&main).expect("带 start 的 includes 配置应能加载");
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(
            cfg.proxies
                .iter()
                .map(|p| p.name.as_str())
                .collect::<Vec<_>>(),
            vec!["from-include"]
        );
    }

    #[test]
    fn feature_gates_接受_virtualnet_并拒绝未知门控() {
        let cfg =
            parse_client_toml("ServerAddr = \"127.0.0.1\"\nFeatureGates = { VirtualNet = true }\n")
                .expect("featureGates.VirtualNet 应被接受");
        assert_eq!(cfg.feature_gates.get("VirtualNet"), Some(&true));

        // NFRP snake_case 写法（serde alias）与全下标 [FeatureGates] 都认。
        let cfg =
            parse_client_toml("ServerAddr = \"127.0.0.1\"\n[FeatureGates]\nVirtualNet = true\n")
                .expect("[FeatureGates] 表写法应被接受");
        assert_eq!(cfg.feature_gates.get("VirtualNet"), Some(&true));
        let cfg =
            parse_client("ServerAddr = \"127.0.0.1\"\nfeature_gates = { VirtualNet = true }\n")
                .expect("feature_gates snake_case 应被接受");
        assert_eq!(cfg.feature_gates.get("VirtualNet"), Some(&true));

        // 官方 `validateFeatureGates`：未知门控名直接报错。
        let err =
            parse_client("ServerAddr = \"127.0.0.1\"\nfeatureGates = { UnknownFeature = true }\n")
                .unwrap_err()
                .to_string();
        assert!(
            err.contains("unrecognized feature gate: UnknownFeature"),
            "{err}"
        );

        // 配了 virtualNet 却没开 VirtualNet 门控 → 报错（官方同样）。
        let err =
            parse_client("ServerAddr = \"127.0.0.1\"\nvirtualNet.address = \"100.64.0.2/24\"\n")
                .unwrap_err()
                .to_string();
        assert!(err.contains("VirtualNet feature is not enabled"), "{err}");
        let err = parse_client(
            "ServerAddr = \"127.0.0.1\"\nfeatureGates = { VirtualNet = false }\n\
             virtualNet.address = \"100.64.0.2/24\"\n",
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("VirtualNet feature is not enabled"), "{err}");

        // 开了门控的 virtualNet 正常解析。
        let cfg = parse_client(
            "ServerAddr = \"127.0.0.1\"\nfeatureGates = { VirtualNet = true }\n\
             virtualNet.address = \"100.64.0.2/24\"\n",
        )
        .expect("VirtualNet 门控打开后应能解析");
        assert_eq!(cfg.virtual_net.address, "100.64.0.2/24");

        // 门控值必须是 bool。
        let err =
            parse_client("ServerAddr = \"127.0.0.1\"\nfeatureGates = { VirtualNet = \"yes\" }\n")
                .unwrap_err()
                .to_string();
        assert!(err.contains("VirtualNet") || err.contains("bool"), "{err}");
    }

    /// Round 8 finding 2 的配置级回归：注释里的引号 / 内嵌 `}}` 与
    /// `if $x := ...` / `with $x := ...` 初始化器都要能渲染。
    #[test]
    fn 模板注释与_if_with_初始化器在配置里都能用() {
        let cfg = env_guard("NFRP_R8_CFG_TMPL_TOKEN", "round08-tmpl-token", || {
            parse_client(
                r#"{{/* don't edit: example {{ .Envs.NFRP_R8_CFG_TMPL_TOKEN }} */}}
{{- if $t := .Envs.NFRP_R8_CFG_TMPL_TOKEN }}
ServerAddr = "127.0.0.1"
auth.token = "{{ $t }}"
{{- end }}
{{- with $same := .Envs.NFRP_R8_CFG_TMPL_TOKEN }}
user = "{{ $same }}"
{{- end }}
"#,
            )
        })
        .expect("带注释 / if / with 声明的官方模板配置应能解析");
        assert_eq!(cfg.effective_token(), "round08-tmpl-token");
        assert_eq!(cfg.user, "round08-tmpl-token");
    }
}
