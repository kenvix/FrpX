//! 配置解析入口与 frp 兼容层。
//!
//! 职责：`default_config_path`、glob 匹配、`includes` 单文件解析，以及 `parse_client` / `parse_server` / `parse_client_toml` / `parse_server_toml` 与插件类型清单。
//! 并发/所有权契约：纯解析函数，无锁、无共享可变状态；只读传入的文本，不写文件、不改全局状态。
//! 不变量：支持清单与插件判定**只在本模块定义**（`SUPPORTED_*` / `plugin_key`），其他模块必须复用而不是另写一套。

use std::cell::Cell;
use std::path::{Path, PathBuf};

use crate::error::Result;
use serde::de::DeserializeOwned;

use super::client::{ClientConfig, MetricsServerConfig, WebServerConfig, WebTlsConfig};
use super::server::ServerConfig;
use super::template::render_config_template;
use super::validate::{
    reject_duplicate_names, reject_structured_proxy, reject_structured_visitor,
    reject_unimplemented_types, validate_http_plugin_ops, validate_log_level,
    validate_transport_protocol,
};

/// YAML 1.1 解码器（对齐官方 go-yaml v2 的标量解析/merge/标签语义）。
/// 实现见 `parse/yaml.rs`；也可以用 `serde_norway` 的 1.2 语义，但会把
/// 未加引号的 `y`/`yes`/`010`/`1_000` 当成字符串，与官方不一致。
mod yaml;

// ---------------------------------------------------------------------------
// 官方 `--strict-config`（默认 true）：未知字段是报错还是忽略
// ---------------------------------------------------------------------------
//
// 官方 `frpc/frps --strict-config=false` 会把未知字段静默忽略（`DisallowUnknownFields`
// / `toml.StrictMissingError` 只在 strict=true 时启用；includes 文件也走同一
// 开关）。NFrp 的配置校验传统上始终按 strict 解析，所以默认行为不变；这里
// 用线程局部开关把"本次解析是否 strict"传进 `deserialize_strict` 与
// `frp_config` 的 unknown-field 分支，无需给每个解析函数加参数。
//
// 只在同步解析期间置位：`with_strict_config` 是同步闭包，离开作用域即恢复，
// 不跨 await，也不会泄漏到其它请求/测试线程。
thread_local! {
    static STRICT_CONFIG_MODE: Cell<bool> = const { Cell::new(true) };
}

/// 当前线程的配置解析是否处于官方 strict 模式（默认 true）。
pub(crate) fn strict_config_enabled() -> bool {
    STRICT_CONFIG_MODE.with(Cell::get)
}

/// 在指定的 strict 模式下运行同步配置解析（`--strict-config=false` 时忽略
/// 未知字段）。恢复现场由 `Drop` 保证，即使闭包提前返回/报错。
pub fn with_strict_config<T>(strict: bool, f: impl FnOnce() -> Result<T>) -> Result<T> {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            STRICT_CONFIG_MODE.with(|mode| mode.set(self.0));
        }
    }
    let previous = STRICT_CONFIG_MODE.with(|mode| mode.replace(strict));
    let _restore = Restore(previous);
    f()
}

fn validate_client_tls_trust(cfg: &ClientConfig) -> Result<()> {
    // 官方 0.72.1 `validateTransportConfig`：wss 自始至终启用 TLS，其余
    // 协议必须显式开启 transport.tls.enable 才能要求系统 CA 校验。
    if cfg.tls_use_system_ca
        && !cfg.tls_enable
        && !cfg.transport_protocol.eq_ignore_ascii_case("wss")
        && !cfg.http_upgrade_tls()
    {
        return Err(crate::error::Error::Protocol(
            "transport.tls.useSystemCa requires transport.tls.enable to be true unless transport.protocol is wss or http-upgrade-tls"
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
    // 官方 `--strict-config=false`：未知字段只忽略、不报错（默认 strict 保持
    // 原样）。`serde_ignored` 已经完成反序列化，故直接放行即可。
    if strict_config_enabled() {
        if let Some(path) = ignored.first() {
            return Err(crate::error::Error::Protocol(format!(
                "invalid {kind} config: unknown field `{path}`"
            )));
        }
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
/// 注意这里**只解码、不过滤也不做结构化校验**：上游
/// `LoadAdditionalClientConfigs` 只把 include 里的代理 / 访客追加进主配置，
/// 真正的 `enabled`/`start` 过滤与 `tcpmux`/`annotations` 校验都在合并之后
/// 对整个集合做一次（[`finalize_client_config`]）。这样 include 文件里写的
/// `enabled = false` 或无效代理才会和主配置走完全相同的路径。
pub(super) fn parse_include_file(raw: &str, legacy_ini: bool) -> Result<ClientConfig> {
    // 与上游 `LoadAdditionalClientConfigs` → `LoadConfigureFromFile` 一致：
    // include 文件同样先做 Go 模板渲染。
    let rendered = render_config_template(raw)?;
    let raw = rendered.as_str();
    //
    // include 文件的格式**由主配置决定**（不是重新嗅探）：
    //
    // * legacy INI 主配置：官方 `legacy.ParseClientConfig` 用
    //   `getIncludeContents` 把 include 文件原文拼进主 INI 缓冲区，再交给
    //   `LoadAllProxyConfsFromIni` —— include 里只有代理/访客段，**不要求
    //   `[common]`**（有也会被当作 common 跳过）。NFRP 解析时补一个
    //   `[common]` 头再走 legacy 解码。
    // * TOML/JSON/YAML 主配置：官方 `LoadAdditionalClientConfigs` 对每个
    //   include 调 `LoadConfigureFromFile`（TOML/JSON/YAML 解码），**不会**
    //   识别 legacy INI —— 即使 include 里写了 `[common]`，也会被当成未知
    //   字段拒绝（strict）。所以这条路径不能走 legacy 解析。
    if legacy_ini {
        // 官方 legacy includes 文件通常只有代理段（如 [ssh]），没有
        // [common]。补一个含占位 `server_addr` 的 [common] 头部让它走 legacy
        // 解析（`ClientConfig.server_addr` 没有 serde default，而 include 的
        // common 段最终并不使用）。include 自带 [common] 时 parse_ini 合并同名
        // 段，同样能过。
        return decode_client_rendered(&format!(
            "[common]\nserver_addr = \"include-placeholder\"\n{raw}"
        ));
    }

    let decoded = decode_config_value(raw)?;
    let integral_floats_allowed = decoded.integral_floats_allowed;
    let mut value: toml::Value = decoded.value;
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
    // 官方 `LoadAdditionalClientConfigs` 只把 include 文件解码成完整
    // `ClientConfig`，随后仅取 `proxies` / `visitors`；common 段不跑
    // `ValidateClientCommonConfig`。所以这里走只解码入口，不因 include 里
    // 被忽略的 common 字段（如 `transport.tls.useSystemCa` 的耦合条件）拒绝。
    // JSON include 的 `7000.0` 与 JSON 主配置一样要被 Go int 字段拒绝；
    // 这里 round-trip 成 TOML 文本后重新识别会以为是 TOML，必须把原始格式
    // 的 `integral_floats_allowed` 带过去覆盖。
    decode_client_toml_rendered_with(&text, Some(integral_floats_allowed))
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
    let mut cfg = decode_client_rendered(raw)?;
    finalize_client_config(&mut cfg)?;
    Ok(cfg)
}

/// 只做解码 + 解析期 TLS 自检的客户端配置入口，**不**过滤、不校验代理。
///
/// `ClientConfig::load` 需要先拿到未过滤的主配置，把 includes 合并进来之后再
/// 走一次 [`finalize_client_config`]；`parse_include_file` 同样只解码。
pub(super) fn parse_client_decoded(raw: &str) -> Result<ClientConfig> {
    let rendered = render_config_template(raw)?;
    decode_client_rendered(&rendered)
}

/// 把一份已经解码好的客户端配置收尾到"可启动"状态。
///
/// 执行顺序对齐上游 `pkg/config/load.go` 的
/// `LoadClientConfigResult` → `FilterClientConfigurers` →
/// `ValidateAllClientConfig`：
///
/// 0. **`ClientCommonConfig.Complete()` 的零值默认**（`serverPort = 0` →
///    `7000`、空 `serverAddr` → 回环 `127.0.0.1`；后者取 Go `net.Dial` 把
///    `0.0.0.0` 当本机的行为等价，见 [`ClientConfig::complete`]）在 includes
///    合并后立即施加（官方在 `LoadClientConfigResult` 返回前就调用
///    `result.Common.Complete()`）；
/// 1. **解码类**检查（未知代理 / 访客 / 插件类型）在过滤**之前**；
/// 2. **重名**检查也在过滤之前（上游 `LoadClientConfigResult` 在返回前就查）；
/// 3. 先 `start` 后 `enabled` 过滤（上游 `FilterClientConfigurers` 的顺序）；
/// 4. 对**留下的**代理做结构化校验（tcpmux 约束 + annotations），再校验
///    `featureGates` —— 被 `start` / `enabled` 排除的草稿代理不该拦住启动。
///
/// 主配置（[`parse_client`] / [`parse_client_toml`]）与 include 合并后的全集
/// （[`ClientConfig::load`]、[`ClientConfig::merge_includes`]）都必须调这一个
/// 函数 —— 原先 include 绕开它，`enabled = false`、未知类型、坏 tcpmux 都被放行。
pub(super) fn finalize_client_config(cfg: &mut ClientConfig) -> Result<()> {
    // ⓪ 官方 `ClientCommonConfig.Complete()`：显式 0 / 空串先补默认值。
    //
    // 必须在所有检查与过滤之前（上游 `pkg/config/load.go:390-395` 在 includes
    // 合并后、`validateNoDuplicateNames` 前调用）。若不做，`serverPort = 0`
    // 会原样留到运行期，dial 拼出的 `host:0` 被内核直接拒连（os error 10049），
    // 而 `verify` 还会打印 `127.0.0.1:0` 的假绿灯。
    // 幂等：`load` 里 `merge_includes` 后还会再走一次本函数。
    cfg.complete();
    // 官方 `validateAuthTokenSource`：`auth.token` 与 `auth.tokenSource` 互斥，
    // 两者同时出现直接报 `cannot specify both auth.token and auth.tokenSource`。
    // `normalize_client` 已把 `auth.token` 搬到顶层 `token`（NFRp 兼容写法也
    // 走同一字段），所以必须看合并后的 `effective_token()`。
    if cfg.auth.token_source.is_some() && !cfg.effective_token().trim().is_empty() {
        return Err(crate::error::Error::Protocol(
            "cannot specify both auth.token and auth.tokenSource".to_string(),
        ));
    }
    // 官方 `validateLogConfig`：非法级别不再静默回落 info。
    validate_log_level(&cfg.log_level)?;
    // 官方 `validateAuthConfig`：additionalScopes 只认 HeartBeats / NewWorkConns。
    for scope in &cfg.auth.additional_scopes {
        if scope != "HeartBeats" && scope != "NewWorkConns" {
            return Err(crate::error::Error::Protocol(format!(
                "invalid auth additional scopes, optional values are [HeartBeats NewWorkConns], got {scope:?}"
            )));
        }
    }
    // ① 解码类检查：必须在过滤之前（`enabled = false` 不能把未知类型变成合法）。
    reject_unimplemented_types(cfg)?;
    // ①′ 重名检查：上游在加载阶段（过滤之前）就报 `... is duplicated`。
    reject_duplicate_names(cfg)?;
    // ② 过滤：官方 `FilterClientConfigurers` 先按 `start` 再按 `enabled`。
    cfg.apply_start_filter();
    cfg.apply_enabled_filter();
    // ③ 结构化校验与 featureGates：官方 `ValidateAllClientConfig` 在过滤之后。
    cfg.validate_feature_gates()?;
    // 官方 `validateTransportConfig`：协议枚举与心跳超时约束。
    validate_transport_protocol(&cfg.transport_protocol)?;
    cfg.validate_heartbeat_timeout()?;
    cfg.http_upgrade.validate()?;
    for p in &cfg.proxies {
        reject_structured_proxy(p)?;
    }
    for v in &cfg.visitors {
        reject_structured_visitor(v)?;
    }
    // 客户端 OIDC 的 `httpc` 解析也要跟随顶层 `dnsServer`（除非
    // `[auth.oidc]` 自己显式覆盖）。主配置与 include 合并后统一在这里落一次值，
    // 这样 `TokenSource::new(cfg.auth.oidc.clone())` 不用再改调用方。
    if cfg.auth.oidc.dns_server.trim().is_empty() {
        cfg.auth.oidc.dns_server = cfg.dns_server.clone();
    }
    cfg.unsupported_fields.sort();
    cfg.unsupported_fields.dedup();
    Ok(())
}

/// 解码客户端配置（legacy INI、TOML、JSON 或 YAML），不做 any 过滤 / 代理校验。
fn decode_client_rendered(raw: &str) -> Result<ClientConfig> {
    let cfg = if crate::frp_legacy::is_legacy_ini(raw) {
        let value = crate::frp_legacy::legacy_client_to_value(raw)?;
        // 扫**原文**：`legacy_client_to_value` 只搬认识的键，不认识的丢掉了。
        let unsupported = crate::frp_config::unsupported_fields_ini(raw);
        let mut cfg: ClientConfig = value.try_into()?;
        cfg.unsupported_fields = unsupported;
        cfg.legacy_format = true;
        cfg
    } else {
        parse_client_toml_rendered(raw)?
    };
    Ok(cfg)
}

/// 解析服务端配置文本，自动识别 TOML / legacy INI。规则同 [`parse_client`]。
pub fn parse_server(raw: &str) -> Result<ServerConfig> {
    let rendered = render_config_template(raw)?;
    parse_server_rendered(&rendered)
}

/// 同 [`parse_client`]，但按官方 `--strict-config` 决定未知字段是报错还是
/// 忽略（`strict = false` 对应 `--strict-config=false`）。
pub fn parse_client_with_strict(raw: &str, strict: bool) -> Result<ClientConfig> {
    with_strict_config(strict, || parse_client(raw))
}

/// 同 [`parse_client_toml`]，但按官方 `--strict-config` 决定未知字段行为。
pub fn parse_client_toml_with_strict(raw: &str, strict: bool) -> Result<ClientConfig> {
    with_strict_config(strict, || parse_client_toml(raw))
}

/// 同 [`parse_server`]，但按官方 `--strict-config` 决定未知字段行为。
pub fn parse_server_with_strict(raw: &str, strict: bool) -> Result<ServerConfig> {
    with_strict_config(strict, || parse_server(raw))
}

/// 同 [`parse_server_toml`]，但按官方 `--strict-config` 决定未知字段行为。
pub fn parse_server_toml_with_strict(raw: &str, strict: bool) -> Result<ServerConfig> {
    with_strict_config(strict, || parse_server_toml(raw))
}

/// 读取客户端配置（含模板 / includes），并按官方 `--strict-config` 决定未知
/// 字段是报错还是忽略。`includes` 与主配置共用同一个 strict 开关，与官方
/// `LoadClientConfigResult` → `LoadAdditionalClientConfigs` 一致。
pub fn load_client_config(path: impl AsRef<Path>, strict: bool) -> Result<ClientConfig> {
    with_strict_config(strict, || ClientConfig::load(path))
}

/// 读取服务端配置，并按官方 `--strict-config` 决定未知字段行为。
pub fn load_server_config(path: impl AsRef<Path>, strict: bool) -> Result<ServerConfig> {
    with_strict_config(strict, || ServerConfig::load(path))
}

/// [`parse_server`] 的内层实现：输入**已经渲染过**的配置文本。
fn parse_server_rendered(raw: &str) -> Result<ServerConfig> {
    if crate::frp_legacy::is_legacy_ini(raw) {
        let value = crate::frp_legacy::legacy_server_to_value(raw)?;
        // 在转换后的 value 里查不到“显式写了空值”（`put_str` 只在非空时写入），
        // 所以直接看原始 INI 的 `[common]` 有没有 `bind_addr` 这个键。显式写空
        // 也算“用户写过 bindAddr”，与 TOML 路径的键存在性判定一致（Round 17）。
        let bind_addr_explicit = crate::frp_legacy::parse_ini(raw)
            .and_then(|ini| {
                ini.common_section()
                    .map(|section| section.get("bind_addr").is_some())
            })
            .unwrap_or(false);
        let web_tls_present = has_tls_table(&value, "webServer");
        let metrics_tls_present = has_tls_table(&value, "metricsServer");
        let mut cfg: ServerConfig = value.try_into()?;
        // INI 同样要扫**原文**（转换后的 value 里只剩认识的键）。
        cfg.unsupported_fields = crate::frp_config::unsupported_server_fields_ini(raw);
        cfg.web_server.tls.present = web_tls_present;
        cfg.metrics_server.tls.present = metrics_tls_present;
        cfg.bind_addr_explicitly_set = bind_addr_explicit;
        // 官方 `Complete()`：空 / 空白的 bindAddr 归一成 0.0.0.0。
        cfg.complete();
        validate_server_tls_trust(&cfg)?;
        validate_log_level(&cfg.log_level)?;
        validate_http_plugin_ops(&cfg)?;
        cfg.http_upgrade.validate()?;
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

/// 官方 v0.72.1 的访客插件类型全集（目前只有 `virtual_net`）。
///
/// NFrp 把它映射到原生 `[virtualNet]` + `vnet_port` 通道（见
/// `validate::validate_virtual_net_preflight` 与 `client/src/visitor.rs`）。
pub const SUPPORTED_VISITOR_PLUGIN_TYPES: &[&str] = &["virtual_net"];

/// 这个访客插件类型 NFrp 实现了吗。
pub fn visitor_plugin_type_supported(raw: &str) -> bool {
    let k = plugin_key(raw);
    SUPPORTED_VISITOR_PLUGIN_TYPES
        .iter()
        .any(|t| plugin_key(t) == k)
}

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
///
/// 注：v0.72.1 官方新增了 `virtual_net` 插件（`proxy_plugin.go`）。NFrp 的
/// VirtualNet 走独立的 `[virtualNet]` / `vnet_port` 通道：这个插件在客户端侧
/// 被识别并映射到原生 VirtualNet（`client/src/plugin.rs` 的
/// `Plugin::VirtualNet`），因此计入已实现清单。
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
    "virtual_net",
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
    "virtual_net",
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

/// 解析客户端配置文本（TOML；TOML 语法失败时按官方顺序接受 JSON / YAML）。
///
/// 解析前先过一遍 [`crate::frp_config::normalize_client`]，所以**原版 frpc 的
/// 配置可以直接拿来用**（`serverAddr` / `localIP` / `localPort` / `auth.token` /
/// 顶层 `[metadatas]` ...）。NFrp 自己的写法同时有效，两种写法混用时原生字段优先。
///
/// 需要"连 legacy INI 一起认"时用 [`parse_client`]（`ClientConfig::load` 走的那个）。
pub fn parse_client_toml(raw: &str) -> Result<ClientConfig> {
    let rendered = render_config_template(raw)?;
    let mut cfg = parse_client_toml_rendered(&rendered)?;
    // 与 `parse_client` 的对外语义保持一致：与主配置 / `ClientConfig::load`
    // 走同一个收尾函数（enabled / start 过滤 + 类型 / 结构化校验 + 重名）。
    finalize_client_config(&mut cfg)?;
    Ok(cfg)
}

/// TOML 客户端配置的只解码路径（normalize + strict 解码），不做 common 段
/// 的语义校验；主配置与 include 共用。
fn decode_client_toml_rendered(raw: &str) -> Result<ClientConfig> {
    decode_client_toml_rendered_with(raw, None)
}

/// [`decode_client_toml_rendered`] 的实现；`integral_floats_allowed` 为
/// `Some` 时强制覆盖由当前文本识别出的格式语义（供 include 的 TOML 文本
/// round-trip 保留原始 JSON 格式用）。
fn decode_client_toml_rendered_with(
    raw: &str,
    integral_floats_allowed: Option<bool>,
) -> Result<ClientConfig> {
    let decoded = decode_config_value(raw)?;
    let integral_floats_allowed =
        integral_floats_allowed.unwrap_or(decoded.integral_floats_allowed);
    let mut value: toml::Value = decoded.value;
    // 必须在 normalize **之前**扫描：normalize 会按搬家表改键名
    // （`poolCount` → `pool_count` 之类），拿原始键名对照清单才准。
    let unsupported = crate::frp_config::unsupported_fields(&value);
    crate::frp_config::normalize_client(&mut value, integral_floats_allowed)?;
    // 官方 `ClientConfig` 的零值经过 `Complete()` 会把空 / 缺失的 `serverAddr`
    // 归一成 `127.0.0.1`；空文件、只有注释、顶层 `null` 的 YAML/JSON 都等于
    // 空配置，官方 `frpc verify` 直接通过。NFRP 的 `server_addr` 没有 serde
    // default，这里补一个空串占位，交给后面的 `complete()` 归一（不能直接写
    // 127.0.0.1，否则会绕过 `complete()` 的单一真源）；`unsupported_fields`
    // 已在补键之前扫描，不会把占位算成用户字段。
    if let Some(table) = value.as_table_mut() {
        let has_server_addr = table
            .keys()
            .any(|k| k.eq_ignore_ascii_case("server_addr") || k.eq_ignore_ascii_case("serverAddr"));
        if !has_server_addr {
            table.insert(
                "server_addr".to_string(),
                toml::Value::String(String::new()),
            );
        }
    }
    // Round 23：官方按代理类型分结构 unmarshal；NFRp 是扁平结构，需要在这里
    // 补上"字段不属于该类型 → unknown field"的 strict 语义（否则 `http` 写
    // `remotePort` 会被静默忽略并回绿灯）。
    // 非 strict（官方 `--strict-config=false`）时，类型专属字段写错位置属于
    // "未知字段"，应被忽略而不是报错。
    if strict_config_enabled() {
        crate::frp_config::validate_proxy_fields_by_type(&value)?;
    }
    let web_tls_present = has_tls_table(&value, "webServer");
    let metrics_tls_present = has_tls_table(&value, "metricsServer");
    let mut cfg: ClientConfig = deserialize_strict(&value, "client")?;
    cfg.unsupported_fields = unsupported;
    cfg.web_server.tls.present = web_tls_present;
    cfg.metrics_server.tls.present = metrics_tls_present;
    Ok(cfg)
}

/// 主配置的 TOML 解码路径：在 [`decode_client_toml_rendered`] 之上再加 common
/// 段解析期 TLS 耦合校验（include 文件不跑这一层，与官方一致）。
fn parse_client_toml_rendered(raw: &str) -> Result<ClientConfig> {
    let cfg = decode_client_toml_rendered(raw)?;
    validate_client_tls_trust(&cfg)?;
    Ok(cfg)
}

/// 解析服务端配置文本（TOML；TOML 语法失败时按官方顺序接受 JSON / YAML）。
/// 同 [`parse_client_toml`]，兼容原版 `frps.toml` 的字段名。
pub fn parse_server_toml(raw: &str) -> Result<ServerConfig> {
    let rendered = render_config_template(raw)?;
    parse_server_toml_rendered(&rendered)
}

fn parse_server_toml_rendered(raw: &str) -> Result<ServerConfig> {
    let decoded = decode_config_value(raw)?;
    let integral_floats_allowed = decoded.integral_floats_allowed;
    let mut value: toml::Value = decoded.value;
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
    crate::frp_config::normalize_server(&mut value, integral_floats_allowed)?;
    let web_tls_present = has_tls_table(&value, "webServer");
    let metrics_tls_present = has_tls_table(&value, "metricsServer");
    let mut cfg: ServerConfig = deserialize_strict(&value, "server")?;
    cfg.unsupported_fields = unsupported;
    cfg.bind_addr_explicitly_set = bind_addr_explicit;
    // 官方 `Complete()`：空 / 空白的 bindAddr 归一成 0.0.0.0（Round 17）。
    cfg.complete();
    // 官方 `ValidateServerConfig`：日志级别与 httpPlugins ops 枚举。
    validate_log_level(&cfg.log_level)?;
    validate_http_plugin_ops(&cfg)?;
    // 同客户端：`auth.token` 与 `auth.tokenSource` 互斥（官方
    // `validateAuthTokenSource`）。
    if cfg.auth.token_source.is_some() && !cfg.effective_auth().token.trim().is_empty() {
        return Err(crate::error::Error::Protocol(
            "cannot specify both auth.token and auth.tokenSource".to_string(),
        ));
    }
    cfg.web_server.tls.present = web_tls_present;
    cfg.metrics_server.tls.present = metrics_tls_present;
    validate_server_tls_trust(&cfg)?;
    cfg.http_upgrade.validate()?;
    Ok(cfg)
}

/// 解码后的值 + 该格式的 Go-int 浮点语义。
struct DecodedConfig {
    value: toml::Value,
    /// 只有 TOML / YAML 路径允许把整值 float 折成 int（官方先解成 `any` 再
    /// `json.Marshal`，`7000.0` 变 `"7000"`）。
    ///
    /// JSON 路径官方直接 `encoding/json.Unmarshal` 原始字节：Go int 字段
    /// 只认整数字面量，`{"serverPort":7000.0}`（哪怕数值是整数）报
    /// `cannot unmarshal number 7000.0 into int` —— 这里必须为 `false`。
    integral_floats_allowed: bool,
}

/// 把配置文本解码成 [`DecodedConfig`]：TOML 优先，失败后接受官方 v0.72.1 的
/// JSON / YAML 配置（`pkg/config/load.go:176-217`）。
///
/// 官方 `LoadConfigure` 的顺序是：先试 TOML；TOML 失败时，首个非空白字节为
/// `{` 就按 JSON 解，否则按 YAML 解。这里保持同样的识别顺序。JSON / YAML
/// 数据模型先转成 [`toml::Value`]，再交给已有的 normalize / strict 校验 /
/// defaults 管线 —— 不另写一套字段映射，两个方向不会漂移。
///
/// 注意 TOML/YAML 与 JSON 的 Go-int 语义不同（见
/// [`DecodedConfig::integral_floats_allowed`]），由返回的标志交给 normalize。
fn decode_config_value(raw: &str) -> Result<DecodedConfig> {
    let toml_err = match toml::from_str::<toml::Value>(raw) {
        Ok(value) => {
            return Ok(DecodedConfig {
                value,
                integral_floats_allowed: true,
            })
        }
        Err(err) => err,
    };

    if raw.trim_start().starts_with('{') {
        let value: serde_json::Value = serde_json::from_str(raw)?;
        if value.is_null() {
            // 官方 `json.Unmarshal("null", &cfg)` 是空操作：零值配置随后由
            // `Complete()` 填默认值。
            return Ok(DecodedConfig {
                value: json_value_to_toml(serde_json::Value::Object(serde_json::Map::new()))?,
                integral_floats_allowed: false,
            });
        }
        return Ok(DecodedConfig {
            value: json_value_to_toml(value)?,
            integral_floats_allowed: false,
        });
    }

    let value = match yaml::from_str(raw) {
        // 空文档 / 只有注释 / `null` / `~`：官方 `yaml.Unmarshal` 得到 nil，
        // 再 `json.Marshal(nil)` → `null`，严格解码到 struct 是空操作 —— 即
        // 空配置，等价于空 mapping（随后 `Complete()` 补默认值）。
        Ok(serde_json::Value::Null) => {
            json_value_to_toml(serde_json::Value::Object(serde_json::Map::new()))
        }
        Ok(value) if value.is_object() => json_value_to_toml(value),
        // YAML 标量/序列不可能是顶层配置；对“其实是写坏的 TOML”保留 TOML
        // 的原始语法错误，比一个 "invalid type: string" 更有指向性。
        Ok(_) => Err(toml_err.into()),
        Err(yaml_err) => Err(crate::error::Error::Protocol(format!(
            "toml error: {toml_err}; yaml error: {yaml_err}"
        ))),
    }?;
    Ok(DecodedConfig {
        value,
        integral_floats_allowed: true,
    })
}

/// 把 JSON（以及经 `yaml` 模块按 YAML 1.1 解出的 YAML）数据转成 TOML 数据模型。
///
/// * 映射值里的 `null` 视为“未设置”并删掉该键，让后续默认值照常生效
///   （Go 的 JSON/YAML 解码对 pointer / slice / map 的 null 也是零值语义）。
/// * 数组里的 `null` 在 Go 的 `encoding/json` 里是“目标类型的零值”：字符串
///   数组得到 `""`（官方 `includes: [null]`、`customDomains: [null]` 都通过），
///   结构体数组得到零值结构体。TOML 没有 null，这里按目标字段折成零值：
///   普通数组元素 → 空串；`allowPorts` → `{ start = 0, end = 0 }`；
///   `httpPlugins` / `httpHeaders` → 空表（字段都有 serde 默认值，等价零值）。
///   结构体字段没有默认值时（如 `proxies` / `visitors` 的 `name`）仍会像官方
///   一样报错（官方是 “type is required”，NFRP 是 missing field）。
/// * 数字保持整数 / 浮点两类；TOML 的整数是 `i64`，越界直接报错。
fn json_value_to_toml(value: serde_json::Value) -> Result<toml::Value> {
    /// 数组里的 `null` 折成目标类型的零值；`field` 是数组所在键（任意嵌套层级）。
    fn null_array_element(field: Option<&str>) -> toml::Value {
        let normalized: String = field
            .unwrap_or("")
            .chars()
            .filter(|c| *c != '_')
            .flat_map(char::to_lowercase)
            .collect();
        match normalized.as_str() {
            // 官方 types.PortsRange 的零值：{Start:0, End:0, Single:0}。
            "allowports" => {
                let mut table = toml::map::Map::new();
                table.insert("start".to_string(), toml::Value::Integer(0));
                table.insert("end".to_string(), toml::Value::Integer(0));
                toml::Value::Table(table)
            }
            // HttpPluginConfig / HttpHeader 的所有字段都有 serde 默认值，空表即零值。
            "httpplugins" | "httpheaders" => toml::Value::Table(toml::map::Map::new()),
            // 其余按 Go 的 string 零值。
            _ => toml::Value::String(String::new()),
        }
    }

    fn convert(value: serde_json::Value, field: Option<&str>) -> Result<toml::Value> {
        Ok(match value {
            serde_json::Value::Null => {
                return Err(crate::error::Error::Protocol(
                    "config contains null where TOML has no null value".to_string(),
                ))
            }
            serde_json::Value::Bool(v) => toml::Value::Boolean(v),
            serde_json::Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    toml::Value::Integer(i)
                } else if let Some(u) = n.as_u64() {
                    let i = i64::try_from(u).map_err(|_| {
                        crate::error::Error::Protocol(format!(
                            "config integer {u} is out of TOML i64 range"
                        ))
                    })?;
                    toml::Value::Integer(i)
                } else if let Some(f) = n.as_f64() {
                    if !f.is_finite() {
                        return Err(crate::error::Error::Protocol(format!(
                            "config number {f} is not finite"
                        )));
                    }
                    toml::Value::Float(f)
                } else {
                    return Err(crate::error::Error::Protocol(format!(
                        "unsupported config number {n}"
                    )));
                }
            }
            serde_json::Value::String(s) => toml::Value::String(s),
            serde_json::Value::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    if item.is_null() {
                        out.push(null_array_element(field));
                    } else {
                        out.push(convert(item, None)?);
                    }
                }
                toml::Value::Array(out)
            }
            serde_json::Value::Object(map) => {
                let mut table = toml::map::Map::new();
                for (key, value) in map {
                    if value.is_null() {
                        continue;
                    }
                    let converted = convert(value, Some(&key))?;
                    table.insert(key, converted);
                }
                toml::Value::Table(table)
            }
        })
    }

    let value = convert(value, None)?;
    if !value.is_table() {
        return Err(crate::error::Error::Protocol(
            "config root must be a mapping/table".to_string(),
        ));
    }
    Ok(value)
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

    /// 把路径写成 TOML/JSON/YAML 都可用的带引号字符串（正斜杠避免转义差异）。
    fn quoted_path(path: &std::path::Path) -> String {
        format!("\"{}\"", path.to_string_lossy().replace('\\', "/"))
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

    /// `httpSys` 的两个 URL 前缀字段与 `defaultRole` 也必须进大小写折叠表；
    /// 否则 `HttpUrlPrefixes` / `HTTPURLPREFIXES` 会被 `deny_unknown_fields`
    /// 拒掉（Round 27 finding）。
    #[test]
    fn http_sys前缀与_default_role_大小写折叠() {
        let raw = r#"
BindPort = 7000
DefaultRole = "fallback"
[HTTPSYS]
Enable = false
HTTP_URL_PREFIXES = ["http://127.0.0.1:8080/"]
HttpsUrlPrefixes = ["https://127.0.0.1:8443/"]
"#;
        let cfg =
            parse_server_toml(raw).expect("httpSys 前缀与 defaultRole 的大小写变体必须能解析");
        assert!(!cfg.http_sys.enable);
        assert_eq!(
            cfg.http_sys.http_url_prefixes,
            vec!["http://127.0.0.1:8080/".to_string()]
        );
        assert_eq!(
            cfg.http_sys.https_url_prefixes,
            vec!["https://127.0.0.1:8443/".to_string()]
        );
        assert_eq!(cfg.default_role, "fallback");

        let cfg = parse_server_toml(
            "BindPort = 7000\n[httpSys]\nHTTPURLPREFIXES = [\"http://127.0.0.1:8081/\"]\n",
        )
        .expect("HTTPURLPREFIXES 应折叠到 httpUrlPrefixes");
        assert_eq!(
            cfg.http_sys.http_url_prefixes,
            vec!["http://127.0.0.1:8081/".to_string()]
        );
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
        // Round 10：官方 v0.72.1 的 virtual_net 插件（proxy + visitor）都必须
        // 被保留下来，而不是只“解析通过”却在运行时静默空转。
        let vnet_proxy = cfg
            .proxies
            .iter()
            .find(|p| p.name == "vnet-server")
            .expect("官方完整示例应包含 vnet-server");
        assert_eq!(vnet_proxy.plugin, "virtual_net");
        let vnet_visitor = cfg
            .visitors
            .iter()
            .find(|v| v.name == "vnet-visitor")
            .expect("官方完整示例应包含 vnet-visitor");
        assert_eq!(vnet_visitor.plugin, "virtual_net");
        assert_eq!(vnet_visitor.plugin_destination_ip, "100.86.0.1");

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
            parse_server(
                "[common]\nbind_addr = 127.0.0.1\nbind_port = {{ .Envs.NFRP_R7_CFG_SRV_INI }}\n",
            )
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
        let main_body = format!(
            "serverAddr = \"127.0.0.1\"\nincludes = [{}]\n",
            quoted_path(&inc)
        );
        std::fs::File::create(&main)
            .unwrap()
            .write_all(main_body.as_bytes())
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
        let main_body = format!(
            "serverAddr = \"127.0.0.1\"\nstart = [\"from-include\"]\nincludes = [{}]\n",
            quoted_path(&inc)
        );
        std::fs::File::create(&main)
            .unwrap()
            .write_all(main_body.as_bytes())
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

    // ---- Round 9：includes 的 enabled 过滤与完整校验 ----

    /// 建一个主配置 + 一个 include 文件的临时目录并调用 `ClientConfig::load`。
    fn load_with_include(tag: &str, include_body: &str) -> Result<ClientConfig> {
        let dir =
            std::env::temp_dir().join(format!("nfrp-r9-config-inc-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let inc = dir.join("inc.toml");
        std::fs::write(
            dir.join("frpc.toml"),
            format!(
                "serverAddr = \"127.0.0.1\"\nincludes = [{}]\n",
                quoted_path(&inc)
            ),
        )
        .unwrap();
        std::fs::write(&inc, include_body).unwrap();
        let result = ClientConfig::load(dir.join("frpc.toml"));
        let _ = std::fs::remove_dir_all(&dir);
        result
    }

    /// 回归（Round 9 Finding 1）：include 里的 `enabled = false` 代理 / 访客
    /// 原先绕过解析期的 enabled 过滤、被真的启动；合并后必须再过滤一次。
    #[test]
    fn includes_里_enabled_false_的代理与访客会被过滤() {
        let cfg = load_with_include(
            "disabled",
            r#"
[[proxies]]
name = "inc-enabled"
type = "tcp"
localPort = 2001
remotePort = 6001

[[proxies]]
name = "inc-disabled"
type = "tcp"
localPort = 2002
remotePort = 6002
enabled = false

[[visitors]]
name = "inc-vis-enabled"
type = "stcp"
serverName = "provider"
secretKey = "k"
bindPort = 9001

[[visitors]]
name = "inc-vis-disabled"
type = "stcp"
serverName = "provider"
secretKey = "k"
bindPort = 9002
enabled = false
"#,
        )
        .expect("include 里 enabled=false 的条目应被静默过滤，而不是报错");
        assert_eq!(
            cfg.proxies
                .iter()
                .map(|p| p.name.as_str())
                .collect::<Vec<_>>(),
            vec!["inc-enabled"],
            "include 里 enabled=false 的代理不能留在启动集合里"
        );
        assert_eq!(
            cfg.visitors
                .iter()
                .map(|v| v.name.as_str())
                .collect::<Vec<_>>(),
            vec!["inc-vis-enabled"],
            "include 里 enabled=false 的访客也不能留下"
        );
    }

    /// `enabled=false` + `start` 一起出现时，合并后两者都仍要生效（官方
    /// `FilterClientConfigurers` 先 start 后 enabled）。
    #[test]
    fn includes_合并后_enabled_与_start_过滤都生效() {
        let dir = std::env::temp_dir().join(format!(
            "nfrp-r9-config-inc-{}-start-enabled",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let inc = dir.join("inc.toml");
        std::fs::write(
            dir.join("frpc.toml"),
            format!(
                "serverAddr = \"127.0.0.1\"\nstart = [\"wanted\"]\nincludes = [{}]\n",
                quoted_path(&inc)
            ),
        )
        .unwrap();
        std::fs::write(
            &inc,
            r#"
[[proxies]]
name = "wanted"
type = "tcp"
localPort = 2001
remotePort = 6001

[[proxies]]
name = "skipped-by-start"
type = "tcp"
localPort = 2002
remotePort = 6002

[[proxies]]
name = "disabled-but-selected"
type = "tcp"
localPort = 2003
remotePort = 6003
enabled = false
"#,
        )
        .unwrap();
        let cfg = ClientConfig::load(dir.join("frpc.toml")).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(
            cfg.proxies
                .iter()
                .map(|p| p.name.as_str())
                .collect::<Vec<_>>(),
            vec!["wanted"]
        );
    }

    /// 回归（Round 9 Finding 2）：include 里的未知代理类型 / 未知插件 / 坏
    /// tcpmux / 非法 annotations 原先全部放行，`verify` 假绿灯。合并后必须和
    /// 主配置一样被拒绝。
    #[test]
    fn includes_里的非法代理与主配置同样被拒绝() {
        let cases: &[(&str, &str, &[&str])] = &[
            (
                "bad-type",
                "[[proxies]]\nname = \"inc-bad\"\ntype = \"bogus\"\nlocalPort = 22\n",
                &["bogus", "不受支持"],
            ),
            (
                "bogus-plugin",
                "[[proxies]]\nname = \"inc-bad\"\ntype = \"tcp\"\nlocalPort = 22\n[proxies.plugin]\ntype = \"bogus\"\n",
                &["bogus", "插件"],
            ),
            (
                "bad-tcpmux",
                // 带一个合法域名，确保命中的是 multiplexer 缺失（tcpmux 的域名
                // 入口由 Round 10 新增的 `reject_bad_domain_config` 先查）。
                "[[proxies]]\nname = \"inc-bad\"\ntype = \"tcpmux\"\ncustomDomains = [\"a.b\"]\nlocalPort = 22\n",
                &["inc-bad", "multiplexer"],
            ),
            (
                "bad-annotation",
                "[[proxies]]\nname = \"inc-bad\"\ntype = \"tcp\"\nlocalPort = 22\n[proxies.annotations]\n\"bad key!!\" = \"x\"\n",
                &["inc-bad", "bad key!!"],
            ),
        ];
        for (tag, body, needles) in cases {
            let err = match load_with_include(tag, body) {
                Ok(_) => panic!("include 里的非法代理（{tag}）必须被拒绝"),
                Err(e) => e.to_string(),
            };
            for &needle in *needles {
                assert!(
                    err.contains(needle),
                    "include 错误信息应包含 {needle:?}（{tag}）：{err}"
                );
            }
        }
    }

    /// 回归（Round 9 S1）：`start` 排除的代理不该被结构化校验拦住
    /// （官方先 FilterClientConfigurers 再 ValidateAllClientConfig）。
    #[test]
    fn start_排除的坏_tcpmux_不再拦住启动() {
        let raw = r#"
ServerAddr = "127.0.0.1"
Start = ["good"]

[[Proxies]]
Name = "good"
Type = "tcp"
LocalPort = 22
RemotePort = 6000

[[Proxies]]
Name = "draft-bad"
Type = "tcpmux"
LocalPort = 23
"#;
        let cfg = parse_client(raw).expect("start 排除的草稿 tcpmux 不应被结构化校验拦住");
        assert_eq!(
            cfg.proxies
                .iter()
                .map(|p| p.name.as_str())
                .collect::<Vec<_>>(),
            vec!["good"]
        );
        // 没有 start 时同一条坏 tcpmux 仍必须被拒。
        let err = parse_client(&raw.replace("Start = [\"good\"]", ""))
            .unwrap_err()
            .to_string();
        assert!(err.contains("draft-bad"), "{err}");
    }

    /// 回归（Round 9 S4）：public `parse_client_toml` 与 `parse_client` /
    /// `ClientConfig::load` 必须同一套语义（enabled 过滤 + 类型/结构化校验）。
    #[test]
    fn parse_client_toml_与_parse_client_语义一致() {
        let disabled = parse_client_toml(
            "ServerAddr = \"127.0.0.1\"\n\
             [[Proxies]]\nName = \"off\"\nType = \"tcp\"\nLocalPort = 22\nRemotePort = 6000\nEnabled = false\n",
        )
        .expect("enabled=false 的配置应能解析");
        assert!(
            disabled.proxies.is_empty(),
            "parse_client_toml 也必须过滤 enabled=false"
        );

        let err = parse_client_toml(
            "ServerAddr = \"127.0.0.1\"\n\
             [[Proxies]]\nName = \"bad\"\nType = \"bogus\"\nLocalPort = 22\n",
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("bogus"), "{err}");
    }

    /// 回归（Round 9）：客户端顶层 `dnsServer` 必须传到 OIDC 的 `httpc`
    /// 选项里；`[auth.oidc] dnsServer` 可以显式覆盖，服务端也可单独配置。
    #[test]
    fn dns_server_会传给_oidc_的_httpc_选项() {
        let cfg = parse_client("serverAddr = \"127.0.0.1\"\ndnsServer = \"127.0.0.1:5353\"\n")
            .expect("顶层 dnsServer 应能解析");
        assert_eq!(
            cfg.auth.oidc.dns_server, "127.0.0.1:5353",
            "客户端 OIDC 必须跟随顶层 dnsServer"
        );

        let cfg = parse_client(
            "serverAddr = \"127.0.0.1\"\ndnsServer = \"1.1.1.1\"\n\
             [auth.oidc]\ndnsServer = \"10.0.0.2\"\n",
        )
        .expect("auth.oidc.dnsServer 覆盖应能解析");
        assert_eq!(
            cfg.auth.oidc.dns_server, "10.0.0.2",
            "[auth.oidc] dnsServer 显式配置优先于顶层"
        );

        let sv = parse_server(
            "bindPort = 7000\n[auth.oidc]\nissuer = \"https://idp.example\"\ndnsServer = \"10.0.0.3\"\n",
        )
        .expect("服务端 auth.oidc.dnsServer 应能解析");
        assert_eq!(sv.auth.oidc.dns_server, "10.0.0.3");
    }

    // ---- Round 21 extra：官方 ClientCommonConfig.Complete() 的零值默认 ----

    /// 官方 frpc 接受 `serverPort = 0` 并用默认 7000（`ClientCommonConfig.Complete`
    /// 的 `util.EmptyOr(c.ServerPort, 7000)`）；NFRP 原先只有 serde `default`（只在
    /// 键不存在时生效），显式 0 会原样保留，运行期拼出 `host:0` 去拨号必失败。
    #[test]
    fn 客户端_serverport_零折算成默认七千() {
        // TOML 的两个公开入口：parse_client_toml（仅 TOML）与 parse_client（自动识别）。
        for raw in [
            "serverAddr = \"127.0.0.1\"\nserverPort = 0\n",
            "serverAddr = \"127.0.0.1\"\nserver_port = 0\n",
            // 官方 Go 解码大小写不敏感；混合大小写同样要归一。
            "ServerAddr = \"127.0.0.1\"\nServerPort = 0\n",
        ] {
            let cfg = parse_client_toml(raw).expect("serverPort=0 的 TOML 应能解析");
            assert_eq!(cfg.server_port, 7000, "parse_client_toml：{raw:?}");
            let cfg = parse_client(raw).expect("serverPort=0 的 TOML 应能解析");
            assert_eq!(cfg.server_port, 7000, "parse_client：{raw:?}");
        }

        // 直接 serde 反序列化（`toml::from_str::<ClientConfig>`，不经 normalize，
        // 所以用原生 snake_case 键）也走同一归一，与 server 的 `bindPort = 0`
        // 反序列化口径一致。
        let direct: ClientConfig =
            toml::from_str("server_addr = \"127.0.0.1\"\nserver_port = 0\n").expect("直接反序列化");
        assert_eq!(direct.server_port, 7000);

        // legacy INI：`put_int` 会把 `server_port = 0` 写进表，同样必须到 7000。
        let ini = "[common]\nserver_addr = 127.0.0.1\nserver_port = 0\n";
        let cfg = parse_client(ini).expect("server_port=0 的 legacy INI 应能解析");
        assert_eq!(
            cfg.server_port, 7000,
            "legacy INI server_port=0 必须默认 7000"
        );

        // 显式非零值必须原样保留，不能被“默认化”。
        for port in [1i64, 7000, 7001, 65535] {
            let toml = format!("serverAddr = \"127.0.0.1\"\nserverPort = {port}\n");
            assert_eq!(
                parse_client_toml(&toml).unwrap().server_port,
                port,
                "TOML 显式端口 {port} 必须保留"
            );
            let ini = format!("[common]\nserver_addr = 127.0.0.1\nserver_port = {port}\n");
            assert_eq!(
                parse_client(&ini).unwrap().server_port,
                port,
                "INI 显式端口 {port} 必须保留"
            );
        }

        // 键不存在时仍走 serde 默认 7000。
        assert_eq!(
            parse_client_toml("serverAddr = \"127.0.0.1\"\n")
                .unwrap()
                .server_port,
            7000
        );

        // `complete()` 对直接构造的 `server_port = 0` 再兜一层，且幂等。
        let mut manual = ClientConfig {
            server_port: 0,
            ..ClientConfig::default()
        };
        manual.complete();
        assert_eq!(manual.server_port, 7000);
        manual.complete();
        assert_eq!(manual.server_port, 7000);
    }

    /// 相关症状（同一处 `Complete()` 缺口）：官方把显式 `serverAddr = ""` 按零值
    /// 补成 `0.0.0.0`，而 Go `net.Dial` 把 `0.0.0.0` 当本机；NFRP 原先保留空串，
    /// `verify` 打印 `服务端：:7000`，拨号也失败。这里取行为等价：空 / 全空白 →
    /// `127.0.0.1`，verify 与 dial 都能真正连上（Windows 上 `connect(0.0.0.0)`
    /// 会报 os error 10049）。显式写 `serverAddr = "0.0.0.0"` 仍原样保留。
    #[test]
    fn 客户端空_serveraddr_归一成回环_127_0_0_1() {
        for raw in [
            "serverAddr = \"\"\nserverPort = 7000\n",
            "serverAddr = \"   \\t \"\nserverPort = 7000\n",
            "server_addr = \"\"\nserver_port = 7000\n",
        ] {
            let cfg = parse_client_toml(raw).expect("空 serverAddr 应能解析");
            assert_eq!(cfg.server_addr, "127.0.0.1", "输入 {raw:?}");
            let cfg = parse_client(raw).expect("空 serverAddr 应能解析");
            assert_eq!(cfg.server_addr, "127.0.0.1", "输入 {raw:?}");
        }

        // 非空地址两侧空白去掉（与 ServerConfig::complete 同口径），其余原样保留。
        let cfg = parse_client_toml("serverAddr = \"  frp.example.com  \"\n").expect("解析");
        assert_eq!(cfg.server_addr, "frp.example.com");
        let cfg = parse_client_toml("serverAddr = \"frp.example.com\"\nserverPort = 443\n")
            .expect("解析");
        assert_eq!(cfg.server_addr, "frp.example.com");
        assert_eq!(cfg.server_port, 443, "非空 serverAddr 时端口不受影响");

        // 显式写 `0.0.0.0` 是用户的值，保持原样（Linux 上可连本机；Windows 上
        // connect(0.0.0.0) 的限制是 dial 层已知 caveat，不在这里擅自改写）。
        let cfg = parse_client_toml("serverAddr = \"0.0.0.0\"\nserverPort = 7000\n").expect("解析");
        assert_eq!(cfg.server_addr, "0.0.0.0");

        // 直接构造的空地址同样由 complete() 兜底。
        let mut manual = ClientConfig {
            server_addr: String::new(),
            ..Default::default()
        };
        manual.complete();
        assert_eq!(manual.server_addr, "127.0.0.1");
    }

    /// verify 与启动共同走的 `ClientConfig::load` 必须产出完成后的配置：这样
    /// `verify` 打印的 `服务端：host:port` 与 dial 拼出的拨号目标都不会是 `:0`。
    #[test]
    fn load_后的零_serverport_可拼出有效拨号地址() {
        use std::net::SocketAddr;

        let dir = std::env::temp_dir().join(format!(
            "nfrp-r21-client-serverport-zero-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // TOML 主配置 + includes：load 会走两次 finalize（merge_includes 后 + 返回前）。
        let toml_main = dir.join("frpc.toml");
        let inc = dir.join("inc.toml");
        std::fs::write(
            &toml_main,
            format!(
                "serverAddr = \"127.0.0.1\"\nserverPort = 0\nincludes = [{}]\n\
                 loginFailExit = false\n",
                quoted_path(&inc)
            ),
        )
        .unwrap();
        std::fs::write(
            &inc,
            "[[proxies]]\nname = \"zero-probe\"\ntype = \"tcp\"\n\
             localIP = \"127.0.0.1\"\nlocalPort = 1\nremotePort = 6000\n",
        )
        .unwrap();
        // legacy INI 主配置同样走 load。
        let ini_main = dir.join("frpc.ini");
        std::fs::write(
            &ini_main,
            "[common]\nserver_addr = 127.0.0.1\nserver_port = 0\nlogin_fail_exit = false\n\
             [zero-probe]\ntype = tcp\nlocal_ip = 127.0.0.1\nlocal_port = 1\nremote_port = 6000\n",
        )
        .unwrap();
        // 空地址 + 零端口同时出现。
        let empty_addr = dir.join("frpc-empty-addr.toml");
        std::fs::write(&empty_addr, "serverAddr = \"\"\nserverPort = 0\n").unwrap();

        let toml_cfg = ClientConfig::load(&toml_main).expect("serverPort=0 的 TOML 应能加载");
        let ini_cfg = ClientConfig::load(&ini_main).expect("server_port=0 的 INI 应能加载");
        let empty_cfg = ClientConfig::load(&empty_addr).expect("空 serverAddr 应能加载");
        let _ = std::fs::remove_dir_all(&dir);

        for cfg in [&toml_cfg, &ini_cfg] {
            assert_eq!(cfg.server_port, 7000, "load 后 serverPort=0 必须默认 7000");
            assert_eq!(cfg.server_addr, "127.0.0.1");
            // 与 client/src/dial.rs 的 `format!("{}:{}", cfg.server_addr, cfg.server_port)`
            // 以及 verify 的 `服务端：{}:{}` 输出同口径。
            let dial_target = format!("{}:{}", cfg.server_addr, cfg.server_port);
            assert_eq!(dial_target, "127.0.0.1:7000");
            assert_ne!(dial_target, "127.0.0.1:0");
            let addr: SocketAddr = dial_target.parse().expect("拨号目标必须是合法 SocketAddr");
            assert_eq!(addr.port(), 7000);
        }
        assert_eq!(
            toml_cfg.proxies.len(),
            1,
            "includes 合并不能因 complete 受影响"
        );
        assert_eq!(ini_cfg.proxies.len(), 1);

        assert_eq!(empty_cfg.server_addr, "127.0.0.1");
        assert_eq!(empty_cfg.server_port, 7000);
        let dial_target = format!("{}:{}", empty_cfg.server_addr, empty_cfg.server_port);
        assert_eq!(dial_target, "127.0.0.1:7000");
        let addr: SocketAddr = dial_target
            .parse()
            .expect("空地址归一后也应是合法 SocketAddr");
        assert_eq!(addr.port(), 7000);
    }

    /// JSON include 的 `7000.0` 与 JSON 主配置同语义（官方直接 encoding/json
    /// → Go int 只认整数字面量 → 拒）；TOML/YAML include 仍接受整值 float。
    /// `parse_include_file` 内部会 round-trip 成 TOML 文本重新识别，容易把
    /// JSON include“洗成” TOML 而误放行 —— 这里锁定原始格式被保留。
    #[test]
    fn json_include_integral_floats_follow_json_semantics() {
        let dir = std::env::temp_dir().join(format!(
            "nfrp-r28-json-include-floats-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let main = dir.join("frpc.toml");
        let inc_json = dir.join("inc.json");
        std::fs::write(
            &main,
            format!(
                "serverAddr = \"127.0.0.1\"\nincludes = [{}]\n",
                quoted_path(&inc_json)
            ),
        )
        .unwrap();
        std::fs::write(
            &inc_json,
            r#"{"proxies":[{"name":"p","type":"tcp","localPort":22.0,"remotePort":6000}]}"#,
        )
        .unwrap();
        let err = ClientConfig::load(&main)
            .expect_err("JSON include 的 localPort 22.0 应被拒（Go int 只认整数字面量）");
        let err = format!("{err:#}");
        assert!(
            err.contains("localPort") || err.contains("floating point"),
            "应报 localPort 类型错误：{err}"
        );

        // JSON include 用整数字面量 → 接受。
        std::fs::write(
            &inc_json,
            r#"{"proxies":[{"name":"p","type":"tcp","localPort":22,"remotePort":6000}]}"#,
        )
        .unwrap();
        let cfg = ClientConfig::load(&main).expect("JSON include 整数字面量应接受");
        assert_eq!(cfg.proxies[0].local_addr, "127.0.0.1:22");
        assert_eq!(cfg.proxies[0].remote_port, 6000);

        // TOML include 的整值 float → 接受（先解成 any 再 json.Marshal）。
        let main_toml = dir.join("frpc-toml-inc.toml");
        let inc_toml = dir.join("inc.toml");
        std::fs::write(
            &main_toml,
            format!(
                "serverAddr = \"127.0.0.1\"\nincludes = [{}]\n",
                quoted_path(&inc_toml)
            ),
        )
        .unwrap();
        std::fs::write(
            &inc_toml,
            "[[proxies]]\nname = \"p\"\ntype = \"tcp\"\nlocalPort = 22.0\nremotePort = 6000.0\n",
        )
        .unwrap();
        let cfg = ClientConfig::load(&main_toml).expect("TOML include 整值 float 应接受");
        assert_eq!(cfg.proxies[0].local_addr, "127.0.0.1:22");
        assert_eq!(cfg.proxies[0].remote_port, 6000);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 官方 v0.72.1 `pkg/config/load.go:176-217` 支持 JSON / YAML 配置。
    /// 这里锁定客户端 / 服务端两种入口，以及 JSON/YAML 与既有 TOML 管线
    /// （normalize、默认值、strict）共用后的结果。
    #[test]
    fn official_json_and_yaml_configs_parse_for_client_and_server() {
        let client_json = r#"{
            "serverAddr": "127.0.0.1",
            "serverPort": 17620,
            "auth": {"token": "json-token"},
            "webServer": {"addr": "127.0.0.1", "port": 17621, "user": "u", "password": "p"},
            "proxies": [{
                "name": "json-proxy",
                "type": "tcp",
                "localIP": "127.0.0.1",
                "localPort": 22,
                "remotePort": 17622
            }]
        }"#;
        let client = parse_client(client_json).expect("官方 JSON 客户端配置应能解析");
        assert_eq!(client.server_addr, "127.0.0.1");
        assert_eq!(client.server_port, 17620);
        assert_eq!(client.effective_token(), "json-token");
        assert_eq!(client.web_server.port, 17621);
        assert_eq!(client.proxies.len(), 1);
        assert_eq!(client.proxies[0].name, "json-proxy");
        assert_eq!(client.proxies[0].proxy_type, "tcp");
        assert_eq!(client.proxies[0].local_addr, "127.0.0.1:22");
        assert_eq!(client.proxies[0].remote_port, 17622);

        let client_yaml = r#"
serverAddr: 127.0.0.1
serverPort: 17620
auth:
  token: yaml-token
proxies:
  - name: yaml-proxy
    type: tcp
    localIP: 127.0.0.1
    localPort: 22
    remotePort: 17622
"#;
        let client = parse_client(client_yaml).expect("官方 YAML 客户端配置应能解析");
        assert_eq!(client.server_addr, "127.0.0.1");
        assert_eq!(client.effective_token(), "yaml-token");
        assert_eq!(client.proxies.len(), 1);
        assert_eq!(client.proxies[0].name, "yaml-proxy");
        assert_eq!(client.proxies[0].local_addr, "127.0.0.1:22");

        let server_json = r#"{
            "bindAddr": "127.0.0.1",
            "bindPort": 17620,
            "auth": {"token": "json-token"},
            "webServer": {"port": 17621, "user": "u", "password": "p"},
            "metricsServer": {"port": 17623}
        }"#;
        let server = parse_server(server_json).expect("官方 JSON 服务端配置应能解析");
        assert_eq!(server.bind_addr, "127.0.0.1");
        assert_eq!(server.bind_port, Some(17620));
        assert_eq!(server.effective_auth().token, "json-token");
        assert_eq!(server.web_server.port, 17621);
        assert_eq!(server.metrics_server.port, 17623);

        let server_yaml = r#"
bindAddr: 127.0.0.1
bindPort: 17620
auth:
  token: yaml-token
webServer:
  port: 17621
  user: u
  password: p
metricsServer:
  port: 17623
"#;
        let server = parse_server(server_yaml).expect("官方 YAML 服务端配置应能解析");
        assert_eq!(server.bind_addr, "127.0.0.1");
        assert_eq!(server.bind_port, Some(17620));
        assert_eq!(server.effective_auth().token, "yaml-token");
        assert_eq!(server.web_server.port, 17621);
        assert_eq!(server.metrics_server.port, 17623);
    }

    /// strict 语义在 JSON/YAML 上不能丢：官方 JSON/YAML 解码都开
    /// `DisallowUnknownFields`（`pkg/config/load.go:155-169`）。
    #[test]
    fn json_and_yaml_unknown_fields_are_rejected() {
        for (kind, raw) in [
            (
                "client-json",
                r#"{"serverAddr":"127.0.0.1","bogusField":1}"#,
            ),
            ("client-yaml", "serverAddr: 127.0.0.1\nbogusField: 1\n"),
        ] {
            let err = parse_client(raw).expect_err(kind).to_string();
            assert!(
                err.contains("bogusField") && err.contains("unknown field"),
                "{kind}: {err}"
            );
        }
        for (kind, raw) in [
            ("server-json", r#"{"bindPort":17620,"bogusField":1}"#),
            ("server-yaml", "bindPort: 17620\nbogusField: 1\n"),
        ] {
            let err = parse_server(raw).expect_err(kind).to_string();
            assert!(
                err.contains("bogusField") && err.contains("unknown field"),
                "{kind}: {err}"
            );
        }
    }

    /// `includes` 文件同样走格式识别：JSON 主配置 include JSON、YAML 主配置
    /// include YAML 时，代理都要并进最终配置（官方 `LoadAdditionalClientConfigs`
    /// 经 `LoadConfigureFromFile`，并不限定 TOML）。
    #[test]
    fn json_and_yaml_include_files_are_merged() {
        let dir =
            std::env::temp_dir().join(format!("nfrp-r24-config-formats-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let json_main = dir.join("frpc.json");
        let json_inc = dir.join("extra.json");
        std::fs::write(
            &json_main,
            format!(
                r#"{{"serverAddr":"127.0.0.1","includes":[{}]}}"#,
                quoted_path(&json_inc)
            ),
        )
        .unwrap();
        std::fs::write(
            &json_inc,
            r#"{"proxies":[{"name":"from-json-include","type":"tcp","localIP":"127.0.0.1","localPort":1,"remotePort":6100}]}"#,
        )
        .unwrap();
        let cfg = ClientConfig::load(&json_main).expect("JSON include 应合并");
        assert_eq!(cfg.proxies.len(), 1);
        assert_eq!(cfg.proxies[0].name, "from-json-include");

        let yaml_main = dir.join("frpc.yaml");
        let yaml_inc = dir.join("extra.yaml");
        std::fs::write(
            &yaml_main,
            format!(
                "serverAddr: 127.0.0.1\nincludes:\n  - {}\n",
                quoted_path(&yaml_inc)
            ),
        )
        .unwrap();
        std::fs::write(
            &yaml_inc,
            "proxies:\n  - name: from-yaml-include\n    type: tcp\n    localIP: 127.0.0.1\n    localPort: 1\n    remotePort: 6101\n",
        )
        .unwrap();
        let cfg = ClientConfig::load(&yaml_main).expect("YAML include 应合并");
        assert_eq!(cfg.proxies.len(), 1);
        assert_eq!(cfg.proxies[0].name, "from-yaml-include");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// JSON/YAML 的 `null` 对标量字段表示“未设置”：应落到正常默认值，而不是
    /// 因为 TOML 没有 null 就在转换阶段失败。
    #[test]
    fn json_null_fields_fall_back_to_defaults() {
        let cfg = parse_client(
            r#"{"serverAddr":"127.0.0.1","serverPort":null,"log":{"level":null},"webServer":null}"#,
        )
        .expect("JSON null 字段应按未设置处理");
        assert_eq!(cfg.server_port, 7000);
        assert_eq!(cfg.log_level, "info");
        assert_eq!(cfg.web_server.port, 0);

        let cfg = parse_server(r#"{"bindPort":17620,"webServer":null,"metricsServer":null}"#)
            .expect("JSON null 服务端字段应按未设置处理");
        assert_eq!(cfg.bind_port, Some(17620));
        assert_eq!(cfg.web_server.port, 0);
        assert_eq!(cfg.metrics_server.port, 0);
    }

    /// 坏 JSON / 坏 YAML 必须报错，不能被“TOML 失败 → YAML 兜底”静默吃掉；
    /// 顶层不是对象的 JSON 也一样。
    #[test]
    fn malformed_json_and_yaml_are_rejected() {
        let err = parse_client(r#"{"serverAddr": "127.0.0.1", }"#)
            .expect_err("坏 JSON 应报错")
            .to_string();
        assert!(err.contains("json"), "{err}");

        let err = parse_client("serverAddr: [unterminated\n")
            .expect_err("坏 YAML 应报错")
            .to_string();
        assert!(err.contains("yaml") || err.contains("toml"), "{err}");

        let err = parse_client("[]")
            .expect_err("顶层数组不是配置对象")
            .to_string();
        assert!(
            err.contains("mapping") || err.contains("table") || err.contains("toml"),
            "{err}"
        );

        // 原有 TOML 失败路径不能因为新增 YAML 兜底而变成“通过”。
        assert!(parse_client("serverAddr = \n").is_err());
        assert!(parse_server("bindPort = [1,\n").is_err());
    }

    // ---- Round 25：YAML 1.1 标量解析对齐官方 go-yaml v2 ----

    /// 官方 `k8s.io/apimachinery/pkg/util/yaml` → `sigs.k8s.io/yaml` →
    /// `go.yaml.in/yaml/v2` 把未加引号的 `y/Y/yes/Yes/YES/on/On/ON` 解析成
    /// `true`、`n/N/no/No/NO/off/Off/OFF` 解析成 `false`；只有表里列出的
    /// 精确大小写算布尔（`yEs` / `TrUe` 仍是字符串）。
    #[test]
    fn yaml_11_bool_words_resolve_like_official_go_yaml_v2() {
        for (word, expected) in [
            ("y", true),
            ("Y", true),
            ("yes", true),
            ("Yes", true),
            ("YES", true),
            ("on", true),
            ("On", true),
            ("ON", true),
            ("true", true),
            ("True", true),
            ("TRUE", true),
            ("n", false),
            ("N", false),
            ("no", false),
            ("No", false),
            ("NO", false),
            ("off", false),
            ("Off", false),
            ("OFF", false),
            ("false", false),
            ("False", false),
            ("FALSE", false),
        ] {
            let raw = format!("serverAddr: 127.0.0.1\ntransport:\n  tcpMux: {word}\n");
            let cfg = parse_client(&raw).unwrap_or_else(|e| panic!("tcpMux: {word}: {e}"));
            assert_eq!(cfg.tcp_mux, expected, "tcpMux: {word}");
        }
        // 混合大小写不在 go-yaml v2 的 resolveMap 里 → 字符串，进 bool 字段失败。
        for word in ["yEs", "TrUe", "oN", "nO"] {
            let raw = format!("serverAddr: 127.0.0.1\ntransport:\n  tcpMux: {word}\n");
            assert!(
                parse_client(&raw).is_err(),
                "tcpMux: {word} 官方按字符串处理，应该拒绝"
            );
        }
        // 此前 serde_norway 把 yes/on/off 当字符串，误拒了这些官方合法配置。
        for (word, expected) in [
            ("y", Some(true)),
            ("yes", Some(true)),
            ("on", Some(true)),
            ("n", Some(false)),
            ("no", Some(false)),
            ("off", Some(false)),
        ] {
            let raw = format!(
                "serverAddr: 127.0.0.1\nproxies:\n  - name: p\n    type: tcp\n    enabled: {word}\n    localIP: 127.0.0.1\n    localPort: 22\n    remotePort: 6000\n"
            );
            let cfg = parse_client(&raw).unwrap_or_else(|e| panic!("enabled: {word}: {e}"));
            if expected == Some(true) {
                assert_eq!(cfg.proxies.len(), 1, "enabled: {word}");
                assert_eq!(cfg.proxies[0].enabled, Some(true), "enabled: {word}");
            } else {
                // enabled=false 的代理在 finalize 的 enabled 过滤里被摘掉（官方行为）。
                assert!(cfg.proxies.is_empty(), "enabled: {word} 应被过滤");
            }
        }
        // 引号里的 yes 保持字符串，不能隐式转成布尔。
        let err = parse_client("serverAddr: 127.0.0.1\ntransport:\n  tcpMux: \"yes\"\n")
            .expect_err("quoted yes 应是字符串")
            .to_string();
        assert!(err.contains("boolean") || err.contains("bool"), "{err}");
    }

    /// 引号 / 块标量 / 显式标签：`name: y`（bool）在官方会被拒，`name: "y"`、
    /// `!!str y`、`! y` 则仍是字符串；数字/日期在 string 字段同样按 JSON 类型
    /// 拒绝；`!!bool "yes"`、`!!int "010"` 等显式标签按 go-yaml v2 转换。
    #[test]
    fn yaml_scalar_quoting_and_tags_follow_official() {
        let parse_name = |literal: &str| {
            parse_client(&format!(
                "serverAddr: 127.0.0.1\nproxies:\n  - name: {literal}\n    type: tcp\n    localIP: 127.0.0.1\n    localPort: 22\n    remotePort: 6000\n"
            ))
        };
        for (literal, expected) in [
            ("\"y\"", "y"),
            ("'y'", "y"),
            ("\"yes\"", "yes"),
            ("'true'", "true"),
            ("\"010\"", "010"),
            ("\"null\"", "null"),
            ("\"\\u0079\"", "y"),
            ("!!str y", "y"),
            ("!!str 123", "123"),
            ("! y", "y"),
            ("!foo y", "y"),
            ("2024-01-02", "2024-01-02"),
            ("1:30", "1:30"),
        ] {
            let cfg = parse_name(literal).unwrap_or_else(|e| panic!("name: {literal}: {e}"));
            assert_eq!(cfg.proxies[0].name, expected, "name: {literal}");
        }
        // 未加引号的 YAML 1.1 bool / 数字进 string 字段：官方报 cannot unmarshal
        // bool/number into ... string；NFRP 同样在 strict 反序列化阶段拒绝。
        for literal in [
            "y", "Y", "yes", "No", "on", "OFF", "true", "false", "123", "010",
        ] {
            let err = parse_name(literal)
                .expect_err(&format!("未加引号的 {literal} 不是字符串"))
                .to_string();
            assert!(
                err.contains("boolean") || err.contains("integer") || err.contains("bool"),
                "name: {literal}: {err}"
            );
        }
        for bad in ["!!bool y", "!!int \"010\""] {
            let err = parse_name(bad)
                .expect_err(&format!("{bad} 不是字符串"))
                .to_string();
            assert!(
                err.contains("boolean") || err.contains("integer"),
                "name: {bad}: {err}"
            );
        }
        // 显式标签在类型字段上按 go-yaml v2 的兼容规则转换。
        let cfg = parse_client("serverAddr: 127.0.0.1\ntransport:\n  tcpMux: !!bool \"yes\"\n")
            .expect("!!bool \"yes\" 应解析成 true");
        assert!(cfg.tcp_mux);
        let cfg = parse_client("serverAddr: 127.0.0.1\nserverPort: !!int \"010\"\n")
            .expect("!!int \"010\" 应解析成 8");
        assert_eq!(cfg.server_port, 8);
        let cfg = parse_client("serverAddr: 127.0.0.1\nserverPort: !!float 1\n")
            .expect("!!float 1 应解析成 int 1");
        assert_eq!(cfg.server_port, 1);
        // 非有限浮点在官方 JSON 编码阶段报 unsupported value。
        for literal in [".inf", "+.Inf", "-.INF", ".nan", ".NaN"] {
            let err = parse_name(literal)
                .expect_err("Inf/NaN 不能进 string 字段")
                .to_string();
            assert!(err.contains("unsupported value"), "{literal}: {err}");
        }
        // 空值 / 显式 null → 未设置，name 校验报空（官方 proxy : name should not be empty）。
        for literal in ["", "null", "~"] {
            let raw = format!(
                "serverAddr: 127.0.0.1\nproxies:\n  - name: {literal}\n    type: tcp\n    localIP: 127.0.0.1\n    localPort: 22\n    remotePort: 6000\n"
            );
            let err = parse_client(&raw).unwrap_err().to_string();
            assert!(err.contains("name"), "name: {literal:?}: {err}");
        }
    }

    /// YAML 1.1 数字：`010` 是八进制 8、`08`/`018` 回落成十进制 8/18、
    /// `1_000` 是 1000、`0x10`/`0o10`/`0b101` 是 16/8/5；整数值的 float
    /// （`1.0`、`1e3`、`1.5e1`）经官方 JSON 编码折成整数后进 int 字段合法。
    #[test]
    fn yaml_11_number_resolution_matches_official_go_yaml_v2() {
        for (literal, expected) in [
            ("010", 8i64),
            ("0123", 83),
            ("08", 8),
            ("018", 18),
            ("0x10", 16),
            ("0x1_000", 4096),
            ("0o10", 8),
            ("0b101", 5),
            ("1_000", 1000),
            ("1__2", 12),
            ("+22", 22),
            ("1.0", 1),
            ("1e3", 1000),
            ("1.5e1", 15),
        ] {
            let cfg = parse_client(&format!("serverAddr: 127.0.0.1\nserverPort: {literal}\n"))
                .unwrap_or_else(|e| panic!("serverPort: {literal}: {e}"));
            assert_eq!(cfg.server_port, expected, "serverPort: {literal}");
        }
        // go-yaml v2 的 ParseFloat 对下溢到 0 不报 ErrRange → 仍是数字 0，
        // 再由 complete() 归一成 7000（官方 frpc verify 同样接受）。
        for literal in ["1e-400", "0e400", "0.0"] {
            let cfg = parse_client(&format!("serverAddr: 127.0.0.1\nserverPort: {literal}\n"))
                .unwrap_or_else(|e| panic!("serverPort: {literal}: {e}"));
            assert_eq!(cfg.server_port, 7000, "serverPort: {literal}");
        }
        let cfg = parse_client(
            "serverAddr: 127.0.0.1\nproxies:\n  - name: p\n    type: tcp\n    localIP: 127.0.0.1\n    localPort: 010\n    remotePort: 1_000\n",
        )
        .expect("嵌套的八进制/下划线端口应能解析");
        assert_eq!(cfg.proxies[0].local_addr, "127.0.0.1:8");
        assert_eq!(cfg.proxies[0].remote_port, 1000);
        // localIP/localPort 的类型也要对齐官方（Go: string / int）：带引号的
        // 端口、布尔、非整浮点、bool/number 的 localIP 官方都拒绝；NFRP 以前
        // 会把它们静默拼进 local_addr 或当成空 host。
        for literal in ["\"22\"", "true", "1.5", "0x1p2", "[22]"] {
            let raw = format!(
                "serverAddr: 127.0.0.1\nproxies:\n  - name: p\n    type: tcp\n    localIP: 127.0.0.1\n    localPort: {literal}\n    remotePort: 6000\n"
            );
            let err = parse_client(&raw)
                .expect_err(&format!("localPort: {literal} 类型不对，官方拒绝"))
                .to_string();
            assert!(err.contains("localPort"), "localPort: {literal}: {err}");
        }
        for literal in ["true", "123", "[1]"] {
            let raw = format!(
                "serverAddr: 127.0.0.1\nproxies:\n  - name: p\n    type: tcp\n    localIP: {literal}\n    localPort: 22\n    remotePort: 6000\n"
            );
            let err = parse_client(&raw)
                .expect_err(&format!("localIP: {literal} 类型不对，官方拒绝"))
                .to_string();
            assert!(err.contains("localIP"), "localIP: {literal}: {err}");
        }

        for literal in ["\"22\"", "true", "1.5", "1:30", "0x1p2", "1e400"] {
            let raw = format!("serverAddr: 127.0.0.1\nserverPort: {literal}\n");
            assert!(parse_client(&raw).is_err(), "serverPort: {literal} 应被拒");
        }
        // JSON 路径与官方 `encoding/json` 一致：Go int 字段**只认整数字面量**，
        // `1.0` / `1e3` / `7000.5` / `-1.0` 全部报 `cannot unmarshal number ...
        // into int`（实测官方 v0.72.1 拒绝 `{"serverPort":7000.0}`）。
        // 只有 TOML / YAML 经 map → json.Marshal 才会把 7000.0 变成 "7000"。
        for literal in ["1.0", "1e3", "7000.5", "-1.0"] {
            let raw = format!(r#"{{"serverAddr":"127.0.0.1","serverPort":{literal}}}"#);
            assert!(
                parse_client(&raw).is_err(),
                "JSON serverPort={literal} 应被拒（Go int 只认整数字面量）"
            );
        }
        assert_eq!(
            parse_client(r#"{"serverAddr":"127.0.0.1","serverPort":7000}"#)
                .expect("JSON 整数字面量 7000 应接受")
                .server_port,
            7000
        );
    }

    /// 上游 `TestYAMLMergeInStrictMode` 的完整形状：顶层 `.common: &common`
    /// 提供 anchor（顶层 `.` 键被忽略），proxy 里 `<<: *common` 合并；strict
    /// 模式必须接受。另覆盖 merge 的顺序语义（合并覆盖先写的同名键，merge
    /// 后写的显式键覆盖合并值）、非法 merge、多 document 只取第一个、重复键
    /// 后写者胜。
    #[test]
    fn yaml_merge_anchors_dot_keys_and_duplicates_match_official() {
        let upstream = r#"
serverAddr: "127.0.0.1"
serverPort: 7000

.common: &common
  type: stcp
  secretKey: "test-secret"
  localIP: 127.0.0.1
  transport:
    useEncryption: true
    useCompression: true

proxies:
- name: ssh
  localPort: 22
  <<: *common
- name: web
  localPort: 80
  <<: *common
"#;
        let cfg = parse_client(upstream).expect("上游 YAML merge 严格模式 fixture 必须通过");
        assert_eq!(cfg.server_addr, "127.0.0.1");
        assert_eq!(cfg.server_port, 7000);
        assert_eq!(cfg.proxies.len(), 2);
        for (i, (name, port)) in [("ssh", 22u16), ("web", 80)].into_iter().enumerate() {
            let p = &cfg.proxies[i];
            assert_eq!(p.name, name);
            assert_eq!(p.proxy_type, "stcp");
            assert_eq!(p.secret_key, "test-secret");
            assert_eq!(p.local_addr, format!("127.0.0.1:{port}"));
            assert!(p.use_encryption, "{name} 继承 transport.useEncryption");
            assert!(p.use_compression, "{name} 继承 transport.useCompression");
        }

        // 顶层 `.` 键被忽略；嵌套的 `.foo` 仍是未知字段（与官方一致）。
        let err = parse_client(
            "serverAddr: 127.0.0.1\nproxies:\n  - name: p\n    type: tcp\n    localIP: 127.0.0.1\n    localPort: 22\n    remotePort: 6000\n    .foo: bar\n",
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains(".foo") && err.contains("unknown field"),
            "{err}"
        );

        // merge 写入覆盖先前显式键；merge 后写的显式键覆盖 merge。
        let base = ".a: &a\n  name: from-merge\n  type: tcp\n  localIP: 127.0.0.1\n  localPort: 22\n  remotePort: 6000\n";
        let before =
            format!("serverAddr: 127.0.0.1\n{base}proxies:\n  - name: before\n    <<: *a\n");
        assert_eq!(
            parse_client(&before).expect("merge 覆盖先写键").proxies[0].name,
            "from-merge"
        );
        let after = format!("serverAddr: 127.0.0.1\n{base}proxies:\n  - <<: *a\n    name: after\n");
        assert_eq!(
            parse_client(&after)
                .expect("merge 后写键覆盖 merge")
                .proxies[0]
                .name,
            "after"
        );
        // 非法 merge 与官方同样报错。
        let err = parse_client(
            "serverAddr: 127.0.0.1\nproxies:\n  - <<: plain\n    name: p\n    type: tcp\n    localIP: 127.0.0.1\n    localPort: 22\n    remotePort: 6000\n",
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("merge"), "{err}");

        // 重复 key：yaml.v2 的 map 解码是后者覆盖（非 duplicate 报错）。
        let cfg = parse_client("serverAddr: 127.0.0.1\nserverPort: 7001\nserverPort: 7002\n")
            .expect("重复 serverPort 官方接受（last wins）");
        assert_eq!(cfg.server_port, 7002);
        let cfg = parse_client(
            "serverAddr: 127.0.0.1\nproxies:\n  - name: first\n    name: second\n    type: tcp\n    localIP: 127.0.0.1\n    localPort: 22\n    remotePort: 6000\n",
        )
        .expect("重复 name 官方接受（last wins）");
        assert_eq!(cfg.proxies[0].name, "second");
        // 后写的 bool 覆盖先写的字符串 → 进 string 字段失败（官方同样报 bool）。
        let err = parse_client(
            "serverAddr: 127.0.0.1\nproxies:\n  - name: \"y\"\n    name: y\n    type: tcp\n    localIP: 127.0.0.1\n    localPort: 22\n    remotePort: 6000\n",
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("boolean") || err.contains("bool"), "{err}");

        // 只取第一个 document；后续 document 完全忽略（官方 yaml.Unmarshal 语义）。
        let cfg = parse_client(
            "serverAddr: 127.0.0.1\nserverPort: 7001\n---\nserverPort: 9999\nbogusField: 1\n",
        )
        .expect("第二个 YAML document 应被忽略");
        assert_eq!(cfg.server_port, 7001);
    }

    /// 空文件 / 只有注释 / 顶层 `null`（YAML、JSON）在官方是零值配置，
    /// `Complete()` 后 `serverAddr = 127.0.0.1`、`serverPort = 7000`。此前
    /// NFRP 因 `ClientConfig.server_addr` 没有 serde default，连空 TOML 都报
    /// `missing field server_addr`；现在在 parse 层补空串占位，由 `complete()`
    /// 统一归一。
    #[test]
    fn empty_and_null_only_configs_match_official_defaults() {
        for raw in [
            "",
            "   \n",
            "# comment only\n",
            "null\n",
            "~\n",
            "---\n",
            "{}",
            "{ }\n",
            "--- {}\n",
        ] {
            let cfg = parse_client(raw).unwrap_or_else(|e| panic!("client {raw:?}: {e}"));
            assert_eq!(cfg.server_addr, "127.0.0.1", "client {raw:?}");
            assert_eq!(cfg.server_port, 7000, "client {raw:?}");
            let srv = parse_server(raw).unwrap_or_else(|e| panic!("server {raw:?}: {e}"));
            assert_eq!(srv.bind_addr, "0.0.0.0", "server {raw:?}");
            assert_eq!(srv.frp_bind_port(), 7000, "server {raw:?}");
        }
        // 顶层标量/序列仍不是配置对象（官方反序列化进 struct 报错）。
        assert!(parse_client("\"y\"").is_err());
        assert!(parse_client("[]").is_err());
        // 显式 null 的 serverAddr 同样落到 Complete 默认值。
        let cfg = parse_client("serverAddr: null\n").expect("serverAddr: null 应是空配置");
        assert_eq!(cfg.server_addr, "127.0.0.1");
        assert_eq!(cfg.server_port, 7000);
    }

    /// 数组里的 `null` 在 Go JSON 解码里是目标类型的零值。此前 NFRP 一律报
    /// `config contains null where TOML has no null value`，误拒了官方合法的
    /// `includes: [null]`、`customDomains: [null]`、`allowPorts: [null]` 等。
    /// 字符串/结构体（字段有默认值）折成零值；`proxies: [null]` 两边都拒绝。
    #[test]
    fn null_array_elements_follow_go_zero_values() {
        let cfg = parse_client("serverAddr: 127.0.0.1\nincludes: [null]\n")
            .expect("includes: [null] 官方接受（null → \"\"）");
        assert_eq!(cfg.includes, vec![String::new()]);

        let cfg = parse_client(
            "serverAddr: 127.0.0.1\nproxies:\n  - name: s\n    type: stcp\n    localIP: 127.0.0.1\n    localPort: 22\n    secretKey: k\n    allowUsers: [null]\n",
        )
        .expect("allowUsers: [null] 官方接受");
        assert_eq!(cfg.proxies[0].allow_users, vec![String::new()]);

        // 官方 validateDomainConfigForClient 判的是 len(customDomains) == 0：
        // `[null]` → `[""]` 仍算写了 customDomains，frpc verify 通过。
        for domains in ["[null]", "[\"\"]"] {
            let cfg = parse_client(&format!(
                "serverAddr: 127.0.0.1\nproxies:\n  - name: h\n    type: http\n    localIP: 127.0.0.1\n    localPort: 80\n    customDomains: {domains}\n"
            ))
            .unwrap_or_else(|e| panic!("customDomains: {domains} 官方接受: {e}"));
            assert_eq!(cfg.proxies[0].custom_domains, vec![String::new()]);
        }

        let srv = parse_server("bindPort: 7000\nallowPorts: [null]\n")
            .expect("allowPorts: [null] 官方接受（零值 PortsRange {0,0}）");
        assert_eq!(
            srv.allow_ports,
            vec![crate::config::PortRange { start: 0, end: 0 }]
        );
        let srv = parse_server("bindPort: 7000\nhttpPlugins: [null]\n")
            .expect("httpPlugins: [null] 官方接受（零值 HTTPPluginOptions）");
        assert_eq!(srv.http_plugins.len(), 1);
        assert!(srv.http_plugins[0].name.is_empty());
        assert!(srv.http_plugins[0].ops.is_empty());

        // JSON 与 YAML 共用同一转换，行为一致。
        let cfg = parse_client(r#"{"serverAddr":"127.0.0.1","includes":[null]}"#)
            .expect("JSON includes: [null] 同样接受");
        assert_eq!(cfg.includes, vec![String::new()]);

        // 零值 proxy 没有 name/type：官方报 type is required，NFRP 同样拒绝。
        assert!(parse_client("serverAddr: 127.0.0.1\nproxies: [null]\n").is_err());
        assert!(parse_server("bindPort: 7000\nhttpPlugins: [null, {name: p, addr: 127.0.0.1:9, path: /, ops: [Login]}]\n").is_ok());
    }
}
