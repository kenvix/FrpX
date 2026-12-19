//! 配置与代理校验。
//!
//! 职责：代理/访客类型与插件自检、`annotations` 与 tcpmux 校验，以及远程下发代理的 `local_addr` 回环白名单（`validate_remote_proxy`）。
//! 并发/所有权契约：纯校验函数，无锁、无共享可变状态；只读配置，不做 I/O、不修改任何全局状态。
//! 不变量：类型/插件判定的唯一真源在 `parse` 模块（`SUPPORTED_*` / `plugin_type_supported`），本模块只消费。

use crate::auth::oidc::ClientOidcConfig;
use crate::error::Result;

use super::client::ClientConfig;
use super::parse::{
    plugin_key, plugin_type_supported, unimplemented_plugin_types, visitor_plugin_type_supported,
    SUPPORTED_PLUGIN_TYPES, SUPPORTED_PROXY_TYPES, SUPPORTED_VISITOR_PLUGIN_TYPES,
    SUPPORTED_VISITOR_TYPES,
};
use super::proxy::{ProxyConfig, VisitorConfig};

/// 官方 `validation.SupportedLogLevels`（顺序/拼写必须与官方报错一致）。
pub(crate) const SUPPORTED_LOG_LEVELS: &[&str] = &["trace", "debug", "info", "warn", "error"];
/// 官方 `validation.SupportedTransportProtocols`。
pub(crate) const SUPPORTED_TRANSPORT_PROTOCOLS: &[&str] = &[
    "tcp",
    "kcp",
    "quic",
    "websocket",
    "wss",
    "http-upgrade",
    "http-upgrade-tls",
];
/// 官方 `validation.SupportedHTTPPluginOps`。
pub(crate) const SUPPORTED_HTTP_PLUGIN_OPS: &[&str] = &[
    "Login",
    "NewProxy",
    "CloseProxy",
    "Ping",
    "NewWorkConn",
    "NewUserConn",
];

/// 官方 `validateLogConfig`：日志级别只认五个小写值。
///
/// 以前 NFRp 把非法级别交给 `EnvFilter` 解析失败后**静默回落 info**，于是
/// `frpc verify` / `frps --check` 回绿灯、运行时却换了日志级别 —— 与官方
/// `invalid log level, optional values are [...]` 的拒绝行为不一致。
pub(crate) fn validate_log_level(level: &str) -> Result<()> {
    if !SUPPORTED_LOG_LEVELS.contains(&level) {
        return Err(crate::error::Error::Protocol(
            "invalid log level, optional values are [trace debug info warn error]".to_string(),
        ));
    }
    Ok(())
}

/// 官方 `validateTransportConfig` 的枚举，加上 NFRP 的 `http-upgrade` /
/// `http-upgrade-tls`（含 `httpupgrade` / `httpupgradetls` 别名）。
pub(crate) fn validate_transport_protocol(protocol: &str) -> Result<()> {
    if !SUPPORTED_TRANSPORT_PROTOCOLS.contains(&protocol)
        && !super::defaults::is_http_upgrade(protocol)
        && !super::defaults::is_http_upgrade_tls(protocol)
    {
        return Err(crate::error::Error::Protocol(
            "invalid transport.protocol, optional values are [tcp kcp quic websocket wss http-upgrade http-upgrade-tls]"
                .to_string(),
        ));
    }
    Ok(())
}

/// 官方 `ValidateServerConfig`：`httpPlugins[*].ops` 只认六个事件名。
pub(crate) fn validate_http_plugin_ops(cfg: &super::server::ServerConfig) -> Result<()> {
    for plugin in &cfg.http_plugins {
        for op in &plugin.ops {
            if !SUPPORTED_HTTP_PLUGIN_OPS.contains(&op.as_str()) {
                return Err(crate::error::Error::Protocol(
                    "invalid http plugin ops, optional values are [Login NewProxy CloseProxy Ping NewWorkConn NewUserConn]"
                        .to_string(),
                ));
            }
        }
    }
    Ok(())
}

/// 从 `local_addr` 里取端口文本（官方 `localIP` + `localPort` 合并后的形态）。
fn local_addr_port_text(addr: &str) -> Option<&str> {
    let addr = addr.trim();
    if let Some(rest) = addr.strip_prefix('[') {
        return rest.split_once("]:").map(|(_, port)| port);
    }
    addr.rsplit_once(':').map(|(_, port)| port)
}

/// 判断 `bandwidthLimit` 是否至少是 NFRp 能理解的非零速率。
///
/// 官方只认 `MB` / `KB` 大写后缀；NFRp 的 `parse_bandwidth` 额外支持 `0`、
/// 纯数字、`GB` / `KiB` / 大小写等既有扩展（见 `throttle::parse_bandwidth`）。
/// 这里只拦“完全解析不了”的值（如 `abc` / `1XB`），不收紧 NFRp 的兼容写法。
fn bandwidth_limit_is_valid(raw: &str) -> bool {
    let t = raw.trim();
    if t.is_empty() || t == "0" {
        return true;
    }
    if crate::throttle::parse_bandwidth(t).is_some() {
        return true;
    }
    // 官方允许负值（解析成负的 int64，运行时按不限流处理）。
    t.strip_prefix('-')
        .is_some_and(|rest| crate::throttle::parse_bandwidth(rest).is_some())
}

/// 官方 `validation.ValidateOIDCClientCredentialsConfig`（v0.72.1）。
///
/// 与官方逐条对齐：
/// 1. `clientID` 必填；`tokenEndpointURL` 必填；
/// 2. `tokenEndpointURL` 必须是带 host 的绝对 URL，且 scheme 只能是 http/https
///    （Go `url.Parse` 会把 scheme 折叠成小写，`HTTP://host` 也算 http）；
/// 3. `additionalEndpointParams.scope` 不允许 —— 应改用 `auth.oidc.scope`；
/// 4. 同时写 `audience` 与 `additionalEndpointParams.audience` 不允许。
///
/// 失败项用 `; ` 拼接，与官方 `errors.New(strings.Join(errs, "; "))` 一致。
/// 调用点在 [`crate::auth::oidc::ClientOidcConfig::validate`]：`verify`、启动与
/// 运行期（`TokenSource::new`）共用同一条校验；`tokenSource` 模式不走这里
/// （官方 `validateAuthConfig` 同样只在 `method == oidc && tokenSource == nil`
/// 时调用）。
pub fn validate_oidc_client_credentials(oidc: &ClientOidcConfig) -> Result<()> {
    let mut errs: Vec<&'static str> = Vec::new();
    if oidc.client_id.is_empty() {
        errs.push("auth.oidc.clientID is required");
    }
    if oidc.token_endpoint_url.is_empty() {
        errs.push("auth.oidc.tokenEndpointURL is required");
    } else {
        match parse_url_scheme_and_host(&oidc.token_endpoint_url) {
            Some((scheme, host)) if !scheme.is_empty() && !host.is_empty() => {
                if scheme != "http" && scheme != "https" {
                    errs.push("auth.oidc.tokenEndpointURL must use http or https");
                }
            }
            _ => errs.push("auth.oidc.tokenEndpointURL must be an absolute http or https URL"),
        }
    }
    if oidc.additional_endpoint_params.contains_key("scope") {
        errs.push(
            "auth.oidc.additionalEndpointParams.scope is not allowed; use auth.oidc.scope instead",
        );
    }
    if !oidc.audience.is_empty() && oidc.additional_endpoint_params.contains_key("audience") {
        errs.push(
            "cannot specify both auth.oidc.audience and auth.oidc.additionalEndpointParams.audience",
        );
    }
    if errs.is_empty() {
        Ok(())
    } else {
        Err(crate::error::Error::Protocol(errs.join("; ")))
    }
}

/// `net/url` 里 OIDC 校验会走到的转义模式（`unescape` 的 `encoding`）。
#[derive(Clone, Copy)]
enum GoUrlEscape {
    Path,
    Host,
    Zone,
    UserPassword,
    Fragment,
}

/// 按 Go 1.26 `net/url.Parse` 拆出 `(小写 scheme, 解码后的 host)`；解析失败返回
/// `None`。官方校验（`pkg/config/v1/validation/oidc.go`）用的是
/// `url.Parse(raw)`，随后判 `err != nil || !IsAbs() || Host == ""`，所以这里
/// 必须复刻 Go 的**接受集合**，不能只做 RFC 3986 的粗略扫描：
///
/// * `url.Parse` 的 CTL 检查只覆盖 `#` 之前的字节；fragment 只校验 `%XX`，
///   因此 `https://host/t#a\nb` 官方接受，而 `https://host/a\nb` 拒绝；
/// * authority 里的 host 走 `parseHost`：原始空格/反斜杠/`{}` 等按
///   `shouldEscape(_, encodeHost)` 拒绝；`%XX` 只允许 `%25` 或非 ASCII 字节
///   （故 `idp%C3%A9.example` 接受、`idp%41.example` 拒绝）；
/// * 1.26 的 `parseHost` 要求 bracket 内是合法 IPv6（可带 `%25zone`），
///   `[::1]` 接受、`[foo]`/`[127.0.0.1]`/`foo[::1]` 拒绝；
/// * 1.26 对 http/https 的多个裸冒号默认严格（`https://h:80:90` 拒绝），
///   其它 scheme 仍取最后一个冒号（`ftp://h:80:90` 先解析成功，再报 scheme 错）；
/// * host 只需 `Host != ""`：`https://:443/token` 的 `Host` 是 `":443"`，
///   官方**接受**（旧实现错误地要求端口前还有非空主机名）；
/// * 端口只查 `:\d*`（空端口可以，不查 0..=65535）；query 完全不校验
///   （`?x=%zz`、`?x=a b` 都接受）。
///
/// 返回值里 `scheme` 为空或 `host` 为空时，调用方统一报
/// "must be an absolute http or https URL"——与官方 `IsAbs()/Host == ""`
/// 以及 `mailto:` 这类 opaque URL 的归类一致。
fn parse_url_scheme_and_host(raw: &str) -> Option<(String, Vec<u8>)> {
    // `url.Parse` 先 `Cut(raw, "#")`，再对 `#` 之前的部分做 CTL 检查。
    let (body, fragment) = match raw.split_once('#') {
        Some((body, fragment)) => (body, Some(fragment)),
        None => (raw, None),
    };
    let body = body.as_bytes();
    if body.iter().any(|&b| b < 0x20 || b == 0x7f) {
        return None;
    }
    // fragment 非空时才走 `setFragment`；只检查 `%XX`，原始换行/制表符放行。
    if let Some(fragment) = fragment {
        if !fragment.is_empty() {
            go_url_unescape(fragment.as_bytes(), GoUrlEscape::Fragment)?;
        }
    }

    let (scheme, rest) = go_get_scheme(body)?;
    let scheme = String::from_utf8_lossy(scheme).to_ascii_lowercase();
    if scheme.is_empty() {
        // 没有 scheme：`url.Parse` 可能成功（如 `//host`），但 `IsAbs()` 为
        // false；`https:` 之类 opaque URL 也会落到这里。统一按无 host 处理。
        return Some((scheme, Vec::new()));
    }

    // `?query` 在 authority/path 之前切掉；`net/url` 不校验 RawQuery。
    // 唯一特例是末尾单独一个 `?`（ForceQuery），效果同样是把它去掉。
    let rest = if rest.ends_with(b"?") && rest.iter().filter(|&&b| b == b'?').count() == 1 {
        &rest[..rest.len() - 1]
    } else if let Some(i) = rest.iter().position(|&b| b == b'?') {
        &rest[..i]
    } else {
        rest
    };

    let (host, path): (Vec<u8>, &[u8]) = if rest.starts_with(b"//") {
        let after = &rest[2..];
        // authority 到第一个 `/` 为止（`?`/`#` 已经切走）。
        let (authority, path) = match after.iter().position(|&b| b == b'/') {
            Some(i) => (&after[..i], &after[i..]),
            None => (after, &b""[..]),
        };
        (go_url_parse_authority(&scheme, authority)?, path)
    } else if rest.starts_with(b"/") {
        // `https:/foo`：Go 置 OmitHost=true，Host 为空，但仍会 setPath。
        (Vec::new(), rest)
    } else {
        // opaque URL（如 `https:token`）：Host 为空，且不经过 setPath。
        return Some((scheme, Vec::new()));
    };

    go_url_unescape(path, GoUrlEscape::Path)?;
    Some((scheme, host))
}

/// Go `getScheme`：返回 `(scheme, 冒号后的剩余部分)`；只有在 `:` 位于开头时
/// 才返回 `None`（`url.Parse` 的 "missing protocol scheme" 错误）。
fn go_get_scheme(raw: &[u8]) -> Option<(&[u8], &[u8])> {
    for (i, &b) in raw.iter().enumerate() {
        match b {
            b'a'..=b'z' | b'A'..=b'Z' => {}
            b'0'..=b'9' | b'+' | b'-' | b'.' => {
                if i == 0 {
                    return Some((&[], raw));
                }
            }
            b':' => {
                if i == 0 {
                    return None;
                }
                return Some((&raw[..i], &raw[i + 1..]));
            }
            _ => return Some((&[], raw)),
        }
    }
    Some((&[], raw))
}

/// Go `parseAuthority`：按最后一个 `@` 切 userinfo，校验其字符集与 `%XX`，
/// 再解析 host（`Host` 保留 port，供调用方判空）。
fn go_url_parse_authority(scheme: &str, authority: &[u8]) -> Option<Vec<u8>> {
    let (userinfo, host_port) = match authority.iter().rposition(|&b| b == b'@') {
        Some(i) => (Some(&authority[..i]), &authority[i + 1..]),
        None => (None, authority),
    };
    let host = go_url_parse_host(scheme, host_port)?;
    if let Some(userinfo) = userinfo {
        if !go_url_valid_userinfo(userinfo) {
            return None;
        }
        if let Some(i) = userinfo.iter().position(|&b| b == b':') {
            go_url_unescape(&userinfo[..i], GoUrlEscape::UserPassword)?;
            go_url_unescape(&userinfo[i + 1..], GoUrlEscape::UserPassword)?;
        } else {
            go_url_unescape(userinfo, GoUrlEscape::UserPassword)?;
        }
    }
    Some(host)
}

/// Go `validUserinfo`：只允许 RFC 3986 的 userinfo ASCII 字符与 `%`（解码前），
/// 非 ASCII 字符（含 `é`）也会被 Go 拒绝。
fn go_url_valid_userinfo(userinfo: &[u8]) -> bool {
    let Ok(userinfo) = std::str::from_utf8(userinfo) else {
        return false;
    };
    userinfo.chars().all(|c| {
        c.is_ascii_alphanumeric()
            || matches!(
                c,
                '-' | '.'
                    | '_'
                    | ':'
                    | '~'
                    | '!'
                    | '$'
                    | '&'
                    | '\''
                    | '('
                    | ')'
                    | '*'
                    | '+'
                    | ','
                    | ';'
                    | '='
                    | '%'
                    | '@'
            )
    })
}

/// Go 1.26 `parseHost`。bracket host 交给 IPv6 校验；普通 host 检查端口并做
/// `encodeHost` 解码。`scheme` 必须是已小写的 Go scheme（用于多冒号规则）。
fn go_url_parse_host(scheme: &str, host: &[u8]) -> Option<Vec<u8>> {
    if let Some(open) = host.iter().rposition(|&b| b == b'[') {
        // 1.26：`[` 只能在开头；`foo[::1]` 直接是 "invalid IP-literal"。
        if open != 0 {
            return None;
        }
        let close = host.iter().rposition(|&b| b == b']')?;
        let colon_port = &host[close + 1..];
        if !go_url_valid_optional_port(colon_port) {
            return None;
        }
        // Go 会先对 colonPort 做 encodeHost unescape；合法端口只含 `:`/数字，
        // 这里照样调用一次，保持行为一致。
        go_url_unescape(colon_port, GoUrlEscape::Host)?;

        let hostname = &host[1..close];
        let unescaped = if let Some(zone) = go_url_find(hostname, b"%25") {
            let mut unescaped = go_url_unescape(&hostname[..zone], GoUrlEscape::Host)?;
            unescaped.extend(go_url_unescape(&hostname[zone..], GoUrlEscape::Zone)?);
            unescaped
        } else {
            go_url_unescape(hostname, GoUrlEscape::Host)?
        };
        // 1.26 用 `netip.ParseAddr`：必须是 IPv6（可带 zone），且不能是 IPv4。
        if !go_netip_is_ipv6(&unescaped) {
            return None;
        }
        let mut out = Vec::with_capacity(unescaped.len() + colon_port.len() + 2);
        out.push(b'[');
        out.extend_from_slice(&unescaped);
        out.push(b']');
        out.extend_from_slice(colon_port);
        return Some(out);
    }

    if let Some(first) = host.iter().position(|&b| b == b':') {
        let last = host.iter().rposition(|&b| b == b':').unwrap_or(first);
        // Go 1.26：http/https 默认 `urlstrictcolons=1`，多个裸冒号取第一个当
        // 端口分隔（后续冒号导致端口不合法）；其它 scheme 仍取最后一个。
        let port_at = if first == last || (scheme != "http" && scheme != "https") {
            last
        } else {
            first
        };
        if !go_url_valid_optional_port(&host[port_at..]) {
            return None;
        }
    }
    go_url_unescape(host, GoUrlEscape::Host)
}

/// `netip.ParseAddr` 对 bracket host 的有效性判定：拆出可选 zone 后必须是合法
/// IPv6（`Ipv6Addr` 会拒绝 IPv4 与被方括号包住的 IPv4 字面量）。
fn go_netip_is_ipv6(host: &[u8]) -> bool {
    let Ok(host) = std::str::from_utf8(host) else {
        return false;
    };
    let (addr, zone) = match host.split_once('%') {
        Some((addr, zone)) => (addr, Some(zone)),
        None => (host, None),
    };
    // `ParseAddr`：显式写了 `%` 但 zone 为空会报错。
    if zone == Some("") {
        return false;
    }
    addr.parse::<std::net::Ipv6Addr>().is_ok()
}

/// Go `validOptionalPort`：空串，或 `:` 后全为 ASCII 数字。
fn go_url_valid_optional_port(port: &[u8]) -> bool {
    match port.split_first() {
        None => true,
        Some((b':', digits)) => digits.iter().all(|b| b.is_ascii_digit()),
        Some(_) => false,
    }
}

fn go_url_find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn go_unhex(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => c - b'A' + 10,
    }
}

/// Go `shouldEscape(c, encodeHost)`（`encodeZone` 的字符表与之相同）。
fn go_should_escape_host(c: u8) -> bool {
    if c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.' | b'~') {
        return false;
    }
    !matches!(
        c,
        b'!' | b'$'
            | b'&'
            | b'\''
            | b'('
            | b')'
            | b'*'
            | b'+'
            | b','
            | b';'
            | b'='
            | b':'
            | b'['
            | b']'
            | b'<'
            | b'>'
            | b'"'
    )
}

/// Go `unescape`（只保留校验需要的模式）。`Query` 模式不在 OIDC URL 校验路径里
/// （RawQuery 不校验），因此 `+` 一律按字面量处理。
fn go_url_unescape(s: &[u8], mode: GoUrlEscape) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        match s[i] {
            b'%' => {
                if i + 2 >= s.len()
                    || !s[i + 1].is_ascii_hexdigit()
                    || !s[i + 2].is_ascii_hexdigit()
                {
                    return None;
                }
                let hi = go_unhex(s[i + 1]);
                let byte = (hi << 4) | go_unhex(s[i + 2]);
                // host 里 `%` 只能编码非 ASCII 字节（或 %25）；zone 里限制更宽。
                if matches!(mode, GoUrlEscape::Host) && hi < 8 && &s[i..i + 3] != b"%25" {
                    return None;
                }
                if matches!(mode, GoUrlEscape::Zone)
                    && &s[i..i + 3] != b"%25"
                    && byte != b' '
                    && go_should_escape_host(byte)
                {
                    return None;
                }
                out.push(byte);
                i += 3;
            }
            b'+' => {
                out.push(b'+');
                i += 1;
            }
            c => {
                if matches!(mode, GoUrlEscape::Host | GoUrlEscape::Zone)
                    && c < 0x80
                    && go_should_escape_host(c)
                {
                    return None;
                }
                out.push(c);
                i += 1;
            }
        }
    }
    Some(out)
}

/// 官方 `validation.ValidateClientPluginOptions`（`pkg/config/v1/validation/plugin.go`）。
///
/// 官方 `validateProxyBaseConfigForClient` 的最后一步：按插件类型检查必填项。
/// 只有 `http2https` / `https2http` / `https2https` / `tls2raw` 要求 `localAddr`，
/// `static_file` / `unix_domain_socket` 要求本地路径；`http_proxy` / `socks5` /
/// `http2http` / `virtual_net` 官方没有必填项。官方报错是
/// `plugin <type>: localAddr is required`，外层再由 `ValidateAllClientConfig`
/// 包一层 `proxy <name>: ...`。
fn reject_bad_plugin_options(p: &ProxyConfig) -> Result<()> {
    let key = plugin_key(&p.plugin);
    let missing = match key.as_str() {
        "http2https" | "https2http" | "https2https" | "tls2raw" => {
            (p.plugin_local_addr.is_empty(), "localAddr is required")
        }
        "staticfile" => (p.plugin_local_path.is_empty(), "localPath is required"),
        "unixdomainsocket" => (p.plugin_local_path.is_empty(), "unixPath is required"),
        _ => return Ok(()),
    };
    if missing.0 {
        return Err(crate::error::Error::Protocol(format!(
            "proxy {}: plugin {}: {}",
            p.name, p.plugin, missing.1
        )));
    }
    Ok(())
}

/// 单条代理的**解码类**自检：类型 + 插件。
///
/// "解码类" = 官方在 JSON 解码阶段就会报错的项（`pkg/config/v1/decode.go` 的
/// `unknown proxy type` / `unknown plugin type`）。因此它在 [`parse_client`] 里
/// 必须跑在 `enabled = false` **过滤之前** —— 官方同样如此：解码先于
/// `FilterClientConfigurers`，`enabled = false` 不能把未知类型变成合法。
fn reject_unsupported_proxy_type(p: &ProxyConfig) -> Result<()> {
    if !SUPPORTED_PROXY_TYPES.contains(&p.proxy_type.as_str()) {
        return Err(crate::error::Error::Protocol(format!(
            "代理 [{}] 的类型 {:?} 不受支持（NFrp 实现了 {}）",
            p.name,
            p.proxy_type,
            SUPPORTED_PROXY_TYPES.join(" / ")
        )));
    }
    Ok(())
}

fn reject_decoded_proxy(p: &ProxyConfig) -> Result<()> {
    reject_unsupported_proxy_type(p)?;
    reject_unimplemented_plugin(p)
}

/// 单条代理的**结构化**校验：tcpmux 约束 + 注解。
///
/// 与 [`reject_decoded_proxy`] 分开是因为二者在官方流程里的**时机不同**：
/// 解码检查在 enabled 过滤**前**，结构化校验（`ValidateClientConfig` 一族）
/// 在过滤**后** —— 所以"禁用但暂时不完整"的配置块不该被这两项拦住。
/// 见 [`parse_client`] 里的执行顺序。
pub(super) fn reject_structured_proxy(p: &ProxyConfig) -> Result<()> {
    // 官方 `validateProxyBaseConfigForClient` 的检查顺序：name → annotations →
    // proxyProtocolVersion → bandwidthLimitMode → localPort → healthCheck →
    // plugin。NFRp 之前漏了其中大部分，导致这些配置 `verify` 假绿灯。
    if p.name.is_empty() {
        return Err(crate::error::Error::Protocol(
            "proxy : name should not be empty".to_string(),
        ));
    }
    reject_bad_annotations(p)?;
    if let Some(bad) = p.has_invalid_proxy_protocol_version() {
        return Err(crate::error::Error::Protocol(format!(
            "proxy {}: not support proxy protocol version: {bad}",
            p.name
        )));
    }
    let mode = p.bandwidth_limit_mode.trim();
    if !mode.is_empty()
        && !mode.eq_ignore_ascii_case("client")
        && !mode.eq_ignore_ascii_case("server")
    {
        return Err(crate::error::Error::Protocol(format!(
            "proxy {}: bandwidth limit mode should be client or server",
            p.name
        )));
    }
    if p.plugin.trim().is_empty() {
        if let Some(port_text) = local_addr_port_text(&p.local_addr) {
            if let Ok(port) = port_text.trim().parse::<i64>() {
                if !(0..=65535).contains(&port) {
                    return Err(crate::error::Error::Protocol(format!(
                        "proxy {}: localPort: port number {} must be in the range 0..65535",
                        p.name, port
                    )));
                }
            }
        }
    }
    let hc_type = p.health_check_type.trim().to_ascii_lowercase();
    if !hc_type.is_empty() && hc_type != "tcp" && hc_type != "http" {
        return Err(crate::error::Error::Protocol(format!(
            "proxy {}: not support health check type: {}",
            p.name, p.health_check_type
        )));
    }
    if hc_type == "http" && p.health_check_url.trim().is_empty() {
        return Err(crate::error::Error::Protocol(format!(
            "proxy {}: health check path should not be empty",
            p.name
        )));
    }
    if !bandwidth_limit_is_valid(&p.bandwidth_limit) {
        return Err(crate::error::Error::Protocol(format!(
            "proxy {}: unmarshal ProxyConfig error: unit not support",
            p.name
        )));
    }
    reject_bad_plugin_options(p)?;
    reject_bad_domain_config(p)?;
    reject_bad_tcpmux(p)?;
    Ok(())
}

/// 单个访客的**结构化**校验（在 `enabled` / `start` 过滤之后执行）。
///
/// 官方 `frpc` 的 `validateVisitorBaseConfig` 只查 name / serverName / bindPort；
/// `virtual_net` 的插件选项是在**运行期** `NewVirtualNetPlugin` 里才检查
/// （`destinationIP` 必填且必须是合法 IP）。NFrp 把这一步前移到解析期：
/// 否则 `verify` 会像本轮报告里那样对着一个注定起不来的 visitor 回绿灯。
pub(super) fn reject_structured_visitor(v: &VisitorConfig) -> Result<()> {
    // 官方 `validateVisitorBaseConfig`：`name` / `serverName` / `bindPort`
    // 都必填。`bindPort` 允许负数（官方把 <= 0 当"不监听本地端口"，常用于
    // fallback 目标）；只有 0 算没填。
    if v.name.is_empty() {
        return Err(crate::error::Error::Protocol(format!(
            "visitor {}: name is required",
            v.name
        )));
    }
    if v.server_name.is_empty() {
        return Err(crate::error::Error::Protocol(format!(
            "visitor {}: server name is required",
            v.name
        )));
    }
    if v.bind_port == 0 {
        return Err(crate::error::Error::Protocol(format!(
            "visitor {}: bind port is required",
            v.name
        )));
    }
    // 官方 `validateXTCPVisitorConfig`：`Complete()` 先把空 protocol 补成 quic，
    // 之后只认 `kcp` / `quic`（大小写敏感）。stcp / sudp 没这个字段，strict
    // 解码在 `frp_config::normalize_visitor_record` 里已经按 unknown field 拒绝。
    if v.visitor_type.eq_ignore_ascii_case("xtcp")
        && !v.protocol.is_empty()
        && v.protocol != "kcp"
        && v.protocol != "quic"
    {
        return Err(crate::error::Error::Protocol(format!(
            "visitor {}: protocol should be kcp or quic",
            v.name
        )));
    }
    if !v.is_virtual_net_plugin() {
        return Ok(());
    }
    let raw = v.plugin_destination_ip.trim();
    if raw.is_empty() {
        return Err(crate::error::Error::Protocol(format!(
            "访客 [{}] 的 virtual_net 插件必须配置 destinationIP（官方 `[visitors.plugin] destinationIP`）",
            v.name
        )));
    }
    // 官方 v0.72.1 用 `net.ParseIP` 解析 destinationIP，IPv4 / IPv6 都接受
    // （IPv6 生成 /128 host route）。NFrp 的 VirtualNet 现在同样支持 IPv6，
    // 所以这里只校验是不是合法 IP，不再拒绝 IPv6。
    match raw.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(_) | std::net::IpAddr::V6(_)) => Ok(()),
        Err(_) => Err(crate::error::Error::Protocol(format!(
            "访客 [{}] 的 virtual_net destinationIP {raw:?} 不是合法的 IP 地址",
            v.name
        ))),
    }
}

/// 单条代理的完整自检（类型 + 插件 + tcpmux + 注解），远程下发路径共用。
fn reject_bad_proxy(p: &ProxyConfig) -> Result<()> {
    reject_decoded_proxy(p)?;
    reject_structured_proxy(p)
}

/// 解析路径的**名字唯一性**检查（代理 + 访客）。
///
/// 官方 frpc 在加载阶段就回 `proxy name [x] is duplicated`。本项目原先只在
/// `includes` 合并后检查重名，单文件内重名要到运行时才炸 —— 而 `frpc verify`
/// 会回"配置校验通过"。上游差分台的配置语料库把这条差异暴露了出来。
pub(super) fn reject_duplicate_names(cfg: &ClientConfig) -> Result<()> {
    let mut seen = std::collections::HashSet::new();
    for p in &cfg.proxies {
        if !seen.insert(p.name.as_str()) {
            return Err(crate::error::Error::Protocol(format!(
                "代理名 [{}] 重复",
                p.name
            )));
        }
    }
    let mut seen = std::collections::HashSet::new();
    for v in &cfg.visitors {
        if !seen.insert(v.name.as_str()) {
            return Err(crate::error::Error::Protocol(format!(
                "访客名 [{}] 重复",
                v.name
            )));
        }
    }
    Ok(())
}

/// 解析路径的**解码类**检查（未知代理 / 访客 / 插件类型）。
pub(super) fn reject_unimplemented_types(cfg: &ClientConfig) -> Result<()> {
    for p in &cfg.proxies {
        if cfg.legacy_format {
            // 官方 legacy 转换（`Convert_ProxyConf_To_v1_Base`）只把 `plugin`
            // 原样写进 `Plugin.Type`，解码阶段**不查插件表**：未知名称的配置
            // 能过 `verify`，到运行期 `plugin.Create` 才报
            // `plugin [x] is not registered`（实测 v0.72.1）。
            // TOML/JSON/YAML 路径官方 `DecodeClientPluginOptions` 在解码期就报
            // `unknown plugin type`，所以那条路径继续 reject。
            reject_unsupported_proxy_type(p)?;
        } else {
            reject_decoded_proxy(p)?;
        }
    }
    for v in &cfg.visitors {
        if !SUPPORTED_VISITOR_TYPES.contains(&v.visitor_type.as_str()) {
            return Err(crate::error::Error::Protocol(format!(
                "访客 [{}] 的类型 {:?} 不受支持（NFrp 实现了 {}）",
                v.name,
                v.visitor_type,
                SUPPORTED_VISITOR_TYPES.join(" / ")
            )));
        }
        reject_unimplemented_visitor_plugin(v)?;
    }
    Ok(())
}

/// 访客插件类型的解码类检查（官方 `unknown visitor plugin type`）。
///
/// 官方 v0.72.1 只有一种访客插件 `virtual_net`；未知类型在解码阶段就报错，
/// 所以放在 `enabled` 过滤**之前**，禁用条目也不能把未知插件变成合法。
fn reject_unimplemented_visitor_plugin(v: &VisitorConfig) -> Result<()> {
    let kind = v.plugin.trim();
    if kind.is_empty() || visitor_plugin_type_supported(kind) {
        return Ok(());
    }
    Err(crate::error::Error::Protocol(format!(
        "访客 [{}] 的插件 {:?} 不受支持（NFrp 实现了访客插件 {}）",
        v.name,
        kind,
        SUPPORTED_VISITOR_PLUGIN_TYPES.join(" / ")
    )))
}

/// 单条代理的插件类型自检。
///
/// # 为什么必须在**解析阶段**就报错
///
/// 插件类型的匹配原先只发生在**客户端** `plugin::Plugin::from_proxy` —— 那是
/// **每条工作连接**到来时才走的路径。于是 `frpc verify` 对着一份
/// `plugin.type = "tls2raw"` 的配置会回**「配置校验通过」**，用户拿着这个绿灯去上线，
/// 全量连接才逐个失败。绿灯是假的，比红灯危险得多。
///
/// 官方 frp 对未知插件类型是在**解码阶段**直接 `unknown plugin type: %s`
/// （`pkg/config/v1/decode.go:115`）—— 这里对齐它的时机。
fn reject_unimplemented_plugin(p: &ProxyConfig) -> Result<()> {
    let kind = p.plugin.trim();
    if kind.is_empty() {
        return Ok(());
    }
    if plugin_type_supported(kind) {
        return Ok(());
    }
    let missing = unimplemented_plugin_types();
    // 分两种情况说清楚，别让用户拿"支持的清单"去猜自己是拼错了还是官方有而这里没有。
    if missing.iter().any(|t| plugin_key(t) == plugin_key(kind)) {
        return Err(crate::error::Error::Protocol(format!(
            "代理 [{}] 的插件 {:?} 是官方 frp 有、但 NFrp **尚未实现**的插件 —— \
             现在放行只会让每条连接在运行期逐个失败，所以在这里直接拒绝。\n\
             官方有而 NFrp 没有的插件：{}",
            p.name,
            kind,
            missing.join(" / ")
        )));
    }
    Err(crate::error::Error::Protocol(format!(
        "代理 [{}] 的插件 {:?} 不认识（NFrp 实现了 {}）",
        p.name,
        kind,
        SUPPORTED_PLUGIN_TYPES.join(" / ")
    )))
}

/// 校验**远程下发**的代理配置（`ServerCmd` / 客户端 Web API 两条入口共用）。
///
/// # 为什么必须有这个函数
///
/// 走**配置文件**的代理要过三道关（[`reject_unimplemented_types`] /
/// [`reject_unimplemented_plugin`] / [`reject_bad_tcpmux`]），但走
/// **服务端 `ServerCmd`** 和**客户端本地 Web API** 的代理**一道都不过** ——
/// 那两条路径原先只检查 `name` / `type` 非空。
///
/// 后果不是理论上的：`ProxyConfig` 里混着两类字段 ——
///
/// * **代理语义字段**（`name` / `type` / `remote_port` / `custom_domains`…），
///   服务端下发了没问题，这正是"面板增删代理"功能要的；
/// * **本机资源字段**（`plugin_local_path` / `plugin_local_addr` /
///   `plugin_crt_path` / `plugin_key_path`），**只有本机用户才有资格决定**。
///
/// 服务端能把第二类一起下发，就等于让它指定客户端**读哪个文件**、
/// **连哪个内网地址**（`plugin = "static_file"` + `local_path = "/etc"` 配
/// 一个公网域名，就是可读的任意文件服务；`plugin_local_addr` 则是内网 SSRF）。
///
/// 所以这里的策略是：**远程来源一律不许携带任何本机资源字段**，
/// 且代理类型 / 插件类型 / tcpmux 约束仍要照常过。
///
/// # 参数
///
/// `is_remote` 为 `true` 时启用"禁止本机资源字段"这条。配置文件路径传
/// `false`（它本来就走完整校验，这里只是复用类型检查）。
pub fn validate_remote_proxy(p: &ProxyConfig, is_remote: bool) -> Result<()> {
    if is_remote {
        // 一条代理里只要沾了本机资源字段就整条拒绝 —— 不做"悄悄丢弃该字段"，
        // 那样服务端以为自己下发成功了，用户却拿到一条行为不同的代理。
        let mut offending: Vec<&str> = Vec::new();
        if !p.plugin_local_path.trim().is_empty() {
            offending.push("pluginLocalPath");
        }
        if !p.plugin_local_addr.trim().is_empty() {
            offending.push("pluginLocalAddr");
        }
        if !p.plugin_crt_path.trim().is_empty() {
            offending.push("pluginCrtPath");
        }
        if !p.plugin_key_path.trim().is_empty() {
            offending.push("pluginKeyPath");
        }
        if !offending.is_empty() {
            return Err(crate::error::Error::Protocol(format!(
                "代理 [{}] 来自远程下发，不允许携带本机资源字段（{}）—— \
                 这些字段决定读哪个文件、连哪个内网地址，只能由本机配置文件指定。",
                p.name,
                offending.join(" / ")
            )));
        }

        // `local_addr` 必须**只允许回环**。
        //
        // 为什么这是必需的：`local_addr` 决定客户端**往哪里连**
        // （`client/src/main.rs` 里每个工作连接都会 `TcpStream::connect(local)`）。
        // 它原先**不在**上面那份黑名单里，于是一个不可信的服务端
        // （或能下发 `ServerCmd` 的面板）只要下发
        // `local_addr = "169.254.169.254:80"`，就能让客户端去连**云元数据服务** ——
        // 这就是服务端可控的 SSRF。同理 `10.0.0.5:6379` 可做内网横向。
        //
        // 这里刻意**反过来用允许清单**（默认拒绝），而不是继续往黑名单里加一条。
        // H3 与 H4 是同一类错误的两个实例：「防线写对了，但没铺满它声称要保护的
        //   字段/路径」。黑名单每漏一个字段就是一次漏洞；允许清单漏一个字段
        //   只是"少支持一个场景"。远程下发**本来就不该**决定客户端连哪里。
        //
        // 兼容性说明：远程下发通常来自面板的"添加代理"功能，而面板自己填的
        // `local_addr` 本来就是内网服务地址（`127.0.0.1:xxxx` 最常见）。
        // 真有跨机场景的，应当由本机配置文件写死，而不是让服务端远程指定。
        if !p.local_addr.trim().is_empty() {
            let host = local_addr_host(&p.local_addr);
            if !is_loopback_host(host) {
                return Err(crate::error::Error::Protocol(format!(
                    "代理 [{}] 来自远程下发，`local_addr` 只能指向本机回环地址，\
                     收到 {:?}（主机部分 {:?}）—— 远程下发不该决定客户端往哪里连。\
                     若确实需要连别的地址，请写在本机配置文件里。",
                    p.name, p.local_addr, host
                )));
            }
        }

        // **远程下发一律不允许携带插件**。
        //
        // 这是上面那条回环检查的**完整绕过**，而且是实测打出来的：
        //
        // * 上面的检查有个前提 —— `local_addr` 非空。而插件路径**根本不需要
        //   `local_addr`**：`local_addr=""` + `plugin="http_proxy"` 时，
        //   那段回环检查被 `if !p.local_addr.trim().is_empty()` 整个跳过；
        // * 黑名单只列了 4 个 `plugin_local_*` 字段，**`plugin` 这个能力开关
        //   本身没进判定**，`plugin_user` / `plugin_passwd` 也没管。
        //
        // 净效果：服务端（或任何能调面板 `/api/proxies/add` 的人）下发一条
        // `plugin="http_proxy"` / `"socks5"` 的代理，客户端就把那个公网端口
        // 变成**开放正向代理** —— 攻击者可现指定任意目标，既能内网横向，
        // 也能拿客户端当跳板隐藏来源（出站源 IP 是客户端）。
        //
        // 实测对照（`tmp/audit4-verify-F1b.py`，目标 192.168.3.15:17912）：
        //
        // | 下发形态 | 结果 | 可达 |
        // |---|---|---|
        // | 普通 tcp + `local_addr=192.168.3.15:17912` | HTTP 400 拒绝 | 不可达 |
        // | `plugin=http_proxy` + `local_addr=""` | HTTP 200 放行 | **读到数据** |
        // | `plugin=socks5` + `local_addr=""` | HTTP 200 放行 | **读到数据** |
        //
        // 为什么是"一律拒绝"而不是"只拒绝无鉴权的插件"：
        //   插件的正当用途是**本机用户自己**决定"这台机器要对外提供什么能力"
        //   （静态站点、SOCKS 代理、TLS 终结……）。这是**知情选择**，
        //   本机配置文件里照旧完全可用。但**服务端不该能远程改变客户端的性质**
        //   —— 这与 `local_addr` 是同一个理由，而且更强：`local_addr` 只是
        //   "连哪里"，`plugin` 是"变成什么"。
        //
        // 沿用 H4 的教训：**用允许清单，不继续扩黑名单**（黑名单必然漏下一个字段）。
        //
        // **补上 `plugin_request_headers`**。
        //
        // 上面这段注释写着"用允许清单、不继续扩黑名单"，但代码实际是一个
        // **5 字段枚举** —— 恰好漏了 `plugin_request_headers`
        // （一个 `BTreeMap<String,String>`，可注入任意请求头 + CRLF）。
        //
        // 与"注释声称用允许清单、实际是枚举"这个不符同时出现 ——
        //   审计报告把"注释与实现不符"列为**高效漏洞信号源**，这里正是一例。
        //
        // 可利用性：`http_relay.rs` 的 `strip_crlf` 对键和值都做了过滤
        //   （注释也点明了该字段远程可控），所以**不能注入 CRLF**；
        //   残余能力是"给内网服务加任意请求头"（如 `X-Forwarded-For` 伪造、
        // 绕过后端的 IP 白名单）。危害低于 F1，故定 Low —— 但它
        //   **仍然属于"服务端不该能远程改变客户端行为"**的同一类，
        //   且既然这段代码的意图是"一律拒绝插件相关字段"，漏一个就是漏。
        let mut caps: Vec<&str> = Vec::new();
        if !p.plugin.trim().is_empty() {
            caps.push("plugin");
        }
        if !p.plugin_user.trim().is_empty() {
            caps.push("pluginUser");
        }
        if !p.plugin_passwd.trim().is_empty() {
            caps.push("pluginPasswd");
        }
        if !p.plugin_host_header_rewrite.trim().is_empty() {
            caps.push("pluginHostHeaderRewrite");
        }
        if !p.plugin_strip_prefix.trim().is_empty() {
            caps.push("pluginStripPrefix");
        }
        // 这一项原先漏了
        if !p.plugin_request_headers.is_empty() {
            caps.push("pluginRequestHeaders");
        }
        if !caps.is_empty() {
            return Err(crate::error::Error::Protocol(format!(
                "代理 [{}] 来自远程下发，不允许携带插件相关字段（{}）—— \
                 插件决定客户端**变成什么**（本地文件服务 / 正向代理 / 私钥终结），\
                 只能由本机配置文件指定。远程下发要连内网服务，请用普通 tcp/http 代理。",
                p.name,
                caps.join(" / ")
            )));
        }

        // **非插件代理的
        //    `local_addr` 不能为空**。
        //
        // # 原先为什么是个"假绿灯"
        //
        // 上面那段回环检查有个前提 —— `if !p.local_addr.trim().is_empty()`。
        // 而 `ProxyConfig` 里**没有** `localIP` / `localPort` 字段
        // （只有合并式的 `local_addr`），所以两段式写法会被 serde **静默丢弃**。
        // ⇒ 下发 `{"local_addr":"", "localIP":"10.0.0.5", "localPort":80}`
        //   可以通过回环检查（因为 `local_addr` 是空串），
        //   面板回 **200「代理已生效」**、公网端口**真的被占上**、
        //   `/api/status` 里也显示"已生效"……
        //   **但 `local_addr` 为空 ⇒ 这条代理连不上任何地方，每条连接必然失败。**
        //
        // 实测（`tmp/audit7/e/localip_bypass_probe.py`）：
        // * `localIP`+`localPort`（**无** `local_addr`）⇒ 400「missing field local_addr」
        //   （serde 的 required 检查挡住了）
        // * **`local_addr:""` + `localIP`+`localPort`** ⇒ **200 已生效**，但代理不可用
        //
        // 而且我用**诱饵服务**做过决定性判定（`tmp/audit7/e/e71_verify_bypass.py`）：
        // 两段式字段确实被丢弃、**没有**真的去连 `10.0.0.5` ——
        // 所以这**不是 SSRF**，只是"**假绿灯**"：面板说成功，实际拿到的是一条
        // 必然失败的隧道。
        //
        // 与此前的 F-1「`--check` / `frpc verify` 假绿灯」是**同一族问题**，
        //   只是这次发生在**运行期**（面板写接口返回成功）而不是预检期。
        //
        // # 为什么现在才补
        //
        // 插件代理**不看** `local_addr`（工作连接交给插件），所以不能一刀切
        // —— 那会把正当的插件用法（虽然远程下发已禁插件，但本机配置仍需放行）
        // 一起拒掉。这里显式排除插件情形。
        if p.plugin.trim().is_empty() && p.local_addr.trim().is_empty() {
            return Err(crate::error::Error::Protocol(format!(
                "代理 [{}] 来自远程下发，但 `local_addr` 是空的 —— \
                 这条代理连不上任何地方，客户端会把它注册上去（面板显示「已生效」）\
                 然后每条连接都失败。请填上内网服务地址（如 `127.0.0.1:8080`）。\
                 ★ 注意字段名是**合并式**的 `local_addr`（`ip:port`）：\
                 官方的 `localIP` + `localPort` 两段式在**远程下发**里不被接受，\
                 写了也会被静默丢弃。",
                p.name
            )));
        }
    }
    reject_bad_proxy(p)
}

/// 从 `host:port` 里切出主机部分（兼容 `[::1]:80` 这种带方括号的 IPv6）。
///
/// 单独抽出来是因为 `rsplit_once(':')` 对 IPv6 是错的：
/// `[::1]:80` 会切成 `[:`，`::1` 会切成 `:`。项目里 `canonical_host`
/// 已经在处理同类问题，这里保持一致的口径。
pub(super) fn local_addr_host(addr: &str) -> &str {
    let a = addr.trim();
    if let Some(rest) = a.strip_prefix('[') {
        // **方括号必须紧跟着 port 冒号**，
        //    不能"取第一个 `]` 之前就算主机"。
        //
        // # 原先为什么错了（check-vs-use）
        //
        // 原先写的是 `rest.split(']').next()` —— 对 `[::1].evil.com:PORT`
        // 会取到 `::1`，于是：
        //   * **判据**看到 `::1` ⇒ `is_loopback_host` 为真 ⇒ **放行**；
        //   * **实际连接**（`client/src/main.rs:1472`）用的却是**原始串**
        //     `resolve_addr("[::1].evil.com:PORT")` ⇒ **走 DNS**。
        //
        // ⇒ 校验器看的是 A 串、实际连的是 B 串。域名一旦可解析，
        // 连到哪里就由**域名持有者**决定 —— 这正是 H4 要封的服务端可控 SSRF。
        //
        // # 实测（`tmp/audit7/e_independent/repro_e2_decisive.py`，7/7）
        //
        // 用 v6 诱饵 + 一个 DNS 查不到的名字做区分：
        //
        // | 下发值 | 判据 | 实际转发 |
        // |---|---|---|
        // | `[::1]:<P>` | 接受 | **成功**（收到 `V6-DECOY`）|
        // | **`[::1].nonexistent-….local:<P>`** | **接受** | **失败**（v6 命中 0）|
        //
        // 若连接用的也是切片后的 `::1`，第二条**必应成功** —— 差异即是铁证。
        // 客户端日志同时给出直接证据：
        // `解析内网地址 [::1].nonexistent-nfrp-e2-probe.local:50458 失败`。
        //
        // # 修法
        //
        // **方括号形式必须整段就是 `[host]:port`**：`]` 之后只能是
        // 「空」或「:数字端口」。否则**不认这种写法**，整串当主机
        // ⇒ 解析不出 IP ⇒ `is_loopback_host` 从严判 `false` ⇒ 拒绝。
        //
        // 这样"判据看到的主机"与"连接用的主机"**强制一致**：
        // 要么整串被认作 `[host]:port`（那就连 host），要么整串当主机（那就拒）。
        let (host, after) = match rest.split_once(']') {
            Some(v) => v,
            // 有 `[` 没有 `]` ⇒ 不是合法的 `[host]:port` ⇒ 整串当主机（从严）
            None => return a,
        };
        let tail_ok = after.is_empty()
            || (after.starts_with(':')
                && after[1..].bytes().all(|b| b.is_ascii_digit())
                && !after[1..].is_empty());
        if tail_ok {
            return host;
        }
        // `]` 之后还有别的东西（如 `[::1].evil.com:80`）⇒ 不是回环写法，从严
        return a;
    }
    // 无方括号时的关键判断：冒号**只有一个**才可能是 `host:port`。
    //
    // 裸 IPv6（`::1`、`fd00::1`）有多个冒号，按 `rsplit_once(':')` 切会得到
    // `":"` 这种垃圾 —— 而那会让**合法的 `::1` 被误拒**（诊断时实测踩到）。
    // 所以先数冒号：多于一个就整串当主机。
    if a.matches(':').count() != 1 {
        return a;
    }
    match a.rsplit_once(':') {
        Some((h, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => h,
        _ => a,
    }
}

/// 这个主机名/地址是不是"只有本机"。
///
/// 接受 `127.0.0.0/8`、`::1`。**不接受** `0.0.0.0`（那是"监听全部"，
/// 不是"连本机"），也不接受任何解析不出 IP 的名字 —— 名字解析到哪个地址
/// 取决于本机 hosts 与 DNS，而且解析结果在连接时才确定，判据不能靠它。
///
/// **不再无条件放行 `localhost`**。
///
/// # 原先为什么错了
///
/// 这个函数原先在 IP 解析**之前**无条件返回 true：
///
/// ```ignore
/// if h.eq_ignore_ascii_case("localhost") {
///     return true;          // ← 先于 IP 解析，无条件放行
/// }
/// ```
///
/// 而**同一个仓库**里 `common/src/util.rs:535` 的 `is_loopback_addr()`
/// 对 `localhost` 的结论**正好相反**，注释还写明了理由：
///
/// > `localhost` 也按**非回环**处理：它解析到哪个地址取决于本机 hosts 与 DNS，
/// > 解析到非回环地址时就是一个对外端口，**不能靠名字赌**。
///
/// ⇒ **同一语义、两套结论相反的实现**，而守卫**远程下发白名单**
/// （见本文件 `validate_remote_proxy` 里的 H4 检查）的是**弱的那套**。
///
/// # 实测后果（`tmp/audit7/e_independent/repro_e1_localhost.py`，9/9）
///
/// 在 `127.0.0.1:<P>` 与 `[::1]:<P>` 上各起一个 banner 诱饵（同端口号），
/// 再远程下发三种 `local_addr`：
///
/// | 下发值 | 面板响应 | 实际命中 |
/// |---|---|---|
/// | `127.0.0.1:<P>` | 200 接受 | **v4** 诱饵 ✓（正对照） |
/// | `10.0.0.5:<P>` | **400 拒绝** | —（H4 生效） |
/// | **`localhost:<P>`** | **200 接受** | **v4=0 / v6=1** ⇒ 命中了 **v6** 端点 |
///
/// ⇒ 用户配的是"连本机 v4 服务"，实际流量送到了**另一个地址族**的端点。
/// 这证明判据**放行了一个它无法保证指向的名字** —— 只要本机 hosts 或 DNS
/// 把 `localhost` 指到别处，流量就跟着去别处。这正是 H4 要封的
/// 「服务端可控 SSRF」：`local_addr` 决定客户端**往哪里连**。
///
/// # 修法
///
/// 与 `util.rs` 的口径**统一**：`localhost` 一律当作**非回环**（从严）。
/// 想连本机就写 `127.0.0.1` 或 `::1` —— 那是**明确的、不受 hosts/DNS 影响**的写法。
///
/// 兼容性：远程下发（面板"添加代理"）的正常用法本来就是填 `127.0.0.1:xxxx`；
///   写 `localhost` 的人需要改成 `127.0.0.1`。本机配置文件里的 `localhost`
///   **不受影响**（这条检查只作用于远程下发路径）。
pub(super) fn is_loopback_host(host: &str) -> bool {
    let h = host.trim();
    // `localhost` 从严处理 —— 解析结果不受控，不能靠名字赌。
    //   （原先这里无条件 return true，与 `util::is_loopback_addr` 的结论相反。）
    match h.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => v4.is_loopback(),
        Ok(std::net::IpAddr::V6(v6)) => v6.is_loopback(),
        // 解析不出（域名，含 `localhost`）⇒ 从严当作"非本机"
        Err(_) => false,
    }
}

/// `annotations` 校验，对齐官方 `ValidateAnnotations`（`pkg/config/v1/validation/proxy.go:243`）。
///
/// 规则（与官方逐条对应）：
/// 1. 键先**整体转小写**再校验（官方 `validation.IsQualifiedName(strings.ToLower(k))`），
///    所以键里写大写字母不会报错；
/// 2. 键是 Kubernetes 风格的 qualified name：`[前缀/]名字` —— 前缀（可选）是
///    ≤253 字符的 DNS 子域，名字 ≤63 字符、以字母数字开头结尾、中间可含 `- _ .`；
///    多于一个 `/` 不合法；
/// 3. 全部键值对的**总字节数**（键 + 值）不超过 256 KiB（官方
///    `TotalAnnotationSizeLimitB = 256 * (1 << 10)`）。
///
/// 官方 frps 对随 `NewProxy` 收到的注解只存不查（`server/` 下没有任何读取点，
/// 0.71 实测），所以只需要管客户端侧这一遍。
fn reject_bad_annotations(p: &ProxyConfig) -> Result<()> {
    if p.annotations.is_empty() {
        return Ok(());
    }
    let mut total: usize = 0;
    for (k, v) in &p.annotations {
        total = total.saturating_add(k.len()).saturating_add(v.len());
        if let Some(reason) = annotation_key_error(k) {
            return Err(crate::error::Error::Protocol(format!(
                "代理 [{}] 的注解键 {k:?} 不合法：{reason}",
                p.name
            )));
        }
    }
    /// 与官方 `TotalAnnotationSizeLimitB` 一致：256 KiB。
    const ANNOTATION_SIZE_LIMIT: usize = 256 * (1 << 10);
    if total > ANNOTATION_SIZE_LIMIT {
        return Err(crate::error::Error::Protocol(format!(
            "代理 [{}] 的 annotations 总大小 {total} 字节，超过官方上限 256 KiB（{ANNOTATION_SIZE_LIMIT} 字节）",
            p.name
        )));
    }
    Ok(())
}

/// 单个注解键的合格性检查，返回 `Some(原因)` 表示不合格。
///
/// 逐条对齐 Kubernetes `validation.IsQualifiedName`（官方直接调用它，且
/// **先做 `strings.ToLower`**）：格式为 `[前缀/]名字`。
fn annotation_key_error(key: &str) -> Option<String> {
    let lower = key.to_lowercase();
    let parts: Vec<&str> = lower.split('/').collect();
    let name = match parts.as_slice() {
        [name] => *name,
        [prefix, name] => {
            if prefix.is_empty() {
                return Some("`/` 前面不能为空".to_string());
            }
            if !is_dns1123_subdomain(prefix) {
                return Some(format!(
                    "前缀 {prefix:?} 不是合法的 DNS 子域（小写字母数字与 `-`、`.`，\
                     每段以字母数字开头结尾且 ≤63 字符，总长 ≤253）"
                ));
            }
            *name
        }
        _ => return Some("最多只能有一个 `/`（格式 `前缀/名字`）".to_string()),
    };
    if !is_qualified_name_part(name) {
        return Some(format!(
            "名字 {name:?} 不合法（字母数字开头结尾，中间可含 `- _ .`，长度 ≤63）"
        ));
    }
    None
}

/// DNS-1123 子域：点分标签，每个标签是 DNS-1123 label，总长 ≤253。
fn is_dns1123_subdomain(s: &str) -> bool {
    if s.is_empty() || s.len() > 253 {
        return false;
    }
    s.split('.').all(is_dns1123_label)
}

/// DNS-1123 label：`[a-z0-9]` 开头结尾，中间可含 `-`，长度 ≤63。
fn is_dns1123_label(s: &str) -> bool {
    if s.is_empty() || s.len() > 63 {
        return false;
    }
    let b = s.as_bytes();
    let edge = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    edge(b[0]) && edge(b[b.len() - 1]) && b.iter().all(|&c| edge(c) || c == b'-')
}

/// Kubernetes qualified-name 的"名字"部分（不含前缀）：
/// 字母数字开头结尾、中间可含 `[-_.]`，长度 ≤63。
///
/// 注意名字部分**不是** DNS label —— 它允许大写、`_` 和 `.`
/// （官方先整体小写，所以实践上等效于允许 `[a-z0-9._-]` 这些字符）。
fn is_qualified_name_part(s: &str) -> bool {
    if s.is_empty() || s.len() > 63 {
        return false;
    }
    let b = s.as_bytes();
    let alnum = |c: u8| c.is_ascii_alphanumeric();
    let mid = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.');
    alnum(b[0]) && alnum(b[b.len() - 1]) && b.iter().all(|&c| mid(c))
}

/// `http` / `https` / `tcpmux` 的域名入口检查，对齐官方
/// `validateDomainConfigForClient`（`pkg/config/v1/validation/proxy.go:73-78`）。
///
/// 这三种代理都没有独立的公网端口，入口完全靠 `customDomains` / `subdomain`
/// 路由。两者都为空时，官方 `frpc verify` 直接失败；NFrp 原先 `verify` 回绿灯，
/// 直到服务端注册才报错。HTTP/HTTPS 的对应检查此前完全缺失。
fn reject_bad_domain_config(p: &ProxyConfig) -> Result<()> {
    if !matches!(p.proxy_type.as_str(), "http" | "https" | "tcpmux") {
        return Ok(());
    }
    // 官方 `validateDomainConfigForClient` 是 `len(c.CustomDomains) == 0`：
    // 列表里只要有一项就算「写了 customDomains」，哪怕它是空串（YAML
    // `customDomains: [null]` 经 Go JSON 解码后就是 `[""]`，官方 frpc verify
    // 通过）。NFRP 以前按「存在非空项」判断，误拒了 `[null]` / `[""]`。
    let has_custom_domain = !p.custom_domains.is_empty();
    if !has_custom_domain && p.subdomain.trim().is_empty() {
        return Err(crate::error::Error::Protocol(format!(
            "代理 [{}] 是 {} 代理：subdomain 和 customDomains 不能同时为空\
             （subdomain and custom domains should be both empty）",
            p.name, p.proxy_type
        )));
    }
    Ok(())
}

/// 服务端域名规则，对齐官方 `validateDomainConfigForServer`
/// （`pkg/config/v1/validation/proxy.go:80-101`）。
///
/// 两条规则都在官方 frps 的 `NewProxy` 处理里执行（`server/control.go:764`）：
/// 1. `customDomains` 里的域名不能落在 `subdomainHost` 之下 —— `subdomainHost`
///    已经占用了这个后缀来生成 `{subdomain}.{host}`；再允许同名 custom domain
///    会与子域名路由重叠 / 遮蔽（大小写不敏感，上游 #5474 专门修过）；
/// 2. `subdomain` 中不能含 `.` 或 `*` —— 官方是直接拼
///    `{subdomain}.{subdomainHost}`，点号会产生多级主机名、`*` 会注册成字面
///    星号，都不是合法路由。
///
/// 已配 `subdomain` 但服务端未配 `subdomain_host` 的情况也一并拒绝（官方：
/// `subdomain is not supported because this feature is not enabled in server`）。
pub fn validate_domain_config_for_server(
    custom_domains: &[String],
    subdomain: &str,
    subdomain_host: &str,
) -> Result<()> {
    let host = subdomain_host.trim().to_ascii_lowercase();
    for domain in custom_domains {
        let canonical = domain.trim().to_ascii_lowercase();
        if canonical.is_empty() {
            continue;
        }
        if !host.is_empty()
            && host.split('.').count() < canonical.split('.').count()
            && canonical.ends_with(&format!(".{host}"))
        {
            return Err(crate::error::Error::Protocol(format!(
                "custom domain [{domain}] should not belong to subdomain host [{subdomain_host}]"
            )));
        }
    }
    if !subdomain.is_empty() {
        if host.is_empty() {
            return Err(crate::error::Error::Protocol(
                "subdomain is not supported because this feature is not enabled in server"
                    .to_string(),
            ));
        }
        if subdomain.contains('.') || subdomain.contains('*') {
            return Err(crate::error::Error::Protocol(
                "'.' and '*' are not supported in subdomain".to_string(),
            ));
        }
    }
    Ok(())
}

/// `tcpmux` 的必填约束，对齐官方 `validateTCPMuxProxyConfigForClient`。
///
/// `multiplexer` 只认 `httpconnect`（官方报 `not support multiplexer: %s`）。
/// 留空也算不认识 —— 官方那边空串同样过不了 `slices.Contains`。域名入口
/// 由 [`reject_bad_domain_config`] 统一检查（与官方调用顺序一致：先域名、
/// 后 multiplexer）。
///
/// 放在**解析阶段**：不然 `frpc verify` 回绿灯，用户拿去上线才发现服务端
/// 拒绝 —— 和之前那批"假绿灯"是同一个坑（见 [`reject_unimplemented_plugin`]）。
fn reject_bad_tcpmux(p: &ProxyConfig) -> Result<()> {
    if p.proxy_type != "tcpmux" {
        return Ok(());
    }
    if p.multiplexer != "httpconnect" {
        return Err(crate::error::Error::Protocol(format!(
            "代理 [{}] 的 multiplexer 是 {:?}，只支持 \"httpconnect\"（官方也只有这一种）",
            p.name, p.multiplexer
        )));
    }
    Ok(())
}

/// 启动期与 `nfrp-client verify` 共用的 VirtualNet 预检。
///
/// # 为什么需要它
///
/// 官方 v0.72.1 的 VirtualNet 用 `[proxies.plugin] type = "virtual_net"` +
/// `[visitors.plugin] type = "virtual_net"` + `virtualNet.address` 表达；NFrp 的
/// VirtualNet 是**原生** `[virtualNet]` + 服务端 `vnet_port` 通道。两者的配置
/// 形状可以对齐，但前提是客户端要真正启用原生 VirtualNet（有 address 或
/// autoAssign，并开了 `featureGates.VirtualNet`）。
///
/// 若配置里只有 `virtual_net` 插件、却没有启用运行时，原先 `verify` 回绿灯、
/// 启动后 visitor 静默返回、proxy 的每条工作连接报错 —— 属于"假绿灯 + 静默空转"。
/// 这里提前报清楚：要么补齐 `virtualNet.address`（以及服务端 `vnet_port` /
/// `[vnet] subnet`），要么去掉 virtual_net 插件。
///
/// 端口不再强制要求：官方 address-only 配置没有 `serverPort`，客户端使用
/// [`crate::vnet::DEFAULT_VNET_SERVER_PORT`]；服务端端口不同时再用 `serverPort`
/// 覆盖。`virtualNet.validate()` 仍在启动前执行（地址 / 网段 / MTU）。
pub fn validate_virtual_net_preflight(cfg: &ClientConfig) -> Result<()> {
    const VIRTUAL_NET_PLUGIN: &str = "virtualnet";
    // 模式本身也要校验：`mode = "official"` 是 NFRP 扩展，拼错不能静默退回 native。
    // 随后 `validate()` 还会检查地址 / 网段 / MTU；未启用 VirtualNet 时它只做
    // 模式校验，保持原行为（一段未启用的坏 `[virtualNet]` 不拦启动）。
    cfg.virtual_net
        .validate()
        .map_err(|e| crate::error::Error::Protocol(format!("virtualNet 配置有误：{e:#}")))?;
    // 官方 legacy（INI）转换只把 `plugin = virtual_net` 原样放进 `Plugin.Type`，
    // 官方 `verify` 并不要求同时配置 virtualNet 运行时（实测 v0.72.1 rc0）。
    // NFRP 的 native 运行时预检只在现代 TOML/JSON/YAML 路径强制；legacy 配置
    // 放行（与官方 verify 同口径），运行期没有 native runtime 时走 `work_conn`
    // 的明确报错路径，而不是静默成功。
    if cfg.legacy_format {
        return Ok(());
    }
    let plugin_proxies: Vec<&str> = cfg
        .proxies
        .iter()
        .filter(|p| plugin_key(&p.plugin) == VIRTUAL_NET_PLUGIN)
        .map(|p| p.name.as_str())
        .collect();
    let plugin_visitors: Vec<&str> = cfg
        .visitors
        .iter()
        .filter(|v| v.is_virtual_net_plugin())
        .map(|v| v.name.as_str())
        .collect();
    let has_virtual_net_plugin = !plugin_proxies.is_empty() || !plugin_visitors.is_empty();

    if cfg.virtual_net.is_enabled() {
        return Ok(());
    }
    if !has_virtual_net_plugin {
        return Ok(());
    }

    let mut who: Vec<String> = Vec::new();
    if !plugin_proxies.is_empty() {
        who.push(format!("代理 [{}]", plugin_proxies.join(", ")));
    }
    if !plugin_visitors.is_empty() {
        who.push(format!("访客 [{}]", plugin_visitors.join(", ")));
    }
    Err(crate::error::Error::Protocol(format!(
        "VirtualNet-dependent configuration requires a VirtualNet runtime enabled at startup; \
         配置里的 {} 使用了 virtual_net 插件，但没有启用 Native VirtualNet 运行时。\
         请设 featureGates.VirtualNet = true 并配置 virtualNet.address（如 100.86.1.1/24）；\
         NFrp 用原生 [virtualNet] + 服务端 vnet_port 承载该插件（服务端还需 [vnet] subnet）。\
         未配置 virtualNet.address 时该插件不会生效。",
        who.join("、")
    )))
}

#[cfg(test)]
mod oidc_url_go_parity_tests {
    use super::*;

    const ABSOLUTE: &str = "auth.oidc.tokenEndpointURL must be an absolute http or https URL";
    const SCHEME: &str = "auth.oidc.tokenEndpointURL must use http or https";

    fn oidc_url_validate(url: &str) -> std::result::Result<(), String> {
        let cfg = ClientOidcConfig {
            client_id: "cid".to_string(),
            token_endpoint_url: url.to_string(),
            ..Default::default()
        };
        validate_oidc_client_credentials(&cfg).map_err(|e| e.to_string())
    }

    /// Round 25 config-auth：旧的手写扫描会放行这些官方 Go `url.Parse` 明确
    /// 拒绝的 URL（`https://ho st/token`、`token%zz`、嵌入换行……）。
    ///
    /// 期望值来自官方 `frpc.exe verify`（v0.72.1，go1.26.11 构建）：报错文案必须
    /// 仍是官方的两条之一，不能悄悄换成自定义文案。
    #[test]
    fn oidc_url_校验拒绝与_go_net_url_一致() {
        for (url, needle) in [
            // `#` 之前的空白 / 控制字符：`url.Parse` 直接报 invalid control character
            ("https://ho st/token", ABSOLUTE),
            ("https://idp.example/token\nX-Bad: 1", ABSOLUTE),
            ("https://idp.example/token\t", ABSOLUTE),
            ("https://idp.example\x7f/token", ABSOLUTE),
            // authority 原始字符与 host 的 %XX 限制（只许 %25 或非 ASCII 字节）
            ("https://idp.example\\evil/token", ABSOLUTE),
            ("https://{idp}.example/token", ABSOLUTE),
            ("https://idp|example/token", ABSOLUTE),
            ("https://idp%20.example/token", ABSOLUTE),
            ("https://idp%41.example/token", ABSOLUTE),
            ("https://idp%2F.example/token", ABSOLUTE),
            // 端口只允许 `:\d*`；Go 1.26 的 http(s) 对多个裸冒号默认严格
            ("https://idp.example:bad/token", ABSOLUTE),
            ("https://idp.example:80:90/token", ABSOLUTE),
            ("https://idp.example::443/token", ABSOLUTE),
            // bracket host：Go 1.26 用 netip 要求合法 IPv6（可带 zone），且
            // `[` 必须在开头
            ("https://[foo]/token", ABSOLUTE),
            ("https://[127.0.0.1]/token", ABSOLUTE),
            ("https://foo[::1]/token", ABSOLUTE),
            ("https://[::1]:bad/token", ABSOLUTE),
            ("https://[fe80::1%en0]/token", ABSOLUTE),
            ("https://[fe80::1%25]/token", ABSOLUTE),
            // path / fragment 的坏百分号转义（query 不校验）
            ("https://idp.example/token%zz", ABSOLUTE),
            ("https://idp.example/token%2", ABSOLUTE),
            ("https://idp.example/token%%20", ABSOLUTE),
            ("https://idp.example/token#a%zz", ABSOLUTE),
            ("https://idp.example/token#a%", ABSOLUTE),
            // userinfo 字符集与 %XX
            ("https://user%zz@idp.example/token", ABSOLUTE),
            ("https://us er@idp.example/token", ABSOLUTE),
            ("https://us\u{e9}r@idp.example/token", ABSOLUTE),
            ("https://@/token", ABSOLUTE),
            // 无 host / 非绝对 / opaque：官方也归到第一条错
            ("https://", ABSOLUTE),
            ("https:///idp.example/token", ABSOLUTE),
            ("https:/idp.example/token", ABSOLUTE),
            ("https:token", ABSOLUTE),
            ("mailto:user@example.com", ABSOLUTE),
            ("//idp.example/token", ABSOLUTE),
            (" https://idp.example/token", ABSOLUTE),
            ("ftp://idp.example:bad/token", ABSOLUTE),
            ("ftp://[foo]/token", ABSOLUTE),
            // 非 http(s) 但 Go 能解析出非空 Host ⇒ 走官方的 scheme 错
            ("ftp://idp.example/token", SCHEME),
            ("ftp://idp.example:80:90/token", SCHEME),
            ("h+t-t.p://idp.example/token", SCHEME),
        ] {
            let e = oidc_url_validate(url).expect_err(url);
            assert!(e.contains(needle), "{url}: {e}");
        }
    }

    /// 官方 `url.Parse` 接受、旧实现误拒（尤其 `https://:443/token`）或易被
    /// “过度收紧”误伤的合法形式。每条都跑过官方 `frpc verify` 为 exit 0。
    #[test]
    fn oidc_url_校验接受与_go_net_url_一致() {
        for url in [
            "https://idp.example/token",
            "HTTP://idp.example/token",
            "HTTPS://IDP.EXAMPLE/TOKEN",
            // 关键回归：Go 的 `URL.Host` 是 `":443"`（非空），官方接受
            "https://:443/token",
            "https://:/token",
            "https://:0/token",
            "https://user:pass@:443/token",
            "https://user@[::1]:443/token",
            "https://idp.example:/token",
            "https://idp.example:443/token",
            "https://idp.example:65536/token",
            "https://idp.example:0443/token",
            // query 不校验原始字符 / 坏 %XX；path 的原始空白与反斜杠也合法
            "https://idp.example/token?x=a b",
            "https://idp.example/token?x=%zz",
            "https://idp.example/token?a=b+c",
            "https://idp.example/a b",
            "https://idp.example/a\\b",
            "https://idp.example/a|b",
            // CTL 检查不覆盖 fragment；fragment 只校验 %XX
            "https://idp.example/t#a b",
            "https://idp.example/t#a\nb",
            "https://idp.example/t#a\rb",
            "https://idp.example/t#a\tb",
            "https://idp.example/t#a%20b",
            "https://idp.example/t#a#b",
            "https://idp.example/token?#frag",
            "https://idp.example/token?",
            "https://idp.example/token??",
            "https://idp.example/token##",
            "https://idp.example/token%00",
            // Go 的 host 字符表放行 `"` `<` `>` `;` `]`；百分号只许 %25/非 ASCII
            "https://idp\"p.example/token",
            "https://idp<example/token",
            "https://idp;x.example/token",
            "https://host]/token",
            "https://idp%C3%A9.example/token",
            "https://idp%c3%a9.example/token",
            "https://idp%25.example/token",
            "https://idp%2540.example/token",
            "https://%25/token",
            "https://%80/token",
            "https://\u{4f8b}\u{5b50}.example/token",
            // userinfo（含 Go 的“最后一个 @ 才分隔 host”与编码斜杠）
            "https://user:pass@idp.example/token",
            "https://user@idp.example/token",
            "https://idp@example/token",
            "https://user@idp.example@other/token",
            "https://us%2Fer@idp.example/token",
            "https://:@idp.example/token",
            // IPv6（Go 1.26 bracket 规则 / zone 的 %20、%41、%25 细节）
            "https://[::1]/token",
            "https://[::1]:443/token",
            "https://[::1]:/token",
            "https://[::ffff:127.0.0.1]/token",
            "https://[2001:db8::1]/token",
            "https://[fe80::1%25en0]/token",
            "https://[fe80::1%25en0]:443/token",
            "https://[fe80::1%25en%200]/token",
            "https://[fe80::1%25a%41b]/token",
        ] {
            oidc_url_validate(url).unwrap_or_else(|e| panic!("{url}: {e}"));
        }
    }

    /// 官方校验看的是 `URL.Host != ""`；`https://:443/token` 的 Host 是
    /// `":443"` 而不是空串，这正是旧实现误拒的根因。
    #[test]
    fn oidc_url_空主机纯端口保留_host() {
        let (scheme, host) = parse_url_scheme_and_host("https://:443/token").unwrap();
        assert_eq!(scheme, "https");
        assert_eq!(host, b":443".to_vec());
        assert!(parse_url_scheme_and_host("https:token")
            .unwrap()
            .1
            .is_empty());
        assert!(parse_url_scheme_and_host("https://").unwrap().1.is_empty());
    }

    /// 走 `parse_client_toml` → `auth.validate()` 的 `verify` 同一路径：TOML
    /// 把 `\n` 解码进 URL 后必须拒绝；`https://:443/token` 必须接受。
    #[test]
    fn oidc_url_verify_路径端到端() {
        let run = |url_toml_literal: &str| {
            let text = format!(
                "serverAddr = \"127.0.0.1\"\n[auth]\nmethod = \"oidc\"\n[auth.oidc]\n\
                 clientID = \"cid\"\ntokenEndpointURL = {url_toml_literal}\n"
            );
            let cfg = crate::config::parse_client_toml(&text)
                .unwrap_or_else(|e| panic!("{url_toml_literal}: {e:#}"));
            cfg.auth.validate().map_err(|e| format!("{e:#}"))
        };
        let e = run("\"https://idp.example/token\\nX-Bad: 1\"")
            .expect_err("TOML 解码出的换行必须被 URL 校验拒绝");
        assert!(e.contains(ABSOLUTE), "{e}");
        run("\"https://ho st/token\"").expect_err("authority 空格必须拒绝");
        run("\"https://idp.example/token%zz\"").expect_err("坏百分号转义必须拒绝");
        run("\"https://:443/token\"").expect("Go 的 Host 非空，官方接受");
    }
}
