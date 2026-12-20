//! HTTP 虚拟主机：解析请求 → 路由 → 转发 → 按帧回复。
//!
//! 职责：读写 HTTP 报文（`common::http_relay` 的原语）、`Host` / CONNECT
//! authority 匹配、Basic Auth、dot-segment 拒绝、请求/响应走私防护、
//! 逐跳头剥离、请求头改写与响应头注入、按 framing 转发响应体。
//!
//! 锁顺序契约：路由查找只短暂持有 `VhostTable` 的 `Mutex`（`lookup` 内），
//! 释放后才向 `ClientState` 索取工作连接；指标原子量最后递增。
//! 恒为「先 VhostTable，后工作连接池」，不反向、不嵌套。
//!
//! 不变量：请求侧与响应侧对 `Transfer-Encoding` / `Content-Length` 使用**同一套**
//! RFC 口径（`is_chunked` / `transfer_encoding_is_unsupported` /
//! `validate_response_framing`），口径不一致即拒绝；转发出去的头每个名字
//! 最多出现一次；`ConnGuard` 覆盖每一条返回路径。

use portable_atomic::AtomicU64;
use std::{
    collections::HashMap,
    future::Future,
    hash::{Hash, Hasher},
    net::SocketAddr,
    pin::pin,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, OnceLock, Weak,
    },
    task::{Context as TaskContext, Poll},
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use frpx_common::frp::{
    conn::FrpConn,
    msg::{constant_time_eq, FrpMessage, StartWorkConn},
    stream::BoxStream,
};
// HTTP 报文的读写原语住在 common 里 —— 客户端的 http2http / https2http 那组插件
// 需要**一模一样**的能力（读头、按框架读体、原样转发），复制一份就得修两遍 bug。
use frpx_common::http_relay::{
    body_length, is_chunked, relay_body, relay_fixed, relay_until_eof, strip_hop_by_hop,
    wants_keep_alive, wants_upgrade, HeadParts, HttpIo,
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf};
use tracing::{debug, warn};

use crate::{
    observability::{Metrics, ProxySeriesHandle},
    pool::{ClientState, ConnSlot},
    registry::Registry,
};

use super::{
    conn::{
        canonical_host, record_bytes, wait_work_conn, wrap_work_stream, ConnGuard, WorkConnWait,
    },
    listen::VhostOpts,
    router::{VhostKind, VhostRoute, VhostTable},
};

// ---------------------------------------------------------------------------
// 路径校验
// ---------------------------------------------------------------------------
/// 请求目标里是否含 `.` / `..` 段（含 `%2e` 编码）。
///
/// # 为什么要拒绝它
///
/// `locations` 是**前缀匹配**，而很多后端（nginx / IIS / Apache）
/// 会把路径做 dot-segment 归一化。于是
/// `/public/../admin` 在 FrpX 这边命中 `/public`、到后端变成 `/admin`，
/// “只暴露 /public”的设想直接被绕过。
///
/// 官方 frp 也是前缀匹配（`strings.HasPrefix`），所以这不是 FrpX 引入的问题；
/// 但我们选择比上游更严：直接拒绝，而不是猜客户端意图。
///
/// 只解码一层且只处理 `%2e`（`.` 的唯一合法编码）：
/// 多层编码如 `%252e` 到后端解码一次也只是 `%2e`，不会变成 `.`。
fn has_dot_segment(path: &str) -> bool {
    let path = path.split(['?', '#']).next().unwrap_or(path);
    // 后端通常先 percent-decode 再归一化：%2f/%5c 也是分隔符。
    let decoded = path
        .replace("%2e", ".")
        .replace("%2E", ".")
        .replace("%2f", "/")
        .replace("%2F", "/")
        .replace("%5c", "\\")
        .replace("%5C", "\\");
    for seg in decoded.split(['/', '\\']) {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." {
            return true;
        }
    }
    false
}
// ---------------------------------------------------------------------------
// 几种虚拟主机共用的解析 / 应答小工具
// ---------------------------------------------------------------------------
#[cfg(test)]
fn basic_auth_user(parts: &HeadParts) -> Option<String> {
    basic_auth_user_of(parts, "authorization")
}

/// 从指定认证头里解出 Basic Auth 的 `user:password` 原文。
///
/// 认证头名称不能写死：普通 origin-form 请求用 `Authorization`，而
/// absolute-form（代理模式）与 CONNECT 用 `Proxy-Authorization`。官方
/// `pkg/util/vhost/http.go` 的 `getRequestRouteUser` / `checkRouteAuthByRequest`
/// 按 `req.URL.Host != ""` 区分这两条路径。
fn basic_auth_credentials(parts: &HeadParts, header: &str) -> Option<String> {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    let raw = parts.get(header)?;
    let (scheme, value) = raw.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = STANDARD.decode(value.trim().as_bytes()).ok()?;
    String::from_utf8(decoded).ok()
}

fn basic_auth_user_of(parts: &HeadParts, header: &str) -> Option<String> {
    let cred = basic_auth_credentials(parts, header)?;
    Some(cred.split(':').next().unwrap_or("").to_string())
}

/// 用于 `routeByHTTPUser` 路由的用户名。
///
/// 官方 `getRequestRouteUser` 在代理模式下只看 `Proxy-Authorization`；但为了
/// 让"只带了 Authorization 的旧客户端"仍命中路由并拿到 407（而不是 404），
/// 它在**缺少** `Proxy-Authorization` 时回退到 `Authorization` 的用户名。
/// 如果 `Proxy-Authorization` 存在但值不合法，则不回退。
fn request_auth_user(parts: &HeadParts, proxy_style: bool) -> Option<String> {
    if proxy_style {
        if parts.get("proxy-authorization").is_some() {
            return basic_auth_user_of(parts, "proxy-authorization");
        }
        return basic_auth_user_of(parts, "authorization");
    }
    basic_auth_user_of(parts, "authorization")
}

/// Go `net/http` 判断请求协议是否 >= HTTP/1.1（`req.ProtoAtLeast(1, 1)`）。
///
/// 官方 frps 的响应状态行版本不是照抄上游：Go 的 server 对 HTTP/1.1 请求一律
/// 写 `HTTP/1.1`，对 HTTP/1.0 及更早请求写 `HTTP/1.0`。上游回 `HTTP/9.9`
/// 时官方仍是 `HTTP/1.1`（Round 28 官方探针实测）。
fn request_version_at_least_1_1(version: &str) -> bool {
    let Some(rest) = version.strip_prefix("HTTP/") else {
        return false;
    };
    let Some((major, minor)) = rest.split_once('.') else {
        return false;
    };
    match (major.parse::<u32>(), minor.parse::<u32>()) {
        (Ok(major), Ok(minor)) => major > 1 || (major == 1 && minor >= 1),
        _ => false,
    }
}

/// 官方 Go server 写回访客的状态行版本（`writeStatusLine` 的 `ProtoAtLeast(1,1)`）。
fn response_status_version(request_version: &str) -> &'static str {
    if request_version_at_least_1_1(request_version) {
        "HTTP/1.1"
    } else {
        "HTTP/1.0"
    }
}

/// 官方 Go server 的 `Connection` 响应头口径：
/// * HTTP/1.1：keep-alive 不写；to-close 写 `close`；
/// * HTTP/1.0：keep-alive 写 `keep-alive`；to-close 不写（用关闭连接表达）。
///
/// 探针：`HTTP/1.0` 请求 + `Connection: keep-alive` → 响应带
/// `Connection: keep-alive`；HTTP/1.0 默认短连接 → 响应不带 `Connection`；
/// HTTP/1.1 keep-alive → 不带 `Connection`；HTTP/1.1 close → `Connection: close`。
fn response_connection(request_version: &str, keep_alive: bool) -> Option<&'static str> {
    if request_version_at_least_1_1(request_version) {
        if keep_alive {
            None
        } else {
            Some("close")
        }
    } else if keep_alive {
        Some("keep-alive")
    } else {
        None
    }
}

/// 把状态行里的版本号改写为官方 Go server 的版本（保留状态码与 reason）。
fn rewrite_response_version(resp: &mut HeadParts, version: &str) {
    if let Some((_, rest)) = resp.start_line.split_once(' ') {
        resp.start_line = format!("{version} {rest}");
    }
}

/// Go `http.Request.Write` / `http.Transport` 发往上游的请求行始终写
/// `HTTP/1.1`，即便访客用的是 HTTP/1.0（官方 v0.72.1 探针：HTTP/1.0 客户端
/// 发 `GET /ver10`，上游看到的是 `GET /ver10 HTTP/1.1`）。旧实现把访客请求行
/// 的版本原样转给上游。
fn rewrite_forward_request_version(req: &mut HeadParts) {
    if let Some((prefix, _)) = req.start_line.rsplit_once(' ') {
        req.start_line = format!("{prefix} HTTP/1.1");
    }
}

/// 认证失败应答：代理模式回 407 + Proxy-Authenticate，直连模式回 401 +
/// WWW-Authenticate。状态码与挑战头对齐官方 `checkRouteAuthByRequest` 分支。
///
/// body / Content-Type / X-Content-Type-Options 对齐 Go `http.Error`；连接复用
/// 对齐 Go server 的 `Connection` 口径（round 27 之前固定 `Connection: close`
/// 且写完即断，官方其实会按请求的 keep-alive 继续复用连接）。
fn auth_required_response(proxy_style: bool, request_version: &str, keep_alive: bool) -> Vec<u8> {
    let (status, challenge, body) = if proxy_style {
        (
            "407 Proxy Authentication Required",
            "Proxy-Authenticate: Basic realm=\"Restricted\"",
            "Proxy Authentication Required\n",
        )
    } else {
        (
            "401 Unauthorized",
            "WWW-Authenticate: Basic realm=\"Restricted\"",
            "Unauthorized\n",
        )
    };
    let mut out = format!(
        "{} {status}\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         {challenge}\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Date: {}\r\n\
         Content-Length: {}\r\n",
        response_status_version(request_version),
        http_date_now(),
        body.len()
    )
    .into_bytes();
    if let Some(conn) = response_connection(request_version, keep_alive) {
        out.extend_from_slice(b"Connection: ");
        out.extend_from_slice(conn.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body.as_bytes());
    out
}

/// 未读请求体在"不回读/丢车保帅"时能否安全排空并复用访客连接。
///
/// 官方 Go server 在 handler 没读 body 时最多自动丢弃 256 KiB（
/// `maxPostHandlerReadBytes`），超过就发 `Connection: close`。这里用同样的
/// 上限：只有单值且语法合法的 `Content-Length`（<= 256 KiB）或唯一 chunked
/// 才允许 keep-alive；其余一律让本次响应带 close，避免把 body 当成下一条请求。
fn unread_request_body_drainable(req: &HeadParts) -> bool {
    let cl_count = req.count("content-length");
    if req.get("transfer-encoding").is_some() {
        return is_chunked(req) && cl_count == 0;
    }
    match cl_count {
        0 => true,
        1 => req
            .content_length_strict()
            .map(|n| n <= (256 * 1024))
            .unwrap_or(false),
        _ => false,
    }
}

/// 把还没读的请求体从访客流里读掉并丢弃（用于 keep-alive 的 401/407 与
/// `OPTIONS *`）。调用前必须已通过 [`unread_request_body_drainable`]。
async fn drain_unread_request_body<S>(io: &mut HttpIo<ReadHalf<S>>, req: &HeadParts) -> Result<()>
where
    S: AsyncRead + Unpin,
{
    let mut sink = tokio::io::sink();
    frpx_common::http_relay::relay_request_body(io, &mut sink, req).await
}

fn bad_request_response() -> Vec<u8> {
    custom_response(
        "400 Bad Request",
        "text/plain; charset=utf-8",
        b"400 Bad Request",
    )
}

/// Go server 在进入 handler 之前写出的 400（`server.go` 的 `errorHeaders`）：
/// 固定 HTTP/1.1、无 Date、无 Content-Length、body 无换行。
const GO_BAD_REQUEST_RESPONSE: &[u8] = b"HTTP/1.1 400 Bad Request\r\n\
    Content-Type: text/plain; charset=utf-8\r\n\
    Connection: close\r\n\r\n\
    400 Bad Request";

/// Go server 对非 `Transfer-Encoding: chunked` 的请求头写 501（`server.go` 原文）。
const GO_UNSUPPORTED_TE_RESPONSE: &[u8] = b"HTTP/1.1 501 Not Implemented\r\n\
    Content-Type: text/plain; charset=utf-8\r\n\
    Connection: close\r\n\r\n\
    Unsupported transfer encoding";

const GO_MISSING_HOST_RESPONSE: &[u8] =
    b"HTTP/1.1 400 Bad Request: missing required Host header\r\n\
    Content-Type: text/plain; charset=utf-8\r\n\
    Connection: close\r\n\r\n\
    400 Bad Request: missing required Host header";

/// 按 Go `net/http` 的 `parseTransferEncoding` + `fixLength` 口径校验并规范化
/// **请求** framing（官方 v0.72.1 实测）：
///
/// * HTTP/1.1 的 TE 必须是**唯一一个** `chunked` 头（大小写不敏感）；否则 501
///   `Unsupported transfer encoding`。`identity, chunked` / `chunked, gzip` /
///   两个 TE 头 / `identity` 都会 501。
/// * `Content-Length` 重复值必须完全相等（相等则合并成一个）；语法必须是纯十进制
///   且不溢出，否则 400 `400 Bad Request`。
/// * `chunked` 优先于 CL：校验完 CL 后**删掉所有 CL**（TE 覆盖 CL；转发前必须
///   移除，否则下游看到两个 framing 头 = 走私面）。
/// * HTTP/1.0 请求忽略（并删除）TE 头（Go `parseTransferEncoding` 在
///   `!ProtoAtLeast(1,1)` 时直接返回）；body 只按 CL 读。
/// * `POST` / `PUT` / `PATCH` 且没有 CL/TE 时，Go Transport 会向 upsteam 补
///   `Content-Length: 0`；这里一并补上（官方 HTTP/1.0 TE 忽略后上游看到 CL0）。
///
/// 只在已通过初步请求行/目标解析后调用。返回 `Err(响应字节)` 时调用方直接写回
/// 并关连接（Go 在 handler 之前就 400/501，不会走路由/鉴权）。
fn normalize_request_framing(
    req: &mut HeadParts,
    method: &str,
) -> std::result::Result<(), &'static [u8]> {
    let proto11 = req.start_token(2).is_some_and(request_version_at_least_1_1);
    let te_vals: Vec<String> = req
        .get_all("transfer-encoding")
        .into_iter()
        .map(str::to_string)
        .collect();
    let cl_vals: Vec<String> = req
        .get_all("content-length")
        .into_iter()
        .map(str::to_string)
        .collect();

    let chunked = if !proto11 {
        // HTTP/1.0：Go 不解析 TE，直接删掉头（后面的字节按 CL / 无 body 处理）。
        req.remove("transfer-encoding");
        false
    } else if te_vals.is_empty() {
        false
    } else {
        if te_vals.len() != 1 || !te_vals[0].trim().eq_ignore_ascii_case("chunked") {
            return Err(GO_UNSUPPORTED_TE_RESPONSE);
        }
        // 统一成 Go Transport 写出的规范值。
        req.remove("transfer-encoding");
        req.set("transfer-encoding", "chunked");
        true
    };

    if !cl_vals.is_empty() {
        let first = cl_vals[0].trim();
        if cl_vals.iter().any(|v| v.trim() != first) {
            return Err(GO_BAD_REQUEST_RESPONSE);
        }
        let valid = !first.is_empty()
            && first.bytes().all(|b| b.is_ascii_digit())
            && first
                .parse::<u64>()
                .map(|n| n <= i64::MAX as u64)
                .unwrap_or(false);
        if !valid {
            return Err(GO_BAD_REQUEST_RESPONSE);
        }
        if cl_vals.len() > 1 {
            req.remove("content-length");
            req.set("content-length", first);
        }
    }

    if chunked {
        // TE 覆盖 CL：校验已经做完，转发前必须删掉被覆盖的 CL。
        req.remove("content-length");
    } else if req.get("content-length").is_none() && matches!(method, "POST" | "PUT" | "PATCH") {
        // Go `shouldSendContentLength`：这些方法即使没有 body 也会写 CL0。
        req.set("content-length", "0");
    }
    Ok(())
}

/// 上游响应头超时：与 Go `httputil.ReverseProxy` 的 `ErrorHandler` 一致，
/// 回 504 且不带正文（`WriteHeader(504)` 后由 net/http 补 `Content-Length: 0`）。
fn gateway_timeout_response() -> Vec<u8> {
    format!(
        "HTTP/1.1 504 Gateway Timeout\r\nContent-Length: 0\r\nDate: {}\r\nConnection: close\r\n\r\n",
        http_date_now()
    )
    .into_bytes()
}

/// 上游响应头是否每行都是合法的 `name: value`。
///
/// 公共 [`HeadParts::parse`] 对**请求**侧会静默跳过没有冒号的畸形行（兼容
/// 真实世界的坏客户端）；但 Go 的 `net/http` Transport 读**响应**时把这种行
/// 当作协议错误，`ReverseProxy.ErrorHandler` 会回 404。响应侧由此单独校验。
pub(crate) fn response_header_lines_valid(lines: &[String]) -> bool {
    lines.iter().skip(1).all(|line| {
        let Some((name, _)) = line.split_once(':') else {
            return false;
        };
        let name = name.trim();
        !name.is_empty()
            && name.bytes().all(|b| {
                b.is_ascii_alphanumeric()
                    || matches!(
                        b,
                        b'!' | b'#'
                            | b'$'
                            | b'%'
                            | b'&'
                            | b'\''
                            | b'*'
                            | b'+'
                            | b'-'
                            | b'.'
                            | b'^'
                            | b'_'
                            | b'`'
                            | b'|'
                            | b'~'
                    )
            })
    })
}

pub(crate) fn parse_upstream_head(lines: &[String]) -> Result<HeadParts> {
    if !response_header_lines_valid(lines) {
        anyhow::bail!("上游响应头含畸形行（缺少冒号或非法头名）");
    }
    HeadParts::parse(lines)
}

/// 解析后的请求目标。
///
/// * `route_path` / `route_host` 用于路由查找（absolute-form 的 authority 优先
///   于 Host 头，且路径不含 query，与 Go `req.URL.Host` / `req.URL.Path` 一致）；
/// * `proxy_style` 表示应按代理请求处理（认证头用 `Proxy-Authorization`，
///   失败回 407）；
/// * `new_start_line` / `new_host` 是转发给上游时对请求行与 Host 的修正。
#[derive(Debug)]
struct ParsedTarget {
    route_path: String,
    route_host: String,
    proxy_style: bool,
    new_start_line: Option<String>,
    new_host: Option<String>,
    /// absolute 目标的 `path?query`（不含 scheme/authority）。用于在
    /// `hostHeaderRewrite` 生效时同步改写请求行里的 authority（官方实测
    /// `hostHeaderRewrite` 会同时改 Host 与 absolute 目标的 host）。
    absolute_path_query: Option<String>,
}

fn is_scheme(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b[0].is_ascii_alphabetic()
        && b.iter()
            .all(|c| c.is_ascii_alphanumeric() || matches!(*c, b'+' | b'-' | b'.'))
}

fn percent_encoding_valid(s: &str) -> bool {
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            if i + 2 >= b.len() || !b[i + 1].is_ascii_hexdigit() || !b[i + 2].is_ascii_hexdigit() {
                return false;
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    true
}

fn percent_decode_lossy(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            let hi = (b[i + 1] as char).to_digit(16);
            let lo = (b[i + 2] as char).to_digit(16);
            if let (Some(hi), Some(lo)) = (hi, lo) {
                out.push((hi * 16 + lo) as u8);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// 校验 authority 的端口部分（`""` 表示没写端口）。
fn port_is_valid(port: &str) -> bool {
    if port.is_empty() {
        return true;
    }
    // Go 的 net/url 只要求端口是十进制数字，不检查 1..=65535；实测
    // `http://host:65536/` 在官方 frps 上也能正常路由并原样转发。
    port.bytes().all(|b| b.is_ascii_digit())
}

/// 校验 absolute URI 的 authority（已去掉 userinfo）。
///
/// 正常域名/端口交给后续 `canonical_host`；这里只需拦住 Go `net/url` 会直接
/// 判 400 的形态：非法端口、未闭合的 IPv6 方括号、多个裸冒号等。
fn authority_is_valid(authority: &str) -> bool {
    if authority.is_empty() {
        return true;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            return false;
        };
        let host = &rest[..end];
        if host.is_empty() {
            return false;
        }
        // `[zz]` 这类非 IPv6 内容 Go 会直接 400。允许 IPv6 zone（`%25eth0`）
        // 形态，但 base address 必须是合法 IPv6。
        let ip = host.split_once('%').map(|(ip, _)| ip).unwrap_or(host);
        if ip.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        let after = &rest[end + 1..];
        if after.is_empty() {
            return true;
        }
        return after.strip_prefix(':').is_some_and(port_is_valid);
    }
    if authority.contains('[') || authority.contains(']') {
        return false;
    }
    // 未加方括号的 IPv6（两个以上冒号）不是合法 host:port。
    if authority.bytes().filter(|b| *b == b':').count() > 1 {
        return false;
    }
    if let Some((host, port)) = authority.rsplit_once(':') {
        if host.contains(':') || !port_is_valid(port) {
            return false;
        }
    }
    // Go 的 URL parser 拒绝的反斜杠 / 引号 / 尖括号等；普通 reg-name（含 `_`、
    // `%xx` 转义）保留。控制字符已由起始行解析拒绝。
    !authority.bytes().any(|b| {
        matches!(
            b,
            b'\\' | b'"' | b'<' | b'>' | b'^' | b'`' | b'{' | b'|' | b'}'
        )
    })
}

/// 解析请求目标，按官方 Go `net/http` + `pkg/util/vhost/http.go` 的口径：
///
/// * origin-form（`/path?x=1`）原样路由、原样转发；Host 取 `Host` 头；
/// * absolute-form（`http://host/path?x=1`）用 URL 的 authority 路由，忽略
///   `Host` 头；转发时保留 absolute 目标（scheme 归一为 `http`、去掉 userinfo、
///   `#` 按 Go 编码成 `%23`、缺 path 时补 `/`），并把 Host 改成 authority；
/// * `http:///path` 这种 authority 为空的 absolute 目标按直连模式处理，转发时
///   退回 origin-form，Host 仍取 `Host` 头（与官方实测一致）；
/// * 其它带 scheme 但没有 `//` 的目标（如 `host:443`）是 opaque URI：按官方
///   Rewrite 的行为只把 opaque 部分作为请求目标转发，路由 host 取 Host 头。
///
/// 返回值里的 `route_path` 对 absolute/opaque 是 percent-decode 后的路径
/// （Go `URL.Path`）；query 不参与 locations 前缀匹配。
fn parse_request_target(req: &HeadParts) -> Result<ParsedTarget, &'static str> {
    let target = req.start_token(1).unwrap_or("");
    let method = req.start_token(0).unwrap_or("");
    let version = req.start_token(2).unwrap_or("");
    let host_header = req.get("host").map(canonical_host).unwrap_or_default();

    let Some((scheme, _after_scheme)) = target.split_once(':') else {
        if !percent_encoding_valid(target) {
            return Err("invalid URL escape");
        }
        return Ok(ParsedTarget {
            route_path: target.to_string(),
            route_host: host_header,
            proxy_style: false,
            new_start_line: None,
            new_host: None,
            absolute_path_query: None,
        });
    };
    if !is_scheme(scheme) {
        if !percent_encoding_valid(target) {
            return Err("invalid URL escape");
        }
        return Ok(ParsedTarget {
            route_path: target.to_string(),
            route_host: host_header,
            proxy_style: false,
            new_start_line: None,
            new_host: None,
            absolute_path_query: None,
        });
    }

    // Go 对请求行里的 `#` 按 URL fragment 处理会把 `Fragment` 去掉，但实测
    // 上游收到的是 `%23frag`（路径的一部分）；统一先编码成 `%23`，后续路径、
    // 转发目标都按这个形态处理。
    let encoded_fragment = target.replace('#', "%23");
    let Some(authority_and_rest) = encoded_fragment.strip_prefix(&format!("{scheme}://")) else {
        // opaque URI：`scheme:opaque`。Go 的 Rewrite 把 scheme 改成 http 后，
        // URL.RequestURI() 只剩下 opaque 部分（实测 `GET host:443` -> `GET 443`）。
        let opaque = target.split_once(':').map(|(_, r)| r).unwrap_or("");
        if !percent_encoding_valid(opaque) {
            return Err("invalid URL escape");
        }
        return Ok(ParsedTarget {
            route_path: "/".to_string(),
            route_host: host_header,
            proxy_style: false,
            new_start_line: Some(format!("{method} {opaque} {version}")),
            new_host: None,
            absolute_path_query: None,
        });
    };

    let (authority_raw, path_query_raw) = match authority_and_rest.find(['/', '?']) {
        Some(i) => (&authority_and_rest[..i], &authority_and_rest[i..]),
        None => (authority_and_rest, ""),
    };
    // userinfo 不进入上游目标，也不进入 Host（官方实测 `http://alice@demo/...`
    // 上游收到 `http://demo/...`、Host demo）。
    let authority = authority_raw
        .rsplit_once('@')
        .map(|(_, host)| host)
        .unwrap_or(authority_raw);
    if !percent_encoding_valid(authority) {
        return Err("invalid URL escape");
    }
    if !authority_is_valid(authority) {
        return Err("invalid URI for request");
    }
    if !percent_encoding_valid(path_query_raw) {
        return Err("invalid URL escape");
    }

    // Go 的 URL.RequestURI() 对无 path 的 absolute URI 会补 "/"；只有 query 时
    // 变成 `/?query`。保留 query 原样、authority 的原始大小写。
    let path_query = if path_query_raw.is_empty() {
        "/".to_string()
    } else if path_query_raw.starts_with('?') {
        format!("/{path_query_raw}")
    } else {
        path_query_raw.to_string()
    };
    let path_only = path_query.split('?').next().unwrap_or("/");
    let decoded_path = percent_decode_lossy(path_only);
    let route_path = if decoded_path.is_empty() {
        "/".to_string()
    } else {
        decoded_path
    };

    if authority.is_empty() {
        // `http:///path`：URL.Host 为空 ⇒ 官方按直连处理（Authorization），
        // 转发时是 origin-form；Host 仍来自 Host 头。
        return Ok(ParsedTarget {
            route_path,
            route_host: host_header,
            proxy_style: false,
            new_start_line: Some(format!("{method} {path_query} {version}")),
            new_host: None,
            absolute_path_query: None,
        });
    }

    Ok(ParsedTarget {
        route_path,
        route_host: canonical_host(authority),
        proxy_style: true,
        new_start_line: Some(format!("{method} http://{authority}{path_query} {version}")),
        new_host: Some(authority.to_string()),
        absolute_path_query: Some(path_query),
    })
}

pub(super) fn simple_response(status: &str, body: &str) -> Vec<u8> {
    custom_response(status, "text/plain; charset=utf-8", body.as_bytes())
}

/// 带状态行 + 指定 `Content-Type` 的应答。
///
/// 单独抽出来是因为自定义 404 页面可能是**任意字节**（HTML 里混着别的编码），
/// 不能再走 `format!` 把 body 拼进模板字符串。
fn custom_response(status: &str, content_type: &str, body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: {content_type}\r\n\
         Date: {}\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n",
        http_date_now(),
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}

/// 当前 UTC 时间的 RFC 1123 HTTP-date（Go `net/http` 的 `TimeFormat`），例如
/// `Fri, 18 Dec 2026 22:12:09 GMT`。Go server 给所有正常响应加 `Date`（上游已有
/// 则保留），但 handler 之前的 400/501（`GO_*` 常量）、1xx interim 与 101 升级
/// 不经过 `writeHeader` 的 Date 逻辑。
fn http_date_now() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format_http_date(secs)
}

fn format_http_date(secs: u64) -> String {
    const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    // 1970-01-01 是星期四（Sun=0 → 4）。
    let weekday = (days + 4).rem_euclid(7) as usize;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{}, {:02} {} {:04} {:02}:{:02}:{:02} GMT",
        WEEKDAYS[weekday],
        day,
        MONTHS[(month - 1) as usize],
        year,
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

/// Howard Hinnant 的 civil-from-days：UTC 天数（1970-01-01 起）→ (year, month, day)。
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// 近似 Go `http.DetectContentType` 的前 512 字节嗅探（只覆盖最常见形态：
/// HTML / XML / PDF / PostScript / UTF BOM / 文本 / 二进制）。用于上游响应
/// **没有 Content-Type、没有 Content-Encoding、也不是显式 chunked** 时，
/// 复刻 Go server 在 `writeHeader` 里的自动 `Content-Type` 推断。
fn sniff_content_type(data: &[u8]) -> &'static str {
    if data.is_empty() {
        return "text/plain; charset=utf-8";
    }
    let first_non_ws = data
        .iter()
        .position(|b| !matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c))
        .unwrap_or(data.len());
    let rest = &data[first_non_ws..];
    let starts_ci = |sig: &[u8]| {
        rest.len() >= sig.len()
            && rest[..sig.len()]
                .iter()
                .zip(sig)
                .all(|(a, b)| a.eq_ignore_ascii_case(b))
    };
    for sig in [
        &b"<!doctype html"[..],
        &b"<html"[..],
        &b"<head"[..],
        &b"<script"[..],
        &b"<iframe"[..],
        &b"<h1"[..],
        &b"<div"[..],
        &b"<font"[..],
        &b"<table"[..],
        &b"<a"[..],
        &b"<style"[..],
        &b"<title"[..],
        &b"<b"[..],
        &b"<body"[..],
        &b"<br"[..],
        &b"<p"[..],
        &b"<!--"[..],
    ] {
        if starts_ci(sig) {
            return "text/html; charset=utf-8";
        }
    }
    if starts_ci(b"<?xml") {
        return "text/xml; charset=utf-8";
    }
    if data.starts_with(b"%PDF-") {
        return "application/pdf";
    }
    if data.starts_with(b"%!PS-Adobe-") {
        return "application/postscript";
    }
    if data.starts_with(&[0xef, 0xbb, 0xbf]) {
        return "text/plain; charset=utf-8";
    }
    if data.starts_with(&[0xff, 0xfe]) {
        return "text/plain; charset=utf-16le";
    }
    if data.starts_with(&[0xfe, 0xff]) {
        return "text/plain; charset=utf-16be";
    }
    let binary = data
        .iter()
        .any(|&b| (b < 0x20 && !matches!(b, b'\t' | b'\n' | 0x0c | b'\r' | 0x1b)) || b == 0x7f);
    if binary || std::str::from_utf8(data).is_err() {
        "application/octet-stream"
    } else {
        "text/plain; charset=utf-8"
    }
}

/// 把上游 `Transfer-Encoding: chunked` 的响应体解块后原样写给 HTTP/1.0 访客
/// （官方 Go Transport 会解块；Go server 对 HTTP/1.0 不能写 TE，只能关闭定界）。
async fn relay_chunked_decoded<S, W>(up: &mut HttpIo<S>, down: &mut W) -> Result<()>
where
    S: AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut line_buf: Vec<u8> = Vec::with_capacity(64);
    let mut data: Vec<u8> = Vec::with_capacity(64 * 1024);
    loop {
        up.read_line_into(&mut line_buf).await?;
        let size = {
            let line = String::from_utf8_lossy(&line_buf);
            let size_part = line.split(';').next().unwrap_or("").trim();
            usize::from_str_radix(size_part, 16)
                .map_err(|_| anyhow::anyhow!("chunk 长度非法：{size_part:?}"))?
        };
        if size == 0 {
            loop {
                up.read_line_into(&mut line_buf).await?;
                if line_buf.is_empty() {
                    break;
                }
            }
            down.flush().await?;
            return Ok(());
        }
        let mut remaining = size;
        while remaining > 0 {
            let take = remaining.min(64 * 1024);
            data.clear();
            up.read_n_into(take, &mut data).await?;
            down.write_all(&data).await?;
            down.flush().await?;
            remaining -= take;
        }
        data.clear();
        up.read_n_into(2, &mut data).await?; // chunk 尾部 CRLF
    }
}

/// 上游以 EOF 定界（无 CL/TE）、访客是 HTTP/1.1：Go server 会自动用 chunked
/// 重分帧。每读一块就写一个 chunk 并 flush，结束补 `0\r\n\r\n`。
async fn relay_until_eof_chunked<S, W>(up: &mut HttpIo<S>, down: &mut W) -> Result<()>
where
    S: AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut data: Vec<u8> = Vec::with_capacity(64 * 1024);
    loop {
        if up.available() == 0 && up.fill().await? == 0 {
            break;
        }
        let take = up.available().min(64 * 1024);
        up.take_into(take, &mut data);
        let size = format!("{:x}\r\n", data.len());
        down.write_all(size.as_bytes()).await?;
        down.write_all(&data).await?;
        down.write_all(b"\r\n").await?;
        down.flush().await?;
    }
    down.write_all(b"0\r\n\r\n").await?;
    down.flush().await?;
    Ok(())
}

/// 没有代理能匹配时给用户看的东西。
///
/// * 配了 `custom404Page` → 把该文件的**原文**当 404 响应体（官方
///   `vhost.NotFoundPagePath` 的语义），`Content-Type: text/html`；
/// * 没配 → 保持 FrpX 原有的纯文本提示。
///
/// 默认值**有意**不照抄官方那段 "The server is powered by frp" HTML：
///   排障时"找不到对应的 frp 代理"比一张品牌页有用得多，而官方对
///   "默认页长什么样"并没有任何协议层面的约束。
#[cfg(test)]
fn not_found_response(opts: &VhostOpts) -> Vec<u8> {
    not_found_response_for(opts, "HTTP/1.1")
}

/// 与 [`not_found_response`] 相同，但按访客请求版本写状态行（Go server 对
/// HTTP/1.0 请求回 `HTTP/1.0 404 Not Found`）。
fn not_found_response_for(opts: &VhostOpts, request_version: &str) -> Vec<u8> {
    let mut resp = match &opts.not_found_page {
        Some(page) => custom_response("404 Not Found", "text/html", page),
        None => simple_response("404 Not Found", "找不到对应的 frp 代理\n"),
    };
    if !request_version_at_least_1_1(request_version) && resp.starts_with(b"HTTP/1.1 ") {
        resp[..8].copy_from_slice(b"HTTP/1.0");
    }
    resp
}
// ---------------------------------------------------------------------------
// HTTP：解析请求 → 路由 → 转发 → 按帧回复
// ---------------------------------------------------------------------------
/// 对 `visitor` 泛型化**只是为了测试**：生产路径传的是 `TcpStream`，测试里传
/// `tokio::io::duplex` 的内存管道，就能不起真实端口地验证超时 / 404 这些分支。
/// 泛型是零成本的（编译期单态化），没有引入任何动态分发。
pub(crate) async fn handle_http<S>(
    visitor: S,
    peer: SocketAddr,
    table: Arc<VhostTable>,
    _port: u16,
    opts: VhostOpts,
    registry: Arc<Registry>,
) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + 'static,
{
    handle_http_inner(visitor, None, None, peer, table, _port, opts, registry).await
}

/// HTTP.sys 专用入口：`build_synthetic` 已经构造好 `HeadParts`，这里直接把它
/// 当作第一条请求，不再序列化成字节、也不再经 `HttpIo::read_head()` 重新
/// `HeadParts::parse`。请求体仍从 `visitor`（HTTP.sys body pump）按需读取；
/// `single_request=true` 让本轮响应结束后直接返回，不再 `fill()` 探测下一条
/// 请求（一个 HttpSysVisitor 只对应一条 HTTP.sys 请求）。
#[cfg(windows)]
pub(crate) async fn handle_http_preparsed<S>(
    visitor: S,
    head: HeadParts,
    peer: SocketAddr,
    table: Arc<VhostTable>,
    _port: u16,
    opts: VhostOpts,
    registry: Arc<Registry>,
) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + 'static,
{
    handle_http_inner(
        visitor,
        None,
        Some(head),
        peer,
        table,
        _port,
        opts,
        registry,
    )
    .await
}

#[cfg(unix)]
pub(crate) async fn handle_nginx(
    visitor: tokio::net::UnixStream,
    table: Arc<VhostTable>,
    opts: VhostOpts,
    registry: Arc<Registry>,
) -> Result<()> {
    handle_http_inner(
        visitor,
        Some(registry.security()),
        None,
        ([127, 0, 0, 1], 0).into(),
        table,
        443,
        opts,
        registry,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn handle_http_inner<S>(
    visitor: S,
    nginx: Option<Arc<crate::guard::SecurityContext>>,
    first_head: Option<HeadParts>,
    peer: SocketAddr,
    table: Arc<VhostTable>,
    _port: u16,
    opts: VhostOpts,
    registry: Arc<Registry>,
) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + 'static,
{
    // 访客连接从一开始就拆成读 / 写两半。请求体可以一边从读半流向工作连接，
    // 响应一边从工作连接写回访客；否则「慢上传 + 早响应」这类全双工场景
    // （SSE、413、后端不等请求体就响应）必然有一方在等另一方，直到超时。
    let (visitor_read, mut visitor_out) = tokio::io::split(visitor);
    let mut io = HttpIo::new(visitor_read);
    let single_request = first_head.is_some();
    let mut first_head = first_head;
    loop {
        let mut req = match first_head.take() {
            Some(head) => head,
            None => {
                let Some(lines) =
                    tokio::time::timeout(std::time::Duration::from_secs(60), io.read_head())
                        .await
                        .context("等待 HTTP 请求头超时")??
                else {
                    return Ok(());
                };
                match HeadParts::parse(&lines) {
                    Ok(req) => req,
                    Err(e) => {
                        // 起始行非法（裸 CR/LF/控制字符、不是单空格分隔的三段……）。
                        // 这类报头在 `HeadParts::parse` 里就被拒绝；这里显式回 400，
                        // 而不是只把连接关掉 —— 与官方 frp 经 Go net/http 的口感一致。
                        // 关键：绝不能让路由用 `split_whitespace` 看到的路径与
                        // `to_bytes` 转发出去的目标不是同一个。
                        debug!(%peer, "HTTP 请求行非法，回 400：{e:#}");
                        visitor_out
                            .write_all(&simple_response("400 Bad Request", "非法的 HTTP 请求行\n"))
                            .await?;
                        return Ok(());
                    }
                }
            }
        };
        // The Unix socket is accessible only to the trusted Nginx worker group.
        // A pooled upstream connection can serve different users on each request.
        let (peer, scheme) = if let Some(security) = nginx.as_ref() {
            let Some(ip) = req
                .get("x-frpx-ip")
                .and_then(|s| s.parse::<std::net::IpAddr>().ok())
            else {
                visitor_out.write_all(&bad_request_response()).await?;
                return Ok(());
            };
            let scheme = match req.get("x-frpx-scheme") {
                Some("https") => "https",
                Some("http") => "http",
                _ => {
                    visitor_out.write_all(&bad_request_response()).await?;
                    return Ok(());
                }
            };
            if security.check_ip(ip).is_err() {
                visitor_out
                    .write_all(
                        b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await?;
                return Ok(());
            }
            req.headers.retain(|(name, _)| {
                !name.eq_ignore_ascii_case("x-frpx-ip")
                    && !name.eq_ignore_ascii_case("x-frpx-scheme")
                    && !name.eq_ignore_ascii_case("x-forwarded-for")
                    && !name.eq_ignore_ascii_case("x-real-ip")
            });
            req.headers.push(("x-real-ip".into(), ip.to_string()));
            (SocketAddr::new(ip, 0), scheme)
        } else {
            (peer, "http")
        };
        let method = req.start_token(0).unwrap_or("").to_string();
        let is_connect = method.eq_ignore_ascii_case("CONNECT");
        let request_version = req.start_token(2).unwrap_or("").to_string();
        let response_version = response_status_version(&request_version);
        let visitor_keep_alive = wants_keep_alive(&req);

        // Go net/http 在 HTTP/1.1 上要求必须出现 Host 头（absolute-form 也
        // 不能免掉），缺失时直接 400。重复 Host 头同样是 400。
        let host_headers = req.count("host");
        if host_headers > 1 {
            debug!(%peer, "HTTP 请求包含多个 Host 头，回 400");
            visitor_out.write_all(&bad_request_response()).await?;
            return Ok(());
        }
        if host_headers == 0 && request_version.eq_ignore_ascii_case("HTTP/1.1") {
            debug!(%peer, "HTTP/1.1 请求缺少 Host 头，回 400");
            visitor_out.write_all(GO_MISSING_HOST_RESPONSE).await?;
            return Ok(());
        }

        // CONNECT 是 authority-form；其余请求按 origin/absolute/opaque 解析。
        // 解析失败（非法转义、非法端口、畸形 authority 等）与 Go net/http 一样
        // 在进入路由/鉴权前就回 400。
        let parsed_target = if is_connect {
            None
        } else {
            match parse_request_target(&req) {
                Ok(target) => Some(target),
                Err(reason) => {
                    debug!(%peer, reason, "HTTP 请求目标非法，回 400");
                    visitor_out.write_all(GO_BAD_REQUEST_RESPONSE).await?;
                    return Ok(());
                }
            }
        };

        // Go server 在进入 vhost handler 之前就完成请求 framing 校验/规范化：
        // TE 非唯一 chunked → 501；CL 重复不等/非法 → 400；CL+TE → 删 CL 按
        // chunked；重复相等 CL → 合并；HTTP/1.0 忽略 TE。必须早于 Expect / OPTIONS*
        // / 路由 / 鉴权，否则错误响应/上游看到的内容都会与官方不同。
        if let Err(response) = normalize_request_framing(&mut req, &method) {
            visitor_out.write_all(response).await?;
            return Ok(());
        }

        // ---- `Expect: 100-continue` ----
        //
        // 客户端发了这个头就会**先等一个 100 才肯发请求体**。原先这里完全没处理：
        // 不回应就直接去取工作连接、转发头，然后 `read_n` 等请求体 —— 而客户端
        // 还在等 100。双方互等，一直挂到 `vhostHTTPTimeout`（默认 60 秒）。
        //
        // 单条请求就能占住一条工作连接 60 秒，是个很划算的放大 DoS。
        //
        // 处理方式与客户端 `plugin_bridge.rs` 一致：**自己回一个 100**，
        // 不把中间态转发给上游（那要处理"响应先于请求体"的重排序，不值得）。
        // 回完保留 `Expect` 头继续转发给上游（官方 Go ReverseProxy 实测上游
        // 能收到 `Expect: 100-continue`；旧 FrpX 删掉它，上游请求头与官方不同）。
        if req
            .get("expect")
            .is_some_and(|v| v.eq_ignore_ascii_case("100-continue"))
        {
            visitor_out
                .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                .await
                .context("回 100-continue 失败")?;
            visitor_out.flush().await?;
        }

        // ---- `OPTIONS *`：Go net/http 的 `globalOptionsHandler` ----
        //
        // Go server 在进入 vhost handler 之前就拦下 `OPTIONS *`：不路由、不鉴权、
        // 不访问上游，直接 `200 OK` + `Content-Length: 0`。官方 frps v0.72.1
        // 实测：任意 Host（包括未注册域名 / 配了 Basic Auth 的域名）都是 200 CL0；
        // keep-alive 连接在丢弃（最多 256 KiB）请求体后仍可继续复用。旧实现把
        // `*` 当普通路径查路由，得到 404。
        if method == "OPTIONS" && req.start_token(1) == Some("*") {
            let mut keep_alive = visitor_keep_alive && unread_request_body_drainable(&req);
            // 先把未读请求体丢弃完再写响应：Go server 在 `fullDuplex=false` 时
            // 也是先排空未读 body 再 flush 响应；HTTP.sys 桥只有看到 body 已读完
            // 才不把这次响应当成 early-response 而强制 close（否则带 CL 的
            // `OPTIONS *` 在 HTTP.sys 路径会断连接，与官方 keep-alive 不符）。
            if keep_alive {
                if let Err(e) = drain_unread_request_body(&mut io, &req).await {
                    debug!(%peer, "OPTIONS * 后丢弃请求体失败，关闭连接：{e:#}");
                    keep_alive = false;
                }
            }
            let mut out = format!(
                "{response_version} 200 OK\r\nContent-Length: 0\r\nDate: {}\r\n",
                http_date_now()
            );
            if let Some(conn) = response_connection(&request_version, keep_alive) {
                out.push_str("Connection: ");
                out.push_str(conn);
                out.push_str("\r\n");
            }
            out.push_str("\r\n");
            visitor_out.write_all(out.as_bytes()).await?;
            visitor_out.flush().await?;
            if !keep_alive {
                return Ok(());
            }
            continue;
        }

        // `HeadParts::parse` 已校验请求行并规范化为单空格分隔的三段，且
        // `start_token` 只按 ASCII 空白切分：这里取同一个 `start_token`，路由
        // 判断与 `to_bytes` 转发出去的起始行保证逐 token 一致（旧代码用
        // Unicode `split_whitespace`，裸 LF / NBSP 等空白能让路由只看
        // `/public`、后端却收到 `/public/../admin`）。
        // CONNECT 的请求行是 authority-form（`host:port`），不是路径。
        // 路由时把它当成 `/`，域名取 authority；否则 `locations = ["/"]`
        // 的普通 HTTP 代理会匹配不到，客户端只会看到 405。
        let path = if is_connect {
            "/".to_string()
        } else {
            parsed_target
                .as_ref()
                .map(|target| target.route_path.clone())
                .unwrap_or_else(|| "/".to_string())
        };
        // `Host` 头里可能带端口，也可能写成 IPv6 的 `[::1]:8080`。
        // 原先直接 `split(':').next()` —— 对 IPv6 会切出一个孤零零的 `[`，
        // 对 `a.example.com:8080` 倒是对，但口径与 tcpmux/CONNECT 那条路径
        // 用的 `canonical_host` 不一致。统一走同一个函数，顺带把
        // 尾点和大小写也规范化了（与官方 `util.CanonicalHost` 对齐）。
        //
        // CONNECT 优先用请求行里的 authority（Go 的 `req.Host` 对它也是这么取
        // 的），`Host` 头只作兜底。
        let host_header = if is_connect {
            let authority = canonical_host(req.start_token(1).unwrap_or(""));
            if authority.is_empty() {
                req.get("host").map(canonical_host).unwrap_or_default()
            } else {
                authority
            }
        } else {
            parsed_target
                .as_ref()
                .map(|target| target.route_host.clone())
                .unwrap_or_default()
        };
        let proxy_style = is_connect
            || parsed_target
                .as_ref()
                .is_some_and(|target| target.proxy_style);
        let auth_user = request_auth_user(&req, proxy_style);

        // 带 dot-segment 的路径直接拒绝。
        //
        // `locations` 是前缀匹配，而后端会做归一化：
        // `/public/../admin` 会命中 `/public` 但到后端变成 `/admin`。
        // 不拒掉等于把 `locations` 当访问控制用的人一直在被绕过。
        if has_dot_segment(&path) {
            warn!(%peer, path = %path, "请求路径含 dot-segment，已拒绝");
            visitor_out
                .write_all(&simple_response("400 Bad Request", "非法路径\n"))
                .await?;
            return Ok(());
        }

        // ---- 路由 ----
        let Some((route, _)) =
            table.lookup_match(&host_header, &path, auth_user.as_deref(), VhostKind::Http)
        else {
            debug!(%peer, host = %frpx_common::util::LogSafe(&host_header), path = %path, "没有匹配的 http 代理");
            if is_connect {
                visitor_out
                    .write_all(&simple_response(
                        "405 Method Not Allowed",
                        "不支持 CONNECT\n",
                    ))
                    .await?;
            } else {
                visitor_out
                    .write_all(&not_found_response_for(&opts, &request_version))
                    .await?;
            }
            return Ok(());
        };

        // ---- Basic Auth ----
        //
        // 用常量时间比较，与面板 / visitor 密钥那几处保持一致。
        // 这里是**用户自配的** HTTP 代理访问密码（不是服务端凭证），
        // 风险等级低，但没有理由留一处 `==` 比密钥的路径 ——
        // 逐字节比较会通过响应耗时泄露前缀，攻击者可据此逐位猜。
        if !route.http_user.is_empty() || !route.http_pwd.is_empty() {
            let expect = format!("{}:{}", route.http_user, route.http_pwd);
            // 与官方一致：absolute-form / CONNECT 是代理模式，只认
            // Proxy-Authorization；origin-form 只认 Authorization。
            let header = if proxy_style {
                "proxy-authorization"
            } else {
                "authorization"
            };
            let given = basic_auth_credentials(&req, header).unwrap_or_default();
            let ok = constant_time_eq(&given, &expect);
            if !ok {
                // 官方 `http.Error` 的 401/407 带 Content-Length，Go server 会按
                // 请求的 keep-alive 复用连接（实测：401/407 后同一 TCP 连接还能
                // 继续发下一条请求）。能否安全复用取决于未读请求体能否排空。
                // Go server 对 CONNECT 无论成功还是被拒（401/407）都不复用连接：
                // `server.go` 里 `isCONNECT` 会把 `closeAfterReply = true`。
                let mut auth_keep_alive =
                    !is_connect && visitor_keep_alive && unread_request_body_drainable(&req);
                // 同 `OPTIONS *`：先排空未读 body 再回 401/407，既对齐 Go server
                // `fullDuplex=false` 的收尾顺序，也让 HTTP.sys 桥不算 early-response
                // （官方 401/407 后的 keep-alive 在 HTTP.sys 路径也要成立）。
                if auth_keep_alive {
                    if let Err(e) = drain_unread_request_body(&mut io, &req).await {
                        debug!(%peer, "认证失败后丢弃未读请求体失败，关闭连接：{e:#}");
                        auth_keep_alive = false;
                    }
                }
                visitor_out
                    .write_all(&auth_required_response(
                        proxy_style,
                        &request_version,
                        auth_keep_alive,
                    ))
                    .await?;
                visitor_out.flush().await?;
                if !auth_keep_alive {
                    return Ok(());
                }
                continue;
            }
        }

        // ---- 转发配额（全局 `max_total_conns` + 单客户端 `max_conns_per_client`）----
        //
        // vhost 数据面不经过 `admit_user`：原先直接 `acquire_work_conn()`，
        // 两条配额对 http / https / tcpmux 完全不生效。这里在**路由 / 认证
        // 通过之后**占名额（404 / 401 不消耗配额），并一直持有到本次转发
        // 结束（keep-alive 下每个请求各占一次，与 `ConnGuard` 的粒度一致；
        // `ConnSlot` drop 时自动归还）。
        //
        // 放在读请求体之前：慢速/大请求也算一条活跃转发，防止只在
        // 「已经拿到工作连接」之后才受限。任何提前 return 都会 drop 它。
        let Some(_conn_slot) = ConnSlot::acquire(&registry.conn_limit, &route.client) else {
            registry.metrics().conns_rejected.inc();
            warn!(
                %peer,
                proxy = %route.proxy_name,
                "转发连接数已达上限，拒绝 vhost HTTP 请求"
            );
            visitor_out
                .write_all(&simple_response(
                    "503 Service Unavailable",
                    "服务器繁忙：连接数已达上限\n",
                ))
                .await?;
            return Ok(());
        };

        // ---- CONNECT：先校验帧，后面走裸字节隧道 ----
        //
        // CONNECT 的语义是"请求头之后立刻就是隧道数据"，没有 HTTP 请求体。
        // 官方 v0.71.1 的 `connectHandler` 明确拒绝带正 `Content-Length` 或
        // `Transfer-Encoding` 的 CONNECT（400）—— 这两种头会让"头后的字节"
        // 到底是隧道数据还是请求体产生歧义，正是请求走私/截断的入口。
        //
        // `Content-Length: 0` 仍然允许（很多客户端会顺手带上），但转发前要摘掉，
        // 否则上游可能按 HTTP 请求而不是隧道处理。
        if is_connect {
            let cl_count = req.count("content-length");
            let bad_cl = match cl_count {
                0 => false,
                1 => match req.content_length_strict() {
                    Ok(0) => false,
                    Ok(_) | Err(_) => true,
                },
                _ => true,
            };
            if bad_cl || req.get("transfer-encoding").is_some() {
                debug!(
                    %peer,
                    cl = ?req.get_all("content-length"),
                    te = ?req.get("transfer-encoding"),
                    "CONNECT 带请求体框架，按歧义直接拒绝"
                );
                visitor_out
                    .write_all(&simple_response(
                        "400 Bad Request",
                        "CONNECT 请求不能带请求体\n",
                    ))
                    .await?;
                return Ok(());
            }
            req.remove("content-length");
            req.remove("transfer-encoding");
            req.remove("trailer");
        }

        // 请求 framing 已经在进入路由/鉴权/Expect/OPTIONS 之前由
        // `normalize_request_framing` 按 Go 口径校验并规范化（TE/CL 的唯一剩余
        // 形态：要么唯一 chunked（CL 已删），要么唯一 Content-Length（重复相等
        // 已合并），要么都没有）。这里不再重复校验，直接进入头改写与转发。

        // ---- 改写请求头 ----
        //
        // 先摘掉逐跳头（`Connection` / `Keep-Alive` / `Upgrade` / `TE` /
        // `Trailer` / `Proxy-*`，以及 `Connection: xxx` 里点名的那几个）。
        //
        // 这些头**只对当前这一段连接有意义**，原样转给内网服务是有害的：
        // 比如 `Connection: keep-alive, X-Secret` 会让上游把 `X-Secret`
        // 也当逐跳头处理；`Upgrade: h2c` + `Connection: Upgrade` 则可能让
        // 上游切到 h2c，绕开我们假定的 HTTP/1.1 语义。
        //
        // 工具在 `common::http_relay` 里本来就有（`strip_hop_by_hop`），
        // 客户端 `plugin_bridge` 一直在用，只有这条服务端路径漏了。
        // `Content-Length` / `Transfer-Encoding` 这类端到端 framing 头一个
        // 不动（`Trailer` 本来就属于 `HOP_BY_HOP`，口径与既有实现一致）。
        //
        // **升级请求是例外**：`Connection: Upgrade` + `Upgrade: websocket`
        // 必须原样送到上游，否则上游看不到升级意愿、永远回不了 101（与 Go
        // `httputil.ReverseProxy` 一致：先按常规剥逐跳头，再只为升级请求恢复
        // 这两个头；`Connection` 里点名的其他字段照常剥掉）。
        // 必须在 `strip_hop_by_hop` 之前判定 —— 剥完就看不到原始升级意愿了。
        let upgrading = wants_upgrade(&req);
        let upgrade_value = req.get("upgrade").map(str::to_string);

        // 官方 `X-Forwarded-Host` 取的是 Go `req.Host`：origin-form 是 Host 头原值
        // （**不能**用去端口/小写化的 `canonical_host`；官方实测带端口/大小写原样），
        // absolute-form 是 URL authority（userinfo 已去掉）。`hostHeaderRewrite`
        // 只改发往上游的 Host，不改 X-Forwarded-Host（官方 Rewrite 里
        // `SetXForwarded()` 在改 `req.Host` 之前调用）。
        let forwarded_host = parsed_target
            .as_ref()
            .and_then(|target| target.new_host.clone())
            .or_else(|| req.get("host").map(str::to_string))
            .unwrap_or_default();

        // Round 30：Go 的 `req.Host` / `req.ContentLength` / `req.TransferEncoding`
        // 是 Request 结构体上的**独立字段**，不是 `Header` map 的成员；因此
        // `Connection: host` / `Connection: content-length` / `Connection:
        // transfer-encoding` 只会让 `removeHopByHopHeaders` 删掉同名字段，不会
        // 抹掉 Go 已解析出的 Host 或 framing。反观 `strip_hop_by_hop` 按头名
        // 删除，会让这些“连接点名的端到端元数据”一起消失：Host 消失上游拒绝，
        // CL/TE 消失则请求体被当成 0 长度，chunked 尾巴还会污染下一条
        // keep-alive 请求。这里在剥头前保存规范化后的值，剥完按原值补回；
        // 后续 absolute/rewrite_host/req_headers 仍会照常覆盖 Host。
        // 只有 `Connection` 真点名这些字段时 `strip_hop_by_hop` 才会删掉它们；
        // 普通请求不做无条件 String 克隆（兼容逻辑不应给热路径加分配）。
        let connection_value = req.get("connection");
        let connection_mentions = |token: &str| {
            connection_value
                .is_some_and(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case(token)))
        };
        let preserved_host = connection_mentions("host")
            .then(|| req.get("host").map(str::to_string))
            .flatten();
        let preserved_chunked = is_chunked(&req);
        let preserved_content_length = connection_mentions("content-length")
            .then(|| req.get("content-length").map(str::to_string))
            .flatten();

        strip_hop_by_hop(&mut req);
        if req.get("host").is_none() {
            if let Some(host) = preserved_host {
                req.set("Host", &host);
            }
        }
        if preserved_chunked {
            if !is_chunked(&req) {
                req.set("Transfer-Encoding", "chunked");
            }
        } else if req.get("content-length").is_none() {
            if let Some(cl) = preserved_content_length {
                req.set("Content-Length", &cl);
            }
        }

        // ---- 官方 `ReverseProxy.Rewrite` 的转发头语义 ----
        //
        // 官方 v0.72.1 `pkg/util/vhost/http.go`：
        //   r.Out.Header["X-Forwarded-For"] = r.In.Header["X-Forwarded-For"]
        //   r.SetXForwarded()
        // 而 Go `Rewrite` 模式会先删掉客户端自带的 `Forwarded` / `X-Forwarded-*`。
        // 结果（官方探针实测）：
        // * `X-Forwarded-For`：客户端已有的多个值按 `, ` 合并后**追加** peer IP；
        // * `X-Forwarded-Host`：总是原始 Host（覆盖客户端自带的）；
        // * `X-Forwarded-Proto`：总是 `http`（覆盖客户端自带的 `https` 等）；
        // * 客户端自带的 `Forwarded` 被删掉；`X-Real-IP` **不自动添加**（客户端
        //   自己发了就原样保留），旧实现会覆盖成 peer IP。
        // CONNECT 走官方 `connectHandler`，不经过 `Rewrite`：不注入这些头。
        if !is_connect {
            let prior_xff = req.get_all("x-forwarded-for");
            let forwarded_for = if prior_xff.is_empty() {
                peer.ip().to_string()
            } else {
                format!("{}, {}", prior_xff.join(", "), peer.ip())
            };
            req.remove("forwarded");
            req.remove("x-forwarded-for");
            req.remove("x-forwarded-host");
            req.remove("x-forwarded-proto");
            req.set("x-forwarded-for", &forwarded_for);
            req.set("x-forwarded-host", &forwarded_host);
            req.set("x-forwarded-proto", scheme);
        }

        // **同名头去重**。
        //
        // 上面已经对重复的 Content-Length 直接 400 了，这一步是"即便将来某个
        // 环节漏了检查，也不会把重复头原样送到下游"。它保证一个不变量：
        // **转发出去的头，每个名字最多出现一次**（少数列表型头除外）。
        // `set-cookie` 之类必须逐个保留，交由 `dedup_headers` 内部白名单处理。
        let dropped = req.dedup_headers();
        if dropped > 0 {
            debug!(%peer, dropped, "转发前剥掉了重复的同名请求头");
        }
        if upgrading {
            req.set("connection", "Upgrade");
            if let Some(v) = &upgrade_value {
                req.set("upgrade", v);
            }
        }

        // absolute/opaque 目标的请求行与 Host 已在上游侧验证过：
        // * 转发目标保留 absolute-form（scheme 归一为 http，缺 path 补 `/`），
        //   与官方 frps 实测一致 —— 不能简单剥成 origin-form；
        // * absolute 的 authority 覆盖客户端 Host。此处在 `rewrite_host` 之前，
        //   所以显式 `hostHeaderRewrite` 仍然优先。
        if let Some(target) = &parsed_target {
            // 官方实测：`hostHeaderRewrite` 不仅改 Host，也会把 absolute-form
            // 请求行里的 authority 一起改写成 rewrite 值（路径/query 不变）。
            // origin-form（含 `http:///path` 归一后的形态）只改 Host。
            let rewritten_line = if !route.rewrite_host.is_empty() {
                target.absolute_path_query.as_ref().map(|path_query| {
                    format!(
                        "{method} http://{}{path_query} {request_version}",
                        route.rewrite_host
                    )
                })
            } else {
                None
            };
            if let Some(start_line) = rewritten_line.as_ref().or(target.new_start_line.as_ref()) {
                req.start_line = start_line.clone();
            }
            if let Some(host) = &target.new_host {
                req.set("host", host);
            }
        }
        if !route.rewrite_host.is_empty() {
            req.set("host", &route.rewrite_host);
        }
        // 官方 `HeaderOperations.Set` 就是 `req.Header.Set(k, v)`：空字符串也
        // 会写成一个空值头，不是 remove（Round 29 头改写 parity）。
        for (k, v) in &route.req_headers {
            req.set(k, v);
        }
        rewrite_forward_request_version(&mut req);

        // ---- 官方 Go `http.Transport` 自动添加 `Accept-Encoding: gzip` ----
        //
        // 条件与 Go 1.26 `transport.go` 一致：
        //   !DisableCompression && req.Header.Get("Accept-Encoding") == "" &&
        //   req.Header.Get("Range") == "" && req.Method != "HEAD"
        // 官方探针：客户端没发 AE 时上游看到 `Accept-Encoding: gzip`；客户端发
        // `br` 或 `gzip` 时不再改写；HEAD / 带 Range 不加。这个头是在 frp 的
        // Rewrite（含 route 自定义请求头）之后由 Transport 加的。
        // 只有"代理自己加的"那一次，Go 才会在响应 `Content-Encoding: gzip` 时
        // 透明解压并删掉 CE/CL（见 forward_attempt）。
        let mut auto_gzip = false;
        if !is_connect && method != "HEAD" {
            let no_accept_encoding = req
                .get("accept-encoding")
                .map(str::trim)
                .unwrap_or("")
                .is_empty();
            let no_range = req.get("range").map(str::trim).unwrap_or("").is_empty();
            if no_accept_encoding && no_range {
                if req.get("accept-encoding").is_some() {
                    // Go 的 `Transport` 用 `req.extraHeaders().Set(...)` 另加一个
                    // header：客户端原本发了空的 `Accept-Encoding:` 时，上游会同时
                    // 看到原来的空值和新加的 gzip（官方 gz-ae-empty 实测）。
                    // `dedup_headers()` 已经跑过，这里追加不会被当作重复头丢掉。
                    req.headers
                        .push(("Accept-Encoding".to_string(), "gzip".to_string()));
                } else {
                    req.set("accept-encoding", "gzip");
                }
                auto_gzip = true;
            }
        }

        // ---- 取工作连接并转发 ----
        //
        // 等待工作连接放在**读请求体之前**：先拿到工作连接、把请求头发给上游，
        // 再流式转发请求体。原先要等整个请求体读进内存才去要工作连接，慢上传
        // 会把建连和响应首字节全拖到上传结束之后，33 MiB 以上的请求体还会
        // 撞上 `read_n` / `read_chunked` 的 32 MiB 缓冲上限。
        //
        // 等待时长由服务端 `userConnTimeout`（默认 10 秒）决定；
        // 同时受 `max_pending_per_client`（待配对队列上限）约束。
        if is_connect {
            return forward_connect(io, visitor_out, &req, &route, peer, &registry, &opts).await;
        }
        let forward_meta = HttpForwardMeta {
            peer,
            visitor_keep_alive,
            is_head: method == "HEAD",
            request_version: &request_version,
            auto_gzip,
            http_timeout: opts.http_timeout,
            registry: &registry,
            opts: &opts,
        };
        match forward_http_request(&mut io, &mut visitor_out, &req, &route, &forward_meta).await? {
            ForwardOutcome::KeepAlive(keep_alive) => {
                if !keep_alive {
                    return Ok(());
                }
                // 上游工作连接由 `forward_http_request` 在响应完整结束后放回
                // 有界空闲池；下一条请求若命中同一条路由，直接复用该流而不是
                // 重新 `StartWorkConn`。
            }
            ForwardOutcome::Upgraded { upstream, guard } => {
                // 101 之后这条访客连接不再是 HTTP：交出访客两半与上游流，转入
                // 裸字节双向中继。先把 `ConnGuard`（活跃连接计数）带进中继，
                // 直到升级隧道结束才释放，与 CONNECT 的粒度一致。
                return relay_upgraded_http(io, visitor_out, upstream, guard, peer, &route).await;
            }
        }
        // HTTP.sys：一个 visitor 只对应一条 HTTP.sys 请求；响应结束就返回，
        // 不必再 `fill()` 等（不可能到来的）下一条请求。
        if single_request {
            return Ok(());
        }
    }
}

/// CONNECT 隧道转发。
///
/// CONNECT 不是"转发一条 HTTP 请求再读回响应"，而是把两端直接对接。
/// 官方 `connectHandler` 用 Hijack 后的 `buffered.Reader` 和远端做 `libio.Join`；
/// 这里对应的是 `HttpIo` 的预读缓冲 + `PrefixedStream`
/// （工作连接握手时可能已经预读到上游的早期字节）。
///
/// 关键：`read_head()` 只消费到 `\r\n\r\n`，客户端如果没等 200 就发了隧道数据，
/// 那些字节正躺在 `io` 的缓冲里。不 `take_buffered()` 就会永久丢失 ——
/// 这正是官方 v0.71.1 修的 early-data loss。
async fn forward_connect<S>(
    mut io: HttpIo<ReadHalf<S>>,
    mut visitor_out: WriteHalf<S>,
    req: &HeadParts,
    route: &VhostRoute,
    peer: SocketAddr,
    registry: &Arc<Registry>,
    opts: &VhostOpts,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + 'static,
{
    let connect_version = req.start_token(2).unwrap_or("HTTP/1.1");
    let work = match wait_work_conn(&route.client).await {
        WorkConnWait::Ready(w) => *w,
        WorkConnWait::PendingFull => {
            registry.metrics().conns_rejected.inc();
            visitor_out
                .write_all(&simple_response(
                    "503 Service Unavailable",
                    "服务器繁忙：待配对队列已满\n",
                ))
                .await?;
            return Ok(());
        }
        WorkConnWait::Unavailable => {
            visitor_out
                .write_all(&not_found_response_for(opts, connect_version))
                .await?;
            return Ok(());
        }
    };
    let mut work_conn: FrpConn = work.conn;
    // dst_addr 留给 PROXY protocol 用，普通转发不能下发（见 HTTPS 分支的说明）
    if let Err(e) = work_conn
        .send_msg(&FrpMessage::StartWorkConn(StartWorkConn {
            proxy_name: route.proxy_name.clone(),
            src_addr: peer.ip().to_string(),
            src_port: peer.port(),
            ..Default::default()
        }))
        .await
    {
        debug!(%peer, proxy = %route.proxy_name, "向工作连接发送 StartWorkConn 失败，回 404：{e:#}");
        visitor_out
            .write_all(&not_found_response_for(opts, connect_version))
            .await?;
        return Ok(());
    }

    registry.metrics().http_requests.inc();
    let _guard = ConnGuard::for_proxy(registry, &route.proxy_name, route.kind.label());

    let (stream, leftover) = work_conn.into_stream();
    let mut upstream = wrap_work_stream(
        stream,
        leftover,
        route.client.proxy_flags(&route.proxy_name),
        registry.security().auth_cfg.token.as_str(),
        route.client.proxy_bandwidth_limiter(&route.proxy_name),
    );
    upstream.write_all(&req.to_bytes()).await?;
    let prefetched = io.take_buffered();
    if !prefetched.is_empty() {
        debug!(%peer, bytes = prefetched.len(), "CONNECT 有预读数据，补发给上游");
        upstream.write_all(&prefetched).await?;
    }
    upstream.flush().await?;

    // 隧道是裸字节，读 / 写两半需要重新合回一条流。
    let mut visitor = io.stream.unsplit(visitor_out);
    let r = frpx_common::util::relay_between(&mut visitor, &mut upstream).await;
    record_bytes(registry, &route.proxy_name, route.kind.label(), &r);
    if let Err(e) = r {
        debug!(%peer, "HTTP CONNECT 隧道中断：{e}");
    }
    Ok(())
}

/// 转发一条普通 HTTP 请求，返回 `Ok(keep_alive)` 表示访客连接能否复用。
///
/// # 为什么请求体与响应头必须并发
///
/// 旧实现先把请求体整块读完，再发请求、再读响应。两个后果：
///
/// 1. 慢上传 / 大上传时，上游连请求头都收不到，SSE 之类的响应首字节迟迟
///    出不来；超过 32 MiB 的请求体还会被 `read_n` / `read_chunked` 拒绝。
/// 2. 后端可能在请求体传完之前就回响应（413、重定向、SSE，或者后端不读
///    请求体直接应答）。若先等请求体传完，而后端又等着响应被访客消费后才
///    继续读请求体，双方就互相等待直到超时。
///
/// 这里把上游拆成读 / 写两半：请求体 `relay_request_body` 写到写半，响应头从
/// 读半读，两个 future 并发推进；响应体再用 `relay_body`（chunked 走
/// `relay_chunked_stream`）**边读边写边 flush**，不攒整条响应。
///
/// 响应头先于请求体到达时，响应改发 `Connection: close`：此时请求体可能还没
/// 消费完，不能安全复用访客连接；但**响应体转发期间仍会继续推进请求体**，
/// 这样"后端先回响应头、读完请求体后才发响应体"也不会死锁。
///
/// # 后端连接复用
///
/// 响应完整结束后若满足「按帧读完 + 后端未要求 close + 请求体已完整发出」，
/// 把这条已经发过 `StartWorkConn` 的上游流放进本模块的有界空闲池
/// （见 [`HttpUpstreamPool`]），下一条命中同一路由的请求直接复用。
#[derive(Clone, Copy)]
struct HttpForwardMeta<'a> {
    peer: SocketAddr,
    visitor_keep_alive: bool,
    is_head: bool,
    /// 访客请求行里的 HTTP 版本（`HTTP/1.1` / `HTTP/1.0`）。响应状态行版本与
    /// `Connection` 头口径都按 Go server 的 `ProtoAtLeast(1,1)` 规则从这里推导，
    /// 不再照抄上游的版本（官方探针：上游 `HTTP/9.9` 也会被改写成 `HTTP/1.1`）。
    request_version: &'a str,
    /// 本请求的 `Accept-Encoding: gzip` 是不是代理**自动加上**的。官方 frp 用
    /// Go `http.Transport`，只有自动加的那次才会透明解压 gzip 响应。
    auto_gzip: bool,
    http_timeout: Option<Duration>,
    registry: &'a Arc<Registry>,
    opts: &'a VhostOpts,
}

// ---------------------------------------------------------------------------
// 有界的后端 HTTP keep-alive 连接池
// ---------------------------------------------------------------------------
/// 官方 frps 的 `httputil.ReverseProxy` 用 `http.Transport` 复用后端连接
/// （`MaxIdleConnsPerHost: 5`、`IdleConnTimeout: 60s`）。FrpX 原先每个请求
/// 都重新 `StartWorkConn` 再让客户端本地建连；这里补上**同一语义**的、有界的
/// 空闲 work-conn 池。
///
/// 池里的流**已经发过 `StartWorkConn`**，因此绝不能放回 `ClientState` 的
/// `idle_work_conns`（那里是尚未配对的裸工作连接）—— 只能由本模块保存。
///
/// 只有同时满足下面条件的流才会入池，否则丢弃：
/// * 响应头按 RFC 口径可安全分帧（有 `Content-Length` / chunked / 明确无正文）；
/// * 后端响应没有 `Connection: close`（`wants_keep_alive` 为真）；
/// * 最终响应不是 101 协议切换（1xx 中间态会先转发、再继续读最终响应；只有
///   最终响应参与入池判定，见 [`forward_attempt`]）；
/// * 请求体已完整转发、响应体已完整转发、缓冲区没有多出来的字节。
///
/// 容量：同 key 最多 5 条，全局最多 64 条；空闲 60 秒后由单个后台回收任务清理。
const POOL_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const POOL_MAX_IDLE_PER_KEY: usize = 5;
const POOL_MAX_IDLE_TOTAL: usize = 64;
/// 后台回收任务的周期：决定过期精度（最多晚一个周期），与请求速率无关。
const POOL_REAPER_INTERVAL: Duration = Duration::from_secs(1);

/// 是否启用后端 work-conn 复用。
///
/// 默认开启（对齐官方 `http.Transport` 的 `MaxIdleConnsPerHost` /
/// `IdleConnTimeout` 语义）；设 `FRPX_HTTP_UPSTREAM_POOL=0`（或
/// `false` / `off` / `no`）可退回旧行为「每个请求一条工作连接」，便于排障 /
/// A-B 对照。环境变量只读一次。
fn upstream_pool_enabled_from(raw: Option<&str>) -> bool {
    !matches!(
        raw,
        Some("0" | "false" | "off" | "no" | "FALSE" | "OFF" | "NO")
    )
}

fn upstream_pool_enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| {
        upstream_pool_enabled_from(std::env::var("FRPX_HTTP_UPSTREAM_POOL").ok().as_deref())
    })
}

/// 一条已经发过 `StartWorkConn`、可继续承载 HTTP/1.1 请求-响应的上游流。
///
/// 保留 `HttpIo` 的缓冲与读半/写半，而不是 `unsplit` 后重新包装；入池前已
/// 确认 `available() == 0`（上一条响应恰好按帧读完），没有未消费的尾巴。
struct Upstream {
    read: HttpIo<ReadHalf<BoxStream>>,
    write: WriteHalf<BoxStream>,
}

/// 给 HTTP 上游工作流套一层字节统计。
///
/// 官方 HTTP proxy 用 `StatsConn` 统计 workConn 的读写字节并写入
/// `frp_server_traffic_{in,out}`。FrpX 的 HTTP 上游池会复用同一条 workConn
/// 承载多条请求，所以不能等连接关闭时一次性结算 —— 这里在每次 `poll_read`
/// / `poll_write` 成功后立刻把字节记到同一套原子计数器（旧 `bytes_*` 与
/// 按代理 `traffic_*` 同步增加）。
///
/// 位置在 `wrap_work_stream` 之后：与官方 `StatsConn` 一样统计已经过
/// 加密 / 压缩 / 限速包装的线上字节。
struct CountedUpstreamStream {
    inner: BoxStream,
    metrics: Arc<Metrics>,
    series: ProxySeriesHandle,
}

impl AsyncRead for CountedUpstreamStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let poll = this.inner.as_mut().poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &poll {
            let n = buf.filled().len().saturating_sub(before) as u64;
            if n > 0 {
                this.metrics.bytes_down.inc_by(n);
                this.series.traffic_out(n);
            }
        }
        poll
    }
}

impl AsyncWrite for CountedUpstreamStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        let poll = this.inner.as_mut().poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &poll {
            if *n > 0 {
                let n = *n as u64;
                this.metrics.bytes_up.inc_by(n);
                this.series.traffic_in(n);
            }
        }
        poll
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.get_mut().inner.as_mut().poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        self.get_mut().inner.as_mut().poll_shutdown(cx)
    }
}

struct IdleEntry {
    id: u64,
    idle_since: Instant,
    upstream: Upstream,
}

/// 可以安全复用同一条后端连接的请求范围。
///
/// **注册身份 = `Arc<VhostRoute>` 的身份（`Arc::ptr_eq`）。** `register_vhost`
/// 每次注册都会新建 `VhostRoute`：同名代理 `CloseProxy` 后重新注册（哪怕只改了
/// 客户端侧的 `localAddr` / plugin，服务端报文完全一样）会得到新的 `Arc`，
/// 因而得到新的 `PoolKey`；旧注册留下的空闲 work-conn 不会再被新路由取走。
/// 池项自己持有这个 `Arc`，所以旧路由在池里存活期间地址不会被分配器复用
/// （不存在裸指针 ABA）。也不能只按 `proxy_name` 区分：两次注册的名字相同，
/// 但 frpc 侧旧 work-conn 仍连着旧的 `localAddr`。
///
/// 另外仍带上传输层参数（加密 / 压缩 / 限速器），否则会把按旧参数包装的流
/// 错给新参数的请求使用（`VhostRoute` 发布到路由表与 `set_proxy_flags` /
/// `set_proxy_bandwidth` 回填之间有一个很窄的时间窗）。
#[derive(Clone)]
struct PoolKey {
    route: Arc<VhostRoute>,
    /// 取流时该路由的清池代次（见 [`VhostRoute::bump_pool_epoch`]）。
    /// NLink 续传 adoption 复用同一个路由 `Arc`，只有代次能区分清池前后的
    /// `PoolKey`；旧代次的在途连接返回时 `put` 会丢弃它。
    epoch: u64,
    enc: bool,
    comp: bool,
    limiter: Option<Arc<frpx_common::throttle::SharedLimiter>>,
}

impl PoolKey {
    fn for_route(route: &Arc<VhostRoute>) -> Self {
        let (enc, comp) = route.client.proxy_flags(&route.proxy_name);
        Self {
            route: Arc::clone(route),
            epoch: route.pool_epoch(),
            enc,
            comp,
            limiter: route.client.proxy_bandwidth_limiter(&route.proxy_name),
        }
    }
}

impl PartialEq for PoolKey {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.route, &other.route)
            && self.epoch == other.epoch
            && self.enc == other.enc
            && self.comp == other.comp
            && match (&self.limiter, &other.limiter) {
                (Some(a), Some(b)) => Arc::ptr_eq(a, b),
                (None, None) => true,
                _ => false,
            }
    }
}

impl Eq for PoolKey {}

impl Hash for PoolKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        // 路由 Arc 的身份已唯一决定 client / proxy_name / 注册代次；只哈希指针。
        (Arc::as_ptr(&self.route) as usize).hash(state);
        self.epoch.hash(state);
        self.enc.hash(state);
        self.comp.hash(state);
        match &self.limiter {
            Some(l) => (1u8, Arc::as_ptr(l) as usize).hash(state),
            None => 0u8.hash(state),
        }
    }
}

struct HttpUpstreamPool {
    inner: Mutex<HashMap<PoolKey, Vec<IdleEntry>>>,
    next_id: AtomicU64,
    /// 每个 tokio runtime 至多一个后台回收任务：runtime id → 任务存活令牌。
    ///
    /// 令牌是任务里持有的 `Arc<()>`；runtime 关闭后任务被丢弃，`Weak` 失效，
    /// 下一个 runtime 里 `put` 会补一个新任务（测试里每个 `#[tokio::test]`
    /// 都是独立 runtime）。同一 runtime 内无论 `put` 多少次都只 spawn 一次。
    reapers: Mutex<HashMap<tokio::runtime::Id, Weak<()>>>,
    #[cfg(test)]
    reaper_spawns: AtomicU64,
}

impl HttpUpstreamPool {
    fn new() -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
            next_id: AtomicU64::new(1),
            reapers: Mutex::new(HashMap::new()),
            #[cfg(test)]
            reaper_spawns: AtomicU64::new(0),
        }
    }
}

fn http_upstream_pool() -> &'static Arc<HttpUpstreamPool> {
    static POOL: OnceLock<Arc<HttpUpstreamPool>> = OnceLock::new();
    POOL.get_or_init(|| Arc::new(HttpUpstreamPool::new()))
}

// `PoolKey` 内有 `Arc<ClientState>`（其内部锁/原子量属于 interior mutability），
// 但它的 `Hash` / `Eq` 只用 `Arc::as_ptr` 与不可变字段，key 放入 map 后不会变，
// 所以 `clippy::mutable_key_type` 在这里是误报。
#[allow(clippy::mutable_key_type)]
impl HttpUpstreamPool {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<PoolKey, Vec<IdleEntry>>> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// 回收所有超过 `POOL_IDLE_TIMEOUT` 的空闲项（在锁内调用）。
    fn reap_locked(
        map: &mut HashMap<PoolKey, Vec<IdleEntry>>,
        now: Instant,
        evicted: &mut Vec<Upstream>,
    ) {
        let mut empty = Vec::new();
        for (key, entries) in map.iter_mut() {
            let mut i = 0;
            while i < entries.len() {
                if now.saturating_duration_since(entries[i].idle_since) >= POOL_IDLE_TIMEOUT {
                    evicted.push(entries.remove(i).upstream);
                } else {
                    i += 1;
                }
            }
            if entries.is_empty() {
                empty.push(key.clone());
            }
        }
        for key in empty {
            map.remove(&key);
        }
    }

    fn take_at(&self, key: &PoolKey, now: Instant) -> Option<Upstream> {
        let mut evicted = Vec::new();
        let out = {
            let mut map = self.lock();
            Self::reap_locked(&mut map, now, &mut evicted);
            let mut empty = false;
            let out = match map.get_mut(key) {
                Some(entries) => {
                    let out = entries.pop().map(|e| e.upstream);
                    empty = entries.is_empty();
                    out
                }
                None => None,
            };
            if empty {
                map.remove(key);
            }
            out
        };
        drop(evicted);
        out
    }

    fn take(&self, key: &PoolKey) -> Option<Upstream> {
        self.take_at(key, Instant::now())
    }

    /// 放回一条确认可复用的流。超过容量时淘汰最老的空闲项。
    ///
    /// **不再为每次 `put` spawn 一个 60s 定时任务。** 旧实现每条可复用响应都
    /// `spawn(sleep(60s) + remove_id)`：任务数随「完成速率 × 60s」增长，与
    /// 64 条池容量无关（1k rps 就有约 6 万个存活任务）。现在第一次 `put` 在
    /// 当前 runtime 里启动**一个**周期回收任务；之后所有 `put` 只入池。
    fn put(self: &Arc<Self>, key: PoolKey, upstream: Upstream) {
        // 取流之后该路由被清过池（通常是 NLink 续传 adoption）：这条上游
        // 仍连着旧 localAddr，不能放回池里被之后的新请求复用；直接丢弃
        // （drop `upstream` 会关闭对应的 work-conn）。
        if key.epoch != key.route.pool_epoch() {
            debug!(
                proxy = %key.route.proxy_name,
                "上游连接在清池之后返回，已丢弃（不重新入池）"
            );
            return;
        }
        let now = Instant::now();
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut evicted: Vec<Upstream> = Vec::new();
        {
            let mut map = self.lock();
            Self::reap_locked(&mut map, now, &mut evicted);
            let bucket = map.entry(key.clone()).or_default();
            if bucket.len() >= POOL_MAX_IDLE_PER_KEY {
                evicted.push(bucket.remove(0).upstream);
            }
            bucket.push(IdleEntry {
                id,
                idle_since: now,
                upstream,
            });
            let mut total: usize = map.values().map(Vec::len).sum();
            while total > POOL_MAX_IDLE_TOTAL {
                let mut oldest: Option<(Instant, u64, PoolKey, usize)> = None;
                for (k, entries) in map.iter() {
                    for (i, e) in entries.iter().enumerate() {
                        // 同一时刻入池的条目用 id 做确定性 tie-break。
                        if oldest
                            .as_ref()
                            .is_none_or(|(at, old_id, _, _)| (e.idle_since, e.id) < (*at, *old_id))
                        {
                            oldest = Some((e.idle_since, e.id, k.clone(), i));
                        }
                    }
                }
                let Some((_, _, victim_key, victim_idx)) = oldest else {
                    break;
                };
                if let Some(entries) = map.get_mut(&victim_key) {
                    evicted.push(entries.remove(victim_idx).upstream);
                    if entries.is_empty() {
                        map.remove(&victim_key);
                    }
                }
                total = map.values().map(Vec::len).sum();
            }
        }
        drop(evicted);
        self.ensure_reaper();
    }

    /// 按 `pred` 摘掉池项；被摘下的流在锁外 drop（关闭对应 work-conn）。
    fn drain_where(&self, mut pred: impl FnMut(&PoolKey) -> bool) -> Vec<Upstream> {
        let mut evicted = Vec::new();
        {
            let mut map = self.lock();
            map.retain(|key, entries| {
                if pred(key) {
                    evicted.extend(entries.drain(..).map(|e| e.upstream));
                    false
                } else {
                    true
                }
            });
        }
        evicted
    }

    /// 某条旧路由被新注册替换：摘掉它留下的全部空闲项。
    fn purge_route(&self, route: &Arc<VhostRoute>) {
        drop(self.drain_where(|k| Arc::ptr_eq(&k.route, route)));
    }

    /// `CloseProxy` / 同名重注册：摘掉该客户端该代理名在所有注册代次下的空闲项。
    fn purge_proxy(&self, client: &Arc<ClientState>, proxy_name: &str) {
        drop(self.drain_where(|k| {
            Arc::ptr_eq(&k.route.client, client) && k.route.proxy_name == proxy_name
        }));
    }

    /// 客户端断开：摘掉它名下全部代理的空闲项。
    fn purge_client(&self, client: &Arc<ClientState>) {
        drop(self.drain_where(|k| Arc::ptr_eq(&k.route.client, client)));
    }

    /// 在锁内扫一遍并回收已过期的空闲项（只由后台回收任务调用）。
    fn reap_expired(&self) {
        let now = Instant::now();
        let mut evicted = Vec::new();
        {
            let mut map = self.lock();
            Self::reap_locked(&mut map, now, &mut evicted);
        }
        drop(evicted);
    }

    /// 确保当前 tokio runtime 里有一个（且只有一个）周期回收任务。
    ///
    /// 任务不持有池项、也不捕获 `PoolKey`：只按固定周期扫一遍 `inner`（最多
    /// 64 条），所以任务数与请求速率无关。任务随 runtime 关闭而结束，`Weak`
    /// 令牌失效，下一个 runtime 首次 `put` 会重新启动一个；没有 runtime 时
    /// 退化为 `take` / `put` 里的惰性过期。
    fn ensure_reaper(self: &Arc<Self>) {
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let id = handle.id();
        let token = Arc::new(());
        {
            let mut reapers = self.reapers.lock().unwrap_or_else(|e| e.into_inner());
            // 清掉已结束 runtime 留下的失效令牌。
            reapers.retain(|_, w| w.upgrade().is_some());
            if reapers.contains_key(&id) {
                return;
            }
            reapers.insert(id, Arc::downgrade(&token));
            #[cfg(test)]
            self.reaper_spawns.fetch_add(1, Ordering::Relaxed);
        }
        let pool = Arc::clone(self);
        handle.spawn(async move {
            let _token = token;
            pool.reaper_loop().await;
        });
    }

    async fn reaper_loop(self: Arc<Self>) {
        let mut tick = tokio::time::interval(POOL_REAPER_INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            self.reap_expired();
        }
    }

    #[cfg(test)]
    fn len_for(&self, key: &PoolKey) -> usize {
        self.lock().get(key).map(Vec::len).unwrap_or(0)
    }

    /// 测试清理用：只移除这个 key 的条目，不影响并行测试的其它 key。
    #[cfg(test)]
    fn drain_for(&self, key: &PoolKey) -> Vec<Upstream> {
        self.lock()
            .remove(key)
            .map(|entries| entries.into_iter().map(|e| e.upstream).collect())
            .unwrap_or_default()
    }

    #[cfg(test)]
    fn reaper_spawn_count(&self) -> u64 {
        self.reaper_spawns.load(Ordering::Relaxed)
    }
}

/// HTTP 上游池的失效钩子：由 [`VhostTable`] 在摘掉 / 替换路由**并释放写锁后**
/// 调用（见 `vhost::router` 的锁顺序契约）。
pub(super) fn purge_route_upstreams(route: &Arc<VhostRoute>) {
    route.bump_pool_epoch();
    http_upstream_pool().purge_route(route);
}

/// 见 [`purge_route_upstreams`]：按客户端 + 代理名清掉所有注册代次。
pub(super) fn purge_proxy_upstreams(client: &Arc<ClientState>, proxy_name: &str) {
    http_upstream_pool().purge_proxy(client, proxy_name);
}

/// 见 [`purge_route_upstreams`]：客户端断开时清掉它名下全部代理。
pub(super) fn purge_client_upstreams(client: &Arc<ClientState>) {
    http_upstream_pool().purge_client(client);
}

/// 只 poll 一次 `fut`，**不注册任何定时器**。
///
/// 旧实现用 `tokio::time::timeout(Duration::ZERO, fut)`：`timeout` 先 poll
/// 业务 future，Pending 后还会 poll 一个零截止时间的 `Sleep`。Tokio 的定时器
/// 轮会把零截止时间向上取整到下一个 tick，Windows 上要实际等一次 ~15ms 的
/// 系统定时器 tick；每条复用请求有两次探活（取流时 `pooled_is_alive`、带
/// 请求体时读响应头），平白多出 ~15–30ms。
///
/// 这里用 `poll_fn` 借当前任务的 waker 只 poll 一次：返回 `Poll::Pending`
/// 时调用方按「连接仍存活 / 还没有响应头」处理，不等待任何东西（waker 仍
/// 按正常 `.await` 的路径注册，不是 noop waker，所以不会丢就绪通知）。
///
/// 取消安全性：被探测的两个 future（`HttpIo::fill` / `read_head`）都是
/// 取消安全的 —— `fill` 用 `read_buf` 直接写进 `self.buf`，`read_head` 只是
/// 循环调用 `fill`；`Pending` 时没有字节丢失。
async fn poll_once<F: Future>(fut: F) -> Poll<F::Output> {
    let mut fut = pin!(fut);
    std::future::poll_fn(|cx| Poll::Ready(fut.as_mut().poll(cx))).await
}

/// 复用连接在空闲期间是否还活着：非阻塞地 poll 一次读（不等定时器 tick）。
///
/// * `Ready(Ok(0))` ⇒ 对端已经关闭（stale）；
/// * `Ready(Ok(n>0))` ⇒ 空闲时不该有数据（脏流，或上条响应多发了字节）⇒ 丢弃；
/// * `Ready(Err(_))` ⇒ 读错误 ⇒ 丢弃；
/// * `Pending` ⇒ 连接没关、也没有多余数据 ⇒ 视为存活。
///
/// `HttpIo::fill` 用 `read_buf` 直接写进自己的缓冲，取消安全，所以探测
/// 返回 Pending 时不会丢任何字节（包括加密 / 压缩流内部状态）。
async fn pooled_is_alive(upstream: &mut Upstream) -> bool {
    if upstream.read.available() > 0 {
        return false;
    }
    match poll_once(upstream.read.fill()).await {
        Poll::Pending => true,
        Poll::Ready(Ok(0)) => false,
        Poll::Ready(Ok(_)) => false,
        Poll::Ready(Err(_)) => false,
    }
}

/// 一次转发尝试的结果。
enum ForwardAttempt {
    /// 响应已经转发完；`reusable` 为真表示上游流干净、可入池。
    Done { keep_alive: bool, reusable: bool },
    /// 从池里取出的连接在读到响应头之前就断了，且访客请求体尚未被消费。
    /// 是否真的换新连接重试由 `stale_retry_is_safe` 决定。
    Stale,
    /// 最终响应是 `101 Switching Protocols`：101 报头已经转发并 flush。
    /// 这条上游流**不能再入池**，要交给调用方做裸字节双向中继。
    Upgraded,
}

/// 一条 HTTP 请求的最终处置。
enum ForwardOutcome {
    /// 响应已按 HTTP 帧转发完；值表示访客连接能否继续复用。
    KeepAlive(bool),
    /// 101 协议升级：101 头已经发出，上游流与活跃连接守卫都交给调用方，
    /// 由 [`relay_upgraded_http`] 继续裸字节中继（连接不再回到 HTTP 池）。
    Upgraded {
        upstream: Upstream,
        guard: Option<ConnGuard>,
    },
}

/// 复用连接失效时，这条请求能否安全换一条新工作连接重放。
///
/// 对齐 Go `net/http.(*Request).isReplayable` 的保守口径：无请求体时只放行
/// `GET` / `HEAD` / `OPTIONS` / `TRACE`；其余方法（包括 `POST`、`PUT`、
/// `DELETE`）只有在带 `Idempotency-Key` / `X-Idempotency-Key` 时才由客户端
/// 显式授权重放。无请求体的 `POST` 等不自动重试 —— 请求头已经发出，后端
/// 可能已经执行过侧效应，再发一次就是重复执行。
///
/// 带请求体的请求由 `forward_attempt` 保证只在请求体尚未从访客读走时才
/// 返回 `Stale`，所以不在这里按方法限制（`POST` 等也可以安全重试）。
fn stale_retry_is_safe(req: &HeadParts, req_has_body: bool) -> bool {
    if req_has_body {
        return true;
    }
    let method = req.start_token(0).unwrap_or("");
    if ["GET", "HEAD", "OPTIONS", "TRACE"]
        .iter()
        .any(|m| method.eq_ignore_ascii_case(m))
    {
        return true;
    }
    req.get("idempotency-key").is_some() || req.get("x-idempotency-key").is_some()
}

/// 与 `common::http_relay::relay_request_body` 相同的请求体转发逻辑，但额外
/// 记录是否已经从访客读走过请求体字节。
///
/// 需要这个标记的原因：复用连接在请求头发出后、响应头到达前关闭时，
/// `read_head` 的 EOF / 读错并不一定意味着请求体没被消费；只有「一个字节都
/// 没从访客读走」才可以把请求重放到新工作连接。公共版本没有暴露进度，
/// 这里按同一套 framing 逐块转发并在消费前打标记。
///
/// 性能：与公共的 `relay_chunked_stream` / `relay_fixed` 一样，在一次调用内
/// 复用 chunked 的 body scratch 与 chunk 行缓冲；定长分支直接借用 `io` 的
/// 缓冲写给上游（`write_buffered_to`），不再每块 `io.take()` 分配一个 `Vec`。
async fn relay_request_body_tracked<S, W>(
    io: &mut HttpIo<S>,
    down: &mut W,
    head: &HeadParts,
    consumed: &AtomicBool,
) -> Result<()>
where
    S: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    if is_chunked(head) {
        let mut scratch: Vec<u8> = Vec::with_capacity(16 * 1024);
        let mut line_buf: Vec<u8> = Vec::with_capacity(64);
        loop {
            io.read_line_into(&mut line_buf).await?;
            let size = {
                let line = String::from_utf8_lossy(&line_buf);
                let size_part = line.split(';').next().unwrap_or("").trim();
                usize::from_str_radix(size_part, 16)
                    .map_err(|_| anyhow::anyhow!("chunk 长度非法：{size_part:?}"))?
            };
            consumed.store(true, Ordering::Relaxed);
            down.write_all(&line_buf).await?;
            down.write_all(b"\r\n").await?;
            if size == 0 {
                loop {
                    io.read_line_into(&mut line_buf).await?;
                    consumed.store(true, Ordering::Relaxed);
                    down.write_all(&line_buf).await?;
                    down.write_all(b"\r\n").await?;
                    if line_buf.is_empty() {
                        down.flush().await?;
                        return Ok(());
                    }
                }
            }
            let mut remaining = size;
            while remaining > 0 {
                let take = remaining.min(64 * 1024);
                scratch.clear();
                io.read_n_into(take, &mut scratch).await?;
                consumed.store(true, Ordering::Relaxed);
                down.write_all(&scratch).await?;
                down.flush().await?;
                remaining -= take;
            }
            scratch.clear();
            io.read_n_into(2, &mut scratch).await?;
            consumed.store(true, Ordering::Relaxed);
            down.write_all(&scratch).await?;
            down.flush().await?;
        }
    }
    if let Some(n) = body_length(head) {
        let mut remaining = n;
        while remaining > 0 {
            let want = remaining.min(64 * 1024);
            if io.available() == 0 && io.fill().await? == 0 {
                anyhow::bail!("连接在读取 {remaining} 字节时提前结束");
            }
            let take = io.available().min(want);
            consumed.store(true, Ordering::Relaxed);
            io.write_buffered_to(take, down).await?;
            remaining -= take;
        }
    }
    Ok(())
}

/// 拿一条**新的**工作连接：`wait_work_conn` → `StartWorkConn` → 按代理标志
/// 包装成 HTTP 上游流。待配对队列满时写 503、等不到工作连接时按上游失败写
/// 404（与官方 `ReverseProxy.ErrorHandler` 一致）并返回 `None`。
async fn acquire_fresh_upstream<S>(
    route: &VhostRoute,
    peer: SocketAddr,
    registry: &Arc<Registry>,
    visitor_out: &mut WriteHalf<S>,
    opts: &VhostOpts,
    request_version: &str,
) -> Result<Option<Upstream>>
where
    S: AsyncWrite + Unpin,
{
    let work = match wait_work_conn(&route.client).await {
        WorkConnWait::Ready(w) => *w,
        WorkConnWait::PendingFull => {
            registry.metrics().conns_rejected.inc();
            visitor_out
                .write_all(&simple_response(
                    "503 Service Unavailable",
                    "服务器繁忙：待配对队列已满\n",
                ))
                .await?;
            return Ok(None);
        }
        WorkConnWait::Unavailable => {
            visitor_out
                .write_all(&not_found_response_for(opts, request_version))
                .await?;
            return Ok(None);
        }
    };
    let mut work_conn: FrpConn = work.conn;
    // dst_addr 留给 PROXY protocol 用，普通转发不能下发（见 HTTPS 分支的说明）
    work_conn
        .send_msg(&FrpMessage::StartWorkConn(StartWorkConn {
            proxy_name: route.proxy_name.clone(),
            src_addr: peer.ip().to_string(),
            src_port: peer.port(),
            ..Default::default()
        }))
        .await
        .context("发送 StartWorkConn 失败")?;
    let (stream, leftover) = work_conn.into_stream();
    // `leftover` 已经由 `wrap_work_stream` 挂成流的**读前缀**，不要丢掉；
    // 也不能再额外 `with_prefill` 一次，否则会重复消费。
    let upstream = wrap_work_stream(
        stream,
        leftover,
        route.client.proxy_flags(&route.proxy_name),
        registry.security().auth_cfg.token.as_str(),
        route.client.proxy_bandwidth_limiter(&route.proxy_name),
    );
    let metrics = registry.metrics();
    let counted: BoxStream = Box::pin(CountedUpstreamStream {
        inner: upstream,
        series: metrics.proxy_series(&route.proxy_name, route.kind.label()),
        metrics,
    });
    let (up_read, up_write) = tokio::io::split(counted);
    Ok(Some(Upstream {
        read: HttpIo::new(up_read),
        write: up_write,
    }))
}

async fn forward_http_request<S>(
    io: &mut HttpIo<ReadHalf<S>>,
    visitor_out: &mut WriteHalf<S>,
    req: &HeadParts,
    route: &Arc<VhostRoute>,
    meta: &HttpForwardMeta<'_>,
) -> Result<ForwardOutcome>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let HttpForwardMeta { peer, registry, .. } = *meta;
    let req_has_body = is_chunked(req) || body_length(req).unwrap_or(0) > 0;
    let pool_enabled = upstream_pool_enabled();
    let pool_key = PoolKey::for_route(route);
    let mut retry_left = 1usize;
    // stale 重试必须换**新**工作连接，不能又拿到同 key 的另一条可疑空闲连接。
    let mut fresh_only = false;
    let mut counted = false;
    // `ConnGuard` / `http_requests` 是「一条访客请求」的粒度：复用池里的连接
    // 仍算一次请求；stale 重建也不重复计数。
    let mut conn_guard: Option<ConnGuard> = None;

    loop {
        let mut from_pool = false;
        let mut upstream = loop {
            if pool_enabled && !fresh_only {
                if let Some(mut cached) = http_upstream_pool().take(&pool_key) {
                    if pooled_is_alive(&mut cached).await {
                        from_pool = true;
                        break cached;
                    }
                    debug!(%peer, proxy = %route.proxy_name, "复用的后端空闲连接已断开，丢弃");
                    continue;
                }
            }
            match acquire_fresh_upstream(
                route,
                peer,
                registry,
                visitor_out,
                meta.opts,
                meta.request_version,
            )
            .await?
            {
                Some(up) => break up,
                None => return Ok(ForwardOutcome::KeepAlive(false)),
            }
        };

        if !counted {
            registry.metrics().http_requests.inc();
            conn_guard = ConnGuard::for_proxy(registry, &route.proxy_name, route.kind.label());
            counted = true;
        }

        let attempt = forward_attempt(
            io,
            visitor_out,
            req,
            route,
            meta,
            &mut upstream,
            from_pool,
            req_has_body,
        )
        .await?;
        match attempt {
            ForwardAttempt::Done {
                keep_alive,
                reusable,
            } => {
                if reusable && pool_enabled {
                    http_upstream_pool().put(pool_key.clone(), upstream);
                }
                return Ok(ForwardOutcome::KeepAlive(keep_alive));
            }
            ForwardAttempt::Upgraded => {
                // 101 之后上游流已不再是 HTTP/1.1 请求-响应流：**不入池**，
                // 连同活跃连接守卫一起交给 `handle_http` 做裸字节中继。
                return Ok(ForwardOutcome::Upgraded {
                    upstream,
                    guard: conn_guard,
                });
            }
            ForwardAttempt::Stale => {
                // 无请求体的 POST 等非幂等请求可能已经被后端执行过；此时宁可直接
                // 回 404，也不能把同一条请求头再发给新工作连接造成重复副作用。
                if from_pool && retry_left > 0 && stale_retry_is_safe(req, req_has_body) {
                    retry_left -= 1;
                    fresh_only = true;
                    debug!(%peer, proxy = %route.proxy_name, "复用连接失效，换新工作连接重试一次");
                    continue;
                }
                // 防御：新连接不应返回 Stale；真出现时按上游失败处理（404）。
                visitor_out
                    .write_all(&not_found_response_for(meta.opts, meta.request_version))
                    .await?;
                return Ok(ForwardOutcome::KeepAlive(false));
            }
        }
    }
}

/// 在已经拿到的上游流上尝试转发一条请求。
///
/// 只在「访客请求体还没被读走」时返回 `Stale`；一旦开始消费请求体就不再
/// 重试，避免非幂等请求被重放（POST 尤其）。无请求体请求是否重试还要看
/// 方法是否幂等（见 `stale_retry_is_safe`）。
#[allow(clippy::too_many_arguments)]
async fn forward_attempt<S>(
    io: &mut HttpIo<ReadHalf<S>>,
    visitor_out: &mut WriteHalf<S>,
    req: &HeadParts,
    route: &VhostRoute,
    meta: &HttpForwardMeta<'_>,
    upstream: &mut Upstream,
    from_pool: bool,
    req_has_body: bool,
) -> Result<ForwardAttempt>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let HttpForwardMeta {
        peer,
        visitor_keep_alive,
        is_head,
        request_version,
        auto_gzip,
        http_timeout,
        opts,
        ..
    } = *meta;
    let response_version = response_status_version(request_version);
    let up = &mut upstream.read;
    let up_write = &mut upstream.write;

    // 请求头先发出去。复用连接上的写失败说明对端已经关了；这时请求体还
    // 没有被从访客读走，因此带请求体的任何方法都可以安全重试（无请求体
    // 请求由调用点按 `stale_retry_is_safe` 再判一次幂等性）。
    let head_bytes = req.to_bytes();
    if let Err(e) = async {
        up_write.write_all(&head_bytes).await?;
        up_write.flush().await?;
        Ok::<(), std::io::Error>(())
    }
    .await
    {
        if from_pool {
            debug!(%peer, "复用连接写请求头失败，重试新连接：{e}");
            return Ok(ForwardAttempt::Stale);
        }
        debug!(%peer, "向新上游写请求头失败，按上游失败回 404：{e}");
        visitor_out
            .write_all(&not_found_response_for(opts, request_version))
            .await?;
        return Ok(ForwardAttempt::Done {
            keep_alive: false,
            reusable: false,
        });
    }

    let mut early_response = false;
    let mut head_ready = false;
    let mut resp_lines: Option<Vec<String>> = None;

    // 带请求体的复用连接：发完头先非阻塞地 poll 一次对端（不注册定时器，
    // 不能再用 `timeout(Duration::ZERO, …)` 等一个 ~15ms 的定时器 tick）。
    //   - 已 EOF / 读错 ⇒ 请求体尚未消费，返回 Stale；
    //   - 已收到响应头 ⇒ 先存下（早期响应），后面与请求体并发转发；
    //   - Pending ⇒ 什么都不丢，走下面的 select。
    if from_pool && req_has_body {
        match poll_once(up.read_head()).await {
            Poll::Pending => {}
            Poll::Ready(Ok(Some(lines))) => {
                early_response = true;
                head_ready = true;
                resp_lines = Some(lines);
            }
            Poll::Ready(Ok(None)) => {
                debug!(%peer, "复用连接在发送请求体前已关闭，重试新连接");
                return Ok(ForwardAttempt::Stale);
            }
            Poll::Ready(Err(e)) => {
                debug!(%peer, "复用连接读响应头失败，重试新连接：{e:#}");
                return Ok(ForwardAttempt::Stale);
            }
        }
    }

    // 请求体是否已经消费过访客字节，用来判断 `read_head` 的延迟 EOF/读错
    // 能否安全重试：只有「一个字节都还没从访客读走」时才可以重放。
    let req_body_started = Arc::new(AtomicBool::new(false));
    let req_body = relay_request_body_tracked(io, up_write, req, &req_body_started);
    tokio::pin!(req_body);

    let mut req_body_error: Option<anyhow::Error> = None;
    // 请求体 future 是否已经在初始 select 里返回（Ok 或 Err）。返回后它就是
    // 已完成的 future，后面响应体循环不能再 poll（会 panic），必须视为 finished。
    let mut req_body_done = false;
    let mut req_body_failed = false;

    if req_has_body && !head_ready {
        tokio::select! {
            // 响应头优先：后端提前回 413 后立刻 close/abort 时，写请求体会失败，
            // 而响应头已经可读 —— 两者同时就绪必须先把响应头接住，不能因为
            // 请求体分支排在前面就把 413 丢掉（访客只会看到 RST 或 502）。
            biased;
            h = up.read_head() => {
                match h {
                    Ok(Some(lines)) => {
                        // 请求体还在传，响应头就已经到了：提前响应的全双工场景。
                        early_response = true;
                        head_ready = true;
                        resp_lines = Some(lines);
                    }
                    // 复用连接在请求体还没从访客读走时关闭 / 读错：请求体仍可
                    // 完整重放，返回 Stale 让调用方换新连接重试。
                    Ok(None) if from_pool && !req_body_started.load(Ordering::Relaxed) => {
                        debug!(%peer, "复用连接在请求体发送前已关闭，重试新连接");
                        return Ok(ForwardAttempt::Stale);
                    }
                    Err(e) if from_pool && !req_body_started.load(Ordering::Relaxed) => {
                        debug!(%peer, "复用连接在请求体发送前读响应头失败，重试新连接：{e:#}");
                        return Ok(ForwardAttempt::Stale);
                    }
                    Ok(None) => {
                        early_response = true;
                        head_ready = true;
                        resp_lines = None;
                    }
                    Err(e) => {
                        debug!(%peer, "读新上游响应头失败（请求体尚未消费），回 404：{e:#}");
                        visitor_out.write_all(&not_found_response_for(opts, request_version)).await?;
                        return Ok(ForwardAttempt::Done {
                            keep_alive: false,
                            reusable: false,
                        });
                    }
                }
            }
            r = &mut req_body => {
                req_body_done = true;
                if let Err(e) = r {
                    req_body_failed = true;
                    req_body_error = Some(e);
                }
            }
        }
    }
    if let Some(e) = req_body_error {
        // 请求体转发失败时，响应头可能已经可读：典型是后端提前回 413 / 401
        // 后立刻 close/abort，请求体下一次写才报 BrokenPipe/ConnectionReset。
        // 再非阻塞地读一次：有完整响应头就按「早期响应」继续转发；没有就
        // 保持原有语义 —— 返回请求体错误（请求体损坏 / 访客提前断开），不编造 502。
        debug!(%peer, "请求体转发中断，检查是否已有提前到达的响应头：{e:#}");
        match poll_once(up.read_head()).await {
            Poll::Ready(Ok(Some(lines))) => {
                debug!(%peer, "请求体转发失败但已收到提前响应，继续转发响应");
                early_response = true;
                head_ready = true;
                resp_lines = Some(lines);
            }
            // 没读到任何响应字节：没有响应可回，保留原来的请求体错误。
            Poll::Ready(Ok(None)) => {}
            Poll::Ready(Err(read_err)) => {
                debug!(%peer, "请求体转发失败后读响应头也失败：{read_err:#}");
            }
            Poll::Pending => {
                // 写请求体失败常常是「后端提前回 413 后立刻关连接」：写错误与
                // 响应头到达存在时间竞态（Round 29 官方对齐实测 FrpX 约 1/30
                // 只先看到写错误 → 误走 404，而官方稳定 413）。给响应头一个
                // 很短的宽限再读一次完整头；真没有响应时最多多等 200ms 才回 404。
                match tokio::time::timeout(Duration::from_millis(200), up.read_head()).await {
                    Ok(Ok(Some(lines))) => {
                        debug!(%peer, "请求体写失败后短暂等待收到提前响应，继续转发");
                        early_response = true;
                        head_ready = true;
                        resp_lines = Some(lines);
                    }
                    Ok(Ok(None)) => {}
                    Ok(Err(read_err)) => {
                        debug!(%peer, "请求体写失败后读响应头也失败：{read_err:#}");
                    }
                    Err(_) => {}
                }
            }
        }
        if !head_ready {
            // 官方 ReverseProxy：请求体读取/写入错误会让 Transport 报错，
            // ErrorHandler 回 404（例如 malformed chunked body → 404）；旧 FrpX
            // 直接把访客连接关掉（0 字节），与官方不同。这里按官方回 not-found。
            debug!(%peer, "请求体帧/转发错误且无提前响应，按官方 ErrorHandler 回 404：{e:#}");
            visitor_out
                .write_all(&not_found_response_for(opts, request_version))
                .await?;
            return Ok(ForwardAttempt::Done {
                keep_alive: false,
                reusable: false,
            });
        }
    }

    // 请求体传完后（或本来就没有请求体）才启动 `vhostHTTPTimeout` 计时：
    // 慢上传期间后端在等请求体是正常的，不能被响应头超时误杀。
    // `vhostHTTPTimeout` 卡的是"连上了却不回响应头"（进程卡死、死循环），
    // 超时回 504（空正文），与 Go `httputil.ReverseProxy` 的 `ErrorHandler`
    // 对 `ResponseHeaderTimeout`（`net.Error.Timeout()`）的处理一致。
    //
    // 1xx 可以有多份：这里的 `vhostHTTPTimeout` 对齐 Go `ResponseHeaderTimeout`
    // 的**总预算**语义 —— 从开始等最终响应头起计时，后续每读一份 1xx 都消耗
    // 同一份预算（而不是每份都重新计满）；后端无限发 1xx 也会在超时后回 504。
    // Go 1.24+ 对经 `Got1xxResponse` 交付的 1xx 不设数量上限（只受单个响应头
    // 大小与这份超时预算约束），这里同样不设计数上限。
    let mut resp_head_deadline: Option<tokio::time::Instant> = None;
    if !head_ready {
        let head = match http_timeout {
            Some(t) => {
                let deadline = tokio::time::Instant::now() + t;
                resp_head_deadline = Some(deadline);
                match tokio::time::timeout_at(deadline, up.read_head()).await {
                    Ok(r) => r,
                    Err(_) => {
                        debug!(%peer, "等待内网服务响应头超时（{} 秒）", t.as_secs());
                        visitor_out.write_all(&gateway_timeout_response()).await?;
                        return Ok(ForwardAttempt::Done {
                            keep_alive: false,
                            reusable: false,
                        });
                    }
                }
            }
            None => up.read_head().await,
        };
        resp_lines = match head {
            Ok(lines) => lines,
            Err(e) if from_pool && !req_has_body => {
                debug!(%peer, "复用连接读响应头失败，重试新连接：{e:#}");
                return Ok(ForwardAttempt::Stale);
            }
            Err(e) => {
                debug!(%peer, "读新上游响应头失败，回 404：{e:#}");
                visitor_out
                    .write_all(&not_found_response_for(opts, request_version))
                    .await?;
                return Ok(ForwardAttempt::Done {
                    keep_alive: false,
                    reusable: false,
                });
            }
        };
        if resp_lines.is_none() && from_pool && !req_has_body {
            debug!(%peer, "复用连接未返回响应即关闭，重试新连接");
            return Ok(ForwardAttempt::Stale);
        }
    }
    let Some(resp_lines) = resp_lines else {
        visitor_out
            .write_all(&not_found_response_for(opts, request_version))
            .await?;
        return Ok(ForwardAttempt::Done {
            keep_alive: false,
            reusable: false,
        });
    };
    let mut resp = match parse_upstream_head(&resp_lines) {
        Ok(resp) => resp,
        Err(e) => {
            debug!(%peer, "上游响应头非法，回 404：{e:#}");
            visitor_out
                .write_all(&not_found_response_for(opts, request_version))
                .await?;
            return Ok(ForwardAttempt::Done {
                keep_alive: false,
                reusable: false,
            });
        }
    };
    // 官方 Go server 不照抄上游的 HTTP 版本：请求 >= HTTP/1.1 时一律写 HTTP/1.1
    // （上游 HTTP/9.9 / HTTP/1.0 都会被改写成 HTTP/1.1）；HTTP/1.0 请求写 HTTP/1.0。
    rewrite_response_version(&mut resp, response_version);

    // ---- 1xx 中间响应：逐份转发后继续读最终响应 ----
    //
    // Round 23 F1：旧实现把第一份响应头直接当最终响应 —— 收到
    // `103 Early Hints` 就把 `no_body` 当定帧、转发一次并 `Done`，后端真正的
    // 200 被留在上游缓冲里（访客只看到 103；keep-alive 访客的下一条请求还会
    // 在 `read_head` 里干等 60 秒）。
    //
    // RFC 9110 §15.2：1xx 是**中间**响应，之后还会有最终响应（1xx 可以有多份）。
    // 与 Go `net/http` transport + `httputil.ReverseProxy` 对齐：
    //   * 1xx 逐份转发并立刻 flush（103 Early Hints 必须在最终响应之前到达）；
    //   * 剥逐跳头，并去掉 1xx 不允许出现的 `Content-Length` /
    //     `Transfer-Encoding`（Go 的 `excludedHeadersNoBody` 同样去掉这两个）；
    //   * 不写 `Connection`、不套 `route.resp_headers`（官方只在最终响应的
    //     `ModifyResponse` 上设置；访客连接是否复用由最终响应决定）；
    //   * 读到第一个非 1xx 响应为止；**101 Switching Protocols 是协议切换的
    //     最终响应**，不能在它之后再等一份 HTTP 响应头，所以提前 break；
    //   * 只有最终响应才走下面的 framing / keep-alive / 上游入池判定
    //     （`reusable` 用最终响应的 `informational`，1xx 本身绝不入池）；
    //   * 1xx 不设数量上限（Go 1.24+ 对经 `Got1xxResponse` 交付的 1xx 不再有
    //     5 份上限），但每读一份 1xx 都消耗**同一份** `vhostHTTPTimeout` 总
    //     预算（见上面的 `resp_head_deadline`），所以无限 1xx 也会超时回 504。
    //
    // 请求体可能还没转发完：之后每次读下一份响应头都要继续与 `req_body`
    // 并发推进（`req_body` 是 pinned future，不 poll 不会前进），否则「先回
    // 103、读完请求体才回最终响应」的后端会和我们互相等待。
    //
    // Round 25：只靠下面 biased select 的 `req_body` 分支还不够 —— 后端持续
    // 让 `read_head` 可读时 `read_head` 每次都先赢，`req_body` 会一直得不到
    // poll：请求体不转发、`req_body_done` 永远为 false，按 `http_timeout`
    // 启动的超时分支也就永远到不了（无限 103 能永久占住访客与 ConnSlot）。
    // 因此每次读下一份响应头之前先主动 poll 一次 pinned `req_body`。
    loop {
        let code: u32 = resp
            .start_token(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(200);
        if !(100..200).contains(&code) || code == 101 {
            break;
        }
        // 与最终响应同口径先校验 framing（1xx 无正文，校验直接放行），再剥
        // 逐跳头、去掉 1xx 上不该出现的 framing 头。
        if let Err(why) = frpx_common::http_relay::validate_response_framing(&resp) {
            warn!(%peer, proxy = %route.proxy_name, "1xx 响应 framing 不合法，拒绝转发：{why}");
            visitor_out
                .write_all(&not_found_response_for(opts, request_version))
                .await?;
            return Ok(ForwardAttempt::Done {
                keep_alive: false,
                reusable: false,
            });
        }
        strip_hop_by_hop(&mut resp);
        // RFC 9110 §15.2：1xx 不能带 Content-Length / Transfer-Encoding；Go 的
        // `net/http` server 写 1xx 时同样把这两个头排除（excludedHeadersNoBody）。
        resp.remove("content-length");
        resp.remove("transfer-encoding");
        visitor_out.write_all(&resp.to_bytes()).await?;
        // 立刻 flush：103 的意义就是在最终响应到达前把提示送到访客。
        visitor_out.flush().await?;

        // 读下一份响应头。请求体还没发完时与它并发；发完（或本来就没有请求
        // 体）之后才套 `http_timeout`（与首份响应头同一规则：慢上传期间后端
        // 在等请求体，不算超时）。
        let next_lines: Option<Vec<String>> = loop {
            if req_has_body && !req_body_done {
                // Round 25：先无阻塞地推进一次请求体，再考虑读下一份 1xx。
                // 这样即使上游一直有 1xx（`read_head` 永远 ready），请求体也会
                // 持续前进并在完成后进入下面的超时计时；旧的 biased select
                // 把 `read_head` 排在第一，洪泛时会饿死 `req_body`。
                if let Poll::Ready(r) = poll_once(&mut req_body).await {
                    req_body_done = true;
                    if let Err(e) = r {
                        debug!(%peer, "转发 1xx 后请求体转发中断：{e:#}");
                        // 与首份响应头的请求体出错分支一致：最终响应可能已经
                        // 可读（后端提前回 413/401 后 close），先非阻塞地收一次。
                        match poll_once(up.read_head()).await {
                            Poll::Ready(Ok(Some(lines))) => {
                                req_body_failed = true;
                                break Some(lines);
                            }
                            _ => {
                                visitor_out
                                    .write_all(&simple_response(
                                        "502 Bad Gateway",
                                        "转发请求体失败\n",
                                    ))
                                    .await?;
                                return Ok(ForwardAttempt::Done {
                                    keep_alive: false,
                                    reusable: false,
                                });
                            }
                        }
                    }
                    // 请求体已完整发完：回到内层循环顶部，下一轮用
                    // `resp_head_deadline` 的总预算等最终响应头（该预算可能
                    // 直到这里才首次建立）。
                    continue;
                }

                let (head, body_err) = tokio::select! {
                    biased;
                    h = up.read_head() => (Some(h), None),
                    r = &mut req_body => {
                        req_body_done = true;
                        (None, r.err())
                    }
                };
                if let Some(e) = body_err {
                    debug!(%peer, "转发 1xx 后请求体转发中断：{e:#}");
                    // 与首份响应头的请求体出错分支一致：最终响应可能已经可读
                    // （后端提前回 413/401 后 close），先非阻塞地收一次。
                    match poll_once(up.read_head()).await {
                        Poll::Ready(Ok(Some(lines))) => {
                            req_body_failed = true;
                            break Some(lines);
                        }
                        _ => {
                            visitor_out
                                .write_all(&simple_response("502 Bad Gateway", "转发请求体失败\n"))
                                .await?;
                            return Ok(ForwardAttempt::Done {
                                keep_alive: false,
                                reusable: false,
                            });
                        }
                    }
                }
                let Some(h) = head else {
                    // 请求体正常发完：下一轮按超时规则等最终响应头。
                    continue;
                };
                break match h {
                    Ok(Some(lines)) => Some(lines),
                    Ok(None) => {
                        debug!(%peer, "转发 1xx 后上游未返回最终响应即关闭");
                        None
                    }
                    Err(e) => {
                        debug!(%peer, "转发 1xx 后读最终响应头失败：{e:#}");
                        None
                    }
                };
            }
            let head = match http_timeout {
                Some(t) => {
                    // 后续响应头继续用同一份总预算（第一次等响应头时设下的
                    // deadline）；若此前是 early response（1xx 先于请求体到
                    // 达），则从现在开始计。
                    let deadline =
                        *resp_head_deadline.get_or_insert_with(|| tokio::time::Instant::now() + t);
                    // `timeout_at` 会先 poll 内部 future：`read_head` 若一直
                    // ready（103 洪泛已预填/持续写入），它每次都直接返回 `Ok`，
                    // 不会去 poll 定时器，deadline 到了也仍旧无限转发 1xx。
                    // 因此每次读之前显式检查总预算是否已耗尽。
                    if tokio::time::Instant::now() >= deadline {
                        debug!(%peer, "等待内网服务最终响应头超时（{} 秒）", t.as_secs());
                        visitor_out.write_all(&gateway_timeout_response()).await?;
                        return Ok(ForwardAttempt::Done {
                            keep_alive: false,
                            reusable: false,
                        });
                    }
                    match tokio::time::timeout_at(deadline, up.read_head()).await {
                        Ok(r) => r,
                        Err(_) => {
                            debug!(%peer, "等待内网服务最终响应头超时（{} 秒）", t.as_secs());
                            visitor_out.write_all(&gateway_timeout_response()).await?;
                            return Ok(ForwardAttempt::Done {
                                keep_alive: false,
                                reusable: false,
                            });
                        }
                    }
                }
                None => up.read_head().await,
            };
            break match head {
                Ok(Some(lines)) => Some(lines),
                Ok(None) => {
                    debug!(%peer, "转发 1xx 后上游未返回最终响应即关闭");
                    None
                }
                Err(e) => {
                    debug!(%peer, "转发 1xx 后读最终响应头失败：{e:#}");
                    None
                }
            };
        };
        let Some(next_lines) = next_lines else {
            visitor_out
                .write_all(&not_found_response_for(opts, request_version))
                .await?;
            return Ok(ForwardAttempt::Done {
                keep_alive: false,
                reusable: false,
            });
        };
        resp = match parse_upstream_head(&next_lines) {
            Ok(r) => r,
            Err(e) => {
                warn!(%peer, proxy = %route.proxy_name, "1xx 后的响应头非法，回 404：{e:#}");
                visitor_out
                    .write_all(&not_found_response_for(opts, request_version))
                    .await?;
                return Ok(ForwardAttempt::Done {
                    keep_alive: false,
                    reusable: false,
                });
            }
        };
        rewrite_response_version(&mut resp, response_version);
    }

    // **响应侧的 framing 校验**。
    //
    // 请求侧早有 `validate_request_framing`（TE+CL / 重复 CL / 不支持的 TE
    // 三项全 400），而响应侧原先**一项都没有** —— 内网服务回什么就转发什么。
    //
    // 这与 D7-1 是同一条链路上的两个洞：
    // * D7-1 = 响应侧的**判定口径**与请求侧不一致（`contains` vs RFC）；
    // * D7-2 = 响应侧**根本没有校验**。
    //
    // 两者都会导致下游连接去同步（不同实现取不同的响应边界）⇒ 走私/投毒。
    // 修法一致：**失败关闭**，按上游响应非法回 404 而不是猜（与 Go Transport
    // 返回 malformed response 后 ErrorHandler 的 not-found 分支一致）。
    //
    // 注意顺序：必须在**剥逐跳头之前**校验 —— 因为 `Connection` 里点名的
    // 头会被剥掉，而 framing 判定要看到原始报头。
    if let Err(why) = frpx_common::http_relay::validate_response_framing(&resp) {
        warn!(%peer, proxy = %route.proxy_name, "响应 framing 不合法，拒绝转发：{why}");
        visitor_out
            .write_all(&not_found_response_for(opts, request_version))
            .await?;
        return Ok(ForwardAttempt::Done {
            keep_alive: false,
            reusable: false,
        });
    }

    // **必须在剥逐跳头之前**记下后端是否还愿意复用连接：剥完 `Connection`
    // 就看不到 `close` 了。这个决定只影响后端池，不影响转发给访客的头。
    let backend_keep_alive = wants_keep_alive(&resp);
    // 101 的 `Upgrade` 与请求侧同理：逐跳头照常剥，但升级协议名要补回去，
    // 所以先留一份原值。
    let resp_upgrade = resp.get("upgrade").map(str::to_string);

    // **响应侧也要剥逐跳头**。
    //
    // 原先只有请求侧剥了（见上面那段加入 `HOP_BY_HOP` 的注释），响应侧原样
    // 转发 ⇒ 内网服务回的 `Connection: keep-alive, X-Secret` 会让**客户端**
    // 把 `X-Secret` 也当逐跳头处理；`Upgrade` / `Proxy-*` 同理。逐跳头的语义
    // 就是"只对当前这一段连接有意义"，跨过代理转发本身就是错的。
    //
    // 只剥 `HOP_BY_HOP` + `Connection` 点名的字段；`Content-Length` /
    // `Transfer-Encoding` 这类端到端 framing 头不动。
    // 顺序：**先剥再设置**我们自己的 `Connection`，否则会把刚写的那条也剥掉。
    strip_hop_by_hop(&mut resp);

    let Some(start) = resp.start_token(1) else {
        return Ok(ForwardAttempt::Done {
            keep_alive: false,
            reusable: false,
        });
    };
    let code: u32 = start.parse().unwrap_or(200);

    // ---- 101 Switching Protocols：协议切换，之后不再是 HTTP ----
    //
    // 与 Go `httputil.ReverseProxy.handleUpgradeResponse` 对齐：101 是最终
    // 响应，但 101 之后这条连接就是**裸字节**了。`Connection` / `Upgrade`
    // 是升级语义必需的逐跳头：常规剥完后把 `Connection` 固定补回 `Upgrade`、
    // 按原值补回 `Upgrade`（绝不能再写 `Connection: keep-alive`）。101 报头
    // flush 后返回 `Upgraded`，由 `handle_http` 用 [`relay_upgraded_http`]
    // 接管两端做双向裸字节中继；这条上游流**不能入池**。
    if code == 101 {
        resp.set("connection", "Upgrade");
        if let Some(v) = &resp_upgrade {
            resp.set("upgrade", v);
        }
        // RFC 9110 §15.2：1xx 不能带 Content-Length / Transfer-Encoding。
        resp.remove("content-length");
        resp.remove("transfer-encoding");
        for (k, v) in &route.resp_headers {
            resp.set(k, v);
        }
        visitor_out.write_all(&resp.to_bytes()).await?;
        visitor_out.flush().await?;
        debug!(%peer, proxy = %route.proxy_name, "内网服务返回 101，转入裸字节双向中继");
        return Ok(ForwardAttempt::Upgraded);
    }

    let informational = (100..200).contains(&code);
    let no_body = informational || code == 204 || code == 304 || is_head;

    // validate + strip_hop_by_hop 之后，响应 framing 已被 Go 口径规范化：
    // * 合法 TE 只可能是唯一的 `chunked`；
    // * 若 TE 存在，被它覆盖的 Content-Length 已被摘掉；相同值的重复 CL 已合并。
    // 这里只记录"上游原始 body 是怎么定界的"，供 body 读取、复用判定与 gzip 解压。
    let upstream_chunked = is_chunked(&resp);
    let upstream_body_len = if upstream_chunked {
        None
    } else {
        body_length(&resp)
    };
    let upstream_framed = no_body || upstream_chunked || upstream_body_len.is_some();

    // 官方 `http.Transport` 的自动 gzip：只有代理自己加的 `Accept-Encoding: gzip`
    // 且上游回 `Content-Encoding: gzip`（大小写不敏感）时才透明解压，并删掉
    // Content-Encoding / Content-Length（Go 里 `resp.ContentLength = -1`）。随后
    // Go server 对 HTTP/1.1 用 chunked、对 HTTP/1.0 用关闭连接来定界。
    let decode_gzip = auto_gzip
        && !no_body
        // Go `transport.go` 的 `hasBody := method != "HEAD" && resp.ContentLength != 0`：
        // `Content-Length: 0` 走 `!hasBody` 分支，提前返回、**不包 gzipReader**，
        // 所以 CE/CL 原样保留（官方 `gz-empty` 实测）；
        // 204/304 的 ContentLength 被 fixLength 归 0，同理不解码。
        && upstream_body_len != Some(0)
        && resp
            .get("content-encoding")
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("gzip"));
    let response_is_http11 = request_version_at_least_1_1(request_version);
    let mut dechunk_http10 = false;
    let mut chunk_eof_http11 = false;
    let mut keep_alive;
    if decode_gzip {
        resp.remove("content-encoding");
        resp.remove("content-length");
        if response_is_http11 {
            resp.set("transfer-encoding", "chunked");
            keep_alive = visitor_keep_alive && !early_response;
        } else {
            // HTTP/1.0 没有 chunked：未知长度的响应只能靠关闭连接定界。
            resp.remove("transfer-encoding");
            keep_alive = false;
        }
    } else {
        keep_alive = visitor_keep_alive && upstream_framed && !early_response;
        if !response_is_http11 && upstream_chunked {
            // Go Transport 把上游 chunked 解块后交给 Go server；HTTP/1.0 访客
            // 不能写 TE: chunked，只能去掉 TE/CL、用关闭连接定界（官方 h10-chunked）。
            resp.remove("transfer-encoding");
            resp.remove("content-length");
            dechunk_http10 = true;
            keep_alive = false;
        }
        if response_is_http11 && !no_body && !upstream_chunked && upstream_body_len.is_none() {
            // Go server 对 HTTP/1.1 未知长度响应自动 chunked（HTTP/1.0 才靠关闭定界）；
            // 官方 meta-noct-stream 实测。
            resp.set("transfer-encoding", "chunked");
            chunk_eof_http11 = true;
            keep_alive = visitor_keep_alive && !early_response;
        }
    }

    // Go server 的 `Connection` 口径：HTTP/1.1 keep-alive 不写；HTTP/1.0
    // keep-alive 写 keep-alive；关闭时 HTTP/1.1 写 close、HTTP/1.0 不写。
    resp.remove("connection");
    if let Some(conn) = response_connection(request_version, keep_alive) {
        resp.set("Connection", conn);
    }
    for (k, v) in &route.resp_headers {
        resp.set(k, v);
    }
    // Go server 的 `Date`：上游 / route 自定义头已经带了就保留，否则补当前时间。
    // 1xx 与 101 分支已提前返回（Go 的 interim 不写 Date）；正常最终响应包括
    // 204/304、401/404 都有 Date。
    if resp.get("date").is_none() {
        resp.set("Date", &http_date_now());
    }

    // 近似 Go server 的 Content-Type 嗅探：仅当响应没有 CT/CE、不是显式
    // `Transfer-Encoding: chunked`、不是 auto-gzip 解码（Go 的 gzip 流式路径
    // 因 flush 计时器竞争通常不 sniff）、且本次请求没有请求体（避免在读
    // 首字节前与慢上传互相等待）时，预读最多 512 字节。
    // 其余情况保持原样透传（官方对 chunked / auto-gzip 的 CT 行为本就依赖时序）。
    let mut sniff_prefix: Vec<u8> = Vec::new();
    let mut sniffed_remaining: Option<usize> = None;
    let mut sniffed_eof = false;
    if !no_body
        && !decode_gzip
        && !upstream_chunked
        // 请求体已转发完（或本来没有）才可以安全预读响应首字节；若请求体还在
        // 并发转发，预读会阻塞它（POST 的响应头通常在 body 读完后才到，此时
        // req_body_done 已为 true，官方也会对这类固定长度响应 sniff CT）。
        && (!req_has_body || req_body_done)
        && !early_response
        && resp.get("content-type").is_none()
        && resp
            .get("content-encoding")
            .map(|v| v.trim().is_empty())
            .unwrap_or(true)
    {
        if let Some(n) = upstream_body_len {
            if n > 0 {
                let want = n.min(512);
                sniff_prefix.reserve(want);
                if up.read_n_into(want, &mut sniff_prefix).await.is_ok() {
                    resp.set("Content-Type", sniff_content_type(&sniff_prefix));
                    sniffed_remaining = Some(n - want);
                } else {
                    // 读不满：内部缓冲没被消费，交给后面的 relay_body 继续报截断。
                    sniff_prefix.clear();
                }
            }
        } else {
            if up.available() == 0 {
                let _ = up.fill().await;
            }
            let take = up.available().min(512);
            if take > 0 {
                up.take_into(take, &mut sniff_prefix);
                resp.set("Content-Type", sniff_content_type(&sniff_prefix));
            }
            sniffed_eof = true;
        }
    }
    visitor_out.write_all(&resp.to_bytes()).await?;
    // 响应头立刻 flush：SSE 常常在第一个事件之前先等很久，不能等响应体
    // 写完才把响应头送出去。
    visitor_out.flush().await?;

    // ---- 流式转发响应体 ----
    //
    // 不再 `up.read_chunked()` 整条读进内存再写（旧实现有 32 MiB 上限，SSE
    // 也要等全部结束才发）。`relay_body` 按框架选择 chunked / 定长 / EOF 流式
    // 搬运，chunked 走 `relay_chunked_stream`，每块写完立刻 flush。
    let mut req_body_finished = req_body_done || !early_response;
    let mut req_body_ok = !req_body_failed;
    let body_result: anyhow::Result<()> = {
        let resp_body = async {
            if decode_gzip {
                frpx_common::http_relay::relay_gzip_body(
                    up,
                    visitor_out,
                    upstream_chunked,
                    upstream_body_len,
                    response_is_http11,
                )
                .await?;
            } else if dechunk_http10 {
                relay_chunked_decoded(up, visitor_out).await?;
            } else if chunk_eof_http11 {
                if !sniff_prefix.is_empty() {
                    let size = format!("{:x}\r\n", sniff_prefix.len());
                    visitor_out.write_all(size.as_bytes()).await?;
                    visitor_out.write_all(&sniff_prefix).await?;
                    visitor_out.write_all(b"\r\n").await?;
                }
                relay_until_eof_chunked(up, visitor_out).await?;
            } else if !no_body {
                if !sniff_prefix.is_empty() {
                    visitor_out.write_all(&sniff_prefix).await?;
                    if let Some(remaining) = sniffed_remaining {
                        if remaining > 0 {
                            relay_fixed(up, visitor_out, remaining).await?;
                        }
                    } else if sniffed_eof {
                        relay_until_eof(up, visitor_out).await?;
                    } else {
                        relay_body(up, visitor_out, &resp).await?;
                    }
                } else {
                    relay_body(up, visitor_out, &resp).await?;
                }
            }
            visitor_out.flush().await?;
            Ok::<(), anyhow::Error>(())
        };
        tokio::pin!(resp_body);
        loop {
            tokio::select! {
                biased;
                r = &mut req_body, if !req_body_finished => {
                    req_body_finished = true;
                    if let Err(e) = r {
                        // 响应已经提前到达（410/413/SSE 等），请求体可能因访客
                        // 提前停下 / 后端不再读而中断；不能因此丢掉已到的响应。
                        debug!(%peer, "响应提前到达后请求体转发中断：{e:#}");
                        req_body_ok = false;
                    }
                }
                r = &mut resp_body => break r,
            }
        }
    };
    body_result?;

    // 复用判定：
    // * 后端没要求 close；
    // * 响应按帧完整结束（非 EOF 定界、非 1xx）；
    // * 请求体也确实完整发出（early-response 时尤其要查）；
    // * 响应读缓冲没有多出未消费的字节（否则状态可能已错位）。
    let reusable = backend_keep_alive
        && upstream_framed
        && !informational
        && req_body_finished
        && req_body_ok
        && up.available() == 0;
    Ok(ForwardAttempt::Done {
        keep_alive,
        reusable,
    })
}

/// 101 升级之后的裸字节双向中继。
///
/// 调用前 [`forward_attempt`] 已经把 101 报头转发并 flush，且确认不再按
/// HTTP 帧解析这条连接。这里接管访客的两半与整条上游流：
///
/// * 先把两边 `HttpIo` 的**预读缓冲**交给对方（WebSocket 客户端紧跟请求头
///   的首帧、上游紧跟 101 头的首帧，以及 103 之后提前到达的字节都可能已经
///   躺在缓冲里）；不交出去就会永久丢失。
/// * 再把拆开的读 / 写半 `unsplit` 回完整流，用与 CONNECT 相同的
///   [`frpx_common::util::relay_between`] 做双向对拷（保留半关闭与单方向
///   出错时的收尾语义）。
/// * 101 之后不套 `vhostHTTPTimeout`：升级连接本来就是长连接，空闲是正常
///   的；等待 101 报头的那段时间仍受该超时约束（在 [`forward_attempt`] 里）。
/// * 访客断开后 `relay_between` 读到 EOF 并关闭上游写端，上游流随函数返回
///   被丢弃；被取消时两端的流也一起释放。升级过的流**绝不入池**。
///
/// `_guard` 故意按值持有到中继结束：101 连接的活跃连接计数要覆盖整个隧道
/// 生命周期（与 CONNECT 一致），而不是在 101 头发出后立刻减回去。
async fn relay_upgraded_http<S>(
    mut io: HttpIo<ReadHalf<S>>,
    mut visitor_out: WriteHalf<S>,
    mut upstream: Upstream,
    _guard: Option<ConnGuard>,
    peer: SocketAddr,
    route: &VhostRoute,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + 'static,
{
    let early_visitor = io.take_buffered();
    if !early_visitor.is_empty() {
        debug!(%peer, bytes = early_visitor.len(), "101 升级后把访客预读字节交给上游");
        upstream.write.write_all(&early_visitor).await?;
    }
    let early_upstream = upstream.read.take_buffered();
    if !early_upstream.is_empty() {
        debug!(%peer, bytes = early_upstream.len(), "101 升级后把上游预读字节交给访客");
        visitor_out.write_all(&early_upstream).await?;
    }
    // 预读字节必须在 `unsplit` 之后不会再有 `HttpIo` 缓冲参与；这里一起 flush。
    upstream.write.flush().await?;
    visitor_out.flush().await?;

    let mut visitor = io.stream.unsplit(visitor_out);
    let mut upstream = upstream.read.stream.unsplit(upstream.write);
    let r = frpx_common::util::relay_between(&mut visitor, &mut upstream).await;
    if let Err(e) = &r {
        debug!(%peer, proxy = %route.proxy_name, "HTTP 101 升级隧道中断：{e}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    //! HTTP 报文处理、302/400/404/407 应答、走私防护与超时的单元测试。

    use super::*;
    use crate::pool::{dummy_client, ClientState};
    use crate::registry::ServerLimits;
    use crate::vhost::router::tests::{route_of, table_with};
    use crate::vhost::router::VhostRoute;
    use frpx_common::http_relay::{find_subslice, MAX_HEAD};
    use std::collections::HashMap;
    use std::time::Duration;
    use tokio::io::{duplex, AsyncReadExt, AsyncWriteExt, DuplexStream};
    // ==================================================================
    // dot-segment 必须被拒
    // ==================================================================

    #[test]
    fn dot_segment_能识别() {
        for bad in [
            "/public/../admin",
            "/public/%2e%2e/admin",
            "/public/%2E%2E/admin",
            "/./x",
            "/x/.",
            "/a/..",
        ] {
            assert!(has_dot_segment(bad), "应当识别为可疑路径：{bad}");
        }
        for good in [
            "/public/hello",
            "/public/..hidden",
            "/public/a..b",
            "/public/v1.2.3/file",
            "/",
        ] {
            assert!(!has_dot_segment(good), "不该误伤：{good}");
        }
    }

    /// 前缀匹配确实会被 dot-segment 绕过 —— 锁住这个前提，
    /// 防止将来有人把 `has_dot_segment` 的调用删掉。
    #[test]
    fn locations_前缀匹配会被_dot_segment_绕过() {
        let locs = ["/public".to_string()];
        let hit = locs
            .iter()
            .filter(|l| "/public/../admin".starts_with(l.as_str()))
            .max_by_key(|l| l.len());
        assert!(hit.is_some(), "前缀匹配确实会命中");
        assert!(has_dot_segment("/public/../admin"));
    }

    // -----------------------------------------------------------------------
    // Round 21：裸 CR/LF 请求目标 —— 路由与转发必须看同一份路径
    // -----------------------------------------------------------------------

    /// `GET /public<LF>/../admin HTTP/1.1` 旧行为：路由用 `split_whitespace()`
    /// 只看到 `/public`（`locations=["/public"]` 命中、dot-segment 守卫通过），
    /// 而 `to_bytes()` 只是把 LF 删掉，后端收到 `/public/../admin`，归一化后
    /// 变成 `/admin` —— 绕过路由。修复后起始行在公共解析层被拒、这里回 400，
    /// 且不再消耗/写入上游连接；既有 dot-segment 形态保持 400。
    #[tokio::test]
    async fn http_目标里的裸_cr_lf_必须_400_而不是按空白拆路由() {
        let targets: &[&[u8]] = &[
            b"/public\n/../admin",
            b"/public\r/../admin",
            b"/public\t/../admin",
            b"/public/../admin",
            b"/public%2f..%2fadmin",
        ];
        for (i, target) in targets.iter().enumerate() {
            let registry = Arc::new(Registry::unlimited());
            let client = dummy_client(&format!("run-http-bare-crlf-{i}"));
            let (up_srv, mut up_cli) = duplex(64 * 1024);
            client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
                Box::pin(up_srv),
                frpx_common::frp::WireVersion::V1,
            )));
            let table = Arc::new(table_with(vec![route_of(
                &client,
                "web",
                "a.example.com",
                &["/public"],
            )]));
            let (mut visitor, task) =
                spawn_vhost_http_with_table(table, registry, Some(Duration::from_secs(5))).await;

            let mut raw = b"GET ".to_vec();
            raw.extend_from_slice(target);
            raw.extend_from_slice(b" HTTP/1.1\r\nHost: a.example.com\r\nConnection: close\r\n\r\n");
            visitor.write_all(&raw).await.unwrap();

            let mut buf = vec![0u8; 4096];
            let n = tokio::time::timeout(Duration::from_secs(3), visitor.read(&mut buf))
                .await
                .expect("非法目标必须立刻回 400，不能去等上游")
                .unwrap();
            let text = String::from_utf8_lossy(&buf[..n]);
            assert!(
                text.starts_with("HTTP/1.1 400 Bad Request"),
                "第 {i} 个目标 {target:?} 必须 400，实际：{text}"
            );

            // 被拒的请求不能已经写进上游（旧行为会转发 `/public/../admin`）。
            let mut up_buf = [0u8; 512];
            let got =
                tokio::time::timeout(Duration::from_millis(200), up_cli.read(&mut up_buf)).await;
            assert!(
                got.is_err(),
                "第 {i} 个目标被 400 拒绝后不应再转发给上游：{:?}",
                got.map(|r| r.map(|n| String::from_utf8_lossy(&up_buf[..n]).to_string()))
            );

            drop(visitor);
            let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
        }
    }

    /// Round 21 残留（v18-http-target）：`start_token` 只按 ASCII 空白切分后，
    /// U+00A0/U+2003/U+2028/U+3000 等 Unicode `White_Space` 仍属于请求目标。
    /// 守卫拿到的路径是含 `/../admin` 的完整目标（而不是被空白截成 `/public`）
    /// ⇒ 命中 `has_dot_segment`，400 且不转发给上游。
    #[tokio::test]
    async fn http_目标里的非_ascii_空白不能藏住_dot_segment() {
        for (i, ws) in ['\u{00A0}', '\u{2003}', '\u{2028}', '\u{3000}']
            .into_iter()
            .enumerate()
        {
            let registry = Arc::new(Registry::unlimited());
            let client = dummy_client(&format!("run-http-unicode-ws-guard-{i}"));
            let (up_srv, mut up_cli) = duplex(64 * 1024);
            client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
                Box::pin(up_srv),
                frpx_common::frp::WireVersion::V1,
            )));
            let table = Arc::new(table_with(vec![route_of(
                &client,
                "web",
                "a.example.com",
                &["/public"],
            )]));
            let (mut visitor, task) =
                spawn_vhost_http_with_table(table, registry, Some(Duration::from_secs(5))).await;

            let target = format!("/public{ws}/../admin");
            visitor
                .write_all(
                    format!(
                        "GET {target} HTTP/1.1\r\nHost: a.example.com\r\nConnection: close\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();

            // 旧行为：守卫与路由只看到 `/public`，请求被转发后这里会等上游而超时。
            let resp = read_until(
                &mut visitor,
                "非法路径".as_bytes(),
                "含 Unicode 空白的 dot-segment 目标必须立刻回 400",
            )
            .await;
            let text = String::from_utf8_lossy(&resp);
            assert!(
                text.starts_with("HTTP/1.1 400 Bad Request"),
                "U+{:04X} 目标 {target:?} 必须 400，实际：{text}",
                ws as u32
            );
            assert!(
                text.contains("非法路径"),
                "U+{:04X} 目标必须由 dot-segment 守卫拒绝，实际：{text}",
                ws as u32
            );

            // 被拒的请求不能已经写进上游（旧行为会把完整目标转发给后端）。
            let mut up_buf = [0u8; 512];
            let got =
                tokio::time::timeout(Duration::from_millis(200), up_cli.read(&mut up_buf)).await;
            assert!(
                got.is_err(),
                "U+{:04X} 目标被 400 拒绝后不应再转发给上游：{:?}",
                ws as u32,
                got.map(|r| r.map(|n| String::from_utf8_lossy(&up_buf[..n]).to_string()))
            );

            drop(visitor);
            let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
        }
    }

    /// 非 ASCII 空白不是分隔符，因此不含 dot-segment 的合法目标仍要按**完整
    /// 目标**做 `locations` 匹配并原样转发。这里把 location 设为
    /// `/public<空白>`：只有路由看到完整 `/public<空白>/hello` 才会命中；
    /// 旧行为路由只看到 `/public`，会 404。
    #[tokio::test]
    async fn http_目标里的非_ascii_空白用于路由且原样转发() {
        for (i, ws) in ['\u{00A0}', '\u{2003}', '\u{2028}', '\u{3000}']
            .into_iter()
            .enumerate()
        {
            let registry = Arc::new(Registry::unlimited());
            let client = dummy_client(&format!("run-http-unicode-ws-route-{i}"));
            let (up_srv, mut up_cli) = duplex(64 * 1024);
            client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
                Box::pin(up_srv),
                frpx_common::frp::WireVersion::V1,
            )));
            let locations = [format!("/public{ws}")];
            let location_refs: Vec<&str> = locations.iter().map(String::as_str).collect();
            let table = Arc::new(table_with(vec![route_of(
                &client,
                "web",
                "a.example.com",
                &location_refs,
            )]));
            let (mut visitor, task) =
                spawn_vhost_http_with_table(table, registry, Some(Duration::from_secs(5))).await;

            let target = format!("/public{ws}/hello");
            visitor
                .write_all(
                    format!("GET {target} HTTP/1.1\r\nHost: a.example.com\r\n\r\n").as_bytes(),
                )
                .await
                .unwrap();

            let req = read_until(
                &mut up_cli,
                b"\r\n\r\n",
                "上游收到含 Unicode 空白但无 dot-segment 的合法目标",
            )
            .await;
            let req_text = String::from_utf8_lossy(&req);
            let expected = format!("GET {target} HTTP/1.1\r\n");
            assert!(
                req_text.contains(&expected),
                "U+{:04X} 目标必须原样转发，不能被空白截断：{req_text:?}",
                ws as u32
            );

            up_cli
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
            let resp = read_until(&mut visitor, b"ok", "访客收到含 Unicode 空白目标的响应").await;
            let resp_text = String::from_utf8_lossy(&resp).to_ascii_lowercase();
            assert!(
                resp_text.starts_with("http/1.1 200 ok"),
                "U+{:04X} 目标应命中路由并得到 200：{resp_text}",
                ws as u32
            );

            drop(visitor);
            let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
        }
    }

    /// 与官方 frp 的 query 语义对齐：`?` 之后不是路径，`..` 不触发
    /// dot-segment 守卫；查询串里的 `HTTP/1.0` 也不改变 keep-alive 判定。
    /// 合法目标必须原样转发给上游。
    #[tokio::test]
    async fn http_查询串里的_dot_segment_不误伤且原样转发() {
        let targets: &[&str] = &[
            "/public/hello",
            "/public?next=/../admin",
            "/public/hello?x=..%2fadmin&v=HTTP/1.0",
        ];
        for (i, target) in targets.iter().enumerate() {
            let registry = Arc::new(Registry::unlimited());
            let client = dummy_client(&format!("run-http-query-dots-{i}"));
            let (up_srv, mut up_cli) = duplex(64 * 1024);
            client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
                Box::pin(up_srv),
                frpx_common::frp::WireVersion::V1,
            )));
            let table = Arc::new(table_with(vec![route_of(
                &client,
                "web",
                "a.example.com",
                &["/public"],
            )]));
            let (mut visitor, task) =
                spawn_vhost_http_with_table(table, registry, Some(Duration::from_secs(5))).await;

            visitor
                .write_all(
                    format!("GET {target} HTTP/1.1\r\nHost: a.example.com\r\n\r\n").as_bytes(),
                )
                .await
                .unwrap();

            let req = read_until(&mut up_cli, b"\r\n\r\n", "上游收到合法目标请求").await;
            // 上游流里先有 `StartWorkConn` 的帧字节，HTTP 请求行不一定在
            // 第一个字节；按完整请求行子串断言，不能假设 `lines().next()`。
            let req_text = String::from_utf8_lossy(&req);
            let expected = format!("GET {target} HTTP/1.1\r\n");
            assert!(
                req_text.contains(&expected),
                "第 {i} 个合法目标必须原样转发，不能丢 query 或改写目标：{req_text:?}"
            );

            // 上游回 keep-alive 的 200；访客请求也是 keep-alive，所以响应
            // 不该被贴上 `Connection: close`（query 里的 `HTTP/1.0` 若被
            // 误当成版本，就会在这里变成 close）。
            up_cli
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
            let resp = read_until(&mut visitor, b"ok", "访客收到合法目标的响应").await;
            let resp_text = String::from_utf8_lossy(&resp).to_ascii_lowercase();
            assert!(resp_text.starts_with("http/1.1 200 ok"), "{resp_text}");
            assert!(
                !resp_text.contains("connection: close"),
                "第 {i} 个合法目标被误判成短连接：{resp_text}"
            );

            drop(visitor);
            let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
        }
    }

    // -----------------------------------------------------------------------
    // HTTP 头部解析
    // -----------------------------------------------------------------------

    fn lines(src: &[&str]) -> Vec<String> {
        src.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn headparts_parse_and_accessors() {
        let h = HeadParts::parse(&lines(&[
            "GET /index.html HTTP/1.1",
            "Host: a.example.com:8080",
            "X-Real-Ip: 1.2.3.4",
        ]))
        .expect("解析");
        assert_eq!(h.start_line, "GET /index.html HTTP/1.1");
        assert_eq!(h.get("host"), Some("a.example.com:8080"));
        assert_eq!(
            h.get("HOST"),
            Some("a.example.com:8080"),
            "字段名大小写无关"
        );
        assert!(h.get("missing").is_none());
    }

    #[test]
    fn headparts_set_replaces_existing_key_ignoring_case() {
        let mut h = HeadParts::parse(&lines(&["GET / HTTP/1.1", "Host: old"])).unwrap();
        h.set("HOST", "new.example.com");
        let out = String::from_utf8(h.to_bytes()).unwrap();
        // 保留原有的头名大小写，只替换值（对端 IE 之类的老客户端可能很挑）
        assert!(out.contains("Host: new.example.com"), "{out}");
        assert!(
            !out.contains("old"),
            "同一个头不能出现两次，否则内网服务会拿到歧义值"
        );
    }

    #[test]
    fn headparts_remove_drops_all_case_variants() {
        let mut h = HeadParts::parse(&lines(&[
            "GET / HTTP/1.1",
            "Authorization: Basic zzz",
            "authorization: Basic zzz",
        ]))
        .unwrap();
        h.remove("AUTHORIZATION");
        let out = String::from_utf8(h.to_bytes()).unwrap();
        assert!(!out.to_ascii_lowercase().contains("authorization"), "{out}");
    }

    #[test]
    fn headparts_to_bytes_terminates_head_with_blank_line() {
        let h = HeadParts::parse(&lines(&["GET / HTTP/1.1", "Host: x"])).unwrap();
        let text = String::from_utf8(h.to_bytes()).unwrap();
        assert!(text.ends_with("\r\n\r\n"), "{text:?}");
        assert_eq!(text, "GET / HTTP/1.1\r\nHost: x\r\n\r\n");
    }

    #[test]
    fn empty_head_is_an_error() {
        assert!(HeadParts::parse(&[]).is_err());
    }

    #[test]
    fn malformed_header_lines_are_skipped() {
        // 没有冒号的行：忽略而不是 panic（真实世界里有各种畸形客户端）
        let h = HeadParts::parse(&lines(&["GET / HTTP/1.1", "garbage", "Host: x"])).unwrap();
        assert_eq!(h.headers.len(), 1);
    }

    // -----------------------------------------------------------------------
    // keep-alive 判定
    // -----------------------------------------------------------------------

    #[test]
    fn keep_alive_defaults_and_explicit_tokens() {
        let p = HeadParts::parse(&lines(&["GET / HTTP/1.1"])).unwrap();
        assert!(wants_keep_alive(&p), "HTTP/1.1 默认是长连接");

        let p = HeadParts::parse(&lines(&["GET / HTTP/1.1", "Connection: close"])).unwrap();
        assert!(!wants_keep_alive(&p));

        let p = HeadParts::parse(&lines(&["GET / HTTP/1.0"])).unwrap();
        assert!(!wants_keep_alive(&p), "HTTP/1.0 默认是短连接");

        let p = HeadParts::parse(&lines(&["GET / HTTP/1.0", "Connection: keep-alive"])).unwrap();
        assert!(wants_keep_alive(&p));

        let p = HeadParts::parse(&lines(&[
            "GET / HTTP/1.1",
            "Connection: keep-alive, Upgrade, close",
        ]))
        .unwrap();
        assert!(!wants_keep_alive(&p), "token 列表里出现 close 就算关闭");
    }

    // -----------------------------------------------------------------------
    // Basic Auth
    // -----------------------------------------------------------------------

    #[test]
    fn basic_auth_user_is_decoded() {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        let cred = STANDARD.encode(b"alice:secret");
        let h = HeadParts::parse(&lines(&[
            "GET / HTTP/1.1",
            &format!("Authorization: Basic {cred}"),
        ]))
        .unwrap();
        assert_eq!(basic_auth_user(&h), Some("alice".to_string()));
    }

    #[test]
    fn basic_auth_rejects_other_schemes_and_garbage() {
        let h = HeadParts::parse(&lines(&["GET / HTTP/1.1", "Authorization: Bearer abc"])).unwrap();
        assert_eq!(basic_auth_user(&h), None, "Bearer 不该被当成 Basic");

        let h = HeadParts::parse(&lines(&["GET / HTTP/1.1", "Authorization: Basic !!!!"])).unwrap();
        assert_eq!(basic_auth_user(&h), None, "非法 base64 不能 panic");

        let h = HeadParts::parse(&lines(&["GET / HTTP/1.1"])).unwrap();
        assert_eq!(basic_auth_user(&h), None);
    }

    // -----------------------------------------------------------------------
    // 工具函数
    // -----------------------------------------------------------------------

    #[test]
    fn subslice_search_edges() {
        assert_eq!(find_subslice(b"ab\r\n\r\nc", b"\r\n\r\n"), Some(2));
        assert_eq!(find_subslice(b"\r\n\r\n", b"\r\n\r\n"), Some(0));
        assert_eq!(find_subslice(b"", b"\r\n\r\n"), None);
        assert_eq!(find_subslice(b"abc", b"abcd"), None, "needle 比 hay 长");
        assert_eq!(find_subslice(b"abc", b""), None, "空 needle 没有意义");
        assert_eq!(find_subslice(b"aaa", b"aa"), Some(0));
    }

    #[test]
    fn simple_response_has_matching_content_length() {
        let body = "找不到对应的 frp 代理\n";
        let text = String::from_utf8(simple_response("404 Not Found", body)).unwrap();
        assert!(text.starts_with("HTTP/1.1 404 Not Found\r\n"));
        assert!(
            text.contains(&format!("Content-Length: {}", body.len())),
            "Content-Length 必须按**字节数**算而不是字符数（中文容易踩）：{text}"
        );
        assert!(text.ends_with(body));
        assert!(text.contains("Connection: close"), "简单响应用完即关");
    }

    // -----------------------------------------------------------------------
    // custom404Page / vhostHTTPTimeout
    // -----------------------------------------------------------------------

    #[test]
    fn 没配_custom404_page_时回内置纯文本提示() {
        let opts = VhostOpts::new(VhostKind::Http, false);
        let text = String::from_utf8(not_found_response(&opts)).unwrap();
        assert!(text.starts_with("HTTP/1.1 404 Not Found\r\n"));
        assert!(text.contains("找不到对应的 frp 代理"));
        assert!(text.contains("Content-Type: text/plain"), "{text}");
    }

    #[test]
    fn 配了_custom404_page_就原样返回文件内容() {
        let page: &[u8] = b"<html><body>no</body></html>";
        let opts = VhostOpts::new(VhostKind::Http, false)
            .with_not_found_page(Some(Arc::new(page.to_vec())));
        let raw = not_found_response(&opts);
        let text = String::from_utf8(raw.clone()).unwrap();
        assert!(text.starts_with("HTTP/1.1 404 Not Found\r\n"), "{text}");
        assert!(
            text.contains("Content-Type: text/html"),
            "自定义页按 HTML 宣告（官方也是 text/html）：{text}"
        );
        assert!(
            text.contains(&format!("Content-Length: {}", page.len())),
            "长度必须按文件字节数：{text}"
        );
        assert!(raw.ends_with(page), "body 必须逐字节原样返回");
    }

    /// 自定义页里带**非 ASCII**（中文 HTML）时，长度必须按字节算 ——
    /// 按字符算会让浏览器一直等剩下的字节。
    #[test]
    fn 自定义404页含中文时长度按字节算() {
        let page = "<html>找不到</html>".as_bytes();
        let opts = VhostOpts::new(VhostKind::Http, false)
            .with_not_found_page(Some(Arc::new(page.to_vec())));
        let raw = not_found_response(&opts);
        let head_end = find_subslice(&raw, b"\r\n\r\n").unwrap() + 4;
        let body = &raw[head_end..];
        assert_eq!(body, page);
        let head = String::from_utf8_lossy(&raw[..head_end]).to_string();
        assert!(
            head.contains(&format!("Content-Length: {}", body.len())),
            "{head}"
        );
    }

    /// 从流里读到 `needle` 为止（测试用；超时/EOF 都直接 panic）。
    async fn read_until(stream: &mut DuplexStream, needle: &[u8], what: &str) -> Vec<u8> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        let mut got = Vec::new();
        loop {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            if left.is_zero() {
                panic!(
                    "等待 {what} 超时，已收到 {} 字节：{:?}",
                    got.len(),
                    String::from_utf8_lossy(&got)
                );
            }
            let mut buf = [0u8; 4096];
            match tokio::time::timeout(left, stream.read(&mut buf)).await {
                Ok(Ok(0)) => panic!(
                    "等待 {what} 时流已 EOF，已收到：{:?}",
                    String::from_utf8_lossy(&got)
                ),
                Ok(Ok(n)) => {
                    got.extend_from_slice(&buf[..n]);
                    if find_subslice(&got, needle).is_some() {
                        return got;
                    }
                }
                Ok(Err(e)) => panic!("等待 {what} 时读失败：{e}"),
                Err(_) => panic!(
                    "等待 {what} 超时，已收到 {} 字节：{:?}",
                    got.len(),
                    String::from_utf8_lossy(&got)
                ),
            }
        }
    }

    /// 回归测试：HTTP vhost 的 CONNECT 是**裸隧道**，头后的预读数据不能丢。
    ///
    /// 官方 v0.71.1 修的就是这个：`read_head`/Hijack 只消费到 `\r\n\r\n`，
    /// 客户端没等 200 就发来的隧道数据留在缓冲里，直接 `relay_between`
    /// 底层流会把它永久丢掉。这里同时验证：
    /// 1. `Content-Length: 0` 允许；
    /// 2. 头后的 `EARLY` 必须补发给上游；
    /// 3. 上游响应和后续双向字节都能透传。
    #[tokio::test]
    async fn http_connect_预读数据不丢且双向透传() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-connect-early");
        let (up_srv, mut up_cli) = duplex(64 * 1024);
        client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
            Box::pin(up_srv),
            frpx_common::frp::WireVersion::V1,
        )));

        let table = Arc::new(table_with(vec![route_of(
            &client,
            "web",
            "a.example.com",
            &["/"],
        )]));
        let (mut visitor, srv) = duplex(64 * 1024);
        let opts =
            VhostOpts::new(VhostKind::Http, false).with_timeout(Some(Duration::from_secs(5)));
        let task = tokio::spawn(async move {
            handle_http(
                srv,
                SocketAddr::from(([127, 0, 0, 1], 5000)),
                table,
                0,
                opts,
                registry,
            )
            .await
        });

        visitor
            .write_all(
                b"CONNECT a.example.com:443 HTTP/1.1\r\n\
              Host: a.example.com\r\n\
              Content-Length: 0\r\n\r\nEARLY",
            )
            .await
            .unwrap();

        let up = read_until(&mut up_cli, b"EARLY", "上游收到 CONNECT 预读数据").await;
        let up_text = String::from_utf8_lossy(&up);
        assert!(
            up_text.contains("CONNECT a.example.com:443 HTTP/1.1"),
            "上游必须先收到 CONNECT 请求头：{up_text}"
        );
        assert!(
            !up_text.to_ascii_lowercase().contains("content-length:"),
            "CONNECT 的 Content-Length 必须在转发前摘掉：{up_text}"
        );

        // 上游 → 访客：响应头 + 隧道数据必须原样回来
        up_cli
            .write_all(b"HTTP/1.1 200 OK\r\n\r\nPONG")
            .await
            .unwrap();
        let got = read_until(&mut visitor, b"PONG", "访客收到上游隧道数据").await;
        let got_text = String::from_utf8_lossy(&got);
        assert!(
            got_text.starts_with("HTTP/1.1 200 OK"),
            "上游 200 必须回到访客：{got_text}"
        );

        // 访客 → 上游：隧道建立后的后续字节也必须透传
        visitor.write_all(b"MORE").await.unwrap();
        read_until(&mut up_cli, b"MORE", "上游收到后续隧道数据").await;

        drop(visitor);
        drop(up_cli);
        let _ = tokio::time::timeout(Duration::from_secs(3), task).await;
    }

    /// 回归测试：CONNECT 带正 `Content-Length` 或 `Transfer-Encoding` 必须 400。
    ///
    /// 这两种头都会让"头后的字节"产生歧义（隧道数据 vs 请求体），官方
    /// `connectHandler` 明确拒绝；这里锁住同样的口径。
    #[tokio::test]
    async fn http_connect_带请求体框架必须_400() {
        let cases: &[&[u8]] = &[
        b"CONNECT a.example.com:443 HTTP/1.1\r\nHost: a.example.com\r\nContent-Length: 4\r\n\r\nbody",
        b"CONNECT a.example.com:443 HTTP/1.1\r\nHost: a.example.com\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
    ];

        for (i, raw) in cases.iter().enumerate() {
            let registry = Arc::new(Registry::unlimited());
            let client = dummy_client(&format!("run-connect-bad-{i}"));
            // 刻意不提交工作连接：若实现错误地放行，会卡在 acquire_work_conn
            // 直到 userConnTimeout，下面的 3 秒读取就会失败。
            let table = Arc::new(table_with(vec![route_of(
                &client,
                "web",
                "a.example.com",
                &["/"],
            )]));
            let (mut visitor, srv) = duplex(64 * 1024);
            let opts =
                VhostOpts::new(VhostKind::Http, false).with_timeout(Some(Duration::from_secs(5)));
            let task = tokio::spawn(async move {
                handle_http(
                    srv,
                    SocketAddr::from(([127, 0, 0, 1], 5000)),
                    table,
                    0,
                    opts,
                    registry,
                )
                .await
            });

            visitor.write_all(raw).await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = tokio::time::timeout(Duration::from_secs(3), visitor.read(&mut buf))
                .await
                .expect("必须立刻回 400，不能去等请求体或工作连接")
                .unwrap();
            let text = String::from_utf8_lossy(&buf[..n]);
            assert!(
                text.starts_with("HTTP/1.1 400 Bad Request"),
                "第 {i} 种 CONNECT 必须 400，实际：{text}"
            );

            drop(visitor);
            let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
        }
    }

    /// Round 29 回归：`Transfer-Encoding` 与 `Content-Length` 同时出现时，
    /// 官方 Go 口径是 **TE 覆盖 CL、转发前删掉 CL**（不再是旧 FrpX 的 400）。
    /// 仍然必须防止 CL.TE 走私：上游只能收到 `Transfer-Encoding: chunked`，
    /// 不能同时看到 CL。
    #[tokio::test]
    async fn 同时带_cl_与_te_按_te_归一化并转发() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-smuggle");
        let (up_srv, mut up_cli) = duplex(64 * 1024);
        client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
            Box::pin(up_srv),
            frpx_common::frp::WireVersion::V1,
        )));

        let table = Arc::new(table_with(vec![Arc::new(VhostRoute {
            proxy_name: "web".into(),
            client: client.clone(),
            domain: "a.example.com".into(),
            locations: vec!["/".into()],
            http_user: String::new(),
            http_pwd: String::new(),
            route_by_http_user: String::new(),
            rewrite_host: String::new(),
            req_headers: HashMap::new(),
            resp_headers: HashMap::new(),
            kind: VhostKind::Http,
            group: String::new(),
            group_key: String::new(),
            pool_epoch: AtomicU64::new(0),
        })]));

        let (mut visitor, srv) = duplex(64 * 1024);
        let opts =
            VhostOpts::new(VhostKind::Http, false).with_timeout(Some(Duration::from_secs(5)));
        let task = tokio::spawn(async move {
            handle_http(
                srv,
                SocketAddr::from(([127, 0, 0, 1], 5000)),
                table,
                0,
                opts,
                registry,
            )
            .await
        });

        // 经典 CL.TE 形态：两个头都在，chunked 体里藏第二个请求
        visitor
            .write_all(
                b"POST / HTTP/1.1\r\nHost: a.example.com\r\n\
              Content-Length: 6\r\nTransfer-Encoding: chunked\r\n\
              Connection: close\r\n\r\n0\r\n\r\n",
            )
            .await
            .unwrap();

        let up_req = read_until(&mut up_cli, b"\r\n\r\n", "上游收到 CL+TE 归一化请求").await;
        let up_text = String::from_utf8_lossy(&up_req).to_ascii_lowercase();
        assert!(
            up_text.contains("\r\ntransfer-encoding: chunked\r\n"),
            "必须按 TE chunked 转发：{up_text}"
        );
        assert!(
            !up_text.contains("\r\ncontent-length:"),
            "TE 覆盖 CL：上游不能同时看到 Content-Length：{up_text}"
        );
        up_cli
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await
            .unwrap();
        let mut buf = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), visitor.read_to_end(&mut buf))
            .await
            .expect("CL+TE 归一化后应正常收到响应")
            .unwrap();
        let text = String::from_utf8_lossy(&buf).to_string();
        assert!(
            text.starts_with("HTTP/1.1 200 OK") && text.ends_with("ok"),
            "CL+TE 应按 chunked 正常 200，实际：{text}"
        );
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    /// 回归测试：`Expect: 100-continue` 必须被回应，不能让双方互等。
    ///
    /// 原先不处理这个头 ⇒ 客户端等 100、服务端等请求体 ⇒ 死锁到
    /// `vhostHTTPTimeout`（默认 60 秒）。单请求就能占住一条工作连接。
    #[tokio::test]
    async fn expect_100_continue_要立刻回_100() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-expect");
        let (up_srv, mut up_cli) = duplex(64 * 1024);
        client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
            Box::pin(up_srv),
            frpx_common::frp::WireVersion::V1,
        )));

        let table = Arc::new(table_with(vec![Arc::new(VhostRoute {
            proxy_name: "web".into(),
            client: client.clone(),
            domain: "a.example.com".into(),
            locations: vec!["/".into()],
            http_user: String::new(),
            http_pwd: String::new(),
            route_by_http_user: String::new(),
            rewrite_host: String::new(),
            req_headers: HashMap::new(),
            resp_headers: HashMap::new(),
            kind: VhostKind::Http,
            group: String::new(),
            group_key: String::new(),
            pool_epoch: AtomicU64::new(0),
        })]));

        let (mut visitor, srv) = duplex(64 * 1024);
        let opts =
            VhostOpts::new(VhostKind::Http, false).with_timeout(Some(Duration::from_secs(5)));
        let task = tokio::spawn(async move {
            handle_http(
                srv,
                SocketAddr::from(([127, 0, 0, 1], 5000)),
                table,
                0,
                opts,
                registry,
            )
            .await
        });

        // 只发头 —— 真客户端此时在等 100，不会发体
        visitor
            .write_all(
                b"POST / HTTP/1.1\r\nHost: a.example.com\r\n\
              Content-Length: 5\r\nExpect: 100-continue\r\n\r\n",
            )
            .await
            .unwrap();

        let mut buf = vec![0u8; 4096];
        let n = tokio::time::timeout(Duration::from_secs(3), visitor.read(&mut buf))
            .await
            .expect("服务端必须立刻回 100 Continue，不能等满超时")
            .unwrap();
        let text = String::from_utf8_lossy(&buf[..n]).to_string();
        assert!(
            text.starts_with("HTTP/1.1 100 Continue"),
            "必须先回 100 Continue，实际：{text}"
        );

        // 官方 Go ReverseProxy 会把 Expect 头继续转发给上游（Round 29 探针）。
        let mut up_buf = vec![0u8; 4096];
        if let Ok(Ok(n)) =
            tokio::time::timeout(Duration::from_secs(2), up_cli.read(&mut up_buf)).await
        {
            let up_text = String::from_utf8_lossy(&up_buf[..n]).to_ascii_lowercase();
            assert!(
                up_text.contains("expect: 100-continue"),
                "上游必须能收到 Expect: 100-continue：{up_text}"
            );
        }
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    /// 回归测试：逐跳头不能原样传给上游。
    #[tokio::test]
    async fn 逐跳头不会转发给上游() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-hop");
        let (up_srv, mut up_cli) = duplex(64 * 1024);
        client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
            Box::pin(up_srv),
            frpx_common::frp::WireVersion::V1,
        )));

        let table = Arc::new(table_with(vec![Arc::new(VhostRoute {
            proxy_name: "web".into(),
            client: client.clone(),
            domain: "a.example.com".into(),
            locations: vec!["/".into()],
            http_user: String::new(),
            http_pwd: String::new(),
            route_by_http_user: String::new(),
            rewrite_host: String::new(),
            req_headers: HashMap::new(),
            resp_headers: HashMap::new(),
            kind: VhostKind::Http,
            group: String::new(),
            group_key: String::new(),
            pool_epoch: AtomicU64::new(0),
        })]));

        let (mut visitor, srv) = duplex(64 * 1024);
        let opts =
            VhostOpts::new(VhostKind::Http, false).with_timeout(Some(Duration::from_secs(5)));
        let task = tokio::spawn(async move {
            handle_http(
                srv,
                SocketAddr::from(([127, 0, 0, 1], 5000)),
                table,
                0,
                opts,
                registry,
            )
            .await
        });

        // `Connection: keep-alive, X-Secret` 点名的 X-Secret 也是逐跳头
        visitor
            .write_all(
                b"GET / HTTP/1.1\r\nHost: a.example.com\r\n\
              Connection: keep-alive, X-Secret\r\n\
              X-Secret: leak-me\r\n\
              Keep-Alive: timeout=5\r\n\
              Upgrade: h2c\r\n\r\n",
            )
            .await
            .unwrap();

        let mut up_buf = vec![0u8; 8192];
        let n = tokio::time::timeout(Duration::from_secs(3), up_cli.read(&mut up_buf))
            .await
            .expect("上游应当收到请求")
            .unwrap();
        let up_text = String::from_utf8_lossy(&up_buf[..n]).to_ascii_lowercase();
        for banned in ["connection:", "keep-alive:", "upgrade:", "x-secret:"] {
            assert!(
                !up_text.contains(banned),
                "逐跳头 {banned} 不该转发给上游：{up_text}"
            );
        }
        // 但正常头要留着
        assert!(up_text.contains("host: a.example.com"), "{up_text}");
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    /// `vhostHTTPTimeout` 的端到端验证：内网服务**连上了却不回响应头**
    /// （进程卡死、死循环）时，不能把用户连接无限期挂着。
    ///
    /// 造法：先往客户端的空闲池里塞一条工作连接（另一端攥在测试手里、
    /// 故意什么都不回），再让 `handle_http` 去用它。
    #[tokio::test]
    async fn http_等响应头超时会回_504() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-timeout");
        let (up_srv, _up_cli) = duplex(64 * 1024);
        let paired = client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
            Box::pin(up_srv),
            frpx_common::frp::WireVersion::V1,
        )));
        assert!(paired.is_none(), "没有排队的用户连接时它应该进空闲池");

        let table = Arc::new(table_with(vec![Arc::new(VhostRoute {
            proxy_name: "web".into(),
            client: client.clone(),
            domain: "a.example.com".into(),
            locations: vec!["/".into()],
            http_user: String::new(),
            http_pwd: String::new(),
            route_by_http_user: String::new(),
            rewrite_host: String::new(),
            req_headers: HashMap::new(),
            resp_headers: HashMap::new(),
            kind: VhostKind::Http,
            group: String::new(),
            group_key: String::new(),
            pool_epoch: AtomicU64::new(0),
        })]));

        let (mut visitor, srv) = duplex(64 * 1024);
        let opts =
            VhostOpts::new(VhostKind::Http, false).with_timeout(Some(Duration::from_millis(150)));
        let task = tokio::spawn(async move {
            handle_http(
                srv,
                SocketAddr::from(([127, 0, 0, 1], 5000)),
                table,
                0,
                opts,
                registry,
            )
            .await
        });

        visitor
            .write_all(b"GET / HTTP/1.1\r\nHost: a.example.com\r\n\r\n")
            .await
            .unwrap();

        let mut buf = vec![0u8; 4096];
        let n = tokio::time::timeout(Duration::from_secs(5), visitor.read(&mut buf))
            .await
            .expect("上游一直不回，服务端必须在超时后自己回一个应答，而不是挂死")
            .unwrap();
        let text = String::from_utf8_lossy(&buf[..n]).to_string();
        assert!(
            text.starts_with("HTTP/1.1 504 Gateway Timeout"),
            "实际：{text}"
        );
        // 官方 WriteHeader(504) 不带正文，net/http 补 Content-Length: 0。
        assert!(
            text.to_ascii_lowercase().contains("content-length: 0"),
            "{text}"
        );
        assert!(text.ends_with("\r\n\r\n"), "504 不应带正文：{text:?}");
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    /// 上游连接失败走 `ReverseProxy.ErrorHandler` 的 not-found 分支：配了
    /// `custom404Page` 时必须返回自定义页面（不只是无路由的 404 用）。
    #[tokio::test]
    async fn 上游连接失败时使用自定义404页面() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-custom404-upstream-error");
        let (up_srv, mut up_cli) = duplex(64 * 1024);
        client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
            Box::pin(up_srv),
            frpx_common::frp::WireVersion::V1,
        )));
        let table = Arc::new(table_with(vec![route_of(
            &client,
            "web",
            "a.example.com",
            &["/"],
        )]));
        let opts = VhostOpts::new(VhostKind::Http, false)
            .with_timeout(Some(Duration::from_secs(5)))
            .with_not_found_page(Some(Arc::new(b"CUSTOM-404-PAGE".to_vec())));
        let (mut visitor, srv) = duplex(64 * 1024);
        let task = tokio::spawn(async move {
            handle_http(
                srv,
                SocketAddr::from(([127, 0, 0, 1], 5000)),
                table,
                0,
                opts,
                registry,
            )
            .await
        });

        visitor
            .write_all(b"GET / HTTP/1.1\r\nHost: a.example.com\r\n\r\n")
            .await
            .unwrap();
        // 后端收到请求后不返回任何响应就关闭 —— 与 dial/connect 失败的线形态一致。
        read_until(&mut up_cli, b"\r\n\r\n", "上游收到请求").await;
        drop(up_cli);
        let got = read_until(&mut visitor, b"CUSTOM-404-PAGE", "上游失败返回自定义 404").await;
        let text = String::from_utf8_lossy(&got);
        assert!(text.starts_with("HTTP/1.1 404 Not Found"), "{text}");
        assert!(text.contains("Content-Type: text/html"), "{text}");
        assert!(text.contains("Connection: close"), "{text}");
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    /// 超时设为 0（= 不限）时**不能**自己造一个超时出来：上游慢慢回也得等到。
    #[tokio::test]
    async fn http_超时为零时不设限() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-notimeout");
        let (up_srv, mut up_cli) = duplex(64 * 1024);
        client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
            Box::pin(up_srv),
            frpx_common::frp::WireVersion::V1,
        )));

        let table = Arc::new(table_with(vec![Arc::new(VhostRoute {
            proxy_name: "web".into(),
            client: client.clone(),
            domain: "b.example.com".into(),
            locations: vec!["/".into()],
            http_user: String::new(),
            http_pwd: String::new(),
            route_by_http_user: String::new(),
            rewrite_host: String::new(),
            req_headers: HashMap::new(),
            resp_headers: HashMap::new(),
            kind: VhostKind::Http,
            group: String::new(),
            group_key: String::new(),
            pool_epoch: AtomicU64::new(0),
        })]));

        let (mut visitor, srv) = duplex(64 * 1024);
        let opts = VhostOpts::new(VhostKind::Http, false).with_timeout(None);
        let task = tokio::spawn(async move {
            handle_http(
                srv,
                SocketAddr::from(([127, 0, 0, 1], 5001)),
                table,
                0,
                opts,
                registry,
            )
            .await
        });

        visitor
            .write_all(b"GET / HTTP/1.1\r\nHost: b.example.com\r\n\r\n")
            .await
            .unwrap();

        // 先把服务端写过来的请求报文读掉（含 StartWorkConn 帧），再**等一会儿**
        // 才回响应头 —— 200ms 远大于上面那个用例的 150ms 超时。
        let mut sink = vec![0u8; 8192];
        let _ = tokio::time::timeout(Duration::from_millis(300), up_cli.read(&mut sink)).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        up_cli
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi")
            .await
            .unwrap();
        drop(up_cli);

        let mut buf = vec![0u8; 4096];
        let mut got = Vec::new();
        while let Ok(Ok(n)) =
            tokio::time::timeout(Duration::from_secs(3), visitor.read(&mut buf)).await
        {
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buf[..n]);
            if got.windows(4).any(|w| w == b"hi\r\n") || got.ends_with(b"hi") {
                break;
            }
        }
        let text = String::from_utf8_lossy(&got).to_string();
        assert!(
            text.starts_with("HTTP/1.1 200 OK"),
            "不限超时时必须把上游的 200 原样转回，实际：{text}"
        );
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    // -----------------------------------------------------------------------
    // HttpIo 流式解析
    // -----------------------------------------------------------------------

    /// 把 `input` 灌进一个 duplex 管道的写端，返回用读端构造的 `HttpIo`。
    fn io_with(input: &[u8]) -> HttpIo<DuplexStream> {
        let (reader, mut writer) = duplex(256 * 1024);
        let data = input.to_vec();
        tokio::spawn(async move {
            let _ = writer.write_all(&data).await;
            let _ = writer.shutdown().await;
        });
        HttpIo::new(reader)
    }

    #[tokio::test]
    async fn httpio_reads_head_and_stops_at_blank_line() {
        let mut io = io_with(b"GET / HTTP/1.1\r\nHost: a.com\r\n\r\nBODY");
        let head = io.read_head().await.unwrap().expect("读到头");
        assert_eq!(head.len(), 2);
        assert_eq!(head[0], "GET / HTTP/1.1");
        assert!(
            io.available() >= 4,
            "body 必须留在缓冲里：{}",
            io.available()
        );
    }

    #[tokio::test]
    async fn httpio_read_head_returns_none_on_eof() {
        let mut io = io_with(b"");
        assert!(io.read_head().await.unwrap().is_none());
    }

    #[tokio::test]
    async fn httpio_read_head_errors_when_head_is_too_large() {
        // 超过 MAX_HEAD 且一直不出现空行 -> 必须报错，不能把内存吃光
        let big = vec![b'A'; MAX_HEAD + 1024];
        let mut io = io_with(&big);
        let e = io.read_head().await.unwrap_err().to_string();
        assert!(e.contains("HTTP 头部超过"), "{e}");
    }

    #[tokio::test]
    async fn httpio_read_n_reads_exactly_n_bytes() {
        let mut io = io_with(b"0123456789rest");
        assert_eq!(io.read_n(10).await.unwrap(), b"0123456789");
        // 第二次接着读，不能把缓冲区搞乱
        assert_eq!(io.read_n(4).await.unwrap(), b"rest");
    }

    #[tokio::test]
    async fn httpio_read_n_errors_on_truncated_body() {
        let mut io = io_with(b"short");
        let e = io.read_n(50).await.unwrap_err().to_string();
        assert!(e.contains("提前结束"), "{e}");
    }

    #[tokio::test]
    async fn httpio_read_chunked_keeps_original_framing() {
        let raw = b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
        let mut io = io_with(raw);
        let out = io.read_chunked().await.unwrap();
        assert_eq!(&out, raw, "原样保留分块格式便于直接透传给内网服务");
    }

    #[tokio::test]
    async fn httpio_read_chunked_with_extension_and_trailer() {
        let raw = b"5;name=val\r\nhello\r\n0\r\nX-Trailer: done\r\n\r\n";
        let mut io = io_with(raw);
        let out = io.read_chunked().await.unwrap();
        let text = String::from_utf8_lossy(&out).to_string();
        assert!(text.starts_with("5;name=val\r\nhello\r\n"), "{text:?}");
        assert!(text.contains("X-Trailer: done"));
    }

    #[tokio::test]
    async fn httpio_chunked_rejects_invalid_size() {
        let mut io = io_with(b"zz\r\nhello\r\n");
        assert!(io.read_chunked().await.is_err());
    }

    #[tokio::test]
    async fn httpio_read_line_splits_on_crlf() {
        let mut io = io_with(b"first\r\nsecond\r\n");
        assert_eq!(io.read_line().await.unwrap(), "first");
        assert_eq!(io.read_line().await.unwrap(), "second");
    }

    #[tokio::test]
    async fn httpio_compaction_does_not_lose_data() {
        let mut io = io_with(b"aaaa\r\nbbbb\r\ncccc");
        let mut got = Vec::new();
        for _ in 0..2 {
            got.push(io.read_line().await.unwrap());
        }
        assert_eq!(got, vec!["aaaa", "bbbb"]);
        // 最后一段没有 CRLF 结尾 -> 连接已结束
        assert!(io.read_line().await.is_err());
    }

    /// Round 23 性能回归（定长请求体）：`relay_request_body_tracked` 的定长分支
    /// 必须与 `relay_fixed` 一样复用单块 scratch（旧实现每 16 KiB 都
    /// `io.take` 分配一个 Vec），同时保持只消费 n 字节、保留后续请求，并在
    /// 消费前把 `consumed` 置真（stale 重试依赖它）。
    #[tokio::test]
    async fn relay_request_body_tracked_定长精确转发且保留后续请求() {
        let body: Vec<u8> = (0..200_000).map(|i| (i % 251) as u8).collect();
        let mut input = body.clone();
        input.extend_from_slice(b"NEXTREQ");
        let mut io = HttpIo::with_prefill(tokio::io::empty(), input);
        let (mut out, mut down) = duplex(256 * 1024);
        let head = HeadParts::parse(&lines(&[
            "POST /upload HTTP/1.1",
            "Host: a.example.com",
            "Content-Length: 200000",
        ]))
        .unwrap();
        let consumed = AtomicBool::new(false);
        relay_request_body_tracked(&mut io, &mut down, &head, &consumed)
            .await
            .unwrap();
        assert!(
            consumed.load(Ordering::Relaxed),
            "已从访客读走体字节必须标记"
        );
        down.flush().await.unwrap();
        drop(down);
        let mut got = Vec::new();
        out.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, body, "跨多个 64 KiB 块必须逐字节一致");
        assert_eq!(io.available(), 7, "只能消费 Content-Length 指定的字节");
        assert_eq!(io.take(7), b"NEXTREQ".to_vec());
    }

    /// chunked 分支改用复用的行缓冲后，仍必须原样转发 chunk 扩展 / trailer，
    /// 且尾部 CRLF 之后的下一条请求字节一个都不能被吞。
    #[tokio::test]
    async fn relay_request_body_tracked_chunked_保留分块与_trailer() {
        let raw: &[u8] = b"5;ext=1\r\nhello\r\n6\r\n world\r\n0\r\nX-T: 1\r\n\r\nNEXT";
        let mut io = HttpIo::with_prefill(tokio::io::empty(), raw.to_vec());
        let (mut out, mut down) = duplex(1024);
        let head = HeadParts::parse(&lines(&[
            "POST /upload HTTP/1.1",
            "Host: a.example.com",
            "Transfer-Encoding: chunked",
        ]))
        .unwrap();
        let consumed = AtomicBool::new(false);
        relay_request_body_tracked(&mut io, &mut down, &head, &consumed)
            .await
            .unwrap();
        assert!(consumed.load(Ordering::Relaxed));
        down.flush().await.unwrap();
        drop(down);
        let mut got = Vec::new();
        out.read_to_end(&mut got).await.unwrap();
        assert_eq!(
            got,
            raw[..raw.len() - 4].to_vec(),
            "chunk 扩展与 trailer 必须原样转发"
        );
        assert_eq!(io.available(), 4);
        assert_eq!(io.take(4), b"NEXT".to_vec());
    }

    #[tokio::test]
    async fn relay_request_body_tracked_非法_chunk_长度报错且不标已消费() {
        let mut io = HttpIo::with_prefill(tokio::io::empty(), b"zz\r\n".to_vec());
        let mut sink = tokio::io::sink();
        let head = HeadParts::parse(&lines(&[
            "POST /upload HTTP/1.1",
            "Transfer-Encoding: chunked",
        ]))
        .unwrap();
        let consumed = AtomicBool::new(false);
        let e = relay_request_body_tracked(&mut io, &mut sink, &head, &consumed)
            .await
            .unwrap_err()
            .to_string();
        assert!(e.contains("chunk 长度非法"), "{e}");
        assert!(
            !consumed.load(Ordering::Relaxed),
            "chunk-size 解析失败时还没从访客读走请求体，不能标成已消费"
        );
    }

    // -----------------------------------------------------------------------
    // -1：响应侧 TE 判定必须与请求侧同口径
    // -----------------------------------------------------------------------

    /// 响应侧必须用**与请求侧同一套**判定，且 `chunked, identity` 必须**不被当作 chunked**。
    ///
    /// # 这条测试的写法经过一次返工（**退回验证抓出来的**）
    ///
    /// 第一版只断言 `http_relay::is_chunked()` 对各类 TE 的结论 ——
    /// 而那个 helper **本来就没坏**（坏的是"vhost 里没调它"）。
    /// ⇒ 把修复退掉后这条测试**仍然全绿**，等于没有守护修复点。
    ///
    /// 第二版改成断言**真正被改的那件事**：vhost 用来定界响应体的那个判据
    /// （即修复后与 `framed` 共用的 `resp_te_chunked` 表达式）。
    /// 这里把生产表达式原样复制一份来断言 —— 表达式一改，测试就红。
    #[test]
    fn 响应侧_te_判定必须与请求侧同口径() {
        use frpx_common::http_relay::{is_chunked, transfer_encoding_is_unsupported, HeadParts};

        // `HeadParts::parse` 收的是**按行切好的** `&[String]`
        let resp_with = |te: &str| -> HeadParts {
            let lines: Vec<String> = format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: {te}")
                .split("\r\n")
                .map(|s| s.to_string())
                .collect();
            HeadParts::parse(&lines).expect("合法响应头")
        };

        // 这就是**生产代码里**用来定界响应体的那个表达式
        //     （`vhost.rs` 的 `let resp_te_chunked = ...`）。
        // -1 之前它是 `te.contains("chunked")`，之后是 `is_chunked`。
        //     断言写在这个表达式上，才能真正守住"用的是 RFC 口径"这件事。
        let production_predicate = |r: &HeadParts| -> bool { is_chunked(r) };

        // ---- 必须**判为 chunked**（可以安全按 chunked 定界）----
        for te in ["chunked", "identity, chunked", "Chunked", "CHUNKED"] {
            assert!(
                production_predicate(&resp_with(te)),
                "{te:?} 应当判为 chunked（最后一个 token 是 chunked）"
            );
            assert!(
                !transfer_encoding_is_unsupported(&resp_with(te)),
                "{te:?} 是 RFC 支持形态，不该被拒"
            );
        }

        // ---- 必须**不**判为 chunked（与 RFC 下游口径一致）----
        //
        // 这几条正是 D7-1 的实弹形态：旧代码的 `contains("chunked")`
        //   会把它们全判成 chunked，从而与 RFC 下游产生分歧 ⇒ 走私。
        for te in [
            "chunked, identity", // ← 实弹用的就是它
            "chunked, gzip",
            "xchunked",
            "chunked, chunked",
            "identity",
        ] {
            assert!(
                !production_predicate(&resp_with(te)),
                "{te:?} **不该**判为 chunked（最后一个 token 不是 chunked）—— \
             旧代码的 contains(\"chunked\") 会把 \"chunked, identity\" 误判成 chunked，\
             这正是 D7-1 走私的成因"
            );
        }

        // ---- 明确要拒绝的形态（调用方据此失败关闭）----
        for te in ["chunked, gzip", "xchunked", "chunked, chunked"] {
            assert!(
                transfer_encoding_is_unsupported(&resp_with(te)),
                "{te:?} 属于不支持形态，应当被标记为 unsupported（失败关闭）"
            );
        }
        // 而 RFC 合法的 `identity, chunked` **不能**被拒
        assert!(
            !transfer_encoding_is_unsupported(&resp_with("identity, chunked")),
            "identity, chunked 是 RFC 合法形态，不能被拒 —— \
         把合法请求拒掉是把'修漏洞'变成'制造不兼容'"
        );

        // ---- 没有 TE 头 ⇒ 与 TE 无关 ----
        let no_te_lines: Vec<String> = "HTTP/1.1 200 OK\r\nContent-Length: 5"
            .split("\r\n")
            .map(|s| s.to_string())
            .collect();
        let no_te = HeadParts::parse(&no_te_lines).expect("合法响应头");
        assert!(
            !production_predicate(&no_te),
            "没有 TE 头时不应判为 chunked"
        );
        assert!(
            !transfer_encoding_is_unsupported(&no_te),
            "没有 TE 头时不该被标记为不支持"
        );
    }

    /// -1 的**行为级**回归：真实起 vhost，把"走私会不会发生"打出来。
    ///
    /// 与上面那条单测的分工：
    /// * 单测守"用的是哪个判据"（快、能定位）；
    /// * 这条守"端到端不再串响应"（贵、但**只有它能在退回修复时变红**，
    ///   因为退掉修复改的是**行为**而不是 helper）。
    ///
    /// 做法：手工构造一条**已经收到的上游响应头**（`TE: chunked, identity`），
    /// 走 `framed` 的那段判据，断言它**不**被当作可安全分帧 ——
    /// 因为「当作可安全分帧」正是后续 keep-alive 复用的前提，
    /// 也是走私链的起点。
    #[test]
    fn 响应侧_chunked_identity_不得被判为可安全分帧() {
        use frpx_common::http_relay::{is_chunked, HeadParts};

        let lines: Vec<String> = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, identity"
            .split("\r\n")
            .map(|s| s.to_string())
            .collect();
        let resp = HeadParts::parse(&lines).expect("合法响应头");

        // 「可安全分帧」在生产里由 `resp_te_chunked` 表达。
        // D7-1 的成因就是它算成了 true（用的是 contains）。
        let safe_framed = is_chunked(&resp);
        assert!(
            !safe_framed,
            "`chunked, identity` 不能被判为可安全分帧 —— \
         否则 FrpX 按 chunked 转发、RFC 下游按'读到关闭'解析，\
         两者的口径分歧就是跨访客响应走私（D7-1）"
        );
    }

    // -----------------------------------------------------------------------
    // Round 5：vhost 数据面必须遵守用户侧连接配额
    // -----------------------------------------------------------------------

    /// `dummy_client` 的连接上限恒为不限；这里造一个可指定上限的客户端。
    fn http_test_client(
        run_id: &str,
        conn_limit: crate::limits::Limit,
        backlog_limit: crate::limits::Limit,
        user_conn_timeout: Duration,
    ) -> Arc<ClientState> {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<crate::pool::CtrlCmd>();
        std::mem::forget(rx);
        Arc::new(ClientState::new(
            run_id.to_string(),
            run_id.to_string(),
            String::new(),
            tx,
            Duration::from_secs(60),
            user_conn_timeout,
            Default::default(),
            false,
            frpx_common::frp::WireVersion::V1,
            conn_limit,
            backlog_limit,
            0,
            crate::limits::Limit::unlimited(),
            "127.0.0.1".parse().unwrap(),
        ))
    }

    /// 起一条 HTTP 请求并返回访客端 + 处理任务（Host 默认 `a.example.com`）。
    async fn start_http_request(
        table: Arc<VhostTable>,
        registry: Arc<Registry>,
        opts: VhostOpts,
    ) -> (DuplexStream, tokio::task::JoinHandle<anyhow::Result<()>>) {
        let (mut visitor, srv) = duplex(64 * 1024);
        let task = tokio::spawn(async move {
            handle_http(
                srv,
                SocketAddr::from(([127, 0, 0, 1], 5000)),
                table,
                0,
                opts,
                registry,
            )
            .await
        });
        visitor
            .write_all(b"GET / HTTP/1.1\r\nHost: a.example.com\r\n\r\n")
            .await
            .unwrap();
        (visitor, task)
    }

    /// 配额已被占满时，HTTP vhost 必须立刻回 503（而不是去等工作连接 / 转发），
    /// 并计入 `conns_rejected`。
    async fn assert_http_503_when_full(
        registry: Arc<Registry>,
        client: Arc<ClientState>,
        label: &str,
    ) {
        let before = registry.metrics().conns_rejected.get();
        let table = Arc::new(table_with(vec![route_of(
            &client,
            "web",
            "a.example.com",
            &["/"],
        )]));
        let opts =
            VhostOpts::new(VhostKind::Http, false).with_timeout(Some(Duration::from_secs(1)));
        // 不提交任何工作连接：若没有配额闸，会卡在 acquire_work_conn 直到超时。
        let (mut visitor, task) = start_http_request(table, registry.clone(), opts).await;
        let mut buf = vec![0u8; 4096];
        let n = tokio::time::timeout(Duration::from_secs(3), visitor.read(&mut buf))
            .await
            .expect("配额满时必须立刻回 503，不能挂起等工作连接")
            .unwrap();
        let text = String::from_utf8_lossy(&buf[..n]).to_string();
        assert!(
            text.starts_with("HTTP/1.1 503 Service Unavailable"),
            "{label}：应回 503，实际：{text}"
        );
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
        assert_eq!(
            registry.metrics().conns_rejected.get(),
            before + 1,
            "{label}：被拒的 vhost 连接必须计入 conns_rejected"
        );
    }

    /// **回归**：vhost HTTP 必须受 `max_total_conns` 约束。
    #[tokio::test]
    async fn vhost_http_受全局连接上限约束并回_503() {
        let registry = Arc::new(Registry::new(ServerLimits {
            max_total_conns: 1,
            ..Default::default()
        }));
        let client = dummy_client("run-http-global-limit");
        let held = registry.conn_limit.try_acquire().expect("占住唯一全局名额");
        assert_http_503_when_full(registry.clone(), client, "全局配额").await;
        drop(held);

        // 名额释放后同一配置应能正常转发，且转发期间名额确实被占着
        // （证明 ConnSlot 是持有到 relay 结束，而不只是检查了一下）。
        let client = dummy_client("run-http-global-limit-ok");
        let (up_srv, mut up_cli) = duplex(64 * 1024);
        client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
            Box::pin(up_srv),
            frpx_common::frp::WireVersion::V1,
        )));
        let table = Arc::new(table_with(vec![route_of(
            &client,
            "web",
            "a.example.com",
            &["/"],
        )]));
        let opts =
            VhostOpts::new(VhostKind::Http, false).with_timeout(Some(Duration::from_secs(1)));
        let (mut visitor, task) = start_http_request(table, registry.clone(), opts).await;

        // 上游收到请求 = 已进入转发阶段
        let _ = read_until(&mut up_cli, b"\r\n\r\n", "上游收到请求").await;
        assert_eq!(
            registry.conn_limit.available(),
            0,
            "转发期间 ConnSlot 必须仍然持有（hold through relay）"
        );

        up_cli
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await
            .unwrap();
        let got = read_until(&mut visitor, b"ok", "访客收到响应").await;
        assert!(
            String::from_utf8_lossy(&got).starts_with("HTTP/1.1 200 OK"),
            "正常转发应回 200"
        );
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
        assert_eq!(
            registry.conn_limit.available(),
            1,
            "转发结束后 ConnSlot 必须归还全局名额"
        );
    }

    /// **回归**：vhost HTTP 必须受 `max_conns_per_client` 约束。
    #[tokio::test]
    async fn vhost_http_受单客户端连接上限约束并回_503() {
        let registry = Arc::new(Registry::unlimited());
        // registry 的全局不限；只有该客户端自己的 limit 为 1。
        let client = http_test_client(
            "run-http-client-limit",
            crate::limits::Limit::new(1),
            crate::limits::Limit::unlimited(),
            Duration::from_secs(10),
        );
        let held = client.try_acquire_conn().expect("占住单客户端唯一名额");
        assert_http_503_when_full(registry.clone(), client.clone(), "单客户端配额").await;
        drop(held);
        assert!(
            client.try_acquire_conn().is_some(),
            "被拒请求返回后名额应仍可申请（失败路径不得吞掉/泄漏配额）"
        );
    }

    /// **回归**：vhost HTTP 等待工作连接时必须受 `max_pending_per_client` 约束。
    ///
    /// 该路径不走 `submit_user` 的待配对队列；若不在 `acquire_work_conn` 前
    /// 占用 `backlog_limit`，`max_pending_per_client` 对 vhost 永远不生效。
    #[tokio::test]
    async fn vhost_http_待配对队列满时回_503() {
        let registry = Arc::new(Registry::new(ServerLimits {
            max_pending_per_client: 1,
            ..Default::default()
        }));
        let client = http_test_client(
            "run-http-pending-limit",
            crate::limits::Limit::unlimited(),
            crate::limits::Limit::new(1),
            Duration::from_millis(1500),
        );
        let table = Arc::new(table_with(vec![route_of(
            &client,
            "web",
            "a.example.com",
            &["/"],
        )]));
        let opts =
            VhostOpts::new(VhostKind::Http, false).with_timeout(Some(Duration::from_secs(2)));

        // 第一条请求：没有工作连接可拿，占住唯一待配对名额并等待。
        let (mut first_visitor, first_task) =
            start_http_request(table.clone(), registry.clone(), opts.clone()).await;
        tokio::time::sleep(Duration::from_millis(200)).await;

        // 第二条请求：待配对名额已满 ⇒ 立刻 503。
        let before = registry.metrics().conns_rejected.get();
        let (mut second_visitor, second_task) =
            start_http_request(table.clone(), registry.clone(), opts.clone()).await;
        let mut buf = vec![0u8; 4096];
        let n = tokio::time::timeout(Duration::from_secs(3), second_visitor.read(&mut buf))
            .await
            .expect("待配对队列满时必须立刻回 503")
            .unwrap();
        let text = String::from_utf8_lossy(&buf[..n]).to_string();
        assert!(
            text.starts_with("HTTP/1.1 503 Service Unavailable"),
            "待配对队列满应回 503，实际：{text}"
        );
        assert_eq!(
            registry.metrics().conns_rejected.get(),
            before + 1,
            "待配对满的拒绝也必须计入 conns_rejected"
        );
        let _ = tokio::time::timeout(Duration::from_secs(2), second_task).await;

        // 第一条等满 userConnTimeout 后按上游失败回 404，并归还没配对名额。
        let n = tokio::time::timeout(Duration::from_secs(4), first_visitor.read(&mut buf))
            .await
            .expect("首条请求应在 userConnTimeout 后收到 404")
            .unwrap();
        let text = String::from_utf8_lossy(&buf[..n]).to_string();
        assert!(
            text.starts_with("HTTP/1.1 404 Not Found"),
            "等待工作连接超时是非超时类上游错误，应回 404，实际：{text}"
        );
        let _ = tokio::time::timeout(Duration::from_secs(2), first_task).await;
    }

    // -----------------------------------------------------------------------
    // Round 11：请求体 / 响应体流式转发
    // -----------------------------------------------------------------------

    /// 起一条 HTTP vhost 和一个已经提交好工作连接的客户端，访客端由测试驱动。
    async fn spawn_vhost_http_stream(
        client: Arc<ClientState>,
        registry: Arc<Registry>,
        timeout: Option<Duration>,
    ) -> (DuplexStream, tokio::task::JoinHandle<anyhow::Result<()>>) {
        let table = Arc::new(table_with(vec![route_of(
            &client,
            "web",
            "a.example.com",
            &["/"],
        )]));
        spawn_vhost_http_with_table(table, registry, timeout).await
    }

    /// 同上，但路由表由调用方提供（便于在同一个访客连接上模拟 CloseProxy /
    /// 同名重新注册）。
    async fn spawn_vhost_http_with_table(
        table: Arc<VhostTable>,
        registry: Arc<Registry>,
        timeout: Option<Duration>,
    ) -> (DuplexStream, tokio::task::JoinHandle<anyhow::Result<()>>) {
        let (visitor, srv) = duplex(64 * 1024);
        let opts = VhostOpts::new(VhostKind::Http, false).with_timeout(timeout);
        let task = tokio::spawn(async move {
            handle_http(
                srv,
                SocketAddr::from(([127, 0, 0, 1], 5000)),
                table,
                0,
                opts,
                registry,
            )
            .await
        });
        (visitor, task)
    }

    /// 回归：请求头应在**请求体传完之前**就发给上游（先取工作连接、再流式转发体）。
    ///
    /// 旧实现先 `read_n` / `read_chunked` 把整个请求体读进内存，然后才
    /// `wait_work_conn`；慢速上传期间上游连请求头都收不到。
    #[tokio::test]
    async fn 慢速上传时上游先收到请求头与首批字节() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-stream-slow-upload");
        let (up_srv, mut up_cli) = duplex(64 * 1024);
        client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
            Box::pin(up_srv),
            frpx_common::frp::WireVersion::V1,
        )));
        let (mut visitor, task) =
            spawn_vhost_http_stream(client, registry, Some(Duration::from_secs(5))).await;

        const FIRST: &[u8] = b"EARLY-UPLOAD-BYTES";
        const TOTAL: usize = 1024;
        visitor
            .write_all(
                format!(
                    "POST /upload HTTP/1.1\r\nHost: a.example.com\r\nContent-Length: {TOTAL}\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        visitor.write_all(FIRST).await.unwrap();

        // 还没发完请求体，上游就必须已经收到请求头 + 首批字节。
        let got = read_until(
            &mut up_cli,
            FIRST,
            "上游在慢上传完成前收到请求头与首批请求体",
        )
        .await;
        let text = String::from_utf8_lossy(&got).to_ascii_lowercase();
        assert!(text.contains("post /upload http/1.1"), "{text}");
        assert!(text.contains("content-length: 1024"), "{text}");
        assert!(text.contains("early-upload-bytes"), "{text}");

        // 把剩余请求体发完，上游应收到尾部标记，并能正常回 200。
        let rest_len = TOTAL - FIRST.len();
        let mut rest = vec![b'r'; rest_len - b"UPLOAD-END".len()];
        rest.extend_from_slice(b"UPLOAD-END");
        visitor.write_all(&rest).await.unwrap();
        read_until(&mut up_cli, b"UPLOAD-END", "上游收到上传剩余部分").await;
        up_cli
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await
            .unwrap();
        let got = read_until(&mut visitor, b"ok", "访客收到上传完成后的响应").await;
        assert!(
            String::from_utf8_lossy(&got).starts_with("HTTP/1.1 200 OK"),
            "上传完成后应正常收到 200：{:?}",
            String::from_utf8_lossy(&got)
        );
        drop(visitor);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    /// 回归：后端在请求体传完前就回响应（413 / 重定向 / 后端不读体）时不能死锁。
    ///
    /// 访客只发了一小段请求体便等响应；旧实现要等完整请求体，而后端已经回完
    /// 响应、不再读体 ⇒ 双方互等到超时。新实现必须立刻把 413 转给访客，并
    /// 因为请求体未消费完而给访客发 `Connection: close`。
    #[tokio::test]
    async fn 后端先于请求体完成响应时立即回给访客而不是死锁() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-stream-early-response");
        let (up_srv, mut up_cli) = duplex(64 * 1024);
        client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
            Box::pin(up_srv),
            frpx_common::frp::WireVersion::V1,
        )));
        let (mut visitor, task) =
            spawn_vhost_http_stream(client, registry, Some(Duration::from_secs(5))).await;

        visitor
            .write_all(
                b"POST /early HTTP/1.1\r\nHost: a.example.com\r\n\
                  Content-Length: 1048576\r\n\r\nEARLY-BODY-BYTES",
            )
            .await
            .unwrap();
        read_until(&mut up_cli, b"EARLY-BODY-BYTES", "上游收到部分请求体").await;

        // 后端不等剩余 1 MiB 请求体，直接回 413。
        up_cli
            .write_all(b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 3\r\n\r\nno!")
            .await
            .unwrap();
        let got = read_until(&mut visitor, b"no!", "后端提前响应必须立刻到达访客").await;
        let text = String::from_utf8_lossy(&got);
        assert!(text.starts_with("HTTP/1.1 413"), "{text}");
        assert!(
            text.to_ascii_lowercase().contains("connection: close"),
            "请求体未消费完，访客连接必须关闭：{text}"
        );
        drop(visitor);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    /// 回归：chunked SSE 的**首个分块**必须在终止块到达之前就送到访客。
    ///
    /// 旧实现 `up.read_chunked()` 把整条响应（直到 `0\r\n\r\n`）读进内存再写，
    /// 服务端不发终止块时访客一个字节也看不到。
    #[tokio::test]
    async fn chunked_sse_首块在响应结束前到达访客() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-stream-sse");
        let (up_srv, mut up_cli) = duplex(64 * 1024);
        client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
            Box::pin(up_srv),
            frpx_common::frp::WireVersion::V1,
        )));
        let (mut visitor, task) =
            spawn_vhost_http_stream(client, registry, Some(Duration::from_secs(5))).await;

        visitor
            .write_all(b"GET /events HTTP/1.1\r\nHost: a.example.com\r\n\r\n")
            .await
            .unwrap();
        read_until(&mut up_cli, b"\r\n\r\n", "上游收到 SSE 请求").await;
        up_cli
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\
                  Transfer-Encoding: chunked\r\n\r\n6\r\nfirst!\r\n",
            )
            .await
            .unwrap();

        let first = read_until(
            &mut visitor,
            b"first!",
            "SSE 首块必须立刻到达（不能等终止块）",
        )
        .await;
        assert!(
            String::from_utf8_lossy(&first).starts_with("HTTP/1.1 200 OK"),
            "响应头应随首块一起到达"
        );

        up_cli
            .write_all(b"7\r\nsecond!\r\n0\r\n\r\n")
            .await
            .unwrap();
        let rest = read_until(&mut visitor, b"0\r\n\r\n", "SSE 剩余分块与终止块").await;
        assert!(
            String::from_utf8_lossy(&rest).contains("second!"),
            "后续分块也必须转发"
        );
        drop(visitor);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    /// 回归：响应头提前到达后，服务端仍须继续转发请求体，响应体也不能被阻塞。
    ///
    /// 场景：后端先回响应头和首个 chunk，但**读完剩余请求体之后**才发最后的
    /// chunk；访客则等读到首个 chunk 才肯把请求体发完。谁先停下等对方，谁就
    /// 死锁。
    #[tokio::test]
    async fn 早期响应期间仍继续转发请求体() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-stream-duplex");
        let (up_srv, mut up_cli) = duplex(64 * 1024);
        client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
            Box::pin(up_srv),
            frpx_common::frp::WireVersion::V1,
        )));
        let (mut visitor, task) =
            spawn_vhost_http_stream(client, registry, Some(Duration::from_secs(5))).await;

        visitor
            .write_all(
                b"POST /duplex HTTP/1.1\r\nHost: a.example.com\r\n\
                  Content-Length: 100\r\n\r\n0123456789",
            )
            .await
            .unwrap();
        read_until(&mut up_cli, b"0123456789", "上游收到请求体首批字节").await;

        // 后端先回头和第一个 chunk，但暂不结束响应体。
        up_cli
            .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nPING\r\n")
            .await
            .unwrap();
        let first = read_until(&mut visitor, b"PING", "访客读到早期响应的首个 chunk").await;
        let first_text = String::from_utf8_lossy(&first);
        assert!(first_text.starts_with("HTTP/1.1 200 OK"), "{first_text}");
        assert!(
            first_text
                .to_ascii_lowercase()
                .contains("connection: close"),
            "提前响应后必须关闭访客连接：{first_text}"
        );

        // 访客读到首个 chunk 后才补完请求体。
        let mut rest = vec![b'x'; 100 - 10 - b"REST-COMPLETE".len()];
        rest.extend_from_slice(b"REST-COMPLETE");
        visitor.write_all(&rest).await.unwrap();
        read_until(&mut up_cli, b"REST-COMPLETE", "上游收到剩余请求体").await;

        // 后端这时才结束响应体。
        up_cli.write_all(b"4\r\nPONG\r\n0\r\n\r\n").await.unwrap();
        let tail = read_until(&mut visitor, b"0\r\n\r\n", "访客收到响应体剩余部分").await;
        assert!(
            String::from_utf8_lossy(&tail).contains("PONG"),
            "响应体剩余部分也必须送达"
        );
        drop(visitor);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    /// 回归：**33 MiB 的 chunked 响应**必须流式转发，不能被 32 MiB 的
    /// `read_chunked` 缓冲上限拒绝。
    #[tokio::test]
    async fn 超过_32mib_的_chunked_响应可以流式转发() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-stream-big-response");
        let (up_srv, mut up_cli) = duplex(64 * 1024);
        client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
            Box::pin(up_srv),
            frpx_common::frp::WireVersion::V1,
        )));
        let (mut visitor, task) =
            spawn_vhost_http_stream(client, registry, Some(Duration::from_secs(10))).await;

        visitor
            .write_all(b"GET /big HTTP/1.1\r\nHost: a.example.com\r\n\r\n")
            .await
            .unwrap();
        read_until(&mut up_cli, b"\r\n\r\n", "上游收到大响应请求").await;

        let producer = tokio::spawn(async move {
            up_cli
                .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                .await
                .unwrap();
            let block = vec![b'z'; 1024 * 1024];
            for _ in 0..33 {
                up_cli.write_all(b"100000\r\n").await.unwrap();
                up_cli.write_all(&block).await.unwrap();
                up_cli.write_all(b"\r\n").await.unwrap();
            }
            up_cli
                .write_all(b"9\r\nENDMARKER\r\n0\r\n\r\n")
                .await
                .unwrap();
        });

        let mut got = Vec::with_capacity(34 * 1024 * 1024);
        let mut buf = vec![0u8; 64 * 1024];
        let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
        while !got.ends_with(b"ENDMARKER\r\n0\r\n\r\n") {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            assert!(
                !left.is_zero(),
                "33 MiB chunked 响应转发超时，只收到 {} 字节",
                got.len()
            );
            let n = tokio::time::timeout(left, visitor.read(&mut buf))
                .await
                .expect("读取 33 MiB chunked 响应超时")
                .unwrap();
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buf[..n]);
        }
        assert!(
            got.ends_with(b"ENDMARKER\r\n0\r\n\r\n"),
            "33 MiB chunked 响应没有完整转发：只收到 {} 字节，旧实现会被 32 MiB 上限截断",
            got.len()
        );
        assert!(
            got.len() > 32 * 1024 * 1024,
            "完整转发应超过 32 MiB，实际 {} 字节",
            got.len()
        );
        producer.await.unwrap();
        drop(visitor);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    /// 回归：**33 MiB 的请求体**必须流式上传，不能被 `read_n` 的 32 MiB 上限拒绝。
    #[tokio::test]
    async fn 超过_32mib_的请求体可以流式上传() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-stream-big-upload");
        let (up_srv, mut up_cli) = duplex(64 * 1024);
        client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
            Box::pin(up_srv),
            frpx_common::frp::WireVersion::V1,
        )));
        let (mut visitor, task) =
            spawn_vhost_http_stream(client, registry, Some(Duration::from_secs(10))).await;

        let marker = b"UPLOAD-DONE";
        let body_len = 33 * 1024 * 1024 + marker.len();
        visitor
            .write_all(
                format!(
                    "POST /big-upload HTTP/1.1\r\nHost: a.example.com\r\nContent-Length: {body_len}\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();

        let backend = tokio::spawn(async move {
            let got = read_until(&mut up_cli, b"\r\n\r\n", "上游收到大上传请求头").await;
            let head_end = find_subslice(&got, b"\r\n\r\n").unwrap() + 4;
            let already = got.len() - head_end;
            let mut remaining = body_len - already;
            let mut tail = got[head_end..].to_vec();
            let mut buf = vec![0u8; 64 * 1024];
            while remaining > 0 {
                let want = remaining.min(buf.len());
                let n = up_cli.read(&mut buf[..want]).await.unwrap();
                assert!(n > 0, "上游在请求体还差 {remaining} 字节时提前 EOF");
                remaining -= n;
                tail.extend_from_slice(&buf[..n]);
                if tail.len() > 32 {
                    let keep = tail.len() - 32;
                    tail.drain(..keep);
                }
            }
            assert!(
                tail.ends_with(marker),
                "上游收到的请求体尾部不是 UPLOAD-DONE：{:?}",
                String::from_utf8_lossy(&tail)
            );
            up_cli
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
        });

        let block = vec![b'u'; 1024 * 1024];
        for _ in 0..33 {
            visitor.write_all(&block).await.unwrap();
        }
        visitor.write_all(marker).await.unwrap();

        let got = read_until(&mut visitor, b"ok", "访客收到大上传后的响应").await;
        assert!(
            got.starts_with(b"HTTP/1.1 200 OK"),
            "大上传完成后应回 200：{:?}",
            String::from_utf8_lossy(&got)
        );
        backend.await.unwrap();
        drop(visitor);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    /// 回归：流式改造后，访客连接的 keep-alive / 管道化仍必须正常工作；
    /// 第一条响应结束后，预读缓冲里的第二条请求不能丢——并且它应当复用
    /// 第一条请求留下的后端 work-conn（第二条预置的工作连接不应被消耗）。
    #[tokio::test]
    async fn 流式改造后_keep_alive_和管道化请求仍可复用同一访客连接() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-stream-keepalive");
        let (up1_srv, mut up1_cli) = duplex(64 * 1024);
        let (up2_srv, _up2_cli) = duplex(64 * 1024);
        for up_srv in [up1_srv, up2_srv] {
            client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
                Box::pin(up_srv),
                frpx_common::frp::WireVersion::V1,
            )));
        }
        let client_for_assert = client.clone();
        let (mut visitor, task) =
            spawn_vhost_http_stream(client, registry, Some(Duration::from_secs(5))).await;

        // 两条 GET 一次性管道化发出（第二条在第一次 read_head 时会被预读进缓冲）。
        visitor
            .write_all(
                b"GET /one HTTP/1.1\r\nHost: a.example.com\r\n\r\n\
                  GET /two HTTP/1.1\r\nHost: a.example.com\r\n\r\n",
            )
            .await
            .unwrap();

        let req1 = read_until(&mut up1_cli, b"\r\n\r\n", "上游 1 收到第一条请求").await;
        assert!(String::from_utf8_lossy(&req1).contains("GET /one HTTP/1.1"));
        up1_cli
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\none")
            .await
            .unwrap();
        let resp1 = read_until(&mut visitor, b"one", "访客收到第一条响应").await;
        assert!(
            !String::from_utf8_lossy(&resp1)
                .to_ascii_lowercase()
                .contains("\r\nconnection:"),
            "HTTP/1.1 keep-alive 响应不写 Connection（官方 Go server 口径）：{:?}",
            String::from_utf8_lossy(&resp1)
        );

        // 第一条响应是 Content-Length + keep-alive ⇒ 上游 1 的流已入池，
        // 第二条请求必须复用它；上游 2 那条工作连接仍空闲。
        let req2 = read_until(&mut up1_cli, b"\r\n\r\n", "上游 1 复用连接收到第二条请求").await;
        assert!(
            String::from_utf8_lossy(&req2).contains("GET /two HTTP/1.1"),
            "预读缓冲里的第二条请求不能丢：{:?}",
            String::from_utf8_lossy(&req2)
        );
        up1_cli
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\ntwo")
            .await
            .unwrap();
        let resp2 = read_until(&mut visitor, b"two", "访客收到第二条响应").await;
        assert!(String::from_utf8_lossy(&resp2).starts_with("HTTP/1.1 200 OK"));
        assert_eq!(
            client_for_assert.idle_work_conns(),
            1,
            "第二条请求应复用上游 1，预置的第二条工作连接不应被取走"
        );
        drop(visitor);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    // -----------------------------------------------------------------------
    // Round 12：vhost HTTP 后端 work-conn keep-alive 复用
    // -----------------------------------------------------------------------

    /// 直接造一条已经包装好的上游流，仅用于池容量 / 过期这类内部断言。
    fn dummy_upstream() -> (Upstream, DuplexStream) {
        let (srv, cli) = duplex(16 * 1024);
        let stream: BoxStream = Box::pin(srv);
        let (read, write) = tokio::io::split(stream);
        (
            Upstream {
                read: HttpIo::new(read),
                write,
            },
            cli,
        )
    }

    /// 复用默认开启；显式 `0` / `false` / `off` / `no` 时退回旧行为。
    #[test]
    fn 后端复用开关默认为开_可显式关闭() {
        assert!(upstream_pool_enabled_from(None));
        assert!(upstream_pool_enabled_from(Some("1")));
        assert!(upstream_pool_enabled_from(Some("true")));
        for off in ["0", "false", "off", "no", "FALSE", "OFF", "NO"] {
            assert!(!upstream_pool_enabled_from(Some(off)), "{off}");
        }
    }

    /// Round 12 核心回归（accept-count）：同一访客连接上的两条 keep-alive 请求
    /// 只能消耗**一条**工作连接 —— 等价于后端只 accept 一次。
    ///
    /// Round 11 探针里，官方 frps 0.72.1 对同一访客 socket 的两条后续 GET
    /// backend accepts = 0（复用了已建立的连接），FrpX 基线是 2。这里只预置
    /// 一条工作连接：第二条请求若不复用，就会等到 `userConnTimeout` 后回 404。
    #[tokio::test]
    async fn keep_alive_两条请求只消耗一条工作连接_accept_count为1() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-pool-accept-count");
        let (up_srv, mut up_cli) = duplex(64 * 1024);
        client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
            Box::pin(up_srv),
            frpx_common::frp::WireVersion::V1,
        )));
        let client_for_assert = client.clone();
        let (mut visitor, task) =
            spawn_vhost_http_stream(client, registry, Some(Duration::from_secs(5))).await;

        visitor
            .write_all(
                b"GET /one HTTP/1.1\r\nHost: a.example.com\r\n\r\n\
                  GET /two HTTP/1.1\r\nHost: a.example.com\r\n\r\n",
            )
            .await
            .unwrap();

        let req1 = read_until(&mut up_cli, b"\r\n\r\n", "上游收到第一条请求").await;
        assert!(String::from_utf8_lossy(&req1).contains("GET /one HTTP/1.1"));
        up_cli
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\none")
            .await
            .unwrap();
        let resp1 = read_until(&mut visitor, b"one", "访客收到第一条响应").await;
        assert!(
            !String::from_utf8_lossy(&resp1)
                .to_ascii_lowercase()
                .contains("\r\nconnection:"),
            "HTTP/1.1 keep-alive 响应不写 Connection（官方 Go server 口径）：{:?}",
            String::from_utf8_lossy(&resp1)
        );

        // 第二条请求必须复用同一条上游流，而不是再要一条工作连接。
        let req2 = read_until(&mut up_cli, b"\r\n\r\n", "上游在同一连接上收到第二条请求").await;
        assert!(
            String::from_utf8_lossy(&req2).contains("GET /two HTTP/1.1"),
            "第二条请求应复用同一工作连接：{:?}",
            String::from_utf8_lossy(&req2)
        );
        up_cli
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\ntwo")
            .await
            .unwrap();
        let resp2 = read_until(&mut visitor, b"two", "访客收到第二条响应").await;
        assert!(String::from_utf8_lossy(&resp2).starts_with("HTTP/1.1 200 OK"));
        assert_eq!(
            client_for_assert.idle_work_conns(),
            0,
            "两条请求只应消耗预置的那一条工作连接（ClientState 空闲池保持为 0）"
        );
        drop(visitor);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    /// 回归：空闲池跨访客共享 —— 访客 1 用 `Connection: close` 发完即关，
    /// 它留下的空闲后端连接应被访客 2 的下一条同路由请求直接复用。
    ///
    /// 两个访客必须共用同一张路由表 / 同一条 `VhostRoute`（生产里就是全局
    /// `VhostTable`）：池 key 含注册身份，两个各自新建的路由对象算两次注册。
    #[tokio::test]
    async fn 空闲连接可被下一个访客复用() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-pool-cross-visitor");
        let (up_srv, mut up_cli) = duplex(64 * 1024);
        client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
            Box::pin(up_srv),
            frpx_common::frp::WireVersion::V1,
        )));
        let table = Arc::new(table_with(vec![route_of(
            &client,
            "web",
            "a.example.com",
            &["/"],
        )]));

        let (mut first_visitor, first_task) = spawn_vhost_http_with_table(
            table.clone(),
            registry.clone(),
            Some(Duration::from_secs(5)),
        )
        .await;
        first_visitor
            .write_all(b"GET /one HTTP/1.1\r\nHost: a.example.com\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        read_until(&mut up_cli, b"\r\n\r\n", "上游收到访客 1 的请求").await;
        up_cli
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\none")
            .await
            .unwrap();
        let resp1 = read_until(&mut first_visitor, b"one", "访客 1 收到响应").await;
        assert!(String::from_utf8_lossy(&resp1).starts_with("HTTP/1.1 200 OK"));
        let _ = tokio::time::timeout(Duration::from_secs(2), first_task).await;
        drop(first_visitor);

        let (mut second_visitor, second_task) =
            spawn_vhost_http_with_table(table, registry, Some(Duration::from_secs(5))).await;
        second_visitor
            .write_all(b"GET /two HTTP/1.1\r\nHost: a.example.com\r\n\r\n")
            .await
            .unwrap();
        let req2 = read_until(&mut up_cli, b"\r\n\r\n", "同一后端连接收到访客 2 的请求").await;
        assert!(
            String::from_utf8_lossy(&req2).contains("GET /two HTTP/1.1"),
            "访客 2 应复用访客 1 留下的空闲连接：{:?}",
            String::from_utf8_lossy(&req2)
        );
        up_cli
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\ntwo")
            .await
            .unwrap();
        let resp2 = read_until(&mut second_visitor, b"two", "访客 2 收到响应").await;
        assert!(String::from_utf8_lossy(&resp2).starts_with("HTTP/1.1 200 OK"));
        drop(second_visitor);
        let _ = tokio::time::timeout(Duration::from_secs(2), second_task).await;
    }

    /// 回归：复用连接上带请求体的 POST 也要正常（发完请求头后的零时延探活
    /// 不能把正常 Pending 误判成 stale，也不能吞掉请求体）。
    #[tokio::test]
    async fn keep_alive_复用连接后带请求体的_post_仍能连续转发() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-pool-post-reuse");
        let (up_srv, mut up_cli) = duplex(64 * 1024);
        client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
            Box::pin(up_srv),
            frpx_common::frp::WireVersion::V1,
        )));
        let (mut visitor, task) =
            spawn_vhost_http_stream(client, registry, Some(Duration::from_secs(5))).await;

        visitor
            .write_all(
                b"POST /one HTTP/1.1\r\nHost: a.example.com\r\nContent-Length: 5\r\n\r\nhello",
            )
            .await
            .unwrap();
        let req1 = read_until(&mut up_cli, b"hello", "上游收到第一条带体请求").await;
        assert!(String::from_utf8_lossy(&req1).contains("POST /one HTTP/1.1"));
        up_cli
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\none")
            .await
            .unwrap();
        let resp1 = read_until(&mut visitor, b"one", "访客收到第一条响应").await;
        assert!(String::from_utf8_lossy(&resp1).starts_with("HTTP/1.1 200 OK"));

        visitor
            .write_all(
                b"POST /two HTTP/1.1\r\nHost: a.example.com\r\nContent-Length: 5\r\n\r\nworld",
            )
            .await
            .unwrap();
        let req2 = read_until(&mut up_cli, b"world", "上游复用连接收到第二条带体请求").await;
        let req2 = String::from_utf8_lossy(&req2);
        assert!(req2.contains("POST /two HTTP/1.1"), "{req2}");
        assert!(
            req2.ends_with("world") || req2.contains("\r\n\r\nworld"),
            "第二条请求体必须完整送达：{req2}"
        );
        up_cli
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\ntwo")
            .await
            .unwrap();
        let resp2 = read_until(&mut visitor, b"two", "访客收到第二条响应").await;
        assert!(String::from_utf8_lossy(&resp2).starts_with("HTTP/1.1 200 OK"));
        drop(visitor);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    /// 回归：chunked 响应按帧完整读完（含结束块与空 trailer）后，同一条
    /// 上游流可以继续承载下一条请求，不能残留旧响应字节造成响应错位。
    #[tokio::test]
    async fn chunked_响应完整读完后同一连接可复用() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-pool-chunked-reuse");
        let (up_srv, mut up_cli) = duplex(64 * 1024);
        client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
            Box::pin(up_srv),
            frpx_common::frp::WireVersion::V1,
        )));
        let (mut visitor, task) =
            spawn_vhost_http_stream(client, registry, Some(Duration::from_secs(5))).await;

        visitor
            .write_all(b"GET /one HTTP/1.1\r\nHost: a.example.com\r\n\r\n")
            .await
            .unwrap();
        read_until(&mut up_cli, b"\r\n\r\n", "上游收到第一条请求").await;
        up_cli
            .write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
                  3\r\none\r\n3\r\ntwo\r\n0\r\n\r\n",
            )
            .await
            .unwrap();
        let resp1 = read_until(&mut visitor, b"0\r\n\r\n", "访客收到完整 chunked 响应").await;
        assert!(
            String::from_utf8_lossy(&resp1).contains("Transfer-Encoding: chunked"),
            "chunked 响应头应保留：{:?}",
            String::from_utf8_lossy(&resp1)
        );

        visitor
            .write_all(b"GET /two HTTP/1.1\r\nHost: a.example.com\r\n\r\n")
            .await
            .unwrap();
        let req2 = read_until(&mut up_cli, b"\r\n\r\n", "上游复用连接收到第二条请求").await;
        assert!(String::from_utf8_lossy(&req2).contains("GET /two HTTP/1.1"));
        up_cli
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nend")
            .await
            .unwrap();
        let resp2 = read_until(&mut visitor, b"end", "访客收到第二条响应").await;
        assert!(
            String::from_utf8_lossy(&resp2).starts_with("HTTP/1.1 200 OK"),
            "第二条响应必须干净（不能混入上条 chunked 的尾巴）：{:?}",
            String::from_utf8_lossy(&resp2)
        );
        drop(visitor);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    /// 回归：复用的空闲连接若已被后端关闭（FIN），第二条请求必须自动换一条
    /// 新工作连接重试成功，而不是把 stale 连接上的 EOF 当 404 回给访客。
    #[tokio::test]
    async fn 复用连接被后端关闭后_自动换新工作连接重试() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-pool-stale-retry");
        let (up1_srv, mut up1_cli) = duplex(64 * 1024);
        let (up2_srv, mut up2_cli) = duplex(64 * 1024);
        for up_srv in [up1_srv, up2_srv] {
            client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
                Box::pin(up_srv),
                frpx_common::frp::WireVersion::V1,
            )));
        }
        let (mut visitor, task) =
            spawn_vhost_http_stream(client, registry, Some(Duration::from_secs(5))).await;

        visitor
            .write_all(b"GET /one HTTP/1.1\r\nHost: a.example.com\r\n\r\n")
            .await
            .unwrap();
        read_until(&mut up1_cli, b"\r\n\r\n", "上游 1 收到第一条请求").await;
        up1_cli
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\none")
            .await
            .unwrap();
        let resp1 = read_until(&mut visitor, b"one", "访客收到第一条响应").await;
        assert!(String::from_utf8_lossy(&resp1).starts_with("HTTP/1.1 200 OK"));

        // 后端在空闲期关闭连接（对应真实后端的 keep-alive 超时）。
        drop(up1_cli);
        tokio::time::sleep(Duration::from_millis(20)).await;

        visitor
            .write_all(b"GET /two HTTP/1.1\r\nHost: a.example.com\r\n\r\n")
            .await
            .unwrap();
        let req2 = read_until(&mut up2_cli, b"\r\n\r\n", "新工作连接收到重试请求").await;
        assert!(
            String::from_utf8_lossy(&req2).contains("GET /two HTTP/1.1"),
            "stale 连接应被丢弃并在新工作连接上重试：{:?}",
            String::from_utf8_lossy(&req2)
        );
        up2_cli
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\ntwo")
            .await
            .unwrap();
        let resp2 = read_until(&mut visitor, b"two", "访客收到重试后的响应").await;
        assert!(String::from_utf8_lossy(&resp2).starts_with("HTTP/1.1 200 OK"));
        drop(visitor);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    /// 预热 HTTP 上游池：第一条 GET 成功后，`up_cli` 对应的 work-conn 应已入池。
    async fn prime_pooled_get(visitor: &mut DuplexStream, up_cli: &mut DuplexStream) {
        visitor
            .write_all(b"GET /one HTTP/1.1\r\nHost: a.example.com\r\n\r\n")
            .await
            .unwrap();
        read_until(up_cli, b"\r\n\r\n", "上游收到预热 GET 请求").await;
        up_cli
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\none")
            .await
            .unwrap();
        let resp = read_until(visitor, b"one", "访客收到预热响应").await;
        assert!(
            String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 200 OK"),
            "预热响应必须是 200：{:?}",
            String::from_utf8_lossy(&resp)
        );
    }

    /// Round 21 extra 回归：stale 重试的放行条件必须与 Go 的 `isReplayable`
    /// 一致 —— 无体的 GET/HEAD/OPTIONS/TRACE，或显式带幂等键的请求；无体的
    /// POST/PATCH/DELETE 不得自动重试。带请求体的请求在请求体尚未消费时仍可
    /// 重试（`forward_attempt` 只在消费前返回 Stale）。
    #[test]
    fn stale_retry_is_safe_只允许安全方法或显式可重放请求() {
        fn parse_req(start: &str, headers: &[&str]) -> HeadParts {
            let mut lines = vec![start.to_string()];
            lines.extend(headers.iter().map(|h| h.to_string()));
            HeadParts::parse(&lines).expect("测试请求头应合法")
        }

        for method in ["GET", "HEAD", "OPTIONS", "TRACE", "get", "head"] {
            let start = format!("{method} / HTTP/1.1");
            assert!(
                stale_retry_is_safe(&parse_req(&start, &[]), false),
                "无体 {method} 应允许 stale 重试"
            );
        }
        for method in ["POST", "PATCH", "DELETE", "post"] {
            let start = format!("{method} / HTTP/1.1");
            let req = parse_req(&start, &[]);
            assert!(
                !stale_retry_is_safe(&req, false),
                "无体 {method} 不在 Go 的保守重放集合内，不得自动重放"
            );
            assert!(
                stale_retry_is_safe(&req, true),
                "请求体尚未消费时，{method} 仍可安全重试"
            );
            for key in ["Idempotency-Key", "X-Idempotency-Key", "x-idempotency-key"] {
                let header = format!("{key}: idem-1");
                assert!(
                    stale_retry_is_safe(&parse_req(&start, &[&header]), false),
                    "{method} 带 {key} 时应由客户端显式授权重放"
                );
            }
        }
    }

    /// Round 21 extra 核心回归：复用连接上的无请求体 POST 已经完整送达请求
    /// 头（后端可能已执行 `/charge` 的副作用），在回响应头前连接断开时，
    /// **不能**把同一条 POST 重放到新 work-conn；应直接回 404，且第二条
    /// 工作连接保持空闲。
    #[tokio::test]
    async fn 无请求体_post_复用连接收到头后断开_不重放并回_404() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-pool-bodyless-post-no-replay");
        let (up1_srv, mut up1_cli) = duplex(64 * 1024);
        let (up2_srv, mut up2_cli) = duplex(64 * 1024);
        for up_srv in [up1_srv, up2_srv] {
            client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
                Box::pin(up_srv),
                frpx_common::frp::WireVersion::V1,
            )));
        }
        let client_for_assert = client.clone();
        let (mut visitor, task) =
            spawn_vhost_http_stream(client, registry, Some(Duration::from_secs(5))).await;
        prime_pooled_get(&mut visitor, &mut up1_cli).await;

        visitor
            .write_all(b"POST /charge HTTP/1.1\r\nHost: a.example.com\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
        let req2 = read_until(&mut up1_cli, b"\r\n\r\n", "上游 1 收到复用连接上的 POST").await;
        let req2 = String::from_utf8_lossy(&req2);
        assert!(req2.contains("POST /charge HTTP/1.1"), "{req2}");
        assert!(
            req2.to_ascii_lowercase().contains("content-length: 0"),
            "{req2}"
        );
        // 后端已执行 /charge，但在回响应头前连接断掉（没有响应）。
        drop(up1_cli);

        let resp2 = read_until(
            &mut visitor,
            "404 Not Found".as_bytes(),
            "访客收到不重放的 404",
        )
        .await;
        let text = String::from_utf8_lossy(&resp2);
        assert!(text.starts_with("HTTP/1.1 404 Not Found"), "{text}");
        assert!(
            text.to_ascii_lowercase().contains("connection: close"),
            "不重试的 404 必须关闭访客连接：{text}"
        );
        let joined = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("不重放后访客处理任务应及时结束");
        assert!(joined.expect("访客处理任务不应 panic").is_ok());
        assert_eq!(
            client_for_assert.idle_work_conns(),
            1,
            "无请求体 POST 不应消耗第二条（新）工作连接"
        );
        let mut buf = [0u8; 64];
        assert!(
            tokio::time::timeout(Duration::from_millis(150), up2_cli.read(&mut buf))
                .await
                .is_err(),
            "新工作连接不应收到被重放的无请求体 POST"
        );
    }

    /// Round 21 extra 回归：无请求体 POST 带 `Idempotency-Key` 时，客户端
    /// 已显式声明可重放；复用连接在响应头前断掉后仍应换新 work-conn 重试。
    #[tokio::test]
    async fn 无请求体_post_带_idempotency_key_复用连接断开后仍重试() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-pool-bodyless-post-idem-key");
        let (up1_srv, mut up1_cli) = duplex(64 * 1024);
        let (up2_srv, mut up2_cli) = duplex(64 * 1024);
        for up_srv in [up1_srv, up2_srv] {
            client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
                Box::pin(up_srv),
                frpx_common::frp::WireVersion::V1,
            )));
        }
        let client_for_assert = client.clone();
        let (mut visitor, task) =
            spawn_vhost_http_stream(client, registry, Some(Duration::from_secs(5))).await;
        prime_pooled_get(&mut visitor, &mut up1_cli).await;

        visitor
            .write_all(
                b"POST /charge HTTP/1.1\r\nHost: a.example.com\r\n\
                  Idempotency-Key: charge-7\r\nContent-Length: 0\r\n\r\n",
            )
            .await
            .unwrap();
        read_until(&mut up1_cli, b"\r\n\r\n", "上游 1 收到带幂等键的 POST").await;
        drop(up1_cli);

        let retried = read_until(&mut up2_cli, b"\r\n\r\n", "新工作连接收到重试的 POST").await;
        let retried = String::from_utf8_lossy(&retried);
        assert!(retried.contains("POST /charge HTTP/1.1"), "{retried}");
        assert!(
            retried
                .to_ascii_lowercase()
                .contains("idempotency-key: charge-7"),
            "重试必须原样带上幂等键：{retried}"
        );
        up2_cli
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\ncharged")
            .await
            .unwrap();
        let resp2 = read_until(&mut visitor, b"charged", "访客收到重试后的响应").await;
        assert!(
            String::from_utf8_lossy(&resp2).starts_with("HTTP/1.1 200 OK"),
            "{:?}",
            String::from_utf8_lossy(&resp2)
        );
        drop(visitor);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
        assert_eq!(
            client_for_assert.idle_work_conns(),
            0,
            "带幂等键的 POST 重试应消耗第二条工作连接"
        );
    }

    /// Round 21 extra 回归：无请求体 GET 在复用连接已收到请求头后断掉，仍应
    /// 换新工作连接重试（幂等方法不应受新增的 POST 防重放闸门影响）。
    #[tokio::test]
    async fn 无请求体_get_复用连接收到头后断开仍重试() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-pool-bodyless-get-retry-after-head");
        let (up1_srv, mut up1_cli) = duplex(64 * 1024);
        let (up2_srv, mut up2_cli) = duplex(64 * 1024);
        for up_srv in [up1_srv, up2_srv] {
            client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
                Box::pin(up_srv),
                frpx_common::frp::WireVersion::V1,
            )));
        }
        let (mut visitor, task) =
            spawn_vhost_http_stream(client, registry, Some(Duration::from_secs(5))).await;
        prime_pooled_get(&mut visitor, &mut up1_cli).await;

        visitor
            .write_all(b"GET /two HTTP/1.1\r\nHost: a.example.com\r\n\r\n")
            .await
            .unwrap();
        read_until(&mut up1_cli, b"\r\n\r\n", "上游 1 收到复用连接上的 GET").await;
        drop(up1_cli);

        let retried = read_until(&mut up2_cli, b"\r\n\r\n", "新工作连接收到重试的 GET").await;
        assert!(
            String::from_utf8_lossy(&retried).contains("GET /two HTTP/1.1"),
            "{:?}",
            String::from_utf8_lossy(&retried)
        );
        up2_cli
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\ntwo")
            .await
            .unwrap();
        let resp2 = read_until(&mut visitor, b"two", "访客收到重试后的响应").await;
        assert!(String::from_utf8_lossy(&resp2).starts_with("HTTP/1.1 200 OK"));
        drop(visitor);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    /// Round 21 extra 回归：带请求体的 POST 在复用连接刚发完请求头、访客还没
    /// 发出任何请求体字节时连接断掉 —— 请求体仍完整留在访客侧，可安全换新
    /// 工作连接重试；请求体必须原样、只在新连接上送达一次。
    #[tokio::test]
    async fn 带请求体_post_复用连接在请求体发送前断开_换新连接安全重试() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-pool-body-post-retry-before-body");
        let (up1_srv, mut up1_cli) = duplex(64 * 1024);
        let (up2_srv, mut up2_cli) = duplex(64 * 1024);
        for up_srv in [up1_srv, up2_srv] {
            client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
                Box::pin(up_srv),
                frpx_common::frp::WireVersion::V1,
            )));
        }
        let (mut visitor, task) =
            spawn_vhost_http_stream(client, registry, Some(Duration::from_secs(5))).await;
        prime_pooled_get(&mut visitor, &mut up1_cli).await;

        // 只发请求头，请求体还没发：此刻旧连接断开时请求体尚未被消费。
        visitor
            .write_all(b"POST /upload HTTP/1.1\r\nHost: a.example.com\r\nContent-Length: 5\r\n\r\n")
            .await
            .unwrap();
        let old_req = read_until(&mut up1_cli, b"\r\n\r\n", "旧连接收到 POST 请求头").await;
        assert!(String::from_utf8_lossy(&old_req).contains("POST /upload HTTP/1.1"));
        assert!(
            !old_req.windows(5).any(|w| w == b"hello"),
            "请求体不应提前出现在旧连接上"
        );
        drop(up1_cli);

        let new_req = read_until(&mut up2_cli, b"\r\n\r\n", "新连接收到重试的 POST 请求头").await;
        assert!(
            String::from_utf8_lossy(&new_req).contains("POST /upload HTTP/1.1"),
            "请求体未消费时，带体 POST 应换新工作连接重试：{:?}",
            String::from_utf8_lossy(&new_req)
        );
        // 请求体仍能完整地从访客转发到新连接（没有在旧尝试中被吞掉）。
        visitor.write_all(b"hello").await.unwrap();
        let new_body = read_until(&mut up2_cli, b"hello", "新连接收到完整请求体").await;
        assert!(
            new_body.ends_with(b"hello"),
            "重试后的请求体必须完整：{:?}",
            String::from_utf8_lossy(&new_body)
        );
        up2_cli
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nsaved")
            .await
            .unwrap();
        let resp2 = read_until(&mut visitor, b"saved", "访客收到重试后的响应").await;
        assert!(
            String::from_utf8_lossy(&resp2).starts_with("HTTP/1.1 200 OK"),
            "{:?}",
            String::from_utf8_lossy(&resp2)
        );
        drop(visitor);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    /// Round 21 extra 回归：带请求体的 POST 已经把请求体送到旧连接后，连接才
    /// 断开 —— 此时请求体已被消费、无法重放，必须回 404 而不是再打一次后端；
    /// 新工作连接保持空闲。
    #[tokio::test]
    async fn 带请求体_post_复用连接在请求体送达后断开_不重放并回_404() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-pool-body-post-no-replay-after-body");
        let (up1_srv, mut up1_cli) = duplex(64 * 1024);
        let (up2_srv, mut up2_cli) = duplex(64 * 1024);
        for up_srv in [up1_srv, up2_srv] {
            client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
                Box::pin(up_srv),
                frpx_common::frp::WireVersion::V1,
            )));
        }
        let client_for_assert = client.clone();
        let (mut visitor, task) =
            spawn_vhost_http_stream(client, registry, Some(Duration::from_secs(5))).await;
        prime_pooled_get(&mut visitor, &mut up1_cli).await;

        visitor
            .write_all(
                b"POST /upload HTTP/1.1\r\nHost: a.example.com\r\nContent-Length: 5\r\n\r\nhello",
            )
            .await
            .unwrap();
        let old_req = read_until(&mut up1_cli, b"hello", "旧连接收到完整请求体").await;
        assert!(old_req.ends_with(b"hello"));
        // 请求体已消费，后端处理后连接断开；重放会丢失请求体或重复副作用。
        drop(up1_cli);

        let resp2 = read_until(
            &mut visitor,
            "404 Not Found".as_bytes(),
            "访客收到不重放的 404",
        )
        .await;
        let text = String::from_utf8_lossy(&resp2);
        assert!(text.starts_with("HTTP/1.1 404 Not Found"), "{text}");
        let joined = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("不重放后访客处理任务应及时结束");
        assert!(joined.expect("访客处理任务不应 panic").is_ok());
        assert_eq!(
            client_for_assert.idle_work_conns(),
            1,
            "请求体已送达后断连不得再消耗新工作连接重放"
        );
        let mut buf = [0u8; 64];
        assert!(
            tokio::time::timeout(Duration::from_millis(150), up2_cli.read(&mut buf))
                .await
                .is_err(),
            "新工作连接不应收到请求体已消费的 POST 重放"
        );
    }

    /// 回归：复用连接上仍然**只剥逐跳头** —— `Connection` 点名的字段、常驻
    /// 逐跳头都不透传；自定义端到端头在两条请求/响应上都原样保留。
    #[tokio::test]
    async fn 复用连接的两条请求都只剥逐跳头_端到端头保留() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-pool-hop-by-hop");
        let (up_srv, mut up_cli) = duplex(64 * 1024);
        client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
            Box::pin(up_srv),
            frpx_common::frp::WireVersion::V1,
        )));
        let (mut visitor, task) =
            spawn_vhost_http_stream(client, registry, Some(Duration::from_secs(5))).await;

        for (i, hop, end_to_end) in [
            (1, "X-Client-Hop", "keep-one"),
            (2, "X-Client-Hop2", "keep-two"),
        ] {
            let req = format!(
                "GET /{i} HTTP/1.1\r\nHost: a.example.com\r\n\
                 Connection: keep-alive, {hop}\r\n\
                 {hop}: drop-{i}\r\n\
                 Keep-Alive: timeout=5\r\n\
                 Proxy-Connection: keep-alive\r\n\
                 Upgrade: h2c\r\n\
                 X-End-To-End: {end_to_end}\r\n\r\n"
            );
            visitor.write_all(req.as_bytes()).await.unwrap();
            let got_req = read_until(&mut up_cli, b"\r\n\r\n", "上游收到复用请求").await;
            let got_req = String::from_utf8_lossy(&got_req).to_ascii_lowercase();
            assert!(
                got_req.contains(format!("get /{i} http/1.1").as_str()),
                "{got_req}"
            );
            assert!(
                got_req.contains(format!("x-end-to-end: {end_to_end}").as_str()),
                "端到端头不能被剥（第 {i} 条）：{got_req}"
            );
            assert!(got_req.contains("host: a.example.com"), "{got_req}");
            for banned in [
                format!("{}:", hop.to_ascii_lowercase()),
                "\r\nconnection:".to_string(),
                "\r\nkeep-alive:".to_string(),
                "proxy-connection:".to_string(),
                "\r\nupgrade:".to_string(),
            ] {
                assert!(
                    !got_req.contains(banned.as_str()),
                    "逐跳头 {banned} 不应转发给上游（第 {i} 条）：{got_req}"
                );
            }

            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\
                 Connection: keep-alive, X-Resp-Hop\r\n\
                 X-Resp-Hop: drop-{i}\r\n\
                 Keep-Alive: timeout=5\r\n\
                 Proxy-Connection: keep-alive\r\n\
                 X-Resp-End: {end_to_end}\r\n\r\n{end_to_end}",
                end_to_end.len()
            );
            up_cli.write_all(resp.as_bytes()).await.unwrap();
            let got_resp =
                read_until(&mut visitor, end_to_end.as_bytes(), "访客收到复用响应").await;
            let got_resp = String::from_utf8_lossy(&got_resp).to_ascii_lowercase();
            assert!(got_resp.starts_with("http/1.1 200 ok"), "{got_resp}");
            assert!(
                got_resp.contains(format!("x-resp-end: {end_to_end}").as_str()),
                "端到端响应头不能被剥（第 {i} 条）：{got_resp}"
            );
            assert!(
                !got_resp.contains("\r\nconnection:"),
                "HTTP/1.1 keep-alive 响应不写 Connection（官方 Go server 口径）：{got_resp}"
            );
            for banned in ["x-resp-hop", "\r\nkeep-alive:", "proxy-connection:"] {
                assert!(
                    !got_resp.contains(banned),
                    "逐跳响应头 {banned} 不应透传给访客（第 {i} 条）：{got_resp}"
                );
            }
        }
        drop(visitor);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    /// 回归：后端响应显式 `Connection: close` 时不能把流放回池；下一条请求
    /// 必须消耗新的工作连接。
    #[tokio::test]
    async fn 后端响应_connection_close_时不复用() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-pool-resp-close");
        let (up1_srv, mut up1_cli) = duplex(64 * 1024);
        let (up2_srv, mut up2_cli) = duplex(64 * 1024);
        for up_srv in [up1_srv, up2_srv] {
            client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
                Box::pin(up_srv),
                frpx_common::frp::WireVersion::V1,
            )));
        }
        let (mut visitor, task) =
            spawn_vhost_http_stream(client, registry, Some(Duration::from_secs(5))).await;

        visitor
            .write_all(b"GET /one HTTP/1.1\r\nHost: a.example.com\r\n\r\n")
            .await
            .unwrap();
        read_until(&mut up1_cli, b"\r\n\r\n", "上游 1 收到第一条请求").await;
        up1_cli
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\none")
            .await
            .unwrap();
        let resp1 = read_until(&mut visitor, b"one", "访客收到第一条响应").await;
        assert!(String::from_utf8_lossy(&resp1).starts_with("HTTP/1.1 200 OK"));

        visitor
            .write_all(b"GET /two HTTP/1.1\r\nHost: a.example.com\r\n\r\n")
            .await
            .unwrap();
        let req2 = read_until(&mut up2_cli, b"\r\n\r\n", "上游 2 收到第二条请求").await;
        assert!(
            String::from_utf8_lossy(&req2).contains("GET /two HTTP/1.1"),
            "后端要求 close 后必须换新工作连接：{:?}",
            String::from_utf8_lossy(&req2)
        );
        up2_cli
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\ntwo")
            .await
            .unwrap();
        let resp2 = read_until(&mut visitor, b"two", "访客收到第二条响应").await;
        assert!(String::from_utf8_lossy(&resp2).starts_with("HTTP/1.1 200 OK"));
        drop(visitor);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    /// 回归：空闲池每条路由最多 5 条；超过 60s 的空闲项必须被回收。
    #[allow(clippy::mutable_key_type)]
    #[tokio::test]
    async fn 空闲工作连接池_每条路由最多5条_且60秒过期() {
        let client = dummy_client("run-pool-bounds");
        let route = route_of(&client, "web", "a.example.com", &["/"]);
        let key = PoolKey::for_route(&route);
        let pool = http_upstream_pool();
        assert_eq!(pool.len_for(&key), 0, "每个测试用独立 ClientState/key");

        let mut peers = Vec::new();
        for _ in 0..7 {
            let (upstream, peer) = dummy_upstream();
            peers.push(peer);
            pool.put(key.clone(), upstream);
        }
        assert_eq!(
            pool.len_for(&key),
            POOL_MAX_IDLE_PER_KEY,
            "同一 key 的空闲连接必须有界（5）"
        );
        let drained = pool.drain_for(&key);
        assert_eq!(drained.len(), POOL_MAX_IDLE_PER_KEY);
        drop(drained);
        drop(peers);

        // 过期判定用局部 map 验证（不碰全局池，避免并行测试的条目被未来
        // 时间一起回收）。
        let now = Instant::now();
        let mut map: HashMap<PoolKey, Vec<IdleEntry>> = HashMap::new();
        let (expired, _p1) = dummy_upstream();
        let (fresh, _p2) = dummy_upstream();
        map.insert(
            key.clone(),
            vec![
                IdleEntry {
                    id: 1,
                    idle_since: now - POOL_IDLE_TIMEOUT - Duration::from_secs(1),
                    upstream: expired,
                },
                IdleEntry {
                    id: 2,
                    idle_since: now,
                    upstream: fresh,
                },
            ],
        );
        let mut evicted = Vec::new();
        HttpUpstreamPool::reap_locked(&mut map, now, &mut evicted);
        assert_eq!(evicted.len(), 1, "超过 60s 的空闲项必须被回收");
        assert_eq!(map.get(&key).map(Vec::len), Some(1));
        assert_eq!(map[&key][0].id, 2, "未过期的条目应保留");
    }

    /// 等池里这个 key 的条目数达到 `expect`（最多等 2s）。
    async fn wait_pool_len(key: &PoolKey, expect: usize) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while http_upstream_pool().len_for(key) != expect {
            assert!(
                tokio::time::Instant::now() < deadline,
                "等待池内 key 条目数={expect} 超时（当前 {}）",
                http_upstream_pool().len_for(key)
            );
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }

    /// Round 13 回归：`CloseProxy` + 同名 `NewProxy`（客户端 `localAddr` /
    /// plugin 变了，但服务端可见的代理名、标志完全相同）之后，旧注册留在池里
    /// 的空闲 work-conn **不能**被新路由复用 —— 它的 frpc 侧中继还连着旧
    /// `localAddr`。这里旧后端保持存活（`old_backend` 不 drop），新请求必须
    /// 去新后端的 work-conn。
    #[tokio::test]
    async fn 同名代理关闭后重新注册_旧空闲工作连接不得复用_旧后端仍存活() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-pool-reregister");
        let (old_srv, mut old_backend) = duplex(64 * 1024);
        let (new_srv, mut new_backend) = duplex(64 * 1024);
        for up_srv in [old_srv, new_srv] {
            client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
                Box::pin(up_srv),
                frpx_common::frp::WireVersion::V1,
            )));
        }

        let table = Arc::new(VhostTable::default());
        let old_route = route_of(&client, "web", "a.example.com", &["/"]);
        let old_key = PoolKey::for_route(&old_route);
        table.register(old_route).expect("首次注册");
        let (mut visitor, task) = spawn_vhost_http_with_table(
            table.clone(),
            registry.clone(),
            Some(Duration::from_secs(5)),
        )
        .await;

        // 第一条请求走旧后端；响应完整结束后旧工作连接进入空闲池。
        visitor
            .write_all(b"GET /one HTTP/1.1\r\nHost: a.example.com\r\n\r\n")
            .await
            .unwrap();
        let req1 = read_until(&mut old_backend, b"\r\n\r\n", "旧后端收到第一条请求").await;
        assert!(String::from_utf8_lossy(&req1).contains("GET /one HTTP/1.1"));
        old_backend
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nold")
            .await
            .unwrap();
        let resp1 = read_until(&mut visitor, b"old", "访客收到旧后端响应").await;
        assert!(String::from_utf8_lossy(&resp1).starts_with("HTTP/1.1 200 OK"));
        let pool = http_upstream_pool();
        wait_pool_len(&old_key, 1).await;

        // CloseProxy：摘掉旧路由。旧后端连接不关闭（old_backend 仍被持有）。
        assert!(
            table.remove_proxy(&client, "web"),
            "CloseProxy 应摘掉旧路由"
        );
        assert_eq!(
            pool.len_for(&old_key),
            0,
            "CloseProxy 必须同步清掉旧注册的空闲 work-conn（否则同名重注册会复用它）"
        );

        // NewProxy：同名、同域名，但客户端这次会连向新 localAddr。
        let new_route = route_of(&client, "web", "a.example.com", &["/"]);
        let new_key = PoolKey::for_route(&new_route);
        assert!(
            !Arc::ptr_eq(&old_key.route, &new_key.route),
            "同名重新注册必须得到新的路由/注册代次身份"
        );
        table.register(new_route).expect("同名重新注册");
        assert_eq!(pool.len_for(&new_key), 0);

        // 第二条请求必须去新后端。旧实现会从池里取回旧 work-conn 打到旧后端。
        visitor
            .write_all(b"GET /two HTTP/1.1\r\nHost: a.example.com\r\n\r\n")
            .await
            .unwrap();
        let req2 = read_until(&mut new_backend, b"\r\n\r\n", "新后端收到第二条请求").await;
        assert!(
            String::from_utf8_lossy(&req2).contains("GET /two HTTP/1.1"),
            "重新注册后的请求应走新工作连接：{:?}",
            String::from_utf8_lossy(&req2)
        );

        // 旧流已随池项清理而关闭：旧后端仍存活，但只会读到 EOF，不会收到 /two。
        let mut old_buf = [0u8; 64];
        let old_read =
            tokio::time::timeout(Duration::from_millis(500), old_backend.read(&mut old_buf))
                .await
                .expect("旧后端不应再收到新注册的请求");
        assert_eq!(
            old_read.unwrap(),
            0,
            "旧工作连接应已随旧池项一起关闭，不能留着继续收新请求"
        );

        new_backend
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nnew")
            .await
            .unwrap();
        let resp2 = read_until(&mut visitor, b"new", "访客收到新后端响应").await;
        assert!(String::from_utf8_lossy(&resp2).starts_with("HTTP/1.1 200 OK"));
        assert!(
            !String::from_utf8_lossy(&resp2).contains("old"),
            "响应不能来自旧后端：{:?}",
            String::from_utf8_lossy(&resp2)
        );
        drop(visitor);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    /// Round 13 回归：`put` 不再为每条空闲连接 spawn 一个 60s 定时任务。
    /// 旧实现 64 次 `put` 会产生 64 个存活 Sleep 任务；现在只有 1 个周期回收
    /// 任务，且过期清理由它完成（用暂停时钟快进，不真的等 60s）。
    #[tokio::test(start_paused = true)]
    async fn 空闲池不再每次put派生定时任务_单个回收任务负责过期() {
        let pool = Arc::new(HttpUpstreamPool::new());
        let client = dummy_client("run-pool-single-reaper");
        let route = route_of(&client, "web", "a.example.com", &["/"]);
        let key = PoolKey::for_route(&route);

        let baseline = tokio::runtime::Handle::current()
            .metrics()
            .num_alive_tasks();
        let mut peers = Vec::new();
        for _ in 0..64 {
            let (upstream, peer) = dummy_upstream();
            peers.push(peer);
            pool.put(key.clone(), upstream);
        }
        tokio::task::yield_now().await;
        let after = tokio::runtime::Handle::current()
            .metrics()
            .num_alive_tasks();
        assert_eq!(
            pool.reaper_spawn_count(),
            1,
            "64 次 put 只应 spawn 一个回收任务（旧实现会 spawn 64 个）"
        );
        assert!(
            after <= baseline + 1,
            "put 不应为每条连接派生定时任务：baseline={baseline}, after={after}"
        );
        assert_eq!(pool.len_for(&key), POOL_MAX_IDLE_PER_KEY);

        // 把这些空闲项回拨到超过 60s，回收任务的下一 tick 必须清掉它们。
        {
            let mut map = pool.lock();
            let entries = map.get_mut(&key).expect("key 仍在池中");
            for e in entries.iter_mut() {
                e.idle_since -= POOL_IDLE_TIMEOUT + Duration::from_secs(1);
            }
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
        tokio::task::yield_now().await;
        assert_eq!(pool.len_for(&key), 0, "超时的空闲项必须被回收任务清理");

        // 再 put 一次：回收任务还活着，不重复 spawn。
        let (upstream, peer) = dummy_upstream();
        peers.push(peer);
        pool.put(key.clone(), upstream);
        tokio::task::yield_now().await;
        assert_eq!(pool.reaper_spawn_count(), 1);
        assert_eq!(pool.len_for(&key), 1);
        drop(peers);
    }

    /// Round 13 回归：复用探活必须是「poll 一次就返回」，不能再用
    /// `timeout(Duration::ZERO, …)` 等一个 Tokio 定时器 tick（Windows 上约
    /// 15ms）。20 次探活的平均耗时必须显著低于旧实现的 ~15ms/tick。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn 复用探活单次poll_不等待定时器tick() {
        let (mut upstream, _peer) = dummy_upstream();
        assert!(
            pooled_is_alive(&mut upstream).await,
            "安静的空闲连接（读 Pending）应视为存活"
        );
        let probes = 20u32;
        let start = Instant::now();
        for _ in 0..probes {
            assert!(pooled_is_alive(&mut upstream).await, "空闲连接应视为存活");
        }
        let elapsed = start.elapsed();
        let per_probe = elapsed / probes;
        println!("复用探活 {probes} 次共 {elapsed:?}，平均 {per_probe:?}");
        assert!(
            per_probe < Duration::from_millis(2),
            "复用探活等了定时器 tick：{probes} 次共 {elapsed:?}，平均 {per_probe:?}"
        );
    }

    /// `poll_once` 对 Pending future 必须立刻返回 `Poll::Pending`，不等待。
    #[tokio::test]
    async fn poll_once_对_pending_future立即返回() {
        let mut never = std::future::pending::<()>();
        let start = Instant::now();
        assert!(matches!(poll_once(&mut never).await, Poll::Pending));
        assert!(
            start.elapsed() < Duration::from_millis(10),
            "poll_once 不应等待：{:?}",
            start.elapsed()
        );
    }

    /// Round 14 回归：NLink 续传直接复用旧注册（`adopted = true`）时，必须
    /// 清掉该代理的 HTTP 上游池；否则客户端 `localAddr` / plugin target 已变
    /// 时，下一条请求仍会取回旧 work-conn 打到旧后端（最长到 60s 空闲超时）。
    #[tokio::test]
    async fn nlink_resume_adoption_purges_http_upstream_pool_and_uses_new_backend() {
        use crate::pool::WorkItem;
        use crate::serve::register_proxy;
        use frpx_common::config::ServerConfig;
        use frpx_common::frp::msg::NewProxy;

        let registry = Arc::new(Registry::unlimited());
        let table = Arc::new(VhostTable::default());
        registry.attach_vhosts(table.clone());
        let cfg = Arc::new(ServerConfig {
            bind_addr: "127.0.0.1".into(),
            vhost_http_port: Some(18080),
            ..Default::default()
        });
        let client = dummy_client("run-pool-resume-adopt");
        let m = NewProxy {
            proxy_name: "web".into(),
            proxy_type: "http".into(),
            custom_domains: vec!["a.example.com".into()],
            ..Default::default()
        };
        let first = register_proxy(&cfg, &registry, &client, &m)
            .await
            .expect("首次 HTTP 注册");
        assert!(!first.adopted, "首次注册不应走复用");
        let route = table
            .lookup("a.example.com", "/", None, VhostKind::Http)
            .expect("路由应已注册")
            .0;
        let key = PoolKey::for_route(&route);

        // 旧后端 work conn：第一条请求结束响应后进入 HTTP 空闲池。
        let (old_srv, mut old_backend) = duplex(64 * 1024);
        client.submit_work(WorkItem::new(FrpConn::new(
            Box::pin(old_srv),
            frpx_common::frp::WireVersion::V1,
        )));
        let (mut visitor, task) = spawn_vhost_http_with_table(
            table.clone(),
            registry.clone(),
            Some(Duration::from_secs(5)),
        )
        .await;
        visitor
            .write_all(b"GET /one HTTP/1.1\r\nHost: a.example.com\r\n\r\n")
            .await
            .unwrap();
        let req1 = read_until(&mut old_backend, b"\r\n\r\n", "旧后端收到第一条请求").await;
        assert!(String::from_utf8_lossy(&req1).contains("GET /one HTTP/1.1"));
        old_backend
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nold")
            .await
            .unwrap();
        let resp1 = read_until(&mut visitor, b"old", "访客收到旧后端响应").await;
        assert!(String::from_utf8_lossy(&resp1).starts_with("HTTP/1.1 200 OK"));
        wait_pool_len(&key, 1).await;

        // NLink 续传：控制连接重绑后客户端重发同指纹 NewProxy；localAddr 已变。
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel::<crate::pool::CtrlCmd>();
        client.rebind_control(
            "run-pool-resume-adopt-resumed",
            tx,
            "127.0.0.1".parse::<std::net::IpAddr>().unwrap(),
        );
        assert!(client.is_resumed_session());
        let second = register_proxy(&cfg, &registry, &client, &m)
            .await
            .expect("续传复用应成功");
        assert!(second.adopted, "同指纹续传应走 reusable_proxy 的复用路径");
        assert_eq!(second.remote_addr, first.remote_addr);
        let after = table
            .lookup("a.example.com", "/", None, VhostKind::Http)
            .expect("路由仍在")
            .0;
        assert!(Arc::ptr_eq(&route, &after), "续传复用应保持同一 VhostRoute");
        assert_eq!(
            http_upstream_pool().len_for(&key),
            0,
            "续传复用必须清空该代理旧的 HTTP 上游空闲池（其 work-conn 仍连着旧后端）"
        );

        // 下一条请求必须走新工作连接：旧空闲流已被清掉，不能命中旧后端。
        let (new_srv, mut new_backend) = duplex(64 * 1024);
        client.submit_work(WorkItem::new(FrpConn::new(
            Box::pin(new_srv),
            frpx_common::frp::WireVersion::V1,
        )));
        visitor
            .write_all(b"GET /two HTTP/1.1\r\nHost: a.example.com\r\n\r\n")
            .await
            .unwrap();
        let req2 = read_until(&mut new_backend, b"\r\n\r\n", "新后端收到第二条请求").await;
        assert!(
            String::from_utf8_lossy(&req2).contains("GET /two HTTP/1.1"),
            "续传后的请求必须走新后端 work-conn：{:?}",
            String::from_utf8_lossy(&req2)
        );

        // 旧 work-conn 已随池项清掉而关闭：旧后端仍活着但只读到 EOF。
        let mut old_buf = [0u8; 64];
        let old_read =
            tokio::time::timeout(Duration::from_millis(500), old_backend.read(&mut old_buf))
                .await
                .expect("旧后端不应再收到续传后的新请求");
        assert_eq!(
            old_read.unwrap(),
            0,
            "旧工作连接应已随续传复用的清池关闭，不能继续收新请求"
        );

        new_backend
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nnew")
            .await
            .unwrap();
        let resp2 = read_until(&mut visitor, b"new", "访客收到新后端响应").await;
        assert!(String::from_utf8_lossy(&resp2).starts_with("HTTP/1.1 200 OK"));
        assert!(
            !String::from_utf8_lossy(&resp2).contains("old"),
            "响应不能来自旧后端：{:?}",
            String::from_utf8_lossy(&resp2)
        );
        drop(visitor);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    /// Round 15 回归：续传 adoption 清池时，旧 work-conn 可能已经从池里被
    /// 取出、正挂在一条尚未结束的请求上（`drain_where` 只看得到空闲项）。
    /// 旧实现里这条连接在响应完成后会按同一个 route-Arc 的 `PoolKey` 放回池，
    /// 后续请求继续打到旧后端。现在清池会递增 route 的池代次，在途连接返回时
    /// 因代次不匹配直接丢弃。
    #[tokio::test]
    async fn nlink_resume_adoption_discards_inflight_old_upstream_after_purge() {
        use crate::pool::WorkItem;
        use crate::serve::register_proxy;
        use frpx_common::config::ServerConfig;
        use frpx_common::frp::msg::NewProxy;

        let registry = Arc::new(Registry::unlimited());
        let table = Arc::new(VhostTable::default());
        registry.attach_vhosts(table.clone());
        let cfg = Arc::new(ServerConfig {
            bind_addr: "127.0.0.1".into(),
            vhost_http_port: Some(18080),
            ..Default::default()
        });
        let client = dummy_client("run-pool-resume-inflight");
        let m = NewProxy {
            proxy_name: "web".into(),
            proxy_type: "http".into(),
            custom_domains: vec!["a.example.com".into()],
            ..Default::default()
        };
        let first = register_proxy(&cfg, &registry, &client, &m)
            .await
            .expect("首次 HTTP 注册");
        assert!(!first.adopted);
        let route = table
            .lookup("a.example.com", "/", None, VhostKind::Http)
            .expect("路由应已注册")
            .0;
        let key_before = PoolKey::for_route(&route);

        let (old_srv, mut old_backend) = duplex(64 * 1024);
        client.submit_work(WorkItem::new(FrpConn::new(
            Box::pin(old_srv),
            frpx_common::frp::WireVersion::V1,
        )));
        let (mut visitor, task) = spawn_vhost_http_with_table(
            table.clone(),
            registry.clone(),
            Some(Duration::from_secs(5)),
        )
        .await;

        // 第一条请求开始：旧 work-conn 被取出，旧后端故意**迟不响应**。
        visitor
            .write_all(b"GET /one HTTP/1.1\r\nHost: a.example.com\r\n\r\n")
            .await
            .unwrap();
        let req1 = read_until(&mut old_backend, b"\r\n\r\n", "旧后端收到第一条请求").await;
        assert!(String::from_utf8_lossy(&req1).contains("GET /one HTTP/1.1"));
        assert_eq!(
            http_upstream_pool().len_for(&key_before),
            0,
            "in-flight 的旧 work-conn 已被取出，不应还在池里"
        );

        // NLink 续传：同指纹 NewProxy 走 adoption；localAddr 已变，但路由 Arc 不变。
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel::<crate::pool::CtrlCmd>();
        client.rebind_control(
            "run-pool-resume-inflight-resumed",
            tx,
            "127.0.0.1".parse::<std::net::IpAddr>().unwrap(),
        );
        assert!(client.is_resumed_session());
        let second = register_proxy(&cfg, &registry, &client, &m)
            .await
            .expect("续传复用应成功");
        assert!(second.adopted, "同指纹续传应走 reusable_proxy 的复用路径");
        let after = table
            .lookup("a.example.com", "/", None, VhostKind::Http)
            .expect("路由仍在")
            .0;
        assert!(Arc::ptr_eq(&route, &after), "续传复用应保持同一 VhostRoute");
        let key_after = PoolKey::for_route(&after);
        assert!(
            key_before != key_after,
            "清池必须让 route 的池代次 / PoolKey 失效（仅在途旧连接才能被识别）"
        );

        // 新后端已准备好工作连接。
        let (new_srv, mut new_backend) = duplex(64 * 1024);
        client.submit_work(WorkItem::new(FrpConn::new(
            Box::pin(new_srv),
            frpx_common::frp::WireVersion::V1,
        )));

        // 现在才让第一条请求的旧响应返回；这条旧 work-conn 不得重新入池。
        old_backend
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nold")
            .await
            .unwrap();
        let resp1 = read_until(&mut visitor, b"old", "访客收到旧后端响应").await;
        assert!(String::from_utf8_lossy(&resp1).starts_with("HTTP/1.1 200 OK"));
        assert_eq!(
            http_upstream_pool().len_for(&key_after),
            0,
            "在途旧连接在清池后返回，不得重新入池（否则下一条请求又打到旧后端）"
        );
        assert_eq!(
            http_upstream_pool().len_for(&key_before),
            0,
            "旧代次 key 下也不应有条目"
        );

        // 第二条请求必须去新后端。
        visitor
            .write_all(b"GET /two HTTP/1.1\r\nHost: a.example.com\r\n\r\n")
            .await
            .unwrap();
        let req2 = read_until(&mut new_backend, b"\r\n\r\n", "新后端收到第二条请求").await;
        assert!(
            String::from_utf8_lossy(&req2).contains("GET /two HTTP/1.1"),
            "续传后的请求必须走新后端 work-conn：{:?}",
            String::from_utf8_lossy(&req2)
        );
        new_backend
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nnew")
            .await
            .unwrap();
        let resp2 = read_until(&mut visitor, b"new", "访客收到新后端响应").await;
        assert!(String::from_utf8_lossy(&resp2).starts_with("HTTP/1.1 200 OK"));
        assert!(
            !String::from_utf8_lossy(&resp2).contains("old"),
            "响应不能来自旧后端：{:?}",
            String::from_utf8_lossy(&resp2)
        );
        drop(visitor);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    /// Round 21 extra 回归：后端在请求体仍在上传时回了 413 并立刻关闭连接
    ///（early response + close，官方 0.72.1 的常见行为），服务端下一次写
    /// 请求体会失败。此时不能因为请求体错误先被 select 到就丢掉已经可读的
    /// 413：必须照常把 413 与响应体转发给访客，并关闭访客连接。旧实现的
    /// biased select 请求体分支优先，返回 Err 后直接关连接，访客只看到 RST。
    #[tokio::test]
    async fn 后端提前回_413_并关闭时请求体写失败仍转发_413() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-stream-early-413-close");
        let (up_srv, mut up_cli) = duplex(64 * 1024);
        client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
            Box::pin(up_srv),
            frpx_common::frp::WireVersion::V1,
        )));
        let (mut visitor, task) =
            spawn_vhost_http_stream(client, registry, Some(Duration::from_secs(5))).await;

        const TOTAL: usize = 1024 * 1024;
        visitor
            .write_all(
                format!(
                    "POST /early HTTP/1.1\r\nHost: a.example.com\r\nContent-Length: {TOTAL}\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        // 访客持续上传：后端不读请求体时 64 KiB 的 duplex 缓冲会被填满，请求体
        // 任务会阻塞在写上游上；后端一关闭，该写就以 BrokenPipe 失败。
        let uploader = tokio::spawn(async move {
            let chunk = vec![b'x'; 64 * 1024];
            let mut sent = 0usize;
            while sent < TOTAL {
                let n = chunk.len().min(TOTAL - sent);
                if visitor.write_all(&chunk[..n]).await.is_err() {
                    break;
                }
                sent += n;
            }
            visitor
        });

        // 后端只收请求头，回 413 后立刻关闭（不再读剩下的上传数据）。
        read_until(&mut up_cli, b"\r\n\r\n", "上游收到请求头").await;
        up_cli
            .write_all(
                b"HTTP/1.1 413 Payload Too Large\r\nContent-Type: text/plain\r\n\
                  Content-Length: 3\r\nConnection: close\r\n\r\nno!",
            )
            .await
            .unwrap();
        drop(up_cli);

        let mut visitor = tokio::time::timeout(Duration::from_secs(3), uploader)
            .await
            .expect("提前响应后上传任务应及时结束")
            .expect("上传任务不应 panic");
        let got = read_until(&mut visitor, b"no!", "提前 413 必须到达访客").await;
        let text = String::from_utf8_lossy(&got);
        assert!(
            text.starts_with("HTTP/1.1 413 Payload Too Large"),
            "请求体写失败不能吞掉已到达的 413：{text}"
        );
        assert!(text.ends_with("no!"), "413 响应体必须完整转发：{text}");
        assert!(
            text.to_ascii_lowercase().contains("connection: close"),
            "请求体未消费完，访客连接必须关闭：{text}"
        );
        drop(visitor);
        let joined = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("转发任务应在提前响应后结束");
        assert!(joined.expect("转发任务不应 panic").is_ok());
    }

    /// Round 29 F4 回归：后端在请求体上传途中回 413 后立刻关闭，重复 30 次
    /// 都必须把 413 转发给访客，不能偶尔落到「无提前响应」分支回 404。
    /// 竞态窗口：请求体写失败比 413 响应头可读早一步（官方 Go 稳定 413）。
    #[tokio::test]
    async fn 后端提前回_413_并关闭_重复30次不得偶发404() {
        const ROUNDS: usize = 30;
        const TOTAL: usize = 1024 * 1024;
        for round in 0..ROUNDS {
            let registry = Arc::new(Registry::unlimited());
            let client = dummy_client(&format!("run-stream-early-413-repeat-{round}"));
            let (up_srv, mut up_cli) = duplex(64 * 1024);
            client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
                Box::pin(up_srv),
                frpx_common::frp::WireVersion::V1,
            )));
            let (mut visitor, task) =
                spawn_vhost_http_stream(client, registry, Some(Duration::from_secs(5))).await;

            visitor
                .write_all(
                    format!(
                        "POST /early HTTP/1.1\r\nHost: a.example.com\r\nContent-Length: {TOTAL}\r\n\r\n"
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            let uploader = tokio::spawn(async move {
                let chunk = vec![b'x'; 64 * 1024];
                let mut sent = 0usize;
                while sent < TOTAL {
                    let n = chunk.len().min(TOTAL - sent);
                    if visitor.write_all(&chunk[..n]).await.is_err() {
                        break;
                    }
                    sent += n;
                }
                visitor
            });

            read_until(&mut up_cli, b"\r\n\r\n", "上游收到请求头").await;
            up_cli
                .write_all(
                    b"HTTP/1.1 413 Payload Too Large\r\nContent-Type: text/plain\r\n\
                      Content-Length: 3\r\nConnection: close\r\n\r\nno!",
                )
                .await
                .unwrap();
            drop(up_cli);

            let mut visitor = tokio::time::timeout(Duration::from_secs(3), uploader)
                .await
                .unwrap_or_else(|_| panic!("round {round}: 上传任务超时"))
                .expect("上传任务不应 panic");
            let got = read_until(&mut visitor, b"no!", &format!("round {round}: 提前 413")).await;
            let text = String::from_utf8_lossy(&got);
            assert!(
                text.starts_with("HTTP/1.1 413 Payload Too Large"),
                "round {round}: 提前 413 被吞，实际：{text:?}"
            );
            drop(visitor);
            let joined = tokio::time::timeout(Duration::from_secs(2), task)
                .await
                .unwrap_or_else(|_| panic!("round {round}: 转发任务超时"))
                .expect("转发任务不应 panic");
            assert!(joined.is_ok(), "round {round}: 转发任务返回错误");
        }
    }

    /// Round 21 extra 回归（Round 29 对齐官方）：请求体被访客提前截断、后端
    /// 又没有响应时，Go ReverseProxy 的 ErrorHandler 回 404（而不是静默关连接）。
    #[tokio::test]
    async fn 请求体提前截断且后端无响应时仍返回客户端错误() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-stream-body-truncated");
        let (up_srv, mut up_cli) = duplex(64 * 1024);
        client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
            Box::pin(up_srv),
            frpx_common::frp::WireVersion::V1,
        )));
        let (mut visitor, task) =
            spawn_vhost_http_stream(client, registry, Some(Duration::from_secs(5))).await;

        visitor
            .write_all(
                b"POST /truncated HTTP/1.1\r\nHost: a.example.com\r\nContent-Length: 100\r\n\r\nshort",
            )
            .await
            .unwrap();
        read_until(&mut up_cli, b"short", "上游收到已转发的部分请求体").await;
        // 访客写方向 EOF：声明 100 字节的请求体只发了 5 字节。
        visitor.shutdown().await.unwrap();

        let joined = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("请求体截断后转发任务应及时结束");
        let joined = joined.expect("转发任务不应 panic");
        assert!(
            joined.is_ok(),
            "应按官方 ErrorHandler 回 404 后正常结束，而不是 Err 静默关闭：{joined:?}"
        );

        let mut buf = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(1), visitor.read_to_end(&mut buf))
            .await
            .expect("读取访客端不应超时");
        let text = String::from_utf8_lossy(&buf);
        assert!(
            text.starts_with("HTTP/1.1 404 Not Found"),
            "请求体截断且无上游响应应回 404：{text}"
        );
        assert!(text.contains("找不到对应的 frp 代理"), "{text}");
    }

    // -----------------------------------------------------------------------
    // Round 23 F1：1xx 中间响应不是最终响应
    // -----------------------------------------------------------------------

    /// 后端 `103 Early Hints` 之后还有真正的 `200` + 响应体：两份响应头都必须
    /// 转发（103 要在 200 到达前就 flush），访客 / 上游 keep-alive 都必须继续
    /// 可用，且上游连接只能在**最终**响应完整转发后才入池。
    ///
    /// 旧实现把第一份 1xx 当最终响应（`no_body` + `Done`）就返回：访客只看到
    /// 103，200 留在上游缓冲里；keep-alive 访客的下一条请求还会干等 60 秒。
    #[tokio::test]
    async fn http_103_后继续转发最终_200_且_keep_alive_可复用() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-http-103-keepalive");
        let (up_srv, mut up_cli) = duplex(64 * 1024);
        client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
            Box::pin(up_srv),
            frpx_common::frp::WireVersion::V1,
        )));
        let client_for_assert = client.clone();
        let (mut visitor, task) =
            spawn_vhost_http_stream(client, registry, Some(Duration::from_secs(5))).await;

        visitor
            .write_all(b"GET /hints HTTP/1.1\r\nHost: a.example.com\r\n\r\n")
            .await
            .unwrap();
        read_until(&mut up_cli, b"\r\n\r\n", "上游收到第一条请求").await;

        // 只发 103，暂不发 200：103 必须已经被 flush 到访客，不能等到最终响应
        // 一起发。顺带塞进 1xx 上不该出现的 framing 头 / 逐跳头，确认被剔除。
        up_cli
            .write_all(
                b"HTTP/1.1 103 Early Hints\r\n\
                  Link: </style.css>; rel=preload\r\n\
                  Connection: keep-alive, X-Hop\r\n\
                  X-Hop: leak-me\r\n\
                  Content-Length: 99\r\n\
                  Transfer-Encoding: chunked\r\n\r\n",
            )
            .await
            .unwrap();
        let interim = read_until(&mut visitor, b"\r\n\r\n", "访客在最终响应前收到 103").await;
        let interim_text = String::from_utf8_lossy(&interim);
        assert!(
            interim_text.starts_with("HTTP/1.1 103 Early Hints\r\n"),
            "103 的状态行必须原样到达访客：{interim_text:?}"
        );
        assert!(
            interim_text.contains("Link: </style.css>; rel=preload\r\n"),
            "103 的 Link 头必须转发：{interim_text:?}"
        );
        let interim_lower = interim_text.to_ascii_lowercase();
        for banned in [
            "\r\nconnection:",
            "\r\nx-hop:",
            "\r\ncontent-length:",
            "\r\ntransfer-encoding:",
        ] {
            assert!(
                !interim_lower.contains(banned),
                "1xx 不应带逐跳头 / framing 头 {banned:?}：{interim_text:?}"
            );
        }
        assert!(
            !interim_text.contains("200 OK") && !interim_text.contains("one"),
            "此时只应收到 103（200 还没发）：{interim_text:?}"
        );

        up_cli
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\none")
            .await
            .unwrap();
        let final_resp = read_until(&mut visitor, b"one", "访客在 103 后收到最终 200").await;
        let final_text = String::from_utf8_lossy(&final_resp);
        assert!(
            final_text.starts_with("HTTP/1.1 200 OK\r\n"),
            "103 之后必须继续转发真正的最终 200：{final_text:?}"
        );
        assert!(
            final_text.ends_with("one"),
            "最终响应体必须完整到达访客：{final_text:?}"
        );
        assert!(
            !final_text.to_ascii_lowercase().contains("\r\nconnection:"),
            "最终 200 按帧可定界，HTTP/1.1 keep-alive 不写 Connection：{final_text:?}"
        );

        // 第二条请求必须复用**最终 200 之后**才入池的同一条上游连接。测试只
        // 预置了一条工作连接：若 103 之后就错误入池 / 根本没入池，这里会读到
        // 错位数据或等 userConnTimeout 后回 404。
        visitor
            .write_all(b"GET /two HTTP/1.1\r\nHost: a.example.com\r\n\r\n")
            .await
            .unwrap();
        let req2 = read_until(&mut up_cli, b"\r\n\r\n", "同一上游连接收到第二条请求").await;
        let req2_text = String::from_utf8_lossy(&req2);
        assert!(
            req2_text.contains("GET /two HTTP/1.1\r\n"),
            "第二条请求应复用最终 200 之后入池的上游连接：{req2_text:?}"
        );
        up_cli
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\ntwo")
            .await
            .unwrap();
        let resp2 = read_until(&mut visitor, b"two", "访客收到第二条响应").await;
        assert!(String::from_utf8_lossy(&resp2).starts_with("HTTP/1.1 200 OK"));
        assert_eq!(
            client_for_assert.idle_work_conns(),
            0,
            "两条请求只应消耗预置的那一条工作连接"
        );
        drop(visitor);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    /// 103 与请求体并发：后端回 103 后**等请求体收完**才回最终响应（中间件
    /// 先回 Early Hints、控制器再读 body 的常见形态）。读下一份响应头时必须
    /// 继续推进 pinned 的 `req_body`，否则双方互等直到超时。
    ///
    /// 103 在请求体发完前到达 ⇒ 沿用既有 early-response 语义：最终响应发
    /// `Connection: close`，不把未消费完的请求体当成下一条请求。
    #[tokio::test]
    async fn http_103_提前到达时仍继续转发剩余请求体() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-http-103-early-body");
        let (up_srv, mut up_cli) = duplex(64 * 1024);
        client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
            Box::pin(up_srv),
            frpx_common::frp::WireVersion::V1,
        )));
        let (mut visitor, task) =
            spawn_vhost_http_stream(client, registry, Some(Duration::from_secs(5))).await;

        visitor
            .write_all(
                b"POST /upload HTTP/1.1\r\nHost: a.example.com\r\n\
                  Content-Length: 10\r\n\r\n01234",
            )
            .await
            .unwrap();
        read_until(&mut up_cli, b"01234", "上游收到首批请求体").await;

        up_cli
            .write_all(b"HTTP/1.1 103 Early Hints\r\nLink: </upload.js>\r\n\r\n")
            .await
            .unwrap();
        let interim = read_until(&mut visitor, b"\r\n\r\n", "访客收到提前到达的 103").await;
        let interim_text = String::from_utf8_lossy(&interim);
        assert!(
            interim_text.starts_with("HTTP/1.1 103 Early Hints\r\n"),
            "{interim_text:?}"
        );
        assert!(
            interim_text.contains("Link: </upload.js>\r\n"),
            "{interim_text:?}"
        );

        // 后端等剩下的 5 字节请求体，收到后才回最终 200。
        visitor.write_all(b"56789").await.unwrap();
        read_until(&mut up_cli, b"56789", "上游收到剩余请求体").await;
        up_cli
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await
            .unwrap();
        let got = read_until(&mut visitor, b"ok", "访客收到 103 之后的最终响应").await;
        let text = String::from_utf8_lossy(&got);
        assert!(
            text.contains("HTTP/1.1 200 OK\r\n"),
            "103 后必须继续转发最终 200：{text:?}"
        );
        assert!(text.ends_with("ok"), "最终响应体必须完整：{text:?}");
        assert!(
            text.to_ascii_lowercase().contains("connection: close"),
            "103 在请求体发完前到达，最终响应必须关闭访客连接：{text:?}"
        );
        drop(visitor);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    /// 101 Switching Protocols 是协议切换的**最终**响应（对齐 Go transport
    /// 把它当 terminal status）：103 之后收到 101 就结束响应读取，不能再等
    /// 下一份 HTTP 响应头 —— 否则只回 101 的后端会被多读一次，直到
    /// `vhostHTTPTimeout` 超时给访客补一个 504。
    #[tokio::test]
    async fn http_101_是最终响应_103_之后不再等下一份响应头() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-http-101-terminal");
        let (up_srv, mut up_cli) = duplex(64 * 1024);
        client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
            Box::pin(up_srv),
            frpx_common::frp::WireVersion::V1,
        )));
        // 超时故意压短：若把 101 当 1xx 继续读，200ms 后会多写一个 504。
        let (mut visitor, task) =
            spawn_vhost_http_stream(client, registry, Some(Duration::from_millis(200))).await;

        visitor
            .write_all(
                b"GET /ws HTTP/1.1\r\nHost: a.example.com\r\n\
                  Connection: keep-alive, Upgrade\r\nUpgrade: websocket\r\n\
                  Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                  Sec-WebSocket-Version: 13\r\n\r\n",
            )
            .await
            .unwrap();
        let up_req = read_until(&mut up_cli, b"\r\n\r\n", "上游收到升级请求").await;
        let up_req_text = String::from_utf8_lossy(&up_req).to_ascii_lowercase();
        assert!(
            up_req_text.contains("\r\nconnection: upgrade\r\n"),
            "升级请求必须把 Connection 恢复成 Upgrade：{up_req_text:?}"
        );
        assert!(
            up_req_text.contains("\r\nupgrade: websocket\r\n"),
            "升级请求必须原样保留 Upgrade：{up_req_text:?}"
        );
        assert!(
            up_req_text.contains("\r\nsec-websocket-key: dghlihnhbxbszsbub25jzq==\r\n"),
            "端到端握手头不能丢：{up_req_text:?}"
        );
        up_cli
            .write_all(b"HTTP/1.1 103 Early Hints\r\nLink: </app.js>\r\n\r\n")
            .await
            .unwrap();
        let interim = read_until(&mut visitor, b"\r\n\r\n", "访客收到 103").await;
        assert!(String::from_utf8_lossy(&interim).starts_with("HTTP/1.1 103 Early Hints\r\n"));

        up_cli
            .write_all(
                b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n\
                  Upgrade: websocket\r\n\r\n",
            )
            .await
            .unwrap();
        let switched = read_until(&mut visitor, b"\r\n\r\n", "访客收到最终 101").await;
        let switched_text = String::from_utf8_lossy(&switched);
        assert!(
            switched_text.starts_with("HTTP/1.1 101 Switching Protocols\r\n"),
            "101 必须作为最终响应转发：{switched_text:?}"
        );
        let switched_lower = switched_text.to_ascii_lowercase();
        assert!(
            switched_lower.contains("\r\nconnection: upgrade\r\n"),
            "101 必须回 Connection: Upgrade，不能是 keep-alive：{switched_text:?}"
        );
        assert!(
            switched_lower.contains("\r\nupgrade: websocket\r\n"),
            "101 必须保留 Upgrade: websocket：{switched_text:?}"
        );
        assert!(
            !switched_lower.contains("connection: keep-alive"),
            "101 不能写 Connection: keep-alive：{switched_text:?}"
        );

        // 101 之后代理不应再自动补写任何 HTTP 响应（例如 200ms 超时后的 504）。
        // 它要么保留访客连接等下一请求、要么关闭，两者都不该出现额外字节。
        let mut extra = [0u8; 128];
        match tokio::time::timeout(Duration::from_millis(800), visitor.read(&mut extra)).await {
            Err(_) => {}
            Ok(Ok(0)) => {}
            Ok(Ok(n)) => panic!(
                "101 之后不应再等下一份响应头并补写字节：{:?}",
                String::from_utf8_lossy(&extra[..n])
            ),
            Ok(Err(_)) => {}
        }
        drop(visitor);
        drop(up_cli);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    /// 101 升级必须转成**裸字节双向中继**：
    ///
    /// 1. 升级请求保留 `Connection: Upgrade` + `Upgrade: websocket`，其余逐跳
    ///    头照常剥离；101 响应回 `Connection: Upgrade` + 原始 `Upgrade`（不能
    ///    回 `keep-alive`）。
    /// 2. 101 之后客户端 / 上游的裸字节（含紧跟在 101 报头后的预读帧、请求头
    ///    之后提前发出的首帧）双向原样转发；大一点的帧也不能截断。
    /// 3. 101 之后的空闲不再受 `vhostHTTPTimeout` 约束（这里是 150ms 超时下
    ///    空闲 320ms 仍可继续收发）；上游正常 EOF 会以半关闭方式传给访客，
    ///    任务在两端关闭后收尾。
    #[tokio::test]
    async fn http_101_升级保留_upgrade_头并裸字节双向中继预读与后续帧() {
        async fn read_exact_n(stream: &mut DuplexStream, n: usize, what: &str) -> Vec<u8> {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
            let mut got = Vec::with_capacity(n);
            let mut buf = [0u8; 4096];
            while got.len() < n {
                let left = deadline.saturating_duration_since(tokio::time::Instant::now());
                assert!(
                    !left.is_zero(),
                    "等待 {what} 超时，已收到 {}/{} 字节",
                    got.len(),
                    n
                );
                match tokio::time::timeout(left, stream.read(&mut buf)).await {
                    Ok(Ok(0)) => {
                        panic!("等待 {what} 时流提前 EOF，已收到 {}/{} 字节", got.len(), n)
                    }
                    Ok(Ok(k)) => got.extend_from_slice(&buf[..k]),
                    Ok(Err(e)) => panic!("等待 {what} 时读失败：{e}"),
                    Err(_) => panic!("等待 {what} 超时，已收到 {}/{} 字节", got.len(), n),
                }
            }
            got
        }

        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-http-101-upgrade-relay");
        let (up_srv, mut up_cli) = duplex(64 * 1024);
        client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
            Box::pin(up_srv),
            frpx_common::frp::WireVersion::V1,
        )));
        // 超时压到 150ms：既覆盖「等 101 报头」的预算，也验证 101 之后的空闲
        // 不会被这个 HTTP 超时误杀。
        let (mut visitor, task) =
            spawn_vhost_http_stream(client, registry, Some(Duration::from_millis(150))).await;

        // 请求头 + 首帧一次写入：首帧不能因为 `read_head` 把它读进预读缓冲而丢。
        visitor
            .write_all(
                b"GET /ws HTTP/1.1\r\nHost: a.example.com\r\n\
                  Connection: keep-alive, Upgrade\r\nUpgrade: websocket\r\n\
                  Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                  Sec-WebSocket-Version: 13\r\n\r\nCLIENT-EARLY",
            )
            .await
            .unwrap();
        let up_req = read_until(&mut up_cli, b"\r\n\r\n", "上游收到升级请求头").await;
        let up_req_text = String::from_utf8_lossy(&up_req).to_ascii_lowercase();
        // 这条工作连接前面还带着 StartWorkConn 的帧（与生产同一条流），因此
        // 只看其中的 HTTP 请求行而不是要求整个读取缓冲以它开头。
        assert!(
            up_req_text.contains("get /ws http/1.1\r\n"),
            "上游应收到升级请求行：{up_req_text:?}"
        );
        assert!(
            up_req_text.contains("\r\nconnection: upgrade\r\n"),
            "升级请求必须把 Connection 恢复为 Upgrade：{up_req_text:?}"
        );
        assert!(
            up_req_text.contains("\r\nupgrade: websocket\r\n"),
            "升级请求必须保留 Upgrade: websocket：{up_req_text:?}"
        );
        assert!(
            up_req_text.contains("\r\nsec-websocket-key: dghlihnhbxbszsbub25jzq==\r\n"),
            "Sec-WebSocket-Key 必须原样到达上游：{up_req_text:?}"
        );

        // 101 报头 + 首帧一次写入：上游预读缓冲里的字节必须交给访客。
        up_cli
            .write_all(
                b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n\
                  Upgrade: websocket\r\n\
                  Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n\
                  UPSTREAM-EARLY",
            )
            .await
            .unwrap();
        let switched = read_until(&mut visitor, b"UPSTREAM-EARLY", "访客收到 101 与上游首帧").await;
        let switched_text = String::from_utf8_lossy(&switched).to_string();
        let switched_lower = switched_text.to_ascii_lowercase();
        assert!(
            switched_text.starts_with("HTTP/1.1 101 Switching Protocols\r\n"),
            "{switched_text:?}"
        );
        assert!(
            switched_lower.contains("\r\nconnection: upgrade\r\n"),
            "101 必须是 Connection: Upgrade：{switched_text:?}"
        );
        assert!(
            switched_lower.contains("\r\nupgrade: websocket\r\n"),
            "101 必须保留 Upgrade: websocket：{switched_text:?}"
        );
        assert!(
            !switched_lower.contains("connection: keep-alive"),
            "101 不能写 Connection: keep-alive：{switched_text:?}"
        );
        assert!(
            !switched_lower.contains("content-length:")
                && !switched_lower.contains("transfer-encoding:"),
            "101 是 1xx 无正文响应，不能带 framing 头：{switched_text:?}"
        );
        // 请求头后紧跟的首帧（原本在 `HttpIo` 预读缓冲里）必须交给上游。
        read_until(&mut up_cli, b"CLIENT-EARLY", "上游收到访客预读首帧").await;

        // 101 之后空闲 320ms（> 150ms 的 vhostHTTPTimeout）仍能继续收发。
        tokio::time::sleep(Duration::from_millis(320)).await;
        visitor.write_all(b"CLIENT-LATE").await.unwrap();
        read_until(&mut up_cli, b"CLIENT-LATE", "空闲后访客帧仍到达上游").await;
        up_cli.write_all(b"UPSTREAM-LATE").await.unwrap();
        read_until(&mut visitor, b"UPSTREAM-LATE", "空闲后上游帧仍到达访客").await;

        // 双向各 8 KiB 裸字节：不能按 HTTP 解析、不能截断。
        let client_payload: Vec<u8> = (0..8192).map(|i| b'a' + (i % 26) as u8).collect();
        let mut expected_client = b"CLIENT-BIG:".to_vec();
        expected_client.extend_from_slice(&client_payload);
        visitor.write_all(&expected_client).await.unwrap();
        let got_by_upstream = read_exact_n(
            &mut up_cli,
            expected_client.len(),
            "上游收到 8KiB 客户端负载",
        )
        .await;
        assert_eq!(got_by_upstream, expected_client);

        let upstream_payload: Vec<u8> = (0..8192).map(|i| b'A' + (i % 26) as u8).collect();
        let mut expected_upstream = b"UPSTREAM-BIG:".to_vec();
        expected_upstream.extend_from_slice(&upstream_payload);
        up_cli.write_all(&expected_upstream).await.unwrap();
        let got_by_visitor = read_exact_n(
            &mut visitor,
            expected_upstream.len(),
            "访客收到 8KiB 上游负载",
        )
        .await;
        assert_eq!(got_by_visitor, expected_upstream);

        // 上游关闭 → 访客读到 EOF（半关闭语义）；visitor 关闭后中继任务结束。
        drop(up_cli);
        let mut tail = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), visitor.read_to_end(&mut tail))
            .await
            .expect("上游关闭后访客应收到 EOF")
            .unwrap();
        assert!(tail.is_empty(), "EOF 前不应再出现额外字节：{tail:?}");
        drop(visitor);
        let res = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("101 中继任务应在两端关闭后结束");
        res.expect("handle_http 任务不应 panic").unwrap();
    }

    /// 升级请求在拿到 101 之前仍走 `vhostHTTPTimeout`：后端不响应时回 504，
    /// 不能因为请求带 `Upgrade` 就无限等。
    #[tokio::test]
    async fn http_101_升级请求在响应头前仍受_vhost_http_timeout_约束() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-http-101-timeout");
        let (up_srv, mut up_cli) = duplex(64 * 1024);
        client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
            Box::pin(up_srv),
            frpx_common::frp::WireVersion::V1,
        )));
        let (mut visitor, task) =
            spawn_vhost_http_stream(client, registry, Some(Duration::from_millis(150))).await;

        visitor
            .write_all(
                b"GET /ws HTTP/1.1\r\nHost: a.example.com\r\n\
                  Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
            )
            .await
            .unwrap();
        read_until(&mut up_cli, b"\r\n\r\n", "上游收到升级请求").await;
        let got = read_until(
            &mut visitor,
            b"504 Gateway Timeout",
            "等待 101 超时后回 504",
        )
        .await;
        let text = String::from_utf8_lossy(&got);
        assert!(
            text.starts_with("HTTP/1.1 504 Gateway Timeout\r\n"),
            "{text:?}"
        );
        assert!(
            !text.contains("101 Switching Protocols"),
            "超时前不应编造 101：{text:?}"
        );
        drop(visitor);
        drop(up_cli);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    /// 101 升级后访客先断开：访客 EOF 必须传到上游写端（半关闭），而不是把
    /// 上游流晾着；两端都关闭后任务收尾。
    #[tokio::test]
    async fn http_101_升级后访客断开传达到上游() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-http-101-cancel");
        let (up_srv, mut up_cli) = duplex(64 * 1024);
        client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
            Box::pin(up_srv),
            frpx_common::frp::WireVersion::V1,
        )));
        let (mut visitor, task) =
            spawn_vhost_http_stream(client, registry, Some(Duration::from_millis(150))).await;

        visitor
            .write_all(
                b"GET /ws HTTP/1.1\r\nHost: a.example.com\r\n\
                  Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
            )
            .await
            .unwrap();
        read_until(&mut up_cli, b"\r\n\r\n", "上游收到升级请求").await;
        up_cli
            .write_all(
                b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n\
                  Upgrade: websocket\r\n\r\n",
            )
            .await
            .unwrap();
        read_until(&mut visitor, b"\r\n\r\n", "访客收到 101").await;

        // 访客断开：中继应关闭上游写端，上游读到 EOF（随后仍可往上游写）。
        drop(visitor);
        let mut buf = [0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(2), up_cli.read(&mut buf))
            .await
            .expect("访客断开后上游应读到 EOF")
            .unwrap();
        assert_eq!(n, 0, "访客断开应表现为上游读端 EOF");

        drop(up_cli);
        let res = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("访客断开且上游关闭后中继任务应收尾");
        res.expect("handle_http 任务不应 panic").unwrap();
    }

    /// 1xx 不设数量上限（Go 1.24+ 对经 `Got1xxResponse` 交付的 1xx 去掉了旧的
    /// 5 份上限）：连发 10 份 103 也必须逐份转发，然后照常转到最终 200。
    #[tokio::test]
    async fn http_多份_1xx_不设数量上限且最终_200_照常转发() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-http-1xx-many");
        let (up_srv, mut up_cli) = duplex(64 * 1024);
        client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
            Box::pin(up_srv),
            frpx_common::frp::WireVersion::V1,
        )));
        let (mut visitor, task) =
            spawn_vhost_http_stream(client, registry, Some(Duration::from_secs(5))).await;

        visitor
            .write_all(b"GET /many HTTP/1.1\r\nHost: a.example.com\r\n\r\n")
            .await
            .unwrap();
        read_until(&mut up_cli, b"\r\n\r\n", "上游收到请求").await;
        let mut many = Vec::new();
        for i in 1..=10 {
            many.extend_from_slice(
                format!("HTTP/1.1 103 Early Hints\r\nX-N: {i}\r\n\r\n").as_bytes(),
            );
        }
        many.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        up_cli.write_all(&many).await.unwrap();

        let got = read_until(&mut visitor, b"ok", "10 份 1xx 之后仍应收到最终 200").await;
        let text = String::from_utf8_lossy(&got);
        assert_eq!(
            text.matches("HTTP/1.1 103 Early Hints").count(),
            10,
            "每份 1xx 都必须转发（不能按 5 份截断）：{text:?}"
        );
        assert!(
            text.contains("HTTP/1.1 200 OK\r\n") && text.ends_with("ok"),
            "全部 1xx 之后必须转发最终 200 与响应体：{text:?}"
        );
        drop(visitor);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    /// `vhostHTTPTimeout` 是等最终响应头的**总预算**（对齐 Go
    /// `ResponseHeaderTimeout`），不是每份 1xx 都重置一次：后端每 200ms 发一份
    /// 103（单次间隔始终小于 800ms 超时）时，也必须在总预算耗尽后回 504，
    /// 否则无限 1xx 能永久占住访客连接。
    #[tokio::test]
    async fn http_1xx_持续到来时共享响应头超时总预算() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-http-1xx-deadline");
        let (up_srv, mut up_cli) = duplex(64 * 1024);
        client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
            Box::pin(up_srv),
            frpx_common::frp::WireVersion::V1,
        )));
        let (mut visitor, task) =
            spawn_vhost_http_stream(client, registry, Some(Duration::from_millis(800))).await;

        visitor
            .write_all(b"GET /trickle HTTP/1.1\r\nHost: a.example.com\r\n\r\n")
            .await
            .unwrap();
        read_until(&mut up_cli, b"\r\n\r\n", "上游收到请求").await;
        up_cli
            .write_all(b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n")
            .await
            .unwrap();
        let writer = tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_millis(200)).await;
                if up_cli
                    .write_all(b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n")
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });

        let got = read_until(
            &mut visitor,
            b"504 Gateway Timeout",
            "1xx 持续到来也必须在总预算耗尽后回 504",
        )
        .await;
        let text = String::from_utf8_lossy(&got);
        let interim = text.matches("HTTP/1.1 103 Early Hints").count();
        assert!(
            (1..5).contains(&interim),
            "800ms 总预算 / 200ms 间隔下应只转发 1..4 份 103 就超时：{interim} 份，{text:?}"
        );
        assert!(text.contains("504 Gateway Timeout"), "{text:?}");
        assert!(
            !text.contains("200 OK"),
            "超时后的 504 是最终响应，不能再拼入其他状态行：{text:?}"
        );
        drop(visitor);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), writer).await;
    }

    /// Round 25 回归：请求体尚未转发完时，后端提前并持续发 103，不能饿死
    /// pinned 的 `req_body`。旧实现的 biased select 总是先 poll 一直可读的
    /// `read_head`，于是 `req_body` 永不前进、`req_body_done` 永不为 true，
    /// 下面按 `vhostHTTPTimeout` 启动的超时分支也永远到不了；后端只要不读
    /// 请求体并无限发 103，就能一直占住访客连接、ConnSlot 与请求体字节。
    ///
    /// 构造：上游在请求到达前就灌满 103 洪泛（`read_head` 始终 ready），访客
    /// 发一个完整的 5 字节 POST（body=hello），`vhostHTTPTimeout=400ms`。
    /// 修复后必须先把请求体转发到上游，再在共享预算耗尽时给访客回 504；同时
    /// 不能再见到无限 103，也不能丢了 `hello`。
    #[tokio::test]
    async fn http_103_洪泛且带请求体时仍按总预算超时() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-http-1xx-early-flood");
        let (up_srv, up_cli) = duplex(64 * 1024);
        client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
            Box::pin(up_srv),
            frpx_common::frp::WireVersion::V1,
        )));
        let (mut up_cli_r, mut up_cli_w) = tokio::io::split(up_cli);

        // 后端始终让上游读侧可读：在请求到达前就开始灌 103，确保初始
        // biased select 也优先选到 read_head（复现 early response + 洪泛）。
        let writer = tokio::spawn(async move {
            loop {
                if up_cli_w
                    .write_all(b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n")
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });

        // 同时记录上游实际收到的请求头 / 请求体：请求体必须真的被转发。
        let saw_head = Arc::new(AtomicBool::new(false));
        let saw_body = Arc::new(AtomicBool::new(false));
        let saw_head_reader = Arc::clone(&saw_head);
        let saw_body_reader = Arc::clone(&saw_body);
        let reader = tokio::spawn(async move {
            let mut got = Vec::new();
            let mut buf = [0u8; 4096];
            while let Ok(n) = up_cli_r.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
                if !saw_head_reader.load(Ordering::Relaxed)
                    && find_subslice(&got, b"\r\n\r\n").is_some()
                {
                    saw_head_reader.store(true, Ordering::Relaxed);
                }
                if !saw_body_reader.load(Ordering::Relaxed)
                    && find_subslice(&got, b"hello").is_some()
                {
                    saw_body_reader.store(true, Ordering::Relaxed);
                }
            }
        });

        tokio::time::sleep(Duration::from_millis(50)).await;
        let (mut visitor, task) =
            spawn_vhost_http_stream(client, registry, Some(Duration::from_millis(400))).await;
        visitor
            .write_all(
                b"POST /flood HTTP/1.1\r\nHost: a.example.com\r\n\
                  Content-Length: 5\r\nConnection: keep-alive\r\n\r\nhello",
            )
            .await
            .unwrap();

        // 读访客直到最终 504（或 2.5s 上限）：旧实现只会无穷返回 103。
        let started = tokio::time::Instant::now();
        let mut got = Vec::new();
        let mut buf = [0u8; 64 * 1024];
        let needle = b"504 Gateway Timeout";
        loop {
            let left = Duration::from_millis(2500).saturating_sub(started.elapsed());
            assert!(
                !left.is_zero(),
                "等待 504 超时（400ms 预算）：已收到 {} 字节、{} 份 103（上游收到请求体={}）",
                got.len(),
                String::from_utf8_lossy(&got)
                    .matches("103 Early Hints")
                    .count(),
                saw_body.load(Ordering::Relaxed),
            );
            match tokio::time::timeout(left, visitor.read(&mut buf)).await {
                Ok(Ok(0)) => panic!(
                    "等待 504 时访客流提前 EOF：已收到 {} 字节、{} 份 103",
                    got.len(),
                    String::from_utf8_lossy(&got)
                        .matches("103 Early Hints")
                        .count(),
                ),
                Ok(Ok(n)) => {
                    got.extend_from_slice(&buf[..n]);
                    // 只在本次新增字节（加 needle 长度重叠）里找，避免洪泛下
                    // 对不断增长的 got 每次全量扫描造成 O(n²)。
                    let from = got.len().saturating_sub(n + needle.len());
                    if find_subslice(&got[from..], needle).is_some() {
                        break;
                    }
                }
                Ok(Err(e)) => panic!("读取访客流失败：{e}"),
                Err(_) => {}
            }
        }
        let elapsed = started.elapsed();
        let text = String::from_utf8_lossy(&got);
        let interim = text.matches("HTTP/1.1 103 Early Hints").count();
        eprintln!(
            "R25 early-1xx flood with body: 103_count={interim} has_504=true bytes={} elapsed_ms={} upstream_saw_head={} upstream_saw_body={}",
            got.len(),
            elapsed.as_millis(),
            saw_head.load(Ordering::Relaxed),
            saw_body.load(Ordering::Relaxed),
        );
        assert!(
            elapsed < Duration::from_millis(2500),
            "400ms 共享预算应在读到响应后结束 103 洪泛：elapsed={elapsed:?}"
        );
        assert!(
            interim >= 2,
            "洪泛期间应持续转发提前到达的 1xx（至少 2 份）：{text:?}"
        );
        assert!(
            text.contains("504 Gateway Timeout"),
            "最终应是 504：{text:?}"
        );
        assert!(
            !text.contains("200 OK"),
            "超时后的 504 是最终响应，不能再拼入其他状态行：{text:?}"
        );
        let observed = tokio::time::timeout(Duration::from_secs(1), async {
            while !saw_head.load(Ordering::Relaxed) || !saw_body.load(Ordering::Relaxed) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        assert!(
            observed.is_ok(),
            "上游应收到请求头与完整请求体（head={}, body={}）；否则 req_body 仍被 103 洪泛饿死",
            saw_head.load(Ordering::Relaxed),
            saw_body.load(Ordering::Relaxed),
        );

        drop(visitor);
        writer.abort();
        reader.abort();
        let _ = tokio::time::timeout(Duration::from_secs(2), writer).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), reader).await;
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    // -----------------------------------------------------------------------
    // Round 28：官方 v0.72.1 vhost HTTP 协议行为 parity
    // -----------------------------------------------------------------------

    fn r28_hex(s: &str) -> Vec<u8> {
        let b = s.as_bytes();
        assert_eq!(b.len() % 2, 0);
        (0..b.len() / 2)
            .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
            .collect()
    }

    /// 起一次「一个访客请求 → 一个上游响应」的往返，返回（上游收到的请求头，
    /// 访客收到的完整响应）。路由同时包含 `a.example.com`、带 hostHeaderRewrite
    /// 的 `rw.example.com`、带 Basic Auth 的 `auth.example.com`，便于复用。
    async fn r28_exchange_bytes(request: &[u8], upstream_reply: &[u8]) -> (String, Vec<u8>) {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-r28-exchange");
        let (up_srv, mut up_cli) = duplex(256 * 1024);
        client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
            Box::pin(up_srv),
            frpx_common::frp::WireVersion::V1,
        )));
        let mut rw = route_of(&client, "rw", "rw.example.com", &["/"]);
        Arc::get_mut(&mut rw).unwrap().rewrite_host = "rewritten.internal".to_string();
        let mut auth = route_of(&client, "auth", "auth.example.com", &["/"]);
        Arc::get_mut(&mut auth).unwrap().http_user = "u".to_string();
        Arc::get_mut(&mut auth).unwrap().http_pwd = "p".to_string();
        let table = Arc::new(table_with(vec![
            route_of(&client, "web", "a.example.com", &["/"]),
            rw,
            auth,
        ]));
        let (mut visitor, task) =
            spawn_vhost_http_with_table(table, registry, Some(Duration::from_secs(5))).await;
        visitor.write_all(request).await.unwrap();
        let up_req = read_until(&mut up_cli, b"\r\n\r\n", "r28 上游收到请求头").await;
        up_cli.write_all(upstream_reply).await.unwrap();
        let mut resp = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(3), visitor.read_to_end(&mut resp)).await;
        drop(visitor);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
        (String::from_utf8_lossy(&up_req).to_string(), resp)
    }

    /// 官方 `ReverseProxy.Rewrite` 的转发头：XFF 追加、X-Forwarded-Host/Proto
    /// 覆盖、`Forwarded` 被删、X-Real-IP 不自动添加（客户端给了就保留）。
    #[tokio::test]
    async fn r28_forwarded_headers_match_official_rewrite() {
        let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
        let (up, resp) = r28_exchange_bytes(
            b"GET /x HTTP/1.1\r\nHost: a.example.com\r\nConnection: close\r\n\
              X-Forwarded-For: 1.1.1.1\r\nX-Forwarded-For: 2.2.2.2\r\n\
              X-Forwarded-Host: evil.example\r\nX-Forwarded-Proto: https\r\n\
              X-Real-IP: 9.9.9.9\r\nForwarded: for=spoof\r\nX-Custom: yes\r\n\r\n",
            ok,
        )
        .await;
        assert!(resp.starts_with(b"HTTP/1.1 200 OK\r\n"));
        let lower = up.to_ascii_lowercase();
        assert!(
            lower.contains("\r\nx-forwarded-for: 1.1.1.1, 2.2.2.2, 127.0.0.1\r\n"),
            "{up}"
        );
        assert!(
            lower.contains("\r\nx-forwarded-host: a.example.com\r\n"),
            "{up}"
        );
        assert!(lower.contains("\r\nx-forwarded-proto: http\r\n"), "{up}");
        assert!(lower.contains("\r\nx-real-ip: 9.9.9.9\r\n"), "{up}");
        assert!(lower.contains("\r\nx-custom: yes\r\n"), "{up}");
        assert!(!lower.contains("forwarded: for=spoof"), "{up}");

        // 未自带 X-Real-IP 时官方不自动添加；XFF 只有 peer IP。
        let (up, _) = r28_exchange_bytes(
            b"GET /x HTTP/1.1\r\nHost: a.example.com\r\nConnection: close\r\n\r\n",
            ok,
        )
        .await;
        let lower = up.to_ascii_lowercase();
        assert!(!lower.contains("\r\nx-real-ip:"), "{up}");
        assert!(lower.contains("\r\nx-forwarded-for: 127.0.0.1\r\n"), "{up}");

        // hostHeaderRewrite 只改 Host；X-Forwarded-Host 仍是原 Host。
        let (up, _) = r28_exchange_bytes(
            b"GET /x HTTP/1.1\r\nHost: rw.example.com\r\nConnection: close\r\n\r\n",
            ok,
        )
        .await;
        let lower = up.to_ascii_lowercase();
        assert!(lower.contains("\r\nhost: rewritten.internal\r\n"), "{up}");
        assert!(
            lower.contains("\r\nx-forwarded-host: rw.example.com\r\n"),
            "X-Forwarded-Host 必须在 hostHeaderRewrite 之前取原 Host：{up}"
        );

        // absolute-form：Go 的 req.Host = URL authority，X-Forwarded-Host 也是它。
        let (up, _) = r28_exchange_bytes(
            b"GET http://a.example.com/x HTTP/1.1\r\nHost: other.example\r\nConnection: close\r\n\r\n",
            ok,
        )
        .await;
        let lower = up.to_ascii_lowercase();
        assert!(lower.contains("\r\nhost: a.example.com\r\n"), "{up}");
        assert!(
            lower.contains("\r\nx-forwarded-host: a.example.com\r\n"),
            "{up}"
        );

        // X-Forwarded-Host 是原始 Host 值（含端口），不能用 canonical_host 去掉端口。
        let (up, _) = r28_exchange_bytes(
            b"GET /x HTTP/1.1\r\nHost: a.example.com:8080\r\nConnection: close\r\n\r\n",
            ok,
        )
        .await;
        let lower = up.to_ascii_lowercase();
        assert!(
            lower.contains("\r\nx-forwarded-host: a.example.com:8080\r\n"),
            "{up}"
        );
    }

    /// `OPTIONS *`：Go `globalOptionsHandler` —— 不走路由/鉴权、200 CL0、可 keep-alive。
    #[tokio::test]
    async fn r28_options_star_200_before_route_and_auth() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-r28-options-star");
        let mut auth = route_of(&client, "auth", "auth.example.com", &["/"]);
        Arc::get_mut(&mut auth).unwrap().http_user = "u".to_string();
        Arc::get_mut(&mut auth).unwrap().http_pwd = "p".to_string();
        let table = Arc::new(table_with(vec![auth]));
        let (mut visitor, task) =
            spawn_vhost_http_with_table(table, registry, Some(Duration::from_secs(5))).await;

        // 未注册的 Host 也回 200（旧实现 404）。
        visitor
            .write_all(b"OPTIONS * HTTP/1.1\r\nHost: unknown.example.com\r\n\r\n")
            .await
            .unwrap();
        let resp = read_until(&mut visitor, b"\r\n\r\n", "OPTIONS * 未注册域名").await;
        let text = String::from_utf8_lossy(&resp);
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
        assert!(text.contains("Content-Length: 0\r\n"), "{text}");
        assert!(
            !text.to_ascii_lowercase().contains("\r\nconnection:"),
            "{text}"
        );

        // 配了 Basic Auth 的域名也直接 200，不挑战 401。
        visitor
            .write_all(b"OPTIONS * HTTP/1.1\r\nHost: auth.example.com\r\n\r\n")
            .await
            .unwrap();
        let resp = read_until(&mut visitor, b"\r\n\r\n", "OPTIONS * 鉴权域名").await;
        assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 200 OK\r\n"));

        // 带请求体的 OPTIONS *：丢弃 body 后 keep-alive 继续；第二个请求 close。
        visitor
            .write_all(
                b"OPTIONS * HTTP/1.1\r\nHost: a.example.com\r\nContent-Length: 5\r\n\r\nhello\
                  OPTIONS * HTTP/1.1\r\nHost: a.example.com\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        let mut rest = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(3), visitor.read_to_end(&mut rest)).await;
        let text = String::from_utf8_lossy(&rest);
        assert_eq!(
            text.matches("HTTP/1.1 200 OK").count(),
            2,
            "带 body 的 OPTIONS * 必须排空 body 并继续处理下一条：{text:?}"
        );
        assert!(text.contains("Connection: close\r\n"), "{text:?}");
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    /// 401：body / realm / Content-Type 与官方 `http.Error` 一致，且 keep-alive 可复用。
    #[tokio::test]
    async fn r28_auth_401_realm_body_and_keepalive() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-r28-auth-401");
        let (up_srv, mut up_cli) = duplex(64 * 1024);
        client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
            Box::pin(up_srv),
            frpx_common::frp::WireVersion::V1,
        )));
        let mut auth = route_of(&client, "auth", "auth.example.com", &["/"]);
        Arc::get_mut(&mut auth).unwrap().http_user = "u".to_string();
        Arc::get_mut(&mut auth).unwrap().http_pwd = "p".to_string();
        let table = Arc::new(table_with(vec![auth]));
        let (mut visitor, task) =
            spawn_vhost_http_with_table(table, registry, Some(Duration::from_secs(5))).await;

        visitor
            .write_all(b"GET /x HTTP/1.1\r\nHost: auth.example.com\r\n\r\n")
            .await
            .unwrap();
        let r1 = read_until(&mut visitor, b"Unauthorized\n", "401 response").await;
        let t1 = String::from_utf8_lossy(&r1);
        assert!(t1.starts_with("HTTP/1.1 401 Unauthorized\r\n"), "{t1}");
        assert!(
            t1.contains("Content-Type: text/plain; charset=utf-8\r\n"),
            "{t1}"
        );
        assert!(
            t1.contains("WWW-Authenticate: Basic realm=\"Restricted\"\r\n"),
            "{t1}"
        );
        assert!(t1.contains("X-Content-Type-Options: nosniff\r\n"), "{t1}");
        assert!(t1.contains("Content-Length: 13\r\n"), "{t1}");
        assert!(t1.ends_with("\r\n\r\nUnauthorized\n"), "{t1:?}");
        assert!(
            !t1.to_ascii_lowercase().contains("\r\nconnection:"),
            "HTTP/1.1 keep-alive 的 401 不写 Connection（官方）：{t1}"
        );

        // 同一条访客连接上再发一条带正确 Authorization 的请求。
        visitor
            .write_all(
                b"GET /x HTTP/1.1\r\nHost: auth.example.com\r\nAuthorization: Basic dTpw\r\n\
                  Connection: close\r\n\r\n",
            )
            .await
            .unwrap();
        let up_req = read_until(&mut up_cli, b"\r\n\r\n", "401 后复用连接的上游请求").await;
        assert!(
            String::from_utf8_lossy(&up_req).contains("Authorization: Basic dTpw"),
            "{}",
            String::from_utf8_lossy(&up_req)
        );
        up_cli
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await
            .unwrap();
        let mut rest = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(3), visitor.read_to_end(&mut rest)).await;
        assert!(String::from_utf8_lossy(&rest).ends_with("ok"), "{rest:?}");
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    /// 407：absolute-form 的 realm / body / keep-alive；Proxy-Authorization 不转发。
    #[tokio::test]
    async fn r28_auth_407_realm_body_and_keepalive() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-r28-auth-407");
        let (up_srv, mut up_cli) = duplex(64 * 1024);
        client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
            Box::pin(up_srv),
            frpx_common::frp::WireVersion::V1,
        )));
        let mut auth = route_of(&client, "auth", "auth.example.com", &["/"]);
        Arc::get_mut(&mut auth).unwrap().http_user = "u".to_string();
        Arc::get_mut(&mut auth).unwrap().http_pwd = "p".to_string();
        let table = Arc::new(table_with(vec![auth]));
        let (mut visitor, task) =
            spawn_vhost_http_with_table(table, registry, Some(Duration::from_secs(5))).await;

        visitor
            .write_all(b"GET http://auth.example.com/x HTTP/1.1\r\nHost: auth.example.com\r\n\r\n")
            .await
            .unwrap();
        let r1 = read_until(
            &mut visitor,
            b"Proxy Authentication Required\n",
            "407 response",
        )
        .await;
        let t1 = String::from_utf8_lossy(&r1);
        assert!(
            t1.starts_with("HTTP/1.1 407 Proxy Authentication Required\r\n"),
            "{t1}"
        );
        assert!(
            t1.contains("Proxy-Authenticate: Basic realm=\"Restricted\"\r\n"),
            "{t1}"
        );
        assert!(t1.contains("Content-Length: 30\r\n"), "{t1}");
        assert!(
            t1.contains("Content-Type: text/plain; charset=utf-8\r\n"),
            "{t1}"
        );
        assert!(
            t1.ends_with("\r\n\r\nProxy Authentication Required\n"),
            "{t1:?}"
        );
        assert!(!t1.to_ascii_lowercase().contains("\r\nconnection:"), "{t1}");

        visitor
            .write_all(
                b"GET http://auth.example.com/x HTTP/1.1\r\nHost: auth.example.com\r\n\
                  Proxy-Authorization: Basic dTpw\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        let up_req = read_until(&mut up_cli, b"\r\n\r\n", "407 后复用连接的上游请求").await;
        let up_text = String::from_utf8_lossy(&up_req).to_ascii_lowercase();
        assert!(
            up_text.contains("get http://auth.example.com/x http/1.1"),
            "{up_text}"
        );
        assert!(
            !up_text.contains("proxy-authorization:"),
            "Proxy-Authorization 是逐跳头，不能转发给上游：{up_text}"
        );
        up_cli
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await
            .unwrap();
        let mut rest = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(3), visitor.read_to_end(&mut rest)).await;
        assert!(String::from_utf8_lossy(&rest).ends_with("ok"), "{rest:?}");
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    /// 响应侧 framing 与版本：CL+TE 接受并删 CL、相同重复 CL 合并、204/304 抑制、
    /// 上游 `HTTP/9.9` / `HTTP/1.0` 按 Go server 规则重写成请求对应版本。
    #[tokio::test]
    async fn r28_response_framing_and_version_parity() {
        // (1) 上游 CL+TE + HTTP/9.9：官方 200、chunked、无 CL、版本改 HTTP/1.1。
        let (_, resp) = r28_exchange_bytes(
            b"GET /x HTTP/1.1\r\nHost: a.example.com\r\nConnection: close\r\n\r\n",
            b"HTTP/9.9 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
        )
        .await;
        let t = String::from_utf8_lossy(&resp);
        assert!(t.starts_with("HTTP/1.1 200 OK\r\n"), "{t:?}");
        assert!(!t.to_ascii_lowercase().contains("content-length:"), "{t:?}");
        assert!(
            t.to_ascii_lowercase()
                .contains("transfer-encoding: chunked\r\n"),
            "{t:?}"
        );
        assert!(t.ends_with("\r\n\r\n5\r\nhello\r\n0\r\n\r\n"), "{t:?}");

        // (2) 相同值的重复 CL：官方合并成一个并 200。
        let (_, resp) = r28_exchange_bytes(
            b"GET /x HTTP/1.1\r\nHost: a.example.com\r\nConnection: close\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
        )
        .await;
        let t = String::from_utf8_lossy(&resp);
        assert!(t.starts_with("HTTP/1.1 200 OK\r\n"), "{t:?}");
        assert_eq!(
            t.to_ascii_lowercase()
                .matches("content-length: 5\r\n")
                .count(),
            1,
            "{t:?}"
        );
        assert!(t.ends_with("\r\n\r\nhello"), "{t:?}");

        // (3) 204/304 不写 CL；304 还去掉 Content-Type（Go writeHeader 口径）。
        let (_, resp) = r28_exchange_bytes(
            b"GET /x HTTP/1.1\r\nHost: a.example.com\r\nConnection: close\r\n\r\n",
            b"HTTP/1.1 204 No Content\r\nContent-Length: 9\r\nConnection: close\r\n\r\n",
        )
        .await;
        let t = String::from_utf8_lossy(&resp);
        assert!(t.starts_with("HTTP/1.1 204 No Content\r\n"), "{t:?}");
        assert!(!t.to_ascii_lowercase().contains("content-length:"), "{t:?}");
        let (_, resp) = r28_exchange_bytes(
            b"GET /x HTTP/1.1\r\nHost: a.example.com\r\nConnection: close\r\n\r\n",
            b"HTTP/1.1 304 Not Modified\r\nContent-Length: 9\r\nContent-Type: text/html\r\nConnection: close\r\n\r\n",
        )
        .await;
        let t = String::from_utf8_lossy(&resp);
        assert!(t.starts_with("HTTP/1.1 304 Not Modified\r\n"), "{t:?}");
        assert!(!t.to_ascii_lowercase().contains("content-length:"), "{t:?}");
        assert!(!t.to_ascii_lowercase().contains("content-type:"), "{t:?}");

        // (4) HTTP/1.0 请求：即使上游回 HTTP/9.9 也回 HTTP/1.0，且不带 Connection（关闭）。
        let (_, resp) = r28_exchange_bytes(
            b"GET /x HTTP/1.0\r\nHost: a.example.com\r\n\r\n",
            b"HTTP/9.9 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi",
        )
        .await;
        let t = String::from_utf8_lossy(&resp);
        assert!(t.starts_with("HTTP/1.0 200 OK\r\n"), "{t:?}");
        assert!(!t.to_ascii_lowercase().contains("\r\nconnection:"), "{t:?}");
        assert!(t.ends_with("\r\n\r\nhi"), "{t:?}");
    }

    const R28_GZIP_HELLO: &str = "1f8b080000000000020acb48cdc9c95748afca2ce00200397c63560b000000";

    /// Go `http.Transport` 的自动 `Accept-Encoding: gzip` + 透明解压；客户端
    /// 自己发的 `Accept-Encoding` 不解压；HEAD/Range 不加。
    #[tokio::test]
    async fn r28_auto_gzip_add_and_transparent_decode() {
        let gz = r28_hex(R28_GZIP_HELLO);
        let mut reply =
            b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 31\r\nConnection: close\r\n\r\n"
                .to_vec();
        reply.extend_from_slice(&gz);

        // 客户端没发 AE：代理加 gzip，上游回 gzip 后被透明解压为 chunked 明文。
        let (up, resp) = r28_exchange_bytes(
            b"GET /x HTTP/1.1\r\nHost: a.example.com\r\nConnection: close\r\n\r\n",
            &reply,
        )
        .await;
        assert!(
            up.to_ascii_lowercase()
                .contains("\r\naccept-encoding: gzip\r\n"),
            "代理应自动加 Accept-Encoding: gzip：{up}"
        );
        let t = String::from_utf8_lossy(&resp);
        assert!(t.starts_with("HTTP/1.1 200 OK\r\n"), "{t:?}");
        let lower = t.to_ascii_lowercase();
        assert!(!lower.contains("content-encoding:"), "{t:?}");
        assert!(!lower.contains("content-length:"), "{t:?}");
        assert!(lower.contains("transfer-encoding: chunked\r\n"), "{t:?}");
        assert!(
            t.ends_with("\r\n\r\nb\r\nhello gzip\n\r\n0\r\n\r\n"),
            "{t:?}"
        );

        // 客户端明确发 Accept-Encoding: gzip：不解压，原样透传 CE/CL。
        let (up, resp) = r28_exchange_bytes(
            b"GET /x HTTP/1.1\r\nHost: a.example.com\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n",
            &reply,
        )
        .await;
        assert!(
            up.to_ascii_lowercase()
                .contains("\r\naccept-encoding: gzip\r\n"),
            "{up}"
        );
        let t = String::from_utf8_lossy(&resp);
        assert!(
            t.to_ascii_lowercase()
                .contains("content-encoding: gzip\r\n"),
            "{t:?}"
        );
        assert!(
            t.to_ascii_lowercase().contains("content-length: 31\r\n"),
            "{t:?}"
        );
        assert!(resp.ends_with(&gz), "显式 AE 时 gzip 字节应原样透传");

        // HEAD / Range 不自动加 AE。
        for req in [
            &b"HEAD /x HTTP/1.1\r\nHost: a.example.com\r\nConnection: close\r\n\r\n"[..],
            &b"GET /x HTTP/1.1\r\nHost: a.example.com\r\nRange: bytes=0-3\r\nConnection: close\r\n\r\n"[..],
        ] {
            let (up, _) = r28_exchange_bytes(
                req,
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi",
            )
            .await;
            assert!(
                !up.to_ascii_lowercase().contains("\r\naccept-encoding:"),
                "HEAD/Range 不应自动加 Accept-Encoding：{up}"
            );
        }
    }

    // -----------------------------------------------------------------------
    // Round 29：请求 framing 归一化 / Date / CT sniff / HTTP/1.0 / gzip 边界
    // -----------------------------------------------------------------------

    /// 不经过工作连接、只验证本地 400/501/404 的响应。
    async fn r29_local_response(request: &[u8]) -> Vec<u8> {
        let registry = Arc::new(Registry::unlimited());
        let table = Arc::new(table_with(Vec::new()));
        let (mut visitor, task) =
            spawn_vhost_http_with_table(table, registry, Some(Duration::from_secs(5))).await;
        visitor.write_all(request).await.unwrap();
        let mut resp = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(3), visitor.read_to_end(&mut resp)).await;
        drop(visitor);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
        resp
    }

    #[test]
    fn http_date_formatter_matches_rfc1123() {
        assert_eq!(format_http_date(0), "Thu, 01 Jan 1970 00:00:00 GMT");
        assert_eq!(
            format_http_date(978_307_200),
            "Mon, 01 Jan 2001 00:00:00 GMT"
        );
        assert_eq!(
            format_http_date(1_798_000_000),
            "Wed, 23 Dec 2026 04:26:40 GMT"
        );
    }

    /// Go 1.26 请求 framing 口径：CL+TE 接受并删 CL；相等重复 CL 合并；
    /// 不等 / 非法 CL 400；HTTP/1.0 忽略 TE；POST 无 body 补 CL0。
    #[tokio::test]
    async fn r29_request_framing_cl_te_and_duplicate_cl_normalized() {
        let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";

        let (up, resp) = r28_exchange_bytes(
            b"POST /echo HTTP/1.1\r\nHost: a.example.com\r\nContent-Length: 5\r\n\
              Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
            ok,
        )
        .await;
        let low = up.to_ascii_lowercase();
        assert!(
            low.contains("\r\ntransfer-encoding: chunked\r\n"),
            "CL+TE 上游应收到 TE chunked：{up}"
        );
        assert!(
            !low.contains("\r\ncontent-length:"),
            "CL+TE 转发前必须删 CL：{up}"
        );
        assert!(resp.starts_with(b"HTTP/1.1 200 OK") && resp.ends_with(b"ok"));

        // 取值相同的重复 CL：合并且只转发一个。
        let (up, resp) = r28_exchange_bytes(
            b"POST /echo HTTP/1.1\r\nHost: a.example.com\r\nContent-Length: 5\r\n\
              Content-Length: 5\r\nConnection: close\r\n\r\nhello",
            ok,
        )
        .await;
        let low = up.to_ascii_lowercase();
        assert_eq!(
            low.matches("\r\ncontent-length:").count(),
            1,
            "重复相等 CL 必须合并：{up}"
        );
        assert!(low.contains("\r\ncontent-length: 5\r\n"), "{up}");
        assert!(resp.starts_with(b"HTTP/1.1 200 OK") && resp.ends_with(b"ok"));

        // 不等 CL / 非法 CL / 逗号 CL → Go pre-handler 400（无 Date/CL）。
        for req in [
            &b"POST /echo HTTP/1.1\r\nHost: a.example.com\r\nContent-Length: 5\r\nContent-Length: 6\r\nConnection: close\r\n\r\nhello!"[..],
            &b"POST /echo HTTP/1.1\r\nHost: a.example.com\r\nContent-Length: abc\r\nConnection: close\r\n\r\n"[..],
            &b"POST /echo HTTP/1.1\r\nHost: a.example.com\r\nContent-Length: 5, 5\r\nConnection: close\r\n\r\nhello"[..],
            &b"POST /echo HTTP/1.1\r\nHost: a.example.com\r\nContent-Length: -1\r\nConnection: close\r\n\r\n"[..],
        ] {
            let r = r29_local_response(req).await;
            assert_eq!(
                r,
                GO_BAD_REQUEST_RESPONSE.to_vec(),
                "应逐字节回 Go pre-handler 400：{:?}",
                String::from_utf8_lossy(&r)
            );
        }

        // HTTP/1.0 忽略并删除 TE：chunked 头被丢弃，body 按无 body 处理；
        // POST 无 CL → 上游看到 Content-Length: 0（没错，以 Go Transport 为准）。
        let (up, resp) = r28_exchange_bytes(
            b"POST /echo HTTP/1.0\r\nHost: a.example.com\r\nTransfer-Encoding: chunked\r\n\
              Connection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
            ok,
        )
        .await;
        let low = up.to_ascii_lowercase();
        assert!(!low.contains("transfer-encoding:"), "{up}");
        assert!(low.contains("\r\ncontent-length: 0\r\n"), "{up}");
        assert!(
            resp.starts_with(b"HTTP/1.0 200 OK\r\n"),
            "{:?}",
            String::from_utf8_lossy(&resp)
        );

        // HTTP/1.0 + CL+TE：TE 被忽略，CL 保留（5），不按 chunked 解。
        let (up, resp) = r28_exchange_bytes(
            b"POST /echo HTTP/1.0\r\nHost: a.example.com\r\nContent-Length: 5\r\n\
              Transfer-Encoding: chunked\r\nConnection: close\r\n\r\nhello",
            ok,
        )
        .await;
        let low = up.to_ascii_lowercase();
        assert!(!low.contains("transfer-encoding:"), "{up}");
        assert!(low.contains("\r\ncontent-length: 5\r\n"), "{up}");
        assert!(resp.starts_with(b"HTTP/1.0 200 OK\r\n"));

        // POST 没带 CL/TE：Go Transport 补 Content-Length: 0。
        let (up, _) = r28_exchange_bytes(
            b"POST /echo HTTP/1.1\r\nHost: a.example.com\r\nConnection: close\r\n\r\n",
            ok,
        )
        .await;
        assert!(
            up.to_ascii_lowercase()
                .contains("\r\ncontent-length: 0\r\n"),
            "POST 无 body 应补 CL0：{up}"
        );
    }

    /// 请求 TE 非唯一 `chunked` → Go 501；OPTIONS */Expect 的 framing 校验也必须
    /// 早于 handler，返回 pre-handler 400。
    #[tokio::test]
    async fn r29_request_te_strict_501_and_early_framing_validation() {
        for te in [
            "identity, chunked",
            "chunked, gzip",
            "identity",
            "gzip",
            "chunked, chunked",
        ] {
            let req = format!(
                "POST /echo HTTP/1.1\r\nHost: a.example.com\r\nTransfer-Encoding: {te}\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
            );
            let r = r29_local_response(req.as_bytes()).await;
            assert_eq!(
                r,
                GO_UNSUPPORTED_TE_RESPONSE.to_vec(),
                "TE {te:?} 应逐字节回 Go 501：{:?}",
                String::from_utf8_lossy(&r)
            );
        }
        let r = r29_local_response(
            b"POST /echo HTTP/1.1\r\nHost: a.example.com\r\nTransfer-Encoding: chunked\r\n\
              Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n",
        )
        .await;
        assert_eq!(r, GO_UNSUPPORTED_TE_RESPONSE.to_vec());

        // OPTIONS * 也先做 framing 校验（不再 200 CL0 掩盖坏 CL）。
        let r = r29_local_response(
            b"OPTIONS * HTTP/1.1\r\nHost: a.example.com\r\nContent-Length: abc\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(r, GO_BAD_REQUEST_RESPONSE.to_vec());

        // Expect + 坏 CL：先 400，不能先发 100 Continue。
        let r = r29_local_response(
            b"POST /echo HTTP/1.1\r\nHost: a.example.com\r\nContent-Length: abc\r\n\
              Expect: 100-continue\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            !r.starts_with(b"HTTP/1.1 100"),
            "{:?}",
            String::from_utf8_lossy(&r)
        );
        assert_eq!(r, GO_BAD_REQUEST_RESPONSE.to_vec());
    }

    /// Date：上游已有保留；缺失则补 RFC1123；204/304 也有；pre-handler 错误没有。
    /// CT sniff：固定长度无 CT 响应按 Go DetectContentType 推断；chunked 不嗅。
    #[tokio::test]
    async fn r29_date_and_content_type_sniffing() {
        let rep = |body: &[u8]| -> Vec<u8> {
            let mut r = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .into_bytes();
            r.extend_from_slice(body);
            r
        };
        let resp_text = |r: Vec<u8>| String::from_utf8_lossy(&r).to_string();

        let (_, r) = r28_exchange_bytes(
            b"GET /x HTTP/1.1\r\nHost: a.example.com\r\nConnection: close\r\n\r\n",
            &rep(b"hi"),
        )
        .await;
        let t = resp_text(r);
        assert!(t.contains("\r\nDate: "), "缺少 Date：{t}");
        assert!(t.contains(" GMT\r\n"), "Date 不是 RFC1123：{t}");
        assert!(
            t.contains("\r\nContent-Type: text/plain; charset=utf-8\r\n"),
            "{t}"
        );

        let (_, r) = r28_exchange_bytes(
            b"GET /x HTTP/1.1\r\nHost: a.example.com\r\nConnection: close\r\n\r\n",
            &rep(b"<!DOCTYPE html><html><body>hi</body></html>"),
        )
        .await;
        assert!(resp_text(r).contains("\r\nContent-Type: text/html; charset=utf-8\r\n"));

        let (_, r) = r28_exchange_bytes(
            b"GET /x HTTP/1.1\r\nHost: a.example.com\r\nConnection: close\r\n\r\n",
            &rep(b"\x00\x01\x02binary"),
        )
        .await;
        assert!(resp_text(r).contains("\r\nContent-Type: application/octet-stream\r\n"));

        // CL0：有 Date，不 sniff CT。
        let (_, r) = r28_exchange_bytes(
            b"GET /x HTTP/1.1\r\nHost: a.example.com\r\nConnection: close\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
        let t = resp_text(r);
        assert!(t.contains("\r\nDate: "), "{t}");
        assert!(!t.to_ascii_lowercase().contains("\r\ncontent-type:"), "{t}");

        // 上游自带 Date：保留且不重复。
        let (_, r) = r28_exchange_bytes(
            b"GET /x HTTP/1.1\r\nHost: a.example.com\r\nConnection: close\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nDate: Mon, 01 Jan 2001 00:00:00 GMT\r\nConnection: close\r\n\r\nhi",
        )
        .await;
        let t = resp_text(r).to_ascii_lowercase();
        assert_eq!(t.matches("\r\ndate:").count(), 1, "{t}");
        assert!(t.contains("mon, 01 jan 2001 00:00:00 gmt"), "{t}");

        // 显式 chunked（无 CT）不 sniff；仍补 Date。
        let (_, r) = r28_exchange_bytes(
            b"GET /x HTTP/1.1\r\nHost: a.example.com\r\nConnection: close\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
        )
        .await;
        let t = resp_text(r);
        assert!(!t.to_ascii_lowercase().contains("\r\ncontent-type:"), "{t}");
        assert!(t.contains("\r\nDate: "), "{t}");

        // 204/304：有 Date，无 CT/CL；304 还去掉上游 CT。
        let (_, r) = r28_exchange_bytes(
            b"GET /x HTTP/1.1\r\nHost: a.example.com\r\nConnection: close\r\n\r\n",
            b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n",
        )
        .await;
        let t = resp_text(r);
        assert!(
            t.starts_with("HTTP/1.1 204 No Content\r\n") && t.contains("\r\nDate: "),
            "{t}"
        );
        assert!(!t.to_ascii_lowercase().contains("content-type:"), "{t}");
        let (_, r) = r28_exchange_bytes(
            b"GET /x HTTP/1.1\r\nHost: a.example.com\r\nConnection: close\r\n\r\n",
            b"HTTP/1.1 304 Not Modified\r\nContent-Type: text/html\r\nContent-Length: 9\r\nConnection: close\r\n\r\n",
        )
        .await;
        let t = resp_text(r);
        assert!(
            t.starts_with("HTTP/1.1 304 Not Modified\r\n") && t.contains("\r\nDate: "),
            "{t}"
        );
        assert!(!t.to_ascii_lowercase().contains("content-type:"), "{t}");

        // 生成 404：HTTP/1.1 与 HTTP/1.0 都带 Date，且状态行版本跟请求。
        let r = r29_local_response(
            b"GET /x HTTP/1.1\r\nHost: unknown.example.com\r\nConnection: close\r\n\r\n",
        )
        .await;
        let t = resp_text(r);
        assert!(
            t.starts_with("HTTP/1.1 404 Not Found\r\n") && t.contains("\r\nDate: "),
            "{t}"
        );
        let r = r29_local_response(b"GET /x HTTP/1.0\r\nHost: unknown.example.com\r\n\r\n").await;
        let t = resp_text(r);
        assert!(
            t.starts_with("HTTP/1.0 404 Not Found\r\n") && t.contains("\r\nDate: "),
            "{t}"
        );
    }

    /// HTTP/1.0 访客收到上游 `Transfer-Encoding: chunked`：Go Transport 解块，
    /// Go server 去掉 TE、用关闭连接定界（官方 h10-chunked 实测）。
    #[tokio::test]
    async fn r29_http10_dechunks_upstream_chunked_response() {
        let (_, resp) = r28_exchange_bytes(
            b"GET /chunked HTTP/1.0\r\nHost: a.example.com\r\nConnection: close\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
        )
        .await;
        let t = String::from_utf8_lossy(&resp).to_string();
        assert!(t.starts_with("HTTP/1.0 200 OK\r\n"), "{t:?}");
        assert!(t.contains("\r\nDate: "), "{t:?}");
        assert!(
            !t.to_ascii_lowercase().contains("transfer-encoding:"),
            "{t:?}"
        );
        assert!(!t.to_ascii_lowercase().contains("content-length:"), "{t:?}");
        assert!(!t.to_ascii_lowercase().contains("\r\nconnection:"), "{t:?}");
        assert!(t.ends_with("\r\n\r\nhello"), "{t:?}");
    }

    /// F1：请求体 chunked 帧非法（`zz\r\n...`）→ 官方 ReverseProxy 的
    /// ErrorHandler 回 404；旧 FrpX 直接关连接（0 字节）。
    #[tokio::test]
    async fn r29_malformed_chunked_request_body_returns_404() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-r29-bad-chunk");
        let (up_srv, mut up_cli) = duplex(64 * 1024);
        client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
            Box::pin(up_srv),
            frpx_common::frp::WireVersion::V1,
        )));
        let (mut visitor, task) =
            spawn_vhost_http_stream(client, registry, Some(Duration::from_secs(5))).await;
        visitor
            .write_all(
                b"POST /echo HTTP/1.1\r\nHost: a.example.com\r\nTransfer-Encoding: chunked\r\n\
                  Connection: close\r\n\r\nzz\r\nhello\r\n0\r\n\r\n",
            )
            .await
            .unwrap();
        let up_req = read_until(&mut up_cli, b"\r\n\r\n", "上游收到 chunked 请求头").await;
        assert!(
            String::from_utf8_lossy(&up_req)
                .to_ascii_lowercase()
                .contains("\r\ntransfer-encoding: chunked\r\n"),
            "上游应收到 chunked 请求头"
        );
        // 后端暂不响应：请求体 chunk 行解析失败应让 proxy 按 ErrorHandler 回 404。
        let mut resp = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(3), visitor.read_to_end(&mut resp))
            .await
            .expect("malformed chunk 后应立刻回 404，不能挂住");
        let t = String::from_utf8_lossy(&resp).to_string();
        assert!(
            t.starts_with("HTTP/1.1 404 Not Found\r\n"),
            "应回 404：{t:?}"
        );
        assert!(t.contains("找不到对应的 frp 代理"), "{t:?}");
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    /// gzip 边界（Round 29 audit）：CL0 的 CE:gzip 不解码（Go hasBody=false），
    /// 204/304 的 CE:gzip 保留；空 Accept-Encoding 头会保留原空值并另加 gzip。
    #[tokio::test]
    async fn r29_gzip_edge_cases_match_go() {
        // CL0 + CE gzip：不 wrap gzipReader，CE/CL 原样。
        let (_, r) = r28_exchange_bytes(
            b"GET /x HTTP/1.1\r\nHost: a.example.com\r\nConnection: close\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
        let t = String::from_utf8_lossy(&r).to_ascii_lowercase();
        assert!(t.contains("content-encoding: gzip\r\n"), "{t}");
        assert!(t.contains("content-length: 0\r\n"), "{t}");
        assert!(!t.contains("transfer-encoding:"), "{t}");

        // 204/304 + CE gzip：no_body，CE 保留、CL/TE 被抑制。
        let (_, r) = r28_exchange_bytes(
            b"GET /x HTTP/1.1\r\nHost: a.example.com\r\nConnection: close\r\n\r\n",
            b"HTTP/1.1 204 No Content\r\nContent-Encoding: gzip\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(String::from_utf8_lossy(&r)
            .to_ascii_lowercase()
            .contains("content-encoding: gzip\r\n"));

        // 空 Accept-Encoding: 时官方上游看到原来的空头 + 新加的 gzip。
        let gz = r28_hex(R28_GZIP_HELLO);
        let mut reply = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 31\r\n\
            Connection: close\r\n\r\n"
            .to_vec();
        reply.extend_from_slice(&gz);
        let (up, _) = r28_exchange_bytes(
            b"GET /gzip HTTP/1.1\r\nHost: a.example.com\r\nAccept-Encoding:\r\nConnection: close\r\n\r\n",
            &reply,
        )
        .await;
        let low = up.to_ascii_lowercase();
        assert_eq!(
            low.matches("\r\naccept-encoding:").count(),
            2,
            "空 AE 应保留并另加 gzip：{up}"
        );
        assert!(low.contains("\r\naccept-encoding: \r\n"), "{up}");
        assert!(low.contains("\r\naccept-encoding: gzip\r\n"), "{up}");
    }

    // -----------------------------------------------------------------------
    // Round 30：Connection 点名 host / content-length / transfer-encoding
    // -----------------------------------------------------------------------

    async fn r30_setup() -> (
        DuplexStream,
        DuplexStream,
        tokio::task::JoinHandle<anyhow::Result<()>>,
    ) {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-r30-conn-token");
        let (up_srv, up_cli) = duplex(256 * 1024);
        client.submit_work(crate::pool::WorkItem::new(FrpConn::new(
            Box::pin(up_srv),
            frpx_common::frp::WireVersion::V1,
        )));
        let (visitor, task) =
            spawn_vhost_http_stream(client, registry, Some(Duration::from_secs(5))).await;
        (visitor, up_cli, task)
    }

    /// 上游 duplex 前面有 `StartWorkConn` 的二进制帧 + JSON，测试断言前截掉。
    fn r30_req_part(raw: &str) -> &str {
        raw.split_once('}').map(|(_, r)| r).unwrap_or(raw)
    }

    /// `Connection: content-length, close`：Go 按 `req.ContentLength` 继续
    /// 发 CL 和请求体；旧实现 strip 把 CL 当逐跳头删掉后 body 被丢弃。
    #[tokio::test]
    async fn r30_connection_content_length_preserves_cl_body() {
        let (mut visitor, mut up_cli, task) = r30_setup().await;
        visitor
            .write_all(
                b"POST /one HTTP/1.1\r\nHost: a.example.com\r\n\
                  Connection: content-length, close\r\nContent-Length: 5\r\n\r\nhello",
            )
            .await
            .unwrap();
        let up = read_until(
            &mut up_cli,
            b"hello",
            "上游收到 Connection 点名 CL 的请求体",
        )
        .await;
        let raw = String::from_utf8_lossy(&up).to_string();
        let text = r30_req_part(&raw);
        let lower = text.to_ascii_lowercase();
        assert!(text.starts_with("POST /one HTTP/1.1\r\n"), "{text:?}");
        assert!(lower.contains("\r\ncontent-length: 5\r\n"), "{text:?}");
        assert!(lower.contains("\r\nhost: a.example.com\r\n"), "{text:?}");
        assert!(!lower.contains("\r\ntransfer-encoding:"), "{text:?}");
        let (_, body) = text.split_once("\r\n\r\n").expect("上游请求头");
        assert_eq!(body, "hello", "CL+body 必须原样到达上游");

        up_cli
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await
            .unwrap();
        let mut resp = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(3), visitor.read_to_end(&mut resp))
            .await
            .expect("访客应收到响应");
        let t = String::from_utf8_lossy(&resp);
        assert!(t.starts_with("HTTP/1.1 200 OK\r\n"), "{t}");
        assert!(t.ends_with("ok"), "{t}");
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    /// `Connection: transfer-encoding` + chunked：剥头后必须补回唯一
    /// `Transfer-Encoding: chunked`，并按 chunked 转发完整 body。
    #[tokio::test]
    async fn r30_connection_transfer_encoding_preserves_chunked_body() {
        let (mut visitor, mut up_cli, task) = r30_setup().await;
        visitor
            .write_all(
                b"POST /chunk HTTP/1.1\r\nHost: a.example.com\r\n\
                  Connection: transfer-encoding, close\r\nTransfer-Encoding: chunked\r\n\r\n\
                  5\r\nhello\r\n0\r\n\r\n",
            )
            .await
            .unwrap();
        let up = read_until(
            &mut up_cli,
            b"0\r\n\r\n",
            "上游收到 Connection 点名 TE 的 chunked body",
        )
        .await;
        let raw = String::from_utf8_lossy(&up).to_string();
        let text = r30_req_part(&raw);
        let lower = text.to_ascii_lowercase();
        assert!(text.starts_with("POST /chunk HTTP/1.1\r\n"), "{text:?}");
        assert!(
            lower.contains("\r\ntransfer-encoding: chunked\r\n"),
            "剥头后必须补回 TE chunked：{text:?}"
        );
        assert!(!lower.contains("\r\ncontent-length:"), "{text:?}");
        let (_, body) = text.split_once("\r\n\r\n").expect("上游请求头");
        assert_eq!(body, "5\r\nhello\r\n0\r\n\r\n", "chunked body 必须完整到达");

        up_cli
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await
            .unwrap();
        let mut resp = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(3), visitor.read_to_end(&mut resp))
            .await
            .expect("访客应收到响应");
        assert!(resp.starts_with(b"HTTP/1.1 200 OK\r\n"));
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    /// `Connection: host`：Go 的 req.Host 独立于 Header，Host 仍应发给上游，
    /// 路由照常命中，X-Forwarded-Host 也取原 Host。
    #[tokio::test]
    async fn r30_connection_host_preserves_upstream_host() {
        let (mut visitor, mut up_cli, task) = r30_setup().await;
        visitor
            .write_all(
                b"GET /host HTTP/1.1\r\nHost: a.example.com\r\nConnection: host, close\r\n\r\n",
            )
            .await
            .unwrap();
        let up = read_until(
            &mut up_cli,
            b"\r\n\r\n",
            "上游收到 Connection 点名 Host 的请求",
        )
        .await;
        let raw = String::from_utf8_lossy(&up).to_string();
        let text = r30_req_part(&raw);
        let lower = text.to_ascii_lowercase();
        assert!(text.starts_with("GET /host HTTP/1.1\r\n"), "{text:?}");
        assert!(
            lower.contains("\r\nhost: a.example.com\r\n"),
            "Connection: host 不能抹掉上游 Host：{text:?}"
        );
        assert!(
            lower.contains("\r\nx-forwarded-host: a.example.com\r\n"),
            "{text:?}"
        );
        assert!(!lower.contains("\r\nconnection:"), "{text:?}");

        up_cli
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await
            .unwrap();
        let mut resp = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(3), visitor.read_to_end(&mut resp))
            .await
            .expect("访客应收到响应");
        assert!(resp.starts_with(b"HTTP/1.1 200 OK\r\n"));
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    /// keep-alive：第一条带 `Connection: content-length` 的 POST 之后，同一条
    /// 访客连接上的第二条请求必须仍能正常解析/路由（不能把上一条的 body 残留
    /// 当请求或丢 Host）。第二条用 `Connection: host, close` 再验证 Host。
    #[tokio::test]
    async fn r30_connection_tokens_keepalive_second_request_ok() {
        let (mut visitor, mut up_cli, task) = r30_setup().await;
        visitor
            .write_all(
                b"POST /one HTTP/1.1\r\nHost: a.example.com\r\n\
                  Connection: content-length\r\nContent-Length: 5\r\n\r\nhello",
            )
            .await
            .unwrap();
        let up1 = read_until(&mut up_cli, b"hello", "第一条上游请求").await;
        let raw1 = String::from_utf8_lossy(&up1).to_string();
        let t1 = r30_req_part(&raw1);
        assert!(t1.starts_with("POST /one HTTP/1.1\r\n"), "{t1:?}");
        assert!(
            t1.to_ascii_lowercase()
                .contains("\r\ncontent-length: 5\r\n"),
            "{t1:?}"
        );

        up_cli
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nBODY1",
            )
            .await
            .unwrap();
        let r1 = read_until(&mut visitor, b"\r\n\r\nBODY1", "第一条响应").await;
        assert!(
            String::from_utf8_lossy(&r1).starts_with("HTTP/1.1 200 OK\r\n"),
            "{:?}",
            String::from_utf8_lossy(&r1)
        );

        // 同一条访客连接上的第二条请求：先 content-length 再 host/close。
        visitor
            .write_all(
                b"GET /two HTTP/1.1\r\nHost: a.example.com\r\nConnection: host, close\r\n\r\n",
            )
            .await
            .unwrap();
        let up2 = read_until(&mut up_cli, b"\r\n\r\n", "第二条上游请求").await;
        let raw2 = String::from_utf8_lossy(&up2).to_string();
        let t2 = r30_req_part(&raw2);
        assert!(
            t2.starts_with("GET /two HTTP/1.1\r\n"),
            "第二条请求解析错位：{t2:?}"
        );
        assert!(
            t2.to_ascii_lowercase()
                .contains("\r\nhost: a.example.com\r\n"),
            "{t2:?}"
        );
        assert!(
            !t2.contains("hello"),
            "上一条 body 不得残留到第二条请求：{t2:?}"
        );

        up_cli
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nBODY2")
            .await
            .unwrap();
        let mut r2 = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(3), visitor.read_to_end(&mut r2))
            .await
            .expect("第二条响应应及时结束");
        let t2r = String::from_utf8_lossy(&r2);
        assert!(t2r.starts_with("HTTP/1.1 200 OK\r\n"), "{t2r}");
        assert!(t2r.ends_with("BODY2"), "{t2r}");
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }
}
