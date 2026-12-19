//! tcpmux：若干条代理共用一个端口，按 HTTP `CONNECT` 的 authority 分发。
//!
//! 职责：解析 CONNECT 请求行与 `Proxy-Authorization`，按
//! `routeByHTTPUser` + `httpUser` / `httpPassword` 两级校验选路，
//! 支持 `tcpmuxPassthrough`（把 CONNECT 原样转给内网服务）与默认模式
//! （自己回 200，之后变成裸 TCP 隧道）。
//!
//! 锁顺序契约：路由查找只短暂持有 `VhostTable` 的 `Mutex`，释放后才向
//! `ClientState` 索取工作连接；指标原子量最后递增。恒为「先 VhostTable，
//! 后工作连接池」，不反向、不嵌套。
//!
//! 不变量：认证**先校验、再回 200**（只发一个 407；官方在密码错误时会先发
//! 200 再发 407，这里有意的偏离见 [`handle_tcpmux`] 的说明，407 的线上字节
//! 形状则与官方逐字节一致）；凭据一律 `constant_time_eq` 比较；请求头之后
//! 预读到的字节必须补发上游，不能丢；与官方 `handleUserTCPConnection` 一致，
//! 访客连接在索取工作连接前必须经过 `[[httpPlugins]]` 的 `NewUserConn` 闸
//! （插件拒绝时不回 HTTP 应答、直接关连接）；`ConnGuard` 覆盖每一条返回路径。

use std::{net::SocketAddr, sync::Arc};

use anyhow::{anyhow, bail, Context, Result};
use nfrp_common::frp::{
    conn::FrpConn,
    msg::{constant_time_eq, FrpMessage, StartWorkConn},
};
use nfrp_common::http_relay::{canonical_start_line, HeadParts, MAX_HEAD};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tracing::{debug, warn};

use crate::{
    pool::ConnSlot,
    registry::Registry,
    serve::{gate_new_user_conn, NewUserConnCtx},
};

use super::{
    conn::{record_bytes, wait_work_conn, wrap_work_stream, ConnGuard, WorkConnWait},
    http::simple_response,
    listen::VhostOpts,
    router::{VhostKind, VhostTable},
};

// ---------------------------------------------------------------------------
// tcpmux：一个共享端口上的 HTTP CONNECT 复用器
// ---------------------------------------------------------------------------
/// 解析 `Proxy-Authorization: Basic base64(user:pass)`，返回 `(用户名, 密码)`。
///
/// 与官方 `pkg/util/http.ParseBasicAuth` 逐条对齐：
///
/// * scheme 前缀必须是大小写不敏感的 `"Basic "`（**恰好一个空格**，之后不再
///   trim；`Basic  <b64>` 在 Go 里会把前导空格算进 base64 而解码失败）；
/// * base64 标准解码必须成功；
/// * 解码结果必须含 `:`，按**第一个** `:` 切分（密码可以再含 `:`）；没有
///   `:` 时官方返回 `("", "", false)`，调用方看到的是空用户名 / 空密码。
///
/// 原实现用 `split_once(':').unwrap_or((text, ""))`，把 `base64("bob")` 当成
/// 用户名 `bob`、空密码。当路由是 `httpUser="bob"` 且 `httpPassword=""` 时，
/// 这种**缺冒号**的凭据会通过认证；官方 `ParseBasicAuth` 的 `ok=false` 却
/// 让 `HTTPUser` 变成空串，认证会 407。同一处还会把 `base64("user1")` 误
/// 当成 `routeByHTTPUser="user1"` 去选路（官方应落回兜底路由）。
fn proxy_authorization(parts: &HeadParts) -> (Option<String>, Option<String>) {
    use base64::{
        alphabet::STANDARD as STANDARD_ALPHABET,
        engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig},
        Engine as _,
    };
    // Go `base64.StdEncoding.DecodeString` 默认**非严格**：会忽略最后一个
    // 符号里未使用的低位（`dTpwdh==` 与 canonical 的 `dTpwdg==` 都解出
    // `u:pv`），但 padding 仍必须规范。Rust `STANDARD` 默认拒绝非零尾位；
    // 这里放开尾位以对齐 Go（RFC 4648 允许解码器忽略这些位）。
    const BASIC_AUTH_B64: GeneralPurpose = GeneralPurpose::new(
        &STANDARD_ALPHABET,
        GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true),
    );
    let Some(raw) = parts.get("proxy-authorization") else {
        return (None, None);
    };
    let raw = raw.as_bytes();
    if raw.len() < 6 || !raw[..6].eq_ignore_ascii_case(b"basic ") {
        return (None, None);
    }
    let Ok(decoded) = BASIC_AUTH_B64.decode(&raw[6..]) else {
        return (None, None);
    };
    let Ok(text) = String::from_utf8(decoded) else {
        return (None, None);
    };
    let Some((u, p)) = text.split_once(':') else {
        return (None, None);
    };
    (Some(u.to_string()), Some(p.to_string()))
}

/// `HTTP/1.1 200 OK` —— 告诉 CONNECT 的发起方"隧道通了，后面就是裸字节"。
///
/// 字节形状对齐官方 `httppkg.OkResponse()` 经 Go `Response.Write` 出来的结果：
/// 状态行 + `Content-Length: 0` + 空行。带 `Content-Length: 0` 是 Go
/// `shouldSendContentLength()` 在"非 GET/HEAD 且长度已知为 0"时的行为，
/// 而且对客户端来说比"没有长度信息"更明确（后者要靠 RFC 7231 对 CONNECT 2xx
/// 的特别规定才不歧义）。
const CONNECT_OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";

/// `407` —— 认证失败。必须带 `Proxy-Authenticate`，否则客户端不知道该怎么补凭证。
///
/// 字节形状**逐字节**对齐官方 `httppkg.ProxyUnauthorizedResponse()` 经 Go
/// `Response.Write` 写出的结果：`Proxy-Authenticate` + `Content-Length: 0`，
/// 空 body，没有 `Content-Type` / `Connection` / `Date`。原实现自造了带
/// 文本 body、`Content-Type` 与 `Connection: close` 的 407；状态码虽相同，
/// 但按响应头 / 固定长度解析的客户端会看到与官方不同的报文。
const CONNECT_407: &[u8] = b"HTTP/1.1 407 Proxy Authentication Required\r\n\
    Proxy-Authenticate: Basic realm=\"Restricted\"\r\n\
    Content-Length: 0\r\n\r\n";

/// 看缓冲里是否已有 Go `textproto.Reader` 口径下的完整头部，返回结束偏移。
///
/// Go 的 `ReadRequest` 用 `ReadLine` 逐行读：行尾接受 `\n` 或 `\r\n`，空行
/// 结束头部。NFRP 原来的 `HttpIo::read_head_raw` 只认 `\r\n\r\n`，纯 LF 请求
/// 会一直等到 30 秒超时；官方却会正常路由并回 200。这里按 Go 口径同时接受
/// 两种行尾（NFRP 的内部解析仍按同一套 Go 规则，见 [`parse_connect_head`]）。
fn go_head_end(buf: &[u8]) -> Option<usize> {
    let mut start = 0;
    while start < buf.len() {
        let rel = buf[start..].iter().position(|&b| b == b'\n')?;
        let nl = start + rel;
        let mut content = &buf[start..nl];
        if content.last() == Some(&b'\r') {
            content = &content[..content.len() - 1];
        }
        if content.is_empty() {
            return Some(nl + 1);
        }
        start = nl + 1;
    }
    None
}

/// 从访客连接读 CONNECT 请求头（含第一行与终止空行），返回 `(头部原始字节,
/// 头部之后预读到的字节)`。
///
/// 只读上限 [`MAX_HEAD`]（64 KiB），与 HTTP 路径同一预算；`None` 表示对端
/// 还没发任何字节就关了。`\r\n\r\n` 与 `\n\n` 两种空行都能识别（Go 兼容），
/// 预读到的剩余字节单独返回，后面必须原样补发给上游（不能丢）。
async fn read_connect_head<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
    let mut buf = Vec::with_capacity(1024);
    loop {
        if let Some(end) = go_head_end(&buf) {
            if end > MAX_HEAD {
                bail!("HTTP 头部 {end} 字节，超过上限 {MAX_HEAD}");
            }
            let rest = buf.split_off(end);
            return Ok(Some((buf, rest)));
        }
        if buf.len() >= MAX_HEAD {
            bail!("HTTP 头部超过 {MAX_HEAD} 字节（未见到结束符）");
        }
        buf.reserve(16 * 1024);
        if stream.read_buf(&mut buf).await? == 0 {
            return Ok(None);
        }
    }
}

fn is_ows(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

fn trim_ows(mut v: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = v.split_first() {
        if is_ows(first) {
            v = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = v.split_last() {
        if is_ows(last) {
            v = rest;
        } else {
            break;
        }
    }
    v
}

fn trim_ows_end(v: &mut Vec<u8>) {
    while v.last().is_some_and(|b| is_ows(*b)) {
        v.pop();
    }
}

/// Go `textproto` 的 header field-name 字符集：`tchar`，外加以空格为名的
/// 历史兼容（Go 会接受 `Bad Name: x` 原样不 canonicalize）。空名与 HTAB
/// 在官方 v0.72.1（Go 1.26）实测会被拒绝。
fn valid_header_field_name(name: &[u8]) -> bool {
    !name.is_empty()
        && name
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b) || b == b' ')
}

/// Go `textproto.validHeaderValueByte`：HTAB / SP / VCHAR / obs-text 合法，
/// 其余控制字符与 DEL 非法（官方对 NUL、Ctrl-A、DEL 等直接静默关连接）。
fn valid_header_field_value(value: &[u8]) -> bool {
    value
        .iter()
        .all(|&b| b == b'\t' || b == b' ' || (0x21..=0x7e).contains(&b) || b >= 0x80)
}

/// 按官方 `http.ReadRequest`（Go 1.26 实测口径）解析 CONNECT 请求头。
///
/// 与 `HeadParts::parse` 的差异（都来自 Go `textproto.ReadMIMEHeader`）：
/// * **obs-fold**：以 SP/HTAB 开头的续行拼回上一行，段间用一个空格连接；
///   首个头行就是续行 → 报错；请求行本身不做续行 / 不 trim 尾随空格；
/// * 头字段名保留原样（**不 trim**），所以 `Proxy-Authorization : ...` 的
///   key 是带尾空格的 `"Proxy-Authorization "`，查不到认证头（与官方一致）；
/// * 子集校验字段名 / 字段值字节，空字段名、裸控制字符直接拒绝；
/// * `Host` 头出现多于一次 → 拒绝（Go `too many Host headers`）；
/// * 裸 LF 行尾可接受（[`read_connect_head`] 负责找到头部边界）。
fn parse_connect_head(raw: &[u8]) -> Result<HeadParts> {
    let body = if let Some(b) = raw.strip_suffix(b"\r\n\r\n") {
        b
    } else if let Some(b) = raw.strip_suffix(b"\n\r\n") {
        b
    } else if let Some(b) = raw.strip_suffix(b"\n\n") {
        b
    } else {
        bail!("CONNECT 请求头缺少终止空行");
    };

    let mut raw_lines = body.split(|&b| b == b'\n').map(|line| {
        // Go ReadLine 只剥掉行尾的一个 CR；行内保留的 CR 交给字段值校验。
        line.strip_suffix(b"\r").unwrap_or(line)
    });
    // 请求行：原样（不 trim），Go 的 parseRequestLine 会因尾随空格报
    // malformed HTTP version，这里 canonical_start_line 也会因多一段而拒绝。
    let first = raw_lines.next().unwrap_or(&[]);
    if first.is_empty() {
        bail!("空请求行");
    }
    let start_line = canonical_start_line(&String::from_utf8_lossy(first))?;

    // 头字段行：先按 Go 的 obs-fold 规则拼成逻辑行，再切字段。
    let mut logical: Vec<Vec<u8>> = Vec::new();
    for line in raw_lines {
        if line.first().is_some_and(|b| is_ows(*b)) {
            let Some(prev) = logical.last_mut() else {
                bail!("malformed MIME header initial line（首个头行以空白开头）");
            };
            trim_ows_end(prev);
            prev.push(b' ');
            prev.extend_from_slice(trim_ows(line));
        } else {
            logical.push(trim_ows(line).to_vec());
        }
    }

    let mut headers = Vec::new();
    for line in logical {
        if line.is_empty() {
            // 正常路径不会出现：空行已经在 read_connect_head 处结束头部。
            break;
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            bail!("malformed MIME header: missing colon");
        };
        let (name, value) = (&line[..colon], &line[colon + 1..]);
        if !valid_header_field_name(name) {
            bail!("malformed MIME header: invalid field name");
        }
        if !valid_header_field_value(value) {
            bail!("malformed MIME header: invalid field value");
        }
        // Go 只去掉冒号后的前导 OWS、整行尾部 OWS 已由 trim 去掉；
        // 保留 key 原样，查头时大小写不敏感但**不做**两边 trim。
        let value = trim_ows(value);
        headers.push((
            String::from_utf8_lossy(name).into_owned(),
            String::from_utf8_lossy(value).into_owned(),
        ));
    }

    // Go `ReadRequest`：`len(req.Header["Host"]) > 1` → too many Host headers。
    // `host` / `HOST` 经 canonicalize 都是同一个 map key；带尾空格的
    // `Host ` 不是 Host，不参与计数（也与官方一致）。
    if headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("host"))
        .count()
        > 1
    {
        bail!("too many Host headers");
    }
    Ok(HeadParts {
        start_line,
        headers,
    })
}

/// 提取 Go `http.Request.Host` 中用于路由的部分（CONNECT 目标 → 可选 authority）。
///
/// 官方 `readHTTPConnectRequest` 使用 `http.ReadRequest` 后取 `req.Host`：
/// * authority-form（`host:port`）：取请求行 authority（**忽略** `Host` 头）；
/// * 目标以 `/` 开头（origin-form；`//host` 也算没有 URL host）或 `?query`
///   这类 URL host 为空：返回 `None`，由调用方回退到第一个 `Host` 头；
/// * userinfo 以**最后一个** `@` 切分：`CONNECT open.example.com:443@auth.example.com`
///   官方路由到 `auth.example.com`（旧 `canonical_host` 按最后一个 `:` 硬切，
///   会路由到 `open.example.com`，构成 authority 混淆）；
/// * 端口按 Go `net/url` 校验（`:abc` / `:443;x` 会令 `ReadRequest` 失败、
///   官方静默关连接）；`#` fragment 也被 `ParseRequestURI` 拒绝。
///
/// 有意放宽：`http(s)://host...` 绝对形式。官方对 CONNECT 也走
/// `justAuthority = CONNECT && !HasPrefix("/")` 的补 `http://` 分支，把 scheme
/// 当 host（`http` / `https`）从而 404；这里先剥掉 scheme / 路径，按真正
/// authority 选路（保留 NFRP 原先对非标准客户端绝对形式的兼容）。
fn connect_authority(target: &str) -> Result<Option<String>> {
    if let Some(rest) = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("https://"))
    {
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = &rest[..end];
        let hostport = authority
            .rsplit_once('@')
            .map(|(_, h)| h)
            .unwrap_or(authority);
        if hostport.is_empty() {
            return Ok(None);
        }
        return Ok(Some(hostport.to_string()));
    }
    if target.starts_with('/') {
        return Ok(None);
    }
    if target.contains('#') {
        bail!("CONNECT 请求目标不允许 fragment");
    }
    // url.Parse("http://" + target)：authority 到第一个 '/' 或 '?' 为止。
    let end = target.find(['/', '?']).unwrap_or(target.len());
    let authority = &target[..end];
    if authority.is_empty() {
        return Ok(None);
    }
    // url.Parse 的 userinfo 到 authority 里最后一个 '@' 为止。
    let hostport = authority
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(authority);
    if hostport.is_empty() {
        return Ok(None);
    }
    if let Some(rest) = hostport.strip_prefix('[') {
        let Some(close) = rest.find(']') else {
            bail!("CONNECT authority IPv6 缺少 ']'");
        };
        let inside = &rest[..close];
        let after = &rest[close + 1..];
        if !after.is_empty() {
            let Some(port) = after.strip_prefix(':') else {
                bail!("CONNECT authority IPv6 后有多余字符");
            };
            if !port.is_empty() && !port.bytes().all(|b| b.is_ascii_digit()) {
                bail!("CONNECT authority 端口非法: {port:?}");
            }
        }
        // Go url.Parse 把 IPv6 zone 的 %25 解码成 '%'；路由键与原官方一致。
        let inside = inside.replace("%25", "%");
        return Ok(Some(format!("[{inside}]{after}")));
    }
    // Go net/url 的 parseHost：非方括号 host 取最后一个 ':' 之后作端口，
    // 只允许空串或纯数字；含多个冒号但最后一段合法时整体保留（官方
    // `open.example.com:abc:443` 原样作为 req.Host，CanonicalHost 不去端口）。
    if let Some((_, port)) = hostport.rsplit_once(':') {
        if !port.is_empty() && !port.bytes().all(|b| b.is_ascii_digit()) {
            bail!("CONNECT authority 端口非法: {port:?}");
        }
    }
    // Go 的 URL host 不接受非法百分号转义与反斜杠（实测 `%6f` / `a\b`
    // 令 ReadRequest 失败）；IPv6 zone 已在方括号分支处理。
    if hostport.contains('%') || hostport.contains('\\') {
        bail!("CONNECT authority host 含非法字符");
    }
    Ok(Some(hostport.to_string()))
}

/// 与官方 `pkg/util/http.CanonicalHost` 对齐：`ToLower` → 有端口则
/// `net.SplitHostPort` → 去掉**一个**末尾的点。
///
/// 和 `conn::canonical_host` 的差别正是 Go 的实际口径：IPv6 无端口写法
/// `[::1]` 保留方括号；`a..` 只去一个点；`SplitHostPort` 失败（如
/// `[::1]:443:444`）时官方忽略 error 得到空 host，这里也返回空串。调用方
/// 只在 URL / Host 头里取到的 authority 上用本函数。
fn canonical_connect_host(host: &str) -> String {
    let lower = host.to_ascii_lowercase();
    let colons = lower.bytes().filter(|&b| b == b':').count();
    let has_port = colons == 1 || (colons > 1 && lower.starts_with('[') && lower.contains("]:"));
    let bare = if has_port {
        if lower.starts_with('[') {
            let Some(close) = lower.find(']') else {
                return String::new();
            };
            let rest = &lower[close + 1..];
            if !rest.starts_with(':') || rest[1..].contains(':') {
                return String::new();
            }
            &lower[1..close]
        } else {
            match lower.split_once(':') {
                Some((h, _)) => h,
                None => return String::new(),
            }
        }
    } else {
        lower.as_str()
    };
    bare.strip_suffix('.').unwrap_or(bare).to_string()
}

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

/// 按 Go `http.ReadRequest` → `readTransfer` 的口径校验 CONNECT 请求的
/// `Content-Length` / `Transfer-Encoding`，只做接受 / 拒绝判定（tcpmux 不做
/// HTTP 帧转发，body 只是隧道前导字节）。
///
/// 官方对 CONNECT 也走完整 `ReadRequest` 的 framing 校验，因此：
/// * HTTP/1.1 `Transfer-Encoding` 只接受**唯一**一个 `chunked`（大小写不敏感、
///   忽略头值首尾 OWS）；`identity`、`gzip`、`identity, chunked`、多个 TE 头
///   全部报错、静默关连接（官方 v0.72.1 实测）；
/// * HTTP/1.0 的 TE 被 Go 忽略（但仍要校验 CL）；
/// * `Content-Length` 必须全是 ASCII 数字且 ≤ `i64::MAX`；重复的 CL 值
///   trim 后必须相同（相同则接受，不同则报错）；空值等同于没有 CL；
/// * TE + CL 同时出现是合法的（Go 让 TE 覆盖 CL，但仍先校验 CL，所以
///   `TE: chunked` + `Content-Length: abc` 也会被拒）。
///
/// 原实现完全不校验 CL/TE：`Content-Length: abc`、`TE: gzip`、重复冲突 CL
/// 等官方会直接关连接（无应答）的请求，NFRP 却照常回 200 并进入隧道；
/// pass-through 时还会把这些畸形 framing 原样交给内网。
fn validate_connect_framing(parts: &HeadParts) -> Result<()> {
    let proto11 = parts
        .start_token(2)
        .is_some_and(request_version_at_least_1_1);
    let te_vals = parts.get_all("transfer-encoding");
    if proto11 && !te_vals.is_empty() {
        if te_vals.len() != 1 {
            bail!("too many transfer encodings: {te_vals:?}");
        }
        if !te_vals[0].eq_ignore_ascii_case("chunked") {
            bail!("unsupported transfer encoding: {:?}", te_vals[0]);
        }
    }
    let cl_vals = parts.get_all("content-length");
    if !cl_vals.is_empty() {
        let first = trim_ows(cl_vals[0].as_bytes());
        if cl_vals.iter().any(|v| trim_ows(v.as_bytes()) != first) {
            bail!("multiple conflicting Content-Length headers: {cl_vals:?}");
        }
        if !first.is_empty() {
            if !first.iter().all(|b| b.is_ascii_digit()) {
                bail!("bad Content-Length {:?}", cl_vals[0]);
            }
            let Ok(s) = std::str::from_utf8(first) else {
                bail!("bad Content-Length {:?}", cl_vals[0]);
            };
            if s.parse::<i64>().is_err() {
                bail!("Content-Length out of range: {s:?}");
            }
        }
    }
    Ok(())
}

/// tcpmux 的 404（找不到路由）。官方 `vhostFailed` 用 `vhost.NotFoundResponse()`：
/// `Content-Length` → `Content-Type` → `Server: frp/<version>` 的头部形状，
/// 空行后是 body，**没有** `Date` / `Connection`（`Response.Write` 直写，不走
/// `http.Server` 的 Date 逻辑）。
///
/// 配了 `custom404Page` 时官方会读该文件并把原文当 404 body、`Content-Type:
/// text/html`；原先 NFRP 的 tcpmux 路径没接 `not_found_page`，无论怎么配都
/// 只回内置中文纯文本。这里补上；未配时的默认 body 保留 NFRP 的简洁中文
/// 提示（有意不照抄官方品牌 HTML），仅头部形状与官方一致。
fn tcpmux_not_found_response(not_found_page: Option<&[u8]>) -> Vec<u8> {
    let (content_type, body): (&str, &[u8]) = match not_found_page {
        Some(page) => ("text/html", page),
        None => (
            "text/plain; charset=utf-8",
            "找不到对应的 tcpmux 代理\n".as_bytes(),
        ),
    };
    let mut out = format!(
        "HTTP/1.1 404 Not Found\r\n\
         Content-Length: {}\r\n\
         Content-Type: {content_type}\r\n\
         Server: frp/{}\r\n\
         \r\n",
        body.len(),
        nfrp_common::compat::FRP_COMPAT_VERSION
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}

/// tcpmux：从 HTTP CONNECT 请求里取域名，把这条连接接给对应的内网服务。
///
/// # 与官方 `pkg/util/tcpmux/httpconnect.go` 对齐
///
/// 1. **请求解析对齐 `http.ReadRequest`**：只认大小写精确的 `CONNECT`；其它
///    方法 / 畸形请求 / 非法 CL、TE 一律**直接关连接**，不留任何应答。
///    `Proxy-Authorization` 的 Basic 解析对齐 `ParseBasicAuth`（见
///    [`proxy_authorization`]），`obs-fold`、裸 LF 行尾、字段字节校验、
///    重复 `Host` 都按 Go 1.26 实测口径处理（见 [`parse_connect_head`]、
///    [`validate_connect_framing`]）。
/// 2. **域名取 Go `req.Host` 再 `CanonicalHost`**：authority-form 取请求行
///    authority（忽略 `Host` 头）；origin-form 等 URL host 为空的目标兜底
///    取第一个 `Host` 头；userinfo 按最后一个 `@` 剥掉。再按
///    `routeByHTTPUser` 一级路由、`httpUser` / `httpPassword` 二级校验。
///    所有错误响应与请求头之后的预读字节都不丢：404 支持 `custom404Page`
///    并采用官方 `vhost.NotFoundResponse()` 的头部形状（见
///    [`tcpmux_not_found_response`]）。
/// 3. **`tcpmuxPassthrough`**：true 时把 CONNECT 请求**原样**转给内网服务，
///    由内网服务自己回 200（适合内网本身就是 HTTP 代理的场景）；
///    false（默认）时由我们回 200，内网服务看到的就是一条已建好的裸连接。
///
/// # 与官方**有意偏离**之处
///
/// 官方先回 `200 OK` 再校验密码（`Muxer.handle` 里 `successHook` 在
/// `checkAuth` 之前），于是密码不对时客户端会**先收到 200**、再收到一个 407；
/// 对 curl 这类客户端来说隧道已经"建立成功"，那个 407 会被当成隧道里的数据。
/// 这里改成**先校验、再回 200**，只发一个 407 —— 协议上才是对的，客户端报的
/// 错也才是"认证失败"而不是"连上了但服务器乱发东西"（非透传模式下官方是
/// 200 + 407 两个响应；透传模式下官方也只写 407，两边已逐字节一致）。
///
/// 另外三处 NFRP 有意的宽松 / 改进：绝对 URI 形式（`CONNECT http://host/`）
/// 会按真正 authority 选路（官方把 scheme 当 host 而非 404）；非透传模式会
/// 把请求头之后预读到、客户端抢跑发来的数据补发上游（官方会丢）；默认
/// 404 body 保持 NFRP 的简洁中文（头部形状与 `custom404Page` 对齐官方）。
pub(super) async fn handle_tcpmux<S>(
    visitor: S,
    peer: SocketAddr,
    table: Arc<VhostTable>,
    opts: VhostOpts,
    registry: Arc<Registry>,
    local_addr: Option<SocketAddr>,
) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let passthrough = opts.tcpmux_passthrough;
    let mut visitor = visitor;
    // 要原始字节：透传模式得把 CONNECT 请求逐字节转给内网服务。
    // `read_connect_head` 同时接受 CRLF 与裸 LF（Go `textproto` 口径），
    // 与官方 30 秒（`vhostReadWriteTimeout`）一致的头部读取时限。
    let Some((raw_head, prefetched)) = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        read_connect_head(&mut visitor),
    )
    .await
    .context("等待 tcpmux CONNECT 请求超时")??
    else {
        return Ok(());
    };
    // 解析与校验全部按官方 `http.ReadRequest` 口径；任何错误都静默关连接。
    let parts = parse_connect_head(&raw_head)?;
    validate_connect_framing(&parts)?;

    // Go `readHTTPConnectRequest` 是大小写敏感的方法比较：`connect` 会让
    // 官方直接关连接（不回应答），不是按 CONNECT 处理。
    if parts.start_token(0) != Some("CONNECT") {
        debug!(%peer, method = parts.start_token(0).unwrap_or(""), "tcpmux 端口只接受 CONNECT");
        return Ok(());
    }

    // 与 Go `http.Request.Host` 一致：有 URL authority 取 authority（忽略
    // Host 头）；origin-form / `?query` 等没有 URL host 的目标才回退到第一个
    // `Host` 头。之后再按 `httppkg.CanonicalHost` 归一化。
    let host = match connect_authority(parts.start_token(1).unwrap_or(""))? {
        Some(authority) => canonical_connect_host(&authority),
        None => parts
            .get("host")
            .map(canonical_connect_host)
            .unwrap_or_default(),
    };
    let (user, pwd) = proxy_authorization(&parts);

    let Some((route, _)) = table.lookup_match(&host, "", user.as_deref(), VhostKind::TcpMux) else {
        warn!(
            %peer, %host, user = user.as_deref().unwrap_or(""),
            "没有匹配的 tcpmux 代理"
        );
        visitor
            .write_all(&tcpmux_not_found_response(
                opts.not_found_page.as_ref().map(|p| p.as_slice()),
            ))
            .await?;
        return Ok(());
    };

    if !route.http_user.is_empty() || !route.http_pwd.is_empty() {
        // 常量时间比较。
        //
        // 这里原来写的是 `user.as_deref() == Some(...)` —— 与同文件 815 行那段
        // HTTP 路径的口径不一致，是上一轮「凭据一律常量时间比较」修复**唯一漏掉**的一处。
        // 如实说：跨网络的字节级耗时侧信道会被抖动淹没，工程上难以远程逐位爆破，
        // 所以它是"修复不完整"而不是可利用漏洞 —— 但没有理由留两套口径。
        let ok = match (&user, &pwd) {
            (Some(u), Some(p)) => {
                // 两项都算完再合并，别让 `&&` 在用户名不匹配时短路掉密码
                // 比较（虽然 `constant_time_eq` 自身在长度不同时仍会提前
                // 返回，长度侧信道与官方 `==` 相当，属残余）。
                let user_ok = constant_time_eq(u, &route.http_user);
                let pwd_ok = constant_time_eq(p, &route.http_pwd);
                user_ok & pwd_ok
            }
            _ => false,
        };
        if !ok {
            debug!(%peer, %host, "tcpmux 认证失败");
            visitor.write_all(CONNECT_407).await?;
            return Ok(());
        }
    }

    // 转发配额：全局 `max_total_conns` + 单客户端 `max_conns_per_client`。
    // 路由与认证都通过后才占名额；持有到整条 CONNECT 隧道结束（drop 自动归还）。
    // 这里说 HTTP，所以配额不足时可以正常回 503（与 http 路径一致）。
    let Some(_conn_slot) = ConnSlot::acquire(&registry.conn_limit, &route.client) else {
        registry.metrics().conns_rejected.inc();
        warn!(
            %peer,
            proxy = %route.proxy_name,
            "转发连接数已达上限，拒绝 vhost tcpmux CONNECT"
        );
        visitor
            .write_all(&simple_response(
                "503 Service Unavailable",
                "服务器繁忙：连接数已达上限\n",
            ))
            .await?;
        return Ok(());
    };

    // 官方 `[[httpPlugins]]`：NewUserConn。
    //
    // tcpmux 在官方与 HTTPS vhost 共用 `handleUserTCPConnection`
    // （`server/proxy/proxy.go:275-288`）：先跑 `NewUserConn`，被拒就关闭访客
    // 连接、不再取工作连接。NFRP 的 tcpmux 不经 `admit_user` / `spawn_bridge`，
    // 此前直接走到 `wait_work_conn`，插件策略被整条跳过。与官方一致，插件
    // 拒绝时**不回 HTTP 应答**（也不能先回 200 / 503），直接关连接。
    //
    // 放在 `ConnSlot::acquire` 之后、`wait_work_conn` 之前：被拒的连接不消耗
    // 池里的工作连接。
    let ctx = NewUserConnCtx {
        proxy: route.proxy_name.clone(),
        proxy_type: route.client.proxy_type(&route.proxy_name),
        client_user: route.client.user.clone(),
        client_run_id: route.client.run_id(),
        client_metas: route.client.login_metas(),
        peer,
    };
    if let Err(e) = gate_new_user_conn(&registry, &ctx).await {
        debug!(%peer, host = %host, proxy = %route.proxy_name, "HTTP 插件拒绝用户连接：{e:#}");
        return Ok(());
    }

    // 等待时长由服务端 `userConnTimeout`（默认 10 秒）决定，不再硬编码 15 秒。
    let work = match wait_work_conn(&route.client).await {
        WorkConnWait::Ready(w) => *w,
        WorkConnWait::PendingFull => {
            registry.metrics().conns_rejected.inc();
            visitor
                .write_all(&simple_response(
                    "503 Service Unavailable",
                    "服务器繁忙：待配对队列已满\n",
                ))
                .await?;
            return Ok(());
        }
        WorkConnWait::Unavailable => return Err(anyhow!("等待工作连接超时")),
    };
    let mut work_conn: FrpConn = work.conn;
    // 官方 `handleUserTCPConnection` → `GetWorkConnFromPool(userConn.RemoteAddr(),
    // userConn.LocalAddr())`：与 HTTPS 一样，把 visitor 连接的本地地址作为
    // `dst_addr/dst_port` 下发（PROXY protocol 头的目的地址）。
    let (dst_addr, dst_port) = match local_addr {
        Some(a) => (a.ip().to_string(), a.port()),
        None => (String::new(), 0),
    };
    work_conn
        .send_msg(&FrpMessage::StartWorkConn(StartWorkConn {
            proxy_name: route.proxy_name.clone(),
            src_addr: peer.ip().to_string(),
            dst_addr,
            src_port: peer.port(),
            dst_port,
            ..Default::default()
        }))
        .await
        .context("发送 StartWorkConn 失败")?;
    registry.metrics().tcpmux_conns.inc();
    let _guard = ConnGuard::for_proxy(&registry, &route.proxy_name, route.kind.label());

    debug!(%peer, %host, proxy = %route.proxy_name, passthrough, "tcpmux 隧道开始");
    let (stream, leftover) = work_conn.into_stream();
    let mut upstream = wrap_work_stream(
        stream,
        leftover,
        route.client.proxy_flags(&route.proxy_name),
        registry.security().auth_cfg.token.as_str(),
        route.client.proxy_bandwidth_limiter(&route.proxy_name),
    );

    // 开场白：透传模式把 CONNECT 请求转过去（由内网服务回 200），
    // 否则我们自己回 200，客户端收到后才开始发数据。
    if passthrough {
        upstream.write_all(&raw_head).await?;
    } else {
        visitor.write_all(CONNECT_OK).await?;
        visitor.flush().await?;
    }
    // 关键：客户端**没等 200 就把数据发过来**时（curl 之外不少客户端会这样），
    //   这些字节已经被 `read_connect_head` 预读出来了。下一步是直接对着底层流
    //   对拷，所以必须显式补到上游 —— 官方在非透传模式下会丢掉它们。
    if !prefetched.is_empty() {
        upstream.write_all(&prefetched).await?;
    }
    upstream.flush().await?;

    let r = nfrp_common::util::relay_between(&mut visitor, &mut upstream).await;
    record_bytes(&registry, &route.proxy_name, route.kind.label(), &r);
    if let Err(e) = r {
        debug!(%peer, %host, "tcpmux 隧道中断：{e}");
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    //! tcpmux 的凭据解析与按用户名路由的单元测试（选路语义在 `router` 里）。

    use super::*;
    use crate::pool::{dummy_client, ClientState};
    use crate::registry::ServerLimits;
    use crate::vhost::router::tests::{route, route_of, table_with};
    use nfrp_common::config::HttpPluginConfig;
    use nfrp_common::plugin::{PluginManager, OP_NEW_USER_CONN};
    use std::collections::HashMap;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// 起一个只回固定 JSON 的 HTTP 插件桩；返回插件 URL 与收到的完整请求。
    async fn plugin_stub(response: &'static str) -> (String, tokio::task::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut all = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = stream.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                all.extend_from_slice(&buf[..n]);
                if let Some(pos) = all.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&all[..pos]).to_string();
                    let want = head
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.trim()
                                .eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    if all.len() >= pos + 4 + want {
                        break;
                    }
                }
            }
            let body = response.as_bytes();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                response
            );
            stream.write_all(resp.as_bytes()).await.unwrap();
            stream.flush().await.unwrap();
            String::from_utf8_lossy(&all).to_string()
        });
        (format!("http://{addr}/handler"), handle)
    }

    /// 装上一个只订阅 `NewUserConn` 的插件；返回桩任务（输出为收到的原始请求）。
    async fn gate_plugin(
        registry: &Registry,
        response: &'static str,
    ) -> tokio::task::JoinHandle<String> {
        let (url, handle) = plugin_stub(response).await;
        let plugins = PluginManager::from_config(&[HttpPluginConfig {
            name: "gate".into(),
            addr: url,
            path: String::new(),
            ops: vec![OP_NEW_USER_CONN.into()],
            tls_verify: false,
        }])
        .expect("构造插件管理器");
        registry.set_plugins(Arc::new(plugins));
        handle
    }

    /// 构造带登录身份与已登记代理元数据的测试客户端（`NewUserConn` 要这些）。
    fn client_with_proxy(
        run_id: &str,
        user: &str,
        proxy: &str,
        proxy_type: &str,
    ) -> Arc<ClientState> {
        let mut client = dummy_client(run_id);
        Arc::get_mut(&mut client).unwrap().user = user.to_string();
        client.set_login_metas(HashMap::from([("tier".to_string(), "gold".to_string())]));
        let slot = client.reserve_proxy().expect("测试客户端代理名额");
        client.add_proxy(proxy.to_string(), None, slot);
        client.set_proxy_type(proxy, proxy_type);
        client
    }

    /// 起一条 loopback 访客连接并交给 `handle_tcpmux`。
    async fn spawn_tcpmux(
        table: Arc<VhostTable>,
        registry: Arc<Registry>,
        passthrough: bool,
    ) -> (
        tokio::net::TcpStream,
        tokio::task::JoinHandle<anyhow::Result<()>>,
    ) {
        spawn_tcpmux_with_opts(
            table,
            registry,
            VhostOpts::new(VhostKind::TcpMux, passthrough),
        )
        .await
    }

    /// 同上，但允许传入完整的 `VhostOpts`（例如 `custom404Page`）。
    async fn spawn_tcpmux_with_opts(
        table: Arc<VhostTable>,
        registry: Arc<Registry>,
        opts: VhostOpts,
    ) -> (
        tokio::net::TcpStream,
        tokio::task::JoinHandle<anyhow::Result<()>>,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("绑定测试 listener");
        let addr = listener.local_addr().expect("local addr");
        let task = tokio::spawn(async move {
            let (stream, peer) = listener.accept().await.expect("accept");
            let local_addr = stream.local_addr().ok();
            handle_tcpmux(stream, peer, table, opts, registry, local_addr).await
        });
        let visitor = tokio::net::TcpStream::connect(addr)
            .await
            .expect("连接测试 listener");
        (visitor, task)
    }

    #[test]
    fn proxy_authorization_解析_basic() {
        fn parts(v: &[&str]) -> HeadParts {
            HeadParts::parse(&v.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap()
        }
        let p = |v: &str| parts(&["CONNECT a.b:80 HTTP/1.1", v]);
        // base64("test:test")
        let (u, pw) = proxy_authorization(&p("Proxy-Authorization: Basic dGVzdDp0ZXN0"));
        assert_eq!(u.as_deref(), Some("test"));
        assert_eq!(pw.as_deref(), Some("test"));
        // 只有用户名（cURL 的 `user:@` 写法）
        let (u, pw) = proxy_authorization(&p("Proxy-Authorization: Basic dXNlcjE6"));
        assert_eq!(u.as_deref(), Some("user1"));
        assert_eq!(pw.as_deref(), Some(""));
        // 密码里可以再含冒号（按第一个冒号切）。
        // base64("u:p:q")
        let (u, pw) = proxy_authorization(&p("Proxy-Authorization: Basic dTpwOnE="));
        assert_eq!(u.as_deref(), Some("u"));
        assert_eq!(pw.as_deref(), Some("p:q"));
        // 缺冒号：官方 ParseBasicAuth 返回 ok=false → 用户名 / 密码都是空串。
        // 原先这里会返回 ("user1", "")，在 httpUser="user1"、密码为空的
        // 路由上直接通过认证。
        assert_eq!(
            proxy_authorization(&p("Proxy-Authorization: Basic dXNlcjE=")),
            (None, None),
            "base64(\"user1\") 缺冒号不能当作用户名 user1 + 空密码"
        );
        // 恰好一个空格：`Basic  <b64>` 在 Go 里第二格空格算进 base64 → 解码失败。
        assert_eq!(
            proxy_authorization(&p("Proxy-Authorization: Basic  dGVzdDp0ZXN0")),
            (None, None)
        );
        // scheme 大小写不敏感（Go EqualFold），且值可以整体大小写不同。
        let (u, pw) = proxy_authorization(&p("Proxy-Authorization: bAsIc dGVzdDp0ZXN0"));
        assert_eq!((u.as_deref(), pw.as_deref()), (Some("test"), Some("test")));
        // Go StdEncoding 非严格：非零尾位仍解码为同一值（dTpwdh== / dTpwdg==
        // 都解出 u:pv）；Rust 默认 STANDARD 会拒绝，这里对齐 Go。
        let (u, pw) = proxy_authorization(&p("Proxy-Authorization: Basic dTpwdh=="));
        assert_eq!((u.as_deref(), pw.as_deref()), (Some("u"), Some("pv")));
        let (u, pw) = proxy_authorization(&p("Proxy-Authorization: Basic dTpwdg=="));
        assert_eq!((u.as_deref(), pw.as_deref()), (Some("u"), Some("pv")));
        // 没有头 / 不是 Basic / base64 坏了：都不能 panic，也不该凭空造出用户名
        assert_eq!(
            proxy_authorization(&parts(&["CONNECT a.b:80 HTTP/1.1"])).0,
            None
        );
        assert_eq!(
            proxy_authorization(&p("Proxy-Authorization: Bearer x")).0,
            None
        );
        assert_eq!(
            proxy_authorization(&p("Proxy-Authorization: Basic !!!")).0,
            None
        );
        assert_eq!(
            proxy_authorization(&p("Proxy-Authorization: Basic")).0,
            None
        );
    }

    fn parse_head(raw: &str) -> Result<HeadParts> {
        parse_connect_head(raw.as_bytes())
    }

    /// 官方 `http.ReadRequest` 的 CONNECT 目标 → `req.Host` → `CanonicalHost`
    /// 口径：authority 优先、userinfo 取最后 `@` 后、IPv6 方括号保留/剥离、
    /// 非法端口与 fragment 报错、origin-form 返回 `None`（Host 头兜底）。
    #[test]
    fn connect_authority_与_canonical_host_对齐_go() {
        let canon = |t: &str| connect_authority(t).map(|o| o.map(|a| canonical_connect_host(&a)));
        assert_eq!(
            canon("open.example.com:443").unwrap().as_deref(),
            Some("open.example.com")
        );
        assert_eq!(
            canon("OPEN.Example.COM.:443").unwrap().as_deref(),
            Some("open.example.com")
        );
        assert_eq!(
            canon("open.example.com:443?x=1").unwrap().as_deref(),
            Some("open.example.com")
        );
        // URL host 为空的目标 → 调用方回退到 Host 头（官方行为）。
        assert_eq!(canon("/").unwrap(), None);
        assert_eq!(canon("/x").unwrap(), None);
        assert_eq!(canon("//open.example.com:443").unwrap(), None);
        assert_eq!(canon("?x").unwrap(), None);
        // userinfo 取最后一个 '@' 之后；`host:port@other` 官方路由 other，
        // 旧 `canonical_host` 按最后一个 ':' 切会路由到前一个 host。
        assert_eq!(
            canon("user@open.example.com:443").unwrap().as_deref(),
            Some("open.example.com")
        );
        assert_eq!(
            canon("open.example.com:443@auth.example.com")
                .unwrap()
                .as_deref(),
            Some("auth.example.com")
        );
        assert_eq!(
            canon("@open.example.com:443").unwrap().as_deref(),
            Some("open.example.com")
        );
        // IPv6：带端口剥掉方括号；不带端口官方 CanonicalHost 保留方括号。
        assert_eq!(canon("[::1]:443").unwrap().as_deref(), Some("::1"));
        assert_eq!(canon("[::1]").unwrap().as_deref(), Some("[::1]"));
        assert_eq!(
            canon("[fe80::1%25eth0]:443").unwrap().as_deref(),
            Some("fe80::1%eth0")
        );
        assert_eq!(canon("[::1]:99999").unwrap().as_deref(), Some("::1"));
        // 官方会拒绝的形态（ReadRequest 报错 → 静默关连接）。
        for bad in [
            "open.example.com:abc",
            "open.example.com:443#frag",
            "[::1]:443:444",
            "a:b:c",
            "open.example.com:443;x",
            "a%20b:443",
            "a\\b:443",
            "[::1].",
            "[::1",
        ] {
            assert!(connect_authority(bad).is_err(), "{bad} 应报错");
        }
        // 多冒号但最后一段是数字：Go 原样保留整个 host（CanonicalHost 不去端口）。
        assert_eq!(
            canon("open.example.com:abc:443").unwrap().as_deref(),
            Some("open.example.com:abc:443")
        );
        // 绝对形式是 NFRP 有意放宽的兼容分支。
        assert_eq!(
            canon("http://open.example.com:443/x").unwrap().as_deref(),
            Some("open.example.com")
        );
        // CanonicalHost 只去一个尾点；SplitHostPort 失败时官方拿空串。
        assert_eq!(canonical_connect_host("A.Example.COM."), "a.example.com");
        assert_eq!(canonical_connect_host("a.."), "a.");
        assert_eq!(canonical_connect_host("[::1]:443:444"), "");
    }

    /// 解析层与官方 `http.ReadRequest` + `textproto.ReadMIMEHeader` 对齐：
    /// obs-fold、裸 LF、字段名不 trim、字段值控制字符、重复 Host 等。
    #[test]
    fn parse_connect_head_obs_fold_与严格校验() {
        // 折叠的 Proxy-Authorization 官方会拼成 "Basic dTpw" 并认证成功。
        let h = parse_head(
            "CONNECT a.example.com:443 HTTP/1.1\r\nHost: a.example.com\r\n\
             Proxy-Authorization: Basic\r\n dTpw\r\n\r\n",
        )
        .unwrap();
        assert_eq!(h.get("proxy-authorization"), Some("Basic dTpw"));
        assert_eq!(
            proxy_authorization(&h),
            (Some("u".to_string()), Some("p".to_string()))
        );

        // 裸 LF 行尾（官方接受，原 NFRP `read_head_raw` 会等 30s 超时）。
        let h = parse_head("CONNECT a.example.com:443 HTTP/1.1\nHost: a.example.com\n\n").unwrap();
        assert_eq!(h.start_token(1), Some("a.example.com:443"));
        assert_eq!(h.get("host"), Some("a.example.com"));

        // 折叠 Host 会拼成 "a.example.com :443"（段间一个空格）→ 官方 404。
        let h = parse_head("CONNECT / HTTP/1.1\nHost: a.example.com\n :443\n\n").unwrap();
        assert_eq!(h.get("host"), Some("a.example.com :443"));

        // 字段名不 trim：`Proxy-Authorization :` 的 key 带尾空格，查不到。
        let h = parse_head("CONNECT a.b:1 HTTP/1.1\r\nProxy-Authorization : Basic dTpw\r\n\r\n")
            .unwrap();
        assert_eq!(h.get("proxy-authorization"), None);
        assert_eq!(proxy_authorization(&h), (None, None));
        assert!(h.headers.iter().any(|(k, _)| k == "Proxy-Authorization "));
        // Go 接受名字里带空格的字段（如 "Bad Name"），只是不 canonicalize。
        assert!(parse_head("CONNECT a.b:1 HTTP/1.1\r\nBad Name: x\r\n\r\n").is_ok());
        // obs-text (0x80) 合法。
        assert!(parse_head("CONNECT a.b:1 HTTP/1.1\r\nX: a\u{0080}b\r\n\r\n").is_ok());

        for bad in [
            "CONNECT a:1 HTTP/1.1\r\nBadHeaderNoColon\r\n\r\n",
            "CONNECT a:1 HTTP/1.1\r\n: value\r\n\r\n",
            "CONNECT a:1 HTTP/1.1\r\nBadName\t: x\r\n\r\n",
            "CONNECT a:1 HTTP/1.1\r\nX: a\x00b\r\n\r\n",
            "CONNECT a:1 HTTP/1.1\r\nX: a\x7fb\r\n\r\n",
            "CONNECT a:1 HTTP/1.1\r\nX: a\x01b\r\n\r\n",
            "CONNECT a:1 HTTP/1.1\r\nX: a\rb\r\n\r\n",
            "CONNECT a:1 HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",
            "CONNECT a:1 HTTP/1.1\r\nhost: a\r\nHOST: b\r\n\r\n",
            "\r\nCONNECT a:1 HTTP/1.1\r\nHost: a\r\n\r\n",
            "CONNECT a:1 HTTP/1.1\r\n folded: x\r\n\r\n",
            // Go 的请求行尾随空格 → malformed HTTP version。
            "CONNECT a:1 HTTP/1.1 \r\nHost: a\r\n\r\n",
            "CONNECT a:1 HTTP/1.1\r\n",
        ] {
            assert!(parse_head(bad).is_err(), "应拒绝 {bad:?}");
        }
    }

    /// 官方对 CONNECT 也走 `http.ReadRequest` → `readTransfer` 的 CL/TE 校验；
    /// 任何畸形 framing 都静默关连接（无 400 应答）。这里钉住接受/拒绝矩阵。
    #[test]
    fn validate_connect_framing_对齐_go_read_request() {
        fn ok(version: &str, headers: &str) -> bool {
            let raw = format!(
                "CONNECT open.example.com:443 {version}\r\nHost: open.example.com\r\n{headers}\r\n"
            );
            parse_connect_head(raw.as_bytes())
                .map(|h| validate_connect_framing(&h).is_ok())
                .unwrap_or(false)
        }
        for h in [
            "Content-Length: 0\r\n",
            "Content-Length: 5\r\n",
            "Content-Length:  5 \r\n",
            "Content-Length: 9223372036854775807\r\n",
            "Content-Length: 5\r\nContent-Length: 5\r\n",
            "Content-Length: 5\r\nContent-Length:  5 \r\n",
            "Content-Length: \r\n",
            "Transfer-Encoding: chunked\r\n",
            "Transfer-Encoding: CHUNKED\r\n",
            "Transfer-Encoding:  chunked \r\n",
            "Transfer-Encoding: chunked\r\nContent-Length: 5\r\n",
        ] {
            assert!(ok("HTTP/1.1", h), "HTTP/1.1 应接受 {h:?}");
        }
        for h in [
            "Content-Length: abc\r\n",
            "Content-Length: +5\r\n",
            "Content-Length: -1\r\n",
            "Content-Length: 0x5\r\n",
            "Content-Length: 5, 5\r\n",
            "Content-Length: 5\r\nContent-Length: 6\r\n",
            "Content-Length: 9223372036854775808\r\n",
            "Content-Length: 999999999999999999999999\r\n",
            "Transfer-Encoding: identity\r\n",
            "Transfer-Encoding: gzip\r\n",
            "Transfer-Encoding: identity, chunked\r\n",
            "Transfer-Encoding: chunked, identity\r\n",
            "Transfer-Encoding: chunked, gzip\r\n",
            "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n",
            "Transfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n",
            "Transfer-Encoding: \r\n",
            "Transfer-Encoding: chunked\r\nContent-Length: abc\r\n",
            "Transfer-Encoding: chunked\r\nContent-Length: 5\r\nContent-Length: 6\r\n",
        ] {
            assert!(!ok("HTTP/1.1", h), "HTTP/1.1 应拒绝 {h:?}");
        }
        // HTTP/1.0：TE 整体被 Go 忽略，但 CL 仍校验。
        assert!(ok("HTTP/1.0", "Transfer-Encoding: gzip\r\n"));
        assert!(ok("HTTP/1.0", "Transfer-Encoding: chunked\r\n"));
        assert!(!ok(
            "HTTP/1.0",
            "Transfer-Encoding: chunked\r\nContent-Length: abc\r\n"
        ));
    }

    /// 404 头部形状对齐官方 `vhost.NotFoundResponse()`（无 Date/Connection），
    /// 且 `custom404Page` 必须对 tcpmux 生效（原路径完全忽略该配置）。
    #[test]
    fn tcpmux_404_形状与_custom404() {
        let text = String::from_utf8(tcpmux_not_found_response(None)).unwrap();
        assert!(
            text.starts_with(
                "HTTP/1.1 404 Not Found\r\n\
                 Content-Length: 33\r\n\
                 Content-Type: text/plain; charset=utf-8\r\n\
                 Server: frp/0.72.1\r\n\
                 \r\n"
            ),
            "{text}"
        );
        assert!(text.ends_with("找不到对应的 tcpmux 代理\n"));
        assert!(!text.contains("Date:"));
        assert!(!text.contains("Connection:"));

        let custom = tcpmux_not_found_response(Some(b"CUSTOM-404"));
        let text = String::from_utf8(custom).unwrap();
        assert!(
            text.starts_with(
                "HTTP/1.1 404 Not Found\r\n\
                 Content-Length: 10\r\n\
                 Content-Type: text/html\r\n\
                 Server: frp/0.72.1\r\n\
                 \r\n\
                 CUSTOM-404"
            ),
            "{text}"
        );
    }

    /// 回归：兜底路由（没配 `routeByHTTPUser`）不能盖掉精确用户名匹配的路由。
    ///
    /// 官方 tcpmux 的 "Route by HTTP user" 用例就是这个拓扑：同一个域名上挂
    /// `user1` / `user2` 两条精确路由 + 一条兜底路由。早先 `lookup` 只按
    /// "最长前缀、平手取先注册" 选，兜底路由只要先注册就会把两条精确路由全吃掉。
    ///
    /// 三条路由必须同属**一个客户端** ——
    ///   跨租户的多作用域现在一律算冲突（服务端分辨不出合法多作用域与寄生劫持）。
    #[test]
    fn tcpmux_兜底路由不能盖掉精确用户名路由() {
        let me = dummy_client("me");
        let mk = |name: &str, user: &str| {
            let mut r = route_of(&me, name, "normal.example.com", &[""]);
            Arc::get_mut(&mut r).unwrap().kind = VhostKind::TcpMux;
            Arc::get_mut(&mut r).unwrap().route_by_http_user = user.to_string();
            r
        };
        // 故意把兜底那条**先**注册，把顺序依赖暴露出来
        let t = table_with(vec![
            mk("catch-all", ""),
            mk("foo", "user1"),
            mk("bar", "user2"),
        ]);

        let pick = |u: Option<&str>| {
            t.lookup("normal.example.com", "", u, VhostKind::TcpMux)
                .map(|(r, _)| r.proxy_name.clone())
        };
        assert_eq!(pick(Some("user1")).as_deref(), Some("foo"));
        assert_eq!(pick(Some("user2")).as_deref(), Some("bar"));
        // 没带用户名 / 带一个没注册过的用户名 -> 落到兜底
        assert_eq!(pick(Some("user3")).as_deref(), Some("catch-all"));
        assert_eq!(pick(None).as_deref(), Some("catch-all"));
    }

    #[test]
    fn tcpmux_与_http_路由互不串门() {
        let t = table_with(vec![
            route("web", "x.com", &["/"], VhostKind::Http),
            route("mux", "x.com", &[""], VhostKind::TcpMux),
        ]);
        let names = |kind| {
            t.lookup("x.com", "/", None, kind)
                .map(|(r, _)| r.proxy_name.clone())
        };
        assert_eq!(names(VhostKind::Http).as_deref(), Some("web"));
        assert_eq!(names(VhostKind::TcpMux).as_deref(), Some("mux"));
    }

    /// Round 5 回归：tcpmux 的 CONNECT 隧道必须遵守用户侧转发配额
    /// （`max_total_conns` / `max_conns_per_client`）。配额不足时在认证之后
    /// 立刻回 503，而不是继续去等工作连接。
    #[tokio::test]
    async fn tcpmux_受连接上限约束时回_503() {
        let registry = Arc::new(Registry::new(ServerLimits {
            max_total_conns: 1,
            ..Default::default()
        }));
        let client = dummy_client("run-tcpmux-limit");
        let mut r = route_of(&client, "mux", "a.example.com", &[""]);
        Arc::get_mut(&mut r).unwrap().kind = VhostKind::TcpMux;
        let table = Arc::new(table_with(vec![r]));
        let held = registry.conn_limit.try_acquire().expect("占住唯一全局名额");
        let before = registry.metrics().conns_rejected.get();

        // `handle_tcpmux` Round 17 起泛型化；这里仍用真实 loopback 连接走完整路径。
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("绑定测试 listener");
        let addr = listener.local_addr().expect("local addr");
        let reg = registry.clone();
        let task = tokio::spawn(async move {
            let (stream, peer) = listener.accept().await.expect("accept");
            let local_addr = stream.local_addr().ok();
            handle_tcpmux(
                stream,
                peer,
                table,
                VhostOpts::new(VhostKind::TcpMux, false),
                reg,
                local_addr,
            )
            .await
        });
        let mut visitor = tokio::net::TcpStream::connect(addr)
            .await
            .expect("连接测试 listener");
        visitor
            .write_all(b"CONNECT a.example.com:443 HTTP/1.1\r\nHost: a.example.com:443\r\n\r\n")
            .await
            .unwrap();
        let mut buf = vec![0u8; 4096];
        let n = tokio::time::timeout(Duration::from_secs(3), visitor.read(&mut buf))
            .await
            .expect("配额满时必须立即回 503，不能挂起等工作连接")
            .unwrap();
        let text = String::from_utf8_lossy(&buf[..n]).to_string();
        assert!(
            text.starts_with("HTTP/1.1 503 Service Unavailable"),
            "tcpmux 配额满应回 503，实际：{text}"
        );
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
        assert_eq!(
            registry.metrics().conns_rejected.get(),
            before + 1,
            "被拒的 tcpmux 连接必须计入 conns_rejected"
        );
        drop(held);
    }

    const CONNECT_HEAD: &[u8] =
        b"CONNECT a.example.com:443 HTTP/1.1\r\nHost: a.example.com:443\r\n\r\n";

    /// Round 21：tcpmux 访客连接同样必须经过 `[[httpPlugins]]` 的
    /// `NewUserConn` 闸（官方与 HTTPS vhost 共用 `handleUserTCPConnection`）。
    ///
    /// 修前 `handle_tcpmux` 认证通过后直接 `ConnSlot::acquire` + `wait_work_conn`，
    /// 插件拒绝也照样回 200 并透传。这里预放一条空闲工作连接：断言插件收到
    /// 字段完整的 `NewUserConn`、访客收到 EOF（**不能**先回 200/503）、工作
    /// 连接没有收到任何字节，拒绝计入 `conns_rejected` 且名额归还。
    #[tokio::test]
    async fn tcpmux_new_user_conn_reject_closes_without_work_conn() {
        let registry = Arc::new(Registry::new(ServerLimits {
            max_total_conns: 1,
            ..Default::default()
        }));
        let client = client_with_proxy("run-tcpmux-gate", "bob", "mux", "tcpmux");
        let (up_srv, mut up_cli) = tokio::io::duplex(64 * 1024);
        assert!(client
            .submit_work(crate::pool::WorkItem::new(FrpConn::new(
                Box::pin(up_srv),
                nfrp_common::frp::WireVersion::V1,
            )))
            .is_none());
        let mut r = route_of(&client, "mux", "a.example.com", &[""]);
        Arc::get_mut(&mut r).unwrap().kind = VhostKind::TcpMux;
        let table = Arc::new(table_with(vec![r]));

        let plugin = gate_plugin(
            &registry,
            r#"{"reject":true,"reject_reason":"tcpmux visitor blocked","unchange":true}"#,
        )
        .await;
        let before = registry.metrics().conns_rejected.get();

        let (mut visitor, task) = spawn_tcpmux(table, registry.clone(), false).await;
        let peer = visitor.local_addr().expect("访客 local addr");
        visitor.write_all(CONNECT_HEAD).await.unwrap();
        let mut buf = [0u8; 512];
        let n = tokio::time::timeout(Duration::from_secs(3), visitor.read(&mut buf))
            .await
            .expect("插件拒绝后应立即关闭访客连接")
            .unwrap();
        assert_eq!(
            n,
            0,
            "被拒的 tcpmux 访客不能收到任何 HTTP 应答（包括 200 / 503）：{:?}",
            String::from_utf8_lossy(&buf[..n])
        );

        let raw = tokio::time::timeout(Duration::from_secs(3), plugin)
            .await
            .expect("NewUserConn 插件未被调用（tcpmux 绕过了插件闸）")
            .expect("插件桩任务失败");
        let (_, body) = raw.split_once("\r\n\r\n").expect("插件请求缺空行");
        let req: serde_json::Value = serde_json::from_str(body).expect("插件请求体是 JSON");
        assert_eq!(req["op"], OP_NEW_USER_CONN);
        assert_eq!(req["content"]["proxy_name"], "mux");
        assert_eq!(req["content"]["proxy_type"], "tcpmux");
        assert_eq!(req["content"]["user"]["user"], "bob");
        assert_eq!(req["content"]["user"]["run_id"], "run-tcpmux-gate");
        assert_eq!(req["content"]["user"]["metas"]["tier"], "gold");
        assert_eq!(
            req["content"]["remote_addr"],
            peer.to_string(),
            "NewUserConn.remote_addr 必须是访客对端地址"
        );

        // 工作连接没有被消费：既没有 StartWorkConn 帧，也没有转发的 CONNECT。
        let mut up_buf = [0u8; 512];
        assert!(
            tokio::time::timeout(Duration::from_millis(200), up_cli.read(&mut up_buf))
                .await
                .is_err(),
            "插件拒绝后不应再向工作连接写任何字节"
        );

        let joined = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("任务应退出")
            .expect("join 不应失败");
        assert!(joined.is_ok(), "插件拒绝应正常返回：{joined:?}");
        assert_eq!(
            registry.metrics().conns_rejected.get(),
            before + 1,
            "NewUserConn 插件拒绝必须计入 conns_rejected"
        );
        assert_eq!(registry.metrics().conns_active.get(), 0);
        assert_eq!(registry.conn_limit.available(), 1, "被拒后连接名额必须归还");
    }

    /// 闸门必须在 `wait_work_conn` 之前：没有空闲工作连接时，被插件拒绝的
    /// 访客也应立刻 EOF，而不是先等完 `userConnTimeout`（测试客户端 10 秒）。
    #[tokio::test]
    async fn tcpmux_new_user_conn_runs_before_wait_work_conn() {
        let registry = Arc::new(Registry::new(ServerLimits {
            max_total_conns: 1,
            ..Default::default()
        }));
        let client = client_with_proxy("run-tcpmux-early", "bob", "mux", "tcpmux");
        let mut r = route_of(&client, "mux", "a.example.com", &[""]);
        Arc::get_mut(&mut r).unwrap().kind = VhostKind::TcpMux;
        let table = Arc::new(table_with(vec![r]));
        let plugin = gate_plugin(
            &registry,
            r#"{"reject":true,"reject_reason":"blocked before wait","unchange":true}"#,
        )
        .await;

        let (mut visitor, task) = spawn_tcpmux(table, registry.clone(), false).await;
        visitor.write_all(CONNECT_HEAD).await.unwrap();
        let mut buf = [0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(2), visitor.read(&mut buf))
            .await
            .expect("插件拒绝应立即关连接，不能先挂起等工作连接")
            .unwrap();
        assert_eq!(n, 0);

        let _raw = tokio::time::timeout(Duration::from_secs(2), plugin)
            .await
            .expect("NewUserConn 插件未被调用")
            .expect("插件桩任务失败");
        let joined = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("任务应退出")
            .expect("join 不应失败");
        assert!(joined.is_ok(), "插件拒绝应正常返回：{joined:?}");
        assert_eq!(registry.metrics().conns_rejected.get(), 1);
        assert_eq!(registry.conn_limit.available(), 1, "被拒后连接名额必须归还");
    }

    /// 对照：插件放行（`reject:false`）时 `NewUserConn` 被调用一次，tcpmux
    /// 仍正常回 200 并双向转发字节（闸门不能误伤正常 CONNECT）。
    #[tokio::test]
    async fn tcpmux_new_user_conn_allow_still_tunnels() {
        let registry = Arc::new(Registry::unlimited());
        let client = client_with_proxy("run-tcpmux-allow", "bob", "mux", "tcpmux");
        let (up_srv, mut up_cli) = tokio::io::duplex(64 * 1024);
        assert!(client
            .submit_work(crate::pool::WorkItem::new(FrpConn::new(
                Box::pin(up_srv),
                nfrp_common::frp::WireVersion::V1,
            )))
            .is_none());
        let mut r = route_of(&client, "mux", "a.example.com", &[""]);
        Arc::get_mut(&mut r).unwrap().kind = VhostKind::TcpMux;
        let table = Arc::new(table_with(vec![r]));

        let plugin = gate_plugin(
            &registry,
            r#"{"reject":false,"reject_reason":"","unchange":true,"content":null}"#,
        )
        .await;

        let (mut visitor, task) = spawn_tcpmux(table, registry.clone(), false).await;
        visitor.write_all(CONNECT_HEAD).await.unwrap();

        // 服务端放行后应回 200（且只在闸门放行之后）。
        let mut resp = Vec::new();
        let mut tmp = [0u8; 256];
        while !resp.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = tokio::time::timeout(Duration::from_secs(3), visitor.read(&mut tmp))
                .await
                .expect("放行后应收到 200")
                .unwrap();
            assert!(n > 0, "尚未收到完整 200 响应连接就断了");
            resp.extend_from_slice(&tmp[..n]);
        }
        let head = String::from_utf8_lossy(&resp).to_string();
        assert!(
            head.starts_with("HTTP/1.1 200 OK"),
            "放行后应回 200，实际：{head}"
        );

        let raw = tokio::time::timeout(Duration::from_secs(3), plugin)
            .await
            .expect("放行时插件也应收到 NewUserConn")
            .expect("插件桩任务失败");
        let (_, body) = raw.split_once("\r\n\r\n").expect("插件请求缺空行");
        let req: serde_json::Value = serde_json::from_str(body).expect("插件请求体是 JSON");
        assert_eq!(req["op"], OP_NEW_USER_CONN);
        assert_eq!(req["content"]["proxy_name"], "mux");
        assert_eq!(req["content"]["proxy_type"], "tcpmux");

        // 之后就是裸字节隧道：上行应到达工作连接，下行应回到访客。
        visitor.write_all(b"PING-DATA").await.unwrap();
        let mut up_buf = vec![0u8; 8192];
        let mut got_up = Vec::new();
        while !got_up.windows(9).any(|w| w == b"PING-DATA") {
            let n = tokio::time::timeout(Duration::from_secs(3), up_cli.read(&mut up_buf))
                .await
                .expect("上游应收到隧道上行字节")
                .unwrap();
            assert!(n > 0, "上游提前 EOF");
            got_up.extend_from_slice(&up_buf[..n]);
        }
        up_cli.write_all(b"PONG-DATA").await.unwrap();
        let mut got = Vec::new();
        let mut vbuf = vec![0u8; 4096];
        while !got.windows(9).any(|w| w == b"PONG-DATA") {
            let n = tokio::time::timeout(Duration::from_secs(3), visitor.read(&mut vbuf))
                .await
                .expect("访客应收到上游字节")
                .unwrap();
            assert!(n > 0, "访客提前 EOF");
            got.extend_from_slice(&vbuf[..n]);
        }
        drop(visitor);
        drop(up_cli);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    // -----------------------------------------------------------------------
    // Round 29：官方 CONNECT 解析 / 407 / Host 回退 / userinfo / framing /
    // custom404Page / 预读字节 的回归。
    // -----------------------------------------------------------------------

    async fn read_until_head<S>(sock: &mut S) -> Vec<u8>
    where
        S: tokio::io::AsyncRead + Unpin,
    {
        let mut all = Vec::new();
        let mut tmp = [0u8; 512];
        while !all.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = tokio::time::timeout(Duration::from_secs(3), sock.read(&mut tmp))
                .await
                .expect("等待响应头超时")
                .unwrap();
            assert!(
                n > 0,
                "读取响应头时提前 EOF：{:?}",
                String::from_utf8_lossy(&all)
            );
            all.extend_from_slice(&tmp[..n]);
        }
        all
    }

    async fn read_until_contains<S>(sock: &mut S, needle: &[u8]) -> Vec<u8>
    where
        S: tokio::io::AsyncRead + Unpin,
    {
        let mut all = Vec::new();
        let mut tmp = [0u8; 1024];
        while !all.windows(needle.len()).any(|w| w == needle) {
            let n = tokio::time::timeout(Duration::from_secs(3), sock.read(&mut tmp))
                .await
                .expect("等待隧道数据超时")
                .unwrap();
            assert!(
                n > 0,
                "等待 {:?} 时提前 EOF（已有 {:?}）",
                String::from_utf8_lossy(needle),
                String::from_utf8_lossy(&all)
            );
            all.extend_from_slice(&tmp[..n]);
        }
        all
    }

    /// 建一条 tcpmux 路由并在该客户端预放一条空闲工作连接；返回路由和
    /// 上游对端（可用来观察/注入隧道字节）。
    fn queued_route(
        client: &Arc<ClientState>,
        proxy: &str,
        domain: &str,
        route_by: &str,
        http_user: &str,
        http_pwd: &str,
    ) -> (
        Arc<crate::vhost::router::VhostRoute>,
        tokio::io::DuplexStream,
    ) {
        let (up_srv, up_cli) = tokio::io::duplex(64 * 1024);
        assert!(client
            .submit_work(crate::pool::WorkItem::new(FrpConn::new(
                Box::pin(up_srv),
                nfrp_common::frp::WireVersion::V1,
            )))
            .is_none());
        let mut r = route_of(client, proxy, domain, &[""]);
        let m = Arc::get_mut(&mut r).unwrap();
        m.kind = VhostKind::TcpMux;
        m.route_by_http_user = route_by.to_string();
        m.http_user = http_user.to_string();
        m.http_pwd = http_pwd.to_string();
        (r, up_cli)
    }

    /// 缺冒号的 Basic 凭据在 `httpUser="bob"`、`httpPassword=""` 的路由上
    /// 不能通过认证（官方 `ParseBasicAuth` 要求出现 `:`）。
    ///
    /// 同时钉住 407 的线上字节：与官方
    /// `ProxyUnauthorizedResponse`（空 body + `Content-Length: 0`）逐字节一致，
    /// 不再是 NFRP 自造的文本 body。随后 `bob:` 的正向对照必须能建立隧道。
    #[tokio::test]
    async fn tcpmux_缺冒号凭据不绕过空密码认证且_407_字节对齐官方() {
        use base64::{engine::general_purpose::STANDARD, Engine as _};

        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-tcpmux-bobempty");
        let (r, mut up_cli) = queued_route(&client, "mux", "bob.example.com", "", "bob", "");
        let table = Arc::new(table_with(vec![r]));

        // 1) `Basic base64("bob")`（无冒号）：旧实现把它当 bob + 空密码 → 200；
        //    官方以及现在必须 407。
        let cred = STANDARD.encode("bob");
        let req = format!(
            "CONNECT bob.example.com:443 HTTP/1.1\r\nHost: bob.example.com\r\n\
             Proxy-Authorization: Basic {cred}\r\n\r\n"
        );
        let (mut visitor, task) = spawn_tcpmux(table.clone(), registry.clone(), false).await;
        visitor.write_all(req.as_bytes()).await.unwrap();
        let resp = read_until_head(&mut visitor).await;
        assert_eq!(
            resp.as_slice(),
            CONNECT_407,
            "缺冒号凭据必须 407，且 407 字节形状对齐官方"
        );
        let mut tmp = [0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(2), visitor.read(&mut tmp))
            .await
            .expect("407 后应尽快关闭")
            .unwrap();
        assert_eq!(n, 0, "407 后不应再发数据");
        let joined = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("认证失败任务应退出")
            .expect("join 不应失败");
        assert!(joined.is_ok(), "认证失败应正常返回：{joined:?}");
        // 被拒的请求没有消耗工作连接。
        assert!(
            tokio::time::timeout(Duration::from_millis(100), up_cli.read(&mut tmp))
                .await
                .is_err(),
            "认证失败时上游不应收到任何字节"
        );

        // 2) 正向对照：`bob:` 带冒号、密码为空 → 200 并进入隧道。
        let cred = STANDARD.encode("bob:");
        let req = format!(
            "CONNECT bob.example.com:443 HTTP/1.1\r\nHost: bob.example.com\r\n\
             Proxy-Authorization: Basic {cred}\r\n\r\n"
        );
        let (mut visitor, task) = spawn_tcpmux(table, registry.clone(), false).await;
        visitor.write_all(req.as_bytes()).await.unwrap();
        assert_eq!(read_until_head(&mut visitor).await, CONNECT_OK);
        visitor.write_all(b"ACCEPT-MARKER").await.unwrap();
        let got = read_until_contains(&mut up_cli, b"ACCEPT-MARKER").await;
        assert!(got.windows(13).any(|w| w == b"ACCEPT-MARKER"));
        drop(visitor);
        drop(up_cli);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    /// 官方 `req.Host` 优先用 CONNECT 请求行的 authority；origin-form（`/`）
    /// 才回退到 `Host` 头；userinfo 取最后 `@` 之后。
    ///
    /// 旧实现直接拿请求行目标过 `canonical_host`：`CONNECT /` 会 404（官方 200），
    /// `CONNECT open.example.com:443@auth.example.com` 会按最后一个 `:` 切到
    /// `open.example.com`（官方路由 `auth.example.com`，属 authority 混淆）。
    #[tokio::test]
    async fn tcpmux_origin_form与_userinfo_按_go_选路() {
        let registry = Arc::new(Registry::unlimited());
        let open_client = dummy_client("run-tcpmux-origin");
        let (open_route, mut open_cli) =
            queued_route(&open_client, "open", "open.example.com", "", "", "");
        let auth_client = dummy_client("run-tcpmux-userinfo");
        let (auth_route, mut auth_cli) =
            queued_route(&auth_client, "auth", "auth.example.com", "", "", "");
        let table = Arc::new(table_with(vec![open_route, auth_route]));

        // origin-form + Host 头 → 路由到 open。
        let (mut visitor, task) = spawn_tcpmux(table.clone(), registry.clone(), false).await;
        visitor
            .write_all(b"CONNECT / HTTP/1.1\r\nHost: open.example.com:443\r\n\r\n")
            .await
            .unwrap();
        assert_eq!(read_until_head(&mut visitor).await, CONNECT_OK);
        visitor.write_all(b"OPEN-ORIGIN").await.unwrap();
        let got = read_until_contains(&mut open_cli, b"OPEN-ORIGIN").await;
        assert!(got.windows(11).any(|w| w == b"OPEN-ORIGIN"));
        drop(visitor);
        drop(open_cli);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;

        // `open.example.com:443@auth.example.com` → 官方路由 auth。
        let (mut visitor, task) = spawn_tcpmux(table, registry.clone(), false).await;
        visitor
            .write_all(
                b"CONNECT open.example.com:443@auth.example.com HTTP/1.1\r\n\
                  Host: open.example.com\r\n\r\n",
            )
            .await
            .unwrap();
        assert_eq!(read_until_head(&mut visitor).await, CONNECT_OK);
        visitor.write_all(b"AUTH-USERINFO").await.unwrap();
        let got = read_until_contains(&mut auth_cli, b"AUTH-USERINFO").await;
        assert!(
            got.windows(13).any(|w| w == b"AUTH-USERINFO"),
            "userinfo 目标应按最后一个 '@' 路由到 auth.example.com"
        );
        drop(visitor);
        drop(auth_cli);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }

    /// 官方 `ReadRequest` 会静默关闭的畸形请求：重复 Host、缺冒号头、坏 CL、
    /// 非 chunked TE、大小写不符的 method、fragment、非法端口。NFRP 不能再
    /// 回 200 或挂到 30 秒超时。
    #[tokio::test]
    async fn tcpmux_畸形请求静默关闭() {
        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-tcpmux-malformed");
        let mut r = route_of(&client, "mux", "a.example.com", &[""]);
        Arc::get_mut(&mut r).unwrap().kind = VhostKind::TcpMux;
        let table = Arc::new(table_with(vec![r]));
        let cases: &[&[u8]] = &[
            b"CONNECT a.example.com:443 HTTP/1.1\r\nHost: x\r\nHost: y\r\n\r\n",
            b"CONNECT a.example.com:443 HTTP/1.1\r\nHost: a.example.com\r\nBadHeaderNoColon\r\n\r\n",
            b"CONNECT a.example.com:443 HTTP/1.1\r\nHost: a.example.com\r\nContent-Length: abc\r\n\r\n",
            b"CONNECT a.example.com:443 HTTP/1.1\r\nHost: a.example.com\r\nContent-Length: 9223372036854775808\r\n\r\n",
            b"CONNECT a.example.com:443 HTTP/1.1\r\nHost: a.example.com\r\nTransfer-Encoding: identity\r\n\r\n",
            b"CONNECT a.example.com:443 HTTP/1.1\r\nHost: a.example.com\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"connect a.example.com:443 HTTP/1.1\r\nHost: a.example.com\r\n\r\n",
            b"CONNECT a.example.com:443#frag HTTP/1.1\r\nHost: a.example.com\r\n\r\n",
            b"CONNECT a.example.com:abc HTTP/1.1\r\nHost: a.example.com\r\n\r\n",
            b"CONNECT a.example.com:443 HTTP/1.1\r\nHost: a.example.com\r\nX: a\x7fb\r\n\r\n",
        ];
        for raw in cases {
            let (mut visitor, task) = spawn_tcpmux(table.clone(), registry.clone(), false).await;
            visitor.write_all(raw).await.unwrap();
            let mut buf = [0u8; 128];
            let n = tokio::time::timeout(Duration::from_secs(2), visitor.read(&mut buf))
                .await
                .unwrap_or_else(|_| {
                    panic!("畸形请求应立刻关闭：{:?}", String::from_utf8_lossy(raw))
                })
                .unwrap();
            assert_eq!(
                n,
                0,
                "畸形请求不能有 HTTP 应答（收到 {:?}）：{:?}",
                String::from_utf8_lossy(&buf[..n]),
                String::from_utf8_lossy(raw)
            );
            let _ = tokio::time::timeout(Duration::from_secs(2), task)
                .await
                .unwrap_or_else(|_| panic!("处理任务应退出：{:?}", String::from_utf8_lossy(raw)));
        }
    }

    /// `custom404Page` 对官方 tcpmux 的 `vhost.NotFoundResponse()` 生效；
    /// NFRP 原先只把它接给 HTTP vhost。同时验证 404 不混入 HTTP 路径的 Date /
    /// Connection（官方 `Response.Write` 直写没有这两项）。
    #[tokio::test]
    async fn tcpmux_自定义404页面生效且头部对齐官方() {
        let registry = Arc::new(Registry::unlimited());
        let table = Arc::new(VhostTable::default());
        let opts = VhostOpts::new(VhostKind::TcpMux, false)
            .with_not_found_page(Some(Arc::new(b"CUSTOM-404-PAGE".to_vec())));
        let (mut visitor, task) = spawn_tcpmux_with_opts(table, registry, opts).await;
        visitor
            .write_all(
                b"CONNECT unknown.example.com:443 HTTP/1.1\r\nHost: unknown.example.com\r\n\r\n",
            )
            .await
            .unwrap();
        let resp = read_until_contains(&mut visitor, b"CUSTOM-404-PAGE").await;
        let text = String::from_utf8_lossy(&resp);
        assert!(
            resp.starts_with(
                b"HTTP/1.1 404 Not Found\r\nContent-Length: 15\r\nContent-Type: text/html\r\n\
                  Server: frp/0.72.1\r\n\r\n"
            ),
            "{text}"
        );
        assert!(!text.contains("Date:"));
        assert!(!text.contains("Connection:"));
        assert!(resp.windows(15).any(|w| w == b"CUSTOM-404-PAGE"));
        let joined = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("404 后任务应退出")
            .expect("join 不应失败");
        assert!(joined.is_ok(), "{joined:?}");
    }

    /// 裸 LF 行尾 + obs-fold 的 `Proxy-Authorization`（两者官方都接受），同时
    /// 验证同包预读的 `PREFETCH-7` 经新读头器取出后没有丢，且之后双向中继仍通。
    #[tokio::test]
    async fn tcpmux_裸lf与折叠认证并保留预读字节() {
        use base64::{engine::general_purpose::STANDARD, Engine as _};

        let registry = Arc::new(Registry::unlimited());
        let client = dummy_client("run-tcpmux-lf-fold");
        let (r, mut up_cli) = queued_route(&client, "mux", "a.example.com", "", "alice", "secret");
        let table = Arc::new(table_with(vec![r]));
        let (mut visitor, task) = spawn_tcpmux(table, registry, false).await;
        let cred = STANDARD.encode("alice:secret");
        let req = format!(
            "CONNECT a.example.com:443 HTTP/1.1\nHost: a.example.com\n\
             Proxy-Authorization: Basic\n {cred}\n\nPREFETCH-7"
        );
        visitor.write_all(req.as_bytes()).await.unwrap();
        assert_eq!(read_until_head(&mut visitor).await, CONNECT_OK);
        let got_up = read_until_contains(&mut up_cli, b"PREFETCH-7").await;
        assert!(
            got_up.windows(10).any(|w| w == b"PREFETCH-7"),
            "同包预读的隧道首包必须补发上游：{:?}",
            String::from_utf8_lossy(&got_up)
        );
        up_cli.write_all(b"REPLY-9").await.unwrap();
        let got_v = read_until_contains(&mut visitor, b"REPLY-9").await;
        assert!(got_v.windows(7).any(|w| w == b"REPLY-9"));
        drop(visitor);
        drop(up_cli);
        let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
    }
}
