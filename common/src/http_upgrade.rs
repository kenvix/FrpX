//! HTTP/1.1 Upgrade 传输（frp 私有裸流协议）。
//!
//! 这是 `websocket` / `wss` 的「去掉 WebSocket 帧」版本：客户端先通过
//! `HTTP/1.1 GET` + `Connection: Upgrade` 完成升级，服务端回 `101`，之后
//! 连接上跑的就是**原始字节流**（yamux / frp 握手照旧）。
//!
//! 两种伪装方式：
//!
//! * `Upgrade: frp`（默认）：私有令牌，请求里不带 WebSocket 头；
//! * `Upgrade: websocket`（`upgrade = "websocket"` / `"ws"`）：像 WebSocket
//!   一样带 `Sec-WebSocket-Key` / `Sec-WebSocket-Version` / `Origin`，服务端
//!   会回 `Sec-WebSocket-Accept`，但升级后的载荷**不是** WebSocket 帧。
//!
//! 服务端同时接受 `Upgrade: frp` 与 `Upgrade: websocket` / `ws`（大小写
//! 不敏感），所以客户端可以自由选择伪装方式；自定义路径必须两端一致，
//! 判定时要求路径后紧跟请求行空格（`GET {path} `），不会吞掉 `/path/child`
//! 这类普通 HTTP 请求。
//!
//! 与 [`crate::ws`] 的差别：握手完成后没有任何帧层，读到的就是对端写的
//! 原始字节。握手请求/响应之后多读到的字节会通过 [`PrefixedStream`] 原样
//! 交回，不会丢。

use std::{io, time::Duration};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::frp::stream::PrefixedStream;

/// 默认升级路径（`[transport.httpUpgrade] path` 留空时使用）。
pub const FRP_HTTP_UPGRADE_PATH: &str = "/~!frp-upgrade";
/// 默认升级令牌：`Upgrade: frp`。
pub const FRP_HTTP_UPGRADE_TOKEN: &str = "frp";
/// WebSocket 伪装令牌。
pub const FRP_HTTP_UPGRADE_WEBSOCKET: &str = "websocket";
/// WebSocket 伪装的短令牌（服务端接受，配置里也会规范成 `websocket`）。
pub const FRP_HTTP_UPGRADE_WS: &str = "ws";

/// RFC 6455 规定的握手 GUID（仅用于 `Sec-WebSocket-Accept`，升级后不发帧）。
const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// 握手请求/响应头上限。
const MAX_HANDSHAKE: usize = 16 * 1024;

/// `[transport.httpUpgrade]` 配置（客户端与服务端共用）。
///
/// * `host`：自定义 `Host` 头（也用于 WebSocket 伪装时的默认 `Origin`）；
/// * `path`：升级路径，默认 [`FRP_HTTP_UPGRADE_PATH`]；必须与服务端一致；
/// * `upgrade`：`frp`（默认）、`websocket` 或 `ws`。服务端始终同时接受
///   `frp` 与 `websocket` / `ws`，这一项主要决定客户端发哪个令牌，并在
///   客户端/服务端路径相同时作为选择偏好。
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HttpUpgradeConfig {
    /// 自定义 Host 头。前置代理按 Host 分流时使用。
    pub host: String,
    /// 自定义升级路径（留空回落默认 `/~!frp-upgrade`）。
    pub path: String,
    /// 客户端发送的 Upgrade 令牌：`frp`（默认）或 `websocket` / `ws`。
    pub upgrade: String,
}

impl Default for HttpUpgradeConfig {
    fn default() -> Self {
        Self {
            host: String::new(),
            path: FRP_HTTP_UPGRADE_PATH.to_string(),
            upgrade: FRP_HTTP_UPGRADE_TOKEN.to_string(),
        }
    }
}

/// 升级请求使用的令牌类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpgradeKind {
    /// `Upgrade: frp`。
    Frp,
    /// `Upgrade: websocket`（或 `ws`）。
    WebSocket,
}

impl UpgradeKind {
    /// 线上发送/回显用的规范令牌。
    pub const fn as_token(self) -> &'static str {
        match self {
            Self::Frp => FRP_HTTP_UPGRADE_TOKEN,
            Self::WebSocket => FRP_HTTP_UPGRADE_WEBSOCKET,
        }
    }

    /// 解析一个 Upgrade 令牌（大小写不敏感；`ws` 归一成 `websocket`）。
    pub fn from_token(token: &str) -> Option<Self> {
        let token = token.trim();
        if token.eq_ignore_ascii_case(FRP_HTTP_UPGRADE_TOKEN) {
            Some(Self::Frp)
        } else if token.eq_ignore_ascii_case(FRP_HTTP_UPGRADE_WEBSOCKET)
            || token.eq_ignore_ascii_case(FRP_HTTP_UPGRADE_WS)
        {
            Some(Self::WebSocket)
        } else {
            None
        }
    }
}

impl HttpUpgradeConfig {
    /// 实际使用的路径（空白回落默认）。
    pub fn effective_path(&self) -> &str {
        if self.path.trim().is_empty() {
            FRP_HTTP_UPGRADE_PATH
        } else {
            self.path.as_str()
        }
    }

    /// 解析后的升级令牌；空串按默认 `frp`，非法值返回 `None`。
    pub fn upgrade_kind(&self) -> Option<UpgradeKind> {
        let raw = self.upgrade.trim();
        if raw.is_empty() {
            Some(UpgradeKind::Frp)
        } else {
            UpgradeKind::from_token(raw)
        }
    }

    /// 实际使用的升级令牌（非法配置在运行时兜底成 `frp`，解析期会先校验）。
    pub fn effective_upgrade(&self) -> &'static str {
        self.upgrade_kind().unwrap_or(UpgradeKind::Frp).as_token()
    }

    /// 服务端嗅探/客户端拼请求行用的前缀：`GET ` + [`Self::effective_path`]。
    pub fn request_prefix(&self) -> Vec<u8> {
        let path = self.effective_path();
        let mut prefix = Vec::with_capacity(4 + path.len());
        prefix.extend_from_slice(b"GET ");
        prefix.extend_from_slice(path.as_bytes());
        prefix
    }

    /// 按已读字节判定是否命中本配置的升级请求行。
    ///
    /// 与 [`crate::ws::WebSocketConfig::classify_request_line`] 同口径：
    /// `GET {path}` 后必须紧跟请求行空格才算命中；现有字节仍是前缀时返回
    /// [`RequestLineMatch::NeedMore`]。
    pub fn classify_request_line(&self, head: &[u8]) -> RequestLineMatch {
        let prefix = self.request_prefix();
        let n = head.len().min(prefix.len());
        if head[..n] != prefix[..n] {
            return RequestLineMatch::NotHttpUpgrade;
        }
        if head.len() <= prefix.len() {
            return RequestLineMatch::NeedMore;
        }
        if head[prefix.len()] == b' ' {
            RequestLineMatch::HttpUpgrade
        } else {
            RequestLineMatch::NotHttpUpgrade
        }
    }

    /// 校验配置（路径 / 令牌 / Host 头是否可安全写进 HTTP 请求）。
    ///
    /// 错误文案以 `invalid transport.httpUpgrade...` 开头，方便 `--check`
    /// 与配置解析直接报给用户。
    pub fn validate(&self) -> crate::error::Result<()> {
        let path = self.effective_path();
        if !path.starts_with('/') {
            return Err(crate::error::Error::Protocol(format!(
                "invalid transport.httpUpgrade.path: must start with '/', got {path:?}"
            )));
        }
        if path
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || b == 0x7f)
        {
            return Err(crate::error::Error::Protocol(format!(
                "invalid transport.httpUpgrade.path: must not contain whitespace or control characters, got {path:?}"
            )));
        }
        if self.upgrade_kind().is_none() {
            return Err(crate::error::Error::Protocol(format!(
                "invalid transport.httpUpgrade.upgrade, optional values are [frp websocket ws], got {:?}",
                self.upgrade
            )));
        }
        if self
            .host
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || b == 0x7f)
        {
            return Err(crate::error::Error::Protocol(format!(
                "invalid transport.httpUpgrade.host: must not contain whitespace or control characters, got {:?}",
                self.host
            )));
        }
        Ok(())
    }
}

/// [`HttpUpgradeConfig::classify_request_line`] 的三态结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestLineMatch {
    /// 已是完整的 `GET {effective_path} `，是本配置的升级请求。
    HttpUpgrade,
    /// 已确定不是本配置的升级请求行。
    NotHttpUpgrade,
    /// 现有字节仍是 `GET {effective_path}` 的前缀，需要更多字节。
    NeedMore,
}

/// 握手失败原因。
#[derive(Debug)]
pub enum HttpUpgradeError {
    /// 对端发的不是合法的 HTTP Upgrade 握手。
    Handshake(String),
    /// 底层 IO 错误。
    Io(io::Error),
}

impl std::fmt::Display for HttpUpgradeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Handshake(m) => write!(f, "HTTP Upgrade 握手失败：{m}"),
            Self::Io(e) => write!(f, "HTTP Upgrade IO 错误：{e}"),
        }
    }
}

impl std::error::Error for HttpUpgradeError {}

impl From<io::Error> for HttpUpgradeError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

/// HTTP Upgrade 握手结果。
pub type HttpUpgradeResult<T> = Result<T, HttpUpgradeError>;

// ---------------------------------------------------------------------------
// 握手
// ---------------------------------------------------------------------------

/// 服务端：在默认配置（默认路径、接受任意合法令牌）上完成 HTTP Upgrade。
pub async fn accept<S>(stream: S) -> HttpUpgradeResult<PrefixedStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    accept_with_config(stream, &HttpUpgradeConfig::default()).await
}

/// 服务端：按给定路径配置完成 HTTP Upgrade。
///
/// 返回升级后的**原始字节流**；请求头之后已经到达的字节会通过
/// [`PrefixedStream`] 原样保留。
pub async fn accept_with_config<S>(
    stream: S,
    cfg: &HttpUpgradeConfig,
) -> HttpUpgradeResult<PrefixedStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    accept_with_write_timeout(stream, cfg, crate::frp::conn::CONN_WRITE_TIMEOUT).await
}

/// [`accept_with_config`] 的可注入写超时版本（测试用短超时）。
pub async fn accept_with_write_timeout<S>(
    stream: S,
    cfg: &HttpUpgradeConfig,
    write_timeout: Duration,
) -> HttpUpgradeResult<PrefixedStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut stream = stream;
    let (buf, head_end) = read_head(&mut stream, "请求头").await?;
    let head_text = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let Some((method, target)) = split_request_line(&buf[..head_end]) else {
        respond_error(&mut stream, 400, "Bad Request", write_timeout).await?;
        return Err(HttpUpgradeError::Handshake("请求行不完整".into()));
    };
    if method != b"GET" {
        respond_error(&mut stream, 405, "Method Not Allowed", write_timeout).await?;
        return Err(HttpUpgradeError::Handshake(format!(
            "期望 GET，实际 {}",
            String::from_utf8_lossy(method)
        )));
    }
    if target != cfg.effective_path().as_bytes() {
        respond_error(&mut stream, 404, "Not Found", write_timeout).await?;
        return Err(HttpUpgradeError::Handshake(format!(
            "升级路径不匹配：期望 {:?}，实际 {:?}",
            cfg.effective_path(),
            String::from_utf8_lossy(target)
        )));
    }
    if !connection_has_upgrade(&head_text) {
        respond_error(&mut stream, 400, "Bad Request", write_timeout).await?;
        return Err(HttpUpgradeError::Handshake(
            "缺少 `Connection: Upgrade`".into(),
        ));
    }
    let Some(kind) = upgrade_kind_from_head(&head_text) else {
        respond_error(&mut stream, 400, "Bad Request", write_timeout).await?;
        let saw = header_values(&head_text, "upgrade")
            .join(", ")
            .trim()
            .to_string();
        return Err(HttpUpgradeError::Handshake(if saw.is_empty() {
            "缺少 `Upgrade` 头".into()
        } else {
            format!("不支持的 Upgrade 令牌 {saw:?}（只接受 frp / websocket / ws）")
        }));
    };

    let mut accept = None;
    if kind == UpgradeKind::WebSocket {
        let versions: Vec<&str> = header_values(&head_text, "sec-websocket-version")
            .into_iter()
            .flat_map(|v| v.split(','))
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .collect();
        if !versions.is_empty() && !versions.iter().any(|v| *v == "13") {
            respond_error(&mut stream, 426, "Upgrade Required", write_timeout).await?;
            return Err(HttpUpgradeError::Handshake(format!(
                "不支持的 Sec-WebSocket-Version：{}",
                versions.join(", ")
            )));
        }
        if let Some(key) = header_values(&head_text, "sec-websocket-key")
            .into_iter()
            .map(str::trim)
            .find(|k| !k.is_empty())
        {
            accept = Some(accept_key(key));
        }
    }

    let mut resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: {}\r\n\
         Connection: Upgrade\r\n",
        kind.as_token()
    );
    if let Some(accept) = accept {
        resp.push_str(&format!("Sec-WebSocket-Accept: {accept}\r\n"));
    }
    resp.push_str("\r\n");
    write_handshake(&mut stream, resp.as_bytes(), write_timeout).await?;

    Ok(PrefixedStream::new(buf[head_end..].to_vec(), stream))
}

/// 客户端：对一条已建立（并按需完成 TLS）的连接发 HTTP Upgrade 请求。
///
/// `host` 同时是 `Host` 头与 WebSocket 伪装时默认 `Origin` 的 authority；
/// `extra` 里的头会原样附在请求里（例如 `Authorization`）。若 `extra` 已带
/// `Origin`（头名大小写不敏感），不再补默认值。
pub async fn connect<S>(
    stream: S,
    host: &str,
    cfg: &HttpUpgradeConfig,
    extra: &[(&str, &str)],
) -> HttpUpgradeResult<PrefixedStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    cfg.validate()
        .map_err(|e| HttpUpgradeError::Handshake(e.to_string()))?;
    let mut stream = stream;
    let kind = cfg.upgrade_kind().unwrap_or(UpgradeKind::Frp);
    let path = cfg.effective_path();
    let host = host.trim();
    let key = if kind == UpgradeKind::WebSocket {
        Some(random_key())
    } else {
        None
    };
    let caller_origin = extra
        .iter()
        .any(|(k, _)| k.trim().eq_ignore_ascii_case("origin"));

    let mut req = format!(
        "GET {path} HTTP/1.1\r\n\
         Host: {host}\r\n\
         Connection: Upgrade\r\n\
         Upgrade: {}\r\n",
        kind.as_token()
    );
    if let Some(key) = &key {
        req.push_str(&format!("Sec-WebSocket-Key: {key}\r\n"));
        req.push_str("Sec-WebSocket-Version: 13\r\n");
        if !caller_origin {
            req.push_str(&format!("Origin: http://{}\r\n", host.to_ascii_lowercase()));
        }
    }
    for (k, v) in extra {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let (buf, head_end) = read_head(&mut stream, "响应头").await?;
    let head_text = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let code = parse_status_code(&buf[..head_end]).unwrap_or(0);
    if code != 101 {
        return Err(HttpUpgradeError::Handshake(format!(
            "服务端返回 {code}（期望 101）：{}",
            head_text.lines().next().unwrap_or("")
        )));
    }
    if header_values(&head_text, "upgrade").is_empty() {
        // 个别中间代理会吞掉 101 的 Upgrade 头；101 已足够明确，按宽容处理。
    } else if upgrade_kind_from_head(&head_text).is_none() {
        return Err(HttpUpgradeError::Handshake(format!(
            "服务端返回了不支持的 Upgrade 令牌：{}",
            header_values(&head_text, "upgrade").join(", ")
        )));
    }
    if let (Some(key), Some(got)) = (
        key.as_deref(),
        header_values(&head_text, "sec-websocket-accept")
            .into_iter()
            .map(str::trim)
            .find(|v| !v.is_empty()),
    ) {
        let want = accept_key(key);
        if !got.eq_ignore_ascii_case(&want) {
            return Err(HttpUpgradeError::Handshake(
                "Sec-WebSocket-Accept 校验失败（对端可能不是 HTTP Upgrade 服务）".into(),
            ));
        }
    }

    Ok(PrefixedStream::new(buf[head_end..].to_vec(), stream))
}

/// 服务端拒绝握手时回一个正经的 HTTP 错误。
async fn respond_error<S: AsyncWrite + Unpin>(
    stream: &mut S,
    code: u16,
    reason: &str,
    write_timeout: Duration,
) -> io::Result<()> {
    let body = format!("{code} {reason}\n");
    let resp = format!(
        "HTTP/1.1 {code} {reason}\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    );
    write_handshake(stream, resp.as_bytes(), write_timeout).await
}

/// 带总写时限的握手写入：先 `write_all` 再 `flush`。
async fn write_handshake<S: AsyncWrite + Unpin>(
    stream: &mut S,
    bytes: &[u8],
    timeout: Duration,
) -> io::Result<()> {
    let write = async {
        stream.write_all(bytes).await?;
        stream.flush().await
    };
    tokio::time::timeout(timeout, write)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "HTTP Upgrade 握手写超时"))?
}

/// 读完整握手头；返回 `(已经读到的全部字节, 头部结束偏移)`。
async fn read_head<S>(stream: &mut S, what: &str) -> HttpUpgradeResult<(Vec<u8>, usize)>
where
    S: AsyncRead + Unpin,
{
    let mut buf: Vec<u8> = Vec::with_capacity(1024);
    loop {
        if let Some(end) = find_head_end(&buf) {
            return Ok((buf, end));
        }
        if buf.len() >= MAX_HANDSHAKE {
            return Err(HttpUpgradeError::Handshake(format!(
                "{what}超过 {MAX_HANDSHAKE} 字节"
            )));
        }
        let mut chunk = [0u8; 1024];
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(HttpUpgradeError::Handshake(format!(
                "对端在{what}发完前断开"
            )));
        }
        let room = MAX_HANDSHAKE - buf.len();
        buf.extend_from_slice(&chunk[..n.min(room)]);
    }
}

fn accept_key(client_key: &str) -> String {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use sha1::{Digest, Sha1};
    let mut h = Sha1::new();
    h.update(client_key.trim().as_bytes());
    h.update(WS_GUID.as_bytes());
    STANDARD.encode(h.finalize())
}

fn random_key() -> String {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use rand::RngCore;
    let mut raw = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut raw);
    STANDARD.encode(raw)
}

fn find_head_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

/// 取请求行里的 `(method, target)`（原始字节，不做 URL 解码）。
fn split_request_line(head: &[u8]) -> Option<(&[u8], &[u8])> {
    let line_end = head.windows(2).position(|w| w == b"\r\n")?;
    let mut parts = head[..line_end]
        .split(|b| *b == b' ')
        .filter(|part| !part.is_empty());
    let method = parts.next()?;
    let target = parts.next()?;
    Some((method, target))
}

fn parse_status_code(head: &[u8]) -> Option<u16> {
    let line_end = head.windows(2).position(|w| w == b"\r\n")?;
    let mut parts = head[..line_end]
        .split(|b| *b == b' ')
        .filter(|part| !part.is_empty());
    let _version = parts.next()?;
    let code = parts.next()?;
    std::str::from_utf8(code).ok()?.parse().ok()
}

fn header_values<'a>(head: &'a str, name: &str) -> Vec<&'a str> {
    head.split("\r\n")
        .skip(1)
        .filter_map(|line| {
            let (k, v) = line.split_once(':')?;
            k.trim().eq_ignore_ascii_case(name).then(|| v.trim())
        })
        .collect()
}

fn connection_has_upgrade(head: &str) -> bool {
    header_values(head, "connection").into_iter().any(|value| {
        value
            .split(',')
            .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
    })
}

/// 从完整请求/响应头里解析 Upgrade 令牌（大小写不敏感，支持逗号分隔列表）。
pub fn upgrade_kind_from_head(head: &str) -> Option<UpgradeKind> {
    for value in header_values(head, "upgrade") {
        for raw in value.split(',') {
            // RFC 7230 的 protocol 允许 `name/version`；取 `/` 前的主体比较。
            let token = raw.trim().split('/').next().unwrap_or("").trim();
            if let Some(kind) = UpgradeKind::from_token(token) {
                return Some(kind);
            }
        }
    }
    None
}

/// 从已读的字节里解析 Upgrade 令牌（响应头没读完时返回 `None`）。
pub fn upgrade_kind_from_head_bytes(head: &[u8]) -> Option<UpgradeKind> {
    upgrade_kind_from_head(&String::from_utf8_lossy(head))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

    const WS_REQUEST_KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
    const WS_ACCEPT: &str = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";

    fn test_cfg(path: &str, upgrade: &str) -> HttpUpgradeConfig {
        HttpUpgradeConfig {
            host: String::new(),
            path: path.to_string(),
            upgrade: upgrade.to_string(),
        }
    }

    #[test]
    fn defaults_and_request_prefix() {
        let cfg = HttpUpgradeConfig::default();
        assert_eq!(cfg.path, "/~!frp-upgrade");
        assert_eq!(cfg.upgrade, "frp");
        assert_eq!(cfg.effective_path(), FRP_HTTP_UPGRADE_PATH);
        assert_eq!(cfg.effective_upgrade(), "frp");
        assert_eq!(cfg.request_prefix(), b"GET /~!frp-upgrade");
        assert_eq!(cfg.upgrade_kind(), Some(UpgradeKind::Frp));
        assert!(cfg.validate().is_ok());

        let ws = test_cfg("/custom", "WebSocket");
        assert_eq!(ws.effective_upgrade(), "websocket");
        assert_eq!(ws.upgrade_kind(), Some(UpgradeKind::WebSocket));
        assert_eq!(ws.request_prefix(), b"GET /custom");
        assert!(ws.validate().is_ok());

        let alias = test_cfg("", "ws");
        assert_eq!(alias.effective_path(), FRP_HTTP_UPGRADE_PATH);
        assert_eq!(alias.effective_upgrade(), "websocket");
    }

    #[test]
    fn validation_rejects_bad_path_and_token() {
        for path in [
            "no-slash",
            "/has space",
            "/has\ttab",
            "/has\r\nnewline",
            "/trail\n",
        ] {
            let err = test_cfg(path, "frp")
                .validate()
                .expect_err(&format!("path {path:?} 应被拒"));
            assert!(
                err.to_string().contains("transport.httpUpgrade.path"),
                "path {path:?}: {err}"
            );
        }
        for upgrade in ["h2c", "frp, websocket", "websocket2"] {
            let err = test_cfg("/ok", upgrade)
                .validate()
                .expect_err(&format!("upgrade {upgrade:?} 应被拒"));
            assert!(
                err.to_string().contains("transport.httpUpgrade.upgrade"),
                "upgrade {upgrade:?}: {err}"
            );
        }
        for host in ["bad host", "bad\r\nInjected: 1", "bad\thost"] {
            let mut cfg = test_cfg("/ok", "frp");
            cfg.host = host.to_string();
            let err = cfg.validate().expect_err(&format!("host {host:?} 应被拒"));
            assert!(
                err.to_string().contains("transport.httpUpgrade.host"),
                "host {host:?}: {err}"
            );
        }
    }

    #[test]
    fn request_line_classifier_requires_exact_path_and_delimiter() {
        use RequestLineMatch::{HttpUpgrade, NeedMore, NotHttpUpgrade};

        let default = HttpUpgradeConfig::default();
        assert_eq!(
            default.classify_request_line(b"GET /~!frp-upgrade "),
            HttpUpgrade
        );
        assert_eq!(
            default.classify_request_line(b"GET /~!frp-upgrade HTTP/1.1"),
            HttpUpgrade
        );
        assert_eq!(
            default.classify_request_line(b"GET /~!frp-upgradeX HTTP/1.1"),
            NotHttpUpgrade,
            "默认路径后紧跟非空格字符不能当升级"
        );
        assert_eq!(
            default.classify_request_line(b"GET /~!frp "),
            NotHttpUpgrade,
            "HTTP Upgrade 默认路径不能吞掉旧的 WebSocket 默认路径"
        );
        assert_eq!(default.classify_request_line(b"GET /~!frp-up"), NeedMore);

        let short = test_cfg("/w", "frp");
        assert_eq!(short.classify_request_line(b"GET /w "), HttpUpgrade);
        assert_eq!(short.classify_request_line(b"GET /w/child"), NotHttpUpgrade);
        assert_eq!(short.classify_request_line(b"GET /w?x"), NotHttpUpgrade);
        assert_eq!(short.classify_request_line(b"GET /w"), NeedMore);
        assert_eq!(short.classify_request_line(b"GET /x"), NotHttpUpgrade);
    }

    #[tokio::test]
    async fn frp_mode_roundtrip_has_no_websocket_framing() {
        let (a, b) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let mut s = accept(b).await.expect("服务端升级");
            let mut buf = vec![0u8; 64];
            let n = s.read(&mut buf).await.unwrap();
            buf.truncate(n);
            s.write_all(&buf).await.unwrap();
            s.flush().await.unwrap();
            buf
        });
        let mut c = connect(a, "example.com", &HttpUpgradeConfig::default(), &[])
            .await
            .expect("客户端升级");
        // 载荷故意用非法 WebSocket 帧的字节：升级后必须是裸流。
        let payload = [0x00, 0xff, 0xfe, b'a', b'b', b'c'];
        c.write_all(&payload).await.unwrap();
        c.flush().await.unwrap();
        let mut back = [0u8; 64];
        let n = c.read(&mut back).await.unwrap();
        assert_eq!(&back[..n], payload);
        assert_eq!(server.await.unwrap(), payload);
    }

    #[tokio::test]
    async fn websocket_masquerade_roundtrip_and_accept_key() {
        let (mut raw, b) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let s = accept(b).await.expect("服务端升级");
            s
        });
        raw.write_all(
            format!(
                "GET /~!frp-upgrade HTTP/1.1\r\n\
                 Host: example.com\r\n\
                 Connection: keep-alive, Upgrade\r\n\
                 Upgrade: WebSocket\r\n\
                 Sec-WebSocket-Key: {WS_REQUEST_KEY}\r\n\
                 Sec-WebSocket-Version: 13\r\n\r\n"
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        raw.flush().await.unwrap();
        let mut resp = vec![0u8; 4096];
        let n = raw.read(&mut resp).await.unwrap();
        let resp = String::from_utf8_lossy(&resp[..n]).to_string();
        assert!(
            resp.starts_with("HTTP/1.1 101 Switching Protocols\r\n"),
            "{resp}"
        );
        assert!(resp.contains("\r\nUpgrade: websocket\r\n"), "{resp}");
        assert!(resp.contains("\r\nConnection: Upgrade\r\n"), "{resp}");
        assert!(
            resp.contains(&format!("\r\nSec-WebSocket-Accept: {WS_ACCEPT}\r\n")),
            "{resp}"
        );
        let mut s = server.await.unwrap();
        // 不是 WebSocket 帧：服务端必须把后续裸字节原样交出。
        raw.write_all(&[0xde, 0xad, 0xbe, 0xef]).await.unwrap();
        let mut payload = [0u8; 4];
        s.read_exact(&mut payload).await.unwrap();
        assert_eq!(payload, [0xde, 0xad, 0xbe, 0xef]);
    }

    #[tokio::test]
    async fn early_bytes_are_preserved_on_both_sides() {
        // 服务端：请求头之后紧跟的字节必须在升级后的流里先读出来。
        let (mut raw, b) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let mut s = accept(b).await.expect("服务端升级");
            let mut buf = [0u8; 5];
            s.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"early");
            s.write_all(b"late").await.unwrap();
            s.flush().await.unwrap();
        });
        raw.write_all(
            b"GET /~!frp-upgrade HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: frp\r\n\r\nearly",
        )
        .await
        .unwrap();
        raw.flush().await.unwrap();
        let mut buf = Vec::new();
        let end = loop {
            if let Some(end) = find_head_end(&buf) {
                break end;
            }
            let mut chunk = [0u8; 128];
            let n = raw.read(&mut chunk).await.unwrap();
            assert!(n > 0, "服务端在 101 响应头发完前断开");
            buf.extend_from_slice(&chunk[..n]);
        };
        assert!(
            String::from_utf8_lossy(&buf[..end]).starts_with("HTTP/1.1 101 "),
            "{}",
            String::from_utf8_lossy(&buf[..end])
        );
        while buf.len() < end + 4 {
            let mut chunk = [0u8; 16];
            let n = raw.read(&mut chunk).await.unwrap();
            assert!(n > 0, "服务端在写出 101 后的字节前断开");
            buf.extend_from_slice(&chunk[..n]);
        }
        assert_eq!(&buf[end..end + 4], b"late");
        server.await.unwrap();

        // 客户端：101 响应头之后紧跟的字节必须原样保留。
        let (c, mut fake_server) = tokio::io::duplex(64 * 1024);
        let fake = tokio::spawn(async move {
            let mut req = Vec::new();
            let mut chunk = [0u8; 512];
            while find_head_end(&req).is_none() {
                let n = fake_server.read(&mut chunk).await.unwrap();
                req.extend_from_slice(&chunk[..n]);
            }
            let text = String::from_utf8_lossy(&req).to_string();
            assert!(
                text.starts_with("GET /~!frp-upgrade HTTP/1.1\r\n"),
                "{text}"
            );
            assert!(text.contains("\r\nUpgrade: frp\r\n"), "{text}");
            assert!(!text.to_ascii_lowercase().contains("sec-websocket-key"));
            fake_server
                .write_all(
                    b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: frp\r\nConnection: Upgrade\r\n\r\nserver-early",
                )
                .await
                .unwrap();
            let mut tail = [0u8; 5];
            fake_server.read_exact(&mut tail).await.unwrap();
            assert_eq!(&tail, b"hello");
        });
        let mut c = connect(c, "example.com", &HttpUpgradeConfig::default(), &[])
            .await
            .expect("客户端升级");
        let mut early = [0u8; 12];
        c.read_exact(&mut early).await.unwrap();
        assert_eq!(&early, b"server-early");
        c.write_all(b"hello").await.unwrap();
        c.flush().await.unwrap();
        fake.await.unwrap();
    }

    #[tokio::test]
    async fn websocket_client_connect_sends_masquerade_headers() {
        let (c, mut fake_server) = tokio::io::duplex(64 * 1024);
        let fake = tokio::spawn(async move {
            let mut req = Vec::new();
            let mut chunk = [0u8; 512];
            while find_head_end(&req).is_none() {
                let n = fake_server.read(&mut chunk).await.unwrap();
                assert!(n > 0);
                req.extend_from_slice(&chunk[..n]);
            }
            let text = String::from_utf8_lossy(&req).to_string();
            assert!(
                text.starts_with("GET /custom/upgrade HTTP/1.1\r\n"),
                "{text}"
            );
            assert!(text.contains("\r\nHost: edge.example.com\r\n"), "{text}");
            assert!(text.contains("\r\nUpgrade: websocket\r\n"), "{text}");
            assert!(text.contains("\r\nConnection: Upgrade\r\n"), "{text}");
            assert!(
                text.to_ascii_lowercase()
                    .contains("\r\nsec-websocket-version: 13\r\n"),
                "{text}"
            );
            let key = text
                .split("\r\n")
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.trim()
                        .eq_ignore_ascii_case("sec-websocket-key")
                        .then(|| v.trim().to_string())
                })
                .expect("缺少 Sec-WebSocket-Key");
            assert_eq!(key.len(), 24, "16 字节随机 key 的 base64 长度应为 24");
            assert!(
                text.contains("\r\nOrigin: http://edge.example.com\r\n"),
                "{text}"
            );
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\n\
                 Upgrade: websocket\r\n\
                 Connection: Upgrade\r\n\
                 Sec-WebSocket-Accept: {}\r\n\r\n",
                accept_key(&key)
            );
            fake_server.write_all(resp.as_bytes()).await.unwrap();
            fake_server.write_all(&[0x01, 0x02, 0x03]).await.unwrap();
            let mut tail = [0u8; 3];
            fake_server.read_exact(&mut tail).await.unwrap();
            assert_eq!(&tail, &[0x04, 0x05, 0x06]);
        });
        let cfg = HttpUpgradeConfig {
            host: "edge.example.com".into(),
            path: "/custom/upgrade".into(),
            upgrade: "websocket".into(),
        };
        let mut c = connect(c, "edge.example.com", &cfg, &[])
            .await
            .expect("客户端升级");
        let mut early = [0u8; 3];
        c.read_exact(&mut early).await.unwrap();
        assert_eq!(early, [1, 2, 3]);
        c.write_all(&[4, 5, 6]).await.unwrap();
        c.flush().await.unwrap();
        fake.await.unwrap();
    }

    #[tokio::test]
    async fn wrong_path_and_wrong_token_are_rejected() {
        // 路径不匹配：服务端回 404 并报错。
        let (mut raw, b) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move { accept(b).await });
        raw.write_all(
            b"GET /wrong HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: frp\r\n\r\n",
        )
        .await
        .unwrap();
        let mut resp = vec![0u8; 512];
        let n = raw.read(&mut resp).await.unwrap();
        let text = String::from_utf8_lossy(&resp[..n]).to_string();
        assert!(text.starts_with("HTTP/1.1 404 Not Found\r\n"), "{text}");
        let err = server.await.unwrap().err().expect("错误路径必须被拒");
        assert!(err.to_string().contains("路径不匹配"), "{err}");

        // Upgrade 令牌不匹配：服务端回 400 并报错。
        let (mut raw, b) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move { accept(b).await });
        raw.write_all(
            b"GET /~!frp-upgrade HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n",
        )
        .await
        .unwrap();
        let mut resp = vec![0u8; 512];
        let n = raw.read(&mut resp).await.unwrap();
        let text = String::from_utf8_lossy(&resp[..n]).to_string();
        assert!(text.starts_with("HTTP/1.1 400 Bad Request\r\n"), "{text}");
        let err = server.await.unwrap().err().expect("错误令牌必须被拒");
        assert!(err.to_string().contains("Upgrade"), "{err}");

        // 缺 Connection: Upgrade 同样拒绝。
        let (mut raw, b) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move { accept(b).await });
        raw.write_all(b"GET /~!frp-upgrade HTTP/1.1\r\nHost: x\r\nUpgrade: frp\r\n\r\n")
            .await
            .unwrap();
        let mut resp = vec![0u8; 512];
        let n = raw.read(&mut resp).await.unwrap();
        let text = String::from_utf8_lossy(&resp[..n]).to_string();
        assert!(text.starts_with("HTTP/1.1 400 Bad Request\r\n"), "{text}");
        assert!(server.await.unwrap().is_err());
    }

    #[tokio::test]
    async fn server_accepts_case_variants_and_ws_alias() {
        for token in ["FRP", "frp", "WebSocket", "WEBSOCKET", "ws", "Ws"] {
            let (mut raw, b) = tokio::io::duplex(64 * 1024);
            let server = tokio::spawn(async move { accept(b).await });
            raw.write_all(
                format!(
                    "GET /~!frp-upgrade HTTP/1.1\r\nHost: x\r\nConnection: keep-alive, UPGRADE\r\nUpgrade: {token}\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            let mut resp = vec![0u8; 512];
            let n = raw.read(&mut resp).await.unwrap();
            let text = String::from_utf8_lossy(&resp[..n]).to_string();
            assert!(text.starts_with("HTTP/1.1 101 "), "token {token:?}: {text}");
            assert!(server.await.unwrap().is_ok(), "token {token:?} 应被接受");
        }
    }

    #[tokio::test]
    async fn client_rejects_non_101_and_bad_accept() {
        // 200 响应：客户端报错。
        let (c, mut fake) = tokio::io::duplex(64 * 1024);
        let fake_task = tokio::spawn(async move {
            let mut req = [0u8; 512];
            let _ = fake.read(&mut req).await.unwrap();
            fake.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
        });
        let err = connect(c, "example.com", &HttpUpgradeConfig::default(), &[])
            .await
            .err()
            .expect("200 必须被拒");
        assert!(err.to_string().contains("200"), "{err}");
        fake_task.await.unwrap();

        // WebSocket 伪装的 Sec-WebSocket-Accept 不对：客户端必须报错。
        let (c, mut fake) = tokio::io::duplex(64 * 1024);
        let fake_task = tokio::spawn(async move {
            let mut req = [0u8; 1024];
            let _ = fake.read(&mut req).await.unwrap();
            fake.write_all(
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: wrong\r\n\r\n",
            )
            .await
            .unwrap();
        });
        let cfg = test_cfg("/~!frp-upgrade", "websocket");
        let err = connect(c, "example.com", &cfg, &[])
            .await
            .err()
            .expect("Accept 不匹配必须被拒");
        assert!(err.to_string().contains("Sec-WebSocket-Accept"), "{err}");
        fake_task.await.unwrap();
    }

    #[tokio::test]
    async fn wrong_version_is_rejected_with_426() {
        let (mut raw, b): (DuplexStream, DuplexStream) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move { accept(b).await });
        raw.write_all(
            b"GET /~!frp-upgrade HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 8\r\n\r\n",
        )
        .await
        .unwrap();
        let mut resp = vec![0u8; 512];
        let n = raw.read(&mut resp).await.unwrap();
        let text = String::from_utf8_lossy(&resp[..n]).to_string();
        assert!(
            text.starts_with("HTTP/1.1 426 Upgrade Required\r\n"),
            "{text}"
        );
        assert!(server.await.unwrap().is_err());
    }
}
