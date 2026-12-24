//! frp 的 WebSocket 传输，在 TCP 或 TLS 连接上完成协议升级。
//!
//! 默认升级路径为 [`FRP_WS_PATH`]。发送端使用二进制帧，接收端按字节流
//! 交付二进制帧、文本帧和后续分片。控制帧在内部处理。
//!
//! 客户端发送的帧带掩码，服务端发送的帧不带掩码。分段读取同一帧时，
//! 接收端根据已读字节数继续使用该帧的四字节掩码。

use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

/// frp 的 WebSocket 固定路径（官方 `pkg/util/net/websocket.go`）。
pub const FRP_WS_PATH: &str = "/~!frp";

/// WebSocket 传输配置（`[transport.websocket]`，客户端与服务端共用）。
///
/// 为什么需要它：某些企业防火墙**只放行 HTTP(S)**，裸 TCP 一律丢包。
/// 把 frp 的字节流塞进 WebSocket 帧之后，中间设备看到的就只是一个
/// `Upgrade: websocket` 的普通 HTTP 请求。
///
/// 与官方 frp 的对应关系：官方把这两个字段放在 `transport.websocket` 下，
/// 名字就是 `host` / `path`，这里保持一致。
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct WebSocketConfig {
    /// 自定义 Host 头。前置代理按 Host 分流时不改就对不上。
    pub host: String,
    /// 自定义路径。
    ///
    /// **留空用官方默认值 `/~!frp`**。服务端按 [`Self::effective_path`]
    /// 派生升级请求的嗅探前缀，因此两边必须配置成同一个值；只改一边的
    /// 话请求会落到普通 frp/TLS 解析器，表现为握手失败而不是 404。
    pub path: String,
}

impl WebSocketConfig {
    /// 实际使用的路径（留空时回落到官方默认）。
    pub fn effective_path(&self) -> &str {
        if self.path.trim().is_empty() {
            FRP_WS_PATH
        } else {
            self.path.as_str()
        }
    }

    /// 服务端嗅探 WebSocket 升级请求所需的请求行前缀：`GET ` + [`Self::effective_path`]。
    ///
    /// 官方 frps 只用固定前缀 `GET /~!frp`（`server/service.go` 的
    /// `websocketPrefix`）；FrpX 把 `[transport.websocket] path` 暴露成可配置项，
    /// 所以主端口 mux 分类与首字节嗅探必须用同一份 [`Self::effective_path`]，
    /// 而不是写死默认路径 —— 否则自定义路径永远到不了 [`accept`]。
    ///
    /// 返回原始字节（不解析 URL）：客户端 [`connect`] 写请求行时也是
    /// `GET {path} HTTP/1.1`，两边逐字节一致才能命中。路径里若有非 ASCII
    /// 字节也原样比较。
    pub fn request_prefix(&self) -> Vec<u8> {
        let path = self.effective_path();
        let mut prefix = Vec::with_capacity(4 + path.len());
        prefix.extend_from_slice(b"GET ");
        prefix.extend_from_slice(path.as_bytes());
        prefix
    }

    /// 按已读字节判定是否命中本配置的 WebSocket 请求行。
    ///
    /// `GET {effective_path}` 后必须紧跟请求行空格才算命中：否则
    /// `path = "/w"` 会把普通 HTTP 的 `GET /w/child`、`GET /w?x` 也当成
    /// WebSocket 升级请求，送进 [`accept`] 后回 400（x06-mux）。
    ///
    /// 返回 [`RequestLineMatch::NeedMore`] 表示现有字节仍是
    /// `GET {effective_path}` 的前缀（或刚好读完路径、还差分隔符）：调用方
    /// 只在这种状态下继续等；普通 HTTP 请求一旦与长 path 不匹配即可停止读取，
    /// 不会因为配置了很长的 WebSocket path 而空等满整个超时。
    pub fn classify_request_line(&self, head: &[u8]) -> RequestLineMatch {
        let prefix = self.request_prefix();
        let n = head.len().min(prefix.len());
        if head[..n] != prefix[..n] {
            return RequestLineMatch::NotWebSocket;
        }
        if head.len() <= prefix.len() {
            return RequestLineMatch::NeedMore;
        }
        if head[prefix.len()] == b' ' {
            RequestLineMatch::WebSocket
        } else {
            RequestLineMatch::NotWebSocket
        }
    }
}

/// [`WebSocketConfig::classify_request_line`] 的三态结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestLineMatch {
    /// 已是完整的 `GET {effective_path} `（路径后紧跟请求行空格），是升级请求。
    WebSocket,
    /// 已确定不是本配置的 WebSocket 请求行（前缀不匹配，或路径后不是空格）。
    NotWebSocket,
    /// 现有字节仍是 `GET {effective_path}` 的前缀，需要更多字节才能判断。
    NeedMore,
}

/// RFC 6455 规定的握手 GUID。
const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// 握手请求头的大小上限（含所有 header 行）。
const MAX_HANDSHAKE: usize = 16 * 1024;

/// 每帧接收的最大载荷。收到帧头后按需读取数据。
const MAX_FRAME: usize = 16 * 1024 * 1024;
/// 读帧头、控制帧和应用小块读取时共用的预读缓冲区大小。
const READ_CHUNK: usize = 16 * 1024;
/// 调用方有足够空间时，直接把后续载荷读入调用方缓冲区。
const DIRECT_READ_MIN: usize = 4096;
/// 控制帧载荷上限（RFC 6455 §5.5）。
const MAX_CONTROL_PAYLOAD: usize = 125;
/// 每个发送帧的载荷上限。
const WRITE_CHUNK: usize = 64 * 1024;

/// `WsStream::tx` 里尚未写进底层流的字节软上限。
///
/// 不能无限往 `tx` 里接数据，否则又会把整份 outbox 一次性搬空。队列空出多少
/// 才再接受多少（每批至少 [`WRITE_MIN`]），所以慢速底层流每排掉一段字节，
/// 下一轮 `poll_outbox` 就能看到 `outbox_pos` 前进。256 KiB 足够让正常写路径
/// 不逐帧停顿（yamux 常用 128 KiB 写块），又远小于几 MB 的初始 outbox。
const WRITE_BUFFER: usize = 256 * 1024;

/// 队列接近上限时一次 `poll_write` 最少接受的字节数。
///
/// 避免底层极慢、每次只排掉少量字节时连续拆出 1 字节载荷的小帧；队列超过
/// 软上限 [`WRITE_BUFFER`] 的量最多就是一个 `WRITE_MIN` 的帧。
const WRITE_MIN: usize = 4 * 1024;

const OP_CONT: u8 = 0x0;
const OP_TEXT: u8 = 0x1;
const OP_BINARY: u8 = 0x2;
const OP_CLOSE: u8 = 0x8;
const OP_PING: u8 = 0x9;
const OP_PONG: u8 = 0xa;

/// 握手失败的原因。
#[derive(Debug)]
pub enum WsError {
    /// 对端发的不是合法的 WebSocket 握手。
    Handshake(String),
    /// 帧层错误。
    Protocol(String),
    Io(io::Error),
}

impl std::fmt::Display for WsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Handshake(m) => write!(f, "WebSocket 握手失败：{m}"),
            Self::Protocol(m) => write!(f, "WebSocket 协议错误：{m}"),
            Self::Io(e) => write!(f, "WebSocket IO 错误：{e}"),
        }
    }
}

impl std::error::Error for WsError {}

impl From<io::Error> for WsError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

pub type WsResult<T> = std::result::Result<T, WsError>;

// ---------------------------------------------------------------------------
// 握手
// ---------------------------------------------------------------------------

/// 服务端：在一条已就绪的连接上完成 WebSocket 升级。
///
/// 返回升级后的流。**握手请求之后可能已经跟着帧数据**（对端不等回包就发），
/// 所以剩余字节必须交回给流缓冲，不能丢。
///
/// 升级响应（含 400 / 405 / 426 错误页）的写入受 [`CONN_WRITE_TIMEOUT`] 约束，
/// 与官方 frp v0.72.1 的 `connWriteTimeout` 对齐：对端只发请求不读响应时，
/// 握手任务不会永久停在 `write_all` 上。
///
/// [`CONN_WRITE_TIMEOUT`]: crate::frp::conn::CONN_WRITE_TIMEOUT
pub async fn accept<S>(stream: S) -> WsResult<WsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    accept_with_write_timeout(stream, crate::frp::conn::CONN_WRITE_TIMEOUT).await
}

/// [`accept`] 的可注入写超时版本（测试用短超时）。
pub async fn accept_with_write_timeout<S>(
    stream: S,
    write_timeout: Duration,
) -> WsResult<WsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut stream = stream;
    let (buf, head_end) = read_handshake_head(&mut stream, false).await?;
    let head = String::from_utf8_lossy(&buf[..head_end]);
    let (method, _) = parse_request_line(&head);
    if method != "GET" {
        respond_error(&mut stream, 405, "Method Not Allowed", write_timeout).await?;
        return Err(WsError::Handshake(format!("期望 GET，实际 {method}")));
    }
    // 路径可能已经由网关改写，此处只处理协议升级。
    if !header_contains(&head, "upgrade", "websocket") {
        respond_error(&mut stream, 400, "Bad Request", write_timeout).await?;
        return Err(WsError::Handshake("缺少 Upgrade: websocket".into()));
    }
    let key = header_value(&head, "sec-websocket-key")
        .ok_or_else(|| WsError::Handshake("缺少 Sec-WebSocket-Key".into()))?;
    let version = header_value(&head, "sec-websocket-version").unwrap_or_default();
    if !version.is_empty() && version.trim() != "13" {
        respond_error(&mut stream, 426, "Upgrade Required", write_timeout).await?;
        return Err(WsError::Handshake(format!(
            "不支持的 WebSocket 版本 {version}"
        )));
    }

    let accept = accept_key(key);
    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    write_handshake(&mut stream, resp.as_bytes(), write_timeout).await?;

    Ok(WsStream::from_handshake(stream, false, buf, head_end))
}

/// 官方 frpc 的默认 `Origin`：`"http://" + uri.Host`（`pkg/util/net/dial.go` 的
/// `DialHookWebsocket`）。
///
/// 两点必须与官方一致：
///
/// * **wss 也用 `http://`**：官方只用 URI 的 Host 拼 origin，不换成 https；
/// * 整串小写：官方 `golang.org/x/net/websocket` 写头前会
///   `strings.ToLower(config.Origin.String())`。
///
/// 官方 frps v0.72.1 的 WebSocket 入口是 `x/net/websocket.Handler`，它内置的
/// `checkOrigin` 要求 `Origin` 非空且能被 `url.ParseRequestURI` 解析，否则回
/// 403；少了这个头，客户端到官方 frps 的每次升级都会失败。
fn default_origin(host: &str) -> String {
    let mut origin = format!("http://{}", host.trim());
    origin.make_ascii_lowercase();
    origin
}

/// 客户端：向 `host` 发起到 `path` 的 WebSocket 升级请求。
///
/// `extra` 里的头会一并发出（用于 `Authorization` 之类）。若 `extra` 已带
/// `Origin`（头名大小写不敏感），优先使用调用方给的，不再补默认值。
///
/// `host` 同时是 `Host` 头的 authority 与默认 `Origin` 的来源：官方 frpc 在
/// 未配自定义 host 时用 `serverAddr:serverPort`，所以默认 `Origin` 是
/// `http://serverAddr:serverPort`（见 [`default_origin`]）。
pub async fn connect<S>(
    stream: S,
    host: &str,
    path: &str,
    extra: &[(&str, &str)],
) -> WsResult<WsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut stream = stream;
    let key = random_key();
    let caller_origin = extra
        .iter()
        .any(|(k, _)| k.trim().eq_ignore_ascii_case("origin"));

    let mut req = format!(
        "GET {path} HTTP/1.1\r\n\
         Host: {host}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {key}\r\n"
    );
    if !caller_origin {
        req.push_str("Origin: ");
        req.push_str(&default_origin(host));
        req.push_str("\r\n");
    }
    req.push_str("Sec-WebSocket-Version: 13\r\n");
    for (k, v) in extra {
        req.push_str(k);
        req.push_str(": ");
        req.push_str(v);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let (buf, head_end) = read_handshake_head(&mut stream, true).await?;
    let head = String::from_utf8_lossy(&buf[..head_end]);
    let (_, status) = parse_request_line(&head);
    let code = status.parse::<u16>().unwrap_or(0);
    if code != 101 {
        return Err(WsError::Handshake(format!(
            "服务端返回 {code}（期望 101）：{}",
            head.lines().next().unwrap_or("")
        )));
    }
    let want = accept_key(&key);
    let got = header_value(&head, "sec-websocket-accept").unwrap_or_default();
    if !got.trim().eq_ignore_ascii_case(&want) {
        return Err(WsError::Handshake(
            "Sec-WebSocket-Accept 校验失败（对端可能不是 WebSocket 服务）".into(),
        ));
    }

    Ok(WsStream::from_handshake(stream, true, buf, head_end))
}

/// 两端共用握手读取逻辑。分隔符长 4 字节，新数据只需与上次的末尾 3 字节一起搜索。
async fn read_handshake_head<S: AsyncRead + Unpin>(
    stream: &mut S,
    is_client: bool,
) -> WsResult<(Vec<u8>, usize)> {
    let mut buf = Vec::with_capacity(1024);
    loop {
        let previous = buf.len();
        let room = MAX_HANDSHAKE - previous;
        if room == 0 {
            let kind = if is_client { "响应头" } else { "请求头" };
            return Err(WsError::Handshake(format!("{kind}超过 16 KiB")));
        }

        let mut dst = bytes::BufMut::limit(&mut buf, room);
        if stream.read_buf(&mut dst).await? == 0 {
            let message = if is_client {
                "服务端在响应头发完前断开"
            } else {
                "对端在请求头发完前断开"
            };
            return Err(WsError::Handshake(message.into()));
        }
        let start = previous.saturating_sub(3);
        if let Some(offset) = find_head_end(&buf[start..]) {
            return Ok((buf, start + offset + 4));
        }
    }
}

/// 服务端在拒绝升级时返回 HTTP 错误响应。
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

/// 带总写时限的握手响应写入：先 `write_all` 再 `flush`。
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
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "WebSocket 握手写超时"))?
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
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// 请求行和状态行只需解析前两个字段。
fn parse_request_line(head: &str) -> (&str, &str) {
    let mut fields = head.lines().next().unwrap_or_default().split_whitespace();
    (
        fields.next().unwrap_or_default(),
        fields.next().unwrap_or_default(),
    )
}

fn header_value<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().skip(1).find_map(|line| {
        let (field, value) = line.split_once(':')?;
        field.trim().eq_ignore_ascii_case(name).then_some(value)
    })
}

fn header_contains(head: &str, name: &str, needle: &str) -> bool {
    header_value(head, name).is_some_and(|value| {
        value
            .split(',')
            .any(|token| token.trim().eq_ignore_ascii_case(needle))
    })
}

// ---------------------------------------------------------------------------
// 帧层
// ---------------------------------------------------------------------------

/// 按字节流读写 WebSocket 数据。读取时可分段交付同一帧的载荷。
/// 写入时返回已进入发送队列的字节数，调用方可通过 `flush` 等待写入完成。
pub struct WsStream<S> {
    inner: S,
    /// 本端是不是客户端（决定发出去的帧要不要加掩码）。
    is_client: bool,
    /// 当前帧和随后到达的帧共用接收缓冲区。
    raw: Vec<u8>,
    /// 当前帧已缓冲的部分位于 raw[cursor - remaining..cursor]。
    cursor: usize,
    remaining: usize,
    /// 当前帧尚未从底层流读取的字节数及下一字节使用的掩码。
    unread: usize,
    read_mask: Option<[u8; 4]>,
    /// 已经组好还没写完的帧字节。
    tx: Vec<u8>,
    /// `tx` 里已经写出去的字节数。
    tx_off: usize,
    /// `poll_read` 因自动 Pong 把 `tx` 顶到 [`WRITE_BUFFER`] 以上而暂停读取。
    ///
    /// 只有自动控制帧回复造成的积压才触发读侧背压：普通业务写 `poll_write`
    /// 的队列即使满了，读侧也必须继续 poll 底层读（否则 ws + tcpMux=false 的
    /// 初始 NewProxy 注册会两方向互锁，见
    /// `poll_read_makes_progress_while_write_side_is_backpressured`）。
    /// `tx` 排到软上限以下后清除，从 `raw` 里尚未解析的字节继续。
    pong_backpressure: bool,
    close_queued: bool,
    /// 已收到对端的 Close。
    closed: bool,
}

impl<S> std::fmt::Debug for WsStream<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WsStream")
            .field("is_client", &self.is_client)
            .field("rx", &self.remaining)
            .field("unread", &self.unread)
            .field("raw", &self.raw.len())
            .field("tx", &(self.tx.len() - self.tx_off))
            .field("closed", &self.closed)
            .finish()
    }
}

impl<S> WsStream<S> {
    fn from_handshake(inner: S, is_client: bool, buf: Vec<u8>, head_end: usize) -> Self {
        if buf.len() == head_end {
            return Self::new(inner, is_client, Vec::new());
        }
        // 直接从握手头之后解析已到达的帧，无需复制或移动剩余字节。
        Self {
            cursor: head_end,
            ..Self::new(inner, is_client, buf)
        }
    }

    pub(crate) fn new(inner: S, is_client: bool, leftover: Vec<u8>) -> Self {
        Self {
            inner,
            is_client,
            cursor: 0,
            remaining: 0,
            unread: 0,
            read_mask: None,
            raw: leftover,
            tx: Vec::new(),
            tx_off: 0,
            pong_backpressure: false,
            close_queued: false,
            closed: false,
        }
    }

    /// 交回底层流（用于工作连接握手后转裸字节……不过 WebSocket 下没有"裸字节"，
    /// 这里仅用于诊断）。
    pub fn into_inner(self) -> S {
        self.inner
    }

    fn deliver(&mut self, buf: &mut ReadBuf<'_>) {
        let start = self.cursor - self.remaining;
        let n = self.remaining.min(buf.remaining());
        buf.put_slice(&self.raw[start..start + n]);
        self.remaining -= n;
        if self.remaining == 0 && self.cursor == self.raw.len() {
            self.raw.clear();
            self.cursor = 0;
        }
    }

    /// 已接收但尚未写入底层流的字节数，包含 WebSocket 帧头。
    pub fn pending_write_bytes(&self) -> usize {
        self.tx.len() - self.tx_off
    }
}

/// 若 `stream` 是生产路径里的 `WsStream<BoxStream>`（或外面再套了一层
/// `BoxStream`），返回其 `tx` 里已接受、尚未写进底层流的字节数；其它流返回
/// `None`。
///
/// 客户端 `ws + tcpMux=false` 的控制流就是 `WsStream<BoxStream>`（`ws::connect`
/// 拿到的是 `BoxStream`，返回值再整体装箱）。`Any` 只能 downcast 到具体单态
/// 类型，无法对泛型 `WsStream<S>` 做递归匹配，所以这里只匹配这一个具体类型
/// （与 `io_uring_relay` 探测 `PrefixedStream` 层的做法一致）。
pub(crate) fn pending_write_bytes_of(stream: &mut crate::frp::stream::BoxStream) -> Option<usize> {
    // SAFETY: 只对 Pin 内部做可变借用做类型探测，不移动其中的值。
    let inner = unsafe { Pin::into_inner_unchecked(stream.as_mut()) };
    let any: &mut dyn std::any::Any = inner.as_any_mut();
    if let Some(ws) = any.downcast_mut::<WsStream<crate::frp::stream::BoxStream>>() {
        return Some(ws.pending_write_bytes());
    }
    if let Some(nested) = any.downcast_mut::<crate::frp::stream::BoxStream>() {
        return pending_write_bytes_of(nested);
    }
    None
}

/// 已解析出的帧头（不含载荷）。
struct FrameHeader {
    opcode: u8,
    #[cfg(test)]
    fin: bool,
    payload_len: usize,
    /// 载荷起点（帧头 + 掩码键）。
    payload_offset: usize,
    mask: Option<[u8; 4]>,
}

/// 帧头不完整时等待更多字节。可以仅凭帧头确定的协议错误立即返回。
fn parse_frame_header(buf: &[u8], our_role_is_client: bool) -> WsResult<Option<FrameHeader>> {
    if buf.len() < 2 {
        return Ok(None);
    }
    let b0 = buf[0];
    let b1 = buf[1];
    let fin = b0 & 0x80 != 0;
    if b0 & 0x70 != 0 {
        return Err(WsError::Protocol("RSV 位被置位但没有协商扩展".into()));
    }
    let opcode = b0 & 0x0f;
    let masked = b1 & 0x80 != 0;
    let len7 = (b1 & 0x7f) as usize;

    // 掩码位方向性校验（RFC 6455 §5.1 的两个 MUST）。
    if our_role_is_client && masked {
        return Err(WsError::Protocol(
            "服务端发来的帧不该带掩码（RFC 6455 §5.1）".into(),
        ));
    }
    if !our_role_is_client && !masked {
        return Err(WsError::Protocol(
            "客户端发来的帧必须带掩码（RFC 6455 §5.1）".into(),
        ));
    }

    match opcode {
        OP_BINARY | OP_TEXT | OP_CONT => {}
        OP_PING | OP_PONG | OP_CLOSE => {
            if !fin {
                return Err(WsError::Protocol("WebSocket 控制帧不能分片".into()));
            }
            if len7 > MAX_CONTROL_PAYLOAD {
                return Err(WsError::Protocol(format!(
                    "控制帧（opcode {opcode:#x}）载荷超过 {MAX_CONTROL_PAYLOAD} 字节上限（RFC 6455 §5.5）"
                )));
            }
        }
        _ => {
            return Err(WsError::Protocol(format!(
                "未知的 WebSocket opcode 0x{opcode:x}"
            )))
        }
    }

    let (payload_len, header_len) = match len7 {
        126 => {
            if buf.len() < 4 {
                return Ok(None);
            }
            (u16::from_be_bytes([buf[2], buf[3]]) as usize, 4)
        }
        127 => {
            if buf.len() < 10 {
                return Ok(None);
            }
            let v = u64::from_be_bytes(buf[2..10].try_into().unwrap());
            if v > MAX_FRAME as u64 {
                return Err(WsError::Protocol(format!("帧载荷 {v} 超过上限")));
            }
            (v as usize, 10)
        }
        n => (n, 2),
    };
    if payload_len > MAX_FRAME {
        return Err(WsError::Protocol(format!(
            "帧载荷 {payload_len} 超过上限 {MAX_FRAME}"
        )));
    }

    let mask = if masked {
        if buf.len() < header_len + 4 {
            return Ok(None);
        }
        let mut m = [0u8; 4];
        m.copy_from_slice(&buf[header_len..header_len + 4]);
        Some(m)
    } else {
        None
    };
    let payload_offset = header_len + if masked { 4 } else { 0 };
    Ok(Some(FrameHeader {
        opcode,
        #[cfg(test)]
        fin,
        payload_len,
        payload_offset,
        mask,
    }))
}

/// 控制帧始终完整交付。流式读取数据帧时，只需等到首个载荷字节到达。
fn decode_frame<const STREAM: bool>(
    buf: &mut [u8],
    client: bool,
    eof: bool,
) -> WsResult<Option<FrameHeader>> {
    let Some(h) = parse_frame_header(buf, client)? else {
        if eof && !buf.is_empty() {
            return Err(WsError::Protocol(format!(
                "WebSocket 帧头在 EOF 处被截断（仅收到 {} 字节）",
                buf.len()
            )));
        }
        return Ok(None);
    };
    let available = buf.len() - h.payload_offset;
    let data = matches!(h.opcode, OP_BINARY | OP_TEXT | OP_CONT);
    if available < h.payload_len && !(STREAM && data && available > 0) {
        if !eof {
            return Ok(None);
        }
        return Err(WsError::Protocol(format!(
            "WebSocket 帧在 EOF 处被截断（声明 {} 字节，收到 {available} 字节）",
            h.payload_len
        )));
    }
    if let Some(key) = h.mask {
        ws_mask::unmask(
            &mut buf[h.payload_offset..][..available.min(h.payload_len)],
            key,
        );
    }
    Ok(Some(h))
}

#[cfg(test)]
fn take_frame(
    buf: &mut Vec<u8>,
    our_role_is_client: bool,
) -> WsResult<Option<(u8, bool, Vec<u8>)>> {
    let Some(h) = decode_frame::<false>(buf, our_role_is_client, false)? else {
        return Ok(None);
    };
    let end = h.payload_offset + h.payload_len;
    let payload = buf[h.payload_offset..end].to_vec();
    buf.drain(..end);
    Ok(Some((h.opcode, h.fin, payload)))
}

#[cfg(test)]
fn build_frame(opcode: u8, payload: &[u8], mask: bool) -> Vec<u8> {
    let mut out = Vec::new();
    append_frame(&mut out, opcode, payload, mask);
    out
}

#[path = "ws_mask.rs"]
mod ws_mask;

#[cfg(test)]
#[path = "ws_stream_tests.rs"]
mod ws_stream_tests;

fn append_frame(out: &mut Vec<u8>, opcode: u8, payload: &[u8], mask: bool) {
    out.reserve(payload.len() + 14);
    out.push(0x80 | opcode); // FIN = 1，不分片
    let mask_bit = if mask { 0x80 } else { 0 };
    let n = payload.len();
    if n < 126 {
        out.push(mask_bit | n as u8);
    } else if n <= u16::MAX as usize {
        out.push(mask_bit | 126);
        out.extend_from_slice(&(n as u16).to_be_bytes());
    } else {
        out.push(mask_bit | 127);
        out.extend_from_slice(&(n as u64).to_be_bytes());
    }
    if mask {
        use rand::RngCore;
        let mut key = [0u8; 4];
        rand::thread_rng().fill_bytes(&mut key);
        out.extend_from_slice(&key);
        ws_mask::append_masked(out, payload, key);
    } else {
        out.extend_from_slice(payload);
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> WsStream<S> {
    fn poll_fill_raw(&mut self, cx: &mut Context<'_>, room: usize) -> Poll<io::Result<usize>> {
        self.raw.reserve(room);
        let mut dst = bytes::BufMut::limit(&mut self.raw, room);
        tokio_util::io::poll_read_buf(Pin::new(&mut self.inner), cx, &mut dst)
    }

    /// 大块载荷直接读入调用方的缓冲区。短读和不足 4 KiB 的帧尾共用预读窗口，
    /// 这样连续传输时无需为几个剩余字节单独读取套接字。
    fn poll_payload(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        debug_assert!(self.raw.is_empty() && self.remaining == 0 && self.unread > 0);
        let prefetch = buf.remaining().min(self.unread) < DIRECT_READ_MIN;
        let data = if prefetch {
            let n = std::task::ready!(self.poll_fill_raw(cx, READ_CHUNK))?;
            // 同一次读取可能包含下一帧。只有当前帧的载荷使用当前掩码。
            &mut self.raw[..n.min(self.unread)]
        } else {
            let start = buf.filled().len();
            if buf.remaining() <= self.unread {
                std::task::ready!(Pin::new(&mut self.inner).poll_read(cx, buf))?;
            } else {
                let mut limited = (&mut self.inner).take(self.unread as u64);
                std::task::ready!(Pin::new(&mut limited).poll_read(cx, buf))?;
            }
            &mut buf.filled_mut()[start..]
        };
        let n = data.len();
        if n == 0 {
            // 当前帧已交付部分数据，随后收到 EOF。
            self.unread = 0;
            self.closed = true;
            return self.poll_finish_tx(cx);
        }
        if let Some(key) = &mut self.read_mask {
            ws_mask::unmask(data, *key);
            key.rotate_left(n & 3);
        }
        self.unread -= n;
        if prefetch {
            self.cursor = n;
            self.remaining = n;
            self.deliver(buf);
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for WsStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        // 先把之前排队的控制帧（Ping 触发的 Pong / Close）尽量写出去。
        //
        // 之前只有 `OP_PING` 分支与 `poll_write` / `poll_flush` 会调 `poll_drain`：
        // 一旦写侧满，Pong 留在 `tx` 里，下一次 `poll_read` 看到 `raw` 为空就
        // 直接去 poll 底层读 → 返回 Pending，**再也不管 `tx`**；上层若正阻塞在
        // 读上、又没有业务数据要写，Pong 就一直卡到某次无关的 write/flush。
        // 写侧 Pending 时 `poll_drain` 已经登记了写就绪 waker，所以这里仍可
        // 先交付已经解好的 `rx`（有数据就返回数据），随后在读侧等待前再 drain。
        if !this.tx.is_empty() {
            match this.poll_drain(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                // 写侧阻塞：waker 已登记，但 rx 里有数据仍可先交付。
                Poll::Pending => {}
            }
        }
        // 1) 先交付已经解出来的载荷
        if this.remaining != 0 {
            this.deliver(buf);
            return Poll::Ready(Ok(()));
        }
        if this.unread != 0 {
            return this.poll_payload(cx, buf);
        }
        if this.closed {
            // EOF 不等于立刻返回：`tx` 里可能还压着自动 Pong（或已接受的应用
            // 数据）。先等它们排空再报 EOF，否则上层看到 EOF 就停止 poll 这条
            // 流，积压的 Pong 会随流关闭一起丢掉（对端可能正靠 Pong 做保活）。
            // 排不出去时返回 Pending（poll_drain 已登记写就绪 waker）。
            return this.poll_finish_tx(cx);
        }
        // 自动 Pong 的读侧背压：上一轮 tx 超过 WRITE_BUFFER 后停止读取/解析，
        // 现在只有在 tx 降到软上限以下才继续。poll_drain 已登记写就绪 waker，
        // 写侧一有进展就会唤醒本任务（挂起期间 `raw` 里未解析的帧保持不变）。
        if this.pong_backpressure {
            if this.pending_write_bytes() >= WRITE_BUFFER {
                return Poll::Pending;
            }
            this.pong_backpressure = false;
        }

        // 2) 从 raw 里继续解析；不够就再读
        loop {
            let frame =
                decode_frame::<true>(&mut this.raw[this.cursor..], this.is_client, this.closed)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
            if let Some(h) = frame {
                let start = this.cursor + h.payload_offset;
                let buffered = h.payload_len.min(this.raw.len() - start);
                this.cursor = start + buffered;
                match h.opcode {
                    OP_BINARY | OP_TEXT | OP_CONT => {
                        if h.payload_len == 0 {
                            continue;
                        }
                        this.remaining = buffered;
                        this.unread = h.payload_len - buffered;
                        if this.unread != 0 {
                            this.read_mask = h.mask.map(|mut key| {
                                key.rotate_left(buffered & 3);
                                key
                            });
                        }
                        this.deliver(buf);
                        return Poll::Ready(Ok(()));
                    }
                    OP_PING => {
                        this.compact_tx();
                        append_frame(
                            &mut this.tx,
                            OP_PONG,
                            &this.raw[start..this.cursor],
                            this.is_client,
                        );
                        // 必须**就地**把 Pong 推到底层，不能只排队等上层来写：
                        // 上层此刻很可能正阻塞在 `poll_read` 上等数据，而读侧
                        // 又在等我们返回 —— 两边都不写就是死锁（RFC 6455 要求
                        // Pong 尽快回，对端可能正靠它做保活）。
                        match this.poll_drain(cx) {
                            Poll::Ready(Ok(())) => {}
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            // 底层写缓冲满：Pong 仍排在队首不会丢，写就绪 waker
                            // 已由 poll_drain 登记。
                            Poll::Pending => {
                                // 自动 Pong 已经把 tx 顶到软上限：停止继续解析和
                                // 读取，返回 Pending 等写侧排空后再从 `raw` 续读。
                                // 否则对端只发 Ping、不读 Pong 时，一个 poll_read
                                // 就能把整个 Ping 流量的 1:1 Pong 全灌进 tx，突破
                                // WRITE_BUFFER（4000 个 Ping → 503,904 字节）。
                                // 队列未过软上限时仍继续读（否则正常 Ping 保活会
                                // 被一次底层写 Pending 卡住）。
                                // 检查在入队一个 Pong 之后，所以峰值至多是
                                // WRITE_BUFFER + 一个 Pong 帧（≤125 载荷：服务端
                                // 127 字节，客户端带掩码 131 字节）。
                                if this.pending_write_bytes() >= WRITE_BUFFER {
                                    this.pong_backpressure = true;
                                    return Poll::Pending;
                                }
                            }
                        }
                        continue;
                    }
                    OP_PONG => continue,
                    OP_CLOSE => {
                        this.closed = true;
                        // 与底层 EOF 一样：Close 之后可能还有排队未写完的 Pong，
                        // 等 tx 排空再报 EOF，避免上层停止读取丢掉它们。
                        return this.poll_finish_tx(cx);
                    }
                    other => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!("未知的 WebSocket opcode 0x{other:x}"),
                        )))
                    }
                }
            }
            if this.closed {
                return this.poll_finish_tx(cx);
            }

            // raw 里没有完整帧：在等底层读之前，必须把排队的控制帧再试一遍。
            //
            // 写侧 Pending 时**不能**直接返回 Pending：背压期间 `tx` 会长期
            // 非空（WRITE_BUFFER 软上限就是靠它做背压），若因此不再 poll 底层
            // 读，对端回显把发送缓冲写满后也不再读 → 两方向同时停住（ws +
            // tcpMux=false 的初始 NewProxy 注册死锁）。poll_drain Pending 只
            // 说明写就绪 waker 已登记；下面继续 poll 底层读，读就绪 waker 也
            // 会登记，任一方向可进展都能唤醒本任务。
            if !this.tx.is_empty() {
                match this.poll_drain(cx) {
                    Poll::Ready(Ok(())) => {}
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => {}
                }
            }
            // 到此若下面返回 Pending：读就绪 waker 已登记；若写侧仍 Pending，
            // 写就绪 waker 也已在 poll_drain 里登记。

            // 只有尚未读完的帧需要移至开头。完整帧直接按偏移量交付。
            if this.cursor != 0 {
                this.raw.drain(..this.cursor);
                this.cursor = 0;
            }
            let room = READ_CHUNK.saturating_sub(this.raw.len());
            if room == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "WebSocket 读缓冲区超限",
                )));
            }
            if std::task::ready!(this.poll_fill_raw(cx, room))? == 0 {
                this.closed = true;
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for WsStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // 先把已排队的帧尽量写出去。即使这里 Pending，只要队列还没到上限，
        // 下面仍可再接新数据（写就绪 waker 已由 poll_drain 登记）。
        let _ = this.poll_drain(cx)?;
        let pending = this.tx.len() - this.tx_off;
        if pending >= WRITE_BUFFER {
            // 队列已满：等底层写就绪。底层排掉多少，下一轮 poll_write 就能
            // 再接受多少，outbox 剩余量才会跟着 drain 的进展下降。
            return Poll::Pending;
        }
        // 每次最多接受一个 WRITE_CHUNK 的字节，返回**实际接受**的字节数
        // （允许部分写）：调用方（poll_outbox / write_all）会带着剩余部分
        // 再来。这样既不会把 >16 MiB 的 outbox 合成一个超过 MAX_FRAME 的帧，
        // 也不会一次把整份 outbox 报成「已消费」而掩盖后续 flush 的进展。
        let room = WRITE_BUFFER - pending;
        let n = buf.len().min(WRITE_CHUNK).min(room.max(WRITE_MIN));
        debug_assert!(n > 0);
        this.compact_tx();
        append_frame(&mut this.tx, OP_BINARY, &buf[..n], this.is_client);
        // 这些字节已经复制进内部队列，可以报告为已消费；如果底层这次只写出
        // 一部分，剩下的是 tx[tx_off..]，由后续 poll_write / poll_flush 继续排。
        let _ = this.poll_drain(cx)?;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        match this.poll_drain(cx)? {
            Poll::Pending => Poll::Pending,
            Poll::Ready(()) => Pin::new(&mut this.inner).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if !this.close_queued {
            this.compact_tx();
            append_frame(&mut this.tx, OP_CLOSE, &[], this.is_client);
            this.close_queued = true;
        }
        match this.poll_drain(cx)? {
            Poll::Pending => Poll::Pending,
            Poll::Ready(()) => Pin::new(&mut this.inner).poll_shutdown(cx),
        }
    }
}

impl<S: AsyncWrite + Unpin> WsStream<S> {
    /// 回收 `tx` 里已经写出的前缀。
    ///
    /// 慢上行上队列会长期非空（写侧持续接新帧、`poll_drain` 还没排空）：只在
    /// `tx` 全空时 `clear()` 会让 `Vec` 留着从头到尾的已写字节，随连接累计
    /// 写入量无界增长。每排掉至少一个 [`WRITE_CHUNK`] 就压缩一次，剩余未写
    /// 字节最多约 [`WRITE_BUFFER`]，移动成本被每次 ≥64 KiB 的进展摊薄。
    fn compact_tx(&mut self) {
        if self.tx_off == 0 {
            return;
        }
        if self.tx_off >= self.tx.len() {
            self.tx.clear();
            self.tx_off = 0;
        } else if self.tx_off >= WRITE_CHUNK {
            self.tx.drain(..self.tx_off);
            self.tx_off = 0;
        }
    }

    /// 把 `tx[tx_off..]` 尽量写进底层流。
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.tx_off < self.tx.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.tx[self.tx_off..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "WebSocket 底层流写不进数据",
                    )))
                }
                Poll::Ready(Ok(n)) => {
                    self.tx_off += n;
                }
            }
        }
        self.compact_tx();
        Poll::Ready(Ok(()))
    }

    /// 把 `tx` 排空后再让读侧报 EOF。
    ///
    /// 收到 EOF / Close 时 `tx` 里可能还压着自动 Pong（或已接受的应用数据）。
    /// 排不出去就返回 `Pending`（`poll_drain` 已登记写就绪 waker），由下一次
    /// `poll_read` 继续；全部写出后才返回 `Ready(Ok(()))`（EOF）。
    fn poll_finish_tx(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.tx.is_empty() {
            return Poll::Ready(Ok(()));
        }
        match self.poll_drain(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    #[tokio::test]
    async fn shutdown_sends_one_close_after_buffered_payload() {
        let (io, mut peer) = tokio::io::duplex(2);
        let mut ws = WsStream::new(io, false, Vec::new());
        ws.write_all(b"body").await.unwrap();
        assert_ne!(ws.pending_write_bytes(), 0);
        let mut bytes = Vec::new();
        let (closed, received) = tokio::join!(ws.shutdown(), peer.read_to_end(&mut bytes));
        closed.unwrap();
        received.unwrap();
        ws.shutdown().await.unwrap();
        assert_eq!(take_frame(&mut bytes, true).unwrap().unwrap().2, b"body");
        assert_eq!(take_frame(&mut bytes, true).unwrap().unwrap().0, OP_CLOSE);
        assert!(bytes.is_empty());
    }

    #[tokio::test]
    async fn large_binary_frame_in_small_reads() {
        let data: Vec<u8> = (0..=255).cycle().take(65536).collect();
        let (io, _peer) = tokio::io::duplex(64);
        let mut ws = WsStream::new(io, true, build_frame(OP_BINARY, &data, false));
        let mut received = vec![0; data.len()];
        for chunk in received.chunks_mut(7) {
            ws.read_exact(chunk).await.unwrap();
        }
        assert_eq!(received, data);
        assert_eq!(ws.remaining, 0);
        assert!(ws.raw.is_empty());
    }

    /// RFC 6455 的官方向量：key 固定时 Accept 必须等于这个值。
    ///
    /// 这一条是所有浏览器/网关的硬校验，算错就是"连不上且没有可读的错误"。
    #[test]
    fn accept_key_matches_rfc_vector() {
        assert_eq!(
            accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    /// 服务端嗅探前缀必须跟着 `transport.websocket.path` 走：默认是官方
    /// `GET /~!frp`；自定义 path 时是 `GET {path}`，与 `connect` 拼出的请求行
    /// 前缀逐字节一致（含比默认更长的路径和带 query 的路径）。
    #[test]
    fn request_prefix_tracks_effective_websocket_path() {
        assert_eq!(WebSocketConfig::default().request_prefix(), b"GET /~!frp");
        assert_eq!(
            WebSocketConfig {
                path: "   ".into(),
                ..Default::default()
            }
            .request_prefix(),
            b"GET /~!frp",
            "空白 path 必须回落到官方默认路径"
        );
        for path in [
            "/custom",
            "/custom/long/path/for/mux",
            "/~!frp/custom",
            "/a/b?x=1&y=2",
            "/",
        ] {
            let cfg = WebSocketConfig {
                path: path.into(),
                ..Default::default()
            };
            assert_eq!(cfg.request_prefix(), format!("GET {path}").into_bytes());
        }
    }

    /// x06-mux：`GET {path}` 只有在路径后紧跟请求行空格时才算 WebSocket；
    /// 前缀匹配不能吞掉 `/w/child`、`/w?x`。同时，普通 HTTP 与长 path 不匹配
    /// 时立即得到 `NotWebSocket`（调用方不必再等满 path 长度）。
    #[test]
    fn request_line_classifier_requires_path_delimiter() {
        use RequestLineMatch::{NeedMore, NotWebSocket, WebSocket};

        let default = WebSocketConfig::default();
        assert_eq!(default.classify_request_line(b"GET /~!frp "), WebSocket);
        assert_eq!(
            default.classify_request_line(b"GET /~!frp HTTP/1.1"),
            WebSocket
        );
        assert_eq!(
            default.classify_request_line(b"GET /~!frpx HTTP/1.1"),
            NotWebSocket,
            "默认路径后紧跟非空格字符不能当 WebSocket"
        );
        assert_eq!(default.classify_request_line(b"GET /~!fr"), NeedMore);
        assert_eq!(
            default.classify_request_line(b"GET /~!fp HTTP/1.1"),
            NotWebSocket
        );

        let short = WebSocketConfig {
            path: "/w".into(),
            ..Default::default()
        };
        assert_eq!(short.classify_request_line(b"GET /w "), WebSocket);
        assert_eq!(short.classify_request_line(b"GET /w HTTP/1.1"), WebSocket);
        assert_eq!(
            short.classify_request_line(b"GET /w/child HTTP/1.1"),
            NotWebSocket,
            "path=/w 不能吞掉普通 HTTP /w/child"
        );
        assert_eq!(
            short.classify_request_line(b"GET /w?x=1 HTTP/1.1"),
            NotWebSocket,
            "path=/w 不能吞掉普通 HTTP /w?x"
        );
        assert_eq!(
            short.classify_request_line(b"GET /wx HTTP/1.1"),
            NotWebSocket
        );
        assert_eq!(short.classify_request_line(b"GET /w"), NeedMore);
        assert_eq!(short.classify_request_line(b"GET /"), NeedMore);
        assert_eq!(short.classify_request_line(b"GET /x"), NotWebSocket);

        let long = WebSocketConfig {
            path: "/custom/ws/path".into(),
            ..Default::default()
        };
        assert_eq!(
            long.classify_request_line(b"GET /x HTTP/1.1\r\nHost: x\r\n\r\n"),
            NotWebSocket,
            "短普通 HTTP 与长 path 立即不匹配，不应继续等"
        );
        assert_eq!(
            long.classify_request_line(b"GET /custom HTTP/1.1"),
            NotWebSocket
        );
        assert_eq!(long.classify_request_line(b"GET /custom/wx"), NotWebSocket);
        assert_eq!(long.classify_request_line(b"GET /custom/ws"), NeedMore);
        assert_eq!(
            long.classify_request_line(b"GET /custom/ws/path"),
            NeedMore,
            "刚好读完路径还差分隔符，需再读一个字节"
        );
        assert_eq!(
            long.classify_request_line(b"GET /custom/ws/path HTTP/1.1"),
            WebSocket
        );
        assert_eq!(
            long.classify_request_line(b"GET /custom/ws/pathX HTTP/1.1"),
            NotWebSocket
        );
    }

    #[tokio::test]
    async fn handshake_and_roundtrip() {
        let (a, b) = tokio::io::duplex(64 * 1024);
        let server = tokio::spawn(async move {
            let mut ws = accept(b).await.expect("服务端升级");
            let mut buf = vec![0u8; 64];
            let n = ws.read(&mut buf).await.unwrap();
            buf.truncate(n);
            ws.write_all(&buf).await.unwrap();
            ws.flush().await.unwrap();
            buf
        });
        let mut ws = connect(a, "example.com", FRP_WS_PATH, &[])
            .await
            .expect("客户端升级");
        ws.write_all(b"hello-ws").await.unwrap();
        ws.flush().await.unwrap();
        let mut back = [0u8; 64];
        let n = ws.read(&mut back).await.unwrap();
        assert_eq!(&back[..n], b"hello-ws");
        assert_eq!(server.await.unwrap(), b"hello-ws");
    }

    /// 掩码规则：客户端发的帧必须带掩码，服务端发的必须不带。
    #[test]
    fn masking_follows_rfc() {
        let c = build_frame(OP_BINARY, b"abc", true);
        assert_eq!(c[1] & 0x80, 0x80, "客户端帧必须置掩码位");
        let s = build_frame(OP_BINARY, b"abc", false);
        assert_eq!(s[1] & 0x80, 0x00, "服务端帧不能置掩码位");
        // 掩码后载荷必须与原文不同（掩码键是随机的，全零概率可忽略）
        assert_ne!(&c[6..9], b"abc");
    }

    /// 长度编码的三档（7 位 / 16 位 / 64 位）都要对。
    #[test]
    fn frame_length_encoding_has_three_forms() {
        assert_eq!(build_frame(OP_BINARY, &[0u8; 100], false)[1], 100);
        let mid = build_frame(OP_BINARY, &[0u8; 300], false);
        assert_eq!(mid[1], 126);
        assert_eq!(u16::from_be_bytes([mid[2], mid[3]]), 300);
        let big = build_frame(OP_BINARY, &vec![0u8; 70000], false);
        assert_eq!(big[1], 127);
        assert_eq!(u64::from_be_bytes(big[2..10].try_into().unwrap()), 70000);
    }

    #[test]
    fn frame_roundtrip_is_lossless() {
        for payload in [vec![], b"x".to_vec(), (0..=255u8).collect::<Vec<u8>>()] {
            let raw = build_frame(OP_BINARY, &payload, true);
            let mut buf = raw.clone();
            let (op, fin, got) = take_frame(&mut buf, false).unwrap().expect("应解出一帧");
            assert_eq!(op, OP_BINARY);
            assert!(fin);
            assert_eq!(got, payload);
            assert!(buf.is_empty(), "解完不该剩字节");
        }
    }

    /// 帧被拆成两半时要等第二半，不能把半个载荷当数据交出去。
    ///
    /// 构造的帧要带**客户端掩码** —— 现在服务端视角会
    /// 按 RFC 校验掩码位，未掩码的帧已经不合规了。
    #[test]
    fn partial_frame_waits_for_the_rest() {
        let raw = build_frame(OP_BINARY, b"0123456789", true);
        let mut buf = raw[..6].to_vec();
        assert!(
            take_frame(&mut buf, false).unwrap().is_none(),
            "半帧不该解出来"
        );

        // 拼上剩余部分才能解
        buf.extend_from_slice(&raw[6..]);
        let (_, _, got) = take_frame(&mut buf, false).unwrap().unwrap();
        assert_eq!(got, b"0123456789");
    }

    /// 一段字节里连着多个帧时必须逐个取出 —— 对端可能把好几个 Write 攒在一个 TCP 段里。
    ///
    /// 同上，用带掩码的客户端帧。
    #[test]
    fn multiple_frames_in_one_buffer() {
        let mut buf = build_frame(OP_BINARY, b"aa", true);
        buf.extend_from_slice(&build_frame(OP_BINARY, b"bb", true));
        let (_, _, a) = take_frame(&mut buf, false).unwrap().unwrap();
        let (_, _, b) = take_frame(&mut buf, false).unwrap().unwrap();
        assert_eq!(
            (a.as_slice(), b.as_slice()),
            (b"aa".as_slice(), b"bb".as_slice())
        );
        assert!(buf.is_empty());
    }

    /// Ping 必须被自动回 Pong，且不能把 ping 的载荷交给上层。
    ///
    /// 关键不是"队列里有没有 Pong"，而是**对端到底收没收到** ——
    /// 只排队不写出去的话，上层如果正阻塞在读上就永远是死锁。
    #[tokio::test]
    async fn ping_is_answered_automatically() {
        let (a, b) = tokio::io::duplex(8192);
        let mut server = WsStream::new(b, false, Vec::new());
        let mut client = WsStream::new(a, true, Vec::new());

        // 客户端发一个 ping（走正常写路径，会带上客户端掩码）
        let ping = build_frame(OP_PING, b"hi", true);
        client.tx = ping;
        use tokio::io::AsyncWriteExt;
        client.flush().await.unwrap();

        // 服务端读：ping 不该被当成数据交上来。这一轮没有任何业务数据，
        // 所以读会一直挂起 —— 用 timeout 断言"确实没数据"，**不能**用
        // `Ok(0)` 来表达"这轮没数据"：`Ok(0)` 在 AsyncRead 里是 EOF，
        // 会让上层把隧道当成已关闭。
        let mut buf = [0u8; 16];
        let r = tokio::time::timeout(std::time::Duration::from_millis(300), server.read(&mut buf))
            .await;
        assert!(r.is_err(), "ping 被当成业务数据交上来了：{r:?}");

        // 直接从底层连接看服务端到底发出去了什么
        let mut raw = [0u8; 64];
        let n = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client.inner.read(&mut raw),
        )
        .await
        .expect("Pong 必须及时发出，不能只排在自己队列里")
        .unwrap();
        assert!(n >= 4, "至少要有帧头 + 2 字节载荷，收到 {n} 字节");
        assert_eq!(raw[0] & 0x0f, OP_PONG, "opcode 必须是 Pong");
        assert_eq!(raw[0] & 0x80, 0x80, "服务端的 Pong 必须置 FIN");
        assert_eq!(&raw[2..4], b"hi", "Pong 必须原样带回 ping 的载荷");
    }

    /// 写缓冲满时 Ping 触发的 Pong 会留在 `tx` 里；随后即使**没有业务数据**、
    /// 也没有任何 write/flush，下一次 `poll_read` 也必须继续把 Pong 冲出去；
    /// 同时读侧不能因为 `tx` 非空 / 写侧 Pending 就停止登记读就绪 waker。
    ///
    /// 旧实现：`poll_read` 只在解析到 `OP_PING` 时 drain 一次；写侧 Pending
    /// 后返回 Pending，下一次 poll 直接去 poll 底层读并返回 Pending，
    /// `tx` 里的 Pong 就永远卡住（直到无关的 write/flush）。
    #[tokio::test]
    async fn poll_read_在写缓冲满后仍会排空排队的_pong() {
        use std::sync::{Arc, Mutex};
        use std::task::Waker;

        struct MockState {
            input: Vec<u8>,
            output: Vec<u8>,
            capacity: usize,
            read_waker: Option<Waker>,
            write_waker: Option<Waker>,
            flushed: bool,
        }

        struct MockIo {
            state: Arc<Mutex<MockState>>,
        }

        impl AsyncRead for MockIo {
            fn poll_read(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                let mut st = self.state.lock().unwrap();
                if st.input.is_empty() {
                    st.read_waker = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                let n = st.input.len().min(buf.remaining());
                buf.put_slice(&st.input[..n]);
                st.input.drain(..n);
                Poll::Ready(Ok(()))
            }
        }

        impl AsyncWrite for MockIo {
            fn poll_write(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                let mut st = self.state.lock().unwrap();
                let free = st.capacity.saturating_sub(st.output.len());
                if free == 0 {
                    st.write_waker = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                let n = free.min(buf.len());
                st.output.extend_from_slice(&buf[..n]);
                Poll::Ready(Ok(n))
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                self.state.lock().unwrap().flushed = true;
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let state = Arc::new(Mutex::new(MockState {
            // 客户端发来的 Ping（服务端视角要求带掩码）。
            input: build_frame(OP_PING, b"hi", true),
            // 模拟底层写缓冲已被无关数据占满。
            output: vec![0xAA; 8],
            capacity: 8,
            read_waker: None,
            write_waker: None,
            flushed: false,
        }));
        let mut ws = WsStream::new(
            MockIo {
                state: state.clone(),
            },
            false,
            Vec::new(),
        );
        let mut buf = [0u8; 8];

        // 第一次 poll：解出 Ping、把 Pong 排进 tx；写缓冲满 → poll_drain Pending。
        let r =
            tokio::time::timeout(std::time::Duration::from_millis(200), ws.read(&mut buf)).await;
        assert!(r.is_err(), "写侧满且无业务数据时读应保持 Pending：{r:?}");
        {
            let st = state.lock().unwrap();
            assert_eq!(st.output, vec![0xAA; 8], "写缓冲仍满，Pong 只能留在 tx");
            assert!(
                st.write_waker.is_some(),
                "返回 Pending 前必须登记写就绪 waker，否则没人唤醒读任务"
            );
            assert!(
                st.read_waker.is_some(),
                "写侧阻塞时仍必须 poll 底层读并登记读就绪 waker，否则对端回显写满后会互锁"
            );
        }

        // 对端把写缓冲读空（这里直接清空 mock 的 output，不触发任何 wake，
        // 也不调用 ws 的 write/flush —— 直接再 poll_read）。
        state.lock().unwrap().output.clear();

        // 第二次 poll：即使底层没有任何新字节可读，也必须先把 Pong 排空。
        let r =
            tokio::time::timeout(std::time::Duration::from_millis(200), ws.read(&mut buf)).await;
        assert!(r.is_err(), "只有 Pong、没有业务数据时读仍应 Pending：{r:?}");
        {
            let st = state.lock().unwrap();
            assert_eq!(
                st.output,
                build_frame(OP_PONG, b"hi", false),
                "Pong 必须在下一次 poll_read 里被排空，不能等无关的 write/flush"
            );
            assert!(!st.flushed, "整个过程不应依赖 poll_flush");
            assert!(
                st.read_waker.is_some(),
                "Pong 排空后等待业务数据时必须登记读就绪 waker"
            );
        }
    }

    /// Round 25：自动 Pong 队列必须有界（`pending_write_bytes` 不超过
    /// [`WRITE_BUFFER`] 加一个 Pong 帧）。
    ///
    /// 旧实现：对端只发 Ping、不读 Pong 时，一次 `poll_read` 会把整个 Ping 流
    /// 按 1:1 回成 Pong 全塞进 `tx`（4000 个 Ping → 503,904 字节，超过
    /// `WRITE_BUFFER` 的 262,144）。现在自动 Pong 把 tx 顶到软上限时读侧返回
    /// Pending（写就绪 waker 已登记），写侧排掉后再从 `raw` 续读。这里用每轮
    /// 只给 4 KiB 写额度的 mock 模拟读 Pong 很慢的对端，并校验全部 Pong 的
    /// 顺序、载荷无损以及 Ping 流之后的数据帧照常交付。
    #[test]
    fn auto_pong_queue_is_bounded_by_write_buffer_and_resumes_without_loss() {
        use std::sync::{Arc, Mutex};
        use std::task::Waker;

        struct MockState {
            input: Vec<u8>,
            output: Vec<u8>,
            budget: usize,
            write_waker: Option<Waker>,
            read_waker: Option<Waker>,
        }
        struct MockIo {
            state: Arc<Mutex<MockState>>,
        }
        impl AsyncRead for MockIo {
            fn poll_read(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                let mut st = self.state.lock().unwrap();
                if st.input.is_empty() {
                    st.read_waker = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                let n = st.input.len().min(buf.remaining());
                buf.put_slice(&st.input[..n]);
                st.input.drain(..n);
                Poll::Ready(Ok(()))
            }
        }
        impl AsyncWrite for MockIo {
            fn poll_write(
                self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                let mut st = self.state.lock().unwrap();
                if st.budget == 0 {
                    st.write_waker = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                let n = st.budget.min(buf.len());
                st.output.extend_from_slice(&buf[..n]);
                st.budget -= n;
                Poll::Ready(Ok(n))
            }
            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        const PINGS: usize = 4000;
        const PAYLOAD_LEN: usize = 125;
        // 服务端发出的未掩码 Pong：2 字节头 + 125 字节载荷（≤125，无扩展长度）。
        const MAX_PONG_FRAME: usize = 2 + PAYLOAD_LEN;

        let mut input = Vec::new();
        for i in 0..PINGS {
            let payload = vec![(i % 251) as u8; PAYLOAD_LEN];
            input.extend_from_slice(&build_frame(OP_PING, &payload, true));
        }
        let tail = b"data-after-ping-flood".to_vec();
        input.extend_from_slice(&build_frame(OP_BINARY, &tail, true));

        let state = Arc::new(Mutex::new(MockState {
            input,
            output: Vec::new(),
            budget: 4096,
            write_waker: None,
            read_waker: None,
        }));
        // 服务端视角：客户端发来的 Ping 带掩码；本端的 Pong 不带掩码。
        let mut ws = WsStream::new(
            MockIo {
                state: state.clone(),
            },
            false,
            Vec::new(),
        );
        let mut cx = Context::from_waker(Waker::noop());
        let mut buf = [0u8; 256];
        let mut got_tail = Vec::new();
        let mut pongs = 0usize;
        let mut max_pending = 0usize;
        let mut pauses = 0usize;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);

        loop {
            assert!(
                std::time::Instant::now() < deadline,
                "背压恢复循环没有进展（pongs={pongs}/{PINGS}）"
            );
            // 每轮最多让底层写 4 KiB：模拟读 Pong 很慢的对端。
            state.lock().unwrap().budget = 4096;
            let mut rb = ReadBuf::new(&mut buf);
            let r = Pin::new(&mut ws).poll_read(&mut cx, &mut rb);
            let filled = rb.filled().to_vec();
            let pending = ws.pending_write_bytes();
            max_pending = max_pending.max(pending);
            assert!(
                pending <= WRITE_BUFFER + MAX_PONG_FRAME,
                "自动 Pong 队列越界：{pending} > WRITE_BUFFER({WRITE_BUFFER}) + {MAX_PONG_FRAME}"
            );

            // 先把本轮已写出的 Pong 解出来并逐帧校验（输出可能因 4 KiB 额度在
            // 帧中间截断，take_frame 会留下残余，下一轮 poll_write 继续追加）。
            let mut out = std::mem::take(&mut state.lock().unwrap().output);
            while let Some((op, fin, body)) =
                take_frame(&mut out, true).expect("服务端发出的帧必须合法")
            {
                assert_eq!(op, OP_PONG, "服务端在这里只应自动回 Pong");
                assert!(fin, "Pong 必须是不分片的控制帧");
                let want = vec![(pongs % 251) as u8; PAYLOAD_LEN];
                assert_eq!(
                    body, want,
                    "第 {pongs} 个 Pong 的载荷/顺序必须与 Ping 一一对应"
                );
                pongs += 1;
            }
            state.lock().unwrap().output = out;

            match r {
                Poll::Ready(Ok(())) => {
                    if !filled.is_empty() {
                        got_tail.extend_from_slice(&filled);
                        assert!(
                            tail.starts_with(&got_tail),
                            "每次读取都必须返回完整帧数据的前缀"
                        );
                    }
                }
                Poll::Ready(Err(e)) => panic!("poll_read 出错：{e}"),
                Poll::Pending => {
                    if pending >= WRITE_BUFFER {
                        pauses += 1;
                        assert!(
                            state.lock().unwrap().write_waker.is_some(),
                            "因自动 Pong 背压返回 Pending 前必须登记写就绪 waker"
                        );
                    } else if pending == 0
                        && ws.raw.is_empty()
                        && state.lock().unwrap().input.is_empty()
                    {
                        break;
                    }
                }
            }
        }

        assert!(pauses > 0, "4000 个 Ping + 4 KiB 写额度必须触发读侧背压");
        assert!(
            max_pending <= WRITE_BUFFER + MAX_PONG_FRAME,
            "max pending_write_bytes={max_pending} 超过 WRITE_BUFFER + 一个 Pong 帧"
        );
        assert_eq!(pongs, PINGS, "4000 个 Pong 必须全部发出，不能丢也不能重复");
        assert_eq!(got_tail, tail, "背压恢复后数据帧不能丢");
        assert_eq!(ws.pending_write_bytes(), 0, "最终 tx 应排空");
        assert!(
            state.lock().unwrap().read_waker.is_some(),
            "读完 input 等待更多数据时必须登记读就绪 waker"
        );
    }

    /// Round 25：真实 `ws::accept`/`ws::connect` 上的 Ping 洪泛 + 延迟读 Pong。
    ///
    /// 对端先只发 4000 个 Ping（不读 Pong），服务端读侧必须在自动 Pong 队列达到
    /// `WRITE_BUFFER` 时暂停（而不是一次 poll_read 把 4000 个 Pong 全堆进 tx）；
    /// 对端开始读 Pong 后必须恢复并把 4000 个 Pong 全部送出，最后正常 EOF、
    /// 不出现读写互锁。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ping_flood_with_late_pong_reader_is_bounded_and_loses_no_pongs() {
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        const PINGS: usize = 4000;
        const PAYLOAD_LEN: usize = 125;
        const MAX_PONG_FRAME: usize = 2 + PAYLOAD_LEN;

        let (a, b) = tokio::io::duplex(4096);
        let srv = tokio::spawn(async move { accept(a).await.expect("ws accept") });
        let client = connect(b, "example.com", FRP_WS_PATH, &[])
            .await
            .expect("ws connect");
        let (mut client_rd, mut client_wr) = tokio::io::split(client.into_inner());

        let writer = tokio::spawn(async move {
            for i in 0..PINGS {
                let payload = vec![(i % 251) as u8; PAYLOAD_LEN];
                client_wr
                    .write_all(&build_frame(OP_PING, &payload, true))
                    .await
                    .expect("client ping write");
            }
            client_wr.shutdown().await.expect("client shutdown");
        });

        // 等服务端第一次观测到背压（Pending）后再开始读 Pong，保证旧实现会先在
        // 单次 poll_read 里把 4000 个 Pong 全堆进 tx。
        let (drain_tx, drain_rx) = tokio::sync::oneshot::channel::<()>();
        let reader = tokio::spawn(async move {
            drain_rx.await.expect("drain start signal");
            let mut raw = Vec::new();
            let mut got = Vec::new();
            let mut buf = [0u8; 8192];
            loop {
                let n = tokio::time::timeout(Duration::from_secs(15), client_rd.read(&mut buf))
                    .await
                    .expect("client pong read timed out")
                    .expect("client pong read failed");
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..n]);
                while let Some((op, fin, body)) =
                    take_frame(&mut raw, true).expect("服务端发出的帧必须合法")
                {
                    assert_eq!(op, OP_PONG, "服务端在这里只应自动回 Pong");
                    assert!(fin, "Pong 必须是不分片的控制帧");
                    got.push(body);
                }
            }
            got
        });

        let mut server = tokio::time::timeout(Duration::from_secs(5), srv)
            .await
            .expect("ws accept timed out")
            .expect("accept task panicked");
        let mut buf = [0u8; 1024];
        let mut drain_tx = Some(drain_tx);
        let mut paused = 0usize;
        let mut max_pending = 0usize;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        loop {
            assert!(
                tokio::time::Instant::now() < deadline,
                "读写互锁：服务端没有在 30s 内读到 EOF（paused={paused}）"
            );
            match tokio::time::timeout(Duration::from_millis(40), server.read(&mut buf)).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => panic!("Ping 洪泛不应产生业务数据，却读到 {n} 字节"),
                Ok(Err(e)) => panic!("server read failed: {e}"),
                Err(_) => {
                    let pending = server.pending_write_bytes();
                    max_pending = max_pending.max(pending);
                    assert!(
                        pending <= WRITE_BUFFER + MAX_PONG_FRAME,
                        "自动 Pong 队列越界：{pending} > WRITE_BUFFER({WRITE_BUFFER}) + {MAX_PONG_FRAME}"
                    );
                    if pending >= WRITE_BUFFER {
                        paused += 1;
                        if let Some(tx) = drain_tx.take() {
                            tx.send(()).expect("pong reader still alive");
                        }
                    }
                }
            }
        }

        assert!(
            paused > 0,
            "4000 个 Ping + 4096 字节 duplex 必须触发读侧背压"
        );
        assert!(
            max_pending <= WRITE_BUFFER + MAX_PONG_FRAME,
            "max pending_write_bytes={max_pending} 超过 WRITE_BUFFER + 一个 Pong 帧"
        );
        assert_eq!(
            server.pending_write_bytes(),
            0,
            "EOF 之前必须把全部 Pong 排空，不能带残留 Pong 报 EOF"
        );
        // 关掉服务端写方向，客户端 reader 才能读到 EOF；此时所有 Pong 都已写出。
        drop(server);

        let pongs = tokio::time::timeout(Duration::from_secs(10), reader)
            .await
            .expect("pong reader timed out")
            .expect("pong reader task panicked");
        assert_eq!(pongs.len(), PINGS, "4000 个 Ping 必须有 4000 个 Pong");
        for (i, body) in pongs.iter().enumerate() {
            assert_eq!(
                body.as_slice(),
                &vec![(i % 251) as u8; PAYLOAD_LEN],
                "第 {i} 个 Pong 的载荷/顺序不对"
            );
        }
        tokio::time::timeout(Duration::from_secs(10), writer)
            .await
            .expect("ping writer timed out")
            .expect("ping writer task panicked");
    }

    /// 路径里的字节必须原样穿过（含非 UTF-8 与 0x00）——
    /// frp 的载荷是 yamux 的裸字节流，任何"按文本处理"的实现都会坏在这里。
    #[tokio::test]
    async fn binary_payload_survives_including_invalid_utf8() {
        let (a, b) = tokio::io::duplex(64 * 1024);
        let srv = tokio::spawn(async move {
            let mut ws = accept(b).await.unwrap();
            let mut out = Vec::new();
            ws.read_to_end(&mut out).await.unwrap();
            out
        });
        let mut ws = connect(a, "h", FRP_WS_PATH, &[]).await.unwrap();
        use tokio::io::AsyncWriteExt;
        let payload: Vec<u8> = (0..=255u8).collect();
        ws.write_all(&payload).await.unwrap();
        ws.shutdown().await.unwrap();
        drop(ws);
        let got = tokio::time::timeout(std::time::Duration::from_secs(3), srv)
            .await
            .expect("不能卡住")
            .unwrap();
        assert_eq!(got, payload, "256 个字节（含非法 UTF-8 序列）必须原样到达");
    }

    /// 非 WebSocket 请求要被明确拒绝（回 400/405），而不是挂在那儿等。
    #[tokio::test]
    async fn plain_http_request_is_rejected() {
        let (a, b) = tokio::io::duplex(8192);
        let client = tokio::spawn(async move {
            let mut c = a;
            use tokio::io::AsyncWriteExt;
            c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
                .await
                .unwrap();
            let mut buf = vec![0u8; 256];
            let n = c.read(&mut buf).await.unwrap();
            String::from_utf8_lossy(&buf[..n]).to_string()
        });
        let e = accept(b)
            .await
            .expect_err("普通 HTTP 请求不该被当作 WebSocket");
        assert!(matches!(e, WsError::Handshake(_)), "应报握手失败：{e}");
        let resp = client.await.unwrap();
        assert!(
            resp.starts_with("HTTP/1.1 400"),
            "要回一个正经的 400：{resp}"
        );
    }

    /// Round 25：对端只发握手请求、不读响应时，101 / 错误页的写入都必须
    /// 受握手写超时约束，不能永久停在 `write_all` 上（对齐 `connWriteTimeout`）。
    #[tokio::test]
    async fn accept_write_timeout_bounds_silent_reader() {
        struct RequestThenStall {
            req: Vec<u8>,
        }
        impl AsyncRead for RequestThenStall {
            fn poll_read(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                if self.req.is_empty() {
                    return Poll::Pending;
                }
                let n = self.req.len().min(buf.remaining());
                buf.put_slice(&self.req[..n]);
                self.req.drain(..n);
                Poll::Ready(Ok(()))
            }
        }
        impl AsyncWrite for RequestThenStall {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Pending
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Pending
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Pending
            }
        }

        let handshake = b"GET /~!frp HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n\
            Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
            Sec-WebSocket-Version: 13\r\n\r\n";
        let plain = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n";
        for (name, req) in [("101", handshake.as_slice()), ("400", plain.as_slice())] {
            let started = std::time::Instant::now();
            let err = accept_with_write_timeout(
                RequestThenStall { req: req.to_vec() },
                Duration::from_millis(40),
            )
            .await
            .expect_err("客户端不读握手响应时必须超时");
            match err {
                WsError::Io(e) => {
                    assert_eq!(e.kind(), std::io::ErrorKind::TimedOut, "{name}: {e}")
                }
                other => panic!("{name}: 应报告握手写超时，实际：{other}"),
            }
            assert!(
                started.elapsed() < Duration::from_secs(2),
                "{name}: 实际耗时 {:?}，写超时未生效",
                started.elapsed()
            );
        }
    }

    /// 响应不是 101 时客户端要报错并带上状态码 —— 不然排查时只有 "connection closed"。
    #[tokio::test]
    async fn client_rejects_non_101_response() {
        let (a, b) = tokio::io::duplex(8192);
        tokio::spawn(async move {
            let mut s = b;
            use tokio::io::AsyncWriteExt;
            s.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        });
        let e = connect(a, "h", FRP_WS_PATH, &[])
            .await
            .expect_err("应当失败");
        match e {
            WsError::Handshake(m) => assert!(m.contains("404"), "错误里要带状态码：{m}"),
            other => panic!("应当是握手错误，实际 {other}"),
        }
    }

    /// 服务端回错 Accept 时客户端必须拒绝 —— 否则可能把明文网站当成隧道。
    #[tokio::test]
    async fn client_rejects_wrong_accept_key() {
        let (a, b) = tokio::io::duplex(8192);
        tokio::spawn(async move {
            let mut s = b;
            use tokio::io::AsyncReadExt;
            use tokio::io::AsyncWriteExt;
            let mut buf = vec![0u8; 512];
            let _ = s.read(&mut buf).await.unwrap();
            s.write_all(
                b"HTTP/1.1 101 Switching Protocols\r\n\
                  Upgrade: websocket\r\nConnection: Upgrade\r\n\
                  Sec-WebSocket-Accept: wrongwrongwrong=\r\n\r\n",
            )
            .await
            .unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        });
        assert!(connect(a, "h", FRP_WS_PATH, &[]).await.is_err());
    }

    /// 读出客户端握手请求头，并用其中的 key 回一个正确的 101。
    async fn read_handshake_and_accept<S>(stream: &mut S) -> String
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        use tokio::io::AsyncWriteExt;

        let mut buf = Vec::new();
        let head_end = loop {
            if let Some(i) = find_head_end(&buf) {
                break i + 4;
            }
            let mut chunk = [0u8; 1024];
            let n = stream.read(&mut chunk).await.unwrap();
            assert!(
                n > 0,
                "客户端在请求头发完前断开：{:?}",
                String::from_utf8_lossy(&buf)
            );
            buf.extend_from_slice(&chunk[..n]);
        };
        let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
        let key = header_value(&head, "sec-websocket-key")
            .expect("客户端必须发 Sec-WebSocket-Key")
            .trim();
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Accept: {}\r\n\r\n",
            accept_key(key)
        );
        stream.write_all(resp.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();
        head
    }

    /// 修复 Round 21：`ws::connect` 此前完全不发 `Origin`。官方 frps v0.72.1 的
    /// WebSocket 入口是 `x/net/websocket.Handler`，内置 `checkOrigin` 会拒绝没有
    /// Origin 的升级请求（403）；官方 frpc 发的是 `Origin: http://<uri.Host>`
    /// （`pkg/util/net/dial.go` 的 `DialHookWebsocket`，wss 也用 http scheme）。
    #[tokio::test]
    async fn client_sends_official_style_origin() {
        let (a, b) = tokio::io::duplex(8192);
        let server = tokio::spawn(async move {
            let mut s = b;
            read_handshake_and_accept(&mut s).await
        });
        let _ws = connect(a, "frp.example.com:7000", FRP_WS_PATH, &[])
            .await
            .expect("带 Origin 的升级应当成功");
        let head = server.await.unwrap();
        assert_eq!(
            header_value(&head, "origin").map(str::trim),
            Some("http://frp.example.com:7000"),
            "Origin 必须与官方 frpc 一致（http:// + authority）：\n{head}"
        );
        assert_eq!(
            header_value(&head, "host").map(str::trim),
            Some("frp.example.com:7000"),
            "Host 不能被 Origin 改动：\n{head}"
        );
        assert!(header_contains(&head, "upgrade", "websocket"));
        assert!(header_contains(&head, "connection", "upgrade"));
        assert_eq!(
            header_value(&head, "sec-websocket-version").map(str::trim),
            Some("13")
        );
        assert!(header_value(&head, "sec-websocket-key").is_some());
        assert_eq!(
            head.to_ascii_lowercase().matches("\r\norigin:").count(),
            1,
            "默认请求只应有一个 Origin：\n{head}"
        );
    }

    /// 调用方通过 `extra` 显式给了 Origin 时必须原样保留（不能和默认值重复），
    /// 其余自定义头也要照发。
    #[tokio::test]
    async fn client_preserves_explicit_origin_and_extra_headers() {
        let (a, b) = tokio::io::duplex(8192);
        let server = tokio::spawn(async move {
            let mut s = b;
            read_handshake_and_accept(&mut s).await
        });
        let _ws = connect(
            a,
            "ws.example.com",
            FRP_WS_PATH,
            &[
                ("origin", "https://panel.example.com"),
                ("Authorization", "Bearer test-token"),
            ],
        )
        .await
        .expect("调用方自带 Origin 的升级应当成功");
        let head = server.await.unwrap();
        assert_eq!(
            header_value(&head, "origin").map(str::trim),
            Some("https://panel.example.com"),
            "显式 Origin 必须原样发出：\n{head}"
        );
        assert_eq!(
            header_value(&head, "authorization").map(str::trim),
            Some("Bearer test-token"),
            "其他自定义头必须保留：\n{head}"
        );
        assert_eq!(
            head.to_ascii_lowercase().matches("\r\norigin:").count(),
            1,
            "不得再补一个默认 Origin：\n{head}"
        );
    }

    /// `Origin` 的 scheme 固定是 http（wss 也是），且整串小写 —— 与官方
    /// `DialHookWebsocket` + `x/net/websocket` 的写出行为一致。
    #[test]
    fn default_origin_matches_official_client() {
        assert_eq!(
            default_origin("frp.example.com:7000"),
            "http://frp.example.com:7000"
        );
        assert_eq!(
            default_origin("FRP.Example.COM:443"),
            "http://frp.example.com:443"
        );
        assert_eq!(default_origin("[::1]:7000"), "http://[::1]:7000");
    }

    /// 大负载（超过 16 位长度）也要能来回，这条覆盖 yamux 分片尺寸。
    #[tokio::test]
    async fn large_payload_over_64k_roundtrip() {
        let (a, b) = tokio::io::duplex(1024 * 1024);
        let srv = tokio::spawn(async move {
            let mut ws = accept(b).await.unwrap();
            let mut out = vec![0u8; 200_000];
            ws.read_exact(&mut out).await.unwrap();
            out
        });
        let mut ws = connect(a, "h", FRP_WS_PATH, &[]).await.unwrap();
        use tokio::io::AsyncWriteExt;
        let payload: Vec<u8> = (0..200_000usize).map(|i| (i % 251) as u8).collect();
        ws.write_all(&payload).await.unwrap();
        ws.flush().await.unwrap();
        let got = tokio::time::timeout(std::time::Duration::from_secs(5), srv)
            .await
            .expect("不能卡住")
            .unwrap();
        assert_eq!(got, payload);
    }

    /// （L9）：控制帧载荷必须 ≤125 字节（RFC 6455 §5.5）。
    ///
    /// 不检查的后果：对端发一个 16 MiB 的 Ping，我们会**原样回一个 16 MiB 的
    /// Pong** —— 而 `tx` 队列没有独立上限，属廉价的放大型 DoS。
    #[test]
    fn 控制帧载荷不得超过_125() {
        assert_eq!(MAX_CONTROL_PAYLOAD, 125);

        // 造一个带掩码的 PING 帧，载荷长度可控
        let make = |op: u8, len: usize| -> Vec<u8> {
            let mut v = vec![0x80 | op];
            if len < 126 {
                v.push(0x80 | len as u8);
            } else if len <= u16::MAX as usize {
                v.push(0x80 | 126);
                v.extend_from_slice(&(len as u16).to_be_bytes());
            } else {
                v.push(0x80 | 127);
                v.extend_from_slice(&(len as u64).to_be_bytes());
            }
            v.extend_from_slice(&[0, 0, 0, 0]); // 掩码键
            v.extend(std::iter::repeat_n(0u8, len));
            v
        };

        // 125 字节：合法
        let mut ok = make(OP_PING, 125);
        assert!(
            take_frame(&mut ok, false).is_ok(),
            "125 字节的控制帧应当允许"
        );

        // 126 字节：必须拒绝
        let mut bad = make(OP_PING, 126);
        let e = take_frame(&mut bad, false).unwrap_err();
        assert!(
            format!("{e:?}").contains("125"),
            "错误信息应点明 125 上限：{e:?}"
        );

        // PONG / CLOSE 同理
        assert!(
            take_frame(&mut make(OP_PONG, 126), false).is_err(),
            "PONG 也要限"
        );
        assert!(
            take_frame(&mut make(OP_CLOSE, 126), false).is_err(),
            "CLOSE 也要限"
        );

        // 数据帧不受这条限制（只受 MAX_FRAME）
        let mut data = make(OP_BINARY, 126);
        assert!(
            take_frame(&mut data, false).is_ok(),
            "数据帧不该被 125 限制误伤"
        );
    }

    // ------------------------------------------------------------------
    // 掩码位的方向性校验（RFC 6455 §5.1 两个 MUST）
    // ------------------------------------------------------------------

    /// 造一个可控掩码位的帧。
    fn frame_with_mask(op: u8, payload: &[u8], masked: bool) -> Vec<u8> {
        let mut v = vec![0x80 | op];
        let n = payload.len();
        let mask_bit = if masked { 0x80 } else { 0 };
        if n < 126 {
            v.push(mask_bit | n as u8);
        } else {
            v.push(mask_bit | 126);
            v.extend_from_slice(&(n as u16).to_be_bytes());
        }
        if masked {
            v.extend_from_slice(&[0, 0, 0, 0]);
            v.extend_from_slice(payload);
        } else {
            v.extend_from_slice(payload);
        }
        v
    }

    /// **服务端视角**收到未掩码的客户端帧必须报错。
    ///
    /// 修复前它被照常处理（实弹：未掩码的 Login 帧收到了 LoginResp）。
    #[test]
    fn 服务端必须拒绝未掩码的客户端帧() {
        let mut unmasked = frame_with_mask(OP_BINARY, b"hello", false);
        let e = take_frame(&mut unmasked, false)
            .expect_err("未掩码的客户端帧必须被拒（RFC 6455 §5.1 MUST）");
        assert!(
            format!("{e:?}").contains("掩码"),
            "错误要说清是掩码问题：{e:?}"
        );

        // 对照：带掩码的照常解出来
        let mut masked = frame_with_mask(OP_BINARY, b"hello", true);
        let (op, _fin, got) = take_frame(&mut masked, false)
            .expect("带掩码应当能解")
            .expect("应当解出一帧");
        assert_eq!(op, OP_BINARY);
        assert_eq!(got, b"hello", "掩码要正确异或回来");
    }

    /// 反向：**客户端视角**收到带掩码的服务端帧也必须报错。
    #[test]
    fn 客户端必须拒绝带掩码的服务端帧() {
        let mut masked = frame_with_mask(OP_BINARY, b"hi", true);
        let e = take_frame(&mut masked, true)
            .expect_err("服务端发来的帧不该带掩码（RFC 6455 §5.1 MUST）");
        assert!(format!("{e:?}").contains("掩码"), "{e:?}");

        // 对照：不带掩码的照常解出来
        let mut clean = frame_with_mask(OP_BINARY, b"hi", false);
        let (_, _, got) = take_frame(&mut clean, true)
            .expect("不带掩码应当能解")
            .expect("应当解出一帧");
        assert_eq!(got, b"hi");
    }

    // ------------------------------------------------------------------
    // 帧中途 EOF 的截断处理（Round 9）
    // ------------------------------------------------------------------

    /// 客户端发来的**带掩码**帧在载荷中途被截断（随后底层 EOF）：
    /// 已收到的那部分载荷必须解掩码后交付，不能连整帧一起丢掉。
    #[tokio::test]
    async fn truncated_masked_client_frame_delivers_received_payload_before_eof() {
        use tokio::io::AsyncWriteExt;

        let payload = b"client-masked-truncated-payload".to_vec();
        let frame = build_frame(OP_BINARY, &payload, true);
        let cut = frame.len() - 7;
        assert!(cut > 6, "至少应保留完整帧头 + 掩码键 + 部分载荷");

        let (mut raw_client, server_io) = tokio::io::duplex(64 * 1024);
        raw_client.write_all(&frame[..cut]).await.unwrap();
        drop(raw_client); // 底层 EOF

        let mut server = WsStream::new(server_io, false, Vec::new());
        let mut got = Vec::new();
        server
            .read_to_end(&mut got)
            .await
            .expect("截断帧必须交付已收到的载荷，而不是报 EOF 丢掉");
        assert_eq!(
            got,
            &payload[..payload.len() - 7],
            "带掩码的客户端帧：已收到的字节必须按掩码键正确还原"
        );
    }

    /// 反方向：服务端发来的**未掩码**帧被截断，客户端也必须先交付部分载荷再 EOF。
    #[tokio::test]
    async fn truncated_unmasked_server_frame_delivers_received_payload_before_eof() {
        use tokio::io::AsyncWriteExt;

        let payload = b"server-unmasked-truncated-payload".to_vec();
        let frame = build_frame(OP_BINARY, &payload, false);
        let cut = frame.len() - 5;

        let (mut raw_server, client_io) = tokio::io::duplex(64 * 1024);
        raw_server.write_all(&frame[..cut]).await.unwrap();
        drop(raw_server);

        let mut client = WsStream::new(client_io, true, Vec::new());
        let mut got = Vec::new();
        client
            .read_to_end(&mut got)
            .await
            .expect("截断帧必须交付已收到的载荷");
        assert_eq!(got, &payload[..payload.len() - 5]);
    }

    /// 完整帧后面的**下一个**帧被截断时，两条帧的数据都要保留。
    #[tokio::test]
    async fn complete_frame_followed_by_truncated_frame_keeps_both() {
        use tokio::io::AsyncWriteExt;

        let first = b"complete-frame".to_vec();
        let second = b"truncated-second-frame".to_vec();
        let mut raw = build_frame(OP_BINARY, &first, true);
        let second_frame = build_frame(OP_BINARY, &second, true);
        let cut = second_frame.len() - 4;
        raw.extend_from_slice(&second_frame[..cut]);

        let (mut raw_client, server_io) = tokio::io::duplex(64 * 1024);
        raw_client.write_all(&raw).await.unwrap();
        drop(raw_client);

        let mut server = WsStream::new(server_io, false, Vec::new());
        let mut got = Vec::new();
        server.read_to_end(&mut got).await.unwrap();
        let mut want = first.clone();
        want.extend_from_slice(&second[..second.len() - 4]);
        assert_eq!(got, want, "完整帧与截断帧的已收到载荷都不能丢");
    }

    /// 截断在帧头 / 掩码键里（拿不到任何载荷字节）或控制帧被截断时，
    /// 不能静默当正常 EOF；必须以 InvalidData 上报。
    #[tokio::test]
    async fn truncated_header_is_invalid_data_not_silent_eof() {
        use tokio::io::AsyncWriteExt;

        let payload = b"no-payload-bytes-received".to_vec();
        let masked = build_frame(OP_BINARY, &payload, true);
        // 4 字节：通用帧头 2 字节 + 掩码键只到了一半。
        let header_only = &masked[..4];
        let (mut raw_client, server_io) = tokio::io::duplex(64 * 1024);
        raw_client.write_all(header_only).await.unwrap();
        drop(raw_client);
        let mut server = WsStream::new(server_io, false, Vec::new());
        let err = server
            .read_to_end(&mut Vec::new())
            .await
            .expect_err("帧头被截断必须报错，不能静默 EOF");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "{err}");

        // 完整帧头 + 掩码键但载荷 0 字节（截断在载荷之前）。
        let header_and_mask = &masked[..6];
        let (mut raw_client, server_io) = tokio::io::duplex(64 * 1024);
        raw_client.write_all(header_and_mask).await.unwrap();
        drop(raw_client);
        let mut server = WsStream::new(server_io, false, Vec::new());
        let err = server
            .read_to_end(&mut Vec::new())
            .await
            .expect_err("一字节载荷都没收到时不能静默 EOF");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "{err}");

        // 控制帧（Ping）被截断：虽然没有业务载荷，也必须报 InvalidData。
        let mut ping = build_frame(OP_PING, b"ping", true);
        ping.truncate(ping.len() - 1);
        let (mut raw_client, server_io) = tokio::io::duplex(64 * 1024);
        raw_client.write_all(&ping).await.unwrap();
        drop(raw_client);
        let mut server = WsStream::new(server_io, false, Vec::new());
        let err = server
            .read_to_end(&mut Vec::new())
            .await
            .expect_err("截断的控制帧必须报错");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData, "{err}");
    }

    // ------------------------------------------------------------------
    // Round 21 extra x01-outbox：写进度 / 超大数据分帧
    // ------------------------------------------------------------------

    /// 只在 `budget` 字节额度内接受的写端：额度耗尽就 Pending（模拟慢上行）。
    /// 外层测试可以随时给 `budget` 充值，再 poll 验证 `WsStream` 是否把底层
    /// 排掉的字节如实暴露成下一次 `poll_write` 可接受的新数据。
    struct BudgetWriter {
        state: std::sync::Arc<std::sync::Mutex<BudgetState>>,
    }

    struct BudgetState {
        output: Vec<u8>,
        /// 还能写进底层流的字节数。
        budget: usize,
        /// 额度充足时每次 poll_write 最多接受多少；0 = 不限。
        per_call: usize,
        /// 额度耗尽时登记写就绪 waker。
        write_waker: Option<std::task::Waker>,
    }

    impl AsyncWrite for BudgetWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let mut st = self.state.lock().unwrap();
            let mut cap = st.budget;
            if st.per_call > 0 {
                cap = cap.min(st.per_call);
            }
            if cap == 0 {
                st.write_waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
            let n = cap.min(buf.len());
            st.output.extend_from_slice(&buf[..n]);
            st.budget -= n;
            Poll::Ready(Ok(n))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// `poll_write` 必须报告部分写（≤ [`WRITE_CHUNK`]），并且只有底层真的排掉
    /// 数据后下一次 `poll_write` 才会再接受新字节。
    ///
    /// 旧实现一次接受整个 1 MiB 并返回 `Ok(len)`，`poll_outbox` 的
    /// `buffered_output_remaining()` 立刻归零，注册循环的 `write_stall` 看不到
    /// 后续 flush 的持续进展（x01-outbox 的 400ms 误报根因）。
    #[test]
    fn poll_write_caps_bytes_and_reports_drain_progress() {
        use std::task::Waker;

        let state = std::sync::Arc::new(std::sync::Mutex::new(BudgetState {
            output: Vec::new(),
            budget: 128 * 1024,
            per_call: 128 * 1024,
            write_waker: None,
        }));
        let mut ws = WsStream::new(
            BudgetWriter {
                state: state.clone(),
            },
            true,
            Vec::new(),
        );
        let buf = vec![0xA5u8; 1024 * 1024];
        let mut off = 0usize;
        let mut cx = Context::from_waker(Waker::noop());

        loop {
            match Pin::new(&mut ws).poll_write(&mut cx, &buf[off..]) {
                Poll::Ready(Ok(n)) => {
                    assert!(n > 0, "Ready(Ok(0)) 会让 poll_outbox 报 WriteZero");
                    assert!(
                        n <= WRITE_CHUNK,
                        "单次 poll_write 最多只能接受 {WRITE_CHUNK} 字节，实际 {n}"
                    );
                    off += n;
                    assert!(off < buf.len(), "1 MiB 数据不该在一次调用里被全部接受");
                }
                Poll::Ready(Err(e)) => panic!("poll_write 出错：{e}"),
                Poll::Pending => break,
            }
        }
        assert_eq!(
            state.lock().unwrap().output.len(),
            128 * 1024,
            "底层额度耗尽后，WsStream 最多只能把 128 KiB 交给底层"
        );
        assert!(
            state.lock().unwrap().write_waker.is_some(),
            "队列满返回 Pending 前必须登记写就绪 waker"
        );

        // 模拟底层 socket 又排掉 4 KiB：不调用 flush，只充值额度再 poll_write。
        // 旧实现里 outbox 早已一次吞完，这里不会再接受新字节；修复后 drain
        // 腾出的空间会立刻变成新的部分写，outbox 剩余量随之前进。
        state.lock().unwrap().budget += 4096;
        let before = buf.len() - off;
        match Pin::new(&mut ws).poll_write(&mut cx, &buf[off..]) {
            Poll::Ready(Ok(n)) => {
                assert!(
                    n >= 4096,
                    "底层新排出 4 KiB 后，至少应能再接受 4 KiB 的新数据，实际 {n}"
                );
                off += n;
            }
            other => panic!("充值额度后应能继续接受数据，实际 {other:?}"),
        }
        assert!(
            buf.len() - off < before,
            "outbox（未交给 WsStream 的字节数）必须随 drain 进展下降：{before} -> {}",
            buf.len() - off
        );
        assert!(off < buf.len(), "此时仍应是部分写，而不是一次吞完");
    }

    /// > [`MAX_FRAME`]（16 MiB）的一整块输入必须被拆成多个 ≤ [`WRITE_CHUNK`]
    /// 的合法 WebSocket 帧；旧实现会合成一个 16 MiB+ 的单帧，FrpX 服务端按
    /// `MAX_FRAME` 直接拒收（x01-outbox 的第二个后果）。
    #[tokio::test]
    async fn oversized_write_is_split_into_frames_below_max_frame() {
        use tokio::io::AsyncWriteExt;

        let state = std::sync::Arc::new(std::sync::Mutex::new(BudgetState {
            output: Vec::new(),
            budget: usize::MAX / 4,
            per_call: 0,
            write_waker: None,
        }));
        let mut ws = WsStream::new(
            BudgetWriter {
                state: state.clone(),
            },
            true,
            Vec::new(),
        );
        let payload: Vec<u8> = (0..(MAX_FRAME + 123)).map(|i| (i % 251) as u8).collect();
        ws.write_all(&payload).await.unwrap();
        ws.flush().await.unwrap();

        let mut rest = std::mem::take(&mut state.lock().unwrap().output);
        let mut decoded = Vec::with_capacity(payload.len());
        let mut frames = 0usize;
        while let Some((op, fin, body)) =
            take_frame(&mut rest, false).expect("客户端发出的帧必须合法")
        {
            assert_eq!(op, OP_BINARY);
            assert!(fin, "每个数据帧都应带 FIN");
            assert!(
                body.len() <= WRITE_CHUNK,
                "单帧载荷 {} 超过 WRITE_CHUNK {WRITE_CHUNK}",
                body.len()
            );
            assert!(body.len() <= MAX_FRAME, "单帧载荷不能超过 MAX_FRAME");
            decoded.extend_from_slice(&body);
            frames += 1;
        }
        assert!(rest.is_empty(), "解析后不应有残余字节");
        assert!(frames > 1, "16 MiB+ 的输入必须拆成多帧，实际 {frames} 帧");
        assert_eq!(decoded, payload, "拆帧后的字节流必须逐字节无损");
    }

    /// 慢但持续有进展的上行必须让 outbox 剩余量持续下降。
    ///
    /// 复刻 x01-outbox 的注册场景：初始 outbox ≈3.84 MB、底层每 50 ms 只能
    /// 写 128 KiB、write_stall=400 ms。旧实现第一次 `poll_write` 就把整份
    /// outbox 报成已消费（remaining=0），之后 `poll_flush` 的慢速排空不再体现
    /// 为 outbox 进展 → 会话误报「没有写入进展」。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn slow_uplink_still_reports_outbox_progress_within_write_stall() {
        use std::future::Future;
        use std::time::Duration;

        const PER_TICK: usize = 128 * 1024;
        const TICK: Duration = Duration::from_millis(50);
        const WRITE_STALL: Duration = Duration::from_millis(400);
        let outbox: Vec<u8> = vec![0x5A; 64 * 60_000];

        /// 底层每 `interval` 最多写 `per_tick` 字节，预算耗尽就 Pending。
        struct RateLimitedWriter<S> {
            inner: S,
            budget: usize,
            per_tick: usize,
            interval: Duration,
            next: Option<Pin<Box<tokio::time::Sleep>>>,
        }
        impl<S> RateLimitedWriter<S> {
            fn new(inner: S, per_tick: usize, interval: Duration) -> Self {
                Self {
                    inner,
                    budget: per_tick,
                    per_tick,
                    interval,
                    next: None,
                }
            }
        }
        impl<S: AsyncRead + Unpin> AsyncRead for RateLimitedWriter<S> {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_read(cx, buf)
            }
        }
        impl<S: AsyncWrite + Unpin> AsyncWrite for RateLimitedWriter<S> {
            fn poll_write(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                let this = self.as_mut().get_mut();
                if this.budget == 0 {
                    if this.next.is_none() {
                        this.next = Some(Box::pin(tokio::time::sleep(this.interval)));
                    }
                    if this.next.as_mut().unwrap().as_mut().poll(cx).is_pending() {
                        return Poll::Pending;
                    }
                    this.next = None;
                    this.budget = this.per_tick;
                }
                let n = buf.len().min(this.budget);
                match Pin::new(&mut this.inner).poll_write(cx, &buf[..n]) {
                    Poll::Ready(Ok(k)) => {
                        this.budget -= k;
                        Poll::Ready(Ok(k))
                    }
                    other => other,
                }
            }

            fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_flush(cx)
            }

            fn poll_shutdown(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
            ) -> Poll<io::Result<()>> {
                Pin::new(&mut self.inner).poll_shutdown(cx)
            }
        }

        let (client_raw, server_raw) = tokio::io::duplex(256 * 1024);
        let expect_len = outbox.len();
        let server = tokio::spawn(async move {
            let mut server_ws = accept(server_raw).await.expect("服务端 WS 升级");
            let mut got = vec![0u8; expect_len];
            server_ws
                .read_exact(&mut got)
                .await
                .expect("服务端读完 outbox");
            got
        });
        let slow = RateLimitedWriter::new(client_raw, PER_TICK, TICK);
        let mut ws = connect(slow, "127.0.0.1:7000", FRP_WS_PATH, &[])
            .await
            .expect("客户端 WS 升级");

        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut pos = 0usize;
        let mut last_progress = tokio::time::Instant::now();
        loop {
            let before = outbox.len() - pos;
            while pos < outbox.len() {
                match Pin::new(&mut ws).poll_write(&mut cx, &outbox[pos..]) {
                    Poll::Ready(Ok(n)) => {
                        assert!(n > 0);
                        assert!(n <= WRITE_CHUNK, "单次接受 {n} 超过 WRITE_CHUNK");
                        pos += n;
                    }
                    Poll::Ready(Err(e)) => panic!("poll_write 出错：{e}"),
                    Poll::Pending => break,
                }
            }
            let mut drained = false;
            if pos == outbox.len() {
                match Pin::new(&mut ws).poll_flush(&mut cx) {
                    Poll::Ready(Ok(())) => drained = true,
                    Poll::Ready(Err(e)) => panic!("poll_flush 出错：{e}"),
                    Poll::Pending => {}
                }
            }
            if drained || outbox.len() - pos < before {
                last_progress = tokio::time::Instant::now();
            }
            if drained {
                break;
            }
            let stalled = last_progress.elapsed();
            assert!(
                stalled <= WRITE_STALL,
                "底层持续有写进展，却 {stalled:?} 没有 outbox 进度（pos {pos}/{}）",
                outbox.len()
            );
            tokio::time::sleep(Duration::from_millis(1)).await;
        }

        let got = tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("服务端不能卡住")
            .expect("服务端任务 panic");
        assert_eq!(got, outbox, "慢上行下字节流必须无损送达");
    }

    /// Round 22 / v05-ws-origin-outbox：写侧背压时 `poll_read` 仍必须尝试读对端。
    ///
    /// 复刻 ws + tcpMux=false 的注册死锁：客户端还有几 MB 的 `NewProxy` outbox
    /// 堵在 `WsStream::tx`，底层写缓冲已满；服务端此刻正阻塞在回写 60 KB 的
    /// `NewProxyResp` 上（对端发送缓冲也满了）。旧 `poll_read` 看到 `tx` 非空
    /// 且 `poll_drain` Pending 就直接返回 Pending，永远不 poll 底层读 —— 客户
    /// 端不读，服务端不读，两个方向同时停住。这里用 duplex 背靠背写满接收
    /// 缓冲，双方都必须能完成。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn poll_read_makes_progress_while_write_side_is_backpressured() {
        use std::time::Duration;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        const OUTBOX: usize = 1024 * 1024;
        const RESPONSE: usize = 512 * 1024;

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let outbox: Vec<u8> = (0..OUTBOX).map(|i| (i % 251) as u8).collect();
        let response: Vec<u8> = (0..RESPONSE).map(|i| (i % 241) as u8).collect();

        let expect_outbox = outbox.clone();
        let server_response = response.clone();
        let server = tokio::spawn(async move {
            let mut server = WsStream::new(server_io, false, Vec::new());
            // 对端先写响应（对应服务端回显 NewProxyResp），把客户端读侧的
            // 接收缓冲填满；此时服务端还没开始读客户端的 outbox。
            server
                .write_all(&server_response)
                .await
                .expect("服务端写回显");
            server.flush().await.expect("服务端刷新回显");
            let mut got = vec![0u8; expect_outbox.len()];
            server
                .read_exact(&mut got)
                .await
                .expect("服务端读客户端 outbox");
            assert_eq!(got, expect_outbox, "反向字节流必须逐字节无损");
            let mut close_probe = [0u8; 1];
            let n = server
                .read(&mut close_probe)
                .await
                .expect("服务端等待客户端关闭");
            assert_eq!(n, 0, "客户端 shutdown 后服务端应读到 EOF");
        });

        // 用 split + join 让读写两半分别获得调度；手写单线程 poll 循环在测试
        // 并行/繁忙时可能错过唤醒，造成测试自身假死锁（生产 async 调用不会）。
        let client = WsStream::new(client_io, true, Vec::new());
        let (mut reader, mut writer) = tokio::io::split(client);
        let client_outbox = outbox.clone();
        let (_, got_result) = tokio::time::timeout(Duration::from_secs(10), async {
            let write = async {
                writer
                    .write_all(&client_outbox)
                    .await
                    .expect("客户端写 outbox");
                writer.shutdown().await.expect("客户端关闭写侧");
            };
            let read = async {
                let mut got = Vec::with_capacity(response.len());
                reader
                    .read_to_end(&mut got)
                    .await
                    .expect("客户端读 response");
                got
            };
            tokio::join!(write, read)
        })
        .await
        .expect("写侧背压时读写应完成（读写互锁）");
        assert_eq!(got_result, response, "对端响应必须逐字节无损");
        tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("服务端不能卡住")
            .expect("服务端任务 panic");
    }

    /// 长时间饱和写（`tx` 永远排不到空）时，已经写出去的 `tx` 前缀必须回收；
    /// 否则 `tx` 这个 `Vec` 会按累计写入量无限增长（慢上行内存无界）。
    #[test]
    fn sustained_backpressure_compacts_drained_tx_prefix() {
        use std::sync::{Arc, Mutex};
        use std::task::Waker;

        const TOTAL: usize = 4 * 1024 * 1024;
        const PER_TICK: usize = 16 * 1024;
        // 软上限 + 两次最多一次 WRITE_CHUNK 的追加（含帧头 + 已写但未压缩的前缀）。
        const MAX_TX_LEN: usize = WRITE_BUFFER + 2 * WRITE_CHUNK + 64;

        let state = Arc::new(Mutex::new(BudgetState {
            output: Vec::new(),
            budget: PER_TICK,
            per_call: PER_TICK,
            write_waker: None,
        }));
        let mut ws = WsStream::new(
            BudgetWriter {
                state: state.clone(),
            },
            true,
            Vec::new(),
        );
        let payload: Vec<u8> = (0..TOTAL).map(|i| (i % 251) as u8).collect();
        let mut off = 0usize;
        let mut cx = Context::from_waker(Waker::noop());
        let mut max_tx_len = 0usize;

        while off < payload.len() {
            while off < payload.len() {
                match Pin::new(&mut ws).poll_write(&mut cx, &payload[off..]) {
                    Poll::Ready(Ok(n)) => {
                        assert!(n > 0);
                        off += n;
                    }
                    Poll::Ready(Err(e)) => panic!("poll_write 出错：{e}"),
                    Poll::Pending => break,
                }
            }
            max_tx_len = max_tx_len.max(ws.tx.len());
            assert!(
                ws.tx.len() <= MAX_TX_LEN,
                "tx 已写出的前缀必须被回收，否则慢上行内存随累计写入量无界增长：tx.len()={}，off={off}/{TOTAL}",
                ws.tx.len()
            );
            // 每次只补一小段额度：tx 始终非空，已写前缀若不压缩就会一直残留。
            state.lock().unwrap().budget += PER_TICK;
        }
        assert!(max_tx_len <= MAX_TX_LEN);

        // 收尾：放开额度，排空并校验帧流无损。
        {
            let mut st = state.lock().unwrap();
            st.per_call = 0;
            st.budget = usize::MAX / 4;
        }
        loop {
            match Pin::new(&mut ws).poll_flush(&mut cx) {
                Poll::Ready(Ok(())) => break,
                Poll::Ready(Err(e)) => panic!("poll_flush 出错：{e}"),
                Poll::Pending => {}
            }
        }
        let mut rest = std::mem::take(&mut state.lock().unwrap().output);
        let mut decoded = Vec::with_capacity(TOTAL);
        while let Some((op, _fin, body)) = take_frame(&mut rest, false).expect("客户端帧必须合法")
        {
            assert_eq!(op, OP_BINARY);
            assert!(body.len() <= WRITE_CHUNK);
            decoded.extend_from_slice(&body);
        }
        assert!(rest.is_empty(), "解析后不应有残余字节");
        assert_eq!(decoded, payload, "分帧写出的字节流必须无损");
    }
}
