//! 极简 HTTP/1.1 服务端工具。
//!
//! 只实现内置面板需要的那一小块：读一条请求、解 Basic Auth、发一条响应。
//! **刻意不引 HTTP 框架** —— 整个项目只有两个进程内的管理面板，
//! 为它们拖进 hyper + tower + http-body 一整条依赖链不划算，
//! 而这一小块的代码量比那些依赖的 `Cargo.lock` 行数还少。
//!
//! # 三个踩过的坑，改的时候别踩回去
//!
//! 1. **必须按 `Content-Length` 把请求体读全，而且只能读声明的那么多**。
//!    只读到 `\r\n\r\n` 就收手的话，跨 TCP 段过来的请求体会被截断（JSON 解析
//!    莫名失败）；更糟的是我们没读完就关 socket，内核回的是 **RST 而不是
//!    FIN** —— Windows 上客户端连已经写出来的响应都收不到，表现为"面板明明
//!    回了 401，我却只看到连接被重置"。反过来，把 `\r\n\r\n` 之后的**全部**
//!    字节都当 body（旧实现）会把多出来的字节/流水线请求一起交给 JSON 解析器
//!    —— `Content-Length: 0` 也能把 76 字节 JSON 执行掉。现在 `body` 精确等于
//!    分帧结果：CL 只取 n 字节、重复 CL 必须一致、`Transfer-Encoding: chunked`
//!    按块解码（同时带 CL 时以 TE 为准），非法/超限分帧回 400/413/431。
//!    详见 [`read_request`] 的规则说明。
//! 2. **Basic Auth 要连密码一起比**，只比用户名等于把面板敞开；而且必须**定长比较**，
//!    否则能通过响应耗时逐字节把密码试出来。
//! 3. **健康探针必须在鉴权之前放行**（由调用方决定顺序）。k8s / docker / LB 的
//!    探针不方便带凭据，而放行它泄露的信息量为零；早先它排在鉴权后面，
//!    容器因此被反复重启。

use std::collections::BTreeMap;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// 请求行 + 请求头允许的最大字节数。
///
/// 超过就当这条请求已经读完 —— 真发这么大的头，多半是打错了协议或者在被扫描，
/// 没必要为了把它读完而吃内存。
///
/// **不再单独定义**，改为复用
/// [`crate::http_relay::MAX_HEAD`]。
///
/// 原先这里是 `32 * 1024`，而 `http_relay::MAX_HEAD` 是 `64 * 1024` ——
/// **同名、同语义、两处取值不同**。虽然两条路径没有交叉（不构成绕过），
/// 但这类"同一概念各写一份"正是本项目反复出现的漂移模式
/// （H1 / H3 / M2 / M5 / M7 全是它）。
///
/// 统一到 64 KiB：与 `http_relay` 一致，且仍是"远小于任何真实请求头"的量级。
pub const MAX_HEAD: usize = crate::http_relay::MAX_HEAD;

/// 请求体（分帧/解码后）允许的最大字节数。
///
/// 旧实现没有独立上限：总缓冲到 `MAX_HEAD * 4` 就 `break`，大于 256 KiB 的
/// 请求体会在任意字节被截断后再交给 JSON 解析器，结果取决于读包怎么切。
/// 现在先分帧、再按上限明确回 413。
pub const MAX_BODY: usize = MAX_HEAD * 4;

/// [`read_request`] 的失败原因。
///
/// 与普通的 `io::Error` 分开：`BadRequest` 是报文/分帧本身不合法，调用方应当
/// 回一个 4xx（并关闭连接），而不是静默断开让对端只看到连接重置。
#[derive(Debug)]
pub enum ReadError {
    /// 底层连接错误（例如 TLS 流中断）。
    Io(std::io::Error),
    /// 请求不合法；`status` 是建议回给对端的状态码（400 / 413 / 431）。
    BadRequest { status: u16, message: String },
}

impl ReadError {
    fn reject(status: u16, message: impl Into<String>) -> Self {
        Self::BadRequest {
            status,
            message: message.into(),
        }
    }
}

impl std::fmt::Display for ReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "读取 HTTP 请求失败：{e}"),
            Self::BadRequest { status, message } => write!(f, "HTTP {status}：{message}"),
        }
    }
}

impl std::error::Error for ReadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::BadRequest { .. } => None,
        }
    }
}

impl From<std::io::Error> for ReadError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// 请求体的分帧方式（RFC 9112 §6.3 / Go `net/http` 的 `fixLength`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Framing {
    /// 没有 `Content-Length`、也没有 `Transfer-Encoding`：没有请求体。
    None,
    /// `Content-Length: n`：精确读 n 字节；多余的字节不属于本请求。
    Length(usize),
    /// `Transfer-Encoding: chunked`：按 chunked 解帧。
    Chunked,
}

/// 一条已经读完的请求。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Request {
    /// 已转大写（`GET` / `POST` / …）。
    pub method: String,
    /// 不含 query string；至少是 `/`。
    pub path: String,
    /// `?` 之后的部分，不含 `?`。没有就是空串。
    pub query: String,
    /// `\r\n\r\n` 之后的全部内容。
    pub body: String,
    /// 原始请求头区（含请求行，不含结尾的空行）。
    pub head: String,
}

impl Request {
    /// 解析后的 query 参数。
    pub fn params(&self) -> BTreeMap<String, String> {
        parse_query(&self.query)
    }

    /// 取某个请求头（大小写不敏感）。
    pub fn header(&self, name: &str) -> Option<String> {
        header_in_head(&self.head, name)
    }

    /// 取某个头的**全部**同名值。
    ///
    /// `header()` 只返回第一个。凡是"必须逐条校验"的语义（比如 `Origin`）
    /// 都要用这个 —— 否则攻击者发两个同名头、中间层取后一个时，
    /// 就会出现"我们放行了、对方认为是另一个来源"的认知差。
    pub fn headers_all(&self, name: &str) -> Vec<String> {
        headers_all_in_head(&self.head, name)
    }

    /// 请求头里的 `Content-Length`（没有就是 0）。
    pub fn content_length(&self) -> usize {
        self.header("content-length")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(0)
    }

    /// 请求头里的 `Authorization`。
    pub fn authorization(&self) -> Option<String> {
        self.header("authorization")
    }
}

/// 从原始请求头里取某个头的值。
fn header_in_head(head: &str, name: &str) -> Option<String> {
    // skip(1) 跳过请求行 —— 否则 `GET /a:b HTTP/1.1` 会被当成一个叫 `a` 的头
    for line in head.split("\r\n").skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case(name) {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

/// 取某个头的**全部**同名值。顺序与报文中出现的一致。
fn headers_all_in_head(head: &str, name: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in head.split("\r\n").skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case(name) {
                out.push(v.trim().to_string());
            }
        }
    }
    out
}

/// 读一条完整的 HTTP 请求（请求体按声明长度/分帧读全；每个连接只处理一条）。
///
/// 分帧规则（与 RFC 9112 / Go `net/http` 对齐）：
/// * `Content-Length` 是**精确长度**：`Request::body` 只取声明的那些字节，
///   多出来的字节（例如流水线里的下一条请求）不会混进 body；
/// * 重复的 `Content-Length` 必须完全一致（也支持 `5, 5` 这种等值列表），
///   不一致、非纯十进制、溢出都回 400 —— 不再 `unwrap_or(0)`；
/// * `Transfer-Encoding` 只支持末尾为 `chunked` 的形态（前面允许 `identity`）；
///   同时带 `Content-Length` 时按 RFC/Go 以 `Transfer-Encoding` 为准，
///   但 CL 本身仍必须语法正确且各值一致（与 Go 1.25 的 `fixLength` 一致）；
/// * 头部最多 `MAX_HEAD` 字节（含请求行与结尾空行），请求体最多 `MAX_BODY`
///   字节；超限分别回 431 / 413，而不是截断后碰运气。
/// * 请求行必须是单个 ASCII 空格分隔的 `方法 目标 版本`（复用
///   `http_relay::canonical_start_line` 的校验规则）；连续空格、HTAB、缺版本、
///   多一段等畸形起始行回 400。U+00A0 等 Unicode 空白是请求目标的一部分，
///   不会被当成分隔符截掉 —— 与 round-21 起 vhost/http 代理路径的口径一致。
///
/// 失败时返回 [`ReadError::BadRequest`]，调用方负责回相应的 4xx 响应。
pub async fn read_request<S>(stream: &mut S) -> Result<Request, ReadError>
where
    S: AsyncRead + Unpin,
{
    let mut buf: Vec<u8> = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];
    let mut scan_from = 0usize;
    let head_end;

    // 第一阶段：只读到头部结束符，并在这里就卡 MAX_HEAD。
    loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(ReadError::reject(400, "对端在请求头结束前关闭了连接"));
        }
        buf.extend_from_slice(&chunk[..n]);

        if let Some(i) = find_crlfcrlf(&buf, scan_from) {
            let end = i + 4;
            if end > MAX_HEAD {
                drain_unread(stream).await;
                return Err(ReadError::reject(
                    431,
                    format!("请求头 {end} 字节，超过上限 {MAX_HEAD} 字节"),
                ));
            }
            head_end = end;
            break;
        }
        if buf.len() >= MAX_HEAD {
            drain_unread(stream).await;
            return Err(ReadError::reject(
                431,
                format!("请求头超过上限 {MAX_HEAD} 字节"),
            ));
        }
        // 下一轮从上次扫描的末尾往前退 3 字节即可，避免每次从头扫（1 字节
        // 一包时旧的 `windows(4)` 是 O(n²)）。只有没找到结束符时才会走到这。
        scan_from = buf.len().saturating_sub(3);
    }

    // 头部不含结尾的空行，保持与旧 `Request.head` 完全一致。
    let head = String::from_utf8_lossy(&buf[..head_end - 4]).into_owned();
    // 请求行复用代理路径的规范化规则：必须是 `方法 SP 目标 SP 版本` 三段，
    // 只认 ASCII 空格分隔。Unicode 空白（U+00A0/U+2003/U+2028/U+3000…）
    // 留在目标里，不能被 `split_whitespace()` 截成 `/healthz` 之类的短路径
    // （否则管理面板会把 `GET /healthz<U+00A0>junk HTTP/1.1` 当成免鉴权
    // 健康探针，而上游/代理看到的是另一个目标）。
    let start_line = head.split("\r\n").next().unwrap_or("");
    if let Err(e) = crate::http_relay::canonical_start_line(start_line) {
        drain_unread(stream).await;
        return Err(ReadError::reject(400, format!("HTTP 请求行非法：{e}")));
    }
    let framing = match framing_of(&head) {
        Ok(f) => f,
        Err(e) => {
            drain_unread(stream).await;
            return Err(e);
        }
    };

    let body = match framing {
        Framing::None => String::new(),
        Framing::Length(n) => {
            let need = head_end + n;
            while buf.len() < need {
                let got = stream.read(&mut chunk).await?;
                if got == 0 {
                    return Err(ReadError::reject(
                        400,
                        format!(
                            "请求体不完整：声明 {n} 字节，实际 {} 字节",
                            buf.len() - head_end
                        ),
                    ));
                }
                buf.extend_from_slice(&chunk[..got]);
            }
            // 关键：只取声明的 n 字节。`buf` 里多出来的（与头同包到达的
            // 额外字节 / 流水线里的下一条请求）不属于当前请求。
            let body = String::from_utf8_lossy(&buf[head_end..need]).into_owned();
            // 已经多读到了不属于本请求的字节，说明对端可能还在写（CL 比实际
            // body 短）。把接收缓冲里剩下的读掉再回响应，否则带着未读数据
            // close 会让 Windows 回 RST，把 400 冲掉（live：CL=5 + 3KB body）。
            if buf.len() > need {
                drain_unread(stream).await;
            }
            body
        }
        Framing::Chunked => {
            let mut decoder = ChunkedDecoder::new();
            // 头后面可能已经跟着一部分（甚至全部）chunked 体。
            let mut pending = buf.split_off(head_end);
            loop {
                if let Err(e) = decoder.feed(&pending) {
                    pending.clear();
                    drain_unread(stream).await;
                    return Err(e);
                }
                pending.clear();
                if decoder.is_done() {
                    break;
                }
                let got = stream.read(&mut chunk).await?;
                if got == 0 {
                    return Err(ReadError::reject(400, "chunked 请求体在终止块之前结束"));
                }
                pending.extend_from_slice(&chunk[..got]);
            }
            let trailing = decoder.trailing;
            let body = String::from_utf8_lossy(&decoder.finish()).into_owned();
            if trailing {
                drain_unread(stream).await;
            }
            body
        }
    };

    Ok(build_request(&head, body))
}

/// 在 `buf[from..]` 里找 `\r\n\r\n` 的起始下标。
fn find_crlfcrlf(buf: &[u8], from: usize) -> Option<usize> {
    let start = from.min(buf.len());
    buf[start..]
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| start + i)
}

/// 把对端已经发来的剩余字节读掉一小会儿（错误响应或声明长度之外还有数据时）。
///
/// 若带着未读的接收数据直接 close，Windows（以及半关时的 Linux）可能回 RST，
/// 把刚写出的 400/413 冲掉 —— x38 的 chunked 探针就丢过响应。这里只用于错误
/// 路径，最多等 50ms 没有新数据 / 总计 2×MAX_BODY 字节，且不保留内容。
async fn drain_unread<S>(stream: &mut S)
where
    S: AsyncRead + Unpin,
{
    drain_for(stream, Duration::from_millis(50)).await;
}

/// 回完 4xx 响应后，把对端可能还在发送的剩余字节短暂读掉，再关闭连接。
///
/// 典型场景：`Content-Length: 0` 的请求在 150ms 后才把 body 发过来，或
/// `Content-Length: 5` 只先发了 5 字节 —— 我们已经按声明长度/业务校验回了
/// 400，但客户端还在 `sendall`。此时直接 close 会让 Windows 发 RST，把刚写
/// 出的 400 冲掉（x38 原探针的 CL0 / CL5 split 变体）。调用方应在 **写完**
/// 4xx 之后调用本函数，最多等 300ms 没有新字节 / 总计 2×MAX_BODY 字节。
pub async fn drain_briefly<S>(stream: &mut S)
where
    S: AsyncRead + Unpin,
{
    drain_for(stream, Duration::from_millis(300)).await;
}

async fn drain_for<S>(stream: &mut S, idle: Duration)
where
    S: AsyncRead + Unpin,
{
    const LIMIT: usize = MAX_BODY * 2;
    let mut sink = [0u8; 4096];
    let mut total = 0usize;
    while total < LIMIT {
        match tokio::time::timeout(idle, stream.read(&mut sink)).await {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(n)) => total += n,
            Ok(Err(_)) => break,
        }
    }
}

/// 解析请求头里的分帧信息（`Content-Length` / `Transfer-Encoding`）。
fn framing_of(head: &str) -> Result<Framing, ReadError> {
    // 请求行和每个头字段都不允许含裸 CR/LF —— 否则同一个头在“按 CRLF 切行”
    // 的我们与别的实现眼里可能是两行，重复 CL 就能藏起来。
    for line in head.split("\r\n") {
        if line.contains('\r') || line.contains('\n') {
            return Err(ReadError::reject(400, "请求头里含裸 CR/LF"));
        }
    }

    let mut cl_tokens: Vec<&str> = Vec::new();
    let mut te_values: Vec<&str> = Vec::new();
    for line in head.split("\r\n").skip(1) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        if name.eq_ignore_ascii_case("content-length") {
            // RFC 9110 §8.6：允许 `Content-Length: 5, 5` 这种等值列表。
            cl_tokens.extend(value.split(',').map(str::trim));
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            te_values.push(value.trim());
        }
    }

    let content_length = match cl_tokens.first().copied() {
        Some(first) => {
            if first.is_empty() || !first.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ReadError::reject(
                    400,
                    format!("非法的 Content-Length: {first:?}"),
                ));
            }
            if cl_tokens.iter().any(|t| *t != first) {
                return Err(ReadError::reject(
                    400,
                    format!("重复的 Content-Length 取值不一致: {cl_tokens:?}"),
                ));
            }
            let n = first.parse::<usize>().map_err(|_| {
                ReadError::reject(400, format!("Content-Length 数值溢出: {first:?}"))
            })?;
            Some(n)
        }
        None => None,
    };

    if !te_values.is_empty() {
        // 与 Go 1.25 `parseTransferEncoding` 的口径对齐：只支持 chunked，
        // 前面的 token 只允许等价于“不编码”的 identity；其余形态一律 400。
        let mut tokens: Vec<String> = Vec::new();
        for value in &te_values {
            tokens.extend(
                value
                    .split(',')
                    .map(|t| t.trim().to_ascii_lowercase())
                    .filter(|t| !t.is_empty()),
            );
        }
        let last_is_chunked = tokens.last().is_some_and(|t| t == "chunked");
        let prefix_ok = tokens[..tokens.len().saturating_sub(1)]
            .iter()
            .all(|t| t == "identity");
        if !last_is_chunked || !prefix_ok {
            return Err(ReadError::reject(
                400,
                format!("不支持的 Transfer-Encoding: {}", te_values.join(", ")),
            ));
        }
        // RFC 9112 §6.3：TE 与 CL 同时出现时以 TE 为准；Go 会删掉 CL 后按
        // chunked 读。这里已经校验过 CL 语法/一致性，直接忽略它。
        return Ok(Framing::Chunked);
    }

    match content_length {
        Some(n) if n > MAX_BODY => Err(ReadError::reject(
            413,
            format!("请求体 {n} 字节，超过上限 {MAX_BODY} 字节"),
        )),
        Some(n) => Ok(Framing::Length(n)),
        None => Ok(Framing::None),
    }
}

/// chunked 请求体解码器：增量喂字节，解出的 body 精确等于各块数据之和。
///
/// 支持 chunk extension、trailer；十六进制大小写、空块、跨 TCP 段/逐字节
/// 切分都与包边界无关。任何语法错误回 400，解出的 body 超过 [`MAX_BODY`]
/// 回 413。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChunkState {
    /// 等 chunk-size 行（`<hex>[;ext]\r\n`）。
    Size,
    /// 正在读 `n` 字节 chunk 数据。
    Data(usize),
    /// chunk 数据后必须紧跟 `\r\n`。
    DataCrlf,
    /// size=0 之后，读 trailer 行直到空行。
    Trailers,
    /// 已见到终止空行。
    Done,
}

struct ChunkedDecoder {
    state: ChunkState,
    body: Vec<u8>,
    /// `Size` / `Trailers` / `DataCrlf` 状态下的半行缓存。
    line: Vec<u8>,
    /// `Size` 状态下是否已见过 chunk-size 的首个非空白字节。
    /// 见过之后只需等 CRLF 交给 [`Self::on_line`] 做完整校验。
    size_started: bool,
    trailer_bytes: usize,
    /// 终止空行之后还有多余字节（例如流水线里的下一条请求）。
    trailing: bool,
}

impl ChunkedDecoder {
    fn new() -> Self {
        Self {
            state: ChunkState::Size,
            body: Vec::new(),
            line: Vec::new(),
            size_started: false,
            trailer_bytes: 0,
            trailing: false,
        }
    }

    fn is_done(&self) -> bool {
        self.state == ChunkState::Done
    }

    fn finish(self) -> Vec<u8> {
        self.body
    }

    /// 刚在 `line` 里凑出一个完整 CRLF 行（行尾 CRLF 还在 `line` 里）。
    /// 按当前状态解析它并推进状态机。
    fn on_line(&mut self) -> Result<(), ReadError> {
        let mut line = std::mem::take(&mut self.line);
        debug_assert!(line.ends_with(b"\r\n"));
        line.truncate(line.len() - 2);
        if line.iter().any(|&b| b == b'\r' || b == b'\n') {
            return Err(ReadError::reject(400, "chunked 行内出现裸 CR/LF"));
        }
        match self.state {
            ChunkState::Size => {
                let text = std::str::from_utf8(&line)
                    .map_err(|_| ReadError::reject(400, "chunk-size 不是 ASCII"))?;
                // chunk extension 从第一个 `;` 开始，长度只取前面。
                let size_text = text.split(';').next().unwrap_or("").trim();
                if size_text.is_empty() || !size_text.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(ReadError::reject(
                        400,
                        format!("非法的 chunk-size: {text:?}"),
                    ));
                }
                let size = usize::from_str_radix(size_text, 16).map_err(|_| {
                    ReadError::reject(400, format!("chunk-size 数值溢出: {size_text:?}"))
                })?;
                if size == 0 {
                    self.state = ChunkState::Trailers;
                } else {
                    let end = self.body.len().checked_add(size).ok_or_else(|| {
                        ReadError::reject(413, format!("chunked 请求体超过上限 {MAX_BODY} 字节"))
                    })?;
                    if end > MAX_BODY {
                        return Err(ReadError::reject(
                            413,
                            format!("chunked 请求体超过上限 {MAX_BODY} 字节"),
                        ));
                    }
                    self.state = ChunkState::Data(size);
                }
            }
            ChunkState::Trailers => {
                if line.is_empty() {
                    self.state = ChunkState::Done;
                    return Ok(());
                }
                let Some(colon) = line.iter().position(|&b| b == b':') else {
                    return Err(ReadError::reject(400, "chunked trailer 不是头字段"));
                };
                let name = &line[..colon];
                if name.is_empty() || name.iter().any(|b| !is_tchar(*b)) {
                    return Err(ReadError::reject(400, "chunked trailer 字段名非法"));
                }
                self.trailer_bytes = self.trailer_bytes.saturating_add(line.len() + 2);
                if self.trailer_bytes > MAX_HEAD {
                    return Err(ReadError::reject(
                        400,
                        format!("chunked trailer 超过上限 {MAX_HEAD} 字节"),
                    ));
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// 喂入一段新读到的字节；状态跨调用保留，所以分片/逐字节到达结果相同。
    fn feed(&mut self, mut input: &[u8]) -> Result<(), ReadError> {
        loop {
            if self.state == ChunkState::Done {
                if !input.is_empty() {
                    self.trailing = true;
                }
                return Ok(()); // 终止空行之后的字节（流水线）不属于本请求
            }
            match self.state {
                ChunkState::Size | ChunkState::Trailers => {
                    if input.is_empty() {
                        return Ok(());
                    }
                    let mut taken = 0usize;
                    let mut completed = false;
                    for &b in input {
                        self.line.push(b);
                        taken += 1;
                        if self.line.len() > MAX_HEAD {
                            return Err(ReadError::reject(400, "chunked 分块行过长"));
                        }
                        // 合法 chunk-size 必须以十六进制数字开头
                        // （`<hex>[;ext]\r\n`）。漏了 chunk-size 的裸 JSON
                        // （首个非空白字节是 `{`）在这里就立即 400，不必等到
                        // CRLF 或对端半关写端 —— 单次 sendall、不 shutdown 的
                        // 客户端也能立刻收到响应，而不是挂到读超时。
                        if self.state == ChunkState::Size
                            && !self.size_started
                            && !b.is_ascii_whitespace()
                        {
                            self.size_started = true;
                            if !b.is_ascii_hexdigit() {
                                return Err(ReadError::reject(
                                    400,
                                    format!("非法的 chunk-size 起始字节: {:?}", b as char),
                                ));
                            }
                        }
                        if self.line.ends_with(b"\r\n") {
                            completed = true;
                            break;
                        }
                    }
                    input = &input[taken..];
                    if !completed {
                        return Ok(());
                    }
                    self.on_line()?;
                    // 外层循环把 `input` 里剩下的字节按新状态继续处理。
                }
                ChunkState::Data(remaining) => {
                    if input.is_empty() {
                        return Ok(());
                    }
                    let take = remaining.min(input.len());
                    if self.body.len().saturating_add(take) > MAX_BODY {
                        return Err(ReadError::reject(
                            413,
                            format!("chunked 请求体超过上限 {MAX_BODY} 字节"),
                        ));
                    }
                    self.body.extend_from_slice(&input[..take]);
                    input = &input[take..];
                    self.state = if take == remaining {
                        ChunkState::DataCrlf
                    } else {
                        ChunkState::Data(remaining - take)
                    };
                }
                ChunkState::DataCrlf => {
                    if input.is_empty() {
                        return Ok(());
                    }
                    let mut taken = 0usize;
                    let mut completed = false;
                    for &b in input {
                        self.line.push(b);
                        taken += 1;
                        if self.line.len() == 2 {
                            completed = true;
                            break;
                        }
                    }
                    input = &input[taken..];
                    if !completed {
                        return Ok(());
                    }
                    if self.line != b"\r\n" {
                        return Err(ReadError::reject(400, "chunk 数据后缺少 CRLF"));
                    }
                    self.line.clear();
                    self.size_started = false;
                    self.state = ChunkState::Size;
                }
                ChunkState::Done => {
                    if !input.is_empty() {
                        self.trailing = true;
                    }
                    return Ok(());
                }
            }
        }
    }
}

/// HTTP 头字段名的合法字符（RFC 9110 `tchar`）。
fn is_tchar(b: u8) -> bool {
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
}

/// 一次性解一段完整的 chunked 字节（供 [`parse_str`] 的纯文本 fixture 用）。
fn decode_chunked_all(raw: &[u8]) -> Result<Vec<u8>, ReadError> {
    let mut decoder = ChunkedDecoder::new();
    decoder.feed(raw)?;
    if decoder.is_done() {
        Ok(decoder.finish())
    } else {
        Err(ReadError::reject(400, "chunked 请求体不完整"))
    }
}

/// 把原始字节解析成 [`Request`]。
///
/// 与 [`read_request`] 不同，这里没有连接可等：带 `Content-Length` 时只取
/// 声明的前 n 字节（不足就取现有的），带 `Transfer-Encoding: chunked` 时
/// 尝试解码；没有分帧头时保留旧行为（`\r\n\r\n` 之后全算 body），方便
/// 单元测试用一段文本直接构造请求。
pub fn parse(buf: &[u8]) -> Request {
    parse_str(&String::from_utf8_lossy(buf))
}

/// 纯文本版本的解析（[`parse`] 的正文，抽出来便于单测）。
pub fn parse_str(raw: &str) -> Request {
    let (head, rest) = match raw.find("\r\n\r\n") {
        Some(i) => (&raw[..i], &raw[i + 4..]),
        None => (raw, ""),
    };
    let body = match framing_of(head) {
        Ok(Framing::None) => rest.to_string(),
        Ok(Framing::Length(n)) => {
            let bytes = rest.as_bytes();
            let end = n.min(bytes.len());
            String::from_utf8_lossy(&bytes[..end]).into_owned()
        }
        Ok(Framing::Chunked) => match decode_chunked_all(rest.as_bytes()) {
            Ok(body) => String::from_utf8_lossy(&body).into_owned(),
            Err(_) => String::new(),
        },
        Err(_) => String::new(),
    };
    build_request(head, body)
}

/// 用已经分好帧的 head/body 组装 [`Request`]。
///
/// 请求行只按 **ASCII 空白** 切 token：合法请求行已被
/// [`crate::http_relay::canonical_start_line`] 规范化为单个 ASCII 空格分隔的
/// 三段，Unicode `White_Space`（U+00A0 NBSP、U+2003、U+2028、U+3000 等）属于
/// 请求目标。这里若用 Unicode `split_whitespace()`，
/// `GET /healthz<U+00A0>junk HTTP/1.1` 会被截成 `/healthz`（管理面板的
/// 免鉴权健康探针），与代理/上游看到的目标不一致。
/// `parse_str` 是宽松 fixture 入口，同样保留完整目标。
fn build_request(head: &str, body: String) -> Request {
    let req_line = head.split("\r\n").next().unwrap_or("");
    let mut parts = req_line.split_ascii_whitespace();
    let method = parts.next().unwrap_or("").to_ascii_uppercase();
    let target = parts.next().unwrap_or("/");
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (target, ""),
    };
    Request {
        method,
        path: if path.is_empty() {
            "/".into()
        } else {
            path.into()
        },
        query: query.into(),
        body,
        head: head.to_string(),
    }
}

/// 把 `a=1&b=2` 拆成键值对（键与值都做百分号解码）。
///
/// 容忍开头多一个 `?`：调用方拿到的可能是"纯 query"，也可能是完整
/// request-target，两种都得能解。
///
/// 同名参数**首次出现者胜出**（Go `url.Values.Get`：`values[0]`）。官方
/// frps 的管理接口用 `ctx.Query(...)` / `ctx.Req.URL.Query()[key]`，重复
/// `?status=offline&status=online` 取 `offline`；旧实现用 `BTreeMap::insert`
/// 是末次胜出，与官方相反。
pub fn parse_query(raw: &str) -> BTreeMap<String, String> {
    let raw = raw.strip_prefix('?').unwrap_or(raw);
    let mut out = BTreeMap::new();
    for pair in raw.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        out.entry(percent_decode(k))
            .or_insert_with(|| percent_decode(v));
    }
    out
}

/// `%XX` 与 `+` 解码。
///
/// 只用到这两条规则，为它引一个 `urlencoding` 依赖不划算；
/// 而且我们只需要"解"，不需要"编"。
pub fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < b.len() => match (hex_val(b[i + 1]), hex_val(b[i + 2])) {
                (Some(h), Some(l)) => {
                    out.push(h * 16 + l);
                    i += 3;
                }
                // 不是合法的 %XX：原样吐出，别把用户的数据吃掉
                _ => {
                    out.push(b[i]);
                    i += 1;
                }
            },
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// 按 URL **路径**规则做百分号解码：`%XX` → 字节，**`+` 原样保留**。
///
/// Go 的 `r.URL.Path` 就是这样（`url.PathUnescape`）：路径里的 `+` 不是
/// 空格。query 才把 `+` 当空格，所以不能复用 [`percent_decode`]。
/// 非法 `%XX` 原样保留（`net/http` 会在更早的 URL 解析阶段拒绝，这里保持
/// 既有宽松行为，避免影响 NFRP 自己的非官方路径）。
pub fn percent_decode_path(s: &str) -> String {
    let b = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (hex_val(b[i + 1]), hex_val(b[i + 2])) {
                out.push(h * 16 + l);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// 严格的路径参数解码（Go `url.PathUnescape`）：`%XX` → 字节，`+` 保留。
///
/// 与 [`percent_decode_path`] 不同，遇到不完整的 `%` / 非十六进制 `%XX`
/// 返回 `None`：官方 v2 单条路由的 `decodeV2PathParam` 正是据此回 400
/// `invalid client key` / `invalid proxy name`。
pub fn path_unescape(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            if i + 2 >= b.len() {
                return None;
            }
            let h = hex_val(b[i + 1])?;
            let l = hex_val(b[i + 2])?;
            out.push(h * 16 + l);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    Some(String::from_utf8_lossy(&out).into_owned())
}

/// 解析 `Authorization: Basic xxx` 的头部值。
///
/// **只认 Basic**：把 Bearer / 其它方案当成"没带凭据"，
/// 免得哪天某个方案被误当成合法凭证放进来。
pub fn basic_auth(header: Option<&str>) -> Option<String> {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    let raw = header?;
    let (scheme, value) = raw.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = STANDARD.decode(value.trim().as_bytes()).ok()?;
    String::from_utf8(decoded).ok()
}

/// 定长比较，避免通过响应时间推测密码。
pub fn constant_time_eq(a: &str, b: &str) -> bool {
    crate::frp::msg::constant_time_eq(a, b)
}

/// 状态码对应的 reason phrase。
pub fn reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Status",
    }
}

/// 发一条响应。`Connection: close` —— 每个连接只服务一条请求，简单且不会
/// 因为 keep-alive 状态机的 bug 把自己挂住。
pub async fn send<S>(
    stream: &mut S,
    code: u16,
    content_type: &str,
    body: &[u8],
    extra: &[(&str, &str)],
) -> std::io::Result<()>
where
    S: AsyncWrite + Unpin,
{
    let mut out = format!(
        "HTTP/1.1 {code} {}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n",
        reason(code),
        body.len()
    );
    for (k, v) in extra {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str("\r\n");
    stream.write_all(out.as_bytes()).await?;
    stream.write_all(body).await?;
    stream.flush().await?;
    Ok(())
}

/// 发一段 JSON。
pub async fn send_json<S>(stream: &mut S, code: u16, body: &str) -> std::io::Result<()>
where
    S: AsyncWrite + Unpin,
{
    send(
        stream,
        code,
        "application/json; charset=utf-8",
        body.as_bytes(),
        &[],
    )
    .await
}

/// 发一段 HTML。
pub async fn send_html<S>(stream: &mut S, code: u16, body: &str) -> std::io::Result<()>
where
    S: AsyncWrite + Unpin,
{
    send(
        stream,
        code,
        "text/html; charset=utf-8",
        body.as_bytes(),
        &[],
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn 解析请求行与_query() {
        let r = parse_str("GET /api/v2/clients?page=2&page_size=5 HTTP/1.1\r\nHost: x\r\n\r\n");
        assert_eq!(r.method, "GET");
        assert_eq!(r.path, "/api/v2/clients");
        assert_eq!(r.query, "page=2&page_size=5");
        assert_eq!(r.params().get("page").unwrap(), "2");
    }

    #[test]
    fn 方法转大写_路径至少是斜杠() {
        let r = parse_str("get /x HTTP/1.1\r\n\r\n");
        assert_eq!(r.method, "GET");
        assert_eq!(r.path, "/x");
        assert_eq!(r.query, "");

        // 只有方法、没有 target 的畸形请求行：path 不能变成空串，
        // 否则后面的 `path == "/"` 之类的判断会全部落空
        let r = parse_str("GET\r\n\r\n");
        assert_eq!(r.method, "GET");
        assert_eq!(r.path, "/");
    }

    /// Round 22 sanitizer #2：请求行的 token 只按 ASCII 空白切分。
    /// `GET /healthz<U+00A0>junk HTTP/1.1` 的目标是完整的 `/healthz<空白>junk`，
    /// 不能被 Unicode `split_whitespace()` 截成免鉴权的 `/healthz`。
    #[test]
    fn 非_ascii_空白不能把请求目标截成健康检查路径() {
        for ws in [
            '\u{00A0}', '\u{0085}', '\u{2003}', '\u{2028}', '\u{202F}', '\u{3000}',
        ] {
            let target = format!("/healthz{ws}junk");
            let raw = format!("GET {target} HTTP/1.1\r\nHost: x\r\n\r\n");
            let r = parse_str(&raw);
            assert_eq!(r.method, "GET", "U+{:04X} 不应吞掉方法 token", ws as u32);
            assert_eq!(
                r.path, target,
                "U+{:04X} 必须留在目标里，不能被截成 /healthz",
                ws as u32
            );
            assert_ne!(
                r.path, "/healthz",
                "U+{:04X} 目标不能等值于健康检查路径",
                ws as u32
            );
            assert_eq!(r.query, "");

            // query 只能由目标里真正的 `?` 切出，Unicode 空白不能造出 query。
            let target = format!("/healthz{ws}junk?x=1");
            let raw = format!("GET {target} HTTP/1.1\r\n\r\n");
            let r = parse_str(&raw);
            assert_eq!(r.path, format!("/healthz{ws}junk"), "U+{:04X}", ws as u32);
            assert_eq!(r.query, "x=1", "U+{:04X}", ws as u32);
        }
    }

    #[test]
    fn 请求体在空行之后() {
        let r = parse_str("POST /x HTTP/1.1\r\nContent-Length: 5\r\n\r\n{\"a\"}");
        assert_eq!(r.body, "{\"a\"}");
    }

    #[test]
    fn 没有空行时请求体为空() {
        let r = parse_str("GET / HTTP/1.1");
        assert_eq!(r.body, "");
    }

    #[test]
    fn 头部查询大小写不敏感且不吃请求体() {
        let head = "POST /x HTTP/1.1\r\nContent-Type: text/plain\r\nX-Custom: v";
        assert_eq!(header_in_head(head, "content-type").unwrap(), "text/plain");
        assert_eq!(header_in_head(head, "CONTENT-TYPE").unwrap(), "text/plain");
        assert_eq!(header_in_head(head, "x-custom").unwrap(), "v");
        assert!(header_in_head(head, "missing").is_none());
        // 请求行不能被当成头
        assert!(header_in_head("GET /a:b HTTP/1.1", "a").is_none());
    }

    #[test]
    fn basic_auth_只认_basic() {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        let ok = format!("Basic {}", STANDARD.encode("u:p"));
        assert_eq!(basic_auth(Some(&ok)).unwrap(), "u:p");

        // Bearer 不能被当成合法凭据
        assert!(basic_auth(Some("Bearer abc")).is_none());
        assert!(basic_auth(None).is_none());
        // 非法 base64 不 panic
        assert!(basic_auth(Some("Basic !!!")).is_none());
        // 合法 base64 但不是 UTF-8
        let raw = STANDARD.encode([0xff, 0xfe]);
        assert!(basic_auth(Some(&format!("Basic {raw}"))).is_none());
    }

    #[test]
    fn query_解码() {
        let q = parse_query("?user=%E5%BC%A0%E4%B8%89&q=a+b&flag&empty=");
        assert_eq!(q.get("user").unwrap(), "张三");
        assert_eq!(q.get("q").unwrap(), "a b");
        assert_eq!(q.get("flag").unwrap(), "");
        assert_eq!(q.get("empty").unwrap(), "");
    }

    /// 官方 `URL.Query().Get` 是首次出现者胜出；重复参数不能取最后一个。
    #[test]
    fn query_重复参数首次胜出() {
        let q = parse_query("status=offline&status=online&user=bob&user=alice");
        assert_eq!(q.get("status").unwrap(), "offline");
        assert_eq!(q.get("user").unwrap(), "bob");
        // 第一次出现是空值，也不能被后面的非空值覆盖。
        let q = parse_query("user=&user=alice");
        assert_eq!(q.get("user").unwrap(), "");
    }

    /// 路径解码保留 `+`，只解 `%XX`；非法转义原样保留。
    #[test]
    fn path_百分号解码保留加号() {
        assert_eq!(percent_decode_path("/a+b%20c"), "/a+b c");
        assert_eq!(percent_decode_path("/a%2Bb"), "/a+b");
        assert_eq!(percent_decode_path("/a%2Fb"), "/a/b");
        assert_eq!(percent_decode_path("/a%zzb%"), "/a%zzb%");
        // query 语义下 `+` 仍是空格，两者不能混用。
        assert_eq!(percent_decode("/a+b"), "/a b");
    }

    /// v2 单条路由参数用严格解码：合法 `%2B` → `+`、`+` 保留；坏转义报错。
    #[test]
    fn path_unescape_严格解码() {
        assert_eq!(
            path_unescape("alice.cli%2Bd").as_deref(),
            Some("alice.cli+d")
        );
        assert_eq!(path_unescape("a+b").as_deref(), Some("a+b"));
        assert_eq!(path_unescape("a%20b").as_deref(), Some("a b"));
        assert_eq!(path_unescape("a%2Fb").as_deref(), Some("a/b"));
        assert_eq!(path_unescape("a%zz"), None);
        assert_eq!(path_unescape("a%2"), None);
        assert_eq!(path_unescape("a%"), None);
    }

    #[test]
    fn 非法百分号原样保留() {
        assert_eq!(percent_decode("a%zzb"), "a%zzb");
        assert_eq!(percent_decode("100%"), "100%");
        assert_eq!(percent_decode("%4"), "%4");
    }

    #[test]
    fn reason_覆盖常用码() {
        assert_eq!(reason(200), "OK");
        assert_eq!(reason(401), "Unauthorized");
        assert_eq!(reason(502), "Bad Gateway");
        assert_eq!(reason(599), "Status");
    }

    #[tokio::test]
    async fn 读请求会按_content_length_把体读全() {
        use tokio::io::AsyncWriteExt as _;
        // 构造一条"头与体分开到达"的请求：用 duplex 手动喂两段
        let (mut client, mut server) = tokio::io::duplex(4096);
        let writer = tokio::spawn(async move {
            client
                .write_all(b"POST /x HTTP/1.1\r\nContent-Length: 13\r\n\r\n")
                .await
                .unwrap();
            client.flush().await.unwrap();
            // 故意分两次写，模拟跨 TCP 段
            client.write_all(b"{\"a\":1,").await.unwrap();
            client.flush().await.unwrap();
            client.write_all(b"\"b\":2}").await.unwrap();
            client.flush().await.unwrap();
            // 保持连接开着，模拟对端还没关
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        });

        let req =
            tokio::time::timeout(std::time::Duration::from_secs(5), read_request(&mut server))
                .await
                .expect("不该超时")
                .expect("读请求");

        assert_eq!(req.method, "POST");
        assert_eq!(
            req.body, "{\"a\":1,\"b\":2}",
            "请求体必须按 Content-Length 读全，不能被 TCP 分段截断"
        );
        writer.abort();
    }

    #[tokio::test]
    async fn 发响应带完整的长度与关闭标记() {
        let (mut client, mut server) = tokio::io::duplex(4096);
        let writer = tokio::spawn(async move {
            send_json(&mut server, 404, "{\"e\":1}").await.unwrap();
        });
        let mut got = Vec::new();
        client.read_to_end(&mut got).await.unwrap();
        let text = String::from_utf8_lossy(&got);
        assert!(text.starts_with("HTTP/1.1 404 Not Found\r\n"), "{text}");
        assert!(text.contains("Content-Length: 7\r\n"), "{text}");
        assert!(text.contains("Connection: close\r\n"), "{text}");
        assert!(text.ends_with("{\"e\":1}"), "{text}");
        writer.await.unwrap();
    }

    /// （L7）：必须能枚举**全部**同名头。
    ///
    /// `header()` 只返回第一个。若某处只查第一个 `Origin`，攻击者发两个
    /// （一个本机、一个跨站）就可能让"我们放行、对方认为是跨站"。
    #[test]
    fn 同名头必须能完整枚举() {
        let req = Request {
            method: "POST".into(),
            path: "/api/stop".into(),
            query: String::new(),
            body: String::new(),
            head: [
                "POST /api/stop HTTP/1.1",
                "Host: 127.0.0.1",
                "Origin: http://evil.com",
                "Origin: http://127.0.0.1:7400",
            ]
            .join("\r\n"),
        };

        // 单值接口只给第一个
        assert_eq!(req.header("origin").as_deref(), Some("http://evil.com"));
        // 全量接口给出两个（保序）
        assert_eq!(
            req.headers_all("origin"),
            vec!["http://evil.com", "http://127.0.0.1:7400"]
        );
        // 大小写不敏感
        assert_eq!(req.headers_all("ORIGIN").len(), 2);
        // 不存在的头给空
        assert!(req.headers_all("x-nope").is_empty());
        // 请求行不能被误当成头（`GET /a:b` 里的 `a`）
        let r2 = Request {
            method: "GET".into(),
            path: "/a:b".into(),
            query: String::new(),
            body: String::new(),
            head: "GET /a:b HTTP/1.1".into(),
        };
        assert!(r2.headers_all("a").is_empty(), "请求行不该被当成头");
    }
}

#[cfg(test)]
mod max_head_tests {
    /// `MAX_HEAD` **只能有一个真源**。
    ///
    /// 修复前这里是独立的 `32 * 1024`，而 `http_relay::MAX_HEAD` 是 `64 * 1024`
    /// —— **同名、同语义、两处取值不同**。虽然两条路径无交叉（不构成绕过），
    /// 但"同一概念各写一份"正是本项目反复出现的漂移模式
    /// （H1 / H3 / M2 / M5 / M7 全是它）。
    ///
    /// 这条把它钉死：将来有人再改其中一处，测试会红。
    #[test]
    fn max_head_必须与_http_relay_同源() {
        assert_eq!(
            super::MAX_HEAD,
            crate::http_relay::MAX_HEAD,
            "http1::MAX_HEAD 与 http_relay::MAX_HEAD 必须指向同一个值（L8）"
        );
        // 顺带确认它是"合理量级"（别被改成 0 或 1G）
        assert!(
            (4096..=1024 * 1024).contains(&super::MAX_HEAD),
            "MAX_HEAD 应在 4 KiB ~ 1 MiB 之间，实际 {}",
            super::MAX_HEAD
        );
    }
}

/// 请求分帧回归（round 21 extra x38-http1 / round 21 http1）。
///
/// 盯住的是“包怎么切不改变结果”：CL 是精确上界、重复/非法 CL 拒绝、
/// TE+CL 以 TE 为准、chunked 增量解码、头部/体积上限明确回 4xx。
#[cfg(test)]
mod framing_tests {
    use super::*;

    /// 一次写完并关闭写端，再等 `read_request` 结束。
    async fn read_raw(raw: &[u8]) -> Result<Request, ReadError> {
        let (mut client, mut server) = tokio::io::duplex(512 * 1024);
        let data = raw.to_vec();
        let writer = tokio::spawn(async move {
            let _ = client.write_all(&data).await;
            let _ = client.flush().await;
            drop(client);
        });
        let res = tokio::time::timeout(Duration::from_secs(10), read_request(&mut server))
            .await
            .expect("read_request 不该超时");
        writer.await.unwrap();
        res
    }

    /// 分几包写，每包之间留 10ms；用于验证结果与 TCP 分段无关。
    async fn read_split(parts: &[&[u8]]) -> Result<Request, ReadError> {
        let (mut client, mut server) = tokio::io::duplex(512 * 1024);
        let parts: Vec<Vec<u8>> = parts.iter().map(|p| p.to_vec()).collect();
        let writer = tokio::spawn(async move {
            for part in parts {
                let _ = client.write_all(&part).await;
                let _ = client.flush().await;
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            drop(client);
        });
        let res = tokio::time::timeout(Duration::from_secs(10), read_request(&mut server))
            .await
            .expect("read_request 不该超时");
        writer.await.unwrap();
        res
    }

    fn assert_reject(res: Result<Request, ReadError>, status: u16) {
        match res {
            Err(ReadError::BadRequest { status: got, .. }) => {
                assert_eq!(got, status, "拒绝状态码不对");
            }
            other => panic!("应当以 HTTP {status} 拒绝，实际：{other:?}"),
        }
    }

    /// 每次 `poll_read` 只给 1 字节的 `AsyncRead`：逐字节到达也不能改变结果。
    struct Trickle<'a> {
        data: &'a [u8],
        pos: usize,
    }

    impl tokio::io::AsyncRead for Trickle<'_> {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            let me = self.get_mut();
            if me.pos < me.data.len() && buf.remaining() > 0 {
                let end = (me.pos + 1).min(me.data.len());
                buf.put_slice(&me.data[me.pos..end]);
                me.pos = end;
            }
            std::task::Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn content_length_是精确上限_多余字节不进_body() {
        let r = read_raw(b"POST /x HTTP/1.1\r\nContent-Length: 5\r\n\r\n{\"a\":1}")
            .await
            .unwrap();
        assert_eq!(r.body, "{\"a\":", "CL=5 时只能看到前 5 字节");
        assert_eq!(r.head, "POST /x HTTP/1.1\r\nContent-Length: 5");
    }

    #[tokio::test]
    async fn content_length_零_时同包_body_不进请求体() {
        let r = read_raw(b"POST /x HTTP/1.1\r\nContent-Length: 0\r\n\r\n{\"name\":\"p\"}")
            .await
            .unwrap();
        assert_eq!(r.body, "", "CL=0 时后面的 JSON 不能被当成请求体");
    }

    #[tokio::test]
    async fn content_length_一_分两包到达时只取一个字节() {
        let r = read_split(&[
            b"POST /x HTTP/1.1\r\nContent-Length: 1\r\n\r\n",
            b"{\"name\":\"p\",\"type\":\"tcp\"}",
        ])
        .await
        .unwrap();
        assert_eq!(r.body, "{");
    }

    #[tokio::test]
    async fn 精确_content_length_分三包到达仍读全() {
        let body = b"{\"name\":\"p\"}";
        let head = format!("POST /x HTTP/1.1\r\nContent-Length: {}\r\n\r\n", body.len());
        let r = read_split(&[head.as_bytes(), &body[..4], &body[4..]])
            .await
            .unwrap();
        assert_eq!(r.body, "{\"name\":\"p\"}");
    }

    #[tokio::test]
    async fn 相同重复_content_length_接受() {
        for raw in [
            &b"POST /x HTTP/1.1\r\nContent-Length: 5\r\ncontent-length: 5\r\n\r\nhello!"[..],
            &b"POST /x HTTP/1.1\r\nContent-Length: 5, 5\r\n\r\nhello!"[..],
            &b"POST /x HTTP/1.1\r\nContent-Length: 05\r\nContent-Length: 05\r\n\r\nhello!"[..],
        ] {
            let r = read_raw(raw)
                .await
                .unwrap_or_else(|e| panic!("应接受 {raw:?}：{e}"));
            assert_eq!(r.body, "hello", "raw={raw:?}");
        }
    }

    #[tokio::test]
    async fn 不一致的重复_content_length_回_400() {
        for raw in [
            &b"POST /x HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello!"[..],
            &b"POST /x HTTP/1.1\r\nContent-Length: 5, 6\r\n\r\nhello!"[..],
            &b"POST /x HTTP/1.1\r\nContent-Length: 05\r\nContent-Length: 5\r\n\r\nhello!"[..],
        ] {
            assert_reject(read_raw(raw).await, 400);
        }
    }

    #[tokio::test]
    async fn 非法_content_length_回_400_不再当零() {
        for value in [
            "",
            "abc",
            "+5",
            "-1",
            "5x",
            "5 5",
            "0x10",
            "1_0",
            "99999999999999999999999999999999999999",
        ] {
            let raw = format!("POST /x HTTP/1.1\r\nContent-Length: {value}\r\n\r\nhello");
            assert_reject(read_raw(raw.as_bytes()).await, 400);
        }
    }

    #[tokio::test]
    async fn 请求体短于_content_length_时_400() {
        assert_reject(
            read_raw(b"POST /x HTTP/1.1\r\nContent-Length: 10\r\n\r\nabc").await,
            400,
        );
    }

    #[tokio::test]
    async fn 没有_cl_也没有_te_时没有请求体() {
        let r = read_raw(b"POST /x HTTP/1.1\r\n\r\n{\"name\":\"p\"}")
            .await
            .unwrap();
        assert_eq!(r.body, "");
    }

    #[tokio::test]
    async fn 流水线第二条请求不会混进_body() {
        let r = read_raw(
            b"POST /x HTTP/1.1\r\nContent-Length: 2\r\n\r\n{}GET /next HTTP/1.1\r\nHost: x\r\n\r\n",
        )
        .await
        .unwrap();
        assert_eq!(r.body, "{}");
        assert_eq!(r.method, "POST");
        assert_eq!(r.path, "/x");
    }

    #[tokio::test]
    async fn 缺少头部结束符就_eof_回_400() {
        assert_reject(read_raw(b"GET / HTTP/1.1\r\nHost: x\r\n").await, 400);
        assert_reject(read_raw(b"").await, 400);
    }

    #[tokio::test]
    async fn 头里裸_lf_不能藏第二个_cl() {
        assert_reject(
            read_raw(b"POST /x HTTP/1.1\r\nContent-Length: 5\nContent-Length: 6\r\n\r\nhello!")
                .await,
            400,
        );
    }

    #[tokio::test]
    async fn chunked_请求体解码为_json() {
        let raw = b"POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n\
                    5\r\n{\"a\":\r\n2\r\n1}\r\n0\r\n\r\n";
        let r = read_raw(raw).await.unwrap();
        assert_eq!(r.body, "{\"a\":1}");
    }

    #[tokio::test]
    async fn chunked_分片到达_扩展与_trailer_都接受() {
        let r = read_split(&[
            b"POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n",
            b"A;ext=1\r\nhello",
            b" worl\r\n",
            b"2\r\nd!\r\n0\r\nX-Trace: 1\r\n",
            b"\r\n",
        ])
        .await
        .unwrap();
        assert_eq!(r.body, "hello world!");
    }

    #[tokio::test]
    async fn chunked_逐字节到达与整包到达结果一致() {
        let raw = b"POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n\
                    5;foo=bar\r\nhello\r\n6\r\n world\r\n0\r\nX-A: b\r\n\r\n";
        let r = tokio::time::timeout(
            Duration::from_secs(5),
            read_request(&mut Trickle { data: raw, pos: 0 }),
        )
        .await
        .expect("不该超时")
        .unwrap();
        assert_eq!(r.body, "hello world");
    }

    /// Round 22 dashboard framing 跟进：chunk-size 行必须以十六进制数字开头。
    /// 漏了 chunk-size 的裸 JSON（首个非空白字节是 `{`）或其它非 hex 首字节应
    /// **立即**回 400 —— 不等 CRLF、也不等对端半关写端（单次 sendall、不
    /// shutdown 的探针否则会挂到读超时）。合法 ASCII 空白前缀与扩展不受影响。
    #[tokio::test]
    async fn chunk_size_非法首字节立即回_400_无需_crlf_或_eof() {
        // 写端保持打开（不 shutdown），且 chunk-size 后没有 CRLF：只有首字节。
        for first in *b"{\";" {
            let (mut client, mut server) = tokio::io::duplex(4096);
            let mut raw = b"POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
            raw.push(first);
            client.write_all(&raw).await.unwrap();
            let res = tokio::time::timeout(Duration::from_secs(1), read_request(&mut server))
                .await
                .expect("非 hex 首字节应立即拒绝，不能等到 CRLF/EOF");
            assert_reject(res, 400);
            drop(client);
        }

        // 非 ASCII 首字节（NBSP）也不是合法 chunk-size 开头。
        let (mut client, mut server) = tokio::io::duplex(4096);
        client
            .write_all(b"POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n\xc2\xa0")
            .await
            .unwrap();
        let res = tokio::time::timeout(Duration::from_secs(1), read_request(&mut server))
            .await
            .expect("NBSP 首字节应立即拒绝");
        assert_reject(res, 400);
        drop(client);

        // 对照：ASCII 空白前缀 + chunk extension 的合法 chunk-size 仍接受。
        let raw = b"POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n \t5;ext=1\r\nhello\r\n0\r\n\r\n";
        let r = read_raw(raw).await.unwrap();
        assert_eq!(r.body, "hello");
    }

    #[tokio::test]
    async fn cl_逐字节到达只取声明字节() {
        let raw = b"POST /x HTTP/1.1\r\nContent-Length: 5\r\n\r\nhello-world";
        let r = read_request(&mut Trickle { data: raw, pos: 0 })
            .await
            .unwrap();
        assert_eq!(r.body, "hello");
    }

    #[tokio::test]
    async fn transfer_encoding_chunked_优先于_content_length() {
        // Go net/http 的 fixLength：chunked 时忽略 CL（但 CL 本身仍要合法、一致）。
        let raw = b"POST /x HTTP/1.1\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n\
                    5\r\nhello\r\n0\r\n\r\n";
        assert_eq!(read_raw(raw).await.unwrap().body, "hello");

        // identity, chunked 是 RFC 合法形态（http_relay 同样接受）。
        let raw = b"POST /x HTTP/1.1\r\nTransfer-Encoding: identity, chunked\r\n\r\n\
                    5\r\nhello\r\n0\r\n\r\n";
        assert_eq!(read_raw(raw).await.unwrap().body, "hello");
    }

    #[tokio::test]
    async fn 不支持的_transfer_encoding_回_400() {
        for te in [
            "gzip",
            "chunked, gzip",
            "chunked, identity",
            "chunked, chunked",
            "identity",
            "xchunked",
            "",
        ] {
            let raw = format!("POST /x HTTP/1.1\r\nTransfer-Encoding: {te}\r\n\r\n0\r\n\r\n");
            assert_reject(read_raw(raw.as_bytes()).await, 400);
        }
    }

    #[tokio::test]
    async fn chunked_同时带非法_content_length_回_400() {
        assert_reject(
            read_raw(
                b"POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: abc\r\n\r\n0\r\n\r\n",
            )
            .await,
            400,
        );
        assert_reject(
            read_raw(
                b"POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n0\r\n\r\n",
            )
            .await,
            400,
        );
    }

    #[tokio::test]
    async fn 非法_chunked_回_400() {
        let cases: &[&[u8]] = &[
            b"POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nZZ\r\nhello\r\n0\r\n\r\n",
            b"POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhelloX\r\n0\r\n\r\n",
            b"POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n",
            b"POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nNoColon\r\n\r\n",
            b"POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel",
        ];
        for raw in cases {
            assert_reject(read_raw(raw).await, 400);
        }
    }

    #[tokio::test]
    async fn 超过体积上限分别回_413() {
        let raw = format!(
            "POST /x HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
            MAX_BODY + 1
        );
        assert_reject(read_raw(raw.as_bytes()).await, 413);

        // 单个 chunk 就超过上限：不必真的把 256 KiB 数据发完。
        assert_reject(
            read_raw(b"POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nF0001\r\n").await,
            413,
        );
        // 各 chunk 单独不超、累计超限：1 + 0x40001 > MAX_BODY。
        assert_reject(
            read_raw(b"POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n40001\r\n")
                .await,
            413,
        );
    }

    #[tokio::test]
    async fn 恰好_max_body_的请求体可接受() {
        let mut raw =
            format!("POST /x HTTP/1.1\r\nContent-Length: {MAX_BODY}\r\n\r\n").into_bytes();
        raw.extend(std::iter::repeat_n(b'a', MAX_BODY));
        let r = read_raw(&raw).await.unwrap();
        assert_eq!(r.body.len(), MAX_BODY);
    }

    #[tokio::test]
    async fn 请求头超限回_431_并严格按_max_head() {
        let prefix = "GET / HTTP/1.1\r\nHost: x\r\nX-Pad: ";
        let suffix = "\r\n\r\n";
        let over = format!("{prefix}{}{suffix}", "a".repeat(MAX_HEAD));
        assert_reject(read_raw(over.as_bytes()).await, 431);

        let exact = format!(
            "{prefix}{}{suffix}",
            "a".repeat(MAX_HEAD - prefix.len() - suffix.len())
        );
        assert_eq!(exact.len(), MAX_HEAD);
        assert_eq!(read_raw(exact.as_bytes()).await.unwrap().method, "GET");
    }

    #[test]
    fn parse_str_按_content_length_与_chunked_切_body() {
        let r = parse_str("POST /x HTTP/1.1\r\nContent-Length: 1\r\n\r\n{\"a\":1}");
        assert_eq!(r.body, "{");
        let r = parse_str(
            "POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
        );
        assert_eq!(r.body, "hello");
        let r =
            parse_str("POST /x HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\nhello");
        assert_eq!(r.body, "");
        // 没有分帧头的纯文本 fixture：保留旧的“空行之后全算 body”宽松行为。
        let r = parse_str("POST /x HTTP/1.1\r\n\r\n{\"a\":1}");
        assert_eq!(r.body, "{\"a\":1}");
    }

    /// Round 22 sanitizer #2：`read_request` 与 `http_relay::canonical_start_line`
    /// 共用同一套 ASCII 空格 token 规则。Unicode 空白属于请求目标，健康检查
    /// 路径必须保留完整目标，不能被截成 `/healthz`（否则会绕过管理面板鉴权）。
    #[tokio::test]
    async fn read_request_不按_unicode_空白切请求目标() {
        for ws in [
            '\u{00A0}', '\u{0085}', '\u{2003}', '\u{2028}', '\u{202F}', '\u{3000}',
        ] {
            let target = format!("/healthz{ws}junk");
            let raw = format!("GET {target} HTTP/1.1\r\nHost: x\r\n\r\n");
            let r = read_raw(raw.as_bytes())
                .await
                .unwrap_or_else(|e| panic!("U+{:04X} 的完整目标应被接受：{e}", ws as u32));
            assert_eq!(r.method, "GET", "U+{:04X}", ws as u32);
            assert_eq!(
                r.path, target,
                "U+{:04X} 必须留在目标里，不能被截成 /healthz",
                ws as u32
            );
            assert_ne!(
                r.path, "/healthz",
                "U+{:04X} 目标不能等值于健康检查路径",
                ws as u32
            );
            assert_eq!(r.query, "");
        }

        let raw = "GET /healthz\u{00A0}junk?x=1 HTTP/1.1\r\nHost: x\r\n\r\n";
        let r = read_raw(raw.as_bytes()).await.unwrap();
        assert_eq!(r.path, "/healthz\u{00A0}junk");
        assert_eq!(r.query, "x=1");
    }

    /// 只按 ASCII 空格接受 `方法 SP 目标 SP 版本`：HTAB、连续空格、缺版本、
    /// 多一段、尾随空格、NBSP 混进方法都回 400（与代理路径同口径）。
    #[tokio::test]
    async fn read_request_只接受_ascii_空格分隔的规范请求行() {
        let malformed: &[&[u8]] = &[
            b"GET /healthz\tjunk HTTP/1.1\r\nHost: x\r\n\r\n",
            b"GET  /healthz HTTP/1.1\r\nHost: x\r\n\r\n",
            b"GET /healthz\r\nHost: x\r\n\r\n",
            b"GET /healthz HTTP/1.1 extra\r\nHost: x\r\n\r\n",
            b"GET /healthz HTTP/1.1 \r\nHost: x\r\n\r\n",
            "GET\u{00A0}/healthz HTTP/1.1\r\nHost: x\r\n\r\n".as_bytes(),
        ];
        for raw in malformed {
            let res = read_raw(raw).await;
            match res {
                Err(ReadError::BadRequest { status: 400, .. }) => {}
                other => panic!(
                    "畸形起始行必须回 400，实际：{other:?}；请求：{:?}",
                    String::from_utf8_lossy(raw)
                ),
            }
        }
    }
}
