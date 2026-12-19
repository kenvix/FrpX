//! 带宽限流（对应 frp 的 `transport.bandwidthLimit`）。
//!
//! 为什么要限：一个不限速的代理能把整条上行链路吃满，
//! 于是同机器上的其它代理一起变慢。限流让带宽变成**可分配**的资源。
//!
//! 实现是令牌桶：
//!
//! ```text
//! 令牌以 rate 的速度持续生成，最多攒 1 秒的量（burst）；
//! 转发 n 字节要先拿到 n 个令牌，不够就睡到够为止。
//! ```
//!
//! 攒 1 秒的量意味着**允许短时突发到两倍速率**——这是刻意的：
//! 网页这类小响应不该被限速拖慢，真正被压住的是持续的大流量。
//!
//! 与官方 `bandwidthLimitMode` 对齐：限额 > 0 时**只有一端**执行限流 ——
//! 空值 / `client` 由 frpc 本地限流；`server` 由 frps 的代理级共享令牌桶
//! 限流（`SharedLimiter`，同一代理的全部连接与上下行共用）。可用
//! [`client_bandwidth_limit`] / [`server_bandwidth_limit`] 判定某端是否限流。

use std::{
    future::Future,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::{Duration, Instant},
};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::util::RELAY_BUF;

/// 限流读取单次最多预读多少字节。
///
/// 与 server `nlink::copy_throttled` 的 `clamp(1, 16 KiB)` 对齐：低速率时
/// 块大小 = rate（最多欠约 1 秒的令牌），高速率时最多 16 KiB。旧实现最多
/// 会为每条限流流分配 128 KiB 的 `read_scratch`，再加一份最多 128 KiB 的
/// `pending_read`；现在只有这一块最多 16 KiB 的缓冲（未消费数据也留在里面）。
const THROTTLE_READ_MAX: usize = 16 * 1024;

/// 令牌桶限流器；速率为 0 表示不限。
#[derive(Debug, Clone)]
pub struct Limiter {
    /// 每秒字节数；0 = 不限。
    rate: u64,
    /// 当前令牌数（字节）。
    tokens: f64,
    /// 上次补充令牌的时刻。
    last: Option<Instant>,
}

impl Limiter {
    /// 不限速。
    pub const fn unlimited() -> Self {
        Self {
            rate: 0,
            tokens: 0.0,
            last: None,
        }
    }

    /// 按每秒字节数构造。
    pub const fn new(bytes_per_sec: u64) -> Self {
        Self {
            rate: bytes_per_sec,
            tokens: 0.0,
            last: None,
        }
    }

    const fn enabled(&self) -> bool {
        self.rate > 0
    }

    /// 每秒字节数（0 = 不限）。
    pub const fn rate(&self) -> u64 {
        self.rate
    }

    /// 预约 `n` 个字节的令牌，返回需要等待的时长。
    ///
    /// 与旧实现不同，这里**立刻**记账并允许令牌为负：多个任务共用同一个
    /// 限流器时，后到者必须把先到者尚未睡完的欠账也算进去，否则两路
    /// 并发各睡各的会把总速率放大成两倍。`take` 只是预约后再睡。
    pub fn reserve(&mut self, n: u64) -> Duration {
        if !self.enabled() || n == 0 {
            return Duration::ZERO;
        }
        let now = Instant::now();
        let elapsed = self
            .last
            .map(|last| now.saturating_duration_since(last).as_secs_f64())
            .unwrap_or(0.0);
        self.tokens = (self.tokens + elapsed * self.rate as f64).min(self.rate as f64);
        self.last = Some(now);

        if self.tokens >= n as f64 {
            self.tokens -= n as f64;
            return Duration::ZERO;
        }
        let missing = n as f64 - self.tokens;
        self.tokens = -missing;
        Duration::from_secs_f64(missing / self.rate as f64)
    }

    /// 归还已预约但最终没有消费的令牌（写入只完成一部分 / 失败时）。
    pub fn refund(&mut self, n: u64) {
        if !self.enabled() || n == 0 {
            return;
        }
        self.tokens = (self.tokens + n as f64).min(self.rate as f64);
    }

    /// 取 `n` 个字节的令牌；不够就等到够。
    pub async fn take(&mut self, n: u64) {
        let wait = self.reserve(n);
        if wait > Duration::from_micros(200) {
            tokio::time::sleep(wait).await;
        }
    }
}

/// 可跨任务 / 跨连接共享的令牌桶。
///
/// 官方 frp 的 `bandwidthLimit` 是**每个代理一个** `rate.Limiter`，同一条
/// 代理的所有工作连接以及上下行方向共用它。`SharedLimiter` 就是那个
/// 共享句柄：`reserve` 在短锁里完成记账，等待发生在锁外，因此多个连接
/// 并发时总速率不会被各自放大。
#[derive(Debug)]
pub struct SharedLimiter {
    inner: std::sync::Mutex<Limiter>,
}

impl SharedLimiter {
    /// 按每秒字节数构造；0 表示不限。
    pub fn new(bytes_per_sec: u64) -> Self {
        Self {
            inner: std::sync::Mutex::new(Limiter::new(bytes_per_sec)),
        }
    }

    /// 每秒字节数（0 = 不限）。
    pub fn rate(&self) -> u64 {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).rate()
    }

    /// 预约 `n` 字节令牌，返回需要等待的时长（不睡眠，便于轮询式适配器）。
    pub fn reserve(&self, n: u64) -> Duration {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .reserve(n)
    }

    /// 归还已预约但未消费的令牌。
    pub fn refund(&self, n: u64) {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .refund(n);
    }

    /// 预约并等到额度可用。
    pub async fn take(&self, n: u64) {
        let wait = self.reserve(n);
        if wait > Duration::from_micros(200) {
            tokio::time::sleep(wait).await;
        }
    }
}

/// 给任意 `AsyncRead + AsyncWrite` 套一层共享令牌桶。
///
/// 读写**共用同一个** `SharedLimiter`，所以上下行合计不超过配置速率；
/// 这正对应官方对工作连接外层包 `limit.NewReader` + `limit.NewWriter` 的做法。
/// 读取时优先使用调用方的缓冲区，首次等待额度时才分配暂存空间。
/// 写入前预约额度，底层只接受部分字节时按实际写入量结算。
pub struct ThrottledStream<S> {
    inner: S,
    limiter: Arc<SharedLimiter>,
    read_cap: usize,
    /// 暂存数据位于 `read_scratch[pending_pos..pending_len]`。
    pending_pos: usize,
    pending_len: usize,
    read_sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    read_scratch: Vec<u8>,
    /// 已扣令牌、等待写进 inner 的字节数。
    reserved_write: usize,
    write_cap: usize,
    write_sleep: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl<S> ThrottledStream<S> {
    /// 用共享限流器包装一条流。`limiter` 的速率决定读取块大小上限，
    /// 避免低速率下一次读得太大导致长期透支。
    pub fn new(inner: S, limiter: Arc<SharedLimiter>) -> Self {
        let rate = limiter.rate();
        let cap = if rate == 0 {
            THROTTLE_READ_MAX
        } else {
            rate.min(THROTTLE_READ_MAX as u64) as usize
        }
        .max(1);
        Self {
            inner,
            limiter,
            pending_pos: 0,
            pending_len: 0,
            read_sleep: None,
            read_cap: cap,
            read_scratch: Vec::new(),
            reserved_write: 0,
            write_cap: if rate == 0 {
                RELAY_BUF
            } else {
                rate.min(RELAY_BUF as u64) as usize
            },
            write_sleep: None,
        }
    }

    fn refund_write(&mut self) {
        if self.reserved_write != 0 {
            self.limiter
                .refund(std::mem::take(&mut self.reserved_write) as u64);
        }
        self.write_sleep = None;
    }
}

impl<S> Drop for ThrottledStream<S> {
    fn drop(&mut self) {
        self.refund_write();
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for ThrottledStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        loop {
            if buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            if this.pending_pos < this.pending_len {
                if let Some(sleep) = this.read_sleep.as_mut() {
                    match sleep.as_mut().poll(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(()) => this.read_sleep = None,
                    }
                }
                let n = buf.remaining().min(this.pending_len - this.pending_pos);
                buf.put_slice(&this.read_scratch[this.pending_pos..this.pending_pos + n]);
                this.pending_pos += n;
                if this.pending_pos == this.pending_len {
                    this.pending_len = 0;
                    this.pending_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }

            let cap = this.read_cap.min(buf.remaining());
            let direct = this.read_scratch.is_empty();
            let read = {
                let dst = if direct {
                    buf.initialize_unfilled_to(cap)
                } else {
                    &mut this.read_scratch[..cap]
                };
                let mut rb = ReadBuf::new(dst);
                match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(Ok(())) => Poll::Ready(Ok(rb.filled().len())),
                    Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                }
            };
            match read {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => return Poll::Ready(Ok(())),
                Poll::Ready(Ok(n)) => {
                    let wait = this.limiter.reserve(n as u64);
                    if wait > Duration::from_micros(200) {
                        if direct {
                            this.read_scratch.resize(this.read_cap, 0);
                            this.read_scratch[..n].copy_from_slice(buf.initialize_unfilled_to(n));
                        }
                        this.pending_len = n;
                        this.pending_pos = 0;
                        this.read_sleep = Some(Box::pin(tokio::time::sleep(wait)));
                        continue;
                    }
                    if direct {
                        buf.advance(n);
                    } else {
                        buf.put_slice(&this.read_scratch[..n]);
                    }
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ThrottledStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        loop {
            if this.reserved_write == 0 {
                let n = buf.len().min(this.write_cap);
                let wait = this.limiter.reserve(n as u64);
                this.reserved_write = n;
                if wait > Duration::from_micros(200) {
                    this.write_sleep = Some(Box::pin(tokio::time::sleep(wait)));
                    continue;
                }
            }
            if let Some(sleep) = this.write_sleep.as_mut() {
                match sleep.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(()) => this.write_sleep = None,
                }
            }

            // 调用方这次给的缓冲可能比已预约的短（极少见）；多出的额度退回。
            if buf.len() < this.reserved_write {
                let extra = this.reserved_write - buf.len();
                this.reserved_write = buf.len();
                this.limiter.refund(extra as u64);
            }
            let n = this.reserved_write;
            match Pin::new(&mut this.inner).poll_write(cx, &buf[..n]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => {
                    this.refund_write();
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(k)) => {
                    this.reserved_write -= k;
                    this.refund_write();
                    return Poll::Ready(Ok(k));
                }
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        this.refund_write();
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

/// 按官方 frps 的包装顺序构建 UDP / SUDP 的工作流。
///
/// 调用方把 `FrpConn::into_stream()` 交出的裸流和握手期残留字节传进来；这里
/// 依次恢复 `leftover` 前缀、按需套上 `ProxyStream`（加解密 / 压缩），最后
/// 按需套上服务端共享限流器 [`ThrottledStream`]，结果直接交给
/// `FrpConn::new` 继续做 `UdpPacket` 消息帧读写。
///
/// 包装顺序很关键：
///
/// ```text
/// UdpPacket 帧 <-> FrpConn <-> ThrottledStream <-> ProxyStream <-> 工作连接
/// ```
///
/// 上游 `server/proxy/udp.go:219-225` 在 `WithEncryption` / `WithCompression`
/// 之后、`msg.NewUDPPacketReadWriter` 之前包 `limit.NewReader/Writer`，所以
/// 限的是**整条带帧工作流**（v1 的类型字节 + 长度头 + JSON/base64，或 v2
/// 的帧头 + 二进制编码），而不是 `UdpPacket.payload().len()`。由于上游把
/// limiter 放在加解密 / 压缩包装**外层**，实际计费的是解密 / 解压后的带帧
/// 明文：AES 的 IV/tag 或 snappy 压缩后的膨胀不会另行计费。这里保持同一
/// 语义（也与此前 `client/src/work_conn.rs` 给 UDP/SUDP 套限流器的顺序一致）。
///
/// `key` 为空且 `compress == false` 时跳过 `ProxyStream`；`limiter` 为空时
/// 跳过 `ThrottledStream`。调用方在两者都为空时应保留原 `FrpConn`（避免
/// 无谓地重建连接）；只要有任意一项需要包装，就必须整体重建 `FrpConn` 并
/// 恢复 `udp_binary` / v1 大报文能力等发送方元数据，不能只把其中一层套到
/// 已经解析过帧的 `FrpConn` 外面。
pub fn wrap_udp_work_stream(
    stream: crate::frp::stream::BoxStream,
    leftover: Vec<u8>,
    key: Option<[u8; crate::frp::v1::KEY_LEN]>,
    compress: bool,
    limiter: Option<Arc<SharedLimiter>>,
) -> crate::frp::stream::BoxStream {
    use crate::frp::{proxy_stream::ProxyStream, stream::PrefixedStream};

    let mut inner: crate::frp::stream::BoxStream = Box::pin(PrefixedStream::new(leftover, stream));
    if key.is_some() || compress {
        inner = Box::pin(ProxyStream::new(inner, key, compress));
    }
    match limiter {
        Some(limiter) => Box::pin(ThrottledStream::new(inner, limiter)),
        None => inner,
    }
}

/// Go `strconv.ParseFloat` 数值语法中的十进制部分（已去掉正负号）。
///
/// 允许 `1e3` / `1.5E+2` / `.5` / `1.` / `1.e2`，以及 Go 的数字分隔符
/// `1_000`（下划线必须夹在两个数字之间，和 `strconv.underscoreOK` 一致）。
fn go_decimal_float_syntax(s: &str) -> bool {
    let b = s.as_bytes();
    let digits_with_separators = |part: &[u8]| {
        !part.is_empty()
            && part.iter().enumerate().all(|(i, &c)| {
                c.is_ascii_digit()
                    || (c == b'_'
                        && i > 0
                        && i + 1 < part.len()
                        && part[i - 1].is_ascii_digit()
                        && part[i + 1].is_ascii_digit())
            })
    };
    let mut i = 0;
    let int_start = i;
    while i < b.len() && (b[i].is_ascii_digit() || b[i] == b'_') {
        i += 1;
    }
    let int_part = &b[int_start..i];
    if !int_part.is_empty() && !digits_with_separators(int_part) {
        return false;
    }
    let mut saw_digit = !int_part.is_empty();
    if i < b.len() && b[i] == b'.' {
        i += 1;
        let frac_start = i;
        while i < b.len() && (b[i].is_ascii_digit() || b[i] == b'_') {
            i += 1;
        }
        let frac_part = &b[frac_start..i];
        if !frac_part.is_empty() {
            if !digits_with_separators(frac_part) {
                return false;
            }
            saw_digit = true;
        }
    }
    if !saw_digit {
        return false;
    }
    if i < b.len() && (b[i] == b'e' || b[i] == b'E') {
        i += 1;
        if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
            i += 1;
        }
        let exp_start = i;
        while i < b.len() && (b[i].is_ascii_digit() || b[i] == b'_') {
            i += 1;
        }
        if !digits_with_separators(&b[exp_start..i]) {
            return false;
        }
    }
    i == b.len()
}

/// 解析 Go 语法中的十六进制浮点（`0x` 之后、不含正负号的部分）。
///
/// 例如 `1.8p1` / `1_0p2` / `.8p-1`；与 Go 一致，二进制指数 `p` 必须有。
/// 下划线只能夹在十六进制数字之间（紧跟 `0x` 前缀之后也算数字之后）。
fn go_hex_float_value(s: &str) -> Option<f64> {
    let b = s.as_bytes();
    let mut i = 0;
    let mut saw_dot = false;
    let mut saw_digit = false;
    let mut int_digits = 0i64;
    let mut leading_zeros = 0i64;
    let mut mantissa = 0u64;
    let mut mantissa_digits = 0i64;
    let mut saw_nonzero = false;
    while i < b.len() {
        let c = b[i];
        if c == b'_' {
            let prev_ok = i == 0 || b[i - 1].is_ascii_hexdigit();
            let next_ok = matches!(b.get(i + 1), Some(d) if d.is_ascii_hexdigit());
            if !prev_ok || !next_ok {
                return None;
            }
            i += 1;
            continue;
        }
        if c == b'.' {
            if saw_dot {
                return None;
            }
            saw_dot = true;
            i += 1;
            continue;
        }
        if !c.is_ascii_hexdigit() {
            break;
        }
        saw_digit = true;
        if !saw_dot {
            int_digits += 1;
        }
        let d = match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            _ => c - b'A' + 10,
        };
        if !saw_nonzero && d == 0 {
            leading_zeros += 1;
        } else {
            saw_nonzero = true;
            // 只保留 16 个有效十六进制位（64 bit）；其余位舍入误差远小于
            // 最终按 u64 截断 / 乘单位后的精度需求。
            if mantissa_digits < 16 {
                mantissa = mantissa * 16 + u64::from(d);
                mantissa_digits += 1;
            }
        }
        i += 1;
    }
    if !saw_digit || i >= b.len() || (b[i] != b'p' && b[i] != b'P') {
        return None;
    }
    i += 1;
    let mut exp_neg = false;
    if i < b.len() && (b[i] == b'+' || b[i] == b'-') {
        exp_neg = b[i] == b'-';
        i += 1;
    }
    let exp_start = i;
    let mut exp = 0i64;
    while i < b.len() {
        let c = b[i];
        if c == b'_' {
            if i == exp_start
                || !b[i - 1].is_ascii_digit()
                || !matches!(b.get(i + 1), Some(d) if d.is_ascii_digit())
            {
                return None;
            }
            i += 1;
            continue;
        }
        if !c.is_ascii_digit() {
            break;
        }
        // 指数足够大即可；限幅避免 i64 溢出。
        if exp < 1_000_000 {
            exp = exp * 10 + i64::from(c - b'0');
        }
        i += 1;
    }
    if i != b.len() || i == exp_start {
        return None;
    }
    if exp_neg {
        exp = -exp;
    }
    if mantissa == 0 {
        return Some(0.0);
    }
    // 保留的 mantissa 是小数点前 int_digits 位、去掉 leading_zeros 个前导零后的
    // 前 mantissa_digits 位：值 = mantissa * 16^(int_digits - leading_zeros -
    // mantissa_digits) * 2^exp。
    let binary_exp = 4 * (int_digits - leading_zeros - mantissa_digits) + exp;
    if binary_exp > 1100 {
        Some(f64::INFINITY)
    } else if binary_exp < -1200 {
        Some(0.0)
    } else {
        Some(mantissa as f64 * 2f64.powi(binary_exp as i32))
    }
}

/// 按 Go `strconv.ParseFloat` 的数值语法解析（官方
/// `BandwidthQuantity.UnmarshalString` 就是这样解析数字前缀的）。
///
/// 除常规十进制 / 科学计数法外，还接受前导 `+` / `-`、`_` 分隔符、
/// 十六进制浮点（`0x1p2`），以及 `Inf` / `Infinity` / `NaN`（大小写不敏感）。
fn parse_go_float(s: &str) -> Option<f64> {
    let s = s.trim();
    let (neg, body) = match s.as_bytes().first()? {
        b'+' => (false, &s[1..]),
        b'-' => (true, &s[1..]),
        _ => (false, s),
    };
    let value = if body.eq_ignore_ascii_case("nan") {
        f64::NAN
    } else if body.eq_ignore_ascii_case("inf") || body.eq_ignore_ascii_case("infinity") {
        f64::INFINITY
    } else if body.len() >= 2
        && body.as_bytes()[0] == b'0'
        && matches!(body.as_bytes()[1], b'x' | b'X')
    {
        go_hex_float_value(&body[2..])?
    } else {
        if !go_decimal_float_syntax(body) {
            return None;
        }
        let cleaned: String = body.chars().filter(|&c| c != '_').collect();
        cleaned.parse::<f64>().ok()?
    };
    Some(if neg { -value } else { value })
}

/// 把 `bandwidthLimit` 之类的字符串解析成"每秒字节数"。
///
/// 数字部分与官方 `pkg/config/types/types.go` 的
/// `BandwidthQuantity.UnmarshalString` 一致：用 Go `strconv.ParseFloat`
/// 的语法解析，所以支持科学计数法（`1e3KB` / `1.5E2MB`）、前导 `+`
/// （`+1KB`）、Go 数字分隔符（`1_000KB`）以及十六进制浮点（`0x1p2KB`）。
/// 官方只认全大写 `KB` / `MB`；为了兼容既有配置，另外保留大小写不敏感的
/// `B` / `K` / `M` / `G` / `GB` / `KiB` / `MiB` / `GiB` 和纯数字（按字节/秒）。
/// 单位换算与官方一致：`KB = 1024`、`MB = 1024*1024`（不是十进制 1000），
/// `GB` 同样按 1024 进制。
///
/// 和官方 `int64(f * base)` 一样先按 `f64` 相乘再截断为整数；`0`、负数、
/// `NaN` / 非有限值、乘法结果放不进官方 `int64`（官方 amd64 上会溢出成
/// 负数从而不限流）以及无法解析的输入都返回 `None`（调用方按不限流处理）。
pub fn parse_bandwidth(s: &str) -> Option<u64> {
    let t = s.trim();
    if t.is_empty() {
        return None;
    }
    let lower = t.to_ascii_lowercase();
    // 长单位排前面，避免 "KB" 被 "B" 截走、"MiB" 被 "B" 截走。
    #[rustfmt::skip]
    const UNITS: [(&str, f64); 11] = [
        ("gib", 1_024.0 * 1_024.0 * 1_024.0),
        ("kib", 1_024.0),
        ("mib", 1_024.0 * 1_024.0),
        ("kb", 1_024.0),
        ("mb", 1_024.0 * 1_024.0),
        ("gb", 1_024.0 * 1_024.0 * 1_024.0),
        ("b", 1.0),
        ("k", 1_024.0),
        ("m", 1_024.0 * 1_024.0),
        ("g", 1_024.0 * 1_024.0 * 1_024.0),
        ("", 1.0),
    ];
    for (unit, mul) in UNITS {
        let Some(prefix) = lower.strip_suffix(unit) else {
            continue;
        };
        // 允许数字与单位之间有空白（既有扩展：`2 MiB`）。
        let value = parse_go_float(t[..prefix.len()].trim())?;
        if !value.is_finite() || value <= 0.0 {
            return None;
        }
        let bytes = value * mul;
        if !bytes.is_finite() || bytes >= (i64::MAX as f64) {
            return None;
        }
        return Some(bytes as u64);
    }
    None
}

/// `bandwidthLimitMode` 的取值：默认 / 客户端侧限流。
pub const BANDWIDTH_LIMIT_MODE_CLIENT: &str = "client";
/// `bandwidthLimitMode` 的取值：由 frps 在工作流上执行限流。
pub const BANDWIDTH_LIMIT_MODE_SERVER: &str = "server";

/// 是不是"在服务端限流"的模式。
///
/// 官方配置把空值归一化成 `client`，只有显式写 `server` 才由 frps 建
/// limiter；客户端只在 `mode == client`（含未写）时建 limiter。这里比
/// 官方宽松一点：去首尾空白、大小写不敏感，避免配置文件里写成
/// `Server` / ` server ` 时两端都以为对方会限流。
pub fn is_server_limit_mode(mode: &str) -> bool {
    mode.trim()
        .eq_ignore_ascii_case(BANDWIDTH_LIMIT_MODE_SERVER)
}

/// 客户端（frpc）应执行的限流速率；`server` 模式返回 0（交给 frps）。
///
/// 空值 / `client` / 其它未知值都保持旧行为：由客户端限流。
pub fn client_bandwidth_limit(bandwidth_limit: &str, mode: &str) -> u64 {
    if is_server_limit_mode(mode) {
        0
    } else {
        parse_bandwidth(bandwidth_limit).unwrap_or(0)
    }
}

/// 服务端（frps）应执行的限流速率；只有 `server` 模式才返回非 0。
///
/// 官方 `server/proxy/proxy.go` 的 `NewProxy` 只有在
/// `BandwidthLimitMode == "server"` 且限额 > 0 时才创建 `rate.Limiter`。
pub fn server_bandwidth_limit(bandwidth_limit: &str, mode: &str) -> u64 {
    if is_server_limit_mode(mode) {
        parse_bandwidth(bandwidth_limit).unwrap_or(0)
    } else {
        0
    }
}

/// 单向拷贝并限速，返回搬运的字节数。
async fn copy_one<R, W>(mut r: R, mut w: W, limit: u64) -> std::io::Result<u64>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let mut buf = vec![0u8; RELAY_BUF];
    let mut limiter = Limiter::new(limit);
    let mut total = 0u64;
    loop {
        let n = r.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        limiter.take(n as u64).await;
        w.write_all(&buf[..n]).await?;
        // `write_all` 只保证数据被 acceptor 接收，不保证已送到对端：
        // WsStream / ProxyStream 会把未写完的帧/密文留在自带的 pending 缓冲里，
        // 直到下一次写或 flush。这里不 flush 就回去等下一次 read，会让
        // "发完一个请求然后等响应"的场景永久卡住（带宽限流路径尤其常见）。
        // 对 TcpStream 等无缓冲实现，flush 是 no-op，不会增加开销。
        w.flush().await?;
        total += n as u64;
    }
    // 让对端看到 EOF，否则 HTTP/1.1 keep-alive 这类协议会一直等
    let _ = w.shutdown().await;
    Ok(total)
}

/// 用共享令牌桶限流的双向转发（`0` = 不限）。
///
/// `up == down`（frp 配置里唯一的用法）时，上下行**合计**不超过限速：
/// 包一层 [`ThrottledStream`] 后走与 [`crate::util::relay_between`] 相同的
/// `copy_bidirectional` 路径 —— 半关闭（一侧 shutdown 写端）能正常收尾，
/// 不会把工作连接挂住。这对应官方给工作连接外层包 `limit.NewReader` /
/// `limit.NewWriter` 的语义（官方也是上下行共用一个 `rate.Limiter`）。
///
/// 只有 `up != down` 时才退回两方向各自限流（兼容旧调用 / 非对称限速）。
pub async fn relay_throttled<A, B>(a: A, b: B, up: u64, down: u64) -> std::io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    B: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    if up == down {
        let limiter = Arc::new(SharedLimiter::new(up));
        return relay_throttled_shared(a, b, limiter).await;
    }

    let (ar, aw) = tokio::io::split(a);
    let (br, bw) = tokio::io::split(b);

    struct AbortOnDrop<T>(tokio::task::JoinHandle<T>);
    impl<T> Drop for AbortOnDrop<T> {
        fn drop(&mut self) {
            self.0.abort();
        }
    }
    let mut t1 = AbortOnDrop(tokio::spawn(copy_one(ar, bw, up)));
    let mut t2 = AbortOnDrop(tokio::spawn(copy_one(br, aw, down)));

    // 一个方向结束（对端 EOF）后，另一个方向通常也会很快结束。
    // 给它 10 秒收尾是为了拿到准确的回程字节数；超时就直接取消 ——
    // 有些服务端收到半关闭并不会主动断开，死等会把连接挂住。
    let up_bytes = match (&mut t1.0).await {
        Ok(r) => r?,
        Err(e) => return Err(std::io::Error::other(e)),
    };
    match tokio::time::timeout(Duration::from_secs(10), &mut t2.0).await {
        Ok(Ok(Ok(down))) => Ok((up_bytes, down)),
        Ok(Ok(Err(e))) => Err(e),
        Ok(Err(e)) => Err(std::io::Error::other(e)),
        Err(_) => {
            // 超时后必须显式 abort 并 await，确保另一方向持有的两个
            // split half 与 128 KiB 缓冲真正释放（仅 drop JoinHandle 会 detach）。
            t2.0.abort();
            let _ = (&mut t2.0).await;
            Ok((up_bytes, 0))
        }
    }
}

/// 用调用方提供的共享限流器执行双向转发。
///
/// 与 [`relay_throttled`] 的区别：限流器由调用方按"每个代理一个"持有，
/// 多条工作连接（以及后续方向）共用同一份额度，残留的欠账会带到下一条
/// 连接上，和官方 `rate.Limiter` 的生命周期一致。`b`（工作连接一侧）被
/// 包上限流器，`a` 保持原样；返回值方向与 `a -> b` / `b -> a` 一致。
pub async fn relay_throttled_shared<A, B>(
    a: A,
    b: B,
    limiter: Arc<SharedLimiter>,
) -> std::io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin + 'static,
    B: AsyncRead + AsyncWrite + Unpin + 'static,
{
    let mut a = a;
    let mut b = ThrottledStream::new(b, limiter);
    crate::util::relay_between(&mut a, &mut b).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn available_credit_reads_into_the_callers_buffer() {
        let limiter = Arc::new(SharedLimiter::new(128));
        limiter.refund(128);
        let mut stream = ThrottledStream::new(&b"ready"[..], limiter);
        let mut buf = [0; 5];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ready");
        assert_eq!(stream.read_scratch.capacity(), 0);
    }

    #[tokio::test]
    async fn cancelled_and_partial_writes_only_charge_delivered_bytes() {
        let limiter = Arc::new(SharedLimiter::new(100));
        let mut stream = ThrottledStream::new(tokio::io::sink(), limiter.clone());
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(Pin::new(&mut stream)
            .poll_write(&mut cx, &[0; 100])
            .is_pending());
        drop(stream);
        assert_eq!(limiter.inner.lock().unwrap().tokens, 0.0);

        limiter.refund(100);
        let (writer, _reader) = tokio::io::duplex(3);
        let mut stream = ThrottledStream::new(writer, limiter.clone());
        assert_eq!(stream.write(&[0; 100]).await.unwrap(), 3);
        assert_eq!(limiter.inner.lock().unwrap().tokens, 97.0);
        stream.shutdown().await.unwrap();
        drop(stream);
        assert_eq!(limiter.inner.lock().unwrap().tokens, 97.0);
    }

    #[test]
    fn bandwidth_strings() {
        // 官方 types.go: KB = 1024, MB = 1024*1024（不是 1000 进制）。
        assert_eq!(parse_bandwidth("100KB"), Some(100 * 1024));
        assert_eq!(parse_bandwidth("1MB"), Some(1024 * 1024));
        assert_eq!(parse_bandwidth("25MB"), Some(25 * 1024 * 1024));
        assert_eq!(parse_bandwidth("1.5KB"), Some(1536));
        assert_eq!(parse_bandwidth("1KB"), Some(1024));
        assert_eq!(parse_bandwidth("500"), Some(500));
        assert_eq!(parse_bandwidth("2 MiB"), Some(2 * 1024 * 1024));
        // 既有兼容单位保持可用，但同样是 1024 进制。
        assert_eq!(parse_bandwidth("1K"), Some(1024));
        assert_eq!(parse_bandwidth("1M"), Some(1024 * 1024));
        assert_eq!(parse_bandwidth("1GB"), Some(1024 * 1024 * 1024));
        assert_eq!(parse_bandwidth("0"), None, "0 表示不限");
        assert_eq!(parse_bandwidth(""), None);
        assert_eq!(parse_bandwidth("abc"), None, "非法输入要返回 None 而不是崩");
        assert_eq!(parse_bandwidth("1XB"), None, "未知单位不认");
    }

    /// Round 21 extra：官方 `BandwidthQuantity.UnmarshalString` 用
    /// `strconv.ParseFloat` 解析数字，所以 `1e3KB` / `+1KB` / `1_000KB` /
    /// 十六进制浮点等写法都是合法限额，不能解析成 `None` 而静默不限流。
    #[test]
    fn bandwidth_go_float_forms() {
        for (s, want) in [
            ("1e3KB", 1_024_000u64),
            ("1E3KB", 1_024_000),
            ("1.5e2KB", 153_600),
            ("1e+3KB", 1_024_000),
            ("1e-3KB", 1),
            (".5KB", 512),
            ("1.KB", 1_024),
            ("+1KB", 1_024),
            ("+1.5KB", 1_536),
            ("1_000KB", 1_024_000),
            ("1_0.0_1KB", 10_250),
            ("1e1_0KB", 10_240_000_000_000),
            ("0x1p2KB", 4_096),
            ("0x1.8p1KB", 3_072),
            ("0x1_0p2KB", 65_536),
            ("+0x1p2KB", 4_096),
            ("0x1p-2KB", 256),
            ("0x1p2MB", 4_194_304),
            ("1e3MB", 1_048_576_000),
            ("1e3GB", 1_073_741_824_000),
            ("1e3kb", 1_024_000),
            ("1e3MiB", 1_048_576_000),
            ("1e3 KiB", 1_024_000),
            ("1e3 K", 1_024_000),
            ("1e3B", 1_000),
            ("1e3", 1_000),
            (" 1e3KB ", 1_024_000),
            ("1e3 KB", 1_024_000),
        ] {
            assert_eq!(parse_bandwidth(s), Some(want), "input={s:?}");
        }
    }

    /// `strconv.ParseFloat` 不认的写法仍必须返回 `None`；尤其注意
    /// 下划线只能夹在数字之间、十六进制浮点必须带 `p` 指数。
    #[test]
    fn bandwidth_invalid_go_float_forms() {
        for s in [
            "1e",
            "1e+",
            "1e-",
            "1e_3KB",
            "1e+_3KB",
            "1e3_KB",
            "1__0KB",
            "1_.5KB",
            "1._5KB",
            "_1KB",
            "1..2KB",
            ".KB",
            "0x1KB",
            "0x1pKB",
            "0x1p_2KB",
            "0x1_p2KB",
            "0x1p2_KB",
            "0x1.8p1_KB",
            "1e999KB",
            "1e308KB",
            "NaNKB",
            "InfKB",
            "-InfKB",
            "-1KB",
            "0KB",
            "1XB",
            "1e3KiBx",
        ] {
            assert_eq!(parse_bandwidth(s), None, "input={s:?}");
        }
    }

    /// 新接受的官方数字写法在 client / server 两种限流模式下都要得到正确
    /// 速率，并且仍然只有配置的那一端建限流器（另一端必须是 0）。
    #[test]
    fn bandwidth_official_numeric_forms_in_both_modes() {
        for (limit, want) in [
            ("1e3KB", 1_024_000u64),
            ("1.5e2KB", 153_600),
            ("+1KB", 1_024),
            ("1_000KB", 1_024_000),
            ("0x1p2KB", 4_096),
            ("1e3MB", 1_048_576_000),
            ("1e3GB", 1_073_741_824_000),
        ] {
            for mode in ["", "client", "CLIENT"] {
                assert_eq!(
                    client_bandwidth_limit(limit, mode),
                    want,
                    "client limit={limit:?} mode={mode:?}"
                );
                assert_eq!(
                    server_bandwidth_limit(limit, mode),
                    0,
                    "server limit={limit:?} mode={mode:?}"
                );
            }
            for mode in ["server", "Server", " server "] {
                assert_eq!(
                    server_bandwidth_limit(limit, mode),
                    want,
                    "server limit={limit:?} mode={mode:?}"
                );
                assert_eq!(
                    client_bandwidth_limit(limit, mode),
                    0,
                    "client limit={limit:?} mode={mode:?}"
                );
            }
        }
    }

    /// 官方 camelCase TOML 的 `bandwidthLimit = "1e3KB"` 必须原样通过配置
    /// 解析，并在所选限流模式下得到非 0 速率（修复前两端都是 0 = 不限流）。
    #[test]
    fn bandwidth_go_float_forms_survive_config_parse() {
        for (mode_line, client_want, server_want) in [
            ("", 1_024_000u64, 0u64),
            ("bandwidthLimitMode = \"server\"", 0, 1_024_000),
        ] {
            let raw = format!(
                r#"
serverAddr = "127.0.0.1"
[[proxies]]
name = "throttle"
type = "tcp"
localIP = "127.0.0.1"
localPort = 8080
remotePort = 8081

[proxies.transport]
bandwidthLimit = "1e3KB"
{mode_line}
"#
            );
            let cfg = crate::config::parse_client(&raw).expect("官方 camelCase 配置应能解析");
            assert_eq!(cfg.proxies.len(), 1);
            let p = &cfg.proxies[0];
            assert_eq!(p.bandwidth_limit, "1e3KB");
            assert_eq!(
                client_bandwidth_limit(&p.bandwidth_limit, &p.bandwidth_limit_mode),
                client_want,
                "mode_line={mode_line:?}"
            );
            assert_eq!(
                server_bandwidth_limit(&p.bandwidth_limit, &p.bandwidth_limit_mode),
                server_want,
                "mode_line={mode_line:?}"
            );
        }
    }

    /// Round 5：限流模式决定由哪一端限流，且两端不能同时生效。
    #[test]
    fn 限流模式只由一端执行且_server_大小写空白不敏感() {
        let limit = "10KB";
        // 默认 / client：客户端按旧行为限流，服务端不限。
        for mode in ["", "client", " client ", "CLIENT"] {
            assert_eq!(
                client_bandwidth_limit(limit, mode),
                10 * 1024,
                "mode={mode:?} 应保持客户端限流"
            );
            assert_eq!(
                server_bandwidth_limit(limit, mode),
                0,
                "mode={mode:?} 服务端不应重复限流"
            );
        }
        // server：只有服务端限流，客户端必须跳过（否则双重限流）。
        for mode in ["server", " server ", "SERVER", "Server"] {
            assert_eq!(
                client_bandwidth_limit(limit, mode),
                0,
                "mode={mode:?} 客户端必须跳过限流"
            );
            assert_eq!(
                server_bandwidth_limit(limit, mode),
                10 * 1024,
                "mode={mode:?} 服务端必须执行限流"
            );
        }
        // 未配 / 0 / 非法值：两端都不限流。
        for limit in ["", "0", "abc"] {
            assert_eq!(client_bandwidth_limit(limit, ""), 0);
            assert_eq!(server_bandwidth_limit(limit, "server"), 0);
        }
    }

    /// 共享令牌桶的读写共用同一份额度：读 20KB 在 40KB/s 下要等约 0.5 秒。
    #[tokio::test]
    async fn 限流流把读写记在同一个桶上() {
        let limiter = Arc::new(SharedLimiter::new(40_000));
        let (server, mut client) = tokio::io::duplex(256 * 1024);
        let mut server = ThrottledStream::new(server, limiter);
        let payload = vec![0x5Au8; 20_000];
        let payload_for_writer = payload.clone();
        let t0 = Instant::now();
        let writer = tokio::spawn(async move {
            client.write_all(&payload_for_writer).await.unwrap();
            client.shutdown().await.unwrap();
        });
        let mut got = Vec::new();
        server.read_to_end(&mut got).await.expect("读取限流流");
        writer.await.unwrap();
        let elapsed = t0.elapsed();
        assert_eq!(got, payload, "限流不能丢字节或改写内容");
        assert!(
            elapsed >= Duration::from_millis(300),
            "40KB/s 读 20KB 应等待约 0.5 秒，实际 {elapsed:?}"
        );
    }

    /// 读取上限按速率设置，首次等待前无需额外缓冲区。
    #[test]
    fn 限流读缓冲按速率缩小且上限16k() {
        for (rate, want) in [
            (0u64, THROTTLE_READ_MAX),
            (1, 1),
            (512, 512),
            (16 * 1024, 16 * 1024),
            (1024 * 1024, 16 * 1024),
            (100 * 1024 * 1024, 16 * 1024),
        ] {
            let ts = ThrottledStream::new(tokio::io::empty(), Arc::new(SharedLimiter::new(rate)));
            assert_eq!(ts.read_cap, want, "rate={rate}");
            assert!(ts.read_cap <= THROTTLE_READ_MAX);
            assert_eq!(ts.read_scratch.capacity(), 0);
            assert_eq!(ts.pending_len, 0);
        }
    }

    /// 即使限流速率远高于 16KiB 缓冲上限，等待时长仍按实际字节 / rate 计算：
    /// 32KiB @ 64KiB/s 约 0.5 秒（旧实现会一次读 32KiB，结果相同；新实现
    /// 分两块读但累计令牌账本一样）。
    #[tokio::test]
    async fn 限流读在高速率下速率仍准确() {
        let limiter = Arc::new(SharedLimiter::new(64 * 1024));
        let (server, mut client) = tokio::io::duplex(128 * 1024);
        let mut server = ThrottledStream::new(server, limiter);
        let payload = vec![0x3cu8; 32 * 1024];
        let p2 = payload.clone();
        let t0 = Instant::now();
        let writer = tokio::spawn(async move {
            client.write_all(&p2).await.unwrap();
            client.shutdown().await.unwrap();
        });
        let mut got = Vec::new();
        server.read_to_end(&mut got).await.expect("读取限流流");
        writer.await.unwrap();
        let elapsed = t0.elapsed();
        assert_eq!(got, payload);
        assert!(
            elapsed >= Duration::from_millis(300),
            "32KiB @ 64KiB/s 应等待约 0.5 秒，实际 {elapsed:?}"
        );
        assert!(elapsed < Duration::from_secs(3), "等待过久：{elapsed:?}");
    }

    /// 调用方只给 37 字节的小缓冲时，每次读都会进入「先扣令牌再等」的
    /// pending 路径；未交付的剩余字节必须留在 read_scratch 里逐段交付，
    /// 不能丢、不能重复，也不能读坏后续块。
    #[tokio::test]
    async fn 限流读_小缓冲pending路径不丢字节() {
        let limiter = Arc::new(SharedLimiter::new(64 * 1024));
        let (server, mut client) = tokio::io::duplex(64 * 1024);
        let mut server = ThrottledStream::new(server, limiter);
        let payload: Vec<u8> = (0..4096u32).map(|i| (i % 251) as u8).collect();
        let p2 = payload.clone();
        let writer = tokio::spawn(async move {
            client.write_all(&p2).await.unwrap();
            client.shutdown().await.unwrap();
        });
        let mut got = Vec::with_capacity(payload.len());
        let mut small = [0u8; 37];
        loop {
            let n = tokio::time::timeout(Duration::from_secs(5), server.read(&mut small[..]))
                .await
                .expect("小缓冲限流读取超时")
                .expect("小缓冲限流读取失败");
            if n == 0 {
                break;
            }
            got.extend_from_slice(&small[..n]);
        }
        writer.await.unwrap();
        assert_eq!(got, payload, "pending 路径必须逐字节保序交付");
    }

    /// 共享令牌桶的写方向也要真的等待；20KB @ 40KB/s 约 0.5 秒。
    #[tokio::test]
    async fn 限流流的写方向也要等待() {
        let limiter = Arc::new(SharedLimiter::new(40_000));
        let (server, mut client) = tokio::io::duplex(256 * 1024);
        let mut server = ThrottledStream::new(server, limiter);
        let payload = vec![0xA5u8; 20_000];
        let t0 = Instant::now();
        let reader = tokio::spawn(async move {
            let mut got = Vec::new();
            client.read_to_end(&mut got).await.unwrap();
            got
        });
        server.write_all(&payload).await.expect("写入限流流");
        server.shutdown().await.expect("关闭写端");
        let got = reader.await.unwrap();
        let elapsed = t0.elapsed();
        assert_eq!(got, payload);
        assert!(
            elapsed >= Duration::from_millis(300),
            "40KB/s 写 20KB 应等待约 0.5 秒，实际 {elapsed:?}"
        );
    }

    /// 改走 `copy_bidirectional` 后，半关闭仍必须收尾并返回。
    #[tokio::test]
    async fn 共享限流转发在半关闭后必须返回() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (a_server, mut a_client) = tokio::io::duplex(64 * 1024);
        let (b_server, mut b_client) = tokio::io::duplex(64 * 1024);
        let limiter = Arc::new(SharedLimiter::new(1_000_000));
        let relay =
            tokio::spawn(async move { relay_throttled_shared(a_server, b_server, limiter).await });

        a_client.write_all(b"hello").await.unwrap();
        a_client.shutdown().await.unwrap();
        let mut got = Vec::new();
        b_client.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"hello");

        b_client.write_all(b"world").await.unwrap();
        b_client.shutdown().await.unwrap();
        let mut back = Vec::new();
        a_client.read_to_end(&mut back).await.unwrap();
        assert_eq!(back, b"world");

        let r = tokio::time::timeout(Duration::from_secs(2), relay)
            .await
            .expect("半关闭后转发必须返回")
            .expect("任务不应 panic")
            .expect("转发不应报错");
        assert_eq!(r, (5, 5));
    }

    #[tokio::test]
    async fn unlimited_never_waits() {
        let mut l = Limiter::unlimited();
        let t0 = Instant::now();
        // 就算一次取 1GB 也不该等
        l.take(1_000_000_000).await;
        assert!(t0.elapsed() < Duration::from_millis(50), "不限速时不能阻塞");
    }

    /// 限速的核心是"睡多久"要算对：10 KB/s 下搬 10 KB 至少得 1 秒。
    #[tokio::test]
    async fn small_rate_slows_down_large_transfers() {
        let mut l = Limiter::new(10_000);
        let t0 = Instant::now();
        // 第一次取：桶是空的，要等
        l.take(10_000).await;
        let elapsed = t0.elapsed();
        assert!(
            elapsed >= Duration::from_millis(500),
            "10KB/s 下取 10KB 至少要等接近 1 秒，实际 {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn burst_is_allowed_up_to_one_second() {
        let mut l = Limiter::new(1_000_000);
        // 先让它攒一会儿，然后一次取走 —— 攒下的令牌不该被浪费
        tokio::time::sleep(Duration::from_millis(100)).await;
        let t0 = Instant::now();
        l.take(50_000).await;
        assert!(
            t0.elapsed() < Duration::from_millis(80),
            "攒够令牌后不该再等：{:?}",
            t0.elapsed()
        );
    }

    /// 端到端：走一遍限流拷贝，数据必须一个字节不少。
    #[tokio::test]
    async fn throttled_copy_keeps_every_byte() {
        let payload = vec![0xABu8; 64 * 1024];
        let (client, mut server) = tokio::io::duplex(256 * 1024);
        let (_r, w) = tokio::io::split(client);

        let p2 = payload.clone();
        let writer = tokio::spawn(async move {
            // Cursor 包住 owned Vec 才能送进 spawn（借用活不过 'static）
            copy_one(std::io::Cursor::new(p2), w, 400_000).await
        });

        let mut got = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut server, &mut got)
            .await
            .expect("读到 EOF");
        let n = writer.await.expect("任务").expect("拷贝");
        assert_eq!(n, payload.len() as u64, "拷贝计数要准");
        assert_eq!(got.len(), payload.len(), "限速不能丢字节");
        assert!(got.iter().all(|b| *b == 0xAB), "内容不能被改写");
    }

    /// 限速到 400KB/s 传 64KB 至少要有可感知的等待，否则说明限流根本没生效。
    #[tokio::test]
    async fn throttled_copy_actually_waits() {
        let payload = vec![0u8; 200 * 1024];
        let (client, mut server) = tokio::io::duplex(1024 * 1024);
        let (_r, w) = tokio::io::split(client);

        let p2 = payload.clone();
        let t0 = Instant::now();
        let writer =
            tokio::spawn(async move { copy_one(std::io::Cursor::new(p2), w, 200_000).await });
        let mut got = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut server, &mut got)
            .await
            .expect("读到 EOF");
        writer.await.unwrap().unwrap();
        let elapsed = t0.elapsed();
        assert_eq!(got.len(), payload.len());
        assert!(
            elapsed >= Duration::from_millis(300),
            "200KB/s 传 200KB 至少要 0.3 秒以上，实际 {elapsed:?} —— 限流没生效？"
        );
    }

    /// 回归（Round 5）：`copy_one` 每次写完必须 flush。
    ///
    /// `ProxyStream::poll_write` 在底层只接收部分字节时会报告"已消费"，
    /// 剩余密文留在 `pending_out`；若不 flush 就回去 `read`，当源端还开着
    /// 但暂时没有下一块数据时，对端会永远等不到这帧的尾部。这里用 64 字节
    /// 的底层 duplex 强制部分写，并在源端不关闭的情况下读取整份数据。
    #[tokio::test]
    async fn 限流拷贝写完须_flush_加密流() {
        use crate::frp::proxy_stream::ProxyStream;

        let key = [0x42u8; 16];
        let payload: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();

        let (src_r, mut src_w) = tokio::io::duplex(64 * 1024);
        let (outer_a, outer_b) = tokio::io::duplex(64);
        let dst = ProxyStream::new(outer_a, Some(key), false);
        let writer = tokio::spawn(copy_one(src_r, dst, 0));

        src_w.write_all(&payload).await.unwrap();
        src_w.flush().await.unwrap();

        let mut reader = ProxyStream::new(outer_b, Some(key), false);
        let mut got = vec![0u8; payload.len()];
        tokio::time::timeout(Duration::from_secs(2), reader.read_exact(&mut got))
            .await
            .expect("限流拷贝未 flush：源端尚未 EOF 时对端收不到完整数据")
            .expect("读取失败");
        assert_eq!(got, payload);

        // 源端保持打开时 copy_one 仍在等下一次 read；关掉后应正常结束并计数。
        drop(src_w);
        let n = writer.await.unwrap().unwrap();
        assert_eq!(n, payload.len() as u64);
    }

    /// 回归（Round 5）：WebSocket 帧被部分写进底层流时同样要靠 `flush`
    /// 把 `WsStream` 的 pending 帧排空；否则限流 + WebSocket 会静默卡死。
    #[tokio::test]
    async fn 限流拷贝写完须_flush_websocket_流() {
        let payload: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();

        let (src_r, mut src_w) = tokio::io::duplex(64 * 1024);
        let (ws_a, ws_b) = tokio::io::duplex(64);
        let server = tokio::spawn(async move { crate::ws::accept(ws_b).await });
        let ws_client = crate::ws::connect(ws_a, "example.com", crate::ws::FRP_WS_PATH, &[])
            .await
            .expect("WebSocket 客户端握手");
        let mut ws_server = server.await.unwrap().expect("WebSocket 服务端握手");
        let writer = tokio::spawn(copy_one(src_r, ws_client, 0));

        src_w.write_all(&payload).await.unwrap();
        src_w.flush().await.unwrap();

        let mut got = vec![0u8; payload.len()];
        tokio::time::timeout(Duration::from_secs(2), ws_server.read_exact(&mut got))
            .await
            .expect("限流拷贝未 flush：源端尚未 EOF 时 WebSocket 帧尾部收不到")
            .expect("读取失败");
        assert_eq!(got, payload);

        drop(src_w);
        let n = writer.await.unwrap().unwrap();
        assert_eq!(n, payload.len() as u64);
    }
}
