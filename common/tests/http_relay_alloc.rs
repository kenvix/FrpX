//! Round 23 性能回归：HTTP 定长 / chunked / EOF 流式中继不得按块或按行分配。
//!
//! 旧 `relay_fixed` 每读一块（真实流上一次 `fill()` 最多 16 KiB）就
//! `HttpIo::take` → `to_vec()` 分配一块临时 `Vec`；server 的
//! `relay_request_body_tracked` 定长分支同样如此。chunked 中继的每条
//! chunk-size / trailer 行也会各分配一个 `String`，再加一个
//! `size_str.to_string()`。
//!
//! 现在定长 / EOF 直接借用 `HttpIo` 的缓冲写给下游（零分配零拷贝）；
//! chunked 的 body 只分配一次可复用的 scratch，chunk-size / trailer 行复用
//! 同一块行缓冲。
//!
//! 这里用计数全局分配器把分配次数钉死：输入放在 `HttpIo::with_prefill` 里，
//! 下游是逐字节校验但不分配的 `CheckingSink`，future 在单次 poll 内完成，
//! 因此计数不会被 Tokio runtime / 线程调度 / 测试并行干扰。本文件只有一个
//! 测试（计数是进程级的）。

use std::alloc::{GlobalAlloc, Layout, System};
use std::future::Future;
use std::pin::pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Waker};

use nfrp_common::http_relay::{
    relay_chunked_stream, relay_fixed, relay_request_body, relay_until_eof, HeadParts, HttpIo,
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

const CHUNK: usize = 64 * 1024;

struct CountingAlloc;

static ALLOCS: AtomicUsize = AtomicUsize::new(0);
static ALLOC_BYTES: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(new_size, Ordering::Relaxed);
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

fn counts() -> (usize, usize) {
    (
        ALLOCS.load(Ordering::Relaxed),
        ALLOC_BYTES.load(Ordering::Relaxed),
    )
}

/// 在计数窗口内执行 `f`，返回 `(结果, 分配次数, 分配字节数)`。
fn count_allocs<T>(f: impl FnOnce() -> T) -> (T, usize, usize) {
    let (a0, b0) = counts();
    let out = f();
    let (a1, b1) = counts();
    (out, a1 - a0, b1 - b0)
}

/// 单次 poll 驱动 future：预填输入 + 立即就绪的 `CheckingSink` 全程没有真正
/// 等待，所以不需要 Tokio runtime，也不会把 runtime 的分配算进窗口。
fn poll_ready<F: Future>(fut: F) -> F::Output {
    let mut fut = pin!(fut);
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    match fut.as_mut().poll(&mut cx) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("预填输入的中继不应挂起（否则计数会混入运行时分配）"),
    }
}

/// 逐字节校验下游输出、但自身不分配任何内存的 sink。
struct CheckingSink<'a> {
    expected: &'a [u8],
    pos: usize,
}

impl<'a> CheckingSink<'a> {
    fn new(expected: &'a [u8]) -> Self {
        Self { expected, pos: 0 }
    }

    fn assert_done(&self) {
        assert_eq!(self.pos, self.expected.len(), "下游收到的字节数不对");
    }
}

impl AsyncWrite for CheckingSink<'_> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let end = self.pos + buf.len();
        if self.expected.get(self.pos..end) != Some(buf) {
            return Poll::Ready(Err(std::io::Error::other(format!(
                "中继在偏移 {} 写入了意外字节",
                self.pos
            ))));
        }
        self.pos = end;
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

fn run_fixed(input: &[u8]) -> (usize, usize) {
    let mut up = HttpIo::with_prefill(tokio::io::empty(), input.to_vec());
    let mut sink = CheckingSink::new(input);
    let (res, allocs, bytes) =
        count_allocs(|| poll_ready(relay_fixed(&mut up, &mut sink, input.len())));
    res.expect("定长中继不应失败");
    sink.assert_done();
    assert_eq!(up.available(), 0, "定长中继必须恰好消费完输入");
    (allocs, bytes)
}

fn run_request_body_fixed(input: &[u8]) -> (usize, usize) {
    let head = HeadParts::parse(&[
        "POST / HTTP/1.1".to_string(),
        format!("Content-Length: {}", input.len()),
    ])
    .expect("测试请求头应合法");
    let mut up = HttpIo::with_prefill(tokio::io::empty(), input.to_vec());
    let mut sink = CheckingSink::new(input);
    let (res, allocs, bytes) =
        count_allocs(|| poll_ready(relay_request_body(&mut up, &mut sink, &head)));
    res.expect("定长请求体中继不应失败");
    sink.assert_done();
    assert_eq!(up.available(), 0);
    (allocs, bytes)
}

fn run_eof(input: &[u8]) -> (usize, usize) {
    let mut up = HttpIo::with_prefill(tokio::io::empty(), input.to_vec());
    let mut sink = CheckingSink::new(input);
    let (res, allocs, bytes) = count_allocs(|| poll_ready(relay_until_eof(&mut up, &mut sink)));
    res.expect("EOF 中继不应失败");
    sink.assert_done();
    assert_eq!(up.available(), 0);
    (allocs, bytes)
}

fn run_chunked(raw: &[u8]) -> (usize, usize) {
    let mut up = HttpIo::with_prefill(tokio::io::empty(), raw.to_vec());
    let mut sink = CheckingSink::new(raw);
    let (res, allocs, bytes) =
        count_allocs(|| poll_ready(relay_chunked_stream(&mut up, &mut sink)));
    res.expect("chunked 中继不应失败");
    sink.assert_done();
    assert_eq!(up.available(), 0, "chunked 中继必须恰好消费完输入");
    (allocs, bytes)
}

/// 旧形状对照：每块 `take()`（内部 `to_vec()`）→ `write_all`。
async fn legacy_fixed_relay<S: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    up: &mut HttpIo<S>,
    down: &mut W,
    n: usize,
) {
    let mut remaining = n;
    while remaining > 0 {
        let want = remaining.min(CHUNK);
        if up.available() == 0 {
            assert_ne!(up.fill().await.unwrap(), 0, "预填输入不应提前耗尽");
        }
        let take = up.available().min(want);
        let chunk = up.take(take);
        down.write_all(&chunk).await.unwrap();
        down.flush().await.unwrap();
        remaining -= chunk.len();
    }
}

fn run_legacy_fixed(input: &[u8]) -> (usize, usize) {
    let mut up = HttpIo::with_prefill(tokio::io::empty(), input.to_vec());
    let mut sink = CheckingSink::new(input);
    let ((), allocs, bytes) =
        count_allocs(|| poll_ready(legacy_fixed_relay(&mut up, &mut sink, input.len())));
    sink.assert_done();
    (allocs, bytes)
}

/// 生成带 chunk 扩展（偶数块）与 trailer 的 chunked 线格式。
fn chunked_wire(chunk_lens: &[usize]) -> Vec<u8> {
    let mut wire = Vec::new();
    for (i, &len) in chunk_lens.iter().enumerate() {
        wire.extend_from_slice(format!("{len:x}").as_bytes());
        if i % 2 == 0 {
            wire.extend_from_slice(b";ext=1");
        }
        wire.extend_from_slice(b"\r\n");
        let data: Vec<u8> = (0..len).map(|j| ((i * 37 + j) % 251) as u8).collect();
        wire.extend_from_slice(&data);
        wire.extend_from_slice(b"\r\n");
    }
    wire.extend_from_slice(b"0\r\nX-T: done\r\n\r\n");
    wire
}

#[test]
fn http_中继复用缓冲不按块或按行分配() {
    let body: Vec<u8> = (0..1024 * 1024).map(|i| (i % 251) as u8).collect();

    // ① 定长：1 块（64 KiB）与 16 块（1 MiB）都必须是零分配。
    let one = run_fixed(&body[..CHUNK]);
    let many = run_fixed(&body);
    assert_eq!(
        many, one,
        "定长中继的分配不能随块数增长（旧实现每块 take 一次）"
    );
    assert_eq!(
        many,
        (0, 0),
        "定长中继直接借用内部缓冲，整条体不应分配任何内存"
    );

    // 旧形状对照：每块 take → to_vec，16 块就是 16 次分配、1 MiB。
    let legacy = run_legacy_fixed(&body);
    assert_eq!(
        legacy,
        (16, body.len()),
        "旧 take 形状每 64 KiB 分配一次（16 次 / 1 MiB）"
    );

    // 请求体（relay_request_body 的 Content-Length 分支）同样直接借用内部缓冲。
    let req = run_request_body_fixed(&body);
    assert_eq!(req, (0, 0), "定长请求体也不应分配任何内存");

    // ② chunked：同样 64 KiB body，8 × 8 KiB 与 512 × 128 B 的分配必须相同。
    let raw8 = chunked_wire(&[8 * 1024; 8]);
    let raw512 = chunked_wire(&[128; 512]);
    let (small, small_bytes) = run_chunked(&raw8);
    let (large, large_bytes) = run_chunked(&raw512);
    assert_eq!(
        (large, large_bytes),
        (small, small_bytes),
        "chunked 中继的行解析分配不能随 chunk 数增长（旧实现每行 read_line + to_string）"
    );
    assert_eq!(
        (small, small_bytes),
        (2, 16 * 1024 + 64),
        "整条 chunked 只应分配 body scratch + 行缓冲"
    );

    // ③ read_line_into 原语：同一个行缓冲读 1024 行必须零分配。
    let many_lines = b"400;ext=1\r\n".repeat(1024);
    let mut up = HttpIo::with_prefill(tokio::io::empty(), many_lines);
    let mut line = Vec::with_capacity(64);
    let ((), line_allocs, line_bytes) = count_allocs(|| {
        poll_ready(async {
            for _ in 0..1024 {
                up.read_line_into(&mut line).await.unwrap();
            }
        })
    });
    assert_eq!(line, b"400;ext=1");
    assert_eq!(
        (line_allocs, line_bytes),
        (0, 0),
        "read_line_into 复用行缓冲后不应再按行分配"
    );

    // ④ EOF 定界（HTTP/1.0 式响应）也直接借用内部缓冲，不随块数分配。
    let one = run_eof(&body[..CHUNK]);
    let many = run_eof(&body);
    assert_eq!(many, one, "EOF 中继的分配也不能随块数增长");
    assert_eq!(many, (0, 0), "EOF 中继整条体不应分配任何内存");
}
