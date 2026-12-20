//! Round 24 性能回归：默认 epoll 中继路径的 2 × 128 KiB 缓冲必须复用。
//!
//! 旧实现每次 `relay_between` 都在两个方向各 `vec![0u8; RELAY_BUF]`：
//! 一条新连接 256 KiB 的分配 / 清零 / 释放，短连接（HTTP 小请求、探活）
//! 会被这部分固定成本主导。现在缓冲走线程本地小池（每线程最多 2 块，
//! 正好覆盖一条双向中继的两个方向），稳态中继不再分配这 256 KiB；
//! 取消 / 提前返回时未来被 drop，RAII 的缓冲归还同样成立。
//! 旧实现实测每条中继 4 次分配 / 262,224 B（2 × 128 KiB + 2 个 split Arc）；
//! 新实现冷启动 2 次 / 262,144 B、稳态与取消后均为 0 / 0。
//!
//! 这里用计数全局分配器把分配次数钉死，并用手工 `poll` 驱动两条
//! “门控”内存流，让两个方向都先读到 4 KiB 后挂起 —— 这样两个方向
//! 的缓冲确实同时在场（不会因一个方向先跑完而共用一块）。全程不建
//! Tokio runtime、不触发定时器，计数窗口里只有中继自身的分配。

use std::alloc::{GlobalAlloc, Layout, System};
use std::future::Future;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use frpx_common::util::{relay_between, RELAY_BUF};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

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

/// 内存里的 `AsyncRead + AsyncWrite`：读侧按顺序吐 `incoming`，写侧逐字节
/// 核对 `expected`。`gate` 存在时先只吐 4 KiB 然后挂起，直到 `gate` 打开。
///
/// 这样第一条中继在单次 `poll` 后两个方向都持有自己的 128 KiB 缓冲并
/// 返回 `Pending`，然后放行、完成；后续中继在稳态里应复用这两块。
struct MemStream {
    incoming: Arc<[u8]>,
    read_pos: usize,
    expected: Arc<[u8]>,
    write_pos: usize,
    gate: Option<Arc<AtomicBool>>,
    gate_served: bool,
    shutdown: bool,
}

const GATE_CHUNK: usize = 4 * 1024;

impl MemStream {
    fn plain(incoming: Arc<[u8]>, expected: Arc<[u8]>) -> Self {
        Self {
            incoming,
            read_pos: 0,
            expected,
            write_pos: 0,
            gate: None,
            gate_served: false,
            shutdown: false,
        }
    }

    fn gated(incoming: Arc<[u8]>, expected: Arc<[u8]>, gate: Arc<AtomicBool>) -> Self {
        Self {
            gate: Some(gate),
            ..Self::plain(incoming, expected)
        }
    }

    fn assert_done(&self) {
        assert_eq!(self.read_pos, self.incoming.len(), "读端没消费完");
        assert_eq!(self.write_pos, self.expected.len(), "写端没收到全部字节");
        assert!(self.shutdown, "中继结束后必须 shutdown 写端");
    }
}

impl AsyncRead for MemStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if let Some(gate) = &this.gate {
            if !this.gate_served {
                let n = (this.incoming.len() - this.read_pos)
                    .min(GATE_CHUNK)
                    .min(buf.remaining());
                if n > 0 {
                    buf.put_slice(&this.incoming[this.read_pos..this.read_pos + n]);
                    this.read_pos += n;
                    this.gate_served = true;
                    return Poll::Ready(Ok(()));
                }
            } else if !gate.load(Ordering::Acquire) {
                return Poll::Pending;
            }
        }
        let n = (this.incoming.len() - this.read_pos).min(buf.remaining());
        if n > 0 {
            buf.put_slice(&this.incoming[this.read_pos..this.read_pos + n]);
            this.read_pos += n;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for MemStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        let end = this.write_pos + buf.len();
        assert!(
            end <= this.expected.len(),
            "写端收到超出预期的字节：{} + {} > {}",
            this.write_pos,
            buf.len(),
            this.expected.len()
        );
        assert_eq!(
            &this.expected[this.write_pos..end],
            buf,
            "中继写入了错误字节（偏移 {}）",
            this.write_pos
        );
        this.write_pos = end;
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
        self.get_mut().shutdown = true;
        Poll::Ready(Ok(()))
    }
}

fn data(len: usize, seed: u8) -> Arc<[u8]> {
    (0..len)
        .map(|i| ((i.wrapping_mul(37).wrapping_add(seed as usize)) % 251) as u8)
        .collect::<Vec<_>>()
        .into()
}

/// 手工驱动一个已就绪的中继直到完成（门控已打开时不会再 Pending，除非
/// coop 预算耗尽；这里数据量 < 10 个缓冲，不会触发）。
fn poll_to_completion<F: Future>(fut: &mut std::pin::Pin<&mut F>) -> F::Output {
    let waker = Waker::noop();
    let mut cx = Context::from_waker(waker);
    loop {
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(out) => return out,
            Poll::Pending => std::thread::yield_now(),
        }
    }
}

#[test]
fn relay_稳态复用_128kib_双向缓冲_且取消时归还() {
    let upload = data(5 * RELAY_BUF + 123, 1);
    let download = data(3 * RELAY_BUF + 77, 2);

    // ① 冷启动（或池未命中）：两个方向各分配一块 128 KiB，并同时挂起。
    let gate = Arc::new(AtomicBool::new(false));
    let mut a = MemStream::gated(upload.clone(), download.clone(), gate.clone());
    let mut b = MemStream::gated(download.clone(), upload.clone(), gate.clone());
    let ((), cold_allocs, cold_bytes) = {
        let mut fut = pin!(relay_between(&mut a, &mut b));
        let (first, allocs, bytes) = count_allocs(|| {
            let waker = Waker::noop();
            let mut cx = Context::from_waker(waker);
            let first = fut.as_mut().poll(&mut cx);
            assert!(
                matches!(first, Poll::Pending),
                "门控关闭时两个方向都应挂起并各自持有 128 KiB 缓冲"
            );
            first
        });
        assert!(matches!(first, Poll::Pending));
        gate.store(true, Ordering::Release);
        let (res, more_allocs, more_bytes) = count_allocs(|| poll_to_completion(&mut fut));
        let counts = res.expect("门控放行后中继应正常完成");
        assert_eq!(counts, (upload.len() as u64, download.len() as u64));
        ((), allocs + more_allocs, bytes + more_bytes)
    };
    a.assert_done();
    b.assert_done();
    eprintln!("cold relay: allocs={cold_allocs} bytes={cold_bytes}");
    assert!(
        cold_bytes >= 2 * RELAY_BUF,
        "冷启动至少要拿到两方向各一块 128 KiB 缓冲（实际 {cold_bytes} B / {cold_allocs} 次）"
    );

    // ② 稳态：同样两个方向同时挂起，两块缓冲都必须从池里复用。
    let gate = Arc::new(AtomicBool::new(false));
    let mut a = MemStream::gated(upload.clone(), download.clone(), gate.clone());
    let mut b = MemStream::gated(download.clone(), upload.clone(), gate.clone());
    let (steady_allocs, steady_bytes) = {
        let mut fut = pin!(relay_between(&mut a, &mut b));
        let ((), allocs, bytes) = count_allocs(|| {
            let waker = Waker::noop();
            let mut cx = Context::from_waker(waker);
            assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Pending));
        });
        gate.store(true, Ordering::Release);
        let (res, more_allocs, more_bytes) = count_allocs(|| poll_to_completion(&mut fut));
        assert_eq!(
            res.expect("稳态门控中继应正常完成"),
            (upload.len() as u64, download.len() as u64)
        );
        (allocs + more_allocs, bytes + more_bytes)
    };
    a.assert_done();
    b.assert_done();
    eprintln!("steady gated relay: allocs={steady_allocs} bytes={steady_bytes}");
    assert_eq!(
        (steady_allocs, steady_bytes),
        (0, 0),
        "稳态双向中继（两个方向都同时持有缓冲）不应再有任何分配；\
         旧实现每次是 2 × 128 KiB + 2 个 split Arc"
    );

    // ③ 取消：只 poll 一次（两个方向都已持有缓冲）就把 future drop，
    // 之后再来一条完整中继也必须零分配 —— 缓冲必须随 drop 归还。
    let gate = Arc::new(AtomicBool::new(false));
    let mut a = MemStream::gated(upload.clone(), download.clone(), gate.clone());
    let mut b = MemStream::gated(download.clone(), upload.clone(), gate.clone());
    {
        let mut fut = pin!(relay_between(&mut a, &mut b));
        let ((), allocs, bytes) = count_allocs(|| {
            let waker = Waker::noop();
            let mut cx = Context::from_waker(waker);
            assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Pending));
        });
        eprintln!("cancelled relay: allocs={allocs} bytes={bytes}");
    }
    drop(a);
    drop(b);

    let mut a = MemStream::plain(upload.clone(), download.clone());
    let mut b = MemStream::plain(download.clone(), upload.clone());
    let (res, allocs, bytes) = {
        let mut fut = pin!(relay_between(&mut a, &mut b));
        count_allocs(|| poll_to_completion(&mut fut))
    };
    assert_eq!(
        res.expect("取消后的下一条中继应正常完成"),
        (upload.len() as u64, download.len() as u64)
    );
    a.assert_done();
    b.assert_done();
    eprintln!("after cancel relay: allocs={allocs} bytes={bytes}");
    assert_eq!(
        (allocs, bytes),
        (0, 0),
        "取消后缓冲必须归还到池中，下一条中继零分配"
    );
}
