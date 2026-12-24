//! 中继缓冲只在读到数据后分配。读、flush 或 shutdown 挂起时会归还缓冲，
//! 部分写入挂起时则保留缓冲，等写入恢复后继续发送。两个方向依次停在
//! 读等待时，一块缓冲即可复用；两个方向同时停在写等待时，才需要同时
//! 保留两块缓冲。取消 future 后，已保留的缓冲也会归还到线程本地池。
//!
//! 这里用计数全局分配器核对冷启动、池复用和取消行为，并手工 `poll`
//! 内存流。全程不建 Tokio runtime、不触发定时器，计数窗口里只有中继自身
//! 的分配。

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
/// 核对 `expected`。读门存在时先只吐 4 KiB 后挂起；写门存在时先接受 4 KiB，
/// 再挂起，直到相应的门打开。
///
/// 读门让两个方向依次进入读等待，验证一块缓冲可被复用。写门让两个方向
/// 同时停在部分写入状态，验证它们各自保留缓冲。
struct MemStream {
    incoming: Arc<[u8]>,
    read_pos: usize,
    expected: Arc<[u8]>,
    write_pos: usize,
    gate: Option<Arc<AtomicBool>>,
    gate_served: bool,
    write_gate: Option<Arc<AtomicBool>>,
    write_gate_served: bool,
    write_blocked: bool,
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
            write_gate: None,
            write_gate_served: false,
            write_blocked: false,
            shutdown: false,
        }
    }

    fn gated(incoming: Arc<[u8]>, expected: Arc<[u8]>, gate: Arc<AtomicBool>) -> Self {
        Self {
            gate: Some(gate),
            ..Self::plain(incoming, expected)
        }
    }

    fn write_gated(incoming: Arc<[u8]>, expected: Arc<[u8]>, gate: Arc<AtomicBool>) -> Self {
        Self {
            write_gate: Some(gate),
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
        if let Some(gate) = &this.write_gate {
            if this.write_gate_served && !gate.load(Ordering::Acquire) {
                this.write_blocked = true;
                return Poll::Pending;
            }
        }
        let n = if this.write_gate.is_some() && !this.write_gate_served {
            GATE_CHUNK.min(buf.len())
        } else {
            buf.len()
        };
        let end = this.write_pos + n;
        assert!(
            end <= this.expected.len(),
            "写端收到超出预期的字节：{} + {} > {}",
            this.write_pos,
            n,
            this.expected.len()
        );
        assert_eq!(
            &this.expected[this.write_pos..end],
            &buf[..n],
            "中继写入了错误字节（偏移 {}）",
            this.write_pos
        );
        this.write_pos = end;
        if this.write_gate.is_some() {
            this.write_gate_served = true;
        }
        Poll::Ready(Ok(n))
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

    // ① 两方向依次停在读等待：冷启动只分配一块，随后由另一方向复用。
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
                "读门关闭时两个方向都应进入读等待"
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
    assert_eq!(
        (cold_allocs, cold_bytes),
        (1, RELAY_BUF),
        "两个方向依次停在读等待时应分配并复用一块 128 KiB 缓冲"
    );

    // ② 再次经过相同的读等待时，应复用冷启动留下的缓冲。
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
        "读等待时可以复用同一块缓冲，稳态中继不应再分配"
    );

    // ③ 取消：只 poll 一次，让两个方向依次停在读等待后 drop future。
    // 随后完成一条中继，确认取消时归还的缓冲仍能复用。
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

    // ④ 两方向都部分写入后挂起，各自必须保留一块缓冲。池中已有一块，
    // 因此这里只需新分配另一块。放行后两块缓冲都归还到池中。
    let write_gate = Arc::new(AtomicBool::new(false));
    let mut a = MemStream::write_gated(upload.clone(), download.clone(), write_gate.clone());
    let mut b = MemStream::write_gated(download.clone(), upload.clone(), write_gate.clone());
    let (write_pending_allocs, write_pending_bytes) = {
        let mut fut = pin!(relay_between(&mut a, &mut b));
        let ((), allocs, bytes) = count_allocs(|| {
            let mut cx = Context::from_waker(Waker::noop());
            assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Pending));
        });
        write_gate.store(true, Ordering::Release);
        let (res, more_allocs, more_bytes) = count_allocs(|| poll_to_completion(&mut fut));
        assert_eq!(
            res.expect("写门放行后双向中继应正常完成"),
            (upload.len() as u64, download.len() as u64)
        );
        (allocs + more_allocs, bytes + more_bytes)
    };
    a.assert_done();
    b.assert_done();
    assert!(a.write_gate_served && b.write_gate_served);
    assert!(a.write_blocked && b.write_blocked);
    eprintln!(
        "simultaneous pending writes: allocs={write_pending_allocs} bytes={write_pending_bytes}"
    );
    assert_eq!(
        (write_pending_allocs, write_pending_bytes),
        (1, RELAY_BUF),
        "两个方向同时部分写入挂起时应保留两块缓冲，只新分配池中缺少的一块"
    );

    // ⑤ 两方向再次同时停在部分写入状态，确认上一轮归还了两块缓冲。
    let write_gate = Arc::new(AtomicBool::new(false));
    let mut a = MemStream::write_gated(upload.clone(), download.clone(), write_gate.clone());
    let mut b = MemStream::write_gated(download.clone(), upload.clone(), write_gate.clone());
    let (warm_write_allocs, warm_write_bytes) = {
        let mut fut = pin!(relay_between(&mut a, &mut b));
        let ((), allocs, bytes) = count_allocs(|| {
            let mut cx = Context::from_waker(Waker::noop());
            assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Pending));
        });
        write_gate.store(true, Ordering::Release);
        let (res, more_allocs, more_bytes) = count_allocs(|| poll_to_completion(&mut fut));
        assert_eq!(
            res.expect("复用双向写缓冲后中继应正常完成"),
            (upload.len() as u64, download.len() as u64)
        );
        (allocs + more_allocs, bytes + more_bytes)
    };
    a.assert_done();
    b.assert_done();
    assert!(a.write_gate_served && b.write_gate_served);
    assert!(a.write_blocked && b.write_blocked);
    assert_eq!(
        (warm_write_allocs, warm_write_bytes),
        (0, 0),
        "两个方向同时挂起写入时应复用上一轮归还的两块缓冲"
    );
}
