//! Round 22 性能回归：VNet 批量拆帧必须是「借用切片 + 零分配」，服务端入队
//! 形状只能每帧克隆一次。
//!
//! 旧实现每帧 `take_frame` 都要 `to_vec()` 一份载荷再 `drain(..)` 一次：一条
//! `read` 里 N 帧就是 N 次分配 + O(N²) 的 memmove，服务端入队前还要再克隆
//! 一次。这里用计数全局分配器把分配次数/字节钉死，比时间阈值稳定，不受 CI
//! 机器快慢影响。
//!
//! 本文件只有一个测试：计数是进程级的，多个测试并行会互相干扰。时间微基准
//! 放在 `common/src/vnet.rs` 的 `#[ignore]` 单测里（见 `微基准_批量拆帧`）。

#![cfg(feature = "vnet")]

use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};

use nfrp_common::vnet::{encode_frame, take_frame, FrameCursor};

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

#[test]
fn vnet_批量拆帧_游标零分配且入队只克隆一次() {
    const FRAMES: usize = 512;

    // 混合帧长（含小包），并留一段半帧尾巴验证余量不被算进已处理帧。
    let payloads: Vec<Vec<u8>> = (0..FRAMES)
        .map(|i| vec![(i & 0xff) as u8; 20 + (i * 37) % 1401])
        .collect();
    let mut wire = Vec::new();
    for p in &payloads {
        wire.extend_from_slice(&encode_frame(p).unwrap());
    }
    let partial = encode_frame(&[0xEEu8; 64]).unwrap();
    let split = 11;
    wire.extend_from_slice(&partial[..split]);
    let complete_len = wire.len() - split;
    let payload_bytes: usize = payloads.iter().map(Vec::len).sum();

    // 正确性（一次 read 多帧 + 半帧尾巴，只 drain 一次）：完整帧各解一次，
    // 半帧尾巴原样留在 pending，下一次 read 补齐后继续解出。
    let mut pending = wire.clone();
    let consumed = {
        let mut cursor = FrameCursor::new(&pending);
        let mut n = 0usize;
        while cursor.next_frame().unwrap().is_some() {
            n += 1;
        }
        assert_eq!(n, FRAMES, "不能少帧或多帧");
        cursor.finish()
    };
    assert_eq!(consumed, complete_len);
    pending.drain(..consumed);
    assert_eq!(
        pending.as_slice(),
        &partial[..split],
        "一次 drain 后只能留下未完成的半帧"
    );
    pending.extend_from_slice(&partial[split..]);
    let mut cursor = FrameCursor::new(&pending);
    assert_eq!(
        cursor.next_frame().unwrap().unwrap(),
        &[0xEEu8; 64][..],
        "补齐后的半帧必须能继续解出"
    );
    assert!(cursor.next_frame().unwrap().is_none());
    assert_eq!(cursor.finish(), pending.len());
    drop(pending);

    // ① 客户端 socket→TUN 形状：游标借用载荷，逐帧零分配。
    let base = wire.as_ptr() as usize;
    let (sum, allocs, bytes) = count_allocs(|| {
        let mut cursor = FrameCursor::new(&wire);
        let mut sum = 0usize;
        let mut frames = 0usize;
        while let Some(pkt) = cursor.next_frame().unwrap() {
            let ptr = pkt.as_ptr() as usize;
            assert!(
                ptr >= base && ptr + pkt.len() <= base + wire.len(),
                "载荷必须借用原缓冲"
            );
            sum += pkt.len();
            frames += 1;
        }
        assert_eq!(frames, FRAMES);
        assert_eq!(cursor.position(), complete_len);
        assert_eq!(cursor.finish(), complete_len);
        sum
    });
    assert_eq!(sum, payload_bytes);
    assert_eq!(
        (allocs, bytes),
        (0, 0),
        "游标批量拆帧必须零分配（旧 take_frame 是每帧一次分配）"
    );

    // ② 服务端入队形状：游标 + 每帧一次 to_vec；入队缓冲预先分配，不参与计数。
    let mut queue: VecDeque<Vec<u8>> = VecDeque::with_capacity(FRAMES);
    let (sum, allocs, bytes) = count_allocs(|| {
        let mut sum = 0usize;
        let mut cursor = FrameCursor::new(&wire);
        while let Some(pkt) = cursor.next_frame().unwrap() {
            let owned = pkt.to_vec();
            sum += owned.len();
            queue.push_back(owned);
        }
        assert_eq!(cursor.position(), complete_len);
        sum
    });
    assert_eq!(sum, payload_bytes);
    assert_eq!(
        allocs,
        FRAMES,
        "服务端入队只能每帧克隆一次（旧形状 take_frame + to_vec 是 {} 次）",
        FRAMES * 2
    );
    assert_eq!(bytes, payload_bytes, "克隆的字节数必须正好等于载荷总字节数");
    assert_eq!(queue.len(), FRAMES, "半帧尾巴不能变成一帧");
    assert!(
        queue
            .iter()
            .zip(payloads.iter())
            .all(|(got, want)| got == want),
        "每帧内容必须与原始载荷一致"
    );
    queue.clear();

    // ③ 旧 take_frame 形状作对照：每帧一次 to_vec（drain 不分配，但会反复搬运）。
    let mut legacy_wire = wire.clone();
    let (sum, allocs, bytes) = count_allocs(|| {
        let mut sum = 0usize;
        while let Some(pkt) = take_frame(&mut legacy_wire).unwrap() {
            sum += pkt.len();
        }
        sum
    });
    assert_eq!(sum, payload_bytes);
    assert_eq!(
        (allocs, bytes),
        (FRAMES, payload_bytes),
        "take_frame 每帧分配一次，且必须保留半帧尾巴"
    );
    assert_eq!(legacy_wire.as_slice(), &partial[..split]);

    // ④ 旧的服务端形状（take_frame + pkt.to_vec()）：每帧两次分配——新形状砍半。
    let mut legacy_wire = wire.clone();
    let mut legacy_queue: VecDeque<Vec<u8>> = VecDeque::with_capacity(FRAMES);
    let (sum, allocs, bytes) = count_allocs(|| {
        let mut sum = 0usize;
        while let Some(pkt) = take_frame(&mut legacy_wire).unwrap() {
            let owned = pkt.to_vec();
            sum += owned.len();
            legacy_queue.push_back(owned);
        }
        sum
    });
    assert_eq!(sum, payload_bytes);
    assert_eq!(allocs, FRAMES * 2, "旧服务端形状每帧两次分配");
    assert_eq!(bytes, payload_bytes * 2);
    assert_eq!(legacy_queue.len(), FRAMES);
    drop(legacy_queue);
    assert_eq!(legacy_wire.as_slice(), &partial[..split]);
}
