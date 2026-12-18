//! `metricsServer` 在 frpc 侧只暴露 Go runtime 兼容指标（没有代理/流量业务指标）。
//!
//! 官方 frpc v0.72.1 的 `/metrics` 由 `pkg/metrics/text` 输出：29 个 metric
//! family（`# HELP` / `# TYPE` 块），对应 31 个样本名 —— `go_gc_duration_seconds`
//! 是 summary，额外有 `_sum` / `_count` 两个样本。顺序按 family 名排序。
//!
//! Rust 没有 Go runtime；这里用本进程能拿到的数据做**近似**，让依赖
//! `go_memstats_*` / `go_gc_*` 等名字的 dashboard 与告警规则仍有数据。名称、
//! HELP、TYPE 与官方逐字一致（口径与 `server/src/observability.rs` 的 frps
//! 实现相同）；具体近似来源如下，凡不是真实 Go 测量的值都在这里写明：
//!
//! * `go_memstats_alloc_bytes` / `go_memstats_alloc_bytes_total` /
//!   `go_memstats_mallocs_total` / `go_memstats_frees_total` /
//!   `go_memstats_heap_objects`：本模块的计数 `#[global_allocator]` 记录 Rust
//!   堆的当前存活分配字节、累计分配字节与分配 / 释放次数；
//!   `heap_objects = mallocs_total - frees_total`，`heap_alloc_bytes` 与
//!   `alloc_bytes` 同值。
//! * `go_memstats_heap_sys_bytes` / `go_memstats_sys_bytes`：进程虚拟内存
//!   （Windows 为 `PrivateUsage`，Linux 为 `VmSize`）与当前已分配字节的较大
//!   值，保证 `heap_idle + heap_inuse == heap_sys`；`heap_idle_bytes` 为
//!   `heap_sys - alloc_bytes`，`heap_inuse_bytes` 为 `alloc_bytes`。
//! * `go_memstats_last_gc_time_seconds` / `go_memstats_next_gc_bytes`：Rust
//!   无 GC，固定 0。`go_gc_duration_seconds` 输出零值 summary（quantile 全 0、
//!   sum=0、count=0）。Go 内部结构（buck_hash / gc_sys / mcache / mspan /
//!   stack / other_sys）没有 Rust 对应物，固定 0。
//! * `go_gc_gogc_percent` / `go_gc_gomemlimit_bytes`：Rust 没有 GOGC /
//!   GOMEMLIMIT，输出 Go 默认值 100 / `math.MaxInt64` 作为兼容占位；后者和
//!   官方文本编码器一样经 float64 格式化（`9.223372036854776e+18`）。
//! * `go_goroutines`：Tokio 当前 runtime 的 `num_alive_tasks()` + OS 线程数；
//!   不在 Tokio runtime 中时退化为 OS 线程数。官方是 `runtime.NumGoroutine()`，
//!   Tokio 没有精确等价物；至少不再等于 CPU 数。
//! * `go_threads`：OS 线程数（Linux 读 `/proc/self/status` 的 `Threads`，
//!   Windows 用 Toolhelp32 枚举本进程线程）。官方 HELP 写的是 created，但
//!   collector 报的是当前线程数。其它平台退化为 `available_parallelism()`。
//! * `go_sched_gomaxprocs_threads`：`available_parallelism()`，近似
//!   `runtime.GOMAXPROCS`。
//! * `go_info{version}`：版本 label 是 `rust-nfrp-<crate version>`，不是
//!   `go1.x`（明确的近似标识；`nfrpclient_build_info` 也保留同一版本）。
//! * 非 Linux / Windows 平台拿不到线程数 / 虚拟内存时分别回退到
//!   `available_parallelism()` / 仅已分配字节。
//!
//! 额外保留 NFRP 自己的族：`process_start_time_seconds`（官方 frpc 不输出
//! `process_*`；这里是从首次抓取时间近似，与旧版行为一致）、
//! `nfrpclient_uptime_seconds` 与 `nfrpclient_build_info`。它们不属于官方的
//! 31 个样本名，追加在官方族之后。

use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

const NFRP_VERSION: &str = env!("CARGO_PKG_VERSION");
const GO_INFO_VERSION: &str = concat!("rust-nfrp-", env!("CARGO_PKG_VERSION"));

static STARTED_UNIX: OnceLock<u64> = OnceLock::new();

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// 渲染 `metricsServer` 的 `/metrics` 响应体（Prometheus text exposition）。
///
/// 官方 frpc 只暴露 Go runtime 族；NFRP 在其后追加自身的扩展族。每次抓取都
/// 重新采集线程数 / Tokio 存活任务数 / 分配器计数。
pub fn render() -> String {
    let started = *STARTED_UNIX.get_or_init(unix_now);
    let now = unix_now();
    let stats = collect_runtime_stats();
    let mut out = String::with_capacity(16 * 1024);
    encode_go_runtime_metrics(&mut out, &stats);
    encode_client_extension_metrics(&mut out, started, now);
    out
}

// ---------------------------------------------------------------------------
// 运行时近似值采集
// ---------------------------------------------------------------------------

/// 一次抓取得到的 Go runtime 兼容近似值。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RuntimeStats {
    /// `go_goroutines`：Tokio 存活任务 + OS 线程近似（不在 runtime 内时仅线程）。
    goroutines: u64,
    /// `go_threads`：OS 线程数（拿不到的平台用 available_parallelism 兜底）。
    threads: u64,
    /// `go_sched_gomaxprocs_threads`：可用并行度。
    max_procs: u64,
    /// 进程虚拟内存；`None` 表示平台拿不到（此时 `heap_sys` 退化为已分配字节）。
    virtual_memory_bytes: Option<u64>,
    /// 当前 Rust 堆上仍存活的分配字节（计数分配器）。
    alloc_bytes: u64,
    /// 进程启动以来 Rust 堆累计分配字节（只增）。
    alloc_bytes_total: u64,
    /// Rust 堆 malloc / alloc 次数（只增）。
    mallocs_total: u64,
    /// Rust 堆 free / dealloc 次数（只增）。
    frees_total: u64,
}

fn available_parallelism() -> u64 {
    std::thread::available_parallelism()
        .map(|n| n.get() as u64)
        .unwrap_or(1)
        .max(1)
}

fn tokio_alive_tasks() -> Option<u64> {
    tokio::runtime::Handle::try_current()
        .ok()
        .map(|handle| handle.metrics().num_alive_tasks() as u64)
}

fn collect_runtime_stats() -> RuntimeStats {
    let process = platform::collect_process();
    let max_procs = available_parallelism();
    let threads = process.threads.unwrap_or(max_procs).max(1);
    // Tokio runtime 内：存活任务 + OS 线程（近似 Go 的用户 goroutine + runtime
    // 线程）；不在 runtime 内时只有线程数可报。
    let goroutines = match tokio_alive_tasks() {
        Some(tasks) => tasks.saturating_add(threads).max(1),
        None => threads,
    };
    let alloc = allocator::snapshot();
    RuntimeStats {
        goroutines,
        threads,
        max_procs,
        virtual_memory_bytes: process.virtual_memory_bytes,
        alloc_bytes: alloc.allocated_bytes,
        alloc_bytes_total: alloc.allocated_total,
        mallocs_total: alloc.mallocs,
        frees_total: alloc.frees,
    }
}

// ---------------------------------------------------------------------------
// 轻量计数分配器（给 go_memstats_* 提供真实 Rust 堆统计）
// ---------------------------------------------------------------------------

/// 只把 `System` 包一层做 relaxed 原子计数，不改变分配语义。
///
/// 在本模块声明 `#[global_allocator]`（而不是依赖 allocator crate）是为了
/// 不增加依赖；32 位目标用 portable_atomic 的 fallback 实现（不分配内存，
/// 可安全用于 allocator 回调）。与 server 侧同一套实现。
mod allocator {
    use std::alloc::{GlobalAlloc, Layout, System};

    use portable_atomic::{AtomicU64, Ordering};

    static ALLOCATED_BYTES: AtomicU64 = AtomicU64::new(0);
    static ALLOCATED_TOTAL: AtomicU64 = AtomicU64::new(0);
    static MALLOCS: AtomicU64 = AtomicU64::new(0);
    static FREES: AtomicU64 = AtomicU64::new(0);

    pub(super) struct CountingAllocator;

    #[inline]
    fn record_alloc(size: usize) {
        if size > 0 {
            let size = size as u64;
            ALLOCATED_BYTES.fetch_add(size, Ordering::Relaxed);
            ALLOCATED_TOTAL.fetch_add(size, Ordering::Relaxed);
            MALLOCS.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[inline]
    fn record_release(size: usize) {
        if size > 0 {
            let size = size as u64;
            // `saturating_sub` 防极少数不经过本分配器的分配被释放时把当前
            // 占用量回绕成一个巨大的值；正常配对的 alloc/dealloc 下等价于 -size。
            let _ = ALLOCATED_BYTES.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                Some(current.saturating_sub(size))
            });
        }
    }

    unsafe impl GlobalAlloc for CountingAllocator {
        #[inline]
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            // SAFETY: 委托给 System，layout 由调用方保证有效。
            let ptr = unsafe { System.alloc(layout) };
            if !ptr.is_null() {
                record_alloc(layout.size());
            }
            ptr
        }

        #[inline]
        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            // SAFETY: 同上。
            let ptr = unsafe { System.alloc_zeroed(layout) };
            if !ptr.is_null() {
                record_alloc(layout.size());
            }
            ptr
        }

        #[inline]
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            if layout.size() > 0 {
                record_release(layout.size());
                FREES.fetch_add(1, Ordering::Relaxed);
            }
            // SAFETY: ptr / layout 由调用方保证是此前从本分配器分配的。
            unsafe { System.dealloc(ptr, layout) }
        }

        #[inline]
        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
            // SAFETY: ptr / layout 由调用方保证有效，new_size 由调用方保证 > 0。
            let new_ptr = unsafe { System.realloc(ptr, layout, new_size) };
            if !new_ptr.is_null() {
                let old = layout.size();
                if new_size > old {
                    let delta = (new_size - old) as u64;
                    ALLOCATED_BYTES.fetch_add(delta, Ordering::Relaxed);
                    ALLOCATED_TOTAL.fetch_add(delta, Ordering::Relaxed);
                } else if old > new_size {
                    record_release(old - new_size);
                }
            }
            new_ptr
        }
    }

    #[global_allocator]
    static GLOBAL: CountingAllocator = CountingAllocator;

    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub(super) struct AllocSnapshot {
        pub allocated_bytes: u64,
        pub allocated_total: u64,
        pub mallocs: u64,
        pub frees: u64,
    }

    pub(super) fn snapshot() -> AllocSnapshot {
        // 读取顺序保证两个派生关系在并发抓取下也不会翻转：
        // `allocated_total >= allocated_bytes`（先读当前、再读只增总量）与
        // `mallocs >= frees`（先读只增的 frees、再读只增的 mallocs）。
        AllocSnapshot {
            allocated_bytes: ALLOCATED_BYTES.load(Ordering::Relaxed),
            allocated_total: ALLOCATED_TOTAL.load(Ordering::Relaxed),
            frees: FREES.load(Ordering::Relaxed),
            mallocs: MALLOCS.load(Ordering::Relaxed),
        }
    }
}

// ---------------------------------------------------------------------------
// 平台相关的线程数 / 虚拟内存
// ---------------------------------------------------------------------------

/// 各平台从 OS 拿到的进程级原始值；拿不到的字段为 `None`。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct ProcessStats {
    threads: Option<u64>,
    virtual_memory_bytes: Option<u64>,
}

#[cfg(target_os = "linux")]
mod platform {
    use super::ProcessStats;

    fn status_field<'a>(status: &'a str, key: &str) -> Option<&'a str> {
        status
            .lines()
            .find_map(|line| line.strip_prefix(key).map(str::trim))
    }

    fn status_u64(status: &str, key: &str) -> Option<u64> {
        status_field(status, key)?
            .split_whitespace()
            .next()?
            .parse()
            .ok()
    }

    /// `VmSize` 的单位是 kB（1024 字节）。
    fn status_kib(status: &str, key: &str) -> Option<u64> {
        status_u64(status, key)?.checked_mul(1024)
    }

    pub(super) fn collect_process() -> ProcessStats {
        let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
        ProcessStats {
            threads: status_u64(&status, "Threads:").filter(|n| *n > 0),
            virtual_memory_bytes: status_kib(&status, "VmSize:"),
        }
    }
}

#[cfg(windows)]
mod platform {
    use std::ffi::c_void;
    use std::mem::size_of;

    use super::ProcessStats;

    type Handle = *mut c_void;

    const INVALID_HANDLE_VALUE: Handle = usize::MAX as Handle;
    const TH32CS_SNAPTHREAD: u32 = 0x0000_0004;

    #[repr(C)]
    #[derive(Default)]
    #[allow(dead_code)]
    struct ThreadEntry32 {
        size: u32,
        usage: u32,
        thread_id: u32,
        owner_process_id: u32,
        base_priority: i32,
        delta_priority: i32,
        flags: u32,
    }

    // 与 Windows SDK 的 PROCESS_MEMORY_COUNTERS 布局一致。
    #[repr(C)]
    #[derive(Default)]
    #[allow(dead_code)]
    struct ProcessMemoryCounters {
        cb: u32,
        page_fault_count: u32,
        peak_working_set_size: usize,
        working_set_size: usize,
        quota_peak_paged_pool_usage: usize,
        quota_paged_pool_usage: usize,
        quota_peak_non_paged_pool_usage: usize,
        quota_non_paged_pool_usage: usize,
        pagefile_usage: usize,
        peak_pagefile_usage: usize,
        private_usage: usize,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> Handle;
        fn K32GetProcessMemoryInfo(
            process: Handle,
            counters: *mut ProcessMemoryCounters,
            cb: u32,
        ) -> i32;
        fn CreateToolhelp32Snapshot(flags: u32, process_id: u32) -> Handle;
        fn Thread32First(snapshot: Handle, entry: *mut ThreadEntry32) -> i32;
        fn Thread32Next(snapshot: Handle, entry: *mut ThreadEntry32) -> i32;
        fn CloseHandle(handle: Handle) -> i32;
    }

    fn process_thread_count() -> Option<u64> {
        // SAFETY: 标准 Win32 调用；快照句柄在返回前关闭。
        let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
        if snapshot.is_null() || snapshot == INVALID_HANDLE_VALUE {
            return None;
        }
        let owner_pid = std::process::id();
        let mut entry = ThreadEntry32 {
            size: size_of::<ThreadEntry32>() as u32,
            ..ThreadEntry32::default()
        };
        let mut count = 0u64;
        // SAFETY: entry 已按 API 要求填好 dwSize；snapshot 有效。
        let mut ok = unsafe { Thread32First(snapshot, &mut entry) } != 0;
        while ok {
            if entry.owner_process_id == owner_pid {
                count += 1;
            }
            // SAFETY: 同上，entry 跨调用复用。
            ok = unsafe { Thread32Next(snapshot, &mut entry) } != 0;
        }
        // SAFETY: snapshot 是本函数创建的有效句柄。
        unsafe { CloseHandle(snapshot) };
        (count > 0).then_some(count)
    }

    pub(super) fn collect_process() -> ProcessStats {
        // SAFETY: GetCurrentProcess 返回当前进程的伪句柄，无需关闭。
        let process = unsafe { GetCurrentProcess() };

        let mut memory = ProcessMemoryCounters {
            cb: size_of::<ProcessMemoryCounters>() as u32,
            ..ProcessMemoryCounters::default()
        };
        // SAFETY: memory.cb 已设置，指针有效；失败时字段保持 0（不使用）。
        let memory_ok = unsafe {
            K32GetProcessMemoryInfo(
                process,
                &mut memory,
                size_of::<ProcessMemoryCounters>() as u32,
            )
        } != 0;
        // client_golang 的 Windows Process collector 的 virtual memory 口径是
        // private commit（PrivateUsage），不是完整虚拟地址空间。
        let virtual_memory_bytes = memory_ok.then_some(memory.private_usage as u64);

        ProcessStats {
            threads: process_thread_count(),
            virtual_memory_bytes,
        }
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
mod platform {
    use super::ProcessStats;

    pub(super) fn collect_process() -> ProcessStats {
        ProcessStats::default()
    }
}

// ---------------------------------------------------------------------------
// Prometheus 文本导出（名称 / HELP / TYPE / 顺序对齐官方 frpc v0.72.1）
// ---------------------------------------------------------------------------

/// 写一个不带 label 的 metric family。
///
/// 与官方 `pkg/metrics/text` 一致：每个 family 的 HELP / TYPE 后紧跟样本，
/// 不插入空行（与 server 侧可以有空行的风格不同，这里优先贴近官方字节布局）。
fn push_plain(out: &mut String, name: &str, help: &str, kind: &str, value: impl std::fmt::Display) {
    out.push_str("# HELP ");
    out.push_str(name);
    out.push(' ');
    out.push_str(help);
    out.push_str("\n# TYPE ");
    out.push_str(name);
    out.push(' ');
    out.push_str(kind);
    out.push('\n');
    out.push_str(name);
    out.push(' ');
    out.push_str(&value.to_string());
    out.push('\n');
}

/// 构造一条带 label 的样本行（label value 按 exposition 规则转义）。
fn labeled_sample(metric: &str, labels: &[(&str, &str)], value: impl std::fmt::Display) -> String {
    let mut line = String::from(metric);
    if !labels.is_empty() {
        line.push('{');
        for (i, (key, value)) in labels.iter().enumerate() {
            if i > 0 {
                line.push(',');
            }
            line.push_str(key);
            line.push_str("=\"");
            line.push_str(&escape_label_value(value));
            line.push('"');
        }
        line.push('}');
    }
    line.push(' ');
    line.push_str(&value.to_string());
    line
}

/// 写一个带 label 的 metric family（目前只用于 `go_info` 与 `nfrpclient_build_info`）。
fn push_labeled_family(out: &mut String, name: &str, help: &str, kind: &str, samples: &[String]) {
    if samples.is_empty() {
        return;
    }
    out.push_str("# HELP ");
    out.push_str(name);
    out.push(' ');
    out.push_str(help);
    out.push_str("\n# TYPE ");
    out.push_str(name);
    out.push(' ');
    out.push_str(kind);
    out.push('\n');
    for sample in samples {
        out.push_str(sample);
        out.push('\n');
    }
}

/// Prometheus 文本格式的 label value 转义：`\`、`"`、换行。
fn escape_label_value(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    for c in v.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            _ => out.push(c),
        }
    }
    out
}

/// 按 Go `strconv.FormatFloat(v, 'g', -1, 64)` 的规则输出 f64。
///
/// 官方 frpc 的 `pkg/metrics/text` 把所有样本值都作为 float64 用 `'g'` 最短
/// 表示输出：指数 < -4 或 >= 6 时用 `d.ddde±NN`（指数至少两位），否则用
/// 不带指数的十进制。这里复刻这一规则，让 `go_gc_gomemlimit_bytes` 等行与
/// 官方文本一致（Rust 的 `Display` 不会对大整数切到科学计数法）。
fn format_go_float(value: f64) -> String {
    if value == 0.0 {
        return "0".to_string();
    }
    if !value.is_finite() {
        return value.to_string();
    }
    // Rust 的 `{:e}` 同样使用最短往返十进制有效数字；从它拿有效数字与指数。
    let scientific = format!("{value:e}");
    let (mantissa, exponent) = scientific
        .split_once('e')
        .expect("Rust LowerExp 输出应包含 'e'");
    let exponent: i32 = exponent.parse().expect("科学计数法指数应是整数");
    if (-4..6).contains(&exponent) {
        format!("{value}")
    } else {
        let sign = if exponent < 0 { '-' } else { '+' };
        let magnitude = exponent.unsigned_abs();
        format!("{mantissa}e{sign}{magnitude:02}")
    }
}

const GO_GC_DURATION_HELP: &str =
    "A summary of the wall-time pause (stop-the-world) duration in garbage collection cycles.";
const GO_GC_GOGC_HELP: &str = "Heap size target percentage configured by the user, otherwise 100. This value is set by the GOGC environment variable, and the runtime/debug.SetGCPercent function. Sourced from /gc/gogc:percent.";
const GO_GC_GOMEMLIMIT_HELP: &str = "Go runtime memory limit configured by the user, otherwise math.MaxInt64. This value is set by the GOMEMLIMIT environment variable, and the runtime/debug.SetMemoryLimit function. Sourced from /gc/gomemlimit:bytes.";
const GO_SCHED_GOMAXPROCS_HELP: &str = "The current runtime.GOMAXPROCS setting, or the number of operating system threads that can execute user-level Go code simultaneously. Sourced from /sched/gomaxprocs:threads.";

/// 官方 frpc v0.72.1 的 `go_memstats_*` 族元数据（名称 / 类型 / HELP 逐字对齐
/// 官方 `pkg/metrics/text/runtime.go`，顺序即官方输出顺序）。
///
/// 值由 [`encode_go_memstats_metrics`] 从 Rust 计数分配器与进程虚拟内存近似。
const GO_MEMSTATS_FAMILIES: &[(&str, &str, &str)] = &[
    ("go_memstats_alloc_bytes", "gauge", "Number of bytes allocated in heap and currently in use. Equals to /memory/classes/heap/objects:bytes."),
    ("go_memstats_alloc_bytes_total", "counter", "Total number of bytes allocated in heap until now, even if released already. Equals to /gc/heap/allocs:bytes."),
    ("go_memstats_buck_hash_sys_bytes", "gauge", "Number of bytes used by the profiling bucket hash table. Equals to /memory/classes/profiling/buckets:bytes."),
    ("go_memstats_frees_total", "counter", "Total number of heap objects frees. Equals to /gc/heap/frees:objects + /gc/heap/tiny/allocs:objects."),
    ("go_memstats_gc_sys_bytes", "gauge", "Number of bytes used for garbage collection system metadata. Equals to /memory/classes/metadata/other:bytes."),
    ("go_memstats_heap_alloc_bytes", "gauge", "Number of heap bytes allocated and currently in use, same as go_memstats_alloc_bytes. Equals to /memory/classes/heap/objects:bytes."),
    ("go_memstats_heap_idle_bytes", "gauge", "Number of heap bytes waiting to be used. Equals to /memory/classes/heap/released:bytes + /memory/classes/heap/free:bytes."),
    ("go_memstats_heap_inuse_bytes", "gauge", "Number of heap bytes that are in use. Equals to /memory/classes/heap/objects:bytes + /memory/classes/heap/unused:bytes"),
    ("go_memstats_heap_objects", "gauge", "Number of currently allocated objects. Equals to /gc/heap/objects:objects."),
    ("go_memstats_heap_released_bytes", "gauge", "Number of heap bytes released to OS. Equals to /memory/classes/heap/released:bytes."),
    ("go_memstats_heap_sys_bytes", "gauge", "Number of heap bytes obtained from system. Equals to /memory/classes/heap/objects:bytes + /memory/classes/heap/unused:bytes + /memory/classes/heap/released:bytes + /memory/classes/heap/free:bytes."),
    ("go_memstats_last_gc_time_seconds", "gauge", "Number of seconds since 1970 of last garbage collection."),
    ("go_memstats_mallocs_total", "counter", "Total number of heap objects allocated, both live and gc-ed. Semantically a counter version for go_memstats_heap_objects gauge. Equals to /gc/heap/allocs:objects + /gc/heap/tiny/allocs:objects."),
    ("go_memstats_mcache_inuse_bytes", "gauge", "Number of bytes in use by mcache structures. Equals to /memory/classes/metadata/mcache/inuse:bytes."),
    ("go_memstats_mcache_sys_bytes", "gauge", "Number of bytes used for mcache structures obtained from system. Equals to /memory/classes/metadata/mcache/inuse:bytes + /memory/classes/metadata/mcache/free:bytes."),
    ("go_memstats_mspan_inuse_bytes", "gauge", "Number of bytes in use by mspan structures. Equals to /memory/classes/metadata/mspan/inuse:bytes."),
    ("go_memstats_mspan_sys_bytes", "gauge", "Number of bytes used for mspan structures obtained from system. Equals to /memory/classes/metadata/mspan/inuse:bytes + /memory/classes/metadata/mspan/free:bytes."),
    ("go_memstats_next_gc_bytes", "gauge", "Number of heap bytes when next garbage collection will take place. Equals to /gc/heap/goal:bytes."),
    ("go_memstats_other_sys_bytes", "gauge", "Number of bytes used for other system allocations. Equals to /memory/classes/other:bytes."),
    ("go_memstats_stack_inuse_bytes", "gauge", "Number of bytes obtained from system for stack allocator in non-CGO environments. Equals to /memory/classes/heap/stacks:bytes."),
    ("go_memstats_stack_sys_bytes", "gauge", "Number of bytes obtained from system for stack allocator. Equals to /memory/classes/heap/stacks:bytes + /memory/classes/os-stacks:bytes."),
    ("go_memstats_sys_bytes", "gauge", "Number of bytes obtained from system. Equals to /memory/classes/total:byte."),
];

fn encode_go_memstats_metrics(out: &mut String, stats: &RuntimeStats) {
    let allocated = stats.alloc_bytes;
    // `heap_sys` 至少覆盖已分配字节，保证 heap_idle + heap_inuse == heap_sys。
    let heap_sys = stats
        .virtual_memory_bytes
        .map_or(allocated, |virtual_bytes| virtual_bytes.max(allocated));
    let heap_idle = heap_sys.saturating_sub(allocated);
    let heap_objects = stats.mallocs_total.saturating_sub(stats.frees_total);

    for &(name, kind, help) in GO_MEMSTATS_FAMILIES {
        let value = match name {
            "go_memstats_alloc_bytes" => allocated,
            "go_memstats_alloc_bytes_total" => stats.alloc_bytes_total,
            "go_memstats_buck_hash_sys_bytes" => 0,
            "go_memstats_frees_total" => stats.frees_total,
            "go_memstats_gc_sys_bytes" => 0,
            "go_memstats_heap_alloc_bytes" => allocated,
            "go_memstats_heap_idle_bytes" => heap_idle,
            "go_memstats_heap_inuse_bytes" => allocated,
            "go_memstats_heap_objects" => heap_objects,
            "go_memstats_heap_released_bytes" => 0,
            "go_memstats_heap_sys_bytes" => heap_sys,
            "go_memstats_last_gc_time_seconds" => 0,
            "go_memstats_mallocs_total" => stats.mallocs_total,
            "go_memstats_mcache_inuse_bytes" => 0,
            "go_memstats_mcache_sys_bytes" => 0,
            "go_memstats_mspan_inuse_bytes" => 0,
            "go_memstats_mspan_sys_bytes" => 0,
            "go_memstats_next_gc_bytes" => 0,
            "go_memstats_other_sys_bytes" => 0,
            "go_memstats_stack_inuse_bytes" => 0,
            "go_memstats_stack_sys_bytes" => 0,
            "go_memstats_sys_bytes" => heap_sys,
            _ => unreachable!("go_memstats family without a value mapping: {name}"),
        };
        push_plain(out, name, help, kind, format_go_float(value as f64));
    }
}

/// 输出官方 frpc v0.72.1 的 29 个 runtime family（31 个样本名），次序与官方
/// 输出完全一致（按 family 名排序）。返回后不附加空行。
fn encode_go_runtime_metrics(out: &mut String, stats: &RuntimeStats) {
    // Rust 没有 GC：零停顿、零周期；保持 summary 类型与 quantile 标签，方便
    // 现有 dashboard 的 GC 面板直接渲染。
    out.push_str("# HELP go_gc_duration_seconds ");
    out.push_str(GO_GC_DURATION_HELP);
    out.push_str("\n# TYPE go_gc_duration_seconds summary\n");
    for quantile in ["0", "0.25", "0.5", "0.75", "1"] {
        out.push_str("go_gc_duration_seconds{quantile=\"");
        out.push_str(quantile);
        out.push_str("\"} 0\n");
    }
    out.push_str("go_gc_duration_seconds_sum 0\n");
    out.push_str("go_gc_duration_seconds_count 0\n");

    // 没有 GOGC / GOMEMLIMIT 可设：固定为 Go 默认值作为兼容占位。最大值按
    // 官方文本编码器经 float64 输出（9.223372036854776e+18）。
    push_plain(
        out,
        "go_gc_gogc_percent",
        GO_GC_GOGC_HELP,
        "gauge",
        format_go_float(100.0),
    );
    push_plain(
        out,
        "go_gc_gomemlimit_bytes",
        GO_GC_GOMEMLIMIT_HELP,
        "gauge",
        format_go_float(i64::MAX as f64),
    );
    push_plain(
        out,
        "go_goroutines",
        "Number of goroutines that currently exist.",
        "gauge",
        format_go_float(stats.goroutines as f64),
    );
    let info = [labeled_sample(
        "go_info",
        &[("version", GO_INFO_VERSION)],
        1u64,
    )];
    push_labeled_family(
        out,
        "go_info",
        "Information about the Go environment.",
        "gauge",
        &info,
    );

    encode_go_memstats_metrics(out, stats);

    push_plain(
        out,
        "go_sched_gomaxprocs_threads",
        GO_SCHED_GOMAXPROCS_HELP,
        "gauge",
        format_go_float(stats.max_procs as f64),
    );
    push_plain(
        out,
        "go_threads",
        "Number of OS threads created.",
        "gauge",
        format_go_float(stats.threads as f64),
    );
}

/// NFRP 自己的扩展族（官方 frpc 的 31 个样本名里没有它们）。
fn encode_client_extension_metrics(out: &mut String, started_unix: u64, now_unix: u64) {
    push_plain(
        out,
        "process_start_time_seconds",
        "Start time of the process since unix epoch in seconds.",
        "gauge",
        started_unix,
    );
    push_plain(
        out,
        "nfrpclient_uptime_seconds",
        "Process uptime in seconds.",
        "gauge",
        now_unix.saturating_sub(started_unix),
    );
    let build = [labeled_sample(
        "nfrpclient_build_info",
        &[("version", NFRP_VERSION)],
        1u64,
    )];
    push_labeled_family(
        out,
        "nfrpclient_build_info",
        "NFRp client build information.",
        "gauge",
        &build,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeSet, HashMap, HashSet};

    /// 官方 frpc v0.72.1 `/metrics` 的 29 个 HELP/TYPE family（名称、TYPE、
    /// HELP 逐字来自官方 `pkg/metrics/text/runtime.go` 与实测输出）。
    const EXPECTED_GO_FAMILIES: &[(&str, &str, &str)] = &[
        ("go_gc_duration_seconds", "summary", "A summary of the wall-time pause (stop-the-world) duration in garbage collection cycles."),
        ("go_gc_gogc_percent", "gauge", "Heap size target percentage configured by the user, otherwise 100. This value is set by the GOGC environment variable, and the runtime/debug.SetGCPercent function. Sourced from /gc/gogc:percent."),
        ("go_gc_gomemlimit_bytes", "gauge", "Go runtime memory limit configured by the user, otherwise math.MaxInt64. This value is set by the GOMEMLIMIT environment variable, and the runtime/debug.SetMemoryLimit function. Sourced from /gc/gomemlimit:bytes."),
        ("go_goroutines", "gauge", "Number of goroutines that currently exist."),
        ("go_info", "gauge", "Information about the Go environment."),
        ("go_memstats_alloc_bytes", "gauge", "Number of bytes allocated in heap and currently in use. Equals to /memory/classes/heap/objects:bytes."),
        ("go_memstats_alloc_bytes_total", "counter", "Total number of bytes allocated in heap until now, even if released already. Equals to /gc/heap/allocs:bytes."),
        ("go_memstats_buck_hash_sys_bytes", "gauge", "Number of bytes used by the profiling bucket hash table. Equals to /memory/classes/profiling/buckets:bytes."),
        ("go_memstats_frees_total", "counter", "Total number of heap objects frees. Equals to /gc/heap/frees:objects + /gc/heap/tiny/allocs:objects."),
        ("go_memstats_gc_sys_bytes", "gauge", "Number of bytes used for garbage collection system metadata. Equals to /memory/classes/metadata/other:bytes."),
        ("go_memstats_heap_alloc_bytes", "gauge", "Number of heap bytes allocated and currently in use, same as go_memstats_alloc_bytes. Equals to /memory/classes/heap/objects:bytes."),
        ("go_memstats_heap_idle_bytes", "gauge", "Number of heap bytes waiting to be used. Equals to /memory/classes/heap/released:bytes + /memory/classes/heap/free:bytes."),
        ("go_memstats_heap_inuse_bytes", "gauge", "Number of heap bytes that are in use. Equals to /memory/classes/heap/objects:bytes + /memory/classes/heap/unused:bytes"),
        ("go_memstats_heap_objects", "gauge", "Number of currently allocated objects. Equals to /gc/heap/objects:objects."),
        ("go_memstats_heap_released_bytes", "gauge", "Number of heap bytes released to OS. Equals to /memory/classes/heap/released:bytes."),
        ("go_memstats_heap_sys_bytes", "gauge", "Number of heap bytes obtained from system. Equals to /memory/classes/heap/objects:bytes + /memory/classes/heap/unused:bytes + /memory/classes/heap/released:bytes + /memory/classes/heap/free:bytes."),
        ("go_memstats_last_gc_time_seconds", "gauge", "Number of seconds since 1970 of last garbage collection."),
        ("go_memstats_mallocs_total", "counter", "Total number of heap objects allocated, both live and gc-ed. Semantically a counter version for go_memstats_heap_objects gauge. Equals to /gc/heap/allocs:objects + /gc/heap/tiny/allocs:objects."),
        ("go_memstats_mcache_inuse_bytes", "gauge", "Number of bytes in use by mcache structures. Equals to /memory/classes/metadata/mcache/inuse:bytes."),
        ("go_memstats_mcache_sys_bytes", "gauge", "Number of bytes used for mcache structures obtained from system. Equals to /memory/classes/metadata/mcache/inuse:bytes + /memory/classes/metadata/mcache/free:bytes."),
        ("go_memstats_mspan_inuse_bytes", "gauge", "Number of bytes in use by mspan structures. Equals to /memory/classes/metadata/mspan/inuse:bytes."),
        ("go_memstats_mspan_sys_bytes", "gauge", "Number of bytes used for mspan structures obtained from system. Equals to /memory/classes/metadata/mspan/inuse:bytes + /memory/classes/metadata/mspan/free:bytes."),
        ("go_memstats_next_gc_bytes", "gauge", "Number of heap bytes when next garbage collection will take place. Equals to /gc/heap/goal:bytes."),
        ("go_memstats_other_sys_bytes", "gauge", "Number of bytes used for other system allocations. Equals to /memory/classes/other:bytes."),
        ("go_memstats_stack_inuse_bytes", "gauge", "Number of bytes obtained from system for stack allocator in non-CGO environments. Equals to /memory/classes/heap/stacks:bytes."),
        ("go_memstats_stack_sys_bytes", "gauge", "Number of bytes obtained from system for stack allocator. Equals to /memory/classes/heap/stacks:bytes + /memory/classes/os-stacks:bytes."),
        ("go_memstats_sys_bytes", "gauge", "Number of bytes obtained from system. Equals to /memory/classes/total:byte."),
        ("go_sched_gomaxprocs_threads", "gauge", "The current runtime.GOMAXPROCS setting, or the number of operating system threads that can execute user-level Go code simultaneously. Sourced from /sched/gomaxprocs:threads."),
        ("go_threads", "gauge", "Number of OS threads created."),
    ];

    /// 官方 `/metrics` 的 31 个样本名（29 个 family；summary 的 `_sum` / `_count`
    /// 也算在 probe 的 `metric_names` 里）。
    const EXPECTED_GO_SAMPLE_NAMES: &[&str] = &[
        "go_gc_duration_seconds",
        "go_gc_duration_seconds_count",
        "go_gc_duration_seconds_sum",
        "go_gc_gogc_percent",
        "go_gc_gomemlimit_bytes",
        "go_goroutines",
        "go_info",
        "go_memstats_alloc_bytes",
        "go_memstats_alloc_bytes_total",
        "go_memstats_buck_hash_sys_bytes",
        "go_memstats_frees_total",
        "go_memstats_gc_sys_bytes",
        "go_memstats_heap_alloc_bytes",
        "go_memstats_heap_idle_bytes",
        "go_memstats_heap_inuse_bytes",
        "go_memstats_heap_objects",
        "go_memstats_heap_released_bytes",
        "go_memstats_heap_sys_bytes",
        "go_memstats_last_gc_time_seconds",
        "go_memstats_mallocs_total",
        "go_memstats_mcache_inuse_bytes",
        "go_memstats_mcache_sys_bytes",
        "go_memstats_mspan_inuse_bytes",
        "go_memstats_mspan_sys_bytes",
        "go_memstats_next_gc_bytes",
        "go_memstats_other_sys_bytes",
        "go_memstats_stack_inuse_bytes",
        "go_memstats_stack_sys_bytes",
        "go_memstats_sys_bytes",
        "go_sched_gomaxprocs_threads",
        "go_threads",
    ];

    const EXPECTED_EXTENSION_FAMILIES: &[(&str, &str, &str)] = &[
        (
            "process_start_time_seconds",
            "gauge",
            "Start time of the process since unix epoch in seconds.",
        ),
        (
            "nfrpclient_uptime_seconds",
            "gauge",
            "Process uptime in seconds.",
        ),
        (
            "nfrpclient_build_info",
            "gauge",
            "NFRp client build information.",
        ),
    ];

    fn assert_family_headers(out: &str, families: &[(&str, &str, &str)]) {
        for (name, kind, help) in families {
            assert!(
                out.contains(&format!("# HELP {name} {help}\n")),
                "缺 HELP：{name}\n{out}"
            );
            assert!(
                out.contains(&format!("# TYPE {name} {kind}\n")),
                "缺 TYPE：{name} ({kind})\n{out}"
            );
        }
    }

    fn valid_metric_name(name: &str) -> bool {
        let mut chars = name.chars();
        match chars.next() {
            Some(c) if c.is_ascii_alphabetic() || c == '_' || c == ':' => {}
            _ => return false,
        }
        chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == ':')
    }

    fn assert_labels_well_formed(labels: &str, line: &str) {
        assert!(!labels.is_empty(), "空 label 块：{line}");
        for label in labels.split(',') {
            let (key, quoted) = label
                .split_once("=\"")
                .unwrap_or_else(|| panic!("label 不是 key=\"value\"：{line}"));
            assert!(valid_metric_name(key), "非法 label 名：{line}");
            let value = quoted
                .strip_suffix('"')
                .unwrap_or_else(|| panic!("label value 未闭合：{line}"));
            assert!(!value.contains('"'), "label value 有未转义引号：{line}");
        }
    }

    /// 通用 exposition 自检：每条样本所属 family 都恰好声明一次 HELP/TYPE、
    /// HELP 在 TYPE 之前、样本值都是有限数字、summary 的 `_sum` / `_count` 归到
    /// 基础 family，且没有重复 / 多余字段 / 非规范空白。
    fn assert_prometheus_exposition_well_formed(out: &str) {
        assert!(!out.contains('\r'), "输出不得含 CR：\n{out}");
        assert!(out.ends_with('\n'), "输出应以换行结束：\n{out}");

        let mut declared: HashMap<&str, &str> = HashMap::new();
        let mut helped: HashSet<&str> = HashSet::new();
        let mut seen_series: HashSet<&str> = HashSet::new();

        for line in out.lines() {
            assert_eq!(line, line.trim_end(), "行尾有多余空白：{line:?}");
            if line.is_empty() {
                continue;
            }
            if let Some(rest) = line.strip_prefix("# HELP ") {
                let (name, help) = rest.split_once(' ').expect("HELP 行缺帮助文本");
                assert!(valid_metric_name(name), "非法 HELP metric 名：{line}");
                assert!(!help.is_empty(), "HELP 文本为空：{line}");
                assert!(helped.insert(name), "HELP 重复：{name}");
            } else if let Some(rest) = line.strip_prefix("# TYPE ") {
                let mut parts = rest.split_whitespace();
                let name = parts.next().expect("TYPE 行缺 family 名");
                let kind = parts.next().expect("TYPE 行缺类型");
                assert!(parts.next().is_none(), "TYPE 行有多余字段：{line}");
                assert!(
                    matches!(
                        kind,
                        "counter" | "gauge" | "summary" | "histogram" | "untyped"
                    ),
                    "未知 metric 类型 {kind}：{line}"
                );
                assert!(helped.contains(name), "TYPE 之前没有对应的 HELP：{line}");
                assert!(declared.insert(name, kind).is_none(), "TYPE 重复：{name}");
            } else if line.starts_with('#') {
                panic!("只允许 HELP / TYPE 注释行：{line}");
            } else {
                let (series, raw_value) = line.rsplit_once(' ').expect("样本行缺空格");
                assert!(
                    !series.is_empty() && !series.contains(' '),
                    "样本行字段异常：{line}"
                );
                let (name, labels) = match series.split_once('{') {
                    Some((name, rest)) => {
                        let labels = rest
                            .strip_suffix('}')
                            .unwrap_or_else(|| panic!("label 块未闭合：{line}"));
                        assert_labels_well_formed(labels, line);
                        (name, true)
                    }
                    None => (series, false),
                };
                assert!(valid_metric_name(name), "非法样本名：{line}");
                let value: f64 = raw_value
                    .parse()
                    .unwrap_or_else(|_| panic!("样本值不是数字：{line}"));
                assert!(value.is_finite(), "样本值不是有限数：{line}");
                let base = name
                    .strip_suffix("_sum")
                    .or_else(|| name.strip_suffix("_count"))
                    .unwrap_or(name);
                assert!(
                    declared.contains_key(base),
                    "样本的 family 没有先声明 TYPE：{name}（labels={labels}）"
                );
                assert!(seen_series.insert(series), "样本 series 重复：{series}");
            }
        }
        assert_eq!(
            declared.len(),
            helped.len(),
            "HELP 与 TYPE 声明的 family 数量不一致"
        );
        for name in declared.keys() {
            assert!(helped.contains(name), "有 TYPE 但缺 HELP：{name}");
        }
    }

    fn go_family_names(out: &str) -> BTreeSet<&str> {
        out.lines()
            .filter_map(|line| line.strip_prefix("# TYPE "))
            .filter_map(|rest| rest.split_whitespace().next())
            .filter(|name| name.starts_with("go_"))
            .collect()
    }

    fn sample_names(out: &str) -> BTreeSet<&str> {
        out.lines()
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(|line| {
                line.rsplit_once(' ')
                    .expect("样本行缺空格")
                    .0
                    .split('{')
                    .next()
                    .expect("样本名")
            })
            .collect()
    }

    fn go_sample_names(out: &str) -> BTreeSet<&str> {
        sample_names(out)
            .into_iter()
            .filter(|name| name.starts_with("go_"))
            .collect()
    }

    fn sample_value<'a>(out: &'a str, series: &str) -> &'a str {
        out.lines()
            .find_map(|line| {
                line.strip_prefix(series)
                    .and_then(|rest| rest.strip_prefix(' '))
            })
            .unwrap_or_else(|| panic!("缺样本 {series}：\n{out}"))
    }

    fn assert_official_go_families(out: &str) {
        assert_family_headers(out, EXPECTED_GO_FAMILIES);
        let expected_families: BTreeSet<&str> =
            EXPECTED_GO_FAMILIES.iter().map(|(n, _, _)| *n).collect();
        assert_eq!(
            go_family_names(out),
            expected_families,
            "go_* HELP/TYPE family 集合必须与官方 29 个完全一致"
        );
        let expected_names: BTreeSet<&str> = EXPECTED_GO_SAMPLE_NAMES.iter().copied().collect();
        assert_eq!(go_sample_names(out), expected_names, "官方 31 个样本名");
        assert_eq!(go_sample_names(out).len(), 31);
    }

    fn runtime_stats_fixture() -> RuntimeStats {
        RuntimeStats {
            goroutines: 42,
            threads: 7,
            max_procs: 4,
            virtual_memory_bytes: Some(64 * 1024 * 1024),
            alloc_bytes: 4096,
            alloc_bytes_total: 8192,
            mallocs_total: 10,
            frees_total: 6,
        }
    }

    /// 渲染结果必须完整包含官方 31 个样本名（29 个 HELP/TYPE 块）、逐字对齐
    /// 官方 HELP/TYPE，且保留既有 nfrpclient_* 与 process_start_time_seconds。
    /// 同时整份 output 通过 exposition 语法自检（无 malformed / 重复行）。
    #[test]
    fn renders_official_go_runtime_families_and_preserves_nfrpclient_extensions() {
        let out = render();
        assert_prometheus_exposition_well_formed(&out);
        assert_official_go_families(&out);
        assert_family_headers(&out, EXPECTED_EXTENSION_FAMILIES);

        let expected_extensions: BTreeSet<&str> = EXPECTED_EXTENSION_FAMILIES
            .iter()
            .map(|(n, _, _)| *n)
            .collect();
        let all_names = sample_names(&out);
        let extensions: BTreeSet<&str> = all_names
            .into_iter()
            .filter(|name| !name.starts_with("go_"))
            .collect();
        assert_eq!(
            extensions, expected_extensions,
            "除官方 go_* 外只应保留 NFRP 已有扩展族"
        );

        // 既有的 NFRP 构建 / 存活信息不能丢。
        let version = NFRP_VERSION;
        assert!(
            out.contains(&format!("go_info{{version=\"rust-nfrp-{version}\"}} 1\n")),
            "go_info 的版本 label 应明确标出 rust-nfrp 近似：\n{out}"
        );
        assert!(
            out.contains(&format!(
                "nfrpclient_build_info{{version=\"{version}\"}} 1\n"
            )),
            "{out}"
        );
        assert!(
            out.contains("nfrpclient_uptime_seconds "),
            "uptime 族丢了：\n{out}"
        );
        assert!(
            sample_value(&out, "process_start_time_seconds")
                .parse::<u64>()
                .unwrap()
                > 0,
            "{out}"
        );

        // summary 的 quantile 标签 / _sum / _count 与官方一致（零值占位）。
        for quantile in ["0", "0.25", "0.5", "0.75", "1"] {
            assert!(
                out.contains(&format!(
                    "go_gc_duration_seconds{{quantile=\"{quantile}\"}} 0\n"
                )),
                "缺 quantile={quantile}：\n{out}"
            );
        }
        assert!(out.contains("go_gc_duration_seconds_sum 0\n"), "{out}");
        assert!(out.contains("go_gc_duration_seconds_count 0\n"), "{out}");
        assert!(out.contains("go_gc_gogc_percent 100\n"), "{out}");
        assert!(
            out.contains("go_gc_gomemlimit_bytes 9.223372036854776e+18\n"),
            "MaxInt64 占位应与官方文本编码器同格式：\n{out}"
        );

        // 官方 frpc 只输出 go_*：不应出现 server 侧才有的 process_* / promhttp_*，
        // 也不能有 frp_ 业务指标（nfrpclient_ 不含 "frp_" 子串）。
        for unexpected in [
            "frp_",
            "promhttp_",
            "process_cpu_seconds_total",
            "process_resident_memory_bytes",
        ] {
            assert!(!out.contains(unexpected), "不应出现 {unexpected}：\n{out}");
        }
    }

    /// 确定性 fixture 校验派生值 / Go float 文本格式；`heap_sys` 等派生关系
    /// 与 server 侧同一口径。
    #[test]
    fn runtime_stats_encoding_uses_derived_memstats_and_go_float_format() {
        let stats = runtime_stats_fixture();
        let mut out = String::new();
        encode_go_runtime_metrics(&mut out, &stats);
        assert_prometheus_exposition_well_formed(&out);
        assert_official_go_families(&out);
        assert_eq!(out.matches("# HELP ").count(), 29, "{out}");
        assert_eq!(out.matches("# TYPE ").count(), 29, "{out}");

        for expected in [
            "go_goroutines 42\n",
            "go_threads 7\n",
            "go_sched_gomaxprocs_threads 4\n",
            "go_gc_gogc_percent 100\n",
            "go_gc_gomemlimit_bytes 9.223372036854776e+18\n",
            "go_memstats_alloc_bytes 4096\n",
            "go_memstats_alloc_bytes_total 8192\n",
            "go_memstats_heap_alloc_bytes 4096\n",
            "go_memstats_heap_inuse_bytes 4096\n",
            "go_memstats_heap_objects 4\n",
            "go_memstats_heap_idle_bytes 6.7104768e+07\n",
            "go_memstats_heap_sys_bytes 6.7108864e+07\n",
            "go_memstats_sys_bytes 6.7108864e+07\n",
            "go_memstats_mallocs_total 10\n",
            "go_memstats_frees_total 6\n",
            "go_memstats_last_gc_time_seconds 0\n",
            "go_memstats_next_gc_bytes 0\n",
            "go_memstats_buck_hash_sys_bytes 0\n",
            "go_memstats_gc_sys_bytes 0\n",
            "go_memstats_heap_released_bytes 0\n",
            "go_memstats_mcache_inuse_bytes 0\n",
            "go_memstats_mcache_sys_bytes 0\n",
            "go_memstats_mspan_inuse_bytes 0\n",
            "go_memstats_mspan_sys_bytes 0\n",
            "go_memstats_other_sys_bytes 0\n",
            "go_memstats_stack_inuse_bytes 0\n",
            "go_memstats_stack_sys_bytes 0\n",
        ] {
            assert!(out.contains(expected), "缺 {expected:?}：\n{out}");
        }
        // 老式 summary 后缀必须以基础 family 声明，不应有独立 HELP/TYPE。
        assert!(!out.contains("# HELP go_gc_duration_seconds_sum"), "{out}");
        assert!(
            !out.contains("# TYPE go_gc_duration_seconds_count"),
            "{out}"
        );
    }

    /// 平台拿不到虚拟内存时 `heap_sys` / `sys_bytes` 退化为已分配字节，
    /// 仍保证 `heap_idle + heap_inuse == heap_sys` 且不产生负数。
    #[test]
    fn unavailable_virtual_memory_falls_back_to_allocated_bytes() {
        let stats = RuntimeStats {
            goroutines: 3,
            threads: 2,
            max_procs: 1,
            virtual_memory_bytes: None,
            alloc_bytes: 512,
            alloc_bytes_total: 1024,
            mallocs_total: 3,
            frees_total: 1,
        };
        let mut out = String::new();
        encode_go_runtime_metrics(&mut out, &stats);
        assert_prometheus_exposition_well_formed(&out);
        assert!(out.contains("go_memstats_heap_sys_bytes 512\n"), "{out}");
        assert!(out.contains("go_memstats_sys_bytes 512\n"), "{out}");
        assert!(out.contains("go_memstats_heap_idle_bytes 0\n"), "{out}");
        assert!(out.contains("go_memstats_heap_objects 2\n"), "{out}");
    }

    /// `format_go_float` 复刻 `strconv.FormatFloat(v, 'g', -1, 64)` 的切换阈值
    /// 与指数补零：`|exp|` 小用定点，`exp < -4 || exp >= 6` 用科学计数法。
    #[test]
    fn format_go_float_matches_go_shortest_g_rules() {
        for (value, expected) in [
            (0.0, "0"),
            (-0.0, "0"),
            (1.0, "1"),
            (42.0, "42"),
            (0.5, "0.5"),
            (0.0001, "0.0001"),
            (0.00001, "1e-05"),
            (999_999.0, "999999"),
            (1_000_000.0, "1e+06"),
            (1_020_080.0, "1.02008e+06"),
            (557_056.0, "557056"),
            (4_194_304.0, "4.194304e+06"),
            (i64::MAX as f64, "9.223372036854776e+18"),
        ] {
            assert_eq!(format_go_float(value), expected, "value={value}");
        }
    }

    /// 计数分配器确实接入全局 allocator：分配会让 mallocs/total 增长，
    /// 释放会让 frees 增长；不是装饰性的假计数。
    #[test]
    fn counting_allocator_tracks_real_allocations() {
        let before = allocator::snapshot();
        let buffer = vec![0x5a_u8; 64 * 1024];
        let during = allocator::snapshot();
        assert!(
            during.allocated_total >= before.allocated_total + 64 * 1024,
            "64 KiB 分配应计入累计分配：before={before:?} during={during:?}"
        );
        assert!(
            during.mallocs > before.mallocs,
            "分配应计入 mallocs：before={before:?} during={during:?}"
        );
        drop(buffer);
        let after = allocator::snapshot();
        assert!(
            after.frees > during.frees,
            "释放应计入 frees：during={during:?} after={after:?}"
        );
    }

    /// 平台采集：线程数 / 虚拟内存来自 OS；Rust 堆计数满足派生关系。
    #[test]
    fn collect_runtime_stats_reports_plausible_platform_values() {
        let stats = collect_runtime_stats();
        assert!(stats.threads >= 1, "{stats:?}");
        assert!(stats.max_procs >= 1, "{stats:?}");
        assert!(stats.goroutines >= stats.threads, "{stats:?}");
        assert!(stats.alloc_bytes_total >= stats.alloc_bytes, "{stats:?}");
        assert!(stats.mallocs_total >= stats.frees_total, "{stats:?}");

        #[cfg(any(target_os = "linux", windows))]
        {
            assert!(
                stats.virtual_memory_bytes.unwrap() > 0,
                "OS 虚拟内存应可读：{stats:?}"
            );
            assert!(stats.threads >= 1, "{stats:?}");
        }
        #[cfg(not(any(target_os = "linux", windows)))]
        {
            assert_eq!(stats.virtual_memory_bytes, None, "{stats:?}");
            assert_eq!(stats.threads, stats.max_procs, "{stats:?}");
        }

        let later = collect_runtime_stats();
        assert!(later.alloc_bytes_total >= stats.alloc_bytes_total);
        assert!(later.mallocs_total >= stats.mallocs_total);
        assert!(later.frees_total >= stats.frees_total);
    }

    /// 没有 Tokio runtime 时 `go_goroutines` 退化为 OS 线程数。
    #[test]
    fn go_goroutines_falls_back_to_threads_outside_tokio_runtime() {
        assert!(
            tokio::runtime::Handle::try_current().is_err(),
            "普通 #[test] 线程不应处于 Tokio runtime 中"
        );
        let stats = collect_runtime_stats();
        assert_eq!(stats.goroutines, stats.threads, "{stats:?}");
    }

    /// Tokio runtime 内：`go_goroutines` 必须把存活的 spawned task 计入，
    /// 而不是 CPU 数（`go_sched_gomaxprocs_threads` 才表示可用并行度）。
    #[test]
    fn go_goroutines_counts_alive_tokio_tasks_instead_of_cpu_count() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("创建 current-thread Tokio runtime");
        runtime.block_on(async {
            let before = collect_runtime_stats();
            let task_count = before.max_procs as usize + 2;
            let tasks: Vec<_> = (0..task_count)
                .map(|_| tokio::spawn(std::future::pending::<()>()))
                .collect();
            tokio::task::yield_now().await;
            let with_tasks = collect_runtime_stats();

            // 线程数是全进程共享的（并行跑其它测试时会波动），所以比较
            // 「goroutines - threads」这个任务部分，而不是跨调用的绝对值。
            let before_tasks = before.goroutines.saturating_sub(before.threads);
            let with_tasks_only = with_tasks.goroutines.saturating_sub(with_tasks.threads);
            assert!(
                with_tasks_only >= before_tasks + task_count as u64,
                "{task_count} 个存活任务应计入 go_goroutines：before={before:?} with_tasks={with_tasks:?}"
            );
            // 任务数已超过 CPU 数，goroutines 必须严格大于 GOMAXPROCS 近似。
            assert!(
                with_tasks.goroutines > with_tasks.max_procs,
                "go_goroutines 不应再等于 CPU 数：with_tasks={with_tasks:?}"
            );
            for task in tasks {
                task.abort();
            }
        });
    }

    /// 走真实的 `metricsServer` HTTP 监听路径（回环 + 明文）抓 `/metrics`：
    /// 响应 200、Content-Type 对齐官方 frpc、body 是完整且合法的 31 个官方
    /// 样本名 + NFRP 扩展，且重复抓取保持结构稳定。
    #[tokio::test]
    async fn metrics_http_endpoint_renders_well_formed_official_families() {
        use std::sync::Arc;
        use std::time::Duration;

        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("绑定临时 metrics 监听");
        let addr = listener.local_addr().expect("取监听地址");
        let cfg = Arc::new(nfrp_common::config::MetricsServerConfig {
            addr: "127.0.0.1".to_string(),
            port: addr.port(),
            ..Default::default()
        });
        let handler: nfrp_common::metrics_http::MetricsHandler = Arc::new(render);
        let server = tokio::spawn(async move {
            nfrp_common::metrics_http::run(listener, cfg, Some(handler)).await;
        });

        let request =
            b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".to_vec();
        let mut bodies = Vec::new();
        for _ in 0..2 {
            let exchange = async {
                let mut stream = tokio::net::TcpStream::connect(addr)
                    .await
                    .expect("连接临时 metrics 监听");
                stream.write_all(&request).await.expect("写 HTTP 请求");
                let mut response = Vec::new();
                stream
                    .read_to_end(&mut response)
                    .await
                    .expect("读 HTTP 响应");
                response
            };
            let response = tokio::time::timeout(Duration::from_secs(10), exchange)
                .await
                .expect("抓取 /metrics 超时");
            let response = String::from_utf8(response).expect("响应应为 UTF-8");
            let (head, body) = response
                .split_once("\r\n\r\n")
                .expect("响应应有 header/body 分隔");
            assert!(head.starts_with("HTTP/1.1 200"), "{head}");
            assert!(
                head.to_ascii_lowercase()
                    .contains("content-type: text/plain; version=0.0.4; charset=utf-8"),
                "Content-Type 应与官方 frpc 一致：\n{head}"
            );
            bodies.push(body.to_string());
        }
        server.abort();

        for body in &bodies {
            assert_prometheus_exposition_well_formed(body);
            assert_official_go_families(body);
            assert_family_headers(body, EXPECTED_EXTENSION_FAMILIES);
        }
        // 官方 family 集合 / 派生关系在两次抓取间保持不变（值可以变）。
        assert_eq!(
            go_family_names(&bodies[0]),
            go_family_names(&bodies[1]),
            "两次抓取的 family 集合应一致"
        );
    }
}
