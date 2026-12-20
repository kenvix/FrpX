//! Windows 的 TUN 设备：基于 **Wintun**（WireGuard 项目的开源 TUN 驱动）。
//!
//! # 为什么是 Wintun 而不是 TAP-Windows
//!
//! * Wintun 是**内核态**驱动，用户态只走共享环形缓冲，吞吐远高于 TAP；
//! * 它只做 L3（IP 包），正好是 VirtualNet 需要的；
//! * WireGuard for Windows 生产在用，久经考验；
//! * 许可证宽松（Apache-2.0 + GPLv2 双许可，运行时不需静态链接）。
//!
//! TAP-Windows（OpenVPN 那套）要额外装驱动、走 L2 以太网帧，我们还得自己
//! 拼 MAC 头 —— 对本项目没有收益。
//!
//! # 运行时依赖
//!
//! 需要 `wintun.dll`（**架构必须匹配**：amd64 进程用 `bin/amd64/wintun.dll`）。
//! 下载：<https://www.wintun.net/>。本模块按以下顺序找它：
//!
//! 1. 显式环境变量 `FRPX_WINTUN_DLL` 指向的文件；
//! 2. 可执行文件所在目录；
//! 3. 当前工作目录；
//! 4. 系统目录（`System32`）。
//!
//! 全都找不到时给出**可操作**的错误（含下载地址与放置位置），而不是一句
//! "加载失败"。
//!
//! # 权限
//!
//! 创建适配器需要**管理员**（准确说是"网络配置"权限）。普通用户运行会
//! 拿到 `ERROR_ACCESS_DENIED`，本模块把它翻译成"请以管理员身份运行"。
//!
//! # 实现要点：为什么用后台线程 + 通道
//!
//! Wintun 的读接口是"事件 + 非阻塞取包"：
//!
//! ```c
//! WaitForSingleObject(WintunGetReadWaitEvent(session), INFINITE);
//! while ((pkt = WintunReceivePacket(session, &size))) { ... }
//! ```
//!
//! 那个 `HANDLE` 事件**没法直接接进 tokio 的 reactor** ——
//! `tokio::io::unix::AsyncFd` 只在 unix 上有。硬要接就得自己写
//! `Registration` + IOCP 集成，代码量和出错面都大得多。
//!
//! 所以这里用最稳的做法：**一个专用阻塞线程**跑
//! `WaitForSingleObject` + 取包，把包推进 `tokio::sync::mpsc`，
//! async 侧只收通道。写方向不需要等待（Wintun 的发送环形缓冲满了会返回
//! `ERROR_BUFFER_OVERFLOW`，按"暂时不收"处理即可），所以直接同步写。
//!
//! 代价是每条 TUN 多一个线程 —— VirtualNet 每个进程只有**一个** TUN，
//! 这个代价可以接受，换来的是整条读路径没有 unsafe 并发。
use std::ffi::c_void;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::mpsc;

use super::MAX_IP_PACKET;

// ---------------------------------------------------------------------------
// Win32 FFI（只声明用到的那几个，不引 windows-sys 依赖）
// ---------------------------------------------------------------------------

type Handle = *mut c_void;
type Hmodule = *mut c_void;
type Bool = i32;
type Dword = u32;
type Lpcwstr = *const u16;

const ERROR_NO_MORE_ITEMS: Dword = 259;
const ERROR_BUFFER_OVERFLOW: Dword = 111;
/// `WintunReceivePacket` 遇到损坏的环形缓冲项时返回的错误码。
const ERROR_INVALID_DATA: Dword = 13;
/// `WintunReceivePacket` / `WintunAllocateSendPacket` 在会话终止时返回的错误码。
const ERROR_HANDLE_EOF: Dword = 38;
const INFINITE: Dword = 0xFFFF_FFFF;
const LOAD_WITH_ALTERED_SEARCH_PATH: Dword = 0x0000_0008;
const WAIT_OBJECT_0: Dword = 0;

/// Wintun 会话环形缓冲的大小（4 MiB，WireGuard 官方示例的量级）。
const SESSION_RING_BYTES: u32 = 0x40_0000;

/// Wintun 对单个 IP 包的长度上限（`wintun.h`：`WINTUN_MAX_IP_PACKET_SIZE 0xFFFF`）。
///
/// 它和共享的 [`MAX_IP_PACKET`]（65536）**不是**同一个概念：后者只是读缓冲与
/// 批次容量的保守取整（IPv4 `Total Length` 是 16 位且**包含**头部，所以合法
/// IPv4 包最大是 65535）。`WintunAllocateSendPacket` 的契约是
/// `PacketSize <= WINTUN_MAX_IP_PACKET_SIZE`；Wintun 0.14.x 的驱动在
/// `PacketSize > 0xFFFF` 时会直接 `break` 退出整个接收循环并把 `Ring->Head`
/// 写成 `MAXULONG`，之后该 session 的所有发送都返回 `ERROR_HANDLE_EOF`(38)。
/// 因此发送前必须按这个上限校验，不能拿 `MAX_IP_PACKET` 当写上限。
const WINTUN_MAX_IP_PACKET_SIZE: usize = 0xFFFF;

// 读缓冲（MAX_IP_PACKET）必须能容下 Wintun 允许的最大包；两者故意不同值。
const _: () = assert!(MAX_IP_PACKET >= WINTUN_MAX_IP_PACKET_SIZE);

/// RX 队列的**字节**预算，而不是条目数。
///
/// 旧实现是 `mpsc::channel(256)`：默认 MTU 1400 时只能排队 358,400 B，
/// 仅为 4 MiB 环的 8.5%；读线程一次把环里约 2,900 个包取空时，后 2,600+
/// 个会静默丢掉。预算取整环大小，保证"从空队列开始排空整个环"不会丢包；
/// 同时仍严格封顶，避免旧实现按条数算时最坏 256×64 KiB = 16 MiB 的内存。
const RX_QUEUE_BYTES: usize = SESSION_RING_BYTES as usize;

/// 发送环满（`ERROR_BUFFER_OVERFLOW`）后多久重试。
///
/// 配合 [`TimerResolutionGuard`] 的 `timeBeginPeriod(1)`，实测 Tokio 的
/// 1 ms sleep 约 2 ms 返回；没有它时 Windows 默认计时器粒度会把 1 ms
/// 拉到约 15 ms（见 round 11 的 timer_probe2）。
const OVERFLOW_RETRY_DELAY: Duration = Duration::from_millis(1);

/// `GUID`（16 字节）。传全零给 Wintun 表示"自己生成一个"。
#[repr(C)]
struct Guid {
    data: [u8; 16],
}

#[link(name = "kernel32")]
extern "system" {
    fn LoadLibraryExW(file: Lpcwstr, file: Handle, flags: Dword) -> Hmodule;
    fn GetProcAddress(module: Hmodule, name: *const u8) -> *mut c_void;
    fn FreeLibrary(module: Hmodule) -> Bool;
    fn GetLastError() -> Dword;
    fn CreateEventW(attr: *mut c_void, manual: Bool, initial: Bool, name: Lpcwstr) -> Handle;
    fn SetEvent(handle: Handle) -> Bool;
    fn CloseHandle(handle: Handle) -> Bool;
}

#[link(name = "winmm")]
extern "system" {
    fn timeBeginPeriod(period: u32) -> u32;
    fn timeEndPeriod(period: u32) -> u32;
}

fn last_error() -> io::Error {
    io::Error::from_raw_os_error(unsafe { GetLastError() } as i32)
}

/// 把 Rust 字符串转成以 0 结尾的 UTF-16。
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

// ---------------------------------------------------------------------------
// RX 字节预算
// ---------------------------------------------------------------------------

/// 读线程与 `poll_read` 之间共享的、按字节计费的 RX 队列预算。
///
/// `queued` 只记录"已经成功预留、尚未被 `poll_read` 取走"的字节数。
/// 读线程先 [`try_reserve`](Self::try_reserve) 再拷贝；`poll_read` 从通道
/// 取到包后 [`release`](Self::release)。满预算时读线程丢**新**包并计数，
/// 绝不阻塞（阻塞读线程会让整个 Wintun 会话停摆）。
#[derive(Debug)]
struct RxBudget {
    queued: AtomicUsize,
    dropped_packets: AtomicU64,
    dropped_bytes: AtomicU64,
    limit: usize,
}

impl RxBudget {
    fn new(limit: usize) -> Self {
        Self {
            queued: AtomicUsize::new(0),
            dropped_packets: AtomicU64::new(0),
            dropped_bytes: AtomicU64::new(0),
            limit,
        }
    }

    /// 尝试为 `bytes` 字节的包预留预算。超过上限返回 `false`，不做任何修改。
    fn try_reserve(&self, bytes: usize) -> bool {
        let mut cur = self.queued.load(Ordering::Acquire);
        loop {
            let Some(next) = cur.checked_add(bytes) else {
                return false;
            };
            if next > self.limit {
                return false;
            }
            match self
                .queued
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    /// 包被 `poll_read` 取走（或发送失败）后归还预算。
    fn release(&self, bytes: usize) {
        let prev = self.queued.fetch_sub(bytes, Ordering::AcqRel);
        debug_assert!(
            prev >= bytes,
            "RX 预算归还多于预留：prev={prev}, bytes={bytes}, limit={}",
            self.limit
        );
    }

    /// 记一次丢包并返回累计丢包数（用于限频告警）。
    fn record_drop(&self, bytes: usize) -> u64 {
        self.dropped_bytes
            .fetch_add(bytes as u64, Ordering::Relaxed);
        self.dropped_packets.fetch_add(1, Ordering::Relaxed) + 1
    }

    fn queued(&self) -> usize {
        self.queued.load(Ordering::Acquire)
    }

    fn dropped_packets(&self) -> u64 {
        self.dropped_packets.load(Ordering::Relaxed)
    }

    fn dropped_bytes(&self) -> u64 {
        self.dropped_bytes.load(Ordering::Relaxed)
    }

    fn limit(&self) -> usize {
        self.limit
    }
}

// ---------------------------------------------------------------------------
// 满环重试的计时器
// ---------------------------------------------------------------------------

/// 把进程计时器分辨率抬到 1 ms 的 RAII 守卫。
///
/// Tokio 的定时器在 Windows 上走 mio 的 `GetQueuedCompletionStatusEx`
/// 超时，默认按 ~15.6 ms 的系统 tick 取整；不抬分辨率时 `sleep(1ms)`
/// 实际约 15.3 ms（round 11 实测）。`timeBeginPeriod(1)` 后约 2.1 ms。
/// Windows 10 2004+ 这是**进程级**设置；守卫在 `Tun` 生命周期内持有，
/// `Drop` 时配对 `timeEndPeriod(1)`，不会全局永久生效。
struct TimerResolutionGuard {
    period: u32,
}

impl TimerResolutionGuard {
    fn acquire() -> Option<Self> {
        const PERIOD_MS: u32 = 1;
        // TIMERR_NOERROR == 0。
        if unsafe { timeBeginPeriod(PERIOD_MS) } == 0 {
            Some(Self { period: PERIOD_MS })
        } else {
            None
        }
    }
}

impl Drop for TimerResolutionGuard {
    fn drop(&mut self) {
        unsafe {
            timeEndPeriod(self.period);
        }
    }
}

/// 可复用的满环重试定时器。
///
/// 旧实现在每次 `ERROR_BUFFER_OVERFLOW` 时 `handle.spawn(sleep(1ms) + wake)`：
/// 每次重试都新建一个 Tokio 任务和定时器条目。这里保留一个 `Sleep` 并按需
/// `reset`，重试期间不再分配任务；`armed` 防止同一轮等待里反复重置 deadline
/// 把重试越推越晚。
#[derive(Default)]
struct OverflowRetry {
    sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    armed: bool,
}

impl OverflowRetry {
    /// 在当前 task 上登记一次（或继续等待已登记的）重试唤醒。
    ///
    /// 必须只在 Tokio runtime 上下文中调用；调用方先检查 `Handle::try_current`。
    fn arm(&mut self, cx: &mut Context<'_>) {
        let sleep = self
            .sleep
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(OVERFLOW_RETRY_DELAY)));
        if !self.armed {
            sleep
                .as_mut()
                .reset(tokio::time::Instant::now() + OVERFLOW_RETRY_DELAY);
            self.armed = true;
        }
        if sleep.as_mut().poll(cx).is_ready() {
            // 定时器已到点：允许下一次 `poll_write` 重新设定 deadline，并主动
            // 再唤醒一次，否则本次 poll 返回 Pending 后任务可能没人再唤醒。
            self.armed = false;
            cx.waker().wake_by_ref();
        }
    }

    /// 发送成功后解除等待。保留 `Sleep` 分配以便下次满环复用。
    fn disarm(&mut self) {
        self.armed = false;
    }
}

// ---------------------------------------------------------------------------
// 读线程错误处置
// ---------------------------------------------------------------------------

/// `WintunReceivePacket` 返回 NULL 时，读线程按错误码决定下一步。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReceiveErrorKind {
    /// 环已取空（`ERROR_NO_MORE_ITEMS`）：回去等 `read_event`，不是错误。
    Empty,
    /// 会话终止（`ERROR_HANDLE_EOF`）：读线程应退出，上层需重建会话。
    SessionEnded,
    /// 其它错误（如 `ERROR_INVALID_DATA` 单个环项损坏，或未知错误码）：
    /// 先告警并重试，给驱动一个自愈窗口；连续失败才退出。
    Recoverable,
}

fn classify_receive_error(code: Dword) -> ReceiveErrorKind {
    match code {
        ERROR_NO_MORE_ITEMS => ReceiveErrorKind::Empty,
        ERROR_HANDLE_EOF => ReceiveErrorKind::SessionEnded,
        _ => ReceiveErrorKind::Recoverable,
    }
}

/// 读线程遇到可恢复的 `WintunReceivePacket` 错误时最多重试多少次。
///
/// 每次间隔 [`OVERFLOW_RETRY_DELAY`]（1 ms），即最多约 32 ms 的自愈窗口。
/// Wintun 0.14.1 在 `ERROR_INVALID_DATA` 时不会推进环头，持续损坏时重试
/// 不会成功；有限重试只覆盖偶发/瞬态错误，仍失败就退出，交给上层重建。
const RX_ERROR_RETRIES: u32 = 32;

// ---------------------------------------------------------------------------
// Wintun 函数表
// ---------------------------------------------------------------------------

/// Wintun 导出的函数指针集合。
///
/// 全部通过 `GetProcAddress` 拿 —— **不在链接期依赖 wintun.dll**，
/// 这样没装驱动的机器上程序照样能启动（只是用到 VirtualNet 时报错）。
struct WintunApi {
    module: Hmodule,
    create_adapter: unsafe extern "system" fn(Lpcwstr, Lpcwstr, *const Guid) -> *mut c_void,
    close_adapter: unsafe extern "system" fn(*mut c_void),
    start_session: unsafe extern "system" fn(*mut c_void, Dword) -> *mut c_void,
    end_session: unsafe extern "system" fn(*mut c_void),
    get_read_wait_event: unsafe extern "system" fn(*mut c_void) -> Handle,
    receive_packet: unsafe extern "system" fn(*mut c_void, *mut Dword) -> *mut u8,
    release_receive_packet: unsafe extern "system" fn(*mut c_void, *const u8),
    allocate_send_packet: unsafe extern "system" fn(*mut c_void, Dword) -> *mut u8,
    send_packet: unsafe extern "system" fn(*mut c_void, *const u8),
}

// SAFETY：函数指针本身是 `Send + Sync`（它们是纯代码地址）；
// `module` 是进程级 DLL 句柄，只在 Drop 里被 `FreeLibrary` 一次，
// 而 `WintunApi` 由 `Arc` 持有、Drop 时保证最后一个引用。
unsafe impl Send for WintunApi {}
unsafe impl Sync for WintunApi {}

impl Drop for WintunApi {
    fn drop(&mut self) {
        if !self.module.is_null() {
            unsafe { FreeLibrary(self.module) };
        }
    }
}

impl WintunApi {
    /// 按优先级找 `wintun.dll` 并取全函数表。
    fn load() -> anyhow::Result<Arc<Self>> {
        let mut candidates: Vec<String> = Vec::new();
        if let Ok(p) = std::env::var("FRPX_WINTUN_DLL") {
            if !p.trim().is_empty() {
                candidates.push(p);
            }
        }
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                candidates.push(dir.join("wintun.dll").to_string_lossy().into_owned());
            }
        }
        if let Ok(cwd) = std::env::current_dir() {
            candidates.push(cwd.join("wintun.dll").to_string_lossy().into_owned());
        }
        candidates.push("wintun.dll".to_string()); // 交给系统搜索路径（含 System32）

        let mut tried = Vec::new();
        for path in &candidates {
            let w = wide(path);
            let m = unsafe {
                LoadLibraryExW(
                    w.as_ptr(),
                    std::ptr::null_mut(),
                    LOAD_WITH_ALTERED_SEARCH_PATH,
                )
            };
            if m.is_null() {
                tried.push(path.clone());
                continue;
            }
            match Self::from_module(m) {
                Ok(api) => return Ok(Arc::new(api)),
                Err(e) => {
                    unsafe { FreeLibrary(m) };
                    tried.push(format!("{path}（导出的函数不全：{e}）"));
                }
            }
        }

        anyhow::bail!(
            "找不到可用的 wintun.dll，VirtualNet 在 Windows 上需要它。\n\
             已尝试：{}\n\
             解决办法：从 https://www.wintun.net/ 下载对应架构的 wintun.dll\n\
             （64 位程序用 bin/amd64/wintun.dll），放到 FrpX 可执行文件旁边，\n\
             或用环境变量 FRPX_WINTUN_DLL 指定完整路径。",
            tried.join("、")
        )
    }

    fn from_module(module: Hmodule) -> anyhow::Result<Self> {
        /// 取一个导出函数；不存在就报错（点名是哪个）。
        unsafe fn sym<T>(module: Hmodule, name: &str) -> anyhow::Result<T> {
            let c = std::ffi::CString::new(name).expect("符号名不含 NUL");
            let p = GetProcAddress(module, c.as_ptr() as *const u8);
            if p.is_null() {
                anyhow::bail!("缺少导出 {name}");
            }
            // SAFETY：调用方保证 `name` 与 `T` 的函数签名一致（Wintun 的 ABI 稳定）。
            Ok(std::mem::transmute_copy::<*mut c_void, T>(&p))
        }

        unsafe {
            Ok(Self {
                module,
                create_adapter: sym(module, "WintunCreateAdapter")?,
                close_adapter: sym(module, "WintunCloseAdapter")?,
                start_session: sym(module, "WintunStartSession")?,
                end_session: sym(module, "WintunEndSession")?,
                get_read_wait_event: sym(module, "WintunGetReadWaitEvent")?,
                receive_packet: sym(module, "WintunReceivePacket")?,
                release_receive_packet: sym(module, "WintunReleaseReceivePacket")?,
                allocate_send_packet: sym(module, "WintunAllocateSendPacket")?,
                send_packet: sym(module, "WintunSendPacket")?,
            })
        }
    }
}

// ---------------------------------------------------------------------------
// Tun
// ---------------------------------------------------------------------------

/// 一条 Wintun 适配器 + 会话。
pub struct Tun {
    api: Arc<WintunApi>,
    adapter: *mut c_void,
    session: *mut c_void,
    /// 后台读线程可能在等这个事件；Drop 时 `SetEvent` 让它退出。
    stop_event: Handle,
    name: String,
    mtu: u32,
    /// 读方向：后台线程把包推进来。
    rx: mpsc::UnboundedReceiver<Vec<u8>>,
    /// RX 队列的字节预算（与读线程共享）。
    rx_budget: Arc<RxBudget>,
    /// 满环重试的可复用定时器。
    retry: OverflowRetry,
    /// 只在 `Tun` 存活期间生效的 1 ms 计时器分辨率守卫。
    _timer_resolution: Option<TimerResolutionGuard>,
    /// 后台读线程；Drop 时必须先 join 再结束 Wintun session，避免线程
    /// 继续在已释放的 session 上调用 WintunReceivePacket。
    reader: Option<std::thread::JoinHandle<()>>,
}

// SAFETY：`adapter` / `session` / `stop_event` 都是 Win32 句柄，句柄本身
// 可以在线程间移动（不是线程局部的），且我们保证：
// * `adapter` / `session` 只在 `Drop` 里各自关闭一次；
// * `session` 的读由**唯一**后台线程负责，`poll_read` 只读通道。
unsafe impl Send for Tun {}

impl Tun {
    /// 创建设备（不配地址；地址由调用方随后用 [`Self::set_address`] 配）。
    pub fn create(name: &str, mtu: u32) -> anyhow::Result<Self> {
        if mtu > WINTUN_MAX_IP_PACKET_SIZE as u32 {
            anyhow::bail!("Wintun MTU {mtu} 超过单包上限 {WINTUN_MAX_IP_PACKET_SIZE}（0xFFFF）");
        }
        // 名字校验放在加载 wintun.dll 之前：`frpx%d` 这种 Linux 模板在
        // Windows 上会原样变成适配器显示名（多实例撞名），无论 DLL 在不在
        // 都应该立刻报清楚。
        let dev_name = if name.trim().is_empty() { "FrpX" } else { name };
        if let Err(e) = super::validate_wintun_adapter_name(dev_name) {
            return Err(anyhow::anyhow!("Wintun 适配器名非法：{e}"));
        }
        let api = WintunApi::load()?;
        Self::create_inner(
            name,
            mtu,
            api,
            |thread_name, read_loop| {
                std::thread::Builder::new()
                    .name(thread_name)
                    .spawn(read_loop)
            },
            || {
                // 手动重置事件，用来通知读线程退出
                let stop_event =
                    unsafe { CreateEventW(std::ptr::null_mut(), 1, 0, std::ptr::null()) };
                if stop_event.is_null() {
                    Err(last_error())
                } else {
                    Ok(stop_event)
                }
            },
        )
    }

    /// [`Self::create`] 的实现体。
    ///
    /// 把 Wintun 函数表、读线程创建和停止事件创建做成参数：生产路径由
    /// `create` 传真实实现，单测可注入假函数表与必失败的 spawn，覆盖
    /// “读线程启动失败”时的资源回收（无需 wintun.dll / 管理员权限）。
    fn create_inner<S, E>(
        name: &str,
        mtu: u32,
        api: Arc<WintunApi>,
        spawn_reader: S,
        create_stop_event: E,
    ) -> anyhow::Result<Self>
    where
        S: FnOnce(String, Box<dyn FnOnce() + Send>) -> io::Result<std::thread::JoinHandle<()>>,
        E: FnOnce() -> io::Result<Handle>,
    {
        // 名字留空就给个默认名。Wintun 的名字是**适配器显示名**，
        // 与 Linux 的 `tun0` 不同，它可以带空格。
        let dev_name = if name.trim().is_empty() {
            "FrpX".to_string()
        } else {
            name.to_string()
        };
        // Wintun 不展开 Linux 的 `%d` 模板：名字过长 / 带 `%`（说明调用方
        // 把 `frpx%d` 原样传了进来，多实例会撞同一块网卡）在这里就拒绝。
        if let Err(e) = super::validate_wintun_adapter_name(&dev_name) {
            return Err(anyhow::anyhow!("Wintun 适配器名非法：{e}"));
        }
        let wname = wide(&dev_name);
        // TunnelType 决定"网络连接"里显示的驱动类型名，用它标出是本工具建的
        let wtype = wide("FrpX");

        let adapter =
            unsafe { (api.create_adapter)(wname.as_ptr(), wtype.as_ptr(), std::ptr::null()) };
        if adapter.is_null() {
            let e = last_error();
            return Err(match e.raw_os_error() {
                Some(5) => anyhow::anyhow!(
                    "创建 Wintun 适配器 [{}] 被拒绝（拒绝访问）。\
                     创建虚拟网卡需要管理员权限 —— 请以管理员身份运行 FrpX。",
                    dev_name
                ),
                _ => anyhow::anyhow!("创建 Wintun 适配器 [{}] 失败：{e}", dev_name),
            });
        }

        // 4 MiB 环形缓冲（WireGuard 官方示例用的量级）
        let session = unsafe { (api.start_session)(adapter, SESSION_RING_BYTES) };
        if session.is_null() {
            let e = last_error();
            unsafe { (api.close_adapter)(adapter) };
            return Err(anyhow::anyhow!("启动 Wintun 会话失败：{e}"));
        }

        let read_event = unsafe { (api.get_read_wait_event)(session) };
        if read_event.is_null() {
            let e = last_error();
            unsafe {
                (api.end_session)(session);
                (api.close_adapter)(adapter);
            }
            return Err(anyhow::anyhow!("取 Wintun 读事件失败：{e}"));
        }

        // 手动重置事件，用来通知读线程退出（工厂负责把失败转成 io::Error，
        // 并在成功时返回非空句柄）。
        let stop_event = match create_stop_event() {
            Ok(handle) => handle,
            Err(e) => {
                // 此时尚未交给 `Tun`，手动回收 session/adapter。
                unsafe {
                    (api.end_session)(session);
                    (api.close_adapter)(adapter);
                }
                return Err(anyhow::anyhow!("创建停止事件失败：{e}"));
            }
        };

        // 只在 Wintun 设备存活期间抬高计时器分辨率，满环重试才能拿到 ~2ms
        // 的唤醒而不是默认 ~15ms 的 tick；失败不致命（只是退避更慢）。
        let timer_resolution = TimerResolutionGuard::acquire();
        if timer_resolution.is_none() {
            tracing::debug!("timeBeginPeriod(1) 不可用，Wintun 满环重试按系统计时器粒度退避");
        }

        // 读线程：等事件 → 取包 → 推通道
        let (tx, rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let rx_budget = Arc::new(RxBudget::new(RX_QUEUE_BYTES));

        // 先构造 `Tun` 托管已创建的裸资源，再启动读线程。这样若 spawn 失败
        // （如线程配额耗尽），`?` 提前返回会 drop 这个局部 `Tun`，走与正常
        // 关闭相同的 WintunEndSession → WintunCloseAdapter →
        // CloseHandle(stop_event) 清理路径；不会把 session/adapter/事件留给
        // 随后卸载的 wintun.dll。
        let thread_name = format!("wintun-read-{dev_name}");
        let mut tun = Self {
            api,
            adapter,
            session,
            stop_event,
            name: dev_name,
            mtu,
            rx,
            rx_budget,
            retry: OverflowRetry::default(),
            _timer_resolution: timer_resolution,
            reader: None,
        };

        let reader = {
            let api = tun.api.clone();
            let budget = tun.rx_budget.clone();
            let session_raw = session as usize;
            let read_raw = read_event as usize;
            let stop_raw = stop_event as usize;
            let read_loop = move || {
                let session = session_raw as *mut c_void;
                let read_event = read_raw as Handle;
                let stop_event = stop_raw as Handle;
                loop {
                    // 两个句柄一起等：数据可读 / 要求退出
                    // stop 必须放第一位：WaitForMultipleObjectsEx 只返回
                    // 序号最小的已触发句柄；持续流量下 read_event 一直
                    // 处于 signaled，放第二位就永远观察不到 stop。
                    let handles = [stop_event, read_event];
                    let r = unsafe {
                        WaitForMultipleObjectsEx(
                            2,
                            handles.as_ptr(),
                            0, // 任一触发就返回
                            INFINITE,
                            0,
                        )
                    };
                    match r {
                        // WAIT_OBJECT_0 + 0 = stop_event
                        WAIT_OBJECT_0 => break,
                        // WAIT_OBJECT_0 + 1 = read_event：有数据可读
                        x if x == WAIT_OBJECT_0 + 1 => {}
                        u32::MAX => {
                            // 等待失败（句柄失效等）：记录原因后退出，
                            // Drop 里会收拾句柄。
                            let e = last_error();
                            tracing::warn!(error = ?e, "Wintun 读线程等待事件失败，退出");
                            break;
                        }
                        other => {
                            tracing::warn!(
                                wait_result = other,
                                "Wintun 读线程等待事件返回意外结果，退出"
                            );
                            break;
                        }
                    }
                    // 把环形缓冲里现有的包全部取走
                    let mut receive_errors: u32 = 0;
                    loop {
                        // 仍有流量时也要能及时退出（旧实现只在 wait 返回后看
                        // stop_event，连续收包时 teardown 可能等很久）。
                        if unsafe { WaitForSingleObject(stop_event, 0) } == WAIT_OBJECT_0 {
                            break;
                        }
                        let mut size: Dword = 0;
                        let pkt = unsafe { (api.receive_packet)(session, &mut size) };
                        if pkt.is_null() {
                            let e = unsafe { GetLastError() };
                            match classify_receive_error(e) {
                                // 取完了，回去等事件
                                ReceiveErrorKind::Empty => break,
                                // 会话终止：这是读线程正常的结束条件之一
                                ReceiveErrorKind::SessionEnded => {
                                    tracing::info!(error = e, "Wintun 会话已结束，读线程退出");
                                    return;
                                }
                                // 损坏包/未知错误：先重试几次，不能因为单个
                                // 坏包就让整个读线程无声退出（退出后
                                // poll_read 只会一直返回 BrokenPipe）。
                                ReceiveErrorKind::Recoverable => {
                                    receive_errors = receive_errors.saturating_add(1);
                                    let corrupt_ring = e == ERROR_INVALID_DATA;
                                    if receive_errors > RX_ERROR_RETRIES {
                                        tracing::warn!(
                                            error = e,
                                            corrupt_ring,
                                            attempts = receive_errors,
                                            "WintunReceivePacket 持续失败，读线程退出"
                                        );
                                        return;
                                    }
                                    tracing::warn!(
                                        error = e,
                                        corrupt_ring,
                                        attempt = receive_errors,
                                        max_attempts = RX_ERROR_RETRIES,
                                        "WintunReceivePacket 返回错误，稍后重试"
                                    );
                                    std::thread::sleep(OVERFLOW_RETRY_DELAY);
                                    continue;
                                }
                            }
                        }
                        receive_errors = 0;
                        let len = size as usize;
                        if len == 0 {
                            unsafe { (api.release_receive_packet)(session, pkt) };
                            continue;
                        }
                        if !budget.try_reserve(len) {
                            let dropped = budget.record_drop(len);
                            unsafe { (api.release_receive_packet)(session, pkt) };
                            // 限频告警：第 1 个、2 的幂（≤4096）以及每 4096 个。
                            if dropped == 1
                                || (dropped.is_power_of_two() && dropped <= 4096)
                                || dropped.is_multiple_of(4096)
                            {
                                tracing::warn!(
                                    dropped_packets = dropped,
                                    dropped_bytes = budget.dropped_bytes(),
                                    queued_bytes = budget.queued(),
                                    limit_bytes = budget.limit(),
                                    "Wintun 接收队列达到字节预算，丢弃新包（不阻塞读线程）"
                                );
                            }
                            continue;
                        }
                        let data = unsafe { std::slice::from_raw_parts(pkt, len).to_vec() };
                        unsafe { (api.release_receive_packet)(session, pkt) };
                        if tx.send(data).is_err() {
                            // 接收端已 Drop：归还预算并退出。
                            budget.release(len);
                            return;
                        }
                    }
                }
            };
            spawn_reader(thread_name, Box::new(read_loop))
                .map_err(|e| anyhow::anyhow!("启动 Wintun 读线程失败：{e}"))?
        };
        tun.reader = Some(reader);

        Ok(tun)
    }

    /// 给适配器配 IPv4 / IPv6 地址并启用。
    ///
    /// `addr_spec` 形如 `100.64.0.2/24` 或 `fd00::2/64`。地址族由 IP 本身
    /// 决定：`New-NetIPAddress` 显式带 `-AddressFamily IPv4|IPv6`；前缀上限
    /// 分别是 32 / 128。
    ///
    /// # 为什么不能用 `netsh interface ipv4 set address`
    ///
    /// **实测**（本机真跑）：`netsh` 对 Wintun 适配器**返回成功但地址配不上** ——
    /// `netsh interface ipv4 show addresses` 里只有 `DHCP enabled: No`，
    /// 没有 IP。原因是 Wintun 建的是 **L3 隧道适配器**，`netsh` 那条老路径
    /// 走的是 `SetIfEntry` 系列，对这类适配器不生效。
    ///
    /// 官方（Wintun 文档 / WireGuard for Windows）的做法是用 **IP Helper API**
    /// 的 `CreateUnicastIpAddressEntry`。`New-NetIPAddress` 这个 cmdlet 正是
    /// 它的封装，所以这里用 PowerShell 调它 —— 比手写
    /// `MIB_UNICASTIPADDRESS_ROW`（几十个字段、布局敏感）出错的概率低得多，
    /// 而且失败时它的报错文本对运维更友好。
    ///
    /// **只配这一个地址、不动默认路由** —— 一个默默把全部流量劫走的工具
    /// 是灾难，走不走虚拟网络得让用户自己决定（与 Linux 版同一条原则）。
    pub fn set_address(&self, addr_spec: &str) -> anyhow::Result<()> {
        let (ip, prefix_num) = super::parse_ip_spec(addr_spec)
            .map_err(|e| anyhow::anyhow!("地址 [{addr_spec}] 非法：{e}"))?;
        let is_v6 = ip.is_ipv6();
        let family = if is_v6 { "IPv6" } else { "IPv4" };
        let ip_text = ip.to_string();

        // ① 用 IP Helper API（经 New-NetIPAddress）配地址
        let ps = format!(
            "$ErrorActionPreference='Stop'; \
             New-NetIPAddress -InterfaceAlias '{}' -IPAddress '{}' -PrefixLength {} \
             -AddressFamily {} \
             -ErrorAction Stop | Out-Null",
            self.name.replace('\'', "''"),
            ip_text.replace('\'', "''"),
            prefix_num,
            family
        );
        let out = std::process::Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &ps])
            .output()
            .map_err(|e| anyhow::anyhow!("调用 PowerShell 配地址失败：{e}"))?;

        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            let stdout = String::from_utf8_lossy(&out.stdout);
            let detail = format!("{err}{stdout}");
            let detail = detail.trim();

            // 已经配过同一个地址：不是错误（幂等），往下走
            let already = detail.contains("already exists") || detail.contains("已存在");
            if !already {
                // ② 退回 netsh 试一次（部分 Windows 版本上它对 Wintun 也能工作）
                let netsh = if is_v6 {
                    // IPv6 语法：`netsh interface ipv6 set address <接口> <ip>/<prefix>`
                    std::process::Command::new("netsh")
                        .args([
                            "interface",
                            "ipv6",
                            "set",
                            "address",
                            self.name.as_str(),
                            &format!("{ip}/{prefix_num}"),
                        ])
                        .output()
                } else {
                    let mask = prefix_to_mask(&prefix_num.to_string())
                        .ok_or_else(|| anyhow::anyhow!("地址 [{addr_spec}] 的前缀长度不合法"))?;
                    std::process::Command::new("netsh")
                        .args([
                            "interface",
                            "ipv4",
                            "set",
                            "address",
                            &format!("name={}", self.name),
                            "static",
                            &ip_text,
                            &mask,
                        ])
                        .output()
                };
                if let Ok(o) = netsh {
                    if o.status.success() {
                        tracing::debug!("New-NetIPAddress 失败但 netsh 成功，已配地址 {addr_spec}");
                        return self.apply_mtu();
                    }
                }
                return Err(anyhow::anyhow!(
                    "给 [{}] 配地址 {addr_spec} 失败：{detail}",
                    self.name
                ));
            }
            tracing::debug!("地址 {addr_spec} 已存在于 [{}]，跳过", self.name);
        }

        self.apply_mtu()
    }

    /// 地址变化时**先删旧、再加新**。
    ///
    /// `New-NetIPAddress` 不会自动移除旧地址；不删的话，旧地址的直连路由
    /// 会继续把旧网段送进 Wintun，重连后表现为一部分流量黑洞。
    /// 先删再加会有一个很短的"无地址"窗口，但只发生在地址真的变化时，
    /// 比留下错误路由安全。
    pub fn replace_address(&self, old_spec: &str, new_spec: &str) -> anyhow::Result<()> {
        let old_spec = old_spec.trim();
        if old_spec.is_empty() || old_spec == new_spec.trim() {
            return self.set_address(new_spec);
        }
        let old_ip = old_spec
            .split('/')
            .next()
            .unwrap_or("")
            .trim()
            .replace('\'', "''");
        if old_ip.is_empty() {
            return self.set_address(new_spec);
        }

        let ps = format!(
            "$ErrorActionPreference='Stop'; \
             Get-NetIPAddress -InterfaceAlias '{}' -IPAddress '{}' -ErrorAction SilentlyContinue | \
             Remove-NetIPAddress -Confirm:$false -ErrorAction Stop | Out-Null; \
             if (Get-NetIPAddress -InterfaceAlias '{}' -IPAddress '{}' -ErrorAction SilentlyContinue) {{ \
                 throw '旧地址仍然存在' \
             }}",
            self.name.replace('\'', "''"),
            old_ip,
            self.name.replace('\'', "''"),
            old_ip
        );
        let out = std::process::Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &ps])
            .output()
            .map_err(|e| anyhow::anyhow!("调用 PowerShell 删除旧地址失败：{e}"))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            let stdout = String::from_utf8_lossy(&out.stdout);
            return Err(anyhow::anyhow!(
                "删除 [{}] 的旧地址 {old_spec} 失败（旧路由残留会导致重连后流量黑洞）：{}{}",
                self.name,
                err.trim(),
                stdout.trim()
            ));
        }

        self.set_address(new_spec)
    }

    /// 设 MTU。失败只告警 —— 地址已经有了，连通性不受影响。
    fn apply_mtu(&self) -> anyhow::Result<()> {
        if self.mtu == 0 {
            return Ok(());
        }
        let ps = format!(
            "$ErrorActionPreference='Stop'; \
             Set-NetIPInterface -InterfaceAlias '{}' -NlMtuBytes {} -ErrorAction Stop | Out-Null",
            self.name.replace('\'', "''"),
            self.mtu
        );
        match std::process::Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &ps])
            .output()
        {
            Ok(o) if o.status.success() => {}
            Ok(o) => tracing::warn!(
                "给 [{}] 设 MTU={} 失败（不影响连通性）：{}",
                self.name,
                self.mtu,
                String::from_utf8_lossy(&o.stderr).trim()
            ),
            Err(e) => tracing::warn!("设置 MTU 时调用 PowerShell 失败：{e}"),
        }
        Ok(())
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn mtu(&self) -> u32 {
        self.mtu
    }

    /// 因 RX 队列达到字节预算而丢弃的包数（诊断/性能测试用）。
    pub fn rx_dropped_packets(&self) -> u64 {
        self.rx_budget.dropped_packets()
    }

    /// 因 RX 队列达到字节预算而丢弃的字节数。
    pub fn rx_dropped_bytes(&self) -> u64 {
        self.rx_budget.dropped_bytes()
    }

    /// 当前已入队但尚未被 `poll_read` 取走的字节数。
    pub fn rx_queued_bytes(&self) -> usize {
        self.rx_budget.queued()
    }

    /// RX 队列的字节预算上限。
    pub fn rx_queue_limit_bytes(&self) -> usize {
        self.rx_budget.limit()
    }

    /// 后台读线程是否已经退出。
    ///
    /// 退出后 `rx` 通道关闭，`poll_read` 会一直返回 BrokenPipe；上层重连时
    /// 应丢弃这个 `Tun` 并重建适配器/会话，而不是复用已经失效的读路径。
    pub fn reader_exited(&self) -> bool {
        self.reader.as_ref().is_none_or(|h| h.is_finished())
    }
}

impl Drop for Tun {
    fn drop(&mut self) {
        // `create_inner` 在读线程启动失败时也会 drop 尚未返回的 `Tun`
        // （此时 `reader` 为 None），所以这里的清理必须对无读线程场景成立。
        // 先叫停读线程，再结束会话 —— 顺序反了会让读线程在已释放的
        // session 上调用 WintunReceivePacket。
        unsafe {
            SetEvent(self.stop_event);
        }
        // 必须确认读线程已经退出，再释放 session 和事件句柄。固定 sleep
        // 在调度延迟超过 20ms 时会让读线程访问已关闭的 handles/session。
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }

        unsafe {
            (self.api.end_session)(self.session);
            (self.api.close_adapter)(self.adapter);
            CloseHandle(self.stop_event);
        }
    }
}

impl AsyncRead for Tun {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let pkt = match this.rx.poll_recv(cx) {
            Poll::Ready(Some(p)) => p,
            Poll::Ready(None) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "Wintun 读线程已退出",
                )))
            }
            Poll::Pending => return Poll::Pending,
        };
        // 包已经离开队列，立即归还字节预算，读线程才能继续入队。
        this.rx_budget.release(pkt.len());

        let n = pkt.len().min(buf.remaining());
        if n < pkt.len() {
            // 目标缓冲装不下整个 IP 包 —— 截断会导致对端收到损坏的包，
            // 不如明确报错（调用方给的缓冲应当 >= MAX_IP_PACKET）。
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "读缓冲太小：包 {} 字节，缓冲还剩 {}",
                    pkt.len(),
                    buf.remaining()
                ),
            )));
        }
        buf.put_slice(&pkt[..n]);
        Poll::Ready(Ok(()))
    }
}

/// 校验准备交给 Wintun 的一个 IP 包长度。
///
/// 空包由 `poll_write` 按 `AsyncWrite` 约定直接返回 `Ok(0)`，不会走到这里。
/// 超过 [`WINTUN_MAX_IP_PACKET_SIZE`] 时必须在 `WintunAllocateSendPacket`
/// 之前拒绝：Wintun 0.14.x 的 DLL 会照常接受 65536 的分配，但驱动
/// `TunProcessReceiveData` 见到 `PacketSize > 0xFFFF` 会直接 `break` 退出
/// 整个接收循环（并把 `Ring->Head` 写成 `MAXULONG`），之后所有发送都返回
/// `ERROR_HANDLE_EOF`(38)，直到重建 session。返回 `InvalidData` 让上层可以
/// 按"坏包"丢弃并继续，而不是当成断线。
fn validate_send_len(len: usize) -> io::Result<()> {
    if len > WINTUN_MAX_IP_PACKET_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("IP 包 {len} 字节，超过 Wintun 单包上限 {WINTUN_MAX_IP_PACKET_SIZE}（0xFFFF）"),
        ));
    }
    Ok(())
}

impl AsyncWrite for Tun {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if let Err(e) = validate_send_len(buf.len()) {
            // 必须在 WintunAllocateSendPacket 之前挡住：Wintun 0.14.x 接受
            // 65536 的分配，但驱动会因此退出接收线程（见常量说明）。
            tracing::warn!(
                len = buf.len(),
                limit = WINTUN_MAX_IP_PACKET_SIZE,
                "IP 包超过 Wintun 单包上限，拒绝发送：{e}"
            );
            return Poll::Ready(Err(e));
        }

        let this = self.get_mut();
        let pkt = unsafe { (this.api.allocate_send_packet)(this.session, buf.len() as Dword) };
        if pkt.is_null() {
            let e = unsafe { GetLastError() };
            // 发送环形缓冲暂时满了：按 WouldBlock 处理，让 async 侧稍后再试
            if e == ERROR_BUFFER_OVERFLOW {
                // 不能立即 self-wake：环形缓冲满时会在同一 worker 上空转。
                // 在 Tokio runtime 里复用 `Sleep`（不再每次 spawn 一个任务）；
                // 没有 runtime 时退回立即唤醒（与旧实现一致）。
                if tokio::runtime::Handle::try_current().is_ok() {
                    this.retry.arm(cx);
                } else {
                    cx.waker().wake_by_ref();
                }
                return Poll::Pending;
            }
            return Poll::Ready(Err(io::Error::from_raw_os_error(e as i32)));
        }
        // SAFETY：Wintun 保证 AllocateSendPacket 返回的缓冲至少有 buf.len() 字节可写
        unsafe {
            std::ptr::copy_nonoverlapping(buf.as_ptr(), pkt, buf.len());
            (this.api.send_packet)(this.session, pkt);
        }
        this.retry.disarm();
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // WintunSendPacket 是"交给驱动就算发出去了"，没有用户态缓冲要刷
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// `/24` → `255.255.255.0`。返回 `None` 表示前缀非法。
fn prefix_to_mask(prefix: &str) -> Option<String> {
    let n: u32 = prefix.trim().parse().ok()?;
    if n > 32 {
        return None;
    }
    // 前缀 0 是合法的（0.0.0.0），要用 u64 移位避免 u32 左移 32 位溢出
    let mask: u32 = if n == 0 { 0 } else { u32::MAX << (32 - n) };
    Some(format!(
        "{}.{}.{}.{}",
        (mask >> 24) & 0xFF,
        (mask >> 16) & 0xFF,
        (mask >> 8) & 0xFF,
        mask & 0xFF
    ))
}

#[link(name = "kernel32")]
extern "system" {
    fn WaitForMultipleObjectsEx(
        count: Dword,
        handles: *const Handle,
        wait_all: Bool,
        ms: Dword,
        alertable: Bool,
    ) -> Dword;
    fn WaitForSingleObject(handle: Handle, ms: Dword) -> Dword;
}

/// 打开一个 Wintun 设备。签名与 Linux 版一致，便于上层平台无关。
pub fn open_tun(
    name: &str,
    mtu: u32,
    addr: Option<&str>,
    _peer: Option<&str>,
) -> anyhow::Result<Tun> {
    let tun = Tun::create(name, mtu)?;
    if let Some(a) = addr {
        // 失败就把设备还回去 —— 留一个没地址的网卡只会误导人
        if let Err(e) = tun.set_address(a) {
            drop(tun);
            return Err(e);
        }
    }
    Ok(tun)
}

#[cfg(test)]
mod tests {
    use super::*;

    const EVENT_SYNCHRONIZE: Dword = 0x0010_0000;

    #[link(name = "kernel32")]
    extern "system" {
        fn OpenEventW(access: Dword, inherit: Bool, name: Lpcwstr) -> Handle;
    }

    /// 具名事件对象是否仍然存在（等价于仍有存活句柄）。
    ///
    /// 用内核对象名而不是句柄数值判断：`CloseHandle` 后句柄槽可能立刻被
    /// 其他并行测试复用，查数值会偶发假阳性。
    fn named_event_exists(name: &str) -> bool {
        let w = wide(name);
        let handle = unsafe { OpenEventW(EVENT_SYNCHRONIZE, 0, w.as_ptr()) };
        if handle.is_null() {
            false
        } else {
            unsafe { CloseHandle(handle) };
            true
        }
    }

    #[test]
    fn 前缀转掩码正确() {
        assert_eq!(prefix_to_mask("24").as_deref(), Some("255.255.255.0"));
        assert_eq!(prefix_to_mask("16").as_deref(), Some("255.255.0.0"));
        assert_eq!(prefix_to_mask("8").as_deref(), Some("255.0.0.0"));
        assert_eq!(prefix_to_mask("32").as_deref(), Some("255.255.255.255"));
        // 前缀 0 必须是 0.0.0.0 —— 用 u32 左移 32 位会 panic，这里专门锁住
        assert_eq!(prefix_to_mask("0").as_deref(), Some("0.0.0.0"));
        // 非法
        assert!(prefix_to_mask("33").is_none());
        assert!(prefix_to_mask("abc").is_none());
    }

    #[test]
    fn 地址规格_按地址族区分前缀上限() {
        // 官方 IPv6 示例：fd00::2/64 必须被接受；缺省 IPv6 前缀 /64。
        let (ip, prefix) = crate::vnet::parse_ip_spec("fd00::2/64").unwrap();
        assert!(ip.is_ipv6());
        assert_eq!(prefix, 64);
        assert_eq!(crate::vnet::parse_ip_spec("fd00::2").unwrap().1, 64);
        assert_eq!(crate::vnet::parse_ip_spec("100.64.0.2/24").unwrap().1, 24);
        assert_eq!(crate::vnet::parse_ip_spec("fd00::2/128").unwrap().1, 128);
        assert_eq!(crate::vnet::parse_ip_spec("100.64.0.2/32").unwrap().1, 32);
        // 越界：IPv6 不能按 32 位上限，IPv4 不能超过 32。
        assert!(crate::vnet::parse_ip_spec("fd00::2/129").is_err());
        assert!(crate::vnet::parse_ip_spec("100.64.0.2/33").is_err());
        assert!(crate::vnet::parse_ip_spec("fd00::2/xx").is_err());
    }

    #[test]
    fn wintun_名字校验先于_dll_加载() {
        // 旧实现把 `frpx%d` 字面量传给 Wintun：多个实例都叫这个名字。
        // 现在它必须在加载 DLL / 调 CreateAdapter 之前就被拒绝。
        let err = match Tun::create("frpx%d", 1400) {
            Ok(_) => panic!("Windows 上字面量 %d 模板不是合法 Wintun 名"),
            Err(e) => e.to_string(),
        };
        assert!(err.contains("Wintun 适配器名"), "{err}");
        assert!(crate::vnet::validate_wintun_adapter_name("frpx-1234-0-abc").is_ok());
        assert!(crate::vnet::validate_wintun_adapter_name("frpx%d").is_err());
        assert!(crate::vnet::validate_wintun_adapter_name(&"a".repeat(128)).is_err());
    }

    /// Wintun C ABI 的布局/错误码必须与官方 `wintun.h` 一致：这些值没有
    /// 类型系统保护，传错一个就会变成难查的读写错误或死循环。
    #[test]
    fn wintun_abi_布局与错误码固定() {
        assert_eq!(std::mem::size_of::<Guid>(), 16);
        assert_eq!(std::mem::align_of::<Guid>(), 1);
        assert_eq!(std::mem::size_of::<Dword>(), 4);
        assert_eq!(
            std::mem::size_of::<Handle>(),
            std::mem::size_of::<*mut c_void>()
        );
        assert_eq!(ERROR_NO_MORE_ITEMS, 259);
        assert_eq!(ERROR_BUFFER_OVERFLOW, 111);
        assert_eq!(INFINITE, 0xFFFF_FFFF);
        assert_eq!(WAIT_OBJECT_0, 0);
        assert_eq!(SESSION_RING_BYTES, 4 * 1024 * 1024);
        assert_eq!(RX_QUEUE_BYTES, SESSION_RING_BYTES as usize);

        // `from_module` 用 GetProcAddress 按这些精确名字取符号；写错大小写
        // 会在真机上变成"缺少导出"。这里锁住清单本身。
        let required_exports = [
            "WintunCreateAdapter",
            "WintunCloseAdapter",
            "WintunStartSession",
            "WintunEndSession",
            "WintunGetReadWaitEvent",
            "WintunReceivePacket",
            "WintunReleaseReceivePacket",
            "WintunAllocateSendPacket",
            "WintunSendPacket",
        ];
        assert_eq!(required_exports.len(), 9);

        // 设备名要转成以 NUL 结尾的 UTF-16（含 ASCII 与中文）。
        assert_eq!(wide("FrpX"), vec![0x46, 0x72, 0x70, 0x58, 0]);
        let w = wide("虚拟网卡");
        assert_eq!(w.last(), Some(&0));
        assert_eq!(&w[..4], &[0x865A, 0x62DF, 0x7F51, 0x5361]);
    }

    /// 发送上限必须是 Wintun 的 `WINTUN_MAX_IP_PACKET_SIZE` = 0xFFFF，而不是
    /// 共享读缓冲常量 `MAX_IP_PACKET` = 65536：差 1 字节就会让 0.14.x 驱动
    /// 退出接收线程，之后所有发送 `ERROR_HANDLE_EOF`(38)。
    #[test]
    fn wintun_单包上限固定为_0xffff() {
        assert_eq!(WINTUN_MAX_IP_PACKET_SIZE, 0xFFFF);
        assert_eq!(WINTUN_MAX_IP_PACKET_SIZE, 65535);
        assert_eq!(ERROR_INVALID_DATA, 13);
        assert_eq!(ERROR_HANDLE_EOF, 38);
        const {
            assert!(
                MAX_IP_PACKET >= WINTUN_MAX_IP_PACKET_SIZE,
                "读缓冲必须装得下 Wintun 允许的最大包"
            );
        }

        // 65535 是合法上限；65536 起必须拒绝。
        validate_send_len(65535).expect("65535 是 Wintun 允许的最大包");
        for bad in [65536usize, 65537, 70_000, usize::MAX] {
            let e = validate_send_len(bad).expect_err("超过 0xFFFF 必须拒绝");
            assert_eq!(e.kind(), io::ErrorKind::InvalidData, "bad={bad}");
            let msg = e.to_string();
            assert!(
                msg.contains("65535") && msg.contains("0xFFFF"),
                "错误信息要同时给出十进制和十六进制上限：{msg}"
            );
        }
        // 小包与空包都放行（空包由 poll_write 单独按 Ok(0) 处理）。
        for ok in [0usize, 1, 20, 1400, 65_534] {
            validate_send_len(ok).unwrap_or_else(|e| panic!("{ok} 应通过：{e}"));
        }
    }

    /// 读线程错误分类：只有环空/会话终止是正常错误；其余必须进入
    /// "告警 + 有限重试"分支，不能像旧实现那样一律静默退出。
    #[test]
    fn 读线程错误码分类() {
        assert_eq!(
            classify_receive_error(ERROR_NO_MORE_ITEMS),
            ReceiveErrorKind::Empty
        );
        assert_eq!(
            classify_receive_error(ERROR_HANDLE_EOF),
            ReceiveErrorKind::SessionEnded
        );
        for code in [ERROR_INVALID_DATA, 0, 5, 87, ERROR_BUFFER_OVERFLOW] {
            assert_eq!(
                classify_receive_error(code),
                ReceiveErrorKind::Recoverable,
                "code={code} 应走有限重试而非静默退出"
            );
        }
    }

    /// 直接锁住 `poll_write` 的边界：65536 在任何 Wintun FFI（尤其是
    /// `WintunAllocateSendPacket`）之前被拒；65535 会恰好分配并发送一次。
    /// 用假函数表构造 `Tun`（所有 FFI 都是本地桩函数），不需要真设备。
    #[test]
    fn poll_write_65536_不调用_wintun_而_65535_可以发送() {
        use std::sync::atomic::AtomicUsize;
        use std::sync::Mutex;

        static ALLOC_CALLS: AtomicUsize = AtomicUsize::new(0);
        static SEND_CALLS: AtomicUsize = AtomicUsize::new(0);
        static ALLOC_SIZES: Mutex<Vec<usize>> = Mutex::new(Vec::new());
        static mut SEND_BUF: [u8; WINTUN_MAX_IP_PACKET_SIZE] = [0; WINTUN_MAX_IP_PACKET_SIZE];

        unsafe extern "system" fn create_adapter(
            _: Lpcwstr,
            _: Lpcwstr,
            _: *const Guid,
        ) -> *mut c_void {
            std::ptr::null_mut()
        }
        unsafe extern "system" fn close_adapter(_: *mut c_void) {}
        unsafe extern "system" fn start_session(_: *mut c_void, _: Dword) -> *mut c_void {
            std::ptr::null_mut()
        }
        unsafe extern "system" fn end_session(_: *mut c_void) {}
        unsafe extern "system" fn get_read_wait_event(_: *mut c_void) -> Handle {
            std::ptr::null_mut()
        }
        unsafe extern "system" fn receive_packet(_: *mut c_void, _: *mut Dword) -> *mut u8 {
            std::ptr::null_mut()
        }
        unsafe extern "system" fn release_receive_packet(_: *mut c_void, _: *const u8) {}
        unsafe extern "system" fn allocate_send_packet(_: *mut c_void, size: Dword) -> *mut u8 {
            ALLOC_CALLS.fetch_add(1, Ordering::SeqCst);
            ALLOC_SIZES.lock().unwrap().push(size as usize);
            std::ptr::addr_of_mut!(SEND_BUF).cast::<u8>()
        }
        unsafe extern "system" fn send_packet(_: *mut c_void, _: *const u8) {
            SEND_CALLS.fetch_add(1, Ordering::SeqCst);
        }

        let api = Arc::new(WintunApi {
            module: std::ptr::null_mut(),
            create_adapter,
            close_adapter,
            start_session,
            end_session,
            get_read_wait_event,
            receive_packet,
            release_receive_packet,
            allocate_send_packet,
            send_packet,
        });
        let (_tx, rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let mut tun = Tun {
            api,
            adapter: std::ptr::null_mut(),
            session: std::ptr::null_mut(),
            stop_event: std::ptr::null_mut(),
            name: "FrpX-TEST-FAKE".to_string(),
            mtu: 1400,
            rx,
            rx_budget: Arc::new(RxBudget::new(RX_QUEUE_BYTES)),
            retry: OverflowRetry::default(),
            _timer_resolution: None,
            reader: None,
        };
        let mut cx = Context::from_waker(std::task::Waker::noop());

        // 65536：旧实现会把它交给 WintunAllocateSendPacket；0.14.x 驱动会
        // 因此退出接收线程。现在必须在任何 FFI 调用之前返回 InvalidData。
        let too_big = vec![0x45u8; 65536];
        match Pin::new(&mut tun).poll_write(&mut cx, &too_big) {
            Poll::Ready(Err(e)) => {
                assert_eq!(e.kind(), io::ErrorKind::InvalidData);
                let msg = e.to_string();
                assert!(msg.contains("65535") && msg.contains("0xFFFF"), "{msg}");
            }
            Poll::Ready(Ok(n)) => panic!("65536 应被拒，却接受了 {n} 字节"),
            Poll::Pending => panic!("超过上限的包应立即报错，不该等发送环空间"),
        }
        assert_eq!(
            ALLOC_CALLS.load(Ordering::SeqCst),
            0,
            "超限包不能调用 WintunAllocateSendPacket"
        );
        assert_eq!(
            SEND_CALLS.load(Ordering::SeqCst),
            0,
            "超限包不能调用 WintunSendPacket"
        );
        assert!(ALLOC_SIZES.lock().unwrap().is_empty());

        // 65535：边界值必须被接受，且只分配/发送一次、长度不截断。
        let max = vec![0x45u8; 65535];
        match Pin::new(&mut tun).poll_write(&mut cx, &max) {
            Poll::Ready(Ok(n)) => assert_eq!(n, 65535),
            Poll::Ready(Err(e)) => panic!("65535 应被接受：{e}"),
            Poll::Pending => panic!("65535 不应 Pending"),
        }
        assert_eq!(ALLOC_CALLS.load(Ordering::SeqCst), 1);
        assert_eq!(SEND_CALLS.load(Ordering::SeqCst), 1);
        assert_eq!(*ALLOC_SIZES.lock().unwrap(), vec![65535]);

        // reader 为 None（等价于读线程已结束）时 reader_exited 应为 true。
        assert!(tun.reader_exited());
    }

    /// 回归（Round 22 sanitizer #1）：读线程 `spawn` 返回 Err 时不能直接
    /// 返回 —— 必须像正常 `Drop` 一样结束 Wintun session、关闭 adapter、关闭
    /// stop event；否则随后 `WintunApi::drop` 会卸载 wintun.dll，留下仍存活的
    /// session/adapter/事件句柄。用假函数表和注入的 spawn 失败覆盖此路径。
    #[test]
    fn 读线程启动失败时回收会话适配器和停止事件() {
        use std::sync::atomic::AtomicUsize;
        use std::sync::Mutex;

        static END_SESSION_CALLS: AtomicUsize = AtomicUsize::new(0);
        static CLOSE_ADAPTER_CALLS: AtomicUsize = AtomicUsize::new(0);
        static END_SESSION_ARGS: Mutex<Vec<usize>> = Mutex::new(Vec::new());
        static CLOSE_ADAPTER_ARGS: Mutex<Vec<usize>> = Mutex::new(Vec::new());

        const ADAPTER: *mut c_void = 0x1000 as *mut c_void;
        const SESSION: *mut c_void = 0x2000 as *mut c_void;
        const READ_EVENT: Handle = 0x3000 as Handle;

        unsafe extern "system" fn create_adapter(
            _: Lpcwstr,
            _: Lpcwstr,
            _: *const Guid,
        ) -> *mut c_void {
            ADAPTER
        }
        unsafe extern "system" fn close_adapter(adapter: *mut c_void) {
            CLOSE_ADAPTER_CALLS.fetch_add(1, Ordering::SeqCst);
            CLOSE_ADAPTER_ARGS.lock().unwrap().push(adapter as usize);
        }
        unsafe extern "system" fn start_session(_: *mut c_void, _: Dword) -> *mut c_void {
            SESSION
        }
        unsafe extern "system" fn end_session(session: *mut c_void) {
            END_SESSION_CALLS.fetch_add(1, Ordering::SeqCst);
            END_SESSION_ARGS.lock().unwrap().push(session as usize);
        }
        unsafe extern "system" fn get_read_wait_event(_: *mut c_void) -> Handle {
            READ_EVENT
        }
        unsafe extern "system" fn receive_packet(_: *mut c_void, _: *mut Dword) -> *mut u8 {
            std::ptr::null_mut()
        }
        unsafe extern "system" fn release_receive_packet(_: *mut c_void, _: *const u8) {}
        unsafe extern "system" fn allocate_send_packet(_: *mut c_void, _: Dword) -> *mut u8 {
            std::ptr::null_mut()
        }
        unsafe extern "system" fn send_packet(_: *mut c_void, _: *const u8) {}

        let api = Arc::new(WintunApi {
            module: std::ptr::null_mut(),
            create_adapter,
            close_adapter,
            start_session,
            end_session,
            get_read_wait_event,
            receive_packet,
            release_receive_packet,
            allocate_send_packet,
            send_packet,
        });

        // 用唯一命名的真实事件做 stop_event；事后按对象名判断它是否被关闭。
        let stop_name = format!(
            "Local\\FrpX-R22-WINTUN-{}-spawn-fail-stop",
            std::process::id()
        );
        let res = Tun::create_inner(
            "FrpX-TEST-SPAWN-FAIL",
            1400,
            api,
            |thread_name, _read_loop| {
                assert!(thread_name.starts_with("wintun-read-"), "{thread_name}");
                Err(io::Error::other("注入的读线程创建失败"))
            },
            || {
                let w = wide(&stop_name);
                let event = unsafe { CreateEventW(std::ptr::null_mut(), 1, 0, w.as_ptr()) };
                if event.is_null() {
                    Err(last_error())
                } else {
                    Ok(event)
                }
            },
        );

        let err = match res {
            Ok(_) => panic!("spawn 失败必须返回 Err"),
            Err(e) => e,
        };
        let msg = err.to_string();
        assert!(msg.contains("启动 Wintun 读线程失败"), "{msg}");
        assert!(msg.contains("注入的读线程创建失败"), "{msg}");
        assert_eq!(
            END_SESSION_CALLS.load(Ordering::SeqCst),
            1,
            "spawn 失败必须调用 WintunEndSession"
        );
        assert_eq!(
            CLOSE_ADAPTER_CALLS.load(Ordering::SeqCst),
            1,
            "spawn 失败必须调用 WintunCloseAdapter"
        );
        assert_eq!(
            END_SESSION_ARGS.lock().unwrap().as_slice(),
            &[SESSION as usize]
        );
        assert_eq!(
            CLOSE_ADAPTER_ARGS.lock().unwrap().as_slice(),
            &[ADAPTER as usize]
        );
        assert!(
            !named_event_exists(&stop_name),
            "spawn 失败必须 CloseHandle(stop_event)，不能泄漏事件句柄"
        );
    }

    /// spawn 成功路径：构造期间不能提前清理；`Tun::drop` 先停止并 join 读
    /// 线程，再各清理一次 session / adapter / stop event。
    #[test]
    fn 读线程启动成功后由_drop_回收一次() {
        use std::sync::atomic::AtomicUsize;
        use std::sync::Mutex;

        static END_SESSION_CALLS: AtomicUsize = AtomicUsize::new(0);
        static CLOSE_ADAPTER_CALLS: AtomicUsize = AtomicUsize::new(0);
        static END_SESSION_ARGS: Mutex<Vec<usize>> = Mutex::new(Vec::new());
        static CLOSE_ADAPTER_ARGS: Mutex<Vec<usize>> = Mutex::new(Vec::new());
        static READ_EVENT_HANDLE: AtomicUsize = AtomicUsize::new(0);

        const ADAPTER: *mut c_void = 0x1000 as *mut c_void;
        const SESSION: *mut c_void = 0x2000 as *mut c_void;

        unsafe extern "system" fn create_adapter(
            _: Lpcwstr,
            _: Lpcwstr,
            _: *const Guid,
        ) -> *mut c_void {
            ADAPTER
        }
        unsafe extern "system" fn close_adapter(adapter: *mut c_void) {
            CLOSE_ADAPTER_CALLS.fetch_add(1, Ordering::SeqCst);
            CLOSE_ADAPTER_ARGS.lock().unwrap().push(adapter as usize);
        }
        unsafe extern "system" fn start_session(_: *mut c_void, _: Dword) -> *mut c_void {
            SESSION
        }
        unsafe extern "system" fn end_session(session: *mut c_void) {
            END_SESSION_CALLS.fetch_add(1, Ordering::SeqCst);
            END_SESSION_ARGS.lock().unwrap().push(session as usize);
        }
        unsafe extern "system" fn get_read_wait_event(_: *mut c_void) -> Handle {
            READ_EVENT_HANDLE.load(Ordering::SeqCst) as Handle
        }
        unsafe extern "system" fn receive_packet(_: *mut c_void, _: *mut Dword) -> *mut u8 {
            std::ptr::null_mut()
        }
        unsafe extern "system" fn release_receive_packet(_: *mut c_void, _: *const u8) {}
        unsafe extern "system" fn allocate_send_packet(_: *mut c_void, _: Dword) -> *mut u8 {
            std::ptr::null_mut()
        }
        unsafe extern "system" fn send_packet(_: *mut c_void, _: *const u8) {}

        let pid = std::process::id();
        let stop_name = format!("Local\\FrpX-R22-WINTUN-{pid}-spawn-ok-stop");
        let read_name = format!("Local\\FrpX-R22-WINTUN-{pid}-spawn-ok-read");
        let read_wide = wide(&read_name);
        let read_event = unsafe { CreateEventW(std::ptr::null_mut(), 1, 0, read_wide.as_ptr()) };
        assert!(!read_event.is_null(), "测试读事件创建失败");
        READ_EVENT_HANDLE.store(read_event as usize, Ordering::SeqCst);

        let api = Arc::new(WintunApi {
            module: std::ptr::null_mut(),
            create_adapter,
            close_adapter,
            start_session,
            end_session,
            get_read_wait_event,
            receive_packet,
            release_receive_packet,
            allocate_send_packet,
            send_packet,
        });

        let tun = Tun::create_inner(
            "FrpX-TEST-SPAWN-OK",
            1400,
            api,
            |thread_name, read_loop| {
                std::thread::Builder::new()
                    .name(thread_name)
                    .spawn(read_loop)
            },
            || {
                let w = wide(&stop_name);
                let event = unsafe { CreateEventW(std::ptr::null_mut(), 1, 0, w.as_ptr()) };
                if event.is_null() {
                    Err(last_error())
                } else {
                    Ok(event)
                }
            },
        )
        .expect("读线程应能启动");

        assert!(tun.reader.is_some(), "成功后必须保留读线程句柄供 Drop join");
        assert!(!tun.reader_exited(), "读线程应在等待事件，不应提前退出");
        assert_eq!(
            END_SESSION_CALLS.load(Ordering::SeqCst),
            0,
            "未 drop 前不应结束会话"
        );
        assert_eq!(
            CLOSE_ADAPTER_CALLS.load(Ordering::SeqCst),
            0,
            "未 drop 前不应关闭适配器"
        );

        assert!(named_event_exists(&stop_name), "Drop 前 stop_event 应存在");
        assert!(named_event_exists(&read_name), "Drop 前 read_event 应存在");

        drop(tun);

        assert_eq!(
            END_SESSION_CALLS.load(Ordering::SeqCst),
            1,
            "Drop 必须调用 WintunEndSession 一次"
        );
        assert_eq!(
            CLOSE_ADAPTER_CALLS.load(Ordering::SeqCst),
            1,
            "Drop 必须调用 WintunCloseAdapter 一次"
        );
        assert_eq!(
            END_SESSION_ARGS.lock().unwrap().as_slice(),
            &[SESSION as usize]
        );
        assert_eq!(
            CLOSE_ADAPTER_ARGS.lock().unwrap().as_slice(),
            &[ADAPTER as usize]
        );
        assert!(!named_event_exists(&stop_name), "Drop 必须关闭 stop_event");
        assert!(
            named_event_exists(&read_name),
            "read_event 属于 session，Tun 不应自行关闭"
        );
        unsafe { CloseHandle(read_event) };
    }

    /// MTU 同样不得超过 Wintun 的单包上限；校验发生在加载 wintun.dll 之前，
    /// 所以无 DLL 的环境也能稳定跑到。
    #[test]
    fn 创建时拒绝超过_65535_的_mtu() {
        let err = match Tun::create("FrpX-TEST-MTU", 65536) {
            Ok(_) => panic!("MTU 65536 应被拒绝"),
            Err(e) => e,
        };
        let msg = err.to_string();
        assert!(msg.contains("MTU"), "{msg}");
        assert!(msg.contains("65535") && msg.contains("0xFFFF"), "{msg}");
    }

    /// 字节预算：预留到正好上限可以，再多 1 字节就拒绝；释放后可复用。
    #[test]
    fn rx_字节预算满额后拒绝且可回收() {
        let budget = RxBudget::new(100);
        assert!(budget.try_reserve(60));
        assert!(budget.try_reserve(40));
        assert!(!budget.try_reserve(1), "100 字节预算必须严格封顶");
        assert_eq!(budget.queued(), 100);
        assert_eq!(budget.limit(), 100);

        budget.release(60);
        assert_eq!(budget.queued(), 40);
        assert!(budget.try_reserve(60));
        assert!(!budget.try_reserve(1));

        budget.release(100);
        assert_eq!(budget.queued(), 0);
        assert!(budget.try_reserve(100));
    }

    /// 单个包本身超过预算时必须拒绝，并计入丢包/丢字节统计。
    #[test]
    fn rx_超大单包被拒并计数() {
        let budget = RxBudget::new(100);
        assert!(!budget.try_reserve(101));
        assert_eq!(budget.queued(), 0, "拒绝时不能改动已用预算");
        assert_eq!(budget.record_drop(101), 1);
        assert_eq!(budget.record_drop(7), 2);
        assert_eq!(budget.dropped_packets(), 2);
        assert_eq!(budget.dropped_bytes(), 108);
        assert_eq!(budget.queued(), 0);
    }

    /// 多个线程同时预留时，成功字节总和也不能超过预算（CAS 循环）。
    #[test]
    fn rx_预算并发预留不超限() {
        use std::sync::Barrier;

        let budget = Arc::new(RxBudget::new(1000));
        let barrier = Arc::new(Barrier::new(16));
        let handles: Vec<_> = (0..16)
            .map(|_| {
                let b = budget.clone();
                let bar = barrier.clone();
                std::thread::spawn(move || {
                    bar.wait();
                    b.try_reserve(100)
                })
            })
            .collect();
        let accepted = handles
            .into_iter()
            .map(|h| h.join().expect("预留线程不能 panic"))
            .filter(|ok| *ok)
            .count();
        assert_eq!(accepted, 10, "1000/100 必须恰好接受 10 个线程");
        assert_eq!(budget.queued(), 1000);
        assert!(!budget.try_reserve(1));
    }

    /// 满环重试必须复用同一个 `Sleep`，到点后真正再唤醒一次（不是把
    /// deadline 反复往后推、也不是永久 Pending）。用真实时钟跑约 2ms。
    #[test]
    fn 满环重试定时器可复用并反复唤醒() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("建 tokio runtime");
        rt.block_on(async {
            let mut retry = OverflowRetry::default();
            let start = std::time::Instant::now();
            let mut polls = 0usize;
            tokio::time::timeout(
                Duration::from_secs(2),
                std::future::poll_fn(|cx| {
                    polls += 1;
                    retry.arm(cx);
                    if polls < 4 {
                        Poll::Pending
                    } else {
                        Poll::Ready(())
                    }
                }),
            )
            .await
            .expect("满环重试定时器必须在 2s 内唤醒");
            assert!(polls >= 4, "两次到期+重试至少应 poll 4 次，实际 {polls}");
            assert!(
                start.elapsed() >= Duration::from_millis(1),
                "重试等待不应退化成同步空转：{:?}",
                start.elapsed()
            );
        });
    }

    /// `timeBeginPeriod(1)` 的 RAII 守卫可以重复获取并按相反顺序释放；
    /// 若系统不支持也应优雅返回 None，不能 panic。
    #[test]
    fn 计时器分辨率守卫可获取并释放() {
        let first = TimerResolutionGuard::acquire();
        let second = TimerResolutionGuard::acquire();
        assert!(
            first.is_some(),
            "Windows 上 timeBeginPeriod(1) 应可用（不可用只会让满环重试退回 ~15ms）"
        );
        drop(second);
        drop(first);
    }

    /// 两个测试都会改进程级的 `FRPX_WINTUN_DLL`，cargo test 默认并行跑，
    /// 不串行就会互相把对方的路径覆盖掉。这里只锁测试，不锁生产路径。
    fn dll_env_lock() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: std::sync::OnceLock<std::sync::Mutex<()>> = std::sync::OnceLock::new();
        LOCK.get_or_init(|| std::sync::Mutex::new(()))
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// 没装 wintun.dll 时，错误信息必须**可操作**（含下载地址与放置位置），
    /// 而不是一句加载失败。
    #[test]
    fn 缺少_dll_时报错要可操作() {
        let _l = dll_env_lock();
        // 用一个一定不存在的路径逼出失败分支
        std::env::set_var("FRPX_WINTUN_DLL", r"Z:\definitely\no\such\wintun.dll");
        let e = match WintunApi::load() {
            Ok(_) => {
                std::env::remove_var("FRPX_WINTUN_DLL");
                return; // 这台机器真的装了，跳过
            }
            Err(e) => e.to_string(),
        };
        std::env::remove_var("FRPX_WINTUN_DLL");

        assert!(e.contains("wintun.dll"), "要点名缺什么：{e}");
        assert!(e.contains("wintun.net"), "要给下载地址：{e}");
        assert!(e.contains("FRPX_WINTUN_DLL"), "要给出覆盖方式：{e}");
    }

    /// 非管理员创建虚拟网卡时，必须直接给出“以管理员身份运行”，
    /// 不能只抛一个裸的 `os error 5`。
    ///
    /// 仓库里带着测试用 `wintun.dll` 时真实走到 `WintunCreateAdapter`；
    /// 没有 DLL 或当前恰好是管理员时也接受（分别跳过 / 建完即删），
    /// 这样不会把 CI 环境差异变成失败。
    #[test]
    fn 非管理员创建网卡要给提权提示() {
        let _l = dll_env_lock();
        let dll = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tmp/wintun/wintun/bin/amd64/wintun.dll");
        if !dll.is_file() {
            eprintln!("跳过：没有测试用 wintun.dll（{}）", dll.display());
            return;
        }
        std::env::set_var("FRPX_WINTUN_DLL", &dll);
        let name = format!("FrpX-TEST-DENIED-{}", std::process::id());
        let res = Tun::create(&name, 1400);
        std::env::remove_var("FRPX_WINTUN_DLL");

        match res {
            // 管理员环境：真的建出来了，回收即可。
            Ok(tun) => drop(tun),
            Err(e) => {
                let s = e.to_string();
                assert!(
                    s.contains("管理员") && s.contains("拒绝访问"),
                    "非管理员的错误要能指导用户提权，实际：{s}"
                );
            }
        }
    }

    /// 真机验证：真的创建一块 Wintun 网卡、配地址、再删掉。
    ///
    /// 需要**管理员**权限（创建虚拟网卡），所以标了 `#[ignore]`，
    /// 用 `cargo test -- --ignored 真机` 手动跑。
    ///
    /// 这条是"Windows VirtualNet 能用"的**最低证据**：
    /// 驱动加载、适配器创建、会话启动、IP 配置、资源回收全走一遍。
    /// 它**不**证明数据面转发正确 —— 那需要两个节点对打，另见集成测试。
    #[test]
    #[ignore = "需要管理员权限与 wintun.dll，手动执行"]
    fn 真机_创建网卡_配地址_再回收() {
        let name = "FrpX-TEST-UT";

        // ① 创建
        let tun = match Tun::create(name, 1400) {
            Ok(t) => t,
            Err(e) => panic!("创建 Wintun 适配器失败：{e}"),
        };
        assert_eq!(tun.name(), name);
        assert_eq!(tun.mtu(), 1400);

        // ② 网卡必须真的出现在系统里
        let out = std::process::Command::new("netsh")
            .args(["interface", "show", "interface"])
            .output()
            .expect("跑 netsh");
        let listing = String::from_utf8_lossy(&out.stdout);
        assert!(
            listing.contains(name),
            "系统里找不到刚建的网卡 [{name}]，netsh 输出：\n{listing}"
        );

        // ③ 配地址
        tun.set_address("100.127.99.1/24")
            .unwrap_or_else(|e| panic!("配地址失败：{e}"));

        // ④ 地址必须真的生效。
        //
        //    注意**不能**用 `netsh interface ipv4 show addresses` 查 ——
        // Wintun 是 L3 隧道适配器，`netsh` 那条路径看不到它上面的地址
        //    （实测：返回成功但只显示 "DHCP enabled: No"）。
        //    `Get-NetIPAddress` 走的是 IP Helper API，才能读出来。
        let out = std::process::Command::new("powershell")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                &format!(
                    "(Get-NetIPAddress -InterfaceAlias '{name}' -AddressFamily IPv4 \
                     -ErrorAction Stop).IPAddress"
                ),
            ])
            .output()
            .expect("跑 powershell");
        let addr_out = String::from_utf8_lossy(&out.stdout);
        assert!(
            addr_out.contains("100.127.99.1"),
            "地址没配上（Get-NetIPAddress 输出：{:?}）",
            addr_out.trim()
        );

        // ⑤ 回收：drop 之后适配器应当从系统里消失
        //    先记下 Drop 前的名字，Drop 后再查
        drop(tun);
        std::thread::sleep(std::time::Duration::from_millis(400));

        let out = std::process::Command::new("netsh")
            .args(["interface", "show", "interface"])
            .output()
            .expect("跑 netsh");
        let after = String::from_utf8_lossy(&out.stdout);
        assert!(
            !after.contains(name),
            "drop 之后网卡 [{name}] 仍存在，资源没回收：\n{after}"
        );
    }

    /// 真机验证：未配地址时也能创建，且 `set_address` 对非法前缀报错而非静默。
    #[test]
    #[ignore = "需要管理员权限与 wintun.dll，手动执行"]
    fn 真机_非法地址前缀要报错() {
        let tun = match Tun::create("FrpX-TEST-BAD", 1400) {
            Ok(t) => t,
            Err(e) => panic!("创建 Wintun 适配器失败：{e}"),
        };
        let err = tun
            .set_address("100.127.99.1/99")
            .expect_err("前缀 99 必须被拒");
        assert!(
            err.to_string().contains("前缀"),
            "错误信息要说清是前缀长度问题：{err}"
        );
        drop(tun);
    }

    /// 真机验证（数据面）：**ping 自己这条 TUN 的另一端，由我们手工应答**。
    ///
    /// # 这条测试证明什么
    ///
    /// 上面那条只证明"网卡建出来了、地址配上了"（控制面）。这条证明
    /// **IP 包真的能双向流动**：
    ///
    /// 1. 配 `100.127.99.1/24`；
    /// 2. 后台 `ping 100.127.99.2`；
    /// 3. Windows 内核会把这个 ICMP Echo Request **写进 TUN**（读方向）；
    /// 4. 我们从 TUN 读出来，改成 Echo Reply 再**写回 TUN**（写方向）；
    /// 5. 内核收到后 `ping` 认为通了。
    ///
    /// 只通其一（只能读或只能写）都不会 ping 通，所以这一条同时锁住两个方向。
    ///
    /// # 为什么用 ping 而不是自己造包
    ///
    /// 自己造包只能证明"我们写的东西我们自己读回来了"（可能只是回环到自己的
    /// 缓冲）。让**内核**参与进来才是真实路径：内核 → TUN → 我们 → TUN → 内核。
    #[test]
    #[ignore = "需要管理员权限、wintun.dll 与 ping 命令，手动执行"]
    fn 真机_数据面_ping_由我们应答() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        const OUR_IP: &str = "100.127.99.1";
        const PEER_IP: &str = "100.127.99.2";
        const DEV: &str = "FrpX-TEST-DP";

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("建 tokio runtime");

        rt.block_on(async {
            let mut tun = match Tun::create(DEV, 1400) {
                Ok(t) => t,
                Err(e) => panic!("创建 Wintun 适配器失败：{e}"),
            };
            tun.set_address(&format!("{OUR_IP}/24"))
                .unwrap_or_else(|e| panic!("配地址失败：{e}"));

            // 多轮重试而不是单次固定等待。
            //
            // 实测教训：
            // * 建卡 + 配地址**返回后**，内核的路由表还要过一会儿才生效；
            //   这期间 ping 的请求根本没被写进 TUN（读方向一次都读不到）。
            // * 带诊断打印的那版"恰好"通过，是因为 eprintln 拖了几秒 ——
            //   **"加打印就好了"是假象**，不能当解法。
            // * 去查路由表反而更慢（每次 PowerShell 约 1 秒），
            //   而且"能不能 ping 通"本来就是更直接的判据。
            //
            // 所以：起 ping → 边读边应答 → 没赶上就再来一轮，最多 3 轮。
            let mut ok = false;
            let mut answered_total = 0usize;
            let mut ping_text = String::new();
            let mut buf = vec![0u8; MAX_IP_PACKET];

            for attempt in 1..=3u32 {
                let ping = std::process::Command::new("ping")
                    .args(["-n", "1", "-w", "2500", PEER_IP])
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped())
                    .spawn()
                    .expect("起 ping 失败");

                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(4);
                let mut answered = 0usize;
                while std::time::Instant::now() < deadline && answered == 0 {
                    let n = match tokio::time::timeout(
                        std::time::Duration::from_millis(500),
                        tun.read(&mut buf),
                    )
                    .await
                    {
                        Ok(Ok(n)) => n,
                        Ok(Err(e)) => panic!("从 TUN 读包失败：{e}"),
                        Err(_) => continue, // 这轮没包，接着等
                    };
                    if n < 20 || buf[0] >> 4 != 4 {
                        continue; // 不是 IPv4，忽略
                    }
                    let ihl = ((buf[0] & 0x0F) as usize) * 4;
                    if n < ihl + 8 || ihl < 20 {
                        continue;
                    }
                    // 只回应 ICMP Echo Request（协议号 1，type 8）
                    if buf[9] != 1 || buf[ihl] != 8 {
                        continue;
                    }
                    let reply = build_icmp_echo_reply(&buf[..n], ihl);
                    if reply.is_empty() {
                        continue;
                    }
                    tun.write_all(&reply)
                        .await
                        .unwrap_or_else(|e| panic!("往 TUN 写应答失败：{e}"));
                    tun.flush().await.expect("flush");
                    answered += 1;
                    answered_total += 1;
                }

                let out = ping.wait_with_output().expect("等 ping 结束");
                ping_text = format!(
                    "{}{}",
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                );
                if ping_text.contains("TTL=") || ping_text.contains("ttl=") {
                    ok = true;
                    break;
                }
                // 这一轮没通（多半是网卡还没就绪），隔一会儿再试
                eprintln!("[尝试 {attempt}] 未通，400ms 后重试");
                std::thread::sleep(std::time::Duration::from_millis(400));
            }

            assert!(
                answered_total > 0,
                "3 轮之内一次都没从 TUN 读到 ICMP Echo Request —— \
                 说明**读方向不通**（内核没把包写进 TUN，或我们没有读到）"
            );
            assert!(
                ok,
                "我们应答了 {answered_total} 个请求，但 ping 始终没通 —— \
                 说明**写方向不通**（写回的包内核没认）。最后一次 ping 输出：\n{ping_text}"
            );
            drop(tun);
        });
    }

    /// 把收到的 IPv4 + ICMP Echo Request 改造成 Echo Reply。
    ///
    /// 做四件事：交换源/目的地址、TTL 复位、ICMP type 8→0、**重算两个校验和**
    /// （IP 头与 ICMP）。返回空 Vec 表示"这个包不该应答"。
    fn build_icmp_echo_reply(pkt: &[u8], ihl: usize) -> Vec<u8> {
        if pkt.len() < ihl + 8 {
            return Vec::new();
        }
        let mut out = pkt.to_vec();

        // ① 交换 IPv4 源 / 目的。
        //
        // 偏移量必须精确：IPv4 头里 **源地址在 offset 12**、目的地址在 16。
        //   这里曾经写成 `(4, 16)` —— offset 4 是 **IP ID 字段**，
        //   于是"交换"把 ID/flags 和目的地址对调、源地址原地不动，
        //   内核收到后直接丢掉（实测：ping 100% loss，读方向通、写方向不通）。
        //   这类错误不会有任何报错，只会"包发出去但没人认"，最难查。
        let (src, dst) = (12, 16);
        for i in 0..4 {
            out.swap(src + i, dst + i);
        }

        // ② TTL 复位（内核可能给了个很小的值）
        out[8] = 64;

        // ③ IP 头校验和：先清零再算
        out[10] = 0;
        out[11] = 0;
        let ip_ck = checksum(&out[..ihl]);
        out[10..12].copy_from_slice(&ip_ck.to_be_bytes());

        // ④ ICMP type 8(Echo Request) → 0(Echo Reply)
        out[ihl] = 0;

        // ⑤ ICMP 校验和：覆盖**整个 ICMP 消息**（头 + 数据）
        out[ihl + 2] = 0;
        out[ihl + 3] = 0;
        let icmp_ck = checksum(&out[ihl..]);
        out[ihl + 2..ihl + 4].copy_from_slice(&icmp_ck.to_be_bytes());

        out
    }

    /// 标准 Internet 校验和（RFC 1071）。
    fn checksum(data: &[u8]) -> u16 {
        let mut sum: u32 = 0;
        let mut i = 0;
        while i + 1 < data.len() {
            sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
            i += 2;
        }
        if i < data.len() {
            sum += (data[i] as u32) << 8;
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        !(sum as u16)
    }

    /// 校验和算法本身要正确 —— 用 RFC 1071 的经典样例锁住。
    #[test]
    fn 校验和算法正确() {
        // RFC 1071 §3 的样例数据（末尾两字节留 0 参与计算）
        let data = [0x00u8, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7, 0x00, 0x00];
        assert_eq!(checksum(&data), 0x220d);

        // 全零数据：取反后是 0xffff
        assert_eq!(checksum(&[0u8; 4]), 0xffff);
        // 奇数长度也要能算：单字节 0x01 补成 0x0100，取反得 0xfeff
        assert_eq!(checksum(&[0x01]), 0xfeff);
    }
}
