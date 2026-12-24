//! yamux 多路复用，对应 frp 的 `transport.tcpMux`。
//!
//! 层次：`TCP -> [TLS] -> yamux 会话 -> 每条 stream 上跑一次 frp v2 握手`。
//! 控制连接与所有工作连接复用同一条 TCP，每条连接占一个 yamux stream。
//!
//! 实现要点：rust-yamux 的 `Connection` 必须由外部持续 poll 来驱动，
//! 子流 `Stream` 只是从共享缓冲里取数据。因此这里把 `Connection` 放进后台任务。

use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::Result;
use futures::future::poll_fn;
use portable_atomic::AtomicU64;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::Instant;
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};
use yamux::{Config, Connection, Mode};

use super::stream::BoxStream;

/// 开流请求的应答通道。
type OpenReq = oneshot::Sender<std::result::Result<yamux::Stream, yamux::ConnectionError>>;

/// 单条 yamux 会话的硬上限（交给 rust-yamux 的 `max_num_streams`）。
///
/// rust-yamux 默认只有 512：达到上限后 `Connection::poll_new_outbound` 返回
/// `TooManyStreams`，crate 随即把整条连接切到 `Cleanup`，**所有活跃 stream
/// 一起被拆掉**；服务端收到第 `max+1` 条 SYN 时也直接 `GoAway` 终止整条会话。
/// 官方 frp 的 xtcp/KCP 与 tcpMux 用 Go yamux（只有 256 条待 ACK 的
/// AcceptBacklog，没有 512 条总流数上限），因此这里把硬上限提高到 12288。
/// 同时对端如果也是 frpx：本端 `MuxSession` 在 4096 条并发流时就主动拒绝
/// 新开流（见 [`MUX_SOFT_STREAM_LIMIT`]），不会走到这个硬上限。
const MUX_HARD_STREAM_LIMIT: usize = 12_288;

/// 本端 `MuxSession` 主动执行的**并发** stream 软上限。
///
/// `open_stream` 用它在调用 yamux 之前就拒绝新开流并返回
/// [`MuxOpenError::StreamLimit`]，所以绝不会触发 yamux 的 `TooManyStreams`
/// 清理路径，已有 stream 继续可用。它比硬上限低 3 倍，额外覆盖：
/// - `MuxSession::new` 之外（直接调 `serve`）的对端仍可把流用在硬上限内；
/// - yamux 已经 drop、但还没在下一次 `poll` 里回收的内部 stream（如写端
///   被反压时积压的 CloseStream 命令）。
pub const MUX_SOFT_STREAM_LIMIT: usize = 4_096;

/// 与硬上限匹配的整条连接接收窗口（yamux 要求 >= 256 KiB × max_num_streams）。
/// 12288 × 256 KiB = 3 GiB，32 位 `usize` 也放得下。
const MUX_MAX_RECEIVE_WINDOW: usize = MUX_HARD_STREAM_LIMIT * yamux::DEFAULT_CREDIT as usize;

/// 打开一条 yamux stream 可能失败的原因。
///
/// 与普通字符串错误的区别是 [`MuxOpenError::StreamLimit`]：它表示**会话仍然
/// 健康**，只是本端主动限制的单会话并发流配额已满。上层（xtcp 的
/// `TunnelManager`）应当新建另一条隧道，而不是把这个缓存会话当成故障丢掉
/// （丢句柄也不能拆掉已有流：驱动会服务到它们结束，见 `drive_client`）。
#[derive(Debug)]
pub enum MuxOpenError {
    /// 本端 `MuxSession` 的软上限已满；已有 stream 不受影响，等它们结束后
    /// 即可继续开流。
    StreamLimit { limit: usize },
    /// 会话驱动已经退出 / 请求通道已关闭。
    SessionClosed,
    /// yamux 自己返回的开流错误（例如连接已断）。
    Yamux(yamux::ConnectionError),
}

impl MuxOpenError {
    /// 是否只是"本会话已满"（会话仍健康，已有流不受影响）。
    pub fn is_stream_limit(&self) -> bool {
        matches!(self, Self::StreamLimit { .. })
    }
}

impl std::fmt::Display for MuxOpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::StreamLimit { limit } => write!(
                f,
                "yamux 会话的并发 stream 已达上限（{limit} 条），请新建隧道"
            ),
            Self::SessionClosed => f.write_str("yamux 会话已关闭，无法开流"),
            Self::Yamux(e) => write!(f, "yamux 打开 stream 失败：{e}"),
        }
    }
}

impl std::error::Error for MuxOpenError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Yamux(e) => Some(e),
            _ => None,
        }
    }
}

fn mux_config() -> Config {
    // 默认 `split_send_size` 只有 16 KiB：单流打满时每 16 KiB 就要走一遍
    // "分配缓冲 + 加锁 + 写 frame 头 + 唤醒驱动任务"的流程。这里提高到 128 KiB。
    // 旧注释的「单流 ~530 Mbps、官方 Go yamux ~2 Gbps、128 KiB 后明显改善」没有
    // 保留原始记录，属未复现的轶事；已保留的 round-11 4-CPU WSL2 回环（256 MiB、
    // 默认 tcpMux）为 frpx 87.8 / 官方 85.3 MiB/s，round-12 Windows 复测（加密、
    // tcpMux 开）为 z 56.4 / 官方 69.1 MiB/s（10 / 6 样本合并中位数）。
    // 16 KiB → 128 KiB 的独立 A/B sweep 还没做；多流场景本来就够快。
    let mut cfg = Config::default();
    // x31：默认 512 条上限一旦触顶，yamux 会清掉整条连接（所有活跃流）。
    // 先放宽到硬上限，并把整条连接的接收窗口一起提高以满足 yamux 的
    // `max_connection_receive_window >= 256 KiB × max_num_streams` 不变量。
    cfg.set_max_connection_receive_window(Some(MUX_MAX_RECEIVE_WINDOW));
    cfg.set_max_num_streams(MUX_HARD_STREAM_LIMIT);
    cfg.set_split_send_size(128 * 1024);
    cfg
}

/// 立即关闭 yamux 会话的句柄（可跨 task 克隆）。
///
/// `close` 只同步发出一个关闭信号；驱动任务在下一次 `select!` 立刻退出并
/// drop `Connection`，底层 TCP 随之关闭、所有子流一起结束。重复调用幂等。
#[derive(Clone)]
pub struct MuxCloseHandle {
    tx: watch::Sender<bool>,
}

impl MuxCloseHandle {
    /// 请求立即关闭整条 yamux 会话（幂等，可在同步上下文调用）。
    pub fn close(&self) {
        let _ = self.tx.send(true);
    }
}

/// 服务端：接收对端打开的 yamux stream。
pub struct MuxAcceptor {
    rx: mpsc::Receiver<BoxStream>,
    close: MuxCloseHandle,
}

impl MuxAcceptor {
    /// 等待下一条 stream；会话关闭时返回 `None`。
    pub async fn accept(&mut self) -> Option<BoxStream> {
        self.rx.recv().await
    }

    /// 拿到立即关闭本会话的句柄（交给控制连接 / 登录前闸门）。
    pub fn close_handle(&self) -> MuxCloseHandle {
        self.close.clone()
    }

    /// 立即关闭本会话（幂等）。
    pub fn close(&self) {
        self.close.close();
    }
}

impl Drop for MuxAcceptor {
    fn drop(&mut self) {
        // accept 循环因任何原因退出（登录前闸门拒绝 / 登录超时 / 远端关闭 /
        // 控制会话结束）都要立刻 drop 驱动里的 `Connection`。只靠 rx 被 drop
        // 不够：驱动只在下一次 `tx.send` 或看门狗 tick 时才察觉接收端没了，
        // 期间旧 TCP 会继续存活几十秒（Round 27 F1/F3）。
        self.close.close();
    }
}

/// 等待关闭句柄发出信号（或句柄全部释放）。`watch` 不会丢通知，
/// 即使 `close` 发生在本 future 第一次被 poll 之前。
async fn session_close_requested(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

/// 服务端定期检查会话的保活和空闲状态。
const SESSION_TICK: Duration = Duration::from_secs(2);

/// 服务端只回收没有活跃流且距上次开流已超过此期限的会话。
/// 正常登录的客户端会持续持有控制流。
const SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// yamux 会话的保活参数。驱动任务定期轮询连接，使 yamux 能收发 RTT Ping/Pong。
/// 收到任何数据都表示对端仍在响应，包括业务数据和控制帧。
#[derive(Clone, Copy, Debug)]
pub struct MuxKeepalive {
    /// 驱动器保活轮询节拍。
    pub tick: Duration,
    /// 对端静默超过该时长即关闭会话。
    pub deadline: Duration,
}

/// 除配置的保活间隔外，另留 10 秒供对端响应。
const KEEPALIVE_PONG_GRACE: u64 = 10;
/// 为 yamux 自身的 RTT Ping/Pong 留出足够的时间。
const KEEPALIVE_DEADLINE_FLOOR: u64 = 30;

impl MuxKeepalive {
    /// 根据秒数计算保活参数。0 表示关闭保活。
    /// 超时时间至少为 30 秒，客户端每 2 至 30 秒检查一次。
    pub fn from_secs(secs: u64) -> Option<Self> {
        if secs == 0 {
            return None;
        }
        Some(Self {
            tick: Duration::from_millis((secs.saturating_mul(500)).clamp(2_000, 30_000)),
            deadline: Duration::from_secs(
                secs.saturating_add(KEEPALIVE_PONG_GRACE)
                    .max(KEEPALIVE_DEADLINE_FLOOR),
            ),
        })
    }
}

/// 会话活跃度：驱动器与交出去的流共享。
struct SessionState {
    /// 已交出（或正为 `open_stream` 预约）且尚未 drop 的流数量。
    active: AtomicUsize,
    /// 活跃流归零时发一条通知。只有客户端驱动需要（"所有 `MuxSession`
    /// 句柄释放后把已有流服务到结束"），服务端创建时不装接收端。
    drained_tx: Option<mpsc::UnboundedSender<()>>,
    /// 客户端驱动已经不再接收新开流请求（`req_rx` 关闭）。只有进入排空
    /// 阶段后才发归零通知，避免正常长连接上每次活跃流归零都往无界队列
    /// 里积一条消息。
    requests_closed: AtomicBool,
}

/// 活跃流计数的一个名额；drop 时归还，并在归零时唤醒等待排空的驱动。
struct SlotGuard {
    state: Arc<SessionState>,
}

impl SlotGuard {
    /// 无条件占用一个名额（服务端 accept 路径）。
    fn acquire(state: Arc<SessionState>) -> Self {
        state.active.fetch_add(1, Ordering::AcqRel);
        Self { state }
    }

    /// 仅在当前活跃数 `< limit` 时占用名额（客户端 `open_stream` 的软上限）。
    fn try_acquire(state: Arc<SessionState>, limit: usize) -> Option<Self> {
        // 跨版本兼容：`fetch_update` 在新的 rustc 里被标记 deprecated（建议
        // 改用 `try_update`），但 MSRV 1.89 还没有 `try_update`；与
        // `server/src/registry.rs` 的 `LoadGuard` 一样用 allow 兼容两边。
        #[allow(deprecated)]
        state
            .active
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < limit).then_some(n + 1)
            })
            .ok()
            .map(|_| Self { state })
    }
}

impl Drop for SlotGuard {
    fn drop(&mut self) {
        if self.state.active.fetch_sub(1, Ordering::AcqRel) == 1
            && self.state.requests_closed.load(Ordering::Acquire)
        {
            if let Some(tx) = &self.state.drained_tx {
                let _ = tx.send(());
            }
        }
    }
}

/// 包一层计数：被 drop 时告诉会话"这条流结束了"。
///
/// 同时把 `shutdown` 做成**幂等**：见 [`CountedStream::poll_shutdown`] 的说明。
struct CountedStream<S> {
    inner: S,
    _slot: SlotGuard,
    /// 是否已经完成过一次写半部关闭（`poll_shutdown` 返回 `Ready`，无论
    /// `Ok`/`Err`）。之后不再向内层转发 shutdown —— rust-yamux 在 `SendClosed`
    /// 上重复 close 会再发一个 FIN（见 [`CountedStream::poll_shutdown`]）。
    shutdown_done: bool,
}

impl<S: AsyncRead + Unpin> AsyncRead for CountedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for CountedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // rust-yamux 0.13 的 `Stream::poll_close` 不是幂等的：状态为 `SendClosed`
        // （本端已发过 FIN、对端还没回 FIN）时再调用一次，仍会入队第二个
        // `CloseStream`，于是同一条 stream 连发两条 FIN。官方 Go yamux
        // （fatedier/yamux v0.3.1）在 `streamRemoteClose` 上再收到 FIN 会返回
        // `ErrUnexpectedFlag` 并拆掉整条 mux 会话（frps 日志
        // `accept new mux stream error: unexpected flag`）。
        //
        // 真实触发路径：`h2::server::Connection` 在对端发 GOAWAY 优雅关闭时，
        // 已通过 `codec.shutdown()` 对底层传输 `poll_shutdown` 过一次；随后
        // `Bridge::run` 收尾的 `stream.shutdown().await` 会再 shutdown 一次。
        // 这里记住第一次 shutdown 已就绪的结果，后续调用直接返回成功，只让
        // 一条 FIN 上线。
        if self.shutdown_done {
            return Poll::Ready(Ok(()));
        }
        let r = Pin::new(&mut self.inner).poll_shutdown(cx);
        if r.is_ready() {
            self.shutdown_done = true;
        }
        r
    }
}

/// 读操作和超时检查都由同一个驱动任务执行。只共享相对于会话起点的
/// 纳秒数，不通过这个值同步其他数据，因此可以使用宽松的内存顺序。
struct ReceiveClock {
    start: Instant,
    last_ns: AtomicU64,
    policy: MuxKeepalive,
}

impl ReceiveClock {
    fn new(policy: MuxKeepalive) -> Self {
        Self {
            start: Instant::now(),
            last_ns: AtomicU64::new(0),
            policy,
        }
    }

    #[inline]
    fn record(&self) {
        let elapsed = self.start.elapsed().as_nanos();
        self.last_ns
            .store(elapsed.min(u64::MAX as u128) as u64, Ordering::Relaxed);
    }

    fn timed_out(&self) -> bool {
        let last = Duration::from_nanos(self.last_ns.load(Ordering::Relaxed));
        if self.start.elapsed().saturating_sub(last) < self.policy.deadline {
            return false;
        }
        tracing::warn!(
            "yamux 会话在 {:?} 内未收到对端数据，保活超时，关闭连接",
            self.policy.deadline
        );
        true
    }
}

struct TapStream<'a> {
    inner: BoxStream,
    last_recv: Option<&'a ReceiveClock>,
}

impl AsyncRead for TapStream<'_> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let Some(clock) = this.last_recv else {
            return this.inner.as_mut().poll_read(cx, buf);
        };
        let before = buf.filled().len();
        let r = this.inner.as_mut().poll_read(cx, buf);
        if matches!(r, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            clock.record();
        }
        r
    }
}

impl AsyncWrite for TapStream<'_> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut().inner.as_mut().poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().inner.as_mut().poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().inner.as_mut().poll_shutdown(cx)
    }
}

/// 在已有流上建立 yamux 服务端会话。
pub fn serve(stream: BoxStream, keepalive: Option<MuxKeepalive>) -> MuxAcceptor {
    serve_with_timeouts(stream, SESSION_TICK, SESSION_IDLE_TIMEOUT, keepalive)
}

/// [`serve`] 的实现本体；时限参数化是为了让测试能低成本验证看门狗逻辑
/// （生产调用永远走 `serve` 的常数）。
fn serve_with_timeouts(
    stream: BoxStream,
    idle_tick: Duration,
    idle_timeout: Duration,
    keepalive: Option<MuxKeepalive>,
) -> MuxAcceptor {
    // 当接收端等待认证名额时，每个会话最多排队 8 条新流。
    // 队列满后驱动任务暂停接收，直到腾出位置或收到关闭通知。
    let (tx, rx) = mpsc::channel::<BoxStream>(8);
    let (close_tx, mut close_rx) = watch::channel(false);
    let state = Arc::new(SessionState {
        active: AtomicUsize::new(0),
        drained_tx: None,
        requests_closed: AtomicBool::new(false),
    });
    let mut last_open = Instant::now();
    let last_recv = keepalive.map(ReceiveClock::new);
    tokio::spawn(async move {
        let tap = TapStream {
            inner: stream,
            last_recv: last_recv.as_ref(),
        };
        let mut conn = Connection::new(tap.compat(), mux_config(), Mode::Server);
        // 每个会话复用一个定时器，接收新流时无需重新注册。
        let tick = tokio::time::sleep(idle_tick);
        tokio::pin!(tick);
        loop {
            let item = tokio::select! {
                _ = session_close_requested(&mut close_rx) => break,
                item = poll_fn(|cx| conn.poll_next_inbound(cx)) => item,
                _ = &mut tick => {
                    if last_recv.as_ref().is_some_and(ReceiveClock::timed_out) {
                        break;
                    }
                    if state.active.load(Ordering::Relaxed) == 0 && last_open.elapsed() >= idle_timeout {
                        tracing::debug!(
                            "yamux 会话空闲超时（{:?} 内没有任何活跃流），断开",
                            idle_timeout
                        );
                        break;
                    }
                    tick.as_mut().reset(Instant::now() + idle_tick);
                    continue;
                }
            };
            match item {
                Some(Ok(s)) => {
                    last_open = Instant::now();
                    let slot = SlotGuard::acquire(state.clone());
                    let counted = CountedStream {
                        inner: s.compat(),
                        _slot: slot,
                        shutdown_done: false,
                    };
                    // 接收端可能已停止 accept（登录前闸门拒绝）而驱动正卡在
                    // `send` 上等通道空位；关闭信号必须能同时打断这里。
                    let send = tx.send(Box::pin(counted));
                    tokio::pin!(send);
                    tokio::select! {
                        _ = session_close_requested(&mut close_rx) => break,
                        r = &mut send => {
                            if r.is_err() {
                                break;
                            }
                        }
                    }
                }
                Some(Err(e)) => {
                    tracing::debug!("yamux 会话错误：{e}");
                    break;
                }
                None => break,
            }
        }
    });
    MuxAcceptor {
        rx,
        close: MuxCloseHandle { tx: close_tx },
    }
}

/// 客户端：在一条底层流上按需开新的 yamux stream。
///
/// 会话本身跑在后台任务里，通过 channel 请求开流。本端并发流达到
/// [`MUX_SOFT_STREAM_LIMIT`] 时 `try_open_stream`/`open_stream` 返回
/// "会话已满"错误而**不会**触发 yamux 的整连接清理；所有 `MuxSession`
/// 句柄释放后，驱动仍会把已经交出去的流服务到结束。
#[derive(Clone)]
pub struct MuxSession {
    req_tx: mpsc::Sender<OpenReq>,
    state: Arc<SessionState>,
}

impl MuxSession {
    pub fn new(stream: BoxStream, keepalive: Option<MuxKeepalive>) -> Self {
        let (req_tx, req_rx) = mpsc::channel(64);
        let (drained_tx, drained_rx) = mpsc::unbounded_channel();
        let state = Arc::new(SessionState {
            active: AtomicUsize::new(0),
            drained_tx: Some(drained_tx),
            requests_closed: AtomicBool::new(false),
        });
        tokio::spawn(drive_client(
            stream,
            req_rx,
            keepalive.map(ReceiveClock::new),
            state.clone(),
            drained_rx,
        ));
        Self { req_tx, state }
    }

    /// 打开一条新的 stream（控制连接、工作连接都走这里）。
    pub async fn open_stream(&self) -> Result<BoxStream> {
        self.try_open_stream().await.map_err(anyhow::Error::new)
    }

    /// 与 [`open_stream`](Self::open_stream) 相同，但保留可判别的错误类型：
    /// 上层据此区分"会话已满但仍健康"（新建隧道）与"会话真的坏了"（失效重建）。
    pub async fn try_open_stream(&self) -> std::result::Result<BoxStream, MuxOpenError> {
        // 先在 yamux 之外抢一个并发名额：抢不到就直接报"满"，绝不调用
        // `poll_new_outbound`（对 512 上限的 yamux 来说，那一步会清掉整条连接）。
        let slot = SlotGuard::try_acquire(self.state.clone(), MUX_SOFT_STREAM_LIMIT).ok_or(
            MuxOpenError::StreamLimit {
                limit: MUX_SOFT_STREAM_LIMIT,
            },
        )?;
        let (tx, rx) = oneshot::channel();
        self.req_tx
            .send(tx)
            .await
            .map_err(|_| MuxOpenError::SessionClosed)?;
        match rx.await.map_err(|_| MuxOpenError::SessionClosed)? {
            // slot 随流一起归还；若这里提前返回/被取消，slot 的 Drop 也会归还。
            Ok(s) => Ok(Box::pin(CountedStream {
                inner: s.compat(),
                _slot: slot,
                shutdown_done: false,
            })),
            Err(e) => Err(MuxOpenError::Yamux(e)),
        }
    }
}

/// 后台驱动任务：既要持续 poll 连接推进数据，又要响应开流请求。
///
/// 两者都要独占 `&mut Connection`，所以放在同一个 `poll_fn` 里顺序处理，
/// 用 `pending` 暂存"已经取出但还没就绪"的开流请求。
async fn drive_client(
    stream: BoxStream,
    mut req_rx: mpsc::Receiver<OpenReq>,
    last_recv: Option<ReceiveClock>,
    state: Arc<SessionState>,
    mut drained_rx: mpsc::UnboundedReceiver<()>,
) {
    let tap = TapStream {
        inner: stream,
        last_recv: last_recv.as_ref(),
    };
    let mut conn = Connection::new(tap.compat(), mux_config(), Mode::Client);
    // 保活节拍（只在启用时建定时器）：它保证空闲会话也被持续 poll —— crate 的
    // RTT Ping 只在"距上次 Pong ≥ 10s 且连接被 poll"时才发；没有节拍时，一个
    // 无业务、无心跳写入的空闲会话可以静默很久，"对端静默"就失去了判据
    // （server 侧本来就有 SESSION_TICK 在持续 poll）。
    let mut ticker = last_recv.as_ref().map(|clock| {
        let mut t = tokio::time::interval(clock.policy.tick);
        // 忙时错过的节拍直接跳过：保活只需要"至少每 tick 醒一次"。
        t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        t
    });
    let mut pending: Option<OpenReq> = None;
    // 所有 `MuxSession` 句柄都释放后（`req_rx` 关闭）不再接收新的开流请求，
    // 但仍要把已交出去的流服务到结束：它们可能正被上层 relay 持有（例如
    // 缓存会话因"满"被换下，或 `ServerLink` 被替换）。旧实现一看到 `req_rx`
    // 关闭就 break 并 drop `Connection`，把所有仍然活跃的 stream 连坐关掉。
    let mut requests_open = true;

    enum Ev {
        /// 收到入站 stream。frp 服务端不会主动向客户端开流，直接丢弃即可。
        Inbound,
        InboundErr(String),
        Outbound(
            OpenReq,
            std::result::Result<yamux::Stream, yamux::ConnectionError>,
        ),
        /// 所有 `MuxSession` 句柄已释放；驱动转入"只排空、不开新流"阶段。
        RequestsClosed,
        Closed,
    }

    loop {
        if !requests_open && state.active.load(Ordering::Acquire) == 0 {
            break;
        }
        let allow_drain = !requests_open;
        let fut = poll_fn(|cx| {
            // 1) 驱动会话，顺带取入站 stream（客户端模式下通常没有）
            match conn.poll_next_inbound(cx) {
                std::task::Poll::Ready(Some(Ok(_))) => return std::task::Poll::Ready(Ev::Inbound),
                std::task::Poll::Ready(Some(Err(e))) => {
                    return std::task::Poll::Ready(Ev::InboundErr(e.to_string()))
                }
                std::task::Poll::Ready(None) => return std::task::Poll::Ready(Ev::Closed),
                std::task::Poll::Pending => {}
            }

            if !requests_open {
                // 只排空：连接仍要持续 poll 才能把在途数据写出去 / 读到 FIN。
                return std::task::Poll::Pending;
            }

            // 2) 处理开流请求（每条分支都会返回，所以不需要循环）
            if pending.is_none() {
                match req_rx.poll_recv(cx) {
                    std::task::Poll::Ready(Some(tx)) => pending = Some(tx),
                    std::task::Poll::Ready(None) => {
                        requests_open = false;
                        // 置位后再返回 RequestsClosed：此后最后一条活跃流 drop
                        // 才会发归零通知（见 SlotGuard::drop）；驱动在循环顶部
                        // 也会检查 active==0，不会漏掉置位前已归零的情况。
                        state.requests_closed.store(true, Ordering::Release);
                        return std::task::Poll::Ready(Ev::RequestsClosed);
                    }
                    std::task::Poll::Pending => return std::task::Poll::Pending,
                }
            }
            let Some(tx) = pending.take() else {
                return std::task::Poll::Pending;
            };
            match conn.poll_new_outbound(cx) {
                std::task::Poll::Ready(r) => std::task::Poll::Ready(Ev::Outbound(tx, r)),
                std::task::Poll::Pending => {
                    pending = Some(tx);
                    std::task::Poll::Pending
                }
            }
        });
        let ev = match ticker.as_mut() {
            Some(ticker) => tokio::select! {
                ev = fut => ev,
                _ = ticker.tick() => {
                    if last_recv.as_ref().is_some_and(ReceiveClock::timed_out) {
                        break;
                    }
                    continue;
                }
                _ = drained_rx.recv(), if allow_drain => {
                    // 最后一条活跃流 drop 时驱动会被唤醒并退出。
                    if state.active.load(Ordering::Acquire) == 0 {
                        break;
                    }
                    continue;
                }
            },
            None => {
                if allow_drain {
                    tokio::select! {
                        ev = fut => ev,
                        _ = drained_rx.recv() => {
                            if state.active.load(Ordering::Acquire) == 0 {
                                break;
                            }
                            continue;
                        }
                    }
                } else {
                    fut.await
                }
            }
        };

        match ev {
            Ev::Inbound => {
                // frp 服务端不会主动向客户端开流，收到就丢弃
                tracing::debug!("yamux 收到意外的入站 stream，忽略");
            }
            Ev::InboundErr(e) => {
                tracing::debug!("yamux 会话结束：{e}");
                break;
            }
            Ev::Outbound(tx, r) => {
                let _ = tx.send(r);
            }
            Ev::RequestsClosed => {
                tracing::debug!(
                    "yamux 会话句柄已全部释放，继续服务 {} 条活跃 stream 至结束",
                    state.active.load(Ordering::Acquire)
                );
            }
            Ev::Closed => break,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 原始 yamux 帧读取（测试用）：返回 `(type, flags, stream_id, length_field)`。
    ///
    /// 只有 Data（type=0）帧有负载；WindowUpdate / Ping / GoAway 的 length
    /// 字段是语义值（窗口增量 / ping id / goaway code），不能当负载跳过。
    async fn read_yamux_frame(raw: &mut tokio::io::DuplexStream) -> Option<(u8, u16, u32, u32)> {
        use tokio::io::AsyncReadExt as _;

        let mut h = [0u8; 12];
        raw.read_exact(&mut h).await.ok()?;
        let typ = h[1];
        let flags = u16::from_be_bytes([h[2], h[3]]);
        let sid = u32::from_be_bytes([h[4], h[5], h[6], h[7]]);
        let field = u32::from_be_bytes([h[8], h[9], h[10], h[11]]);
        let body = if typ == 0 { field as usize } else { 0 };
        if body > 0 {
            let mut skip = vec![0u8; body];
            raw.read_exact(&mut skip).await.ok()?;
        }
        Some((typ, flags, sid, field))
    }

    /// 空转会话（一条流都没有）应被看门狗关闭 —— C9-4 修复的回归锁。
    #[tokio::test]
    async fn 空转会话被空闲看门狗关闭() {
        let (srv, _cli) = tokio::io::duplex(4096);
        let mut acc = serve_with_timeouts(
            Box::pin(srv),
            Duration::from_millis(20),
            Duration::from_millis(200),
            None,
        );
        let got = acc.accept().await;
        assert!(got.is_none(), "没有任何流的会话必须被关闭");
    }

    /// Round 27 F1/F3：`close_handle` 必须立即关闭整个会话并唤醒 `accept()`，
    /// 不能等 30s 空闲看门狗，也不能等下一次 `tx.send` 失败。
    #[tokio::test]
    async fn 关闭句柄立即关闭会话并唤醒accept() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (srv, cli) = tokio::io::duplex(64 * 1024);
        let mut acc = serve_with_timeouts(
            Box::pin(srv),
            Duration::from_secs(3600), // 关掉两只看门狗：证明关闭来自句柄
            Duration::from_secs(3600),
            None,
        );
        let session = MuxSession::new(Box::pin(cli), None);
        let mut held = session.open_stream().await.expect("开流");
        held.write_all(b"x").await.expect("触发 SYN");
        let mut got = acc.accept().await.expect("服务端应收到流");
        let mut b = [0u8; 1];
        got.read_exact(&mut b).await.expect("读");
        assert_eq!(&b, b"x");

        acc.close_handle().close();
        let end = tokio::time::timeout(Duration::from_secs(1), acc.accept())
            .await
            .expect("close 后 accept 必须立即返回");
        assert!(end.is_none(), "关闭句柄后不应再交出流");

        // 驱动 drop Connection 后，已交出去的流也必须立刻结束。
        let r = tokio::time::timeout(Duration::from_secs(1), got.read(&mut b))
            .await
            .expect("关闭后服务端流应立即结束");
        assert!(
            matches!(r, Ok(0) | Err(_)),
            "关闭后读应 EOF/报错，实际 {r:?}"
        );
        // 客户端侧同样应感知会话结束（驱动退出 ⇒ 新开流失败）。
        let closed = tokio::time::timeout(Duration::from_secs(2), async {
            for _ in 0..100 {
                match session.open_stream().await {
                    Err(_) => return true,
                    Ok(mut s) => {
                        let _ = s.write_all(b"z").await;
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                }
            }
            false
        })
        .await
        .unwrap_or(false);
        assert!(closed, "关闭句柄后客户端开流应失败");
        drop(held);
    }

    /// accept 循环退出（`MuxAcceptor` 被 drop）也必须立刻关会话，不能只依赖
    /// rx 被 drop 后驱动在下一次 `tx.send` 才发现。
    #[tokio::test]
    async fn 丢弃acceptor立即关闭会话() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (srv, cli) = tokio::io::duplex(64 * 1024);
        let mut acc = serve_with_timeouts(
            Box::pin(srv),
            Duration::from_secs(3600),
            Duration::from_secs(3600),
            None,
        );
        let session = MuxSession::new(Box::pin(cli), None);
        let mut held = session.open_stream().await.expect("开流");
        held.write_all(b"x").await.expect("触发 SYN");
        let mut got = acc.accept().await.expect("服务端应收到流");
        let mut b = [0u8; 1];
        got.read_exact(&mut b).await.expect("读");

        drop(acc);
        let r = tokio::time::timeout(Duration::from_secs(1), got.read(&mut b))
            .await
            .expect("drop acceptor 后服务端流应立即结束");
        assert!(
            matches!(r, Ok(0) | Err(_)),
            "drop acceptor 后读应 EOF/报错，实际 {r:?}"
        );
        drop(held);
    }

    /// 有活跃流时不得误杀；流结束后应由看门狗回收 —— C9-3 的残留路线。
    ///
    /// 关键事实：rust-yamux 的 SYN 帧是**懒发送**的 —— 流对象创建后，
    /// 要等它第一次被 poll（读/写都算）才把 SYN 推给连接。所以这里必须
    /// 真的对 `held` 写一个字节，服务端才会"看见"这条流。
    /// （C9-3 的攻击探针手搓 SYN 帧，模拟的正是"有人强行把流塞过来"。）
    #[tokio::test]
    async fn 活跃流结束后会话被回收() {
        use tokio::io::AsyncWriteExt as _;

        let (srv, cli) = tokio::io::duplex(64 * 1024);
        let mut acc = serve_with_timeouts(
            Box::pin(srv),
            Duration::from_millis(20),
            Duration::from_millis(200),
            None,
        );
        let session = MuxSession::new(Box::pin(cli), None);
        let mut held = session.open_stream().await.expect("开流");
        held.write_all(b"x").await.expect("写出首字节（触发 SYN）");
        let got = acc.accept().await.expect("服务端应收到流");

        // 持有流 500ms：远超 200ms 空闲线，不得被误杀
        tokio::time::sleep(Duration::from_millis(500)).await;
        let r = tokio::time::timeout(Duration::from_millis(100), acc.accept()).await;
        assert!(r.is_err(), "有活跃流时会话被误杀");

        // 丢掉流 ⇒ 空闲超时后应被看门狗关闭（accept 返回 None）
        drop(got);
        let r2 = tokio::time::timeout(Duration::from_secs(2), acc.accept()).await;
        assert!(matches!(r2, Ok(None)), "流结束后的会话应被回收");
        drop(held);
    }

    /// `from_secs` 的折算口径：0=关；判定线 = interval+10 且 ≥30 秒；
    /// 节拍 = interval/2 夹在 [2s, 30s]。
    #[test]
    fn 保活参数折算口径() {
        assert!(MuxKeepalive::from_secs(0).is_none());

        let k = MuxKeepalive::from_secs(30).expect("默认值要有");
        assert_eq!(k.deadline, Duration::from_secs(40));
        assert_eq!(k.tick, Duration::from_millis(15_000));

        let k = MuxKeepalive::from_secs(5).expect("");
        assert_eq!(k.deadline, Duration::from_secs(30), "判定线下限 30 秒");
        assert_eq!(k.tick, Duration::from_millis(2_500));

        let k = MuxKeepalive::from_secs(1).expect("");
        assert_eq!(k.tick, Duration::from_millis(2_000), "节拍下限 2 秒");

        let k = MuxKeepalive::from_secs(300).expect("");
        assert_eq!(k.tick, Duration::from_millis(30_000), "节拍上限 30 秒");
        assert_eq!(k.deadline, Duration::from_secs(310));
    }

    /// 保活看门狗：对端"TCP 活着但一声不吭"超过判定线，
    /// 会话必须被关闭（accept 返回 None），且不能一上来就杀。
    #[tokio::test]
    async fn 保活看门狗关闭静默会话() {
        // 裸 duplex 对端：不发任何 yamux 帧 —— 正是"僵连接"的形态
        let (srv, _cli) = tokio::io::duplex(4096);
        let mut acc = serve_with_timeouts(
            Box::pin(srv),
            Duration::from_millis(10),
            Duration::from_secs(3600), // 关掉空闲看门狗，只测保活
            Some(MuxKeepalive {
                tick: Duration::from_millis(10),
                deadline: Duration::from_millis(120),
            }),
        );
        let started = tokio::time::Instant::now();
        let got = tokio::time::timeout(Duration::from_secs(2), acc.accept())
            .await
            .expect("超过判定线还没有关闭会话");
        assert!(got.is_none(), "会话应被关闭而不是交出流");
        assert!(
            started.elapsed() >= Duration::from_millis(100),
            "不能早于判定线太多就杀（实际 {:?}）",
            started.elapsed()
        );
    }

    /// 保活看门狗不得误杀"对端一直在说话"的会话：持续写入 > 3×判定线之后，
    /// 会话必须仍然可用（还能再开流、再写）。
    #[tokio::test]
    async fn 保活看门狗不误杀有流量的会话() {
        use tokio::io::AsyncWriteExt as _;

        let (srv, cli) = tokio::io::duplex(64 * 1024);
        let mut acc = serve_with_timeouts(
            Box::pin(srv),
            Duration::from_millis(10),
            Duration::from_secs(3600), // 关掉空闲看门狗，只测保活
            Some(MuxKeepalive {
                tick: Duration::from_millis(10),
                deadline: Duration::from_millis(120),
            }),
        );
        let session = MuxSession::new(Box::pin(cli), None);
        let mut held = session.open_stream().await.expect("开流");
        held.write_all(b"x").await.expect("触发 SYN");
        let _got = acc.accept().await.expect("服务端应收到流");

        // 持续写 400ms（> 3×判定线）：服务端 tap 一直在回填 last_recv
        for _ in 0..20 {
            held.write_all(b"ping").await.expect("写");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        // 会话仍然活着：还能开新流并写出去（会话被误杀的话这里会失败）
        let mut s2 = tokio::time::timeout(Duration::from_secs(2), session.open_stream())
            .await
            .expect("开流超时（会话可能被误杀）")
            .expect("会话被误杀，开流失败");
        s2.write_all(b"still alive").await.expect("写");
        drop((held, s2));
    }

    /// `tcpMuxKeepaliveInterval = 0`（折算 `None`）时不做任何静默判定。
    #[tokio::test]
    async fn 保活关闭时不判定静默() {
        let (srv, _cli) = tokio::io::duplex(4096);
        let mut acc = serve_with_timeouts(
            Box::pin(srv),
            Duration::from_millis(10),
            Duration::from_secs(3600), // 关掉空闲看门狗
            None,
        );
        let r = tokio::time::timeout(Duration::from_millis(300), acc.accept()).await;
        assert!(r.is_err(), "保活关闭后，静默会话在短窗口内不得被关");
    }

    /// x31：rust-yamux 默认 `max_num_streams = 512` 时，第 513 条
    /// `open_stream` 会触发 `TooManyStreams` 并清掉整条连接（所有活跃流一起
    /// 断开）。现在必须能正常开出 513 条并保持全部可用。
    #[tokio::test]
    async fn 超过原512流上限时513条并发流仍全部可用() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        const N: usize = 513;
        let (srv, cli) = tokio::io::duplex(1024 * 1024);
        let mut acc = serve_with_timeouts(
            Box::pin(srv),
            Duration::from_millis(20),
            Duration::from_secs(3600),
            None,
        );
        let session = MuxSession::new(Box::pin(cli), None);
        let mut client_streams = Vec::with_capacity(N);
        let mut server_streams = Vec::with_capacity(N);
        for i in 0..N {
            let mut s = tokio::time::timeout(Duration::from_secs(5), session.open_stream())
                .await
                .unwrap_or_else(|_| panic!("第 {} 条流 open 超时", i + 1))
                .unwrap_or_else(|e| panic!("第 {} 条流 open 失败：{e}", i + 1));
            s.write_all(&[i as u8]).await.expect("写");
            let mut srv_s = tokio::time::timeout(Duration::from_secs(5), acc.accept())
                .await
                .unwrap_or_else(|_| panic!("第 {} 条流 accept 超时", i + 1))
                .unwrap_or_else(|| panic!("第 {} 条流前会话已关闭", i + 1));
            let mut b = [0u8; 1];
            srv_s.read_exact(&mut b).await.expect("服务端读");
            assert_eq!(b[0], i as u8);
            // 回写 = 给客户端捎带 ACK，避免 256 条待 ACK 上限干扰本测试。
            srv_s.write_all(&[i as u8]).await.expect("服务端回写");
            srv_s.flush().await.expect("flush");
            let mut echo = [0u8; 1];
            s.read_exact(&mut echo).await.expect("客户端读回显");
            assert_eq!(echo[0], i as u8);
            client_streams.push(s);
            server_streams.push(srv_s);
        }
        assert_eq!(client_streams.len(), 513, "必须能同时持有 513 条活跃流");
        // 首尾流仍可用：再写读一轮，确认没有被第 513 次 open 连坐拆掉。
        for idx in [0usize, N - 1] {
            client_streams[idx]
                .write_all(b"z")
                .await
                .expect("旧流仍可写");
            client_streams[idx].flush().await.expect("flush");
            let mut b = [0u8; 1];
            server_streams[idx]
                .read_exact(&mut b)
                .await
                .expect("旧流仍可读");
            assert_eq!(&b, b"z");
            server_streams[idx].write_all(b"q").await.expect("回写");
            server_streams[idx].flush().await.expect("flush");
            let mut q = [0u8; 1];
            client_streams[idx]
                .read_exact(&mut q)
                .await
                .expect("旧流回显");
            assert_eq!(&q, b"q");
        }
    }

    /// x31：达到 4096 条并发流软上限后，第 4097 次 open 立即返回
    /// `StreamLimit`（不调用 yamux 的 `poll_new_outbound`，所以不会触发整连接
    /// 清理）；已有流全部继续可用，释放一条后可以立刻再开一条。
    #[tokio::test]
    async fn 达到软上限后开流被非破坏性拒绝且旧流继续可用() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (srv, cli) = tokio::io::duplex(1024 * 1024);
        let mut acc = serve_with_timeouts(
            Box::pin(srv),
            Duration::from_millis(20),
            Duration::from_secs(3600),
            None,
        );
        let session = MuxSession::new(Box::pin(cli), None);
        let mut held = Vec::with_capacity(MUX_SOFT_STREAM_LIMIT);
        for i in 0..MUX_SOFT_STREAM_LIMIT {
            let mut s = tokio::time::timeout(Duration::from_secs(10), session.open_stream())
                .await
                .unwrap_or_else(|_| panic!("第 {} 条流 open 超时", i + 1))
                .unwrap_or_else(|e| panic!("第 {} 条流 open 失败：{e}", i + 1));
            s.write_all(b"x").await.expect("写");
            let mut peer = tokio::time::timeout(Duration::from_secs(10), acc.accept())
                .await
                .unwrap_or_else(|_| panic!("第 {} 条流 accept 超时", i + 1))
                .unwrap_or_else(|| panic!("第 {} 条流前会话已关闭", i + 1));
            let mut b = [0u8; 1];
            peer.read_exact(&mut b).await.expect("服务端读");
            peer.write_all(b"x").await.expect("服务端回写 ACK");
            peer.flush().await.expect("flush");
            s.read_exact(&mut b).await.expect("客户端读回显");
            held.push((s, peer));
        }

        // 第 4097 条：立即被软上限拒绝，不得等待、不得把连接拆掉。
        let err = tokio::time::timeout(Duration::from_secs(1), session.open_stream())
            .await
            .expect("软上限拒绝必须是立即的（不能卡在 yamux 的 ACK 等待上）")
            .err()
            .expect("达到软上限后新开流应返回错误");
        assert!(
            matches!(
                err.downcast_ref::<MuxOpenError>(),
                Some(e) if e.is_stream_limit()
            ),
            "应返回 MuxOpenError::StreamLimit，实际：{err:#}"
        );

        // 已有流仍可用（首尾各验证一次）。
        for idx in [0usize, held.len() - 1] {
            held[idx].0.write_all(b"a").await.expect("旧流仍可写");
            held[idx].0.flush().await.expect("flush");
            let mut b = [0u8; 1];
            held[idx].1.read_exact(&mut b).await.expect("旧流仍可读");
            assert_eq!(&b, b"a");
        }

        // 释放一条 ⇒ 软上限按并发数回收，立刻可以再开一条。
        drop(held.pop().expect("至少一条"));
        let mut replacement = tokio::time::timeout(Duration::from_secs(2), session.open_stream())
            .await
            .expect("释放一条流后开流不应超时")
            .expect("释放一条流后应能立刻再开");
        replacement.write_all(b"r").await.expect("写替换流");
        replacement.flush().await.expect("flush");
        let mut peer = tokio::time::timeout(Duration::from_secs(2), acc.accept())
            .await
            .expect("应能 accept 替换流")
            .expect("会话已关闭");
        let mut b = [0u8; 1];
        peer.read_exact(&mut b).await.expect("读替换流");
        assert_eq!(&b, b"r");
    }

    /// x31：所有 `MuxSession` 句柄释放后，驱动不能立即 drop 连接；已经交出去
    /// 的活跃流必须继续被服务到结束（缓存会话因"满"被换下 / `ServerLink`
    /// 被替换时，旧连接上的 relay 不能连坐断开），最后一条流结束后才退出。
    #[tokio::test]
    async fn 会话句柄释放后活跃流仍被服务到结束() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (srv, cli) = tokio::io::duplex(64 * 1024);
        let mut acc = serve_with_timeouts(
            Box::pin(srv),
            Duration::from_millis(20),
            Duration::from_secs(3600), // 关掉空闲看门狗，只验证客户端驱动的排空
            None,
        );
        let mut stream = {
            let session = MuxSession::new(Box::pin(cli), None);
            let mut s = session.open_stream().await.expect("开流");
            s.write_all(b"x").await.expect("触发 SYN");
            s
        };
        let mut peer = acc.accept().await.expect("服务端应收到流");
        let mut b = [0u8; 1];
        peer.read_exact(&mut b)
            .await
            .expect("句柄释放后服务端仍能读");
        assert_eq!(&b, b"x");
        peer.write_all(b"y").await.expect("服务端回写");
        peer.flush().await.expect("flush");
        stream
            .read_exact(&mut b)
            .await
            .expect("句柄释放后客户端仍能读");
        assert_eq!(&b, b"y");

        // 最后一条流结束 ⇒ 驱动排空并退出 ⇒ 对端 accept 看到会话关闭。
        drop((stream, peer));
        let end = tokio::time::timeout(Duration::from_secs(2), acc.accept())
            .await
            .expect("活跃流结束后驱动应尽快退出并关闭连接");
        assert!(end.is_none(), "不应再交出流");
    }

    /// Round 28 回归锁：`shutdown` 必须幂等，重复调用只能发出一个 FIN。
    ///
    /// # 为什么
    ///
    /// rust-yamux 0.13 的 `Stream::poll_close` 在已经 `SendClosed` 时仍会再次
    /// 入队 `CloseStream`（再发一条 FIN）。`h2::server::Connection` 在对端发
    /// GOAWAY 优雅关闭时已经通过 `codec.shutdown()` 对底层传输 `poll_shutdown`
    /// 过一次；`Bridge::run` 收尾的 `stream.shutdown().await` 会再 shutdown 一次。
    /// 对端是官方 Go yamux（fatedier/yamux v0.3.1）时，第二条 FIN 落在
    /// `streamRemoteClose` 上会让 `processFlags` 返回 `ErrUnexpectedFlag`，
    /// 整个 yamux 会话被拆（frps 日志 `accept new mux stream error: unexpected flag`）。
    /// 这里用原始帧解析器盯着 duplex 对端，锁住「只能有一个 FIN」。
    #[tokio::test]
    async fn 重复shutdown只发出一个fin() {
        use tokio::io::AsyncWriteExt as _;

        let (mut raw_peer, cli) = tokio::io::duplex(64 * 1024);
        let session = MuxSession::new(Box::pin(cli), None);
        let mut stream = session.open_stream().await.expect("开流");
        stream.write_all(b"x").await.expect("写首字节触发 SYN");

        // 连接建立时 rust-yamux 会先发一条 RTT Ping（type=2）；跳过它直到看到
        // 带 SYN 的 Data 帧。此时对端（尚未关闭）没有发过 FIN。
        let mut found = None;
        let syn_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while let Ok(Some((typ, flags, frame_sid, _))) =
            tokio::time::timeout_at(syn_deadline, read_yamux_frame(&mut raw_peer)).await
        {
            if typ == 0 && flags & 0x1 == 0x1 {
                assert_eq!(flags & 0x4, 0, "SYN 帧不应同时带 FIN");
                found = Some(frame_sid);
                break;
            }
        }
        let sid = found.expect("2 秒内应读到带 SYN 的 Data 帧");

        // 复刻真实序列：h2 优雅关闭时先 shutdown 一次，Bridge::run 收尾再 shutdown 一次。
        stream.shutdown().await.expect("第一次 shutdown");
        stream.shutdown().await.expect("第二次 shutdown");

        let mut fins = 0usize;
        let deadline = tokio::time::Instant::now() + Duration::from_millis(500);
        while let Ok(Some((typ, flags, frame_sid, _))) =
            tokio::time::timeout_at(deadline, read_yamux_frame(&mut raw_peer)).await
        {
            if frame_sid == sid && typ == 0 && flags & 0x4 == 0x4 {
                fins += 1;
            }
        }
        assert_eq!(
            fins, 1,
            "重复 shutdown 只应发出一个 FIN；多出的 FIN 会让官方 Go yamux 报 unexpected flag"
        );
        drop(stream);
    }

    /// Round 28 抖动回归：多条流并发各自重复 shutdown，原始帧对端每条流仍只能
    /// 看到 1 个 FIN。与上一条一起锁住「h2 优雅关闭 + 插件收尾双 shutdown」在
    /// 多流并发下的表现。
    #[tokio::test]
    async fn 并发多流重复shutdown时每条流只发出一个fin() {
        use tokio::io::AsyncWriteExt as _;

        const N: usize = 24;
        let (mut raw_peer, cli) = tokio::io::duplex(1024 * 1024);
        let session = MuxSession::new(Box::pin(cli), None);
        let mut streams = Vec::with_capacity(N);
        for _ in 0..N {
            let mut s = tokio::time::timeout(Duration::from_secs(5), session.open_stream())
                .await
                .expect("开流超时")
                .expect("开流失败");
            s.write_all(b"x").await.expect("写首字节触发 SYN");
            streams.push(s);
        }

        // 先把每条流的 SYN 收齐（跳过连接级 Ping 等其它帧）。
        let mut sids = Vec::with_capacity(N);
        let syn_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while sids.len() < N {
            let (typ, flags, sid, _) =
                tokio::time::timeout_at(syn_deadline, read_yamux_frame(&mut raw_peer))
                    .await
                    .expect("等 SYN 超时")
                    .expect("等 SYN 时对端关闭");
            if typ == 0 && flags & 0x1 == 0x1 {
                sids.push(sid);
            }
        }

        // 每条流并发连续 shutdown 两次（复刻 h2 与 Bridge 收尾的重复关闭）。
        let tasks: Vec<_> = streams
            .into_iter()
            .map(|mut s| {
                tokio::spawn(async move {
                    s.shutdown().await.expect("第一次 shutdown");
                    s.shutdown().await.expect("第二次 shutdown");
                })
            })
            .collect();
        for t in tasks {
            t.await.expect("shutdown 任务 join 失败");
        }

        let mut fins = std::collections::HashMap::new();
        let deadline = tokio::time::Instant::now() + Duration::from_millis(500);
        while let Ok(Some((typ, flags, sid, _))) =
            tokio::time::timeout_at(deadline, read_yamux_frame(&mut raw_peer)).await
        {
            if typ == 0 && flags & 0x4 == 0x4 {
                *fins.entry(sid).or_insert(0usize) += 1;
            }
        }
        for sid in &sids {
            assert_eq!(
                fins.get(sid).copied().unwrap_or(0),
                1,
                "流 {sid} 的 FIN 数应恰为 1（多出的 FIN 会让官方 Go yamux 报 unexpected flag）"
            );
        }
    }

    /// x31 相关：rust-yamux 的 `MAX_ACK_BACKLOG = 256` 只是让第 257 次开流
    /// 等待对端 ACK（不是错误、也不拆会话）；对端一写回（ACK 随 DATA 捎带）
    /// 就应放行，并保证新旧流都还能用。
    #[tokio::test]
    async fn 待确认流达256条时新开流等待而不是拆会话() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (srv, cli) = tokio::io::duplex(1024 * 1024);
        let mut acc = serve_with_timeouts(
            Box::pin(srv),
            Duration::from_millis(20),
            Duration::from_secs(3600),
            None,
        );
        let session = MuxSession::new(Box::pin(cli), None);
        let mut held = Vec::with_capacity(256);
        for i in 0..256 {
            let mut s = tokio::time::timeout(Duration::from_secs(2), session.open_stream())
                .await
                .unwrap_or_else(|_| panic!("第 {} 条流 open 超时", i + 1))
                .unwrap_or_else(|e| panic!("第 {} 条流 open 失败：{e}", i + 1));
            s.write_all(b"x").await.expect("写");
            let mut peer = tokio::time::timeout(Duration::from_secs(2), acc.accept())
                .await
                .unwrap_or_else(|_| panic!("第 {} 条流 accept 超时", i + 1))
                .unwrap_or_else(|| panic!("第 {} 条流前会话已关闭", i + 1));
            let mut b = [0u8; 1];
            peer.read_exact(&mut b).await.expect("服务端读");
            // 故意不回写：服务端只读不写时 ACK 不会随 DATA/WindowUpdate 捎带。
            held.push((s, peer));
        }

        // 第 257 条：待 ACK 流已满 256，yamux 应返回 Pending 等待，而不是错误。
        let session2 = session.clone();
        let mut opener = tokio::spawn(async move { session2.open_stream().await });
        assert!(
            tokio::time::timeout(Duration::from_millis(120), &mut opener)
                .await
                .is_err(),
            "257 次开流应等待对端 ACK（不能提前成功）"
        );
        // 对端在任意一条已接受流上写 1 字节：DATA 带 ACK，释放一个待 ACK 名额。
        held[0].1.write_all(b"a").await.expect("服务端写回 ACK");
        held[0].1.flush().await.expect("flush");
        let mut s257 = tokio::time::timeout(Duration::from_secs(2), opener)
            .await
            .expect("对端回 ACK 后第 257 次开流应完成")
            .expect("opener 任务 join 失败")
            .expect("第 257 次开流失败");

        // 新流可用，旧流也没有被拆。
        s257.write_all(b"y").await.expect("写新流");
        s257.flush().await.expect("flush");
        let mut peer257 = tokio::time::timeout(Duration::from_secs(2), acc.accept())
            .await
            .expect("应能 accept 第 257 条流")
            .expect("会话已关闭");
        let mut b = [0u8; 1];
        peer257.read_exact(&mut b).await.expect("读新流");
        assert_eq!(&b, b"y");
        held[0].0.write_all(b"b").await.expect("旧流仍可写");
        held[0].0.flush().await.expect("flush");
        let mut c = [0u8; 1];
        held[0].1.read_exact(&mut c).await.expect("旧流仍可读");
        assert_eq!(&c, b"b");

        drop((s257, peer257, held, session));
    }

    async fn send_yamux_ping_and_wait_for_pong(raw_peer: &mut tokio::io::DuplexStream, nonce: u32) {
        use tokio::io::AsyncWriteExt as _;

        let mut frame = [0u8; 12];
        frame[1] = 2; // Ping
        frame[8..12].copy_from_slice(&nonce.to_be_bytes());
        raw_peer.write_all(&frame).await.expect("写入 Yamux Ping");

        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                let (typ, flags, _, field) = read_yamux_frame(raw_peer)
                    .await
                    .expect("客户端关闭时未收到 Pong");
                if typ == 2 && flags & 0x2 != 0 && field == nonce {
                    break;
                }
            }
        })
        .await
        .expect("等待客户端 Pong 超时");
    }

    /// 客户端收到有效的 Yamux 控制帧后应重置保活计时，从而允许连接跨过旧判定点。
    #[tokio::test(start_paused = true)]
    async fn 客户端收到数据后重置保活静默计时() {
        let (client_io, mut raw_peer) = tokio::io::duplex(4096);
        let _session = MuxSession::new(
            Box::pin(client_io),
            Some(MuxKeepalive {
                tick: Duration::from_millis(10),
                deadline: Duration::from_millis(100),
            }),
        );
        tokio::task::yield_now().await;

        // 首帧到达时连接已接近原判定点；客户端必须记录收到该帧的时刻。
        tokio::time::advance(Duration::from_millis(80)).await;
        send_yamux_ping_and_wait_for_pong(&mut raw_peer, 0x1234_5678).await;

        // 已超过会话启动后的 100ms，但距刚收到的帧只有 80ms，第二个 Pong
        // 证明客户端仍在运行，且刚才收到的数据重置了静默计时。
        tokio::time::advance(Duration::from_millis(80)).await;
        send_yamux_ping_and_wait_for_pong(&mut raw_peer, 0x8765_4321).await;
    }

    /// 客户端长时间收不到对端数据时，应由保活看门狗结束会话。
    #[tokio::test(start_paused = true)]
    async fn 客户端保活看门狗关闭静默会话() {
        let (client_io, _raw_peer) = tokio::io::duplex(4096);
        let session = MuxSession::new(
            Box::pin(client_io),
            Some(MuxKeepalive {
                tick: Duration::from_millis(10),
                deadline: Duration::from_millis(100),
            }),
        );
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_millis(110)).await;
        tokio::task::yield_now().await;

        let result = tokio::time::timeout(Duration::from_secs(1), session.try_open_stream())
            .await
            .expect("客户端会话关闭后，开流请求应迅速结束");
        assert!(
            matches!(result, Err(MuxOpenError::SessionClosed)),
            "静默超时后应报告会话关闭"
        );
    }

    /// 关闭保活后，长时间静默不会结束客户端会话。
    #[tokio::test(start_paused = true)]
    async fn 客户端保活关闭时不判定静默() {
        let (client_io, mut raw_peer) = tokio::io::duplex(4096);
        let _session = MuxSession::new(Box::pin(client_io), None);
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(3600)).await;

        send_yamux_ping_and_wait_for_pong(&mut raw_peer, 0x1020_3040).await;
    }
}
