//! stcp / xtcp / sudp 的 **visitor**（接入方）实现。
//!
//! 与 provider 相反，visitor 不在公网暴露任何东西：它在**本地**监听一个端口，
//! 每来一个连接就新开一条到服务端的连接，用 `NewVisitorConn` 表明身份，
//! 校验通过后这条连接直接变成指向 provider 内网服务的通道。
//!
//! ```text
//! 本地程序 -> visitor(bind_addr:bind_port)
//!         -> [新建连接 + magic + NewVisitorConn{sk 签名}]
//!         -> frpx-server（校验 + 与 provider 工作连接配对）
//!         -> provider frpc -> provider 的 local_addr
//! ```
//!
//! 数据面随类型而变：
//! * `stcp` / `xtcp`：**TCP** 裸字节中继（xtcp 打洞失败时自动回退这条中继路径）；
//! * `sudp`：**UDP**。本地开一个 UDP socket，建一条持久 `NewVisitorConn` 工作连接，
//!   帧上跑 `UdpPacket` 消息，按访客地址复用本地回写 socket（与官方 SUDP 一致）。
//!
//! xtcp 会先尝试真 P2P（见 [`crate::p2p`]）：打洞成功则数据直连，
//! 失败自动回退到与 stcp 相同的中继路径。

use portable_atomic::{AtomicU64, Ordering};
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use frpx_common::{
    config::{ClientConfig, VisitorConfig},
    frp::{
        conn,
        conn::FrpConn,
        msg::{FrpMessage, UdpPacket},
        stream::BoxStream,
    },
    p2p::Transport,
    socket, util,
};
use tokio::{
    io::AsyncWriteExt,
    net::{TcpListener, TcpStream},
    sync::watch,
};
use tracing::{debug, info, warn};

use crate::{p2p, ClientSession};

/// 收到新的本地连接时，最多等待 15 秒供客户端重新连接。
async fn wait_session(
    session_rx: &mut watch::Receiver<Option<Arc<ClientSession>>>,
) -> Result<Arc<ClientSession>> {
    if let Some(session) = session_rx.borrow_and_update().clone() {
        return Ok(session);
    }
    tokio::time::timeout(Duration::from_secs(15), wait_session_forever(session_rx))
        .await
        .context("等待控制会话就绪超时")?
}

/// 常驻访问者在控制连接恢复后继续工作，客户端停止时结束等待。
async fn wait_session_forever(
    session_rx: &mut watch::Receiver<Option<Arc<ClientSession>>>,
) -> Result<Arc<ClientSession>> {
    loop {
        if let Some(session) = session_rx.borrow_and_update().clone() {
            return Ok(session);
        }
        session_rx
            .changed()
            .await
            .context("等待控制会话就绪时客户端已停止")?;
    }
}

/// `[virtualNet] mode = "official"` 的 `virtual_net` visitor 插件。
///
/// 官方插件没有本地监听端口：它用一条**常驻**的 STCP visitor 连接把
/// `destinationIP` 的主机路由挂到 TUN，并由 `vnet_wire` 的运行时收发
/// `[len][IP]` 帧。断线退避对齐官方 v0.72.1：正常关闭 10s；连续错误
/// 60s → 120s → 240s → 300s。
#[cfg(feature = "vnet")]
async fn run_official_virtual_net_visitor(
    mut session_rx: watch::Receiver<Option<Arc<ClientSession>>>,
    cfg: &VisitorConfig,
    identity: &WireIdentity,
) -> Result<()> {
    let runtime = crate::vnet_wire::current().ok_or_else(|| {
        anyhow::anyhow!(
            "virtual_net visitor [{}] 需要 official 模式运行时，但启动时没有启用；\
             请设置 [virtualNet] mode = \"official\" 并配置 virtualNet.address",
            cfg.name
        )
    })?;
    let dest: std::net::IpAddr = cfg.plugin_destination_ip.trim().parse().with_context(|| {
        format!(
            "visitor [{}] 的 virtual_net destinationIP 不是合法 IP：{:?}",
            cfg.name, cfg.plugin_destination_ip
        )
    })?;
    let mut consecutive_errors: u32 = 0;
    loop {
        let session = wait_session_forever(&mut session_rx).await?;
        let target = visitor_target(cfg, &identity.current_user());
        let use_encryption = cfg.transport.use_encryption || session.link.cfg.use_encryption;
        let use_compression = cfg.transport.use_compression || session.link.cfg.use_compression;
        let result = async {
            let stream = session.link.connect().await?;
            let (stream, leftover) = conn::client_visitor_conn_with_transport(
                stream,
                session.link.wire,
                &session.run_id,
                &target,
                &cfg.secret_key,
                use_encryption,
                use_compression,
                session.link.v1_max_msg_len(),
            )
            .await
            .with_context(|| {
                format!(
                    "virtual_net visitor [{}] 接入 {target} 失败（密钥不对、user 不在 allow_users、或 provider 未注册？）",
                    cfg.name
                )
            })?;
            let stream: BoxStream = if leftover.is_empty() {
                stream
            } else {
                Box::pin(frpx_common::frp::stream::PrefixedStream::new(
                    leftover, stream,
                ))
            };
            runtime.run_visitor(&cfg.name, dest, stream).await
        }
        .await;
        match result {
            Ok(crate::vnet_wire::ConnEnd::Shutdown) => return Ok(()),
            Ok(crate::vnet_wire::ConnEnd::Eof) => {
                consecutive_errors = 0;
                let delay = crate::vnet_wire::visitor_retry_delay(0);
                debug!(
                    visitor = %cfg.name,
                    destination_ip = %dest,
                    delay = ?delay,
                    "VirtualNet(official) visitor 连接正常结束，按官方间隔重连"
                );
                tokio::time::sleep(delay).await;
            }
            Err(e) => {
                consecutive_errors = consecutive_errors.saturating_add(1);
                let delay = crate::vnet_wire::visitor_retry_delay(consecutive_errors);
                warn!(
                    visitor = %cfg.name,
                    destination_ip = %dest,
                    errors = consecutive_errors,
                    delay = ?delay,
                    "VirtualNet(official) visitor 连接中断：{e:#}"
                );
                tokio::time::sleep(delay).await;
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 本地 visitor 注册表（对应上游 `InternalListener` + `TransferConn`）
// ---------------------------------------------------------------------------
//
// 上游 xtcp visitor 在 P2P 失败时调用 `helper.TransferConn(fallbackTo, userConn)`，
// 把已 accept 的本地用户连接交给**同一 frpc 进程内**同名的另一个 visitor
// （通常是 `stcp`，且它配了 `bindPort = -1` 只做回退目标）。官方 frps 只为
// stcp / sudp 建 visitor listener，直接对 xtcp 名字发 `NewVisitorConn` 会得到
// "custom listener doesn't exist"，所以本地转交是唯一可用的回退方式。
//
// 这里用进程级注册表实现等价语义：每个 `visitor::run` 启动时登记自己的配置
// 与算好的线上目标名；回退时查到目标后，直接把同一条 `TcpStream` 交给该
// visitor 的 `handle_user`（等价于它的内部 accept）。无需额外内部端口。

#[derive(Clone)]
struct LocalVisitor {
    cfg: VisitorConfig,
    /// 已按 serverUser / 顶层 user 拼好的线上全名。
    target: String,
}

/// visitor 线上目标名使用的身份来源。
///
/// visitor 是进程级的，可能在登录之前就启动：OIDC 身份要等 `LoginResp.user`
/// 回显、登录插件还会改写 `user`。启动时把 `cfg.wire_user()` 拍成 `Arc<String>`
/// 会让这些 visitor 永久用旧身份拼目标名。生产路径持有共享的 `ClientConfig`，
/// 在每条连接 / fallback 查表时现取 `cfg.wire_user()`；单测仍可用固定字符串。
#[derive(Clone)]
pub enum WireIdentity {
    Fixed(Arc<String>),
    Config(Arc<ClientConfig>),
}

impl WireIdentity {
    /// 当前生效的线上身份前缀（`serverUser` 非空时由调用方另行覆盖）。
    pub fn current_user(&self) -> String {
        match self {
            Self::Fixed(user) => user.as_str().to_string(),
            Self::Config(cfg) => cfg.wire_user(),
        }
    }
}

impl From<Arc<String>> for WireIdentity {
    fn from(user: Arc<String>) -> Self {
        Self::Fixed(user)
    }
}

impl From<Arc<ClientConfig>> for WireIdentity {
    fn from(cfg: Arc<ClientConfig>) -> Self {
        Self::Config(cfg)
    }
}

/// 某条 visitor 当前应访问的线上目标名：`serverUser` 优先，否则用当前的
/// `wire_user()`（登录后是服务端回显的生效身份，而非启动时快照）。
fn visitor_target(cfg: &VisitorConfig, wire_user: &str) -> String {
    let prefix_user = if cfg.server_user.is_empty() {
        wire_user
    } else {
        cfg.server_user.as_str()
    };
    util::add_user_prefix(prefix_user, &cfg.server_name)
}

fn local_visitors() -> &'static Mutex<HashMap<String, LocalVisitor>> {
    static VISITORS: OnceLock<Mutex<HashMap<String, LocalVisitor>>> = OnceLock::new();
    VISITORS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn register_local_visitor(cfg: &VisitorConfig) {
    // 只按 visitor 名登记（配置校验保证 `[[visitors]].name` 不重复）；target
    // 在查表时按当时的 wire_user 现算，登录回写 / 插件改写后自然跟上。
    local_visitors()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(
            cfg.name.clone(),
            LocalVisitor {
                cfg: cfg.clone(),
                target: String::new(),
            },
        );
}

/// 查找本地 fallback visitor；短暂等待启动竞态（main 里各 visitor 是并发 spawn 的）。
async fn lookup_local_visitor(user: &str, name: &str) -> Result<LocalVisitor> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    loop {
        if let Some(mut v) = local_visitors()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(name)
            .cloned()
        {
            v.target = visitor_target(&v.cfg, user);
            return Ok(v);
        }
        if tokio::time::Instant::now() >= deadline {
            bail!(
                "fallbackTo 指向的本地 visitor [{name}] 不存在（本客户端的 [[visitors]] 里需要有这个 name）"
            );
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

// ---------------------------------------------------------------------------
// 后台 P2P 隧道：与上游 `XTCPVisitor` 的 TunnelSession 对齐
// ---------------------------------------------------------------------------
//
// 上游 `handleConn` 只把 `fallbackTimeoutMs` 套在 `openTunnel`（等一条可用
// 隧道）上；真正的 `makeNatHole` 由 `processTunnelStartEvents` 在独立 goroutine
// 里跑，建好的 TunnelSession 留着给后续连接 `OpenConn` 复用。
//
// 原先这里把整段 `try_punch_as_visitor`（STUN + NatHole + MakeHole + QUIC 握手）
// 塞进 `timeout(fallbackTimeoutMs, …)`：默认 1s 一到就把打洞 future 取消，
// 什么也没留下，下一条连接再从 STUN 重来 ⇒ 带 `fallbackTo` 时 P2P 永远不成功。
//
// 现在由 [`TunnelManager`] 在独立任务里建隧道；等待者只等 `fallbackTimeoutMs`。
// 超时后打洞继续跑，建好的会话存进 `Ready`，下一条连接直接 `open_stream` 复用。

/// 一次 `open_stream` 失败的两类语义。
enum TunnelOpenError {
    /// 会话本身仍健康，只是本会话的并发 stream 配额已满（如 KCP+yamux 的
    /// 4096 软上限）。旧会话上的活跃流继续可用，只需再建一条新隧道。
    Full,
    /// 会话真的失效（连接断开 / 打洞通道损坏），需要作废并重建。
    Failed(anyhow::Error),
}

/// 一条可在其上反复开流的 P2P 隧道会话（`P2PSession` 的 trait object 版本）。
trait TunnelSession: Send + Sync {
    fn open_stream(
        &self,
    ) -> Pin<Box<dyn Future<Output = std::result::Result<BoxStream, TunnelOpenError>> + Send + '_>>;
}

impl TunnelSession for p2p::P2PSession {
    fn open_stream(
        &self,
    ) -> Pin<Box<dyn Future<Output = std::result::Result<BoxStream, TunnelOpenError>> + Send + '_>>
    {
        Box::pin(async move {
            match p2p::P2PSession::open_stream(self).await {
                Ok(stream) => Ok(stream),
                // KCP+yamux 的"会话已满"不是故障：旧会话上的活跃流仍然可用。
                Err(e) if p2p::is_session_full_error(&e) => Err(TunnelOpenError::Full),
                Err(e) => Err(TunnelOpenError::Failed(e)),
            }
        })
    }
}

type PunchFuture = Pin<Box<dyn Future<Output = Result<Arc<dyn TunnelSession>>> + Send>>;
type PunchFn = Arc<dyn Fn() -> PunchFuture + Send + Sync>;

/// 管理键：`(user, visitor name, target, secret_key, route generation,
/// effective protocol, disableAssistedAddrs)`。
///
/// **不能拿 `run_id` 当会话代号**：控制连接重连时客户端会把上次的 `run_id`
/// 原样带回去，服务端也沿用同一个值（官方 frpc/frps 的"替换旧会话"语义）。
/// 但重连后 `P2PRoute` / `PunchBus` 已经是新建的一整套，旧 manager 手里的
/// `PunchBus` 接收端早随旧控制连接没了。按 [`p2p::P2PRoute::generation`]
/// 做键，才能保证新会话一定拿到新 manager；会话结束时还会按代号清理。
///
/// 仅改 visitor 配置的 reload 不会重建控制会话（route generation 不变），
/// 却可能改 `protocol` / `natTraversal.disableAssistedAddrs`；它们决定
/// manager 里的 punch 闭包。把实际生效值也编进键，reload 后才会换用新
/// punch，而不是复用旧 manager。
type TunnelKey = (String, String, String, String, u64, u8, bool);

/// 打洞失败后的最短重试间隔。
///
/// 配了 `fallbackTo` 时 `acquire` 在 `fallbackTimeoutMs` 内会反复重试；若每次
/// 失败都立刻开下一轮，一个瞬时拒绝（例如 provider 还没上线）就能在 1 秒内
/// 往控制连接灌上千个 `NatHoleVisitor`。固定 500ms 退避与上游 `openTunnel`
/// 的轮询节奏一致。
const FAILED_RETRY_BACKOFF: Duration = Duration::from_millis(500);

enum TunnelState {
    Idle,
    Connecting {
        generation: u64,
    },
    Ready {
        generation: u64,
        session: Arc<dyn TunnelSession>,
    },
    Failed {
        error: String,
        /// 下一次允许开始打洞的时刻（失败后 500ms）。
        retry_at: tokio::time::Instant,
    },
}

enum AcquireNext {
    Ready(Arc<dyn TunnelSession>),
    Wait,
    Start(u64),
    Fail(String),
    TimedOut,
    /// 打洞刚失败，等退避到点（或超时）后把 `Failed` 还原成 `Idle`。
    RetryAt(tokio::time::Instant),
}

/// 单个 `(visitor, target, 会话)` 的后台 P2P 隧道状态机。
///
/// 同一时刻最多一个打洞任务；成功后进入 `Ready` 并可被任意多个连接反复
/// `open_stream`（官方 QUIC 多流 / KCP+yamux）；若开流失败则视为会话死亡、
/// 回到 `Idle` 并在剩余时限内重建。
struct TunnelManager {
    punch: PunchFn,
    state: Mutex<TunnelState>,
    /// 每次状态变化 `send_replace(generation)`，唤醒等待中的连接。
    changed: watch::Sender<u64>,
    next_generation: AtomicU64,
    /// 已启动的打洞次数（`keepTunnelOpen` 用于判断一次 acquire 是否真的触发了
    /// 新的 makeNatHole，从而套用官方 10s 最小间隔）。
    attempts: AtomicU64,
    /// 最近一次 makeNatHole 开始时刻。
    last_attempt_started: Mutex<Option<tokio::time::Instant>>,
}

impl TunnelManager {
    fn new(punch: PunchFn) -> Self {
        let (changed, _rx) = watch::channel(0u64);
        Self {
            punch,
            state: Mutex::new(TunnelState::Idle),
            changed,
            next_generation: AtomicU64::new(0),
            attempts: AtomicU64::new(0),
            last_attempt_started: Mutex::new(None),
        }
    }

    fn timeout_error(timeout: Option<Duration>) -> anyhow::Error {
        match timeout {
            Some(limit) => anyhow::anyhow!(
                "P2P 打洞超过 {} ms 仍未成功（fallbackTimeoutMs）",
                limit.as_millis()
            ),
            None => anyhow::anyhow!("P2P 隧道建立失败"),
        }
    }

    fn next_generation(&self) -> u64 {
        self.next_generation.fetch_add(1, Ordering::SeqCst) + 1
    }

    fn attempt_count(&self) -> u64 {
        self.attempts.load(Ordering::SeqCst)
    }

    fn last_attempt_started(&self) -> Option<tokio::time::Instant> {
        *self
            .last_attempt_started
            .lock()
            .unwrap_or_else(|e| e.into_inner())
    }

    /// 等一条可用隧道并在其上开一条流。
    ///
    /// * `timeout = Some(limit)`（配了 `fallbackTo`）：最多等 `limit`；超时把
    ///   打洞留给后台继续，返回带 `fallbackTimeoutMs` 字样的错误让调用方回退。
    ///   期限内某次打洞失败会**退避 500ms** 再试（与上游 `openTunnel` 的轮询
    ///   节奏一致）；所有等待者都受这个退避门控，不会在瞬时失败时把控制通道
    ///   刷出上千个 `NatHoleVisitor`。
    /// * `timeout = None`（没配 fallback）：等首次打洞的结果，失败即返回该错误；
    ///   但 `Failed` 不再是永久缓存 —— 下一次 `acquire` 会在退避后重新打洞。
    async fn acquire(self: &Arc<Self>, timeout: Option<Duration>) -> Result<BoxStream> {
        let deadline = timeout.map(|d| tokio::time::Instant::now() + d);
        // 本次 acquire 是否等过某次 Connecting：等来的 Failed 就是本次调用的
        // 结果（无 fallback 时直接返回错误，而不是原地无限重打）；一进来就
        // 看到 Failed 的，则是"上一次失败留下的、可按退避重试的状态"。
        let mut waited_for: Option<u64> = None;
        loop {
            // 先订阅再查状态：状态变化与 changed 通知都在 state 锁内/之后发生，
            // 不会漏唤醒。
            let changed = self.changed.subscribe();
            let now = tokio::time::Instant::now();
            let next = {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                match &*st {
                    TunnelState::Ready { session, .. } => AcquireNext::Ready(Arc::clone(session)),
                    TunnelState::Connecting { generation } => {
                        waited_for = Some(*generation);
                        AcquireNext::Wait
                    }
                    TunnelState::Failed { error, retry_at } => {
                        if waited_for.is_some() && timeout.is_none() {
                            // 本次调用就是等这次失败的人：把错误交回去（调用方
                            // 会回退中继）。状态保持 Failed，下一条连接来重试。
                            AcquireNext::Fail(error.clone())
                        } else if deadline.is_some_and(|d| now >= d) {
                            AcquireNext::TimedOut
                        } else if now < *retry_at {
                            AcquireNext::RetryAt(*retry_at)
                        } else {
                            let generation = self.next_generation();
                            *st = TunnelState::Connecting { generation };
                            waited_for = Some(generation);
                            AcquireNext::Start(generation)
                        }
                    }
                    TunnelState::Idle => {
                        if deadline.is_some_and(|d| now >= d) {
                            AcquireNext::TimedOut
                        } else {
                            let generation = self.next_generation();
                            *st = TunnelState::Connecting { generation };
                            waited_for = Some(generation);
                            AcquireNext::Start(generation)
                        }
                    }
                }
            };

            match next {
                AcquireNext::Ready(session) => {
                    waited_for = None;
                    let opened = match deadline {
                        Some(d) => match tokio::time::timeout_at(d, session.open_stream()).await {
                            Ok(r) => r,
                            Err(_) => {
                                self.invalidate(&session);
                                return Err(Self::timeout_error(timeout));
                            }
                        },
                        None => session.open_stream().await,
                    };
                    match opened {
                        Ok(stream) => return Ok(stream),
                        Err(TunnelOpenError::Full) => {
                            // 会话仍健康，只是并发 stream 到了软上限：把它从缓存
                            // 入口换下（旧会话上的活跃流由 MuxSession 驱动继续
                            // 服务到结束），立刻打一条新隧道。不进入 Failed 的
                            // 500ms 退避，否则下一个连接只会白白超时回退。
                            debug!("缓存的 P2P 隧道并发 stream 已满，保留活跃流并新建隧道");
                            self.invalidate(&session);
                            if deadline.is_some_and(|d| tokio::time::Instant::now() >= d) {
                                return Err(Self::timeout_error(timeout));
                            }
                        }
                        Err(TunnelOpenError::Failed(e)) => {
                            debug!(error = %e, "复用的 P2P 隧道已失效，准备重新建立");
                            self.invalidate(&session);
                            if deadline.is_some_and(|d| tokio::time::Instant::now() >= d) {
                                return Err(Self::timeout_error(timeout));
                            }
                        }
                    }
                }
                AcquireNext::Start(generation) => {
                    self.spawn_attempt(generation);
                    if !wait_changed(changed, deadline).await {
                        return Err(Self::timeout_error(timeout));
                    }
                }
                AcquireNext::Wait => {
                    if !wait_changed(changed, deadline).await {
                        return Err(Self::timeout_error(timeout));
                    }
                }
                AcquireNext::Fail(error) => return Err(anyhow::anyhow!(error)),
                AcquireNext::TimedOut => return Err(Self::timeout_error(timeout)),
                AcquireNext::RetryAt(retry_at) => {
                    // 退避到点或本次截止时间，先到者唤醒。多个等待者会一起
                    // 醒来，但下面只有一个人能把 Failed 清成 Idle 并抢到
                    // Connecting —— 下一次打洞因此被"门控"为每 500ms 至多一次。
                    let wake = deadline.map_or(retry_at, |d| retry_at.min(d));
                    tokio::time::sleep_until(wake).await;
                    if deadline.is_some_and(|d| tokio::time::Instant::now() >= d) {
                        return Err(Self::timeout_error(timeout));
                    }
                    let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                    if matches!(
                        &*st,
                        TunnelState::Failed { retry_at: r, .. }
                            if *r <= tokio::time::Instant::now()
                    ) {
                        *st = TunnelState::Idle;
                    }
                }
            }
        }
    }

    /// 在独立后台任务里跑一次完整打洞；**不随等待者超时取消**。
    fn spawn_attempt(self: &Arc<Self>, generation: u64) {
        self.attempts.fetch_add(1, Ordering::SeqCst);
        *self
            .last_attempt_started
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(tokio::time::Instant::now());
        let punch = Arc::clone(&self.punch);
        let this = Arc::clone(self);
        tokio::spawn(async move {
            let result = punch().await;
            this.finish(generation, result);
        });
    }

    fn finish(&self, generation: u64, result: Result<Arc<dyn TunnelSession>>) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if !matches!(&*st, TunnelState::Connecting { generation: g } if *g == generation) {
            return;
        }
        match result {
            Ok(session) => {
                *st = TunnelState::Ready {
                    generation,
                    session,
                }
            }
            Err(e) => {
                *st = TunnelState::Failed {
                    error: format!("{e:#}"),
                    retry_at: tokio::time::Instant::now() + FAILED_RETRY_BACKOFF,
                }
            }
        }
        drop(st);
        self.changed.send_replace(generation);
    }

    /// 把开流失败/已满的那条 `Ready` 会话摘掉（只摘自己试过的那条，别误伤新会话）。
    ///
    /// 摘掉只是不再把它当作缓存入口。KCP+yamux 的 `MuxSession` 驱动在所有
    /// 句柄释放后仍会把已经交出去的流服务到结束，所以旧会话上的活跃 relay
    /// 不会因为这里换下缓存而断开；新连接会走新打的隧道。
    fn invalidate(&self, session: &Arc<dyn TunnelSession>) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let TunnelState::Ready {
            generation,
            session: current,
        } = &*st
        {
            if Arc::ptr_eq(current, session) {
                let generation = *generation;
                *st = TunnelState::Idle;
                drop(st);
                self.changed.send_replace(generation);
            }
        }
    }
}

async fn wait_changed(
    mut changed: watch::Receiver<u64>,
    deadline: Option<tokio::time::Instant>,
) -> bool {
    match deadline {
        Some(d) => tokio::time::timeout_at(d, changed.changed()).await.is_ok(),
        None => changed.changed().await.is_ok(),
    }
}

fn tunnel_managers() -> &'static Mutex<HashMap<TunnelKey, Arc<TunnelManager>>> {
    static MANAGERS: OnceLock<Mutex<HashMap<TunnelKey, Arc<TunnelManager>>>> = OnceLock::new();
    MANAGERS.get_or_init(|| Mutex::new(HashMap::new()))
}

#[cfg(test)]
static TEST_PUNCH: Mutex<Option<PunchFn>> = Mutex::new(None);

#[cfg(test)]
fn set_test_punch(f: Option<PunchFn>) {
    *TEST_PUNCH.lock().unwrap_or_else(|e| e.into_inner()) = f;
}

fn production_punch(
    route: &Arc<p2p::P2PRoute>,
    target: &str,
    secret_key: &str,
    protocol: Transport,
    disable_assisted_addrs: bool,
) -> PunchFn {
    let route = Arc::clone(route);
    let target = target.to_string();
    let secret_key = secret_key.to_string();
    Arc::new(move || {
        let route = Arc::clone(&route);
        let target = target.clone();
        let secret_key = secret_key.clone();
        Box::pin(async move {
            let session = p2p::try_punch_session_as_visitor(
                &route,
                &target,
                &secret_key,
                Some(protocol),
                disable_assisted_addrs,
            )
            .await?;
            Ok(Arc::new(session) as Arc<dyn TunnelSession>)
        })
    })
}

/// 取（或新建）该 visitor/target 在当前 P2P 会话里的隧道管理器。
fn tunnel_manager_for(
    route: &Arc<p2p::P2PRoute>,
    cfg: &VisitorConfig,
    user: &str,
    target: &str,
) -> Arc<TunnelManager> {
    // 官方 `protocol` 显式配置时覆盖 FrpX 顶层 `xtcp_transport`；留空仍按
    // `xtcp_transport`（两者默认都是 quic）。`disableAssistedAddrs` 透传给
    // 官方 NatHole Prepare（私有 RTNL 路径无 assisted addresses）。
    let protocol = p2p::visitor_effective_transport(cfg, route.transport);
    let disable_assisted_addrs = cfg.nat_traversal.disable_assisted_addrs;
    #[cfg(test)]
    let punch = TEST_PUNCH
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
        .unwrap_or_else(|| {
            production_punch(
                route,
                target,
                &cfg.secret_key,
                protocol,
                disable_assisted_addrs,
            )
        });
    #[cfg(not(test))]
    let punch = production_punch(
        route,
        target,
        &cfg.secret_key,
        protocol,
        disable_assisted_addrs,
    );

    tunnel_manager_for_with_punch(route, cfg, user, target, punch)
}

/// [`tunnel_manager_for`] 的可注入打洞版本（测试与生产共用同一套缓存逻辑）。
fn tunnel_manager_for_with_punch(
    route: &Arc<p2p::P2PRoute>,
    cfg: &VisitorConfig,
    user: &str,
    target: &str,
    punch: PunchFn,
) -> Arc<TunnelManager> {
    // visitor-only reload 保持同一个 route generation，但可能把协议从
    // quic 改成 kcp，或改 disableAssistedAddrs；这两项生效值必须参与缓存
    // 键，否则 reload 后的新 punch 闭包永远不会被用到。
    let protocol = p2p::visitor_effective_transport(cfg, route.transport);
    let disable_assisted_addrs = cfg.nat_traversal.disable_assisted_addrs;
    let key: TunnelKey = (
        user.to_string(),
        cfg.name.clone(),
        target.to_string(),
        cfg.secret_key.clone(),
        route.generation,
        protocol.to_u8(),
        disable_assisted_addrs,
    );
    let mut map = tunnel_managers().lock().unwrap_or_else(|e| e.into_inner());
    // 同一 visitor/target 旧控制会话（route generation 不同）或 reload 改了
    // 协议/assisted-address 调优的 manager 不再复用；顺手从表里摘掉，避免
    // 反复重连或 reload 导致表无限增长（已在途的 Arc 不受影响）。
    map.retain(|k, _| {
        !(k.0 == key.0
            && k.1 == key.1
            && k.2 == key.2
            && k.3 == key.3
            && (k.4 != key.4 || k.5 != key.5 || k.6 != key.6))
    });
    if let Some(existing) = map.get(&key) {
        return Arc::clone(existing);
    }

    let manager = Arc::new(TunnelManager::new(punch));
    map.insert(key, Arc::clone(&manager));
    manager
}

/// 控制会话结束时调用：丢掉该 [`p2p::P2PRoute::generation`] 名下的所有 manager。
///
/// 在途的打洞任务仍持有自己的 `Arc<TunnelManager>`（会自然跑完或超时），但
/// 不会再被之后的连接取到；重连后的新 `P2PRoute` 自带新代号，必定重建。
pub(crate) fn clear_tunnel_managers(generation: u64) {
    tunnel_managers()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .retain(|k, _| k.4 != generation);
}

/// 一个 visitor 的外围任务集合（目前只有 `keepTunnelOpen` worker）。
///
/// 这些 worker 以前是 fire-and-forget 的 `tokio::spawn`，`main` 只跟踪外层
/// `visitor::run` 的 `JoinHandle`：reload/移除时 abort 外层任务并不会结束
/// worker（它仍持有 `session_rx` 和旧目标，继续打洞/重试）。现在 `run` 把
/// 每个附属任务的 `JoinHandle` 登记到这里，`main` 的 visitor 任务集合一并
/// 持有它并在 reload 时 `abort` + `await`；即使外层任务在清理前就被取消，
/// `Drop` 也会兜底 abort 尚未停止的 worker。
#[derive(Default)]
pub(crate) struct VisitorAuxTasks {
    handles: Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl VisitorAuxTasks {
    fn spawn(&self, fut: impl Future<Output = ()> + Send + 'static) {
        let handle = tokio::spawn(fut);
        self.handles
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(handle);
    }

    /// abort 并等待本 visitor 的所有附属任务真正退出。
    pub(crate) async fn stop_all(&self) {
        let handles: Vec<_> = {
            let mut guard = self.handles.lock().unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *guard)
        };
        for handle in &handles {
            handle.abort();
        }
        for handle in handles {
            let _ = handle.await;
        }
    }
}

impl Drop for VisitorAuxTasks {
    fn drop(&mut self) {
        for handle in self
            .handles
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain(..)
        {
            handle.abort();
        }
    }
}

// ---------------------------------------------------------------------------
// keepTunnelOpen：后台保活 + 重试令牌桶（对齐官方 XTCPVisitor）
// ---------------------------------------------------------------------------

/// 官方 `processTunnelStartEvents`：两次 makeNatHole 开始时刻的最小间隔。
const KEEP_TUNNEL_MIN_ATTEMPT_GAP: Duration = Duration::from_secs(10);

type KeepAlivePunchFactory = Arc<dyn Fn(&Arc<p2p::P2PRoute>, &str) -> PunchFn + Send + Sync>;

/// 官方 `rate.NewLimiter(rate.Every(time.Hour/MaxRetriesAnHour), MaxRetriesAnHour)`
/// 的等价令牌桶：初始满桶，按 `burst / hour` 的速率回填，每次重试取一个令牌。
struct RetryLimiter {
    tokens: f64,
    burst: f64,
    rate_per_sec: f64,
    last: tokio::time::Instant,
}

impl RetryLimiter {
    fn new(interval: Duration, burst: u32) -> Self {
        let burst = f64::from(burst.max(1));
        let rate_per_sec = 1.0 / interval.as_secs_f64();
        Self {
            tokens: burst,
            burst,
            rate_per_sec,
            last: tokio::time::Instant::now(),
        }
    }

    fn hourly(max_per_hour: u32) -> Self {
        let max = max_per_hour.max(1);
        Self::new(Duration::from_secs_f64(3600.0 / f64::from(max)), max)
    }

    /// 消费一个重试令牌；余额不足时返回需要等待的时长（并记下这次预扣）。
    fn take_or_delay(&mut self) -> Duration {
        let now = tokio::time::Instant::now();
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.tokens = (self.tokens + elapsed * self.rate_per_sec).min(self.burst);
        self.last = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            return Duration::ZERO;
        }
        let deficit = 1.0 - self.tokens;
        let wait = Duration::from_secs_f64(deficit / self.rate_per_sec);
        self.tokens = 0.0;
        // 等待结束后令牌恰好补满并被本次消费；把 last 推进到等待终点，
        // 避免下一次调用把等待期间的回填重复记账。
        self.last = now + wait;
        wait
    }
}

/// 官方 `keepTunnelOpenWorker` 的入口（`run` 在 `keepTunnelOpen = true` 时
/// spawn，并把 `JoinHandle` 登记到 [`VisitorAuxTasks`] 供 reload 回收）。
fn spawn_keep_tunnel_open(
    session_rx: watch::Receiver<Option<Arc<ClientSession>>>,
    cfg: VisitorConfig,
    identity: WireIdentity,
    aux: &VisitorAuxTasks,
) {
    let factory_cfg = cfg.clone();
    let make_punch: KeepAlivePunchFactory = Arc::new(move |route, target| {
        #[cfg(test)]
        if let Some(punch) = TEST_PUNCH.lock().unwrap_or_else(|e| e.into_inner()).clone() {
            return punch;
        }
        let protocol = p2p::visitor_effective_transport(&factory_cfg, route.transport);
        production_punch(
            route,
            target,
            &factory_cfg.secret_key,
            protocol,
            factory_cfg.nat_traversal.disable_assisted_addrs,
        )
    });
    aux.spawn(keep_tunnel_open_worker(
        session_rx,
        cfg,
        identity,
        make_punch,
        KEEP_TUNNEL_MIN_ATTEMPT_GAP,
    ));
}

fn current_route_generation(
    session_rx: &watch::Receiver<Option<Arc<ClientSession>>>,
) -> Option<u64> {
    session_rx
        .borrow()
        .as_ref()
        .and_then(|session| session.p2p.as_ref())
        .map(|route| route.generation)
}

/// `keepTunnelOpen` 后台任务：主动打洞 + 每个 `minRetryInterval` 探测一次；
/// 失败后按 `maxRetriesAnHour` 令牌桶等待，且相邻真实打洞至少隔 10 秒。
///
/// 与官方不同的是：会话重连后 FrpX 的 `P2PRoute` 会换代，这里会丢弃旧 manager
/// 并在新 route 上重新主动打洞（官方 visitor 随 frpc 重启）。
async fn keep_tunnel_open_worker(
    mut session_rx: watch::Receiver<Option<Arc<ClientSession>>>,
    cfg: VisitorConfig,
    identity: WireIdentity,
    make_punch: KeepAlivePunchFactory,
    min_attempt_gap: Duration,
) {
    let min_interval = cfg.effective_min_retry_interval();
    let max_retries = cfg.effective_max_retries_an_hour();
    let mut limiter = RetryLimiter::hourly(max_retries);
    let mut generation: Option<u64> = None;
    let mut manager: Option<Arc<TunnelManager>> = None;

    loop {
        // 等一个带 P2P route 的当前控制会话；没有 route（未启用 p2p）时按
        // minRetryInterval 轮询，会话重连后自动恢复。
        let route = loop {
            let current = session_rx.borrow().clone();
            if let Some(route) = current.as_ref().and_then(|session| session.p2p.clone()) {
                break route;
            }
            tokio::select! {
                changed = session_rx.changed() => {
                    if changed.is_err() {
                        return;
                    }
                }
                _ = tokio::time::sleep(min_interval) => {}
            }
        };

        if generation != Some(route.generation) || manager.is_none() {
            generation = Some(route.generation);
            let wire_user = identity.current_user();
            let target = visitor_target(&cfg, &wire_user);
            let punch = make_punch(&route, &target);
            let mgr = tunnel_manager_for_with_punch(&route, &cfg, &wire_user, &target, punch);
            manager = Some(Arc::clone(&mgr));
            limiter = RetryLimiter::hourly(max_retries);

            // 官方启动时先 `startTunnelCh <- struct{}{}`：主动打洞，不等本地
            // 连接。初始尝试不消耗重试令牌（官方只在 ticker 里 getTunnelConn
            // 失败时才 retryLimiter.Wait）。
            match mgr.acquire(None).await {
                Ok(stream) => drop(stream),
                Err(e) => warn!(visitor = %cfg.name, "keepTunnelOpen 初始打洞失败：{e:#}"),
            }
            if current_route_generation(&session_rx) != generation {
                manager = None;
                continue;
            }
        }

        let Some(mgr) = manager.clone() else {
            continue;
        };

        // 等 minRetryInterval；期间控制会话换代则回外层重建 manager。
        let tick = tokio::time::sleep(min_interval);
        tokio::pin!(tick);
        let mut superseded = false;
        loop {
            tokio::select! {
                _ = &mut tick => break,
                changed = session_rx.changed() => {
                    if changed.is_err() {
                        return;
                    }
                    if current_route_generation(&session_rx) != generation {
                        superseded = true;
                        break;
                    }
                }
            }
        }
        if superseded {
            manager = None;
            continue;
        }

        // 对应官方 ticker 里的 `getTunnelConn`：Ready 会话开一条流（随后关闭）；
        // 没有会话或会话失效时触发新打洞。失败计入重试令牌桶。
        let attempts_before = mgr.attempt_count();
        let result = mgr.acquire(None).await;
        let attempted = mgr.attempt_count() != attempts_before;
        match result {
            Ok(stream) => drop(stream),
            Err(e) => {
                warn!(visitor = %cfg.name, "keepTunnelOpen 探测失败：{e:#}");
                let mut delay = limiter.take_or_delay();
                if attempted {
                    if let Some(started) = mgr.last_attempt_started() {
                        // 官方 processTunnelStartEvents 保证相邻 makeNatHole 至少
                        // 间隔 10s；重试很快失败时这里补足剩余时间。
                        let remaining = (started + min_attempt_gap)
                            .saturating_duration_since(tokio::time::Instant::now());
                        delay = delay.max(remaining);
                    }
                }
                if !delay.is_zero() {
                    let wait = tokio::time::sleep(delay);
                    tokio::pin!(wait);
                    loop {
                        tokio::select! {
                            _ = &mut wait => break,
                            changed = session_rx.changed() => {
                                if changed.is_err() {
                                    return;
                                }
                                if current_route_generation(&session_rx) != generation {
                                    manager = None;
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// 启动一个 visitor：在配置的地址上监听，直到监听失败或进程退出。
///
/// 本地监听是**进程级**的（跨重连只绑一次）；具体用哪条控制会话，
/// 每个本地连接到来时从 `session_rx` 里取当前有效的那一份。
pub async fn run<U: Into<WireIdentity>>(
    session_rx: watch::Receiver<Option<Arc<ClientSession>>>,
    cfg: VisitorConfig,
    user: U,
    dns_server: String,
) -> Result<()> {
    let aux = Arc::new(VisitorAuxTasks::default());
    let result = run_inner(session_rx, cfg, user, dns_server, &aux).await;
    // 裸 `run` 没有调用方继续持有 `aux`：即使 bindPort <= 0 的 keepalive
    // worker 已登记，这里返回后 aux 也会被 drop，所以显式 stop_all（被 abort
    // 时则由 `Drop` 兜底 abort）——不会留下无人跟踪的 detached worker。
    // main 走 run_tracked，由 VisitorTask 持有 aux 直到 reload/移除。
    aux.stop_all().await;
    result
}

/// 与 [`run`] 相同，但把 `keepTunnelOpen` 等附属任务的 `JoinHandle` 登记到
/// 调用方持有的 `aux`：main 在 reload/移除时先 abort/await 外层任务，再调用
/// [`VisitorAuxTasks::stop_all`] abort/await worker，确保旧 worker 不会在
/// visitor 重载后继续打洞。
pub(crate) async fn run_tracked<U: Into<WireIdentity>>(
    session_rx: watch::Receiver<Option<Arc<ClientSession>>>,
    cfg: VisitorConfig,
    user: U,
    dns_server: String,
    aux: Arc<VisitorAuxTasks>,
) -> Result<()> {
    let keep_aux = is_keepalive_only_visitor(&cfg);
    let result = run_inner(session_rx, cfg, user, dns_server, &aux).await;
    // bindPort <= 0 且 keepTunnelOpen 的 xtcp visitor 在 run_inner 里登记
    // worker 后立即返回（没有 listener 要等）；worker 仍登记在 aux 中，由
    // main 的 VisitorTask 持有，直到 reload/移除时 stop_all。其余返回路径
    // （校验失败、监听错误、监听循环结束）都当场停掉 worker。
    if result.is_err() || !keep_aux {
        aux.stop_all().await;
    }
    result
}

/// `bindPort <= 0` 且开启 `keepTunnelOpen` 的 xtcp visitor：没有本地 listener
/// 可等，运行期由保活 worker 支撑。`run_inner` 登记 worker 后立即返回，worker
/// 的 `JoinHandle` 留在 `VisitorAuxTasks` 里，必须由持有 aux 的调用方在
/// reload/移除时 `stop_all`。
fn is_keepalive_only_visitor(cfg: &VisitorConfig) -> bool {
    cfg.visitor_type == "xtcp" && cfg.keep_tunnel_open && cfg.bind_port <= 0
}

async fn run_inner<U: Into<WireIdentity>>(
    session_rx: watch::Receiver<Option<Arc<ClientSession>>>,
    cfg: VisitorConfig,
    user: U,
    dns_server: String,
    aux: &VisitorAuxTasks,
) -> Result<()> {
    if cfg.server_name.is_empty() {
        bail!("visitor [{}] 未配置 server_name（目标代理名）", cfg.name);
    }
    if cfg.secret_key.is_empty() {
        bail!("visitor [{}] 未配置 secret_key", cfg.name);
    }
    // 与官方 frpc 一致：目标代理名带 user 前缀；优先用 visitor 自己的
    // `serverUser`，没配才退回本客户端当前生效的 `wire_user()`。
    let identity: WireIdentity = user.into();
    let target = visitor_target(&cfg, &identity.current_user());

    // 官方 v0.72.1 的 `[visitors.plugin] type = "virtual_net"`：
    // 它不像普通 stcp visitor 那样在本地监听端口、再为每个连接向 `serverName`
    // 建工作连接；而是把发往 `destinationIP` 的三层流量交给 VirtualNet 控制器。
    // FrpX 的原生 VirtualNet 已经由 `client/src/vnet.rs` 在进程级跑 TUN ↔
    // `vnet_port`，所以这里**不再**当普通 stcp visitor 静默跳过，而是明确分派。
    if cfg.is_virtual_net_plugin() {
        #[cfg(feature = "vnet")]
        if crate::vnet_wire::current().is_some() {
            return run_official_virtual_net_visitor(session_rx, &cfg, &identity).await;
        }
        info!(
            visitor = %cfg.name,
            destination_ip = %cfg.plugin_destination_ip,
            server_name = %target,
            "virtual_net 访客插件由原生 VirtualNet 承载（TUN ↔ vnet_port），跳过 stcp 本地监听；\
             官方线协议请设置 [virtualNet] mode = \"official\""
        );
        return Ok(());
    }

    // 官方 xtcp visitor 的 `keepTunnelOpen`：进程级后台任务，不依赖是否监听
    // 本地端口（bindPort = -1 的 fallback 目标同样会主动保活）。它跟随
    // `session_rx` 的控制会话换代；未配置时完全沿用按需打洞的旧行为。
    if cfg.visitor_type == "xtcp" && cfg.keep_tunnel_open {
        spawn_keep_tunnel_open(session_rx.clone(), cfg.clone(), identity.clone(), aux);
    }

    // 先登记再决定是否监听：`bindPort = -1` 的 visitor 本身就是给别人做
    // fallback 用的（上游同样保留内部 listener），必须能被 `fallbackTo` 找到。
    register_local_visitor(&cfg);

    if cfg.bind_port <= 0 {
        // 与官方 frp 一致：`bindPort <= 0` 表示不监听本地端口（只用于给别的 visitor 做 fallback）。
        // 判据必须是 `<= 0` 而不是 `== 0` —— 官方用 `-1` 表达这件事，
        // 只判 0 的话 `-1` 会一路走到 `TcpListener::bind("127.0.0.1:-1")` 报一个看不懂的错。
        info!(
            visitor = %cfg.name,
            bind_port = cfg.bind_port,
            target = %target,
            "bind_port <= 0，visitor 不监听本地端口（可供 fallbackTo 使用）"
        );
        if is_keepalive_only_visitor(&cfg) {
            // 旧实现在这里 return 后把 worker 留成 fire-and-forget 的 detached
            // task；现在 worker 的 JoinHandle 已在 aux 中，由持有 aux 的
            // main VisitorTask 在 reload/移除时 stop_all（裸 `run` 返回时会
            // 自行 stop_all）。
            info!(
                visitor = %cfg.name,
                "keepTunnelOpen 保活任务随 visitor 任务集合跟踪（bind_port <= 0）"
            );
        }
        return Ok(());
    }

    let listen = format!("{}:{}", cfg.bind_addr, cfg.bind_port);
    let addr = frpx_common::dns::resolve_addr_with(&dns_server, &listen)
        .await
        .with_context(|| format!("解析 visitor 监听地址 {listen} 失败"))?;

    // **非回环监听要告警**。
    //
    // 原先这里对 `bind_addr` **没有任何检查、也没有告警** ——
    // 配了 `0.0.0.0` 就把本机入口暴露到所有网卡上，而用户无从得知。
    //
    // 为什么只告警不拒绝：`secret_key` 是强制的、且每条连接都要过服务端
    // 签名校验，未持密钥者用不了这条隧道 ⇒ 暴露的残余风险是
    // "可被端口扫描指纹识别 + DoS 面"，不构成越权。
    // 但它**确实**是一个不该默认发生的暴露，所以要说出来。
    if !frpx_common::util::is_loopback_addr(&cfg.bind_addr) {
        warn!(
            visitor = %cfg.name,
            bind_addr = %cfg.bind_addr,
            %addr,
            "visitor 监听在非回环地址上 —— 该端口对所有能访问到它的主机开放。\
             虽然 secret_key 强制且每条连接都过服务端签名校验，\
             但仍建议改回 127.0.0.1，除非你确实需要从别的机器接入"
        );
    }

    // SUDP：数据面是 UDP。本地开 UDP socket，每个访客地址复用一条持久工作连接。
    if cfg.visitor_type == "sudp" {
        let mut rx = session_rx;
        return run_sudp(&mut rx, cfg, identity, addr).await;
    }

    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("visitor [{}] 监听 {addr} 失败（端口可能被占用）", cfg.name))?;

    info!(
        visitor = %cfg.name,
        %addr,
        server_name = %target,
        kind = %cfg.visitor_type,
        "visitor 已开始监听"
    );

    loop {
        let (user_conn, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                warn!(visitor = %cfg.name, "visitor 监听中断：{e}");
                break;
            }
        };
        user_conn.set_nodelay(true).ok();
        let mut rx = session_rx.clone();
        let cfg = cfg.clone();
        let identity = identity.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_user(&mut rx, cfg, identity, user_conn, peer, 0).await {
                debug!(%peer, "visitor 连接结束：{e:#}");
            }
        });
    }
    Ok(())
}

/// SUDP 访问者通过一个本地 UDP 套接字和一条持久工作连接转发数据报。
/// 回复时按 `remote_addr` 从原端口发回。提供端的 Ping 和其他入站消息
/// 都会重置 60 秒读超时。工作连接断开后，使用当前控制会话重新连接。
async fn run_sudp(
    session_rx: &mut watch::Receiver<Option<Arc<ClientSession>>>,
    cfg: VisitorConfig,
    identity: WireIdentity,
    addr: std::net::SocketAddr,
) -> Result<()> {
    let initial_target = visitor_target(&cfg, &identity.current_user());
    let sock = socket::bind_udp_dualstack(addr).with_context(|| {
        format!(
            "SUDP visitor [{}] 绑定本地 UDP {addr} 失败（端口可能被占用）",
            cfg.name
        )
    })?;
    info!(
        visitor = %cfg.name,
        %addr,
        server_name = %initial_target,
        kind = "sudp",
        "SUDP visitor 已开始监听"
    );

    let mut buf = vec![0u8; 65507];
    loop {
        let session = wait_session_forever(session_rx).await?;
        let target = visitor_target(&cfg, &identity.current_user());
        let mut udp_conn = match open_sudp_work_conn(&session, &cfg, &target).await {
            Ok(c) => c,
            Err(e) => {
                warn!(visitor = %cfg.name, "SUDP 通道建立失败，2 秒后重试：{e:#}");
                tokio::time::sleep(Duration::from_secs(2)).await;
                continue;
            }
        };
        debug!(visitor = %cfg.name, server_name = %target, "SUDP 通道已建立");

        // 内层：正常转发，任一侧断开就退出去重连
        //
        // 官方 SUDP visitor **不向服务端发 Ping**（`client/visitor/sudp.go`
        // 没有 heartbeat），只在工作连接上设 60 秒读超时；provider 侧 frpc 每
        // 30 秒发的 Ping 经 frps 转发过来，刷新这个超时。旧实现每 30 秒给
        // visitor 连接发 Ping：接 FrpX frps 时被 relay 丢弃还行，但接官方
        // frps 时（同编码走 raw relay）Ping 会被原样送给官方 provider frpc，
        // 其 `ReadMsgInto(&udpMsg)` 对 v2 binary 的 Ping 直接报错并拆掉
        // SUDP 通道（v1 JSON 则误当成空 UDPPacket）。因此这里与官方一致：
        // 不发 Ping，只等并忽略 provider Ping。
        let mut read_deadline = tokio::time::Instant::now() + Duration::from_secs(60);
        loop {
            tokio::select! {
                // 本地 UDP -> 工作连接
                res = sock.recv_from(&mut buf) => {
                    match res {
                        Ok((n, remote)) => {
                            // 直接在工作连接上发 UdpPacket 帧（remote_addr 标识访客）
                            if let Err(e) = udp_conn.send_msg(&FrpMessage::UdpPacket(UdpPacket::new(&buf[..n], &remote))).await {
                                warn!(visitor = %cfg.name, "SUDP 报文写往工作连接失败：{e}");
                                break;
                            }
                        }
                        Err(e) => {
                            warn!(visitor = %cfg.name, "SUDP 本地读取失败：{e}");
                            break;
                        }
                    }
                }
                // 工作连接 -> 本地 socket（响应写回访客）
                msg = udp_conn.recv_msg() => {
                    read_deadline = tokio::time::Instant::now() + Duration::from_secs(60);
                    match msg {
                        Ok(Some(FrpMessage::UdpPacket(pkt))) => {
                            let Some(dst) = pkt.remote_addr.as_ref().and_then(|a| a.to_socket()) else {
                                debug!(visitor = %cfg.name, "SUDP 回包缺少访客地址，丢弃");
                                continue;
                            };
                            // 回包目标可能是已归一的纯 V4 地址；Windows 的 AF_INET6
                            // 双栈 socket 只接受 sockaddr_in6，回写前按 socket 家族
                            // 换成 V4-mapped V6（与 server/src/udp_proxy.rs 一致）。
                            let send_dst = socket::udp_send_target(&sock, dst);
                            if let Err(e) = sock.send_to(pkt.payload(), send_dst).await {
                                debug!(%dst, %send_dst, "SUDP 回写访客失败：{e}");
                            }
                        }
                        Ok(Some(_)) => {} // Ping 之类控制帧，本端自己消化
                        _ => break,
                    }
                }
                _ = tokio::time::sleep_until(read_deadline) => {
                    warn!(
                        visitor = %cfg.name,
                        "SUDP 工作连接 60 秒内未收到 provider 心跳（Ping），重建通道"
                    );
                    break;
                }
            }
        }
        warn!(visitor = %cfg.name, "SUDP 通道断开，准备重建");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// 建 SUDP visitor 的工作连接（`NewVisitorConn` + 签名，握手后返回带帧的 `FrpConn`）。
async fn open_sudp_work_conn(
    session: &ClientSession,
    cfg: &VisitorConfig,
    target: &str,
) -> Result<FrpConn> {
    let (tunnel, leftover) = conn::client_visitor_conn_with_transport(
        session.link.connect().await?,
        session.link.wire,
        &session.run_id,
        target,
        &cfg.secret_key,
        cfg.transport.use_encryption,
        cfg.transport.use_compression,
        // 握手连接继承控制会话协商出的 v1 消息上限：长名代理的
        // `NewVisitorConn` / `NewVisitorConnResp` 会超过默认 10,240。
        session.link.v1_max_msg_len(),
    )
    .await
    .with_context(|| {
        format!(
            "SUDP visitor [{}] 接入 {target} 失败（密钥不对、user 不在 allow_users、或 provider 未注册？）",
            cfg.name
        )
    })?;
    let mut udp_conn = FrpConn::new(tunnel, session.link.wire);
    // 握手时可能把对端已经发来的第一帧一并读进了缓冲区，必须塞回去。
    // SUDP 是**一条长连接跑所有报文**，丢掉它就是丢一个真实的业务报文
    // （stcp 那种裸字节转发可以直接 write_all 给对端，这里不行）。
    if !leftover.is_empty() {
        udp_conn.push_leftover(leftover, false);
    }
    // UDP 编码（v1 下是否 binary）与 v1 大报文上限都要跟控制会话协商值走。
    session.link.apply_udp_caps(&mut udp_conn);
    Ok(udp_conn)
}

/// 一个本地连接：等控制会话就绪 -> 建 visitor 通道 -> 与本地连接双向转发。
async fn handle_user(
    session_rx: &mut watch::Receiver<Option<Arc<ClientSession>>>,
    cfg: VisitorConfig,
    identity: WireIdentity,
    mut user_conn: TcpStream,
    peer: std::net::SocketAddr,
    depth: usize,
) -> Result<()> {
    debug!(visitor = %cfg.name, %peer, "收到本地连接，等待控制会话就绪");

    let session = wait_session(session_rx).await?;
    // 连接建立时才解析目标名：visitor 在登录前就启动了，登录回显 / 插件
    // 改写后的 `wire_user()` 到这里才拿得到（而不是启动时快照）。
    let wire_user = identity.current_user();
    let target = visitor_target(&cfg, &wire_user);

    // xtcp 先试真 P2P：打通了数据就不经过服务端，带宽不再受它限制。
    //
    // 能不能直连由 `nlink:policy:decide_direct` **唯一**决定
    //   （服务端、客户端、测试共用同一份判断）。三种结果：
    //   * Direct —— 试打洞；失败时若配了 `fallbackTo` 则转交本地 fallback visitor，
    //     否则退回 xtcp 中继（direct-only 直接报错）；
    //   * Relay  —— 不试直连；配了 `fallbackTo` 时走 fallback，否则走 xtcp 中继；
    //   * Fail   —— 条件不满足；配了 `fallbackTo` 时走 fallback，否则报错。
    //
    // `fallbackTo` 是官方 frps 下唯一可用的回退：官方只为 stcp/sudp 注册
    // visitor listener，往 xtcp 名字发 `NewVisitorConn` 会直接被拒。
    if cfg.visitor_type == "xtcp" {
        use frpx_common::nlink::policy::{
            decide_direct, DirectContext, DirectDecision, XtcpPolicy,
        };
        let fallback_name = cfg.fallback_to.trim();
        let policy = XtcpPolicy::parse(&session.link.cfg.nlink.xtcp_policy).unwrap_or_default();
        let ctx = DirectContext {
            // 保守估计：没协商过 `xtcp-policy` 就当作官方对端（老行为）。
            peer_has_policy: session
                .link
                .nlink_caps()
                .contains(frpx_common::nlink::CAP_XTCP_POLICY),
            // 有 P2P hub 才谈得上打洞（否则 xtcp 本来就只能中继）。
            have_public_addr: session.p2p.is_some(),
            // 对称 NAT 只有实际探测才知道，这里不预判；真失败会由打洞返回。
            symmetric: false,
        };
        let decision = decide_direct(policy, ctx);
        match decision {
            DirectDecision::Fail { reason } => {
                if !fallback_name.is_empty() {
                    return transfer_to_fallback(
                        session_rx,
                        &cfg,
                        &identity,
                        user_conn,
                        peer,
                        depth,
                        "直连策略条件不满足，按 fallbackTo 回退",
                    )
                    .await;
                }
                anyhow::bail!(
                    "xtcp 直连策略为 {}，但当前条件无法直连（{}）——\
                     这是配置要求的结果，不会静默退回中继。改成 auto 可允许回退。",
                    policy,
                    reason.as_str()
                );
            }
            DirectDecision::Direct => {
                if let Some(route) = &session.p2p {
                    debug!(visitor = %cfg.name, %peer, "xtcp 尝试 P2P 直连（策略 {policy}）");
                    // 上游语义：`fallbackTimeoutMs` 只约束“等一条可用隧道”的时长。
                    // 真正的 STUN/NatHole/打洞在独立后台任务里跑 —— 超时回退不会
                    // 取消打洞；建好的会话留在缓存里，下一条连接直接 `open_stream`
                    // 复用，不再重新 STUN/打洞。
                    let manager = tunnel_manager_for(route, &cfg, &wire_user, &target);
                    match manager.acquire(cfg.effective_fallback_timeout()).await {
                        Ok(stream) => {
                            // P2P 直连不是中继流：官方 xtcp visitor 的
                            // `wrapVisitorConn` 用 **visitor 的 secretKey** 派生加解密
                            // 密钥（`[]byte(cfg.SecretKey)`），压缩开关同源。原先
                            // 这里直接明文 relay_between，开了 useEncryption 的
                            // xtcp 直连会与 provider 的密文流对不上 / 全乱。
                            let mut stream = p2p::wrap_p2p_data_stream(
                                stream,
                                cfg.transport.use_encryption,
                                cfg.transport.use_compression,
                                &cfg.secret_key,
                            );
                            match util::relay_between(&mut user_conn, &mut stream).await {
                                Ok((up, down)) => {
                                    debug!(visitor = %cfg.name, "P2P 转发结束：上行 {up}B / 下行 {down}B")
                                }
                                Err(e) => debug!(visitor = %cfg.name, "P2P 转发中断：{e}"),
                            }
                            return Ok(());
                        }
                        Err(e) => {
                            if !fallback_name.is_empty() {
                                debug!(
                                    visitor = %cfg.name,
                                    fallback = fallback_name,
                                    "P2P 打洞失败/超时，按 fallbackTo 转交本地 visitor：{e:#}"
                                );
                                return transfer_to_fallback(
                                    session_rx,
                                    &cfg,
                                    &identity,
                                    user_conn,
                                    peer,
                                    depth,
                                    "P2P 打洞失败/超时",
                                )
                                .await;
                            }
                            if policy == XtcpPolicy::DirectOnly {
                                return Err(e).context(
                                    "xtcp 直连策略为 direct-only，打洞失败且不允许回退中继（日志里能看到失败原因）",
                                );
                            }
                            debug!(visitor = %cfg.name, "P2P 打洞失败，回退中继：{e:#}");
                        }
                    }
                } else if !fallback_name.is_empty() {
                    // 没有 P2P hub（未配 p2p_port）时 xtcp 只能中继；对官方 frps
                    // 来说中继也必须走 fallbackTo 的 stcp visitor，而不是 xtcp 名字。
                    return transfer_to_fallback(
                        session_rx,
                        &cfg,
                        &identity,
                        user_conn,
                        peer,
                        depth,
                        "没有可用的 P2P 上下文，按 fallbackTo 回退",
                    )
                    .await;
                }
            }
            DirectDecision::Relay { reason } => {
                debug!(
                    visitor = %cfg.name,
                    policy = %policy,
                    reason = reason.as_str(),
                    "按策略走中继"
                );
                if !fallback_name.is_empty() {
                    return transfer_to_fallback(
                        session_rx,
                        &cfg,
                        &identity,
                        user_conn,
                        peer,
                        depth,
                        "策略要求中继，按 fallbackTo 转交",
                    )
                    .await;
                }
            }
        }
    }

    debug!(visitor = %cfg.name, %peer, "建立 visitor 通道 target={target}");

    let (mut tunnel, leftover) = conn::client_visitor_conn_with_transport(
        session.link.connect().await?,
        session.link.wire,
        &session.run_id,
        &target,
        &cfg.secret_key,
        cfg.transport.use_encryption,
        cfg.transport.use_compression,
        // 同上：visitor 握手（发出 `NewVisitorConn`、接收 `NewVisitorConnResp`）
        // 必须用控制会话协商出的 v1 消息上限。
        session.link.v1_max_msg_len(),
    )
    .await
    .with_context(|| {
        format!(
            "visitor [{}] 接入 {target} 失败（密钥不对、user 不在 allow_users、或 provider 未注册？）",
            cfg.name
        )
    })?;

    // 校验通过后本端可能已经开始发数据，残留字节要原样写进去
    if !leftover.is_empty() {
        user_conn.write_all(&leftover).await?;
    }

    match util::relay_between(&mut user_conn, &mut tunnel).await {
        Ok((up, down)) => {
            debug!(visitor = %cfg.name, "visitor 转发结束：上行 {up}B / 下行 {down}B")
        }
        Err(e) => debug!(visitor = %cfg.name, "visitor 转发中断：{e}"),
    }
    Ok(())
}

/// 把已经 accept 的用户连接转交给本进程内名为 `cfg.fallback_to` 的另一个
/// visitor（等价上游 `helper.TransferConn`）。
///
/// 目标 visitor 的配置（`serverName` / `serverUser` / `secretKey`）与线上目标名
/// 在它自己 `run` 时已经算好并登记，这里只负责查表并复用它的 `handle_user`；
/// 不经过额外内部端口，也不要求它监听物理端口（通常 `bindPort = -1`）。
#[allow(clippy::too_many_arguments)]
async fn transfer_to_fallback(
    session_rx: &mut watch::Receiver<Option<Arc<ClientSession>>>,
    cfg: &VisitorConfig,
    identity: &WireIdentity,
    user_conn: TcpStream,
    peer: std::net::SocketAddr,
    depth: usize,
    why: &str,
) -> Result<()> {
    let name = cfg.fallback_to.trim();
    if name.is_empty() {
        bail!("visitor [{}] 未配置 fallbackTo", cfg.name);
    }
    if name == cfg.name {
        bail!("visitor [{}] 的 fallbackTo 不能指向自己", cfg.name);
    }
    if depth >= 8 {
        bail!(
            "fallbackTo 嵌套超过 8 层（可能形成环）：visitor [{}] -> [{name}]",
            cfg.name
        );
    }
    // 按当前生效身份查本地 visitor；登录后 `wire_user()` 可能已经变了。
    let target = lookup_local_visitor(&identity.current_user(), name).await?;
    if target.cfg.visitor_type == "sudp" {
        bail!(
            "fallbackTo 指向 sudp visitor [{name}] 不受支持（SUDP 数据面是 UDP）；请指向 stcp/xtcp visitor"
        );
    }
    info!(
        visitor = %cfg.name,
        fallback = %name,
        %why,
        target = %target.target,
        "把本地连接转交给 fallback visitor"
    );
    // 递归 async fn 必须装箱打破无限 future 类型。
    Box::pin(handle_user(
        session_rx,
        target.cfg,
        identity.clone(),
        user_conn,
        peer,
        depth + 1,
    ))
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize};
    use tokio::net::UdpSocket;

    fn unique(prefix: &str) -> String {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        format!("{prefix}-{}-{nanos}", std::process::id())
    }

    #[tokio::test(start_paused = true)]
    async fn wait_session_returns_stop_error_when_sender_is_closed() {
        let (tx, mut rx) = watch::channel::<Option<Arc<ClientSession>>>(None);
        drop(tx);

        let result = tokio::time::timeout(Duration::from_millis(100), wait_session(&mut rx)).await;
        let err = match result {
            Ok(Err(err)) => err,
            Ok(Ok(_)) => panic!("发送端关闭时 wait_session 不应返回会话"),
            Err(_) => panic!("发送端关闭后 wait_session 应在短时间内返回"),
        };

        assert!(
            err.to_string().contains("客户端已停止"),
            "错误应说明客户端已停止：{err:#}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn wait_session_times_out_after_fifteen_seconds_while_sender_is_alive() {
        let (_tx, mut rx) = watch::channel::<Option<Arc<ClientSession>>>(None);
        let started = tokio::time::Instant::now();

        let err = match wait_session(&mut rx).await {
            Ok(_) => panic!("发送端仍存活且没有会话时 wait_session 应超时"),
            Err(err) => err,
        };
        let elapsed = started.elapsed();

        assert!(
            err.to_string().contains("超时"),
            "错误应说明等待超时：{err:#}"
        );
        assert_eq!(elapsed, Duration::from_secs(15));
    }

    #[tokio::test(start_paused = true)]
    async fn wait_session_forever_returns_stop_error_when_sender_closes_while_waiting() {
        let (tx, mut rx) = watch::channel::<Option<Arc<ClientSession>>>(None);
        let waiter = wait_session_forever(&mut rx);
        tokio::pin!(waiter);
        assert!(
            futures::poll!(waiter.as_mut()).is_pending(),
            "wait_session_forever 应先等待新的 watch 值"
        );
        drop(tx);

        let result = tokio::time::timeout(Duration::from_millis(100), &mut waiter).await;
        let err = match result {
            Ok(Err(err)) => err,
            Ok(Ok(_)) => panic!("发送端关闭时 wait_session_forever 不应返回会话"),
            Err(_) => panic!("发送端关闭后 wait_session_forever 应及时返回"),
        };

        assert!(
            err.to_string().contains("客户端已停止"),
            "错误应说明客户端已停止：{err:#}"
        );
    }

    /// `bindPort = -1` 的 visitor 不再“启动即消失”：它必须登记成本地 fallback
    /// 目标，`fallbackTo` 才能在 P2P 失败时查到它（上游是 InternalListener）。
    #[tokio::test]
    async fn bind_port_negative_visitor_is_registered_as_fallback_target() {
        let (tx, _rx) = watch::channel::<Option<Arc<ClientSession>>>(None);
        let cfg = VisitorConfig {
            name: unique("stcp-fallback"),
            visitor_type: "stcp".into(),
            server_name: "echo".into(),
            secret_key: "fallback-sk".into(),
            bind_port: -1,
            ..Default::default()
        };
        let user = Arc::new(format!("alice-{}", std::process::id()));
        run(tx.subscribe(), cfg.clone(), user.clone(), String::new())
            .await
            .expect("bindPort<=0 应只登记、不监听");

        let got = lookup_local_visitor(user.as_str(), &cfg.name)
            .await
            .expect("fallback 目标必须能被查到");
        assert_eq!(got.target, format!("{}.echo", user.as_str()));
        assert_eq!(got.cfg.visitor_type, "stcp");
        assert_eq!(got.cfg.secret_key, "fallback-sk");
        assert_eq!(got.cfg.bind_port, -1);
    }

    /// 假 P2P 隧道：每次 `open_stream` 新建一对 duplex，把对端交给测试读取。
    struct FakeTunnel {
        peer_tx: tokio::sync::mpsc::UnboundedSender<tokio::io::DuplexStream>,
    }

    impl TunnelSession for FakeTunnel {
        fn open_stream(
            &self,
        ) -> Pin<
            Box<dyn Future<Output = std::result::Result<BoxStream, TunnelOpenError>> + Send + '_>,
        > {
            let tx = self.peer_tx.clone();
            Box::pin(async move {
                let (a, b) = tokio::io::duplex(64 * 1024);
                tx.send(b).map_err(|_| {
                    TunnelOpenError::Failed(anyhow::anyhow!("fake tunnel peer receiver dropped"))
                })?;
                Ok(Box::pin(a) as BoxStream)
            })
        }
    }

    /// 仅用于"打洞成功"断言的空隧道：`open_stream` 返回一条对端已关闭的流。
    struct NoopTunnel;

    impl TunnelSession for NoopTunnel {
        fn open_stream(
            &self,
        ) -> Pin<
            Box<dyn Future<Output = std::result::Result<BoxStream, TunnelOpenError>> + Send + '_>,
        > {
            Box::pin(async move {
                let (stream, _peer) = tokio::io::duplex(1024);
                Ok(Box::pin(stream) as BoxStream)
            })
        }
    }

    /// 记录调用次数的打洞：`online = false` 时立刻失败（模拟 provider 离线），
    /// 否则返回一条空隧道。
    fn switchable_punch(calls: Arc<AtomicUsize>, online: Arc<AtomicBool>) -> PunchFn {
        Arc::new(move || {
            let calls = calls.clone();
            let online = online.clone();
            Box::pin(async move {
                calls.fetch_add(1, Ordering::SeqCst);
                if !online.load(Ordering::SeqCst) {
                    bail!("provider offline");
                }
                Ok(Arc::new(NoopTunnel) as Arc<dyn TunnelSession>)
            })
        })
    }

    /// 每次 `open_stream` 计数、超过 `limit` 就报"会话已满"的假隧道；
    /// 用来复现 KCP+yamux 达到并发流软上限时的换隧道行为（x31）。
    struct BoundedTunnel {
        peer_tx: tokio::sync::mpsc::UnboundedSender<tokio::io::DuplexStream>,
        opened: AtomicUsize,
        limit: usize,
    }

    impl TunnelSession for BoundedTunnel {
        fn open_stream(
            &self,
        ) -> Pin<
            Box<dyn Future<Output = std::result::Result<BoxStream, TunnelOpenError>> + Send + '_>,
        > {
            let tx = self.peer_tx.clone();
            Box::pin(async move {
                if self.opened.fetch_add(1, Ordering::SeqCst) >= self.limit {
                    return Err(TunnelOpenError::Full);
                }
                let (a, b) = tokio::io::duplex(64 * 1024);
                tx.send(b).map_err(|_| {
                    TunnelOpenError::Failed(anyhow::anyhow!("bounded tunnel peer dropped"))
                })?;
                Ok(Box::pin(a) as BoxStream)
            })
        }
    }

    /// x31：缓存的 KCP+yamux 会话达到并发流上限时，必须
    /// 1) 立刻新建另一条隧道（不走 Failed 的 500ms 退避）；
    /// 2) 旧会话上的活跃 stream 继续可读写（不能连坐拆掉）。
    #[tokio::test]
    async fn full_tunnel_is_replaced_without_killing_active_streams() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let punches = Arc::new(AtomicUsize::new(0));
        let (peer_tx, mut peer_rx) =
            tokio::sync::mpsc::unbounded_channel::<tokio::io::DuplexStream>();
        let punch: PunchFn = {
            let punches = punches.clone();
            let peer_tx = peer_tx.clone();
            Arc::new(move || {
                let punches = punches.clone();
                let peer_tx = peer_tx.clone();
                Box::pin(async move {
                    punches.fetch_add(1, Ordering::SeqCst);
                    Ok(Arc::new(BoundedTunnel {
                        peer_tx,
                        opened: AtomicUsize::new(0),
                        limit: 1,
                    }) as Arc<dyn TunnelSession>)
                })
            })
        };
        let manager = Arc::new(TunnelManager::new(punch));

        // 第一条隧道（每条只允许 1 条并发流）→ 第一条流。
        let mut first = tokio::time::timeout(Duration::from_secs(2), manager.acquire(None))
            .await
            .expect("首条隧道建立超时")
            .expect("首条流应成功");
        let mut first_peer = peer_rx.recv().await.expect("第一条流的对端");
        assert_eq!(punches.load(Ordering::SeqCst), 1);

        // 第二次 acquire 撞上"已满"：必须立刻打新隧道，而不是 500ms 退避。
        let started = std::time::Instant::now();
        let second = tokio::time::timeout(Duration::from_secs(2), manager.acquire(None))
            .await
            .expect("满会话后应立刻新建隧道，而不是卡住")
            .expect("第二条流应由新隧道提供");
        let second_peer = peer_rx.recv().await.expect("第二条流的对端");
        assert_eq!(punches.load(Ordering::SeqCst), 2, "满会话必须触发新打洞");
        assert!(
            started.elapsed() < Duration::from_millis(400),
            "换隧道不应走 Failed 的 500ms 退避：{:?}",
            started.elapsed()
        );

        // 旧隧道上的第一条流不能被换缓存动作连坐断开。
        first.write_all(b"alive").await.expect("旧流仍可写");
        first.flush().await.expect("flush");
        let mut got = [0u8; 5];
        tokio::time::timeout(Duration::from_secs(2), first_peer.read_exact(&mut got))
            .await
            .expect("旧流读超时")
            .expect("旧流仍可读");
        assert_eq!(&got, b"alive", "满会话换下后旧流必须继续可用");

        drop((first, first_peer, second, second_peer));
    }

    /// Round 9：控制连接重连时服务端**沿用同一个 run_id**，但 P2PRoute /
    /// PunchBus 已经换代。manager 若还按 run_id 缓存，重连后就会拿着旧
    /// PunchBus 打洞并失败；必须按 P2PRoute 代号隔离，并在会话结束时清掉。
    #[tokio::test]
    async fn reconnect_same_run_id_rebuilds_manager_and_session_end_clears_it() {
        let cc = frpx_common::config::ClientConfig {
            server_addr: "127.0.0.1".into(),
            p2p_enable: true,
            p2p_port: Some(12345),
            ..Default::default()
        };
        let (route_old, _old_rx) = p2p::setup(&cc).await.expect("旧会话的 P2PRoute");
        let (route_new, _new_rx) = p2p::setup(&cc).await.expect("新会话的 P2PRoute");
        assert_ne!(
            route_old.generation, route_new.generation,
            "每次 setup 都必须分配新的 route generation"
        );

        let cfg = VisitorConfig {
            name: unique("xtcp-reconnect"),
            visitor_type: "xtcp".into(),
            server_name: "target".into(),
            secret_key: "sk".into(),
            ..Default::default()
        };
        let target = "alice.target";
        // 重连时客户端把上次服务端下发的 run_id 原样带回（服务端沿用），
        // 所以两次会话的 run_id 相同 —— 旧代码据此命中了旧 manager。
        let _same_run_id = "same-run-id-after-reconnect";

        let old_calls = Arc::new(AtomicUsize::new(0));
        let old_punch: PunchFn = {
            let old_calls = old_calls.clone();
            Arc::new(move || {
                let old_calls = old_calls.clone();
                Box::pin(async move {
                    old_calls.fetch_add(1, Ordering::SeqCst);
                    bail!("旧控制会话的 PunchBus 已关闭")
                })
            })
        };
        let old_manager =
            tunnel_manager_for_with_punch(&route_old, &cfg, "alice", target, old_punch);
        let old_err = old_manager
            .acquire(None)
            .await
            .err()
            .expect("旧会话打洞应失败");
        assert!(old_err.to_string().contains("PunchBus"), "{old_err:#}");
        assert_eq!(old_calls.load(Ordering::SeqCst), 1);

        let new_calls = Arc::new(AtomicUsize::new(0));
        let new_manager = tunnel_manager_for_with_punch(
            &route_new,
            &cfg,
            "alice",
            target,
            switchable_punch(new_calls.clone(), Arc::new(AtomicBool::new(true))),
        );
        assert!(
            !Arc::ptr_eq(&old_manager, &new_manager),
            "run_id 相同也不能复用旧 P2PRoute 的 manager"
        );
        let _stream = new_manager
            .acquire(None)
            .await
            .expect("新控制会话应使用新 P2PRoute 重新打洞并成功");
        assert_eq!(new_calls.load(Ordering::SeqCst), 1);

        // 会话结束：按 generation 清掉缓存；之后即使同一 route 再取也必须新建。
        clear_tunnel_managers(route_new.generation);
        let rebound = tunnel_manager_for_with_punch(
            &route_new,
            &cfg,
            "alice",
            target,
            switchable_punch(
                Arc::new(AtomicUsize::new(0)),
                Arc::new(AtomicBool::new(true)),
            ),
        );
        assert!(
            !Arc::ptr_eq(&new_manager, &rebound),
            "会话结束后 manager 缓存必须清空"
        );
    }

    /// Round 9：没配 fallbackTo 时打洞失败不能被永久缓存 —— provider 恢复后
    /// 下一次 acquire 必须在退避后重新发起打洞（新的 NatHoleVisitor）。
    #[tokio::test]
    async fn failed_punch_without_fallback_retries_on_next_acquire_with_backoff() {
        let calls = Arc::new(AtomicUsize::new(0));
        let online = Arc::new(AtomicBool::new(false));
        let manager = Arc::new(TunnelManager::new(switchable_punch(
            calls.clone(),
            online.clone(),
        )));

        let first = manager
            .acquire(None)
            .await
            .err()
            .expect("provider 离线时首次打洞应失败");
        assert!(first.to_string().contains("provider offline"), "{first:#}");
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "失败后不得在同一个 acquire 里原地重打"
        );

        online.store(true, Ordering::SeqCst);
        let started = std::time::Instant::now();
        let _stream = tokio::time::timeout(Duration::from_secs(3), manager.acquire(None))
            .await
            .expect("等待重试超时：Failed 被永久缓存了")
            .expect("provider 恢复后新一轮打洞应成功");
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "下一次 acquire 必须重新发起一次打洞"
        );
        assert!(
            started.elapsed() >= Duration::from_millis(400),
            "重试前必须等待约 500ms 退避，实际 {:?}",
            started.elapsed()
        );
    }

    /// Round 9：配了 fallbackTo 时，失败重试必须被 500ms 退避门控。
    ///
    /// 旧实现里一次瞬时失败会在 fallbackTimeoutMs 内立刻重开下一轮，1 秒能
    /// 往控制连接发上千个 NatHoleVisitor。用调用次数（每次打洞 = 一个
    /// NatHoleVisitor 请求）与相邻尝试间隔锁住"请求风暴"。
    #[tokio::test]
    async fn fallback_retry_is_gated_by_backoff_and_does_not_flood_requests() {
        let calls = Arc::new(AtomicUsize::new(0));
        let attempt_times = Arc::new(Mutex::new(Vec::<tokio::time::Instant>::new()));
        let punch: PunchFn = {
            let calls = calls.clone();
            let attempt_times = attempt_times.clone();
            Arc::new(move || {
                let calls = calls.clone();
                let attempt_times = attempt_times.clone();
                Box::pin(async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    attempt_times
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push(tokio::time::Instant::now());
                    bail!("provider offline")
                })
            })
        };
        let manager = Arc::new(TunnelManager::new(punch));

        // 多个等待者同时抢：也只能由一个任务按退避节奏发起下一次打洞。
        let mut tasks = Vec::new();
        for _ in 0..4 {
            let manager = Arc::clone(&manager);
            tasks.push(tokio::spawn(async move {
                manager
                    .acquire(Some(Duration::from_millis(1200)))
                    .await
                    .map(|_| ())
            }));
        }
        for task in tasks {
            assert!(
                task.await.expect("acquire 任务 panic").is_err(),
                "fallbackTimeoutMs 到期应返回超时错误"
            );
        }

        let count = calls.load(Ordering::SeqCst);
        assert!(
            (2..=4).contains(&count),
            "1.2 秒内应只发 2~4 次打洞请求（旧实现是上千次），实际 {count}"
        );
        let times = attempt_times.lock().unwrap_or_else(|e| e.into_inner());
        assert_eq!(times.len(), count);
        for pair in times.windows(2) {
            let gap = pair[1].duration_since(pair[0]);
            assert!(
                gap >= Duration::from_millis(400),
                "相邻两次失败尝试必须间隔约 500ms，实际 {gap:?}"
            );
        }
    }

    /// Round 8：P2P 打洞（这里用假打洞模拟 STUN/NatHole 总耗时 > fallbackTimeoutMs）
    /// 必须在后台继续：首条连接按 fallbackTimeoutMs 快速回退到 fallbackTo；
    /// 后台建好的隧道随后被下一条本地连接复用，且只打洞一次。
    #[tokio::test]
    async fn slow_punch_falls_back_then_reuses_background_tunnel() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        // 假控制服务端：接受所有连接；回退时收到的是 fallback visitor 通过
        // `session.link.connect()` 发起的 NewVisitorConn。
        let server_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_port = server_listener.local_addr().unwrap().port();
        let (conn_tx, mut conn_rx) = tokio::sync::mpsc::unbounded_channel();
        let server_task = tokio::spawn(async move {
            while let Ok((s, _)) = server_listener.accept().await {
                if conn_tx.send(s).is_err() {
                    break;
                }
            }
        });

        let cc = Arc::new(frpx_common::config::ClientConfig {
            server_addr: "127.0.0.1".into(),
            server_port: i64::from(server_port),
            tcp_mux: false,
            tls_enable: false,
            p2p_enable: true,
            p2p_port: Some(12345),
            ..Default::default()
        });
        let (route, _punch_rx) = p2p::setup(&cc).await.expect("p2p setup 应给出 route");
        // tcp_mux=false 时 ServerLink::open 只构造链路，不立刻连 TCP；真正的
        // `link.connect()` 发生在 fallback visitor 建 NewVisitorConn 时。
        let link = crate::link::ServerLink::open(cc.clone(), None)
            .await
            .expect("构造假控制服务端链路");

        let session = Arc::new(ClientSession {
            link: Arc::new(link),
            run_id: Arc::new(unique("slow-punch-run")),
            p2p: Some(route),
        });
        let (session_tx, _session_rx) = watch::channel(Some(session));
        let user = Arc::new(unique("slow-punch-user"));

        // stcp fallback 目标（bind_port=-1：只登记，不监听）
        let fallback_cfg = VisitorConfig {
            name: unique("stcp-fallback"),
            visitor_type: "stcp".into(),
            server_name: "fallback-target".into(),
            secret_key: "fallback-sk".into(),
            bind_port: -1,
            ..Default::default()
        };
        run(
            session_tx.subscribe(),
            fallback_cfg.clone(),
            user.clone(),
            String::new(),
        )
        .await
        .expect("fallback visitor 应登记成功");

        let xtcp_cfg = VisitorConfig {
            name: unique("xtcp-slow"),
            visitor_type: "xtcp".into(),
            server_name: "xtcp-target".into(),
            secret_key: "xtcp-sk".into(),
            fallback_to: fallback_cfg.name.clone(),
            fallback_timeout_ms: 150,
            ..Default::default()
        };
        // 假打洞：1200ms 后才成功，远超 150ms 的 fallbackTimeoutMs。
        let punch_calls = Arc::new(AtomicUsize::new(0));
        let punch_done = Arc::new(AtomicBool::new(false));
        let (peer_tx, mut peer_rx) =
            tokio::sync::mpsc::unbounded_channel::<tokio::io::DuplexStream>();
        {
            let calls = punch_calls.clone();
            let done = punch_done.clone();
            let peer_tx = peer_tx.clone();
            set_test_punch(Some(Arc::new(move || {
                let calls = calls.clone();
                let done = done.clone();
                let peer_tx = peer_tx.clone();
                Box::pin(async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(1200)).await;
                    done.store(true, Ordering::SeqCst);
                    Ok(Arc::new(FakeTunnel { peer_tx }) as Arc<dyn TunnelSession>)
                })
            })));
        }

        // 本地用户入口 listener
        let user_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let user_addr = user_listener.local_addr().unwrap();
        let connect_user = || async {
            let client = TcpStream::connect(user_addr).await.unwrap();
            let (server, _) = user_listener.accept().await.unwrap();
            (client, server)
        };

        // ---- 第一次连接：应按 fallbackTimeoutMs 快速回退到 fallback visitor ----
        let (user1_client, user1_server) = connect_user().await;
        let mut rx1 = session_tx.subscribe();
        let cfg1 = xtcp_cfg.clone();
        let user1 = user.clone();
        let peer1: std::net::SocketAddr = "127.0.0.1:1".parse().unwrap();
        let started = std::time::Instant::now();
        let task1 = tokio::spawn(async move {
            handle_user(
                &mut rx1,
                cfg1,
                WireIdentity::Fixed(user1),
                user1_server,
                peer1,
                0,
            )
            .await
        });

        // fallback 的 handle_user 会通过 session.link.connect() 连到假服务端；
        // 收到这条 TCP = 已转交给 fallback visitor（P2P 路径不会用控制链路）。
        let fallback_conn = tokio::time::timeout(Duration::from_secs(2), conn_rx.recv())
            .await
            .expect("超时：没有回退到 fallback visitor")
            .expect("conn_rx 不应关闭");
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_millis(900),
            "应在 fallbackTimeoutMs 附近回退，而不是等满 1200ms 打洞：{elapsed:?}"
        );
        assert!(
            !punch_done.load(Ordering::SeqCst),
            "回退时慢打洞必须还在后台跑（说明超时没有取消打洞）"
        );
        // 关掉 fallback 的控制连接 → fallback handle_user 握手失败返回
        drop(fallback_conn);
        let _ = tokio::time::timeout(Duration::from_secs(2), task1).await;
        drop(user1_client);

        // 等后台打洞完成并写入缓存
        for _ in 0..400 {
            if punch_done.load(Ordering::SeqCst) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(punch_done.load(Ordering::SeqCst), "后台打洞应已完成");
        tokio::time::sleep(Duration::from_millis(30)).await;

        // ---- 第二次连接：直接复用后台建好的 TunnelSession，不再重新打洞 ----
        let (mut user2_client, user2_server) = connect_user().await;
        let mut rx2 = session_tx.subscribe();
        let cfg2 = xtcp_cfg.clone();
        let user2 = user.clone();
        let peer2: std::net::SocketAddr = "127.0.0.1:2".parse().unwrap();
        let task2 = tokio::spawn(async move {
            handle_user(
                &mut rx2,
                cfg2,
                WireIdentity::Fixed(user2),
                user2_server,
                peer2,
                0,
            )
            .await
        });

        let mut fake_peer = tokio::time::timeout(Duration::from_secs(2), peer_rx.recv())
            .await
            .expect("超时：第二条连接没有复用 P2P 隧道")
            .expect("fake tunnel 未开出流");
        user2_client.write_all(b"reuse-p2p").await.unwrap();
        user2_client.flush().await.unwrap();
        let mut got = [0u8; 9];
        tokio::time::timeout(Duration::from_secs(2), fake_peer.read_exact(&mut got))
            .await
            .expect("等 P2P 数据超时")
            .expect("读 P2P 数据失败");
        assert_eq!(&got, b"reuse-p2p", "第二条连接的数据必须走复用隧道");
        assert_eq!(
            punch_calls.load(Ordering::SeqCst),
            1,
            "第二条连接应复用后台隧道，不得重新打洞"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(100), conn_rx.recv())
                .await
                .is_err(),
            "第二条连接不该回退到 fallback visitor"
        );

        task2.abort();
        drop(user2_client);
        set_test_punch(None);
        server_task.abort();
    }

    /// 上游 `Complete()`：`fallbackTimeoutMs` 未写 / 0 → 1000ms；不配
    /// `fallbackTo` 时没有 fallback 超时（沿用原来的整段 P2P 超时）。
    #[test]
    fn fallback_timeout_matches_upstream_default() {
        let mut cfg = VisitorConfig {
            visitor_type: "xtcp".into(),
            fallback_to: "stcp-visitor".into(),
            ..Default::default()
        };
        assert_eq!(
            cfg.effective_fallback_timeout(),
            Some(Duration::from_millis(1000))
        );
        cfg.fallback_timeout_ms = 250;
        assert_eq!(
            cfg.effective_fallback_timeout(),
            Some(Duration::from_millis(250))
        );
        cfg.fallback_to.clear();
        assert_eq!(cfg.effective_fallback_timeout(), None);
    }

    /// 最小 UDP DNS 应答器：A 查询返回 `a_records`，AAAA 返回空。
    async fn spawn_mock_dns_a(a_records: &'static [&'static str]) -> std::net::SocketAddr {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                    break;
                };
                let query = &buf[..n];
                if query.len() < 12 {
                    continue;
                }
                let mut pos = 12;
                while pos < query.len() && query[pos] != 0 {
                    pos += 1 + query[pos] as usize;
                }
                if pos + 5 > query.len() {
                    continue;
                }
                let qtype = u16::from_be_bytes([query[pos + 1], query[pos + 2]]);
                let question = &query[12..pos + 5];
                let records: Vec<Vec<u8>> = if qtype == 1 {
                    a_records
                        .iter()
                        .map(|s| s.parse::<std::net::Ipv4Addr>().unwrap().octets().to_vec())
                        .collect()
                } else {
                    Vec::new()
                };
                let mut resp = Vec::new();
                resp.extend_from_slice(&query[..2]);
                resp.extend_from_slice(&0x8180u16.to_be_bytes());
                resp.extend_from_slice(&1u16.to_be_bytes());
                resp.extend_from_slice(&(records.len() as u16).to_be_bytes());
                resp.extend_from_slice(&0u16.to_be_bytes());
                resp.extend_from_slice(&0u16.to_be_bytes());
                resp.extend_from_slice(question);
                for rdata in records {
                    resp.extend_from_slice(&[0xC0, 0x0C]);
                    resp.extend_from_slice(&qtype.to_be_bytes());
                    resp.extend_from_slice(&1u16.to_be_bytes());
                    resp.extend_from_slice(&60u32.to_be_bytes());
                    resp.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
                    resp.extend_from_slice(&rdata);
                }
                let _ = sock.send_to(&resp, peer).await;
            }
        });
        addr
    }

    /// 回归（Round 10）：visitor 监听地址里的主机名原先走系统 DNS；
    /// `dnsServer` 必须参与解析（只在自定义 DNS 里可解析的 `bind_addr` 也要能监听）。
    #[tokio::test]
    async fn visitor_listen_addr_uses_dns_server() {
        let dns = spawn_mock_dns_a(&["127.0.0.1"]).await;
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);
        let (tx, _rx) = watch::channel::<Option<Arc<ClientSession>>>(None);
        let cfg = VisitorConfig {
            name: unique("dns-listen"),
            visitor_type: "stcp".into(),
            server_name: "echo".into(),
            secret_key: "sk".into(),
            bind_addr: "visitor-dns-only.invalid".into(),
            bind_port: port as i32,
            ..Default::default()
        };
        let user = Arc::new(format!("alice-{}", std::process::id()));
        let task = tokio::spawn(run(tx.subscribe(), cfg, user, dns.to_string()));
        let mut listening = false;
        for _ in 0..60 {
            if TcpStream::connect(("127.0.0.1", port)).await.is_ok() {
                listening = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(
            listening,
            "visitor 应通过 dnsServer 解析 bind_addr 并在 127.0.0.1:{port} 上监听"
        );
        task.abort();
    }

    /// Round 23 Finding 1：visitor 在登录前启动，不能把启动时的 `wire_user()`
    /// 冻结成 `Arc<String>`。OIDC 预取失败后由 `LoginResp` 回写、或 token 模式
    /// 登录插件改写 user 后，之后的 visitor 连接与 fallback 查表都必须用当前
    /// 生效身份拼目标名。
    #[tokio::test]
    async fn late_effective_user_is_used_for_visitor_target_and_fallback_lookup() {
        use frpx_common::frp::conn::{self, ServerAccept};
        use frpx_common::frp::msg::NewVisitorConnResp;
        use frpx_common::security::{AuthProvider, Role};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (seen_tx, seen_rx) = tokio::sync::oneshot::channel::<String>();
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept visitor");
            let accepted = conn::server_handshake_authz_ext(
                Box::pin(stream),
                &AuthProvider::Token(String::new()),
                "server-run",
                |_| Ok(Role::unrestricted()),
                0,
                None,
                None,
                None,
            )
            .await
            .expect("假服务端 visitor 握手");
            let ServerAccept::Visitor { mut conn, msg } = accepted else {
                panic!("应得到 Visitor 握手");
            };
            let _ = seen_tx.send(msg.proxy_name.clone());
            conn.send_msg(&FrpMessage::NewVisitorConnResp(NewVisitorConnResp {
                proxy_name: msg.proxy_name,
                error: String::new(),
            }))
            .await
            .expect("回 NewVisitorConnResp");
            let _ = stop_rx.await;
        });

        let client_cfg = Arc::new(ClientConfig {
            server_addr: "127.0.0.1".into(),
            server_port: i64::from(port),
            tcp_mux: false,
            tls_enable: false,
            ..Default::default()
        });
        let (session_tx, _session_rx) = watch::channel::<Option<Arc<ClientSession>>>(None);
        let visitor_cfg = VisitorConfig {
            name: unique("late-user"),
            visitor_type: "stcp".into(),
            server_name: "echo".into(),
            secret_key: "sk".into(),
            bind_port: -1,
            ..Default::default()
        };
        // 启动时还没登录：OIDC 配置常见的空 wire_user。
        assert_eq!(client_cfg.wire_user(), "");
        run(
            session_tx.subscribe(),
            visitor_cfg.clone(),
            client_cfg.clone(),
            String::new(),
        )
        .await
        .expect("登记 fallback visitor");
        assert_eq!(
            lookup_local_visitor("", &visitor_cfg.name)
                .await
                .unwrap()
                .target,
            "echo",
            "登录前按空身份拼目标"
        );

        // 模拟 OIDC prefetch 失败后 LoginResp 回显 / 登录插件改写 user：
        // visitor 没有重启，之后查表与建连都必须看到新身份。
        client_cfg.set_effective_user(Some("alice".into()));
        assert_eq!(
            lookup_local_visitor(&client_cfg.wire_user(), &visitor_cfg.name)
                .await
                .expect("按当前生效身份应能查到本地 visitor")
                .target,
            "alice.echo",
            "fallback 查表必须按当前 wire_user 算 target，而不是启动快照"
        );
        // token 模式登录插件再次改写 user。
        client_cfg.set_effective_user(Some("plugin-user".into()));
        assert_eq!(
            lookup_local_visitor(&client_cfg.wire_user(), &visitor_cfg.name)
                .await
                .unwrap()
                .target,
            "plugin-user.echo"
        );

        // 真正建一条 visitor 连接：NewVisitorConn 的 proxy_name 必须是新目标。
        client_cfg.set_effective_user(Some("alice".into()));
        let link = crate::link::ServerLink::open(client_cfg.clone(), None)
            .await
            .expect("构造控制链路");
        let session = Arc::new(ClientSession {
            link: Arc::new(link),
            run_id: Arc::new("visitor-run".into()),
            p2p: None,
        });
        let _ = session_tx.send(Some(session));
        let user_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let user_addr = user_listener.local_addr().unwrap();
        let user_client = TcpStream::connect(user_addr).await.unwrap();
        let (user_server, peer) = user_listener.accept().await.unwrap();
        let mut rx = session_tx.subscribe();
        let task_cfg = visitor_cfg.clone();
        let task_identity = client_cfg.clone();
        let task = tokio::spawn(async move {
            handle_user(
                &mut rx,
                task_cfg,
                WireIdentity::Config(task_identity),
                user_server,
                peer,
                0,
            )
            .await
        });
        let seen = tokio::time::timeout(Duration::from_secs(10), seen_rx)
            .await
            .expect("visitor 握手超时")
            .expect("假服务端未收到 NewVisitorConn");
        assert_eq!(
            seen, "alice.echo",
            "visitor 连接必须按登录后的当前 wire_user 拼目标"
        );
        task.abort();
        drop(user_client);
        let _ = stop_tx.send(());
        let _ = tokio::time::timeout(Duration::from_secs(5), server).await;
    }

    /// `serverUser` 显式覆盖优先于当前 `wire_user`，且不随登录身份变化。
    #[test]
    fn visitor_server_user_override_is_stable_across_wire_user_changes() {
        let cfg = VisitorConfig {
            name: "fixed".into(),
            server_name: "echo".into(),
            server_user: "carol".into(),
            ..Default::default()
        };
        assert_eq!(visitor_target(&cfg, ""), "carol.echo");
        assert_eq!(visitor_target(&cfg, "alice"), "carol.echo");
        let dynamic = VisitorConfig {
            server_user: String::new(),
            ..cfg
        };
        assert_eq!(visitor_target(&dynamic, "alice"), "alice.echo");
        assert_eq!(visitor_target(&dynamic, "plugin-user"), "plugin-user.echo");
    }

    /// `maxRetriesAnHour` 的令牌桶语义：初始满桶（burst = max），之后每个
    /// 重试消耗一个令牌，桶空后等待 `3600/max` 秒回填一个。
    #[test]
    fn retry_limiter_matches_upstream_token_bucket() {
        let mut limiter = RetryLimiter::hourly(8);
        for i in 0..8 {
            assert_eq!(
                limiter.take_or_delay(),
                Duration::ZERO,
                "前 8 次重试应直接通过（第 {i} 次）"
            );
        }
        let wait = limiter.take_or_delay();
        assert!(
            wait >= Duration::from_secs(449) && wait <= Duration::from_secs(451),
            "8 次/小时应约 450 秒回填一个令牌，实际 {wait:?}"
        );

        let mut slow = RetryLimiter::hourly(1);
        assert_eq!(slow.take_or_delay(), Duration::ZERO);
        let wait = slow.take_or_delay();
        assert!(
            wait >= Duration::from_secs(3599) && wait <= Duration::from_secs(3600),
            "1 次/小时应约 1 小时回填，实际 {wait:?}"
        );
        assert_eq!(
            RetryLimiter::hourly(0).burst,
            1.0,
            "0 不应构造出零突发令牌桶"
        );
    }

    /// `keepTunnelOpen = true`：没有任何本地连接时也会主动打洞一次；在
    /// `minRetryInterval` 内不重复打洞。与官方 `keepTunnelOpenWorker` 的初始
    /// `startTunnelCh <- struct{}{}` 对齐。
    #[tokio::test]
    async fn keep_tunnel_open_proactively_punches_without_local_connections() {
        let cc = Arc::new(ClientConfig {
            server_addr: "127.0.0.1".into(),
            server_port: 1,
            tcp_mux: false,
            tls_enable: false,
            p2p_enable: true,
            p2p_port: Some(12345),
            ..Default::default()
        });
        let (route, _punch_rx) = p2p::setup(&cc).await.expect("p2p setup 应给出 route");
        let generation = route.generation;
        let link = crate::link::ServerLink::open(cc.clone(), None)
            .await
            .expect("构造假控制链路");
        let session = Arc::new(ClientSession {
            link: Arc::new(link),
            run_id: Arc::new(unique("keepalive-run")),
            p2p: Some(route),
        });
        let (session_tx, session_rx) = watch::channel(Some(session));

        let cfg = VisitorConfig {
            name: unique("xtcp-keepalive"),
            visitor_type: "xtcp".into(),
            server_name: "target".into(),
            secret_key: "keepalive-sk".into(),
            keep_tunnel_open: true,
            max_retries_an_hour: 2,
            min_retry_interval: 60,
            ..Default::default()
        };
        let calls = Arc::new(AtomicUsize::new(0));
        let (peer_tx, _peer_rx) = tokio::sync::mpsc::unbounded_channel::<tokio::io::DuplexStream>();
        let punch: PunchFn = {
            let calls = calls.clone();
            Arc::new(move || {
                let calls = calls.clone();
                let peer_tx = peer_tx.clone();
                Box::pin(async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    Ok(Arc::new(FakeTunnel { peer_tx }) as Arc<dyn TunnelSession>)
                })
            })
        };
        let factory: KeepAlivePunchFactory = Arc::new(move |_, _| punch.clone());
        let task = tokio::spawn(keep_tunnel_open_worker(
            session_rx,
            cfg.clone(),
            WireIdentity::Fixed(Arc::new("alice".into())),
            factory,
            Duration::from_millis(20),
        ));

        for _ in 0..100 {
            if calls.load(Ordering::SeqCst) > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "keepTunnelOpen 必须在没有本地连接时主动打洞"
        );
        // 初始成功后在 minRetryInterval(60s) 内不应重复打洞。
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);

        task.abort();
        clear_tunnel_managers(generation);
        drop(session_tx);
    }

    /// Round 25：visitor-only reload 不重建控制会话（`route.generation` 不变），
    /// 但 `protocol` / `disableAssistedAddrs` 是可热改的 xtcp 调优字段。它们
    /// 必须参与 [`TunnelKey`]，否则 reload 后仍复用旧 manager 的 punch 闭包。
    #[tokio::test]
    async fn round25_reload_tuning_change_does_not_reuse_stale_tunnel_manager() {
        let cc = Arc::new(ClientConfig {
            server_addr: "127.0.0.1".into(),
            server_port: 1,
            tcp_mux: false,
            tls_enable: false,
            p2p_enable: true,
            p2p_port: Some(12345),
            ..Default::default()
        });
        let (route, _punch_rx) = p2p::setup(&cc).await.expect("p2p setup 应给出 route");
        clear_tunnel_managers(route.generation);
        let mut cfg = VisitorConfig {
            name: unique("xtcp-reload-tuning"),
            visitor_type: "xtcp".into(),
            server_name: "target".into(),
            secret_key: "reload-sk".into(),
            protocol: "quic".into(),
            ..Default::default()
        };
        let online = Arc::new(AtomicBool::new(true));
        let old_calls = Arc::new(AtomicUsize::new(0));
        let old_manager = tunnel_manager_for_with_punch(
            &route,
            &cfg,
            "alice",
            "alice.target",
            switchable_punch(old_calls.clone(), online.clone()),
        );

        // 与 visitor-only reload 一致：route.generation 不变，只改 protocol。
        cfg.protocol = "kcp".into();
        let new_calls = Arc::new(AtomicUsize::new(0));
        let new_manager = tunnel_manager_for_with_punch(
            &route,
            &cfg,
            "alice",
            "alice.target",
            switchable_punch(new_calls.clone(), online.clone()),
        );
        assert!(
            !Arc::ptr_eq(&old_manager, &new_manager),
            "protocol quic -> kcp 后不得复用旧 TunnelManager/punch 闭包"
        );
        let _stream = new_manager
            .acquire(None)
            .await
            .expect("protocol 改变后的新 manager 应能打洞");
        assert_eq!(
            old_calls.load(Ordering::SeqCst),
            0,
            "新协议 manager 不得再调用旧协议 punch"
        );
        assert_eq!(
            new_calls.load(Ordering::SeqCst),
            1,
            "新协议 manager 必须调用 reload 后的新 punch"
        );

        // 只改 disableAssistedAddrs（protocol 保持 kcp）同样要换 manager。
        cfg.nat_traversal.disable_assisted_addrs = true;
        let assisted_calls = Arc::new(AtomicUsize::new(0));
        let assisted_manager = tunnel_manager_for_with_punch(
            &route,
            &cfg,
            "alice",
            "alice.target",
            switchable_punch(assisted_calls.clone(), online.clone()),
        );
        assert!(
            !Arc::ptr_eq(&new_manager, &assisted_manager),
            "disableAssistedAddrs 改变后不得复用旧 TunnelManager/punch 闭包"
        );

        clear_tunnel_managers(route.generation);
    }

    /// Round 25：外层 run 任务被 reload abort 后，keepTunnelOpen worker 也必须
    /// 被取消，而不是变成 detached task 继续用旧目标打洞/重试。
    #[tokio::test]
    async fn round25_aborted_run_task_stops_keep_tunnel_open_worker() {
        fn alive() -> usize {
            tokio::runtime::Handle::current()
                .metrics()
                .num_alive_tasks()
        }
        let before = alive();
        let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("reserve port");
        let port = probe.local_addr().unwrap().port();
        drop(probe);
        let (_session_tx, session_rx) = watch::channel::<Option<Arc<ClientSession>>>(None);
        let cfg = VisitorConfig {
            name: unique("xtcp-keepalive-abort"),
            visitor_type: "xtcp".into(),
            server_name: "target".into(),
            secret_key: "keepalive-sk".into(),
            keep_tunnel_open: true,
            bind_addr: "127.0.0.1".into(),
            bind_port: i32::from(port),
            ..Default::default()
        };
        let run_task = tokio::spawn(run(
            session_rx,
            cfg,
            Arc::new(format!("alice-{}", std::process::id())),
            String::new(),
        ));
        let mut during = before;
        for _ in 0..200 {
            during = alive();
            if during >= before + 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            during,
            before + 2,
            "运行中的 xtcp visitor 应有外层 run + keepTunnelOpen 两个任务"
        );

        run_task.abort();
        let _ = run_task.await;
        let mut after = alive();
        for _ in 0..200 {
            after = alive();
            if after == before {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        eprintln!("round25 aborted run alive_tasks: before={before} during={during} after={after}");
        assert_eq!(
            after, before,
            "abort run 后 keepTunnelOpen worker 必须退出：alive_tasks {before} -> {during} -> {after}"
        );
    }

    /// Round 25：`bindPort = -1` 的 xtcp visitor 不监听本地端口，但官方语义下
    /// `keepTunnelOpen` worker 仍应保活。`run_tracked` 返回后 worker 的
    /// JoinHandle 留在调用方持有的 aux 中；reload/移除时 `stop_all` 必须让它退出。
    #[tokio::test]
    async fn round25_bind_port_negative_keepalive_is_tracked_and_stopped() {
        fn alive() -> usize {
            tokio::runtime::Handle::current()
                .metrics()
                .num_alive_tasks()
        }
        let before = alive();
        let (_session_tx, session_rx) = watch::channel::<Option<Arc<ClientSession>>>(None);
        let cfg = VisitorConfig {
            name: unique("xtcp-keepalive-no-listen"),
            visitor_type: "xtcp".into(),
            server_name: "target".into(),
            secret_key: "keepalive-sk".into(),
            keep_tunnel_open: true,
            bind_port: -1,
            ..Default::default()
        };
        let aux = Arc::new(VisitorAuxTasks::default());
        run_tracked(
            session_rx,
            cfg,
            Arc::new(format!("alice-{}", std::process::id())),
            String::new(),
            aux.clone(),
        )
        .await
        .expect("bindPort=-1 的 xtcp visitor 应登记 worker 后返回");

        let mut during = before;
        for _ in 0..200 {
            during = alive();
            if during == before + 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            during,
            before + 1,
            "run 返回后 bindPort=-1 的 keepTunnelOpen worker 仍应由 aux 跟踪存活"
        );

        aux.stop_all().await;
        let after = alive();
        assert_eq!(
            after, before,
            "stop_all 后 bindPort=-1 的 keepTunnelOpen worker 必须退出：alive_tasks {before} -> {during} -> {after}"
        );
    }
}
