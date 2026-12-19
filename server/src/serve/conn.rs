//! 连接接入与首帧探测。
//!
//! 职责：主端口的首字节探测（WebSocket 前缀 / TLS 自动识别）、`handle_stream`
//! 的 yamux 分层，以及 `handle_frp_stream` 的 ACL → 未认证闸门 → 握手 →
//! 按 `ServerAccept` 分发到控制 / 工作 / visitor 三条路径。
//!
//! 锁顺序契约：先读 `Registry` 的安全上下文 / 插件 / nlink（短暂快照），
//! 再取未认证握手名额；名额在握手结束立刻释放，之后才进入控制连接的
//! registry → client state → pool 锁序。本模块不嵌套获取后两者。
//!
//! 不变量：`YAMUX_VERSION_BYTE` / `PROBE_TIMEOUT` / `HANDSHAKE_TIMEOUT` 只读；
//! WebSocket 嗅探前缀由配置只读派生（见 [`ws_request_prefix`]）；
//! [`SessionLoginGate`] 在控制握手写出成功 `LoginResp` 之前（可被接纳时）或
//! 控制会话被 `Registry` 接纳 / 正常结束时置位；被 `max_clients` 拒绝的
//! 会话保持登录前闸门约束（yamux / QUIC 共用同一状态机）。工作连接**不**
//! 替会话置位 —— 官方只在控制登录时 `markLoggedIn`。

use portable_atomic::AtomicU64;
use std::{
    collections::HashSet,
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex, OnceLock,
    },
    time::Duration,
};

use anyhow::{Context, Result};
use nfrp_common::{
    config::ServerConfig,
    frp::{
        self,
        conn::{self, ServerAccept},
        mux::MuxCloseHandle,
        stream::{BoxStream, PrefixedStream},
    },
    http_upgrade, util, ws,
};
use tracing::{debug, info, warn};

use crate::registry::Registry;

use super::control::handle_control_with_gate;
use super::preauth::{acquire_preauth_slot, preauth_gate, PreauthSlot, PREAUTH_MAX};
use super::work::{handle_visitor, handle_work};

/// yamux 帧头的第一个字节是协议版本号（固定 0）。
///
/// frp v2 的魔术字以 `F`(0x46) 开头，两者不会混淆，服务端因此可以自动探测。
const YAMUX_VERSION_BYTE: u8 = 0x00;

/// 探测首字节的超时时间。
pub(super) const PROBE_TIMEOUT: Duration = Duration::from_secs(10);

/// **整个登录握手**的总超时。
///
/// `PROBE_TIMEOUT` 只作用在每次 `read` 上 ⇒ 对端每 9 秒发一个字节就能
/// 无限期挂住一条**未认证**的连接（slowloris）。而 `max_clients` 要等登录
/// 之后才检查，所以这条路径完全没有闸门。
///
/// 取 30s：正常握手是毫秒级（本地实测 ~2ms），30s 足以覆盖高延迟链路
/// 与 OIDC 首次验签（JWKS 已在启动时预热），超时即断开。
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
/// 官方 `prelogin_gate.go`：单个多路复用会话在登录前最多接受 2 条流。
const PRE_LOGIN_MAX_STREAMS: usize = 2;
/// 官方 `prelogin_gate.go`：多路复用会话从建立到登录成功最多 30 秒。
const PRE_LOGIN_TIMEOUT: Duration = Duration::from_secs(30);
/// 未实际接纳的 QUIC 控制失败后，给刚写出的拒绝响应（如 max_clients 的
/// `NewProxyResp`）留一点发送 / 客户端读取时间，再 `conn.close` 整条连接。
/// 立即 close 可能让客户端只看到 `connection lost` 而读不到拒绝文案。
const QUIC_REJECT_CLOSE_GRACE: Duration = Duration::from_millis(150);

/// 一条多路复用会话（yamux / QUIC / NLink QUIC）的登录前闸门。
///
/// 官方 `prelogin_gate.go`：会话在登录成功前最多接受 2 条流、30 秒内必须完成
/// 登录；登录成功后不再限制。关键在"登录成功"的判定时点（Round 27 F2）：
/// 官方在**写出成功 LoginResp 之前**就调用 `markLoggedIn`，因为客户端一读到
/// LoginResp 就会立刻并发打开工作 / visitor stream。我们的握手在返回前已经写出
/// LoginResp，所以标记必须由握手里的 `on_login_accepted` 回调完成，不能等
/// `handle_control` 返回或 `registry.insert`。
///
/// Round 28：`may_admit` 只表示"写 LoginResp 时看起来可能被接纳"（还有空名额 /
/// 同 run_id 替换 / NLink 续传），它只是 **provisional**（临时）免闸状态；真正
/// commit 必须等 `handle_control` 完成 `registry.insert` / 续传 `reattach` 后
/// 调用 [`Self::note_admitted`]。登记前失败（例如 `max_clients` 并发抢满、NLink
/// 帧写失败）会在 [`Self::finish_control`]`(..., false)` 回滚 provisional，会话
/// 重新受 2 流 / 30 秒预算约束。
///
/// `authed` 只在以下两件事之后置位：
/// * `note_admitted`（`handle_control` 已把本次控制会话真正登记进 `Registry`）；
/// * `finish_control(..., true)`（控制循环正常返回 / 续传暂停）。
///
/// 控制任务退出时，只有真正 `authed` 的会话才关闭 yamux；`max_clients` 拒绝等
/// 未接纳的失败由 [`Self::on_control_task_end`] 保留会话，让登录前闸门继续计数。
/// QUIC 没有独立接受循环可承载后续预算，未接纳的控制失败也直接关闭整条 QUIC
/// 连接（[`SessionClose::closes_unadmitted_control_end`]）。
pub(super) struct SessionLoginGate {
    authed: AtomicBool,
    /// 控制流握手已通过、但 `handle_control` 尚未确认登记 / 返回的会话。
    pending: Mutex<Vec<PendingControl>>,
    /// 登录前已接纳的流数（只统计未登录时接的那 2 条）。
    prelogin_accepted: AtomicUsize,
    /// 状态变化通知：供 yamux accept 循环在 provisional 回滚后重新套用 30s
    /// 截止时间（`notify_one` 会为尚未开始等待的循环保留一个许可）。
    state_changed: tokio::sync::Notify,
    /// 会话关闭动作（yamux / QUIC 各一种）。
    close: Option<SessionClose>,
    /// 控制流活动代次：QUIC 控制结束时延迟关闭整条连接；若宽限内有新控制流
    /// 开始/接纳（NLink 允许一条 QUIC 连接承载多条控制流），旧定时关闭作废。
    control_epoch: Arc<AtomicU64>,
    /// 已接纳且仍存活的控制流集合 / 数量。NLink 同一条 QUIC/yamux 会话可承载
    /// 多条控制流：只有最后一条已接纳控制流结束（且没有新流在宽限内开始）时
    /// 才关闭整条会话，避免 A 结束把仍在运行的 B 一起掐掉。
    admitted_runs: Mutex<HashSet<String>>,
    active_controls: AtomicUsize,
}

struct PendingControl {
    run_id: String,
    /// 写 LoginResp 时判断本次登录可能被 `Registry` 接纳（有空名额 / 替换已有
    /// run_id / NLink 续传）。为真则在 pending 期间临时免闸（官方 `markLoggedIn`
    /// 早于 LoginResp 的语义，见 Round 27 F2）；实际登记由 `note_admitted` 确认。
    may_admit: bool,
}

/// 会话级关闭动作：yamux 通过驱动关闭，QUIC 直接关整条连接。
enum SessionClose {
    Mux(MuxCloseHandle),
    Quic(quinn::Connection),
}

impl SessionClose {
    fn close(&self) {
        match self {
            Self::Mux(handle) => handle.close(),
            Self::Quic(conn) => conn.close(0u32.into(), b"control session ended"),
        }
    }

    /// 未实际接纳（写 LoginResp 后登记失败 / 被拒）的控制任务退出时是否也
    /// 关闭整条会话：QUIC 直接关连接；yamux 保留会话给 2 流 / 30 秒预算。
    fn closes_unadmitted_control_end(&self) -> bool {
        matches!(self, Self::Quic(_))
    }
}

impl SessionLoginGate {
    /// 不带会话关闭动作的闸门（单元测试 / 直接驱动 gate 用）。
    #[allow(dead_code)]
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self {
            authed: AtomicBool::new(false),
            pending: Mutex::new(Vec::new()),
            prelogin_accepted: AtomicUsize::new(0),
            state_changed: tokio::sync::Notify::new(),
            close: None,
            control_epoch: Arc::new(AtomicU64::new(0)),
            admitted_runs: Mutex::new(HashSet::new()),
            active_controls: AtomicUsize::new(0),
        })
    }

    /// yamux 会话用：带上 `MuxAcceptor` 的关闭句柄。
    pub(super) fn new_with_close(close: MuxCloseHandle) -> Arc<Self> {
        Arc::new(Self {
            authed: AtomicBool::new(false),
            pending: Mutex::new(Vec::new()),
            prelogin_accepted: AtomicUsize::new(0),
            state_changed: tokio::sync::Notify::new(),
            close: Some(SessionClose::Mux(close)),
            control_epoch: Arc::new(AtomicU64::new(0)),
            admitted_runs: Mutex::new(HashSet::new()),
            active_controls: AtomicUsize::new(0),
        })
    }

    /// QUIC 会话用：控制任务退出 / 失败时通过 `conn.close(...)` 关闭整条连接。
    pub(super) fn new_with_quic_close(conn: quinn::Connection) -> Arc<Self> {
        Arc::new(Self {
            authed: AtomicBool::new(false),
            pending: Mutex::new(Vec::new()),
            prelogin_accepted: AtomicUsize::new(0),
            state_changed: tokio::sync::Notify::new(),
            close: Some(SessionClose::Quic(conn)),
            control_epoch: Arc::new(AtomicU64::new(0)),
            admitted_runs: Mutex::new(HashSet::new()),
            active_controls: AtomicUsize::new(0),
        })
    }

    fn lock_pending(&self) -> std::sync::MutexGuard<'_, Vec<PendingControl>> {
        self.pending.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// 握手**写出成功 `LoginResp` 之前**调用：登记待定控制流以及当时是否
    /// 可能被 `Registry` 接纳。`may_admit` 为真时只在本次 pending 期间临时
    /// 免闸；实际登记必须等 [`Self::note_admitted`]。
    pub(super) fn mark_login_resp(&self, run_id: &str, may_admit: bool) {
        self.control_epoch.fetch_add(1, Ordering::AcqRel);
        let mut g = self.lock_pending();
        if let Some(p) = g.iter_mut().find(|p| p.run_id == run_id) {
            p.may_admit |= may_admit;
        } else {
            g.push(PendingControl {
                run_id: run_id.to_string(),
                may_admit,
            });
        }
        drop(g);
        self.state_changed.notify_one();
    }

    /// 控制流握手返回（或测试直接调用）时登记待定 `run_id`；是否已登录仍以
    /// `may_admit` / `note_admitted` / `finish_control(ok=true)` 为准。
    pub(super) fn begin_control(&self, run_id: &str) {
        self.control_epoch.fetch_add(1, Ordering::AcqRel);
        let mut g = self.lock_pending();
        if !g.iter().any(|p| p.run_id == run_id) {
            g.push(PendingControl {
                run_id: run_id.to_string(),
                may_admit: false,
            });
            drop(g);
            self.state_changed.notify_one();
        }
    }

    /// `handle_control` 已把本次控制会话**真正登记进 `Registry`**（`insert`
    /// 成功 / 续传 `reattach`）。从此即使控制循环随后异常退出，本会话也已是
    /// 已登录会话（Round 28：只有这里或 `finish_control(ok=true)` 才 commit）。
    pub(super) fn note_admitted(&self, run_id: &str) {
        self.control_epoch.fetch_add(1, Ordering::AcqRel);
        if self
            .admitted_runs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(run_id.to_string())
        {
            self.active_controls.fetch_add(1, Ordering::AcqRel);
        }
        self.authed.store(true, Ordering::Release);
        self.state_changed.notify_one();
    }

    /// `handle_control` 结束：`Ok` 说明会话已经登记 / 接管过，直接 commit；
    /// `Err` 时移除待定项，未 `note_admitted` 的 provisional 状态随之回滚，
    /// 会话重新受登录前闸门约束。
    pub(super) fn finish_control(&self, run_id: &str, ok: bool) {
        if ok {
            self.control_epoch.fetch_add(1, Ordering::AcqRel);
            if self
                .admitted_runs
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(run_id.to_string())
            {
                self.active_controls.fetch_add(1, Ordering::AcqRel);
            }
            self.authed.store(true, Ordering::Release);
        }
        self.lock_pending().retain(|p| p.run_id != run_id);
        self.state_changed.notify_one();
    }

    /// 回滚待定控制项（握手 / 登记前失败）。不改变已 `authed` 的会话。
    pub(super) fn rollback_pending(&self, run_id: Option<&str>) {
        let mut g = self.lock_pending();
        let before = g.len();
        match run_id {
            Some(id) => g.retain(|p| p.run_id != id),
            None => g.clear(),
        }
        let changed = g.len() != before;
        drop(g);
        if changed {
            self.state_changed.notify_one();
        }
    }

    /// 当前是否已经登录成功（`note_admitted` / `finish_control(ok)`），或正处
    /// 于成功 LoginResp 已写、等待实际登记的 provisional 窗口。
    pub(super) fn is_logged_in(&self) -> bool {
        if self.authed.load(Ordering::Acquire) {
            return true;
        }
        self.lock_pending().iter().any(|p| p.may_admit)
    }

    /// 是否已经由实际登记 / 正常结束确认登录成功（不含 provisional）。
    pub(super) fn is_authed(&self) -> bool {
        self.authed.load(Ordering::Acquire)
    }

    /// 等待任意 gate 状态变化（供 yamux accept 循环在 provisional 回滚后
    /// 重新判断截止时间）。
    pub(super) async fn changed(&self) {
        self.state_changed.notified().await;
    }

    /// 接纳一条新流：已登录（含 provisional）则不计数；登录前则累计，超过 2
    /// 条返回 false（调用方应关闭整条会话，与官方 `preLoginGate.allowStream`
    /// 一致）。
    pub(super) fn allow_stream(&self) -> bool {
        if self.is_logged_in() {
            return true;
        }
        self.prelogin_accepted.fetch_add(1, Ordering::Relaxed) < PRE_LOGIN_MAX_STREAMS
    }

    /// 关闭本会话（yamux / QUIC 均支持）。幂等。
    pub(super) fn close_session(&self) {
        if let Some(close) = &self.close {
            close.close();
        }
    }

    /// 未实际接纳的控制任务失败后关闭 QUIC 会话（带一点发送宽限，避免与
    /// 刚写出的拒绝响应竞态）；yamux 直接走 `close_session`。
    fn close_unadmitted_control_session(&self) {
        match &self.close {
            Some(SessionClose::Quic(conn)) => {
                let conn = conn.clone();
                tokio::spawn(async move {
                    tokio::time::sleep(QUIC_REJECT_CLOSE_GRACE).await;
                    conn.close(0u32.into(), b"control session ended");
                });
            }
            _ => self.close_session(),
        }
    }

    /// 控制任务退出（正常结束、失败或被取消）时调用：
    ///
    /// * 已实际登记（`authed`）：关闭会话（yamux 与 QUIC 都关）；
    /// * 未实际登记：回滚该 `run_id` 的 provisional 项；yamux 保留会话让 2 流 /
    ///   30 秒预算继续生效，QUIC 直接关闭整条连接。
    pub(super) fn on_control_task_end(&self, run_id: Option<&str>) {
        let was_admitted = if let Some(id) = run_id {
            self.rollback_pending(Some(id));
            let removed = self
                .admitted_runs
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(id);
            if removed {
                self.active_controls.fetch_sub(1, Ordering::AcqRel);
            }
            removed
        } else {
            // 旧调用点 / 测试可能不给 run_id：只能按会话已接纳处理，并尽量
            // 递减一次活跃计数。
            let mut prev = self.active_controls.load(Ordering::Acquire);
            while prev > 0 {
                match self.active_controls.compare_exchange_weak(
                    prev,
                    prev - 1,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => {
                        self.finish_control_end(true);
                        return;
                    }
                    Err(actual) => prev = actual,
                }
            }
            self.authed.load(Ordering::Acquire)
        };
        let _ = self.finish_control_end(was_admitted);
    }

    /// 公共收尾：活跃控制流归零后关闭会话（QUIC 延迟宽限；yamux 立即）。
    fn finish_control_end(&self, was_admitted: bool) -> bool {
        let no_active_controls = self.active_controls.load(Ordering::Acquire) == 0;
        if self.authed.load(Ordering::Acquire) && no_active_controls {
            match &self.close {
                // NLink 可在一条 QUIC 连接上跑多条控制流；一条流结束不能立刻
                // 掐掉其他流。延迟一个短宽限，若期间有新控制流活动则取消；
                // 普通单流 QUIC 仍会在宽限后关闭整条连接，不留悬空会话。
                Some(SessionClose::Quic(conn)) => {
                    let conn = conn.clone();
                    let epoch = self.control_epoch.clone();
                    let seen = epoch.load(Ordering::Acquire);
                    tokio::spawn(async move {
                        tokio::time::sleep(QUIC_IDLE_CLOSE_GRACE).await;
                        if epoch.load(Ordering::Acquire) == seen {
                            conn.close(0u32.into(), b"control session ended");
                        }
                    });
                }
                _ => self.close_session(),
            }
        } else if no_active_controls
            && self
                .close
                .as_ref()
                .is_some_and(SessionClose::closes_unadmitted_control_end)
        {
            self.close_unadmitted_control_session();
        }
        was_admitted
    }
}

/// QUIC 控制流结束后等待新控制流的宽限窗口（NLink 多路复用）。普通单流会在
/// 这段时间后关闭整条连接；新控制流开始/接纳会推进代次并取消旧定时器。
const QUIC_IDLE_CLOSE_GRACE: std::time::Duration = std::time::Duration::from_secs(1);

/// 控制流任务的 RAII 守卫：`on_login_accepted` 回调触发后，任务无论正常
/// 返回、报错还是被取消（runtime shutdown / abort），都会按 gate 的
/// admitted / 未接纳策略收尾；`run_id` 由回调记录，用于精确回滚 provisional。
struct SessionControlGuard {
    gate: Arc<SessionLoginGate>,
    is_control: Arc<AtomicBool>,
    run_id: Arc<OnceLock<String>>,
}

impl Drop for SessionControlGuard {
    fn drop(&mut self) {
        if self.is_control.load(Ordering::Acquire) {
            self.gate
                .on_control_task_end(self.run_id.get().map(String::as_str));
        }
    }
}

/// 默认 WebSocket 路径（`/~!frp`）下的升级请求前缀：`"GET " + FrpWebsocketPath`。
///
/// **与官方 frps 的判定完全一致**（`server/service.go`）：
///
/// ```ignore
/// websocketPrefix := []byte("GET " + netpkg.FrpWebsocketPath)
/// websocketLn := svr.muxer.Listen(0, uint32(len(websocketPrefix)), func(data []byte) bool {
///     return bytes.Equal(data, websocketPrefix)
/// })
/// ```
///
/// 官方只认固定路径 `/~!frp`；NFRP 额外提供了 `[transport.websocket] path`
/// 配置，服务端实际嗅探的前缀由 [`ws_request_prefix`] 按
/// `cfg.websocket.effective_path()` 动态计算（默认值就是这里的 10 字节）。
///
/// 还要注意：
///
/// 1. **默认路径不需要服务端配置**：frpc 用默认 `/~!frp` 时，frps 侧一行
///    配置都不用改；自定义 `path` 则必须两边一致。
/// 2. **判据是"精确等于 `GET {effective_path}`"**，不是解析 HTTP —— 少一个
///    字节都不算（与官方 `bytes.Equal` 的 mux 前缀匹配同口径）。
/// 3. **必须在 TLS 之前**：这个前缀是明文发在 TCP 端口上的。反过来说，
///    `tls + websocket` 在官方 frps 上也是连不上的（首字节是 0x16 不是 `G`），
///    `wss` 要靠前置的 nginx 之类终结 TLS —— 这不是我们偷懒，是官方就这样。
pub(super) const WS_PREFIX: &[u8] = b"GET /~!frp";

/// 当前配置下服务端应嗅探的 WebSocket 请求行前缀（`GET {effective_path}`）。
///
/// 默认 `path` 为空 ⇒ [`WS_PREFIX`]；自定义 `path` 时跟着配置走。主端口 mux
/// 分类（`serve/startup.rs`）与这里共用同一份派生逻辑，避免只改了一处。
pub(super) fn ws_request_prefix(cfg: &ServerConfig) -> Vec<u8> {
    cfg.websocket.request_prefix()
}

/// 主端口升级请求行的联合判定结果（WebSocket + HTTP Upgrade）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum UpgradeLineMatch {
    /// 命中 `[transport.websocket]` 的请求行。
    WebSocket,
    /// 命中 `[transport.httpUpgrade]` 的请求行。
    HttpUpgrade,
    /// 两者路径配置相同，需读完请求头按 `Upgrade` 令牌决定。
    Ambiguous,
    /// 现有字节仍是某一路径的前缀，需要继续读。
    NeedMore,
    /// 两路都不匹配（普通 HTTP / 裸 frp / TLS）。
    None,
}

/// 联合判定 `GET {path} `：WebSocket 与 HTTP Upgrade 共用一个主端口嗅探器。
///
/// 两条路径默认不同（`/~!frp` vs `/~!frp-upgrade`），都能被精确区分。
/// 若用户把两条路径配成同一个，则返回 [`UpgradeLineMatch::Ambiguous`]，
/// 由调用者读完请求头后按 `Upgrade` 令牌（`frp` vs `websocket`）决定。
pub(super) fn classify_upgrade_request_line(head: &[u8], cfg: &ServerConfig) -> UpgradeLineMatch {
    use nfrp_common::http_upgrade::RequestLineMatch as Hu;
    use nfrp_common::ws::RequestLineMatch as Ws;

    let ws = cfg.websocket.classify_request_line(head);
    let http_upgrade = cfg.http_upgrade.classify_request_line(head);
    match (ws, http_upgrade) {
        (Ws::WebSocket, Hu::HttpUpgrade) => UpgradeLineMatch::Ambiguous,
        (Ws::WebSocket, _) => UpgradeLineMatch::WebSocket,
        (_, Hu::HttpUpgrade) => UpgradeLineMatch::HttpUpgrade,
        (Ws::NeedMore, _) | (_, Hu::NeedMore) => UpgradeLineMatch::NeedMore,
        _ => UpgradeLineMatch::None,
    }
}

/// 联合嗅探最多需要读的字节数：两条请求行前缀中较长者 + 分隔空格。
fn upgrade_probe_need(cfg: &ServerConfig) -> usize {
    ws_request_prefix(cfg)
        .len()
        .max(cfg.http_upgrade.request_prefix().len())
        + 1
}

/// 在 `head` 已有若干字节的基础上，继续读到能判定请求行（或读满上限）。
async fn read_upgrade_probe<R>(
    stream: &mut R,
    timeout: Duration,
    cfg: &ServerConfig,
    mut head: Vec<u8>,
) -> std::io::Result<Vec<u8>>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let max = upgrade_probe_need(cfg);
    let deadline = tokio::time::Instant::now() + timeout;
    while classify_upgrade_request_line(&head, cfg) == UpgradeLineMatch::NeedMore
        && head.len() < max
    {
        let want = (max - head.len()).min(256);
        let mut chunk = [0u8; 256];
        match tokio::time::timeout_at(
            deadline,
            tokio::io::AsyncReadExt::read(stream, &mut chunk[..want]),
        )
        .await
        {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => head.extend_from_slice(&chunk[..n]),
            Ok(Err(e)) => return Err(e),
            Err(_) => break,
        }
    }
    Ok(head)
}

/// 两条升级路径配置相同时，读完请求头并按 `Upgrade` 令牌消除歧义。
async fn resolve_ambiguous_upgrade<R>(
    stream: &mut R,
    timeout: Duration,
    cfg: &ServerConfig,
    mut head: Vec<u8>,
) -> std::io::Result<(UpgradeLineMatch, Vec<u8>)>
where
    R: tokio::io::AsyncRead + Unpin,
{
    const MAX_UPGRADE_HEAD: usize = 16 * 1024;
    let deadline = tokio::time::Instant::now() + timeout;
    while !head.windows(4).any(|w| w == b"\r\n\r\n") && head.len() < MAX_UPGRADE_HEAD {
        let mut chunk = [0u8; 1024];
        match tokio::time::timeout_at(deadline, tokio::io::AsyncReadExt::read(stream, &mut chunk))
            .await
        {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => head.extend_from_slice(&chunk[..n]),
            Ok(Err(e)) => return Err(e),
            Err(_) => break,
        }
    }
    use nfrp_common::http_upgrade::UpgradeKind;
    let resolved = match http_upgrade::upgrade_kind_from_head_bytes(&head) {
        // `frp` 令牌只可能是 HTTP Upgrade。
        Some(UpgradeKind::Frp) => UpgradeLineMatch::HttpUpgrade,
        // 同名路径下的 `websocket`：服务端 httpUpgrade.upgrade 配成 websocket 时
        // 优先 HTTP Upgrade（允许伪装与旧 WS 在同一路径共存）；否则保持旧 WS 行为。
        Some(UpgradeKind::WebSocket) => {
            if cfg.http_upgrade.effective_upgrade() == UpgradeKind::WebSocket.as_token() {
                UpgradeLineMatch::HttpUpgrade
            } else {
                UpgradeLineMatch::WebSocket
            }
        }
        None => UpgradeLineMatch::WebSocket,
    };
    Ok((resolved, head))
}

/// `handle_conn` 内部嗅探结果：升级成功 / 不是升级 / 对端已关闭。
enum Sniffed<S> {
    Upgrade(BoxStream),
    NotUpgrade(PrefixedStream<S>),
    Closed,
}

/// 在一条流上嗅探并完成 WebSocket / HTTP Upgrade 握手。
///
/// 既用于主端口的明文连接（`head` 里带着已读到的 `GET` 首字节），也用于
/// TLS 终结后的流（`head` 为空，函数自己先读首字节）—— `http-upgrade-tls`
/// 就是后者。
async fn sniff_upgrade<S>(
    mut stream: S,
    cfg: Arc<ServerConfig>,
    peer: SocketAddr,
    mut head: Vec<u8>,
) -> Result<Sniffed<S>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    if head.is_empty() {
        let mut first = [0u8; 1];
        match tokio::time::timeout(
            PROBE_TIMEOUT,
            tokio::io::AsyncReadExt::read(&mut stream, &mut first),
        )
        .await
        {
            Ok(Ok(0)) => return Ok(Sniffed::Closed),
            Ok(Ok(_)) => head.push(first[0]),
            Ok(Err(e)) => return Err(e).context("读取首字节失败"),
            Err(_) => {
                debug!(%peer, "等待首字节超时，断开");
                return Ok(Sniffed::Closed);
            }
        }
    }
    if head[0] != b'G' {
        return Ok(Sniffed::NotUpgrade(PrefixedStream::new(head, stream)));
    }

    let mut head = read_upgrade_probe(&mut stream, PROBE_TIMEOUT, &cfg, head)
        .await
        .context("读取 HTTP Upgrade 请求行失败")?;
    let mut matched = classify_upgrade_request_line(&head, &cfg);
    if matched == UpgradeLineMatch::Ambiguous {
        let (resolved, resolved_head) =
            resolve_ambiguous_upgrade(&mut stream, PROBE_TIMEOUT, &cfg, head)
                .await
                .context("读取 HTTP Upgrade 请求头失败")?;
        head = resolved_head;
        matched = resolved;
    }

    match matched {
        UpgradeLineMatch::WebSocket => {
            let raw: BoxStream = Box::pin(PrefixedStream::new(head, stream));
            let ws = match tokio::time::timeout(PROBE_TIMEOUT, ws::accept(raw)).await {
                Ok(r) => r.context("WebSocket 升级失败（关闭连接）")?,
                Err(_) => {
                    debug!(%peer, "WebSocket 握手超时（{:?}），断开", PROBE_TIMEOUT);
                    return Ok(Sniffed::Closed);
                }
            };
            info!(%peer, "WebSocket 控制连接已建立");
            Ok(Sniffed::Upgrade(Box::pin(ws)))
        }
        UpgradeLineMatch::HttpUpgrade => {
            let raw: BoxStream = Box::pin(PrefixedStream::new(head, stream));
            let upgraded = match tokio::time::timeout(
                PROBE_TIMEOUT,
                http_upgrade::accept_with_config(raw, &cfg.http_upgrade),
            )
            .await
            {
                Ok(r) => r.context("HTTP Upgrade 升级失败（关闭连接）")?,
                Err(_) => {
                    debug!(%peer, "HTTP Upgrade 握手超时（{:?}），断开", PROBE_TIMEOUT);
                    return Ok(Sniffed::Closed);
                }
            };
            info!(
                %peer,
                path = %cfg.http_upgrade.effective_path(),
                upgrade = %cfg.http_upgrade.effective_upgrade(),
                "HTTP Upgrade 控制连接已建立"
            );
            Ok(Sniffed::Upgrade(Box::pin(upgraded)))
        }
        _ => Ok(Sniffed::NotUpgrade(PrefixedStream::new(head, stream))),
    }
}

// ---------------------------------------------------------------------------
// 连接分发
// ---------------------------------------------------------------------------

pub(super) async fn handle_conn<S>(
    mut stream: S,
    peer: SocketAddr,
    cfg: Arc<ServerConfig>,
    registry: Arc<Registry>,
    local_addr: Option<SocketAddr>,
) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    // 第零层：升级嗅探（WebSocket / HTTP Upgrade）。**必须在 TLS 之前**，理由见
    // [`WS_PREFIX`]：明文升级请求的首字节是 `G`，TLS 握手首字节是 0x16/0x17。
    //
    // 只先读 1 个字节：不是 `G` 就立刻还回去、原样往下走，
    // 非升级的客户端因此只多付一次"首字节到达"的等待，与改造前等价
    // （下面 `tls::accept_server` 本来也要做同样的探测）。
    let mut first = [0u8; 1];
    match tokio::time::timeout(
        PROBE_TIMEOUT,
        tokio::io::AsyncReadExt::read(&mut stream, &mut first),
    )
    .await
    {
        Ok(Ok(0)) => return Ok(()),
        Ok(Ok(_)) => {}
        Ok(Err(e)) => return Err(e).context("读取首字节失败"),
        Err(_) => {
            debug!(%peer, "等待首字节超时，断开");
            return Ok(());
        }
    }

    if first[0] == b'G' {
        match sniff_upgrade(stream, cfg.clone(), peer, vec![first[0]]).await? {
            // 升级之后先按官方线序做一次“WS 之后的 TLS”探测：
            //   protocol=`websocket` + tls.enable=true（默认开）时，官方 frpc
            //   先发明文 WS 握手，再把 TLS 套在 WS 流之上（connector.go 的
            //   hook 顺序 / service.go 的 CheckAndEnableTLS 在 WS 之后）。
            //   纯明文 WS / HTTP Upgrade 的首字节不是 0x16/0x17，会被原样
            //   回填，所以这一步对它们是透明的。
            Sniffed::Upgrade(stream) => {
                let stream = tls_after_upgrade(stream, cfg.effective_tls_force()).await?;
                return handle_stream(stream, peer, cfg, registry, local_addr).await;
            }
            Sniffed::NotUpgrade(stream) => {
                let stream = frp::tls::accept_server(stream, true, cfg.effective_tls_force())
                    .await
                    .context("TLS 协商失败")?;
                return handle_after_tls(stream, peer, cfg, registry, local_addr).await;
            }
            Sniffed::Closed => return Ok(()),
        }
    }

    let stream: BoxStream = Box::pin(PrefixedStream::new(vec![first[0]], stream));
    // 第一层：TLS。靠首字节自动识别（0x17 = frp 自定义首字节，0x16 = 标准 TLS）。
    let stream = frp::tls::accept_server(stream, true, cfg.effective_tls_force())
        .await
        .context("TLS 协商失败")?;
    handle_after_tls(stream, peer, cfg, registry, local_addr).await
}

/// 在已经完成 WebSocket / HTTP Upgrade 握手的流上按需再做一次 TLS。
///
/// 官方 `websocket` + `transport.tls.enable=true` 的线序是「明文 WS → TLS →
/// yamux/frp」；`wss` 与 `http-upgrade-tls`（以及旧版 NFRP 的 `websocket` +
/// TLS）走「TLS → WS/HTTP Upgrade」，由 [`handle_after_tls`] 处理，不会再调用
/// 这里。
///
/// `force` 传入 `cfg.effective_tls_force()` 仅适用于“这条流尚未被 TLS 终结”的
/// 路径；HTTP.sys HTTPS 前缀已经在内核终止 TLS（升级后是裸 frp 字节），调用方
/// 应传 `false`，否则 `tls.force=true` 会把明文 frp 首字节误判为“非 TLS”。
pub(super) async fn tls_after_upgrade(stream: BoxStream, force: bool) -> Result<BoxStream> {
    frp::tls::accept_server(stream, true, force)
        .await
        .context("TLS 协商失败")
}

/// TLS 终结之后再嗅探一次 HTTP Upgrade。
///
/// `http-upgrade-tls` 的线序是 `TCP -> TLS -> HTTP GET`，服务端在解密后的流上
/// 才能看到 `GET {path} HTTP/1.1`；`http-upgrade` 在 `transport.tls.enable =
/// true` 时也走这条路。明文 frp / yamux 会原样落回 [`handle_stream`]。
async fn handle_after_tls(
    stream: BoxStream,
    peer: SocketAddr,
    cfg: Arc<ServerConfig>,
    registry: Arc<Registry>,
    local_addr: Option<SocketAddr>,
) -> Result<()> {
    match sniff_upgrade(stream, cfg.clone(), peer, Vec::new()).await? {
        Sniffed::Upgrade(stream) => handle_stream(stream, peer, cfg, registry, local_addr).await,
        Sniffed::NotUpgrade(stream) => {
            handle_stream(Box::pin(stream), peer, cfg, registry, local_addr).await
        }
        Sniffed::Closed => Ok(()),
    }
}

/// yamux accept 循环等待下一条流的三种结果。
pub(super) enum NextMuxStream {
    Stream(Option<BoxStream>),
    GateChanged,
    /// 截止时间到点时仍处于 provisional（LoginResp 已写、登记未完成）。
    ProvisionalTimeout,
    Timeout,
}

/// 等待 yamux 的下一条流，同时维护登录前 30 秒截止（Round 28）。
///
/// * 已实际登录（`is_authed`）：官方语义，不再有登录截止时间；
/// * 登录前 / provisional（`may_admit` 临时免闸）：同时监听截止时间与 gate
///   状态变化。若截止时仍只是 provisional（LoginResp 已写、登记未完成），
///   暂时解除截止等待状态变化（回滚时由调用方重新武装截止，见
///   `GateChanged` 分支）；若已回滚则返回 `Timeout` 让调用方关会话。
// 每个分支都立即 return：保留 `loop` 便于以后加状态重试；clippy 1.100 的
// `never_loop` 会把它当 deny-level 报错（Round 28 集成时阻塞 clippy）。
#[allow(clippy::never_loop)]
pub(super) async fn wait_next_mux_stream(
    acceptor: &mut frp::mux::MuxAcceptor,
    gate: &SessionLoginGate,
    deadline: tokio::time::Instant,
    deadline_armed: bool,
) -> NextMuxStream {
    loop {
        if gate.is_authed() {
            return NextMuxStream::Stream(acceptor.accept().await);
        }
        if deadline_armed {
            tokio::select! {
                biased;
                _ = gate.changed() => return NextMuxStream::GateChanged,
                s = acceptor.accept() => return NextMuxStream::Stream(s),
                _ = tokio::time::sleep_until(deadline) => {
                    if gate.is_logged_in() {
                        // 仅 provisional：LoginResp 已写但登记未完成。继续等，
                        // 调用方会把 deadline 解除（deadline_armed=false）。
                        return NextMuxStream::ProvisionalTimeout;
                    }
                    return NextMuxStream::Timeout;
                }
            }
        } else {
            tokio::select! {
                biased;
                _ = gate.changed() => return NextMuxStream::GateChanged,
                s = acceptor.accept() => return NextMuxStream::Stream(s),
            }
        }
    }
}

/// 在一条已就绪的流上继续分层（yamux / frp 握手）。
///
/// QUIC 的每条双向流本身就是独立的 frp 连接、自带加密与多路复用，不走
/// 这里，而是由 [`serve_quic_connection`] 在整条 QUIC 连接上套登录前闸门后
/// 逐流调用 [`handle_frp_stream`]（与 yamux 同一套闸门状态机）。
pub(super) async fn handle_stream(
    stream: BoxStream,
    peer: SocketAddr,
    cfg: Arc<ServerConfig>,
    registry: Arc<Registry>,
    local_addr: Option<SocketAddr>,
) -> Result<()> {
    // 第二层：yamux（可选）。自动探测，兼容 tcpMux=true / false 的客户端。
    if cfg.tcp_mux {
        let mut stream = stream;
        let mut first = [0u8; 1];
        let n = match tokio::time::timeout(
            PROBE_TIMEOUT,
            tokio::io::AsyncReadExt::read(&mut stream, &mut first),
        )
        .await
        {
            Ok(r) => r?,
            Err(_) => {
                debug!(%peer, "等待首字节超时，断开");
                return Ok(());
            }
        };
        if n == 0 {
            return Ok(());
        }
        if first[0] == YAMUX_VERSION_BYTE {
            // yamux 会话：每个 stream 都是一条独立的 frp 连接
            // yamux 保活：0 / 官方允许的负数 = 关闭。
            let mut acceptor = frp::mux::serve(
                Box::pin(PrefixedStream::new(vec![first[0]], stream)),
                frp::mux::MuxKeepalive::from_secs(cfg.tcp_mux_keepalive_interval.max(0) as u64),
            );
            // 闸门持有会话关闭句柄：控制会话结束（正常 / 被替换 / 失败）或
            // 登录前超限 / 超时时立即关闭整条 yamux 会话（Round 27 F1/F3）。
            let session_gate = SessionLoginGate::new_with_close(acceptor.close_handle());
            let prelogin_deadline = tokio::time::Instant::now() + PRE_LOGIN_TIMEOUT;
            // provisional 状态仍保留 30 秒截止；gate 状态变化（实际登记 / 回滚）
            // 会唤醒等待重新计算，避免 max_clients 拒绝后停在无截止的 accept 上。
            let mut deadline_armed = true;
            loop {
                let s = match wait_next_mux_stream(
                    &mut acceptor,
                    &session_gate,
                    prelogin_deadline,
                    deadline_armed,
                )
                .await
                {
                    NextMuxStream::Stream(s) => s,
                    NextMuxStream::GateChanged => {
                        // 回滚后重新武装截止（可能已经超时，下一轮立即关闭）；
                        // 仍是 provisional 时保留原有 deadline_armed。
                        if !session_gate.is_logged_in() {
                            deadline_armed = true;
                        }
                        continue;
                    }
                    NextMuxStream::ProvisionalTimeout => {
                        // 等登记结果期间不再按原截止杀会话；回滚会经
                        // GateChanged 重新武装截止。
                        deadline_armed = false;
                        continue;
                    }
                    NextMuxStream::Timeout => {
                        debug!(%peer, "多路复用会话在登录截止时间内未完成登录，关闭会话");
                        session_gate.close_session();
                        break;
                    }
                };
                let Some(s) = s else {
                    break;
                };
                if !session_gate.allow_stream() {
                    warn!(
                        %peer,
                        limit = PRE_LOGIN_MAX_STREAMS,
                        "登录前接受的流超过上限，关闭多路复用会话"
                    );
                    session_gate.close_session();
                    break;
                }
                let cfg = cfg.clone();
                let registry = registry.clone();
                if session_gate.is_logged_in() {
                    // 已认证会话（控制流登录置位；工作连接不置位）：
                    // 后续流**免闸门**直接放行 —— 它们每条仍要各自通过握手认证，
                    // 不占"未认证并发"的名额（攻击者拿不到 token，置不了位）。
                    let gate = session_gate.clone();
                    tokio::spawn(async move {
                        if let Err(e) = handle_frp_stream(
                            s,
                            peer,
                            cfg,
                            registry,
                            PreauthSlot::Bypassed,
                            Some(gate),
                            local_addr,
                        )
                        .await
                        {
                            debug!(%peer, "yamux stream 结束：{e:#}");
                        }
                    });
                    continue;
                }
                // C9-3 复验补强：**未认证会话先取名额、再 spawn**。
                //
                // spawn 那一刻就按 future 大小分配内存（实测 ~9 KiB/条）——
                // 第一版闸门放在任务体内，攻击者 11264 条流照样全量 spawn，
                // 闸门只限住了握手 CPU：峰值内存仍 +97 MB（约等于未修复）。
                // 放在 spawn 之前，配合 mux 通道反压（容量 8），
                // "已创建但未认证"的流对象被钉在闸门上限附近（≈20 MB）。
                let Some(permit) = acquire_preauth_slot(preauth_gate()).await else {
                    debug!(%peer, "未认证握手并发已达上限（{PREAUTH_MAX}），丢弃该流");
                    continue; // 丢的是这条流（会话保留，合法客户端会重试开流）
                };
                let gate = session_gate.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle_frp_stream(
                        s,
                        peer,
                        cfg,
                        registry,
                        PreauthSlot::Preacquired(permit),
                        Some(gate),
                        local_addr,
                    )
                    .await
                    {
                        debug!(%peer, "yamux stream 结束：{e:#}");
                    }
                });
            }
            // accept 循环退出（含闸门拒绝 / 超时 / 对端关闭）：立即关闭会话，
            // 不等空闲看门狗。MuxAcceptor 的 Drop 也会再发一次（幂等）。
            session_gate.close_session();
            return Ok(());
        }
        let stream: BoxStream = Box::pin(PrefixedStream::new(vec![first[0]], stream));
        return handle_frp_stream(
            stream,
            peer,
            cfg,
            registry,
            PreauthSlot::Deferred,
            None,
            local_addr,
        )
        .await;
    }

    handle_frp_stream(
        stream,
        peer,
        cfg,
        registry,
        PreauthSlot::Deferred,
        None,
        local_addr,
    )
    .await
}

/// 接管一条已建立的 QUIC 连接：每条双向流是一条独立的 frp 连接。
///
/// QUIC 自带加密与多路复用（`secure`），但同样需要官方 `prelogin_gate.go`
/// 的登录前闸门：**未登录前最多接受 2 条流、30 秒内必须登录成功**，越过任一
/// 限制就关闭整条 QUIC 连接。否则未认证对端可以无限开流（每条流一个任务 +
/// 握手缓冲），绕过 yamux 分支里已有的 2 流预算，PREAUTH_MAX 也被拖到全部
/// 流都 spawn 之后才生效。
///
/// 标准 QUIC 与 NLink QUIC 都走这里（区别只在监听 ALPN）。认证状态与
/// yamux 共用 [`SessionLoginGate`]：控制握手写成功 `LoginResp` 之前（判断可被
/// 接纳时）就免闸，与官方 `markLoggedIn` 顺序一致；登录前每条流在 spawn 前
/// 先占一个 `PREAUTH_MAX` 名额。
pub(super) async fn serve_quic_connection(
    conn: quinn::Connection,
    peer: SocketAddr,
    cfg: Arc<ServerConfig>,
    registry: Arc<Registry>,
) {
    serve_quic_connection_with(conn, peer, cfg, registry, PRE_LOGIN_TIMEOUT).await;
}

/// [`serve_quic_connection`] 的可参数化本体（测试用短超时）。
pub(super) async fn serve_quic_connection_with(
    conn: quinn::Connection,
    peer: SocketAddr,
    cfg: Arc<ServerConfig>,
    registry: Arc<Registry>,
    prelogin_timeout: Duration,
) {
    // QUIC 没有独立于控制流的接受循环可继续承载登录前预算：控制任务退出 /
    // 被拒 / 失败时通过 `conn.close(...)` 关闭整条 QUIC 连接（Round 28）。
    let gate = SessionLoginGate::new_with_quic_close(conn.clone());
    let prelogin_deadline = tokio::time::Instant::now() + prelogin_timeout;
    let mut close_reason: Option<&'static str> = None;
    loop {
        let accepted = if gate.is_logged_in() {
            conn.accept_bi().await
        } else {
            match tokio::time::timeout_at(prelogin_deadline, conn.accept_bi()).await {
                Ok(r) => r,
                Err(_) => {
                    if gate.is_logged_in() {
                        // 截止瞬间恰好登录成功：官方在 markLoggedIn 时停表。
                        continue;
                    }
                    debug!(%peer, "QUIC 会话在登录截止时间内未完成登录，关闭连接");
                    close_reason = Some("no successful login before deadline");
                    break;
                }
            }
        };
        let (send, recv) = match accepted {
            Ok(s) => s,
            Err(e) => {
                debug!(%peer, "QUIC 连接结束：{e}");
                break;
            }
        };
        if !gate.allow_stream() {
            warn!(
                %peer,
                limit = PRE_LOGIN_MAX_STREAMS,
                "登录前接受的流超过上限，关闭 QUIC 会话"
            );
            close_reason = Some("too many pre-login streams");
            break;
        }
        // 与 yamux 同口径：登录前先取 PREAUTH_MAX 名额、再 spawn；已登录
        // 会话的后续流免闸（每条仍各自握手认证）。
        let admission = if gate.is_logged_in() {
            PreauthSlot::Bypassed
        } else {
            match acquire_preauth_slot(preauth_gate()).await {
                Some(p) => PreauthSlot::Preacquired(p),
                None => {
                    debug!(%peer, "未认证握手并发已达上限（{PREAUTH_MAX}），丢弃该 QUIC 流");
                    continue;
                }
            }
        };
        let cfg = cfg.clone();
        let registry = registry.clone();
        let gate = gate.clone();
        let stream: BoxStream = Box::pin(frp::quic::QuicStream::new(send, recv));
        tokio::spawn(async move {
            if let Err(e) =
                handle_frp_stream(stream, peer, cfg, registry, admission, Some(gate), None).await
            {
                debug!(%peer, "QUIC 流结束：{e:#}");
            }
        });
    }
    if let Some(reason) = close_reason {
        // 官方 preLoginGate 的 closeConn：显式关整条 QUIC 连接，让已开的
        // 未登录流一起结束（只 drop 单个 stream 不会唤醒 accept 循环）。
        warn!(%peer, reason, prelogin_timeout = ?prelogin_timeout, "QUIC 会话未通过登录前闸门，关闭连接");
        conn.close(0u32.into(), reason.as_bytes());
    }
}

/// 在一条流上完成 frp v2 握手并分发到控制连接 / 工作连接。
///
/// `admission`：未认证闸门的入场方式（直连自取 / mux 循环预取 / 已认证免闸，
/// 见 [`PreauthSlot`]）。`session_gate`：多路复用会话（yamux / QUIC）的登录前
/// 闸门 —— 控制握手在写成功 `LoginResp` 之前（判断可被接纳时）就置位，与官方
/// `markLoggedIn` 的顺序一致；之后同一会话上的后续流走 `Bypassed`（每条仍要
/// 各自握手认证）。`max_clients` 拒绝路径保持未登录，继续受 2 流 / 30 秒约束。
pub(super) async fn handle_frp_stream(
    stream: BoxStream,
    peer: SocketAddr,
    cfg: Arc<ServerConfig>,
    registry: Arc<Registry>,
    admission: PreauthSlot,
    session_gate: Option<Arc<SessionLoginGate>>,
    local_addr: Option<SocketAddr>,
) -> Result<()> {
    let run_id = util::new_run_id();
    let sec = registry.security();
    // 控制流任务级守卫（Round 27 F1）：只要握手的 `on_login_accepted` 回调
    // 触发（已决定回成功 LoginResp），任务无论正常返回、报错还是被取消
    // （runtime shutdown / abort），都会关闭本 yamux 会话。work / visitor 流
    // 不触发回调，`is_control_login` 保持 false，不受影响。
    let is_control_login = Arc::new(AtomicBool::new(false));
    // 握手回调记下本次控制的 actual run_id：控制任务取消 / 握手失败时只回滚
    // 这一条 provisional，不误伤同一会话上别的待定控制。
    let control_run_id: Arc<OnceLock<String>> = Arc::new(OnceLock::new());
    let _session_guard = session_gate.as_ref().map(|g| SessionControlGuard {
        gate: g.clone(),
        is_control: is_control_login.clone(),
        run_id: control_run_id.clone(),
    });

    // (1) 第一层：IP 白 / 黑名单。
    //
    // 刻意放在**握手之前**：认证（尤其 OIDC）要比对签名、可能还要打 IdP，
    // 而 ACL 只是一次位运算 —— 让不认识的人先撞上最便宜的那道闸。
    if let Err(reason) = sec.check_ip(peer.ip()) {
        registry.audit().record(
            crate::audit::AuditEvent::new(crate::audit::kind::LOGIN_DENIED, false)
                .ip(peer.ip().to_string())
                .detail(reason.clone()),
        );
        debug!(%peer, "IP 访问控制拒绝：{reason}");
        anyhow::bail!("连接被拒绝");
    }

    // (1.5) 未认证握手的全局并发闸。
    //
    // 放在 ACL 之后：被白黑名单拒掉的连接不该占名额；
    // 放在握手之前：让"读 Login 前的缓冲 + 任务"也计入闸门。
    //
    // 三条入场路径见 [`PreauthSlot`]：直连自取 / mux 循环预取 / 已认证免闸。
    let preauth_permit: Option<tokio::sync::SemaphorePermit<'static>> = match admission {
        PreauthSlot::Preacquired(p) => Some(p),
        PreauthSlot::Bypassed => None,
        PreauthSlot::Deferred => match acquire_preauth_slot(preauth_gate()).await {
            Some(p) => Some(p),
            None => {
                debug!(%peer, "未认证握手并发已达上限（{PREAUTH_MAX}），断开");
                return Ok(());
            }
        },
    };

    // (2) 认证 + (3) 授权。
    //
    // 授权必须发生在**回 LoginResp 之前**：先回"登录成功"再断开的话，客户端
    // 会把它当成普通掉线而无限重连（`loginFailExit` 永远不触发，宿主看到的是
    // "进程活着"= 绿灯，但实际不可用）。所以把 role_for 作为闭包传进握手函数。
    let authorize = |user: &str| -> std::result::Result<nfrp_common::security::Role, String> {
        sec.role_for(user).map_err(|e| {
            registry.audit().record(
                crate::audit::AuditEvent::new(crate::audit::kind::LOGIN_DENIED, false)
                    .client(run_id.clone())
                    .user(user.to_string())
                    .ip(peer.ip().to_string())
                    .detail(e.to_string()),
            );
            warn!(user = %user, "角色解析失败，拒绝登录：{e:#}");
            e.to_string()
        })
    };
    // 取一份当前认证校验器传给握手（`sec.auth()` 是短锁读快照）——
    //   OIDC 的 JWKS 可能是启动后才刷新成功的，不能在这里缓存旧值。
    let auth_snapshot = sec.auth();

    // 给**整个握手**加总超时，而不只是探测阶段。
    //
    // 原先只有 `PROBE_TIMEOUT`（10s）作用在**每次 read** 上，而握手本身
    // （读 Login → 认证 → 回 LoginResp）没有任何总时限。攻击者只要每 9 秒
    // 发一个字节，就能把一条**未认证**的连接无限期挂住；配合
    // "此时 `max_clients` 还没生效"（它要等到登录之后才检查），
    // 可以耗光文件描述符与内存（每条连接还占着 8 MiB 的 raw/plain 缓冲）。
    //
    // 取 30s：正常客户端握手是毫秒级（本地实测 ~2ms），30s 足够覆盖
    // 高延迟链路 + OIDC 首次验签（JWKS 已在启动时预热）。超时即断开，
    // 对合法用户无任何可感知影响。
    // 把登录时间戳窗口传进握手（0 = 关闭校验）。
    //
    // v1 的工作连接 / visitor 首条消息可能带被 `udp_large` 放宽的 10 KB+
    // 代理名；`udp_large` 属于 `run_id` 对应的控制会话，所以解析首条消息
    // 之前必须按 `run_id` 查到该会话的 v1 消息上限（查不到 / 未协商仍按
    // 10,240）。工作连接、visitor 都是独立的新连接，不继承控制连接的状态。
    let v1_limit_registry = registry.clone();
    let v1_run_id_max_msg_len = move |run_id: &str| -> Option<i64> {
        v1_limit_registry.get(run_id).map(|client| {
            if client.caps().udp_large {
                frp::v1::LARGE_UDP_MAX_MSG_LENGTH
            } else {
                frp::v1::DEFAULT_MAX_MSG_LENGTH
            }
        })
    };
    let plugins = registry.plugins();
    let nlink_mask = registry.nlink().enabled_mask();
    // 官方顺序（Round 27 F2）：**写成功 LoginResp 之前**把会话标记为已登录，
    // 因为客户端一读到 LoginResp 就可能立刻并发打开 work / visitor stream。
    // 回调里判断这次登录是否可能被 `Registry` 接纳：有空名额 / 同 run_id 替换
    // 已有会话 / NLink 续传可能复用暂停配额。`max_clients` 已满且非替换、非
    // 续传时 `may_admit=false`，保持登录前闸门计数（被拒会话继续受 2 流约束）。
    let on_login_accepted = {
        let gate = session_gate.clone();
        let registry = registry.clone();
        let is_control_login = is_control_login.clone();
        let control_run_id = control_run_id.clone();
        move |effective_run_id: &str, resume_requested: bool| {
            let _ = control_run_id.set(effective_run_id.to_string());
            is_control_login.store(true, Ordering::Release);
            if let Some(g) = &gate {
                let may_admit = resume_requested
                    || registry.get(effective_run_id).is_some()
                    || registry.client_limit.available() > 0;
                g.mark_login_resp(effective_run_id, may_admit);
            }
        }
    };
    let handshake = conn::server_handshake_authz_ext_with_v1_limit_and_hook(
        stream,
        &auth_snapshot,
        &run_id,
        authorize,
        on_login_accepted,
        cfg.max_clock_skew_secs,
        Some(&plugins),
        Some(peer),
        nlink_mask,
        Some(&v1_run_id_max_msg_len),
    );
    let hs_result = tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake).await;
    // 认证阶段到此结束（成功/失败/超时都算），立刻释放未认证名额 ——
    //   之后的会话流量不计入闸门；免闸门（Bypassed）时本来就没有名额可释放。
    drop(preauth_permit);
    match hs_result {
        Err(_) => {
            registry.audit().record(
                crate::audit::AuditEvent::new(crate::audit::kind::LOGIN_DENIED, false)
                    .client(run_id.clone())
                    .ip(peer.ip().to_string())
                    .detail(format!("握手超过 {HANDSHAKE_TIMEOUT:?} 未完成，断开")),
            );
            debug!(%peer, "握手总超时（{:?}），断开", HANDSHAKE_TIMEOUT);
            if is_control_login.load(Ordering::Acquire) {
                if let Some(g) = &session_gate {
                    g.rollback_pending(control_run_id.get().map(String::as_str));
                    g.close_session();
                }
            }
            Ok(())
        }
        Ok(result) => match result {
            Ok(ServerAccept::Control {
                conn,
                login,
                role,
                udp_binary,
                caps,
                run_id: effective_run_id,
                oidc_binding,
            }) => {
                // 客户端带回的 run_id 是本次会话的实际标识（官方 frps 同样
                // 优先使用 Login.run_id，而不是无条件新生成）。
                let run_id = effective_run_id;
                let wire_version = conn.version();
                // (4) 审计：登录成功也要记 —— 只记失败的话，
                //     "这个 IP 到底有没有进来过"就永远查不出来。
                registry.audit().record(
                    crate::audit::AuditEvent::new(crate::audit::kind::LOGIN, true)
                        .client(run_id.clone())
                        .user(login.user.clone())
                        .ip(peer.ip().to_string())
                        .detail(format!("role={} wire={wire_version}", role.name)),
                );
                // 回调已在写成功 LoginResp 之前登记 provisional（Round 27 F2）；
                // 这里补一次幂等登记，兼容 hook 未触发的路径。真正 commit 要等
                // `handle_control` 在 `registry.insert` / 续传 `reattach` 之后调用
                // `note_admitted`（Round 28）；登记前失败时下面的
                // `finish_control(false)` 会回滚，没登记就不算已登录。
                if let Some(g) = &session_gate {
                    g.begin_control(&run_id);
                }
                let gate_run_id = run_id.clone();
                let result = handle_control_with_gate(
                    conn,
                    *login,
                    run_id,
                    udp_binary,
                    caps,
                    wire_version,
                    peer,
                    role,
                    cfg,
                    registry,
                    oidc_binding,
                    session_gate.clone(),
                )
                .await;
                if let Some(g) = &session_gate {
                    g.finish_control(&gate_run_id, result.is_ok());
                }
                result
            }
            Ok(ServerAccept::Work { conn, msg }) => {
                // 工作连接**不**置位登录闸门：官方只在控制登录时
                // `markLoggedIn`。新 mux 会话上先到的 work conn 不能把
                // 2 流 / 30 秒登录前约束变成无限额（Round 27 F5）。
                handle_work(conn, msg, &sec, registry, peer, &cfg).await
            }
            Ok(ServerAccept::Visitor { conn, msg }) => {
                // 来源地址必须一路带到 `PendingUser.peer` / SUDP 上下文：
                // provider 侧的 PROXY 头与插件 `NewUserConn.remote_addr` 都靠它。
                //
                // 优雅关闭：visitor 从"已 accept"到"拿到工作连接完成配对"这段
                // 等待也算在途用户连接 —— 挂到协调器下，主循环停止 accept 后
                // 仍给它宽限期；到点未配对则由 abort_tracked 取消（visitor
                // 连接随 future drop 关闭）。配对后的 relay 由 bridge 任务本身
                // 的守卫继续跟踪。
                match registry.shutdown() {
                    Some(shutdown) => {
                        let cfg = cfg.clone();
                        match shutdown
                            .run_tracked(async move {
                                handle_visitor(conn, msg, registry, cfg, peer, local_addr).await
                            })
                            .await
                        {
                            Some(result) => result,
                            None => Ok(()),
                        }
                    }
                    None => {
                        handle_visitor(conn, msg, registry, cfg.clone(), peer, local_addr).await
                    }
                }
            }
            Err(e) => {
                // 握手失败（含认证失败）也要留痕：这是最需要被看见的一类事件。
                // 授权失败已经在 authorize 闭包里记过（那条带 user），别记两遍。
                let text = format!("{e:#}");
                if !text.starts_with("授权失败") {
                    registry.audit().record(
                        crate::audit::AuditEvent::new(crate::audit::kind::LOGIN_DENIED, false)
                            .client(run_id.clone())
                            .ip(peer.ip().to_string())
                            .detail(text.clone()),
                    );
                }
                debug!("握手失败：{e:#}");

                // **登录失败时重试拉 JWKS**。
                //
                // `guard.rs` 的 `refresh_oidc` 文档一直承诺"之后每次登录失败都会
                // 重新尝试拉取（见 serve.rs 的登录失败路径）"—— 但**那句承诺是假的**：
                // 全仓 `refresh_oidc` 只有 `serve.rs` 启动时那**一个**调用点。
                //
                // 后果（功能性缺陷，不是安全问题）：IdP 启动时不可达 ⇒
                // `AuthProvider::OidcUnavailable` ⇒ **一直拒绝登录**，
                // 而且**永远不会自愈** —— 即使 IdP 几秒后就恢复了，
                // 也必须重启服务端。运维看到的是"IdP 明明好的，就是登不上"。
                //
                // 只在 OIDC 未就绪时才尝试（`refresh_oidc` 自身是幂等的，
                //   已是 Oidc 状态会立刻返回）。放在这里而不是每条连接都试，
                //   是因为"登录失败"才是"可能需要刷新"的信号。
                if matches!(
                    sec.auth(),
                    nfrp_common::security::AuthProvider::OidcUnavailable(_)
                ) {
                    match sec.refresh_oidc().await {
                        Ok(()) => info!("OIDC JWKS 重试拉取成功，后续登录可用了"),
                        Err(e2) => debug!("OIDC JWKS 重试拉取仍失败：{e2:#}"),
                    }
                }
                // 已决定回成功 LoginResp（hook 已触发）但握手在写出 / 升级
                // 加密阶段失败：控制会话没有建立，关掉 yamux 会话。
                if is_control_login.load(Ordering::Acquire) {
                    if let Some(g) = &session_gate {
                        g.rollback_pending(control_run_id.get().map(String::as_str));
                        g.close_session();
                    }
                }
                Err(e)
            }
        },
    }
}
