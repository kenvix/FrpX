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

use std::{
    net::SocketAddr,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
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

use super::control::handle_control;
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

/// 一条多路复用会话（yamux / QUIC / NLink QUIC）的登录前闸门。
///
/// 官方 `prelogin_gate.go`：会话在登录成功前最多接受 2 条流、30 秒内必须完成
/// 登录；登录成功后不再限制。关键在"登录成功"的判定时点（Round 27 F2）：
/// 官方在**写出成功 LoginResp 之前**就调用 `markLoggedIn`，因为客户端一读到
/// LoginResp 就会立刻并发打开工作 / visitor stream。我们的握手在返回前已经写出
/// LoginResp，所以标记必须由握手里的 `on_login_accepted` 回调完成，不能等
/// `handle_control` 返回或 `registry.insert`。
///
/// 但 `max_clients` 的拒绝发生在 `handle_control` 里（`registry.insert` 返回
/// `None`）；被拒绝的会话不是已登录会话，仍要受 2 流 / 30 秒约束（Round 6 的
/// 回归锁）。因此回调只记录"这次登录**可能**被接纳"：
///
/// * 控制流握手通过后进入待定状态（[`Self::mark_login_resp`]）；
/// * `may_admit` 在写 LoginResp 时已为真（`max_clients` 还有空名额、同 run_id
///   替换已有会话、或 NLink 续传可能复用暂停会话的配额）⇒ 立刻视为已登录
///   （官方语义）：之后即使 `finish_control(false)` 也不再受 2 流约束；
/// * `may_admit` 为假（`max_clients` 已满的典型拒绝路径）⇒ 保持闸门计数，
///   `handle_control` 返回失败后清掉待定项；若之后真的登记进在线表
///   （`registry.get(run_id).is_some()`）也确认登录成功；
/// * `finish_control(run_id, true)`（控制循环正常退出 / 续传暂停）同样算
///   登录成功过。
///
/// `committed` 记录本会话是否曾走到"已登录"：控制任务退出（含被取消）时只有
/// 它为真才关闭 yamux 会话；`max_clients` 拒绝路径保留会话，让闸门继续计数并
/// 在超限 / 30 秒时关闭（与既有回归一致）。
pub(super) struct SessionLoginGate {
    authed: AtomicBool,
    /// 控制流握手已通过、但 `handle_control` 尚未结束的会话。
    pending: Mutex<Vec<PendingControl>>,
    /// 登录前已接纳的流数（只统计未登录时接的那 2 条）。
    prelogin_accepted: AtomicUsize,
    /// 本会话是否曾到达"已登录 / 可被接纳的成功 LoginResp"状态；用于决定
    /// 控制任务退出时是否关闭 yamux 会话。
    committed: AtomicBool,
    /// yamux 会话关闭句柄（QUIC 路径没有）。
    close: Option<MuxCloseHandle>,
}

struct PendingControl {
    run_id: String,
    /// 写 LoginResp 时判断本次登录可能被 `Registry` 接纳（有空名额 / 替换已有
    /// run_id / NLink 续传）。为真则立即可视为已登录（官方 `markLoggedIn` 语义）。
    may_admit: bool,
}

impl SessionLoginGate {
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self {
            authed: AtomicBool::new(false),
            pending: Mutex::new(Vec::new()),
            prelogin_accepted: AtomicUsize::new(0),
            committed: AtomicBool::new(false),
            close: None,
        })
    }

    /// yamux 会话用：带上 `MuxAcceptor` 的关闭句柄。登录成功后控制任务退出、
    /// 或登录前闸门超限 / 超时，由闸门立即关闭整条会话。
    pub(super) fn new_with_close(close: MuxCloseHandle) -> Arc<Self> {
        Arc::new(Self {
            authed: AtomicBool::new(false),
            pending: Mutex::new(Vec::new()),
            prelogin_accepted: AtomicUsize::new(0),
            committed: AtomicBool::new(false),
            close: Some(close),
        })
    }

    fn lock_pending(&self) -> std::sync::MutexGuard<'_, Vec<PendingControl>> {
        self.pending.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// 握手**写出成功 `LoginResp` 之前**调用：登记待定控制流以及当时是否
    /// 可能被 `Registry` 接纳。`may_admit` 为真立刻视为已登录（官方
    /// `markLoggedIn` 早于 LoginResp 的语义，见 Round 27 F2）。
    pub(super) fn mark_login_resp(&self, run_id: &str, may_admit: bool) {
        let mut g = self.lock_pending();
        if let Some(p) = g.iter_mut().find(|p| p.run_id == run_id) {
            p.may_admit |= may_admit;
        } else {
            g.push(PendingControl {
                run_id: run_id.to_string(),
                may_admit,
            });
        }
        if may_admit {
            self.committed.store(true, Ordering::Release);
        }
    }

    /// 控制流握手返回（或测试直接调用）时登记待定 `run_id`；是否已登录
    /// 仍以 `registry.get(run_id).is_some()` 或 `mark_login_resp` 为准。
    pub(super) fn begin_control(&self, run_id: &str) {
        let mut g = self.lock_pending();
        if !g.iter().any(|p| p.run_id == run_id) {
            g.push(PendingControl {
                run_id: run_id.to_string(),
                may_admit: false,
            });
        }
    }

    /// `handle_control` 结束：`Ok` 说明会话已经登记 / 接管过，直接算登录
    /// 成功；`Err` 时移除待定项，若当时并未被视为已登录（`max_clients`
    /// 拒绝路径），会话重新受登录前闸门约束。
    pub(super) fn finish_control(&self, run_id: &str, ok: bool) {
        if ok {
            self.authed.store(true, Ordering::Relaxed);
            self.committed.store(true, Ordering::Release);
        }
        self.lock_pending().retain(|p| p.run_id != run_id);
    }

    /// 当前是否已经登录成功（或已发出成功 LoginResp 且判断可被接纳）。
    pub(super) fn is_logged_in(&self, registry: &Registry) -> bool {
        if self.authed.load(Ordering::Relaxed) || self.committed.load(Ordering::Acquire) {
            return true;
        }
        let confirmed = {
            let g = self.lock_pending();
            let mut confirmed = false;
            for p in g.iter() {
                confirmed |= registry.get(&p.run_id).is_some();
            }
            confirmed
        };
        if confirmed {
            // 真正登记进了在线表：此后即使 handle_control 退出也已是登录会话。
            self.authed.store(true, Ordering::Relaxed);
            self.committed.store(true, Ordering::Release);
        }
        confirmed
    }

    /// 接纳一条新流：已登录则不计数；登录前则累计，超过 2 条返回 false
    /// （调用方应关闭整条会话，与官方 `preLoginGate.allowStream` 一致）。
    pub(super) fn allow_stream(&self, registry: &Registry) -> bool {
        if self.is_logged_in(registry) {
            return true;
        }
        self.prelogin_accepted.fetch_add(1, Ordering::Relaxed) < PRE_LOGIN_MAX_STREAMS
    }

    /// 关闭本会话的 yamux 连接（QUIC 无句柄时为空操作）。幂等。
    pub(super) fn close_session(&self) {
        if let Some(close) = &self.close {
            close.close();
        }
    }

    /// 控制任务退出（正常结束、失败或被取消）时调用：只有本会话确实走到
    /// 过"已登录"（成功 LoginResp 可被接纳 / `handle_control` 正常返回）才关闭
    /// yamux 会话；`max_clients` 拒绝路径保留会话，让登录前闸门继续计数
    /// （既有 2 流预算回归依赖这一点）。
    pub(super) fn on_control_task_end(&self) {
        if self.committed.load(Ordering::Acquire) || self.authed.load(Ordering::Acquire) {
            self.close_session();
        }
    }
}

/// 控制流任务的 RAII 守卫：`on_login_accepted` 回调触发后，任务无论正常
/// 返回、报错还是被取消（runtime shutdown / abort），都会关闭该 yamux 会话。
struct SessionControlGuard {
    gate: Arc<SessionLoginGate>,
    is_control: Arc<AtomicBool>,
}

impl Drop for SessionControlGuard {
    fn drop(&mut self) {
        if self.is_control.load(Ordering::Acquire) {
            self.gate.on_control_task_end();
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
                return handle_stream(stream, peer, cfg, registry).await;
            }
            Sniffed::NotUpgrade(stream) => {
                let stream = frp::tls::accept_server(stream, true, cfg.effective_tls_force())
                    .await
                    .context("TLS 协商失败")?;
                return handle_after_tls(stream, peer, cfg, registry).await;
            }
            Sniffed::Closed => return Ok(()),
        }
    }

    let stream: BoxStream = Box::pin(PrefixedStream::new(vec![first[0]], stream));
    // 第一层：TLS。靠首字节自动识别（0x17 = frp 自定义首字节，0x16 = 标准 TLS）。
    let stream = frp::tls::accept_server(stream, true, cfg.effective_tls_force())
        .await
        .context("TLS 协商失败")?;
    handle_after_tls(stream, peer, cfg, registry).await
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
) -> Result<()> {
    match sniff_upgrade(stream, cfg.clone(), peer, Vec::new()).await? {
        Sniffed::Upgrade(stream) => handle_stream(stream, peer, cfg, registry).await,
        Sniffed::NotUpgrade(stream) => handle_stream(Box::pin(stream), peer, cfg, registry).await,
        Sniffed::Closed => Ok(()),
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
            // yamux 保活：0 = 关闭。
            let mut acceptor = frp::mux::serve(
                Box::pin(PrefixedStream::new(vec![first[0]], stream)),
                frp::mux::MuxKeepalive::from_secs(cfg.tcp_mux_keepalive_interval),
            );
            // 闸门持有会话关闭句柄：控制会话结束（正常 / 被替换 / 失败）或
            // 登录前超限 / 超时时立即关闭整条 yamux 会话（Round 27 F1/F3）。
            let session_gate = SessionLoginGate::new_with_close(acceptor.close_handle());
            let prelogin_deadline = tokio::time::Instant::now() + PRE_LOGIN_TIMEOUT;
            loop {
                let s = if session_gate.is_logged_in(&registry) {
                    acceptor.accept().await
                } else {
                    match tokio::time::timeout_at(prelogin_deadline, acceptor.accept()).await {
                        Ok(s) => s,
                        Err(_) => {
                            if session_gate.is_logged_in(&registry) {
                                // 截止瞬间恰好登录成功：官方在 markLoggedIn 时停表。
                                continue;
                            }
                            debug!(%peer, "多路复用会话在登录截止时间内未完成登录，关闭会话");
                            session_gate.close_session();
                            break;
                        }
                    }
                };
                let Some(s) = s else {
                    break;
                };
                if !session_gate.allow_stream(&registry) {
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
                if session_gate.is_logged_in(&registry) {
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
        return handle_frp_stream(stream, peer, cfg, registry, PreauthSlot::Deferred, None).await;
    }

    handle_frp_stream(stream, peer, cfg, registry, PreauthSlot::Deferred, None).await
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
    let gate = SessionLoginGate::new();
    let prelogin_deadline = tokio::time::Instant::now() + prelogin_timeout;
    let mut close_reason: Option<&'static str> = None;
    loop {
        let accepted = if gate.is_logged_in(&registry) {
            conn.accept_bi().await
        } else {
            match tokio::time::timeout_at(prelogin_deadline, conn.accept_bi()).await {
                Ok(r) => r,
                Err(_) => {
                    if gate.is_logged_in(&registry) {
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
        if !gate.allow_stream(&registry) {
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
        let admission = if gate.is_logged_in(&registry) {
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
                handle_frp_stream(stream, peer, cfg, registry, admission, Some(gate)).await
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
) -> Result<()> {
    let run_id = util::new_run_id();
    let sec = registry.security();
    // 控制流任务级守卫（Round 27 F1）：只要握手的 `on_login_accepted` 回调
    // 触发（已决定回成功 LoginResp），任务无论正常返回、报错还是被取消
    // （runtime shutdown / abort），都会关闭本 yamux 会话。work / visitor 流
    // 不触发回调，`is_control_login` 保持 false，不受影响。
    let is_control_login = Arc::new(AtomicBool::new(false));
    let _session_guard = session_gate.as_ref().map(|g| SessionControlGuard {
        gate: g.clone(),
        is_control: is_control_login.clone(),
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
        move |effective_run_id: &str, resume_requested: bool| {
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
                // 回调已在写成功 LoginResp 之前登记（`may_admit` 为真时立即
                // 视为已登录，Round 27 F2）；这里补一次幂等登记，兼容 hook
                // 未触发的路径。`max_clients` 拒绝时 `may_admit=false`，待定项
                // 在 `finish_control(false)` 后移除，会话继续受 2 流 / 30 秒约束。
                if let Some(g) = &session_gate {
                    g.begin_control(&run_id);
                }
                let gate_run_id = run_id.clone();
                let result = handle_control(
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
                handle_visitor(conn, msg, registry, cfg.clone(), peer).await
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
                        g.close_session();
                    }
                }
                Err(e)
            }
        },
    }
}
