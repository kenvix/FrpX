//! xtcp 的**真 P2P**实现：UDP 打洞 + （QUIC 或 KCP）直连。
//!
//! ## 为什么官方能打洞、中继版不能
//!
//! stcp 与中继版 xtcp 的流量都要经过服务端，瓶颈在服务端带宽。
//! 真 P2P 让两个内网主机直接通信，前提是各自在 NAT 上开一个"洞"——
//! 而洞只能由**内向外**发包来开。所以完整的建立过程是：
//!
//! ```text
//!  1. 牵线  双方各向 frps 的 p2p_port 发 HELLO{sid}；服务端从 UDP 源地址
//!          学到各自的公网地址，凑齐后互换下发 PEER。
//!  2. 采样  为了对付对称 NAT，双方实际各用**多个** socket 发 HELLO，
//!          于是服务端能观察到一段端口序列（见 [端口预测](#端口预测)）。
//!  3. 开洞  provider 先绑好 socket，然后**持续**向 visitor 的候选地址发裸 UDP
//!          包，在自己 NAT 上留下 outbound 记录。
//!  4. 直连  visitor 用**同一个** socket 向 provider 发握手包。洞已经开好，
//!           包能进来。
//!  5. 校验  provider 确认对方 **IP+端口** 命中牵线 / MakeHole 给出的候选，
//!           双方再对一次口令。
//! ```
//!
//! 任何一步失败都会返回 `Err`，调用方回退 stcp 中继 ——
//! 所以 xtcp 永远不会比 stcp 更差，只会更好。
//!
//! ## 端口预测（对称 NAT）
//!
//! 锥型（cone）NAT 给内网 `ip:port` 分配的公网端口与**目的地无关**，
//! 所以服务端看到的那个端口就是双方通信用的端口 —— 这才是"打洞"能成的前提。
//!
//! 对称 NAT 每换一个目的地就换一个端口，服务端看到的 `1.2.3.4:51000`
//! 根本不是 peer 之间通信用的那个。官方 frp 到这里就放弃、回退中继。
//!
//! 但现实里的对称 NAT 绝大多数是**顺序分配**（每条新流端口 +1 / +2），
//! 于是 [`nfrp_common::p2p::predict_ports`] 用服务端观察到的端口序列
//! 推步长、预测接下来会拿到哪些端口，两端把整批候选端口一起打 ——
//! 命中任何一个就握手成功。
//!
//! 这条路**不保证成功**（真随机端口的对称 NAT 仍然无解），
//! 但它把"对称 NAT 必然回退"变成了"大概率能直连"，
//! 而且失败的代价只是多等一个 `PUNCH_TIMEOUT`，之后照旧回退中继。
//!
//! ## 关于同一个 socket
//!
//! 第 3 步和第 4 步必须共用**同一个本地端口**，否则 NAT 上开的是两个不同的洞，
//! 白打。所以 QUIC 模式下用 `try_clone()` 拿到指向同一 socket 的第二个句柄：
//! 一个交给 quinn，一个留着发打洞包。

use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    pin::Pin,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, OnceLock,
    },
    task::{Context, Poll},
    time::Duration,
};

use anyhow::{anyhow, bail, Context as _, Result};
#[cfg(feature = "kcp")]
use nfrp_common::frp::kcp::{self, KcpStream};
use nfrp_common::{
    config::{ClientConfig, ProxyConfig, VisitorConfig},
    frp::{
        msg::{
            constant_time_eq, FrpMessage, NatHoleClient, NatHoleReport, NatHoleResp, NatHoleVisitor,
        },
        stream::BoxStream,
    },
    p2p::{self, Packet, Role, Transport, SERVER_NAME},
    proxy_protocol,
    throttle::{self, SharedLimiter},
};
use quinn::{Connection, Endpoint, EndpointConfig, RecvStream, SendStream, TokioRuntime};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::UdpSocket,
    time::Instant,
};
use tracing::{debug, info, warn};

/// 一次 P2P 尝试的总时限：超过就认定打洞失败，回退中继。
// 单元测试里放宽：CI 的 windows-latest 在高负载下 8 秒会偶发超时
// （full_p2p_over_rendezvous_with_kcp 在 2026-11-19 的首轮 CI 上就是这样红的，
//  本机同一测试 0.45 秒通过）。生产行为一个字都没改。
#[cfg(test)]
const PUNCH_TIMEOUT: Duration = Duration::from_secs(20);
#[cfg(not(test))]
const PUNCH_TIMEOUT: Duration = Duration::from_secs(8);
/// 官方 NatHole 一次尝试里 STUN 探测（DNS + 同族候选重试 + OTHER-ADDRESS +
/// IPv4→IPv6 回退）的总预算。
///
/// provider 是在收到 `NatHoleSid` 之后才做 STUN，而 visitor 从发出
/// `NatHoleVisitor` 起只等 `PUNCH_TIMEOUT`（生产 8s）就认定官方 NatHole
/// 失败并回退中继。这里必须把整段 STUN 发现（含两个地址族回退）约束在
/// 8s 以内：旧实现每个候选 3s、IPv4/IPv6 各跑一遍，3 个静默 A + 活的 AAAA
/// 要 9s+，visitor 早已超时。6s = 两个地址族各 3s（单候选仍是一次原
/// `TIMEOUT`），给 StartWorkConn / NatHoleClient / NatHoleResp 的往返留 2s。
const NATHOLE_STUN_BUDGET: Duration = Duration::from_secs(6);
/// 官方 `nathole.ListLocalIPsForNatHole(10)` 的条数上限。
const NATHOLE_MAX_ASSISTED_ADDRS: usize = 10;

#[cfg(windows)]
#[link(name = "winmm")]
extern "system" {
    fn timeBeginPeriod(period: u32) -> u32;
}

/// Windows 默认计时器粒度 ~15.6ms，会把 Tokio 的 `sleep(2ms)` 拉长到 ~15.6ms：
/// 官方 receiver 的 257×5 个端口范围探测约 2.6s，不抬分辨率时 NFRP 会变成
/// ~20s，mode4 的时序窗口直接错过。`timeBeginPeriod(1)` 后约 2.1ms（与
/// `common/src/vnet/tun_windows.rs` 的同类修复一致）；进程级设置，只需一次。
fn ensure_high_resolution_timer() {
    #[cfg(windows)]
    {
        static ONCE: OnceLock<()> = OnceLock::new();
        ONCE.get_or_init(|| {
            // TIMERR_NOERROR == 0；失败时退回系统计时器粒度，不致命。
            let _ = unsafe { timeBeginPeriod(1) };
        });
    }
}

/// 打洞包的发送间隔：比 QUIC 的重传间隔密一些，保证洞一直是热的。
const PUNCH_INTERVAL: Duration = Duration::from_millis(50);
/// 牵线阶段 HELLO 的重发间隔（UDP 会丢包，且要等慢一拍的对端）。
const HELLO_INTERVAL: Duration = Duration::from_millis(200);
/// 口令长度（`handshake_token` 是 32 字节的十六进制）。
const TOKEN_LEN: usize = 64;
/// QUIC 心跳间隔：必须**小于** NAT 的 UDP 映射老化时间（常见 30s），
/// 否则洞会在空闲期间悄悄关掉，数据再也过不去。
const KEEP_ALIVE: Duration = Duration::from_secs(5);
/// 空闲超时：心跳断了这么久就认为对端没了。
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// 端口预测时额外开的采样 socket 数（含主 socket）。
///
/// 3 个样本足够判出步长（两个差值），再多只会让 NAT 表变胖、也拖慢牵线。
const PREDICT_SAMPLES: usize = 3;
/// 多个候选端口之间发起握手的错峰间隔。
const CANDIDATE_STAGGER: Duration = Duration::from_millis(60);
/// KCP 模式下先发几轮裸打洞包再开始握手（等价于 QUIC 的持续打洞）。
#[cfg(feature = "kcp")]
const KCP_PUNCH_ROUNDS: u32 = 6;

// ---------------------------------------------------------------------------
// 对外入口
// ---------------------------------------------------------------------------

/// visitor 侧：牵线 -> 主动向 provider 发起直连 -> 握手成功返回数据通道。
pub async fn connect_as_visitor(
    server: &SocketAddr,
    sid: &str,
    secret_key: &str,
    transport: Transport,
    window: u16,
) -> Result<P2PStream> {
    let sock = UdpSocket::bind(any_addr(server))
        .await
        .context("绑定 P2P 本地端口失败")?;
    let rd = rendezvous(&sock, server, Role::Visitor, sid, transport, window).await?;
    debug!(peer = ?rd.addrs, %sid, transport = ?rd.transport, "牵线完成，visitor 开始直连");

    let raw = sock.into_std().context("转换 UDP socket 失败")?;
    let stream = match rd.transport {
        Transport::Quic => {
            let endpoint =
                Endpoint::new(EndpointConfig::default(), None, raw, Arc::new(TokioRuntime))
                    .context("创建 QUIC endpoint 失败")?;
            let conn = quic_connect_any(&endpoint, &rd.candidates, sid).await?;
            let (send, recv) = conn.open_bi().await.map_err(quic_err("打开双向流"))?;
            let mut s = P2PStream::Quic(QuicStream {
                send,
                recv,
                _endpoint: endpoint,
            });
            greet_client(&mut s, sid, secret_key).await?;
            s
        }
        Transport::Kcp => {
            #[cfg(feature = "kcp")]
            {
                let sock = UdpSocket::from_std(raw).context("包装 KCP socket 失败")?;
                let mut s = P2PStream::Kcp(kcp_connect_any(sock, &rd.candidates, sid).await?);
                greet_client(&mut s, sid, secret_key).await?;
                s
            }
            #[cfg(not(feature = "kcp"))]
            {
                bail!("本产物未编译 KCP 传输支持（kcp feature）")
            }
        }
    };
    info!(peer = ?rd.addrs, %sid, transport = ?rd.transport, "xtcp P2P 直连已建立（数据不再经过服务端）");
    Ok(stream)
}

/// provider 侧：牵线 -> 边打洞边等入站 -> 握手成功返回数据通道。
pub async fn accept_as_provider(
    server: &SocketAddr,
    sid: &str,
    secret_key: &str,
    window: u16,
) -> Result<P2PStream> {
    let sock = UdpSocket::bind(any_addr(server))
        .await
        .context("绑定 P2P 本地端口失败")?;
    let rd = rendezvous(&sock, server, Role::Provider, sid, Transport::Quic, window).await?;
    debug!(peer = ?rd.addrs, %sid, transport = ?rd.transport, "牵线完成，provider 开始打洞并等待入站");

    // 准入地址 = 牵线观测到的全部对端地址 + 端口预测展开的候选。
    // 必须精确命中 IP+端口（与官方 frp v0.72.1 `sameUDPAddr` 一致）；
    // 端口预测只是把候选集合扩大，不再等于"同 IP 任意端口都收"。
    let expected = expected_peer_addrs(&rd);

    let raw = sock.into_std().context("转换 UDP socket 失败")?;
    let stream = match rd.transport {
        Transport::Quic => {
            // 关键：克隆出同端口的第二个句柄 —— quinn 接管 raw，克隆体用来持续打洞
            let puncher = UdpSocket::from_std(raw.try_clone().context("克隆 UDP socket 失败")?)
                .context("包装打洞 socket 失败")?;
            let endpoint = Endpoint::new(
                EndpointConfig::default(),
                Some(server_config()?),
                raw,
                Arc::new(TokioRuntime),
            )
            .context("创建 QUIC endpoint 失败")?;

            let deadline = Instant::now() + PUNCH_TIMEOUT;
            let punching = tokio::spawn(punch_loop(puncher, rd.candidates.clone(), deadline));

            let accepted = quic_accept(&endpoint, &expected, deadline).await;
            punching.abort();
            let conn = accepted?;
            let (send, recv) = conn
                .accept_bi()
                .await
                .map_err(quic_err("等待 QUIC 双向流"))?;
            let mut s = P2PStream::Quic(QuicStream {
                send,
                recv,
                _endpoint: endpoint,
            });
            greet_server(&mut s, sid, secret_key).await?;
            s
        }
        Transport::Kcp => {
            #[cfg(feature = "kcp")]
            {
                let sock = UdpSocket::from_std(raw).context("包装 KCP socket 失败")?;
                let s = kcp_accept(
                    sock,
                    &rd.candidates,
                    &expected,
                    sid,
                    PUNCH_TIMEOUT,
                    kcp::conv_from_sid(sid),
                )
                .await?;
                let mut s = P2PStream::Kcp(s);
                greet_server(&mut s, sid, secret_key).await?;
                s
            }
            #[cfg(not(feature = "kcp"))]
            {
                bail!("本产物未编译 KCP 传输支持（kcp feature）")
            }
        }
    };
    info!(peer = ?rd.addrs, %sid, transport = ?rd.transport, "xtcp P2P 直连已建立（provider 侧）");
    Ok(stream)
}

fn quic_err(what: &str) -> impl Fn(quinn::ConnectionError) -> anyhow::Error + '_ {
    move |e| anyhow!("{what}失败：{e}")
}

// ---------------------------------------------------------------------------
// 与控制连接的协作
// ---------------------------------------------------------------------------

/// 打洞消息的收发中枢。
///
/// `NatHoleVisitor` 必须发在**控制连接**上（服务端也只在控制连接上回），
/// 但控制连接被主循环的 `recv_msg` 独占着。于是走一条旁路：
/// 请求方把消息丢进通道由主循环代发，响应按 `transaction_id` 回给等待者。
pub struct PunchBus {
    req_tx: tokio::sync::mpsc::UnboundedSender<FrpMessage>,
    waiters: std::sync::Mutex<HashMap<String, tokio::sync::oneshot::Sender<NatHoleResp>>>,
}

impl PunchBus {
    fn new() -> (Arc<Self>, tokio::sync::mpsc::UnboundedReceiver<FrpMessage>) {
        let (req_tx, req_rx) = tokio::sync::mpsc::unbounded_channel();
        (
            Arc::new(Self {
                req_tx,
                waiters: std::sync::Mutex::new(HashMap::new()),
            }),
            req_rx,
        )
    }

    /// 发一个打洞请求，并拿到等响应的收端。
    pub fn request(
        &self,
        m: NatHoleVisitor,
    ) -> Result<tokio::sync::oneshot::Receiver<NatHoleResp>> {
        let txn = m.transaction_id.clone();
        self.request_msg(FrpMessage::NatHoleVisitor(m), txn)
    }

    /// 官方 NatHole：provider 在控制连接上发 `NatHoleClient` 并等待配对结果。
    pub fn request_client(
        &self,
        m: NatHoleClient,
    ) -> Result<tokio::sync::oneshot::Receiver<NatHoleResp>> {
        let txn = m.transaction_id.clone();
        self.request_msg(FrpMessage::NatHoleClient(m), txn)
    }

    fn request_msg(
        &self,
        msg: FrpMessage,
        txn: String,
    ) -> Result<tokio::sync::oneshot::Receiver<NatHoleResp>> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.lock().insert(txn.clone(), tx);
        if let Err(e) = self.req_tx.send(msg) {
            // 发送失败必须把刚登记的等待者摘掉。
            //
            // 原先这里是 `.map_err(...)?` 直接返回，waiters 里那条永远留着了：
            // 没人会来 deliver 它（请求根本没发出去），也不会有人 remove。
            // 反复重连/断线会一直累积。`clear()` 只在控制连接断开时兜底，
            // 而这条路正是"控制连接已经坏了"的场景 —— 兜底赶不上。
            self.lock().remove(&txn);
            return Err(anyhow!("控制连接已关闭，无法发起打洞：{e}"));
        }
        Ok(rx)
    }

    /// 发一条 `NatHoleReport`；失败不致命（连接断了时调用方本来就已失败）。
    pub fn report(&self, sid: &str, success: bool) {
        let _ = self.req_tx.send(FrpMessage::NatHoleReport(NatHoleReport {
            sid: sid.to_string(),
            success,
        }));
    }

    /// 主循环收到 `NatHoleResp` 时调用：按 transaction_id 交给等待者。
    pub fn deliver(&self, resp: NatHoleResp) {
        let waiter = self.lock().remove(&resp.transaction_id);
        if let Some(tx) = waiter {
            let _ = tx.send(resp);
        } else {
            debug!(txn = %resp.transaction_id, "收到无人等待的 NatHoleResp，丢弃");
        }
    }

    /// 控制连接断开时清空等待者，否则对端会一直挂到超时。
    pub fn clear(&self) {
        self.lock().clear();
    }

    /// 取等待者表的锁；**锁被 poison 时照用不误**（同 `health.rs` / `store.rs`）。
    ///
    /// 裸 `unwrap()` 在这里的后果：一旦某个持锁者 panic 把锁写脏，之后每次
    /// 打洞（`request` / `deliver` / `clear`）都会 panic —— 而它们分别跑在
    /// 控制连接主循环与工作连接任务里，表现为 P2P 静默失效。
    fn lock(
        &self,
    ) -> std::sync::MutexGuard<'_, HashMap<String, tokio::sync::oneshot::Sender<NatHoleResp>>> {
        self.waiters.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// 官方 provider 一次尝试的终态回报守卫。
///
/// 创建后，只有连接真正建立（QUIC 握手完成 / KCP 收到对端首包）时才调用
/// [`ProviderOutcome::success`] 发送 `NatHoleReport{success:true}`；其余任何
/// 离开路径（`?` 错误、提前 return、future 被取消）都会在 Drop 时补发一次
/// `success:false`。这样 provider 的成功回报不可能早于连接建立，且每个尝试
/// 最多回报一次（重复回报是否计数仍由服务端按 sid 一次性认领决定）。
struct ProviderOutcome<'a> {
    bus: &'a PunchBus,
    sid: &'a str,
    reported: bool,
}

impl<'a> ProviderOutcome<'a> {
    fn new(bus: &'a PunchBus, sid: &'a str) -> Self {
        Self {
            bus,
            sid,
            reported: false,
        }
    }

    /// 连接已建立：发送唯一一次成功回报（消费守卫，之后不会再补发失败）。
    fn success(mut self) {
        self.bus.report(self.sid, true);
        self.reported = true;
    }
}

impl Drop for ProviderOutcome<'_> {
    fn drop(&mut self) {
        if !self.reported {
            self.bus.report(self.sid, false);
        }
    }
}

/// 等 `establish` 真正成功后才为官方 provider 回报 `success = true`。
///
/// `outcome` 被消费：`establish` 出错/被取消时守卫 Drop 发送一次
/// `success = false`；只有它返回 `Ok` 才发送成功回报。把“连接建立”与
/// “回报成功”绑在同一个 future 的完成点上，避免再出现 MakeHole 一成功就
/// 先报成功、visitor 随后握手超时回退中继却已计入 `p2p_success` 的竞态。
async fn provider_established<T>(
    outcome: ProviderOutcome<'_>,
    establish: impl std::future::Future<Output = Result<T>>,
) -> Result<T> {
    let established = establish.await?;
    outcome.success();
    Ok(established)
}

/// 本次会话里 P2P 需要的全部上下文。
pub struct P2PRoute {
    /// 进程内唯一的会话代号（每次 [`setup`] 分配一个）。
    ///
    /// 控制连接重连时服务端会**沿用**客户端带回去的 `run_id`，所以 `run_id`
    /// 区分不了"新会话"；而 `PunchBus` / `P2PRoute` 每次会话都是新建的。
    /// visitor 的隧道管理器必须按这个代号（而不是 `run_id`）隔离：旧会话的
    /// `PunchBus` 在控制连接断开后已经没有接收者，继续拿旧管理器打洞只会
    /// 立刻失败。会话结束时调用方还会按它清理管理器。
    pub generation: u64,
    /// 服务端牵线服务的 UDP 地址。
    pub server_udp: SocketAddr,
    pub bus: Arc<PunchBus>,
    /// 本端偏好的传输（visitor 的选择会通过牵线服务端同步给 provider）。
    pub transport: Transport,
    /// 端口预测窗口；0 表示只用牵线下发的那一个地址（官方行为）。
    pub predict_window: u16,
    /// 打洞前用来探公网映射地址的 STUN 服务器（官方 `natHoleStunServer`）。
    ///
    /// 从 `ClientConfig` 在 [`setup`] 时拷贝过来 —— 这里不持 `&ClientConfig`
    /// 是因为它要跨 task 共享（引用活不了那么久）。
    /// 空字符串 = 不做 STUN 探测。
    pub stun_servers: String,
    /// 解析 `p2p_port`、STUN 服务器、NatHole 候选地址与内网 `local_addr` 用的
    /// `dnsServer`（空字符串 = 系统 resolver）。从 `ClientConfig` 在 [`setup`]
    /// 时拷贝，后续后台任务/工作连接都跟随它。
    pub dns_server: String,
}

/// 建一套打洞中枢；`None` 表示配置里没开 P2P（xtcp 将只走中继）。
pub async fn setup(
    cfg: &ClientConfig,
) -> Option<(
    Arc<P2PRoute>,
    tokio::sync::mpsc::UnboundedReceiver<FrpMessage>,
)> {
    if !cfg.p2p_enable {
        return None;
    }
    let official = !cfg.nat_hole_stun_server.trim().is_empty();
    let addr = match cfg.p2p_port {
        Some(port) => nfrp_common::dns::resolve_addr_with(
            &cfg.dns_server,
            &format!("{}:{}", cfg.server_addr, port),
        )
        .await
        .ok()?,
        None if official => "0.0.0.0:0".parse().expect("固定任意地址必然合法"),
        None => return None,
    };
    let (bus, rx) = PunchBus::new();
    let generation = NEXT_ROUTE_GENERATION.fetch_add(1, Ordering::Relaxed);
    Some((
        Arc::new(P2PRoute {
            generation,
            server_udp: addr,
            bus,
            stun_servers: cfg.nat_hole_stun_server.clone(),
            dns_server: cfg.dns_server.clone(),
            transport: parse_transport(&cfg.xtcp_transport),
            predict_window: if cfg.xtcp_port_predict {
                cfg.xtcp_predict_window.max(1)
            } else {
                0
            },
        }),
        rx,
    ))
}

/// [`P2PRoute::generation`] 的分配器。从 1 开始；进程内不会回绕到已用值。
static NEXT_ROUTE_GENERATION: AtomicU64 = AtomicU64::new(1);

/// 配置里的传输名 → [`Transport`]；认不出来就退回 QUIC。
///
/// 不直接报错是有意的：一个拼错的传输名不该让整条 xtcp 变成"连不上"，
/// 退回默认的 QUIC 最多是没吃到 KCP 的弱网收益。
fn parse_transport(s: &str) -> Transport {
    match s.trim().to_ascii_lowercase().as_str() {
        "kcp" => Transport::Kcp,
        _ => Transport::Quic,
    }
}

fn transport_name(transport: Transport) -> &'static str {
    match transport {
        Transport::Quic => "quic",
        Transport::Kcp => "kcp",
    }
}

/// xtcp visitor 的有效打洞协议。
///
/// 官方 v0.72.1 的 `XTCPVisitorConfig.Protocol` 由 visitor 自己决定
/// `NatHoleVisitor.protocol`，provider 按响应里的 protocol 选择 QUIC/KCP；
/// 因此它覆盖 NFRP 私有扩展 `xtcp_transport`（后者继续用于 provider 的默认
/// 选择，并在 visitor 的 `protocol` 留空时作为兼容回退）。
pub(crate) fn visitor_effective_transport(cfg: &VisitorConfig, fallback: Transport) -> Transport {
    parse_transport(cfg.effective_protocol(transport_name(fallback)))
}

/// 官方 `ListLocalIPsForNatHole(10)` 的纯过滤逻辑：
/// 只保留非 loopback / link-local / multicast 的 IPv4，去重并限制 10 条。
fn assisted_addrs_from_ips(
    ips: impl IntoIterator<Item = std::net::IpAddr>,
    local_port: u16,
) -> Vec<String> {
    let mut out = Vec::new();
    for ip in ips {
        let std::net::IpAddr::V4(v4) = ip else {
            continue;
        };
        if v4.is_loopback() || v4.is_link_local() || v4.is_multicast() {
            continue;
        }
        let addr = format!("{v4}:{local_port}");
        if out.contains(&addr) {
            continue;
        }
        out.push(addr);
        if out.len() >= NATHOLE_MAX_ASSISTED_ADDRS {
            break;
        }
    }
    out
}

/// 官方 `Prepare` 的 `AssistedAddrs`：本机网卡 IPv4 + 当前 UDP 监听端口。
///
/// 对应 Go `nathole.Prepare` 里 `ListLocalIPsForNatHole(10)` +
/// `net.JoinHostPort(ip, strconv.Itoa(laddr.Port))`。枚举失败只降级为空列表
/// （与官方 `ListAllLocalIPs` 失败被忽略后仍继续同理）。
fn local_assisted_addrs(local_port: u16) -> Vec<String> {
    match if_addrs::get_if_addrs() {
        Ok(ifaces) => assisted_addrs_from_ips(ifaces.into_iter().map(|i| i.ip()), local_port),
        Err(e) => {
            debug!("枚举本机网卡地址失败，assisted addresses 为空：{e}");
            Vec::new()
        }
    }
}

/// P2P 数据流加密 / 压缩（官方 xtcp 的口径：**密钥用 `secretKey` 派生**）。
///
/// 上游对照：
/// * provider `client/proxy/xtcp.go` → `HandleTCPWorkConnection(..., []byte(pxy.cfg.Secretkey))`；
/// * visitor `client/visitor/xtcp.go` → `wrapVisitorConn(tunnelConn, cfg)`，
///   加密密钥是 `[]byte(cfg.SecretKey)`。
///
/// 中继工作连接仍然用控制通道的 `effective_token()` 派生密钥（见
/// `work_conn.rs`）；P2P 直连没有 frps 中继流，密钥口径必须按上游换成本
/// 代理的 `secretKey`，否则与官方 frpc / frps 互通时数据全乱。
///
/// 两个开关都没开时原样返回（不多走一个字节）。
pub(crate) fn wrap_p2p_data_stream(
    stream: BoxStream,
    use_encryption: bool,
    use_compression: bool,
    secret_key: &str,
) -> BoxStream {
    if !use_encryption && !use_compression {
        return stream;
    }
    let key = use_encryption.then(|| nfrp_common::frp::v1::derive_key(secret_key.as_bytes()));
    Box::pin(nfrp_common::frp::proxy_stream::ProxyStream::new(
        stream,
        key,
        use_compression,
    ))
}

/// 一条 P2P 数据流在「已经打通」之后需要的来源信息。
///
/// 官方 NatHole 路径从 `StartWorkConn` 取；私有 RTNL 路径从 NFRP 扩展的
/// `NatHoleClient.src_*` 取（官方 frps 会忽略这些未知字段）。
struct P2PStreamMeta {
    /// 服务端下发的线上全名（带 `{user}.` 前缀），插件 `Ctx.proxy_name` 用。
    wire_proxy_name: String,
    /// 访客真实来源；用于 PROXY 协议头与插件 `X-Forwarded-For`。
    src: Option<SocketAddr>,
    /// PROXY 头的目的地址；源地址缺失时为 None。
    dst: Option<SocketAddr>,
}

/// 插件返回时 `BoxStream` 会被 drop（而不是像 `relay_between` 那样先
/// `shutdown` + `flush`）。对 QUIC 直连来说，立刻 drop 会让 endpoint 发
/// `ApplicationClosed`，插件刚写完的响应可能还没被对端读到。这个包装在
/// drop 时把流交给后台任务做一次优雅 shutdown/flush，再释放。
struct GracefulShutdownStream(Option<nfrp_common::frp::stream::BoxStream>);

impl Drop for GracefulShutdownStream {
    fn drop(&mut self) {
        let Some(mut stream) = self.0.take() else {
            return;
        };
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        handle.spawn(async move {
            let _ = stream.shutdown().await;
            let _ = stream.flush().await;
            // QUIC 的 finish 是异步发送的：给最后一个数据包一点发出时间，
            // 避免 endpoint 立刻 drop 把刚 finish 的响应截断。
            tokio::time::sleep(Duration::from_millis(30)).await;
            drop(stream);
        });
    }
}

impl AsyncRead for GracefulShutdownStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.0.as_mut() {
            Some(stream) => stream.as_mut().poll_read(cx, buf),
            None => Poll::Ready(Ok(())),
        }
    }
}

impl AsyncWrite for GracefulShutdownStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.0.as_mut() {
            Some(stream) => stream.as_mut().poll_write(cx, buf),
            None => Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::NotConnected,
                "stream already shut down",
            ))),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.0.as_mut() {
            Some(stream) => stream.as_mut().poll_flush(cx),
            None => Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.0.as_mut() {
            Some(stream) => stream.as_mut().poll_shutdown(cx),
            None => Poll::Ready(Ok(())),
        }
    }
}

/// 解析 P2P 来源 / 目的地址（与中继工作连接的 `StartWorkConn` 同口径）。
async fn p2p_source_meta(
    src_addr: &str,
    src_port: u16,
    dst_addr: &str,
    dst_port: u16,
    dns_server: &str,
) -> (Option<SocketAddr>, Option<SocketAddr>) {
    let src = if src_addr.trim().is_empty() || src_port == 0 {
        None
    } else {
        match nfrp_common::dns::resolve_addr_with(
            dns_server,
            &format!("{}:{}", src_addr.trim(), src_port),
        )
        .await
        {
            Ok(a) => Some(a),
            Err(e) => {
                debug!("P2P 来源地址 {src_addr}:{src_port} 无法解析，跳过 PROXY 头：{e:#}");
                None
            }
        }
    };
    let dst = src.map(|_| {
        let ip = if dst_addr.trim().is_empty() {
            "127.0.0.1"
        } else {
            dst_addr.trim()
        };
        // 目的地址解析失败不该让整条 P2P 流失败：回落到官方默认的 127.0.0.1:0。
        // （`resolve_addr` 是 async 的，这里在 `src` 的 map 外单独解析更直观。）
        (ip.to_string(), dst_port)
    });
    let dst = match dst {
        Some((ip, port)) => {
            match nfrp_common::dns::resolve_addr_with(dns_server, &format!("{ip}:{port}")).await {
                Ok(a) => Some(a),
                Err(_) => Some("127.0.0.1:0".parse().expect("硬编码的回落地址必然合法")),
            }
        }
        None => None,
    };
    (src, dst)
}

/// 所有 xtcp P2P 流（官方 NatHole / 私有 RTNL）共用的后处理：
///
/// 健康检查 → 加密/压缩 → 插件 → 内网连接 + PROXY 头 → 代理级限流。
///
/// 与 `work_conn.rs` 的中继路径保持同一套语义；此前私有路径自己写了一份，
/// 漏掉健康检查、插件与 PROXY 头，导致同一条 xtcp 代理在 P2P 成功时行为
/// 与中继时不一致。
#[allow(clippy::too_many_arguments)]
async fn handle_p2p_stream(
    stream: nfrp_common::frp::stream::BoxStream,
    cfg: &ClientConfig,
    proxy: &ProxyConfig,
    local_proxy_name: &str,
    health: &Arc<crate::health::Monitor>,
    limiter: &Option<Arc<SharedLimiter>>,
    meta: &P2PStreamMeta,
) -> Result<()> {
    if !health.is_healthy(local_proxy_name) {
        bail!("代理 [{local_proxy_name}] 健康检查未通过，暂不提供服务");
    }
    // 官方 xtcp 的 P2P 数据流用 **secretKey** 派生密钥（不是控制通道 token）：
    // `client/proxy/xtcp.go` 的 `HandleTCPWorkConnection(..., []byte(pxy.cfg.Secretkey))`；
    // visitor 侧 `wrapVisitorConn` 同样用 `cfg.SecretKey`。
    let eff_enc = proxy.use_encryption || cfg.use_encryption;
    let eff_comp = proxy.use_compression || cfg.use_compression;
    let mut stream = wrap_p2p_data_stream(stream, eff_enc, eff_comp, &proxy.secret_key);

    if let Some(built) = crate::plugin::Plugin::from_proxy(proxy) {
        let plug = built.with_context(|| format!("代理 [{}] 的插件配置有误", proxy.name))?;
        // 与中继路径的普通转发一致：配置了 `proxyProtocolVersion` 且拿到了
        // 来源/目的地址时，把 PROXY 头交给插件写给自己的本地上游
        // （`unix_domain_socket` / `tls2raw`；对应官方
        // `connInfo.ProxyProtocolHeader`）。P2P 的地址已在 `meta` 里解析好。
        let proxy_header = match (proxy.proxy_protocol_version(), meta.src, meta.dst) {
            (Some(ver), Some(src), Some(dst)) => Some(proxy_protocol::encode(&src, &dst, ver)?),
            _ => None,
        };
        let ctx = crate::plugin::Ctx {
            proxy_name: &meta.wire_proxy_name,
            src: meta.src,
            dns_server: &cfg.dns_server,
            proxy_header,
        };
        // 插件路径没有 relay_between 的收尾 shutdown：用 wrapper 保证 QUIC
        // 上最后一段响应先 finish/flush，再释放 endpoint。
        let mut stream: nfrp_common::frp::stream::BoxStream =
            Box::pin(GracefulShutdownStream(Some(stream)));
        // 插件也跑在这条 P2P 数据流上：限流器同样套上（原先插件在限流前 return）。
        if let Some(lim) = limiter.clone() {
            stream = Box::pin(throttle::ThrottledStream::new(stream, lim));
        }
        return plug.serve(stream, Vec::new(), &ctx).await;
    }

    let (_local_addr, mut local) =
        crate::dial::connect_resolved(&proxy.local_addr, &cfg.dns_server, None)
            .await
            .with_context(|| format!("连接内网服务 {} 失败", proxy.local_addr))?;
    if let Some(ver) = proxy.proxy_protocol_version() {
        if let (Some(src), Some(dst)) = (meta.src, meta.dst) {
            let head = proxy_protocol::encode(&src, &dst, ver)?;
            local.write_all(&head).await?;
        }
    }
    // 只有非 `server` 模式才由 frpc 限流；server 模式下 P2P 直连没有
    // frps 流可限（与官方 xtcp 一致），中继回退则走 frps 的 limiter。
    // limiter 按代理共享（与中继连接同一份额度），不是每条 P2P 流各建一个。
    let result = match limiter {
        Some(lim) => throttle::relay_throttled_shared(local, stream, lim.clone()).await,
        None => nfrp_common::util::relay_between(&mut local, &mut stream).await,
    };
    match result {
        Ok((up, down)) => debug!(proxy = %proxy.name, "P2P 转发结束：上行 {up}B / 下行 {down}B"),
        Err(e) => debug!(proxy = %proxy.name, "P2P 转发中断：{e}"),
    }
    Ok(())
}

/// provider 侧（私有 RTNL 路径）：收到服务端的 `NatHoleClient` 后打洞，
/// 成功后交给与官方路径 / 中继路径共用的 [`handle_p2p_stream`]。
pub async fn serve_as_provider(
    cfg: Arc<ClientConfig>,
    proxy: ProxyConfig,
    m: NatHoleClient,
    health: Arc<crate::health::Monitor>,
    limiter: Option<Arc<SharedLimiter>>,
) -> Result<()> {
    let Some(port) = cfg.p2p_port else {
        bail!("收到打洞请求但未配置 p2p_port，忽略");
    };
    let server_udp = nfrp_common::dns::resolve_addr_with(
        &cfg.dns_server,
        &format!("{}:{}", cfg.server_addr, port),
    )
    .await
    .with_context(|| format!("解析牵线地址 {}:{} 失败", cfg.server_addr, port))?;

    let window = if cfg.xtcp_port_predict {
        cfg.xtcp_predict_window.max(1)
    } else {
        0
    };
    let stream = accept_as_provider(&server_udp, &m.sid, &proxy.secret_key, window).await?;
    debug!(proxy = %m.proxy_name, local = %proxy.local_addr, "P2P 已建立，交给共享后处理（健康检查/插件/PROXY/限流）");
    let (src, dst) = p2p_source_meta(
        &m.src_addr,
        m.src_port,
        &m.dst_addr,
        m.dst_port,
        &cfg.dns_server,
    )
    .await;
    // 调用方已经按（可能被插件改写的）线上名解析出本地代理配置，这里直接
    // 用本地名，不能再从线上名剥前缀（改名后剥出来的不是本地键）。
    let local_proxy_name = proxy.name.as_str();
    let meta = P2PStreamMeta {
        wire_proxy_name: m.proxy_name.clone(),
        src,
        dst,
    };
    handle_p2p_stream(
        Box::pin(stream),
        &cfg,
        &proxy,
        local_proxy_name,
        &health,
        &limiter,
        &meta,
    )
    .await
}

/// visitor 侧一条**已建立、可复用**的 P2P 隧道会话。
///
/// 对应上游 `client/visitor/xtcp.go` 的 `TunnelSession`：`fallbackTimeoutMs`
/// 只限制"等一条 TunnelSession 可用"的时长；隧道在后台建好之后，后续每个
/// 本地连接都从同一个会话 `open_stream` 开一条新流，不再重新跑
/// STUN / NatHole / 打洞。
///
/// 官方 NatHole 路径（配了 `natHoleStunServer`）用 QUIC 多流或 KCP+yamux 会话；
/// 私有 RTNL 路径目前仍是单流，因此缓存成一次性会话（用完即弃，下次连接重新打洞）。
pub enum P2PSession {
    /// 官方 NatHole QUIC：一条 QUIC 连接，每个本地连接 `open_bi` 一条双向流。
    OfficialQuic {
        endpoint: Endpoint,
        conn: Connection,
    },
    /// 官方 NatHole KCP：KCP 上跑 yamux，每个本地连接开一条 yamux stream。
    #[cfg(feature = "kcp")]
    OfficialKcp {
        mux: nfrp_common::frp::mux::MuxSession,
    },
    /// 私有 RTNL 单流通道（尚未多流）：只能被消费一次。
    Single(tokio::sync::Mutex<Option<P2PStream>>),
}

impl P2PSession {
    /// 从该会话开一条新的数据流（每个本地用户连接一条）。
    pub async fn open_stream(&self) -> Result<BoxStream> {
        match self {
            Self::OfficialQuic { endpoint, conn } => {
                let (send, recv) = conn.open_bi().await.map_err(quic_err("打开双向流"))?;
                Ok(Box::pin(QuicStream {
                    send,
                    recv,
                    _endpoint: endpoint.clone(),
                }) as BoxStream)
            }
            // 用 `try_open_stream` 保留 `MuxOpenError::StreamLimit` 的类型信息：
            // visitor 的 TunnelManager 据此知道"会话仍健康、只是并发流已满"，
            // 应当新建另一条隧道而不是把这条缓存会话当成故障拆掉。
            #[cfg(feature = "kcp")]
            Self::OfficialKcp { mux } => Ok(mux.try_open_stream().await?),
            Self::Single(slot) => {
                let mut g = slot.lock().await;
                g.take()
                    .map(|s| Box::pin(s) as BoxStream)
                    .ok_or_else(|| anyhow!("这条单流 P2P 隧道已被使用，需要重新打洞"))
            }
        }
    }
}

/// 这次开流失败是否只是"本会话的并发 stream 配额已满"（会话本身仍健康）。
///
/// `MuxSession::try_open_stream` 在达到软上限时直接返回该错误，不会让
/// rust-yamux 走到 `TooManyStreams` 的整连接清理路径；已有流继续可用。
pub(crate) fn is_session_full_error(err: &anyhow::Error) -> bool {
    err.downcast_ref::<nfrp_common::frp::mux::MuxOpenError>()
        .is_some_and(|e| e.is_stream_limit())
}

/// visitor 侧：建立可复用的 P2P 隧道会话（供 visitor 的后台任务调用）。
///
/// 官方 NatHole 返回可多流复用的 [`P2PSession`]；私有 RTNL 路径仍复用现有的
/// 单流打洞，包成一次性的 [`P2PSession::Single`]。
pub async fn try_punch_session_as_visitor(
    route: &P2PRoute,
    target: &str,
    secret_key: &str,
    protocol: Option<Transport>,
    disable_assisted_addrs: bool,
) -> Result<P2PSession> {
    let transport = protocol.unwrap_or(route.transport);
    // 私有 RTNL 路径的默认配置保持原入口（单流一次性会话）；官方 NatHole
    // 路径必须走 `official_visitor_session` 才有多流复用。
    if route.stun_servers.trim().is_empty()
        && transport == route.transport
        && !disable_assisted_addrs
    {
        let stream = try_punch_as_visitor(route, "", target, secret_key).await?;
        return Ok(P2PSession::Single(tokio::sync::Mutex::new(Some(stream))));
    }
    if !route.stun_servers.trim().is_empty() {
        return official_visitor_session(
            route,
            target,
            secret_key,
            transport,
            disable_assisted_addrs,
        )
        .await;
    }
    let stream = private_visitor_stream(route, target, secret_key, transport).await?;
    Ok(P2PSession::Single(tokio::sync::Mutex::new(Some(stream))))
}

/// visitor 侧：请服务端牵线并尝试 P2P 直连（单流一次性通道）。
///
/// 返回 `Err` **不代表失败**——调用方应当据此回退到 stcp 中继。
pub async fn try_punch_as_visitor(
    route: &P2PRoute,
    run_id: &str,
    target: &str,
    secret_key: &str,
) -> Result<P2PStream> {
    if !route.stun_servers.trim().is_empty() {
        return official_visitor(route, target, secret_key, route.transport, false).await;
    }
    let _ = run_id;
    private_visitor_stream(route, target, secret_key, route.transport).await
}

/// 私有 RTNL 路径（无 STUN）：走控制连接牵线，然后 QUIC/KCP 直连。
async fn private_visitor_stream(
    route: &P2PRoute,
    target: &str,
    secret_key: &str,
    transport: Transport,
) -> Result<P2PStream> {
    let txn = nfrp_common::util::new_run_id();
    let ts = nfrp_common::util::now_unix_secs() as i64;
    let req = NatHoleVisitor {
        transaction_id: txn.clone(),
        proxy_name: target.to_string(),
        // 服务端用与 stcp 相同的规则校验：hex(md5(secret_key + timestamp))
        sign_key: nfrp_common::frp::msg::auth_key(secret_key, ts),
        timestamp: ts,
        protocol: match transport {
            Transport::Quic => "quic".to_string(),
            Transport::Kcp => "kcp".to_string(),
        },
        // 配了 `natHoleStunServer` 就先探一下自己的公网映射地址。
        //
        // 探不到不是致命错误（锥形 NAT 下靠"服务端看到的源地址"
        // 也能打），所以失败只记一条 debug 日志、继续走原流程。
        mapped_addrs: stun_mapped_addr(route).await,
        ..Default::default()
    };

    let rx = route.bus.request(req)?;
    let resp = tokio::time::timeout(PUNCH_TIMEOUT, rx)
        .await
        .map_err(|_| anyhow!("等待服务端牵线响应超时"))?
        .map_err(|_| anyhow!("打洞请求被丢弃（控制连接断开了？）"))?;
    if !resp.error.is_empty() {
        bail!("服务端拒绝打洞：{}", resp.error);
    }
    if resp.sid.is_empty() {
        bail!("服务端未下发 sid（可能未启用 P2P）");
    }
    let result = connect_as_visitor(
        &route.server_udp,
        &resp.sid,
        secret_key,
        transport,
        route.predict_window,
    )
    .await;
    // 私有 RTNL 的终态回报：服务端靠它递增 `p2p_success` / `p2p_failed`
    // （`sid` 只在收到 `NatHoleResp` 之后才有；sid 之前的校验拒绝由服务端
    // 直接记一次失败）。发送失败不致命，调用方照旧回退中继。
    route.bus.report(&resp.sid, result.is_ok());
    result
}

/// 官方 NatHole 路径：与 frps 的 `pkg/nathole` 互通。
///
/// 返回 `(UDP socket, mapped addrs, assisted addrs)`。`assisted addrs` 对应
/// 官方 `nathole.Prepare` 的 `AssistedAddrs`：`disable_assisted_addrs = true`
/// 时为空（`[natTraversal] disableAssistedAddrs`）。
async fn official_prepare(
    servers: &str,
    dns_server: &str,
    disable_assisted_addrs: bool,
) -> Result<(UdpSocket, Vec<String>, Vec<String>)> {
    official_prepare_with_budget(
        servers,
        dns_server,
        NATHOLE_STUN_BUDGET,
        disable_assisted_addrs,
    )
    .await
}

/// [`official_prepare`] 的预算注入版本（单测用短预算验证 deadline 生效）。
///
/// 两个地址族共享同一个总预算：IPv4 先试（保持上游 udp4 语义），最多用掉
/// 一半；IPv6 回退拿到的是**剩余**预算。否则 3 个静默 A 记录会用 3×3s
/// 吃光 visitor 的 8s 等待窗口，活的 AAAA 根本轮不到。
async fn official_prepare_with_budget(
    servers: &str,
    dns_server: &str,
    budget: Duration,
    disable_assisted_addrs: bool,
) -> Result<(UdpSocket, Vec<String>, Vec<String>)> {
    // 优先保持上游的 udp4 语义；只有 IPv4 路径不可用时才回退 IPv6 socket
    //（例如 STUN 域名只有 AAAA，或 A 记录不可达而 AAAA 可达）。双栈域名
    // IPv6 在前时，IPv4 socket 的 `probe_with_all` 会按地址族选 A 答案。
    let start = Instant::now();
    let deadline = start + budget;
    let first_family_deadline = start + budget / 2;
    let mut last_err = None;
    for (idx, bind) in ["0.0.0.0:0", "[::]:0"].into_iter().enumerate() {
        let sock = match UdpSocket::bind(bind).await {
            Ok(s) => s,
            Err(e) => {
                last_err = Some(anyhow!("官方 NatHole：绑定本地 UDP 端口 {bind} 失败：{e}"));
                continue;
            }
        };
        let pass_deadline = if idx == 0 {
            first_family_deadline
        } else {
            deadline
        };
        match nfrp_common::stun::probe_with_all_until(&sock, servers, dns_server, pass_deadline)
            .await
        {
            Ok(addrs) => {
                let mut mapped: Vec<String> = addrs.iter().map(ToString::to_string).collect();
                // 官方 Prepare 要求 >=2 个映射地址做 NAT 类型分类；只有一个 STUN
                // 服务器时重复同一地址（本地 frps 的分类按样本差异判定，重复即 EasyNAT）。
                if mapped.len() < 2 {
                    let addr = mapped[0].clone();
                    mapped.push(addr);
                }
                // 官方 `Prepare` 只在未禁用时把本机网卡 IPv4 + 同一 UDP 端口
                // 填进 AssistedAddrs。IPv6 回退路径的 socket 不保证能收到
                // 发往 IPv4 assisted 地址的包，因此只对 IPv4 socket 发送。
                let assisted =
                    if disable_assisted_addrs || !sock.local_addr().is_ok_and(|a| a.is_ipv4()) {
                        Vec::new()
                    } else {
                        local_assisted_addrs(sock.local_addr().map(|a| a.port()).unwrap_or(0))
                    };
                return Ok((sock, mapped, assisted));
            }
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow!("官方 NatHole：没有可用的本地 UDP 地址族")))
        .context("官方 NatHole：STUN 探测失败")
}

async fn send_nathole_sid(
    sock: &UdpSocket,
    addr: &str,
    sid: &str,
    txn: &str,
    key: &[u8],
    response: bool,
    dns_server: &str,
) -> Result<()> {
    let all = nfrp_common::dns::resolve_all_with(dns_server, addr)
        .await
        .with_context(|| format!("解析 NatHole 候选地址 {addr} 失败"))?;
    // UDP socket 只能向同地址族的目标发包。候选可能是对端 mapped_addrs
    // （双栈域名解析）或 candidate_ports/随机端口改写后的地址；必须像 STUN
    // 一样按本 socket 的地址族筛选候选，否则 IPv6 答案会让 IPv4 socket
    // `send_to` 报 10047 / EAFNOSUPPORT，NatHole 探测静默失败。
    let ipv4 = sock
        .local_addr()
        .context("读取 NatHole 本地 socket 地址失败")?
        .is_ipv4();
    let candidates: Vec<SocketAddr> = all
        .iter()
        .copied()
        .filter(|a| a.is_ipv4() == ipv4)
        .collect();
    if candidates.is_empty() {
        bail!(
            "NatHole 候选地址 {addr} 没有与本地 {} socket 同地址族的地址",
            if ipv4 { "IPv4" } else { "IPv6" }
        );
    }
    let msg = nfrp_common::frp::msg::NatHoleSid {
        transaction_id: txn.to_string(),
        sid: sid.to_string(),
        response,
        nonce: nfrp_common::util::new_run_id(),
    };
    let data = nfrp_common::nathole::encode_sid(&msg, key)?;
    let mut last_err: Option<anyhow::Error> = None;
    for dst in candidates {
        match sock.send_to(&data, dst).await {
            Ok(_) => return Ok(()),
            Err(e) => last_err = Some(e.into()),
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow!("NatHole 候选地址 {addr} 没有可发送的地址")))
        .with_context(|| format!("向 NatHole 候选地址 {addr} 发送 Sid 失败"))
}

/// 官方 `sendSidMessageToRandomPorts` 的等价后台任务：每个随机端口向所有
/// 唯一候选 IP 发送，每个 IP 之间 `sleep(15ms)`（与官方 `nathole.go:406-442`
/// 的 `time.Sleep(time.Millisecond * 15)` 一致）。官方在 goroutine 里并发发送；
/// 这里由 `official_make_hole` spawn，`cancel` 在函数返回/被取消时结束任务。
#[allow(clippy::too_many_arguments)]
async fn send_random_ports_throttled(
    socks: Vec<UdpSocket>,
    candidate_addrs: Vec<String>,
    sid: String,
    txn: String,
    key: Vec<u8>,
    dns_server: String,
    count: usize,
    mut cancel: tokio::sync::oneshot::Receiver<()>,
) {
    let mut ips: Vec<String> = Vec::new();
    for addr in &candidate_addrs {
        if let Some((ip, _)) = addr.rsplit_once(':') {
            if !ips.iter().any(|existing| existing == ip) {
                ips.push(ip.to_string());
            }
        }
    }
    let mut seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64
        ^ (sid
            .bytes()
            .fold(0u64, |a, b| a.wrapping_mul(131).wrapping_add(b as u64)));
    let mut used = HashSet::<u16>::new();
    for _ in 0..count {
        if cancel.try_recv().is_ok() {
            return;
        }
        // 官方 `getUnusedPort`：随机端口最多重试 10 次避开重复。
        let mut port = 0u16;
        for _ in 0..10 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let candidate = 1024u16 + (seed % (65535u64 - 1024)) as u16;
            if used.insert(candidate) {
                port = candidate;
                break;
            }
        }
        if port == 0 {
            continue;
        }
        for ip in &ips {
            for s in &socks {
                let _ = send_nathole_sid(
                    s,
                    &format!("{ip}:{port}"),
                    &sid,
                    &txn,
                    &key,
                    false,
                    &dns_server,
                )
                .await;
            }
            tokio::select! {
                _ = &mut cancel => return,
                _ = tokio::time::sleep(Duration::from_millis(15)) => {}
            }
        }
    }
}

/// 官方 `nathole.MakeHole` 的等价实现（核心模式；TTL/随机端口由服务端
/// `detect_behavior` 驱动）。
async fn official_make_hole(
    sock: UdpSocket,
    resp: &NatHoleResp,
    key: &[u8],
    dns_server: &str,
) -> Result<(UdpSocket, SocketAddr)> {
    ensure_high_resolution_timer();
    let b = &resp.detect_behavior;
    let role_sender = b.role == "sender";
    // 额外监听 socket 必须与主 socket 同地址族：IPv6 STUN 路径下仍绑
    // `0.0.0.0:0` 会让所有候选收发都因地址族不匹配而失败。
    let bind_local = if sock
        .local_addr()
        .context("官方 NatHole：读取本地 UDP 地址失败")?
        .is_ipv4()
    {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let mut socks = vec![sock];
    if !role_sender && b.listen_random_ports > 0 {
        for _ in 0..b.listen_random_ports.clamp(0, 256) {
            if let Ok(s) = UdpSocket::bind(bind_local).await {
                socks.push(s);
            }
        }
    }
    // 官方 `sendSidMessageToRandomPorts` 在独立 goroutine 里以 **15ms/IP**
    // 节流发送（mode4 sender = 1000 端口 ≈ 15 秒），与等待探测包并发。
    // 旧实现同步连发 1000 个包：没有节流（真实 NAT/Windows 下易丢），并且
    // 全部发完前不能开始接收对端的回复（mode4 下会撞上对端响应/超时）。
    // 复制同一 UDP 句柄给后台任务（共享本地端口与 NAT 映射），主 socket 保持
    // 立即可读。
    let mut random_socks = Vec::new();
    if b.send_random_ports > 0 {
        let mut originals = Vec::with_capacity(socks.len());
        for s in socks {
            let std_sock = s.into_std().context("复制官方 NatHole UDP socket 失败")?;
            match std_sock.try_clone() {
                Ok(dup) => {
                    originals.push(
                        UdpSocket::from_std(std_sock).context("恢复 NatHole UDP socket 失败")?,
                    );
                    random_socks.push(
                        UdpSocket::from_std(dup).context("包装 NatHole 随机发送 socket 失败")?,
                    );
                }
                Err(e) => {
                    debug!("复制 NatHole UDP socket 失败，本次跳过随机端口发送：{e}");
                    originals.push(
                        UdpSocket::from_std(std_sock).context("恢复 NatHole UDP socket 失败")?,
                    );
                }
            }
        }
        socks = originals;
    }
    let txn = nfrp_common::util::new_run_id();
    let orig_ttls: Vec<Option<u32>> = socks.iter().map(|s| s.ttl().ok()).collect();
    if b.ttl > 0 {
        for s in socks.iter().chain(random_socks.iter()) {
            let _ = s.set_ttl(b.ttl as u32);
        }
    }
    if role_sender && b.send_delay_ms > 0 {
        tokio::time::sleep(Duration::from_millis(b.send_delay_ms as u64)).await;
    }
    let mut targets: Vec<String> = Vec::new();
    if role_sender {
        targets.extend(resp.assisted_addrs.iter().cloned());
        targets.extend(resp.candidate_addrs.iter().cloned());
    } else if b.candidate_ports.is_empty() {
        targets.extend(resp.candidate_addrs.iter().cloned());
    }
    for a in &targets {
        for s in &socks {
            if let Err(e) = send_nathole_sid(s, a, &resp.sid, &txn, key, false, dns_server).await {
                debug!("NatHole 探测发送失败 {a}: {e:#}");
            }
        }
    }
    if !b.candidate_ports.is_empty() {
        // 对齐官方 `nathole.MakeHole` + `sendSidMessageToRangePorts`：
        // * `parseIPs` / `slices.Compact` 后同一 IP 只发一次（旧实现按
        //   candidateAddrs 原样循环，同一 IP 的两个地址发了双份）；
        // * 外层是每个监听 socket，内层才是 IP / 端口范围；
        // * 每个端口 `sleep(2ms)` **每个 socket 各睡一次** —— receiver 的
        //   257 个 socket × 5 个候选端口 ≈ 2.57 秒（旧实现把 sleep 放在
        //   socket 循环外，只花 ~20ms，且发包数翻倍）。这是官方 receiver
        //   的建洞时序，mode4 下与 sender 3 秒延迟配合。
        let mut candidate_ips: Vec<String> = Vec::new();
        for a in &resp.candidate_addrs {
            if let Some((ip, _)) = a.rsplit_once(':') {
                if !candidate_ips.iter().any(|existing| existing == ip) {
                    candidate_ips.push(ip.to_string());
                }
            }
        }
        for s in &socks {
            for ip in &candidate_ips {
                for r in &b.candidate_ports {
                    if r.from <= 0 || r.to < r.from {
                        continue;
                    }
                    for p in (r.from as u16)..=(r.to.min(65535) as u16) {
                        let addr = format!("{ip}:{p}");
                        let _ = send_nathole_sid(s, &addr, &resp.sid, &txn, key, false, dns_server)
                            .await;
                        tokio::time::sleep(Duration::from_millis(2)).await;
                    }
                }
            }
        }
    }
    let (random_cancel_tx, random_cancel_rx) = tokio::sync::oneshot::channel::<()>();
    let random_handle = if b.send_random_ports > 0 && !random_socks.is_empty() {
        Some(tokio::spawn(send_random_ports_throttled(
            random_socks,
            resp.candidate_addrs.clone(),
            resp.sid.clone(),
            txn.clone(),
            key.to_vec(),
            dns_server.to_string(),
            b.send_random_ports.min(2000) as usize,
            random_cancel_rx,
        )))
    } else {
        None
    };
    for (s, ttl) in socks.iter().zip(orig_ttls) {
        if let Some(ttl) = ttl {
            let _ = s.set_ttl(ttl);
        }
    }

    let wait = if b.read_timeout_ms > 0 {
        Duration::from_millis(b.read_timeout_ms as u64)
    } else {
        Duration::from_secs(5)
    };
    let deadline = Instant::now() + wait;
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<(UdpSocket, SocketAddr)>();
    let mut set = tokio::task::JoinSet::new();
    for s in socks {
        let tx = tx.clone();
        let key = key.to_vec();
        let sid = resp.sid.clone();
        set.spawn(async move {
            let mut buf = vec![0u8; 2048];
            loop {
                let (n, from) = match s.recv_from(&mut buf).await {
                    Ok(v) => v,
                    Err(e) => {
                        // Windows 下向已关闭的 UDP 端口发包会收到 ICMP port
                        // unreachable，下一次 recv_from 返回 WSAECONNRESET
                        // (10054)；这不是 socket 永久损坏。官方 Go 的
                        // waitDetectMessage 会继续等，这里也必须继续等到
                        // 总 deadline（与 KCP 路径的同类修复一致）。
                        debug!("官方 NatHole recv_from 暂时失败，继续等待：{e}");
                        tokio::time::sleep(Duration::from_millis(1)).await;
                        continue;
                    }
                };
                let Ok(m) = nfrp_common::nathole::decode_sid(&buf[..n], &key) else {
                    continue;
                };
                if m.sid != sid {
                    continue;
                }
                if !m.response {
                    if role_sender {
                        continue;
                    }
                    let mut reply = m;
                    reply.response = true;
                    let Ok(data) = nfrp_common::nathole::encode_sid(&reply, &key) else {
                        continue;
                    };
                    let _ = s.send_to(&data, from).await;
                }
                let _ = tx.send((s, from));
                return;
            }
        });
    }
    drop(tx);
    let remain = deadline.saturating_duration_since(Instant::now());
    let got = tokio::time::timeout(remain, rx.recv()).await;
    set.abort_all();
    let _ = random_cancel_tx.send(());
    if let Some(handle) = random_handle {
        handle.abort();
        let _ = handle.await;
    }
    match got {
        Ok(Some(pair)) => Ok(pair),
        Ok(None) => bail!("官方 NatHole 所有监听 socket 均已退出"),
        Err(_) => bail!("官方 NatHole 等待探测响应超时"),
    }
}

/// 官方 NatHole visitor：建立**可复用**的隧道会话。
///
/// STUN 探测 → `NatHoleVisitor` 牵线 → `MakeHole` → QUIC 连接 / KCP+yamux
/// 会话，全部在同一个 future 里完成。visitor 会把它丢到后台任务里跑：
/// `fallbackTimeoutMs` 只限制"等会话可用"，不限制这里的耗时；建好之后后续
/// 本地连接直接从该会话开流（不再重新 STUN / 打洞）。
async fn official_visitor_session(
    route: &P2PRoute,
    target: &str,
    secret_key: &str,
    protocol: Transport,
    disable_assisted_addrs: bool,
) -> Result<P2PSession> {
    let (sock, mapped, assisted) = official_prepare(
        &route.stun_servers,
        &route.dns_server,
        disable_assisted_addrs,
    )
    .await?;
    let txn = nfrp_common::util::new_run_id();
    let ts = nfrp_common::util::now_unix_secs() as i64;
    let req = NatHoleVisitor {
        transaction_id: txn.clone(),
        proxy_name: target.to_string(),
        sign_key: nfrp_common::frp::msg::auth_key(secret_key, ts),
        timestamp: ts,
        protocol: transport_name(protocol).to_string(),
        mapped_addrs: mapped,
        assisted_addrs: assisted,
        ..Default::default()
    };
    let rx = route.bus.request(req)?;
    let resp = tokio::time::timeout(PUNCH_TIMEOUT, rx)
        .await
        .map_err(|_| anyhow!("等待官方 NatHole 响应超时"))?
        .map_err(|_| anyhow!("NatHole 响应通道关闭"))?;
    if !resp.error.is_empty() {
        bail!("服务端拒绝 NatHole：{}", resp.error);
    }
    if resp.candidate_addrs.is_empty() {
        route.bus.report(&resp.sid, false);
        bail!("NatHole 响应没有候选地址");
    }
    let key = secret_key.as_bytes();
    let (sock, raddr) = match official_make_hole(sock, &resp, key, &route.dns_server).await {
        Ok(v) => v,
        Err(e) => {
            route.bus.report(&resp.sid, false);
            return Err(e);
        }
    };
    info!(peer = %raddr, sid = %resp.sid, protocol = %resp.protocol, "官方 NatHole 打洞成功");

    if resp.protocol == "kcp" {
        #[cfg(feature = "kcp")]
        {
            // 官方 NatHole 的 KCP 会话固定用 conv=1，并在上面再跑 yamux；
            // yamux 会话可反复 `open_stream`，每个本地连接开一条 stream。
            // yamux 的 512 流上限已提高，且 `MuxSession` 在 4096 条并发流时
            // 以 `StreamLimit` 非破坏性拒绝（由 TunnelManager 换新隧道）。
            let conv = 1;
            let kcp_stream = kcp::KcpStream::spawn(Arc::new(sock), raddr, conv, None);
            let mux = nfrp_common::frp::mux::MuxSession::new(
                Box::pin(kcp_stream),
                nfrp_common::frp::mux::MuxKeepalive::from_secs(10),
            );
            // KCP 本身没有 QUIC 那样的握手：这里按“本地 KCP 会话已创建”先回报。
            // provider 在 kcp_accept 收到对端首包后才回报成功；若它一直没收到
            // 首包而超时失败，服务端会用后到的失败回报把这里的成功改判为失败。
            route.bus.report(&resp.sid, true);
            return Ok(P2PSession::OfficialKcp { mux });
        }
        #[cfg(not(feature = "kcp"))]
        {
            route.bus.report(&resp.sid, false);
            bail!("本产物未编译 KCP 传输支持（kcp feature）");
        }
    }

    // 只有 QUIC 连接真正建立（握手完成）后才回报成功；任何一步失败都回报
    // 失败，让服务端把这次尝试记入 `p2p_failed`，而不是提前记成功。
    let result: Result<P2PSession> = async {
        let raw = sock.into_std().context("转换 NatHole UDP socket 失败")?;
        let endpoint = Endpoint::new(EndpointConfig::default(), None, raw, Arc::new(TokioRuntime))
            .context("创建 NatHole QUIC endpoint 失败")?;
        let conn = quic_connect_any(&endpoint, &[raddr], &resp.sid).await?;
        Ok(P2PSession::OfficialQuic { endpoint, conn })
    }
    .await;
    route.bus.report(&resp.sid, result.is_ok());
    result
}

/// 官方 NatHole visitor 的单流入口（旧 API / 测试用）：建会话后开一条流，
/// 并把会话句柄挂在 `P2PStream::Mux` 的 `_keep` 上保持存活。
async fn official_visitor(
    route: &P2PRoute,
    target: &str,
    secret_key: &str,
    protocol: Transport,
    disable_assisted_addrs: bool,
) -> Result<P2PStream> {
    let session =
        official_visitor_session(route, target, secret_key, protocol, disable_assisted_addrs)
            .await?;
    let stream = session.open_stream().await?;
    Ok(P2PStream::Mux {
        stream,
        _keep: Box::new(session),
    })
}

/// provider 侧：由工作连接上的 `NatHoleSid` 触发，成功后直连内网服务。
#[allow(clippy::too_many_arguments)]
pub async fn official_provider(
    route: &Arc<P2PRoute>,
    cfg: &ClientConfig,
    proxy: &ProxyConfig,
    sid: &str,
    health: &Arc<crate::health::Monitor>,
    link: &Arc<crate::link::ServerLink>,
    proxy_name: &str,
    start: &nfrp_common::frp::msg::StartWorkConn,
    limiter: Option<Arc<SharedLimiter>>,
) -> Result<()> {
    // provider 收到 sid 就算一次尝试开始：之后任何失败（STUN、配对、MakeHole、
    // 入站 accept、future 被取消）都会由守卫补发一次 success=false；只有
    // QUIC 握手完成 / KCP 收到对端首包后才发 success=true。
    let outcome = ProviderOutcome::new(&route.bus, sid);
    let (sock, mapped, assisted) = official_prepare(
        &route.stun_servers,
        &route.dns_server,
        proxy.nat_traversal.disable_assisted_addrs,
    )
    .await?;
    let txn = nfrp_common::util::new_run_id();
    // 服务端 `StartWorkConn` 里的线上名可能是插件改写后的；配对时服务端按
    // 注册的线上名校验 `NatHoleClient.proxy_name`，优先原样回传它。
    let wire_proxy_name = if start.proxy_name.is_empty() {
        nfrp_common::util::add_user_prefix(&cfg.wire_user(), &proxy.name)
    } else {
        start.proxy_name.clone()
    };
    let req = NatHoleClient {
        transaction_id: txn.clone(),
        proxy_name: wire_proxy_name,
        sid: sid.to_string(),
        mapped_addrs: mapped,
        assisted_addrs: assisted,
        ..Default::default()
    };
    let rx = route.bus.request_client(req)?;
    let resp = tokio::time::timeout(Duration::from_secs(10), rx)
        .await
        .map_err(|_| anyhow!("等待官方 NatHole 配对响应超时"))?
        .map_err(|_| anyhow!("NatHole 配对通道关闭"))?;
    if !resp.error.is_empty() {
        bail!("官方 NatHole 配对失败：{}", resp.error);
    }
    if resp.candidate_addrs.is_empty() {
        bail!("官方 NatHole 响应没有候选地址");
    }
    let key = proxy.secret_key.as_bytes();
    let (sock, raddr) = official_make_hole(sock, &resp, key, &route.dns_server).await?;
    let cfg = cfg.clone();
    let proxy = proxy.clone();
    let proxy_name = proxy_name.to_string();
    let mut start = start.clone();
    // 官方 NatHole 的工作连接 `StartWorkConn` 是空源地址（服务端用
    // `GetWorkConnFromPool(nil, nil)`）；NFRP 服务端会在配对的 `NatHoleResp`
    // 里补上 visitor peer（官方服务器不会，字段缺失时保持原行为）。
    if start.src_addr.trim().is_empty() && !resp.src_addr.trim().is_empty() {
        start.src_addr = resp.src_addr.clone();
        start.src_port = resp.src_port;
        start.dst_addr = resp.dst_addr.clone();
        start.dst_port = resp.dst_port;
    }
    let health = health.clone();
    let link = link.clone();
    let limiter = limiter.clone();
    if resp.protocol == "kcp" {
        #[cfg(feature = "kcp")]
        {
            // kcp_accept 返回说明已收到对端从牵线候选地址发来的首个数据报，
            // 连接此时才真正建立：在此之前（含 accept 超时）只回失败。
            let kcp_stream = provider_established(
                outcome,
                kcp_accept(sock, &[raddr], &[raddr], "", PUNCH_TIMEOUT, 1),
            )
            .await?;
            let mut acceptor = nfrp_common::frp::mux::serve(
                Box::pin(kcp_stream),
                nfrp_common::frp::mux::MuxKeepalive::from_secs(10),
            );
            while let Some(stream) = acceptor.accept().await {
                let (cfg, proxy, proxy_name, start, health, link, limiter) = (
                    cfg.clone(),
                    proxy.clone(),
                    proxy_name.clone(),
                    start.clone(),
                    health.clone(),
                    link.clone(),
                    limiter.clone(),
                );
                tokio::spawn(async move {
                    if let Err(e) = official_handle_stream(
                        stream, cfg, proxy, proxy_name, start, health, link, limiter,
                    )
                    .await
                    {
                        debug!("官方 NatHole KCP 流处理结束：{e:#}");
                    }
                });
            }
            return Ok(());
        }
        #[cfg(not(feature = "kcp"))]
        bail!("本产物未编译 KCP 传输支持（kcp feature）");
    }
    let raw = sock.into_std().context("转换 NatHole UDP socket 失败")?;
    let endpoint = Endpoint::new(
        EndpointConfig::default(),
        Some(server_config()?),
        raw,
        Arc::new(TokioRuntime),
    )
    .context("创建 NatHole QUIC endpoint 失败")?;
    // 只有 QUIC 握手完成（quic_accept 返回 Connection）才算连接建立；超时 /
    // 握手失败 / endpoint 创建失败都会走守卫的失败回报。
    let conn = provider_established(
        outcome,
        quic_accept(&endpoint, &[raddr], Instant::now() + PUNCH_TIMEOUT),
    )
    .await?;
    loop {
        match conn.accept_bi().await {
            Ok((send, recv)) => {
                let stream: nfrp_common::frp::stream::BoxStream = Box::pin(QuicStream {
                    send,
                    recv,
                    _endpoint: endpoint.clone(),
                });
                let (cfg, proxy, proxy_name, start, health, link, limiter) = (
                    cfg.clone(),
                    proxy.clone(),
                    proxy_name.clone(),
                    start.clone(),
                    health.clone(),
                    link.clone(),
                    limiter.clone(),
                );
                tokio::spawn(async move {
                    if let Err(e) = official_handle_stream(
                        stream, cfg, proxy, proxy_name, start, health, link, limiter,
                    )
                    .await
                    {
                        debug!("官方 NatHole QUIC 流处理结束：{e:#}");
                    }
                });
            }
            Err(e) => {
                debug!(proxy = %proxy.name, "官方 NatHole 隧道结束：{e}");
                return Ok(());
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn official_handle_stream(
    stream: nfrp_common::frp::stream::BoxStream,
    cfg: ClientConfig,
    proxy: ProxyConfig,
    proxy_name: String,
    start: nfrp_common::frp::msg::StartWorkConn,
    health: Arc<crate::health::Monitor>,
    link: Arc<crate::link::ServerLink>,
    limiter: Option<Arc<SharedLimiter>>,
) -> Result<()> {
    let _ = link;
    let (src, dst) = p2p_source_meta(
        &start.src_addr,
        start.src_port,
        &start.dst_addr,
        start.dst_port,
        &cfg.dns_server,
    )
    .await;
    let meta = P2PStreamMeta {
        wire_proxy_name: start.proxy_name,
        src,
        dst,
    };
    handle_p2p_stream(stream, &cfg, &proxy, &proxy_name, &health, &limiter, &meta).await
}

// ---------------------------------------------------------------------------
// 牵线
// ---------------------------------------------------------------------------

/// 牵线的结果：对端的公网地址（可能多个）+ 双方共用的传输。
struct Rendezvous {
    /// 服务端观察到的对端地址（第一个是它连服务端时用的那个）。
    addrs: Vec<SocketAddr>,
    /// 展开后的候选地址（含端口预测结果）。
    candidates: Vec<SocketAddr>,
    transport: Transport,
}

/// 与服务端交换公网地址：反复发 HELLO，直到收到属于自己的 PEER/PEERS。
///
/// 除了主 socket，还会临时多开 [`PREDICT_SAMPLES`] - 1 个 socket 各发一份
/// HELLO —— 服务端由此观察到一段**端口序列**，peer 拿它做端口预测。
/// 这些采样 socket 用完即弃，真正承载数据的始终是主 socket。
async fn rendezvous(
    sock: &UdpSocket,
    server: &SocketAddr,
    role: Role,
    sid: &str,
    transport: Transport,
    window: u16,
) -> Result<Rendezvous> {
    let hello =
        p2p::encode_hello(role, sid, transport).context("sid 长度不是 32，无法编码 HELLO")?;

    // 采样 socket：连续 bind，端口相邻，NAT 分配出来的公网端口也倾向于相邻
    let mut probes: Vec<UdpSocket> = Vec::new();
    if window > 0 {
        for _ in 1..PREDICT_SAMPLES {
            match UdpSocket::bind(any_addr(server)).await {
                Ok(s) => probes.push(s),
                Err(e) => {
                    debug!("开采样 socket 失败，端口预测样本会少一个：{e}");
                    break;
                }
            }
        }
    }

    let deadline = Instant::now() + PUNCH_TIMEOUT;
    let mut buf = [0u8; 512];
    // HELLO 重发定时器：UDP 会丢包，HELLO 或服务端回的 PEERS 丢了都必须能
    // 在 200ms 后重试。旧实现虽然建了 ticker，却从未在 select 里用它 ——
    // 发一次 HELLO 后一直阻塞在 recv 上直到 8 秒超时，然后整条 P2P 回退中继。
    let mut ticker = tokio::time::interval(HELLO_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    loop {
        let remain = deadline.saturating_duration_since(Instant::now());
        if remain.is_zero() {
            bail!("等待服务端牵线下发对端地址超时（{PUNCH_TIMEOUT:?}）");
        }
        tokio::select! {
            biased;
            // 到点（首次立即就绪）就重发 HELLO：主 socket 先发，服务端回包
            // 只会回到主 socket；采样 socket 顺带把端口序列继续补上。
            _ = ticker.tick() => {
                sock.send_to(&hello, server)
                    .await
                    .context("发送 HELLO 失败")?;
                for p in &probes {
                    let _ = p.send_to(&hello, server).await;
                }
            }
            // 收到回包或到 deadline。`UdpSocket::recv_from` 是 cancel-safe：
            // 被 ticker 分支取消不会丢掉已经到达的报文。
            got = tokio::time::timeout(remain, sock.recv_from(&mut buf)) => {
                match got {
                    Ok(Ok((n, _from))) => {
                        // sid 是 128 位随机值，对得上就足以证明这是本次会话的回包，
                        // 所以不校验源地址（服务端多网卡时它未必是解析出来的那个 IP）
                        match p2p::decode(&buf[..n]) {
                            Some(Packet::Peers {
                                role: r,
                                sid: s,
                                transport: t,
                                addrs,
                            }) if s == sid && r == role.peer() => {
                                return Ok(build_rendezvous(addrs, t, window));
                            }
                            Some(Packet::Peer {
                                role: r,
                                sid: s,
                                transport: t,
                                addr,
                            }) if s == sid && r == role.peer() => {
                                return Ok(build_rendezvous(vec![addr], t, window));
                            }
                            other => debug!(?other, "忽略非预期的牵线报文"),
                        }
                    }
                    Ok(Err(e)) => return Err(e).context("读取牵线响应失败"),
                    Err(_) => bail!("等待服务端牵线下发对端地址超时（{PUNCH_TIMEOUT:?}）"),
                }
            }
        }
    }
}

fn build_rendezvous(addrs: Vec<SocketAddr>, transport: Transport, window: u16) -> Rendezvous {
    let candidates = if window > 0 {
        p2p::expand_candidates(&addrs, window)
    } else {
        addrs.clone()
    };
    Rendezvous {
        addrs,
        candidates,
        transport,
    }
}

/// 可接受的 provider 入站来源地址：牵线观测到的地址 + 端口预测候选。
///
/// 预测只会把同一 IP 的候选端口集合扩大；调用方必须命中其中之一，而不是
/// 接受该 IP 的任意端口。`candidates` 正常情况下已经包含 `addrs`，这里仍
/// 显式合并，避免以后改 `expand_candidates` 时悄悄丢掉观测到的地址。
fn expected_peer_addrs(rd: &Rendezvous) -> Vec<SocketAddr> {
    let mut out = rd.candidates.clone();
    for a in &rd.addrs {
        if !out.contains(a) {
            out.push(*a);
        }
    }
    out
}

/// 把 IPv4-mapped IPv6 归一为 IPv4，让 `[::ffff:1.2.3.4]` 与 `1.2.3.4`
/// 在地址比较时等价（与官方 `net.IP.Equal` 的语义一致）。
fn canonical_ip(ip: std::net::IpAddr) -> std::net::IpAddr {
    match ip {
        std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => std::net::IpAddr::V4(v4),
            None => std::net::IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

/// `remote` 是否精确命中期望的 `(IP, port)` 集合之一。
///
/// 端口必须逐字节相等（与官方 frp v0.72.1 `sameUDPAddr` 一致），IP 比较
/// 对 IPv4 / IPv4-mapped IPv6 的表示差异不敏感；IPv6 scope id 不参与比较。
fn peer_addr_allowed(remote: SocketAddr, expected: &[SocketAddr]) -> bool {
    let ip = canonical_ip(remote.ip());
    expected
        .iter()
        .any(|a| a.port() == remote.port() && canonical_ip(a.ip()) == ip)
}

/// 按对端地址族挑一个"任意地址"用于绑定本地端口。
fn any_addr(remote: &SocketAddr) -> SocketAddr {
    if remote.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    }
    .parse()
    .expect("硬编码的任意地址必然合法")
}

// ---------------------------------------------------------------------------
// 打洞
// ---------------------------------------------------------------------------

/// 持续向**所有**候选地址发裸 UDP 包，直到 deadline。
///
/// 打一批而不是打一个，正是端口预测的关键：对称 NAT 下我们只能给出一组
/// 猜测，把它们全打一遍，命中任何一个，NAT 上就留下了对应的洞。
async fn punch_loop(sock: UdpSocket, candidates: Vec<SocketAddr>, deadline: Instant) {
    while Instant::now() < deadline {
        for c in &candidates {
            if sock.send_to(p2p::PUNCH_MAGIC, c).await.is_err() {
                return;
            }
        }
        tokio::time::sleep(PUNCH_INTERVAL).await;
    }
}

// ---------------------------------------------------------------------------
// QUIC 直连
// ---------------------------------------------------------------------------

/// 依次（错峰）尝试每个候选端口，任何一个握手成功就返回。
async fn quic_connect_any(
    endpoint: &Endpoint,
    candidates: &[SocketAddr],
    sid: &str,
) -> Result<Connection> {
    if candidates.is_empty() {
        bail!("牵线没有给出任何候选地址");
    }
    let deadline = Instant::now() + PUNCH_TIMEOUT;
    let cfg = client_config()?;

    // 只有一个候选时不必兴师动众
    if candidates.len() == 1 {
        let connecting = endpoint
            .connect_with(cfg, candidates[0], SERVER_NAME)
            .map_err(|e| anyhow!("发起 QUIC 连接失败：{e}"))?;
        return tokio::time::timeout_at(deadline, connecting)
            .await
            .map_err(|_| anyhow!("QUIC 握手超时（打洞未成功）"))?
            .map_err(|e| anyhow!("QUIC 握手失败：{e}"));
    }

    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    for (i, addr) in candidates.iter().enumerate() {
        let ep = endpoint.clone();
        let cfg = cfg.clone();
        let addr = *addr;
        let tx = tx.clone();
        tokio::spawn(async move {
            // 错峰：一窝蜂发 Initial 容易把 NAT 表打爆，也浪费带宽
            tokio::time::sleep(CANDIDATE_STAGGER * i as u32).await;
            let r = match ep.connect_with(cfg, addr, SERVER_NAME) {
                Ok(c) => c.await.map_err(|e| anyhow!("QUIC 握手失败（{addr}）：{e}")),
                Err(e) => Err(anyhow!("发起 QUIC 连接失败（{addr}）：{e}")),
            };
            let _ = tx.send((addr, r));
        });
    }
    drop(tx);

    let mut last_err = None;
    let mut pending = candidates.len();
    while pending > 0 {
        match tokio::time::timeout_at(deadline, rx.recv()).await {
            Ok(Some((addr, Ok(conn)))) => {
                debug!(%addr, %sid, "候选端口握手成功");
                return Ok(conn);
            }
            Ok(Some((_addr, Err(e)))) => {
                last_err = Some(e);
                pending -= 1;
            }
            Ok(None) => break,
            Err(_) => break,
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow!("QUIC 握手超时（打洞未成功）")))
}

/// 等一个入站 QUIC 连接；只认牵线 / MakeHole 给出的 **IP+端口**。
///
/// 端口预测场景下候选地址是一组 `(IP, port)`（`rd.addrs` + 预测展开），
/// visitor 实际源端口必须命中其中之一；同 IP 的其它端口一律拒绝。这与
/// 官方 frp v0.72.1 `sameUDPAddr(remote, raddr)` 的精确地址检查一致。
/// 被拒的连接不会消耗本次 accept：继续等到 deadline，避免共享 NAT 上
/// 抢先连入的其它端口把真正 visitor 的一次尝试挤掉。
async fn quic_accept(
    endpoint: &Endpoint,
    expected: &[SocketAddr],
    deadline: Instant,
) -> Result<Connection> {
    loop {
        let incoming = tokio::time::timeout_at(deadline, endpoint.accept())
            .await
            .map_err(|_| anyhow!("等待入站 P2P 连接超时（打洞未成功）"))?
            .ok_or_else(|| anyhow!("QUIC endpoint 已关闭"))?;
        let remote = incoming.remote_address();
        if !peer_addr_allowed(remote, expected) {
            debug!(%remote, ?expected, "拒绝来源不在牵线候选中的 QUIC 连接");
            incoming.refuse();
            continue;
        }
        let conn = incoming
            .accept()
            .map_err(|e| anyhow!("接受 QUIC 连接失败：{e}"))?
            .await
            .map_err(|e| anyhow!("QUIC 握手失败：{e}"))?;
        // 握手完成后再核对一次实际地址：防止握手期间地址迁移或
        // `remote_address()` 与最终 5 元组不一致。
        let remote = conn.remote_address();
        if !peer_addr_allowed(remote, expected) {
            conn.close(0u32.into(), b"unexpected peer");
            debug!(%remote, ?expected, "QUIC 连接实际来源不在牵线候选中，已拒绝");
            continue;
        }
        return Ok(conn);
    }
}

// ---------------------------------------------------------------------------
// KCP 直连
// ---------------------------------------------------------------------------

/// KCP 侧 visitor：先打几轮洞，再向每个候选端口建 KCP 会话，口令对上就算成功。
#[cfg(feature = "kcp")]
async fn kcp_connect_any(
    sock: UdpSocket,
    candidates: &[SocketAddr],
    sid: &str,
) -> Result<KcpStream> {
    let conv = kcp::conv_from_sid(sid);
    if candidates.is_empty() {
        bail!("牵线没有给出任何候选地址");
    }
    // 先发裸包开洞：KCP 的第一个包如果打在没开的洞上，会直接被 NAT 丢掉
    for _ in 0..KCP_PUNCH_ROUNDS {
        for c in candidates {
            let _ = sock.send_to(p2p::PUNCH_MAGIC, c).await;
        }
        tokio::time::sleep(PUNCH_INTERVAL).await;
    }
    debug!(first = %candidates[0], total = candidates.len(), %sid, "KCP 开始建链（未锁定前会轮流试候选）");
    Ok(KcpStream::spawn_candidates(
        std::sync::Arc::new(sock),
        candidates,
        conv,
        None,
    ))
}

/// KCP 侧 provider：边打洞边等第一个数据报，从中认出 visitor。
///
/// 只有来源精确命中牵线 / MakeHole 给出的 `(IP, port)` 候选（从
/// `candidates` 里筛出的 `expected`）才建立会话；同 IP 的其它端口忽略。
/// 与官方 v0.72.1 用 connected UDP 把 KCP 对端钉在 `raddr` 上等价。
#[cfg(feature = "kcp")]
async fn kcp_accept(
    sock: UdpSocket,
    candidates: &[SocketAddr],
    expected: &[SocketAddr],
    sid: &str,
    timeout: Duration,
    conv: u32,
) -> Result<KcpStream> {
    let _ = sid;
    let deadline = Instant::now() + timeout;
    let mut buf = vec![0u8; 2048];
    loop {
        let remain = deadline.saturating_duration_since(Instant::now());
        if remain.is_zero() {
            bail!("等待入站 P2P 连接超时（打洞未成功）");
        }
        // 打洞与收包交替进行：只在开头打一轮是不够的，
        // NAT 上的洞要靠持续的出站包维持
        for c in candidates {
            let _ = sock.send_to(p2p::PUNCH_MAGIC, c).await;
        }
        match tokio::time::timeout(remain.min(PUNCH_INTERVAL * 4), sock.recv_from(&mut buf)).await {
            Ok(Ok((n, from))) => {
                if !peer_addr_allowed(from, expected) {
                    debug!(%from, ?expected, "忽略来源不在牵线候选中的 P2P 报文");
                    continue;
                }
                debug!(%from, %sid, "KCP 收到首个数据报，开始建链");
                return Ok(KcpStream::spawn(
                    std::sync::Arc::new(sock),
                    from,
                    conv,
                    Some(buf[..n].to_vec()),
                ));
            }
            Ok(Err(e)) => {
                // Windows 上 UDP socket 在之前 send_to 触发了 ICMP port
                // unreachable 后，下一次 recv_from 会返回 WSAECONNRESET
                // (10054) / WSAECONNREFUSED (10061)。NAT 打洞阶段这很常见
                // （候选地址里总有对端还没 bind / 已关闭的端口，官方 frpc
                // 的 KCP visitor 也会先关掉 listenConn 再重新 DialUDP），
                // 不能当成致命错误退出 —— 否则官方 frpc visitor ↔ NFRP
                // provider 的 KCP 打洞（NNO/ONO）会在 Windows 上稳定失败。
                debug!(error = %e, "KCP 等待入站数据报时 recv_from 出错，忽略并继续");
                continue;
            }
            Err(_) => continue,
        }
    }
}

// ---------------------------------------------------------------------------
// 应用握手
// ---------------------------------------------------------------------------

/// visitor：先写口令，再等对方回**由同一 `secret_key` 派生的应答口令**；
/// 之后这条流就是数据通道。
///
/// 旧协议只校验"对方回没回固定的
/// `RTNL-OK`"。牵线 HELLO 无鉴权且 sid 明文，攻击者冒充 provider 时事
/// 实上不需要任何秘密就能被接受 —— visitor 会把用户流量交给它。
/// 现在校验的应答由 `handshake_ack(secret_key, sid)` 派生，攻击者不知道
/// `secret_key` 就答不上来；答不上来时这里直接失败，调用方按既有逻辑
/// 回退 stcp 中继。
async fn greet_client<S>(s: &mut S, sid: &str, secret_key: &str) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // 注意：这里**不能**关掉写方向 —— 这条流握手完还要继续当数据通道用
    s.write_all(p2p::handshake_token(secret_key, sid).as_bytes())
        .await?;
    let expect = p2p::handshake_ack(secret_key, sid);
    let mut got = vec![0u8; expect.len()];
    tokio::time::timeout(PUNCH_TIMEOUT, s.read_exact(&mut got))
        .await
        .map_err(|_| anyhow!("等待 P2P 握手响应超时"))??;
    let got = String::from_utf8(got).map_err(|_| anyhow!("P2P 握手响应不是 UTF-8"))?;
    if !constant_time_eq(&got, &expect) {
        bail!("对端未能证明持有 secret_key（P2P 握手应答不匹配）");
    }
    Ok(())
}

/// provider：读口令并校验，校验通过才回**由 `secret_key` 派生的应答口令**。
async fn greet_server<S>(s: &mut S, sid: &str, secret_key: &str) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut got = vec![0u8; TOKEN_LEN];
    tokio::time::timeout(PUNCH_TIMEOUT, s.read_exact(&mut got))
        .await
        .map_err(|_| anyhow!("等待 P2P 口令超时"))??;
    let got = String::from_utf8(got).map_err(|_| anyhow!("P2P 口令不是 UTF-8"))?;
    let expect = p2p::handshake_token(secret_key, sid);
    if !constant_time_eq(&got, &expect) {
        warn!(%sid, "P2P 握手口令不匹配，拒绝该连接");
        let _ = s.write_all(b"BAD").await;
        let _ = s.shutdown().await;
        bail!("P2P 握手口令不匹配（对方不是本次 xtcp 会话的 peer）");
    }
    // 应答同样派生自 secret_key，
    //   让 visitor 能反向确认"对面真的持有 secret_key"。
    s.write_all(p2p::handshake_ack(secret_key, sid).as_bytes())
        .await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// QUIC 配置
// ---------------------------------------------------------------------------

static SERVER_CFG: OnceLock<quinn::ServerConfig> = OnceLock::new();

/// 自签证书 + 跳过校验的服务端配置（与 frp 的 xtcp 一致：无 CA，靠口令鉴权）。
fn server_config() -> Result<quinn::ServerConfig> {
    if let Some(c) = SERVER_CFG.get() {
        return Ok(c.clone());
    }
    let key = rcgen::generate_simple_self_signed(vec![SERVER_NAME.to_string()])
        .context("生成 P2P 自签证书失败")?;
    let cert_der = key.cert.der().clone();
    let key_der = key.key_pair.serialize_der();

    // ALPN 来自 rustls 的配置而不是 quinn 的（quinn 只转发），
    // 所以必须在这里设；两端不一致会报 "peer doesn't support any known protocol"。
    let mut tls = rustls::ServerConfig::builder_with_provider(common_crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| anyhow!("TLS 版本配置失败：{e}"))?
        .with_no_client_auth()
        .with_single_cert(
            vec![cert_der],
            rustls::pki_types::PrivateKeyDer::try_from(key_der)
                .map_err(|e| anyhow!("转换 P2P 私钥失败：{e}"))?,
        )
        .context("构造 P2P 服务端 TLS 配置失败")?;
    tls.alpn_protocols = vec![p2p::ALPN.to_vec()];

    let quic_cfg = quinn::crypto::rustls::QuicServerConfig::try_from(tls)
        .map_err(|e| anyhow!("构造 QUIC 服务端配置失败：{e}"))?;
    let mut cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_cfg));
    cfg.transport_config(transport_config());
    let _ = SERVER_CFG.set(cfg.clone());
    Ok(cfg)
}

/// visitor 用的客户端配置：证书一律跳过校验。
fn client_config() -> Result<quinn::ClientConfig> {
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{DigitallySignedStruct, SignatureScheme};

    #[derive(Debug)]
    struct SkipVerify;

    impl ServerCertVerifier for SkipVerify {
        fn verify_server_cert(
            &self,
            _end_entder: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _m: &[u8],
            _c: &CertificateDer<'_>,
            _d: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _m: &[u8],
            _c: &CertificateDer<'_>,
            _d: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            common_crypto_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    let mut tls = rustls::ClientConfig::builder_with_provider(common_crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| anyhow!("TLS 版本配置失败：{e}"))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(SkipVerify))
        .with_no_client_auth();
    tls.alpn_protocols = vec![p2p::ALPN.to_vec()];

    let quic_cfg = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
        .map_err(|e| anyhow!("构造 QUIC 客户端配置失败：{e}"))?;
    let mut cfg = quinn::ClientConfig::new(Arc::new(quic_cfg));
    cfg.transport_config(transport_config());
    Ok(cfg)
}

fn common_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    nfrp_common::frp::tls::crypto_provider()
}

/// 两端共用的传输参数：P2P 链路上要有心跳，否则 NAT 的洞会悄悄关掉。
fn transport_config() -> Arc<quinn::TransportConfig> {
    let mut t = quinn::TransportConfig::default();
    t.keep_alive_interval(Some(KEEP_ALIVE));
    // try_into 只在 Duration 大到溢出 u32 毫秒时失败，这里不可能
    let _ = t.max_idle_timeout(Some(IDLE_TIMEOUT.try_into().expect("超时溢出")));
    Arc::new(t)
}

// ---------------------------------------------------------------------------
// 数据通道
// ---------------------------------------------------------------------------

/// 一条 QUIC 双向流：收发两个方向合成一个既能读又能写的对象。
pub(crate) struct QuicStream {
    send: SendStream,
    recv: RecvStream,
    /// 把 endpoint 的句柄**留住**。
    ///
    /// 建链用的 `Endpoint` 是 `connect_as_visitor` / `accept_as_provider` 里的
    /// 局部变量，函数一返回它就被 drop 了。quinn 的 endpoint 一撤，
    /// 它名下的连接也跟着没 —— 表现为 P2P 刚握完手就
    /// `closed by peer: 0`，上层拿到的是一条死流。
    _endpoint: Endpoint,
}

impl AsyncRead for QuicStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuicStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        // quinn 的写错误不是 std::io::Error，这里统一翻译成 io::Error，
        // 这样上层（relay_between）只需要处理一种错误类型
        Pin::new(&mut self.send)
            .poll_write(cx, buf)
            .map_err(std::io::Error::from)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.send)
            .poll_shutdown(cx)
            .map_err(std::io::Error::from)
    }
}

/// 一条 P2P 数据通道：对外就是一个既能读又能写的流，
/// 这样上层可以直接把它丢给 `relay_between`，不必关心底下跑的是什么。
pub enum P2PStream {
    Quic(QuicStream),
    /// KCP 通道（`kcp` feature 关掉时该变体不存在）
    #[cfg(feature = "kcp")]
    Kcp(KcpStream),
    /// 官方 NatHole KCP：KCP 上跑 yamux，数据面是该会话的一条 stream；
    /// `_keep` 保活 MuxSession / MuxAcceptor 的后台驱动。
    Mux {
        stream: nfrp_common::frp::stream::BoxStream,
        _keep: Box<dyn std::any::Any + Send>,
    },
}

impl AsyncRead for P2PStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Quic(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(feature = "kcp")]
            Self::Kcp(s) => Pin::new(s).poll_read(cx, buf),
            Self::Mux { stream, .. } => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for P2PStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Self::Quic(s) => Pin::new(s).poll_write(cx, buf),
            #[cfg(feature = "kcp")]
            Self::Kcp(s) => Pin::new(s).poll_write(cx, buf),
            Self::Mux { stream, .. } => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Quic(s) => Pin::new(s).poll_flush(cx),
            #[cfg(feature = "kcp")]
            Self::Kcp(s) => Pin::new(s).poll_flush(cx),
            Self::Mux { stream, .. } => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Self::Quic(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(feature = "kcp")]
            Self::Kcp(s) => Pin::new(s).poll_shutdown(cx),
            Self::Mux { stream, .. } => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

/// 用 `natHoleStunServer` 探测本机的公网映射地址。
///
/// 返回空 `Vec` 表示"没配"或"探测失败" —— 两种情况对上层等价：
/// 服务端会退回用"它看到的源地址"做撮合。
async fn stun_mapped_addr(route: &P2PRoute) -> Vec<String> {
    let servers = route.stun_servers.trim();
    if servers.is_empty() {
        return Vec::new();
    }
    match nfrp_common::stun::probe(servers, &route.dns_server).await {
        Ok(addr) => {
            tracing::debug!(%addr, "STUN 探测到公网映射地址");
            vec![addr.to_string()]
        }
        Err(e) => {
            // 不致命：锥形 NAT 下没有它也能打洞
            tracing::debug!("STUN 探测失败（不影响继续尝试打洞）：{e:#}");
            Vec::new()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn any_addr_follows_remote_family() {
        let v4: SocketAddr = "1.2.3.4:7000".parse().unwrap();
        let v6: SocketAddr = "[2001:db8::1]:7000".parse().unwrap();
        assert!(any_addr(&v4).is_ipv4());
        assert!(any_addr(&v6).is_ipv6());
        assert_eq!(any_addr(&v4).port(), 0, "端口交给内核分配");
    }

    #[test]
    fn transport_names_are_lenient() {
        assert_eq!(parse_transport("kcp"), Transport::Kcp);
        assert_eq!(parse_transport("KCP"), Transport::Kcp);
        assert_eq!(parse_transport("quic"), Transport::Quic);
        // 拼错不该让 xtcp 挂掉，退回默认的 QUIC
        assert_eq!(parse_transport("kcpp"), Transport::Quic);
        assert_eq!(parse_transport(""), Transport::Quic);
    }

    #[test]
    fn server_and_client_config_both_build() {
        // 只要能构造出来就说明 rcgen + danger 配置这条链路是通的。
        // 生成自签证书有几十毫秒开销，所以服务端配置走 OnceLock —— 这里顺带
        // 确认第二次调用不会因为已被缓存而出错。
        let _ = server_config().expect("服务端配置");
        let _ = server_config().expect("服务端配置（缓存命中）");
        let _ = client_config().expect("客户端配置");
    }

    /// `TransportConfig` 没有 getter 读不回来，所以退一步断言**常量关系**：
    /// 心跳必须比空闲超时短，且都比常见的 NAT 老化时间（30s）短。
    #[test]
    fn keepalive_is_shorter_than_idle_timeout() {
        assert!(
            KEEP_ALIVE < IDLE_TIMEOUT,
            "心跳必须比空闲超时短，否则永远等不到心跳"
        );
        assert!(
            KEEP_ALIVE <= Duration::from_secs(30),
            "心跳间隔必须小于常见 NAT 的 UDP 老化时间，否则洞会关掉"
        );
        // 顺带确认 transport_config 能构造成功（溢出会 panic）
        let _ = transport_config();
    }

    /// 候选地址必须**包含**牵线下发的原始地址 ——
    /// 否则锥型 NAT（原本能直连的场景）反而连不上了。
    #[test]
    fn candidates_always_include_the_observed_address() {
        let rd = build_rendezvous(
            vec!["203.0.113.9:45001".parse().unwrap()],
            Transport::Quic,
            8,
        );
        assert!(rd
            .candidates
            .contains(&"203.0.113.9:45001".parse().unwrap()));
        assert!(rd.candidates.len() > 1, "开了预测就该多出候选端口");
    }

    /// 关掉预测（window = 0）时行为必须退回官方：只打那一个地址。
    #[test]
    fn zero_window_falls_back_to_single_address() {
        let rd = build_rendezvous(
            vec!["203.0.113.9:45001".parse().unwrap()],
            Transport::Quic,
            0,
        );
        assert_eq!(rd.candidates.len(), 1);
    }

    /// 允许列表必须覆盖观测地址与预测候选，并拒绝同 IP 的其它端口 ——
    /// 端口预测不能退化成"同 IP 任意端口都收"。
    #[test]
    fn expected_peers_cover_observed_and_predicted_ports_only() {
        let observed: SocketAddr = "203.0.113.9:45001".parse().unwrap();
        let rd = build_rendezvous(vec![observed], Transport::Quic, 8);
        let expected = expected_peer_addrs(&rd);
        for a in &rd.addrs {
            assert!(expected.contains(a), "观测地址必须在允许列表里");
        }
        for a in &rd.candidates {
            assert!(expected.contains(a), "预测候选必须在允许列表里");
            assert!(peer_addr_allowed(*a, &expected), "每个预测候选都应被接受");
        }
        assert!(peer_addr_allowed(observed, &expected));
        assert!(
            !peer_addr_allowed("203.0.113.9:1".parse().unwrap(), &expected),
            "同 IP 但不在候选窗口内的端口必须被拒绝"
        );
        assert!(
            !peer_addr_allowed("203.0.113.10:45001".parse().unwrap(), &expected),
            "不同 IP 即使端口相同也必须被拒绝"
        );
    }

    /// IP 比较与官方 `net.IP.Equal` 一样与表示无关：IPv4 与 IPv4-mapped
    /// IPv6 视为同一地址；端口必须精确相等（`sameUDPAddr` 的核心语义）。
    #[test]
    fn peer_addr_match_is_port_exact_and_accepts_mapped_v4() {
        let v4: SocketAddr = "203.0.113.9:45001".parse().unwrap();
        let mapped: SocketAddr = "[::ffff:203.0.113.9]:45001".parse().unwrap();
        let v6: SocketAddr = "[2001:db8::1]:45001".parse().unwrap();

        assert!(peer_addr_allowed(v4, &[v4]));
        assert!(
            peer_addr_allowed(mapped, &[v4]),
            "mapped remote 应命中 v4 期望"
        );
        assert!(
            peer_addr_allowed(v4, &[mapped]),
            "v4 remote 应命中 mapped 期望"
        );

        assert!(
            !peer_addr_allowed("203.0.113.9:45002".parse().unwrap(), &[v4]),
            "同 IP 不同端口必须拒绝"
        );
        assert!(
            !peer_addr_allowed("[::ffff:203.0.113.9]:45002".parse().unwrap(), &[v4]),
            "mapped 形式同样必须端口精确"
        );
        assert!(!peer_addr_allowed(
            "203.0.113.10:45001".parse().unwrap(),
            &[v4]
        ));

        assert!(peer_addr_allowed(v6, &[v6]));
        assert!(!peer_addr_allowed(
            "[2001:db8::1]:45002".parse().unwrap(),
            &[v6]
        ));
        assert!(!peer_addr_allowed(
            "[2001:db8::2]:45001".parse().unwrap(),
            &[v6]
        ));
        assert!(!peer_addr_allowed(v4, &[]), "空允许列表必须拒绝");
    }

    /// 端到端：同一台机器上两个 endpoint 互相打，验证握手序列本身是对的。
    ///
    /// 这不是真的 NAT 打洞（回环上没有 NAT），但能验证
    /// "口令 -> OK -> 数据" 这条序列以及地址校验逻辑。
    #[tokio::test]
    async fn handshake_over_real_quic() {
        let scfg = server_config().unwrap();

        let srv_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let srv_addr = srv_sock.local_addr().unwrap();
        let server = Endpoint::new(
            EndpointConfig::default(),
            Some(scfg),
            srv_sock,
            Arc::new(TokioRuntime),
        )
        .unwrap();

        let cli_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let client = Endpoint::new(
            EndpointConfig::default(),
            None,
            cli_sock,
            Arc::new(TokioRuntime),
        )
        .unwrap();
        // endpoint 是 Clone 的：多留一份句柄给 QuicStream，验证"留住 endpoint"
        // 这件事确实能把连接撑住
        let server2 = server.clone();

        let sid = "0123456789abcdef0123456789abcdef";
        let sk = "top-secret";

        // 服务端必须**活到客户端读完**为止：endpoint 一撤，连接立刻没，
        // 客户端那边只会看到一句没有信息量的 `closed by peer: 0`。
        // 用 oneshot 把生命周期显式钉住，而不是靠 sleep 赌时序。
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
        let srv_task = tokio::spawn(async move {
            let incoming = server.accept().await.expect("accept");
            let conn = incoming.accept().unwrap().await.expect("handshake");
            let (send, recv) = conn.accept_bi().await.expect("accept_bi");
            let mut s = P2PStream::Quic(QuicStream {
                send,
                recv,
                _endpoint: server2,
            });
            let r = greet_server(&mut s, sid, sk).await;
            let _ = done_rx.await;
            r
        });

        let conn = client
            .connect_with(client_config().unwrap(), srv_addr, SERVER_NAME)
            .unwrap()
            .await
            .expect("连接成功");
        let (send, recv) = conn.open_bi().await.expect("open_bi");
        let mut s = P2PStream::Quic(QuicStream {
            send,
            recv,
            _endpoint: client,
        });
        greet_client(&mut s, sid, sk).await.expect("握手成功");

        s.write_all(b"ping").await.unwrap();
        drop(done_tx);
        srv_task.await.unwrap().expect("服务端握手");
    }

    /// 迷你牵线服务：把两个 peer 的地址互换（逻辑与服务端 `P2PHub` 一致）。
    ///
    /// 与服务端的差别只有"没有超时回收"；行为上必须一一对应：
    /// **按角色分别攒地址**，凑齐两个角色后先等采样窗口，攒齐 main + 采样
    /// socket 的 HELLO，再把对端的完整地址列表下发到本角色的**全部**观测地址。
    ///
    /// 旧实现凑齐即回包并 `return`：若先到的是采样 socket，对端只拿到采样
    /// 端口（打不通），回包也只发往只发不读的采样 socket，于是
    /// `full_p2p_over_rendezvous` 在 Linux 上随机超时（云端 Linux 的 p2p 全组
    /// 偶发失败即来源于此）。真实服务端在 `PAIR_SETTLE` 采样窗口后向双方全部
    /// 观测地址回包，并保留会话应答重试。
    async fn mini_rendezvous(sock: UdpSocket) {
        let mut buf = [0u8; 512];
        // role -> (观测到的地址列表, 该角色声明的传输)
        let mut seen: HashMap<Role, (Vec<SocketAddr>, Transport)> = HashMap::new();
        let mut paired_at: Option<tokio::time::Instant> = None;
        let mut last_sid = String::new();
        loop {
            // 与真实 P2PHub 一样：首次凑齐两个角色后先等一个采样窗口，把 main +
            // 采样 socket 的 HELLO 都攒齐，再向双方的全部观测地址下发完整列表。
            let settle_at = paired_at;
            let settle = async move {
                match settle_at {
                    Some(at) => tokio::time::sleep_until(at + Duration::from_millis(300)).await,
                    None => std::future::pending::<()>().await,
                }
            };
            tokio::pin!(settle);
            tokio::select! {
                got = sock.recv_from(&mut buf) => {
                    let Ok((n, peer)) = got else {
                        break;
                    };
                    let Some(Packet::Hello {
                        role,
                        sid,
                        transport,
                    }) = p2p::decode(&buf[..n])
                    else {
                        continue;
                    };
                    last_sid = sid;
                    let (addrs, t) = seen.entry(role).or_insert((Vec::new(), transport));
                    if !addrs.contains(&peer) {
                        addrs.push(peer);
                    }
                    *t = transport;
                    if paired_at.is_none() && seen.contains_key(&role.peer()) {
                        paired_at = Some(tokio::time::Instant::now());
                    }
                }
                _ = &mut settle, if paired_at.is_some() => {
                    // 传输由 visitor 说了算（与服务端 P2PHub::register 一致）
                    let chosen = seen
                        .get(&Role::Visitor)
                        .map(|(_, t)| *t)
                        .unwrap_or(Transport::Quic);
                    for role in [Role::Visitor, Role::Provider] {
                        let mine = seen.get(&role).map(|(v, _)| v.clone()).unwrap_or_default();
                        let other = seen
                            .get(&role.peer())
                            .map(|(v, _)| v.clone())
                            .unwrap_or_default();
                        // 告诉该角色对端的完整地址列表，并送达它的全部观测地址
                        // （main 排在第一个，采样 socket 只发不读，多发无害）。
                        if let Some(pkt) = p2p::encode_peers(role.peer(), &last_sid, chosen, &other) {
                            for a in &mine {
                                let _ = sock.send_to(&pkt, a).await;
                            }
                        }
                    }
                    paired_at = None;
                }
            }
        }
    }

    /// 完整链路（QUIC）：牵线 -> 打洞 -> 握手 -> 口令 -> 双向数据。
    #[tokio::test]
    async fn full_p2p_over_rendezvous() {
        let rd = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let rd_addr = rd.local_addr().unwrap();
        tokio::spawn(mini_rendezvous(rd));

        let sid = "aaaabbbbccccddddeeeeffff00001111";
        let sk = "p2p-secret";

        let provider = tokio::spawn({
            let server = rd_addr;
            async move { accept_as_provider(&server, sid, sk, 4).await }
        });
        let mut visitor = connect_as_visitor(&rd_addr, sid, sk, Transport::Quic, 4)
            .await
            .expect("visitor 侧 P2P 建立失败");

        let mut provider_stream = provider.await.unwrap().expect("provider 侧 P2P 建立失败");

        visitor.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        provider_stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");

        provider_stream.write_all(b"pong").await.unwrap();
        visitor.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"pong", "P2P 链路必须双向可通");
    }

    /// 同 IP、不同 UDP 端口的 QUIC 连接必须被拒绝；真正来自候选地址的
    /// visitor 随后仍能被接受（被拒连接不消耗本次 accept）。
    #[tokio::test]
    async fn quic_accept_rejects_same_ip_different_port() {
        let server = Endpoint::new(
            EndpointConfig::default(),
            Some(server_config().unwrap()),
            std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
            Arc::new(TokioRuntime),
        )
        .unwrap();
        let server_addr = server.local_addr().unwrap();

        let good_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let good_addr = good_sock.local_addr().unwrap();
        let good = Endpoint::new(
            EndpointConfig::default(),
            None,
            good_sock,
            Arc::new(TokioRuntime),
        )
        .unwrap();

        let bad_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let bad_addr = bad_sock.local_addr().unwrap();
        let bad = Endpoint::new(
            EndpointConfig::default(),
            None,
            bad_sock,
            Arc::new(TokioRuntime),
        )
        .unwrap();
        assert_eq!(good_addr.ip(), bad_addr.ip(), "测试需要同 IP");
        assert_ne!(good_addr.port(), bad_addr.port(), "测试需要不同端口");

        let accepted = tokio::spawn({
            let server = server.clone();
            async move {
                quic_accept(
                    &server,
                    &[good_addr],
                    Instant::now() + Duration::from_secs(10),
                )
                .await
            }
        });

        // 1) 同 IP、不同端口先发起一次握手：必须被拒绝（CONNECTION_REFUSED，
        //    或握手完成但连接被立刻关闭；两种都算拒绝）。
        let bad_result = tokio::time::timeout(
            Duration::from_secs(5),
            bad.connect_with(client_config().unwrap(), server_addr, SERVER_NAME)
                .unwrap(),
        )
        .await
        .expect("错误端口的连接不应卡住");
        if let Ok(conn) = bad_result {
            tokio::time::timeout(Duration::from_secs(5), conn.closed())
                .await
                .expect("同 IP 不同端口的 QUIC 连接必须被关闭");
        }

        // 2) 来自候选地址的 visitor 必须仍被接受。
        let good_conn = tokio::time::timeout(
            Duration::from_secs(5),
            good.connect_with(client_config().unwrap(), server_addr, SERVER_NAME)
                .unwrap(),
        )
        .await
        .expect("合法 visitor 握手不应卡住")
        .expect("合法 visitor 应能完成 QUIC 握手");
        let provider_conn = tokio::time::timeout(Duration::from_secs(5), accepted)
            .await
            .expect("quic_accept 不应卡住")
            .expect("quic_accept 任务不应 panic")
            .expect("quic_accept 应接受候选地址");
        assert_eq!(
            provider_conn.remote_address(),
            good_addr,
            "被接受的连接必须来自候选地址，而不是同 IP 的其它端口"
        );
        drop(good_conn);
    }

    /// 只有同 IP、不同端口的一次连接时，`quic_accept` 不能把该连接交出去：
    /// 拒绝后继续等合法候选，直到 deadline 超时失败。
    #[tokio::test]
    async fn quic_accept_does_not_return_unexpected_port_connection() {
        let server = Endpoint::new(
            EndpointConfig::default(),
            Some(server_config().unwrap()),
            std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
            Arc::new(TokioRuntime),
        )
        .unwrap();
        let server_addr = server.local_addr().unwrap();

        let expected_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let expected_addr = expected_sock.local_addr().unwrap();
        // 这个 endpoint 不发起连接：只有非候选端口的连接会到达。
        let _expected = Endpoint::new(
            EndpointConfig::default(),
            None,
            expected_sock,
            Arc::new(TokioRuntime),
        )
        .unwrap();

        let bad_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let bad_addr = bad_sock.local_addr().unwrap();
        let bad = Endpoint::new(
            EndpointConfig::default(),
            None,
            bad_sock,
            Arc::new(TokioRuntime),
        )
        .unwrap();
        assert_eq!(expected_addr.ip(), bad_addr.ip(), "测试需要同 IP");
        assert_ne!(expected_addr.port(), bad_addr.port(), "测试需要不同端口");

        let bad_task = tokio::spawn(async move {
            bad.connect_with(client_config().unwrap(), server_addr, SERVER_NAME)
                .unwrap()
                .await
        });
        let accepted = tokio::time::timeout(
            Duration::from_secs(5),
            quic_accept(
                &server,
                &[expected_addr],
                Instant::now() + Duration::from_millis(500),
            ),
        )
        .await
        .expect("quic_accept 不应卡过自己的 deadline");
        assert!(
            accepted.is_err(),
            "只有同 IP 不同端口的连接时，quic_accept 必须超时失败而不是返回它"
        );

        let bad_result = tokio::time::timeout(Duration::from_secs(5), bad_task)
            .await
            .expect("错误端口的连接应很快被拒绝/关闭")
            .expect("bad 任务不应 panic");
        if let Ok(conn) = bad_result {
            tokio::time::timeout(Duration::from_secs(5), conn.closed())
                .await
                .expect("同 IP 不同端口的 QUIC 连接必须被关闭");
        }
    }

    /// 同一条链路换成 KCP：验证"弱网备选通道"这条路径也是通的。
    #[cfg(feature = "kcp")]
    #[tokio::test]
    async fn full_p2p_over_rendezvous_with_kcp() {
        let rd = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let rd_addr = rd.local_addr().unwrap();
        tokio::spawn(mini_rendezvous(rd));

        let sid = "11112222333344445555666677778888";
        let sk = "kcp-secret";

        let provider = tokio::spawn({
            let server = rd_addr;
            async move { accept_as_provider(&server, sid, sk, 4).await }
        });
        let mut visitor = connect_as_visitor(&rd_addr, sid, sk, Transport::Kcp, 4)
            .await
            .expect("visitor 侧 KCP P2P 建立失败");

        let mut provider_stream = provider
            .await
            .unwrap()
            .expect("provider 侧 KCP P2P 建立失败");
        assert!(
            matches!(provider_stream, P2PStream::Kcp(_)),
            "provider 也必须走 KCP"
        );

        visitor.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        provider_stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");

        provider_stream.write_all(b"pong").await.unwrap();
        visitor.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"pong", "KCP P2P 链路必须双向可通");
    }

    /// 同 IP、不同 UDP 端口的 KCP 数据报必须被忽略；只有候选地址的首包
    /// 能建立会话，且该会话能正常双向收发。
    #[cfg(feature = "kcp")]
    #[tokio::test]
    async fn kcp_accept_rejects_same_ip_different_port() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let good = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let good_addr = good.local_addr().unwrap();
        let bad = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let bad_addr = bad.local_addr().unwrap();
        assert_eq!(good_addr.ip(), bad_addr.ip(), "测试需要同 IP");
        assert_ne!(good_addr.port(), bad_addr.port(), "测试需要不同端口");

        let conv = 0x1234_5678;
        let accept = tokio::spawn(async move {
            kcp_accept(
                server,
                &[good_addr],
                &[good_addr],
                "",
                Duration::from_secs(10),
                conv,
            )
            .await
        });

        // 先从一个同 IP 的其它端口发一个数据报；它必须被忽略。
        bad.send_to(b"spoofed-first-datagram", server_addr)
            .await
            .unwrap();
        // 再由候选地址发首包，kcp_accept 应锁定到这个地址。
        good.send_to(b"first-from-expected", server_addr)
            .await
            .unwrap();

        let mut provider = tokio::time::timeout(Duration::from_secs(5), accept)
            .await
            .expect("kcp_accept 不应卡住")
            .expect("kcp_accept 任务不应 panic")
            .expect("kcp_accept 应接受候选地址");

        // 用候选 socket 发起同 conv 的 KCP 会话：只有 provider 锁定到
        // good_addr，KCP 的 ACK / 数据才会回到 good，双向收发才能成功。
        let mut visitor = KcpStream::spawn_candidates(Arc::new(good), &[server_addr], conv, None);
        visitor.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(5), provider.read_exact(&mut buf))
            .await
            .expect("provider 应收到候选地址发来的 KCP 数据")
            .unwrap();
        assert_eq!(&buf, b"ping");
        provider.write_all(b"pong").await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), visitor.read_exact(&mut buf))
            .await
            .expect("visitor 应收到 KCP 回应")
            .unwrap();
        assert_eq!(&buf, b"pong");
    }

    /// 只有同 IP、不同端口的数据报时，`kcp_accept` 不能建链：忽略后等到
    /// deadline 超时失败。
    #[cfg(feature = "kcp")]
    #[tokio::test]
    async fn kcp_accept_ignores_unexpected_port_datagram() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let expected = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let expected_addr = expected.local_addr().unwrap();
        let bad = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let bad_addr = bad.local_addr().unwrap();
        assert_eq!(expected_addr.ip(), bad_addr.ip(), "测试需要同 IP");
        assert_ne!(expected_addr.port(), bad_addr.port(), "测试需要不同端口");

        bad.send_to(b"spoofed-first-datagram", server_addr)
            .await
            .unwrap();
        let r = tokio::time::timeout(
            Duration::from_secs(5),
            kcp_accept(
                server,
                &[expected_addr],
                &[expected_addr],
                "",
                Duration::from_millis(500),
                1,
            ),
        )
        .await
        .expect("kcp_accept 不应卡过自己的 deadline");
        assert!(
            r.is_err(),
            "只有非候选端口的数据报时，kcp_accept 必须超时失败"
        );
    }

    /// 口令不对时必须失败，而不是"能连上就算过"。
    #[tokio::test]
    async fn wrong_token_is_rejected() {
        let scfg = server_config().unwrap();

        let srv_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let srv_addr = srv_sock.local_addr().unwrap();
        let server = Endpoint::new(
            EndpointConfig::default(),
            Some(scfg),
            srv_sock,
            Arc::new(TokioRuntime),
        )
        .unwrap();

        let cli_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let client = Endpoint::new(
            EndpointConfig::default(),
            None,
            cli_sock,
            Arc::new(TokioRuntime),
        )
        .unwrap();

        let sid = "0123456789abcdef0123456789abcdef";
        let server2 = server.clone();
        let srv_task = tokio::spawn(async move {
            let incoming = server.accept().await.expect("accept");
            let conn = incoming.accept().unwrap().await.expect("handshake");
            let (send, recv) = conn.accept_bi().await.expect("accept_bi");
            let mut s = P2PStream::Quic(QuicStream {
                send,
                recv,
                _endpoint: server2,
            });
            greet_server(&mut s, sid, "right-key").await
        });

        let conn = client
            .connect_with(client_config().unwrap(), srv_addr, SERVER_NAME)
            .unwrap()
            .await
            .expect("连接成功");
        let (send, recv) = conn.open_bi().await.expect("open_bi");
        let mut s = P2PStream::Quic(QuicStream {
            send,
            recv,
            _endpoint: client,
        });
        // 用错密钥握手：客户端读回来的不是派生应答，必须报错
        let r = greet_client(&mut s, sid, "wrong-key").await;
        assert!(r.is_err(), "口令不对却成功了：等于 NAT 外谁都能进来");
        // 服务端侧也必须失败
        let srv = srv_task.await.unwrap();
        assert!(srv.is_err());
    }

    /// 假 provider **不知道 secret_key**，
    /// 它能读到 visitor 递出的口令（口令是 visitor 先发的），然后模仿旧协议
    /// 回固定 `RTNL-OK`，或回一个内容错误 / 密钥猜错的应答。
    ///
    /// 修复前第一种应答会被直接接受 —— 这就是 B-1 的劫持链（攻击者靠
    /// 未鉴权的牵线 HELLO 拿到 sid，再靠固定应答骗过 visitor）；
    /// 修复后三种都必须被拒，调用方按既有逻辑回退 stcp 中继。
    #[tokio::test]
    async fn fake_provider_without_secret_is_rejected() {
        let sid = "deadbeefdeadbeefdeadbeefdeadbeef";
        let sk = "real-secret";

        let fake_replies: Vec<Vec<u8>> = vec![
            // 旧协议的固定应答（B-1 原始劫持用的就是这个）
            b"RTNL-OK".to_vec(),
            // 长度对但内容全错
            vec![b'A'; 64],
            // 猜错了 secret_key 的应答
            nfrp_common::p2p::handshake_ack("wrong-key", sid).into_bytes(),
        ];

        for reply in fake_replies {
            let reply_desc = String::from_utf8_lossy(&reply).to_string();
            let scfg = server_config().unwrap();

            let srv_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let srv_addr = srv_sock.local_addr().unwrap();
            let server = Endpoint::new(
                EndpointConfig::default(),
                Some(scfg),
                srv_sock,
                Arc::new(TokioRuntime),
            )
            .unwrap();

            let cli_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let client = Endpoint::new(
                EndpointConfig::default(),
                None,
                cli_sock,
                Arc::new(TokioRuntime),
            )
            .unwrap();

            // 连接要活到 visitor 判定完成为止，否则"失败"可能只是 EOF 的假象
            let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
            let server2 = server.clone();
            let fake = tokio::spawn(async move {
                let incoming = server.accept().await.expect("accept");
                let conn = incoming.accept().unwrap().await.expect("handshake");
                let (mut send, mut recv) = conn.accept_bi().await.expect("accept_bi");
                // 攻击者确实拿得到 visitor 的口令（这正是要防的）
                let mut tok = [0u8; 64];
                recv.read_exact(&mut tok)
                    .await
                    .expect("假 provider 收到口令");
                send.write_all(&reply).await.expect("假 provider 回应答");
                let _ = send.finish();
                let _ = done_rx.await;
                drop(server2);
            });

            let conn = client
                .connect_with(client_config().unwrap(), srv_addr, SERVER_NAME)
                .unwrap()
                .await
                .expect("连接成功");
            let (send, recv) = conn.open_bi().await.expect("open_bi");
            let mut s = P2PStream::Quic(QuicStream {
                send,
                recv,
                _endpoint: client,
            });
            let r = greet_client(&mut s, sid, sk).await;
            assert!(
                r.is_err(),
                "假 provider 用 {reply_desc:?} 应答却被接受了：B-1 劫持链没堵住"
            );
            let _ = done_tx.send(());
            fake.await.unwrap();
        }
    }

    /// Round 6：牵线 HELLO 必须按 200ms 重发，不能发一次就死等。
    ///
    /// 场景：第 1 个 HELLO 丢在路上（服务端没收到），第 2 个 HELLO 到了但
    /// 服务端的 PEERS 回包丢了，第 3 个 HELLO 才换回 PEER。旧实现（ticker
    /// 建了却从未 select）会一直阻塞在 recv 上直到 `PUNCH_TIMEOUT`（测试
    /// 环境 20 秒）然后回退中继 —— 这里用 5 秒外层超时把回归钉死。
    #[tokio::test]
    async fn rendezvous_retries_hello_until_peers_arrives() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let sid = "0123456789abcdef0123456789abcdef";
        let peer_addr: SocketAddr = "203.0.113.7:41000".parse().unwrap();
        let hellos = Arc::new(AtomicUsize::new(0));

        let hellos_srv = hellos.clone();
        let srv = tokio::spawn(async move {
            let mut buf = [0u8; 512];
            loop {
                let Ok(Ok((n, from))) =
                    tokio::time::timeout(Duration::from_secs(5), server.recv_from(&mut buf)).await
                else {
                    break;
                };
                let Some(Packet::Hello {
                    role, sid: got_sid, ..
                }) = p2p::decode(&buf[..n])
                else {
                    continue;
                };
                if role != Role::Visitor || got_sid != sid {
                    continue;
                }
                let count = hellos_srv.fetch_add(1, Ordering::SeqCst) + 1;
                // 1) 模拟 HELLO 丢；2) 模拟服务端的 PEERS 回包丢；3) 才正常回包。
                if count < 3 {
                    continue;
                }
                let reply =
                    p2p::encode_peer(Role::Provider, sid, Transport::Quic, &peer_addr).unwrap();
                server.send_to(&reply, from).await.unwrap();
                break;
            }
        });

        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let started = std::time::Instant::now();
        let rd = tokio::time::timeout(
            Duration::from_secs(5),
            rendezvous(&sock, &server_addr, Role::Visitor, sid, Transport::Quic, 0),
        )
        .await
        .expect("HELLO 重试后应在 5 秒内完成牵线（旧实现会等满 PUNCH_TIMEOUT）")
        .expect("牵线应成功");
        assert_eq!(rd.addrs, vec![peer_addr]);
        assert_eq!(
            hellos.load(Ordering::SeqCst),
            3,
            "必须重发 HELLO 直到收到 PEER"
        );
        assert!(
            started.elapsed() < Duration::from_secs(4),
            "重试间隔应是 200ms，而不是等满超时：{:?}",
            started.elapsed()
        );
        srv.await.unwrap();
    }

    /// Round 6：P2P 数据面的加解密密钥是 **secretKey** 派生的（官方 xtcp
    /// provider 传 `[]byte(Secretkey)`，visitor `wrapVisitorConn` 用
    /// `[]byte(cfg.SecretKey)`），不是控制通道的 auth token；压缩同样生效。
    ///
    /// 这里一侧模拟官方 visitor（直接用 `derive_key(secret)` 包 ProxyStream），
    /// 另一侧走 `wrap_p2p_data_stream(..., secret)`；如果实现误用 token 派生，
    /// 解出来就不是原文。
    #[tokio::test]
    async fn p2p_data_stream_uses_secret_key_and_compression() {
        use tokio::io::AsyncReadExt as _;

        let secret = "p2p-secret-key";
        let control_token = "control-auth-token";
        assert_ne!(
            nfrp_common::frp::v1::derive_key(secret.as_bytes()),
            nfrp_common::frp::v1::derive_key(control_token.as_bytes()),
            "前提：secretKey 与 auth token 派生出的密钥必须不同，测试才有判别力"
        );

        for compress in [false, true] {
            let (a, b) = tokio::io::duplex(64 * 1024);
            // provider 侧：被测的 wrap_p2p_data_stream（密钥来自 secretKey）。
            let mut provider = wrap_p2p_data_stream(Box::pin(b), true, compress, secret);
            // visitor 侧：仿官方 `wrapVisitorConn`，同样用 secretKey。
            let mut visitor = Box::pin(nfrp_common::frp::proxy_stream::ProxyStream::new(
                Box::pin(a),
                Some(nfrp_common::frp::v1::derive_key(secret.as_bytes())),
                compress,
            ));

            visitor.write_all(b"ping-from-visitor").await.unwrap();
            visitor.flush().await.unwrap();
            let mut got = [0u8; 17];
            tokio::time::timeout(Duration::from_secs(2), provider.read_exact(&mut got))
                .await
                .expect("provider 解密/解压超时（密钥或压缩口径不一致）")
                .expect("provider 解密/解压失败");
            assert_eq!(&got, b"ping-from-visitor", "compress={compress}");

            provider.write_all(b"pong-from-provider").await.unwrap();
            provider.flush().await.unwrap();
            let mut back = [0u8; 18];
            tokio::time::timeout(Duration::from_secs(2), visitor.read_exact(&mut back))
                .await
                .expect("visitor 解密/解压超时（密钥或压缩口径不一致）")
                .expect("visitor 解密/解压失败");
            assert_eq!(&back, b"pong-from-provider", "compress={compress}");
        }
    }

    /// 开关全关时 `wrap_p2p_data_stream` 必须原样返回，不引入加解密 / 压缩。
    #[tokio::test]
    async fn p2p_data_stream_without_encryption_is_plaintext() {
        let (mut a, b) = tokio::io::duplex(1024);
        let mut plain = wrap_p2p_data_stream(Box::pin(b), false, false, "unused-secret");
        a.write_all(b"raw-bytes").await.unwrap();
        a.flush().await.unwrap();
        let mut got = [0u8; 9];
        tokio::time::timeout(Duration::from_secs(2), plain.read_exact(&mut got))
            .await
            .expect("明文直通不应阻塞")
            .expect("明文直通读取失败");
        assert_eq!(&got, b"raw-bytes");
    }

    // -----------------------------------------------------------------------
    // 私有 RTNL P2P provider 的共享后处理（Round 7）
    // -----------------------------------------------------------------------

    /// 私有路径（无 STUN、默认 nfrp）的 `serve_as_provider` 必须走插件，
    /// 而不是忽略 `plugin = "static_file"` 去连空的 `local_addr`。
    #[tokio::test]
    #[allow(clippy::field_reassign_with_default)]
    async fn private_p2p_provider_dispatches_configured_plugin() {
        let rd = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let rd_addr = rd.local_addr().unwrap();
        tokio::spawn(mini_rendezvous(rd));

        let dir = std::env::temp_dir().join(format!(
            "nfrp-p2p-plugin-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("hello.txt"), b"private-p2p-plugin-ok").unwrap();

        let mut cfg = ClientConfig::default();
        cfg.server_addr = "127.0.0.1".into();
        cfg.p2p_port = Some(rd_addr.port());
        cfg.user = "alice".into();
        let cfg = Arc::new(cfg);
        let proxy = ProxyConfig {
            name: "p2p".into(),
            proxy_type: "xtcp".into(),
            secret_key: "p2p-sk".into(),
            plugin: "static_file".into(),
            plugin_local_path: dir.to_string_lossy().into_owned(),
            // 插件代理本来就不要求 local_addr；旧私有路径会先解析它并失败。
            local_addr: String::new(),
            ..Default::default()
        };
        let health = crate::health::Monitor::start(&cfg);
        let sid = "aaaabbbbccccddddeeeeffff00001111";
        let provider = tokio::spawn({
            let cfg = cfg.clone();
            let proxy = proxy.clone();
            async move {
                serve_as_provider(
                    cfg,
                    proxy,
                    NatHoleClient {
                        proxy_name: "alice.p2p".into(),
                        sid: sid.into(),
                        ..Default::default()
                    },
                    health,
                    None,
                )
                .await
            }
        });

        let mut visitor = connect_as_visitor(&rd_addr, sid, "p2p-sk", Transport::Quic, 0)
            .await
            .expect("visitor P2P 建立");
        visitor
            .write_all(b"GET /hello.txt HTTP/1.1\r\nHost: p2p\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        let read_res =
            tokio::time::timeout(Duration::from_secs(5), visitor.read_to_end(&mut resp)).await;
        let result = tokio::time::timeout(Duration::from_secs(5), provider)
            .await
            .expect("provider 任务超时")
            .expect("provider panic");
        let read_res = match read_res {
            Ok(r) => r,
            Err(_) => panic!("读取插件响应超时；provider result={result:?}"),
        };
        if let Err(e) = &read_res {
            panic!("读取插件响应失败：{e}；provider result={result:?}");
        }
        let text = String::from_utf8_lossy(&resp);
        assert!(
            text.contains("private-p2p-plugin-ok"),
            "私有 P2P 路径必须交给 Plugin::from_proxy 的插件处理，实际响应：{text}；provider result={result:?}"
        );
        assert!(result.is_ok(), "serve_as_provider 应成功：{result:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 私有路径与官方路径共用 `handle_p2p_stream`：PROXY 头和数据面都必须正确。
    #[tokio::test]
    async fn p2p_stream_writes_proxy_protocol_header() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend = listener.local_addr().unwrap();
        let (header_tx, header_rx) = tokio::sync::oneshot::channel::<String>();
        let backend_task = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut tmp = [0u8; 512];
            let pos = loop {
                let n = s.read(&mut tmp).await.unwrap();
                assert!(n > 0, "后端在收到 PROXY 头前就 EOF");
                buf.extend_from_slice(&tmp[..n]);
                if let Some(p) = buf.windows(2).position(|w| w == b"\r\n") {
                    break p + 2;
                }
            };
            let header = String::from_utf8(buf[..pos].to_vec()).unwrap();
            let mut payload = buf[pos..].to_vec();
            while payload.len() < 4 {
                let n = s.read(&mut tmp).await.unwrap();
                assert!(n > 0, "后端在收到业务数据前就 EOF");
                payload.extend_from_slice(&tmp[..n]);
            }
            assert_eq!(&payload[..4], b"ping");
            header_tx.send(header).unwrap();
            s.write_all(b"pong").await.unwrap();
        });

        let cfg = ClientConfig::default();
        let proxy = ProxyConfig {
            name: "p2p-proxy".into(),
            proxy_type: "xtcp".into(),
            secret_key: "sk".into(),
            local_addr: backend.to_string(),
            proxy_protocol_version: "v1".into(),
            ..Default::default()
        };
        let health = crate::health::Monitor::start(&cfg);
        let meta = P2PStreamMeta {
            wire_proxy_name: "alice.p2p-proxy".into(),
            src: Some("203.0.113.7:1234".parse().unwrap()),
            dst: Some("127.0.0.1:9999".parse().unwrap()),
        };
        let (mut client, server) = tokio::io::duplex(1024);
        let limiter: Option<Arc<SharedLimiter>> = None;
        let task = tokio::spawn(async move {
            handle_p2p_stream(
                Box::pin(server),
                &cfg,
                &proxy,
                "p2p-proxy",
                &health,
                &limiter,
                &meta,
            )
            .await
        });

        client.write_all(b"ping").await.unwrap();
        let mut got = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(3), client.read_exact(&mut got))
            .await
            .expect("等 pong 超时")
            .expect("读 pong 失败");
        assert_eq!(&got, b"pong");
        let header = header_rx.await.expect("后端应发出 PROXY 头");
        assert_eq!(
            header.trim_end(),
            "PROXY TCP4 203.0.113.7 127.0.0.1 1234 9999"
        );
        drop(client);
        let _ = tokio::time::timeout(Duration::from_secs(3), task)
            .await
            .expect("handle_p2p_stream 收尾超时")
            .expect("handle_p2p_stream panic");
        backend_task.await.unwrap();
    }

    /// 健康检查不通过时，P2P 流必须在连接内网服务 / 插件之前被拒。
    #[tokio::test]
    async fn p2p_stream_health_gate_blocks_unhealthy_proxy() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_port = listener.local_addr().unwrap().port();
        drop(listener);

        let mut cfg = ClientConfig::default();
        let proxy = ProxyConfig {
            name: "p2p-unhealthy".into(),
            proxy_type: "xtcp".into(),
            local_addr: format!("127.0.0.1:{dead_port}"),
            health_check_type: "tcp".into(),
            health_check_interval_s: 1,
            health_check_timeout_s: 1,
            health_check_max_failed: 1,
            ..Default::default()
        };
        cfg.proxies.push(proxy.clone());
        let health = crate::health::Monitor::start(&cfg);
        // 首次探测在 1 秒后执行；等它失败并翻转状态。
        for _ in 0..50 {
            if !health.is_healthy("p2p-unhealthy") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(
            !health.is_healthy("p2p-unhealthy"),
            "前提：TCP 探针应对关闭的端口判不健康"
        );

        let (_client, server) = tokio::io::duplex(64);
        let meta = P2PStreamMeta {
            wire_proxy_name: "alice.p2p-unhealthy".into(),
            src: None,
            dst: None,
        };
        let limiter: Option<Arc<SharedLimiter>> = None;
        let err = handle_p2p_stream(
            Box::pin(server),
            &cfg,
            &proxy,
            "p2p-unhealthy",
            &health,
            &limiter,
            &meta,
        )
        .await
        .expect_err("不健康的代理必须被健康门挡下");
        assert!(
            format!("{err:#}").contains("健康检查未通过"),
            "错误应说明健康检查失败：{err:#}"
        );
    }

    /// Round 8：P2P 路径（`p2p_source_meta` + `handle_p2p_stream` 的编码）在
    /// IPv6 客户端 + 空 `dst_addr`（回落 127.0.0.1）时也不能因地址族混用失败。
    /// v1 必须是 `TCP6 ... ::ffff:127.0.0.1`，v2 必须是 `AF_INET6`。
    #[tokio::test]
    async fn p2p_proxy_header_supports_ipv6_with_empty_dst() {
        let (src, dst) = p2p_source_meta("2001:db8::1", 1234, "", 0, "").await;
        let src = src.expect("IPv6 来源地址应能解析");
        let dst = dst.expect("空 dst 应回落 127.0.0.1");
        assert_eq!(src, "[2001:db8::1]:1234".parse::<SocketAddr>().unwrap());
        assert_eq!(dst, "127.0.0.1:0".parse::<SocketAddr>().unwrap());

        let v1 = proxy_protocol::encode(&src, &dst, "v1").expect("v1 混用地址族应可编码");
        assert_eq!(
            String::from_utf8(v1).unwrap(),
            "PROXY TCP6 2001:db8::1 ::ffff:127.0.0.1 1234 0\r\n"
        );
        let v2 = proxy_protocol::encode(&src, &dst, "v2").expect("v2 混用地址族应可编码");
        assert_eq!(v2[13], 0x21, "STREAM + AF_INET6");
        let (header, n) = proxy_protocol::decode_v2(&v2).unwrap();
        assert_eq!(n, v2.len());
        assert_eq!(header.src(), Some(src));
        assert_eq!(
            header.dst(),
            Some("[::ffff:127.0.0.1]:0".parse::<SocketAddr>().unwrap()),
            "v2 解码后 IPv4 一侧是 IPv4-mapped IPv6"
        );
    }

    /// 最小 UDP DNS 应答器：A 查询返回 `a_records`，AAAA 返回空。
    async fn spawn_mock_dns_a(a_records: &'static [&'static str]) -> SocketAddr {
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

    /// 回归（Round 10）：`p2p_port` 对应的服务端主机名原先走系统 DNS；
    /// 只在自定义 DNS 里可解析的域名必须能经 `dnsServer` 解析出来。
    #[tokio::test]
    async fn p2p_setup_resolves_p2p_port_with_dns_server() {
        let dns = spawn_mock_dns_a(&["127.0.0.1"]).await;
        let cfg = ClientConfig {
            server_addr: "p2p-dns-only.invalid".into(),
            p2p_port: Some(33446),
            dns_server: dns.to_string(),
            ..Default::default()
        };
        let (route, _punch_rx) = setup(&cfg)
            .await
            .expect("p2p setup 应能通过 dnsServer 解析 p2p_port");
        assert_eq!(
            route.server_udp,
            "127.0.0.1:33446".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            route.dns_server,
            dns.to_string(),
            "P2PRoute 必须携带 dnsServer，供后续 STUN / 候选地址 / local_addr 使用"
        );
    }

    /// 回归（Round 10）：P2P 数据面的 `local_addr` 主机名原先走系统 DNS；
    /// 经 `dnsServer` 解析后必须能连上只在自定义 DNS 里的后端。
    #[tokio::test]
    async fn p2p_local_addr_host_uses_dns_server() {
        let dns = spawn_mock_dns_a(&["127.0.0.1"]).await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend = listener.local_addr().unwrap();
        let backend_task = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4];
            s.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"ping");
            s.write_all(b"pong").await.unwrap();
        });

        let cfg = ClientConfig {
            dns_server: dns.to_string(),
            ..Default::default()
        };
        let proxy = ProxyConfig {
            name: "p2p-dns-local".into(),
            proxy_type: "xtcp".into(),
            secret_key: "sk".into(),
            local_addr: format!("p2p-local-dns-only.invalid:{}", backend.port()),
            ..Default::default()
        };
        let health = crate::health::Monitor::start(&cfg);
        let meta = P2PStreamMeta {
            wire_proxy_name: "alice.p2p-dns-local".into(),
            src: None,
            dst: None,
        };
        let limiter: Option<Arc<SharedLimiter>> = None;
        let (mut client, server) = tokio::io::duplex(1024);
        let task = tokio::spawn(async move {
            handle_p2p_stream(
                Box::pin(server),
                &cfg,
                &proxy,
                "p2p-dns-local",
                &health,
                &limiter,
                &meta,
            )
            .await
        });

        client.write_all(b"ping").await.unwrap();
        let mut got = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(3), client.read_exact(&mut got))
            .await
            .expect("等 pong 超时")
            .expect("读 pong 失败");
        assert_eq!(&got, b"pong");
        drop(client);
        let _ = tokio::time::timeout(Duration::from_secs(3), task)
            .await
            .expect("handle_p2p_stream 收尾超时")
            .expect("handle_p2p_stream panic");
        backend_task.await.unwrap();
    }

    /// 回归（Round 21 extra）：`official_prepare` 原先固定绑 `0.0.0.0:0`，
    /// STUN 服务器是 IPv6 字面量（或域名只有 AAAA）时，`probe_with_all` 会把
    /// IPv6 地址交给 IPv4 socket，`send_to` 报 10047/EAFNOSUPPORT，官方
    /// NatHole 在牵线前就失败。现在 IPv4 路径失败后应回退 IPv6 socket。
    #[tokio::test]
    async fn official_prepare_falls_back_to_ipv6_stun_literal() {
        let Ok(stun) = UdpSocket::bind("[::1]:0").await else {
            return; // 环境未启用 IPv6 loopback
        };
        let port = stun.local_addr().unwrap().port();
        let mapped = SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(203, 0, 113, 7)),
            54321,
        );
        let task = tokio::spawn(async move {
            let mut buf = [0u8; 1500];
            let (n, peer) = stun.recv_from(&mut buf).await.unwrap();
            assert!(n >= 20, "应收到 Binding Request");
            let txn = &buf[8..20];
            // XOR-MAPPED-ADDRESS: 203.0.113.7:54321 XOR magic cookie。
            let mut resp = vec![0x01, 0x01, 0x00, 0x0c, 0x21, 0x12, 0xa4, 0x42];
            resp.extend_from_slice(txn);
            resp.extend_from_slice(&[
                0x00, 0x20, 0x00, 0x08, 0x00, 0x01, 0xf5, 0x23, 0xea, 0x12, 0xd5, 0x45,
            ]);
            stun.send_to(&resp, peer).await.unwrap();
        });

        let (sock, addrs, assisted) = official_prepare(&format!("[::1]:{port}"), "", false)
            .await
            .expect("IPv6 STUN 字面量应回退到 IPv6 socket 并完成 Prepare");
        assert!(
            sock.local_addr().unwrap().is_ipv6(),
            "回退后应是 IPv6 socket"
        );
        assert_eq!(
            addrs,
            vec![mapped.to_string(), mapped.to_string()],
            "单 STUN 映射地址按官方 Prepare 语义重复一次"
        );
        assert!(
            assisted.is_empty(),
            "IPv6 socket 回退路径不发送 IPv4 assisted addresses"
        );
        task.await.unwrap();
    }

    /// 回归（Round 21 v28）：官方 provider 只能在连接真正建立后回报成功。
    ///
    /// provider 用 [`ProviderOutcome`] + [`provider_established`] 把成功回报
    /// 绑在 QUIC accept / KCP accept 的完成点上：future 未完成时不得发
    /// success=true；accept 失败/超时或 future 被取消时必须补发一次
    /// success=false。旧实现 MakeHole 一成功就先发 true，visitor 随后握手
    /// 超时回退中继时 counters 仍记成 p2p_success。
    #[tokio::test]
    async fn provider_success_is_reported_only_after_establishment() {
        let (bus, mut rx) = PunchBus::new();

        // 1) 建立失败（如 quic_accept 超时）：只发一次 false。
        let failed: Result<()> =
            provider_established(ProviderOutcome::new(&bus, "sid-failed"), async {
                bail!("等待入站 P2P 连接超时（打洞未成功）")
            })
            .await;
        assert!(failed.is_err());
        match rx.try_recv().expect("建立失败应回报一次") {
            FrpMessage::NatHoleReport(m) => {
                assert_eq!(m.sid, "sid-failed");
                assert!(!m.success, "连接建立失败必须回报 success=false");
            }
            other => panic!("unexpected message: {}", other.name()),
        }
        assert!(rx.try_recv().is_err(), "失败只能回报一次");

        // 2) 建立尚未完成时不得提前报成功；完成后才发唯一一次 true。
        let (established_tx, established_rx) = tokio::sync::oneshot::channel::<()>();
        let task_bus = bus.clone();
        let task = tokio::spawn(async move {
            provider_established(ProviderOutcome::new(&task_bus, "sid-ok"), async move {
                established_rx.await.map_err(|_| anyhow!("建立信号丢失"))?;
                Ok::<_, anyhow::Error>(())
            })
            .await
        });
        tokio::task::yield_now().await;
        assert!(
            rx.try_recv().is_err(),
            "连接建立完成前不得发送任何终态回报（尤其不能提前报成功）"
        );
        established_tx.send(()).unwrap();
        task.await.unwrap().expect("建立应成功");
        match rx.try_recv().expect("建立成功应回报一次") {
            FrpMessage::NatHoleReport(m) => {
                assert_eq!(m.sid, "sid-ok");
                assert!(m.success, "连接建立成功才回报 success=true");
            }
            other => panic!("unexpected message: {}", other.name()),
        }
        assert!(rx.try_recv().is_err(), "成功只能回报一次");

        // 3) 建立 future 被取消（例如外层 timeout 到期）：守卫 Drop 补发 false。
        let cancelled = tokio::time::timeout(
            Duration::from_millis(50),
            provider_established::<()>(ProviderOutcome::new(&bus, "sid-cancelled"), async {
                std::future::pending::<()>().await;
                Ok(())
            }),
        )
        .await;
        assert!(cancelled.is_err(), "等待建立应超时（future 被取消）");
        match rx.try_recv().expect("取消也应回报一次失败") {
            FrpMessage::NatHoleReport(m) => {
                assert_eq!(m.sid, "sid-cancelled");
                assert!(!m.success);
            }
            other => panic!("unexpected message: {}", other.name()),
        }
        assert!(rx.try_recv().is_err());
    }

    /// x31：KCP+yamux 的"并发 stream 已满"必须能被 visitor 识别为
    /// `TunnelOpenError::Full`（经 `anyhow` 的 downcast），而普通错误不能。
    #[test]
    fn session_full_error_is_recognized() {
        let full: anyhow::Error = nfrp_common::frp::mux::MuxOpenError::StreamLimit {
            limit: nfrp_common::frp::mux::MUX_SOFT_STREAM_LIMIT,
        }
        .into();
        assert!(
            is_session_full_error(&full),
            "StreamLimit 必须被识别为会话满"
        );
        let closed: anyhow::Error = nfrp_common::frp::mux::MuxOpenError::SessionClosed.into();
        assert!(!is_session_full_error(&closed));
        assert!(!is_session_full_error(&anyhow::anyhow!("其他错误")));
    }

    /// 官方 NatHole 预算回归测试用的 XOR-MAPPED-ADDRESS Binding Response。
    fn xor_mapped_response(txn: &[u8; 12], mapped: SocketAddr) -> Vec<u8> {
        const MAGIC_COOKIE: u32 = 0x2112_A442;
        let c = MAGIC_COOKIE.to_be_bytes();
        let mut attr = vec![0x00u8, if mapped.is_ipv4() { 0x01 } else { 0x02 }];
        let enc_port = mapped.port() ^ ((MAGIC_COOKIE >> 16) as u16);
        attr.extend_from_slice(&enc_port.to_be_bytes());
        match mapped.ip() {
            std::net::IpAddr::V4(ip) => {
                let mut oct = ip.octets();
                for i in 0..4 {
                    oct[i] ^= c[i];
                }
                attr.extend_from_slice(&oct);
            }
            std::net::IpAddr::V6(ip) => {
                let mut oct = ip.octets();
                for i in 0..4 {
                    oct[i] ^= c[i];
                }
                for i in 0..12 {
                    oct[4 + i] ^= txn[i];
                }
                attr.extend_from_slice(&oct);
            }
        }
        let mut resp = Vec::new();
        resp.extend_from_slice(&0x0101u16.to_be_bytes());
        resp.extend_from_slice(&((attr.len() + 4) as u16).to_be_bytes());
        resp.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
        resp.extend_from_slice(txn);
        resp.extend_from_slice(&0x0020u16.to_be_bytes());
        resp.extend_from_slice(&(attr.len() as u16).to_be_bytes());
        resp.extend_from_slice(&attr);
        resp
    }

    /// IPv4 loopback 上的最小 STUN responder：对每个 Binding Request 回
    /// XOR-MAPPED-ADDRESS = `mapped`。返回 `(端口, 后台任务)`。
    async fn spawn_mock_stun_v4(mapped: SocketAddr) -> (u16, tokio::task::JoinHandle<()>) {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = sock.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let mut buf = [0u8; 1500];
            loop {
                let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                    break;
                };
                if n < 20 {
                    continue;
                }
                let Ok(txn) = <[u8; 12]>::try_from(&buf[8..20]) else {
                    continue;
                };
                let _ = sock.send_to(&xor_mapped_response(&txn, mapped), peer).await;
            }
        });
        (port, task)
    }

    /// 官方 NatHole 预算测试用的最小 DNS：A / AAAA 按给定记录作答；
    /// 查询名等于 `drop_name` 时直接丢弃、不应答（模拟 DNS 黑洞）。
    async fn spawn_mock_dns_nathole(
        a_records: &'static [&'static str],
        aaaa_records: &'static [&'static str],
        drop_name: &'static str,
    ) -> SocketAddr {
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
                let mut labels: Vec<String> = Vec::new();
                let mut pos = 12;
                while pos < query.len() && query[pos] != 0 {
                    let len = query[pos] as usize;
                    if pos + 1 + len > query.len() {
                        break;
                    }
                    labels
                        .push(String::from_utf8_lossy(&query[pos + 1..pos + 1 + len]).into_owned());
                    pos += 1 + len;
                }
                if pos + 5 > query.len() {
                    continue;
                }
                let qname = labels.join(".");
                if !drop_name.is_empty() && drop_name.eq_ignore_ascii_case(&qname) {
                    continue;
                }
                let qtype = u16::from_be_bytes([query[pos + 1], query[pos + 2]]);
                let question = &query[12..pos + 5];
                let records: Vec<Vec<u8>> = match qtype {
                    1 => a_records
                        .iter()
                        .map(|s| s.parse::<std::net::Ipv4Addr>().unwrap().octets().to_vec())
                        .collect(),
                    28 => aaaa_records
                        .iter()
                        .map(|s| s.parse::<std::net::Ipv6Addr>().unwrap().octets().to_vec())
                        .collect(),
                    _ => Vec::new(),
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

    /// 同一端口上绑 3 个静默 IPv4 候选（127.0.0.2..4）与 1 个活的 IPv6
    /// STUN（::1）。返回 `(端口, 静默 socket, IPv6 responder)`；环境不支持
    /// 这些 loopback 地址时返回 None。
    async fn bind_dead_v4_and_live_v6(
        mapped6: SocketAddr,
    ) -> Option<(u16, Vec<UdpSocket>, tokio::task::JoinHandle<()>)> {
        for p in 46000u16..46400 {
            let mut dead = Vec::new();
            let mut ok = true;
            for ip in ["127.0.0.2", "127.0.0.3", "127.0.0.4"] {
                match UdpSocket::bind(format!("{ip}:{p}")).await {
                    Ok(s) => dead.push(s),
                    Err(_) => {
                        ok = false;
                        break;
                    }
                }
            }
            if !ok {
                continue;
            }
            if let Ok(live6) = UdpSocket::bind(format!("[::1]:{p}")).await {
                let task = tokio::spawn(async move {
                    let mut buf = [0u8; 1500];
                    loop {
                        let Ok((n, peer)) = live6.recv_from(&mut buf).await else {
                            break;
                        };
                        if n < 20 {
                            continue;
                        }
                        let Ok(txn) = <[u8; 12]>::try_from(&buf[8..20]) else {
                            continue;
                        };
                        let _ = live6
                            .send_to(&xor_mapped_response(&txn, mapped6), peer)
                            .await;
                    }
                });
                return Some((p, dead, task));
            }
        }
        None
    }

    /// Round 21 verify 回归（P2P 侧）：3 个静默 A + 1 个活的 AAAA 时，
    /// `official_prepare` 必须在共享预算内完成 IPv4→IPv6 回退。旧实现
    /// IPv4 pass 每个候选 3s（共 9s）后才轮到 IPv6，visitor 8s 已超时。
    #[tokio::test]
    async fn official_prepare_ipv4_to_ipv6_fallback_stays_within_nathole_budget() {
        let mapped6: SocketAddr = "[2001:db8::7]:54321".parse().unwrap();
        let Some((port, dead, responder)) = bind_dead_v4_and_live_v6(mapped6).await else {
            return;
        };
        let dns = spawn_mock_dns_nathole(
            &["127.0.0.2", "127.0.0.3", "127.0.0.4"],
            &["::1"],
            "never-drop.invalid",
        )
        .await;
        let server = format!("dual-dead.test:{port}");
        let t0 = Instant::now();
        let (sock, addrs, _assisted) = official_prepare_with_budget(
            &server,
            &dns.to_string(),
            Duration::from_millis(1200),
            false,
        )
        .await
        .expect("IPv4 候选全部静默时应在共享预算内回退 IPv6 并成功");
        let elapsed = t0.elapsed();

        assert!(
            sock.local_addr().unwrap().is_ipv6(),
            "回退后应是 IPv6 socket"
        );
        assert_eq!(addrs, vec![mapped6.to_string(), mapped6.to_string()]);
        assert!(
            elapsed < Duration::from_secs(2),
            "3 静默 A + 活 AAAA 的 STUN 发现应在预算内完成（旧实现 9s+），实际 {elapsed:?}"
        );

        // IPv4 pass 确实逐个尝试了 3 个 A 候选（而不是一看不通就跳 IPv6）。
        let mut got_v4 = 0;
        let mut buf = [0u8; 1500];
        for s in &dead {
            if tokio::time::timeout(Duration::from_millis(100), s.recv_from(&mut buf))
                .await
                .is_ok()
            {
                got_v4 += 1;
            }
        }
        assert_eq!(got_v4, 3, "3 个静默 A 都应在 IPv4 pass 内被尝试");
        responder.abort();
    }

    /// Round 21 verify 回归（P2P 侧）：第一台 STUN 健康、第二台 DNS 黑洞时，
    /// `official_prepare` 不应等满自定义 DNS 的 5s 超时（旧实现 pre-resolve
    /// 全部服务器，健康首台被拖到 5.02s）；并发解析 + 成功后短宽限期。
    #[tokio::test]
    async fn official_prepare_does_not_wait_for_blackholed_second_stun_dns() {
        let mapped: SocketAddr = "203.0.113.7:54321".parse().unwrap();
        let (port, responder) = spawn_mock_stun_v4(mapped).await;
        let dns = spawn_mock_dns_nathole(&["127.0.0.1"], &[], "slow.test").await;
        let servers = format!("fast.test:{port},slow.test:{port}");
        let t0 = Instant::now();
        let (sock, addrs, _assisted) =
            official_prepare_with_budget(&servers, &dns.to_string(), Duration::from_secs(3), false)
                .await
                .expect("首台 STUN 健康时必须成功，不能被后续黑洞 DNS 的 5s 拖住");
        let elapsed = t0.elapsed();
        assert!(sock.local_addr().unwrap().is_ipv4());
        assert_eq!(addrs, vec![mapped.to_string(), mapped.to_string()]);
        assert!(
            elapsed < Duration::from_millis(1500),
            "健康首台不应被后续慢 DNS 拖住（旧实现 5.02s），实际 {elapsed:?}"
        );
        responder.abort();
    }

    /// Round 21 verify 回归（P2P 侧）：DNS 全黑洞时，两个地址族的 STUN 探测
    /// 共享同一个总预算，不会各等一个 5s DNS 查询（旧实现 10s+）。
    #[tokio::test]
    async fn official_prepare_shared_budget_bounds_both_families_on_dns_timeout() {
        let dns = spawn_mock_dns_nathole(&["127.0.0.1"], &[], "slow.test").await;
        let t0 = Instant::now();
        let e = official_prepare_with_budget(
            "slow.test:3478",
            &dns.to_string(),
            Duration::from_millis(700),
            false,
        )
        .await
        .expect_err("DNS 全黑洞时官方 NatHole 的 STUN 探测应失败");
        let elapsed = t0.elapsed();
        assert!(format!("{e:#}").contains("STUN 探测失败"), "{e:#}");
        assert!(
            elapsed < Duration::from_millis(1800),
            "IPv4+IPv6 两趟应共享 700ms 预算（旧实现要 10s+），实际 {elapsed:?}"
        );
    }

    /// 生产环境 visitor 等 `NatHoleResp` 的超时是 8s（`PUNCH_TIMEOUT`）；
    /// STUN 预算（含 IPv4→IPv6 回退）必须留在它里面，并保留一次原 3s 单候选
    /// 超时的完整窗口给第一个地址族。
    #[test]
    fn nathole_stun_budget_fits_inside_visitor_wait() {
        let visitor_wait = Duration::from_secs(8);
        assert!(NATHOLE_STUN_BUDGET < visitor_wait);
        assert!(NATHOLE_STUN_BUDGET / 2 >= Duration::from_secs(3));
    }

    /// 官方 `protocol` 显式配置时覆盖 NFRP `xtcp_transport`；留空时保持旧的
    /// `xtcp_transport` 行为（默认 quic）。
    #[test]
    fn visitor_protocol_overrides_xtcp_transport_fallback_only_when_set() {
        let mut cfg = VisitorConfig::default();
        assert_eq!(
            visitor_effective_transport(&cfg, Transport::Kcp),
            Transport::Kcp,
            "protocol 留空时沿用 xtcp_transport"
        );
        cfg.protocol = "kcp".into();
        assert_eq!(
            visitor_effective_transport(&cfg, Transport::Quic),
            Transport::Kcp
        );
        cfg.protocol = "quic".into();
        assert_eq!(
            visitor_effective_transport(&cfg, Transport::Kcp),
            Transport::Quic,
            "显式 quic 必须覆盖 xtcp_transport=kcp"
        );
    }

    /// 官方 `ListLocalIPsForNatHole(10)`：只保留非 loopback / link-local /
    /// multicast 的 IPv4，去重且最多 10 条。
    #[test]
    fn assisted_addrs_filter_like_official_list_local_ips() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
        let ips = vec![
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::new(169, 254, 1, 2)),
            IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1)),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        ];
        assert_eq!(
            assisted_addrs_from_ips(ips, 4000),
            vec!["192.168.1.10:4000".to_string(), "10.0.0.1:4000".to_string()]
        );
        let many: Vec<IpAddr> = (1..=20u8)
            .map(|i| IpAddr::V4(Ipv4Addr::new(10, 0, 0, i)))
            .collect();
        let got = assisted_addrs_from_ips(many, 4000);
        assert_eq!(got.len(), NATHOLE_MAX_ASSISTED_ADDRS);
        assert_eq!(got[0], "10.0.0.1:4000");
        assert_eq!(got[9], "10.0.0.10:4000");
    }

    /// `natTraversal.disableAssistedAddrs`：官方 NatHole 的 Prepare 在 false 时
    /// 发送本机网卡 IPv4 + 监听端口，true 时完全不发送 assisted addresses。
    #[tokio::test]
    async fn official_prepare_assisted_addrs_respect_disable_flag() {
        let mapped: SocketAddr = "203.0.113.7:54321".parse().unwrap();

        let (port, responder) = spawn_mock_stun_v4(mapped).await;
        let (sock, _mapped, assisted) = official_prepare(&format!("127.0.0.1:{port}"), "", false)
            .await
            .expect("默认（未禁用）应完成 Prepare");
        let local_port = sock.local_addr().unwrap().port();
        assert_eq!(
            assisted,
            local_assisted_addrs(local_port),
            "未禁用时必须与官方一样发送本机网卡 IPv4:监听端口"
        );
        assert!(assisted
            .iter()
            .all(|a| a.ends_with(&format!(":{local_port}"))));
        responder.abort();

        let (port, responder) = spawn_mock_stun_v4(mapped).await;
        let (_sock, _mapped, assisted) = official_prepare(&format!("127.0.0.1:{port}"), "", true)
            .await
            .expect("禁用 assisted addresses 时仍应完成 Prepare");
        assert!(
            assisted.is_empty(),
            "disableAssistedAddrs=true 必须不发送 assisted"
        );
        responder.abort();
    }

    /// Round 29：Windows 上向已关闭候选端口 `send_to` 会触发 ICMP port
    /// unreachable，下一次 `recv_from` 返回 WSAECONNRESET(10054)。KCP 打洞
    /// 在等首包期间必须忽略这种瞬时错误，不能直接失败。
    ///
    /// 官方 frpc 的 KCP visitor 先关掉 listenConn 再重新 DialUDP；NNO/ONO
    /// （官方 visitor ↔ NFRP provider）KCP 打洞在修复前稳定报
    /// 「读取 P2P 数据报失败: 远程主机强迫关闭了一个现有的连接」。
    #[cfg(feature = "kcp")]
    #[tokio::test]
    async fn kcp_accept_tolerates_udp_icmp_recv_error() {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sock_addr = sock.local_addr().unwrap();

        // 一个刚释放的端口：往里 send_to 会收到 ICMP port unreachable。
        let closed = {
            let s = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            s.local_addr().unwrap()
        };

        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer.local_addr().unwrap();
        tokio::spawn(async move {
            // 先让 kcp_accept 发一轮 PUNCH_MAGIC 到 closed 端口并吃到 ICMP。
            tokio::time::sleep(Duration::from_millis(250)).await;
            let _ = peer.send_to(b"kcp-first-packet", sock_addr).await;
        });

        let stream = tokio::time::timeout(
            Duration::from_secs(5),
            kcp_accept(
                sock,
                &[closed],
                &[peer_addr],
                "sid",
                Duration::from_secs(3),
                1,
            ),
        )
        .await
        .expect("kcp_accept 不应挂死")
        .expect("ICMP 触发的 recv_from 错误应被忽略，随后应收到对端首包");
        drop(stream);
    }

    /// 官方 `sendSidMessageToRandomPorts` 的 15ms/IP 节流；后台任务必须能
    /// 取消，不能按钮/连接结束后仍持续打 15 秒随机端口。
    #[tokio::test]
    async fn official_random_port_punch_is_throttled_and_cancellable() {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (_tx, rx) = tokio::sync::oneshot::channel::<()>();
        let started = std::time::Instant::now();
        send_random_ports_throttled(
            vec![sock],
            vec!["127.0.0.1:9".into()],
            "sid-r30-throttle".into(),
            "txn-r30-throttle".into(),
            b"r30-throttle-key".to_vec(),
            "127.0.0.1:53".into(),
            3,
            rx,
        )
        .await;
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(35),
            "3 个随机端口 × 15ms 应至少 ~45ms，实际 {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "随机端口节流不能卡住过久（实际 {elapsed:?}）"
        );

        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(send_random_ports_throttled(
            vec![sock],
            vec!["127.0.0.1:9".into()],
            "sid-r30-cancel".into(),
            "txn-r30-cancel".into(),
            b"r30-cancel-key".to_vec(),
            "127.0.0.1:53".into(),
            100,
            rx,
        ));
        tokio::time::sleep(Duration::from_millis(30)).await;
        let _ = tx.send(());
        tokio::time::timeout(Duration::from_millis(500), task)
            .await
            .expect("取消后随机端口任务应很快退出")
            .expect("随机端口任务不应 panic");
    }

    /// 官方 `official_make_hole` 的接收循环必须容忍 Windows 的 ICMP 端口
    /// 不可达（recv_from → WSAECONNRESET）：发到关闭端口后仍能收到对端响应，
    /// 不能像旧实现那样让唯一接收任务直接退出、提前回报 `success=false`。
    #[tokio::test]
    async fn official_make_hole_tolerates_udp_recv_icmp_error() {
        use nfrp_common::frp::msg::{NatHoleDetectBehavior, NatHoleSid};

        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sock_addr = sock.local_addr().unwrap();
        let closed = {
            let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            s.local_addr().unwrap()
        };
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer.local_addr().unwrap();
        let key = b"r30-official-icmp-key";
        let sid = "sid-r30-icmp";
        let packet = nfrp_common::nathole::encode_sid(
            &NatHoleSid {
                sid: sid.into(),
                response: true,
                ..Default::default()
            },
            key,
        )
        .unwrap();
        tokio::spawn(async move {
            // 先让 official_make_hole 往 closed 端口发探测包并吃到 ICMP；
            // 随后对端发回合法响应（response=true 才会被 sender 接受）。
            tokio::time::sleep(Duration::from_millis(250)).await;
            let _ = peer.send_to(&packet, sock_addr).await;
        });
        let resp = NatHoleResp {
            sid: sid.into(),
            detect_behavior: NatHoleDetectBehavior {
                role: "sender".into(),
                read_timeout_ms: 3000,
                ..Default::default()
            },
            candidate_addrs: vec![closed.to_string()],
            ..Default::default()
        };
        let (_sock, raddr) = tokio::time::timeout(
            Duration::from_secs(5),
            official_make_hole(sock, &resp, key, "127.0.0.1:53"),
        )
        .await
        .expect("official_make_hole 不应挂死")
        .expect("ICMP 触发的 recv_from 错误应被忽略，随后应收到对端响应");
        assert_eq!(raddr, peer_addr);
    }
}
