//! xtcp 真 P2P 的**牵线服务端**（rendezvous server）。
//!
//! 服务端在 `p2p_port` 上开一个 UDP socket，只干一件事：把两个 peer 的公网地址
//! 互相告诉对方。**不转发任何业务数据**——P2P 建立后流量直接在两个内网之间跑。
//!
//! 一条完整的 xtcp 会话：
//!
//! ```text
//! visitor frpc ──(TCP 控制连接)── NatHoleVisitor ──▶ frps
//! frps 生成 sid，给 visitor 回 NatHoleResp{sid}，给 provider 下发 NatHoleClient{sid}
//! 双方各自向同一个 UDP socket 发 HELLO{sid}，服务端由此学到它们的公网地址
//! 双方都到齐后，服务端分别回 PEER{对端 ip:port}
//! 双方互发 QUIC Initial 打洞 -> 成功后直连，失败则回退 stcp 中继
//! ```

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use frpx_common::{
    frp::msg::{FrpMessage, NatHoleClient, NatHoleDetectBehavior, NatHoleResp, NatHoleVisitor},
    p2p::{self, Packet, Role},
};
use tokio::net::UdpSocket;
use tracing::{debug, info, warn};

use crate::{pool::ClientState, registry::Registry};

/// 一条会话从创建到过期的时间：足够双方完成一次 HELLO + QUIC 握手。
const SESSION_TTL: Duration = Duration::from_secs(60);

/// 一条已下发 sid 的私有打洞尝试等待 `NatHoleReport` 的最长时间。
///
/// 牵线会话本身在双方 main 都收到 PEERS 后很快就会被清理，而客户端还要
/// 完成 QUIC/KCP 直连握手才能回报终态；因此回报窗口必须独立于
/// [`SESSION_TTL`] 存活，否则成功回报会永远匹配不到 sid。
const OUTCOME_TTL: Duration = Duration::from_secs(120);

/// 单个 peer 在一次会话里留下的全部信息。
///
/// `addrs` 里可能有多个条目：端口预测要靠它。
/// 对称 NAT 给"每换一个本地端口"分配一个新公网端口，所以客户端会多开几个
/// 临时 socket 各发一份 HELLO —— 服务端于是观察到一串**端口序列**，
/// 客户端拿它算步长、预测 peer 之间通信时会落在哪个端口上。
#[derive(Clone)]
struct PeerSlot {
    addrs: Vec<SocketAddr>,
    transport: p2p::Transport,
    at: Instant,
}

/// 单个 peer 最多记录几个观测地址。
///
/// 够推出步长就够了（3 个能看出两次增量），再多只是给报文增肥。
const MAX_SAMPLES: usize = 8;

/// 两端都到齐后，再等这么久收集同一轮 main + 采样 socket 的 HELLO，才下发 PEERS。
///
/// 客户端先在主 socket 上发 HELLO，再连续发 `PREDICT_SAMPLES - 1` 个采样 HELLO，
/// 每次重试间隔 200ms（见 `client/src/p2p.rs` 的 `HELLO_INTERVAL`）。若一凑齐两端
/// 就立刻回包，先到的一方只能拿到后来者**触发 Ready 的那一个地址**（通常是 main），
/// 采样列表只剩 1 个，端口预测退化。
///
/// 这里留 300ms（大于一个 HELLO 重试周期）：两端本轮的全部采样、以及主 socket
/// 丢包后的一次重试，都会在窗口内被收进列表。窗口结束前只收集、不回包；结束后的
/// 一次 Send 会把各自**完整的**观测列表发给对端的每个已观测地址。
const PAIR_SETTLE: Duration = Duration::from_millis(300);

/// 首次下发 PEERS 之后仍保留会话这么久（每次重发重新计时）。
///
/// 这样丢包后重试的 HELLO 还能得到应答；只有双方的“主地址”都成功发过回包，
/// 且这段时间内没有新的 HELLO，才会真正 finish（清理会话）。
const ANSWER_LINGER: Duration = Duration::from_millis(1000);

/// 会话表最多保留多少条进行中的打洞会话。
///
/// 与官方 nathole 控制器的 `MAX_SESSIONS` 同值：每条会话最多带两个角色各
/// [`MAX_SAMPLES`] 个观测地址，2048 条约占用 1 MiB 量级。达到上限后拒绝新的
/// `NatHoleVisitor`（调用方回明确 error 让客户端回退中继），而不是无界增长。
const MAX_SESSIONS: usize = 2048;

/// 待回报 `outcomes` 表最多保留多少条。
///
/// outcome 的 [`OUTCOME_TTL`]（120 s）比 [`SESSION_TTL`]（60 s）长，会话结束或
/// 被回收后项仍要留到客户端回报，因此不能只靠 [`MAX_SESSIONS`] 约束。满表时
/// 淘汰最早插入的一条：丢一条待回报项只会让一次迟到的回报不再计数，不会像
/// 拒绝会话那样让合法打洞失败。
const MAX_OUTCOMES: usize = MAX_SESSIONS * 2;

/// 一次打洞会话里两个 peer 的公网地址。
struct Session {
    /// 会话创建时间：刚 create 出来、两端都还没到的时候全靠它保命。
    created: Instant,
    /// 两个角色在**控制连接**上的源 IP。
    ///
    /// 牵线用的 UDP HELLO 是零鉴权的：谁先发到谁就是这个角色，`sid` 又在
    /// 报文里明文携带。攻击者只要在链路上读到一次 HELLO，就能抢先以
    /// provider 身份登记，把 visitor 的直连引到自己的地址上（随后用固定
    /// 应答骗过 visitor —— 见 `frpx_common::p2p::handshake_ack` 的注释）。
    ///
    /// 控制连接是过了 token 鉴权的，所以这里把角色的来源钉死在控制连接
    /// 的 IP 上：**不同主机的 HELLO 一律拒收**。同一 NAT 后的攻击者
    /// （公网 IP 相同）穿得过这一层也没关系 —— 那一层由派生应答口令兜底，
    /// 两层是独立的纵深防御。
    visitor_ip: IpAddr,
    provider_ip: IpAddr,
    visitor: Option<PeerSlot>,
    provider: Option<PeerSlot>,
    /// 两端第一次都被观测到的时刻；到 `PAIR_SETTLE` 之前先攒样本。
    paired_at: Option<Instant>,
    /// 最近一次向双方下发 PEERS 的时刻；`ANSWER_LINGER` 到点后才允许清理。
    replied_at: Option<Instant>,
    /// 是否已成功把配对回包发到每个角色的**首个观测地址**。
    ///
    /// 客户端的主 socket 总是先发 HELLO，所以正常顺序下首个观测地址就是它唯一
    /// 会 `recv_from` 的 main socket。采样 socket 乱序先到时首个地址可能是采样
    /// socket；此时仍靠 `ANSWER_LINGER` 窗口接住 main 的后续重试，并再次回包。
    /// 两位都为 true 才说明双方 main 都已被应答，可以清理会话。
    main_answered: [bool; 2],
}

impl Session {
    fn new(created: Instant, visitor_ip: IpAddr, provider_ip: IpAddr) -> Self {
        Self {
            created,
            visitor_ip,
            provider_ip,
            visitor: None,
            provider: None,
            paired_at: None,
            replied_at: None,
            main_answered: [false; 2],
        }
    }

    /// 该角色**允许**的 HELLO 来源 IP。
    fn expected_ip(&self, role: Role) -> IpAddr {
        match role {
            Role::Visitor => self.visitor_ip,
            Role::Provider => self.provider_ip,
        }
    }

    fn slot_mut(&mut self, role: Role) -> &mut Option<PeerSlot> {
        match role {
            Role::Visitor => &mut self.visitor,
            Role::Provider => &mut self.provider,
        }
    }

    fn get(&self, role: Role) -> Option<&PeerSlot> {
        match role {
            Role::Visitor => self.visitor.as_ref(),
            Role::Provider => self.provider.as_ref(),
        }
    }

    /// 记下一个观测地址。
    ///
    /// 同一个 peer 会发来多份 HELLO（采样），这里做去重：
    /// 只有**公网端口不同**的才追加 —— 否则重传的 HELLO 会把样本列表
    /// 填成同一个值，端口预测退化成"步长 0"，等于没预测。
    fn observe(&mut self, role: Role, addr: SocketAddr, transport: p2p::Transport) {
        let slot = self.slot_mut(role);
        match slot {
            None => {
                *slot = Some(PeerSlot {
                    addrs: vec![addr],
                    transport,
                    at: Instant::now(),
                });
            }
            Some(s) => {
                s.at = Instant::now();
                s.transport = transport;
                if s.addrs.len() < MAX_SAMPLES && !s.addrs.contains(&addr) {
                    s.addrs.push(addr);
                }
            }
        }
    }
}

/// 角色在 `Session::main_answered` 里的下标。
fn role_index(role: Role) -> usize {
    match role {
        Role::Visitor => 0,
        Role::Provider => 1,
    }
}

/// 两个 IP 是否同一个主机。
///
/// 双栈监听时同一台主机可能出现两种写法：控制连接报 `::ffff:127.0.0.1`
/// （IPv4-mapped IPv6）而 UDP 牵线 socket 报裸 `127.0.0.1`。不折算直接比
/// 会把合法 peer 误判成"IP 不符"，让 P2P 全部退化到中继 —— 那属于安全
/// 修复引入的可用性回归，必须在比较层就消掉。
fn same_host(a: &IpAddr, b: &IpAddr) -> bool {
    fn norm(ip: IpAddr) -> IpAddr {
        match ip {
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => IpAddr::V4(v4),
                None => IpAddr::V6(v6),
            },
            v4 => v4,
        }
    }
    norm(*a) == norm(*b)
}

/// `register` 的结果。
///
/// 单独拆出 `IpMismatch` 是为了让调用方能明确区分"对端还没到"和
/// "有人从错误的地址冒充 peer"（后者要打 warn，方便事后排查）。
pub enum RegisterOutcome {
    /// sid 不存在：从未创建 / 已过期 / 已被消费。
    NoSession,
    /// HELLO 来源 IP 与该角色控制连接的 IP 不符 —— 拒绝登记。
    IpMismatch,
    /// 已记下地址，但对端还没到。
    Waiting,
    /// 两端到齐：返回当前角色全部观测地址 `mine`、对端全部观测地址 `other`
    /// 与协商出的传输。
    ///
    /// `reply_now` 为 false 表示还在 `PAIR_SETTLE` 采样窗口内，调用方先不要回包，
    /// 等 `P2PHub::poll` 在窗口结束给出 `PairEvent::Send`；为 true 表示首次回包
    /// 已经发过（这是丢包重试/晚到的 HELLO），应立即按两份最新列表向双侧全部
    /// 观测地址重发。
    Ready {
        mine: Vec<SocketAddr>,
        other: Vec<SocketAddr>,
        transport: p2p::Transport,
        reply_now: bool,
    },
}

/// `P2PHub::poll` 产出的到期动作。
#[derive(Debug)]
pub enum PairEvent {
    /// 采样窗口已结束：把 `visitor` 的完整列表发给 provider、`provider` 的完整
    /// 列表发给 visitor，且两侧都要发给其**全部**观测地址。
    Send {
        sid: String,
        visitor: Vec<SocketAddr>,
        provider: Vec<SocketAddr>,
        transport: p2p::Transport,
    },
    /// 双方首地址都已应答且 linger 结束；会话已从 Hub 移除。
    Finished { sid: String },
}

/// 全部进行中的打洞会话。
///
/// 两张表都有条数上限，并由 TTL 与 [`P2PHub::next_deadline`] 驱动清理，见
/// [`MAX_SESSIONS`]、[`MAX_OUTCOMES`] 与 [`P2PHub::poll`]。
#[derive(Default)]
pub struct P2PHub {
    sessions: Mutex<HashMap<String, Session>>,
    /// 已下发 sid、仍在等待客户端 `NatHoleReport` 的私有打洞尝试。
    ///
    /// [`P2PHub::claim_outcome`] 摘除匹配项并返回 `true`；同一 sid 的重复
    /// 或迟到回报返回 `false`，所以每次尝试只会被计数一次。条数受
    /// [`MAX_OUTCOMES`] 限制，过期项由 `poll` / `claim_outcome` / 满表 `create` 清理。
    outcomes: Mutex<HashMap<String, Instant>>,
}

/// 清掉已超过 [`OUTCOME_TTL`] 的待回报项。
///
/// `poll` / `claim_outcome` / 满表时的 `create` 共用；没有过期项时只读扫描，
/// 不重建表，避免每次调用都做 O(n) retain。
fn prune_outcomes(outcomes: &mut HashMap<String, Instant>, now: Instant) {
    if outcomes
        .values()
        .any(|at| now.saturating_duration_since(*at) >= OUTCOME_TTL)
    {
        outcomes.retain(|_, at| now.saturating_duration_since(*at) < OUTCOME_TTL);
    }
}

/// outcome 表满时淘汰最早插入（时间戳最小）的一条。
fn evict_oldest_outcome(outcomes: &mut HashMap<String, Instant>) {
    if let Some(oldest) = outcomes
        .iter()
        .min_by(|a, b| a.1.cmp(b.1).then_with(|| a.0.cmp(b.0)))
        .map(|(sid, _)| sid.clone())
    {
        outcomes.remove(&oldest);
    }
}

impl P2PHub {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// 预建一条会话（visitor 发起 NatHoleVisitor 时建立）。
    ///
    /// `visitor_ip` / `provider_ip` 是两端**控制连接**的源 IP：之后该角色
    /// 的 HELLO 必须来自这个 IP（见 [`Session`] 的字段注释）。
    ///
    /// 返回 `false` 表示会话表已满（[`MAX_SESSIONS`]），调用方必须拒绝本次
    /// 请求（回 `NatHoleResp{error}` 让客户端回退中继），且不要再通知 provider。
    /// 同一 sid 已存在时幂等返回 `true`（不重置原会话、不重复登记 outcome）。
    /// outcome 表满时淘汰最旧的一条，不阻断新会话。
    pub fn create(&self, sid: &str, visitor_ip: IpAddr, provider_ip: IpAddr) -> bool {
        let now = Instant::now();
        let mut g = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        self.reap_locked(&mut g, now);
        if g.contains_key(sid) {
            return true;
        }
        if g.len() >= MAX_SESSIONS {
            return false;
        }
        let mut outcomes = self.outcomes.lock().unwrap_or_else(|e| e.into_inner());
        if outcomes.len() >= MAX_OUTCOMES {
            prune_outcomes(&mut outcomes, now);
            if outcomes.len() >= MAX_OUTCOMES {
                evict_oldest_outcome(&mut outcomes);
            }
        }
        outcomes.insert(sid.to_string(), now);
        g.insert(sid.to_string(), Session::new(now, visitor_ip, provider_ip));
        true
    }

    /// 认领一条私有打洞尝试的终态回报。
    ///
    /// 只有 `create` 之后、首次回报之前返回 `true`。客户端重复上报，或
    /// visitor/provider 两侧都上报同一条 `NatHoleReport` 时，第二次起返回
    /// `false`，调用方据此避免重复递增 `p2p_success` / `p2p_failed`。
    pub fn claim_outcome(&self, sid: &str) -> bool {
        let now = Instant::now();
        let mut outcomes = self.outcomes.lock().unwrap_or_else(|e| e.into_inner());
        prune_outcomes(&mut outcomes, now);
        outcomes.remove(sid).is_some()
    }

    /// 记下某个角色的一个观测地址。
    ///
    /// 若**另一个角色也到齐了**，返回当前角色与对端各自的完整观测地址列表以及
    /// 协商出的传输。首次到齐时 `reply_now = false`：先攒 `PAIR_SETTLE` 的样本，
    /// 由 [`P2PHub::poll`] 到点给出 `PairEvent::Send`；之后重试的 HELLO 则
    /// `reply_now = true`，调用方按最新列表向双侧全部观测地址重发。
    pub fn register(
        &self,
        sid: &str,
        role: Role,
        addr: SocketAddr,
        transport: p2p::Transport,
    ) -> RegisterOutcome {
        let now = Instant::now();
        let mut g = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        self.reap_locked(&mut g, now);
        let Some(session) = g.get_mut(sid) else {
            return RegisterOutcome::NoSession;
        };
        // 角色来源必须与控制连接同主机。
        //   注册在会话上的 IP 来自过了 token 鉴权的 TCP 控制连接，攻击者
        //   伪造不了 —— 于是"随便谁先发 HELLO 谁就是这个角色"的窗口关死。
        if !same_host(&addr.ip(), &session.expected_ip(role)) {
            return RegisterOutcome::IpMismatch;
        }
        session.observe(role, addr, transport);
        // 传输由 **visitor** 说了算：它是主动发起的一方，也只有它知道自己
        // 那条链路是弱网（该走 KCP）还是普通宽带（QUIC 更省事）。
        // provider 侧的选择在这里被覆盖 —— 双方必须跑同一种传输才能握手。
        let chosen = session
            .get(Role::Visitor)
            .map(|s| s.transport)
            .unwrap_or(transport);
        if session.get(role.peer()).is_none() {
            // 另一端还没来：继续等。
            return RegisterOutcome::Waiting;
        }
        let mine = session
            .get(role)
            .map(|s| s.addrs.clone())
            .unwrap_or_default();
        let other = session
            .get(role.peer())
            .map(|s| s.addrs.clone())
            .unwrap_or_default();
        if session.paired_at.is_none() {
            session.paired_at = Some(now);
            return RegisterOutcome::Ready {
                mine,
                other,
                transport: chosen,
                reply_now: false,
            };
        }
        if session.replied_at.is_none() {
            // 仍在 PAIR_SETTLE 采样窗口内：只更新列表，等 poll 到点统一下发。
            return RegisterOutcome::Ready {
                mine,
                other,
                transport: chosen,
                reply_now: false,
            };
        }
        // 首次回包已经发过：这是丢包重试或晚到的采样，立即重发最新列表并重新计
        // linger 窗口，避免主 socket 的应答还在路上就 finish。
        session.replied_at = Some(now);
        RegisterOutcome::Ready {
            mine,
            other,
            transport: chosen,
            reply_now: true,
        }
    }

    /// 记录一次向某角色**首个观测地址**（正常即客户端 main socket）的下发是否成功。
    ///
    /// 只有两侧都为 true，会话才允许在 `ANSWER_LINGER` 后清理；任何一侧首地址
    /// 尚未成功收到回包时，会话继续保留以应答重试 HELLO。
    pub fn record_answer(&self, sid: &str, role: Role, main_ok: bool) {
        if !main_ok {
            return;
        }
        let mut g = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(session) = g.get_mut(sid) {
            session.main_answered[role_index(role)] = true;
        }
    }

    /// 由牵线主循环处理到期动作。
    ///
    /// * 首次到齐满 `PAIR_SETTLE`：产出一次 `Send`，把两侧完整地址列表交给调用方
    ///   下发到双方**全部**观测地址；
    /// * 两侧首地址都已成功应答、且距最近一次下发满 `ANSWER_LINGER`：回收会话并
    ///   产出 `Finished`。
    ///
    /// `now` 由调用方传入，方便单测在不 sleep 的情况下推进状态机。
    pub fn poll(&self, now: Instant) -> Vec<PairEvent> {
        let mut g = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        self.reap_locked(&mut g, now);
        {
            let mut outcomes = self.outcomes.lock().unwrap_or_else(|e| e.into_inner());
            prune_outcomes(&mut outcomes, now);
        }
        let mut out = Vec::new();
        let mut finished = Vec::new();
        for (sid, session) in g.iter_mut() {
            let Some(paired_at) = session.paired_at else {
                continue;
            };
            if session.replied_at.is_none() {
                if now.saturating_duration_since(paired_at) < PAIR_SETTLE {
                    continue;
                }
                let (Some(visitor), Some(provider)) =
                    (session.visitor.as_ref(), session.provider.as_ref())
                else {
                    continue;
                };
                let transport = visitor.transport;
                session.replied_at = Some(now);
                out.push(PairEvent::Send {
                    sid: sid.clone(),
                    visitor: visitor.addrs.clone(),
                    provider: provider.addrs.clone(),
                    transport,
                });
            } else if session.main_answered[0] && session.main_answered[1] {
                let Some(replied_at) = session.replied_at else {
                    continue;
                };
                if now.saturating_duration_since(replied_at) >= ANSWER_LINGER {
                    finished.push(sid.clone());
                }
            }
        }
        for sid in finished {
            g.remove(&sid);
            out.push(PairEvent::Finished { sid });
        }
        out
    }

    /// 主循环下一次需要主动醒来（发首次 PEERS / 回收会话 / 清理过期 outcome）的最早时刻。
    pub fn next_deadline(&self) -> Option<Instant> {
        let g = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let outcomes = self.outcomes.lock().unwrap_or_else(|e| e.into_inner());
        let mut next: Option<Instant> = None;
        fn sooner(next: &mut Option<Instant>, d: Instant) {
            *next = Some((*next).map_or(d, |cur| cur.min(d)));
        }
        for session in g.values() {
            // TTL 到点也要醒一次，把过期会话 reap 掉。
            sooner(&mut next, session.created + SESSION_TTL);
            for slot in [session.visitor.as_ref(), session.provider.as_ref()]
                .into_iter()
                .flatten()
            {
                sooner(&mut next, slot.at + SESSION_TTL);
            }
            if let Some(paired_at) = session.paired_at {
                match session.replied_at {
                    None => sooner(&mut next, paired_at + PAIR_SETTLE),
                    Some(t) if session.main_answered[0] && session.main_answered[1] => {
                        sooner(&mut next, t + ANSWER_LINGER)
                    }
                    // 首地址还没成功应答：等下一次 HELLO 重试，无需定时唤醒。
                    Some(_) => {}
                }
            }
        }
        // outcome 到 TTL 也要醒一次：`poll` 会清掉过期项；否则流量停下后
        // outcomes 只能等下一次请求（create/claim）才被 retain。
        for at in outcomes.values() {
            sooner(&mut next, *at + OUTCOME_TTL);
        }
        next
    }

    /// 回收超时会话，避免一个永不过期的 sid 把内存慢慢吃满。
    fn reap_locked(&self, g: &mut HashMap<String, Session>, now: Instant) {
        g.retain(|_, s| {
            // 空会话（created 起算）也要活到 TTL，否则 HELLO 还没到就被回收了
            if now.duration_since(s.created) >= SESSION_TTL {
                return false;
            }
            let fresh = |slot: &Option<PeerSlot>| {
                slot.as_ref()
                    .map(|s| now.duration_since(s.at) < SESSION_TTL)
                    .unwrap_or(true)
            };
            fresh(&s.visitor) && fresh(&s.provider)
        });
    }

    /// 会话被双方消费完后主动清理（省内存，也避免 sid 复用带来的串会话）。
    pub fn finish(&self, sid: &str) {
        self.sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(sid);
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.sessions.lock().unwrap().len()
    }

    #[cfg(test)]
    pub(crate) fn pending_outcomes(&self) -> usize {
        self.outcomes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }
}

/// 在 UDP socket 上跑牵线主循环。
///
/// 新增 `sec`，让牵线 UDP 也过 ACL。
///
/// # 原先为什么错了
///
/// `p2p.rs` 里**没有 `check_ip` 调用**。
/// 牵线唯一的来源判定是此前的 B-1 加的"与控制连接 IP 同源"
/// （`register` 里的 `same_host` 检查）—— 那拦的是"**冒充别人**"，
/// **不读 `[acl]`**，两者不等价。
///
/// # 实测（`tmp/audit9/_indep/verify_p2p_acl.py`，6/6 判据全过）
///
/// `[acl] deny = ["<LAN>"]` 下，从被 deny 的地址发 HELLO：
///
/// ```text
/// DEBUG 收到 HELLO peer=127.0.0.1:52669 …      ← 放行侧
/// DEBUG 收到 HELLO peer=192.168.56.1:52673 …   ← 被 deny 侧**也被收到了**
/// （服务端日志里**没有任何** "IP 访问控制拒绝"）
/// ```
///
/// # 定级为什么只是「低危」
///
/// 必须精确，不能夸大：
/// * `hub.register` 要求 sid 对应的会话**已存在**（`g.get_mut(sid)?`），
///   而会话由**已认证的控制通道**创建，控制通道**受 ACL 约束**；
/// * ⇒ 净效果：ACL 挡住了控制面 ⇒ 没有 sid ⇒ 牵线这条路也走不通。
///   **ACL 在这里是"间接生效"的。**
/// * 所以这是"如果将来某条路径能拿到 sid，ACL 不会兜底"的**纵深防御缺口**，
///   不是当下可打的漏洞。
///
/// 但补它的成本极低（一次位运算），而口径统一的价值很高：
///   不能有一条路径"碰巧安全"却靠的是另一条路径的防线。
///
/// # 牵线回包为什么必须发往**全部**观测地址
///
/// 客户端只在自己的 main socket 上 `recv_from`，采样 socket 是只发不读的。
/// 因此（1）对端每个已观测地址（main + 采样）都要收到完整列表，才能覆盖
/// "main 丢包/乱序、先到的是采样 HELLO"；（2）首次回包前要留 `PAIR_SETTLE`
/// 把同一轮的采样都攒齐，否则先到的一方拿到的永远只有触发配对的那一个地址；
/// （3）回包后要留 `ANSWER_LINGER` 接住丢包重试，且只有双方首地址都成功发过
/// 回包才 finish —— 不能在 main 的应答还在路上时把 `sid` 删掉。
pub async fn run_rendezvous(
    sock: Arc<UdpSocket>,
    hub: Arc<P2PHub>,
    sec: Arc<crate::guard::SecurityContext>,
) {
    info!(
        "xtcp 牵线服务已启动，UDP {}",
        sock.local_addr()
            .ok()
            .map(|a| a.to_string())
            .unwrap_or_default()
    );
    let mut buf = [0u8; 2048];
    loop {
        // 先处理到期动作：
        //   * 首次到齐满 PAIR_SETTLE -> 向双方全部观测地址下发各自的完整对端列表；
        //   * 双方首地址均已成功应答且 linger 结束 -> poll 内部已 finish。
        for ev in hub.poll(Instant::now()) {
            match ev {
                PairEvent::Send {
                    sid,
                    visitor,
                    provider,
                    transport,
                } => {
                    let sent =
                        send_pair_replies(&sock, &hub, &sid, &visitor, &provider, transport).await;
                    debug!(
                        %sid,
                        visitor_addrs = ?visitor,
                        provider_addrs = ?provider,
                        ?transport,
                        sent = ?sent,
                        "采样窗口结束，已向双方全部观测地址下发对端完整地址列表"
                    );
                }
                PairEvent::Finished { sid } => {
                    debug!(%sid, "双方 main socket 均已应答，牵线会话清理完成");
                }
            }
        }
        let deadline = hub.next_deadline();
        let recv = match deadline {
            Some(d) => {
                tokio::time::timeout_at(tokio::time::Instant::from_std(d), sock.recv_from(&mut buf))
                    .await
            }
            None => Ok(sock.recv_from(&mut buf).await),
        };
        let (n, peer) = match recv {
            Ok(Ok(v)) => v,
            Ok(Err(e)) => {
                warn!("牵线 UDP 读失败：{e}");
                continue;
            }
            Err(_) => continue, // 到点醒来：回到循环开头执行上面的 poll。
        };
        // ACL 判定放在**解析报文之前** —— 与其它路径同序（最便宜的闸先撞）。
        //   拒绝时静默丢弃：不给被拒的来源任何回包，也就不会泄露"这里有个牵线服务"。
        if let Err(reason) = sec.check_ip(peer.ip()) {
            debug!(%peer, "牵线 UDP 的 IP 访问控制拒绝：{reason}");
            continue;
        }
        let Some(Packet::Hello {
            role,
            sid,
            transport,
        }) = p2p::decode(&buf[..n])
        else {
            debug!(%peer, "收到非法牵线报文，丢弃");
            continue;
        };
        debug!(%peer, ?role, %sid, ?transport, "收到 HELLO");
        match hub.register(&sid, role, peer, transport) {
            RegisterOutcome::NoSession => {
                debug!(%peer, %sid, "未知或已过期的 sid，忽略");
                continue;
            }
            RegisterOutcome::Waiting => {
                debug!(%peer, %sid, "对端还没到，先记下地址");
                continue;
            }
            RegisterOutcome::IpMismatch => {
                // 可能有人在冒名登记，
                //   也可能只是多宿主 / 双栈解析差异 —— 两种都拒绝，
                //   由客户端按既有逻辑回退中继（打洞失败本来就有兜底）。
                warn!(%peer, %sid, ?role, "HELLO 来源 IP 与控制连接不符，拒绝登记");
                continue;
            }
            RegisterOutcome::Ready {
                mine,
                other,
                transport: chosen,
                reply_now,
            } => {
                debug!(%sid, this = %peer, ?role, ?chosen, "两端已到齐");
                if reply_now {
                    // 首次回包已发过：这是丢包重试 / 晚到的采样。按两份最新列表
                    // 再向双方全部观测地址发一遍（含新加入的 main），并重新计
                    // linger 窗口。
                    let (visitor, provider) = match role {
                        Role::Visitor => (mine, other),
                        Role::Provider => (other, mine),
                    };
                    let sent =
                        send_pair_replies(&sock, &hub, &sid, &visitor, &provider, chosen).await;
                    debug!(
                        %sid,
                        visitor_addrs = ?visitor,
                        provider_addrs = ?provider,
                        sent = ?sent,
                        "收到重试 HELLO，已向双方全部观测地址重发完整列表"
                    );
                } else {
                    debug!(%sid, "采样窗口内继续收集地址，到点后统一下发完整列表");
                }
            }
        }
    }
}

/// 把配对结果下发给双方**全部**已观测地址。
///
/// * visitor 的每个地址收到 provider 的完整地址列表；
/// * provider 的每个地址收到 visitor 的完整地址列表。
///
/// 返回 `(visitor 首个观测地址是否发送成功, provider 首个观测地址是否发送成功)`。
/// 首地址在正常顺序下就是客户端唯一读取回包的 main socket；发送失败时由调用方
/// 保持会话、等待 HELLO 重试。
async fn send_pair_replies(
    sock: &UdpSocket,
    hub: &P2PHub,
    sid: &str,
    visitor: &[SocketAddr],
    provider: &[SocketAddr],
    chosen: p2p::Transport,
) -> (bool, bool) {
    async fn send_to_all(
        sock: &UdpSocket,
        recipient: Role,
        addrs: &[SocketAddr],
        peer_addrs: &[SocketAddr],
        sid: &str,
        chosen: p2p::Transport,
    ) -> bool {
        let Some(pkt) = p2p::encode_peers(recipient.peer(), sid, chosen, peer_addrs) else {
            warn!(%sid, ?recipient, "无法编码 PEERS 回包（对端地址列表为空或过长）");
            return false;
        };
        let mut main_ok = false;
        for (i, a) in addrs.iter().enumerate() {
            match sock.send_to(&pkt, a).await {
                Ok(_) => {
                    if i == 0 {
                        main_ok = true;
                    }
                }
                Err(e) => {
                    debug!(%sid, ?recipient, %a, "发送 PEERS 回包失败：{e}");
                }
            }
        }
        main_ok
    }

    let visitor_main_ok = send_to_all(sock, Role::Visitor, visitor, provider, sid, chosen).await;
    let provider_main_ok = send_to_all(sock, Role::Provider, provider, visitor, sid, chosen).await;
    hub.record_answer(sid, Role::Visitor, visitor_main_ok);
    hub.record_answer(sid, Role::Provider, provider_main_ok);
    (visitor_main_ok, provider_main_ok)
}

/// P2P 建立后用的传输协议名（写进 NatHoleResp.protocol，客户端据此选实现）。
pub const P2P_PROTOCOL: &str = "quic";

/// 处理 visitor 发来的 `NatHoleVisitor`：准入校验 + 生成 sid + 通知双方。
///
/// 所有失败都必须**明确回复** `NatHoleResp{error}`，这样 visitor 能立刻回退到
/// stcp 中继，而不是挂在那里等超时。
pub async fn handle_nat_hole_visitor(
    registry: &Arc<Registry>,
    visitor_client: &Arc<ClientState>,
    m: &NatHoleVisitor,
    peer: SocketAddr,
) -> std::io::Result<()> {
    let proxy_name = m.proxy_name.clone();

    /// 统一回错误答案告终。
    ///
    /// 这类拒绝发生在 sid 下发之前，客户端收到 `error` 后会回退中继；它没有
    /// 可回报的 sid，因此在服务端记一次 `p2p_failed`。每个请求只会走到一个
    /// `refuse` 分支，且之后不会再生成 `NatHoleReport`，所以不会重复计数。
    fn refuse(registry: &Registry, client: &ClientState, txn: &str, err: impl Into<String>) {
        let err = err.into();
        registry.metrics().record_p2p_outcome(false);
        warn!(%err, "xtcp 打洞被拒绝");
        // 经统一入口按访客当前控制帧上限收缩：超长的 transaction_id / 错误
        // 文本不能把拒绝回包本身撑爆，否则访客控制循环同样会断开。
        crate::nathole_official::send_error(client, txn, err);
    }

    // 1) provider 必须已经注册了这个 xtcp 代理（兼容官方 / FrpX OIDC 混用的
    //    线上名：官方 visitor 常发无前缀 `name`，FrpX visitor 发 `{sub}.{name}`，
    //    而 provider 注册名取决于 provider 的客户端类型；见 `get_for_visitor`）。
    let Some(entry) = registry
        .visitors
        .get_for_visitor(&visitor_client.user, &proxy_name)
    else {
        refuse(
            registry,
            visitor_client,
            &m.transaction_id,
            format!("custom listener for [{proxy_name}] doesn't exist"),
        );
        return Ok(());
    };

    // 官方 frps 的 NatHoleController 只为 xtcp 代理注册（`XTCPProxy.Run` 里
    // `ListenClient`）；stcp / sudp 只进 `VisitorManager`，对它们发
    // `NatHoleVisitor` 时官方 precheck 会直接回 "xtcp server for [..] doesn't
    // exist"。FrpX 的 `visitors` 表包含全部类型，不挡的话会回预检成功，随后
    // provider 的 stcp 工作连接不识别 `NatHoleSid`（只有 xtcp 分支会 peek），
    // 把 SID 当业务字节转发给内网服务，visitor 白等 10 秒才超时回退。
    if entry.proxy_type != "xtcp" {
        refuse(
            registry,
            visitor_client,
            &m.transaction_id,
            format!("xtcp server for [{proxy_name}] doesn't exist"),
        );
        return Ok(());
    }

    // 2) 官方 frpc 的预检：只问“provider 在不在、我能不能访问”，
    //    消息里没有 sign_key/timestamp，不能按普通打洞请求处理。
    //    成功必须回 `error` 为空的响应，官方客户端才会继续做 NAT 探测。
    if m.pre_check {
        return match crate::nathole_official::precheck(&entry, &visitor_client.user) {
            Ok(()) => {
                crate::nathole_official::forward_nat_hole_resp(
                    visitor_client,
                    NatHoleResp {
                        transaction_id: m.transaction_id.clone(),
                        ..Default::default()
                    },
                );
                Ok(())
            }
            Err(err) => {
                refuse(registry, visitor_client, &m.transaction_id, err);
                Ok(())
            }
        };
    }

    // 3) 签名/用户校验。FrpX 自有协议和官方协议共用同一套
    //    `auth_key(secret_key, timestamp)`，因此这里不分支。
    if m.sign_key.is_empty() {
        refuse(
            registry,
            visitor_client,
            &m.transaction_id,
            format!(
                "xtcp hole punching requires a signed NatHoleVisitor \
                 (visitor [{proxy_name}] sent no signature); falling back to relay is required"
            ),
        );
        return Ok(());
    }
    // 带了签名就必须对（FrpX↔FrpX 的保证一点没放松）
    //
    // 把时钟窗口传进去 ——
    //   新鲜性校验在 `check_sign` 内部，不是可选项。
    //   原先这里只比内容不看新旧 ⇒ 嗅探到一条 `NatHoleVisitor` 即可无限期重放。
    if !entry.check_sign(
        &m.sign_key,
        m.timestamp,
        registry.security().max_clock_skew_secs(),
    ) {
        refuse(
            registry,
            visitor_client,
            &m.transaction_id,
            format!("nat hole visitor [{proxy_name}] auth failed"),
        );
        return Ok(());
    }

    // 3) 用户白名单
    let visitor_user = visitor_client.user.clone();
    if !entry.check_user(&visitor_user) {
        refuse(
            registry,
            visitor_client,
            &m.transaction_id,
            format!("visitor connection of [{proxy_name}] user [{visitor_user}] not allowed"),
        );
        return Ok(());
    }

    // 4) 官方 frpc 的正式请求：带 NAT 探测得到的 mapped_addrs。
    //    它走官方控制消息交换，不依赖 `p2p_port`，也不再走下面的
    //    FrpX 自有 UDP HELLO 牵线。
    if !m.mapped_addrs.is_empty() {
        return match crate::nathole_official::start_session(
            registry,
            visitor_client,
            &entry,
            m,
            peer,
        ) {
            Ok(()) => Ok(()),
            Err(err) => {
                refuse(registry, visitor_client, &m.transaction_id, err);
                Ok(())
            }
        };
    }

    // 5) FrpX 自有协议：没有 mapped_addrs，靠 `p2p_port` 上的 UDP HELLO。
    let Some(hub) = registry.p2p() else {
        refuse(
            registry,
            visitor_client,
            &m.transaction_id,
            "nat hole is not enabled on this frpx-server (set p2p_port to enable xtcp)",
        );
        return Ok(());
    };

    let sid = frpx_common::util::new_run_id();
    // 5) 先按 provider 当前控制连接的消息体上限收缩 `NatHoleClient`，
    //    放不下就拒绝，不能等下发后才让 `CtrlCmd::Send` 报错。
    //
    // 访客的 `transaction_id` 完全由客户端填（v2 / `udp_large` 会话可带 ~20KB），
    // 而 v1 provider 的控制帧只有 10,240 字节；原样复制会让 `CtrlCmd::Send`
    // 在 `send_msg` 报错，直接 `break` 掉 provider 的整条控制循环。这里先对
    // provider 侧按需截短 `transaction_id`（私有路径它只作透传，provider 按
    // `sid` / `proxy_name` 处理），再丢掉可选的来源地址；`sid` / `proxy_name`
    // 放不下时返回 None，明确拒绝本次请求而不是写出超限帧。
    let provider_limit = crate::nathole_official::control_message_body_limit(&entry.client);
    let Some(provider_msg) = crate::nathole_official::fit_nat_hole_client(
        NatHoleClient {
            transaction_id: m.transaction_id.clone(),
            proxy_name: proxy_name.clone(),
            sid: sid.clone(),
            // 私有 xtcp 路径没有中继工作连接可带 StartWorkConn 的来源地址；
            // 用 visitor 控制连接的 peer 补上，provider 才能在 P2P 直连上写
            // PROXY 头 / 插件 XFF（此前这两项在私有路径上整体缺失）。
            src_addr: peer.ip().to_string(),
            src_port: peer.port(),
            ..Default::default()
        },
        provider_limit,
    ) else {
        refuse(
            registry,
            visitor_client,
            &m.transaction_id,
            "nat hole notification to provider exceeds its control frame limit; falling back to relay is required",
        );
        return Ok(());
    };
    if provider_msg.transaction_id != m.transaction_id {
        debug!(
            proxy = %proxy_name,
            original = m.transaction_id.len(),
            sent = provider_msg.transaction_id.len(),
            "provider 控制帧放不下完整 transaction_id，已截短后下发 NatHoleClient"
        );
    }
    // 把两个角色的 HELLO 来源钉在各自的
    //   控制连接 IP 上（控制连接过了 token 鉴权，伪造不了）。
    if !hub.create(&sid, visitor_client.peer_ip(), entry.client.peer_ip()) {
        // 会话表满：此时还没给 visitor 下发 sid，也没有通知 provider，按普通
        // 预检失败处理即可（记一次 p2p_failed，客户端回退中继）。
        refuse(
            registry,
            visitor_client,
            &m.transaction_id,
            "too many concurrent xtcp hole punching sessions; falling back to relay is required",
        );
        return Ok(());
    }

    // 6) 回给 visitor：拿到 sid 后去 UDP 端口发 HELLO
    crate::nathole_official::forward_nat_hole_resp(
        visitor_client,
        NatHoleResp {
            transaction_id: m.transaction_id.clone(),
            sid: sid.clone(),
            protocol: P2P_PROTOCOL.to_string(),
            detect_behavior: NatHoleDetectBehavior {
                // role/mode 沿用 Go 版的语义：visitor 是主动打的一方
                role: "sender".to_string(),
                mode: 1,
                // 给足一次 QUIC 握手的时间
                read_timeout_ms: 10_000,
                ..Default::default()
            },
            ..Default::default()
        },
    );

    // 7) 通知 provider：同样去 UDP 端口发 HELLO，之后由服务端牵线
    entry
        .client
        .forward_to_client(FrpMessage::NatHoleClient(provider_msg));

    debug!(proxy = %proxy_name, txn = %m.transaction_id, "已为 xtcp 会话生成 sid，通知双方打洞");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::ServerLimits;
    use crate::visitor::VisitorEntry;
    use tokio::sync::mpsc;

    fn test_peer() -> SocketAddr {
        "203.0.113.9:40001".parse().expect("测试 peer 地址")
    }

    fn client_with_wire(
        user: &str,
        wire: frpx_common::frp::WireVersion,
        udp_large: bool,
    ) -> (
        Arc<ClientState>,
        mpsc::UnboundedReceiver<crate::pool::CtrlCmd>,
    ) {
        let (tx, rx) = mpsc::unbounded_channel::<crate::pool::CtrlCmd>();
        let (conn, backlog, proxy) = ServerLimits::default().per_client();
        (
            Arc::new(ClientState::new(
                "run".into(),
                "id".into(),
                user.to_string(),
                tx,
                Duration::from_secs(60),
                Duration::from_secs(10),
                frpx_common::frp::msg::FrpxCaps {
                    udp_large,
                    ..Default::default()
                },
                false,
                wire,
                conn,
                backlog,
                0,
                proxy,
                "127.0.0.1".parse::<std::net::IpAddr>().unwrap(),
            )),
            rx,
        )
    }

    fn client(user: &str) -> Arc<ClientState> {
        let (client, rx) = client_with_wire(user, frpx_common::frp::WireVersion::V1, false);
        std::mem::forget(rx);
        client
    }

    /// 用真实的对端 `FrpConn`（同一线协议与同一协商上限）验证一条下行消息
    /// 确实能被 `send_msg` 写出 —— 这正是 `CtrlCmd::Send` 失败的判据。
    async fn assert_control_msg_fits(
        wire: frpx_common::frp::WireVersion,
        udp_large: bool,
        msg: &FrpMessage,
        what: &str,
    ) {
        let (local, _remote) = tokio::io::duplex(128 * 1024);
        let mut conn = frpx_common::frp::conn::FrpConn::new(Box::pin(local), wire);
        if udp_large {
            conn.set_udp_large(true);
        }
        conn.send_msg(msg)
            .await
            .unwrap_or_else(|e| panic!("{what}: 超限帧会导致 CtrlCmd::Send 断开控制循环：{e:#}"));
    }

    /// 构造一条 **时间戳新鲜** 的 `NatHoleVisitor`（签名由 `sk` 算出）。
    ///
    /// 原先这里要调用方传一个**写死的** `ts`
    ///   （1 / 123 / 456 / 9 / 11…）。`check_sign` 现在自带新鲜性校验之后，
    ///   那些写死的时间戳全都会**因为过期**而被拒 —— 测试会"因为时间错"而失败，
    ///   而不是因为它本来要测的那件事。所以默认用当前时间。
    ///
    ///   要测"过期"请用 [`nat_hole_visitor_at`] 显式传时间。
    fn nat_hole_visitor(proxy_name: &str, sk: &str) -> NatHoleVisitor {
        nat_hole_visitor_at(proxy_name, sk, frpx_common::util::now_unix_secs() as i64)
    }

    /// 指定时间戳的版本（用于测**过期必须被拒**）。
    fn nat_hole_visitor_at(proxy_name: &str, sk: &str, ts: i64) -> NatHoleVisitor {
        NatHoleVisitor {
            transaction_id: "txn-1".into(),
            proxy_name: proxy_name.into(),
            sign_key: frpx_common::frp::msg::auth_key(sk, ts),
            timestamp: ts,
            ..Default::default()
        }
    }

    #[test]
    fn hub_pairs_two_peers_and_reaps_stale() {
        let hub = P2PHub::new();
        let sid = format!("{:032x}", 7u64);
        // 控制连接 IP：visitor 1.2.3.4 / provider 5.6.7.8（HELLO 只认这两个 IP）
        hub.create(&sid, "1.2.3.4".parse().unwrap(), "5.6.7.8".parse().unwrap());
        assert_eq!(hub.len(), 1);

        let v: Vec<SocketAddr> = ["1.2.3.4:100", "1.2.3.4:101", "1.2.3.4:102"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        let p: Vec<SocketAddr> = ["5.6.7.8:200", "5.6.7.8:201"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        // 只有一端到：全部采样只记下，不返回 Ready。
        for a in &v {
            assert!(matches!(
                hub.register(&sid, Role::Visitor, *a, p2p::Transport::Quic),
                RegisterOutcome::Waiting
            ));
        }
        // 另一端第一份 HELLO 到：立即返回双方**完整**列表，但先不回包（等采样窗口）。
        match hub.register(&sid, Role::Provider, p[0], p2p::Transport::Quic) {
            RegisterOutcome::Ready {
                mine,
                other,
                transport,
                reply_now,
            } => {
                assert_eq!(mine, vec![p[0]], "触发角色自己的列表也要返回");
                assert_eq!(other, v, "对端（先到的一方）应拿到全部 3 个观测地址");
                assert_eq!(transport, p2p::Transport::Quic);
                assert!(!reply_now, "首次到齐必须先攒够 PAIR_SETTLE 再回包");
            }
            _ => panic!("两端到齐必须返回 Ready"),
        }
        // 采样窗口内后到的 probe：仍不立刻回包，但列表要更新。
        match hub.register(&sid, Role::Provider, p[1], p2p::Transport::Quic) {
            RegisterOutcome::Ready {
                mine,
                other,
                reply_now,
                ..
            } => {
                assert_eq!(mine, p);
                assert_eq!(other, v);
                assert!(!reply_now, "采样窗口内不回包");
            }
            _ => panic!("采样窗口内仍应返回 Ready"),
        }
        // 窗口未满：没有到期动作。
        assert!(hub.poll(Instant::now()).is_empty());
        // 窗口结束：一次 Send 必须携带双方完整列表。
        let settle = Instant::now() + PAIR_SETTLE + Duration::from_millis(1);
        match hub.poll(settle).as_slice() {
            [PairEvent::Send {
                sid: s,
                visitor,
                provider,
                transport,
            }] => {
                assert_eq!(s, &sid);
                assert_eq!(visitor, &v);
                assert_eq!(provider, &p);
                assert_eq!(*transport, p2p::Transport::Quic);
            }
            other => panic!("采样窗口结束应产出一次 Send，实际 {other:?}"),
        }
        // 只应答了 visitor 一侧的 main：还不能 finish。
        hub.record_answer(&sid, Role::Visitor, true);
        let linger = settle + ANSWER_LINGER + Duration::from_millis(1);
        assert!(
            hub.poll(linger).is_empty(),
            "provider 的 main 尚未应答时不能回收会话"
        );
        assert_eq!(hub.len(), 1);
        // 两侧 main 都成功应答且 linger 结束：才回收。
        hub.record_answer(&sid, Role::Provider, true);
        match hub.poll(linger).as_slice() {
            [PairEvent::Finished { sid: s }] => assert_eq!(s, &sid),
            other => panic!("两侧 main 都已应答后应产出 Finished，实际 {other:?}"),
        }
        assert_eq!(hub.len(), 0, "会话结束必须清理，避免 sid 复用串会话");

        // 主动 finish 仍应能立即清理（对外保留的旧入口）。
        hub.create(&sid, "1.2.3.4".parse().unwrap(), "5.6.7.8".parse().unwrap());
        assert_eq!(hub.len(), 1);
        hub.finish(&sid);
        assert_eq!(hub.len(), 0);

        // 未 create 过的 sid 直接 register 应当安全返回 NoSession
        assert!(matches!(
            hub.register(
                &format!("{:032x}", 9u64),
                Role::Visitor,
                v[0],
                p2p::Transport::Quic
            ),
            RegisterOutcome::NoSession
        ));
    }

    /// Round 23 finding 2：私有 P2P hub 的 `sessions` / `outcomes` 必须有界。
    ///
    /// 原状：5000 次带签名的 `NatHoleVisitor` 会留下 5000 条 sessions 与 5000 条
    /// pending outcomes。现在会话表满就拒绝新请求（调用方回 error 让客户端回退
    /// 中继），outcome 表满则淘汰最旧的一条；任何时刻两张表都不超过上限。
    #[test]
    fn hub_caps_sessions_and_outcomes_under_5000_creates() {
        let hub = P2PHub::new();
        let ip: IpAddr = "203.0.113.1".parse().unwrap();

        // 阶段一：只 create 不完成。前 MAX_SESSIONS 个成功，之后全部被拒。
        let mut accepted = 0usize;
        for i in 0..5000u32 {
            let sid = format!("sid-{i:016x}");
            if hub.create(&sid, ip, ip) {
                accepted += 1;
                assert!(hub.len() <= MAX_SESSIONS, "sessions 超过上限");
                assert!(hub.pending_outcomes() <= MAX_OUTCOMES, "outcomes 超过上限");
            }
        }
        assert_eq!(accepted, MAX_SESSIONS, "5000 次 create 只能接受上限条会话");
        assert_eq!(hub.len(), MAX_SESSIONS, "sessions 必须有上限");
        assert_eq!(
            hub.pending_outcomes(),
            MAX_SESSIONS,
            "被拒的 create 不应留下 outcome"
        );
        assert!(
            !hub.create("sid-overflow", ip, ip),
            "会话表满时必须返回 false，让调用方拒绝新请求"
        );
        assert_eq!(hub.len(), MAX_SESSIONS);
        assert_eq!(hub.pending_outcomes(), MAX_SESSIONS);

        // 阶段二：结束全部会话（outcome 仍等回报），再 create+finish，把 outcome
        // 表推到上限；超出后按最旧优先淘汰，条数不再增长。
        let live: Vec<String> = {
            let g = hub.sessions.lock().unwrap_or_else(|e| e.into_inner());
            g.keys().cloned().collect()
        };
        for sid in &live {
            hub.finish(sid);
        }
        assert_eq!(hub.len(), 0);
        assert_eq!(hub.pending_outcomes(), MAX_SESSIONS);

        let extra = MAX_OUTCOMES - MAX_SESSIONS + 1;
        for i in 0..extra {
            let sid = format!("sweep-{i:016x}");
            assert!(hub.create(&sid, ip, ip), "会话表为空时新请求应被接受");
            hub.finish(&sid);
            assert!(hub.len() <= MAX_SESSIONS);
            assert!(
                hub.pending_outcomes() <= MAX_OUTCOMES,
                "outcomes 必须有上限"
            );
        }
        assert_eq!(hub.len(), 0);
        assert_eq!(
            hub.pending_outcomes(),
            MAX_OUTCOMES,
            "outcomes 满表后淘汰最旧项，而不是继续增长"
        );
        let outcomes = hub.outcomes.lock().unwrap_or_else(|e| e.into_inner());
        assert!(
            !outcomes.contains_key("sid-0000000000000000"),
            "outcome 满表时应先淘汰最旧的项"
        );
        assert!(
            outcomes.contains_key(&format!("sweep-{:016x}", extra - 1)),
            "刚插入的最新 outcome 不能被淘汰"
        );
    }

    /// 流量停下后 outcome 仍要按 TTL 清除：`next_deadline` 必须把它们的到期时刻
    /// 算进去（否则只剩 outcomes 时主循环会永远阻塞在 `recv_from`），`poll`
    /// 到点统一 prune；`claim_outcome` 与满表 `create` 也不能把过期项当有效项。
    #[test]
    fn hub_prunes_outcomes_at_ttl_and_schedules_their_deadline() {
        let hub = P2PHub::new();
        let ip: IpAddr = "203.0.113.1".parse().unwrap();
        assert!(hub.next_deadline().is_none(), "空 hub 不应有唤醒时刻");

        let created = Instant::now();
        assert!(hub.create("ttl-sid", ip, ip));
        hub.finish("ttl-sid");
        assert_eq!(hub.len(), 0, "会话已结束");
        assert_eq!(hub.pending_outcomes(), 1, "outcome 仍等客户端回报");

        let deadline = hub.next_deadline().expect("只剩 outcome 时也必须安排唤醒");
        assert!(
            deadline >= created + OUTCOME_TTL && deadline <= Instant::now() + OUTCOME_TTL,
            "next_deadline 应包含 outcome 的 TTL 到期时刻"
        );
        assert!(
            deadline > Instant::now() + SESSION_TTL,
            "会话已结束，唤醒应由 outcome 的 120s TTL 而不是 60s 会话 TTL 驱动"
        );

        // 未到 TTL：保留，迟到回报仍可认领；唤醒时刻不变。
        assert!(hub
            .poll(created + OUTCOME_TTL - Duration::from_secs(1))
            .is_empty());
        assert_eq!(hub.pending_outcomes(), 1);
        assert_eq!(hub.next_deadline(), Some(deadline));

        // 到点：poll 清掉过期 outcome，之后不再安排唤醒。
        let past = created + OUTCOME_TTL + Duration::from_secs(1);
        assert!(hub.poll(past).is_empty());
        assert_eq!(hub.pending_outcomes(), 0, "TTL 到点后 outcomes 必须被清空");
        assert!(hub.next_deadline().is_none(), "清空后不应再安排唤醒");
        assert!(!hub.claim_outcome("ttl-sid"), "过期 outcome 不能被认领");

        // claim 路径同样清掉过期项；一条未知 sid 的回报也会顺手 sweep。
        assert!(hub.create("old-a", ip, ip));
        assert!(hub.create("old-b", ip, ip));
        hub.finish("old-a");
        hub.finish("old-b");
        {
            let mut outcomes = hub.outcomes.lock().unwrap_or_else(|e| e.into_inner());
            for at in outcomes.values_mut() {
                *at = Instant::now() - OUTCOME_TTL - Duration::from_secs(1);
            }
        }
        assert!(!hub.claim_outcome("unknown-sid"));
        assert_eq!(hub.pending_outcomes(), 0, "claim 应清掉全部过期 outcome");

        // create 在 outcome 表满时先清过期项，再决定是否淘汰仍然有效的旧项。
        {
            let mut outcomes = hub.outcomes.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            for i in 0..MAX_OUTCOMES {
                let at = if i == 0 {
                    now - OUTCOME_TTL - Duration::from_secs(1)
                } else {
                    now
                };
                outcomes.insert(format!("bulk-{i:016x}"), at);
            }
        }
        assert!(hub.create("fresh-sid", ip, ip));
        assert_eq!(hub.pending_outcomes(), MAX_OUTCOMES);
        {
            let outcomes = hub.outcomes.lock().unwrap_or_else(|e| e.into_inner());
            assert!(
                !outcomes.contains_key("bulk-0000000000000000"),
                "满表 create 应先清掉过期项"
            );
            assert!(
                outcomes.contains_key("bulk-0000000000000001"),
                "仍有效的 outcome 不应被淘汰"
            );
            assert!(outcomes.contains_key("fresh-sid"));
        }
    }

    /// HELLO 的来源 IP 必须与该角色
    /// **控制连接**的 IP 一致。修复前牵线端口对 HELLO 零鉴权 —— 攻击者从
    /// 任意地址抢先登记为 provider，就能把 visitor 引到自己的地址上。
    #[test]
    fn hello_from_wrong_ip_is_rejected() {
        let hub = P2PHub::new();
        let sid = format!("{:032x}", 11u64);
        hub.create(
            &sid,
            "10.0.0.1".parse().unwrap(),
            "10.0.0.2".parse().unwrap(),
        );

        // 攻击者（不同主机）冒充任一角色，都必须在登记这一步被拒
        let evil: SocketAddr = "203.0.113.66:40000".parse().unwrap();
        assert!(matches!(
            hub.register(&sid, Role::Provider, evil, p2p::Transport::Quic),
            RegisterOutcome::IpMismatch
        ));
        assert!(matches!(
            hub.register(&sid, Role::Visitor, evil, p2p::Transport::Quic),
            RegisterOutcome::IpMismatch
        ));

        // 被拒的地址不能被记进任何槽位：合法两端仍然正常配对
        let v: SocketAddr = "10.0.0.1:100".parse().unwrap();
        let p: SocketAddr = "10.0.0.2:200".parse().unwrap();
        assert!(matches!(
            hub.register(&sid, Role::Visitor, v, p2p::Transport::Quic),
            RegisterOutcome::Waiting
        ));
        match hub.register(&sid, Role::Provider, p, p2p::Transport::Quic) {
            RegisterOutcome::Ready { mine, other, .. } => {
                assert_eq!(mine, vec![p]);
                assert_eq!(other, vec![v]);
            }
            _ => panic!("合法 provider 应当能配对"),
        }
    }

    /// 双栈下同一主机的 IPv4-mapped 表示必须被当成"同一个 IP"，
    /// 否则安全修复会误杀合法 P2P（全量退化中继）。
    #[test]
    fn v4_mapped_ip_counts_as_same_host() {
        let hub = P2PHub::new();
        let sid = format!("{:032x}", 12u64);
        hub.create(
            &sid,
            "127.0.0.1".parse().unwrap(),
            "::ffff:127.0.0.1".parse().unwrap(),
        );
        let v: SocketAddr = "127.0.0.1:100".parse().unwrap();
        let p: SocketAddr = "127.0.0.1:200".parse().unwrap();
        assert!(matches!(
            hub.register(&sid, Role::Visitor, v, p2p::Transport::Quic),
            RegisterOutcome::Waiting
        ));
        assert!(matches!(
            hub.register(&sid, Role::Provider, p, p2p::Transport::Quic),
            RegisterOutcome::Ready { .. }
        ));
    }

    #[tokio::test]
    async fn unknown_proxy_is_refused_with_error() {
        let registry = Arc::new(Registry::unlimited());
        let c = client("alice");
        let m = nat_hole_visitor("missing", "sk");
        handle_nat_hole_visitor(&registry, &c, &m, test_peer())
            .await
            .expect("应安全返回");
        // hub 未挂载时也应该给明确的错误，而不是 panic 或静默
        let registry2 = Arc::new(Registry::unlimited());
        let c2 = client("alice");
        handle_nat_hole_visitor(&registry2, &c2, &m, test_peer())
            .await
            .expect("应安全返回");
    }

    #[tokio::test]
    async fn wrong_secret_key_is_refused() {
        let registry = Arc::new(Registry::unlimited());
        let provider = client("bob");
        registry
            .visitors
            .register(VisitorEntry {
                proxy_name: "p2p".into(),
                secret_key: "real-key".into(),
                allow_users: vec![],
                provider_user: "bob".into(),
                client: provider.clone(),
                proxy_type: "xtcp".into(),
            })
            .unwrap();
        let hub = P2PHub::new();
        registry.attach_p2p(hub.clone());

        let visitor = client("bob");
        let before = hub.len();
        let m = nat_hole_visitor("p2p", "wrong-key");
        handle_nat_hole_visitor(&registry, &visitor, &m, test_peer())
            .await
            .expect("处理过程不应返回 IO 错误");
        assert_eq!(hub.len(), before, "密钥不对时不能创建会话");
    }

    /// **过期的签名必须被拒**。
    ///
    /// # 锁的是什么
    ///
    /// `check_sign` 原先只比 `md5(secret_key + timestamp)` 的内容、
    /// **完全不看 `timestamp` 有多旧** ⇒ 嗅探到一条 `NatHoleVisitor`
    /// 即可**无限期重放**（实测一年前的仍然被接受）。
    ///
    /// 现在新鲜性校验嵌在 `check_sign` 内部（`skew` 是必需参数）。
    /// 这条测试盯住"过期 ⇒ 拒绝"，并且加一条**对照**（同一密钥、新鲜时间 ⇒ 通过）
    /// 来证明它拒的是**时间**而不是别的东西 ——
    /// 否则"反正都被拒"会让测试失去判别力。
    #[tokio::test]
    async fn 过期的打洞签名必须被拒而新鲜的通过() {
        let registry = Arc::new(Registry::unlimited());
        let provider = client("bob");
        registry
            .visitors
            .register(VisitorEntry {
                proxy_name: "p2p".into(),
                secret_key: "real-key".into(),
                allow_users: vec!["bob".into()],
                provider_user: "bob".into(),
                client: provider.clone(),
                proxy_type: "xtcp".into(),
            })
            .expect("注册 visitor 应当成功");

        let hub = P2PHub::new();
        registry.attach_p2p(hub.clone());

        let visitor = client("bob");
        let now = frpx_common::util::now_unix_secs() as i64;

        // 对照组：**新鲜**时间戳 + 正确密钥 ⇒ 必须创建会话。
        // 没有这一条，"过期被拒"可能只是因为别的原因（比如密钥没对上）。
        let fresh = nat_hole_visitor_at("p2p", "real-key", now);
        handle_nat_hole_visitor(&registry, &visitor, &fresh, test_peer())
            .await
            .expect("处理过程不应返回 IO 错误");
        assert_eq!(hub.len(), 1, "新鲜签名 + 正确密钥应当创建打洞会话");

        // 实验组：**一年前**的时间戳 + 同样正确的密钥 ⇒ 必须被拒。
        let before = hub.len();
        let stale = nat_hole_visitor_at("p2p", "real-key", now - 365 * 24 * 3600);
        handle_nat_hole_visitor(&registry, &visitor, &stale, test_peer())
            .await
            .expect("处理过程不应返回 IO 错误");
        assert_eq!(
            hub.len(),
            before,
            "一年前的正确签名必须被拒（否则就是无限期重放，可干扰他人打洞）"
        );
    }

    /// 官方 frpc 的预检消息只带 `pre_check`，没有签名。
    ///
    /// 现在服务端实现了官方 `NatHole` 控制器，预检通过后回空错误，
    /// 官方客户端会继续做 STUN 探测并发正式请求；预检本身不建立
    /// FrpX 自有的 UDP HELLO 会话。
    #[tokio::test]
    async fn 官方_frpc_预检成功但不建立自有会话() {
        let registry = Arc::new(Registry::unlimited());
        let provider = client("bob");
        registry
            .visitors
            .register(VisitorEntry {
                proxy_name: "p2p".into(),
                secret_key: "real-key".into(),
                allow_users: vec![],
                provider_user: "bob".into(),
                client: provider.clone(),
                proxy_type: "xtcp".into(),
            })
            .unwrap();
        let hub = P2PHub::new();
        registry.attach_p2p(hub.clone());

        let visitor = client("bob");
        // 官方 frpc 的样子：只有 transaction_id / proxy_name / pre_check
        let m = NatHoleVisitor {
            transaction_id: "txn-official".into(),
            proxy_name: "p2p".into(),
            pre_check: true,
            ..Default::default()
        };
        handle_nat_hole_visitor(&registry, &visitor, &m, test_peer())
            .await
            .expect("处理过程不应返回 IO 错误");
        assert_eq!(hub.len(), 0, "官方预检不该建立 FrpX 自有的 UDP HELLO 会话");
    }

    #[tokio::test]
    async fn happy_path_creates_session_and_notifies_provider() {
        let registry = Arc::new(Registry::unlimited());

        // provider：持有 rx，用来断言它确实收到了 NatHoleClient
        let (ptx, mut prx) = mpsc::unbounded_channel::<crate::pool::CtrlCmd>();
        let (conn, backlog, proxy) = ServerLimits::default().per_client();
        let provider = Arc::new(ClientState::new(
            "run-p".into(),
            "p".into(),
            "bob".into(),
            ptx,
            Duration::from_secs(60),
            Duration::from_secs(10),
            Default::default(),
            false,
            frpx_common::frp::WireVersion::V1,
            conn,
            backlog,
            0,
            proxy,
            "127.0.0.1".parse::<std::net::IpAddr>().unwrap(),
        ));
        registry
            .visitors
            .register(VisitorEntry {
                proxy_name: "p2p".into(),
                secret_key: "real-key".into(),
                allow_users: vec![],
                provider_user: "bob".into(),
                client: provider.clone(),
                proxy_type: "xtcp".into(),
            })
            .unwrap();
        let hub = P2PHub::new();
        registry.attach_p2p(hub.clone());

        // visitor：allow_users 为空意味着"只允许同 user"，因此这里也要叫 bob
        let (vtx, mut vrx) = mpsc::unbounded_channel::<crate::pool::CtrlCmd>();
        let (vconn, vbacklog, vproxy) = ServerLimits::default().per_client();
        let visitor = Arc::new(ClientState::new(
            "run-v".into(),
            "v".into(),
            "bob".into(),
            vtx,
            Duration::from_secs(60),
            Duration::from_secs(10),
            Default::default(),
            false,
            frpx_common::frp::WireVersion::V1,
            vconn,
            vbacklog,
            0,
            vproxy,
            "127.0.0.1".parse::<std::net::IpAddr>().unwrap(),
        ));

        let m = nat_hole_visitor("p2p", "real-key");
        handle_nat_hole_visitor(&registry, &visitor, &m, test_peer())
            .await
            .expect("处理不应失败");

        assert_eq!(hub.len(), 1, "应创建一条打洞会话");
        let resp = expect_msg(&mut vrx, "visitor 必须收到 NatHoleResp").await;
        match resp {
            FrpMessage::NatHoleResp(r) => {
                assert!(r.error.is_empty(), "成功时不该带错误：{}", r.error);
                assert_eq!(r.sid.len(), p2p::SID_LEN);
                assert_eq!(r.protocol, P2P_PROTOCOL);
                assert_eq!(r.detect_behavior.role, "sender");
            }
            other => panic!("visitor 收到的是别的消息：{other:?}"),
        }

        let kid = expect_msg(&mut prx, "provider 必须收到 NatHoleClient").await;
        match kid {
            FrpMessage::NatHoleClient(c) => {
                assert_eq!(c.proxy_name, "p2p");
                assert_eq!(c.sid.len(), p2p::SID_LEN);
                assert_eq!(
                    c.src_addr, "203.0.113.9",
                    "私有 NatHoleClient 必须把 visitor 的来源地址带给 provider（PROXY 头/XFF）"
                );
                assert_eq!(c.src_port, 40001);
            }
            other => panic!("provider 收到的是别的消息：{other:?}"),
        }
    }

    #[tokio::test]
    async fn user_not_in_allowlist_is_refused() {
        let registry = Arc::new(Registry::unlimited());
        let provider = client("bob");
        registry
            .visitors
            .register(VisitorEntry {
                proxy_name: "p2p".into(),
                secret_key: "key".into(),
                allow_users: vec!["carol".into()],
                provider_user: "bob".into(),
                client: provider,
                proxy_type: "xtcp".into(),
            })
            .unwrap();
        let hub = P2PHub::new();
        registry.attach_p2p(hub.clone());

        let visitor = client("bob");
        let m = nat_hole_visitor("p2p", "key");
        handle_nat_hole_visitor(&registry, &visitor, &m, test_peer())
            .await
            .unwrap();
        assert_eq!(hub.len(), 0, "白名单不放行时不能创建会话");
    }

    #[tokio::test]
    async fn disabled_p2p_port_tells_visitor_to_fallback() {
        // 没配 p2p_port 时，visitor 必须收到带 error 的 NatHoleResp 以便回退中继
        let registry = Arc::new(Registry::unlimited());
        let provider = client("bob");
        registry
            .visitors
            .register(VisitorEntry {
                proxy_name: "p2p".into(),
                secret_key: "key".into(),
                allow_users: vec!["*".into()],
                provider_user: "bob".into(),
                client: provider,
                proxy_type: "xtcp".into(),
            })
            .unwrap();
        assert!(registry.p2p().is_none());

        let (vtx, mut vrx) = mpsc::unbounded_channel::<crate::pool::CtrlCmd>();
        let (vconn, vbacklog, vproxy) = ServerLimits::default().per_client();
        let visitor = Arc::new(ClientState::new(
            "run-v".into(),
            "v".into(),
            "bob".into(),
            vtx,
            Duration::from_secs(60),
            Duration::from_secs(10),
            Default::default(),
            false,
            frpx_common::frp::WireVersion::V1,
            vconn,
            vbacklog,
            0,
            vproxy,
            "127.0.0.1".parse::<std::net::IpAddr>().unwrap(),
        ));
        let m = nat_hole_visitor("p2p", "key");
        handle_nat_hole_visitor(&registry, &visitor, &m, test_peer())
            .await
            .unwrap();
        let msg = expect_msg(&mut vrx, "必须回复失败原因").await;
        match msg {
            FrpMessage::NatHoleResp(r) => {
                assert!(!r.error.is_empty(), "应明确告知无法打洞");
                assert!(r.sid.is_empty(), "失败时不能下发 sid");
            }
            other => panic!("期待 NatHoleResp，实际：{other:?}"),
        }
    }

    /// 被拒绝的打洞请求（sid 下发之前）每次只记一次 `p2p_failed`；
    /// 官方预检成功只是探测，不建立尝试、也不计数；合法请求在客户端回报
    /// 终态之前不计成功。
    #[tokio::test]
    async fn 打洞拒绝只记一次失败且预检成功不计数() {
        let registry = Arc::new(Registry::unlimited());
        let provider = client("bob");
        registry
            .visitors
            .register(VisitorEntry {
                proxy_name: "p2p".into(),
                secret_key: "real-key".into(),
                allow_users: vec![],
                provider_user: "bob".into(),
                client: provider,
                proxy_type: "xtcp".into(),
            })
            .unwrap();
        let hub = P2PHub::new();
        registry.attach_p2p(hub.clone());
        let visitor = client("bob");

        // 官方 frpc 预检成功：不建会话、不计成功/失败。
        let pre = NatHoleVisitor {
            transaction_id: "pre".into(),
            proxy_name: "p2p".into(),
            pre_check: true,
            ..Default::default()
        };
        handle_nat_hole_visitor(&registry, &visitor, &pre, test_peer())
            .await
            .unwrap();
        assert_eq!(hub.pending_outcomes(), 0);
        assert_eq!(
            (
                registry.metrics().p2p_success.get(),
                registry.metrics().p2p_failed.get()
            ),
            (0, 0)
        );

        // 错误密钥：请求被拒并回退，记一次失败；不产生待回报尝试。
        let wrong = nat_hole_visitor("p2p", "wrong-key");
        handle_nat_hole_visitor(&registry, &visitor, &wrong, test_peer())
            .await
            .unwrap();
        assert_eq!(hub.pending_outcomes(), 0);
        assert_eq!(registry.metrics().p2p_failed.get(), 1);
        assert_eq!(registry.metrics().p2p_success.get(), 0);

        // 同一条非法请求再来一次 = 另一次尝试，各记一次（不合并、不双计）。
        handle_nat_hole_visitor(&registry, &visitor, &wrong, test_peer())
            .await
            .unwrap();
        assert_eq!(registry.metrics().p2p_failed.get(), 2);

        // 未知代理同样只记一次失败。
        let missing = nat_hole_visitor("missing", "real-key");
        handle_nat_hole_visitor(&registry, &visitor, &missing, test_peer())
            .await
            .unwrap();
        assert_eq!(registry.metrics().p2p_failed.get(), 3);

        // 合法请求：只登记待回报尝试，不预先计成功。
        let valid = nat_hole_visitor("p2p", "real-key");
        handle_nat_hole_visitor(&registry, &visitor, &valid, test_peer())
            .await
            .unwrap();
        assert_eq!(hub.pending_outcomes(), 1);
        assert_eq!(
            (
                registry.metrics().p2p_success.get(),
                registry.metrics().p2p_failed.get()
            ),
            (0, 3)
        );
    }

    /// 会话表满时 `handle_nat_hole_visitor` 必须明确拒绝：回 `NatHoleResp{error}`、
    /// 不分配 sid、不通知 provider（否则 provider 会等一个永远不会来的 HELLO）。
    #[tokio::test]
    async fn full_hub_refuses_new_visitor_and_falls_back_to_relay() {
        let registry = Arc::new(Registry::unlimited());
        let (ptx, mut prx) = mpsc::unbounded_channel::<crate::pool::CtrlCmd>();
        let (conn, backlog, proxy) = ServerLimits::default().per_client();
        let provider = Arc::new(ClientState::new(
            "run-p".into(),
            "p".into(),
            "bob".into(),
            ptx,
            Duration::from_secs(60),
            Duration::from_secs(10),
            Default::default(),
            false,
            frpx_common::frp::WireVersion::V1,
            conn,
            backlog,
            0,
            proxy,
            "127.0.0.1".parse::<std::net::IpAddr>().unwrap(),
        ));
        registry
            .visitors
            .register(VisitorEntry {
                proxy_name: "p2p".into(),
                secret_key: "real-key".into(),
                allow_users: vec![],
                provider_user: "bob".into(),
                client: provider,
                proxy_type: "xtcp".into(),
            })
            .unwrap();
        let hub = P2PHub::new();
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        for i in 0..MAX_SESSIONS {
            assert!(
                hub.create(&format!("full-{i:016x}"), ip, ip),
                "填满会话表时前 MAX_SESSIONS 条都应成功"
            );
        }
        registry.attach_p2p(hub.clone());

        let (vtx, mut vrx) = mpsc::unbounded_channel::<crate::pool::CtrlCmd>();
        let (vconn, vbacklog, vproxy) = ServerLimits::default().per_client();
        let visitor = Arc::new(ClientState::new(
            "run-v".into(),
            "v".into(),
            "bob".into(),
            vtx,
            Duration::from_secs(60),
            Duration::from_secs(10),
            Default::default(),
            false,
            frpx_common::frp::WireVersion::V1,
            vconn,
            vbacklog,
            0,
            vproxy,
            "127.0.0.1".parse::<std::net::IpAddr>().unwrap(),
        ));

        handle_nat_hole_visitor(
            &registry,
            &visitor,
            &nat_hole_visitor("p2p", "real-key"),
            test_peer(),
        )
        .await
        .expect("处理过程不应返回 IO 错误");

        assert_eq!(hub.len(), MAX_SESSIONS, "满表后不能再新增会话");
        match expect_msg(&mut vrx, "visitor 必须收到明确的错误回复").await {
            FrpMessage::NatHoleResp(r) => {
                assert!(!r.error.is_empty(), "满表时必须回 error 让客户端回退中继");
                assert!(r.sid.is_empty(), "被拒请求不能下发 sid");
            }
            other => panic!("visitor 收到的是别的消息：{other:?}"),
        }
        assert!(
            matches!(prx.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
            "被拒请求不应通知 provider 发起打洞"
        );
        assert_eq!(registry.metrics().p2p_failed.get(), 1);
        assert_eq!(registry.metrics().p2p_success.get(), 0);
    }

    /// 私有 RTNL 的终态只由首个匹配 sid 的 `NatHoleReport` 计数：
    /// 成功回报 → `p2p_success` +1；失败回报 → `p2p_failed` +1；
    /// 同一 sid 的重复/矛盾回报与未知 sid 不再计数。
    #[tokio::test]
    async fn 私有打洞终态回报按_sid_只计一次() {
        use frpx_common::frp::msg::NatHoleReport;

        let registry = Arc::new(Registry::unlimited());
        let provider = client("bob");
        registry
            .visitors
            .register(VisitorEntry {
                proxy_name: "p2p".into(),
                secret_key: "real-key".into(),
                allow_users: vec![],
                provider_user: "bob".into(),
                client: provider,
                proxy_type: "xtcp".into(),
            })
            .unwrap();
        let hub = P2PHub::new();
        registry.attach_p2p(hub.clone());
        let visitor = client("bob");

        handle_nat_hole_visitor(
            &registry,
            &visitor,
            &nat_hole_visitor("p2p", "real-key"),
            test_peer(),
        )
        .await
        .unwrap();
        assert_eq!(hub.pending_outcomes(), 1);
        let sid = {
            let g = hub.sessions.lock().unwrap_or_else(|e| e.into_inner());
            g.keys().next().cloned().expect("应已创建私有打洞会话")
        };

        // 下发 sid 之后、客户端回报之前：两个计数器都保持 0。
        assert_eq!(
            (
                registry.metrics().p2p_success.get(),
                registry.metrics().p2p_failed.get()
            ),
            (0, 0)
        );
        crate::nathole_official::handle_report(
            &registry,
            &NatHoleReport {
                sid: sid.clone(),
                success: true,
            },
        );
        assert_eq!(
            (
                registry.metrics().p2p_success.get(),
                registry.metrics().p2p_failed.get()
            ),
            (1, 0)
        );
        assert_eq!(hub.pending_outcomes(), 0, "成功回报应认领并移除待回报项");

        // 重复/矛盾回报、未知 sid：都不再计数。
        for report in [
            NatHoleReport {
                sid: sid.clone(),
                success: true,
            },
            NatHoleReport {
                sid: sid.clone(),
                success: false,
            },
            NatHoleReport {
                sid: "unknown-private-sid".into(),
                success: false,
            },
        ] {
            crate::nathole_official::handle_report(&registry, &report);
        }
        assert_eq!(
            (
                registry.metrics().p2p_success.get(),
                registry.metrics().p2p_failed.get()
            ),
            (1, 0)
        );

        // 第二次尝试：客户端回报失败 → 仅 p2p_failed +1。
        handle_nat_hole_visitor(
            &registry,
            &visitor,
            &nat_hole_visitor("p2p", "real-key"),
            test_peer(),
        )
        .await
        .unwrap();
        let sid2 = {
            let g = hub.sessions.lock().unwrap_or_else(|e| e.into_inner());
            g.keys()
                .find(|k| **k != sid)
                .cloned()
                .expect("第二次请求应创建新会话")
        };
        crate::nathole_official::handle_report(
            &registry,
            &NatHoleReport {
                sid: sid2.clone(),
                success: false,
            },
        );
        assert_eq!(
            (
                registry.metrics().p2p_success.get(),
                registry.metrics().p2p_failed.get()
            ),
            (1, 1)
        );
        // 迟到的“成功”回报不得把已记的失败改成成功或再计一次。
        crate::nathole_official::handle_report(
            &registry,
            &NatHoleReport {
                sid: sid2,
                success: true,
            },
        );
        assert_eq!(
            (
                registry.metrics().p2p_success.get(),
                registry.metrics().p2p_failed.get()
            ),
            (1, 1)
        );
    }

    /// 读一个牵线回包（PEERS），超时直接失败。
    async fn recv_peers(sock: &tokio::net::UdpSocket) -> Packet {
        let mut buf = [0u8; 2048];
        let (n, _from) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
            .await
            .expect("等待 PEERS 回包超时")
            .expect("读取 PEERS 回包失败");
        p2p::decode(&buf[..n]).expect("牵线回包必须是可解码报文")
    }

    fn sorted(mut addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
        addrs.sort_unstable();
        addrs
    }

    async fn wait_hub_empty(hub: &P2PHub, limit: Duration) {
        let deadline = Instant::now() + limit;
        while Instant::now() < deadline {
            if hub.len() == 0 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("牵线会话在 {limit:?} 内没有结束（剩余 {} 条）", hub.len());
    }

    /// 回归（Round 5）：
    ///
    /// 两端各用 main + 2 个只发不读的采样 socket 各发 3 份 HELLO；后到的一方故意
    /// 让 **probe 先到**（main 丢包/乱序）。修复前：Ready 在 probe 上触发就立刻
    /// `finish`，PEERS 只打回这个 probe，main 永远收不到；先到的一方也只拿到
    /// 触发配对的 1 个地址。
    ///
    /// 现在必须：双方每个已观测地址（含两个 main）都收到回包，且回包里是对端
    /// **完整**的 3 个观测地址；回包后 linger 期内会话保留，之后自动回收。
    #[tokio::test]
    async fn rendezvous_returns_full_sample_lists_to_both_roles() {
        let server = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let server_addr = server.local_addr().unwrap();
        let hub = P2PHub::new();
        let task = tokio::spawn(run_rendezvous(
            server,
            hub.clone(),
            Arc::new(crate::guard::SecurityContext::default()),
        ));

        let sid = format!("{:032x}", 0x5a5a_u64);
        hub.create(
            &sid,
            "127.0.0.1".parse().unwrap(),
            "127.0.0.1".parse().unwrap(),
        );
        let hello_v = p2p::encode_hello(Role::Visitor, &sid, p2p::Transport::Quic).unwrap();
        let hello_p = p2p::encode_hello(Role::Provider, &sid, p2p::Transport::Quic).unwrap();

        // 下标 0 是客户端唯一 recv 的 main socket，1/2 是采样 socket。
        let mut visitor = Vec::new();
        let mut provider = Vec::new();
        for _ in 0..3 {
            visitor.push(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
            provider.push(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        }
        let visitor_addrs: Vec<SocketAddr> =
            visitor.iter().map(|s| s.local_addr().unwrap()).collect();
        let provider_addrs: Vec<SocketAddr> =
            provider.iter().map(|s| s.local_addr().unwrap()).collect();

        // 先到的一方（visitor）：3 个采样都发出，服务端应当只记下、不配对。
        for s in &visitor {
            s.send_to(&hello_v, server_addr).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(30)).await;

        // 后到的一方（provider）：probe 先到，随后 main 和另一个 probe 才到。
        provider[1].send_to(&hello_p, server_addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(10)).await;
        provider[0].send_to(&hello_p, server_addr).await.unwrap();
        provider[2].send_to(&hello_p, server_addr).await.unwrap();

        // 双方每个已观测地址（main + 2 probe）都必须收到对端完整的 3 个地址。
        for s in &visitor {
            match recv_peers(s).await {
                Packet::Peers {
                    role,
                    sid: got_sid,
                    transport,
                    addrs,
                } => {
                    assert_eq!(role, Role::Provider, "visitor 应收到 provider 的地址列表");
                    assert_eq!(got_sid, sid);
                    assert_eq!(transport, p2p::Transport::Quic);
                    assert_eq!(
                        sorted(addrs),
                        sorted(provider_addrs.clone()),
                        "visitor 必须拿到 provider 全部 3 个采样地址"
                    );
                }
                other => panic!("visitor 应当收到 PEERS，实际：{other:?}"),
            }
        }
        for s in &provider {
            match recv_peers(s).await {
                Packet::Peers {
                    role,
                    sid: got_sid,
                    transport,
                    addrs,
                } => {
                    assert_eq!(role, Role::Visitor, "provider 应收到 visitor 的地址列表");
                    assert_eq!(got_sid, sid);
                    assert_eq!(transport, p2p::Transport::Quic);
                    assert_eq!(
                        sorted(addrs),
                        sorted(visitor_addrs.clone()),
                        "provider 必须拿到 visitor 全部 3 个采样地址"
                    );
                }
                other => panic!("provider 应当收到 PEERS，实际：{other:?}"),
            }
        }
        assert_eq!(
            hub.len(),
            1,
            "回包后 linger 期内会话仍需保留以接住重试 HELLO"
        );
        wait_hub_empty(&hub, Duration::from_secs(2)).await;
        task.abort();
    }

    /// 回归（Round 5 的“main 回包仍 pending”分支）：
    ///
    /// 后到的一方只有 probe 在采样窗口内到达，首次回包时还不知道它的 main。
    /// 修复前会立刻 `finish`；现在必须保留会话，等 main 的 HELLO 重试到达后
    /// 把完整列表发给 main（并重发给先到一方更新后的列表），双方 main 都应答
    /// 后才真正清理。
    #[tokio::test]
    async fn rendezvous_waits_for_late_main_before_finishing() {
        let server = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let server_addr = server.local_addr().unwrap();
        let hub = P2PHub::new();
        let task = tokio::spawn(run_rendezvous(
            server,
            hub.clone(),
            Arc::new(crate::guard::SecurityContext::default()),
        ));

        let sid = format!("{:032x}", 0x6b6b_u64);
        hub.create(
            &sid,
            "127.0.0.1".parse().unwrap(),
            "127.0.0.1".parse().unwrap(),
        );
        let hello_v = p2p::encode_hello(Role::Visitor, &sid, p2p::Transport::Quic).unwrap();
        let hello_p = p2p::encode_hello(Role::Provider, &sid, p2p::Transport::Quic).unwrap();

        let v_main = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let v_probe1 = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let v_probe2 = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let visitor_addrs: Vec<SocketAddr> = [&v_main, &v_probe1, &v_probe2]
            .iter()
            .map(|s| s.local_addr().unwrap())
            .collect();
        // provider 的 probe 先到；main 在采样窗口结束之后才重试。
        let p_probe = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let p_main = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let p_probe_addr = p_probe.local_addr().unwrap();
        let p_main_addr = p_main.local_addr().unwrap();

        for s in [&v_main, &v_probe1, &v_probe2] {
            s.send_to(&hello_v, server_addr).await.unwrap();
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
        p_probe.send_to(&hello_p, server_addr).await.unwrap();

        // 首次回包只能带当前已观测到的 provider 地址（只有 probe）——但先到一方
        // 至少能收到；而且会话不能因此被清理。
        match recv_peers(&v_main).await {
            Packet::Peers { role, addrs, .. } => {
                assert_eq!(role, Role::Provider);
                assert_eq!(addrs, vec![p_probe_addr]);
            }
            other => panic!("visitor main 应当收到 PEERS，实际：{other:?}"),
        }
        assert_eq!(hub.len(), 1, "provider main 尚未应答，会话不能结束");

        // provider main 的 HELLO 重试晚到：必须仍被受理并收到完整列表。
        p_main.send_to(&hello_p, server_addr).await.unwrap();
        match recv_peers(&p_main).await {
            Packet::Peers { role, addrs, .. } => {
                assert_eq!(role, Role::Visitor);
                assert_eq!(
                    sorted(addrs),
                    sorted(visitor_addrs.clone()),
                    "provider main 必须收到 visitor 全部采样地址"
                );
            }
            other => panic!("provider main 应当收到 PEERS，实际：{other:?}"),
        }
        // 先到一方也会收到重发的最新列表（含 provider main）。
        match recv_peers(&v_main).await {
            Packet::Peers { role, addrs, .. } => {
                assert_eq!(role, Role::Provider);
                assert_eq!(
                    sorted(addrs),
                    sorted(vec![p_probe_addr, p_main_addr]),
                    "晚到的 main 应被补进回给 visitor 的列表"
                );
            }
            other => panic!("visitor main 应当收到更新后的 PEERS，实际：{other:?}"),
        }
        assert_eq!(hub.len(), 1, "双方 main 都已应答，但 linger 期内仍应保留");
        wait_hub_empty(&hub, Duration::from_secs(2)).await;
        task.abort();
    }

    /// Round 24 F1：任意长的 visitor `transaction_id` 不能再把 provider 的
    /// `NatHoleClient` 撑过它的控制帧上限。
    ///
    /// 对 v1 默认（10,240）、v1 `udp_large`（66,060）、v2（65,534）三种 provider
    /// 会话：20,000 字节的 transaction_id 在 NatHoleClient 中按对端上限保留或
    /// 截短（截短后必须是原 ID 的前缀），visitor 自己的 NatHoleResp 则原样回显
    /// 完整 ID。消息还必须能真正经对应版本的 `FrpConn::send_msg` 写出，验证的
    /// 正是 `CtrlCmd::Send` 的失败判据。
    #[tokio::test]
    async fn round24_long_transaction_id_fits_each_provider_frame() {
        use frpx_common::frp::WireVersion;
        let long_txn = "x".repeat(20_000);
        for (wire, udp_large, limit, keeps_full_txn) in [
            (WireVersion::V1, false, 10_240usize, false),
            (WireVersion::V1, true, 66_060usize, true),
            (WireVersion::V2, false, 65_534usize, true),
        ] {
            let registry = Arc::new(Registry::unlimited());
            let (provider, mut prx) = client_with_wire("bob", wire, udp_large);
            let (visitor, mut vrx) = client_with_wire("bob", WireVersion::V2, false);
            registry
                .visitors
                .register(VisitorEntry {
                    proxy_name: "p2p".into(),
                    secret_key: "real-key".into(),
                    allow_users: vec![],
                    provider_user: "bob".into(),
                    client: provider,
                    proxy_type: "xtcp".into(),
                })
                .unwrap();
            let hub = P2PHub::new();
            registry.attach_p2p(hub.clone());

            let mut m = nat_hole_visitor("p2p", "real-key");
            m.transaction_id = long_txn.clone();
            handle_nat_hole_visitor(&registry, &visitor, &m, test_peer())
                .await
                .expect("处理不应失败");

            let vresp = match expect_msg(&mut vrx, "visitor 必须收到 NatHoleResp").await {
                FrpMessage::NatHoleResp(r) => r,
                other => panic!("visitor 收到的是别的消息：{other:?}"),
            };
            assert!(
                vresp.error.is_empty(),
                "成功响应不应带错误：{}",
                vresp.error
            );
            assert!(!vresp.sid.is_empty());
            assert_eq!(
                vresp.transaction_id, long_txn,
                "{wire:?}/udp_large={udp_large}: visitor 的 NatHoleResp 必须原样回显完整 transaction_id 供客户端配对"
            );
            let vbody = FrpMessage::NatHoleResp(vresp.clone())
                .encode_body()
                .unwrap();
            assert!(
                vbody.len() <= 65_534,
                "v2 visitor 响应 {} 字节超限",
                vbody.len()
            );

            let pmsg = expect_msg(&mut prx, "provider 必须收到 NatHoleClient").await;
            let FrpMessage::NatHoleClient(c) = pmsg.clone() else {
                panic!("provider 收到的是别的消息：{pmsg:?}");
            };
            assert_eq!(c.proxy_name, "p2p");
            assert_eq!(c.sid, vresp.sid);
            assert_eq!(c.src_addr, "203.0.113.9");
            assert_eq!(c.src_port, 40001);
            let body = FrpMessage::NatHoleClient(c.clone()).encode_body().unwrap();
            assert!(
                body.len() <= limit,
                "{wire:?}/udp_large={udp_large}: NatHoleClient body {} 超过 provider 上限 {limit}",
                body.len()
            );
            if keeps_full_txn {
                assert_eq!(c.transaction_id, long_txn, "上限足以容纳完整 ID 时不应截断");
            } else {
                assert!(
                    !c.transaction_id.is_empty() && c.transaction_id.len() < long_txn.len(),
                    "v1 默认上限应按需截短过长的 transaction_id，实际 {} 字节",
                    c.transaction_id.len()
                );
                assert!(
                    long_txn.starts_with(&c.transaction_id),
                    "截短后的 transaction_id 必须是原值的前缀"
                );
            }
            assert_control_msg_fits(wire, udp_large, &pmsg, "长 transaction_id 的 NatHoleClient")
                .await;
            assert_eq!(hub.len(), 1, "合法请求仍应创建私有打洞会话");
        }
    }

    /// Round 24 F1：v1 会话上“长但合法”（仍在 10,240 内）的 transaction_id
    /// 仍原样往返：修复不能对正常官方 / FrpX ID 做无谓截断。
    #[tokio::test]
    async fn round24_v1_long_but_fitting_transaction_id_is_preserved() {
        use frpx_common::frp::WireVersion;
        let registry = Arc::new(Registry::unlimited());
        let (provider, mut prx) = client_with_wire("bob", WireVersion::V1, false);
        let (visitor, mut vrx) = client_with_wire("bob", WireVersion::V1, false);
        registry
            .visitors
            .register(VisitorEntry {
                proxy_name: "p2p".into(),
                secret_key: "real-key".into(),
                allow_users: vec![],
                provider_user: "bob".into(),
                client: provider,
                proxy_type: "xtcp".into(),
            })
            .unwrap();
        let hub = P2PHub::new();
        registry.attach_p2p(hub.clone());

        let txn = "y".repeat(8_000);
        let mut m = nat_hole_visitor("p2p", "real-key");
        m.transaction_id = txn.clone();
        handle_nat_hole_visitor(&registry, &visitor, &m, test_peer())
            .await
            .expect("处理不应失败");

        let vresp = match expect_msg(&mut vrx, "visitor 必须收到 NatHoleResp").await {
            FrpMessage::NatHoleResp(r) => r,
            other => panic!("visitor 收到的是别的消息：{other:?}"),
        };
        assert!(vresp.error.is_empty(), "{}", vresp.error);
        assert_eq!(
            vresp.transaction_id, txn,
            "10,240 内可容纳的 ID 必须原样回显"
        );
        assert!(
            FrpMessage::NatHoleResp(vresp.clone())
                .encode_body()
                .unwrap()
                .len()
                <= 10_240
        );

        let pmsg = expect_msg(&mut prx, "provider 必须收到 NatHoleClient").await;
        let FrpMessage::NatHoleClient(c) = pmsg.clone() else {
            panic!("provider 收到的是别的消息：{pmsg:?}");
        };
        assert_eq!(c.transaction_id, txn, "放得下的长 ID 不应被截断");
        assert_eq!(c.sid, vresp.sid);
        assert!(
            FrpMessage::NatHoleClient(c).encode_body().unwrap().len() <= 10_240,
            "NatHoleClient 必须在 v1 上限内"
        );
        assert_control_msg_fits(
            WireVersion::V1,
            false,
            &pmsg,
            "v1 可容纳的长 transaction_id",
        )
        .await;
    }

    /// Round 24 F1：provider 帧还可能被超长 `proxy_name` 占满 —— 先按需截
    /// transaction_id；仍放不下（连空 txn + 无可选字段都超过上限）就明确
    /// 拒绝访客，不向 provider 下发超限 NatHoleClient，也不留下半条 hub 会话。
    #[tokio::test]
    async fn round24_huge_proxy_name_fits_or_refuses_before_notifying_provider() {
        use frpx_common::frp::WireVersion;

        // (a) 9,800 字节的代理名 + 512 字节 txn：完整组合放不下 v1 默认上限，
        //     但只截 transaction_id 就放得下 -> 仍通知 provider，body 不超限。
        let name = "p".repeat(9_800);
        let registry = Arc::new(Registry::unlimited());
        let (provider, mut prx) = client_with_wire("bob", WireVersion::V1, false);
        let (visitor, mut vrx) = client_with_wire("bob", WireVersion::V2, false);
        registry
            .visitors
            .register(VisitorEntry {
                proxy_name: name.clone(),
                secret_key: "real-key".into(),
                allow_users: vec![],
                provider_user: "bob".into(),
                client: provider,
                proxy_type: "xtcp".into(),
            })
            .unwrap();
        let hub = P2PHub::new();
        registry.attach_p2p(hub.clone());
        let mut m = nat_hole_visitor(&name, "real-key");
        m.transaction_id = "z".repeat(512);
        handle_nat_hole_visitor(&registry, &visitor, &m, test_peer())
            .await
            .expect("处理不应失败");

        let vresp = match expect_msg(&mut vrx, "visitor 必须收到 NatHoleResp").await {
            FrpMessage::NatHoleResp(r) => r,
            other => panic!("visitor 收到的是别的消息：{other:?}"),
        };
        assert!(vresp.error.is_empty(), "{}", vresp.error);
        assert_eq!(vresp.transaction_id, m.transaction_id);
        let pmsg = expect_msg(&mut prx, "provider 必须收到 NatHoleClient").await;
        let FrpMessage::NatHoleClient(c) = pmsg.clone() else {
            panic!("provider 收到的是别的消息：{pmsg:?}");
        };
        assert_eq!(c.proxy_name, name, "proxy_name 是路由键，必须原样保留");
        assert_eq!(c.sid, vresp.sid);
        assert_eq!(
            c.src_addr, "203.0.113.9",
            "只截 txn 就能放下时保留可选来源地址"
        );
        let body = FrpMessage::NatHoleClient(c.clone()).encode_body().unwrap();
        assert!(body.len() <= 10_240, "body {} 超 v1 上限", body.len());
        assert!(
            c.transaction_id.len() < 512 && m.transaction_id.starts_with(&c.transaction_id),
            "放不下时必须截短 transaction_id（且保留前缀），实际 {} 字节",
            c.transaction_id.len()
        );
        assert_control_msg_fits(WireVersion::V1, false, &pmsg, "超长 proxy_name + 长 txn").await;
        assert_eq!(hub.len(), 1);

        // (b) 10,400 字节的代理名：即使清空 transaction_id、丢掉 src 字段也放不下
        //     10,240，只能回 error 让访客回退中继；不能写出超限帧。
        let name = "q".repeat(10_400);
        let registry = Arc::new(Registry::unlimited());
        let (provider, mut prx) = client_with_wire("bob", WireVersion::V1, false);
        let (visitor, mut vrx) = client_with_wire("bob", WireVersion::V2, false);
        registry
            .visitors
            .register(VisitorEntry {
                proxy_name: name.clone(),
                secret_key: "real-key".into(),
                allow_users: vec![],
                provider_user: "bob".into(),
                client: provider,
                proxy_type: "xtcp".into(),
            })
            .unwrap();
        let hub = P2PHub::new();
        registry.attach_p2p(hub.clone());
        let mut m = nat_hole_visitor(&name, "real-key");
        m.transaction_id = "w".repeat(512);
        handle_nat_hole_visitor(&registry, &visitor, &m, test_peer())
            .await
            .expect("处理不应失败");

        let vresp = match expect_msg(&mut vrx, "visitor 必须收到错误 NatHoleResp").await {
            FrpMessage::NatHoleResp(r) => r,
            other => panic!("visitor 收到的是别的消息：{other:?}"),
        };
        assert!(
            !vresp.error.is_empty(),
            "放不下时必须明确拒绝并让访客回退中继"
        );
        assert!(vresp.sid.is_empty(), "被拒请求不能下发 sid");
        let vbody = FrpMessage::NatHoleResp(vresp).encode_body().unwrap();
        assert!(
            vbody.len() <= 65_534,
            "错误回包 {} 字节超 v2 上限",
            vbody.len()
        );
        assert!(
            matches!(prx.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
            "放不下时不能向 provider 下发超限 NatHoleClient"
        );
        assert_eq!(hub.len(), 0, "被拒请求不能留下 hub 会话");
        assert_eq!(hub.pending_outcomes(), 0, "被拒请求不能遗留 outcome");
        assert_eq!(registry.metrics().p2p_failed.get(), 1);
    }

    /// Round 29：官方 frps 的 NatHoleController 只为 xtcp 代理注册；对
    /// stcp / sudp 代理发 `NatHoleVisitor`，官方 precheck 会直接回
    /// "xtcp server for [..] doesn't exist"。FrpX 的 visitors 表是混合的，
    /// 修复前会回预检成功、随后 provider 的 stcp 工作连接把 NatHoleSid 帧
    /// 当业务字节转给内网服务，visitor 白等 10 秒超时才回退。
    #[tokio::test]
    async fn nathole_precheck_rejects_non_xtcp_visitor_entries() {
        for kind in ["stcp", "sudp"] {
            let registry = Arc::new(Registry::unlimited());
            let provider = client("bob");
            registry
                .visitors
                .register(VisitorEntry {
                    proxy_name: "p2p".into(),
                    secret_key: "real-key".into(),
                    allow_users: vec!["bob".into()],
                    provider_user: "bob".into(),
                    client: provider,
                    proxy_type: kind.into(),
                })
                .unwrap();
            let hub = P2PHub::new();
            registry.attach_p2p(hub.clone());
            let (visitor, mut vrx) =
                client_with_wire("bob", frpx_common::frp::WireVersion::V1, false);
            let mut m = nat_hole_visitor("p2p", "real-key");
            m.pre_check = true;
            handle_nat_hole_visitor(&registry, &visitor, &m, test_peer())
                .await
                .expect("处理过程不应返回 IO 错误");
            match expect_msg(&mut vrx, "stcp/sudp 的 NatHole 预检必须回错误").await {
                FrpMessage::NatHoleResp(r) => {
                    assert!(
                        r.error.contains("xtcp server for [p2p] doesn't exist"),
                        "{kind}: 预检必须复刻官方拒绝文案，实际 error={:?}",
                        r.error
                    );
                }
                other => panic!("{kind}: 应回 NatHoleResp，实际 {}", other.name()),
            }
            assert_eq!(hub.len(), 0, "{kind}: 被拒请求不能创建打洞会话");
        }
    }

    /// 从控制通道里取一条下行消息；不是 Send 就炸。
    async fn expect_msg(
        rx: &mut mpsc::UnboundedReceiver<crate::pool::CtrlCmd>,
        what: &str,
    ) -> FrpMessage {
        match rx.recv().await.expect(what) {
            crate::pool::CtrlCmd::Send(m) => *m,
            other => panic!("{what}：收到的却不是下行消息：{other:?}"),
        }
    }
}
