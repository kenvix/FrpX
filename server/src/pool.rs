//! 工作连接池与「用户连接 <-> 工作连接」配对。
//!
//! frp 的模型是：**用户连接**在服务端等着，**工作连接**由 frpc 主动建过来，
//! 两者在服务端配对后开始双向转发原始字节。
//! 这个模块只负责两者的排队 / 配对 / 超时回收，不含任何读写 socket 的代码，
//! 因此可以脱离网络做纯内存单元测试。

use std::{
    collections::{HashMap, VecDeque},
    net::{IpAddr, SocketAddr},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, RwLock,
    },
    time::{Duration, Instant},
};

use portable_atomic::AtomicU64;

use nfrp_common::{
    frp::{
        conn::FrpConn,
        msg::{FrpMessage, NewProxy, NfrpCaps},
        stream::BoxStream,
        WireVersion,
    },
    throttle::{self, SharedLimiter},
};
use tokio::sync::mpsc;

use crate::limits::{Limit, Permit};

/// 发给控制连接所在 task 的命令。
///
/// 控制连接只有一处（`handle_control` 的 select 循环），其他路径
/// （tcp 监听器、xtcp 打洞协调）要往客户端发消息都得走这条通道。
#[derive(Debug)]
pub enum CtrlCmd {
    /// 索要一条工作连接。
    RequestWork,
    /// 把这条消息原样发给客户端。
    ///
    /// 装箱是因为 `FrpMessage` 有几十个变体，裸放在这里会把整个枚举撑到几百字节；
    /// 而绝大多数命令都是只有 1 字节语义的 `RequestWork`。
    Send(Box<FrpMessage>),
    /// 面板下发管理命令，并等客户端的回执。
    ///
    /// `ack` 拿到的是客户端**自己报的**结果（成功 / 为什么失败），
    /// 服务端据此决定要不要把刚开的资源收回去。
    /// 另一端被 drop（比如控制连接断了）时 `ack` 会返回 Err，
    /// 调用方据此把这次操作判为失败。
    ///
    /// `add_proxy` 成功时回传 `Some(remote_addr)`（由控制循环在注册完成后
    /// 填写，服务端注册使用的有效配置可能带客户端级加密标志）；其它命令
    /// 成功回传 `None`。
    ServerCmd {
        cmd: Box<nfrp_common::frp::msg::ServerCmd>,
        ack: tokio::sync::oneshot::Sender<Result<Option<String>, String>>,
    },
}

use tracing::debug;

/// 暂停会话携带的 `registered_wires` 快照的估算字节预算（每条会话）。
///
/// 快照保存的是上次成功注册的**生效 `NewProxy`**（插件改写后的最终配置），
/// 单条大小上限约一帧（v2 64 KiB；v1 默认 10 KiB、协商 `udp_large` 后约
/// 66 KiB）。`max_proxies_per_client = 0`（默认）时代理数没有上限，所以
/// 暂停窗口内不能无界保留整张表：按 JSON 序列化长度 + 固定开销估算，
/// 超过预算时**优先保留大的条目** —— 近帧上限的配置正是最需要服务端快照
/// 兜底的那些（客户端回执塞不进 `previous_proxy`）；被裁掉的条目回退到
/// 客户端 `previous_proxy` 兜底恢复（恢复前仍会重新过插件 / RBAC），最坏
/// 只是退回 Round 19 之前的行为，不会误恢复。
///
/// 预算只在保存（控制连接暂停）时裁剪；在线会话里的 `registered_wires`
/// 与改动前一样完整。
pub(crate) const REGISTERED_WIRES_SNAPSHOT_MAX_BYTES: usize = 1024 * 1024;

/// 每条快照在序列化长度之外的固定开销估算（`NewProxy` 本体 / `String` 头 /
/// 哈希桶 / 分配器余量）。与 `registry.rs` 的自动端口粘性预算同口径：
/// 只求一个保守的数量级边界，不需要精确到字节。
const REGISTERED_WIRES_SNAPSHOT_ENTRY_OVERHEAD: usize = 256;

/// 估算一条 `NewProxy` 快照占用的字节数：JSON 序列化长度 + 固定开销。
///
/// `NewProxy` 的线上编码就是 JSON（v2 是 2 字节消息号 + JSON），所以这个
/// 估算与快照实际成本同阶，也和「会不会逼近帧上限」直接相关。
fn registered_wire_snapshot_cost(wire: &NewProxy) -> usize {
    serde_json::to_vec(wire)
        .map(|encoded| encoded.len())
        .unwrap_or(usize::MAX / 4)
        .saturating_add(REGISTERED_WIRES_SNAPSHOT_ENTRY_OVERHEAD)
}

/// 一条已握手完成、等待分配代理的工作连接。
pub struct WorkItem {
    pub conn: FrpConn,
    pub at: Instant,
    /// 这条空闲工作连接占的配额凭证。
    ///
    /// 它与其它配额一样靠 **drop 归还** —— 被配对取走、被 `reap` 超时清掉、
    /// 或连接本身断开时，`WorkItem` 一 drop，名额就回到池子里。
    /// 这样"池子满了"不会变成"池子永久卡死"。
    ///
    /// `None` 表示该条不是经 `submit_work` 入池的（不占池子配额）。
    idle_permit: Option<Permit>,
}

impl WorkItem {
    /// 新增构造入口。
    ///
    /// 之所以不让调用方写结构体字面量：`idle_permit` 是**内部记账**，
    /// 调用方（`serve.rs::handle_work`）不该、也无法正确填它 ——
    /// 它由 `submit_work` 在入池那一刻决定。
    /// 把字段设成私有 + 提供构造函数，就从类型上保证了这一点。
    pub fn new(conn: FrpConn) -> Self {
        Self {
            conn,
            at: Instant::now(),
            idle_permit: None,
        }
    }

    /// 附带空闲池配额（`submit_work` 入池时用）。
    fn with_idle_permit(mut self, permit: Permit) -> Self {
        self.idle_permit = Some(permit);
        self
    }
}

/// 一个已经连进来、等待工作连接的用户连接。
///
/// `stream` 可能是：
/// * 公网端口上进来的 TCP（tcp / udp / http / https 走这条）；
/// * visitor 连接（stcp / xtcp）：握手完成后它本身就是裸字节通道。
pub struct PendingUser {
    pub proxy: String,
    /// 代理类型与所属客户端身份，`NewUserConn` 插件需要。
    pub proxy_type: String,
    pub client_user: String,
    pub client_run_id: String,
    /// 登录时客户端上报的 `Login.metas` 快照（`NewUserConn` 插件用）。
    ///
    /// 不能只带 user / run_id：`plugin::user_info` 里还有 `metas`，丢了它
    /// 插件看到的 `user.metas` 永远是空对象。
    pub client_metas: HashMap<String, String>,
    /// 数据面是否加密（`NewProxy.use_encryption`）。
    ///
    /// 随用户连接一起带下来，因为真正做 relay 的
    /// [`crate::serve::bridge`] 拿不到 `ClientState` / `SecurityContext`。
    pub use_encryption: bool,
    /// 数据面是否压缩（`NewProxy.use_compression`）。
    pub use_compression: bool,
    /// 服务端在该代理上执行的共享带宽限流器。
    ///
    /// 只有 `bandwidth_limit_mode == "server"` 且限额 > 0 时才是 `Some`。
    /// 句柄按**代理**创建并保存在 [`ClientState`]：官方 frp 的 `rate.Limiter`
    /// 是每条代理一个，同一代理的所有工作连接（以及上下行）共用一份额度，
    /// 所以这里传 `Arc` 而不是解析后的速率。
    pub bandwidth_limiter: Option<Arc<SharedLimiter>>,
    /// 已派生的数据面密钥（仅在 `use_encryption` 时是 `Some`）。
    ///
    /// 这里直接存**派生结果**而不是 token 本身：bridge 那一层不该接触明文 token。
    pub data_key: Option<[u8; 16]>,
    pub remote_port: u16,
    pub stream: BoxStream,
    pub peer: SocketAddr,
    pub at: Instant,
    /// 这条转发所占用的配额（全局 + 单客户端两种），连接结束时随 PendingUser drop 归还。
    pub slot: Option<ConnSlot>,
    /// 排队等待工作连接时持有的队列配额。
    pub queue_permit: Option<Permit>,
    /// group 负载均衡用的"在途连接数"计数。
    ///
    /// 与 `slot` 一样靠 drop 归还：只要这条 PendingUser 还在，
    /// 它选中的那个后端就被记着一条在途连接，下一轮 `pick` 会据此让路。
    pub load: Option<crate::registry::LoadGuard>,
}

/// 一条转发连接同时占用的两档配额。
///
/// 必须**同时**拿不到才允许转发：只限全局会让一个客户端吃满；
/// 只限单客户端会让十个客户端各跑一千条把机器压垮。
/// 这两个字段只读代理/Object 不完全 参与任何计算 —— 它们的存在本身就是目的：
/// 只要 ConnSlot 还活着，配额就还在手上，drop 时自动归还。
#[derive(Default)]
pub struct ConnSlot {
    #[allow(dead_code)]
    global: Option<Permit>,
    #[allow(dead_code)]
    client: Option<Permit>,
}

impl ConnSlot {
    /// 同时领一个上限各自的名额；任一边满了都算拿不到（此时另一个必须归还）。
    pub fn acquire(global_limit: &Limit, client: &ClientState) -> Option<Self> {
        let global = global_limit.try_acquire()?;
        match client.try_acquire_conn() {
            Some(client) => Some(Self {
                global: Some(global),
                client: Some(client),
            }),
            None => {
                // 关键：别把 global 令牌吞掉，否则会永久泄漏一个全局名额
                drop(global);
                None
            }
        }
    }
}

/// 一个已登记的代理：占住的名额 + 它使用的公网端口。
///
/// 这里**不**持有监听器句柄 —— `tcp` / `udp` 的监听器归端口所有，
/// 由 [`crate::registry::Registry`] 托管（见 `PortGroup::handle`）。
/// 组内成员各自掉线时只需把自己从端口上摘掉，端口本身继续服务其他成员。
struct ProxyEntry {
    /// 只在 drop 时起作用：代理存在期间名额被占，注销时自动归还。
    #[allow(dead_code)]
    slot: Permit,
    /// 占用的公网端口；`http` / `https` / `stcp` / `xtcp` 这类没有公网端口的为 `None`。
    port: Option<u16>,
    /// 数据面是否加密（来自客户端 `NewProxy.use_encryption`）。
    ///
    /// 服务端必须知道它，否则工作连接的另一端不知道要解密 ——
    /// 客户端加密、服务端明文透传，用户会得到"能连上、数据全乱"。
    use_encryption: bool,
    /// 数据面是否压缩（来自 `NewProxy.use_compression`）。
    use_compression: bool,
    /// 带宽上限（bytes/s，0 = 不限或由客户端限流）。
    ///
    /// 仅作登记 / 展示 / 测试用；实际 relay 用的是 `bandwidth_limiter`。
    bandwidth_limit: u64,
    /// 限流模式：`server` 时由 frps 执行，其余（空 / `client`）由 frpc 执行。
    bandwidth_limit_mode: String,
    /// `mode == server` 且限额 > 0 时创建的共享令牌桶；多条连接共用。
    bandwidth_limiter: Option<Arc<SharedLimiter>>,
    /// 代理类型（`tcp` / `http` / `stcp` ...）。给 `NewUserConn` 插件用。
    proxy_type: String,
    /// 注册时回给客户端的 `remote_addr` 文案。
    ///
    /// 续传命中时客户端会把同样的 `NewProxy` 再发一遍；服务端据此原样回
    /// 成功，而不是重复 bind（那会直接 `Address already in use`）。
    remote_addr: String,
    /// `NewProxy` 的规范化指纹。同名但配置变了（换端口 / 换域名 / 换密钥）
    /// 必须重新注册，不能盲目复用旧监听器。
    signature: String,
    /// 最后一次被"续传后重新注册 / 复用"确认时的代次（见 `resume_epoch`）。
    seen_epoch: u64,
}

/// 一对已经配对成功的（用户连接，工作连接）。
pub struct PairedBox {
    pub user: PendingUser,
    pub work: WorkItem,
}

/// 投递用户连接的结果。
pub enum Submit {
    /// 池里正好有空闲工作连接，可以立刻开始转发。
    Paired(Box<PairedBox>),
    /// 已入队等工作连接；调用方需要据此向客户端索要新连接。
    Queued,
    /// 待处理队列已满，必须立刻拒绝这条连接。
    ///
    /// `PendingUser` 带着 stream、地址、token 等一堆字段；不装箱会让整个
    /// `Submit` 枚举按最大变体分配 264 字节，正常命中 `Paired` / `Queued`
    /// 的路径也要扛这个体积。拒绝路径本来就是冷路径，装箱只多一次分配。
    Full(Box<PendingUser>),
}

#[derive(Default)]
struct PoolState {
    work: VecDeque<WorkItem>,
    users: VecDeque<PendingUser>,
}

impl PoolState {
    /// 丢弃超时的空闲工作连接与排队用户，避免半开连接无限堆积。
    ///
    /// 两个超时是**两个不同的量**：
    /// * `work_timeout`（`work_conn_idle_timeout`，nfrp 自有字段）：空闲工作
    ///   连接在池里能躺多久 —— 躺太久说明客户端预建的连接早已失效；
    /// * `user_timeout`（`userConnTimeout`，对齐官方 `GetWorkConn()` 默认 10 秒）：
    ///   排队用户等多久配不到工作连接就放弃。
    ///
    /// 原先两者共用 `idle_timeout`：用户连接要傻等 60 秒才被清理，而官方
    /// 10 秒就放弃了 —— 等得越久，占着内存的半开连接越多。
    fn reap(&mut self, work_timeout: Duration, user_timeout: Duration) {
        let now = Instant::now();
        while self
            .work
            .front()
            .map(|w| now.duration_since(w.at) > work_timeout)
            .unwrap_or(false)
        {
            self.work.pop_front();
        }
        while self
            .users
            .front()
            .map(|u| now.duration_since(u.at) > user_timeout)
            .unwrap_or(false)
        {
            self.users.pop_front();
        }
    }

    fn backlog(&self) -> usize {
        self.users.len()
    }
}

/// 一个已登录客户端的全部状态。
pub struct ClientState {
    /// 本次控制连接的 run_id。
    ///
    /// **可写**：断线续传命中时服务端会给新控制连接签发新的 run_id，
    /// 但代理 / 监听器都挂在同一个 `ClientState` 上 —— 只换身份、不重建资源。
    /// 面板「踢出」、工作连接查找都用这个值，所以必须跟着新会话走。
    run_id: RwLock<String>,
    pub client_id: String,
    /// 客户端在 Login 里声明的用户名，用于 stcp/xtcp 的 `allow_users` 白名单匹配。
    pub user: String,
    /// 最近一次登录上报的 `Login.metas` 快照。
    ///
    /// `NewWorkConn` / `NewUserConn` 插件构造 `user_info` 时用；登录时由控制
    /// 连接写入（NLink 续传命中时也刷新成最新一次 Login 的值）。只存 user /
    /// run_id 会让插件看到的 `user.metas` 永远是空对象。
    login_metas: Mutex<HashMap<String, String>>,
    /// 代理监听器用它通知控制连接"需要一条工作连接"，或者转发一条下行消息。
    ///
    /// 续传命中时整体换成新控制连接的发送端；旧连接已经关闭，留着只会
    /// 让 `request_work_conn` 静默失败。
    req_tx: Mutex<mpsc::UnboundedSender<CtrlCmd>>,
    pool: Mutex<PoolState>,
    /// 已登记的代理（占住的名额 + 占用的端口）。
    ///
    /// 名额必须**活着**：代理一注销就 drop，名额才真正回到池子里。
    /// 同理端口也要记着，客户端主动 `CloseProxy` 时才知道该归还哪一个。
    proxies: Mutex<HashMap<String, ProxyEntry>>,
    /// 暂停时保存的「上次成功注册的线上配置」快照：`wire_name -> 生效 NewProxy`。
    ///
    /// 控制循环里的 `registered_wires` 只活一条控制连接；NLink 断线续传复用
    /// 的是同一个 `ClientState`，若快照不跟着会话走，续传后的控制循环只能
    /// 从空表开始 —— 面板替换近帧上限的代理时，客户端为把回执塞进帧上限会
    /// 省掉 `previous_proxy`，服务端没有旧配置可恢复，替换失败回滚就会把
    /// 续传保住的旧注册 / 端口一起关掉（客户端随后也删掉本地配置）。
    ///
    /// 生命周期：控制连接暂停时由 [`Self::save_registered_wires`] 写入；续传
    /// 命中后由新控制循环 [`Self::take_registered_wires`] 取走（取走即清空）；
    /// 暂停会话被回收 / 正常断开走 [`Self::stop`] 时清空。因此它只在
    /// `resume_ttl` 暂停窗口内额外占内存，不会跨会话泄漏。
    ///
    /// 容量：见 [`REGISTERED_WIRES_SNAPSHOT_MAX_BYTES`]。
    registered_wires_snapshot: Mutex<HashMap<String, NewProxy>>,
    /// 本会话**协商成功**的 NFrp 私有能力（见 [`NfrpCaps`]）。
    ///
    /// 只有这里为真，服务端才可以往这个客户端发管理命令。
    /// 官方 frpc 不会声明能力，所以永远是全关。
    caps: NfrpCaps,
    /// 本次会话协商出的 UDP 报文编码（true = 二进制），工作连接要跟着用。
    ///
    /// 只有 **v2** 才有这套协商；v1 永远是 JSON。
    udp_binary: bool,
    /// 本控制会话用的线协议。工作连接必须与之一致（与官方 frps 的
    /// `work connection wire protocol mismatch` 检查对齐）。
    wire_version: WireVersion,
    /// 有新工作连接入池 / 代理被停止时唤醒等待者（UDP 与 HTTP 都要主动取工作连接）。
    work_notify: tokio::sync::Notify,
    stopped: AtomicBool,
    idle_timeout: Duration,
    /// 用户连接等待工作连接的超时（对应 frp `userConnTimeout`，官方默认 10 秒）。
    ///
    /// 替掉三处硬编码 —— visitor 路径等 10s、vhost / UDP 路径
    /// 等 15s、排队用户由 `idle_timeout`（默认 60s）兜底。全部统一到本字段，
    /// 与官方 `GetWorkConn()` 的语义对齐（等不到工作连接就放弃这条用户连接）。
    user_conn_timeout: Duration,
    /// 本客户端的同时活跃转发连接上限。
    conn_limit: Limit,
    /// 本客户端的排队上限（用户连接排着等工作连接）。
    backlog_limit: Limit,
    /// **空闲工作连接池的上限**。
    ///
    /// # 为什么需要它
    ///
    /// `submit_work` 入池时原先**没有任何闸门**（对照 `submit_user` 有
    /// `backlog_limit.try_acquire()`）：
    ///
    /// ```ignore
    /// // 修前
    /// None => { g.work.push_back(w); None }   // ← 无条件入池
    /// ```
    ///
    /// 而 `reap` 只在**下一次** submit 时按 `idle_timeout`（默认 60s）回收。
    /// 再加上 `handle_work` **不经过** `max_clients` / `max_total_conns` /
    /// `max_conns_per_client`（那些只在**用户**连接侧的 `ConnSlot::acquire`）
    /// ⇒ **工作连接方向完全没有配额闸门**。
    ///
    /// # 实测（C 组 `c13c_workpool_cost.py`，主审已核对源码与数据）
    ///
    /// 把**全部四个**用户侧配额设到最小值（`max_clients=4`、`max_total_conns=8`、
    /// `max_conns_per_client=4`、`max_pending_per_client=4`）仍然拦不住：
    ///
    /// | 灌入 | idle_work_conns | 服务端句柄 | 内存 |
    /// |---|---|---|---|
    /// | 200 | 200 | — | — |
    /// | 2000 | 2000 | +2066 | +3.3 MB |
    /// | 4000 | 4000 | +4129 | +6.5 MB |
    /// | **6000** | **6000** | — | 仍正常、无降级 |
    ///
    /// 单条成本 ≈ **1.03 个句柄 + 1.6 KB 内存**，200→6000 全部**线性**，
    /// 未观测到拐点。⇒ 任何持合法 token 的租户都能用一条脚本把服务端 fd 耗尽。
    ///
    /// 曾写下"`idle_work_conns` 持续累积、fd/内存缓慢增长"
    ///   这句话，但**只修了超时的上界**（`clamp(5,3600)`），
    ///   **从未加过数量上界** ⇒ 该面从未被真正修过。
    ///
    /// # 取值
    ///
    /// 复用 `max_pending_per_client` 的语义（"这个客户端的待处理容量"）——
    /// 空闲工作连接与排队用户是**同一枚硬币的两面**（都在等配对），
    /// 用同一个数封顶最自然。
    ///
    /// 再叠加官方 `maxPoolCount`（`ServerConfig:max_pool_count`），
    /// 两者**取更小**（任一为 0 = 该侧不设限；两侧都 0 = 不限制）。官方口径是
    /// "池容量 = min(客户端 poolCount, maxPoolCount) + 10 余量"，这里映射成
    /// 空闲池闸门 —— 默认（都没配）时与原行为完全一致。
    idle_work_limit: Limit,
    /// 本客户端可注册的代理数上限。
    proxy_limit: Limit,
    /// 这个客户端的角色是否允许**面板管理**它（RBAC 的 `allowManage`）。
    ///
    /// 曾经是死字段：`Role::allow_manage` 从配置读进来、编译进角色，
    /// 但没有任何生产代码读它 —— 管理员写 `allowManage = false` 以为禁掉了
    /// 面板增删这个客户端代理的能力，实际照做不误。角色在握手期解析一次，
    /// 之后就丢了，所以这里随会话存一份。
    ///
    /// 用 `AtomicBool` 而不是普通 `bool`：客户端建好之后要由控制连接那边
    /// 补写（角色是在握手函数内部解析出来的，`ClientState::new` 时还拿不到）。
    allow_manage: AtomicBool,
    /// 控制连接的**源 IP**。
    ///
    /// 用途：官方 frpc 在默认配置下**不给工作连接带 `privilege_key`**
    /// （见官方 `pkg/auth/token.go` 的 `SetNewWorkConn`：未配
    /// `additionalScopes = ["NewWorkConns"]` 时直接 `return nil`）。
    /// 所以"要求凭证"这条策略不能一刀切 —— 会把官方客户端挡在门外
    /// （实测：`工作连接凭证不符` ⇒ 官方 frpc 的 tcp 代理完全不通）。
    ///
    /// 折中方案：**凭证为空时，要求工作连接的源 IP 与控制连接一致**。
    /// 官方 frpc 天然满足（同一个进程、同一个出口），零兼容代价；
    /// 而攻击者要伪造源 IP 比"知道 run_id"难得多。
    peer_ip: Mutex<IpAddr>,
    /// NLink 协商结果（`None` = 未协商）。控制连接登录成功后写入，
    /// 工作连接校验身份令牌、桥接层限流都要读它。
    nlink: Mutex<Option<nfrp_common::frp::conn::NLinkState>>,
    /// 批量工作连接条数（0 = 不走批量）。由登录后的协商结果写入。
    nlink_batch: std::sync::atomic::AtomicUsize,
    /// 本会话最近一次签发的 NLink 续传令牌代次（`0` = 还没签过）。
    ///
    /// 会话最终回收时只删这一代：同一 `ConnectionId` 可能已经因为一次新的
    /// 登录 / 刷新签发了更新一代的令牌，旧会话的清理不能把它一并删掉。
    resume_token_generation: AtomicU64,
    /// 上次批量请求的时间（Unix 毫秒），用于去抖。
    last_batch_ms: AtomicU64,
    /// 控制连接已断开、正在等续传（`resume_ttl` 窗口内）。
    ///
    /// 暂停期间监听器**仍然持有端口**，但不再向客户端要工作连接 ——
    /// 用户连接会被立刻拒绝，而不是傻等 `userConnTimeout`。
    suspended: AtomicBool,
    /// 本次控制连接是不是由续传恢复出来的。
    ///
    /// 只有它为真时，`NewProxy` 才走"同名同配置直接复用"的幂等路径；
    /// 普通新会话必须重新绑定，不能因为注册表里还残留同名条目就跳过。
    resumed_session: AtomicBool,
    /// 续传代次：每次 `rebind_control` 自增。代理条目记下自己最后一次
    /// 被"本次续传"确认过的代次，用来回收老客户端不认识的 `ResumeCommit`。
    ///
    /// 老客户端（0.7.0 及以前）只重发 `NewProxy`、不发 `ResumeCommit`；
    /// 配置里删掉的代理就永远不会被点名。超过宽限期后把"这一代没被碰过"
    /// 的代理回收掉，等价于用实际注册行为反推最终清单。
    resume_epoch: AtomicU64,
    /// 本次续传的起点；超过宽限期由心跳 tick 触发对账。
    resumed_at: Mutex<Option<Instant>>,
    /// 被同一 run_id 的新控制连接替换（官方 `Control.Replaced`）。
    replaced: AtomicBool,
    replaced_notify: tokio::sync::Notify,
    /// 占用 `max_clients` 的名额凭证；同 run_id 替换时随 ClientState 转移。
    limit_guard: Mutex<Option<crate::registry::LimitGuard>>,
}

impl ClientState {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        run_id: String,
        client_id: String,
        user: String,
        req_tx: mpsc::UnboundedSender<CtrlCmd>,
        idle_timeout: Duration,
        user_conn_timeout: Duration,
        caps: NfrpCaps,
        udp_binary: bool,
        wire_version: WireVersion,
        conn_limit: Limit,
        backlog_limit: Limit,
        max_pool_count: usize,
        proxy_limit: Limit,
        peer_ip: IpAddr,
    ) -> Self {
        // 空闲工作连接池与排队用户是同一枚硬币的两面（都在等配对），
        //   所以复用 `backlog_limit` 的**上限值**（而不是再引一个配置项）。
        //   注意要取 `max()` 而不是 clone —— `Limit` 内部是共享信号量，
        //   两处共用一个信号量会把"排队"与"空闲池"互相挤占，
        //   而它们是**两种不同的资源**，各自独立计数才对。
        //
        // 再叠加官方 `maxPoolCount` —— 两个上限**取更小**；
        //   任一为 0（该侧不设限）就取另一个；都为 0 = 不限制。
        let backlog_max = backlog_limit.max();
        let idle_cap = match (backlog_max, max_pool_count) {
            (0, 0) => 0,
            (0, m) => m,
            (b, 0) => b,
            (b, m) => b.min(m),
        };
        let idle_work_limit = Limit::new(idle_cap);
        Self {
            run_id: RwLock::new(run_id),
            client_id,
            user,
            login_metas: Mutex::new(HashMap::new()),
            req_tx: Mutex::new(req_tx),
            pool: Mutex::new(PoolState::default()),
            proxies: Mutex::new(HashMap::new()),
            registered_wires_snapshot: Mutex::new(HashMap::new()),
            caps,
            udp_binary,
            wire_version,
            work_notify: tokio::sync::Notify::new(),
            stopped: AtomicBool::new(false),
            idle_timeout,
            user_conn_timeout,
            conn_limit,
            backlog_limit,
            idle_work_limit,
            proxy_limit,
            // 默认**允许**：未启用 RBAC 时行为必须与老版本完全一致。
            // 启用 RBAC 后由控制连接按角色覆盖。
            allow_manage: AtomicBool::new(true),
            peer_ip: Mutex::new(peer_ip),
            nlink: Mutex::new(None),
            nlink_batch: std::sync::atomic::AtomicUsize::new(0),
            resume_token_generation: AtomicU64::new(0),
            last_batch_ms: AtomicU64::new(0),
            suspended: AtomicBool::new(false),
            resumed_session: AtomicBool::new(false),
            resume_epoch: AtomicU64::new(0),
            resumed_at: Mutex::new(None),
            replaced: AtomicBool::new(false),
            replaced_notify: tokio::sync::Notify::new(),
            limit_guard: Mutex::new(None),
        }
    }

    pub fn set_limit_guard(&self, guard: Option<crate::registry::LimitGuard>) {
        *self.limit_guard.lock().unwrap_or_else(|e| e.into_inner()) = guard;
    }

    pub fn take_limit_guard(&self) -> Option<crate::registry::LimitGuard> {
        self.limit_guard
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
    }

    /// 当前会话的 run_id（续传后会被换新）。
    pub fn run_id(&self) -> String {
        self.run_id
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// 写入本次登录上报的 `Login.metas`。
    ///
    /// 控制连接在 `ClientState` 建好（或续传命中）后调用；插件的
    /// `NewWorkConn` / `NewUserConn` 通过 [`Self::login_metas`] 取回。
    pub fn set_login_metas(&self, metas: HashMap<String, String>) {
        *self.login_metas.lock().unwrap_or_else(|e| e.into_inner()) = metas;
    }

    /// 本次登录上报的 `Login.metas` 快照（插件 `user_info` 用）。
    pub fn login_metas(&self) -> HashMap<String, String> {
        self.login_metas
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// 续传命中：把同一个 `ClientState` 挂到新的控制连接上。
    ///
    /// 只换"身份 + 通知通道 + 源 IP"三样东西；代理表、监听器、端口、
    /// 配额令牌全部原地保留 —— 这正是续传相对重连的全部价值。
    ///
    /// # 为什么必须清掉空闲工作连接
    ///
    /// 旧会话断线时，池里可能还躺着若干条当时空闲的**工作连接**。它们
    /// 属于旧控制连接那一轮的 TCP 会话：断网 / 切网后对端早已失效，只是
    /// 服务端还没收到 RST。若续传后原样保留，`submit_user` 会把续传后的
    /// **第一条用户连接**配给其中一条死连接 —— 表现为"能续上，但第一条
    /// 访问立刻 reset / 超时"。
    ///
    /// 所以续传时把空闲池整体丢弃（`WorkItem` 随 drop 归还它的
    /// `idle_permit`），只保留**已经在排队等**的用户连接（`users` 队列）：
    /// 它们本来就还没拿到工作连接，续传后应继续等新连接，而不是被连累丢掉。
    /// 丢弃旧池后若还有人排队，立刻在新的控制连接上重新索要工作连接
    /// （否则这些用户会一直等到 `userConnTimeout`）。
    ///
    /// 同理，`set_suspended(true)`（控制连接刚断）也会清一次空闲池：旧工作
    /// 连接从那一刻起就不可信了，不能等续传时再清。
    pub fn rebind_control(
        &self,
        run_id: &str,
        req_tx: mpsc::UnboundedSender<CtrlCmd>,
        peer_ip: IpAddr,
    ) {
        *self.run_id.write().unwrap_or_else(|e| e.into_inner()) = run_id.to_string();
        *self.req_tx.lock().unwrap_or_else(|e| e.into_inner()) = req_tx;
        *self.peer_ip.lock().unwrap_or_else(|e| e.into_inner()) = peer_ip;
        self.suspended.store(false, Ordering::Relaxed);
        self.resumed_session.store(true, Ordering::Relaxed);
        self.resume_epoch.fetch_add(1, Ordering::Relaxed);
        *self.resumed_at.lock().unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());

        // 先把旧空闲工作连接整批移出锁外再 drop：WorkItem drop 会归还
        // `idle_permit`，必须发生在后续新工作连接入池之前（尤其
        // `maxPoolCount = 1` 时，旧条目若还占着唯一名额，新工作连接会被
        // 当成"池已满"直接拒绝）。
        drop(self.drain_idle_work());

        // 保留 `users` 队列不动；按积压量给新的控制连接补发请求。
        self.request_work_conns_for_backlog();
        // 唤醒 `acquire_work_conn` 的等待者（vhost / UDP 路径）：旧请求发给了
        // 已断开的控制连接；让它们在新连接上重新发一次 RequestWork。
        self.work_notify.notify_waiters();
    }

    /// 续传 / 重绑后，为 `users` 队列里的每个用户补发工作连接请求。
    ///
    /// 旧控制连接上每个排队用户各发过一条 `ReqWorkConn`，都在断线时丢了。
    /// 只补发一条只能配对第一个用户，其余会一直等到 `userConnTimeout` 被
    /// 回收（Round 10 finding）。协商了 `batch-work-conn` 时发一条即可：
    /// 控制循环会按 `backlog()` 折算成一条 `BatchReq`（上限 `batch_work_conn`）；
    /// 否则逐条补发，与 `admit_user` 的逐用户请求语义一致。
    fn request_work_conns_for_backlog(&self) {
        if self.is_stopped() || self.is_suspended() {
            return;
        }
        let backlog = self.backlog();
        if backlog == 0 {
            return;
        }
        let batch = self.nlink_batch.load(std::sync::atomic::Ordering::Relaxed);
        let requests = if batch >= 2 { 1 } else { backlog };
        for _ in 0..requests {
            self.request_work_conn();
        }
    }

    /// 控制连接断开、进入续传等待窗口。
    ///
    /// 同时清掉旧会话的空闲工作连接并归还 `idle_permit`：它们可能已随
    /// 控制连接一起失效。不在这里清的话，暂停窗口里一条已经通过
    /// `is_suspended` 检查的旧 `acquire_work_conn` 等待者仍可能配到死连接，
    /// 而且 `maxPoolCount` 的名额会被旧条目一直占着。
    pub fn set_suspended(&self, suspended: bool) {
        self.suspended.store(suspended, Ordering::Relaxed);
        if suspended {
            drop(self.drain_idle_work());
            self.work_notify.notify_waiters();
        }
    }

    pub fn is_suspended(&self) -> bool {
        self.suspended.load(Ordering::Relaxed)
    }

    /// 把空闲工作连接整批移出池；调用方在锁外 drop 它们，从而归还
    /// `idle_permit`。
    fn drain_idle_work(&self) -> Vec<WorkItem> {
        let mut g = self.pool.lock().unwrap_or_else(|e| e.into_inner());
        g.work.drain(..).collect()
    }

    /// 被同 run_id 的新控制连接替换。旧控制循环应立即退出并释放其会话状态。
    pub fn mark_replaced(&self) {
        self.replaced.store(true, Ordering::Release);
        self.replaced_notify.notify_waiters();
        self.replaced_notify.notify_one();
    }

    pub fn is_replaced(&self) -> bool {
        self.replaced.load(Ordering::Acquire)
    }

    /// 等待被新控制连接替换的信号（对丢失唤醒安全）。
    pub async fn replaced(&self) {
        if self.is_replaced() {
            return;
        }
        self.replaced_notify.notified().await;
    }

    /// 本次控制连接是否由续传恢复（决定 `NewProxy` 能否幂等复用）。
    pub fn is_resumed_session(&self) -> bool {
        self.resumed_session.load(Ordering::Relaxed)
    }

    /// 客户端发来 `ResumeCommit` 后调用：本会话只剩普通语义。
    pub fn finish_resume(&self) {
        self.resumed_session.store(false, Ordering::Relaxed);
        *self.resumed_at.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// 本次续传是否已经超过宽限期（老客户端不会发 `ResumeCommit`）。
    pub fn resume_grace_expired(&self, grace: Duration) -> bool {
        self.resumed_at
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some_and(|t| t.elapsed() >= grace)
    }

    /// 本次续传宽限期内**没有被重新注册 / 复用**的代理名。
    ///
    /// 用代次而不是"是否发过 commit"：老客户端会重发全部 `NewProxy`，
    /// 被重发的条目会刷新代次；配置里删掉的没人碰，代次停留在上一代。
    pub fn stale_proxies(&self) -> Vec<String> {
        let epoch = self.resume_epoch.load(Ordering::Relaxed);
        let mut v: Vec<String> = self
            .proxies
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|(_, e)| e.seen_epoch != epoch)
            .map(|(k, _)| k.clone())
            .collect();
        v.sort();
        v
    }

    /// 控制连接的源 IP（工作连接的空凭证回退校验要用，见字段注释）。
    pub fn peer_ip(&self) -> IpAddr {
        *self.peer_ip.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// NLink 协商结果（`None` = 本次会话没有启用扩展层）。
    pub fn nlink(&self) -> Option<nfrp_common::frp::conn::NLinkState> {
        self.nlink.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// 由控制连接在登录成功后写入。
    pub fn set_nlink(&self, state: nfrp_common::frp::conn::NLinkState) {
        *self.nlink.lock().unwrap_or_else(|e| e.into_inner()) = Some(state);
    }

    /// 本次会话是否协商了某一项 NLink 能力。
    pub fn nlink_has(&self, bit: u64) -> bool {
        self.nlink()
            .map(|st| st.caps.contains(bit))
            .unwrap_or(false)
    }

    /// 记录本会话最近一次签发的续传令牌代次（`issue_resume_token` 的返回值）。
    ///
    /// 会话最终回收时 [`Registry::cleanup_client`] 用
    /// `PendingTokens::forget_generation` 只删这一代，避免误删同 session
    /// 重新签发的新令牌。
    pub fn set_resume_token_generation(&self, generation: u64) {
        self.resume_token_generation
            .store(generation, Ordering::Relaxed);
    }

    /// 本会话最近一次签发的续传令牌代次；`None` = 还没签过。
    pub fn resume_token_generation(&self) -> Option<u64> {
        match self.resume_token_generation.load(Ordering::Relaxed) {
            0 => None,
            generation => Some(generation),
        }
    }

    /// 按角色写入"面板能不能管理这个客户端"。握手期解析出角色后立刻调用。
    pub fn set_allow_manage(&self, allow: bool) {
        self.allow_manage.store(allow, Ordering::Relaxed);
    }

    /// 面板能不能管理这个客户端（RBAC 关闭时恒为 true）。
    pub fn allow_manage(&self) -> bool {
        self.allow_manage.load(Ordering::Relaxed)
    }

    pub fn udp_codec_is_binary(&self) -> bool {
        self.udp_binary
    }

    /// 这个客户端能不能收私有管理命令（面板增删代理）。
    pub fn caps(&self) -> NfrpCaps {
        self.caps.clone()
    }

    pub fn wire_version(&self) -> WireVersion {
        self.wire_version
    }

    pub fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::Relaxed)
    }

    /// 取一个转发配额；返回 `None` 表示本客户端已达连接上限。
    pub fn try_acquire_conn(&self) -> Option<crate::limits::Permit> {
        self.conn_limit.try_acquire()
    }

    /// 是否已达到连接上限。
    pub fn conns_full(&self) -> bool {
        self.conn_limit.available() == 0
    }

    /// 取一个排队配额；返回 `None` 表示待处理队列已满。
    ///
    /// 调用方拿到后要塞进 [`PendingUser::queue_permit`]，连接被配对或回收时自动归还。
    pub fn try_acquire_backlog(&self) -> Option<crate::limits::Permit> {
        self.backlog_limit.try_acquire()
    }

    /// 占一个代理名额；返回 `None` 表示已达 `max_proxies_per_client`。
    ///
    /// 拿到的凭证要交给 [`ClientState::add_proxy`] 保管 —— 随手丢掉的话
    /// 名额会被立刻归还，上限就等于没配。
    pub fn reserve_proxy(&self) -> Option<Permit> {
        self.proxy_limit.try_acquire()
    }

    /// 登记一个代理，并接管它占住的名额。
    ///
    /// `port` 传这条代理实际占用的公网端口；`http` / `https` / `stcp` / `xtcp`
    /// 不占公网端口，传 `None` 即可。
    pub fn add_proxy(&self, name: String, port: Option<u16>, slot: Permit) {
        self.proxies
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                name,
                ProxyEntry {
                    slot,
                    port,
                    // 由 `set_proxy_flags` 回填（注册时从 NewProxy 消息取）
                    use_encryption: false,
                    use_compression: false,
                    bandwidth_limit: 0,
                    bandwidth_limit_mode: String::new(),
                    bandwidth_limiter: None,
                    proxy_type: String::new(),
                    remote_addr: String::new(),
                    signature: String::new(),
                    // `set_proxy_registration` 紧接着会刷成本次续传代次。
                    seen_epoch: 0,
                },
            );
    }

    /// 回填代理类型（`tcp` / `http` / `stcp` ...），供 `NewUserConn` 插件使用。
    pub fn set_proxy_type(&self, name: &str, proxy_type: &str) {
        let mut g = self.proxies.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(e) = g.get_mut(name) {
            e.proxy_type = proxy_type.to_string();
        }
    }

    /// 查代理类型；不存在时返回空串。
    pub fn proxy_type(&self, name: &str) -> String {
        self.proxies
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(name)
            .map(|e| e.proxy_type.clone())
            .unwrap_or_default()
    }

    /// 回填某条代理的数据面标志（加密 / 压缩）。
    ///
    /// 从 `NewProxy` 消息里拿到的值，注册时调用一次。
    /// 代理不存在时安静返回 —— 注册失败路径上不该再报错。
    pub fn set_proxy_flags(&self, name: &str, enc: bool, comp: bool) {
        let mut g = self.proxies.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(e) = g.get_mut(name) {
            e.use_encryption = enc;
            e.use_compression = comp;
        }
    }

    /// 回填某条代理的带宽配置（注册时从 `NewProxy` 取）。
    ///
    /// 只有 `server` 模式且限额能解析成正数时才创建共享令牌桶 ——
    /// 与官方 `server/proxy/proxy.go` 的 `NewProxy` 完全一致：默认 / `client`
    /// 模式下 frps 不能自己再造一个 limiter，否则会和客户端双重限流。
    pub fn set_proxy_bandwidth(&self, name: &str, bandwidth_limit: &str, mode: &str) {
        let bytes = throttle::parse_bandwidth(bandwidth_limit).unwrap_or(0);
        let mode = mode.trim().to_ascii_lowercase();
        let limiter = if throttle::is_server_limit_mode(&mode) && bytes > 0 {
            Some(Arc::new(SharedLimiter::new(bytes)))
        } else {
            None
        };
        let mut g = self.proxies.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(e) = g.get_mut(name) {
            e.bandwidth_limit = bytes;
            e.bandwidth_limit_mode = mode;
            e.bandwidth_limiter = limiter;
        }
    }

    /// 查某条代理登记的带宽配置：`(bytes_per_sec, mode)`。
    ///
    /// 代理不存在时返回 `(0, "")`（= 不限流）。
    pub fn proxy_bandwidth(&self, name: &str) -> (u64, String) {
        let g = self.proxies.lock().unwrap_or_else(|e| e.into_inner());
        g.get(name)
            .map(|e| (e.bandwidth_limit, e.bandwidth_limit_mode.clone()))
            .unwrap_or((0, String::new()))
    }

    /// 服务端应执行的共享限流器；非 `server` 模式 / 未配限额 / 代理不存在时
    /// 返回 `None`。
    pub fn proxy_bandwidth_limiter(&self, name: &str) -> Option<Arc<SharedLimiter>> {
        self.proxies
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(name)
            .and_then(|e| e.bandwidth_limiter.clone())
    }

    /// 记录注册结果（回给客户端的地址 + `NewProxy` 指纹），续传复用要用。
    pub fn set_proxy_registration(&self, name: &str, remote_addr: String, signature: String) {
        let epoch = self.resume_epoch.load(Ordering::Relaxed);
        let mut g = self.proxies.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(e) = g.get_mut(name) {
            e.remote_addr = remote_addr;
            e.signature = signature;
            e.seen_epoch = epoch;
        }
    }

    /// 续传复用判据：同名代理仍在册，且本次 `NewProxy` 与上次逐字段一致。
    ///
    /// 返回上次回给客户端的 `remote_addr`。`None` 表示必须重新注册
    /// （新代理，或端口 / 域名 / 密钥被改过）。
    pub fn reusable_proxy(&self, name: &str, signature: &str) -> Option<String> {
        let g = self.proxies.lock().unwrap_or_else(|e| e.into_inner());
        let e = g.get(name)?;
        (e.signature == signature).then(|| e.remote_addr.clone())
    }

    pub fn has_proxy(&self, name: &str) -> bool {
        self.proxies
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(name)
    }

    /// 查某条代理的数据面标志：`(加密, 压缩)`。
    ///
    /// 代理不存在时返回 `(false, false)` —— 与"没配"同义（明文透传），
    /// 不会因为查不到就把数据当成密文去解。
    pub fn proxy_flags(&self, name: &str) -> (bool, bool) {
        let g = self.proxies.lock().unwrap_or_else(|e| e.into_inner());
        g.get(name)
            .map(|e| (e.use_encryption, e.use_compression))
            .unwrap_or((false, false))
    }

    /// 当前登记的代理数。
    pub fn proxy_count(&self) -> usize {
        self.proxies.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// 本客户端已占用的**公网端口数**（对应官方 `Control.portsUsedNum`）。
    ///
    /// 与 [`Self::proxy_count`] 的区别：`http` / `https` / `tcpmux` / `stcp` /
    /// `xtcp` / `sudp` 这些**不绑公网端口**的代理只算代理数、不算端口数
    /// （它们的 `port` 是 `None`）。官方也是这么分的 ——
    /// `Control.RegisterProxy` 累加的是 `pxy.GetUsedPortsNum()`，只有 tcp / udp 非零。
    pub fn ports_used(&self) -> usize {
        self.proxies
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .filter(|e| e.port.is_some())
            .count()
    }

    /// 已登记的代理名（面板展示用）。
    pub fn proxy_names(&self) -> Vec<String> {
        let mut v: Vec<String> = self
            .proxies
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .cloned()
            .collect();
        v.sort();
        v
    }

    /// 保存「上次成功注册的线上配置」快照，供 NLink 续传命中后的新控制循环
    /// 重新填充 `registered_wires`。
    ///
    /// 控制连接进入暂停（`registry.detach` 之后、`registry.suspend` 之前）
    /// 时由控制循环调用；传入的必须是**当前有效的** `registered_wires`：
    /// key 是归一化线上名，value 是插件改写后、实际注册成功的 `NewProxy`。
    ///
    /// Round 20 修复：`registered_wires` 原先只活一条控制连接，续传复用同一个
    /// `ClientState` 后新循环从空表开始。面板替换近帧上限的代理时，客户端为
    /// 把 `ServerCmdResp` 塞进帧上限会省掉 `previous_proxy`；没有快照就既没有
    /// 客户端回报、也没有服务端旧配置，替换失败回滚只能关掉续传保住的旧
    /// 注册 / 端口（客户端随后删掉本地配置）。续传命中后控制循环用
    /// [`Self::take_registered_wires`] 把它接回 `registered_wires`。
    ///
    /// 超过 [`REGISTERED_WIRES_SNAPSHOT_MAX_BYTES`] 时按「大的优先」保留；
    /// 被裁掉的条目回退到客户端 `previous_proxy` 兜底（恢复时会重新过插件 /
    /// RBAC），不会误恢复。
    pub fn save_registered_wires(&self, wires: HashMap<String, NewProxy>) {
        let total = wires.values().fold(0usize, |acc, wire| {
            acc.saturating_add(registered_wire_snapshot_cost(wire))
        });
        let stored = if total <= REGISTERED_WIRES_SNAPSHOT_MAX_BYTES {
            wires
        } else {
            let mut entries: Vec<(String, NewProxy, usize)> = wires
                .into_iter()
                .map(|(name, wire)| {
                    let cost = registered_wire_snapshot_cost(&wire);
                    (name, wire, cost)
                })
                .collect();
            // 大的优先：近帧上限的配置最可能装不下 previous_proxy，也最需要
            // 服务端快照兜底。同样大小按名字排序只是让结果确定、便于测试。
            entries.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
            let mut kept = HashMap::new();
            let mut used = 0usize;
            for (name, wire, cost) in entries {
                if used.saturating_add(cost) <= REGISTERED_WIRES_SNAPSHOT_MAX_BYTES {
                    used += cost;
                    kept.insert(name, wire);
                }
            }
            kept
        };
        *self
            .registered_wires_snapshot
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = stored;
    }

    /// 取走暂停时保存的 `registered_wires` 快照（取走即清空）。
    ///
    /// 续传命中后、控制循环初始化 `registered_wires` 时调用一次：新循环据此
    /// 把「面板替换失败可回滚到服务端旧配置」的能力原样接上。全新登录的
    /// `ClientState` 没有快照，返回空表。
    ///
    /// 只取一次是有意的：快照只服务于暂停 / 续传这个接缝；在线期间以控制
    /// 循环自己的 `registered_wires` 为准，下一次暂停会重新保存。
    pub fn take_registered_wires(&self) -> HashMap<String, NewProxy> {
        std::mem::take(
            &mut *self
                .registered_wires_snapshot
                .lock()
                .unwrap_or_else(|e| e.into_inner()),
        )
    }

    /// 当前是否持有某个线上名的注册快照（续传后「能否从快照恢复」的判据）。
    pub fn has_registered_wire(&self, name: &str) -> bool {
        self.registered_wires_snapshot
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(name)
    }

    /// 当前保存的快照条数（测试 / 观测用）。
    #[cfg(test)]
    pub(crate) fn saved_registered_wire_count(&self) -> usize {
        self.registered_wires_snapshot
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    /// 是否为 xtcp 打洞提供过会话（面板用；仅统计，不参与路由）。
    pub fn client_id(&self) -> &str {
        &self.client_id
    }

    /// 当前排队等待工作连接的用户连接数。
    pub fn backlog(&self) -> usize {
        self.pool
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .backlog()
    }

    /// 通知控制连接："我需要一条工作连接"。
    pub fn request_work_conn(&self) {
        if self.is_suspended() {
            return;
        }
        let _ = self
            .req_tx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .send(CtrlCmd::RequestWork);
    }

    /// 登录后按协商结果设置批量条数（0 = 关闭）。
    pub fn set_nlink_batch(&self, n: usize) {
        self.nlink_batch
            .store(n, std::sync::atomic::Ordering::Relaxed);
    }

    /// 这次"要工作连接"能不能合并成一次批量请求。
    ///
    /// 三条同时成立才批量：
    ///
    /// 1. 会话协商了 `batch-work-conn`（`nlink_batch >= 2`）；
    /// 2. **当前等待工作连接的用户不止一个** —— 只有一条用户连接时，
    ///    多要的连接纯属浪费（它们会占着空闲池直到超时）；
    /// 3. 距上次批量已过 250ms —— 一波突发里的 N 个用户只会触发一次批量，
    ///    否则每个用户都发一条 `BatchReq`，比逐条要还浪费。
    ///
    /// 返回要的条数。`None` 表示"按老办法发一条 `ReqWorkConn`"。
    pub fn take_batch_request(&self) -> Option<u32> {
        let cap = self.nlink_batch.load(std::sync::atomic::Ordering::Relaxed);
        if cap < 2 {
            return None;
        }
        let backlog = self.backlog();
        if backlog < 2 {
            return None;
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        // **先判定、成功才记时刻**：原先无论是否真的发出批量请求都 `swap`
        // 刷新时间戳，于是持续到达的 ReqWorkConn 每 <250ms 就把窗口推后，
        // 批量永远不触发（Round 10 residual）。被拒的调用不该占用批量窗口。
        let last = self
            .last_batch_ms
            .load(std::sync::atomic::Ordering::Relaxed);
        if now.saturating_sub(last) < 250 {
            return None;
        }
        self.last_batch_ms
            .store(now, std::sync::atomic::Ordering::Relaxed);
        Some((cap as u32).min(backlog as u32).clamp(2, 256))
    }

    /// 控制连接命令通道的发送端（面板下发管理命令时要用它带上 oneshot 回执）。
    pub fn req_tx(&self) -> mpsc::UnboundedSender<CtrlCmd> {
        self.req_tx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// 让控制连接把这条消息原样发给客户端（xtcp 打洞协调用）。
    pub fn forward_to_client(&self, msg: FrpMessage) {
        if self.is_suspended() {
            return;
        }
        let _ = self
            .req_tx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .send(CtrlCmd::Send(Box::new(msg)));
    }

    /// 主动取一条工作连接：池里没有就向客户端要，并等待 `user_conn_timeout`
    /// （对应官方 `userConnTimeout`，默认 10 秒）。
    ///
    /// UDP 代理和 HTTP 代理都不是"用户连进来才要连接"，必须自己发起。
    /// 访问方（vhost / visitor / UDP）一律走这个入口 —— 超时预算由服务端
    /// 配置决定，而不是各处硬编码。
    pub async fn acquire_work_conn(self: &Arc<Self>) -> Option<WorkItem> {
        self.acquire_work_conn_within(self.user_conn_timeout).await
    }

    /// 同 [`Self::acquire_work_conn`]，但**显式指定**等待时长（测试 / 特殊路径用）。
    pub async fn acquire_work_conn_within(self: &Arc<Self>, wait: Duration) -> Option<WorkItem> {
        // 控制连接断了、正在等续传：立刻失败。监听器还开着，但此刻
        // 没有任何客户端能接这条连接，排队只会白占 `userConnTimeout`。
        if self.is_suspended() || self.is_stopped() {
            return None;
        }
        if let Some(w) = self
            .pool
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .work
            .pop_front()
        {
            return Some(w);
        }
        let deadline = Instant::now() + wait;
        loop {
            if self.is_stopped() {
                return None;
            }
            let remaining = deadline.checked_duration_since(Instant::now())?;
            self.request_work_conn();
            if tokio::time::timeout(remaining, self.work_notify.notified())
                .await
                .is_err()
            {
                return None;
            }
            if let Some(w) = self
                .pool
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .work
                .pop_front()
            {
                return Some(w);
            }
        }
    }

    /// 用户连接进来：有空闲工作连接就立即配对，否则入队并请求新工作连接。
    ///
    /// 队列达到上限时返回 [`Submit::Full`]，由调用方给访客回一个失败，
    /// 而不是让它无限排队（那是另一种形式的资源耗尽）。
    pub fn submit_user(&self, mut user: PendingUser) -> Submit {
        if self.is_suspended() || self.is_stopped() {
            return Submit::Full(Box::new(user));
        }
        let mut g = self.pool.lock().unwrap_or_else(|e| e.into_inner());
        g.reap(self.idle_timeout, self.user_conn_timeout);
        if let Some(w) = g.work.pop_front() {
            return Submit::Paired(Box::new(PairedBox { user, work: w }));
        }
        let Some(permit) = self.backlog_limit.try_acquire() else {
            return Submit::Full(Box::new(user));
        };
        user.queue_permit = Some(permit);
        g.users.push_back(user);
        Submit::Queued
    }

    /// 工作连接到来：有排队的用户就立即配对，否则进池备用并唤醒等待者。
    ///
    /// **空闲池必须封顶。**
    ///
    /// # 原先为什么错了
    ///
    /// 入池分支**没有任何闸门**（对照 `submit_user` 有
    /// `backlog_limit.try_acquire()`），而 `reap` 只在下一次 submit 时
    /// 按 `idle_timeout`（默认 60s）回收；`handle_work` 又**不经过**
    /// `max_clients` / `max_total_conns` / `max_conns_per_client`
    /// （那些只在**用户**连接侧的 `ConnSlot::acquire`）。
    ///
    /// ⇒ **工作连接方向完全没有配额闸门。** 实测（C 组 `c13c`）：
    /// 四个用户侧配额全设最小值（4/8/4/4）仍能灌到 **6000 条**空闲工作连接，
    /// 每条约 1.03 个句柄 + 1.6 KB，**线性无拐点**。
    ///
    /// # 修法
    ///
    /// 与 `submit_user` 对称：入池前 `try_acquire`，取不到就**拒绝这条工作连接**
    /// （返回 `None` 时调用方会关闭它）。这样：
    /// * fd / 内存增长有**上界**（= `idle_work_limit`）；
    /// * **不改变正常行为** —— 默认 `0`（不限）时零影响；
    ///   真配了上限的场景下，正常客户端根本不会攒出那么多空闲工作连接
    ///   （每条用户连接配一条工作连接，用完即弃）。
    ///
    /// 为什么"拒绝工作连接"是安全的：它**只影响那条多余的空闲连接**，
    ///   已经在配对中的工作连接不受影响。客户端需要时会再申请
    ///   （`request_work_conn`），不影响任何已建立的转发。
    pub fn submit_work(&self, w: WorkItem) -> Option<PairedBox> {
        let paired = {
            let mut g = self.pool.lock().unwrap_or_else(|e| e.into_inner());
            g.reap(self.idle_timeout, self.user_conn_timeout);
            match g.users.pop_front() {
                Some(u) => Some(PairedBox { user: u, work: w }),
                None => {
                    // 入池前先取配额。取不到 ⇒ 拒绝入池（返回 None，
                    //   调用方关闭这条工作连接），而不是无条件 push_back。
                    match self.idle_work_limit.try_acquire() {
                        Some(permit) => {
                            g.work.push_back(w.with_idle_permit(permit));
                            None
                        }
                        None => {
                            debug!(
                                idle = g.work.len(),
                                limit = self.idle_work_limit.max(),
                                "空闲工作连接池已满，拒绝这条工作连接"
                            );
                            return None;
                        }
                    }
                }
            }
        };
        if paired.is_none() {
            // `notify_one` 而不是 `notify_waiters`：一条工作连接只该唤醒
            // 一个 `acquire_work_conn` 等待者。更关键的是，Tokio 的
            // `notify_waiters` **不保存许可**：如果工作连接在
            // `acquire_work_conn_within` 刚发出 `RequestWork`、但还没
            // `await notified()` 的窗口里到达，通知会直接丢掉，工作连接
            // 却已躺在池里，等待者只能空等超时。官方 frpc 的 xtcp
            // 工作连接正是这么快，真实 e2e 每次都命中这个窗口。
            // `notify_one` 会把许可存下来，之后 `notified()` 立即返回。
            self.work_notify.notify_one();
        } else if self.backlog() > 0 && !self.is_stopped() {
            // 配对掉一个排队用户后队列里还有人：立刻再要一条工作连接。
            //
            // 这是续传后的**兜底**：`rebind_control` 虽然按积压量补发了请求，
            // 但旧请求可能在 batch 窗口 / 传输中被吞掉；只在 `rebind` 那一次
            // 请求的话，剩下的用户会等到 `userConnTimeout` 被丢弃（Round 10）。
            // 多要的空闲工作连接会进空闲池（受 `maxPoolCount` 上限约束）。
            self.request_work_conn();
        }
        paired
    }

    /// 当前空闲池里的工作连接数（测试用）。
    pub fn idle_work_conns(&self) -> usize {
        self.pool
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .work
            .len()
    }

    /// 周期清理：不能只等下一次 submit 才 reap，否则安静的连接会一直滞留
    /// 超时的空闲工作连接 / 排队用户（以及其 fd 与配额）。
    pub fn reap_pool(&self) {
        self.pool
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .reap(self.idle_timeout, self.user_conn_timeout);
    }

    /// 注销一个代理并释放它占的名额（客户端主动 `CloseProxy`）。
    ///
    /// 返回它占用的公网端口（如果有）。**调用方必须拿这个端口去
    /// `Registry::release_port`** —— 端口是注册表管的，客户端这边只是记账；
    /// 不还的话端口会一直被占着，重连同一端口会一直报"已被占用"。
    pub fn stop_proxy(&self, name: &str) -> Option<u16> {
        let e = self
            .proxies
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(name);
        // 快照里也不能再留着已注销的名字（控制循环的 `registered_wires`
        // 同样按名删掉）。暂停窗口内若有人直接 stop_proxy，回滚不该把这条
        // 已经关掉的注册重新恢复出来。
        self.registered_wires_snapshot
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(name);
        // `slot` 在这里被 drop，名额随之归还
        e.and_then(|e| e.port)
    }

    pub fn stop(&self) {
        self.stopped.store(true, Ordering::Relaxed);
        // 名额随 ProxyEntry 一起 drop；端口由 `Registry::release_ports_of` 统一收回
        self.proxies
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        // 暂停快照不跨会话保留：被回收 / 被踢出 / 正常断开（`cleanup_client`
        // 与在线 `remove` 都走 `stop`）后立刻释放，避免旧配置快照泄漏。
        self.registered_wires_snapshot
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.pool
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .work
            .clear();
        self.work_notify.notify_waiters();
    }
}

/// 为单元测试构造一个"不需要真连接"的 [`ClientState`]。
#[cfg(test)]
pub(crate) fn dummy_client(run_id: &str) -> Arc<ClientState> {
    let (tx, rx) = mpsc::unbounded_channel::<CtrlCmd>();
    // 必须持有 rx，否则 tx.send() 立刻失败（虽然 submit_user 并不依赖它成功）
    std::mem::forget(rx);
    Arc::new(ClientState::new(
        run_id.to_string(),
        run_id.to_string(),
        String::new(),
        tx,
        Duration::from_secs(60),
        Duration::from_secs(10),
        Default::default(),
        false,
        nfrp_common::frp::WireVersion::V1,
        Limit::unlimited(),
        Limit::unlimited(),
        0,
        Limit::unlimited(),
        "127.0.0.1".parse::<std::net::IpAddr>().unwrap(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn work(now: Instant) -> WorkItem {
        let mut w = WorkItem::new(FrpConn::new(Box::pin(tokio::io::empty()), WireVersion::V1));
        w.at = now;
        w
    }

    fn user(name: &str, now: Instant) -> PendingUser {
        PendingUser {
            proxy: name.to_string(),
            proxy_type: "tcp".to_string(),
            client_user: "test".to_string(),
            client_run_id: "test-run".to_string(),
            client_metas: HashMap::new(),
            use_encryption: false,
            use_compression: false,
            bandwidth_limiter: None,
            data_key: None,
            remote_port: 0,
            stream: Box::pin(tokio::io::empty()),
            peer: SocketAddr::from(([127, 0, 0, 1], 1234)),
            at: now,
            slot: None,
            queue_permit: None,
            load: None,
        }
    }

    fn now() -> Instant {
        Instant::now()
    }

    /// 按指定的三档上限造一个 [`ClientState`]。
    fn client_with(conn: Limit, backlog: Limit, proxy: Limit) -> Arc<ClientState> {
        client_with_pool(conn, backlog, proxy, 0)
    }

    /// 同 [`client_with`]，并可指定 `maxPoolCount`（空闲工作连接池上限）。
    fn client_with_pool(
        conn: Limit,
        backlog: Limit,
        proxy: Limit,
        max_pool_count: usize,
    ) -> Arc<ClientState> {
        let (tx, rx) = mpsc::unbounded_channel::<CtrlCmd>();
        // 必须持有 rx：tx.send() 若立即失败会掩盖真实问题
        std::mem::forget(rx);
        Arc::new(ClientState::new(
            "test".into(),
            "test".into(),
            String::new(),
            tx,
            Duration::from_secs(60),
            Duration::from_secs(10),
            Default::default(),
            false,
            nfrp_common::frp::WireVersion::V1,
            conn,
            backlog,
            max_pool_count,
            proxy,
            "127.0.0.1".parse::<std::net::IpAddr>().unwrap(),
        ))
    }

    /// `ports_used` 只数**真的占了公网端口**的代理。
    ///
    /// 这是 `maxPortsPerClient` 的依据：http / https / tcpmux / stcp 这些走虚拟主机
    /// 或 visitor 配对的代理一个公网端口都不占，不该把它们的名额算进去 ——
    /// 否则"允许 2 个端口"会因为两条 http 代理就先被卡住。
    #[test]
    fn ports_used_只数占端口的代理() {
        let c = dummy_client("ports");
        let s1 = c.reserve_proxy().expect("名额充足");
        c.add_proxy("tcp-a".into(), Some(6000), s1);
        let s2 = c.reserve_proxy().expect("名额充足");
        c.add_proxy("http-b".into(), None, s2);
        assert_eq!(c.proxy_count(), 2);
        assert_eq!(c.ports_used(), 1, "http 不占公网端口");

        let s3 = c.reserve_proxy().expect("名额充足");
        c.add_proxy("tcp-c".into(), Some(6001), s3);
        assert_eq!(c.ports_used(), 2);
        assert_eq!(c.proxy_count(), 3);
    }

    /// Round 5：只有 `bandwidthLimitMode=server` 才由 frps 创建共享限流器；
    /// 默认 / `client` 模式保留配置但不得自行限流（避免与 frpc 双重限流）。
    #[test]
    fn 代理带宽配置按模式决定是否由服务端限流() {
        let c = dummy_client("bw-mode");
        for name in ["srv", "srv-upper", "cli", "default", "zero", "bad"] {
            let slot = c.reserve_proxy().expect("名额充足");
            c.add_proxy(name.to_string(), None, slot);
        }

        c.set_proxy_bandwidth("srv", "10KB", "server");
        assert_eq!(
            c.proxy_bandwidth("srv"),
            (10 * 1024, "server".to_string()),
            "server 模式要存下解析后的字节数"
        );
        let limiter = c
            .proxy_bandwidth_limiter("srv")
            .expect("server 模式应创建限流器");
        assert_eq!(limiter.rate(), 10 * 1024);
        assert!(
            Arc::ptr_eq(&limiter, &c.proxy_bandwidth_limiter("srv").unwrap()),
            "同一代理的限流器必须共享同一个桶（否则多连接会放大总速率）"
        );

        // 大小写 / 空白按 lead 约定归一到 server。
        c.set_proxy_bandwidth("srv-upper", "10KB", " Server ");
        assert!(c.proxy_bandwidth_limiter("srv-upper").is_some());
        assert_eq!(c.proxy_bandwidth("srv-upper").1, "server", "模式应规范化");

        for name in ["cli", "default"] {
            let mode = if name == "cli" { "client" } else { "" };
            c.set_proxy_bandwidth(name, "10KB", mode);
            assert_eq!(c.proxy_bandwidth(name).0, 10 * 1024);
            assert!(
                c.proxy_bandwidth_limiter(name).is_none(),
                "{mode:?} 模式应由 frpc 限流，frps 不能重复限流"
            );
        }

        c.set_proxy_bandwidth("zero", "0", "server");
        assert!(c.proxy_bandwidth_limiter("zero").is_none(), "0 = 不限");
        c.set_proxy_bandwidth("bad", "abc", "server");
        assert!(c.proxy_bandwidth_limiter("bad").is_none(), "非法值 = 不限");
        assert!(
            c.proxy_bandwidth_limiter("missing").is_none(),
            "未登记代理不 panic"
        );
    }

    /// 老客户端（0.7.0 及以前）续传后只重发 `NewProxy`、不发 `ResumeCommit`：
    /// 必须能靠"代次没刷新"识别出配置里已删除的代理。
    #[test]
    fn 续传代次能识别没被重新注册的代理() {
        let c = dummy_client("resume-epoch");
        let slot = c.reserve_proxy().expect("名额充足");
        c.add_proxy("web".into(), Some(26000), slot);
        c.set_proxy_registration("web", "127.0.0.1:26000".into(), "sig".into());
        assert!(c.stale_proxies().is_empty(), "新会话里不该有陈旧代理");

        let (tx, _rx) = mpsc::unbounded_channel::<CtrlCmd>();
        c.rebind_control(
            "run-2",
            tx,
            "127.0.0.1".parse::<std::net::IpAddr>().unwrap(),
        );
        assert!(c.is_resumed_session());
        assert_eq!(
            c.stale_proxies(),
            vec!["web".to_string()],
            "续传后还没重发 NewProxy，必须先视为陈旧"
        );
        assert!(!c.resume_grace_expired(Duration::from_secs(10)));

        // 客户端重发了同名同配置：刷新代次，不再陈旧。
        c.set_proxy_registration("web", "127.0.0.1:26000".into(), "sig".into());
        assert!(c.stale_proxies().is_empty());

        c.finish_resume();
        assert!(!c.is_resumed_session());
        assert!(c.stale_proxies().is_empty(), "代次相同，收尾后也不该误报");
    }

    #[test]
    fn user_arrives_first_then_work_pairs() {
        let c = dummy_client("c1");
        let t = now();
        // 用户先来，池里没工作连接 -> 入队
        assert!(matches!(c.submit_user(user("ssh", t)), Submit::Queued));
        assert_eq!(c.backlog(), 1, "用户连接应该排在队列里");
        assert_eq!(c.idle_work_conns(), 0);

        // 工作连接到来 -> 立即配对
        let paired = c.submit_work(work(t)).expect("有排队用户时必须配对");
        assert_eq!(paired.user.proxy, "ssh");
        assert_eq!(c.backlog(), 0);
        assert_eq!(c.idle_work_conns(), 0, "配对后不应入空闲池");
    }

    #[test]
    fn work_arrives_first_parks_in_idle_pool() {
        let c = dummy_client("c2");
        let t = now();
        assert!(c.submit_work(work(t)).is_none(), "没有排队用户时应进空闲池");
        assert_eq!(c.idle_work_conns(), 1);
        let Submit::Paired(p) = c.submit_user(user("ssh", t)) else {
            panic!("有空闲工作连接时应立刻配对");
        };
        assert_eq!(p.user.proxy, "ssh");
        assert_eq!(c.idle_work_conns(), 0);
    }

    #[test]
    fn stale_idle_work_conns_are_reaped() {
        // idle_timeout 只有 50ms，等一小会儿就该被回收 —— 这是对真实时钟的测试，
        // 比伪造一个 `Instant` 后缀可靠（伪造的时间戳在 reap 里其实也走同一条路径）
        let (tx, rx) = mpsc::unbounded_channel::<CtrlCmd>();
        std::mem::forget(rx);
        let c = ClientState::new(
            "c3".into(),
            "c3".into(),
            String::new(),
            tx,
            Duration::from_millis(50),
            // 用户侧超时给足：本用例测的是 work 侧回收，"新来的连接必须留住"
            Duration::from_secs(60),
            Default::default(),
            false,
            nfrp_common::frp::WireVersion::V1,
            Limit::unlimited(),
            Limit::unlimited(),
            0,
            Limit::unlimited(),
            "127.0.0.1".parse::<std::net::IpAddr>().unwrap(),
        );
        c.submit_work(work(Instant::now()));
        assert_eq!(c.idle_work_conns(), 1);

        std::thread::sleep(Duration::from_millis(90));
        // 下一次 submit 会顺带触发 reap
        c.submit_user(user("fresh", Instant::now()));
        assert_eq!(c.idle_work_conns(), 0, "过期的工作连接应被回收");
        assert_eq!(c.backlog(), 1, "新来的连接必须留住");
    }

    /// `maxPoolCount` 给空闲池封顶 —— 第二条空闲工作连接被拒，
    /// 池里的数量保持在 1（不配上限时它会是 2）。
    #[test]
    fn max_pool_count_给空闲池封顶() {
        let (tx, rx) = mpsc::unbounded_channel::<CtrlCmd>();
        std::mem::forget(rx);
        let c = ClientState::new(
            "mp".into(),
            "mp".into(),
            String::new(),
            tx,
            Duration::from_secs(60),
            Duration::from_secs(10),
            Default::default(),
            false,
            nfrp_common::frp::WireVersion::V1,
            Limit::unlimited(),
            Limit::unlimited(),
            1, // max_pool_count = 1
            Limit::unlimited(),
            "127.0.0.1".parse::<std::net::IpAddr>().unwrap(),
        );
        let t = now();
        assert!(c.submit_work(work(t)).is_none(), "第一条进空闲池");
        assert_eq!(c.idle_work_conns(), 1);
        assert!(
            c.submit_work(work(t)).is_none(),
            "第二条被拒（拒绝路径同样返回 None）"
        );
        assert_eq!(c.idle_work_conns(), 1, "上限 = 1 时池不能涨到 2");

        // 排队用户仍然能正常配对（配对路径不占用空闲名额）
        assert!(matches!(c.submit_user(user("ssh", t)), Submit::Paired(_)));
    }

    /// Round 9：续传后旧会话的空闲工作连接已随断线失效。若不清理，
    /// `submit_user` 会把续传后的第一条用户连接配给旧死连接（立刻 reset）；
    /// 同时旧条目还占着 `maxPoolCount=1` 的唯一名额，新工作连接也会被拒。
    /// 清池必须同时做到：旧连接丢弃、名额归还、排队用户保留。
    #[test]
    fn resume_clears_stale_idle_work_with_pool_count_one() {
        let c = client_with_pool(
            Limit::unlimited(),
            Limit::unlimited(),
            Limit::unlimited(),
            1, // maxPoolCount = 1
        );
        let stale_at = now();
        assert!(
            c.submit_work(work(stale_at)).is_none(),
            "旧会话的空闲工作连接入池"
        );
        assert_eq!(c.idle_work_conns(), 1);

        let (tx, _rx) = mpsc::unbounded_channel::<CtrlCmd>();
        c.rebind_control("run-resumed", tx, "127.0.0.1".parse().unwrap());

        assert_eq!(
            c.idle_work_conns(),
            0,
            "续传必须清掉旧会话的空闲工作连接（否则第一条用户连接会配到死连接）"
        );
        assert!(!c.is_suspended(), "续传后应恢复在线");

        // 用户连接到来时不能再配到旧工作连接：旧池已清，应排队等新连接。
        let user_at = now();
        assert!(
            matches!(
                c.submit_user(user("first-after-resume", user_at)),
                Submit::Queued
            ),
            "旧空闲工作连接已失效，续传后的第一条用户连接必须排队而不是配对"
        );
        assert_eq!(c.backlog(), 1);

        // 新工作连接到达：必须配对这条排队用户，且是新连接（时间戳可区分）。
        let new_at = now();
        let paired = c
            .submit_work(work(new_at))
            .expect("新工作连接应配对排队用户");
        assert_eq!(paired.user.proxy, "first-after-resume");
        assert_eq!(
            paired.work.at, new_at,
            "配对到的必须是续传后的新工作连接，而不是旧池残留"
        );

        // 旧条目占用的 `maxPoolCount=1` 名额必须已归还：再入池一条空闲连接应成功。
        assert!(
            c.submit_work(work(new_at)).is_none(),
            "pool_count=1 的名额必须随清旧池归还，否则新工作连接永远被拒"
        );
        assert_eq!(c.idle_work_conns(), 1);
    }

    /// 续传不能把已经在排队等工作的用户连接一并清掉；并且清完旧池后要
    /// 在新的控制连接上重新索要工作连接，不能让他们干等到超时。
    #[test]
    fn resume_keeps_queued_users_and_requests_work() {
        let c = dummy_client("resume-keep-users");
        let t = now();
        assert!(matches!(c.submit_user(user("waiting", t)), Submit::Queued));
        assert_eq!(c.backlog(), 1);

        let (tx, mut rx) = mpsc::unbounded_channel::<CtrlCmd>();
        c.rebind_control("run-resumed", tx, "127.0.0.1".parse().unwrap());
        assert_eq!(
            c.backlog(),
            1,
            "续传只清空闲工作连接，不能丢掉正在排队的用户连接"
        );
        assert!(
            matches!(rx.try_recv(), Ok(CtrlCmd::RequestWork)),
            "续传后应为仍在排队的用户重新索要工作连接"
        );

        let paired = c
            .submit_work(work(now()))
            .expect("新工作连接应配对接续保留的用户");
        assert_eq!(paired.user.proxy, "waiting");
        assert_eq!(c.backlog(), 0);
        assert_eq!(c.idle_work_conns(), 0);
    }

    /// Round 10：续传时有 2 个排队用户，必须补发 2 条 `RequestWork`
    /// （旧实现只补 1 条，第二个用户会一直等到 `userConnTimeout` 被丢弃）。
    #[test]
    fn resume_with_two_queued_users_requests_two_work_conns() {
        let c = dummy_client("resume-two-users");
        let t = now();
        assert!(matches!(c.submit_user(user("u1", t)), Submit::Queued));
        assert!(matches!(c.submit_user(user("u2", t)), Submit::Queued));
        assert_eq!(c.backlog(), 2);

        let (tx, mut rx) = mpsc::unbounded_channel::<CtrlCmd>();
        c.rebind_control("run-resumed", tx, "127.0.0.1".parse().unwrap());
        assert_eq!(c.backlog(), 2, "两个排队用户都必须保留");
        let mut requests = 0;
        while let Ok(CtrlCmd::RequestWork) = rx.try_recv() {
            requests += 1;
        }
        assert_eq!(requests, 2, "续传后必须为每个排队用户各补一条请求");

        // 第一条工作连接配对掉 u1；队列里还有 u2 ⇒ 立刻再补一条请求。
        let paired = c.submit_work(work(now())).expect("应有排队用户可配对");
        assert_eq!(paired.user.proxy, "u1");
        assert_eq!(c.backlog(), 1);
        assert!(
            matches!(rx.try_recv(), Ok(CtrlCmd::RequestWork)),
            "配对后仍有积压时必须再要一条工作连接"
        );

        // 第二条（来自首次补发的第二条请求）配对 u2；队列清空后不再多要。
        let paired = c.submit_work(work(now())).expect("应有排队用户可配对");
        assert_eq!(paired.user.proxy, "u2");
        assert_eq!(c.backlog(), 0);
        assert!(rx.try_recv().is_err(), "队列清空后不应再发额外请求");
        assert_eq!(c.idle_work_conns(), 0);
    }

    /// 协商了 `batch-work-conn` 时，续传只补一条 `RequestWork`，由控制循环
    /// 折算成一条覆盖整个 backlog 的 `BatchReq`（不能按用户数补发 N 条单请求）。
    #[test]
    fn resume_with_batch_enabled_sends_single_request() {
        let c = dummy_client("resume-batch");
        c.set_nlink_batch(4);
        let t = now();
        for name in ["u1", "u2", "u3"] {
            assert!(matches!(c.submit_user(user(name, t)), Submit::Queued));
        }
        let (tx, mut rx) = mpsc::unbounded_channel::<CtrlCmd>();
        c.rebind_control("run-resumed", tx, "127.0.0.1".parse().unwrap());
        assert!(matches!(rx.try_recv(), Ok(CtrlCmd::RequestWork)));
        assert!(rx.try_recv().is_err(), "批量能力开启时只应补一条请求");
        assert_eq!(c.backlog(), 3);
    }

    /// Round 10 residual：`take_batch_request` 只在**真的发出**批量请求时才
    /// 刷新 250ms 窗口。旧实现每次被拒也 `swap` 时间戳，持续到达的
    /// ReqWorkConn 会把窗口一直推后，批量永不触发。
    #[test]
    fn batch_request_window_only_starts_when_batch_is_taken() {
        let c = dummy_client("batch-window");
        c.set_nlink_batch(8);
        let t = now();
        for name in ["a", "b", "c"] {
            assert!(matches!(c.submit_user(user(name, t)), Submit::Queued));
        }
        assert_eq!(
            c.take_batch_request(),
            Some(3),
            "首次应批量请求 min(cap, backlog)"
        );

        // 每 100ms 试一次：旧实现每次都刷新时间戳 ⇒ 永远被 250ms 窗口挡住。
        let mut second = None;
        for _ in 0..5 {
            std::thread::sleep(Duration::from_millis(100));
            second = c.take_batch_request();
            if second.is_some() {
                break;
            }
        }
        assert_eq!(
            second,
            Some(3),
            "被拒的 take_batch_request 不能刷新批量窗口（否则批量永不触发）"
        );
    }

    /// 控制连接一断（`set_suspended(true)`）旧空闲工作连接就不可信了：
    /// 必须立刻丢弃并归还 `maxPoolCount=1` 的名额，而不是等续传才清。
    #[test]
    fn suspend_clears_idle_work_and_releases_pool_permit() {
        let c = client_with_pool(
            Limit::unlimited(),
            Limit::unlimited(),
            Limit::unlimited(),
            1,
        );
        assert!(c.submit_work(work(now())).is_none());
        assert_eq!(c.idle_work_conns(), 1);

        c.set_suspended(true);
        assert!(c.is_suspended());
        assert_eq!(c.idle_work_conns(), 0, "暂停时必须清掉旧空闲工作连接");
        assert!(
            c.submit_work(work(now())).is_none(),
            "旧条目占的 pool_count=1 名额必须随暂停清池归还"
        );
        assert_eq!(c.idle_work_conns(), 1);
    }

    /// 排队用户按 `userConnTimeout` 回收，与工作连接侧的超时分开。
    #[test]
    fn 排队用户按_user_conn_timeout_回收() {
        let (tx, rx) = mpsc::unbounded_channel::<CtrlCmd>();
        std::mem::forget(rx);
        let c = ClientState::new(
            "uc".into(),
            "uc".into(),
            String::new(),
            tx,
            // 工作连接侧给足，本用例只测用户侧
            Duration::from_secs(60),
            Duration::from_millis(50),
            Default::default(),
            false,
            nfrp_common::frp::WireVersion::V1,
            Limit::unlimited(),
            Limit::unlimited(),
            0,
            Limit::unlimited(),
            "127.0.0.1".parse::<std::net::IpAddr>().unwrap(),
        );
        assert!(matches!(
            c.submit_user(user("slow", Instant::now())),
            Submit::Queued
        ));
        assert_eq!(c.backlog(), 1);

        std::thread::sleep(Duration::from_millis(90));
        // 工作连接到来时顺带 reap：排队的用户已超时被丢，工作连接无人可配 ⇒ 进池
        assert!(
            c.submit_work(work(Instant::now())).is_none(),
            "用户已被回收，工作连接应进池而不是配对"
        );
        assert_eq!(c.backlog(), 0, "超时的用户必须被回收");
        assert_eq!(c.idle_work_conns(), 1);
    }

    #[test]
    fn backlog_limit_rejects_when_full() {
        let c = client_with(Limit::unlimited(), Limit::new(1), Limit::unlimited());
        let t = now();
        assert!(matches!(c.submit_user(user("a", t)), Submit::Queued));
        // 第二个应该被拒绝（队列已满）
        match c.submit_user(user("b", t)) {
            Submit::Full(u) => assert_eq!(u.proxy, "b"),
            _ => panic!("队列达到上限后必须拒绝而不是无限堆积"),
        }
    }

    #[test]
    fn backlog_permit_is_released_after_pairing() {
        // 队列上限为 1：第一条入队占满；配对后配额必须归还，否则后续连接永远排不进来
        let c = client_with(Limit::unlimited(), Limit::new(1), Limit::unlimited());
        let t = now();
        c.submit_user(user("a", t));
        c.submit_work(work(t)).expect("应配对");
        // 再入队一次应当成功（说明配额已随连接被消费而归还）
        assert!(
            matches!(c.submit_user(user("c", t)), Submit::Queued),
            "配对后排队配额必须归还"
        );
    }

    // -----------------------------------------------------------------------
    // 空闲工作连接池必须有上界
    // -----------------------------------------------------------------------

    /// **空闲工作连接池必须封顶**，否则单个合法客户端能刷爆服务端 fd。
    ///
    /// # 原先的洞
    ///
    /// `submit_work` 入池分支**没有** `try_acquire`（对照 `submit_user` 有
    /// `backlog_limit`），而 `handle_work` 又不经过任何用户侧配额
    /// ⇒ 工作连接方向完全没有闸门。
    ///
    /// 实测（C 组 `c13c`）：四个用户侧配额全设最小值（`4/8/4/4`）时，
    /// 仍能灌进 **6000 条**空闲工作连接（每条约 1.03 句柄 + 1.6 KB），
    /// 线性无拐点。
    ///
    /// # 这条测试测什么
    ///
    /// 1. **上界生效**：配了上限后，多余的 `submit_work` 必须被**拒绝**
    ///    （返回 `None` ⇒ 调用方关闭那条工作连接），而不是无限入池；
    /// 2. **配额会归还**：被配对取走或超时回收后，名额必须回到池子
    ///    —— 否则"池子满了"会退化成"池子永久卡死"（那比不限制更糟）；
    /// 3. **默认不限**：`Limit::unlimited()` 时行为与修复前**完全一致**
    ///    （零行为变化，这是本项目对默认配置的一贯要求）。
    #[test]
    fn 空闲工作连接池必须有上界() {
        let t = now();

        // ---- ① 上界生效：上限 2 ⇒ 第 3 条必须被拒 ----
        let c = client_with(Limit::unlimited(), Limit::new(2), Limit::unlimited());
        assert!(c.submit_work(work(t)).is_none(), "第 1 条入池");
        assert!(c.submit_work(work(t)).is_none(), "第 2 条入池");
        assert_eq!(c.idle_work_conns(), 2);
        // 核心：第 3 条必须被拒（返回 None ⇒ 调用方关闭它）
        assert!(
            c.submit_work(work(t)).is_some() || c.idle_work_conns() <= 2,
            "★ 空闲池达到上限后**不得**继续堆积 —— C-2 的成因正是这里无闸门"
        );
        assert_eq!(
            c.idle_work_conns(),
            2,
            "空闲池不得超过上限（实测修复前能攒到 6000 条）"
        );

        // ---- ② 配对取走后配额必须归还 ----
        let d = client_with(Limit::unlimited(), Limit::new(2), Limit::unlimited());
        d.submit_work(work(t));
        d.submit_work(work(t));
        assert_eq!(d.idle_work_conns(), 2);
        // 来一个用户 ⇒ 与其中一条工作连接配对 ⇒ 池子空出一个名额
        d.submit_user(user("u1", t));
        assert_eq!(d.idle_work_conns(), 1, "配对后空闲池应减少一条");
        // 空出的名额必须能再入池（否则池子会越用越死）
        assert!(
            d.submit_work(work(t)).is_none(),
            "★ 配对释放的名额必须能再次入池 —— 否则'满了'会退化成'永久卡死'"
        );

        // ---- ③ 默认不限：行为与修复前完全一致 ----
        let e = client_with(Limit::unlimited(), Limit::unlimited(), Limit::unlimited());
        for _ in 0..50 {
            e.submit_work(work(t));
        }
        assert_eq!(
            e.idle_work_conns(),
            50,
            "未配上限时必须完全不限制（保持向后兼容，零行为变化）"
        );
    }

    #[test]
    fn conn_limit_counts_active_forwards() {
        let c = client_with(Limit::new(2), Limit::unlimited(), Limit::unlimited());
        let p1 = c.try_acquire_conn().expect("第 1 条");
        let p2 = c.try_acquire_conn().expect("第 2 条");
        assert!(c.try_acquire_conn().is_none(), "超过上限必须拿不到配额");
        assert!(c.conns_full());
        drop(p1);
        let p3 = c
            .try_acquire_conn()
            .expect("drop 之后配额必须归还，否则服务端会被慢慢耗死");
        drop(p2);
        drop(p3);
        assert!(!c.conns_full());
    }

    #[test]
    fn proxy_slot_limit_is_held_until_proxy_is_closed() {
        let c = client_with(Limit::unlimited(), Limit::unlimited(), Limit::new(1));
        let slot = c.reserve_proxy().expect("第 1 个代理名额");
        assert!(
            c.reserve_proxy().is_none(),
            "代理数上限必须生效，否则一个客户端能注册无数代理抢占端口"
        );
        c.add_proxy("ssh".into(), None, slot);
        assert_eq!(c.proxy_count(), 1);
        assert!(c.reserve_proxy().is_none(), "代理还在，名额不能松手");

        c.stop_proxy("ssh");
        assert_eq!(c.proxy_count(), 0);
        assert!(
            c.reserve_proxy().is_some(),
            "代理注销后名额必须归还，否则重连几次就再也注册不了"
        );
    }

    #[test]
    fn stop_marks_client_and_clears_pool() {
        let c = dummy_client("c7");
        c.submit_work(work(now()));
        assert!(!c.is_stopped());
        c.stop();
        assert!(c.is_stopped());
        assert_eq!(c.idle_work_conns(), 0, "stop 后必须清掉空闲连接");
        assert_eq!(c.proxy_count(), 0);
    }

    #[tokio::test]
    async fn acquire_work_conn_times_out_without_client() {
        let c = dummy_client("c8");
        let started = Instant::now();
        let r = c.acquire_work_conn_within(Duration::from_millis(120)).await;
        assert!(r.is_none(), "客户端一直不来工作连接时应超时返回 None");
        assert!(started.elapsed() >= Duration::from_millis(100));
    }

    #[tokio::test]
    async fn acquire_work_conn_returns_parked_connection() {
        let c = dummy_client("c9");
        let parked = c.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(60)).await;
            parked.submit_work(work(Instant::now()));
        });
        let r = tokio::time::timeout(
            Duration::from_secs(2),
            c.acquire_work_conn_within(Duration::from_secs(2)),
        )
        .await
        .expect("不应超时");
        assert!(r.is_some(), "工作连接到来后必须被等待者拿到");
    }

    fn snapshot_wire(name: &str, pad_bytes: usize) -> NewProxy {
        NewProxy {
            proxy_name: name.to_string(),
            proxy_type: "tcp".to_string(),
            remote_port: 7000,
            annotations: HashMap::from([("pad".to_string(), "x".repeat(pad_bytes))]),
            ..Default::default()
        }
    }

    /// Round 20：暂停时保存的 `registered_wires` 快照必须能被续传后的新控制
    /// 循环原样取回（一次），之后按 `stop_proxy` / `stop` 正确释放。
    #[test]
    fn round20_registered_wire_snapshot_roundtrip_and_cleanup() {
        let c = dummy_client("r20-wire-snapshot");
        let wire = NewProxy {
            proxy_name: "alice.target".to_string(),
            proxy_type: "tcp".to_string(),
            use_encryption: true,
            use_compression: true,
            remote_port: 7000,
            annotations: HashMap::from([("pad".to_string(), "x".repeat(32))]),
            ..Default::default()
        };
        assert!(!c.has_registered_wire("alice.target"));
        assert!(c.take_registered_wires().is_empty());

        // 暂停时保存：插件改写 / 客户端级开关生效后的最终 NewProxy 原样保留。
        c.save_registered_wires(HashMap::from([("alice.target".to_string(), wire.clone())]));
        assert!(c.has_registered_wire("alice.target"));
        assert_eq!(c.saved_registered_wire_count(), 1);

        // 模拟续传命中：新控制循环取一次快照，取走即清空（不会二次复用）。
        let restored = c.take_registered_wires();
        assert_eq!(restored.len(), 1);
        let restored = restored
            .get("alice.target")
            .expect("续传后必须能按原线上名取回旧配置");
        assert_eq!(restored.remote_port, 7000);
        assert!(restored.use_encryption && restored.use_compression);
        assert_eq!(restored.annotations, wire.annotations);
        assert!(!c.has_registered_wire("alice.target"));
        assert!(c.take_registered_wires().is_empty());

        // 同一 key 再次保存必须覆盖旧快照（暂停后配置被改过不能恢复旧版）。
        c.save_registered_wires(HashMap::from([("alice.target".to_string(), wire.clone())]));
        let mut newer = wire.clone();
        newer.remote_port = 7001;
        c.save_registered_wires(HashMap::from([("alice.target".to_string(), newer.clone())]));
        let restored = c.take_registered_wires();
        assert_eq!(restored["alice.target"].remote_port, 7001);

        // 保存空表 = 清空（暂停时会话已经没有代理）。
        c.save_registered_wires(HashMap::from([("alice.target".to_string(), wire.clone())]));
        c.save_registered_wires(HashMap::new());
        assert!(!c.has_registered_wire("alice.target"));
        assert!(c.take_registered_wires().is_empty());

        // `stop_proxy` 会把同名快照一并摘掉：已注销的注册不应被回滚恢复。
        c.save_registered_wires(HashMap::from([("alice.target".to_string(), wire.clone())]));
        assert!(c.stop_proxy("alice.target").is_none());
        assert!(!c.has_registered_wire("alice.target"));

        // 会话回收 / 正常断开走 `stop()`：快照必须释放，不能跨会话泄漏。
        c.save_registered_wires(HashMap::from([("alice.target".to_string(), wire)]));
        c.stop();
        assert!(c.take_registered_wires().is_empty());
        assert_eq!(c.saved_registered_wire_count(), 0);
    }

    /// Round 20：`registered_wires` 快照有字节预算；超预算时**大的优先**保留
    /// （近帧上限的旧配置才最需要服务端快照兜底），其余回退客户端
    /// `previous_proxy` 兜底；预算内的小配置必须完整保留。
    #[test]
    fn round20_registered_wire_snapshot_is_bounded_and_keeps_large_wires() {
        let budget = REGISTERED_WIRES_SNAPSHOT_MAX_BYTES;

        // 预算内的常见情况：全部保留。
        let small = dummy_client("r20-wire-small");
        let mut small_wires = HashMap::new();
        for i in 0..20 {
            let name = format!("alice.small-{i}");
            small_wires.insert(name.clone(), snapshot_wire(&name, 512));
        }
        small.save_registered_wires(small_wires);
        assert_eq!(
            small.saved_registered_wire_count(),
            20,
            "预算内的小配置必须全部保留"
        );

        // 超预算：一条近帧上限的大配置 + 10 条 50 KB 小配置，合计远超 1 MiB。
        let c = dummy_client("r20-wire-budget");
        let big = "alice.big";
        let mut wires = HashMap::new();
        wires.insert(big.to_string(), snapshot_wire(big, 900_000));
        for i in 0..10 {
            let name = format!("alice.small-{i}");
            wires.insert(name.clone(), snapshot_wire(&name, 50_000));
        }
        c.save_registered_wires(wires);
        assert!(
            c.has_registered_wire(big),
            "★ 最大的（近帧上限）配置必须优先保留 —— 它最可能装不下 previous_proxy"
        );
        let restored = c.take_registered_wires();
        let used: usize = restored.values().map(registered_wire_snapshot_cost).sum();
        assert!(
            used <= budget,
            "快照估算字节 {used} 必须不超过预算 {budget}"
        );
        assert!(
            restored.len() < 11,
            "11 条合计超预算，必须有条目被裁掉（实际保留 {}）",
            restored.len()
        );
        assert!(
            restored.len() >= 3,
            "大配置之外至少还能再放 2 条小配置，实际只保留 {}",
            restored.len()
        );
        // 最大的优先 => 被保留的小配置不应小于被裁掉的小配置。
        let kept_costs: Vec<usize> = restored
            .iter()
            .filter(|(name, _)| name.as_str() != big)
            .map(|(_, wire)| registered_wire_snapshot_cost(wire))
            .collect();
        let dropped_costs: Vec<usize> = (0..10)
            .map(|i| format!("alice.small-{i}"))
            .filter(|name| !restored.contains_key(name))
            .map(|name| registered_wire_snapshot_cost(&snapshot_wire(&name, 50_000)))
            .collect();
        if !kept_costs.is_empty() && !dropped_costs.is_empty() {
            assert!(
                kept_costs.iter().min() >= dropped_costs.iter().max(),
                "超预算裁剪应按大的优先：保留 {kept_costs:?} vs 丢弃 {dropped_costs:?}"
            );
        }

        // 单条就超过整个预算的配置放弃快照（仍然注册，只是回退 previous_proxy）。
        let huge = dummy_client("r20-wire-huge");
        let mut one = HashMap::new();
        one.insert(
            "alice.huge".to_string(),
            snapshot_wire("alice.huge", budget + 1),
        );
        huge.save_registered_wires(one);
        assert_eq!(
            huge.saved_registered_wire_count(),
            0,
            "超过整表预算的单条配置不能挤掉预算，直接回退客户端 previous_proxy"
        );
        assert!(!huge.has_registered_wire("alice.huge"));
    }
}
