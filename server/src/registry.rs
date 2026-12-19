//! 全局注册表：客户端、端口占用、虚拟主机路由表、visitor 表。
//!
//! 一个服务端进程只有一份 [`Registry`]，所有入口（控制/工作/visitor/vhost）
//! 都通过它查找目标。这里同时持有全局资源上限与指标收集器。

use std::{
    collections::{hash_map::Entry, BTreeMap, HashMap, HashSet},
    sync::atomic::{AtomicU8, AtomicUsize, Ordering},
    sync::{Arc, Mutex, Weak},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use crate::{
    guard::SecurityContext,
    limits::Limit,
    observability::{self, Metrics},
    p2p::P2PHub,
    pool::ClientState,
    vhost::{VhostKind, VhostReclaimProbe, VhostTable},
    visitor::VisitorTable,
};
use nfrp_common::nlink::session::ConnectionId;
use nfrp_common::plugin::PluginManager;
use tracing::{debug, warn};

/// 由配置折算出来的服务端资源上限（`0` 表示不限）。
#[derive(Debug, Clone, Default)]
pub struct ServerLimits {
    /// 跨所有客户端的同时活跃转发连接数上限（0 = 不限）。
    pub max_total_conns: usize,
    /// 同时在线的客户端数上限（0 = 不限）。
    pub max_clients: usize,
    /// 单客户端同时活跃转发连接数上限（0 = 不限）。
    pub max_conns_per_client: usize,
    /// 单客户端待配对队列长度上限（0 = 不限）。
    pub max_pending_per_client: usize,
    /// 单客户端可注册的代理数上限（0 = 不限）。
    pub max_proxies_per_client: usize,
}

impl ServerLimits {
    /// 派生出单客户端用的三档上限。
    pub fn per_client(&self) -> (Limit, Limit, Limit) {
        (
            Limit::new(self.max_conns_per_client),
            Limit::new(self.max_pending_per_client),
            Limit::new(self.max_proxies_per_client),
        )
    }
}

/// 自动分配端口粘性的保留时长，对齐上游 frp `MaxPortReservedDuration`：24 小时。
///
/// 上游 `ports.Manager.reservedPorts` 在代理释放端口后仍按代理名保留
/// `proxyName -> port` 24 小时；期间同名代理带 `remotePort = 0` 重新注册时
/// 优先拿回原端口。`CloseProxy` / 普通断线重连不会清这条提示。
pub(crate) const AUTO_PORT_RESERVATION_TTL: Duration = Duration::from_secs(24 * 60 * 60);

/// 自动分配端口粘性表的全局条目上限（LRU 淘汰）。
///
/// 代理名由客户端自由指定：没有上限时，反复「注册 `remotePort = 0` 的临时
/// 代理 → CloseProxy → 换名重来」会让这张表随 churn 无界增长。表里只是
/// **提示**（端口归属仍由 `ports` 表裁决），淘汰最旧条目不会造成端口泄漏或
/// 双重归属，最多让该代理下次自动分配时换一个端口。
///
/// 条目数之外还受 [`AUTO_PORT_RESERVATION_MAX_BYTES`] 的字节预算约束，
/// 两者谁先触发就按 LRU 淘汰。
pub(crate) const AUTO_PORT_RESERVATION_CAP: usize = 4096;

/// 自动分配端口粘性表保留内容的**总估算字节预算**（LRU 淘汰）。
///
/// 只按条目数封顶不够：`user` / `proxy_name` 都来自线上，v2 单帧允许
/// ~64 KiB，4096 条各带两份 64 KiB 名字会钉住约 0.5–1 GiB 长达 24h。
/// 现在键只保留一份（`Arc<AutoPortKey>` 同时被哈希表与 LRU 表引用），并且
/// 用该预算按字节淘汰最久未使用的条目：
/// * 普通短名（每条约几十字节）仍能完整用到 [`AUTO_PORT_RESERVATION_CAP`]；
/// * 64 KiB 级长名最多保留十几条，总占用被压到约 1 MiB；
/// * 单条成本就超过整个预算的键直接放弃粘性（只影响这条提示，不影响注册）。
///
/// 上限包含名字字符串字节数与每条的固定开销估算
/// （[`AUTO_PORT_RESERVATION_ENTRY_OVERHEAD`]），见
/// [`Registry::auto_port_reservation_bytes`]。
pub(crate) const AUTO_PORT_RESERVATION_MAX_BYTES: usize = 1024 * 1024;

/// 每条粘性记录在名字字符串之外的固定开销估算：`Arc<AutoPortKey>` 控制块、
/// 哈希桶 / BTree 节点里的 `Arc` 指针、`AutoPortEntry` 本体与分配器余量。
///
/// 预算只需要是一个保守的数量级边界（不需要精确到字节）；把它计入后，
/// 条目数上限本身也不会在键很短时悄悄允许 `cap × 固定开销` 的额外内存。
const AUTO_PORT_RESERVATION_ENTRY_OVERHEAD: usize = 160;

/// 自动分配端口粘性的键：用户 + 线上代理名 + 协议。
///
/// 上游的 `reservedPorts` 由 TCP / UDP 各持一份 manager（协议隐含在 manager
/// 里），且代理名全局唯一；本实现的代理名只在单个客户端内唯一，所以额外带上
/// `user`，并按协议分开，避免不同租户 / TCP 与 UDP 相同数字端口互相串提示。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct AutoPortKey {
    user: String,
    proxy_name: String,
    proto: PortProtocol,
}

impl AutoPortKey {
    fn new(user: &str, proxy_name: &str, proto: PortProtocol) -> Self {
        Self {
            user: user.to_string(),
            proxy_name: proxy_name.to_string(),
            proto,
        }
    }

    /// 这条键在粘性表里的估算保留成本（两个名字的字节数 + 固定开销）。
    fn retained_cost(&self) -> usize {
        self.user
            .len()
            .saturating_add(self.proxy_name.len())
            .saturating_add(AUTO_PORT_RESERVATION_ENTRY_OVERHEAD)
    }
}

#[derive(Debug, Clone, Copy)]
struct AutoPortEntry {
    port: u16,
    /// 最近一次成功自动分配 / 释放（保活）的时刻；超过 TTL 惰性清除。
    updated_at: Instant,
    /// LRU 次序：越大越新。`order` 用它找最久未使用的条目。
    lru_seq: u64,
    /// 是否已释放（对应上游 `PortCtx.Closed`）。
    ///
    /// 代理还活着时（`closed == false`）提示永不过期 —— 否则一个跑了超过
    /// 24h 的长命代理会在 CloseProxy 前就被 5s 清理器把提示删掉；只有释放后
    /// 才从那一刻起计 24h（与上游 `cleanReservedPortsOnce` 的
    /// `ctx.Closed && Since(UpdateTime) > MaxPortReservedDuration` 一致）。
    closed: bool,
}

/// 自动分配端口粘性表（有界 LRU + 24h TTL）。
///
/// 仅记录 `(user, proxy_name, protocol) -> 上次自动分配的端口`，**不**参与
/// 端口占用裁决；是否可用仍由 [`Registry::reserve_port`] 与调用方的 bind
/// 结果决定。因此过期 / 淘汰 / 被占用都只意味着「这次换一个自动端口」，
/// 不会造成端口双重归属。
struct AutoPortReservations {
    /// 每个键只在这里持有唯一一份（`Arc`）；LRU 表只克隆指针。
    entries: HashMap<Arc<AutoPortKey>, AutoPortEntry>,
    /// `lru_seq -> 同一个 Arc`，用于 O(log n) 找到最久未使用的条目。
    order: BTreeMap<u64, Arc<AutoPortKey>>,
    /// 当前保留键的估算字节数；与 `entries` 同步增减。
    retained_bytes: usize,
    /// 保留键的总估算字节预算（见 [`AUTO_PORT_RESERVATION_MAX_BYTES`]）。
    max_bytes: usize,
    next_seq: u64,
    cap: usize,
    ttl: Duration,
}

impl AutoPortReservations {
    fn new(cap: usize, ttl: Duration) -> Self {
        Self::with_budget(cap, ttl, AUTO_PORT_RESERVATION_MAX_BYTES)
    }

    /// 指定字节预算构造（测试用；生产走 [`Self::new`] 的默认预算）。
    fn with_budget(cap: usize, ttl: Duration, max_bytes: usize) -> Self {
        Self {
            entries: HashMap::new(),
            order: BTreeMap::new(),
            retained_bytes: 0,
            max_bytes: max_bytes.max(1),
            next_seq: 0,
            cap: cap.max(1),
            ttl,
        }
    }

    fn is_expired(entry: &AutoPortEntry, now: Instant, ttl: Duration) -> bool {
        entry.closed && now.saturating_duration_since(entry.updated_at) >= ttl
    }

    fn alloc_seq(&mut self) -> u64 {
        self.next_seq = self.next_seq.wrapping_add(1);
        self.next_seq
    }

    fn remove(&mut self, key: &AutoPortKey) {
        if let Some(e) = self.entries.remove(key) {
            self.order.remove(&e.lru_seq);
            self.retained_bytes = self.retained_bytes.saturating_sub(key.retained_cost());
        }
    }

    /// 惰性清理所有过期条目，返回清掉的条数。
    fn prune_expired(&mut self, now: Instant) -> usize {
        let ttl = self.ttl;
        // 只克隆 Arc 指针：长名字不会在清理时再被深拷贝两次。
        let expired: Vec<Arc<AutoPortKey>> = self
            .entries
            .iter()
            .filter(|(_, e)| Self::is_expired(e, now, ttl))
            .map(|(k, _)| k.clone())
            .collect();
        for key in &expired {
            self.remove(key);
        }
        expired.len()
    }

    /// 记录 / 刷新一条提示（成功自动分配时调用）。
    fn remember(&mut self, key: AutoPortKey, port: u16, now: Instant) {
        let cost = key.retained_cost();
        // 单条就超过整表预算：放弃这条提示（查找 / 保活自然当它不存在），
        // 而不是为它清空整张表的其它提示。
        if cost > self.max_bytes {
            return;
        }
        let key = Arc::new(key);
        if let Some((stored, old)) = self.entries.get_key_value(&key) {
            // 更新已有条目：先摘掉旧 LRU 位置，避免 order 里留下失效项。
            let stored = stored.clone();
            self.order.remove(&old.lru_seq);
            let seq = self.alloc_seq();
            if let Some(entry) = self.entries.get_mut(&key) {
                entry.port = port;
                entry.updated_at = now;
                entry.lru_seq = seq;
                entry.closed = false;
            }
            self.order.insert(seq, stored);
            return;
        }
        // 到条目上限或字节预算才做整表过期清理（平时查找 / 周期清理也会惰性清）。
        if self.entries.len() >= self.cap
            || self.retained_bytes.saturating_add(cost) > self.max_bytes
        {
            self.prune_expired(now);
        }
        while self.entries.len() >= self.cap
            || self.retained_bytes.saturating_add(cost) > self.max_bytes
        {
            let Some((_, oldest_key)) = self.order.pop_first() else {
                break;
            };
            if self.entries.remove(&oldest_key).is_some() {
                self.retained_bytes = self
                    .retained_bytes
                    .saturating_sub(oldest_key.retained_cost());
            }
        }
        let seq = self.alloc_seq();
        self.entries.insert(
            key.clone(),
            AutoPortEntry {
                port,
                updated_at: now,
                lru_seq: seq,
                closed: false,
            },
        );
        self.order.insert(seq, key);
        self.retained_bytes = self.retained_bytes.saturating_add(cost);
    }

    /// 取提示（同时更新 LRU 次序；过期条目在这里被惰性清除）。
    ///
    /// 只更新 LRU 不延长期限：期限只由成功自动分配 / 释放保活刷新。
    fn lookup(&mut self, key: &AutoPortKey, now: Instant) -> Option<u16> {
        let ttl = self.ttl;
        let (stored, e) = self.entries.get_key_value(key)?;
        let e = *e;
        let stored = stored.clone();
        if Self::is_expired(&e, now, ttl) {
            self.remove(key);
            return None;
        }
        self.order.remove(&e.lru_seq);
        let seq = self.alloc_seq();
        if let Some(entry) = self.entries.get_mut(key) {
            entry.lru_seq = seq;
        }
        self.order.insert(seq, stored);
        Some(e.port)
    }

    /// 保活一条已存在的提示（CloseProxy / 会话回收时调用）：标记为已释放，
    /// 从 `now` 起重新计 24h 并刷新 LRU 次序，不改变端口，也不为显式端口新建
    /// 条目。即使旧时间戳已超过 24h 也刷新（长命代理释放后应重新拥有 24h）。
    ///
    /// `expected_port` 为 `Some(port)` 时只在提示仍指向该端口时刷新：避免旧会话
    /// 迟到的释放把同 key 的**新一代**自动分配（已换到别的端口）误标成已释放、
    /// 或覆盖它的时间戳。`None` 表示无条件保活（测试 / 无端口上下文）。
    fn touch(&mut self, key: &AutoPortKey, expected_port: Option<u16>, now: Instant) -> bool {
        let Some((stored, e)) = self.entries.get_key_value(key) else {
            return false;
        };
        let e = *e;
        let stored = stored.clone();
        if expected_port.is_some_and(|port| port != e.port) {
            return false;
        }
        self.order.remove(&e.lru_seq);
        let seq = self.alloc_seq();
        if let Some(entry) = self.entries.get_mut(key) {
            entry.updated_at = now;
            entry.lru_seq = seq;
            entry.closed = true;
        }
        self.order.insert(seq, stored);
        true
    }

    /// 当前有效条目数（先惰性清掉过期项）。
    fn len(&mut self, now: Instant) -> usize {
        self.prune_expired(now);
        self.entries.len()
    }

    /// 当前保留键的估算字节数（名字字节 + 每条的固定开销）。
    fn retained_bytes(&self) -> usize {
        self.retained_bytes
    }

    #[cfg(test)]
    fn updated_at(&self, key: &AutoPortKey) -> Option<Instant> {
        self.entries.get(key).map(|e| e.updated_at)
    }

    #[cfg(test)]
    fn is_closed(&self, key: &AutoPortKey) -> bool {
        self.entries.get(key).is_some_and(|e| e.closed)
    }
}

/// 一个在线客户端的只读快照（面板展示用，不持有任何句柄）。
#[derive(Debug, Clone, serde::Serialize)]
pub struct ClientInfo {
    pub run_id: String,
    pub client_id: String,
    pub user: String,
    pub proxies: Vec<String>,
    /// 正在排队等工作连接的用户连接数。
    pub backlog: usize,
    /// 池里空闲的工作连接数。
    pub idle_work_conns: usize,
    /// 这个客户端能不能接受面板的管理命令（增删代理）。
    ///
    /// 官方 frpc 不会协商这个能力，所以永远是 false —— 面板据此把按钮
    /// 置灰并给出解释，而不是让用户点了才发现没反应。
    pub managed: bool,
}

/// 官方管理 API 的客户端记录（`mem`/`ClientRegistry` 的等价物，含离线保留项）。
///
/// 与 [`ClientInfo`] 不同：这份记录在客户端断开后仍保留（用于
/// `/api/clients?status=offline`、`/api/v2/clients` 等官方接口），并记录
/// 来自 `Login` 的 hostname / version、首连 / 最近连接 / 断开时间。
#[derive(Debug, Clone)]
pub struct ClientRecord {
    /// 官方 `composeClientKey(user, clientID)`；空 clientID 时回退 run_id。
    pub key: String,
    pub user: String,
    /// 官方对外 `ClientID()`：raw clientID；为空时回退 run_id。
    pub client_id: String,
    /// 在线时为当前 run_id；离线时为空串（与官方 `setClientOffline` 一致）。
    pub run_id: String,
    pub version: String,
    pub wire_protocol: String,
    pub hostname: String,
    pub client_ip: String,
    pub first_connected_at: i64,
    pub last_connected_at: i64,
    /// 0 = 尚未断开。
    pub disconnected_at: i64,
    pub online: bool,
    /// 最近一次会话的 run_id：离线后仍保留，供 NFRP 既有按 run_id 查找兜底。
    pub last_run_id: String,
    /// 当前在线会话的身份（弱引用）；离线后仍保留最后一次会话的弱引用。
    /// 同 run_id 被新会话替换后，旧会话迟到的 cleanup 不能把新记录标离线。
    owner: Weak<ClientState>,
}

/// 官方客户端历史表的硬上限；超限时淘汰最久未断开的离线项（在线项不淘汰）。
const MAX_OFFICIAL_CLIENTS: usize = 8192;

#[derive(Debug, Default)]
struct OfficialClientTable {
    records: HashMap<String, ClientRecord>,
    /// 在线 run_id → key，便于按 run_id 更新 / 离线 O(1) 定位。
    run_index: HashMap<String, String>,
}

fn unix_now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// 官方 `composeClientKey`：空 user 时就是 id，空 id 时就是 user。
fn compose_client_key(user: &str, client_id: &str) -> String {
    match (user.is_empty(), client_id.is_empty()) {
        (true, _) => client_id.to_string(),
        (false, true) => user.to_string(),
        (false, false) => format!("{user}.{client_id}"),
    }
}

pub struct Registry {
    clients: Mutex<HashMap<String, Arc<ClientState>>>,
    /// 自动分配端口粘性表（`remotePort = 0` 的 `reservedPorts` 等价物）。
    ///
    /// 放在 `Registry` 而不是 `ClientState`：上游按代理名 server-wide 保留
    /// 24h，普通重连 / 同 run_id 替换 / 会话回收之后仍应优先拿回旧端口。
    /// 键为 `(user, 线上代理名, 协议)`；条目数与保留字节双界 LRU + 24h 过期，
    /// 过期项惰性清理（见 [`AutoPortReservations`]）。
    auto_port_reservations: Mutex<AutoPortReservations>,
    /// 公网端口占用表，以 `(protocol, port)` 为键。
    ///
    /// TCP 与 UDP 的端口空间彼此独立：同一个数字端口可以同时被一个 TCP
    /// 代理和一个 UDP 代理占用（官方 frp 同样按协议分开管理）。因此**不能**
    /// 只用 `u16` 做键，否则 `tcp --remote_port 7000` 与
    /// `udp --remote_port 7000` 会互相误报"端口已被占用"。
    ///
    /// 值不是简单的"占用标记"，而是该端口背后的**一组客户端** ——
    /// 同 `group` 的多个代理可以共享一个端口，用户连接按轮询分摊到它们身上。
    ports: Mutex<HashMap<(PortProtocol, u16), PortGroup>>,
    /// HTTP / HTTPS 虚拟主机路由表（启动时若配置了 vhost 端口才挂上）。
    vhosts: Mutex<Option<Arc<VhostTable>>>,
    /// stcp / xtcp 的 visitor 接入表（始终可用，不需要额外端口配置）。
    pub visitors: Arc<VisitorTable>,
    /// 全局转发连接数上限。
    pub conn_limit: Limit,
    /// 客户端数上限。
    pub client_limit: Limit,
    /// 指标收集器。
    pub observ: observability::Registry,
    /// xtcp 打洞的牵线中心；未配置 `p2p_port` 时为 None（xtcp 自动退化成中继）。
    p2p: Mutex<Option<Arc<P2PHub>>>,
    /// VirtualNet 的转发中枢；未配置 `vnet_port` 时为 None。
    #[cfg(feature = "vnet")]
    vnet: Mutex<Option<Arc<crate::vnet::VnetHub>>>,
    limits: ServerLimits,
    /// 安全上下文：认证 / IP 白黑名单 / 角色权限 / 审计日志。
    ///
    /// 放在 `Mutex<Arc<..>>` 而不是 `Arc<..>` 里，是为了让**配置热重载**
    /// 能整体换掉它（改 AclConfig / 审计路径都不该要求重启）。
    /// 读侧只取一次锁再克隆 Arc，热路径上没有额外开销。
    security: Mutex<Arc<SecurityContext>>,
    /// group 负载均衡策略。
    ///
    /// 放 `AtomicU8` 而不是 `Mutex`：热路径上每次用户连接都要读它，
    /// 而它只在启动 / 热重载时写一次。用原子量避免在 `pick` 里多取一把锁。
    lb_policy: AtomicU8,
    /// 官方 `[[httpPlugins]]`。热重载时整体换掉，读侧克隆 `Arc`。
    plugins: Mutex<Arc<PluginManager>>,
    /// NLink v1 的运行期状态（限流器 / 敲门放行表 / 续传表 / 身份密钥）。
    ///
    /// 默认是「全关」的实例：未配置 `[nlink]` 时，`enabled_mask()` 返回 `None`，
    /// 握手阶段连协商都不会发生 —— 行为与 0.6.x 逐字节一致。
    nlink: Mutex<Arc<crate::nlink::NLinkRuntime>>,
    /// 控制连接断开后、等待续传的会话。
    ///
    /// 与 `nlink` 分开放：`nlink` 会在配置热重载时整体替换，而这里挂的是
    /// **活的监听器与端口** —— 被热重载顺手丢掉就会永久泄漏。
    suspended: Mutex<HashMap<ConnectionId, SuspendedSession>>,
    /// 已在签发续传令牌前登记归属的会话持有者（弱引用）。
    ///
    /// 新登录在 `Registry::insert` 之前就必须先签发令牌并通过 `ResumeResp`
    /// 下发；旧控制循环可能在这段预登记窗口里迟到刷新或回收。若旧 cleanup
    /// 只按自己的代次 `forget_generation`，会把刚签发的新令牌一并删掉；
    /// 这里让新会话在签发前先登记归属，[`Self::has_other_live_token_owner`]
    /// 即便在 `clients` / `suspended` 里还看不到它，也会保留令牌。
    /// 弱引用不延长 `ClientState` 的生命周期。
    token_claims: Mutex<HashMap<ConnectionId, Vec<Weak<ClientState>>>>,
    /// 官方管理 API 的客户端记录（含离线保留项；ClientState 回收后仍保留）。
    official_clients: Mutex<OfficialClientTable>,
    /// 优雅关闭协调器（仅 `serve_on_with*` 启动时安装）。
    ///
    /// 各数据面 accept 循环（TCP 代理 / vhost / QUIC）是在控制会话运行期
    /// 才 spawn 的，拿不到 `serve_on_with` 的局部变量；通过 `Registry` 读它
    /// 才能 `select!` 关闭通知 / 登记在途连接。直接调用 `register_proxy`、
    /// `run_vhost` 等（不经过 `serve_on_with`）的测试看到的是 `None`，行为
    /// 与引入优雅关闭之前完全一致。
    shutdown: Mutex<Option<Arc<crate::serve::Shutdown>>>,
}

/// 一个暂停中、等待客户端续传的会话。
pub struct SuspendedSession {
    /// 仍然是同一份 `ClientState`：代理表、监听器、端口都挂在它上面。
    pub client: Arc<ClientState>,
    /// 保留客户端名额；过期回收时 drop 即归还。
    pub slot: Option<LimitGuard>,
    /// 暂停前的 run_id（日志与清理用）。
    pub run_id: String,
    /// 绑定校验：续传必须来自同一 user + client_id。
    pub user: String,
    pub client_id: String,
    pub expires_at: Instant,
}

impl Registry {
    pub fn new(limits: ServerLimits) -> Self {
        Self {
            clients: Mutex::new(HashMap::new()),
            auto_port_reservations: Mutex::new(AutoPortReservations::new(
                AUTO_PORT_RESERVATION_CAP,
                AUTO_PORT_RESERVATION_TTL,
            )),
            ports: Mutex::new(HashMap::new()),
            vhosts: Mutex::new(None),
            visitors: Arc::new(VisitorTable::default()),
            conn_limit: Limit::new(limits.max_total_conns),
            client_limit: Limit::new(limits.max_clients),
            observ: observability::Registry::new(),
            p2p: Mutex::new(None),
            #[cfg(feature = "vnet")]
            vnet: Mutex::new(None),
            limits,
            // 默认上下文 = 不做认证/不限权限/不审计，行为与引入这套东西之前完全一致
            security: Mutex::new(Arc::new(SecurityContext::default())),
            // 默认轮询：与官方 frp 的 group 行为一致
            lb_policy: AtomicU8::new(LbPolicy::RoundRobin as u8),
            plugins: Mutex::new(Arc::new(PluginManager::default())),
            nlink: Mutex::new(Arc::new(crate::nlink::NLinkRuntime::disabled())),
            suspended: Mutex::new(HashMap::new()),
            token_claims: Mutex::new(HashMap::new()),
            official_clients: Mutex::new(OfficialClientTable::default()),
            shutdown: Mutex::new(None),
        }
    }

    /// 安装 / 清除优雅关闭协调器（`serve_on_with*` 生命周期内有效）。
    pub(crate) fn set_shutdown(&self, shutdown: Option<Arc<crate::serve::Shutdown>>) {
        *self.shutdown.lock().unwrap_or_else(|e| e.into_inner()) = shutdown;
    }

    /// 当前优雅关闭协调器；未经过 `serve_on_with*` 启动时为 `None`。
    pub(crate) fn shutdown(&self) -> Option<Arc<crate::serve::Shutdown>> {
        self.shutdown
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// 清除协调器，但只在它仍是当前安装的那一个时（避免误清后续安装的）。
    pub(crate) fn clear_shutdown(&self, shutdown: &Arc<crate::serve::Shutdown>) {
        let mut g = self.shutdown.lock().unwrap_or_else(|e| e.into_inner());
        if g.as_ref().is_some_and(|cur| Arc::ptr_eq(cur, shutdown)) {
            *g = None;
        }
    }

    /// 取当前 NLink 运行期状态（克隆 Arc，零成本）。
    pub fn nlink(&self) -> Arc<crate::nlink::NLinkRuntime> {
        self.nlink.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// 整体替换 NLink 运行期状态（启动装载 / 配置热重载）。
    pub fn set_nlink(&self, rt: Arc<crate::nlink::NLinkRuntime>) {
        *self.nlink.lock().unwrap_or_else(|e| e.into_inner()) = rt;
    }

    /// 释放某条代理在 NLink 限流器里的令牌桶。
    ///
    /// `CloseProxy` / 会话回收路径调用：代理关闭后桶状态不再需要保留。
    /// 即使漏调，5s 周期 sweep 的 idle TTL 与 LRU 上限也会兜底。
    pub(crate) fn forget_nlink_rate_bucket(&self, user: &str, proxy: &str) {
        self.nlink().limiter.forget(user, proxy);
    }

    /// 安装 / 替换 HTTP 插件集合（启动装载与配置热重载共用）。
    pub fn set_plugins(&self, plugins: Arc<PluginManager>) {
        *self.plugins.lock().unwrap_or_else(|e| e.into_inner()) = plugins;
    }

    /// 取当前 HTTP 插件集合。
    pub fn plugins(&self) -> Arc<PluginManager> {
        self.plugins
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// 取当前安全上下文（克隆 Arc，几乎零成本）。
    pub fn security(&self) -> Arc<SecurityContext> {
        self.security
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// 整体替换安全上下文（启动时装载配置 / 热重载）。
    pub fn set_security(&self, ctx: Arc<SecurityContext>) {
        *self.security.lock().unwrap_or_else(|e| e.into_inner()) = ctx;
    }

    /// 审计日志句柄。
    pub fn audit(&self) -> Arc<crate::audit::AuditLog> {
        self.security().audit.clone()
    }

    /// 不限制任何资源的注册表（测试与默认配置用）。
    pub fn unlimited() -> Self {
        Self::new(ServerLimits::default())
    }

    pub fn limits(&self) -> &ServerLimits {
        &self.limits
    }

    pub fn metrics(&self) -> Arc<Metrics> {
        self.observ.metrics()
    }

    /// 当前真实在线的代理 `(name, type)` 标签（官方 Prometheus 指标用）。
    ///
    /// 不从 `proxies_active` 反推类型：直接读每个 `ClientState` 的代理表，
    /// 因此即便旧 gauge 因异常路径出现偏差，官方 `frp_server_proxy_counts*`
    /// 仍与 `/api/status` 里看到的代理列表一致。
    pub fn active_proxy_labels(&self) -> Vec<observability::ProxyLabel> {
        let clients: Vec<Arc<ClientState>> = self
            .clients
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect();
        let mut labels = Vec::new();
        for client in clients {
            for name in client.proxy_names() {
                labels.push(observability::ProxyLabel {
                    proxy_type: client.proxy_type(&name),
                    name,
                });
            }
        }
        labels.sort_by(|a, b| {
            a.name
                .cmp(&b.name)
                .then_with(|| a.proxy_type.cmp(&b.proxy_type))
        });
        labels
    }

    /// `/metrics` 用快照：在普通计数快照之上附带当前在线代理表。
    ///
    /// 抓取前把在线代理登记进按代理序列表（不改变计数），这样从未建立过连接
    /// 的代理在在线期间也能被 `frp_server_proxy_counts*` 看到；关闭后序列保留
    /// 为 0，与官方 GaugeVec 的行为一致。
    pub fn metrics_snapshot(&self) -> observability::Snapshot {
        let active = self.active_proxy_labels();
        self.observ.remember_active_proxies(&active);
        let mut snap = self.observ.snapshot();
        snap.active_proxies = active;
        snap
    }

    // -----------------------------------------------------------------------
    // 官方管理 API 的历史数据（离线客户端 / 代理、按日流量、启停时间）
    // -----------------------------------------------------------------------

    /// 记录一次登录的 `Login.hostname` / `Login.version`（含续传后的刷新）。
    pub fn note_client_login(&self, run_id: &str, hostname: &str, version: &str) {
        let mut table = self
            .official_clients
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let Some(key) = table.run_index.get(run_id).cloned() else {
            return;
        };
        if let Some(record) = table.records.get_mut(&key) {
            if record.run_id == run_id {
                record.hostname = hostname.to_string();
                record.version = version.to_string();
            }
        }
    }

    /// 官方管理 API 的客户端记录（在线 + 离线保留项）。
    pub fn official_clients(&self) -> Vec<ClientRecord> {
        self.official_clients
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .records
            .values()
            .cloned()
            .collect()
    }

    fn note_client_online(&self, client: &Arc<ClientState>) {
        let run_id = client.run_id();
        let raw_client_id = client.client_id.clone();
        let resolved_client_id = if raw_client_id.is_empty() {
            run_id.clone()
        } else {
            raw_client_id
        };
        let key = compose_client_key(&client.user, &resolved_client_id);
        let now = unix_now_secs();
        let mut table = self
            .official_clients
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // 同一个 run_id 换了身份（如登录身份变化）：旧 key 不能再冒充在线。
        if let Some(old_key) = table.run_index.remove(&run_id) {
            if old_key != key {
                if let Some(old) = table.records.get_mut(&old_key) {
                    old.online = false;
                    old.disconnected_at = now;
                    old.run_id.clear();
                }
            }
        }
        if !table.records.contains_key(&key) && table.records.len() >= MAX_OFFICIAL_CLIENTS {
            let victim = table
                .records
                .iter()
                .filter(|(_, record)| !record.online)
                .min_by_key(|(_, record)| record.disconnected_at)
                .map(|(key, _)| key.clone());
            if let Some(victim) = victim {
                table.records.remove(&victim);
            }
        }
        let record = table
            .records
            .entry(key.clone())
            .or_insert_with(|| ClientRecord {
                key: key.clone(),
                user: client.user.clone(),
                client_id: resolved_client_id.clone(),
                run_id: run_id.clone(),
                version: String::new(),
                wire_protocol: String::new(),
                hostname: String::new(),
                client_ip: String::new(),
                first_connected_at: now,
                last_connected_at: now,
                disconnected_at: 0,
                online: true,
                last_run_id: run_id.clone(),
                owner: Arc::downgrade(client),
            });
        record.user = client.user.clone();
        record.client_id = resolved_client_id;
        record.run_id = run_id.clone();
        record.last_run_id = run_id.clone();
        record.owner = Arc::downgrade(client);
        record.wire_protocol = client.wire_version().as_str().to_string();
        record.client_ip = client.peer_ip().to_string();
        if record.first_connected_at == 0 {
            record.first_connected_at = now;
        }
        record.last_connected_at = now;
        record.disconnected_at = 0;
        record.online = true;
        table.run_index.insert(run_id, key);
    }

    fn note_client_offline(&self, client: &Arc<ClientState>) {
        let run_id = client.run_id();
        let raw_client_id_empty = client.client_id.is_empty();
        let mut table = self
            .official_clients
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let Some(key) = table.run_index.get(&run_id).cloned() else {
            return;
        };
        let is_current = table.records.get(&key).is_some_and(|record| {
            record.online
                && record.run_id == run_id
                && record
                    .owner
                    .upgrade()
                    .is_some_and(|owner| Arc::ptr_eq(&owner, client))
        });
        if !is_current {
            return;
        }
        table.run_index.remove(&run_id);
        if let Some(record) = table.records.get_mut(&key) {
            record.online = false;
            record.disconnected_at = unix_now_secs();
            record.run_id.clear();
            record.last_run_id = run_id;
        }
        // 官方 `setClientOffline`：没有显式 clientID 的条目断开即删除，避免
        // 以 runID 为 key 的离线记录越积越多。
        if raw_client_id_empty {
            table.records.remove(&key);
        }
    }

    /// 只有在线表里确实不再指向 `client`（已摘除 / 被替换 / 暂停）才标离线。
    fn note_client_offline_if_gone(&self, client: &Arc<ClientState>) {
        let run_id = client.run_id();
        let still_online = self
            .clients
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&run_id)
            .is_some_and(|online| Arc::ptr_eq(online, client));
        if !still_online {
            self.note_client_offline(client);
        }
    }

    /// 记录一次 `NewProxy`（官方管理 API 的 `lastStartAt` / 按日流量）。
    pub fn note_proxy_started(&self, name: &str, proxy_type: &str, user: &str, client_id: &str) {
        self.observ
            .metrics()
            .note_proxy_started(name, proxy_type, user, client_id);
    }

    /// 记录一次 `CloseProxy` / 兜底回收（官方管理 API 的 `lastCloseAt`）。
    pub fn note_proxy_closed(&self, name: &str) {
        self.observ.metrics().note_proxy_closed(name);
    }

    /// 官方管理 API 的按代理统计（在线 + 离线保留项）。
    pub fn official_proxy_stats(&self) -> Vec<observability::ProxyStatsSnapshot> {
        self.observ.metrics().official_proxy_stats()
    }

    /// 按 `(name, type)` 的在途连接数（官方管理 API 的 `curConns` 用）。
    pub fn proxy_active_connections(&self) -> HashMap<(String, String), i64> {
        self.observ.metrics().proxy_active_connections()
    }

    /// 官方 `PruneOfflineProxies` / `ClearOfflineProxies`：清除所有不在线代理统计。
    /// 返回 `(cleared, total)`。
    pub fn official_prune_offline_proxies(&self) -> (usize, usize) {
        let active: HashSet<String> = {
            let clients = self.clients.lock().unwrap_or_else(|e| e.into_inner());
            let mut active: HashSet<String> = clients
                .values()
                .flat_map(|client| client.proxy_names())
                .collect();
            drop(clients);
            // NLink 暂停续传窗口内：监听器 / 端口仍活着，不能把它们算作
            // "离线代理"清掉，否则续传成功后流量历史与启停时间会丢。
            let suspended = self.suspended.lock().unwrap_or_else(|e| e.into_inner());
            for session in suspended.values() {
                active.extend(session.client.proxy_names());
            }
            active
        };
        self.observ.metrics().prune_offline_proxies(&active)
    }

    /// 官方 `/api/serverinfo` 的 `totalTrafficIn/Out`（今天 UTC 的累计）。
    pub fn official_today_traffic(&self) -> (u64, u64) {
        self.observ.metrics().today_traffic_totals()
    }

    /// 挂上 xtcp 牵线中心（只有配置了 `p2p_port` 时才调）。
    pub fn attach_p2p(&self, hub: Arc<P2PHub>) {
        *self.p2p.lock().unwrap_or_else(|e| e.into_inner()) = Some(hub);
    }

    /// 取牵线中心；None 表示未启用 P2P。
    pub fn p2p(&self) -> Option<Arc<P2PHub>> {
        self.p2p.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// 挂上 VirtualNet 转发中枢（只有配置了 `vnet_port` 时才调）。
    #[cfg(feature = "vnet")]
    pub fn attach_vnet(&self, hub: Arc<crate::vnet::VnetHub>) {
        *self.vnet.lock().unwrap_or_else(|e| e.into_inner()) = Some(hub);
    }

    /// 取 VirtualNet 中枢；None 表示未启用虚拟网络。
    #[cfg(feature = "vnet")]
    pub fn vnet(&self) -> Option<Arc<crate::vnet::VnetHub>> {
        self.vnet.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// 面板/API 用的布尔视图：`vnet` feature 关掉时恒为 false。
    /// 调用方（api_v2）不该关心 feature 是否存在。
    #[cfg(feature = "vnet")]
    pub fn vnet_enabled(&self) -> bool {
        self.vnet().is_some()
    }

    /// 同 [`Self::vnet_enabled`]，未编译 vnet 时的恒定实现。
    #[cfg(not(feature = "vnet"))]
    pub fn vnet_enabled(&self) -> bool {
        false
    }

    pub fn attach_vhosts(&self, table: Arc<VhostTable>) {
        *self.vhosts.lock().unwrap_or_else(|e| e.into_inner()) = Some(table);
    }

    pub fn vhosts(&self) -> Option<Arc<VhostTable>> {
        self.vhosts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// 尝试登记一个客户端；超出 `max_clients` 时返回 `None`。
    pub fn insert(&self, client: Arc<ClientState>) -> Option<LimitGuard> {
        let run_id = client.run_id();
        let (old, permit) = {
            let mut g = self.clients.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(old) = g.get(&run_id).cloned() {
                // 同一 run_id 的新控制连接替换旧会话：沿用原 client 名额，
                // 待旧控制任务退出时归还它自己的 Permit。
                g.insert(run_id, client.clone());
                let inherited = old.take_limit_guard().or(Some(LimitGuard(None)));
                (Some(old), inherited)
            } else {
                let permit = self.client_limit.try_acquire()?;
                g.insert(run_id, client.clone());
                (None, Some(LimitGuard(Some(permit))))
            }
        };
        // 新登录的续传令牌在 `insert` 之前就已签发并下发；若调用方还没登记
        // 令牌归属（旧调用顺序 / 测试直接调 `insert`），这里补登记一次。
        // 新会话尚未写入 `nlink` 时，同 run_id 替换沿用它即将接管的旧 session。
        if client.resume_token_generation().is_some() {
            let session = client
                .nlink()
                .map(|st| st.session)
                .or_else(|| old.as_ref().and_then(|o| o.nlink()).map(|st| st.session));
            if let Some(session) = session {
                self.claim_resume_token_owner(session, &client);
            }
        }
        if let Some(old) = old {
            old.mark_replaced();
            // 先收回旧代理/端口，新会话随后可以立即重新注册同一端口。
            self.cleanup_client(&old);
            self.metrics().clients_active.dec();
        }
        self.metrics().clients_total.inc();
        self.metrics().clients_active.inc();
        self.note_client_online(&client);
        Some(permit.expect("新分支已拿到 permit；替换分支继承了原 guard"))
    }

    pub fn get(&self, run_id: &str) -> Option<Arc<ClientState>> {
        self.clients
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(run_id)
            .cloned()
    }

    /// 按 `run_id` 取一个在线客户端（面板管理操作用）。
    pub fn client(&self, run_id: &str) -> Option<Arc<ClientState>> {
        self.clients
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(run_id)
            .cloned()
    }

    pub fn remove(&self, run_id: &str) -> Option<Arc<ClientState>> {
        let c = self
            .clients
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(run_id);
        if let Some(c) = &c {
            self.metrics().clients_active.dec();
            self.cleanup_client(c);
        }
        c
    }

    /// 仅当在线表里该 `run_id` 仍指向 `owner` 时才摘除。
    ///
    /// 与先 `get` 再 `remove` 相比，身份判断与摘表在同一把锁内完成：同 run_id
    /// 的新会话若刚好在两者之间 `insert`，不会把新会话误摘掉。返回 `None`
    /// 表示在线表已不归这个 owner（被踢 / 被替换），调用方按对象身份清理。
    pub fn remove_if_owner(
        &self,
        run_id: &str,
        owner: &Arc<ClientState>,
    ) -> Option<Arc<ClientState>> {
        let c = {
            let mut g = self.clients.lock().unwrap_or_else(|e| e.into_inner());
            if !g.get(run_id).is_some_and(|c| Arc::ptr_eq(c, owner)) {
                return None;
            }
            g.remove(run_id)
        };
        if let Some(c) = &c {
            self.metrics().clients_active.dec();
            self.cleanup_client(c);
        }
        c
    }

    /// 在签发续传令牌**之前**登记 `client` 是 `session` 的令牌持有者。
    ///
    /// 新登录的令牌在 `Registry::insert` 之前签发，旧控制循环的 cleanup
    /// 可能与 `insert` 并发；此时 `clients` / `suspended` 都还看不到新会话，
    /// 仅靠它们判断「还有别的存活持有者」会漏掉刚签发的新令牌。提前登记
    /// （弱引用）后，旧循环的 cleanup 会保留令牌。同一对象重复登记只留一条；
    /// `client` drop 后弱引用失效，`cleanup_client` 也会主动摘除自己那一份。
    pub fn claim_resume_token_owner(&self, session: ConnectionId, client: &Arc<ClientState>) {
        let mut g = self.token_claims.lock().unwrap_or_else(|e| e.into_inner());
        let claims = g.entry(session).or_default();
        claims.retain(|w| w.upgrade().is_some_and(|c| !c.is_stopped()));
        if !claims
            .iter()
            .any(|w| w.upgrade().is_some_and(|c| Arc::ptr_eq(&c, client)))
        {
            claims.push(Arc::downgrade(client));
        }
    }

    /// `session` 是否还有除 `client` 外的存活续传令牌归属登记。
    ///
    /// 登记由 [`Self::claim_resume_token_owner`] 在签发令牌前写入，因此新登录
    /// 即使还没 `Registry::insert`（不在 `clients` / `suspended` 里），旧会话
    /// 的 cleanup 也能看到它，不能按旧代次把新令牌一起删掉。登记按 `Arc`
    /// 身份区分，不延长 `ClientState` 寿命（弱引用）。
    pub fn has_other_token_claim(&self, client: &Arc<ClientState>, session: ConnectionId) -> bool {
        let mut g = self.token_claims.lock().unwrap_or_else(|e| e.into_inner());
        let Some(claims) = g.get_mut(&session) else {
            return false;
        };
        claims.retain(|w| w.upgrade().is_some_and(|c| !c.is_stopped()));
        claims.iter().any(|w| {
            w.upgrade()
                .is_some_and(|other| !Arc::ptr_eq(&other, client) && !other.is_stopped())
        })
    }

    /// `session` 是否还被 `owner` 之外的**存活会话**占用：在线表、暂停表，
    /// 或续传令牌归属登记里还有别的 `ClientState`（不看待用令牌表）。
    fn session_has_other_live_owner(
        &self,
        session: ConnectionId,
        owner: &Arc<ClientState>,
    ) -> bool {
        let owned_by_other = |other: &Arc<ClientState>| {
            !Arc::ptr_eq(other, owner)
                && !other.is_stopped()
                && other.nlink().is_some_and(|st| st.session == session)
        };
        let online: Vec<Arc<ClientState>> = self
            .clients
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect();
        if online.iter().any(owned_by_other) {
            return true;
        }
        let waiting = self
            .suspended
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&session)
            .is_some_and(|e| !Arc::ptr_eq(&e.client, owner));
        waiting || self.has_other_token_claim(owner, session)
    }

    /// `session` 是否已被 `owner` 之外的会话占用：在线 / 暂停会话、待用
    /// 续传令牌条目，或令牌归属登记。
    ///
    /// 全新登录 / 续传失败后，服务端要用它决定能否把新签发的续传令牌绑到
    /// 客户端带来的 session id 上：只要别的持有者（在线会话、暂停会话、
    /// 待用令牌或预登记归属）还在用这个 id，就换一个随机 session id 并通过
    /// `TAG_SESSION` 告知客户端；否则就会像 Round 23 的 F2 那样，任何拿到
    /// `session_id + user + client_id` 的有效登录都能为别人的会话签出一张
    /// 令牌，等对方断线后 hijack 其监听器与端口。
    pub fn resume_session_occupied(&self, session: ConnectionId, owner: &Arc<ClientState>) -> bool {
        self.nlink().resume_tokens.has_pending(session)
            || self.session_has_other_live_owner(session, owner)
    }

    /// `session` 是否仍被 `owner` 之外的存活会话占用（不看待用令牌表）。
    ///
    /// 换过 session id 的登录在回收旧暂停会话后，用它判断旧 session 的待用
    /// 令牌是否已经无人持有，可以顺手丢弃（否则会留到 TTL 才清）。
    pub fn resume_session_has_live_owner(
        &self,
        session: ConnectionId,
        owner: &Arc<ClientState>,
    ) -> bool {
        self.session_has_other_live_owner(session, owner)
    }

    /// 摘除 `client` 自己的令牌归属登记（最终回收时调用）。
    fn release_token_claim(&self, client: &Arc<ClientState>) {
        let Some(session) = client.nlink().map(|st| st.session) else {
            return;
        };
        let mut g = self.token_claims.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(claims) = g.get_mut(&session) {
            claims.retain(|w| w.upgrade().is_some_and(|c| !Arc::ptr_eq(&c, client)));
            if claims.is_empty() {
                g.remove(&session);
            }
        }
    }

    /// 丢掉已死 / 已停止的令牌归属登记，避免 churn 留下空表项（5s sweep 调用）。
    fn prune_token_claims(&self) {
        let mut g = self.token_claims.lock().unwrap_or_else(|e| e.into_inner());
        g.retain(|_, claims| {
            claims.retain(|w| w.upgrade().is_some_and(|c| !c.is_stopped()));
            !claims.is_empty()
        });
    }

    /// 同 NLink `session` 是否还有**另一个**存活且已拿到续传令牌代次的
    /// `ClientState`（在线或暂停等待续传）。
    ///
    /// 用于 `cleanup_client`：被同 run_id 新连接替换的旧控制循环可能在替换
    /// **之后**才迟到刷新一次续传令牌 —— `issue_with_generation` 把新会话
    /// 的令牌降级成 `previous`，当前条目却变成旧循环刚签的那一代（代次比
    /// 新会话的更大）。旧循环随后回收时若照旧按自己的最新代次
    /// `forget_generation`，会把整条（含新会话的令牌）删掉，新会话下次
    /// 断线拿着自己的令牌回来续传就会失败。只要还有别的存活持有者，
    /// 令牌条目就归它，旧会话不能删；等它自己最终回收时再清理。
    ///
    /// 除在线 / 暂停表外还查 [`Self::token_claims`]：新登录在 `insert` 之前
    /// 已经签发了令牌并按 [`Self::claim_resume_token_owner`] 登记归属，这段
    /// 预登记窗口里它两边都不在，只能靠归属登记识别。
    fn has_other_live_token_owner(&self, client: &Arc<ClientState>, session: ConnectionId) -> bool {
        let owns_token = |other: &Arc<ClientState>| {
            !Arc::ptr_eq(other, client)
                && !other.is_stopped()
                && other.resume_token_generation().is_some()
                && other.nlink().is_some_and(|st| st.session == session)
        };
        let online: Vec<Arc<ClientState>> = self
            .clients
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect();
        if online.iter().any(owns_token) {
            return true;
        }
        // 新会话可能已经断线进入续传等待：它不在 `clients` 里，但令牌仍
        // 必须留到它续传成功或 TTL 到期（`sweep_suspended` → `reclaim_suspended`
        // → `cleanup_client` 自己会清理）。
        let waiting = self
            .suspended
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&session)
            .map(|e| e.client.clone());
        waiting.is_some_and(|other| owns_token(&other))
            || self.has_other_token_claim(client, session)
    }

    /// 回收一个客户端的全部外部资源（代理 / 域名 / visitor / 端口）。
    ///
    /// **不**负责从 `clients` 表里摘除，也**不**动 `clients_active`：
    /// 这两件事由调用方按语义处理 —— 正常下线要在摘表后减一次；
    /// 续传过期回收时它早就不在表里了，不能再减。
    fn cleanup_client(&self, c: &Arc<ClientState>) {
        self.cleanup_client_with(c, false);
    }

    /// 同 [`Self::cleanup_client`]，但**保留**本会话的续传令牌条目。
    ///
    /// 用于 [`Self::reclaim_suspended_for_login`]：全新登录在回收同身份旧暂停
    /// 会话**之前**已经签发了本次会话的新令牌（且旧循环可能刚把该条目覆盖成
    /// 自己更晚的一代）。此时按旧代次 `forget_generation` 会把新令牌一并删掉；
    /// 条目留给新会话自己的 cleanup / TTL 清理。
    fn cleanup_client_preserving_token(&self, c: &Arc<ClientState>) {
        self.cleanup_client_with(c, true);
    }

    fn cleanup_client_with(&self, c: &Arc<ClientState>, preserve_token: bool) {
        // 从在线表摘除 / 被替换 / 被踢 ⇒ 立刻归还 `max_clients` 名额。
        // 不能等最后一个 `Arc<ClientState>` 释放：迟到的端口后端 / vhost /
        // visitor 记录可能还持有旧对象，名额就会被一起钉住（即使在线表与
        // `clients_active` 都已经减过）。同 run_id 替换时名额已先被
        // `Registry::insert` 移到新 ClientState，这里的 take 返回 None。
        c.take_limit_guard();
        // 自己的令牌归属登记先摘掉；若新登录已在 insert 前登记，别的存活
        // 归属仍在，下面的 `has_other_live_token_owner` 会保留令牌。
        self.release_token_claim(c);
        // NLink 续传令牌：会话**最终回收**（续传到期 / 被拒绝 / 被踢 / 被替换 /
        // 普通断开）时立刻丢弃本会话那一代令牌，而不是等 1h TTL 到点。
        //
        // 只按代次删：同一 `ConnectionId` 可能已经因为新的登录 / 刷新签发了
        // 更新一代的令牌，旧会话的清理不能把它一并删掉（见
        // `PendingTokens::forget_generation`）。但同 session 已有别的存活会话
        // 接管时（包括已暂停等待续传的新会话），旧循环迟到刷新出的更新代次
        // 不能作为删除依据 —— 那一代只是把新会话的令牌挤到了 previous 宽限位，
        // 整条删掉会让新会话下次断线续传失败。从未签过令牌的会话代次为 0，
        // 不会误删任何条目。
        if let (Some(generation), Some(st)) = (c.resume_token_generation(), c.nlink()) {
            if preserve_token {
                debug!(
                    session = %st.session,
                    generation,
                    "登录回收旧暂停会话：保留续传令牌条目（可能属于已签发的新会话）"
                );
            } else if self.has_other_live_token_owner(c, st.session) {
                debug!(
                    session = %st.session,
                    generation,
                    "同 session 仍有存活持有者，保留续传令牌条目"
                );
            } else {
                self.nlink()
                    .resume_tokens
                    .forget_generation(st.session, generation);
            }
        }
        // 这个客户端被回收时还挂着几个代理，`proxies_active` 就得减几个。
        //
        // 客户端**主动**关代理走的是 `CloseProxy`，那条路径自己已经减过了；
        // 但被 kill / 断网时它根本发不出这条消息，只有这里能兜底 ——
        // 否则面板上的"生效代理"只增不减，跑几天全是水分。
        // 必须趁 `stop()` 清空名册**之前**取数，之后再取永远是 0。
        let proxy_names = c.proxy_names();
        let outstanding = proxy_names.len() as i64;
        for name in &proxy_names {
            self.note_proxy_closed(name);
        }
        c.stop();
        // 官方 `closeProxy`：控制连接断开 / 会话被替换 / 被踢时，对每个仍挂着
        // 的代理都触发一次通知型 `CloseProxy`（`go func(){ CloseProxy }` 语义，
        // 不阻塞清理）。显式 `CloseProxy` 消息路径已先 `stop_proxy` 摘掉代理，
        // 这里 `proxy_names` 不含它，不会重复通知。
        if !proxy_names.is_empty() {
            let plugins = self.plugins();
            if !plugins.is_empty() {
                let login = nfrp_common::frp::msg::Login {
                    user: c.user.clone(),
                    metas: c.login_metas(),
                    ..Default::default()
                };
                let user = nfrp_common::plugin::user_info(&login, &c.run_id());
                let contents: Vec<_> = proxy_names
                    .iter()
                    .filter_map(|name| {
                        nfrp_common::plugin::content_with_user(
                            &nfrp_common::frp::msg::CloseProxy {
                                proxy_name: name.clone(),
                            },
                            user.clone(),
                        )
                        .ok()
                    })
                    .collect();
                if !contents.is_empty() {
                    if let Ok(handle) = tokio::runtime::Handle::try_current() {
                        handle.spawn(async move {
                            for content in contents {
                                plugins
                                    .notify(nfrp_common::plugin::OP_CLOSE_PROXY, content)
                                    .await;
                            }
                        });
                    }
                }
            }
        }
        if outstanding > 0 {
            self.metrics().proxies_active.add(-outstanding);
        }
        // Round 22 Finding 2：客户端被回收 / 踢出 / 续传超时后，其各代理的
        // NLink 限流桶也一并释放，避免只能等 10 分钟空闲 TTL。
        for name in &proxy_names {
            self.forget_nlink_rate_bucket(&c.user, name);
        }
        // 客户端的 http/https 域名要一并回收，否则域名会一直被占着
        if let Some(t) = self.vhosts() {
            t.unregister_client(c);
        }
        // stcp / xtcp 的代理名同理
        self.visitors.unregister_client(c);
        // 它占的公网端口（含 group 成员身份）也要收回
        self.release_ports_of(c);
        // 官方客户端登记表：在线表里已没有它（或已被新会话替换）时标离线，
        // 保留 hostname / version / 首连 / 最近连接时间供 `/api/clients` 查询。
        self.note_client_offline_if_gone(c);
    }

    /// 控制连接断开、进入续传等待：从在线表摘掉，但**保留全部资源**。
    ///
    /// 返回的 `Arc<ClientState>` 由调用方放进 [`Self::suspend`]；
    /// 监听器仍然持有同一份 Arc，所以公网端口在续传窗口内继续可连接。
    pub fn detach(&self, run_id: &str) -> Option<Arc<ClientState>> {
        let c = self
            .clients
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(run_id)?;
        self.metrics().clients_active.dec();
        self.note_client_offline(&c);
        Some(c)
    }

    /// 把暂停的会话放进等待表。
    ///
    /// 同名 key 已经挂着**另一个** `ClientState` 时拒绝覆盖：否则后登录的
    /// 一条（可能只是复用了同一个 session id 的新会话）会把真正的暂停会话
    /// 顶掉，合法客户端再回来时拿到的是空壳。冲突时新条目就地回收。
    /// 返回 `true` 表示已登记。
    pub fn suspend(&self, id: ConnectionId, entry: SuspendedSession) -> bool {
        self.sweep_suspended();
        let mut g = self.suspended.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(old) = g.get(&id) {
            if !Arc::ptr_eq(&old.client, &entry.client) {
                drop(g);
                warn!(
                    session = %id,
                    "同一 session id 已有暂停会话，拒绝覆盖（后到的会话按普通断开回收）"
                );
                self.reclaim_suspended(entry);
                return false;
            }
        }
        g.insert(id, entry);
        true
    }

    /// 取一个仍有效的暂停会话（一次性：续传成功后从表里移除）。
    ///
    /// **先校验身份再摘除**：只认 connection id 的话，任何拿到（或猜到）
    /// 该 id 的登录都能把别人的暂停会话取走并 `reclaim` —— 一条合法的
    /// 重连就会被降级成"新会话"，监听器 / 端口全被回收。身份不匹配时
    /// 原样留在表里，等真正的客户端回来。
    ///
    /// 过期条目会在这里就地回收，不会把端口留给下一位续传者。
    pub fn take_suspended_if(
        &self,
        id: ConnectionId,
        user: &str,
        client_id: &str,
    ) -> Option<SuspendedSession> {
        let now = Instant::now();
        let mut g = self.suspended.lock().unwrap_or_else(|e| e.into_inner());
        let e = g.get(&id)?;
        if e.expires_at <= now {
            let expired = g.remove(&id)?;
            drop(g);
            self.reclaim_suspended(expired);
            return None;
        }
        if e.user != user || e.client_id != client_id {
            return None;
        }
        g.remove(&id)
    }

    /// 清掉过期会话并回收其端口 / 监听器，返回清理数量。
    pub fn sweep_suspended(&self) -> usize {
        let now = Instant::now();
        let expired: Vec<SuspendedSession> = {
            let mut g = self.suspended.lock().unwrap_or_else(|e| e.into_inner());
            let ids: Vec<ConnectionId> = g
                .iter()
                .filter(|(_, v)| v.expires_at <= now)
                .map(|(k, _)| *k)
                .collect();
            ids.into_iter().filter_map(|k| g.remove(&k)).collect()
        };
        let n = expired.len();
        for e in expired {
            self.reclaim_suspended(e);
        }
        n
    }

    /// 当前正在等待 NLink 续传的会话数（测试 / 观测用）。
    pub fn suspended_count(&self) -> usize {
        self.suspended
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    /// 5 秒周期清理：过期暂停会话 + 过期续传令牌 + 过期续传元数据。
    ///
    /// 会话到期会走 [`Self::reclaim_suspended`] ⇒ `cleanup_client` 忘掉它那一代
    /// 续传令牌；这里再 `sweep` 一遍令牌表 / 元数据表，清掉那些没走到
    /// cleanup 的过期条目（例如登录后立刻断开、令牌还挂在表里的 churn 场景）。
    /// 返回 `(回收的暂停会话数, 清掉的过期令牌数, 清掉的过期续传元数据数)`。
    pub fn sweep_expired(&self) -> (usize, usize, usize) {
        let sessions = self.sweep_suspended();
        let rt = self.nlink();
        let tokens = rt.resume_tokens.sweep();
        let resume_meta = rt.resume.sweep();
        // 自动分配端口粘性也按 24h 过期：周期清理顺手清一次，查找 / 写入时
        // 还有惰性清理兜底。返回值签名不变（调用方只关心前三类）。
        self.prune_expired_auto_ports();
        self.prune_token_claims();
        // Round 22 Finding 2：NLink 限流令牌桶也按空闲 TTL 清理；查询 / 插入
        // 路径在上限压力下还有惰性清理兜底（`RateLimiter::acquire_at`）。
        let pruned_buckets = rt.limiter.sweep();
        if pruned_buckets > 0 {
            debug!(pruned_buckets, "回收空闲的 NLink 限流令牌桶");
        }
        (sessions, tokens, resume_meta)
    }

    /// 全新登录（不是 NLink 续传）时，回收属于同一客户端身份的暂停会话。
    ///
    /// 客户端断线后旧 `ClientState` 会带着监听器、端口、域名和 visitor 记录
    /// 在 `suspended` 里等 `resume_ttl`（默认 30s，最长 600s）。若客户端进程
    /// 重启或续传失败（token 失效 / 传输参数变化），新控制连接不会命中
    /// `take_suspended_if`，而是走全新登录；此时旧会话若还留着，新会话的
    /// `NewProxy` 会撞上"端口 / 域名已被占用"，而客户端收到失败回执后不会
    /// 重试 —— 等旧会话 TTL 到期把监听器收掉，隧道就永久断了。
    ///
    /// 这里按身份回收：同一 `user` 下 `client_id` 相同（固定 clientId 的
    /// 重启 / 续传失败）或 `run_id` 相同（同一会话标识重登）。同一 `user`
    /// 下 `client_id` / `run_id` 都变了的进程重启，由
    /// [`Self::reclaim_suspended_conflicts`] 在资源冲突时兜底。
    ///
    /// 只在"本次没有成功续传"的分支调用，因此不会碰合法 NLink 续传的会话。
    /// 返回实际回收的会话数。
    ///
    /// 回收时不按旧代次忘掉续传令牌：调用方（全新登录）在回收之前已经为本次
    /// 会话签发了新令牌，且旧循环的迟到刷新可能已把该条目变成旧代次。若这里
    /// `forget_generation`，会把新会话的令牌一并删掉；留给新会话 cleanup / TTL。
    pub fn reclaim_suspended_for_login(&self, user: &str, client_id: &str, run_id: &str) -> usize {
        self.reclaim_suspended_for_login_except(user, client_id, run_id, None)
    }

    /// 同 [`Self::reclaim_suspended_for_login`]，但**保留** `keep_session`
    /// 这条仍由待用续传令牌保护的暂停会话。
    ///
    /// 用于“续传没命中、退回全新登录”的路径。若本次连接带来的 `session_id`
    /// 仍是某条暂停会话的 id 且它有待用令牌，而客户端没有出示能通过校验的
    /// 令牌，那么它可能只是个知道 `session_id + user + client_id` 的冒名者：
    /// 此时直接把受害者的暂停会话回收，等于让一次无令牌尝试毁掉对方的隧道。
    /// 保留这条暂停会话，让真正的客户端之后还能带令牌回来续传；合法客户端
    /// 若确实丢了令牌，紧随其后的 `NewProxy` 冲突回收会兜底（同 user 的
    /// 资源冲突仍按既有语义处理）。旧客户端（无待用令牌）不受影响，仍按
    /// 身份立即回收。
    pub fn reclaim_suspended_for_login_except(
        &self,
        user: &str,
        client_id: &str,
        run_id: &str,
        keep_session: Option<ConnectionId>,
    ) -> usize {
        let entries: Vec<SuspendedSession> = {
            let mut g = self.suspended.lock().unwrap_or_else(|e| e.into_inner());
            let token_protected_keep =
                keep_session.filter(|id| self.nlink().resume_tokens.has_pending(*id));
            let ids: Vec<ConnectionId> = g
                .iter()
                .filter(|(id, e)| {
                    e.user == user
                        && (e.client_id == client_id || e.run_id == run_id)
                        && token_protected_keep != Some(**id)
                })
                .map(|(id, _)| *id)
                .collect();
            ids.into_iter().filter_map(|id| g.remove(&id)).collect()
        };
        let n = entries.len();
        for e in entries {
            let SuspendedSession { client, slot, .. } = e;
            self.cleanup_client_preserving_token(&client);
            drop(slot);
        }
        n
    }

    /// 新会话的 `NewProxy` 与暂停会话遗留的资源冲突时，回收**真正占着冲突资源**
    /// 的暂停会话。
    ///
    /// 为什么需要它：客户端默认 `client_id` 是 `client-{pid}`、`run_id` 每次
    /// 进程启动都新生成；重启后新登录与旧暂停会话的 `user` 可能相同，但
    /// `client_id` / `run_id` 都变了 —— 仅靠 [`Self::reclaim_suspended_for_login`]
    /// 无法识别。这里只在 `NewProxy` 实际失败后调用，并且只回收与本次
    /// `NewProxy` 争用同一端口 / 域名 / visitor 名的暂停会话，不影响只是
    /// 暂时离线、资源不冲突的其他会话。
    ///
    /// 只回收**同一 user** 的暂停会话：跨租户的端口 / 域名冲突不能靠一次
    /// `NewProxy` 就把对方还等着续传的会话拆掉（那等于让任意新用户顶掉别人
    /// 的暂停会话）。`remote_port == 0` 的自动端口也要处理：此时没有具体端口
    /// 可比对，改为看暂停会话是否占着 `auto_ports` 范围内的候选端口 ——
    /// 允许端口全被它占着时，不回收就永远分配不到端口。
    ///
    /// 先清掉已过期的暂停会话（它们本就不该再挡路），返回值包含这部分。
    /// 调用方只有在返回 `> 0` 时才应重试注册（避免无意义的重复尝试）。
    ///
    /// `auto_ports` 语义与 [`Self::pick_free_allowed_port`] 一致：`None` =
    /// 不限制（1024..=65535），`Some(&[])` = 一个候选都没有。
    ///
    /// vhost 分组路由的回收还要求候选路由通过该组的身份与认证校验：
    /// 同组、同 `routeByHTTPUser` 且 `group_key` 正确时，`register` 会直接
    /// 把它作为新成员加入，无需回收；**tcpmux 组**还要求 `httpUser` /
    /// `httpPassword` 一致（HTTP / HTTPS 组不比较这两个字段，整组用首成员
    /// 凭据）。组名不同、没带 group、密钥不一致或 tcpmux 认证配置不一致时
    /// 都不回收，保留暂停会话并让原注册错误返回。否则同 user 的新会话可以
    /// 用错误的 `group_key`（甚至换一个组名 / 不带组）把仍在续传窗口内的
    /// 组路由整条顶掉。
    ///
    /// 整会话回收还会删掉暂停会话的**全部** vhost 路由，所以候选若只与
    /// 其中一条普通兄弟路由 / TCP 端口 / visitor 冲突、却没有通过该会话
    /// 全部分组路由的组认证，就不能整会话清理（否则分组域名会变空，错误
    /// `group_key` 的候选随后可作为首个成员抢注）。此时：
    /// * vhost 候选改为**路由级**回收，只摘掉与本次 `NewProxy` 真正冲突且
    ///   可回收的路由（分组兄弟路由原样保留，仍归暂停会话所有）；
    /// * 非 vhost 候选无法只摘路由，保留暂停会话并让原注册错误返回。
    ///
    /// 只有候选已通过全部分组路由的组认证时，才执行原有整会话回收。返回值
    /// 是「整会话回收的会话数 + 路由级回收的会话数」，调用方据此重试。
    pub fn reclaim_suspended_conflicts(
        &self,
        cfg: &nfrp_common::config::ServerConfig,
        user: &str,
        auto_ports: Option<&[nfrp_common::config::PortRange]>,
        m: &nfrp_common::frp::msg::NewProxy,
    ) -> usize {
        let mut reclaimed = self.sweep_suspended();
        let candidates: Vec<(ConnectionId, Arc<ClientState>)> = {
            let g = self.suspended.lock().unwrap_or_else(|e| e.into_inner());
            g.iter()
                .filter(|(_, e)| e.user == user)
                .map(|(id, e)| (*id, e.client.clone()))
                .collect()
        };
        let mut conflicting: Vec<ConnectionId> = Vec::new();
        let mut route_scoped = 0usize;
        for (id, client) in &candidates {
            if !self.suspended_conflicts_with(client, cfg, auto_ports, user, m) {
                continue;
            }
            // 整会话清理会连带 `cleanup_client` 里的 `unregister_client`，把该
            // 暂停会话**所有**分组 vhost 路由一起删掉。候选只有通过这些分组
            // 路由的组凭据校验时，才允许整会话回收；否则错误 group_key 的
            // 候选可借普通兄弟路由 / 端口 / visitor 冲突清空分组域名后再抢注
            // 为首个成员。
            if self.candidate_authorized_for_suspended_groups(client, user, m) {
                conflicting.push(*id);
                continue;
            }
            // 未通过组认证：改用**路由级**回收，只摘掉本次 NewProxy 真正冲突
            // 且有权回收的 vhost 路由；受保护的分组兄弟路由原样保留，仍归
            // 暂停会话所有并可在 TTL 内续传。非 vhost 的端口 / visitor 冲突
            // 无法只摘路由，只能保留暂停会话并让原注册错误返回。
            if let Some(removed) = self.remove_reclaimable_vhost_conflicts(client, cfg, user, m) {
                if removed > 0 {
                    route_scoped += 1;
                }
            }
        }
        if conflicting.is_empty() {
            return reclaimed + route_scoped;
        }
        let entries: Vec<SuspendedSession> = {
            let mut g = self.suspended.lock().unwrap_or_else(|e| e.into_inner());
            conflicting.iter().filter_map(|id| g.remove(id)).collect()
        };
        for e in entries {
            self.reclaim_suspended(e);
            reclaimed += 1;
        }
        reclaimed + route_scoped
    }

    /// 候选 `m` 是否通过了暂停会话 `client` 名下**全部**分组 vhost 路由的
    /// 组认证（同租户 + 同组名 + 正确 `group_key`；tcpmux 组还要
    /// `httpUser` / `httpPassword` 一致）。
    ///
    /// 整会话回收会删掉该会话的全部分组路由，所以只要它还有分组路由，回收
    /// 前就必须通过本检查。没有分组路由 / 没有 vhost 表时返回 `true`。
    fn candidate_authorized_for_suspended_groups(
        &self,
        client: &Arc<ClientState>,
        user: &str,
        m: &nfrp_common::frp::msg::NewProxy,
    ) -> bool {
        let Some(table) = self.vhosts() else {
            return true;
        };
        // 组认证只看 user / group / group_key / http_user / http_pwd；
        // kind 与 locations 只是 `VhostReclaimProbe` 的占位字段（非 vhost
        // 候选的端口 / visitor 冲突也要过这道门，不能装作没有分组路由）。
        let locations: [String; 0] = [];
        let probe = vhost_reclaim_probe(
            m,
            user,
            vhost_kind_for_proxy(&m.proxy_type).unwrap_or(VhostKind::Http),
            &locations,
        );
        table.candidate_authorized_for_client_groups(client, &probe)
    }

    /// 候选 `m` 是 vhost 时，对暂停会话 `client` 做**路由级**回收：只摘掉
    /// 与 `m` 真正冲突且可回收的 vhost 路由，保留其它路由（含分组兄弟路由）。
    ///
    /// 返回 `Some(摘掉的路由条数)`；`m` 不是 vhost 类型（或没有 vhost 表）时
    /// 返回 `None`，调用方不能做路由级回收。只读冲突判定见
    /// [`VhostTable::remove_reclaimable_conflicting_routes`]。
    fn remove_reclaimable_vhost_conflicts(
        &self,
        client: &Arc<ClientState>,
        cfg: &nfrp_common::config::ServerConfig,
        user: &str,
        m: &nfrp_common::frp::msg::NewProxy,
    ) -> Option<usize> {
        let kind = vhost_kind_for_proxy(&m.proxy_type)?;
        let domains = vhost_reclaim_domains(cfg, m);
        if domains.is_empty() {
            return Some(0);
        }
        let locations = vhost_reclaim_locations(kind, m);
        let table = self.vhosts()?;
        let probe = vhost_reclaim_probe(m, user, kind, &locations);
        Some(table.remove_reclaimable_conflicting_routes(client, &domains, &probe))
    }

    /// 暂停会话 `client` 是否占着与 `m` 冲突的资源。
    ///
    /// 判据分别镜像 `reserve_port` / `VhostTable::register` / `VisitorTable::register`
    /// 的冲突分支；只读，不修改任何表。
    ///
    /// vhost 分支把候选路由的 `group` / `group_key` / 认证 scope 一并交给
    /// [`VhostTable::reclaimable_conflict_owners`]：暂停中的分组路由只有
    /// 在候选路由确实与本组身份 + 密钥匹配、但组参数不同（`register`
    /// 会报冲突）时才可回收；组密钥错误或 tcpmux 认证配置不一致属于认证
    /// 失败，不能靠回收暂停会话绕过。
    fn suspended_conflicts_with(
        &self,
        client: &Arc<ClientState>,
        cfg: &nfrp_common::config::ServerConfig,
        auto_ports: Option<&[nfrp_common::config::PortRange]>,
        user: &str,
        m: &nfrp_common::frp::msg::NewProxy,
    ) -> bool {
        let conflicts = match m.proxy_type.as_str() {
            "tcp" | "udp" => {
                let proto = PortProtocol::for_proxy_type(&m.proxy_type);
                let ports = self.ports.lock().unwrap_or_else(|e| e.into_inner());
                if m.remote_port == 0 {
                    // 自动端口：没有单一目标端口可查，判据是「这个暂停会话是否
                    // 占着允许范围内、**同一协议**的候选端口」。`None` = 全端口
                    // （与 `pick_free_allowed_port` 的 1024..=65535 一致）。
                    let in_allowed = |port: u16| match auto_ports {
                        None => port >= 1024,
                        Some(ranges) => ranges.iter().any(|r| r.start <= port && port <= r.end),
                    };
                    ports.iter().any(|((p, port), pg)| {
                        *p == proto
                            && in_allowed(*port)
                            && pg.members.iter().any(|b| same_client(&b.client, client))
                    })
                } else {
                    ports
                        .get(&(proto, m.remote_port))
                        .is_some_and(|pg| pg.members.iter().any(|b| same_client(&b.client, client)))
                }
            }
            "http" | "https" | "tcpmux" => {
                let kind = vhost_kind_for_proxy(&m.proxy_type).expect("vhost 分支必有对应 kind");
                let domains = vhost_reclaim_domains(cfg, m);
                if domains.is_empty() {
                    false
                } else {
                    let locations = vhost_reclaim_locations(kind, m);
                    let Some(table) = self.vhosts() else {
                        return false;
                    };
                    let probe = vhost_reclaim_probe(m, user, kind, &locations);
                    domains.iter().any(|domain| {
                        table
                            .reclaimable_conflict_owners(domain, &probe)
                            .iter()
                            .any(|owner| same_client(owner, client))
                    })
                }
            }
            "stcp" | "xtcp" | "sudp" => self
                .visitors
                .get(&m.proxy_name)
                .is_some_and(|e| same_client(&e.client, client)),
            _ => false,
        };
        conflicts
    }

    /// 续传过期 / 被拒绝时回收资源。
    pub fn reclaim_suspended(&self, entry: SuspendedSession) {
        let SuspendedSession { client, slot, .. } = entry;
        self.cleanup_client(&client);
        drop(slot);
    }

    /// 续传命中：把同一个 `ClientState` 重新挂回在线表（新 run_id）。
    ///
    /// 名额沿用暂停时保留的 [`LimitGuard`]，不重新申请 —— 否则
    /// `max_clients` 会在续传瞬间被自己占两次。
    pub fn reattach(&self, client: Arc<ClientState>) {
        let run_id = client.run_id();
        self.note_client_online(&client);
        self.clients
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(run_id, client);
        self.metrics().clients_total.inc();
        self.metrics().clients_active.inc();
    }

    pub fn client_count(&self) -> usize {
        self.clients.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub(crate) fn client_proxy_counts(&self) -> (usize, usize) {
        let clients = self.clients.lock().unwrap_or_else(|e| e.into_inner());
        (
            clients.len(),
            clients.values().map(|c| c.proxy_count()).sum(),
        )
    }

    pub(crate) fn port_binding_count(&self) -> usize {
        self.ports.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// 定期清理所有客户端池里的超时空闲连接 / 排队用户。
    pub fn reap_client_pools(&self) {
        let clients: Vec<Arc<ClientState>> = self
            .clients
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect();
        for c in clients {
            c.reap_pool();
        }
    }

    /// 占用端口（或加入某个 group 共享它）。
    ///
    /// 规则与官方 frps 一致：
    /// - 端口没人用 -> 占用成功，并记下 group 名（返回 [`PortClaim::Fresh`]）；
    /// - group 名相同**且 group_key 相同** -> 视为同一组，追加一个后端（返回 [`PortClaim::Joined`]）；
    /// - group 名不同（或已有的是独占端口）-> 冲突；
    /// - group 名相同但 group_key 不同 -> 认证失败（对应官方 `ErrGroupAuthFailed`）。
    ///
    /// `group_key` 是**认证凭据**而非标签：只比对组名会让任何知道组名的客户端
    /// 混入他人的负载均衡组、分走该端口的流量份额（跨租户流量劫持）。
    /// 官方的 `TCPGroup.Listen` 在加入分支上做同样的校验。
    ///
    /// 返回值决定调用方要不要 bind 监听器 —— 见 [`PortClaim`]；`Joined`
    /// 仍需用 [`Self::has_listener`] 确认监听器是否真的就绪。
    pub fn reserve_port(
        &self,
        proto: PortProtocol,
        port: u16,
        group: &str,
        group_key: &str,
        proxy_name: &str,
        client: Arc<ClientState>,
    ) -> Result<PortClaim, String> {
        let mut g = self.ports.lock().unwrap_or_else(|e| e.into_inner());
        Self::reserve_port_locked(&mut g, proto, port, group, group_key, proxy_name, client)
    }

    /// [`Self::reserve_port`] 的已持锁实现（调用方必须持有 `ports` 锁）。
    ///
    /// 单独拆出来是给 [`Self::join_existing_tcp_group`] 用：反查同组端口与
    /// 加入成员必须在**同一次加锁**里完成，否则反查到的组可能在 `reserve`
    /// 之前刚好释放 / 被独占代理替代（stale），无法区分"组过期应回退自动
    /// 分配"和"group_key 真的不匹配应报错"。
    fn reserve_port_locked(
        g: &mut HashMap<(PortProtocol, u16), PortGroup>,
        proto: PortProtocol,
        port: u16,
        group: &str,
        group_key: &str,
        proxy_name: &str,
        client: Arc<ClientState>,
    ) -> Result<PortClaim, String> {
        match g.entry((proto, port)) {
            Entry::Vacant(v) => {
                v.insert(PortGroup::new(group, group_key, client, proxy_name));
                Ok(PortClaim::Fresh)
            }
            Entry::Occupied(mut o) => {
                let pg = o.get_mut();
                // 只有"两边都是非空且同名的组"才能共享端口。
                // 空 group 表示这个代理**不参与**分组，语义上就是独占 ——
                // 早先这里只比 `pg.name != group`，于是两个都没配 group 的代理
                // 反而被当成同组，端口冲突检测直接失效。
                //
                // **错误文案统一，不再区分原因**。
                //
                // 原先这里有**四种**可区分的文案，对未认证 / 低权限的调用方构成
                // 一个**枚举预言机**：
                //
                // | 返回的文案 | 泄露的信息 |
                // |---|---|
                // | "已被占用（另一个代理正在独占使用它）" | 该端口有人独占 |
                // | "已被组 [X] 占用，未指定 group 的代理不能共享它" | **组名 X** |
                // | "已被组 [X] 占用，与组 [Y] 不同" | **组名 X** |
                // | "组 [Y] 的 group_key 校验失败" | 组名存在且**组名猜对了** |
                //
                // ⇒ 攻击者逐个猜组名：只有"组名猜对"才会拿到第 4 条，
                //   于是**组名可枚举** —— 而组名正是官方 group 负载均衡的
                //   唯一共享凭据名。
                //
                // 与下面 `constant_time_eq` 的意图自相矛盾：那行注释写着
                //   "用常量时间比较，避免按字节泄露密钥前缀" —— 定长比较挡住了
                //   逐字节试探，**却用错误文案把整个组名送了出去**。
                //   又是一次"防线写对了、但同一件事的另一半没铺满"。
                //
                // 修法：所有失败原因共用**一条**文案（只承认"端口被占用"，
                //   既不说是谁占的、也不说组名对不对）。
                //   真正需要区分原因的只有服务端日志 —— 那走 `debug!`，不外泄。
                let reason = if pg.name.is_empty() {
                    "被另一个代理独占"
                } else if group.is_empty() {
                    "未指定 group 的代理不能共享"
                } else if pg.owner_user != client.user {
                    // **跨租户一律拒绝**。
                    //
                    // 原先这里没有这一条：判定只看 (组名, group_key)，
                    // 于是"知道组名"就能把工作连接挂到别人的公网端口上，
                    // 用户流量按轮询分给攻击者 —— 实测 6/12 条被劫持，
                    // 攻击者的内网服务收到了用户的请求（凭证收割 + 响应伪造）。
                    //
                    // 放在 `name != group` **之前**：这是更根本的理由
                    // （"这不是你的组"比"组名不同"更准确），
                    // 且与其它分支共用同一条对外文案，不新增可区分信息。
                    "跨租户不能共享端口"
                } else if pg.name != group {
                    "与占用方的 group 不同"
                } else if !nfrp_common::frp::msg::constant_time_eq(&pg.key, group_key) {
                    // 组名对得上但密钥不对 —— 与官方 ErrGroupAuthFailed 同义。
                    // 用常量时间比较，避免按字节泄露密钥前缀。
                    "group_key 校验失败"
                } else {
                    debug!(port, group = %group, "端口共享成功（同组、同租户且密钥正确）");
                    pg.push(client, proxy_name);
                    return Ok(PortClaim::Joined);
                };
                // 细节只进服务端日志（运维排查"为什么端口共享不上"需要它），
                // 回给调用方的文案**不含任何组名 / 占用者信息**。
                debug!(
                    proto = proto.as_str(),
                    port,
                    requested_group = %group,
                    reason,
                    "端口占用判定失败（细节仅服务端可见）"
                );
                Err(format!(
                    "端口 {port} 已被占用（可能与 group / group_key 配置有关，\
                     详情见服务端日志）"
                ))
            }
        }
    }

    /// `remotePort = 0` 的 TCP 组成员：在同一把 `ports` 锁内完成「加入已有
    /// 同组 / 没有同组则选空闲端口新建组」的原子裁决。
    ///
    /// 官方 frp 的 `TCPGroup` 以 `group` 为键：首成员拿到的真实端口记在
    /// `tg.realPort` 上，后续成员即使也发 `remotePort = 0`、只要 `groupKey`
    /// 正确且请求端口相同（都是 0）就直接加入并复用 `realPort`，不再向端口
    /// 管理器申请第二个端口（`server/group/tcp.go` 的 `else` 分支）。本实现
    /// 的端口组以 `(protocol, port)` 为键，所以自动分配前必须反查同组端口：
    /// 否则窄 `allowPorts` 下后来者会报 "no available port"，不限制时则把
    /// 同一组拆到两个端口上（一个端口只能到达一个后端）。
    ///
    /// 反查、group_key 校验、选空闲端口、占用都在本次加锁内完成：两个首成员
    /// 同时带 `remotePort = 0` 注册时，后到者要么看到先到者已建好的组并
    /// 加入，要么（先到者还没建组时）也只会挑同一个候选端口并由
    /// `reserve_port_locked` 判成 `Joined` —— 不会各自挑不同端口把组拆开。
    ///
    /// 已有同组候选必须同时满足：
    /// - 协议为 TCP、组名与 `group` 相同、归属当前 `client.user`
    ///   （跨租户同名组互不影响，保持既有"同租户才能共享"的边界）；
    /// - 组内仍有成员（空组在 `release_port_teardown` 里就会被移除，这里再
    ///   防一手）；
    /// - 端口仍在当前允许范围内（`allow`：`allowPorts` 与角色 `portRange`
    ///   的交集，`None` 表示未限制）—— 热重载收窄范围后不能继续复用范围外
    ///   的旧端口。注意这里**不**套用自动分配"从 1024 起"的下限：若组由
    ///   显式端口成员建在低端口，`remotePort = 0` 的成员按官方语义应加入
    ///   现有端口，而不是另选新端口。
    ///
    /// 返回：
    /// - `Ok(Some((port, PortClaim::Joined)))`：已加入同租户同名的现有组；
    /// - `Ok(Some((port, PortClaim::Fresh)))`：当前没有可用同组，已占用一个
    ///   空闲允许端口（跳过 `skip`，优先 `preferred_port`）并新建了组；
    /// - `Ok(None)`：`group` 为空，或没有可选空闲端口；
    /// - `Err(_)`：存在同组端口但 `group_key` 都不匹配 —— 与
    ///   [`Self::reserve_port`] 相同的冲突错误（不能静默另开一组）。
    ///
    /// `preferred_port`（自动端口粘性提示）若命中已有同组或当前空闲，优先
    /// 选它；避免历史遗留多个同名组端口时来回跳，也保留重注册的端口粘性。
    #[allow(clippy::too_many_arguments)]
    pub fn claim_auto_tcp_group_port(
        &self,
        group: &str,
        group_key: &str,
        proxy_name: &str,
        client: Arc<ClientState>,
        allow: Option<&[nfrp_common::config::PortRange]>,
        skip: &[u16],
        preferred_port: Option<u16>,
    ) -> Result<Option<(u16, PortClaim)>, String> {
        if group.is_empty() {
            return Ok(None);
        }
        let mut g = self.ports.lock().unwrap_or_else(|e| e.into_inner());
        let mut candidates: Vec<u16> = g
            .iter()
            .filter_map(|(&(proto, port), pg)| {
                (proto == PortProtocol::Tcp
                    && pg.name == group
                    && pg.owner_user == client.user
                    && !pg.members.is_empty()
                    && group_port_within_limits(port, allow))
                .then_some(port)
            })
            .collect();
        candidates.sort_unstable();
        if !candidates.is_empty() {
            let matching: Vec<u16> = candidates
                .iter()
                .copied()
                .filter(|port| {
                    g.get(&(PortProtocol::Tcp, *port)).is_some_and(|pg| {
                        nfrp_common::frp::msg::constant_time_eq(&pg.key, group_key)
                    })
                })
                .collect();
            if matching.is_empty() {
                // 同名组确实存在，只是 key 不对：交给 `reserve_port_locked`
                // 走同一套判定与同一句对外错误。不能把这次注册当成"没有组"
                // 去重新自动分配 —— 那会让错 key 的成员另起一个同名端口组。
                let port = preferred_port
                    .filter(|p| candidates.contains(p))
                    .unwrap_or(candidates[0]);
                return Self::reserve_port_locked(
                    &mut g,
                    PortProtocol::Tcp,
                    port,
                    group,
                    group_key,
                    proxy_name,
                    client,
                )
                .map(|claim| Some((port, claim)));
            }
            let port = preferred_port
                .filter(|p| matching.contains(p))
                .unwrap_or(matching[0]);
            let claim = Self::reserve_port_locked(
                &mut g,
                PortProtocol::Tcp,
                port,
                group,
                group_key,
                proxy_name,
                client,
            )?;
            debug!(
                port,
                group = %group,
                "remotePort = 0 的 TCP 成员复用同组现有端口"
            );
            return Ok(Some((port, claim)));
        }

        // 没有可复用同组（组已释放，或旧组端口都不在当前允许范围内）：
        // 选一个空闲允许端口并就地建组；选端口与占用同锁，首成员并发注册
        // 也只会落到同一个候选端口上（后到者由 reserve_port_locked 返回 Joined）。
        let Some(port) = pick_free_port_locked(&g, PortProtocol::Tcp, allow, skip, preferred_port)
        else {
            return Ok(None);
        };
        let claim = Self::reserve_port_locked(
            &mut g,
            PortProtocol::Tcp,
            port,
            group,
            group_key,
            proxy_name,
            client,
        )?;
        debug!(
            port,
            group = %group,
            "remotePort = 0 的 TCP 组自动分配新端口"
        );
        Ok(Some((port, claim)))
    }

    /// 把某个端口的监听器交给注册表托管。
    ///
    /// 调用方（`register_tcp` / `register_udp`）在 bind 成功后调它；TCP 端口
    /// 组的监听器通常由 `Fresh` 成员绑定，但监听器尚未就绪时加入的 `Joined`
    /// 成员也会补 bind 并调用这里（见 [`Self::has_listener`]）。之后监听器的
    /// 存活就只跟"端口还有没有后端"有关，
    /// 与创建它的那个客户端是否掉线无关。
    ///
    /// 返回 `Err(handle)` 表示该端口上已经**没有这条代理的占位**：`cleanup_client`
    /// 可能趁着 bind 的 await 把 `PortGroup` 整个收走了（被踢 / 被替换），
    /// 或者端口已被别的客户端重新占用。此时 `handle` 没有被任何地方保存，
    /// 调用方**必须**自己 abort 并 await 刚 spawn 的监听任务 —— 否则它会脱离
    /// 注册表永久监听端口，既没有回收者也无法被停止。`Err` 把 `JoinHandle`
    /// 原样还回来，正是为了让调用方既能 abort 又能确认它已经退出。
    ///
    /// 除了"端口组还在不在"，这里还校验组里确实有 `(client, proxy_name)`
    /// 这个成员：只看 `ports.get_mut(&(proto, port))` 会把监听器挂到别人刚建的新组上。
    pub fn attach_listener(
        &self,
        proto: PortProtocol,
        port: u16,
        client: &Arc<ClientState>,
        proxy_name: &str,
        handle: tokio::task::JoinHandle<()>,
    ) -> Result<(), tokio::task::JoinHandle<()>> {
        let mut g = self.ports.lock().unwrap_or_else(|e| e.into_inner());
        let Some(pg) = g.get_mut(&(proto, port)) else {
            return Err(handle);
        };
        let owns = pg
            .members
            .iter()
            .any(|b| same_client(&b.client, client) && b.proxy_name == proxy_name);
        if !owns {
            return Err(handle);
        }
        pg.handle = Some(handle);
        Ok(())
    }

    /// 该端口组当前是否已有托管中的监听器，并且 `(client, proxy_name)` 仍是成员。
    ///
    /// `reserve_port` 在 `Fresh` 成员 resolve / bind / `attach_listener` 之前
    /// 就已经建立了 `PortGroup`。这段窗口里 `handle` 还是 `None` —— 此时返回
    /// `Joined` 的调用方不能直接复用一个尚不存在的监听器：`Fresh` 的 bind 一旦
    /// 失败，它只会摘掉自己，组里剩下的 `Joined` 成员就永远没人负责监听。
    /// `register_tcp` 用它判断“监听器是否真的就绪”，未就绪则自己补 bind
    /// （对齐官方 `TCPGroup.Listen` 的 `len(tg.lns) == 0` 分支）。
    pub fn has_listener(
        &self,
        proto: PortProtocol,
        port: u16,
        client: &Arc<ClientState>,
        proxy_name: &str,
    ) -> bool {
        let g = self.ports.lock().unwrap_or_else(|e| e.into_inner());
        g.get(&(proto, port)).is_some_and(|pg| {
            pg.handle.is_some()
                && pg
                    .members
                    .iter()
                    .any(|b| same_client(&b.client, client) && b.proxy_name == proxy_name)
        })
    }

    /// `remotePort = 0` 时按 `allowPorts` / RBAC 角色端口范围选择一个尚未被
    /// 占用的候选端口；最终是否可用由调用方的 bind 结果决定。
    ///
    /// `allow` 的语义必须区分「没有限制」与「限制到空集」：
    /// - `None`：`allowPorts` 为空**且**角色没有 `portRange` ⇒ 全端口；
    /// - `Some(ranges)`：只允许这些范围；**空切片表示一个端口都不允许**。
    ///
    /// 原先空切片同时表示"不限"：当 `allowPorts` 与角色 `portRange`
    /// **不相交**时交集为空，`is_empty()` 反而把限制撤销、退回全端口
    /// （`allowPorts` / RBAC 被整体绕过）。现在调用方用 `Option` 显式区分。
    pub fn pick_free_allowed_port(
        &self,
        proto: PortProtocol,
        allow: Option<&[nfrp_common::config::PortRange]>,
        skip: &[u16],
    ) -> Option<u16> {
        let g = self.ports.lock().unwrap_or_else(|e| e.into_inner());
        pick_free_port_locked(&g, proto, allow, skip, None)
    }

    /// 归还端口；同组还有其他后端时只是把自己摘掉。
    ///
    /// `proxy_name` 是**配置里的原始名**（本地表用的那个），用于在组里精确定位
    /// 要摘掉的那一个成员 —— 同一客户端可能在这个端口上注册了多个组的成员。
    pub fn release_port(
        &self,
        proto: PortProtocol,
        port: u16,
        client: &Arc<ClientState>,
        proxy_name: &str,
    ) {
        let _ = self.release_port_teardown(proto, port, client, proxy_name);
    }

    /// 同 [`Self::release_port`]，但把被收回的监听器任务 handle 返回给调用方
    /// 以便 `await` 它退出（`release_port` 的调用方拿不到等待点，只能异步回收）。
    ///
    /// 端口组里还有其它成员 / 端口并未真正释放时返回 `None`。
    pub fn release_port_teardown(
        &self,
        proto: PortProtocol,
        port: u16,
        client: &Arc<ClientState>,
        proxy_name: &str,
    ) -> Option<tokio::task::JoinHandle<()>> {
        let (removed, teardown) = {
            let mut g = self.ports.lock().unwrap_or_else(|e| e.into_inner());
            let mut empty = false;
            let mut removed = false;
            if let Some(pg) = g.get_mut(&(proto, port)) {
                removed = pg
                    .members
                    .iter()
                    .any(|b| same_client(&b.client, client) && b.proxy_name == proxy_name);
                pg.remove(client, proxy_name);
                empty = pg.is_empty();
            }
            // 最后一个后端走了，端口和它的监听器一起收回
            let teardown = if empty {
                g.remove(&(proto, port))
                    .and_then(|mut pg| pg.abort_listener())
            } else {
                None
            };
            (removed, teardown)
        };
        // CloseProxy / 面板移除：端口已还，但 `remotePort = 0` 的粘性提示要保留
        // （上游 `reservedPorts` 语义），并从释放这一刻起重新计 24h 的期限 ——
        // 否则一个跑了超过 24h 的长命代理刚关闭就会把提示“过期”掉。
        if removed {
            self.touch_released_auto_port(&client.user, proxy_name, proto, port);
        }
        teardown
    }

    /// 客户端掉线时把它占的所有端口一次性收回（不用记住它注册过哪些端口）。
    pub fn release_ports_of(&self, client: &Arc<ClientState>) {
        let _ = self.release_ports_of_teardown(client);
    }

    /// 同 [`Self::release_ports_of`]，返回被收回的监听器任务 handle；
    /// 调用方可 await 这些 handle 确认端口已经真正释放。
    pub fn release_ports_of_teardown(
        &self,
        client: &Arc<ClientState>,
    ) -> Vec<tokio::task::JoinHandle<()>> {
        let mut hints: Vec<(String, String, PortProtocol, u16)> = Vec::new();
        let teardown = {
            let mut g = self.ports.lock().unwrap_or_else(|e| e.into_inner());
            let mut dead: Vec<(PortProtocol, u16)> = Vec::new();
            for (key, pg) in g.iter_mut() {
                hints.extend(
                    pg.members
                        .iter()
                        .filter(|b| same_client(&b.client, client))
                        .map(|b| (b.client.user.clone(), b.proxy_name.clone(), key.0, key.1)),
                );
                pg.remove_all_of(client);
                if pg.is_empty() {
                    dead.push(*key);
                }
            }
            let mut teardown = Vec::new();
            for key in dead {
                if let Some(mut pg) = g.remove(&key) {
                    if let Some(h) = pg.abort_listener() {
                        teardown.push(h);
                    }
                }
            }
            teardown
        };
        // 会话回收（非续传断线 / 同 run_id 替换 / 被踢）：端口释放，但自动端口
        // 提示仍归 Registry 所有并重新计 24h，供下一次重连优先拿回旧端口。
        for (user, proxy_name, proto, port) in hints {
            self.touch_released_auto_port(&user, &proxy_name, proto, port);
        }
        teardown
    }

    /// 选一个后端（按当前负载均衡策略）。
    ///
    /// 只有一个成员时就是"取它自己"。
    ///
    /// 策略见 [`LbPolicy`]：默认轮询（与官方一致），可切到最少连接。
    ///
    /// 返回的 [`Backend`] 里带着一份 [`LoadGuard`]：`pick` 的调用方必须把它
    /// 存进 `PendingUser::load`，本次转发结束时才会自动减回去。
    pub fn pick(&self, proto: PortProtocol, port: u16) -> Option<Backend> {
        let policy = self.lb_policy();
        let g = self.ports.lock().unwrap_or_else(|e| e.into_inner());
        g.get(&(proto, port))?.pick(policy)
    }

    /// 读取端口成员，保持负载均衡器的轮询顺序。
    pub(crate) fn port_members(&self, proto: PortProtocol, port: u16) -> Vec<Backend> {
        self.ports
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&(proto, port))
            .map(|group| group.members.clone())
            .unwrap_or_default()
    }

    /// 当前负载均衡策略。
    pub fn lb_policy(&self) -> LbPolicy {
        LbPolicy::from_u8(self.lb_policy.load(Ordering::Relaxed))
    }

    /// 设置负载均衡策略（启动时装载配置 / 热重载）。
    pub fn set_lb_policy(&self, p: LbPolicy) {
        self.lb_policy.store(p as u8, Ordering::Relaxed);
    }

    /// 取一个后端并**立刻记一条在途连接**。
    ///
    /// 与 [`Registry::pick`] 的差别就是这一步记账：监听器拿到后端之后
    /// 总归要建 PendingUser，不如在这里一次做完，免得漏。
    pub fn pick_and_hold(&self, proto: PortProtocol, port: u16) -> Option<(Backend, LoadGuard)> {
        let b = self.pick(proto, port)?;
        let g = b.hold();
        Some((b, g))
    }

    /// 某个端口背后各后端的在途连接数（面板展示 + 调度自测用）。
    pub fn backend_loads(&self, proto: PortProtocol, port: u16) -> Vec<(String, usize)> {
        self.ports
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&(proto, port))
            .map(|pg| {
                pg.members
                    .iter()
                    .map(|b| (b.proxy_name.clone(), b.inflight()))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// 全部端口后端的完整归属（含 `run_id` 与在途数）。
    ///
    /// 与 [`Self::backend_loads`] 相比多了 `run_id`：同一 wire 代理名被多个
    /// 客户端注册在不同端口时，管理 API 仍能各自对应到正确的 `remotePort`
    /// 与 `curConns`。
    pub fn port_backend_loads(&self) -> Vec<PortBackendLoad> {
        let ports = self.ports.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::new();
        for ((proto, port), group) in ports.iter() {
            for backend in &group.members {
                out.push(PortBackendLoad {
                    proto: *proto,
                    port: *port,
                    run_id: backend.client.run_id(),
                    proxy_name: backend.proxy_name.clone(),
                    load: backend.inflight(),
                });
            }
        }
        out
    }

    /// 某个端口背后有几个后端（面板展示用）。
    pub fn backend_count(&self, proto: PortProtocol, port: u16) -> usize {
        self.ports
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&(proto, port))
            .map(|pg| pg.len())
            .unwrap_or(0)
    }

    /// 全部在线客户端的快照（面板 / API 展示用）。
    pub fn clients(&self) -> Vec<ClientInfo> {
        self.clients
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .map(|c| ClientInfo {
                run_id: c.run_id(),
                client_id: c.client_id.clone(),
                user: c.user.clone(),
                proxies: c.proxy_names(),
                backlog: c.backlog(),
                idle_work_conns: c.idle_work_conns(),
                managed: c.caps().server_cmd,
            })
            .collect()
    }

    /// 按客户端 `run_id` 直接取出组里某个后端（**仅测试用**）。
    ///
    /// 生产路径永远走 [`Registry::pick`]；测试要"人为把某个后端的在途数压高"，
    /// 而 `pick` 只会挑最闲的那个，拿不到指定的成员，只能开这个口子。
    #[cfg(test)]
    pub(crate) fn backend_of(
        &self,
        proto: PortProtocol,
        port: u16,
        run_id: &str,
    ) -> Option<Backend> {
        self.ports
            .lock()
            .unwrap()
            .get(&(proto, port))?
            .members
            .iter()
            .find(|b| b.client.run_id() == run_id)
            .cloned()
    }

    /// 当前占用的公网端口列表（dashboard 展示用）。
    pub fn reserved_ports(&self) -> Vec<u16> {
        let mut v: Vec<u16> = self
            .ports
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .map(|(_, port)| *port)
            .collect();
        v.sort_unstable();
        v.dedup();
        v
    }

    /// 当前占用的 `(protocol, port)` 列表（面板 / API 展示用）。
    ///
    /// 与 [`Self::reserved_ports`] 的区别：同一个数字端口被 TCP 和 UDP
    /// 各占一次时会出现两条。
    pub fn reserved_port_bindings(&self) -> Vec<(PortProtocol, u16)> {
        let mut v: Vec<(PortProtocol, u16)> = self
            .ports
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .copied()
            .collect();
        v.sort_unstable();
        v
    }

    /// 记下某条代理上次由服务端自动分配（`remotePort = 0`）的公网端口。
    ///
    /// 只在自动分配成功时由 `register_proxy` 写入；显式 `remotePort` 不覆盖
    /// 这份自动端口粘性记忆。上游 `ports.Manager.reservedPorts` 按代理名在
    /// 整个服务端生命周期（直到 24h 过期）保留这份映射，所以这里放在
    /// `Registry` 而不是 `ClientState`：普通重连 / 同 run_id 替换 / 会话回收
    /// 后仍能拿回旧端口。真正的端口占用仍由 [`Self::reserve_port`] 裁决，
    /// 这里只是提示。
    pub fn remember_auto_assigned_port(
        &self,
        user: &str,
        proxy_name: &str,
        proto: PortProtocol,
        port: u16,
    ) {
        self.auto_port_reservations
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remember(
                AutoPortKey::new(user, proxy_name, proto),
                port,
                Instant::now(),
            );
    }

    /// 取上次自动分配端口提示；供 `remotePort = 0` 的重注册优先复用。
    ///
    /// 即使代理条目已被 `CloseProxy` / 面板移除也会返回（这正是该记忆的用途）。
    /// 过期条目在这里惰性清理；返回 `Some` 也只代表提示，调用方仍须走
    /// allowPorts / 角色范围校验与 `reserve_port` 占用检查，被占用时回退新分配。
    pub fn last_auto_assigned_port(
        &self,
        user: &str,
        proxy_name: &str,
        proto: PortProtocol,
    ) -> Option<u16> {
        self.auto_port_reservations
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .lookup(&AutoPortKey::new(user, proxy_name, proto), Instant::now())
    }

    /// 保活一条已存在的自动分配端口提示（`CloseProxy` / 会话回收时调用）：
    /// 刷新 24h 期限与 LRU 次序，不改变端口，也不会为显式端口新建条目。
    pub fn touch_auto_assigned_port(&self, user: &str, proxy_name: &str, proto: PortProtocol) {
        self.auto_port_reservations
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .touch(
                &AutoPortKey::new(user, proxy_name, proto),
                None,
                Instant::now(),
            );
    }

    /// 端口释放路径用的保活：仅当提示仍指向刚释放的 `port` 时才刷新，
    /// 避免迟到的旧会话释放覆盖同 key 新一代自动分配的时间戳 / 关闭标记。
    fn touch_released_auto_port(
        &self,
        user: &str,
        proxy_name: &str,
        proto: PortProtocol,
        port: u16,
    ) {
        self.auto_port_reservations
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .touch(
                &AutoPortKey::new(user, proxy_name, proto),
                Some(port),
                Instant::now(),
            );
    }

    /// 清掉所有过期的自动分配端口提示，返回清理数量。
    pub fn prune_expired_auto_ports(&self) -> usize {
        self.auto_port_reservations
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .prune_expired(Instant::now())
    }

    /// 当前自动分配端口粘性表的有效条目数（先惰性清理过期项；测试 / 观测用）。
    pub fn auto_port_reservation_count(&self) -> usize {
        self.auto_port_reservations
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len(Instant::now())
    }

    /// 当前自动分配端口粘性表保留的估算字节数（名字字节 + 每条的固定开销；
    /// 测试 / 观测用）。该值始终不超过 [`AUTO_PORT_RESERVATION_MAX_BYTES`]。
    pub fn auto_port_reservation_bytes(&self) -> usize {
        self.auto_port_reservations
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retained_bytes()
    }
}

/// 一个后端：某个客户端 + 它**自己**为这条代理起的名字。
///
/// 代理名必须随后端一起走，不能沿用"创建监听器那个成员"的名字 ——
/// 服务端就是用这个名字在 `StartWorkConn` 里告诉客户端"你该服务哪条代理"，
/// 组内各成员的 `name` 完全可以不一样（`alice.web-a` / `bob.web-b`）。
#[derive(Clone)]
pub struct Backend {
    pub client: Arc<ClientState>,
    pub proxy_name: String,
    /// 这个后端当前扛着几条**在途**连接。
    ///
    /// "在途"指的是从 `pick` 选中它、到这条转发彻底结束（或被拒）为止 ——
    /// 排队等工作连接的时间也算，因为那同样占着这个后端的能力。
    load: Arc<Load>,
}

/// 一个端口后端的完整归属（协议 + 端口 + 客户端 run_id + 代理名 + 在途数）。
///
/// `backend_loads` 只回 `(proxy_name, load)`；若两个客户端用了同一个 wire
/// 代理名，仅有名字无法把端口/在途数对应回正确客户端。管理 API 需要
/// `(run_id, proxy_name)` 才能正确归属。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortBackendLoad {
    pub proto: PortProtocol,
    pub port: u16,
    pub run_id: String,
    pub proxy_name: String,
    pub load: usize,
}

impl Backend {
    /// 当前在途连接数（面板 / 测试用）。
    pub fn inflight(&self) -> usize {
        self.load.inflight.load(Ordering::Relaxed)
    }

    /// 拿一份计数令牌：只要它还活着，本次转发就记在这个后端头上。
    pub fn hold(&self) -> LoadGuard {
        self.load.inflight.fetch_add(1, Ordering::Relaxed);
        LoadGuard(self.load.clone())
    }
}

/// 后端的在途连接计数。组内每个成员各有一份。
#[derive(Default)]
struct Load {
    inflight: AtomicUsize,
}

/// 在途计数的归还令牌。
///
/// 靠 `Drop` 归还而不是让调用方手动减 —— 转发路径上有好几个提前 return /
/// 被拒 / panic 的出口，手动减迟早漏一处，一漏这个后端的计数就永久偏高，
/// 调度器从此再也不把流量分给它。
pub struct LoadGuard(Arc<Load>);

impl Drop for LoadGuard {
    fn drop(&mut self) {
        // 减到 0 就停：saturating 防止异常路径上多减一次把计数打到 usize::MAX
        //
        // 跨版本兼容：`fetch_update` 在更新的 rustc 里被标记为 deprecated
        // （建议改用 `try_update`），但本地工具链仍是 1.98.1，那里没有
        // `try_update`。CI 用的是最新 stable，两边都得能编译 —— 这里的行为
        // 就是"饱和减一"，用 allow 比写两套 cfg 更清楚。
        #[allow(deprecated)]
        self.0
            .inflight
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                Some(v.saturating_sub(1))
            })
            .ok();
    }
}

/// 两个 `ClientState` 是不是**同一个控制会话实例**。
///
/// **只用 `Arc::ptr_eq`**，不再退回比 `run_id`：同一个 `run_id` 可能在同一时刻
/// 存在两个 `ClientState`（旧会话已被新控制连接替换、但旧控制循环还没退出）。
/// 若按 `run_id` 认亲，旧会话迟到的注册 / 清理会误摘新会话的端口后端
/// （甚至把新会话刚注册的同名代理删掉）。同一会话的续传复用同一个 `Arc`，
/// 同 `run_id` 的新连接则由 `Registry::insert` 先 `cleanup_client(old)` 再登记。
///
/// 注意这是"客户端级"的判据，**不能**用来判断"同一个代理" ——
/// 一个客户端可以注册多个代理，判代理要再加上 `proxy_name`。
fn same_client(a: &Arc<ClientState>, b: &Arc<ClientState>) -> bool {
    Arc::ptr_eq(a, b)
}

/// `http` / `https` / `tcpmux` 对应的 vhost 类型；其余代理类型返回 `None`。
fn vhost_kind_for_proxy(proxy_type: &str) -> Option<VhostKind> {
    match proxy_type {
        "http" => Some(VhostKind::Http),
        "https" => Some(VhostKind::Https),
        "tcpmux" => Some(VhostKind::TcpMux),
        _ => None,
    }
}

/// 候选 `NewProxy` 在服务端会注册的规范域名（小写），与
/// `serve::register::register_vhost` 的 `custom_domains` / `subdomain` 规则一致。
fn vhost_reclaim_domains(
    cfg: &nfrp_common::config::ServerConfig,
    m: &nfrp_common::frp::msg::NewProxy,
) -> Vec<String> {
    let mut domains: Vec<String> = m
        .custom_domains
        .iter()
        .map(|d| d.trim().to_ascii_lowercase())
        .filter(|d| !d.is_empty())
        .collect();
    if !m.subdomain.is_empty() && !cfg.subdomain_host.is_empty() {
        domains.push(format!(
            "{}.{}",
            m.subdomain.trim().to_ascii_lowercase(),
            cfg.subdomain_host.trim().to_ascii_lowercase()
        ));
    }
    domains
}

/// 候选路由在路由表里使用的路径集合（与 `register_vhost` 的默认值一致）。
fn vhost_reclaim_locations(kind: VhostKind, m: &nfrp_common::frp::msg::NewProxy) -> Vec<String> {
    match kind {
        VhostKind::TcpMux => vec![String::new()],
        _ if m.locations.is_empty() => vec!["/".to_string()],
        _ => m.locations.clone(),
    }
}

/// 由候选 `NewProxy` 的组凭据构造 vhost 回收谓词用的 probe。
fn vhost_reclaim_probe<'a>(
    m: &'a nfrp_common::frp::msg::NewProxy,
    user: &'a str,
    kind: VhostKind,
    locations: &'a [String],
) -> VhostReclaimProbe<'a> {
    VhostReclaimProbe {
        kind,
        locations,
        route_by_http_user: &m.route_by_http_user,
        http_user: &m.http_user,
        http_pwd: &m.http_pwd,
        group: &m.group,
        group_key: &m.group_key,
        // 候选路由属于**新会话**；用调用方传入的新会话 user 与暂停路由的
        // owner 比较，避免跨租户同名组被误判可回收。
        user,
    }
}

/// 端口申领的结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortClaim {
    /// 这个端口之前没人占：调用方**必须**去 bind 监听器，再交回
    /// [`Registry::attach_listener`]。
    Fresh,
    /// 加入了已存在的 group：通常监听器已经在跑了，**不要再 bind**。
    ///
    /// 再 bind 一次必然返回 `Address already in use`，于是组里永远只有
    /// 第一个成员能成为后端 —— 那正是"配了 group 却完全不负载均衡"的根因。
    ///
    /// 但 `Joined` 只表示成员表里加了一条，**不保证监听器已经 attach**：
    /// `Fresh` 成员还要 resolve / bind / [`Registry::attach_listener`]。这段
    /// 窗口里 `PortGroup::handle` 仍是 `None`；调用方须先用
    /// [`Registry::has_listener`] 确认监听器就绪，未就绪则自己补 bind（或失败
    /// 回滚），不能拿 `Joined` 直接回客户端“注册成功”。
    Joined,
}

/// 公网端口所属的数据面协议。
///
/// TCP 与 UDP 的端口空间彼此独立，`reserve_port` / `attach_listener` /
/// `pick` / `release_port` / `pick_free_allowed_port` 以及续传冲突回收
/// 都必须带着它一起查表。缺省/未知的代理类型按 TCP 处理，与历史上只有
/// TCP 占端口表时的行为一致。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum PortProtocol {
    Tcp,
    Udp,
}

impl PortProtocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }

    /// 从代理类型映射；只有 `udp` 走 UDP 端口空间，其余按 TCP。
    pub fn for_proxy_type(proxy_type: &str) -> Self {
        if proxy_type.eq_ignore_ascii_case("udp") {
            Self::Udp
        } else {
            Self::Tcp
        }
    }
}

impl std::fmt::Display for PortProtocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 反查已有组端口时的"当前允许范围"校验。
///
/// `allow` 与 [`Registry::pick_free_allowed_port`] 同源：`None` = `allowPorts`
/// 与角色 `portRange` 都未限制，`Some(ranges)` = 必须落在交集内。与自动分配
/// 新端口不同，这里不再套用 `1024` 下限：`remotePort = 0` 的后来成员只是
/// 复用组里已存在的真实端口（官方 `TCPGroup` 同样直接复用 `realPort`），
/// 即使那个端口是显式配置在低端口上的。
fn group_port_within_limits(port: u16, allow: Option<&[nfrp_common::config::PortRange]>) -> bool {
    match allow {
        Some(ranges) => ranges.iter().any(|r| r.start <= port && port <= r.end),
        None => true,
    }
}

/// 自动分配**新**端口时的允许范围口径：`None` 从 1024 起（避免占用特权
/// 端口），`Some(ranges)` 必须落在 `allowPorts` 与角色 `portRange` 的交集内。
fn auto_port_allowed(port: u16, allow: Option<&[nfrp_common::config::PortRange]>) -> bool {
    match allow {
        Some(ranges) => ranges.iter().any(|r| r.start <= port && port <= r.end),
        None => port >= 1024,
    }
}

/// 已持有 `ports` 锁时的空闲自动端口选择。
///
/// 与 [`Registry::pick_free_allowed_port`] 同口径，额外支持 `preferred`
/// （`remotePort = 0` 的端口粘性提示）：提示端口当前空闲且在允许范围内则
/// 优先返回；否则照常扫描。`skip` 是本轮已尝试失败的候选，不再重复。
fn pick_free_port_locked(
    g: &HashMap<(PortProtocol, u16), PortGroup>,
    proto: PortProtocol,
    allow: Option<&[nfrp_common::config::PortRange]>,
    skip: &[u16],
    preferred: Option<u16>,
) -> Option<u16> {
    if let Some(port) = preferred {
        if auto_port_allowed(port, allow)
            && !g.contains_key(&(proto, port))
            && !skip.contains(&port)
        {
            return Some(port);
        }
    }
    let Some(allow) = allow else {
        return (1024..=u16::MAX).find(|p| !g.contains_key(&(proto, *p)) && !skip.contains(p));
    };
    for r in allow {
        for p in r.start..=r.end {
            if !g.contains_key(&(proto, p)) && !skip.contains(&p) {
                return Some(p);
            }
        }
    }
    None
}

/// 一个公网端口背后的后端集合。
///
/// `name` 为空表示这个端口被**独占**（普通代理）；非空表示同组共享，
/// 用户连接会在成员之间按 [`LbPolicy`] 分摊 —— 这就是 group 负载均衡。
struct PortGroup {
    name: String,
    /// 组密钥（`groupKey`）。官方 frps 在第二个成员加入时用 `tg.groupKey != groupKey`
    /// 拒绝不匹配者（`server/group/tcp.go` 的 `ErrGroupAuthFailed`）。
    ///
    /// 只有 `name` 非空时才有意义：独占端口的 `key` 恒为空串。
    key: String,
    /// 建立这个组的**租户**（`ClientState.user`），后续成员必须同租户。
    ///
    ///
    /// # 为什么必须有这个字段
    ///
    /// 原先 `PortGroup` 只有 `name` / `key` / `members` / `cursor` / `handle`，
    /// **没有任何"归属租户"的概念**，加入判定只看 (组名, group_key) ——
    /// 于是"知道组名"就能把自己的工作连接挂到**别人**的公网端口上，
    /// 之后用户流量按轮询分给攻击者（实测 6/12 条连接被劫持）。
    ///
    /// **最危险的形态是双方都不配 `group_key`**（官方 frp 的常见写法，
    /// `groupKey` 在官方是可选的）：此时 `constant_time_eq("", "")` 为真，
    /// **组名就是唯一凭据且不需要任何密钥**。
    ///
    /// 本结构体上方的注释原话就把 `group_key` 称作"认证凭据"，并点名了
    /// 这个攻击 —— 既然已承认它是跨租户安全边界，就不能只在
    /// "双方都配了非空 key"时才成立。
    ///
    /// # 为什么按 `user` 判而不是按 `run_id`
    ///
    /// 同一租户的多个 frpc（重连、多开、一份配置里多条 `[[proxies]]`）
    /// **共用同一个 `user`**，而 `run_id` **每次重连都变** ——
    /// 用 `run_id` 判会把合法的负载均衡打成不通。
    ///
    /// # 诚实说明残留风险
    ///
    /// `user` 是客户端自报字段（D-5），所以**伪造 `user` 仍可混入**。
    /// 本字段挡住的是"用自己真实身份 + 知道组名"这条路径（即审计实测的那条），
    /// 要彻底解决需要**每租户独立凭据**（见 D-5 的修法）。
    owner_user: String,
    members: Vec<Backend>,
    /// 轮询游标。用 `fetch_add` 取模，天然无锁。
    cursor: std::sync::atomic::AtomicUsize,
    /// 该端口的监听器任务。
    ///
    /// 归**端口**所有而不是归某个客户端：组里还有别的成员时，
    /// 创建监听器的那个成员掉线不能把整个端口一起带走。
    /// `handle == None` 表示端口组已经建立、但监听器尚未 attach（`Fresh`
    /// 成员还在 resolve / bind / spawn，或它的 bind 已经失败）：`Joined`
    /// 成员不能把这种状态当成“监听器已在运行”。
    /// 监听器任务。用 `JoinHandle` 而不是 `AbortHandle`：Round 15 起
    /// 重注册 / 续传重建要 **abort 后 await 它退出**，确认 socket 已经被
    /// drop，再对同一端口 bind（`AbortHandle::abort()` 只是异步调度，
    /// 不等它退出就 bind 会撞 `EADDRINUSE`）。
    handle: Option<tokio::task::JoinHandle<()>>,
}

impl PortGroup {
    fn new(name: &str, key: &str, client: Arc<ClientState>, proxy_name: &str) -> Self {
        Self {
            name: name.to_string(),
            key: key.to_string(),
            owner_user: client.user.clone(),
            members: vec![Backend {
                client,
                proxy_name: proxy_name.to_string(),
                load: Arc::new(Load::default()),
            }],
            cursor: std::sync::atomic::AtomicUsize::new(0),
            handle: None,
        }
    }

    fn push(&mut self, client: Arc<ClientState>, proxy_name: &str) {
        // 同一个代理重复注册（重连 / 重复 NewProxy）不该把成员表撑爆。
        //
        // 去重键必须是 **(客户端, 代理名)**，不能只看客户端。
        // 官方 frp 允许**同一个 frpc** 注册多个同 group 的代理（一份配置里两条
        // `[[proxies]]` 共用一个 remotePort、group 相同），那时两条的 run_id 一样；
        // 早先按 run_id 去重会把兄弟成员一起删掉，于是组里永远只剩最后一个，
        // 表现为"配了 group 却完全不负载均衡"（真机实测：24 次连接全打到同一个后端）。
        self.members
            .retain(|b| !(same_client(&b.client, &client) && b.proxy_name == proxy_name));
        self.members.push(Backend {
            client,
            proxy_name: proxy_name.to_string(),
            load: Arc::new(Load::default()),
        });
    }

    /// 摘掉**某一个**成员（同组其他成员要留着）。
    ///
    /// 与 [`PortGroup::push`] 同理：按 (客户端, 代理名) 精确定位，不能把同一
    /// 客户端的其它 group 成员一起摘掉。
    fn remove(&mut self, client: &Arc<ClientState>, proxy_name: &str) {
        self.members
            .retain(|b| !(same_client(&b.client, client) && b.proxy_name == proxy_name));
    }

    /// 客户端整个掉线时，把它在这个端口上的**所有**成员一次摘掉。
    fn remove_all_of(&mut self, client: &Arc<ClientState>) {
        self.members.retain(|b| !same_client(&b.client, client));
    }

    fn is_empty(&self) -> bool {
        self.members.is_empty()
    }

    fn len(&self) -> usize {
        self.members.len()
    }

    /// 挑一个后端：**在途连接最少的那个**，一样多时再轮着来。
    ///
    /// 纯轮询（`cursor` 取模）在各后端处理能力不一样时会把慢的那个压死：
    /// 慢后端处理一条要 10 秒、快的只要 10 毫秒，但两者分到的请求数一样多，
    /// 于是慢后端前面永远堆着一截队列。改成看在途数之后，
    /// 快的那个自然会分到更多 —— 它手上的连接消得快，计数就一直低。
    ///
    /// ## 为什么从 cursor 开始扫
    ///
    /// 计数相同时必须有个稳定的打破平局的规则，否则每次都挑中同一个成员
    /// （其余成员永远 0 流量）。从 cursor 往后扫，等价于"平局时轮询"，
    /// 既公平又不需要额外状态。
    /// 挑一个后端。
    ///
    /// 策略由 [`LbPolicy`] 决定，默认按官方 frp 对齐（`group` 用轮询）。
    ///
    /// ## 平局规则
    ///
    /// 无论哪种策略，起点都从 `cursor` 开始每次挪一格。这保证：
    /// - 轮询：严格按 1/N 均分（这就是官方的行为）
    /// - 最少连接：计数相同时轮流坐庄，不会永远压着同一个后端
    fn pick(&self, policy: LbPolicy) -> Option<Backend> {
        let n = self.members.len();
        if n == 0 {
            return None;
        }

        // 起点每次挪一格（无锁 fetch_add）
        let start = self.cursor.fetch_add(1, Ordering::Relaxed) % n;

        if policy == LbPolicy::RoundRobin {
            return self.members.get(start).cloned();
        }

        // 最少连接：**必须从 start 自身开始比较**。
        //
        // 旧实现先把 best_load 初始化成 members[0]，而循环从 start+1 扫，
        // 于是 start 从没进过循环、members[0] 却在 start≠0 时被多算一次 ——
        // 某些后端被系统性偏袒。现在改成从 start 起扫满一整圈。
        let mut best = start;
        let mut best_load = self.members[start].inflight();
        for k in 1..n {
            let i = (start + k) % n;
            let l = self.members[i].inflight();
            if l < best_load {
                best = i;
                best_load = l;
            }
        }
        self.members.get(best).cloned()
    }

    /// 端口彻底空掉时收掉监听器，并把 handle 返回给调用方等待它退出。
    fn abort_listener(&mut self) -> Option<tokio::task::JoinHandle<()>> {
        let h = self.handle.take()?;
        h.abort();
        Some(h)
    }
}

/// group 负载均衡策略。
///
/// # 为什么要做成可配置
///
/// 官方 frp 的 `server/group/*.go` 用 **channel fan-out** 实现：
/// 真实监听器的 `Accept()` 把连接丢进共享 `acceptCh`，哪个代理先
/// `Accept()` 谁拿到 —— 效果就是**轮询（RoundRobin）**，无状态且可预测。
///
/// 本项目早期实现的是**最少连接（LeastConn）**：多后端处理能力不均时
/// 会向快的倾斜。两者各有取舍：
///
/// | 策略 | 优点 | 缺点 |
/// |---|---|---|
/// | `RoundRobin` | 无状态、可预测、**与官方行为一致** | 慢后端前面会堆队列 |
/// | `LeastConn` | 能力不均时自动倾斜 | 要维护在途计数，与官方行为不同 |
///
/// 默认 **RoundRobin**，对齐官方优先。需要自适应调度时显式切到
/// `LeastConn` —— 这是**超集**：调度完全发生在服务端内部，不影响与
/// 官方客户端的互通性。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum LbPolicy {
    /// 轮询：严格 1/N 均分。**默认，与官方 frp 行为一致。**
    #[default]
    RoundRobin = 0,
    /// 最少连接：优先给在途连接最少的后端。
    LeastConn = 1,
}

impl LbPolicy {
    /// 从 `AtomicU8` 存的值还原。未知值回落到默认。
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::LeastConn,
            _ => Self::RoundRobin,
        }
    }

    /// 从配置字符串解析，无法识别时回落到默认值并告警。
    ///
    /// 接受 `roundrobin` / `round-robin` / `rr` 与 `leastconn` / `least-conn` / `lc`。
    pub fn parse(s: &str) -> Self {
        let norm: String = s
            .trim()
            .to_ascii_lowercase()
            .chars()
            .filter(|c| *c != '-' && *c != '_')
            .collect();
        match norm.as_str() {
            "" | "roundrobin" | "rr" => Self::RoundRobin,
            "leastconn" | "lc" => Self::LeastConn,
            other => {
                tracing::warn!(
                    value = other,
                    "无法识别的负载均衡策略，回落到 roundrobin（与官方一致）"
                );
                Self::RoundRobin
            }
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::RoundRobin => "roundrobin",
            Self::LeastConn => "leastconn",
        }
    }
}

/// 客户端在线期间持有的配额令牌；掉要自动归还。
pub struct LimitGuard(#[allow(dead_code)] Option<crate::limits::Permit>);

/// 控制连接退出时自动清理该客户端的全部资源。
pub struct ClientGuard {
    registry: Arc<Registry>,
    run_id: Option<String>,
    /// 创建本 guard 的客户端实例。同 run_id 被新控制连接替换后，旧 guard
    /// 不能把新会话从 registry 移除（对象身份比较）。
    owner: Option<Arc<ClientState>>,
    /// 本会话提交的 OIDC subject 绑定代次（token 模式为 `None`）。
    ///
    /// 退出时只清这一代：同 run_id 的新会话可能已经提交了新一代绑定，旧 guard
    /// 的延迟 drop 不能把它误删。
    subject_generation: Option<nfrp_common::auth::oidc::SubjectGeneration>,
}

impl ClientGuard {
    pub fn new(registry: Arc<Registry>, run_id: String) -> Self {
        Self {
            registry,
            run_id: Some(run_id),
            owner: None,
            subject_generation: None,
        }
    }

    pub fn new_with_owner(
        registry: Arc<Registry>,
        run_id: String,
        owner: Arc<ClientState>,
    ) -> Self {
        Self {
            registry,
            run_id: Some(run_id),
            owner: Some(owner),
            subject_generation: None,
        }
    }

    /// 记录本会话成功提交的 OIDC subject 绑定代次。
    pub fn set_subject_generation(
        &mut self,
        generation: nfrp_common::auth::oidc::SubjectGeneration,
    ) {
        self.subject_generation = Some(generation);
    }

    /// 续传：会话不结束，别在 drop 时把监听器 / 端口一起带走。
    pub fn disarm(&mut self) {
        self.run_id = None;
    }

    /// 续传命中后换成新 run_id（正常退出时仍要清理新条目）。
    pub fn rekey(&mut self, run_id: String) {
        self.run_id = Some(run_id);
    }
}

impl Drop for ClientGuard {
    fn drop(&mut self) {
        let Some(run_id) = self.run_id.take() else {
            return;
        };
        let Some(owner) = self.owner.as_ref() else {
            // 旧式无 owner 的用法（测试 / 嵌入方）：保持原语义。
            self.registry.remove(&run_id);
            self.registry.security().forget_session(&run_id);
            return;
        };
        if self.registry.remove_if_owner(&run_id, owner).is_none() {
            // 在线表里已经不是它：要么被面板踢出（`remove` 先摘掉了），要么已被
            // 同 run_id 的新控制连接替换。不能按 run_id 再删一次（会误删新会话），
            // 但旧会话停止前（最多等一个 5s 心跳 tick）仍可能收到迟到的 NewProxy，
            // 那些端口 / vhost / visitor 记录还挂在旧对象上 —— 按对象身份清理。
            // `cleanup_client` 内部只用 `Arc::ptr_eq`，不会碰新会话的同名条目。
            self.registry.cleanup_client(owner);
        }
        // 名额（`max_clients`）已由 `cleanup_client` 在摘表 / 替换 / 清理时
        // 从 ClientState 里 take 并归还，不会随迟到的 Arc 一起泄漏。
        //
        // **只清自己这一代的 OIDC subject 绑定**。旧实现只在 still_owner 时清，
        // 被踢的会话会留下绑定；而无条件按 run_id 清又会在同 run_id 已有新会话
        // 提交新绑定时误删新绑定。代次判断同时解决两边。
        if let Some(generation) = self.subject_generation {
            self.registry
                .security()
                .forget_session_if(&run_id, generation);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pool::{self, CtrlCmd};
    use std::time::Duration;
    use tokio::sync::mpsc;

    /// **控制连接退出时必须清掉 OIDC 的 subject 绑定。**
    ///
    /// # 原先的问题
    ///
    /// `forget_session` 早就写好（`security.rs` / `guard.rs` / `oidc.rs` 三层都有），
    /// 但**除了一处单测，全仓没有任何生产调用点** ——
    /// `OidcVerifier::subjects` 这张 `run_id -> sub` 表
    /// **每个会话泄漏一条，直到进程重启**。
    ///
    /// # 这条测试测什么
    ///
    /// 造一个**真的 OIDC 上下文**（`AuthProvider::Oidc`），手工塞一条绑定，
    /// 然后 drop 一个 `ClientGuard` —— 绑定必须消失。
    ///
    /// 不用 `SecurityContext::from_config`：那条路径在 JWKS 未拉取时会把
    ///   认证换成 `OidcUnavailable`，`forget_session` 变成空操作，测不到修复点。
    #[test]
    fn 控制连接退出必须清掉_oidc_subject_绑定() {
        use nfrp_common::security::AuthProvider;
        use std::sync::Arc;

        let r = Arc::new(Registry::unlimited());

        let verifier =
            nfrp_common::auth::oidc::OidcVerifier::new(nfrp_common::auth::oidc::ServerOidcConfig {
                issuer: "https://idp.example".into(),
                ..Default::default()
            })
            .expect("构造 OidcVerifier");
        {
            let sec = r.security();
            let mut slot = sec.auth.write().unwrap_or_else(|e| e.into_inner());
            *slot = AuthProvider::Oidc(verifier.clone());
        }

        verifier.bind_subject_for_test("run-guard", "alice");
        assert_eq!(
            verifier.subject_count(),
            1,
            "前置：绑定表里应当有 1 条（否则是测试没跑通，不是修复生效）"
        );

        {
            let _guard = ClientGuard::new(r.clone(), "run-guard".to_string());
        }
        assert_eq!(
            verifier.subject_count(),
            0,
            "控制连接退出后必须清掉 OIDC subject 绑定\
             （原先漏了这一步，每个会话泄漏一条直到重启）"
        );
    }

    fn client(run_id: &str) -> Arc<ClientState> {
        client_with_user("", run_id)
    }

    /// 指定 `user`（租户）的客户端。
    ///
    /// `PortGroup` 现在带 `owner_user`，
    /// 跨租户共享端口会被拒 —— 测这条边界需要一个能设 `user` 的构造器。
    /// 注意上面的 [`client`] 传的是**空 user**，所以既有的组测试
    /// （都视为同一租户）行为不变。
    fn client_with_user(user: &str, run_id: &str) -> Arc<ClientState> {
        client_with_identity(user, run_id, run_id)
    }

    fn client_with_identity(user: &str, client_id: &str, run_id: &str) -> Arc<ClientState> {
        let (tx, rx) = mpsc::unbounded_channel::<CtrlCmd>();
        std::mem::forget(rx);
        let (conn, backlog, proxy) = ServerLimits::default().per_client();
        Arc::new(ClientState::new(
            run_id.into(),
            client_id.into(),
            user.into(),
            tx,
            Duration::from_secs(60),
            Duration::from_secs(10),
            Default::default(),
            false,
            nfrp_common::frp::WireVersion::V1,
            conn,
            backlog,
            0,
            proxy,
            "127.0.0.1".parse::<std::net::IpAddr>().unwrap(),
        ))
    }

    fn insert_client(registry: &Registry, client: &Arc<ClientState>) {
        let slot = registry.insert(client.clone()).expect("登记客户端");
        client.set_limit_guard(Some(slot));
    }

    /// 把已登记且资源就绪的客户端转成 `suspended` 条目（等价控制连接断开时
    /// `handle_control` 做的 detach + set_suspended + suspend）。
    fn suspend_now(registry: &Registry, client: Arc<ClientState>) -> ConnectionId {
        let run_id = client.run_id();
        let detached = registry.detach(&run_id).expect("detach 在线客户端");
        assert!(Arc::ptr_eq(&detached, &client));
        client.set_suspended(true);
        let sid = ConnectionId::random();
        let entry = SuspendedSession {
            client: client.clone(),
            slot: client.take_limit_guard(),
            run_id,
            user: client.user.clone(),
            client_id: client.client_id.clone(),
            expires_at: Instant::now() + Duration::from_secs(60),
        };
        assert!(registry.suspend(sid, entry), "暂停会话应能登记");
        sid
    }

    #[test]
    fn insert_get_remove_lifecycle() {
        let r = Registry::unlimited();
        assert_eq!(r.client_count(), 0);
        let c = client("r1");
        let _guard = r.insert(c.clone()).expect("不限时应能登记");
        assert_eq!(r.client_count(), 1);
        assert!(Arc::ptr_eq(&r.get("r1").unwrap(), &c));
        assert_eq!(r.metrics().clients_active.get(), 1);

        r.remove("r1");
        assert_eq!(r.client_count(), 0);
        assert!(r.get("r1").is_none());
        assert_eq!(r.metrics().clients_active.get(), 0);
        // 未注册的 run_id 删除应当是安全的空操作
        assert!(r.remove("nope").is_none());
    }

    /// 客户端被强杀（没机会发 `CloseProxy`）时，它挂着的代理必须由
    /// `remove` 兜底回收，否则面板上的"生效代理"只增不减。
    ///
    /// 这个 bug 是在云端真机上看出来的：客户端 kill 后重连，
    /// `proxies_active` 停在 3 不回落，而面板明细里只剩 1 个代理。
    #[test]
    fn remove_reclaims_proxies_active_when_client_is_killed() {
        let r = Registry::unlimited();
        let m = r.metrics();
        let c = client("r1");
        let _guard = r.insert(c.clone()).expect("不限时应能登记");

        // 模拟客户端注册了两个代理（只走登记 + 指标，不真起监听）
        for name in ["web", "ssh"] {
            let slot = c.reserve_proxy().expect("默认不限名额");
            c.add_proxy(name.into(), None, slot);
            m.proxies_active.inc();
        }
        assert_eq!(m.proxies_active.get(), 2);

        r.remove("r1");
        assert_eq!(
            m.proxies_active.get(),
            0,
            "客户端断开后 proxies_active 必须回落，否则指标只增不减"
        );
    }

    /// 主动 `CloseProxy` 已经减过一次，`remove` 不能再减一次。
    #[test]
    fn remove_does_not_double_count_closed_proxies() {
        let r = Registry::unlimited();
        let m = r.metrics();
        let c = client("r1");
        let _guard = r.insert(c.clone()).expect("不限时应能登记");

        // 两个代理，其中一个被客户端主动关掉（走 CloseProxy 那条路径）
        for name in ["web", "ssh"] {
            let slot = c.reserve_proxy().expect("默认不限名额");
            c.add_proxy(name.into(), None, slot);
            m.proxies_active.inc();
        }
        c.stop_proxy("ssh");
        m.proxies_active.dec();
        assert_eq!(m.proxies_active.get(), 1);

        r.remove("r1");
        assert_eq!(
            m.proxies_active.get(),
            0,
            "只在册的 1 个代理该被回收，已关掉的那个不能重复扣"
        );
    }

    #[test]
    fn max_clients_is_enforced() {
        let limits = ServerLimits {
            max_clients: 1,
            ..Default::default()
        };
        let r = Registry::new(limits);
        let keep = r.insert(client("a")).expect("第 1 个客户端");
        assert!(
            r.insert(client("b")).is_none(),
            "超过 max_clients 必须拒绝：否则一个脚本能把服务端连满"
        );
        assert_eq!(r.client_count(), 1);
        drop(keep);
        // 令牌归还后又能登记
        assert!(r.insert(client("c")).is_some());
    }

    #[test]
    fn ports_cannot_be_double_reserved() {
        let r = Registry::unlimited();
        let a = client("a");
        let b = client("b");
        assert_eq!(
            r.reserve_port(PortProtocol::Tcp, 6000, "", "", "a", a.clone())
                .unwrap(),
            PortClaim::Fresh,
            "端口没人占时必须告诉调用方去 bind"
        );
        assert!(
            r.reserve_port(PortProtocol::Tcp, 6000, "", "", "b", b.clone())
                .is_err(),
            "同一个端口不能被两个代理同时占"
        );
        assert!(r
            .reserve_port(PortProtocol::Tcp, 6001, "", "", "a", a.clone())
            .is_ok());
        assert_eq!(r.reserved_ports(), vec![6000, 6001]);
        r.release_port(PortProtocol::Tcp, 6000, &a, "a");
        assert!(
            r.reserve_port(PortProtocol::Tcp, 6000, "", "", "b", b.clone())
                .is_ok(),
            "release 之后应可再次申领"
        );
        // release 一个没占过的端口不应 panic
        r.release_port(PortProtocol::Tcp, 65535, &a, "a");
    }

    /// Round 8：TCP 与 UDP 的端口空间彼此独立。同一个数字端口被两个协议
    /// 同时占用时，reserve / pick / release / 自动分配必须各管各的。
    #[test]
    fn tcp_and_udp_ports_are_independent_namespaces() {
        let r = Registry::unlimited();
        let tcp = client("tcp-a");
        let udp = client("udp-b");
        let p = 60511;

        assert_eq!(
            r.reserve_port(PortProtocol::Tcp, p, "", "", "tcp-a", tcp.clone())
                .unwrap(),
            PortClaim::Fresh
        );
        // 同协议仍然冲突。
        assert!(r
            .reserve_port(PortProtocol::Tcp, p, "", "", "tcp-a2", tcp.clone())
            .is_err());
        // 另一协议的同号端口必须可以独立占用。
        assert_eq!(
            r.reserve_port(PortProtocol::Udp, p, "", "", "udp-b", udp.clone())
                .unwrap(),
            PortClaim::Fresh
        );
        assert!(r
            .reserve_port(PortProtocol::Udp, p, "", "", "udp-b2", udp.clone())
            .is_err());

        assert_eq!(r.backend_count(PortProtocol::Tcp, p), 1);
        assert_eq!(r.backend_count(PortProtocol::Udp, p), 1);
        assert_eq!(r.backend_loads(PortProtocol::Tcp, p)[0].0, "tcp-a");
        assert_eq!(r.backend_loads(PortProtocol::Udp, p)[0].0, "udp-b");
        assert_eq!(
            r.pick(PortProtocol::Tcp, p).unwrap().client.run_id(),
            "tcp-a"
        );
        assert_eq!(
            r.pick(PortProtocol::Udp, p).unwrap().client.run_id(),
            "udp-b"
        );

        let ranges = vec![nfrp_common::config::PortRange { start: p, end: p }];
        assert_eq!(
            r.pick_free_allowed_port(PortProtocol::Tcp, Some(&ranges), &[]),
            None
        );
        assert_eq!(
            r.pick_free_allowed_port(PortProtocol::Udp, Some(&ranges), &[]),
            None
        );

        // 只释放 TCP：UDP 后端 / 监听器占位仍在。
        r.release_port(PortProtocol::Tcp, p, &tcp, "tcp-a");
        assert!(r.pick(PortProtocol::Tcp, p).is_none());
        assert_eq!(r.backend_count(PortProtocol::Udp, p), 1);
        assert_eq!(r.reserved_ports(), vec![p], "同号端口只能展示一次");
        assert_eq!(
            r.reserved_port_bindings(),
            vec![(PortProtocol::Udp, p)],
            "绑定列表按协议区分"
        );
        assert_eq!(
            r.pick_free_allowed_port(PortProtocol::Tcp, Some(&ranges), &[]),
            Some(p),
            "TCP 已经空闲，即使 UDP 仍占着同号端口也可自动分配"
        );
        assert_eq!(
            r.pick_free_allowed_port(PortProtocol::Udp, Some(&ranges), &[]),
            None
        );

        // release_ports_of 收回该客户端在两个协议里的全部占位。
        let udp2 = client("udp-c");
        let p2 = 60512;
        r.reserve_port(PortProtocol::Udp, p2, "", "", "udp-c", udp2.clone())
            .unwrap();
        r.release_ports_of(&udp);
        assert!(r.pick(PortProtocol::Udp, p).is_none());
        assert!(r.reserved_ports().contains(&p2), "别的客户端不受影响");
        r.release_ports_of(&udp2);
        assert!(!r.reserved_ports().contains(&p2));
    }

    /// Round 8：同号 TCP / UDP 端口各自的监听器只能由自己的协议 attach /
    /// release；释放一边不能把另一边的监听任务 abort 掉。
    #[tokio::test]
    async fn tcp_and_udp_listeners_attach_and_release_independently() {
        let r = Registry::unlimited();
        let tcp = client("tcp-a");
        let udp = client("udp-b");
        let p = 60521;
        assert_eq!(
            r.reserve_port(PortProtocol::Tcp, p, "", "", "tcp-a", tcp.clone())
                .unwrap(),
            PortClaim::Fresh
        );
        assert_eq!(
            r.reserve_port(PortProtocol::Udp, p, "", "", "udp-b", udp.clone())
                .unwrap(),
            PortClaim::Fresh
        );

        let tcp_task = tokio::spawn(std::future::pending::<()>());
        let udp_task = tokio::spawn(std::future::pending::<()>());
        let tcp_abort = tcp_task.abort_handle();
        let udp_abort = udp_task.abort_handle();
        // 用错协议不能把 handle 挂到另一条记录上。
        let tcp_task = r
            .attach_listener(PortProtocol::Udp, p, &tcp, "tcp-a", tcp_task)
            .expect_err("用错协议必须把 handle 还回来");
        let udp_task = r
            .attach_listener(PortProtocol::Tcp, p, &udp, "udp-b", udp_task)
            .expect_err("用错协议必须把 handle 还回来");
        r.attach_listener(PortProtocol::Tcp, p, &tcp, "tcp-a", tcp_task)
            .expect("TCP 监听器应能托管");
        r.attach_listener(PortProtocol::Udp, p, &udp, "udp-b", udp_task)
            .expect("UDP 监听器应能托管");

        let h = r
            .release_port_teardown(PortProtocol::Tcp, p, &tcp, "tcp-a")
            .expect("释放 TCP 必须返回监听器 handle");
        let _ = h.await;
        assert!(tcp_abort.is_finished(), "释放 TCP 必须 abort TCP 监听器");
        assert!(
            !udp_abort.is_finished(),
            "释放 TCP 不能把同号 UDP 监听器一起 abort"
        );
        assert!(r.pick(PortProtocol::Udp, p).is_some());

        let h = r
            .release_port_teardown(PortProtocol::Udp, p, &udp, "udp-b")
            .expect("释放 UDP 必须返回监听器 handle");
        let _ = h.await;
        assert!(udp_abort.is_finished(), "释放 UDP 必须 abort UDP 监听器");
        assert!(r.reserved_ports().is_empty());
    }

    /// 同一个客户端注册的**多个 group 成员**必须都留在组里。
    ///
    /// 这是真机上抓到的 bug：`PortGroup::push` 早先按 `run_id` 去重，同一次会话的
    /// 第二个成员会把第一个成员删掉，于是组里永远只剩最后一个 —— 表现为
    /// "配了 group 却完全不负载均衡"（实测 24 次连接全打到同一个后端）。
    #[test]
    fn 同一客户端的多个组成员都要留在组里() {
        let r = Registry::unlimited();
        let one = client("same-session");
        assert_eq!(
            r.reserve_port(PortProtocol::Tcp, 6000, "web", "", "a", one.clone())
                .unwrap(),
            PortClaim::Fresh
        );
        assert_eq!(
            r.reserve_port(PortProtocol::Tcp, 6000, "web", "", "b", one.clone())
                .unwrap(),
            PortClaim::Joined
        );
        assert_eq!(
            r.backend_count(PortProtocol::Tcp, 6000),
            2,
            "同一客户端的两个成员都要在组里"
        );

        // 摘掉其中一个，另一个必须留着（端口不能跟着收回）
        r.release_port(PortProtocol::Tcp, 6000, &one, "a");
        assert_eq!(
            r.backend_count(PortProtocol::Tcp, 6000),
            1,
            "只摘掉指名的那一个成员"
        );

        // 重复注册同一个代理名才应该去重
        r.reserve_port(PortProtocol::Tcp, 6000, "web", "", "b", one.clone())
            .unwrap();
        assert_eq!(
            r.backend_count(PortProtocol::Tcp, 6000),
            1,
            "同名代理重复注册不该撑大成员表"
        );

        // 整个客户端掉线才清空
        r.release_ports_of(&one);
        assert_eq!(r.backend_count(PortProtocol::Tcp, 6000), 0);
    }

    /// group 的全部意义：同名组的多个代理共享一个端口，实现负载均衡。
    #[test]
    fn same_group_shares_one_port() {
        let r = Registry::unlimited();
        // 第一个成员负责 bind
        assert_eq!(
            r.reserve_port(
                PortProtocol::Tcp,
                6000,
                "web",
                "",
                "alice.web-a",
                client("a")
            )
            .unwrap(),
            PortClaim::Fresh,
            "组里第一个成员要负责创建监听器"
        );
        // 后续成员**必须**拿到 Joined —— 否则它们会再去 bind 同一端口，
        // 得到 `Address already in use`，组里就永远只剩一个后端。
        assert_eq!(
            r.reserve_port(PortProtocol::Tcp, 6000, "web", "", "bob.web-b", client("b"))
                .unwrap(),
            PortClaim::Joined,
            "同组后续成员不该重复 bind 端口"
        );
        assert_eq!(
            r.reserve_port(
                PortProtocol::Tcp,
                6000,
                "web",
                "",
                "carol.web-c",
                client("c")
            )
            .unwrap(),
            PortClaim::Joined
        );
        assert_eq!(
            r.backend_count(PortProtocol::Tcp, 6000),
            3,
            "三个后端都挂在同一个端口上"
        );
    }

    /// 回归测试（H5）：组名相同但 `group_key` 不同**必须被拒绝**。
    ///
    /// `group_key` 是认证凭据，不是标签。早先 `reserve_port` 只比对组名，
    /// 于是任何知道组名的客户端（多租户 frps 上就是任意一个持合法 token 的用户）
    /// 都能混进他人的负载均衡组、分走该端口的流量份额。
    /// 官方 frps 在 `TCPGroup.Listen` 的加入分支上返回 `ErrGroupAuthFailed`。
    #[test]
    fn same_group_with_wrong_key_is_rejected() {
        let r = Registry::unlimited();
        // 受害者建组，密钥是 "s3cret"
        assert_eq!(
            r.reserve_port(
                PortProtocol::Tcp,
                6001,
                "web",
                "s3cret",
                "alice.web-a",
                client("a")
            )
            .unwrap(),
            PortClaim::Fresh
        );

        // 攻击者知道组名 "web" 与端口 6001，但不知道密钥 —— 必须被拒。
        let err = r
            .reserve_port(
                PortProtocol::Tcp,
                6001,
                "web",
                "guess",
                "mallory.web-x",
                client("m"),
            )
            .expect_err("组名对但 group_key 不对，绝不能加入");
        assert!(
            err.contains("group_key"),
            "错误信息应点明是 group_key 校验失败，实际：{err}"
        );
        assert_eq!(
            r.backend_count(PortProtocol::Tcp, 6001),
            1,
            "被拒绝的攻击者不得进入成员表（否则就会分走流量）"
        );

        // 连"密钥为空"也不能蹭进有密钥的组。
        assert!(
            r.reserve_port(
                PortProtocol::Tcp,
                6001,
                "web",
                "",
                "mallory.web-y",
                client("m")
            )
            .is_err(),
            "空密钥不能加入已设密钥的组"
        );

        // 密钥正确才放行。
        assert_eq!(
            r.reserve_port(
                PortProtocol::Tcp,
                6001,
                "web",
                "s3cret",
                "bob.web-b",
                client("b")
            )
            .unwrap(),
            PortClaim::Joined,
            "密钥正确应当正常加入"
        );
        assert_eq!(r.backend_count(PortProtocol::Tcp, 6001), 2);
    }

    /// 组密钥可用（双方都留空）时，行为与老版本一致 —— 不能因为加了校验
    /// 就把"没配 group_key 的普通负载均衡组"一起打死。
    ///
    /// 这是兼容性回归：官方 frp 里 `groupKey` 是可选字段，两个成员都不写
    /// 就都是空串，空 == 空，照常成组。
    ///
    /// **这条兼容性仍然保留，但多了"同租户"前提**。
    ///   两个成员都不写 `group_key` 时**照常成组**（本测试锁定这一点），
    ///   但它们必须属于**同一租户**（同 `user`）—— 跨租户见
    ///   [`跨租户不能靠组名寄生到别人的公网端口`]。
    ///
    ///   理由：`group_key` 为空时它是**唯一**凭据，而"空密钥"本身
    ///   不构成任何凭据；把同租户作为额外的必要条件，既不破坏
    ///   "一个运维的多个冗余后端做负载均衡"这个真实用法，
    ///   又堵掉了"知道组名就能寄生"。
    #[test]
    fn same_group_with_both_keys_empty_still_joins() {
        let r = Registry::unlimited();
        assert_eq!(
            r.reserve_port(PortProtocol::Tcp, 6002, "web", "", "a", client("a"))
                .unwrap(),
            PortClaim::Fresh
        );
        assert_eq!(
            r.reserve_port(PortProtocol::Tcp, 6002, "web", "", "b", client("b"))
                .unwrap(),
            PortClaim::Joined,
            "双方都未配 group_key 时应照常成组（不能破坏既有部署）"
        );
        assert_eq!(r.backend_count(PortProtocol::Tcp, 6002), 2);
    }

    /// **跨租户不得靠组名寄生**。
    ///
    /// # 锁的是什么
    ///
    /// 原先 `PortGroup` 没有归属租户的概念，加入只看 (组名, group_key) ⇒
    /// 攻击者知道组名就能成为**别人公网端口**的后端，用户流量按轮询分给他
    /// （实测 6/12 条连接落到攻击者的内网服务上）。
    ///
    /// **最危险的形态是双方都不配 `group_key`**（官方常见写法）：
    /// 此时组名是唯一凭据、**不需要任何密钥**。
    ///
    /// # 三条断言各自的作用
    ///
    /// 1. 跨租户 + **空密钥** ⇒ 拒（这是实测打出来的那条攻击）
    /// 2. 跨租户 + **密钥正确** ⇒ 也拒（知道密钥也不行，租户边界先于密钥）
    /// 3. **同租户** + 空密钥 ⇒ 放行（对照，证明不是把负载均衡一起打死了）
    #[test]
    fn 跨租户不能靠组名寄生到别人的公网端口() {
        let r = Registry::unlimited();

        // 受害者 bob 起了一个负载均衡组（**不配 group_key**，官方常见写法）
        assert_eq!(
            r.reserve_port(
                PortProtocol::Tcp,
                6500,
                "web-lb",
                "",
                "bob.victim",
                client_with_user("bob", "run-b")
            )
            .unwrap(),
            PortClaim::Fresh
        );

        // ① 攻击者用**自己的真实身份** + 猜到的组名 ⇒ 必须被拒
        let e = r
            .reserve_port(
                PortProtocol::Tcp,
                6500,
                "web-lb",
                "",
                "alice.parasite",
                client_with_user("alice", "run-a"),
            )
            .expect_err("跨租户 + 空 group_key 必须被拒（组名不是凭据）");
        // 文案必须与其它占用失败**完全一致**，不泄露"组名猜对了"这个信息
        assert!(
            !e.contains("web-lb") && !e.contains("bob"),
            "错误文案不得泄露组名或占用者：{e}"
        );
        assert_eq!(
            r.backend_count(PortProtocol::Tcp, 6500),
            1,
            "被拒后不能多出后端"
        );

        // ② 就算攻击者**知道 group_key**，跨租户一样拒 ——
        //    租户边界先于密钥，否则"密钥泄露 = 可寄生"
        assert!(
            r.reserve_port(
                PortProtocol::Tcp,
                6500,
                "web-lb",
                "",
                "alice.guess",
                client_with_user("alice", "run-a2"),
            )
            .is_err(),
            "跨租户即使密钥正确也必须被拒"
        );

        // ③ 对照：**同租户**的第二个后端照常加入（合法的负载均衡拓扑）
        assert_eq!(
            r.reserve_port(
                PortProtocol::Tcp,
                6500,
                "web-lb",
                "",
                "bob.victim-2",
                client_with_user("bob", "run-b2")
            )
            .unwrap(),
            PortClaim::Joined,
            "同租户的多个后端必须照常成组（否则就把负载均衡打死了）"
        );
        assert_eq!(r.backend_count(PortProtocol::Tcp, 6500), 2);
    }

    /// 同一租户的多个 frpc **重连之后**仍要能加入 —— 用 `run_id` 判会打成不通。
    ///
    /// `run_id` 每次重连都变，而 `user` 不变；负载均衡组的合法性
    /// 必须按租户判。这条锁住"别改成用 run_id"。
    #[test]
    fn 同租户重连后仍能加入负载均衡组() {
        let r = Registry::unlimited();
        assert_eq!(
            r.reserve_port(
                PortProtocol::Tcp,
                6600,
                "lb",
                "k",
                "bob.a",
                client_with_user("bob", "run-1")
            )
            .unwrap(),
            PortClaim::Fresh
        );
        // 重连：run_id 变了、user 没变 ⇒ 必须仍能加入
        assert_eq!(
            r.reserve_port(
                PortProtocol::Tcp,
                6600,
                "lb",
                "k",
                "bob.b",
                client_with_user("bob", "run-2")
            )
            .unwrap(),
            PortClaim::Joined,
            "同一租户重连后 run_id 会变，不能因此拒绝它加入自己的组"
        );
    }

    #[test]
    fn different_groups_still_conflict() {
        let r = Registry::unlimited();
        assert!(r
            .reserve_port(PortProtocol::Tcp, 6000, "web", "", "a", client("a"))
            .is_ok());
        let e = r
            .reserve_port(PortProtocol::Tcp, 6000, "api", "", "b", client("b"))
            .expect_err("不同组不能抢同一个端口");

        // **错误文案不得泄露任何组名**。
        //
        // 原先这条测试断言 `e.contains("api") && e.contains("web")`
        // —— 那正是在**固化枚举预言机**：调用方（未认证 / 低权限）
        // 能从文案里读出任一方的组名。
        //
        // 现在反过来断言：文案里**不能出现**任何组名。
        assert!(
            !e.contains("api") && !e.contains("web"),
            "错误文案不得泄露组名（L14 枚举预言机）：{e}"
        );
        assert!(e.contains("6000"), "但仍要说是哪个端口：{e}");
        assert!(e.contains("已被占用"), "{e}");

        // 独占端口同样不能被组抢走
        let r2 = Registry::unlimited();
        assert!(r2
            .reserve_port(PortProtocol::Tcp, 7000, "", "", "a", client("a"))
            .is_ok());
        assert!(r2
            .reserve_port(PortProtocol::Tcp, 7000, "web", "", "b", client("b"))
            .is_err());
    }

    /// 空闲时轮询：连续取 N 次必须把 N 个后端都轮到一遍。
    ///
    /// 注意这里**不能**持有 `pick` 出来的在途计数（用 `pick` 而不是
    /// `pick_and_hold`），否则第二次取的时候三个后端计数各不相同，
    /// 调度器会一直挑那个最闲的 —— 那是下面那条测试要验的行为。
    #[test]
    fn pick_round_robins_over_group_members() {
        let r = Registry::unlimited();
        for n in ["a", "b", "c"] {
            assert!(r
                .reserve_port(PortProtocol::Tcp, 6000, "web", "", n, client(n))
                .is_ok());
        }
        // 一轮 3 次，每个后端各一次
        let mut seen = std::collections::HashSet::new();
        for _ in 0..3 {
            seen.insert(
                r.pick(PortProtocol::Tcp, 6000)
                    .expect("应有后端")
                    .client
                    .run_id(),
            );
        }
        assert_eq!(seen.len(), 3, "三轮必须轮到三个不同的后端：{seen:?}");

        // 再走一轮，同样要覆盖全部后端
        let second: Vec<String> = (0..3)
            .map(|_| r.pick(PortProtocol::Tcp, 6000).unwrap().client.run_id())
            .collect();
        assert_eq!(
            second
                .iter()
                .collect::<std::collections::HashSet<_>>()
                .len(),
            3,
            "第二轮同样要覆盖全部后端：{second:?}"
        );
        assert!(
            r.pick(PortProtocol::Tcp, 9999).is_none(),
            "没占过的端口不该有后端"
        );
    }

    /// 负载不均时必须往空闲的后端倾斜 —— 这是最小连接数调度的全部意义。
    ///
    /// 场景：a 手上还压着 5 条没结束的转发，b 一条都没有。
    /// 纯轮询会把第 6 条照样分给 a（各 50%），最小连接数则应当全给 b。
    ///
    /// 这条测试现在**显式把策略设成 LeastConn**。
    ///   默认策略已改为 RoundRobin（对齐官方 frp），不再默认倾斜。
    #[test]
    fn pick_prefers_the_least_loaded_backend() {
        let r = Registry::unlimited();
        r.set_lb_policy(LbPolicy::LeastConn);
        for n in ["a", "b"] {
            assert!(r
                .reserve_port(PortProtocol::Tcp, 6100, "web", "", n, client(n))
                .is_ok());
        }
        // 直接给 a 挂 5 条在途连接（令牌**留着**不 drop，计数才一直在）
        let a = r
            .backend_of(PortProtocol::Tcp, 6100, "a")
            .expect("组里应当有 a");
        let held: Vec<_> = (0..5).map(|_| a.hold()).collect();
        assert_eq!(a.inflight(), 5, "a 的在途数必须是 5");

        // 之后的每一次挑选都应当落在 b 上
        for _ in 0..6 {
            let b = r.pick(PortProtocol::Tcp, 6100).expect("应有后端");
            assert_eq!(b.client.run_id(), "b", "a 压着 5 条，新流量必须全给 b");
            drop(b.hold()); // 立刻还回去，b 的计数始终是 0
        }
        drop(held);
        assert_eq!(
            r.backend_loads(PortProtocol::Tcp, 6100)
                .iter()
                .map(|(_, v)| *v)
                .sum::<usize>(),
            0,
            "令牌全部 drop 之后计数必须归零，否则调度器会永久歧视这个后端"
        );
    }

    /// **默认策略必须是轮询**，与官方 frp 的 group 行为一致。
    ///
    /// 官方 `server/group/base.go` 的 `worker` 把连接丢进共享 `acceptCh`，
    /// 哪个代理先 `Accept()` 谁拿到 —— 等价于无状态的轮询。
    ///
    /// 这条测试锁住两件事：
    /// 1. 未配置时就是 `RoundRobin`
    /// 2. 负载不均时**照样均分**（不因为 a 压着 5 条就让 b 独占）
    #[test]
    fn default_policy_is_round_robin_like_official() {
        let r = Registry::unlimited();
        assert_eq!(
            r.lb_policy(),
            LbPolicy::RoundRobin,
            "默认必须是 roundrobin（对齐官方 frp）"
        );

        for n in ["a", "b"] {
            assert!(r
                .reserve_port(PortProtocol::Tcp, 6200, "web", "", n, client(n))
                .is_ok());
        }
        // 给 a 压 5 条在途 —— 轮询策略下这**不应该**影响分配
        let a = r
            .backend_of(PortProtocol::Tcp, 6200, "a")
            .expect("组里应当有 a");
        let held: Vec<_> = (0..5).map(|_| a.hold()).collect();

        let mut counts = std::collections::HashMap::new();
        for _ in 0..10 {
            let b = r.pick(PortProtocol::Tcp, 6200).expect("应有后端");
            *counts.entry(b.client.run_id()).or_insert(0) += 1;
            drop(b.hold());
        }
        drop(held);

        assert_eq!(
            counts.get("a").copied().unwrap_or(0),
            5,
            "轮询下 a 应分到一半，实际分配：{counts:?}"
        );
        assert_eq!(
            counts.get("b").copied().unwrap_or(0),
            5,
            "轮询下 b 应分到一半，实际分配：{counts:?}"
        );
    }

    /// 策略字符串解析：认得常见写法，认不出时回落到默认并告警。
    #[test]
    fn lb_policy_parsing() {
        assert_eq!(LbPolicy::parse(""), LbPolicy::RoundRobin);
        assert_eq!(LbPolicy::parse("roundrobin"), LbPolicy::RoundRobin);
        assert_eq!(LbPolicy::parse("Round-Robin"), LbPolicy::RoundRobin);
        assert_eq!(LbPolicy::parse("rr"), LbPolicy::RoundRobin);
        assert_eq!(LbPolicy::parse("leastconn"), LbPolicy::LeastConn);
        assert_eq!(LbPolicy::parse("Least_Conn"), LbPolicy::LeastConn);
        assert_eq!(LbPolicy::parse("lc"), LbPolicy::LeastConn);
        // 认不出的值回落到官方行为，而不是随机挑一个
        assert_eq!(LbPolicy::parse("random"), LbPolicy::RoundRobin);
        assert_eq!(LbPolicy::parse("  "), LbPolicy::RoundRobin);
    }

    /// 令牌必须**自动**归还：`pick_and_hold` 出来的计数不能泄漏。
    ///
    /// 这是最容易写错的地方 —— 转发路径上有好几个提前 return / 被拒的出口，
    /// 手动减迟早漏一处。靠 Drop 归还就是为了根治这件事。
    #[test]
    fn load_guard_returns_the_count_on_drop() {
        let r = Registry::unlimited();
        assert!(r
            .reserve_port(PortProtocol::Tcp, 6200, "web", "", "a", client("a"))
            .is_ok());
        let (b, g) = r.pick_and_hold(PortProtocol::Tcp, 6200).expect("应有后端");
        assert_eq!(b.inflight(), 1, "hold 之后立刻是 1");
        drop(g);
        assert_eq!(
            r.backend_loads(PortProtocol::Tcp, 6200)[0].1,
            0,
            "drop 之后必须归零"
        );

        // 多减一次不该把计数打到 usize::MAX（异常路径上可能发生）
        let (b2, g2) = r.pick_and_hold(PortProtocol::Tcp, 6200).expect("应有后端");
        drop(g2);
        drop(b2);
        assert_eq!(r.backend_loads(PortProtocol::Tcp, 6200)[0].1, 0);
    }

    /// 平局时不能永远挑同一个 —— 要给每个成员机会。
    #[test]
    fn ties_are_broken_round_robin() {
        let r = Registry::unlimited();
        for n in ["a", "b", "c"] {
            assert!(r
                .reserve_port(PortProtocol::Tcp, 6300, "web", "", n, client(n))
                .is_ok());
        }
        // 每次取完立刻还回去，三个后端的计数始终都是 0（永远平局）
        let mut seen = std::collections::HashSet::new();
        for _ in 0..6 {
            let (b, g) = r.pick_and_hold(PortProtocol::Tcp, 6300).expect("应有后端");
            seen.insert(b.client.run_id());
            drop(g);
        }
        assert_eq!(seen.len(), 3, "一直平局时必须轮流坐庄，实际只轮到 {seen:?}");
    }

    /// **回归**：每个后端要带上**自己**的代理名。
    ///
    /// 服务端是用这个名字在 `StartWorkConn` 里告诉客户端"你该服务哪条代理"，
    /// 组内各成员的 `name` 完全可以不一样。早先 accept 循环用的是
    /// "创建监听器那个成员"的名字，于是轮询到其他成员时，对方根本找不到这条代理。
    #[test]
    fn picked_backend_carries_its_own_proxy_name() {
        let r = Registry::unlimited();
        assert!(r
            .reserve_port(
                PortProtocol::Tcp,
                6000,
                "web",
                "",
                "alice.web-a",
                client("a")
            )
            .is_ok());
        assert!(r
            .reserve_port(PortProtocol::Tcp, 6000, "web", "", "bob.web-b", client("b"))
            .is_ok());

        // 每个 run_id 对应哪条代理名，是我们注册时指定的，一一对上才算对
        let expect = |run_id: &str| match run_id {
            "a" => "alice.web-a",
            "b" => "bob.web-b",
            other => panic!("出现了没注册过的客户端：{other}"),
        };
        let mut seen = std::collections::HashSet::new();
        for _ in 0..2 {
            let b = r.pick(PortProtocol::Tcp, 6000).expect("应有后端");
            assert_eq!(
                b.proxy_name,
                expect(&b.client.run_id()),
                "轮询到的后端必须带着它**自己**的代理名"
            );
            seen.insert(b.proxy_name);
        }
        assert_eq!(seen.len(), 2, "两条连接应落到两个不同的代理名上：{seen:?}");
    }

    #[tokio::test]
    async fn releasing_one_member_keeps_the_port_alive() {
        let r = Registry::unlimited();
        let a = client("a");
        let b = client("b");
        assert!(r
            .reserve_port(PortProtocol::Tcp, 6000, "web", "", "a", a.clone())
            .is_ok());
        assert!(r
            .reserve_port(PortProtocol::Tcp, 6000, "web", "", "b", b.clone())
            .is_ok());
        // 第一个成员（也就是创建监听器的那个）先挂着监听器
        let (_tx, rx) = tokio::sync::oneshot::channel::<()>();
        let h = tokio::spawn(async move {
            let _ = rx.await;
        });
        let h_abort = h.abort_handle();
        r.attach_listener(PortProtocol::Tcp, 6000, &a, "a", h)
            .expect("端口组里还有该成员，监听器必须能被托管");

        r.release_port(PortProtocol::Tcp, 6000, &a, "a");
        assert_eq!(
            r.backend_count(PortProtocol::Tcp, 6000),
            1,
            "只摘掉一个，端口还得继续服务"
        );
        assert!(r.reserved_ports().contains(&6000));
        assert!(
            !h_abort.is_finished(),
            "组里还有成员在服务，创建者掉线不能把监听器一起带走"
        );

        let h = r
            .release_port_teardown(PortProtocol::Tcp, 6000, &b, "b")
            .expect("最后一个后端走了，必须返回监听器 handle");
        assert!(
            !r.reserved_ports().contains(&6000),
            "最后一个后端走了，端口必须释放"
        );
        let _ = h.await;
        assert!(h_abort.is_finished(), "端口空掉后监听器必须被收掉");
    }

    /// **回归**：`attach_listener` 必须报告端口组是否还在（且仍属于该代理）。
    ///
    /// 踢人 / 同 run_id 替换会趁 `register_tcp` / `register_udp` 的 bind await
    /// 期间经 `cleanup_client -> release_ports_of` 把 `PortGroup` 整个移除。
    /// 若 `attach_listener` 只是静默丢掉 `AbortHandle`，刚 spawn 的监听任务就
    /// 永久脱离注册表 —— 端口一直被占，且再也没人能停止它。
    ///
    /// 另外：只检查"端口还在"也不够。端口可能已被别的客户端重新占用，
    /// 这时不能把监听器挂到别人的新组上（组里没有这条代理的成员）。
    #[tokio::test]
    async fn attach_listener_reports_missing_or_foreign_port_group() {
        let r = Registry::unlimited();
        let a = client("a");
        let b = client("b");
        let h = tokio::spawn(async { std::future::pending::<()>().await });
        let h_abort = h.abort_handle();
        assert!(r
            .reserve_port(PortProtocol::Tcp, 6100, "", "", "a", a.clone())
            .is_ok());
        // 端口组被 cleanup 收走（模拟 bind 期间客户端被踢 / 被替换）
        r.release_ports_of(&a);
        let h = r
            .attach_listener(PortProtocol::Tcp, 6100, &a, "a", h)
            .expect_err("端口组已不存在时必须把 handle 还回来，调用方据此 abort 监听任务");

        // 端口被别的客户端重新占用：监听器不能误挂到别人的组上
        assert!(r
            .reserve_port(PortProtocol::Tcp, 6100, "", "", "b", b.clone())
            .is_ok());
        let h2 = tokio::spawn(async { std::future::pending::<()>().await });
        let h2 = r
            .attach_listener(PortProtocol::Tcp, 6100, &a, "a", h2)
            .expect_err("组里没有这条代理的成员时不得接管监听器");
        r.attach_listener(PortProtocol::Tcp, 6100, &b, "b", h2)
            .expect("组里确实有该成员时应当托管成功");
        h.abort();
        let teardown = r.release_ports_of_teardown(&b); // 会连同 h2 的监听器一起 abort
        for handle in teardown {
            let _ = handle.await;
        }
        let _ = h.await;
        assert!(h_abort.is_finished());
    }

    /// **回归**：`allowPorts` 与 RBAC `portRange` 不相交时，空交集必须表示
    /// 「一个端口都不许分」，而不是退回全端口。
    ///
    /// 旧实现把**空切片**当作"不限"：当两道限制都配置且不相交时，交集为空，
    /// `pick_free_allowed_port` 反而从 1024..=65535 随便挑一个 —— `allowPorts`
    /// 与角色 `portRange` 被整体绕过。
    #[test]
    fn pick_free_port_distinguishes_unrestricted_from_empty_allow_list() {
        use nfrp_common::config::PortRange;
        let r = Registry::unlimited();
        // `None` = 两边都没限制 ⇒ 全端口
        let port = r
            .pick_free_allowed_port(PortProtocol::Tcp, None, &[])
            .expect("unrestricted 必须能分配端口");
        assert!(port >= 1024);
        // `Some(&[])` = 显式空交集 ⇒ 没有可用端口
        assert_eq!(
            r.pick_free_allowed_port(PortProtocol::Tcp, Some(&[]), &[]),
            None,
            "显式空交集必须视为没有可用端口，而不是退回全端口"
        );
        // `Some(ranges)` = 只在给定范围内分配，且 skip 生效
        let ranges = [PortRange {
            start: 6500,
            end: 6502,
        }];
        assert_eq!(
            r.pick_free_allowed_port(PortProtocol::Tcp, Some(&ranges), &[6500, 6501]),
            Some(6502)
        );
        assert_eq!(
            r.pick_free_allowed_port(PortProtocol::Tcp, Some(&ranges), &[6500, 6501, 6502]),
            None
        );
    }

    #[test]
    fn removing_a_client_reclaims_all_its_ports() {
        let r = Registry::unlimited();
        let a = client("a");
        let b = client("b");
        assert!(r
            .reserve_port(PortProtocol::Tcp, 6000, "web", "", "a", a.clone())
            .is_ok());
        assert!(r
            .reserve_port(PortProtocol::Tcp, 6001, "", "", "a", a.clone())
            .is_ok());
        assert!(r
            .reserve_port(PortProtocol::Tcp, 6000, "web", "", "b", b.clone())
            .is_ok());

        // 客户端掉线：它占的端口要全部收回，同组其他后端不受影响
        r.release_ports_of(&a);
        assert!(!r.reserved_ports().contains(&6001), "独占端口应被释放");
        assert_eq!(
            r.backend_count(PortProtocol::Tcp, 6000),
            1,
            "组里只剩另一个后端"
        );
        assert_eq!(
            r.pick(PortProtocol::Tcp, 6000).unwrap().client.run_id(),
            b.run_id()
        );
    }

    /// 同一个客户端重连时重复注册，不该把成员表越撑越大。
    #[test]
    fn reregistration_does_not_duplicate_members() {
        let r = Registry::unlimited();
        let a = client("a");
        for _ in 0..3 {
            assert!(r
                .reserve_port(PortProtocol::Tcp, 6000, "web", "", "a", a.clone())
                .is_ok());
        }
        assert_eq!(
            r.backend_count(PortProtocol::Tcp, 6000),
            1,
            "同一 run_id 重复注册应视作同一个后端"
        );
    }

    #[test]
    fn vhost_table_is_optional() {
        let r = Registry::unlimited();
        assert!(r.vhosts().is_none());
        r.attach_vhosts(Arc::new(VhostTable::default()));
        assert!(r.vhosts().is_some());
    }

    #[test]
    fn removing_client_reclaims_its_domains_and_visitors() {
        let r = Registry::unlimited();
        let table = Arc::new(VhostTable::default());
        r.attach_vhosts(table.clone());
        let c = client("reap1");
        r.insert(c.clone()).expect("登记");

        use crate::vhost::{VhostKind, VhostRoute};

        table
            .register(Arc::new(VhostRoute {
                proxy_name: "web".into(),
                client: c.clone(),
                domain: "a.example.com".into(),
                locations: vec!["/".into()],
                http_user: String::new(),
                http_pwd: String::new(),
                route_by_http_user: String::new(),
                rewrite_host: String::new(),
                req_headers: Default::default(),
                resp_headers: Default::default(),
                kind: VhostKind::Http,
                group: String::new(),
                group_key: String::new(),
                pool_epoch: std::sync::atomic::AtomicU64::new(0),
            }))
            .expect("注册域名");
        assert!(table
            .lookup("a.example.com", "/", None, VhostKind::Http)
            .is_some());

        r.remove("reap1");
        assert!(
            table
                .lookup("a.example.com", "/", None, VhostKind::Http)
                .is_none(),
            "客户端断开后它的域名必须回收，否则别人再也注册不了这个域名"
        );
    }

    #[test]
    fn per_client_limits_derive_from_config() {
        let limits = ServerLimits {
            max_conns_per_client: 5,
            max_pending_per_client: 7,
            max_proxies_per_client: 3,
            ..Default::default()
        };
        let (conn, backlog, proxy) = limits.per_client();
        assert_eq!(conn.max(), 5);
        assert_eq!(backlog.max(), 7);
        assert_eq!(proxy.max(), 3);
        // 配置为 0 时应不限制
        let (c2, b2, p2) = ServerLimits::default().per_client();
        assert!(!c2.is_enabled() && !b2.is_enabled() && !p2.is_enabled());
        let _ = pool::dummy_client("unused");
    }

    /// 同 run_id 被新会话替换后，旧 guard 的延迟 drop 仍要按对象身份回收旧会话
    /// 的迟到资源（端口 / 域名 / visitor），且**不能**碰新会话的同 run_id 条目。
    #[test]
    fn 旧会话_guard_迟到资源按对象身份回收不碰新会话() {
        use crate::vhost::{VhostKind, VhostRoute};
        use crate::visitor::VisitorEntry;

        let r = Arc::new(Registry::unlimited());
        let table = Arc::new(VhostTable::default());
        r.attach_vhosts(table.clone());

        let old = client_with_user("bob", "run-same");
        let new = client_with_user("bob", "run-same");
        let old_slot = r.insert(old.clone()).expect("登记旧会话");
        old.set_limit_guard(Some(old_slot));
        let old_guard = ClientGuard::new_with_owner(r.clone(), "run-same".into(), old.clone());

        // 同 run_id 新会话替换：insert 会标记 old replaced 并回收它当时的资源。
        let new_slot = r.insert(new.clone()).expect("同 run_id 替换");
        new.set_limit_guard(Some(new_slot));
        assert!(old.is_replaced());

        // 新会话先注册：端口（组）/ visitor / 域名
        let ns = new.reserve_proxy().expect("新会话名额充足");
        new.add_proxy("same-name".into(), Some(6310), ns);
        assert_eq!(
            r.reserve_port(PortProtocol::Tcp, 6310, "g", "", "same-name", new.clone())
                .unwrap(),
            PortClaim::Fresh
        );
        r.visitors
            .register(VisitorEntry {
                proxy_name: "new.vis".into(),
                secret_key: "sk".into(),
                allow_users: vec![],
                provider_user: "bob".into(),
                client: new.clone(),
                proxy_type: "stcp".into(),
            })
            .expect("注册新 visitor");
        table
            .register(Arc::new(VhostRoute {
                proxy_name: "new.host".into(),
                client: new.clone(),
                domain: "new.example.com".into(),
                locations: vec!["/".into()],
                http_user: String::new(),
                http_pwd: String::new(),
                route_by_http_user: String::new(),
                rewrite_host: String::new(),
                req_headers: Default::default(),
                resp_headers: Default::default(),
                kind: VhostKind::Http,
                group: String::new(),
                group_key: String::new(),
                pool_epoch: std::sync::atomic::AtomicU64::new(0),
            }))
            .expect("注册新域名");

        // 旧会话被替换后才到达的注册（模拟 5s tick 窗口里的 NewProxy）：
        // 端口 / 组名 / 代理名都故意与新会话相同 —— 旧实现按 run_id 认亲会
        // 把新会话的后端一起摘掉。
        let os = old.reserve_proxy().expect("旧会话名额充足");
        old.add_proxy("same-name".into(), Some(6310), os);
        assert_eq!(
            r.reserve_port(PortProtocol::Tcp, 6310, "g", "", "same-name", old.clone())
                .unwrap(),
            PortClaim::Joined
        );
        r.visitors
            .register(VisitorEntry {
                proxy_name: "old.vis".into(),
                secret_key: "sk".into(),
                allow_users: vec![],
                provider_user: "bob".into(),
                client: old.clone(),
                proxy_type: "stcp".into(),
            })
            .expect("注册旧 visitor");
        table
            .register(Arc::new(VhostRoute {
                proxy_name: "old.host".into(),
                client: old.clone(),
                domain: "old.example.com".into(),
                locations: vec!["/".into()],
                http_user: String::new(),
                http_pwd: String::new(),
                route_by_http_user: String::new(),
                rewrite_host: String::new(),
                req_headers: Default::default(),
                resp_headers: Default::default(),
                kind: VhostKind::Http,
                group: String::new(),
                group_key: String::new(),
                pool_epoch: std::sync::atomic::AtomicU64::new(0),
            }))
            .expect("注册旧域名");
        assert_eq!(
            r.backend_count(PortProtocol::Tcp, 6310),
            2,
            "前置：旧会话的迟到后端确实加进去了"
        );

        drop(old_guard);

        assert!(
            Arc::ptr_eq(&r.get("run-same").expect("新会话还在"), &new),
            "旧 guard 不能把新会话从在线表摘掉"
        );
        assert_eq!(new.proxy_names(), vec!["same-name".to_string()]);
        assert_eq!(
            r.backend_count(PortProtocol::Tcp, 6310),
            1,
            "只摘旧会话的迟到成员"
        );
        let backend = r
            .pick(PortProtocol::Tcp, 6310)
            .expect("端口应仍有新会话后端");
        assert!(
            Arc::ptr_eq(&backend.client, &new),
            "留下的必须是新会话的后端"
        );
        assert!(r.visitors.get("new.vis").is_some());
        assert!(r.visitors.get("old.vis").is_none());
        assert!(table
            .lookup("new.example.com", "/", None, VhostKind::Http)
            .is_some());
        assert!(table
            .lookup("old.example.com", "/", None, VhostKind::Http)
            .is_none());
        assert_eq!(old.proxy_count(), 0, "旧会话迟到的代理记录必须清空");
    }

    /// 被面板踢出（在线表已摘）后：`max_clients` 名额在摘表时就归还；
    /// 旧会话的迟到资源仍要在 guard drop 时按对象身份回收（不能等 Arc 释放，
    /// 否则会被端口记录永久持有）。
    #[test]
    fn 被踢客户端_名额摘表即归还_迟到资源在_guard_drop_时回收() {
        let r = Arc::new(Registry::new(ServerLimits {
            max_clients: 1,
            ..Default::default()
        }));
        let old = client("kicked");
        let slot = r.insert(old.clone()).expect("第一个客户端");
        old.set_limit_guard(Some(slot));
        let guard = ClientGuard::new_with_owner(r.clone(), "kicked".into(), old.clone());

        // 模拟 admin::kick：先 remove（内部 cleanup_client + stop）。
        let removed = r.remove("kicked").expect("remove");
        assert!(Arc::ptr_eq(&removed, &old));
        drop(removed);

        // 名额在 `cleanup_client` 里就归还了（不能等最后一个 Arc 释放）：
        // 同 run_id 的新会话必须能立刻重新登录。
        let replacement = client("kicked");
        let replacement_slot = r
            .insert(replacement.clone())
            .expect("旧会话的 max_clients 名额必须在摘表时就归还");
        replacement.set_limit_guard(Some(replacement_slot));
        let rs = replacement.reserve_proxy().expect("新会话名额充足");
        replacement.add_proxy("fresh.web".into(), Some(6411), rs);
        assert_eq!(
            r.reserve_port(
                PortProtocol::Tcp,
                6411,
                "",
                "",
                "fresh.web",
                replacement.clone()
            )
            .unwrap(),
            PortClaim::Fresh
        );

        // 迟到注册（直接走底层，绕过已停止拒绝）：端口表持有旧 ClientState 的 Arc。
        let os = old.reserve_proxy().expect("旧会话名额充足");
        old.add_proxy("late.web".into(), Some(6410), os);
        assert_eq!(
            r.reserve_port(PortProtocol::Tcp, 6410, "", "", "late.web", old.clone())
                .unwrap(),
            PortClaim::Fresh
        );

        drop(guard);

        assert_eq!(old.proxy_count(), 0);
        assert!(!r.reserved_ports().contains(&6410), "迟到端口必须回收");
        assert!(
            r.reserved_ports().contains(&6411),
            "新会话的端口不能被旧 guard 误删"
        );
        assert!(
            Arc::ptr_eq(&r.get("kicked").expect("新会话还在"), &replacement),
            "旧 guard 不能把同 run_id 的新会话摘掉"
        );
        assert_eq!(replacement.proxy_count(), 1, "新会话的代理记录必须原样保留");
    }

    /// OIDC 绑定按代次清理：旧 guard 不误删同 run_id 新会话的绑定；
    /// 被踢的旧 guard 仍会清掉自己那一代。
    #[test]
    fn oidc_绑定按代次清理_旧_guard_不误删新会话_被踢仍清自己() {
        use nfrp_common::auth::oidc::{OidcVerifier, ServerOidcConfig};
        use nfrp_common::security::AuthProvider;

        let r = Arc::new(Registry::unlimited());
        let verifier = OidcVerifier::new(ServerOidcConfig {
            issuer: "https://idp.example".into(),
            ..Default::default()
        })
        .unwrap();
        {
            let sec = r.security();
            let mut slot = sec.auth.write().unwrap_or_else(|e| e.into_inner());
            *slot = AuthProvider::Oidc(verifier.clone());
        }

        // 被同 run_id 新连接替换：旧 guard 的延迟 drop 不能删新绑定。
        let old_gen = verifier.bind_subject_for_test("run-same", "alice");
        let old = client("run-same");
        let old_slot = r.insert(old.clone()).expect("登记旧会话");
        old.set_limit_guard(Some(old_slot));
        let mut old_guard = ClientGuard::new_with_owner(r.clone(), "run-same".into(), old.clone());
        old_guard.set_subject_generation(old_gen);

        let new = client("run-same");
        let new_slot = r.insert(new.clone()).expect("同 run_id 替换");
        new.set_limit_guard(Some(new_slot));
        let new_gen = verifier
            .pending_binding("run-same", "bob")
            .expect("run 非空")
            .commit();
        let mut new_guard = ClientGuard::new_with_owner(r.clone(), "run-same".into(), new.clone());
        new_guard.set_subject_generation(new_gen);

        drop(old_guard);
        assert_eq!(
            verifier.subject_for("run-same").as_deref(),
            Some("bob"),
            "旧代次清理不得误删新会话绑定"
        );
        assert!(
            Arc::ptr_eq(&r.get("run-same").unwrap(), &new),
            "旧 guard 不能把新会话摘掉"
        );
        drop(new_guard);
        assert_eq!(
            verifier.subject_for("run-same"),
            None,
            "新会话退出后必须清掉自己的绑定"
        );

        // 被踢（在线表里已没有）时，旧 guard 仍要清掉自己那一代绑定。
        let gen = verifier.bind_subject_for_test("run-kick", "carol");
        let kicked = client("run-kick");
        let slot = r.insert(kicked.clone()).expect("登记");
        kicked.set_limit_guard(Some(slot));
        let mut kguard = ClientGuard::new_with_owner(r.clone(), "run-kick".into(), kicked.clone());
        kguard.set_subject_generation(gen);
        r.remove("run-kick");
        drop(kguard);
        assert_eq!(
            verifier.subject_for("run-kick"),
            None,
            "被踢会话的绑定必须清掉"
        );
    }

    /// Round 6：全新登录只回收「同 user 且（同 client_id 或同 run_id）」的
    /// 暂停会话；其他用户 / 其他客户端 / 仍在等待合法续传的会话不受影响。
    #[test]
    fn reclaim_suspended_for_login_matches_identity_only() {
        let r = Registry::unlimited();

        let a = client_with_identity("alice", "cid-shared", "run-a");
        insert_client(&r, &a);
        let slot = a.reserve_proxy().expect("代理名额");
        a.add_proxy("a.p".into(), Some(39301), slot);
        assert_eq!(
            r.reserve_port(PortProtocol::Tcp, 39301, "", "", "a.p", a.clone())
                .unwrap(),
            PortClaim::Fresh
        );
        r.metrics().proxies_active.inc();
        suspend_now(&r, a.clone());

        let b = client_with_identity("alice", "cid-other", "run-b");
        insert_client(&r, &b);
        let slot = b.reserve_proxy().expect("代理名额");
        b.add_proxy("b.p".into(), Some(39302), slot);
        assert_eq!(
            r.reserve_port(PortProtocol::Tcp, 39302, "", "", "b.p", b.clone())
                .unwrap(),
            PortClaim::Fresh
        );
        r.metrics().proxies_active.inc();
        suspend_now(&r, b.clone());

        let c = client_with_identity("bob", "cid-shared", "run-c");
        insert_client(&r, &c);
        let slot = c.reserve_proxy().expect("代理名额");
        c.add_proxy("c.p".into(), Some(39303), slot);
        assert_eq!(
            r.reserve_port(PortProtocol::Tcp, 39303, "", "", "c.p", c.clone())
                .unwrap(),
            PortClaim::Fresh
        );
        r.metrics().proxies_active.inc();
        suspend_now(&r, c.clone());

        assert_eq!(r.suspended_count(), 3);

        // 同 user + 同 client_id（固定 clientId 的重启 / 续传失败）：只回收 a。
        assert_eq!(
            r.reclaim_suspended_for_login("alice", "cid-shared", "run-new"),
            1
        );
        assert_eq!(r.suspended_count(), 2);
        assert!(a.is_stopped());
        assert!(!b.is_stopped() && b.is_suspended());
        assert!(!c.is_stopped() && c.is_suspended());
        assert!(!r.reserved_ports().contains(&39301), "a 的端口应随会话回收");
        assert!(r.reserved_ports().contains(&39302));
        assert!(r.reserved_ports().contains(&39303));

        // 同 user + 同 run_id（failed resume）：回收 b；bob 的同 client_id 不受影响。
        assert_eq!(
            r.reclaim_suspended_for_login("alice", "different-cid", "run-b"),
            1
        );
        assert!(b.is_stopped());
        assert!(!c.is_stopped());
        assert_eq!(r.suspended_count(), 1);
        assert!(r.reserved_ports().contains(&39303));

        // 不同 user 即使 client_id 相同也不能回收。
        assert_eq!(
            r.reclaim_suspended_for_login("alice", "cid-shared", "run-z"),
            0
        );
        assert_eq!(r.suspended_count(), 1);
    }

    /// Round 6：冲突回收只碰「真正占着本次 NewProxy 冲突资源」的暂停会话
    /// （端口 / vhost 域名 / visitor 名），不影响资源不冲突的其他暂停会话。
    #[test]
    fn reclaim_suspended_conflicts_only_reclaims_the_conflicting_owner() {
        use crate::visitor::VisitorEntry;

        let r = Registry::unlimited();
        let table = Arc::new(VhostTable::default());
        r.attach_vhosts(table.clone());
        let cfg = nfrp_common::config::ServerConfig::default();

        // a：占着本次要重新注册的 tcp 端口。
        let a = client_with_identity("alice", "cid-a", "run-a");
        insert_client(&r, &a);
        let slot = a.reserve_proxy().expect("代理名额");
        a.add_proxy("alice.pa".into(), Some(39401), slot);
        assert_eq!(
            r.reserve_port(PortProtocol::Tcp, 39401, "", "", "alice.pa", a.clone())
                .unwrap(),
            PortClaim::Fresh
        );
        r.metrics().proxies_active.inc();
        suspend_now(&r, a.clone());

        // b：另一个端口，与本次 NewProxy 无关。
        let b = client_with_identity("alice", "cid-b", "run-b");
        insert_client(&r, &b);
        let slot = b.reserve_proxy().expect("代理名额");
        b.add_proxy("alice.pb".into(), Some(39402), slot);
        assert_eq!(
            r.reserve_port(PortProtocol::Tcp, 39402, "", "", "alice.pb", b.clone())
                .unwrap(),
            PortClaim::Fresh
        );
        r.metrics().proxies_active.inc();
        suspend_now(&r, b.clone());

        let port_conflict = nfrp_common::frp::msg::NewProxy {
            proxy_name: "alice.pa".into(),
            proxy_type: "tcp".into(),
            remote_port: 39401,
            ..Default::default()
        };
        assert_eq!(
            r.reclaim_suspended_conflicts(&cfg, "alice", None, &port_conflict),
            1
        );
        assert!(a.is_stopped());
        assert!(!b.is_stopped(), "只应回收占着冲突端口的 a");
        assert_eq!(r.suspended_count(), 1);
        assert!(!r.reserved_ports().contains(&39401));
        assert!(r.reserved_ports().contains(&39402));

        // 不冲突的 NewProxy 不应回收 b。
        let unrelated = nfrp_common::frp::msg::NewProxy {
            proxy_name: "alice.new".into(),
            proxy_type: "tcp".into(),
            remote_port: 39403,
            ..Default::default()
        };
        assert_eq!(
            r.reclaim_suspended_conflicts(&cfg, "alice", None, &unrelated),
            0
        );
        assert!(!b.is_stopped());
        assert_eq!(r.suspended_count(), 1);

        // vhost：暂停会话仍占着域名，只有同域名 + 同 kind + 同路径的新路由
        // 才会触发回收。
        let v = client_with_identity("alice", "cid-v", "run-v");
        insert_client(&r, &v);
        let slot = v.reserve_proxy().expect("代理名额");
        v.add_proxy("alice.site".into(), None, slot);
        table
            .register(Arc::new(crate::vhost::VhostRoute {
                proxy_name: "alice.site".into(),
                client: v.clone(),
                domain: "restart.example".into(),
                locations: vec!["/".into()],
                http_user: String::new(),
                http_pwd: String::new(),
                route_by_http_user: String::new(),
                rewrite_host: String::new(),
                req_headers: Default::default(),
                resp_headers: Default::default(),
                kind: VhostKind::Http,
                group: String::new(),
                group_key: String::new(),
                pool_epoch: std::sync::atomic::AtomicU64::new(0),
            }))
            .expect("注册旧 vhost 路由");
        r.metrics().proxies_active.inc();
        suspend_now(&r, v.clone());

        let http_other_domain = nfrp_common::frp::msg::NewProxy {
            proxy_name: "alice.site2".into(),
            proxy_type: "http".into(),
            custom_domains: vec!["other.example".into()],
            ..Default::default()
        };
        assert_eq!(
            r.reclaim_suspended_conflicts(&cfg, "alice", None, &http_other_domain),
            0
        );
        assert!(!v.is_stopped(), "不同域名不应回收暂停会话");

        let http_conflict = nfrp_common::frp::msg::NewProxy {
            proxy_name: "alice.site2".into(),
            proxy_type: "http".into(),
            custom_domains: vec!["restart.example".into()],
            ..Default::default()
        };
        assert_eq!(
            r.reclaim_suspended_conflicts(&cfg, "alice", None, &http_conflict),
            1
        );
        assert!(v.is_stopped());
        assert!(table
            .lookup("restart.example", "/", None, VhostKind::Http)
            .is_none());

        // visitor：同名 stcp 记录冲突时回收旧会话。
        let s = client_with_identity("alice", "cid-s", "run-s");
        insert_client(&r, &s);
        let slot = s.reserve_proxy().expect("代理名额");
        s.add_proxy("alice.sec".into(), None, slot);
        r.visitors
            .register(VisitorEntry {
                proxy_name: "alice.sec".into(),
                secret_key: "sk".into(),
                allow_users: vec![],
                provider_user: "alice".into(),
                client: s.clone(),
                proxy_type: "stcp".into(),
            })
            .expect("注册旧 visitor 记录");
        r.metrics().proxies_active.inc();
        suspend_now(&r, s.clone());

        let stcp_conflict = nfrp_common::frp::msg::NewProxy {
            proxy_name: "alice.sec".into(),
            proxy_type: "stcp".into(),
            ..Default::default()
        };
        assert_eq!(
            r.reclaim_suspended_conflicts(&cfg, "alice", None, &stcp_conflict),
            1
        );
        assert!(s.is_stopped());
        assert!(r.visitors.get("alice.sec").is_none());
    }

    /// Round 8：续传冲突回收也必须按 `(protocol, port)` 判定。暂停的 TCP
    /// 会话占着 7000 时，新 UDP 代理申请 7000（或 UDP 自动端口落在 7000）
    /// 不是冲突，不能把还等着续传的 TCP 会话拆掉；反过来也一样。
    #[test]
    fn reclaim_suspended_conflicts_matches_port_protocol() {
        use nfrp_common::config::ServerConfig;

        let r = Registry::unlimited();
        let cfg = ServerConfig::default();
        let tcp = client_with_identity("alice", "cid-tcp", "run-tcp");
        insert_client(&r, &tcp);
        let slot = tcp.reserve_proxy().expect("代理名额");
        tcp.add_proxy("alice.tcp".into(), Some(40531), slot);
        assert_eq!(
            r.reserve_port(PortProtocol::Tcp, 40531, "", "", "alice.tcp", tcp.clone())
                .unwrap(),
            PortClaim::Fresh
        );
        r.metrics().proxies_active.inc();
        suspend_now(&r, tcp.clone());

        let udp_same_port = nfrp_common::frp::msg::NewProxy {
            proxy_name: "alice.udp".into(),
            proxy_type: "udp".into(),
            remote_port: 40531,
            ..Default::default()
        };
        assert_eq!(
            r.reclaim_suspended_conflicts(&cfg, "alice", None, &udp_same_port),
            0,
            "UDP 同号端口不应回收暂停中的 TCP 会话"
        );
        assert!(!tcp.is_stopped());
        assert_eq!(r.suspended_count(), 1);

        let ranges = vec![nfrp_common::config::PortRange {
            start: 40531,
            end: 40531,
        }];
        let auto_udp = nfrp_common::frp::msg::NewProxy {
            proxy_name: "alice.udp-auto".into(),
            proxy_type: "udp".into(),
            remote_port: 0,
            ..Default::default()
        };
        assert_eq!(
            r.reclaim_suspended_conflicts(&cfg, "alice", Some(&ranges), &auto_udp),
            0,
            "UDP 自动端口可看到被 TCP 占用的同号端口是空闲的"
        );
        assert!(!tcp.is_stopped());

        let tcp_same_port = nfrp_common::frp::msg::NewProxy {
            proxy_name: "alice.tcp2".into(),
            proxy_type: "tcp".into(),
            remote_port: 40531,
            ..Default::default()
        };
        assert_eq!(
            r.reclaim_suspended_conflicts(&cfg, "alice", None, &tcp_same_port),
            1,
            "TCP 同号端口才与暂停会话冲突，应收敛旧会话"
        );
        assert!(tcp.is_stopped());
        assert!(r.pick(PortProtocol::Tcp, 40531).is_none());

        // 反向：暂停的 UDP 会话也不应被同号 TCP 申请回收。
        let udp = client_with_identity("alice", "cid-udp", "run-udp");
        insert_client(&r, &udp);
        let slot = udp.reserve_proxy().expect("代理名额");
        udp.add_proxy("alice.udp2".into(), Some(40532), slot);
        assert_eq!(
            r.reserve_port(PortProtocol::Udp, 40532, "", "", "alice.udp2", udp.clone())
                .unwrap(),
            PortClaim::Fresh
        );
        r.metrics().proxies_active.inc();
        suspend_now(&r, udp.clone());

        let tcp_other = nfrp_common::frp::msg::NewProxy {
            proxy_name: "alice.tcp3".into(),
            proxy_type: "tcp".into(),
            remote_port: 40532,
            ..Default::default()
        };
        assert_eq!(
            r.reclaim_suspended_conflicts(&cfg, "alice", None, &tcp_other),
            0,
            "TCP 同号端口不应回收暂停中的 UDP 会话"
        );
        assert!(!udp.is_stopped());
        let udp_conflict = nfrp_common::frp::msg::NewProxy {
            proxy_name: "alice.udp3".into(),
            proxy_type: "udp".into(),
            remote_port: 40532,
            ..Default::default()
        };
        assert_eq!(
            r.reclaim_suspended_conflicts(&cfg, "alice", None, &udp_conflict),
            1
        );
        assert!(udp.is_stopped());
    }

    /// Round 7：显式端口的冲突回收只认**同一 user** 的暂停会话。
    ///
    /// 跨租户的 `NewProxy` 撞上别人暂停会话的端口时，不能把对方还等着续传的
    /// 会话直接拆掉 —— 否则任何新用户都能靠"请求这个端口"顶掉别人的会话。
    #[test]
    fn reclaim_suspended_conflicts_is_same_user_only() {
        let r = Registry::unlimited();
        let cfg = nfrp_common::config::ServerConfig::default();

        let victim = client_with_identity("bob", "cid-victim", "run-victim");
        insert_client(&r, &victim);
        let slot = victim.reserve_proxy().expect("代理名额");
        victim.add_proxy("bob.web".into(), Some(39701), slot);
        assert_eq!(
            r.reserve_port(PortProtocol::Tcp, 39701, "", "", "bob.web", victim.clone())
                .unwrap(),
            PortClaim::Fresh
        );
        r.metrics().proxies_active.inc();
        suspend_now(&r, victim.clone());

        let conflict = nfrp_common::frp::msg::NewProxy {
            proxy_name: "alice.web".into(),
            proxy_type: "tcp".into(),
            remote_port: 39701,
            ..Default::default()
        };
        // alice 请求 bob 的端口：不是同一 user ⇒ 不能回收 bob。
        assert_eq!(
            r.reclaim_suspended_conflicts(&cfg, "alice", None, &conflict),
            0
        );
        assert_eq!(r.suspended_count(), 1);
        assert!(!victim.is_stopped(), "跨 user 的暂停会话不应被回收");
        assert!(r.reserved_ports().contains(&39701));

        // bob 自己请求同一端口时才回收。
        assert_eq!(
            r.reclaim_suspended_conflicts(&cfg, "bob", None, &conflict),
            1
        );
        assert!(victim.is_stopped());
        assert!(!r.reserved_ports().contains(&39701));
    }

    /// Round 21 extra：暂停中的 vhost 分组路由不能被错误 groupKey / 认证配置
    /// 的候选路由借 `reclaim_suspended_conflicts` 回收。
    ///
    /// 旧 `conflicting_owners` 只看 domain + kind + locations，同 user、不同
    /// `client_id` 的新会话即使 `groupKey` 错误（甚至换组名 / 不带组）也能让
    /// 回收返回 1：整条暂停会话被拆掉，重试时新路由成了空域名桶里的第一条，
    /// 错误 key 再也不会被比较。这里同时钉住正确 key 的「直接加入」路径：
    /// 不能误回收，`lookup` 也应跳过暂停中的旧成员。
    #[test]
    fn reclaim_suspended_conflicts_respects_vhost_group_key_and_auth_scope() {
        use crate::vhost::{VhostKind, VhostRoute};
        use nfrp_common::frp::msg::NewProxy;

        const DOMAIN: &str = "x17-group.test";

        let grouped_http_route = |client: &Arc<ClientState>,
                                  name: &str,
                                  group: &str,
                                  group_key: &str,
                                  http_user: &str,
                                  http_pwd: &str,
                                  route_by_http_user: &str|
         -> Arc<VhostRoute> {
            Arc::new(VhostRoute {
                proxy_name: name.into(),
                client: client.clone(),
                domain: DOMAIN.into(),
                locations: vec!["/".into()],
                http_user: http_user.into(),
                http_pwd: http_pwd.into(),
                route_by_http_user: route_by_http_user.into(),
                rewrite_host: String::new(),
                req_headers: Default::default(),
                resp_headers: Default::default(),
                kind: VhostKind::Http,
                group: group.into(),
                group_key: group_key.into(),
                pool_epoch: std::sync::atomic::AtomicU64::new(0),
            })
        };

        // 同 user、不同 client_id 的新会话候选；组身份 / 认证 / scope 可任意换。
        let candidate = |group: &str,
                         group_key: &str,
                         http_user: &str,
                         http_pwd: &str,
                         route_by_http_user: &str|
         -> NewProxy {
            NewProxy {
                proxy_name: "alice.attacker-web".into(),
                proxy_type: "http".into(),
                custom_domains: vec![DOMAIN.into()],
                group: group.into(),
                group_key: group_key.into(),
                http_user: http_user.into(),
                http_pwd: http_pwd.into(),
                route_by_http_user: route_by_http_user.into(),
                ..Default::default()
            }
        };

        let r = Registry::unlimited();
        let cfg = nfrp_common::config::ServerConfig::default();
        let table = Arc::new(VhostTable::default());
        r.attach_vhosts(table.clone());

        let victim = client_with_identity("alice", "cid-x17-victim", "run-x17-victim");
        insert_client(&r, &victim);
        let slot = victim.reserve_proxy().expect("代理名额");
        victim.add_proxy("alice.victim-web".into(), None, slot);
        table
            .register(grouped_http_route(
                &victim,
                "alice.victim-web",
                "x17grp",
                "secret-key",
                "alice",
                "s3cret",
                "",
            ))
            .expect("注册暂停会话的分组路由");
        r.metrics().proxies_active.inc();
        suspend_now(&r, victim.clone());

        let route_owner = || -> Arc<ClientState> {
            table
                .lookup(DOMAIN, "/", None, VhostKind::Http)
                .expect("暂停会话的组路由仍在路由表中")
                .0
                .client
                .clone()
        };
        assert!(Arc::ptr_eq(&route_owner(), &victim));
        assert_eq!(r.suspended_count(), 1);

        // ① 同组 + 错误 groupKey：同 user 的新会话不能回收，否则密钥检查被绕过。
        let wrong_key = candidate("x17grp", "wrong-key", "alice", "s3cret", "");
        assert_eq!(
            r.reclaim_suspended_conflicts(&cfg, "alice", None, &wrong_key),
            0,
            "错误 groupKey 不能回收仍可续传的组会话"
        );
        assert!(!victim.is_stopped());
        assert_eq!(r.suspended_count(), 1, "暂停会话必须仍在续传窗口");
        assert!(Arc::ptr_eq(&route_owner(), &victim));

        // ② 换组名 / 不带组：同样不能绕过组身份；`register` 会报冲突，但这不是
        // 可回收的冲突（否则只要换个组名就又能顶掉暂停会话）。
        for (group, key) in [
            ("other-grp", "secret-key"),
            ("other-grp", "wrong-key"),
            ("", ""),
        ] {
            let m = candidate(group, key, "alice", "s3cret", "");
            assert_eq!(
                r.reclaim_suspended_conflicts(&cfg, "alice", None, &m),
                0,
                "组名 {group:?} 的候选不能借回收顶掉暂停中的组路由"
            );
            assert!(!victim.is_stopped());
            assert_eq!(r.suspended_count(), 1);
        }

        // ③ `routeByHTTPUser` 与 group / groupKey 一起构成认证 scope：换掉
        // `routeByHTTPUser` 后 `register` 不会进入组密钥比较，若回收谓词只看
        // scope 是否相等，错误 groupKey 就能绕过检查。
        let spoof_scope = candidate("x17grp", "wrong-key", "alice", "s3cret", "visitor");
        assert_eq!(
            r.reclaim_suspended_conflicts(&cfg, "alice", None, &spoof_scope),
            0
        );
        assert!(!victim.is_stopped());

        // ④ HTTP 组不比较 `httpUser` / `httpPassword`：同组同 groupKey 但凭据
        // 不同仍是合法加入（register 会把首成员凭据同步给新成员），不能回收。
        // tcpmux 组的凭据不一致见 router.rs 的
        // `reclaimable_conflict_owners_respects_group_key_and_auth_scope`。
        for (http_user, http_pwd) in [("alice", "wrong"), ("", "")] {
            let m = candidate("x17grp", "secret-key", http_user, http_pwd, "");
            assert_eq!(
                r.reclaim_suspended_conflicts(&cfg, "alice", None, &m),
                0,
                "HTTP 组不同凭据仍可加入，不能回收暂停中的组会话"
            );
            assert!(!victim.is_stopped());
        }

        // ⑤ 正确 groupKey + 相同组参数：`register` 直接作为新成员加入，不回收；
        // `lookup` 应跳过暂停中的旧成员，把请求交给新会话。
        let right = candidate("x17grp", "secret-key", "alice", "s3cret", "");
        assert_eq!(
            r.reclaim_suspended_conflicts(&cfg, "alice", None, &right),
            0,
            "正确 key 应直接加入同组，而不是回收旧成员"
        );
        assert!(!victim.is_stopped());
        assert_eq!(r.suspended_count(), 1);
        let newcomer = client_with_identity("alice", "cid-x17-new", "run-x17-new");
        table
            .register(grouped_http_route(
                &newcomer,
                "alice.new-web",
                "x17grp",
                "secret-key",
                "alice",
                "s3cret",
                "",
            ))
            .expect("正确组身份的新成员应能直接加入");
        let (picked, _) = table
            .lookup(DOMAIN, "/", None, VhostKind::Http)
            .expect("组内应命中");
        assert!(
            Arc::ptr_eq(&picked.client, &newcomer),
            "lookup 必须跳过暂停中的旧成员，不能继续把流量分给旧对象"
        );
        assert_eq!(r.suspended_count(), 1);
        assert!(!victim.is_stopped());

        // ⑥ 同组 + 正确 groupKey，但组参数（`routeByHTTPUser`）不同：`register`
        // 会按真实冲突处理；候选已通过组认证，仍可回收后重试。
        let different_scope = candidate("x17grp", "secret-key", "alice", "s3cret", "visitor");
        assert_eq!(
            r.reclaim_suspended_conflicts(&cfg, "alice", None, &different_scope),
            1,
            "同组认证通过但组 scope 不同的真实冲突仍应回收"
        );
        assert!(victim.is_stopped());
        assert_eq!(r.suspended_count(), 0);
    }

    /// Round 21 sibling follow-up：暂停会话同时有普通路由和受保护分组路由时，
    /// 普通兄弟候选只能触发**路由级**回收，不能整会话清理；受保护的分组
    /// 路由必须原样保留，错误 group_key 的候选无法借兄弟路由抢注，正确 key
    /// 的候选仍按组身份直接加入。
    #[test]
    fn reclaim_suspended_conflicts_route_scopes_plain_sibling_and_preserves_group_key() {
        use crate::vhost::{VhostKind, VhostRoute};
        use nfrp_common::frp::msg::NewProxy;

        const PLAIN_DOMAIN: &str = "x21-sibling-plain.test";
        const PLAIN2_DOMAIN: &str = "x21-sibling-plain2.test";
        const GROUP_DOMAIN: &str = "x21-sibling-group.test";
        const GROUP: &str = "siblinggrp";
        const KEY: &str = "secret-key";

        let route = |client: &Arc<ClientState>,
                     name: &str,
                     domain: &str,
                     group: &str,
                     group_key: &str|
         -> Arc<VhostRoute> {
            Arc::new(VhostRoute {
                proxy_name: name.into(),
                client: client.clone(),
                domain: domain.into(),
                locations: vec!["/".into()],
                http_user: "alice".into(),
                http_pwd: "s3cret".into(),
                route_by_http_user: String::new(),
                rewrite_host: String::new(),
                req_headers: Default::default(),
                resp_headers: Default::default(),
                kind: VhostKind::Http,
                group: group.into(),
                group_key: group_key.into(),
                pool_epoch: std::sync::atomic::AtomicU64::new(0),
            })
        };

        let r = Registry::unlimited();
        let cfg = nfrp_common::config::ServerConfig::default();
        let table = Arc::new(VhostTable::default());
        r.attach_vhosts(table.clone());

        let victim = client_with_identity("alice", "cid-sibling-victim", "run-sibling-victim");
        insert_client(&r, &victim);
        for (name, domain, group, key) in [
            ("alice.sibling-plain", PLAIN_DOMAIN, "", ""),
            ("alice.sibling-plain2", PLAIN2_DOMAIN, "", ""),
            ("alice.sibling-group", GROUP_DOMAIN, GROUP, KEY),
        ] {
            let slot = victim.reserve_proxy().expect("代理名额");
            victim.add_proxy(name.into(), None, slot);
            table
                .register(route(&victim, name, domain, group, key))
                .expect("注册暂停会话的路由");
            r.metrics().proxies_active.inc();
        }
        suspend_now(&r, victim.clone());

        let plain_owner = || -> Arc<ClientState> {
            table
                .lookup(PLAIN_DOMAIN, "/", None, VhostKind::Http)
                .expect("普通兄弟路由仍在路由表中")
                .0
                .client
                .clone()
        };
        let plain2_owner = || -> Arc<ClientState> {
            table
                .lookup(PLAIN2_DOMAIN, "/", None, VhostKind::Http)
                .expect("另一条普通路由仍在路由表中")
                .0
                .client
                .clone()
        };
        let group_owner = || -> Arc<ClientState> {
            table
                .lookup(GROUP_DOMAIN, "/", None, VhostKind::Http)
                .expect("受保护分组路由仍在路由表中")
                .0
                .client
                .clone()
        };
        assert!(Arc::ptr_eq(&plain_owner(), &victim));
        assert!(Arc::ptr_eq(&group_owner(), &victim));
        assert_eq!(r.suspended_count(), 1);

        let group_candidate = |name: &str, key: &str, http_user: &str, http_pwd: &str| NewProxy {
            proxy_name: name.into(),
            proxy_type: "http".into(),
            custom_domains: vec![GROUP_DOMAIN.into()],
            group: GROUP.into(),
            group_key: key.into(),
            http_user: http_user.into(),
            http_pwd: http_pwd.into(),
            ..Default::default()
        };
        let plain_sibling = NewProxy {
            proxy_name: "alice.attacker-plain".into(),
            proxy_type: "http".into(),
            custom_domains: vec![PLAIN_DOMAIN.into()],
            ..Default::default()
        };

        // ① 直接错误 key：仍不能回收，暂停会话原样保留。
        let wrong_key = group_candidate(
            "alice.attacker-group-wrong",
            "wrong-key",
            "mallory",
            "wrong",
        );
        assert_eq!(
            r.reclaim_suspended_conflicts(&cfg, "alice", None, &wrong_key),
            0
        );
        assert!(!victim.is_stopped());
        assert_eq!(r.suspended_count(), 1);
        assert!(Arc::ptr_eq(&group_owner(), &victim));

        // ② 普通兄弟路由冲突：只做路由级回收。PLAIN 被摘掉，PLAIN2 与受保护
        // 分组路由都保留，暂停会话不停止（仍可续传）。
        assert_eq!(
            r.reclaim_suspended_conflicts(&cfg, "alice", None, &plain_sibling),
            1,
            "普通兄弟路由冲突应只做路由级回收并返回待重试"
        );
        assert!(!victim.is_stopped(), "路由级回收不能停止暂停会话");
        assert_eq!(r.suspended_count(), 1, "暂停会话必须仍在续传窗口");
        assert!(table
            .lookup(PLAIN_DOMAIN, "/", None, VhostKind::Http)
            .is_none());
        assert!(Arc::ptr_eq(&plain2_owner(), &victim));
        assert!(
            Arc::ptr_eq(&group_owner(), &victim),
            "普通兄弟冲突不得连带删掉受保护分组路由"
        );

        // ③ 分组路由仍在：错误 key 候选不能注册成功，只能作为真实冲突失败；
        // 分组路由继续归暂停会话所有。
        let wrong_newcomer =
            client_with_identity("alice", "cid-sibling-wrong", "run-sibling-wrong");
        let err = table
            .register(route(
                &wrong_newcomer,
                "alice.attacker-group-wrong",
                GROUP_DOMAIN,
                GROUP,
                "wrong-key",
            ))
            .expect_err("错误 groupKey 必须被已有分组路由拒绝");
        assert!(
            err.to_string().contains("已被占用"),
            "错误应为组身份冲突文案：{err}"
        );
        assert!(Arc::ptr_eq(&group_owner(), &victim));
        assert_eq!(
            r.reclaim_suspended_conflicts(&cfg, "alice", None, &wrong_key),
            0
        );
        assert!(!victim.is_stopped());

        // ④ 正确 key + 相同组参数：直接作为新成员加入，不回收暂停成员；
        // lookup 跳过暂停中的旧成员。普通兄弟候选此时已被摘掉，不再冲突。
        let right = group_candidate("alice.good-group", KEY, "alice", "s3cret");
        assert_eq!(
            r.reclaim_suspended_conflicts(&cfg, "alice", None, &right),
            0,
            "正确 key 应直接加入同组，而不是回收旧成员"
        );
        let newcomer = client_with_identity("alice", "cid-sibling-good", "run-sibling-good");
        table
            .register(route(
                &newcomer,
                "alice.good-group",
                GROUP_DOMAIN,
                GROUP,
                KEY,
            ))
            .expect("正确 groupKey 的成员应能直接加入");
        let (picked, _) = table
            .lookup(GROUP_DOMAIN, "/", None, VhostKind::Http)
            .expect("组内应命中");
        assert!(
            Arc::ptr_eq(&picked.client, &newcomer),
            "lookup 必须跳过暂停中的旧成员"
        );
        assert_eq!(r.suspended_count(), 1);
        assert!(!victim.is_stopped());
        assert!(Arc::ptr_eq(&plain2_owner(), &victim));
    }

    /// Round 21 sibling follow-up：非 vhost（TCP 端口）兄弟冲突无法做路由级
    /// 回收，因此在候选未通过暂停会话全部分组路由的组认证时必须保留整个
    /// 暂停会话（分组路由不能被整会话清理删掉）；候选通过组认证后才走原有
    /// 整会话回收。
    #[test]
    fn reclaim_suspended_conflicts_requires_group_auth_for_port_sibling() {
        use crate::vhost::{VhostKind, VhostRoute};
        use nfrp_common::frp::msg::NewProxy;

        const DOMAIN: &str = "x21-port-sibling-group.test";
        const PORT: u16 = 39551;

        let r = Registry::unlimited();
        let cfg = nfrp_common::config::ServerConfig::default();
        let table = Arc::new(VhostTable::default());
        r.attach_vhosts(table.clone());

        let victim = client_with_identity(
            "alice",
            "cid-port-sibling-victim",
            "run-port-sibling-victim",
        );
        insert_client(&r, &victim);
        let slot = victim.reserve_proxy().expect("代理名额");
        victim.add_proxy("alice.port-sibling".into(), Some(PORT), slot);
        assert_eq!(
            r.reserve_port(
                PortProtocol::Tcp,
                PORT,
                "",
                "",
                "alice.port-sibling",
                victim.clone()
            )
            .unwrap(),
            PortClaim::Fresh
        );
        let slot = victim.reserve_proxy().expect("代理名额");
        victim.add_proxy("alice.port-sibling-group".into(), None, slot);
        table
            .register(Arc::new(VhostRoute {
                proxy_name: "alice.port-sibling-group".into(),
                client: victim.clone(),
                domain: DOMAIN.into(),
                locations: vec!["/".into()],
                http_user: String::new(),
                http_pwd: String::new(),
                route_by_http_user: String::new(),
                rewrite_host: String::new(),
                req_headers: Default::default(),
                resp_headers: Default::default(),
                kind: VhostKind::Http,
                group: "portgrp".into(),
                group_key: "secret-key".into(),
                pool_epoch: std::sync::atomic::AtomicU64::new(0),
            }))
            .expect("注册暂停会话的受保护分组路由");
        r.metrics().proxies_active.add(2);
        suspend_now(&r, victim.clone());

        let group_owner = || -> Arc<ClientState> {
            table
                .lookup(DOMAIN, "/", None, VhostKind::Http)
                .expect("分组路由仍在路由表中")
                .0
                .client
                .clone()
        };
        let port_sibling = NewProxy {
            proxy_name: "alice.port-sibling-new".into(),
            proxy_type: "tcp".into(),
            remote_port: PORT,
            ..Default::default()
        };
        assert_eq!(
            r.reclaim_suspended_conflicts(&cfg, "alice", None, &port_sibling),
            0,
            "普通 TCP 兄弟冲突不能让未认证候选整会话回收"
        );
        assert!(!victim.is_stopped());
        assert_eq!(r.suspended_count(), 1);
        assert!(r.reserved_ports().contains(&PORT));
        assert!(Arc::ptr_eq(&group_owner(), &victim));

        // 候选携带该分组路由的正确 key：已通过全部分组路由认证，允许原有
        // 整会话回收（端口释放、分组路由清掉、会话停止）。
        let authorized_port_sibling = NewProxy {
            proxy_name: "alice.port-sibling-new".into(),
            proxy_type: "tcp".into(),
            remote_port: PORT,
            group: "portgrp".into(),
            group_key: "secret-key".into(),
            ..Default::default()
        };
        assert_eq!(
            r.reclaim_suspended_conflicts(&cfg, "alice", None, &authorized_port_sibling),
            1
        );
        assert!(victim.is_stopped());
        assert_eq!(r.suspended_count(), 0);
        assert!(!r.reserved_ports().contains(&PORT));
        assert!(table.lookup(DOMAIN, "/", None, VhostKind::Http).is_none());
    }

    /// Round 7：`remote_port == 0` 的自动端口回收必须按候选范围识别占着候选
    /// 端口的**同一 user** 暂停会话；范围外与跨 user 的都不能误回收。
    #[test]
    fn reclaim_suspended_conflicts_handles_auto_port_candidates() {
        use nfrp_common::config::parse_port_ranges;

        let r = Registry::unlimited();
        let cfg = nfrp_common::config::ServerConfig::default();

        // a: 同 user 暂停会话，占着候选范围内 39501。
        let a = client_with_identity("alice", "cid-a-auto", "run-a-auto");
        insert_client(&r, &a);
        let slot = a.reserve_proxy().expect("代理名额");
        a.add_proxy("alice.pa".into(), Some(39501), slot);
        assert_eq!(
            r.reserve_port(PortProtocol::Tcp, 39501, "", "", "alice.pa", a.clone())
                .unwrap(),
            PortClaim::Fresh
        );
        r.metrics().proxies_active.inc();
        suspend_now(&r, a.clone());

        // b: 同 user 暂停会话，但端口在候选范围外。
        let b = client_with_identity("alice", "cid-b-auto", "run-b-auto");
        insert_client(&r, &b);
        let slot = b.reserve_proxy().expect("代理名额");
        b.add_proxy("alice.pb".into(), Some(39601), slot);
        assert_eq!(
            r.reserve_port(PortProtocol::Tcp, 39601, "", "", "alice.pb", b.clone())
                .unwrap(),
            PortClaim::Fresh
        );
        r.metrics().proxies_active.inc();
        suspend_now(&r, b.clone());

        // c: 跨 user 暂停会话，占着候选范围内 39502。
        let c = client_with_identity("bob", "cid-c-auto", "run-c-auto");
        insert_client(&r, &c);
        let slot = c.reserve_proxy().expect("代理名额");
        c.add_proxy("bob.pc".into(), Some(39502), slot);
        assert_eq!(
            r.reserve_port(PortProtocol::Tcp, 39502, "", "", "bob.pc", c.clone())
                .unwrap(),
            PortClaim::Fresh
        );
        r.metrics().proxies_active.inc();
        suspend_now(&r, c.clone());

        let m_auto = nfrp_common::frp::msg::NewProxy {
            proxy_name: "alice.auto-new".into(),
            proxy_type: "tcp".into(),
            remote_port: 0,
            ..Default::default()
        };

        // 候选范围不含任何暂停会话占用的端口 ⇒ 不回收。
        let other = parse_port_ranges("39510-39515").unwrap();
        assert_eq!(
            r.reclaim_suspended_conflicts(&cfg, "alice", Some(&other), &m_auto),
            0
        );
        assert_eq!(r.suspended_count(), 3);

        // 范围包含 a 的 39501：只回收同 user 的 a；b（范围外）与 c（跨 user）不动。
        let range = parse_port_ranges("39500-39505").unwrap();
        assert_eq!(
            r.reclaim_suspended_conflicts(&cfg, "alice", Some(&range), &m_auto),
            1
        );
        assert!(a.is_stopped());
        assert!(!b.is_stopped() && !c.is_stopped());
        assert_eq!(r.suspended_count(), 2);
        assert!(!r.reserved_ports().contains(&39501));
        assert!(r.reserved_ports().contains(&39502));
        assert!(r.reserved_ports().contains(&39601));

        // alice 再请求自动端口：只剩跨 user 的 c 占着 39502，不能回收它。
        assert_eq!(
            r.reclaim_suspended_conflicts(&cfg, "alice", Some(&range), &m_auto),
            0
        );
        assert!(!c.is_stopped());

        // bob 请求自动端口时才回收自己的 c；范围外的同 user 暂停会话仍不能动。
        assert_eq!(
            r.reclaim_suspended_conflicts(&cfg, "bob", Some(&range), &m_auto),
            1
        );
        assert!(c.is_stopped());
        assert!(!b.is_stopped());
        assert_eq!(r.suspended_count(), 1);
    }

    /// 造一个开了 NLink resume 能力的 Registry（续传令牌表可用）。
    fn resume_registry() -> (Registry, Arc<crate::nlink::NLinkRuntime>) {
        use nfrp_common::nlink::ServerNLinkConfig;
        let cfg = nfrp_common::config::ServerConfig {
            nlink: ServerNLinkConfig {
                enable: true,
                features: vec!["resume".into()],
                ..Default::default()
            },
            ..Default::default()
        };
        let r = Registry::unlimited();
        r.set_nlink(Arc::new(crate::nlink::NLinkRuntime::from_config(&cfg, "s")));
        let rt = r.nlink();
        assert!(rt.enabled(), "resume 能力应已开启");
        (r, rt)
    }

    /// 造一个开启了 NLink 限流、但桶表使用短空闲 TTL 的 Registry。
    fn nlink_rate_registry(
        idle_ttl: Duration,
        limits: Vec<nfrp_common::nlink::ratelimit::RateLimitRule>,
    ) -> (Registry, Arc<crate::nlink::NLinkRuntime>) {
        use nfrp_common::nlink::ratelimit::RateLimiter;
        use nfrp_common::nlink::ServerNLinkConfig;
        let cfg = nfrp_common::config::ServerConfig {
            nlink: ServerNLinkConfig {
                enable: true,
                features: vec!["rate-limit".into()],
                limits: limits.clone(),
                ..Default::default()
            },
            ..Default::default()
        };
        let r = Registry::unlimited();
        let mut rt = crate::nlink::NLinkRuntime::from_config(&cfg, "s");
        rt.limiter = RateLimiter::with_limits(limits, 64, 1024 * 1024, idle_ttl);
        r.set_nlink(Arc::new(rt));
        let rt = r.nlink();
        assert!(rt.rate_limit_enabled(), "rate-limit 能力应已开启");
        (r, rt)
    }

    fn rate_rule(
        user: &str,
        proxy: &str,
        rate: u64,
        burst: u64,
    ) -> nfrp_common::nlink::ratelimit::RateLimitRule {
        nfrp_common::nlink::ratelimit::RateLimitRule {
            user: user.into(),
            proxy: proxy.into(),
            rate,
            burst,
        }
    }

    fn nlink_state_for(session: ConnectionId) -> nfrp_common::frp::conn::NLinkState {
        use nfrp_common::nlink::{Caps, CAP_RESUME};
        nfrp_common::frp::conn::NLinkState::new(
            Caps(CAP_RESUME),
            session,
            nfrp_common::nlink::session::TraceId::random(),
        )
    }

    /// Round 10：会话**最终回收**（续传到期 / 被踢 / 被替换）时必须立刻忘掉
    /// 它那一代续传令牌；5s 清理器还要 sweep 过期令牌表。
    ///
    /// 旧实现里 `PendingTokens` 没有任何生产调用者：每个登录（churn 时
    /// 每次断线重连）都留一条 1h TTL 的条目，会话关掉后也不清；登录停止后
    /// 过期条目还会滞留到下一次令牌操作。
    #[test]
    fn final_reclaim_forgets_resume_token_and_sweep_expired_clears_churn() {
        let (r, rt) = resume_registry();

        for i in 0..8u32 {
            let sid = ConnectionId::random();
            let run_id = format!("churn-run-{i}");
            let client_id = format!("churn-cid-{i}");
            let c = client_with_identity("alice", &client_id, &run_id);
            c.set_nlink(nlink_state_for(sid));
            let (_tok, generation) = crate::nlink::issue_resume_token(
                &rt,
                sid,
                "alice",
                &client_id,
                rt.resume_token_ttl_secs(),
            )
            .expect("resume 能力开启时应签发续传令牌");
            c.set_resume_token_generation(generation);
            let slot = r.insert(c.clone()).expect("insert");
            c.set_limit_guard(Some(slot));
            assert!(Arc::ptr_eq(&r.detach(&run_id).unwrap(), &c));
            c.set_suspended(true);
            let entry = SuspendedSession {
                client: c.clone(),
                slot: c.take_limit_guard(),
                run_id,
                user: "alice".into(),
                client_id,
                expires_at: Instant::now() + Duration::from_millis(25),
            };
            assert!(r.suspend(sid, entry), "暂停会话应能登记");
        }
        assert_eq!(rt.resume_tokens.len(), 8, "8 次登录应各留 1 条待用令牌");
        assert_eq!(r.suspended_count(), 8);

        std::thread::sleep(Duration::from_millis(60));
        let (sessions, tokens, _) = r.sweep_expired();
        assert_eq!(sessions, 8, "过期暂停会话应被 5s 清理器回收");
        assert_eq!(r.suspended_count(), 0);
        assert_eq!(
            rt.resume_tokens.len(),
            0,
            "最终回收（cleanup_client → forget_generation）必须立即忘掉各自令牌"
        );
        assert_eq!(
            tokens, 0,
            "这些令牌应由 forget_generation 清掉，而不是留给 sweep 兜底"
        );

        // 没走到 cleanup 的过期令牌由 5s sweeper 的 sweep 兜底；未过期的保留。
        let orphan = ConnectionId::random();
        let orphan_tok = rt.resume_key.issue(
            orphan,
            "alice",
            "cid-orphan",
            Duration::from_secs(60),
            std::time::SystemTime::now(),
        );
        assert!(rt
            .resume_tokens
            .issue(orphan, orphan_tok, Duration::from_millis(20)));
        let live = ConnectionId::random();
        let live_tok = rt.resume_key.issue(
            live,
            "alice",
            "cid-live",
            Duration::from_secs(60),
            std::time::SystemTime::now(),
        );
        assert!(rt
            .resume_tokens
            .issue(live, live_tok, Duration::from_secs(3600)));
        std::thread::sleep(Duration::from_millis(40));
        let (sessions, tokens, _) = r.sweep_expired();
        assert_eq!(sessions, 0);
        assert_eq!(tokens, 1, "5s 清理器必须 sweep 过期令牌表");
        assert_eq!(rt.resume_tokens.len(), 1, "未过期令牌不能被误清");
    }

    /// Round 10：清理旧会话时只删**自己那一代**令牌。同一 `ConnectionId`
    /// 已重新签发新令牌时，旧会话的 cleanup 不能把新令牌一并删掉。
    #[test]
    fn cleanup_only_forgets_its_own_token_generation() {
        let (r, rt) = resume_registry();
        let sid = ConnectionId::random();
        let old = client_with_identity("alice", "cid-gen", "run-old-gen");
        old.set_nlink(nlink_state_for(sid));
        let (_t0, g0) = crate::nlink::issue_resume_token(
            &rt,
            sid,
            "alice",
            "cid-gen",
            rt.resume_token_ttl_secs(),
        )
        .expect("首次签发");
        old.set_resume_token_generation(g0);
        let slot = r.insert(old.clone()).expect("insert");
        old.set_limit_guard(Some(slot));

        // 同一 session 重新签发（新登录 / 滚动刷新）——当前条目是更新一代。
        let (t1, g1) = crate::nlink::issue_resume_token(
            &rt,
            sid,
            "alice",
            "cid-gen",
            rt.resume_token_ttl_secs(),
        )
        .expect("再次签发");
        assert!(g1 > g0, "代次必须递增");

        r.remove("run-old-gen");
        assert_eq!(
            rt.resume_tokens.len(),
            1,
            "旧会话 cleanup（按 g0 forget）不能删掉同 session 的新一代令牌"
        );
        rt.resume_tokens
            .consume(
                sid,
                &t1,
                "alice",
                "cid-gen",
                &rt.resume_key,
                std::time::SystemTime::now(),
            )
            .expect("新令牌必须仍然可用");
    }

    /// Round 21：构造「旧控制循环被替换后才迟到刷新令牌」的确定性状态：
    /// 旧会话先签 T0 并登记；新会话签发 T_F 并 `Registry::insert` 替换；
    /// 随后旧循环才再签发一代（代次 > g_F，把 T_F 挤到 previous）并把它
    /// 记到旧 `ClientState` 上。返回 `(registry, rt, sid, old, fresh, T_F, g_old)`。
    fn late_refresh_after_replacement(
        run_id: &str,
        client_id: &str,
    ) -> (
        Registry,
        Arc<crate::nlink::NLinkRuntime>,
        ConnectionId,
        Arc<ClientState>,
        Arc<ClientState>,
        String,
        u64,
    ) {
        let (r, rt) = resume_registry();
        let sid = ConnectionId::random();
        let old = client_with_identity("alice", client_id, run_id);
        old.set_nlink(nlink_state_for(sid));
        let (_t0, g0) = crate::nlink::issue_resume_token(
            &rt,
            sid,
            "alice",
            client_id,
            rt.resume_token_ttl_secs(),
        )
        .expect("旧会话首次签发");
        old.set_resume_token_generation(g0);
        insert_client(&r, &old);

        let fresh = client_with_identity("alice", client_id, run_id);
        fresh.set_nlink(nlink_state_for(sid));
        let (tf, gf) = crate::nlink::issue_resume_token(
            &rt,
            sid,
            "alice",
            client_id,
            rt.resume_token_ttl_secs(),
        )
        .expect("新会话签发");
        assert!(gf > g0, "新会话代次必须晚于旧会话");
        fresh.set_resume_token_generation(gf);
        insert_client(&r, &fresh);
        assert!(
            old.is_replaced(),
            "insert 必须把旧 ClientState 标记为已替换"
        );
        assert!(old.is_stopped(), "替换后的旧会话已被 cleanup stop");

        // 旧循环在替换前通过了 refresh 检查，替换后才迟到执行签发：
        // 这一代的 g_old 比新会话的 g_F 更新，把 T_F 降级到 previous。
        let (_t_old, g_old) = crate::nlink::issue_resume_token(
            &rt,
            sid,
            "alice",
            client_id,
            rt.resume_token_ttl_secs(),
        )
        .expect("旧循环迟到签发");
        assert!(g_old > gf, "迟到刷新的一代必须比新会话更晚");
        old.set_resume_token_generation(g_old);
        assert_eq!(rt.resume_tokens.generation(sid), Some(g_old));

        (r, rt, sid, old, fresh, tf, g_old)
    }

    /// Round 21：被同 run_id 新会话替换的旧控制循环若在替换后迟到刷新了
    /// 续传令牌（旧代次反而更新），随后旧 guard 回收时不能按旧代次把整条
    /// 删除 —— 新会话仍在线时，它的 T_F 在 previous 宽限位，必须仍可消费。
    #[test]
    fn replaced_loop_late_refresh_keeps_replacement_token_while_owner_online() {
        let (r, rt, sid, old, fresh, tf, _g_old) =
            late_refresh_after_replacement("run-race-online", "cid-race-online");

        // 旧 ClientGuard 退出：在线表里已是 fresh，remove_if_owner 返回 None，
        // 旧 owner 走 cleanup_client(old)。
        assert!(r.remove_if_owner("run-race-online", &old).is_none());
        r.cleanup_client(&old);

        assert!(
            Arc::ptr_eq(&r.get("run-race-online").expect("新会话仍在线"), &fresh),
            "旧会话回收不能把新会话从在线表摘掉"
        );
        assert_eq!(
            rt.resume_tokens.len(),
            1,
            "旧循环回收必须保留仍由新会话持有的令牌条目"
        );
        rt.resume_tokens
            .consume(
                sid,
                &tf,
                "alice",
                "cid-race-online",
                &rt.resume_key,
                std::time::SystemTime::now(),
            )
            .expect("新会话在线时，其令牌（previous 宽限位）必须仍可续传");
    }

    /// Round 21：同一迟到刷新竞争里，新会话若已经断线进入续传等待
    /// （在线表已摘除、令牌仍留在 `suspended`），旧循环回收也不能把它的
    /// 令牌删掉 —— 否则新会话下一次带令牌回来时 `consume` 失败。
    #[test]
    fn replaced_loop_late_refresh_keeps_replacement_token_while_owner_suspended() {
        let (r, rt, sid, old, fresh, tf, _g_old) =
            late_refresh_after_replacement("run-race-suspended", "cid-race-suspended");

        // 新会话断线进入续传等待（与 handle_control 的 suspend 分支一致）。
        let detached = r
            .detach("run-race-suspended")
            .expect("新会话应能从在线表摘除");
        assert!(Arc::ptr_eq(&detached, &fresh));
        fresh.set_suspended(true);
        let entry = SuspendedSession {
            client: fresh.clone(),
            slot: fresh.take_limit_guard(),
            run_id: "run-race-suspended".into(),
            user: "alice".into(),
            client_id: "cid-race-suspended".into(),
            expires_at: Instant::now() + Duration::from_secs(60),
        };
        assert!(r.suspend(sid, entry), "新会话应能进入暂停等待表");
        assert_eq!(r.suspended_count(), 1);

        // 旧 guard 退出：在线表已空，但 suspended 里仍有同一 session 的新会话。
        assert!(r.remove_if_owner("run-race-suspended", &old).is_none());
        r.cleanup_client(&old);

        assert_eq!(
            r.suspended_count(),
            1,
            "旧会话回收不能碰新会话的暂停等待条目"
        );
        rt.resume_tokens
            .consume(
                sid,
                &tf,
                "alice",
                "cid-race-suspended",
                &rt.resume_key,
                std::time::SystemTime::now(),
            )
            .expect("新会话暂停等待续传时，旧循环回收不得删掉它的令牌");
    }

    /// Round 21 后续：新登录在 `Registry::insert` 之前就已写入 NLink 状态、
    /// 登记令牌归属并签发 T_F；旧循环在预登记窗口迟到刷新出更晚一代 g_old
    /// 时，insert 的 cleanup 不能把 T_F 一起删掉（真实 handle_control 顺序）。
    #[test]
    fn preinsert_claimed_fresh_token_survives_old_late_refresh_at_insert() {
        let (r, rt) = resume_registry();
        let sid = ConnectionId::random();
        let run_id = "run-preinsert-real-online";
        let client_id = "cid-preinsert-real-online";

        let old = client_with_identity("alice", client_id, run_id);
        old.set_nlink(nlink_state_for(sid));
        let (_t0, g0) = crate::nlink::issue_resume_token(
            &rt,
            sid,
            "alice",
            client_id,
            rt.resume_token_ttl_secs(),
        )
        .expect("旧会话首次签发");
        old.set_resume_token_generation(g0);
        insert_client(&r, &old);

        // 新登录：写 nlink、claim 归属、签 T_F 都在 insert 之前。
        let fresh = client_with_identity("alice", client_id, run_id);
        fresh.set_nlink(nlink_state_for(sid));
        r.claim_resume_token_owner(sid, &fresh);
        let (tf, gf) = crate::nlink::issue_resume_token(
            &rt,
            sid,
            "alice",
            client_id,
            rt.resume_token_ttl_secs(),
        )
        .expect("新会话签发");
        fresh.set_resume_token_generation(gf);
        assert!(gf > g0, "新会话代次必须晚于旧会话");
        assert!(
            r.has_other_token_claim(&old, sid),
            "新登录 claim 后，旧循环应能看到同 session 的另一存活归属"
        );

        // 旧循环在 fresh 尚未 insert 时迟到刷新出 g_old > g_F，把 T_F 挤到 previous。
        let (_t_old, g_old) = crate::nlink::issue_resume_token(
            &rt,
            sid,
            "alice",
            client_id,
            rt.resume_token_ttl_secs(),
        )
        .expect("旧循环迟到签发");
        old.set_resume_token_generation(g_old);
        assert!(g_old > gf);

        insert_client(&r, &fresh);
        assert!(
            old.is_replaced() && old.is_stopped(),
            "insert 必须替换并停止旧会话"
        );
        assert!(r.remove_if_owner(run_id, &old).is_none());
        assert!(
            Arc::ptr_eq(&r.get(run_id).expect("新会话仍在线"), &fresh),
            "旧会话回收不能把新会话从在线表摘掉"
        );
        rt.resume_tokens
            .consume(
                sid,
                &tf,
                "alice",
                client_id,
                &rt.resume_key,
                std::time::SystemTime::now(),
            )
            .expect("预登记窗口后 T_F（previous 宽限位）必须仍可续传");
    }

    /// Round 21 后续：新登录已 claim 并签发 T_F、但尚未 insert 时，旧会话先被
    /// 普通回收（非续传断开 / 被踢 / 自清理）。`clients` / `suspended` 里都
    /// 还没有新会话，只能靠令牌归属登记保住 T_F。
    #[test]
    fn preinsert_claim_survives_old_owner_cleanup_before_fresh_insert() {
        let (r, rt) = resume_registry();
        let sid = ConnectionId::random();
        let run_id = "run-preinsert-claim-cleanup";
        let client_id = "cid-preinsert-claim-cleanup";

        let old = client_with_identity("alice", client_id, run_id);
        old.set_nlink(nlink_state_for(sid));
        let (_t0, g0) = crate::nlink::issue_resume_token(
            &rt,
            sid,
            "alice",
            client_id,
            rt.resume_token_ttl_secs(),
        )
        .expect("旧会话首次签发");
        old.set_resume_token_generation(g0);
        insert_client(&r, &old);

        let fresh = client_with_identity("alice", client_id, run_id);
        fresh.set_nlink(nlink_state_for(sid));
        r.claim_resume_token_owner(sid, &fresh);
        let (tf, gf) = crate::nlink::issue_resume_token(
            &rt,
            sid,
            "alice",
            client_id,
            rt.resume_token_ttl_secs(),
        )
        .expect("新会话签发");
        fresh.set_resume_token_generation(gf);

        // 旧循环在 fresh 还没 insert 时迟到刷新出更晚的一代。
        let (_t_old, g_old) = crate::nlink::issue_resume_token(
            &rt,
            sid,
            "alice",
            client_id,
            rt.resume_token_ttl_secs(),
        )
        .expect("旧循环迟到签发");
        old.set_resume_token_generation(g_old);
        assert!(g_old > gf);
        assert_eq!(rt.resume_tokens.generation(sid), Some(g_old));

        // 旧在线会话先被回收；此时 fresh 既不在 online 也不在 suspended。
        assert!(r.remove(run_id).is_some());
        assert!(old.is_stopped());
        assert!(r.get(run_id).is_none());
        assert_eq!(
            rt.resume_tokens.generation(sid),
            Some(g_old),
            "旧 owner 清理不得按 g_old 删掉已由新 owner claim 的令牌条目"
        );

        insert_client(&r, &fresh);
        rt.resume_tokens
            .consume(
                sid,
                &tf,
                "alice",
                client_id,
                &rt.resume_key,
                std::time::SystemTime::now(),
            )
            .expect("旧 owner 在 insert 前回收后，T_F 仍必须可续传");
    }

    /// Round 21 后续：旧循环在预登记窗口迟到刷新后断线暂停；全新登录随后
    /// `reclaim_suspended_for_login` 回收旧暂停会话（此时新会话尚未 insert、
    /// 也还没 claim）。reclaim 不能按旧代次 `forget_generation` 删掉 T_F。
    #[test]
    fn preinsert_login_reclaim_of_suspended_old_keeps_fresh_token() {
        let (r, rt) = resume_registry();
        let sid = ConnectionId::random();
        let run_id = "run-preinsert-reclaim";
        let client_id = "cid-preinsert-reclaim";

        let old = client_with_identity("alice", client_id, run_id);
        old.set_nlink(nlink_state_for(sid));
        let (t0, g0) = crate::nlink::issue_resume_token(
            &rt,
            sid,
            "alice",
            client_id,
            rt.resume_token_ttl_secs(),
        )
        .expect("旧会话首次签发");
        old.set_resume_token_generation(g0);
        insert_client(&r, &old);
        // 新登录 preamble 已消费旧令牌；随后签发的 T_F 才是新会话的凭证。
        rt.resume_tokens
            .consume(
                sid,
                &t0,
                "alice",
                client_id,
                &rt.resume_key,
                std::time::SystemTime::now(),
            )
            .expect("旧令牌应可消费");

        // 新会话此时还没有 nlink / claim / insert（旧探针 / 旧调用方顺序）。
        let fresh = client_with_identity("alice", client_id, run_id);
        let (tf, gf) = crate::nlink::issue_resume_token(
            &rt,
            sid,
            "alice",
            client_id,
            rt.resume_token_ttl_secs(),
        )
        .expect("新会话签发");
        fresh.set_resume_token_generation(gf);

        // 旧循环在断线前迟到刷新出 g_old > g_F，把 T_F 挤到 previous。
        let (_t_old, g_old) = crate::nlink::issue_resume_token(
            &rt,
            sid,
            "alice",
            client_id,
            rt.resume_token_ttl_secs(),
        )
        .expect("旧循环迟到签发");
        old.set_resume_token_generation(g_old);
        assert!(g_old > gf);

        // 旧控制连接发送失败：暂停旧会话，等续传。
        let detached = r.detach(run_id).expect("旧会话应能从在线表摘除");
        assert!(Arc::ptr_eq(&detached, &old));
        old.set_suspended(true);
        let entry = SuspendedSession {
            client: old.clone(),
            slot: old.take_limit_guard(),
            run_id: run_id.into(),
            user: "alice".into(),
            client_id: client_id.into(),
            expires_at: Instant::now() + Duration::from_secs(60),
        };
        assert!(r.suspend(sid, entry), "旧会话应能进入暂停等待表");

        // 全新登录在 insert 之前回收同身份暂停会话。
        assert_eq!(r.reclaim_suspended_for_login("alice", client_id, run_id), 1);
        assert!(old.is_stopped(), "旧暂停会话应被回收并停止");
        assert_eq!(
            rt.resume_tokens.generation(sid),
            Some(g_old),
            "登录回收旧暂停会话时不得删掉新会话的续传令牌条目"
        );

        fresh.set_nlink(nlink_state_for(sid));
        insert_client(&r, &fresh);
        rt.resume_tokens
            .consume(
                sid,
                &tf,
                "alice",
                client_id,
                &rt.resume_key,
                std::time::SystemTime::now(),
            )
            .expect("登录回收旧暂停会话后，T_F（previous 宽限位）必须仍可续传");
    }

    /// Round 21 后续：按旧探针顺序（fresh 在 insert 后才写 nlink、未显式
    /// claim），`Registry::insert` 也要在 cleanup 旧会话前替新会话补登记令牌
    /// 归属；否则 insert cleanup 看不到 fresh 的 nlink，会把 T_F 一起删掉。
    #[test]
    fn preinsert_insert_claims_fresh_owner_before_nlink_is_visible() {
        let (r, rt) = resume_registry();
        let sid = ConnectionId::random();
        let run_id = "run-preinsert-insert-claim";
        let client_id = "cid-preinsert-insert-claim";

        let old = client_with_identity("alice", client_id, run_id);
        old.set_nlink(nlink_state_for(sid));
        let (_t0, g0) = crate::nlink::issue_resume_token(
            &rt,
            sid,
            "alice",
            client_id,
            rt.resume_token_ttl_secs(),
        )
        .expect("旧会话首次签发");
        old.set_resume_token_generation(g0);
        insert_client(&r, &old);

        // 新会话只签了 T_F / 记了代次，还没写 nlink（更没 claim）。
        let fresh = client_with_identity("alice", client_id, run_id);
        let (tf, gf) = crate::nlink::issue_resume_token(
            &rt,
            sid,
            "alice",
            client_id,
            rt.resume_token_ttl_secs(),
        )
        .expect("新会话签发");
        fresh.set_resume_token_generation(gf);
        let (_t_old, g_old) = crate::nlink::issue_resume_token(
            &rt,
            sid,
            "alice",
            client_id,
            rt.resume_token_ttl_secs(),
        )
        .expect("旧循环迟到签发");
        old.set_resume_token_generation(g_old);
        assert!(g_old > gf);

        insert_client(&r, &fresh);
        assert!(
            old.is_replaced() && old.is_stopped(),
            "insert 必须替换并停止旧会话"
        );
        // 旧实现：fresh 的 nlink 在 insert 返回后才写入。
        fresh.set_nlink(nlink_state_for(sid));
        assert!(r.remove_if_owner(run_id, &old).is_none());
        rt.resume_tokens
            .consume(
                sid,
                &tf,
                "alice",
                client_id,
                &rt.resume_key,
                std::time::SystemTime::now(),
            )
            .expect("insert 前缺少 nlink 的新会话令牌也必须保留");
    }

    // ---- Round 17：自动分配端口粘性迁到 Registry（按 user/代理名/协议，24h + 有界 LRU）----

    fn auto_key(user: &str, proxy_name: &str, proto: PortProtocol) -> AutoPortKey {
        AutoPortKey::new(user, proxy_name, proto)
    }

    /// 提示按 `(user, 线上代理名, 协议)` 隔离；同名重记时后写覆盖前值。
    #[test]
    fn auto_port_reservations_are_scoped_by_user_name_and_protocol() {
        let r = Registry::unlimited();
        r.remember_auto_assigned_port("alice", "alice.web", PortProtocol::Tcp, 41001);
        assert_eq!(
            r.last_auto_assigned_port("alice", "alice.web", PortProtocol::Tcp),
            Some(41001)
        );
        assert_eq!(
            r.last_auto_assigned_port("alice", "alice.web", PortProtocol::Udp),
            None,
            "TCP / UDP 端口空间独立，提示不能串协议"
        );
        assert_eq!(
            r.last_auto_assigned_port("bob", "alice.web", PortProtocol::Tcp),
            None,
            "不同租户同名代理不能串提示"
        );
        assert_eq!(
            r.last_auto_assigned_port("alice", "alice.other", PortProtocol::Tcp),
            None
        );

        r.remember_auto_assigned_port("alice", "alice.web", PortProtocol::Tcp, 41002);
        assert_eq!(
            r.last_auto_assigned_port("alice", "alice.web", PortProtocol::Tcp),
            Some(41002),
            "同一代理再次自动分配后提示应更新为新端口"
        );
        assert_eq!(r.auto_port_reservation_count(), 1);
    }

    /// 24h 过期由 `AutoPortReservations` 的注入时刻验证：过期项在 lookup /
    /// count 时惰性清掉，未过期项保留。
    #[test]
    fn auto_port_reservations_expire_after_24h_lazily() {
        let t0 = Instant::now();
        let ttl = AUTO_PORT_RESERVATION_TTL;
        let mut m = AutoPortReservations::new(16, ttl);
        let k = auto_key("alice", "alice.p", PortProtocol::Tcp);
        m.remember(k.clone(), 42000, t0);
        assert!(
            m.touch(&k, Some(42000), t0),
            "释放后提示进入 24h 过期倒计时"
        );
        assert_eq!(
            m.lookup(&k, t0 + ttl - Duration::from_secs(1)),
            Some(42000),
            "未到 24h 的提示必须保留"
        );
        assert_eq!(
            m.lookup(&k, t0 + ttl),
            None,
            "到 24h 的提示在查找时被惰性清理"
        );
        assert_eq!(m.len(t0 + ttl), 0);

        // 仍在使用中（未释放）的提示不受 24h TTL 影响：否则长命代理还活着
        // 就会被清理器提前删掉提示（上游只清 `Closed && 超时` 的条目）。
        m.remember(k.clone(), 42001, t0);
        assert_eq!(
            m.lookup(&k, t0 + Duration::from_secs(25 * 3600)),
            Some(42001),
            "活跃提示不按分配时刻过期，应从释放时刻起算"
        );
        let released = t0 + Duration::from_secs(25 * 3600);
        assert!(m.touch(&k, Some(42001), released));

        // 只有过期项（已释放且满 24h）被清；未到期的已释放项保留。
        let fresh = auto_key("alice", "alice.q", PortProtocol::Tcp);
        m.remember(fresh.clone(), 42002, t0);
        let fresh_released = t0 + Duration::from_secs(23 * 3600);
        assert!(m.touch(&fresh, Some(42002), fresh_released));
        let just_before_fresh_expiry = t0 + Duration::from_secs(47 * 3600 - 1);
        assert_eq!(m.len(just_before_fresh_expiry), 2);
        assert_eq!(m.lookup(&fresh, just_before_fresh_expiry), Some(42002));
        let fresh_expired = t0 + Duration::from_secs(47 * 3600);
        assert_eq!(m.lookup(&fresh, fresh_expired), None);
        assert_eq!(
            m.lookup(&k, fresh_expired),
            Some(42001),
            "k 在 t0+25h 才释放，t0+47h 时仍未到期"
        );
        assert_eq!(m.len(fresh_expired), 1);
        assert_eq!(
            m.len(released + AUTO_PORT_RESERVATION_TTL),
            0,
            "已释放条目满 24h 后应被清理"
        );
    }

    /// `CloseProxy` / 会话回收的保活刷新的是 24h 期限，不只是 LRU 次序。
    #[test]
    fn auto_port_touch_extends_reservation_deadline() {
        let t0 = Instant::now();
        let ttl = AUTO_PORT_RESERVATION_TTL;
        let mut m = AutoPortReservations::new(16, ttl);
        let k = auto_key("alice", "alice.p", PortProtocol::Tcp);
        m.remember(k.clone(), 43000, t0);
        assert!(m.touch(&k, Some(43000), t0 + Duration::from_secs(23 * 3600)));
        assert_eq!(
            m.lookup(&k, t0 + Duration::from_secs(25 * 3600)),
            Some(43000),
            "touch 后应从 touch 时刻重新计 24h（分配后 25h 仍有效）"
        );
        assert_eq!(
            m.lookup(&k, t0 + Duration::from_secs(47 * 3600 + 1)),
            None,
            "touch 后 24h 仍要到期"
        );
        // touch 不存在的键不新建条目（显式端口不应凭空产生粘性）。
        assert!(!m.touch(&auto_key("alice", "explicit", PortProtocol::Tcp), None, t0));
        // expected_port 不匹配时不能刷新：旧会话迟到的释放不能覆盖同 key
        // 新一代自动分配（已换端口）的时间戳 / 关闭标记。
        let other = auto_key("alice", "alice.other", PortProtocol::Tcp);
        m.remember(other.clone(), 43001, t0);
        assert!(!m.touch(&other, Some(43000), t0 + Duration::from_secs(23 * 3600)));
        assert_eq!(
            m.updated_at(&other),
            Some(t0),
            "端口不匹配的释放不能刷新提示时间戳"
        );
        assert_eq!(
            m.lookup(&other, t0),
            Some(43001),
            "端口不匹配的 touch 不能删除或改变这条活跃提示"
        );
        assert_eq!(m.len(t0), 1);
    }

    /// 端口释放 / 客户端整体回收会保活已有提示：从释放那刻重新计 24h，
    /// 不会因为代理已跑了超过 24h 就把提示提前判过期。
    #[test]
    fn auto_port_hint_is_touched_on_release_and_client_cleanup() {
        let r = Registry::unlimited();
        let a = client_with_user("alice", "run-touch-a");
        let p = 43100;
        r.remember_auto_assigned_port("alice", "alice.p", PortProtocol::Tcp, p);
        let key = auto_key("alice", "alice.p", PortProtocol::Tcp);
        {
            let mut g = r.auto_port_reservations.lock().unwrap();
            g.remember(
                key.clone(),
                p,
                Instant::now() - AUTO_PORT_RESERVATION_TTL - Duration::from_secs(1),
            );
        }
        assert!(r
            .reserve_port(PortProtocol::Tcp, p, "", "", "alice.p", a.clone())
            .is_ok());
        let released_at = Instant::now();
        r.release_port(PortProtocol::Tcp, p, &a, "alice.p");
        {
            let g = r.auto_port_reservations.lock().unwrap();
            assert!(
                g.updated_at(&key).expect("提示仍应存在") >= released_at,
                "release_port 必须把 24h 期限从释放时刻重新计时"
            );
            assert!(g.is_closed(&key), "释放后提示应标记为已释放");
        }
        assert_eq!(
            r.last_auto_assigned_port("alice", "alice.p", PortProtocol::Tcp),
            Some(p),
            "release_port 应保留并保活 24h 提示"
        );

        let b = client_with_user("alice", "run-touch-b");
        let p2 = 43101;
        r.remember_auto_assigned_port("alice", "alice.q", PortProtocol::Tcp, p2);
        let key2 = auto_key("alice", "alice.q", PortProtocol::Tcp);
        assert!(r
            .reserve_port(PortProtocol::Tcp, p2, "", "", "alice.q", b.clone())
            .is_ok());
        {
            let mut g = r.auto_port_reservations.lock().unwrap();
            g.remember(
                key2.clone(),
                p2,
                Instant::now() - AUTO_PORT_RESERVATION_TTL - Duration::from_secs(1),
            );
        }
        let cleaned_at = Instant::now();
        r.release_ports_of(&b);
        {
            let g = r.auto_port_reservations.lock().unwrap();
            assert!(
                g.updated_at(&key2).expect("提示仍应存在") >= cleaned_at,
                "会话回收必须把 24h 期限从回收时刻重新计时"
            );
            assert!(g.is_closed(&key2), "会话回收后提示应标记为已释放");
        }
        assert_eq!(
            r.last_auto_assigned_port("alice", "alice.q", PortProtocol::Tcp),
            Some(p2),
            "客户端整体回收（非续传断线 / 被替换）也应保留并保活提示"
        );
    }

    /// 到上限时淘汰最久未使用的条目；最近命中过的提示不能被先淘汰。
    #[test]
    fn auto_port_reservations_evict_least_recently_used_at_cap() {
        let t0 = Instant::now();
        let mut m = AutoPortReservations::new(3, AUTO_PORT_RESERVATION_TTL);
        let keys: Vec<AutoPortKey> = (0..3)
            .map(|i| auto_key("alice", &format!("p{i}"), PortProtocol::Tcp))
            .collect();
        for (i, k) in keys.iter().enumerate() {
            m.remember(k.clone(), 44000 + i as u16, t0);
        }
        assert_eq!(m.len(t0), 3);
        // 命中 p0 把它变成最近使用；再插入 p3 应淘汰最久未用的 p1。
        assert_eq!(m.lookup(&keys[0], t0), Some(44000));
        let p3 = auto_key("alice", "p3", PortProtocol::Tcp);
        m.remember(p3.clone(), 44003, t0);
        assert_eq!(m.len(t0), 3, "达到 cap 后条目数不能继续增长");
        assert_eq!(
            m.lookup(&keys[0], t0),
            Some(44000),
            "最近命中过的提示不能被先淘汰"
        );
        assert_eq!(m.lookup(&keys[1], t0), None, "最久未用的 p1 应被 LRU 淘汰");
        assert_eq!(m.lookup(&keys[2], t0), Some(44002));
        assert_eq!(m.lookup(&p3, t0), Some(44003));
    }

    /// 无界 churn 回归：不断用新代理名写入粘性提示，表必须停在上限内，
    /// 且最近写入的条目保留、最旧条目被淘汰。
    #[test]
    fn auto_port_reservation_churn_is_bounded() {
        let r = Registry::unlimited();
        let total = AUTO_PORT_RESERVATION_CAP + 257;
        for i in 0..total {
            r.remember_auto_assigned_port(
                "alice",
                &format!("alice.churn-{i}"),
                PortProtocol::Tcp,
                45000 + (i % 1000) as u16,
            );
        }
        assert_eq!(
            r.auto_port_reservation_count(),
            AUTO_PORT_RESERVATION_CAP,
            "churn 后粘性表条目数必须封顶（原实现随代理名无界增长）"
        );
        let last = total - 1;
        assert_eq!(
            r.last_auto_assigned_port("alice", &format!("alice.churn-{last}"), PortProtocol::Tcp),
            Some(45000 + (last % 1000) as u16)
        );
        assert_eq!(
            r.last_auto_assigned_port("alice", "alice.churn-0", PortProtocol::Tcp),
            None,
            "最旧条目应已被 LRU 淘汰"
        );
    }

    /// Round 18：条目数封顶之外还要按**保留字节**封顶。
    ///
    /// 线上 `user` / wire `proxy_name` 都可接近 v2 的 64 KiB 帧上限；旧实现
    /// 把两者在 HashMap 与 BTreeMap 各存一份，4096 条能钉住约 0.5–1 GiB。
    /// 现在键只保留一份（`Arc`），且 64 KiB 级长名 churn 时由字节预算先触发
    /// LRU 淘汰；最新条目仍保留、最旧条目被淘汰，普通短名的行为不变。
    #[test]
    fn auto_port_reservation_long_name_churn_is_byte_bounded() {
        const USER_BYTES: usize = 64_000;
        const NAME_BYTES: usize = 64_002;
        let r = Registry::unlimited();
        let user = "u".repeat(USER_BYTES);
        let long_name = |i: usize| {
            let suffix = format!("-{i:05}");
            format!("{}{}", "n".repeat(NAME_BYTES - suffix.len()), suffix)
        };
        let total = AUTO_PORT_RESERVATION_CAP + 128;
        for i in 0..total {
            r.remember_auto_assigned_port(
                &user,
                &long_name(i),
                PortProtocol::Tcp,
                47000 + (i % 1000) as u16,
            );
        }
        let count = r.auto_port_reservation_count();
        let bytes = r.auto_port_reservation_bytes();
        assert!(count > 0);
        assert!(
            count < 32,
            "64 KiB 名称下应由字节预算先封顶，而不是保留 {count} 条"
        );
        assert!(
            bytes <= AUTO_PORT_RESERVATION_MAX_BYTES,
            "保留字节 {bytes} 超过预算 {}",
            AUTO_PORT_RESERVATION_MAX_BYTES
        );
        // 没有字节界时，4096 条 × (~128 KiB 名字) 会占用约 0.5–1 GiB。
        assert!(
            bytes < 2 * 1024 * 1024,
            "64 KiB 名称 churn 后仍保留过多字节：{bytes}"
        );
        let last = total - 1;
        assert_eq!(
            r.last_auto_assigned_port(&user, &long_name(last), PortProtocol::Tcp),
            Some(47000 + (last % 1000) as u16),
            "最新写入的长名提示必须保留"
        );
        assert_eq!(
            r.last_auto_assigned_port(&user, &long_name(0), PortProtocol::Tcp),
            None,
            "最旧的长名提示应已被字节预算 LRU 淘汰"
        );
        assert!(r.auto_port_reservation_bytes() <= AUTO_PORT_RESERVATION_MAX_BYTES);
    }

    /// 字节预算本身也按 LRU 淘汰；刷新已有键不重复计字节；单条超过整表预算
    /// 的键直接放弃粘性（不能为它清空已有表）。
    #[test]
    fn auto_port_reservation_byte_budget_evicts_lru_and_skips_oversized_key() {
        let t0 = Instant::now();
        let ttl = AUTO_PORT_RESERVATION_TTL;
        // 每条成本 = 160 固定开销 + 5 字节 user + 100 字节名字 = 265；
        // 预算 600 只能放两条。
        let mut m = AutoPortReservations::with_budget(16, ttl, 600);
        let k1 = auto_key("alice", &"a".repeat(100), PortProtocol::Tcp);
        let k2 = auto_key("alice", &"b".repeat(100), PortProtocol::Tcp);
        let k3 = auto_key("alice", &"c".repeat(100), PortProtocol::Tcp);
        m.remember(k1.clone(), 45000, t0);
        m.remember(k2.clone(), 45001, t0);
        assert_eq!(m.retained_bytes(), 530);
        // 命中 k1 刷新 LRU；插入 k3 时应淘汰 k2 而不是 k1。
        assert_eq!(m.lookup(&k1, t0), Some(45000));
        m.remember(k3.clone(), 45002, t0);
        assert_eq!(m.retained_bytes(), 530, "字节账必须与 entries 同步");
        assert_eq!(m.len(t0), 2);
        assert_eq!(m.lookup(&k1, t0), Some(45000), "最近命中过的 k1 应保留");
        assert_eq!(m.lookup(&k2, t0), None, "字节预算下也应淘汰最久未用的 k2");
        assert_eq!(m.lookup(&k3, t0), Some(45002));

        // 刷新已有键不能重复累加字节。
        m.remember(k3.clone(), 45003, t0);
        assert_eq!(m.retained_bytes(), 530);

        // 单条成本超过整表预算：放弃这条提示，已有表保持不变。
        let huge = auto_key("alice", &"h".repeat(1_000), PortProtocol::Tcp);
        m.remember(huge.clone(), 45004, t0);
        assert_eq!(m.retained_bytes(), 530);
        assert_eq!(m.len(t0), 2);
        assert_eq!(m.lookup(&huge, t0), None);
        assert_eq!(m.lookup(&k1, t0), Some(45000));
        assert_eq!(m.lookup(&k3, t0), Some(45003));
    }

    /// Round 15/16 的 `ResumeCommit` v2 依赖约 16 KiB 的代理名；Round 18 没有用
    /// 「拒绝 >255 字节名字」来修内存，16 KiB 名称的自动端口粘性仍要生效。
    #[test]
    fn auto_port_reservation_keeps_16kib_wire_names_sticky() {
        let r = Registry::unlimited();
        let user = "resume-special";
        let name = format!("{user}.long-{}", "x".repeat(16 * 1024));
        r.remember_auto_assigned_port(user, &name, PortProtocol::Tcp, 48000);
        assert_eq!(r.auto_port_reservation_count(), 1);
        assert!(
            r.auto_port_reservation_bytes() >= name.len() + user.len(),
            "16 KiB 名称应真的被保留，而不是被长度阈值跳过"
        );
        assert_eq!(
            r.last_auto_assigned_port(user, &name, PortProtocol::Tcp),
            Some(48000)
        );
        r.touch_auto_assigned_port(user, &name, PortProtocol::Tcp);
        assert_eq!(
            r.last_auto_assigned_port(user, &name, PortProtocol::Tcp),
            Some(48000),
            "16 KiB 名称的提示也要能被 release 路径保活"
        );
    }

    /// 5s 周期清理也顺手清掉过期的自动端口提示（查找时仍会惰性清）。
    #[test]
    fn sweep_expired_prunes_aged_auto_port_reservations() {
        let r = Registry::unlimited();
        {
            let mut g = r.auto_port_reservations.lock().unwrap();
            let old_key = auto_key("alice", "old", PortProtocol::Tcp);
            let old_time = Instant::now() - AUTO_PORT_RESERVATION_TTL - Duration::from_secs(1);
            g.remember(old_key.clone(), 46000, old_time);
            g.touch(&old_key, Some(46000), old_time);
            let fresh_key = auto_key("alice", "fresh", PortProtocol::Tcp);
            let fresh_time = Instant::now();
            g.remember(fresh_key.clone(), 46001, fresh_time);
            g.touch(&fresh_key, Some(46001), fresh_time);
        }
        let _ = r.sweep_expired();
        assert_eq!(r.auto_port_reservation_count(), 1);
        assert_eq!(
            r.last_auto_assigned_port("alice", "old", PortProtocol::Tcp),
            None
        );
        assert_eq!(
            r.last_auto_assigned_port("alice", "fresh", PortProtocol::Tcp),
            Some(46001)
        );
    }

    /// Round 22 Finding 2：NLink 限流桶按「用户×代理」无限增长；5s 周期清理
    /// 必须顺手清掉空闲且已回满的桶，尚未回满的桶不能提前重置。
    #[test]
    fn sweep_expired_prunes_idle_nlink_rate_limit_buckets() {
        let limits = vec![
            rate_rule("slow", "*", 1, 10_000),
            rate_rule("*", "*", 1000, 1000),
        ];
        let (r, rt) = nlink_rate_registry(Duration::from_millis(30), limits);
        let now = Instant::now();
        assert!(rt
            .limiter
            .acquire_at("slow", "slow.web", 10_000, now)
            .is_zero());
        assert!(rt
            .limiter
            .acquire_at("alice", "alice.web", 1, now)
            .is_zero());
        assert_eq!(rt.limiter.bucket_count(), 2);

        std::thread::sleep(Duration::from_millis(60));
        let _ = r.sweep_expired();
        assert_eq!(
            rt.limiter.bucket_count(),
            1,
            "周期清理只应删掉已回满且空闲的 alice.web 桶"
        );
        // slow 桶 60ms 只回血 0.06/10000 字节，不能被 TTL 提前重置成满额。
        let wait =
            rt.limiter
                .acquire_at("slow", "slow.web", 10_000, now + Duration::from_millis(60));
        assert!(wait >= Duration::from_secs(9_900), "实际 {wait:?}");
    }

    /// Round 22 Finding 2：客户端回收（断开 / 被踢 / 续传超时）必须立即释放
    /// 它名下各代理的 NLink 限流桶，而不是等空闲 TTL 到期。
    #[test]
    fn cleanup_client_forgets_nlink_rate_limit_buckets() {
        let (r, rt) = nlink_rate_registry(
            Duration::from_secs(600),
            vec![rate_rule("*", "*", 1000, 1000)],
        );
        let c = client_with_identity("alice", "cid-r22-rl", "run-r22-rl");
        insert_client(&r, &c);
        let metrics = r.metrics();
        for name in ["alice.web", "alice.ssh"] {
            let slot = c.reserve_proxy().expect("代理名额");
            c.add_proxy(name.into(), None, slot);
            metrics.proxies_active.inc();
            assert!(rt
                .limiter
                .acquire_at("alice", name, 1000, Instant::now())
                .is_zero());
        }
        assert_eq!(rt.limiter.bucket_count(), 2);

        r.remove("run-r22-rl");
        assert_eq!(
            rt.limiter.bucket_count(),
            0,
            "cleanup_client 应释放该客户端所有代理的限流桶"
        );
    }

    // ---- Round 20：续传接缝上的 `registered_wires` 快照 ----

    fn round20_wire(name: &str, port: u16) -> nfrp_common::frp::msg::NewProxy {
        nfrp_common::frp::msg::NewProxy {
            proxy_name: name.to_string(),
            proxy_type: "tcp".to_string(),
            remote_port: port,
            // 生效 NewProxy 才有的字段（客户端级 / 插件改写后的结果）：
            // 快照必须原样保留，不能丢成裸的客户端上线配置。
            use_encryption: true,
            ..Default::default()
        }
    }

    /// Round 20 Finding：`registered_wires` 是控制连接的局部变量，而 NLink
    /// 续传复用的是同一个 `ClientState`。快照若不跨「暂停 → 续传」接缝保存，
    /// 新控制循环就从空表开始 —— 面板替换近帧上限的代理时，客户端回执为
    /// 了塞进帧上限会省掉 `previous_proxy`，服务端既无快照也无客户端回报，
    /// 替换失败回滚只能把续传保住的旧注册 / 端口关掉（客户端随后删本地配置）。
    #[test]
    fn round20_resume_seam_keeps_registered_wire_snapshot_for_new_control_loop() {
        let r = Registry::unlimited();
        let c = client_with_identity("alice", "cid-r20-snapshot", "run-r20-snapshot");
        insert_client(&r, &c);
        let slot = c.reserve_proxy().expect("代理名额");
        c.add_proxy("alice.target".into(), Some(39101), slot);
        assert_eq!(
            r.reserve_port(PortProtocol::Tcp, 39101, "", "", "alice.target", c.clone())
                .unwrap(),
            PortClaim::Fresh
        );
        // 暂停前控制循环把「上次成功注册的生效配置」存到 ClientState 上。
        let effective = round20_wire("alice.target", 39101);
        c.save_registered_wires(HashMap::from([("alice.target".to_string(), effective)]));
        let sid = suspend_now(&r, c.clone());

        // 暂停窗口内：旧注册 / 端口仍在，快照也在。
        assert_eq!(r.suspended_count(), 1);
        assert!(c.has_registered_wire("alice.target"));
        assert!(r.reserved_ports().contains(&39101));

        // 身份不匹配的续传不能取走会话，快照也不会被消费。
        assert!(r
            .take_suspended_if(sid, "bob", "cid-r20-snapshot")
            .is_none());
        assert!(r.take_suspended_if(sid, "alice", "other-cid").is_none());
        assert_eq!(r.suspended_count(), 1);
        assert!(c.has_registered_wire("alice.target"));

        // 合法续传命中：新控制循环会把快照取走，作为 `registered_wires` 初值。
        let sess = r
            .take_suspended_if(sid, "alice", "cid-r20-snapshot")
            .expect("身份匹配的续传应命中暂停会话");
        assert!(Arc::ptr_eq(&sess.client, &c));
        assert!(
            r.reserved_ports().contains(&39101),
            "续传接缝不能释放旧端口"
        );
        let restored = sess.client.take_registered_wires();
        assert_eq!(
            restored.len(),
            1,
            "续传后的新控制循环必须能重新填充 registered_wires 快照"
        );
        let restored = &restored["alice.target"];
        assert_eq!(restored.remote_port, 39101);
        assert!(
            restored.use_encryption,
            "恢复的必须是生效 NewProxy（客户端级 / 插件改写后的字段不能丢）"
        );
        assert!(
            !c.has_registered_wire("alice.target"),
            "take 之后快照清空；下一次暂停会重新保存"
        );

        // 续传命中后 reattach 到在线表（控制循环同款动作）；资源仍在。
        c.set_limit_guard(sess.slot);
        r.reattach(sess.client);
        assert!(Arc::ptr_eq(&r.get("run-r20-snapshot").unwrap(), &c));
        assert!(c.has_proxy("alice.target"));
    }

    /// Round 20：暂停会话被回收（过期 / 新登录顶掉）时，快照必须随
    /// `ClientState::stop()` 立刻释放，不能跨会话泄漏内存。
    #[test]
    fn round20_reclaiming_suspended_session_releases_registered_wire_snapshot() {
        let r = Registry::unlimited();

        // (a) 同身份全新登录回收暂停会话（续传失败 / 客户端重启路径）。
        let a = client_with_identity("alice", "cid-r20-reclaim", "run-r20-reclaim");
        insert_client(&r, &a);
        a.save_registered_wires(HashMap::from([(
            "alice.target".to_string(),
            round20_wire("alice.target", 39201),
        )]));
        suspend_now(&r, a.clone());
        assert!(a.has_registered_wire("alice.target"));
        assert_eq!(
            r.reclaim_suspended_for_login("alice", "cid-r20-reclaim", "run-other"),
            1
        );
        assert!(a.is_stopped());
        assert!(
            !a.has_registered_wire("alice.target"),
            "暂停会话被回收后快照必须释放"
        );
        assert_eq!(a.saved_registered_wire_count(), 0);

        // (b) 过期条目的 `take_suspended_if` 路径同样走 reclaim → stop。
        let b = client_with_identity("alice", "cid-r20-expired", "run-r20-expired");
        insert_client(&r, &b);
        b.save_registered_wires(HashMap::from([(
            "alice.target".to_string(),
            round20_wire("alice.target", 39202),
        )]));
        let run_id = b.run_id();
        assert!(Arc::ptr_eq(&r.detach(&run_id).unwrap(), &b));
        b.set_suspended(true);
        let sid = ConnectionId::random();
        assert!(r.suspend(
            sid,
            SuspendedSession {
                client: b.clone(),
                slot: b.take_limit_guard(),
                run_id,
                user: "alice".into(),
                client_id: "cid-r20-expired".into(),
                expires_at: Instant::now() - Duration::from_secs(1),
            },
        ));
        assert!(b.has_registered_wire("alice.target"));
        assert!(r
            .take_suspended_if(sid, "alice", "cid-r20-expired")
            .is_none());
        assert!(b.is_stopped());
        assert!(!b.has_registered_wire("alice.target"));

        // (c) 在线 `remove`（正常断开 / 踢出）也清快照。
        let c = client_with_identity("alice", "cid-r20-online", "run-r20-online");
        insert_client(&r, &c);
        c.save_registered_wires(HashMap::from([(
            "alice.target".to_string(),
            round20_wire("alice.target", 39203),
        )]));
        r.remove("run-r20-online");
        assert!(!c.has_registered_wire("alice.target"));
        assert_eq!(c.saved_registered_wire_count(), 0);
    }

    /// Round 21：`has_listener` 必须同时确认监听器已 attach 且调用者仍是成员 ——
    /// `Joined` 的 TCP 成员靠它决定“复用已有监听器”还是“自己补 bind”，
    /// 不能在 `handle == None` 时误报就绪。
    #[tokio::test]
    async fn has_listener_tracks_attach_and_membership() {
        let r = Registry::unlimited();
        let a = client("a");
        let b = client("b");
        assert_eq!(
            r.reserve_port(PortProtocol::Tcp, 6500, "web", "", "a", a.clone())
                .unwrap(),
            PortClaim::Fresh
        );
        assert!(
            !r.has_listener(PortProtocol::Tcp, 6500, &a, "a"),
            "Fresh 还没 attach 时 handle 是 None，不能算监听器就绪"
        );
        assert!(
            !r.has_listener(PortProtocol::Tcp, 6500, &b, "b"),
            "还没加入的成员不能拿别人的监听器判就绪"
        );

        let h = tokio::spawn(async { std::future::pending::<()>().await });
        let h_abort = h.abort_handle();
        r.attach_listener(PortProtocol::Tcp, 6500, &a, "a", h)
            .expect("Fresh 成员 attach 监听器");
        assert!(r.has_listener(PortProtocol::Tcp, 6500, &a, "a"));
        assert!(
            !r.has_listener(PortProtocol::Tcp, 6500, &b, "b"),
            "非成员不能仅凭端口上有监听器就判就绪"
        );

        assert_eq!(
            r.reserve_port(PortProtocol::Tcp, 6500, "web", "", "b", b.clone())
                .unwrap(),
            PortClaim::Joined
        );
        assert!(
            r.has_listener(PortProtocol::Tcp, 6500, &b, "b"),
            "加入已有监听器的组后 Joined 才可复用"
        );

        // 创建者退出但组里还有 b：监听器归端口托管，仍算就绪。
        r.release_port(PortProtocol::Tcp, 6500, &a, "a");
        assert!(r.has_listener(PortProtocol::Tcp, 6500, &b, "b"));

        let teardown = r
            .release_port_teardown(PortProtocol::Tcp, 6500, &b, "b")
            .expect("最后一个成员退出应收回监听器");
        let _ = teardown.await;
        assert!(h_abort.is_finished(), "最后一个成员退出后监听任务应已停止");
        assert!(!r.has_listener(PortProtocol::Tcp, 6500, &b, "b"));
        assert!(!r.has_listener(PortProtocol::Tcp, 6500, &a, "a"));
    }
}
