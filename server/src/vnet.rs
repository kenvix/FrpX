//! VirtualNet 服务端：一台"虚拟交换机 + 网关"。
//!
//! # 它在哪一层
//!
//! 客户端侧是一个 TUN 网卡（三层，只有 IP 报文，没有以太头），所以这里做的
//! 是**三层转发**：谁的 IP 是目的地址，就把这包投给谁。没有 ARP、没有 MAC、
//! 没有广播域 —— 那些是二层的事，TUN 上根本不存在。
//!
//! ```text
//!   客户端 A                服务端（本模块）                客户端 B
//!   tun0 ──[u32 len|IP 包]──▶ 解析目的 IP ──┬─ 网关自己？ → 回 ICMP echo reply
//!                                          ├─ 广播地址？ → 泛洪给同网段其他人
//!                                          └─ 查路由表 ──[u32 len|IP 包]──▶ tun0
//! ```
//!
//! # 为什么单独一个端口
//!
//! 见 `common/src/vnet.rs` 的说明：虚拟网络是长时间高速的纯数据流，混在控制
//! 通道里会拖慢心跳与面板命令，出故障时也不好隔离。
//!
//! # 关闭时零开销
//!
//! 没配 `vnet_port` 就压根不会调用 [`run`]，一行业务代码都不多执行。
//! 老配置文件一个字节都不用改。

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use anyhow::{Context, Result};
use nfrp_common::config::ServerConfig;
use nfrp_common::vnet::{
    self, encode_frame_into, FrameCursor, IpPool, Subnet, Switch, VnetRegister, VnetRegisterResp,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use crate::guard::SecurityContext;
use crate::registry::Registry;

/// 每个客户端的待发队列长度。
///
/// 满了就**丢包**而不是阻塞发送方：一个卡住的下游客户端不能拖垮整台交换机
/// （其余客户端仍然要能互通）。IP 网络本来就是"尽力而为"，丢包由上层重传。
const PEER_QUEUE: usize = 1024;

/// 注册行上限（一行 JSON）。防止对端发一根无限长的"行"把内存吃光。
const MAX_REGISTER_LINE: usize = 8 * 1024;

/// 注册握手的整体超时。
const REGISTER_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

// ---------------------------------------------------------------------------
// 转发中枢
// ---------------------------------------------------------------------------

/// **VirtualNet 的会话键**。
///
/// # 为什么不能直接用 `String`
///
/// VNet 里同时存在两种"客户端标识"：
///
/// | 概念 | 取值 | 用途 |
/// |---|---|---|
/// | **显示名** `reg.client` | 客户端**自报**，可重复（两个客户端都能叫 `laptop`） | 日志 / 审计 |
/// | **会话键** `SessionKey` | `"{client}-{run_id}"`，服务端生成，**全局唯一** | 路由 / 地址池 / 收发信箱 |
///
/// 两者都是字符串。C-1 的成因正是**建立时用会话键、转发时传了显示名** ——
/// 因为都是 `String`，编译器一点都拦不住，而运行期表现为
/// "每个包都被判成冒充并丢弃"（`dropped_spoofed` 对合法包也自增）。
///
/// ⇒ 用一个**独立类型**把两者在类型层面分开：`route()` 只接受
/// [`SessionKey`]，想把 `reg.client` 传进去会**直接编译失败**。
/// 这正是本项目方法论里说的"让漏掉变得不可能"。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SessionKey(String);

impl SessionKey {
    /// 由显示名生成一个**新的**会话键（服务端生成，不与显示名相等）。
    pub fn new_for(display_name: &str) -> Self {
        Self(format!(
            "{display_name}-{}",
            nfrp_common::util::new_run_id()
        ))
    }

    /// 仅供测试与内部查找使用：由已知字符串构造。
    pub fn from_raw(s: impl Into<String>) -> Self {
        Self(s.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for SessionKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// 一台虚拟交换机 + 地址池 + 网关。
pub struct VnetHub {
    /// 成员/路由/地址池的登记表。
    ///
    /// 用 `RwLock` 而不是 `Mutex`：转发热路径（[`Self::route`]）只读它，
    /// 多个包的转发可以并行；只有 join / leave 这类登记变更才需要写锁。
    /// **持锁期间不做 `pkt.to_vec()` 与 `try_send`** —— 先把发送端 clone
    /// 出来、放锁后再投递，卡住的下游不会阻塞整台交换机。
    inner: RwLock<HubInner>,
    /// 统计：目的地址查不到人的包。
    ///
    /// 三个计数器都是原子量：转发路径在**读锁**下就能递增，不必为了
    /// 记一个数升级成写锁；也不占用 `HubInner` 的字段。
    dropped_unroutable: AtomicU64,
    /// 统计：下游队列满了被丢掉的包。
    dropped_full: AtomicU64,
    /// 统计：**源地址不属于发送者**而被丢弃的包。
    ///
    /// 这个指标是有人在冒充别人的**唯一可观测信号** —— VNet 本就没有 ACL，
    /// 源地址就是身份；它非零就意味着网络里有人在伪造源地址。
    dropped_spoofed: AtomicU64,
}

struct HubInner {
    /// 虚拟网络名（同名互通，异名隔离）。
    network: String,
    subnet: Subnet,
    gateway: IpAddr,
    mtu: u32,
    /// 地址池：客户端登录时申请、断线时归还。
    pool: IpPool,
    /// 路由表：目的 IP → 客户端 id。
    routes: Switch,
    /// 客户端 id → 该连接的发送端。
    ///
    /// 与 `routes` 分开存：`routes` 面向"目的 IP 是什么"，这里面向"id 是谁"。
    /// 注销时要**两边一起清**，只清一边会出现"路由指向一个没人收的信箱"，
    /// 包被悄悄丢掉，比直接报错更难查。
    sinks: HashMap<String, mpsc::Sender<Vec<u8>>>,
    /// 客户端 id → 当前登记的代次。
    ///
    /// `JoinGuard` 只能回收**自己那一次**登记：旧连接如果在同一 id 被新连接
    /// 接手后才 Drop，不能把新连接的路由/租约删掉。官方 v0.71.1 修的正是
    /// 这种"stale cleanup 删 replacement route"的黑洞。
    owners: HashMap<String, u64>,
    next_generation: u64,
}

/// 面板展示用的快照。
#[derive(Debug, Clone, serde::Serialize)]
pub struct VnetStats {
    pub network: String,
    pub subnet: String,
    pub gateway: String,
    pub mtu: u32,
    /// 已加入的客户端数。
    pub peers: usize,
    /// 地址池里已分配的地址数。
    pub leased: usize,
    pub dropped_unroutable: u64,
    pub dropped_full: u64,
    /// 源地址伪造而被丢弃的包数。非零 = 有人在冒充别人。
    pub dropped_spoofed: u64,
}

/// 加入成功后返回给客户端的参数。
#[derive(Debug, Clone)]
pub struct Joined {
    pub ip: IpAddr,
    pub subnet: Subnet,
    pub gateway: IpAddr,
    pub mtu: u32,
    /// 本次登记的代次；`JoinGuard` 用它避免旧连接清掉新连接。
    generation: u64,
}

/// 从 `[vnet]` 解析出来、已经过校验的服务端 VirtualNet 参数。
struct VnetSettings {
    subnet: Subnet,
    gateway: IpAddr,
    /// 用户写的原始网段字符串（trim 后），只用于日志与错误文案。
    subnet_raw: String,
    /// 与网关一起在这里构造：`--check` 与真正启动走同一个池，保证网关
    /// 预留规则不会一边校验一边漏掉。
    pool: IpPool,
}

/// 服务端 `[vnet]` 配置的**唯一**校验入口。
///
/// `VnetHub::from_config`（真正启动）与 [`validate_config`]（`--check` 预检）
/// 都走这里，所以缺 subnet、subnet 非法/太小、gateway 非法/不在网段/是网络号
/// 或广播地址、MTU 越界这几类错误在两个入口必然给出完全相同的结果与文案，
/// 不会一边放行一边拒绝。
///
/// 调用方负责先判断 `vnet_listen_port()`：没启用 VirtualNet 时启动根本不会
/// 读 `[vnet]`，预检也不该拿一段未启用的配置误报。
fn parse_config(cfg: &ServerConfig) -> Result<VnetSettings> {
    let subnet_s = cfg.vnet.subnet.trim();
    if subnet_s.is_empty() {
        anyhow::bail!(
            "启用了 vnet_port 就必须配 [vnet] subnet（形如 subnet = \"100.64.0.0/24\"）——\
             地址池没法凭空猜"
        );
    }
    let subnet = Subnet::parse(subnet_s)?;
    if subnet.size() < 4 {
        anyhow::bail!("[vnet] subnet 太小（{subnet_s}），至少要能放下网关和几个客户端");
    }
    let gateway = if cfg.vnet.gateway.trim().is_empty() {
        // 网关默认取网段里第一个可用地址（IPv4 是 .1，IPv6 是 ::1）
        subnet
            .nth(1)
            .ok_or_else(|| anyhow::anyhow!("网段 {subnet_s} 里取不出网关地址"))?
    } else {
        let (gw, _prefix) = vnet::parse_ip_spec(&cfg.vnet.gateway)
            .with_context(|| format!("[vnet] gateway 非法：{}", cfg.vnet.gateway))?;
        if !subnet.contains(gw) {
            anyhow::bail!("[vnet] gateway {gw} 不在网段 {subnet_s} 里");
        }
        if !subnet.is_host(gw) {
            anyhow::bail!(
                "[vnet] gateway {gw} 必须是 {subnet_s} 内的可用主机地址（不能是网络号或广播地址）"
            );
        }
        gw
    };
    // 与 `VirtualNetConfig::validate` 的 MTU 范围同口径。早先 `from_config`
    // 漏了这一项，会接受 mtu=0 或超大值并原样下发给客户端。
    if cfg.vnet.mtu < 576 || cfg.vnet.mtu > 65535 {
        anyhow::bail!("[vnet] mtu 应在 576..=65535，收到 {}", cfg.vnet.mtu);
    }
    // 地址池永久保留网关（自定义网关可能在最高位，例如 `.254`）。
    // 解析阶段的 `subnet.size() < 4` 与 `is_host(gateway)` 已保证这里不会失败；
    // 仍用 `?` 走同一条构造路径，`--check` 也顺带验证一遍"至少剩一个客户端地址"。
    let pool = IpPool::new(subnet, gateway).map_err(|e| anyhow::anyhow!("[vnet] {e}"))?;
    Ok(VnetSettings {
        subnet,
        gateway,
        subnet_raw: subnet_s.to_string(),
        pool,
    })
}

/// `--check` 预检入口：与启动路径的 [`VnetHub::from_config`] 共用 [`parse_config`]，
/// 保证预检放行的 `[vnet]` 配置在启动时也不会被拒绝（反之亦然）。
///
/// 只在 `cfg.vnet_listen_port().is_some()` 时调用；未启用 VirtualNet 时
/// 启动完全不看 `[vnet]`。
pub fn validate_config(cfg: &ServerConfig) -> Result<()> {
    let _ = parse_config(cfg)?;
    Ok(())
}

impl VnetHub {
    /// 从服务端配置构造。**配置写错就在启动时报错**，而不是等第一个客户端连上来。
    pub fn from_config(cfg: &ServerConfig) -> Result<Self> {
        let VnetSettings {
            subnet,
            gateway,
            subnet_raw,
            pool,
        } = parse_config(cfg)?;

        info!(
            network = %cfg.vnet.network,
            subnet = %subnet_raw,
            %gateway,
            mtu = cfg.vnet.mtu,
            "VirtualNet 已启用"
        );

        Ok(Self {
            inner: RwLock::new(HubInner {
                network: cfg.vnet.network.clone(),
                subnet,
                gateway,
                mtu: cfg.vnet.mtu,
                pool,
                routes: Switch::new(),
                sinks: HashMap::new(),
                owners: HashMap::new(),
                next_generation: 0,
            }),
            dropped_unroutable: AtomicU64::new(0),
            dropped_full: AtomicU64::new(0),
            dropped_spoofed: AtomicU64::new(0),
        })
    }

    /// 客户端加入。`want` 为 `None` 表示由服务端分配。
    ///
    /// `client` 参数是 [`SessionKey`] 而不是 `&str` ——
    ///   加入、路由、离开三处**必须用同一个键**，用类型把它锁住。
    pub fn join(
        &self,
        client: &SessionKey,
        want: Option<IpAddr>,
        sink: mpsc::Sender<Vec<u8>>,
    ) -> Result<Joined> {
        let mut g = self.inner.write().unwrap_or_else(|e| e.into_inner());
        let client = client.as_str();

        // 同一个 client_id 重连（上一次的连接可能还没死透）：先把旧的清掉。
        // 不清的话 `routes` 里会留着指向旧连接的条目，包全打进黑洞。
        if g.sinks.contains_key(client) {
            debug!(%client, "同一个客户端重复加入，先清掉旧登记");
            Self::leave_locked(&mut g, client);
        }

        let ip = match want {
            Some(w) => {
                if !g.subnet.contains(w) {
                    anyhow::bail!("请求的地址 {w} 不在虚拟网段 {} 内", g.subnet);
                }
                if !g.subnet.is_host(w) {
                    anyhow::bail!("{w} 是网络号或广播地址，不能分配给客户端");
                }
                if w == g.gateway {
                    anyhow::bail!("{w} 是网关地址，不能分配给客户端");
                }
                if !g.pool.claim(client, w) {
                    anyhow::bail!("地址 {w} 已被占用");
                }
                w
            }
            None => g
                .pool
                .acquire(client)
                .ok_or_else(|| anyhow::anyhow!("虚拟网段 {} 的地址已用完", g.subnet))?,
        };

        let net = g.network.clone();
        if let Some(old) = g.routes.register(&net, ip, client) {
            if old != client {
                warn!(%ip, old = %old, new = %client, "两个客户端抢同一个虚拟 IP，旧路由被顶掉");
            }
        }
        g.sinks.insert(client.to_string(), sink);
        let generation = g.next_generation.wrapping_add(1);
        g.next_generation = generation;
        g.owners.insert(client.to_string(), generation);

        Ok(Joined {
            ip,
            subnet: g.subnet,
            gateway: g.gateway,
            mtu: g.mtu,
            generation,
        })
    }

    /// 客户端离开：路由与地址**一起**回收。
    ///
    /// 这是无条件清理，主要给测试和显式管理用。连接生命周期请用
    /// [`JoinGuard`]：它只会清理**自己那一代**登记。
    pub fn leave(&self, client: &SessionKey) {
        let mut g = self.inner.write().unwrap_or_else(|e| e.into_inner());
        Self::leave_locked(&mut g, client.as_str());
    }

    /// 只有当前登记仍然是 `generation` 时才清理。
    ///
    /// 旧连接的 `JoinGuard` 可能在新连接完成登记之后才 Drop；如果按 id
    /// 无条件删，就会把新连接的路由、租约和 sink 一起删掉。官方 frp
    /// v0.71.1 的 VNet 修复就是要求"清理必须属于当前 owner"。
    fn leave_if_current(&self, client: &SessionKey, generation: u64) {
        let mut g = self.inner.write().unwrap_or_else(|e| e.into_inner());
        if g.owners.get(client.as_str()).copied() != Some(generation) {
            debug!(%client, generation, "旧 VNet 会话的清理晚到，跳过（当前登记已属于新连接）");
            return;
        }
        Self::leave_locked(&mut g, client.as_str());
    }

    fn leave_locked(g: &mut HubInner, client: &str) {
        g.routes.unregister(&g.network, client);
        g.pool.release(client);
        g.sinks.remove(client);
        g.owners.remove(client);
    }

    /// 处理一个从 `from` 客户端收到的 IP 报文：按目的地址转发。
    ///
    /// 返回 `true` 表示包被投出去了（发给了别人或由网关应答），
    /// `false` 表示丢弃（查不到人 / 解析失败）。
    ///
    /// **必须校验源地址**。
    ///
    /// 原先本函数**只读 `h.dst`，从不读 `h.src`**（全文件 `src` 只出现在
    /// 一处测试断言里）。注册层抢地址是拦住的，但转发层不校验 ⇒
    /// 成员 A 可以发出 `src = 其他成员` 甚至 `src = 网关` 的包，而 B 照收。
    ///
    /// 影响：VNet 里**没有任何可信的源身份** —— 可以冒充别人发起连接，
    /// 也可以让受害者以为流量来自网关。VNet 本来就没有 ACL，
    /// 源地址就是唯一的"身份"，不校验等于身份可以自由伪造。
    ///
    /// 实弹：`tmp/f4_vnet_spoof.py`（对照组：注册层抢地址是拦住的）。
    ///
    /// 参数改成 [`SessionKey`]，
    /// **从类型上杜绝**"把显示名传进来"。
    ///
    /// # 为什么需要类型而不只是改对实参
    ///
    /// C-1 的成因是：身份建立用 `session_key`（`"{client}-{run_id}"`），
    /// 而转发时传了 `reg.client`（**显示名**）。
    /// 两者都是 `String`，**传错了编译器不会拦** —— 实测每一个包都被判成
    /// "冒充"并丢弃（连客户端自己的地址都判冒充），
    /// 且 `dropped_spoofed` 这个"有人在冒充"的唯一信号被彻底污染。
    ///
    /// 本项目连续多轮的模式是"**防线写对了，但没铺满**"，
    /// 治本方向一直是"把同一判定收敛成唯一来源，并让漏掉变得**不可能**
    /// （类型层面的约束，而不是靠调用方记得）"。
    /// 这里就照这个思路做：**显示名与会话键是两种不同的类型**，
    /// 想把 `reg.client` 传进来会直接编译失败。
    ///
    /// 成员 A 可以发出 `src = 其他成员` 甚至 `src = 网关` 的包，而 B 照收。
    ///
    /// 影响：VNet 里**没有任何可信的源身份** —— 可以冒充别人发起连接，
    /// 也可以让受害者以为流量来自网关。VNet 本来就没有 ACL，
    /// 源地址就是唯一的"身份"，不校验等于身份可以自由伪造。
    ///
    /// 实弹：`tmp/f4_vnet_spoof.py`（对照组：注册层抢地址是拦住的）。
    fn route(&self, from: &SessionKey, pkt: &[u8]) -> bool {
        let from = from.as_str();
        let Some(h) = vnet::parse_ip(pkt) else {
            // 版本号不是 4/6 的畸形包。**静默丢弃**而不是回 ICMP unreachable：
            // 我们不是路由器，装作会发 ICMP 只会让人以为链路有问题。
            return false;
        };
        // 只拿读锁：校验 + 查表 + 取出（clone 的）发送端。
        // `pkt.to_vec()` 与 `try_send` 一律放到放锁之后做 —— 队列满时
        // 它们可能触发调度/阻塞，不能拖住整台交换机的登记变更。
        let g = self.inner.read().unwrap_or_else(|e| e.into_inner());

        // IPv6 DAD（重复地址检测）：客户端在地址生效前会发源地址为 `::` 的
        // Neighbor Solicitation。`::` 不属于任何已登记地址，但那是正常的
        // 协议行为，不能算成源地址冒充（否则每台 IPv6 客户端上线都会让
        // dropped_spoofed 假增）；也不该路由，静默丢弃即可。
        if h.src.is_unspecified() {
            return false;
        }

        // ⓪ 源地址校验（F4）：`h.src` 必须是 `from` **自己**的地址之一。
        //
        // 为什么是"属于自己"而不是"等于某个固定值"：一个客户端可以注册
        // 多个 IP（`Switch` 按 ip → client 存，反向索引返回一个人的全部
        // 地址），多网卡场景下源地址可以是其中任意一个。
        //
        // 用 `contains_ip`（O(1) 反向索引）而不是旧的 `ips_of().contains()`
        // （O(peers) 扫全表 + 每次分配/排序一个 `Vec`）—— 这是每个包都要
        // 走的路径。
        //
        // 不需要给网关开例外：网关自己回的 ICMP 回复走 `deliver`，
        // 不经过这条路径。
        if !g.routes.contains_ip(&g.network, from, h.src) {
            self.dropped_spoofed.fetch_add(1, Ordering::Relaxed);
            debug!(
                from = %from,
                src = %h.src,
                "虚拟网络源地址不属于发送者，丢弃（防冒充）"
            );
            return false;
        }

        // ① 网关自己（服务端）：只应答 ICMP echo，TCP/UDP 丢弃
        if h.dst == g.gateway {
            // IPv4：ICMP echo；IPv6：ICMPv6 echo 或发给网关的 Neighbor
            // Solicitation（否则客户端解析不出网关的邻居项，第一个 ping 就
            // 会停在 Address unreachable）。
            let reply = vnet::icmp_echo_reply(pkt)
                .or_else(|| vnet::icmpv6_neighbor_advertisement(pkt, g.gateway));
            drop(g);
            return match reply {
                Some(reply) => self.deliver(from, &reply),
                None => false,
            };
        }

        // IPv6 邻居发现：NS 的目的地址通常是 solicited-node 组播（不是网关
        // 单播），所以要在广播/单播前按 target 识别并回 Neighbor Advertisement。
        // target 是网关（网关解析）或任一已登记成员（代理邻居发现，给对 on-link
        // 同伴做 ND 的客户端用）时都应答。
        if h.dst.is_ipv6() {
            if let Some(target) = vnet::icmpv6_neighbor_solicitation_target(pkt) {
                let target_ip = IpAddr::V6(target);
                let known =
                    target_ip == g.gateway || g.routes.lookup(&g.network, target_ip).is_some();
                if known {
                    if let Some(reply) = vnet::icmpv6_neighbor_advertisement_for(pkt, target_ip) {
                        drop(g);
                        return self.deliver(from, &reply);
                    }
                }
            }
        }

        // ② IPv4 广播（255.255.255.255 或本网段广播地址）→ 泛洪给同网段的其他人。
        // IPv6 没有广播；组播/单播都按目的地址查路由。
        if g.subnet.is_broadcast(h.dst) {
            let targets: Vec<mpsc::Sender<Vec<u8>>> = g
                .sinks
                .iter()
                .filter(|(k, _)| k.as_str() != from)
                .map(|(_, tx)| tx.clone())
                .collect();
            drop(g);
            if targets.is_empty() {
                return false;
            }
            // 克隆好的发送端在锁外投递；`pkt.to_vec()` 也只在锁外做一次。
            // 最后一个目标直接拿走这份缓冲，省掉一次多余拷贝。
            let mut payload = pkt.to_vec();
            let last = targets.len() - 1;
            let mut any = false;
            for (i, tx) in targets.into_iter().enumerate() {
                let data = if i == last {
                    std::mem::take(&mut payload)
                } else {
                    payload.clone()
                };
                match tx.try_send(data) {
                    Ok(()) => any = true,
                    Err(_) => {
                        self.dropped_full.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            return any;
        }

        // ③ 单播：查路由表
        let tx = match g.routes.lookup(&g.network, h.dst) {
            Some(owner) => match g.sinks.get(owner) {
                Some(tx) => tx.clone(),
                None => {
                    // 路由表有、但信箱没了 —— 说明注销时清漏了一边。这条日志是那种
                    // "出现即代表有 bug"的日志，值得留着。
                    self.dropped_unroutable.fetch_add(1, Ordering::Relaxed);
                    warn!(dst = %h.dst, owner = %owner, "路由指向的客户端已不在线");
                    return false;
                }
            },
            None => {
                self.dropped_unroutable.fetch_add(1, Ordering::Relaxed);
                debug!(dst = %h.dst, "虚拟网络里没有这个地址，丢弃");
                return false;
            }
        };
        drop(g);
        match tx.try_send(pkt.to_vec()) {
            Ok(()) => true,
            Err(_) => {
                // 队列满：丢最合理（IP 网络本来就是尽力而为），不能阻塞发送方
                self.dropped_full.fetch_add(1, Ordering::Relaxed);
                false
            }
        }
    }

    /// 往某个客户端投一个包（网关应答走这条路）。
    fn deliver(&self, to: &str, pkt: &[u8]) -> bool {
        // 只在读锁里 clone 发送端，`to_vec` + `try_send` 放锁后做。
        let tx = {
            let g = self.inner.read().unwrap_or_else(|e| e.into_inner());
            g.sinks.get(to).cloned()
        };
        match tx {
            Some(tx) => match tx.try_send(pkt.to_vec()) {
                Ok(()) => true,
                Err(_) => {
                    self.dropped_full.fetch_add(1, Ordering::Relaxed);
                    false
                }
            },
            None => false,
        }
    }

    pub fn stats(&self) -> Option<VnetStats> {
        let g = self.inner.read().unwrap_or_else(|e| e.into_inner());
        Some(VnetStats {
            network: g.network.clone(),
            subnet: g.subnet.to_string(),
            gateway: g.gateway.to_string(),
            mtu: g.mtu,
            peers: g.sinks.len(),
            leased: g.pool.leased_count(),
            dropped_unroutable: self.dropped_unroutable.load(Ordering::Relaxed),
            dropped_full: self.dropped_full.load(Ordering::Relaxed),
            dropped_spoofed: self.dropped_spoofed.load(Ordering::Relaxed),
        })
    }

    /// 某个客户端分到的地址（测试与面板用）。
    pub fn address_of(&self, client: &str) -> Option<IpAddr> {
        let g = self.inner.read().unwrap_or_else(|e| e.into_inner());
        g.routes.ips_of(&g.network, client).into_iter().next()
    }

    /// 这个 hub 所属的虚拟网络名（来自 `[vnet] network`）。
    ///
    /// `serve_conn` 用它拒绝网络名不匹配的注册：服务端只有一个地址池 / 路由表，
    /// 不能让声明了其他网络名的客户端"悄悄"落进这个网络、与同名隔离的约定不符。
    pub fn network_name(&self) -> String {
        self.inner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .network
            .clone()
    }
}

impl std::fmt::Debug for VnetHub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "VnetHub{:?}", self.stats())
    }
}

// ---------------------------------------------------------------------------
// 监听循环
// ---------------------------------------------------------------------------

/// 在 `vnet_port` 上接受连接，直到进程退出。
///
/// 取 [`SecurityContext`] 走 `registry` 而不是启动时捕获一份：配置热重载会
/// **整体换掉**它（改 ACL / 改 token 不该要求重启），捕获一份就等于把热重载废了。
pub async fn run(listener: TcpListener, hub: Arc<VnetHub>, registry: Arc<Registry>) {
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                let hub = hub.clone();
                let sec = registry.security();
                tokio::spawn(async move {
                    if let Err(e) = serve_conn(stream, peer, hub, sec).await {
                        debug!(%peer, "VirtualNet 连接结束：{e:#}");
                    }
                });
            }
            Err(e) => {
                warn!("VirtualNet accept 失败：{e}");
                // accept 错误（EMFILE 之类）不能转死循环打日志
                tokio::time::sleep(std::time::Duration::from_millis(200)).await;
            }
        }
    }
}

/// 一条 VirtualNet 连接的双向帧转发：socket → 路由，以及 路由 → socket。
///
/// # 为什么两个方向必须并发
///
/// 旧实现在一个 `loop` 里先 `write_all` 再 `select!` 读：一旦对端不读、本端
/// socket 发送缓冲写满，任务就停在 `write_all` 上，连 socket 的读都不再 poll。
/// 若对端此刻也在 `write_all` 上等我们读，两边就互相等死（全双工批量流量下
/// 默认 socket 缓冲即可触发，且 relay 路径没有超时）。
///
/// 现在把两个方向做成两个独立的 future，由同一个 `tokio::select!` 并发 poll：
/// 写方向在 `write_all` 上等待时，读方向仍会继续收帧、继续 `route`。任一边以
/// EOF / 待发队列关闭 / 错误结束，`select!` 返回并丢弃另一个 future，两个
/// socket 半部一起关闭，与旧实现"读到 EOF 或队列关闭就结束会话"的语义一致。
///
/// * `pending` 是注册行之后 `buf` 里可能剩下的半帧/整帧，必须接着拆；
/// * `route` 在读循环里调用；`hub.route` 自身不阻塞（`try_send`），不会卡住
///   `select!` 的另一分支。
async fn relay_frames<R, W, F>(
    mut reader: R,
    mut writer: W,
    mut rx: mpsc::Receiver<Vec<u8>>,
    pending: &mut Vec<u8>,
    client: &str,
    mut route: F,
) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    F: FnMut(&[u8]),
{
    let reader_loop = async {
        let mut chunk = vec![0u8; 64 * 1024];
        loop {
            let n = reader.read(&mut chunk).await?;
            if n == 0 {
                debug!(client, "VirtualNet 对端关闭");
                return Ok::<(), anyhow::Error>(());
            }
            pending.extend_from_slice(&chunk[..n]);
            // 游标只借用 `pending`：整次 read 的全部帧处理完后只 `drain` 一次，
            // 不再每帧 `to_vec()` + `drain(..)`（旧实现是 O(批²) 搬运）。
            let consumed = {
                let mut frames = FrameCursor::new(pending.as_slice());
                while let Some(pkt) = frames.next_frame()? {
                    route(pkt);
                }
                frames.finish()
            };
            if consumed > 0 {
                pending.drain(..consumed);
            }
        }
    };

    let writer_loop = async {
        let mut write_buf: Vec<u8> = Vec::new();
        loop {
            // 先把待发队列里已经攒好的包一次性写出去
            while let Ok(pkt) = rx.try_recv() {
                // 直接追加到复用的 `write_buf`，不再为每帧 `encode_frame`
                // 分配一个临时 `Vec`。
                encode_frame_into(&mut write_buf, &pkt)?;
            }
            if write_buf.is_empty() {
                match rx.recv().await {
                    Some(pkt) => encode_frame_into(&mut write_buf, &pkt)?,
                    None => return Ok::<(), anyhow::Error>(()),
                }
                continue;
            }
            // 本次 write_all / flush 可以 Pending 很久（对端不读）；期间
            // reader_loop 仍由 select! 继续 poll，不会停下收包。
            writer.write_all(&write_buf).await?;
            writer.flush().await?;
            write_buf.clear();
        }
    };

    tokio::select! {
        res = reader_loop => res,
        res = writer_loop => res,
    }
}

/// 一条 VirtualNet 客户端连接的完整生命周期。
async fn serve_conn(
    mut stream: TcpStream,
    peer: SocketAddr,
    hub: Arc<VnetHub>,
    sec: Arc<SecurityContext>,
) -> Result<()> {
    stream.set_nodelay(true).ok();

    // ① IP 白/黑名单：与普通控制连接同一套，顺序也一样（最便宜的放前面）
    if let Err(reason) = sec.check_ip(peer.ip()) {
        warn!(%peer, "VirtualNet: IP 访问控制拒绝：{reason}");
        return Ok(());
    }

    // ② 读一行 JSON 注册报文
    let mut buf: Vec<u8> = Vec::with_capacity(512);
    let line = tokio::time::timeout(
        REGISTER_TIMEOUT,
        vnet::read_json_line(&mut stream, &mut buf, MAX_REGISTER_LINE),
    )
    .await
    .map_err(|_| anyhow::anyhow!("等待注册报文超时"))?
    .context("读取注册报文失败")?;
    let reg: VnetRegister = match VnetRegister::from_line(&line) {
        Ok(r) => r,
        Err(e) => {
            // 尽量把错误回给对方，否则客户端只能看到"连接被重置"
            let _ = write_resp(&mut stream, &VnetRegisterResp::denied(format!("{e:#}"))).await;
            anyhow::bail!("{e:#}");
        }
    };
    if reg.client.trim().is_empty() {
        let _ = write_resp(&mut stream, &VnetRegisterResp::denied("client 不能为空")).await;
        anyhow::bail!("注册报文缺少 client");
    }

    // ③ 认证：与普通控制连接**同一套凭证**（token / OIDC 都走这里）
    //
    // 这里把 OIDC 的 subject 绑定到 `reg.client`（VirtualNet 的会话标识），
    //   与普通控制连接绑定到 run_id 是同一个道理 —— 不能让"曾在别处登录过的
    //   subject"给本次注册背书。
    // OIDC subject binding 用服务端生成的一次性 key，不能拿客户端自报的
    // reg.client 当 key（会覆盖其他控制会话的 subject 绑定，且永不释放）。
    let auth_binding = format!("vnet-{}", nfrp_common::util::new_run_id());
    // 两阶段绑定：验签通过还不写 subjects 表，等 `hub.join` 成功（会话真正
    // 建立）后才 commit。地址非法 / join 失败等后续失败直接 drop pending，
    // 不会留下无人清理的孤儿绑定（注册 key 每次都是新的，旧代码会一直漏）。
    let (_, oidc_pending) = match sec.verify_login_pending(&reg.token, reg.timestamp, &auth_binding)
    {
        Ok(v) => v,
        Err(e) => {
            let _ = write_resp(&mut stream, &VnetRegisterResp::denied("认证失败")).await;
            // 审计里只写"失败"，不回显凭证，也不给攻击者更多信息
            sec.audit.record(
                crate::audit::AuditEvent::new(crate::audit::kind::VNET_JOIN, false)
                    .client(reg.client.clone())
                    .ip(peer.ip().to_string())
                    .detail(format!("{e:#}")),
            );
            anyhow::bail!("VirtualNet 认证失败：{e:#}");
        }
    };

    // 虚拟网络名隔离：服务端只有 `[vnet] network` 指定的一个地址池 / 路由表。
    // `reg.network` 原先只写日志，客户端写不同 network 仍会加入同一个 hub 并
    // 互通，与配置注释“不同名互相隔离”不符。这里显式拒绝不匹配的名字，
    // 宁可让配置错误在连接时立刻可见，也不静默混网。
    let hub_network = hub.network_name();
    if reg.network.trim() != hub_network.trim() {
        let msg = format!(
            "虚拟网络名不匹配：客户端请求 {:?}，服务端为 {:?}",
            reg.network, hub_network
        );
        let _ = write_resp(&mut stream, &VnetRegisterResp::denied(&msg)).await;
        anyhow::bail!("VirtualNet 注册被拒绝：{msg}");
    }

    // ④ 分配地址并登记路由
    let want: Option<IpAddr> = if reg.address.trim().is_empty() {
        None
    } else {
        let bare = reg.address.split('/').next().unwrap_or("").trim();
        match bare.parse::<IpAddr>() {
            Ok(ip) => Some(ip),
            Err(_) => {
                let _ = write_resp(
                    &mut stream,
                    &VnetRegisterResp::denied(format!("地址非法：{}", reg.address)),
                )
                .await;
                anyhow::bail!("注册地址非法：{}", reg.address);
            }
        }
    };
    let (tx, rx) = mpsc::channel::<Vec<u8>>(PEER_QUEUE);
    // **身份键不再用客户端自报的字符串**。
    //
    // # 问题
    //
    // `reg.client` 是**客户端自报**的任意非空字符串（上面只查了非空），
    // 而它被当作 `Hub` 的**唯一身份键**：
    //
    // * `Hub::join` 的第一件事就是 —— 如果这个键已存在，
    //   **先把旧的踢掉**（`leave_locked`，注释写着"同一个 client_id 重连"）；
    // * 它同时是 IP 池的 `claim` / `acquire` 的键、`routes` 的键、`sinks` 的键。
    //
    // ⇒ 攻击者只要用**别人的 client 名**注册，就能：
    //   ① 把对方**踢下线**（其 `sinks` 被移除、路由被撤）；
    //   ② 顶替对方的虚拟 IP（`routes.register` 会把旧路由顶掉并 warn）。
    //
    // # 为什么这仍然是 Low（如实说明，不夸大）
    //
    // 上面那道 `sec.verify_login(&reg.token, reg.timestamp, &reg.client)`
    // **要求通过认证**（token / OIDC）—— 未持凭据者进不来。
    // 所以这是"**已认证租户之间**可以互相打断"，
    // 在默认配置（无 RBAC、单一共享 token）下等价于"同一个信任域内的成员互扰"。
    // 定 Low 合适；但它确实是全仓**唯一**用客户端自报字段当身份键的地方
    // （其余身份键都绑定了连接身份或服务端生成值）。
    //
    // # 修法：会话键 = 服务端生成的随机值，`reg.client` 降级为**显示名**
    //
    // 这样"同名"不再等于"同一个身份"：两个客户端可以都叫 `laptop`，
    // 但它们拿到各自独立的会话键、各自独立的 IP，谁也踢不掉谁。
    //
    // 兼容性：`reg.client` 仍然照原样用于**日志与审计**，
    //   客户端侧看不到任何变化（响应里从来不含这个键）。
    //   代价是"同名重连时自动顶掉旧连接"这个便利没了 ——
    //   但那正是漏洞本身，去掉是对的；旧连接会由 `JoinGuard` / 读写超时回收。
    // 会话键用项目自己的随机 ID 生成器（`OsRng` 支撑，16 字节十六进制）。
    //   不引新依赖 —— `util::new_run_id()` 就是为这类场景写的。
    // 改用 [`SessionKey`] 类型。
    //   以前是裸 `String`，于是转发路径**误传了显示名**而编译器毫无反应
    //   ⇒ 每个包都被判成冒充。现在两者是不同类型，传错**编译不过**。
    let session_key = SessionKey::new_for(&reg.client);
    let joined = match hub.join(&session_key, want, tx) {
        Ok(j) => j,
        Err(e) => {
            let _ = write_resp(&mut stream, &VnetRegisterResp::denied(format!("{e:#}"))).await;
            anyhow::bail!("VirtualNet 加入失败：{e:#}");
        }
    };
    if let Some(pending) = oidc_pending {
        pending.commit();
    }

    // 五元组之外还要记 `_guard`：它 drop 时把路由与地址一起收回，
    // 无论下面是从正常路径返回还是 panic/取消，都不会漏。
    let _guard = JoinGuard {
        hub: hub.clone(),
        client: session_key.clone(),
        generation: joined.generation,
        security: sec.clone(),
        binding: auth_binding,
    };

    let resp = VnetRegisterResp {
        ok: true,
        error: String::new(),
        address: joined.ip.to_string(),
        subnet: joined.subnet.to_string(),
        gateway: joined.gateway.to_string(),
        mtu: joined.mtu,
    };
    write_resp(&mut stream, &resp).await?;
    info!(
        client = %reg.client,
        %peer,
        ip = %joined.ip,
        network = %reg.network,
        "VirtualNet 客户端已加入"
    );
    sec.audit.record(
        crate::audit::AuditEvent::new(crate::audit::kind::VNET_JOIN, true)
            .client(reg.client.clone())
            .ip(peer.ip().to_string())
            .detail(format!("ip={} network={}", joined.ip, reg.network)),
    );

    // ⑤ 转发主循环：读写两个方向并发推进（见 [`relay_frames`]）。
    //
    // 收：从 socket 读 → 拆帧 → 按目的地址转发（用 `session_key`，不是显示名）。
    // 发：自己的队列 → 封帧 → 写 socket。
    //
    // 写方向卡在 `write_all` 上（对端接收缓冲满）时，读方向仍会继续被 poll，
    // 不会出现"双方都在 write_all 上等对方读"的全双工死锁。
    let (reader, writer) = stream.into_split();
    relay_frames(reader, writer, rx, &mut buf, &reg.client, |pkt| {
        // 这里原先传的是 `&reg.client`（**显示名**），而身份建立时用的是
        // `session_key`（`"{client}-{run_id}"`）。`route()` 第一步是按
        // `session_key` 做源地址校验，而 `Switch::ips_of` 是精确匹配：传显示名
        // 会让 `ips_of` 恒空，**每个合法包都被判成冒充并丢弃**（实测见
        // `tmp/audit7/c/c03_vnet_key.py`）。安全姿态是 fail-closed，但 VNet
        // 转发整条失效、`dropped_spoofed` 告警也被噪音淹没。
        hub.route(&session_key, pkt);
    })
    .await
}

/// 确保客户端离开时一定被注销。
///
/// 持有的必须是 [`SessionKey`]（而不是裸 `String`）——
///   这样 `hub.leave()` 才能编译通过，同时保证**离开用的键与加入用的键同源**。
struct JoinGuard {
    hub: Arc<VnetHub>,
    client: SessionKey,
    generation: u64,
    security: Arc<crate::guard::SecurityContext>,
    binding: String,
}

impl Drop for JoinGuard {
    fn drop(&mut self) {
        self.hub.leave_if_current(&self.client, self.generation);
        self.security.forget_session(&self.binding);
        debug!(client = %self.client, "VirtualNet 客户端已离开，地址与路由已回收");
    }
}

async fn write_resp(stream: &mut TcpStream, resp: &VnetRegisterResp) -> Result<()> {
    stream.write_all(&resp.to_line()?).await?;
    stream.flush().await?;
    Ok(())
}

/// 服务端自己的 IP（在虚拟网络里）—— 面板展示用。
pub fn gateway_ip(cfg: &ServerConfig) -> Option<IpAddr> {
    let s = cfg.vnet.subnet.trim();
    if s.is_empty() {
        return None;
    }
    let sub = Subnet::parse(s).ok()?;
    if cfg.vnet.gateway.trim().is_empty() {
        return sub.nth(1);
    }
    cfg.vnet.gateway.split('/').next()?.trim().parse().ok()
}

/// 客户端用的：`[virtualNet] serverPort` 与 `vnet_port` 哪个都没写就没法连。
pub fn client_server_port(cfg: &nfrp_common::config::ClientConfig) -> Option<u16> {
    let p = cfg.virtual_net.server_port;
    (p != 0).then_some(p)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nfrp_common::vnet::{encode_frame, take_frame};
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::time::Duration;

    fn hub() -> VnetHub {
        hub_cfg("100.64.0.0/24", "", "default")
    }

    fn vnet_cfg(subnet: &str, gateway: &str, network: &str) -> ServerConfig {
        ServerConfig {
            vnet_port: Some(17020),
            vnet: nfrp_common::vnet::VirtualNetConfig {
                subnet: subnet.into(),
                gateway: gateway.into(),
                network: network.into(),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    fn hub_cfg(subnet: &str, gateway: &str, network: &str) -> VnetHub {
        VnetHub::from_config(&vnet_cfg(subnet, gateway, network)).unwrap()
    }

    fn sink() -> (mpsc::Sender<Vec<u8>>, mpsc::Receiver<Vec<u8>>) {
        mpsc::channel(16)
    }

    /// 测试里构造会话键。
    ///
    /// 用 `from_raw` 而不是 `new_for` —— 测试需要**可预测**的键
    /// （比如同一个名字要拿到同一个键来验证"重连清旧登记"）。
    /// 生产代码走 `new_for`（带随机后缀、保证唯一）。
    fn sk(name: &str) -> SessionKey {
        SessionKey::from_raw(name)
    }

    #[test]
    fn 默认配置不启用() {
        let cfg = ServerConfig::default();
        assert!(!cfg.vnet_enabled());
        assert!(cfg.vnet_listen_port().is_none());
    }

    #[test]
    fn 没配网段就报错而不是瞎猜() {
        let cfg = ServerConfig {
            vnet_port: Some(17020),
            ..Default::default()
        };
        let e = VnetHub::from_config(&cfg).unwrap_err().to_string();
        assert!(e.contains("subnet"), "{e}");
    }

    #[test]
    fn 网关默认取网段第一个可用地址() {
        let cfg = ServerConfig {
            vnet_port: Some(17020),
            vnet: nfrp_common::vnet::VirtualNetConfig {
                subnet: "10.10.0.0/24".into(),
                ..Default::default()
            },
            ..Default::default()
        };
        assert_eq!(gateway_ip(&cfg).unwrap(), Ipv4Addr::new(10, 10, 0, 1));
    }

    #[test]
    fn 加入后再离开_地址与路由都要回收() {
        let h = hub();
        let (tx, _rx) = sink();
        let j = h.join(&sk("a"), None, tx).unwrap();
        assert_eq!(h.address_of("a"), Some(j.ip));

        h.leave(&sk("a"));
        assert_eq!(h.address_of("a"), None, "路由必须清掉");
        // 释放之后同一个地址必须能被别人拿到，否则地址池会越用越少
        let (tx2, _rx2) = sink();
        let j2 = h.join(&sk("b"), Some(j.ip), tx2).unwrap();
        assert_eq!(j2.ip, j.ip, "释放过的地址应当可复用");
    }

    #[test]
    fn 同一客户端重连不会漏掉旧登记() {
        let h = hub();
        let (tx1, _rx1) = sink();
        let j1 = h.join(&sk("a"), None, tx1).unwrap();
        let (tx2, mut rx2) = sink();
        let j2 = h.join(&sk("a"), None, tx2).unwrap();
        assert_eq!(h.stats().unwrap().peers, 1, "同一个人不该占两个名额");
        assert_eq!(h.address_of("a"), Some(j2.ip));

        // 无论地址是否复用，**地址池不能漏**：这是这条用例真正要盯的东西。
        // （高→低分配 + 释放游标回退，所以这里通常确实会复用同一个地址。）
        assert_eq!(
            h.stats().unwrap().leased,
            1,
            "旧租约必须被回收，否则地址池越用越少（j1={}）",
            j1.ip
        );

        // 旧连接的信箱必须被清掉：往这个地址发包不能再进旧队列
        //
        // 发送者必须是一个**真的注册过、且拥有该源地址**
        //   的客户端 —— 源地址校验上线后，原来那个虚构的 `"someone"` 会被
        //   正确地拒掉（它不拥有 `100.64.0.200`）。这里改成让 s 真加入。
        let (txs, _rxs) = sink();
        let js = h.join(&sk("s"), None, txs).unwrap();
        let pkt = fake_udp(js.ip, j2.ip, b"x");
        assert!(h.route(&sk("s"), &pkt));
        assert_eq!(rx2.try_recv().unwrap(), pkt, "新连接必须能收到");
    }

    #[test]
    fn 点对点转发() {
        let h = hub();
        let (txa, mut rxa) = sink();
        let (txb, mut rxb) = sink();
        let ja = h.join(&sk("a"), None, txa).unwrap();
        let jb = h.join(&sk("b"), None, txb).unwrap();

        // a → b
        let pkt = fake_udp(ja.ip, jb.ip, b"hi");
        assert!(h.route(&sk("a"), &pkt));
        let got = rxb.try_recv().expect("b 应当收到包");
        assert_eq!(got, pkt);
        assert!(rxa.try_recv().is_err(), "不该回给自己");

        // b → a
        let pkt2 = fake_udp(jb.ip, ja.ip, b"yo");
        assert!(h.route(&sk("b"), &pkt2));
        assert_eq!(rxa.try_recv().unwrap(), pkt2);
    }

    #[test]
    fn 发往网关的_ping_由服务端自己回() {
        let h = hub();
        let (tx, mut rx) = sink();
        let j = h.join(&sk("a"), None, tx).unwrap();
        let gw = h.stats().unwrap().gateway.parse::<Ipv4Addr>().unwrap();

        let mut pkt = fake_udp(j.ip, gw, b"");
        pkt[9] = 1; // ICMP
        pkt[20] = 8; // echo request
        pkt.resize(28, 0);
        assert!(h.route(&sk("a"), &pkt), "网关应当把这个包收下并回包");

        let reply = rx.try_recv().expect("应当收到网关的应答");
        let hdr = vnet::parse_ipv4(&reply).unwrap();
        assert_eq!(hdr.src, gw);
        assert_eq!(hdr.dst, j.ip);
        assert_eq!(reply[20], 0, "必须是 Echo Reply");
    }

    /// Round 24 finding 2 回归：自定义网关放在 `100.64.0.254`（地址池最高位）
    /// 时，首台自动分配的客户端不能再拿到 `.254`。
    ///
    /// 修复前：`join(None)` 直接把网关发给客户端；随后 `route` 先判
    /// `dst == gateway`，去往该客户端的 TCP/UDP 单播全部被静默丢弃，而客户端
    /// 还能冒用网关源地址。
    #[test]
    fn round24_自定义网关_254_自动分配跳过且单播可达() {
        let h = hub_cfg("100.64.0.0/24", "100.64.0.254", "default");
        let gw: Ipv4Addr = "100.64.0.254".parse().unwrap();
        let (txa, mut rxa) = sink();
        let (txb, mut rxb) = sink();
        let ja = h.join(&sk("a"), None, txa).expect("第一台客户端加入");
        let jb = h.join(&sk("b"), None, txb).expect("第二台客户端加入");

        assert_ne!(ja.ip, gw, "第一台自动分配的客户端不能拿到网关地址");
        assert_eq!(
            ja.ip,
            "100.64.0.253".parse::<Ipv4Addr>().unwrap(),
            "网关 .254 被跳过后应从 .253 开始分配"
        );
        assert_ne!(jb.ip, gw, "后续自动分配同样不能拿到网关地址");

        // 单播到 ja：不能再被 `dst == gateway` 的分支吃掉。
        let pkt = fake_udp(jb.ip, ja.ip, b"unicast-to-a");
        assert!(h.route(&sk("b"), &pkt), "发往 ja 的单播必须正常投递");
        assert_eq!(rxa.try_recv().unwrap(), pkt);
        assert!(rxb.try_recv().is_err(), "单播不应回给发送者");

        // 网关自己仍由服务端应答。
        let mut ping = fake_udp(ja.ip, gw, b"");
        ping[9] = 1;
        ping[20] = 8;
        ping.resize(28, 0);
        assert!(h.route(&sk("a"), &ping), "网关 ping 仍应被应答");
        let reply = rxa.try_recv().expect("应收到网关 Echo Reply");
        let hdr = vnet::parse_ipv4(&reply).unwrap();
        assert_eq!(hdr.src, gw);
        assert_eq!(hdr.dst, ja.ip);

        // ja 不再拥有网关源地址：它冒用 gw 作为源地址必须被拒并计入 spoofed。
        let spoof = fake_udp(gw, jb.ip, b"i-am-gateway");
        assert!(!h.route(&sk("a"), &spoof), "客户端不得冒用自定义网关源地址");
        assert!(rxb.try_recv().is_err());
        assert_eq!(h.stats().unwrap().dropped_spoofed, 1);

        // 显式申请网关地址仍然被拒，且池里网关未被占用。
        let e = h
            .join(&sk("gw-client"), Some(gw.into()), sink().0)
            .expect_err("显式申请网关必须被拒")
            .to_string();
        assert!(e.contains("网关地址"), "{e}");
        let e = h
            .join(
                &sk("net-client"),
                Some("100.64.0.0".parse().unwrap()),
                sink().0,
            )
            .expect_err("显式申请网络号必须被拒")
            .to_string();
        assert!(e.contains("网络号或广播地址"), "{e}");
        assert_eq!(h.stats().unwrap().leased, 2, "失败的显式申请不能占租约");
    }

    /// 显式配置默认网关 `.1` 与留空时都要保留 `.1`，自动分配仍从 `.254` 开始。
    #[test]
    fn round24_默认与显式网关_1_均从高位开始分配() {
        for gateway in ["", "100.64.0.1"] {
            let h = hub_cfg("100.64.0.0/24", gateway, "default");
            let gw: Ipv4Addr = "100.64.0.1".parse().unwrap();
            let ja = h.join(&sk("a"), None, sink().0).unwrap();
            assert_ne!(ja.ip, gw, "gateway={gateway:?}: 不得把 .1 分给客户端");
            assert_eq!(
                ja.ip,
                "100.64.0.254".parse::<Ipv4Addr>().unwrap(),
                "gateway={gateway:?}: 网关不占高位时仍从 .254 开始"
            );
        }
    }

    /// 小网段 `/30`：默认网关 `.1` 时唯一客户端地址是 `.2`；自定义网关 `.2`
    /// 时唯一客户端地址是 `.1`；第二台客户端得到明确耗尽错误，不会发出网关。
    #[test]
    fn round24_小网段_30_尊重网关预留并正确耗尽() {
        let h = hub_cfg("100.64.0.0/30", "", "default");
        let ja = h
            .join(&sk("a"), None, sink().0)
            .expect("/30 应还能放一个客户端");
        assert_eq!(ja.ip, "100.64.0.2".parse::<Ipv4Addr>().unwrap());
        assert_ne!(ja.ip, ja.gateway);
        let e = h
            .join(&sk("b"), None, sink().0)
            .expect_err("/30 第二台客户端应报地址耗尽")
            .to_string();
        assert!(e.contains("地址已用完"), "{e}");

        let h = hub_cfg("100.64.0.0/30", "100.64.0.2", "default");
        let ja = h.join(&sk("a"), None, sink().0).unwrap();
        assert_eq!(
            ja.ip,
            "100.64.0.1".parse::<Ipv4Addr>().unwrap(),
            "网关占 .2 时客户端应拿 .1"
        );
        assert_ne!(ja.ip, ja.gateway);
        assert!(h.join(&sk("b"), None, sink().0).is_err());
    }

    /// 网关必须是网段内的可用主机：网络号/广播地址不能当网关；`/31` 太小。
    /// `parse_config` 与 `--check` 必须同口径（这里直接比两条路径的错误文案）。
    #[test]
    fn round24_网关不能是网络号或广播地址且小网段被拒() {
        for (subnet, gateway) in [
            ("100.64.0.0/24", "100.64.0.0"),
            ("100.64.0.0/24", "100.64.0.255"),
            ("100.64.0.0/30", "100.64.0.0"),
            ("100.64.0.0/30", "100.64.0.3"),
        ] {
            let cfg = vnet_cfg(subnet, gateway, "default");
            let e = VnetHub::from_config(&cfg)
                .expect_err("网络号/广播不能当网关")
                .to_string();
            assert!(
                e.contains("gateway") && e.contains("网络号或广播地址"),
                "{e}"
            );
            let check = validate_config(&cfg).expect_err("--check 也应拒绝");
            assert_eq!(
                format!("{check:#}"),
                format!("{:#}", VnetHub::from_config(&cfg).unwrap_err()),
                "预检与启动必须给出同一条错误"
            );
        }
        let e = VnetHub::from_config(&vnet_cfg("100.64.0.0/31", "", "default"))
            .expect_err("/31 太小")
            .to_string();
        assert!(e.contains("subnet 太小"), "{e}");
        assert!(validate_config(&vnet_cfg("100.64.0.0/31", "", "default")).is_err());
    }

    #[test]
    fn 查不到目的地址就丢弃并计数() {
        let h = hub();
        let (tx, _rx) = sink();
        let j = h.join(&sk("a"), None, tx).unwrap();
        let pkt = fake_udp(j.ip, Ipv4Addr::new(100, 64, 0, 99), b"x");
        assert!(!h.route(&sk("a"), &pkt));
        assert_eq!(h.stats().unwrap().dropped_unroutable, 1);
    }

    // ------------------------------------------------------------------
    // IPv6：配置 / 地址池 / 网关 / 邻居发现 / 路由
    // ------------------------------------------------------------------

    #[test]
    fn ipv6_服务端配置与默认网关() {
        let cfg = vnet_cfg("fd00:1::/64", "", "default");
        let h = VnetHub::from_config(&cfg).expect("IPv6 网段应能构造 hub");
        let st = h.stats().unwrap();
        assert_eq!(st.subnet, "fd00:1::/64");
        assert_eq!(st.gateway, "fd00:1::1", "IPv6 默认网关取网段第一个可用地址");
        assert_eq!(
            gateway_ip(&cfg),
            Some("fd00:1::1".parse::<IpAddr>().unwrap())
        );
        assert!(validate_config(&cfg).is_ok());

        // 自定义高位网关：::ffff 不能被自动分配出去。
        let cfg = vnet_cfg("fd00:1::/64", "fd00:1::ffff", "default");
        let h = VnetHub::from_config(&cfg).unwrap();
        assert_eq!(h.stats().unwrap().gateway, "fd00:1::ffff");
        let j = h.join(&sk("a"), None, sink().0).unwrap();
        assert_eq!(j.gateway, "fd00:1::ffff".parse::<IpAddr>().unwrap());
        assert_ne!(j.ip, j.gateway);
        // 网关不在 ::1 时，::1 是可分配的普通地址，自动分配从它开始。
        assert_eq!(j.ip, "fd00:1::1".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn ipv6_非法网关与过小网段被拒且预检同口径() {
        for (subnet, gateway) in [
            ("fd00:1::/64", "fd00:1::"),
            ("fd00:1::/64", "fd00:2::1"),
            ("fd00:1::/126", "fd00:1::"),
            ("fd00:1::/126", "fd00:1::4"),
        ] {
            let cfg = vnet_cfg(subnet, gateway, "default");
            let err = VnetHub::from_config(&cfg)
                .expect_err("网络号/广播/网段外地址不能当网关")
                .to_string();
            assert!(err.contains("gateway"), "{err}");
            let check = validate_config(&cfg).expect_err("--check 也应拒绝");
            assert_eq!(
                format!("{check:#}"),
                format!("{:#}", VnetHub::from_config(&cfg).unwrap_err()),
                "预检与启动必须给出同一条错误"
            );
        }
        // /127 只有网络号 + 一个主机位，放不下网关和客户端。
        let e = VnetHub::from_config(&vnet_cfg("fd00:1::/127", "", "default"))
            .expect_err("/127 太小")
            .to_string();
        assert!(e.contains("subnet 太小"), "{e}");
        // IPv4 地址不能配进 IPv6 网段。
        let e = VnetHub::from_config(&vnet_cfg("fd00:1::/64", "100.64.0.1", "default"))
            .expect_err("地址族不同的网关必须被拒")
            .to_string();
        assert!(e.contains("gateway"), "{e}");
    }

    #[test]
    fn ipv6_显式申请_重复占用与网段边界() {
        let h = hub_cfg("fd00:1::/64", "", "default");
        let e = h
            .join(&sk("gw"), Some("fd00:1::1".parse().unwrap()), sink().0)
            .expect_err("显式申请网关必须被拒")
            .to_string();
        assert!(e.contains("网关地址"), "{e}");
        let e = h
            .join(&sk("net"), Some("fd00:1::".parse().unwrap()), sink().0)
            .expect_err("显式申请网络号必须被拒")
            .to_string();
        assert!(e.contains("网络号或广播地址"), "{e}");
        let e = h
            .join(&sk("out"), Some("fd00:2::2".parse().unwrap()), sink().0)
            .expect_err("网段外地址必须被拒")
            .to_string();
        assert!(e.contains("不在虚拟网段"), "{e}");
        assert_eq!(h.stats().unwrap().leased, 0, "失败申请不能占租约");

        let j = h
            .join(&sk("static"), Some("fd00:1::42".parse().unwrap()), sink().0)
            .expect("静态 IPv6 地址应可申请");
        assert_eq!(j.ip, "fd00:1::42".parse::<IpAddr>().unwrap());
        let e = h
            .join(&sk("dup"), Some("fd00:1::42".parse().unwrap()), sink().0)
            .expect_err("已被占用的地址必须被拒")
            .to_string();
        assert!(e.contains("已被占用"), "{e}");
    }

    #[test]
    fn ipv6_点对点转发_源校验_网关回_ping() {
        let h = hub_cfg("fd00:1::/64", "", "default");
        let (txa, mut rxa) = sink();
        let (txb, mut rxb) = sink();
        let ja = h.join(&sk("a"), None, txa).unwrap();
        let jb = h.join(&sk("b"), None, txb).unwrap();
        assert_eq!(ja.ip, "fd00:1::2".parse::<IpAddr>().unwrap());
        assert_eq!(jb.ip, "fd00:1::3".parse::<IpAddr>().unwrap());
        assert_eq!(ja.gateway, "fd00:1::1".parse::<IpAddr>().unwrap());
        assert_eq!(ja.subnet.to_string(), "fd00:1::/64");
        let gw6 = as_v6(ja.gateway);
        let a6 = as_v6(ja.ip);
        let b6 = as_v6(jb.ip);

        // a → b 单播；IPv6 目的地址按完整 128 位查表。
        let pkt = fake_udp(ja.ip, jb.ip, b"hi-v6");
        assert!(h.route(&sk("a"), &pkt), "IPv6 单播应能路由");
        assert_eq!(rxb.try_recv().unwrap(), pkt);
        assert!(rxa.try_recv().is_err(), "不该回给自己");

        // b → a 单播。
        let pkt2 = fake_udp(jb.ip, ja.ip, b"yo-v6");
        assert!(h.route(&sk("b"), &pkt2));
        assert_eq!(rxa.try_recv().unwrap(), pkt2);

        // 源地址属于别人 → 判冒充并丢弃。
        let spoof = fake_udp(jb.ip, ja.ip, b"spoof-v6");
        assert!(!h.route(&sk("a"), &spoof), "IPv6 源地址冒充必须被拦");
        assert!(rxa.try_recv().is_err());
        assert_eq!(h.stats().unwrap().dropped_spoofed, 1);

        // 源地址是网关 → 同样判冒充。
        let spoof_gw = fake_udp(gw6, b6, b"i-am-gw-v6");
        assert!(!h.route(&sk("a"), &spoof_gw));
        assert_eq!(h.stats().unwrap().dropped_spoofed, 2);

        // 不存在的目的地址 → 计入 dropped_unroutable。
        let nowhere = fake_udp(ja.ip, "fd00:1::99".parse::<IpAddr>().unwrap(), b"x");
        assert!(!h.route(&sk("a"), &nowhere));
        assert_eq!(h.stats().unwrap().dropped_unroutable, 1);

        // 发往网关的 ICMPv6 Echo Request 由服务端回应。
        let ping = fake_icmpv6_echo(a6, gw6, b"ping-v6");
        assert!(h.route(&sk("a"), &ping), "IPv6 网关应应答 echo request");
        let reply = rxa.try_recv().expect("应收到 ICMPv6 Echo Reply");
        let hdr = vnet::parse_ipv6(&reply).unwrap();
        assert_eq!(hdr.src, ja.gateway);
        assert_eq!(hdr.dst, ja.ip);
        assert_eq!(reply[40], 129, "必须是 ICMPv6 Echo Reply");
        assert_eq!(&reply[48..], &ping[48..], "载荷原样带回");
        assert_eq!(
            vnet::icmpv6_checksum(gw6, a6, &reply[40..]),
            0,
            "ICMPv6 伪头校验和必须正确"
        );
        // 发往网关的普通 UDP 仍被丢弃（不悄悄回 RST）。
        let udp_to_gw = fake_udp(ja.ip, ja.gateway, b"udp");
        assert!(!h.route(&sk("a"), &udp_to_gw));
    }

    #[test]
    fn ipv6_网关应答邻居发现且不误答别的目标() {
        let h = hub_cfg("fd00:1::/64", "", "default");
        let (txa, mut rxa) = sink();
        let ja = h.join(&sk("a"), None, txa).unwrap();
        let gw6 = as_v6(ja.gateway);
        let a6 = as_v6(ja.ip);
        let solicited_node: Ipv6Addr = "ff02::1:ff00:1".parse().unwrap();

        // 初始解析：NS 发到 solicited-node 组播，target = 网关。
        let ns = fake_icmpv6_ns(a6, solicited_node, gw6);
        assert!(h.route(&sk("a"), &ns), "发往网关的 NS 必须被处理");
        let na = rxa.try_recv().expect("应收到 Neighbor Advertisement");
        let hdr = vnet::parse_ipv6(&na).unwrap();
        assert_eq!(hdr.src, IpAddr::V6(gw6));
        assert_eq!(hdr.dst, IpAddr::V6(a6));
        assert_eq!(hdr.protocol, 58);
        assert_eq!(na[7], 255, "NA 的 Hop Limit 必须是 255");
        assert_eq!(na[40], 136);
        assert_eq!(
            u32::from_be_bytes(na[44..48].try_into().unwrap()),
            0x6000_0000,
            "flags 必须是 Solicited|Override"
        );
        assert_eq!(&na[48..64], &gw6.octets());
        assert_eq!(vnet::icmpv6_checksum(gw6, a6, &na[40..]), 0);

        // NUD：单播 NS（dst=网关）同样要回。
        let nud = fake_icmpv6_ns(a6, gw6, gw6);
        assert!(h.route(&sk("a"), &nud));
        assert!(rxa.try_recv().is_ok());

        // 对已登记同伴的 NS：服务端做代理邻居发现，用同伴地址回 NA，
        // 这样对 on-link 同伴做 ND 的客户端（如 Wintun）也能解析出邻居。
        let (txb, _rxb) = sink();
        let jb = h.join(&sk("b"), None, txb).unwrap();
        let b6 = as_v6(jb.ip);
        let ns_b = fake_icmpv6_ns(a6, "ff02::1:ff00:3".parse().unwrap(), b6);
        assert!(
            h.route(&sk("a"), &ns_b),
            "已登记同伴地址的 NS 应由服务端代理应答"
        );
        let na_b = rxa
            .try_recv()
            .expect("应收到同伴地址的 Neighbor Advertisement");
        let hdr_b = vnet::parse_ipv6(&na_b).unwrap();
        assert_eq!(hdr_b.src, IpAddr::V6(b6), "代理 NA 的源必须是同伴地址");
        assert_eq!(hdr_b.dst, IpAddr::V6(a6));
        assert_eq!(&na_b[48..64], &b6.octets());
        assert_eq!(vnet::icmpv6_checksum(b6, a6, &na_b[40..]), 0);

        // IPv6 DAD 探测（src=::）不算冒充、不路由，也不污染 dropped_spoofed。
        let dad = fake_icmpv6_ns(Ipv6Addr::UNSPECIFIED, "ff02::1:ff00:2".parse().unwrap(), a6);
        let spoof_before = h.stats().unwrap().dropped_spoofed;
        assert!(!h.route(&sk("a"), &dad), "DAD NS 不路由");
        assert_eq!(
            h.stats().unwrap().dropped_spoofed,
            spoof_before,
            "DAD 探测不算冒充"
        );

        // 未登记的 target：按普通组播查路失败。
        let other = fake_icmpv6_ns(a6, solicited_node, "fd00:1::99".parse().unwrap());
        assert!(!h.route(&sk("a"), &other));
        assert!(rxa.try_recv().is_err());
        assert_eq!(h.stats().unwrap().dropped_unroutable, 1);
    }

    #[test]
    fn 广播泛洪给其他所有人但不回自己() {
        let h = hub();
        let (txa, mut rxa) = sink();
        let (txb, mut rxb) = sink();
        let (txc, mut rxc) = sink();
        let ja = h.join(&sk("a"), None, txa).unwrap();
        h.join(&sk("b"), None, txb).unwrap();
        h.join(&sk("c"), None, txc).unwrap();

        let pkt = fake_udp(ja.ip, Ipv4Addr::BROADCAST, b"who");
        assert!(h.route(&sk("a"), &pkt));
        assert_eq!(rxb.try_recv().unwrap(), pkt);
        assert_eq!(rxc.try_recv().unwrap(), pkt);
        assert!(rxa.try_recv().is_err(), "广播不该回到发送者");
    }

    #[test]
    fn 畸形包被安全丢弃() {
        let h = hub();
        let (tx, _rx) = sink();
        h.join(&sk("a"), None, tx).unwrap();
        for bad in [&b""[..], &b"\x60"[..], &b"\x45"[..]] {
            assert!(!h.route(&sk("a"), bad), "畸形包必须被安全丢弃");
        }
    }

    // ------------------------------------------------------------------
    // 源地址伪造必须被拦
    // ------------------------------------------------------------------

    /// F4 核心回归：**冒充别人的源地址必须被丢弃**。
    ///
    /// 修复前 `route()` 只读 `h.dst`，A 可以发出 `src = B 的地址` 的包，
    /// 而 B 照收 —— VNet 里身份可以自由伪造。
    #[test]
    fn 冒充他人源地址必须被丢弃() {
        let h = hub();
        let (txa, mut rxa) = sink();
        let (txb, mut rxb) = sink();
        let ja = h.join(&sk("a"), None, txa).unwrap();
        let jb = h.join(&sk("b"), None, txb).unwrap();

        // A 伪造"源地址 = B"，发给 B
        let spoof = fake_udp(jb.ip, jb.ip, b"i-am-not-b");
        assert!(!h.route(&sk("a"), &spoof), "伪造成 B 的源地址必须被丢弃");
        assert!(
            rxb.try_recv().is_err(),
            "B 不该收到那条伪造包（这正是修复前会发生的事）"
        );
        assert_eq!(
            h.stats().unwrap().dropped_spoofed,
            1,
            "必须计入 dropped_spoofed（这是唯一的可观测信号）"
        );

        // 对照：A 用自己的地址发，必须正常送达
        let ok = fake_udp(ja.ip, jb.ip, b"from-a");
        assert!(h.route(&sk("a"), &ok), "用自己的源地址发应当正常转发");
        assert_eq!(rxb.try_recv().unwrap(), ok);

        // 确认没有误伤：合法那次不该增加 spoofed 计数
        assert_eq!(h.stats().unwrap().dropped_spoofed, 1);
        assert!(rxa.try_recv().is_err(), "不该回给自己");
    }

    /// 冒充**网关**的源地址同样必须被拒。
    #[test]
    fn 冒充网关源地址必须被丢弃() {
        let h = hub();
        let (txa, _rxa) = sink();
        let (txb, mut rxb) = sink();
        h.join(&sk("a"), None, txa).unwrap();
        let jb = h.join(&sk("b"), None, txb).unwrap();
        let gw = h.stats().unwrap().gateway.parse::<Ipv4Addr>().unwrap();

        let spoof = fake_udp(gw, jb.ip, b"i-am-gateway");
        assert!(!h.route(&sk("a"), &spoof), "冒称网关必须被丢弃");
        assert!(rxb.try_recv().is_err(), "B 不该以为这来自网关");
        assert_eq!(h.stats().unwrap().dropped_spoofed, 1);
    }

    /// 广播：源地址校验要照常生效（伪造的广播也要丢）。
    #[test]
    fn 伪造源地址的广播也要丢弃() {
        let h = hub();
        let (txa, _rxa) = sink();
        let (txb, mut rxb) = sink();
        let ja = h.join(&sk("a"), None, txa).unwrap();
        let jb = h.join(&sk("b"), None, txb).unwrap();

        // 伪造 B 的源地址去广播
        let spoof = fake_udp(jb.ip, Ipv4Addr::BROADCAST, b"spoofed-bcast");
        assert!(!h.route(&sk("a"), &spoof));
        assert!(rxb.try_recv().is_err(), "B 不该收到伪造来源的广播");
        assert_eq!(h.stats().unwrap().dropped_spoofed, 1);

        // 合法广播照常
        let ok = fake_udp(ja.ip, Ipv4Addr::BROADCAST, b"ok-bcast");
        assert!(h.route(&sk("a"), &ok));
        assert_eq!(rxb.try_recv().unwrap(), ok);
    }

    /// 造一个最小的合法 IPv4 / IPv6 UDP 报文（只要能解析出地址就够）。
    ///
    /// 传输层用 UDP(17)，但不计算 UDP 校验和 —— 服务端只读 IP 头地址。
    fn fake_udp(src: impl Into<IpAddr>, dst: impl Into<IpAddr>, payload: &[u8]) -> Vec<u8> {
        match (src.into(), dst.into()) {
            (IpAddr::V4(src), IpAddr::V4(dst)) => {
                let mut pkt = vec![0u8; 20];
                pkt[0] = 0x45;
                let total = (20 + 8 + payload.len()) as u16;
                pkt[2..4].copy_from_slice(&total.to_be_bytes());
                pkt[9] = 17;
                pkt[12..16].copy_from_slice(&src.octets());
                pkt[16..20].copy_from_slice(&dst.octets());
                pkt.extend_from_slice(&[0u8; 8]);
                pkt.extend_from_slice(payload);
                pkt
            }
            (IpAddr::V6(src), IpAddr::V6(dst)) => {
                let mut pkt = vec![0x60, 0, 0, 0];
                let payload_len = (8 + payload.len()) as u16;
                pkt.extend_from_slice(&payload_len.to_be_bytes());
                pkt.push(17); // Next Header: UDP
                pkt.push(64); // Hop Limit
                pkt.extend_from_slice(&src.octets());
                pkt.extend_from_slice(&dst.octets());
                pkt.extend_from_slice(&[0u8; 8]); // UDP 头（无校验和）
                pkt.extend_from_slice(payload);
                pkt
            }
            _ => panic!("fake_udp: 源/目的必须同为 IPv4 或同为 IPv6"),
        }
    }

    fn ipv6_packet(
        src: Ipv6Addr,
        dst: Ipv6Addr,
        next_header: u8,
        hop_limit: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut pkt = vec![0x60, 0, 0, 0];
        pkt.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        pkt.push(next_header);
        pkt.push(hop_limit);
        pkt.extend_from_slice(&src.octets());
        pkt.extend_from_slice(&dst.octets());
        pkt.extend_from_slice(payload);
        pkt
    }

    fn fake_icmpv6_echo(src: Ipv6Addr, dst: Ipv6Addr, payload: &[u8]) -> Vec<u8> {
        let mut icmp = vec![128, 0, 0, 0, 0, 1, 0, 1];
        icmp.extend_from_slice(payload);
        let sum = vnet::icmpv6_checksum(src, dst, &icmp);
        icmp[2..4].copy_from_slice(&sum.to_be_bytes());
        ipv6_packet(src, dst, 58, 64, &icmp)
    }

    fn fake_icmpv6_ns(src: Ipv6Addr, dst: Ipv6Addr, target: Ipv6Addr) -> Vec<u8> {
        let mut icmp = vec![135, 0, 0, 0, 0, 0, 0, 0];
        icmp.extend_from_slice(&target.octets());
        let sum = vnet::icmpv6_checksum(src, dst, &icmp);
        icmp[2..4].copy_from_slice(&sum.to_be_bytes());
        ipv6_packet(src, dst, 58, 255, &icmp)
    }

    fn as_v6(ip: IpAddr) -> Ipv6Addr {
        match ip {
            IpAddr::V6(v6) => v6,
            IpAddr::V4(v4) => panic!("期望 IPv6 地址，实际是 {v4}"),
        }
    }

    // ------------------------------------------------------------------
    // 身份键不得用客户端自报字符串
    // ------------------------------------------------------------------

    /// **同名会话必须是两个独立身份**，不能互相踢。
    ///
    /// 修复前 `reg.client` 直接当 `Hub` 的身份键，而 `Hub::join` 第一件事
    /// 就是"这个键已存在 ⇒ 先把旧的踢掉"（那段逻辑本意是处理重连）。
    /// ⇒ 攻击者用别人的 client 名注册即可把对方**踢下线并顶替其虚拟 IP**。
    ///
    /// 这里在 `Hub` 层面锁住不变量：**不同的 key 就是不同的成员**。
    /// 调用方（`handle_vnet`）负责把 `reg.client` 换成一个服务端生成的
    /// `session_key`（`reg.client` 只留作显示名）。
    #[test]
    fn 同名会话必须是独立身份() {
        let h = hub();
        let (tx1, _rx1) = sink();
        let (tx2, _rx2) = sink();

        // 模拟两个客户端都自报 "laptop"，但会话键不同（服务端生成）
        let key1 = SessionKey::new_for("laptop");
        let key2 = SessionKey::new_for("laptop");
        assert_ne!(key1, key2, "前置：两个会话键必须不同");

        let j1 = h.join(&key1, None, tx1).expect("第一个加入");
        let j2 = h.join(&key2, None, tx2).expect("第二个加入");

        assert_ne!(j1.ip, j2.ip, "同名但不同会话 ⇒ 必须拿到不同的 IP");
        // 关键：第二个加入**不能**把第一个挤掉 —— 两个会话都还在
        assert_eq!(
            h.address_of(key1.as_str()),
            Some(j1.ip),
            "后加入的同名会话不得踢掉先加入者（L12）"
        );
        assert_eq!(h.address_of(key2.as_str()), Some(j2.ip));
    }

    // ------------------------------------------------------------------
    // 转发路径必须用**会话键**，不能用显示名
    // ------------------------------------------------------------------

    /// **转发路径传的身份键必须与建立时一致（会话键），否则一切包都被判成冒充。**
    ///
    /// # 这个 bug 的形态（一行实参传错）
    ///
    /// `vnet.rs` 里建立身份用 `session_key = "{client}-{run_id}"`，
    /// 而转发时传的是 `reg.client`（**显示名**，没有 `-{run_id}` 后缀）。
    /// `route()` 第一步的源地址校验是**精确匹配**owner ⇒ 恒不匹配
    /// ⇒ 每个包都计入 `dropped_spoofed` 并丢弃。
    ///
    /// 实测（C 组 `c03_vnet_key.py`）：连客户端**自己**的地址都被判成冒充，
    /// 日志 `虚拟网络源地址不属于发送者，丢弃（防冒充） from=laptop src=100.64.0.254`。
    ///
    /// # 这条测试测什么（**两个层面，缺一不可**）
    ///
    /// 1. **功能**：用会话键路由时，A→B 的单播必须送达；
    /// 2. **指标**：**没有冒充流量时 `dropped_spoofed` 必须保持 0** ——
    ///    这一条才是 C-1 真正的判据。因为"转发通了"可以在指标依然失真的
    ///    情况下成立，而 `dropped_spoofed` 是"有人在冒充"的唯一信号，
    ///    它对合法包误增就等于告警失效。
    ///
    /// 另外**刻意用显示名反测一次**：证明"用错键确实会导致全部丢弃"，
    ///   这样如果将来有人把实参改回 `reg.client`，第 2 条断言会立刻变红。
    #[test]
    fn 转发必须用会话键而不是显示名() {
        let h = hub();
        let (tx_a, mut rx_a) = sink();
        let (tx_b, mut rx_b) = sink();

        // 两个客户端都自称 "laptop"（显示名相同），会话键不同
        let key_a = SessionKey::new_for("laptop");
        let key_b = SessionKey::new_for("laptop");
        let ja = h.join(&key_a, None, tx_a).expect("A 加入");
        let jb = h.join(&key_b, None, tx_b).expect("B 加入");

        let before = h.stats().unwrap().dropped_spoofed;

        // ---- ① 用**会话键**路由：A→B 单播必须送达，且不增加防冒充计数 ----
        let pkt = fake_udp(ja.ip, jb.ip, b"hello-b");
        let ok = h.route(&key_a, &pkt);
        assert!(
            ok,
            "用会话键路由合法包必须成功 —— 若这里失败，说明身份键又错配了（C-1）"
        );
        let got = rx_b.try_recv().ok();
        assert_eq!(
            got.as_deref(),
            Some(pkt.as_slice()),
            "B 必须收到 A 发来的单播（VNet 转发的核心功能）"
        );

        assert_eq!(
            h.stats().unwrap().dropped_spoofed,
            before,
            "★ 合法流量**不得**增加 dropped_spoofed —— 这个指标是'有人在冒充'的\
             唯一信号；对合法包误增会让真实告警淹没在噪音里（C-1 的第二重危害）"
        );

        // ---- ② 用**显示名**路由：必须失败并计入防冒充（证明判据有区分力）----
        //
        // 这一条是"把实参改回 reg.client"时的报警器：
        // 显示名不是任何 owner ⇒ 精确匹配失败 ⇒ 丢弃 + 计数。
        let pkt2 = fake_udp(ja.ip, jb.ip, b"hello-b2");
        let ok2 = h.route(&sk("laptop"), &pkt2);
        assert!(!ok2, "用**显示名**路由必须被拒 —— 这正是 C-1 修复前的情形");
        assert!(
            h.stats().unwrap().dropped_spoofed > before,
            "用错身份键时应当计入 dropped_spoofed（这正是线上观察到的现象）"
        );
        let _ = rx_a.try_recv();
    }

    /// 回归测试（对应官方 v0.71.1 的 VNet 路由清理）：
    /// **旧会话的 `JoinGuard` 晚于新会话触发时，只能回收自己的路由/租约。**
    ///
    /// 官方修复的形态是"replacement route 已注册，stale cleanup 按名字把它删了"。
    /// FrpX 的 owner 是 `"{client}-{run_id}"`，旧连接不可能删掉新连接的 key；
    /// 这条用例在 Hub 层锁住这个不变量，并确认旧租约不会把新租约一起释放。
    #[test]
    fn 旧会话清理不得回收新会话的路由() {
        let h = hub();
        let old = SessionKey::new_for("laptop");
        let new = SessionKey::new_for("laptop");
        let (tx_old, _rx_old) = sink();
        let (tx_new, _rx_new) = sink();

        let j_old = h.join(&old, None, tx_old).expect("旧会话加入");
        let j_new = h.join(&new, None, tx_new).expect("新会话加入");
        assert_ne!(j_old.ip, j_new.ip, "不同会话应当拿到不同地址");

        // 模拟旧连接晚到的 Drop：只清理旧 key
        h.leave(&old);

        assert_eq!(
            h.address_of(new.as_str()),
            Some(j_new.ip),
            "旧会话清理把新会话的路由删掉了"
        );
        assert_eq!(h.stats().unwrap().peers, 1);
        assert_eq!(h.stats().unwrap().leased, 1, "新会话的租约不能被旧清理释放");

        // 新会话仍然可用：自己发广播能被其他成员收到（这里先加一个成员）
        let (tx_peer, mut rx_peer) = sink();
        h.join(&SessionKey::new_for("peer"), None, tx_peer)
            .expect("peer 加入");
        let pkt = fake_udp(j_new.ip, Ipv4Addr::BROADCAST, b"still-alive");
        assert!(h.route(&new, &pkt), "新会话必须仍能转发");
        assert_eq!(rx_peer.try_recv().unwrap(), pkt);
    }

    /// 回归测试：即使**同一个会话键**发生了重连，旧 `JoinGuard` 晚到的
    /// Drop 也只能按代次跳过，不能把新登记一起删掉。
    ///
    /// 这比"服务端总是生成唯一 key"更硬一层：将来如果有人改成复用 key，
    /// 也不会退回官方那个"stale cleanup 删 replacement route"的黑洞。
    #[test]
    fn 同一会话键的旧_guard_不得删掉新登记() {
        let h = Arc::new(hub());
        let key = sk("laptop-same-key");
        let (tx1, _rx1) = sink();
        let (tx2, _rx2) = sink();

        let j1 = h.join(&key, None, tx1).expect("旧连接加入");
        let old_guard = JoinGuard {
            hub: h.clone(),
            client: key.clone(),
            generation: j1.generation,
            security: Arc::new(crate::guard::SecurityContext::default()),
            binding: String::new(),
        };

        let j2 = h.join(&key, None, tx2).expect("新连接接手");
        // 旧连接此刻才 Drop（网络延迟/调度都可能导致这种顺序）
        drop(old_guard);

        assert_eq!(
            h.address_of(key.as_str()),
            Some(j2.ip),
            "旧 Guard 把新连接的路由删掉了"
        );
        assert_eq!(h.stats().unwrap().peers, 1);
        assert_eq!(h.stats().unwrap().leased, 1, "新连接的租约不能丢");
    }

    /// 反向：**同一个会话键**重连时，仍然要清掉旧登记（原有行为，防回归）。
    ///
    /// 这条保证修 L12 时没把"重连自愈"一起弄坏。
    #[test]
    fn 同一会话键重连仍然清掉旧登记() {
        let h = hub();
        let key = SessionKey::from_raw("laptop-same-session");
        let (tx1, _rx1) = sink();
        let (tx2, _rx2) = sink();

        let j1 = h.join(&key, None, tx1).expect("首次加入");
        let j2 = h.join(&key, None, tx2).expect("重连");

        assert_eq!(j1.ip, j2.ip, "同一会话重连应拿回同一个 IP");
        assert_eq!(h.address_of(key.as_str()), Some(j2.ip));
        // 旧登记必须被清掉：只有一个成员
        assert_eq!(
            h.stats().map(|s| s.peers).unwrap_or(0),
            1,
            "旧登记必须被清掉，不能留两份"
        );
    }

    // ------------------------------------------------------------------
    // Round 11：RwLock + 反向索引后的归属一致性
    // ------------------------------------------------------------------

    /// 释放地址后，旧 owner 的源地址**立即**失去合法性；地址被新成员接手后
    /// 只认新 owner。反向索引若与正向表脱节，这里会放行冒充或错杀合法包。
    #[test]
    fn 地址释放与接手后源校验立即跟随反向索引() {
        let h = hub();
        let (txa, _rxa) = sink();
        let (txb, mut rxb) = sink();
        let ja = h.join(&sk("a"), None, txa).unwrap();
        let jb = h.join(&sk("b"), None, txb).unwrap();

        // A 离开后，它原来的地址不再属于它。
        h.leave(&sk("a"));
        let stale = fake_udp(ja.ip, jb.ip, b"stale");
        assert!(!h.route(&sk("a"), &stale), "已离开成员的源地址必须被拒");
        assert_eq!(h.stats().unwrap().dropped_spoofed, 1);
        assert!(rxb.try_recv().is_err());

        // C 接手这个地址：反向索引里只有 C。
        let (txc, mut rxc) = sink();
        let jc = h
            .join(&sk("c"), Some(ja.ip), txc)
            .expect("释放过的地址应当可复用");
        assert_eq!(jc.ip, ja.ip);
        {
            let g = h.inner.read().unwrap();
            assert!(g.routes.contains_ip(&g.network, "c", jc.ip));
            assert!(!g.routes.contains_ip(&g.network, "a", jc.ip));
            assert_eq!(g.routes.ips_of(&g.network, "c"), vec![jc.ip]);
            assert!(g.routes.ips_of(&g.network, "a").is_empty());
        }

        // C 用自己的源地址发正常；A 再冒用同一个地址仍被拒。
        let ok = fake_udp(jc.ip, jb.ip, b"new-owner");
        assert!(h.route(&sk("c"), &ok));
        assert_eq!(rxb.try_recv().unwrap(), ok);
        assert!(rxc.try_recv().is_err(), "不该回给自己");
        let still_stale = fake_udp(jc.ip, jb.ip, b"old-owner");
        assert!(!h.route(&sk("a"), &still_stale));
        assert_eq!(h.stats().unwrap().dropped_spoofed, 2);
        assert!(rxb.try_recv().is_err());
    }

    /// 同一会话键重连（replacement）后：新 sink 收到包，旧 sink 收不到；
    /// 反向索引只有新登记的一份，租约也不重复。
    #[test]
    fn 同一会话重连后旧_sink_收不到包且反向索引无残留() {
        let h = hub();
        let key = sk("replacement");
        let (tx1, mut rx1) = sink();
        let j1 = h.join(&key, None, tx1).expect("旧连接加入");
        let (tx2, mut rx2) = sink();
        let j2 = h.join(&key, None, tx2).expect("新连接接手");
        assert_eq!(j1.ip, j2.ip, "同一会话重连应拿回同一个地址");

        let (txp, _rxp) = sink();
        let jp = h.join(&sk("peer"), None, txp).unwrap();
        let pkt = fake_udp(jp.ip, j2.ip, b"to-new");
        assert!(h.route(&sk("peer"), &pkt), "新登记必须可路由");
        assert_eq!(rx2.try_recv().unwrap(), pkt, "新 sink 必须收到");
        assert!(rx1.try_recv().is_err(), "旧 sink 不能继续收到");

        {
            let g = h.inner.read().unwrap();
            assert!(g.routes.contains_ip(&g.network, key.as_str(), j2.ip));
            assert_eq!(g.routes.ips_of(&g.network, key.as_str()), vec![j2.ip]);
            assert_eq!(g.routes.len(&g.network), 2);
            assert_eq!(g.owners.get(key.as_str()).copied(), Some(j2.generation));
            assert!(g.owners.get(key.as_str()) != Some(&j1.generation));
        }
        assert_eq!(h.stats().unwrap().peers, 2);
        assert_eq!(h.stats().unwrap().leased, 2);

        // 清理后反向索引也不残留。
        h.leave(&key);
        {
            let g = h.inner.read().unwrap();
            assert!(!g.routes.contains_ip(&g.network, key.as_str(), j2.ip));
            assert!(g.routes.ips_of(&g.network, key.as_str()).is_empty());
            assert_eq!(g.routes.len(&g.network), 1);
        }
        assert_eq!(h.stats().unwrap().peers, 1);
        assert_eq!(h.stats().unwrap().leased, 1);
    }

    /// 下游队列满时：丢包并计入 `dropped_full`，且放锁后的 try_send 不会
    /// 影响别的成员或让计数器丢失。
    #[test]
    fn 队列满时丢弃并计入_dropped_full() {
        let h = hub();
        let (txa, _rxa) = sink();
        let (txb, mut rxb) = mpsc::channel(1);
        let (txc, mut rxc) = sink();
        let ja = h.join(&sk("a"), None, txa).unwrap();
        let jb = h.join(&sk("b"), None, txb).unwrap();
        let jc = h.join(&sk("c"), None, txc).unwrap();

        let p1 = fake_udp(ja.ip, jb.ip, b"first");
        let p2 = fake_udp(ja.ip, jb.ip, b"second");
        assert!(h.route(&sk("a"), &p1), "第一条应当入队成功");
        assert!(!h.route(&sk("a"), &p2), "队列满时必须丢弃而不是阻塞");
        assert_eq!(h.stats().unwrap().dropped_full, 1);
        assert_eq!(rxb.try_recv().unwrap(), p1);

        // 其他成员的队列不受影响。
        let p3 = fake_udp(ja.ip, jc.ip, b"other");
        assert!(h.route(&sk("a"), &p3));
        assert_eq!(rxc.try_recv().unwrap(), p3);
    }

    /// 回归（Round 21 extra x29-vnet）：写 socket 方向因对端不读而卡在 `write_all`
    /// 时，读方向仍必须继续收帧并 `route`；等对端开始读后待发包也要完整送达。
    ///
    /// 旧实现在一个 loop 里先 `write_all` 再 `select!`：对端不读时它停在
    /// `write_all` 上，连 socket 的读都不再 poll，于是对端同时在等我们读就会
    /// 全双工死锁。
    #[tokio::test]
    async fn relay_frames_写_socket_阻塞时仍继续读并路由() {
        // socket 侧只有 64 B 容量：预置的待发包一写就把对端接收缓冲塞满。
        let (sock, mut peer_sock) = tokio::io::duplex(64);
        let (reader, writer) = tokio::io::split(sock);
        let (tx, rx) = mpsc::channel::<Vec<u8>>(16);
        let expected_out: Vec<Vec<u8>> = (0..8)
            .map(|i| {
                fake_udp(
                    Ipv4Addr::new(100, 64, 0, 2),
                    Ipv4Addr::new(100, 64, 0, 3),
                    &vec![0x30 + i as u8; 1400],
                )
            })
            .collect();
        for p in &expected_out {
            tx.try_send(p.clone()).unwrap();
        }
        let (routed_tx, mut routed_rx) = mpsc::channel::<Vec<u8>>(16);
        let mut pending = Vec::new();
        let task = tokio::spawn(async move {
            relay_frames(reader, writer, rx, &mut pending, "test", move |pkt| {
                let _ = routed_tx.try_send(pkt.to_vec());
            })
            .await
        });

        // 等写方向确实卡住（8 个包 = 8 * (1400 + 4) B >> 64 B 缓冲）。
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(!task.is_finished(), "写方向应卡在 write_all 上");

        // 对端发来一个完整帧；即使写方向还卡着，读方向也必须把它路由出去。
        let inbound = fake_udp(
            Ipv4Addr::new(100, 64, 0, 3),
            Ipv4Addr::new(100, 64, 0, 2),
            b"while-write-blocked",
        );
        peer_sock
            .write_all(&encode_frame(&inbound).unwrap())
            .await
            .unwrap();
        let got = tokio::time::timeout(std::time::Duration::from_secs(2), routed_rx.recv())
            .await
            .expect("写 socket 阻塞时读方向仍应继续读并 route")
            .expect("route 通道应收到包");
        assert_eq!(got, inbound, "路由出去的包必须原样不变");

        // 现在开始读 socket：写方向的 8 个包必须按顺序、完整地送达。
        let mut wire = Vec::new();
        let mut buf = [0u8; 4096];
        let mut frames = Vec::new();
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while frames.len() < expected_out.len() {
                let n = peer_sock.read(&mut buf).await.unwrap();
                assert!(n > 0, "收到意外 EOF");
                wire.extend_from_slice(&buf[..n]);
                while let Some(pkt) = take_frame(&mut wire).unwrap() {
                    frames.push(pkt);
                }
            }
        })
        .await
        .expect("对端开始读后待发包应全部送达");
        assert_eq!(frames, expected_out);

        // 待发队列关闭（tx drop）后 relay 应正常结束。
        drop(tx);
        let res = tokio::time::timeout(std::time::Duration::from_secs(2), task)
            .await
            .expect("待发队列关闭后 relay_frames 应返回")
            .expect("relay 任务不能 panic");
        assert!(res.is_ok(), "正常关闭应返回 Ok：{:?}", res.err());
    }

    /// 回归（Round 21 extra x29-vnet）：对端关闭（sock 读方向 EOF）时，即使
    /// 写方向卡在 `write_all` 上也要及时结束会话，不能因为等对端读而看不到 EOF。
    #[tokio::test]
    async fn relay_frames_对端_eof_时取消阻塞的写并退出() {
        let (sock, mut peer_sock) = tokio::io::duplex(64);
        let (reader, writer) = tokio::io::split(sock);
        let (tx, rx) = mpsc::channel::<Vec<u8>>(16);
        for i in 0..4u8 {
            tx.try_send(fake_udp(
                Ipv4Addr::new(100, 64, 0, 2),
                Ipv4Addr::new(100, 64, 0, 3),
                &vec![0x60 + i; 1400],
            ))
            .unwrap();
        }
        let mut pending = Vec::new();
        let task = tokio::spawn(async move {
            relay_frames(reader, writer, rx, &mut pending, "test", |_pkt| {}).await
        });

        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(!task.is_finished(), "写方向应卡在 write_all 上");

        // 对端半关闭自己的写侧：本端读到 EOF。即使本端写方向还 Pending，
        // 也必须及时返回（旧实现会一直卡在 write_all 上）。
        peer_sock.shutdown().await.unwrap();

        let res = tokio::time::timeout(std::time::Duration::from_secs(2), task)
            .await
            .expect("对端 EOF 后 relay_frames 必须及时退出，不能被 write_all 卡住")
            .expect("relay 任务不能 panic");
        assert!(res.is_ok(), "正常 EOF 应返回 Ok：{:?}", res.err());
        drop(tx);
    }

    /// 本端读方向必须保留注册行之后 `buf` 里剩下的半帧（`pending`），并与后续
    /// 字节拼成完整帧后按原样路由；写方向把队列里的包按帧格式完整写出，队列
    /// 关闭后正常返回。
    #[tokio::test]
    async fn relay_frames_保留注册后残留半帧并正确编解码() {
        let (sock, mut peer_sock) = tokio::io::duplex(64 * 1024);
        let (reader, writer) = tokio::io::split(sock);
        let (tx, rx) = mpsc::channel::<Vec<u8>>(16);
        let outbound: Vec<Vec<u8>> = vec![
            fake_udp(
                Ipv4Addr::new(100, 64, 0, 2),
                Ipv4Addr::new(100, 64, 0, 3),
                b"outbound-1",
            ),
            fake_udp(
                Ipv4Addr::new(100, 64, 0, 2),
                Ipv4Addr::new(100, 64, 0, 3),
                b"outbound-2",
            ),
        ];
        for p in &outbound {
            tx.try_send(p.clone()).unwrap();
        }

        let first = fake_udp(
            Ipv4Addr::new(100, 64, 0, 3),
            Ipv4Addr::new(100, 64, 0, 2),
            b"first",
        );
        let second = fake_udp(
            Ipv4Addr::new(100, 64, 0, 3),
            Ipv4Addr::new(100, 64, 0, 2),
            b"second",
        );
        let mut wire = encode_frame(&first).unwrap();
        wire.extend_from_slice(&encode_frame(&second).unwrap());

        // 模拟注册行读完后残留的半个帧：前 7 字节在 pending 里，其余由后续
        // socket 读补上。
        let split_at = 7;
        let mut pending = wire[..split_at].to_vec();
        let second_half = wire[split_at..].to_vec();

        let (routed_tx, mut routed_rx) = mpsc::channel::<Vec<u8>>(16);
        let task = tokio::spawn(async move {
            relay_frames(reader, writer, rx, &mut pending, "test", move |pkt| {
                let _ = routed_tx.try_send(pkt.to_vec());
            })
            .await
        });

        peer_sock.write_all(&second_half).await.unwrap();
        let mut got = Vec::new();
        for i in 0..2 {
            let p = tokio::time::timeout(std::time::Duration::from_secs(2), routed_rx.recv())
                .await
                .unwrap_or_else(|_| panic!("第 {} 个残留帧没有路由出去", i + 1))
                .expect("route 通道应收到包");
            got.push(p);
        }
        assert_eq!(got, vec![first, second], "残留半帧必须与后续字节拼成完整帧");

        // 写方向：两个包应按 [len][payload] 完整到达对端。
        let mut wire_in = Vec::new();
        let mut buf = [0u8; 4096];
        let mut frames = Vec::new();
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while frames.len() < outbound.len() {
                let n = peer_sock.read(&mut buf).await.unwrap();
                assert!(n > 0, "收到意外 EOF");
                wire_in.extend_from_slice(&buf[..n]);
                while let Some(pkt) = take_frame(&mut wire_in).unwrap() {
                    frames.push(pkt);
                }
            }
        })
        .await
        .expect("写方向应把两个包按帧格式完整送出");
        assert_eq!(frames, outbound);

        // 待发队列关闭（tx drop）后 relay 应正常结束。
        drop(tx);
        let res = tokio::time::timeout(std::time::Duration::from_secs(2), task)
            .await
            .expect("待发队列关闭后 relay_frames 应返回")
            .expect("relay 任务不能 panic");
        assert!(res.is_ok(), "正常关闭应返回 Ok：{:?}", res.err());
    }

    /// Round 22 性能回归：一次 read 里解出多个完整帧并留下下一帧的半帧时，
    /// 完整帧必须各路由一次（不能因未消费缓冲而重复），半帧必须保留到下一次
    /// read 补齐。锁住「游标解码 + 每次 read 只 drain 一次」的缓冲状态。
    #[tokio::test]
    async fn relay_frames_一次_read_多帧加半帧不重不漏() {
        let (sock, mut peer_sock) = tokio::io::duplex(64 * 1024);
        let (reader, writer) = tokio::io::split(sock);
        let (tx, rx) = mpsc::channel::<Vec<u8>>(16);

        let payloads: Vec<Vec<u8>> = (0..5)
            .map(|i| {
                fake_udp(
                    Ipv4Addr::new(100, 64, 0, 3),
                    Ipv4Addr::new(100, 64, 0, 2),
                    &vec![0x50 + i as u8; 120 + i * 37],
                )
            })
            .collect();
        let mut wire = Vec::new();
        for p in &payloads[..4] {
            wire.extend_from_slice(&encode_frame(p).unwrap());
        }
        let fifth = encode_frame(&payloads[4]).unwrap();
        let split = fifth.len() / 2;
        wire.extend_from_slice(&fifth[..split]);

        let (routed_tx, mut routed_rx) = mpsc::channel::<Vec<u8>>(16);
        let mut pending = Vec::new();
        let task = tokio::spawn(async move {
            relay_frames(reader, writer, rx, &mut pending, "test", move |pkt| {
                let _ = routed_tx.try_send(pkt.to_vec());
            })
            .await
        });

        // 一次写入：4 个完整帧 + 第 5 帧的前半段。
        peer_sock.write_all(&wire).await.unwrap();
        let mut got = Vec::new();
        for i in 0..4 {
            let p = tokio::time::timeout(std::time::Duration::from_secs(2), routed_rx.recv())
                .await
                .unwrap_or_else(|_| panic!("第 {} 个完整帧没有路由出去", i + 1))
                .expect("route 通道应收到包");
            got.push(p);
        }
        assert_eq!(got, payloads[..4], "半帧不能提前路由，完整帧不能重复或乱序");
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(
            routed_rx.try_recv().is_err(),
            "半帧补齐前不能多路由任何一帧"
        );

        // 补齐第 5 帧；不能因为半帧已被消费就丢帧，也不能重放前 4 帧。
        peer_sock.write_all(&fifth[split..]).await.unwrap();
        let p = tokio::time::timeout(std::time::Duration::from_secs(2), routed_rx.recv())
            .await
            .expect("补齐半帧后应路由第 5 帧")
            .expect("route 通道应收到第 5 帧");
        assert_eq!(p, payloads[4]);
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(routed_rx.try_recv().is_err(), "5 帧只能各路由一次");

        drop(tx);
        let res = tokio::time::timeout(std::time::Duration::from_secs(2), task)
            .await
            .expect("待发队列关闭后 relay_frames 应返回")
            .expect("relay 任务不能 panic");
        assert!(res.is_ok(), "正常关闭应返回 Ok：{:?}", res.err());
    }

    /// 用真实 TCP 连接注册一个 VNet 成员，返回注册应答（默认 `SecurityContext`
    /// 是空 token；按官方口径客户端仍要发 `auth_key("", ts)`，不是空串）。
    async fn register_test_peer(stream: &mut TcpStream, name: &str) -> VnetRegisterResp {
        register_test_peer_net(stream, name, "default").await
    }

    /// 同 [`register_test_peer`]，但可指定 `network`，用于网络名隔离回归。
    async fn register_test_peer_net(
        stream: &mut TcpStream,
        name: &str,
        network: &str,
    ) -> VnetRegisterResp {
        register_test_peer_addr(stream, name, network, "").await
    }

    /// 同 [`register_test_peer_net`]，但可指定希望申请的地址（含 IPv6）。
    async fn register_test_peer_addr(
        stream: &mut TcpStream,
        name: &str,
        network: &str,
        address: &str,
    ) -> VnetRegisterResp {
        let ts = nfrp_common::util::now_unix_secs() as i64;
        let reg = VnetRegister {
            client: name.to_string(),
            network: network.to_string(),
            address: address.to_string(),
            token: nfrp_common::frp::msg::auth_key("", ts),
            timestamp: ts,
        };
        stream.write_all(&reg.to_line().unwrap()).await.unwrap();
        let mut buf = Vec::with_capacity(256);
        let line = vnet::read_json_line(stream, &mut buf, 8 * 1024)
            .await
            .expect("读注册应答");
        VnetRegisterResp::from_line(&line).expect("解析注册应答")
    }

    /// 网络名隔离：服务端只承载 `[vnet] network` 的一个 hub；客户端声明别的
    /// 网络名时必须在注册阶段被拒绝，而不是悄悄加入同一个地址池 / 路由表。
    /// 名称一致（含首尾空白归一后一致）时正常加入。
    #[tokio::test]
    async fn round24_网络名不匹配的注册被拒绝且不占地址() {
        let h = Arc::new(hub_cfg("100.64.0.0/24", "", "corp"));
        let sec = Arc::new(SecurityContext::default());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hub_for_accept = h.clone();
        let accept_task = tokio::spawn(async move {
            let mut tasks = Vec::new();
            for _ in 0..2 {
                let (stream, peer) = listener.accept().await.expect("accept");
                let hub = hub_for_accept.clone();
                let sec = sec.clone();
                tasks.push(tokio::spawn(async move {
                    serve_conn(stream, peer, hub, sec).await
                }));
            }
            tasks
        });

        let mut wrong = TcpStream::connect(addr).await.unwrap();
        let denied = register_test_peer_net(&mut wrong, "wrong-net", "other").await;
        assert!(!denied.ok, "网络名不匹配必须被拒绝");
        assert!(
            denied.error.contains("虚拟网络名不匹配"),
            "拒绝理由应点明网络名不匹配：{}",
            denied.error
        );
        assert_eq!(h.stats().unwrap().peers, 0, "被拒注册不能留下成员/路由");
        assert_eq!(h.stats().unwrap().leased, 0, "被拒注册不能占用地址");
        drop(wrong);

        let mut right = TcpStream::connect(addr).await.unwrap();
        let ok = register_test_peer_net(&mut right, "right-net", "corp").await;
        assert!(ok.ok, "网络名匹配应正常加入：{}", ok.error);
        let ip: Ipv4Addr = ok.address.parse().unwrap();
        assert_eq!(ip, "100.64.0.254".parse::<Ipv4Addr>().unwrap());
        assert_eq!(h.stats().unwrap().peers, 1);
        assert_eq!(h.stats().unwrap().leased, 1);
        assert_ne!(
            ip,
            "100.64.0.1".parse::<Ipv4Addr>().unwrap(),
            "不得拿到网关"
        );
        drop(right);

        let tasks = tokio::time::timeout(Duration::from_secs(5), accept_task)
            .await
            .expect("accept 任务应已完成")
            .expect("accept 任务不能 panic");
        for (i, task) in tasks.into_iter().enumerate() {
            let res = tokio::time::timeout(Duration::from_secs(5), task)
                .await
                .unwrap_or_else(|_| panic!("第 {i} 个连接任务应在超时内结束"));
            let _ = res.expect("连接任务不能 panic");
        }
    }

    /// 端到端（Round 28）：真实 TCP 注册一个 IPv6 成员（申请 `fd00:1::2/64`），
    /// 校验分配/网关/网段应答，再经数据面发 ICMPv6 Echo Request 要求网关回包；
    /// 断开后 IPv6 地址与路由必须由 `JoinGuard` 回收。
    #[tokio::test]
    async fn ipv6_真实_tcp_注册_分配_网关回包与回收() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let h = Arc::new(hub_cfg("fd00:1::/64", "", "default"));
        let sec = Arc::new(SecurityContext::default());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hub_for_accept = h.clone();
        let accept_task = tokio::spawn(async move {
            let (stream, peer) = listener.accept().await.expect("accept");
            serve_conn(stream, peer, hub_for_accept, sec).await
        });

        let mut stream = TcpStream::connect(addr).await.unwrap();
        let resp = register_test_peer_addr(&mut stream, "v6-peer", "default", "fd00:1::2/64").await;
        assert!(resp.ok, "IPv6 VNet 注册失败：{}", resp.error);
        assert_eq!(resp.address, "fd00:1::2");
        assert_eq!(resp.subnet, "fd00:1::/64");
        assert_eq!(resp.gateway, "fd00:1::1");
        assert_eq!(h.stats().unwrap().gateway, "fd00:1::1");
        assert_eq!(h.stats().unwrap().leased, 1);
        assert_eq!(h.stats().unwrap().peers, 1);

        // 数据面：经真实 TCP 帧发一个 ICMPv6 Echo Request 给网关，必须收到
        // 服务端回的 Echo Reply（证明注册地址解析 + IPv6 路由 + 校验和都通）。
        let a6: Ipv6Addr = "fd00:1::2".parse().unwrap();
        let gw6: Ipv6Addr = "fd00:1::1".parse().unwrap();
        let ping = fake_icmpv6_echo(a6, gw6, b"e2e-v6");
        stream
            .write_all(&encode_frame(&ping).unwrap())
            .await
            .unwrap();
        let mut head = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut head))
            .await
            .expect("应收到网关 Echo Reply 的帧长")
            .unwrap();
        let len = u32::from_le_bytes(head) as usize;
        assert!(len > 40 && len <= 65535, "异常帧长 {len}");
        let mut body = vec![0u8; len];
        tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut body))
            .await
            .expect("应收到网关 Echo Reply 的帧体")
            .unwrap();
        let hdr = vnet::parse_ipv6(&body).expect("网关回包应是 IPv6");
        assert_eq!(hdr.src, IpAddr::V6(gw6));
        assert_eq!(hdr.dst, IpAddr::V6(a6));
        assert_eq!(body[40], 129, "必须是 ICMPv6 Echo Reply");
        assert_eq!(&body[48..], &ping[48..], "载荷原样带回");
        assert_eq!(vnet::icmpv6_checksum(gw6, a6, &body[40..]), 0);

        drop(stream);
        let res = tokio::time::timeout(Duration::from_secs(5), accept_task)
            .await
            .expect("客户端断开后 serve_conn 应结束")
            .expect("accept 任务不能 panic");
        let _ = res;
        assert_eq!(h.stats().unwrap().peers, 0, "断开后成员必须回收");
        assert_eq!(h.stats().unwrap().leased, 0, "断开后 IPv6 租约必须回收");
    }

    /// 端到端回归（Round 21 extra x29-vnet）：真实 `serve_conn` + loopback TCP，
    /// 复现 x29 报告里的全双工死锁场景。
    #[tokio::test]
    async fn serve_conn_真实_tcp_a_方向写阻塞时仍把_a_的包路由给_b() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let h = Arc::new(hub());
        let sec = Arc::new(SecurityContext::default());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hub_for_accept = h.clone();
        let accept_task = tokio::spawn(async move {
            let mut tasks = Vec::new();
            for _ in 0..2 {
                let (stream, peer) = listener.accept().await.expect("accept");
                let hub = hub_for_accept.clone();
                let sec = sec.clone();
                tasks.push(tokio::spawn(async move {
                    serve_conn(stream, peer, hub, sec).await
                }));
            }
            tasks
        });

        let mut a = TcpStream::connect(addr).await.unwrap();
        let mut b = TcpStream::connect(addr).await.unwrap();
        let ra = register_test_peer(&mut a, "e2e-duplex-a").await;
        let rb = register_test_peer(&mut b, "e2e-duplex-b").await;
        assert!(ra.ok, "A 注册失败：{}", ra.error);
        assert!(rb.ok, "B 注册失败：{}", rb.error);
        let aip: Ipv4Addr = ra.address.parse().unwrap();
        let bip: Ipv4Addr = rb.address.parse().unwrap();

        // 分开 A/B 的读写半部：A 只写不读，是复现死锁的关键。
        let (a_rd, mut a_wr) = a.into_split();
        let (mut b_rd, mut b_wr) = b.into_split();

        // B 向 A 灌 400 个满 MTU 包，把 A 方向的服务端发送缓冲写满；B 的写任务
        // 先不等待完成（随后 B 自己还要读 A 发来的包）。
        let flood: Vec<u8> = (0..400)
            .flat_map(|i| {
                let pkt = fake_udp(bip, aip, &vec![0xB0 ^ (i as u8 & 0x0F); 1380]);
                encode_frame(&pkt).unwrap()
            })
            .collect();
        let flood_task = tokio::spawn(async move {
            let _ = b_wr.write_all(&flood).await;
            b_wr
        });

        // 给服务端任务 A 时间把发送缓冲写满并停在 write_all 上（A 故意不读）。
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;

        // A 发 10 个包给 B。即使 A 方向的 write_all 仍阻塞，服务端也必须继续
        // 读 A 的 socket 并路由给 B。
        let expected: Vec<Vec<u8>> = (0..10)
            .map(|i| fake_udp(aip, bip, &vec![0x40 + i; 1200]))
            .collect();
        let mut a_wire = Vec::new();
        for p in &expected {
            a_wire.extend_from_slice(&encode_frame(p).unwrap());
        }
        a_wr.write_all(&a_wire).await.unwrap();

        let mut buf = vec![0u8; 4096];
        let mut acc = Vec::new();
        let mut got = Vec::new();
        tokio::time::timeout(std::time::Duration::from_secs(8), async {
            while got.len() < expected.len() {
                let n = b_rd.read(&mut buf).await.expect("读 B socket");
                assert!(n > 0, "B 连接被意外关闭");
                acc.extend_from_slice(&buf[..n]);
                while let Some(p) = take_frame(&mut acc).expect("拆帧") {
                    got.push(p);
                }
            }
        })
        .await
        .expect("A 方向 write_all 阻塞时，A 发给 B 的包仍应被服务端读取并路由到 B");
        assert_eq!(got, expected);

        // 清理：关掉 B 的灌包任务与两端 socket；serve_conn 必须都能结束，
        // JoinGuard 把两个成员都注销（验证 EOF/关连接语义没有被并发重构改坏）。
        flood_task.abort();
        let _ = flood_task.await;
        drop(a_rd);
        drop(a_wr);
        drop(b_rd);
        let tasks = tokio::time::timeout(std::time::Duration::from_secs(5), accept_task)
            .await
            .expect("accept 任务应已完成")
            .expect("accept 任务不能 panic");
        for t in tasks {
            let res = tokio::time::timeout(std::time::Duration::from_secs(5), t)
                .await
                .expect("客户端断开后 serve_conn 必须结束")
                .expect("serve_conn 任务不能 panic");
            // 强制断开时 write_all 可能报 BrokenPipe，这里只要求任务能结束。
            let _ = res;
        }
        assert_eq!(
            h.stats().unwrap().peers,
            0,
            "两条连接结束后成员/路由必须被 JoinGuard 回收"
        );
    }
}
