//! VirtualNet —— 通过隧道把多个客户端拉进同一个三层（IP 层）虚拟网络。
//!
//! # 它解决什么问题
//!
//! 传统内网穿透是"一条服务一个端口"：想访问内网的 Web、SSH、数据库，
//! 就得各配一条 tcp 代理。VirtualNet 换成另一个思路 —— 把 TUN 设备读到的
//! **原始 IP 报文**塞进隧道，由服务端按目的地址转发给对应的客户端。
//! 于是应用可以像访问局域网一样直接 `ping 100.64.0.3` / `curl http://100.64.0.3`，
//! 不用为每个服务单独配端口。
//!
//! # 数据流
//!
//! ```text
//!   A 的 TUN ──读──▶ 帧化 ──▶ 隧道 ──▶ 服务端 ----------┐
//!                                      按 dst IP 查路由表 │
//!   A 的 TUN ◀──写── 帧化 ◀── 隧道 ◀──── 找到 B 的流 ◀───┘
//! ```
//!
//! 服务端**不看**包内容，只读 IP 头里的目的地址（`Switch::route`），
//! 属于纯三层转发，不碰 TCP 状态机。
//!
//! # 帧格式
//!
//! 与官方 frp 的 `pkg/vnet/message.go` 一致：`[长度: u32 小端][IP 报文]`，
//! 单帧上限 1 MiB、禁止 0 长度。照抄它的好处是抓包时能直接对着官方实现看。
//!
//! # 与官方 frp 的关系（说清楚，免得误解）
//!
//! 官方 frp 从 v0.62.0 起有同名的 Alpha 特性。**帧格式一致，但控制面不同**：
//! 官方把注册消息混在 frp 控制通道里，这里走的是一条独立的 `vnet_port`
//! 长连接（见 [`crate::vnet::VnetRegister`]），因此**两端不能混搭**
//! （NFrp 客户端只能连 NFrp 服务端）。这点在 README 的"当前限制"里
//! 也写明了。
//!
//! # 平台支持
//!
//! | 平台 | TUN 后端 | 要求 |
//! |---|---|---|
//! | Linux | `/dev/net/tun` | root 或 `CAP_NET_ADMIN` |
//! | Windows | **Wintun** | 管理员权限 + `wintun.dll` |
//! | macOS | 未实现 | 会**明确报错**，不假装成功 |
//!
//! Windows 侧走 Wintun（WireGuard 项目的开源 TUN 驱动）：驱动动态加载、
//! 不在链接期依赖；找不到 `wintun.dll` 或没有管理员权限时，
//! 报错会写清缺什么、从哪儿下、放哪儿。数据面已用"ping 由我们应答"
//! 真机验证过（内核 → TUN → 我们 → TUN → 内核）。
//!
//! 除 TUN 读写之外的一切（地址分配、路由表、帧编解码）全是跨平台的，
//! 已单测覆盖。

use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;

use serde::{Deserialize, Serialize};

// 配置类型拆到 `crate::vnet_config`：它必须不依赖 `vnet` feature 也能编译
// （ClientConfig / ServerConfig 始终带有 `virtualNet` / `[vnet]` 字段，
// 未编译 vnet 时要在启动 / `--check` 阶段明确拒绝，而不是把配置静默丢掉）。
pub use crate::vnet_config::{Subnet, VirtualNetConfig, DEFAULT_VNET_SERVER_PORT};

use crate::vnet_config::default_network;

// ---------------------------------------------------------------------------
// 帧编解码（与官方 frp pkg/vnet/message.go 一致）
// ---------------------------------------------------------------------------

/// 单帧上限，与官方一致（1 MiB）。防止对端用一个巨大的长度前缀把内存打爆。
pub const MAX_FRAME: usize = 1024 * 1024;

/// 一个 IP 报文的字节数上限（IPv4 头 20 + 载荷 65535，取整 65536）。
pub const MAX_IP_PACKET: usize = 65536;

/// 把一帧追加到 `out` 尾部（4 字节小端长度 + 载荷），复用已有容量。
///
/// 校验规则与 [`encode_frame`] 一致：空载荷与超过 [`MAX_FRAME`] 的载荷都报错，
/// 且校验失败时不会往 `out` 里写半个帧。批量发送应复用一个 `out` 缓冲，避免
/// 每帧分配一个临时 `Vec`。
pub fn encode_frame_into(out: &mut Vec<u8>, payload: &[u8]) -> anyhow::Result<()> {
    if payload.is_empty() {
        anyhow::bail!("vnet 帧长度不能为 0");
    }
    if payload.len() > MAX_FRAME {
        anyhow::bail!("vnet 帧过大：{} > {MAX_FRAME}", payload.len());
    }
    out.reserve(4 + payload.len());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(payload);
    Ok(())
}

/// 把一帧组好（4 字节小端长度 + 载荷）。
pub fn encode_frame(payload: &[u8]) -> anyhow::Result<Vec<u8>> {
    let mut out = Vec::new();
    encode_frame_into(&mut out, payload)?;
    Ok(out)
}

/// 借用式帧游标：顺序切出 `buf` 里的完整帧，**不复制载荷**。
///
/// 与 [`take_frame`] 的区别：
/// * `take_frame` 每帧都要 `to_vec()` 一份载荷、再 `drain(..)` 一次；一条
///   `read` 拿到 N 帧时，这是 N 次分配，且 `drain` 会把后面的整段缓冲搬 N 次
///   （O(N²) 的 memmove）。
/// * 本游标只借用原缓冲，逐帧零分配；调用方处理完一次 `read` 的全部帧后，用
///   [`FrameCursor::finish`] 取已消费字节数，再 `drain(..consumed)` 一次。
///
/// 校验与 [`take_frame`] 完全一致：长度 0 或超过 [`MAX_FRAME`] 立即报错；
/// 字节不够一帧时返回 `Ok(None)` 且不移动游标，调用方保留
/// `buf[position()..]` 等下一次 `read` 补齐即可。
#[derive(Debug)]
pub struct FrameCursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> FrameCursor<'a> {
    /// 从 `buf` 的帧头开始切帧。
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// 已消费的字节数（下一帧头在 `buf` 中的偏移）。
    pub fn position(&self) -> usize {
        self.pos
    }

    /// 取下一帧的载荷切片；`Ok(None)` 表示剩余字节还不够一帧。
    ///
    /// 返回的切片借用 `buf`，在调用方改动 `buf`（例如 `drain`）之前有效。
    pub fn next_frame(&mut self) -> anyhow::Result<Option<&'a [u8]>> {
        let off = self.pos;
        let Some(head) = self.buf.get(off..).and_then(|rest| rest.get(..4)) else {
            return Ok(None);
        };
        let n = u32::from_le_bytes([head[0], head[1], head[2], head[3]]) as usize;
        if n == 0 {
            anyhow::bail!("vnet 帧长度为 0");
        }
        if n > MAX_FRAME {
            anyhow::bail!("vnet 帧过大：{n} > {MAX_FRAME}");
        }
        let start = off + 4;
        let Some(end) = start.checked_add(n) else {
            return Ok(None);
        };
        let Some(payload) = self.buf.get(start..end) else {
            return Ok(None);
        };
        self.pos = end;
        Ok(Some(payload))
    }

    /// 结束解码，返回已消费的字节数；调用方据此 `drain(..consumed)` 一次。
    pub fn finish(self) -> usize {
        self.pos
    }
}

/// 从缓冲区里取出一帧。返回 `Ok(None)` 表示"还不够一帧，继续读"。
///
/// 消费掉的那部分会从 `buf` 头部移除，所以循环调用即可。
///
/// 每次调用都会分配一份载荷并 `drain` 一次；一次 `read` 里有多帧时请改用
/// [`FrameCursor`]，整批只 `drain` 一次且不做逐帧分配。
pub fn take_frame(buf: &mut Vec<u8>) -> anyhow::Result<Option<Vec<u8>>> {
    let mut cursor = FrameCursor::new(buf);
    let Some(payload) = cursor.next_frame()?.map(|p| p.to_vec()) else {
        return Ok(None);
    };
    let consumed = cursor.finish();
    buf.drain(..consumed);
    Ok(Some(payload))
}

// ---------------------------------------------------------------------------
// IP 包解析（只读头，不改包）
// ---------------------------------------------------------------------------

/// 从 IP 报文里读出来的最小信息。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpHeader {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    /// 协议号（1 = ICMP、6 = TCP、17 = UDP）。
    pub protocol: u8,
    /// 头部长度（含选项），字节。
    pub header_len: usize,
}

/// 解析 IPv4 头。非 IPv4（版本号不是 4）返回 `None` —— IPv6 目前不转发，
/// 丢掉比误解析强（IPv6 头结构完全不同，按 IPv4 解会得到垃圾地址）。
pub fn parse_ipv4(pkt: &[u8]) -> Option<IpHeader> {
    if pkt.len() < 20 {
        return None;
    }
    if pkt[0] >> 4 != 4 {
        return None;
    }
    let header_len = usize::from(pkt[0] & 0x0f) * 4;
    if header_len < 20 || pkt.len() < header_len {
        return None;
    }
    Some(IpHeader {
        src: Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]),
        dst: Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]),
        protocol: pkt[9],
        header_len,
    })
}

/// 判断是不是 ICMP Echo Request（ping）。服务端用它决定"要不要替客户端回 ping"。
pub fn is_icmp_echo_request(pkt: &[u8]) -> bool {
    match parse_ipv4(pkt) {
        Some(h) => h.protocol == 1 && pkt.len() > h.header_len && pkt[h.header_len] == 8,
        None => false,
    }
}

/// 把一个 ICMP Echo Request 变成对应的 Echo Reply（源/目的对调、类型 8→0）。
///
/// # 为什么要服务端自己回
///
/// 虚拟网络里的"网关"就是服务端自己 —— 它不是一个真网卡，内核不会替它应答。
/// 不实现这一步，用户进来第一件事 `ping 网关` 就超时，接着会怀疑整条隧道没通，
/// 而实际上隧道一切正常。这不是可有可无的装饰，是**可诊断性**。
///
/// 只处理 ICMP，TCP/UDP 到网关的包直接丢弃（服务端不提供别的服务）——
/// 悄悄回一个 RST 反而会让人以为"有主机但端口关着"。
///
/// 返回 `None` 表示这个包不该由网关应答（不是 IPv4 / 不是 echo / 太短）。
pub fn icmp_echo_reply(pkt: &[u8]) -> Option<Vec<u8>> {
    let h = parse_ipv4(pkt)?;
    if h.protocol != 1 || h.header_len != 20 {
        // 带 IP 选项的 ICMP 极少见，直接不应答，省得把选项抄错
        return None;
    }
    if pkt.len() < h.header_len + 8 || pkt[h.header_len] != 8 {
        return None;
    }

    let mut out = pkt.to_vec();
    // ① IP 头：源/目的互换
    out[12..16].copy_from_slice(&h.dst.octets());
    out[16..20].copy_from_slice(&h.src.octets());
    // ② IP 头校验和
    out[10] = 0;
    out[11] = 0;
    let ip_sum = checksum(&out[..h.header_len]);
    out[10..12].copy_from_slice(&ip_sum.to_be_bytes());
    // ③ ICMP：类型 8 → 0
    out[h.header_len] = 0;
    // ④ ICMP 校验和（覆盖 ICMP 报文，不含 IP 头）
    let icmp_off = h.header_len;
    out[icmp_off + 2] = 0;
    out[icmp_off + 3] = 0;
    let icmp_sum = checksum(&out[icmp_off..]);
    out[icmp_off + 2..icmp_off + 4].copy_from_slice(&icmp_sum.to_be_bytes());

    Some(out)
}

/// 标准的 16 位反码求和校验和（RFC 1071）。
///
/// 奇数长度时末尾补一个 0 字节参与计算 —— 少这一步，所有奇数长载荷
/// （ICMP 头 8 字节 + 任意 payload 就经常是奇数）的校验和都会错，
/// 而 ping 只会静静地不回包，非常难查。
pub fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let (chunks, remainder) = data.as_chunks::<2>();
    for c in chunks {
        sum += u32::from(u16::from_be_bytes(*c));
    }
    if let [last] = remainder {
        sum += u32::from(u16::from_be_bytes([*last, 0]));
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

impl Subnet {
    /// 是否是网段内**可分配给主机**的地址：排除网络号与广播地址。
    ///
    /// `contains` 会把网络号和广播地址也算在网段里，但这两个地址不能当
    /// 网关或客户端地址。网关校验与地址池都走这一条，避免两边口径不一致。
    pub fn is_host(&self, ip: Ipv4Addr) -> bool {
        self.contains(ip) && ip != self.network() && ip != self.broadcast()
    }
}

/// 地址池：给每个客户端分配一个虚拟 IP，断线归还。
///
/// 分配策略：**从高往低**发（`.254`、`.253`…），把低段留给用户手写静态地址，
/// 并始终跳过网络号、广播地址和**服务端网关**（自定义网关可能在任意位置，
/// 例如 `.254`；它绝不能自动分给客户端，否则去往该客户端的单播会被当成
/// 网关流量处理）。
#[derive(Debug, Clone)]
pub struct IpPool {
    subnet: Subnet,
    /// 服务端保留的网关地址：永不自动分配，显式占用也会被拒绝。
    gateway: Ipv4Addr,
    /// 已分配：owner（客户端 id）→ 地址
    leased: HashMap<String, Ipv4Addr>,
    /// 已被占用的地址集合（含静态登记的）
    taken: std::collections::HashSet<Ipv4Addr>,
    next: u64,
}

impl IpPool {
    /// 新建地址池，`gateway` 会被永久保留。
    ///
    /// 拒绝不在网段内 / 是网络号或广播地址的网关，以及连一个客户端地址都
    /// 剩不下的网段（如 `/31`）。
    pub fn new(subnet: Subnet, gateway: Ipv4Addr) -> anyhow::Result<Self> {
        if subnet.size() < 4 {
            anyhow::bail!("网段 {subnet} 太小：至少需要网络号、广播地址、网关和一个客户端地址");
        }
        if !subnet.is_host(gateway) {
            anyhow::bail!(
                "网关 {gateway} 必须是网段 {subnet} 内的可用主机地址（不能是网络号或广播地址）"
            );
        }
        Ok(Self {
            subnet,
            gateway,
            leased: HashMap::new(),
            taken: std::collections::HashSet::new(),
            // 保留网络号与广播地址；网关在 `is_assignable` 里一并排除。
            next: subnet.size().saturating_sub(2),
        })
    }

    pub fn subnet(&self) -> Subnet {
        self.subnet
    }

    /// 自动分配 / 显式占用都只允许网段内、非网络号/广播、非网关的地址。
    fn is_assignable(&self, ip: Ipv4Addr) -> bool {
        self.subnet.is_host(ip) && ip != self.gateway
    }

    /// 为 `owner` 分配一个地址。已经有分配时直接返回原来那个（幂等）。
    pub fn acquire(&mut self, owner: &str) -> Option<Ipv4Addr> {
        if let Some(ip) = self.leased.get(owner) {
            return Some(*ip);
        }
        // 从高往低扫一圈，找不到就放弃（网段满了）。
        // 索引 0 是网络号、size-1 是广播地址，都不能发出去；网关同样跳过
        // （自定义网关在 .254 时就等于最高位）。
        let hi = self.subnet.size().saturating_sub(2);
        let mut i = self.next.min(hi);
        loop {
            if i == 0 {
                break;
            }
            if let Some(ip) = self.subnet.nth(i) {
                if self.is_assignable(ip) && !self.taken.contains(&ip) {
                    self.leased.insert(owner.to_string(), ip);
                    self.taken.insert(ip);
                    self.next = i - 1;
                    return Some(ip);
                }
            }
            if i == 1 {
                break;
            }
            i -= 1;
        }
        None
    }

    /// 显式占用一个地址（用户手写 / 需要固定 IP 时）。
    ///
    /// 网段外、网络号、广播地址和网关地址都返回 `false`；调用方不能借
    /// `claim` 绕过自动分配的保留规则。
    pub fn claim(&mut self, owner: &str, ip: Ipv4Addr) -> bool {
        if !self.is_assignable(ip) || self.taken.contains(&ip) {
            return false;
        }
        if let Some(old) = self.leased.insert(owner.to_string(), ip) {
            self.taken.remove(&old);
        }
        self.taken.insert(ip);
        true
    }

    /// 归还。
    pub fn release(&mut self, owner: &str) {
        if let Some(ip) = self.leased.remove(owner) {
            self.taken.remove(&ip);
            // 把"下一个分配位置"抬回刚归还的这个地址：否则归还的地址再也
            // 发不出去（分配游标只会往下走），客户端重连后 IP 也会莫名变化，
            // 而用户往往是拿 IP 写死访问规则的。
            let idx = u64::from(u32::from(ip).wrapping_sub(u32::from(self.subnet.network())));
            let hi = self.subnet.size().saturating_sub(2);
            if idx > self.next && idx <= hi {
                self.next = idx;
            }
        }
    }

    pub fn get(&self, owner: &str) -> Option<Ipv4Addr> {
        self.leased.get(owner).copied()
    }

    pub fn leased_count(&self) -> usize {
        self.leased.len()
    }
}

// ---------------------------------------------------------------------------
// 虚拟交换机（服务端路由表）
// ---------------------------------------------------------------------------

/// 服务端的三层转发表：目的 IP → 客户端。
///
/// 做成独立的类型而不是塞在 `HashMap` 里，是为了让"注册/注销"有明确的
/// 顺序语义：注销时**按客户端**整体清理，避免客户端掉线后残留一批
/// 指向死连接的路由（那会让包被黑洞吃掉，比直接丢更难查）。
#[derive(Debug, Default)]
pub struct Switch {
    /// network → (ip → client_id)，不同虚拟网络互不可见
    nets: HashMap<String, HashMap<Ipv4Addr, String>>,
    /// 反向索引：network → client_id → 该客户端登记的地址集合。
    ///
    /// 服务端每个包都要校验"源地址属于发送者"。原先这一步用 `ips_of()`
    /// 线性扫完整张转发表（O(peers)）再分配一个 `Vec`；反向索引把它变成
    /// 一次哈希查询，`ips_of()` 也直接从这里取、不再扫全表。
    ///
    /// 两份索引**必须同步**：`register` 顶掉旧 owner、`unregister` 按
    /// owner 清理时都要同时改两侧，否则源地址校验会看到过期的归属
    /// （放行冒充或错杀合法流量）。
    by_client: HashMap<String, HashMap<String, HashSet<Ipv4Addr>>>,
}

impl Switch {
    pub fn new() -> Self {
        Self::default()
    }

    /// 登记一条路由。返回被顶掉的原 owner（如果有）——
    /// 说明两个客户端抢同一个 IP，调用方应当警告。
    pub fn register(&mut self, network: &str, ip: Ipv4Addr, client: &str) -> Option<String> {
        let old = self
            .nets
            .entry(network.to_string())
            .or_default()
            .insert(ip, client.to_string());
        // 反向索引与正向表保持一致：同一个 ip 被新 owner 顶掉时，先从
        // 旧 owner 名下摘掉，再挂到新 owner 名下。
        if let Some(old_owner) = old.as_deref() {
            if old_owner != client {
                if let Some(by_client) = self.by_client.get_mut(network) {
                    let mut now_empty = false;
                    if let Some(ips) = by_client.get_mut(old_owner) {
                        ips.remove(&ip);
                        now_empty = ips.is_empty();
                    }
                    if now_empty {
                        by_client.remove(old_owner);
                    }
                }
            }
        }
        self.by_client
            .entry(network.to_string())
            .or_default()
            .entry(client.to_string())
            .or_default()
            .insert(ip);
        old
    }

    /// 注销某个客户端的全部路由。
    pub fn unregister(&mut self, network: &str, client: &str) {
        let owned = self
            .by_client
            .get_mut(network)
            .and_then(|by_client| by_client.remove(client));
        match owned {
            Some(ips) => {
                // 以反向索引为准逐条删：正向表绝不会残留指向该 client 的条目。
                if let Some(m) = self.nets.get_mut(network) {
                    for ip in ips {
                        m.remove(&ip);
                    }
                }
            }
            None => {
                // 防御：反向索引缺条目（不应发生）时仍按旧语义清理正向表。
                if let Some(m) = self.nets.get_mut(network) {
                    m.retain(|_, v| v != client);
                }
            }
        }
    }

    /// 查目的地址归谁。
    pub fn lookup(&self, network: &str, dst: Ipv4Addr) -> Option<&str> {
        self.nets.get(network)?.get(&dst).map(|s| s.as_str())
    }

    pub fn len(&self, network: &str) -> usize {
        self.nets.get(network).map(|m| m.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.nets.values().all(|m| m.is_empty())
    }

    /// `client` 在 `network` 里是否登记了 `ip`（O(1)，转发路径的热查询）。
    ///
    /// 与 [`Self::lookup`] 互补：`lookup` 问"这个目的地址归谁"，本函数问
    /// "这个源地址是不是发送者自己的"（源地址防冒充校验）。
    pub fn contains_ip(&self, network: &str, client: &str, ip: Ipv4Addr) -> bool {
        self.by_client
            .get(network)
            .and_then(|by_client| by_client.get(client))
            .is_some_and(|ips| ips.contains(&ip))
    }

    /// 某个客户端登记的地址（面板展示用）。
    pub fn ips_of(&self, network: &str, client: &str) -> Vec<Ipv4Addr> {
        let mut v: Vec<Ipv4Addr> = self
            .by_client
            .get(network)
            .and_then(|by_client| by_client.get(client))
            .map(|ips| ips.iter().copied().collect())
            .unwrap_or_default();
        v.sort();
        v
    }
}

// ---------------------------------------------------------------------------
// 注册握手
// ---------------------------------------------------------------------------

/// 客户端连上 `vnet_port` 后发的第一条消息（一行 JSON + `\n`）。
///
/// 用一行 JSON 而不是二进制：这条消息只在建链时发一次，可读性带来的调试
/// 便利远超那几个字节的开销（`tcpdump -A` 就能直接看懂是谁在连）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VnetRegister {
    /// 客户端标识（用 `client_id`，服务端据此把流和路由表对上）。
    pub client: String,
    /// 虚拟网络名。
    #[serde(default = "default_network")]
    pub network: String,
    /// 期望的地址；留空表示让服务端分配。
    #[serde(default)]
    pub address: String,
    /// 认证 token（与普通控制连接同一套）。
    #[serde(default)]
    pub token: String,
    /// 客户端发起时的时间戳，参与 token 校验。
    #[serde(default)]
    pub timestamp: i64,
}

/// 服务端对 [`VnetRegister`] 的应答。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VnetRegisterResp {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
    /// 分配给客户端的地址。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub address: String,
    /// 虚拟网段。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub subnet: String,
    /// 网关（服务端在虚拟网络里的地址）。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub gateway: String,
    /// MTU。
    #[serde(default)]
    pub mtu: u32,
}

/// 注册握手里"一行 JSON"的编解码。
///
/// 放在这里而不是两端各写一遍：这条报文的字段名是**跨进程契约**，
/// 两边各自 `serde_json::to_vec` 看着一样，但只要有一边忘了加 `\n`
/// 或者改了个字段名，症状就是"连上了但立刻断开"，极难定位。
impl VnetRegister {
    /// 编码成"一行 JSON + `\\n`"。
    pub fn to_line(&self) -> anyhow::Result<Vec<u8>> {
        let mut v = serde_json::to_vec(self)?;
        v.push(b'\n');
        Ok(v)
    }

    /// 从一行里解出来。
    pub fn from_line(line: &[u8]) -> anyhow::Result<Self> {
        serde_json::from_slice(line)
            .map_err(|e| anyhow::anyhow!("VirtualNet 注册报文不是合法 JSON：{e}"))
    }
}

impl VnetRegisterResp {
    /// 编码成"一行 JSON + `\\n`"。
    pub fn to_line(&self) -> anyhow::Result<Vec<u8>> {
        let mut v = serde_json::to_vec(self)?;
        v.push(b'\n');
        Ok(v)
    }

    /// 从一行里解出来。
    pub fn from_line(line: &[u8]) -> anyhow::Result<Self> {
        serde_json::from_slice(line)
            .map_err(|e| anyhow::anyhow!("VirtualNet 应答不是合法 JSON：{e}"))
    }

    /// 注册失败时的应答。
    pub fn denied(msg: impl Into<String>) -> Self {
        Self {
            ok: false,
            error: msg.into(),
            address: String::new(),
            subnet: String::new(),
            gateway: String::new(),
            mtu: 0,
        }
    }
}

/// 从流里读到第一个 `\\n` 为止（不含 `\\n`），多余字节**留在 `buf` 里**。
///
/// 多余字节不能丢：它们可能已经是后续帧流的一部分（握手与数据是同一个
/// 连接上的两段，对端完全可能一口气全发过来）。
pub async fn read_json_line<S>(
    stream: &mut S,
    buf: &mut Vec<u8>,
    max: usize,
) -> anyhow::Result<Vec<u8>>
where
    S: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt;
    loop {
        if let Some(i) = buf.iter().position(|b| *b == b'\n') {
            let mut line: Vec<u8> = buf.drain(..i).collect();
            buf.drain(..1); // 吃掉 \n
            while matches!(line.last(), Some(b'\r')) {
                line.pop();
            }
            return Ok(line);
        }
        if buf.len() > max {
            anyhow::bail!("握手报文的行超过 {max} 字节，拒绝");
        }
        let mut chunk = [0u8; 1024];
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            anyhow::bail!("对端在握手报文发完前断开");
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

// ---------------------------------------------------------------------------
// TUN 设备
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
mod tun_linux;

#[cfg(target_os = "linux")]
pub use tun_linux::{open_tun, Tun};

// Windows 用 Wintun（WireGuard 项目的开源 TUN 驱动）。
//
// 与 Linux 版走**同一套上层逻辑**（地址分配 / 路由 / 帧编解码都是平台无关的），
// 只有"打开设备 + 读写 IP 包"这一段是平台特定的。
//
// 运行时需要 `wintun.dll`（架构必须匹配），没装时报错信息会写清下载地址与
// 放置位置；创建适配器需要管理员权限，被拒时会明确提示。
#[cfg(target_os = "windows")]
mod tun_windows;

#[cfg(target_os = "windows")]
pub use tun_windows::{open_tun, Tun};

/// 其余平台（macOS 等）：把话说清楚，而不是假装支持。
///
/// macOS 的 `utun` 每个包还多一层 4 字节地址族头，且无法在当前环境里真跑一遍
/// —— 而**没跑过的平台代码比明确的报错更危险**。
///
/// 好在平台无关的部分（地址分配、路由表、帧编解码）都已实现并单测覆盖，
/// 补上 TUN 只需要实现这一个函数。
#[cfg(not(any(target_os = "linux", target_os = "windows")))]
pub fn open_tun(
    _name: &str,
    _mtu: u32,
    _addr: Option<&str>,
    _peer: Option<&str>,
) -> anyhow::Result<Tun> {
    anyhow::bail!(
        "VirtualNet 的 TUN 设备在本平台尚未实现（已支持 Linux 的 /dev/net/tun 与 \
         Windows 的 Wintun）。macOS 的 utun 每个包多一层 4 字节地址族头，\
         且无法在本项目的验证环境里真跑一遍 —— 没跑过的平台代码比明确的报错更危险，\
         所以这里宁可拒绝。\
         服务端转发逻辑本身是跨平台的，可用 Linux 或 Windows 客户端与服务端验证整条链路。"
    )
}

/// 其余平台（macOS 等）的占位类型：**永远构造不出来**，但要和 Linux/Windows 版有同样的
/// 外形（方法名、trait 实现），否则上层那份平台无关的转发循环在 Windows 上
/// 连编译都过不了 —— 那就等于把"不支持"变成了"整个客户端编不出来"。
#[cfg(not(any(target_os = "linux", target_os = "windows")))]
pub struct Tun {
    /// 不可能被构造出来，所以这些方法体在运行时永远不会执行。
    _never: std::convert::Infallible,
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
impl Tun {
    pub fn name(&self) -> &str {
        match self._never {}
    }

    pub fn mtu(&self) -> u32 {
        match self._never {}
    }

    pub fn set_address(&self, _addr_spec: &str) -> anyhow::Result<()> {
        match self._never {}
    }

    pub fn replace_address(&self, _old_spec: &str, _new_spec: &str) -> anyhow::Result<()> {
        match self._never {}
    }
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
impl tokio::io::AsyncRead for Tun {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        _buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self._never {}
    }
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
impl tokio::io::AsyncWrite for Tun {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        _buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self._never {}
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self._never {}
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self._never {}
    }
}

// ---------------------------------------------------------------------------
// 测试
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // ---- 帧编解码 ----

    #[test]
    fn 帧往返() {
        let pkt = vec![0x45u8; 40];
        let f = encode_frame(&pkt).unwrap();
        assert_eq!(&f[..4], &40u32.to_le_bytes(), "长度必须是小端 u32");
        let mut buf = f;
        let got = take_frame(&mut buf).unwrap().unwrap();
        assert_eq!(got, pkt);
        assert!(buf.is_empty(), "取完一帧后缓冲区应当空掉");
    }

    #[test]
    fn 半帧返回未就绪() {
        let f = encode_frame(&[1, 2, 3, 4, 5]).unwrap();
        let mut buf = f[..6].to_vec(); // 只有头 + 2 字节
        assert!(take_frame(&mut buf).unwrap().is_none());
        assert_eq!(buf.len(), 6, "没收全时不能消费任何字节");
        // 补齐后就能取出来
        buf.extend_from_slice(&f[6..]);
        assert_eq!(take_frame(&mut buf).unwrap().unwrap(), vec![1, 2, 3, 4, 5]);
    }

    #[test]
    fn 零长度与超大帧被拒绝() {
        assert!(encode_frame(&[]).is_err());
        assert!(encode_frame(&vec![0u8; MAX_FRAME + 1]).is_err());
        // 对端声称一个巨大的长度：必须当场拒，不能先分配 1GB 再说
        let mut buf = vec![0xff, 0xff, 0xff, 0xff];
        assert!(take_frame(&mut buf).is_err());
        let mut buf = vec![0, 0, 0, 0];
        assert!(take_frame(&mut buf).is_err());
    }

    /// 一次投喂多帧要能全部取出（TCP 会把它们粘在一起）。
    #[test]
    fn 粘包能逐帧取出() {
        let mut buf = Vec::new();
        for i in 0..5u8 {
            buf.extend_from_slice(&encode_frame(&[i; 3]).unwrap());
        }
        let mut out = Vec::new();
        while let Some(f) = take_frame(&mut buf).unwrap() {
            out.push(f[0]);
        }
        assert_eq!(out, vec![0, 1, 2, 3, 4]);
        assert!(buf.is_empty());
    }

    /// `encode_frame_into` 复用缓冲逐帧追加，结果必须与 `encode_frame` 逐字节一致；
    /// 校验失败时不能往缓冲里留下半个帧。
    #[test]
    fn encode_frame_into_追加到复用缓冲() {
        let mut out = Vec::with_capacity(8192);
        let cap = out.capacity();
        let mut expected = Vec::new();
        for payload in [&b"abc"[..], &[0x5Au8; 1400][..]] {
            encode_frame_into(&mut out, payload).unwrap();
            expected.extend_from_slice(&encode_frame(payload).unwrap());
        }
        assert_eq!(out, expected);
        assert_eq!(out.capacity(), cap, "容量足够时不能重新分配");

        let before = out.clone();
        assert!(encode_frame_into(&mut out, &[]).is_err());
        assert!(
            encode_frame_into(&mut out, &vec![0u8; MAX_FRAME + 1]).is_err(),
            "超过 MAX_FRAME 的帧必须被拒绝"
        );
        assert_eq!(out, before, "校验失败不能写入半个帧");
    }

    /// 游标按借用切片解帧：粘包一次全出、位置逐步推进；载荷指针必须落在
    /// 原缓冲内部（是借用，不是每帧 `to_vec()` 拷贝出来的）。
    #[test]
    fn 帧游标_粘包零拷贝并推进位置() {
        let payloads: Vec<Vec<u8>> = vec![vec![1; 1], vec![2; 5], vec![3; 1300]];
        let mut wire = Vec::new();
        let mut offsets = Vec::new();
        for p in &payloads {
            offsets.push(wire.len() + 4);
            wire.extend_from_slice(&encode_frame(p).unwrap());
        }
        let base = wire.as_ptr() as usize;
        let mut cursor = FrameCursor::new(&wire);
        for (i, expected) in payloads.iter().enumerate() {
            let frame = cursor.next_frame().unwrap().expect("完整帧应当可解");
            assert_eq!(frame, expected.as_slice());
            assert_eq!(
                frame.as_ptr() as usize,
                base + offsets[i],
                "载荷必须借用原缓冲，不能是拷贝出的新 Vec"
            );
            assert_eq!(cursor.position(), offsets[i] + expected.len());
        }
        assert!(cursor.next_frame().unwrap().is_none());
        assert_eq!(cursor.finish(), wire.len());
    }

    /// 游标遇到半帧：不消费任何字节、位置停在半帧帧头；保留下来的尾巴补上
    /// 剩余字节后可继续解出，等价于跨两次 `read` 的重组。
    #[test]
    fn 帧游标_半帧不推进位置() {
        let first = encode_frame(&[7u8; 16]).unwrap();
        let second = encode_frame(&[9u8; 300]).unwrap();
        let split = second.len() / 2;
        let mut wire = first.clone();
        wire.extend_from_slice(&second[..split]);

        let mut cursor = FrameCursor::new(&wire);
        assert_eq!(cursor.next_frame().unwrap().unwrap(), [7u8; 16].as_slice());
        assert!(cursor.next_frame().unwrap().is_none(), "半帧必须返回未就绪");
        assert_eq!(cursor.position(), first.len(), "半帧不能推进游标");
        let consumed = cursor.finish();
        assert_eq!(&wire[consumed..], &second[..split]);

        // 模拟下一次 read：保留半帧 + 追加剩余字节，然后从半帧帧头重试。
        let mut next = wire[consumed..].to_vec();
        next.extend_from_slice(&second[split..]);
        let mut cursor = FrameCursor::new(&next);
        assert_eq!(cursor.next_frame().unwrap().unwrap(), [9u8; 300].as_slice());
        assert!(cursor.next_frame().unwrap().is_none());
        assert_eq!(cursor.finish(), next.len());
    }

    /// 非法帧头（0 长度 / 超过 MAX_FRAME）立即报错且不推进游标；坏帧之前的
    /// 完整帧仍正常返回，位置停在坏帧帧头。
    #[test]
    fn 帧游标_非法帧头报错且不消费() {
        let zero = vec![0u8; 4];
        let mut cursor = FrameCursor::new(&zero);
        let err = cursor.next_frame().unwrap_err().to_string();
        assert!(err.contains("长度为 0"), "{err}");
        assert_eq!(cursor.finish(), 0);

        let too_big = ((MAX_FRAME + 1) as u32).to_le_bytes().to_vec();
        let mut cursor = FrameCursor::new(&too_big);
        let err = cursor.next_frame().unwrap_err().to_string();
        assert!(err.contains("帧过大"), "{err}");
        assert_eq!(cursor.finish(), 0);

        let first = encode_frame(&[1u8; 8]).unwrap();
        let mut wire = first.clone();
        wire.extend_from_slice(&zero);
        let mut cursor = FrameCursor::new(&wire);
        assert_eq!(cursor.next_frame().unwrap().unwrap(), [1u8; 8].as_slice());
        assert!(cursor.next_frame().is_err(), "第二帧头非法必须报错");
        assert_eq!(cursor.finish(), first.len(), "游标只能停在坏帧帧头");
    }

    /// 帧长边界：恰好 `MAX_FRAME` 必须可解，`MAX_FRAME + 1` 必须被拒。
    #[test]
    fn 帧游标_最大帧边界() {
        let payload = vec![0x5Au8; MAX_FRAME];
        let frame = encode_frame(&payload).unwrap();
        let mut cursor = FrameCursor::new(&frame);
        assert_eq!(
            cursor.next_frame().unwrap().unwrap(),
            payload.as_slice(),
            "MAX_FRAME 大小的帧必须可解"
        );
        assert_eq!(cursor.finish(), 4 + MAX_FRAME);

        let mut over = ((MAX_FRAME + 1) as u32).to_le_bytes().to_vec();
        over.resize(4 + MAX_FRAME + 1, 0);
        let mut cursor = FrameCursor::new(&over);
        assert!(cursor.next_frame().is_err(), "MAX_FRAME + 1 必须被拒");
    }

    /// 游标与 `take_frame` 在「多帧 + 半帧尾巴」输入上的帧序列与剩余字节一致。
    #[test]
    fn 帧游标_与_take_frame_结果一致() {
        let mut wire = Vec::new();
        for i in 0..17u8 {
            wire.extend_from_slice(&encode_frame(&vec![i; 30 + i as usize * 17]).unwrap());
        }
        let tail = encode_frame(&[0xEEu8; 64]).unwrap();
        let split = 9;
        wire.extend_from_slice(&tail[..split]);

        let mut by_take = wire.clone();
        let mut taken = Vec::new();
        while let Some(pkt) = take_frame(&mut by_take).unwrap() {
            taken.push(pkt);
        }
        let mut cursor = FrameCursor::new(&wire);
        let mut borrowed = Vec::new();
        while let Some(pkt) = cursor.next_frame().unwrap() {
            borrowed.push(pkt.to_vec());
        }
        let consumed = cursor.finish();
        assert_eq!(taken, borrowed);
        assert_eq!(
            &wire[consumed..],
            by_take.as_slice(),
            "剩余半帧必须与 take_frame 逐字节一致"
        );
        assert_eq!(by_take.len(), split);
    }

    /// 微基准（默认忽略）：对比批量拆帧的旧 `take_frame` 与新 `FrameCursor`。
    ///
    /// 运行：
    /// `cargo test -p nfrp-common --release --lib 微基准_批量拆帧 -- --ignored --nocapture`
    #[test]
    #[ignore = "perf microbench：需 --release --ignored --nocapture"]
    fn 微基准_批量拆帧_游标与_take_frame() {
        use std::hint::black_box;
        use std::time::Instant;

        const BATCHES: usize = 2048;
        const FRAMES: usize = 64;
        const PAYLOAD: usize = 1400;

        let payload = vec![0xA5u8; PAYLOAD];
        let mut template = Vec::with_capacity(FRAMES * (PAYLOAD + 4));
        for _ in 0..FRAMES {
            encode_frame_into(&mut template, &payload).unwrap();
        }
        // 2048 批 × 64 帧 × 1400 B：模拟 2048 次 read 各自拿到一整批。
        let batches: Vec<Vec<u8>> = (0..BATCHES).map(|_| template.clone()).collect();
        let mut scratch = Vec::with_capacity(template.len());
        let mut sum = 0usize;

        // ① 旧形状：每帧 take_frame（to_vec + drain），缓冲每批重新填回。
        let t = Instant::now();
        for batch in &batches {
            scratch.clear();
            scratch.extend_from_slice(batch);
            while let Some(pkt) = take_frame(&mut scratch).unwrap() {
                sum += black_box(pkt.len());
            }
            assert!(scratch.is_empty());
        }
        let legacy = t.elapsed();

        // ② 新形状：游标借用切片，0 分配 / 0 拷贝。
        let t = Instant::now();
        for batch in &batches {
            let mut cursor = FrameCursor::new(batch);
            while let Some(pkt) = cursor.next_frame().unwrap() {
                sum += black_box(pkt.len());
            }
            assert_eq!(cursor.finish(), batch.len());
        }
        let cursor_time = t.elapsed();

        // ③ 新服务端形状：游标 + 每帧仅一次 to_vec。每批都重新填回 `scratch`
        // （与 ④ 相同的输入成本），差别只在拆帧方式和分配次数。
        let mut owned = Vec::with_capacity(FRAMES);
        let t = Instant::now();
        for batch in &batches {
            scratch.clear();
            scratch.extend_from_slice(batch);
            let mut cursor = FrameCursor::new(&scratch);
            while let Some(pkt) = cursor.next_frame().unwrap() {
                owned.push(black_box(pkt.to_vec()));
            }
            assert_eq!(cursor.finish(), scratch.len());
            for pkt in owned.drain(..) {
                sum += black_box(pkt.len());
            }
        }
        let clone_time = t.elapsed();

        // ④ 旧服务端形状：take_frame（to_vec + drain）后再 to_vec 一次。
        let mut legacy_owned = Vec::with_capacity(FRAMES);
        let t = Instant::now();
        for batch in &batches {
            scratch.clear();
            scratch.extend_from_slice(batch);
            while let Some(pkt) = take_frame(&mut scratch).unwrap() {
                legacy_owned.push(black_box(pkt.to_vec()));
            }
            for pkt in legacy_owned.drain(..) {
                sum += black_box(pkt.len());
            }
        }
        let legacy_server = t.elapsed();

        let frames = BATCHES * FRAMES;
        let bytes = frames * PAYLOAD;
        assert_eq!(sum, 4 * bytes);
        eprintln!(
            "take_frame (to_vec + drain): {legacy:?}  ({frames} frames, {bytes} payload bytes)"
        );
        eprintln!("FrameCursor (borrowed):      {cursor_time:?}  (0 alloc/frame)");
        eprintln!("FrameCursor + to_vec (new):  {clone_time:?}  (1 alloc/frame)");
        eprintln!("take_frame + to_vec (old):   {legacy_server:?}  (2 alloc/frame)");
    }

    // ---- IP 头解析 ----

    fn ipv4_packet(src: &str, dst: &str, proto: u8) -> Vec<u8> {
        let mut p = vec![0u8; 20];
        p[0] = 0x45; // 版本 4，头长 5 字
        p[9] = proto;
        p[12..16].copy_from_slice(&src.parse::<Ipv4Addr>().unwrap().octets());
        p[16..20].copy_from_slice(&dst.parse::<Ipv4Addr>().unwrap().octets());
        p
    }

    #[test]
    fn 解析_ipv4_头() {
        let p = ipv4_packet("100.64.0.2", "100.64.0.3", 6);
        let h = parse_ipv4(&p).unwrap();
        assert_eq!(h.src, "100.64.0.2".parse::<Ipv4Addr>().unwrap());
        assert_eq!(h.dst, "100.64.0.3".parse::<Ipv4Addr>().unwrap());
        assert_eq!(h.protocol, 6);
        assert_eq!(h.header_len, 20);
    }

    #[test]
    fn ipv6_与短包不被误解析() {
        let mut p = vec![0u8; 40];
        p[0] = 0x60; // 版本 6
        assert!(parse_ipv4(&p).is_none(), "IPv6 不能按 IPv4 解出垃圾地址");
        assert!(parse_ipv4(&[0x45, 0, 0]).is_none(), "不足 20 字节");
        // 声称头长 24 但只有 20 字节，属于坏包
        let mut bad = ipv4_packet("1.1.1.1", "2.2.2.2", 6);
        bad[0] = 0x46;
        assert!(parse_ipv4(&bad).is_none());
    }

    #[test]
    fn 识别_ping_请求() {
        let mut p = ipv4_packet("100.64.0.2", "100.64.0.3", 1);
        p.push(8); // ICMP Echo Request
        assert!(is_icmp_echo_request(&p));
        // 换成 Echo Reply 就不是请求
        let mut q = ipv4_packet("100.64.0.2", "100.64.0.3", 1);
        q.push(0);
        assert!(!is_icmp_echo_request(&q));
        // TCP 也不是
        assert!(!is_icmp_echo_request(&ipv4_packet("1.1.1.1", "2.2.2.2", 6)));
    }

    // ---- 网段与地址池 ----

    #[test]
    fn 网段解析与包含() {
        let s = Subnet::parse("100.64.0.0/24").unwrap();
        assert_eq!(s.prefix(), 24);
        assert_eq!(s.size(), 256);
        assert!(s.contains("100.64.0.5".parse().unwrap()));
        assert!(!s.contains("100.64.1.5".parse().unwrap()));
        assert_eq!(s.network(), "100.64.0.0".parse::<Ipv4Addr>().unwrap());
        assert_eq!(s.broadcast(), "100.64.0.255".parse::<Ipv4Addr>().unwrap());
        // 不写前缀默认 /24
        assert_eq!(Subnet::parse("10.1.2.3").unwrap().prefix(), 24);
    }

    #[test]
    fn 网段非法输入报错() {
        assert!(Subnet::parse("999.1.1.1/24").is_err());
        assert!(Subnet::parse("10.0.0.0/33").is_err());
        assert!(Subnet::parse("10.0.0.0/xx").is_err());
    }

    #[test]
    fn 网段主机地址排除网络号广播地址与网段外() {
        let subnet = Subnet::parse("100.64.0.0/29").unwrap();
        assert!(!subnet.is_host("100.64.0.0".parse().unwrap()));
        assert!(!subnet.is_host("100.64.0.7".parse().unwrap()));
        assert!(!subnet.is_host("100.64.1.1".parse().unwrap()));
        for i in 1..=6 {
            assert!(subnet.is_host(Ipv4Addr::new(100, 64, 0, i)));
        }
    }

    /// 分配必须**避开网络号、广播地址与网关**，否则内网会出现诡异的不通。
    #[test]
    fn 地址池避开网络号与广播() {
        let subnet = Subnet::parse("100.64.0.0/29").unwrap(); // 8 个地址
        let gateway: Ipv4Addr = "100.64.0.1".parse().unwrap();
        let mut pool = IpPool::new(subnet, gateway).unwrap();
        let mut got = Vec::new();
        for i in 0..5 {
            got.push(pool.acquire(&format!("c{i}")).expect("还有地址"));
        }
        let net: Ipv4Addr = "100.64.0.0".parse().unwrap();
        let bc: Ipv4Addr = "100.64.0.7".parse().unwrap();
        assert!(!got.contains(&net), "不能把网络号分出去");
        assert!(!got.contains(&bc), "不能把广播地址分出去");
        assert!(!got.contains(&gateway), "不能把网关地址分出去");
        // 8 个地址 - 网络号 - 广播 - 网关 = 5 个可分配，正好发完
        assert!(pool.acquire("c99").is_none(), "地址池应当已满");
    }

    #[test]
    fn 地址池幂等与回收() {
        let mut pool = IpPool::new(
            Subnet::parse("100.64.0.0/24").unwrap(),
            "100.64.0.1".parse().unwrap(),
        )
        .unwrap();
        let a = pool.acquire("alice").unwrap();
        assert_eq!(
            pool.acquire("alice").unwrap(),
            a,
            "重复申请必须拿到同一个地址"
        );
        assert_eq!(pool.leased_count(), 1);

        pool.release("alice");
        assert!(pool.get("alice").is_none());
        assert_eq!(pool.leased_count(), 0);
        // 回收后应该能被别人拿到
        let b = pool.acquire("bob").unwrap();
        assert_eq!(b, a);
    }

    #[test]
    fn 静态占用冲突时拒绝() {
        let mut pool = IpPool::new(
            Subnet::parse("100.64.0.0/24").unwrap(),
            "100.64.0.1".parse().unwrap(),
        )
        .unwrap();
        let ip: Ipv4Addr = "100.64.0.9".parse().unwrap();
        assert!(pool.claim("alice", ip));
        assert!(!pool.claim("bob", ip), "同一个地址不能被两个人占用");
        // 自动分配也不能撞上已占用的
        for i in 0..20 {
            let got = pool.acquire(&format!("u{i}")).unwrap();
            assert_ne!(got, ip, "自动分配撞上了静态占用");
        }
    }

    /// Round 24 finding 2 回归：自定义网关（`.254`）必须从自动分配中排除。
    /// 旧实现从 `size-2` 开始发，第一台客户端会拿到网关地址，随后去往它的
    /// 单播被服务端当网关流量处理（TCP/UDP 静默丢弃）。
    #[test]
    fn 地址池跳过自定义的高位网关() {
        let subnet = Subnet::parse("100.64.0.0/24").unwrap();
        let gw: Ipv4Addr = "100.64.0.254".parse().unwrap();
        let mut pool = IpPool::new(subnet, gw).unwrap();

        let first = pool.acquire("a").unwrap();
        assert_eq!(first, "100.64.0.253".parse::<Ipv4Addr>().unwrap());
        assert_ne!(first, gw, "自动分配不得把网关地址发给客户端");

        let mut got = vec![first];
        for i in 0..32 {
            got.push(pool.acquire(&format!("u{i}")).unwrap());
        }
        assert!(!got.contains(&gw), "整个自动分配过程都不得发出网关地址");
        assert_eq!(pool.leased_count(), got.len());
        assert_eq!(pool.get("a"), Some(first), "重复查询/幂等性不受影响");

        // 网关不能借显式占用（静态 IP）绕过去。
        let mut pool2 = IpPool::new(subnet, gw).unwrap();
        assert!(!pool2.claim("x", gw), "网关地址不能被静态占用");
        assert_eq!(pool2.leased_count(), 0);
    }

    /// 默认 `.1` 网关同样要保留；自动分配仍从高位开始（`.254`）。
    #[test]
    fn 地址池也保留默认网关_1_且高位分配不受影响() {
        let subnet = Subnet::parse("100.64.0.0/24").unwrap();
        let gw: Ipv4Addr = "100.64.0.1".parse().unwrap();
        let mut pool = IpPool::new(subnet, gw).unwrap();

        let first = pool.acquire("a").unwrap();
        assert_eq!(first, "100.64.0.254".parse::<Ipv4Addr>().unwrap());
        let mut got = vec![first];
        while let Some(ip) = pool.acquire(&format!("u{}", got.len())) {
            got.push(ip);
        }
        assert_eq!(
            got.len(),
            253,
            "除网络号、广播、网关外 253 个地址都应可分配"
        );
        assert!(!got.contains(&gw), "默认网关 .1 同样不能被分出去");
    }

    /// 小网段 `/30`：网关占掉一个主机位后只剩一个客户端地址；网关选 `.1`
    /// 还是 `.2` 决定最后发出去的是另一个。网络号/广播不能当网关。
    #[test]
    fn 小网段_30_只保留一个客户端地址且拒绝非法网关() {
        let subnet = Subnet::parse("100.64.0.0/30").unwrap();

        let mut p1 = IpPool::new(subnet, "100.64.0.1".parse().unwrap()).unwrap();
        assert_eq!(
            p1.acquire("a").unwrap(),
            "100.64.0.2".parse::<Ipv4Addr>().unwrap()
        );
        assert!(p1.acquire("b").is_none(), "/30 除网关外只有一个可分配地址");

        let mut p2 = IpPool::new(subnet, "100.64.0.2".parse().unwrap()).unwrap();
        assert_eq!(
            p2.acquire("a").unwrap(),
            "100.64.0.1".parse::<Ipv4Addr>().unwrap()
        );
        assert!(p2.acquire("b").is_none());

        for bad in ["100.64.0.0", "100.64.0.3", "100.64.1.1"] {
            let gw: Ipv4Addr = bad.parse().unwrap();
            assert!(
                IpPool::new(subnet, gw).is_err(),
                "{bad} 不能作为 /30 的网关"
            );
        }
        assert!(
            IpPool::new(
                Subnet::parse("100.64.0.0/31").unwrap(),
                "100.64.0.0".parse().unwrap()
            )
            .is_err(),
            "/31 连网关和客户端都放不下"
        );
    }

    /// `claim` 不能接受网段外、网络号、广播地址；这些地址不该被静态占用。
    #[test]
    fn 静态占用拒绝网段外与网络广播地址() {
        let subnet = Subnet::parse("100.64.0.0/29").unwrap();
        let gw: Ipv4Addr = "100.64.0.1".parse().unwrap();
        let mut pool = IpPool::new(subnet, gw).unwrap();
        for bad in ["100.64.0.0", "100.64.0.7", "100.64.1.1"] {
            assert!(
                !pool.claim("x", bad.parse().unwrap()),
                "{bad} 不应被静态占用"
            );
        }
        assert!(pool.claim("x", "100.64.0.2".parse().unwrap()));
        assert_eq!(pool.leased_count(), 1);
    }

    // ---- 交换机 ----

    #[test]
    fn 交换机路由与注销() {
        let mut sw = Switch::new();
        let a: Ipv4Addr = "100.64.0.2".parse().unwrap();
        let b: Ipv4Addr = "100.64.0.3".parse().unwrap();
        assert!(sw.register("default", a, "alice").is_none());
        assert!(sw.register("default", b, "bob").is_none());

        assert_eq!(sw.lookup("default", a), Some("alice"));
        assert_eq!(sw.lookup("default", b), Some("bob"));
        assert_eq!(sw.len("default"), 2);

        sw.unregister("default", "alice");
        assert_eq!(sw.lookup("default", a), None);
        assert_eq!(sw.lookup("default", b), Some("bob"), "不该误删别人的路由");
        assert_eq!(sw.len("default"), 1);
    }

    /// 不同虚拟网络必须完全隔离 —— 否则两家公司的机器会互相看得见。
    #[test]
    fn 虚拟网络之间隔离() {
        let mut sw = Switch::new();
        let a: Ipv4Addr = "100.64.0.2".parse().unwrap();
        sw.register("net-a", a, "alice");
        // 同一个 IP 在另一个网络里属于别人，互不影响
        sw.register("net-b", a, "bob");
        assert_eq!(sw.lookup("net-a", a), Some("alice"));
        assert_eq!(sw.lookup("net-b", a), Some("bob"));
        assert_eq!(sw.lookup("net-c", a), None, "没登记的网络查不到");
        sw.unregister("net-a", "alice");
        assert_eq!(sw.lookup("net-b", a), Some("bob"));
    }

    /// 回归测试（对应官方 v0.71.1 的 VNet 路由清理）：
    /// 旧会话的延迟清理**不得**删掉新会话已经登记的路由。
    ///
    /// 官方 frpc 的 route 以 visitor 名字为键，重连时新 visitor 可能先注册，
    /// 旧插件随后按名字注销，把新路由一起删掉 —— 表现为 TUN 还在、流量全黑洞。
    /// NFrp 的服务端路由以**服务端生成的唯一会话键**为 owner，天然不会被
    /// 同名旧会话误删；这条测试把这个不变量锁在 `Switch` 层。
    #[test]
    fn 旧会话清理不得删掉新会话的路由() {
        let mut sw = Switch::new();
        let ip: Ipv4Addr = "100.64.0.2".parse().unwrap();
        sw.register("default", ip, "laptop-old");
        // 新会话接手同一个 IP（模拟路由替换）
        assert_eq!(
            sw.register("default", ip, "laptop-new").as_deref(),
            Some("laptop-old")
        );
        // 旧会话的清理晚到：只能按自己的 owner 删，不能误伤 replacement
        sw.unregister("default", "laptop-old");
        assert_eq!(
            sw.lookup("default", ip),
            Some("laptop-new"),
            "旧会话清理把新会话的路由删掉了 —— 这正是官方 VNet 重连黑洞的形态"
        );
        assert!(sw.ips_of("default", "laptop-old").is_empty());
        assert_eq!(sw.ips_of("default", "laptop-new"), vec![ip]);
    }

    #[test]
    fn 抢同一个_ip_时能报出被顶掉的人() {
        let mut sw = Switch::new();
        let ip: Ipv4Addr = "100.64.0.2".parse().unwrap();
        assert!(sw.register("default", ip, "alice").is_none());
        assert_eq!(
            sw.register("default", ip, "bob").as_deref(),
            Some("alice"),
            "必须把冲突暴露出来，否则是静默劫持"
        );
        assert_eq!(sw.lookup("default", ip), Some("bob"));
        assert_eq!(sw.ips_of("default", "bob"), vec![ip]);
        assert!(sw.ips_of("default", "alice").is_empty());
    }

    /// 反向索引（`contains_ip` / `ips_of`）必须与正向表同步：
    /// 顶替要摘掉旧 owner，注销要清掉该 owner 的全部地址，且不能误伤别人。
    #[test]
    fn 反向索引在地址顶替与注销时保持一致() {
        let mut sw = Switch::new();
        let ip: Ipv4Addr = "100.64.0.2".parse().unwrap();
        let ip2: Ipv4Addr = "100.64.0.3".parse().unwrap();

        assert!(sw.register("default", ip, "alice").is_none());
        assert!(sw.register("default", ip2, "alice").is_none());
        assert!(sw.contains_ip("default", "alice", ip));
        assert!(sw.contains_ip("default", "alice", ip2));
        assert!(!sw.contains_ip("default", "bob", ip));

        // bob 顶掉 alice 的 ip：反向索引里也只能归 bob。
        assert_eq!(sw.register("default", ip, "bob").as_deref(), Some("alice"));
        assert!(!sw.contains_ip("default", "alice", ip));
        assert!(
            sw.contains_ip("default", "alice", ip2),
            "另一个地址不受影响"
        );
        assert!(sw.contains_ip("default", "bob", ip));
        assert_eq!(sw.ips_of("default", "alice"), vec![ip2]);
        assert_eq!(sw.ips_of("default", "bob"), vec![ip]);

        // 同一个 owner 重复登记同一个地址是幂等的，且不丢其他地址。
        assert_eq!(sw.register("default", ip, "bob").as_deref(), Some("bob"));
        assert_eq!(sw.ips_of("default", "bob"), vec![ip]);

        // 注销 alice 只清 alice 自己的 ip2，bob 的 ip 必须还在。
        sw.unregister("default", "alice");
        assert!(!sw.contains_ip("default", "alice", ip2));
        assert!(sw.ips_of("default", "alice").is_empty());
        assert_eq!(sw.lookup("default", ip2), None);
        assert_eq!(sw.lookup("default", ip), Some("bob"));
        assert_eq!(sw.len("default"), 1);

        sw.unregister("default", "bob");
        assert!(!sw.contains_ip("default", "bob", ip));
        assert_eq!(sw.len("default"), 0);
        assert!(sw.is_empty());
        // 重复注销是安全的。
        sw.unregister("default", "bob");
        assert!(sw.is_empty());
    }

    #[test]
    fn 反向索引按虚拟网络隔离() {
        let mut sw = Switch::new();
        let ip: Ipv4Addr = "100.64.0.2".parse().unwrap();
        sw.register("net-a", ip, "alice");
        sw.register("net-b", ip, "alice");
        assert!(sw.contains_ip("net-a", "alice", ip));
        assert!(sw.contains_ip("net-b", "alice", ip));
        assert!(!sw.contains_ip("net-c", "alice", ip));

        // net-a 里换成 bob，不影响 net-b 的 alice。
        sw.register("net-a", ip, "bob");
        assert!(!sw.contains_ip("net-a", "alice", ip));
        assert!(sw.contains_ip("net-a", "bob", ip));
        assert!(sw.contains_ip("net-b", "alice", ip));

        sw.unregister("net-a", "bob");
        assert!(sw.ips_of("net-a", "bob").is_empty());
        assert_eq!(sw.ips_of("net-b", "alice"), vec![ip]);
    }

    /// 确定性随机操作模型：register（含地址顶替）/ unregister 任意交错后，
    /// 正向表、反向索引（`contains_ip` / `ips_of`）与 `len` 必须始终和
    /// 一个朴素模型一致 —— 这是"两份索引绝不允许脱节"的回归。
    #[test]
    fn 反向索引与正向表在随机顶替注销下保持一致() {
        use std::collections::HashMap;

        let nets = ["net-a", "net-b"];
        let ips: Vec<Ipv4Addr> = ["100.64.0.2", "100.64.0.3", "100.64.0.4", "100.64.0.5"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        let clients = ["alice", "bob", "carol", "dave"];
        let mut model: HashMap<(String, Ipv4Addr), String> = HashMap::new();
        let mut sw = Switch::new();
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;

        for step in 0..2000 {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let r = (seed >> 33) as usize;
            let net = nets[r % nets.len()];
            let ip = ips[(r / 7) % ips.len()];
            let client = clients[(r / 13) % clients.len()];

            if r.is_multiple_of(5) {
                sw.unregister(net, client);
                model.retain(|(n, _), o| !(n == net && o == client));
            } else {
                let old = sw.register(net, ip, client);
                let old_model = model.insert((net.to_string(), ip), client.to_string());
                assert_eq!(
                    old.as_deref(),
                    old_model.as_deref(),
                    "step {step}: register 应返回被顶掉的原 owner"
                );
            }

            for net_c in nets {
                let expected_len = model.keys().filter(|(n, _)| n == net_c).count();
                assert_eq!(sw.len(net_c), expected_len, "step {step}: len({net_c})");
                for c in clients {
                    let mut expected: Vec<Ipv4Addr> = model
                        .iter()
                        .filter(|((n, _), o)| n == net_c && o.as_str() == c)
                        .map(|((_, ip), _)| *ip)
                        .collect();
                    expected.sort();
                    assert_eq!(sw.ips_of(net_c, c), expected, "step {step}: ips_of");
                    for ip_c in &ips {
                        assert_eq!(
                            sw.contains_ip(net_c, c, *ip_c),
                            expected.contains(ip_c),
                            "step {step}: contains_ip({net_c}, {c}, {ip_c})"
                        );
                    }
                }
                for ip_c in &ips {
                    let expected = model.get(&(net_c.to_string(), *ip_c)).map(|s| s.as_str());
                    assert_eq!(
                        sw.lookup(net_c, *ip_c),
                        expected,
                        "step {step}: lookup({net_c}, {ip_c})"
                    );
                }
            }
        }
    }

    // ---- 配置 ----

    #[test]
    fn 配置默认关闭() {
        let c = VirtualNetConfig::default();
        assert!(!c.is_enabled(), "默认不能启用虚拟网络");
        assert_eq!(c.mtu, 1400);
        assert_eq!(c.network, "default");
        assert_eq!(
            c.server_port, 0,
            "服务端不写端口 = 不启用（不能静默开 7003）"
        );
        assert_eq!(c.effective_server_port(), DEFAULT_VNET_SERVER_PORT);
        assert!(c.validate().is_ok());
    }

    /// 官方 v0.72.1 的 `virtualNet` 只有 `address`（没有 `serverPort`）：
    /// 客户端必须能落到默认端口，不能因为缺 NFRP 私有字段而拒绝启动。
    #[test]
    fn 官方_address_only_配置落到默认端口() {
        let c = VirtualNetConfig {
            address: "100.86.1.1/24".into(),
            ..Default::default()
        };
        assert!(c.is_enabled());
        assert!(c.validate().is_ok());
        assert_eq!(c.effective_server_port(), DEFAULT_VNET_SERVER_PORT);

        let explicit = VirtualNetConfig {
            address: "100.86.1.1/24".into(),
            server_port: 7501,
            ..Default::default()
        };
        assert_eq!(explicit.effective_server_port(), 7501);
        assert_eq!(c.effective_server_port(), DEFAULT_VNET_SERVER_PORT);
    }

    /// 文档里的 `[vnet] bindPort` 写法也要能落到 `server_port`。
    #[test]
    fn bind_port_别名也能解析() {
        let c: VirtualNetConfig = toml::from_str("bindPort = 7501\nsubnet = \"100.64.0.0/24\"\n")
            .expect("bindPort 应作为 serverPort 的别名被接受");
        assert_eq!(c.server_port, 7501);
    }

    #[test]
    fn 配置校验() {
        let c = VirtualNetConfig {
            address: "100.64.0.2/24".into(),
            ..Default::default()
        };
        assert!(c.is_enabled() && c.validate().is_ok());

        let bad = VirtualNetConfig {
            address: "不是IP".into(),
            ..Default::default()
        };
        assert!(bad.validate().is_err());

        let bad_mtu = VirtualNetConfig {
            auto_assign: true,
            mtu: 100,
            ..Default::default()
        };
        assert!(bad_mtu.validate().is_err());
    }

    /// 注册消息要能过 JSON 往返 —— 它是跨进程的，字段名写错会静默丢字段。
    #[test]
    fn 注册消息往返() {
        let r = VnetRegister {
            client: "c1".into(),
            network: "default".into(),
            address: "100.64.0.2".into(),
            token: "t".into(),
            timestamp: 123,
        };
        let s = serde_json::to_string(&r).unwrap();
        let back: VnetRegister = serde_json::from_str(&s).unwrap();
        assert_eq!(back.client, "c1");
        assert_eq!(back.address, "100.64.0.2");

        // 省略可选字段也要能解（老客户端 / 手写配置）
        let minimal: VnetRegister = serde_json::from_str(r#"{"client":"c1"}"#).unwrap();
        assert_eq!(minimal.network, "default");
        assert!(minimal.address.is_empty());
    }

    #[test]
    fn 应答消息只带必要字段() {
        let r = VnetRegisterResp {
            ok: false,
            error: "网段满了".into(),
            address: String::new(),
            subnet: String::new(),
            gateway: String::new(),
            mtu: 0,
        };
        let s = serde_json::to_string(&r).unwrap();
        assert!(s.contains("error"), "{s}");
        assert!(!s.contains("address"), "空字段不该出现在报文里：{s}");
    }

    /// 造一个真的 ICMP Echo Request（`ping` 发出来的就是长这样）。
    fn echo_request(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
        let mut icmp = vec![8, 0, 0, 0, 0, 1, 0, 1];
        icmp.extend_from_slice(payload);
        let sum = checksum(&icmp);
        icmp[2..4].copy_from_slice(&sum.to_be_bytes());

        let mut pkt = vec![0u8; 20];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&((20 + icmp.len()) as u16).to_be_bytes());
        pkt[8] = 64; // TTL
        pkt[9] = 1; // ICMP
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        let ip_sum = checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&ip_sum.to_be_bytes());
        pkt.extend_from_slice(&icmp);
        pkt
    }

    /// 网关应答必须是**一个能被内核接受的合法包**：
    /// 地址对调、类型 8→0，两个校验和都要重新算对。
    /// 校验和算错的表现是 `ping` 一直超时且毫无提示 —— 这里由构造出来的
    /// 请求包自己验证：把应答再"反转"一次应当又能通过校验。
    #[test]
    fn 网关能正确回_ping() {
        let me = Ipv4Addr::new(100, 64, 0, 2);
        let gw = Ipv4Addr::new(100, 64, 0, 1);
        let req = echo_request(me, gw, b"hello-nfrp!"); // 载荷为奇数长

        assert!(is_icmp_echo_request(&req));
        let rep = icmp_echo_reply(&req).expect("网关应当应答发往自己的 echo request");

        let h = parse_ipv4(&rep).unwrap();
        assert_eq!(h.src, gw, "应答的源地址必须是网关");
        assert_eq!(h.dst, me, "应答的目的地址必须是发起方");
        assert_eq!(h.protocol, 1);
        assert_eq!(rep[20], 0, "ICMP 类型必须是 Echo Reply(0)");
        assert_eq!(rep[24..26], req[24..26], "identifier 要原样带回");
        assert_eq!(rep[26..28], req[26..28], "sequence 要原样带回");
        assert_eq!(&rep[28..], &req[28..], "载荷必须原样带回");

        // 两个校验和都得是自洽的：重算一遍结果必须为 0
        assert_eq!(checksum(&rep[..20]), 0, "IP 头校验和不对");
        assert_eq!(checksum(&rep[20..]), 0, "ICMP 校验和不对");
    }

    #[test]
    fn 校验和覆盖奇数长度() {
        // RFC 1071 的经典样例
        assert_eq!(
            checksum(&[0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7]),
            0x220d
        );
        // 奇数长度末尾要补 0 参与计算
        assert_eq!(
            checksum(&[0x01, 0x02, 0x03]),
            checksum(&[0x01, 0x02, 0x03, 0x00])
        );
    }

    #[test]
    fn 不该由网关应答的包要拒绝() {
        let me = Ipv4Addr::new(100, 64, 0, 2);
        let gw = Ipv4Addr::new(100, 64, 0, 1);
        // 已经是 Echo Reply（类型 0）—— 别再回一次，否则就是 ping-pong 死循环
        let mut rep = echo_request(me, gw, b"x");
        rep[20] = 0;
        assert!(!is_icmp_echo_request(&rep));
        assert!(icmp_echo_reply(&rep).is_none());

        // 非 ICMP
        let mut tcp = echo_request(me, gw, b"x");
        tcp[9] = 6;
        assert!(icmp_echo_reply(&tcp).is_none());

        // 截断的包不能 panic
        assert!(icmp_echo_reply(&[]).is_none());
        assert!(icmp_echo_reply(&echo_request(me, gw, b"x")[..24]).is_none());
    }
}
