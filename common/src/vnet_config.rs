//! VirtualNet 的配置类型（`VirtualNetConfig` / `Subnet` / 默认端口）。
//!
//! 这些类型**不依赖 `vnet` feature** 编译：`VirtualNetConfig` 出现在
//! `ClientConfig` / `ServerConfig` 的字段里，且 `--no-default-features` 的产物
//! 仍要能解析 `[virtualNet]` / `[vnet]` 并在启动 / `--check` 时明确拒绝
//! "配置了 VirtualNet 但未编译支持"，而不是把键静默丢掉。
//! 真正的运行时（TUN / 转发 / 地址池）仍在 `crate::vnet`（feature = "vnet"）。
//!
//! 地址 / 网段同时支持 IPv4 与 IPv6（官方 v0.72.1 的 `virtualNet.address` 会
//! 原样交给 `net.ParseCIDR` / `netlink.AddrAdd`，`fd00::2/64` 同样可用）：
//! 网段是 IPv4 还是 IPv6 由地址本身决定；地址族不匹配会被显式拒绝，绝不把
//! IPv6 地址当成 IPv4 解析出一串垃圾地址。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// 配置
// ---------------------------------------------------------------------------

/// 客户端没有写 `[virtualNet] serverPort` 时的默认 VirtualNet 端口。
///
/// 官方 frp 的 `virtualNet` 配置（v0.72.1）只有 `address`，没有端口字段 ——
/// 官方把 VirtualNet 挂在 stcp 工作连接上，不需要独立端口。NFrp 的 VirtualNet
/// 走服务端 `vnet_port` 的独立连接，因此必须知道端口。为了能直接吃下官方那种
/// **address-only** 配置，这里约定一个默认端口（与文档里的 `[vnet] bindPort`
/// 示例一致）。用户仍可用 `serverPort` 显式覆盖。
///
/// 服务端的 `[vnet] serverPort` / 顶层 `vnet_port` 不受这个默认值影响：
/// 服务端不写端口 = 不启用 VirtualNet（老行为不变）。
pub const DEFAULT_VNET_SERVER_PORT: u16 = 7003;

/// 虚拟网络配置（客户端 `[virtualNet]` / 服务端 `[vnet]`）。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct VirtualNetConfig {
    /// 本机在虚拟网络里的地址，形如 `100.64.0.2` / `100.64.0.2/24`，
    /// 或 IPv6 的 `fd00::2` / `fd00::2/64`。
    /// 留空且 `autoAssign = true` 时由服务端分配。
    pub address: String,
    /// 服务端在虚拟网络里的地址（客户端把非本网段流量发给它）。
    /// 可为 IPv4 或 IPv6；留空时服务端取网段里第一个可用地址。
    pub gateway: String,
    /// 由服务端自动分配地址。
    ///
    /// 官方 frp 的 vnet 走 DHCP 式的自动分配；这里用服务端地址池，
    /// 客户端登录时申请、断线时归还。
    #[serde(rename = "autoAssign")]
    pub auto_assign: bool,
    /// 虚拟网络名。同名客户端互通，不同名互相隔离 ——
    /// 一台服务端可以同时承载多个互不相干的虚拟网络。
    #[serde(default = "default_network")]
    pub network: String,
    /// 虚拟网段（服务端用它分配地址），形如 `100.64.0.0/24` 或 `fd00::/64`。
    pub subnet: String,
    /// MTU。默认 1400：隧道本身有开销，取小了比被分片强。
    #[serde(default = "default_mtu")]
    pub mtu: u32,
    /// **服务端** VirtualNet 的监听端口（客户端填这一项指路）。
    ///
    /// 服务端自己用顶层 `vnet_port`（两者等价，写哪个都认）。
    /// 单独一个端口而不是复用控制端口：虚拟网络是长时间高速的纯数据流，
    /// 混在控制通道里会拖慢心跳与面板命令，出故障时也不好隔离。
    #[serde(
        default,
        rename = "serverPort",
        alias = "port",
        alias = "bindPort",
        alias = "bind_port"
    )]
    pub server_port: u16,
    /// VirtualNet 线协议模式（NFrp 扩展）。
    ///
    /// * 空 / `"native"`（默认）：NFrp 原生 `vnet_port` 控制面，保持旧行为；
    /// * `"official"`：官方 frp v0.72.1 的 STCP `virtual_net` 插件线协议；
    ///   此时需要显式 `address`，不使用 `autoAssign` / `serverPort`。
    ///
    /// **官方 frpc v0.72.1 不认这个字段**（实测会打印 `json: unknown field "mode"`
    /// 并停止加载）；这一行只加在 NFRP 客户端上，官方 frpc 对端保持标准配置
    /// （`virtualNet.address` / `featureGates.VirtualNet` / 两个 `virtual_net` 插件）即可。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub mode: String,
}

pub(crate) fn default_network() -> String {
    "default".into()
}

fn default_mtu() -> u32 {
    1400
}

impl Default for VirtualNetConfig {
    fn default() -> Self {
        Self {
            address: String::new(),
            gateway: String::new(),
            auto_assign: false,
            network: default_network(),
            subnet: String::new(),
            mtu: default_mtu(),
            server_port: 0,
            mode: String::new(),
        }
    }
}

/// 解析 IPv4 / IPv6 的 `ip` 或 `ip/prefix` 形式。
///
/// 前缀可省略：IPv4 沿用历史默认 `/24`，IPv6 默认 `/64`（IPv6 单段网卡地址的
/// 常规前缀）。IPv4 前缀上限 32、IPv6 上限 128，越界立即报错。
///
/// `virtualNet.address` 的官方写法是带前缀的 CIDR（如 `fd00::2/64`），而
/// NFrp 历史配置允许不带前缀；两者在这里统一处理。注意只解析**主机地址**，
/// 不会把主机位清零 —— 清零（取网络号）是 [`Subnet::parse`] 的职责。
pub fn parse_ip_spec(s: &str) -> anyhow::Result<(IpAddr, u8)> {
    let s = s.trim();
    let (addr_part, prefix_part) = match s.split_once('/') {
        Some((a, b)) => (a.trim(), Some(b.trim())),
        None => (s, None),
    };
    if addr_part.is_empty() {
        anyhow::bail!("IP 地址为空");
    }
    let ip: IpAddr = addr_part
        .parse()
        .map_err(|_| anyhow::anyhow!("IP 地址非法：{addr_part:?}（要 IPv4 或 IPv6）"))?;
    let default_prefix = if ip.is_ipv4() { 24 } else { 64 };
    let prefix: u8 = match prefix_part {
        Some(p) => p
            .parse()
            .map_err(|_| anyhow::anyhow!("前缀长度非法：{p:?}"))?,
        None => default_prefix,
    };
    let max = if ip.is_ipv4() { 32 } else { 128 };
    if prefix > max {
        anyhow::bail!("前缀长度 {prefix} 超过 {max}");
    }
    Ok((ip, prefix))
}

impl VirtualNetConfig {
    /// 是否显式选择了官方 frp 的 STCP VirtualNet 线协议。
    pub fn is_official_mode(&self) -> bool {
        self.mode.trim().eq_ignore_ascii_case("official")
    }

    /// 当前模式名（校验用；空值等价于 `native`）。
    pub fn normalized_mode(&self) -> &str {
        let m = self.mode.trim();
        if m.is_empty() {
            "native"
        } else {
            m
        }
    }

    /// 是否要用虚拟网络：写了地址、或者要求自动分配。
    pub fn is_enabled(&self) -> bool {
        !self.address.trim().is_empty() || self.auto_assign
    }

    /// 客户端实际使用的服务端 VirtualNet 端口。
    ///
    /// 官方 frp（v0.72.1）的 `virtualNet` 只有 `address` / `autoAssign` 这类字段，
    /// 没有 `serverPort`。NFrp 的 VirtualNet 走独立 `vnet_port`，所以在没有显式
    /// 配置端口时回退到 [`DEFAULT_VNET_SERVER_PORT`]。服务端请把 `vnet_port`
    /// （或 `[vnet] serverPort`）配成同一个值；若用了别的端口，客户端写
    /// `serverPort` 即可。
    ///
    /// 注意：只有**客户端**该用这个方法。服务端 `vnet.server_port == 0` 表示
    /// “没配端口 ⇒ 不启用 VirtualNet”，不能默认成 7003，否则仅写 `[vnet] subnet`
    /// 就会意外开始监听。
    pub fn effective_server_port(&self) -> u16 {
        if self.server_port == 0 {
            DEFAULT_VNET_SERVER_PORT
        } else {
            self.server_port
        }
    }

    /// 校验：地址 / 网段 / 网关格式、地址族是否一致都检查一遍。
    ///
    /// 地址与网关允许 IPv4 / IPv6；同一份配置里的地址、网段、网关必须是同一
    /// 地址族（否则登录时服务端必然因"不在网段内"拒绝，提前说清楚更好）。
    pub fn validate(&self) -> anyhow::Result<()> {
        let mode = self.normalized_mode();
        if !mode.eq_ignore_ascii_case("native") && !mode.eq_ignore_ascii_case("official") {
            anyhow::bail!(
                "virtualNet.mode = {:?} 不支持（可选 native / official；留空 = native）",
                self.mode
            );
        }
        if self.is_official_mode() {
            if self.address.trim().is_empty() {
                anyhow::bail!(
                    "virtualNet.mode = \"official\" 必须显式配置 virtualNet.address\
                     （官方协议没有地址分配；autoAssign 仅 native 模式支持）"
                );
            }
            if self.auto_assign {
                anyhow::bail!(
                    "virtualNet.autoAssign 仅 native 模式支持；official 模式请显式填写 virtualNet.address"
                );
            }
            // 这些是 native 控制面的字段；official 模式不会使用它们。拒绝而不是
            // 静默忽略，避免"按 native 配了 serverPort / subnet，却以为 official
            // 也在用同一个端口/网段"的误判。
            let native_only = [
                (self.server_port != 0, "serverPort"),
                (!self.gateway.trim().is_empty(), "gateway"),
                (!self.subnet.trim().is_empty(), "subnet"),
                (
                    !self.network.trim().is_empty() && self.network.trim() != default_network(),
                    "network",
                ),
            ];
            if let Some((_, field)) = native_only.into_iter().find(|(used, _)| *used) {
                anyhow::bail!(
                    "virtualNet.{field} 是 native 模式字段，official 模式不使用；\
                     请删除该字段或把 virtualNet.mode 改回 native"
                );
            }
        }
        if !self.is_enabled() {
            return Ok(());
        }
        let subnet = if self.subnet.trim().is_empty() {
            None
        } else {
            Some(Subnet::parse(&self.subnet)?)
        };

        if !self.address.trim().is_empty() {
            let (addr, _prefix) = parse_ip_spec(&self.address)
                .map_err(|e| anyhow::anyhow!("virtualNet.address 非法（要 IPv4 或 IPv6）：{e}"))?;
            if let Some(subnet) = subnet {
                if addr.is_ipv4() != subnet.is_v4() {
                    anyhow::bail!(
                        "virtualNet.address {addr} 与 subnet {subnet} 地址族不一致（一个 IPv4 一个 IPv6）"
                    );
                }
            }
        } else if self.subnet.trim().is_empty() {
            // 自动分配但服务端也没配网段，等登录时会失败；这里提前说清楚
            // 比让用户对着"连上了但 ping 不通"发呆强。
            tracing::debug!("virtualNet.autoAssign 已开但本地没写 subnet，地址由服务端下发");
        }

        if !self.gateway.trim().is_empty() {
            let (gw, _prefix) = parse_ip_spec(&self.gateway)
                .map_err(|e| anyhow::anyhow!("virtualNet.gateway 非法（要 IPv4 或 IPv6）：{e}"))?;
            if let Some(subnet) = subnet {
                if gw.is_ipv4() != subnet.is_v4() {
                    anyhow::bail!(
                        "virtualNet.gateway {gw} 与 subnet {subnet} 地址族不一致（一个 IPv4 一个 IPv6）"
                    );
                }
                if !subnet.contains(gw) {
                    anyhow::bail!("virtualNet.gateway {gw} 不在网段 {subnet} 里");
                }
                if !subnet.is_host(gw) {
                    anyhow::bail!(
                        "virtualNet.gateway {gw} 必须是 {subnet} 内的可用主机地址（不能是网络号或广播地址）"
                    );
                }
            }
        }

        if self.mtu < 576 || self.mtu > 65535 {
            anyhow::bail!("virtualNet.mtu 应在 576..=65535，收到 {}", self.mtu);
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// 网段与地址池
// ---------------------------------------------------------------------------

/// 一个 IPv4 或 IPv6 网段。
///
/// 地址族由构造时的地址决定；`contains` / `nth` 不会跨地址族匹配。
/// IPv6 没有广播地址：`is_host` 只排除网络号（子网路由器任播地址），
/// 最后一个地址仍可分配给主机。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Subnet {
    net: IpAddr,
    prefix: u8,
}

fn mask_v4(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix))
    }
}

fn mask_v6(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - u32::from(prefix))
    }
}

impl Subnet {
    /// 解析 `100.64.0.0/24` 或 `fd00::/64`；不写 `/` 时 IPv4 按 `/24`、
    /// IPv6 按 `/64` 处理（够用且符合直觉）。主机位会按前缀清零。
    pub fn parse(s: &str) -> anyhow::Result<Self> {
        let (ip, prefix) =
            parse_ip_spec(s).map_err(|e| anyhow::anyhow!("虚拟网段 {:?} 非法：{e}", s.trim()))?;
        let net = match ip {
            IpAddr::V4(v4) => IpAddr::V4(Ipv4Addr::from(u32::from(v4) & mask_v4(prefix))),
            IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask_v6(prefix))),
        };
        Ok(Self { net, prefix })
    }

    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    /// 是否是 IPv4 网段。
    pub fn is_v4(&self) -> bool {
        self.net.is_ipv4()
    }

    /// 是否是 IPv6 网段。
    pub fn is_v6(&self) -> bool {
        self.net.is_ipv6()
    }

    /// 网段里地址总数（含网络号；IPv4 还含广播地址）。
    ///
    /// IPv6 `/0` 的地址数是 2^128，超过 `u128` 能表示的最大值，这里按
    /// `u128::MAX` 饱和；其它前缀（`/1`…`/128`）都是精确值。
    pub fn size(&self) -> u128 {
        match self.net {
            IpAddr::V4(_) => 1u128 << (32 - u32::from(self.prefix)),
            IpAddr::V6(_) => {
                if self.prefix == 0 {
                    u128::MAX
                } else {
                    1u128 << (128 - u32::from(self.prefix))
                }
            }
        }
    }

    /// 网段里最大可索引的地址序号（`size - 1`，`/0` 也能正确表示）。
    pub fn max_index(&self) -> u128 {
        match self.net {
            IpAddr::V4(_) => (1u128 << (32 - u32::from(self.prefix))) - 1,
            IpAddr::V6(_) => u128::MAX >> self.prefix,
        }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.net, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                (u32::from(ip) & mask_v4(self.prefix)) == u32::from(net)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                (u128::from(ip) & mask_v6(self.prefix)) == u128::from(net)
            }
            _ => false,
        }
    }

    /// 是否是网段内**可分配给主机**的地址。
    ///
    /// IPv4 排除网络号与广播地址；IPv6 没有广播地址，只排除网络号
    /// （子网路由器任播地址），网段最后一个地址仍是普通单播地址。
    /// 网关校验与地址池都走这一条，避免两边口径不一致。
    pub fn is_host(&self, ip: IpAddr) -> bool {
        self.contains(ip) && ip != self.network() && (self.is_v6() || ip != self.broadcast())
    }

    /// 是否是 IPv4 广播地址（`255.255.255.255` 或本网段广播地址）。
    ///
    /// IPv6 没有广播语义，恒为 `false`（组播仍按普通单播查路由）。
    pub fn is_broadcast(&self, ip: IpAddr) -> bool {
        self.is_v4() && (ip == self.broadcast() || ip == IpAddr::V4(Ipv4Addr::BROADCAST))
    }

    /// 第 `i` 个地址（从网络号开始数）。
    pub fn nth(&self, i: u128) -> Option<IpAddr> {
        if i > self.max_index() {
            return None;
        }
        Some(match self.net {
            IpAddr::V4(net) => IpAddr::V4(Ipv4Addr::from(u32::from(net) + i as u32)),
            IpAddr::V6(net) => IpAddr::V6(Ipv6Addr::from(u128::from(net) + i)),
        })
    }

    /// 网络号。
    pub fn network(&self) -> IpAddr {
        self.net
    }

    /// 广播地址。
    ///
    /// 仅 IPv4 有广播语义；IPv6 返回网段最后一个地址（见 [`Self::is_host`]，
    /// 它不会被当成广播地址排除）。
    pub fn broadcast(&self) -> IpAddr {
        self.nth(self.max_index()).expect("max_index 一定在网段内")
    }
}

impl std::fmt::Display for Subnet {
    /// 回写成 `100.64.0.0/24` / `fd00::/64`。用于日志与面板 —— 报错时能把网段
    /// 原样打出来，比让用户自己去 `ip a` 里找要省事得多。
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.network(), self.prefix)
    }
}
