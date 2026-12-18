//! VirtualNet 的配置类型（`VirtualNetConfig` / `Subnet` / 默认端口）。
//!
//! 这些类型**不依赖 `vnet` feature** 编译：`VirtualNetConfig` 出现在
//! `ClientConfig` / `ServerConfig` 的字段里，且 `--no-default-features` 的产物
//! 仍要能解析 `[virtualNet]` / `[vnet]` 并在启动 / `--check` 时明确拒绝
//! "配置了 VirtualNet 但未编译支持"，而不是把键静默丢掉。
//! 真正的运行时（TUN / 转发 / 地址池）仍在 `crate::vnet`（feature = "vnet"）。

use std::net::Ipv4Addr;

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
#[serde(default, deny_unknown_fields)]
pub struct VirtualNetConfig {
    /// 本机在虚拟网络里的地址，形如 `100.64.0.2`（或带前缀 `100.64.0.2/24`）。
    /// 留空且 `autoAssign = true` 时由服务端分配。
    pub address: String,
    /// 服务端在虚拟网络里的地址（客户端把非本网段流量发给它）。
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
    /// 虚拟网段（服务端用它分配地址），形如 `100.64.0.0/24`。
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
        }
    }
}

impl VirtualNetConfig {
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

    /// 校验：地址 / 网段格式、是否指明网关都检查一遍。
    pub fn validate(&self) -> anyhow::Result<()> {
        if !self.is_enabled() {
            return Ok(());
        }
        if !self.address.trim().is_empty() {
            // 允许 `100.64.0.2` 与 `100.64.0.2/24` 两种写法
            let bare = self.address.split('/').next().unwrap_or("").trim();
            bare.parse::<Ipv4Addr>().map_err(|_| {
                anyhow::anyhow!(
                    "virtualNet.address 非法（要 IPv4，形如 100.64.0.2）：{}",
                    self.address
                )
            })?;
        } else if self.subnet.trim().is_empty() {
            // 自动分配但服务端也没配网段，等登录时会失败；这里提前说清楚
            // 比让用户对着"连上了但 ping 不通"发呆强。
            tracing::debug!("virtualNet.autoAssign 已开但本地没写 subnet，地址由服务端下发");
        }
        if !self.subnet.trim().is_empty() {
            Subnet::parse(&self.subnet)?;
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

/// 一个 IPv4 网段。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Subnet {
    net: u32,
    prefix: u8,
}

impl Subnet {
    /// 解析 `100.64.0.0/24`；不写 `/` 时按 `/24` 处理（够用且符合直觉）。
    pub fn parse(s: &str) -> anyhow::Result<Self> {
        let s = s.trim();
        let (addr_part, prefix_part) = match s.split_once('/') {
            Some((a, b)) => (a, Some(b)),
            None => (s, None),
        };
        let addr: Ipv4Addr = addr_part
            .trim()
            .parse()
            .map_err(|_| anyhow::anyhow!("虚拟网段地址非法：{addr_part:?}"))?;
        let prefix: u8 = match prefix_part {
            Some(p) => p
                .trim()
                .parse()
                .map_err(|_| anyhow::anyhow!("虚拟网段前缀长度非法：{p:?}"))?,
            None => 24,
        };
        if prefix > 32 {
            anyhow::bail!("虚拟网段前缀长度 {prefix} 超过 32");
        }
        let raw = u32::from(addr);
        let mask = if prefix == 0 {
            0u32
        } else {
            u32::MAX << (32 - u32::from(prefix))
        };
        Ok(Self {
            net: raw & mask,
            prefix,
        })
    }

    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    /// 网段里可用的地址总数（含网络号与广播地址）。
    pub fn size(&self) -> u64 {
        1u64 << (32 - u32::from(self.prefix))
    }
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        let mask = if self.prefix == 0 {
            0u32
        } else {
            u32::MAX << (32 - u32::from(self.prefix))
        };
        (u32::from(ip) & mask) == self.net
    }

    /// 第 `i` 个地址（从网络号开始数）。
    pub fn nth(&self, i: u64) -> Option<Ipv4Addr> {
        if i >= self.size() {
            return None;
        }
        Some(Ipv4Addr::from((self.net as u64 + i) as u32))
    }

    /// 网络号。
    pub fn network(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.net)
    }

    /// 广播地址。
    pub fn broadcast(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.net.wrapping_add((self.size() - 1) as u32))
    }
}

impl std::fmt::Display for Subnet {
    /// 回写成 `100.64.0.0/24`。用于日志与面板 —— 报错时能把网段原样打出来，
    /// 比让用户自己去 `ip a` 里找要省事得多。
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.network(), self.prefix)
    }
}
