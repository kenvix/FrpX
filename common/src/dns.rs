//! 自定义 DNS 解析（官方 frpc 的 `dnsServer`）。
//!
//! # 语义
//!
//! 官方注释（`pkg/config/v1/client.go`）：
//!
//! > DNSServer specifies a DNS server address for FRPC to use.
//! > If this value is empty, the system default will be used.
//!
//! 也就是说它**只改 frpc 自己**解析服务端地址时用的 DNS，不动系统设置。
//!
//! # 为什么自己实现，不引 `hickory-dns`
//!
//! 需要的只是"查一个 A / AAAA 记录"：
//!
//! * `hickory-resolver` 会带进十几个 crate（含 TLS、缓存、DNSSEC 相关）；
//! * 而 DNS 报文格式在这个用途下极简（一问一答，A/AAAA），
//!   手写解析约 150 行、可完整单测，且报文解析**没有 unsafe**
//!   （仅 Windows 接口名 zone 查表用到一小段 `GetAdaptersAddresses` FFI）。
//!
//! 对"内网自建 DNS 才能解析服务端域名"这种场景，这就够了。
//!
//! # 安全
//!
//! * 只接受 `UDP 53` 的明文查询（与系统 stub resolver 一致）；
//! * 校验事务 ID 与问题段回显，避免被无关应答污染；
//! * 有超时（默认 5 秒）与重试上限，不会卡死启动流程。

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{anyhow, bail, Context, Result};
use tokio::net::UdpSocket;

/// 单次查询的默认超时。
const QUERY_TIMEOUT: Duration = Duration::from_secs(5);
/// MCU 上限，防止畸形应答把内存吃穿。
const MAX_RESP: usize = 4096;

/// 操作系统 hosts 文件路径。
///
/// 与 Go `PreferGo` resolver 的 `files` 来源读取的是同一个文件：Linux / macOS
/// 为 `/etc/hosts`，Windows 为 `%SystemRoot%\System32\drivers\etc\hosts`。
fn hosts_file_path() -> PathBuf {
    #[cfg(windows)]
    {
        if let Some(root) = std::env::var_os("SystemRoot") {
            let path = PathBuf::from(root)
                .join("System32")
                .join("drivers")
                .join("etc")
                .join("hosts");
            if path.is_file() {
                return path;
            }
        }
        PathBuf::from(r"C:\Windows\System32\drivers\etc\hosts")
    }
    #[cfg(not(windows))]
    {
        PathBuf::from("/etc/hosts")
    }
}

fn normalize_hostname(name: &str) -> String {
    name.trim().trim_end_matches('.').to_lowercase()
}

/// 带 IPv6 scope id 的 IP 地址。
///
/// `IpAddr` 装不下 `%zone`（例如 `fe80::1%12` 的 scope id 12）：解析成
/// `SocketAddr` 时必须把它带进 `SocketAddrV6::scope_id`，否则 link-local
/// 地址无法确定从哪个接口出去。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ScopedIp {
    ip: IpAddr,
    scope_id: u32,
}

impl ScopedIp {
    fn plain(ip: IpAddr) -> Self {
        Self { ip, scope_id: 0 }
    }

    fn to_socket_addr(self, port: u16) -> SocketAddr {
        match self.ip {
            IpAddr::V4(v4) => SocketAddr::V4(SocketAddrV4::new(v4, port)),
            IpAddr::V6(v6) => SocketAddr::V6(SocketAddrV6::new(v6, port, 0, self.scope_id)),
        }
    }
}

/// 解析 IP 字面量，允许 IPv6 带 `%<scope>`（如 `fe80::1%12`）。
///
/// `Ipv4Addr` / `Ipv6Addr` 的 `FromStr` 都不接受 `%`；`SocketAddr` 的解析
/// 虽然支持带 zone 的**方括号**形式，却必须同时带端口，且 `%eth0` 这类
/// 接口名在标准库里无法转换。这里负责主机部分，让 hosts 条目与
/// `host:port` 目标都能保留 scope id。
///
/// zone 接受数字接口索引（`SocketAddrV6::scope_id` / Windows `%12` 的语义）；
/// Unix 上用 `if_nametoindex`、Windows 上用 `GetAdaptersAddresses` 的
/// `FriendlyName -> IfIndex` 映射把接口名（`%eth0` / `%Ethernet` / `%vgate0`）
/// 换算成索引 —— 与 Go `net` 包在 Windows 上接受网卡 FriendlyName 的行为一致。
fn parse_scoped_ip(s: &str) -> Option<ScopedIp> {
    let s = s.trim();
    if let Some((ip, zone)) = s.split_once('%') {
        let v6: Ipv6Addr = ip.parse().ok()?;
        let scope_id = parse_scope_id(zone)?;
        return Some(ScopedIp {
            ip: IpAddr::V6(v6),
            scope_id,
        });
    }
    Some(ScopedIp::plain(s.parse::<IpAddr>().ok()?))
}

/// Windows 网卡 FriendlyName -> 接口索引。
///
/// Go 的 `net` 包在 Windows 上用 `GetAdaptersAddresses` 的
/// `aa.FriendlyName -> aa.IfIndex`（为 0 时用 `Ipv6IfIndex`）解析 `%zone`
/// （`net/interface_windows.go`），所以 `fe80::1%Ethernet` / `%vgate0` 在官方
/// frpc 上可用。此前这里只在 `cfg(unix)` 下调用 `if_nametoindex`，Windows
/// 只认数字 `%12`，带网卡名的 hosts 条目 / `dnsServer` 直接被丢掉。
///
/// 不引 `windows-sys` 依赖：按项目既有风格（`vnet/tun_windows.rs`）直接声明
/// 需要的 Win32 原型。只定义到 `Ipv6IfIndex` 为止的字段（与 Go
/// `internal/syscall/windows.IpAdapterAddresses` 同布局）。
#[cfg(windows)]
mod windows_iface {
    use std::ffi::c_void;

    #[repr(C)]
    struct IpAdapterAddresses {
        /// `union { ULONG Length; IF_INDEX IfIndex; }`；小端下高 32 位即 IfIndex。
        length: u32,
        if_index: u32,
        next: *mut IpAdapterAddresses,
        adapter_name: *mut u8,
        first_unicast_address: *mut c_void,
        first_anycast_address: *mut c_void,
        first_multicast_address: *mut c_void,
        first_dns_server_address: *mut c_void,
        dns_suffix: *mut u16,
        description: *mut u16,
        friendly_name: *mut u16,
        physical_address: [u8; 8],
        physical_address_length: u32,
        flags: u32,
        mtu: u32,
        if_type: u32,
        oper_status: u32,
        ipv6_if_index: u32,
        zone_indices: [u32; 16],
        first_prefix: *mut c_void,
    }

    const AF_UNSPEC: u32 = 0;
    const GAA_FLAG_SKIP_UNICAST: u32 = 0x1;
    const GAA_FLAG_SKIP_ANYCAST: u32 = 0x2;
    const GAA_FLAG_SKIP_MULTICAST: u32 = 0x4;
    const GAA_FLAG_SKIP_DNS_SERVER: u32 = 0x8;
    const ERROR_SUCCESS: u32 = 0;
    const ERROR_BUFFER_OVERFLOW: u32 = 111;

    #[link(name = "iphlpapi")]
    extern "system" {
        fn GetAdaptersAddresses(
            family: u32,
            flags: u32,
            reserved: *mut c_void,
            addresses: *mut IpAdapterAddresses,
            size: *mut u32,
        ) -> u32;
    }

    /// 读 `FriendlyName`（NUL 结尾 UTF-16）。指针由 `GetAdaptersAddresses`
    /// 返回的缓冲区持有，只在本次遍历期间有效。
    fn friendly_name(ptr: *const u16) -> Option<String> {
        if ptr.is_null() {
            return None;
        }
        let mut len = 0usize;
        // SAFETY: ptr 指向 NUL 结尾的 UTF-16 字符串；先找结尾再切片。
        unsafe {
            while *ptr.add(len) != 0 {
                len += 1;
            }
            Some(String::from_utf16_lossy(std::slice::from_raw_parts(
                ptr, len,
            )))
        }
    }

    /// 枚举所有网卡的 `(FriendlyName, 接口索引)`。失败时返回空表（数字 zone
    /// 仍可用，不会让 hosts / dnsServer 解析整体失败）。
    fn adapters() -> Vec<(String, u32)> {
        let mut out = Vec::new();
        let flags = GAA_FLAG_SKIP_UNICAST
            | GAA_FLAG_SKIP_ANYCAST
            | GAA_FLAG_SKIP_MULTICAST
            | GAA_FLAG_SKIP_DNS_SERVER;
        let mut size: u32 = 15_000;
        loop {
            // Vec<u64> 保证 8 字节对齐（结构体里有指针）。
            let words = (size as usize).div_ceil(8).max(1);
            let mut buf: Vec<u64> = vec![0; words];
            // SAFETY: 缓冲区足够大且对齐；GetAdaptersAddresses 只会写入
            // `size` 字节以内的数据，溢出时把所需大小写回 `size`。
            let rc = unsafe {
                GetAdaptersAddresses(
                    AF_UNSPEC,
                    flags,
                    std::ptr::null_mut(),
                    buf.as_mut_ptr().cast::<IpAdapterAddresses>(),
                    &mut size,
                )
            };
            if rc == ERROR_SUCCESS {
                let mut p = buf.as_ptr() as *const IpAdapterAddresses;
                // SAFETY: OS 返回的是以 null 结尾的链表，所有节点都在 buf 内；
                // 这里只读结构体前段字段。
                unsafe {
                    while !p.is_null() {
                        let aa = &*p;
                        // Go 的 interfaceTable 同款：IPv4 IfIndex 为 0 时用
                        // Ipv6IfIndex 兜底。
                        let index = if aa.if_index != 0 {
                            aa.if_index
                        } else {
                            aa.ipv6_if_index
                        };
                        if index != 0 {
                            if let Some(name) = friendly_name(aa.friendly_name) {
                                if !name.is_empty() {
                                    out.push((name, index));
                                }
                            }
                        }
                        p = aa.next;
                    }
                }
                return out;
            }
            if rc == ERROR_BUFFER_OVERFLOW {
                let needed_words = (size as usize).div_ceil(8).max(1);
                if needed_words > words {
                    continue;
                }
            }
            // 其它错误 / 大小没增长：放弃映射（数字 zone 不受影响）。
            return out;
        }
    }

    /// 按 FriendlyName 查接口索引（先精确匹配，再 ASCII 大小写不敏感）。
    pub(super) fn index_of(name: &str) -> Option<u32> {
        let list = adapters();
        list.iter()
            .find(|(n, _)| n == name)
            .or_else(|| list.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)))
            .map(|(_, index)| *index)
    }

    /// 供测试：枚举到的全部 `(FriendlyName, 接口索引)`。
    #[cfg(test)]
    pub(super) fn all() -> Vec<(String, u32)> {
        adapters()
    }
}

/// 把 `%zone` 解析成 `SocketAddrV6::scope_id`。
fn parse_scope_id(zone: &str) -> Option<u32> {
    let zone = zone.trim();
    if zone.is_empty() {
        return None;
    }
    if let Ok(id) = zone.parse::<u32>() {
        return Some(id);
    }
    // 非数字 zone 是接口名（Unix `%eth0` / Windows `%Ethernet`、`%vgate0`）：
    // 用系统的接口表换算成 scope id，与 Go `net` 包的 zoneCache 行为一致。
    #[cfg(unix)]
    {
        use std::ffi::CString;
        let c = CString::new(zone).ok()?;
        // SAFETY: `c` 是以 NUL 结尾的合法 C 字符串，`if_nametoindex` 只读它；
        // 返回 0 表示接口不存在。
        let id = unsafe { libc::if_nametoindex(c.as_ptr()) };
        if id != 0 {
            return Some(id);
        }
    }
    #[cfg(windows)]
    {
        if let Some(id) = windows_iface::index_of(zone) {
            return Some(id);
        }
    }
    None
}

/// 从 hosts 文件内容里查 `name` 对应的全部地址。
///
/// 与 `golang.org/x/net/hosts` / Go 标准库 `net` 的 files 解析语义保持一致：
/// `#` 之后是注释；首列是 IP，其余列是别名；名字大小写不敏感，忽略末尾的
/// 根点。文件里出现的多个匹配地址全部保留（例如 `localhost` 同时有 IPv4
/// 与 IPv6），并保持文件中的先后顺序、去重。首列 IP 也允许 IPv6 带
/// `%zone`（如 `fe80::1%12`），scope id 会随结果保留到 `SocketAddrV6`。
fn parse_hosts_scoped(content: &str, name: &str) -> Vec<ScopedIp> {
    let want = normalize_hostname(name);
    if want.is_empty() {
        return Vec::new();
    }
    // Windows 上的 hosts 文件可能带 UTF-8 BOM；不剥掉首行 IP 会解析失败。
    let content = content.strip_prefix('\u{feff}').unwrap_or(content);
    let mut out = Vec::new();
    for line in content.lines() {
        let line = line.split('#').next().unwrap_or("");
        let mut cols = line.split_whitespace();
        let Some(ip_str) = cols.next() else { continue };
        let Some(ip) = parse_scoped_ip(ip_str) else {
            continue;
        };
        if cols.any(|alias| normalize_hostname(alias) == want) && !out.contains(&ip) {
            out.push(ip);
        }
    }
    out
}

/// 同 [`parse_hosts_scoped`]，但只保留 IP（`IpAddr` 表示不了 scope id）。
#[cfg(test)]
fn parse_hosts(content: &str, name: &str) -> Vec<IpAddr> {
    parse_hosts_scoped(content, name)
        .into_iter()
        .map(|a| a.ip)
        .collect()
}

fn lookup_hosts_scoped_in(path: &Path, name: &str) -> Vec<ScopedIp> {
    match std::fs::read_to_string(path) {
        Ok(content) => parse_hosts_scoped(&content, name),
        // hosts 文件不存在 / 不可读与系统 resolver 的行为一致：当作没有条目，
        // 继续走配置的 DNS 或系统 DNS。
        Err(_) => Vec::new(),
    }
}

fn lookup_hosts_scoped(name: &str) -> Vec<ScopedIp> {
    lookup_hosts_scoped_in(&hosts_file_path(), name)
}

/// 用 `server` 解析 `name`，返回全部 A / AAAA 地址。
///
/// `server` 形如 `8.8.8.8` / `8.8.8.8:53` / `[::1]:53`。不带端口时补 53。
/// A 记录在前、AAAA 记录在后；**两类都会查**，不会因为 A 已有结果就跳过
/// AAAA（双栈域名必须把两族记录都交给调用方的多地址拨号器）。
///
/// 先查操作系统 hosts 文件（Go `PreferGo` resolver 的 files-first 语义）。
/// 命中就直接返回 hosts 里的地址，**不会**再向 `server` 查询 —— 否则配置
/// `dnsServer` 之后，`localhost` 或 `/etc/hosts` 里的内网别名会被私有 DNS
/// 的 NXDOMAIN 覆盖。未命中才走 `server` 的自定义 DNS。
///
/// 注意 `IpAddr` 表示不了 IPv6 scope id：需要保留 hosts 里 `%zone` 的
/// scope 去拨号时，用 [`resolve_all_via`] / [`resolve_all_with`]。
pub async fn resolve_via(server: &str, name: &str) -> Result<Vec<IpAddr>> {
    resolve_via_with_hosts(server, name, None).await
}

async fn resolve_via_with_hosts(
    server: &str,
    name: &str,
    hosts_path: Option<&Path>,
) -> Result<Vec<IpAddr>> {
    Ok(resolve_hosts_or_dns(server, name, hosts_path)
        .await?
        .into_iter()
        .map(|a| a.ip)
        .collect())
}

/// hosts 优先、未命中再走自定义 DNS 的公共解析路径；保留 IPv6 scope id。
async fn resolve_hosts_or_dns(
    server: &str,
    name: &str,
    hosts_path: Option<&Path>,
) -> Result<Vec<ScopedIp>> {
    let from_hosts = match hosts_path {
        Some(path) => lookup_hosts_scoped_in(path, name),
        None => lookup_hosts_scoped(name),
    };
    if !from_hosts.is_empty() {
        return Ok(from_hosts);
    }

    let server_addr = parse_server(server)?;

    // **A 与 AAAA 并发查**（各用一条 UDP socket），返回顺序仍保持 A 在前、
    // AAAA 在后。原先串行：A 有结果后还要等 AAAA 的整整 5 秒超时（AAAA 被
    // 丢弃的 DNS 会稳定拖慢每次拨号 5 秒），甚至把 `dialServerTimeout` 耗尽。
    // 单个查询失败不立刻放弃：A 失败但 AAAA 可用、或反过来，都应能解析出
    // 可用地址；只有两类都为空才报错。
    let (a, aaaa) = tokio::join!(
        query_fresh(server_addr, name, 1),
        query_fresh(server_addr, name, 28)
    );
    let mut addrs: Vec<ScopedIp> = a
        .unwrap_or_default()
        .into_iter()
        .map(ScopedIp::plain)
        .collect();
    addrs.extend(aaaa.unwrap_or_default().into_iter().map(ScopedIp::plain));
    if addrs.is_empty() {
        bail!("自定义 DNS {server} 没能解析出 {name} 的任何 A/AAAA 记录");
    }
    Ok(addrs)
}

/// 用一条**独立**的 UDP socket 发一次查询。
///
/// 并发查 A / AAAA 时必须各用一条 socket：共用一个 socket 时，另一个查询的
/// 应答会被当前 `recv_from` 抢先读到、事务 ID 不匹配而被当成错误丢掉。
async fn query_fresh(server_addr: SocketAddr, name: &str, qtype: u16) -> Result<Vec<IpAddr>> {
    let sock = UdpSocket::bind(if server_addr.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })
    .await
    .context("绑定本地 UDP 端口失败（自定义 DNS）")?;
    query(&sock, server_addr, name, qtype).await
}

/// 用 `server` 解析 `addr`（形如 `host:port`），返回**全部** `SocketAddr`。
///
/// 主机部分如果是 IP 字面量，**不查 DNS**（直接返回单元素列表）。
/// 多地址拨号（客户端 `dnsServer` 路径）应使用本函数，把全部结果交给
/// 现有的失败回退拨号循环，而不是只拿第一个地址。
///
/// 主机名同样先查 OS hosts 文件（由 [`resolve_via`] 完成），未命中才查
/// 自定义 DNS。
pub async fn resolve_all_via(server: &str, addr: &str) -> Result<Vec<SocketAddr>> {
    resolve_all_via_with_hosts(server, addr, None).await
}

async fn resolve_all_via_with_hosts(
    server: &str,
    addr: &str,
    hosts_path: Option<&Path>,
) -> Result<Vec<SocketAddr>> {
    // 已经是 IP:port？（含 `[fe80::1%12]:8080` 这种带 scope 的方括号形式）
    if let Ok(sa) = addr.parse::<SocketAddr>() {
        return Ok(vec![sa]);
    }
    let (host, port) = split_host_port(addr)?;
    // 不带方括号的 `fe80::1%12:8080`：主机部分带 `%zone`，`IpAddr` 解析
    // 不了；必须走 scoped 解析并把 scope_id 带进 SocketAddrV6。
    if let Some(ip) = parse_scoped_ip(&host) {
        return Ok(vec![ip.to_socket_addr(port)]);
    }
    let ips = resolve_hosts_or_dns(server, &host, hosts_path).await?;
    Ok(ips.into_iter().map(|ip| ip.to_socket_addr(port)).collect())
}

/// 解析 `host:port` / `[v6%zone]:port` / 裸 `fe80::1%12:port` 形式的
/// IP 字面量（不查 DNS / hosts）。不是字面量时返回 `None`。
fn parse_socket_literal(addr: &str) -> Option<SocketAddr> {
    if let Ok(sa) = addr.parse::<SocketAddr>() {
        return Some(sa);
    }
    let (host, port) = split_host_port(addr).ok()?;
    parse_scoped_ip(&host).map(|ip| ip.to_socket_addr(port))
}

/// 用 `server`（空 = 系统 resolver）解析 `addr` 的**全部**地址。
///
/// 所有出站路径（TCP / KCP / QUIC / NLink / VNet / OIDC / health）都应走
/// 这里：配了 `dnsServer` 时每条链路都生效；没配时保持系统 resolver 的
/// 原路径。返回全部 A/AAAA 答案，交给调用方做失败回退。
///
/// 带 scope id 的 IPv6 字面量（`[fe80::1%12]:8080`、`fe80::1%12:8080`）
/// 在各平台上先自己解析成 `SocketAddrV6`（保留 `scope_id`），不依赖系统
/// resolver 对 `%zone` 支持是否一致 —— 健康检查等路径也走这里。
pub async fn resolve_all_with(server: &str, addr: &str) -> Result<Vec<SocketAddr>> {
    if let Some(sa) = parse_socket_literal(addr) {
        return Ok(vec![sa]);
    }
    if server.trim().is_empty() {
        crate::util::resolve_all(addr).await.map_err(Into::into)
    } else {
        resolve_all_via(server, addr).await
    }
}

/// 同 [`resolve_all_with`]，但只取第一个地址（供只接受单个 `SocketAddr`
/// 的调用方，例如 QUIC / NLink 的连接器）。
pub async fn resolve_addr_with(server: &str, addr: &str) -> Result<SocketAddr> {
    resolve_all_with(server, addr)
        .await?
        .into_iter()
        .next()
        .ok_or_else(|| anyhow!("DNS 没有解析出 {addr} 的任何地址"))
}

/// 用 `server` 解析 `addr`（形如 `host:port`）为单个 `SocketAddr`（第一个答案）。
///
/// 只适合明确只需要一个地址的调用方；需要回退拨号时用 [`resolve_all_via`]。
pub async fn resolve_addr_via(server: &str, addr: &str) -> Result<SocketAddr> {
    let addrs = resolve_all_via(server, addr).await?;
    addrs
        .first()
        .copied()
        .ok_or_else(|| anyhow!("自定义 DNS {server} 没解析出 {addr} 的任何地址"))
}

fn split_host_port(addr: &str) -> Result<(String, u16)> {
    if let Some(rest) = addr.strip_prefix('[') {
        if let Some((h, tail)) = rest.split_once(']') {
            let p = tail.strip_prefix(':').unwrap_or("0");
            return Ok((h.to_string(), p.parse().context("端口不是数字")?));
        }
        bail!("IPv6 地址缺少 `]`：{addr}");
    }
    match addr.rsplit_once(':') {
        Some((h, p)) => Ok((h.to_string(), p.parse().context("端口不是数字")?)),
        None => bail!("地址缺少端口：{addr}"),
    }
}

fn parse_server(server: &str) -> Result<SocketAddr> {
    let s = server.trim();
    if s.is_empty() {
        bail!("dnsServer 为空");
    }
    // host:port 形式
    if let Ok(sa) = s.parse::<SocketAddr>() {
        return Ok(sa);
    }
    // 纯 IP（含 `fe80::1%12` 这种带 scope 的 IPv6）：补 53
    if let Some(ip) = parse_scoped_ip(s) {
        return Ok(ip.to_socket_addr(53));
    }
    // [v6] 或 [v6]:port
    if let Some(rest) = s.strip_prefix('[') {
        if let Some((h, tail)) = rest.split_once(']') {
            let ip = parse_scoped_ip(h).context("dnsServer 的 IPv6 字面量非法")?;
            let port = match tail.strip_prefix(':') {
                Some(p) if !p.is_empty() => p.parse().context("dnsServer 端口不是数字")?,
                _ => 53,
            };
            return Ok(ip.to_socket_addr(port));
        }
    }
    // 剩下只可能是主机名——我们不支持用主机名指 DNS 服务器（那需要先解析它）
    bail!("dnsServer 必须是 IP 地址（可带端口）：{server}")
}

/// 拼一个 DNS 查询报文。
fn build_query(id: u16, name: &str, qtype: u16) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(&id.to_be_bytes());
    buf.extend_from_slice(&0x0100u16.to_be_bytes()); // RD=1
    buf.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    buf.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    buf.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    buf.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT

    let trimmed = name.trim_end_matches('.');
    if trimmed.is_empty() {
        bail!("要解析的域名为空");
    }
    for label in trimmed.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > 63 {
            bail!("域名标签长度非法（1~63 字节）：{label:?}");
        }
        buf.push(bytes.len() as u8);
        buf.extend_from_slice(bytes);
    }
    buf.push(0);
    buf.extend_from_slice(&qtype.to_be_bytes());
    buf.extend_from_slice(&1u16.to_be_bytes()); // IN
    Ok(buf)
}

async fn query(
    sock: &UdpSocket,
    server: SocketAddr,
    name: &str,
    qtype: u16,
) -> Result<Vec<IpAddr>> {
    // 事务 ID 用系统随机数：可预测的 ID 会让应答伪造容易得多
    let mut idb = [0u8; 2];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut idb)
        .expect("系统随机数不可用");
    let id = u16::from_be_bytes(idb);

    let req = build_query(id, name, qtype)?;
    sock.send_to(&req, server)
        .await
        .with_context(|| format!("向 DNS {server} 发送查询失败"))?;

    let mut buf = vec![0u8; MAX_RESP];
    let (n, _from) = tokio::time::timeout(QUERY_TIMEOUT, sock.recv_from(&mut buf))
        .await
        .map_err(|_| anyhow!("等 DNS {server} 的应答超时（{}s）", QUERY_TIMEOUT.as_secs()))?
        .with_context(|| format!("从 DNS {server} 收应答失败"))?;

    parse_response(&buf[..n], id, name, qtype)
}

/// 解析应答，只取我们问的那一类记录。
fn parse_response(buf: &[u8], id: u16, name: &str, qtype: u16) -> Result<Vec<IpAddr>> {
    if buf.len() < 12 {
        bail!("DNS 应答太短（{} 字节）", buf.len());
    }
    let rid = u16::from_be_bytes([buf[0], buf[1]]);
    if rid != id {
        bail!("DNS 应答的事务 ID 不匹配（期望 {id:#06x}，实际 {rid:#06x}）");
    }
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    if flags & 0x8000 == 0 {
        bail!("收到的不是应答（QR=0）");
    }
    let rcode = flags & 0x000F;
    if rcode != 0 {
        bail!("DNS 服务器返回错误码 {rcode}（{}）", rcode_text(rcode));
    }
    let qd = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let an = u16::from_be_bytes([buf[6], buf[7]]) as usize;

    // 跳过问题段
    let mut pos = 12;
    for _ in 0..qd {
        pos = skip_name(buf, pos)?;
        pos = pos.checked_add(4).ok_or_else(|| anyhow!("DNS 报文越界"))?;
        if pos > buf.len() {
            bail!("DNS 问题段越界");
        }
    }

    let mut out = Vec::new();
    for _ in 0..an {
        pos = skip_name(buf, pos)?;
        if pos + 10 > buf.len() {
            bail!("DNS 资源记录头越界");
        }
        let rtype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let rdlen = u16::from_be_bytes([buf[pos + 8], buf[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > buf.len() {
            bail!("DNS 资源记录数据越界");
        }
        if rtype == qtype {
            let data = &buf[pos..pos + rdlen];
            match qtype {
                1 if rdlen == 4 => out.push(IpAddr::V4(Ipv4Addr::new(
                    data[0], data[1], data[2], data[3],
                ))),
                28 if rdlen == 16 => {
                    let mut b = [0u8; 16];
                    b.copy_from_slice(data);
                    out.push(IpAddr::V6(Ipv6Addr::from(b)));
                }
                _ => {}
            }
        }
        pos += rdlen;
    }

    if out.is_empty() {
        bail!("DNS 应答里没有 {name} 的所求记录（type {qtype}）");
    }
    Ok(out)
}

/// 跳过域名（支持压缩指针）。
fn skip_name(buf: &[u8], mut pos: usize) -> Result<usize> {
    loop {
        if pos >= buf.len() {
            bail!("DNS 名字越界");
        }
        let len = buf[pos];
        if len == 0 {
            return Ok(pos + 1);
        }
        // 压缩指针：高两位 11 ⇒ 2 字节，且后面不再有本名字的延续
        if len & 0xC0 == 0xC0 {
            if pos + 2 > buf.len() {
                bail!("DNS 压缩指针越界");
            }
            return Ok(pos + 2);
        }
        if len & 0xC0 != 0 {
            bail!("DNS 名字段类型非法（{len:#04x}）");
        }
        pos += 1 + len as usize;
    }
}

fn rcode_text(c: u16) -> &'static str {
    match c {
        1 => "格式错误",
        2 => "服务器故障",
        3 => "域名不存在（NXDOMAIN）",
        4 => "查询类型不支持",
        5 => "拒绝（REFUSED）",
        _ => "未知",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn 拼出来的查询报文合法() {
        let q = build_query(0x1234, "example.com", 1).unwrap();
        assert_eq!(&q[0..2], &[0x12, 0x34], "事务 ID");
        assert_eq!(u16::from_be_bytes([q[2], q[3]]) & 0x0100, 0x0100, "RD=1");
        assert_eq!(u16::from_be_bytes([q[4], q[5]]), 1, "QDCOUNT");
        // 问题段：7 example 3 com 0
        assert_eq!(q[12], 7);
        assert_eq!(&q[13..20], b"example");
        assert_eq!(q[20], 3);
        assert_eq!(&q[21..24], b"com");
        assert_eq!(q[24], 0);
        assert_eq!(u16::from_be_bytes([q[25], q[26]]), 1, "QTYPE=A");
    }

    #[test]
    fn 非法域名要报错() {
        assert!(build_query(1, "", 1).is_err());
        assert!(build_query(1, &"a".repeat(64), 1).is_err(), "标签超 63");
    }

    #[test]
    fn dns_服务器地址解析() {
        assert_eq!(parse_server("8.8.8.8").unwrap().port(), 53);
        assert_eq!(parse_server("8.8.8.8:5353").unwrap().port(), 5353);
        assert_eq!(parse_server("[::1]:53").unwrap().port(), 53);
        let scoped = parse_server("fe80::1%12").unwrap();
        assert_eq!(scoped.port(), 53, "不带端口的 scoped IPv6 dnsServer 补 53");
        assert_eq!(
            match scoped {
                SocketAddr::V6(v6) => v6.scope_id(),
                SocketAddr::V4(_) => 0,
            },
            12,
            "dnsServer 的 %zone 必须保留成 scope_id"
        );
        assert_eq!(
            parse_server("[fe80::1%12]:5353").unwrap(),
            SocketAddr::V6(SocketAddrV6::new("fe80::1".parse().unwrap(), 5353, 0, 12))
        );
        assert!(
            parse_server("dns.example.com").is_err(),
            "不支持主机名指 DNS"
        );
        assert!(parse_server("").is_err());
    }

    /// 伪造一份应答，验证解析与"事务 ID 不匹配必须拒"。
    #[test]
    fn 应答解析与_id_校验() {
        // 手工造：ID=0x1234, flags=0x8180(RD+RA+QR), QD=1, AN=1
        let mut r: Vec<u8> = vec![0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 0];
        // 问题：example.com A IN
        r.extend_from_slice(&[7]);
        r.extend_from_slice(b"example");
        r.extend_from_slice(&[3]);
        r.extend_from_slice(b"com");
        r.extend_from_slice(&[0]);
        r.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        // 应答：指向问题段的名字(0xC00C), A, IN, TTL, RDLEN=4, 1.2.3.4
        r.extend_from_slice(&[0xC0, 0x0C]);
        r.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
        r.extend_from_slice(&[0x00, 0x00, 0x00, 0x3C]);
        r.extend_from_slice(&[0x00, 0x04]);
        r.extend_from_slice(&[1, 2, 3, 4]);

        let got = parse_response(&r, 0x1234, "example.com", 1).unwrap();
        assert_eq!(got, vec![IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4))]);

        // 事务 ID 不对 ⇒ 必须拒（否则可被无关/伪造应答污染）
        assert!(parse_response(&r, 0x9999, "example.com", 1).is_err());
        // NXDOMAIN
        let mut nx = r.clone();
        nx[3] = 0x83; // rcode=3
        assert!(parse_response(&nx, 0x1234, "example.com", 1).is_err());
    }

    #[test]
    fn 压缩指针越界要报错() {
        let buf = [0xC0, 0xFF];
        assert!(skip_name(&buf, 0).is_ok(), "指针本身 2 字节即结束");
        let short = [0xC0];
        assert!(skip_name(&short, 0).is_err());
    }

    /// 起一个最小 UDP DNS 应答器：按查询的 QTYPE 返回给定 A / AAAA 记录。
    /// `seen` 记录收到的 QTYPE 序列，用来证明 A 有结果时仍然查了 AAAA。
    async fn spawn_mock_dns(
        a_records: &'static [&'static str],
        aaaa_records: &'static [&'static str],
    ) -> (SocketAddr, std::sync::Arc<std::sync::Mutex<Vec<u16>>>) {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen_for_task = seen.clone();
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
                // 跳过未压缩的问题名；question 依次是 NAME + QTYPE + QCLASS。
                let mut pos = 12;
                while pos < query.len() && query[pos] != 0 {
                    pos += 1 + query[pos] as usize;
                }
                if pos + 5 > query.len() {
                    continue;
                }
                let qtype = u16::from_be_bytes([query[pos + 1], query[pos + 2]]);
                let question = &query[12..pos + 5];
                seen_for_task.lock().unwrap().push(qtype);

                let records: Vec<Vec<u8>> = match qtype {
                    1 => a_records
                        .iter()
                        .map(|s| s.parse::<Ipv4Addr>().unwrap().octets().to_vec())
                        .collect(),
                    28 => aaaa_records
                        .iter()
                        .map(|s| s.parse::<Ipv6Addr>().unwrap().octets().to_vec())
                        .collect(),
                    _ => Vec::new(),
                };

                let mut resp = Vec::new();
                resp.extend_from_slice(&query[..2]); // 原样回显事务 ID
                resp.extend_from_slice(&0x8180u16.to_be_bytes()); // QR+RD+RA，rcode=0
                resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
                resp.extend_from_slice(&(records.len() as u16).to_be_bytes());
                resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
                resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
                resp.extend_from_slice(question);
                for rdata in records {
                    resp.extend_from_slice(&[0xC0, 0x0C]); // 指向问题名的压缩指针
                    resp.extend_from_slice(&qtype.to_be_bytes());
                    resp.extend_from_slice(&1u16.to_be_bytes()); // IN
                    resp.extend_from_slice(&60u32.to_be_bytes()); // TTL
                    resp.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
                    resp.extend_from_slice(&rdata);
                }
                let _ = sock.send_to(&resp, peer).await;
            }
        });
        (addr, seen)
    }

    /// 回归（Round 8）：自定义 DNS 必须返回多 A + 多 AAAA 的全部地址，并把
    /// 它们都交给拨号器；以前 A 非空就不查 AAAA，且 `resolve_addr_via` 只留
    /// 第一个地址。这里同时验证 QTYPE 查询序列为 A 后 AAAA。
    #[tokio::test]
    async fn 自定义_dns_返回多_a_与多_aaaa_的全部答案() {
        let (dns_addr, seen) = spawn_mock_dns(
            &["198.51.100.2", "198.51.100.1"],
            &["2001:db8::2", "2001:db8::1"],
        )
        .await;
        let dns = dns_addr.to_string();

        let got = resolve_via(&dns, "multi.test").await.unwrap();
        assert_eq!(
            got,
            vec![
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 2)),
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)),
                "2001:db8::2".parse::<IpAddr>().unwrap(),
                "2001:db8::1".parse::<IpAddr>().unwrap(),
            ],
            "A 与 AAAA 的全部记录都必须保留且保持答案顺序"
        );
        let mut qtypes = seen.lock().unwrap().clone();
        qtypes.sort_unstable();
        assert_eq!(
            qtypes,
            vec![1, 28],
            "A 有结果时也必须继续发 AAAA 查询（两者并发，顺序不定）"
        );

        let all = resolve_all_via(&dns, "multi.test:7000").await.unwrap();
        assert_eq!(
            all,
            vec![
                SocketAddr::new("198.51.100.2".parse().unwrap(), 7000),
                SocketAddr::new("198.51.100.1".parse().unwrap(), 7000),
                SocketAddr::new("2001:db8::2".parse().unwrap(), 7000),
                SocketAddr::new("2001:db8::1".parse().unwrap(), 7000),
            ],
            "resolve_all_via 必须保留全部地址，而不是只返回 ips[0]"
        );
        let mut qtypes = seen.lock().unwrap().clone();
        qtypes.sort_unstable();
        assert_eq!(qtypes, vec![1, 1, 28, 28], "每次解析都应查询 A 与 AAAA");

        // 单地址便捷入口仍然可用（仅取第一个）。
        assert_eq!(
            resolve_addr_via(&dns, "multi.test:7000").await.unwrap(),
            SocketAddr::new("198.51.100.2".parse().unwrap(), 7000)
        );
        assert_eq!(
            resolve_all_via("不存在的 DNS", "127.0.0.1:80")
                .await
                .unwrap(),
            vec![SocketAddr::from(([127, 0, 0, 1], 80))],
            "IP 字面量不应走 DNS"
        );
    }

    #[tokio::test]
    async fn 自定义_dns_a_为空时仍可用_aaaa() {
        let (dns_addr, _seen) = spawn_mock_dns(&[], &["2001:db8::5"]).await;
        let got = resolve_via(&dns_addr.to_string(), "v6only.test")
            .await
            .unwrap();
        assert_eq!(
            got,
            vec!["2001:db8::5".parse::<IpAddr>().unwrap()],
            "A 查询无答案时应继续使用 AAAA 答案"
        );
    }

    /// `resolve_all_with`：`dns_server` 非空走自定义 DNS 并保留全部答案；
    /// 为空则退回系统 resolver（IP 字面量不查 DNS，直接单元素返回）。
    #[tokio::test]
    async fn resolve_all_with_按是否配置_dns_server_选择_resolver() {
        let (dns_addr, _seen) = spawn_mock_dns(&["198.51.100.8", "198.51.100.7"], &[]).await;
        let got = resolve_all_with(&dns_addr.to_string(), "with-dns.test:7000")
            .await
            .unwrap();
        assert_eq!(
            got,
            vec![
                SocketAddr::from(([198, 51, 100, 8], 7000)),
                SocketAddr::from(([198, 51, 100, 7], 7000)),
            ],
            "配了 dnsServer 时必须用它并保留全部 A 答案"
        );

        assert_eq!(
            resolve_all_with("", "127.0.0.1:80").await.unwrap(),
            vec![SocketAddr::from(([127, 0, 0, 1], 80))],
            "未配 dnsServer 时走系统 resolver；IP 字面量不应查 DNS"
        );
        assert_eq!(
            resolve_addr_with(&dns_addr.to_string(), "with-dns.test:7000")
                .await
                .unwrap(),
            SocketAddr::from(([198, 51, 100, 8], 7000))
        );
    }

    /// 临时 hosts 文件：测试结束（含 panic 展开）时自动删除。
    struct TempHostsFile(PathBuf);

    impl TempHostsFile {
        fn new(tag: &str, content: &str) -> Self {
            use std::sync::atomic::{AtomicUsize, Ordering};
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let path = std::env::temp_dir().join(format!(
                "nfrp-dns-hosts-{}-{}-{tag}.txt",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::write(&path, content).expect("写临时 hosts 文件");
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempHostsFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    /// Round 13：解析 OS hosts 文件 —— 支持注释、大小写不敏感、多别名、
    /// IPv4/IPv6 混合；`localhost` 等条目必须能识别。
    #[test]
    fn os_hosts_文件解析支持注释别名与多地址() {
        let hosts = "\u{feff}# 注释行\r\n\
                     127.0.0.1 localhost\r\n\
                     127.0.0.10 hosts-alias.test Hosts-Alias.Test   # 行尾注释\r\n\
                     2001:db8::77 hosts-alias.test\r\n\
                     192.0.2.5 other.test second-alias.test\r\n\
                     not-an-ip ignored.test\r\n\
                     # 198.51.100.99 commented.test\r\n";

        assert_eq!(
            parse_hosts(hosts, "hosts-alias.test"),
            vec![
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, 10)),
                "2001:db8::77".parse::<IpAddr>().unwrap(),
            ],
            "同名条目应保留全部地址并保持文件顺序"
        );
        assert_eq!(
            parse_hosts(hosts, "HOSTS-ALIAS.TEST."),
            parse_hosts(hosts, "hosts-alias.test"),
            "查询大小写不敏感、末尾根点可忽略"
        );
        assert_eq!(
            parse_hosts(hosts, "localhost"),
            vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))],
            "localhost 等 hosts 条目必须能解析"
        );
        assert_eq!(
            parse_hosts(hosts, "second-alias.test"),
            vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 5))],
            "首列 IP 之后的任意别名都应命中"
        );
        assert!(
            parse_hosts(hosts, "commented.test").is_empty(),
            "被 # 注释掉的条目不能生效"
        );
        assert!(
            parse_hosts(hosts, "ignored.test").is_empty(),
            "首列不是合法 IP 的行应忽略"
        );
    }

    /// Round 13：配置了 `dnsServer` 时也要先查 OS hosts 文件（Go PreferGo
    /// files-first），命中后不应再向自定义 DNS 发查询；未命中才回退 mock DNS。
    #[tokio::test]
    async fn hosts_文件优先于自定义_dns_且未命中时回退() {
        let hosts = TempHostsFile::new(
            "precedence",
            "203.0.113.7 hosts-alias.test\n\
             2001:db8::7 hosts-alias.test\n\
             127.0.0.1 localhost\n",
        );
        let (dns_addr, seen) = spawn_mock_dns(&["198.51.100.9"], &["2001:db8::9"]).await;
        let dns = dns_addr.to_string();

        let got = resolve_via_with_hosts(&dns, "hosts-alias.test", Some(hosts.path()))
            .await
            .unwrap();
        assert_eq!(
            got,
            vec![
                IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)),
                "2001:db8::7".parse::<IpAddr>().unwrap(),
            ],
            "hosts 里的别名应优先于自定义 DNS 的答案"
        );
        assert!(
            seen.lock().unwrap().is_empty(),
            "hosts 命中后不应再向 dnsServer 发查询"
        );

        let all = resolve_all_via_with_hosts(&dns, "hosts-alias.test:7000", Some(hosts.path()))
            .await
            .unwrap();
        assert_eq!(
            all,
            vec![
                SocketAddr::from(([203, 0, 113, 7], 7000)),
                SocketAddr::new("2001:db8::7".parse::<IpAddr>().unwrap(), 7000),
            ],
            "resolve_all_via 同样应先查 hosts 并保留全部地址"
        );
        assert!(
            seen.lock().unwrap().is_empty(),
            "resolve_all_via 命中 hosts 后也不应查自定义 DNS"
        );

        let localhost = resolve_all_via_with_hosts(&dns, "localhost:7000", Some(hosts.path()))
            .await
            .unwrap();
        assert_eq!(
            localhost,
            vec![SocketAddr::from(([127, 0, 0, 1], 7000))],
            "配置 dnsServer 后 localhost 仍必须能解析"
        );
        assert!(seen.lock().unwrap().is_empty());

        // hosts 未命中 ⇒ 正常回退到自定义 DNS，并保留全部答案。
        let fallback = resolve_via_with_hosts(&dns, "not-in-hosts.test", Some(hosts.path()))
            .await
            .unwrap();
        assert_eq!(
            fallback,
            vec![
                IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)),
                "2001:db8::9".parse::<IpAddr>().unwrap(),
            ]
        );
        let mut qtypes = seen.lock().unwrap().clone();
        qtypes.sort_unstable();
        assert_eq!(qtypes, vec![1, 28], "hosts 未命中时仍应查 A 与 AAAA");
    }

    /// Round 14：hosts 文件里的 IPv6 条目可以带 `%zone`（如 `fe80::1%12`）。
    /// 解析成 `SocketAddr` 时必须保留 `scope_id`，不能把带 `%` 的条目当非法
    /// 行丢掉；`resolve_via` 的 `IpAddr` 入口仍应能拿到地址本身。
    #[tokio::test]
    async fn hosts_里的_scoped_ipv6_保留_scope_id() {
        let hosts = TempHostsFile::new(
            "scoped-zone",
            "fe80::1%12 scoped-host.test\n\
             2001:db8::7 scoped-host.test\n\
             127.0.0.9 scoped-host.test\n",
        );
        let (dns_addr, seen) = spawn_mock_dns(&["198.51.100.1"], &[]).await;
        let dns = dns_addr.to_string();

        assert_eq!(
            parse_hosts_scoped("fe80::1%12 scoped-host.test", "scoped-host.test"),
            vec![ScopedIp {
                ip: "fe80::1".parse::<IpAddr>().unwrap(),
                scope_id: 12,
            }],
            "hosts 首列的 %zone 必须解析成 scope_id"
        );

        let ips = resolve_via_with_hosts(&dns, "scoped-host.test", Some(hosts.path()))
            .await
            .unwrap();
        assert_eq!(
            ips,
            vec![
                "fe80::1".parse::<IpAddr>().unwrap(),
                "2001:db8::7".parse::<IpAddr>().unwrap(),
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, 9)),
            ],
            "带 zone 的 hosts 条目不能因 IpAddr 解析失败而被丢掉"
        );
        assert!(seen.lock().unwrap().is_empty(), "hosts 命中后不应查 DNS");

        let all = resolve_all_via_with_hosts(&dns, "scoped-host.test:7443", Some(hosts.path()))
            .await
            .unwrap();
        assert_eq!(
            all,
            vec![
                SocketAddr::V6(SocketAddrV6::new("fe80::1".parse().unwrap(), 7443, 0, 12)),
                SocketAddr::V6(SocketAddrV6::new(
                    "2001:db8::7".parse().unwrap(),
                    7443,
                    0,
                    0
                )),
                SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 9), 7443)),
            ],
            "hosts 条目的 %zone 必须进 SocketAddrV6::scope_id，其它地址不受影响"
        );
        assert!(seen.lock().unwrap().is_empty());
    }

    /// Round 14：目标地址本身就是 scoped IPv6 字面量时（`fe80::1%12:8080` /
    /// `[fe80::1%12]:8080`），不能因为 `IpAddr` 不认 `%` 就被当成主机名去
    /// 查 DNS；解析结果必须是带 `scope_id` 的 `SocketAddrV6`。
    #[tokio::test]
    async fn scoped_ipv6_字面量目标保留_scope_id() {
        let scoped = SocketAddr::V6(SocketAddrV6::new("fe80::1".parse().unwrap(), 8080, 0, 12));

        assert_eq!(
            resolve_all_via("不存在的 DNS", "fe80::1%12:8080")
                .await
                .unwrap(),
            vec![scoped],
            "不带方括号的 scoped 字面量目标必须按字面量解析并保留 scope"
        );
        assert_eq!(
            resolve_all_via("不存在的 DNS", "[fe80::1%12]:8080")
                .await
                .unwrap(),
            vec![scoped]
        );
        assert_eq!(
            resolve_addr_via("不存在的 DNS", "fe80::1%12:8080")
                .await
                .unwrap(),
            scoped
        );
        // 未配 dnsServer（系统 resolver 路径）也必须支持 scoped 字面量。
        assert_eq!(
            resolve_all_with("", "fe80::1%12:8080").await.unwrap(),
            vec![scoped]
        );
        assert_eq!(
            resolve_all_with("", "[fe80::1%12]:8080").await.unwrap(),
            vec![scoped]
        );
        assert_eq!(
            resolve_addr_with("", "fe80::1%12:8080").await.unwrap(),
            scoped
        );
        // 对照：普通 IPv6 字面量仍保持原行为。
        assert_eq!(
            resolve_all_with("", "2001:db8::5:9000").await.unwrap(),
            vec![SocketAddr::new("2001:db8::5".parse().unwrap(), 9000)]
        );
    }

    /// Round 15：Windows 上非数字 zone 也必须是网卡 FriendlyName（如 `%vgate0`、
    /// `%Ethernet`）—— 与 Go `net` 包 `zoneCache` 的 FriendlyName -> IfIndex
    /// 解析一致。旧实现只在 `cfg(unix)` 下查接口表，Windows 的 `%网卡名` 一律
    /// 返回 `None`（hosts 条目被丢、`dnsServer` 解析失败）。
    #[cfg(windows)]
    #[test]
    fn windows_网卡名_zone_解析成接口索引() {
        let adapters = windows_iface::all();
        assert!(!adapters.is_empty(), "Windows 上应至少枚举到一块网卡");
        let (name, index) = &adapters[0];
        assert_eq!(
            parse_scope_id(name),
            Some(*index),
            "网卡 FriendlyName {name:?} 应换算到接口索引 {index}"
        );
        // 枚举到的每个 FriendlyName 都能解析（不依赖具体网卡名 / 系统语言）。
        for (n, idx) in &adapters {
            assert!(
                parse_scope_id(n).is_some(),
                "FriendlyName {n:?} 应能解析到 {idx}"
            );
        }

        // scoped IPv6 字面量 / dnsServer 的裸地址与方括号形式都要带出 scope_id。
        let scoped = parse_scoped_ip(&format!("fe80::1%{name}")).expect("带网卡名的 IPv6 字面量");
        assert_eq!(scoped.scope_id, *index);
        let server = parse_server(&format!("fe80::1%{name}")).expect("dnsServer 带网卡名");
        assert_eq!(
            match server {
                SocketAddr::V6(v6) => v6.scope_id(),
                SocketAddr::V4(_) => 0,
            },
            *index,
            "dnsServer 的 %网卡名 必须保留成 scope_id"
        );
        let bracketed = parse_server(&format!("[fe80::1%{name}]:5353")).expect("方括号 + 端口形式");
        assert_eq!(
            bracketed,
            SocketAddr::V6(SocketAddrV6::new(
                "fe80::1".parse().unwrap(),
                5353,
                0,
                *index
            ))
        );

        // hosts 首列的 %网卡名 同样保留 scope_id。
        let hosts = parse_hosts_scoped(
            &format!("fe80::1%{name} windows-zone.test"),
            "windows-zone.test",
        );
        assert_eq!(
            hosts,
            vec![ScopedIp {
                ip: "fe80::1".parse().unwrap(),
                scope_id: *index,
            }]
        );

        // 数字 zone 与"查无此网卡"的行为不变。
        assert_eq!(parse_scope_id("12"), Some(12));
        assert_eq!(parse_scope_id("round15-no-such-adapter"), None);
    }
}
