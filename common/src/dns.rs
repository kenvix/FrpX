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
//! * 只接受 `UDP 53` 的明文查询（与系统 stub resolver 一致）；UDP 应答带
//!   TC=1（被截断）时按 Go `PreferGo` resolver 的语义用同一查询重试 TCP 53
//!   （RFC 5966，2 字节长度前缀封帧）；
//! * 校验事务 ID 与问题段回显，避免被无关应答污染（UDP 与 TCP 回退共用）；
//! * 有超时（默认 5 秒；UDP 与必要的 TCP 回退共用同一个绝对截止时间）与
//!   重试上限，不会卡死启动流程。

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{anyhow, bail, Context, Result};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    time::Instant,
};

/// 单次查询的默认超时。
const QUERY_TIMEOUT: Duration = Duration::from_secs(5);
/// MCU 上限，防止畸形应答把内存吃穿。
const MAX_RESP: usize = 4096;
/// DNS over TCP 的应答由 2 字节大端长度前缀封帧（RFC 1035 §4.2.2），因此
/// 单条应答天然上限为 65535 字节。TCP 回退按前缀里的实际长度分配与读取，
/// **不沿用** UDP 的 4096 字节 `MAX_RESP` 接收缓冲，否则合法的 4 KiB+ 应答
/// 会被错误拒绝。
const MAX_TCP_RESP: usize = u16::MAX as usize;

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

/// 给搜索后缀补末尾根点（Go `ensureRooted`）。
fn ensure_rooted(name: &str) -> String {
    if name.ends_with('.') {
        name.to_string()
    } else {
        format!("{name}.")
    }
}

/// Go `avoidDNS`：空名字与（去掉一个末尾根点后）以 `.onion` 结尾的名字
/// 不走 DNS 查询。与 Go 1.26 一样，它只在 `nameList` 里**逐个候选名**
/// 判断，而不是对输入名一票否决：非根名的 `www.onion` 仍会尝试
/// `www.onion.<search>`（如 `www.onion.go.dev.`），只有裸名
/// `www.onion.` 与追加后仍以 `.onion.` 结尾的候选会被跳过。
fn avoid_dns(name: &str) -> bool {
    if name.is_empty() {
        return true;
    }
    let name = name.strip_suffix('.').unwrap_or(name);
    name.to_ascii_lowercase().ends_with(".onion")
}

/// 由主机名推导默认搜索域（Go `dnsDefaultSearch`）：`host.domain.local`
/// ⇒ `domain.local.`。主机名没有点、以点结尾或不可得时返回 `None`。
fn default_search_domain_from(hostname: Option<&str>) -> Option<String> {
    let (_, domain) = hostname?.split_once('.')?;
    if domain.is_empty() {
        return None;
    }
    Some(ensure_rooted(domain))
}

#[cfg(unix)]
fn hostname() -> Option<String> {
    let mut buf = [0u8; 256];
    // SAFETY: `buf` 是可写的 256 字节缓冲区；`gethostname` 最多写入 len 字节，
    // 成功时写入 NUL 结尾的主机名。即使实现没有写终止符，下面也按缓冲区
    // 长度截断，不会越界读取。
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) };
    if rc != 0 {
        return None;
    }
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8(buf[..end].to_vec()).ok()
}

/// 自定义 DNS 解析时的候选名展开配置（`/etc/resolv.conf` 的
/// `search` / `domain` / `options ndots:`）。
///
/// 只处理候选名展开，语义对齐 Go 1.26 的 `net.dnsConfig.nameList`：官方
/// frpc 配了 `dnsServer` 后会安装 `net.Resolver{PreferGo: true}`，它仍然
/// 读取 `/etc/resolv.conf` 的搜索域和 `ndots`（自定义的 `Dial` 只替换了
/// 向哪个服务器发查询）。行为：
///
/// * 带末尾根点的名字只查它本身，不追加搜索域；
/// * 名字里的点数 `>= ndots` 时先查裸名，再逐个追加搜索域；
/// * 点数 `< ndots` 时先逐个追加搜索域，最后才查裸名；
/// * `avoidDNS` 逐候选名生效：`.onion` 裸名（以及追加搜索域后仍以
///   `.onion` 结尾的候选）跳过，但 `www.onion` 仍会尝试
///   `www.onion.<search>`；带末尾根点的 `.onion.` 只查自身并直接跳过；
/// * 输入名或追加搜索域后的候选超过 DNS 长度上限时跳过 / 不查询。
///
/// `domain .` 与 Go 的 `dnsReadConfig` 一样保留为搜索后缀 `"."`（它不走
/// `search .` 那种过滤，因此 `search` 非空，不会回退到主机名默认搜索域）。
/// Go 的 `nameList` 对后缀 `"."` 仍按字符串拼接，所以 `nameList("foo")`
/// 得到 `["foo..", "foo."]`；本实现同样保留这个候选列表。
///
/// `nameserver` 仍用调用方显式配置的 `dnsServer`；`timeout` / `attempts`
/// 等其它 resolv.conf 选项暂不处理。
#[derive(Debug, Clone, PartialEq, Eq)]
struct SearchConfig {
    /// 搜索后缀；每项都带末尾根点（如 `"corp.example."`），与 Go 一致。
    search: Vec<String>,
    /// 名字里至少有多少个点才优先按绝对名查询；默认 1。
    ndots: usize,
}

impl Default for SearchConfig {
    fn default() -> Self {
        Self {
            search: Vec::new(),
            ndots: 1,
        }
    }
}

impl SearchConfig {
    /// 解析 `/etc/resolv.conf` 内容里与候选名展开有关的配置。
    ///
    /// 对齐 Go 1.26 `dnsReadConfig`：`search` / `domain` 后者覆盖前者；
    /// `search .` 的根域会被跳过（search 因此为空时，调用方仍会按 Go 的
    /// `dnsDefaultSearch` 回退到主机名域）；`domain .` 则**保留**根域后缀
    /// `"."`，也不触发主机名回退；`ndots:` 只取前导 ASCII 数字并钳到
    /// 0..=15（无效值按 Go `dtoi` 的语义变成 0）。行内 `#` / `;` 注释也认。
    fn from_resolv_conf(content: &str) -> Self {
        let mut cfg = Self::default();
        for raw in content.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            let line = line.split(['#', ';']).next().unwrap_or(line).trim();
            let mut fields = line.split_whitespace();
            let Some(keyword) = fields.next() else {
                continue;
            };
            match keyword {
                "domain" => {
                    if let Some(domain) = fields.next() {
                        cfg.search.clear();
                        // Go `dnsReadConfig` 的 `domain` 分支是
                        // `conf.search = []string{ensureRooted(f[1])}`：不像
                        // `search` 那样过滤 `"."`，所以 `domain .` 会留下
                        // `search = ["."]`，不会触发主机名默认搜索域。
                        cfg.search.push(ensure_rooted(domain));
                    }
                }
                "search" => {
                    cfg.search.clear();
                    for domain in fields {
                        let rooted = ensure_rooted(domain);
                        if rooted != "." {
                            cfg.search.push(rooted);
                        }
                    }
                }
                "options" => {
                    for opt in fields {
                        let Some(value) = opt.strip_prefix("ndots:") else {
                            continue;
                        };
                        // Go `dtoi`：没有前导数字时取 0；再钳到 15。
                        let n = value
                            .bytes()
                            .take_while(u8::is_ascii_digit)
                            .fold(0usize, |n, b| (n * 10 + usize::from(b - b'0')).min(15));
                        cfg.ndots = n;
                    }
                }
                _ => {}
            }
        }
        cfg
    }

    /// 文件没写搜索域（或文件读不到）时，用主机名里的域作为默认搜索域
    /// （Go `dnsDefaultSearch` / glibc 的传统行为）。
    fn with_default_search(mut self, hostname: Option<&str>) -> Self {
        if self.search.is_empty() {
            if let Some(domain) = default_search_domain_from(hostname) {
                self.search.push(domain);
            }
        }
        self
    }

    /// 当前系统的搜索域配置。
    ///
    /// Unix 读 `/etc/resolv.conf`（macOS 上 Go 同样读这个文件）；读不到或
    /// 没有 search/domain 时按主机名推导默认搜索域。Windows 上 Go 的
    /// `PreferGo` resolver 不读取 DNS 后缀搜索列表（`dnsconfig_windows.go`
    /// 只收集 nameserver，`search` 为空、`ndots=1`），这里保持一致。
    fn from_system() -> Self {
        #[cfg(unix)]
        {
            Self::from_resolv_conf_file(Path::new("/etc/resolv.conf"), hostname().as_deref())
        }
        #[cfg(not(unix))]
        {
            // 与 Go 的 Windows PreferGo resolver 一致：空 resolv.conf
            // 语义（无搜索域、ndots=1）。
            Self::from_resolv_conf("").with_default_search(None)
        }
    }

    /// 从指定 resolv.conf 文件构造配置；文件不可读等同于空配置。
    #[cfg(unix)]
    fn from_resolv_conf_file(path: &Path, hostname: Option<&str>) -> Self {
        let cfg = match std::fs::read_to_string(path) {
            Ok(content) => Self::from_resolv_conf(&content),
            Err(_) => Self::default(),
        };
        cfg.with_default_search(hostname)
    }

    /// 按 Go 1.26 `dnsConfig.nameList` 生成要依次查询的候选名（均带末尾根点）。
    ///
    /// 与 Go 一样先做长度 / 根点判断，再按 `ndots` 顺序生成候选；`avoidDNS`
    /// 对裸名和每个追加搜索域后的候选分别判断，而不是在入口处整体跳过
    /// `.onion` 或空名（Go 的 resolver 在进入 `nameList` 前才用
    /// `isDomainName` 拒绝空输入；这里由 `build_query` 在发送前拒绝）。
    /// 因此 `www.onion` 仍会尝试 `www.onion.go.dev.`，而空名字会像 Go
    /// `nameList("")` 一样按 `.` 生成候选。
    ///
    /// 去重（Go 不显式去重，但重复尝试没有意义）；其它条件与 Go 一致：
    /// 根点、`ndots` 顺序、追加后总长不超过 254 字节。`search` 里的 `"."`
    /// （来自 `domain .`）不特殊处理，字符串拼接会得到 `name..`，与 Go
    /// `nameList` 的候选完全一致。
    fn candidates(&self, name: &str) -> Vec<String> {
        let len = name.len();
        let rooted = len > 0 && name.ends_with('.');
        if len > 254 || (len == 254 && !rooted) {
            return Vec::new();
        }
        if rooted {
            if avoid_dns(name) {
                return Vec::new();
            }
            return vec![name.to_string()];
        }
        let has_ndots = name.bytes().filter(|&b| b == b'.').count() >= self.ndots;
        let rooted_name = format!("{name}.");
        let mut out: Vec<String> = Vec::with_capacity(self.search.len() + 1);
        let mut push = |candidate: String| {
            if !out.contains(&candidate) {
                out.push(candidate);
            }
        };
        if has_ndots && !avoid_dns(&rooted_name) {
            push(rooted_name.clone());
        }
        for suffix in &self.search {
            let candidate = format!("{rooted_name}{suffix}");
            if !avoid_dns(&candidate) && candidate.len() <= 254 {
                push(candidate);
            }
        }
        if !has_ndots && !avoid_dns(&rooted_name) {
            push(rooted_name);
        }
        out
    }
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
pub(crate) mod windows_iface {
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
    #[cfg(all(test, windows))]
    pub(crate) fn all() -> Vec<(String, u32)> {
        adapters()
    }
}

/// 把 `%zone` 解析成 `SocketAddrV6::scope_id`。
///
/// 同时供 `frp::msg::UdpAddr::to_socket` 复用来还原线协议上的 zone；
/// 数字 zone 原样接受，接口名在 Unix 走 `if_nametoindex`、Windows 走
/// FriendlyName → IfIndex，查不到返回 `None`。
pub(crate) fn parse_scope_id(zone: &str) -> Option<u32> {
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
/// 自定义 DNS 的候选名按 `SearchConfig` 展开：Unix 上读取
/// `/etc/resolv.conf` 的 `search` / `domain` / `options ndots:`，短主机名
/// （点数少于 `ndots`，默认 1）先追加搜索域、最后才查裸名；带末尾根点的
/// 名字只查本身。`search` 候选逐个尝试，某个候选拿到任一族的地址就返回。
///
/// 注意 `IpAddr` 表示不了 IPv6 scope id：需要保留 hosts 里 `%zone` 的
/// scope 去拨号时，用 [`resolve_all_via`] / [`resolve_all_with`]。
pub async fn resolve_via(server: &str, name: &str) -> Result<Vec<IpAddr>> {
    resolve_via_with_hosts(server, name, None, None).await
}

async fn resolve_via_with_hosts<'a>(
    server: &str,
    name: &str,
    hosts_path: Option<&Path>,
    search: impl Into<Option<&'a SearchConfig>>,
) -> Result<Vec<IpAddr>> {
    Ok(
        resolve_hosts_or_dns(server, name, hosts_path, search.into())
            .await?
            .into_iter()
            .map(|a| a.ip)
            .collect(),
    )
}

/// hosts 优先、未命中再走自定义 DNS 的公共解析路径；保留 IPv6 scope id。
async fn resolve_hosts_or_dns(
    server: &str,
    name: &str,
    hosts_path: Option<&Path>,
    search: Option<&SearchConfig>,
) -> Result<Vec<ScopedIp>> {
    let path = hosts_path.map(Path::to_owned);
    let host = name.to_owned();
    let search = search.cloned();
    let (from_hosts, candidates) = tokio::task::spawn_blocking(move || {
        let addresses = match path {
            Some(path) => lookup_hosts_scoped_in(&path, &host),
            None => lookup_hosts_scoped(&host),
        };
        let candidates = if addresses.is_empty() {
            search
                .unwrap_or_else(SearchConfig::from_system)
                .candidates(&host)
        } else {
            Vec::new()
        };
        (addresses, candidates)
    })
    .await
    .context("读取系统名称解析配置失败")?;
    if !from_hosts.is_empty() {
        return Ok(from_hosts);
    }

    let server_addr = parse_server(server)?;
    if candidates.is_empty() {
        bail!(
            "自定义 DNS {server} 没能解析出 {name} 的任何 A/AAAA 记录（没有可查询的候选名：名字或候选超过 254 字节，或候选都以 .onion 结尾）"
        );
    }

    // 按 `search` / `ndots` 生成的候选名逐个尝试（Go `nameList` 语义）。
    // 对每个候选名 **A 与 AAAA 并发查**（各用一条 UDP socket），返回顺序
    // 仍保持 A 在前、AAAA 在后；某个候选拿到任一族地址就立刻返回，与 Go
    // resolver 一样不再尝试后面的搜索域。单个查询失败不立刻放弃：A 失败
    // 但 AAAA 可用、或反过来，都应能解析出可用地址；两类都为空才尝试
    // 下一个候选。
    let mut last_failure: Option<String> = None;
    for candidate in &candidates {
        let (a, aaaa) = tokio::join!(
            query_fresh(server_addr, candidate, 1),
            query_fresh(server_addr, candidate, 28)
        );
        // 两族都失败时保留原因：尤其是 TC=1 后 TCP 重试失败/超时，不能只给
        // 一句笼统的“没能解析出”，否则线上无法区分 NXDOMAIN 与 TCP 被拦。
        let a_err = a.as_ref().err().map(|e| format!("{e:#}"));
        let aaaa_err = aaaa.as_ref().err().map(|e| format!("{e:#}"));
        let mut addrs: Vec<ScopedIp> = a
            .unwrap_or_default()
            .into_iter()
            .map(ScopedIp::plain)
            .collect();
        addrs.extend(aaaa.unwrap_or_default().into_iter().map(ScopedIp::plain));
        if !addrs.is_empty() {
            return Ok(addrs);
        }
        let reasons: Vec<String> = [("A", a_err), ("AAAA", aaaa_err)]
            .into_iter()
            .filter_map(|(qtype, err)| err.map(|e| format!("{qtype} 查询：{e}")))
            .collect();
        last_failure = if reasons.is_empty() {
            None
        } else {
            Some(format!("{}：{}", candidate, reasons.join("；")))
        };
    }
    match last_failure {
        Some(failure) => bail!(
            "自定义 DNS {server} 没能解析出 {name} 的任何 A/AAAA 记录（已尝试候选名：{}；最后一次失败：{failure}）",
            candidates.join("、")
        ),
        None => bail!(
            "自定义 DNS {server} 没能解析出 {name} 的任何 A/AAAA 记录（已尝试候选名：{}）",
            candidates.join("、")
        ),
    }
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
/// 自定义 DNS；自定义 DNS 的搜索域展开见 [`resolve_via`]。
pub async fn resolve_all_via(server: &str, addr: &str) -> Result<Vec<SocketAddr>> {
    resolve_all_via_with_hosts(server, addr, None, None).await
}

async fn resolve_all_via_with_hosts<'a>(
    server: &str,
    addr: &str,
    hosts_path: Option<&Path>,
    search: impl Into<Option<&'a SearchConfig>>,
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
    let ips = resolve_hosts_or_dns(server, &host, hosts_path, search.into()).await?;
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
        bail!("IPv6 地址缺少 ]：{addr}");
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

    // 只去掉一个末尾根点：Go `nameList` 在 `domain .` 下会生成 `name..`，
    // 而 `dnsmessage.Name.pack` 把连续空标签当成 `errZeroSegLen`（该候选
    // 打包失败、不发查询），随后再试 `name.`。这里不能 `trim_end_matches('.')`
    // 把 `name..` 悄悄归一化成 `name.`，否则会在 NXDOMAIN 后重复发送同一查询。
    let trimmed = name.strip_suffix('.').unwrap_or(name);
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

/// 单次查询（默认超时 [`QUERY_TIMEOUT`]）；见 [`query_with_timeout`]。
async fn query(
    sock: &UdpSocket,
    server: SocketAddr,
    name: &str,
    qtype: u16,
) -> Result<Vec<IpAddr>> {
    query_with_timeout(sock, server, name, qtype, QUERY_TIMEOUT).await
}

/// 向 `server` 发一次查询：先走 UDP；若匹配到的 UDP 应答带 TC=1（被截断），
/// 再用**同一份查询报文**经 TCP 重试。整个查询（UDP 轮询 + 必要的 TCP
/// 回退）共用同一个 `timeout` 绝对截止时间。
async fn query_with_timeout(
    sock: &UdpSocket,
    server: SocketAddr,
    name: &str,
    qtype: u16,
    timeout: Duration,
) -> Result<Vec<IpAddr>> {
    // 事务 ID 用系统随机数：可预测的 ID 会让应答伪造容易得多
    let mut idb = [0u8; 2];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut idb)
        .expect("系统随机数不可用");
    let id = u16::from_be_bytes(idb);

    let req = build_query(id, name, qtype)?;
    // 与 Go `net.Dial("udp", server)` 一样先 connect：内核只放行 `server`
    // 发来的数据报，off-path 的伪造包在进入用户态之前就被丢掉。用户态循环
    // 里仍会再核对一次来源（见下），双保险。
    sock.connect(server)
        .await
        .with_context(|| format!("连接 DNS {server} 失败"))?;
    sock.send(&req)
        .await
        .with_context(|| format!("向 DNS {server} 发送查询失败"))?;

    // 一次查询只用一个绝对 deadline（含 TC=1 后的 TCP 重试）：不断到来的
    // 无关/过期数据报不能把等待时间无限延长，TCP 回退也不会把总耗时翻倍。
    // 旧实现只 `recv_from` 一次，任何先到的无关/畸形 UDP 报文都会直接
    // 变成查询错误，真实应答晚 1ms 就被丢掉。
    let deadline = Instant::now() + timeout;
    let mut buf = vec![0u8; MAX_RESP];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            bail!("等 DNS {server} 的应答超时（{timeout:?}）");
        }
        let (n, from) = match tokio::time::timeout(remaining, sock.recv_from(&mut buf)).await {
            Err(_) => bail!("等 DNS {server} 的应答超时（{timeout:?}）"),
            Ok(Err(e)) => {
                return Err(e).with_context(|| format!("从 DNS {server} 收应答失败"));
            }
            Ok(Ok(v)) => v,
        };
        // 来源不符、事务 ID 不符、QR=0、问题段回显别的查询、头部/问题段
        // 畸形或截断：都只说明不是本次查询的应答，丢掉后继续等（与 Go
        // `dnsPacketRoundTrip` 的 `continue` 一致）。
        if !same_peer(from, server) {
            continue;
        }
        let reply = &buf[..n];
        if !response_matches(reply, id, name, qtype) {
            continue;
        }
        // 到这里才是一条与本次查询匹配的应答：非零 rcode（NXDOMAIN /
        // SERVFAIL 等）、NOERROR 但无记录、答案段畸形都应当立即作为错误
        // 返回，而不是当成噪声继续等到超时。
        //
        // TC=1 说明这条 UDP 应答被截断（典型是记录超过 512 字节），其中的
        // 答案可能只是完整记录的前缀；对齐 Go `PreferGo` resolver 的
        // `exchange`：不采用截断的 UDP 结果，改用同一查询经 TCP 重试
        // （RFC 5966）。rcode 等最终结果以 TCP 应答为准。
        if response_truncated(reply) {
            return query_tcp(server, &req, id, name, qtype, deadline).await;
        }
        return parse_response(reply, id, name, qtype);
    }
}

/// DNS 应答头里的 TC（truncated）位：UDP 应答不完整，需要改走 TCP。
fn response_truncated(buf: &[u8]) -> bool {
    buf.get(2..4)
        .is_some_and(|flags| u16::from_be_bytes([flags[0], flags[1]]) & 0x0200 != 0)
}

/// UDP 应答带 TC=1 后，用**同一份查询报文**（同事务 ID / 问题段）经 TCP
/// 重试。TCP 请求与应答都由 2 字节大端长度前缀封帧（RFC 1035 §4.2.2 /
/// RFC 5966）。
///
/// `deadline` 是 UDP 阶段就已确定的绝对截止时间：连接、发送与读取完整
/// 应答都必须在此之前完成。连接被拒、超时、半帧 EOF、长度前缀为 0、
/// 应答与查询不匹配、TCP 应答仍带 TC=1 都返回带上下文的错误；与 Go
/// resolver 一致，**不**回退去用可能缺少记录的 UDP 截断应答。
async fn query_tcp(
    server: SocketAddr,
    req: &[u8],
    id: u16,
    name: &str,
    qtype: u16,
    deadline: Instant,
) -> Result<Vec<IpAddr>> {
    let req_len = u16::try_from(req.len()).map_err(|_| {
        anyhow!(
            "DNS 查询报文过长（{} 字节），无法用 2 字节长度前缀封帧",
            req.len()
        )
    })?;
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        bail!("DNS {server} 的 UDP 应答被截断（TC=1），但没有剩余时间重试 TCP");
    }
    let mut stream = match tokio::time::timeout(remaining, TcpStream::connect(server)).await {
        Err(_) => bail!("DNS {server} 的 UDP 应答被截断（TC=1），TCP 重试连接超时"),
        Ok(Err(e)) => {
            return Err(e).with_context(|| {
                format!("DNS {server} 的 UDP 应答被截断（TC=1），TCP 重试连接失败")
            });
        }
        Ok(Ok(stream)) => stream,
    };

    let exchange = async {
        let mut framed = Vec::with_capacity(req.len() + 2);
        framed.extend_from_slice(&req_len.to_be_bytes());
        framed.extend_from_slice(req);
        stream
            .write_all(&framed)
            .await
            .context("TCP 重试发送查询失败")?;

        let mut len_buf = [0u8; 2];
        stream
            .read_exact(&mut len_buf)
            .await
            .context("TCP 重试读取应答长度前缀失败")?;
        let len = usize::from(u16::from_be_bytes(len_buf));
        if len == 0 {
            bail!("TCP 重试应答的长度前缀为 0");
        }
        if len > MAX_TCP_RESP {
            bail!("TCP 重试应答长度 {len} 超过上限 {MAX_TCP_RESP}");
        }
        // 只按长度前缀声明的实际大小分配（≤ 64 KiB）；`read_exact` 负责
        // 重组被拆成任意多段到达的 TCP 流。
        let mut reply = vec![0u8; len];
        stream
            .read_exact(&mut reply)
            .await
            .context("TCP 重试读取应答正文失败（长度前缀与实际字节数不符）")?;
        if !response_matches(&reply, id, name, qtype) {
            bail!("TCP 重试应答与本次查询不匹配（事务 ID 或问题段回显不符）");
        }
        if response_truncated(&reply) {
            bail!("TCP 重试应答仍带 TC=1（截断）");
        }
        parse_response(&reply, id, name, qtype)
    };

    match tokio::time::timeout_at(deadline, exchange).await {
        Err(_) => bail!("DNS {server} 的 UDP 应答被截断（TC=1），TCP 重试等待应答超时"),
        Ok(Ok(addrs)) => Ok(addrs),
        Ok(Err(e)) => Err(e.context(format!(
            "DNS {server} 的 UDP 应答被截断（TC=1），TCP 重试失败"
        ))),
    }
}

/// 两个 UDP 对端是否同一地址（只比 IP + 端口；IPv6 scope id 是本地选路
/// 信息，`recv_from` 回填的值与解析出的目标不一定相同，不参与比较）。
/// 目标写成未指定地址（`0.0.0.0` / `::`）时按同族同端口放行——本机
/// mock 绑定通配地址时，`recv_from` 回填的是实际接口地址而不是通配地址。
fn same_peer(a: SocketAddr, b: SocketAddr) -> bool {
    a.port() == b.port() && (a.ip() == b.ip() || a.ip().is_unspecified() || b.ip().is_unspecified())
}

/// 从 DNS 报文的 `start` 处读出一个域名（支持压缩指针），返回各标签
/// （保留原始字节，不要求 UTF-8）与名字结束后的位置。
fn read_name_labels(buf: &[u8], start: usize) -> Result<(Vec<Vec<u8>>, usize)> {
    let mut labels = Vec::new();
    let mut pos = start;
    let mut end = None;
    let mut jumps = 0usize;
    loop {
        let Some(&len) = buf.get(pos) else {
            bail!("DNS 名字越界");
        };
        if len == 0 {
            return Ok((labels, end.unwrap_or(pos + 1)));
        }
        if len & 0xC0 == 0xC0 {
            let Some(&lo) = buf.get(pos + 1) else {
                bail!("DNS 压缩指针越界");
            };
            end.get_or_insert(pos + 2);
            jumps += 1;
            if jumps > 32 {
                bail!("DNS 压缩指针成环");
            }
            let ptr = (usize::from(len & 0x3F) << 8) | usize::from(lo);
            if ptr >= buf.len() {
                bail!("DNS 压缩指针越界");
            }
            pos = ptr;
            continue;
        }
        if len & 0xC0 != 0 {
            bail!("DNS 名字段类型非法（{len:#04x}）");
        }
        let n = usize::from(len);
        let Some(label) = buf.get(pos + 1..pos + 1 + n) else {
            bail!("DNS 名字越界");
        };
        labels.push(label.to_vec());
        pos += 1 + n;
    }
}

/// 应答问题段里的名字是否就是查询名（ASCII 大小写不敏感，忽略末尾根点）。
fn qname_matches(labels: &[Vec<u8>], name: &str) -> bool {
    let trimmed = name.strip_suffix('.').unwrap_or(name);
    let expected: Vec<&[u8]> = if trimmed.is_empty() {
        Vec::new()
    } else {
        trimmed.split('.').map(str::as_bytes).collect()
    };
    labels.len() == expected.len()
        && labels
            .iter()
            .zip(expected)
            .all(|(got, want)| got.as_slice().eq_ignore_ascii_case(want))
}

/// 这条 UDP 报文是否就是这次查询的应答（而不是过期/无关/畸形的数据报）。
///
/// 对齐 Go 1.26 `dnsPacketRoundTrip` + `checkResponse`：头部合法、QR=1、
/// 事务 ID 相同，问题段还要回显同一个名字 / QTYPE / QCLASS（IN）。任何
/// 一项不满足都只说明它不是本次查询的应答，应当丢弃并继续等；匹配之后
/// 的 rcode、答案段与截断错误才由 [`parse_response`] 当作真实应答错误返回。
fn response_matches(buf: &[u8], id: u16, name: &str, qtype: u16) -> bool {
    if buf.len() < 12 {
        return false;
    }
    if u16::from_be_bytes([buf[0], buf[1]]) != id {
        return false;
    }
    if u16::from_be_bytes([buf[2], buf[3]]) & 0x8000 == 0 {
        return false;
    }
    // 至少要有 1 个问题，才能像 Go 的 checkResponse 一样确认回显。
    if u16::from_be_bytes([buf[4], buf[5]]) == 0 {
        return false;
    }
    let Ok((labels, pos)) = read_name_labels(buf, 12) else {
        return false;
    };
    let Some(head) = buf.get(pos..pos + 4) else {
        return false;
    };
    u16::from_be_bytes([head[0], head[1]]) == qtype
        && u16::from_be_bytes([head[2], head[3]]) == 1
        && qname_matches(&labels, name)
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
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    };
    use tokio::net::TcpListener;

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
        assert!(
            build_query(1, "foo..", 1).is_err(),
            "连续末尾根点（domain . 生成的候选）与 Go dnsmessage 一样打包失败"
        );
        assert!(
            build_query(1, "foo.", 1).is_ok(),
            "单个末尾根点仍按正常根名查询"
        );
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

    /// 从 DNS 查询报文里取出问题名（点分、无末尾根点）、QTYPE 和问题段结束位置。
    fn parse_query_question(query: &[u8]) -> Option<(String, u16, usize)> {
        if query.len() < 12 {
            return None;
        }
        let mut pos = 12;
        let mut labels = Vec::new();
        loop {
            let len = usize::from(*query.get(pos)?);
            pos += 1;
            if len == 0 {
                break;
            }
            // mock 收到的正是 build_query 生成的未压缩问题名。
            if len & 0xC0 != 0 || pos + len > query.len() {
                return None;
            }
            labels.push(String::from_utf8_lossy(&query[pos..pos + len]).into_owned());
            pos += len;
        }
        let qtype = u16::from_be_bytes([*query.get(pos)?, *query.get(pos + 1)?]);
        // pos 已越过根标签；QTYPE + QCLASS 共 4 字节。
        if pos + 4 > query.len() {
            return None;
        }
        Some((labels.join("."), qtype, pos + 4))
    }

    /// 按名字应答的最小 UDP DNS：只对 `answers` 里列出的名字返回记录（A / AAAA
    /// 按 QTYPE 取），其它名字回 NXDOMAIN（rcode=3）。第二个返回值按到达顺序
    /// 记录 `(查询名, QTYPE)`，用来证明搜索域候选名的尝试顺序。
    async fn spawn_named_mock_dns(
        answers: Vec<(String, Vec<IpAddr>)>,
    ) -> (SocketAddr, Arc<Mutex<Vec<(String, u16)>>>) {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen_for_task = seen.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                    break;
                };
                let query = &buf[..n];
                let Some((qname, qtype, question_end)) = parse_query_question(query) else {
                    continue;
                };
                seen_for_task.lock().unwrap().push((qname.clone(), qtype));

                let records: Vec<Vec<u8>> = answers
                    .iter()
                    .filter(|(name, _)| name.eq_ignore_ascii_case(&qname))
                    .flat_map(|(_, ips)| ips.iter())
                    .filter_map(|ip| match (qtype, ip) {
                        (1, IpAddr::V4(v4)) => Some(v4.octets().to_vec()),
                        (28, IpAddr::V6(v6)) => Some(v6.octets().to_vec()),
                        _ => None,
                    })
                    .collect();

                // QR+RD+RA；没有记录时回 NXDOMAIN（rcode=3）。
                let mut resp = Vec::new();
                resp.extend_from_slice(&query[..2]); // 原样回显事务 ID
                let flags = if records.is_empty() {
                    0x8183u16
                } else {
                    0x8180u16
                };
                resp.extend_from_slice(&flags.to_be_bytes());
                resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
                resp.extend_from_slice(&(records.len() as u16).to_be_bytes());
                resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
                resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
                resp.extend_from_slice(&query[12..question_end]);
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

    /// 构造 `spawn_named_mock_dns` 的单 IP 应答表。
    fn mock_answers(entries: &[(&str, &str)]) -> Vec<(String, Vec<IpAddr>)> {
        entries
            .iter()
            .map(|(name, ip)| (name.to_string(), vec![ip.parse::<IpAddr>().unwrap()]))
            .collect()
    }

    /// 把 `(查询名, QTYPE)` 日志按名字首次出现的顺序聚合，便于不受 A/AAAA
    /// 并发完成先后影响地断言候选名顺序。
    fn queries_by_name(seen: &Arc<Mutex<Vec<(String, u16)>>>) -> Vec<(String, Vec<u16>)> {
        let mut out: Vec<(String, Vec<u16>)> = Vec::new();
        for (name, qtype) in seen.lock().unwrap().iter() {
            match out.iter_mut().find(|(n, _)| n == name) {
                Some((_, qtypes)) => qtypes.push(*qtype),
                None => out.push((name.clone(), vec![*qtype])),
            }
        }
        for (_, qtypes) in &mut out {
            qtypes.sort_unstable();
        }
        out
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
                "frpx-dns-hosts-{}-{}-{tag}.txt",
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

        let got = resolve_via_with_hosts(
            &dns,
            "hosts-alias.test",
            Some(hosts.path()),
            &SearchConfig::default(),
        )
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

        let all = resolve_all_via_with_hosts(
            &dns,
            "hosts-alias.test:7000",
            Some(hosts.path()),
            &SearchConfig::default(),
        )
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

        let localhost = resolve_all_via_with_hosts(
            &dns,
            "localhost:7000",
            Some(hosts.path()),
            &SearchConfig::default(),
        )
        .await
        .unwrap();
        assert_eq!(
            localhost,
            vec![SocketAddr::from(([127, 0, 0, 1], 7000))],
            "配置 dnsServer 后 localhost 仍必须能解析"
        );
        assert!(seen.lock().unwrap().is_empty());

        // hosts 未命中 ⇒ 正常回退到自定义 DNS，并保留全部答案。
        let fallback = resolve_via_with_hosts(
            &dns,
            "not-in-hosts.test",
            Some(hosts.path()),
            &SearchConfig::default(),
        )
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

        let ips = resolve_via_with_hosts(
            &dns,
            "scoped-host.test",
            Some(hosts.path()),
            &SearchConfig::default(),
        )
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

        let all = resolve_all_via_with_hosts(
            &dns,
            "scoped-host.test:7443",
            Some(hosts.path()),
            &SearchConfig::default(),
        )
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

        // hosts 行按空白分列；FriendlyName 本身含空格（如虚拟交换机名）时
        // 不能直接写进 hosts，数值 zone 的 hosts 路径由其它用例覆盖。
        if name.chars().any(char::is_whitespace) {
            eprintln!("hosts 网卡名用例跳过：FriendlyName {name:?} 含空白");
        } else {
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
        }

        // 数字 zone 与"查无此网卡"的行为不变。
        assert_eq!(parse_scope_id("12"), Some(12));
        assert_eq!(parse_scope_id("round15-no-such-adapter"), None);
    }

    /// Round 21 extra（x05-dns）：自定义 DNS 必须像 Go `PreferGo` resolver 一样
    /// 使用 `/etc/resolv.conf` 的 `search` / `domain` / `options ndots:`，否则
    /// 配了 `dnsServer` 后短主机名（只在搜索域下存在）无法解析。
    #[test]
    fn resolv_conf_搜索域与_ndots_解析() {
        let cfg = SearchConfig::from_resolv_conf(
            "# 注释\n\
             ; 另一种注释\n\
             domain old.example\n\
             search corp.example a # 行内注释\n\
             options timeout:1 ndots:2 rotate\n",
        );
        assert_eq!(cfg.search, vec!["corp.example.", "a."]);
        assert_eq!(cfg.ndots, 2, "options 之后的 ndots 应生效");

        let empty = SearchConfig::from_resolv_conf("nameserver 8.8.8.8\n");
        assert!(empty.search.is_empty());
        assert_eq!(empty.ndots, 1, "默认 ndots=1");
        assert_eq!(
            SearchConfig::from_resolv_conf("search first.example\nsearch second.example\n"),
            SearchConfig {
                search: vec!["second.example.".to_string()],
                ndots: 1,
            },
            "后出现的 search 覆盖前面的"
        );
        assert_eq!(
            SearchConfig::from_resolv_conf("domain corp.example\n").search,
            vec!["corp.example."],
            "domain 等价于单元素 search"
        );
        assert!(
            SearchConfig::from_resolv_conf("search .\n")
                .search
                .is_empty(),
            "search . 的根域应被跳过"
        );
        assert_eq!(
            SearchConfig::from_resolv_conf("domain .\n").search,
            vec!["."],
            "domain . 与 Go 一样保留根后缀，不按 search . 的规则过滤"
        );
        assert_eq!(
            SearchConfig::from_resolv_conf("domain .\n")
                .with_default_search(Some("host.hostname.example"))
                .search,
            vec!["."],
            "domain . 的 search 非空，不触发主机名默认搜索域"
        );
        assert_eq!(
            SearchConfig::from_resolv_conf("domain localdomain\nsearch .\n")
                .with_default_search(Some("host.hostname.example"))
                .search,
            vec!["hostname.example."],
            "search . 跳过根域后 search 为空，按 Go dnsDefaultSearch 回退主机名域"
        );
        assert_eq!(SearchConfig::from_resolv_conf("options ndots:0\n").ndots, 0);
        assert_eq!(
            SearchConfig::from_resolv_conf("options ndots:16\n").ndots,
            15,
            "ndots 上限钳到 15"
        );
        assert_eq!(
            SearchConfig::from_resolv_conf("options ndots:-1\n").ndots,
            0,
            "无效 ndots 按 Go dtoi 语义为 0"
        );
        assert_eq!(
            SearchConfig::from_resolv_conf("options ndots:abc\n").ndots,
            0
        );
        assert_eq!(
            SearchConfig::from_resolv_conf("options ndots:3\noptions ndots:5\n").ndots,
            5,
            "后面的 ndots 覆盖前面的"
        );

        // 没有 search/domain 时回退到主机名推导的默认搜索域（Go dnsDefaultSearch）。
        let fallback = SearchConfig::from_resolv_conf("nameserver 8.8.8.8\n")
            .with_default_search(Some("host.hostname.example"));
        assert_eq!(fallback.search, vec!["hostname.example."]);
        assert_eq!(
            SearchConfig::from_resolv_conf("search file.example\n")
                .with_default_search(Some("host.hostname.example"))
                .search,
            vec!["file.example."],
            "resolv.conf 明确给出搜索域时不使用主机名默认值"
        );
        assert_eq!(default_search_domain_from(Some("host")), None);
        assert_eq!(default_search_domain_from(Some("foo.")), None);
        assert_eq!(
            default_search_domain_from(Some("host.local")),
            Some("local.".to_string())
        );
        assert_eq!(default_search_domain_from(None), None);
    }

    /// Round 21 extra：候选名顺序遵循 Go `dnsConfig.nameList`（ndots / 根点）。
    #[test]
    fn 搜索域候选名顺序遵循_ndots_与根点语义() {
        let cfg = SearchConfig::from_resolv_conf("search a corp.example\n");
        assert_eq!(
            cfg.candidates("serveralias"),
            vec![
                "serveralias.a.",
                "serveralias.corp.example.",
                "serveralias."
            ],
            "点数少于 ndots(1) 的短名先追加搜索域，最后才查裸名"
        );
        assert_eq!(
            cfg.candidates("host.sub"),
            vec!["host.sub.", "host.sub.a.", "host.sub.corp.example."],
            "点数达到 ndots 的名字先查裸名，再试搜索域"
        );
        assert_eq!(
            cfg.candidates("serveralias."),
            vec!["serveralias."],
            "带根点的 FQDN 只查自身，不再追加搜索域"
        );
        assert_eq!(
            cfg.candidates("alias.a."),
            vec!["alias.a."],
            "带根点的搜索域形式同样只查自身"
        );

        let ndots2 = SearchConfig::from_resolv_conf("search a\noptions ndots:2\n");
        assert_eq!(
            ndots2.candidates("host.sub"),
            vec!["host.sub.a.", "host.sub."],
            "ndots=2 时只有一个点的名字仍先追加搜索域"
        );
        assert_eq!(
            ndots2.candidates("host.sub.deep"),
            vec!["host.sub.deep.", "host.sub.deep.a."],
            "点数达到 ndots=2 才先查裸名"
        );

        let no_search = SearchConfig::default();
        assert_eq!(
            no_search.candidates("serveralias"),
            vec!["serveralias."],
            "未配置搜索域时保持只查裸名"
        );
    }

    /// Round 21 extra：候选名去重、254 字节上限与 `.onion` 跳过（与 Go 一致）。
    #[test]
    fn 搜索域候选名去重并遵守长度与_onion_规则() {
        let dup = SearchConfig::from_resolv_conf("search a a.\n");
        assert_eq!(
            dup.candidates("short"),
            vec!["short.a.", "short."],
            "重复的搜索域只查一次"
        );

        let cfg = SearchConfig::from_resolv_conf("search a\n");
        let max = "a".repeat(251);
        let with_suffix = cfg.candidates(&max);
        assert_eq!(
            with_suffix,
            vec![format!("{max}.a."), format!("{max}.")],
            "追加搜索域后正好 254 字节仍可查询"
        );
        assert_eq!(with_suffix[0].len(), 254);

        let too_long = "a".repeat(252);
        assert_eq!(
            cfg.candidates(&too_long),
            vec![format!("{too_long}.")],
            "追加搜索域后超过 254 字节的候选应跳过，只留裸名"
        );
        assert!(
            SearchConfig::default()
                .candidates(&"a".repeat(254))
                .is_empty(),
            "不带根点的 254 字节名字超过上限"
        );
        assert_eq!(
            SearchConfig::default()
                .candidates(&format!("{}.", "a".repeat(253)))
                .len(),
            1,
            "带根点的 254 字节名字仍按根名查询"
        );

        assert_eq!(
            cfg.candidates(""),
            vec![".a.", "."],
            "空名字与 Go nameList 一样不整体跳过；默认 ndots=1 时先试搜索域候选"
        );
        assert_eq!(
            SearchConfig::default().candidates(""),
            vec!["."],
            "无搜索域时空名字生成根候选 .（发送前由 build_query 拒绝）"
        );
        assert_eq!(
            cfg.candidates("foo.onion"),
            vec!["foo.onion.a."],
            "非根 .onion 仅跳过裸名，仍尝试追加搜索域后的候选（Go 1.26 逐候选 avoidDNS）"
        );
        assert!(
            cfg.candidates("Foo.Onion.").is_empty(),
            ".onion 判断大小写与末尾根点不敏感"
        );
        assert_eq!(
            cfg.candidates("notonion"),
            vec!["notonion.a.", "notonion."],
            "普通含 onion 字样的名字不受影响"
        );
    }

    /// Round 22：逐项对齐 Go 1.26 `net.dnsConfig.nameList` 的 `avoidDNS`
    /// 候选级判断与 `domain .` 根后缀语义（依据 go1.26.0 的 `nameList` /
    /// `avoidDNS` / `dnsReadConfig` 源码及 `TestNameListAvoidDNS`）。
    #[test]
    fn 候选名对齐_go_1_26_name_list_的_onion_与根域语义() {
        // Go 1.26 自带的 TestNameListAvoidDNS：c := &dnsConfig{search:
        // []string{"go.dev.", "onion."}}，零值 ndots=0，因此裸名在前。
        let go_test_case = SearchConfig {
            search: vec!["go.dev.".to_string(), "onion.".to_string()],
            ndots: 0,
        };
        assert_eq!(
            go_test_case.candidates("www"),
            vec!["www.", "www.go.dev."],
            "www 跳过以 .onion 结尾的 www.onion.，保留裸名与 go.dev 候选"
        );
        assert_eq!(
            go_test_case.candidates("www.onion"),
            vec!["www.onion.go.dev."],
            "www.onion 仍尝试 www.onion.go.dev.；裸名与 .onion 后缀候选被跳过"
        );

        // 真实 resolv.conf 的默认 ndots=1：短名先试搜索域。
        let cfg = SearchConfig::from_resolv_conf("search go.dev onion\n");
        assert_eq!(cfg.ndots, 1);
        assert_eq!(
            cfg.candidates("www"),
            vec!["www.go.dev.", "www."],
            "ndots=1 时短名先搜索域；onion 后缀候选仍被跳过"
        );
        assert_eq!(
            cfg.candidates("www.onion"),
            vec!["www.onion.go.dev."],
            "非根 .onion 仅跳过裸名，搜索域候选照常查询"
        );
        assert_eq!(
            cfg.candidates("www.ONION"),
            vec!["www.ONION.go.dev."],
            ".onion 判断大小写不敏感"
        );
        assert_eq!(
            SearchConfig::from_resolv_conf("search a\n").candidates("www.onion"),
            vec!["www.onion.a."],
            "搜索域不是 .onion 时 www.onion 会按搜索域展开"
        );
        assert!(
            SearchConfig::from_resolv_conf("search onion\n")
                .candidates("www.onion")
                .is_empty(),
            "输入裸名与追加后的候选都以 .onion 结尾时没有可查询候选"
        );
        assert!(
            cfg.candidates("www.onion.").is_empty(),
            "带根点的 .onion 只查自身且被跳过"
        );
        assert_eq!(
            cfg.candidates("onion"),
            vec!["onion.go.dev.", "onion."],
            "单标签 onion 不以 .onion 结尾，仍按搜索域查询"
        );
        assert_eq!(
            cfg.candidates("notonion"),
            vec!["notonion.go.dev.", "notonion."],
            "不以 .onion 为最后标签的 notonion 不受影响"
        );
        assert_eq!(
            cfg.candidates(".onion"),
            vec![".onion.go.dev."],
            "以点开头的 .onion 同样只跳过裸名，仍尝试搜索域候选"
        );
        assert_eq!(
            cfg.candidates(""),
            vec![".go.dev.", "."],
            "空名字按 Go nameList 生成根候选；.onion 后缀候选被跳过"
        );

        // domain .：Go 的 domain 分支保留 "."；nameList 不做特殊拼接，
        // 所以得到 name.. 与 name. 两个候选（与 go1.26.0 源码逐行一致）。
        let root = SearchConfig::from_resolv_conf("domain .\n");
        assert_eq!(root.search, vec!["."]);
        assert_eq!(
            root.candidates("foo"),
            vec!["foo..", "foo."],
            "domain . 的候选为 foo.. 与 foo.，不是 foo. 与 foo.."
        );
        assert_eq!(
            root.candidates("foo.bar"),
            vec!["foo.bar.", "foo.bar.."],
            "ndots=1 时带点名字先查裸名，再追加根后缀得到 foo.bar.."
        );
        assert_eq!(
            root.clone()
                .with_default_search(Some("host.hostname.example"))
                .search,
            vec!["."],
            "domain . 不触发主机名默认搜索域"
        );
    }

    /// Round 21 extra：短主机名按 `search` 展开；搜索域候选有答案时返回它，
    /// 不再查裸名（Go `nameList` 的 suffix-first 语义）。
    #[tokio::test]
    async fn 短主机名按搜索域解析且优先于裸名() {
        let (dns_addr, seen) = spawn_named_mock_dns(mock_answers(&[
            ("serveralias.a", "198.51.100.11"),
            ("serveralias", "198.51.100.12"),
        ]))
        .await;
        let cfg = SearchConfig::from_resolv_conf("search a\n");
        let hosts = TempHostsFile::new("search-first", "127.0.0.9 unrelated.test\n");

        let got = resolve_via_with_hosts(
            &dns_addr.to_string(),
            "serveralias",
            Some(hosts.path()),
            &cfg,
        )
        .await
        .unwrap();
        assert_eq!(
            got,
            vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 11))],
            "应返回搜索域候选 serveralias.a 的地址，而不是裸名答案"
        );
        assert_eq!(
            queries_by_name(&seen),
            vec![("serveralias.a".to_string(), vec![1, 28])],
            "命中第一个搜索域候选后不再查询裸名"
        );

        let all = resolve_all_via_with_hosts(
            &dns_addr.to_string(),
            "serveralias:7000",
            Some(hosts.path()),
            &cfg,
        )
        .await
        .unwrap();
        assert_eq!(
            all,
            vec![SocketAddr::from(([198, 51, 100, 11], 7000))],
            "resolve_all_via 的短名入口也要走搜索域展开"
        );
    }

    /// Round 21 extra：搜索域逐个尝试，全部未命中后回退裸名。
    #[tokio::test]
    async fn 搜索域候选失败后回退裸名() {
        let (dns_addr, seen) =
            spawn_named_mock_dns(mock_answers(&[("bareonly", "198.51.100.21")])).await;
        let cfg = SearchConfig::from_resolv_conf("search corp.example a\n");
        let hosts = TempHostsFile::new("search-fallback", "");

        let got =
            resolve_via_with_hosts(&dns_addr.to_string(), "bareonly", Some(hosts.path()), &cfg)
                .await
                .unwrap();
        assert_eq!(got, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 21))]);
        assert_eq!(
            queries_by_name(&seen),
            vec![
                ("bareonly.corp.example".to_string(), vec![1, 28]),
                ("bareonly.a".to_string(), vec![1, 28]),
                ("bareonly".to_string(), vec![1, 28]),
            ],
            "按 search 顺序逐个尝试（NXDOMAIN 后继续），最后回退到裸名"
        );
    }

    /// Round 21 extra：带根点的名字不追加搜索域；未配置搜索域时行为不变。
    #[tokio::test]
    async fn 带根点主机名不追加搜索域且空配置只查裸名() {
        let (dns_addr, seen) =
            spawn_named_mock_dns(mock_answers(&[("rooted", "198.51.100.31")])).await;
        let cfg = SearchConfig::from_resolv_conf("search a\n");
        let hosts = TempHostsFile::new("rooted", "");

        let got =
            resolve_via_with_hosts(&dns_addr.to_string(), "rooted.", Some(hosts.path()), &cfg)
                .await
                .unwrap();
        assert_eq!(got, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 31))]);
        assert_eq!(
            queries_by_name(&seen),
            vec![("rooted".to_string(), vec![1, 28])],
            "带根点的主机名只查自身，不追加 search 后缀"
        );

        let (dns_addr2, seen2) =
            spawn_named_mock_dns(mock_answers(&[("plain", "198.51.100.32")])).await;
        let got = resolve_via_with_hosts(
            &dns_addr2.to_string(),
            "plain",
            Some(hosts.path()),
            &SearchConfig::default(),
        )
        .await
        .unwrap();
        assert_eq!(got, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 32))]);
        assert_eq!(
            queries_by_name(&seen2),
            vec![("plain".to_string(), vec![1, 28])],
            "没有 search 配置时只查裸名"
        );
    }

    /// Round 21 extra：`ndots` 决定带点名字先查裸名还是先追加搜索域。
    #[tokio::test]
    async fn ndots_控制带点名字的查询顺序() {
        let hosts = TempHostsFile::new("ndots", "");

        // 默认 ndots=1：host.sub 已算“绝对名”，先查裸名并命中。
        let (dns_addr, seen) = spawn_named_mock_dns(mock_answers(&[
            ("host.sub", "198.51.100.41"),
            ("host.sub.a", "198.51.100.42"),
        ]))
        .await;
        let got = resolve_via_with_hosts(
            &dns_addr.to_string(),
            "host.sub",
            Some(hosts.path()),
            &SearchConfig::from_resolv_conf("search a\n"),
        )
        .await
        .unwrap();
        assert_eq!(got, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 41))]);
        assert_eq!(
            queries_by_name(&seen),
            vec![("host.sub".to_string(), vec![1, 28])],
            "ndots 默认 1 时带点名字先查裸名"
        );

        // ndots=2：host.sub 只有一个点，先追加搜索域并命中。
        let (dns_addr2, seen2) = spawn_named_mock_dns(mock_answers(&[
            ("host.sub", "198.51.100.41"),
            ("host.sub.a", "198.51.100.42"),
        ]))
        .await;
        let got = resolve_via_with_hosts(
            &dns_addr2.to_string(),
            "host.sub",
            Some(hosts.path()),
            &SearchConfig::from_resolv_conf("search a\noptions ndots:2\n"),
        )
        .await
        .unwrap();
        assert_eq!(got, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42))]);
        assert_eq!(
            queries_by_name(&seen2),
            vec![("host.sub.a".to_string(), vec![1, 28])],
            "ndots=2 时一个点的名字先查搜索域"
        );
    }

    /// Round 22：Go 1.26 `nameList` 对 `.onion` 是逐候选过滤：`www.onion`
    /// 的裸名被跳过，但 `www.onion.go.dev.` 仍会查询；`www` 则跳过
    /// `www.onion.` 后缀候选，回退裸名。
    #[tokio::test]
    async fn onion_裸名被跳过但仍查询搜索域追加后的候选() {
        let hosts = TempHostsFile::new("onion-search", "");

        let (dns_addr, seen) = spawn_named_mock_dns(mock_answers(&[
            ("www.onion.go.dev", "198.51.100.71"),
            ("www.onion", "198.51.100.72"),
            ("www.onion.onion", "198.51.100.73"),
        ]))
        .await;
        let got = resolve_via_with_hosts(
            &dns_addr.to_string(),
            "www.onion",
            Some(hosts.path()),
            &SearchConfig::from_resolv_conf("search go.dev onion\n"),
        )
        .await
        .unwrap();
        assert_eq!(
            got,
            vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 71))],
            "www.onion 应通过搜索域候选 www.onion.go.dev 解析"
        );
        assert_eq!(
            queries_by_name(&seen),
            vec![("www.onion.go.dev".to_string(), vec![1, 28])],
            "只查询搜索域候选；不查裸 www.onion 与 www.onion.onion"
        );

        let (dns_addr2, seen2) = spawn_named_mock_dns(mock_answers(&[
            ("www.onion", "198.51.100.74"),
            ("www", "198.51.100.75"),
        ]))
        .await;
        let got = resolve_via_with_hosts(
            &dns_addr2.to_string(),
            "www",
            Some(hosts.path()),
            &SearchConfig::from_resolv_conf("search go.dev onion\n"),
        )
        .await
        .unwrap();
        assert_eq!(
            got,
            vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 75))],
            "www 跳过 www.onion. 后缀候选后应回退裸名并命中"
        );
        assert_eq!(
            queries_by_name(&seen2),
            vec![
                ("www.go.dev".to_string(), vec![1, 28]),
                ("www".to_string(), vec![1, 28]),
            ],
            "www 跳过以 .onion 结尾的 www.onion 后缀候选，继续裸名回退"
        );
    }

    /// Round 22：`domain .` 与 Go 一样保留根后缀 "."，候选为 `probe..`
    /// 与 `probe.`；不会像 `search .` 那样回退到主机名推导的搜索域。
    #[tokio::test]
    async fn domain_点根后缀不触发主机名默认搜索域() {
        let cfg = SearchConfig::from_resolv_conf("domain .\n")
            .with_default_search(Some("host.hostname.example"));
        assert_eq!(cfg.search, vec!["."]);
        assert_eq!(cfg.candidates("probe"), vec!["probe..", "probe."]);

        // 对照：Go 1.26 的 `search .` 过滤根域后 search 为空，仍走
        // dnsDefaultSearch 的主机名回退。
        let search_dot = SearchConfig::from_resolv_conf("search .\n")
            .with_default_search(Some("host.hostname.example"));
        assert_eq!(
            search_dot.candidates("probe"),
            vec!["probe.hostname.example.", "probe."]
        );

        let (dns_addr, seen) =
            spawn_named_mock_dns(mock_answers(&[("probe", "198.51.100.81")])).await;
        let hosts = TempHostsFile::new("domain-dot", "");
        let got = resolve_via_with_hosts(&dns_addr.to_string(), "probe", Some(hosts.path()), &cfg)
            .await
            .unwrap();
        assert_eq!(got, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 81))]);
        assert_eq!(
            queries_by_name(&seen),
            vec![("probe".to_string(), vec![1, 28])],
            "候选 probe.. 打包失败后只发送 probe.，不查主机名默认搜索域"
        );

        // 全部 NXDOMAIN 时也只发送一次 probe.：Go 的 dnsmessage 对 probe..
        // 打包失败、不发查询，不会因归一化而重复尝试。
        let (dns_addr2, seen2) = spawn_named_mock_dns(Vec::new()).await;
        let err = resolve_via_with_hosts(&dns_addr2.to_string(), "probe", Some(hosts.path()), &cfg)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("probe.."),
            "错误应列出 domain . 生成的 Go 候选 probe..：{err}"
        );
        assert_eq!(
            queries_by_name(&seen2),
            vec![("probe".to_string(), vec![1, 28])],
            "probe.. 打包失败不发查询；NXDOMAIN 后不会重复发送 probe."
        );
    }

    /// Round 21 extra：hosts 仍是原始名字的精确匹配、优先于搜索域 DNS；
    /// hosts 里的 FQDN 不会让短名提前命中，短名仍会按搜索域展开。
    #[tokio::test]
    async fn 搜索域展开发生在_hosts_精确未命中之后() {
        let hosts = TempHostsFile::new("search-hosts-exact", "203.0.113.50 serveralias.a\n");
        let (dns_addr, _seen) =
            spawn_named_mock_dns(mock_answers(&[("serveralias.a", "198.51.100.51")])).await;
        let got = resolve_via_with_hosts(
            &dns_addr.to_string(),
            "serveralias",
            Some(hosts.path()),
            &SearchConfig::from_resolv_conf("search a\n"),
        )
        .await
        .unwrap();
        assert_eq!(
            got,
            vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 51))],
            "hosts 只有 FQDN 条目时，短名仍要按搜索域查询 DNS"
        );

        let hosts2 = TempHostsFile::new("search-hosts-hit", "203.0.113.52 serveralias\n");
        let (dns_addr2, seen2) =
            spawn_named_mock_dns(mock_answers(&[("serveralias.a", "198.51.100.51")])).await;
        let got = resolve_via_with_hosts(
            &dns_addr2.to_string(),
            "serveralias",
            Some(hosts2.path()),
            &SearchConfig::from_resolv_conf("search a\n"),
        )
        .await
        .unwrap();
        assert_eq!(
            got,
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 52))],
            "hosts 里精确有短名时仍优先于搜索域 DNS"
        );
        assert!(
            seen2.lock().unwrap().is_empty(),
            "hosts 精确命中后不应再查自定义 DNS"
        );
    }

    /// Round 21 extra：读取临时 resolv.conf 文件；文件缺失时回退主机名默认搜索域。
    #[cfg(unix)]
    #[test]
    fn 从_resolv_conf_文件读取搜索域并回退主机名() {
        let resolv = TempHostsFile::new("resolv", "search file.example a\noptions ndots:3\n");
        let cfg = SearchConfig::from_resolv_conf_file(resolv.path(), Some("host.hostname.example"));
        assert_eq!(cfg.search, vec!["file.example.", "a."]);
        assert_eq!(cfg.ndots, 3);

        let missing = std::env::temp_dir().join(format!(
            "frpx-dns-resolv-missing-{}.conf",
            std::process::id()
        ));
        let fallback = SearchConfig::from_resolv_conf_file(&missing, Some("host.hostname.example"));
        assert_eq!(
            fallback.search,
            vec!["hostname.example."],
            "resolv.conf 不可读时回退到主机名推导的默认搜索域"
        );
        assert_eq!(fallback.ndots, 1);
    }

    /// Round 21 extra：真实 `/etc/resolv.conf` 带 search 的 Unix 环境（如
    /// WSL2 的 `search a`）下，公开入口 `resolve_via` 必须能解析只在搜索域
    /// 下存在的短名。没有搜索域的机器 / Windows 自动跳过。
    #[cfg(unix)]
    #[tokio::test]
    async fn 系统_resolv_conf_的搜索域在公开入口生效() {
        let system = SearchConfig::from_system();
        let Some(suffix) = system.search.first() else {
            return;
        };
        let suffix = suffix.trim_end_matches('.');
        let short = format!("frpx-search-probe-{}", std::process::id());
        let fqdn = format!("{short}.{suffix}");
        let (dns_addr, seen) =
            spawn_named_mock_dns(mock_answers(&[(fqdn.as_str(), "198.51.100.61")])).await;

        let got = resolve_via(&dns_addr.to_string(), &short).await.unwrap();
        assert_eq!(got, vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 61))]);
        let queried = seen.lock().unwrap().clone();
        assert!(
            queried.iter().any(|(name, _)| name == &fqdn),
            "应查询搜索域展开后的候选名 {fqdn}，实际：{queried:?}"
        );
        if system.ndots > 0 {
            assert!(
                queried.iter().all(|(name, _)| name == &fqdn),
                "默认 ndots 下应先命中搜索域候选名，实际：{queried:?}"
            );
        }
    }

    /// 把点分域名编码成未压缩的 DNS 名字（带末尾 0 标签）。
    fn encode_dns_name(name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for label in name
            .trim_end_matches('.')
            .split('.')
            .filter(|label| !label.is_empty())
        {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out
    }

    /// 造一份最小 DNS 应答：回显 `question`（NAME+QTYPE+QCLASS）并附带
    /// `answers` 里的 `(RTYPE, RDATA)` 记录。
    fn build_dns_reply(
        id: u16,
        flags: u16,
        question: &[u8],
        answers: &[(u16, Vec<u8>)],
    ) -> Vec<u8> {
        let mut resp = Vec::new();
        resp.extend_from_slice(&id.to_be_bytes());
        resp.extend_from_slice(&flags.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
        resp.extend_from_slice(&(answers.len() as u16).to_be_bytes());
        resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
        resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
        resp.extend_from_slice(question);
        for (rtype, rdata) in answers {
            resp.extend_from_slice(&[0xC0, 0x0C]); // 指向问题名
            resp.extend_from_slice(&rtype.to_be_bytes());
            resp.extend_from_slice(&1u16.to_be_bytes()); // IN
            resp.extend_from_slice(&60u32.to_be_bytes()); // TTL
            resp.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            resp.extend_from_slice(rdata);
        }
        resp
    }

    fn ip_rdata(ip: IpAddr) -> Vec<u8> {
        match ip {
            IpAddr::V4(v4) => v4.octets().to_vec(),
            IpAddr::V6(v6) => v6.octets().to_vec(),
        }
    }

    /// 回归（Round 23）：查询 socket 只 `recv_from` 一次时，先到的过期/
    /// 无关/畸形 UDP 报文会直接中止查询。这里 mock 对每个查询先发 6 枚噪声
    /// （错 ID、QR=0、问题段回显别的名字并带诱饵答案、过短、截断头、越界
    /// 压缩指针），80ms 后才发真实 A/AAAA 应答；resolve_via 必须拿到真实地址。
    #[tokio::test]
    async fn dns_忽略过期无关与畸形应答后仍解析成功() {
        let a_ip: IpAddr = "198.51.100.91".parse().unwrap();
        let aaaa_ip: IpAddr = "2001:db8::91".parse().unwrap();
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dns_addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                    break;
                };
                let query = &buf[..n];
                let Some((_qname, qtype, question_end)) = parse_query_question(query) else {
                    continue;
                };
                let id = u16::from_be_bytes([query[0], query[1]]);
                let question = &query[12..question_end];
                let valid_ip = if qtype == 1 { a_ip } else { aaaa_ip };
                let bait_ip: IpAddr = if qtype == 1 {
                    "198.18.0.1".parse().unwrap()
                } else {
                    "2001:db8:dead::1".parse().unwrap()
                };
                let valid = build_dns_reply(id, 0x8180, question, &[(qtype, ip_rdata(valid_ip))]);

                // 1) 过期事务：ID 不匹配，其余完全合法。
                let mut wrong_id = valid.clone();
                wrong_id[0..2].copy_from_slice(&(id ^ 0xffff).to_be_bytes());
                sock.send_to(&wrong_id, peer).await.unwrap();

                // 2) QR=0（把应答头写成查询的样子）。
                let mut qr0 = valid.clone();
                qr0[2..4].copy_from_slice(&0x0180u16.to_be_bytes());
                sock.send_to(&qr0, peer).await.unwrap();

                // 3) 同 ID，但问题段回显别的名字；答案条数与 QTYPE 都匹配，
                //    旧解析器不校验问题段，会把诱饵答案当成本次结果。
                let mut wrong_question = encode_dns_name("other.invalid");
                wrong_question.extend_from_slice(&qtype.to_be_bytes());
                wrong_question.extend_from_slice(&1u16.to_be_bytes());
                let bait =
                    build_dns_reply(id, 0x8180, &wrong_question, &[(qtype, ip_rdata(bait_ip))]);
                sock.send_to(&bait, peer).await.unwrap();

                // 4) 过短与截断头。
                sock.send_to(&[0u8; 5], peer).await.unwrap();
                sock.send_to(&valid[..10], peer).await.unwrap();

                // 5) 头部合法但问题名是指向缓冲区外的压缩指针。
                let mut bad_pointer = Vec::new();
                bad_pointer.extend_from_slice(&id.to_be_bytes());
                bad_pointer.extend_from_slice(&0x8180u16.to_be_bytes());
                bad_pointer.extend_from_slice(&1u16.to_be_bytes());
                bad_pointer.extend_from_slice(&[0u8; 6]);
                bad_pointer.extend_from_slice(&[0xC0, 0xFF]);
                sock.send_to(&bad_pointer, peer).await.unwrap();

                tokio::time::sleep(Duration::from_millis(80)).await;
                sock.send_to(&valid, peer).await.unwrap();
            }
        });

        let got = resolve_via(&dns_addr.to_string(), "stale-a.test")
            .await
            .expect("过期/无关/畸形数据报之后到达的真实应答仍必须被接受");
        assert_eq!(got, vec![a_ip, aaaa_ip]);
    }

    /// 回归（Round 23）：来源地址不符的合法应答不能污染查询。mock 先从
    /// 另一枚 socket 发回一份 ID/问题/答案全对但地址是诱饵的应答，80ms
    /// 后才从真实 DNS 地址发回正确应答；必须返回真实地址（旧实现不检查
    /// `from`，会直接采用诱饵地址）。
    #[tokio::test]
    async fn dns_忽略来源不符的合法应答() {
        let real_a: IpAddr = "198.51.100.92".parse().unwrap();
        let real_aaaa: IpAddr = "2001:db8::92".parse().unwrap();
        let bait_a: IpAddr = "198.18.0.2".parse().unwrap();
        let bait_aaaa: IpAddr = "2001:db8:dead::2".parse().unwrap();

        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dns_addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                    break;
                };
                let query = &buf[..n];
                let Some((_qname, qtype, question_end)) = parse_query_question(query) else {
                    continue;
                };
                let id = u16::from_be_bytes([query[0], query[1]]);
                let question = &query[12..question_end];
                let (real, bait) = if qtype == 1 {
                    (real_a, bait_a)
                } else {
                    (real_aaaa, bait_aaaa)
                };
                // 完全合法、但源地址不是 dns_addr 的诱饵应答。
                let stray = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let bait_resp = build_dns_reply(id, 0x8180, question, &[(qtype, ip_rdata(bait))]);
                stray.send_to(&bait_resp, peer).await.unwrap();

                tokio::time::sleep(Duration::from_millis(80)).await;
                let valid = build_dns_reply(id, 0x8180, question, &[(qtype, ip_rdata(real))]);
                sock.send_to(&valid, peer).await.unwrap();
            }
        });

        let got = resolve_via(&dns_addr.to_string(), "wrong-source.test")
            .await
            .expect("来源不符的诱饵不应答应该被忽略");
        assert_eq!(
            got,
            vec![real_a, real_aaaa],
            "必须采用真实 DNS 地址发回的应答，而不是 wrong-source 的诱饵"
        );
    }

    /// 回归（Round 23）：与事务匹配的否定应答（NXDOMAIN、NOERROR 但无
    /// 记录）不是“无关报文”，必须立即结束查询并报错，不能继续等到 5s
    /// 超时。这里先发一枚错 ID 噪声，再发匹配的否定应答。
    #[tokio::test]
    async fn dns_匹配的否定应答仍立即完成() {
        for rcode in [3u8, 0u8] {
            let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let dns_addr = sock.local_addr().unwrap();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                loop {
                    let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                        break;
                    };
                    let query = &buf[..n];
                    let Some((_qname, _qtype, question_end)) = parse_query_question(query) else {
                        continue;
                    };
                    let id = u16::from_be_bytes([query[0], query[1]]);
                    let question = &query[12..question_end];
                    let flags = 0x8180u16 | u16::from(rcode);

                    // 先来一枚错事务 ID 的噪声（旧实现会在这里报错退出）。
                    let stale = build_dns_reply(id ^ 1, flags, question, &[]);
                    sock.send_to(&stale, peer).await.unwrap();

                    // 再回与本次事务匹配的否定应答；之后保持静默。
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    let negative = build_dns_reply(id, flags, question, &[]);
                    sock.send_to(&negative, peer).await.unwrap();
                }
            });

            let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let t0 = Instant::now();
            let err = query(&client, dns_addr, "negative.test.", 1)
                .await
                .expect_err("匹配的否定应答应立即返回错误");
            let elapsed = t0.elapsed();
            let text = format!("{err:#}");
            assert!(
                elapsed < Duration::from_secs(1),
                "rcode={rcode} 的匹配否定应答不应被当作噪声等到 5s 超时：{elapsed:?} {text}"
            );
            if rcode == 3 {
                assert!(text.contains("错误码 3"), "NXDOMAIN 应报错误码 3：{text}");
            } else {
                assert!(
                    text.contains("没有") && text.contains("所求记录"),
                    "NOERROR 空答案应报没有记录：{text}"
                );
            }
        }
    }

    /// Round 23：匹配条件保持“事务 + 问题段回显”语义；匹配后的截断/错误
    /// 应答仍由 parse_response 作为真实错误返回。
    #[test]
    fn 只有事务与问题段都匹配的报文才算本次查询的应答() {
        let id = 0x4242u16;
        let mut question = encode_dns_name("example.com");
        question.extend_from_slice(&1u16.to_be_bytes());
        question.extend_from_slice(&1u16.to_be_bytes());
        let valid = build_dns_reply(id, 0x8180, &question, &[(1, vec![1, 2, 3, 4])]);

        assert!(response_matches(&valid, id, "example.com.", 1));
        assert!(
            response_matches(&valid, id, "EXAMPLE.COM", 1),
            "名字比较不区分大小写"
        );
        assert!(
            response_matches(&valid, id, "example.com", 1),
            "忽略末尾根点"
        );

        assert!(
            !response_matches(&valid, id ^ 1, "example.com.", 1),
            "错事务 ID"
        );
        assert!(
            !response_matches(&valid[..11], id, "example.com.", 1),
            "短报文"
        );
        let mut qr0 = valid.clone();
        qr0[2..4].copy_from_slice(&0x0180u16.to_be_bytes());
        assert!(!response_matches(&qr0, id, "example.com.", 1), "QR=0");
        assert!(
            !response_matches(&valid, id, "other.example.", 1),
            "问题名不符"
        );
        assert!(
            !response_matches(&valid, id, "example.com.", 28),
            "QTYPE 不符"
        );

        let mut wrong_qtype = question.clone();
        wrong_qtype[question.len() - 4..question.len() - 2].copy_from_slice(&28u16.to_be_bytes());
        let wrong_type_reply = build_dns_reply(id, 0x8180, &wrong_qtype, &[(1, vec![1, 2, 3, 4])]);
        assert!(
            !response_matches(&wrong_type_reply, id, "example.com.", 1),
            "回显 QTYPE 不符"
        );

        let mut wrong_class = question.clone();
        wrong_class[question.len() - 2..].copy_from_slice(&3u16.to_be_bytes());
        let wrong_class_reply = build_dns_reply(id, 0x8180, &wrong_class, &[(1, vec![1, 2, 3, 4])]);
        assert!(
            !response_matches(&wrong_class_reply, id, "example.com.", 1),
            "QCLASS 非 IN"
        );

        // 同事务 ID、QR=1 但问题段压缩指针越界：算无关/畸形，不算匹配。
        let mut bad_pointer = Vec::new();
        bad_pointer.extend_from_slice(&id.to_be_bytes());
        bad_pointer.extend_from_slice(&0x8180u16.to_be_bytes());
        bad_pointer.extend_from_slice(&1u16.to_be_bytes());
        bad_pointer.extend_from_slice(&[0u8; 6]);
        bad_pointer.extend_from_slice(&[0xC0, 0xFF]);
        assert!(!response_matches(&bad_pointer, id, "example.com.", 1));

        // NXDOMAIN / NOERROR 空答案在分类上仍算“匹配”，随后由 parse_response
        // 当作真实否定结果报错（不能被 ignore 掉）。
        let nxdomain = build_dns_reply(id, 0x8183, &question, &[]);
        assert!(response_matches(&nxdomain, id, "example.com.", 1));
        assert!(parse_response(&nxdomain, id, "example.com.", 1).is_err());
        let empty = build_dns_reply(id, 0x8180, &question, &[]);
        assert!(response_matches(&empty, id, "example.com.", 1));
        assert!(parse_response(&empty, id, "example.com.", 1).is_err());

        // 问题段匹配但答案被截断：分类仍为匹配 → 真实错误，而不是继续等。
        assert!(response_matches(
            &valid[..valid.len() - 1],
            id,
            "example.com.",
            1
        ));
        assert!(parse_response(&valid[..valid.len() - 1], id, "example.com.", 1).is_err());

        // TC=1（截断）标志只由应答头第 3~4 字节决定。
        assert!(!response_truncated(&valid));
        let mut tc = valid.clone();
        tc[2..4].copy_from_slice(&0x8380u16.to_be_bytes());
        assert!(response_truncated(&tc));
    }

    /// Round 25 TCP 回退 mock 的 TCP 行为。
    #[derive(Clone, Copy)]
    enum TcpMockMode {
        /// 读取带长度前缀的查询后回一份完整应答（长度前缀 + 正文分小段写出）。
        Reply,
        /// 同 `Reply`，但 TCP 应答仍带 TC=1（服务端仍没给出完整答案）。
        ReplyTruncated,
        /// 同 `Reply`，但 TCP 应答的事务 ID 与查询不符（应被共享匹配器拒绝）。
        ReplyWrongId,
        /// 读取查询后立刻关闭连接（模拟 TCP 重试失败）。
        Close,
        /// 读取查询后保持连接但不回包（模拟 TCP 重试等待超时）。
        Silent,
    }

    /// 起一个 UDP 带 TC=1 + TCP 的 mock DNS。
    ///
    /// UDP 对每次查询都回带 TC=1 的截断应答，里面只有一条**诱饵**记录（A 为
    /// 192.0.2.254，AAAA 为 2001:db8:dead::254），完整 TCP 应答里不会出现它；
    /// TCP 读 2 字节长度前缀的查询后按 `mode` 行为。成功用例因此能证明解析
    /// 结果来自 TCP 全量答案，失败用例能证明没有悄悄采用含有诱饵的截断 UDP
    /// 答案。
    ///
    /// 返回 `(dns 地址, UDP 收到的原始查询报文, TCP 收到的原始查询报文,
    /// TCP 已接受连接数)`。
    async fn spawn_udp_tc_tcp_mock(
        a_records: Vec<IpAddr>,
        aaaa_records: Vec<IpAddr>,
        mode: TcpMockMode,
    ) -> (
        SocketAddr,
        Arc<Mutex<Vec<Vec<u8>>>>,
        Arc<Mutex<Vec<Vec<u8>>>>,
        Arc<AtomicUsize>,
    ) {
        // Windows 的保留端口段（Hyper-V/WinNAT excluded port ranges）会让
        // OS 分配的临时端口在另一协议上 bind 失败（WSAEACCES 10013）；而且
        // TCP/UDP 的排除段并不重合，先选哪个都可能连续撞上。这里改为在
        // 非临时端口区（20000..47999）按伪随机步长扫描，直到同一端口上 TCP
        // 与 UDP 都 bind 成功为止；并行测试占用的端口会自动跳过。
        let mut attempts = 0u32;
        let seed = (std::process::id() as usize) & 0x7fff_ffff;
        let (tcp, udp, addr) = loop {
            attempts += 1;
            let port = 20_000u16 + ((seed + attempts as usize * 7919) % 28_000) as u16;
            let candidate = SocketAddr::from(([127, 0, 0, 1], port));
            let tcp = match TcpListener::bind(candidate).await {
                Ok(tcp) => tcp,
                Err(_) if attempts < 512 => continue,
                Err(e) => panic!("找不到可同时绑定 TCP/UDP 的端口（尝试 {attempts} 次）：{e}"),
            };
            match UdpSocket::bind(candidate).await {
                Ok(udp) => break (tcp, udp, candidate),
                Err(_) if attempts < 512 => {}
                Err(e) => panic!("无法在同一端口 {candidate} 上同时绑定 TCP/UDP mock DNS：{e}"),
            }
        };
        let udp_seen = Arc::new(Mutex::new(Vec::new()));
        let tcp_seen = Arc::new(Mutex::new(Vec::new()));
        let tcp_accepts = Arc::new(AtomicUsize::new(0));

        let udp_seen_task = udp_seen.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; MAX_RESP];
            loop {
                let Ok((n, peer)) = udp.recv_from(&mut buf).await else {
                    break;
                };
                let query = &buf[..n];
                let Some((_qname, qtype, question_end)) = parse_query_question(query) else {
                    continue;
                };
                udp_seen_task.lock().unwrap().push(query.to_vec());
                let id = u16::from_be_bytes([query[0], query[1]]);
                let question = &query[12..question_end];
                let bait: Vec<(u16, Vec<u8>)> = match qtype {
                    1 => vec![(1, ip_rdata("192.0.2.254".parse().unwrap()))],
                    28 => vec![(28, ip_rdata("2001:db8:dead::254".parse().unwrap()))],
                    _ => Vec::new(),
                };
                // QR+RD+RA+TC；ANCOUNT 里只有诱饵，正常客户端必须丢弃它去重试 TCP。
                let reply = build_dns_reply(id, 0x8380, question, &bait);
                let _ = udp.send_to(&reply, peer).await;
            }
        });

        let tcp_seen_task = tcp_seen.clone();
        let tcp_accepts_task = tcp_accepts.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = tcp.accept().await else {
                    break;
                };
                tcp_accepts_task.fetch_add(1, Ordering::SeqCst);
                let mut len_buf = [0u8; 2];
                if stream.read_exact(&mut len_buf).await.is_err() {
                    continue;
                }
                let mut query = vec![0u8; usize::from(u16::from_be_bytes(len_buf))];
                if stream.read_exact(&mut query).await.is_err() {
                    continue;
                }
                let Some((_qname, qtype, question_end)) = parse_query_question(&query) else {
                    continue;
                };
                tcp_seen_task.lock().unwrap().push(query.clone());
                match mode {
                    TcpMockMode::Reply
                    | TcpMockMode::ReplyTruncated
                    | TcpMockMode::ReplyWrongId => {
                        let id = u16::from_be_bytes([query[0], query[1]]);
                        let question = &query[12..question_end];
                        let rdata: Vec<(u16, Vec<u8>)> = match qtype {
                            1 => a_records.iter().map(|ip| (1, ip_rdata(*ip))).collect(),
                            28 => aaaa_records.iter().map(|ip| (28, ip_rdata(*ip))).collect(),
                            _ => Vec::new(),
                        };
                        let reply_id = if matches!(mode, TcpMockMode::ReplyWrongId) {
                            id ^ 1
                        } else {
                            id
                        };
                        let flags = if matches!(mode, TcpMockMode::ReplyTruncated) {
                            0x8380
                        } else {
                            0x8180
                        };
                        let reply = build_dns_reply(reply_id, flags, question, &rdata);
                        let mut framed = Vec::with_capacity(reply.len() + 2);
                        framed.extend_from_slice(&(reply.len() as u16).to_be_bytes());
                        framed.extend_from_slice(&reply);
                        // 把长度前缀与正文拆成小段逐次写出（中间让出调度）：
                        // 客户端必须用 read_exact 重组分片的 TCP 应答。
                        for chunk in framed.chunks(7) {
                            if stream.write_all(chunk).await.is_err() {
                                break;
                            }
                            let _ = stream.flush().await;
                            tokio::task::yield_now().await;
                        }
                    }
                    TcpMockMode::Close => {
                        let _ = stream.shutdown().await;
                    }
                    TcpMockMode::Silent => {
                        tokio::time::sleep(Duration::from_secs(10)).await;
                    }
                }
            }
        });

        (addr, udp_seen, tcp_seen, tcp_accepts)
    }

    /// 回归（Round 25）：UDP 应答带 TC=1 时不能当成最终答案；必须复用同一
    /// 查询报文（同事务 ID、同问题段）经 TCP 重试（2 字节长度前缀），并在
    /// 分片到达的 TCP 应答下拿回 A + AAAA 的全部记录；UDP 截断应答里的诱饵
    /// 记录（192.0.2.254 / 2001:db8:dead::254）不能漏进结果。
    #[tokio::test]
    async fn dns_udp_截断应答后回退_tcp_并解析完整应答() {
        let a_records: Vec<IpAddr> = vec![
            "198.51.100.101".parse().unwrap(),
            "198.51.100.102".parse().unwrap(),
        ];
        let aaaa_records: Vec<IpAddr> = vec![
            "2001:db8::101".parse().unwrap(),
            "2001:db8::102".parse().unwrap(),
        ];
        let (dns_addr, udp_seen, tcp_seen, tcp_accepts) =
            spawn_udp_tc_tcp_mock(a_records.clone(), aaaa_records.clone(), TcpMockMode::Reply)
                .await;

        let got = resolve_via(&dns_addr.to_string(), "truncated.test.")
            .await
            .expect("UDP 应答带 TC=1 时应回退 TCP 并返回完整记录");

        let mut expected = a_records;
        expected.extend(aaaa_records);
        assert_eq!(
            got, expected,
            "必须返回 TCP 应答里的全部 A/AAAA 记录，且不含 UDP 诱饵记录"
        );
        assert_eq!(
            tcp_accepts.load(Ordering::SeqCst),
            2,
            "A 与 AAAA 两次截断查询都必须发起 TCP 重试"
        );
        let udp_queries = udp_seen.lock().unwrap().clone();
        let tcp_queries = tcp_seen.lock().unwrap().clone();
        assert_eq!(udp_queries.len(), 2);
        assert_eq!(tcp_queries.len(), 2);
        for q in &tcp_queries {
            assert!(
                udp_queries.contains(q),
                "TCP 重试必须原样复用 UDP 查询（同事务 ID/问题段）：{q:?}"
            );
        }
    }

    /// Round 25：UDP TC=1 后 TCP 重试失败（读到请求即关闭）必须返回带上下文
    /// 的错误，而不是悄悄采用含诱饵记录的 UDP 截断应答，也不能拖到 5s 超时。
    #[tokio::test]
    async fn dns_tcp_重试失败时报错而不回退截断应答() {
        let (dns_addr, _udp_seen, _tcp_seen, tcp_accepts) =
            spawn_udp_tc_tcp_mock(Vec::new(), Vec::new(), TcpMockMode::Close).await;
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let t0 = Instant::now();
        let err = query(&client, dns_addr, "tcp-fail.test.", 1)
            .await
            .expect_err("TCP 重试失败时不能把截断 UDP 应答当最终结果");
        let elapsed = t0.elapsed();
        let text = format!("{err:#}");
        assert!(
            elapsed < Duration::from_secs(2),
            "TCP 重试失败应快速返回：{elapsed:?} {text}"
        );
        assert!(text.contains("TC=1"), "错误应说明 UDP 应答被截断：{text}");
        assert!(text.contains("TCP 重试"), "错误应说明 TCP 重试失败：{text}");
        assert_eq!(tcp_accepts.load(Ordering::SeqCst), 1, "必须确实尝试过 TCP");

        // 公共入口（resolve_via）也必须报错，并把 TC=1 后 TCP 重试失败的原因
        // 带进错误里，而不是只剩笼统的“没能解析出”。
        let err = resolve_via(&dns_addr.to_string(), "tcp-fail.test.")
            .await
            .expect_err("TCP 重试失败时 resolve_via 必须报错，不能采用截断 UDP 答案");
        let text = format!("{err:#}");
        assert!(
            text.contains("TCP 重试") && text.contains("TC=1"),
            "resolve_via 的错误应保留 TCP 重试失败原因：{text}"
        );
    }

    /// Round 25：TCP 重试与 UDP 共用同一个绝对 deadline；TCP 接受连接但不
    /// 回包时，query 必须在给定总超时内失败并给出 TCP 超时上下文，而不是
    /// 立即失败或另等一个 5s 超时。
    #[tokio::test]
    async fn dns_tcp_重试受同一绝对超时约束() {
        let (dns_addr, _udp_seen, tcp_seen, tcp_accepts) =
            spawn_udp_tc_tcp_mock(Vec::new(), Vec::new(), TcpMockMode::Silent).await;
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let t0 = Instant::now();
        let err = query_with_timeout(
            &client,
            dns_addr,
            "tcp-timeout.test.",
            1,
            Duration::from_millis(250),
        )
        .await
        .expect_err("TCP 重试等待应答必须受 query 总超时约束");
        let elapsed = t0.elapsed();
        let text = format!("{err:#}");
        assert!(
            elapsed >= Duration::from_millis(180) && elapsed < Duration::from_secs(2),
            "应在总超时附近失败，而不是立刻失败或等满 5s：{elapsed:?} {text}"
        );
        assert!(
            text.contains("TCP 重试") && text.contains("超时"),
            "错误应说明 TCP 重试超时：{text}"
        );
        assert_eq!(tcp_accepts.load(Ordering::SeqCst), 1);
        assert_eq!(
            tcp_seen.lock().unwrap().len(),
            1,
            "TCP 重试必须已把完整的长度前缀查询帧送到服务端"
        );
    }

    /// Round 25：TCP 回退受 16 位长度前缀限制（最大 65535 字节），不应沿用
    /// UDP 的 4096 字节 `MAX_RESP` 接收缓冲而拒绝合法的 4 KiB+ 完整应答。
    #[tokio::test]
    async fn dns_tcp_回退可解析超过_udp_缓冲上限的完整应答() {
        let a_records: Vec<IpAddr> = (0..300)
            .map(|i| IpAddr::V4(Ipv4Addr::new(198, 51, 100, (i % 250 + 1) as u8)))
            .collect();
        let (dns_addr, udp_seen, tcp_seen, _) =
            spawn_udp_tc_tcp_mock(a_records.clone(), Vec::new(), TcpMockMode::Reply).await;
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let got = query(&client, dns_addr, "large-tcp.test.", 1)
            .await
            .expect("4 KiB 以上的 TCP DNS 应答也应被接受");
        assert_eq!(got, a_records, "300 条 A 记录（> 4096 字节）必须全部返回");
        let udp_queries = udp_seen.lock().unwrap().clone();
        let tcp_queries = tcp_seen.lock().unwrap().clone();
        assert_eq!(udp_queries.len(), 1);
        assert_eq!(tcp_queries.len(), 1);
        assert_eq!(
            tcp_queries[0], udp_queries[0],
            "大应答的 TCP 重试同样必须原样复用查询"
        );
    }

    /// Round 25：TCP 重试应答同样要经过共享的应答匹配与 TC 校验——错事务
    /// ID 的 TCP 应答必须报错，TCP 应答仍带 TC=1 也不能被当成完整答案。
    #[tokio::test]
    async fn dns_tcp_重试应答仍须通过共享匹配与截断校验() {
        for (mode, expected) in [
            (TcpMockMode::ReplyWrongId, "不匹配"),
            (TcpMockMode::ReplyTruncated, "仍带 TC=1"),
        ] {
            let (dns_addr, _udp_seen, _tcp_seen, _) =
                spawn_udp_tc_tcp_mock(vec!["198.51.100.111".parse().unwrap()], Vec::new(), mode)
                    .await;
            let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let err = query(&client, dns_addr, "tcp-invalid.test.", 1)
                .await
                .expect_err("TCP 重试应答无效时必须报错");
            let text = format!("{err:#}");
            assert!(text.contains(expected), "应报 {expected}：{text}");
            assert!(
                text.contains("TCP 重试"),
                "错误应说明发生在 TCP 重试：{text}"
            );
        }
    }
}
