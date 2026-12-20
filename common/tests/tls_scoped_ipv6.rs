//! Round 21 client-dial 回归：scoped IPv6 `serverAddr` 的 TLS 握手。
//!
//! 宿主机存在可绑定的 IPv6 link-local 地址时，真实绑定该地址（带
//! `scope_id`）并分别用 `fe80::...%<scope>` 与 `[fe80::...%<scope>]` 作为
//! `tls.serverName` 完成一次默认 frp TLS 握手：先断言 0x17 自定义首字节和
//! 随后的 ClientHello(0x16) 记录确实发出，再验证 TLS 双向数据。
//!
//! 修复前 `to_server_name` 把带 zone 的名字直接交给 rustls，TCP 建连后
//! 在发出 ClientHello 前就报 InvalidDnsNameError；这里会拿不到任何 TLS 字节。
//! 没有 link-local 网卡的宿主机跳过本测试（内存双工握手回归仍由
//! `common/src/frp/tls.rs` 的单元测试覆盖）。

use std::net::SocketAddrV6;
use std::time::Duration;

use frpx_common::frp::stream::PrefixedStream;
use frpx_common::frp::tls::{self, ClientTlsOptions};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[cfg(windows)]
mod win_iface {
    use std::ffi::c_void;
    use std::net::{Ipv6Addr, SocketAddrV6};

    #[repr(C)]
    struct SockaddrIn6 {
        sin6_family: u16,
        sin6_port: u16,
        sin6_flowinfo: u32,
        sin6_addr: [u8; 16],
        sin6_scope_id: u32,
    }

    #[repr(C)]
    struct IpAdapterUnicastAddress {
        length: u64,
        next: *mut IpAdapterUnicastAddress,
        lp_sockaddr: *mut SockaddrIn6,
        i_sockaddr_length: i32,
    }

    #[repr(C)]
    struct IpAdapterAddresses {
        length: u32,
        if_index: u32,
        next: *mut IpAdapterAddresses,
        adapter_name: *mut u8,
        first_unicast_address: *mut IpAdapterUnicastAddress,
    }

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

    const AF_INET6: u32 = 23;
    const ERROR_SUCCESS: u32 = 0;
    const ERROR_BUFFER_OVERFLOW: u32 = 111;

    /// 枚举 `GetAdaptersAddresses` 里的 IPv6 link-local 单播地址与 scope id。
    /// 只使用测试需要的字段（布局与 `common/src/dns.rs` 的 Win32 原型一致）。
    pub(super) fn link_local_ipv6() -> Vec<SocketAddrV6> {
        // GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER
        let flags = 0x2 | 0x4 | 0x8;
        let mut size: u32 = 15_000;
        let mut out = Vec::new();
        for _ in 0..8 {
            let mut buf: Vec<u64> = vec![0; (size as usize).div_ceil(8).max(1)];
            let rc = unsafe {
                GetAdaptersAddresses(
                    AF_INET6,
                    flags,
                    std::ptr::null_mut(),
                    buf.as_mut_ptr().cast::<IpAdapterAddresses>(),
                    &mut size,
                )
            };
            if rc == ERROR_SUCCESS {
                // SAFETY: GetAdaptersAddresses 成功时在 buf 内写入以 null 结尾的
                // 链表，节点及其 unicast 子链表都在 buf 的生命周期内。
                unsafe {
                    let mut p = buf.as_ptr() as *const IpAdapterAddresses;
                    while !p.is_null() {
                        let aa = &*p;
                        let mut u = aa.first_unicast_address;
                        while !u.is_null() {
                            let ua = &*u;
                            if !ua.lp_sockaddr.is_null()
                                && ua.i_sockaddr_length >= std::mem::size_of::<SockaddrIn6>() as i32
                            {
                                let sa = &*ua.lp_sockaddr;
                                if sa.sin6_family == AF_INET6 as u16 {
                                    let ip = Ipv6Addr::from(sa.sin6_addr);
                                    if ip.is_unicast_link_local() && sa.sin6_scope_id != 0 {
                                        out.push(SocketAddrV6::new(ip, 0, 0, sa.sin6_scope_id));
                                    }
                                }
                            }
                            u = ua.next;
                        }
                        p = aa.next;
                    }
                }
                break;
            }
            if rc != ERROR_BUFFER_OVERFLOW {
                break;
            }
        }
        out
    }
}

#[cfg(unix)]
fn local_link_local_ipv6() -> Vec<SocketAddrV6> {
    use std::net::Ipv6Addr;

    let mut out = Vec::new();
    // SAFETY: getifaddrs 成功时返回链表，遍历只读，最后 freeifaddrs 释放。
    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) != 0 {
            return out;
        }
        let mut p = ifap;
        while !p.is_null() {
            let ifa = &*p;
            if !ifa.ifa_addr.is_null()
                && (*ifa.ifa_addr).sa_family == libc::AF_INET6 as libc::sa_family_t
            {
                let sin6 = &*(ifa.ifa_addr as *const libc::sockaddr_in6);
                let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                if ip.is_unicast_link_local() && sin6.sin6_scope_id != 0 {
                    out.push(SocketAddrV6::new(ip, 0, 0, sin6.sin6_scope_id));
                }
            }
            p = ifa.ifa_next;
        }
        libc::freeifaddrs(ifap);
    }
    out
}

#[cfg(windows)]
fn local_link_local_ipv6() -> Vec<SocketAddrV6> {
    win_iface::link_local_ipv6()
}

#[cfg(not(any(windows, unix)))]
fn local_link_local_ipv6() -> Vec<SocketAddrV6> {
    Vec::new()
}

/// 绑一个带 scope id 的 link-local 监听地址；遍历候选直到某个地址能绑定。
async fn bind_scoped_listener() -> Option<(TcpListener, SocketAddrV6)> {
    for candidate in local_link_local_ipv6() {
        let bind_addr = SocketAddrV6::new(*candidate.ip(), 0, 0, candidate.scope_id());
        let Ok(listener) = TcpListener::bind(bind_addr).await else {
            continue;
        };
        let port = listener.local_addr().ok()?.port();
        let addr = SocketAddrV6::new(*candidate.ip(), port, 0, candidate.scope_id());
        return Some((listener, addr));
    }
    None
}

async fn run_scoped_tls_case(listener: TcpListener, addr: SocketAddrV6, server_name: &str) {
    let server = tokio::spawn(async move {
        let (stream, _peer) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
            .await
            .expect("等待 scoped IPv6 TCP 连接超时")
            .expect("accept scoped IPv6 连接失败");
        let mut stream = stream;
        // 默认 frp TLS 先发 0x17（自定义首字节），随后才是标准 ClientHello。
        // 修复前服务端连这 6 个字节都收不到（客户端在 to_server_name 处失败）。
        let mut prefix = [0u8; 6];
        tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut prefix))
            .await
            .expect("等待 TLS ClientHello 超时（修复前客户端在 SNI 校验处提前失败）")
            .expect("读取 TLS ClientHello 失败");
        assert_eq!(
            prefix[0],
            tls::FRP_TLS_HEAD_BYTE,
            "默认 frp TLS 首字节必须是 0x17"
        );
        assert_eq!(prefix[1], 0x16, "0x17 之后必须紧跟 TLS ClientHello 记录");
        assert_eq!(prefix[2], 0x03, "ClientHello 记录版本必须以 0x03 开头");

        // 把读掉的 6 字节原样还给 accept_server：它消费 0x17，再把 0x16 起
        // 的记录头交回 TlsAcceptor。
        let replay = PrefixedStream::new(prefix.to_vec(), stream);
        let mut stream = tls::accept_server(replay, true, false)
            .await
            .expect("服务端 TLS 握手失败");
        let mut ping = [0u8; 4];
        stream
            .read_exact(&mut ping)
            .await
            .expect("读取测试载荷失败");
        assert_eq!(&ping, b"ping");
        stream.write_all(b"pong").await.expect("写回测试载荷失败");
        stream.flush().await.ok();
    });

    let tcp = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect(addr))
        .await
        .expect("scoped IPv6 TCP 连接超时")
        .unwrap_or_else(|e| panic!("连接 scoped IPv6 {addr} 失败：{e}"));
    let opts = ClientTlsOptions {
        enable: true,
        server_name,
        disable_custom_first_byte: false,
        verify: false,
        use_system_ca: false,
        trusted_ca_file: "",
        client_cert_file: "",
        client_key_file: "",
    };
    let mut stream = tokio::time::timeout(Duration::from_secs(5), tls::connect_client(tcp, &opts))
        .await
        .unwrap_or_else(|_| panic!("{server_name}: TLS 握手超时"))
        .unwrap_or_else(|e| panic!("{server_name}: scoped IPv6 TLS 握手失败：{e:#}"));
    stream.write_all(b"ping").await.expect("发送测试载荷失败");
    stream.flush().await.expect("flush 测试载荷失败");
    let mut pong = [0u8; 4];
    stream.read_exact(&mut pong).await.expect("读取 pong 失败");
    assert_eq!(&pong, b"pong");
    tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .expect("服务端任务超时")
        .expect("服务端任务 panic");
}

#[tokio::test]
async fn scoped_ipv6_server_addr_completes_default_tls_handshake() {
    let Some((listener, addr)) = bind_scoped_listener().await else {
        eprintln!(
            "跳过：宿主机没有可绑定的 IPv6 link-local 地址（内存握手回归见 common/src/frp/tls.rs）"
        );
        return;
    };
    let ip = addr.ip();
    let scope = addr.scope_id();

    let bare = format!("{ip}%{scope}");
    run_scoped_tls_case(listener, addr, &bare).await;

    let Some((listener, addr)) = bind_scoped_listener().await else {
        return;
    };
    let bracketed = format!("[{ip}%{scope}]");
    run_scoped_tls_case(listener, addr, &bracketed).await;
}
