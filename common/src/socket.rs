//! 双栈 UDP 监听与回写辅助。
//!
//! Windows 的 AF_INET6 socket 默认 `IPV6_V6ONLY=1`（与 Linux / macOS 的
//! 默认 0 不同），而官方 Go frp 在通配 `::` 上会显式关掉 v6only 以同时
//! 接收 IPv4 与 IPv6。之前客户端 SUDP visitor 直接 `UdpSocket::bind`，
//! Windows 上 `bind_addr="::"` 只有 IPv6 能接入。
//!
//! 另外，Windows 上 AF_INET6 socket 的 `send_to` 只接受 `sockaddr_in6`：
//! 目标写成纯 V4 会 `WSAEFAULT (10014)`。SUDP 访客地址在 `UdpPacket`
//! 里经 `UdpAddr::from_socket` 归一后可能是 V4，因此回写前要用
//! [`udp_send_target`] 把 V4 目标换成 `::ffff:a.b.c.d`。
//!
//! 服务端 `server/src/udp_proxy.rs` 目前有等价的私有实现，后续可改为复用
//! 本模块。

use std::io;
use std::net::{SocketAddr, SocketAddrV6};

use tokio::net::UdpSocket;

/// 绑定 UDP socket，并对通配 IPv6 地址按官方 frp 口径打开双栈。
///
/// Windows 上仅在绑定 `[::]:port` 时显式设置 `IPV6_V6ONLY=0`；绑定
/// `0.0.0.0`、具体的 IPv6 地址或其它的行为保持不变（与
/// `server/src/udp_proxy.rs::bind_udp_addr` 一致）。
pub fn bind_udp_dualstack(addr: SocketAddr) -> io::Result<UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};

    let domain = if addr.is_ipv4() {
        Domain::IPV4
    } else {
        Domain::IPV6
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    // Windows 默认 v6only=1：仅对通配 `[::]` 显式关掉（与官方 frp / Go 的
    // `ListenUDP("udp", "::")` 一致）。其它平台默认已是双栈；BSD 族的默认
    // v6only=1 仍保留，和 `server/src/main.rs` 的 bind 冲突预检口径一致。
    #[cfg(windows)]
    if let SocketAddr::V6(v6) = addr {
        if v6.ip().is_unspecified() {
            socket.set_only_v6(false)?;
        }
    }
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    UdpSocket::from_std(socket.into())
}

/// 把 UDP 回写目标调整成这个 socket 实际能发送的地址族。
///
/// Windows 上 `[::]` 双栈 socket 的 `send_to` 只接受 `sockaddr_in6`：目标
/// 写成纯 V4 会 `WSAEFAULT (10014)`。官方 Go 的 `UDPConn.writeTo` 正是按
/// `fd.family` 选家族，对 AF_INET6 socket 一律走 `ipToSockaddrInet6`
/// （V4 自动变成 `::ffff:a.b.c.d`）。Linux 两种写法都接受，这里统一按
/// socket 家族转换，保证双栈回写跨平台一致；绑定在 V4 地址上的 socket
/// 保持 V4 不变。
pub fn udp_send_target(udp: &UdpSocket, dst: SocketAddr) -> SocketAddr {
    match (udp.local_addr(), dst) {
        (Ok(SocketAddr::V6(_)), SocketAddr::V4(v4)) => {
            SocketAddr::V6(SocketAddrV6::new(v4.ip().to_ipv6_mapped(), v4.port(), 0, 0))
        }
        _ => dst,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    #[cfg(windows)]
    use std::time::Duration;

    /// V6 socket 的回写目标要把 V4 映射成 `::ffff:a.b.c.d`；V6 目标与 V4
    /// socket 上的目标保持不变。
    #[tokio::test]
    async fn udp_send_target_maps_v4_only_on_v6_socket() {
        let v6 = UdpSocket::bind("[::1]:0").await.unwrap();
        let v4_dst = SocketAddr::from((Ipv4Addr::LOCALHOST, 40000));
        let mapped = udp_send_target(&v6, v4_dst);
        assert_eq!(
            mapped,
            SocketAddr::V6(SocketAddrV6::new(
                Ipv4Addr::LOCALHOST.to_ipv6_mapped(),
                40000,
                0,
                0
            )),
            "V6 socket 上的 V4 目标必须变成 V4-mapped V6"
        );
        let v6_dst = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 40001);
        assert_eq!(udp_send_target(&v6, v6_dst), v6_dst);

        let v4 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        assert_eq!(
            udp_send_target(&v4, v4_dst),
            v4_dst,
            "V4 socket 必须保持 V4 目标，不能被映射"
        );
    }

    /// 回归（Round 21 verify v08）：Windows 上通配 `[::]` 的 UDP socket 必须
    /// 关掉 `IPV6_V6ONLY`，既能收到 IPv4 访客，也能用映射目标把回包写回；
    /// IPv6 访客同样可用。
    #[cfg(windows)]
    #[tokio::test]
    async fn windows_wildcard_v6_udp_accepts_ipv4_and_replies_via_mapped_target() {
        let sock = bind_udp_dualstack("[::]:0".parse().unwrap()).unwrap();
        let local = sock.local_addr().unwrap();
        assert!(local.is_ipv6() && local.ip().is_unspecified());
        let port = local.port();

        // IPv4 访客 -> 通配 IPv6 socket。
        let v4 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let v4_target = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        v4.send_to(b"from-v4", v4_target).await.unwrap();
        let mut buf = [0u8; 64];
        let (n, remote) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
            .await
            .expect("双栈 socket 应收到 IPv4 访客的报文")
            .unwrap();
        assert_eq!(&buf[..n], b"from-v4");

        // 真实 SUDP 回包路径会先经 `UdpAddr::from_socket` 把 mapped 地址
        // 归一成 V4，再 `to_socket()` 得到纯 V4 目标；这里模拟该形态，
        // 验证 `udp_send_target` 能把回包成功写回 IPv4 访客。
        let canonical_v4 = SocketAddr::from((Ipv4Addr::LOCALHOST, remote.port()));
        let reply_target = udp_send_target(&sock, canonical_v4);
        assert!(
            reply_target.is_ipv6(),
            "V6 socket 回写 V4 访客必须使用 V4-mapped V6 目标"
        );
        sock.send_to(b"to-v4", reply_target).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), v4.recv_from(&mut buf))
            .await
            .expect("IPv4 访客应收到回包")
            .unwrap();
        assert_eq!(&buf[..n], b"to-v4");

        // IPv6 访客同样应可用。
        let v6 = UdpSocket::bind("[::1]:0").await.unwrap();
        let v6_target = SocketAddr::from((Ipv6Addr::LOCALHOST, port));
        v6.send_to(b"from-v6", v6_target).await.unwrap();
        let (n, remote6) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
            .await
            .expect("双栈 socket 应收到 IPv6 访客的报文")
            .unwrap();
        assert_eq!(&buf[..n], b"from-v6");
        let reply6 = udp_send_target(&sock, remote6);
        assert!(reply6.is_ipv6());
        sock.send_to(b"to-v6", reply6).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), v6.recv_from(&mut buf))
            .await
            .expect("IPv6 访客应收到回包")
            .unwrap();
        assert_eq!(&buf[..n], b"to-v6");
    }
}
