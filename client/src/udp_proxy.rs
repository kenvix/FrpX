//! 客户端 UDP 转发（等价官方 `client/proxy/udp.go` + `pkg/proto/udp.Forwarder`）。
//!
//! 一条专用工作连接 + 每个访客一个本地 UDP socket：
//!
//! ```text
//! 工作连接 --UdpPacket--> 按 remote_addr 找到本地 socket --> 内网 UDP 服务
//! 内网 UDP 服务 --> 同一个 socket --UdpPacket--> 工作连接（带回 remote_addr）
//! ```
//!
//! 访客身份由 `remote_addr` 决定，所以服务端能把响应写回正确的访客。
//! 会话 30 秒没有数据来往就回收（与 frp 的读超时一致）。

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::{Context, Result};
use frpx_common::frp::{
    conn::FrpConn,
    msg::{FrpMessage, Ping, UdpAddr, UdpPacket},
};
use tokio::{net::UdpSocket, sync::mpsc, time::interval};
use tracing::{debug, info};

/// 访客会话的空闲超时时间。
const SESSION_IDLE: Duration = Duration::from_secs(30);
/// 工作连接心跳间隔（官方 frps 对 UDP 工作连接有 60s 读超时）。
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);
/// 每个会话使用一个套接字、一个收发任务和一块接收缓冲区。
const MAX_SESSIONS: usize = 256;

type SessionTx = mpsc::Sender<Vec<u8>>;
type SessionKey = (std::net::IpAddr, u16, String);
type Sessions = Arc<Mutex<HashMap<SessionKey, SessionTx>>>;

fn session_key(remote: &UdpAddr) -> Option<SessionKey> {
    let ip = frpx_common::frp::msg::canonicalize_udp_ip(remote.ip.parse().ok()?);
    let zone = if ip.is_ipv6() {
        remote.zone.clone()
    } else {
        String::new()
    };
    Some((ip, remote.port, zone))
}

/// 处理一条 UDP 工作连接。
pub async fn run(
    conn: FrpConn,
    local_addr: String,
    proxy_name: String,
    // 单报文缓冲上限（官方 frpc 的 `udpPacketSize`）
    packet_size: usize,
    // `dnsServer`：解析内网 UDP 目标主机名时使用（空 = 系统 resolver）
    dns_server: &str,
    // `transport.proxyProtocolVersion`：官方 UDP Forwarder 在**每个新建的
    // visitor 会话的首个数据报**前拼一帧 PROXY 头（不单独发一包）。
    proxy_protocol_version: Option<&str>,
) -> Result<()> {
    let local: SocketAddr = frpx_common::dns::resolve_addr_with(dns_server, &local_addr)
        .await
        .with_context(|| format!("解析内网 UDP 地址 {local_addr} 失败"))?;
    info!(proxy = %proxy_name, %local, "UDP 工作连接已建立");

    let sessions: Sessions = Arc::new(Mutex::new(HashMap::new()));
    // 内网服务的响应 → 工作连接
    let (to_server_tx, mut to_server_rx) = mpsc::channel::<UdpPacket>(1024);

    let mut conn = conn;
    let mut keepalive = interval(KEEPALIVE_INTERVAL);
    keepalive.tick().await; // 丢掉立即触发的那次

    let result = loop {
        tokio::select! {
            msg = conn.recv_msg() => {
                let Some(msg) = msg? else { break Ok(()) };
                match msg {
                    FrpMessage::UdpPacket(pkt) => {
                        let Some(remote) = pkt.remote_addr else {
                            debug!("UDP 报文缺少访客地址，丢弃");
                            continue;
                        };
                        let Some(key) = session_key(&remote) else { continue };
                        let data = pkt.content.unwrap_or_default();
                        {
                            let active = sessions.lock().unwrap_or_else(|e| e.into_inner());
                            if let Some(tx) = active.get(&key) {
                                // 工作连接还要处理反向流量，单个会话不能阻塞整个转发循环。
                                let _ = tx.try_send(data);
                                continue;
                            }
                            if active.len() >= MAX_SESSIONS {
                                debug!(%remote, limit = MAX_SESSIONS, "UDP 会话数已达上限，丢弃新来源");
                                continue;
                            }
                        }
                        match new_session(
                            &local,
                            &remote,
                            &sessions,
                            &to_server_tx,
                            packet_size,
                            proxy_protocol_version,
                            SESSION_IDLE,
                        )
                        .await
                        {
                            Ok(tx) => { let _ = tx.try_send(data); }
                            Err(e) => debug!(%remote, "创建 UDP 会话失败：{e:#}"),
                        }
                    }
                    FrpMessage::Ping(_) => {}
                    other => debug!(proxy = %proxy_name, "UDP 工作连接忽略消息：{}", other.name()),
                }
            }
            Some(pkt) = to_server_rx.recv() => {
                if let Err(e) = conn.send_msg(&FrpMessage::UdpPacket(pkt)).await {
                    break Err(e).context("UDP 响应写往工作连接失败");
                }
            }
            _ = keepalive.tick() => {
                let _ = conn.send_msg(&FrpMessage::Ping(Ping::default())).await;
            }
        }
    };

    sessions.lock().unwrap_or_else(|e| e.into_inner()).clear();
    result
}

/// 为某个访客建立一个本地 UDP 会话（socket + 收发任务）。
async fn new_session(
    local: &SocketAddr,
    remote: &UdpAddr,
    sessions: &Sessions,
    to_server: &mpsc::Sender<UdpPacket>,
    // 单报文缓冲上限（官方 frpc 的 `udpPacketSize`）
    packet_size: usize,
    proxy_protocol_version: Option<&str>,
    idle_timeout: Duration,
) -> Result<SessionTx> {
    let bind: SocketAddr = if local.is_ipv4() {
        "0.0.0.0:0".parse().unwrap()
    } else {
        "[::]:0".parse().unwrap()
    };
    let visitor = remote.to_socket().context("UDP 访客地址无效")?;
    let sock = UdpSocket::bind(bind)
        .await
        .with_context(|| format!("绑定本地 UDP {bind} 失败"))?;
    sock.connect(local)
        .await
        .with_context(|| format!("连接内网 UDP {local} 失败"))?;

    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(256);
    // 官方 `udp.Forwarder`：新建会话时（`!ok`）如果配了
    // `proxyProtocolVersion`，给**第一个**发往内网服务的 UDP 数据报前面拼上
    // PROXY 头（源 = 访客，目的 = 内网服务），同一个会话后续数据报不再带。
    // 注意 go-proxyproto 的 `HeaderProxyFromAddrs` 用 `*net.UDPAddr` 判断传输层，
    // 所以 v2 头必须是 DGRAM 位（0x12 / 0x22），不是 TCP 的 STREAM。
    let proxy_header = match proxy_protocol_version {
        Some(version) if !version.is_empty() => {
            match build_proxy_protocol_header(&visitor, local, version) {
                Ok(header) => Some(header),
                Err(e) => {
                    // 官方 `BuildProxyProtocolHeader` 出错时直接跳过拼头，
                    // 仍按原载荷发送（不因为 PROXY 头构造失败而断会话）。
                    debug!(src = %visitor, dst = %local, version, "构造 UDP PROXY 协议头失败，跳过：{e:#}");
                    None
                }
            }
        }
        _ => None,
    };

    // 一个会话只留一个任务：同一个 `select!` 里同时收发。
    // 官方 `Forwarder` 的新会话在**任一次成功发送或收到响应**后把 30 秒
    // 空闲期限重置；旧实现只在 `recv` 上套 `timeout(30s)`，单向协议
    // （只发不收，如 syslog）即使持续有请求也会在第 30 秒被回收，源端口随
    // 之改变。合并后发送/接收都会重置同一个 deadline。
    let key = session_key(remote).context("UDP 访客地址无效")?;
    sessions
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(key.clone(), tx.clone());
    {
        let sessions = Arc::downgrade(sessions);
        let to_server = to_server.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; packet_size];
            let mut idle_deadline = tokio::time::Instant::now() + idle_timeout;
            let mut first_write = true;
            loop {
                tokio::select! {
                    _ = to_server.closed() => break,
                    data = rx.recv() => {
                        let Some(data) = data else { break; };
                        let send_result = if first_write {
                            first_write = false;
                            match &proxy_header {
                                Some(header) => {
                                    let mut datagram =
                                        Vec::with_capacity(header.len() + data.len());
                                    datagram.extend_from_slice(header);
                                    datagram.extend_from_slice(&data);
                                    sock.send(&datagram).await
                                }
                                None => sock.send(&data).await,
                            }
                        } else {
                            sock.send(&data).await
                        };
                        if let Err(e) = send_result {
                            debug!("发送 UDP 到内网服务失败：{e}");
                            break;
                        }
                        idle_deadline = tokio::time::Instant::now() + idle_timeout;
                    }
                    recv = sock.recv(&mut buf) => match recv {
                        Ok(n) => {
                            if to_server
                                .send(UdpPacket::new(&buf[..n], &visitor))
                                .await
                                .is_err()
                            {
                                break;
                            }
                            idle_deadline = tokio::time::Instant::now() + idle_timeout;
                        }
                        Err(e) => {
                            debug!("读取内网 UDP 响应失败：{e}");
                            break;
                        }
                    },
                    _ = tokio::time::sleep_until(idle_deadline) => {
                        debug!(%visitor, "UDP 会话空闲超时，回收");
                        break;
                    }
                }
            }
            if let Some(sessions) = sessions.upgrade() {
                sessions
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&key);
            }
        });
    }

    Ok(tx)
}

/// 构造 UDP 会话首包的 PROXY 协议头。
///
/// 官方 `udp.Forwarder` 把 `udpMsg.RemoteAddr` 与 `dstAddr` 都以
/// `*net.UDPAddr` 传给 `BuildProxyProtocolHeader`，go-proxyproto 据此选
/// `UDPv4` / `UDPv6`：v2 头的传输层 nibble 是 DGRAM（0x12 / 0x22），不是
/// TCP 的 STREAM。v1 头本身没有 UDP 词法，仍写 `TCP4` / `TCP6`。
fn build_proxy_protocol_header(
    src: &SocketAddr,
    dst: &SocketAddr,
    version: &str,
) -> Result<Vec<u8>> {
    if version.eq_ignore_ascii_case("v1") {
        Ok(frpx_common::proxy_protocol::encode_v1(src, dst)?)
    } else {
        Ok(frpx_common::proxy_protocol::encode_v2(
            src,
            dst,
            frpx_common::proxy_protocol::Transport::Datagram,
        )?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::{sleep, timeout};

    fn v4_remote() -> UdpAddr {
        UdpAddr {
            ip: "203.0.113.9".into(),
            port: 40001,
            zone: String::new(),
        }
    }

    async fn new_test_session(
        local: &UdpSocket,
        idle: Duration,
    ) -> (SessionTx, mpsc::Receiver<UdpPacket>, Sessions, UdpAddr) {
        let local_addr = local.local_addr().unwrap();
        let sessions = Arc::new(Mutex::new(HashMap::new()));
        let (to_server_tx, to_server_rx) = mpsc::channel::<UdpPacket>(8);
        let remote = v4_remote();
        let tx = new_session(
            &local_addr,
            &remote,
            &sessions,
            &to_server_tx,
            65_507,
            Some("v2"),
            idle,
        )
        .await
        .expect("建立会话");
        (tx, to_server_rx, sessions, remote)
    }

    #[test]
    fn session_keys_preserve_ipv6_zones_and_normalize_mapped_ipv4() {
        let mut remote = v4_remote();
        let v4 = session_key(&remote);
        remote.ip = "::ffff:203.0.113.9".into();
        assert_eq!(session_key(&remote), v4);
        remote.ip = "fe80::1".into();
        remote.zone = "eth0".into();
        let first = session_key(&remote);
        remote.zone = "eth1".into();
        assert_ne!(session_key(&remote), first);
    }

    #[tokio::test]
    async fn session_exits_when_work_connection_closes() {
        let local = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (tx, replies, sessions, _) = new_test_session(&local, Duration::from_secs(30)).await;
        drop(replies);
        timeout(Duration::from_secs(2), tx.closed())
            .await
            .expect("UDP 会话仍在等待空闲超时");
        assert!(sessions.lock().unwrap().is_empty());
    }

    /// Round 30：官方 UDP Forwarder 把 PROXY 头拼在**每个新会话的首个数据报**
    /// （单包内），v2 必须是 DGRAM（0x12）而不是 TCP 的 STREAM（0x11）。
    #[tokio::test]
    async fn udp_proxy_protocol_v2_首包带_dgram_头且只带一次() {
        let local = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local_addr = local.local_addr().unwrap();
        let (tx, _to_server_rx, _sessions, remote) =
            new_test_session(&local, Duration::from_secs(5)).await;
        tx.send(b"first".to_vec()).await.unwrap();
        let mut buf = [0u8; 256];
        let (n, _from) = timeout(Duration::from_secs(2), local.recv_from(&mut buf))
            .await
            .expect("等待首包超时")
            .expect("读取首包失败");
        let (header, consumed) = frpx_common::proxy_protocol::decode_v2(&buf[..n])
            .expect("首包应以合法的 v2 PROXY 头开头");
        match header {
            frpx_common::proxy_protocol::Header::Proxy {
                src,
                dst,
                transport,
            } => {
                assert_eq!(
                    transport,
                    frpx_common::proxy_protocol::Transport::Datagram,
                    "UDP 的 v2 PROXY 头必须是 DGRAM，不能是 STREAM"
                );
                assert_eq!(src, remote.to_socket().unwrap());
                assert_eq!(dst, local_addr);
                assert_eq!(buf[13], 0x12, "AF_INET + DGRAM");
            }
            other => panic!("期望 PROXY 头，得到 {other:?}"),
        }
        assert_eq!(&buf[consumed..n], b"first", "PROXY 头与应用载荷同一数据报");

        // 同一会话的第二包不再带 PROXY 头。
        tx.send(b"second".to_vec()).await.unwrap();
        let (n, _) = timeout(Duration::from_secs(2), local.recv_from(&mut buf))
            .await
            .expect("等待第二包超时")
            .expect("读取第二包失败");
        assert_eq!(&buf[..n], b"second");
    }

    /// v1 的 UDP PROXY 头仍然是文本 `TCP4`（v1 没有 UDP 词法），并且拼在首包。
    #[tokio::test]
    async fn udp_proxy_protocol_v1_首包为文本头() {
        let local = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local_addr = local.local_addr().unwrap();
        let sessions = Arc::new(Mutex::new(HashMap::new()));
        let (to_server_tx, _rx) = mpsc::channel::<UdpPacket>(8);
        let remote = v4_remote();
        let tx = new_session(
            &local_addr,
            &remote,
            &sessions,
            &to_server_tx,
            65_507,
            Some("v1"),
            Duration::from_secs(5),
        )
        .await
        .unwrap();
        tx.send(b"payload".to_vec()).await.unwrap();
        let mut buf = [0u8; 256];
        let (n, _) = timeout(Duration::from_secs(2), local.recv_from(&mut buf))
            .await
            .expect("等待首包超时")
            .expect("读取首包失败");
        let expected = format!(
            "PROXY TCP4 203.0.113.9 127.0.0.1 40001 {}\r\npayload",
            local_addr.port()
        );
        assert_eq!(String::from_utf8_lossy(&buf[..n]), expected);
    }

    /// Round 30：会话空闲期限由**发送或接收**任一方向的流量刷新（官方
    /// Forwarder 在每次成功 write 后都会重置 30s read deadline）。旧实现只在
    /// recv 上套 timeout，单向协议持续发包也会在第 30 秒被回收。
    #[tokio::test]
    async fn udp_会话空闲期限会被发送刷新() {
        let local = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let idle = Duration::from_millis(220);
        let (tx, _to_server_rx, sessions, remote) = new_test_session(&local, idle).await;
        let mut buf = [0u8; 256];

        tx.send(b"one".to_vec()).await.unwrap();
        timeout(Duration::from_secs(2), local.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        sleep(Duration::from_millis(130)).await;
        tx.send(b"two".to_vec()).await.unwrap();
        timeout(Duration::from_secs(2), local.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        // 距第一包已超过 idle，但距第二包只有 130ms：旧实现此时已超时。
        sleep(Duration::from_millis(120)).await;
        assert!(
            sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains_key(&session_key(&remote).unwrap()),
            "发送应刷新空闲期限，会话不能被过早回收"
        );
        // 再等超过 idle：没有任何流量后必须被回收。
        let removed = timeout(idle + Duration::from_secs(2), async {
            loop {
                if !sessions
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .contains_key(&session_key(&remote).unwrap())
                {
                    break;
                }
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        assert!(removed.is_ok(), "空闲超时后会话应被回收");
    }
}
