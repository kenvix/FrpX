//! UDP 代理（等价官方 `server/proxy/udp.go`）。
//!
//! 与 TCP 代理最大的区别：
//!
//! * 公网侧是 **UDP socket**，没有"连接"概念，靠 `remote_addr` 区分访客；
//! * 客户端侧**每个 UDP 代理只占一条专用工作连接**（不是每个访客一条），
//!   所有访客的报文都复用这一条连接，靠 `UdpPacket.remote_addr` 标识归属；
//! * 这条工作连接上跑的是 frp 消息帧（type 13 `UdpPacket`），
//!   而不是像 TCP 那样转发裸字节。
//!
//! ```text
//! 访客 --UDP--> 服务端 udp socket --UdpPacket--> 专用工作连接 --> 客户端 --> 内网 UDP 服务
//! ```

use std::{
    collections::{HashSet, VecDeque},
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result};
use nfrp_common::frp::{
    conn::FrpConn,
    msg::{canonicalize_udp_ip, FrpMessage, Ping, StartWorkConn, UdpPacket},
};
use tokio::{net::UdpSocket, sync::mpsc, time::interval};
use tracing::{debug, info, warn};

use crate::{observability::Metrics, ClientState};

/// 每个 UDP 会话最多保存的访客地址数。
const MAX_SEEN_VISITOR_IPS: usize = 4096;

#[derive(Default)]
struct VisitorWindow {
    addresses: HashSet<IpAddr>,
    order: VecDeque<IpAddr>,
}

#[derive(Default)]
struct SeenVisitorIps {
    inner: std::sync::Mutex<VisitorWindow>,
}

impl SeenVisitorIps {
    /// 记下一个"真的给我们发过包"的访客 IP。
    ///
    /// Round 21：按 Go `net.IP.To4()` 的视角归一，IPv4-mapped IPv6（双栈
    /// `proxyBindAddr="::"` 监听上的 IPv4 访客）与纯 IPv4 记为同一个地址。
    fn record(&self, ip: IpAddr) {
        let ip = canonicalize_udp_ip(ip);
        if let Ok(mut g) = self.inner.lock() {
            if !g.addresses.insert(ip) {
                return;
            }
            if g.order.len() == MAX_SEEN_VISITOR_IPS {
                if let Some(oldest) = g.order.pop_front() {
                    g.addresses.remove(&oldest);
                }
            }
            g.order.push_back(ip);
        }
    }

    /// 允许回写给这个地址吗？
    ///
    /// **只校验 IP、不校验端口** —— TFTP 之类协议会换端口回包，
    /// 卡死端口会误伤它们；而反射/放大必须跨 IP（把响应打给受害者），
    /// 所以按 IP 收紧就够。
    ///
    /// 锁中毒时返回 `true`（放行）：这里的选择是"宁可少拦，不要卡死转发"。
    ///   UDP 代理断掉是**确定的**服务中断，而漏拦一个回包只是少一层加固。
    fn allows(&self, ip: IpAddr) -> bool {
        // 与 `record` 同一口径：官方 frpc 的 v1 回包会把 mapped 地址写成
        // `127.0.0.1`，而双栈 socket 的 `recv_from` 给的是 `::ffff:127.0.0.1`；
        // 不归一就会把正常回包当成"从未见过"丢弃。
        let ip = canonicalize_udp_ip(ip);
        match self.inner.lock() {
            Ok(g) => g.addresses.contains(&ip),
            Err(_) => true,
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.inner.lock().map(|g| g.addresses.len()).unwrap_or(0)
    }
}

/// 工作连接上发送 Ping 的间隔：官方 frps 对 UDP 工作连接设了 60s 读超时，
/// 心跳间隔必须小于它。
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);

/// 官方 frps `server/proxy/udp.go` 在每次从 UDP 工作连接读取前设置 60 秒
/// 读超时（客户端每 30 秒发 Ping 保活）。读不到任何消息（含 Ping）就认为
/// 工作连接已死，结束会话并重新取连接；否则半开连接（对端掉电 / 链路静默
/// 断开）会让代理永久卡在旧连接上，既收不到新报文也不再重连。
const UDP_WORK_READ_TIMEOUT: Duration = Duration::from_secs(60);

/// 启动一个 UDP 代理：绑定 UDP 端口并持续维护"专用工作连接"。
///
/// 新增 `sec` 参数。
///
/// # 原先为什么错了
///
/// `[acl]`（IP 白/黑名单）的唯一判定入口 `SecurityContext::check_ip`
/// 在 里只有 **4 处**调用（控制面 / TCP 代理 / vhost / VNet），
/// **UDP 代理端口一处都没有** ⇒ 管理员用 `[acl]` 表达"只允许某些来源"时，
/// **UDP 代理完全不遵守**（静默失效）。
///
/// # 实测（`tmp/audit9/_indep/verify_udp_acl.py`，12/12 判据全过）
///
/// 服务端绑 `0.0.0.0`、`[acl] deny = ["<LAN>"]`，**只改源地址**：
///
/// | 场景 | 结果 |
/// |---|---|
/// | 不配 ACL，从 LAN 发 UDP | ✅ 通（`UDP-REPLY-HELLO-UDP`） |
/// | **同一条 ACL ⇒ 控制面登录** | ✅ **被拒**（证明 ACL 真的在起作用） |
/// | 从 `127.0.0.1`（放行）发 UDP | ✅ 通（正对照） |
/// | **从 LAN（被 deny）发 UDP** | ❌ **仍被转发**（内网服务收到包数 1 → 2） |
///
/// ⇒ 与 F7-1（TCP 数据面未过 ACL）**完全同型**：
/// 补了 TCP，**UDP 被漏掉了**。
///
/// 这条比面板那条严重：**UDP 代理没有别的防线**（不需要认证），
///   ACL 是唯一的来源管控手段。
pub fn spawn(
    udp: Arc<UdpSocket>,
    proxy_name: String,
    client: Arc<ClientState>,
    sec: Arc<crate::guard::SecurityContext>,
    // 单报文缓冲上限（官方 frps 的 `udpPacketSize`）。
    // 由配置传入而不是写死常量 —— 见 `ServerConfig::udp_packet_size` 的说明。
    packet_size: usize,
    // 流量指标：`bytes_up` / `bytes_down` 只累计 `UdpPacket` 的 payload 字节，
    // 与官方 frps 的 `AddTrafficIn/Out`（`len(udpMsg.Content)`）及 SUDP 的
    // `ConnGuard` 口径一致；工作流限流仍按整帧计费（见 `run_session`）。
    metrics: Arc<Metrics>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            // 等待时长由服务端 `userConnTimeout`（默认 10 秒）决定。
            let work = match client.acquire_work_conn().await {
                Some(w) => w,
                None => {
                    if client.is_stopped() {
                        return;
                    }
                    warn!(proxy = %proxy_name, "等待工作连接超时，1s 后重试");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                }
            };
            let (use_encryption, use_compression) = client.proxy_flags(&proxy_name);
            // `bandwidthLimitMode=server` 的代理在此取得共享令牌桶；
            // 默认 / client 模式为 None（由 frpc 限流）。
            let bandwidth_limiter = client.proxy_bandwidth_limiter(&proxy_name);
            if let Err(e) = run_session(
                work.conn,
                udp.clone(),
                &proxy_name,
                sec.clone(),
                packet_size,
                use_encryption,
                use_compression,
                bandwidth_limiter,
                &metrics,
            )
            .await
            {
                debug!(proxy = %proxy_name, "UDP 工作连接结束：{e:#}");
            }
            if client.is_stopped() {
                info!(proxy = %proxy_name, "UDP 代理已停止");
                return;
            }
            // 工作连接断了就再要一条（与 frp 行为一致）
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    })
}

/// 一条 UDP 工作连接的生命周期：双向搬运 + 心跳。
///
/// 新增 `sec`，用于在**每个数据报**上做 ACL 判定。
#[allow(clippy::too_many_arguments)]
async fn run_session(
    mut conn: FrpConn,
    udp: Arc<UdpSocket>,
    proxy_name: &str,
    sec: Arc<crate::guard::SecurityContext>,
    packet_size: usize,
    use_encryption: bool,
    use_compression: bool,
    bandwidth_limiter: Option<Arc<nfrp_common::throttle::SharedLimiter>>,
    metrics: &Metrics,
) -> Result<()> {
    conn.send_msg(&FrpMessage::StartWorkConn(StartWorkConn {
        proxy_name: proxy_name.to_string(),
        ..Default::default()
    }))
    .await
    .context("发送 StartWorkConn 失败")?;

    // 官方 frps 在 StartWorkConn 之后包 libio encryption/compression，并在
    // 加解密 / 压缩外层、UdpPacket 帧层之下套工作流限流器
    // （`server/proxy/udp.go:219-225`）。所以 server 模式的带宽必须按**整条
    // 带帧工作流**计费（v1 的类型字节+长度头+JSON/base64，或 v2 的帧头+二进制
    // 编码），而不是只按 `UdpPacket.payload().len()` 扣令牌：否则 JSON 信封、
    // base64 膨胀和 remote_addr 开销全部免费，小包可以远超配置速率。
    //
    // `StartWorkConn` 与官方一致，在安装限流器之前发送、不计费。
    if use_encryption || use_compression || bandwidth_limiter.is_some() {
        let wire = conn.version();
        let udp_binary = conn.udp_codec_is_binary();
        let udp_large = conn.udp_large_cap();
        let (stream, leftover) = conn.into_stream();
        let key =
            use_encryption.then(|| nfrp_common::frp::v1::derive_key(sec.auth_cfg.token.as_bytes()));
        let wrapped = nfrp_common::throttle::wrap_udp_work_stream(
            stream,
            leftover,
            key,
            use_compression,
            bandwidth_limiter,
        );
        conn = FrpConn::new(wrapped, wire);
        conn.set_udp_codec(udp_binary);
        conn.set_udp_large(udp_large);
    }

    // 公网 UDP 报文 → 队列 → 工作连接。
    // FrpConn 是单所有者，所以读写都收敛在本任务的 select 里，避免加锁。
    //
    // Round 15：读循环**不再 spawn 成独立任务**，而是作为同一个任务里的
    // future 与 `relay_loop` 一起 poll。旧实现里读任务持有 `Arc<UdpSocket>`
    // 的另一个 clone，外层 listener 被 `AbortHandle::abort()` 后只 drop
    // 外层 future，读任务还要等 runtime 下一次调度才 drop 它的 Arc ——
    // 于是 UDP 续传重建时立刻 `bind` 同一端口会撞 `EADDRINUSE`。
    // 现在整个 listener 只有一个任务持有 `Arc<UdpSocket>`：`abort()` + await
    // 该任务退出后 socket 必然已经关闭，端口可以立刻复用。
    let (to_client_tx, mut to_client_rx) = mpsc::channel::<UdpPacket>(1024);

    // **记录"真的给我们发过包的访客 IP"**。
    //
    // # 漏洞（报告判"不可利用"，我核实后认为**有一个真实增量**）
    //
    // 服务端下面回写访客时，直接用客户端自报的 `pkt.remote_addr`（第 115 行附近），
    // **不做任何来源校验**。
    //
    // 报告的论证是"provider 客户端只是原样回填服务端下发的地址 ⇒ 不可利用"。
    // 那对**诚实的 frpc** 成立。但它漏了一点：**恶意/被控的客户端可以直接
    // 指定任意 `remote_addr`**，从而让 frps 向**从未给 frps 发过包**的地址发 UDP。
    //
    // 正常路径下 frps 只向"刚给它发过包"的地址回包（`recv_from` 拿到的 `src`）；
    // 而恶意客户端可以打破这个约束 ⇒ **frps 变成"无需请求的 UDP 发射源"**，
    // 可被用作 UDP 反射/放大的跳板（把源 IP 指向受害者，
    // 流量从 frps 的 IP 发出）。
    //
    // 报告说的"他本来就能转发任意内容"是对的，但那要求**先有访客发包**；
    // 这里多出来的能力是"**无需访客、直接指定目标**"。
    //
    // # 修法：IP 级白名单（**端口无关**）
    //
    // 只允许回写给"最近真的发过包的访客 IP"。**刻意不校验端口** ——
    // TFTP 之类协议会**换一个端口**回包（甚至换到新的临时端口），
    // 卡死端口会误伤它们；而反射/放大攻击必须跨 **IP**（把响应打给受害者），
    // 所以按 IP 收紧就足以堵住那条路，兼容风险极小。
    //
    // # 为什么这不是"把客户端当敌人"
    //
    // 客户端本来就是**租户自己的**代码，frps 不该无条件信任它指定的任意目标 ——
    // 尤其 frps 是**多租户**的：一个租户恶意，受害的是 frps 的 IP 声誉
    // 和链路上的第三方。
    let seen_ips = Arc::new(SeenVisitorIps::default());

    // 读循环 future：与 `relay_loop` 在同一条任务里 select（不另 spawn）。
    // 它退出（致命读错误）时返回原因字符串，`relay_loop` 据此结束会话并重连。
    let reader = udp_reader_loop(
        &udp,
        to_client_tx,
        seen_ips.clone(),
        sec.clone(),
        proxy_name.to_string(),
        packet_size,
    );
    tokio::pin!(reader);

    let mut keepalive = interval(KEEPALIVE_INTERVAL);
    keepalive.tick().await; // 丢掉立即触发的那次

    relay_loop(
        &mut conn,
        &udp,
        &mut to_client_rx,
        reader,
        &seen_ips,
        proxy_name,
        &mut keepalive,
        metrics,
        UDP_WORK_READ_TIMEOUT,
    )
    .await
}

/// 判断 `UdpSocket::recv_from` 的错误是不是「瞬时、可继续接收」的。
///
/// Windows 上：向一个没人监听的 UDP 端口 `send_to` 之后，对端回 ICMP port
/// unreachable；**下一次 `recv_from`** 会以 `WSAECONNRESET`（10054）失败。
/// 它只表示那一条 ICMP 通知被消费了，socket 本身仍然可用。旧实现把任何
/// `recv_from` 错误都当致命错误 `return`，于是访问方（或 ICMP 迟到）一次
/// 之后，整个 UDP 代理再也不收包。
///
/// 同时把 `Interrupted`（EINTR）与 `ConnectionRefused`（Linux 上 ICMP 也可能
/// 映射成它）等瞬时错误算作可重试；其它错误（例如 fd 已失效）仍上报。
fn is_transient_udp_recv_error(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::Interrupted
    ) || matches!(e.raw_os_error(), Some(10054) | Some(10035) | Some(10004))
}

/// 公网 UDP 接收循环：收到报文就过 ACL、记访客 IP、送进 `to_client_tx`。
///
/// 返回一个原因字符串表示**为什么退出**（主 select 会据此结束会话并重连）；
/// 瞬时 `recv_from` 错误继续循环，不会退出。
async fn udp_reader_loop(
    udp: &UdpSocket,
    to_client_tx: mpsc::Sender<UdpPacket>,
    seen_ips: Arc<SeenVisitorIps>,
    sec: Arc<crate::guard::SecurityContext>,
    proxy_name: String,
    packet_size: usize,
) -> String {
    let mut buf = vec![0u8; packet_size];
    loop {
        match udp.recv_from(&mut buf).await {
            Ok((n, src)) => {
                //    **UDP 数据面也要过 ACL**。
                //
                // 这是 ACL 在 UDP 代理端口上**唯一**的判定点 ——
                // UDP 没有"连接建立"这个时刻，只能在每个数据报上判。
                //
                // 顺序与 TCP 侧一致：ACL 是一次位运算，放在最前面最便宜。
                // 拒绝时**静默丢弃**（不回任何 UB 报文，也不记 seen_ips）：
                // 被拒的 IP 不该因为"发过包"而获得回写资格。
                if let Err(reason) = sec.check_ip(src.ip()) {
                    debug!(
                        %src,
                        proxy = %proxy_name,
                        "UDP 数据面 IP 访问控制拒绝：{reason}"
                    );
                    continue;
                }
                // 记下这个"真的发过包的"访客 IP
                seen_ips.record(src.ip());
                if to_client_tx
                    .send(UdpPacket::new(&buf[..n], &src))
                    .await
                    .is_err()
                {
                    return "UDP 工作连接已关闭，接收任务退出".to_string();
                }
            }
            Err(e) if is_transient_udp_recv_error(&e) => {
                debug!(proxy = %proxy_name, "UDP 读取遇到瞬时错误，继续接收：{e}");
                continue;
            }
            Err(e) => {
                debug!(proxy = %proxy_name, "UDP 读取失败：{e}");
                return format!("UDP 读取失败：{e}");
            }
        }
    }
}

/// 工作连接 ↔ 访客队列 + 心跳的主 select。
///
/// 抽成独立函数是为了可单测「接收任务退出必须唤醒主 select」：旧实现里
/// 接收任务退出后主循环仍挂在 `recv_msg()` / 心跳上，永远不重连。
#[allow(clippy::too_many_arguments)]
async fn relay_loop<F>(
    conn: &mut FrpConn,
    udp: &UdpSocket,
    to_client_rx: &mut mpsc::Receiver<UdpPacket>,
    mut reader_done: std::pin::Pin<&mut F>,
    seen_ips: &SeenVisitorIps,
    proxy_name: &str,
    keepalive: &mut tokio::time::Interval,
    metrics: &Metrics,
    read_timeout: Duration,
) -> Result<()>
where
    F: Future<Output = String>,
{
    // 越界回写只 warn 一次，之后降 debug（防日志刷屏）
    let mut warned_off_path = false;
    // 官方 `frp_server_traffic_in/out{name,type="udp"}` 的按代理序列：
    // 会话开始时取一次，热路径只做原子加（不再查表 / 加锁）。
    let series = metrics.proxy_series(proxy_name, "udp");
    let mut read_deadline = tokio::time::Instant::now() + read_timeout;

    loop {
        tokio::select! {
            // 客户端 → 访客
            msg = conn.recv_msg() => {
                let Some(msg) = msg? else { break Ok(()) };
                // 官方 reader 每收到一条消息（含 Ping）就把 60 秒读超时清零重计。
                read_deadline = tokio::time::Instant::now() + read_timeout;
                match msg {
                    FrpMessage::UdpPacket(pkt) => {
                        // 与官方 `udp.go` 的 reader 一致：从工作连接读到
                        // `UDPPacket` 即按 payload 长度计入下行；地址校验和
                        // 实际写回失败都不影响「已经从工作连接收到」的字节数。
                        let down_len = pkt.payload().len() as u64;
                        metrics.bytes_down.inc_by(down_len);
                        series.traffic_out(down_len);
                        if let Some(dst) = pkt.remote_addr.as_ref().and_then(|a| a.to_socket()) {
                            // 只回写给"真的给我们发过包的访客 IP"。
                            //
                            // 恶意客户端可以在这里塞任意地址，让 frps 向从未
                            // 请求过的目标发 UDP（反射/放大跳板）。
                            if !seen_ips.allows(dst.ip()) {
                                // 首次 warn（让运维看得见），之后降到 debug（防刷屏）。
                                // 这条**只在客户端行为异常时**触发，正常情况下
                                // 一次都不会出现。
                                if !warned_off_path {
                                    warned_off_path = true;
                                    warn!(
                                        %dst,
                                        proxy = %proxy_name,
                                        "客户端要求向一个从未向本代理发过包的 IP 回写 UDP，已丢弃。\
                                         这通常是客户端被改坏或被控（L18 防反射）；\
                                         后续同类丢弃只记 debug"
                                    );
                                } else {
                                    debug!(%dst, proxy = %proxy_name, "再次丢弃越界回写（L18）");
                                }
                                continue;
                            }
                            // 带宽已在工作连接流上按整帧字节计费（ThrottledStream），
                            // 这里不能再按 payload 重复扣令牌。
                            let send_dst = send_target_for(udp, dst);
                            if let Err(e) = udp.send_to(pkt.payload(), send_dst).await {
                                debug!(%dst, %send_dst, "UDP 回写访客失败：{e}");
                            }
                        } else {
                            debug!("UDP 报文缺少访客地址，丢弃");
                        }
                    }
                    FrpMessage::Ping(_) => {
                        // 客户端心跳，无需回包
                    }
                    other => debug!("UDP 工作连接忽略消息：{}", other.name()),
                }
            }
            // 访客 → 客户端
            Some(pkt) = to_client_rx.recv() => {
                // 与官方 `udp.go` 的 sender 一致：写工作连接成功后才按
                // payload 长度计入上行（不重复计 v1/v2 帧头与 remote_addr）。
                let payload_len = pkt.payload().len() as u64;
                if let Err(e) = conn.send_msg(&FrpMessage::UdpPacket(pkt)).await {
                    break Err(e).context("UDP 报文写往工作连接失败");
                }
                metrics.bytes_up.inc_by(payload_len);
                series.traffic_in(payload_len);
            }
            _ = keepalive.tick() => {
                let _ = conn.send_msg(&FrpMessage::Ping(Ping::default())).await;
            }
            // 读循环退出（致命读错误）：必须结束会话，让 spawn 循环重新要
            // 工作连接；旧实现会在这里永远挂住。
            reason = reader_done.as_mut() => {
                break Err(anyhow::anyhow!(reason));
            }
            // 读超时：与官方 `SetReadDeadline(now+60s)` 对齐。服务端自己发
            // Ping / 写流量不重置它（官方也只清在“收到消息”之后）。
            _ = tokio::time::sleep_until(read_deadline) => {
                break Err(anyhow::anyhow!(
                    "UDP 工作连接 {} 秒内未收到客户端消息（含心跳），重连",
                    read_timeout.as_secs()
                ));
            }
        }
    }
}

/// 绑定 UDP 端口。
///
/// Round 21：Windows 的 AF_INET6 socket 默认 `IPV6_V6ONLY=1`（与 Linux /
/// macOS 的默认 0 不同），而官方 Go frp 用 `net.ListenUDP("udp", "::")`
/// 时会把 `IPV6_V6ONLY` 显式设成 0（双栈）。之前直接 `UdpSocket::bind`
/// 会让 Windows 上的 `proxyBindAddr="::"` 只收 IPv6，IPv4 访客根本到不了
/// `recv_from`，也就无法得到 mapped 地址归一。这里按官方口径显式打开双栈。
pub async fn bind_udp(bind_addr: &str, port: u16) -> Result<UdpSocket> {
    let addr: SocketAddr = nfrp_common::util::resolve_addr(&format!("{bind_addr}:{port}")).await?;
    bind_udp_addr(addr).with_context(|| format!("监听 UDP {addr} 失败"))
}

fn bind_udp_addr(addr: SocketAddr) -> io::Result<UdpSocket> {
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

/// 把回写目标调整成这个 socket 实际能发送的地址族。
///
/// Windows 上 `[::]` 双栈 socket 的 `send_to` 只接受 `sockaddr_in6`：目标写成
/// 纯 V4 会 `WSAEFAULT (10014)`。官方 Go 的 `UDPConn.writeTo` 正是按
/// `fd.family` 选家族，对 AF_INET6 socket 一律走 `ipToSockaddrInet6`
/// （V4 自动变成 `::ffff:a.b.c.d`）。Linux 两种写法都接受，这里统一按 socket
/// 家族转换，保证双栈回写跨平台一致；绑定在 V4 地址上的 socket 保持 V4 不变。
fn send_target_for(udp: &UdpSocket, dst: SocketAddr) -> SocketAddr {
    match (udp.local_addr(), dst) {
        (Ok(SocketAddr::V6(_)), SocketAddr::V4(v4)) => SocketAddr::V6(std::net::SocketAddrV6::new(
            v4.ip().to_ipv6_mapped(),
            v4.port(),
            0,
            0,
        )),
        _ => dst,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    /// **从未发过包的 IP 不许回写**。
    ///
    /// 修复前服务端直接拿客户端自报的 `pkt.remote_addr` 去 `send_to`，
    /// 于是恶意客户端能让 frps 向**从未请求过**的目标发 UDP
    /// ⇒ frps 成为"无需请求的 UDP 发射源"（反射/放大跳板）。
    #[test]
    fn 未见过包的_ip_不许回写() {
        let seen = SeenVisitorIps::default();

        // 什么都没收到时，谁都不许回写
        assert!(!seen.allows(ip("203.0.113.7")), "空集合不得放行任何地址");

        // 记下真实访客后，它自己可以
        seen.record(ip("203.0.113.7"));
        assert!(seen.allows(ip("203.0.113.7")), "见过的访客应放行");

        // 关键：别人仍然不行（这正是反射攻击的目标）
        assert!(
            !seen.allows(ip("198.51.100.9")),
            "没给我们发过包的 IP 必须被拒（否则可被当反射源）"
        );
    }

    /// 端口无关：TFTP 之类"换端口回包"的协议不能被误伤。
    ///
    /// 而反射/放大必须**跨 IP**（把响应打给受害者），所以按 IP 收紧就够，
    /// 不必（也不该）卡端口。
    #[test]
    fn 同一个_ip_换端口仍放行() {
        let seen = SeenVisitorIps::default();
        seen.record(ip("203.0.113.7"));

        // `allows` 只收 IpAddr，所以端口天然不参与判定 ——
        // 这条测试把这个设计意图**钉死**：将来有人改成收 SocketAddr
        // 做全字段比对，就会破坏 TFTP 场景。
        assert!(seen.allows(ip("203.0.113.7")));
    }

    /// IPv4 / IPv6 各自独立，不能互相串；但 IPv4-mapped IPv6 就是同一个 IPv4
    /// （Go `net.IP.To4()` 语义）。
    #[test]
    fn v4_与_v6_仍互相隔离而_mapped_视为同一个_v4() {
        let seen = SeenVisitorIps::default();
        seen.record(ip("203.0.113.7"));
        assert!(seen.allows(ip("203.0.113.7")));
        assert!(
            !seen.allows(ip("2001:db8::1")),
            "v6 地址不得被 v4 的登记放行"
        );
        // Round 21：双栈 socket 的 recv_from 给 `::ffff:203.0.113.7`，而官方
        // frpc 的 v1 回包把它规范成 `203.0.113.7`；两者必须是同一个访客。
        assert!(
            seen.allows(ip("::ffff:203.0.113.7")),
            "mapped 地址与纯 v4 是同一个访客，回包才能放行"
        );

        // 反向：先记下 mapped 形状，纯 v4 的客户端回包同样放行。
        let seen = SeenVisitorIps::default();
        seen.record(ip("::ffff:203.0.113.7"));
        assert!(seen.allows(ip("203.0.113.7")));
        assert!(
            !seen.allows(ip("2001:db8::1")),
            "归一只影响 mapped，真正的 v6 仍不得串访"
        );
    }

    #[test]
    fn full_window_evicts_only_the_oldest_visitors() {
        let seen = SeenVisitorIps::default();
        for i in 0..(MAX_SEEN_VISITOR_IPS + 10) {
            let a = (i % 250) as u8;
            let b = ((i / 250) % 250) as u8;
            seen.record(IpAddr::from([10, a, b, 1]));
        }
        assert!(
            seen.len() <= MAX_SEEN_VISITOR_IPS,
            "集合不得超过上限，实际 {}",
            seen.len()
        );
        assert_eq!(seen.len(), MAX_SEEN_VISITOR_IPS);
        assert!(!seen.allows(ip("10.9.0.1")));
        assert!(seen.allows(ip("10.10.0.1")));
        seen.record(ip("10.11.0.1"));
        assert!(seen.allows(ip("10.10.0.1")));
        seen.record(ip("192.0.2.5"));
        assert!(!seen.allows(ip("10.10.0.1")));
        assert!(seen.allows(ip("10.11.0.1")));
        assert!(seen.allows(ip("192.0.2.5")));
    }

    /// 多线程并发登记不 panic、结果可用（锁中毒路径不该被触发）。
    #[test]
    fn 并发登记安全() {
        let seen = Arc::new(SeenVisitorIps::default());
        let mut hs = Vec::new();
        for i in 0..8u8 {
            let s = seen.clone();
            hs.push(std::thread::spawn(move || {
                for j in 0..100u8 {
                    s.record(IpAddr::from([172, 16, i, j]));
                }
            }));
        }
        for h in hs {
            h.join().expect("线程不该 panic");
        }
        assert!(seen.allows(IpAddr::from([172, 16, 3, 42])));
    }

    // ------------------------------------------------------------------
    // Round 9：UDP 读循环必须扛住瞬时 recv_from 错误，并在退出时唤醒主 select
    // ------------------------------------------------------------------

    #[test]
    fn transient_udp_recv_errors_are_retried() {
        assert!(is_transient_udp_recv_error(&io::Error::from_raw_os_error(
            10054
        )));
        assert!(is_transient_udp_recv_error(&io::Error::new(
            io::ErrorKind::ConnectionReset,
            "reset"
        )));
        assert!(is_transient_udp_recv_error(&io::Error::new(
            io::ErrorKind::Interrupted,
            "eintr"
        )));
        assert!(!is_transient_udp_recv_error(&io::Error::new(
            io::ErrorKind::InvalidInput,
            "bad fd"
        )));
    }

    /// Windows 的 UDP 行为：`send_to` 无人监听的端口后，紧随其后的 `recv_from`
    /// 返回 WSAECONNRESET（10054）。确认当前环境真能触发这条错误路径。
    #[cfg(windows)]
    #[tokio::test]
    async fn wsa_econnreset_is_reported_as_connection_reset() {
        let udp = UdpSocket::bind("127.0.0.1:0").await.expect("bind UDP");
        let dead = UdpSocket::bind("127.0.0.1:0").await.expect("bind dead UDP");
        let dead_addr = dead.local_addr().unwrap();
        drop(dead);
        udp.send_to(b"x", dead_addr).await.unwrap();
        let mut buf = [0u8; 32];
        let r = tokio::time::timeout(Duration::from_secs(2), udp.recv_from(&mut buf))
            .await
            .expect("ICMP port unreachable 应唤醒 recv_from");
        let err = r.expect_err("应收到 WSAECONNRESET，而不是正常数据报");
        assert_eq!(err.raw_os_error(), Some(10054), "{err}");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
    }

    /// 回归：Windows 上 `send_to` 一个没人监听的端口后，下一次 `recv_from`
    /// 会返回 WSAECONNRESET / ConnectionReset。读循环必须把它当瞬时错误继续，
    /// 后续访客报文仍要送达 `to_client_tx`。
    #[tokio::test]
    async fn udp_reader_survives_wsa_econnreset_and_keeps_receiving() {
        let udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("bind UDP"));
        let server_addr = udp.local_addr().unwrap();

        let (tx, mut rx) = mpsc::channel::<UdpPacket>(16);
        let reader = tokio::spawn({
            let udp = udp.clone();
            async move {
                udp_reader_loop(
                    &udp,
                    tx,
                    Arc::new(SeenVisitorIps::default()),
                    Arc::new(crate::guard::SecurityContext::default()),
                    "alice.udp-reset".to_string(),
                    65536,
                )
                .await
            }
        });

        // 触发 ICMP port unreachable：向一个已关闭的本地 UDP 端口发包。
        let dead = UdpSocket::bind("127.0.0.1:0").await.expect("bind dead UDP");
        let dead_addr = dead.local_addr().unwrap();
        drop(dead);
        udp.send_to(b"trigger-icmp", dead_addr)
            .await
            .expect("向无监听端口发包只应触发 ICMP，不应失败");

        // 给 ICMP 一点时间回流；Windows 会把这个错误挂到下一次 recv_from 上。
        tokio::time::sleep(Duration::from_millis(150)).await;

        let visitor = UdpSocket::bind("127.0.0.1:0").await.expect("bind visitor");
        visitor
            .send_to(b"after-reset", server_addr)
            .await
            .expect("访客发包");

        let pkt = tokio::time::timeout(Duration::from_secs(3), rx.recv())
            .await
            .expect("recv_from 的 ConnectionReset 不能让读循环退出")
            .expect("读任务不应在 reset 后退出");
        assert_eq!(pkt.payload(), b"after-reset");
        assert!(!reader.is_finished(), "读任务应在瞬时错误后继续运行");
        reader.abort();
    }

    /// Round 21：双栈 `[::]` 监听上的 IPv4 访客在 `recv_from` 里是
    /// `::ffff:a.b.c.d`（scope 0）。发出的 UdpPacket 必须已归一成 Go 的形态
    /// （纯 IPv4 + 空 zone），`seen_ips` 必须放行官方 frpc 回包里的 `127.0.0.1`，
    /// 且 `to_socket` 归一成 V4 后能真的把响应写回 IPv4 访客。
    #[tokio::test]
    async fn 双栈_udp_监听上的_ipv4_访客被归一且可回写() {
        use nfrp_common::frp::msg::UdpAddr;

        // 走生产路径 `bind_udp`：Windows 上它会把 `::` 的 IPV6_V6ONLY 设为 0，
        // 与官方 frp（Go ListenUDP "::"）一致；Linux/macOS 默认即双栈。
        let Ok(udp) = bind_udp("::", 0).await else {
            // 无 IPv6 的裁剪环境：跳过（不是失败）。
            eprintln!("跳过：本机无法绑定 [::]:0");
            return;
        };
        let port = udp.local_addr().unwrap().port();
        let server_addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let visitor = UdpSocket::bind("127.0.0.1:0").await.expect("bind visitor");
        let visitor_addr = visitor.local_addr().unwrap();
        visitor
            .send_to(b"ping-v4", server_addr)
            .await
            .expect("访客发包");

        let mut buf = [0u8; 64];
        let (n, raw_src) = tokio::time::timeout(Duration::from_secs(3), udp.recv_from(&mut buf))
            .await
            .expect("双栈 socket 应收到 IPv4 访客报文")
            .expect("recv_from 失败");
        assert_eq!(&buf[..n], b"ping-v4");

        // 双栈常见的是 V6 mapped（Windows / Linux 均如此），但即便平台直接
        // 给出 V4，线上编码也必须是纯 V4 + 空 zone。
        let pkt = UdpPacket::new(&buf[..n], &raw_src);
        let remote = pkt.remote_addr.as_ref().expect("remote_addr");
        assert_eq!(
            remote,
            &UdpAddr {
                ip: "127.0.0.1".into(),
                port: visitor_addr.port(),
                zone: String::new(),
            },
            "原始 src={raw_src:?} 必须被规范成 127.0.0.1 + 空 zone"
        );
        let json = serde_json::to_string(&pkt).unwrap();
        assert!(json.contains(r#""IP":"127.0.0.1""#), "{json}");
        assert!(json.contains(r#""Zone":"""#), "{json}");
        assert!(!json.contains("::ffff"), "{json}");

        // 读循环记下的是原始 src；官方 frpc 的 v1 回包会把地址写成 127.0.0.1。
        let seen = SeenVisitorIps::default();
        seen.record(raw_src.ip());
        let dst = remote.to_socket().expect("to_socket");
        assert!(seen.allows(dst.ip()), "mapped 访客的回包必须被放行");
        assert_eq!(dst, visitor_addr, "to_socket 归一后应等于访客的 V4 地址");

        // 双栈 socket 在 Windows 上必须用 V6 mapped 目标发送（与官方 Go 的
        // `UDPConn.writeTo` 按 socket 家族选 sockaddr 相同）；`send_target_for`
        // 负责这一步，V4 socket 则保持 V4。
        let send_dst = send_target_for(&udp, dst);
        assert!(
            send_dst.is_ipv6() && send_dst.ip().to_string() == "::ffff:127.0.0.1",
            "双栈 socket 的 V4 目标应转成 mapped V6：{send_dst}"
        );
        udp.send_to(b"pong-v4", send_dst)
            .await
            .expect("回写 IPv4 访客");
        let mut rbuf = [0u8; 64];
        let (rn, from) = tokio::time::timeout(Duration::from_secs(3), visitor.recv_from(&mut rbuf))
            .await
            .expect("访客应收到回包")
            .expect("访客 recv_from 失败");
        assert_eq!(&rbuf[..rn], b"pong-v4");
        assert_eq!(from, server_addr, "回包应来自双栈监听端口");

        // V4 socket 上的目标保持 V4（不引入 mapped 变化）。
        let v4_sock = UdpSocket::bind("127.0.0.1:0").await.expect("bind v4");
        assert_eq!(send_target_for(&v4_sock, dst), dst);
    }

    /// 回归：接收任务退出时必须唤醒主 select，否则主循环还挂在
    /// `recv_msg()` / 心跳上，UDP 代理永久"只发不收"且不重连。
    #[tokio::test]
    async fn reader_exit_wakes_relay_loop() {
        let (server_io, _client_io) = tokio::io::duplex(64 * 1024);
        let mut conn = FrpConn::new(Box::pin(server_io), nfrp_common::frp::WireVersion::V1);
        let (_tx, mut rx) = mpsc::channel::<UdpPacket>(4);
        // 模拟读循环已经因致命错误退出（它返回退出原因）。
        let reader = async { "UDP 读取失败（模拟）".to_string() };
        tokio::pin!(reader);

        let udp = UdpSocket::bind("127.0.0.1:0").await.expect("bind UDP");
        let seen = SeenVisitorIps::default();
        let mut keepalive = interval(KEEPALIVE_INTERVAL);
        keepalive.tick().await; // 吃掉立即触发的那次（与 run_session 一致）
        let metrics = Metrics::new();

        let result = tokio::time::timeout(
            Duration::from_secs(2),
            relay_loop(
                &mut conn,
                &udp,
                &mut rx,
                reader,
                &seen,
                "alice.udp-reader-exit",
                &mut keepalive,
                &metrics,
                UDP_WORK_READ_TIMEOUT,
            ),
        )
        .await
        .expect("接收任务退出必须唤醒主 select，不能挂到超时");
        assert!(result.is_err(), "接收任务退出应结束会话、触发重连");
    }

    /// Round 30：与官方 frps `udp.go` 的 60 秒读超时对齐。客户端完全静默
    /// （半开连接 / 掉电）时，服务端必须结束会话、触发重连，而不是永久挂在
    /// 旧工作连接上。这里用 80ms 的缩短期限验证同一段逻辑。
    #[tokio::test]
    async fn idle_udp_work_conn_read_timeout_ends_session() {
        let (server_io, _client_io) = tokio::io::duplex(64 * 1024);
        let mut conn = FrpConn::new(Box::pin(server_io), nfrp_common::frp::WireVersion::V1);
        let (_tx, mut rx) = mpsc::channel::<UdpPacket>(4);
        let reader = std::future::pending::<String>();
        tokio::pin!(reader);

        let udp = UdpSocket::bind("127.0.0.1:0").await.expect("bind UDP");
        let seen = SeenVisitorIps::default();
        let mut keepalive = interval(KEEPALIVE_INTERVAL);
        keepalive.tick().await;
        let metrics = Metrics::new();
        let started = std::time::Instant::now();
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            relay_loop(
                &mut conn,
                &udp,
                &mut rx,
                reader,
                &seen,
                "alice.udp-read-timeout",
                &mut keepalive,
                &metrics,
                Duration::from_millis(80),
            ),
        )
        .await
        .expect("读超时必须按时结束 relay_loop");
        assert!(result.is_err(), "读超时应返回错误以触发重连");
        assert!(
            started.elapsed() >= Duration::from_millis(70),
            "不能在到期前误触发：{:?}",
            started.elapsed()
        );
    }

    /// Round 12：server 模式限流必须按工作连接上的**整帧字节**计费，而不是只按
    /// `UdpPacket.payload().len()`。v1 JSON 编码下 16B payload 的整帧约 90B
    /// （类型字节 + 长度头 + JSON/base64 + remote_addr），旧实现只扣 16 token，
    /// 实际吞吐超过配置速率约 5 倍。
    #[tokio::test]
    async fn 服务端udp带宽限流按带帧工作流字节计费() {
        use nfrp_common::frp::WireVersion;
        use std::time::Instant;

        let rate = 500u64;
        let payload = vec![0x5Au8; 16];
        let (work_server, work_client) = tokio::io::duplex(64 * 1024);
        let udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("bind udp"));
        let server_addr = udp.local_addr().unwrap();
        let visitor = UdpSocket::bind("127.0.0.1:0").await.expect("bind visitor");
        let visitor_addr = visitor.local_addr().unwrap();

        let limiter = Arc::new(nfrp_common::throttle::SharedLimiter::new(rate));
        let task = tokio::spawn({
            let udp = udp.clone();
            async move {
                let metrics = Metrics::new();
                run_session(
                    FrpConn::new(Box::pin(work_server), WireVersion::V1),
                    udp,
                    "alice.udp-bw",
                    Arc::new(crate::guard::SecurityContext::default()),
                    65_507,
                    false,
                    false,
                    Some(limiter),
                    &metrics,
                )
                .await
            }
        });

        let mut client = FrpConn::new(Box::pin(work_client), WireVersion::V1);
        match tokio::time::timeout(Duration::from_secs(3), client.recv_msg())
            .await
            .expect("等待 StartWorkConn 超时")
            .expect("读取 StartWorkConn 失败")
            .expect("工作连接在 StartWorkConn 前关闭")
        {
            FrpMessage::StartWorkConn(m) => assert_eq!(m.proxy_name, "alice.udp-bw"),
            other => panic!("期望 StartWorkConn，得到 {}", other.name()),
        }

        let t0 = Instant::now();
        for _ in 0..2 {
            visitor
                .send_to(&payload, server_addr)
                .await
                .expect("访客发送");
        }
        for i in 0..2 {
            let msg = tokio::time::timeout(Duration::from_secs(5), client.recv_msg())
                .await
                .unwrap_or_else(|_| panic!("等待第 {i} 个 UdpPacket 超时"))
                .expect("读取 UdpPacket 失败")
                .expect("工作连接被关闭");
            match msg {
                FrpMessage::UdpPacket(pkt) => assert_eq!(pkt.payload(), payload.as_slice()),
                other => panic!("期望 UdpPacket，得到 {}", other.name()),
            }
        }
        let elapsed = t0.elapsed();

        // 与 run_session 相同的 v1 JSON 帧（含类型/长度头与 remote_addr）。
        let pkt = UdpPacket::new(&payload, &visitor_addr);
        let frame_len = nfrp_common::frp::v1::encode_msg(
            nfrp_common::frp::v1::TYPE_UDP_PACKET,
            &FrpMessage::UdpPacket(pkt)
                .encode_body()
                .expect("encode body"),
        )
        .len() as u64;
        assert!(
            frame_len >= payload.len() as u64 * 4,
            "v1 JSON 整帧应明显大于 payload（帧 {frame_len}B，payload {}B）",
            payload.len()
        );
        let expected = Duration::from_secs_f64(2.0 * frame_len as f64 / rate as f64);
        assert!(
            elapsed >= expected.mul_f64(0.6),
            "限流应按 {frame_len}B/帧计费（2 帧 @ {rate}B/s 约 {expected:?}），实际 {elapsed:?}"
        );

        drop(client);
        drop(visitor);
        task.abort();
        let _ = task.await;
    }

    /// Round 21 extra x09：普通 `udp` 代理的转发循环必须按 payload 字节累计
    /// `bytes_up` / `bytes_down`（官方 `AddTrafficIn/Out` 与 SUDP 的口径），
    /// 上行只累计成功写入工作连接的 payload，下行按收到的 payload 累计；
    /// v1 JSON/base64 的信封字节和心跳都不计入。
    #[tokio::test]
    async fn 普通udp转发按payload字节累计上下行流量指标() {
        use nfrp_common::frp::WireVersion;

        let metrics = Arc::new(Metrics::new());
        let (work_server, work_client) = tokio::io::duplex(64 * 1024);
        let udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("bind udp"));
        let server_addr = udp.local_addr().unwrap();
        let visitor = UdpSocket::bind("127.0.0.1:0").await.expect("bind visitor");
        let visitor_addr = visitor.local_addr().unwrap();

        let task = tokio::spawn({
            let udp = udp.clone();
            let metrics = metrics.clone();
            async move {
                run_session(
                    FrpConn::new(Box::pin(work_server), WireVersion::V1),
                    udp,
                    "alice.udp-metrics",
                    Arc::new(crate::guard::SecurityContext::default()),
                    65_507,
                    false,
                    false,
                    None,
                    &metrics,
                )
                .await
            }
        });

        let mut client = FrpConn::new(Box::pin(work_client), WireVersion::V1);
        match tokio::time::timeout(Duration::from_secs(3), client.recv_msg())
            .await
            .expect("等待 StartWorkConn 超时")
            .expect("读取 StartWorkConn 失败")
            .expect("工作连接在 StartWorkConn 前关闭")
        {
            FrpMessage::StartWorkConn(m) => assert_eq!(m.proxy_name, "alice.udp-metrics"),
            other => panic!("期望 StartWorkConn，得到 {}", other.name()),
        }
        assert_eq!(metrics.bytes_up.get(), 0, "握手帧不应计入流量");
        assert_eq!(metrics.bytes_down.get(), 0, "握手帧不应计入流量");

        // 两次长度不同的上行报文：用和验证逐包累加，而不是覆盖为最后一包。
        let up_payloads: [&[u8]; 2] = [b"first-uplink", b"second-uplink-payload"];
        for payload in up_payloads {
            visitor
                .send_to(payload, server_addr)
                .await
                .expect("访客发送");
            let msg = tokio::time::timeout(Duration::from_secs(3), client.recv_msg())
                .await
                .expect("等待上行 UdpPacket 超时")
                .expect("读取上行 UdpPacket 失败")
                .expect("工作连接不应关闭");
            match msg {
                FrpMessage::UdpPacket(pkt) => assert_eq!(pkt.payload(), payload),
                other => panic!("期望 UdpPacket，得到 {}", other.name()),
            }
        }
        let up_expected = up_payloads.iter().map(|p| p.len() as u64).sum::<u64>();
        tokio::time::timeout(Duration::from_secs(2), async {
            while metrics.bytes_up.get() < up_expected {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("上行流量指标应在成功写入工作连接后累计");
        assert_eq!(
            metrics.bytes_up.get(),
            up_expected,
            "bytes_up 必须等于两包 payload 之和（不计 v1 帧信封）"
        );
        assert_eq!(metrics.bytes_down.get(), 0, "上行不应写入下行指标");

        // 两次下行回包：与官方 reader 一致，收到 UdpPacket 即按 payload 计入。
        let down_payloads: [&[u8]; 2] = [b"first-reply", b"second-reply-longer"];
        let mut buf = [0u8; 64];
        for payload in down_payloads {
            client
                .send_msg(&FrpMessage::UdpPacket(UdpPacket::new(
                    payload,
                    &visitor_addr,
                )))
                .await
                .expect("工作连接发送下行回包");
            let (n, from) =
                tokio::time::timeout(Duration::from_secs(3), visitor.recv_from(&mut buf))
                    .await
                    .expect("等待访客收到回包超时")
                    .expect("访客读回包失败");
            assert_eq!(&buf[..n], payload);
            assert_eq!(from, server_addr);
        }
        let down_expected = down_payloads.iter().map(|p| p.len() as u64).sum::<u64>();
        tokio::time::timeout(Duration::from_secs(2), async {
            while metrics.bytes_down.get() < down_expected {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("下行流量指标应在收到工作连接 UdpPacket 后累计");
        assert_eq!(
            metrics.bytes_down.get(),
            down_expected,
            "bytes_down 必须等于两包 payload 之和（不计 v1 帧信封）"
        );
        assert_eq!(
            metrics.bytes_up.get(),
            up_expected,
            "下行回包不应改变上行累计值"
        );

        drop(client);
        drop(visitor);
        task.abort();
        let _ = task.await;
    }
}
