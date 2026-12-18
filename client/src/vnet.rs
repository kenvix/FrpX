//! 客户端 VirtualNet：把本机 TUN 网卡上的 IP 包灌进服务端的虚拟交换机。
//!
//! # 一句话
//!
//! 给客户端加一块"虚拟网卡"，同网段里其他客户端 ping 得到你、你也 ping 得到它们，
//! 走的全是已有的那条穿透隧道外的独立连接（`vnet_port`）。
//!
//! # 三段式
//!
//! ```text
//!   ① 注册：连 vnet_port，发一行 JSON（带 privilege_key），拿回分配到的地址
//!   ② 建卡：open_tun(name, mtu, "<ip>/<prefix>")  ← 需要 root / CAP_NET_ADMIN
//!   ③ 转发：tun 读 → 封帧 → 写 socket ；socket 读 → 拆帧 → 写 tun
//! ```
//!
//! # 为什么"建卡"只做一次
//!
//! 断线重连要无限重试，但**建设备失败重试一万次也没用** —— 那是权限问题，
//! 得有人去改。所以 TUN 在第一次注册成功后建好并复用；之后每次重连只更新
//! 地址（服务端重启、地址池换网段时地址会变）。
//!
//! # 不碰默认路由
//!
//! 只加一条"本虚拟网段走 TUN"的直连路由（靠 `ip addr add` 的网段地址天然带来）。
//! **绝不**设默认路由 —— 一个默默把你全部流量劫走的内网穿透工具是灾难。
//! 想让整机流量走虚拟网络，请用户自己 `ip route add default via <网关>`。

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use anyhow::{Context, Result};
use nfrp_common::auth::oidc::TokenSource;
use nfrp_common::config::ClientConfig;
use nfrp_common::vnet::{
    encode_frame_into, open_tun, platform_tun_name, read_json_line, FrameCursor, Subnet, Tun,
    VnetRegister, VnetRegisterResp, MAX_IP_PACKET,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tracing::{debug, error, info, warn};

use crate::current_credential;

/// 注册响应的行上限。
const MAX_RESP_LINE: usize = 8 * 1024;

/// TUN → socket 方向每次攒够这么多字节就立刻 `write_all`。
///
/// round 11 的回环测量里，1400 B 一帧、每帧一次 `write_all` 只有 ~58–64 MiB/s，
/// 而 64 KiB 一批能到 ~240–275 MiB/s。这里只在**已有就绪包**时继续攒，
/// 不等待凑满，所以单包延迟不会变差。
const TUN_BATCH_BYTES: usize = 64 * 1024;

/// 每批最多包数：极小包（比如 40 B TCP ACK）时按字节阈值能攒上千个，
/// 用包数上限保证一次 select 分支不会长时间独占，socket → TUN 方向仍能及时被调度。
const TUN_BATCH_MAX_PACKETS: usize = 64;

/// 交给 TUN 的单个 IP 包上限。
///
/// 这是 Wintun 的 `WINTUN_MAX_IP_PACKET_SIZE = 0xFFFF`（见
/// `common/src/vnet/tun_windows.rs`）。注意它不是 [`MAX_IP_PACKET`]（65536）：
/// 后者只是读缓冲和批次容量的保守取整（IPv4 `Total Length` 是 16 位且含
/// 头部，合法 IP 包最大 65535）。Wintun 0.14.x 的 DLL 会照常接受 65536 的
/// 分配，但驱动见到 `PacketSize > 0xFFFF` 会直接退出接收线程，之后该会话的
/// 发送全部 `ERROR_HANDLE_EOF`(38)。所以这里按帧边界提前丢弃超限帧并继续，
/// 不能让它把整个 socket → TUN 转发循环（乃至 Wintun 会话）打死。
const MAX_TUN_PACKET: usize = 0xFFFF;

/// 连续失败时的最大重连间隔。
///
/// 与官方 frp v0.71.1 的 `virtualNetReconnectMaxDelay` 对齐（300 秒）。
/// 没有上限的话，指数退避最终会把间隔推到小时级；反过来，如果直接在
/// `1 << n` 上算而不封顶，n 变大后还会溢出成 0，变成疯狂重试 ——
/// 官方这次修的正是后一种。
const MAX_RECONNECT_DELAY: Duration = Duration::from_secs(300);

/// 计算第 `consecutive_failures` 次连续失败后的重连间隔。
///
/// 1 次失败用配置的 `reconnect_interval`，之后翻倍，最多 300 秒。
/// `shift` 在 16 处封顶只是为了让 `1u32 << shift` 永远安全；真正的
/// 300 秒上限由最后的 `min` 保证。
fn reconnect_delay(base: Duration, consecutive_failures: u32) -> Duration {
    if consecutive_failures <= 1 {
        return base.min(MAX_RECONNECT_DELAY);
    }
    let shift = (consecutive_failures - 1).min(16);
    base.saturating_mul(1u32 << shift).min(MAX_RECONNECT_DELAY)
}

/// 创建 TUN/Wintun 设备阶段的失败是否是**永久性**的（权限不足、缺
/// `wintun.dll`、缺 `iproute2`、地址配置失败……）。这类错误重试一万次
/// 也不会变好，应退出 VNet 任务而不是无限重连；连接/注册/转发阶段的错误
/// 仍必须按退避重试。
///
/// 旧实现只检查 `e.to_string().contains("TUN")`（区分大小写）：Windows
/// 实际报错是 `Wintun`、Linux 打开设备是 `/dev/net/tun`，外层上下文是
/// “创建虚拟网卡失败”，三者都不含大写 `TUN`，于是永久性失败被当成临时
/// 断线无限重试（`failures=1 delay=1s, 2s, 4s...` 永不停止）。
fn is_permanent_tun_setup_failure(err: &anyhow::Error) -> bool {
    // `{:#}` 包含 anyhow 的完整 context 链；旧代码只看最外层。
    let text = format!("{err:#}").to_ascii_lowercase();
    const MARKERS: &[&str] = &[
        "创建虚拟网卡失败",
        "创建 wintun 适配器",
        "wintun.dll",
        "/dev/net/tun",
        "tunsetiff",
        "配置 tun 网卡失败",
        "把 tun 设备注册",
        "执行 `ip` 命令失败",
    ];
    MARKERS.iter().any(|marker| text.contains(marker))
}

/// 常驻任务：断线就一直重连，直到进程退出。
pub async fn run(cfg: Arc<ClientConfig>, token_source: Option<Arc<TokenSource>>) -> Result<()> {
    let base = Duration::from_secs(cfg.reconnect_interval.max(1));
    let mut consecutive_failures: u32 = 0;
    let mut tun: Option<Tun> = None;
    // 上一次配到网卡上的地址。重连后地址变了就必须 replace，否则包会以
    // 一个服务端不认识的源地址发出去（查无此人 → 对端回包无处可去）。
    let mut current_spec: Option<String> = None;

    loop {
        match session(&cfg, &token_source, &mut tun, &mut current_spec).await {
            Ok(()) => {
                if consecutive_failures > 0 {
                    info!(
                        failures = consecutive_failures,
                        "VirtualNet 已恢复正常，重置连续失败计数"
                    );
                    consecutive_failures = 0;
                }
                info!("VirtualNet 会话正常结束，{base:?} 后重连");
                tokio::time::sleep(base).await;
            }
            Err(e) => {
                error!("VirtualNet 会话中断：{e:#}");
                // 建设备失败是**不可重试**的：重试一万次还是没权限，
                // 只会把日志刷满。第一种错误直接退出任务，把原因留在日志里。
                if tun.is_none() && is_permanent_tun_setup_failure(&e) {
                    return Err(e);
                }
                // Windows 的 Wintun 读线程一旦退出（ERROR_HANDLE_EOF、环形
                // 缓冲持续损坏等），`poll_read` 只会永远返回 BrokenPipe；
                // 重连复用同一个 Tun 不可能恢复。丢掉失效的 TUN，让下一次
                // session 重建适配器/会话，避免卡在"重连成功但读 TUN 立刻失败"。
                #[cfg(target_os = "windows")]
                if tun.as_ref().is_some_and(|t| t.reader_exited()) {
                    warn!("Wintun 读线程已退出，重连时将重建虚拟网卡");
                    tun = None;
                    current_spec = None;
                }
                consecutive_failures = consecutive_failures.saturating_add(1);
                let delay = reconnect_delay(base, consecutive_failures);
                warn!(
                    failures = consecutive_failures,
                    delay = ?delay,
                    "VirtualNet 连续失败，按退避间隔重试"
                );
                tokio::time::sleep(delay).await;
            }
        }
    }
}

/// 一次完整的会话：注册 → （首次）建卡 → 转发，直到连接断开。
async fn session(
    cfg: &ClientConfig,
    token_source: &Option<Arc<TokenSource>>,
    tun: &mut Option<Tun>,
    current_spec: &mut Option<String>,
) -> Result<()> {
    // 官方 v0.72.1 的 `virtualNet` 没有 `serverPort`：未显式配置时落到默认端口
    // （`DEFAULT_VNET_SERVER_PORT`），不要因为缺 NFRP 私有字段就拒绝连接。
    let port = cfg.virtual_net.effective_server_port();
    let server = format!("{}:{}", cfg.server_addr, port);
    let mut stream = connect_vnet_server(cfg, &server).await?;

    // ① 注册。token 字段放的是**privilege_key**（不是原始密钥）——
    //    与普通控制连接的 `Login.privilege_key` 完全同一套语义。
    let ts = nfrp_common::util::now_unix_secs() as i64;
    let cred = current_credential(cfg, token_source).await?;
    let reg = VnetRegister {
        client: cfg.client_id.clone(),
        network: cfg.virtual_net.network.clone(),
        address: cfg.virtual_net.address.clone(),
        token: cred.wire_value(ts),
        timestamp: ts,
    };
    stream.write_all(&reg.to_line()?).await?;
    stream.flush().await?;

    let mut resp_buf: Vec<u8> = Vec::with_capacity(256);
    let resp_line = read_json_line(&mut stream, &mut resp_buf, MAX_RESP_LINE)
        .await
        .context("读 VirtualNet 注册应答失败（多半是认证失败或端口不对）")?;
    let resp = VnetRegisterResp::from_line(&resp_line)?;
    if !resp.ok {
        anyhow::bail!("VirtualNet 注册被拒绝：{}", resp.error);
    }
    let ip: std::net::IpAddr = resp
        .address
        .parse()
        .with_context(|| format!("服务端返回的地址无法解析：{:?}", resp.address))?;
    let sub = Subnet::parse(&resp.subnet)
        .with_context(|| format!("服务端返回的网段无法解析：{:?}", resp.subnet))?;
    let mtu = if resp.mtu == 0 { 1400 } else { resp.mtu };
    let spec = format!("{ip}/{}", sub.prefix());

    // ② 建卡（只在第一次）
    match tun {
        None => {
            let gw = resp.gateway.clone();
            let spec_for_open = spec.clone();
            // Linux：内核展开 `nfrp%d` 模板挑号；Windows：Wintun 不展开 %d，
            // 每次建卡都生成 `nfrp-<pid>-<seq>-<rand>` 的唯一适配器名，否则
            // 同一台机器上的多个 VNet 客户端会撞进同一个适配器。
            let tun_name = platform_tun_name();
            // Windows 的建卡/配地址会同步跑 PowerShell；别占住 Tokio worker。
            let dev = tokio::task::spawn_blocking(move || {
                open_tun(&tun_name, mtu, Some(&spec_for_open), None)
            })
            .await
            .context("创建虚拟网卡任务异常结束")?
            .with_context(|| {
                format!(
                    "创建虚拟网卡失败（需要 root 或 CAP_NET_ADMIN）。\
                     服务端分配的地址是 {spec}，网关 {gw}"
                )
            })?;
            info!(
                dev = dev.name(),
                %ip,
                subnet = %sub,
                %gw,
                mtu,
                "VirtualNet 网卡已就绪"
            );
            *current_spec = Some(spec);
            *tun = Some(dev);
        }
        Some(dev) => {
            // ③ 重连：地址可能与上次不同，换掉
            if current_spec.as_deref() != Some(spec.as_str()) {
                warn!(
                    old = ?current_spec,
                    new = %spec,
                    "重连后虚拟地址变了，正在更新网卡"
                );
                // 必须把旧地址一起删掉，而不是只 `ip addr replace` 新地址：
                // Linux 的 replace 只匹配同一个 local 地址，换 IP 时会留下
                // 第二个地址；Windows 的 New-NetIPAddress 同理。旧地址的
                // 直连路由会继续把旧网段送进 TUN，表现为重连后一部分流量
                // 黑洞。`replace_address` 负责"先加新、再删旧"。
                let old = current_spec.clone().unwrap_or_default();
                dev.replace_address(&old, &spec)?;
                *current_spec = Some(spec);
            }
            debug!(dev = dev.name(), %ip, "VirtualNet 重连成功");
        }
    }

    relay(stream, tun.as_mut().expect("上面刚保证过")).await
}

/// 连接 VirtualNet 服务端：解析走 `dnsServer` 感知的全答案解析器，再做
/// 错峰 Happy Eyeballs 拨号。
///
/// 原先这里依次 `TcpStream::connect` 全部 A/AAAA 答案、每个尝试没有单独的超时：
/// 第一个地址如果黑洞（SYN 不返回），Windows 上要等 ~21 秒才轮到第二个地址，
/// 后面的可用答案等于没机会。现在复用 `common::httpc::connect_happy_eyeballs`
/// （250ms 错峰、首个成功即返回、整组共享 `dialServerTimeout` 预算；`0` = 不设
/// 总超时但仍错峰并行）。
async fn connect_vnet_server(cfg: &ClientConfig, server: &str) -> Result<TcpStream> {
    let addrs = nfrp_common::dns::resolve_all_with(&cfg.dns_server, server)
        .await
        .with_context(|| format!("解析 VirtualNet 服务端地址 {server} 失败"))?;
    if addrs.is_empty() {
        anyhow::bail!("解析 VirtualNet 服务端地址 {server} 没有返回任何地址");
    }
    // 与普通控制连接同一口径：`dialServerTimeout = 0` 表示不设总超时；
    // 负值与官方 Go `net.Dialer.Timeout < 0` 一致 —— deadline 立即到期。
    let deadline = if cfg.dial_server_timeout == 0 {
        None
    } else if cfg.dial_server_timeout < 0 {
        Some(tokio::time::Instant::now())
    } else {
        Some(tokio::time::Instant::now() + Duration::from_secs(cfg.dial_server_timeout as u64))
    };
    let stream = nfrp_common::httpc::connect_happy_eyeballs(&addrs, deadline)
        .await
        .with_context(|| {
            format!(
                "连接 VirtualNet 服务端 {server} 失败（已解析 {} 个地址）",
                addrs.len()
            )
        })?;
    stream.set_nodelay(true).ok();
    Ok(stream)
}

/// 双向转发主循环。
///
/// 两个方向各自独立推进（见 [`relay_io`]）。TUN 的读写共用同一个 fd 与同一个
/// `AsyncFd`，所以这里用 `tokio::io::split` 把它拆成读半与写半：锁只在单次
/// 非阻塞 `poll_*` 期间持有，返回 `Pending` 后立刻释放，另一方向仍能继续读写，
/// 不会出现"持锁等待可读把另一个方向的写一起卡住"。
async fn relay(stream: TcpStream, tun: &mut Tun) -> Result<()> {
    let (sock_rd, sock_wr) = stream.into_split();
    relay_io(sock_rd, sock_wr, tun).await
}

/// 把 socket 的帧攒进一个复用的 64 KiB 批次缓冲，再一次性写到 socket。
struct FrameBatch {
    buf: Vec<u8>,
    packets: usize,
}

impl FrameBatch {
    fn new() -> Self {
        // 最多是一个未满阈值 + 一个最大 IP 包（再加 4 字节长度头）。
        Self {
            buf: Vec::with_capacity(TUN_BATCH_BYTES + MAX_IP_PACKET + 4),
            packets: 0,
        }
    }

    fn clear(&mut self) {
        self.buf.clear();
        self.packets = 0;
    }

    /// 是否已经达到"该发一批了"的字节或包数上限。
    fn is_full(&self) -> bool {
        self.len() >= TUN_BATCH_BYTES || self.packets() >= TUN_BATCH_MAX_PACKETS
    }

    /// 按线格式 `[len: u32 LE][payload]` 直接追加，避免 `encode_frame` 的临时分配。
    fn push(&mut self, payload: &[u8]) -> Result<()> {
        // 校验与 `encode_frame` 共用同一份实现（空载荷 / 超过 MAX_FRAME 拒绝）。
        encode_frame_into(&mut self.buf, payload)?;
        self.packets += 1;
        Ok(())
    }

    fn bytes(&self) -> &[u8] {
        &self.buf
    }

    fn len(&self) -> usize {
        self.buf.len()
    }

    fn packets(&self) -> usize {
        self.packets
    }
}

/// 只 poll 一次 TUN：队列里已有包就返回它，否则立刻返回 `None`（不等待）。
///
/// 第一次 `tun.read` 已经等到至少一个包；这里只把**已经就绪**的包补进当前
/// 批次，不会为了凑满 64 KiB 引入额外延迟。返回 `None` 时底层已经登记了
/// 当前任务的 waker，下一轮 `select!` 会继续等它。
async fn try_read_packet<T: AsyncRead + Unpin>(
    tun: &mut T,
    buf: &mut [u8],
) -> io::Result<Option<usize>> {
    let mut read_buf = ReadBuf::new(buf);
    std::future::poll_fn(
        |cx| match Pin::new(&mut *tun).poll_read(cx, &mut read_buf) {
            Poll::Ready(Ok(())) => {
                let n = read_buf.filled().len();
                Poll::Ready(Ok(Some(n)))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Ready(Ok(None)),
        },
    )
    .await
}

/// 本机 TUN → VirtualNet socket：TUN 读 → 封帧攒批 → socket 写。
///
/// 它卡在 socket 的 `write_all` 上时，[`relay_socket_to_tun`] 仍在
/// [`relay_io`] 的另一个 `select!` 分支里被 poll，所以 socket 的读不会停。
async fn relay_tun_to_socket<R, W>(mut tun_rd: R, mut sock_wr: W) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut tun_buf = vec![0u8; MAX_IP_PACKET];
    let mut batch = FrameBatch::new();

    loop {
        let n = tun_rd.read(&mut tun_buf).await.context("读 TUN 失败")?;
        if n == 0 {
            anyhow::bail!("TUN 返回 0 字节（设备被删除？）");
        }
        batch.push(&tun_buf[..n])?;
        // 趁 TUN 队列里还有已经就绪的包，继续攒到 64 KiB 或 64 个包。
        // 队列空了就立刻写，绝不为了凑批而等待。
        while !batch.is_full() {
            match try_read_packet(&mut tun_rd, &mut tun_buf)
                .await
                .context("读 TUN 失败")?
            {
                Some(0) => anyhow::bail!("TUN 返回 0 字节（设备被删除？）"),
                Some(m) => batch.push(&tun_buf[..m])?,
                None => break,
            }
        }
        // 整批只发一次 write_all（旧实现每个 IP 包一次 write_all + 一次
        // encode_frame 临时分配）。write_all 会处理部分写；它 Pending 时
        // socket → TUN 的 future 仍会被 select! 继续 poll。
        sock_wr
            .write_all(batch.bytes())
            .await
            .context("写 VirtualNet socket 失败")?;
        sock_wr.flush().await.ok();
        batch.clear();
    }
}

/// 虚拟网络 → 本机 TUN：socket 读 → 拆帧 → TUN 写。
///
/// 它卡在 TUN 的 `write_all` 上时，[`relay_tun_to_socket`] 仍在
/// [`relay_io`] 的另一个 `select!` 分支里被 poll，所以 TUN 的读不会停。
async fn relay_socket_to_tun<R, W>(mut sock_rd: R, mut tun_wr: W) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut sock_buf = vec![0u8; MAX_IP_PACKET];
    let mut pending: Vec<u8> = Vec::new();
    let mut dropped_oversize: u64 = 0;

    loop {
        let n = sock_rd
            .read(&mut sock_buf)
            .await
            .context("读 VirtualNet socket 失败")?;
        if n == 0 {
            // 正常 EOF（服务端重启 / 运维关闭）不是"连接失败"，不应
            // 触发指数退避；回到 run 的 Ok 分支，按基础间隔重连。
            info!("服务端关闭了 VirtualNet 连接");
            return Ok(());
        }
        pending.extend_from_slice(&sock_buf[..n]);
        // 游标只借用 `pending`：帧载荷直接 `write_all` 给 TUN（零拷贝、零分配），
        // 整次 read 的全部帧处理完后只 `drain` 一次。旧实现每帧 `to_vec()` 一份
        // 再 `drain(..)` 一次，批量里有 N 帧就是 O(N²) 的 memmove。
        let consumed = {
            let mut frames = FrameCursor::new(&pending);
            while let Some(pkt) = frames.next_frame()? {
                if pkt.len() > MAX_TUN_PACKET {
                    // 坏帧按帧边界丢弃（帧长已知，后面仍是完整帧），不能
                    // 因为一个超限包把 relay 循环/连接整个拆掉。Windows
                    // Wintun 会因 65536 字节的包永久杀掉驱动接收线程。
                    dropped_oversize += 1;
                    // 限频告警：第 1 个、2 的幂（≤4096）以及每 4096 个。
                    if dropped_oversize == 1
                        || (dropped_oversize.is_power_of_two() && dropped_oversize <= 4096)
                        || dropped_oversize.is_multiple_of(4096)
                    {
                        warn!(
                            dropped = dropped_oversize,
                            len = pkt.len(),
                            limit = MAX_TUN_PACKET,
                            "vnet 帧超过 TUN 单包上限，丢弃（不中断转发循环）"
                        );
                    }
                    continue;
                }
                // 写进 TUN 就等于把包交给内核协议栈 —— 内核自己会做去重、
                // 校验和检查、以及"这不是给我的包"的判断，我们不用管。
                tun_wr.write_all(pkt).await.context("写 TUN 失败")?;
            }
            frames.finish()
        };
        if consumed > 0 {
            pending.drain(..consumed);
        }
    }
}

/// 与 `Tun` 解耦的转发核心，便于用内存 Mock 做批量/分帧单元测试。
///
/// # 为什么两个方向要并发
///
/// 旧实现在一个 `select!` 循环的**分支体里**直接 `write_all().await`：一旦对端
/// 不读、本端 socket 发送缓冲写满，`write_all` 就长时间 Pending，这个任务也
/// 不再 poll 另一个方向的读。若对端同样在 `write_all` 上等我们读，两边就互相
/// 等死——全双工批量 VNet 流量下用默认 socket 缓冲就能触发。
///
/// 现在把两个方向做成两个独立 future，由同一个 `tokio::select!` 并发 poll：
/// 任何一边卡在 `write_all` 上时，另一边仍会继续读、继续写。TUN 通过
/// `tokio::io::split` 拆成读半/写半（锁只在单次 `poll_*` 期间持有，不跨
/// `.await`）。任一边以 EOF/错误结束时 `select!` 返回并丢弃另一个 future，
/// 两个 socket 半部随之关闭，保持原来"读到 EOF 就结束会话"的关闭语义。
async fn relay_io<R, W, T>(sock_rd: R, sock_wr: W, tun: &mut T) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    T: AsyncRead + AsyncWrite + Unpin,
{
    let (tun_rd, tun_wr) = tokio::io::split(tun);
    tokio::select! {
        res = relay_tun_to_socket(tun_rd, sock_wr) => res,
        res = relay_socket_to_tun(sock_rd, tun_wr) => res,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nfrp_common::vnet::MAX_FRAME;

    /// 回归测试（对应官方 v0.71.1 的 VNet 重连退避）：
    /// 连续失败要指数增长，但必须有 300 秒硬上限。
    #[test]
    fn 连续失败按指数退避且有上限() {
        let base = Duration::from_secs(5);
        assert_eq!(reconnect_delay(base, 0), base);
        assert_eq!(reconnect_delay(base, 1), base);
        assert_eq!(reconnect_delay(base, 2), Duration::from_secs(10));
        assert_eq!(reconnect_delay(base, 3), Duration::from_secs(20));
        assert_eq!(reconnect_delay(base, 4), Duration::from_secs(40));
        assert_eq!(reconnect_delay(base, 5), Duration::from_secs(80));
        assert_eq!(reconnect_delay(base, 6), Duration::from_secs(160));
        assert_eq!(reconnect_delay(base, 7), MAX_RECONNECT_DELAY);
    }

    /// 错误计数很大时不能因为移位溢出而变成 0（官方这次修的"疯狂重试"）。
    #[test]
    fn 超大失败计数不会溢出成零() {
        let base = Duration::from_secs(5);
        for n in [8, 31, 32, 63, 64, 1000, u32::MAX] {
            assert_eq!(
                reconnect_delay(base, n),
                MAX_RECONNECT_DELAY,
                "consecutive_failures={n} 必须仍然封顶在 300s"
            );
        }
        // 配置的基础间隔本身超过上限时也要收敛到 300s
        assert_eq!(
            reconnect_delay(Duration::from_secs(3600), 1),
            MAX_RECONNECT_DELAY
        );
    }

    /// 创建 TUN/Wintun 的永久性失败（权限、缺 DLL、缺 iproute2）要在
    /// `run` 里直接退出；网络/注册/转发错误必须继续按退避重试。
    #[test]
    fn 永久性_tun_创建失败可被识别() {
        let wintun = anyhow::anyhow!(
            "创建虚拟网卡失败（需要 root 或 CAP_NET_ADMIN）：\
             创建 Wintun 适配器 [nfrp-1234-0-9f8e7d6c5b4a] 被拒绝（拒绝访问）"
        );
        assert!(
            is_permanent_tun_setup_failure(&wintun),
            "Windows 权限错误（Wintun 大小写、中文外层 context）必须识别"
        );
        let missing_dll =
            anyhow::anyhow!("找不到可用的 wintun.dll，VirtualNet 在 Windows 上需要它");
        assert!(is_permanent_tun_setup_failure(&missing_dll));

        let linux_open =
            anyhow::anyhow!("创建虚拟网卡失败：打开 /dev/net/tun 失败：Permission denied");
        assert!(is_permanent_tun_setup_failure(&linux_open));

        let ip_missing =
            anyhow::anyhow!("创建虚拟网卡失败：执行 `ip` 命令失败：No such file or directory");
        assert!(is_permanent_tun_setup_failure(&ip_missing));

        // 连接 / 注册 / 转发错误不是设备创建失败，必须保持可重试。
        let connect =
            anyhow::anyhow!("连接 VirtualNet 服务端 127.0.0.1:7003 失败（已解析 1 个地址）");
        assert!(!is_permanent_tun_setup_failure(&connect));
        let register = anyhow::anyhow!("读取 VirtualNet 注册应答失败");
        assert!(!is_permanent_tun_setup_failure(&register));
        let runtime = anyhow::anyhow!("TUN 返回 0 字节（设备被删除？）");
        assert!(
            !is_permanent_tun_setup_failure(&runtime),
            "设备已建立后的转发错误应重连，而不是永久退出"
        );
    }

    /// 复用的批次缓冲必须与逐帧 `encode_frame` 的线格式逐字节一致（长度前缀
    /// 小端 + 载荷），并拒绝空帧/超大帧。
    #[test]
    fn 批量组帧与_encode_frame_逐字节一致() {
        let payloads: Vec<Vec<u8>> =
            vec![vec![0x11; 20], vec![0x22; 1400], vec![0x33; MAX_IP_PACKET]];
        let mut batch = FrameBatch::new();
        let mut expected = Vec::new();
        for p in &payloads {
            batch.push(p).unwrap();
            expected.extend_from_slice(&nfrp_common::vnet::encode_frame(p).unwrap());
        }
        assert_eq!(batch.bytes(), expected.as_slice());
        assert_eq!(batch.len(), expected.len());
        assert_eq!(batch.packets(), payloads.len());

        let mut bad = FrameBatch::new();
        assert!(bad.push(&[]).is_err(), "空帧必须被拒绝");
        assert!(
            bad.push(&vec![0u8; MAX_FRAME + 1]).is_err(),
            "超过 MAX_FRAME 的帧必须被拒绝"
        );
        assert_eq!(bad.packets(), 0);
        assert_eq!(bad.len(), 0);
    }

    /// 批次有两个上限：≥64 KiB 或 64 个包；小包靠包数上限，避免一个分支
    /// 长时间占用调度。clear 后必须完全复位并可继续复用容量。
    #[test]
    fn 批量阈值按字节或包数封顶() {
        let payload = vec![0u8; 1400];
        let mut batch = FrameBatch::new();
        for i in 0..46 {
            batch.push(&payload).unwrap();
            assert!(
                !batch.is_full(),
                "第 {} 帧只有 {} B，不应提前满批",
                i + 1,
                batch.len()
            );
        }
        batch.push(&payload).unwrap();
        assert_eq!(batch.len(), 47 * 1404);
        assert!(batch.len() > TUN_BATCH_BYTES);
        assert!(batch.is_full(), "超过 64 KiB 必须结束攒批");

        let tiny = [1u8; 1];
        let mut small = FrameBatch::new();
        for _ in 0..TUN_BATCH_MAX_PACKETS - 1 {
            small.push(&tiny).unwrap();
            assert!(!small.is_full());
        }
        small.push(&tiny).unwrap();
        assert_eq!(small.packets(), TUN_BATCH_MAX_PACKETS);
        assert!(
            small.len() < TUN_BATCH_BYTES,
            "1B 小包还没到字节阈值，必须由包数上限截住"
        );
        assert!(small.is_full());
        small.clear();
        assert_eq!(small.len(), 0);
        assert_eq!(small.packets(), 0);
        assert!(!small.is_full());
    }

    struct MockTun {
        incoming: std::collections::VecDeque<Vec<u8>>,
        written: Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
    }

    impl AsyncRead for MockTun {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            match this.incoming.pop_front() {
                Some(pkt) => {
                    assert!(pkt.len() <= buf.remaining(), "测试缓冲应容得下整包");
                    buf.put_slice(&pkt);
                    Poll::Ready(Ok(()))
                }
                None => Poll::Pending,
            }
        }
    }

    impl AsyncWrite for MockTun {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            // 模拟 Windows Wintun 的写上限：超过 0xFFFF 的包不能交给 TUN，
            // relay 必须先用 MAX_TUN_PACKET 把这种帧按帧边界丢掉。
            if buf.len() > MAX_TUN_PACKET {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("模拟 Wintun 单包上限，收到 {} 字节", buf.len()),
                )));
            }
            self.get_mut().written.lock().unwrap().push(buf.to_vec());
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(
            self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    struct RecordingWriter {
        writes: Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
    }

    impl AsyncWrite for RecordingWriter {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.writes.lock().unwrap().push(buf.to_vec());
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(
            self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(
            self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// 端到端锁住批量路径：100 个 1400 B 的已就绪 TUN 包必须攒成
    /// 47 + 47 + 6 三次 `write_all`，而不是 100 次；线格式保持完整。
    #[tokio::test]
    async fn relay_批量写_socket_每批只触发一次_write_all() {
        const PACKET: usize = 1400;
        const FRAME: usize = PACKET + 4;
        const PACKETS: usize = 100;

        let payload = vec![0xABu8; PACKET];
        let mut mock = MockTun {
            incoming: (0..PACKETS).map(|_| payload.clone()).collect(),
            written: Arc::new(std::sync::Mutex::new(Vec::new())),
        };
        let writes = Arc::new(std::sync::Mutex::new(Vec::new()));
        let writer = RecordingWriter {
            writes: writes.clone(),
        };
        let (sock_rd, _peer_writer) = tokio::io::duplex(1024);
        let task = tokio::spawn(async move { relay_io(sock_rd, writer, &mut mock).await });

        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let total: usize = writes.lock().unwrap().iter().map(Vec::len).sum();
                if total >= PACKETS * FRAME {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("三批应在一个超时预算内写完");
        task.abort();
        let _ = task.await;

        let writes = writes.lock().unwrap();
        let sizes: Vec<usize> = writes.iter().map(Vec::len).collect();
        assert_eq!(
            sizes,
            vec![47 * FRAME, 47 * FRAME, 6 * FRAME],
            "100 个 1400B 包必须按 64KiB 上限攒成 47+47+6 三批"
        );
        let got: Vec<u8> = writes.iter().flatten().copied().collect();
        let expected: Vec<u8> = (0..PACKETS)
            .flat_map(|_| nfrp_common::vnet::encode_frame(&payload).unwrap())
            .collect();
        assert_eq!(got, expected, "批量写出的线格式必须与逐帧一致");
    }

    /// 只有一个就绪包时必须立刻写出，不能为了凑 64 KiB 批次而等下一包。
    #[tokio::test]
    async fn relay_单个就绪包立即写出() {
        let payload = vec![0x5Au8; 1400];
        let mut mock = MockTun {
            incoming: std::collections::VecDeque::from(vec![payload.clone()]),
            written: Arc::new(std::sync::Mutex::new(Vec::new())),
        };
        let writes = Arc::new(std::sync::Mutex::new(Vec::new()));
        let writer = RecordingWriter {
            writes: writes.clone(),
        };
        let (sock_rd, _peer_writer) = tokio::io::duplex(1024);
        let task = tokio::spawn(async move { relay_io(sock_rd, writer, &mut mock).await });

        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if !writes.lock().unwrap().is_empty() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("单包应立即写出，不能等凑满批次");
        task.abort();
        let _ = task.await;

        let writes = writes.lock().unwrap();
        assert_eq!(writes.len(), 1);
        assert_eq!(
            writes[0],
            nfrp_common::vnet::encode_frame(&payload).unwrap()
        );
    }

    /// 反向（socket → TUN）回归：一段字节流里拆开的半帧要能重组，
    /// 且每个完整帧仍作为一个 IP 包、内容不变地交给 TUN。
    #[tokio::test]
    async fn relay_socket_到_tun_保留每个_ip_包() {
        let payloads: Vec<Vec<u8>> = (0..8).map(|i| vec![i as u8 + 1; 64 + i * 37]).collect();
        let mut wire = Vec::new();
        for p in &payloads {
            wire.extend_from_slice(&nfrp_common::vnet::encode_frame(p).unwrap());
        }

        let written = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut mock = MockTun {
            incoming: std::collections::VecDeque::new(),
            written: written.clone(),
        };
        let (mut peer, sock_rd) = tokio::io::duplex(64 * 1024);
        let task =
            tokio::spawn(async move { relay_io(sock_rd, tokio::io::sink(), &mut mock).await });

        // 故意在帧中间切开，验证 pending 的跨 read 重组。
        let split = wire.len() / 2;
        peer.write_all(&wire[..split]).await.unwrap();
        tokio::task::yield_now().await;
        peer.write_all(&wire[split..]).await.unwrap();
        drop(peer);

        let res = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("对端 EOF 后 relay 应退出")
            .expect("relay 任务不能 panic");
        assert!(res.is_ok(), "relay 应返回 Ok：{:?}", res.err());
        assert_eq!(*written.lock().unwrap(), payloads);
    }

    /// Round 22 性能回归：一次 read 里同时有多个完整帧 + 下一帧的半帧时，
    /// 完整帧只能各写一次，半帧必须留在 `pending` 里等下一次 read 补齐
    /// （游标解码 + 每次 read 只 drain 一次后，不重不漏、不改顺序）。
    #[tokio::test]
    async fn relay_socket_到_tun_一次_read_多帧加半帧不重不漏() {
        let payloads: Vec<Vec<u8>> = (0..5).map(|i| vec![0x40 + i as u8; 700 + i * 13]).collect();
        let mut wire = Vec::new();
        for p in &payloads[..4] {
            wire.extend_from_slice(&nfrp_common::vnet::encode_frame(p).unwrap());
        }
        let fifth = nfrp_common::vnet::encode_frame(&payloads[4]).unwrap();
        let split = fifth.len() / 2;
        wire.extend_from_slice(&fifth[..split]);

        let written = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut mock = MockTun {
            incoming: std::collections::VecDeque::new(),
            written: written.clone(),
        };
        let (mut peer, sock_rd) = tokio::io::duplex(64 * 1024);
        let task =
            tokio::spawn(async move { relay_io(sock_rd, tokio::io::sink(), &mut mock).await });

        // 前 4 帧 + 第 5 帧的前半段一次写入；relay 应在一次 read 里解出 4 帧，
        // 把半帧留在 pending。
        peer.write_all(&wire).await.unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if written.lock().unwrap().len() >= 4 {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("前 4 个完整帧应先被写出");
        assert_eq!(
            *written.lock().unwrap(),
            payloads[..4],
            "半帧不能提前写出，完整帧不能重复或乱序"
        );

        // 补齐第 5 帧；不能因为半帧已被消费就丢帧。
        peer.write_all(&fifth[split..]).await.unwrap();
        drop(peer);
        let res = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("对端 EOF 后 relay 应退出")
            .expect("relay 任务不能 panic");
        assert!(res.is_ok(), "relay 应返回 Ok：{:?}", res.err());
        assert_eq!(
            *written.lock().unwrap(),
            payloads,
            "5 个包必须各写一次且内容不变"
        );
    }

    /// 回归（Round 21 extra x28-wintun）：socket → TUN 收到 65536 字节的 vnet
    /// 帧时，不能把整个转发循环/连接打死（Windows Wintun 0.14.x 会因此永久
    /// 终止驱动接收线程）。必须按帧边界丢弃该帧、记日志，并继续写后面的包；
    /// 65535 的边界值则必须正常写入。
    #[tokio::test]
    async fn relay_socket_到_tun_丢弃超过_0xffff_的帧并继续() {
        let max_ok = vec![0x45u8; MAX_TUN_PACKET]; // 65535：边界值，允许
        let too_big = vec![0x46u8; MAX_TUN_PACKET + 1]; // 65536：必须丢弃
        let after = vec![0x47u8; 1400]; // 丢弃之后仍要正常转发

        let mut wire = Vec::new();
        for p in [&max_ok, &too_big, &after] {
            wire.extend_from_slice(&nfrp_common::vnet::encode_frame(p).unwrap());
        }

        let written = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut mock = MockTun {
            incoming: std::collections::VecDeque::new(),
            written: written.clone(),
        };
        // 缓冲开大一点，避免测试写入阻塞在与 relay 的握手上。
        let (mut peer, sock_rd) = tokio::io::duplex(512 * 1024);
        let task =
            tokio::spawn(async move { relay_io(sock_rd, tokio::io::sink(), &mut mock).await });

        peer.write_all(&wire).await.unwrap();
        drop(peer);

        let res = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("丢弃坏帧后 relay 仍应读到 EOF 并退出，不能被坏帧拖死")
            .expect("relay 任务不能 panic");
        assert!(
            res.is_ok(),
            "65536 字节的帧应被丢弃而不是让 relay 返回 Err：{:?}",
            res.err()
        );
        assert_eq!(
            *written.lock().unwrap(),
            vec![max_ok, after],
            "65535 应写入、65536 应被丢弃、后续 1400 字节包应继续写入"
        );
    }

    /// 回归（Round 21 extra x29-vnet）：两个 VNet relay 端点全双工批量互发时
    /// 不能死锁。
    ///
    /// 旧实现在 `select!` 分支体里直接 `write_all().await`：两端都把自己的
    /// socket 发送缓冲写满后，各自停在 `write_all` 上，谁也不再读 socket，于是
    /// 永远卡住（对端其实还在等我们读）。这里用小容量 duplex（1024 B）当"已满
    /// 的 TCP 缓冲"，两个 relay 各灌 100 个 1400 B 包；新实现必须让两个方向都
    /// 收完，旧实现会超时。
    #[tokio::test]
    async fn relay_全双工批量互发不会死锁() {
        const PACKET: usize = 1400;
        const FRAMES: usize = 100;

        let (a_sock, b_sock) = tokio::io::duplex(1024);
        let (a_rd, a_wr) = tokio::io::split(a_sock);
        let (b_rd, b_wr) = tokio::io::split(b_sock);

        let a_written = Arc::new(std::sync::Mutex::new(Vec::new()));
        let b_written = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut a_tun = MockTun {
            incoming: (0..FRAMES).map(|_| vec![0xAAu8; PACKET]).collect(),
            written: a_written.clone(),
        };
        let mut b_tun = MockTun {
            incoming: (0..FRAMES).map(|_| vec![0xBBu8; PACKET]).collect(),
            written: b_written.clone(),
        };

        let a_task = tokio::spawn(async move { relay_io(a_rd, a_wr, &mut a_tun).await });
        let b_task = tokio::spawn(async move { relay_io(b_rd, b_wr, &mut b_tun).await });

        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let a_n = a_written.lock().unwrap().len();
                let b_n = b_written.lock().unwrap().len();
                if a_n >= FRAMES && b_n >= FRAMES {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("全双工批量互发不应死锁（旧实现两端都会卡在 socket 的 write_all 上）");

        a_task.abort();
        b_task.abort();
        let _ = a_task.await;
        let _ = b_task.await;

        let a_written = a_written.lock().unwrap();
        assert_eq!(
            a_written.len(),
            FRAMES,
            "A 的 TUN 应收到 B 的全部 {FRAMES} 个包"
        );
        assert!(
            a_written
                .iter()
                .all(|p| p.len() == PACKET && p.iter().all(|&b| b == 0xBB)),
            "A 必须完整收到 B 的 0xBB 载荷，不能丢包或拆错帧"
        );
        let b_written = b_written.lock().unwrap();
        assert_eq!(
            b_written.len(),
            FRAMES,
            "B 的 TUN 应收到 A 的全部 {FRAMES} 个包"
        );
        assert!(
            b_written
                .iter()
                .all(|p| p.len() == PACKET && p.iter().all(|&b| b == 0xAA)),
            "B 必须完整收到 A 的 0xAA 载荷，不能丢包或拆错帧"
        );
    }

    /// 回归（Round 21 extra x29-vnet）：socket → TUN 因 TUN 写阻塞时，
    /// TUN → socket 方向仍必须能把包发出去（旧实现会一起卡死）。
    #[tokio::test]
    async fn relay_写_tun_阻塞时仍能转发_tun_到_socket() {
        // TUN 侧只有 64 B 容量：socket → TUN 的 1400 B 包写进去就会卡在
        // `tun.write_all` 上（此时测试故意不读 TUN）。
        let (mut tun, mut peer_tun) = tokio::io::duplex(64);
        let (sock, mut peer_sock) = tokio::io::duplex(64 * 1024);
        let (sock_rd, sock_wr) = tokio::io::split(sock);
        let task = tokio::spawn(async move { relay_io(sock_rd, sock_wr, &mut tun).await });

        // 先塞一个 socket → TUN 的帧，并等 relay 走到 `tun.write_all` 的 Pending。
        let blocked = nfrp_common::vnet::encode_frame(&[0x77u8; 1400]).unwrap();
        peer_sock.write_all(&blocked).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;

        // 此时 TUN → socket 方向仍必须能工作。
        let tun_pkt = vec![0x5Au8; 64];
        peer_tun.write_all(&tun_pkt).await.unwrap();

        let mut wire = vec![0u8; 4 + tun_pkt.len()];
        tokio::time::timeout(Duration::from_secs(2), peer_sock.read_exact(&mut wire))
            .await
            .expect("TUN 写阻塞时 TUN → socket 方向仍应把帧发出来")
            .unwrap();
        let got = nfrp_common::vnet::take_frame(&mut wire)
            .unwrap()
            .expect("应收到一个完整帧");
        assert_eq!(got, tun_pkt);

        task.abort();
        let _ = task.await;
    }

    /// 回归（Round 21 extra x29-vnet）：TUN → socket 因 socket 发送缓冲满而
    /// 阻塞在 `write_all` 时，socket → TUN 方向仍必须能继续把包写进 TUN。
    #[tokio::test]
    async fn relay_写_socket_阻塞时仍能转发_socket_到_tun() {
        // socket 侧只有 64 B 容量：TUN → socket 的一个 1400 B 包一写就满，
        // 对端不读时 relay 会卡在 `sock_wr.write_all` 上。
        let (sock, peer_sock) = tokio::io::duplex(64);
        let (mut tun, mut peer_tun) = tokio::io::duplex(64 * 1024);
        let (sock_rd, sock_wr) = tokio::io::split(sock);
        let task = tokio::spawn(async move { relay_io(sock_rd, sock_wr, &mut tun).await });

        // 先塞一个满 MTU 的 TUN 包，并等 relay 走到 `sock_wr.write_all` 的 Pending。
        peer_tun.write_all(&[0x33u8; 1400]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;

        // 此时 socket → TUN 方向仍必须能工作：对端发来的 1400 B 载荷要进 TUN。
        // 测试自己先不读 socket，所以对端的 write_all 必须放到独立任务里，
        // 否则它会和 relay 的写互相等待。
        let inbound = vec![0x77u8; 1400];
        let wire = nfrp_common::vnet::encode_frame(&inbound).unwrap();
        let writer = tokio::spawn(async move {
            let mut peer_sock = peer_sock;
            peer_sock.write_all(&wire).await.unwrap();
            // 保持连接打开，直到测试结束。
            peer_sock
        });

        let mut got = vec![0u8; inbound.len()];
        tokio::time::timeout(Duration::from_secs(2), peer_tun.read_exact(&mut got))
            .await
            .expect("socket 写阻塞时 socket → TUN 方向仍应把帧写进 TUN")
            .unwrap();
        assert_eq!(got, inbound);

        task.abort();
        let _ = task.await;
        writer.abort();
        let _ = writer.await;
    }

    /// 回归（Round 21 extra x29-vnet）：socket 写方向被对端不读卡住时，对端
    /// 半关闭（shutdown 写侧 → 本端读到 EOF）也必须能让 relay 及时退出，不能
    /// 因为等 `write_all` 而永远看不到 EOF。
    #[tokio::test]
    async fn relay_对端半关闭时写阻塞也能及时退出() {
        let (sock, mut peer_sock) = tokio::io::duplex(64);
        let (mut tun, mut peer_tun) = tokio::io::duplex(64 * 1024);
        let (sock_rd, sock_wr) = tokio::io::split(sock);
        let task = tokio::spawn(async move { relay_io(sock_rd, sock_wr, &mut tun).await });

        // 让 TUN → socket 方向写满 socket 缓冲并停在 write_all 上。
        peer_tun.write_all(&[0x44u8; 1400]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(!task.is_finished(), "大包应把 relay 卡在 socket 写方向上");

        // 半关闭对端的写侧：relay 的 sock_rd.read 会返回 0，此时即使
        // TUN → socket 的 write_all 仍 Pending，也必须及时以 Ok 退出。
        peer_sock.shutdown().await.unwrap();

        let res = tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("对端半关闭后 relay 必须及时退出，不能被 write_all 卡住")
            .expect("relay 任务不能 panic");
        assert!(res.is_ok(), "正常 EOF 应返回 Ok：{:?}", res.err());
        drop(peer_tun);
    }

    /// 最小 UDP DNS 应答器：任意 A 查询都回 127.0.0.1，AAAA 回空。
    async fn spawn_mock_dns_loopback() -> std::net::SocketAddr {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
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
                let mut pos = 12;
                while pos < query.len() && query[pos] != 0 {
                    pos += 1 + query[pos] as usize;
                }
                if pos + 5 > query.len() {
                    continue;
                }
                let qtype = u16::from_be_bytes([query[pos + 1], query[pos + 2]]);
                let question = &query[12..pos + 5];
                let answer = qtype == 1;
                let mut resp = Vec::new();
                resp.extend_from_slice(&query[..2]);
                resp.extend_from_slice(&0x8180u16.to_be_bytes());
                resp.extend_from_slice(&1u16.to_be_bytes());
                resp.extend_from_slice(&(if answer { 1u16 } else { 0u16 }).to_be_bytes());
                resp.extend_from_slice(&0u16.to_be_bytes());
                resp.extend_from_slice(&0u16.to_be_bytes());
                resp.extend_from_slice(question);
                if answer {
                    resp.extend_from_slice(&[0xC0, 0x0C]);
                    resp.extend_from_slice(&1u16.to_be_bytes());
                    resp.extend_from_slice(&1u16.to_be_bytes());
                    resp.extend_from_slice(&60u32.to_be_bytes());
                    resp.extend_from_slice(&4u16.to_be_bytes());
                    resp.extend_from_slice(&[127, 0, 0, 1]);
                }
                let _ = sock.send_to(&resp, peer).await;
            }
        });
        addr
    }

    /// 回归（Round 9）：VNet 的独立服务端连接原先用 `util::resolve_addr`
    /// （系统 DNS），`dnsServer` 不生效。现在必须经 `dnsServer` 解析并连上。
    #[tokio::test]
    async fn connect_vnet_server_使用_dns_server_解析并连接() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                drop(stream);
            }
        });
        let dns = spawn_mock_dns_loopback().await;
        let cfg = ClientConfig {
            dns_server: dns.to_string(),
            ..Default::default()
        };
        let stream = tokio::time::timeout(
            Duration::from_secs(3),
            connect_vnet_server(&cfg, &format!("vnet-dns-only.invalid:{}", live.port())),
        )
        .await
        .expect("VNet 解析不应超时")
        .expect("VNet 应能经 dnsServer 解析并连接");
        assert_eq!(stream.peer_addr().unwrap(), live);
    }

    /// 最小 UDP DNS 应答器：A 查询按顺序返回给定的全部 IPv4（AAAA 空）。
    async fn spawn_mock_dns_ipv4(a_records: &'static [&'static str]) -> std::net::SocketAddr {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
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
                let mut pos = 12;
                while pos < query.len() && query[pos] != 0 {
                    pos += 1 + query[pos] as usize;
                }
                if pos + 5 > query.len() {
                    continue;
                }
                let qtype = u16::from_be_bytes([query[pos + 1], query[pos + 2]]);
                let question = &query[12..pos + 5];
                let records: Vec<[u8; 4]> = if qtype == 1 {
                    a_records
                        .iter()
                        .map(|s| s.parse::<std::net::Ipv4Addr>().unwrap().octets())
                        .collect()
                } else {
                    Vec::new()
                };
                let mut resp = Vec::new();
                resp.extend_from_slice(&query[..2]);
                resp.extend_from_slice(&0x8180u16.to_be_bytes());
                resp.extend_from_slice(&1u16.to_be_bytes());
                resp.extend_from_slice(&(records.len() as u16).to_be_bytes());
                resp.extend_from_slice(&0u16.to_be_bytes());
                resp.extend_from_slice(&0u16.to_be_bytes());
                resp.extend_from_slice(question);
                for ip in records {
                    resp.extend_from_slice(&[0xC0, 0x0C]);
                    resp.extend_from_slice(&1u16.to_be_bytes());
                    resp.extend_from_slice(&1u16.to_be_bytes());
                    resp.extend_from_slice(&60u32.to_be_bytes());
                    resp.extend_from_slice(&4u16.to_be_bytes());
                    resp.extend_from_slice(&ip);
                }
                let _ = sock.send_to(&resp, peer).await;
            }
        });
        addr
    }

    /// Round 10：多地址里首个 A 黑洞时不能等 Windows 的 ~21 秒 SYN 超时。
    /// 必须错峰拨下一个地址，整组共享 `dialServerTimeout`；否则可达地址永远没
    /// 机会被尝试。此用例在旧实现下会在 3 秒预算内超时失败。
    #[tokio::test]
    async fn connect_vnet_server_首地址黑洞会回退到可达地址() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                drop(stream);
            }
        });
        // 10.255.255.1 在本机是黑洞地址（SYN 不返回）；127.0.0.1 可达。
        let dns = spawn_mock_dns_ipv4(&["10.255.255.1", "127.0.0.1"]).await;
        let cfg = ClientConfig {
            dns_server: dns.to_string(),
            dial_server_timeout: 2,
            ..Default::default()
        };
        let start = std::time::Instant::now();
        let stream = tokio::time::timeout(
            Duration::from_secs(3),
            connect_vnet_server(
                &cfg,
                &format!("vnet-blackhole-first.invalid:{}", live.port()),
            ),
        )
        .await
        .expect("黑洞首地址不能耗光 VNet 建连预算")
        .expect("应回退到第二个可达地址");
        assert_eq!(stream.peer_addr().unwrap(), live);
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "Happy Eyeballs 应在一个 dialServerTimeout 内连上：{:?}",
            start.elapsed()
        );
    }
}
