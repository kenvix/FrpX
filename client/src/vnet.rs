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

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use nfrp_common::auth::oidc::TokenSource;
use nfrp_common::config::ClientConfig;
use nfrp_common::vnet::{
    encode_frame, open_tun, read_json_line, take_frame, Subnet, Tun, VnetRegister,
    VnetRegisterResp, MAX_IP_PACKET,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::{debug, error, info, warn};

use crate::current_credential;

/// 虚拟网卡名模板。`%d` 交给内核挑号（`nfrp0`、`nfrp1`…），
/// 免得与用户自己建的 `tun0` 撞名。
const TUN_NAME: &str = "nfrp%d";

/// 注册响应的行上限。
const MAX_RESP_LINE: usize = 8 * 1024;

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
                if e.to_string().contains("TUN") && tun.is_none() {
                    return Err(e);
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
    let ip: std::net::Ipv4Addr = resp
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
            // Windows 的建卡/配地址会同步跑 PowerShell；别占住 Tokio worker。
            let dev = tokio::task::spawn_blocking(move || {
                open_tun(TUN_NAME, mtu, Some(&spec_for_open), None)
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
    // 与普通控制连接同一口径：`dialServerTimeout = 0` 表示不设总超时。
    let deadline = if cfg.dial_server_timeout == 0 {
        None
    } else {
        Some(tokio::time::Instant::now() + Duration::from_secs(cfg.dial_server_timeout))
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
/// 一个任务同时管两个方向（而不是各开一个）：TUN 的读写共用同一个 fd 与同一个
/// `AsyncFd`，分成两个任务就得拿锁，而"持锁等待可读"会把另一个方向的写
/// 一起卡住 —— 那正是最难查的一类问题。
async fn relay(stream: TcpStream, tun: &mut Tun) -> Result<()> {
    let (mut sock_rd, mut sock_wr) = stream.into_split();
    let mut tun_buf = vec![0u8; MAX_IP_PACKET];
    let mut sock_buf = vec![0u8; MAX_IP_PACKET];
    let mut pending: Vec<u8> = Vec::new();

    loop {
        tokio::select! {
            // 本机 → 虚拟网络
            n = tun.read(&mut tun_buf) => {
                let n = n.context("读 TUN 失败")?;
                if n == 0 {
                    anyhow::bail!("TUN 返回 0 字节（设备被删除？）");
                }
                let frame = encode_frame(&tun_buf[..n])?;
                sock_wr.write_all(&frame).await.context("写 VirtualNet socket 失败")?;
                sock_wr.flush().await.ok();
            }
            // 虚拟网络 → 本机
            n = sock_rd.read(&mut sock_buf) => {
                let n = n.context("读 VirtualNet socket 失败")?;
                if n == 0 {
                    // 正常 EOF（服务端重启 / 运维关闭）不是"连接失败"，不应
                    // 触发指数退避；回到 run 的 Ok 分支，按基础间隔重连。
                    info!("服务端关闭了 VirtualNet 连接");
                    return Ok(());
                }
                pending.extend_from_slice(&sock_buf[..n]);
                while let Some(pkt) = take_frame(&mut pending)? {
                    // 写进 TUN 就等于把包交给内核协议栈 —— 内核自己会做去重、
                    // 校验和检查、以及"这不是给我的包"的判断，我们不用管。
                    tun.write_all(&pkt).await.context("写 TUN 失败")?;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
