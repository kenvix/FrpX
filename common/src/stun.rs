//! 最小 STUN 客户端（RFC 5389 Binding Request），用于 xtcp 的 NAT 映射探测。
//!
//! # 用途
//!
//! 官方 frpc 在 xtcp 里先做 `nathole.Prepare([]string{natHoleStunServer}, opts)`：
//! 向 STUN 服务器发 Binding Request，拿到**自己的公网映射地址**
//! （`XOR-MAPPED-ADDRESS`），再把这个地址填进 `NatHoleVisitor.mapped_addrs`
//! 交给服务端做撮合。
//!
//! 没有它，客户端只能靠"服务端看到的源地址"猜映射 —— 在锥形 NAT 下够用，
//! 但在对称 NAT / 多出口时会给出错误地址，打洞必然失败。
//!
//! # 只做最小实现
//!
//! * 只支持 **UDP** 上的 Binding Request（RFC 5389）；
//! * 只解析 `XOR-MAPPED-ADDRESS`（0x0020）与 `MAPPED-ADDRESS`（0x0001，老 RFC 3489）；
//! * 不处理认证（`MESSAGE-INTEGRITY`）—— 公网 STUN 服务都不需要；
//! * 有超时与重试，不会卡住启动。
//!
//! 这样约 150 行、全部可单测，不引第三方 STUN 库。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use tokio::net::UdpSocket;
use tokio::time::Instant;

/// STUN magic cookie（RFC 5389 §6）。
const MAGIC_COOKIE: u32 = 0x2112_A442;
/// Binding Request 的 message type。
const BINDING_REQUEST: u16 = 0x0001;
/// Binding Response 的 message type。
const BINDING_RESPONSE: u16 = 0x0101;
/// Binding Error Response 的 message type（RFC 5389 §7.3.2；golib 的 `bindingError`）。
const BINDING_ERROR_RESPONSE: u16 = 0x0111;
/// XOR-MAPPED-ADDRESS 属性。
const ATTR_XOR_MAPPED: u16 = 0x0020;
/// 老式 MAPPED-ADDRESS 属性（RFC 3489）。
const ATTR_MAPPED: u16 = 0x0001;
/// RFC 5780 OTHER-ADDRESS：另一个 STUN 监听地址，用于第二映射分类。
const ATTR_OTHER: u16 = 0x802c;
/// 老式 RFC 3489 CHANGED-ADDRESS：很多公共 STUN 服务器（如 stun.easyvoip.com）
/// 只回这个属性、不回 RFC 5780 的 OTHER-ADDRESS；官方 golib 客户端把两者都当
/// "第二个探测地址"。nathole discover 依赖它拿到第二个映射做 NAT 分类。
const ATTR_CHANGED: u16 = 0x0005;
/// ERROR-CODE 属性（Binding Error Response 里带错误码）。
const ATTR_ERROR_CODE: u16 = 0x0009;

/// 单次探测（一个候选地址）的默认超时。
const TIMEOUT: Duration = Duration::from_secs(3);

/// [`probe_with_all`] 的默认总预算：一次地址族探测（DNS + 同族候选重试 +
/// OTHER-ADDRESS 跟随）最多花这么久。
///
/// 单个候选最多仍等 [`TIMEOUT`]；候选多时每个候选平分剩余预算，而不是
/// 各自再等一个完整 3s。官方 NatHole 的 IPv4→IPv6 回退由调用方用
/// [`probe_with_all_until`] 把两个地址族放进同一个更大的总预算。
pub const PROBE_WITH_ALL_BUDGET: Duration = Duration::from_secs(3);

/// 已有服务器成功之后，最多再等其它尚未完成的 DNS 多久。
///
/// 典型场景：第一台 STUN 健康、后面配置的 STUN DNS 黑洞。此前会先把所有
/// 服务器串行解析完（每次 5s），健康的第一台也被拖住；并发解析后，慢 DNS
/// 仍可能拖住「收集所有服务器映射」，这里给一个短宽限期，超时就用已经
/// 成功的映射返回，不再等满整个预算 / 5s DNS 超时。
const DNS_GRACE_AFTER_SUCCESS: Duration = Duration::from_millis(500);

/// 向 STUN 服务器探测本机的公网映射地址。
///
/// `server` 形如 `stun.example.com:3478` / `1.2.3.4:3478`。
/// 返回 `(映射到的地址, 该 STUN 服务器看到的本地出口地址)`。
///
/// 多个服务器时用 `,` 分隔，**逐个尝试**，第一个成功的就用它
/// （官方 `nathole.Prepare` 也是传一个列表逐个试）。
///
/// `dns_server` 是 frpc 的 `dnsServer`：解析 STUN 主机名时走它；留空沿用
/// 系统 resolver。
pub async fn probe(servers: &str, dns_server: &str) -> Result<SocketAddr> {
    let list: Vec<&str> = servers
        .split(',')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    if list.is_empty() {
        bail!("没有配置 STUN 服务器");
    }

    let mut last_err = None;
    for s in list {
        match probe_one(s, dns_server).await {
            Ok(addr) => return Ok(addr),
            Err(e) => last_err = Some(format!("{s}: {e:#}")),
        }
    }
    Err(anyhow!(
        "所有 STUN 服务器都探测失败：{}",
        last_err.unwrap_or_else(|| "（无）".into())
    ))
}

/// 用调用方提供的 UDP socket 做 STUN 探测（保持本地端口不变，供官方
/// NatHole 的 `Prepare`/后续打洞复用同一个 NAT 映射）。
///
/// socket 的地址族是固定的：会解析出全部 A/AAAA 答案，只尝试与 `sock`
/// 同族的候选（`0.0.0.0:0` 只能发 IPv4，`[::]:0` 只能发 IPv6）。
pub async fn probe_with(sock: &UdpSocket, servers: &str, dns_server: &str) -> Result<SocketAddr> {
    let list: Vec<&str> = servers
        .split(',')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    if list.is_empty() {
        bail!("没有配置 STUN 服务器");
    }
    let mut last_err = None;
    for server in list {
        let candidates = match resolve_candidates_for_socket(sock, server, dns_server).await {
            Ok(c) => c,
            Err(e) => {
                last_err = Some(format!("{server}: {e:#}"));
                continue;
            }
        };
        let mut server_err = None;
        for dst in candidates {
            match probe_once(sock, dst).await {
                Ok((mapped, _)) => return Ok(mapped),
                Err(e) => server_err = Some(format!("{server}: {e:#}")),
            }
        }
        last_err = server_err.or(last_err);
    }
    Err(anyhow!(
        "所有 STUN 服务器都探测失败：{}",
        last_err.unwrap_or_else(|| "（无）".into())
    ))
}

/// 只保留与本地 socket 地址族一致的候选，并保持解析结果中的相对顺序。
///
/// 一个 UDP socket 只能向同地址族的目标发包：`0.0.0.0:0` 绑定的 socket
/// 向 IPv6 地址 `send_to` 会得到 `EAFNOSUPPORT` / Windows `WSAEAFNOSUPPORT`
/// （os error 10047）。所以必须按 socket 地址族筛选候选，而不是取第一个 DNS 答案。
fn same_family_candidates(addrs: &[SocketAddr], ipv4: bool) -> Vec<SocketAddr> {
    addrs
        .iter()
        .copied()
        .filter(|a| a.is_ipv4() == ipv4)
        .collect()
}

/// 解析 `server` 的全部 A/AAAA 答案，并只保留与 `sock` 同地址族的候选。
///
/// 双栈域名（如 `localhost` 返回 `[::1, 127.0.0.1]`）必须按 socket 的地址族
/// 选路；同族有多个答案时全部保留，由调用方逐个尝试（首个黑洞时仍可回退）。
async fn resolve_candidates_for_socket(
    sock: &UdpSocket,
    server: &str,
    dns_server: &str,
) -> Result<Vec<SocketAddr>> {
    let ipv4 = sock
        .local_addr()
        .context("读取 STUN 本地 socket 地址失败")?
        .is_ipv4();
    let all = crate::dns::resolve_all_with(dns_server, server)
        .await
        .with_context(|| format!("解析 STUN 服务器地址 {server} 失败"))?;
    if all.is_empty() {
        bail!("DNS 没有解析出 STUN 服务器 {server} 的任何地址");
    }
    let candidates = same_family_candidates(&all, ipv4);
    if candidates.is_empty() {
        bail!(
            "STUN 服务器 {server} 解析出的 {} 个地址都与本地 {} socket 不同地址族",
            all.len(),
            if ipv4 { "IPv4" } else { "IPv6" }
        );
    }
    Ok(candidates)
}

async fn probe_once(sock: &UdpSocket, dst: SocketAddr) -> Result<(SocketAddr, Option<SocketAddr>)> {
    probe_once_within(sock, dst, TIMEOUT).await
}

/// 同 [`probe_once`]，但单次等待受 `timeout` 约束（由调用方按剩余预算分配）。
async fn probe_once_within(
    sock: &UdpSocket,
    dst: SocketAddr,
    timeout: Duration,
) -> Result<(SocketAddr, Option<SocketAddr>)> {
    let mut txn = [0u8; 12];
    aws_lc_rs::rand::SecureRandom::fill(&aws_lc_rs::rand::SystemRandom::new(), &mut txn)
        .expect("系统随机数不可用");
    sock.send_to(&build_binding_request(&txn), dst)
        .await
        .with_context(|| format!("向 STUN {dst} 发送 Binding Request 失败"))?;

    // 一次探测只用一个绝对 deadline：持续到来的无关/过期数据报不能把等待
    // 时间无限延长。旧实现只 `recv_from` 一次，任何先到的旧事务应答或杂包
    // 都会直接变成这个候选的 Err，当前事务的真实应答随后到达也被丢掉。
    let deadline = Instant::now() + timeout;
    let mut buf = vec![0u8; 1500];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            bail!("等 STUN {dst} 应答超时（{timeout:?}）");
        }
        let (n, from) = match tokio::time::timeout(remaining, sock.recv_from(&mut buf)).await {
            Err(_) => bail!("等 STUN {dst} 应答超时（{timeout:?}）"),
            Ok(Err(e)) => {
                return Err(e).with_context(|| format!("从 STUN {dst} 收应答失败"));
            }
            Ok(Ok(v)) => v,
        };
        // 来源不符、旧事务 ID、非 Binding 应答、cookie 错误、头部过短/
        // 畸形：都只说明它不是本次事务的应答，丢掉继续等（golib
        // `Client.Do` 的 "Unrelated datagrams are discarded"）。
        if !same_peer(from, dst) {
            continue;
        }
        match correlate_binding_reply(&buf[..n], &txn) {
            None => continue,
            // 已确认是本次事务的应答：解析错误 / Binding 错误应答都立即
            // 作为这个候选的真实失败返回，而不是当噪声忽略。
            Some(result) => return result,
        }
    }
}

/// 两个 UDP 对端是否同一地址（只比 IP + 端口；IPv6 scope id 是本地选路
/// 信息，`recv_from` 回填的值与解析出的目标不一定相同，不参与比较）。
/// 目标写成未指定地址（`0.0.0.0` / `::`）时按同端口放行——本机 mock 绑定
/// 通配地址时，`recv_from` 回填的是实际接口地址而不是通配地址。
fn same_peer(a: SocketAddr, b: SocketAddr) -> bool {
    a.port() == b.port() && (a.ip() == b.ip() || a.ip().is_unspecified() || b.ip().is_unspecified())
}

/// 报文是否与本次 STUN 事务关联；关联时返回解析结果。
///
/// 对齐 golib `BindingTransaction.Process` 的 `isCorrelatedResponse`：长度
/// 足够、message type 是 Binding 成功/错误应答、magic cookie 与 96 位事务 ID
/// 均匹配才算关联；否则视为过期/无关数据报（`None`），调用方应继续等待。
/// 关联后的解析错误、Binding 错误应答都是本次事务的真实结果，由 `Some(Err)`
/// 返回给调用方。
fn correlate_binding_reply(
    buf: &[u8],
    txn: &[u8; 12],
) -> Option<Result<(SocketAddr, Option<SocketAddr>)>> {
    if buf.len() < 20 {
        return None;
    }
    let mtype = u16::from_be_bytes([buf[0], buf[1]]);
    if mtype != BINDING_RESPONSE && mtype != BINDING_ERROR_RESPONSE {
        return None;
    }
    let cookie = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    if cookie != MAGIC_COOKIE {
        return None;
    }
    if &buf[8..20] != txn {
        return None;
    }
    if mtype == BINDING_ERROR_RESPONSE {
        let code = binding_error_code(buf)
            .map(|c| format!("，ERROR-CODE={c}"))
            .unwrap_or_default();
        return Some(Err(anyhow!(
            "STUN 服务器返回 Binding 错误应答（type {mtype:#06x}{code}）"
        )));
    }
    Some(parse_binding_response_parts(buf, txn))
}

/// 从 Binding Error Response 的 ERROR-CODE 属性解出 `class * 100 + number`。
fn binding_error_code(buf: &[u8]) -> Option<u16> {
    let len = usize::from(u16::from_be_bytes([buf[2], buf[3]]));
    let end = 20usize.checked_add(len)?;
    if end > buf.len() {
        return None;
    }
    let mut pos = 20usize;
    while pos + 4 <= end {
        let atype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let alen = usize::from(u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]));
        pos += 4;
        if pos + alen > end {
            return None;
        }
        if atype == ATTR_ERROR_CODE && alen >= 4 {
            let class = buf[pos + 2] & 0x07;
            let number = buf[pos + 3];
            return Some(u16::from(class) * 100 + u16::from(number));
        }
        pos += (alen + 3) & !3;
    }
    None
}

/// 像官方 `nathole.Discover` 一样：用同一个 socket 探测所有 STUN 服务器，
/// 并跟随 OTHER-ADDRESS 获取第二个映射地址（用于 HardNAT 分类）。
///
/// 与 [`probe_with`] 一样按 `sock` 的地址族筛选每个服务器的全部解析结果，
/// 并逐个尝试同族候选；这样 IPv6 在前的双栈域名不会在 IPv4 socket 上报 10047。
///
/// 整个探测受 [`PROBE_WITH_ALL_BUDGET`] 约束；需要和调用方的其它步骤共享
/// 预算时用 [`probe_with_all_until`]。
pub async fn probe_with_all(
    sock: &UdpSocket,
    servers: &str,
    dns_server: &str,
) -> Result<Vec<SocketAddr>> {
    probe_with_all_until(
        sock,
        servers,
        dns_server,
        Instant::now() + PROBE_WITH_ALL_BUDGET,
    )
    .await
}

/// 与 [`probe_with_all`] 相同，但整个探测（所有服务器的 DNS 解析、同族候选
/// 重试、OTHER-ADDRESS 跟随）共用一个绝对 `deadline`，到点即停。
///
/// 实现要点：
///
/// * 每台 STUN 服务器的 DNS 解析**并发**启动（各用独立 UDP socket），慢解析
///   不会挡在已就绪的其它服务器前面，也不会再出现「先串行等完所有 5s DNS
///   才发第一个 Binding Request」；
/// * 探测按配置顺序进行。第 i 台服务器最多使用「剩余预算 / 尚未处理的服务器
///   数」，同族候选之间再平分这份切片——第一个静默 A 记录不会吃掉整个窗口，
///   后面的活候选与 IPv6 回退才来得及；
/// * 一旦某台服务器成功，等其它尚未完成的 DNS 最多
///   [`DNS_GRACE_AFTER_SUCCESS`]：正常服务器还来得及贡献第二个映射，黑洞
///   DNS 则不再拖住已有结果。
pub async fn probe_with_all_until(
    sock: &UdpSocket,
    servers: &str,
    dns_server: &str,
    deadline: Instant,
) -> Result<Vec<SocketAddr>> {
    let list: Vec<&str> = servers
        .split(',')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    if list.is_empty() {
        bail!("没有配置 STUN 服务器");
    }
    let ipv4 = sock
        .local_addr()
        .context("读取 STUN 本地 socket 地址失败")?
        .is_ipv4();

    // 所有服务器的 DNS 解析并发启动：每个任务各自 `resolve_all_with`
    //（自定义 DNS 每次查询用独立 socket），互不阻塞。结果按配置顺序消费，
    // 所以最终映射地址的顺序与旧实现一致。
    let mut resolutions: Vec<tokio::task::JoinHandle<Result<Vec<SocketAddr>>>> = list
        .iter()
        .map(|server| {
            let server = server.to_string();
            let dns_server = dns_server.to_string();
            tokio::spawn(async move { crate::dns::resolve_all_with(&dns_server, &server).await })
        })
        .collect();

    let mut out = Vec::new();
    let mut last_err: Option<String> = None;
    let mut first_success: Option<Instant> = None;

    for (idx, server) in list.iter().enumerate() {
        let now = Instant::now();
        let remaining = deadline.saturating_duration_since(now);
        let servers_left = (list.len() - idx) as u32;
        // 这台服务器（含 DNS 等待 + 候选探测 + OTHER）最多能用剩余预算的
        // 1/剩余服务器数；最后一台可以用到 deadline。
        let slot_deadline = now + remaining / servers_left;

        let handle = &mut resolutions[idx];
        // 已经成功过：尚未完成的 DNS 最多再等一个 grace；已解析好的直接探测。
        let waiting_deadline = match first_success {
            Some(at) if !handle.is_finished() => slot_deadline.min(at + DNS_GRACE_AFTER_SUCCESS),
            _ => slot_deadline,
        };
        if !handle.is_finished() && waiting_deadline <= Instant::now() {
            handle.abort();
            last_err = Some(format!("{server}: STUN DNS 解析超出总预算，已放弃"));
            continue;
        }
        let resolved = match tokio::time::timeout_at(waiting_deadline, &mut *handle).await {
            Ok(Ok(Ok(addrs))) => addrs,
            Ok(Ok(Err(e))) => {
                last_err = Some(format!("{server}: 解析 STUN 服务器地址失败：{e:#}"));
                continue;
            }
            Ok(Err(e)) => {
                last_err = Some(format!("{server}: STUN DNS 解析任务失败：{e}"));
                continue;
            }
            Err(_) => {
                handle.abort();
                last_err = Some(format!(
                    "{server}: 等待 STUN DNS 解析超时（总预算内未完成）"
                ));
                continue;
            }
        };
        if resolved.is_empty() {
            last_err = Some(format!("{server}: DNS 没有解析出 STUN 服务器的任何地址"));
            continue;
        }
        let candidates = same_family_candidates(&resolved, ipv4);
        if candidates.is_empty() {
            last_err = Some(format!(
                "{server}: 解析出的 {} 个地址都与本地 {} socket 不同地址族",
                resolved.len(),
                if ipv4 { "IPv4" } else { "IPv6" }
            ));
            continue;
        }
        match probe_candidates_until(sock, ipv4, server, &candidates, slot_deadline).await {
            Ok(mapped) => {
                for addr in mapped {
                    if !out.contains(&addr) {
                        out.push(addr);
                    }
                }
                first_success.get_or_insert_with(Instant::now);
            }
            Err(e) => last_err = Some(format!("{e:#}")),
        }
    }

    // 还没跑完的 DNS 任务（宽限期 / 预算到点后放弃的）一并取消，不留给后台。
    for handle in &resolutions {
        handle.abort();
    }

    if out.is_empty() {
        bail!(
            "所有 STUN 服务器都探测失败（或 STUN 探测总预算已用尽）：{}",
            last_err.unwrap_or_else(|| "（无）".into())
        );
    }
    Ok(out)
}

/// 用同一个 socket 依次探测同一台服务器的同族候选，全部等待都不超过 `deadline`。
///
/// 候选之间**平分**剩余预算（每个候选最多 [`TIMEOUT`]），避免一个静默地址
/// 吃掉整份预算。某个候选成功后，若响应带同族 OTHER-ADDRESS 再跟随探测一次
/// （也受 `deadline` 约束）；返回该服务器收集到的全部映射地址。
async fn probe_candidates_until(
    sock: &UdpSocket,
    ipv4: bool,
    server: &str,
    candidates: &[SocketAddr],
    deadline: Instant,
) -> Result<Vec<SocketAddr>> {
    let total = candidates.len();
    let mut last_err = None;
    for (idx, dst) in candidates.iter().enumerate() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            last_err = Some(anyhow!(
                "STUN 探测总预算已用尽（{server} 还有 {} 个候选未尝试）",
                total - idx
            ));
            break;
        }
        let candidates_left = (total - idx) as u32;
        let timeout = (remaining / candidates_left).min(TIMEOUT);
        match probe_once_within(sock, *dst, timeout).await {
            Ok((mapped, other)) => {
                let mut out = vec![mapped];
                // OTHER-ADDRESS 也必须在同一个 socket 的地址族内；跨族地址在
                // IPv4 socket 上同样会 send_to 失败，直接忽略即可。
                if let Some(other) = other {
                    if other.is_ipv4() == ipv4 {
                        let remain_other = deadline.saturating_duration_since(Instant::now());
                        if !remain_other.is_zero() {
                            if let Ok((m2, _)) =
                                probe_once_within(sock, other, remain_other.min(TIMEOUT)).await
                            {
                                if !out.contains(&m2) {
                                    out.push(m2);
                                }
                            }
                        }
                    }
                }
                return Ok(out);
            }
            Err(e) => last_err = Some(anyhow!("{e:#}")),
        }
    }
    Err(last_err
        .unwrap_or_else(|| anyhow!("没有可用的候选地址"))
        .context(format!("STUN 服务器 {server} 的全部候选地址都探测失败")))
}

/// 对已经解析出的候选列表做探测（[`probe_with_all`] 的筛选/重试核心）。
///
/// 每项是 `(原始服务器字符串, 解析出的全部地址)`；只尝试与 `sock` 同地址族的
/// 候选，同族候选全部失败时才换下一个服务器。把解析与探测拆开也便于测试
/// 构造 IPv6 在前的解析结果（模拟系统 resolver 的 getaddrinfo 顺序）。
#[cfg(test)]
async fn probe_with_all_resolved(
    sock: &UdpSocket,
    servers: &[(String, Vec<SocketAddr>)],
) -> Result<Vec<SocketAddr>> {
    probe_with_all_resolved_until(sock, servers, Instant::now() + PROBE_WITH_ALL_BUDGET).await
}

#[cfg(test)]
async fn probe_with_all_resolved_until(
    sock: &UdpSocket,
    servers: &[(String, Vec<SocketAddr>)],
    deadline: Instant,
) -> Result<Vec<SocketAddr>> {
    let ipv4 = sock
        .local_addr()
        .context("读取 STUN 本地 socket 地址失败")?
        .is_ipv4();
    let mut out = Vec::new();
    let mut last_err = None;
    let total = servers.len();
    for (idx, (server, all)) in servers.iter().enumerate() {
        let now = Instant::now();
        let remaining = deadline.saturating_duration_since(now);
        let slot_deadline = now + remaining / ((total - idx) as u32).max(1);
        let candidates = same_family_candidates(all, ipv4);
        if candidates.is_empty() {
            last_err = Some(format!(
                "{server}: 解析出的 {} 个地址都与本地 {} socket 不同地址族",
                all.len(),
                if ipv4 { "IPv4" } else { "IPv6" }
            ));
            continue;
        }
        match probe_candidates_until(sock, ipv4, server, &candidates, slot_deadline).await {
            Ok(mapped) => {
                for addr in mapped {
                    if !out.contains(&addr) {
                        out.push(addr);
                    }
                }
            }
            Err(e) => last_err = Some(format!("{e:#}")),
        }
    }
    if out.is_empty() {
        bail!(
            "所有 STUN 服务器都探测失败：{}",
            last_err.unwrap_or_else(|| "（无）".into())
        );
    }
    Ok(out)
}

async fn probe_one(server: &str, dns_server: &str) -> Result<SocketAddr> {
    let candidates = crate::dns::resolve_all_with(dns_server, server)
        .await
        .with_context(|| format!("解析 STUN 服务器地址 {server} 失败"))?;
    if candidates.is_empty() {
        bail!("DNS 没有解析出 STUN 服务器 {server} 的任何地址");
    }
    let mut last_err = None;
    for dst in candidates {
        let sock = match UdpSocket::bind(if dst.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).await {
            Ok(sock) => sock,
            Err(e) => {
                last_err = Some(anyhow!("绑定本地 UDP 端口失败（STUN {dst}）：{e}"));
                continue;
            }
        };
        match probe_once(&sock, dst).await {
            Ok((mapped, _)) => return Ok(mapped),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow!("STUN 服务器 {server} 没有可用的候选地址")))
        .with_context(|| format!("STUN 服务器 {server} 的全部候选地址都探测失败"))
}

/// 拼一个 Binding Request。
fn build_binding_request(txn: &[u8; 12]) -> Vec<u8> {
    let mut buf = Vec::with_capacity(20);
    buf.extend_from_slice(&BINDING_REQUEST.to_be_bytes()); // type
    buf.extend_from_slice(&0u16.to_be_bytes()); // length（无属性）
    buf.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
    buf.extend_from_slice(txn);
    buf
}

/// 解析 Binding Response，取出映射地址（单测使用的简化包装）。
#[cfg(test)]
fn parse_binding_response(buf: &[u8], txn: &[u8; 12]) -> Result<SocketAddr> {
    parse_binding_response_parts(buf, txn).map(|(m, _)| m)
}

fn parse_binding_response_parts(
    buf: &[u8],
    txn: &[u8; 12],
) -> Result<(SocketAddr, Option<SocketAddr>)> {
    if buf.len() < 20 {
        bail!("STUN 应答太短（{} 字节）", buf.len());
    }
    let mtype = u16::from_be_bytes([buf[0], buf[1]]);
    if mtype != BINDING_RESPONSE {
        bail!("不是 Binding Response（type {mtype:#06x}）");
    }
    let len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    let cookie = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
    if cookie != MAGIC_COOKIE {
        bail!("STUN magic cookie 不对（{cookie:#010x}）—— 对端不是 RFC 5389 服务器");
    }
    if &buf[8..20] != txn {
        bail!("STUN 事务 ID 不匹配");
    }
    if 20 + len > buf.len() {
        bail!("STUN 应答长度字段（{len}）超过实际数据");
    }

    let end = 20 + len;
    let mut pos = 20;
    let mut fallback: Option<SocketAddr> = None;
    let mut mapped: Option<SocketAddr> = None;
    let mut other: Option<SocketAddr> = None;
    while pos + 4 <= end {
        let atype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let alen = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]) as usize;
        pos += 4;
        if pos + alen > end {
            bail!("STUN 属性长度越界");
        }
        let data = &buf[pos..pos + alen];
        // 属性按 4 字节对齐
        pos += (alen + 3) & !3;

        if atype == ATTR_XOR_MAPPED {
            if let Some(a) = parse_addr_attr(data, Some(txn)) {
                if mapped.is_none() {
                    mapped = Some(a);
                }
            }
        } else if atype == ATTR_MAPPED && fallback.is_none() {
            fallback = parse_addr_attr(data, None);
        } else if atype == ATTR_OTHER {
            other = parse_addr_attr(data, None);
        } else if atype == ATTR_CHANGED && other.is_none() {
            // 无 OTHER-ADDRESS 时回退到 RFC 3489 CHANGED-ADDRESS；官方
            // `nathole.Discover` 对这两类应答都能跟随第二个地址。
            other = parse_addr_attr(data, None);
        }
    }

    let mapped = mapped
        .or(fallback)
        .ok_or_else(|| anyhow!("STUN 应答里没有 MAPPED-ADDRESS 属性"))?;
    Ok((mapped, other))
}

/// 解析地址属性：`0x00 | family | port | addr`。
///
/// `xor` 为 `Some(txn)` 时按 RFC 5389 解 XOR（端口与 cookie 高 16 位异或，
/// IPv4 与 cookie 异或、IPv6 与 cookie‖txn 异或）。
fn parse_addr_attr(data: &[u8], xor: Option<&[u8; 12]>) -> Option<SocketAddr> {
    if data.len() < 4 {
        return None;
    }
    let family = data[1];
    let mut port = u16::from_be_bytes([data[2], data[3]]);

    if xor.is_some() {
        port ^= (MAGIC_COOKIE >> 16) as u16;
    }

    match family {
        0x01 => {
            if data.len() < 8 {
                return None;
            }
            let mut oct = [data[4], data[5], data[6], data[7]];
            if let Some(_t) = xor {
                let c = MAGIC_COOKIE.to_be_bytes();
                for i in 0..4 {
                    oct[i] ^= c[i];
                }
            }
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(oct)), port))
        }
        0x02 => {
            if data.len() < 20 {
                return None;
            }
            let mut oct = [0u8; 16];
            oct.copy_from_slice(&data[4..20]);
            if let Some(txn) = xor {
                let c = MAGIC_COOKIE.to_be_bytes();
                for i in 0..4 {
                    oct[i] ^= c[i];
                }
                for i in 0..12 {
                    oct[4 + i] ^= txn[i];
                }
            }
            Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(oct)), port))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn 请求报文格式正确() {
        let txn = [1u8; 12];
        let r = build_binding_request(&txn);
        assert_eq!(r.len(), 20);
        assert_eq!(&r[0..2], &[0x00, 0x01], "Binding Request");
        assert_eq!(&r[2..4], &[0, 0], "无属性");
        assert_eq!(&r[4..8], &MAGIC_COOKIE.to_be_bytes());
        assert_eq!(&r[8..20], &txn);
    }

    /// 手工造一份带 XOR-MAPPED-ADDRESS 的应答，验证解析。
    #[test]
    fn 解析_xor_mapped_ipv4() {
        let txn = [0xABu8; 12];
        let ip = Ipv4Addr::new(203, 0, 113, 7);
        let port = 54321u16;

        // 按 RFC 5389 做 XOR 编码
        let c = MAGIC_COOKIE.to_be_bytes();
        let mut enc_ip = ip.octets();
        for i in 0..4 {
            enc_ip[i] ^= c[i];
        }
        let enc_port = port ^ ((MAGIC_COOKIE >> 16) as u16);

        let mut attr = vec![0x00u8, 0x01]; // reserved + family IPv4
        attr.extend_from_slice(&enc_port.to_be_bytes());
        attr.extend_from_slice(&enc_ip);

        let mut resp = Vec::new();
        resp.extend_from_slice(&BINDING_RESPONSE.to_be_bytes());
        resp.extend_from_slice(&((attr.len() + 4) as u16).to_be_bytes());
        resp.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
        resp.extend_from_slice(&txn);
        resp.extend_from_slice(&ATTR_XOR_MAPPED.to_be_bytes());
        resp.extend_from_slice(&(attr.len() as u16).to_be_bytes());
        resp.extend_from_slice(&attr);

        let got = parse_binding_response(&resp, &txn).unwrap();
        assert_eq!(got, SocketAddr::new(IpAddr::V4(ip), port));
    }

    /// 事务 ID 不匹配必须拒（否则会被无关应答污染）。
    #[test]
    fn 事务_id_不匹配要拒() {
        let txn = [0xABu8; 12];
        let mut resp = vec![0x01, 0x01, 0x00, 0x00];
        resp.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
        resp.extend_from_slice(&[0xCD; 12]);
        assert!(parse_binding_response(&resp, &txn).is_err());
    }

    /// 不是 RFC 5389（没有 magic cookie）也要明确报错。
    #[test]
    fn 没有_magic_cookie_要报错() {
        let txn = [1u8; 12];
        let mut resp = vec![0x01, 0x01, 0x00, 0x00, 0, 0, 0, 0];
        resp.extend_from_slice(&txn);
        let e = parse_binding_response(&resp, &txn).unwrap_err();
        assert!(format!("{e:#}").contains("magic cookie"), "{e:#}");
    }

    /// 老式（RFC 3489）MAPPED-ADDRESS 也要认，作为兜底。
    #[test]
    fn 兼容老式_mapped_address() {
        let txn = [2u8; 12];
        let mut attr = vec![0x00u8, 0x01];
        attr.extend_from_slice(&8080u16.to_be_bytes());
        attr.extend_from_slice(&[10, 1, 2, 3]);

        let mut resp = Vec::new();
        resp.extend_from_slice(&BINDING_RESPONSE.to_be_bytes());
        resp.extend_from_slice(&((attr.len() + 4) as u16).to_be_bytes());
        resp.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
        resp.extend_from_slice(&txn);
        resp.extend_from_slice(&ATTR_MAPPED.to_be_bytes());
        resp.extend_from_slice(&(attr.len() as u16).to_be_bytes());
        resp.extend_from_slice(&attr);

        let got = parse_binding_response(&resp, &txn).unwrap();
        assert_eq!(got.port(), 8080);
    }

    /// 老式 RFC 3489 应答通常没有 OTHER-ADDRESS，只有 CHANGED-ADDRESS。
    /// `nathole.Discover` 必须把它当作第二个映射探测地址（公共 STUN 实测：
    /// stun.easyvoip.com 只回 MAPPED + SOURCE + CHANGED）。
    #[test]
    fn 兼容老式_changed_address_作为第二个映射地址() {
        let txn = [3u8; 12];
        let changed: SocketAddr = "203.0.113.9:3479".parse().unwrap();

        let mut mapped_attr = vec![0x00u8, 0x01];
        mapped_attr.extend_from_slice(&5000u16.to_be_bytes());
        mapped_attr.extend_from_slice(&[10, 1, 2, 3]);
        let mut changed_attr = vec![0x00u8, 0x01];
        changed_attr.extend_from_slice(&changed.port().to_be_bytes());
        if let IpAddr::V4(v4) = changed.ip() {
            changed_attr.extend_from_slice(&v4.octets());
        }

        let body_len = (mapped_attr.len() + 4 + changed_attr.len() + 4) as u16;
        let mut resp = Vec::new();
        resp.extend_from_slice(&BINDING_RESPONSE.to_be_bytes());
        resp.extend_from_slice(&body_len.to_be_bytes());
        resp.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
        resp.extend_from_slice(&txn);
        resp.extend_from_slice(&ATTR_MAPPED.to_be_bytes());
        resp.extend_from_slice(&(mapped_attr.len() as u16).to_be_bytes());
        resp.extend_from_slice(&mapped_attr);
        resp.extend_from_slice(&ATTR_CHANGED.to_be_bytes());
        resp.extend_from_slice(&(changed_attr.len() as u16).to_be_bytes());
        resp.extend_from_slice(&changed_attr);

        let (mapped, other) = parse_binding_response_parts(&resp, &txn).unwrap();
        assert_eq!(mapped.port(), 5000);
        assert_eq!(other, Some(changed), "CHANGED-ADDRESS 要作为跟随地址");
    }

    #[tokio::test]
    async fn 空服务器列表要报错() {
        let e = probe("  ,  ", "").await.unwrap_err();
        assert!(format!("{e:#}").contains("STUN"), "{e:#}");
    }

    /// 最小 UDP DNS 应答器：A 查询返回 `a_records`，AAAA 查询返回 `aaaa_records`。
    async fn spawn_mock_dns(
        a_records: &'static [&'static str],
        aaaa_records: &'static [&'static str],
    ) -> SocketAddr {
        spawn_mock_dns_dropping(a_records, aaaa_records, None).await
    }

    /// 同 [`spawn_mock_dns`]，但查询名（忽略末尾根点）等于 `drop_name` 时
    /// 直接丢弃、不应答，用来模拟 DNS 黑洞（自定义 DNS 要等满 5s 才超时）。
    async fn spawn_mock_dns_dropping(
        a_records: &'static [&'static str],
        aaaa_records: &'static [&'static str],
        drop_name: Option<&'static str>,
    ) -> SocketAddr {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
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
                let mut labels: Vec<String> = Vec::new();
                let mut pos = 12;
                while pos < query.len() && query[pos] != 0 {
                    let len = query[pos] as usize;
                    if pos + 1 + len > query.len() {
                        break;
                    }
                    labels
                        .push(String::from_utf8_lossy(&query[pos + 1..pos + 1 + len]).into_owned());
                    pos += 1 + len;
                }
                if pos + 5 > query.len() {
                    continue;
                }
                let qname = labels.join(".");
                if drop_name.is_some_and(|name| name.eq_ignore_ascii_case(&qname)) {
                    continue;
                }
                let qtype = u16::from_be_bytes([query[pos + 1], query[pos + 2]]);
                let question = &query[12..pos + 5];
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
                resp.extend_from_slice(&query[..2]);
                resp.extend_from_slice(&0x8180u16.to_be_bytes());
                resp.extend_from_slice(&1u16.to_be_bytes());
                resp.extend_from_slice(&(records.len() as u16).to_be_bytes());
                resp.extend_from_slice(&0u16.to_be_bytes());
                resp.extend_from_slice(&0u16.to_be_bytes());
                resp.extend_from_slice(question);
                for rdata in records {
                    resp.extend_from_slice(&[0xC0, 0x0C]);
                    resp.extend_from_slice(&qtype.to_be_bytes());
                    resp.extend_from_slice(&1u16.to_be_bytes());
                    resp.extend_from_slice(&60u32.to_be_bytes());
                    resp.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
                    resp.extend_from_slice(&rdata);
                }
                let _ = sock.send_to(&resp, peer).await;
            }
        });
        addr
    }

    /// A 查询返回 `a_records`，AAAA 返回空。
    async fn spawn_mock_dns_a(a_records: &'static [&'static str]) -> SocketAddr {
        spawn_mock_dns(a_records, &[]).await
    }

    /// 造一份带 XOR-MAPPED-ADDRESS 的 Binding Response。
    fn xor_mapped_response(txn: &[u8; 12], mapped: SocketAddr) -> Vec<u8> {
        let c = MAGIC_COOKIE.to_be_bytes();
        let mut attr = vec![0x00u8, if mapped.is_ipv4() { 0x01 } else { 0x02 }];
        let enc_port = mapped.port() ^ ((MAGIC_COOKIE >> 16) as u16);
        attr.extend_from_slice(&enc_port.to_be_bytes());
        match mapped.ip() {
            IpAddr::V4(ip) => {
                let mut oct = ip.octets();
                for i in 0..4 {
                    oct[i] ^= c[i];
                }
                attr.extend_from_slice(&oct);
            }
            IpAddr::V6(ip) => {
                let mut oct = ip.octets();
                for i in 0..4 {
                    oct[i] ^= c[i];
                }
                for i in 0..12 {
                    oct[4 + i] ^= txn[i];
                }
                attr.extend_from_slice(&oct);
            }
        }
        let mut resp = Vec::new();
        resp.extend_from_slice(&BINDING_RESPONSE.to_be_bytes());
        resp.extend_from_slice(&((attr.len() + 4) as u16).to_be_bytes());
        resp.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
        resp.extend_from_slice(txn);
        resp.extend_from_slice(&ATTR_XOR_MAPPED.to_be_bytes());
        resp.extend_from_slice(&(attr.len() as u16).to_be_bytes());
        resp.extend_from_slice(&attr);
        resp
    }

    /// 在已绑定的 UDP socket 上持续回 Binding Response，直到任务被 abort。
    async fn spawn_mock_stun_on(
        sock: UdpSocket,
        mapped: SocketAddr,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut buf = [0u8; 1500];
            loop {
                let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                    break;
                };
                if n < 20 {
                    continue;
                }
                let Ok(txn) = <[u8; 12]>::try_from(&buf[8..20]) else {
                    continue;
                };
                let resp = xor_mapped_response(&txn, mapped);
                let _ = sock.send_to(&resp, peer).await;
            }
        })
    }

    /// 在同一端口上起 IPv4 + IPv6 两个 mock STUN（`::1` 不可用时只有 v4）。
    async fn spawn_dual_stack_mock_stun(
        mapped: SocketAddr,
    ) -> (
        u16,
        tokio::task::JoinHandle<()>,
        Option<tokio::task::JoinHandle<()>>,
    ) {
        let v4 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = v4.local_addr().unwrap().port();
        let h4 = spawn_mock_stun_on(v4, mapped).await;
        let h6 = match UdpSocket::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port)).await
        {
            Ok(v6) => Some(spawn_mock_stun_on(v6, mapped).await),
            Err(_) => None,
        };
        (port, h4, h6)
    }

    #[test]
    fn same_family_candidates_skips_other_family_and_keeps_order() {
        let v6: SocketAddr = "[::1]:3478".parse().unwrap();
        let v4a: SocketAddr = "127.0.0.1:3478".parse().unwrap();
        let v4b: SocketAddr = "127.0.0.2:3478".parse().unwrap();
        assert_eq!(
            same_family_candidates(&[v6, v4a, v4b], true),
            vec![v4a, v4b],
            "IPv6 在前的解析结果里，IPv4 socket 必须选 A 且保持同族顺序"
        );
        assert_eq!(
            same_family_candidates(&[v4a, v6], false),
            vec![v6],
            "IPv4 在前的解析结果里，IPv6 socket 必须选 AAAA"
        );
    }

    /// 回归（Round 10）：STUN 服务器主机名原先走 `util::resolve_addr`
    /// （系统 DNS），`dnsServer` 不生效。自定义 DNS 解析出的地址必须用于
    /// 发 Binding Request，并成功拿到映射地址。
    #[tokio::test]
    async fn stun_server_host_uses_configured_dns_server() {
        let dns = spawn_mock_dns_a(&["127.0.0.1"]).await;
        let stun_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let stun_addr = stun_sock.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let mut buf = [0u8; 1500];
            let (_n, peer) = stun_sock.recv_from(&mut buf).await.unwrap();
            let txn: [u8; 12] = buf[8..20].try_into().unwrap();
            let ip = Ipv4Addr::new(203, 0, 113, 7);
            let port = 54321u16;
            let c = MAGIC_COOKIE.to_be_bytes();
            let mut enc_ip = ip.octets();
            for i in 0..4 {
                enc_ip[i] ^= c[i];
            }
            let enc_port = port ^ ((MAGIC_COOKIE >> 16) as u16);
            let mut attr = vec![0x00u8, 0x01];
            attr.extend_from_slice(&enc_port.to_be_bytes());
            attr.extend_from_slice(&enc_ip);
            let mut resp = Vec::new();
            resp.extend_from_slice(&BINDING_RESPONSE.to_be_bytes());
            resp.extend_from_slice(&((attr.len() + 4) as u16).to_be_bytes());
            resp.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
            resp.extend_from_slice(&txn);
            resp.extend_from_slice(&ATTR_XOR_MAPPED.to_be_bytes());
            resp.extend_from_slice(&(attr.len() as u16).to_be_bytes());
            resp.extend_from_slice(&attr);
            stun_sock.send_to(&resp, peer).await.unwrap();
        });

        let got = probe(
            &format!("stun-dns-only.invalid:{}", stun_addr.port()),
            &dns.to_string(),
        )
        .await
        .expect("STUN 主机名应通过 dnsServer 解析并得到映射地址");
        assert_eq!(
            got,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)), 54321)
        );
        server.await.unwrap();
    }

    /// 回归（Round 21 extra）：自定义 DNS 同时返回 A 与 AAAA 时，候选必须
    /// 按调用方 socket 的地址族筛选。`dnsServer` 路径会把 A 排在 AAAA 前面，
    /// 所以两种 socket 都要验证，否则 IPv6 socket 会被排在前面的 A 带进
    /// `EAFNOSUPPORT`。
    #[tokio::test]
    async fn mock_dns_dual_stack_filters_candidates_by_socket_family() {
        let mapped = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)), 54321);
        let (port, h4, h6) = spawn_dual_stack_mock_stun(mapped).await;
        let dns = spawn_mock_dns(&["127.0.0.1"], &["::1"]).await;
        let server = format!("stun-dual.test:{port}");

        let v4_sock = UdpSocket::bind("0.0.0.0:0").await.unwrap();
        let got4 = probe_with_all(&v4_sock, &server, &dns.to_string())
            .await
            .expect("IPv4 socket 应选中 A 答案并完成探测");
        assert_eq!(got4, vec![mapped]);

        if let Some(h6) = h6 {
            let v6_sock = UdpSocket::bind("[::]:0").await.unwrap();
            let got6 = probe_with_all(&v6_sock, &server, &dns.to_string())
                .await
                .expect("IPv6 socket 应跳过排在前面的 A 答案、选中 AAAA");
            assert_eq!(got6, vec![mapped]);
            h6.abort();
        }
        h4.abort();
    }

    /// 回归（Round 21 extra）：系统 resolver 对 `localhost` 返回
    /// `[::1, 127.0.0.1]`（IPv6 在前）时，官方 NatHole 的 IPv4 socket 必须
    /// 跳过 IPv6 答案、选中 A 答案并完成 STUN 探测；IPv6 socket 反向亦然。
    #[tokio::test]
    async fn localhost_ipv6_first_uses_socket_family_candidate() {
        let mapped = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)), 54321);
        let (port, h4, h6) = spawn_dual_stack_mock_stun(mapped).await;
        let server = format!("localhost:{port}");
        let resolved = crate::dns::resolve_all_with("", &server).await.unwrap();
        if !resolved.iter().any(|a| a.is_ipv4()) {
            h4.abort();
            if let Some(h6) = h6 {
                h6.abort();
            }
            return;
        }

        let v4_sock = UdpSocket::bind("0.0.0.0:0").await.unwrap();
        let got4 = probe_with_all(&v4_sock, &server, "")
            .await
            .expect("localhost 解析为 IPv6 在前时，IPv4 socket 仍应探测成功");
        assert_eq!(got4, vec![mapped]);

        if let Some(h6) = h6 {
            if resolved.iter().any(|a| a.is_ipv6()) {
                let v6_sock = UdpSocket::bind("[::]:0").await.unwrap();
                let got6 = probe_with_all(&v6_sock, &server, "")
                    .await
                    .expect("IPv6 socket 应选中 localhost 的 ::1 答案");
                assert_eq!(got6, vec![mapped]);
            }
            h6.abort();
        }
        h4.abort();
    }

    /// 回归（Round 21 extra）：解析结果 IPv6 在前（mock 成 getaddrinfo 的
    /// `[::1, 127.0.0.1]` 顺序）时，`probe_with_all` 的候选循环必须选 IPv4
    /// 并成功，而不是把首个 IPv6 答案直接交给 IPv4 socket。
    #[tokio::test]
    async fn mock_dns_ipv6_first_candidates_use_ipv4_socket() {
        let mapped = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)), 54321);
        let (port, h4, h6) = spawn_dual_stack_mock_stun(mapped).await;
        let dns = spawn_mock_dns(&["127.0.0.1"], &["::1"]).await;
        let server = format!("stun-ipv6-first.test:{port}");
        let mut ipv6_first = crate::dns::resolve_all_with(&dns.to_string(), &server)
            .await
            .unwrap();
        assert_eq!(ipv6_first.len(), 2, "mock DNS 应同时返回 A 与 AAAA");
        ipv6_first.reverse();
        assert!(ipv6_first[0].is_ipv6(), "模拟 IPv6 在前的 getaddrinfo 顺序");
        let v4_sock = UdpSocket::bind("0.0.0.0:0").await.unwrap();
        let got = probe_with_all_resolved(&v4_sock, &[(server, ipv6_first)])
            .await
            .expect("IPv6 在前的解析结果应仍能通过 IPv4 socket 探测 A 答案");
        assert_eq!(got, vec![mapped]);
        h4.abort();
        if let Some(h6) = h6 {
            h6.abort();
        }
    }

    /// Round 21 verify 回归：3 个静默 A + 1 个活的 AAAA 时，旧实现每个候选
    /// 各等一个 3s（共 9s）才轮到 IPv6 回退。现在 `probe_with_all_until` 的
    /// deadline 约束整个探测（候选平分剩余预算），IPv4 在预算内失败后
    /// IPv6 立即成功。
    #[tokio::test]
    async fn probe_with_all_until_bounds_silent_candidates_before_ipv6_fallback() {
        let mut port = 0u16;
        let mut dead = Vec::new();
        let mut live6 = None;
        'find: for p in 46000u16..46200 {
            let mut tmp = Vec::new();
            let mut ok = true;
            for ip in ["127.0.0.2", "127.0.0.3", "127.0.0.4"] {
                match UdpSocket::bind(format!("{ip}:{p}")).await {
                    Ok(s) => tmp.push(s),
                    Err(_) => {
                        ok = false;
                        break;
                    }
                }
            }
            if !ok {
                continue;
            }
            if let Ok(v6) = UdpSocket::bind(format!("[::1]:{p}")).await {
                port = p;
                dead = tmp;
                live6 = Some(v6);
                break 'find;
            }
        }
        if port == 0 {
            return; // 环境不支持 127.0.0.2..4 或 ::1 loopback，跳过
        }
        let live6 = live6.unwrap();
        let mapped6: SocketAddr = "[2001:db8::7]:54321".parse().unwrap();
        let h6 = spawn_mock_stun_on(live6, mapped6).await;
        let dns =
            spawn_mock_dns_dropping(&["127.0.0.2", "127.0.0.3", "127.0.0.4"], &["::1"], None).await;
        let server = format!("dual-dead.test:{port}");

        // 旧实现里 IPv4 会花 3×3s=9s；这里整段只给 600ms。
        let t0 = Instant::now();
        let v4 = UdpSocket::bind("0.0.0.0:0").await.unwrap();
        let r4 = probe_with_all_until(
            &v4,
            &server,
            &dns.to_string(),
            Instant::now() + Duration::from_millis(600),
        )
        .await;
        let v4_elapsed = t0.elapsed();
        assert!(r4.is_err(), "3 个静默 A 应在预算内失败：{r4:?}");
        assert!(
            v4_elapsed < Duration::from_millis(1500),
            "3 个静默 A 不能各等 3s（旧实现 9s），实际 {v4_elapsed:?}"
        );
        // 3 个 A 候选都被实际尝试过（而不是第一个超时后就放弃整个 pass）。
        let mut got_v4 = 0;
        let mut buf = [0u8; 1500];
        for s in &dead {
            if tokio::time::timeout(Duration::from_millis(100), s.recv_from(&mut buf))
                .await
                .is_ok()
            {
                got_v4 += 1;
            }
        }
        assert_eq!(got_v4, 3, "3 个 A 候选都应在 IPv4 pass 内被尝试");

        let v6 = UdpSocket::bind("[::]:0").await.unwrap();
        let r6 = probe_with_all_until(
            &v6,
            &server,
            &dns.to_string(),
            Instant::now() + Duration::from_millis(600),
        )
        .await
        .expect("IPv4 静默后 IPv6 回退应能在预算内成功");
        assert_eq!(r6, vec![mapped6]);
        assert!(
            t0.elapsed() < Duration::from_millis(2000),
            "整段 IPv4→IPv6 回退应远低于 8s 等待窗口，实际 {:?}",
            t0.elapsed()
        );
        h6.abort();
    }

    /// Round 21 verify 回归：第一台 STUN 健康、第二台的 DNS 黑洞（自定义 DNS
    /// 要 5s 才超时）时，不能等满第二台 DNS 才返回。并发解析 + 成功后短
    /// 宽限期，健康首台的结果应很快返回，不再被拖 5s。
    #[tokio::test]
    async fn probe_with_all_until_returns_promptly_when_later_stun_dns_is_blackholed() {
        let mapped = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)), 54321);
        let live = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = live.local_addr().unwrap().port();
        let h = spawn_mock_stun_on(live, mapped).await;
        let dns = spawn_mock_dns_dropping(&["127.0.0.1"], &[], Some("slow.test")).await;
        let v4 = UdpSocket::bind("0.0.0.0:0").await.unwrap();
        let servers = format!("fast.test:{port},slow.test:{port}");

        let t0 = Instant::now();
        let got = probe_with_all_until(
            &v4,
            &servers,
            &dns.to_string(),
            Instant::now() + Duration::from_secs(3),
        )
        .await
        .expect("首台 STUN 健康时应返回其映射");
        let elapsed = t0.elapsed();
        assert_eq!(got, vec![mapped]);
        assert!(
            elapsed < Duration::from_millis(1500),
            "健康的第二台之后接黑洞 DNS 不应再等 5s 超时，实际 {elapsed:?}"
        );
        h.abort();
    }

    /// Round 21 verify 回归：DNS 全黑洞时，整个 `probe_with_all_until` 也受
    /// deadline 约束，不会等满自定义 DNS 的 5s QUERY_TIMEOUT。
    #[tokio::test]
    async fn probe_with_all_until_bounds_blackholed_dns_by_deadline() {
        let dns = spawn_mock_dns_dropping(&["127.0.0.1"], &[], Some("slow.test")).await;
        let v4 = UdpSocket::bind("0.0.0.0:0").await.unwrap();
        let t0 = Instant::now();
        let e = probe_with_all_until(
            &v4,
            "slow.test:3478",
            &dns.to_string(),
            Instant::now() + Duration::from_millis(400),
        )
        .await
        .expect_err("DNS 黑洞应在 deadline 内失败");
        let elapsed = t0.elapsed();
        assert!(format!("{e:#}").contains("总预算"), "{e:#}");
        assert!(
            elapsed < Duration::from_millis(1500),
            "黑洞 DNS 不应等满 5s QUERY_TIMEOUT，实际 {elapsed:?}"
        );
    }

    /// 并发解析 / 预算切片不能破坏正常的「多台 STUN 都收集映射」语义：
    /// 两台都健康时仍应把两个映射都返回（用于 HardNAT 分类）。
    #[tokio::test]
    async fn probe_with_all_until_still_collects_all_fast_servers() {
        let mapped1 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)), 54321);
        let mapped2 = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 8)), 1234);
        let s1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let p1 = s1.local_addr().unwrap().port();
        let h1 = spawn_mock_stun_on(s1, mapped1).await;
        let s2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let p2 = s2.local_addr().unwrap().port();
        let h2 = spawn_mock_stun_on(s2, mapped2).await;
        let servers = format!("127.0.0.1:{p1},127.0.0.1:{p2}");
        let v4 = UdpSocket::bind("0.0.0.0:0").await.unwrap();
        let got = probe_with_all_until(&v4, &servers, "", Instant::now() + Duration::from_secs(2))
            .await
            .expect("两台健康 STUN 都应被收集");
        assert_eq!(got, vec![mapped1, mapped2], "应按配置顺序收集全部映射");
        h1.abort();
        h2.abort();
    }

    /// Round 23：只有关联字段（类型 / cookie / 事务 ID）都匹配的报文才是
    /// 本次事务的应答；关联后的截断、Binding 错误应答仍作为真实错误返回。
    #[test]
    fn 只有关联字段匹配的报文才算本次事务的应答() {
        let txn = [0x11u8; 12];
        let mapped: SocketAddr = "203.0.113.40:40004".parse().unwrap();
        let good = xor_mapped_response(&txn, mapped);
        let got = correlate_binding_reply(&good, &txn)
            .expect("合法 Binding 应答应关联")
            .expect("解析应成功");
        assert_eq!(got, (mapped, None));

        let mut wrong_txn = txn;
        wrong_txn[11] ^= 1;
        assert!(
            correlate_binding_reply(&good, &wrong_txn).is_none(),
            "旧事务 ID"
        );
        assert!(
            correlate_binding_reply(&good[..19], &txn).is_none(),
            "不足 STUN 头"
        );
        let mut wrong_cookie = good.clone();
        wrong_cookie[4] ^= 0xff;
        assert!(
            correlate_binding_reply(&wrong_cookie, &txn).is_none(),
            "magic cookie 错"
        );
        let mut wrong_type = good.clone();
        wrong_type[0..2].copy_from_slice(&BINDING_REQUEST.to_be_bytes());
        assert!(
            correlate_binding_reply(&wrong_type, &txn).is_none(),
            "非 Binding 应答"
        );

        // 关联成功但长度字段越界：真实错误。
        let mut truncated = good.clone();
        let len = u16::from_be_bytes([truncated[2], truncated[3]]);
        truncated[2..4].copy_from_slice(&(len + 8).to_be_bytes());
        assert!(matches!(
            correlate_binding_reply(&truncated, &txn),
            Some(Err(_))
        ));

        // Binding Error Response（ERROR-CODE=400）关联成功 → 真实错误。
        let mut err_resp = Vec::new();
        err_resp.extend_from_slice(&BINDING_ERROR_RESPONSE.to_be_bytes());
        err_resp.extend_from_slice(&8u16.to_be_bytes());
        err_resp.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
        err_resp.extend_from_slice(&txn);
        err_resp.extend_from_slice(&ATTR_ERROR_CODE.to_be_bytes());
        err_resp.extend_from_slice(&4u16.to_be_bytes());
        err_resp.extend_from_slice(&[0, 0, 4, 0]); // class=4, number=0 → 400
        let e = correlate_binding_reply(&err_resp, &txn)
            .expect("Binding 错误应答应关联")
            .unwrap_err();
        let text = format!("{e:#}");
        assert!(text.contains("错误应答") && text.contains("400"), "{text}");
    }

    /// 回归（Round 23）：上一个服务器/候选的**迟到应答**不能被当作下一个
    /// 候选的失败。旧实现只 recv 一次，会把候选 1 的旧事务应答（来自另一
    /// 地址、事务 ID 不匹配）当成候选 2 的 Err，随后候选 2 的真实应答被丢掉。
    #[tokio::test]
    async fn 上一服务器的迟到应答不会中断下一候选的探测() {
        let mapped1: SocketAddr = "203.0.113.51:41001".parse().unwrap();
        let mapped2: SocketAddr = "203.0.113.52:41002".parse().unwrap();

        let s1 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let a1 = s1.local_addr().unwrap();
        let s2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let a2 = s2.local_addr().unwrap();

        let (s2_seen_tx, s2_seen_rx) = tokio::sync::oneshot::channel::<()>();
        let h1 = tokio::spawn(async move {
            let mut buf = [0u8; 1500];
            let (_n, peer) = s1.recv_from(&mut buf).await.unwrap();
            let txn: [u8; 12] = buf[8..20].try_into().unwrap();
            // 等候选 2 也收到请求后，再把候选 1 的旧应答发回给客户端。
            let _ = s2_seen_rx.await;
            let _ = s1.send_to(&xor_mapped_response(&txn, mapped1), peer).await;
        });
        let h2 = tokio::spawn(async move {
            let mut buf = [0u8; 1500];
            let (_n, peer) = s2.recv_from(&mut buf).await.unwrap();
            let txn: [u8; 12] = buf[8..20].try_into().unwrap();
            let _ = s2_seen_tx.send(());
            tokio::time::sleep(Duration::from_millis(150)).await;
            let _ = s2.send_to(&xor_mapped_response(&txn, mapped2), peer).await;
        });

        let sock = UdpSocket::bind("0.0.0.0:0").await.unwrap();
        let got = probe_with_all_resolved_until(
            &sock,
            &[
                ("stale-1.test".to_string(), vec![a1]),
                ("stale-2.test".to_string(), vec![a2]),
            ],
            Instant::now() + Duration::from_millis(2000),
        )
        .await
        .expect("旧服务器的迟到应答应被忽略，候选 2 的真实应答应成功");
        assert_eq!(got, vec![mapped2]);
        h1.await.unwrap();
        h2.await.unwrap();
    }

    /// 回归（Round 23）：同一个候选等待期间，来源不符、旧事务 ID、非
    /// Binding 应答、magic cookie 错误、过短/截断的 UDP 噪声都必须被忽略；
    /// 真实应答稍后到达仍要成功（旧实现会在第一枚噪声上直接失败）。
    #[tokio::test]
    async fn 单次探测忽略来源与事务不匹配的噪声后仍成功() {
        let mapped: SocketAddr = "203.0.113.53:41003".parse().unwrap();
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let h = tokio::spawn(async move {
            let mut buf = [0u8; 1500];
            let (n, peer) = server.recv_from(&mut buf).await.unwrap();
            assert!(n >= 20);
            let txn: [u8; 12] = buf[8..20].try_into().unwrap();
            let good = xor_mapped_response(&txn, mapped);

            // 1) 过短/畸形数据报。
            server.send_to(&[0u8; 7], peer).await.unwrap();
            server.send_to(&good[..19], peer).await.unwrap();

            // 2) 旧事务的合法 Binding 应答（事务 ID 不匹配）。
            let mut stale_txn = txn;
            stale_txn[0] ^= 0xff;
            server
                .send_to(&xor_mapped_response(&stale_txn, mapped), peer)
                .await
                .unwrap();

            // 3) 同事务 ID 但不是 Binding 应答（例如把请求原样回显）。
            let mut wrong_type = good.clone();
            wrong_type[0..2].copy_from_slice(&BINDING_REQUEST.to_be_bytes());
            server.send_to(&wrong_type, peer).await.unwrap();

            // 4) 同事务 ID 但 magic cookie 错误。
            let mut wrong_cookie = good.clone();
            wrong_cookie[4..8].copy_from_slice(&0xDEAD_BEEFu32.to_be_bytes());
            server.send_to(&wrong_cookie, peer).await.unwrap();

            // 5) 来源地址不符的合法应答（另一枚 socket 发出，事务 ID 正确）。
            let stray = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            stray.send_to(&good, peer).await.unwrap();

            tokio::time::sleep(Duration::from_millis(80)).await;
            server.send_to(&good, peer).await.unwrap();
        });

        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let got = probe_once_within(&sock, server_addr, Duration::from_secs(2))
            .await
            .expect("过期/无关的 UDP 数据报应被忽略，真实应答随后成功");
        assert_eq!(got.0, mapped);
        h.await.unwrap();
    }

    /// 回归（Round 23）：与事务匹配的 Binding Error Response 是真实失败，
    /// 应立刻返回错误，而不是当噪声继续等到超时。
    #[tokio::test]
    async fn 匹配事务的_binding_错误应答立即失败() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server.local_addr().unwrap();
        let h = tokio::spawn(async move {
            let mut buf = [0u8; 1500];
            let (_n, peer) = server.recv_from(&mut buf).await.unwrap();
            let txn: [u8; 12] = buf[8..20].try_into().unwrap();
            let mut resp = Vec::new();
            resp.extend_from_slice(&BINDING_ERROR_RESPONSE.to_be_bytes());
            resp.extend_from_slice(&8u16.to_be_bytes());
            resp.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
            resp.extend_from_slice(&txn);
            resp.extend_from_slice(&ATTR_ERROR_CODE.to_be_bytes());
            resp.extend_from_slice(&4u16.to_be_bytes());
            resp.extend_from_slice(&[0, 0, 4, 0]); // ERROR-CODE=400
            server.send_to(&resp, peer).await.unwrap();
        });

        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let t0 = Instant::now();
        let err = probe_once_within(&sock, server_addr, Duration::from_secs(3))
            .await
            .expect_err("匹配事务的 Binding 错误应答应立即失败");
        let text = format!("{err:#}");
        assert!(
            t0.elapsed() < Duration::from_secs(1),
            "不应等到超时：{text}"
        );
        assert!(text.contains("错误应答"), "{text}");
        h.await.unwrap();
    }
}
