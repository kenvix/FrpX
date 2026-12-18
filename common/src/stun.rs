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

/// STUN magic cookie（RFC 5389 §6）。
const MAGIC_COOKIE: u32 = 0x2112_A442;
/// Binding Request 的 message type。
const BINDING_REQUEST: u16 = 0x0001;
/// Binding Response 的 message type。
const BINDING_RESPONSE: u16 = 0x0101;
/// XOR-MAPPED-ADDRESS 属性。
const ATTR_XOR_MAPPED: u16 = 0x0020;
/// 老式 MAPPED-ADDRESS 属性（RFC 3489）。
const ATTR_MAPPED: u16 = 0x0001;
/// RFC 5780 OTHER-ADDRESS：另一个 STUN 监听地址，用于第二映射分类。
const ATTR_OTHER: u16 = 0x802c;

/// 单次探测的默认超时。
const TIMEOUT: Duration = Duration::from_secs(3);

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
    let mut txn = [0u8; 12];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut txn)
        .expect("系统随机数不可用");
    sock.send_to(&build_binding_request(&txn), dst)
        .await
        .with_context(|| format!("向 STUN {dst} 发送 Binding Request 失败"))?;
    let mut buf = vec![0u8; 1500];
    let (n, _) = tokio::time::timeout(TIMEOUT, sock.recv_from(&mut buf))
        .await
        .map_err(|_| anyhow!("等 STUN {dst} 应答超时（{}s）", TIMEOUT.as_secs()))?
        .with_context(|| format!("从 STUN {dst} 收应答失败"))?;
    parse_binding_response_parts(&buf[..n], &txn)
}

/// 像官方 `nathole.Discover` 一样：用同一个 socket 探测所有 STUN 服务器，
/// 并跟随 OTHER-ADDRESS 获取第二个映射地址（用于 HardNAT 分类）。
///
/// 与 [`probe_with`] 一样按 `sock` 的地址族筛选每个服务器的全部解析结果，
/// 并逐个尝试同族候选；这样 IPv6 在前的双栈域名不会在 IPv4 socket 上报 10047。
pub async fn probe_with_all(
    sock: &UdpSocket,
    servers: &str,
    dns_server: &str,
) -> Result<Vec<SocketAddr>> {
    let list: Vec<&str> = servers
        .split(',')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    if list.is_empty() {
        bail!("没有配置 STUN 服务器");
    }
    let mut resolved: Vec<(String, Vec<SocketAddr>)> = Vec::new();
    let mut resolve_errs: Vec<String> = Vec::new();
    for server in list {
        match crate::dns::resolve_all_with(dns_server, server).await {
            Ok(addrs) => resolved.push((server.to_string(), addrs)),
            Err(e) => resolve_errs.push(format!("{server}: {e:#}")),
        }
    }
    match probe_with_all_resolved(sock, &resolved).await {
        Ok(out) => Ok(out),
        Err(e) if resolve_errs.is_empty() => Err(e),
        Err(_) if resolved.is_empty() => Err(anyhow!(
            "所有 STUN 服务器都探测失败：{}",
            resolve_errs.join("；")
        )),
        Err(e) => Err(anyhow!(
            "{e:#}；另有 STUN 服务器解析失败：{}",
            resolve_errs.join("；")
        )),
    }
}

/// 对已经解析出的候选列表做探测（[`probe_with_all`] 的筛选/重试核心）。
///
/// 每项是 `(原始服务器字符串, 解析出的全部地址)`；只尝试与 `sock` 同地址族的
/// 候选，同族候选全部失败时才换下一个服务器。把解析与探测拆开也便于测试
/// 构造 IPv6 在前的解析结果（模拟系统 resolver 的 getaddrinfo 顺序）。
async fn probe_with_all_resolved(
    sock: &UdpSocket,
    servers: &[(String, Vec<SocketAddr>)],
) -> Result<Vec<SocketAddr>> {
    let ipv4 = sock
        .local_addr()
        .context("读取 STUN 本地 socket 地址失败")?
        .is_ipv4();
    let mut out = Vec::new();
    let mut last_err = None;
    for (server, all) in servers {
        let candidates = same_family_candidates(all, ipv4);
        if candidates.is_empty() {
            last_err = Some(format!(
                "{server}: 解析出的 {} 个地址都与本地 {} socket 不同地址族",
                all.len(),
                if ipv4 { "IPv4" } else { "IPv6" }
            ));
            continue;
        }
        let mut server_err = None;
        let mut got = None;
        for dst in candidates {
            match probe_once(sock, dst).await {
                Ok(pair) => {
                    got = Some(pair);
                    break;
                }
                Err(e) => server_err = Some(format!("{server}: {e:#}")),
            }
        }
        let Some((mapped, other)) = got else {
            last_err = server_err.or(last_err);
            continue;
        };
        if !out.contains(&mapped) {
            out.push(mapped);
        }
        // OTHER-ADDRESS 也必须在同一个 socket 的地址族内；跨族地址在 IPv4
        // socket 上同样会 send_to 失败，直接忽略即可（它不能用于当前映射）。
        if let Some(other) = other {
            if other.is_ipv4() == ipv4 {
                if let Ok((m2, _)) = probe_once(sock, other).await {
                    if !out.contains(&m2) {
                        out.push(m2);
                    }
                }
            }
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
                let mut pos = 12;
                while pos < query.len() && query[pos] != 0 {
                    pos += 1 + query[pos] as usize;
                }
                if pos + 5 > query.len() {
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
}
