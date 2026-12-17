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
        let result: Result<SocketAddr> = async {
            let dst = crate::dns::resolve_addr_with(dns_server, server)
                .await
                .with_context(|| format!("解析 STUN 服务器地址 {server} 失败"))?;
            let mut txn = [0u8; 12];
            ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut txn)
                .expect("系统随机数不可用");
            sock.send_to(&build_binding_request(&txn), dst)
                .await
                .with_context(|| format!("向 STUN {server} 发送 Binding Request 失败"))?;
            let mut buf = vec![0u8; 1500];
            let (n, _) = tokio::time::timeout(TIMEOUT, sock.recv_from(&mut buf))
                .await
                .map_err(|_| anyhow!("等 STUN {server} 应答超时"))?
                .with_context(|| format!("从 STUN {server} 收应答失败"))?;
            parse_binding_response(&buf[..n], &txn)
        }
        .await;
        match result {
            Ok(addr) => return Ok(addr),
            Err(e) => last_err = Some(format!("{server}: {e:#}")),
        }
    }
    Err(anyhow!(
        "所有 STUN 服务器都探测失败：{}",
        last_err.unwrap_or_else(|| "（无）".into())
    ))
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
    let mut out = Vec::new();
    let mut last_err = None;
    for server in list {
        let dst = match crate::dns::resolve_addr_with(dns_server, server).await {
            Ok(a) => a,
            Err(e) => {
                last_err = Some(format!("{server}: {e:#}"));
                continue;
            }
        };
        match probe_once(sock, dst).await {
            Ok((mapped, other)) => {
                if !out.contains(&mapped) {
                    out.push(mapped);
                }
                if let Some(other) = other {
                    if let Ok((m2, _)) = probe_once(sock, other).await {
                        if !out.contains(&m2) {
                            out.push(m2);
                        }
                    }
                }
            }
            Err(e) => last_err = Some(format!("{server}: {e:#}")),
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
    let dst = crate::dns::resolve_addr_with(dns_server, server)
        .await
        .with_context(|| format!("解析 STUN 服务器地址 {server} 失败"))?;
    let sock = UdpSocket::bind(if dst.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" })
        .await
        .context("绑定本地 UDP 端口失败（STUN）")?;

    // 事务 ID 必须是随机的（RFC 5389 §6：96 位随机）
    let mut txn = [0u8; 12];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut txn)
        .expect("系统随机数不可用");

    let req = build_binding_request(&txn);
    sock.send_to(&req, dst)
        .await
        .with_context(|| format!("向 STUN {server} 发送 Binding Request 失败"))?;

    let mut buf = vec![0u8; 1500];
    let (n, _from) = tokio::time::timeout(TIMEOUT, sock.recv_from(&mut buf))
        .await
        .map_err(|_| anyhow!("等 STUN {server} 应答超时（{}s）", TIMEOUT.as_secs()))?
        .with_context(|| format!("从 STUN {server} 收应答失败"))?;

    parse_binding_response(&buf[..n], &txn)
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

/// 解析 Binding Response，取出映射地址。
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

    /// 最小 UDP DNS 应答器：A 查询返回 `a_records`，AAAA 返回空。
    async fn spawn_mock_dns_a(a_records: &'static [&'static str]) -> SocketAddr {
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
                let records: Vec<Vec<u8>> = if qtype == 1 {
                    a_records
                        .iter()
                        .map(|s| s.parse::<Ipv4Addr>().unwrap().octets().to_vec())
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
}
