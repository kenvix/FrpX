//! 与服务端的控制连接工厂（TCP / TLS / WebSocket / HTTP Upgrade / yamux / QUIC）
//! 及 QUIC 迁移看门狗。
//!
//! 职责：按配置建立控制链路（`ServerLink::open`）、按需开流（`connect`）、读写
//! 协商出的能力位，以及出口 IP 变化时的 QUIC rebind。
//! 并发/所有权契约：`ServerLink` 由 `Arc` 在 main 的重连循环、会话、工作连接、
//! visitor、web 面板之间共享；迁移器只持 `Weak`，链路回收后自行退出。
//! 不变量：`cfg` / `wire` / `udp_binary` / `token_source` 由本会话的写入口
//! （`open`、`run_session`）写入，其余使用方只读；`quic` 的 `Endpoint` 必须与
//! `Connection` 同生共死（只留 Connection 会在 drop 时断链）。

use std::{net::IpAddr, sync::Arc, time::Duration};

use anyhow::{anyhow, bail, Context, Result};
use frpx_common::{
    config::{is_quic, ClientConfig},
    frp::{
        self,
        mux::{MuxKeepalive, MuxSession},
        stream::BoxStream,
    },
};
use portable_atomic::AtomicU64;
use tokio::time::{interval, Instant};
use tracing::{info, warn};

use crate::dial::{
    nlink_quic_server_addr, outbound_ip, quic_dial_deadline, quic_server_addr,
    quic_transport_options, raw_connect, tls_server_name_for_connect,
};

/// 与服务端之间的连接工厂。
///
/// 负责按配置依次套上 TLS 与 yamux：
/// - `tls_enable` 打开时先发 frp 自定义首字节再握手；
/// - `tcp_mux` 打开时只在会话开始时建一条 TCP，后续所有连接都开 yamux stream。
pub(crate) struct ServerLink {
    pub(crate) cfg: Arc<ClientConfig>,
    /// 本次会话使用的线协议（v1 / v2）。工作连接、visitor 连接都必须跟着用，
    /// 否则会与服务端对不上（官方 frps 会直接以 `wire protocol mismatch` 拒绝）。
    pub(crate) wire: frp::WireVersion,
    mux: Option<MuxSession>,
    /// QUIC 传输：一条 QUIC 连接上的每条双向流就是一条 frp 连接。
    ///
    /// `Endpoint` 必须一起存着 —— 它被 drop 时上面的连接会立刻断开，
    /// 只留 `Connection` 是不够的。
    quic: Option<(quinn::Endpoint, quinn::Connection)>,
    /// 本次会话协商出的 UDP 报文编码（true = 二进制），工作连接要跟着用。
    pub(crate) udp_binary: std::sync::atomic::AtomicBool,
    /// 本次会话协商出的 v1 UDP 大报文能力（`_frpx.udp_large`，只对 v1 生效）。
    ///
    /// 工作连接与 SUDP visitor 新建的 `FrpConn` 必须继承它：否则对端发来的
    /// 65,507 B 二进制 UDP 帧会被本端 10,240 的入站上限拒掉。
    pub(crate) udp_large: std::sync::atomic::AtomicBool,
    /// 本会话协商出来的 NLink 能力位（0 = 没协商）。
    ///
    /// 放在 `ServerLink` 而不是 `FrpConn` 上，是因为工作连接、visitor、
    /// web 面板都可能要读它，而它们只拿得到 `Arc<ServerLink>`。
    nlink_caps: AtomicU64,
    /// OIDC 令牌源。
    ///
    /// 工作连接也要现取 access token（见 [`current_credential`]），
    /// 而工作连接只拿得到 `Arc<ServerLink>`。放在这里就不用把
    /// `token_source` 一路透传到 `spawn_work_conn` 的每个调用点。
    pub(crate) token_source: Option<Arc<frpx_common::auth::oidc::TokenSource>>,
}

/// NLink QUIC 是否应在本会话尝试。
///
/// 判据是「运行期开关 + 编译期实现」，**不是**裸的 `features` 列表：
/// `quic = true` 是便利开关，`ClientNLink::from_config` 会隐式补上
/// `CAP_QUIC`。0.7.0 在 `ServerLink::open` 里查裸列表，导致只写
/// `quic = true` 时静默走 TCP（服务端那边却以为客户端支持 QUIC）。
fn nlink_quic_requested(cfg: &ClientConfig) -> bool {
    cfg.nlink.enable
        && cfg.nlink.quic
        && frpx_common::nlink::compiled_caps().contains(frpx_common::nlink::CAP_QUIC)
}

impl ServerLink {
    /// 建立控制链路（TCP / TLS / WebSocket / HTTP Upgrade / yamux / QUIC）。
    ///
    /// `transport_protocol = "http-upgrade"` / `"http-upgrade-tls"` 与 WebSocket
    /// 一样由 [`raw_connect`] 完成底层升级；`tcp_mux=true` 时升级后的裸流再套
    /// yamux，`tcp_mux=false` 时 [`Self::connect`] 为每条工作连接各自调用
    /// `raw_connect`（每次都会重新做 HTTP Upgrade 握手）。
    ///
    /// **调用方必须在 `open` 之前取好 OIDC access token**：`tcpMux` 的 yamux
    /// 会话与 QUIC 连接建立后，服务端就开始计登录前闸门（默认 30 秒）。
    /// 若建链后才去等最长 45 秒的 token 获取，慢 IdP 会被闸门先关掉，登录
    /// 变成一次重试；`run_session` 因此先 `current_credential` 再调用这里。
    pub(crate) async fn open(
        cfg: Arc<ClientConfig>,
        token_source: Option<Arc<frpx_common::auth::oidc::TokenSource>>,
    ) -> Result<Self> {
        let wire = cfg.protocol.wire_version().ok_or_else(|| {
            anyhow!("当前版本尚未实现 FrpX 自研协议，请把 protocol 设为 frp-v1 或 frp-v2")
        })?;
        // QUIC 自带加密与多路复用，所以 tls / tcp_mux 这两层都跳过。
        //
        // NLink 的 QUIC 用另一个 ALPN（`frpx-nlink`）与独立端口，
        // 优先级高于标准 `transport_protocol = "quic"`：两个都配时按 NLink 走
        // （否则 preamble 会发到只认 `frp` 的端点上，握手失败）。
        //
        // 判据必须看**编译期能力 ∩ 便利开关**，而不是裸 `features()`：
        //   `quic = true` 会由 `ClientNLink::from_config` 隐式补上 CAP_QUIC，
        //   0.7.0 这里查裸列表，导致只写 `quic = true` 时静默走 TCP。
        let nlink_quic = nlink_quic_requested(&cfg);
        let quic = if nlink_quic {
            // NLink QUIC 是**增强路径**：失败必须回退到 TCP，而不是让整个
            // 会话失败。用户配了 quic=true 但 UDP 被防火墙挡住时，TCP
            // 仍然能用；只是失去多路复用与连接迁移。
            let attempt = async {
                // NLink QUIC 必须给登录阶段内的 TCP 回退留时间：上限 5 秒，
                // 且不超过登录预算（默认 10s 扣掉 3s Login 预留 → 7s；小
                // dialServerTimeout 取更小者）。把 deadline 交给 QUIC 重试
                // 循环：三次尝试均分剩余预算并在 deadline 前返回 QUIC 专属
                // 错误，而不是被外层 timeout 截成通用提示。
                let deadline =
                    (Instant::now() + Duration::from_secs(5)).min(quic_dial_deadline(&cfg));
                let addr = nlink_quic_server_addr(&cfg).await?;
                let server_name = tls_server_name_for_connect(&cfg);
                let tls_cfg =
                    frp::tls::client_tls_config_from_options(&frp::tls::ClientTlsOptions {
                        enable: cfg.tls_enable,
                        server_name,
                        disable_custom_first_byte: true,
                        verify: cfg.tls_verify_server_cert,
                        trusted_ca_file: &cfg.tls_trusted_ca_file,
                        use_system_ca: cfg.tls_use_system_ca,
                        client_cert_file: &cfg.tls_cert_file,
                        client_key_file: &cfg.tls_key_file,
                    })?;
                let (endpoint, conn) = frp::quic::connect_with_tls_deadline_and_options(
                    &addr,
                    None,
                    frpx_common::nlink::ALPN,
                    tls_cfg,
                    server_name,
                    deadline,
                    quic_transport_options(cfg.as_ref()),
                )
                .await?;
                Ok::<_, anyhow::Error>((addr, endpoint, conn))
            }
            .await;
            match attempt {
                Ok((addr, endpoint, conn)) => {
                    info!(%addr, alpn = "frpx-nlink", "NLink QUIC 传输已建立");
                    Some((endpoint, conn))
                }
                Err(e) => {
                    warn!(
                        "NLink QUIC 连接失败，回退到 TCP：{e:#}（本次会话没有 QUIC 多路复用 / 迁移）"
                    );
                    None
                }
            }
        } else if is_quic(&cfg.transport_protocol) {
            // Round 21 wire-quic：默认 3×4s+2×250ms=12.5s 的重试预算比默认
            // 10s 登录超时还长，第三次尝试会被外层 timeout 截断并换成通用
            // 超时。这里在 DNS 解析之前就领登录预算（与 TCP 共用 dial_budget：
            // 默认 10s → 7s，留 3s 给 Login 交换），交给 QUIC 重试循环均分并
            // 在 deadline 前返回 QUIC 专属错误。
            let deadline = quic_dial_deadline(&cfg);
            let addr = quic_server_addr(&cfg).await?;
            let server_name = tls_server_name_for_connect(&cfg);
            let tls_cfg = frp::tls::client_tls_config_from_options(&frp::tls::ClientTlsOptions {
                enable: cfg.tls_enable,
                server_name,
                disable_custom_first_byte: true,
                verify: cfg.tls_verify_server_cert,
                trusted_ca_file: &cfg.tls_trusted_ca_file,
                use_system_ca: cfg.tls_use_system_ca,
                client_cert_file: &cfg.tls_cert_file,
                client_key_file: &cfg.tls_key_file,
            })?;
            let (endpoint, conn) = frp::quic::connect_with_tls_deadline_and_options(
                &addr,
                None,
                frp::quic::ALPN,
                tls_cfg,
                server_name,
                deadline,
                quic_transport_options(cfg.as_ref()),
            )
            .await?;
            info!(%addr, "QUIC 传输已建立");
            Some((endpoint, conn))
        } else {
            None
        };

        let mux = if quic.is_none() && cfg.tcp_mux {
            let stream = raw_connect(&cfg).await?;
            // yamux 保活：
            // 0 / 官方允许的负数 = 关闭看门狗（None），默认 30 秒。
            Some(MuxSession::new(
                stream,
                MuxKeepalive::from_secs(cfg.tcp_mux_keepalive_interval.max(0) as u64),
            ))
        } else {
            None
        };
        Ok(Self {
            cfg,
            wire,
            mux,
            quic,
            udp_binary: std::sync::atomic::AtomicBool::new(false),
            udp_large: std::sync::atomic::AtomicBool::new(false),
            nlink_caps: AtomicU64::new(0),
            token_source,
        })
    }

    /// 把本会话协商出的 UDP 能力（二进制 codec + v1 `udp_large` 大报文上限）
    /// 应用到新建的数据面 `FrpConn`（UDP / SUDP 工作连接、SUDP visitor 连接）。
    ///
    /// 必须在 `FrpConn::new` 之后、任何消息收发之前调用；若连接因加解密 /
    /// 压缩 / 限流被重新包装，重建出的 `FrpConn` 还要再调用一次。
    pub(crate) fn apply_udp_caps(&self, conn: &mut frp::conn::FrpConn) {
        let ord = std::sync::atomic::Ordering::Relaxed;
        conn.set_udp_codec(self.udp_binary.load(ord));
        conn.set_udp_large(self.udp_large.load(ord));
    }

    /// 本会话协商出的 v1 单条消息上限（默认 10,240；`udp_large` 后 66,060）。
    ///
    /// 工作连接 / visitor 的**握手连接**也要继承它：`StartWorkConn`、
    /// `NewVisitorConn`、`NewVisitorConnResp` 都带线上全名，长名代理会在
    /// 握手阶段就超过默认上限。v2 使用固定帧上限，这个值对它不起作用。
    pub(crate) fn v1_max_msg_len(&self) -> i64 {
        if self.udp_large.load(std::sync::atomic::Ordering::Relaxed) {
            frp::v1::LARGE_UDP_MAX_MSG_LENGTH
        } else {
            frp::v1::DEFAULT_MAX_MSG_LENGTH
        }
    }

    /// 本会话协商出来的 NLink 能力位。
    pub(crate) fn nlink_caps(&self) -> frpx_common::nlink::Caps {
        frpx_common::nlink::Caps(self.nlink_caps.load(std::sync::atomic::Ordering::Relaxed))
    }

    /// 登录成功后由 `run_session` 写入。
    pub(crate) fn set_nlink_caps(&self, caps: frpx_common::nlink::Caps) {
        self.nlink_caps
            .store(caps.bits(), std::sync::atomic::Ordering::Relaxed);
    }

    /// 取得一条到服务端的流：QUIC 双向流、yamux stream，或一条新的 TCP（+TLS）。
    pub(crate) async fn connect(&self) -> Result<BoxStream> {
        if let Some((_ep, conn)) = &self.quic {
            let (send, recv) = conn.open_bi().await.context("在 QUIC 连接上开双向流失败")?;
            return Ok(Box::pin(frp::quic::QuicStream::new(send, recv)));
        }
        match &self.mux {
            Some(m) => m.open_stream().await,
            None => raw_connect(&self.cfg).await,
        }
    }

    /// QUIC 连接当前的本地地址（迁移前后对比用）。非 QUIC 时为 None。
    fn quic_local_addr(&self) -> Option<std::net::SocketAddr> {
        self.quic
            .as_ref()
            .and_then(|(ep, _)| frp::quic::local_addr(ep))
    }

    /// 把 QUIC 连接的本地出口换到 `local`。
    ///
    /// quinn 靠连接 ID 识别连接，换源地址不会断开在途流 —— 这正是
    /// "从 WiFi 切到 4G 不用重连"的底层机制。
    async fn rebind_quic(&self, local: std::net::SocketAddr) -> Result<()> {
        let Some((ep, _)) = &self.quic else {
            bail!("当前连接不是 QUIC，无法迁移");
        };
        frp::quic::rebind(ep, local).await
    }
}

/// 检查 QUIC 出口 IP 是否变化的周期。
///
/// 5 秒是"WiFi 切 4G 后用户能忍受的空窗"与"不要无谓唤醒"之间的折中：
/// 迁移本身是一次 `rebind`，不重建连接，所以快慢只影响切换后的恢复时间。
const QUIC_MIGRATION_INTERVAL: Duration = Duration::from_secs(5);

/// 根据上一次确认的出口 IP，判断这一轮是否需要迁移 QUIC 连接。
///
/// **不能**拿 `endpoint.local_addr()` 的 IP 当"上次出口"：NLink QUIC 以
/// `bind = None` 建连，初始 socket 绑在通配地址（`0.0.0.0` / `::`）上，
/// `local_addr()` 的 IP 只是通配地址，不是路由选出的真实出口。此前直接拿它
/// 和 `outbound_ip()` 比较，通配地址永远不相等，于是首个 tick（立刻触发）
/// 就会无谓地 rebind，在登录握手中途换掉 UDP 五元组，并打出误导性的
/// "出口已变化"日志。
///
/// 因此改为记录上一次真实的**出站** IP（任务启动时由 `outbound_ip` 探测）：
/// - 还没有基线（启动探测失败）→ 本次只建立基线，不迁移；
/// - 出站 IP 与基线相同 → 不迁移；
/// - 出站 IP 真的变了 → 返回 `新出口:0` 作为迁移目标；
/// - 当前本地地址已是新出口（非通配且等于出站 IP）→ 无需重复迁移。
fn migration_target(
    last_outbound: Option<IpAddr>,
    current_local: std::net::SocketAddr,
    outbound: IpAddr,
) -> Option<std::net::SocketAddr> {
    let previous = last_outbound?;
    if previous == outbound {
        return None;
    }
    if !current_local.ip().is_unspecified() && current_local.ip() == outbound {
        return None;
    }
    Some(std::net::SocketAddr::new(outbound, 0))
}

/// 迁移器的单轮：探测真实出站 IP，仅在它相对基线发生变化时 rebind。
///
/// 返回 `false` 表示链路已经不是 QUIC（例如 NLink QUIC 建连失败、回退到了
/// TCP），看门狗应退出；探测失败（`None`）时保留原基线，下一轮继续试。
async fn poll_quic_migration<F, Fut>(
    link: &ServerLink,
    last_outbound: &mut Option<IpAddr>,
    server: std::net::SocketAddr,
    probe_outbound: &mut F,
) -> bool
where
    F: FnMut(std::net::SocketAddr) -> Fut,
    Fut: std::future::Future<Output = Option<IpAddr>>,
{
    let Some(cur) = link.quic_local_addr() else {
        return false;
    };
    let Some(ip) = probe_outbound(server).await else {
        return true;
    };
    match migration_target(*last_outbound, cur, ip) {
        // 首次观察或出口未变：只刷新基线，不扰动在途连接。
        None => *last_outbound = Some(ip),
        Some(target) => match link.rebind_quic(target).await {
            Ok(()) => {
                *last_outbound = Some(ip);
                info!(from = %cur, to = %target, "QUIC 连接已迁移到新的本地出口");
            }
            // 迁移失败时保留旧基线：下一轮若出口仍不同会再试一次。
            Err(e) => warn!("QUIC 连接迁移失败：{e:#}"),
        },
    }
    true
}

/// NLink QUIC 迁移看门狗主循环。
///
/// 抽成独立函数是为了让测试能注入"出站 IP 探测"并直接驱动单轮逻辑。
/// 基线在进入 ticker 之前就用任务启动时的 `outbound_ip` 建立，所以首次
/// tick（Tokio 的 `interval` 第一拍立即触发）在出口未变时不会 rebind。
async fn run_quic_migrator<F, Fut>(
    link: std::sync::Weak<ServerLink>,
    server: std::net::SocketAddr,
    period: Duration,
    mut probe_outbound: F,
) where
    F: FnMut(std::net::SocketAddr) -> Fut,
    Fut: std::future::Future<Output = Option<IpAddr>>,
{
    let mut last_outbound = probe_outbound(server).await;
    let mut ticker = interval(period);
    loop {
        ticker.tick().await;
        let Some(link) = link.upgrade() else {
            break;
        };
        if !poll_quic_migration(&link, &mut last_outbound, server, &mut probe_outbound).await {
            break;
        }
    }
}

/// 网络切换自动迁移：每 5 秒看一次"到服务端的出口 IP 变了没"。
///
/// 用一个 `Weak` 持有 `ServerLink`：会话结束、链路被回收后这个任务自己退出，
/// 不会因为"迁移器还活着"把整条连接（以及它的 QUIC endpoint）留着不放。
pub(crate) fn spawn_quic_migrator(link: std::sync::Weak<ServerLink>, cfg: Arc<ClientConfig>) {
    tokio::spawn(async move {
        let Ok(server) = nlink_quic_server_addr(&cfg).await else {
            return;
        };
        run_quic_migrator(link, server, QUIC_MIGRATION_INTERVAL, outbound_ip).await;
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn nlink_quic_门控看运行期开关与编译期能力() {
        let mut cfg = ClientConfig::default();
        cfg.nlink.quic = true;
        // 总开关关着：无论怎么配都不尝试。
        cfg.nlink.enable = false;
        assert!(!nlink_quic_requested(&cfg));

        cfg.nlink.enable = true;
        // 只写 quic = true、features 留空：便利开关必须生效，
        // 不能被"裸 features 列表里没有 quic"挡成 TCP。
        assert_eq!(
            nlink_quic_requested(&cfg),
            frpx_common::nlink::compiled_caps().contains(frpx_common::nlink::CAP_QUIC),
            "quic = true 应由便利开关隐式启用"
        );

        cfg.nlink.quic = false;
        assert!(
            !nlink_quic_requested(&cfg),
            "显式关掉 quic 时即使 features 里写了也不应尝试"
        );
    }

    /// Round 21 dial-sni：QUIC（标准 / NLink）的 `serverName` 也不能带 IPv6
    /// 方括号或 `%zone`——quinn 内部 `ServerName::try_from` 与 rustls 一样不认。
    /// 显式 `tls.serverName` 仍优先，普通地址 / 域名保持原样。
    #[test]
    fn quic_server_name_strips_scoped_ipv6_and_prefers_tls_server_name() {
        let mut cfg = ClientConfig {
            server_addr: "fe80::1%55".into(),
            ..Default::default()
        };
        assert_eq!(tls_server_name_for_connect(&cfg), "fe80::1");
        cfg.server_addr = "[fe80::1%55]".into();
        assert_eq!(tls_server_name_for_connect(&cfg), "fe80::1");
        cfg.server_addr = "127.0.0.1".into();
        assert_eq!(tls_server_name_for_connect(&cfg), "127.0.0.1");
        cfg.tls_server_name = "tls.example.com".into();
        assert_eq!(tls_server_name_for_connect(&cfg), "tls.example.com");
    }

    #[test]
    fn migration_target_只认真实出站_ip_变化() {
        let wildcard_v4: std::net::SocketAddr = "0.0.0.0:57403".parse().unwrap();
        let wildcard_v6: std::net::SocketAddr = "[::]:57403".parse().unwrap();
        let a: IpAddr = "127.0.0.1".parse().unwrap();
        let b: IpAddr = "127.0.0.2".parse().unwrap();
        let c: IpAddr = "2001:db8::1".parse().unwrap();

        // 没有基线（启动探测失败）：第一次观察只建立基线，不迁移。
        assert_eq!(migration_target(None, wildcard_v4, a), None);
        assert_eq!(migration_target(None, wildcard_v6, c), None);

        // 首个 tick：基线来自启动时的 outbound_ip，通配 local_addr 不能让它误判。
        assert_eq!(migration_target(Some(a), wildcard_v4, a), None);
        assert_eq!(migration_target(Some(c), wildcard_v6, c), None);

        // 真实出口 IP 变化：必须返回新 IP + 由内核选端口。
        assert_eq!(
            migration_target(Some(a), wildcard_v4, b),
            Some("127.0.0.2:0".parse().unwrap())
        );
        assert_eq!(
            migration_target(Some(a), wildcard_v6, c),
            Some("[2001:db8::1]:0".parse().unwrap())
        );

        // 基线已更新到当前出口：保持不变时不再迁移。
        let bound_b: std::net::SocketAddr = "127.0.0.2:4567".parse().unwrap();
        assert_eq!(migration_target(Some(b), bound_b, b), None);
        assert_eq!(
            migration_target(Some(b), bound_b, a),
            Some("127.0.0.1:0".parse().unwrap())
        );

        // 已经绑定在新出口上（非通配），无需重复迁移。
        assert_eq!(migration_target(Some(a), bound_b, b), None);
    }

    /// 真实 QUIC 连接上的探测：首次 tick 的 `local_addr` 是通配地址，不能因此
    /// 触发迁移；只有出站 IP 真的变化（用回环别名 127.0.0.2 模拟 WiFi→4G）
    /// 才必须 rebind 到新 IP，且连接仍能收发。
    #[tokio::test]
    async fn quic_迁移器_首次通配_tick_不迁移_出口变化才迁移() {
        let server = frp::quic::listen_with_alpn(
            &"127.0.0.1:0".parse().expect("服务端地址"),
            frpx_common::nlink::ALPN,
        )
        .await
        .expect("监听 NLink QUIC");
        let server_addr = server.local_addr().expect("服务端本地地址");
        let accept = frp::quic::spawn_stream_acceptor(server, |mut stream, _peer| async move {
            let mut buf = [0u8; 64];
            loop {
                match stream.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if stream.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });

        let (endpoint, conn) = frp::quic::connect_with_timeout_alpn(
            &server_addr,
            None,
            frpx_common::nlink::ALPN,
            Duration::from_secs(5),
        )
        .await
        .expect("NLink QUIC 握手");
        let link = ServerLink {
            cfg: Arc::new(ClientConfig::default()),
            wire: frp::WireVersion::V2,
            mux: None,
            quic: Some((endpoint, conn)),
            udp_binary: std::sync::atomic::AtomicBool::new(false),
            udp_large: std::sync::atomic::AtomicBool::new(false),
            nlink_caps: AtomicU64::new(0),
            token_source: None,
        };

        let before = link.quic_local_addr().expect("QUIC 当前本地地址");
        assert!(
            before.ip().is_unspecified(),
            "bind=None 的初始 local_addr 应是通配地址（0.0.0.0/::），实际 {before}"
        );
        let outbound_a = outbound_ip(server_addr).await.expect("探测出站 IP");
        // Linux/Windows 可用 127.0.0.2 回环别名模拟出口切换；macOS 默认 lo0
        // 只有 127.0.0.1，此时改用本机出站网卡地址作为第二个可绑定出口。
        let mut alternate = None;
        for candidate in ["127.0.0.2", "127.0.0.3"] {
            let ip: IpAddr = candidate.parse().expect("回环别名");
            if ip != outbound_a && std::net::UdpSocket::bind((ip, 0)).is_ok() {
                alternate = Some(ip);
                break;
            }
        }
        if alternate.is_none() {
            let external_probe: std::net::SocketAddr = "192.0.2.1:80".parse().unwrap();
            if let Some(ip) = outbound_ip(external_probe).await {
                if ip != outbound_a
                    && !ip.is_unspecified()
                    && std::net::UdpSocket::bind((ip, 0)).is_ok()
                {
                    alternate = Some(ip);
                }
            }
        }
        let outbound_b = alternate.expect("需要第二个本机可绑定的 IPv4 才能验证 QUIC 出口迁移");
        assert_ne!(outbound_a, outbound_b);

        // 模拟任务启动时的基线探测：第一次 tick 出口没变，通配 local_addr 不能让
        // 迁移器误以为出口变了。
        let mut baseline = Some(outbound_a);
        let mut unchanged = |_: std::net::SocketAddr| async move { Some(outbound_a) };
        assert!(poll_quic_migration(&link, &mut baseline, server_addr, &mut unchanged).await);
        let after_first_tick = link.quic_local_addr().expect("tick 后本地地址");
        assert_eq!(
            after_first_tick, before,
            "首个 tick 出口未变时不得 rebind（端口和通配 IP 都应保持）"
        );
        assert_eq!(baseline, Some(outbound_a));

        // 真实出口变化：必须迁到新 IP 的新端口。
        let mut changed = |_: std::net::SocketAddr| async move { Some(outbound_b) };
        assert!(poll_quic_migration(&link, &mut baseline, server_addr, &mut changed).await);
        let after_change = link.quic_local_addr().expect("迁移后本地地址");
        assert_eq!(after_change.ip(), outbound_b, "出口 IP 变化必须触发 rebind");
        assert_ne!(
            after_change.port(),
            before.port(),
            "rebind 之后本地 UDP 端口必须真的换掉"
        );
        assert_eq!(baseline, Some(outbound_b), "迁移成功后基线应更新");

        // 迁移后同一条 QUIC 连接（CID）应仍能收发数据。
        let conn = &link.quic.as_ref().expect("QUIC").1;
        let mut buf = [0u8; 64];
        let mut ok = false;
        for _ in 0..40 {
            let Ok((mut send, mut recv)) = conn.open_bi().await else {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            };
            if send.write_all(b"after").await.is_err() {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
            match tokio::time::timeout(Duration::from_millis(300), recv.read(&mut buf)).await {
                Ok(Ok(Some(n))) if &buf[..n] == b"after" => {
                    ok = true;
                    break;
                }
                _ => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        }
        assert!(ok, "迁移后 QUIC 连接必须仍能收发数据");

        // 出口再切一次：基线应已更新，所以还能检测到下一次真实变化。
        let mut changed_back = |_: std::net::SocketAddr| async move { Some(outbound_a) };
        assert!(poll_quic_migration(&link, &mut baseline, server_addr, &mut changed_back).await);
        let after_back = link.quic_local_addr().expect("再次迁移后本地地址");
        assert_eq!(after_back.ip(), outbound_a, "第二次真实变化也必须迁移");
        assert_ne!(after_back.port(), after_change.port());

        // 出口不变时再 tick 一次：不应再换端口。
        let mut stable = |_: std::net::SocketAddr| async move { Some(outbound_a) };
        assert!(poll_quic_migration(&link, &mut baseline, server_addr, &mut stable).await);
        assert_eq!(
            link.quic_local_addr(),
            Some(after_back),
            "出口稳定时不得重复 rebind"
        );

        link.quic
            .as_ref()
            .expect("QUIC")
            .0
            .close(0u32.into(), b"bye");
        accept.abort();
    }

    /// Round 21 wire-quic：默认配置（`dialServerTimeout = 10`）下，标准 QUIC
    /// 在 UDP 黑洞上必须按登录预算停下并返回 QUIC 专属错误。测试注入 2 秒
    /// 登录总预算（`dial_budget` 后只给 QUIC 1 秒），不真等默认 7 秒；但重试
    /// 次数 / 单次上限 / 重试间隔仍用默认常量，旧的 12.5 秒循环会在这里超时。
    #[tokio::test]
    async fn 默认配置_udp_黑洞_在注入短登录预算内返回_quic_专属错误() {
        let mut cfg = ClientConfig::default();
        assert_eq!(cfg.dial_server_timeout, 10, "默认配置应使用 10 秒登录超时");
        assert_eq!(cfg.transport_protocol, "tcp", "默认传输是 TCP");
        cfg.transport_protocol = "quic".into();

        // 占住一个 UDP 端口当黑洞：不回复任何 QUIC 包，测试结束前不释放。
        let held = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("绑定 UDP 黑洞");
        cfg.server_port = i64::from(held.local_addr().expect("黑洞地址").port());
        let addr = quic_server_addr(&cfg).await.expect("解析本地 QUIC 地址");
        let server_name = tls_server_name_for_connect(&cfg);
        let tls_cfg = frp::tls::client_tls_config_from_options(&frp::tls::ClientTlsOptions {
            enable: cfg.tls_enable,
            server_name,
            disable_custom_first_byte: true,
            verify: cfg.tls_verify_server_cert,
            trusted_ca_file: &cfg.tls_trusted_ca_file,
            use_system_ca: cfg.tls_use_system_ca,
            client_cert_file: &cfg.tls_cert_file,
            client_key_file: &cfg.tls_key_file,
        })
        .expect("默认配置的 TLS 客户端配置");

        // 注入短总预算：2 秒登录预算 → QUIC 1 秒（三次尝试各约 166ms + 2×250ms）。
        let deadline = crate::dial::quic_dial_deadline_for(Duration::from_secs(2));
        let started = tokio::time::Instant::now();
        let err = frp::quic::connect_with_tls_deadline(
            &addr,
            None,
            frp::quic::ALPN,
            tls_cfg,
            server_name,
            deadline,
        )
        .await
        .expect_err("UDP 黑洞必须失败");
        let elapsed = started.elapsed();
        let msg = format!("{err:#}");

        assert!(
            msg.contains("连续 3 次 QUIC 握手都没成功"),
            "三次重试都要跑完并保留 QUIC 专属错误（不能被外层 timeout 换成通用错误）：{msg}"
        );
        assert!(
            msg.contains("UDP 无回应"),
            "应保留 UDP 无回应的排查提示：{msg}"
        );
        assert!(
            elapsed >= Duration::from_millis(700),
            "应跑完注入的 1 秒 QUIC 预算，而不是立刻放弃，实际耗时 {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_millis(2_000),
            "不能退回旧的 4 秒单次 / 12.5 秒总重试预算，实际耗时 {elapsed:?}"
        );
        drop(held);
    }
}
