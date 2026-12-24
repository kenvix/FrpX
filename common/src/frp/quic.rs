//! QUIC 传输层（`transport.protocol = "quic"`）。
//!
//! ## 为什么值得单独做一层
//!
//! 默认传输是 `TCP -> [TLS] -> [yamux] -> frp v2`。换成 QUIC 之后变成
//! `QUIC -> frp v2`：加密与多路复用都由 QUIC 自己提供，于是
//!
//! - **握手 RTT 更少**：QUIC 把传输握手与加密握手合并，1-RTT（重连 0-RTT），
//!   而 TCP + TLS1.3 是 1（TCP）+ 1（TLS）= 2 RTT，弱网/高延迟链路上差别明显；
//! - **弱网更抗丢包**：TCP 丢一个包会阻塞整条连接上所有流（队头阻塞），
//!   QUIC 的流之间互相独立；
//! - **天然多路复用**：不需要 yamux，一条 QUIC 连接上的每条流就是一条 frp 连接。
//!
//! 证书沿用与 TLS 传输一样的策略：服务端自签、客户端不校验 ——
//! 真正的身份靠 frp 的 `token` 与 stcp/xtcp 的密钥，不靠 CA。

use std::{
    net::SocketAddr,
    pin::Pin,
    sync::{Arc, OnceLock},
    task::{Context, Poll},
    time::Duration,
};

use anyhow::{anyhow, Context as _, Result};
use quinn::{RecvStream, SendStream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Instant;

use crate::frp::tls::crypto_provider;

/// 官方 QUIC 的 ALPN 标识（`NextProtos = []string{"frp"}`）。
pub const ALPN: &[u8] = b"frp";
/// 服务端名字：证书自签且跳过校验，但 rustls 要求它是合法 DNS 名。
pub const SERVER_NAME: &str = "frpx.frp";

/// 服务端入站握手阶段的最长等待（对齐 quic-go 的 `HandshakeIdleTimeout`，默认 5s）。
///
/// 与客户端单次拨号的 `HANDSHAKE_TIMEOUT`（4s）不是同一个预算：这个只约束
/// 服务端从收到 Initial 到握手完成的半开阶段。握手完成后的连接由
/// [`QuicTransportOptions::max_idle_timeout`]（默认 30s，官方
/// `transport.quic.maxIdleTimeout`）管理。
pub const HANDSHAKE_IDLE_TIMEOUT: Duration = Duration::from_secs(5);

/// 官方 `transport.quic.keepalivePeriod` 默认值（10 秒）。
pub const DEFAULT_QUIC_KEEPALIVE_PERIOD: Duration = Duration::from_secs(10);
/// 官方 `transport.quic.maxIdleTimeout` 默认值（30 秒）。
pub const DEFAULT_QUIC_MAX_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// 官方 `transport.quic.maxIncomingStreams` 默认值（100000 条双向流）。
pub const DEFAULT_QUIC_MAX_INCOMING_STREAMS: u64 = 100_000;

/// `[transport.quic]`（官方 `transport.quic.*`）对应的 quinn 传输参数。
///
/// 官方 `pkg/config/v1/common.go` 的 `QUICOptions.Complete()` 用 `util.EmptyOr`
/// 把 0 折算成默认值；这里用 [`Self::from_secs`] 保持同一语义。
///
/// `quinn` 自身的默认值差得很多：`keep_alive_interval=None`、
/// `max_idle_timeout=30s`、`max_concurrent_bidi_streams=100`。不把
/// `maxIncomingStreams` 传进去，一条 QUIC 连接最多只能同时有 100 条 bidi
/// stream（1 条控制流 + 99 条工作流），第 100 条之后的 `open_bi()` 会等流
/// 配额释放；官方默认是 100000。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct QuicTransportOptions {
    /// 心跳间隔；默认 10s。
    pub keepalive_period: Duration,
    /// 空闲超时；默认 30s。
    pub max_idle_timeout: Duration,
    /// 对端可同时打开的入站双向流上限；默认 100000。
    pub max_incoming_streams: u64,
}

impl Default for QuicTransportOptions {
    fn default() -> Self {
        Self {
            keepalive_period: DEFAULT_QUIC_KEEPALIVE_PERIOD,
            max_idle_timeout: DEFAULT_QUIC_MAX_IDLE_TIMEOUT,
            max_incoming_streams: DEFAULT_QUIC_MAX_INCOMING_STREAMS,
        }
    }
}

impl QuicTransportOptions {
    /// 由配置里的秒数构造；`0` 按官方 `util.EmptyOr` 语义回落默认值。
    pub fn from_secs(
        keepalive_period: u64,
        max_idle_timeout: u64,
        max_incoming_streams: u64,
    ) -> Self {
        let d = Self::default();
        Self {
            keepalive_period: if keepalive_period == 0 {
                d.keepalive_period
            } else {
                Duration::from_secs(keepalive_period)
            },
            max_idle_timeout: if max_idle_timeout == 0 {
                d.max_idle_timeout
            } else {
                Duration::from_secs(max_idle_timeout)
            },
            max_incoming_streams: if max_incoming_streams == 0 {
                d.max_incoming_streams
            } else {
                max_incoming_streams
            },
        }
    }
}

/// 按给定 `transport.quic` 选项构造 quinn 传输配置。
///
/// 注意：quinn 没有独立的握手超时，`max_idle_timeout` 同样作用于握手阶段；
/// 服务端半开握手必须由 [`accept_handshake`] 的 [`HANDSHAKE_IDLE_TIMEOUT`]
/// 收紧到 5s（quic-go 默认值）。
fn transport_config_with(opts: QuicTransportOptions) -> Arc<quinn::TransportConfig> {
    let mut t = quinn::TransportConfig::default();
    t.keep_alive_interval(if opts.keepalive_period.is_zero() {
        None
    } else {
        Some(opts.keepalive_period)
    });
    // quinn 的 `IdleTimeout` 以毫秒 VarInt 表示；把过大的配置夹到安全范围，
    // 避免 `try_into()` 失败时直接 panic。
    let idle_secs = opts
        .max_idle_timeout
        .as_secs()
        .min(u64::from(u32::MAX) / 1000);
    let _ = t.max_idle_timeout(Some(
        Duration::from_secs(idle_secs)
            .try_into()
            .expect("clamped idle timeout fits"),
    ));
    // 官方 `MaxIncomingStreams` 约束的是双向流。quinn 默认只有 100，必须显式设置。
    let incoming = quinn::VarInt::from_u64(opts.max_incoming_streams).unwrap_or(quinn::VarInt::MAX);
    t.max_concurrent_bidi_streams(incoming);
    Arc::new(t)
}

type ServerConfigCache = std::sync::Mutex<
    std::collections::HashMap<(Vec<u8>, QuicTransportOptions), quinn::ServerConfig>,
>;

static SERVER_CFG: OnceLock<ServerConfigCache> = OnceLock::new();

/// 服务端 QUIC 配置（自签证书），使用官方默认 QUIC 传输参数。
///
/// 缓存按 **ALPN + 传输参数** 分桶。
///
/// 0.6.x 用的是单槽 `OnceLock`，命中时还断言"本次 ALPN 必须与首次一致"。
/// NLink 需要一个自己的 ALPN（`frpx-nlink`）与标准 frp 的 `frp` 并存，
/// 单槽缓存就必然撞车。现在每个 ALPN 各存一份，两条路径互不影响。
pub fn server_config(alpn: &[u8]) -> Result<quinn::ServerConfig> {
    server_config_with_options(alpn, QuicTransportOptions::default())
}

/// 同 [`server_config`]，但带上 `transport.quic.*` 选项。
pub fn server_config_with_options(
    alpn: &[u8],
    opts: QuicTransportOptions,
) -> Result<quinn::ServerConfig> {
    let cache = SERVER_CFG.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()));
    let key = (alpn.to_vec(), opts);
    {
        let g = cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(c) = g.get(&key) {
            return Ok(c.clone());
        }
    }
    // 官方 server/service.go：`quicTLSCfg := tlsConfig.Clone(); NextProtos=["frp"]`。
    // 必须复用 `transport.tls` 的证书 / mTLS 校验配置，不能另生成一张忽略
    // certFile、keyFile、trustedCaFile 的自签证书（否则 QUIC 与 TLS 传输
    // 的信任设置不一致）。
    let mut tls = (*crate::frp::tls::server_config()?).clone();
    tls.alpn_protocols = vec![alpn.to_vec()];

    let quic_cfg = quinn::crypto::rustls::QuicServerConfig::try_from(tls)
        .map_err(|e| anyhow!("构造 QUIC 服务端配置失败：{e}"))?;
    let mut cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_cfg));
    cfg.transport_config(transport_config_with(opts));
    cache
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(key, cfg.clone());
    Ok(cfg)
}

/// 客户端 QUIC 配置（跳过证书校验），使用官方默认传输参数。
pub fn client_config(alpn: &[u8]) -> Result<quinn::ClientConfig> {
    client_config_with_options(alpn, QuicTransportOptions::default())
}

/// 同 [`client_config`]，但带上 `transport.quic.*` 选项。
pub fn client_config_with_options(
    alpn: &[u8],
    opts: QuicTransportOptions,
) -> Result<quinn::ClientConfig> {
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{DigitallySignedStruct, SignatureScheme};

    #[derive(Debug)]
    struct SkipVerify;

    impl ServerCertVerifier for SkipVerify {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _m: &[u8],
            _c: &CertificateDer<'_>,
            _d: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _m: &[u8],
            _c: &CertificateDer<'_>,
            _d: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            crypto_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    let mut tls = rustls::ClientConfig::builder_with_provider(crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| anyhow!("TLS 版本配置失败：{e}"))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(SkipVerify))
        .with_no_client_auth();
    tls.alpn_protocols = vec![alpn.to_vec()];

    let quic_cfg = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
        .map_err(|e| anyhow!("构造 QUIC 客户端配置失败：{e}"))?;
    let mut cfg = quinn::ClientConfig::new(Arc::new(quic_cfg));
    cfg.transport_config(transport_config_with(opts));
    Ok(cfg)
}

/// 用已构造好的 rustls 客户端配置建立 QUIC 配置（设置官方 ALPN），使用默认传输参数。
pub fn client_config_with_rustls(
    tls: Arc<rustls::ClientConfig>,
    alpn: &[u8],
) -> Result<quinn::ClientConfig> {
    client_config_with_rustls_and_options(tls, alpn, QuicTransportOptions::default())
}

/// 同 [`client_config_with_rustls`]，但带上 `transport.quic.*` 选项。
pub fn client_config_with_rustls_and_options(
    tls: Arc<rustls::ClientConfig>,
    alpn: &[u8],
    opts: QuicTransportOptions,
) -> Result<quinn::ClientConfig> {
    let mut inner = (*tls).clone();
    inner.alpn_protocols = vec![alpn.to_vec()];
    let quic_cfg = quinn::crypto::rustls::QuicClientConfig::try_from(inner)
        .map_err(|e| anyhow!("构造 QUIC 客户端配置失败：{e}"))?;
    let mut cfg = quinn::ClientConfig::new(Arc::new(quic_cfg));
    cfg.transport_config(transport_config_with(opts));
    Ok(cfg)
}

/// 服务端监听一个 UDP 端口。
pub async fn listen(addr: &SocketAddr) -> Result<quinn::Endpoint> {
    listen_with_options(addr, ALPN, QuicTransportOptions::default()).await
}

/// 同 [`listen`]，但用指定的 ALPN（NLink 走 `b"frpx-nlink"`）。
pub async fn listen_with_alpn(addr: &SocketAddr, alpn: &[u8]) -> Result<quinn::Endpoint> {
    listen_with_options(addr, alpn, QuicTransportOptions::default()).await
}

/// 同 [`listen_with_alpn`]，并带上 `transport.quic.*` 选项。
pub async fn listen_with_options(
    addr: &SocketAddr,
    alpn: &[u8],
    opts: QuicTransportOptions,
) -> Result<quinn::Endpoint> {
    let sock = tokio::net::UdpSocket::bind(addr)
        .await
        .with_context(|| format!("监听 QUIC 端口 {addr} 失败"))?;
    quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(server_config_with_options(alpn, opts)?),
        sock.into_std().context("转换 UDP socket 失败")?,
        Arc::new(quinn::TokioRuntime),
    )
    .context("创建 QUIC endpoint 失败")
}

/// 把 endpoint 的本地 UDP socket 换到 `local`（QUIC 连接迁移）。
///
/// quinn 用**连接 ID** 而不是四元组识别连接，所以换源地址后在途连接不会断
/// —— 这正是 QUIC 能做"网络切换无感"的原因。这里把"建 socket + rebind"
/// 两件事包起来，调用方只需要关心"我想换到哪个本地地址"。
pub async fn rebind(endpoint: &quinn::Endpoint, local: SocketAddr) -> Result<()> {
    let sock = tokio::net::UdpSocket::bind(local)
        .await
        .with_context(|| format!("绑定迁移目标地址 {local} 失败"))?;
    endpoint
        .rebind(sock.into_std().context("转换 UDP socket 失败")?)
        .with_context(|| format!("把 QUIC endpoint 迁移到 {local} 失败"))?;
    Ok(())
}

/// endpoint 当前绑定的本地地址。
pub fn local_addr(endpoint: &quinn::Endpoint) -> Option<SocketAddr> {
    endpoint.local_addr().ok()
}

/// 服务端接受一条入站 QUIC 握手失败的原因。
#[derive(Debug)]
pub enum AcceptHandshakeError {
    /// `incoming.accept()` 本身失败（例如入站连接在排队期间已被关闭）。
    Accept(quinn::ConnectionError),
    /// 握手等待返回错误（TLS 失败、对端关闭等）。
    Handshake(quinn::ConnectionError),
    /// 在注入的 deadline 内未完成握手；半开连接已随 future drop 被关闭。
    Timeout(Duration),
}

impl std::fmt::Display for AcceptHandshakeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Accept(e) => write!(f, "接受 QUIC 连接失败：{e}"),
            Self::Handshake(e) => write!(f, "QUIC 握手失败：{e}"),
            Self::Timeout(timeout) => write!(
                f,
                "QUIC 握手超时（{}）：对端在握手阶段沉默，已关闭半开连接",
                describe_timeout(*timeout)
            ),
        }
    }
}

impl std::error::Error for AcceptHandshakeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Accept(e) | Self::Handshake(e) => Some(e),
            Self::Timeout(_) => None,
        }
    }
}

/// 接受一条入站 QUIC 连接，并在 [`HANDSHAKE_IDLE_TIMEOUT`]（5s）内完成握手。
///
/// quinn 没有独立的握手定时器：握手期间的包也会续 `max_idle_timeout`（60s）。
/// 这里用同一个 deadline 包住 `incoming.accept()` 与 `Connecting::await`：
/// 超时后 `Connecting`（或尚未 accept 的 `Incoming`）被 drop，quinn 会发送
/// CONNECTION_CLOSE 并释放半开连接，因此卡住的握手不会占用 pending 表 60 秒。
///
/// 这只约束“建立连接”阶段；返回的 `Connection` 之后仍按 60s idle timeout 管理。
pub async fn accept_handshake(
    incoming: quinn::Incoming,
) -> Result<quinn::Connection, AcceptHandshakeError> {
    accept_handshake_with_timeout(incoming, HANDSHAKE_IDLE_TIMEOUT).await
}

/// 同 [`accept_handshake`]，但允许注入握手超时（测试用短超时，避免真等 5 秒）。
pub async fn accept_handshake_with_timeout(
    incoming: quinn::Incoming,
    timeout: Duration,
) -> Result<quinn::Connection, AcceptHandshakeError> {
    let deadline = Instant::now() + timeout;
    let connecting = incoming.accept().map_err(AcceptHandshakeError::Accept)?;
    match tokio::time::timeout_at(deadline, connecting).await {
        Ok(Ok(conn)) => Ok(conn),
        Ok(Err(e)) => Err(AcceptHandshakeError::Handshake(e)),
        Err(_) => Err(AcceptHandshakeError::Timeout(timeout)),
    }
}

/// 在 endpoint 上循环接受连接，每条**双向流**都交给 `handler`。
///
/// 用 `Fn` 而不是 `FnMut`：handler 会被多个连接、多条流并发调用，
/// 需要共享同一份状态（服务端的 `Registry` 就装在它的闭包里）。
///
/// 返回的 `JoinHandle` 在 endpoint 被关闭（`endpoint.close()`）后结束。
/// 单个连接 / 单条流的错误只记日志，不影响其它流 —— QUIC 的多路复用
/// 本来就是"一条流坏了不该拖垮别的"。
pub fn spawn_stream_acceptor<F, Fut>(
    endpoint: quinn::Endpoint,
    handler: F,
) -> tokio::task::JoinHandle<()>
where
    F: Fn(QuicStream, SocketAddr) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let handler = Arc::new(handler);
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let handler = handler.clone();
            tokio::spawn(async move {
                let conn = match accept_handshake(incoming).await {
                    Ok(c) => c,
                    Err(e) => {
                        tracing::debug!("{e}");
                        return;
                    }
                };
                let peer = conn.remote_address();
                tracing::debug!(%peer, "QUIC 连接建立");
                loop {
                    match conn.accept_bi().await {
                        Ok((send, recv)) => {
                            let handler = handler.clone();
                            tokio::spawn(async move {
                                handler(QuicStream::new(send, recv), peer).await;
                            });
                        }
                        Err(quinn::ConnectionError::ApplicationClosed(_)) => break,
                        Err(e) => {
                            tracing::debug!(%peer, "QUIC 连接结束：{e}");
                            break;
                        }
                    }
                }
            });
        }
    })
}

/// 客户端连到服务端。
///
/// 返回 `(endpoint, 已握手好的连接)`。
///
/// 必须把 `Connection` 交回调用方：quinn 的最后一个连接句柄被 drop 时连接会
/// 立刻关闭，所以不能"连上就丢"。之后每条 frp 连接都是这条 QUIC 连接上的
/// 一条双向流（QUIC 原生多路复用，比一条 TCP 一条连接省得多）。
pub async fn connect(
    server: &SocketAddr,
    bind: Option<SocketAddr>,
) -> Result<(quinn::Endpoint, quinn::Connection)> {
    connect_with_alpn(server, bind, ALPN).await
}

/// 同 [`connect`]，但用指定的 ALPN（NLink 走 `b"frpx-nlink"`）。
pub async fn connect_with_alpn(
    server: &SocketAddr,
    bind: Option<SocketAddr>,
    alpn: &[u8],
) -> Result<(quinn::Endpoint, quinn::Connection)> {
    connect_with_retry(server, bind, alpn, HANDSHAKE_TIMEOUT, HANDSHAKE_ATTEMPTS).await
}

/// 单次 QUIC 握手的最长等待。
///
/// 为什么必须显式设：QUIC 跑在 UDP 上，"对面根本没在听这个端口"是**静默**的 ——
/// 数据报扔掉，没有 RST、没有 ICMP 通知应用层。服务端没配
/// `transport_protocol = "quic"`（两端不一致）时，客户端会一直卡在握手上，
/// 直到 60s 的 idle timeout 才失败，而期间日志里一个字都没有。
///
/// 这是实测踩到的：Linux 冒烟里 quic 客户端启动后静坐 13 秒、零日志，
/// 看上去像"卡死"，实际只是没人回包。所以给一个短超时 + 能直接照做的提示。
///
/// 4 秒是怎么定的：QUIC 的 Initial 只要一个 RTT 就能拿到回包，公网 RTT 按 200ms
/// 算也只用掉 5% 的预算；就算首飞丢了，quinn 还会按 PTO（初始约 1s）再重传一次，
/// 4 秒足够覆盖"首包丢 + 一次重传"。真正要防的不是"等得不够久"，
/// 而是"等太久会让一次丢包变成几十秒不可用"——一秒钟的丢包不该陪上十秒钟的等待。
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(4);

/// 握手失败时一共尝试几次。**每次都会换一个新的本地 UDP 端口重新来过。**
///
/// 为什么是"换端口重试"而不是"在同一个 socket 上多等一会儿"：
///
/// UDP 的首飞丢包在公网上是常态，而且**丢法往往是按流的** —— 中间设备（NAT、
/// 防火墙、运营商的 DPI/限速设备）会先对一个新五元组做策略判定，判定窗口内这个
/// 流的包被整批吞掉。此时同一条流上重传多少次都没用，**换一个源端口立刻就好**。
///
/// 这是实测踩到的：某云主机上装了第三方 DPI（nft `queue` 进 NFQUEUE，再由用户态
/// 程序判定），它对**所有网卡、连回环 `lo` 一起**生效，并偶发地吞掉新建 UDP 流的
/// 头几个包。当时用 strace 抓客户端系统调用，`sendto()` 全部返回 1200（成功交给
/// 内核），而 tcpdump 在设备层一个包都抓不到 —— 包在内核 netfilter 里就没了。
/// 表现就是冒烟里 QUIC 正向用例 1/8 ~ 1/4 概率失败。
///
/// 3 次 × 4 秒 + 2 次间隔 ≈ 12.5 秒封顶：比原来"单次等 10 秒"放弃得还早一点，
/// 但成功概率高得多（3 条互相独立的流 vs 1 条）。
///
/// 注意：这是**没有调用方 deadline** 时的默认预算。登录路径的实际预算来自
/// `dialServerTimeout`，见 [`connect_with_tls_deadline`]；否则默认 12.5 秒会
/// 超过默认 10 秒登录超时，第三次尝试被外层 timeout 截断。
const HANDSHAKE_ATTEMPTS: u32 = 3;

/// 换端口重试前的间隔。
///
/// 给中间设备一点时间更新策略/表项，也避免三次都撞在同一个判定窗口里。
const HANDSHAKE_RETRY_DELAY: Duration = Duration::from_millis(250);

/// 带重试的 `connect_with_timeout`：逐次换新的本地端口，直到成功或用完次数。
///
/// `bind` 为 `None` 时每次都由内核分配一个新端口，这正是能从"按流丢包"里
/// 恢复过来的原因；显式指定了 `bind` 的调用方（测试）会复用同一个端口，
/// 此时重试退化成了"多试几次"，仍然不会更差。
async fn connect_with_retry(
    server: &SocketAddr,
    bind: Option<SocketAddr>,
    alpn: &[u8],
    attempt_timeout: Duration,
    attempts: u32,
) -> Result<(quinn::Endpoint, quinn::Connection)> {
    let attempts = attempts.max(1);
    let cfg = client_config(alpn)?;
    let deadline = Instant::now() + default_retry_budget(attempt_timeout, attempts);
    connect_with_retry_config(
        server,
        bind,
        cfg,
        SERVER_NAME,
        attempt_timeout,
        attempts,
        deadline,
    )
    .await
}

/// 没有调用方 deadline 时的总重试预算：默认 `3 × 4s + 2 × 250ms = 12.5s`。
fn default_retry_budget(attempt_timeout: Duration, attempts: u32) -> Duration {
    let attempts = attempts.max(1);
    attempt_timeout * attempts + HANDSHAKE_RETRY_DELAY * (attempts - 1)
}

/// 带 deadline 的 QUIC 重试：逐次换新本地端口，共享同一份总预算。
///
/// 与旧实现"每次固定等满 4 秒、最多 3 次"不同，这里把 `deadline` 之前剩余的
/// 时间按"尚未进行的尝试数"均分（先扣掉后续每次重试的 250ms 间隔），单次
/// 最多仍等 `max_attempt_timeout`。这样：
///
/// * 默认登录预算（10 秒扣掉 3 秒 Login 预留 = 7 秒）下三次尝试都能执行并
///   在 deadline 前结束，不会出现第三次只跑 1.7 秒就被外层 timeout 砍掉；
/// * 预算充足时单次仍是 4 秒，不会因为改逻辑而降低高延迟链路的容忍度；
/// * 预算过小、装不下全部重试时，只把剩余时间用于一次尝试（不再启动会被
///   截断的后续尝试）；deadline 已到则立即停手；两种情况都返回带尝试次数的
///   QUIC 专属错误，不再由外层 `timeout` 变成"连接服务端超时"的通用提示。
async fn connect_with_retry_config(
    server: &SocketAddr,
    bind: Option<SocketAddr>,
    cfg: quinn::ClientConfig,
    server_name: &str,
    max_attempt_timeout: Duration,
    attempts: u32,
    deadline: Instant,
) -> Result<(quinn::Endpoint, quinn::Connection)> {
    let attempts = attempts.max(1);
    let budget = deadline.saturating_duration_since(Instant::now());
    let mut last: Option<anyhow::Error> = None;
    let mut attempted = 0u32;

    for attempt in 1..=attempts {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let remaining_attempts = attempts - attempt + 1;
        // 先把后续每次重试前的间隔留出来，剩下的才均分给尚未进行的尝试。
        let retry_delays = HANDSHAKE_RETRY_DELAY * (remaining_attempts - 1);
        if remaining.is_zero() {
            break;
        }
        // 剩余预算连后续重试间隔都不够时，把剩下的时间全都给这一次尝试，
        // 干一次总比一次都不试强；之后不再重试（否则会被 deadline 截断）。
        let (attempt_timeout, may_retry) = if remaining > retry_delays {
            let fair_share = (remaining - retry_delays) / remaining_attempts;
            if fair_share.is_zero() {
                break;
            }
            (max_attempt_timeout.min(fair_share), true)
        } else {
            (max_attempt_timeout.min(remaining), false)
        };

        attempted = attempt;
        match connect_with_timeout_config(server, bind, cfg.clone(), server_name, attempt_timeout)
            .await
        {
            Ok(v) => return Ok(v),
            Err(e) => {
                if !may_retry || attempt == attempts {
                    last = Some(e);
                    break;
                }
                let left = deadline.saturating_duration_since(Instant::now());
                if left <= HANDSHAKE_RETRY_DELAY {
                    tracing::warn!(
                        "QUIC 握手第 {attempt}/{attempts} 次未成功（{e:#}），剩余预算不足以再重试一次"
                    );
                    last = Some(e);
                    break;
                }
                tracing::warn!(
                    "QUIC 握手第 {attempt}/{attempts} 次未成功（{e:#}），换个本地端口重试"
                );
                last = Some(e);
                tokio::time::sleep(HANDSHAKE_RETRY_DELAY).await;
            }
        }
    }

    let context = if attempted == attempts {
        format!("连续 {attempts} 次 QUIC 握手都没成功")
    } else if attempted == 0 {
        format!(
            "QUIC 握手未开始：剩余 QUIC 拨号预算（{:.1} 秒）已用完",
            budget.as_secs_f64()
        )
    } else {
        format!(
            "连续 {attempted} 次 QUIC 握手都没成功（剩余 QUIC 拨号预算 {:.1} 秒已用完，\
             未进行第 {}/{} 次尝试）",
            budget.as_secs_f64(),
            attempted + 1,
            attempts
        )
    };
    match last {
        Some(e) => Err(e.context(context)),
        None => Err(anyhow!(context)),
    }
}

/// 同 [`connect`]，但可指定**单次**握手超时（测试用短超时，避免真等 4 秒）。
///
/// 注意这里没有重试：调用方要的就是"一次尝试"的语义（比如冒烟里验证配错时
/// 要快速失败）。需要重试请用 [`connect`]。
pub async fn connect_with_timeout(
    server: &SocketAddr,
    bind: Option<SocketAddr>,
    timeout: Duration,
) -> Result<(quinn::Endpoint, quinn::Connection)> {
    connect_with_timeout_alpn(server, bind, ALPN, timeout).await
}

/// [`connect_with_timeout`] + 自定义 ALPN。
pub async fn connect_with_timeout_alpn(
    server: &SocketAddr,
    bind: Option<SocketAddr>,
    alpn: &[u8],
    timeout: Duration,
) -> Result<(quinn::Endpoint, quinn::Connection)> {
    let cfg = client_config(alpn)?;
    connect_with_timeout_config(server, bind, cfg, SERVER_NAME, timeout).await
}

/// 标准 frp QUIC：用配置构造的 TLS（useSystemCa/trustedCaFile/证书/SNI）连接。
/// 与 `connect_with_alpn`（自签跳过校验，供 NLink 扩展使用）不同。
///
/// 没有调用方 deadline 时沿用默认 `3 × 4s + 2 × 250ms = 12.5s` 预算；
/// 登录路径应改用 [`connect_with_tls_deadline`] 传入自己的总体 deadline。
pub async fn connect_with_tls(
    server: &SocketAddr,
    bind: Option<SocketAddr>,
    alpn: &[u8],
    tls: Arc<rustls::ClientConfig>,
    server_name: &str,
) -> Result<(quinn::Endpoint, quinn::Connection)> {
    let deadline = Instant::now() + default_retry_budget(HANDSHAKE_TIMEOUT, HANDSHAKE_ATTEMPTS);
    connect_with_tls_deadline(server, bind, alpn, tls, server_name, deadline).await
}

/// 标准 frp QUIC，带调用方给定**总体 deadline**。
///
/// `deadline` 必须覆盖整段重试（含换端口重试前的间隔）；重试循环会按剩余
/// 预算均分单次握手超时，并在 deadline 前返回 QUIC 专属错误。登录路径应传入
/// 由 `dialServerTimeout` 推导的 deadline，避免默认 12.5 秒重试预算超过外层
/// 10 秒登录超时而被截断（见 Round 21 wire-quic）。
pub async fn connect_with_tls_deadline(
    server: &SocketAddr,
    bind: Option<SocketAddr>,
    alpn: &[u8],
    tls: Arc<rustls::ClientConfig>,
    server_name: &str,
    deadline: Instant,
) -> Result<(quinn::Endpoint, quinn::Connection)> {
    connect_with_tls_deadline_and_options(
        server,
        bind,
        alpn,
        tls,
        server_name,
        deadline,
        QuicTransportOptions::default(),
    )
    .await
}

/// 同 [`connect_with_tls_deadline`]，并应用 `transport.quic.*` 选项
/// （`keepalivePeriod` / `maxIdleTimeout` / `maxIncomingStreams`）。
pub async fn connect_with_tls_deadline_and_options(
    server: &SocketAddr,
    bind: Option<SocketAddr>,
    alpn: &[u8],
    tls: Arc<rustls::ClientConfig>,
    server_name: &str,
    deadline: Instant,
    opts: QuicTransportOptions,
) -> Result<(quinn::Endpoint, quinn::Connection)> {
    let cfg = client_config_with_rustls_and_options(tls, alpn, opts)?;
    connect_with_retry_config(
        server,
        bind,
        cfg,
        server_name,
        HANDSHAKE_TIMEOUT,
        HANDSHAKE_ATTEMPTS,
        deadline,
    )
    .await
}

async fn connect_with_timeout_config(
    server: &SocketAddr,
    bind: Option<SocketAddr>,
    cfg: quinn::ClientConfig,
    server_name: &str,
    timeout: Duration,
) -> Result<(quinn::Endpoint, quinn::Connection)> {
    let sock = match bind {
        Some(a) => tokio::net::UdpSocket::bind(a).await,
        None => {
            // 与对端同族即可，端口交给内核
            let any: SocketAddr = if server.is_ipv4() {
                "0.0.0.0:0"
            } else {
                "[::]:0"
            }
            .parse()
            .expect("硬编码地址合法");
            tokio::net::UdpSocket::bind(any).await
        }
    }
    .context("绑定本地 UDP 端口失败")?;

    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        None,
        sock.into_std().context("转换 UDP socket 失败")?,
        Arc::new(quinn::TokioRuntime),
    )
    .context("创建 QUIC endpoint 失败")?;

    // 这里就把手握完：后续 open_bi 出问题能立刻定位，
    // 而不是等到注册代理超时才报一个含糊的错
    let connecting = endpoint
        .connect_with(cfg, *server, server_name)
        .map_err(|e| anyhow!("发起 QUIC 连接失败：{e}"))?;
    // `Connecting` 实现的是 `IntoFuture` 而不是 `Future`，而 `tokio::time::timeout`
    // 要的是 `Future`，所以这里显式转一下（UFCS 写法对两种实现都成立）。
    let conn = match tokio::time::timeout(timeout, std::future::IntoFuture::into_future(connecting))
        .await
    {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => return Err(anyhow!("QUIC 握手失败：{e}")),
        Err(_) => {
            return Err(anyhow!(
                "QUIC 握手超时（{server}，等了 {}）：UDP 无回应。\
                 请确认服务端也配了 transport_protocol = \"quic\"，且 UDP 端口已放行",
                describe_timeout(timeout)
            ))
        }
    };
    Ok((endpoint, conn))
}

/// 把实际注入的单次握手超时写成人能读的格式（用于诊断；并非固定整数秒）。
fn describe_timeout(timeout: Duration) -> String {
    if timeout >= Duration::from_secs(1) && timeout.subsec_millis() == 0 {
        format!("{} 秒", timeout.as_secs())
    } else if timeout >= Duration::from_secs(1) {
        format!("{:.1} 秒", timeout.as_secs_f64())
    } else {
        format!("{} 毫秒", timeout.as_millis())
    }
}

/// 一条 QUIC 双向流，对外表现为普通的读写流。
///
/// QUIC 的收发是分开的（SendStream / RecvStream），这里合并成一个对象，
/// 好让它能直接塞进 `BoxStream` 交给上层握手代码。
pub struct QuicStream {
    send: SendStream,
    recv: RecvStream,
}

impl QuicStream {
    pub fn new(send: SendStream, recv: RecvStream) -> Self {
        Self { send, recv }
    }

    /// 直接用 `connection.open_bi()` 的结果构造。
    pub fn from_bi(v: (SendStream, RecvStream)) -> Self {
        Self {
            send: v.0,
            recv: v.1,
        }
    }
}

impl AsyncRead for QuicStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuicStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.send)
            .poll_write(cx, buf)
            .map_err(std::io::Error::from)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.send)
            .poll_flush(cx)
            .map_err(std::io::Error::from)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.send)
            .poll_shutdown(cx)
            .map_err(std::io::Error::from)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Condvar, Mutex,
    };
    use tokio::io::AsyncWriteExt;

    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{DigitallySignedStruct, SignatureScheme};

    #[test]
    fn configs_build() {
        let _ = server_config(ALPN).expect("服务端配置");
        let _ = client_config(ALPN).expect("客户端配置");
    }

    /// 服务端握手超时必须对齐 quic-go 的 5s 默认值；QUIC 传输参数默认值与
    /// 官方 `QUICOptions.Complete()` 一致（10s / 30s / 100000）。
    #[test]
    fn quic_defaults_match_official() {
        assert_eq!(HANDSHAKE_IDLE_TIMEOUT, Duration::from_secs(5));
        let d = QuicTransportOptions::default();
        assert_eq!(d.keepalive_period, Duration::from_secs(10));
        assert_eq!(d.max_idle_timeout, Duration::from_secs(30));
        assert_eq!(d.max_incoming_streams, 100_000);
        // 官方 `util.EmptyOr`：0 回落默认值。
        assert_eq!(QuicTransportOptions::from_secs(0, 0, 0), d);
        assert_eq!(
            QuicTransportOptions::from_secs(3, 5, 7).max_incoming_streams,
            7
        );
    }

    /// 一条 QUIC 连接上并发 bidi stream 不能卡在 quinn 默认的 100 条：
    /// 官方默认 `maxIncomingStreams = 100000`，服务器必须把该值传给
    /// quinn 的 `TransportConfig::max_concurrent_bidi_streams`。
    ///
    /// 修复前服务端用 quinn 默认 100（1 条控制流 + 99 条工作流），第 100 条
    /// 之后的 `open_bi()` 一直等待流配额（实测 130 条只成功 99 条）。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn default_quic_transport_allows_more_than_100_concurrent_bidi_streams() {
        let server = listen_with_options(
            &"127.0.0.1:0".parse().expect("addr"),
            ALPN,
            QuicTransportOptions::default(),
        )
        .await
        .expect("listen");
        let addr = server.local_addr().expect("local addr");
        let keep = tokio::spawn(async move {
            let mut conns = Vec::new();
            while let Some(incoming) = server.accept().await {
                if let Ok(connecting) = incoming.accept() {
                    if let Ok(conn) = connecting.await {
                        conns.push(conn);
                    }
                }
            }
        });
        let (_ce, conn) = connect_with_timeout(&addr, None, Duration::from_secs(3))
            .await
            .expect("connect");
        let mut streams = Vec::new();
        for i in 0..130 {
            let s = tokio::time::timeout(Duration::from_secs(3), conn.open_bi())
                .await
                .unwrap_or_else(|_| {
                    panic!(
                        "第 {} 条 bidi stream 等不到配额（quinn 默认 100 上限？）",
                        i + 1
                    )
                })
                .expect("open_bi");
            streams.push(s);
        }
        drop(streams);
        drop(conn);
        drop(_ce);
        keep.abort();
    }

    /// `transport.quic.maxIncomingStreams` 必须真的进 quinn 的 `TransportConfig`。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn quic_max_incoming_streams_option_is_applied() {
        let opts = QuicTransportOptions::from_secs(10, 30, 4);
        let server = listen_with_options(&"127.0.0.1:0".parse().expect("addr"), ALPN, opts)
            .await
            .expect("listen");
        let addr = server.local_addr().expect("local addr");
        let keep = tokio::spawn(async move {
            let mut conns = Vec::new();
            while let Some(incoming) = server.accept().await {
                if let Ok(connecting) = incoming.accept() {
                    if let Ok(conn) = connecting.await {
                        conns.push(conn);
                    }
                }
            }
        });
        let (_ce, conn) = connect_with_timeout(&addr, None, Duration::from_secs(3))
            .await
            .expect("connect");
        let mut held = Vec::new();
        for i in 0..4 {
            let s = tokio::time::timeout(Duration::from_secs(2), conn.open_bi())
                .await
                .unwrap_or_else(|_| panic!("第 {} 条 stream 应可用", i + 1))
                .expect("open_bi");
            held.push(s);
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(300), conn.open_bi())
                .await
                .is_err(),
            "maxIncomingStreams=4 时第 5 条 stream 不应立刻拿到配额"
        );
        drop(held);
        drop(conn);
        drop(_ce);
        keep.abort();
    }

    /// 测试用“卡在证书校验”的 verifier：模拟只发了 ClientHello、迟迟不发送
    /// TLS Finished 的对端。rustls 的 `verify_server_cert` 是同步回调，会占住
    /// 一个 tokio worker，所以相关用例使用多线程 runtime。
    #[derive(Debug)]
    struct StallVerifier {
        entered: Arc<AtomicBool>,
        release: Arc<(Mutex<bool>, Condvar)>,
    }

    impl StallVerifier {
        fn new() -> Self {
            Self {
                entered: Arc::new(AtomicBool::new(false)),
                release: Arc::new((Mutex::new(false), Condvar::new())),
            }
        }

        fn entered(&self) -> bool {
            self.entered.load(Ordering::SeqCst)
        }

        fn release(&self) {
            let (lock, cv) = &*self.release;
            *lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = true;
            cv.notify_all();
        }
    }

    struct StallVerifierCleanup(Arc<StallVerifier>);

    impl StallVerifierCleanup {
        fn release(&self) {
            self.0.release();
        }
    }

    impl Drop for StallVerifierCleanup {
        fn drop(&mut self) {
            self.0.release();
        }
    }

    impl ServerCertVerifier for StallVerifier {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            self.entered.store(true, Ordering::SeqCst);
            let (lock, cv) = &*self.release;
            tokio::task::block_in_place(|| {
                let released = lock
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let (released, wait_result) = cv
                    .wait_timeout_while(released, Duration::from_secs(8), |released| !*released)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if wait_result.timed_out() && !*released {
                    Err(rustls::Error::General(
                        "test stall verifier release wait timed out after 8 seconds".to_owned(),
                    ))
                } else {
                    Ok(())
                }
            })?;
            Ok(ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            _m: &[u8],
            _c: &CertificateDer<'_>,
            _d: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn verify_tls13_signature(
            &self,
            _m: &[u8],
            _c: &CertificateDer<'_>,
            _d: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            crypto_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }

    fn stalled_client_config(verifier: Arc<StallVerifier>) -> quinn::ClientConfig {
        let mut tls = rustls::ClientConfig::builder_with_provider(crypto_provider())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3 配置")
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        tls.alpn_protocols = vec![ALPN.to_vec()];
        client_config_with_rustls(Arc::new(tls), ALPN).expect("卡顿客户端配置")
    }

    async fn client_endpoint() -> quinn::Endpoint {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("绑定客户端 UDP");
        quinn::Endpoint::new(
            quinn::EndpointConfig::default(),
            None,
            sock.into_std().expect("转换客户端 UDP"),
            Arc::new(quinn::TokioRuntime),
        )
        .expect("创建客户端 endpoint")
    }

    async fn wait_until_verifier_entered(verifier: &StallVerifier) -> bool {
        tokio::time::timeout(Duration::from_secs(5), async {
            while !verifier.entered() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .is_ok()
    }

    /// Round 21 extra：只发 ClientHello 就卡住的对端必须在注入的握手 deadline
    /// 附近被服务端放弃（默认 5s），而不是拖到 60s 的 idle timeout。
    ///
    /// 同时验证三件事：
    /// 1. `accept_handshake_with_timeout` 返回 `Timeout`，且耗时贴近注入值；
    /// 2. 超时 drop `Connecting` 会关闭半开连接（客户端放开后能观察到关闭/超时）；
    /// 3. 超时只影响那一条连接，同一个 endpoint 还能接受新的正常连接。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn stalled_handshake_times_out_near_injected_deadline_and_endpoint_recovers() {
        let srv = listen(&"127.0.0.1:0".parse().unwrap())
            .await
            .expect("服务端监听");
        let addr = srv.local_addr().expect("服务端地址");
        let verifier = Arc::new(StallVerifier::new());
        let verifier_cleanup = StallVerifierCleanup(Arc::clone(&verifier));
        let cfg = stalled_client_config(verifier.clone());

        let client_ep = client_endpoint().await;
        let connecting = client_ep
            .connect_with(cfg, addr, SERVER_NAME)
            .expect("发起卡顿客户端连接");
        let client_task = tokio::spawn(connecting);

        let incoming = tokio::time::timeout(Duration::from_secs(5), srv.accept())
            .await
            .expect("服务端应在 5 秒内收到 incoming")
            .expect("服务端应收到 incoming");
        let injected = Duration::from_millis(200);
        let server_task = tokio::spawn(async move {
            let start = std::time::Instant::now();
            let result = accept_handshake_with_timeout(incoming, injected).await;
            (start.elapsed(), result)
        });

        if !wait_until_verifier_entered(&verifier).await {
            verifier_cleanup.release();
            panic!("卡顿客户端在 5 秒内没有走到证书校验（应已收到 ServerHello）");
        }

        let (elapsed, result) = tokio::time::timeout(Duration::from_secs(3), server_task)
            .await
            .expect("服务端握手超时任务应在 3 秒内结束")
            .expect("server task join");
        verifier_cleanup.release();

        let err = result.expect_err("卡住的握手必须超时");
        assert!(
            matches!(err, AcceptHandshakeError::Timeout(_)),
            "应返回 Timeout，而不是握手错误：{err:?}"
        );
        assert!(
            elapsed >= Duration::from_millis(150),
            "不能早于注入 deadline 就放弃：实际 {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "卡住的半开握手应在注入 deadline 附近关闭，而不是等到 60s idle timeout：实际 {elapsed:?}"
        );

        // 客户端放开阻塞后：它可能本地完成握手，也可能直接收到错误；无论哪种，
        // 都应很快观察到服务端已经关闭这条半开连接。
        let client_result = tokio::time::timeout(Duration::from_secs(3), client_task)
            .await
            .expect("客户端任务应结束")
            .expect("client task join");
        if let Ok(conn) = client_result {
            let reason = tokio::time::timeout(Duration::from_secs(3), conn.closed())
                .await
                .expect("被服务端超时关闭的连接应在 3 秒内被客户端观察到关闭");
            assert!(
                matches!(
                    reason,
                    quinn::ConnectionError::ConnectionClosed(_) | quinn::ConnectionError::TimedOut
                ),
                "客户端应看到服务端关闭或超时，实际：{reason:?}"
            );
        }
        drop(client_ep);

        // 超时只清理那一条半开连接：endpoint 仍应接受新的正常客户端。
        let server_accept = async {
            let incoming = srv.accept().await.expect("超时后服务端仍应能 accept");
            accept_handshake(incoming).await.expect("超时后的健康握手")
        };
        let client_connect = connect_with_timeout(&addr, None, Duration::from_secs(3));
        let (server_conn, client_res) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(server_accept, client_connect)
        })
        .await
        .expect("超时后 endpoint 仍应完成新的正常连接");
        let (_healthy_client_ep, client_conn) = client_res.expect("健康客户端应连上");
        assert!(server_conn.close_reason().is_none());
        assert!(client_conn.close_reason().is_none());
    }

    /// Round 21 extra：握手 deadline 只作用于“建立连接”阶段。握手完成后即使
    /// 等待超过该 deadline，连接仍应保持可用（现有 60s idle timeout 没被改掉）。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn established_connection_outlives_handshake_deadline() {
        let srv = listen(&"127.0.0.1:0".parse().unwrap())
            .await
            .expect("服务端监听");
        let addr = srv.local_addr().expect("服务端地址");
        let injected = Duration::from_millis(400);
        let server = tokio::spawn(async move {
            let incoming = srv.accept().await.expect("服务端应收到 incoming");
            accept_handshake_with_timeout(incoming, injected).await
        });

        let (_client_ep, client_conn) = connect_with_timeout(&addr, None, Duration::from_secs(3))
            .await
            .expect("正常客户端应完成握手");
        let server_conn = server
            .await
            .expect("server task join")
            .expect("服务端应完成握手");

        // 等超过注入的握手 deadline：如果超时错误地套在已建立连接上，这里会断。
        tokio::time::sleep(injected + Duration::from_millis(300)).await;
        assert!(
            client_conn.close_reason().is_none(),
            "握手 deadline 过后已建立连接不应被关闭：{:?}",
            client_conn.close_reason()
        );
        assert!(
            server_conn.close_reason().is_none(),
            "握手 deadline 过后已建立连接不应被关闭：{:?}",
            server_conn.close_reason()
        );

        let client_side = async {
            let (mut send, mut recv) = client_conn.open_bi().await.expect("客户端 open_bi");
            send.write_all(b"still-alive").await.expect("客户端写入");
            send.flush().await.expect("客户端 flush");
            let mut buf = [0u8; 11];
            recv.read_exact(&mut buf).await.expect("客户端读回");
            buf
        };
        let server_side = async {
            let (mut send, mut recv) = server_conn.accept_bi().await.expect("服务端 accept_bi");
            let mut buf = [0u8; 11];
            recv.read_exact(&mut buf).await.expect("服务端读入");
            send.write_all(&buf).await.expect("服务端回写");
            send.flush().await.expect("服务端 flush");
            buf
        };
        let (client_got, server_got) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(client_side, server_side)
        })
        .await
        .expect("握手 deadline 过后连接仍应能复用并传输数据");
        assert_eq!(&client_got, b"still-alive");
        assert_eq!(&server_got, b"still-alive");
    }

    /// 缓存**按 ALPN 分桶**。
    ///
    /// 0.6.x 是单槽缓存 + "不同 ALPN 就报错"。NLink 需要 `frpx-nlink`
    /// 与标准的 `frp` 并存，所以改成每 ALPN 一份配置。
    #[tokio::test]
    async fn 不同_alpn_各自独立且能同时服务() {
        // 两个 endpoint 各自用不同 ALPN
        let std_ep = listen(&"127.0.0.1:0".parse().unwrap())
            .await
            .expect("标准 ALPN 监听");
        let nlink_ep = listen_with_alpn(&"127.0.0.1:0".parse().unwrap(), b"frpx-nlink")
            .await
            .expect("NLink ALPN 监听");
        let std_addr = std_ep.local_addr().unwrap();
        let nlink_addr = nlink_ep.local_addr().unwrap();

        // quinn 的入站连接要**被 accept** 才会推进握手并保持存活，所以两边
        // 各起一个接受循环；endpoint 交给任务持有，连接不会因为提前 drop 而断。
        for ep in [std_ep, nlink_ep] {
            tokio::spawn(async move {
                while let Some(incoming) = ep.accept().await {
                    tokio::spawn(async move {
                        if let Ok(connecting) = incoming.accept() {
                            if let Ok(conn) = connecting.await {
                                let _ = conn.closed().await;
                            }
                        }
                    });
                }
            });
        }

        // 各自都能连上（ALPN 协商成功才会返回 Ok）
        let (_e1, _c1) = connect(&std_addr, None)
            .await
            .expect("标准 ALPN 应当握上手");
        let (_e2, _c2) = connect_with_alpn(&nlink_addr, None, b"frpx-nlink")
            .await
            .expect("NLink ALPN 应当握上手");

        // 用错 ALPN 必须失败 —— 这正是分桶要保证的"互不串味"
        let wrong =
            connect_with_timeout_alpn(&nlink_addr, None, ALPN, Duration::from_millis(800)).await;
        assert!(wrong.is_err(), "ALPN 不一致必须握手失败，而不是静默连上");

        // 重复取配置仍然正常（缓存命中路径）
        assert!(server_config(ALPN).is_ok());
        assert!(server_config(b"frpx-nlink").is_ok());
    }

    /// 真连一次：验证 listen/connect/QuicStream 这条链路能跑通数据。
    #[tokio::test]
    async fn quic_stream_carries_data_both_ways() {
        let srv = listen(&"127.0.0.1:0".parse().unwrap()).await.expect("监听");
        let addr = srv.local_addr().expect("本地地址");

        let server_task = tokio::spawn(async move {
            let incoming = srv.accept().await.expect("accept");
            let conn = incoming.accept().unwrap().await.expect("握手");
            let (mut send, mut recv) = conn.accept_bi().await.expect("等流");
            let mut buf = [0u8; 4];
            recv.read_exact(&mut buf).await.unwrap();
            send.write_all(b"pong").await.unwrap();
            send.flush().await.unwrap();
            // Endpoint 一旦被 drop，它上面的连接会立刻关闭 ——
            // 留一点时间让客户端把回程数据读完，否则测试会假失败
            tokio::time::sleep(Duration::from_millis(200)).await;
            drop(srv);
            buf
        });

        let (_cli, conn) = connect_with_timeout(&addr, None, Duration::from_secs(10))
            .await
            .expect("连接");
        let (mut send, mut recv) = conn.open_bi().await.expect("开流");
        send.write_all(b"ping").await.unwrap();

        let got = server_task.await.unwrap();
        assert_eq!(&got, b"ping", "服务端应收到客户端的数据");

        let mut buf = [0u8; 4];
        recv.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"pong", "客户端也应收到回程数据");
    }

    /// 对面没人听 UDP 时，必须在**超时内**报错。
    ///
    /// 回归的是实测踩到的坑：服务端没配 `transport_protocol = "quic"`（于是不监听 UDP）
    /// 时，客户端启动后一句话都不打、静坐等 60s idle timeout —— 看上去像卡死。
    /// 不管平台是把"端口不可达"报成 ICMP 错误还是干脆静默，都不该让调用方无限等。
    #[tokio::test]
    async fn connect_fails_fast_when_nobody_listens() {
        // 拿一个刚释放的 UDP 端口：基本可以确定没人监听。
        // 一定要**保持 socket 存活**：如果 drop 掉，并行跑的其他 QUIC 用例
        // 可能立刻复用这个端口并真的监听，测试就会误判成"连接成功"。
        let (_held, dead) = {
            let s = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = s.local_addr().unwrap();
            (s, addr)
        };
        let start = std::time::Instant::now();
        let err = connect_with_timeout(&dead, None, Duration::from_millis(400))
            .await
            .expect_err("没人监听时必须报错，而不是一直挂着");
        let msg = format!("{err:#}");
        assert!(msg.contains("QUIC"), "错误信息应能定位到 QUIC，实际：{msg}");
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "应在超时内返回，实际耗时 {:?}",
            start.elapsed()
        );
    }

    /// 握手失败必须**换个本地端口重试**若干次，而不是一次就放弃。
    ///
    /// 回归的是云端实测：宿主上的第三方 DPI 会偶发吞掉新建 UDP 流的头几个包，
    /// 而且吞法是**按流**的 —— 同一条流上重传多少遍都没用，换一个源端口立刻通。
    /// 所以 `connect` 的语义是"换端口多试几次"，这里断言它真的试满了次数：
    /// 错误里必须写明试了几次（那正是循环跑满的证据）。
    #[tokio::test]
    async fn connect_retries_before_giving_up() {
        // 同样保持 socket 存活，避免并行用例复用端口后"假连接成功"。
        let (_held, dead) = {
            let s = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = s.local_addr().unwrap();
            (s, addr)
        };
        let start = std::time::Instant::now();
        let err = connect_with_retry(&dead, None, ALPN, Duration::from_millis(200), 3)
            .await
            .expect_err("没人监听时必须报错");
        let elapsed = start.elapsed();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("连续 3 次"),
            "错误信息应交代清楚重试了几次，实际：{msg}"
        );
        assert!(msg.contains("QUIC"), "错误信息应能定位到 QUIC，实际：{msg}");
        assert!(
            elapsed >= Duration::from_millis(200),
            "至少要跑完一次超时才谈得上重试，实际只用了 {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_secs(5),
            "重试也必须封顶，不能无限拖，实际耗时 {elapsed:?}"
        );
    }

    /// 默认重试预算仍是 `3 × 4s + 2 × 250ms = 12.5s`（没有调用方 deadline 时）。
    #[test]
    fn default_retry_budget_matches_default_constants() {
        assert_eq!(
            default_retry_budget(HANDSHAKE_TIMEOUT, HANDSHAKE_ATTEMPTS),
            Duration::from_millis(12_500)
        );
        assert_eq!(
            default_retry_budget(Duration::from_millis(200), 3),
            Duration::from_millis(1_100)
        );
    }

    /// Round 21 wire-quic：默认 `3 × 4s + 2 × 250ms = 12.5s` 的重试预算超过
    /// 默认 10 秒登录超时。给重试循环注入一个短总体 deadline（1.5 秒），其余
    /// 仍用默认次数 / 单次上限 / 间隔：UDP 黑洞上必须把三次尝试都塞进 deadline
    /// 并在 deadline 前返回 **QUIC 专属** 错误，而不是第一次就等 4 秒或 12.5 秒
    /// 后被外层登录 timeout 截成“连接服务端超时”。
    #[tokio::test]
    async fn default_retry_budget_fits_short_injected_deadline_on_udp_blackhole() {
        let (_held, dead) = {
            let s = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = s.local_addr().unwrap();
            (s, addr)
        };
        let start = std::time::Instant::now();
        let deadline = Instant::now() + Duration::from_millis(1_500);
        let cfg = client_config(ALPN).expect("客户端配置");
        let err = connect_with_retry_config(
            &dead,
            None,
            cfg,
            SERVER_NAME,
            HANDSHAKE_TIMEOUT,
            HANDSHAKE_ATTEMPTS,
            deadline,
        )
        .await
        .expect_err("UDP 黑洞必须失败");
        let elapsed = start.elapsed();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("连续 3 次 QUIC 握手都没成功"),
            "应在 deadline 内跑满三次尝试并保留 QUIC 专属错误，实际：{msg}"
        );
        assert!(
            msg.contains("UDP 无回应"),
            "应保留握手超时的 UDP 提示，实际：{msg}"
        );
        assert!(
            elapsed >= Duration::from_secs(1),
            "三次尝试应覆盖注入的预算，而不是立刻放弃，实际耗时 {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_millis(2_500),
            "默认 4 秒单次 / 12.5 秒总预算必须被 deadline 约束，实际耗时 {elapsed:?}"
        );
    }

    /// deadline 连后续重试间隔都不够时，把剩余时间全部用于**一次**尝试，
    /// 不再启动注定被外层截断的后续重试。
    #[tokio::test]
    async fn retry_spends_remaining_budget_on_one_attempt_when_no_retry_fits() {
        let (_held, dead) = {
            let s = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = s.local_addr().unwrap();
            (s, addr)
        };
        let start = std::time::Instant::now();
        let deadline = Instant::now() + Duration::from_millis(400); // < 2 × 250ms 间隔
        let cfg = client_config(ALPN).expect("客户端配置");
        let err = connect_with_retry_config(
            &dead,
            None,
            cfg,
            SERVER_NAME,
            HANDSHAKE_TIMEOUT,
            HANDSHAKE_ATTEMPTS,
            deadline,
        )
        .await
        .expect_err("预算不足时必须报错");
        let elapsed = start.elapsed();
        let msg = format!("{err:#}");
        assert!(
            msg.contains("连续 1 次 QUIC 握手都没成功"),
            "应把剩余预算用于一次尝试并说明只试了 1 次：{msg}"
        );
        assert!(
            msg.contains("未进行第 2/3 次尝试"),
            "应说明后续重试因预算不足未进行：{msg}"
        );
        assert!(
            elapsed >= Duration::from_millis(300) && elapsed < Duration::from_millis(800),
            "应在约 400ms 的剩余预算内完成这一次尝试，实际耗时 {elapsed:?}"
        );
    }

    /// deadline 已到期时不启动任何尝试，立即返回带“预算已用完”的 QUIC 专属错误
    /// （旧实现会在 `last.expect(...)` 上 panic）。
    #[tokio::test]
    async fn retry_stops_without_attempt_when_deadline_already_expired() {
        let (_held, dead) = {
            let s = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = s.local_addr().unwrap();
            (s, addr)
        };
        let start = std::time::Instant::now();
        let cfg = client_config(ALPN).expect("客户端配置");
        let err = connect_with_retry_config(
            &dead,
            None,
            cfg,
            SERVER_NAME,
            HANDSHAKE_TIMEOUT,
            HANDSHAKE_ATTEMPTS,
            Instant::now(),
        )
        .await
        .expect_err("预算已耗尽时必须报错");
        let elapsed = start.elapsed();
        let msg = format!("{err:#}");
        assert!(msg.contains("QUIC 握手未开始"), "应说明没有启动尝试：{msg}");
        assert!(msg.contains("预算"), "应说明预算已用完：{msg}");
        assert!(
            elapsed < Duration::from_millis(300),
            "预算已耗尽时应立即返回，实际耗时 {elapsed:?}"
        );
    }
}
