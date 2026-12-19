//! 客户端侧的 NLink 运行期状态。
//!
//! 一个进程只有一份：`ConnectionId` 在进程整个生命周期内不变（断线续传要它），
//! 协商出来的身份令牌也在这里，工作连接建立时从这里取。
//!
//! # 自动回退
//!
//! 回退的目标是「用户无感」。具体约定：
//!
//! * 第一次连接尝试带 preamble；
//! * 如果**握手阶段**就失败（典型场景：对端是官方 frps，它把 `NFRPLNK1`
//!   当成 v1 消息头，直接报错断开），立刻用**标准模式**重试一次；
//! * 回退是**限时**的（`FALLBACK_RETRY_AFTER`）：期间不再尝试 preamble，
//!   避免对端确实不支持时每轮重连都多花一次握手；过期后重新尝试，避免
//!   一次瞬时握手失败把 NLink 永久关掉（旧实现用永久 `AtomicBool`）；
//! * 回退不会静默：日志里有明确的一行，面板也能看到能力位为空。

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use nfrp_common::config::ClientConfig;
use nfrp_common::nlink::frame::{Preamble, TAG_BATCH_WORK_CONN, TAG_RESUME_TOKEN, TAG_TRACE_ID};
use nfrp_common::nlink::session::{ConnectionId, TraceId};
use nfrp_common::nlink::{
    Caps, FeatureSet, CAP_BATCH_WORK, CAP_QUIC, CAP_QUIC_MIGRATION, CAP_RESUME,
    CAP_RESUME_COMMIT_V2, CAP_RESUME_TOKEN, FLAG_QUIC, FLAG_RESUME,
};

/// 临时回退 NLink preamble 的时长。到期后下一次连接会重新尝试 preamble，
/// 既避免“对端是官方 frps”时每次重连都多一次失败握手，也不会因为一次
/// 瞬时握手错误（网络抖动、服务端临时不可用、登录插件临时失败等）把 NLink
/// 永久禁用。
const FALLBACK_RETRY_AFTER: Duration = Duration::from_secs(30);

/// 已配置 `knock_secret` 时向受保护端口重发 33 字节敲门的周期。
///
/// 服务端默认 `window = 30s`；2s 周期保证放行窗口持续有效，并尽快在代理
/// 注册（公网端口开始监听）后完成第一次成功敲门。
const KNOCK_REFRESH_INTERVAL: Duration = Duration::from_secs(2);
/// 单次敲门 TCP 连接/写入的超时。
const KNOCK_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);

/// 客户端 NLink 状态。
#[derive(Debug)]
pub struct ClientNLink {
    /// 进程级 connection id（续传 / QUIC 迁移共用）。
    ///
    /// 绝大多数时候进程启动时随机生成后不再变化；但服务端在协商了
    /// `resume-token` 后可能因 session id 冲突而换发新的 id（通过
    /// `ResumeResp` 的 `TAG_SESSION` 下发），因此这里用 `Mutex` 允许更新。
    session: Mutex<ConnectionId>,
    /// 本次进程的 trace id。
    pub trace: TraceId,
    /// 编译期实现 ∩ 运行期开启。
    pub features: FeatureSet,
    /// 总开关（配置里的 `nlink.enable`）。
    pub enabled: bool,
    /// 想要续传（`nlink.resume`）。
    pub resume: bool,
    /// 想走 QUIC（`nlink.quic`）。
    pub quic: bool,
    /// 客户端请求的批量工作连接条数（0 = 用服务端默认）。
    batch_work_conn: usize,
    /// 服务端下发的身份令牌（工作连接建立时出示）。
    identity: Mutex<Option<String>>,
    /// 服务端下发的一次性续传令牌。
    ///
    /// 登录成功后由服务端通过 `ResumeResp` 下发，本次连接一直持有；
    /// 断线重连时放进 preamble TLV 交回去，服务端验证后**立即作废**。
    /// 每成功续传一次会拿到一张新的，如此滚动。
    resume_token: Mutex<Option<String>>,
    /// 回退到标准模式的截止时刻；`None` / 已过期表示可以再次尝试 preamble。
    fallback_until: Mutex<Option<Instant>>,
}

impl ClientNLink {
    pub fn from_config(cfg: &ClientConfig) -> Self {
        let n = &cfg.nlink;
        let mut enabled = n.features();
        // 便利开关：写了 `resume = true` / `batch_work_conn = N` / `quic = true`
        // 却没在 `features` 里列对应能力时，隐式打开它对应的位。
        // 这样配置不会因为"少写一个名字"而静默不生效。
        let mut bits = enabled.enabled.bits();
        if n.resume {
            // v2 是 resume 的编码子能力：开 resume 就自动声明。旧服务端不认识
            // 这一位、不会回显，客户端据此仍只发 legacy TAG_DETAIL。
            // resume-token 同样是认证子能力：不声明它，新服务端会按旧客户端
            // 处理（不签发令牌、也不强制出示令牌）。
            bits |= CAP_RESUME | CAP_RESUME_COMMIT_V2 | CAP_RESUME_TOKEN;
        }
        if n.batch_work_conn > 0 {
            bits |= CAP_BATCH_WORK;
        }
        if n.quic {
            bits |= CAP_QUIC | CAP_QUIC_MIGRATION;
        }
        enabled.enabled = Caps::new(bits);

        Self {
            session: Mutex::new(ConnectionId::random()),
            trace: TraceId::random(),
            features: enabled,
            enabled: n.enable,
            resume: n.resume,
            quic: n.quic,
            batch_work_conn: n.batch_work_conn,
            identity: Mutex::new(None),
            resume_token: Mutex::new(None),
            fallback_until: Mutex::new(None),
        }
    }

    /// 全部关闭的实例（`[nlink]` 没写时用）。
    pub fn disabled() -> Self {
        Self {
            session: Mutex::new(ConnectionId::random()),
            trace: TraceId::random(),
            features: FeatureSet::default(),
            enabled: false,
            resume: false,
            quic: false,
            batch_work_conn: 0,
            identity: Mutex::new(None),
            resume_token: Mutex::new(None),
            fallback_until: Mutex::new(None),
        }
    }

    /// 这次连接要不要带 preamble。
    pub fn want_preamble(&self) -> bool {
        if !self.enabled || !self.features.active().any() {
            return false;
        }
        let mut until = self
            .fallback_until
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        match *until {
            Some(t) if Instant::now() < t => false,
            Some(_) => {
                *until = None;
                true
            }
            None => true,
        }
    }

    pub fn preamble(&self) -> Option<Preamble> {
        if !self.want_preamble() {
            return None;
        }
        let caps = self.features.active();
        let mut pre = Preamble::new(caps, self.session());
        if self.resume {
            pre.flags |= FLAG_RESUME;
        }
        if self.quic {
            pre.flags |= FLAG_QUIC;
        }
        pre.tlvs.push(TAG_TRACE_ID, self.trace.as_bytes().to_vec());
        // 有令牌就带上：服务端用它做一次性校验。没有（首连 / 升级后第一次）
        // 就不带，服务端走旧式校验并记 warn。
        if let Some(tok) = self.resume_token() {
            pre.tlvs.push(TAG_RESUME_TOKEN, tok.into_bytes());
        }
        // 批量条数只在协商了 CAP_BATCH_WORK 时携带；客户端值 0 / 未填写
        // 不发 TLV → 服务端按自己的 `batch_work_conn` 处理（旧行为）。
        if caps.contains(CAP_BATCH_WORK) && self.batch_work_conn > 0 {
            let requested = u32::try_from(self.batch_work_conn).unwrap_or(u32::MAX);
            pre.tlvs
                .push(TAG_BATCH_WORK_CONN, requested.to_be_bytes().to_vec());
        }
        Some(pre)
    }

    /// 标记“对端可能不支持”，在 [`FALLBACK_RETRY_AFTER`] 内不再尝试 preamble；
    /// 到期后自动恢复尝试（不再永久禁用）。
    pub fn mark_fallback(&self) {
        self.mark_fallback_for(FALLBACK_RETRY_AFTER);
    }

    fn mark_fallback_for(&self, ttl: Duration) {
        *self
            .fallback_until
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(Instant::now() + ttl);
    }

    #[cfg(test)]
    pub fn fell_back(&self) -> bool {
        self.fallback_until
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some_and(|t| Instant::now() < t)
    }

    pub fn set_identity(&self, token: String) {
        *self.identity.lock().unwrap_or_else(|e| e.into_inner()) = Some(token);
    }

    pub fn identity(&self) -> Option<String> {
        self.identity
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// 保存服务端新下发的续传令牌（覆盖旧值 —— 旧令牌已在上一次重连时作废）。
    pub fn set_resume_token(&self, token: String) {
        *self.resume_token.lock().unwrap_or_else(|e| e.into_inner()) = Some(token);
    }

    /// 当前使用的 connection id。
    pub fn session(&self) -> ConnectionId {
        *self.session.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// 采用服务端在 `ResumeResp`（`TAG_SESSION`）里回传的 connection id。
    ///
    /// 服务端发现客户端带来的 id 已被别的会话占用时会换发随机 id；客户端
    /// 必须同步，否则下一次断线续传会带着旧 id 和绑定新 id 的令牌回来。
    pub fn set_session(&self, session: ConnectionId) {
        *self.session.lock().unwrap_or_else(|e| e.into_inner()) = session;
    }

    /// 取当前持有的续传令牌（重连时放进 preamble）。
    pub fn resume_token(&self) -> Option<String> {
        self.resume_token
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

/// 可被 `knock_secret` 保护的目标端口：只包含显式配置了 `remote_port` 的
/// TCP 代理（空 `proxy_type` 等价官方默认 `tcp`）。自动分配端口在注册完成前
/// 客户端不知道实际端口，因此暂不发送敲门。
fn knock_ports(cfg: &ClientConfig) -> Vec<u16> {
    let mut ports: Vec<u16> = cfg
        .proxies
        .iter()
        .filter(|p| p.enabled.unwrap_or(true))
        .filter(|p| {
            p.proxy_type.trim().is_empty() || p.proxy_type.trim().eq_ignore_ascii_case("tcp")
        })
        .filter_map(|p| (p.remote_port != 0).then_some(p.remote_port))
        .collect();
    ports.sort_unstable();
    ports.dedup();
    ports
}

fn format_host_port(host: &str, port: u16) -> String {
    let host = host.trim();
    if host.starts_with('[') || !host.contains(':') {
        format!("{host}:{port}")
    } else {
        // 裸 IPv6 字面量（配置里常见写法 `::1`）要包上方括号再拼端口。
        format!("[{host}]:{port}")
    }
}

/// 最近一次 `install_knocker` 的代次；旧任务看到代次变化后自行退出。
static KNOCKER_GENERATION: AtomicU64 = AtomicU64::new(0);

/// 启动 / 重启内置端口敲门器。
///
/// 当 `[nlink] enable = true` 且 `knock_secret` 非空时，对每个显式 TCP
/// `remote_port` 周期性地向 `server_addr:<port>` 发送 33 字节敲门序列。
/// 服务端 `[[nlink.knock]]` 的 `window` 是临时放行窗口，所以必须在访客
/// 连接之前敲、并周期性续期；每次 `install`（重连）会以新配置重启任务。
fn install_knocker(cfg: &ClientConfig) {
    // 无条件递增代次：即便本次关闭了 knock，旧任务也会在下一次检查时退出。
    let generation = KNOCKER_GENERATION.fetch_add(1, Ordering::AcqRel) + 1;
    let secret = cfg.nlink.knock_secret.clone();
    if !cfg.nlink.enable || secret.trim().is_empty() {
        return;
    }
    let ports = knock_ports(cfg);
    if ports.is_empty() {
        tracing::warn!(
            "NLink knock_secret 已配置，但没有带显式 remotePort 的 TCP 代理；\
             自动分配端口暂不支持端口敲门"
        );
        return;
    }
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return;
    };
    let server_addr = cfg.server_addr.clone();
    let dns_server = cfg.dns_server.clone();
    handle.spawn(async move {
        run_knocker(server_addr, dns_server, secret, ports, Some(generation)).await;
    });
}

async fn run_knocker(
    server_addr: String,
    dns_server: String,
    secret: String,
    ports: Vec<u16>,
    generation: Option<u64>,
) {
    loop {
        if generation.is_some_and(|g| KNOCKER_GENERATION.load(Ordering::Acquire) != g) {
            return;
        }
        for &port in &ports {
            if generation.is_some_and(|g| KNOCKER_GENERATION.load(Ordering::Acquire) != g) {
                return;
            }
            let target = format_host_port(&server_addr, port);
            match nfrp_common::dns::resolve_all_with(&dns_server, &target).await {
                Ok(addrs) => {
                    for addr in addrs {
                        match nfrp_common::nlink::knock::send_knock_once(
                            addr,
                            &secret,
                            KNOCK_CONNECT_TIMEOUT,
                        )
                        .await
                        {
                            Ok(()) => {
                                tracing::debug!(%addr, port, "已发送 NLink 端口敲门");
                                break;
                            }
                            Err(e) => {
                                // 代理可能尚未注册完成（公网端口还没开始监听），
                                // 首轮失败是正常现象，下一轮再试。
                                tracing::debug!(%addr, port, error = %e, "发送 NLink 端口敲门失败");
                            }
                        }
                    }
                }
                Err(e) => {
                    tracing::debug!(host_port = %target, error = %e, "解析端口敲门目标失败");
                }
            }
        }
        tokio::time::sleep(KNOCK_REFRESH_INTERVAL).await;
    }
}

/// 进程级单例。
///
/// 为什么需要：`web.rs`（本地管理界面）在建工作连接时也要拿身份令牌，
/// 但它只拿到若干零散参数，没有 `run_session` 的局部变量。用一个
/// `OnceLock` 比把 `Arc<ClientNLink>` 穿过五层调用干净得多 ——
/// 而且 connection id 本来就该是**进程级**的（续传要跨会话稳定）。
static GLOBAL: OnceLock<Arc<ClientNLink>> = OnceLock::new();

/// 安装（幂等）并返回进程级实例。`run_session` 每次重连都会调，
/// 但只有第一次真正构造 —— 后面拿到的还是同一个 session id。
pub fn install(cfg: &ClientConfig) -> Arc<ClientNLink> {
    let nlink = GLOBAL
        .get_or_init(|| Arc::new(ClientNLink::from_config(cfg)))
        .clone();
    install_knocker(cfg);
    nlink
}

/// 取进程级实例；没安装过时返回"全关"的临时实例（测试 / 特殊入口）。
pub fn current() -> Arc<ClientNLink> {
    GLOBAL
        .get()
        .cloned()
        .unwrap_or_else(|| Arc::new(ClientNLink::disabled()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nfrp_common::config::ProxyConfig;
    use nfrp_common::nlink::knock::{verify_knock, KnockRule, KNOCK_LEN};
    use nfrp_common::nlink::CAP_TRACE;

    fn enabled_cfg() -> ClientConfig {
        let mut cfg = ClientConfig::default();
        cfg.nlink.enable = true;
        cfg.nlink.features = vec!["trace".into()];
        cfg
    }

    #[test]
    fn 默认配置不产生_preamble() {
        let n = ClientNLink::from_config(&ClientConfig::default());
        assert!(!n.enabled);
        assert!(n.preamble().is_none());
    }

    #[test]
    fn 空_features_不再隐式声明_trace() {
        let mut cfg = ClientConfig::default();
        cfg.nlink.enable = true;
        // features 留空 = 不启用任何能力；旧实现无条件 | CAP_TRACE，会意外
        // 发出 preamble 并协商 trace。
        let n = ClientNLink::from_config(&cfg);
        assert!(!n.features.active().contains(CAP_TRACE));
        assert!(
            !n.want_preamble(),
            "features=[] 不应产生 preamble（没有任何可协商能力）"
        );
        assert!(n.preamble().is_none());
        // 显式写 trace 才启用，且其它便利开关也不应夹带 trace。
        cfg.nlink.features = vec!["trace".into()];
        let with_trace = ClientNLink::from_config(&cfg);
        assert!(with_trace.features.active().contains(CAP_TRACE));
        assert!(with_trace.want_preamble());
        let mut resume_cfg = ClientConfig::default();
        resume_cfg.nlink.enable = true;
        resume_cfg.nlink.resume = true;
        let resume = ClientNLink::from_config(&resume_cfg);
        assert!(
            !resume.features.active().contains(CAP_TRACE),
            "只开 resume 不应偷偷启用 trace"
        );
    }

    #[test]
    fn 打开后_preamble_带_trace_id() {
        let n = ClientNLink::from_config(&enabled_cfg());
        let pre = n.preamble().expect("应当产生 preamble");
        assert!(pre.enabled());
        assert_eq!(
            pre.tlvs.get(TAG_TRACE_ID).map(|v| v.len()),
            Some(16),
            "trace id 必须搭在 preamble 里"
        );
        assert_eq!(pre.session, n.session());
    }

    #[test]
    fn 便利开关会自动补上能力位() {
        let mut cfg = ClientConfig::default();
        cfg.nlink.enable = true;
        cfg.nlink.resume = true;
        cfg.nlink.batch_work_conn = 8;
        let n = ClientNLink::from_config(&cfg);
        let caps = n.features.active();
        assert!(caps.contains(CAP_RESUME));
        assert!(
            caps.contains(CAP_RESUME_COMMIT_V2),
            "开 resume 必须同时声明 v2 编码子能力"
        );
        assert!(
            caps.contains(CAP_RESUME_TOKEN),
            "开 resume 必须同时声明一次性令牌强制子能力"
        );
        assert!(caps.contains(CAP_BATCH_WORK));
        let pre = n.preamble().unwrap();
        assert!(pre.wants_resume());
    }

    #[test]
    fn 回退之后不再带_preamble() {
        let n = ClientNLink::from_config(&enabled_cfg());
        assert!(n.want_preamble());
        n.mark_fallback();
        assert!(!n.want_preamble());
        assert!(n.preamble().is_none());
        assert!(n.fell_back());
    }

    #[test]
    fn 临时回退过期后会重新尝试_preamble() {
        let n = ClientNLink::from_config(&enabled_cfg());
        assert!(n.want_preamble());
        n.mark_fallback_for(Duration::from_millis(30));
        assert!(!n.want_preamble(), "回退窗口内不应发送 preamble");
        assert!(n.fell_back());
        std::thread::sleep(Duration::from_millis(60));
        assert!(
            n.want_preamble(),
            "回退必须是有期限的：过期后应重新尝试 preamble，不能永久关闭 NLink"
        );
        assert!(!n.fell_back());
    }

    #[test]
    fn 批量请求条数只在对端能力被协商且值非零时写入_preamble() {
        let mut cfg = ClientConfig::default();
        cfg.nlink.enable = true;
        cfg.nlink.batch_work_conn = 4;
        let n = ClientNLink::from_config(&cfg);
        assert!(n.features.active().contains(CAP_BATCH_WORK));
        let pre = n.preamble().expect("batch 能力应产生 preamble");
        assert_eq!(pre.tlvs.get_u32(TAG_BATCH_WORK_CONN), Some(4));

        // 显式协商了 batch 能力但条数为 0：不写 TLV，由服务端用默认值。
        cfg.nlink.batch_work_conn = 0;
        cfg.nlink.features = vec!["batch-work-conn".into()];
        let zero = ClientNLink::from_config(&cfg);
        let pre = zero.preamble().expect("显式 batch 能力仍应协商");
        assert_eq!(
            pre.tlvs.get_u32(TAG_BATCH_WORK_CONN),
            None,
            "客户端 0 应等价于服务端默认，不发送请求条数"
        );
    }

    #[test]
    #[allow(clippy::field_reassign_with_default)]
    fn knock_ports_只包含显式_tcp_端口() {
        let mut cfg = ClientConfig::default();
        cfg.proxies = vec![
            ProxyConfig {
                name: "tcp-explicit".into(),
                proxy_type: "tcp".into(),
                remote_port: 7001,
                ..Default::default()
            },
            ProxyConfig {
                name: "tcp-default-type".into(),
                proxy_type: String::new(),
                remote_port: 7002,
                ..Default::default()
            },
            ProxyConfig {
                name: "udp".into(),
                proxy_type: "udp".into(),
                remote_port: 7003,
                ..Default::default()
            },
            ProxyConfig {
                name: "auto-port".into(),
                proxy_type: "tcp".into(),
                remote_port: 0,
                ..Default::default()
            },
            ProxyConfig {
                name: "disabled".into(),
                proxy_type: "tcp".into(),
                remote_port: 7004,
                enabled: Some(false),
                ..Default::default()
            },
        ];
        assert_eq!(knock_ports(&cfg), vec![7001, 7002]);
    }

    /// 客户端 knocks 的目标必须能通过服务端同一套 `verify_knock` 校验：
    /// 33 字节、魔数、来源 IP、目标端口、时间窗、HMAC 全部一致。
    #[tokio::test]
    #[allow(clippy::field_reassign_with_default)]
    async fn knock_secret_发送能通过服务端规则校验的序列() {
        use tokio::io::AsyncReadExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind knock listener");
        let port = listener.local_addr().unwrap().port();
        let secret = "knock-secret-client-test";
        let rule = KnockRule {
            port,
            secret: secret.into(),
            window: 30,
        };

        let mut cfg = ClientConfig::default();
        cfg.server_addr = "127.0.0.1".into();
        cfg.nlink.enable = true;
        cfg.nlink.knock_secret = secret.into();
        cfg.proxies.push(ProxyConfig {
            name: "knock".into(),
            proxy_type: "tcp".into(),
            remote_port: port,
            ..Default::default()
        });
        let ports = knock_ports(&cfg);
        assert_eq!(ports, vec![port]);

        let task = tokio::spawn(run_knocker(
            cfg.server_addr.clone(),
            cfg.dns_server.clone(),
            cfg.nlink.knock_secret.clone(),
            ports,
            None,
        ));
        let (mut stream, peer) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
            .await
            .expect("等待客户端敲门连接超时")
            .expect("accept 敲门连接");
        let mut seq = vec![0u8; KNOCK_LEN];
        tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut seq))
            .await
            .expect("读取 33 字节敲门序列超时")
            .expect("读取敲门序列");
        verify_knock(&rule, &seq, peer.ip(), std::time::SystemTime::now())
            .expect("客户端发送的敲门序列必须通过服务端规则校验");
        task.abort();
    }

    #[test]
    fn 身份令牌可以存取() {
        let n = ClientNLink::from_config(&enabled_cfg());
        assert!(n.identity().is_none());
        n.set_identity("v1.1.abc".into());
        assert_eq!(n.identity().as_deref(), Some("v1.1.abc"));
    }

    #[test]
    fn 服务端换发_session_id_后可同步更新() {
        let n = ClientNLink::from_config(&enabled_cfg());
        let old = n.session();
        let new = ConnectionId::random();
        assert_ne!(old, new);
        n.set_session(new);
        assert_eq!(n.session(), new);
        // 下一次 preamble 必须使用更新后的 id，令牌绑定的是它。
        assert_eq!(n.preamble().unwrap().session, new);
    }

    #[test]
    fn quic_开关会补上两个能力位() {
        let mut cfg = ClientConfig::default();
        cfg.nlink.enable = true;
        cfg.nlink.quic = true;
        let n = ClientNLink::from_config(&cfg);
        let caps = n.features.active();
        assert!(caps.contains(CAP_QUIC));
        assert!(caps.contains(CAP_QUIC_MIGRATION));
        assert!(n.preamble().unwrap().wants_quic());
    }
}
