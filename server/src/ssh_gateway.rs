//! 官方 frps 的 `[sshTunnelGateway]` 兼容层。
//!
//! # 它到底是什么
//!
//! 不是"SSH 跳板机"，而是**把一条 SSH 连接当成一个虚拟 frpc**：
//!
//! ```text
//! ssh -R 7000:127.0.0.1:22 v0@frps -p 2200 tcp --remote_port 7000
//! ```
//!
//! * OpenSSH 先发 `tcpip-forward`（“我要在 7000 上收连接”）；
//! * 再开一个 session channel，用 `exec` 把 `tcp --remote_port 7000` 交给网关；
//! * 网关把它注册成 `tcp` 代理（和普通 frpc 的 `NewProxy` 等价）；
//! * 有用户访问 7000 时，网关通过 SSH 的 `forwarded-tcpip` 反向开一条
//!   channel，这条 channel 就是 frp 的“工作连接”，直接和用户连接对接。
//!
//! 因此数据面完全复用现有的 [`crate::serve::spawn_bridge`]，不需要另写转发。
//!
//! # 支持范围
//!
//! 与官方 `pkg/ssh/server.go` 一致：`tcp` / `http` / `https` / `tcpmux` / `stcp`。
//! 不支持 `udp` / `xtcp` / `sudp`（官方也不支持）。
//!
//! # 认证
//!
//! * `authorizedKeysFile` 为空 ⇒ 不校验 SSH 公钥；此时官方要求虚拟客户端
//!   再用 `--token` 过 frps 的 token 认证，这里同样执行一次
//!   [`crate::guard::SecurityContext::verify_login`]。
//! * 非空 ⇒ 只接受文件里的公钥；**公钥注释就是 frp 用户名**（官方语义）。
//!
//! SSH 层只做“是不是我们的钥匙”，RBAC / ACL / 端口白名单在注册代理时仍走
//! 服务端现有检查，SSH 网关不会成为绕过这些控制的侧门。

use std::{
    collections::HashMap,
    net::SocketAddr,
    path::PathBuf,
    sync::{
        atomic::{AtomicU8, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

use anyhow::{anyhow, bail, Context as _, Result};
use frpx_common::{
    config::ServerConfig,
    frp::{msg::Login, msg::NewProxy, BoxStream, FrpConn, WireVersion},
    plugin, util,
};
use russh::server::{PublicKeyOffer, VerifiedPublicKey};
use russh::{
    keys::{ssh_key::LineEnding, Algorithm, PrivateKey, PublicKey},
    server::{Auth, Handler, Msg, Server, Session},
    Channel, ChannelId,
};
use tokio::{
    net::TcpListener,
    sync::{mpsc, watch},
};
use tracing::{debug, info, warn};

use crate::{
    guard::SecurityContext,
    pool::{ClientState, CtrlCmd, WorkItem},
    registry::Registry,
    serve::{register_proxy, spawn_bridge, Shutdown, ShutdownGuard},
};

const SUPPORTED_TYPES: &[&str] = &["tcp", "http", "https", "tcpmux", "stcp"];

/// 上游 `pkg/ssh/server.go` 的 `waitForwardAddrAndExtraPayload(..., 3*time.Second)`：
/// SSH 认证完成后，客户端必须在 3 秒内同时给出 `tcpip-forward` 和 `exec`，
/// 否则关闭连接。否则 token 认证模式下任何对端都能开一条 `ssh -N` 空会话，
/// 挂满 `inactivity_timeout`（24h）并占着 task / fd。
const SSH_SETUP_TIMEOUT: Duration = Duration::from_secs(3);
/// `tcpip-forward` 已收到。
const SETUP_FORWARD: u8 = 1;
/// 带 payload 的 `exec` 已收到。
const SETUP_EXEC: u8 = 2;
/// SSH 网关没有控制循环的 5 秒心跳 tick，`ClientState::stop()`（面板 kick /
/// 清理）也不会唤醒 `run_tunnel` 的 `select!`；这里用短周期轮询 `is_stopped()`，
/// 让被踢的 SSH 会话在几十毫秒内主动断开，而不是挂到对端断开 / 24h 超时。
const SSH_STOP_POLL: Duration = Duration::from_millis(50);

/// 连接建立阶段的握手进度。接收端在 `auth_succeeded` 里起 3 秒定时器，
/// 到点仍未同时拿到 forward + exec 就断开。
#[derive(Default)]
struct SetupState {
    mask: AtomicU8,
}

impl SetupState {
    fn mark(&self, bit: u8) {
        self.mask.fetch_or(bit, Ordering::AcqRel);
    }

    fn is_ready(&self) -> bool {
        self.mask.load(Ordering::Acquire) == (SETUP_FORWARD | SETUP_EXEC)
    }
}

/// 启动前校验。`--check` 与真正启动共用，避免“预检绿灯、启动才炸”。
pub fn validate_config(cfg: &ServerConfig) -> Result<()> {
    let g = &cfg.ssh_tunnel_gateway;
    if !g.enabled() {
        return Ok(());
    }
    if g.bind_port == i64::from(cfg.frp_bind_port()) {
        bail!(
            "sshTunnelGateway.bindPort 不能与 bindPort 相同（都是 {}）",
            g.bind_port
        );
    }
    if !g.authorized_keys_file.trim().is_empty() {
        let keys = AuthorizedKeys::load(&g.authorized_keys_file)?;
        if keys.is_empty() {
            bail!(
                "sshTunnelGateway.authorizedKeysFile = {:?} 里没有任何公钥；\
                 如果确实想关闭 SSH 公钥认证，请把该字段留空并依靠 --token",
                g.authorized_keys_file
            );
        }
    }
    if !g.private_key_file.trim().is_empty() {
        russh::keys::load_secret_key(&g.private_key_file, None).with_context(|| {
            format!(
                "读取 sshTunnelGateway.privateKeyFile = {:?} 失败",
                g.private_key_file
            )
        })?;
    }
    // 自动生成路径的父目录必须存在：真正启动时会在那里写私钥。
    let auto = effective_auto_key_path(g);
    if g.private_key_file.trim().is_empty() && !auto.as_os_str().is_empty() {
        if let Some(parent) = auto.parent() {
            if !parent.as_os_str().is_empty() && !parent.exists() {
                bail!(
                    "sshTunnelGateway.autoGenPrivateKeyPath 的父目录不存在：{}",
                    parent.display()
                );
            }
        }
    }
    Ok(())
}

fn effective_auto_key_path(g: &frpx_common::config::SshTunnelGatewayConfig) -> PathBuf {
    if !g.auto_gen_private_key_path.trim().is_empty() {
        PathBuf::from(&g.auto_gen_private_key_path)
    } else {
        PathBuf::from("./.autogen_ssh_key")
    }
}

/// 启动监听。只有 `bindPort > 0` 时才会被调用。
pub async fn run(
    cfg: Arc<ServerConfig>,
    registry: Arc<Registry>,
    security: Arc<SecurityContext>,
    bind_addr: &str,
) -> Result<tokio::task::JoinHandle<()>> {
    run_with_shutdown(cfg, registry, security, bind_addr, None).await
}

/// 带优雅关闭协调器的 [`run`]。
///
/// `shutdown` 为 `Some` 时，每个 SSH 会话的 `GatewayHandler` 持有一个
/// [`ShutdownGuard`]（会话结束 / 被取消才 drop）：服务端主循环进入排空后，
/// 现有 SSH 会话有最多一个宽限期继续转发，宽限期到由 `StartupTasks::shutdown`
/// abort 监听任务，russh 会向会话发送 `SSH_MSG_DISCONNECT` 并结束它们。
///
/// 限制（如实说明）：russh 的 `run_on_socket` 没有"只停 accept、保留会话"的
/// 接口，所以宽限期内 SSH 监听仍会接受新连接（新会话同样受跟踪）；排空
/// 结束后监听随启动任务 abort 关闭。
pub(crate) async fn run_with_shutdown(
    cfg: Arc<ServerConfig>,
    registry: Arc<Registry>,
    security: Arc<SecurityContext>,
    bind_addr: &str,
    shutdown: Option<Arc<Shutdown>>,
) -> Result<tokio::task::JoinHandle<()>> {
    let g = cfg.ssh_tunnel_gateway.clone();
    validate_config(&cfg)?;
    // 官方 `net.Listen("tcp", net.JoinHostPort(bindAddr, strconv.Itoa(bindPort)))`：
    // `bindPort` 是 Go `int`，`verify` 接受任意 int（`-1` = 不启用；`65536` /
    // `70000` >0 会走到监听，再报 `invalid port`）。范围检查放在**真正的
    // 启动路径**（不是 `validate_config`，后者也被 `--check` 调用 —— 官方
    // verify 对越界值仍 rc0）。
    if g.bind_port > 0 && !(1..=65535).contains(&g.bind_port) {
        bail!(
            "sshTunnelGateway.bindPort = {} 超出合法端口范围 1..65535（官方在监听时才会报 invalid port）",
            g.bind_port
        );
    }
    let host_key = load_or_generate_host_key(&g)?;
    // `validate_config` already loaded the file once, so a broken initial
    // authorizedKeysFile still fails startup. After startup the file is
    // reloaded for every authentication attempt (same as official's
    // PublicKeyCallback), so key additions and revocations take effect
    // without restarting the gateway.
    let authorized_keys_file = g.authorized_keys_file.clone();
    let key_auth = !authorized_keys_file.trim().is_empty();

    let addr = util::resolve_addr(&format!("{bind_addr}:{}", g.bind_port))
        .await
        .with_context(|| format!("解析 SSH 网关地址 {bind_addr}:{} 失败", g.bind_port))?;
    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("监听 SSH 网关 {addr} 失败（端口可能被占用）"))?;
    let local = listener.local_addr().unwrap_or(addr);
    info!(
        %local,
        auth = if key_auth { "authorized_keys" } else { "token" },
        "SSH 隧道网关已监听（官方 [sshTunnelGateway]）"
    );

    let config = Arc::new(russh::server::Config {
        keys: vec![host_key],
        auth_rejection_time: Duration::from_millis(300),
        auth_rejection_time_initial: Some(Duration::from_millis(0)),
        inactivity_timeout: Some(Duration::from_secs(60 * 60 * 24)),
        nodelay: true,
        keepalive_interval: Some(Duration::from_secs(30)),
        ..Default::default()
    });
    let mut server = GatewayServer {
        cfg,
        registry,
        security,
        authorized_keys_file,
        shutdown,
    };
    // 绑定已经成功才返回；这样“端口被占用”会在启动阶段直接报出来，
    // 而不是在后台任务里悄悄失败、面板看起来一切正常。
    let handle = tokio::spawn(async move {
        if let Err(e) = server.run_on_socket(config, &listener).await {
            warn!("SSH 网关监听循环退出：{e}");
        }
    });
    Ok(handle)
}

struct GatewayServer {
    cfg: Arc<ServerConfig>,
    registry: Arc<Registry>,
    security: Arc<SecurityContext>,
    authorized_keys_file: String,
    /// 装了协调器时，`new_client` 为每个 SSH 会话挂一个排空守卫。
    shutdown: Option<Arc<Shutdown>>,
}

impl Server for GatewayServer {
    type Handler = GatewayHandler;

    fn new_client(&mut self, peer: Option<SocketAddr>) -> Self::Handler {
        GatewayHandler {
            cfg: self.cfg.clone(),
            registry: self.registry.clone(),
            security: self.security.clone(),
            authorized_keys_file: self.authorized_keys_file.clone(),
            peer,
            key_user: String::new(),
            forward: Arc::new(Mutex::new(None)),
            cancel: watch::channel(false).0,
            first_channel: None,
            authenticated_at: None,
            setup: Arc::new(SetupState::default()),
            pending_exec: None,
            tunnel_started: false,
            _drain_guard: self.shutdown.as_ref().map(|s| s.guard()),
        }
    }
}

struct GatewayHandler {
    cfg: Arc<ServerConfig>,
    registry: Arc<Registry>,
    security: Arc<SecurityContext>,
    /// 非空时启用 SSH 公钥认证；每次认证尝试重新读取文件，使
    /// key 增删无需重启即生效（官方 `PublicKeyCallback` 同样每次重读）。
    authorized_keys_file: String,
    peer: Option<SocketAddr>,
    /// authorized_keys 里公钥后面的注释（官方用它当 frp 用户名）。
    key_user: String,
    /// OpenSSH 的 `tcpip-forward` 请求：反向 channel 要按这个地址开。
    forward: Arc<Mutex<Option<(String, u32)>>>,
    /// SSH 会话结束时通知隧道任务退出。
    cancel: watch::Sender<bool>,
    first_channel: Option<Channel<Msg>>,
    /// SSH 认证完成时刻：3 秒 setup 死线从这里算起。
    ///
    /// 不能用 TCP accept 时刻：握手/认证本身可能因为网络慢、公钥认证往返
    /// 耗时超过 3 秒，那样连接刚认证完就会立刻被判超时。
    authenticated_at: Option<Instant>,
    /// 是否已收到 `tcpip-forward` / `exec` 的位图。
    setup: Arc<SetupState>,
    /// 先收到的 exec 命令（等 `tcpip-forward` 到达后再真正启动隧道）。
    pending_exec: Option<String>,
    tunnel_started: bool,
    /// 优雅关闭：会话存活期间计入在途连接，drop 时归还（字段按声明顺序
    /// 在 `Drop::drop` 之后自动 drop）。
    _drain_guard: Option<ShutdownGuard>,
}

impl Drop for GatewayHandler {
    fn drop(&mut self) {
        let _ = self.cancel.send(true);
    }
}

impl Handler for GatewayHandler {
    type Error = anyhow::Error;

    async fn auth_none(&mut self, _user: &str) -> Result<Auth> {
        // 官方：authorizedKeysFile 为空时 NoClientAuth = true。
        if !self.key_auth_enabled() {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn auth_publickey_offered(
        &mut self,
        _user: &str,
        offer: PublicKeyOffer<'_>,
    ) -> Result<Auth> {
        // russh 0.65：offered 阶段拿到的是 PublicKeyOffer，公钥在 .public_key 上
        let key = offer.public_key;
        if !self.key_auth_enabled() {
            return Ok(Auth::Accept);
        }
        match self.load_authorized_keys() {
            Ok(keys) if keys.user_for(key).is_some() => Ok(Auth::Accept),
            Ok(_) => Ok(Auth::reject()),
            Err(e) => {
                warn!(
                    path = %self.authorized_keys_file,
                    error = %e,
                    "读取 authorizedKeysFile 失败，本次 SSH 公钥认证被拒绝"
                );
                Ok(Auth::reject())
            }
        }
    }

    async fn auth_publickey(&mut self, _user: &str, key: VerifiedPublicKey<'_>) -> Result<Auth> {
        // russh 0.65：验证通过后给的是 VerifiedPublicKey，公钥在 .public_key 上
        let key = key.public_key;
        if !self.key_auth_enabled() {
            return Ok(Auth::Accept);
        }
        match self.load_authorized_keys() {
            Ok(keys) => {
                if let Some(user) = keys.user_for(key) {
                    self.key_user = user;
                    Ok(Auth::Accept)
                } else {
                    Ok(Auth::reject())
                }
            }
            Err(e) => {
                warn!(
                    path = %self.authorized_keys_file,
                    error = %e,
                    "读取 authorizedKeysFile 失败，本次 SSH 公钥认证被拒绝"
                );
                Ok(Auth::reject())
            }
        }
    }

    async fn auth_succeeded(&mut self, session: &mut Session) -> Result<(), Self::Error> {
        // 上游 `waitForwardAddrAndExtraPayload(..., 3*time.Second)` 是在 SSH
        // 认证完成后才开始计时；这里同样从 `auth_succeeded` 时刻起算，
        // 保证慢握手 / 延迟认证后仍拿到完整 3 秒的 setup 窗口。
        let authenticated_at = Instant::now();
        self.authenticated_at = Some(authenticated_at);
        let remaining = self
            .authenticated_at
            .map(|at| (at + SSH_SETUP_TIMEOUT).saturating_duration_since(Instant::now()))
            .unwrap_or(SSH_SETUP_TIMEOUT);
        let setup = self.setup.clone();
        let handle = session.handle();
        let mut cancel = self.cancel.subscribe();
        let peer = self.peer;
        tokio::spawn(async move {
            tokio::select! {
                _ = tokio::time::sleep(remaining) => {
                    if !setup.is_ready() {
                        warn!(
                            ?peer,
                            "SSH 网关连接在 3 秒内没有同时完成 tcpip-forward 与 exec，主动关闭（对齐官方 setup deadline）"
                        );
                        let _ = handle
                            .disconnect(
                                russh::Disconnect::ByApplication,
                                "ssh tunnel setup timeout: tcpip-forward and exec required within 3s"
                                    .to_string(),
                                String::new(),
                            )
                            .await;
                    }
                }
                _ = cancel.changed() => {}
            }
        });
        Ok(())
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: russh::server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<()> {
        if self.first_channel.is_some() {
            // 官方只处理第一条 session channel。
            // russh 0.65 用「不 accept」表示拒绝（旧版是 return Ok(false)）。
            reply
                .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        }
        // russh 0.65：接受 channel 要显式 reply.accept()
        reply.accept().await;
        self.first_channel = Some(channel);
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<()> {
        let command = String::from_utf8_lossy(data).trim().to_string();
        if self.first_channel.is_none() {
            return Ok(());
        }
        let _ = session.channel_success(channel);
        // 先记下 exec；必须等 `tcpip-forward` 也到了才启动隧道（上游 3s deadline
        // 同时等这两件事）。若 forward 已经先到，这里立即启动。
        self.pending_exec = Some(command);
        self.setup.mark(SETUP_EXEC);
        self.maybe_start_tunnel(session);
        Ok(())
    }

    async fn tcpip_forward(
        &mut self,
        address: &str,
        port: &mut u32,
        session: &mut Session,
    ) -> Result<bool> {
        if *port == 0 || *port > u16::MAX as u32 {
            return Ok(false);
        }
        *self.forward.lock().unwrap_or_else(|e| e.into_inner()) =
            Some((address.to_string(), *port));
        self.setup.mark(SETUP_FORWARD);
        self.maybe_start_tunnel(session);
        Ok(true)
    }

    async fn cancel_tcpip_forward(
        &mut self,
        _address: &str,
        _port: u32,
        _session: &mut Session,
    ) -> Result<bool> {
        *self.forward.lock().unwrap_or_else(|e| e.into_inner()) = None;
        Ok(true)
    }
}

impl GatewayHandler {
    fn key_auth_enabled(&self) -> bool {
        !self.authorized_keys_file.trim().is_empty()
    }

    /// 每次认证尝试都从磁盘重新读取，不缓存旧内容 —— key 被移除后应
    /// 立即无法登录，新增 key 也应无需重启即可通过（对齐官方）。
    fn load_authorized_keys(&self) -> Result<AuthorizedKeys> {
        AuthorizedKeys::load(&self.authorized_keys_file)
    }

    /// 只有 `tcpip-forward` 和 `exec` 都收到之后才启动隧道。
    ///
    /// 两者到达顺序不固定（真实 OpenSSH 可能先发 forward 再开 session 发 exec，
    /// 也可能交错）；缺任何一个都由 3 秒 deadline 负责关闭连接。
    fn maybe_start_tunnel(&mut self, session: &mut Session) {
        if self.tunnel_started || !self.setup.is_ready() {
            return;
        }
        let Some(command) = self.pending_exec.take() else {
            return;
        };
        let Some(ch) = self.first_channel.take() else {
            return;
        };
        self.tunnel_started = true;

        let cfg = self.cfg.clone();
        let registry = self.registry.clone();
        let security = self.security.clone();
        let forward = self.forward.clone();
        let mut cancel = self.cancel.subscribe();
        let key_user = self.key_user.clone();
        let peer = self.peer;
        let require_token = !self.key_auth_enabled();
        let handle = session.handle();

        tokio::spawn(async move {
            let err_handle = handle.clone();
            let result = run_tunnel(
                cfg,
                registry,
                security,
                handle,
                forward,
                &mut cancel,
                key_user,
                require_token,
                peer,
                &command,
                &ch,
            )
            .await;
            if let Err(e) = result {
                let text = format!("{e:#}\n");
                let _ = ch.data(text.as_bytes()).await;
                let _ = ch.eof().await;
                // 配置/认证错误不是“隧道已建立”，必须主动断开；否则
                // OpenSSH 会一直挂着等一个永远不会来的 EOF（实测如此）。
                let _ = err_handle
                    .disconnect(
                        russh::Disconnect::ByApplication,
                        "ssh tunnel setup failed".to_string(),
                        String::new(),
                    )
                    .await;
            } else {
                let _ = ch.eof().await;
            }
        });
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_tunnel(
    cfg: Arc<ServerConfig>,
    registry: Arc<Registry>,
    security: Arc<SecurityContext>,
    handle: russh::server::Handle,
    forward: Arc<Mutex<Option<(String, u32)>>>,
    cancel: &mut watch::Receiver<bool>,
    key_user: String,
    require_token: bool,
    peer: Option<SocketAddr>,
    command: &str,
    channel: &Channel<Msg>,
) -> Result<()> {
    if command.trim().is_empty() {
        bail!("缺少代理命令；示例：tcp --remote_port 7000");
    }
    // 官方的 `-h/--help` 是正常结束：把 cobra usage 写到 session channel 后
    // 返回 nil（不建隧道、不发送 DISCONNECT 错误）。`TunnelCmd::parse` 仍
    // 保留 help 返回（供命令行解析单测），但真实连接在这里提前处理。
    if let Some(help) = help_text_if_requested(command) {
        let _ = channel.data(help.as_bytes()).await;
        return Ok(());
    }
    let cmd = TunnelCmd::parse(command)?;
    let generated_run_id = util::new_run_id();
    let user = if !key_user.trim().is_empty() {
        key_user.trim().to_string()
    } else {
        cmd.user.clone()
    };
    if let Some(addr) = peer {
        if let Err(e) = security.check_ip(addr.ip()) {
            bail!("SSH 网关来源 {addr} 被 ACL 拒绝：{e}");
        }
    }

    // 官方 `[[httpPlugins]]` 的 Login 钩子：与普通控制连接
    // （`server_handshake_authz_ext`）同一道闸，且同样先于角色解析与 token
    // 校验。以前 SSH 网关只跑 NewProxy / CloseProxy，导致只订阅了 Login 的
    // 插件既拦不住 SSH 隧道，也改写不了登录身份。
    //
    // 插件看到的 `privilege_key` 是 SSH 网关的**原始** `--token`（见
    // `verify_raw_token` 的说明）。插件若改写了 user / metas / privilege_key /
    // run_id 等字段，后续所有环节都以改写后的 Login 为准。
    let client_address = peer.map(|p| p.to_string()).unwrap_or_default();
    let mut login = Login {
        version: frpx_common::frp::FRP_WIRE_VERSION.to_string(),
        hostname: util::hostname(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        user: user.clone(),
        privilege_key: cmd.token.clone(),
        timestamp: util::now_unix_secs() as i64,
        run_id: generated_run_id.clone(),
        client_id: cmd.client_id.clone(),
        ..Default::default()
    };
    let plugins = registry.plugins();
    if !plugins.is_empty() {
        // 官方的 SSH 虚拟客户端登录带 `client_spec = {type: "ssh-tunnel",
        // always_auth_pass: !NoClientAuth}`；插件靠它区分 SSH 隧道登录。
        // `require_token` 为 true ⇔ 没启用公钥认证（NoClientAuth）⇒ false。
        let mut spec = serde_json::json!({"type": "ssh-tunnel"});
        if !require_token {
            spec["always_auth_pass"] = serde_json::Value::Bool(true);
        }
        let content = plugin::login_content_with_spec(&login, &client_address, spec)?;
        match plugins.handle_mutable(plugin::OP_LOGIN, content).await {
            Ok(mut new_content) => {
                // 与 `server_handshake_authz_ext` 同口径：`client_address` 不是
                // `Login` 的字段，先摘掉再把剩余内容作为新的 Login 应用回来。
                if let Some(obj) = new_content.as_object_mut() {
                    obj.remove("client_address");
                }
                plugin::apply_login_content(&mut login, new_content)?;
            }
            Err(e) => bail!("HTTP 插件拒绝登录：{e}"),
        }
    }

    // 插件改写后的身份/凭证是唯一真源：RBAC、token 校验、代理命名空间，以及
    // 之后 NewProxy / CloseProxy / NewUserConn 的 user_info 都必须用同一份。
    let user = login.user.clone();
    let run_id = if login.run_id.is_empty() {
        generated_run_id
    } else {
        login.run_id.clone()
    };
    validate_tunnel_run_id(&run_id)?;

    // 没有 SSH 公钥认证时，官方要求虚拟客户端再走一次 frps token 认证。
    // 一旦 SSH 公钥认证通过，官方 virtual client 的 `AlwaysAuthPass = true`
    // 会跳过 token 校验（即使用户在 SSH 命令行里还带了 `--token`）；这里
    // 必须与之一致，不能因为 `--token` 写错而拒绝一个已通过 authorized_keys
    // 认证的会话。Login 插件仍会看到原始 `privilege_key` 供审计/改写。
    if require_token {
        // 只有 authorized_keys 为空（NoClientAuth 模式）才强制校验 token。
        //
        // 0.7.7：这里必须用 `verify_raw_token`。`--token` 是**原始 token**，
        //   而 `verify_login` 期望的是 `auth_key(token, ts)` 派生值 ——
        //   0.7.6 及以前直接调 `verify_login`，导致 token 认证**永远失败**
        //   （报 "token in login doesn't match token from configuration"）。
        security
            .verify_raw_token(&login.privilege_key)
            .map_err(|e| anyhow!("SSH 网关 token 认证失败：{e}"))?;
    }

    // 角色只在 Login 插件和认证都通过后解析一次：必须用（可能被改写的）身份。
    let role = security.role_for(&user)?;

    // 虚拟客户端：和普通 frpc 共用 ClientState，工作连接由 SSH channel 提供。
    let (req_tx, mut req_rx) = mpsc::unbounded_channel();
    let limits = registry.limits().clone();
    let (conn_limit, backlog_limit, proxy_limit) = limits.per_client();
    let peer_ip = peer
        .map(|p| p.ip())
        .unwrap_or(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
    let client_id = if login.client_id.is_empty() {
        format!("ssh-{run_id}")
    } else {
        login.client_id.clone()
    };
    let client = Arc::new(ClientState::new(
        run_id.clone(),
        client_id,
        user.clone(),
        req_tx,
        Duration::from_secs(cfg.work_conn_idle_timeout.clamp(60, 3600)),
        cfg.user_conn_timeout(),
        Default::default(),
        false,
        WireVersion::V1,
        conn_limit,
        backlog_limit,
        cfg.effective_max_pool_count(),
        proxy_limit,
        peer_ip,
    ));
    client.set_allow_manage(role.allow_manage);
    // 与普通控制连接一致：把（可能被插件改写的）`Login.metas` 留给后续的
    // NewWorkConn / NewUserConn 插件 `user_info`，不能只带 user / run_id。
    client.set_login_metas(login.metas.clone());
    let slot = registry
        .insert(client.clone())
        .ok_or_else(|| anyhow!("客户端数量已达上限，SSH 隧道被拒绝"))?;
    // 把 `max_clients` 名额挂到 ClientState 上（与普通控制连接一致）：
    // `Registry::cleanup_client` 会在摘表 / kick 时 `take_limit_guard()` 同步
    // 归还，而不是等本函数的栈帧退出。旧实现只把它放在局部 `_slot` 里，kick
    // 之后名额要一直等到 SSH 对端断开、本函数返回时才回来。
    client.set_limit_guard(Some(slot));
    registry.note_client_login(&run_id, &login.hostname, &login.version);
    let mut cleanup = ClientCleanup {
        registry: registry.clone(),
        client: client.clone(),
        armed: true,
    };

    let name = cmd.proxy_name(&run_id);
    let mut m = cmd.to_new_proxy(&name);
    m.proxy_name = util::canonical_wire_name(&user, &m.proxy_name);

    // 与普通客户端一致：先过 HTTP 插件，再过 RBAC。
    if !plugins.is_empty() {
        // user_info 用插件改写后的 Login（user + metas）与最终 run_id。
        let user_info = plugin::user_info(&login, &run_id);
        let content = plugin::content_with_user(&m, user_info)?;
        let v = plugins
            .handle_mutable(plugin::OP_NEW_PROXY, content)
            .await
            .map_err(|e| anyhow!("HTTP 插件拒绝代理注册：{e}"))?;
        m = serde_json::from_value(v).context("插件返回的 NewProxy 内容无法解析")?;
        m.proxy_name = util::canonical_wire_name(&user, &m.proxy_name);
    }
    security.check_proxy(
        &role,
        &m.proxy_name,
        &m.proxy_type,
        m.remote_port,
        client.proxy_count(),
    )?;

    let outcome = register_proxy(&cfg, &registry, &client, &m).await?;
    // 普通 frpc 的 NewProxy 分支在 `register_proxy` 成功后自己加这两个指标；
    // SSH 网关走的是同一套 `register_proxy`，但绕过了那段分支。漏加会让
    // `proxies_active` 只在客户端断开时被 `Registry::remove()` 减一次，
    // 实际 e2e 表现是 3 条 SSH 代理全部断开后面板显示 **-3**。
    if !outcome.adopted {
        registry.metrics().proxies_total.inc();
        registry.metrics().proxies_active.inc();
    }
    let remote_addr = outcome.remote_addr;
    info!(
        run_id = %run_id,
        user = %user,
        proxy = %m.proxy_name,
        kind = %m.proxy_type,
        remote_addr = %remote_addr,
        "SSH 隧道代理已注册"
    );
    // 官方 `createSuccessInfo`：代理进入 Running 后向 firstChannel 写一段
    // 成功横幅（OpenSSH 会打印给用户，随后 Ctrl+C 退出）。`m.proxy_name`
    // 是带 `{user}.` 前缀的线上名，官方面板里显示的是本地名，所以这里用
    // 未加前缀的 `name`。
    let banner = format!(
        "\nFrpX (via SSH) (Ctrl+C to quit)\n\nUser: {user}\nProxyName: {name}\nType: {}\nRemoteAddress: {remote_addr}\n",
        m.proxy_type
    );
    let _ = channel.data(banner.as_bytes()).await;

    // 面板 kick / 清理走 `Registry::cleanup_client` → `ClientState::stop()`。
    // 它不会唤醒本任务的 `select!`（`cancel` 只在 SSH handler drop 时触发，
    // `req_rx` 的发送端还被 ClientState 持有），所以必须自己观察 `is_stopped()`。
    let mut stop_tick = tokio::time::interval(SSH_STOP_POLL);
    stop_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    stop_tick.tick().await; // interval 的首次 tick 立即完成，先消费掉
    loop {
        if client.is_stopped() {
            break;
        }
        tokio::select! {
            _ = stop_tick.tick() => {}
            changed = cancel.changed() => {
                if changed.is_err() || *cancel.borrow() {
                    break;
                }
            }
            cmd = req_rx.recv() => {
                let Some(cmd) = cmd else { break };
                match cmd {
                    CtrlCmd::RequestWork => {
                        let Some((addr, port)) = forward
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .clone()
                        else {
                            warn!(run_id = %run_id, "SSH 客户端没有先发 tcpip-forward，无法建立工作连接");
                            continue;
                        };
                        match handle
                            .channel_open_forwarded_tcpip(addr.clone(), port, addr, port)
                            .await
                        {
                            Ok(ch) => {
                                let stream = ssh_work_stream(ch);
                                let work = WorkItem::new(FrpConn::new(stream, WireVersion::V1));
                                if let Some(paired) = client.submit_work(work) {
                                    spawn_bridge(paired.user, paired.work, registry.clone());
                                }
                            }
                            Err(e) => {
                                warn!(run_id = %run_id, "SSH 打开 forwarded-tcpip 失败：{e}");
                            }
                        }
                    }
                    CtrlCmd::Send(_) | CtrlCmd::ServerCmd { .. } => {
                        debug!(run_id = %run_id, "SSH 虚拟客户端忽略面板管理命令");
                    }
                }
            }
        }
    }

    // 被面板踢出 / 清理时必须主动关闭 SSH 会话与 session channel：仅靠
    // `cleanup_client` 摘表只关了代理监听器，SSH 传输层、GatewayHandler 与
    // 工作连接还会挂到对端断开（inactivity_timeout=24h）。先关 channel 再发
    // DISCONNECT（OpenSSH 收到后会立刻退出，不再占用连接 / 名额）。
    if client.is_stopped() {
        warn!(run_id = %run_id, "SSH 隧道客户端已被面板踢出/停止，主动关闭 SSH 会话");
        let _ = handle.close(channel.id()).await;
        let _ = handle
            .disconnect(
                russh::Disconnect::ByApplication,
                "SSH tunnel client was stopped".to_string(),
                String::new(),
            )
            .await;
    }

    // 通知 CloseProxy 插件（失败不影响清理，官方同语义）。
    if !plugins.is_empty() {
        let info = plugin::user_info(&login, &run_id);
        let content = plugin::content_with_user(
            &frpx_common::frp::msg::CloseProxy {
                proxy_name: m.proxy_name.clone(),
            },
            info,
        )?;
        plugins.notify(plugin::OP_CLOSE_PROXY, content).await;
    }
    // 按对象身份摘除：被同 run_id 的新会话替换时（Login 插件可以改写
    // run_id），旧隧道退出不能把新会话从在线表里误删。
    registry.remove_if_owner(&run_id, &client);
    cleanup.armed = false;
    Ok(())
}

/// 与普通控制握手里的 `validate_run_id` 同口径。
///
/// SSH 网关的 run_id 原先完全由服务端生成；现在 Login 插件可以改写它，因此
/// 改写值同样要满足长度与可打印约束（它会被用作 registry 键、日志字段和
/// 代理默认名的后缀）。
fn validate_tunnel_run_id(run_id: &str) -> Result<()> {
    if run_id.is_empty() {
        bail!("run id cannot be empty");
    }
    if run_id.len() > 64 {
        bail!(
            "run id is too long: length {} exceeds maximum 64",
            run_id.len()
        );
    }
    // 与官方 `validation.ValidateRunID`（Go `unicode.IsPrint`）同口径；
    // `char::is_control` 只覆盖 Cc，会放过 U+2028 / NBSP / ZWSP 等。
    if run_id
        .chars()
        .any(|c| !frpx_common::util::is_go_printable(c))
    {
        bail!("run id contains non-printable character");
    }
    Ok(())
}

/// 把一条 SSH `forwarded-tcpip` channel 变成 frps 眼里正常的“工作连接”。
///
/// # 为什么不能直接把 channel 交给 bridge
///
/// 普通 frpc 收到工作连接后，第一件事是读一条 `StartWorkConn` 帧，知道
/// 这条连接服务哪个代理，**然后**才把后面的裸字节接到本地服务。而
/// OpenSSH 的 `-R` 只会把 channel 原样转给本地端口 —— 它不懂 frp 帧。
/// 直接把 channel 交给 bridge，`StartWorkConn` 会被当成业务数据发给本地
/// HTTP 服务（实测返回 `501 Unsupported method ('s\0\0...')`）。
///
/// 所以这里用一对内存 duplex 模拟一个最小 frpc：
///
/// ```text
/// bridge -> 服务端 duplex -> [FrpConn 读 StartWorkConn] -> SSH channel -> 本地服务
/// ```
///
/// 读到 `StartWorkConn` 后两边都退化成裸字节，再做双向 relay。
fn ssh_work_stream(channel: Channel<Msg>) -> BoxStream {
    use frpx_common::frp::msg::FrpMessage;

    let (server, client) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        let mut frpc = FrpConn::new(Box::pin(client), WireVersion::V1);
        match frpc.recv_msg().await {
            Ok(Some(FrpMessage::StartWorkConn(_))) => {}
            Ok(Some(other)) => {
                debug!("SSH 工作连接首帧不是 StartWorkConn：{other:?}");
                return;
            }
            Ok(None) => return,
            Err(e) => {
                debug!("SSH 工作连接读取 StartWorkConn 失败：{e:#}");
                return;
            }
        }
        let (mut frpc_stream, leftover) = frpc.into_stream();
        let mut ssh_stream = channel.into_stream();
        if !leftover.is_empty() {
            use tokio::io::AsyncWriteExt;
            if let Err(e) = ssh_stream.write_all(&leftover).await {
                debug!("SSH 工作连接写 leftover 失败：{e}");
                return;
            }
        }
        if let Err(e) = frpx_common::util::relay_between(&mut ssh_stream, &mut frpc_stream).await {
            debug!("SSH 工作连接 relay 结束：{e}");
        }
    });
    Box::pin(server)
}

/// 保证任何提前返回（插件拒绝、注册失败、任务 panic 前）都把虚拟客户端
/// 从 Registry 里摘掉；否则面板会留下一个永远在线的“幽灵客户端”，
/// 它占的端口/域名也不会释放。
struct ClientCleanup {
    registry: Arc<Registry>,
    /// 创建本清理器的客户端对象；按 `Arc` 身份摘除，避免同 run_id 的新会话
    /// 被旧隧道的延迟清理误删（与普通控制连接的 `ClientGuard` 同口径）。
    client: Arc<ClientState>,
    armed: bool,
}

impl Drop for ClientCleanup {
    fn drop(&mut self) {
        if self.armed {
            let run_id = self.client.run_id();
            self.registry.remove_if_owner(&run_id, &self.client);
        }
    }
}

// ---------------------------------------------------------------------------
// authorized_keys
// ---------------------------------------------------------------------------

struct AuthorizedKeys {
    /// 公钥 wire bytes -> 注释（frp 用户名）。
    keys: HashMap<Vec<u8>, String>,
}

impl AuthorizedKeys {
    fn load(path: &str) -> Result<Self> {
        if path.trim().is_empty() {
            return Ok(Self {
                keys: HashMap::new(),
            });
        }
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("读取 authorizedKeysFile = {path:?} 失败"))?;
        let mut keys = HashMap::new();
        for (lineno, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            // 跳过 authorized_keys 的可选前缀（command="..."、from="..." 等）。
            let Some(pos) = find_key_start(line) else {
                bail!(
                    "authorizedKeysFile 第 {} 行不是可识别的 SSH 公钥：{}",
                    lineno + 1,
                    line
                );
            };
            let parsed = PublicKey::from_openssh(&line[pos..]).with_context(|| {
                format!("authorizedKeysFile 第 {} 行的公钥无法解析", lineno + 1)
            })?;
            let bytes = parsed.to_bytes().context("authorized key 编码失败")?;
            // russh 0.65：comment() 返回 ssh_key 的 Comment，用 as_str() 取原文
            // russh 0.65：comment() 返回 ssh_key 的 Comment，as_str() 是 Result（非 UTF-8 会报错）。
            // 注释就是 frp 用户名，解不出就当空处理，不让整个 keys 文件失效。
            let comment = parsed.comment().as_str().unwrap_or("").trim().to_string();
            keys.insert(bytes, comment);
        }
        Ok(Self { keys })
    }

    fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    fn user_for(&self, key: &PublicKey) -> Option<String> {
        let bytes = key.to_bytes().ok()?;
        self.keys.get(&bytes).cloned()
    }
}

fn find_key_start(line: &str) -> Option<usize> {
    const PREFIXES: &[&str] = &[
        "ssh-ed25519 ",
        "ssh-rsa ",
        "ssh-dss ",
        "ecdsa-sha2-",
        "sk-ssh-ed25519@openssh.com ",
        "sk-ecdsa-sha2-nistp256@openssh.com ",
    ];
    PREFIXES.iter().filter_map(|p| line.find(p)).min()
}

// ---------------------------------------------------------------------------
// 命令解析
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct TunnelCmd {
    proxy_type: String,
    proxy_name: String,
    remote_port: u16,
    custom_domains: Vec<String>,
    subdomain: String,
    locations: Vec<String>,
    http_user: String,
    http_pwd: String,
    host_header_rewrite: String,
    multiplexer: String,
    sk: String,
    allow_users: Vec<String>,
    user: String,
    token: String,
    /// 代理级 `[proxies.metadatas]` / `annotations`（SSH 模式下官方同样
    /// 提供 `--metadatas` / `--annotations`，可重复、可逗号分隔）。
    metas: HashMap<String, String>,
    annotations: HashMap<String, String>,
    /// 官方 `--client-id`（SSH 模式）：随 Login 上报，用作客户端唯一标识。
    client_id: String,
}

impl TunnelCmd {
    fn parse(raw: &str) -> Result<Self> {
        let tokens = tokenize(raw)?;
        if tokens.is_empty() {
            bail!("缺少代理类型");
        }
        // 官方 cobra 遇到 `-h` / `--help` 打印完整用法后返回（不建隧道）。
        // 真实连接路径由 `run_tunnel` 在调用 parse 前拦截并正常写 channel；
        // 保留这里的 error 返回供解析单测 / 直接调用者使用。
        if let Some(help) = help_text_for_tokens(&tokens) {
            bail!("{help}");
        }
        let proxy_type = tokens[0].trim().to_ascii_lowercase();
        if !SUPPORTED_TYPES.contains(&proxy_type.as_str()) {
            bail!(
                "不支持的 SSH 代理类型 {proxy_type:?}；支持：{}",
                SUPPORTED_TYPES.join(" / ")
            );
        }
        let mut cmd = Self {
            proxy_type,
            ..Default::default()
        };
        let mut i = 1;
        while i < tokens.len() {
            let tok = &tokens[i];
            let (key, inline) = match tok.split_once('=') {
                Some((k, v)) if k.starts_with('-') => (k.to_string(), Some(v.to_string())),
                _ => (tok.clone(), None),
            };
            let normalized = normalize_flag(&key);
            let value = |i: &mut usize| -> Result<String> {
                if let Some(v) = inline.clone() {
                    return Ok(v);
                }
                *i += 1;
                tokens
                    .get(*i)
                    .cloned()
                    .ok_or_else(|| anyhow!("参数 {key} 缺少取值"))
            };
            match normalized.as_str() {
                "proxy_name" | "name" => cmd.proxy_name = value(&mut i)?,
                "remote_port" => {
                    let v = value(&mut i)?;
                    cmd.remote_port = v
                        .parse::<u16>()
                        .with_context(|| format!("remote_port 不是合法端口：{v}"))?;
                }
                "custom_domain" | "custom_domains" => {
                    cmd.custom_domains.extend(split_csv(&value(&mut i)?))
                }
                "sd" | "subdomain" => cmd.subdomain = value(&mut i)?,
                "locations" => cmd.locations.extend(split_csv(&value(&mut i)?)),
                "http_user" => cmd.http_user = value(&mut i)?,
                "http_pwd" | "http_password" => cmd.http_pwd = value(&mut i)?,
                "host_header_rewrite" => cmd.host_header_rewrite = value(&mut i)?,
                "mux" | "multiplexer" => cmd.multiplexer = value(&mut i)?,
                "sk" | "secret_key" => cmd.sk = value(&mut i)?,
                "allow_users" => cmd.allow_users.extend(split_csv(&value(&mut i)?)),
                "user" => cmd.user = value(&mut i)?,
                "token" => cmd.token = value(&mut i)?,
                "metadatas" => {
                    let raw = value(&mut i)?;
                    parse_kv_pairs("metadatas", &raw, &mut cmd.metas)?;
                }
                "annotations" => {
                    let raw = value(&mut i)?;
                    parse_kv_pairs("annotations", &raw, &mut cmd.annotations)?;
                }
                // 官方 flag 是 `--client-id`，pflag 的 WordSepNormalizeFunc
                // 也接受 `--client_id`；normalize_flag 已统一成 client_id。
                "client_id" | "clientid" => cmd.client_id = value(&mut i)?,
                "h" | "help" => {
                    bail!("{}", ssh_help_text(Some(&cmd.proxy_type)))
                }
                other => bail!("未知参数 {other:?}（SSH 隧道只支持代理配置参数）"),
            }
            i += 1;
        }
        cmd.validate()?;
        Ok(cmd)
    }

    fn validate(&self) -> Result<()> {
        match self.proxy_type.as_str() {
            "tcp" if self.remote_port == 0 => {
                bail!("tcp 代理必须指定 --remote_port")
            }
            "http" | "https" | "tcpmux"
                if self.custom_domains.is_empty() && self.subdomain.trim().is_empty() =>
            {
                bail!("{} 代理必须指定 --custom_domain 或 --sd", self.proxy_type)
            }
            "stcp" if self.sk.trim().is_empty() => {
                bail!("stcp 代理必须指定 --sk（secret key）")
            }
            _ => {}
        }
        Ok(())
    }

    fn proxy_name(&self, run_id: &str) -> String {
        if !self.proxy_name.trim().is_empty() {
            return self.proxy_name.trim().to_string();
        }
        let suffix = run_id.rsplit('_').next().unwrap_or(run_id);
        // run_id 与普通控制握手同口径（`validate_run_id`）允许可打印的非 ASCII
        // UTF-8，长度上限按字节算。这里不能按字节下标切片：第 8 个字节可能
        // 落在多字节字符内部（如 `ssh-测试` 的 7..10），直接 panic。按字符
        // 截断既保证 UTF-8 边界安全，也让 ASCII run_id 的默认名保持不变。
        let short: String = suffix.chars().take(8).collect();
        format!("sshtunnel-{}-{short}", self.proxy_type)
    }

    fn to_new_proxy(&self, name: &str) -> NewProxy {
        NewProxy {
            proxy_name: name.to_string(),
            proxy_type: self.proxy_type.clone(),
            remote_port: self.remote_port,
            custom_domains: self.custom_domains.clone(),
            subdomain: self.subdomain.clone(),
            locations: self.locations.clone(),
            http_user: self.http_user.clone(),
            http_pwd: self.http_pwd.clone(),
            host_header_rewrite: self.host_header_rewrite.clone(),
            multiplexer: if self.proxy_type == "tcpmux" {
                if self.multiplexer.trim().is_empty() {
                    "httpconnect".to_string()
                } else {
                    self.multiplexer.clone()
                }
            } else {
                self.multiplexer.clone()
            },
            sk: self.sk.clone(),
            allow_users: self.allow_users.clone(),
            metas: self.metas.clone(),
            annotations: self.annotations.clone(),
            ..Default::default()
        }
    }
}

fn normalize_flag(flag: &str) -> String {
    let f = flag.trim();
    let f = f.strip_prefix("--").unwrap_or(f);
    let f = f.strip_prefix('-').unwrap_or(f);
    let f = f.replace('-', "_").to_ascii_lowercase();
    // 官方 cobra 注册的短选项（SSH 模式）：
    // -n proxy_name / -r remote_port / -u user / -t token / -d custom_domain
    match f.as_str() {
        "n" => "proxy_name".to_string(),
        "r" => "remote_port".to_string(),
        "u" => "user".to_string(),
        "t" => "token".to_string(),
        "d" => "custom_domain".to_string(),
        _ => f,
    }
}

fn split_csv(v: &str) -> Vec<String> {
    v.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect()
}

/// 官方 SSH 网关（cobra）的用法文本。无法做到逐字一致，但覆盖全部支持的
/// 代理类型与参数，`ssh ... <type> --help` 时用户能直接查到。
fn help_text_for_tokens(tokens: &[String]) -> Option<String> {
    if !tokens
        .iter()
        .any(|t| matches!(t.as_str(), "-h" | "--help" | "-help" | "--help=true"))
    {
        return None;
    }
    let proxy = tokens
        .iter()
        .find(|t| !t.starts_with('-'))
        .map(String::as_str);
    Some(ssh_help_text(proxy))
}

fn help_text_if_requested(raw: &str) -> Option<String> {
    let tokens = tokenize(raw).ok()?;
    help_text_for_tokens(&tokens)
}

fn ssh_help_text(proxy_type: Option<&str>) -> String {
    let supported = SUPPORTED_TYPES.join(", ");
    let type_line = proxy_type
        .filter(|t| SUPPORTED_TYPES.contains(t))
        .map(|t| format!("Proxy type: {t}\n\n"))
        .unwrap_or_default();
    format!(
        "Usage: ssh -R <remote_port>:<local_host>:<local_port> v0@<server> -p <ssh_port> <type> [flags]\n\n\
         {type_line}Supported types: {supported}\n\n\
         Flags:\n\
           -n, --proxy_name string          proxy name (a random name is generated when empty)\n\
           -r, --remote_port int            remote port (tcp)\n\
           -d, --custom_domain strings      custom domains (http/https/tcpmux), comma separated\n\
               --sd string                  subdomain (http/https/tcpmux)\n\
               --locations strings          locations (http), comma separated\n\
               --http_user string           http auth user (http/tcpmux)\n\
               --http_pwd string            http auth password (http/tcpmux)\n\
               --host_header_rewrite string rewrite Host header (http)\n\
               --mux string                 multiplexer (tcpmux)\n\
               --sk string                  secret key (stcp)\n\
               --allow_users strings        allowed visitor users (stcp), comma separated\n\
               --metadatas stringToString   metadata key-value pairs, e.g. a=b,c=d\n\
               --annotations stringToString annotation key-value pairs, e.g. a=b,c=d\n\
           -u, --user string                frps user\n\
           -t, --token string               frps auth token\n\
               --client-id string           unique client identifier\n\
           -h, --help                       help for this command\n"
    )
}

/// 解析 pflag `StringToString` 风格的 `k=v[,k=v]`。双引号内的逗号不切分
/// （`""` 表示一个字面双引号），与官方 flag 的 CSV 行为基本一致。
fn parse_kv_pairs(flag: &str, raw: &str, out: &mut HashMap<String, String>) -> Result<()> {
    if raw.trim().is_empty() {
        return Ok(());
    }
    let mut items = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => {
                if in_quotes {
                    if chars.peek() == Some(&'"') {
                        cur.push('"');
                        chars.next();
                    } else {
                        in_quotes = false;
                    }
                } else {
                    in_quotes = true;
                }
            }
            ',' if !in_quotes => items.push(std::mem::take(&mut cur)),
            c => cur.push(c),
        }
    }
    if in_quotes {
        bail!("--{flag} 的值里双引号没有闭合");
    }
    items.push(cur);
    for item in items {
        if item.is_empty() {
            continue;
        }
        let Some((key, value)) = item.split_once('=') else {
            bail!("--{flag} 的取值 {item:?} 不是 key=value 形式");
        };
        out.insert(key.to_string(), value.to_string());
    }
    Ok(())
}

/// 简易 shell 分词：支持单/双引号与反斜杠转义。
fn tokenize(raw: &str) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for ch in raw.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
            continue;
        }
        match (quote, ch) {
            (_, '\\') => escaped = true,
            (Some(q), c) if c == q => quote = None,
            (Some(_), c) => cur.push(c),
            (None, '\'' | '"') => quote = Some(ch),
            (None, c) if c.is_whitespace() => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            (None, c) => cur.push(c),
        }
    }
    if quote.is_some() {
        bail!("命令里的引号没有闭合");
    }
    if escaped {
        cur.push('\\');
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// 主机私钥
// ---------------------------------------------------------------------------

fn load_or_generate_host_key(
    g: &frpx_common::config::SshTunnelGatewayConfig,
) -> Result<PrivateKey> {
    if !g.private_key_file.trim().is_empty() {
        return russh::keys::load_secret_key(&g.private_key_file, None).with_context(|| {
            format!(
                "读取 sshTunnelGateway.privateKeyFile = {:?} 失败",
                g.private_key_file
            )
        });
    }
    let path = effective_auto_key_path(g);
    if path.exists() {
        if let Ok(k) = russh::keys::load_secret_key(&path, None) {
            return Ok(k);
        }
        warn!(path = %path.display(), "自动生成的 SSH 主机私钥无法解析，将重新生成");
    }
    // 用 OS 熵源：`PrivateKey::random` 要求 `rand_core::CryptoRng`，
    // 而 `rand::thread_rng()`（ThreadRng）在新版 rand_core 下不再满足该 trait
    // （russh 0.60 升级后暴露）。生成主机私钥本来也该走 OS 随机源。
    let key = PrivateKey::random(&mut rand010::rng(), Algorithm::Ed25519)
        .context("生成 SSH 主机私钥失败")?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent).ok();
        }
    }
    key.write_openssh_file(&path, LineEnding::LF)
        .with_context(|| format!("写入自动生成的 SSH 主机私钥 {} 失败", path.display()))?;
    info!(path = %path.display(), "已生成 SSH 主机私钥");
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use frpx_common::{config::HttpPluginConfig, plugin::PluginManager, security::RoleConfig};
    use russh::client;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const PLUGIN_REJECT_REASON: &str = "ssh login blocked by Login plugin";

    struct AcceptAnyKey;

    impl client::Handler for AcceptAnyKey {
        type Error = anyhow::Error;

        async fn check_server_key(
            &mut self,
            _server_public_key: &russh::keys::PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            Ok(true)
        }
    }

    /// 测试网关配置（临时主机密钥、token 模式、空 authorizedKeysFile）。
    #[allow(clippy::field_reassign_with_default)]
    fn ssh_test_gateway_cfg() -> (ServerConfig, PathBuf, u16) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
        let port = listener.local_addr().unwrap().port();
        drop(listener);

        let key_path = std::env::temp_dir().join(format!(
            "frpx-ssh-hostkey-{}-{}.key",
            std::process::id(),
            rand::random::<u64>()
        ));
        let mut cfg = ServerConfig::default();
        cfg.bind_addr = "127.0.0.1".into();
        cfg.token = "test-token".into();
        cfg.ssh_tunnel_gateway.bind_port = i64::from(port);
        cfg.ssh_tunnel_gateway.auto_gen_private_key_path = key_path.to_string_lossy().into_owned();
        (cfg, key_path, port)
    }

    async fn start_gateway_with(
        cfg: ServerConfig,
        registry: Arc<Registry>,
    ) -> (u16, PathBuf, tokio::task::JoinHandle<()>) {
        let port = u16::try_from(cfg.ssh_tunnel_gateway.bind_port)
            .expect("测试用的 sshTunnelGateway.bindPort 应在 u16 范围内");
        let key_path = PathBuf::from(&cfg.ssh_tunnel_gateway.auto_gen_private_key_path);
        let cfg = Arc::new(cfg);
        let security = Arc::new(SecurityContext::from_config(&cfg).expect("security context"));
        let handle = run(cfg, registry, security, "127.0.0.1")
            .await
            .expect("SSH 网关应能启动");
        tokio::time::sleep(Duration::from_millis(80)).await;
        (port, key_path, handle)
    }

    /// 起一个只用于测试的网关（临时主机密钥、token 模式、空 authorizedKeysFile）。
    async fn start_gateway() -> (u16, PathBuf, tokio::task::JoinHandle<()>) {
        let (cfg, key_path, _) = ssh_test_gateway_cfg();
        let registry = Arc::new(Registry::unlimited());
        let (port, _, handle) = start_gateway_with(cfg, registry).await;
        (port, key_path, handle)
    }

    fn client_config() -> Arc<client::Config> {
        Arc::new(client::Config {
            inactivity_timeout: Some(Duration::from_secs(15)),
            ..Default::default()
        })
    }

    async fn wait_closed(handle: &client::Handle<AcceptAnyKey>, started: Instant) -> bool {
        while started.elapsed() < Duration::from_secs(7) {
            if handle.is_closed() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        handle.is_closed()
    }

    type PluginRequests = Arc<Mutex<Vec<serde_json::Value>>>;

    /// 可多次应答的 HTTP 插件桩（`httpc` 每条请求一个 `Connection: close`）。
    struct TestPlugin {
        addr: SocketAddr,
        requests: PluginRequests,
        task: tokio::task::JoinHandle<()>,
    }

    impl TestPlugin {
        fn requests(&self) -> Vec<serde_json::Value> {
            self.requests
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone()
        }
    }

    impl Drop for TestPlugin {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    async fn spawn_http_plugin<F>(handler: F) -> TestPlugin
    where
        F: Fn(&serde_json::Value) -> serde_json::Value + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind plugin");
        let addr = listener.local_addr().expect("plugin local_addr");
        let requests: PluginRequests = Arc::new(Mutex::new(Vec::new()));
        let recorded = requests.clone();
        let handler = Arc::new(handler);
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let recorded = recorded.clone();
                let handler = handler.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let header_end = loop {
                        let n = match stream.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        buf.extend_from_slice(&chunk[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                        if buf.len() > 64 * 1024 {
                            return;
                        }
                    };
                    let header_text =
                        String::from_utf8_lossy(&buf[..header_end]).to_ascii_lowercase();
                    let content_length = header_text
                        .lines()
                        .find_map(|line| line.strip_prefix("content-length:"))
                        .and_then(|v| v.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    while buf.len() < header_end + content_length {
                        let n = match stream.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        buf.extend_from_slice(&chunk[..n]);
                    }
                    let Ok(req) = serde_json::from_slice::<serde_json::Value>(
                        &buf[header_end..header_end + content_length],
                    ) else {
                        return;
                    };
                    recorded
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push(req.clone());
                    let body = serde_json::to_vec(&handler(&req)).expect("plugin response JSON");
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(head.as_bytes()).await;
                    let _ = stream.write_all(&body).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        TestPlugin {
            addr,
            requests,
            task,
        }
    }

    /// 走真实 SSH 客户端完成 none 认证 + `tcpip-forward` + `exec`，返回仍打开
    /// 的 SSH 句柄与 session channel（调用方负责读取或等注册完成后清理）。
    async fn exec_ssh_tunnel(
        port: u16,
        proxy_port: u16,
        command: String,
    ) -> (client::Handle<AcceptAnyKey>, Channel<client::Msg>) {
        let mut ssh = client::connect(client_config(), ("127.0.0.1", port), AcceptAnyKey)
            .await
            .expect("SSH 连接");
        let auth = ssh.authenticate_none("v0").await.expect("none 认证");
        assert!(matches!(auth, client::AuthResult::Success), "{auth:?}");
        ssh.tcpip_forward("127.0.0.1", proxy_port as u32)
            .await
            .expect("tcpip-forward");
        let channel = ssh
            .channel_open_session()
            .await
            .expect("channel_open_session");
        channel
            .exec(true, command)
            .await
            .expect("exec tunnel command");
        (ssh, channel)
    }

    /// 仅完成 SSH 公钥认证（不建隧道），返回是否认证成功。
    async fn try_publickey_auth(port: u16, key: Arc<PrivateKey>) -> bool {
        let mut ssh = client::connect(client_config(), ("127.0.0.1", port), AcceptAnyKey)
            .await
            .expect("SSH 连接");
        matches!(
            ssh.authenticate_publickey("v0", russh::keys::PrivateKeyWithHashAlg::new(key, None))
                .await,
            Ok(client::AuthResult::Success)
        )
    }

    /// 同 [`exec_ssh_tunnel`]，但用 SSH 公钥认证（`authorized_keys` 模式）。
    async fn exec_ssh_tunnel_with_publickey(
        port: u16,
        proxy_port: u16,
        command: String,
        key: Arc<PrivateKey>,
    ) -> (client::Handle<AcceptAnyKey>, Channel<client::Msg>) {
        let mut ssh = client::connect(client_config(), ("127.0.0.1", port), AcceptAnyKey)
            .await
            .expect("SSH 连接");
        let auth = ssh
            .authenticate_publickey("v0", russh::keys::PrivateKeyWithHashAlg::new(key, None))
            .await
            .expect("公钥认证请求");
        assert!(matches!(auth, client::AuthResult::Success), "{auth:?}");
        ssh.tcpip_forward("127.0.0.1", proxy_port as u32)
            .await
            .expect("tcpip-forward");
        let channel = ssh
            .channel_open_session()
            .await
            .expect("channel_open_session");
        channel
            .exec(true, command)
            .await
            .expect("exec tunnel command");
        (ssh, channel)
    }

    /// 等 `run_tunnel` 把错误文案写到 channel 并 EOF，返回收到内容。
    async fn read_channel_output(channel: Channel<client::Msg>) -> String {
        let mut stream = channel.into_stream();
        let mut out = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut out))
            .await
            .expect("读取 SSH channel 输出超时");
        String::from_utf8_lossy(&out).into_owned()
    }

    fn unused_tcp_port() -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind free port");
        listener.local_addr().expect("free port addr").port()
    }

    fn http_plugin_cfg(name: &str, plugin: &TestPlugin, ops: &[&str]) -> HttpPluginConfig {
        HttpPluginConfig {
            name: name.into(),
            addr: plugin.addr.to_string(),
            path: "/handler".into(),
            ops: ops.iter().map(|s| s.to_string()).collect(),
            tls_verify: false,
        }
    }

    async fn wait_until(timeout: Duration, mut cond: impl FnMut() -> bool) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            if cond() {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }

    /// Round 21 security-rbac：只配了 Login 的 httpPlugins 必须能拦住 SSH 隧道。
    ///
    /// 回归：`run_tunnel` 以前只跑 NewProxy / CloseProxy，Login-only 插件拒绝
    /// 所有登录时普通客户端被拒、SSH 隧道却照常注册。
    #[tokio::test]
    async fn ssh_login_plugin_reject_blocks_tunnel() {
        let plugin = spawn_http_plugin(|_req| {
            serde_json::json!({
                "reject": true,
                "reject_reason": PLUGIN_REJECT_REASON,
                "unchange": true,
                "content": null,
            })
        })
        .await;
        let (mut cfg, _, _) = ssh_test_gateway_cfg();
        cfg.http_plugins = vec![http_plugin_cfg(
            "ssh-login-gate",
            &plugin,
            &[plugin::OP_LOGIN],
        )];
        let registry = Arc::new(Registry::unlimited());
        registry.set_plugins(Arc::new(
            PluginManager::from_config(&cfg.http_plugins).expect("测试插件配置"),
        ));
        let (port, key_path, server) = start_gateway_with(cfg, registry.clone()).await;
        let proxy_port = unused_tcp_port();

        let (_ssh, channel) = exec_ssh_tunnel(
            port,
            proxy_port,
            format!(
                "tcp --remote_port {proxy_port} -u alice --token test-token --proxy_name ssh-login-reject"
            ),
        )
        .await;
        let output = read_channel_output(channel).await;
        let requests = plugin.requests();
        let client_count = registry.client_count();
        server.abort();
        let _ = std::fs::remove_file(&key_path);

        assert!(
            output.contains(PLUGIN_REJECT_REASON),
            "被 Login 插件拒绝的 SSH 客户端应收到 reject_reason，实际输出：{output:?}"
        );
        assert_eq!(
            requests.len(),
            1,
            "SSH 登录必须触发且只触发一次 Login 钩子（不应走到 NewProxy）：{requests:?}"
        );
        assert_eq!(requests[0]["op"], plugin::OP_LOGIN);
        assert_eq!(requests[0]["content"]["user"], "alice");
        assert_eq!(requests[0]["content"]["privilege_key"], "test-token");
        assert!(requests[0]["content"]["timestamp"].as_i64().unwrap_or(0) > 0);
        assert!(requests[0]["content"]["run_id"]
            .as_str()
            .is_some_and(|s| !s.is_empty()));
        assert!(requests[0]["content"]["client_address"]
            .as_str()
            .is_some_and(|s| s.starts_with("127.0.0.1:")));
        assert_eq!(client_count, 0, "被 Login 插件拒绝后不能登记虚拟客户端");
        assert!(
            std::net::TcpListener::bind(("127.0.0.1", proxy_port)).is_ok(),
            "被 Login 插件拒绝后不能占用远端端口"
        );
    }

    /// Login 插件放行（unchange=true）时，token 模式 SSH 认证/注册不受影响。
    #[tokio::test]
    async fn ssh_login_plugin_allow_keeps_normal_token_auth() {
        let plugin = spawn_http_plugin(|_req| {
            serde_json::json!({
                "reject": false,
                "unchange": true,
                "content": null,
            })
        })
        .await;
        let (mut cfg, _, _) = ssh_test_gateway_cfg();
        cfg.http_plugins = vec![http_plugin_cfg(
            "ssh-login-allow",
            &plugin,
            &[plugin::OP_LOGIN],
        )];
        let registry = Arc::new(Registry::unlimited());
        registry.set_plugins(Arc::new(
            PluginManager::from_config(&cfg.http_plugins).expect("测试插件配置"),
        ));
        let (port, key_path, server) = start_gateway_with(cfg, registry.clone()).await;
        let proxy_port = unused_tcp_port();

        let (_ssh, _channel) = exec_ssh_tunnel(
            port,
            proxy_port,
            format!(
                "tcp --remote_port {proxy_port} -u alice --token test-token --proxy_name ssh-login-allow"
            ),
        )
        .await;
        let registered = wait_until(Duration::from_secs(5), || {
            registry
                .clients()
                .iter()
                .any(|c| c.proxies.iter().any(|p| p == "alice.ssh-login-allow"))
        })
        .await;
        let clients = registry.clients();
        let requests = plugin.requests();
        server.abort();
        let _ = std::fs::remove_file(&key_path);

        assert!(
            registered,
            "Login 插件放行时正常 SSH token 认证/注册不能被破坏"
        );
        assert_eq!(clients.len(), 1);
        assert_eq!(clients[0].user, "alice");
        assert_eq!(
            clients[0].proxies,
            vec!["alice.ssh-login-allow".to_string()]
        );
        assert_eq!(
            requests.len(),
            1,
            "只订阅 Login 时不应该调用未订阅的 NewProxy 钩子：{requests:?}"
        );
        assert_eq!(requests[0]["op"], plugin::OP_LOGIN);
        assert_eq!(requests[0]["content"]["user"], "alice");
    }

    /// Login 插件改写的 user / metas / run_id / client_id 必须在 RBAC、代理命名
    /// 空间和后续 NewProxy 的 `user_info` 中全部生效。
    #[tokio::test]
    async fn ssh_login_plugin_rewrite_applies_to_rbac_identity_and_metas() {
        let plugin = spawn_http_plugin(|req| {
            if req["op"] == plugin::OP_LOGIN {
                let mut content = req["content"].clone();
                content["user"] = serde_json::json!("bob");
                content["metas"] =
                    serde_json::json!({"tenant": "rewritten", "via": "login-plugin"});
                content["run_id"] = serde_json::json!("ssh-run-from-login-plugin");
                content["client_id"] = serde_json::json!("ssh-client-from-login-plugin");
                serde_json::json!({
                    "reject": false,
                    "reject_reason": "",
                    "unchange": false,
                    "content": content,
                })
            } else {
                serde_json::json!({
                    "reject": false,
                    "reject_reason": "",
                    "unchange": true,
                    "content": null,
                })
            }
        })
        .await;
        let (mut cfg, _, _) = ssh_test_gateway_cfg();
        cfg.http_plugins = vec![http_plugin_cfg(
            "ssh-login-rewrite",
            &plugin,
            &[plugin::OP_LOGIN, plugin::OP_NEW_PROXY],
        )];
        // alice 只允许 http；只有插件把身份改写成 bob，tcp 才可能通过 RBAC。
        cfg.roles = vec![
            RoleConfig {
                name: "orig-alice-http-only".into(),
                users: vec!["alice".into()],
                allow_proxy_types: vec!["http".into()],
                allow_visitors: true,
                ..Default::default()
            },
            RoleConfig {
                name: "rewritten-bob-tcp".into(),
                users: vec!["bob".into()],
                allow_proxy_types: vec!["tcp".into()],
                allow_visitors: true,
                ..Default::default()
            },
        ];
        cfg.deny_unknown = true;
        let registry = Arc::new(Registry::unlimited());
        registry.set_plugins(Arc::new(
            PluginManager::from_config(&cfg.http_plugins).expect("测试插件配置"),
        ));
        let (port, key_path, server) = start_gateway_with(cfg, registry.clone()).await;
        let proxy_port = unused_tcp_port();

        let (_ssh, _channel) = exec_ssh_tunnel(
            port,
            proxy_port,
            format!(
                "tcp --remote_port {proxy_port} -u alice --token test-token --proxy_name ssh-login-rewrite"
            ),
        )
        .await;
        let registered = wait_until(Duration::from_secs(5), || {
            registry
                .client("ssh-run-from-login-plugin")
                .is_some_and(|c| c.proxy_count() > 0)
        })
        .await;
        let clients = registry.clients();
        let metas = registry
            .client("ssh-run-from-login-plugin")
            .map(|c| c.login_metas())
            .unwrap_or_default();
        let requests = plugin.requests();
        server.abort();
        let _ = std::fs::remove_file(&key_path);

        assert!(
            registered,
            "Login 插件把 alice 改写成 bob 后，tcp 隧道应通过 bob 的 RBAC 并注册"
        );
        assert_eq!(clients.len(), 1, "只应登记一个虚拟客户端");
        assert_eq!(
            clients[0].user, "bob",
            "ClientState / 面板身份必须用改写后的 user"
        );
        assert_eq!(
            clients[0].run_id, "ssh-run-from-login-plugin",
            "Login 插件改写的 run_id 必须生效"
        );
        assert_eq!(
            clients[0].client_id, "ssh-client-from-login-plugin",
            "Login 插件改写的 client_id 必须生效"
        );
        assert_eq!(
            clients[0].proxies,
            vec!["bob.ssh-login-rewrite".to_string()],
            "代理命名空间必须用改写后的 user"
        );
        assert_eq!(metas.get("tenant").map(String::as_str), Some("rewritten"));
        assert_eq!(metas.get("via").map(String::as_str), Some("login-plugin"));

        assert_eq!(
            requests.len(),
            2,
            "应依次收到 Login + NewProxy 两条插件请求：{requests:?}"
        );
        assert_eq!(requests[0]["op"], plugin::OP_LOGIN);
        assert_eq!(
            requests[0]["content"]["user"], "alice",
            "Login 钩子应看到 SSH 认证得到的原始用户"
        );
        assert!(
            requests[0]["content"]
                .get("metas")
                .is_none_or(|m| m.as_object().is_some_and(|o| o.is_empty())),
            "初始 Login.metas 应为空（SSH 命令没有 metadatas 入口）：{requests:?}"
        );
        assert_eq!(requests[0]["content"]["privilege_key"], "test-token");
        assert!(requests[0]["content"]["timestamp"].as_i64().unwrap_or(0) > 0);
        assert!(requests[0]["content"]["run_id"]
            .as_str()
            .is_some_and(|s| !s.is_empty()));
        assert!(requests[0]["content"]["client_address"]
            .as_str()
            .is_some_and(|s| s.starts_with("127.0.0.1:")));

        assert_eq!(requests[1]["op"], plugin::OP_NEW_PROXY);
        assert_eq!(
            requests[1]["content"]["user"]["user"], "bob",
            "NewProxy.user_info 必须用改写后的 user"
        );
        assert_eq!(
            requests[1]["content"]["user"]["run_id"], "ssh-run-from-login-plugin",
            "NewProxy.user_info 必须用最终 run_id"
        );
        assert_eq!(
            requests[1]["content"]["user"]["metas"],
            serde_json::json!({"tenant": "rewritten", "via": "login-plugin"}),
            "NewProxy.user_info 必须带改写后的 metas"
        );
    }

    /// Round 21 verify：Login 插件把 run_id 改写成多字节 UTF-8，且客户端
    /// 没传 `--proxy_name`（走默认命名）时，SSH 隧道必须正常注册，不能因为
    /// 默认代理名的字节切片而 panic / 让整个进程 abort。
    #[tokio::test]
    async fn ssh_login_plugin_non_ascii_run_id_uses_default_proxy_name() {
        const RUN_ID: &str = "ssh-测试";
        let plugin = spawn_http_plugin(|req| {
            if req["op"] == plugin::OP_LOGIN {
                let mut content = req["content"].clone();
                content["run_id"] = serde_json::json!(RUN_ID);
                serde_json::json!({
                    "reject": false,
                    "reject_reason": "",
                    "unchange": false,
                    "content": content,
                })
            } else {
                serde_json::json!({
                    "reject": false,
                    "reject_reason": "",
                    "unchange": true,
                    "content": null,
                })
            }
        })
        .await;
        let (mut cfg, _, _) = ssh_test_gateway_cfg();
        cfg.http_plugins = vec![http_plugin_cfg(
            "ssh-login-unicode",
            &plugin,
            &[plugin::OP_LOGIN],
        )];
        let registry = Arc::new(Registry::unlimited());
        registry.set_plugins(Arc::new(
            PluginManager::from_config(&cfg.http_plugins).expect("测试插件配置"),
        ));
        let (port, key_path, server) = start_gateway_with(cfg, registry.clone()).await;
        let proxy_port = unused_tcp_port();

        // 不传 --proxy_name：走 `TunnelCmd::proxy_name` 的默认命名分支。
        let (_ssh, _channel) = exec_ssh_tunnel(
            port,
            proxy_port,
            format!("tcp --remote_port {proxy_port} -u alice --token test-token"),
        )
        .await;
        let registered = wait_until(Duration::from_secs(5), || {
            registry.client(RUN_ID).is_some_and(|c| c.proxy_count() > 0)
        })
        .await;
        let clients = registry.clients();
        let requests = plugin.requests();
        server.abort();
        let _ = std::fs::remove_file(&key_path);

        assert!(
            registered,
            "非 ASCII run_id + 默认代理名应注册成功（旧实现会在 tunnel 任务里 panic）：{clients:?}"
        );
        assert_eq!(clients.len(), 1, "只应登记一个虚拟客户端");
        assert_eq!(clients[0].user, "alice");
        assert_eq!(clients[0].run_id, RUN_ID, "Login 插件改写的 run_id 应生效");
        // `ssh-测试` 只有 6 个字符，按字符截断后完整保留（不是按字节取 8）。
        assert_eq!(
            clients[0].proxies,
            vec!["alice.sshtunnel-tcp-ssh-测试".to_string()],
            "默认代理名必须 char-safe 地由 run_id 生成并带用户前缀"
        );
        assert_eq!(
            requests.len(),
            1,
            "只订阅 Login 时不应调用 NewProxy 钩子：{requests:?}"
        );
        assert_eq!(requests[0]["op"], plugin::OP_LOGIN);
    }

    /// Login 插件把用户改写成更受限的角色后，RBAC 必须按改写后的角色重新判定。
    #[tokio::test]
    async fn ssh_login_plugin_rewrite_is_rechecked_against_rbac() {
        let plugin = spawn_http_plugin(|req| {
            if req["op"] == plugin::OP_LOGIN {
                let mut content = req["content"].clone();
                content["user"] = serde_json::json!("carol");
                serde_json::json!({
                    "reject": false,
                    "reject_reason": "",
                    "unchange": false,
                    "content": content,
                })
            } else {
                serde_json::json!({
                    "reject": false,
                    "reject_reason": "",
                    "unchange": true,
                    "content": null,
                })
            }
        })
        .await;
        let (mut cfg, _, _) = ssh_test_gateway_cfg();
        cfg.http_plugins = vec![http_plugin_cfg(
            "ssh-login-restrict",
            &plugin,
            &[plugin::OP_LOGIN],
        )];
        cfg.roles = vec![
            RoleConfig {
                name: "alice-any".into(),
                users: vec!["alice".into()],
                allow_visitors: true,
                ..Default::default()
            },
            RoleConfig {
                name: "carol-http-only".into(),
                users: vec!["carol".into()],
                allow_proxy_types: vec!["http".into()],
                allow_visitors: true,
                ..Default::default()
            },
        ];
        cfg.deny_unknown = true;
        let registry = Arc::new(Registry::unlimited());
        registry.set_plugins(Arc::new(
            PluginManager::from_config(&cfg.http_plugins).expect("测试插件配置"),
        ));
        let (port, key_path, server) = start_gateway_with(cfg, registry.clone()).await;
        let proxy_port = unused_tcp_port();

        let (_ssh, channel) = exec_ssh_tunnel(
            port,
            proxy_port,
            format!(
                "tcp --remote_port {proxy_port} -u alice --token test-token --proxy_name ssh-login-restrict"
            ),
        )
        .await;
        let output = read_channel_output(channel).await;
        let requests = plugin.requests();
        let client_count = registry.client_count();
        server.abort();
        let _ = std::fs::remove_file(&key_path);

        assert!(
            output.contains("不允许注册 tcp 类型代理"),
            "改写后的受限角色（carol 只允许 http）必须对 tcp 隧道生效，实际输出：{output:?}"
        );
        assert_eq!(
            requests.len(),
            1,
            "RBAC 拒绝发生在 NewProxy 之前时不应有代理注册钩子：{requests:?}"
        );
        assert_eq!(requests[0]["op"], plugin::OP_LOGIN);
        assert_eq!(client_count, 0, "RBAC 拒绝后不应留下虚拟客户端");
        assert!(
            std::net::TcpListener::bind(("127.0.0.1", proxy_port)).is_ok(),
            "RBAC 拒绝后不应占用远端端口"
        );
    }

    /// 回归：token 模式的空闲 none-auth SSH 会话不能在 setup 阶段挂 24h；
    /// 上游 3 秒内既没有 tcpip-forward 也没有 exec 就关闭。
    #[tokio::test]
    async fn ssh_idle_none_auth_session_is_closed_by_setup_deadline() {
        let (port, key_path, server) = start_gateway().await;
        let started = Instant::now();
        let mut ssh = client::connect(client_config(), ("127.0.0.1", port), AcceptAnyKey)
            .await
            .expect("SSH 连接");
        let auth = ssh.authenticate_none("v0").await.expect("none 认证");
        assert!(matches!(auth, client::AuthResult::Success), "{auth:?}");

        let closed = wait_closed(&ssh, started).await;
        let elapsed = started.elapsed();
        server.abort();
        let _ = std::fs::remove_file(&key_path);
        assert!(
            closed,
            "空闲 none-auth SSH 会话必须在 3 秒 setup deadline 后被服务端关闭"
        );
        assert!(elapsed >= Duration::from_secs(2), "关闭得太早：{elapsed:?}");
        assert!(
            elapsed < Duration::from_secs(6),
            "deadline 之后应立即关闭，而不是挂到 inactivity_timeout：{elapsed:?}"
        );
    }

    /// Round 8：3 秒 setup 死线必须从 **SSH 认证完成**起算，而不是 TCP accept。
    ///
    /// 先建立 TCP 连接但故意延迟 3.5 秒才开始 SSH 握手/认证；认证完成后
    /// 仍应拥有完整的 3 秒窗口去发送 `tcpip-forward` + `exec`。
    /// 旧实现从 accept 时刻计时，认证完成时余量已归零，会立刻断开。
    #[tokio::test]
    async fn ssh_setup_deadline_starts_after_auth_not_tcp_accept() {
        let (port, key_path, server) = start_gateway().await;
        // 只建立 TCP 连接：服务端此时已 accept 并创建 handler，但认证尚未开始。
        let socket = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("TCP 连接");
        tokio::time::sleep(Duration::from_millis(3500)).await;

        // 延迟 3.5 秒后才完成 SSH 握手与 none 认证。
        let mut ssh = client::connect_stream(client_config(), socket, AcceptAnyKey)
            .await
            .expect("延迟后 SSH 握手");
        let auth = ssh.authenticate_none("v0").await.expect("none 认证");
        assert!(matches!(auth, client::AuthResult::Success), "{auth:?}");

        // 旧实现会在认证完成后立刻用 sleep(0) 触发超时；新实现应保留完整
        // setup 窗口，认证后 500ms 仍必须在线。
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(
            !ssh.is_closed(),
            "认证完成后应获得完整的 3 秒 setup 窗口，不能因握手耗时被立即关闭"
        );

        let proxy_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind proxy port");
        let proxy_port = proxy_listener.local_addr().unwrap().port();
        drop(proxy_listener);
        ssh.tcpip_forward("127.0.0.1", proxy_port as u32)
            .await
            .expect("延迟认证后的 tcpip_forward");
        let channel = ssh
            .channel_open_session()
            .await
            .expect("延迟认证后的 channel_open_session");
        channel
            .exec(
                true,
                format!("tcp --remote_port {proxy_port} -u v0 --token test-token"),
            )
            .await
            .expect("延迟认证后的 exec");

        tokio::time::sleep(Duration::from_millis(500)).await;
        let closed = ssh.is_closed();
        server.abort();
        let _ = std::fs::remove_file(&key_path);
        assert!(!closed, "延迟握手后按认证时刻起算的 setup 不应提前关闭");
    }

    /// 只发 `tcpip-forward` 不发 `exec`，同样不满足 setup 条件 → 关。
    #[tokio::test]
    async fn ssh_session_with_only_tcpip_forward_times_out() {
        let (port, key_path, server) = start_gateway().await;
        let started = Instant::now();
        let mut ssh = client::connect(client_config(), ("127.0.0.1", port), AcceptAnyKey)
            .await
            .expect("SSH 连接");
        ssh.authenticate_none("v0").await.expect("none 认证");
        ssh.tcpip_forward("127.0.0.1", 45001)
            .await
            .expect("tcpip-forward");

        let closed = wait_closed(&ssh, started).await;
        server.abort();
        let _ = std::fs::remove_file(&key_path);
        assert!(
            closed,
            "只有 tcpip-forward、3 秒内没有 exec 的会话必须被关闭"
        );
    }

    /// `tcpip-forward` + `exec` 都到了之后，3 秒 deadline 不再关闭会话。
    #[tokio::test]
    async fn ssh_session_with_forward_and_exec_survives_setup_deadline() {
        let (port, key_path, server) = start_gateway().await;
        let proxy_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind proxy port");
        let proxy_port = proxy_listener.local_addr().unwrap().port();
        drop(proxy_listener);

        let mut ssh = client::connect(client_config(), ("127.0.0.1", port), AcceptAnyKey)
            .await
            .expect("SSH 连接");
        ssh.authenticate_none("v0").await.expect("none 认证");
        ssh.tcpip_forward("127.0.0.1", proxy_port as u32)
            .await
            .expect("tcpip-forward");
        let channel = ssh
            .channel_open_session()
            .await
            .expect("channel_open_session");
        channel
            .exec(
                true,
                format!("tcp --remote_port {proxy_port} -u v0 --token test-token"),
            )
            .await
            .expect("exec");

        tokio::time::sleep(Duration::from_millis(3600)).await;
        let closed = ssh.is_closed();
        server.abort();
        let _ = std::fs::remove_file(&key_path);
        assert!(
            !closed,
            "tcpip-forward + exec 均已到达的会话不能被 3 秒 setup deadline 关闭"
        );
    }

    /// Round 21 extra x22-ssh：面板 kick 一个 SSH 隧道客户端后，必须立刻归还
    /// `max_clients` 名额，并主动关闭对应的 SSH 会话（不能等对端断开 / 24h 超时）。
    ///
    /// 旧实现把 `Registry::insert` 返回的 `LimitGuard` 放在 `run_tunnel` 的局部
    /// `_slot` 上，且循环只 select `cancel` / `req_rx`：kick 后会话与名额都会
    /// 一直保留到 `ssh.exe` 自己退出，`max_clients=1` 时新客户端全部被拒。
    #[tokio::test]
    async fn ssh_kicked_client_releases_slot_and_closes_session() {
        let (cfg, _, _) = ssh_test_gateway_cfg();
        let registry = Arc::new(Registry::new(crate::registry::ServerLimits {
            max_clients: 1,
            ..Default::default()
        }));
        let (port, key_path, server) = start_gateway_with(cfg, registry.clone()).await;
        let proxy_port = unused_tcp_port();
        let (ssh, _channel) = exec_ssh_tunnel(
            port,
            proxy_port,
            format!(
                "tcp --remote_port {proxy_port} -u alice --token test-token --proxy_name ssh-kick"
            ),
        )
        .await;
        let registered = wait_until(Duration::from_secs(5), || registry.client_count() == 1).await;
        assert!(registered, "SSH 隧道应完成注册");
        let run_id = registry.clients()[0].run_id.clone();
        let client = registry.client(&run_id).expect("已注册的虚拟客户端");
        assert_eq!(
            registry.client_limit.available(),
            0,
            "max_clients=1 的名额应已被 SSH 客户端占用"
        );

        let kicked = crate::admin::kick(&registry, &run_id, "r21-x22 regression").await;
        assert!(kicked.is_ok(), "kick 应成功：{kicked:?}");
        assert!(client.is_stopped(), "kick 后 ClientState 必须标记为已停止");
        assert_eq!(registry.client_count(), 0, "kick 后在线列表应为空");
        // 关键回归：名额必须在 kick 返回时就已归还，而不是随局部 `_slot`
        // 留在 run_tunnel 栈帧上等 SSH 对端断开。
        assert_eq!(
            registry.client_limit.available(),
            1,
            "kick 后 max_clients 名额应立即归还"
        );

        // 被踢的 SSH 会话必须由服务端主动关闭（旧实现会挂到对端断开 /
        // inactivity_timeout：本测试的客户端句柄从未 drop，也未主动断开）。
        let closed = wait_until(Duration::from_secs(7), || ssh.is_closed()).await;
        assert!(
            closed,
            "被踢的 SSH 会话应被服务端主动关闭，而不是继续保留到对端断开"
        );

        // 原 SSH 句柄仍被客户端持有（未 drop）时，新 SSH 隧道必须能立刻拿到
        // 归还的唯一名额并完成注册。
        let proxy_port2 = unused_tcp_port();
        let (ssh2, _channel2) = exec_ssh_tunnel(
            port,
            proxy_port2,
            format!(
                "tcp --remote_port {proxy_port2} -u alice --token test-token --proxy_name ssh-kick-2"
            ),
        )
        .await;
        let second_registered = wait_until(Duration::from_secs(5), || {
            registry.client_count() == 1
                && registry
                    .clients()
                    .iter()
                    .any(|c| c.proxies.iter().any(|p| p == "alice.ssh-kick-2"))
        })
        .await;

        server.abort();
        let _ = std::fs::remove_file(&key_path);
        assert!(
            second_registered,
            "kick 之后新 SSH 隧道应能使用归还的 max_clients 名额并完成注册"
        );
        assert!(!ssh2.is_closed(), "第二个 SSH 隧道应保持在线");
        assert_eq!(registry.client_limit.available(), 0);
    }

    #[test]
    fn 命令行解析_tcp() {
        let c = TunnelCmd::parse("tcp --remote_port 7000 --proxy_name web -u alice").unwrap();
        assert_eq!(c.proxy_type, "tcp");
        assert_eq!(c.remote_port, 7000);
        assert_eq!(c.proxy_name, "web");
        assert_eq!(c.user, "alice");
        assert_eq!(c.to_new_proxy("web").remote_port, 7000);
    }

    #[test]
    fn 连字符参数名归一化() {
        let c = TunnelCmd::parse("http --custom-domain a.example.com --http-user u").unwrap();
        assert_eq!(c.custom_domains, vec!["a.example.com"]);
        assert_eq!(c.http_user, "u");
    }

    #[test]
    fn 引号与转义() {
        let toks = tokenize(r#"tcp --proxy_name "my proxy" --sd a"#).unwrap();
        assert_eq!(toks, vec!["tcp", "--proxy_name", "my proxy", "--sd", "a"]);
    }

    #[test]
    fn 必填项缺失会报错() {
        assert!(TunnelCmd::parse("tcp").is_err());
        assert!(TunnelCmd::parse("http").is_err());
        assert!(TunnelCmd::parse("stcp").is_err());
        assert!(TunnelCmd::parse("udp --remote_port 1").is_err());
    }

    #[test]
    fn 默认代理名稳定且带类型() {
        let c = TunnelCmd::parse("tcp -r 7000").unwrap();
        let n = c.proxy_name("run_0123456789abcdef");
        assert!(n.starts_with("sshtunnel-tcp-"), "{n}");
        assert_eq!(n, c.proxy_name("run_0123456789abcdef"));
    }

    /// Round 21 verify：Login 插件允许把 run_id 改写成非 ASCII 文本；默认
    /// 代理名若按字节位置截断，`&suffix[..min(8, len)]` 会落在多字节字符内部
    /// 并 panic（release 下 `panic = "abort"` 会让整个 frps 退出）。
    #[test]
    fn 默认代理名按字符截断非_ascii_run_id() {
        let c = TunnelCmd::parse("tcp -r 7000").unwrap();
        // `ssh-测试` 共 10 字节：旧实现按字节切到第 8 个字节，正好在 `试`
        // （7..10）内部；只有 6 个字符，应完整保留。
        assert_eq!(c.proxy_name("ssh-测试"), "sshtunnel-tcp-ssh-测试");
        // 超过 8 个字符时按字符（而非字节）截断，不能切坏多字节字符。
        assert_eq!(c.proxy_name("run_abc测试defgh"), "sshtunnel-tcp-abc测试def");
        assert_eq!(c.proxy_name("run_abcdefg测试"), "sshtunnel-tcp-abcdefg测");
        assert_eq!(c.proxy_name("run_测试测试"), "sshtunnel-tcp-测试测试");
        // 恰好 8 个多字节字符：完整保留。
        assert_eq!(
            c.proxy_name("测试测试测试测试"),
            "sshtunnel-tcp-测试测试测试测试"
        );
        // ASCII run_id 的默认名保持原有行为（取 `_` 后前 8 个字符）。
        assert_eq!(
            c.proxy_name("run_0123456789abcdef"),
            "sshtunnel-tcp-01234567"
        );
        assert_eq!(c.proxy_name("run_short"), "sshtunnel-tcp-short");
    }

    #[test]
    fn 公钥前缀跳过_options() {
        // 只需要能找到 key 起点；不依赖真实密钥内容。
        let line = r#"command="/bin/false",no-pty ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAA"#;
        let pos = find_key_start(line).unwrap();
        assert!(line[pos..].starts_with("ssh-ed25519 "));
    }

    #[test]
    fn authorized_keys_注释就是_frp_用户() {
        let key = PrivateKey::random(&mut rand010::rng(), Algorithm::Ed25519).unwrap();
        let other = PrivateKey::random(&mut rand010::rng(), Algorithm::Ed25519).unwrap();
        let line = format!(
            "command=\"/bin/false\",no-pty {} alice\n",
            key.public_key().to_openssh().unwrap()
        );
        let path = std::env::temp_dir().join(format!(
            "frpx-authorized-{}-{}.txt",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::write(&path, line).unwrap();
        let keys = AuthorizedKeys::load(path.to_str().unwrap()).unwrap();
        let _ = std::fs::remove_file(&path);
        assert_eq!(keys.user_for(key.public_key()).as_deref(), Some("alice"));
        assert!(keys.user_for(other.public_key()).is_none());
    }

    #[test]
    fn 空_authorized_keys_文件表示关闭公钥认证() {
        let path = std::env::temp_dir().join(format!(
            "frpx-authorized-empty-{}-{}.txt",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::write(&path, "# only a comment\n\n").unwrap();
        let keys = AuthorizedKeys::load(path.to_str().unwrap()).unwrap();
        let _ = std::fs::remove_file(&path);
        assert!(keys.is_empty());
    }

    /// 官方 `PublicKeyCallback` 在每次认证回调里重新读取 authorized_keys：
    /// 删除一个 key 后应立刻无法登录，新增 key 无需重启即可登录。
    #[tokio::test]
    async fn ssh_authorized_keys_rotation_takes_effect_without_restart() {
        let key_a = Arc::new(PrivateKey::random(&mut rand010::rng(), Algorithm::Ed25519).unwrap());
        let key_b = Arc::new(PrivateKey::random(&mut rand010::rng(), Algorithm::Ed25519).unwrap());
        let path = std::env::temp_dir().join(format!(
            "frpx-authorized-rotate-{}-{}.txt",
            std::process::id(),
            rand::random::<u64>()
        ));
        let line_a = format!("{} alice\n", key_a.public_key().to_openssh().unwrap());
        let line_b = format!("{} bob\n", key_b.public_key().to_openssh().unwrap());
        std::fs::write(&path, &line_a).unwrap();

        let (mut cfg, host_key_path, _) = ssh_test_gateway_cfg();
        cfg.ssh_tunnel_gateway.authorized_keys_file = path.to_string_lossy().into_owned();
        let registry = Arc::new(Registry::unlimited());
        let (port, _, server) = start_gateway_with(cfg, registry.clone()).await;

        assert!(
            try_publickey_auth(port, key_a.clone()).await,
            "初始 authorized_keys 里的 key A 应能认证"
        );
        assert!(
            !try_publickey_auth(port, key_b.clone()).await,
            "尚未加入的 key B 不能认证"
        );

        // 文件轮换：移除 A、加入 B
        std::fs::write(&path, &line_b).unwrap();
        assert!(
            !try_publickey_auth(port, key_a.clone()).await,
            "已从 authorized_keys 移除的 key A 应立即失效（不能等到重启）"
        );
        assert!(
            try_publickey_auth(port, key_b.clone()).await,
            "新加入 authorized_keys 的 key B 应无需重启即可认证"
        );

        let proxy_port = unused_tcp_port();
        let (_ssh, _channel) = exec_ssh_tunnel_with_publickey(
            port,
            proxy_port,
            format!("tcp --remote_port {proxy_port} --proxy_name rotated-key"),
            key_b.clone(),
        )
        .await;
        let registered = wait_until(Duration::from_secs(5), || {
            registry
                .clients()
                .iter()
                .any(|c| c.user == "bob" && c.proxies.iter().any(|p| p == "bob.rotated-key"))
        })
        .await;
        let clients = registry.clients();
        server.abort();
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&host_key_path);
        assert!(
            registered,
            "重新加载后的 key B 应把注释 bob 作为 frp 用户并完成注册：{clients:?}"
        );
    }

    /// 官方最小用法 `ssh ... tcp --remote_port N --token T` 不带 `--user`。
    /// 官方接受空 User；FrpX 曾以“缺少 --user”直接拒绝整个隧道。
    #[tokio::test]
    async fn ssh_token_mode_accepts_empty_user() {
        let (cfg, key_path, _) = ssh_test_gateway_cfg();
        let registry = Arc::new(Registry::unlimited());
        let (port, _, server) = start_gateway_with(cfg, registry.clone()).await;
        let proxy_port = unused_tcp_port();
        let (_ssh, _channel) = exec_ssh_tunnel(
            port,
            proxy_port,
            format!("tcp --remote_port {proxy_port} --token test-token --proxy_name token-only"),
        )
        .await;
        let registered = wait_until(Duration::from_secs(5), || {
            registry
                .clients()
                .iter()
                .any(|c| c.user.is_empty() && c.proxies.iter().any(|p| p == "token-only"))
        })
        .await;
        let clients = registry.clients();
        server.abort();
        let _ = std::fs::remove_file(&key_path);
        assert!(
            registered,
            "token 模式（空 user）的官方 SSH 调用应完成代理注册：{clients:?}"
        );
    }

    /// 官方 `AlwaysAuthPass = !NoClientAuth`：SSH 公钥认证通过后不再校验
    /// frps token。即使命令行还带着一个写错的 `--token`，也应正常建隧道。
    #[tokio::test]
    async fn ssh_key_auth_ignores_supplied_wrong_token() {
        let key = Arc::new(PrivateKey::random(&mut rand010::rng(), Algorithm::Ed25519).unwrap());
        let path = std::env::temp_dir().join(format!(
            "frpx-authorized-key-token-{}-{}.txt",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::write(
            &path,
            format!("{} alice\n", key.public_key().to_openssh().unwrap()),
        )
        .unwrap();
        let (mut cfg, host_key_path, _) = ssh_test_gateway_cfg();
        cfg.ssh_tunnel_gateway.authorized_keys_file = path.to_string_lossy().into_owned();
        let registry = Arc::new(Registry::unlimited());
        let (port, _, server) = start_gateway_with(cfg, registry.clone()).await;
        let proxy_port = unused_tcp_port();
        let (_ssh, _channel) = exec_ssh_tunnel_with_publickey(
            port,
            proxy_port,
            format!(
                "tcp --remote_port {proxy_port} --proxy_name key-token \
                 --token definitely-wrong-token"
            ),
            key,
        )
        .await;
        let registered = wait_until(Duration::from_secs(5), || {
            registry
                .clients()
                .iter()
                .any(|c| c.user == "alice" && c.proxies.iter().any(|p| p == "alice.key-token"))
        })
        .await;
        let clients = registry.clients();
        server.abort();
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&host_key_path);
        assert!(
            registered,
            "authorized_keys 已通过时不应再因 --token 不匹配而拒绝（官方 AlwaysAuthPass）：{clients:?}"
        );
    }

    /// 官方在代理 Running 后把 `createSuccessInfo` 写到 session channel；
    /// 用户应看到 `FrpX (via SSH) (Ctrl+C to quit)` 横幅与代理信息。
    #[tokio::test]
    async fn ssh_success_banner_matches_official_shape() {
        let (cfg, key_path, _) = ssh_test_gateway_cfg();
        let registry = Arc::new(Registry::unlimited());
        let (port, _, server) = start_gateway_with(cfg, registry.clone()).await;
        let proxy_port = unused_tcp_port();
        let (ssh, channel) = exec_ssh_tunnel(
            port,
            proxy_port,
            format!(
                "tcp --remote_port {proxy_port} --proxy_name banner-test \
                 --user alice --token test-token"
            ),
        )
        .await;
        let registered = wait_until(Duration::from_secs(5), || {
            registry
                .clients()
                .iter()
                .any(|c| c.user == "alice" && c.proxies.iter().any(|p| p == "alice.banner-test"))
        })
        .await;
        // 等 banner 写入（注册完成后同一任务立即写），再让客户端正常断开。
        tokio::time::sleep(Duration::from_millis(100)).await;
        let _ = ssh
            .disconnect(russh::Disconnect::ByApplication, "", "")
            .await;
        let output = read_channel_output(channel).await;
        server.abort();
        let _ = std::fs::remove_file(&key_path);
        assert!(registered, "banner 用例的代理应注册成功");
        for needle in [
            "FrpX (via SSH) (Ctrl+C to quit)",
            "User: alice",
            "ProxyName: banner-test",
            "Type: tcp",
            &format!("RemoteAddress: :{proxy_port}"),
        ] {
            assert!(
                output.contains(needle),
                "成功横幅缺少 {needle:?}，实际输出：{output:?}"
            );
        }
    }

    /// `--help` 应像官方 cobra 一样输出用法后正常结束，不注册任何代理，
    /// 也不应再走“ssh tunnel setup failed”的错误断开路径。
    #[tokio::test]
    async fn ssh_help_writes_usage_and_ends_cleanly() {
        let (cfg, key_path, _) = ssh_test_gateway_cfg();
        let registry = Arc::new(Registry::unlimited());
        let (port, _, server) = start_gateway_with(cfg, registry.clone()).await;
        let proxy_port = unused_tcp_port();
        let (_ssh, channel) = exec_ssh_tunnel(port, proxy_port, "http --help".into()).await;
        let output = read_channel_output(channel).await;
        let client_count = registry.client_count();
        server.abort();
        let _ = std::fs::remove_file(&key_path);
        assert!(
            output.trim_start().starts_with("Usage:"),
            "help 输出应以 Usage 开头（不能带错误前缀）：{output:?}"
        );
        assert!(output.contains("--metadatas") && output.contains("--client-id"));
        assert_eq!(client_count, 0, "help 不应创建虚拟客户端/代理");
    }

    #[test]
    fn 官方_metadatas_annotations_client_id_参数解析() {
        let c = TunnelCmd::parse(
            "tcp --remote_port 7000 --metadatas tenant=acme,env=prod \
             --annotations owner=ops --annotations team=infra --client-id ssh-client-1",
        )
        .unwrap();
        assert_eq!(c.metas.get("tenant").map(String::as_str), Some("acme"));
        assert_eq!(c.metas.get("env").map(String::as_str), Some("prod"));
        assert_eq!(c.annotations.get("owner").map(String::as_str), Some("ops"));
        assert_eq!(c.annotations.get("team").map(String::as_str), Some("infra"));
        assert_eq!(c.client_id, "ssh-client-1");

        let p = c.to_new_proxy("meta-proxy");
        assert_eq!(p.metas, c.metas);
        assert_eq!(p.annotations, c.annotations);
        assert_eq!(p.metas.get("tenant").map(String::as_str), Some("acme"));
        assert_eq!(p.annotations.get("owner").map(String::as_str), Some("ops"));

        // `--flag=value` 内联写法（pflag 同样接受）
        let inline = TunnelCmd::parse(
            "tcp --remote_port 7000 --metadatas=kind=inline --client-id=cid-inline",
        )
        .unwrap();
        assert_eq!(inline.metas.get("kind").map(String::as_str), Some("inline"));
        assert_eq!(inline.client_id, "cid-inline");

        assert!(
            TunnelCmd::parse("tcp --remote_port 7000 --metadatas nope").is_err(),
            "metadatas 的每一项必须是 key=value"
        );
    }

    #[test]
    fn 官方_help_输出覆盖支持的类型与新增标志() {
        for cmd in ["tcp --help", "--help", "http -h"] {
            let err = TunnelCmd::parse(cmd).expect_err("help 不应返回可执行命令");
            let text = format!("{err:#}");
            assert!(text.contains("Usage:"), "{cmd} 的输出缺少 Usage：{text}");
            for needle in [
                "--metadatas",
                "--annotations",
                "--client-id",
                "--remote_port",
                "--allow_users",
                "stcp",
            ] {
                assert!(
                    text.contains(needle),
                    "{cmd} 的 help 未列出 {needle}：{text}"
                );
            }
        }
    }

    #[tokio::test]
    async fn ssh_official_flags_set_client_id_metadatas_and_annotations() {
        let plugin = spawn_http_plugin(|_req| {
            serde_json::json!({
                "reject": false,
                "unchange": true,
                "content": null,
            })
        })
        .await;
        let (mut cfg, key_path, _) = ssh_test_gateway_cfg();
        cfg.http_plugins = vec![http_plugin_cfg(
            "ssh-meta-capture",
            &plugin,
            &[plugin::OP_NEW_PROXY],
        )];
        let registry = Arc::new(Registry::unlimited());
        registry.set_plugins(Arc::new(
            PluginManager::from_config(&cfg.http_plugins).expect("测试插件配置"),
        ));
        let (port, _, server) = start_gateway_with(cfg, registry.clone()).await;
        let proxy_port = unused_tcp_port();
        let (_ssh, _channel) = exec_ssh_tunnel(
            port,
            proxy_port,
            format!(
                "tcp --remote_port {proxy_port} --proxy_name meta-tunnel \
                 --user alice --token test-token \
                 --metadatas tenant=acme,env=prod \
                 --annotations owner=ops --client-id ssh-cid-official"
            ),
        )
        .await;
        let registered = wait_until(Duration::from_secs(5), || {
            registry
                .clients()
                .iter()
                .any(|c| c.proxies.iter().any(|p| p == "alice.meta-tunnel"))
        })
        .await;
        let clients = registry.clients();
        let requests = plugin.requests();
        server.abort();
        let _ = std::fs::remove_file(&key_path);

        assert!(registered, "带官方新参数的 SSH 代理应能注册：{clients:?}");
        assert_eq!(
            clients.first().map(|c| c.client_id.as_str()),
            Some("ssh-cid-official"),
            "--client-id 必须写入 Login.client_id / ClientState.client_id"
        );
        let new_proxy = requests
            .iter()
            .find(|r| r["op"] == plugin::OP_NEW_PROXY)
            .expect("NewProxy 插件应收到一次请求");
        assert_eq!(new_proxy["content"]["metas"]["tenant"], "acme");
        assert_eq!(new_proxy["content"]["metas"]["env"], "prod");
        assert_eq!(new_proxy["content"]["annotations"]["owner"], "ops");
    }

    /// Round 28：`run_with_shutdown` 必须给每个存活的 SSH 会话挂排空守卫；
    /// 会话结束（handler drop）后计数必须归还。这样宽限期内已存在的 SSH
    /// 隧道还能继续转发，宽限期到则由 `StartupTasks::shutdown` 的 abort 断开。
    #[tokio::test]
    async fn shutdown_guard_tracks_live_ssh_sessions() {
        let (cfg, key_path, _) = ssh_test_gateway_cfg();
        let port = u16::try_from(cfg.ssh_tunnel_gateway.bind_port)
            .expect("测试用的 sshTunnelGateway.bindPort 应在 u16 范围内");
        let registry = Arc::new(Registry::unlimited());
        let shutdown = crate::serve::Shutdown::new();
        registry.set_shutdown(Some(shutdown.clone()));
        let cfg = Arc::new(cfg);
        let security = Arc::new(SecurityContext::from_config(&cfg).expect("security context"));
        let server =
            run_with_shutdown(cfg, registry, security, "127.0.0.1", Some(shutdown.clone()))
                .await
                .expect("SSH 网关应能启动");
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(shutdown.active(), 0, "还没有 SSH 会话时不应计入在途连接");

        let proxy_port = unused_tcp_port();
        let (ssh, channel) = exec_ssh_tunnel(
            port,
            proxy_port,
            format!(
                "tcp --remote_port {proxy_port} --proxy_name ssh-drain --user alice --token test-token"
            ),
        )
        .await;
        let tracked = wait_until(Duration::from_secs(3), || shutdown.active() > 0).await;
        assert!(tracked, "存活的 SSH 会话必须被计入排空守卫");

        // 客户端断开 → 会话结束 → handler drop → 守卫归还。
        drop(channel);
        drop(ssh);
        let released = wait_until(Duration::from_secs(5), || shutdown.active() == 0).await;
        assert!(
            released,
            "SSH 会话结束后排空计数必须归零，实际 {}",
            shutdown.active()
        );

        server.abort();
        let _ = server.await;
        let _ = std::fs::remove_file(&key_path);
    }
}

/// Round 30：SSH 网关的 run_id 校验也要对齐官方 Go `unicode.IsPrint`
/// （旧实现只看 `char::is_control`，会放过 U+2028 / NBSP / ZWSP 等）。
#[cfg(test)]
mod run_id_printability_tests {
    use super::validate_tunnel_run_id;

    #[test]
    fn ssh_网关_run_id_可打印判定对齐官方_unicode_is_print() {
        for ok in ["ssh-run", "ssh-测试", "ssh-🎉"] {
            assert!(validate_tunnel_run_id(ok).is_ok(), "{ok:?} 应通过");
        }
        for (bad, label) in [
            ("run\u{2028}x", "U+2028"),
            ("run\u{2029}x", "U+2029"),
            ("run\u{00a0}x", "NBSP"),
            ("run\u{200b}x", "ZWSP"),
            ("run\u{feff}x", "BOM"),
            ("run\nx", "LF"),
        ] {
            let e = validate_tunnel_run_id(bad).expect_err(label);
            assert!(e.to_string().contains("non-printable"), "{label}: {e}");
        }
        assert!(validate_tunnel_run_id("").is_err());
        assert!(validate_tunnel_run_id(&"a".repeat(65)).is_err());
    }
}
