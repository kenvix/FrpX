//! 服务端启动与监听生命周期。
//!
//! 职责：`serve` / `serve_with` / `serve_on` / `serve_on_with` 的启动流程、
//! `preflight` 启动前校验、`limits_from` 配置折算、`log_limits` 启动日志、
//! `load_not_found_page` 404 页面预读、`ensure_protocol` 线协议校验，以及
//! 认证前连接失败日志折叠器 `CONN_END_LOG`。
//!
//! 锁顺序契约：启动期只在 `registry.set_*` / `attach_*` 上短暂持有 `Registry`
//! 内部锁，随后立刻 clone 出 `Arc` 交给 spawn 的后台任务；`log_limits` 读取
//! `registry.limits()` 时也只在本地完成。所有监听任务之后的锁序为
//! registry → client state → pool，本模块不持有任何长生命周期锁。
//!
//! 不变量：配置在启动期解析一次（监听地址、端口、证书、安全上下文），
//! 运行期只读；`CONN_END_LOG` 是全局单例，唯一的写者（`observe`）在 accept 任务里。

use portable_atomic::AtomicU64;
use std::{
    collections::HashMap,
    future::Future,
    path::PathBuf,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex as StdMutex, RwLock,
    },
    time::Duration,
};

use anyhow::{Context, Result};
#[cfg(feature = "kcp")]
use frpx_common::frp::stream::BoxStream;
use frpx_common::{
    config::{is_quic, ServerConfig, WebTlsConfig},
    frp::{self, stream::PrefixedStream},
    util,
};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinHandle;
use tracing::{debug, error, info, warn};

#[cfg(feature = "vnet")]
use crate::vnet;
use crate::{
    dashboard,
    registry::{Registry, ServerLimits},
    vhost::{self, VhostTable},
};

#[cfg(feature = "kcp")]
use super::conn::handle_stream;
use super::conn::{handle_conn, serve_quic_connection};

/// **认证前连接失败日志的折叠器**。
///
/// # 为什么是"折叠"而不是"限速"—— 这是实测踩出来的
///
/// 第一版只做了速率限制（20 条/秒）。复现时发现：**攻击者只要把速率压到
/// 配额以下就能继续写盘** ——
///
/// | 版本 | 慢速打（100 条/1.2s，低于配额）的日志增长 |
/// |---|---|
/// | 修复前 | 12500 B/轮（放大 **125×**） |
/// | 速率限制版 | 2549 B/轮（放大 **12.5×**，**仍然在涨**） |
///
/// ⇒ 速率限制对"慢速打"**结构性无效**。
///
/// 真正有界的是折叠：同一失败原因在一个窗口内只写**首条**，
/// 其余只累加计数，下个窗口写一条"已折叠 N 条"的汇总。
/// ⇒ 无论攻击者打多快多慢，**每窗口最多两条日志**，磁盘增长有**上界**。
///
/// 取 1 条/秒、突发 2 条：正常部署里"每秒一条同类连接失败"本身就值得注意，
/// 而汇总信息保证运维不会误以为风平浪静。
/// ⇒ 磁盘增长上界 ≈ 1 条/秒 × 125 B ≈ **0.4 MiB/小时**（修复前是 274 MiB/小时）。
static CONN_END_LOG: frpx_common::util::FoldedLog = frpx_common::util::FoldedLog::new(1.0, 2.0);

/// 由 [`ServerConfig`] 里的上限字段折算出来的结构体。
pub fn limits_from(cfg: &ServerConfig) -> ServerLimits {
    ServerLimits {
        max_total_conns: cfg.max_total_conns,
        max_clients: cfg.max_clients,
        max_conns_per_client: cfg.max_conns_per_client,
        max_pending_per_client: cfg.max_pending_per_client,
        max_proxies_per_client: cfg.max_proxies_per_client,
    }
}

/// 为 NLink 身份令牌 / 续传令牌派生签名密钥。
///
/// 有 `auth.token` 时继续从它派生（换 token 即吊销旧令牌；OIDC + auth.token
/// 的混合部署也走这里）。纯 OIDC 部署没有 token —— 原先直接把空串交给
/// `IdentityKey::derive("")` / `ResumeKey::derive("")`，密钥就退化成公开常量
/// `sha256("nlink-identity|")` / `sha256("nlink-resume|")`，任何人都能伪造
/// 身份令牌与续传令牌。
///
/// 没有 token 时改为 32 字节**每进程随机**密钥，并明确告警：重启后已签发的
/// 身份令牌 / 续传令牌全部失效（二者都是短时凭据，重启后客户端重新登录即可）。
fn nlink_secret(cfg: &ServerConfig) -> String {
    let eff = cfg.effective_auth();
    if !eff.token.is_empty() {
        return eff.token;
    }
    let secret = crate::nlink::random_identity_secret();
    warn!(
        "NLink 身份令牌 / 续传令牌的签名密钥：auth.token 为空（如纯 OIDC 部署），\
         已生成本次进程的随机密钥；服务端重启后已签发的身份令牌与续传令牌会全部失效"
    );
    secret
}

/// 按启动配置构造 NLink 运行期状态（密钥派生见 [`nlink_secret`]）。
pub(super) fn nlink_runtime_for(cfg: &ServerConfig) -> Arc<crate::nlink::NLinkRuntime> {
    Arc::new(crate::nlink::NLinkRuntime::from_config(
        cfg,
        &nlink_secret(cfg),
    ))
}

/// 把 `[webServer.tls]` / `[metricsServer.tls]` 的证书对装载成 HTTPS acceptor。
///
/// [`preflight`]（`--check`）与真正启动的 `serve_on_with` 共用这一条路径：
/// 证书/私钥能否装载（文件存在、是合法 PEM、能组成 rustls 服务端配置）只在这里
/// 判定，避免预检与启动口径漂移（Round 21：`--check` 曾放过坏掉的
/// `metricsServer.tls`，启动却在 bind 控制端口之后才报错退出）。
///
/// `failure` 是错误文案的前缀（`加载面板 HTTPS 证书失败` /
/// `加载 metricsServer HTTPS 证书失败`），只用于报错，不参与逻辑。
fn https_tls_acceptor(
    tls: &WebTlsConfig,
    failure: &str,
) -> Result<Option<tokio_rustls::TlsAcceptor>> {
    match tls.files()? {
        Some((cert, key)) => {
            let config = frp::tls::server_config_from_pem_with_ca(cert, key, "")
                .with_context(|| format!("{failure}（{cert} / {key}）"))?;
            Ok(Some(tokio_rustls::TlsAcceptor::from(config)))
        }
        None => Ok(None),
    }
}

/// 启动主循环时可选的附加信息（只有二进制入口会填，集成测试用默认值）。
pub struct ServeExtras {
    /// 配置文件路径：填了才会启用热重载。
    pub config_path: Option<PathBuf>,
    /// 日志热重载句柄：填了才能热改 `log_level`。
    pub log_handle: Option<frpx_common::util::LogFilterHandle>,
    /// 启动时的 `--strict-config` 模式：热重载重读配置文件时必须沿用同一口径。
    pub strict_config: bool,
    /// 启动 CLI 覆盖的重新应用函数：热重载 diff 前把它应用到新读到的文件配置，
    /// 保证 CLI 优先级（面板凭据、`--log-level` 和其它启动 flag）不会因一次
    /// 无关编辑而丢失。
    pub cli_overrides: Option<crate::reload::CliOverrideReapply>,
}

impl Default for ServeExtras {
    fn default() -> Self {
        Self {
            config_path: None,
            log_handle: None,
            // 与 CLI 的 `--strict-config` 默认值（true）一致；直接调用
            // `serve_with(..., ServeExtras::default())` 的嵌入方不能因为默认值
            // 变成 false 而悄悄放宽未知字段校验。
            strict_config: true,
            cli_overrides: None,
        }
    }
}

/// 启动服务端主循环（含 HTTP/HTTPS vhost 端口），直到收到退出信号。
pub async fn serve(cfg: Arc<ServerConfig>, registry: Arc<Registry>) -> Result<()> {
    serve_with(cfg, registry, ServeExtras::default()).await
}

/// **启动前的完整校验** —— `frps --check` 应当走这条。
///
/// **预检必须与启动同口径**。
///
/// # 原先为什么错了
///
/// `--check` 只调用 `main.rs` 里的 `validate(&cfg)` 就返回，而真正启动走的
/// `serve_with` 还会构造 [`SecurityContext`]（`guard.rs::from_config`），
/// 那里有一整块**只在启动时**才跑的校验：
///
/// | 校验 | 位置 |
/// |---|---|
/// | `auth_cfg.validate()` | `guard.rs` |
/// | `acl.compile()`（CIDR 解析） | `guard.rs` |
/// | `rbac_config().compile()`（角色 / 端口范围） | `guard.rs` |
/// | `AuditLog::from_config()`（审计路径可写性） | `guard.rs` |
///
/// ⇒ 实测（`tmp/audit6-aclverify/verify_check_gap.py`）：
/// **`--check` 放过了 5/7 条"启动时必然失败"的配置**，包括
/// `deny = ["10.0.0.1/33"]`、`portRange = "abc"`、`portRange = "30000-20000"`。
///
/// 而 `guard.rs` 的注释原话是：
/// > 「任何一处配置写错都**在启动时报错**……尤其是 **CIDR / 端口范围这类
/// >   字符串**，写错了没人会主动去发现。」
///
/// —— 这句话描述的**正是** `--check` 应该覆盖的东西，而它恰恰漏了。
///
/// # 为什么这不是小事
///
/// `--check` 的 help 写着用途是「systemd reload 前的预检 / CI」。
/// 拿它的绿灯去上线 ⇒ **服务起不来**；更糟的是它**恰好覆盖安全相关配置**
/// （ACL、RBAC），绿灯会让人**不去检查**这些"写错了没人会主动发现"的部分。
/// 本项目**此前已因"假绿灯"栽过一次**：`reject_unimplemented_plugin` 的注释里
/// 写着 `frpc verify` 对着未实现的插件回"配置校验通过"，用户拿绿灯上线、
/// 全量连接才逐个失败 ⇒ 这是同一类问题的第二次出现。
///
/// # 副作用（如实说明）
///
/// 与启动一致：配了 `[audit] enable = true` 时**会创建审计日志目录与文件**。
/// 这是有意的 —— 审计路径不可写属于"启动时才炸"的那一类，预检就该发现它。
/// 不想要这个副作用就别开审计，或让 `--check` 指向一个可写的临时路径。
pub fn preflight(cfg: &ServerConfig) -> Result<()> {
    if !cfg.nginx_bridge.is_empty() {
        let dir = std::path::Path::new(&cfg.nginx_bridge);
        anyhow::ensure!(
            cfg!(unix) && dir.is_absolute() && dir.is_dir(),
            "nginxBridge requires an existing absolute directory on Unix"
        );
    }
    // 与 `serve_with` 启动路径**同一份**校验，只是不绑端口、不拉 JWKS。
    crate::guard::SecurityContext::from_config(cfg)?;
    // 证书/私钥/CA 能否装载，必须在 --check 阶段就暴露，
    // 不能等到真正 TLS 握手时才报错。
    frp::tls::validate_server_tls_files(
        &cfg.tls_cert_file,
        &cfg.tls_key_file,
        &cfg.tls_trusted_ca_file,
    )?;
    // 面板 HTTPS 也在启动/`--check` 阶段验一遍证书，不能等到 bind 后才发现。
    let _ = https_tls_acceptor(cfg.web_tls(), "加载面板 HTTPS 证书失败")?;
    // metricsServer HTTPS 与启动同口径（Round 21）：启用了 metricsServer 时，
    // 证书/私钥必须在 `--check` 阶段就实际装载成功，不能等控制端口 bind 之后
    // 才发现坏证书（那时已经打印过「已启动」，进程接着 exit 1）。
    if cfg.metrics_server.is_enabled() {
        let _ = https_tls_acceptor(&cfg.metrics_server.tls, "加载 metricsServer HTTPS 证书失败")?;
    }
    // VirtualNet：`--check` 必须和启动一样校验 `[vnet]`（subnet / gateway / mtu）。
    // 只在 `vnet_port` 或 `[vnet] serverPort` 真正启用时校验 —— 没启用时启动
    // 根本不调用 `VnetHub::from_config`，预检也不能反过来误报。
    #[cfg(feature = "vnet")]
    if cfg.vnet_listen_port().is_some() {
        crate::vnet::validate_config(cfg)?;
    }
    // 没编 vnet feature 时，配置里启用了 vnet 端口必须在启动/`--check` 阶段
    // 与启动路径一样明确拒绝，不能给出一份启动必然失败的绿灯。
    #[cfg(not(feature = "vnet"))]
    if cfg.vnet_listen_port().is_some() {
        anyhow::bail!("本产物未编译 VirtualNet 支持（vnet feature），请换用带 vnet 的构建");
    }
    #[cfg(feature = "ssh_gateway")]
    crate::ssh_gateway::validate_config(cfg)?;
    // 没编 ssh_gateway 时，配置里打开了它就必须在启动/--check 阶段明确拒绝，
    // 不能等到客户端 SSH 上来才发现连不上。
    #[cfg(not(feature = "ssh_gateway"))]
    if cfg.ssh_tunnel_gateway.enabled() {
        anyhow::bail!("本产物未编译 SSH 隧道网关支持（ssh_gateway feature）");
    }
    Ok(())
}

/// [`serve`] 的完整版本：二进制入口用它把配置文件路径与日志句柄传进来。
pub async fn serve_with(
    cfg: Arc<ServerConfig>,
    registry: Arc<Registry>,
    extras: ServeExtras,
) -> Result<()> {
    // 官方 `natholeAnalysisDataReserveHours`（默认 168）是进程级策略，
    // 在监听前安装，避免首批 xtcp 会话仍用默认值。
    // 官方字段是 int64：负数在 analyzer 的 `now.Sub(last) > reserve` 里
    // 等于"全部立即过期"；FrpX 按 `max(0)` 折成 0 小时（清空分析缓存）。
    crate::nathole_official::configure_analysis_reserve(
        cfg.nathole_analysis_data_reserve_hours.max(0) as u64,
    );
    // 直接调用 `serve_with` 的测试 / 嵌入方可能没在 Registry 上装插件，
    // 这里兜底一次；main 已装过则等价覆盖。
    if !cfg.http_plugins.is_empty() {
        registry.set_plugins(Arc::new(frpx_common::plugin::PluginManager::from_config(
            &cfg.http_plugins,
        )?));
    }
    let port = cfg.frp_bind_port();
    let addr = util::resolve_addr(&format!("{}:{}", cfg.bind_addr, port))
        .await
        .with_context(|| format!("解析监听地址 {}:{} 失败", cfg.bind_addr, port))?;
    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("监听 {addr} 失败（端口可能被占用）"))?;
    serve_on_with(listener, cfg, registry, extras).await
}

/// 服务端监听任务的作用域：启动后若后续步骤失败返回，或主循环退出，
/// 所有已 spawn 的监听任务都会 abort，从而释放它们持有的端口与 socket
/// （官方 `NewService` 失败时 deferred `Close` / 正常 `Run` defer `Close`）。
#[derive(Default)]
struct StartupTasks(Vec<tokio::task::JoinHandle<()>>);

impl StartupTasks {
    fn spawn<F>(&mut self, fut: F)
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        self.0.push(tokio::spawn(fut));
    }

    #[cfg(feature = "ssh_gateway")]
    fn track(&mut self, handle: tokio::task::JoinHandle<()>) {
        self.0.push(handle);
    }

    /// Explicitly abort and join every startup task.
    ///
    /// `Drop` 只能发出 `abort()`（异步取消），不能等待任务真正 drop 它们持有的
    /// 监听器。初始化失败 / 正常退出路径都必须在返回前调用本方法：否则
    /// `serve_on_with` 返回 `Err` 时，刚打开的 vhost 或 HTTP.sys URL 可能仍被
    /// 已 abort 但尚未 poll 的任务占用，调用方立即重试就会撞 EADDRINUSE /
    /// WSAEACCES。
    async fn shutdown(&mut self) {
        let handles = std::mem::take(&mut self.0);
        for handle in &handles {
            handle.abort();
        }
        for handle in handles {
            let _ = handle.await;
        }
    }
}

impl Drop for StartupTasks {
    fn drop(&mut self) {
        for h in &self.0 {
            h.abort();
        }
    }
}

// ---------------------------------------------------------------------------
// 优雅关闭协调器
// ---------------------------------------------------------------------------

/// 收到退出信号后，等待在途用户连接 / 请求结束的宽限上限。
///
/// 与 Windows HTTP.sys 既有的 5s drain 对齐：两者**并行**等待（不是相加），
/// 因此最坏情况下 Ctrl+C 仍然在 ~5s 内返回。
pub(crate) const DRAIN_GRACE: Duration = Duration::from_secs(5);

/// 观察到没有在途连接后再观察一小会儿再宣告排空完成。
///
/// 关闭信号与 `spawn_bridge` 之间没有全局锁：一个已配对的用户连接可能在
/// `active` 刚读到 0 之后才登记进协调器。50ms 的静默窗口让这类临界 relay
/// 有机会被算进本次排空，同时不给正常退出增加可感知的延迟。
const DRAIN_SETTLE: Duration = Duration::from_millis(50);

/// Windows HTTP.sys 在途请求的宽限（与 [`DRAIN_GRACE`] 并行执行）。
#[cfg(target_os = "windows")]
const HTTP_SYS_DRAIN_GRACE: Duration = Duration::from_secs(5);

/// 一次 `serve_on_with` 生命周期的优雅关闭协调器。
///
/// # 背景
///
/// 官方 frp v0.72.1 收到 SIGINT 时**并不排空**：`cmd/frps/root.go` 用
/// `svr.Run(context.Background())` 启动，进程随后被 Go 运行时默认信号处理器
/// 直接终止；`Service.Close` 也只是关监听器 / 控制器。FrpX 在 Round 27 已给
/// Windows HTTP.sys 加了 5s drain，但 raw TCP / vhost / SSH 仍会在主 accept
/// 循环退出后被 `StartupTasks::shutdown` 的 abort 立刻打断在途连接。
///
/// 这里实现的是**有界 best-effort 增强**（不是逐字节 parity）：
///
/// 1. 收到退出信号 → `begin()`：`watch` 通知所有 accept 循环停止接受新连接；
/// 2. 等受跟踪的在途用户连接在宽限期内自然结束；
/// 3. 宽限期到仍有剩余 → `abort_tracked()` 显式 abort + join，保证"超时后
///    确实中止"而不是只依赖运行时 drop。
///
/// 只跟踪**用户数据面**（`spawn_bridge` / `spawn_sudp_bridge` 的 relay、
/// vhost 连接任务、SSH 会话）。控制连接、空闲工作连接池、KCP / QUIC 控制
/// 会话不计入 `active`：否则只要有一个 frpc 在线，Ctrl+C 就必然等满整个
/// 宽限期。这些会话在 `serve_on_with` 返回后随运行时关闭被终止。
pub(crate) struct Shutdown {
    /// 关闭通知（`false → true` 只发生一次）。
    tx: tokio::sync::watch::Sender<bool>,
    /// 尚未结束的受跟踪任务 / 用户连接数。
    active: AtomicUsize,
    /// `active` 归零时唤醒 `wait_drained`。
    idle: tokio::sync::Notify,
    next_id: AtomicU64,
    /// 受跟踪任务的 `JoinHandle`；任务结束时由 [`ShutdownGuard`] 移除，
    /// 宽限期到则被 `abort_tracked` 整体取走 abort + join。
    tasks: StdMutex<HashMap<u64, JoinHandle<()>>>,
}

/// 单个受跟踪任务 / 用户连接的 RAII 计数守卫：drop 即归还 `active`。
///
/// `task_id` 为 `Some` 时同时负责把对应 `JoinHandle` 从协调器里摘掉，
/// 使登记表大小始终等于"在途任务数"，不会随长生命周期累积。
pub(crate) struct ShutdownGuard {
    shutdown: Arc<Shutdown>,
    task_id: Option<u64>,
}

impl Drop for ShutdownGuard {
    fn drop(&mut self) {
        if let Some(id) = self.task_id {
            let mut tasks = self
                .shutdown
                .tasks
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let removed = tasks.remove(&id);
            drop(tasks);
            drop(removed);
        }
        if self.shutdown.active.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.shutdown.idle.notify_waiters();
        }
    }
}

impl Shutdown {
    pub(crate) fn new() -> Arc<Self> {
        let (tx, _rx) = tokio::sync::watch::channel(false);
        Arc::new(Self {
            tx,
            active: AtomicUsize::new(0),
            idle: tokio::sync::Notify::new(),
            next_id: AtomicU64::new(1),
            tasks: StdMutex::new(HashMap::new()),
        })
    }

    /// 进入关闭阶段：唤醒所有 `wait` / `wait_opt` 的监听循环。
    pub(crate) fn begin(&self) {
        // **必须用 `send_replace`**：`watch::Sender::send` 在没有接收者时返回
        // Err 且**不更新值**。`Shutdown::new` 里的初始 receiver 已被 drop，
        // 若此时还没人 `subscribe()`（例如启动刚完成就收到信号），`send`
        // 会把这次关闭通知整个丢掉，后续 `wait_opt` 永远等不到。
        self.tx.send_replace(true);
    }

    pub(crate) fn is_shutting_down(&self) -> bool {
        *self.tx.borrow()
    }

    /// 当前受跟踪的在途任务 / 连接数（日志与测试用）。
    pub(crate) fn active(&self) -> usize {
        self.active.load(Ordering::SeqCst)
    }

    /// 等待关闭通知。只在 `begin()` 后 resolve（若已开始则立刻返回）。
    pub(crate) async fn wait(&self) {
        let mut rx = self.tx.subscribe();
        if *rx.borrow() {
            return;
        }
        // `Shutdown` 存活期间 sender 不会 drop；即便提前 drop 也按"该关了"处理。
        let _ = rx.changed().await;
    }

    /// `wait` 的 Option 版：未安装协调器（测试直接调用 accept 循环）时永不返回。
    pub(crate) async fn wait_opt(this: &Option<Arc<Shutdown>>) {
        match this {
            Some(s) => s.wait().await,
            None => std::future::pending::<()>().await,
        }
    }

    /// SSH 会话由网关持有，单独记录活动会话数量。
    #[cfg(feature = "ssh_gateway")]
    pub(crate) fn guard(self: &Arc<Self>) -> ShutdownGuard {
        self.active.fetch_add(1, Ordering::SeqCst);
        ShutdownGuard {
            shutdown: Arc::clone(self),
            task_id: None,
        }
    }

    /// spawn 一个受跟踪任务。任务完成 / 被取消 / panic 都会经守卫归还 `active`。
    pub(crate) fn spawn_tracked<F>(self: &Arc<Self>, fut: F)
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        // 先记账、再 spawn：调用方返回时 `active` 已经包含这个任务。
        self.active.fetch_add(1, Ordering::SeqCst);
        let guard = ShutdownGuard {
            shutdown: Arc::clone(self),
            task_id: Some(id),
        };
        // **在锁内 spawn + 登记**：任务若在登记前就跑完，它的守卫会阻塞在
        // `tasks` 锁上，不会出现"先 remove、后 insert"的悬挂条目。
        let mut tasks = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
        let handle = tokio::spawn(async move {
            let _guard = guard;
            fut.await;
        });
        tasks.insert(id, handle);
        drop(tasks);
        self.idle.notify_waiters();
    }

    /// 受跟踪地执行一个带返回值的 future（例如 vhost 连接处理）。
    ///
    /// 返回 `None` 表示宽限期到、任务被 `abort_tracked` 取消。
    pub(crate) async fn run_tracked<F, T>(self: &Arc<Self>, fut: F) -> Option<T>
    where
        F: Future<Output = T> + Send + 'static,
        T: Send + 'static,
    {
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.spawn_tracked(async move {
            let _ = tx.send(fut.await);
        });
        rx.await.ok()
    }

    /// 等待在途连接归零（或宽限期到）。
    ///
    /// 返回值：`true` = 在宽限期内排空；`false` = 到点仍有剩余，调用方应
    /// `abort_tracked()`。观察到归零后再保持 [`DRAIN_SETTLE`] 的静默窗口。
    pub(crate) async fn wait_drained(&self, grace: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + grace;
        let mut empty_since: Option<tokio::time::Instant> = None;
        loop {
            let now = tokio::time::Instant::now();
            if self.active.load(Ordering::SeqCst) == 0 {
                let since = *empty_since.get_or_insert(now);
                let settle_at = since + DRAIN_SETTLE;
                if now >= settle_at || now >= deadline {
                    return true;
                }
                let wake = settle_at.min(deadline);
                tokio::select! {
                    _ = tokio::time::sleep_until(wake) => {}
                    _ = self.idle.notified() => {}
                }
                continue;
            }
            empty_since = None;
            if now >= deadline {
                return false;
            }
            let notified = self.idle.notified();
            tokio::pin!(notified);
            // 先注册再复查，避免"归零通知"发生在创建 future 与首次 poll 之间被丢掉。
            notified.as_mut().enable();
            if self.active.load(Ordering::SeqCst) == 0 {
                continue;
            }
            let _ = tokio::time::timeout_at(deadline, &mut notified).await;
        }
    }

    /// 宽限期到：abort 并 join 所有仍被跟踪的任务。
    ///
    /// 只 abort 通过 [`Self::spawn_tracked`] / [`Self::run_tracked`] 启动的任务；
    /// SSH 会话等只挂守卫、没有任务句柄的连接由 `StartupTasks::shutdown` 的
    /// abort 触发终止（russh 会向会话发送 SSH_MSG_DISCONNECT）。
    pub(crate) async fn abort_tracked(&self) {
        let handles: Vec<JoinHandle<()>> = {
            let mut tasks = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
            tasks.drain().map(|(_, h)| h).collect()
        };
        for handle in &handles {
            handle.abort();
        }
        for handle in handles {
            let _ = handle.await;
        }
    }
}

/// `bindPort == vhostHTTPPort / vhostHTTPSPort` 时复用主监听端口的 vhost。
///
/// 官方 `server/service.go:221-232` 只在 `bindAddr == proxyBindAddr` 且端口
/// 相同才打开 `httpMuxOn` / `httpsMuxOn`，随后把 HTTP / HTTPS 虚拟主机挂到
/// 主 `muxer` 上（`:311-332`）。这里读走最多 [`MUX_HEAD_NEED`] 字节的首部
/// 前缀判定，再用 [`PrefixedStream`] 原样还给下游（Round 17）。
#[derive(Clone)]
struct MuxedVhost {
    table: Arc<VhostTable>,
    port: u16,
    opts: vhost::VhostOpts,
}

/// 复用主监听端口的 vhost 配置（至多一个 HTTP + 一个 HTTPS）。
#[derive(Clone, Default)]
struct MainPortMux {
    http: Option<MuxedVhost>,
    https: Option<MuxedVhost>,
}

impl MainPortMux {
    fn is_enabled(&self) -> bool {
        self.http.is_some() || self.https.is_some()
    }
}

/// 主端口分类的基线读取长度（默认 WebSocket 前缀长度 = 10）。
///
/// 与官方 golib mux 的 `maxNeedBytesNum`（10，由 WebSocket 前缀决定）对齐：
/// 3 字节 HTTP 方法前缀（含 h2c 的 `PRI`）和完整的 `GET /~!frp` 都在这 10
/// 字节之内，凑够再判定就不会被 TCP 分段（`P` + `OST`、split h2c 等）骗过。
///
/// `[transport.websocket] path` 可自定义：实际要看多长由 [`mux_head_need`]
/// 决定（自定义路径比默认更长时必须读满 `GET {path}` 才能排除 WebSocket，
/// 否则它会被 `looks_like_http_request` 误送进 HTTP vhost）。
const MUX_HEAD_NEED: usize = super::conn::WS_PREFIX.len();

/// 给定 WebSocket / HTTP Upgrade 两条请求行前缀，主端口分类**最多**需要读多少字节。
///
/// 官方 golib mux 用 `maxNeedBytesNum`（所有 route 的 `needBytesNum` 最大值）
/// 做 `io.ReadFull`；这里同理：基线是 10 字节（覆盖 3 字节 HTTP 方法前缀与
/// 默认 `GET /~!frp`），若任一条升级路径更长，则还要多读一个路径后的请求行
/// 空格，否则无法区分 `GET {path}` 与 `GET {path}/child` 这类普通 HTTP。
/// 默认 HTTP Upgrade 路径（`GET /~!frp-upgrade`）比 WS 默认路径长，且以 WS
/// 默认路径为前缀，所以必须取两者的最大值，不能只按 WS 长度停止读取。
///
/// 这只是上限：`read_main_head_for_ws` 在基线 10 字节后只在现有字节仍能匹配
/// 某条 `GET {path}` 时继续读，普通 HTTP 不会被长 path 拖到超时（x06-mux）。
fn mux_head_need(ws_prefix: &[u8], http_upgrade_prefix: &[u8]) -> usize {
    MUX_HEAD_NEED
        .max(ws_prefix.len() + 1)
        .max(http_upgrade_prefix.len() + 1)
}

/// 从主端口读走最多 `need` 字节（[`mux_head_need`]）的首部前缀。
///
/// # 为什么是「读走 + 回放」而不是 `peek`
///
/// Round 16 为修“`peek` 在缓冲已有 1–9 字节时死循环”加了一个 2ms 的
/// `sleep_until` 轮询；`peek` 是**水平触发**的，缓冲里有字节就立刻返回，
/// 于是每个只发了 1–9 字节半截首部的连接每秒要醒来约 620 次（未认证即可
/// 把 CPU 打满 —— Round 17 实测）。这里改成和官方 golib mux 的
/// `io.ReadFull` 一样**真正消费**这些字节：
///
/// * `read` 只在 socket 就绪时被唤醒；对端不发数据时任务挂在 reactor 上，
///   没有定时器、没有空转（`read_main_head` 的 poll 次数测试守着）；
/// * 所有 `read` 共享同一个**总** deadline（`timeout_at(deadline, ..)`），
///   慢速滴流也不能把 10 秒拖成无限；
/// * 读到 EOF 立刻返回已读到的残片（`read` 会消费完缓冲后再看到 FIN，
///   不像 `peek` 那样有字节时永远看不到 EOF）；
/// * 返回的前缀交给调用方包进 [`PrefixedStream`]，按原顺序回放给
///   `handle_conn` / vhost，**一个字节都不会丢**。
///
/// `need` 默认取 [`MUX_HEAD_NEED`]；自定义 WebSocket path 更长时由
/// [`mux_head_need`] 加长。不能读超出 `need`：多读的字节属于 HTTP 请求头 /
/// WebSocket 握手，必须留给下游解析器，不能丢（读走的前缀由
/// [`PrefixedStream`] 原样回放）。
///
/// 返回长度不足 `need` 只有两种原因：对端 EOF 或总超时。调用方
/// 直接关连接（见 [`dispatch_main_conn`]）。
#[cfg(test)]
async fn read_main_head_need<R>(
    stream: &mut R,
    timeout: Duration,
    need: usize,
) -> std::io::Result<Vec<u8>>
where
    R: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt;

    let mut buf = vec![0u8; need];
    let mut got = 0usize;
    let deadline = tokio::time::Instant::now() + timeout;
    while got < need {
        match tokio::time::timeout_at(deadline, stream.read(&mut buf[got..])).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => got += n,
            Ok(Err(e)) => return Err(e),
            // 总 deadline 到了：返回已读到的残片，由调用方关连接。
            Err(_) => break,
        }
    }
    Ok(buf[..got].to_vec())
}

/// 升级感知（WebSocket + HTTP Upgrade）的主端口读头（生产路径用）。
///
/// 基线仍读满 [`MUX_HEAD_NEED`] 字节（保持 3 字节 HTTP 方法 / h2c 分段判定）；
/// 之后只在已读字节仍可能匹配某条 `GET {effective_path} ` 时继续读，最多到
/// [`mux_head_need`]（两条前缀的最大值）：
///
/// * 默认 path：WS 升级读到路径后的空格（11 字节）即停；普通 HTTP 10 字节即停；
/// * 默认 HTTP Upgrade path：`GET /~!frp-upgrade ` 需要 19 字节，期间 WS 已经
///   判为不匹配，但 HTTP Upgrade 仍是前缀，必须继续读；
/// * 自定义长 path：普通 `GET /x` 在 10 字节处就发现不匹配并返回，不会等满 path；
/// * 自定义短 path（如 `/w`）：按 `classify_request_line` 要求路径后是空格，
///   `/w/child`、`/w?x` 不会被误判为 WebSocket（x06-mux）。
async fn read_main_head_for_ws<R>(
    stream: &mut R,
    timeout: Duration,
    websocket: &frpx_common::ws::WebSocketConfig,
    http_upgrade: &frpx_common::http_upgrade::HttpUpgradeConfig,
) -> std::io::Result<Vec<u8>>
where
    R: tokio::io::AsyncRead + Unpin,
{
    use frpx_common::http_upgrade::RequestLineMatch as HttpUpgradeMatch;
    use frpx_common::ws::RequestLineMatch;
    use tokio::io::AsyncReadExt;

    let max = mux_head_need(&websocket.request_prefix(), &http_upgrade.request_prefix());
    let mut buf = vec![0u8; max];
    let mut got = 0usize;
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let head = &buf[..got];
        let still_prefix = websocket.classify_request_line(head) == RequestLineMatch::NeedMore
            || http_upgrade.classify_request_line(head) == HttpUpgradeMatch::NeedMore;
        let ready = got >= MUX_HEAD_NEED && !still_prefix;
        if ready || got >= max {
            break;
        }
        // **不要越过基线 10 字节多读**：非 GET 方法（TRACE / CONNECT / h2c
        // `PRI` 等）在基线之前就已判定与升级无关；若对着 19 字节的缓冲一次
        // 读到 19，会把 `\r\n\r\n` 之后的部分请求体留在内核缓冲里，vhost 回完
        // 404/405 就关连接，Windows 会因未读字节发 RST，客户端看到
        // `ConnectionReset` 而不是响应。基线之后只有在字节仍可能匹配
        // `GET {path} ` 时才继续读到 `max`（自定义长路径 / 默认 HTTP Upgrade）。
        let target = if got < MUX_HEAD_NEED {
            MUX_HEAD_NEED
        } else {
            max
        };
        let want = (target - got).min(max - got);
        match tokio::time::timeout_at(deadline, stream.read(&mut buf[got..got + want])).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => got += n,
            Ok(Err(e)) => return Err(e),
            Err(_) => break,
        }
    }
    Ok(buf[..got].to_vec())
}

/// 默认配置（`need = MUX_HEAD_NEED`）的读头辅助（现有读头单测直接调用）。
#[cfg(test)]
async fn read_main_head<R>(stream: &mut R, timeout: Duration) -> std::io::Result<Vec<u8>>
where
    R: tokio::io::AsyncRead + Unpin,
{
    read_main_head_need(stream, timeout, MUX_HEAD_NEED).await
}

/// 首部是否像 HTTP/1.x 请求（或 h2c preface）。
///
/// 与官方 golib mux 的 `HTTPMatchFunc` 对齐：只比较前 **3** 字节，覆盖
/// GET / HEAD / POST / PUT / DELETE / CONNECT / OPTIONS / TRACE / PATCH 与
/// h2c preface 开头的 `PRI`。不再要求完整 `METHOD ` 字面量，因此方法本身被
/// TCP 分段（`P` + `OST`）也能识别；`TRACE`（`TRA`）原先完全漏掉。
fn looks_like_http_request(head: &[u8]) -> bool {
    const PREFIXES: &[&[u8]] = &[
        b"GET", b"HEA", b"POS", b"PUT", b"DEL", b"CON", b"OPT", b"TRA", b"PAT", b"PRI",
    ];
    head.len() >= 3 && PREFIXES.iter().any(|p| head.starts_with(p))
}

/// 主端口按首字节分流（仅 HTTP/HTTPS mux 开启时走这里）。
///
/// * `0x16`（TLS ClientHello）且 `httpsMuxOn` ⇒ HTTPS 虚拟主机；
/// * 普通 HTTP 请求且 `httpMuxOn` ⇒ HTTP 虚拟主机（`GET {websocket.path} `
///   除外，那是 frp 的 WebSocket 控制连接；默认路径 `/~!frp`）；
/// * 其余（frp 明文 / 自定义 TLS 首字节 0x17 / WebSocket）⇒ 原 `handle_conn`。
///
/// 首部不足 [`MUX_HEAD_NEED`] 字节（EOF / 超时），或仍停留在 WebSocket 路径
/// 前缀中无法判定时，直接关闭连接：官方 golib
/// mux 的 `io.ReadFull` 失败路径也是 `conn.Close()`；不能把残片交给 frp 解析
/// 器或 HTTP vhost（后者的读头超时是 60 秒）。
///
/// 分类用的前缀已经被 [`read_main_head_for_ws`] 从 socket 读走，因此交给 vhost /
/// `handle_conn` 的流都必须先在前面套一层 [`PrefixedStream`]，否则首部会丢。
async fn dispatch_main_conn(
    stream: TcpStream,
    peer: std::net::SocketAddr,
    cfg: Arc<ServerConfig>,
    registry: Arc<Registry>,
    mux: MainPortMux,
) -> Result<()> {
    dispatch_main_conn_with_timeout(stream, peer, cfg, registry, mux, super::conn::PROBE_TIMEOUT)
        .await
}

/// [`dispatch_main_conn`] 的可注入超时版本（测试用；生产固定 `PROBE_TIMEOUT`）。
async fn dispatch_main_conn_with_timeout(
    mut stream: TcpStream,
    peer: std::net::SocketAddr,
    cfg: Arc<ServerConfig>,
    registry: Arc<Registry>,
    mux: MainPortMux,
    timeout: Duration,
) -> Result<()> {
    let head = read_main_head_for_ws(&mut stream, timeout, &cfg.websocket, &cfg.http_upgrade)
        .await
        .context("读取主端口首部失败")?;
    if head.len() < MUX_HEAD_NEED {
        // EOF 或总超时：首部不足以分类。`read` 消费数据，所以 EOF 能立刻看到；
        // 对端保持打开时则由总 deadline 兜底。
        debug!(%peer, got = head.len(), "主端口首部不完整，关闭连接");
        return Ok(());
    }
    let line_match = super::conn::classify_upgrade_request_line(&head, &cfg);
    if line_match == super::conn::UpgradeLineMatch::NeedMore {
        // 读到 EOF / 超时仍没读完整 `GET {path} `：无法判定，按不完整首部关闭。
        debug!(%peer, got = head.len(), "主端口首部仍不足以判定升级请求，关闭连接");
        return Ok(());
    }
    let is_upgrade = matches!(
        line_match,
        super::conn::UpgradeLineMatch::WebSocket
            | super::conn::UpgradeLineMatch::HttpUpgrade
            | super::conn::UpgradeLineMatch::Ambiguous
    );
    let muxed = if head[0] == 0x16 {
        mux.https.as_ref()
    } else if !is_upgrade && looks_like_http_request(&head) {
        mux.http.as_ref()
    } else {
        None
    };
    if let Some(h) = muxed {
        let local_addr = stream.local_addr().ok();
        let stream = PrefixedStream::new(head, stream);
        let table = h.table.clone();
        let port = h.port;
        let opts = h.opts.clone();
        let shutdown = registry.shutdown();
        let fut = async move {
            crate::vhost::serve_conn(stream, peer, table, port, opts, registry, local_addr).await
        };
        // 复用主端口的 vhost 连接也要纳入优雅关闭：挂到协调器下，宽限期到
        // 可被 abort（关闭用户 socket），而不是随主 accept 循环退出被直接丢掉。
        return match shutdown {
            Some(s) => match s.run_tracked(fut).await {
                Some(result) => result,
                None => Ok(()), // 宽限期到，任务被 abort_tracked 取消
            },
            None => fut.await,
        };
    }
    // 其余流量（frp 明文 / 自定义 TLS 首字节 0x17 / 升级请求）回到原入口；
    // 已读走的前缀必须原样回放。
    let local_addr = stream.local_addr().ok();
    let stream = PrefixedStream::new(head, stream);
    handle_conn(stream, peer, cfg, registry, local_addr).await
}

/// 配置里**实际启用**的 vhost 端口：`None` / 显式 `0` 都视为不启用
/// （0 在配置解析时已归一化；这里再挡一层直接构造 `ServerConfig` 的情况）。
fn configured_vhost_ports(cfg: &ServerConfig) -> [(Option<u16>, vhost::VhostKind); 3] {
    [
        (
            cfg.vhost_http_port.filter(|p| *p > 0),
            vhost::VhostKind::Http,
        ),
        (
            cfg.vhost_https_port.filter(|p| *p > 0),
            vhost::VhostKind::Https,
        ),
        (
            cfg.tcpmux_http_connect_port.filter(|p| *p > 0),
            vhost::VhostKind::TcpMux,
        ),
    ]
}

/// 官方 `httpMuxOn` / `httpsMuxOn` 判据（`server/service.go:221-232`）：
/// `bindAddr == proxyBindAddr` 且 vhost 端口 == 主监听端口 ⇒ 复用主 listener。
fn muxed_vhost_ports(cfg: &ServerConfig, listener_port: u16) -> (bool, bool) {
    let same_bind_addr = cfg.bind_addr.trim() == cfg.effective_proxy_bind_addr().trim();
    let muxed =
        |port: Option<u16>| same_bind_addr && port.filter(|p| *p > 0) == Some(listener_port);
    (muxed(cfg.vhost_http_port), muxed(cfg.vhost_https_port))
}

/// 接受一条 QUIC 连接，并在独立任务里按官方 `prelogin_gate.go` 的语义接管
/// 它（2 条未登录流 / 30 秒期限，见 `conn::serve_quic_connection`）。
///
/// 标准 QUIC 与 NLink QUIC 共用这一份 —— 两者只有 ALPN 和监听端口不同；
/// 登录前闸门对 NLink QUIC 同样必须生效，否则它就成了绕过 2 流预算的后门。
///
/// 握手阶段用 quic-go 的 5s `HandshakeIdleTimeout` 收紧：quinn 没有独立的
/// 握手定时器，不设 deadline 时只发 ClientHello 的对端会按 60s idle timeout
/// 占用半开连接（Round 21 extra x35-quic）。
async fn run_quic_listener(
    endpoint: quinn::Endpoint,
    cfg: Arc<ServerConfig>,
    registry: Arc<Registry>,
) {
    run_quic_listener_with_handshake_timeout(
        endpoint,
        cfg,
        registry,
        frp::quic::HANDSHAKE_IDLE_TIMEOUT,
    )
    .await;
}

/// [`run_quic_listener`] 的可注入握手超时版本（测试用短超时，正常路径为 5s）。
async fn run_quic_listener_with_handshake_timeout(
    endpoint: quinn::Endpoint,
    cfg: Arc<ServerConfig>,
    registry: Arc<Registry>,
    handshake_timeout: Duration,
) {
    let shutdown = registry.shutdown();
    loop {
        // Windows 服务暂停：QUIC 也是主协议入口之一，暂停期间不再接受
        // 新的 QUIC 连接（已建立的多路复用流继续跑）；退出优先。
        #[cfg(windows)]
        if wait_while_paused_or_registry_shutdown(&shutdown).await {
            endpoint.set_server_config(None);
            info!("QUIC 监听停止接受新连接（在途连接继续排空）");
            break;
        }
        let incoming = tokio::select! {
            biased;
            // 优雅关闭：不再接受**新** QUIC 连接；把 `server_config` 摘掉后新
            // Initial 包会被 quinn 丢弃 / stateless reset。endpoint 本身保持
            // 存活（不能 break 后 drop：它持有驱动任务，drop 会立刻关掉所有
            // 在途 QUIC 连接），由 `StartupTasks::shutdown` 在排空结束后 abort。
            _ = Shutdown::wait_opt(&shutdown) => {
                endpoint.set_server_config(None);
                info!("QUIC 监听停止接受新连接（在途连接继续排空）");
                break;
            }
            incoming = endpoint.accept() => incoming,
        };
        let Some(incoming) = incoming else { break };
        // `endpoint.accept()` 挂起期间到达 PAUSE 时，同主端口：先等
        // continue（或退出）再启动握手，而不是让新连接立即生效。
        #[cfg(windows)]
        if wait_while_paused_or_registry_shutdown(&shutdown).await {
            endpoint.set_server_config(None);
            info!("QUIC 监听停止接受新连接（在途连接继续排空）");
            break;
        }
        let cfg = cfg.clone();
        let registry = registry.clone();
        tokio::spawn(async move {
            let conn =
                match frp::quic::accept_handshake_with_timeout(incoming, handshake_timeout).await {
                    Ok(c) => c,
                    Err(e) => {
                        debug!("{e}");
                        return;
                    }
                };
            let peer = conn.remote_address();
            // 每条双向流 = 一条独立的 frp 连接（控制 / 工作 / visitor 都走这里）
            serve_quic_connection(conn, peer, cfg, registry).await;
        });
    }
    if shutdown.as_ref().is_some_and(|s| s.is_shutting_down()) {
        // 停止 accept 后仍把 endpoint 留在本任务里：在途 QUIC 流 / bridge relay
        // 还要靠它收发；宽限期到后本任务被 `StartupTasks::shutdown` abort，
        // endpoint 随之 drop，残余连接一起结束。
        std::future::pending::<()>().await;
    }
}

/// 在一个**已经 bind 好**的监听器上跑主循环。
///
/// 拆出这个入口是为了集成测试：绑 `:0` 拿到内核分配的端口后，
/// 测试才知道该往哪里连；否则 serve 内部的端口只有它自己知道。
pub async fn serve_on(
    listener: TcpListener,
    cfg: Arc<ServerConfig>,
    registry: Arc<Registry>,
) -> Result<()> {
    serve_on_with(listener, cfg, registry, ServeExtras::default()).await
}

/// [`serve_on`] 的完整版本：额外启动内置面板与配置热重载。
pub async fn serve_on_with(
    listener: TcpListener,
    cfg: Arc<ServerConfig>,
    registry: Arc<Registry>,
    extras: ServeExtras,
) -> Result<()> {
    serve_on_with_shutdown(
        listener,
        cfg,
        registry,
        extras,
        util::shutdown_signal(),
        DRAIN_GRACE,
    )
    .await
}

/// [`serve_on_with`] 的可注入版本：关闭信号与排空宽限期由调用方给出。
///
/// 生产入口传 [`util::shutdown_signal`] 与 [`DRAIN_GRACE`]；集成测试用
/// oneshot 触发关闭、用较短 grace，不必真的给测试进程发 Ctrl+C。
///
/// 关闭顺序：
/// 1. `shutdown` 完成后主 accept 循环退出，`coordinator.begin()` 通知
///    vhost / TCP 代理 / QUIC 监听循环停止接受新连接；
/// 2. 等受跟踪的在途用户连接（bridge relay、vhost 连接、SSH 会话）在
///    `drain_grace` 内结束（与 HTTP.sys 既有的 5s drain **并行**）；
/// 3. 宽限期到仍有剩余 → abort + join 受跟踪任务；
/// 4. 返回前由 [`StartupTasks::shutdown`] abort 其余启动期监听任务。
///
/// 初始化中途失败（`serve_on_with_tasks` 提前 `?`）时不会等宽限期，
/// 仍然立刻 abort 已启动的监听任务后返回 `Err`（Round 27 语义）。
pub async fn serve_on_with_shutdown<F>(
    listener: TcpListener,
    cfg: Arc<ServerConfig>,
    registry: Arc<Registry>,
    extras: ServeExtras,
    shutdown: F,
    drain_grace: Duration,
) -> Result<()>
where
    F: Future<Output = ()> + Send,
{
    let coordinator = Shutdown::new();
    // 各数据面 accept 循环（TCP 代理 / vhost / QUIC）从 Registry 取协调器：
    // 它们是在控制会话运行期才 spawn 的，拿不到这里的局部变量。
    registry.set_shutdown(Some(coordinator.clone()));
    let mut tasks = StartupTasks::default();
    let outcome = serve_on_with_tasks(
        listener,
        cfg,
        registry.clone(),
        extras,
        &mut tasks,
        coordinator.clone(),
        shutdown,
        drain_grace,
    )
    .await;
    // 先摘掉协调器，再 abort + join 监听任务：此后旧任务即便读到
    // `registry.shutdown()` 也不会看到已经过期的协调器。
    registry.clear_shutdown(&coordinator);
    // 初始化失败（`?` 提前返回）和正常退出都必须等监听任务真正停止后再返回：
    // `StartupTasks::drop` 的 `abort()` 只是异步取消，不能保证 socket / HTTP.sys
    // URL 已释放。放在这里统一收口，覆盖所有早退路径。
    tasks.shutdown().await;
    outcome
}

/// `serve_on_with` 的主体；启动期任务句柄放进调用方持有的 [`StartupTasks`]，
/// 由外层在返回前显式 abort + join（见 [`StartupTasks::shutdown`]）。
#[allow(clippy::too_many_arguments)] // 启动/关闭上下文的参数都是独立事实，聚成结构体反而要再造一层生命周期
async fn serve_on_with_tasks<S>(
    listener: TcpListener,
    cfg: Arc<ServerConfig>,
    registry: Arc<Registry>,
    extras: ServeExtras,
    tasks: &mut StartupTasks,
    coordinator: Arc<Shutdown>,
    shutdown: S,
    drain_grace: Duration,
) -> Result<()>
where
    S: Future<Output = ()> + Send,
{
    let addr = listener.local_addr().context("取不到监听地址")?;
    // 池超时清理不能依赖“下一次 submit 恰好到来”：静默的客户端会让超时
    // 空闲工作连接及其 fd 滞留到下一次流量。
    {
        let reg = registry.clone();
        tasks.spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(1));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                ticker.tick().await;
                reg.reap_client_pools();
            }
        });
    }

    // 自定义证书 / mTLS。必须在任何 accept_server 之前安装。
    frp::tls::configure_server_tls(
        &cfg.tls_cert_file,
        &cfg.tls_key_file,
        &cfg.tls_trusted_ca_file,
    )?;

    // 安全上下文：认证方式 / IP 白黑名单 / 角色权限 / 审计日志。
    //
    // 编译失败必须**拦住启动**：配置里写错一个 CIDR 就静默退化成
    //   "没有访问控制"，那比起不来危险得多。
    //
    // 注意：安全上下文只在启动时编译一次，`reload::watch` 目前不会重建它。
    // ACL / RBAC / auth / audit / max_clock_skew_secs 等字段的改动只会在
    // `reload::restart_required_fields` 里被报告为「需重启」，不要在这里假设
    // 它们会热生效（给 `ServerConfig` 加字段时也别忘了在那边归类）。
    let security = Arc::new(crate::guard::SecurityContext::from_config(&cfg)?);
    registry.set_security(security.clone());

    // NLink v1：把配置变成运行期对象。即使 `[nlink]` 没写，这里也会装一个
    // 「全关」的实例，后续所有 `registry.nlink()` 调用都不需要判空。
    // 同样只在启动时构造一次：`[nlink]` 的任何改动目前都需要重启才生效
    // （`reload::restart_required_fields` 会报告 `nlink`）。
    let nlink_rt = nlink_runtime_for(&cfg);
    if cfg.nlink.enable {
        if nlink_rt.enabled() {
            info!(
                caps = %nlink_rt.features.active(),
                resume_ttl = nlink_rt.resume_ttl().as_secs(),
                quic_listen = %cfg.nlink.quic_listen,
                "NLink v1 已启用"
            );
            // 续传的会话 ID / client_id 在 preamble 里，TLS 没强制时是明文。
            // 这本身不是提权：攻击者仍然需要一把能登录服务端的有效 token；
            // 但同一把共享 token 的持有者 / 链路上的观察者可以抢在客户端之前
            // 用同一个 session_id 续传。把边界显式写进启动日志，避免"以为
            // 续传自带认证"的误判。
            if nlink_rt
                .features
                .active()
                .contains(frpx_common::nlink::CAP_RESUME)
                && !cfg.effective_tls_force()
            {
                warn!(
                    "NLink 断线续传已启用，但 transport.tls.force = false：\
                     续传会话 ID 与 client_id 走明文 preamble，\
                     拿到有效 token 的链路观察者可以抢先续传。\
                     生产环境请开 TLS；一次性 resume token 在后续版本补上。"
                );
            }
        } else {
            info!("NLink v1 开关打开但 features 为空：只协商、不启用任何扩展能力");
        }
    }
    registry.set_nlink(nlink_rt.clone());

    // ---- NLink QUIC 监听 ----
    //
    // 独立 UDP 端口 + 独立 ALPN（`frpx-nlink`）：与标准 QUIC 传输
    // （`frp`）互不干扰，一条流就是一条 frp 连接。
    //
    // 没开 `quic` 能力或 `quic_listen` 留空时这一段完全不执行。
    if nlink_rt.enabled()
        && nlink_rt
            .features
            .active()
            .contains(frpx_common::nlink::CAP_QUIC)
        && !cfg.nlink.quic_listen.trim().is_empty()
    {
        // 与 `main.rs::nlink_quic_listen_addr`（预检）同口径：先 trim 再解析。
        // 否则 `quic_listen = " 0.0.0.0:7000 "` 能过 `--check`，启动却解析失败。
        let raw = cfg.nlink.quic_listen.trim();
        let addr: std::net::SocketAddr = raw.parse().with_context(|| {
            format!(
                "[nlink] quic_listen 不是合法地址：{:?}（应形如 0.0.0.0:7000）",
                raw
            )
        })?;
        let quic_opts = frp::quic::QuicTransportOptions::from_secs(
            cfg.quic_keepalive_period.max(0) as u64,
            cfg.quic_max_idle_timeout.max(0) as u64,
            cfg.quic_max_incoming_streams.max(0) as u64,
        );
        let endpoint =
            frp::quic::listen_with_options(&addr, frpx_common::nlink::ALPN, quic_opts).await?;
        info!(
            addr = %endpoint.local_addr().map(|a| a.to_string()).unwrap_or_else(|_| addr.to_string()),
            alpn = "frpx-nlink",
            "NLink QUIC 监听已启动"
        );
        let cfg_q = cfg.clone();
        let reg_q = registry.clone();
        // 与标准 QUIC 走同一份 accept 循环 / 登录前闸门：preamble 识别、认证、
        // 授权、能力协商都在 `handle_frp_stream` 里，两条传输没有分叉逻辑。
        tasks.spawn(run_quic_listener(endpoint, cfg_q, reg_q));
    }

    // ---- NLink 续传过期回收 ----
    //
    // 续传窗口内监听器 / 端口是被“故意留着”的；如果客户端再也不回来，
    // 必须有人到点把它们收掉。放在这里而不是 `suspend` 里边，是因为
    // “断开后没人再登录”正是最需要回收的场景 —— 只靠下一次登录顺带清理
    // 等于永远不清。
    //
    // 无条件启动（空表时几乎零成本）：配置热重载可能在运行中才打开
    // resume，回收任务不能依赖启动那一刻的开关。
    {
        let reg = registry.clone();
        tasks.spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(5));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                ticker.tick().await;
                // Round 10：除了过期暂停会话，还要 sweep 续传令牌 / 续传元数据表
                // —— `PendingTokens` 的条目带 1h TTL，只靠下一次令牌操作顺带
                // 清理的话，登录 churn 停止后过期条目会滞留到进程结束。
                let (sessions, tokens, resume_meta) = reg.sweep_expired();
                if sessions > 0 || tokens > 0 || resume_meta > 0 {
                    debug!(
                        reclaimed = sessions,
                        tokens, resume_meta, "回收过期的 NLink 续传状态"
                    );
                }
            }
        });
    }

    // group 负载均衡策略：默认 roundrobin（与官方 frp 的 channel fan-out 行为一致）。
    // 也只在启动时安装一次：运行期改 `lb_policy` 由 reload 报告需重启。
    let lb = crate::registry::LbPolicy::parse(&cfg.lb_policy);
    registry.set_lb_policy(lb);
    if lb != crate::registry::LbPolicy::RoundRobin {
        info!(
            policy = lb.as_str(),
            "已启用非默认的 group 负载均衡策略（官方 frp 为 roundrobin）"
        );
    }
    // OIDC 模式下顺带拉一次 JWKS。拉不到只告警、不拦启动
    // （IdP 可能只是暂时不可达），期间登录会被明确拒绝而不是放行。
    if let Err(e) = security.refresh_oidc().await {
        error!(
            error = %e,
            issuer = %cfg.effective_auth().oidc.issuer,
            "拉取 OIDC JWKS 失败：暂时没有人能通过 OIDC 登录；\
             请检查 issuer 与网络，恢复后会自动重试"
        );
    }

    info!("frpx-server 已启动：frp v2 协议，监听 {addr}");
    // 这份清单必须与 `register_proxy` 的 match 分支一一对应。
    //   tcpmux 加进来时漏过一次：代理类型真能用，但启动日志里没有它，
    //   用户按日志判断"这个版本支不支持 tcpmux"会得到相反的结论。
    info!("支持的代理类型：tcp / udp / http / https / tcpmux / stcp / xtcp / sudp");
    let eff = cfg.effective_auth();
    info!(
        "认证方式 = {}，token = {}（{}）",
        eff.method.as_str(),
        if eff.token.is_empty() {
            "<空>"
        } else {
            "已设置"
        },
        if eff.method == frpx_common::security::AuthMethod::Token && eff.token.is_empty() {
            "不安全：任何人都能连"
        } else {
            "已启用"
        }
    );
    log_limits(&registry, &cfg);

    // HTTP / HTTPS / tcpmux 虚拟主机端口（各自可选）
    //
    // Round 15：
    // * 显式 `0` 在配置解析时已归一化成 `None`；这里再 `> 0` 过滤一次，
    //   照顾直接构造 `ServerConfig` 的调用方 —— 0 绝不该去 `bind(:0)` 随机端口。
    // * `bindAddr == proxyBindAddr` 且 vhost 端口 == 主监听端口时，按官方
    //   `httpMuxOn` / `httpsMuxOn` **复用主监听器**（accept 循环按首字节分流），
    //   不再单独 bind（否则必然 EADDRINUSE）。
    let vhost_ports = configured_vhost_ports(&cfg);
    let (mux_http, mux_https) = muxed_vhost_ports(&cfg, addr.port());
    #[cfg(target_os = "windows")]
    let http_sys_wanted = cfg.http_sys.enable
        && (vhost_ports.iter().any(|(port, _)| port.is_some())
            || !cfg.http_sys.http_url_prefixes.is_empty()
            || !cfg.http_sys.https_url_prefixes.is_empty());
    #[cfg(not(target_os = "windows"))]
    let http_sys_wanted = false;
    let mut main_mux = MainPortMux::default();
    // Windows HTTP.sys：graceful shutdown 时要在 `StartupTasks::drop` 的 abort
    // 之前先排空在途请求（startup.rs 末尾主循环返回后调用 drain_and_shutdown）。
    #[cfg(target_os = "windows")]
    let mut http_sys_bounds: Vec<std::sync::Arc<super::http_sys::HttpSysBound>> = Vec::new();
    #[cfg(not(unix))]
    anyhow::ensure!(cfg.nginx_bridge.is_empty(), "nginxBridge requires Unix");
    if vhost_ports.iter().any(|(port, _)| port.is_some())
        || http_sys_wanted
        || !cfg.nginx_bridge.is_empty()
    {
        let table = Arc::new(VhostTable::default());
        registry.attach_vhosts(table.clone());

        // 自定义 404 页面**启动时读一次**常驻内存。
        // 若每个 404 都去读盘，这个配置项就成了"用磁盘 IO 拖垮服务端"的入口；
        // 而且官方 `getNotFoundPageContent()` 虽然每次读盘、读失败也只是回落到
        // 内置页，我们读一次失败时同样只警告 + 回落，行为对外一致。
        let not_found_page = load_not_found_page(&cfg.custom_404_page);

        let http_opts = vhost::VhostOpts::new(vhost::VhostKind::Http, cfg.tcpmux_passthrough)
            .with_timeout(cfg.vhost_http_timeout())
            .with_not_found_page(not_found_page.clone());

        #[cfg(unix)]
        if !cfg.nginx_bridge.is_empty() {
            let listener = crate::nginx::bind(&cfg.nginx_bridge, &table)?;
            tasks.spawn(crate::nginx::run(
                listener,
                table.clone(),
                registry.clone(),
                http_opts.clone(),
            ));
        }

        // Windows：优先尝试 HTTP.sys offload；绑定失败 warning 后继续走 raw listener。
        // HTTP.sys 成功接管的端口必须跳过下面的 raw bind，否则会抢同一端口。
        #[cfg(target_os = "windows")]
        let mut http_sys_http_ports: Vec<u16> = Vec::new();
        #[cfg(target_os = "windows")]
        let mut http_sys_https_ports: Vec<u16> = Vec::new();
        #[cfg(target_os = "windows")]
        if http_sys_wanted {
            let bound = std::sync::Arc::new(super::http_sys::start(
                &cfg,
                &registry,
                table.clone(),
                http_opts.clone(),
                addr.port(),
                mux_http,
                mux_https,
            ));
            http_sys_http_ports = bound.http_ports.clone();
            http_sys_https_ports = bound.https_ports.clone();
            if !bound.http_ports.is_empty() || !bound.https_ports.is_empty() {
                http_sys_bounds.push(std::sync::Arc::clone(&bound));
                tasks.spawn(async move {
                    let _keep_bound = bound;
                    std::future::pending::<()>().await;
                });
            }
        }

        // vhost 的 HTTP/HTTPS/tcpmux 监听跟随 `proxyBindAddr`
        //   （官方 `ProxyBindAddr` 的作用范围之一就是 vhost 端口；留空时
        //   = `bindAddr`，行为与老版本一致）。
        let proxy_host = cfg.effective_proxy_bind_addr();
        for (port, kind) in vhost_ports {
            let Some(vport) = port else { continue };
            #[cfg(target_os = "windows")]
            if (kind == vhost::VhostKind::Http && http_sys_http_ports.contains(&vport))
                || (kind == vhost::VhostKind::Https && http_sys_https_ports.contains(&vport))
            {
                info!(
                    "{} 虚拟主机由 HTTP.sys 接管 :{vport}（跳过 raw listener）",
                    kind.label()
                );
                continue;
            }
            // 官方只给 http vhost 的 ReverseProxy 配了 ResponseHeaderTimeout，
            // https 是纯透传、tcpmux 是 CONNECT 回合，都没有"读响应头"这一步。
            let opts = if kind == vhost::VhostKind::Http {
                http_opts.clone()
            } else {
                // tcpmux 的 404 同样走官方 `vhost.NotFoundResponse()` 的
                // `custom404Page`；https 纯透传用不到，一并带上不改变行为。
                vhost::VhostOpts::new(kind, cfg.tcpmux_passthrough)
                    .with_not_found_page(not_found_page.clone())
            };
            let muxed = match kind {
                vhost::VhostKind::Http => mux_http,
                vhost::VhostKind::Https => mux_https,
                // tcpmux 在官方也没有 mux 到 bindPort 的语义，始终独立端口。
                vhost::VhostKind::TcpMux => false,
            };
            if muxed {
                // 复用主监听端口：不单独 bind，交给主 accept 循环按首字节分流。
                let slot = if kind == vhost::VhostKind::Http {
                    &mut main_mux.http
                } else {
                    &mut main_mux.https
                };
                *slot = Some(MuxedVhost {
                    table: table.clone(),
                    port: vport,
                    opts,
                });
                info!(
                    "{} 虚拟主机复用主监听端口 :{vport}（bindPort == vhost 端口）",
                    kind.label()
                );
                continue;
            }
            let addr = util::resolve_addr(&format!("{proxy_host}:{vport}"))
                .await
                .with_context(|| format!("解析 vhost 地址 {proxy_host}:{vport} 失败"))?;
            let listener = vhost::bind(addr).await?;
            tasks.spawn(vhost::run_vhost(
                listener,
                table.clone(),
                vport,
                opts,
                registry.clone(),
            ));
        }
    }

    // 官方 `[sshTunnelGateway]`：SSH 反向隧道入口。
    #[cfg(feature = "ssh_gateway")]
    if cfg.ssh_tunnel_gateway.enabled() {
        let bind_addr = cfg.bind_addr.clone();
        // 传入关闭协调器：每个 SSH 会话由 handler 里的守卫计入在途连接，
        // 收到退出信号后给它们在宽限期内收尾的机会（russh 的 run_on_socket
        // 没有"停 accept 保留会话"接口，宽限期内仍会接受新 SSH 连接）。
        let handle = crate::ssh_gateway::run_with_shutdown(
            cfg.clone(),
            registry.clone(),
            security.clone(),
            &bind_addr,
            registry.shutdown(),
        )
        .await?;
        tasks.track(handle);
    }

    // xtcp 真 P2P：牵线用的 UDP 端口（不配置 / 显式 0 时 xtcp 自动退化成中继）
    if let Some(p2p_port) = cfg.p2p_port.filter(|p| *p > 0) {
        let hub = crate::p2p::P2PHub::new();
        registry.attach_p2p(hub.clone());
        let addr = util::resolve_addr(&format!("{}:{}", cfg.bind_addr, p2p_port))
            .await
            .with_context(|| format!("解析 p2p 地址 {}:{} 失败", cfg.bind_addr, p2p_port))?;
        let sock = Arc::new(
            UdpSocket::bind(addr)
                .await
                .with_context(|| format!("监听 UDP {addr} 失败"))?,
        );
        // 牵线 UDP 也过 ACL（纵深防御，口径统一）。
        tasks.spawn(crate::p2p::run_rendezvous(sock, hub, registry.security()));
    }

    // 内置面板 + /metrics：与 frp 的 dashboard 一样是可选端口
    //
    // 这是同一判定的**第五处**（审计报告漏列了它），
    //   原先同样只判 `dashboard_user.is_empty()`。必须用唯一真源，
    //   否则"用户名非空 + 密码为空"会初始化出 `Some(("admin", ""))`，
    //   而 `dashboard.rs` 会拿它去比 `"admin:"` —— 鉴权形同虚设。
    let (dash_user, dash_pwd) = cfg.effective_dashboard_creds();
    let has_dash_creds = frpx_common::config::has_dashboard_creds(&dash_user, &dash_pwd);
    let auth_enabled = frpx_common::config::dashboard_auth_enabled(&dash_user, &dash_pwd);
    let dashboard_auth: dashboard::DashboardAuth = Arc::new(RwLock::new(if auth_enabled {
        Some((dash_user, dash_pwd))
    } else {
        None
    }));
    if let Some(dport) = cfg.effective_dashboard_port() {
        // 防御性兜底：`validate()` 已经在启动路径上拦过一次，但这里再挡一次 ——
        // `serve_with` 是所有启动方式的必经之地（包括将来新加的加载路径、
        // 以及嵌进别的宿主程序时直接调它的场景）。面板无鉴权 + 非回环 =
        // 匿名者可写，这条不能只靠上游校验。
        // 同样要判**密码**，不能只看用户名。
        let dash_host = cfg.effective_dashboard_addr();
        if !has_dash_creds
            && !frpx_common::util::is_loopback_addr(dash_host)
            && !cfg.allow_insecure_dashboard
        {
            anyhow::bail!(
                "拒绝启动面板：bind_addr = {:?} 是对外地址，但没有配置完整的凭据\
                 （dashboard_user 与 dashboard_pwd 都非空才行）。\
                 要么配齐用户名密码，要么把 bind_addr 改成 127.0.0.1，\
                 要么显式写 allow_insecure_dashboard = true。",
                dash_host
            );
        }
        #[cfg(target_os = "windows")]
        let main_port = addr.port();
        let addr = util::resolve_addr(&format!("{dash_host}:{dport}"))
            .await
            .with_context(|| format!("解析面板地址 {dash_host}:{dport} 失败"))?;
        // 官方 `[webServer.tls]`：cert/key 同时配置时整个面板只接受 HTTPS。
        // 证书加载失败直接阻止启动，不能静默退回 HTTP。
        // TLS 走 raw rustls（HTTP.sys HTTPS 需要另外的 sslcert 绑定，不使用
        // 这里的 certFile/keyFile），所以有 TLS 时不做自动 offload。
        let tls_acceptor = https_tls_acceptor(cfg.web_tls(), "加载面板 HTTPS 证书失败")?;
        #[cfg(target_os = "windows")]
        let offloaded = if cfg.http_sys.enable && tls_acceptor.is_none() {
            let bound = std::sync::Arc::new(super::http_sys::start_dashboard(
                &cfg,
                &registry,
                dashboard_auth.clone(),
                dash_host,
                dport,
                main_port,
            ));
            let active = bound.has_queues();
            if active {
                http_sys_bounds.push(std::sync::Arc::clone(&bound));
                tasks.spawn(async move {
                    let _keep_bound = bound;
                    std::future::pending::<()>().await;
                });
            }
            active
        } else {
            false
        };
        #[cfg(not(target_os = "windows"))]
        let offloaded = false;
        if !offloaded {
            let listener = TcpListener::bind(addr)
                .await
                .with_context(|| format!("监听 {addr} 失败（面板端口可能被占用）"))?;
            tasks.spawn(dashboard::run_with_tls(
                listener,
                registry.clone(),
                dashboard_auth.clone(),
                cfg.clone(),
                tls_acceptor,
            ));
        }
    }

    // 配置热重载：改完日志级别/面板密码不用重启
    if cfg.hot_reload {
        if let Some(path) = extras.config_path.clone() {
            // watch 持有这份快照的**所有权**（`Arc<ServerConfig>` 按值传入，
            // 由它自己 `current = Arc::new(new)` 更新），所以这里给它一份克隆。
            // 关键点是它**内部会更新自己那份**，不再像 那样拿一份永不
            // 更新的启动快照做 diff（那会导致「改回去不生效」的不可逆状态）。
            tasks.spawn(crate::reload::watch(
                path,
                cfg.clone(),
                extras.log_handle.clone(),
                dashboard_auth.clone(),
                extras.strict_config,
                extras.cli_overrides.clone(),
            ));
        } else {
            warn!("配置了 hot_reload 但没有传入配置文件路径，已跳过");
        }
    }

    // VirtualNet 虚拟网络：单独一个端口，不配就完全不启用（默认）。
    #[cfg(feature = "vnet")]
    if let Some(vport) = cfg.vnet_listen_port() {
        // 配置写错必须拦住启动：网段/网关联不对，客户端连上来也只会拿到
        // 一堆莫名其妙的分配结果，不如当场报出来。
        let hub = Arc::new(vnet::VnetHub::from_config(&cfg)?);
        registry.attach_vnet(hub.clone());
        let addr = util::resolve_addr(&format!("{}:{}", cfg.bind_addr, vport))
            .await
            .with_context(|| format!("解析 VirtualNet 地址 {}:{} 失败", cfg.bind_addr, vport))?;
        let listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("监听 VirtualNet {addr} 失败"))?;
        info!("VirtualNet 虚拟网络已监听 {addr}（三层转发，客户端需 root/CAP_NET_ADMIN）");
        tasks.spawn(vnet::run(listener, hub, registry.clone()));
    }

    // 关掉 vnet feature 时，配置里写了 vnet 端口必须**明确拒绝**：
    // 静默忽略会让运维以为虚拟网络在跑，排查起来毫无线索。
    #[cfg(not(feature = "vnet"))]
    if cfg.vnet_listen_port().is_some() {
        anyhow::bail!("本产物未编译 VirtualNet 支持（vnet feature），请换用带 vnet 的构建");
    }

    // QUIC 传输。
    //
    // **优先用独立的 `quicBindPort`**（对齐官方 frps 语义）。
    //
    // 旧行为是"`transport_protocol = quic` 时在 `bindPort` 的同名 UDP 端口
    // 上额外监听"，客户端没法指定别的端口。现在：
    //
    // * 配了 `quicBindPort` ⇒ 只在那个端口开 UDP，**不再**顺带占 `bindPort/udp`
    //   （避免"我配了 7101，为什么 7000/udp 也被占"这种困惑）；
    // * 没配 `quicBindPort` 且 `transport_protocol = quic` ⇒ 退回旧行为
    //   （`bindPort` 同名 UDP），保持老部署不变。
    //
    // 两种情况都**保留 TCP 监听**：老客户端照旧能连，切传输协议不会一刀切。
    // 显式 `quicBindPort = 0` 归一化后是 None（不启用独立 QUIC 端口）；
    // 只有 `transport_protocol = quic` 时才回落到 bindPort 的同名 UDP 口。
    let quic_explicit = cfg.quic_bind_port.filter(|p| *p > 0);
    let quic_port = quic_explicit.or_else(|| {
        if is_quic(&cfg.transport_protocol) {
            Some(addr.port())
        } else {
            None
        }
    });

    if let Some(qport) = quic_port {
        let qaddr = util::resolve_addr(&format!("{}:{}", cfg.bind_addr, qport))
            .await
            .with_context(|| format!("解析 QUIC 地址 {}:{} 失败", cfg.bind_addr, qport))?;
        let quic_opts = frp::quic::QuicTransportOptions::from_secs(
            cfg.quic_keepalive_period.max(0) as u64,
            cfg.quic_max_idle_timeout.max(0) as u64,
            cfg.quic_max_incoming_streams.max(0) as u64,
        );
        let endpoint = frp::quic::listen_with_options(&qaddr, frp::quic::ALPN, quic_opts)
            .await
            .with_context(|| format!("监听 QUIC {qaddr} 失败"))?;
        info!(
            "QUIC 传输已启用，UDP {}（来自 {}）",
            endpoint
                .local_addr()
                .ok()
                .map(|a| a.to_string())
                .unwrap_or_default(),
            if quic_explicit.is_some() {
                "quicBindPort"
            } else {
                "transport_protocol = quic"
            }
        );
        let cfg2 = cfg.clone();
        let registry2 = registry.clone();
        // 登录前闸门（2 流 / 30 秒）与 NLink QUIC 共用同一份 accept 循环；
        // 原先这里每条流直接 spawn，没有任何会话级限制。
        tasks.spawn(run_quic_listener(endpoint, cfg2, registry2));
    }

    // KCP 传输：**独立** UDP 端口（官方 frps 的 `kcpBindPort`）。
    //
    // KCP 是裸 UDP 上的可靠传输，没有 QUIC 那种"先握手再分流"的能力，
    // 只能另开端口靠源地址区分客户端（见 `KcpListener` 的注释）。
    // 上面跑的仍然是 yamux + frp，所以 `tcp_mux` 开关对它同样生效。
    if let Some(kport) = cfg.kcp_bind_port.filter(|p| *p > 0) {
        #[cfg(not(feature = "kcp"))]
        {
            let _ = kport;
            anyhow::bail!("本产物未编译 KCP 传输支持（kcp feature），请换用带 kcp 的构建");
        }
        #[cfg(feature = "kcp")]
        {
            let kaddr = util::resolve_addr(&format!("{}:{}", cfg.bind_addr, kport))
                .await
                .with_context(|| format!("解析 KCP 地址 {}:{} 失败", cfg.bind_addr, kport))?;
            // 会话上限可配（默认 1024，约 15 MB 峰值）。
            //
            // 这是内存上界的**唯一**决定因素：KCP 每会话约 15.3 KB。
            // 超大规模部署应该拆实例或改用 TCP/QUIC 承载控制连接，
            // 而不是无限调大这个值。
            let max_sess = if cfg.kcp_max_sessions == 0 {
                frpx_common::frp::kcp::MAX_KCP_SESSIONS
            } else {
                cfg.kcp_max_sessions
            };
            let listener = frp::kcp::KcpListener::bind(kaddr)
                .await
                .with_context(|| format!("监听 KCP {kaddr} 失败（端口可能被占用）"))?
                .with_max_sessions(max_sess);
            info!(
                "KCP 传输已启用，UDP {kaddr}（TCP {addr} 照旧可用），会话上限 {}",
                listener.max_sessions()
            );
            let cfg2 = cfg.clone();
            let registry2 = registry.clone();
            tasks.spawn(async move {
                loop {
                    // Windows 服务暂停：KCP 是主协议的独立 UDP 入口，同样
                    // 在暂停期间挂起新会话的 accept（已有会话继续）。
                    #[cfg(windows)]
                    frpx_common::windows_service::wait_while_paused().await;
                    match listener.accept().await {
                        Ok((stream, peer)) => {
                            // accept 挂起期间到达 PAUSE：等 continue（或退出）
                            // 再启动这节新会话的 TLS / yamux 流程。
                            #[cfg(windows)]
                            frpx_common::windows_service::wait_while_paused().await;
                            let cfg = cfg2.clone();
                            let registry = registry2.clone();
                            tokio::spawn(async move {
                                let stream: BoxStream = Box::pin(stream);
                                // 官方 `HandleListener` 对 KCP 连接同样执行
                                // `CheckAndEnableTLS`：默认 tls.enable=true 的
                                // 官方 frpc 会在 KCP 流上发 TLS ClientHello
                                // (0x16) 或自定义首字节 0x17；明文 KCP
                                // （tls.enable=false）首字节不是 TLS，会被
                                // accept_server 原样回填。
                                let stream = match frp::tls::accept_server(
                                    stream,
                                    true,
                                    cfg.effective_tls_force(),
                                )
                                .await
                                {
                                    Ok(stream) => stream,
                                    Err(e) => {
                                        debug!(%peer, "KCP TLS 协商失败：{e:#}");
                                        return;
                                    }
                                };
                                // KCP 本身不加密（TLS 已由上面按需套上），
                                // 之后按 tcp_mux 走 yamux / frp 探测。
                                if let Err(e) =
                                    handle_stream(stream, peer, cfg, registry, None).await
                                {
                                    debug!(%peer, "KCP 会话结束：{e:#}");
                                }
                            });
                        }
                        Err(e) => {
                            // 单个收包错误不该把整个监听循环打死
                            warn!("KCP accept 失败：{e}");
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                }
            });
        }
    }

    // 官方 0.72 `metricsServer`：独立监听 /healthz、/metrics 与可选 pprof。
    // 与 webServer 不同，它不提供面板页面或管理 API。TLS 在 bind 前加载，
    // 证书有误会直接终止启动，而不是悄悄退回明文。
    if cfg.metrics_server.is_enabled() {
        #[cfg(target_os = "windows")]
        let main_port = addr.port();
        let ms = cfg.metrics_server.clone();
        let ms_addr = ms.effective_addr();
        let addr = util::resolve_addr(&format!("{ms_addr}:{}", ms.port))
            .await
            .with_context(|| format!("解析 metricsServer 地址 {ms_addr}:{} 失败", ms.port))?;
        let tls_acceptor = https_tls_acceptor(&ms.tls, "加载 metricsServer HTTPS 证书失败")?;
        let reg = registry.clone();
        let metrics: frpx_common::metrics_http::MetricsHandler = Arc::new(move || {
            // 与 webServer `/metrics` 同源：带上当前在线代理表，输出官方
            // `frp_server_*` 别名 + 旧 `frpx_*` 指标。
            crate::observability::encode_prometheus(&reg.metrics_snapshot(), "frpx")
        });
        #[cfg(target_os = "windows")]
        let offloaded = if cfg.http_sys.enable && tls_acceptor.is_none() {
            let bound = std::sync::Arc::new(super::http_sys::start_metrics(
                &cfg,
                &registry,
                Some(metrics.clone()),
                ms_addr,
                ms.port,
                main_port,
            ));
            let active = bound.has_queues();
            if active {
                http_sys_bounds.push(std::sync::Arc::clone(&bound));
                tasks.spawn(async move {
                    let _keep_bound = bound;
                    std::future::pending::<()>().await;
                });
            }
            active
        } else {
            false
        };
        #[cfg(not(target_os = "windows"))]
        let offloaded = false;
        if !offloaded {
            let listener = TcpListener::bind(addr)
                .await
                .with_context(|| format!("监听 metricsServer {addr} 失败（端口可能被占用）"))?;
            // metricsServer 同样生效 `[acl]`；HTTP.sys offload 路径在 bridge 里
            // 已检查 ACL，这里覆盖 raw 监听的回退路径。
            let acl_registry = registry.clone();
            let metrics_acl: frpx_common::metrics_http::MetricsAcl =
                Arc::new(move |ip| match acl_registry.security().check_ip(ip) {
                    Ok(()) => true,
                    Err(reason) => {
                        acl_registry.audit().record(
                            crate::audit::AuditEvent::new(crate::audit::kind::LOGIN_DENIED, false)
                                .ip(ip.to_string())
                                .detail(format!("{reason}（metricsServer 数据面）")),
                        );
                        false
                    }
                });
            tasks.spawn(frpx_common::metrics_http::run_with_tls_and_acl(
                listener,
                Arc::new(ms),
                Some(metrics),
                tls_acceptor,
                Some(metrics_acl),
            ));
        }
    }

    // HTTP.sys offload 成功通知：上面的每组日志偏技术细节；这里在所有监听
    // 都就绪后给一条醒目的成功汇总，避免用户只看到 warning/fallback 而怀疑
    // 内核 offload 到底有没有生效（`**...**` 由终端 Markdown 渲染器加粗高亮；
    // 重定向/日志文件里则自动去记号）。
    #[cfg(target_os = "windows")]
    {
        let groups: usize = http_sys_bounds.iter().map(|b| b.queue_count()).sum();
        if groups > 0 {
            let mut http_ports: Vec<u16> = http_sys_bounds
                .iter()
                .flat_map(|b| b.http_ports.iter().copied())
                .collect();
            let mut https_ports: Vec<u16> = http_sys_bounds
                .iter()
                .flat_map(|b| b.https_ports.iter().copied())
                .collect();
            http_ports.sort_unstable();
            http_ports.dedup();
            https_ports.sort_unstable();
            https_ports.dedup();
            let admin_groups = groups.saturating_sub(http_ports.len() + https_ports.len());
            let mut targets = Vec::new();
            if !http_ports.is_empty() {
                targets.push(format!(
                    "HTTP vhost :{}",
                    http_ports
                        .iter()
                        .map(u16::to_string)
                        .collect::<Vec<_>>()
                        .join(",")
                ));
            }
            if !https_ports.is_empty() {
                targets.push(format!(
                    "HTTPS vhost :{}",
                    https_ports
                        .iter()
                        .map(u16::to_string)
                        .collect::<Vec<_>>()
                        .join(",")
                ));
            }
            if admin_groups > 0 {
                targets.push(format!("管理监听 {admin_groups} 组"));
            }
            info!(
                "HTTP.sys offload 已成功启用：{groups} 个 URL 组由内核接管（{}）；\
                 HTTP 解析与连接管理不再走 raw listener",
                targets.join("、")
            );
        }
    }

    // Round 10：主控制监听器的 accept 错误**不能** `?` 出去 —— 一次瞬态
    // EMFILE / WSAECONNRESET 会让 `serve_on_with` 返回 Err，`StartupTasks::drop`
    // 随即 abort 掉 vhost / QUIC / KCP / 面板 / SSH 全部监听器，整个进程退出。
    // 与其它监听循环一致：记日志、有界指数退避、继续监听。
    let result =
        serve_main_accept_loop_with(|| listener.accept(), cfg, registry, main_mux, shutdown).await;
    // `listener` 是本函数的局部变量（accept 循环只借用它）：主循环退出后必须
    // 显式 drop 才会关闭主监听 socket。不 drop 的话，排空期间内核仍会把手握
    // 放进 backlog —— 新连接能"连上"却永远没人 accept（mux 复用主端口时
    // vhost 也一样），违背"收到信号即停止接受新连接"。
    drop(listener);
    // 主 accept 循环返回只可能是收到退出信号（或 accept 循环内部不可恢复的
    // 错误）。无论哪种，都让其它 accept 循环停止接受新连接，再进入有界排空。
    coordinator.begin();
    info!(
        grace = ?drain_grace,
        active = coordinator.active(),
        "开始优雅关闭：停止接受新连接，等待在途用户连接排空"
    );

    // 原始数据面：等在途 bridge relay / vhost 连接 / SSH 会话结束；到点仍未
    // 结束就 abort + join 受跟踪任务（此时仍未退出的连接由运行时关闭收尾）。
    let raw_drain = async {
        if coordinator.wait_drained(drain_grace).await {
            info!("在途用户连接已在宽限期内排空");
            true
        } else {
            let remaining = coordinator.active();
            warn!(
                remaining,
                grace = ?drain_grace,
                "优雅关闭宽限期已到，强制中止仍在途的用户连接 / 任务"
            );
            coordinator.abort_tracked().await;
            false
        }
    };
    // HTTP.sys：正常退出（Ctrl+C）时先停派发、等在途请求完成再关闭队列；
    // 否则 `StartupTasks::drop` 的 abort 会直接 `HttpSysQueue::shutdown()`，
    // 而 `HttpShutdownRequestQueue` 会取消已经收到的请求。
    //
    // 与 raw_drain **并行**（不是串行相加）：原先这里是主循环返回后单独
    // await 5s。现在两者同时起跑，总等待 ≤ max(5s, drain_grace)；HTTP.sys
    // 的 drain 仍然在 `StartupTasks::shutdown` 之前完成，Round 27 的顺序不变。
    #[cfg(target_os = "windows")]
    let http_drain = async {
        if !http_sys_bounds.is_empty() {
            let _ =
                super::http_sys::drain_and_shutdown(&http_sys_bounds, HTTP_SYS_DRAIN_GRACE).await;
        }
    };
    #[cfg(not(target_os = "windows"))]
    let http_drain = async {};
    let _ = tokio::join!(raw_drain, http_drain);
    result
}

/// Windows 服务暂停门：`service pause` 期间挂起主端口的新连接，直到
/// `service continue` 或服务停止/退出。
///
/// 返回 `true` 表示关闭 future 已完成（调用方应退出 accept 循环）；返回
/// `false` 表示暂停已解除（`continue`），可以继续 accept。`biased;` 让关闭
/// 优先于 `continue`，避免 STOP 与 CONTINUE 同时到达时还接新连接。
///
/// 主协议入口（TCP 主端口、QUIC、KCP）的新连接都要经过这道门；已建立的
/// 隧道是已 spawn 的任务，暂停不会打断它们。单独监听的 vhost HTTP/HTTPS
/// 端口、面板 / metrics / SSH 网关 / P2P / VNet 等监听器不在此门内，暂停
/// 期间仍按原样接受新连接（与 `service pause` 的文档说明一致）。
#[cfg(windows)]
async fn wait_while_paused_or_shutdown<S>(shutdown: &mut std::pin::Pin<&mut S>) -> bool
where
    S: std::future::Future<Output = ()>,
{
    tokio::select! {
        biased;
        _ = shutdown.as_mut() => true,
        _ = frpx_common::windows_service::wait_while_paused() => false,
    }
}

/// [`wait_while_paused_or_shutdown`] 的 `registry.shutdown()` 版本（QUIC
/// 监听循环用 `Option<Arc<Shutdown>>` 而不是一个待 pin 的 future）。
#[cfg(windows)]
async fn wait_while_paused_or_registry_shutdown(shutdown: &Option<Arc<Shutdown>>) -> bool {
    tokio::select! {
        biased;
        _ = Shutdown::wait_opt(shutdown) => true,
        _ = frpx_common::windows_service::wait_while_paused() => false,
    }
}

/// 主控制端口的 accept 循环本体（`accept` 参数化以便测试注入瞬时错误）。
///
/// 与 `register::proxy_accept_loop_with` 同口径：连续失败从 5ms 指数退避到
/// 1s 封顶；成功一次就清零。错误只记 warn，绝不 `?` 出去 —— 否则一次
/// `EMFILE` 就会让 `StartupTasks::drop` 把全部监听任务 abort 掉。
async fn serve_main_accept_loop_with<F, Fut, S>(
    mut accept: F,
    cfg: Arc<ServerConfig>,
    registry: Arc<Registry>,
    mux: MainPortMux,
    shutdown: S,
) -> Result<()>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<
        Output = std::io::Result<(tokio::net::TcpStream, std::net::SocketAddr)>,
    >,
    S: std::future::Future<Output = ()>,
{
    let mut consecutive_failures: u32 = 0;
    tokio::pin!(shutdown);
    loop {
        // Windows 服务被暂停：在开始下一次 accept 之前挂起；`continue`
        // 立即唤醒，STOP / 退出信号也会让等待返回并退出循环。
        #[cfg(windows)]
        if wait_while_paused_or_shutdown(&mut shutdown).await {
            info!("服务端已停止");
            break;
        }
        tokio::select! {
            accepted = accept() => match accepted {
                Ok((stream, peer)) => {
                    // `accept()` 挂起期间可能刚好收到 PAUSE：此时连接已经
                    // 完成了 TCP 握手，但还没开始分发。先等 continue（或
                    // 退出），再把它交给原流程 —— 即暂停期间到达的新主端口
                    // 连接会“等待”而不是立即建立 frp 会话。
                    #[cfg(windows)]
                    if wait_while_paused_or_shutdown(&mut shutdown).await {
                        info!("服务端已停止");
                        break;
                    }
                    consecutive_failures = 0;
                    // 小包（控制消息 / yamux / 工作连接握手）不能被 Nagle +
                    // delayed ACK 拖几十毫秒。
                    if let Err(e) = stream.set_nodelay(true) {
                        debug!(%peer, "设置主端口 TCP_NODELAY 失败：{e}");
                    }
                    // 主端口 TCP keepalive（官方 `tcpKeepalive`：
                    // 官方在 `bind_port` 主监听器上 `SetKeepAlive`，作用范围一致）。
                    // `0` = 不打开（项目约定）。
                    if cfg.tcp_keepalive > 0 {
                        if let Err(e) =
                            util::set_tcp_keepalive(&stream, cfg.tcp_keepalive as u64)
                        {
                            warn!(
                                %peer,
                                "设置 TCP keepalive 失败（tcpKeepalive = {} 秒）：{e}",
                                cfg.tcp_keepalive
                            );
                        }
                    }
                    let cfg = cfg.clone();
                    let registry = registry.clone();
                    let mux = mux.clone();
                    let local_addr = stream.local_addr().ok();
                    tokio::spawn(async move {
                        let result = if mux.is_enabled() {
                            dispatch_main_conn(stream, peer, cfg, registry, mux).await
                        } else {
                            handle_conn(stream, peer, cfg, registry, local_addr).await
                        };
                        if let Err(e) = result {
                        // **限流这条 WARN**。
                        //
                        // # 原先为什么错了
                        //
                        // 这是**认证之前**的连接失败日志，而每一条连接失败都会
                        // 走这里。触发成本极低：连上 `bind_port` 后发**一个非法字节**
                        // （或直接连接后关闭）即可。
                        //
                        // 实测（`tmp/audit7/a/a22_final_log_amplification.py`）：
                        //
                        // | 指标 | 实测值 |
                        // |---|---|
                        // | 放大比 | **125×**（1 字节上行 ⇒ 125 字节日志） |
                        // | 速率 | **77.9 KiB/s ≈ 274 MiB/小时** |
                        // | 对照组（合法登录） | **0.99×**（无放大） |
                        // | 轮转 | 按天，**无大小上限** ⇒ 当天写入不受约束 |
                        //
                        // ⇒ **未认证的对手可以用极小带宽把日志盘打满**。
                        //   而服务端**不会崩溃**（RSS 稳定、进程存活），所以极易被忽视。
                        //
                        // # 修法（第二版，折叠而非限速）
                        //
                        // 只**折叠日志**，不改任何行为：连接照常拒绝、审计照常记录。
                        // 同一失败原因每 5 秒窗口最多写两条（首条 + 汇总），
                        // ⇒ 磁盘增长有**上界**，与攻击速率无关。
                        //
                        // 第一版只做速率限制（20 条/秒），实测**对慢速打无效**
                        //   —— 攻击者把速率压到配额以下就绕过了（仍有 12.5× 放大）。
                        //   详见 `CONN_END_LOG` 的文档注释。
                            let d = CONN_END_LOG.observe();
                            if d.emit() {
                                warn!(%peer, "连接结束：{e:#}{}", d.suffix());
                            }
                        }
                    });
                }
                Err(e) => {
                    consecutive_failures = consecutive_failures.saturating_add(1);
                    let delay = super::register::accept_backoff(consecutive_failures);
                    warn!(
                        error = %e,
                        retry_ms = delay.as_millis() as u64,
                        "主控制监听 accept 失败，退避后继续监听"
                    );
                    tokio::select! {
                        _ = tokio::time::sleep(delay) => {}
                        _ = &mut shutdown => {
                            info!("服务端已停止");
                            break;
                        }
                    }
                }
            },
            _ = &mut shutdown => {
                info!("服务端已停止");
                break;
            }
        }
    }
    Ok(())
}

fn log_limits(registry: &Registry, cfg: &ServerConfig) {
    let l = registry.limits();
    if !l.max_total_conns.gt(&0)
        && !l.max_clients.gt(&0)
        && !l.max_conns_per_client.gt(&0)
        && !l.max_proxies_per_client.gt(&0)
    {
        // 对外监听时把后果说具体：这条 warn 原来只说"能耗尽配额"，
        // 用户看不出它跟"我把端口开在公网上"有什么关系。
        if frpx_common::util::is_loopback_addr(&cfg.bind_addr) {
            warn!("未配置任何资源上限：单个客户端即可耗尽服务端连接/代理配额");
        } else {
            warn!(
                "未配置任何资源上限，且监听在对外地址 {}：任何能连上本端口的人\
                 （未配 token 时就是字面意义上的任何人）都可以不断建连接 / 占代理名额，\
                 把服务端拖垮。对外提供服务时建议至少配 max_clients 与 max_total_conns。",
                cfg.bind_addr
            );
        }
    } else if l.max_total_conns > 0 || l.max_conns_per_client > 0 {
        info!(
            "资源上限：全局连接 {} / 客户端数 {} / 单客户端连接 {} / 排队 {} / 代理数 {}（0 = 不限）",
            l.max_total_conns,
            l.max_clients,
            l.max_conns_per_client,
            l.max_pending_per_client,
            l.max_proxies_per_client
        );
    }
}

/// 读自定义 404 页面（`custom404Page`）。空路径 / 读失败都回 `None`。
///
/// 读失败只警告不致命：这个文件只影响"没有代理匹配时给用户看什么"，
/// 不值得让整个服务端起不来（官方的 `getNotFoundPageContent()` 同样是
/// 打一条 warn 后回落）。
fn load_not_found_page(path: &str) -> Option<Arc<Vec<u8>>> {
    let path = path.trim();
    if path.is_empty() {
        return None;
    }
    match std::fs::read(path) {
        Ok(b) => {
            info!("自定义 404 页面已加载：{path}（{} 字节）", b.len());
            Some(Arc::new(b))
        }
        Err(e) => {
            warn!("自定义 404 页面 {path} 读取失败（{e}），将使用内置提示页");
            None
        }
    }
}

/// 当前服务端支持的线协议校验（保持与原 main 的行为一致）。
/// 校验配置里的线协议。
///
/// 服务端**按魔术字自动识别**对端用的是 v1 还是 v2（与官方 frps 的
/// `wire.CheckMagic` 一致），所以 `frp-v1` / `frp-v2` 都能用、且同一端口可以
/// 同时服务两种客户端 —— 这一项对服务端而言只是"别配错"。官方 frps 也是这样：
/// 它的 `transport.wireProtocol` 在接收侧实际上不参与判断。
///
/// 只有 `frpx` 自研协议还没实现，必须显式拒绝（否则用户会以为配了就生效）。
pub fn ensure_protocol(cfg: &ServerConfig) -> Result<()> {
    if cfg.protocol.wire_version().is_none() {
        anyhow::bail!(
            "当前版本服务端尚未实现 FrpX 自研协议，\
             请把 protocol 设为 frp-v1（默认）或 frp-v2"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context as TaskContext, Poll};
    use tokio::io::{AsyncRead, ReadBuf};

    /// `poll_read` 计数包装：验证半截首部等待是 readiness 驱动，不是定时轮询。
    struct PollCountingReader<R> {
        inner: R,
        polls: Arc<AtomicUsize>,
    }

    impl<R: AsyncRead + Unpin> AsyncRead for PollCountingReader<R> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut TaskContext<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            self.polls.fetch_add(1, Ordering::SeqCst);
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    // -----------------------------------------------------------------------
    // Round 28：优雅关闭协调器
    // -----------------------------------------------------------------------

    /// 在途任务结束前 `wait_drained` 不返回；结束之后立刻排空成功。
    #[tokio::test]
    async fn shutdown_drains_inflight_tracked_task_then_returns() {
        let shutdown = Shutdown::new();
        let release = Arc::new(tokio::sync::Notify::new());
        {
            let release = release.clone();
            shutdown.spawn_tracked(async move {
                release.notified().await;
            });
        }
        assert_eq!(shutdown.active(), 1, "spawn_tracked 必须当场计数");
        shutdown.begin();
        assert!(shutdown.is_shutting_down());

        // 在途任务还没结束：宽限时间没到之前不能返回。
        assert!(
            tokio::time::timeout(
                Duration::from_millis(80),
                shutdown.wait_drained(Duration::from_secs(2)),
            )
            .await
            .is_err(),
            "在途任务未结束前 wait_drained 不应返回"
        );

        release.notify_waiters();
        let drained = tokio::time::timeout(
            Duration::from_secs(2),
            shutdown.wait_drained(Duration::from_secs(2)),
        )
        .await
        .expect("任务结束后应很快排空");
        assert!(drained, "任务正常结束后应报告排空成功");
        assert_eq!(shutdown.active(), 0);
    }

    /// 宽限期到仍未结束：`wait_drained` 返回 false，`abort_tracked` 必须真的
    /// abort + join 掉任务并把计数归零（不能只依赖运行时 drop）。
    #[tokio::test]
    async fn shutdown_aborts_stuck_tracked_task_at_deadline() {
        let shutdown = Shutdown::new();
        let dropped = Arc::new(AtomicUsize::new(0));
        {
            let dropped = dropped.clone();
            shutdown.spawn_tracked(async move {
                struct OnDrop(Arc<AtomicUsize>);
                impl Drop for OnDrop {
                    fn drop(&mut self) {
                        self.0.fetch_add(1, Ordering::SeqCst);
                    }
                }
                let _on_drop = OnDrop(dropped);
                std::future::pending::<()>().await;
            });
        }
        shutdown.begin();
        let at = tokio::time::Instant::now();
        let drained = shutdown.wait_drained(Duration::from_millis(120)).await;
        assert!(!drained, "卡住的任务不应被报告为已排空");
        assert!(
            at.elapsed() >= Duration::from_millis(110),
            "wait_drained 必须等满宽限期再判定失败：{:?}",
            at.elapsed()
        );
        assert_eq!(shutdown.active(), 1);
        assert_eq!(dropped.load(Ordering::SeqCst), 0);

        tokio::time::timeout(Duration::from_secs(2), shutdown.abort_tracked())
            .await
            .expect("abort_tracked 不应挂起");
        assert_eq!(shutdown.active(), 0, "abort 后计数必须归零");
        assert_eq!(dropped.load(Ordering::SeqCst), 1, "任务 future 必须被 drop");
    }

    /// 关闭通知发出后才 spawn 的受跟踪任务也要被计入；`wait_drained` 的
    /// 静默窗口不能把刚登记的任务漏掉。
    #[tokio::test]
    async fn shutdown_counts_tasks_spawned_after_begin() {
        let shutdown = Shutdown::new();
        shutdown.begin();
        let release = Arc::new(tokio::sync::Notify::new());
        {
            let release = release.clone();
            shutdown.spawn_tracked(async move {
                release.notified().await;
            });
        }
        assert!(
            tokio::time::timeout(
                Duration::from_millis(80),
                shutdown.wait_drained(Duration::from_secs(2)),
            )
            .await
            .is_err(),
            "begin 之后登记的在途任务也必须等"
        );
        release.notify_waiters();
        assert!(
            tokio::time::timeout(
                Duration::from_secs(2),
                shutdown.wait_drained(Duration::from_secs(2)),
            )
            .await
            .expect("任务结束后应排空"),
            "任务结束后应报告排空成功"
        );
    }

    /// 未安装协调器时 `wait_opt(None)` 必须永远 pending，否则直接调用的
    /// accept 循环测试会被意外提前结束。
    #[tokio::test]
    async fn shutdown_wait_opt_without_coordinator_is_pending() {
        let none: Option<Arc<Shutdown>> = None;
        assert!(
            tokio::time::timeout(Duration::from_millis(50), Shutdown::wait_opt(&none))
                .await
                .is_err()
        );
        let shutdown = Shutdown::new();
        let some = Some(shutdown.clone());
        assert!(
            tokio::time::timeout(Duration::from_millis(50), Shutdown::wait_opt(&some))
                .await
                .is_err()
        );
        shutdown.begin();
        tokio::time::timeout(Duration::from_secs(1), Shutdown::wait_opt(&some))
            .await
            .expect("begin 之后 wait_opt 必须立刻返回");
    }

    /// Round 10：主控制监听的 `accept` 遇到一次瞬时错误（如 EMFILE /
    /// WSAECONNRESET）时，必须退避后继续 accept，而不是让 `serve_on_with`
    /// 返回 Err —— 后者会触发 `StartupTasks::drop`，把全部监听器一起 abort。
    ///
    /// 旧实现是 `accepted.context("accept 失败")?`，一次错误就退出整个服务。
    #[tokio::test]
    async fn main_accept_error_backs_off_and_keeps_accepting() {
        let listener = Arc::new(TcpListener::bind("127.0.0.1:0").await.expect("bind"));
        let addr = listener.local_addr().expect("local_addr");
        let calls = Arc::new(AtomicUsize::new(0));

        let calls2 = calls.clone();
        let listener2 = listener.clone();
        let handle = tokio::spawn(serve_main_accept_loop_with(
            move || {
                let calls2 = calls2.clone();
                let listener2 = listener2.clone();
                async move {
                    let n = calls2.fetch_add(1, Ordering::SeqCst);
                    if n == 0 {
                        // EMFILE 的错误码（Linux 24 / WSAEMFILE 10024 同理），
                        // 这里只用作注入的任意瞬时错误。
                        Err(std::io::Error::from_raw_os_error(24))
                    } else {
                        listener2.accept().await
                    }
                }
            },
            Arc::new(ServerConfig::default()),
            Arc::new(Registry::unlimited()),
            MainPortMux::default(),
            std::future::pending::<()>(),
        ));

        tokio::time::timeout(Duration::from_secs(2), async {
            while calls.load(Ordering::SeqCst) < 2 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("accept 报错后主循环必须继续重试，而不是退出整个监听");

        // 第二次 accept 成功返回后，循环应继续调用第三次 accept。
        let _client = tokio::net::TcpStream::connect(addr)
            .await
            .expect("连接主端口");
        tokio::time::timeout(Duration::from_secs(2), async {
            while calls.load(Ordering::SeqCst) < 3 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("accept 成功后主循环应继续接受后续连接");

        handle.abort();
        let _ = handle.await;
    }

    /// 连续失败时退避必须有界（5ms → 1s），不能无限增长或退化成忙等。
    #[test]
    fn main_accept_backoff_is_bounded() {
        assert_eq!(
            crate::serve::register::accept_backoff(1),
            Duration::from_millis(5)
        );
        assert_eq!(
            crate::serve::register::accept_backoff(2),
            Duration::from_millis(10)
        );
        assert_eq!(
            crate::serve::register::accept_backoff(100),
            Duration::from_secs(1)
        );
    }

    /// Round 15：mux 判据必须与官方 `service.go:221-232` 一致 —— 只有
    /// `bindAddr == proxyBindAddr` 且端口相同（且 vhost 端口确实启用）才复用
    /// 主 listener；否则仍应单独 bind。
    #[test]
    fn vhost_mux_only_when_same_addr_and_port() {
        let base = ServerConfig {
            bind_addr: "127.0.0.1".into(),
            vhost_http_port: Some(18080),
            vhost_https_port: Some(18443),
            ..Default::default()
        };
        assert_eq!(muxed_vhost_ports(&base, 18080), (true, false));
        assert_eq!(muxed_vhost_ports(&base, 18443), (false, true));
        assert_eq!(muxed_vhost_ports(&base, 7000), (false, false));

        // proxyBindAddr 与 bindAddr 不同：即使端口相同也不能 mux（官方判据）。
        let diff = ServerConfig {
            proxy_bind_addr: "0.0.0.0".into(),
            ..base.clone()
        };
        assert_eq!(muxed_vhost_ports(&diff, 18080), (false, false));
        assert_eq!(muxed_vhost_ports(&diff, 18443), (false, false));

        // 显式 0 / None 不算启用：不能拿 0 去匹配（或 bind 到随机端口）。
        let zero = ServerConfig {
            bind_addr: "127.0.0.1".into(),
            vhost_http_port: Some(0),
            vhost_https_port: None,
            ..Default::default()
        };
        assert_eq!(muxed_vhost_ports(&zero, 0), (false, false));
        assert_eq!(
            configured_vhost_ports(&zero),
            [
                (None, vhost::VhostKind::Http),
                (None, vhost::VhostKind::Https),
                (None, vhost::VhostKind::TcpMux),
            ]
        );
    }

    /// Round 15：显式 `0` 的 vhost 端口在 startup 侧必须被过滤掉（不 `bind(:0)`）。
    #[test]
    fn zero_vhost_ports_are_disabled_at_startup() {
        let cfg = ServerConfig {
            vhost_http_port: Some(0),
            vhost_https_port: Some(0),
            tcpmux_http_connect_port: Some(0),
            ..Default::default()
        };
        let ports = configured_vhost_ports(&cfg);
        assert!(ports.iter().all(|(p, _)| p.is_none()), "{ports:?}");
        assert_eq!(muxed_vhost_ports(&cfg, 0), (false, false));
    }

    // -----------------------------------------------------------------------
    // Round 16：bindPort HTTP mux 的首部嗅探（TRACE / 分段方法 / 总 deadline）
    // -----------------------------------------------------------------------

    /// 启用 HTTP mux 的最小 `MainPortMux`：空路由表 ⇒ 任何被正确分流的 HTTP
    /// 请求都应得到 vhost 的 404（或 CONNECT 的 405），而不是被交给 frp 解析器
    /// 后空回复 / 挂住。
    fn http_mux_for(port: u16) -> MainPortMux {
        MainPortMux {
            http: Some(MuxedVhost {
                table: Arc::new(VhostTable::default()),
                port,
                opts: vhost::VhostOpts::new(vhost::VhostKind::Http, false),
            }),
            https: None,
        }
    }

    /// 官方 golib `HTTPMatchFunc` 只比较前 3 字节（`TRA` 覆盖 TRACE、`PRI`
    /// 覆盖 h2c preface）；旧实现匹配完整 `METHOD ` 且漏了 TRACE。
    #[test]
    fn mux_http_classifier_matches_upstream_three_byte_prefixes() {
        for req in [
            "GET / HTTP/1.1\r\n",
            "HEAD / HTTP/1.1\r\n",
            "POST / HTTP/1.1\r\n",
            "PUT /x HTTP/1.1\r\n",
            "DELETE /x HTTP/1.1\r\n",
            "OPTIONS / HTTP/1.1\r\n",
            "PATCH /x HTTP/1.1\r\n",
            "CONNECT example.com:443 HTTP/1.1\r\n",
            "TRACE /trace HTTP/1.1\r\n",
            "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
        ] {
            assert!(looks_like_http_request(req.as_bytes()), "应识别：{req:?}");
        }
        // 只到 3 字节前缀也应识别（dispatch 会先等满 10 字节再调用）。
        for prefix in [
            b"GET".as_slice(),
            b"HEA",
            b"POS",
            b"PUT",
            b"DEL",
            b"CON",
            b"OPT",
            b"TRA",
            b"PAT",
            b"PRI",
        ] {
            assert!(looks_like_http_request(prefix), "{prefix:?}");
        }
        // 非 HTTP 的前缀不能被误判成 HTTP：frp v2 magic / NLink / yamux / TLS。
        for non_http in [
            b"".as_slice(),
            b"GE",
            b"PO",
            b"TR ",
            b"FRP\x00\x02\r\n",
            b"FRPXLNK1",
            &[0x16, 0x03, 0x01],
            &[0x00, 0x00, 0x00],
        ] {
            assert!(!looks_like_http_request(non_http), "{non_http:?}");
        }
    }

    /// Round 16/17：短 `G` 前缀（`GET /`，不足 10 字节）必须遵守**总** deadline。
    ///
    /// Round 16 的旧实现只把单次 `peek` 包在 `timeout_at` 里；已缓冲的 5 字节
    /// 让 `peek` 每次立刻 ready，只能每 2ms 醒来空转。现在 `read_main_head`
    /// 真正消费这 5 字节，然后挂在 socket 就绪上直到总 deadline。
    #[tokio::test]
    async fn mux_read_short_g_prefix_honors_total_timeout() {
        use tokio::io::AsyncWriteExt;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = tokio::spawn(async move {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(b"GET /").await.unwrap();
            // 保持连接打开，不再发送剩余字节。
            tokio::time::sleep(Duration::from_secs(30)).await;
        });
        let (mut stream, _) = listener.accept().await.unwrap();
        let started = std::time::Instant::now();
        let res = tokio::time::timeout(
            Duration::from_millis(600),
            read_main_head(&mut stream, Duration::from_millis(100)),
        )
        .await
        .expect("read_main_head 必须遵守总 deadline（旧实现会一直空转）");
        assert_eq!(
            res.unwrap(),
            b"GET /",
            "总 deadline 到达后应返回已缓冲的首部残片"
        );
        assert!(
            started.elapsed() < Duration::from_millis(600),
            "100ms 的总 deadline 不能被拖长：实际 {:?}",
            started.elapsed()
        );
        client.abort();
    }

    /// Round 17：客户端写 `GET /` 后关闭 —— `read` 消费完 5 字节后会立刻读到
    /// FIN（`Ok(0)`），不必像 `peek` 那样等到总 deadline。EOF 必须尽早关连接。
    #[tokio::test]
    async fn mux_read_short_g_prefix_with_eof_returns_promptly() {
        use tokio::io::AsyncWriteExt;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = tokio::spawn(async move {
            let mut s = TcpStream::connect(addr).await.unwrap();
            s.write_all(b"GET /").await.unwrap();
            s.shutdown().await.unwrap();
            drop(s);
        });
        let (mut stream, _) = listener.accept().await.unwrap();
        let started = std::time::Instant::now();
        let res = tokio::time::timeout(
            Duration::from_millis(600),
            read_main_head(&mut stream, Duration::from_millis(500)),
        )
        .await
        .expect("客户端写 5 字节并关闭后必须返回，不能挂住");
        assert_eq!(res.unwrap(), b"GET /");
        assert!(
            started.elapsed() < Duration::from_millis(300),
            "EOF 应立即返回，不应等满 500ms 总 deadline：实际 {:?}",
            started.elapsed()
        );
        let _ = client.await;
    }

    /// Round 16/17：方法前缀跨 TCP 分段（`P` + `OST`、`T` + `RACE`、`PRI` + h2c
    /// 其余部分……）时，必须等够 10 字节再判定，不能拿首段的一两个字节去匹配
    /// 完整方法串。
    #[tokio::test]
    async fn mux_read_head_waits_for_split_three_byte_method_prefix() {
        use tokio::io::AsyncWriteExt;
        let cases: Vec<(Vec<u8>, Vec<u8>)> = vec![
            (
                b"P".to_vec(),
                b"OST /split HTTP/1.1\r\nHost: split.test\r\n\r\n".to_vec(),
            ),
            (
                b"PO".to_vec(),
                b"ST /split2 HTTP/1.1\r\nHost: split.test\r\n\r\n".to_vec(),
            ),
            (
                b"HE".to_vec(),
                b"AD /head HTTP/1.1\r\nHost: head.test\r\n\r\n".to_vec(),
            ),
            (
                b"OPT".to_vec(),
                b"IONS /opt HTTP/1.1\r\nHost: opt.test\r\n\r\n".to_vec(),
            ),
            (
                b"PU".to_vec(),
                b"T /put HTTP/1.1\r\nHost: put.test\r\n\r\n".to_vec(),
            ),
            (
                b"PA".to_vec(),
                b"TCH /patch HTTP/1.1\r\nHost: patch.test\r\n\r\n".to_vec(),
            ),
            (
                b"DEL".to_vec(),
                b"ETE /del HTTP/1.1\r\nHost: del.test\r\n\r\n".to_vec(),
            ),
            (
                b"CON".to_vec(),
                b"NECT con.test:443 HTTP/1.1\r\nHost: con.test:443\r\n\r\n".to_vec(),
            ),
            (
                b"T".to_vec(),
                b"RACE /trace HTTP/1.1\r\nHost: trace.test\r\n\r\n".to_vec(),
            ),
            (b"PRI".to_vec(), b" * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec()),
        ];
        for (first, rest) in cases {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let client = tokio::spawn(async move {
                let mut s = TcpStream::connect(addr).await.unwrap();
                s.write_all(&first).await.unwrap();
                // 强制首段单独成包，留给 read_main_head 一个 < 3 / < 10 字节的窗口。
                tokio::time::sleep(Duration::from_millis(30)).await;
                s.write_all(&rest).await.unwrap();
                tokio::time::sleep(Duration::from_millis(100)).await;
            });
            let (mut stream, _) = listener.accept().await.unwrap();
            let head = tokio::time::timeout(
                Duration::from_secs(2),
                read_main_head(&mut stream, Duration::from_secs(2)),
            )
            .await
            .expect("等分段首部超时")
            .unwrap();
            assert!(
                head.len() >= MUX_HEAD_NEED,
                "必须等够 {MUX_HEAD_NEED} 字节再判定，实际只拿到 {:?}",
                String::from_utf8_lossy(&head)
            );
            assert!(
                looks_like_http_request(&head),
                "分段方法应被识别为 HTTP，实际 head = {:?}",
                String::from_utf8_lossy(&head)
            );
            client.abort();
        }
    }

    /// Round 17：被 `read_main_head` 消费的前缀必须经 [`PrefixedStream`]
    /// 原样回放，不能丢字节、不能重复。
    #[tokio::test]
    async fn mux_read_head_prefix_is_replayed_without_losing_bytes() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut client, mut server) = tokio::io::duplex(64);
        client.write_all(b"ABCDEFGHIJKLMNOPQRST").await.unwrap();
        let head = read_main_head(&mut server, Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(head, b"ABCDEFGHIJ");
        let mut replay = PrefixedStream::new(head, server);
        // 下游看到的是完整字节流：先是回放的前缀，再是 socket 里剩余的数据。
        let mut all = [0u8; 20];
        replay.read_exact(&mut all).await.unwrap();
        assert_eq!(&all[..10], b"ABCDEFGHIJ", "回放的前缀不能丢/不能变");
        assert_eq!(&all[10..], b"KLMNOPQRST", "前缀之后的字节不能被读丢");
    }

    /// Round 17：半截首部（1–9 字节）必须由 socket 就绪唤醒，不能每 2ms 轮询。
    /// 用计数的 `AsyncRead` 包住 `duplex`：对端 80ms 后才补齐剩余 9 字节，
    /// 新实现只应 `poll_read` 两三次；旧的 2ms 循环会 poll 约 40 次。
    #[tokio::test]
    async fn mux_read_head_polls_on_readiness_not_2ms_timer() {
        use tokio::io::AsyncWriteExt;
        let (mut client, server) = tokio::io::duplex(64);
        let polls = Arc::new(AtomicUsize::new(0));
        let mut reader = PollCountingReader {
            inner: server,
            polls: polls.clone(),
        };
        let task = tokio::spawn(async move {
            let head = read_main_head(&mut reader, Duration::from_secs(2))
                .await
                .unwrap();
            (head, polls)
        });
        client.write_all(b"A").await.unwrap();
        tokio::time::sleep(Duration::from_millis(80)).await;
        client.write_all(b"BCDEFGHIJ").await.unwrap();
        let (head, polls) = task.await.unwrap();
        assert_eq!(head, b"ABCDEFGHIJ");
        let n = polls.load(Ordering::SeqCst);
        assert!(
            n <= 4,
            "1 字节半截首部不应每 2ms 轮询：80ms 内只应 poll_read {n} 次"
        );
    }

    /// Round 17：逐字节慢速滴流不能不断“续命”—— 所有 `read` 必须共享一个总
    /// deadline。150ms 内只收到 3–4 字节时应按 deadline 返回残片，而不是等凑满
    /// 10 字节（那需要 >400ms）。
    #[tokio::test]
    async fn mux_read_head_total_deadline_bounds_slow_trickle() {
        use tokio::io::AsyncWriteExt;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = tokio::spawn(async move {
            let mut s = TcpStream::connect(addr).await.unwrap();
            for b in b"GET / HTTP" {
                if s.write_all(&[*b]).await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(45)).await;
            }
            tokio::time::sleep(Duration::from_secs(10)).await;
        });
        let (mut stream, _) = listener.accept().await.unwrap();
        let started = std::time::Instant::now();
        let head = tokio::time::timeout(
            Duration::from_secs(2),
            read_main_head(&mut stream, Duration::from_millis(150)),
        )
        .await
        .expect("总 deadline 必须生效，滴流不能拖住")
        .unwrap();
        let elapsed = started.elapsed();
        assert!(
            head.len() < MUX_HEAD_NEED,
            "150ms 内应还没凑满 10 字节：{head:?}"
        );
        assert!(
            elapsed < Duration::from_millis(800),
            "总 deadline 150ms 不能被逐字节到达不断续命：实际 {elapsed:?}"
        );
        assert!(
            elapsed >= Duration::from_millis(100),
            "应至少等到接近总 deadline：实际 {elapsed:?}"
        );
        client.abort();
    }

    async fn mux_probe(port: u16, parts: &[&[u8]]) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut s = TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("连接共享端口");
        for (i, part) in parts.iter().enumerate() {
            s.write_all(part).await.expect("写请求");
            if i + 1 < parts.len() {
                // 强制分段：旧实现会在第一段只有 1–2 字节时误分流到 frp。
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
        }
        let mut out = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut out))
            .await
            .expect("等 HTTP 响应超时（请求可能被误分流到 frp 解析器）")
            .expect("读响应失败");
        String::from_utf8_lossy(&out).to_string()
    }

    /// Round 16 e2e（真实 TCP + 生产 `serve_main_accept_loop_with` 分流）：
    /// 完整 TRACE、首段被切开的 POST/HEAD/OPTIONS/PUT/PATCH/DELETE/CONNECT/
    /// TRACE 都必须进入 HTTP vhost，而不是 frp 解析器。
    ///
    /// 空路由表下，普通 HTTP 方法回 vhost 的 404；CONNECT 回 405。
    /// h2c preface 的 mux 分流见 `mux_dispatch_routes_h2c_preface_to_h2c_vhost`。
    #[tokio::test]
    async fn mux_dispatch_routes_trace_split_methods_and_split_h2c() {
        let listener = Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap());
        let port = listener.local_addr().unwrap().port();
        let cfg = Arc::new(ServerConfig {
            bind_addr: "127.0.0.1".into(),
            bind_port: Some(port),
            vhost_http_port: Some(port),
            ..Default::default()
        });
        let listener2 = listener.clone();
        let handle = tokio::spawn(serve_main_accept_loop_with(
            move || {
                let listener = listener2.clone();
                async move { listener.accept().await }
            },
            cfg,
            Arc::new(Registry::unlimited()),
            http_mux_for(port),
            std::future::pending::<()>(),
        ));

        let cases: Vec<(Vec<&'static [u8]>, &'static str)> = vec![
            // 完整 GET 仍是 vhost 的 404（旧行为不能回退）。
            (
                vec![b"GET /get HTTP/1.1\r\nHost: get.test\r\nConnection: close\r\n\r\n"],
                "HTTP/1.1 404",
            ),
            // 完整 TRACE：旧 `METHODS` 列表漏了它，会落到 frp 解析器（空回复）。
            (
                vec![
                    b"TRACE /trace HTTP/1.1\r\nHost: trace.test\r\nConnection: close\r\n\r\n",
                ],
                "HTTP/1.1 404",
            ),
            (
                vec![
                    b"P",
                    b"OST /split HTTP/1.1\r\nHost: split.test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                ],
                "HTTP/1.1 404",
            ),
            (
                vec![
                    b"HE",
                    b"AD /head HTTP/1.1\r\nHost: head.test\r\nConnection: close\r\n\r\n",
                ],
                "HTTP/1.1 404",
            ),
            (
                vec![
                    b"OPT",
                    b"IONS /opt HTTP/1.1\r\nHost: opt.test\r\nConnection: close\r\n\r\n",
                ],
                "HTTP/1.1 404",
            ),
            (
                vec![
                    b"PU",
                    b"T /put HTTP/1.1\r\nHost: put.test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                ],
                "HTTP/1.1 404",
            ),
            (
                vec![
                    b"PA",
                    b"TCH /patch HTTP/1.1\r\nHost: patch.test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                ],
                "HTTP/1.1 404",
            ),
            (
                vec![
                    b"DEL",
                    b"ETE /del HTTP/1.1\r\nHost: del.test\r\nConnection: close\r\n\r\n",
                ],
                "HTTP/1.1 404",
            ),
            (
                vec![
                    b"T",
                    b"RACE /split-trace HTTP/1.1\r\nHost: trace2.test\r\nConnection: close\r\n\r\n",
                ],
                "HTTP/1.1 404",
            ),
            // CONNECT 是 authority-form；空路由表下 vhost 回 405。
            (
                vec![
                    b"CON",
                    b"NECT con.test:443 HTTP/1.1\r\nHost: con.test:443\r\n\r\n",
                ],
                "HTTP/1.1 405",
            ),
        ];
        for (parts, expected) in cases.iter() {
            let resp = mux_probe(port, parts).await;
            assert!(
                resp.starts_with(expected),
                "请求分段 {:?} 应得到 {expected}（进入 HTTP vhost），实际：{resp:?}",
                parts
                    .iter()
                    .map(|p| String::from_utf8_lossy(p).to_string())
                    .collect::<Vec<_>>()
            );
        }
        handle.abort();
        let _ = handle.await;
    }

    /// Round 28：主端口 mux 收到 h2c preface（`PRI ...`）时必须把它分到 HTTP
    /// vhost，由 `vhost::h2c` 完成 h2 握手并返回 h2 404（空路由表）。
    ///
    /// mux 的 `read_main_head_for_ws` 会先读走至少 10 字节再经
    /// `PrefixedStream` 回放；这里用真实 h2 客户端验证"读走的前缀回放后
    /// 仍是合法 h2 连接"。
    #[tokio::test]
    async fn mux_dispatch_routes_h2c_preface_to_h2c_vhost() {
        let listener = Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap());
        let port = listener.local_addr().unwrap().port();
        let cfg = Arc::new(ServerConfig {
            bind_addr: "127.0.0.1".into(),
            bind_port: Some(port),
            vhost_http_port: Some(port),
            ..Default::default()
        });
        let listener2 = listener.clone();
        let handle = tokio::spawn(serve_main_accept_loop_with(
            move || {
                let listener = listener2.clone();
                async move { listener.accept().await }
            },
            cfg,
            Arc::new(Registry::unlimited()),
            http_mux_for(port),
            std::future::pending::<()>(),
        ));

        let stream = TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("连接共享端口");
        stream.set_nodelay(true).ok();
        let (mut send_req, conn) =
            tokio::time::timeout(Duration::from_secs(5), h2::client::handshake(stream))
                .await
                .expect("h2 握手超时（preface 可能被误分流到 frp 解析器）")
                .expect("主端口 mux 应把 preface 交给 h2c vhost");
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = http::Request::builder()
            .method(http::Method::GET)
            .uri("http://mux.example.com/")
            .body(())
            .unwrap();
        let (resp_fut, _send) = send_req.send_request(req, true).unwrap();
        let resp = tokio::time::timeout(Duration::from_secs(5), resp_fut)
            .await
            .expect("等待 h2 响应超时")
            .expect("h2 响应失败");
        assert_eq!(
            resp.status(),
            http::StatusCode::NOT_FOUND,
            "空路由表下 h2c 请求应回 h2 404"
        );

        handle.abort();
        let _ = handle.await;
    }

    /// 主端口分类读取上限必须覆盖配置的 WebSocket 与 HTTP Upgrade 请求行
    /// `GET {path}` 及其后的空格分隔符；默认路径保持官方 10 字节基线，
    /// 比默认更长的自定义 path 必须多读，短 path 不能缩短基线（否则 3 字节
    /// HTTP 方法分段会误判）。注意这是**上限**，普通 HTTP 会提前停止读取。
    #[test]
    fn mux_head_need_accounts_for_configured_upgrade_paths() {
        let default_ws = ServerConfig::default().websocket.request_prefix();
        let default_http = ServerConfig::default().http_upgrade.request_prefix();
        assert_eq!(default_ws, super::super::conn::WS_PREFIX);
        assert_eq!(default_http, b"GET /~!frp-upgrade");
        assert_eq!(
            mux_head_need(&default_ws, &default_http),
            "GET /~!frp-upgrade".len() + 1,
            "默认 HTTP Upgrade 路径比 WS 长，且以 WS 默认路径为前缀，必须读满 19 字节"
        );

        for path in ["/w", "/a", "/"] {
            let ws = frpx_common::ws::WebSocketConfig {
                path: path.into(),
                ..Default::default()
            }
            .request_prefix();
            let http = frpx_common::http_upgrade::HttpUpgradeConfig {
                path: path.into(),
                ..Default::default()
            }
            .request_prefix();
            assert_eq!(
                mux_head_need(&ws, &http),
                MUX_HEAD_NEED,
                "两条短路径（{path:?}）不能把基线降到 10 以下"
            );
        }
        for path in ["/custom", "/custom/ws/path", "/~!frp/custom"] {
            let ws = frpx_common::ws::WebSocketConfig {
                path: path.into(),
                ..Default::default()
            }
            .request_prefix();
            let expected = ("GET ".len() + path.len() + 1)
                .max(default_http.len() + 1)
                .max(MUX_HEAD_NEED);
            assert_eq!(
                mux_head_need(&ws, &default_http),
                expected,
                "WebSocket 长路径 {path:?} 的上限必须包含完整请求行前缀、分隔符与 HTTP Upgrade 默认路径"
            );
        }
        for path in ["/custom", "/custom/http/upgrade/path"] {
            let http = frpx_common::http_upgrade::HttpUpgradeConfig {
                path: path.into(),
                ..Default::default()
            }
            .request_prefix();
            let expected = ("GET ".len() + path.len() + 1)
                .max(default_ws.len() + 1)
                .max(MUX_HEAD_NEED);
            assert_eq!(
                mux_head_need(&default_ws, &http),
                expected,
                "HTTP Upgrade 自定义路径 {path:?} 的上限必须包含完整请求行前缀与分隔符"
            );
        }
    }

    /// x06-mux 回归用：58 字节的合法 WebSocket path（`GET ` 后共 62 字节），
    /// 比最短的普通 `GET /x` 请求（52 字节）还长。旧实现按 path 长度无条件
    /// 读满，普通 HTTP 会被拖到 10 秒超时后直接断开。
    const LONG_WS_PATH: &str = "/custom/websocket/endpoint/that/is/quite/long/for/mux/test";

    /// Round 21 e2e：主端口开着 HTTP vhost mux 时，WebSocket 升级请求不能被
    /// 误分流到 HTTP vhost。默认路径（`/~!frp`）与自定义 path 都要能完成 101
    /// 握手；自定义 path 必须按服务端配置识别，且普通 HTTP 请求仍回 vhost 404。
    #[tokio::test]
    async fn mux_dispatch_upgrades_default_and_custom_websocket_paths() {
        for path in [
            None,
            Some("/w"),
            Some("/custom"),
            Some("/custom/ws/path"),
            Some(LONG_WS_PATH),
        ] {
            let listener = Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap());
            let port = listener.local_addr().unwrap().port();
            let cfg = Arc::new(ServerConfig {
                bind_addr: "127.0.0.1".into(),
                bind_port: Some(port),
                vhost_http_port: Some(port),
                tcp_mux: false,
                websocket: frpx_common::ws::WebSocketConfig {
                    path: path.unwrap_or_default().into(),
                    ..Default::default()
                },
                ..Default::default()
            });
            let listener2 = listener.clone();
            let handle = tokio::spawn(serve_main_accept_loop_with(
                move || {
                    let listener = listener2.clone();
                    async move { listener.accept().await }
                },
                cfg,
                Arc::new(Registry::unlimited()),
                http_mux_for(port),
                std::future::pending::<()>(),
            ));

            let effective_path = path.unwrap_or(frpx_common::ws::FRP_WS_PATH);
            let tcp = TcpStream::connect(("127.0.0.1", port))
                .await
                .expect("连接共享主端口");
            let ws = tokio::time::timeout(
                Duration::from_secs(3),
                frpx_common::ws::connect(tcp, "127.0.0.1", effective_path, &[]),
            )
            .await
            .unwrap_or_else(|_| panic!("path={effective_path:?}: WebSocket 升级超时"))
            .unwrap_or_else(|e| {
                panic!(
                    "path={effective_path:?}: 自定义 WebSocket 路径未命中嗅探，\
                     握手失败（可能被分流到 HTTP vhost）：{e:#}"
                )
            });
            drop(ws);

            // 同一配置下普通 HTTP 请求必须仍然进入 HTTP vhost（空路由表 ⇒ 404）。
            let resp = mux_probe(
                port,
                &[b"GET /get HTTP/1.1\r\nHost: get.test\r\nConnection: close\r\n\r\n"],
            )
            .await;
            assert!(
                resp.starts_with("HTTP/1.1 404"),
                "path={effective_path:?}: 普通 HTTP 请求不应被 WS 嗅探误伤，实际：{resp:?}"
            );

            handle.abort();
            let _ = handle.await;
        }
    }

    /// x06-mux e2e：自定义 WebSocket path 只能在**路径分隔符**处命中 ——
    /// `path="/w"` 时 `GET /w/child`、`GET /w?x` 必须进 HTTP vhost（不能 400）；
    /// 长 path 下普通短请求也不能等满 10 秒超时，必须立即得到 HTTP 404。
    #[tokio::test]
    async fn mux_dispatch_delimits_custom_ws_path_and_does_not_stall_http() {
        let cases = [
            (
                "/w",
                "GET /w/child HTTP/1.1\r\nHost: w.test\r\nConnection: close\r\n\r\n",
                "短 path 不能吞掉 /w/child",
            ),
            (
                "/w",
                "GET /w?x=1 HTTP/1.1\r\nHost: w.test\r\nConnection: close\r\n\r\n",
                "短 path 不能吞掉 /w?x",
            ),
            (
                LONG_WS_PATH,
                "GET /x HTTP/1.1\r\nHost: x.test\r\nConnection: close\r\n\r\n",
                "52 字节普通 HTTP 不能被 62 字节 WS 前缀拖到超时",
            ),
            (
                LONG_WS_PATH,
                "GET /custom/websocket/endpoint/that/is/quite/long/for/mux/test/child HTTP/1.1\r\nHost: x.test\r\nConnection: close\r\n\r\n",
                "长 path 的 /child 普通 HTTP 不能被吞",
            ),
        ];
        for (ws_path, request, why) in cases {
            let listener = Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap());
            let port = listener.local_addr().unwrap().port();
            let cfg = Arc::new(ServerConfig {
                bind_addr: "127.0.0.1".into(),
                bind_port: Some(port),
                vhost_http_port: Some(port),
                tcp_mux: false,
                websocket: frpx_common::ws::WebSocketConfig {
                    path: ws_path.into(),
                    ..Default::default()
                },
                ..Default::default()
            });
            let listener2 = listener.clone();
            let handle = tokio::spawn(serve_main_accept_loop_with(
                move || {
                    let listener = listener2.clone();
                    async move { listener.accept().await }
                },
                cfg,
                Arc::new(Registry::unlimited()),
                http_mux_for(port),
                std::future::pending::<()>(),
            ));

            let started = std::time::Instant::now();
            let resp = mux_probe(port, &[request.as_bytes()]).await;
            assert!(
                resp.starts_with("HTTP/1.1 404"),
                "{why}: 应进入 HTTP vhost 回 404（不能是 WebSocket 的 400 或空回复），\
                 ws_path={ws_path:?}，实际：{resp:?}"
            );
            assert!(
                started.elapsed() < Duration::from_secs(2),
                "{why}: 普通 HTTP 不应等满长 WS path 的读取上限；实际耗时 {:?}",
                started.elapsed()
            );

            handle.abort();
            let _ = handle.await;
        }
    }

    async fn short_g_connection_closes(close_client_after_write: bool) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let cfg = Arc::new(ServerConfig {
            bind_addr: "127.0.0.1".into(),
            bind_port: Some(addr.port()),
            vhost_http_port: Some(addr.port()),
            ..Default::default()
        });
        let server = tokio::spawn(async move {
            let (stream, peer) = listener.accept().await.unwrap();
            dispatch_main_conn_with_timeout(
                stream,
                peer,
                cfg,
                Arc::new(Registry::unlimited()),
                http_mux_for(addr.port()),
                Duration::from_millis(400),
            )
            .await
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(b"GET /").await.unwrap();
        if close_client_after_write {
            client.shutdown().await.unwrap();
        }
        let started = std::time::Instant::now();
        let mut buf = [0u8; 64];
        let read = tokio::time::timeout(Duration::from_secs(2), client.read(&mut buf))
            .await
            .expect("短 G 前缀连接必须在总 deadline 后被关闭（旧实现会无限空转）");
        match read {
            Ok(0) => {}
            // Windows：服务端关闭时还有未读的 5 字节缓冲，内核会发 RST，
            // 客户端读到 WSAECONNRESET；同样是「服务端已关闭」。
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
            other => panic!(
                "首部不足时服务端应直接关连接（EOF 或 RST），不能给 `GET /` 残片写响应或交给 HTTP vhost 等 60s：{other:?}"
            ),
        }
        let elapsed = started.elapsed();
        if close_client_after_write {
            assert!(
                elapsed < Duration::from_millis(250),
                "EOF 应立即感知并关闭，不能等满 400ms deadline：实际 {elapsed:?}"
            );
        } else {
            assert!(
                elapsed >= Duration::from_millis(250),
                "对端保持打开时应等总 deadline（400ms）再关闭，实际 {elapsed:?}"
            );
        }
        let res = tokio::time::timeout(Duration::from_secs(1), server)
            .await
            .expect("dispatch 应按总 deadline 返回")
            .expect("dispatch task join 失败");
        assert!(res.is_ok(), "超时/EOF 关连接应返回 Ok：{res:?}");
    }

    /// Round 16/17 e2e：短 `G` 前缀（`GET /`）+ 对端保持打开 / 对端关闭（EOF）。
    /// 保持打开时等总 deadline 后关闭；已关闭时 `read` 消费完 5 字节立刻看到
    /// FIN，必须马上关，不能像旧 `peek` 那样白等到 deadline。
    #[tokio::test]
    async fn mux_dispatch_closes_short_g_prefix_on_timeout_and_eof() {
        short_g_connection_closes(false).await;
        short_g_connection_closes(true).await;
    }

    // -----------------------------------------------------------------------
    // Round 21：`--check`（preflight）必须与启动同口径校验 metricsServer.tls
    // -----------------------------------------------------------------------

    fn metrics_tls_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("frpx-metrics-tls-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// 写一对 rcgen 自签证书，返回 `(cert, key)` 路径。
    fn write_valid_metrics_tls(dir: &std::path::Path) -> (String, String) {
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert_path = dir.join("metrics-cert.pem");
        let key_path = dir.join("metrics-key.pem");
        std::fs::write(&cert_path, cert.cert.pem()).unwrap();
        std::fs::write(&key_path, cert.key_pair.serialize_pem()).unwrap();
        (
            cert_path.to_string_lossy().into_owned(),
            key_path.to_string_lossy().into_owned(),
        )
    }

    fn metrics_cfg(port: u16, cert: &str, key: &str) -> ServerConfig {
        ServerConfig {
            bind_addr: "127.0.0.1".into(),
            metrics_server: frpx_common::config::MetricsServerConfig {
                port,
                tls: WebTlsConfig {
                    present: true,
                    cert_file: cert.into(),
                    key_file: key.into(),
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        }
    }

    /// Round 21 回归：`--check` 走 `preflight`，缺失 / 非 PEM 的 metricsServer
    /// 证书必须在这里报错，不能等启动 bind 控制端口之后才失败。
    #[test]
    fn preflight_rejects_missing_or_malformed_metrics_tls() {
        let dir = metrics_tls_dir("reject");
        let (good_cert, good_key) = write_valid_metrics_tls(&dir);
        let bad_cert = dir.join("bad-cert.pem");
        let bad_key = dir.join("bad-key.pem");
        std::fs::write(&bad_cert, "not a pem").unwrap();
        std::fs::write(&bad_key, "not a pem").unwrap();
        let bad_cert = bad_cert.to_string_lossy().into_owned();
        let bad_key = bad_key.to_string_lossy().into_owned();
        let missing_cert = dir.join("missing-cert.pem").to_string_lossy().into_owned();
        let missing_key = dir.join("missing-key.pem").to_string_lossy().into_owned();

        let cases = [
            (
                "cert 与 key 都缺失",
                missing_cert.clone(),
                missing_key.clone(),
            ),
            ("只缺 cert", missing_cert.clone(), good_key.clone()),
            ("只缺 key", good_cert.clone(), missing_key.clone()),
            ("cert 非 PEM", bad_cert.clone(), good_key.clone()),
            ("key 非 PEM", good_cert.clone(), bad_key.clone()),
            ("cert 与 key 都非 PEM", bad_cert.clone(), bad_key.clone()),
        ];
        for (name, cert, key) in cases {
            let cfg = metrics_cfg(18443, &cert, &key);
            let err = preflight(&cfg).expect_err(name);
            let msg = format!("{err:#}");
            assert!(
                msg.contains("加载 metricsServer HTTPS 证书失败"),
                "{name}: 错误文案应说明 metricsServer HTTPS 证书加载失败，实际：{msg}"
            );
            assert!(
                msg.contains(&cert) && msg.contains(&key),
                "{name}: 错误文案应带上出错的 cert/key 路径，实际：{msg}"
            );
        }
    }

    /// Round 21 回归：合法自签 metrics 证书必须通过 `preflight`，并且真的能被
    /// 启动路径的同一加载器构造成 HTTPS acceptor（不是只检查文件存在）。
    #[test]
    fn preflight_accepts_valid_metrics_tls() {
        let dir = metrics_tls_dir("valid");
        let (cert, key) = write_valid_metrics_tls(&dir);
        let cfg = metrics_cfg(18443, &cert, &key);
        preflight(&cfg).expect("合法 metricsServer TLS 应通过 --check");
        let acceptor =
            https_tls_acceptor(&cfg.metrics_server.tls, "加载 metricsServer HTTPS 证书失败")
                .expect("合法证书应能装载");
        assert!(
            acceptor.is_some(),
            "配置了 cert/key 时启动路径应得到 HTTPS acceptor"
        );
    }

    /// Round 21：metricsServer 禁用（port = 0）时启动路径根本不加载 TLS，
    /// `--check` 也不应因为一段未启用的坏证书而误报（与启动同口径）。
    #[test]
    fn preflight_skips_metrics_tls_when_server_disabled() {
        let dir = metrics_tls_dir("disabled");
        let bad = dir.join("bad.pem");
        std::fs::write(&bad, "not a pem").unwrap();
        let bad = bad.to_string_lossy().into_owned();
        let cfg = metrics_cfg(0, &bad, &bad);
        preflight(&cfg).expect("metricsServer.port = 0 时不加载 TLS，--check 应与启动一致地放行");
    }

    /// 共享加载函数不得改变 webServer.tls 的既有错误文案（控制组：坏的面板
    /// 证书仍须在预检被拒绝）。
    #[test]
    fn preflight_still_rejects_malformed_web_tls() {
        let dir = metrics_tls_dir("web");
        let bad = dir.join("bad.pem");
        std::fs::write(&bad, "not a pem").unwrap();
        let bad = bad.to_string_lossy().into_owned();
        let cfg = ServerConfig {
            bind_addr: "127.0.0.1".into(),
            web_server: frpx_common::config::WebServerConfig {
                port: 18443,
                tls: WebTlsConfig {
                    present: true,
                    cert_file: bad.clone(),
                    key_file: bad.clone(),
                    ..Default::default()
                },
                ..Default::default()
            },
            ..Default::default()
        };
        let err = preflight(&cfg).expect_err("坏的面板证书必须被 --check 拒绝");
        let msg = format!("{err:#}");
        assert!(msg.contains("加载面板 HTTPS 证书失败"), "实际：{msg}");
    }

    /// Round 21 回归：同一条坏 metricsServer 证书，`--check`（preflight）与真实
    /// 启动（serve_on）必须返回完全相同的错误 —— 这正是原先缺失的「启动同口径」。
    #[tokio::test]
    async fn metrics_tls_preflight_error_matches_startup() {
        let dir = metrics_tls_dir("parity");
        let bad_cert = dir.join("bad-cert.pem");
        let bad_key = dir.join("bad-key.pem");
        std::fs::write(&bad_cert, "not a pem").unwrap();
        std::fs::write(&bad_key, "not a pem").unwrap();
        let cfg = metrics_cfg(
            18443,
            &bad_cert.to_string_lossy(),
            &bad_key.to_string_lossy(),
        );

        let check_err = preflight(&cfg).expect_err("--check 必须拒绝坏 metrics 证书");
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let startup_err = tokio::time::timeout(
            Duration::from_secs(5),
            serve_on(listener, Arc::new(cfg), Arc::new(Registry::unlimited())),
        )
        .await
        .expect("坏 metrics 证书时启动必须立即失败，而不是挂起")
        .expect_err("启动同样必须因 metricsServer HTTPS 证书失败而退出");

        let check_msg = format!("{check_err:#}");
        let startup_msg = format!("{startup_err:#}");
        assert!(
            check_msg.contains("加载 metricsServer HTTPS 证书失败"),
            "预检错误文案应点明 metricsServer HTTPS 证书：{check_msg}"
        );
        assert_eq!(
            check_msg, startup_msg,
            "预检与启动必须对同一份坏证书给出同一条错误"
        );
    }

    // -----------------------------------------------------------------------
    // Round 21：`--check`（preflight）必须与启动同口径校验 VirtualNet
    // -----------------------------------------------------------------------

    fn vnet_cfg(subnet: &str, gateway: &str, mtu: u32) -> ServerConfig {
        ServerConfig {
            bind_addr: "127.0.0.1".into(),
            vnet_port: Some(17020),
            vnet: frpx_common::vnet::VirtualNetConfig {
                subnet: subnet.into(),
                gateway: gateway.into(),
                mtu,
                ..Default::default()
            },
            ..Default::default()
        }
    }

    /// Round 21 回归：`VnetHub::from_config`（真正启动）拒绝的 `[vnet]` 配置，
    /// `--check`（`preflight`）必须同样拒绝，并给出完全相同的错误。原先
    /// preflight 根本不调用 `[vnet]` 校验：缺 subnet / 网关不在网段都拿绿灯，
    /// 启动却在 bind 控制端口之后 exit 1。
    #[cfg(feature = "vnet")]
    #[tokio::test]
    async fn vnet_preflight_error_matches_startup() {
        let cases = [
            ("缺 [vnet] subnet", String::new(), String::new(), 1400),
            ("subnet 非法", "not-a-subnet".into(), String::new(), 1400),
            ("subnet 太小", "100.64.0.0/31".into(), String::new(), 1400),
            (
                "gateway 非法",
                "100.64.0.0/24".into(),
                "not-an-ip".into(),
                1400,
            ),
            (
                "gateway 不在网段",
                "100.64.0.0/24".into(),
                "192.168.1.1".into(),
                1400,
            ),
            ("mtu 太小", "100.64.0.0/24".into(), String::new(), 575),
            ("mtu 太大", "100.64.0.0/24".into(), String::new(), 65536),
        ];
        for (name, subnet, gateway, mtu) in cases {
            let cfg = vnet_cfg(&subnet, &gateway, mtu);
            let check_err = preflight(&cfg).expect_err(name);
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let startup_err = tokio::time::timeout(
                Duration::from_secs(5),
                serve_on(listener, Arc::new(cfg), Arc::new(Registry::unlimited())),
            )
            .await
            .unwrap_or_else(|_| panic!("{name}: 坏 vnet 配置时启动必须立即失败，而不是挂起"))
            .expect_err(name);
            assert_eq!(
                format!("{check_err:#}"),
                format!("{startup_err:#}"),
                "{name}: --check 与启动必须给出同一条错误"
            );
        }
    }

    /// Round 21：合法 `[vnet]`（含默认网关与带前缀的网关写法）必须能通过
    /// `--check`，并且启动路径的同一个构造函数也接受它。
    #[cfg(feature = "vnet")]
    #[test]
    fn preflight_accepts_valid_vnet_config() {
        for (subnet, gateway) in [
            ("100.64.0.0/24", ""),
            ("100.64.0.0/24", "100.64.0.1"),
            (" 100.64.0.0/24 ", " 100.64.0.1/24 "),
        ] {
            let cfg = vnet_cfg(subnet, gateway, 1400);
            preflight(&cfg).unwrap_or_else(|e| panic!("合法 vnet 配置应通过 --check: {e:#}"));
            crate::vnet::VnetHub::from_config(&cfg).expect("合法 vnet 配置应能构造 hub");
        }

        // 网关也可以显式落在网段内的非 .1 地址。
        let cfg = vnet_cfg("10.10.0.0/24", "10.10.0.254", 1300);
        preflight(&cfg).expect("网段内的合法 gateway 应通过 --check");
    }

    /// 没有启用 vnet 端口时，启动完全不读 `[vnet]`；`--check` 也不能因为
    /// 一段未启用的坏 `[vnet]` 误报。`[vnet] serverPort` 别名会启用 vnet，
    /// 校验必须跟上；`vnet_port = 0` 与启动一致，等价于未启用。
    #[cfg(feature = "vnet")]
    #[test]
    fn preflight_skips_vnet_validation_when_disabled() {
        let mut cfg = vnet_cfg("not-a-subnet", "192.168.1.1", 0);
        cfg.vnet_port = None;
        cfg.vnet.server_port = 0;
        preflight(&cfg).expect("未启用 vnet 时坏 [vnet] 不应拦住 --check");

        cfg.vnet.server_port = 17021;
        let err =
            preflight(&cfg).expect_err("serverPort 启用了 vnet，坏 subnet 必须被 --check 拒绝");
        // 措辞随 IPv4 / IPv6 双栈校验（Round 28）改为「虚拟网段 "..." 非法：…」；
        // 这里只钉住"是 vnet 网段校验报的错"，不锁死具体措辞。
        let text = format!("{err:#}");
        assert!(
            text.contains("虚拟网段") && text.contains("非法"),
            "应报 subnet 解析错误：{err:#}"
        );

        cfg.vnet.server_port = 0;
        cfg.vnet_port = Some(0);
        preflight(&cfg).expect("vnet_port = 0 等价于未启用，不应校验 [vnet]");
    }

    /// 未编译 `vnet` feature 时，启动会在启用 vnet 端口时明确拒绝；
    /// `--check` 必须同样拒绝，不能给出一份必然启动失败的绿灯。
    #[cfg(not(feature = "vnet"))]
    #[test]
    fn preflight_rejects_vnet_port_without_vnet_feature() {
        let cfg = vnet_cfg("100.64.0.0/24", "", 1400);
        let err = preflight(&cfg).expect_err("未编译 vnet feature 时启用 vnet_port 必须被拒绝");
        assert!(
            format!("{err:#}").contains("未编译 VirtualNet 支持"),
            "应说明产物没编 vnet feature：{err:#}"
        );

        let mut disabled = cfg;
        disabled.vnet_port = None;
        preflight(&disabled).expect("未启用 vnet 端口时应放行");
    }

    fn free_tcp_port_for_startup_test(exclude: u16) -> u16 {
        loop {
            let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral");
            let p = l.local_addr().expect("local_addr").port();
            if p != exclude {
                return p;
            }
        }
    }

    fn init_failure_cfg(
        vhost_port: u16,
        blocked_metrics_port: u16,
        http_sys: bool,
    ) -> ServerConfig {
        ServerConfig {
            bind_addr: "127.0.0.1".into(),
            vhost_http_port: Some(vhost_port),
            http_sys: frpx_common::config::HttpSysConfig {
                enable: http_sys,
                ..Default::default()
            },
            metrics_server: frpx_common::config::MetricsServerConfig {
                addr: "127.0.0.1".into(),
                port: blocked_metrics_port,
                ..Default::default()
            },
            ..Default::default()
        }
    }

    /// Round 27：`serve_on_with` 在初始化中途失败时，必须在返回 `Err` 前真正
    /// abort + join 已 spawn 的监听任务。旧实现只调用 `JoinHandle::abort()`，
    /// 返回后 vhost 端口仍可能被尚未 poll 的旧任务占用。
    #[tokio::test]
    async fn init_failure_releases_open_listeners_before_returning() {
        let main = TcpListener::bind("127.0.0.1:0").await.expect("bind main");
        let main_port = main.local_addr().expect("main addr").port();
        let vhost_port = free_tcp_port_for_startup_test(main_port);
        // Occupy metricsServer's port so startup fails *after* the vhost listener
        // has been spawned and is owned by a StartupTasks handle.
        let blocker = std::net::TcpListener::bind("127.0.0.1:0").expect("bind metrics blocker");
        let metrics_port = blocker.local_addr().expect("metrics addr").port();
        let cfg = init_failure_cfg(vhost_port, metrics_port, false);

        let result = serve_on_with(
            main,
            Arc::new(cfg),
            Arc::new(Registry::unlimited()),
            ServeExtras::default(),
        )
        .await;
        assert!(result.is_err(), "metricsServer 端口被占用时启动应失败");

        // Must be free synchronously on return; no yield/sleep is allowed here.
        let rebound = TcpListener::bind(("127.0.0.1", vhost_port))
            .await
            .expect("serve_on_with 返回 Err 前必须释放已打开的 vhost 监听器");
        drop(rebound);
        drop(blocker);
    }

    /// Round 27：Windows HTTP.sys URL 绑定也必须随初始化失败释放，不能只等
    ///  keeper 的异步 abort drop 之后才 release。
    #[cfg(target_os = "windows")]
    #[tokio::test]
    async fn init_failure_releases_http_sys_urls_before_returning() {
        let main = TcpListener::bind("127.0.0.1:0").await.expect("bind main");
        let main_port = main.local_addr().expect("main addr").port();
        let vhost_port = free_tcp_port_for_startup_test(main_port);
        let blocker = std::net::TcpListener::bind("127.0.0.1:0").expect("bind metrics blocker");
        let metrics_port = blocker.local_addr().expect("metrics addr").port();
        let cfg = init_failure_cfg(vhost_port, metrics_port, true);

        let result = serve_on_with(
            main,
            Arc::new(cfg),
            Arc::new(Registry::unlimited()),
            ServeExtras::default(),
        )
        .await;
        assert!(result.is_err(), "metricsServer 端口被占用时启动应失败");

        // If HTTP.sys took the port (auto prefix http://127.0.0.1:vhost_port/),
        // its URL group must already be unregistered; otherwise a raw bind fails
        // with WSAEACCES/10013. If HTTP.sys was unavailable and raw fallback was
        // used, this also verifies the raw listener was joined.
        let rebound = TcpListener::bind(("127.0.0.1", vhost_port))
            .await
            .expect("HTTP.sys URL / raw listener must be released before Err return");
        drop(rebound);
        drop(blocker);
    }

    /// Round 32：Windows 服务暂停门在未暂停时立即放行（普通启动 / 非
    /// service 路径零行为变化）；关闭 future 完成时立即退出等待。
    #[cfg(windows)]
    #[tokio::test]
    async fn service_pause_gate_passes_when_not_paused_and_exits_on_shutdown() {
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        // `oneshot::Receiver` 的 Output 是 `Result<(), RecvError>`；实际
        // `serve_on_with_shutdown` 的 shutdown future 输出 `()`，这里对齐成
        // 同样的形状再调用暂停门。
        let mut shutdown = std::pin::pin!(async move {
            let _ = rx.await;
        });
        assert!(
            !wait_while_paused_or_shutdown(&mut shutdown).await,
            "未暂停时暂停门应立即放行"
        );
        tx.send(()).unwrap();
        assert!(
            wait_while_paused_or_shutdown(&mut shutdown).await,
            "关闭 future 完成后暂停门应让 accept 循环退出"
        );
    }

    /// Round 32：QUIC 用的 `registry.shutdown()` 版本同样在未暂停时放行，
    /// 并在 registry 进入关闭态后返回 true。
    #[cfg(windows)]
    #[tokio::test]
    async fn service_pause_gate_registry_shutdown_behavior() {
        assert!(
            !wait_while_paused_or_registry_shutdown(&None).await,
            "未暂停且无 registry 关闭时不应退出"
        );
        let shutdown = Shutdown::new();
        shutdown.begin();
        assert!(
            wait_while_paused_or_registry_shutdown(&Some(shutdown)).await,
            "registry 进入关闭态后应退出等待"
        );
    }
}
