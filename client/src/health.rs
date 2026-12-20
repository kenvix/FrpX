//! 客户端侧的**健康检查**。
//!
//! frp 的健康检查由 frpc 自己做：它比谁都清楚内网服务是不是还活着。
//! 判定不健康之后这里采取的做法与上游一致 —— **向服务端注销该代理**
//! （会话循环发 `CloseProxy`），服务端随即把它从端口 / 域名 / 负载均衡组里
//! 摘掉；探测恢复后再发一条 `NewProxy` 重新注册。只拒绝工作连接是不够的：
//! 负载均衡组仍会把流量轮询到已经死掉的后端上，用户看到的就是连上立刻 EOF。
//!
//! 健康状态是**进程级**的（跨重连保留）；本模块只维护状态并发布变化快照，
//! 真正的控制消息由 `session` 在控制连接上发送（见 [`Monitor::subscribe`]）。

use portable_atomic::AtomicU64;
use std::{
    collections::HashMap,
    sync::{atomic::Ordering, Arc},
    time::Duration,
};

use frpx_common::config::{ClientConfig, ProxyConfig};
use tokio::{io::AsyncWriteExt, sync::watch, task::AbortHandle, time::Instant};
use tracing::{info, warn};

/// 一次探测的结果记录。
#[derive(Debug, Clone, Copy, Default)]
struct State {
    healthy: bool,
    consecutive_failures: u32,
}

impl State {
    /// 初始状态是**待探测**（按不健康处理）。
    ///
    /// 与上游 `ProxyWrapper.health = 1` 一致：首次探测立即执行，成功之后
    /// 该代理才会被注册到服务端。若初始就当健康，一个后端已经挂掉的代理
    /// 会先被注册、再等满一个 `interval` 才被摘掉 —— 这期间的流量全打到
    /// 死后端上。
    fn new() -> Self {
        Self {
            healthy: false,
            consecutive_failures: 0,
        }
    }

    /// 替换路径的初始状态：**未知 ⇒ 按健康处理**。
    ///
    /// 面板 `ServerCmd(add_proxy)` 的新配置在客户端回执成功之后，服务端
    /// admin 路径已经直接 `register_proxy` 过它了。这里若沿用启动路径的
    /// pending（false），会在没有任何探测结果之前就把服务端刚注册好的
    /// 代理当成不健康：`ResumeCommit` 漏掉它、工作连接也被拒。因此替换后
    /// 先按健康基线，等新配置的探测失败达到阈值再按正常翻转关掉。
    fn unknown() -> Self {
        Self {
            healthy: true,
            consecutive_failures: 0,
        }
    }
}

/// 健康快照：`配置里的原始代理名 -> 是否健康`。只含启用了健康检查的代理。
pub type HealthSnapshot = HashMap<String, bool>;

/// 一条代理当前的健康状态 + 所属探测任务的世代。
///
/// `generation` 是 [`Monitor::reset`] 之后判断探测结果是否过期的依据：
/// 每次（重）挂探测任务都换一个新世代，[`Monitor::record_gated`] 只在世代
/// 仍与当前条目一致时写入。旧任务即使 abort 前刚好把一次探测做完（或
/// abort 没来得及打断），它的结果也只会被丢弃，不会污染新配置。
#[derive(Debug, Clone, Copy)]
struct Entry {
    state: State,
    generation: u64,
}

/// 一个探测任务的取消句柄（按世代记录）。
#[derive(Debug)]
struct ProbeHandle {
    generation: u64,
    abort: AbortHandle,
}

/// 全进程共享的健康状态表。
pub struct Monitor {
    /// `原始代理名 -> 当前状态与探测世代`。
    states: std::sync::Mutex<HashMap<String, Entry>>,
    /// `原始代理名 -> 当前探测任务`；reset/remove 时用它 abort 旧任务。
    probes: std::sync::Mutex<HashMap<String, ProbeHandle>>,
    /// 单调递增的探测世代；0 留给测试直接 `record` 出来的状态。
    next_generation: AtomicU64,
    /// 健康检查解析 `local_addr` 主机名时使用的 DNS（与 `Monitor::start` 同一份配置）。
    dns_server: String,
    /// 是否真的启动后台探测任务：`detached()`（仅测试）关闭，`start()` 打开。
    spawn_probes: bool,
    /// 每次状态翻转后的完整健康快照。
    ///
    /// 用 `watch` 而不是事件队列：只保留最新一份、发送端永不阻塞，探测任务
    /// 不会被慢会话 / 满队列卡住；会话循环醒来后拿快照与上次比对，
    /// 即便短时间内连续翻转也不会丢事件。
    health: watch::Sender<HealthSnapshot>,
    /// 仅测试：在 [`Monitor::publish_snapshot`] 已取快照、尚未发布的位置调用的
    /// 钩子（固定实现下此时仍持有状态锁）。生产路径不启用。
    ///
    /// 用它把发布线程卡在临界区内，让回归测试能确定性地观察并发
    /// [`Monitor::record`] 是被状态锁挡住（修好后），还是抢先发布后被旧快照
    /// 覆盖（修前）。
    #[cfg(test)]
    publish_hook: std::sync::Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

impl Monitor {
    fn new(dns_server: String, spawn_probes: bool) -> Arc<Self> {
        let (health, _) = watch::channel(HealthSnapshot::new());
        Arc::new(Self {
            states: std::sync::Mutex::new(HashMap::new()),
            probes: std::sync::Mutex::new(HashMap::new()),
            next_generation: AtomicU64::new(0),
            dns_server,
            spawn_probes,
            health,
            #[cfg(test)]
            publish_hook: std::sync::Mutex::new(None),
        })
    }

    /// 仅测试：不启动探测任务，由测试直接 [`Monitor::record`] 确定性驱动状态。
    #[cfg(test)]
    pub(crate) fn detached() -> Arc<Self> {
        Self::new(String::new(), false)
    }

    /// 按配置启动探测任务；没有配健康检查的代理不会出现在表里。
    pub fn start(cfg: &ClientConfig) -> Arc<Self> {
        let m = Self::new(cfg.dns_server.clone(), true);
        for p in &cfg.proxies {
            if !probe_eligible(p) {
                continue;
            }
            // 键用**配置里的原始 `name`**（不带 `{user}.` 前缀）。
            // 服务端回包里的名字前缀策略各实现不一致，统一在这里剥掉再查。
            //
            // 首次探测成功前按不健康（pending）处理，与上游 `pw.health = 1`
            // 一致：会话据此在首次探测成功之前不注册该代理。
            m.spawn_probe(p, State::new());
        }
        // 初始快照里必须包含刚登记的 pending（不健康）状态：会话据此在
        // 首次探测成功之前不注册该代理。
        m.publish_snapshot();
        Arc::clone(&m)
    }

    /// 按一条 `ProxyConfig` 挂一个探测任务，并把它的状态登记为 `initial`。
    ///
    /// 调用前须保证 [`probe_eligible`] 为 true。每次调用都会分配新世代：
    /// 先替换状态条目（旧任务的迟到结果从此被世代门控丢弃），再 abort 旧任务。
    fn spawn_probe(self: &Arc<Self>, p: &ProxyConfig, initial: State) {
        let wire = p.name.clone();
        let generation = self.next_generation.fetch_add(1, Ordering::Relaxed) + 1;
        {
            let mut g = self.lock();
            // 同名并发 reset 时以更晚的世代为准；防止旧调用覆盖新条目。
            if g.get(&wire).is_some_and(|e| e.generation > generation) {
                return;
            }
            g.insert(
                wire.clone(),
                Entry {
                    state: initial,
                    generation,
                },
            );
        }

        let mon = self.clone();
        let p = p.clone();
        let task_wire = wire.clone();
        // 官方把 `dnsServer` 设成全局 resolver；本机健康检查解析
        // `local_addr` 里的主机名时也要跟随它（IP 字面量不受影响）。
        let dns_server = self.dns_server.clone();
        let interval = Duration::from_secs(p.health_check_interval_s.max(1));
        let timeout = Duration::from_secs(p.health_check_timeout_s.max(1));
        let handle = tokio::spawn(async move {
            info!(proxy = %p.name, kind = %p.health_check_type, "健康检查已启动");
            // 与上游 `health.Monitor.checkWorker` 一致：**先探测、后等待**。
            // 初次探测立即执行，探测成功就接管；失败则等一个 interval。
            loop {
                let ok = match p.health_check_type.as_str() {
                    "http" => {
                        probe_http(
                            &p.local_addr,
                            &p.health_check_url,
                            &p.health_check_http_headers,
                            timeout,
                            &dns_server,
                        )
                        .await
                    }
                    _ => probe_tcp(&p.local_addr, timeout, &dns_server).await,
                };
                mon.record_gated(
                    &task_wire,
                    &p.name,
                    generation,
                    ok,
                    p.health_check_max_failed.max(1),
                );
                tokio::time::sleep(interval).await;
            }
        });

        let fresh = ProbeHandle {
            generation,
            abort: handle.abort_handle(),
        };
        let mut probes = self.probes.lock().unwrap_or_else(|e| e.into_inner());
        if probes
            .get(&wire)
            .is_some_and(|cur| cur.generation > generation)
        {
            // 更晚的 reset 已经接管；本次任务立即取消，不覆盖新句柄。
            fresh.abort.abort();
        } else if let Some(old) = probes.insert(wire, fresh) {
            // 旧配置的探测任务必须真的停掉，而不只是靠世代丢弃：否则它会
            // 永远按旧 local_addr 周期性发探测流量。
            old.abort.abort();
        }
    }

    /// 取消并忘掉某条代理的探测任务与状态（例如面板删掉了这条动态代理）。
    ///
    /// 新快照里该名字变为“缺失 ⇒ 健康”，与 `health_changes` 的口径一致。
    pub(crate) fn remove(&self, proxy: &str) {
        self.cancel_probe(proxy);
        self.lock().remove(proxy);
        self.publish_snapshot();
    }

    fn cancel_probe(&self, proxy: &str) {
        let old = self
            .probes
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(proxy);
        if let Some(old) = old {
            old.abort.abort();
        }
    }

    /// 订阅健康快照（值在每次翻转后整体替换）。
    ///
    /// 会话循环在 `select!` 里等 `changed().await`，醒来后把快照与上一次
    /// 见过的值比对，得到「哪些代理刚变健康 / 哪些刚变不健康」。
    pub fn subscribe(&self) -> watch::Receiver<HealthSnapshot> {
        self.health.subscribe()
    }

    /// 该代理现在能提供服务吗？没配健康检查的永远返回 true。
    pub fn is_healthy(&self, proxy: &str) -> bool {
        self.lock()
            .get(proxy)
            .map(|e| e.state.healthy)
            .unwrap_or(true)
    }

    /// 用面板下发的新 [`ProxyConfig`] **替换**同名动态代理的健康状态与探测任务。
    ///
    /// 旧的 Round 14 实现只删状态；但每个探测任务都捕获了旧的
    /// `ProxyConfig`，会继续按旧 `local_addr` 探测，并在下一拍用
    /// `record(false)` 把刚替换的新代理重新标成不健康（工作连接被拒、
    /// `ResumeCommit` 漏报、旧目标恢复时还会误发 `NewProxy`）。这里做三件事：
    ///
    /// 1. 取消旧探测任务（abort）并换用新世代：旧任务已在途的探测结果也会
    ///    被 [`Monitor::record_gated`] 的世代检查丢弃；
    /// 2. 清掉旧配置残留的状态；
    /// 3. 新配置启用健康检查（且本机端口 > 0）时，**立即按新配置重启探测**；
    ///    否则保持“未登记 ⇒ 按健康处理”。
    ///
    /// 新配置刚由服务端 admin 路径直接注册，因此新探测任务的初始状态是
    /// “未知 ⇒ 按健康处理”（[`State::unknown`]）：首轮探测成功前不会立刻
    /// 把刚加好的代理关掉；一旦新配置的探测失败达到阈值，就按正常翻转
    /// 发布 `false` 快照，由会话发 `CloseProxy`。这与启动路径的 pending
    /// （必须先探测成功才注册）不同，因为面板新增时服务端已经注册过了。
    ///
    /// 这里会**发布一份新快照**（旧状态条目被移除或替换）。调用方（session）
    /// 正在处理 `ServerCmd`，必须把对应名字从 `last_health` 里清掉，把它
    /// 按“未知 ⇒ 健康”的基线重新对齐；否则下一次无关代理翻转时，旧
    /// `last_health` 里的 `false` 会被当成一次恢复翻转而误发 `NewProxy`。
    ///
    /// `detached()`（仅测试）不启动后台任务，只做取消/清状态，仍由测试的
    /// `record` 确定性驱动。
    pub(crate) fn reset(self: &Arc<Self>, replacement: &ProxyConfig) {
        let wire = replacement.name.clone();
        if probe_eligible(replacement) && self.spawn_probes {
            self.spawn_probe(replacement, State::unknown());
        } else {
            self.cancel_probe(&wire);
            self.lock().remove(&wire);
        }
        self.publish_snapshot();
    }

    /// 按世代门控记录一次探测结果：只有探测任务的世代仍是当前条目时才写入。
    ///
    /// 与 [`Monitor::record`] 不同：`record` 供测试直接驱动状态，不带世代；
    /// 生产探测任务一律走这里，`reset` / `remove` 后旧任务的结果会被丢弃。
    fn record_gated(&self, wire: &str, name: &str, generation: u64, ok: bool, max_failed: u32) {
        let mut g = self.lock();
        let Some(entry) = g.get_mut(wire) else {
            // 已被 reset 到“无健康检查”或 remove 掉：旧任务的迟到结果不能
            // 重新插入状态（否则会把新代理重新判成不健康 / 复活已删代理）。
            return;
        };
        if entry.generation != generation {
            // 旧世代的探测结果：新配置已接管，丢弃。
            return;
        }
        let was = entry.state.healthy;
        if ok {
            entry.state.consecutive_failures = 0;
            entry.state.healthy = true;
        } else {
            entry.state.consecutive_failures = entry.state.consecutive_failures.saturating_add(1);
            if entry.state.consecutive_failures >= max_failed {
                entry.state.healthy = false;
            }
        }
        let now = entry.state.healthy;
        if was && !now {
            warn!(
                proxy = %name,
                failed = entry.state.consecutive_failures,
                "健康检查连续失败，已停止为该代理提供服务"
            );
        } else if !was && now {
            info!(proxy = %name, "健康检查恢复，重新提供服务");
        }
        if was != now {
            let snap: HealthSnapshot = g
                .iter()
                .map(|(k, v)| (k.clone(), v.state.healthy))
                .collect();
            self.health.send_replace(snap);
        }
    }

    /// 记录一次探测结果；**只在状态翻转时打日志**，否则日志会被探测刷屏。
    ///
    /// 状态翻转时发布一份新快照唤醒会话循环（发 `CloseProxy` / `NewProxy`）。
    /// `pub(crate)` 是为了让 `session` 的回归测试能确定性驱动状态，而不必
    /// 依赖真实时钟等待探测。
    #[allow(dead_code)]
    pub(crate) fn record(&self, wire: &str, name: &str, ok: bool, max_failed: u32) {
        let mut g = self.lock();
        let is_new = !g.contains_key(wire);
        let entry = g.entry(wire.to_string()).or_insert(Entry {
            state: State::default(),
            generation: 0,
        });
        let was = entry.state.healthy;
        if ok {
            entry.state.consecutive_failures = 0;
            entry.state.healthy = true;
        } else {
            entry.state.consecutive_failures = entry.state.consecutive_failures.saturating_add(1);
            if entry.state.consecutive_failures >= max_failed {
                entry.state.healthy = false;
            }
        }
        let now = entry.state.healthy;
        if was && !now {
            warn!(
                proxy = %name,
                failed = entry.state.consecutive_failures,
                "健康检查连续失败，已停止为该代理提供服务"
            );
        } else if !was && now {
            info!(proxy = %name, "健康检查恢复，重新提供服务");
        }
        if is_new || was != now {
            let snap: HealthSnapshot = g
                .iter()
                .map(|(k, v)| (k.clone(), v.state.healthy))
                .collect();
            self.health.send_replace(snap);
        }
    }

    /// 仅测试：当前条目所属的探测世代（用来构造“旧任务迟到结果”的回归用例）。
    #[cfg(test)]
    pub(crate) fn generation_of(&self, proxy: &str) -> Option<u64> {
        self.lock().get(proxy).map(|e| e.generation)
    }

    /// 仅测试：注入一条属于指定旧世代的探测结果，等价于旧 probe 任务在
    /// `reset` 之后才落地的那一拍。
    #[cfg(test)]
    pub(crate) fn record_stale(
        &self,
        wire: &str,
        name: &str,
        generation: u64,
        ok: bool,
        max_failed: u32,
    ) {
        self.record_gated(wire, name, generation, ok, max_failed);
    }

    /// 把当前状态表整体发布成快照（构造 / 启动时用）。
    ///
    /// **必须在持有 `states` 锁期间把快照发出去**：`record_gated` / `record`
    /// 也是持锁发布。若先取快照、解锁后再 `send_replace`，探测任务可能恰好
    /// 在这段窗口内翻转并发布更新的快照，随后这里用旧快照把它覆盖 ——
    /// 状态表里已是 `true`，watch 里却停在 `false`。会话据此不注册该代理，
    /// 而状态也不会再翻转（没有下一次 `changed()`）：400 条健康代理可能
    /// 永久停在“待注册 / 不健康”，`reset` 后的健康替换也会被旧状态留在
    /// 服务端。因此快照的“读取 + 发布”必须与状态写入在同一把锁下串行化。
    fn publish_snapshot(&self) {
        let g = self.lock();
        let snap: HealthSnapshot = g
            .iter()
            .map(|(k, v)| (k.clone(), v.state.healthy))
            .collect();
        #[cfg(test)]
        {
            let hook = self
                .publish_hook
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            if let Some(hook) = hook {
                hook();
            }
        }
        self.health.send_replace(snap);
    }

    /// 仅测试：安装 / 清除 [`Monitor::publish_snapshot`] 的发布钩子。
    #[cfg(test)]
    pub(crate) fn set_publish_hook(&self, hook: Option<Arc<dyn Fn() + Send + Sync>>) {
        *self.publish_hook.lock().unwrap_or_else(|e| e.into_inner()) = hook;
    }

    /// 取状态表的锁；**锁被 poison 时照用不误**。
    ///
    /// 这里原先直接 `.unwrap()`。危害不在于"当场 panic"，而在于 panic 之后：
    /// 一旦某个持锁者 panic 把锁写脏，**后续每一次**探测/查询都会 panic。
    /// 探测任务跑在 `tokio::spawn` 里，panic 表现为任务静默消失 ——
    /// 而 `is_healthy` 那侧因为 `.unwrap_or(true)` 会退化成"永远健康"，
    /// 于是故障被彻底掩盖：隧道明明已经不通，界面和日志都说没事。
    ///
    /// 与 `store.rs` / `registry.rs` 的处理方式保持一致。
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Entry>> {
        self.states.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// 该配置是否应当运行健康检查。
///
/// 与上游 `client/proxy/proxy_wrapper.go` 一致：
/// `HealthCheck.Type != "" && LocalPort > 0` 才创建健康检查。
/// 插件代理（static_file / http_proxy 等）不监听本地端口，配置里常见
/// `local_addr = "127.0.0.1:0"`；去探 0 端口必然失败，会把本来正常的插件
/// 代理误判成不健康。端口为 0 / 缺失时直接跳过，不登记状态（缺失即视为健康）。
fn probe_eligible(p: &ProxyConfig) -> bool {
    if p.health_check_type.is_empty() {
        return false;
    }
    if local_addr_port(&p.local_addr).unwrap_or(0) == 0 {
        info!(
            proxy = %p.name,
            local_addr = %p.local_addr,
            "健康检查已跳过：本机端口为 0（插件代理不监听本地端口，与上游 LocalPort > 0 一致）"
        );
        return false;
    }
    true
}

/// 从 `local_addr`（`host:port` / `[v6]:port`）里取出端口。
///
/// 只做字符串解析，不做 DNS：健康检查是否启用取决于配置里的本地端口，
/// 与上游 `LocalPort > 0` 同口径。空串 / 无端口 / 非法端口返回 `None`，
/// 上层按 0 处理（跳过探测）。
fn local_addr_port(addr: &str) -> Option<u16> {
    let addr = addr.trim();
    let port = if let Some(rest) = addr.strip_prefix('[') {
        rest.split_once("]:")?.1
    } else {
        addr.rsplit_once(':')?.1
    };
    port.parse().ok()
}

/// TCP 探测：能连上就算活着（不发送任何数据，避免污染服务）。
///
/// 整个探测（**含 DNS 解析**）共享同一个 `timeout` 截止时刻；多地址交给
/// [`frpx_common::httpc::connect_happy_eyeballs`] 错峰拨号：首地址立即尝试，
/// 之后每 250ms 补下一个，任一成功即返回。原先串行 `for addr { connect }`
/// 时，首个黑洞地址会把整份 timeout 耗尽，后面明明可用的 A/AAAA 永远没机会。
async fn probe_tcp(addr: &str, timeout: Duration, dns_server: &str) -> bool {
    let deadline = Instant::now() + timeout;
    let addrs = match tokio::time::timeout_at(
        deadline,
        frpx_common::dns::resolve_all_with(dns_server, addr),
    )
    .await
    {
        Ok(Ok(addrs)) => addrs,
        // DNS 超时 / 解析失败都算不健康；DNS 也计入 timeout 预算。
        _ => return false,
    };
    if addrs.is_empty() {
        return false;
    }
    frpx_common::httpc::connect_happy_eyeballs(&addrs, Some(deadline))
        .await
        .is_ok()
}

/// HTTP 探测：**只有 2xx 才算活着**。
///
/// 官方：官方 `client/health/health.go` 的 `doHTTPCheck` 用的是
/// `if resp.StatusCode/100 != 2 { return error }` —— **严格 2xx**。
///
/// 原先这里判的是 `code < 400`，把 3xx 也算健康。差别在真实场景里很明显：
///
/// * 服务配了强制 HTTPS 跳转（301/302）时，探测请求永远拿到 301，
///   旧判据会认为它**一直健康** —— 但那个端口其实没在提供内容；
/// * 反向代理返回 404 时同理（404 在旧判据里也是"健康"）。
///
/// 对齐官方之后，这类部署需要把 `healthCheckPath` 指到一个真的返回 2xx
/// 的路径上 —— 这正是官方文档要求的行为。
async fn probe_http(
    addr: &str,
    path: &str,
    headers: &[frpx_common::config::HttpHeader],
    timeout: Duration,
    dns_server: &str,
) -> bool {
    let deadline = Instant::now() + timeout;
    let addrs = match tokio::time::timeout_at(
        deadline,
        frpx_common::dns::resolve_all_with(dns_server, addr),
    )
    .await
    {
        Ok(Ok(addrs)) => addrs,
        _ => return false,
    };
    if addrs.is_empty() {
        return false;
    }
    // 连接同样走 Happy Eyeballs（含 DNS 在内的同一 deadline）；连上之后再
    // 在**剩余预算**里发请求 / 读状态行。
    //
    // 但「TCP 连上」不等于「这一层代理健康」：这个地址可能返回 500 / 畸形
    // 状态行，或在回响应前复位。此时不能直接判整次探测失败 —— 旧实现会
    // 继续试下一个 A/AAAA，多地址解析里首个地址异常不应掩盖后续可用地址。
    // 因此保留尚未验证的地址集合：一次尝试失败就剔除**本次实际连上的**
    // 远端地址，再用同一 deadline 对剩余地址做错峰拨号，直到成功或预算耗尽。
    let mut remaining = addrs;
    while !remaining.is_empty() {
        let Ok(mut s) =
            frpx_common::httpc::connect_happy_eyeballs(&remaining, Some(deadline)).await
        else {
            // 剩余地址全部连不上，或 deadline 已到。
            return false;
        };
        let peer = s.peer_addr().ok();
        let ok = tokio::time::timeout_at(deadline, probe_http_stream(&mut s, path, headers))
            .await
            .unwrap_or(false);
        if ok {
            return true;
        }
        // 只剔除本次实际连上的地址；其余候选（含 Happy Eyeballs 尚未轮到的
        // 地址）留给下一轮。peer_addr 在已连接的 TCP 流上基本不会失败，
        // 但若失败 / 对不上，保守地丢掉一个候选，避免原地重试死循环。
        match peer {
            Some(peer) => match remaining.iter().position(|a| *a == peer) {
                Some(pos) => {
                    remaining.swap_remove(pos);
                }
                None => {
                    remaining.remove(0);
                }
            },
            None => {
                remaining.remove(0);
            }
        }
        if Instant::now() >= deadline {
            return false;
        }
    }
    false
}

/// 在一条已建立的连接上发一次 HTTP 探测，读最终状态行并严格要求 2xx。
///
/// `1xx`（除 `101`）是**中间响应**：`103 Early Hints` 之后还会有真正的最终
/// 响应。官方 `doHTTPCheck` 用 `http.DefaultClient`，Go 的 transport 会跳过
/// 所有非 101 的 1xx 直到最终响应；这里同样逐份读头，中间响应整份丢弃，
/// 直到遇到非 1xx（或作为终态的 101）再判 2xx。
///
/// 读取由 `http_relay::HttpIo::read_head` 增量完成（一次读不到完整头就继续
/// 读），单份头受 `MAX_HEAD` 限制；整次探测（包括所有 1xx）共享
/// [`probe_http`] 的同一个 deadline（外层 `timeout_at`），连续不断的 1xx
/// 也会在预算耗尽后失败。失败时由 [`probe_http`] 排除该远端地址并回退到
/// 剩余地址，所以这里不负责关闭 / 重试连接。
async fn probe_http_stream(
    s: &mut tokio::net::TcpStream,
    path: &str,
    headers: &[frpx_common::config::HttpHeader],
) -> bool {
    use frpx_common::http_relay::{HeadParts, HttpIo};

    let req = build_probe_request(path, headers);
    if s.write_all(req.as_bytes()).await.is_err() {
        return false;
    }
    let mut io = HttpIo::new(s);
    loop {
        // 一份响应头读到空行为止（1xx 没有正文，下一份响应头紧随其后）。
        let Ok(Some(lines)) = io.read_head().await else {
            // 对端提前关闭 / 读错误 / 单份头超过 `MAX_HEAD`：判失败。
            return false;
        };
        let Ok(head) = HeadParts::parse(&lines) else {
            return false;
        };
        let Some(code) = head.start_token(1).and_then(|c| c.parse::<u16>().ok()) else {
            return false;
        };
        // 非 101 的 1xx 是中间响应，继续读最终响应头；101 是协议切换终态。
        if (100..200).contains(&code) && code != 101 {
            continue;
        }
        // 严格 2xx，与官方 doHTTPCheck 一致
        return (200..300).contains(&code);
    }
}

/// 去掉请求行 / 头里不允许的 ASCII/Unicode 控制字符。
///
/// 手写 HTTP 请求不像 Go 的 `http.Header` 会替我们校验：路径里的 CR/LF
/// 可以提前结束请求行，插入任意请求头甚至第二条请求；NUL / TAB / DEL
/// 也会让对端对请求行的分帧理解出现歧义。
fn strip_probe_controls(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).collect()
}

/// 把 `healthCheck.path` 归一化成 origin-form 请求目标。
///
/// 除了删掉控制字符，还要与官方 `doHTTPCheck` 的 `if !strings.HasPrefix(path, "/")`
/// 口径一致：非空且不以 `/` 开头的路径补一个 `/`（Go 会把它拼成
/// `http://<localAddr>/<path>`；旧实现直接拼进请求行会变成 absolute-form）。
fn normalize_probe_path(path: &str) -> String {
    let cleaned = strip_probe_controls(path);
    if cleaned.is_empty() {
        "/".to_string()
    } else if cleaned.starts_with('/') {
        cleaned
    } else {
        format!("/{cleaned}")
    }
}

/// 拼一次 HTTP 探测请求。
///
///   官方在 `doHTTPCheck` 里把配置的 header 全设进 `req.Header`，再用
///   `req.Host = header.Get("Host")` 单独覆盖 Host。这里照做：
///   配置里有 `Host` 就用它，没有才用兜底值 `healthcheck`。
///
/// # 头注入防护
///
/// 这里是**手写**请求，不像 Go 的 `http.Header` 会替我们校验，
/// 所以必须自己挡：头名和头值里都不能出现 CR / LF。
/// 路径同样危险：`healthCheck.path` 是**远端 `ServerCmd` / 面板新增代理**
/// 可以控制的字段（`local_addr` 被限制为回环），含 `\r\n` 时会把探测请求
/// 变成多条请求，等于给本机 HTTP 管理面一个盲写入口（Round 27 finding）。
/// 三个位置统一走 `strip_probe_controls`，路径再经 `normalize_probe_path`
/// 补成 origin-form。
fn build_probe_request(path: &str, headers: &[frpx_common::config::HttpHeader]) -> String {
    let path = normalize_probe_path(path);
    let mut req = format!("GET {path} HTTP/1.1\r\n");
    let mut host_written = false;

    for h in headers {
        // 头名同样要清洗：`X-A: 1\r\nInjected` 这种形态会被当成两行
        let name = strip_probe_controls(h.name.trim());
        if name.is_empty() {
            continue;
        }
        let value = strip_probe_controls(&h.value);
        if name.eq_ignore_ascii_case("host") {
            req.push_str(&format!("Host: {value}\r\n"));
            host_written = true;
        } else {
            req.push_str(&format!("{name}: {value}\r\n"));
        }
    }

    if !host_written {
        req.push_str("Host: healthcheck\r\n");
    }
    req.push_str("Connection: close\r\n\r\n");
    req
}

#[cfg(test)]
mod tests {
    use super::*;
    use frpx_common::config::ProxyConfig;
    use std::net::Ipv4Addr;

    /// 极端并发（多份客户端单测并行 + 高 test-threads）下的兜底等待上限。
    /// 只防回归时测试永远挂住，不承载生产语义；高负载下调度/定时器可能
    /// 迟好几秒，原来 1–4 秒的 guard 会把“机器忙”误报成功能回归。
    const TEST_GUARD: Duration = Duration::from_secs(60);
    /// 单次探测的测试预算：比 60 秒兜底短，但比原来 2–3 秒宽裕得多。
    const PROBE_GUARD: Duration = Duration::from_secs(20);

    // ------------------------------------------------------------------
    // 探测请求构造（对齐官方 HTTPHeaders）
    // ------------------------------------------------------------------

    fn hdr(name: &str, value: &str) -> frpx_common::config::HttpHeader {
        frpx_common::config::HttpHeader {
            name: name.into(),
            value: value.into(),
        }
    }

    /// 不配 header 时用兜底 Host，且请求形态完整。
    #[test]
    fn probe_request_defaults() {
        let req = build_probe_request("", &[]);
        assert!(
            req.starts_with("GET / HTTP/1.1\r\n"),
            "空路径应当用 /：{req:?}"
        );
        assert!(req.contains("Host: healthcheck\r\n"), "应当有兜底 Host");
        assert!(req.ends_with("\r\n\r\n"), "请求头必须以空行结束");
    }

    /// 配置的 header 全部出现在请求里。
    #[test]
    fn probe_request_includes_configured_headers() {
        let req = build_probe_request(
            "/healthz",
            &[hdr("Authorization", "Bearer t0ken"), hdr("X-Src", "frpx")],
        );
        assert!(req.starts_with("GET /healthz HTTP/1.1\r\n"), "{req:?}");
        assert!(req.contains("Authorization: Bearer t0ken\r\n"), "{req:?}");
        assert!(req.contains("X-Src: frpx\r\n"), "{req:?}");
        // 没配 Host 时仍要有兜底
        assert!(req.contains("Host: healthcheck\r\n"), "{req:?}");
    }

    /// 配了 Host 就用配置的，不重复写。
    #[test]
    fn probe_request_honours_configured_host() {
        let req = build_probe_request("/", &[hdr("Host", "api.internal:8080")]);
        assert!(req.contains("Host: api.internal:8080\r\n"), "{req:?}");
        assert!(
            !req.contains("Host: healthcheck"),
            "配了 Host 就不该再写兜底值：{req:?}"
        );
        // 整个请求里只能出现一个 Host 行
        assert_eq!(req.matches("Host:").count(), 1, "Host 头必须唯一：{req:?}");
    }

    /// 头注入：值里的 CR/LF 必须被剥掉，不能让配置伪造出额外请求头。
    ///
    /// 手写 HTTP 请求不像 Go 的 `http.Header` 会替我们校验，
    /// 一个含 `\r\n` 的值就能插进任意头、甚至拼出第二条请求。
    ///
    /// 判据要精确：剥掉 CR/LF 之后，攻击者控制的**字符串本身**仍会出现在
    ///   请求里（被压进上一个头的值），那是无害的 —— 关键是它**不能构成
    ///   独立的头行**。所以这里验"请求行的结构"，而非"某串字面量不存在"。
    #[test]
    fn probe_request_strips_crlf_from_values() {
        let req = build_probe_request(
            "/",
            &[hdr(
                "X-Evil",
                "a\r\nX-Injected: yes\r\n\r\nGET /admin HTTP/1.1",
            )],
        );

        let lines: Vec<&str> = req.split("\r\n").collect();

        // ① 每个非空行都必须以已知的请求行/头名开头，不能凭空多一行
        for line in &lines {
            if line.is_empty() {
                continue;
            }
            assert!(
                line.starts_with("GET ")
                    || line.starts_with("Host:")
                    || line.starts_with("Connection:")
                    || line.starts_with("X-Evil:"),
                "出现了非预期的请求行（注入成功）：{line:?}"
            );
        }

        // ② 注入的头不能变成独立行
        assert!(
            !lines.iter().any(|l| l.starts_with("X-Injected:")),
            "注入的头不能被拆成独立行：{req:?}"
        );

        // ③ 不能拼出第二条请求
        assert!(
            !lines.iter().any(|l| l.starts_with("GET /admin")),
            "不能拼出第二条请求行：{req:?}"
        );

        // ④ 整个请求只有一个空行（结尾那个）
        assert_eq!(
            req.matches("\r\n\r\n").count(),
            1,
            "请求里只能有一个空行（结尾）：{req:?}"
        );

        // ⑤ 注入内容被压成了同一个头的值
        assert!(
            req.contains("X-Evil: aX-Injected: yesGET /admin HTTP/1.1\r\n"),
            "CR/LF 应被剥掉、内容压进同一个头的值里：{req:?}"
        );
    }

    /// 头名里的 CR/LF 同样要剥掉。
    #[test]
    fn probe_request_strips_crlf_from_names() {
        let req = build_probe_request("/", &[hdr("X-Bad\r\nX-Leak", "v")]);

        let lines: Vec<&str> = req.split("\r\n").collect();
        assert!(
            !lines.iter().any(|l| l.starts_with("X-Leak:")),
            "头名里的注入不能被拆成独立行：{req:?}"
        );
        assert_eq!(req.matches("\r\n\r\n").count(), 1, "{req:?}");
    }

    /// Round 27：`healthCheck.path` 里的 CR/LF / 控制字符必须被清洗。
    ///
    /// 旧实现把 path 原样塞进 `format!("GET {path} HTTP/1.1")`：远端
    /// `ServerCmd` 下发的 `healthCheck.path` 带 `\r\n` 就能结束请求行并
    /// 插入任意请求头甚至第二条 POST 请求，绕过"只能盲探 GET"的限制。
    #[test]
    fn probe_request_sanitizes_path_control_injection() {
        let evil = "/ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\nPOST /admin/restart HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\nX-Pad: ";
        let req = build_probe_request(evil, &[]);

        // 路径里的 CR/LF 被剥掉后，只剩一条请求行；不存在独立 POST 行。
        assert_eq!(
            req.matches("HTTP/1.1\r\n").count(),
            1,
            "只能有一条请求行：{req:?}"
        );
        let lines: Vec<&str> = req.split("\r\n").collect();
        assert!(
            lines.iter().filter(|l| l.starts_with("GET ")).count() == 1,
            "只能出现一条 GET 请求行：{req:?}"
        );
        assert!(
            !lines.iter().any(|l| l.starts_with("POST ")),
            "注入的 POST 不能成为独立请求行：{req:?}"
        );
        assert_eq!(
            req.matches("\r\n\r\n").count(),
            1,
            "只能有一个头/体分隔空行：{req:?}"
        );
        assert!(req.contains("Host: healthcheck\r\nConnection: close\r\n\r\n"));
    }

    /// 路径里的 NUL / TAB / DEL 也不能进入请求行；非 `/` 开头的路径按
    /// 官方 `doHTTPCheck` 语义补成 origin-form（否则会变成 absolute-form）。
    #[test]
    fn probe_request_strips_other_controls_and_normalizes_path() {
        let req = build_probe_request("/a\0b\tc\x7fd", &[]);
        assert!(req.starts_with("GET /abcd HTTP/1.1\r\n"), "{req:?}");

        let req = build_probe_request("healthz", &[]);
        assert!(req.starts_with("GET /healthz HTTP/1.1\r\n"), "{req:?}");
    }

    /// 空头名的条目直接跳过，不要产出 `: value` 这种非法行。
    #[test]
    fn probe_request_skips_empty_names() {
        let req = build_probe_request("/", &[hdr("   ", "v"), hdr("", "v2")]);
        assert!(!req.contains(": v"), "空头名不该产出非法请求行：{req:?}");
        assert!(req.contains("Host: healthcheck\r\n"), "{req:?}");
    }

    fn mon() -> Arc<Monitor> {
        Monitor::detached()
    }

    /// Round 9：插件代理的 `local_addr` 端口为 0 时不能去探 0 端口。
    /// 上游只在 `LocalPort > 0` 时才创建 health monitor；探 `127.0.0.1:0`
    /// 必然失败，会让本来健康的插件代理被摘掉。
    #[tokio::test]
    async fn plugin_proxy_with_zero_local_port_is_not_probed_unhealthy() {
        let mut cfg = ClientConfig::default();
        cfg.proxies.push(ProxyConfig {
            name: "plugin-zero".into(),
            proxy_type: "tcp".into(),
            local_addr: "127.0.0.1:0".into(),
            plugin: "static_file".into(),
            plugin_local_path: "C:/data/site".into(),
            health_check_type: "tcp".into(),
            health_check_interval_s: 1,
            health_check_timeout_s: 1,
            health_check_max_failed: 1,
            ..Default::default()
        });

        let m = Monitor::start(&cfg);
        assert!(
            !m.lock().contains_key("plugin-zero"),
            "端口为 0 的代理不该启动健康检查探测"
        );
        assert!(m.is_healthy("plugin-zero"));
        // 等过一个探测周期：若仍去探 127.0.0.1:0，这里会变成不健康。
        tokio::time::sleep(Duration::from_millis(1300)).await;
        assert!(
            m.is_healthy("plugin-zero"),
            "端口为 0 的插件代理不能因为探不到 127.0.0.1:0 而变不健康"
        );
    }

    /// Round 10：首个探测成功之前代理必须按**不健康**处理（与上游
    /// `pw.health = 1` 一致），初始快照里也必须是 `false`，否则会话会在
    /// 第一次探测前先把一个可能已经挂掉的后端注册上去。
    #[tokio::test]
    async fn health_checked_proxy_starts_pending_until_first_success() {
        let mut cfg = ClientConfig::default();
        cfg.proxies.push(ProxyConfig {
            name: "pending".into(),
            proxy_type: "tcp".into(),
            // TEST-NET 地址：首次探测在测试窗口内不可能成功，状态保持 pending。
            local_addr: "192.0.2.1:80".into(),
            health_check_type: "tcp".into(),
            health_check_interval_s: 10,
            health_check_timeout_s: 1,
            health_check_max_failed: 1,
            ..Default::default()
        });
        let m = Monitor::start(&cfg);
        assert!(!m.is_healthy("pending"), "首次探测成功前不能当健康");
        let rx = m.subscribe();
        assert_eq!(
            rx.borrow().get("pending"),
            Some(&false),
            "初始快照必须把 pending 状态带给会话，会话据此先不注册"
        );
    }

    /// Round 10：首次探测**立即执行**（不再先睡一个 interval）。否则默认
    /// interval=10s 时，一个早已挂掉的后端会被注册并服务 10 秒才被摘掉。
    #[tokio::test]
    async fn first_probe_runs_immediately_and_notifies_subscribers() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = l.accept().await {
                drop(stream);
            }
        });
        let mut cfg = ClientConfig::default();
        cfg.proxies.push(ProxyConfig {
            name: "first-probe".into(),
            proxy_type: "tcp".into(),
            local_addr: live.to_string(),
            health_check_type: "tcp".into(),
            // interval 放到 120 秒：若「首次探测立即执行」回归成等一个
            // interval，60 秒的 guard 会先超时；高负载下真正的立即探测则
            // 有充足余量完成。
            health_check_interval_s: 120,
            health_check_timeout_s: 2,
            health_check_max_failed: 1,
            ..Default::default()
        });
        let m = Monitor::start(&cfg);
        let mut rx = m.subscribe();
        tokio::time::timeout(TEST_GUARD, async {
            loop {
                if m.is_healthy("first-probe") {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("首次探测应立即执行，而不是先等一个 interval");
        // 翻转还必须通过 watch 快照通知出来（会话靠它发 NewProxy）。
        tokio::time::timeout(TEST_GUARD, async {
            while rx.borrow_and_update().get("first-probe") != Some(&true) {
                rx.changed().await.unwrap();
            }
        })
        .await
        .expect("健康翻转后订阅端应被唤醒");
    }

    /// 端口为正数的普通代理仍要正常登记健康检查，跳过逻辑不能扩大化。
    #[tokio::test]
    async fn positive_local_port_still_gets_health_monitor() {
        let mut cfg = ClientConfig::default();
        cfg.proxies.push(ProxyConfig {
            name: "normal-tcp".into(),
            proxy_type: "tcp".into(),
            local_addr: "127.0.0.1:8080".into(),
            health_check_type: "tcp".into(),
            ..Default::default()
        });
        let m = Monitor::start(&cfg);
        assert!(
            m.lock().contains_key("normal-tcp"),
            "非 0 端口的代理必须照常登记探测状态"
        );
    }

    #[test]
    fn local_addr_port_parses_v4_v6_and_missing() {
        assert_eq!(local_addr_port("127.0.0.1:0"), Some(0));
        assert_eq!(local_addr_port("[::1]:0"), Some(0));
        assert_eq!(
            local_addr_port("[fe80::1%12]:9000"),
            Some(9000),
            "带 scope id 的 IPv6 本地地址也要能取出端口"
        );
        assert_eq!(local_addr_port("localhost:8080"), Some(8080));
        assert_eq!(local_addr_port("[::1]:9000"), Some(9000));
        assert_eq!(local_addr_port(""), None);
        assert_eq!(local_addr_port("127.0.0.1"), None);
    }

    #[test]
    fn unknown_proxy_is_healthy() {
        // 没配健康检查的代理不该被拦住
        assert!(mon().is_healthy("whatever"));
    }

    /// Round 16：`publish_snapshot` 必须**持状态锁发布**，不能先取快照、解锁
    /// 后再 `send_replace`。
    ///
    /// 构造的交错：publish 已取到 `{b: false}` 但尚未发布，此时并发 `record`
    /// 把 b 翻成 true 并发布 `{b: true}`；旧实现随后用旧快照覆盖回 false ——
    /// 状态表是 true，watch 却永远停在 false（会话不注册健康代理）。
    /// 钩子固定在“已取快照、尚未 send_replace”的位置：
    /// * 修好后 `record` 被状态锁挡住，publish 先发旧快照，再由 `record` 发新快照；
    /// * 旧实现里 `record` 会抢先发布，随后被旧快照覆盖。
    #[test]
    fn publish_snapshot_holds_state_lock_during_send() {
        use std::sync::mpsc;

        let m = mon();
        m.record("a", "a", true, 1);
        m.record("b", "b", false, 1);
        let rx = m.subscribe();

        let (entered_tx, entered_rx) = mpsc::channel::<()>();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let release_rx = std::sync::Mutex::new(release_rx);
        m.set_publish_hook(Some(Arc::new(move || {
            let _ = entered_tx.send(());
            let _ = release_rx.lock().unwrap_or_else(|e| e.into_inner()).recv();
        })));

        let m_pub = m.clone();
        let publisher = std::thread::spawn(move || {
            // 不存在的名字：只做一次空的状态删除，然后走 publish_snapshot。
            m_pub.remove("ghost");
        });
        entered_rx.recv().expect("publish_snapshot 应进入钩子");

        let m_rec = m.clone();
        let recorder = std::thread::spawn(move || m_rec.record("b", "b", true, 1));
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(
            rx.borrow().get("b"),
            Some(&false),
            "publish 尚未完成时，并发 record 必须被状态锁挡住（旧实现会抢先发布 true）"
        );

        release_tx.send(()).unwrap();
        publisher.join().unwrap();
        recorder.join().unwrap();
        m.set_publish_hook(None);

        assert_eq!(
            rx.borrow().get("b"),
            Some(&true),
            "publish 的旧快照不能覆盖并发 record 发布的更新快照（状态表 true ⇔ watch true）"
        );
        assert!(m.is_healthy("b"));
    }

    /// Round 16：大量健康代理并发首次探测（`record_gated`）与 `publish_snapshot`
    /// 交错的压力回归。修好后两者都持同一把状态锁发布，任何一份快照都对应
    /// 发布瞬间的状态；旧实现下旧快照可能在探测全部成功后才落地，最终 watch
    /// 会停在“部分/全部 false”，而状态表全是 true，会话再也不会收到 `changed()`。
    #[test]
    fn stress_concurrent_record_gated_and_publish_snapshot_stays_consistent() {
        const N: usize = 400;
        let m = mon();
        for i in 0..N {
            let name = format!("p{i}");
            // 预先建条目并给一个世代，后续用 record_stale 走 record_gated 路径。
            m.record(&name, &name, false, 1);
            m.record(&name, &name, true, 1);
        }
        let generations: Vec<u64> = (0..N)
            .map(|i| m.generation_of(&format!("p{i}")).expect("条目应存在"))
            .collect();
        // 把全部状态重置为 false，模拟首次探测全部 pending 的启动窗口。
        for i in 0..N {
            let name = format!("p{i}");
            m.record(&name, &name, false, 1);
        }

        let recorder = {
            let m = m.clone();
            std::thread::spawn(move || {
                for (i, gen) in generations.into_iter().enumerate() {
                    let name = format!("p{i}");
                    m.record_stale(&name, &name, gen, true, 1);
                }
            })
        };
        let publisher = {
            let m = m.clone();
            std::thread::spawn(move || {
                // 等价于启动 / reset 窗口里的 publish_snapshot。
                for _ in 0..500 {
                    m.remove("ghost");
                }
            })
        };
        recorder.join().unwrap();
        publisher.join().unwrap();

        let snap = m.subscribe().borrow().clone();
        assert_eq!(snap.len(), N, "快照应包含全部 {N} 条代理");
        assert!(
            snap.values().all(|v| *v),
            "全部探测已成功且状态表为 true，watch 快照不能再停在 false（实际 false {} 条）",
            snap.values().filter(|v| !**v).count()
        );
        assert!((0..N).all(|i| m.is_healthy(&format!("p{i}"))));
    }

    /// Round 14：同名动态代理被面板替换后，旧配置留下的不健康状态必须被清掉。
    /// 否则新配置已经由服务端直接注册，客户端却仍按旧状态判它不健康。
    #[test]
    fn reset_clears_stale_unhealthy_state_for_replaced_proxy() {
        let m = mon();
        m.record("target", "target", true, 1);
        m.record("target", "target", false, 1);
        assert!(!m.is_healthy("target"), "前提：旧配置的探测状态是不健康");
        // 新配置不再启用健康检查：reset 后“未登记 ⇒ 按健康处理”。
        let replacement = ProxyConfig {
            name: "target".into(),
            proxy_type: "tcp".into(),
            local_addr: "127.0.0.1:8080".into(),
            ..Default::default()
        };
        m.reset(&replacement);
        assert!(
            m.is_healthy("target"),
            "替换后的新配置不再沿用旧探测的失败状态（未登记按健康处理）"
        );
        let rx = m.subscribe();
        assert_eq!(
            rx.borrow().get("target"),
            None,
            "reset 后旧配置的状态必须从快照里消失，否则会与‘缺失=健康’的基线对不上"
        );
        // 新配置后续的真实探测结果仍可重新登记状态。
        m.record("target", "target", false, 1);
        assert!(!m.is_healthy("target"));
    }

    /// 回环上的假本地服务：只 accept 并计数，用来观察健康探测在探哪个地址。
    /// `stop()` abort 掉 accept 任务，listener 随之释放，后续探测即失败。
    struct LiveTarget {
        addr: String,
        hits: Arc<std::sync::atomic::AtomicUsize>,
        task: tokio::task::JoinHandle<()>,
    }

    impl LiveTarget {
        async fn start() -> Self {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = l.local_addr().unwrap().to_string();
            let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let hits2 = hits.clone();
            let task = tokio::spawn(async move {
                while let Ok((stream, _)) = l.accept().await {
                    hits2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    drop(stream);
                }
            });
            Self { addr, hits, task }
        }

        fn hits(&self) -> usize {
            self.hits.load(std::sync::atomic::Ordering::SeqCst)
        }

        async fn stop(self) {
            self.task.abort();
            let _ = self.task.await;
        }
    }

    fn probe_cfg(name: &str, local_addr: &str, interval_s: u64) -> ProxyConfig {
        ProxyConfig {
            name: name.into(),
            proxy_type: "tcp".into(),
            local_addr: local_addr.into(),
            health_check_type: "tcp".into(),
            health_check_interval_s: interval_s,
            health_check_timeout_s: 1,
            health_check_max_failed: 1,
            ..Default::default()
        }
    }

    /// Round 15：面板用新配置替换同名动态代理后：
    /// 1. 旧配置的探测任务必须被取消，不能继续探旧 `local_addr`；
    /// 2. 新配置启用健康检查时必须按新配置立即重启探测；
    /// 3. 新地址挂掉后要由新探测把代理判成不健康（证明状态确实由新配置驱动）。
    ///
    /// 修复前 `reset` 只删状态：旧任务下一拍按旧地址 `record(false)` 会把
    /// 刚替换的新代理重新标成不健康，工作连接被拒、`ResumeCommit` 漏报。
    #[tokio::test]
    async fn reset_aborts_old_probe_and_reprobes_replacement_config() {
        let old = LiveTarget::start().await;
        let new = LiveTarget::start().await;

        let mut cfg = ClientConfig::default();
        cfg.proxies.push(probe_cfg("target", &old.addr, 1));
        let m = Monitor::start(&cfg);
        tokio::time::timeout(TEST_GUARD, async {
            while !m.is_healthy("target") {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("旧配置首次探测应立即成功");
        assert!(old.hits() >= 1, "前提：旧配置的探测任务确实在探旧地址");

        // 与原动态代理同名的新配置：仍启用健康检查，但 local_addr 换新。
        let replacement = probe_cfg("target", &new.addr, 1);
        m.reset(&replacement);
        assert!(
            m.is_healthy("target"),
            "reset 后基线为未知 ⇒ 健康（服务端 admin 已直接注册新代理）"
        );

        // reset 后必须按新配置起探：新地址应在下一个探测拍前就被访问。
        tokio::time::timeout(TEST_GUARD, async {
            while new.hits() == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("reset 后必须按新的 ProxyConfig 启动探测任务");
        assert!(
            m.is_healthy("target"),
            "新地址存活时，新探测的成功结果不应把代理标成不健康"
        );

        // 旧 probe 必须已取消：先留一点时间让在途探测落地，再等过一个旧
        // interval，旧地址不应再收到连接。旧任务若存活，会在这段时间里按
        // 旧配置再探一次（旧地址是活的），并在旧目标已死时把新代理毒化。
        tokio::time::sleep(Duration::from_millis(150)).await;
        let old_hits_after_reset = old.hits();
        tokio::time::sleep(Duration::from_millis(1300)).await;
        assert_eq!(
            old.hits(),
            old_hits_after_reset,
            "reset 后旧 probe 不应继续探测旧 local_addr"
        );
        assert!(m.is_healthy("target"), "旧 probe 的结果不应再影响新配置");

        // 让新地址挂掉：新 probe 的失败必须能把新代理翻成不健康。
        new.stop().await;
        tokio::time::timeout(TEST_GUARD, async {
            while m.is_healthy("target") {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("新配置连续探测失败后必须把代理判为不健康（证明新 probe 在驱动状态）");

        old.stop().await;
    }

    /// Round 15：面板**新增**一条启用健康检查的代理（不是替换旧条目）时，
    /// `reset` 也必须按新配置启动探测；此前新加的健康检查代理根本没有 probe。
    #[tokio::test]
    async fn reset_for_new_panel_proxy_starts_probe_from_its_config() {
        let new = LiveTarget::start().await;
        let m = Monitor::start(&ClientConfig::default());
        assert!(m.is_healthy("added"), "未登记按健康处理");

        // interval 120 秒：若「reset 后立即起探」回归成等 interval，60 秒
        // guard 会先超时，不会被一个很短的 interval 掩盖。
        m.reset(&probe_cfg("added", &new.addr, 120));
        assert!(
            m.is_healthy("added"),
            "面板新增的健康检查代理初始基线为未知 ⇒ 健康"
        );
        tokio::time::timeout(TEST_GUARD, async {
            while new.hits() == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("reset 必须为面板新增的健康检查代理启动探测任务");

        new.stop().await;
    }

    /// Round 15：面板删除动态代理后，`Monitor::remove` 必须取消它的探测
    /// 任务并从状态表 / 快照移除，不能继续在后台探测已删代理。
    #[tokio::test]
    async fn remove_aborts_probe_and_forgets_state() {
        let target = LiveTarget::start().await;
        let mut cfg = ClientConfig::default();
        cfg.proxies.push(probe_cfg("gone", &target.addr, 1));
        let m = Monitor::start(&cfg);
        tokio::time::timeout(TEST_GUARD, async {
            while !m.is_healthy("gone") {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("首次探测应立即成功");
        assert!(target.hits() >= 1, "前提：探测任务在探该地址");

        m.remove("gone");
        assert!(m.is_healthy("gone"), "移除后缺失按健康处理");
        let rx = m.subscribe();
        assert_eq!(
            rx.borrow().get("gone"),
            None,
            "移除后快照里不应再有该代理的状态"
        );

        tokio::time::sleep(Duration::from_millis(150)).await;
        let hits_after_remove = target.hits();
        tokio::time::sleep(Duration::from_millis(1200)).await;
        assert_eq!(
            target.hits(),
            hits_after_remove,
            "remove 后已删代理的探测任务必须被取消"
        );

        target.stop().await;
    }

    /// Round 15：`reset` 之前已经发出的旧世代探测、在 `reset` 之后才落地时，
    /// 必须被世代门控丢弃；不能把刚替换的新配置重新标成不健康。
    ///
    /// 这里新配置仍启用健康检查（指向一个活的地址），所以 reset 后当前条目
    /// 属于更高的新世代；注入旧世代的 `false` 不能覆盖它。
    #[tokio::test]
    async fn stale_old_generation_tick_after_reset_is_ignored() {
        let mut cfg = ClientConfig::default();
        // 旧配置指向死端口；仅用来拿到旧世代（interval 10s 保证测试期间
        // 不会再有新的旧任务拍子干扰）。
        cfg.proxies.push(ProxyConfig {
            name: "target".into(),
            proxy_type: "tcp".into(),
            local_addr: "127.0.0.1:1".into(),
            health_check_type: "tcp".into(),
            health_check_interval_s: 10,
            health_check_timeout_s: 1,
            health_check_max_failed: 1,
            ..Default::default()
        });
        let m = Monitor::start(&cfg);
        let old_gen = m.generation_of("target").expect("旧配置应有探测世代");

        // 新配置仍启用健康检查，但改探一个活的 local_addr。
        let new = LiveTarget::start().await;
        let replacement = probe_cfg("target", &new.addr, 10);
        m.reset(&replacement);
        let rx = m.subscribe();
        assert!(m.is_healthy("target"));
        assert_eq!(
            rx.borrow().get("target"),
            Some(&true),
            "新配置的基线是未知 ⇒ 健康，快照里不该是旧状态或缺失"
        );

        // 模拟旧 probe 在 reset 前已发起、reset 后才拿到 false 的那一拍。
        m.record_stale("target", "target", old_gen, false, 1);
        assert!(
            m.is_healthy("target"),
            "旧世代的失败结果必须被丢弃，不能把替换后的新代理重新标成不健康"
        );
        assert_eq!(
            rx.borrow().get("target"),
            Some(&true),
            "旧世代的迟到结果不应把快照改成 false"
        );

        new.stop().await;
    }

    #[test]
    fn needs_several_failures_before_giving_up() {
        let m = mon();
        m.record("p", "p", true, 3);
        assert!(m.is_healthy("p"));
        // 前两次失败只是抖动，仍然服务
        m.record("p", "p", false, 3);
        assert!(m.is_healthy("p"), "一次抖动不该让后端下线");
        m.record("p", "p", false, 3);
        assert!(m.is_healthy("p"));
        // 第三次达到阈值
        m.record("p", "p", false, 3);
        assert!(!m.is_healthy("p"), "连续失败到阈值必须下线");
    }

    #[test]
    fn one_success_clears_the_streak() {
        let m = mon();
        m.record("p", "p", false, 2);
        m.record("p", "p", false, 2);
        assert!(!m.is_healthy("p"));
        m.record("p", "p", true, 2);
        assert!(m.is_healthy("p"), "恢复后必须立刻重新服务");
        // 恢复一次之后又要重新累计
        m.record("p", "p", false, 2);
        assert!(m.is_healthy("p"));
        m.record("p", "p", false, 2);
        assert!(!m.is_healthy("p"));
    }

    #[tokio::test]
    async fn tcp_probe_detects_dead_ports() {
        // 端口几乎不可能有人监听
        assert!(!probe_tcp("127.0.0.1:1", Duration::from_millis(200), "").await);
    }

    #[tokio::test]
    async fn tcp_probe_detects_live_ports() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                if l.accept().await.is_err() {
                    break;
                }
            }
        });
        assert!(probe_tcp(&addr.to_string(), PROBE_GUARD, "").await);
    }

    #[tokio::test]
    async fn http_probe_rejects_bad_status() {
        // 起一个只回 500 的小服务
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                use tokio::io::AsyncReadExt;
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(b"HTTP/1.1 500 Internal Server Error\r\n\r\n")
                    .await;
            }
        });
        assert!(
            !probe_http(&addr.to_string(), "/", &[], PROBE_GUARD, "").await,
            "500 不能算健康"
        );
    }

    #[tokio::test]
    async fn http_probe_accepts_2xx() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                use tokio::io::AsyncReadExt;
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                    .await;
            }
        });
        assert!(probe_http(&addr.to_string(), "/healthz", &[], PROBE_GUARD, "").await);
    }

    /// 最小 UDP DNS 应答器：A 查询按给定顺序返回（AAAA 回空）。
    async fn spawn_mock_dns_answers(answers: Vec<Ipv4Addr>) -> std::net::SocketAddr {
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
                let count = if answer { answers.len() as u16 } else { 0 };
                let mut resp = Vec::new();
                resp.extend_from_slice(&query[..2]);
                resp.extend_from_slice(&0x8180u16.to_be_bytes());
                resp.extend_from_slice(&1u16.to_be_bytes());
                resp.extend_from_slice(&count.to_be_bytes());
                resp.extend_from_slice(&0u16.to_be_bytes());
                resp.extend_from_slice(&0u16.to_be_bytes());
                resp.extend_from_slice(question);
                for ip in &answers {
                    resp.extend_from_slice(&[0xC0, 0x0C]);
                    resp.extend_from_slice(&1u16.to_be_bytes());
                    resp.extend_from_slice(&1u16.to_be_bytes());
                    resp.extend_from_slice(&60u32.to_be_bytes());
                    resp.extend_from_slice(&4u16.to_be_bytes());
                    resp.extend_from_slice(&ip.octets());
                }
                let _ = sock.send_to(&resp, peer).await;
            }
        });
        addr
    }

    /// 任意 A 查询都回 127.0.0.1，AAAA 回空。
    async fn spawn_mock_dns_loopback() -> std::net::SocketAddr {
        spawn_mock_dns_answers(vec![Ipv4Addr::LOCALHOST]).await
    }

    /// 回归（Round 9）：健康检查解析 `local_addr` 里的主机名时也要跟随
    /// `dnsServer`；原先走系统 resolver，只在自定义 DNS 里可解析的本地目标
    /// 会被误判成不健康。
    #[tokio::test]
    async fn tcp_probe_uses_configured_dns_server() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = l.accept().await {
                drop(stream);
            }
        });
        let dns = spawn_mock_dns_loopback().await;
        assert!(
            probe_tcp(
                &format!("health-dns-only.invalid:{}", live.port()),
                PROBE_GUARD,
                &dns.to_string()
            )
            .await,
            "配了 dnsServer 时，健康检查必须能解析只在自定义 DNS 里的主机名"
        );
    }

    /// Round 10：多地址解析里**首地址黑洞**时，后续地址必须还能在同一个
    /// timeout 内被尝试。旧实现串行 `for addr { connect }`，首个黑洞地址
    /// 会吃掉整个 timeout，明明有可用的 127.0.0.1 也会被判不健康。
    #[tokio::test]
    async fn tcp_probe_happy_eyeballs_beats_blackholed_first_answer() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = l.accept().await {
                drop(stream);
            }
        });
        // 192.0.2.1 在真实网络里是黑洞（本机实测 connect 要 ~21s）；若环境
        // 直接回不可达也只会更快失败，不影响断言。
        let dns =
            spawn_mock_dns_answers(vec![Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::LOCALHOST]).await;
        let started = std::time::Instant::now();
        // 20 秒探测预算：探测与调度有足够余量；若 Happy Eyeballs 回退失效，
        // 首地址会吃满 20 秒并返回 false，断言仍然抓得住。
        let probe_timeout = PROBE_GUARD;
        let ok = probe_tcp(
            &format!("blackhole-first.invalid:{}", live.port()),
            probe_timeout,
            &dns.to_string(),
        )
        .await;
        assert!(
            ok,
            "首地址黑洞时，后续可用的 127.0.0.1 必须被尝试（耗时 {:?}）",
            started.elapsed()
        );
        assert!(
            started.elapsed() < probe_timeout,
            "必须在探测 timeout 内通过错峰拨号成功，实际 {:?}",
            started.elapsed()
        );
    }

    /// HTTP 探测同样要多地址错峰：连上首地址之前就卡死时，后面的地址也要试。
    #[tokio::test]
    async fn http_probe_happy_eyeballs_beats_blackholed_first_answer() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                use tokio::io::AsyncReadExt;
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                    .await;
            }
        });
        let dns =
            spawn_mock_dns_answers(vec![Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::LOCALHOST]).await;
        let started = std::time::Instant::now();
        let probe_timeout = PROBE_GUARD;
        let ok = probe_http(
            &format!("blackhole-http.invalid:{}", live.port()),
            "/",
            &[],
            probe_timeout,
            &dns.to_string(),
        )
        .await;
        assert!(ok, "HTTP 探测也必须能在首地址黑洞时回退到后续地址");
        assert!(started.elapsed() < probe_timeout);
    }

    /// 在指定 IPv4 地址上起一个假 HTTP 服务，按固定状态行应答（`None` =
    /// 收到连接后不给任何响应直接断开）。返回实际端口与 accept 次数。
    async fn spawn_http_probe_server(
        ip: Ipv4Addr,
        port: u16,
        reply: Option<&'static str>,
    ) -> (u16, Arc<std::sync::atomic::AtomicUsize>) {
        let l = tokio::net::TcpListener::bind((ip, port)).await.unwrap();
        let port = l.local_addr().unwrap().port();
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hits2 = hits.clone();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                hits2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if let Some(reply) = reply {
                    tokio::spawn(async move {
                        use tokio::io::AsyncReadExt;
                        let mut buf = [0u8; 1024];
                        let _ = s.read(&mut buf).await;
                        let _ = s.write_all(reply.as_bytes()).await;
                    });
                }
                // reply=None：流在这里 drop，模拟回响应前复位 / EOF。
            }
        });
        (port, hits)
    }

    /// 选一个本机可绑定的第二 IPv4 地址。Linux/Windows 优先用回环别名
    /// 127.0.0.2；macOS 默认只给 lo0 配 127.0.0.1，改用出站网卡的本机地址。
    fn second_probe_ipv4() -> Option<Ipv4Addr> {
        let alias = Ipv4Addr::new(127, 0, 0, 2);
        if std::net::TcpListener::bind((alias, 0)).is_ok() {
            return Some(alias);
        }
        let probe = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
        probe.connect((Ipv4Addr::new(192, 0, 2, 1), 80)).ok()?;
        match probe.local_addr().ok()?.ip() {
            std::net::IpAddr::V4(ip) if !ip.is_loopback() && !ip.is_unspecified() => Some(ip),
            _ => None,
        }
    }

    /// 两个 DNS 地址（127.0.0.1 → 本机第二地址）指向同一端口：首地址按
    /// `first_reply` 应答，第二地址固定回 200。返回 `(探测结果, 首地址命中数,
    /// 第二地址命中数)`；平台没有第二个可绑定 IPv4 时返回 `None`。
    async fn probe_two_addresses(
        first_reply: Option<&'static str>,
    ) -> Option<(bool, usize, usize)> {
        let second_ip = second_probe_ipv4()?;
        let (port, first_hits) = spawn_http_probe_server(Ipv4Addr::LOCALHOST, 0, first_reply).await;
        let (same_port, second_hits) = spawn_http_probe_server(
            second_ip,
            port,
            Some("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
        )
        .await;
        assert_eq!(same_port, port, "两个地址必须监听同一端口");
        let dns = spawn_mock_dns_answers(vec![Ipv4Addr::LOCALHOST, second_ip]).await;
        let ok = probe_http(
            &format!("two-address-http.invalid:{port}"),
            "/healthz",
            &[],
            PROBE_GUARD,
            &dns.to_string(),
        )
        .await;
        let first = first_hits.load(std::sync::atomic::Ordering::SeqCst);
        let second = second_hits.load(std::sync::atomic::Ordering::SeqCst);
        Some((ok, first, second))
    }

    /// 回归（Round 12）：首地址 TCP 连上但返回非 2xx（500）时，必须把该地址
    /// 剔除并在同一 deadline 内继续尝试剩余的 A/AAAA 地址；第二地址回 200
    /// 时整次 HTTP 探测必须判健康。Round 10 的 Happy Eyeballs 改写只在
    /// 「连不上」时回退，连上之后拿到 500 就直接返回 false 了。
    #[tokio::test]
    async fn http_probe_falls_back_to_remaining_address_after_non_2xx() {
        let Some((ok, first, second)) =
            probe_two_addresses(Some("HTTP/1.1 500 Internal Server Error\r\n\r\n")).await
        else {
            eprintln!("skip: 本机没有第二个可绑定的 IPv4 地址");
            return;
        };
        assert!(
            ok,
            "首地址返回 500 后必须继续尝试剩余地址并接受第二地址的 200"
        );
        assert_eq!(first, 1, "必须先实际尝试 127.0.0.1");
        assert_eq!(second, 1, "必须回退到第二地址");
    }

    /// 回归（Round 12）：首地址返回畸形状态行，或连上后不发任何字节就断开
    /// （复位 / EOF）时，同样必须继续尝试剩余地址。此前这两类失败都会在
    /// 第一次尝试后直接判不健康，后面的可用地址永远没有机会。
    #[tokio::test]
    async fn http_probe_falls_back_after_malformed_status_or_reset() {
        let cases: [(&str, Option<&'static str>); 2] = [
            ("畸形状态行", Some("NOT-HTTP\r\n\r\n")),
            ("回响应前复位", None),
        ];
        for (label, reply) in cases {
            let Some((ok, first, second)) = probe_two_addresses(reply).await else {
                eprintln!("skip: 本机没有第二个可绑定的 IPv4 地址");
                return;
            };
            assert!(ok, "{label} 后必须继续尝试剩余地址并接受第二地址的 200");
            assert_eq!(first, 1, "{label}: 必须先尝试首地址");
            assert_eq!(second, 1, "{label}: 必须回退到第二个地址");
        }
    }

    /// DNS 解析时间必须计入探测 timeout：自定义 DNS 不回包时，探测应在
    /// timeout 附近返回，而不是先阻塞在 5 秒的 DNS 查询上再花一整份 timeout。
    #[tokio::test]
    async fn probe_timeout_covers_dns_resolution() {
        // 绑一个 UDP 端口但从不回包：自定义 DNS 查询会一直等。
        let silent_dns = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dns = silent_dns.local_addr().unwrap();
        let started = std::time::Instant::now();
        let ok = probe_tcp(
            "dns-silent.invalid:80",
            Duration::from_secs(1),
            &dns.to_string(),
        )
        .await;
        assert!(!ok, "DNS 没有响应时探测必须判失败");
        // DNS 单次查询默认 5 秒；探测 timeout 取 1 秒。若 DNS 解析没计入
        // 探测 timeout，这里会等到 ~5 秒才返回；4.5 秒阈值既留出高负载下
        // 定时器延迟的余量，也仍能与未覆盖的情形区分开。
        assert!(
            started.elapsed() < Duration::from_millis(4500),
            "DNS 解析必须计入 timeout（1s），实际耗时 {:?}",
            started.elapsed()
        );
    }

    /// 回归（Round 24）：`103 Early Hints` 是中间响应，后面真正的最终响应
    /// 才是判定依据。旧实现只 `read` 一次（最多 64 字节）并取第一个状态码，
    /// 于是 103 被当成最终状态、判成非 2xx；启用了 `early_hints` 的健康
    /// 后端正因此被误判下线。
    #[tokio::test]
    async fn http_probe_skips_103_early_hints_until_final_2xx() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                tokio::spawn(async move {
                    use tokio::io::AsyncReadExt;
                    let mut buf = [0u8; 1024];
                    let _ = s.read(&mut buf).await;
                    let _ = s
                        .write_all(
                            b"HTTP/1.1 103 Early Hints\r\nLink: </app.js>; rel=preload\r\n\r\n\
                              HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
                        )
                        .await;
                });
            }
        });
        assert!(
            probe_http(&addr.to_string(), "/", &[], PROBE_GUARD, "").await,
            "103 Early Hints 之后的最终 200 必须判健康"
        );
    }

    /// 响应头可能被 TCP 拆成多段到达（旧实现一次 `read` 最多 64 字节，拿到
    /// 半截状态行就判失败）；1xx 也可以有多份，必须逐份跳过直到最终响应。
    #[tokio::test]
    async fn http_probe_reads_fragmented_interim_then_final_head() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                tokio::spawn(async move {
                    use tokio::io::AsyncReadExt;
                    let mut buf = [0u8; 1024];
                    let _ = s.read(&mut buf).await;
                    let parts: [&[u8]; 4] = [
                        b"HTTP/1.1 103 Early Hin",
                        b"ts\r\nLink: </app.js>; rel=preload\r\n\r\nHTTP/1.1 100 Cont",
                        b"inue\r\n\r\nHTTP/1.1 20",
                        b"0 OK\r\nContent-Length: 0\r\n\r\n",
                    ];
                    for part in parts {
                        if s.write_all(part).await.is_err() {
                            return;
                        }
                        tokio::time::sleep(Duration::from_millis(30)).await;
                    }
                });
            }
        });
        assert!(
            probe_http(&addr.to_string(), "/", &[], PROBE_GUARD, "").await,
            "分片到达的 103/100 之后，最终 200 必须判健康"
        );
    }

    /// `101 Switching Protocols` 是终态（对齐 Go transport 的 101 例外）：
    /// 不能把它当普通 1xx 跳过去等下一份响应头；且 101 不是 2xx，判不健康。
    #[tokio::test]
    async fn http_probe_treats_101_as_terminal_non_2xx() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                tokio::spawn(async move {
                    use tokio::io::AsyncReadExt;
                    let mut buf = [0u8; 1024];
                    let _ = s.read(&mut buf).await;
                    let _ = s
                        .write_all(
                            b"HTTP/1.1 101 Switching Protocols\r\n\
                              Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
                        )
                        .await;
                    // 若误把 101 当 1xx 继续读，就会看到这段 200 并判健康。
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    let _ = s
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                        .await;
                });
            }
        });
        assert!(
            !probe_http(&addr.to_string(), "/", &[], PROBE_GUARD, "").await,
            "101 是终态且非 2xx，不能继续跳过它去接受后面的 200"
        );
    }

    /// 判定必须看**最终**状态码：103 之后若最终是 500，不能因为前面出现过
    /// 1xx 就判健康。
    #[tokio::test]
    async fn http_probe_checks_final_code_after_103() {
        let (port, hits) = spawn_http_probe_server(
            Ipv4Addr::LOCALHOST,
            0,
            Some(
                "HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n\
                 HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n",
            ),
        )
        .await;
        assert!(
            !probe_http(&format!("127.0.0.1:{port}"), "/", &[], PROBE_GUARD, "").await,
            "103 之后的最终 500 必须判不健康"
        );
        assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// 1xx 之后始终等不到最终响应头时，探测必须等在同一个 deadline 上并
    /// 失败：既不能见了 103 就立刻判失败，也不能每份 1xx 重新计时 / 永久挂住。
    #[tokio::test]
    async fn http_probe_interim_only_times_out_within_deadline() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                tokio::spawn(async move {
                    use tokio::io::AsyncReadExt;
                    let mut buf = [0u8; 1024];
                    let _ = s.read(&mut buf).await;
                    let interim = b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n";
                    let _ = s.write_all(interim).await;
                    // 持续补 103，但始终不给最终响应；探测应按总 deadline 超时。
                    loop {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        if s.write_all(interim).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        let budget = Duration::from_millis(800);
        let started = std::time::Instant::now();
        let ok = tokio::time::timeout(
            TEST_GUARD,
            probe_http(&addr.to_string(), "/", &[], budget, ""),
        )
        .await
        .expect("1xx 持续到来时 probe_http 也必须返回，不能永久挂住");
        assert!(!ok, "只有 1xx、没有最终 2xx 时探测必须失败");
        let elapsed = started.elapsed();
        assert!(
            elapsed >= budget - Duration::from_millis(150),
            "不能见 103 就立刻判失败，必须等到最终响应或 deadline，实际 {:?}",
            elapsed
        );
        assert!(
            elapsed < Duration::from_millis(4500),
            "必须在总 deadline 内返回，不能每份 1xx 重新计时 / 永久等待，实际 {:?}",
            elapsed
        );
    }
}
