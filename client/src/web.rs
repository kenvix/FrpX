//! 客户端本地管理界面（`[webServer]`）。
//!
//! # 与官方 frpc 的关系
//!
//! 官方 frpc 也有 `[webServer]`，但它**只能看和重载配置** —— 想加一条隧道
//! 仍然得回去改配置文件。这里多做了一步：可以直接增删代理，而且走的是和
//! "服务端面板下发的 `ServerCmd`"**同一条链路**（注册 `NewProxy` / 撤销
//! `CloseProxy`），所以两个入口的行为完全一致，不会出现"面板加得了、
//! 本地界面加不了"这种分裂。
//!
//! # 为什么写操作要排队
//!
//! 控制连接（[`FrpConn`]）是被会话主循环**独占**的：收发都在那一个 `select!`
//! 里。所以 Web 侧不能直接 `conn.send_msg(...)`，只能把请求塞进一条通道，
//! 由主循环取出来执行（见 [`handle_request`]）。
//!
//! 这不只是为了"避免数据竞争"，还为了**等 `NewProxyResp` 期间能顺手处理
//! `ReqWorkConn`**：服务端一边回注册结果、一边在要工作连接，如果这里只顾着
//! 等回应、不去建连接，服务端就会认为本端掉线，把刚注册的代理收回去。
//!
//! # 默认关闭
//!
//! `[webServer] port` 不写就是 0 —— 那时候整个模块**一行都不会执行**：
//! 没有监听端口，没有后台任务，与上一个版本完全一致。

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use nfrp_common::{
    config::{ClientConfig, HttpHeader, ProxyConfig, VisitorConfig},
    frp::{
        conn::FrpConn,
        msg::{CloseProxy, FrpMessage},
    },
    http1,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    net::TcpListener,
    sync::{mpsc, oneshot, Semaphore},
};
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};

use crate::{
    commands::{apply_server_cmd, effective_new_proxy, PanelAddState},
    health,
    registry::{ProxyOrigin, ProxyTable},
    session::{route_new_proxy_resp, settle_server_cmd, ProxyAttempts},
    store::Store,
    ClientSession, ServerLink,
};

/// 等 `NewProxyResp` 的最长时间。
const REGISTER_TIMEOUT: Duration = Duration::from_secs(15);

/// Web 侧等主循环**开始处理**之后完成一次写操作的最长时间。
///
/// 计时从请求被主循环从队列里取出（`started` 信号）才开始，**不包含排队时间**。
/// 原先 `Hub::ask` 一入队就开始计时：排在慢 add 后面的请求 20 秒到点报错，但
/// 主循环随后仍会执行它 → 调用方看到失败、代理/删除却真的生效了。
const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);

/// 健康检查路径（免鉴权）。
pub const HEALTHZ_PATH: &str = "/api/healthz";

/// 客户端管理界面能同时处理的连接数上限（与 frps 面板同口径：128）。
///
/// 面板是低频管理界面，正常使用并发个位数；没有上限时，别人开一堆连接就能
/// 把任务/内存占满，而面板与隧道业务在同一个进程里。
pub(crate) const MAX_WEB_CONNS: usize = 128;

/// 读**整条请求**（请求头 + 按 CL/TE 分帧后的请求体）的总超时。
///
/// 没有它的话，128 个连接各发一个字节就能长期占满并发闸门（slowloris）。
const HEAD_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// 一次写操作的回执。
pub type Reply = oneshot::Sender<Result<String, String>>;

/// 交给会话主循环执行的写操作。
pub enum Request {
    /// 新增代理并注册到服务端。
    AddProxy {
        proxy: Box<ProxyConfig>,
        reply: Reply,
        /// 主循环开始处理（dequeue）时发信号；`Hub::ask` 收到它才启动
        /// [`REQUEST_TIMEOUT`] 计时，避免把排队时间算进操作超时。
        started: oneshot::Sender<()>,
    },
    /// 移除代理并通知服务端。
    RemoveProxy {
        name: String,
        reply: Reply,
        started: oneshot::Sender<()>,
    },
}

/// 会话守卫：会话一结束就把请求通道摘掉。
///
/// 用 `Drop` 而不是在函数末尾手写一句 `detach` —— 会话里有好几处提前
/// `?` 返回，手写的话迟早漏掉一条，而漏掉的后果是"重连期间界面上的操作
/// 全部卡 20 秒然后超时"，很难联想到是这个原因。
pub struct SessionGuard(Arc<Hub>);

impl SessionGuard {
    pub fn new(hub: Arc<Hub>, tx: mpsc::UnboundedSender<Request>) -> Self {
        hub.attach_session(tx);
        Self(hub)
    }
}

impl Drop for SessionGuard {
    fn drop(&mut self) {
        self.0.detach_session();
    }
}

/// Web 界面的共享状态。
pub struct Hub {
    cfg: Arc<ClientConfig>,
    proxies: ProxyTable,
    store: Arc<Store>,
    health: Arc<health::Monitor>,
    /// 当前会话（重连期间为 None）。
    session: tokio::sync::watch::Receiver<Option<Arc<ClientSession>>>,
    /// 与**当前**会话之间的写请求通道。会话重建时会被换掉。
    req_tx: Mutex<Option<mpsc::UnboundedSender<Request>>>,
    /// `stop` 的触发点：`POST /api/stop` 置 true，主循环据此退出。
    ///
    /// 用 `watch` 而不是 `Notify`：watch 的**值会留存**，所以 stop 请求即使在
    /// 主循环还没进 `select!` 时到达也不会丢（`Notify` 只在恰好有 waiter 时生效）。
    stop: tokio::sync::watch::Sender<bool>,
    /// 最近一次会话的失败原因（连不上 / 被拒绝 / 注册超时……）。
    ///
    /// 自启动场景（`frpc.vbs` 隐藏窗口）下没有控制台，进程又按
    /// 退避策略**不再退出**，于是失败会完全静默 —— 用户只看到面板里的空列表。
    /// 这里把最后一次错误留在内存里，由 `/api/status` 与页面直接展示。
    last_error: Mutex<String>,
    /// 每条代理在**当前/最近一次**会话里的注册结果（键是配置里的原始 `name`）。
    reg_states: Mutex<HashMap<String, RegState>>,
    /// 最近一次配置 reload 的桥接插件证书错误（键是配置里的原始 `name`）。
    ///
    /// 与 `reg_states` 分开存：证书读取 / 解析失败不影响服务端注册状态
    /// （`registered` 仍保持服务端结果）；`proxy_json` 会把它合进
    /// `register_error`，对齐官方 `WorkingStatus.Err` 追加
    /// `reload plugin <type>: ...` 的做法。下一次 reload 成功会清掉。
    plugin_reload_errors: Mutex<HashMap<String, String>>,
    /// 等主循环处理完一次写操作的时限（从 dequeue 起算，不含排队）。
    request_timeout: Duration,
}

/// 单条代理的注册结果。
#[derive(Clone, Debug, Default)]
pub struct RegState {
    pub registered: bool,
    /// 服务端回的错误（注册失败时非空）。
    pub error: String,
    /// 最近一次成功注册时服务端回的 `remote_addr`（已按官方展示口径把
    /// tcp/udp 的 `:port` 补成 `serverAddr:port`）。官方 `/api/status` 的
    /// `remote_addr` 就来自这里。
    pub remote_addr: String,
}

impl Hub {
    pub fn new(
        cfg: Arc<ClientConfig>,
        proxies: ProxyTable,
        store: Arc<Store>,
        health: Arc<health::Monitor>,
        session: tokio::sync::watch::Receiver<Option<Arc<ClientSession>>>,
    ) -> Arc<Self> {
        Self::with_request_timeout(cfg, proxies, store, health, session, REQUEST_TIMEOUT)
    }

    /// 带可配置写操作时限的构造（测试用短时限模拟 20 秒超时，生产走 [`Hub::new`]）。
    fn with_request_timeout(
        cfg: Arc<ClientConfig>,
        proxies: ProxyTable,
        store: Arc<Store>,
        health: Arc<health::Monitor>,
        session: tokio::sync::watch::Receiver<Option<Arc<ClientSession>>>,
        request_timeout: Duration,
    ) -> Arc<Self> {
        let (stop, _) = tokio::sync::watch::channel(false);
        Arc::new(Self {
            cfg,
            proxies,
            store,
            health,
            session,
            req_tx: Mutex::new(None),
            stop,
            last_error: Mutex::new(String::new()),
            reg_states: Mutex::new(HashMap::new()),
            plugin_reload_errors: Mutex::new(HashMap::new()),
            request_timeout,
        })
    }

    /// `stop` 的信号接收端（`[webServer]` 启用时由主循环监听）。
    pub fn stop_receiver(&self) -> tokio::sync::watch::Receiver<bool> {
        self.stop.subscribe()
    }

    /// 请求客户端退出 —— `POST /api/stop` 的落点，对应原版 `frpc stop`。
    fn request_stop(&self) {
        let _ = self.stop.send(true);
    }

    /// 会话建好时调用：清掉上一轮的失败原因与注册结果。
    pub fn on_session_started(&self) {
        *self.last_error.lock().unwrap_or_else(|e| e.into_inner()) = String::new();
        self.reg_states
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    /// 记录一次会话失败，供面板展示。
    pub fn note_session_error(&self, err: impl Into<String>) {
        *self.last_error.lock().unwrap_or_else(|e| e.into_inner()) = err.into();
    }

    /// 记录一条代理注册成功（`name` 用配置里的原始名字）。
    ///
    /// 除 `NewProxyResp` 外，面板 `ServerCmd(add_proxy)` 成功（以及回滚恢复
    /// 旧配置）也走这里：服务端 admin 路径直接注册，不会再回 `NewProxyResp`。
    pub fn note_proxy_ok(&self, name: &str) {
        self.note_proxy_ok_with_remote(name, String::new());
    }

    /// 同 [`Hub::note_proxy_ok`]，但同时记下服务端回的 `remote_addr`。
    ///
    /// `remote_addr` 只用于官方形状的 `/api/status`（`remote_addr` 字段）；
    /// 注册失败 / 面板 `ServerCmd` 路径没有这个值，传空串即可。
    pub fn note_proxy_ok_with_remote(&self, name: &str, remote_addr: impl Into<String>) {
        self.reg_states
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                name.to_string(),
                RegState {
                    registered: true,
                    error: String::new(),
                    remote_addr: remote_addr.into(),
                },
            );
    }

    /// 记录一条代理注册失败（`name` 用配置里的原始名字）。
    pub fn note_proxy_err(&self, name: &str, error: impl Into<String>) {
        self.reg_states
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                name.to_string(),
                RegState {
                    registered: false,
                    error: error.into(),
                    remote_addr: String::new(),
                },
            );
    }

    /// 记录一次 reload 中桥接插件证书读取 / 解析失败（`name` 用配置里的原始名字）。
    ///
    /// 不改 `registered`：证书加载失败只影响新连接的 TLS 握手，服务端注册仍然有效；
    /// 错误由 `proxy_json` 合进 `register_error` 暴露，与官方 `WorkingStatus.Err`
    /// 追加 `reload plugin ...` 的做法一致。
    pub fn note_plugin_reload_error(&self, name: &str, error: impl Into<String>) {
        self.plugin_reload_errors
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(name.to_string(), error.into());
    }

    /// 清掉某条代理的 reload 证书错误（之后 reload 读取成功时调用）。
    pub fn clear_plugin_reload_error(&self, name: &str) {
        self.plugin_reload_errors
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(name);
    }

    /// 当前记录的 reload 证书错误（测试 / 状态展示用）。
    pub fn plugin_reload_error(&self, name: &str) -> Option<String> {
        self.plugin_reload_errors
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(name)
            .cloned()
    }

    /// 清除一条代理的注册结果（`ServerCmd(remove_proxy)` 成功后调用）。
    ///
    /// 条目已不在代理表里时 `proxy_json` 不再展示它；清掉旧状态可避免同名
    /// 重新出现时短暂沿用删除前的 `registered=true`。
    pub fn forget_proxy(&self, name: &str) {
        self.reg_states
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(name);
        self.plugin_reload_errors
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(name);
    }

    /// 会话建立时挂上请求通道。
    pub fn attach_session(&self, tx: mpsc::UnboundedSender<Request>) {
        *self.req_tx.lock().unwrap_or_else(|e| e.into_inner()) = Some(tx);
    }

    /// 会话结束时摘掉。
    ///
    /// 不摘的话，重连窗口期的请求会被投进一个**没有人读**的通道，
    /// 用户看到的是"卡 20 秒然后超时"，而不是立刻被告知"客户端没连上"。
    pub fn detach_session(&self) {
        *self.req_tx.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    async fn ask<F>(&self, make: F) -> Result<String, String>
    where
        F: FnOnce(Reply, oneshot::Sender<()>) -> Request,
    {
        let (tx, rx) = oneshot::channel();
        let (started_tx, started_rx) = oneshot::channel();
        let req = make(tx, started_tx);
        let sender = self
            .req_tx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let Some(sender) = sender else {
            return Err("客户端当前没有连上服务端（正在重连？），稍后再试".to_string());
        };
        if sender.send(req).is_err() {
            return Err("客户端会话已结束，请稍后再试".to_string());
        }

        // 排队等待**不设超时**：主循环处理完前一个操作之前，这条请求可能已经
        // 排了十几秒，但那不是它自己的耗时。等主循环 dequeue 时发 `started`。
        if started_rx.await.is_err() {
            return Err("会话在开始处理这条请求前断开了".to_string());
        }
        // 从真正开始处理起算操作时限；同时，如果调用方在此之前已经断开
        // （reply 被 drop），主循环会在 `handle_request` 里看到 `reply.is_closed()`
        // 并直接跳过副作用。
        match tokio::time::timeout(self.request_timeout, rx).await {
            Ok(Ok(r)) => r,
            Ok(Err(_)) => Err("会话在处理这条请求时断开了".to_string()),
            Err(_) => Err(format!("{} 秒内没有完成", self.request_timeout.as_secs())),
        }
    }

    async fn add(&self, body: &str) -> Result<String, String> {
        if body.trim().is_empty() {
            return Err("请求体不能为空（要一个 JSON 的代理配置）".to_string());
        }
        let p: ProxyConfig =
            serde_json::from_str(body).map_err(|e| format!("代理配置解析失败：{e}"))?;
        if p.name.trim().is_empty() {
            return Err("缺少 name".to_string());
        }
        if p.proxy_type.trim().is_empty() {
            return Err("缺少 type".to_string());
        }
        // 类型 / 插件 / tcpmux 三道校验：配置文件路径本来就有，这条 API 路径
        // 原先一道都不过（`tls2raw` 之类未实现的插件能从这里溜进去，
        // 一路要到运行期才逐条连接失败）。
        //
        // `is_remote = false`：调用方是**本机用户**（面板就长在本机上），
        // 他本来就有权指定 `pluginLocalPath` 这些本机资源字段。
        nfrp_common::config::validate_remote_proxy(&p, false)
            .map_err(|e| format!("代理配置未通过校验：{e}"))?;
        if self.proxies.get(&p.name).is_some() {
            return Err(format!("已存在同名代理 [{}]", p.name));
        }
        self.ask(|reply, started| Request::AddProxy {
            proxy: Box::new(p),
            reply,
            started,
        })
        .await
    }

    async fn remove(&self, body: &str) -> Result<String, String> {
        let name = proxy_name_of(body)?;
        if self.proxies.get(&name).is_none() {
            return Err(format!("本地没有代理 [{name}]"));
        }
        self.ask(|reply, started| Request::RemoveProxy {
            name,
            reply,
            started,
        })
        .await
    }
}

/// 从请求体里取代理名。
///
/// 两种写法都收：`{"name":"web"}` 和裸的 `web`
/// —— `curl -d web` 比 `curl -d '{"name":"web"}'` 好敲得多。
fn proxy_name_of(body: &str) -> Result<String, String> {
    let t = body.trim();
    if t.is_empty() {
        return Err("请求体不能为空（代理名或 {\"name\":\"...\"}）".to_string());
    }
    if !t.starts_with('{') {
        return Ok(t.to_string());
    }
    let v: serde_json::Value =
        serde_json::from_str(t).map_err(|e| format!("请求体不是合法 JSON：{e}"))?;
    let n = v
        .get("name")
        .and_then(|x| x.as_str())
        .unwrap_or_default()
        .trim()
        .to_string();
    if n.is_empty() {
        return Err("缺少 name".to_string());
    }
    Ok(n)
}

/// 启动本地管理界面。
///
/// 调用方负责在 `[webServer] port != 0` 时才调用它 —— 函数本身不做判断，
/// 免得"要不要监听"这件事有两个地方各判一次。
pub async fn run(listener: TcpListener, hub: Arc<Hub>) {
    run_with_tls(listener, hub, None).await
}

/// 监听器实际绑定的安全属性：回环 Host 闸门与同源比较都按它判定。
///
/// 不能用配置里的 `webServer.addr` 直接决定：`localhost` 这类名字可能解析到
/// 非回环地址，只有 bind 之后的 `local_addr()` 才能说明是不是真的只监听回环。
#[derive(Clone, Copy, Debug)]
struct PanelBinding {
    /// 监听器实际使用的 scheme：`http` / `https`。
    scheme: &'static str,
    /// 监听器是否绑定在回环地址上。
    loopback_only: bool,
}

/// [`run`] 的 TLS 版本。`tls = Some(..)` 时只接受 HTTPS。
pub async fn run_with_tls(listener: TcpListener, hub: Arc<Hub>, tls: Option<TlsAcceptor>) {
    run_with_limits(listener, hub, tls, MAX_WEB_CONNS, HEAD_READ_TIMEOUT).await;
}

/// [`run_with_tls`] 的实现：并发闸门 + 整条请求读取超时可注入（测试用）。
async fn run_with_limits(
    listener: TcpListener,
    hub: Arc<Hub>,
    tls: Option<TlsAcceptor>,
    max_conns: usize,
    read_timeout: Duration,
) {
    let addr = listener.local_addr().ok();
    let secure = tls.is_some();
    // 与 server 面板同口径：只看**实际 bind** 的地址；取不到时退回配置值。
    let loopback_only = listener_loopback_only(addr, hub.cfg.web_server.effective_addr());
    let binding = PanelBinding {
        scheme: if secure { "https" } else { "http" },
        loopback_only,
    };
    info!(
        "客户端管理界面已启动：{}://{}/  （/api/status 状态、/api/proxies 代理表）",
        if secure { "https" } else { "http" },
        addr.map(|a| a.to_string()).unwrap_or_default()
    );
    let user = hub.cfg.web_server.user.trim();
    if user.is_empty() {
        // 真正的拒绝发生在 `main.rs` 里 **bind 之前** —— 只有那里 bail 才是
        // "拒绝启动"。这里只记一条日志，否则会出现"日志说拒绝了、端口却开着"
        // 这种比不检查更误导的状态。
        if nfrp_common::util::is_loopback_addr(&hub.cfg.web_server.addr) {
            debug!("管理界面只监听回环地址，未配置凭据（本机可用）");
        } else {
            warn!(
                addr = %hub.cfg.web_server.addr,
                "管理界面监听在非回环地址上却没有配置 user/password —— \
                 任何能访问这个端口的人都能增删你的隧道。"
            );
        }
    } else {
        info!("管理界面已启用 Basic Auth（用户 {user}）");
    }

    // 并发闸门：拿不到许可就直接关掉这条连接（不回 503 —— 洪水场景下连写
    // 都不想写）。permit 随任务存活，任务结束自动归还。
    let gate = Arc::new(Semaphore::new(max_conns.max(1)));
    loop {
        match listener.accept().await {
            Ok((stream, peer)) => {
                let Ok(permit) = gate.clone().try_acquire_owned() else {
                    debug!(%peer, limit = max_conns, "客户端管理界面并发连接已达上限，直接关闭");
                    drop(stream);
                    continue;
                };
                let hub = hub.clone();
                let tls = tls.clone();
                tokio::spawn(async move {
                    // permit 随任务存活，任务结束即归还
                    let _permit = permit;
                    let result = match tls {
                        Some(acceptor) => match tokio::time::timeout(
                            Duration::from_secs(10),
                            acceptor.accept(stream),
                        )
                        .await
                        {
                            Ok(Ok(s)) => {
                                handle_with_read_timeout(s, peer, hub, true, binding, read_timeout)
                                    .await
                            }
                            Ok(Err(e)) => Err(anyhow::anyhow!("客户端管理界面 TLS 握手失败：{e}")),
                            Err(_) => Err(anyhow::anyhow!("客户端管理界面 TLS 握手超时")),
                        },
                        None => {
                            handle_with_read_timeout(
                                stream,
                                peer,
                                hub,
                                false,
                                binding,
                                read_timeout,
                            )
                            .await
                        }
                    };
                    if let Err(e) = result {
                        debug!(%peer, "客户端管理界面连接结束：{e:#}");
                    }
                });
            }
            Err(e) => {
                warn!("客户端管理界面 accept 失败：{e}");
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    }
}

/// 回环判定统一走 `common::util` —— 原先这里有第二份实现，口径还不一样
/// （本地版认 `localhost`，common 版不认）。两份实现迟早漂移，删掉这份。
#[cfg(test)]
use nfrp_common::util::is_loopback_addr;

/// 一次管理界面请求的处理结果（不涉及 socket）。
///
/// 把 `handle` 里**与 socket 无关**的
/// 判定逻辑抽出来，让测试可以直接调它 —— 与官方
/// `frp-0.71.0/server/http/controller_v2_test.go` 里的
/// `resp := httptest.NewRecorder(); handler.ServeHTTP(resp, req)` 同构。
///
/// # 为什么必须这么改
///
/// 原测试辅助函数 `handle_over_socket` 开真 socket、`tokio::spawn` 服务端、
/// 客户端再连过去 —— **自己造了一个竞态**。云端 Linux 上实测：
/// 时间线插桩显示 `accept()` 有时**永不返回**（`TL S2 accept 返回` 缺失），
/// 于是 4 个用它写的测试必然失败（每个卡满 5 秒）。
///
/// 而产品本身没有这个问题：真实部署里 frpc 与"客户端"是**两个进程**，
/// 双进程实测 `ok=100 fails=0`。
///
/// ⇒ 测试不该为了"真实"而付出引入竞态的代价。官方 frp 就不这么做。
pub(crate) struct Decision {
    pub code: u16,
    pub ctype: &'static str,
    /// 用字节而不是 `String`：pprof 输出是 protobuf，不保证是合法 UTF-8。
    pub body: Vec<u8>,
    /// 额外响应头（301 的 `Location` 等）。
    pub headers: Vec<(String, String)>,
    /// pprof write-deadline 溢出：不写任何字节直接关连接（Go 官方空响应）。
    pub silent: bool,
}

impl Decision {
    fn text(code: u16, ctype: &'static str, body: impl Into<String>) -> Self {
        Self::bytes(code, ctype, body.into().into_bytes())
    }

    fn bytes(code: u16, ctype: &'static str, body: Vec<u8>) -> Self {
        Self {
            code,
            ctype,
            body,
            headers: Vec::new(),
            silent: false,
        }
    }

    fn silent() -> Self {
        Self {
            code: 0,
            ctype: "",
            body: Vec::new(),
            headers: Vec::new(),
            silent: true,
        }
    }

    fn with_header(mut self, name: &str, value: impl Into<String>) -> Self {
        self.headers.push((name.to_string(), value.into()));
        self
    }

    /// 这条响应要附带的自定义头。
    ///
    /// 任何 401 都**必须**带 `WWW-Authenticate`（RFC 9110 §15.5.2），否则浏览器
    /// 不会弹 Basic Auth 登录框 —— 它只会把 JSON 的 unauthorized 当成普通
    /// 页面显示。放在这里统一补，鉴权闸门、pprof 以及以后新增的 401 都不会漏。
    /// `hsts` 是 TLS 监听器传下来的开关（只在 HTTPS 时加）。
    fn response_headers(&self, hsts: bool) -> Vec<(String, String)> {
        let mut out = self.headers.clone();
        if self.code == 401 {
            out.push((
                "WWW-Authenticate".to_string(),
                "Basic realm=\"Restricted\"".to_string(),
            ));
        }
        if hsts {
            out.push((
                "Strict-Transport-Security".to_string(),
                "max-age=31536000; includeSubDomains".to_string(),
            ));
        }
        out
    }
}

/// 纯逻辑：给定一条已解析的请求，算出该回什么。**不碰 socket。**
///
/// 判定顺序：
/// 1. 回环监听时：Host 必须是本机名字，且所有 `Origin` 必须同源 → 否则 400/403
///    （在健康检查、鉴权与任何路由之前，防 DNS rebinding）
/// 2. `/api/healthz` 免鉴权（容器探针不方便带凭据，且只回 `ok`）
/// 3. pprof（官方 webServer pprof 注册在根路由上：**免鉴权**、任何方法）
/// 4. Basic Auth 失败 → 401
/// 5. 静态资源 / `/` 重定向 / favicon（官方同在后端鉴权之后）
/// 6. 写操作：浏览器来源必须带 `X-Nfrp-Client: 1` 且同源；无浏览器元数据的
///    CLI / 官方 SDK 只靠 Basic Auth，不强制自定义头；`GET /api/reload` 同样
///    要求来源可信
/// 7. 其余交给 [`route`]
async fn decide(
    hub: &Arc<Hub>,
    req: &http1::Request,
    peer: SocketAddr,
    binding: PanelBinding,
) -> Decision {
    decide_cancellable(hub, req, peer, binding, None).await
}

async fn decide_cancellable(
    hub: &Arc<Hub>,
    req: &http1::Request,
    peer: SocketAddr,
    binding: PanelBinding,
    pprof_cancel: Option<nfrp_common::pprof_http::PprofCancel>,
) -> Decision {
    let path = req.path.as_str();
    let method = req.method.as_str();

    // ---- 回环监听面板的 Host / Origin 闸门（Round 25 finding，防 DNS rebinding）----
    //
    // 只监听回环地址的客户端面板原先只做 Basic Auth（默认还关闭）和写操作
    // 的 Origin 校验；`GET /api/config` 会把启动配置原样吐出来（含 token、
    // 代理/插件密码）。恶意页面把自己的域名通过 DNS rebinding 解析到 127.0.0.1
    // 后，浏览器带 `Host: evil.example:7400` 发 GET，同源策略挡不住 → 可读密钥。
    //
    // 与 server 面板（`dashboard::loopback_host_gate`）同口径：
    // * 只在监听器**实际绑定在回环地址**时生效（显式对外监听的远程面板仍允许
    //   自定义域名 / 反向代理 Host）；
    // * 必须带唯一且一致的 `Host`；hostname 只能是 `localhost` 或回环 IP 字面量；
    // * 所有 `Origin` 都必须与这个 Host + 监听器 scheme 同源；
    // * 排在健康探针、鉴权、pprof 与路由之前，所有方法都过这一关。
    if let Err((status, reason)) = loopback_host_gate(req, binding.scheme, binding.loopback_only) {
        debug!(%peer, %path, status, %reason, "客户端管理界面拒绝了不符合回环 Host 策略的请求");
        let code = if status == 400 {
            "bad_request"
        } else {
            "forbidden"
        };
        return Decision::text(status, CT_JSON, err_body(code, &reason));
    }

    // 健康探针排在鉴权**之前**：容器探针不方便带凭据，
    // 而它只回一个 "ok"，泄露的信息量为零。
    if path == HEALTHZ_PATH || path == "/healthz" {
        if method != "GET" && method != "HEAD" {
            return Decision::text(405, CT_JSON, err_body("method_not_allowed", "只支持 GET"));
        }
        return Decision::text(200, "text/plain; charset=utf-8", "ok\n");
    }

    // 官方 frpc 0.72.1 的 `webServer.pprofEnable` 把 `/debug/pprof/*` 注册在
    // 根路由上（不在 Basic Auth 的 subrouter 里）—— 实测匿名可访问、任何方法
    // 都进 handler。因此 pprof 必须排在鉴权之前。
    if let Some(d) = pprof_decision(hub, req, pprof_cancel).await {
        return d;
    }

    if let Some(body) = auth_failure(hub, req) {
        // 与官方一致：401 前等待 200ms，压低 Basic Auth 暴力枚举速率。
        tokio::time::sleep(Duration::from_millis(200)).await;
        return Decision::text(401, CT_JSON, body);
    }

    // 官方 webServer 的 `/`（301 → /static/）、`/static/*`、`/favicon.ico`。
    // 这些路由在鉴权之后、CSRF 之前（只读；`POST /` 官方也直接 301）。
    if let Some(d) = asset_decision(hub, method, path).await {
        return d;
    }

    // ---- CSRF 防线（写操作与状态变更 GET）----
    //
    // 回环监听时，上面的 loopback_host_gate 已逐条校验所有 Origin 与
    // 监听器 scheme + Host 同源（比旧的"只要 Origin 是本机 http"更严格）；
    // 显式对外监听的面板保持原有的本机 Origin 校验，不改远程访问行为。
    //
    // 写操作的来源策略与 frps 面板（`dashboard::csrf_check`）一致：
    // * 带 `Origin` / `Referer` / `Sec-Fetch-Site` 任一浏览器元数据 → 必须同源，
    //   且必须带 `X-Nfrp-Client: 1`（自定义头触发 CORS 预检；本界面不回应
    //   预检，跨站表单/盲打因此过不去）；
    // * 一个浏览器元数据都没有（官方 `frpc stop` / `reload` / `status` SDK、
    //   curl、nfrp-client）→ 不强制自定义头，只靠 Basic Auth；
    // * 显式带了这个头但取值不是 1（含重复/逗号合并列表）→ 403。
    //
    // `GET /api/reload` 有副作用（重读配置、可能重建会话），不是普通读接口：
    // 即使监听器不在回环地址，也要校验 Origin / Referer / Sec-Fetch-Site，
    // 防止外站一张图片或顶层导航就触发 reload（命令行无这些头，仍兼容）。
    if is_write_method(method) {
        if let Err(reason) = write_source_check(req, binding.scheme) {
            debug!(%peer, %method, %path, %reason, "拒绝未通过来源校验的写请求");
            return Decision::text(403, CT_JSON, err_body("forbidden", &reason));
        }
    } else if is_state_changing_get(method, path) {
        if let Err(reason) = reload_source_check(req, binding.scheme) {
            debug!(%peer, %method, %path, %reason, "拒绝来源不可信的状态变更 GET");
            return Decision::text(403, CT_JSON, err_body("forbidden", &reason));
        }
    }

    let (code, ctype, body) = route(hub, method, path, req).await;
    Decision::text(code, ctype, body)
}

/// `webServer.pprofEnable`：与官方 frpc 0.72.1 相同的 pprof 路由矩阵。
///
/// 官方把 `/debug/pprof/*` 注册在**根路由**上：匿名（不走 Basic Auth）、
/// 任意方法都可进 handler；只有 `webServer.pprofEnable = true` 时才注册。
/// 关闭时这些路径直接 404（同样在鉴权之前），不会再落到别的路由。
/// 具体响应（profile / cmdline / symbol / trace / 6 个命名 profile / 未知名字）
/// 统一走 [`nfrp_common::pprof_http`]，与 frps 面板和 `metricsServer` 共享一份
/// 路由矩阵，避免客户端/服务端两份实现漂移。
async fn pprof_decision(
    hub: &Arc<Hub>,
    req: &http1::Request,
    cancel: Option<nfrp_common::pprof_http::PprofCancel>,
) -> Option<Decision> {
    use nfrp_common::pprof_http::{self, PprofScope};
    if !pprof_http::owns_path(PprofScope::WebServer, req.path.as_str()) {
        return None;
    }
    if !hub.cfg.web_server.pprof_enable {
        return Some(Decision::text(
            404,
            "text/plain; charset=utf-8",
            "404 page not found\n",
        ));
    }
    match pprof_http::reply_cancellable(PprofScope::WebServer, req, cancel).await {
        Some(reply) => {
            if reply.is_silent() {
                return Some(Decision::silent());
            }
            let mut d = Decision::bytes(reply.status, reply.content_type, reply.body);
            for (k, v) in reply.headers {
                d.headers.push((k.to_string(), v.to_string()));
            }
            Some(d)
        }
        // `owns_path` 为真但 `route` 返回 None（只有 `/debug/pprof` 无尾斜杠）：
        // 官方它不属于 pprof handler、也未注册 → 普通 404（不经过鉴权）。
        None => Some(Decision::text(
            404,
            "text/plain; charset=utf-8",
            "404 page not found\n",
        )),
    }
}

/// 写完响应后的统一收尾：先半关写方向，再短暂读掉对端可能还在发送的字节。
///
/// 为什么**每条**响应都要做，而不只是 4xx：2xx 之后同样可能还有字节进到
/// 接收队列 —— 客户端在 `Content-Length` 之外多发的 1 字节，或者响应写出
/// 之后（实测 +2~+30ms）才到的流水线下一条请求。带着未读数据 `close`，
/// Windows 会回 RST，把已经写出的 2xx 也冲掉（客户端只看到 10053 / 0 字节）。
/// 原先只在 `d.code >= 400` 时 drain，`GET /api/status`、`GET /healthz` 这类
/// 成功响应正是漏掉的那一半（v03-http1-framing）。
///
/// 延迟：`http1::send` 已经把响应写完并 flush，drain 只影响 socket 何时关闭。
/// 先 `shutdown` 写方向，让按 EOF 收尾的客户端立刻看到响应末尾，不必等满
/// `drain_briefly` 的 300ms 空闲窗口；对端正常关闭时下一次 read 直接 EOF，
/// drain 也会马上返回。本服务仍是 `Connection: close`，没有 keep-alive 状态。
async fn finish_response<S>(stream: &mut S)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    // 对端已关时 shutdown 可能报 NotConnected；响应已经写完，忽略即可，
    // 后面的 drain 才是避免 RST 的关键。
    let _ = stream.shutdown().await;
    http1::drain_briefly(stream).await;
}

#[cfg(test)]
async fn handle<S>(
    stream: S,
    peer: SocketAddr,
    hub: Arc<Hub>,
    hsts: bool,
    binding: PanelBinding,
) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    handle_with_read_timeout(stream, peer, hub, hsts, binding, HEAD_READ_TIMEOUT).await
}

/// [`handle`] 的实现：读**整条请求**（头 + 分帧 body）有总超时，防止慢速连接
/// 长期占住并发闸门（slowloris）。超时直接断开（与 frps 面板同口径）。
async fn handle_with_read_timeout<S>(
    mut stream: S,
    peer: SocketAddr,
    hub: Arc<Hub>,
    hsts: bool,
    binding: PanelBinding,
    read_timeout: Duration,
) -> anyhow::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let req = match tokio::time::timeout(read_timeout, http1::read_request(&mut stream)).await {
        Ok(Ok(req)) => req,
        // 分帧不合法不是“连接断了”：回一个明确的 4xx，别让浏览器只看到
        // 连接重置（旧实现会把所有错误都 `?` 掉）。
        Ok(Err(http1::ReadError::BadRequest { status, message })) => {
            let code = match status {
                413 => "payload_too_large",
                431 => "request_header_fields_too_large",
                _ => "bad_request",
            };
            let body = err_body(code, &message);
            http1::send(&mut stream, status, CT_JSON, body.as_bytes(), &[]).await?;
            finish_response(&mut stream).await;
            debug!(%peer, status, %message, "客户端管理界面拒绝了分帧非法的 HTTP 请求");
            return Ok(());
        }
        Ok(Err(http1::ReadError::Io(e))) => return Err(e.into()),
        Err(_) => {
            debug!(%peer, "客户端管理界面读请求超时（{read_timeout:?}），断开");
            return Ok(());
        }
    };
    // pprof 的长等待（profile/trace/delta）要感知客户端断开：raw TCP/TLS 上
    // 同时监听 EOF，断开就取消等待并回 499，避免 128 个连接被匿名 pprof 睡死。
    let d = if nfrp_common::pprof_http::owns_path(
        nfrp_common::pprof_http::PprofScope::WebServer,
        req.path.as_str(),
    ) {
        use tokio::io::AsyncReadExt;
        let cancel = nfrp_common::pprof_http::PprofCancel::new();
        let mut fut = Box::pin(decide_cancellable(
            &hub,
            &req,
            peer,
            binding,
            Some(cancel.clone()),
        ));
        let mut probe = [0u8; 1];
        loop {
            tokio::select! {
                d = &mut fut => break d,
                read = stream.read(&mut probe) => match read {
                    Ok(0) | Err(_) => {
                        cancel.cancel();
                        break Decision::text(
                            499,
                            "text/plain; charset=utf-8",
                            "client disconnected\n",
                        );
                    }
                    Ok(_) => {}
                },
            }
        }
    } else {
        decide(&hub, &req, peer, binding).await
    };
    if d.silent {
        // Go write-deadline 溢出：零字节、直接关闭（与官方空响应一致）。
        finish_response(&mut stream).await;
        return Ok(());
    }
    let extra = d.response_headers(hsts);
    let extra_refs: Vec<(&str, &str)> = extra
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    http1::send(&mut stream, d.code, d.ctype, &d.body, &extra_refs).await?;
    finish_response(&mut stream).await;
    debug!(%peer, method = %req.method, path = %req.path, code = d.code, "客户端管理界面请求已处理");
    Ok(())
}

/// 防 CSRF 用的自定义头名。
///
/// 名字里带 `X-` 且非标准 ⇒ 浏览器把它当**非简单请求**，跨站时会先发
/// OPTIONS 预检；本界面不回应预检，所以跨站写请求到不了这里。
pub const CSRF_HEADER: &str = "x-nfrp-client";

/// 会产生副作用的 HTTP 方法。
fn is_write_method(method: &str) -> bool {
    matches!(method, "POST" | "PUT" | "PATCH" | "DELETE")
}

#[cfg(test)]
/// `Origin` 是不是本机来源。
///
/// 只认 `http://127.x.x.x[:port]` / `http://localhost[:port]` / `http://[::1][:port]`。
/// 判定从严：解析不出主机名就当作非本机。
fn origin_is_local(origin: &str) -> bool {
    let rest = match origin.split_once("://") {
        Some((scheme, rest)) if scheme.eq_ignore_ascii_case("http") => rest,
        // https 来源不可能是这个明文界面，直接拒
        _ => return false,
    };
    // 去掉路径（Origin 规范上不含路径，但防御性地处理一下）
    let host_port = rest.split('/').next().unwrap_or(rest);
    let host = if let Some(h) = host_port.strip_prefix('[') {
        // IPv6：`[::1]:8080`
        h.split(']').next().unwrap_or(h)
    } else {
        host_port.split(':').next().unwrap_or(host_port)
    };
    host.eq_ignore_ascii_case("localhost") || nfrp_common::util::is_loopback_addr(host)
}

/// 有副作用的 GET：`GET /api/reload` 会重读配置并可能重建会话。
fn is_state_changing_get(method: &str, path: &str) -> bool {
    method == "GET" && path == "/api/reload"
}

/// 状态变更 GET 的来源校验。
///
/// `Origin` / `Referer`（任意一条）必须与 `Host` 同源；`Sec-Fetch-Site` 只允许
/// `same-origin` / `none`。这样跨站 fetch、顶层导航、图片等（可能不带
/// `Origin`，但会带 `Sec-Fetch-Site` / `Referer`）都触发不了 reload。
///
/// 完全不带这些浏览器元数据头的请求（`nfrp-client reload`、官方 SDK / curl）
/// 仍然放行，保持与官方 CLI 兼容。
fn reload_source_check(req: &http1::Request, scheme: &str) -> Result<(), String> {
    let host = match unique_request_host(req) {
        Ok(host) => host,
        Err(()) => {
            return Err("状态变更 GET 被拒绝：Host 头有多个不一致的值，无法校验来源".to_string())
        }
    };
    let origins = req.headers_all("origin");
    let referers = req.headers_all("referer");
    if !origins.is_empty() || !referers.is_empty() {
        let Some(host) = host.as_deref() else {
            return Err(
                "状态变更 GET 被拒绝：请求带了 Origin/Referer 却没有 Host，无法确认同源"
                    .to_string(),
            );
        };
        for origin in &origins {
            if !origin_matches_host(origin, scheme, host) {
                return Err(format!(
                    "状态变更 GET 被拒绝：跨站来源（Origin {origin:?} 与本面板 {scheme}://{host} 不同源）"
                ));
            }
        }
        for referer in &referers {
            if !referer_matches_host(referer, scheme, host) {
                return Err(format!(
                    "状态变更 GET 被拒绝：跨站来源（Referer {referer:?} 与本面板 {scheme}://{host} 不同源）"
                ));
            }
        }
    }
    for site in req.headers_all("sec-fetch-site") {
        let site = site.trim();
        if !site.eq_ignore_ascii_case("same-origin") && !site.eq_ignore_ascii_case("none") {
            return Err(format!(
                "状态变更 GET 被拒绝：Sec-Fetch-Site={site:?} 表示来源不是本面板\
                 （防止跨站图片 / 导航触发 reload）"
            ));
        }
    }
    Ok(())
}

/// 写请求的 CSRF / 来源校验——口径与 frps 面板的 `dashboard::csrf_check` 一致。
///
/// * `Origin` / `Referer` 任意一条 → 必须与 `Host` + 监听器 scheme 同源；
/// * `Sec-Fetch-Site` 任意令牌为 `cross-site` → 拒绝（逐逗号令牌检查，兼容
///   HTTP.sys 把重复头合并成 `same-origin, cross-site` 的形态）；
/// * 只要出现了任一浏览器元数据（`Origin` / `Referer` / `Sec-Fetch-Site`），
///   就必须带自定义头 `X-Nfrp-Client: 1`：自定义头会让跨站 fetch 触发 CORS
///   预检，而本界面不回应预检，跨站表单又设不了这个头，于是盲打被挡住；
/// * 一个浏览器元数据都没有（官方 `frpc stop/reload` SDK、curl、nfrp-client）
///   → 不强制自定义头，只靠 Basic Auth —— 官方 SDK 不带 `X-Nfrp-Client`；
/// * 显式带了这个头时按逗号列表逐令牌校验，全部必须是 `1`。
fn write_source_check(req: &http1::Request, scheme: &str) -> Result<(), String> {
    let host = match unique_request_host(req) {
        Ok(host) => host,
        Err(()) => return Err("写操作被拒绝：Host 头有多个不一致的值，无法校验来源".to_string()),
    };
    let origins = req.headers_all("origin");
    let referers = req.headers_all("referer");
    let sec_fetch_sites = req.headers_all("sec-fetch-site");
    let browser_metadata =
        !origins.is_empty() || !referers.is_empty() || !sec_fetch_sites.is_empty();
    if !origins.is_empty() || !referers.is_empty() {
        let Some(host) = host.as_deref() else {
            return Err(
                "写操作被拒绝：请求带了 Origin/Referer 却没有 Host，无法确认同源".to_string(),
            );
        };
        for origin in &origins {
            if !origin_matches_host(origin, scheme, host) {
                return Err(format!(
                    "写操作被拒绝：跨站来源（Origin {origin:?} 与本面板 {scheme}://{host} 不同源）"
                ));
            }
        }
        for referer in &referers {
            if !referer_matches_host(referer, scheme, host) {
                return Err(format!(
                    "写操作被拒绝：跨站来源（Referer {referer:?} 与本面板 {scheme}://{host} 不同源）"
                ));
            }
        }
    }
    for site in &sec_fetch_sites {
        if site
            .split(',')
            .any(|token| token.trim().eq_ignore_ascii_case("cross-site"))
        {
            return Err(format!(
                "写操作被拒绝：Sec-Fetch-Site={site:?} 表示这是跨站请求"
            ));
        }
    }

    let values = req.headers_all(CSRF_HEADER);
    let tokens: Vec<&str> = values
        .iter()
        .flat_map(|value| value.split(','))
        .map(str::trim)
        .collect();
    if tokens.is_empty() {
        if browser_metadata {
            return Err(format!(
                "浏览器来源的写操作必须带自定义请求头 {CSRF_HEADER}: 1\
                 （防止跨站表单盲打）；无浏览器来源的 CLI/SDK 可省略"
            ));
        }
        return Ok(());
    }
    if !tokens.iter().all(|token| *token == "1") {
        return Err(format!("写操作的 {CSRF_HEADER} 头取值必须是 1"));
    }
    Ok(())
}

/// 取唯一的 `Host` 头。
///
/// 没有 Host 返回 `Ok(None)`；重复但所有值一致返回该值（大小写不敏感）；
/// 重复且不一致返回 `Err(())` —— 否则"我们取第一个、前置代理取最后一个"
/// 会制造来源 / 目标校验分歧。
fn unique_request_host(req: &http1::Request) -> Result<Option<String>, ()> {
    let hosts = req.headers_all("host");
    match hosts.as_slice() {
        [] => Ok(None),
        [only] => Ok(Some(only.clone())),
        rest if rest.iter().all(|h| h.eq_ignore_ascii_case(&rest[0])) => Ok(Some(rest[0].clone())),
        _ => Err(()),
    }
}

/// `Host` 的 hostname 是否只能是 `localhost` 或回环 IP 字面量。
///
/// 支持 `host` / `host:port`、大小写不敏感、IPv6 必须带方括号；末尾根点
/// （`localhost.`）按同一名字处理。其它一切（`evil.example`、
/// `localhost.evil.example`、`127.0.0.1.evil.example`、用户信息、路径、空格、
/// 非法端口、非回环 IP）都返回 `false`。
fn host_is_loopback(host_header: &str) -> bool {
    let Some((host, _port)) = normalize_authority(host_header, 80) else {
        return false;
    };
    let host = host.strip_suffix('.').unwrap_or(host.as_str());
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<IpAddr>()
            .is_ok_and(nfrp_common::util::is_loopback_ip)
}

/// 监听器实际绑定的地址是否回环（含 IPv4-mapped IPv6，如 `::ffff:127.0.0.1`）。
///
/// 取不到 `local_addr()` 时退回配置值；配置值同样走 mapped-aware 判定。
/// 不能直接用 `IpAddr::is_loopback()`：它只认 `::1`，会把双栈 listener 的
/// mapped 回环地址判成非回环 —— `loopback_only` 变 false 后回环 Host 闸门
/// （DNS rebinding 防线）会被整个跳过。
fn listener_loopback_only(local: Option<SocketAddr>, configured_addr: &str) -> bool {
    match local {
        Some(a) => nfrp_common::util::is_loopback_ip(a.ip()),
        None => nfrp_common::util::is_loopback_addr(configured_addr),
    }
}

/// 回环监听面板的 Host / Origin 闸门（Round 25 finding，防 DNS rebinding）。
///
/// 仅当 `loopback_only` 为真（监听器实际绑定在回环地址）时生效：
///
/// * 必须带 `Host`；缺失 → 400；重复且不一致 → 403；
/// * `Host` 的 hostname 必须是 `localhost` / 回环 IP 字面量，否则 403；
/// * 每一条 `Origin` 都必须与这个 Host 同源（scheme 用监听器实际 scheme），
///   否则 403。
///
/// 显式非回环监听（`loopback_only == false`）原样放行。
fn loopback_host_gate(
    req: &http1::Request,
    scheme: &str,
    loopback_only: bool,
) -> Result<(), (u16, String)> {
    if !loopback_only {
        return Ok(());
    }
    let host = match unique_request_host(req) {
        Ok(Some(host)) => host,
        Ok(None) => {
            return Err((
                400,
                "请求被拒绝：绑定在回环地址上的客户端管理界面要求请求带 Host 头".to_string(),
            ))
        }
        Err(()) => {
            return Err((
                403,
                "请求被拒绝：Host 头有多个不一致的值，无法确认请求目标".to_string(),
            ))
        }
    };
    if !host_is_loopback(&host) {
        return Err((
            403,
            format!(
                "请求被拒绝：Host {host:?} 不是 localhost 或回环 IP；\
                 回环管理界面不接受任意外部 Host（防止 DNS rebinding）"
            ),
        ));
    }
    for origin in req.headers_all("origin") {
        if !origin_matches_host(&origin, scheme, &host) {
            return Err((
                403,
                format!(
                    "请求被拒绝：来源（Origin {origin:?}）与回环管理界面 {scheme}://{host} 不同源"
                ),
            ));
        }
    }
    Ok(())
}

/// `Origin` 是否与本请求的 `Host` + 监听器 `scheme` 同源。
///
/// `Host` 与 `Origin` 都按 RFC 3986 的 authority 规范化后比较：主机名大小写
/// 不敏感，默认端口（http 80 / https 443）缺省与显式写法等价。多一条路径、
/// 用户信息、`Origin: null`、端口不同、scheme 不同都算不同源。
fn origin_matches_host(origin: &str, scheme: &str, host_header: &str) -> bool {
    let Some((origin_scheme, authority)) = origin.trim().split_once("://") else {
        return false;
    };
    if !origin_scheme.eq_ignore_ascii_case(scheme) {
        return false;
    }
    let Some(default_port) = default_port_for_scheme(scheme) else {
        return false;
    };
    let (Some((origin_host, origin_port)), Some((host, host_port))) = (
        normalize_authority(authority, default_port),
        normalize_authority(host_header, default_port),
    ) else {
        return false;
    };
    origin_host.eq_ignore_ascii_case(&host) && origin_port == host_port
}

/// `Referer` 是否与本请求的 `Host` + 监听器 `scheme` 同源。
///
/// `Referer` 是完整 URL（可带路径 / query / fragment），只取其中的 origin
/// 部分按 [`origin_matches_host`] 比较。
fn referer_matches_host(referer: &str, scheme: &str, host_header: &str) -> bool {
    let referer = referer.trim();
    let Some((referer_scheme, rest)) = referer.split_once("://") else {
        return false;
    };
    if !referer_scheme.eq_ignore_ascii_case(scheme) {
        return false;
    }
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    origin_matches_host(
        &format!("{referer_scheme}://{authority}"),
        scheme,
        host_header,
    )
}

/// 某种 scheme 的默认端口。
fn default_port_for_scheme(scheme: &str) -> Option<u16> {
    if scheme.eq_ignore_ascii_case("http") {
        Some(80)
    } else if scheme.eq_ignore_ascii_case("https") {
        Some(443)
    } else {
        None
    }
}

/// 把 `host[:port]` authority 规范化成 `(小写主机名, 端口)`。
///
/// 解析从严：带 `/ ? # @ ,`、空白或控制字符、未加方括号的 IPv6、空端口、
/// 非数字端口一律返回 `None`（调用方按"不同源"拒绝）。
fn normalize_authority(authority: &str, default_port: u16) -> Option<(String, u16)> {
    let authority = authority.trim();
    if authority.is_empty()
        || authority
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
        || authority.contains(['/', '?', '#', '@', ','])
    {
        return None;
    }
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        // IPv6 字面量：`[::1]` / `[::1]:7500`
        let (host, after) = rest.split_once(']')?;
        if !host.contains(':') {
            return None;
        }
        let port = match after {
            "" => default_port,
            _ => after.strip_prefix(':')?.parse::<u16>().ok()?,
        };
        (host, port)
    } else {
        if authority.contains(['[', ']']) {
            return None;
        }
        match authority.rsplit_once(':') {
            Some((host, port)) => {
                // 未加方括号的 IPv6（`::1`）在这里会因 host 含 `:` 被拒。
                if host.contains(':') {
                    return None;
                }
                (host, port.parse::<u16>().ok()?)
            }
            None => (authority, default_port),
        }
    };
    if host.is_empty() {
        return None;
    }
    Some((host.to_ascii_lowercase(), port))
}

/// `Some(响应体)` 表示鉴权没过。
fn auth_failure(hub: &Hub, req: &http1::Request) -> Option<String> {
    let user = hub.cfg.web_server.user.as_str();
    let password = hub.cfg.web_server.password.as_str();
    // 官方只在两项都为空时关闭鉴权；只配用户名或只配密码仍然要求
    // 完整的 `user:password`（空的那一半按空串比较），不能直接裸奔。
    if user.is_empty() && password.is_empty() {
        return None;
    }
    let expected = format!("{user}:{password}");
    match http1::basic_auth(req.authorization().as_deref()) {
        Some(g) if http1::constant_time_eq(&g, &expected) => None,
        _ => Some(err_body("unauthorized", "需要 Basic Auth 凭证")),
    }
}

const CT_JSON: &str = "application/json; charset=utf-8";
const CT_HTML: &str = "text/html; charset=utf-8";

async fn route(
    hub: &Arc<Hub>,
    method: &str,
    path: &str,
    req: &http1::Request,
) -> (u16, &'static str, String) {
    match (method, path) {
        // 官方形状（`{proxyType: [ProxyStatusResp]}`）是默认；NFRP 自己的
        // 富状态信封用 `?format=nfrp` / `?envelope=nfrp` 显式选回。
        ("GET", "/api/status") => {
            if wants_nfrp_status(&req.query) {
                (200, CT_JSON, status_json(hub))
            } else {
                (200, CT_JSON, official_status_json(hub))
            }
        }
        ("GET", "/api/proxies") => (200, CT_JSON, proxies_json(hub)),
        // ---- 官方 frpc client admin API 兼容（round 24） ----
        //
        // 成功响应与官方一致：`/api/reload`、`PUT /api/config` 都是 200 空 body。
        // 鉴权 / CSRF 走 `decide()` 的统一闸门：GET /api/reload 除 Basic Auth 外
        // 还校验 Origin / Referer / Sec-Fetch-Site（无浏览器头的 CLI 仍兼容）；
        // PUT /api/config 是写操作：浏览器来源强制 `X-Nfrp-Client: 1`，官方 SDK
        // 这种无浏览器元数据的 Basic 请求不强制自定义头。
        ("GET", "/api/reload") => {
            let strict = crate::reload::parse_strict_config(&req.query);
            match crate::reload::reload(strict).await {
                Ok(_) => (200, CT_JSON, String::new()),
                Err(e) => {
                    let code = e.http_status();
                    (code, CT_JSON, official_error_body(code, e.message()))
                }
            }
        }
        ("GET", "/api/config") => match crate::reload::read_config_text() {
            Ok(text) => (200, "text/plain; charset=utf-8", text),
            Err(e) => {
                let code = e.http_status();
                (code, CT_JSON, official_error_body(code, e.message()))
            }
        },
        ("PUT", "/api/config") => match crate::reload::write_config_text(&req.body) {
            Ok(()) => (200, CT_JSON, String::new()),
            Err(e) => {
                let code = e.http_status();
                (code, CT_JSON, official_error_body(code, e.message()))
            }
        },
        // `GET /api/proxy/{name}/config`：运行中 / store 里的代理都能查（与官方
        // `GetProxyConfig` 一致：先查运行中的代理，再回退 store）。
        ("GET", path) if path.starts_with("/api/proxy/") && path.ends_with("/config") => {
            let raw = &path["/api/proxy/".len()..path.len() - "/config".len()];
            let name = http1::percent_decode(raw);
            if name.trim().is_empty() {
                (
                    400,
                    CT_JSON,
                    official_error_body(400, "proxy name is required"),
                )
            } else {
                match hub.proxies.get(&name) {
                    Some(p) => (
                        200,
                        CT_JSON,
                        crate::reload::proxy_definition_json(&p).to_string(),
                    ),
                    None => (
                        404,
                        CT_JSON,
                        official_error_body(404, &format!("proxy \"{name}\" not found")),
                    ),
                }
            }
        }
        // 官方 `GET /api/visitor/{name}/config`。用 reload 维护的「当前生效」
        // visitor 快照：`hub.cfg.visitors` 是启动时的 Arc，reload 换 visitor 后
        // 已过期。
        ("GET", path) if path.starts_with("/api/visitor/") && path.ends_with("/config") => {
            let raw = &path["/api/visitor/".len()..path.len() - "/config".len()];
            let name = http1::percent_decode(raw);
            visitor_config_response(&crate::reload::current_visitors(), &name)
        }
        // ---- 官方 `[store]` 管理接口（`/api/store/*`）----
        //
        // 官方只有在配置了 store source 时才注册这些路由。NFRP 的 `[store] path`
        // 是另一套落盘格式（`store.rs`），这里把它当作 store source：
        // `GET` 列表 / 详情 / `POST` / `PUT` / `DELETE` 代理都映射到 NFRP 的
        // store + 运行中代理表（写操作会真正注册 / 注销并通过 `[store]` 落盘）。
        // store 未启用时按官方 `ErrStoreDisabled` 口径回 404。
        ("GET", "/api/store/proxies") => store_list_proxies(hub),
        ("POST", "/api/store/proxies") => store_create_proxy(hub, &req.body).await,
        ("GET", path) if path.starts_with("/api/store/proxies/") => {
            let name = http1::percent_decode(&path["/api/store/proxies/".len()..]);
            store_get_proxy(hub, &name)
        }
        ("PUT", path) if path.starts_with("/api/store/proxies/") => {
            let name = http1::percent_decode(&path["/api/store/proxies/".len()..]);
            store_update_proxy(hub, &name, &req.body).await
        }
        ("DELETE", path) if path.starts_with("/api/store/proxies/") => {
            let name = http1::percent_decode(&path["/api/store/proxies/".len()..]);
            store_delete_proxy(hub, &name).await
        }
        // Round 28：store 文件按官方形状同时持久化 proxies / visitors；
        // `/api/store/visitors*` 与代理同样支持 list/get/POST/PUT/DELETE。
        ("GET", "/api/store/visitors") => store_list_visitors(hub),
        ("POST", "/api/store/visitors") => store_create_visitor(hub, &req.body).await,
        ("GET", path) if path.starts_with("/api/store/visitors/") => {
            let name = http1::percent_decode(&path["/api/store/visitors/".len()..]);
            store_get_visitor(hub, &name)
        }
        ("PUT", path) if path.starts_with("/api/store/visitors/") => {
            let name = http1::percent_decode(&path["/api/store/visitors/".len()..]);
            store_update_visitor(hub, &name, &req.body).await
        }
        ("DELETE", path) if path.starts_with("/api/store/visitors/") => {
            let name = http1::percent_decode(&path["/api/store/visitors/".len()..]);
            store_delete_visitor(hub, &name).await
        }
        (_, path) if path.starts_with("/api/store/visitors") => (
            405,
            CT_JSON,
            official_error_body(405, &format!("Method Not Allowed: {method} {path}")),
        ),
        ("POST", "/api/proxies/add") => match hub.add(&req.body).await {
            Ok(m) => (200, CT_JSON, ok_body(&m)),
            Err(e) => (400, CT_JSON, err_body("add_failed", &e)),
        },
        ("POST", "/api/proxies/remove") => match hub.remove(&req.body).await {
            Ok(m) => (200, CT_JSON, ok_body(&m)),
            Err(e) => (400, CT_JSON, err_body("remove_failed", &e)),
        },
        // 等价原版 `frpc stop`：官方也是打本地 admin API 让进程退出。
        ("POST", "/api/stop") => {
            hub.request_stop();
            (200, CT_JSON, ok_body("客户端正在停止"))
        }
        _ => {
            const KNOWN: &[&str] = &[
                "/",
                "/index.html",
                "/api/status",
                "/api/proxies",
                "/api/proxies/add",
                "/api/proxies/remove",
                "/api/stop",
                "/api/reload",
                "/api/config",
                "/debug/pprof",
                "/debug/pprof/",
                "/debug/pprof/profile",
            ];
            let known_dynamic_proxy_config =
                path.starts_with("/api/proxy/") && path.ends_with("/config");
            let known_visitor_config =
                path.starts_with("/api/visitor/") && path.ends_with("/config");
            let known_store_path = path == "/api/store/proxies"
                || path.starts_with("/api/store/proxies/")
                || path == "/api/store/visitors"
                || path.starts_with("/api/store/visitors/");
            if KNOWN.contains(&path)
                || known_dynamic_proxy_config
                || known_visitor_config
                || known_store_path
            {
                if known_visitor_config || known_store_path {
                    return (
                        405,
                        CT_JSON,
                        official_error_body(405, &format!("Method Not Allowed: {method} {path}")),
                    );
                }
                (
                    405,
                    CT_JSON,
                    err_body("method_not_allowed", &format!("{path} 不支持 {method}")),
                )
            } else {
                (
                    404,
                    CT_JSON,
                    err_body("not_found", &format!("没有这个路径：{path}")),
                )
            }
        }
    }
}

// ---------------------------------------------------------------------------
// 会话侧：在主循环里执行写请求
// ---------------------------------------------------------------------------

/// 会话主循环交给 Web 写请求处理器的共享会话状态。
///
/// `add_live` 发出 `NewProxy` 后必须把这次尝试登记进 `attempts`，读到
/// `NewProxyResp` 时按「名字 + 尝试 ID」区分是不是自己的回执；等待期间
/// 收到的 `ServerCmd` 也要像主循环一样落账（健康状态、尝试账本、
/// `last_health` 基线，以及删除 / 回滚时的幂等 `CloseProxy`）。
pub struct RequestContext<'a> {
    pub attempts: &'a mut ProxyAttempts,
    pub last_health: &'a mut health::HealthSnapshot,
    /// 面板新增的回滚 / 尝试归属账本（等 `NewProxyResp` 期间也会处理
    /// `ServerCmd`，必须与主循环共用同一份）。
    pub panel: &'a mut PanelAddState,
    pub hub: Option<&'a Arc<Hub>>,
    pub server_cmd: bool,
}

/// 执行一条来自 Web 界面的写请求。
///
/// 由会话主循环调用 —— 它此刻**独占着控制连接**，所以能安全地发消息、
/// 并在等回应的同时处理 `ReqWorkConn`。
///
/// 返回本次请求**确实改动了本地代理表**的名字（新增 / 删除成功），供会话
/// 主循环同步清理 `last_health` 基线：web 路径同样调用了 `Monitor::reset/remove`，
/// 不清理的话一次刚删除又立即重建的同名健康检查代理会因旧 `false` 被
/// 误判成“恢复翻转”，重复补发一条 `NewProxy`。
#[allow(clippy::too_many_arguments)]
pub async fn handle_request(
    req: Request,
    conn: &mut FrpConn,
    link: &Arc<ServerLink>,
    run_id: &Arc<String>,
    proxies: &ProxyTable,
    store: &Store,
    health: &Arc<health::Monitor>,
    cfg: &ClientConfig,
    ctx: &mut RequestContext<'_>,
) -> Option<String> {
    handle_request_inner(
        req,
        conn,
        Some(link),
        run_id,
        proxies,
        store,
        health,
        cfg,
        ctx,
    )
    .await
}

/// [`handle_request`] 的实现；`link` 允许为 `None`（单测里不需要真的控制链路，
/// 只验证 dequeue / reply-closed 行为）。
#[allow(clippy::too_many_arguments)]
async fn handle_request_inner(
    req: Request,
    conn: &mut FrpConn,
    link: Option<&Arc<ServerLink>>,
    run_id: &Arc<String>,
    proxies: &ProxyTable,
    store: &Store,
    health: &Arc<health::Monitor>,
    cfg: &ClientConfig,
    ctx: &mut RequestContext<'_>,
) -> Option<String> {
    match req {
        Request::AddProxy {
            proxy,
            reply,
            started,
        } => {
            // 先通知调用方"已出队"（它的操作计时现在才开始），再看调用方还在不在。
            let _ = started.send(());
            if reply.is_closed() {
                debug!(proxy = %proxy.name, "调用方已断开，跳过已排队的新增请求（不产生副作用）");
                return None;
            }
            let name = proxy.name.clone();
            let r = add_live(
                conn, link, run_id, proxies, store, health, cfg, ctx, &reply, *proxy,
            )
            .await;
            let touched = r.is_ok();
            let _ = reply.send(r);
            // `add_live` 成功才会 `Monitor::reset`（并可能启动探测）；失败路径
            // 已回滚本地代理表，不能清掉同名既有代理的基线。
            touched.then_some(name)
        }
        Request::RemoveProxy {
            name,
            reply,
            started,
        } => {
            let _ = started.send(());
            if reply.is_closed() {
                debug!(proxy = %name, "调用方已断开，跳过已排队的删除请求（不产生副作用）");
                return None;
            }
            let r = remove_live(conn, proxies, store, health, cfg, &reply, &name).await;
            let touched = r.is_ok();
            if touched {
                // 本机 Web 删除后，该名字不再属于任何面板新增尝试。
                ctx.panel.forget(&name);
            }
            let _ = reply.send(r);
            touched.then_some(name)
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn add_live(
    conn: &mut FrpConn,
    link: Option<&Arc<ServerLink>>,
    run_id: &Arc<String>,
    proxies: &ProxyTable,
    store: &Store,
    health: &Arc<health::Monitor>,
    cfg: &ClientConfig,
    ctx: &mut RequestContext<'_>,
    reply: &Reply,
    p: ProxyConfig,
) -> Result<String, String> {
    if proxies.get(&p.name).is_some() {
        return Err(format!("已存在同名代理 [{}]", p.name));
    }
    // 客户端级 [transport] 开关也必须随动态新增的代理上报，否则服务端
    // 不知道数据面已加密/压缩；work_conn 侧仍按 cfg 包装，会直接乱码。
    let mut wire = effective_new_proxy(&p, cfg);

    // 调用方若在排队/运行期间已断开（oneshot receiver 被 drop），别让它
    // "报错却生效"：在真正产生副作用（改本地表 / 发 NewProxy / 落盘）之前
    // 再查一次。
    if reply.is_closed() {
        return Err("调用方已断开，未执行新增".to_string());
    }

    // 本地表**先认下这条代理**。
    //
    // 顺序不能反：服务端随时可能为它发 `ReqWorkConn`，而工作连接要拿代理名
    // 查本地表，查不到就只能打一句"未知代理"然后把连接断掉 —— 用户看到的是
    // "添加成功但访问一直 503"。
    proxies.insert(p.clone());

    // 把本次 `NewProxy` 记进会话的尝试账本并拿回自己的尝试 ID：之后读到的
    // `NewProxyResp` 只有「名字 + ID」都命中它才算自己的回执；其它在途代理
    // （例如某条代理的健康恢复）的回执必须结算后交给普通处理路径，不能吞掉，
    // 否则会话账本少结算一条，之后真正的失败回执会被错配成旧世代而丢弃。
    let own_id = ctx.attempts.begin(&p.name);
    crate::session::stamp_request_id(conn, &mut wire, own_id);

    if let Err(e) = conn.send_msg(&FrpMessage::NewProxy(wire)).await {
        ctx.attempts.abandon(&p.name, own_id);
        proxies.remove(&p.name);
        health.remove(&p.name);
        return Err(format!("向服务端发送 NewProxy 失败：{e:#}"));
    }

    let deadline = Instant::now() + REGISTER_TIMEOUT;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            ctx.attempts.abandon(&p.name, own_id);
            proxies.remove(&p.name);
            health.remove(&p.name);
            return Err(format!(
                "{} 秒内没等到服务端的回应（已撤回本地改动）",
                REGISTER_TIMEOUT.as_secs()
            ));
        }
        let msg = match tokio::time::timeout(left, conn.recv_msg()).await {
            Err(_) => {
                ctx.attempts.abandon(&p.name, own_id);
                proxies.remove(&p.name);
                health.remove(&p.name);
                return Err(format!(
                    "{} 秒内没等到服务端的回应（已撤回本地改动）",
                    REGISTER_TIMEOUT.as_secs()
                ));
            }
            Ok(Err(e)) => {
                ctx.attempts.abandon(&p.name, own_id);
                proxies.remove(&p.name);
                health.remove(&p.name);
                return Err(format!("控制连接出错：{e:#}"));
            }
            Ok(Ok(None)) => {
                ctx.attempts.abandon(&p.name, own_id);
                proxies.remove(&p.name);
                health.remove(&p.name);
                return Err("服务端关闭了控制连接".to_string());
            }
            Ok(Ok(Some(m))) => m,
        };

        match msg {
            FrpMessage::NewProxyResp(r) => {
                let matched = ctx.attempts.match_response(&r, &cfg.wire_user());
                let outcome = matched.outcome;
                let own = outcome.is_some_and(|o| o.id == own_id);
                let stale = outcome.is_some_and(|o| o.stale);
                if own && !stale {
                    // 自己这条尝试的回执（且没有被同名 ServerCmd 过户）。
                    if !r.error.is_empty() {
                        let _ =
                            route_new_proxy_resp(&r, &matched, cfg, proxies, health, ctx.hub, conn)
                                .await;
                        proxies.remove(&p.name);
                        health.remove(&p.name);
                        return Err(format!("服务端拒绝：{}", r.error));
                    }
                    // 本地代理可能在等待期间被面板删掉：按普通路径处理，它会
                    // 给服务端刚注册的这条补发 CloseProxy。
                    let still_local = proxies.get(&p.name).is_some();
                    if still_local {
                        // 注册成功后挂健康检查（与 `ServerCmd(add_proxy)` 路径
                        // 一致）：初始基线为“未知 ⇒ 健康”；此后新配置的探测
                        // 失败达到阈值才会发布 `false`，由主循环发 CloseProxy。
                        health.reset(&p);
                    }
                    let _ = route_new_proxy_resp(&r, &matched, cfg, proxies, health, ctx.hub, conn)
                        .await
                        .map_err(|e| format!("控制连接出错：{e:#}"))?;
                    if !still_local {
                        health.remove(&p.name);
                        return Err("代理在注册完成前已被服务端移除".to_string());
                    }
                    // 落盘：重启后它还认得回来（没配 `[store] path` 时是空操作）。
                    // 这是**本机 Web API** 的添加（校验时用了 is_remote=false），
                    // 必须带 Local 来源标记落盘 —— 否则恢复时被当远程条目拒掉
                    // （插件 / 非回环 local_addr 会全部消失）。
                    if let Err(e) = store.put_local(&p) {
                        warn!(proxy = %p.name, error = %e, "写入 store 失败：重启后这条代理会丢失");
                    }
                    // 这条是**本机 Web 新增**，不是面板 `ServerCmd` 新增：
                    // 清掉同名残留的面板尝试记账（若之前面板新增已被删）。
                    ctx.panel.forget(&p.name);
                    // 服务端 wire 上 tcp/udp 的 remote_addr 是 `:<port>`（官方
                    // frps v0.72.1 格式），展示时像官方 frpc 一样拼上 serverAddr。
                    let remote = crate::session::display_remote_addr(
                        &cfg.server_addr,
                        &p.proxy_type,
                        &r.remote_addr,
                    );
                    info!(proxy = %p.name, remote = %remote, "管理界面新增代理成功");
                    return Ok(format!("代理 [{}] 已生效：{}", p.name, remote));
                }
                // 不是自己这条尝试的回执（别人的健康恢复 / 旧世代尝试）：
                // 先结算并走普通路径，再继续等自己的回执。
                let _ = route_new_proxy_resp(&r, &matched, cfg, proxies, health, ctx.hub, conn)
                    .await
                    .map_err(|e| format!("控制连接出错：{e:#}"))?;
                if own {
                    // 自己的尝试已被同名 ServerCmd 替换：本地当前是面板的新
                    // 配置，不能再用旧 p 覆盖健康状态 / 落盘，也不能回滚它。
                    if proxies.get(&p.name).is_some() {
                        return Ok(format!("代理 [{}] 已被服务端更新替换", p.name));
                    }
                    return Err("代理在注册完成前已被服务端移除".to_string());
                }
            }
            FrpMessage::ReqWorkConn => {
                // **必须处理**：服务端正在等工作连接，这里不去建，
                // 它就会认为本端掉线，把刚注册的代理收回去。
                if let Some(link) = link {
                    crate::spawn_work_conn(
                        link.clone(),
                        run_id.clone(),
                        proxies.clone(),
                        health.clone(),
                        crate::nlink::current(),
                        None,
                    );
                } else {
                    debug!(proxy = %p.name, "测试路径没有控制链路，忽略 ReqWorkConn");
                }
            }
            FrpMessage::Pong(pong) => {
                if !pong.error.is_empty() {
                    warn!("服务端 Pong 返回错误：{}", pong.error);
                }
            }
            FrpMessage::ServerCmd(cmd) => {
                // 等待自己回执期间面板也可能下发管理命令（例如替换另一条
                // 代理）：必须像主循环一样执行并回 `ServerCmdResp`，否则
                // 服务端 admin 会一直等到超时。
                if !ctx.server_cmd {
                    warn!(op = %cmd.op, "等待 NewProxyResp 期间收到未协商的私有管理命令，忽略");
                    continue;
                }
                let resp = apply_server_cmd(proxies, cfg, store, &cmd, &mut *ctx.panel, conn).await;
                let attempts = &mut *ctx.attempts;
                let last_health = &mut *ctx.last_health;
                let _ = settle_server_cmd(
                    &resp,
                    proxies,
                    health,
                    ctx.hub,
                    last_health,
                    attempts,
                    cfg,
                    conn,
                )
                .await
                .map_err(|e| format!("处理服务端管理命令时控制连接出错：{e:#}"))?;
                if let Err(e) = &resp {
                    warn!(op = %cmd.op, "服务端管理命令执行失败：{e:#}");
                }
            }
            other => debug!("等待 NewProxyResp 期间收到 {}，忽略", other.name()),
        }
    }
}

async fn remove_live(
    conn: &mut FrpConn,
    proxies: &ProxyTable,
    store: &Store,
    health: &Arc<health::Monitor>,
    cfg: &ClientConfig,
    reply: &Reply,
    name: &str,
) -> Result<String, String> {
    // 调用方若已断开，不产生任何副作用（别"报错却把代理删了"）。
    if reply.is_closed() {
        return Err("调用方已断开，未执行删除".to_string());
    }
    let Some(p) = proxies.remove(name) else {
        return Err(format!("本地没有代理 [{name}]"));
    };
    // 本地已摘掉：同步停掉它的健康探测并清掉状态（快照里随之缺失 ⇒ 健康）。
    // 不这么做的话探测任务会继续按已删代理跑，名字再次被添加时还会撞上旧
    // 状态 / 旧任务；`ServerCmd(remove_proxy)` 路径早已这么做，这里补齐。
    health.remove(name);
    // 通知服务端把端口 / 域名收回去。用的是**线上全名**：被插件改写过的
    // 代理必须用服务端确认的别名，否则关不掉真实的注册。
    let wire_name = proxies.wire_name(name, &cfg.wire_user());
    if let Err(e) = conn
        .send_msg(&FrpMessage::CloseProxy(CloseProxy {
            proxy_name: wire_name,
        }))
        .await
    {
        // 本地已经摘掉了，服务端那边最多多留一会儿；下次心跳复核也会清掉
        warn!(proxy = %name, error = %e, "通知服务端关闭代理失败（本地已移除）");
    }
    proxies.clear_wire_alias(name);
    if let Err(e) = store.remove(name) {
        warn!(proxy = %name, error = %e, "从 store 删除失败（内存里已移除）");
    }
    info!(proxy = %name, r#type = %p.proxy_type, "管理界面移除代理");
    Ok(format!("代理 [{name}] 已移除"))
}

// ---------------------------------------------------------------------------
// 内容生成
// ---------------------------------------------------------------------------

fn ok_body(message: &str) -> String {
    serde_json::json!({ "data": { "message": message } }).to_string()
}

fn err_body(code: &str, message: &str) -> String {
    serde_json::json!({ "error": { "code": code, "message": message } }).to_string()
}

/// 官方 client admin API 的 `GeneralResponse` 形状：`{"Code":<status>,"Msg":"..."}`。
/// 仅用于 round 24 新增的官方兼容路由（`/api/reload`、`/api/config`、
/// `/api/proxy/{name}/config`）；NFRP 原生路由仍用 [`err_body`] 的小写 envelope。
fn official_error_body(code: u16, message: &str) -> String {
    serde_json::json!({ "Code": code, "Msg": message }).to_string()
}

// ---------------------------------------------------------------------------
// 官方 client admin API 兼容：`/api/visitor/{name}/config` 与 `/api/store/*`
// ---------------------------------------------------------------------------

/// 官方 `VisitorDefinition`：`{name,type,<type>:{...camelCase...}}`。
///
/// 与 `reload::proxy_definition_json` 同一口径（字段按官方 v0.72.1
/// `VisitorBaseConfig` / `XTCPVisitorConfig` 的 JSON tag 映射）：
/// `transport` 恒存在（官方结构体字段 omitempty 不生效）、`plugin` 空时为 null、
/// `bindAddr` / `bindPort` 只在有值时出现，xtcp 补 `Complete()` 的默认值。
fn visitor_definition_json(v: &VisitorConfig) -> serde_json::Value {
    use serde_json::{Map, Value};

    let visitor_type = if v.visitor_type.is_empty() {
        "stcp".to_string()
    } else {
        v.visitor_type.clone()
    };
    let mut block = Map::new();
    block.insert("name".into(), Value::String(v.name.clone()));
    block.insert("type".into(), Value::String(visitor_type.clone()));
    if let Some(enabled) = v.enabled {
        block.insert("enabled".into(), Value::Bool(enabled));
    }
    let mut transport = Map::new();
    if v.transport.use_encryption {
        transport.insert("useEncryption".into(), Value::Bool(true));
    }
    if v.transport.use_compression {
        transport.insert("useCompression".into(), Value::Bool(true));
    }
    block.insert("transport".into(), Value::Object(transport));
    if !v.secret_key.is_empty() {
        block.insert("secretKey".into(), Value::String(v.secret_key.clone()));
    }
    if !v.server_user.is_empty() {
        block.insert("serverUser".into(), Value::String(v.server_user.clone()));
    }
    if !v.server_name.is_empty() {
        block.insert("serverName".into(), Value::String(v.server_name.clone()));
    }
    if !v.bind_addr.is_empty() {
        block.insert("bindAddr".into(), Value::String(v.bind_addr.clone()));
    }
    if v.bind_port != 0 {
        block.insert("bindPort".into(), Value::from(v.bind_port));
    }
    let plugin = if v.plugin.is_empty() {
        Value::Null
    } else {
        serde_json::json!({
            "type": v.plugin,
            "destinationIP": v.plugin_destination_ip,
        })
    };
    block.insert("plugin".into(), plugin);
    if visitor_type == "xtcp" {
        block.insert(
            "protocol".into(),
            Value::String(v.effective_protocol("quic").to_string()),
        );
        if v.keep_tunnel_open {
            block.insert("keepTunnelOpen".into(), Value::Bool(true));
        }
        block.insert(
            "maxRetriesAnHour".into(),
            Value::from(v.effective_max_retries_an_hour()),
        );
        block.insert(
            "minRetryInterval".into(),
            Value::from(v.effective_min_retry_interval().as_secs()),
        );
        if !v.fallback_to.is_empty() {
            block.insert("fallbackTo".into(), Value::String(v.fallback_to.clone()));
        }
        if let Some(timeout) = v.effective_fallback_timeout() {
            block.insert(
                "fallbackTimeoutMs".into(),
                Value::from(timeout.as_millis() as i64),
            );
        }
        if v.nat_traversal.disable_assisted_addrs {
            block.insert(
                "natTraversal".into(),
                serde_json::json!({ "disableAssistedAddrs": true }),
            );
        }
    }
    let mut out = Map::new();
    out.insert("name".into(), Value::String(v.name.clone()));
    out.insert("type".into(), Value::String(visitor_type.clone()));
    out.insert(visitor_type, Value::Object(block));
    Value::Object(out)
}

/// 官方 `VisitorDefinition` JSON → NFRP [`VisitorConfig`]（`POST/PUT
/// /api/store/visitors` 的请求体）。
///
/// 形状与 [`visitor_definition_json`] 对称：`{name, type, <type>:{...}}`。
/// 校验口径对齐官方 `validateVisitorBaseConfig` / `validateXTCPVisitorConfig`
/// （name / serverName / bindPort 必填，bindPort 允许负数，xtcp protocol 只认
/// kcp / quic）以及 NFRP 的 `virtual_net` destinationIP 前置校验。
fn visitor_config_from_definition(
    payload: &serde_json::Value,
    name_override: Option<&str>,
) -> Result<VisitorConfig, String> {
    let payload_name = json_ustr(payload, "name").trim().to_string();
    if payload_name.is_empty() {
        return Err("visitor name is required".to_string());
    }
    if let Some(expected) = name_override {
        if !expected.trim().is_empty() && payload_name != expected.trim() {
            return Err("visitor name in URL must match name in body".to_string());
        }
    }
    let name = payload_name;
    let visitor_type = json_ustr(payload, "type");
    if visitor_type.is_empty() {
        return Err("visitor type is required".to_string());
    }
    if !nfrp_common::config::SUPPORTED_VISITOR_TYPES.contains(&visitor_type.as_str()) {
        return Err(format!(
            "unsupported visitor type: {visitor_type} (supported: {})",
            nfrp_common::config::SUPPORTED_VISITOR_TYPES.join(" / ")
        ));
    }
    let block = payload
        .get(&visitor_type)
        .filter(|b| b.is_object())
        .ok_or_else(|| format!("{visitor_type} config is required"))?;

    let mut v = VisitorConfig {
        name,
        visitor_type: visitor_type.clone(),
        ..Default::default()
    };
    v.enabled = block.get("enabled").and_then(serde_json::Value::as_bool);
    v.server_name = json_ustr(block, "serverName");
    v.server_user = json_ustr(block, "serverUser");
    v.secret_key = json_ustr(block, "secretKey");
    if let Some(t) = block.get("transport") {
        v.transport.use_encryption = t
            .get("useEncryption")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        v.transport.use_compression = t
            .get("useCompression")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
    }
    let bind_addr = json_ustr(block, "bindAddr");
    if !bind_addr.trim().is_empty() {
        v.bind_addr = bind_addr;
    }
    if let Some(raw) = block.get("bindPort") {
        let port = raw
            .as_i64()
            .ok_or_else(|| "bindPort must be an integer".to_string())?;
        v.bind_port = i32::try_from(port).map_err(|_| "bindPort out of range".to_string())?;
    }
    if let Some(plugin) = block.get("plugin").filter(|p| !p.is_null()) {
        v.plugin = json_ustr(plugin, "type");
        v.plugin_destination_ip = json_ustr(plugin, "destinationIP");
        if !v.plugin.is_empty() && !nfrp_common::config::visitor_plugin_type_supported(&v.plugin) {
            return Err(format!(
                "unknown visitor plugin type: {} (supported: {})",
                v.plugin,
                nfrp_common::config::SUPPORTED_VISITOR_PLUGIN_TYPES.join(" / ")
            ));
        }
    }
    if visitor_type == "xtcp" {
        v.protocol = json_ustr(block, "protocol");
        v.keep_tunnel_open = block
            .get("keepTunnelOpen")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        v.max_retries_an_hour = block
            .get("maxRetriesAnHour")
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(0);
        v.min_retry_interval = block
            .get("minRetryInterval")
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(0);
        v.fallback_to = json_ustr(block, "fallbackTo");
        v.fallback_timeout_ms = block
            .get("fallbackTimeoutMs")
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(0);
        if let Some(nat) = block.get("natTraversal") {
            v.nat_traversal.disable_assisted_addrs = nat
                .get("disableAssistedAddrs")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
        }
    }

    // 官方 `validateVisitorBaseConfig` / `validateXTCPVisitorConfig`。
    if v.server_name.trim().is_empty() {
        return Err(format!("visitor {}: server name is required", v.name));
    }
    if v.bind_port == 0 {
        return Err(format!("visitor {}: bind port is required", v.name));
    }
    if v.visitor_type == "xtcp"
        && !v.protocol.is_empty()
        && v.protocol != "kcp"
        && v.protocol != "quic"
    {
        return Err(format!(
            "visitor {}: protocol should be kcp or quic",
            v.name
        ));
    }
    if v.is_virtual_net_plugin() {
        let raw = v.plugin_destination_ip.trim();
        if raw.is_empty() {
            return Err(format!(
                "visitor {}: virtual_net plugin requires destinationIP",
                v.name
            ));
        }
        if raw.parse::<std::net::IpAddr>().is_err() {
            return Err(format!(
                "visitor {}: destinationIP {raw:?} is not a valid IP address",
                v.name
            ));
        }
    }
    Ok(v)
}

/// `GET /api/visitor/{name}/config` 的纯函数部分：按名字在传入的 visitor
/// 快照里查，找到回 `VisitorDefinition`，否则回官方 404 `Code/Msg`。
fn visitor_config_response(visitors: &[VisitorConfig], name: &str) -> (u16, &'static str, String) {
    if name.trim().is_empty() {
        return (
            400,
            CT_JSON,
            official_error_body(400, "visitor name is required"),
        );
    }
    match visitors.iter().find(|v| v.name == name) {
        Some(v) => (200, CT_JSON, visitor_definition_json(v).to_string()),
        None => (
            404,
            CT_JSON,
            official_error_body(404, &format!("visitor \"{name}\" not found")),
        ),
    }
}

fn store_disabled_response() -> (u16, &'static str, String) {
    (
        404,
        CT_JSON,
        official_error_body(404, "store disabled: store API is disabled"),
    )
}

fn store_list_proxies(hub: &Hub) -> (u16, &'static str, String) {
    if !hub.store.is_enabled() {
        return store_disabled_response();
    }
    let mut proxies: Vec<serde_json::Value> = hub
        .store
        .dynamic()
        .iter()
        .map(|s| crate::reload::proxy_definition_json(&s.proxy))
        .collect();
    proxies.sort_by(|a, b| {
        a["name"]
            .as_str()
            .unwrap_or("")
            .cmp(b["name"].as_str().unwrap_or(""))
    });
    (
        200,
        CT_JSON,
        serde_json::json!({ "proxies": proxies }).to_string(),
    )
}

fn store_get_proxy(hub: &Hub, name: &str) -> (u16, &'static str, String) {
    if !hub.store.is_enabled() {
        return store_disabled_response();
    }
    if name.trim().is_empty() {
        return (
            400,
            CT_JSON,
            official_error_body(400, "invalid argument: proxy name is required"),
        );
    }
    match hub
        .store
        .dynamic()
        .into_iter()
        .find(|s| s.proxy.name == name)
    {
        Some(s) => (
            200,
            CT_JSON,
            crate::reload::proxy_definition_json(&s.proxy).to_string(),
        ),
        None => (
            404,
            CT_JSON,
            official_error_body(404, &format!("not found: proxy \"{name}\"")),
        ),
    }
}

/// 没有控制会话时把一个 store 代理落到本地表 + 持久化文件。
///
/// 官方 store API 走 reload，不要求控制连接；NFRP 的 `Hub::add` 要等主循环发
/// `NewProxy`，断线时必然失败。这里按同样的校验口径落本地表 / 写 store，下次
/// 会话建立时会像其它动态代理一样注册。`Err((status, msg))` 中的 `msg` 已带
/// 官方 `invalid argument:` / `apply config failed:` 前缀。
fn offline_add_store_proxy(hub: &Hub, p: &ProxyConfig) -> Result<(), (u16, String)> {
    nfrp_common::config::validate_remote_proxy(p, false)
        .map_err(|e| (400, format!("invalid argument: {e}")))?;
    hub.store
        .put_local(p)
        .map_err(|e| (500, format!("apply config failed: {e}")))?;
    if let Err(e) = hub.proxies.insert_dynamic(p.clone()) {
        let _ = hub.store.remove(&p.name);
        return Err((400, format!("invalid argument: {e}")));
    }
    hub.health.reset(p);
    hub.forget_proxy(&p.name);
    Ok(())
}

/// 官方 `POST /api/store/proxies`：解析 ProxyDefinition → NFRP ProxyConfig →
/// 走既有 `Hub::add`（注册 NewProxy + 落盘 `[store]`）。
async fn store_create_proxy(hub: &Arc<Hub>, body: &str) -> (u16, &'static str, String) {
    if !hub.store.is_enabled() {
        return store_disabled_response();
    }
    let payload: serde_json::Value = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(e) => {
            return (
                400,
                CT_JSON,
                official_error_body(400, &format!("parse JSON error: {e}")),
            )
        }
    };
    let p = match proxy_config_from_definition(&payload, None) {
        Ok(p) => p,
        Err(e) => {
            return (
                400,
                CT_JSON,
                official_error_body(400, &format!("invalid argument: {e}")),
            )
        }
    };
    if hub.proxies.get(&p.name).is_some()
        || hub.store.dynamic().iter().any(|s| s.proxy.name == p.name)
    {
        return (
            409,
            CT_JSON,
            official_error_body(
                409,
                &format!("conflict: proxy \"{}\" already exists", p.name),
            ),
        );
    }
    let request = serde_json::to_string(&p).unwrap_or_default();
    match hub.add(&request).await {
        Ok(_) => match hub
            .store
            .dynamic()
            .into_iter()
            .find(|s| s.proxy.name == p.name)
        {
            Some(s) => (
                200,
                CT_JSON,
                crate::reload::proxy_definition_json(&s.proxy).to_string(),
            ),
            None => (
                200,
                CT_JSON,
                crate::reload::proxy_definition_json(&p).to_string(),
            ),
        },
        Err(e) => {
            // 官方 store API 在断线时也能生效；NFRP 的 `Hub::add` 需要控制会话，
            // 没有会话时退回到「落本地表 + store」。
            if hub.session.borrow().is_none() {
                if let Err((status, msg)) = offline_add_store_proxy(hub, &p) {
                    return (status, CT_JSON, official_error_body(status, &msg));
                }
                return (
                    200,
                    CT_JSON,
                    crate::reload::proxy_definition_json(&p).to_string(),
                );
            }
            (
                400,
                CT_JSON,
                official_error_body(400, &format!("invalid argument: {e}")),
            )
        }
    }
}

/// 官方 `PUT /api/store/proxies/{name}`：先移除旧代理再添加新代理，失败则
/// 尽量把旧配置装回，避免一次更新失败把隧道删没。成功回更新后的定义。
async fn store_update_proxy(hub: &Arc<Hub>, name: &str, body: &str) -> (u16, &'static str, String) {
    if !hub.store.is_enabled() {
        return store_disabled_response();
    }
    if name.trim().is_empty() {
        return (
            400,
            CT_JSON,
            official_error_body(400, "invalid argument: proxy name is required"),
        );
    }
    let payload: serde_json::Value = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(e) => {
            return (
                400,
                CT_JSON,
                official_error_body(400, &format!("parse JSON error: {e}")),
            )
        }
    };
    // 官方顺序：先 `payload.Validate(name, isUpdate=true)`（含 URL/body 名一致性），
    // 再查 store 里有没有这个条目（没有才是 404）。
    let p = match proxy_config_from_definition(&payload, Some(name)) {
        Ok(p) => p,
        Err(e) => {
            return (
                400,
                CT_JSON,
                official_error_body(400, &format!("invalid argument: {e}")),
            )
        }
    };
    let Some(old) = hub
        .store
        .dynamic()
        .into_iter()
        .find(|s| s.proxy.name == name)
    else {
        return (
            404,
            CT_JSON,
            official_error_body(404, &format!("not found: proxy \"{name}\"")),
        );
    };
    // 配置与 store 同名时，运行态始终以配置为准（`merge_initial` / reload 的
    // 同一规则）。更新 store 行只改 store；不能走下面的 `hub.remove` +
    // `hub.add`，否则会先把配置代理从运行表摘掉并换成 store 版本。
    if hub.proxies.origin_of(name) == Some(ProxyOrigin::Config) {
        // 这里绕过了 `Hub::add` / `offline_add_store_proxy`，校验不能一起绕过。
        if let Err(e) = nfrp_common::config::validate_remote_proxy(&p, false) {
            return (
                400,
                CT_JSON,
                official_error_body(400, &format!("invalid argument: {e}")),
            );
        }
        if let Err(e) = hub.store.put_local(&p) {
            return (
                500,
                CT_JSON,
                official_error_body(500, &format!("apply config failed: {e}")),
            );
        }
        return (
            200,
            CT_JSON,
            crate::reload::proxy_definition_json(&p).to_string(),
        );
    }
    let was_live = hub.proxies.get(name).is_some();
    if was_live {
        if hub.session.borrow().is_none() {
            // 离线：直接换本地表 + store（回滚旧配置）。
            if let Err(e) = hub.proxies.remove_dynamic(name) {
                return (
                    500,
                    CT_JSON,
                    official_error_body(500, &format!("apply config failed: {e}")),
                );
            }
            if let Err((status, msg)) = offline_add_store_proxy(hub, &p) {
                let _ = hub.proxies.insert_dynamic(old.proxy.clone());
                let _ = hub.store.put_local(&old.proxy);
                hub.health.reset(&old.proxy);
                return (status, CT_JSON, official_error_body(status, &msg));
            }
            return (
                200,
                CT_JSON,
                crate::reload::proxy_definition_json(&p).to_string(),
            );
        }
        if let Err(e) = hub
            .remove(&serde_json::json!({ "name": name }).to_string())
            .await
        {
            return (
                500,
                CT_JSON,
                official_error_body(500, &format!("apply config failed: {e}")),
            );
        }
        let new_request = serde_json::to_string(&p).unwrap_or_default();
        if let Err(e) = hub.add(&new_request).await {
            let old_request = serde_json::to_string(&old.proxy).unwrap_or_default();
            let _ = hub.add(&old_request).await;
            return (
                500,
                CT_JSON,
                official_error_body(500, &format!("apply config failed: {e}")),
            );
        }
    } else {
        // store 里有、运行表里没有（例如被 start 过滤）：只更新 store 文件。
        if let Err(e) = hub.store.put_local(&p) {
            return (
                500,
                CT_JSON,
                official_error_body(500, &format!("apply config failed: {e}")),
            );
        }
    }
    match hub
        .store
        .dynamic()
        .into_iter()
        .find(|s| s.proxy.name == name)
    {
        Some(s) => (
            200,
            CT_JSON,
            crate::reload::proxy_definition_json(&s.proxy).to_string(),
        ),
        None => (
            200,
            CT_JSON,
            crate::reload::proxy_definition_json(&p).to_string(),
        ),
    }
}

/// 官方 `DELETE /api/store/proxies/{name}`：成功回 200 空 body。
async fn store_delete_proxy(hub: &Arc<Hub>, name: &str) -> (u16, &'static str, String) {
    if !hub.store.is_enabled() {
        return store_disabled_response();
    }
    if name.trim().is_empty() {
        return (
            400,
            CT_JSON,
            official_error_body(400, "invalid argument: proxy name is required"),
        );
    }
    let in_store = hub.store.dynamic().iter().any(|s| s.proxy.name == name);
    if !in_store {
        // 官方 `DeleteStoreProxy` 只操作 store 来源：配置里存在但不在 store
        // 里的代理应当 404，不能被这条 API 顺手从运行表摘掉（离线时旧代码
        // 走 remove_dynamic 还会 500）。
        return (
            404,
            CT_JSON,
            official_error_body(404, &format!("not found: proxy \"{name}\"")),
        );
    }
    // 配置和 store 同名：配置优先，运行中的是配置代理。删 store 行不能动它
    // （不发 CloseProxy、不摘本地表），只清掉被覆盖的 store 记录。
    if hub.proxies.origin_of(name) == Some(ProxyOrigin::Config) {
        if let Err(e) = hub.store.remove(name) {
            return (
                500,
                CT_JSON,
                official_error_body(500, &format!("apply config failed: {e}")),
            );
        }
        info!(proxy = %name, "删除 store 中的同名代理；运行中的配置代理保持不变");
        return (200, CT_JSON, String::new());
    }
    let live = hub.proxies.get(name).is_some();
    if live {
        if hub.session.borrow().is_none() {
            // 离线：官方 store API 仍应生效 —— 摘本地表 + store，下次连接不再注册。
            match hub.proxies.remove_dynamic(name) {
                Ok(_) => {
                    let _ = hub.store.remove(name);
                    hub.health.remove(name);
                    hub.forget_proxy(name);
                    return (200, CT_JSON, String::new());
                }
                Err(e) => {
                    return (
                        500,
                        CT_JSON,
                        official_error_body(500, &format!("apply config failed: {e}")),
                    )
                }
            }
        }
        if let Err(e) = hub
            .remove(&serde_json::json!({ "name": name }).to_string())
            .await
        {
            return (
                500,
                CT_JSON,
                official_error_body(500, &format!("apply config failed: {e}")),
            );
        }
    } else if let Err(e) = hub.store.remove(name) {
        return (
            500,
            CT_JSON,
            official_error_body(500, &format!("apply config failed: {e}")),
        );
    }
    (200, CT_JSON, String::new())
}

fn store_list_visitors(hub: &Hub) -> (u16, &'static str, String) {
    if !hub.store.is_enabled() {
        return store_disabled_response();
    }
    let mut visitors: Vec<serde_json::Value> = hub
        .store
        .dynamic_visitors()
        .iter()
        .map(|s| visitor_definition_json(&s.visitor))
        .collect();
    visitors.sort_by(|a, b| {
        a["name"]
            .as_str()
            .unwrap_or("")
            .cmp(b["name"].as_str().unwrap_or(""))
    });
    (
        200,
        CT_JSON,
        serde_json::json!({ "visitors": visitors }).to_string(),
    )
}

fn store_get_visitor(hub: &Hub, name: &str) -> (u16, &'static str, String) {
    if !hub.store.is_enabled() {
        return store_disabled_response();
    }
    if name.trim().is_empty() {
        return (
            400,
            CT_JSON,
            official_error_body(400, "invalid argument: visitor name is required"),
        );
    }
    match hub.store.get_visitor(name) {
        Some(s) => (
            200,
            CT_JSON,
            visitor_definition_json(&s.visitor).to_string(),
        ),
        None => (
            404,
            CT_JSON,
            official_error_body(404, &format!("not found: visitor \"{name}\"")),
        ),
    }
}

/// store visitor 写入后尝试立即 `reload`，让新 visitor 在本进程生效（reload 的
/// `effective_visitors_with_store` 会把 store visitors 合并进当前配置）。
///
/// 与官方「store API 立即生效」对齐；若 reload 通道暂不可用（例如单元测试只
/// 构造了 Hub、或配置刚被手改坏），持久化仍然成功 —— 调用方会得到成功响应，
/// 变更在下一次 reload / 重启时生效。
async fn apply_store_visitor_change(what: &str) {
    // 至多等 2 秒：若主循环暂时没在消费 reload 请求（或单测里 ADMIN 处于
    // 未安装/半安装状态），不能把一次 store 写请求挂满 reload 的 30s 上限；
    // 请求已投进通道，主循环之后仍会应用它。
    match tokio::time::timeout(Duration::from_secs(2), crate::reload::reload(false)).await {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => {
            debug!(error = %e, "{what} 后的即时 reload 失败；store 已写入，将在下次 reload/重启生效")
        }
        Err(_) => debug!("{what} 后等待即时 reload 超时；store 已写入，主循环稍后会应用"),
    }
}

/// 官方 `POST /api/store/visitors`：解析 VisitorDefinition → 校验 → 落 store
/// （Local 来源）→ 尽量立即 reload 生效。
async fn store_create_visitor(hub: &Arc<Hub>, body: &str) -> (u16, &'static str, String) {
    if !hub.store.is_enabled() {
        return store_disabled_response();
    }
    let payload: serde_json::Value = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(e) => {
            return (
                400,
                CT_JSON,
                official_error_body(400, &format!("parse JSON error: {e}")),
            )
        }
    };
    let v = match visitor_config_from_definition(&payload, None) {
        Ok(v) => v,
        Err(e) => {
            return (
                400,
                CT_JSON,
                official_error_body(400, &format!("invalid argument: {e}")),
            )
        }
    };
    if hub.store.get_visitor(&v.name).is_some()
        || crate::reload::current_visitors()
            .iter()
            .any(|current| current.name == v.name)
    {
        return (
            409,
            CT_JSON,
            official_error_body(
                409,
                &format!("conflict: visitor \"{}\" already exists", v.name),
            ),
        );
    }
    if let Err(e) = hub.store.put_visitor_local(&v) {
        return (
            500,
            CT_JSON,
            official_error_body(500, &format!("apply config failed: {e}")),
        );
    }
    apply_store_visitor_change("创建 store visitor").await;
    (200, CT_JSON, visitor_definition_json(&v).to_string())
}

/// 官方 `PUT /api/store/visitors/{name}`：`payload.Validate(name, isUpdate=true)`
/// → 必须已存在于 store → 更新并即时 reload。
async fn store_update_visitor(
    hub: &Arc<Hub>,
    name: &str,
    body: &str,
) -> (u16, &'static str, String) {
    if !hub.store.is_enabled() {
        return store_disabled_response();
    }
    if name.trim().is_empty() {
        return (
            400,
            CT_JSON,
            official_error_body(400, "invalid argument: visitor name is required"),
        );
    }
    let payload: serde_json::Value = match serde_json::from_str(body) {
        Ok(v) => v,
        Err(e) => {
            return (
                400,
                CT_JSON,
                official_error_body(400, &format!("parse JSON error: {e}")),
            )
        }
    };
    let v = match visitor_config_from_definition(&payload, Some(name)) {
        Ok(v) => v,
        Err(e) => {
            return (
                400,
                CT_JSON,
                official_error_body(400, &format!("invalid argument: {e}")),
            )
        }
    };
    if hub.store.get_visitor(name).is_none() {
        return (
            404,
            CT_JSON,
            official_error_body(404, &format!("not found: visitor \"{name}\"")),
        );
    }
    if let Err(e) = hub.store.put_visitor_local(&v) {
        return (
            500,
            CT_JSON,
            official_error_body(500, &format!("apply config failed: {e}")),
        );
    }
    apply_store_visitor_change("更新 store visitor").await;
    (200, CT_JSON, visitor_definition_json(&v).to_string())
}

/// 官方 `DELETE /api/store/visitors/{name}`：只操作 store 来源；删除后即时
/// reload（配置里同名 visitor 仍按「配置优先」保留）。
async fn store_delete_visitor(hub: &Arc<Hub>, name: &str) -> (u16, &'static str, String) {
    if !hub.store.is_enabled() {
        return store_disabled_response();
    }
    if name.trim().is_empty() {
        return (
            400,
            CT_JSON,
            official_error_body(400, "invalid argument: visitor name is required"),
        );
    }
    if hub.store.get_visitor(name).is_none() {
        return (
            404,
            CT_JSON,
            official_error_body(404, &format!("not found: visitor \"{name}\"")),
        );
    }
    match hub.store.remove_visitor(name) {
        Ok(true) => {}
        Ok(false) => {
            return (
                404,
                CT_JSON,
                official_error_body(404, &format!("not found: visitor \"{name}\"")),
            )
        }
        Err(e) => {
            return (
                500,
                CT_JSON,
                official_error_body(500, &format!("apply config failed: {e}")),
            )
        }
    }
    apply_store_visitor_change("删除 store visitor").await;
    (200, CT_JSON, String::new())
}

// ---- 官方 ProxyDefinition JSON → NFRP ProxyConfig ----

fn json_ustr(v: &serde_json::Value, key: &str) -> String {
    v.get(key)
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .to_string()
}

fn json_u64(v: &serde_json::Value, key: &str) -> u64 {
    v.get(key).and_then(serde_json::Value::as_u64).unwrap_or(0)
}

fn json_string_vec(v: &serde_json::Value, key: &str) -> Vec<String> {
    v.get(key)
        .and_then(serde_json::Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn json_string_map(v: &serde_json::Value, key: &str) -> HashMap<String, String> {
    v.get(key)
        .and_then(serde_json::Value::as_object)
        .map(|o| {
            o.iter()
                .map(|(k, val)| (k.clone(), val.as_str().unwrap_or("").to_string()))
                .collect()
        })
        .unwrap_or_default()
}

/// 把官方 `ProxyDefinition`（`{name,type,<type>:{...官方 camelCase...}}`）转成
/// NFRP 的 `ProxyConfig`。
///
/// `expected_name` 非空时对应官方 `Validate(name, isUpdate=true)`：URL 里的
/// 名字必须与 body 一致。只做结构映射；类型 / 插件 / tcpmux 的必填约束交给
/// 后面的 `Hub::add`（与 `POST /api/proxies/add` 同一条 `validate_remote_proxy`
/// 校验），保证 store 写入不会绕过既有校验。
fn proxy_config_from_definition(
    payload: &serde_json::Value,
    expected_name: Option<&str>,
) -> Result<ProxyConfig, String> {
    let name = json_ustr(payload, "name").trim().to_string();
    if name.is_empty() {
        return Err("proxy name is required".to_string());
    }
    if let Some(expected) = expected_name {
        if !expected.is_empty() && expected != name {
            return Err("proxy name in URL must match name in body".to_string());
        }
    }
    let proxy_type = json_ustr(payload, "type").trim().to_ascii_lowercase();
    if !matches!(
        proxy_type.as_str(),
        "tcp" | "udp" | "http" | "https" | "tcpmux" | "stcp" | "sudp" | "xtcp"
    ) {
        return Err(format!("invalid proxy type: {proxy_type}"));
    }
    let Some(block) = payload.get(&proxy_type).filter(|v| v.is_object()) else {
        return Err(format!(
            "proxy type block \"{proxy_type}\" does not match type \"{proxy_type}\""
        ));
    };

    let mut p = ProxyConfig {
        name,
        proxy_type: proxy_type.clone(),
        ..Default::default()
    };
    p.enabled = block.get("enabled").and_then(serde_json::Value::as_bool);
    p.metas = json_string_map(block, "metadatas");
    p.annotations = json_string_map(block, "annotations");

    if let Some(transport) = block.get("transport").filter(|v| v.is_object()) {
        p.use_encryption = transport
            .get("useEncryption")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        p.use_compression = transport
            .get("useCompression")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        p.bandwidth_limit = json_ustr(transport, "bandwidthLimit");
        p.bandwidth_limit_mode = json_ustr(transport, "bandwidthLimitMode");
        p.proxy_protocol_version = json_ustr(transport, "proxyProtocolVersion");
    }
    if let Some(lb) = block.get("loadBalancer").filter(|v| v.is_object()) {
        p.group = json_ustr(lb, "group");
        p.group_key = json_ustr(lb, "groupKey");
    }
    if let Some(hc) = block.get("healthCheck").filter(|v| v.is_object()) {
        p.health_check_type = json_ustr(hc, "type");
        if !p.health_check_type.trim().is_empty() {
            let timeout = json_u64(hc, "timeoutSeconds");
            if timeout > 0 {
                p.health_check_timeout_s = timeout;
            }
            let max_failed = json_u64(hc, "maxFailed");
            if max_failed > 0 {
                p.health_check_max_failed = max_failed as u32;
            }
            let interval = json_u64(hc, "intervalSeconds");
            if interval > 0 {
                p.health_check_interval_s = interval;
            }
            p.health_check_url = json_ustr(hc, "path");
            if let Some(headers) = hc.get("httpHeaders").and_then(serde_json::Value::as_array) {
                p.health_check_http_headers = headers
                    .iter()
                    .map(|h| HttpHeader {
                        name: json_ustr(h, "name"),
                        value: json_ustr(h, "value"),
                    })
                    .collect();
            }
        }
    }
    if let Some(plugin) = block.get("plugin").filter(|v| v.is_object()) {
        p.plugin = json_ustr(plugin, "type");
        p.plugin_local_path = {
            let local = json_ustr(plugin, "localPath");
            if local.is_empty() {
                json_ustr(plugin, "unixPath")
            } else {
                local
            }
        };
        p.plugin_strip_prefix = json_ustr(plugin, "stripPrefix");
        // 官方两种插件的凭据 JSON 字段不同：`http_proxy` / `static_file` 用
        // `httpUser` / `httpPassword`，`socks5` 用 `username` / `password`
        // （与 `reload::plugin_definition_json` 的输出一致）。只读前者会让
        // store API 往返后 SOCKS5 认证静默消失、变成匿名开放代理。
        if p.plugin.trim().eq_ignore_ascii_case("socks5") {
            p.plugin_user = json_ustr(plugin, "username");
            p.plugin_passwd = json_ustr(plugin, "password");
        } else {
            p.plugin_user = json_ustr(plugin, "httpUser");
            p.plugin_passwd = json_ustr(plugin, "httpPassword");
        }
        p.plugin_local_addr = json_ustr(plugin, "localAddr");
        p.plugin_crt_path = json_ustr(plugin, "crtPath");
        p.plugin_key_path = json_ustr(plugin, "keyPath");
        p.plugin_host_header_rewrite = json_ustr(plugin, "hostHeaderRewrite");
        // 官方 https2http/https2https 的 `enableHTTP2` 默认 true，显式 false
        // 必须保留：否则 store API 读→写往返后变回 None，store 写盘省略该字段，
        // 官方 frpc 重启又按默认 true 启 h2（r28-store-compat 发现）。
        p.plugin_enable_http2 = plugin
            .get("enableHTTP2")
            .and_then(serde_json::Value::as_bool);
        if let Some(set) = plugin
            .get("requestHeaders")
            .and_then(|h| h.get("set"))
            .and_then(serde_json::Value::as_object)
        {
            p.plugin_request_headers = set
                .iter()
                .map(|(k, v)| (k.clone(), v.as_str().unwrap_or("").to_string()))
                .collect();
        }
    }

    let local_ip = {
        let ip = json_ustr(block, "localIP");
        if ip.trim().is_empty() {
            "127.0.0.1".to_string()
        } else {
            ip.trim().to_string()
        }
    };
    let local_port = json_u64(block, "localPort").min(u16::MAX as u64) as u16;
    if local_port != 0 || p.plugin.is_empty() {
        p.local_addr = if local_ip.contains(':') && !local_ip.starts_with('[') {
            format!("[{local_ip}]:{local_port}")
        } else {
            format!("{local_ip}:{local_port}")
        };
    }

    p.custom_domains = json_string_vec(block, "customDomains");
    p.subdomain = json_ustr(block, "subdomain");
    p.locations = json_string_vec(block, "locations");
    p.http_user = json_ustr(block, "httpUser");
    p.http_pwd = json_ustr(block, "httpPassword");
    p.host_header_rewrite = json_ustr(block, "hostHeaderRewrite");
    p.route_by_http_user = json_ustr(block, "routeByHTTPUser");
    p.multiplexer = json_ustr(block, "multiplexer");
    p.secret_key = json_ustr(block, "secretKey");
    p.allow_users = json_string_vec(block, "allowUsers");
    if proxy_type == "xtcp" {
        p.nat_traversal.disable_assisted_addrs = block
            .get("natTraversal")
            .and_then(|n| n.get("disableAssistedAddrs"))
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
    }
    if matches!(proxy_type.as_str(), "tcp" | "udp") {
        p.remote_port = json_u64(block, "remotePort").min(u16::MAX as u64) as u16;
    }
    Ok(p)
}

fn status_json(hub: &Arc<Hub>) -> String {
    let sess = hub.session.borrow().clone();
    let (connected, run_id, wire) = match &sess {
        Some(s) => (true, s.run_id.to_string(), s.link.wire.to_string()),
        None => (false, String::new(), String::new()),
    };
    let proxies: Vec<serde_json::Value> = hub
        .proxies
        .list()
        .iter()
        .map(|p| proxy_json(hub, p))
        .collect();
    serde_json::json!({
        "data": {
            "client_id": hub.cfg.client_id,
            "user": hub.cfg.wire_user(),
            "server": format!("{}:{}", hub.cfg.server_addr, hub.cfg.server_port),
            "connected": connected,
            "run_id": run_id,
            "wire_protocol": wire,
            "proxies": proxies,
            "visitor_count": hub.cfg.visitors.len(),
            // 最近一次失败原因。自启动（隐藏窗口）时这是唯一能看到
            // "为什么列表是空的"的地方。
            "last_error": hub
                .last_error
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
            "store": {
                "enabled": hub.store.is_enabled(),
                "path": hub
                    .store
                    .path()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default(),
                "dynamic": hub.store.dynamic_names(),
            },
            "features": {
                "websocket": hub.cfg.websocket_enable,
                "virtual_net": hub.cfg.virtual_net.is_enabled(),
                "p2p": hub.cfg.p2p_port.is_some(),
            },
        }
    })
    .to_string()
}

fn proxies_json(hub: &Arc<Hub>) -> String {
    let items: Vec<serde_json::Value> = hub
        .proxies
        .list()
        .iter()
        .map(|p| {
            let mut v = proxy_json(hub, p);
            // `dynamic` 改用**代理表自己的来源标记**，
            // 而不是从 store 的名字列表间接推断。
            //
            // 原先写的是 `hub.store.dynamic_names().contains(&p.name)`：
            // store 没配（`[store] path` 留空，默认）时它恒为空 ⇒
            // 界面上"从面板加的代理"也会显示成非动态，用户据此以为删不掉。
            // 现在直接问表里那条记录属于谁 —— 与"面板能不能删它"用的是
            // **同一份事实**，不会再出现界面与实际能力不一致。
            v["dynamic"] = serde_json::Value::Bool(
                hub.proxies.origin_of(&p.name) == Some(crate::registry::ProxyOrigin::Dynamic),
            );
            v
        })
        .collect();
    serde_json::json!({ "data": items }).to_string()
}

fn reg_state_of(hub: &Hub, name: &str) -> Option<RegState> {
    hub.reg_states
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(name)
        .cloned()
}

/// 官方 `WorkingStatus.Err` = 注册 / 运行错误 + `; reload plugin <type>: ...`。
fn combined_proxy_error(hub: &Hub, name: &str, reg: Option<&RegState>) -> String {
    let reg_error = reg.map(|r| r.error.clone()).unwrap_or_default();
    let plugin_error = hub.plugin_reload_error(name).unwrap_or_default();
    match (reg_error.is_empty(), plugin_error.is_empty()) {
        (true, true) => String::new(),
        (true, false) => plugin_error,
        (false, true) => reg_error,
        (false, false) => format!("{reg_error}; {plugin_error}"),
    }
}

/// 官方 `buildProxyStatusResp` 的 `local_addr`：`LocalPort == 0` 时为空
/// （插件代理默认 `127.0.0.1:0`，官方结构里 `LocalPort` 是 0 → 不输出地址）。
fn status_local_addr(p: &ProxyConfig) -> String {
    let addr = p.local_addr.trim();
    if addr.is_empty() {
        return String::new();
    }
    let port = if let Some(rest) = addr.strip_prefix('[') {
        rest.split_once("]:")
            .and_then(|(_, port)| port.parse::<u16>().ok())
    } else {
        addr.rsplit_once(':')
            .and_then(|(_, port)| port.parse::<u16>().ok())
    };
    if port.unwrap_or(0) == 0 {
        String::new()
    } else {
        addr.to_string()
    }
}

/// 官方 `/api/status` 的 `(status, err)` 字段，映射自 NFRP 的注册结果与健康状态：
///
/// | 条件 | 官方 Phase | err |
/// |---|---|---|
/// | 健康检查失败 | `check failed` | `""`（官方失败回调不写 Err） |
/// | 已注册且健康 | `running` | reload 插件错误（若有） |
/// | 未注册且有错（注册被拒 / 插件证书） | `start error` | 合并后的错误 |
/// | 未注册且无错（刚启动 / 重连中） | `wait start` | `""` |
fn official_status_fields(hub: &Hub, p: &ProxyConfig, reg: Option<&RegState>) -> (String, String) {
    let merged_error = combined_proxy_error(hub, &p.name, reg);
    if !hub.health.is_healthy(&p.name) {
        return ("check failed".to_string(), String::new());
    }
    if reg.is_some_and(|r| r.registered) {
        return ("running".to_string(), merged_error);
    }
    if !merged_error.is_empty() {
        return ("start error".to_string(), merged_error);
    }
    ("wait start".to_string(), String::new())
}

/// 官方只在 `Err == ""` 或 `Phase == running` 时输出 `remote_addr`；
/// 对 tcp/udp 还要把 wire 上的 `:port` 补上 `serverAddr`（NFRP 在注册回执
/// 落账时已用 [`crate::session::display_remote_addr`] 补好）。
fn official_remote_addr(status: &str, err: &str, reg: Option<&RegState>) -> String {
    if err.is_empty() || status == "running" {
        reg.map(|r| r.remote_addr.clone()).unwrap_or_default()
    } else {
        String::new()
    }
}

/// 官方 `ProxyStatusResp`（字段名与 JSON tag 完全一致；`source` omitempty）。
fn official_proxy_json(
    hub: &Hub,
    p: &ProxyConfig,
    reg: Option<&RegState>,
    store_names: &HashSet<String>,
) -> serde_json::Value {
    let (status, err) = official_status_fields(hub, p, reg);
    let remote_addr = official_remote_addr(&status, &err, reg);
    let proxy_type = if p.proxy_type.is_empty() {
        "tcp".to_string()
    } else {
        p.proxy_type.clone()
    };
    let mut out = serde_json::Map::new();
    out.insert("name".into(), p.name.clone().into());
    out.insert("type".into(), proxy_type.into());
    out.insert("status".into(), status.into());
    out.insert("err".into(), err.into());
    out.insert("local_addr".into(), status_local_addr(p).into());
    out.insert("plugin".into(), p.plugin.clone().into());
    out.insert("remote_addr".into(), remote_addr.into());
    if store_names.contains(&p.name) {
        out.insert("source".into(), "store".into());
    }
    serde_json::Value::Object(out)
}

/// 官方 `GET /api/status` 的形状：**顶层** `proxyType -> []ProxyStatusResp`。
///
/// 官方 frpc 0.72.1 的 SDK（`GetAllProxyStatus`）直接把响应 unmarshal 成
/// `map[string][]ProxyStatusResp`，所以不能再包 `{"data": ...}`。
/// NFRP 自己的富状态保留在 `GET /api/status?format=nfrp`（以及 `/api/proxies`）。
fn official_status_json(hub: &Arc<Hub>) -> String {
    let store_names: HashSet<String> = hub.store.dynamic_names().into_iter().collect();
    let mut grouped: BTreeMap<String, Vec<serde_json::Value>> = BTreeMap::new();
    for p in hub.proxies.list() {
        let reg = reg_state_of(hub, &p.name);
        let proxy_type = if p.proxy_type.is_empty() {
            "tcp".to_string()
        } else {
            p.proxy_type.clone()
        };
        grouped
            .entry(proxy_type)
            .or_default()
            .push(official_proxy_json(hub, &p, reg.as_ref(), &store_names));
    }
    // 官方 controller 对同类型的多条代理按 name 排序；空类型不输出。
    for items in grouped.values_mut() {
        items.sort_by(|a, b| {
            a.get("name")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("")
                .cmp(
                    b.get("name")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or(""),
                )
        });
    }
    serde_json::to_string(&grouped).unwrap_or_else(|_| "{}".to_string())
}

/// `NFRP` 自有的富状态信封是否被显式请求（`?format=nfrp` / `?envelope=nfrp`）。
/// 与 frps v2 API 的协商参数同名；`native` / `v2` 也认。
fn wants_nfrp_status(query: &str) -> bool {
    let params = http1::parse_query(query);
    let is_native = |v: &str| {
        v.eq_ignore_ascii_case("nfrp")
            || v.eq_ignore_ascii_case("native")
            || v.eq_ignore_ascii_case("v2")
    };
    ["format", "envelope"]
        .iter()
        .any(|key| params.get(*key).is_some_and(|v| is_native(v)))
}

fn proxy_json(hub: &Hub, p: &ProxyConfig) -> serde_json::Value {
    let reg = reg_state_of(hub, &p.name);
    let status_error = combined_proxy_error(hub, &p.name, reg.as_ref());
    let (status, err) = official_status_fields(hub, p, reg.as_ref());
    let remote_addr = official_remote_addr(&status, &err, reg.as_ref());
    let source = if hub.store.dynamic_names().iter().any(|name| name == &p.name) {
        "store"
    } else {
        ""
    };
    serde_json::json!({
        "name": p.name,
        "type": p.proxy_type,
        "local_addr": p.local_addr,
        "remote_port": p.remote_port,
        "custom_domains": p.custom_domains,
        "healthy": hub.health.is_healthy(&p.name),
        // 注册结果。`registered = false && error 空` 表示"还没收到
        // 服务端回应"（注册中 / 控制连接刚断），面板据此区分三种状态。
        "registered": reg.as_ref().map(|r| r.registered).unwrap_or(false),
        "register_error": status_error,
        // ---- 以下字段与官方 `/api/status` 的 ProxyStatusResp 对齐（NFRP 附加）----
        "status": status,
        "err": err,
        "plugin": p.plugin,
        "remote_addr": remote_addr,
        "source": source,
    })
}

fn html_page() -> String {
    r#"<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>FrpX 客户端</title>
<style>
  :root { color-scheme: light; }
  body { margin:0; font:14px/1.6 system-ui,-apple-system,"Segoe UI",sans-serif;
         background:#f6f7f9; color:#1f2328; }
  header { background:#0f6e56; color:#fff; padding:14px 22px; font-size:16px; }
  main { max-width: 1000px; margin: 22px auto; padding: 0 18px; }
  .cards { display:grid; grid-template-columns:repeat(auto-fit,minmax(170px,1fr)); gap:12px; }
  .card { background:#fff; border:1px solid #d8dee4; border-radius:8px; padding:14px 16px; }
  .card .k { font-size:12px; color:#6e7781; }
  .card .v { font-size:18px; font-weight:600; margin-top:4px; word-break:break-all; }
  section { margin-top: 26px; }
  h2 { font-size:15px; margin:0 0 10px; padding-bottom:6px; border-bottom:1px solid #d8dee4; }
  table { width:100%; border-collapse:collapse; background:#fff;
          border:1px solid #d8dee4; border-radius:8px; overflow:hidden; }
  th,td { text-align:left; padding:8px 12px; border-bottom:1px solid #eaeef2; font-size:13px; }
  th { background:#f6f8fa; color:#57606a; font-weight:600; }
  tr:last-child td { border-bottom:none; }
  .empty { color:#6e7781; padding:12px; background:#fff; border:1px dashed #d8dee4; border-radius:8px; }
  .tag { display:inline-block; padding:1px 7px; border-radius:10px; font-size:11px; }
  .on { background:#e1f5ee; color:#0f6e56; }
  .off { background:#f1efe8; color:#5f5e5a; }
  .bad { background:#fcebeb; color:#a32d2d; }
  .notice { margin:12px 0 0; padding:10px 12px; background:#fff4e5; color:#7a4b00;
            border:1px solid #f0c48a; border-radius:8px; font-size:13px;
            white-space:pre-wrap; word-break:break-word; }
  code { background:#eff1f3; padding:1px 5px; border-radius:4px; }
</style>
</head>
<body>
<header>FrpX 客户端管理</header>
<main>
  <div class="cards" id="cards"></div>
  <div id="notice"></div>
  <section>
    <h2>代理</h2>
    <div id="proxies"></div>
  </section>
  <section>
    <h2>接口</h2>
    <div class="empty">
      <code>GET /api/status</code> 官方状态（<code>?format=nfrp</code> NFRP 富状态）·
      <code>GET /api/proxies</code> 代理表 ·
      <code>POST /api/proxies/add</code> 新增（body 是代理的 JSON）·
      <code>POST /api/proxies/remove</code> 移除（body 是代理名）
    </div>
  </section>
</main>
<script>
function esc(s) {
  return String(s == null ? '' : s).replace(/[&<>"]/g, function (c) {
    return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c];
  });
}
function card(k, v) {
  return '<div class="card"><div class="k">' + esc(k) + '</div><div class="v">' + esc(v) + '</div></div>';
}
function refresh() {
  fetch('/api/status?format=nfrp').then(function (r) { return r.json(); }).then(function (res) {
    var d = res.data || {};
    document.getElementById('cards').innerHTML =
      card('连接状态', d.connected ? '已连接' : '未连接') +
      card('服务端', d.server) +
      card('线协议', d.wire_protocol || '-') +
      card('run_id', d.run_id || '-') +
      card('代理数', (d.proxies || []).length) +
      card('Store', d.store && d.store.enabled ? '已启用' : '未启用');
    var err = d.last_error || '';
    document.getElementById('notice').innerHTML =
      err ? '<div class="notice">最近一次会话失败：' + esc(err) + '</div>' : '';
    var rows = (d.proxies || []).map(function (p) {
      var h = p.healthy === false
        ? '<span class="tag bad">不健康</span>'
        : '<span class="tag on">正常</span>';
      var reg = p.register_error
        ? '<span class="tag bad">' + (p.registered ? '插件错误' : '注册失败') +
          '</span><br>' + esc(p.register_error)
        : p.registered
          ? '<span class="tag on">已注册</span>'
          : (d.connected
              ? '<span class="tag off">注册中</span>'
              : '<span class="tag off">未连接</span>');
      return '<tr><td>' + esc(p.name) + '</td><td>' + esc(p.type) + '</td><td>' +
        esc(p.local_addr) + '</td><td>' + esc(p.remote_port || '-') + '</td><td>' +
        esc((p.custom_domains || []).join(', ')) + '</td><td>' + reg + '</td><td>' + h + '</td></tr>';
    }).join('');
    document.getElementById('proxies').innerHTML = rows
      ? '<table><tr><th>名字</th><th>类型</th><th>本地地址</th><th>远程端口</th><th>域名</th><th>注册</th><th>健康</th></tr>' + rows + '</table>'
      : '<div class="empty">配置里没有任何代理（<code>[[proxies]]</code>）。' +
        '在 <code>frpc.toml</code> 里添加后重启 frpc，或用 ' +
        '<code>POST /api/proxies/add</code> 在线新增；' +
        '当前服务端 ' + esc(d.server) + (d.connected ? '（已连接）' : '（未连接）') + '。</div>';
  }).catch(function (e) {
    document.getElementById('cards').innerHTML =
      '<div class="card"><div class="k">错误</div><div class="v">' + esc(e) + '</div></div>';
  });
}
refresh();
setInterval(refresh, 3000);
</script>
</body>
</html>
"#
    .to_string()
}

// ---------------------------------------------------------------------------
// 静态资源（官方 `webServer.assetsDir` 布局）
// ---------------------------------------------------------------------------

fn asset_not_found() -> Decision {
    Decision::text(404, "text/plain; charset=utf-8", "404 page not found\n")
}

/// 官方静态资源路由只注册了 `Methods("GET")`：其它方法（实测含 HEAD）是
/// 405 空 body。
fn asset_method_not_allowed() -> Decision {
    Decision::text(405, "text/plain; charset=utf-8", "")
}

/// 301 跳转：带 `Location`；Go 的 `http.Redirect` 只给 GET 写 HTML body
/// （实测官方 0.72.1：HEAD `/` 只有 Location，POST `/` 也无 body）。
fn asset_redirect(method: &str, location: &str) -> Decision {
    let body = if method == "GET" {
        format!("<a href=\"{location}\">Moved Permanently</a>.\n\n")
    } else {
        String::new()
    };
    Decision::text(301, CT_HTML, body).with_header("Location", location)
}

/// FileServer 的**相对** canonical redirect（`./`、`sub/`）：实测官方只回
/// `301 + Location`，body 恒为空（与 `/` 的 `http.Redirect` 不同）。
fn asset_local_redirect(location: &str) -> Decision {
    Decision::text(301, CT_HTML, "").with_header("Location", location)
}

fn asset_hex_digit(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// 路径段百分号解码：只解 `%XX`，**不**把 `+` 变成空格（那是 query 的规则）。
/// 非法 `%` 序列、NUL、非 UTF-8 一律视为不安全路径（返回 None → 404）。
fn percent_decode_path(raw: &str) -> Option<String> {
    let b = raw.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'%' {
            if i + 2 >= b.len() {
                return None;
            }
            let hi = asset_hex_digit(b[i + 1])?;
            let lo = asset_hex_digit(b[i + 2])?;
            out.push(hi * 16 + lo);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    if out.contains(&0) {
        return None;
    }
    String::from_utf8(out).ok()
}

/// 目录列表 / 301 Location 里的路径段编码（保留 RFC 3986 unreserved）。
fn percent_encode_path_component(s: &str) -> String {
    let mut out = String::new();
    for b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(*b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(*b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn asset_html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

fn asset_content_type(path: &Path) -> &'static str {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match ext.as_str() {
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "application/javascript",
        "json" | "map" => "application/json",
        "txt" | "md" => "text/plain; charset=utf-8",
        "xml" => "text/xml; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        "wasm" => "application/wasm",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "ttf" => "font/ttf",
        "otf" => "font/otf",
        "pdf" => "application/pdf",
        _ => "application/octet-stream",
    }
}

fn serve_asset_file(path: &Path) -> Decision {
    match std::fs::read(path) {
        Ok(body) => Decision::bytes(200, asset_content_type(path), body),
        Err(_) => asset_not_found(),
    }
}

fn asset_directory_listing(dir: &Path) -> Decision {
    let mut entries: Vec<(String, bool)> = match std::fs::read_dir(dir) {
        Ok(rd) => rd
            .filter_map(|e| e.ok())
            .map(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                let is_dir = e.file_type().map(|t| t.is_dir()).unwrap_or(false);
                (name, is_dir)
            })
            .collect(),
        Err(_) => return asset_not_found(),
    };
    entries.sort_by(|a, b| a.0.cmp(&b.0));
    let mut html = String::from(
        "<!doctype html>\n<meta name=\"viewport\" content=\"width=device-width\">\n<pre>\n\
         <a href=\"../\">../</a>\n",
    );
    for (name, is_dir) in entries {
        let suffix = if is_dir { "/" } else { "" };
        let href = format!("{}{}", percent_encode_path_component(&name), suffix);
        let label = asset_html_escape(&format!("{name}{suffix}"));
        html.push_str(&format!("<a href=\"{href}\">{label}</a>\n"));
    }
    html.push_str("</pre>\n");
    Decision::text(200, CT_HTML, html)
}

/// 在 assetsDir 下安全解析一个相对路径并返回响应。
///
/// 安全点：
/// * `%2e%2e` / `..\\` / 混合分隔符都先解码、再按 `/` 与 `\\` 拆段，任何
///   `..` 段直接 404（不允许跳出 assetsDir）；
/// * 解析后 `canonicalize` 并再次确认仍在 assetsDir 根内 —— 挡住符号链接
///   指向目录外；
/// * Windows 下拒绝含 `:` 的段（NTFS 备用数据流）；
/// * 不存在的文件 / 目录 / 非法路径一律官方 404 文案（`404 page not found`）。
async fn serve_asset(hub: &Arc<Hub>, decoded: String) -> Decision {
    if hub.cfg.web_server.assets_dir.trim().is_empty() {
        return serve_asset_decoded(hub, &decoded);
    }
    let hub = Arc::clone(hub);
    tokio::task::spawn_blocking(move || serve_asset_decoded(&hub, &decoded))
        .await
        .unwrap_or_else(|_| asset_not_found())
}

fn serve_asset_decoded(hub: &Hub, decoded: &str) -> Decision {
    let assets_dir = hub.cfg.web_server.assets_dir.trim();
    let is_dir_url = decoded.is_empty() || decoded.ends_with('/');
    let mut comps: Vec<&str> = Vec::new();
    for comp in decoded.split('/') {
        match comp {
            "" | "." => {}
            ".." => return asset_not_found(),
            other => {
                if cfg!(windows) && other.contains(':') {
                    return asset_not_found();
                }
                comps.push(other);
            }
        }
    }
    if assets_dir.is_empty() {
        // 未配 assetsDir：内嵌的 NFRP 页面仍在 `/static/`；其它静态路径 404。
        if comps.is_empty() && is_dir_url {
            return Decision::text(200, CT_HTML, html_page());
        }
        return asset_not_found();
    }
    let root = match std::fs::canonicalize(assets_dir) {
        Ok(root) => root,
        Err(_) => return asset_not_found(),
    };
    let mut candidate = root.clone();
    for comp in &comps {
        candidate.push(comp);
    }
    let resolved = match std::fs::canonicalize(&candidate) {
        Ok(path) => path,
        Err(_) => return asset_not_found(),
    };
    if !resolved.starts_with(&root) {
        return asset_not_found();
    }
    let meta = match std::fs::metadata(&resolved) {
        Ok(meta) => meta,
        Err(_) => return asset_not_found(),
    };
    if meta.is_dir() {
        if !is_dir_url {
            let mut location =
                percent_encode_path_component(comps.last().copied().unwrap_or_default());
            location.push('/');
            return asset_local_redirect(&location);
        }
        let index = resolved.join("index.html");
        if let Ok(index_canon) = std::fs::canonicalize(&index) {
            if index_canon.starts_with(&root) && index_canon.is_file() {
                return serve_asset_file(&index_canon);
            }
        }
        return asset_directory_listing(&resolved);
    }
    if is_dir_url {
        return asset_not_found();
    }
    serve_asset_file(&resolved)
}

/// 官方 `webServer` 的 `/`、`/static/*`、`/favicon.ico`（鉴权之后调用）。
///
/// 返回 `None` 表示不是这些路径，继续走 API 路由。
async fn asset_decision(hub: &Arc<Hub>, method: &str, path: &str) -> Option<Decision> {
    if path == "/" {
        return Some(asset_redirect(method, "/static/"));
    }
    if path == "/index.html" {
        return Some(asset_not_found());
    }
    if path == "/static" {
        return Some(asset_not_found());
    }
    if path == "/favicon.ico" {
        if method != "GET" {
            return Some(asset_method_not_allowed());
        }
        return Some(serve_asset(hub, "favicon.ico".to_owned()).await);
    }
    let raw = path.strip_prefix("/static/")?;
    let decoded = match percent_decode_path(raw) {
        Some(d) => d,
        None => return Some(asset_not_found()),
    };
    if method != "GET" {
        return Some(asset_method_not_allowed());
    }
    // 官方 FileServer 对 `.../index.html` 的 canonical redirect 是 301 `./`。
    let rel = decoded.replace('\\', "/");
    if rel == "index.html" || rel.ends_with("/index.html") {
        return Some(asset_local_redirect("./"));
    }
    Some(serve_asset(hub, rel).await)
}

#[cfg(test)]
mod tests {
    use super::*;

    use nfrp_common::frp::msg::NewProxyResp;

    /// 与 `session::tests::TEST_WAIT` 同口径：等假服务端事件 / 任务收尾的
    /// 测试自检上限（不是生产死线）。`cargo test --workspace` 并行满载时
    /// 异步任务可能十几秒才被调度到，旧的 10s 上限会产生「重跑即过」的假失败。
    const TEST_WAIT: Duration = Duration::from_secs(60);

    /// 造一对连起来的控制连接：`(被测端, 假服务端)`。
    fn frp_pair() -> (FrpConn, FrpConn) {
        let (a, b) = tokio::io::duplex(64 * 1024);
        (
            FrpConn::new(Box::pin(a), nfrp_common::frp::WireVersion::V1),
            FrpConn::new(Box::pin(b), nfrp_common::frp::WireVersion::V1),
        )
    }

    /// `handle_request_inner` 现在需要会话账本等上下文；单测里按“主循环不在
    /// 注册窗口、没有 hub”的最简状态构造。
    fn request_ctx<'a>(
        attempts: &'a mut ProxyAttempts,
        last_health: &'a mut health::HealthSnapshot,
        panel: &'a mut PanelAddState,
    ) -> RequestContext<'a> {
        RequestContext {
            attempts,
            last_health,
            panel,
            hub: None,
            server_cmd: false,
        }
    }

    fn hub_with_timeout(
        cfg: Arc<ClientConfig>,
        proxies: ProxyTable,
        timeout: Duration,
    ) -> Arc<Hub> {
        let store = Arc::new(Store::from_config(&cfg).expect("默认配置不落盘"));
        let health = health::Monitor::start(&cfg);
        let (_tx, rx) = tokio::sync::watch::channel::<Option<Arc<ClientSession>>>(None);
        Hub::with_request_timeout(cfg, proxies, store, health, rx, timeout)
    }

    fn hub_with(proxies: ProxyTable) -> Arc<Hub> {
        hub_with_cfg(proxies, ClientConfig::default())
    }

    fn hub_with_cfg(proxies: ProxyTable, cfg: ClientConfig) -> Arc<Hub> {
        let cfg = Arc::new(cfg);
        let store = Arc::new(Store::from_config(&cfg).expect("默认配置不落盘"));
        let health = health::Monitor::start(&cfg);
        let (_tx, rx) = tokio::sync::watch::channel::<Option<Arc<ClientSession>>>(None);
        Hub::new(cfg, proxies, store, health, rx)
    }

    fn req(raw: &str) -> http1::Request {
        http1::parse_str(raw)
    }

    /// route 的三元组响应：`(状态码, content-type, body)`。
    type Resp = (u16, &'static str, String);

    fn body_of(r: &Resp) -> serde_json::Value {
        serde_json::from_str(&r.2).expect("响应必须是合法 JSON")
    }

    fn proxy(name: &str) -> ProxyConfig {
        ProxyConfig {
            name: name.into(),
            proxy_type: "tcp".into(),
            local_addr: "127.0.0.1:80".into(),
            remote_port: 7000,
            ..Default::default()
        }
    }

    /// 真实起一个监听 socket，完整跑 `handle`，并读回响应。
    ///
    /// 用真 socket 而不是 duplex：`handle` 的响应是往它自己那条连接写的，
    /// 只有真实连接才能把两个方向都拿到。
    ///
    /// **不要在读完响应之前
    /// `shutdown()` 写方向**。
    ///
    /// # 现象
    ///
    /// 云端（Linux）上这几个测试红了，而本机（Windows）一直绿：
    ///
    /// ```text
    /// test web::tests::读请求不需要防伪头 ... FAILED
    /// 读接口不该被挡，实际：                    ← 响应体**完全空白**
    /// finished in 5.00s                         ← 正好 = 3s + 2s 两个超时之和
    /// ```
    ///
    /// 串行跑（`--test-threads=1`）也红，**不是并发竞争**。
    ///
    /// # 根因（已用最小实验在云端证实）
    ///
    /// 把本函数的时序照抄进一个独立小工程（`tmp/experiments/shutdown_semantics`），
    /// 在两种平台上跑五个变体：
    ///
    /// | 变体 | Windows | **Linux** |
    /// |---|---|---|
    /// | **A 照抄原写法**（write → shutdown → read） | ✅ 40B | ❌ **0B** |
    /// | B 不 shutdown（write → read） | ✅ 40B | ✅ **40B** |
    /// | C shutdown + yield 后再读 | ✅ 40B | ❌ **0B** |
    /// | D shutdown + **服务端优雅收尾** | ✅ 40B | ✅ **40B** |
    /// | E 不 shutdown + 服务端优雅收尾 | ✅ 40B | ✅ 40B |
    ///
    /// ⇒ **A 和 C 都失败、B 成功** ⇒ 罪魁是**客户端 `shutdown()`**；
    ///   **D 成功**（同样 shutdown，但服务端先把响应 flush + shutdown 再 drop）
    ///   ⇒ 服务端"写完直接 drop"是第二个促成因素。
    ///
    /// 机制：客户端半关写方向后，服务端回包并 `drop` 连接；
    /// Linux 在 close 时若发送缓冲还有未确认数据 / 接收端已半关，
    /// 会发 **RST** ⇒ 客户端内核**丢弃已排队但未读取的响应**。
    /// Windows 的 TCP 栈在这条路径上不这样处理，所以本机永远测不出来。
    ///
    /// # 修法
    ///
    /// 走 **B 变体**：写完**不** shutdown，直接读到 EOF。
    /// `handle` 自己会按 `Content-Length` 写完并关闭，客户端自然读到 EOF。
    /// 这既修掉了平台差异，也更贴近真实浏览器的行为（浏览器不会在半路半关）。
    /// 直接在同一进程里跑一次判定，**不碰 socket**。
    ///
    /// 原先是 `handle_over_socket` ——
    /// 开真 `TcpListener`、`tokio::spawn` 服务端、客户端再 `connect` 过去。
    ///
    /// 那个写法**自己造了一个竞态**：云端 Linux 实测（时间线插桩）
    /// `accept()` 有时**永不返回**（`TL S2 accept 返回` 缺失），
    /// 于是用到它的 4 个测试必然失败、每个卡满 5 秒；Windows 上却全绿。
    ///
    /// 官方 frp 测 HTTP 处理器时**不开 socket**：
    /// `tmp/frp-0.71.0/server/http/controller_v2_test.go`
    /// ```go
    /// resp := httptest.NewRecorder()
    /// handler.ServeHTTP(resp, req)
    /// ```
    /// 本函数与它同构：解析请求 → 调 `decide()` → 把结果拼成 HTTP 响应文本。
    async fn decide_over_raw_binding(
        hub: Arc<Hub>,
        raw: &str,
        scheme: &'static str,
        loopback_only: bool,
    ) -> String {
        let req = http1::parse(raw.as_bytes());
        let peer: SocketAddr = "127.0.0.1:54321".parse().unwrap();
        let d = decide(
            &hub,
            &req,
            peer,
            PanelBinding {
                scheme,
                loopback_only,
            },
        )
        .await;
        let mut out = format!(
            "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
            d.code,
            http1::reason(d.code),
            d.ctype,
            d.body.len()
        );
        for (k, v) in d.response_headers(false) {
            out.push_str(&format!("{k}: {v}\r\n"));
        }
        out.push_str("\r\n");
        out.push_str(&String::from_utf8_lossy(&d.body));
        out
    }

    /// 默认按“明文、监听 127.0.0.1”的回环面板跑决定逻辑（生产默认形态）。
    async fn decide_over_raw(hub: Arc<Hub>, raw: &str) -> String {
        decide_over_raw_binding(hub, raw, "http", true).await
    }
    #[test]
    fn 代理名两种写法都收() {
        assert_eq!(proxy_name_of("  web  ").unwrap(), "web");
        assert_eq!(proxy_name_of(r#"{"name":"web"}"#).unwrap(), "web");
        assert!(proxy_name_of("").is_err());
        assert!(proxy_name_of("   ").is_err());
        assert!(proxy_name_of(r#"{"nope":1}"#).is_err(), "缺 name 要报错");
        assert!(proxy_name_of("{不是 JSON").is_err());
    }

    /// `0.0.0.0` **不是**回环 —— 它恰恰是需要拦下的那一种。
    ///
    /// 注意 `localhost` 在新口径下也**不算回环**：它解析到哪个地址取决于
    /// 本机 hosts 与 DNS，解析到非回环地址时就是一个对外端口，不能靠名字赌。
    /// 所以配 `addr = "localhost"` 且不配密码同样会被拒绝启动。
    #[test]
    fn 回环地址识别() {
        assert!(is_loopback_addr("127.0.0.1"));
        assert!(is_loopback_addr("127.0.0.2"), "整个 127/8 都是回环");
        assert!(is_loopback_addr("::1"));
        // IPv4-mapped 回环（双栈 listener 的实际形态）也要认。
        assert!(is_loopback_addr("::ffff:127.0.0.1"));
        assert!(is_loopback_addr("[::ffff:127.0.0.1]"));
        assert!(!is_loopback_addr("0.0.0.0"));
        assert!(!is_loopback_addr("192.168.1.5"));
        assert!(!is_loopback_addr("::ffff:192.168.1.5"));
        assert!(!is_loopback_addr("localhost"), "名字解析结果不可控");
        assert!(!is_loopback_addr(""));
    }

    /// 监听器实际绑定的地址判回环时，`::ffff:127.0.0.1` 必须等同 `127.0.0.1`：
    /// 否则 `loopback_only=false` 会跳过回环 Host 闸门（DNS rebinding 防线）。
    #[test]
    fn 监听器回环判定认_ipv4_mapped() {
        let mapped: SocketAddr = "[::ffff:127.0.0.1]:7400".parse().unwrap();
        let loopback_v6: SocketAddr = "[::1]:7400".parse().unwrap();
        let wildcard: SocketAddr = "0.0.0.0:7400".parse().unwrap();
        assert!(listener_loopback_only(Some(mapped), ""));
        assert!(listener_loopback_only(Some(loopback_v6), ""));
        assert!(!listener_loopback_only(Some(wildcard), ""));
        assert!(listener_loopback_only(None, "::ffff:127.0.0.1"));
        assert!(!listener_loopback_only(None, "0.0.0.0"));
    }

    /// Origin 校验：只认本机明文来源。
    #[test]
    fn origin_只认本机来源() {
        assert!(origin_is_local("http://127.0.0.1:7400"));
        assert!(origin_is_local("http://127.0.0.1"));
        assert!(origin_is_local("http://localhost:7400"));
        assert!(origin_is_local("http://[::1]:7400"));

        // 跨站来源一律拒
        assert!(!origin_is_local("http://evil.com"));
        assert!(!origin_is_local("https://evil.com"));
        assert!(!origin_is_local("http://evil.com/127.0.0.1"));
        assert!(!origin_is_local("null"), "沙箱 iframe 会发 Origin: null");
        assert!(!origin_is_local(""));
        // https 来源不可能是这个明文界面
        assert!(!origin_is_local("https://127.0.0.1"));
    }

    /// Round 25 finding：回环监听的客户端面板只认本机 Host，且 Origin 必须与
    /// Host + 监听器 scheme 同源（与 server `loopback_host_gate` 同口径）。
    #[test]
    fn 回环_host_闸门只接受本机_host_与同源_origin() {
        let ok = req("GET /api/status HTTP/1.1\r\nHost: localhost:7400\r\n\r\n");
        assert!(loopback_host_gate(&ok, "http", true).is_ok());

        // 缺 Host → 400；重复且不一致 → 403。
        assert_eq!(
            loopback_host_gate(&req("GET /api/status HTTP/1.1\r\n\r\n"), "http", true)
                .unwrap_err()
                .0,
            400
        );
        let dup_ok = req("GET /api/status HTTP/1.1\r\nHost: localhost\r\nHost: LOCALHOST\r\n\r\n");
        assert!(loopback_host_gate(&dup_ok, "http", true).is_ok());
        let dup_evil =
            req("GET /api/status HTTP/1.1\r\nHost: localhost\r\nHost: evil.example\r\n\r\n");
        assert_eq!(
            loopback_host_gate(&dup_evil, "http", true).unwrap_err().0,
            403
        );

        // localhost / 回环 IP（含 IPv6 方括号）及末尾根点都接受。
        for host in [
            "localhost",
            "LOCALHOST:7400",
            "localhost.",
            "127.0.0.1",
            "127.0.0.2:7400",
            "[::1]",
            "[::1]:7400",
            "[::ffff:127.0.0.1]",
            "[::ffff:127.0.0.1]:7400",
        ] {
            let r = req(&format!("GET /api/status HTTP/1.1\r\nHost: {host}\r\n\r\n"));
            assert!(
                loopback_host_gate(&r, "http", true).is_ok(),
                "应接受 Host {host}"
            );
        }
        // 任意外部名字 / 伪装成回环的外部名字 / 畸形值都拒绝。
        for host in [
            "evil.example",
            "evil.example:7400",
            "localhost.evil.example",
            "127.0.0.1.evil.example",
            "127.0.0.1:7400, evil",
            "localhost:notaport",
            "[::1",
            "::1:7400",
            "10.0.0.1:7400",
        ] {
            let r = req(&format!("GET /api/status HTTP/1.1\r\nHost: {host}\r\n\r\n"));
            assert_eq!(
                loopback_host_gate(&r, "http", true).unwrap_err().0,
                403,
                "应拒绝 Host {host}"
            );
        }

        // Origin 必须与 Host + scheme 同源（端口缺省按 scheme 默认端口）。
        let same = req("GET /api/config HTTP/1.1\r\nHost: localhost:7400\r\n\
             Origin: http://localhost:7400\r\n\r\n");
        assert!(loopback_host_gate(&same, "http", true).is_ok());
        let v6 = req("GET /api/config HTTP/1.1\r\nHost: [::1]:7400\r\n\
             Origin: http://[::1]:7400\r\n\r\n");
        assert!(loopback_host_gate(&v6, "http", true).is_ok());
        let v6_mapped = req(
            "GET /api/config HTTP/1.1\r\nHost: [::ffff:127.0.0.1]:7400\r\n\
             Origin: http://[::ffff:127.0.0.1]:7400\r\n\r\n",
        );
        assert!(loopback_host_gate(&v6_mapped, "http", true).is_ok());
        let tls = req("GET /api/config HTTP/1.1\r\nHost: localhost:7400\r\n\
             Origin: https://localhost:7400\r\n\r\n");
        assert!(loopback_host_gate(&tls, "https", true).is_ok());
        assert!(loopback_host_gate(&tls, "http", true).is_err());
        for origin in [
            "http://evil.example:7400",
            "http://localhost:7401",
            "http://127.0.0.1:7400",
            "https://localhost:7400",
            "null",
        ] {
            let r = req(&format!(
                "GET /api/config HTTP/1.1\r\nHost: localhost:7400\r\n\
                 Origin: {origin}\r\n\r\n"
            ));
            assert_eq!(
                loopback_host_gate(&r, "http", true).unwrap_err().0,
                403,
                "应拒绝 Origin {origin}"
            );
        }
        // 多条 Origin 中只要有一条不同源就拒绝。
        let multi = req("GET /api/config HTTP/1.1\r\nHost: localhost:7400\r\n\
             Origin: http://localhost:7400\r\n\
             Origin: http://evil.example:7400\r\n\r\n");
        assert_eq!(loopback_host_gate(&multi, "http", true).unwrap_err().0, 403);
        // 非回环监听不启用该闸门：自定义域名 / 反代 Host 保持可用。
        let arbitrary = req("GET /api/status HTTP/1.1\r\nHost: panel.example:7400\r\n\r\n");
        assert!(loopback_host_gate(&arbitrary, "http", false).is_ok());
    }

    /// Round 25 finding：Host 闸门必须在健康检查、Basic Auth 与路由之前，
    /// 否则 DNS rebinding 的 `GET /api/config` 仍能读到 token / 密码。
    #[tokio::test]
    async fn 回环_host_闸门先于健康检查鉴权与路由() {
        let hub = hub_with(ProxyTable::from_iter([proxy("web")]));
        let resp = decide_over_raw(
            hub.clone(),
            "GET /api/config HTTP/1.1\r\nHost: evil.example:7400\r\n\r\n",
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 403"),
            "rebinding Host 必须被拒：{resp}"
        );
        assert!(resp.contains("DNS rebinding"), "{resp}");
        assert!(!resp.contains("auth.token"), "被拒时不能回配置内容：{resp}");

        // 所有方法都过闸门，不只是写接口；healthz 也排在闸门之后。
        for raw in [
            "GET /api/status HTTP/1.1\r\nHost: evil.example:7400\r\n\r\n",
            "GET /api/proxies HTTP/1.1\r\nHost: evil.example:7400\r\n\r\n",
            "GET /api/healthz HTTP/1.1\r\nHost: evil.example:7400\r\n\r\n",
            "POST /api/proxies/add HTTP/1.1\r\nHost: evil.example:7400\r\n\
             X-Nfrp-Client: 1\r\nContent-Length: 2\r\n\r\n{}",
        ] {
            let resp = decide_over_raw(hub.clone(), raw).await;
            assert!(
                resp.starts_with("HTTP/1.1 403"),
                "Host 闸门应对所有方法生效：{raw} -> {resp}"
            );
        }

        // 缺 Host → 400；重复不一致 → 403。
        let resp = decide_over_raw(hub.clone(), "GET /api/status HTTP/1.1\r\n\r\n").await;
        assert!(resp.starts_with("HTTP/1.1 400"), "{resp}");
        let resp = decide_over_raw(
            hub.clone(),
            "GET /api/status HTTP/1.1\r\nHost: localhost\r\nHost: evil.example\r\n\r\n",
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 403"), "{resp}");

        // 本机 Host 才放行；跨站 Origin 即便 Host 是本机也被拒。
        for host in [
            "localhost",
            "localhost.",
            "127.0.0.1",
            "127.0.0.2:7400",
            "[::1]:7400",
        ] {
            let resp = decide_over_raw(
                hub.clone(),
                &format!("GET /api/status HTTP/1.1\r\nHost: {host}\r\n\r\n"),
            )
            .await;
            assert!(
                resp.starts_with("HTTP/1.1 200"),
                "Host {host} 应放行：{resp}"
            );
        }
        let resp = decide_over_raw(
            hub.clone(),
            "GET /api/config HTTP/1.1\r\nHost: localhost:7400\r\n\
             Origin: http://evil.example:7400\r\n\r\n",
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 403"),
            "Host 本机但 Origin 跨站也要拒：{resp}"
        );

        // 闸门在 Basic Auth 之前：配了凭据、不带 Authorization，坏 Host 仍是
        // 403（不是 401），而合法 Host 上仍是 401 + challenge。
        let mut c = ClientConfig::default();
        c.web_server.user = "admin".into();
        c.web_server.password = "pw".into();
        let auth_hub = hub_with_cfg(ProxyTable::default(), c);
        let resp = decide_over_raw(
            auth_hub.clone(),
            "GET /api/status HTTP/1.1\r\nHost: evil.example:7400\r\n\r\n",
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 403"), "{resp}");
        assert!(
            !resp.to_ascii_lowercase().contains("www-authenticate"),
            "Host 闸门失败不应进到 401：{resp}"
        );
        let resp = decide_over_raw(
            auth_hub.clone(),
            "GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 401"), "{resp}");
        assert!(
            resp.to_ascii_lowercase().contains("www-authenticate"),
            "{resp}"
        );
        let resp = decide_over_raw(
            auth_hub.clone(),
            "GET /api/healthz HTTP/1.1\r\nHost: evil.example:7400\r\n\r\n",
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 403"),
            "healthz 不能绕过 Host 闸门：{resp}"
        );
        let resp = decide_over_raw(
            auth_hub.clone(),
            "GET /api/healthz HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200"), "healthz 仍免鉴权：{resp}");

        // 显式对外监听（非回环）：自定义 Host 仍允许，不套回环闸门。
        let resp = decide_over_raw_binding(
            hub.clone(),
            "GET /api/status HTTP/1.1\r\nHost: panel.example:7400\r\n\r\n",
            "http",
            false,
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 200"),
            "显式对外监听应允许自定义 Host：{resp}"
        );
    }

    /// Round 25 finding：`GET /api/reload` 是状态变更 GET，跨站来源必须被拒，
    /// 不能靠一张图片 / 顶层导航就触发配置重载；无浏览器头的 CLI 仍兼容。
    #[tokio::test]
    async fn get_reload_校验_origin_referer_与_fetch_metadata() {
        let hub = hub_with(ProxyTable::default());
        let resp = decide_over_raw(
            hub.clone(),
            "GET /api/reload HTTP/1.1\r\nHost: localhost:7400\r\n\
             Origin: http://evil.example:7400\r\n\r\n",
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 403"),
            "跨站 Origin 不能触发 reload：{resp}"
        );
        let resp = decide_over_raw(
            hub.clone(),
            "GET /api/reload HTTP/1.1\r\nHost: localhost:7400\r\n\
             Sec-Fetch-Site: cross-site\r\n\r\n",
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 403"),
            "跨站顶层导航 / 图片不能触发 reload：{resp}"
        );
        assert!(resp.contains("Sec-Fetch-Site"), "{resp}");
        let resp = decide_over_raw(
            hub.clone(),
            "GET /api/reload HTTP/1.1\r\nHost: localhost:7400\r\n\
             Referer: http://evil.example/page\r\n\r\n",
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 403"),
            "外站 Referer 不能触发 reload：{resp}"
        );

        // 非回环监听也保护：Origin / Sec-Fetch-Site 校验不依赖 Host 闸门。
        let resp = decide_over_raw_binding(
            hub.clone(),
            "GET /api/reload HTTP/1.1\r\nHost: panel.example:7400\r\n\
             Origin: http://evil.example:7400\r\n\r\n",
            "http",
            false,
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 403"), "{resp}");
        assert!(resp.contains("状态变更 GET"), "{resp}");
        let resp = decide_over_raw_binding(
            hub.clone(),
            "GET /api/reload HTTP/1.1\r\nHost: panel.example:7400\r\n\
             Sec-Fetch-Site: cross-site\r\n\r\n",
            "http",
            false,
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 403"), "{resp}");

        // 纯校验：同源 / 同源导航 / 无浏览器头的 CLI 放行；跨站与错端口拒绝。
        let check = |raw: &str, scheme: &str| reload_source_check(&req(raw), scheme);
        assert!(check(
            "GET /api/reload HTTP/1.1\r\nHost: localhost:7400\r\n\
             Origin: http://localhost:7400\r\n\r\n",
            "http"
        )
        .is_ok());
        assert!(check(
            "GET /api/reload HTTP/1.1\r\nHost: localhost:7400\r\n\
             Sec-Fetch-Site: same-origin\r\nReferer: http://localhost:7400/\r\n\r\n",
            "http"
        )
        .is_ok());
        assert!(
            check(
                "GET /api/reload HTTP/1.1\r\nHost: localhost:7400\r\n\r\n",
                "http"
            )
            .is_ok(),
            "nfrp-client reload / 官方 SDK 不带 Origin，必须继续可用"
        );
        assert!(check(
            "GET /api/reload HTTP/1.1\r\nHost: localhost:7400\r\n\
             Origin: https://localhost:7400\r\n\r\n",
            "https"
        )
        .is_ok());
        assert!(check(
            "GET /api/reload HTTP/1.1\r\nHost: localhost:7400\r\n\
             Origin: http://localhost:7400\r\n\r\n",
            "https"
        )
        .is_err());
        assert!(check(
            "GET /api/reload HTTP/1.1\r\nHost: localhost:7400\r\n\
             Sec-Fetch-Site: same-site\r\n\r\n",
            "http"
        )
        .is_err());
        assert!(check(
            "GET /api/reload HTTP/1.1\r\nHost: localhost:7400\r\n\
             Referer: http://evil.example/page\r\n\r\n",
            "http"
        )
        .is_err());
    }

    /// 写操作判定：GET/HEAD 不算写，不该被防伪头挡住。
    #[test]
    fn 写方法判定() {
        assert!(is_write_method("POST"));
        assert!(is_write_method("DELETE"));
        assert!(!is_write_method("GET"));
        assert!(!is_write_method("HEAD"));
    }

    /// 回归测试：跨站来源的写请求必须被拒。
    ///
    /// 原先只看 Basic Auth（`user` 留空时连那层都没有）⇒ 恶意网页可以
    /// 盲打 `POST /api/stop` 把客户端关掉，或用 DNS rebinding 伪装成
    /// `http://evil.com` 增删隧道。
    #[tokio::test]
    async fn 跨站来源的写请求被拒绝() {
        let hub = hub_with(ProxyTable::default());
        let resp = decide_over_raw(
            hub,
            "POST /api/proxies/add HTTP/1.1\r\nHost: localhost\r\n\
             Origin: http://evil.com\r\nX-Nfrp-Client: 1\r\n\
             Content-Length: 2\r\n\r\n{}",
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 403"),
            "跨站 Origin 必须 403，实际：{resp}"
        );
    }

    /// 浏览器来源的写请求缺防伪头必须被拒。
    ///
    /// 自定义头会触发 CORS 预检，而本界面不回应预检 ⇒ 网页根本发不出带
    /// 这个头的跨站请求；反过来说，没有浏览器元数据的 CLI / 官方 SDK 可以
    /// 不带它（见下一个测试）。
    #[tokio::test]
    async fn 浏览器来源写请求缺防伪头被拒绝() {
        let hub = hub_with(ProxyTable::default());
        for raw in [
            "POST /api/proxies/add HTTP/1.1\r\nHost: localhost\r\n\
             Origin: http://localhost\r\nContent-Length: 2\r\n\r\n{}",
            "POST /api/proxies/add HTTP/1.1\r\nHost: localhost\r\n\
             Referer: http://localhost/\r\nContent-Length: 2\r\n\r\n{}",
            "POST /api/proxies/add HTTP/1.1\r\nHost: localhost\r\n\
             Sec-Fetch-Site: same-origin\r\nContent-Length: 2\r\n\r\n{}",
        ] {
            let resp = decide_over_raw(hub.clone(), raw).await;
            assert!(
                resp.starts_with("HTTP/1.1 403"),
                "浏览器来源缺防伪头必须 403：{raw} -> {resp}"
            );
            assert!(resp.contains("x-nfrp-client"), "错误里要点名该头：{resp}");
        }
    }

    /// 官方 frpc 0.72.1 的 SDK（`status` / `reload` / `stop`）只带 Basic Auth，
    /// 不带 `X-Nfrp-Client`，也没有 Origin/Referer/Sec-Fetch-Site：
    /// 与 frps 面板同口径，这类非浏览器写请求必须放行（否则官方 `frpc stop`
    /// 永远 403）。
    #[tokio::test]
    async fn 官方_sdk_风格写请求无需自定义头() {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        let mut c = ClientConfig::default();
        c.web_server.user = "u".into();
        c.web_server.password = "p".into();
        let hub = hub_with_cfg(ProxyTable::default(), c);
        let cred = STANDARD.encode("u:p");

        // 无自定义头、无浏览器元数据 → 过了 CSRF，进入业务（空 body → 400）。
        let resp = decide_over_raw(
            hub.clone(),
            &format!(
                "POST /api/proxies/add HTTP/1.1\r\nHost: localhost\r\n\
                 Authorization: Basic {cred}\r\nContent-Length: 2\r\n\r\n{{}}"
            ),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 400"),
            "非浏览器写请求不该被 CSRF 挡：{resp}"
        );

        // 官方 `frpc stop` 的形状：POST /api/stop + Basic Auth + 无 body / 自定义头。
        let mut stop_rx = hub.stop_receiver();
        assert!(!*stop_rx.borrow());
        let resp = decide_over_raw(
            hub.clone(),
            &format!(
                "POST /api/stop HTTP/1.1\r\nHost: localhost\r\n\
                 Authorization: Basic {cred}\r\nContent-Length: 0\r\n\r\n"
            ),
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 200"),
            "官方 frpc stop 必须能停客户端：{resp}"
        );
        assert!(*stop_rx.borrow_and_update(), "stop 信号应已触发");

        // 同源浏览器带合法的自定义头照常放行；重复头 / HTTP.sys 合并的
        // `1, 1` 也接受（逐个令牌校验）。
        for csrf in [
            "X-Nfrp-Client: 1\r\n",
            "X-Nfrp-Client: 1\r\nX-Nfrp-Client: 1\r\n",
            "X-Nfrp-Client: 1, 1\r\n",
        ] {
            let resp = decide_over_raw(
                hub.clone(),
                &format!(
                    "POST /api/proxies/add HTTP/1.1\r\nHost: localhost\r\n\
                     Authorization: Basic {cred}\r\nOrigin: http://localhost\r\n\
                     {csrf}Content-Length: 2\r\n\r\n{{}}"
                ),
            )
            .await;
            assert!(
                resp.starts_with("HTTP/1.1 400"),
                "同源 + 合法 CSRF 应进业务：{csrf:?} -> {resp}"
            );
        }
        // 取值不是 1 → 403（哪怕同源）。
        let resp = decide_over_raw(
            hub.clone(),
            &format!(
                "POST /api/proxies/add HTTP/1.1\r\nHost: localhost\r\n\
                 Authorization: Basic {cred}\r\nOrigin: http://localhost\r\n\
                 X-Nfrp-Client: 0\r\nContent-Length: 2\r\n\r\n{{}}"
            ),
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 403"), "{resp}");
        assert!(resp.contains("取值必须是 1"), "{resp}");
    }

    /// 浏览器元数据存在时，跨站 `Sec-Fetch-Site` 即使带了自定义头也拒；逐令牌
    /// 检查（兼容逗号合并）。
    #[tokio::test]
    async fn 写请求拒绝_cross_site_fetch_metadata() {
        let hub = hub_with(ProxyTable::default());
        let resp = decide_over_raw(
            hub,
            "POST /api/stop HTTP/1.1\r\nHost: localhost\r\n\
             Sec-Fetch-Site: same-origin, cross-site\r\nX-Nfrp-Client: 1\r\n\
             Content-Length: 0\r\n\r\n",
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 403"), "{resp}");
        assert!(resp.contains("跨站"), "{resp}");
    }

    /// 带了防伪头 + 无 Origin（命令行场景）应当放行到业务逻辑。
    #[tokio::test]
    async fn 带防伪头的写请求能通过_csrf_检查() {
        let hub = hub_with(ProxyTable::default());
        let resp = decide_over_raw(
            hub,
            "POST /api/proxies/add HTTP/1.1\r\nHost: localhost\r\n\
             X-Nfrp-Client: 1\r\nContent-Length: 2\r\n\r\n{}",
        )
        .await;
        assert!(
            !resp.starts_with("HTTP/1.1 403"),
            "带了防伪头就不该被 CSRF 挡住，实际：{resp}"
        );
        // 空 JSON 会被业务层拒（缺 name），那是 400 不是 403
        assert!(resp.starts_with("HTTP/1.1 400"), "实际：{resp}");
    }

    /// 读操作不受 CSRF 检查影响（没有副作用）；默认 `/api/status` 是官方形状。
    #[tokio::test]
    async fn 读请求不需要防伪头() {
        let hub = hub_with(ProxyTable::from_iter([proxy("web")]));
        let resp =
            decide_over_raw(hub, "GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert!(
            resp.starts_with("HTTP/1.1 200"),
            "读接口不该被挡，实际：{resp}"
        );
        assert!(resp.contains("\"status\":\"wait start\""), "{resp}");
        assert!(
            !resp.contains("\"connected\""),
            "默认应为官方顶层 map：{resp}"
        );
    }

    /// 官方 `frpc status` SDK 的形状：顶层 `proxyType -> []ProxyStatusResp`。
    #[tokio::test]
    async fn 状态接口默认返回官方形状() {
        let hub = hub_with(ProxyTable::from_iter([
            proxy("zeta"),
            proxy("alpha"),
            ProxyConfig {
                name: "site".into(),
                proxy_type: "http".into(),
                custom_domains: vec!["a.example.com".into()],
                ..Default::default()
            },
        ]));
        hub.note_proxy_ok_with_remote("alpha", "127.0.0.1:7000");
        hub.note_proxy_ok_with_remote("site", "a.example.com");
        hub.note_plugin_reload_error("site", "reload plugin https2http: bad PEM");
        hub.note_proxy_err("zeta", "remote port 8080 not allowed");

        let r = route(
            &hub,
            "GET",
            "/api/status",
            &req("GET /api/status HTTP/1.1\r\n\r\n"),
        )
        .await;
        assert_eq!(r.0, 200);
        let v = body_of(&r);
        assert!(v.get("data").is_none(), "官方形状没有 data 信封：{v}");

        let tcp = v["tcp"].as_array().expect("tcp 必须是数组");
        let names: Vec<&str> = tcp.iter().map(|p| p["name"].as_str().unwrap()).collect();
        assert_eq!(names, vec!["alpha", "zeta"], "同类型按 name 排序");
        assert_eq!(tcp[0]["type"], "tcp");
        assert_eq!(tcp[0]["status"], "running");
        assert_eq!(tcp[0]["err"], "");
        assert_eq!(tcp[0]["local_addr"], "127.0.0.1:80");
        assert_eq!(tcp[0]["plugin"], "");
        assert_eq!(tcp[0]["remote_addr"], "127.0.0.1:7000");
        assert!(tcp[0].get("source").is_none(), "配置来源不输出 source");

        assert_eq!(tcp[1]["status"], "start error");
        assert_eq!(tcp[1]["err"], "remote port 8080 not allowed");
        assert_eq!(tcp[1]["remote_addr"], "");

        let http = v["http"].as_array().expect("http 必须是数组");
        assert_eq!(http[0]["name"], "site");
        assert_eq!(
            http[0]["status"], "running",
            "插件证书错误不改 running 阶段"
        );
        assert_eq!(http[0]["err"], "reload plugin https2http: bad PEM");
        assert_eq!(http[0]["remote_addr"], "a.example.com");

        // 插件代理的 localPort 默认 0 → 官方 `local_addr` 为空；store 来源要
        // 带 `source: "store"`（配置来源则省略）。
        assert_eq!(status_local_addr(&proxy("p")), "127.0.0.1:80");
        let mut plugin_proxy = proxy("plug");
        plugin_proxy.local_addr = "127.0.0.1:0".into();
        plugin_proxy.plugin = "static_file".into();
        assert_eq!(status_local_addr(&plugin_proxy), "");
        let store_names: HashSet<String> = ["alpha".to_string()].into_iter().collect();
        let stored = official_proxy_json(&hub, &proxy("alpha"), None, &store_names);
        assert_eq!(stored["source"], "store");
        let configured = official_proxy_json(&hub, &proxy("alpha"), None, &HashSet::new());
        assert!(configured.get("source").is_none());

        // 没有代理时官方回 `{}`（不是 `{"data":...}`）。
        let empty = hub_with(ProxyTable::default());
        let r = route(
            &empty,
            "GET",
            "/api/status",
            &req("GET /api/status HTTP/1.1\r\n\r\n"),
        )
        .await;
        assert_eq!(body_of(&r), serde_json::json!({}));
    }

    /// NFRP 富状态仍通过 `?format=nfrp`（与 frps v2 API 同名的协商参数）可用；
    /// `/api/proxies` 这个额外路由保持 NFRP 形状不变。
    #[tokio::test]
    async fn 状态接口给出连接与代理() {
        let hub = hub_with(ProxyTable::from_iter([proxy("web")]));
        let r = route(
            &hub,
            "GET",
            "/api/status",
            &req("GET /api/status?format=nfrp HTTP/1.1\r\n\r\n"),
        )
        .await;
        assert_eq!(r.0, 200);
        let v = body_of(&r);
        assert_eq!(v["data"]["connected"], false, "没有会话就是未连接");
        assert_eq!(v["data"]["proxies"][0]["name"], "web");
        assert_eq!(v["data"]["proxies"][0]["remote_port"], 7000);
        assert_eq!(v["data"]["store"]["enabled"], false);
        assert_eq!(v["data"]["features"]["websocket"], false);
        // `envelope=nfrp` / `native` / `v2` 也是同一开关。
        for q in ["envelope=nfrp", "format=native", "format=v2"] {
            let r = route(
                &hub,
                "GET",
                "/api/status",
                &req(&format!("GET /api/status?{q} HTTP/1.1\r\n\r\n")),
            )
            .await;
            assert_eq!(body_of(&r)["data"]["proxies"][0]["name"], "web", "{q}");
        }
        // `/api/proxies` 是 NFRP 扩展路由，保持原形状。
        let r = route(
            &hub,
            "GET",
            "/api/proxies",
            &req("GET /api/proxies HTTP/1.1\r\n\r\n"),
        )
        .await;
        let v = body_of(&r);
        assert_eq!(v["data"][0]["name"], "web");
        assert_eq!(v["data"][0]["status"], "wait start");
    }

    /// 代理列表顺序必须**稳定**：面板每 3 秒刷新一次，
    /// 顺序乱跳的话用户会以为自己在看不同的东西。
    #[tokio::test]
    async fn 代理列表按名字排序() {
        let hub = hub_with(ProxyTable::from_iter([
            proxy("zeta"),
            proxy("alpha"),
            proxy("mid"),
        ]));
        let r = route(
            &hub,
            "GET",
            "/api/proxies",
            &req("GET /api/proxies HTTP/1.1\r\n\r\n"),
        )
        .await;
        let v = body_of(&r);
        let names: Vec<&str> = v["data"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x["name"].as_str().unwrap())
            .collect();
        assert_eq!(names, vec!["alpha", "mid", "zeta"]);
    }

    /// 官方 `webServer` 布局：`/` 301 到 `/static/`，页面在 `/static/`（未配
    /// assetsDir 时回内嵌 NFRP 页面）；页面里的 fetch 必须是站内绝对路径，
    /// 否则在 `/static/` 下会解析成 `/static/api/status`。
    #[tokio::test]
    async fn 根路径重定向到_static_并给_html_页面() {
        let hub = hub_with(ProxyTable::default());
        let r = decide_over_raw(hub.clone(), "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert!(r.starts_with("HTTP/1.1 301"), "{r}");
        assert!(r.contains("Location: /static/"), "{r}");
        assert!(r.contains("Moved Permanently"), "{r}");
        // 官方对 POST / 也直接 301（无 body）。
        let r = decide_over_raw(
            hub.clone(),
            "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n",
        )
        .await;
        assert!(r.starts_with("HTTP/1.1 301"), "{r}");

        let page = decide_over_raw(hub, "GET /static/ HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert!(page.starts_with("HTTP/1.1 200"), "{page}");
        assert!(page.contains("text/html"), "{page}");
        assert!(page.to_lowercase().contains("nfrp"), "页面里要有标题");
        assert!(
            page.contains("/api/status?format=nfrp"),
            "页面要真的去拉状态接口"
        );
    }

    /// 官方 `webServer.assetsDir`：`/static/*` 从 assetsDir 根提供；`/` 重定向；
    /// `/static/` → index；穿越 / 符号链接不能泄露目录外文件；静态路由只认 GET。
    #[tokio::test]
    async fn assets_dir_按官方布局服务并挡住穿越() {
        let root = std::env::temp_dir().join(format!("nfrp-web-assets-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let assets = root.join("assets");
        std::fs::create_dir_all(assets.join("sub")).unwrap();
        std::fs::write(assets.join("index.html"), b"ASSETS INDEX\n").unwrap();
        std::fs::write(assets.join("app.js"), b"console.log('assets');\n").unwrap();
        std::fs::write(assets.join("sub").join("index.html"), b"SUB INDEX\n").unwrap();
        std::fs::write(assets.join("favicon.ico"), b"ICO!").unwrap();
        std::fs::write(root.join("secret.txt"), b"SECRET-OUTSIDE\n").unwrap();

        let mut c = ClientConfig::default();
        c.web_server.assets_dir = assets.to_string_lossy().into_owned();
        let hub = hub_with_cfg(ProxyTable::default(), c);
        let get = |path: &str| {
            let hub = hub.clone();
            let path = path.to_string();
            async move {
                decide_over_raw(
                    hub,
                    &format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n"),
                )
                .await
            }
        };

        let r = get("/").await;
        assert!(
            r.starts_with("HTTP/1.1 301") && r.contains("Location: /static/"),
            "{r}"
        );
        let r = get("/static/").await;
        assert!(r.starts_with("HTTP/1.1 200"), "{r}");
        assert!(r.contains("ASSETS INDEX"), "{r}");
        assert!(r.contains("text/html"), "{r}");
        let r = get("/static/app.js").await;
        assert!(r.starts_with("HTTP/1.1 200"), "{r}");
        assert!(r.contains("application/javascript"), "{r}");
        assert!(r.contains("console.log('assets')"), "{r}");
        let r = get("/static/sub/").await;
        assert!(r.contains("SUB INDEX"), "{r}");
        let r = get("/static/sub").await;
        assert!(
            r.starts_with("HTTP/1.1 301") && r.contains("Location: sub/"),
            "{r}"
        );
        let r = get("/static/index.html").await;
        assert!(
            r.starts_with("HTTP/1.1 301") && r.contains("Location: ./"),
            "{r}"
        );
        let r = get("/favicon.ico").await;
        assert!(r.starts_with("HTTP/1.1 200") && r.contains("ICO!"), "{r}");
        let r = get("/static/favicon.ico").await;
        assert!(r.starts_with("HTTP/1.1 200") && r.contains("ICO!"), "{r}");

        // 目录穿越：`..`（含编码、反斜杠）一律 404，不能读到 assets 外的文件。
        for p in [
            "/static/../secret.txt",
            "/static/%2e%2e/secret.txt",
            "/static/..%5csecret.txt",
            "/static/sub/../../secret.txt",
        ] {
            let r = get(p).await;
            assert!(r.starts_with("HTTP/1.1 404"), "{p}: {r}");
            assert!(!r.contains("SECRET-OUTSIDE"), "{p}: {r}");
        }
        // 其它官方 404 / 405 边界。
        for p in ["/index.html", "/static", "/static/nope.txt", "/static/"] {
            let r = get(p).await;
            if p == "/static/" {
                assert!(r.starts_with("HTTP/1.1 200"), "{r}");
            } else {
                assert!(r.starts_with("HTTP/1.1 404"), "{p}: {r}");
            }
        }
        for (method, path) in [
            ("HEAD", "/static/app.js"),
            ("HEAD", "/static/"),
            ("POST", "/static/app.js"),
            ("HEAD", "/favicon.ico"),
        ] {
            let r = decide_over_raw(
                hub.clone(),
                &format!(
                    "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n"
                ),
            )
            .await;
            assert!(
                r.starts_with("HTTP/1.1 405"),
                "官方静态路由只认 GET（HEAD 也是 405）：{method} {path} -> {r}"
            );
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn 未知路径是_404_方法不对是_405() {
        let hub = hub_with(ProxyTable::default());
        let r = route(&hub, "GET", "/nope", &req("GET /nope HTTP/1.1\r\n\r\n")).await;
        assert_eq!(r.0, 404);
        assert_eq!(body_of(&r)["error"]["code"], "not_found");

        let r = route(
            &hub,
            "POST",
            "/api/status",
            &req("POST /api/status HTTP/1.1\r\n\r\n"),
        )
        .await;
        assert_eq!(r.0, 405, "路径对、方法错应当 405 而不是 404");
        assert_eq!(body_of(&r)["error"]["code"], "method_not_allowed");
    }

    /// 没有活跃会话时必须**立刻**给出人话错误，而不是让调用方干等 20 秒。
    #[tokio::test]
    async fn 未连接时写操作立刻失败() {
        let hub = hub_with(ProxyTable::default());
        let r = route(
            &hub,
            "POST",
            "/api/proxies/add",
            &req("POST /api/proxies/add HTTP/1.1\r\n\r\n\
                 {\"name\":\"a\",\"type\":\"tcp\",\"local_addr\":\"127.0.0.1:80\"}"),
        )
        .await;
        assert_eq!(r.0, 400);
        let v = body_of(&r);
        assert_eq!(v["error"]["code"], "add_failed");
        assert!(
            v["error"]["message"].as_str().unwrap().contains("没有连上"),
            "错误要说清是没连上：{}",
            v["error"]["message"]
        );
    }

    /// 缺字段、重名这类问题要在**打到会话之前**就拦下 ——
    /// 发过去也是被服务端拒绝，白跑一次往返，错误信息还没这里的清楚。
    #[tokio::test]
    async fn 新增的本地校验() {
        let hub = hub_with(ProxyTable::from_iter([proxy("web")]));
        const ADD: &str = "POST /api/proxies/add HTTP/1.1\r\n\r\n";

        let r = route(
            &hub,
            "POST",
            "/api/proxies/add",
            &req(&format!(
                "{ADD}{{\"name\":\"\",\"type\":\"tcp\",\"local_addr\":\"127.0.0.1:80\"}}"
            )),
        )
        .await;
        assert_eq!(r.0, 400);
        assert!(
            body_of(&r)["error"]["message"]
                .as_str()
                .unwrap()
                .contains("name"),
            "缺 name 要指名道姓：{}",
            body_of(&r)["error"]["message"]
        );

        // `type` 在配置层有默认值（`tcp`），所以**缺了不报错** ——
        // 必须和 TOML 走同一套默认值语义，否则同一份配置从文件读和从
        // API 发会得到两种代理。这里能走到"没有连上"，就说明默认值生效了。
        let r = route(
            &hub,
            "POST",
            "/api/proxies/add",
            &req(&format!(
                "{ADD}{{\"name\":\"x\",\"local_addr\":\"127.0.0.1:80\"}}"
            )),
        )
        .await;
        assert_eq!(r.0, 400);
        assert!(
            body_of(&r)["error"]["message"]
                .as_str()
                .unwrap()
                .contains("没有连上"),
            "缺 type 应当按默认值 tcp 处理，而不是被拒：{}",
            body_of(&r)["error"]["message"]
        );

        // 但显式写成空串是**用户的失误**，不能悄悄当 tcp 收下
        let r = route(
            &hub,
            "POST",
            "/api/proxies/add",
            &req(&format!(
                "{ADD}{{\"name\":\"x\",\"type\":\"\",\"local_addr\":\"127.0.0.1:80\"}}"
            )),
        )
        .await;
        assert!(
            body_of(&r)["error"]["message"]
                .as_str()
                .unwrap()
                .contains("type"),
            "空 type 要点明：{}",
            body_of(&r)["error"]["message"]
        );

        let r = route(
            &hub,
            "POST",
            "/api/proxies/add",
            &req(&format!(
                "{ADD}{{\"name\":\"web\",\"type\":\"tcp\",\"local_addr\":\"127.0.0.1:80\"}}"
            )),
        )
        .await;
        assert!(
            body_of(&r)["error"]["message"]
                .as_str()
                .unwrap()
                .contains("已存在"),
            "同名代理不该被放过去"
        );

        let r = route(&hub, "POST", "/api/proxies/add", &req(ADD)).await;
        assert!(body_of(&r)["error"]["message"]
            .as_str()
            .unwrap()
            .contains("不能为空"));

        // `local_addr` 是必填字段（官方 frpc 也是），缺了要在解析阶段就报出来，
        // 而不是收下一条"本地地址是空串"的代理 —— 那样服务端注册成功、
        // 每次转发却都连不上，排查起来要绕一大圈。
        let r = route(
            &hub,
            "POST",
            "/api/proxies/add",
            &req(&format!("{ADD}{{\"name\":\"x\",\"type\":\"tcp\"}}")),
        )
        .await;
        assert_eq!(r.0, 400);
        assert!(
            body_of(&r)["error"]["message"]
                .as_str()
                .unwrap()
                .contains("local_addr"),
            "错误里要点明缺的是哪个字段：{}",
            body_of(&r)["error"]["message"]
        );
    }

    #[tokio::test]
    async fn 删除不存在的代理被拒() {
        let hub = hub_with(ProxyTable::default());
        let r = route(
            &hub,
            "POST",
            "/api/proxies/remove",
            &req("POST /x HTTP/1.1\r\n\r\nnope"),
        )
        .await;
        assert_eq!(r.0, 400);
        assert!(body_of(&r)["error"]["message"]
            .as_str()
            .unwrap()
            .contains("没有代理"));
    }

    /// 没配 `user` 就不鉴权（默认只监听回环，所以这是安全的默认值）。
    #[test]
    fn 没配用户名就不鉴权() {
        let hub = hub_with(ProxyTable::default());
        assert!(auth_failure(&hub, &req("GET / HTTP/1.1\r\n\r\n")).is_none());
    }

    #[test]
    fn 配了用户名就必须带对的凭证() {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        let mut c = ClientConfig::default();
        c.web_server.user = "admin".into();
        c.web_server.password = "pw".into();
        let store = Arc::new(Store::from_config(&c).unwrap());
        let health = health::Monitor::start(&c);
        let (_tx, rx) = tokio::sync::watch::channel::<Option<Arc<ClientSession>>>(None);
        let hub = Hub::new(Arc::new(c), ProxyTable::default(), store, health, rx);

        assert!(
            auth_failure(&hub, &req("GET / HTTP/1.1\r\n\r\n")).is_some(),
            "没带 Authorization 必须拒"
        );

        let cred = STANDARD.encode("admin:pw");
        let ok = format!("GET / HTTP/1.1\r\nAuthorization: Basic {cred}\r\n\r\n");
        assert!(auth_failure(&hub, &req(&ok)).is_none(), "正确凭证要放行");

        let bad = STANDARD.encode("admin:wrong");
        let bad = format!("GET / HTTP/1.1\r\nAuthorization: Basic {bad}\r\n\r\n");
        assert!(
            auth_failure(&hub, &req(&bad)).is_some(),
            "密码不对必须拒 —— 只比用户名等于把界面敞开"
        );
    }

    /// 401 必须带 `WWW-Authenticate`，否则浏览器不会弹 Basic Auth 登录框。
    /// 官方 webServer 的 pprof 是匿名路由（不走 Basic Auth），所以这里用
    /// `/static/` 验证静态资源在鉴权之后。
    #[tokio::test]
    async fn 未认证的_401_都带_www_authenticate() {
        let mut c = ClientConfig::default();
        c.web_server.user = "admin".into();
        c.web_server.password = "pw".into();
        let hub = hub_with_cfg(ProxyTable::default(), c);

        for raw in [
            "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n",
            "GET /static/ HTTP/1.1\r\nHost: localhost\r\n\r\n",
            "GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n",
        ] {
            let resp = decide_over_raw(hub.clone(), raw).await;
            assert!(resp.starts_with("HTTP/1.1 401"), "{resp}");
            assert!(
                resp.to_ascii_lowercase()
                    .contains("www-authenticate: basic realm=\"restricted\""),
                "401 必须带 WWW-Authenticate（RFC 9110 §15.5.2）：{resp}"
            );
        }
    }

    #[tokio::test]
    async fn pprof_默认关闭时返回_404() {
        let hub = hub_with(ProxyTable::default());
        let resp = decide_over_raw(
            hub,
            "GET /debug/pprof/profile HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 404"), "{resp}");
        assert!(resp.contains("404 page not found"), "{resp}");
        assert!(!resp.contains("WWW-Authenticate"), "{resp}");
    }

    #[cfg(not(unix))]
    #[tokio::test]
    async fn pprof_windows_启用时返回_200_合成_profile() {
        let mut cfg = ClientConfig::default();
        cfg.web_server.pprof_enable = true;
        let hub = hub_with_cfg(ProxyTable::default(), cfg);
        let resp = decide_over_raw(
            hub,
            "GET /debug/pprof/profile?seconds=1 HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await;
        // Round 28：官方 Windows frpc 的 `/debug/pprof/profile` 也是 200 +
        // Go pprof protobuf；common 现在在无 perf 采样器的平台回结构合法的
        // 合成 CPU profile（不再 501），客户端直接透传。
        assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
        assert!(resp.contains("application/octet-stream"), "{resp}");
        assert!(
            resp.to_ascii_lowercase()
                .contains("content-disposition: attachment; filename=\"profile\""),
            "{resp}"
        );
        let (_, body) = resp.split_once("\r\n\r\n").unwrap_or(("", ""));
        assert!(
            body.len() > 100,
            "应返回非空的 pprof protobuf：{}",
            body.len()
        );
    }

    /// 官方到 0.72.1 的 `webServer.pprofEnable`：pprof 挂在根路由，**匿名**
    /// （配了 Basic Auth 也不要求凭据）、任何方法都能进 handler；未知名字由
    /// Index 兜底回 404 `Unknown profile`；`/debug/pprof`（无尾斜杠）是普通 404。
    #[tokio::test]
    async fn pprof_匿名可用且覆盖官方路由矩阵() {
        let mut cfg = ClientConfig::default();
        cfg.web_server.user = "admin".into();
        cfg.web_server.password = "pw".into();
        cfg.web_server.pprof_enable = true;
        let hub = hub_with_cfg(ProxyTable::default(), cfg);

        let resp = decide_over_raw(
            hub.clone(),
            "GET /debug/pprof/ HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 200"),
            "pprof index 应匿名 200：{resp}"
        );
        assert!(resp.contains("text/html"), "{resp}");

        let resp = decide_over_raw(
            hub.clone(),
            "GET /debug/pprof/cmdline HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
        assert!(
            resp.contains("nfrp-client") || resp.contains("nfrp"),
            "{resp}"
        );

        let resp = decide_over_raw(
            hub.clone(),
            "GET /debug/pprof/heap?debug=1 HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 200"),
            "命名 profile 应 200：{resp}"
        );
        assert!(resp.contains("text/plain"), "{resp}");

        let resp = decide_over_raw(
            hub.clone(),
            "GET /debug/pprof/symbol HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
        assert!(resp.contains("num_symbols"), "{resp}");

        // 任意方法（symbol 官方接受 POST raw body）。
        let resp = decide_over_raw(
            hub.clone(),
            "POST /debug/pprof/symbol HTTP/1.1\r\nHost: localhost\r\n\
             Content-Length: 7\r\n\r\n0x1+0x2",
        )
        .await;
        assert!(
            resp.starts_with("HTTP/1.1 200"),
            "pprof 不应被方法闸门拦住：{resp}"
        );

        let resp = decide_over_raw(
            hub.clone(),
            "GET /debug/pprof/unknown HTTP/1.1\r\nHost: localhost\r\n\r\n",
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 404"), "{resp}");
        assert!(resp.contains("Unknown profile"), "{resp}");

        let resp =
            decide_over_raw(hub, "GET /debug/pprof HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
        assert!(resp.starts_with("HTTP/1.1 404"), "{resp}");
        assert!(resp.contains("404 page not found"), "{resp}");
    }

    /// 面板必须能看到「为什么列表是空的」。
    ///
    /// 自启动是隐藏窗口，没有控制台；0.7.5 起进程又不再退出。若面板不暴露
    /// 失败原因与注册结果，用户面对的就只有一个空列表 —— 这正是被报告的问题。
    #[tokio::test]
    async fn 面板暴露最近失败原因与代理注册结果() {
        let table = ProxyTable::default();
        table.load_dynamic([proxy("web")]);
        let hub = hub_with(table);
        hub.note_session_error("连接被拒绝：127.0.0.1:7000");
        hub.note_proxy_err("web", "remote port 8080 not allowed");

        let r = route(
            &hub,
            "GET",
            "/api/status",
            &req("GET /api/status?format=nfrp HTTP/1.1\r\n\r\n"),
        )
        .await;
        let j = body_of(&r);
        assert_eq!(j["data"]["last_error"], "连接被拒绝：127.0.0.1:7000");
        let p = &j["data"]["proxies"][0];
        assert_eq!(p["name"], "web");
        assert_eq!(p["registered"], false);
        assert_eq!(p["register_error"], "remote port 8080 not allowed");

        // 登录成功必须清掉上一轮的旧错误与旧注册结果
        hub.on_session_started();
        let r = route(
            &hub,
            "GET",
            "/api/status",
            &req("GET /api/status?format=nfrp HTTP/1.1\r\n\r\n"),
        )
        .await;
        let j = body_of(&r);
        assert_eq!(j["data"]["last_error"], "");
        assert_eq!(j["data"]["proxies"][0]["register_error"], "");
    }

    /// Round 27 P1：reload 的证书错误必须出现在 `/api/status` 的逐代理错误里
    /// （官方 `WorkingStatus.Err` 追加 `reload plugin ...`），但 `registered`
    /// 仍只反映服务端注册结果 —— 证书失败不影响已有注册，也不应被下一轮
    /// 会话开始 / 注册回执抹掉；只有 reload 成功或代理被删除才清除。
    #[tokio::test]
    async fn 代理状态合并_reload_证书错误且不改注册结果() {
        let table = ProxyTable::from_iter([proxy("cert")]);
        let hub = hub_with(table);
        hub.note_proxy_ok("cert");
        hub.note_plugin_reload_error("cert", "reload plugin https2http: bad PEM");

        let r = route(
            &hub,
            "GET",
            "/api/status",
            &req("GET /api/status?format=nfrp HTTP/1.1\r\n\r\n"),
        )
        .await;
        let j = body_of(&r);
        let p = &j["data"]["proxies"][0];
        assert_eq!(p["registered"], true, "证书错误不应把已注册标成未注册");
        assert_eq!(p["register_error"], "reload plugin https2http: bad PEM");

        // 会话重新开始只清上一轮注册结果，reload 证书错误仍保留（与官方插件
        // 自身的 ReloadError 生命周期一致，直到下一次 reload 成功才清）。
        hub.on_session_started();
        let r = route(
            &hub,
            "GET",
            "/api/status",
            &req("GET /api/status?format=nfrp HTTP/1.1\r\n\r\n"),
        )
        .await;
        let j = body_of(&r);
        let p = &j["data"]["proxies"][0];
        assert_eq!(p["registered"], false);
        assert_eq!(p["register_error"], "reload plugin https2http: bad PEM");

        // 服务端注册错误与证书错误并存时按官方 Err 的追加风格用 "; " 连接。
        hub.note_proxy_err("cert", "remote port 8080 not allowed");
        let r = route(
            &hub,
            "GET",
            "/api/status",
            &req("GET /api/status?format=nfrp HTTP/1.1\r\n\r\n"),
        )
        .await;
        let j = body_of(&r);
        assert_eq!(
            j["data"]["proxies"][0]["register_error"],
            "remote port 8080 not allowed; reload plugin https2http: bad PEM"
        );

        // 下一次 reload 成功（或代理被移除）后清掉证书错误，注册错误保留。
        hub.clear_plugin_reload_error("cert");
        let r = route(
            &hub,
            "GET",
            "/api/status",
            &req("GET /api/status?format=nfrp HTTP/1.1\r\n\r\n"),
        )
        .await;
        let j = body_of(&r);
        assert_eq!(
            j["data"]["proxies"][0]["register_error"],
            "remote port 8080 not allowed"
        );

        hub.note_plugin_reload_error("cert", "reload plugin https2http: bad PEM");
        hub.forget_proxy("cert");
        assert_eq!(hub.plugin_reload_error("cert"), None);
        let r = route(
            &hub,
            "GET",
            "/api/status",
            &req("GET /api/status?format=nfrp HTTP/1.1\r\n\r\n"),
        )
        .await;
        let j = body_of(&r);
        assert_eq!(j["data"]["proxies"][0]["register_error"], "");
    }

    /// 页面必须真的把这些字段渲染出来（防止只加 API 不改页面）。
    #[test]
    fn 客户端面板渲染注册状态与空列表说明() {
        let page = html_page();
        assert!(page.contains("last_error"), "页面要读最近失败原因");
        assert!(page.contains("register_error"), "页面要读注册错误");
        assert!(
            page.contains("[[proxies]]"),
            "空列表必须给出可执行的说明，而不是一片空白"
        );
    }

    // ------------------------------------------------------------------
    // Round 8：本地 API 写请求的 20s 超时从 dequeue 起算
    // ------------------------------------------------------------------

    /// 模拟会话主循环处理一条 `AddProxy`：假服务端收下 NewProxy 后延迟 `delay`
    /// 再回 `NewProxyResp`。handler 在独立任务里跑，等价于主循环串行执行。
    async fn process_add_request(
        req: Request,
        delay: Duration,
        proxies: ProxyTable,
        store: Arc<Store>,
        health: Arc<health::Monitor>,
        cfg: Arc<ClientConfig>,
        run_id: Arc<String>,
    ) {
        let Request::AddProxy {
            proxy,
            reply,
            started,
        } = req
        else {
            panic!("期望 AddProxy 请求");
        };
        let (mut conn, mut peer) = frp_pair();
        let handler = tokio::spawn(async move {
            let mut attempts = ProxyAttempts::default();
            let mut last_health = health::HealthSnapshot::new();
            let mut panel = PanelAddState::default();
            let mut ctx = request_ctx(&mut attempts, &mut last_health, &mut panel);
            let _ = handle_request_inner(
                Request::AddProxy {
                    proxy,
                    reply,
                    started,
                },
                &mut conn,
                None,
                &run_id,
                &proxies,
                &store,
                &health,
                &cfg,
                &mut ctx,
            )
            .await;
        });
        match peer.recv_msg().await.expect("读 NewProxy") {
            Some(FrpMessage::NewProxy(np)) => {
                tokio::time::sleep(delay).await;
                peer.send_msg(&FrpMessage::NewProxyResp(NewProxyResp {
                    proxy_name: np.proxy_name,
                    remote_addr: "127.0.0.1:7000".into(),
                    error: String::new(),
                    ..Default::default()
                }))
                .await
                .expect("回 NewProxyResp");
            }
            other => panic!("期望 NewProxy，实际：{other:?}"),
        }
        handler.await.unwrap();
    }

    /// 排在慢 add 后面的写请求：排队时间超过请求时限（测试里缩短成 600ms）
    /// 也必须成功 —— 旧实现从入队开始计时，B 会在尚未出队时就报错，但主循环
    /// 随后仍会把它加上（调用方看到失败、代理却生效）。
    #[tokio::test]
    async fn 排队等待超过请求时限的_add_仍能成功() {
        const REQUEST_LIMIT: Duration = Duration::from_millis(600);
        const ONE_ADD: Duration = Duration::from_millis(260);

        let cfg = Arc::new(ClientConfig {
            user: "alice".into(),
            ..Default::default()
        });
        let proxies = ProxyTable::default();
        let hub = hub_with_timeout(cfg.clone(), proxies.clone(), REQUEST_LIMIT);
        let store = hub.store.clone();
        let health = hub.health.clone();
        let (req_tx, mut req_rx) = mpsc::unbounded_channel::<Request>();
        hub.attach_session(req_tx);
        let run_id = Arc::new("run-queued-adds".to_string());

        let body = |name: &str| {
            format!(
                r#"{{"name":"{name}","type":"tcp","local_addr":"127.0.0.1:80","remote_port":7000}}"#
            )
        };

        // 三条慢 add 先入队，B 再排在它们后面。每条 add 自身耗时 260ms
        // （< 600ms 时限），但 B 的排队时间 = 3 × 260ms ≈ 780ms > 600ms。
        let mut slow_tasks = Vec::new();
        let mut slow_reqs = Vec::new();
        for name in ["slow-a", "slow-b", "slow-c"] {
            let hub_x = hub.clone();
            let body_x = body(name);
            slow_tasks.push(tokio::spawn(async move { hub_x.add(&body_x).await }));
            slow_reqs.push(req_rx.recv().await.expect("慢 add 应入队"));
        }
        let hub_q = hub.clone();
        let body_q = body("queued-b");
        let task_q = tokio::spawn(async move { hub_q.add(&body_q).await });
        let req_q = req_rx.recv().await.expect("queued-b 应入队");
        // 让 queued-b 的 ask 进入等待状态：旧实现此刻已开始 600ms 倒计时。
        tokio::time::sleep(Duration::from_millis(20)).await;

        // 主循环串行处理三条慢 add。每条 260ms < 600ms，应当全部成功。
        let mut slow_tasks = slow_tasks.into_iter();
        for (i, req) in slow_reqs.into_iter().enumerate() {
            process_add_request(
                req,
                ONE_ADD,
                proxies.clone(),
                store.clone(),
                health.clone(),
                cfg.clone(),
                run_id.clone(),
            )
            .await;
            let handle = slow_tasks.next().expect("慢 add 任务数应匹配");
            let r = tokio::time::timeout(Duration::from_secs(3), handle)
                .await
                .expect("慢 add 超时")
                .expect("慢 add join");
            assert!(r.is_ok(), "第 {i} 条慢 add 自身在时限内完成，应成功：{r:?}");
        }

        // 此时 queued-b 已排队约 780ms，超过 600ms 请求时限 —— 旧实现该报错了。
        assert!(
            !task_q.is_finished(),
            "queued-b 尚未出队，不该已经超时失败；若已失败说明计时仍从入队开始"
        );
        process_add_request(
            req_q,
            Duration::from_millis(10),
            proxies.clone(),
            store.clone(),
            health.clone(),
            cfg.clone(),
            run_id.clone(),
        )
        .await;
        let q = tokio::time::timeout(Duration::from_secs(3), task_q)
            .await
            .expect("queued-b 超时")
            .expect("queued-b join");
        assert!(
            q.is_ok(),
            "queued-b 虽然排队超过请求时限，但出队后很快完成，必须返回成功：{q:?}"
        );
        for name in ["slow-a", "slow-b", "slow-c", "queued-b"] {
            assert!(proxies.get(name).is_some(), "代理 {name} 应当已生效");
        }
    }
    /// 调用方已断开（oneshot reply 收端被 drop）的排队请求：主循环出队后必须
    /// 直接跳过，既不等服务端回应，也不产生任何副作用。
    #[tokio::test]
    async fn 调用方已断开的排队请求不产生副作用() {
        let cfg = Arc::new(ClientConfig {
            user: "alice".into(),
            ..Default::default()
        });
        let proxies = ProxyTable::from_iter([proxy("keep")]);
        let store = Arc::new(Store::from_config(&cfg).unwrap());
        let health = health::Monitor::start(&cfg);
        let (_tx, rx) = tokio::sync::watch::channel::<Option<Arc<ClientSession>>>(None);
        let hub = Hub::with_request_timeout(
            cfg.clone(),
            proxies.clone(),
            store.clone(),
            health.clone(),
            rx,
            Duration::from_millis(200),
        );
        let (req_tx, _req_rx) = mpsc::unbounded_channel::<Request>();
        hub.attach_session(req_tx);
        let run_id = Arc::new("run-closed-reply".to_string());

        // 1) 已取消的 AddProxy
        let (reply_tx, reply_rx) = oneshot::channel::<Result<String, String>>();
        drop(reply_rx); // 调用方已经不等了
        let (started_tx, _started_rx) = oneshot::channel();
        let req = Request::AddProxy {
            proxy: Box::new(proxy("ghost")),
            reply: reply_tx,
            started: started_tx,
        };
        let (mut conn, mut peer) = frp_pair();
        let mut attempts = ProxyAttempts::default();
        let mut last_health = health::HealthSnapshot::new();
        let mut panel = PanelAddState::default();
        let mut ctx = request_ctx(&mut attempts, &mut last_health, &mut panel);
        let _ = tokio::time::timeout(
            Duration::from_millis(500),
            handle_request_inner(
                req, &mut conn, None, &run_id, &proxies, &store, &health, &cfg, &mut ctx,
            ),
        )
        .await
        .expect("reply 已关闭时应立即跳过，不能等 NewProxyResp 超时");
        assert!(proxies.get("ghost").is_none(), "调用方已断开时不能新增代理");
        assert!(
            tokio::time::timeout(Duration::from_millis(100), peer.recv_msg())
                .await
                .is_err(),
            "调用方已断开时不应向控制连接写 NewProxy"
        );

        // 2) 已取消的 RemoveProxy：不能"报错却把代理删掉"
        let (reply_tx, reply_rx) = oneshot::channel::<Result<String, String>>();
        drop(reply_rx);
        let (started_tx, _started_rx) = oneshot::channel();
        let req = Request::RemoveProxy {
            name: "keep".into(),
            reply: reply_tx,
            started: started_tx,
        };
        let (mut conn2, mut peer2) = frp_pair();
        let mut attempts2 = ProxyAttempts::default();
        let mut last_health2 = health::HealthSnapshot::new();
        let mut panel2 = PanelAddState::default();
        let mut ctx2 = request_ctx(&mut attempts2, &mut last_health2, &mut panel2);
        let _ = tokio::time::timeout(
            Duration::from_millis(500),
            handle_request_inner(
                req, &mut conn2, None, &run_id, &proxies, &store, &health, &cfg, &mut ctx2,
            ),
        )
        .await
        .expect("reply 已关闭时应立即跳过删除");
        assert!(proxies.get("keep").is_some(), "调用方已断开时不能删除代理");
        assert!(
            tokio::time::timeout(Duration::from_millis(100), peer2.recv_msg())
                .await
                .is_err(),
            "调用方已断开时不应向控制连接写 CloseProxy"
        );
    }

    // ------------------------------------------------------------------
    // Round 16：本地 Web 的增删必须真正挂 / 摘健康探测
    // ------------------------------------------------------------------

    /// 起一个只 accept 计数的本地 TCP 目标；abort 后端口关闭，探测即失败。
    async fn counting_tcp_target() -> (
        String,
        Arc<std::sync::atomic::AtomicUsize>,
        tokio::task::JoinHandle<()>,
    ) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits2 = hits.clone();
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = l.accept().await {
                hits2.fetch_add(1, Ordering::SeqCst);
                drop(stream);
            }
        });
        (addr, hits, task)
    }

    fn health_checked_web_proxy(name: &str, local_addr: &str) -> ProxyConfig {
        ProxyConfig {
            name: name.into(),
            proxy_type: "tcp".into(),
            local_addr: local_addr.into(),
            remote_port: 7000,
            health_check_type: "tcp".into(),
            health_check_interval_s: 1,
            health_check_timeout_s: 1,
            health_check_max_failed: 1,
            ..Default::default()
        }
    }

    /// Round 16：本地界面 `add_live` 在服务端确认注册成功后必须调用
    /// `Monitor::reset`，为新增的健康检查代理启动探测；否则界面显示“已添加”
    /// 但探测任务根本不存在，后端挂掉也不会被摘除。
    #[tokio::test]
    async fn 本地界面新增健康检查代理会启动探测() {
        let (live, hits, accept_task) = counting_tcp_target().await;
        let cfg = Arc::new(ClientConfig {
            user: "alice".into(),
            ..Default::default()
        });
        let proxies = ProxyTable::default();
        let store = Arc::new(Store::from_config(&cfg).expect("默认配置不落盘"));
        let health = health::Monitor::start(&cfg);
        let run_id = Arc::new("run-web-add-health".to_string());

        let p = health_checked_web_proxy("web-health", &live);
        let (reply_tx, reply_rx) = oneshot::channel::<Result<String, String>>();
        let (started_tx, _started_rx) = oneshot::channel();
        let req = Request::AddProxy {
            proxy: Box::new(p),
            reply: reply_tx,
            started: started_tx,
        };
        process_add_request(
            req,
            Duration::ZERO,
            proxies.clone(),
            store,
            health.clone(),
            cfg.clone(),
            run_id,
        )
        .await;
        let out = reply_rx.await.expect("回执").expect("新增应成功");
        assert!(out.contains("已生效"), "{out}");
        assert!(proxies.get("web-health").is_some(), "本地代理应已生效");
        assert!(
            health.is_healthy("web-health"),
            "新增成功后初始基线应为“未知 ⇒ 健康”（服务端已直接注册）"
        );
        assert_eq!(
            health.subscribe().borrow().get("web-health"),
            Some(&true),
            "reset 后快照必须包含新代理；add_live 必须挂上探测"
        );

        // 探测真的在跑：新目标立即被探到。
        tokio::time::timeout(Duration::from_secs(3), async {
            while hits.load(std::sync::atomic::Ordering::SeqCst) == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("add_live 成功后必须为新代理启动健康探测");

        // 目标挂掉后探测必须能把代理翻成不健康（证明用的是新配置）。
        accept_task.abort();
        let _ = accept_task.await;
        tokio::time::timeout(Duration::from_secs(4), async {
            while health.is_healthy("web-health") {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("目标挂掉后，新探测任务必须把代理判成不健康");
        health.remove("web-health");
    }

    /// Round 16：本地界面 `remove_live` 成功删除后必须调用 `Monitor::remove`，
    /// 停掉探测任务并把状态从快照移除；否则已删代理的探测仍在后台跑，
    /// 同名再次添加时还会撞上旧状态 / 旧任务。
    #[tokio::test]
    async fn 本地界面移除代理会停止探测并清理健康状态() {
        use std::sync::atomic::Ordering;

        let (live, hits, accept_task) = counting_tcp_target().await;
        let cfg = Arc::new(ClientConfig {
            user: "alice".into(),
            ..Default::default()
        });
        let proxies = ProxyTable::default();
        let store = Arc::new(Store::from_config(&cfg).expect("默认配置不落盘"));
        let health = health::Monitor::start(&cfg);
        let run_id = Arc::new("run-web-remove-health".to_string());

        let p = health_checked_web_proxy("gone", &live);
        proxies.insert(p.clone());
        health.reset(&p);
        tokio::time::timeout(Duration::from_secs(3), async {
            while !health.is_healthy("gone") || hits.load(Ordering::SeqCst) == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("前提：移除前该代理的探测任务在运行");

        let (mut conn, mut peer) = frp_pair();
        let mut attempts = ProxyAttempts::default();
        let mut last_health = health::HealthSnapshot::new();
        let mut panel = PanelAddState::default();
        let mut ctx = request_ctx(&mut attempts, &mut last_health, &mut panel);
        let (reply_tx, reply_rx) = oneshot::channel::<Result<String, String>>();
        let (started_tx, _started_rx) = oneshot::channel();
        let req = Request::RemoveProxy {
            name: "gone".into(),
            reply: reply_tx,
            started: started_tx,
        };
        let _ = handle_request_inner(
            req, &mut conn, None, &run_id, &proxies, &store, &health, &cfg, &mut ctx,
        )
        .await;
        let out = reply_rx.await.expect("回执").expect("删除应成功");
        assert!(out.contains("已移除"), "{out}");
        assert!(proxies.get("gone").is_none(), "本地代理应已删除");
        match peer.recv_msg().await.expect("读取 CloseProxy") {
            Some(FrpMessage::CloseProxy(cp)) => assert_eq!(cp.proxy_name, "alice.gone"),
            other => panic!("删除后应发送 CloseProxy，实际：{other:?}"),
        }
        assert_eq!(
            health.subscribe().borrow().get("gone"),
            None,
            "remove_live 成功后状态必须从健康快照移除"
        );
        assert!(health.is_healthy("gone"), "缺失 ⇒ 按健康处理");

        // 旧探测必须真的停掉：先让可能的在途探测落地，再等过一个 interval，
        // 命中数不应继续增长。
        tokio::time::sleep(Duration::from_millis(150)).await;
        let settled = hits.load(Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(1200)).await;
        assert_eq!(
            hits.load(Ordering::SeqCst),
            settled,
            "remove_live 后已删代理的探测任务必须停止"
        );

        accept_task.abort();
        let _ = accept_task.await;
    }
    /// Round 17：本地 Web 新增期间可能收到**别的代理**的健康恢复 `NewProxyResp`。
    /// `add_live` 必须把它结算进会话的尝试账本并走普通处理路径，不能当成自己的
    /// 回执吞掉；否则消费掉的旧尝试残留，同名面板替换后真正的新世代失败回执会
    /// 被 `attempts.finish` 错配成 stale 而静默丢弃，面板始终显示旧错误。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[allow(clippy::field_reassign_with_default)]
    async fn round17_web_add_eats_health_resp_then_current_generation_error_is_ignored() {
        use nfrp_common::frp::conn::ConnEvent;
        use nfrp_common::frp::msg::{FrpMessage, ServerCmd, CMD_ADD_PROXY};
        use nfrp_common::nlink::frame::FrameKind;

        crate::tests::install_test_nlink();
        async fn accept_control(listener: &tokio::net::TcpListener, run_id: &str) -> FrpConn {
            use nfrp_common::frp::conn::ServerAccept;
            use nfrp_common::nlink::frame::{Frame, FrameKind as FK, TAG_OK};
            let (stream, _) = listener.accept().await.expect("accept");
            let accepted = nfrp_common::frp::conn::server_handshake_authz_ext(
                Box::pin(stream),
                &nfrp_common::security::AuthProvider::Token(String::new()),
                run_id,
                |_| Ok(nfrp_common::security::Role::unrestricted()),
                0,
                None,
                None,
                Some(nfrp_common::nlink::compiled_caps().bits()),
            )
            .await
            .expect("handshake");
            let ServerAccept::Control { mut conn, .. } = accepted else {
                panic!("expected control");
            };
            conn.send_nlink(&Frame::new(FK::ResumeResp).with(TAG_OK, vec![1u8]))
                .await
                .expect("ResumeResp");
            conn
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (ev_tx, mut ev_rx) = mpsc::unbounded_channel::<&'static str>();
        let new_x = ProxyConfig {
            name: "x".into(),
            proxy_type: "tcp".into(),
            local_addr: "127.0.0.1:1".into(),
            remote_port: 7001,
            ..Default::default()
        };

        let server = tokio::spawn(async move {
            let mut conn = accept_control(&listener, "run-r17-web-attempts").await;
            let mut close_count = 0u32;
            let mut sent_cmd = false;
            loop {
                match conn.recv_event().await {
                    Ok(ConnEvent::NLink(f)) if f.kind == FrameKind::ResumeCommit => {
                        let _ = ev_tx.send("ready");
                    }
                    Ok(ConnEvent::NLink(_)) => {}
                    Ok(ConnEvent::Closed) | Err(_) => break,
                    Ok(ConnEvent::Msg(m)) => match *m {
                        FrpMessage::NewProxy(np) => match np.proxy_name.as_str() {
                            "alice.x" if !sent_cmd && close_count == 0 => {
                                assert_eq!(np.remote_port, 7000);
                                conn.send_msg(&FrpMessage::NewProxyResp(NewProxyResp {
                                    proxy_name: np.proxy_name.clone(),
                                    remote_addr: "127.0.0.1:7000".into(),
                                    error: String::new(),
                                    ..Default::default()
                                }))
                                .await
                                .unwrap();
                            }
                            "alice.z" => {
                                // add_live(z) waits for its own reply; send the
                                // still-outstanding health-recovery response for
                                // x first.  add_live accepts it as its own.
                                conn.send_msg(&FrpMessage::NewProxyResp(NewProxyResp {
                                    proxy_name: "alice.x".into(),
                                    remote_addr: "127.0.0.1:7000".into(),
                                    error: String::new(),
                                    ..Default::default()
                                }))
                                .await
                                .unwrap();
                                conn.send_msg(&FrpMessage::NewProxyResp(NewProxyResp {
                                    proxy_name: np.proxy_name.clone(),
                                    remote_addr: "127.0.0.1:7002".into(),
                                    error: String::new(),
                                    ..Default::default()
                                }))
                                .await
                                .unwrap();
                                sent_cmd = true;
                                conn.send_msg(&FrpMessage::ServerCmd(ServerCmd {
                                    id: "cmd-r17".into(),
                                    op: CMD_ADD_PROXY.into(),
                                    proxy_name: "x".into(),
                                    proxy: Some(serde_json::to_value(&new_x).unwrap()),
                                    reason: "dashboard".into(),
                                    ..Default::default()
                                }))
                                .await
                                .unwrap();
                            }
                            "alice.x" if !sent_cmd && close_count == 1 => {
                                assert_eq!(np.remote_port, 7000);
                                // health recovery attempt A1: hold its reply.
                                let _ = ev_tx.send("a1");
                            }
                            "alice.x" if sent_cmd => {
                                assert_eq!(np.remote_port, 7001, "post-replace attempt");
                                conn.send_msg(&FrpMessage::NewProxyResp(NewProxyResp {
                                    proxy_name: np.proxy_name.clone(),
                                    remote_addr: String::new(),
                                    error: "port busy epoch17".into(),
                                    ..Default::default()
                                }))
                                .await
                                .unwrap();
                                let _ = ev_tx.send("b_error");
                            }
                            other => panic!("unexpected NewProxy {other} {}", np.remote_port),
                        },
                        FrpMessage::CloseProxy(cp) if cp.proxy_name == "alice.x" => {
                            close_count += 1;
                            let _ = ev_tx.send(if close_count == 1 {
                                "closed1"
                            } else {
                                "closed2"
                            });
                        }
                        FrpMessage::ServerCmdResp(r) if r.id == "cmd-r17" => {
                            assert!(r.error.is_empty(), "ServerCmdResp: {}", r.error);
                            let _ = ev_tx.send("admin_done");
                        }
                        _ => {}
                    },
                }
            }
        });

        let mut cfg = ClientConfig::default();
        cfg.server_addr = "127.0.0.1".into();
        cfg.server_port = i64::from(port);
        cfg.tls_enable = false;
        cfg.tcp_mux = false;
        cfg.pool_count = 0;
        cfg.heartbeat_interval = 3600;
        cfg.heartbeat_timeout = 7200;
        cfg.user = "alice".into();
        cfg.nlink.enable = true;
        cfg.nlink.resume = true;
        let cfg = Arc::new(cfg);

        let health = health::Monitor::detached();
        health.record("x", "x", true, 1);
        let store = Arc::new(Store::from_config(&cfg).expect("store"));
        let proxies = ProxyTable::default();
        proxies.load_dynamic([ProxyConfig {
            name: "x".into(),
            proxy_type: "tcp".into(),
            local_addr: "127.0.0.1:1".into(),
            remote_port: 7000,
            health_check_type: "tcp".into(),
            health_check_interval_s: 1,
            health_check_timeout_s: 1,
            health_check_max_failed: 1,
            ..Default::default()
        }]);
        let (session_tx, session_rx) =
            tokio::sync::watch::channel::<Option<Arc<ClientSession>>>(None);
        let hub = Hub::new(
            cfg.clone(),
            proxies.clone(),
            store.clone(),
            health.clone(),
            session_rx,
        );
        let session = tokio::spawn(crate::session::run_session(crate::session::SessionDeps {
            cfg: cfg.clone(),
            session_tx,
            health: health.clone(),
            logged_in_once: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            token_source: None,
            store,
            proxies,
            hub: Some(hub.clone()),
            previous_run_id: Arc::new(std::sync::Mutex::new(None)),
            register_timeouts: crate::session::RegisterTimeouts::default(),
        }));

        async fn wait_ev(
            rx: &mut tokio::sync::mpsc::UnboundedReceiver<&'static str>,
            expected: &'static str,
        ) -> &'static str {
            tokio::time::timeout(TEST_WAIT, rx.recv())
                .await
                .unwrap_or_else(|_| panic!("等待事件 {expected:?} 超时（{TEST_WAIT:?}）"))
                .unwrap_or_else(|| panic!("等待事件 {expected:?} 时事件通道关闭"))
        }

        assert_eq!(wait_ev(&mut ev_rx, "ready").await, "ready");
        health.record("x", "x", false, 1);
        assert_eq!(wait_ev(&mut ev_rx, "closed1").await, "closed1");
        health.record("x", "x", true, 1);
        assert_eq!(wait_ev(&mut ev_rx, "a1").await, "a1");

        let z_json = r#"{"name":"z","type":"tcp","local_addr":"127.0.0.1:1","remote_port":7002}"#;
        let add_res = hub.add(z_json).await;
        assert!(add_res.is_ok(), "web add z: {add_res:?}");
        assert_eq!(wait_ev(&mut ev_rx, "admin_done").await, "admin_done");

        // `admin_done` 来自服务端收到 ServerCmdResp 之后；会话侧
        // `settle_server_cmd` 还要在此后 `health.reset(&new_x)` 清掉旧配置的
        // 健康状态（new_x 没配健康检查 → 从快照移除 x）。高负载下测试线程
        // 可能先于这段收尾执行：此时 `record("x", false)` 写入的 false 会被
        // 随后的 reset 发布的快照覆盖，健康分支看不到翻转、也不会发
        // CloseProxy，`closed2` 永远不来（60s 后超时）。
        // 先等 reset 真正把 x 从健康快照里移除，再驱动下一轮健康翻转。
        let mut health_watch = health.subscribe();
        tokio::time::timeout(TEST_WAIT, async {
            while health_watch.borrow_and_update().contains_key("x") {
                health_watch
                    .changed()
                    .await
                    .expect("健康快照通道不应提前关闭");
            }
        })
        .await
        .expect("ServerCmd 替换后旧健康状态应被 reset 清除");

        health.record("x", "x", false, 1);
        assert_eq!(wait_ev(&mut ev_rx, "closed2").await, "closed2");
        health.record("x", "x", true, 1);
        assert_eq!(wait_ev(&mut ev_rx, "b_error").await, "b_error");
        // `b_error` 只说明服务端已发出失败回执；会话还要把这条
        // NewProxyResp 读到并记录进 `reg_states`。固定睡 300ms 在高负载下
        // 不保证够用，改成等目标错误出现（仍用 TEST_WAIT 兜底）。
        let st = tokio::time::timeout(TEST_WAIT, async {
            loop {
                let st = hub
                    .reg_states
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .get("x")
                    .cloned()
                    .unwrap_or_default();
                if st.error.contains("port busy epoch17") {
                    break st;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("当前世代失败回执应被记录到 reg_states");
        session.abort();
        let _ = session.await;
        server.abort();
        let _ = server.await;
        assert!(
            st.error.contains("port busy epoch17"),
            "current-generation NewProxyResp error must be reported, got {:?}",
            st.error
        );
    }

    /// Round 17：`add_live` 只消费属于自己的 `NewProxyResp`。别人的失败回执
    /// 不能被当成自己的结果把新增判失败，而要走普通处理路径记到对方名下。
    #[tokio::test]
    async fn round17_web_add_consumes_only_own_new_proxy_resp() {
        let cfg = Arc::new(ClientConfig {
            user: "alice".into(),
            ..Default::default()
        });
        let proxies = ProxyTable::default();
        let hub = hub_with_timeout(cfg.clone(), proxies.clone(), Duration::from_secs(5));
        let store = hub.store.clone();
        let health = hub.health.clone();
        let run_id = Arc::new("run-r17-web-foreign-resp".to_string());
        let (reply_tx, reply_rx) = oneshot::channel::<Result<String, String>>();
        let (started_tx, _started_rx) = oneshot::channel();
        let req = Request::AddProxy {
            proxy: Box::new(proxy("z")),
            reply: reply_tx,
            started: started_tx,
        };
        let (mut conn, mut peer) = frp_pair();
        let peer_task = tokio::spawn(async move {
            match peer.recv_msg().await.expect("读 NewProxy") {
                Some(FrpMessage::NewProxy(np)) => assert_eq!(np.proxy_name, "alice.z"),
                other => panic!("期望 NewProxy，实际：{other:?}"),
            }
            // 先到一条**别的代理**的失败回执，再到 z 自己的成功回执。
            peer.send_msg(&FrpMessage::NewProxyResp(NewProxyResp {
                proxy_name: "alice.other".into(),
                error: "other failed".into(),
                ..Default::default()
            }))
            .await
            .expect("回 foreign error");
            peer.send_msg(&FrpMessage::NewProxyResp(NewProxyResp {
                proxy_name: "alice.z".into(),
                remote_addr: "127.0.0.1:7000".into(),
                error: String::new(),
                ..Default::default()
            }))
            .await
            .expect("回 own success");
        });
        let mut attempts = ProxyAttempts::default();
        let mut last_health = health::HealthSnapshot::new();
        let mut panel = PanelAddState::default();
        let mut ctx = RequestContext {
            attempts: &mut attempts,
            last_health: &mut last_health,
            panel: &mut panel,
            hub: Some(&hub),
            server_cmd: false,
        };
        let touched = tokio::time::timeout(
            Duration::from_secs(3),
            handle_request_inner(
                req, &mut conn, None, &run_id, &proxies, &store, &health, &cfg, &mut ctx,
            ),
        )
        .await
        .expect("等待 add_live 完成超时");
        peer_task.await.expect("peer 任务 panic");
        assert_eq!(
            touched.as_deref(),
            Some("z"),
            "新增 z 应成功并报告 touched=z"
        );
        let out = reply_rx
            .await
            .expect("回执")
            .expect("foreign error 不能当成本次新增的失败结果");
        assert!(out.contains("已生效"), "{out}");
        assert!(proxies.get("z").is_some(), "z 必须已落表");
        assert!(
            proxies.get("other").is_none(),
            "other 的失败回执不能凭空建出本地代理"
        );
        let other_state = hub
            .reg_states
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get("other")
            .cloned()
            .unwrap_or_default();
        assert_eq!(
            other_state.error, "other failed",
            "foreign 的失败回执必须走普通处理路径记录到 other 名下"
        );
    }

    /// Round 23 Finding 2：本机 Web 新增遇到服务端插件改写 `proxy_name` 时，
    /// 回执仍要结算到自己这次尝试（旧版不回显 request_id 时按 FIFO 识别改名
    /// 成功），记下线上别名并返回成功；不能等 15 秒后把已注册的代理删掉。
    #[tokio::test]
    async fn web_add_accepts_plugin_renamed_new_proxy_resp() {
        let cfg = Arc::new(ClientConfig {
            user: "alice".into(),
            ..Default::default()
        });
        let proxies = ProxyTable::default();
        let hub = hub_with_timeout(cfg.clone(), proxies.clone(), Duration::from_secs(5));
        let store = hub.store.clone();
        let health = hub.health.clone();
        let run_id = Arc::new("run-r23-web-rename".to_string());
        let (reply_tx, reply_rx) = oneshot::channel::<Result<String, String>>();
        let (started_tx, _started_rx) = oneshot::channel();
        let req = Request::AddProxy {
            proxy: Box::new(proxy("target")),
            reply: reply_tx,
            started: started_tx,
        };
        let (mut conn, mut peer) = frp_pair();
        let peer_task = tokio::spawn(async move {
            match peer.recv_msg().await.expect("读 NewProxy") {
                Some(FrpMessage::NewProxy(np)) => {
                    assert_eq!(np.proxy_name, "alice.target");
                    // 故意不回显 request_id：验证旧服务端改名成功时的 FIFO 回退。
                    peer.send_msg(&FrpMessage::NewProxyResp(NewProxyResp {
                        proxy_name: "alice.renamed".into(),
                        remote_addr: "127.0.0.1:7000".into(),
                        error: String::new(),
                        ..Default::default()
                    }))
                    .await
                    .expect("回改名成功");
                }
                other => panic!("期望 NewProxy，实际：{other:?}"),
            }
        });
        let mut attempts = ProxyAttempts::default();
        let mut last_health = health::HealthSnapshot::new();
        let mut panel = PanelAddState::default();
        let mut ctx = RequestContext {
            attempts: &mut attempts,
            last_health: &mut last_health,
            panel: &mut panel,
            hub: Some(&hub),
            server_cmd: false,
        };
        let touched = tokio::time::timeout(
            Duration::from_secs(5),
            handle_request_inner(
                req, &mut conn, None, &run_id, &proxies, &store, &health, &cfg, &mut ctx,
            ),
        )
        .await
        .expect("改名回执未结算：add_live 等到超时")
        .expect("改名成功应报告 touched");
        peer_task.await.expect("peer 任务 panic");
        assert_eq!(touched.as_str(), "target");
        let out = reply_rx
            .await
            .expect("回执")
            .expect("插件改名成功不能当成本次新增失败");
        assert!(out.contains("已生效"), "{out}");
        assert_eq!(
            proxies.wire_name("target", "alice"),
            "alice.renamed",
            "Web 新增成功必须记下服务端确认的插件改写名"
        );
        assert_eq!(
            crate::session::resolve_uploaded_proxy("alice", "alice.renamed", &proxies)
                .expect("改名后的线上名应解析回本地 target")
                .0,
            "target"
        );
    }

    /// Round 19（client-plugins-web #1）：本机 Web 新增还在等 `NewProxyResp`
    /// 时，被同名面板 `add_proxy` 覆盖；面板注册失败后服务端发
    /// `rollback_restore=true` 把 Web 配置恢复回内存。旧实现里回滚快照的
    /// `previous_stored` 是 `None`（Web 还没落盘），`restore_store_entry`
    /// 会把 store 条目删掉且不写回恢复后的 Web 配置 —— 结果是内存里有、
    /// 重启就丢。现在回滚必须把恢复的 Web 配置按 Local 来源重新落盘。
    #[tokio::test]
    #[allow(clippy::field_reassign_with_default)]
    async fn round19_web_add_overlapped_by_failed_panel_replace_restores_and_persists_web_config() {
        use crate::store::StoreOrigin;
        use nfrp_common::frp::msg::{ServerCmd, CMD_ADD_PROXY, CMD_REMOVE_PROXY};

        let dir = std::env::temp_dir().join(format!("nfrp-web-r19-overlap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("store.json");
        let mut cfg = ClientConfig::default();
        cfg.user = "alice".into();
        cfg.store.path = path.to_string_lossy().into_owned();
        let cfg = Arc::new(cfg);

        let proxies = ProxyTable::default();
        let store = Arc::new(Store::from_config(&cfg).expect("store"));
        let health = health::Monitor::detached();
        let run_id = Arc::new("run-r19-web-overlap".to_string());

        let web_cfg = ProxyConfig {
            name: "target".into(),
            proxy_type: "tcp".into(),
            local_addr: "127.0.0.1:1".into(),
            remote_port: 7000,
            ..Default::default()
        };
        let panel_cfg = ProxyConfig {
            name: "target".into(),
            proxy_type: "tcp".into(),
            local_addr: "127.0.0.1:1".into(),
            remote_port: 7001,
            ..Default::default()
        };

        let (reply_tx, reply_rx) = oneshot::channel::<Result<String, String>>();
        let (started_tx, _started_rx) = oneshot::channel();
        let req = Request::AddProxy {
            proxy: Box::new(web_cfg.clone()),
            reply: reply_tx,
            started: started_tx,
        };
        let (mut conn, mut peer) = frp_pair();
        let handler_cfg = cfg.clone();
        let handler_proxies = proxies.clone();
        let handler_store = store.clone();
        let handler_health = health.clone();
        let handler_run_id = run_id.clone();
        let handler = tokio::spawn(async move {
            let mut attempts = ProxyAttempts::default();
            let mut last_health = health::HealthSnapshot::new();
            let mut panel = PanelAddState::default();
            let mut ctx = RequestContext {
                attempts: &mut attempts,
                last_health: &mut last_health,
                panel: &mut panel,
                hub: None,
                // 等待 Web 新增回执期间要能处理面板下发的 ServerCmd。
                server_cmd: true,
            };
            handle_request_inner(
                req,
                &mut conn,
                None,
                &handler_run_id,
                &handler_proxies,
                &handler_store,
                &handler_health,
                &handler_cfg,
                &mut ctx,
            )
            .await
        });

        let peer_task = tokio::spawn(async move {
            async fn recv(peer: &mut FrpConn, what: &str) -> FrpMessage {
                tokio::time::timeout(Duration::from_secs(3), peer.recv_msg())
                    .await
                    .unwrap_or_else(|_| panic!("等 {what} 超时"))
                    .unwrap_or_else(|e| panic!("读 {what} 出错：{e:#}"))
                    .unwrap_or_else(|| panic!("读 {what} 时连接关闭"))
            }
            async fn recv_cmd_resp(peer: &mut FrpConn, id: &str) {
                match recv(peer, "ServerCmdResp").await {
                    FrpMessage::ServerCmdResp(resp) if resp.id == id => {
                        assert!(resp.error.is_empty(), "{} 应成功：{}", id, resp.error);
                    }
                    FrpMessage::ServerCmdResp(resp) => {
                        panic!("收到意外回执 {}：{}", resp.id, resp.error)
                    }
                    other => panic!("期望 ServerCmdResp，收到 {}", other.name()),
                }
            }

            // 1) Web 新增先发出自己的 NewProxy（本地表已插入，但尚未落盘）。
            match recv(&mut peer, "Web NewProxy").await {
                FrpMessage::NewProxy(np) => {
                    assert_eq!(np.proxy_name, "alice.target");
                    assert_eq!(np.remote_port, 7000, "初始应是 Web 新增的配置");
                }
                other => panic!("期望 NewProxy，收到 {}", other.name()),
            }

            // 2) Web 还在等回执时，面板用同名新配置覆盖（id = cmd-panel-add）。
            peer.send_msg(&FrpMessage::ServerCmd(ServerCmd {
                id: "cmd-panel-add".into(),
                op: CMD_ADD_PROXY.into(),
                proxy_name: "target".into(),
                proxy: Some(serde_json::to_value(&panel_cfg).unwrap()),
                reason: "dashboard".into(),
                ..Default::default()
            }))
            .await
            .expect("发面板新增");
            recv_cmd_resp(&mut peer, "cmd-panel-add").await;

            // 3) 面板新增在服务端注册失败：服务端恢复旧注册并下发回滚。
            peer.send_msg(&FrpMessage::ServerCmd(ServerCmd {
                id: "cmd-panel-rb".into(),
                op: CMD_REMOVE_PROXY.into(),
                proxy_name: "target".into(),
                reason: "rollback".into(),
                rollback_of: "cmd-panel-add".into(),
                rollback_restore: true,
                ..Default::default()
            }))
            .await
            .expect("发回滚");
            recv_cmd_resp(&mut peer, "cmd-panel-rb").await;

            // 4) 原 Web 新增的 NewProxyResp 迟到：此时本地已恢复成 Web 配置，
            //    这条尝试被面板新增判为 stale，走「已被服务端更新替换」分支。
            peer.send_msg(&FrpMessage::NewProxyResp(NewProxyResp {
                proxy_name: "alice.target".into(),
                remote_addr: "127.0.0.1:7000".into(),
                error: String::new(),
                ..Default::default()
            }))
            .await
            .expect("回 Web NewProxyResp");
        });

        let touched = tokio::time::timeout(Duration::from_secs(5), handler)
            .await
            .expect("等待 add_live 完成超时")
            .expect("handler 任务 panic");
        peer_task.await.expect("peer 任务 panic");
        assert_eq!(
            touched.as_deref(),
            Some("target"),
            "回滚后 Web 新增仍应报告成功（本地配置已恢复）"
        );
        let out = reply_rx.await.expect("回执").expect("Web 新增不应报错");
        assert!(
            out.contains("已被服务端更新替换"),
            "应走 stale 分支而不是把旧尝试当失败：{out}"
        );

        // 内存：恢复的是回滚前的 Web 配置（7000），不是面板新配置（7001）。
        let live = proxies.get("target").expect("恢复后的 Web 配置应在本地表");
        assert_eq!(live.remote_port, 7000, "内存必须恢复回 Web 配置");
        assert_eq!(live.local_addr, "127.0.0.1:1");

        // store：回滚恢复后必须把 Web 配置重新落盘，且来源是 Local
        // （Web 新增允许插件 / 非回环 local_addr，不能按 Remote 口径恢复）。
        let dynamic = store.dynamic();
        assert_eq!(dynamic.len(), 1, "store 应有唯一一条恢复后的 Web 配置");
        assert_eq!(dynamic[0].proxy.remote_port, 7000);
        assert_eq!(
            dynamic[0].origin,
            StoreOrigin::Local,
            "恢复的 Web 配置必须按 Local 来源落盘"
        );

        // 重启视角：重新从磁盘加载，恢复出来的仍是 Web 配置。
        assert!(path.exists(), "store 文件必须已经写出");
        let reloaded = Store::from_config(&cfg).expect("重新加载 store");
        let entries = reloaded.dynamic();
        assert_eq!(entries.len(), 1, "重启后 Web 配置不能丢");
        assert_eq!(entries[0].proxy.name, "target");
        assert_eq!(entries[0].proxy.remote_port, 7000);
        assert_eq!(entries[0].origin, StoreOrigin::Local);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Round 20（common-http-runtime Finding 2）：非缓冲的 v1 `send_msg` 原先
    /// 不检查消息体上限。本机 Web 新增一条超过当前协商上限（`udp_large`
    /// 66,060）的代理时，帧被原样写出、服务端 `take_msg_with_limit` 失败并
    /// 断开整条控制连接，所有隧道随重连一起掉。
    ///
    /// 现在 add_live 必须在本地报错并撤回本地改动：恰好 66,060 的消息正常
    /// 注册；66,061 的消息一个字节都不写，控制连接仍能继续收发。
    #[tokio::test]
    #[allow(clippy::field_reassign_with_default)]
    async fn round20_web_add_v1_rejects_oversize_new_proxy_without_dropping_control_link() {
        use nfrp_common::frp::v1::LARGE_UDP_MAX_MSG_LENGTH;
        const LIMIT: usize = LARGE_UDP_MAX_MSG_LENGTH as usize;

        fn v1_large_pair() -> (FrpConn, FrpConn) {
            let (a, b) = tokio::io::duplex(256 * 1024);
            let mut a = FrpConn::new(Box::pin(a), nfrp_common::frp::WireVersion::V1);
            let mut b = FrpConn::new(Box::pin(b), nfrp_common::frp::WireVersion::V1);
            a.set_v1_max_msg_len(LARGE_UDP_MAX_MSG_LENGTH);
            b.set_v1_max_msg_len(LARGE_UDP_MAX_MSG_LENGTH);
            (a, b)
        }

        // 构造一条本机 Web 可提交的配置，使 `effective_new_proxy` 的 v1 JSON
        // 消息体恰好等于 `target` 字节（与 conn 边界测试同一量法）。
        fn web_proxy_with_v1_body_len(
            cfg: &ClientConfig,
            name: &str,
            target: usize,
        ) -> ProxyConfig {
            let mut p = ProxyConfig {
                name: name.into(),
                proxy_type: "tcp".into(),
                local_addr: "127.0.0.1:1".into(),
                remote_port: 7000,
                ..Default::default()
            };
            p.annotations.insert("pad".into(), String::new());
            let wire_len = |p: &ProxyConfig| {
                FrpMessage::NewProxy(effective_new_proxy(p, cfg))
                    .encode_body()
                    .expect("编码 NewProxy body")
                    .len()
            };
            let with_empty = wire_len(&p);
            assert!(with_empty <= target);
            p.annotations
                .insert("pad".into(), "x".repeat(target - with_empty));
            assert_eq!(
                wire_len(&p),
                target,
                "构造出的 NewProxy v1 body 必须精确到目标长度"
            );
            p
        }

        let cfg = Arc::new(ClientConfig {
            user: "alice".into(),
            ..Default::default()
        });

        // ---- 1) 恰好 66,060：正常发到假服务端并完成注册 ----
        let at_limit = web_proxy_with_v1_body_len(&cfg, "atlimit", LIMIT);
        let pad_at_limit = at_limit.annotations["pad"].len();
        let proxies = ProxyTable::default();
        let store = Arc::new(Store::from_config(&cfg).expect("默认配置不落盘"));
        let health = health::Monitor::detached();
        let run_id = Arc::new("run-r20-web-v1-limit".to_string());
        let (reply_tx, reply_rx) = oneshot::channel::<Result<String, String>>();
        let (started_tx, _started_rx) = oneshot::channel();
        let req = Request::AddProxy {
            proxy: Box::new(at_limit),
            reply: reply_tx,
            started: started_tx,
        };
        let (mut conn, mut peer) = v1_large_pair();
        let handler_cfg = cfg.clone();
        let handler_proxies = proxies.clone();
        let handler_store = store.clone();
        let handler_health = health.clone();
        let handler_run_id = run_id.clone();
        let handler = tokio::spawn(async move {
            let mut attempts = ProxyAttempts::default();
            let mut last_health = health::HealthSnapshot::new();
            let mut panel = PanelAddState::default();
            let mut ctx = RequestContext {
                attempts: &mut attempts,
                last_health: &mut last_health,
                panel: &mut panel,
                hub: None,
                server_cmd: false,
            };
            handle_request_inner(
                req,
                &mut conn,
                None,
                &handler_run_id,
                &handler_proxies,
                &handler_store,
                &handler_health,
                &handler_cfg,
                &mut ctx,
            )
            .await
        });

        let peer_task = tokio::spawn(async move {
            let got = tokio::time::timeout(Duration::from_secs(3), peer.recv_msg())
                .await
                .expect("等恰好 66,060 的 NewProxy 超时")
                .expect("读取 NewProxy 出错")
                .expect("应收到 NewProxy");
            match got {
                FrpMessage::NewProxy(np) => {
                    assert_eq!(np.proxy_name, "alice.atlimit");
                    assert_eq!(
                        np.annotations.get("pad").map(|s| s.len()),
                        Some(pad_at_limit),
                        "恰好 66,060 的 v1 消息应原样到达，不能被截断"
                    );
                }
                other => panic!("期望 NewProxy，收到 {}", other.name()),
            }
            peer.send_msg(&FrpMessage::NewProxyResp(NewProxyResp {
                proxy_name: "alice.atlimit".into(),
                remote_addr: "127.0.0.1:7000".into(),
                error: String::new(),
                ..Default::default()
            }))
            .await
            .expect("回 NewProxyResp");
        });

        let touched = tokio::time::timeout(Duration::from_secs(5), handler)
            .await
            .expect("等待 at-limit add 完成超时")
            .expect("handler 任务 panic");
        peer_task.await.expect("peer 任务 panic");
        assert_eq!(touched.as_deref(), Some("atlimit"));
        let out = reply_rx
            .await
            .expect("回执")
            .expect("恰好 66,060 的本地 Web 新增应成功");
        assert!(out.contains("已生效"), "{out}");
        assert!(proxies.get("atlimit").is_some(), "恰好到上限的代理应生效");

        // ---- 2) 多 1 字节（66,061）：本地报错，零字节写出，控制连接仍可用 ----
        let over_limit = web_proxy_with_v1_body_len(&cfg, "over", LIMIT + 1);
        let proxies = ProxyTable::default();
        let store = Arc::new(Store::from_config(&cfg).expect("默认配置不落盘"));
        let health = health::Monitor::detached();
        let run_id = Arc::new("run-r20-web-v1-over".to_string());
        let (reply_tx, reply_rx) = oneshot::channel::<Result<String, String>>();
        let (started_tx, _started_rx) = oneshot::channel();
        let req = Request::AddProxy {
            proxy: Box::new(over_limit),
            reply: reply_tx,
            started: started_tx,
        };
        let (mut conn, mut peer) = v1_large_pair();
        let mut attempts = ProxyAttempts::default();
        let mut last_health = health::HealthSnapshot::new();
        let mut panel = PanelAddState::default();
        let mut ctx = request_ctx(&mut attempts, &mut last_health, &mut panel);
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            handle_request_inner(
                req, &mut conn, None, &run_id, &proxies, &store, &health, &cfg, &mut ctx,
            ),
        )
        .await
        .expect("超限 add 应在本地立刻失败，不能等 NewProxyResp 超时");
        let err = reply_rx
            .await
            .expect("回执")
            .expect_err("66,061 的 NewProxy 必须被本地拒绝");
        assert!(
            err.contains("66061") && err.contains("66060") && err.contains("超过上限"),
            "错误必须指出超限长度与上限：{err}"
        );
        assert!(
            proxies.get("over").is_none(),
            "本地拒绝后必须撤回刚塞入代理表的条目"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(100), peer.recv_msg())
                .await
                .is_err(),
            "超限消息不应向控制连接写出任何字节（否则服务端会断开整条连接）"
        );

        // 控制连接仍然健在：后续消息照常到达。
        conn.send_msg(&FrpMessage::Ping(nfrp_common::frp::msg::Ping {
            ..Default::default()
        }))
        .await
        .expect("本地拒绝超限消息后控制连接仍应可发送");
        let got = tokio::time::timeout(Duration::from_secs(3), peer.recv_msg())
            .await
            .expect("接收后续 Ping 超时")
            .expect("读取后续 Ping 出错")
            .expect("应收到后续 Ping");
        assert!(matches!(got, FrpMessage::Ping(_)), "应收到后续 Ping");
    }

    // ------------------------------------------------------------------
    // Round 21 extra（x13-web）：面板新增代理的 Web 注册状态
    // ------------------------------------------------------------------

    /// 假服务端控制面握手（NLink 协商 + ResumeResp）。
    async fn accept_control_resume_for_web_tests(
        listener: &tokio::net::TcpListener,
        run_id: &str,
    ) -> FrpConn {
        use nfrp_common::frp::conn::ServerAccept;
        use nfrp_common::nlink::frame::{Frame, FrameKind as FK, TAG_OK};
        let (stream, _) = listener.accept().await.expect("accept");
        let accepted = nfrp_common::frp::conn::server_handshake_authz_ext(
            Box::pin(stream),
            &nfrp_common::security::AuthProvider::Token(String::new()),
            run_id,
            |_| Ok(nfrp_common::security::Role::unrestricted()),
            0,
            None,
            None,
            Some(nfrp_common::nlink::compiled_caps().bits()),
        )
        .await
        .expect("handshake");
        let ServerAccept::Control { mut conn, .. } = accepted else {
            panic!("expected control");
        };
        conn.send_nlink(&Frame::new(FK::ResumeResp).with(TAG_OK, vec![1u8]))
            .await
            .expect("ResumeResp");
        conn
    }

    async fn wait_r21_event(
        rx: &mut tokio::sync::mpsc::UnboundedReceiver<&'static str>,
    ) -> &'static str {
        tokio::time::timeout(TEST_WAIT, rx.recv())
            .await
            .expect("wait event timeout")
            .expect("event channel closed")
    }

    /// 读取 `/api/status` 里某条代理的 JSON（不存在时返回 null）。
    async fn r21_status_of(hub: &Arc<Hub>, name: &str) -> serde_json::Value {
        let r = route(
            hub,
            "GET",
            "/api/status",
            &req("GET /api/status?format=nfrp HTTP/1.1\r\n\r\n"),
        )
        .await;
        assert_eq!(r.0, 200, "GET /api/status 应成功");
        let v = body_of(&r);
        v["data"]["proxies"]
            .as_array()
            .expect("proxies 必须是数组")
            .iter()
            .find(|p| p["name"] == name)
            .cloned()
            .unwrap_or(serde_json::Value::Null)
    }

    async fn r21_wait_registered(hub: &Arc<Hub>, name: &str) -> serde_json::Value {
        let mut state = serde_json::Value::Null;
        for _ in 0..1500 {
            state = r21_status_of(hub, name).await;
            if state["registered"] == serde_json::Value::Bool(true) {
                return state;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        state
    }

    /// Round 21 extra（x13-web）：主循环里收到面板 `ServerCmd(add_proxy)` 成功后，
    /// Web 的 `/api/status` 必须显示 `registered=true`（页面才会从「注册中」变成
    /// 「已注册」）。服务端 admin 路径直接注册，不会回 `NewProxyResp`；旧实现
    /// 只在 `NewProxyResp` 里写 `Hub.reg_states`，所以在线代理永远显示注册中。
    ///
    /// 同时验证后续 `remove_proxy` 成功会清掉旧注册状态，避免同名残留。
    #[tokio::test]
    #[allow(clippy::field_reassign_with_default)]
    async fn round21_panel_add_after_registration_is_registered_in_web_status() {
        use nfrp_common::frp::conn::ConnEvent;
        use nfrp_common::frp::msg::{FrpMessage, ServerCmd, CMD_ADD_PROXY, CMD_REMOVE_PROXY};
        use nfrp_common::nlink::frame::FrameKind;

        crate::tests::install_test_nlink();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (ev_tx, mut ev_rx) = mpsc::unbounded_channel::<&'static str>();
        let (go_tx, mut go_rx) = mpsc::unbounded_channel::<&'static str>();
        let panel_cfg = ProxyConfig {
            name: "panelp".into(),
            proxy_type: "tcp".into(),
            local_addr: "127.0.0.1:1".into(),
            remote_port: 7001,
            ..Default::default()
        };
        let server = tokio::spawn(async move {
            let mut conn =
                accept_control_resume_for_web_tests(&listener, "run-r21-web-panel-add").await;
            let mut add_sent = false;
            loop {
                let ev = match conn.recv_event().await {
                    Ok(ev) => ev,
                    Err(_) => break,
                };
                match ev {
                    ConnEvent::NLink(f) if f.kind == FrameKind::ResumeCommit => {
                        // 没有配置代理时，空名单的 ResumeCommit 就表示注册窗口结束。
                        if !add_sent {
                            add_sent = true;
                            conn.send_msg(&FrpMessage::ServerCmd(ServerCmd {
                                id: "r21-add".into(),
                                op: CMD_ADD_PROXY.into(),
                                proxy_name: "panelp".into(),
                                proxy: Some(serde_json::to_value(&panel_cfg).unwrap()),
                                reason: "dashboard".into(),
                                ..Default::default()
                            }))
                            .await
                            .expect("发送面板新增命令");
                        }
                    }
                    ConnEvent::NLink(_) => {}
                    ConnEvent::Closed => break,
                    ConnEvent::Msg(m) => match *m {
                        FrpMessage::ServerCmdResp(resp) if resp.id == "r21-add" => {
                            assert!(resp.error.is_empty(), "面板新增应成功：{}", resp.error);
                            let _ = ev_tx.send("add_acked");
                            // 等测试读完 /api/status 再下发删除，保证能观察到「已注册」。
                            let _ = go_rx.recv().await;
                            conn.send_msg(&FrpMessage::ServerCmd(ServerCmd {
                                id: "r21-remove".into(),
                                op: CMD_REMOVE_PROXY.into(),
                                proxy_name: "panelp".into(),
                                reason: "dashboard".into(),
                                ..Default::default()
                            }))
                            .await
                            .expect("发送面板删除命令");
                        }
                        FrpMessage::ServerCmdResp(resp) if resp.id == "r21-remove" => {
                            assert!(resp.error.is_empty(), "面板删除应成功：{}", resp.error);
                            let _ = ev_tx.send("remove_acked");
                        }
                        _ => {}
                    },
                }
            }
        });

        let mut cfg = ClientConfig::default();
        cfg.server_addr = "127.0.0.1".into();
        cfg.server_port = i64::from(port);
        cfg.tls_enable = false;
        cfg.tcp_mux = false;
        cfg.pool_count = 0;
        cfg.heartbeat_interval = 3600;
        cfg.heartbeat_timeout = 7200;
        cfg.user = "alice".into();
        cfg.nlink.enable = true;
        cfg.nlink.resume = true;
        let cfg = Arc::new(cfg);

        let health = health::Monitor::detached();
        let store = Arc::new(Store::from_config(&cfg).expect("store"));
        let proxies = ProxyTable::default();
        let (session_tx, session_rx) =
            tokio::sync::watch::channel::<Option<Arc<ClientSession>>>(None);
        let hub = Hub::new(
            cfg.clone(),
            proxies.clone(),
            store.clone(),
            health.clone(),
            session_rx,
        );
        let session = tokio::spawn(crate::session::run_session(crate::session::SessionDeps {
            cfg: cfg.clone(),
            session_tx,
            health,
            logged_in_once: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            token_source: None,
            store,
            proxies,
            hub: Some(hub.clone()),
            previous_run_id: Arc::new(std::sync::Mutex::new(None)),
            register_timeouts: crate::session::RegisterTimeouts::default(),
        }));

        assert_eq!(wait_r21_event(&mut ev_rx).await, "add_acked");
        let state = r21_wait_registered(&hub, "panelp").await;
        assert_eq!(
            state["registered"], true,
            "面板新增成功后 /api/status 必须显示 registered=true（不能一直「注册中」）：{state}"
        );
        assert_eq!(state["register_error"], "");
        assert_eq!(state["healthy"], true, "无健康检查代理按健康处理");

        go_tx.send("remove").expect("通知假服务端执行删除");
        assert_eq!(wait_r21_event(&mut ev_rx).await, "remove_acked");
        let mut cleared = false;
        for _ in 0..1500 {
            let state_gone = hub.proxies.get("panelp").is_none()
                && !hub
                    .reg_states
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .contains_key("panelp");
            if state_gone {
                cleared = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(cleared, "面板删除成功后必须同时清掉该名字的旧注册状态");
        assert!(
            r21_status_of(&hub, "panelp").await.is_null(),
            "删除成功后 /api/status 不应再列出 panelp"
        );

        session.abort();
        let _ = session.await;
        server.abort();
        let _ = server.await;
    }

    /// Round 21 extra（x13-web）：注册窗口内（初始 `NewProxy` 还没回执）由面板
    /// `ServerCmd(add_proxy)` 新增的代理同样必须立刻显示为已注册；这条路径也
    /// 不会有 `NewProxyResp` 回来。
    #[tokio::test]
    #[allow(clippy::field_reassign_with_default)]
    async fn round21_panel_add_during_registration_window_is_registered_in_web_status() {
        use nfrp_common::frp::conn::ConnEvent;
        use nfrp_common::frp::msg::{FrpMessage, ServerCmd, CMD_ADD_PROXY};
        use nfrp_common::nlink::frame::FrameKind;

        crate::tests::install_test_nlink();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (ev_tx, mut ev_rx) = mpsc::unbounded_channel::<&'static str>();
        let (go_tx, mut go_rx) = mpsc::unbounded_channel::<&'static str>();
        let panel_cfg = ProxyConfig {
            name: "panel-added".into(),
            proxy_type: "tcp".into(),
            local_addr: "127.0.0.1:1".into(),
            remote_port: 7002,
            ..Default::default()
        };
        let server = tokio::spawn(async move {
            let mut conn =
                accept_control_resume_for_web_tests(&listener, "run-r21-web-panel-add-window")
                    .await;
            let mut cmd_sent = false;
            let mut initial_replied = false;
            loop {
                let ev = match conn.recv_event().await {
                    Ok(ev) => ev,
                    Err(_) => break,
                };
                match ev {
                    ConnEvent::Msg(m) => match *m {
                        FrpMessage::NewProxy(np) if np.proxy_name == "alice.initial" => {
                            assert!(!cmd_sent, "initial 的 NewProxy 只应发送一次");
                            cmd_sent = true;
                            // 故意先不回 NewProxyResp，让注册窗口保持打开。
                            conn.send_msg(&FrpMessage::ServerCmd(ServerCmd {
                                id: "r21-window-add".into(),
                                op: CMD_ADD_PROXY.into(),
                                proxy_name: "panel-added".into(),
                                proxy: Some(serde_json::to_value(&panel_cfg).unwrap()),
                                reason: "dashboard".into(),
                                ..Default::default()
                            }))
                            .await
                            .expect("发送注册窗口内的面板新增");
                        }
                        FrpMessage::ServerCmdResp(resp) if resp.id == "r21-window-add" => {
                            assert!(resp.error.is_empty(), "面板新增应成功：{}", resp.error);
                            let _ = ev_tx.send("add_acked");
                            // 先让测试确认窗口仍开着、面板新增已显示已注册，再回初始回执。
                            let _ = go_rx.recv().await;
                            conn.send_msg(&FrpMessage::NewProxyResp(NewProxyResp {
                                proxy_name: "alice.initial".into(),
                                remote_addr: "127.0.0.1:6200".into(),
                                error: String::new(),
                                ..Default::default()
                            }))
                            .await
                            .expect("回初始 NewProxyResp");
                            initial_replied = true;
                        }
                        _ => {}
                    },
                    ConnEvent::NLink(f) if f.kind == FrameKind::ResumeCommit && initial_replied => {
                        let _ = ev_tx.send("commit");
                    }
                    ConnEvent::NLink(_) => {}
                    ConnEvent::Closed => break,
                }
            }
        });

        let mut cfg = ClientConfig::default();
        cfg.server_addr = "127.0.0.1".into();
        cfg.server_port = i64::from(port);
        cfg.tls_enable = false;
        cfg.tcp_mux = false;
        cfg.pool_count = 0;
        cfg.heartbeat_interval = 3600;
        cfg.heartbeat_timeout = 7200;
        cfg.user = "alice".into();
        cfg.nlink.enable = true;
        cfg.nlink.resume = true;
        cfg.proxies.push(ProxyConfig {
            name: "initial".into(),
            proxy_type: "tcp".into(),
            local_addr: "127.0.0.1:1".into(),
            remote_port: 6200,
            ..Default::default()
        });
        let cfg = Arc::new(cfg);

        let health = health::Monitor::detached();
        let store = Arc::new(Store::from_config(&cfg).expect("store"));
        let proxies = ProxyTable::from_iter(cfg.proxies.iter().cloned());
        let (session_tx, session_rx) =
            tokio::sync::watch::channel::<Option<Arc<ClientSession>>>(None);
        let hub = Hub::new(
            cfg.clone(),
            proxies.clone(),
            store.clone(),
            health.clone(),
            session_rx,
        );
        let session = tokio::spawn(crate::session::run_session(crate::session::SessionDeps {
            cfg: cfg.clone(),
            session_tx,
            health,
            logged_in_once: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            token_source: None,
            store,
            proxies,
            hub: Some(hub.clone()),
            previous_run_id: Arc::new(std::sync::Mutex::new(None)),
            register_timeouts: crate::session::RegisterTimeouts::default(),
        }));

        assert_eq!(wait_r21_event(&mut ev_rx).await, "add_acked");
        let state = r21_wait_registered(&hub, "panel-added").await;
        assert_eq!(
            state["registered"], true,
            "注册窗口内面板新增成功后 /api/status 必须显示 registered=true：{state}"
        );
        assert_eq!(state["register_error"], "");
        let initial = r21_status_of(&hub, "initial").await;
        assert_eq!(
            initial["registered"], false,
            "前提：初始代理还没收到 NewProxyResp，注册窗口确实仍开着：{initial}"
        );

        go_tx.send("continue").expect("放行初始代理的回执");
        assert_eq!(wait_r21_event(&mut ev_rx).await, "commit");

        session.abort();
        let _ = session.await;
        server.abort();
        let _ = server.await;
    }

    /// 直接检查 `settle_server_cmd` 的注册状态同步范围：只有成功命令改状态；
    /// `RollbackSkipped` / 失败命令必须保留原状态，且不误消费在途尝试。
    #[tokio::test]
    async fn round21_settle_server_cmd_syncs_web_reg_state_without_touching_skipped_rollbacks() {
        use crate::commands::ServerCmdOutcome;

        let cfg = Arc::new(ClientConfig {
            user: "alice".into(),
            ..Default::default()
        });
        let proxies = ProxyTable::from_iter([proxy("p")]);
        let hub = hub_with_cfg(proxies.clone(), (*cfg).clone());
        let health = hub.health.clone();
        let mut attempts = ProxyAttempts::default();
        let mut last_health = health::HealthSnapshot::new();
        let (mut conn, mut peer) = frp_pair();
        let state_of = |hub: &Arc<Hub>| {
            hub.reg_states
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get("p")
                .cloned()
        };

        // Added：记为已注册；旧尝试照旧过户为 stale。
        attempts.begin("p");
        settle_server_cmd(
            &Ok(ServerCmdOutcome::Added("p".into())),
            &proxies,
            &health,
            Some(&hub),
            &mut last_health,
            &mut attempts,
            &cfg,
            &mut conn,
        )
        .await
        .expect("settle Added");
        let st = state_of(&hub).expect("Added 后应有注册状态");
        assert!(st.registered && st.error.is_empty(), "Added 应记为已注册");
        let outcome = attempts.finish("p").expect("Added 仍应结算旧尝试");
        assert!(outcome.stale, "Added 仍须让替换前的在途尝试过期");

        // Restored：回滚成功恢复旧配置后也记为已注册（服务端已恢复旧注册）。
        hub.note_proxy_err("p", "旧错误");
        settle_server_cmd(
            &Ok(ServerCmdOutcome::Restored("p".into())),
            &proxies,
            &health,
            Some(&hub),
            &mut last_health,
            &mut attempts,
            &cfg,
            &mut conn,
        )
        .await
        .expect("settle Restored");
        let st = state_of(&hub).expect("Restored 后应有注册状态");
        assert!(
            st.registered && st.error.is_empty(),
            "Restored 应记为已注册"
        );

        // RollbackSkipped：当前条目保持不动，注册状态与在途尝试都不能被改。
        hub.note_proxy_err("p", "保持原状");
        let keep_id = attempts.begin("p");
        settle_server_cmd(
            &Ok(ServerCmdOutcome::RollbackSkipped("p".into())),
            &proxies,
            &health,
            Some(&hub),
            &mut last_health,
            &mut attempts,
            &cfg,
            &mut conn,
        )
        .await
        .expect("settle RollbackSkipped");
        let st = state_of(&hub).expect("RollbackSkipped 后状态应保留");
        assert!(
            !st.registered && st.error == "保持原状",
            "RollbackSkipped 不应改注册状态：{st:?}"
        );
        let outcome = attempts
            .finish("p")
            .expect("RollbackSkipped 不应消费在途尝试");
        assert_eq!(outcome.id, keep_id, "RollbackSkipped 不应改动尝试账本");
        assert!(!outcome.stale, "RollbackSkipped 不应把在途尝试标成 stale");

        // Err：失败命令同样不改注册状态、不消费在途尝试。
        let failed: anyhow::Result<ServerCmdOutcome> = Err(anyhow::anyhow!("模拟失败"));
        let keep_id = attempts.begin("p");
        settle_server_cmd(
            &failed,
            &proxies,
            &health,
            Some(&hub),
            &mut last_health,
            &mut attempts,
            &cfg,
            &mut conn,
        )
        .await
        .expect("settle Err");
        let st = state_of(&hub).expect("失败命令后状态应保留");
        assert!(
            !st.registered && st.error == "保持原状",
            "失败命令不应改注册状态：{st:?}"
        );
        let outcome = attempts.finish("p").expect("失败命令不应消费在途尝试");
        assert_eq!(outcome.id, keep_id, "失败命令不应改动尝试账本");
        assert!(!outcome.stale, "失败命令不应把在途尝试标成 stale");

        // Removed：清掉旧注册状态、旧尝试过期，并照旧补发 CloseProxy。
        hub.note_proxy_ok("p");
        attempts.begin("p");
        settle_server_cmd(
            &Ok(ServerCmdOutcome::Removed("p".into())),
            &proxies,
            &health,
            Some(&hub),
            &mut last_health,
            &mut attempts,
            &cfg,
            &mut conn,
        )
        .await
        .expect("settle Removed");
        assert!(state_of(&hub).is_none(), "Removed 后应清掉旧注册状态");
        let outcome = attempts.finish("p").expect("Removed 仍应结算旧尝试");
        assert!(outcome.stale, "Removed 仍须让删除前的在途尝试过期");
        let got = tokio::time::timeout(Duration::from_secs(1), peer.recv_msg())
            .await
            .expect("等 CloseProxy 超时")
            .expect("读取 CloseProxy 出错")
            .expect("应收到 CloseProxy");
        match got {
            FrpMessage::CloseProxy(cp) => assert_eq!(cp.proxy_name, "alice.p"),
            other => panic!("期望 CloseProxy，实际：{other:?}"),
        }
    }

    /// 分帧错误要回明确的 400，而不是把 `read_request` 的错误 `?` 掉直接断连。
    #[tokio::test]
    async fn 分帧非法时_handle_回_400_而不是断连() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let (mut client, server) = tokio::io::duplex(16 * 1024);
        let hub = hub_with(ProxyTable::default());
        let peer: SocketAddr = "127.0.0.1:54321".parse().unwrap();
        let task = tokio::spawn(async move {
            handle(
                server,
                peer,
                hub,
                false,
                PanelBinding {
                    scheme: "http",
                    loopback_only: true,
                },
            )
            .await
        });

        // CL=5 但 body 是一整段 JSON：旧实现会把整段交给 JSON 解析器并执行。
        client
            .write_all(
                b"POST /api/proxies/add HTTP/1.1\r\nHost: localhost\r\nX-Nfrp-Client: 1\r\n\
                  Content-Length: 5\r\n\r\n{\"name\":\"p\",\"type\":\"tcp\",\"local_addr\":\"127.0.0.1:1\"}",
            )
            .await
            .unwrap();
        let mut out = Vec::new();
        client.read_to_end(&mut out).await.unwrap();
        let text = String::from_utf8_lossy(&out);
        assert!(text.starts_with("HTTP/1.1 400 Bad Request"), "{text}");
        assert!(!text.contains("已生效"), "{text}");
        task.await.unwrap().unwrap();
    }

    /// slowloris：只发半个请求头、一直不结束，读超时后 `handle` 必须返回并
    /// 断开，而不是无限占着连接（以及并发许可）。
    #[tokio::test]
    async fn 慢速请求在读超时后断开() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let (mut client, server) = tokio::io::duplex(4096);
        let hub = hub_with(ProxyTable::default());
        let peer: SocketAddr = "127.0.0.1:54321".parse().unwrap();
        let task = tokio::spawn(handle_with_read_timeout(
            server,
            peer,
            hub,
            false,
            PanelBinding {
                scheme: "http",
                loopback_only: true,
            },
            Duration::from_millis(80),
        ));
        client
            .write_all(b"GET /api/status HTTP/1.1\r\nHost: localhost\r\n")
            .await
            .unwrap();
        // 故意不写结尾空行、也不关写方向。
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .expect("读超时后 handle 必须返回，不能无限等 slowloris")
            .unwrap()
            .unwrap();
        let mut out = Vec::new();
        let _ = client.read_to_end(&mut out).await;
        assert!(
            out.is_empty(),
            "超时应直接断开，不回半截响应：{:?}",
            String::from_utf8_lossy(&out)
        );
    }

    /// 并发闸门：默认 128；max_conns=1 时第一条慢连接占着许可，第二条完整
    /// 请求必须被立即关闭（读不到响应），而不是排到第一条 5s 读超时之后。
    #[tokio::test]
    async fn 并发连接上限满时立即关闭新连接() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        assert_eq!(MAX_WEB_CONNS, 128, "与 frps 面板同口径：128 并发");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hub = hub_with(ProxyTable::default());
        let server = tokio::spawn(run_with_limits(
            listener,
            hub,
            None,
            1,
            Duration::from_secs(5),
        ));
        let mut c1 = tokio::net::TcpStream::connect(addr).await.unwrap();
        c1.write_all(b"GET /api/status HTTP/1.1\r\nHost: localhost\r\n")
            .await
            .unwrap();
        // 给 accept + 拿 permit 一点时间。
        tokio::time::sleep(Duration::from_millis(80)).await;
        let mut c2 = tokio::net::TcpStream::connect(addr).await.unwrap();
        c2.write_all(b"GET /api/status HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut buf = Vec::new();
        // 若没有闸门，c2 会一直等到 c1 的 5s 读超时；有闸门应立即关闭。
        let _ = tokio::time::timeout(Duration::from_secs(2), c2.read_to_end(&mut buf))
            .await
            .expect("闸门满时第二条连接应被立即关闭，而不是等 5s 读超时");
        assert!(
            buf.is_empty(),
            "被闸门拒绝的连接不应收到响应：{:?}",
            String::from_utf8_lossy(&buf)
        );
        server.abort();
        let _ = server.await;
        drop(c1);
    }

    /// 起一个只服务一条连接的**真实 TCP** 管理界面，返回 `(地址, 服务端任务)`。
    ///
    /// 迟到的尾随字节/RST 只在真实 TCP 上才能复现：`duplex` 没有 RST 语义。
    async fn spawn_web_once(hub: Arc<Hub>) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (stream, peer) = listener.accept().await.expect("accept");
            let _ = handle(
                stream,
                peer,
                hub,
                false,
                PanelBinding {
                    scheme: "http",
                    loopback_only: true,
                },
            )
            .await;
        });
        (addr, task)
    }

    /// 把响应读到 EOF；失败时把错误与已读字节一起报出来 —— Windows 上旧行为
    /// 就是 `ConnectionAbortedError(10053)` + 0 字节。
    async fn read_web_response(client: &mut tokio::net::TcpStream) -> String {
        use tokio::io::AsyncReadExt as _;

        let mut out = Vec::new();
        let read = tokio::time::timeout(Duration::from_secs(3), client.read_to_end(&mut out))
            .await
            .expect("读取管理界面响应超时");
        let text = String::from_utf8_lossy(&out).into_owned();
        assert!(
            read.is_ok(),
            "读取响应失败（Windows 上通常是带着未读数据 close 触发的 RST/10053）：\
             {read:?}，已收 {} 字节：{text:?}",
            out.len()
        );
        text
    }

    /// 回归（v03-http1-framing）：2xx 之后迟到的尾随字节不能把响应冲掉。
    ///
    /// 旧实现只在 `d.code >= 400` 时 drain。`GET /api/status` 正常 200 之后，
    /// 声明长度之外多出的 1 字节在响应已写出后才到达；`handle` 直接 close
    /// 时 Windows 回 RST，客户端只看到 10053 / 空响应。
    #[tokio::test]
    async fn 成功响应后迟到的尾随字节不会冲掉_2xx() {
        use tokio::io::AsyncWriteExt as _;

        let hub = hub_with(ProxyTable::from_iter([proxy("web")]));
        let (addr, task) = spawn_web_once(hub).await;
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        client
            .write_all(b"GET /api/status?format=nfrp HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        // 先等响应写出（旧实现此时已经 close）；再发 1 个未声明的尾随字节，
        // 覆盖 verify 里 +2~+30ms 的迟到尾随场景。
        tokio::time::sleep(Duration::from_millis(20)).await;
        let _ = client.write_all(b"X").await;
        // 先等 RST 来得及到达再读 —— 旧实现下这正是响应被丢掉的窗口。
        tokio::time::sleep(Duration::from_millis(20)).await;

        let text = read_web_response(&mut client).await;
        assert!(text.starts_with("HTTP/1.1 200 OK"), "{text}");
        assert!(text.contains("\"connected\""), "首个响应体不该丢：{text}");
        tokio::time::timeout(Duration::from_secs(3), task)
            .await
            .expect("服务端任务应结束")
            .unwrap();
    }

    /// 回归（v03-http1-framing）：2xx 之后迟到的流水线下一条请求不能冲掉
    /// 首个响应；一条连接仍只处理一条请求（第二个不执行、不额外回包）。
    #[tokio::test]
    async fn 成功响应后迟到的流水线请求不会冲掉首个响应() {
        use tokio::io::AsyncWriteExt as _;

        let hub = hub_with(ProxyTable::from_iter([proxy("web")]));
        let (addr, task) = spawn_web_once(hub).await;
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        client
            .write_all(b"GET /api/status?format=nfrp HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        // 第二条请求在首个 2xx 响应写出之后（+20ms）才到，旧实现下会被 RST
        // 连累把首个响应一起冲掉。
        tokio::time::sleep(Duration::from_millis(20)).await;
        let _ = client
            .write_all(b"GET /api/proxies HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await;
        tokio::time::sleep(Duration::from_millis(20)).await;

        let text = read_web_response(&mut client).await;
        assert!(text.starts_with("HTTP/1.1 200 OK"), "{text}");
        assert!(text.contains("\"connected\""), "首个响应体不该丢：{text}");
        assert_eq!(
            text.matches("HTTP/1.1 ").count(),
            1,
            "一条连接只应回一条响应：{text}"
        );
        assert!(
            !text.contains("\"data\":["),
            "第二个请求 /api/proxies 不应被执行：{text}"
        );
        tokio::time::timeout(Duration::from_secs(3), task)
            .await
            .expect("服务端任务应结束")
            .unwrap();
    }

    // ------------------------------------------------------------------
    // Round 24：官方 client admin API 兼容（/api/visitor/{name}/config、/api/store/*）
    // ------------------------------------------------------------------

    #[test]
    fn 官方_visitor_definition_与_404_信封() {
        let base = VisitorConfig {
            name: "vis1".into(),
            visitor_type: "stcp".into(),
            server_name: "secret".into(),
            secret_key: "sk".into(),
            bind_addr: "127.0.0.1".into(),
            bind_port: 7001,
            ..Default::default()
        };
        let (code, ctype, body) = visitor_config_response(std::slice::from_ref(&base), "vis1");
        assert_eq!(code, 200);
        assert_eq!(ctype, CT_JSON);
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["name"], "vis1");
        assert_eq!(v["type"], "stcp");
        assert_eq!(v["stcp"]["name"], "vis1");
        assert_eq!(v["stcp"]["type"], "stcp");
        assert_eq!(v["stcp"]["serverName"], "secret");
        assert_eq!(v["stcp"]["secretKey"], "sk");
        assert_eq!(v["stcp"]["bindAddr"], "127.0.0.1");
        assert_eq!(v["stcp"]["bindPort"], 7001);
        assert_eq!(v["stcp"]["transport"], serde_json::json!({}));
        assert!(v["stcp"]["plugin"].is_null());
        assert!(v["stcp"].get("protocol").is_none());
        assert!(v.get("stcp").is_some() && v.get("xtcp").is_none());

        let (code, _, body) = visitor_config_response(&[], "nope");
        assert_eq!(code, 404);
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["Code"], 404);
        assert_eq!(v["Msg"], "visitor \"nope\" not found");
        let (code, _, _) = visitor_config_response(&[], "  ");
        assert_eq!(code, 400);

        // xtcp：协议 / 重试 / fallback 默认值按官方 `Complete()` 补全。
        let mut xtcp = base;
        xtcp.visitor_type = "xtcp".into();
        xtcp.bind_port = -1; // 仅作 fallback 目标（官方允许负 bindPort）
        xtcp.fallback_to = "fallback".into();
        xtcp.keep_tunnel_open = true;
        xtcp.protocol = "kcp".into();
        xtcp.transport.use_encryption = true;
        let (code, _, body) = visitor_config_response(std::slice::from_ref(&xtcp), "vis1");
        assert_eq!(code, 200);
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["type"], "xtcp");
        assert_eq!(v["xtcp"]["bindPort"], -1);
        assert_eq!(v["xtcp"]["protocol"], "kcp");
        assert_eq!(v["xtcp"]["keepTunnelOpen"], true);
        assert_eq!(v["xtcp"]["maxRetriesAnHour"], 8);
        assert_eq!(v["xtcp"]["minRetryInterval"], 90);
        assert_eq!(v["xtcp"]["fallbackTo"], "fallback");
        assert_eq!(v["xtcp"]["fallbackTimeoutMs"], 1000);
        assert_eq!(v["xtcp"]["transport"]["useEncryption"], true);
        assert!(v.get("stcp").is_none());
    }

    /// Round 28：store visitor 的官方 `VisitorDefinition` 必须能反解成 NFRP
    /// `VisitorConfig`（`POST/PUT /api/store/visitors` 请求体），并被同一套
    /// 必填 / xtcp protocol / virtual_net destinationIP 校验约束。
    #[test]
    fn 官方_visitor_definition_可转回_nfrp_配置() {
        let base = VisitorConfig {
            name: "vis1".into(),
            visitor_type: "stcp".into(),
            server_name: "secret".into(),
            server_user: "alice".into(),
            secret_key: "sk".into(),
            bind_addr: "127.0.0.1".into(),
            bind_port: 7001,
            ..Default::default()
        };
        let def = visitor_definition_json(&base);
        let back = visitor_config_from_definition(&def, Some("vis1")).expect("stcp 反解");
        assert_eq!(back.name, "vis1");
        assert_eq!(back.visitor_type, "stcp");
        assert_eq!(back.server_name, "secret");
        assert_eq!(back.server_user, "alice");
        assert_eq!(back.secret_key, "sk");
        assert_eq!(back.bind_addr, "127.0.0.1");
        assert_eq!(back.bind_port, 7001);

        let mut xtcp = base.clone();
        xtcp.visitor_type = "xtcp".into();
        xtcp.bind_port = -1;
        xtcp.protocol = "kcp".into();
        xtcp.keep_tunnel_open = true;
        xtcp.fallback_to = "fallback".into();
        xtcp.transport.use_encryption = true;
        let def = visitor_definition_json(&xtcp);
        let back = visitor_config_from_definition(&def, Some("vis1")).expect("xtcp 反解");
        assert_eq!(back.visitor_type, "xtcp");
        assert_eq!(back.bind_port, -1);
        assert_eq!(back.protocol, "kcp");
        assert!(back.keep_tunnel_open);
        assert_eq!(back.fallback_to, "fallback");
        assert_eq!(back.fallback_timeout_ms, 1000);
        assert!(back.transport.use_encryption);
        assert_eq!(back.effective_max_retries_an_hour(), 8);

        // URL 名与 body 名不一致 → 400（官方 Validate(name, isUpdate=true)）。
        assert!(visitor_config_from_definition(&def, Some("other"))
            .unwrap_err()
            .contains("visitor name in URL must match name in body"));
        // 缺 serverName / bindPort（0 视为没填）→ 校验失败。
        let mut bad = base.clone();
        bad.server_name.clear();
        assert!(visitor_config_from_definition(&visitor_definition_json(&bad), None).is_err());
        let mut bad = base.clone();
        bad.bind_port = 0;
        assert!(
            visitor_config_from_definition(&visitor_definition_json(&bad), None)
                .unwrap_err()
                .contains("bind port is required")
        );
        // xtcp protocol 只认 kcp / quic。
        let mut bad = xtcp.clone();
        bad.protocol = "tcp".into();
        assert!(visitor_config_from_definition(&visitor_definition_json(&bad), None).is_err());
        // virtual_net 插件必须带合法 destinationIP。
        let mut vnet = base;
        vnet.plugin = "virtual_net".into();
        let mut def = visitor_definition_json(&vnet);
        def["stcp"]["plugin"]["destinationIP"] = "not-an-ip".into();
        assert!(visitor_config_from_definition(&def, None)
            .unwrap_err()
            .contains("destinationIP"));
    }

    #[test]
    fn 官方_proxy_definition_可转回_nfrp_配置() {
        let tcp = proxy("demo");
        let def = crate::reload::proxy_definition_json(&tcp);
        let back = proxy_config_from_definition(&def, Some("demo")).expect("tcp 反解");
        assert_eq!(back.name, "demo");
        assert_eq!(back.proxy_type, "tcp");
        assert_eq!(back.local_addr, "127.0.0.1:80");
        assert_eq!(back.remote_port, 7000);
        assert!(back.enabled.is_none());

        let mut p = proxy("web");
        p.proxy_type = "http".into();
        p.local_addr = "127.0.0.1:8080".into();
        p.custom_domains = vec!["example.test".into()];
        p.locations = vec!["/api".into()];
        p.http_user = "u".into();
        p.http_pwd = "pass".into();
        p.host_header_rewrite = "backend".into();
        p.route_by_http_user = "u".into();
        p.bandwidth_limit = "2MB".into();
        p.bandwidth_limit_mode = "server".into();
        p.use_encryption = true;
        p.use_compression = true;
        p.group = "g".into();
        p.group_key = "gk".into();
        p.health_check_type = "http".into();
        p.health_check_url = "/healthz".into();
        p.health_check_http_headers = vec![HttpHeader {
            name: "X-Token".into(),
            value: "v".into(),
        }];
        let def = crate::reload::proxy_definition_json(&p);
        let back = proxy_config_from_definition(&def, Some("web")).expect("http 反解");
        assert_eq!(back.proxy_type, "http");
        assert_eq!(back.local_addr, "127.0.0.1:8080");
        assert_eq!(back.custom_domains, vec!["example.test"]);
        assert_eq!(back.locations, vec!["/api"]);
        assert_eq!(back.http_user, "u");
        assert_eq!(back.http_pwd, "pass");
        assert_eq!(back.host_header_rewrite, "backend");
        assert_eq!(back.route_by_http_user, "u");
        assert_eq!(back.bandwidth_limit, "2MB");
        assert_eq!(back.bandwidth_limit_mode, "server");
        assert!(back.use_encryption && back.use_compression);
        assert_eq!(back.group, "g");
        assert_eq!(back.group_key, "gk");
        assert_eq!(back.health_check_type, "http");
        assert_eq!(back.health_check_url, "/healthz");
        assert_eq!(back.health_check_http_headers[0].name, "X-Token");

        // URL 名必须与 body 一致 / 非法类型 / 缺 type block 都是 400 类错误。
        assert!(proxy_config_from_definition(&def, Some("other"))
            .unwrap_err()
            .contains("must match"));
        assert!(proxy_config_from_definition(
            &serde_json::json!({"name": "x", "type": "bogus", "bogus": {}}),
            None
        )
        .is_err());
        assert!(proxy_config_from_definition(
            &serde_json::json!({"name": "x", "type": "tcp"}),
            None
        )
        .is_err());

        // 插件字段也映射（static_file → localPath / stripPrefix）。
        let mut plugin = proxy("static");
        plugin.plugin = "static_file".into();
        plugin.plugin_local_path = "/srv/www".into();
        plugin.plugin_strip_prefix = "/assets".into();
        let def = crate::reload::proxy_definition_json(&plugin);
        // NFRP 的 static_file 要求 local_addr 为空 + plugin；反解后插件字段保留。
        let back = proxy_config_from_definition(&def, Some("static")).expect("plugin 反解");
        assert_eq!(back.plugin, "static_file");
        assert_eq!(back.plugin_local_path, "/srv/www");
        assert_eq!(back.plugin_strip_prefix, "/assets");

        // Round 25 finding：SOCKS5 的凭据字段是 username/password，必须映射到
        // plugin_user/plugin_passwd；只读 httpUser/httpPassword 会让往返后认证消失。
        let mut socks = proxy("socks");
        socks.plugin = "socks5".into();
        socks.plugin_user = "alice".into();
        socks.plugin_passwd = "s3cret".into();
        let def = crate::reload::proxy_definition_json(&socks);
        assert_eq!(def["tcp"]["plugin"]["username"], "alice");
        assert_eq!(def["tcp"]["plugin"]["password"], "s3cret");
        let back = proxy_config_from_definition(&def, Some("socks")).expect("socks5 反解");
        assert_eq!(back.plugin, "socks5");
        assert_eq!(back.plugin_user, "alice");
        assert_eq!(back.plugin_passwd, "s3cret");

        // 只配密码（或只配用户名）也要按 socks5 字段读，不能误读 httpUser。
        let only_pw = serde_json::json!({
            "name": "socks-pw",
            "type": "tcp",
            "tcp": { "plugin": { "type": "socks5", "password": "pw-only" } }
        });
        let back = proxy_config_from_definition(&only_pw, None).expect("socks5 仅密码反解");
        assert_eq!(back.plugin_user, "");
        assert_eq!(back.plugin_passwd, "pw-only");

        // http_proxy 仍用 httpUser / httpPassword，不能被 socks5 分支带偏。
        let mut hp = proxy("hp");
        hp.plugin = "http_proxy".into();
        hp.plugin_user = "bob".into();
        hp.plugin_passwd = "hunter2".into();
        let def = crate::reload::proxy_definition_json(&hp);
        let back = proxy_config_from_definition(&def, Some("hp")).expect("http_proxy 反解");
        assert_eq!(back.plugin, "http_proxy");
        assert_eq!(back.plugin_user, "bob");
        assert_eq!(back.plugin_passwd, "hunter2");

        // r28-store-compat：`https2http` / `https2https` 的 `enableHTTP2: false`
        // 必须经过官方 ProxyDefinition 往返保留；否则 store 写盘会省略该字段，
        // 官方默认又变回 true。
        let mut h2 = proxy("h2off");
        h2.proxy_type = "https".into();
        h2.plugin = "https2http".into();
        h2.plugin_enable_http2 = Some(false);
        let def = crate::reload::proxy_definition_json(&h2);
        assert_eq!(def["https"]["plugin"]["enableHTTP2"], false);
        let back = proxy_config_from_definition(&def, Some("h2off")).expect("https2http 反解");
        assert_eq!(back.plugin_enable_http2, Some(false));
        h2.plugin_enable_http2 = None;
        let def = crate::reload::proxy_definition_json(&h2);
        assert_eq!(def["https"]["plugin"]["enableHTTP2"], true, "官方默认 true");
        let back = proxy_config_from_definition(&def, Some("h2off")).expect("默认反解");
        assert_eq!(back.plugin_enable_http2, Some(true));
    }

    #[tokio::test]
    async fn 官方_store_未启用时回_404_store_disabled() {
        let hub = hub_with(ProxyTable::default());
        for path in [
            "/api/store/proxies",
            "/api/store/proxies/anything",
            "/api/store/visitors",
            "/api/store/visitors/anything",
        ] {
            let r = route(
                &hub,
                "GET",
                path,
                &req(&format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n")),
            )
            .await;
            assert_eq!(r.0, 404, "{path}");
            let v = body_of(&r);
            assert_eq!(v["Code"], 404, "{path}");
            assert_eq!(v["Msg"], "store disabled: store API is disabled", "{path}");
        }
    }

    #[tokio::test]
    async fn 官方_store_读写持久化代理() {
        let dir = std::env::temp_dir().join(format!(
            "nfrp-web-r24-store-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = ClientConfig {
            store: nfrp_common::config::StoreConfig {
                path: dir.join("store.json").display().to_string(),
            },
            ..Default::default()
        };
        let hub = hub_with_cfg(ProxyTable::default(), cfg);
        let call = |method: &'static str, path: &'static str, body: String| {
            let hub = hub.clone();
            async move {
                let raw = if body.is_empty() {
                    format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\n\r\n")
                } else {
                    format!(
                        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    )
                };
                route(&hub, method, path, &req(&raw)).await
            }
        };

        // 空 store：官方 `{"proxies":[]}`。
        let r = call("GET", "/api/store/proxies", String::new()).await;
        assert_eq!(r.0, 200);
        assert_eq!(body_of(&r), serde_json::json!({"proxies": []}));
        let r = call("GET", "/api/store/visitors", String::new()).await;
        assert_eq!(r.0, 200);
        assert_eq!(body_of(&r), serde_json::json!({"visitors": []}));
        let r = call("GET", "/api/store/proxies/nope", String::new()).await;
        assert_eq!(r.0, 404);
        assert_eq!(body_of(&r)["Msg"], "not found: proxy \"nope\"");

        // 直接写进 store（模拟重启后恢复 / 运行中持久化），检查 GET 详情与列表。
        let mut stored = proxy("stored");
        stored.local_addr = "127.0.0.1:8080".into();
        stored.remote_port = 7010;
        hub.store.put_local(&stored).expect("写 store");
        hub.proxies
            .insert_dynamic(stored.clone())
            .expect("插入本地表");
        let r = call("GET", "/api/store/proxies", String::new()).await;
        assert_eq!(r.0, 200);
        let v = body_of(&r);
        assert_eq!(v["proxies"].as_array().unwrap().len(), 1);
        assert_eq!(v["proxies"][0]["name"], "stored");
        assert_eq!(v["proxies"][0]["type"], "tcp");
        assert_eq!(v["proxies"][0]["tcp"]["remotePort"], 7010);
        let r = call("GET", "/api/store/proxies/stored", String::new()).await;
        assert_eq!(r.0, 200);
        assert_eq!(body_of(&r)["name"], "stored");

        // PUT：没有控制会话（离线）也能生效 —— 换本地表 + store（官方 reload 语义）。
        let mut changed = stored.clone();
        changed.remote_port = 7020;
        let body = crate::reload::proxy_definition_json(&changed).to_string();
        let r = call("PUT", "/api/store/proxies/stored", body).await;
        assert_eq!(r.0, 200, "{r:?}");
        assert_eq!(body_of(&r)["tcp"]["remotePort"], 7020);
        assert_eq!(hub.store.dynamic()[0].proxy.remote_port, 7020);
        assert_eq!(
            hub.proxies.get("stored").expect("仍在本地表").remote_port,
            7020
        );
        // PUT 的 URL 名与 body 不一致 → 400（官方 Validate 先于 NotFound）。
        let body = crate::reload::proxy_definition_json(&changed).to_string();
        let r = call("PUT", "/api/store/proxies/other", body).await;
        assert_eq!(r.0, 400);
        assert!(body_of(&r)["Msg"]
            .as_str()
            .unwrap()
            .contains("proxy name in URL must match name in body"));

        // PUT 不存在的条目 → 404。
        let mut missing = proxy("missing");
        missing.remote_port = 7030;
        let body = crate::reload::proxy_definition_json(&missing).to_string();
        let r = call("PUT", "/api/store/proxies/missing", body).await;
        assert_eq!(r.0, 404);
        // POST：没有控制会话时仍成功（官方 store API 不依赖连接）且确实落 store。
        let body = crate::reload::proxy_definition_json(&proxy("newone")).to_string();
        let r = call("POST", "/api/store/proxies", body).await;
        assert_eq!(r.0, 200, "离线 store POST 应生效：{r:?}");
        assert_eq!(body_of(&r)["name"], "newone");
        assert_eq!(hub.store.dynamic().len(), 2);
        assert!(hub.proxies.get("newone").is_some());

        // visitor store：官方 VisitorDefinition 形状的列表 / 详情 / 增改删。
        let r = call("GET", "/api/store/visitors/v", String::new()).await;
        assert_eq!(r.0, 404);
        assert_eq!(body_of(&r)["Msg"], "not found: visitor \"v\"");
        let mut vis = VisitorConfig {
            name: "v".into(),
            visitor_type: "stcp".into(),
            server_name: "secret".into(),
            secret_key: "sk".into(),
            bind_addr: "127.0.0.1".into(),
            bind_port: 7001,
            ..Default::default()
        };
        let vis_body = visitor_definition_json(&vis).to_string();
        let r = call("POST", "/api/store/visitors", vis_body.clone()).await;
        assert_eq!(r.0, 200, "store visitor POST 应成功：{r:?}");
        assert_eq!(body_of(&r)["name"], "v");
        assert_eq!(body_of(&r)["type"], "stcp");
        assert_eq!(body_of(&r)["stcp"]["bindPort"], 7001);
        assert_eq!(
            hub.store
                .get_visitor("v")
                .expect("visitor 已落 store")
                .visitor
                .bind_port,
            7001
        );
        let r = call("GET", "/api/store/visitors", String::new()).await;
        assert_eq!(r.0, 200);
        let v = body_of(&r);
        assert_eq!(v["visitors"].as_array().unwrap().len(), 1);
        assert_eq!(v["visitors"][0]["name"], "v");
        let r = call("GET", "/api/store/visitors/v", String::new()).await;
        assert_eq!(r.0, 200);
        assert_eq!(body_of(&r)["stcp"]["serverName"], "secret");

        // 重名 POST → 409；URL/body 名字不一致 → 400；PUT 不存在 → 404。
        let r = call("POST", "/api/store/visitors", vis_body.clone()).await;
        assert_eq!(r.0, 409, "{r:?}");
        assert!(body_of(&r)["Msg"]
            .as_str()
            .unwrap()
            .contains("visitor \"v\" already exists"));
        vis.bind_port = 7002;
        let updated_body = visitor_definition_json(&vis).to_string();
        let r = call("PUT", "/api/store/visitors/other", updated_body.clone()).await;
        assert_eq!(r.0, 400);
        assert!(body_of(&r)["Msg"]
            .as_str()
            .unwrap()
            .contains("visitor name in URL must match name in body"));
        let mut missing_vis = vis.clone();
        missing_vis.name = "missing".into();
        let r = call(
            "PUT",
            "/api/store/visitors/missing",
            visitor_definition_json(&missing_vis).to_string(),
        )
        .await;
        assert_eq!(r.0, 404);
        let r = call("PUT", "/api/store/visitors/v", updated_body).await;
        assert_eq!(r.0, 200, "{r:?}");
        assert_eq!(body_of(&r)["stcp"]["bindPort"], 7002);
        assert_eq!(hub.store.get_visitor("v").unwrap().visitor.bind_port, 7002);

        // 缺 bindPort 的非法定义 → 400；DELETE → 200 空 body，再删 → 404。
        let bad = serde_json::json!({
            "name": "bad",
            "type": "stcp",
            "stcp": {"serverName": "secret", "secretKey": "sk"}
        });
        let r = call("POST", "/api/store/visitors", bad.to_string()).await;
        assert_eq!(r.0, 400, "{r:?}");
        assert!(body_of(&r)["Msg"]
            .as_str()
            .unwrap()
            .contains("bind port is required"));
        let r = call("DELETE", "/api/store/visitors/v", String::new()).await;
        assert_eq!(r.0, 200);
        assert!(r.2.is_empty(), "官方 DeleteStoreVisitor 成功回空 body");
        assert!(hub.store.get_visitor("v").is_none());
        let r = call("DELETE", "/api/store/visitors/v", String::new()).await;
        assert_eq!(r.0, 404);

        // DELETE：成功 200 空 body，随后详情 404；另一个条目不受影响。
        let r = call("DELETE", "/api/store/proxies/stored", String::new()).await;
        assert_eq!(r.0, 200);
        assert!(r.2.is_empty(), "官方 DeleteStoreProxy 成功回空 body");
        assert_eq!(hub.store.dynamic().len(), 1);
        assert!(hub.proxies.get("stored").is_none());
        let r = call("GET", "/api/store/proxies/stored", String::new()).await;
        assert_eq!(r.0, 404);
        let r = call("DELETE", "/api/store/proxies/stored", String::new()).await;
        assert_eq!(r.0, 404);
        let r = call("DELETE", "/api/store/proxies/newone", String::new()).await;
        assert_eq!(r.0, 200);
        assert!(hub.store.dynamic().is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Round 25 finding：官方 store API 往返 SOCKS5 时必须保留 username/password。
    #[tokio::test]
    async fn 官方_store_socks5_凭证往返保留() {
        let dir = std::env::temp_dir().join(format!(
            "nfrp-web-r25-store-socks5-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = ClientConfig {
            store: nfrp_common::config::StoreConfig {
                path: dir.join("store.json").display().to_string(),
            },
            ..Default::default()
        };
        let hub = hub_with_cfg(ProxyTable::default(), cfg);

        let mut socks = proxy("s5");
        socks.plugin = "socks5".into();
        socks.plugin_user = "alice".into();
        socks.plugin_passwd = "s3cret".into();

        // POST /api/store/proxies：创建后响应、store 与运行表都带凭据。
        let body = crate::reload::proxy_definition_json(&socks).to_string();
        let raw = format!(
            "POST /api/store/proxies HTTP/1.1\r\nHost: localhost\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let r = route(&hub, "POST", "/api/store/proxies", &req(&raw)).await;
        assert_eq!(r.0, 200, "socks5 store POST 应成功：{r:?}");
        let created = body_of(&r);
        assert_eq!(created["tcp"]["plugin"]["username"], "alice");
        assert_eq!(created["tcp"]["plugin"]["password"], "s3cret");
        let stored = hub.store.dynamic();
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].proxy.plugin, "socks5");
        assert_eq!(stored[0].proxy.plugin_user, "alice");
        assert_eq!(stored[0].proxy.plugin_passwd, "s3cret");
        let live = hub.proxies.get("s5").expect("socks5 应进入运行表");
        assert_eq!(live.plugin_user, "alice");
        assert_eq!(live.plugin_passwd, "s3cret");
        match crate::plugin::Plugin::from_proxy(&live) {
            Some(Ok(crate::plugin::Plugin::Socks5 { user, passwd })) => {
                assert_eq!(user, "alice");
                assert_eq!(passwd, "s3cret");
            }
            _ => panic!("socks5 插件应以带凭据的方式构造"),
        }

        // GET /api/store/proxies/{name} 也回官方 username/password 字段。
        let r = route(
            &hub,
            "GET",
            "/api/store/proxies/s5",
            &req("GET /api/store/proxies/s5 HTTP/1.1\r\nHost: localhost\r\n\r\n"),
        )
        .await;
        assert_eq!(r.0, 200, "{r:?}");
        let got = body_of(&r);
        assert_eq!(got["tcp"]["plugin"]["username"], "alice");
        assert_eq!(got["tcp"]["plugin"]["password"], "s3cret");

        // PUT /api/store/proxies/{name}：改密码 / 用户名后仍需保留。
        socks.plugin_user = "bob".into();
        socks.plugin_passwd = "new-secret".into();
        let body = crate::reload::proxy_definition_json(&socks).to_string();
        let raw = format!(
            "PUT /api/store/proxies/s5 HTTP/1.1\r\nHost: localhost\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let r = route(&hub, "PUT", "/api/store/proxies/s5", &req(&raw)).await;
        assert_eq!(r.0, 200, "socks5 store PUT 应成功：{r:?}");
        let updated = body_of(&r);
        assert_eq!(updated["tcp"]["plugin"]["username"], "bob");
        assert_eq!(updated["tcp"]["plugin"]["password"], "new-secret");
        assert_eq!(hub.store.dynamic()[0].proxy.plugin_user, "bob");
        assert_eq!(hub.store.dynamic()[0].proxy.plugin_passwd, "new-secret");
        let live = hub.proxies.get("s5").expect("socks5 仍在运行表");
        assert_eq!(live.plugin_user, "bob");
        assert_eq!(live.plugin_passwd, "new-secret");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 测试用：构造一个“会话在线”的 Hub 和一个能处理 RemoveProxy/AddProxy
    /// 请求的 worker（走真实 `handle_request_inner` / `process_add_request`）。
    async fn hub_with_online_worker(
        cfg: Arc<ClientConfig>,
        proxies: ProxyTable,
        store: Arc<Store>,
        health: Arc<health::Monitor>,
        run_id: Arc<String>,
    ) -> (
        Arc<Hub>,
        tokio::sync::watch::Sender<Option<Arc<ClientSession>>>,
        tokio::task::JoinHandle<()>,
    ) {
        let link = crate::link::ServerLink::open(cfg.clone(), None)
            .await
            .expect("构造测试控制链路");
        let session = Arc::new(ClientSession {
            link: Arc::new(link),
            run_id: run_id.clone(),
            p2p: None,
        });
        let (session_tx, session_rx) = tokio::sync::watch::channel(Some(session));
        let hub = Hub::new(
            cfg.clone(),
            proxies.clone(),
            store.clone(),
            health.clone(),
            session_rx,
        );
        let (req_tx, mut req_rx) = mpsc::unbounded_channel::<Request>();
        hub.attach_session(req_tx);
        let worker = tokio::spawn(async move {
            while let Some(req) = req_rx.recv().await {
                match req {
                    Request::AddProxy {
                        proxy,
                        reply,
                        started,
                    } => {
                        process_add_request(
                            Request::AddProxy {
                                proxy,
                                reply,
                                started,
                            },
                            Duration::ZERO,
                            proxies.clone(),
                            store.clone(),
                            health.clone(),
                            cfg.clone(),
                            run_id.clone(),
                        )
                        .await;
                    }
                    Request::RemoveProxy {
                        name,
                        reply,
                        started,
                    } => {
                        let (mut conn, _peer) = frp_pair();
                        let mut attempts = ProxyAttempts::default();
                        let mut last_health = health::HealthSnapshot::new();
                        let mut panel = PanelAddState::default();
                        let mut ctx = request_ctx(&mut attempts, &mut last_health, &mut panel);
                        handle_request_inner(
                            Request::RemoveProxy {
                                name,
                                reply,
                                started,
                            },
                            &mut conn,
                            None,
                            &run_id,
                            &proxies,
                            &store,
                            &health,
                            &cfg,
                            &mut ctx,
                        )
                        .await;
                    }
                }
            }
        });
        (hub, session_tx, worker)
    }

    /// Round 25 finding：store DELETE 必须要求条目在 store 里；配置与 store
    /// 同名时配置优先，删 store 行不能把运行中的配置代理摘掉。PUT 同理。
    #[tokio::test]
    async fn 官方_store_删除只作用于_store_且配置优先() {
        let dir = std::env::temp_dir().join(format!(
            "nfrp-web-r25-store-delete-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let cfg = Arc::new(ClientConfig {
            user: "alice".into(),
            tcp_mux: false,
            tls_enable: false,
            store: nfrp_common::config::StoreConfig {
                path: dir.join("store.json").display().to_string(),
            },
            ..Default::default()
        });

        // 离线路径：配置里存在但 store 没有 → 404（旧代码 500），配置代理仍在。
        let offline_proxies = ProxyTable::from_iter([proxy("cfg-only")]);
        let offline_hub = hub_with_cfg(offline_proxies.clone(), (*cfg).clone());
        let r = route(
            &offline_hub,
            "DELETE",
            "/api/store/proxies/cfg-only",
            &req("DELETE /api/store/proxies/cfg-only HTTP/1.1\r\nHost: localhost\r\n\r\n"),
        )
        .await;
        assert_eq!(r.0, 404, "配置代理不在 store 里应 404：{r:?}");
        assert!(
            offline_proxies.get("cfg-only").is_some(),
            "配置代理不能被 store DELETE 摘掉"
        );

        // 在线路径：真实 RemoveProxy / AddProxy 处理器。
        let mut shadow_cfg = proxy("shadow");
        shadow_cfg.remote_port = 7101;
        shadow_cfg.local_addr = "127.0.0.1:7101".into();
        let mut shadow_store = shadow_cfg.clone();
        shadow_store.remote_port = 7202;
        shadow_store.local_addr = "127.0.0.1:7202".into();
        let dyn_proxy = proxy("dyn");

        let proxies = ProxyTable::from_iter([proxy("cfg-only"), shadow_cfg.clone()]);
        proxies.load_dynamic([dyn_proxy.clone()]);
        let store = Arc::new(Store::from_config(&cfg).unwrap());
        store.put_local(&shadow_store).expect("写入同名 store 行");
        store.put_local(&dyn_proxy).expect("写入动态 store 行");
        let health = health::Monitor::start(&cfg);
        let run_id = Arc::new("run-web-store-delete".to_string());
        let (hub, _session_tx, worker) = hub_with_online_worker(
            cfg.clone(),
            proxies.clone(),
            store.clone(),
            health.clone(),
            run_id,
        )
        .await;

        // 配置和 store 同名：PUT 只更新 store 行，运行态保持配置代理。
        let mut updated_shadow = shadow_store.clone();
        updated_shadow.remote_port = 7999;
        updated_shadow.local_addr = "127.0.0.1:7999".into();
        let body = crate::reload::proxy_definition_json(&updated_shadow).to_string();
        let raw = format!(
            "PUT /api/store/proxies/shadow HTTP/1.1\r\nHost: localhost\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let r = route(&hub, "PUT", "/api/store/proxies/shadow", &req(&raw)).await;
        assert_eq!(r.0, 200, "配置优先的 store PUT 应成功：{r:?}");
        assert_eq!(body_of(&r)["tcp"]["remotePort"], 7999);
        let stored_shadow = store
            .dynamic()
            .into_iter()
            .find(|s| s.proxy.name == "shadow")
            .expect("store 行存在");
        assert_eq!(stored_shadow.proxy.remote_port, 7999);
        let live = proxies.get("shadow").expect("配置代理仍在运行表");
        assert_eq!(live.remote_port, 7101, "运行态仍应是配置代理：{live:?}");
        assert_eq!(
            proxies.origin_of("shadow"),
            Some(ProxyOrigin::Config),
            "配置代理来源不能被 PUT 改成 Dynamic"
        );

        // 配置与 store 同名：DELETE 只删 store 行，配置代理继续运行。
        let r = route(
            &hub,
            "DELETE",
            "/api/store/proxies/shadow",
            &req("DELETE /api/store/proxies/shadow HTTP/1.1\r\nHost: localhost\r\n\r\n"),
        )
        .await;
        assert_eq!(r.0, 200, "删除被配置覆盖的 store 行应 200：{r:?}");
        assert!(r.2.is_empty());
        assert!(
            !store.dynamic().iter().any(|s| s.proxy.name == "shadow"),
            "store 行应已删除"
        );
        let live = proxies
            .get("shadow")
            .expect("配置代理不能被 store DELETE 摘掉");
        assert_eq!(live.remote_port, 7101);
        assert_eq!(proxies.origin_of("shadow"), Some(ProxyOrigin::Config));

        // 仅配置存在、不在 store：在线也 404，且不能发 RemoveProxy 摘掉配置代理。
        let r = route(
            &hub,
            "DELETE",
            "/api/store/proxies/cfg-only",
            &req("DELETE /api/store/proxies/cfg-only HTTP/1.1\r\nHost: localhost\r\n\r\n"),
        )
        .await;
        assert_eq!(r.0, 404, "在线删仅配置代理应 404：{r:?}");
        assert!(
            proxies.get("cfg-only").is_some(),
            "在线 store DELETE 不能摘掉配置代理"
        );

        // 正常动态条目：store DELETE 仍要删运行表 + store，并通知服务端。
        let r = route(
            &hub,
            "DELETE",
            "/api/store/proxies/dyn",
            &req("DELETE /api/store/proxies/dyn HTTP/1.1\r\nHost: localhost\r\n\r\n"),
        )
        .await;
        assert_eq!(r.0, 200, "动态 store 条目应可删除：{r:?}");
        assert!(proxies.get("dyn").is_none(), "动态代理应从运行表移除");
        assert!(
            !store.dynamic().iter().any(|s| s.proxy.name == "dyn"),
            "动态代理应从 store 移除"
        );

        worker.abort();
        let _ = worker.await;
        let _ = std::fs::remove_dir_all(&dir);
    }
}
