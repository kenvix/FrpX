//! 控制会话生命周期：登录握手、代理注册、心跳与消息分发。
//!
//! 职责：`run_session` 驱动一条控制连接从 `ServerLink::open` 到断线；
//! `handshake_once` 负责（可回退的）登录握手；`handle_nlink_frame` 处理 NLink
//! 扩展帧；`resolve_uploaded_proxy` / `current_credential` 供工作连接与 visitor 复用。
//! 并发/所有权契约：会话任务独占 `FrpConn`；`session_tx` 向 visitor 广播当前会话，
//! `web_tx` 由面板写入、会话循环消费；`logged_in_once` 与 main 的重连循环共享
//! （原子 Bool），`ServerLink` 由本模块创建并以 `Arc` 外发。
//! 不变量：服务端下发的代理名一律是线上全名 `{user}.{name}`，查本地表前必须过
//! `resolve_uploaded_proxy`；登录成功后 `logged_in_once` 置真，首登失败计数不再累加。

use std::{
    collections::{HashMap, HashSet, VecDeque},
    sync::Arc,
    time::Duration,
};

use anyhow::{anyhow, bail, Context, Result};
use nfrp_common::{
    config::{ClientConfig, ProxyConfig},
    frp::{
        conn::{self, FrpConn},
        msg::{self, CloseProxy, FrpMessage, NewProxy, NewProxyResp, Ping},
    },
    security::Credential,
    util,
};
use tokio::time::interval;
use tracing::{debug, error, info, warn};

use crate::{
    commands::{apply_server_cmd, effective_new_proxy, PanelAddState, ServerCmdOutcome},
    health,
    link::{spawn_quic_migrator, ServerLink},
    login_stage_timeout, nlink, p2p, registry, store, visitor, web,
    work_conn::spawn_work_conn,
};

/// 当前有效的控制会话。visitor 需要用它开新连接、拿 run_id。
pub(crate) struct ClientSession {
    pub(crate) link: Arc<ServerLink>,
    pub(crate) run_id: Arc<String>,
    /// xtcp 打洞上下文；未配置 `p2p_port` 时为 None（xtcp 只走中继）。
    pub(crate) p2p: Option<Arc<p2p::P2PRoute>>,
}

/// 会话结束时清掉本会话的 P2P 隧道管理器。
///
/// 用 Drop guard 而不是在 `run_session` 末尾手写：登录后注册、心跳等任何
/// `?` 提前返回，以及 main 的 `select!` 取消 future，都会自动走到这里。
/// 只清本会话 `P2PRoute::generation` 名下的条目，不影响别的会话。
struct P2PTunnelSessionGuard {
    generation: u64,
}

impl Drop for P2PTunnelSessionGuard {
    fn drop(&mut self) {
        visitor::clear_tunnel_managers(self.generation);
    }
}

/// 建立一次完整的控制连接会话，直到连接断开或出错。
/// 把一条代理配置搬成线协议里的 `NewProxy` 消息。
///
/// 单独抽成函数是为了**能测**：这段映射以前内联在注册流程里，
/// 于是新增配置字段（`group` / `group_key`）时忘了搬进消息体，
/// 服务端单测测的是注册表、客户端也没有对应用例，最后是端到端冒烟才把它翻出来。
///
/// # `proxy_name` 必须带 `{user}.` 前缀
///
/// 官方 frpc 上线用的名字**不是**配置里的 `name`，而是
/// `naming.AddUserPrefix(clientCfg.User, name)` 的结果（`client/proxy/proxy_wrapper.go`
/// 的 `wireName` 字段）。`user = '2569'` + `name = 'c046…'`，线上就是 `2569.c046…`。
///
/// 第三方平台（LoliaFRP 等）正是拿这个**全名**去查隧道的，发原始名过去它查不到，
/// 只会回一句「FRPC 配置文件错误,请检查后重试,请反馈给管理员以解决这个问题」。
///
/// ## 这个坑已经踩过一次，别再踩
///
/// 官方 frpc 的日志是
/// `[dump-run-id] proxy added: [c0462d9ce7e44bce97e626c4ae880905]` —— **不带前缀**，
/// 很容易据此以为线上也不带，然后把这里的前缀删掉（真发生过）。
///
/// 其实那行日志打的是 `pm.proxies` 的 key，也就是配置里的原始 `name`
/// （`client/proxy/proxy_manager.go`：`name := cfg.GetBaseConfig().Name`），
/// 跟真正发出去的 `wireName` 根本不是一回事。
///
/// ## 怎么才不会再搞错
///
/// 别读日志猜，**抓包**：用 [`server/examples/dump_frpc.rs`] 当假 frps
/// （`cargo run -p nfrp-server --example dump_frpc -- 17777`），把官方 frpc 的
/// `serverAddr` 指过去，它会把你收到的每个消息原样打成 JSON，`proxy_name`
/// 带不带前缀一眼就能看清。
///
/// 抓之前记得在待测配置里关掉两个传输层开关，否则连魔术字都对不上：
///
/// ```toml
/// [transport]
/// tcpMux = false          # 默认 true，会把控制连接塞进 yamux
/// wireProtocol = "v2"     # 默认 v1，发的是 `6f`（'o' = TypeLogin），没有魔术字
///
/// [transport.tls]
/// enable = false          # 默认 true，首字节是 TLS ClientHello
/// ```
///
/// 服务端那边保持**幂等**（收到原始名或带前缀的名字都会被补成带前缀的），
/// 所以老客户端直接发原始名也不会坏 —— 见 `server/src/serve.rs`。
/// 把服务端下发的**线上全名**翻译回本地配置里的原始代理名，并取出配置。
///
/// 命名契约（与官方 frp 一致，别改）：
/// - 客户端 `NewProxy.proxy_name` 发的是**线上全名** `{user}.{name}`（见 `NewProxy::from_config`）；
/// - 服务端回显（`NewProxyResp`）与主动下发（`StartWorkConn`、`NatHoleClient`）
///   用的**也是同一个全名**；
/// - 而本地映射表 [`run_session`] 里是按配置里的**原始 `name`** 建的。
///
/// 所以**凡是拿服务端下发的 `proxy_name` 查本地表的地方，都必须过这个函数**。
/// 这个坑踩过两次：先修了 `NewProxyResp` 和 `StartWorkConn`，漏了 `NatHoleClient`
/// —— 表现为 provider 打印「收到未知代理的打洞通知，忽略」，xtcp **静默退化成中继**：
/// 数据还是通的，只有「有没有走 P2P 直连」这条断言会红（本机冒烟第 4 项）。
pub(crate) fn resolve_uploaded_proxy(
    user: &str,
    wire_name: &str,
    proxies: &registry::ProxyTable,
) -> Option<(String, Arc<ProxyConfig>)> {
    // 先按服务端确认的插件改写别名匹配，再退回剥 `{user}.` 前缀的旧规则。
    proxies.resolve_uploaded(user, wire_name)
}

/// 取本次连接要用的登录凭证。
///
/// - token 方式：直接用配置里的共享密钥（真正上线时会派生 `privilege_key`）；
/// - OIDC 方式：**现取**一次 access token。绝不能缓存到调用方 ——
///   token 会过期，复用上一次的会让"重连"变成"拿过期 token 再失败一次"。
///   `TokenSource` 自己带缓存，没到期时不会真去打 IdP。
/// - 两种方式的控制通道密钥都来自配置里解析后的 `auth.token`（OIDC-only 时为空），
///   与官方 `ClientAuth.EncryptionKey()` 一致；access token 只用于登录认证。
///
/// 抽成函数是因为 VirtualNet 也要用同一套凭证（见 `vnet.rs`）——
/// 两边各写一遍的话，"OIDC 的 privilege_key 是原样 token"这条语义迟早会在
/// 其中一边漏掉（这个坑在 `security.rs` 的注释里专门标过）。
pub(crate) async fn current_credential(
    cfg: &ClientConfig,
    token_source: &Option<Arc<nfrp_common::auth::oidc::TokenSource>>,
) -> Result<nfrp_common::security::Credential> {
    let control_token = cfg.effective_token().to_string();
    Ok(match token_source {
        Some(src) => nfrp_common::security::Credential::Oidc {
            access_token: src
                .token()
                .await
                .context("向 IdP 换取 OIDC access token 失败")?,
            // 官方即使 method=oidc 也用解析后的 auth.token 当 EncryptionKey；
            // 绝不能把 access token 混进控制通道密钥里。
            token: control_token,
        },
        None => nfrp_common::security::Credential::Token(control_token),
    })
}

/// 初始注册窗口的两个独立时限。
///
/// 旧实现只有一个 15 秒的「等不到下一条回执」窗口，且从**开始写**就起算：
/// 大 `NewProxy` 在慢速 / 堵塞的上行上还没写完就先超时了。拆成两个：
///
/// * `reply`：写缓冲排空（或有写入进展 / 收到事件）后，等待下一条
///   `NewProxyResp` / 控制事件的空闲时限；
/// * `write_stall`：outbox 里还有数据、但连续这么久没有任何写入进展，
///   才判定为写停滞（慢但一直在动的上行不会因此被断开）。
///
/// 生产默认回执 15s、写停滞 30s（写停滞含 TCP 重传退避，给慢链路更宽余量，
/// 但仍是一个独立的上界）；单测可以缩短，以真实 socket 验证停滞与慢链路。
#[derive(Debug, Clone, Copy)]
pub(crate) struct RegisterTimeouts {
    pub(crate) reply: Duration,
    pub(crate) write_stall: Duration,
}

impl Default for RegisterTimeouts {
    fn default() -> Self {
        Self {
            reply: Duration::from_secs(15),
            write_stall: Duration::from_secs(30),
        }
    }
}

/// 一次控制会话需要的全部外部依赖。
///
/// 打成一个结构体而不是摊成八个参数：会话每重连一次就要跑一遍，
/// 而依赖永远只有这一组 —— 摊平只会让调用点越来越难读
/// （也过不了 clippy 的参数个数上限）。
pub(crate) struct SessionDeps {
    pub(crate) cfg: Arc<ClientConfig>,
    pub(crate) session_tx: tokio::sync::watch::Sender<Option<Arc<ClientSession>>>,
    pub(crate) health: Arc<health::Monitor>,
    pub(crate) logged_in_once: Arc<std::sync::atomic::AtomicBool>,
    pub(crate) token_source: Option<Arc<nfrp_common::auth::oidc::TokenSource>>,
    pub(crate) store: Arc<store::Store>,
    pub(crate) proxies: registry::ProxyTable,
    pub(crate) hub: Option<Arc<web::Hub>>,
    /// 上次登录成功时服务端下发的 run_id；下次连控制连接时放进 Login.run_id，
    /// 让服务端像官方 frps 一样替换仍半开的旧会话。
    pub(crate) previous_run_id: Arc<std::sync::Mutex<Option<String>>>,
    /// 初始注册窗口的回复 / 写停滞时限（生产用默认值，单测可缩短）。
    pub(crate) register_timeouts: RegisterTimeouts,
}

/// 处理一条来自服务端的 NLink 扩展帧。
///
/// 只处理**服务端主动下发**的那几类；不认识的整帧忽略（前向兼容）。
async fn handle_nlink_frame(
    frame: &nfrp_common::nlink::Frame,
    nlink: &nlink::ClientNLink,
    link: &Arc<ServerLink>,
    run_id: &Arc<String>,
    proxies: &registry::ProxyTable,
    health: &Arc<health::Monitor>,
    p2p_route: &Option<Arc<p2p::P2PRoute>>,
) -> bool {
    use nfrp_common::nlink::frame::{
        FrameKind, TAG_CODE, TAG_COUNT, TAG_DETAIL, TAG_IDENTITY, TAG_OK, TAG_RESUME_TOKEN,
        TAG_SESSION,
    };

    let mut resume_ok = false;
    match frame.kind {
        FrameKind::Identity => {
            if let Some(tok) = frame.tlvs.get_str(TAG_IDENTITY) {
                debug!("收到 NLink 身份令牌，之后的工作连接会出示它");
                nlink.set_identity(tok);
            }
        }
        FrameKind::ResumeResp => {
            let ok = frame
                .tlvs
                .get(TAG_OK)
                .and_then(|v| v.first().copied())
                .map(|b| b != 0)
                .unwrap_or(false);
            // 服务端在发现 session id 冲突时会换发随机 id 并在这里回传；
            // 客户端必须同步，下一次断线续传的 preamble 才能带上新 id
            // （令牌绑定的也是新 id）。未换发时回传值与原 id 相同，幂等。
            if let Some(raw) = frame.tlvs.get(TAG_SESSION) {
                if let Ok(bytes) = <[u8; 16]>::try_from(raw) {
                    let sid = nfrp_common::nlink::session::ConnectionId::from_bytes(bytes);
                    if nlink.session() != sid {
                        debug!("服务端换发了新的 NLink session id，已同步到本地状态");
                    }
                    nlink.set_session(sid);
                }
            }
            // 服务端在这条帧里同时下发了**下一轮**用的一次性令牌，无论本次
            // 续传成功与否都有。存下来，下次断线重连时带回去。
            if let Some(tok) = frame.tlvs.get_str(TAG_RESUME_TOKEN) {
                if !tok.is_empty() {
                    nlink.set_resume_token(tok);
                    debug!("已保存服务端下发的一次性续传令牌");
                }
            }
            if ok {
                info!("NLink 断线续传成功：沿用上次的会话状态");
            } else {
                info!("NLink 续传票已过期或不存在，本次按新会话处理");
            }
            resume_ok = ok;
        }
        FrameKind::BatchReq => {
            let count = frame.tlvs.get_u32(TAG_COUNT).unwrap_or(1).clamp(1, 256) as usize;
            debug!(count, "收到批量工作连接请求");
            for _ in 0..count {
                spawn_work_conn(
                    link.clone(),
                    run_id.clone(),
                    proxies.clone(),
                    health.clone(),
                    nlink::current(),
                    p2p_route.clone(),
                );
            }
        }
        FrameKind::CompatResp => {
            let detail = frame.tlvs.get_str(TAG_DETAIL).unwrap_or_default();
            info!("服务端兼容性矩阵：{}", detail.trim_end());
        }
        FrameKind::Failure => {
            warn!(
                code = frame.tlvs.get_u32(TAG_CODE).unwrap_or(0),
                detail = %frame.tlvs.get_str(TAG_DETAIL).unwrap_or_default(),
                "服务端回报 NLink 失败"
            );
        }
        other => debug!(kind = ?other, "忽略 NLink 扩展帧"),
    }
    resume_ok
}

/// 分发 xtcp P2P 控制消息（`NatHoleResp` / `NatHoleClient`）。
///
/// **注册等待循环与主循环共用这一个入口**：`ClientSession` 在代理注册完成前
/// 就已公布给 visitor，早到的本地连接可能立即发起打洞；此时服务端回的控制消息
/// 会落在注册循环里。以前注册循环只认 `NewProxyResp` / `ReqWorkConn` / NLink，
/// 其余消息被日志后丢弃 —— 打洞等待者只能干等到 8 秒超时。
///
/// 返回 `true` 表示消息已被消费。
async fn handle_p2p_control(
    msg: &FrpMessage,
    cfg: &Arc<ClientConfig>,
    proxies: &registry::ProxyTable,
    health: &Arc<health::Monitor>,
    p2p_route: &Option<Arc<p2p::P2PRoute>>,
) -> bool {
    match msg {
        // xtcp：服务端对 visitor 打洞请求的响应，转交给等待者
        FrpMessage::NatHoleResp(r) => {
            match p2p_route {
                Some(route) => route.bus.deliver(r.clone()),
                None => debug!("未启用 P2P，忽略 NatHoleResp"),
            }
            true
        }
        // xtcp：服务端通知本端（provider）去打洞
        FrpMessage::NatHoleClient(m) => {
            debug!(proxy = %m.proxy_name, sid = %m.sid, "收到打洞通知");
            // 服务端下发的是**线上全名**（带 `{user}.` 前缀），
            // 而本地映射表按配置里的原始 `name` 建 —— 必须走
            // `resolve_uploaded_proxy` 剥前缀，否则这里会打印
            // 「收到未知代理的打洞通知，忽略」，xtcp 静默退化成中继。
            match resolve_uploaded_proxy(&cfg.wire_user(), &m.proxy_name, proxies) {
                Some((raw, proxy)) => {
                    debug!(proxy = %raw, "本端作为 provider 参与打洞");
                    let cfg = cfg.clone();
                    // 私有 P2P 直连与中继工作连接 / 插件共用同一个
                    // 代理级 limiter（`ProxyTable` 按代理只建一份）。
                    let limiter = proxies.bandwidth_limiter(&raw);
                    let health = health.clone();
                    let m = m.clone();
                    tokio::spawn(async move {
                        let proxy = (*proxy).clone();
                        if let Err(e) = p2p::serve_as_provider(cfg, proxy, m, health, limiter).await
                        {
                            debug!("xtcp 打洞未成功（访客会回退中继）：{e:#}");
                        }
                    });
                }
                None => warn!(proxy = %m.proxy_name, "收到未知代理的打洞通知，忽略"),
            }
            true
        }
        _ => false,
    }
}

/// 一次控制连接握手的完整尝试。
///
/// `with_preamble` 为 `false` 时走**标准模式**（连官方 frps 就是这条路径）。
/// 拆成独立函数是为了让"带 preamble 失败 → 回退重试"这段逻辑清晰可见，
/// 而不是在 `run_session` 里堆两层嵌套。
/// 错误是否表示“服务端已经明确回包并拒绝登录”。
///
/// 只有 [`conn::LoginRejected`] 才算；dial 失败、DNS 未就绪、连接中途 EOF、
/// 等待 LoginResp 超时等都属于瞬时错误。明确登录拒绝时重试标准模式也不会
/// 改变结果，因此不做 NLink 自动回退。
fn is_login_rejected_error(e: &anyhow::Error) -> bool {
    e.chain()
        .any(|cause| cause.downcast_ref::<conn::LoginRejected>().is_some())
}

async fn handshake_once(
    cfg: &ClientConfig,
    link: &ServerLink,
    cred: &Credential,
    nlink: &nlink::ClientNLink,
    with_preamble: bool,
    previous_run_id: Option<&str>,
    preamble_sent: &std::sync::atomic::AtomicBool,
) -> Result<(FrpConn, String, bool, msg::NfrpCaps, Option<String>)> {
    let stream = link.connect().await?;
    // 私有能力只是**声明支持**，真正开不开看服务端回显 ——
    // 连官方 frps / 第三方 frps 时对方不会回显，行为与不开完全一致。
    let declared = msg::NfrpCaps {
        udp_binary: cfg.private_caps,
        // v1 大报文上限只在 v1 声明：v2 有自己的 64 KiB 帧上限，不参与协商。
        udp_large: cfg.private_caps && link.wire == nfrp_common::frp::WireVersion::V1,
        server_cmd: cfg.private_caps,
        // **无条件**声明"我的工作连接会带凭证"。
        //
        // 这不是一个可选优化，而是客户端**真实行为**的声明：客户端
        // 一直都在工作连接上发 `auth_key(token, ts)`（`conn.rs` 的
        // `client_work_conn`），只是服务端以前不看它。
        // 服务端据这个位决定"对这条会话要求凭证"，从而能拒绝那些
        // 拿 run_id 冒充的伪造工作连接 —— 又不必对官方 frpc 提同样要求
        // （官方默认不带凭证，实测一刀切会把它挡死）。
        work_conn_cred: true,
    };
    // 凭证由 run_session 在登录死线**之外**取好（见那里的注释）：
    // OIDC 的 token 获取有自己的预算，不能吃掉等 LoginResp 的登录预算。
    let pre = if with_preamble {
        nlink.preamble()
    } else {
        None
    };
    if pre.is_some() {
        preamble_sent.store(true, std::sync::atomic::Ordering::Relaxed);
    }
    // 第五项是服务端回显的实际生效登录身份（OIDC 是 sub；官方 frps 不回显
    // 时为 None）。线上全名必须按它来，见 `ClientConfig::wire_user`。
    conn::client_handshake_with_run_id_user(
        stream,
        link.wire,
        cred,
        &cfg.client_id,
        &cfg.user,
        &cfg.metas,
        cfg.pool_count,
        declared,
        pre,
        previous_run_id,
    )
    .await
}

/// 对比前后两份健康快照，返回 `(需要重新注册的代理, 需要注销的代理)`，
/// 元素是配置里的**原始代理名**。
///
/// 只处理仍在代理表里的代理：面板 / `ServerCmd` 已经删掉的代理即使监控
/// 状态翻转也不该再向服务端发消息。没配健康检查的代理不会出现在快照里，
/// 前后都按健康处理，不产生动作。
fn health_changes(
    prev: &health::HealthSnapshot,
    next: &health::HealthSnapshot,
    proxies: &registry::ProxyTable,
) -> (Vec<String>, Vec<String>) {
    let mut register = Vec::new();
    let mut close = Vec::new();
    for p in proxies.list() {
        let was = prev.get(&p.name).copied().unwrap_or(true);
        let now = next.get(&p.name).copied().unwrap_or(true);
        if was == now {
            continue;
        }
        if now {
            register.push(p.name);
        } else {
            close.push(p.name);
        }
    }
    (register, close)
}

/// 一次尚未收到 `NewProxyResp` 的 `NewProxy` 尝试。
#[derive(Debug, Clone)]
struct ProxyAttempt {
    /// 尝试 ID（单调递增，仅用于日志 / 区分同一代理名的多次在途尝试）。
    id: u64,
    /// 发出该尝试时该名字的世代。`ServerCmd(add_proxy)` 成功替换同名代理时
    /// 递增；旧世代的回执（尤其失败回执）不能再影响替换后的新代理。
    epoch: u64,
    /// 本次尝试对应的**本地**代理名（配置里的原始 `name`）。
    local_name: String,
    /// 随 `NewProxy.request_id` 发出去的关联 ID（服务端原样回显）。
    request_id: String,
}

/// 收到一条 `NewProxyResp` 后对在途尝试的结算结果。
#[derive(Debug, Clone, Copy)]
pub(crate) struct AttemptOutcome {
    pub(crate) id: u64,
    /// 该尝试所属世代已被同名 `ServerCmd(add_proxy)` 替换。
    pub(crate) stale: bool,
    /// 结算后该名字还有更晚的在途尝试（注册等待循环不能就此认为该名字已结束）。
    pub(crate) has_newer: bool,
}

/// 一条 `NewProxyResp` 的匹配结果。
///
/// `local_name` 是这条回执**归属的本地代理**：优先来自匹配到的在途尝试
/// （插件改名 / 回显名为空也能对回原请求），没有匹配时退回"剥前缀后的回显名"。
/// `wire_name` 是服务端回显的最终线上全名（回显为空时为 `None`）。
#[derive(Debug, Clone, Default)]
pub(crate) struct MatchedNewProxyResp {
    pub(crate) outcome: Option<AttemptOutcome>,
    pub(crate) local_name: String,
    pub(crate) wire_name: Option<String>,
}

/// `NewProxy` 在途尝试账本。
///
/// 三个关联层次：
/// 1. **request_id**：客户端在 `NewProxy.request_id` 里带一个本次控制连接内
///    唯一的 ID，NFRP 服务端原样回显到 `NewProxyResp.request_id`。这是最可靠
///    的关联，插件改名 / 失败回执省略 `proxy_name` 都不受影响；
/// 2. **回显名**：旧服务端（或官方 frps）不回显 request_id 时，按回显名找同名
///    的最早在途尝试；
/// 3. **全局 FIFO**：连名字也没有（近帧上限的失败回执省略 `proxy_name`）或
///    名字被插件改写后对不上任何本地名时，按发送顺序弹出最早的在途尝试。
///    服务端在一条控制连接上按顺序处理 `NewProxy` 并逐条回包，这个顺序就是
///    回执的归属。
///
/// `ServerCmd(add_proxy)` 成功替换同名代理时递增该名字的世代，使替换发生前
/// 仍在途的旧尝试被识别为过期 —— 旧配置的失败回执不能把面板刚加好、服务端
/// 已直接注册的健康新代理从 `registered` 中删掉，否则 `ResumeCommit` 漏报它，
/// 服务端对账会把这个健康替换回收掉。
#[derive(Default)]
pub(crate) struct ProxyAttempts {
    next_id: u64,
    /// `代理名 -> 当前世代`；没有记录 = 世代 0，从未被 `ServerCmd` 替换。
    epochs: HashMap<String, u64>,
    /// 全部在途尝试，按 `NewProxy` 发送顺序排（跨代理名全局 FIFO）。
    outstanding: VecDeque<ProxyAttempt>,
    /// 最近被 Web 新增超时 / 失败撤回的尝试名及次数：迟到回执对不上任何在途
    /// 尝试时，不能把它错配给队首的别的代理。
    abandoned: HashMap<String, u64>,
}

impl ProxyAttempts {
    /// 发出 `NewProxy` 前登记一次尝试，返回尝试 ID。
    ///
    /// 对应的 `NewProxy.request_id` 用 [`Self::request_id_for`] 取。
    pub(crate) fn begin(&mut self, name: &str) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        let epoch = *self.epochs.get(name).unwrap_or(&0);
        let attempt = ProxyAttempt {
            id,
            epoch,
            local_name: name.to_string(),
            request_id: Self::request_id_for(id),
        };
        self.outstanding.push_back(attempt);
        id
    }

    /// 尝试 ID 对应的线上 `request_id`（写入 `NewProxy.request_id`）。
    pub(crate) fn request_id_for(id: u64) -> String {
        format!("nfrp-{id}")
    }

    /// `ServerCmd(add_proxy)` 成功替换同名代理：该名字此前发出的尝试全部
    /// 过户（之后发出的尝试才属于新世代）。
    pub(crate) fn replace(&mut self, name: &str) {
        *self.epochs.entry(name.to_string()).or_insert(0) += 1;
    }

    fn outcome_for(&self, attempt: &ProxyAttempt) -> AttemptOutcome {
        let current_epoch = *self.epochs.get(&attempt.local_name).unwrap_or(&0);
        let has_newer = self
            .outstanding
            .iter()
            .any(|a| a.local_name == attempt.local_name);
        AttemptOutcome {
            id: attempt.id,
            stale: attempt.epoch != current_epoch,
            has_newer,
        }
    }

    /// 收到一条 `NewProxyResp`，按 request_id → 回显名 → 全局 FIFO 的顺序
    /// 找到归属尝试并结算。
    ///
    /// `wire_user` 只用于旧对端的回显名剥前缀。没有对应在途尝试时返回
    /// `outcome: None`，`local_name` 为剥前缀后的回显名（可能为空）。
    pub(crate) fn match_response(
        &mut self,
        r: &NewProxyResp,
        wire_user: &str,
    ) -> MatchedNewProxyResp {
        let wire_name = (!r.proxy_name.is_empty()).then(|| r.proxy_name.clone());
        let echoed = util::strip_user_prefix(wire_user, &r.proxy_name).to_string();

        // 1) 请求 ID 精确匹配。带了 ID 却查不到（例如 Web 新增已超时撤回、
        //    或来自旧连接的迟到回执）时，不能再按名字 / FIFO 去消费别的在途
        //    尝试 —— 那些尝试会收到各自带 ID 的回执。
        if !r.request_id.is_empty() {
            if let Some(pos) = self
                .outstanding
                .iter()
                .position(|a| a.request_id == r.request_id)
            {
                let attempt = self.outstanding.remove(pos).expect("position 有效");
                let outcome = self.outcome_for(&attempt);
                return MatchedNewProxyResp {
                    outcome: Some(outcome),
                    local_name: attempt.local_name,
                    wire_name,
                };
            }
            return MatchedNewProxyResp {
                outcome: None,
                local_name: echoed,
                wire_name,
            };
        }

        // 2) 旧对端：回显名命中同名在途尝试（同名多条按发送顺序）。
        if !echoed.is_empty() {
            if let Some(pos) = self.outstanding.iter().position(|a| a.local_name == echoed) {
                let attempt = self.outstanding.remove(pos).expect("position 有效");
                let outcome = self.outcome_for(&attempt);
                return MatchedNewProxyResp {
                    outcome: Some(outcome),
                    local_name: attempt.local_name,
                    wire_name,
                };
            }
            // 已被 Web 新增撤回的尝试的迟到回执：只按回显名归属，不动 FIFO。
            if let Some(count) = self.abandoned.get_mut(&echoed) {
                if *count > 1 {
                    *count -= 1;
                } else {
                    self.abandoned.remove(&echoed);
                }
                return MatchedNewProxyResp {
                    outcome: None,
                    local_name: echoed,
                    wire_name,
                };
            }
        }

        // 3) 回显名为空（近帧上限的失败回执）：按发送顺序取最早的在途尝试。
        //
        // 4) 回显名非空却对不上任何在途尝试：
        //    * 成功回执：几乎只可能是插件改写了名字（旧服务端不回显 request_id
        //      时），按全局 FIFO 归给最早的在途尝试；
        //    * 失败回执：也可能是别的代理的并发 / 迟到失败回执（例如 Web 新增
        //      等待期间别的代理的健康恢复失败）。把它错配到队首尝试会让真正
        //      的新增误判失败；这里保持 `outcome=None`，只按回显名处理。新服务端
        //      回显 request_id 时改名失败已在上面的精确匹配里结算。
        if echoed.is_empty() || r.error.is_empty() {
            if let Some(attempt) = self.outstanding.pop_front() {
                let outcome = self.outcome_for(&attempt);
                return MatchedNewProxyResp {
                    outcome: Some(outcome),
                    local_name: attempt.local_name,
                    wire_name,
                };
            }
        }
        MatchedNewProxyResp {
            outcome: None,
            local_name: echoed,
            wire_name,
        }
    }

    /// 按名字结算最早的未回执尝试（仅测试 / 纯逻辑兼容用）。
    #[cfg(test)]
    pub(crate) fn finish(&mut self, name: &str) -> Option<AttemptOutcome> {
        let pos = self.outstanding.iter().position(|a| a.local_name == name)?;
        let attempt = self.outstanding.remove(pos).expect("position 有效");
        Some(self.outcome_for(&attempt))
    }

    /// 撤回一次**还没有收到回执**的尝试（Web 新增在发送失败 / 超时后放弃）。
    ///
    /// 不撤回的话，账本里会留着一条永远不会被结算的尝试，之后同名的新
    /// `NewProxyResp` 会错配到它并把真正的新尝试误判为更晚一代。
    pub(crate) fn abandon(&mut self, name: &str, id: u64) {
        if let Some(pos) = self.outstanding.iter().position(|a| a.id == id) {
            self.outstanding.remove(pos);
            *self.abandoned.entry(name.to_string()).or_insert(0) += 1;
        }
    }
}

/// 给 `NewProxy` 盖上本次尝试的 `request_id`，但只在加完仍能放进当前线协议
/// 的单条消息上限时。
///
/// 贴近帧上限的长名原本就占满整帧（v1 `udp_large` 66,060 / v2 65,536）；
/// 再塞一个可选 ID 会把原本合法的请求顶出上限（v1 本地报错 / v2 帧超限）。
/// 这种情况下放弃 ID，回执退回按回显名 / 全局 FIFO 匹配。
pub(crate) fn stamp_request_id(conn: &FrpConn, msg: &mut NewProxy, id: u64) {
    msg.request_id = ProxyAttempts::request_id_for(id);
    let limit = match conn.version() {
        nfrp_common::frp::WireVersion::V2 => {
            nfrp_common::frp::wire::MAX_FRAME_PAYLOAD.saturating_sub(2)
        }
        nfrp_common::frp::WireVersion::V1 => conn.v1_max_msg_len().max(0) as usize,
    };
    let fits = FrpMessage::NewProxy(msg.clone())
        .encode_body()
        .is_ok_and(|body| body.len() <= limit);
    if !fits {
        msg.request_id.clear();
    }
}

/// 把健康状态翻转真正发到控制连接上，与上游 `proxy_wrapper.checkWorker` 一致：
///
/// * 不健康 → `CloseProxy`：服务端把该代理从端口 / 域名 / **负载均衡组**里
///   摘掉，不会再往这个死后端上轮询；
/// * 恢复 → 重新发 `NewProxy`：服务端重新注册它，流量重新可用。
///
/// 返回 `(本次重新注册的代理名, 本次注销的代理名)`。注册窗口里调用方要把
/// 前者加进 `pending` 等 `NewProxyResp`、把后者从“已注册”集合里去掉。
/// `last_health` 在发消息前已更新：即便中途 `send_msg` 失败，本次会话也会
/// 结束重连，新会话会按最新状态重新对齐。
async fn apply_health_changes(
    conn: &mut FrpConn,
    proxies: &registry::ProxyTable,
    cfg: &ClientConfig,
    hub: Option<&Arc<web::Hub>>,
    last_health: &mut health::HealthSnapshot,
    next_health: health::HealthSnapshot,
    attempts: &mut ProxyAttempts,
) -> Result<(Vec<String>, Vec<String>)> {
    let (register, close) = health_changes(last_health, &next_health, proxies);
    *last_health = next_health;
    let wire_user = cfg.wire_user();
    for name in &close {
        // 插件改写过的代理要用服务端确认过的线上名注销，否则关不掉真实注册。
        let wire_name = proxies.wire_name(name, &wire_user);
        info!(proxy = %name, "健康检查未通过：向服务端注销代理（CloseProxy）");
        conn.send_msg(&FrpMessage::CloseProxy(CloseProxy {
            proxy_name: wire_name,
        }))
        .await?;
        // 不要在这里清别名：上一次 `NewProxyResp` 确认的线上名要保留到下一次
        // 回执到达（`handle_new_proxy_resp_for` 会按新回显更新 / 清除）。健康
        // 恢复的 `NewProxy` 还没收到回执时若再次转不健康，CloseProxy 必须仍按
        // 这个被插件改写过的名字注销，否则漏关服务端上的真实注册。
        if let Some(h) = hub {
            h.note_proxy_err(name, "健康检查未通过，已向服务端注销");
        }
    }
    for name in &register {
        let Some(p) = proxies.get(name) else { continue };
        let mut msg = effective_new_proxy(&p, cfg);
        // 先登记在途尝试，再把它的 request_id 带进 NewProxy；回执到达时按
        // ID / FIFO 结算到这次尝试（插件改名 / 回显名为空也能对上）。
        let id = attempts.begin(name);
        stamp_request_id(conn, &mut msg, id);
        // 同样先保留旧别名：这次 `NewProxyResp` 成功（可能带回新的改写名）或
        // 失败后才由 `handle_new_proxy_resp_for` 更新 / 清除。回执前健康再次
        // 翻转时，CloseProxy 仍要用上一次确认过的线上名。
        info!(proxy = %name, "健康检查恢复：重新向服务端注册代理（NewProxy）");
        conn.send_msg(&FrpMessage::NewProxy(msg)).await?;
    }
    Ok((register, close))
}

/// 续传对账（`ResumeCommit`）要上报的代理名单：本次会话里**确实注册成功**
/// 且**当前仍健康**的代理，使用线上全名 `{user}.{name}`。
///
/// 不能直接拿 `active_proxies` 上报：续传成功的服务端会沿用暂停前的代理表，
/// 只回收名单之外的名字。若把本次因健康检查未通过而被跳过（或注册失败）
/// 的代理也列进去，服务端会认为旧注册仍然有效并保留它；而该代理健康状态
/// 一直是 `false`、不会再触发 `CloseProxy` 翻转，旧端口 / 域名 / 负载均衡组
/// 成员就会一直留在服务端。用「实际注册成功 ∩ 当前健康」作为名单，既覆盖
/// 健康代理，也让服务端在续传对账时清掉不健康 / 未注册的旧条目。
fn resume_commit_names(
    proxies: &registry::ProxyTable,
    registered: &HashSet<String>,
    health: &health::Monitor,
    user: &str,
) -> Vec<String> {
    let mut names: Vec<String> = proxies
        .list()
        .into_iter()
        .filter(|p| registered.contains(&p.name) && health.is_healthy(&p.name))
        // 插件改写过的名字：续传对账必须报服务端实际持有的线上名。
        .map(|p| proxies.wire_name(&p.name, user))
        .collect();
    // 集合语义与顺序无关；排序让线上名单 / 日志 / 测试断言稳定。
    names.sort();
    names
}

/// 官方 frpc 的展示口径：`NewProxyResp.remote_addr` 在 wire 上对 tcp / udp 只有
/// `:<port>`（官方 frps v0.72.1），展示时再拼上 `serverAddr`；http / https /
/// tcpmux 官方已经是完整 `host:port`（80/443 时为裸域名），stcp / xtcp / sudp
/// 为空。这里仅当 remote_addr 以 `:` 开头时才拼接，兼容旧版 NFRP 服务端返回的
/// `host:port` / `host:port/udp`，避免升级不同步时显示成 `127.0.0.1127.0.0.1:...`。
pub(crate) fn display_remote_addr(
    server_addr: &str,
    proxy_type: &str,
    remote_addr: &str,
) -> String {
    if remote_addr.is_empty() {
        return String::new();
    }
    if matches!(proxy_type, "tcp" | "udp") && remote_addr.starts_with(':') {
        format!("{server_addr}{remote_addr}")
    } else {
        remote_addr.to_string()
    }
}

/// 统一处理一条已经归属到本地代理 `local` 的 `NewProxyResp`
/// （首轮注册 / 健康恢复重注册共用）。
fn note_new_proxy_resp(
    local: &str,
    wire_name: Option<&str>,
    r: &NewProxyResp,
    cfg: &ClientConfig,
    proxies: &registry::ProxyTable,
    health: &health::Monitor,
    hub: Option<&Arc<web::Hub>>,
) {
    let wire = wire_name.unwrap_or(r.proxy_name.as_str());
    let local_proxy = proxies.get(local);
    let local_addr = local_proxy
        .as_ref()
        .map(|p| p.local_addr.clone())
        .unwrap_or_else(|| "?".to_string());
    let proxy_type = local_proxy
        .as_ref()
        .map(|p| p.proxy_type.clone())
        .unwrap_or_default();
    let remote = display_remote_addr(&cfg.server_addr, &proxy_type, &r.remote_addr);
    if !r.error.is_empty() {
        error!(proxy = %local, wire = %wire, "代理注册失败：{}", r.error);
        if let Some(h) = hub {
            h.note_proxy_err(local, &r.error);
        }
        return;
    }
    // 恢复注册的响应到达前健康可能又翻转了：此时 CloseProxy 已经发出，
    // 面板不能还显示「已注册」。
    if health.is_healthy(local) {
        info!(proxy = %local, wire = %wire, remote = %remote, local = %local_addr, "代理注册成功");
        if let Some(h) = hub {
            // 官方 `/api/status` 的 `remote_addr` 来自注册回执；顺带把展示口径
            // 补全后的地址记进 Hub（`note_proxy_ok` 仍留给没有回执的面板路径）。
            h.note_proxy_ok_with_remote(local, &remote);
        }
    } else {
        warn!(
            proxy = %local,
            wire = %wire,
            remote = %remote,
            "代理注册成功，但健康检查已失败（已发送 CloseProxy）"
        );
        if let Some(h) = hub {
            h.note_proxy_err(local, "健康检查未通过，已向服务端注销");
        }
    }
}

/// 处理一条已经匹配到具体本地代理（`local`）与最终线上名（`wire_name`）的
/// `NewProxyResp`。返回服务端是否确实持有**本地仍然存在**的这条代理。
///
/// 服务端可能因为 HTTP 插件改写了 `proxy_name`，也可能在近帧上限的失败回执
/// 里省略 `proxy_name`。所以这里一律用 `local` 查本地表 / 记健康状态，并把
/// 服务端回显的最终线上名登记成别名，供 `StartWorkConn` / `NatHoleClient` /
/// `CloseProxy` / `ResumeCommit` 使用。
#[allow(clippy::too_many_arguments)]
async fn handle_new_proxy_resp_for(
    local: &str,
    wire_name: Option<&str>,
    r: &NewProxyResp,
    cfg: &ClientConfig,
    proxies: &registry::ProxyTable,
    health: &health::Monitor,
    hub: Option<&Arc<web::Hub>>,
    conn: &mut FrpConn,
) -> Result<bool> {
    let wire_user = cfg.wire_user();
    let wire_for_close = wire_name
        .filter(|w| !w.is_empty())
        .map(str::to_string)
        .unwrap_or_else(|| proxies.wire_name(local, &wire_user));
    if r.error.is_empty() && proxies.get(local).is_none() {
        warn!(
            proxy = %local,
            wire = %wire_for_close,
            "收到已删除代理的注册成功回执：向服务端补发 CloseProxy 注销迟到的注册"
        );
        conn.send_msg(&FrpMessage::CloseProxy(CloseProxy {
            proxy_name: wire_for_close,
        }))
        .await?;
        proxies.clear_wire_alias(local);
        if let Some(h) = hub {
            h.note_proxy_err(local, "代理已被删除，已向服务端注销迟到的注册");
        }
        return Ok(false);
    }
    if r.error.is_empty() {
        // 成功回执里的回显名就是服务端最终生效的线上名（插件改写后）。
        // 只在与本地原名不同时记别名；普通响应清掉可能残留的旧别名。
        let renamed = wire_name
            .is_some_and(|w| !w.is_empty() && util::strip_user_prefix(&wire_user, w) != local);
        if renamed {
            if let Some(w) = wire_name {
                proxies.set_wire_alias(local, w);
            }
        } else {
            proxies.clear_wire_alias(local);
        }
    } else {
        proxies.clear_wire_alias(local);
    }
    note_new_proxy_resp(local, wire_name, r, cfg, proxies, health, hub);
    Ok(r.error.is_empty() && health.is_healthy(local))
}

/// 处理一条 `NewProxyResp`，返回服务端是否确实持有**本地仍然存在**的这条
/// 代理（供注册窗口维护 `registered`）。
///
/// 注册窗口内面板可以把一条代理删掉（`ServerCmd(remove_proxy)`），而此前
/// 发出的 `NewProxy` 对应的成功回执可能**之后**才到。此时服务端已经
/// `register_proxy` 成功；如果客户端只是把回执处理掉，非续传会话不会再有
/// `ResumeCommit` 对账（服务端只在续传会话上处理它），本地表里已经不存在的
/// 代理就会一直占着服务端的端口 / 域名 / 负载均衡组 —— 一个“僵尸代理”。
///
/// 因此成功回执到达后必须回查本地表：代理不在了就立刻补发 `CloseProxy`
/// 注销服务端那份注册。
#[allow(dead_code)] // 只在单测里直接调用；路径统一走 handle_new_proxy_resp_for
pub(crate) async fn handle_new_proxy_resp(
    r: &NewProxyResp,
    cfg: &ClientConfig,
    proxies: &registry::ProxyTable,
    health: &health::Monitor,
    hub: Option<&Arc<web::Hub>>,
    conn: &mut FrpConn,
) -> Result<bool> {
    let wire_user = cfg.wire_user();
    let local = resolve_uploaded_proxy(&wire_user, &r.proxy_name, proxies)
        .map(|(name, _)| name)
        .unwrap_or_else(|| util::strip_user_prefix(&wire_user, &r.proxy_name).to_string());
    let wire_name = (!r.proxy_name.is_empty()).then_some(r.proxy_name.as_str());
    handle_new_proxy_resp_for(&local, wire_name, r, cfg, proxies, health, hub, conn).await
}

/// 结算并路由一条**不属于当前 Web 新增尝试**的 `NewProxyResp`。
///
/// 注册窗口 / 主循环 / Web 等待循环共用：已被同名面板替换的旧失败回执
/// 只记 debug 丢弃；其余交给 [`handle_new_proxy_resp`]（成功但本地已删除
/// 时会补发 `CloseProxy` 注销迟到的服务端注册）。
#[allow(clippy::too_many_arguments)]
pub(crate) async fn route_new_proxy_resp(
    r: &NewProxyResp,
    matched: &MatchedNewProxyResp,
    cfg: &ClientConfig,
    proxies: &registry::ProxyTable,
    health: &health::Monitor,
    hub: Option<&Arc<web::Hub>>,
    conn: &mut FrpConn,
) -> Result<bool> {
    if matched.outcome.is_some_and(|o| o.stale) && !r.error.is_empty() {
        debug!(
            proxy = %matched.local_name,
            wire = %matched.wire_name.as_deref().unwrap_or(""),
            attempt = matched.outcome.map(|o| o.id).unwrap_or(0),
            error = %r.error,
            "忽略已被同名面板替换的旧 NewProxyResp 失败回执"
        );
        return Ok(false);
    }
    handle_new_proxy_resp_for(
        &matched.local_name,
        matched.wire_name.as_deref(),
        r,
        cfg,
        proxies,
        health,
        hub,
        conn,
    )
    .await
}

/// 把一条 `ServerCmd` 的执行结果同步到会话状态。
///
/// * `Added`：该名字此前发出的 `NewProxy` 尝试全部过户（旧配置的失败回执
///   不能影响刚替换好的新代理），并按新配置重置健康探测；
/// * `Restored`：与 `Added` 一样作废旧尝试、按恢复后的旧配置重置健康探测；
///   若替换配置的健康分支已经运行过（`last_health` 里还留着该名字），它可能
///   已经发出过 `CloseProxy`，按名字关掉服务端刚恢复的旧注册 —— 此时补发
///   旧配置的 `NewProxy` 重新对齐（见该分支注释）。
/// * `Removed`：停探测、清基线，**补发幂等 `CloseProxy`**。
/// * 同时同步 Web 面板的注册状态：成功的 `Added` / `Restored` 记为已注册
///   （服务端 admin 直接注册 / 回滚恢复旧注册，都不会再有 `NewProxyResp`
///   补状态），成功的 `Removed` 清掉旧条目；`RollbackSkipped` 与失败命令
///   不改动注册状态。
/// * 返回值是本次为修复回滚竞争而补发 `NewProxy` 的代理名：注册窗口必须把
///   它们加进 `pending` 等回执（`attempts` 已在函数内登记）；主循环 / Web
///   等待循环可以忽略。
///
/// 为什么 `Removed` 也要发 `CloseProxy`：面板回滚（服务端新配置注册失败）
/// 时，替换前已发出、可能已经在服务端注册成功的旧 `NewProxy` 仍占着端口；
/// 客户端本地配置会被回滚删掉，不补这一条，服务端就留下一个没人认识的监听
/// 器。正常面板删除时它也是幂等的：服务端已经摘过，`stop_proxy` 返回
/// `None` 时不会重复减指标。
#[allow(clippy::too_many_arguments)]
pub(crate) async fn settle_server_cmd(
    resp: &Result<ServerCmdOutcome>,
    proxies: &registry::ProxyTable,
    health: &Arc<health::Monitor>,
    hub: Option<&Arc<web::Hub>>,
    last_health: &mut health::HealthSnapshot,
    attempts: &mut ProxyAttempts,
    cfg: &ClientConfig,
    conn: &mut FrpConn,
) -> Result<Vec<String>> {
    let mut re_registered = Vec::new();
    match resp {
        Ok(ServerCmdOutcome::Added(name)) => {
            attempts.replace(name);
            // 面板新增的线上名以命令里的 `ProxyConfig.name` 为准（服务端对
            // 插件改写会重置回原名），清掉可能残留的旧别名。
            proxies.clear_wire_alias(name);
            match proxies.get(name) {
                Some(p) => health.reset(&p),
                None => health.remove(name),
            }
            last_health.remove(name);
            if let Some(h) = hub {
                h.note_proxy_ok(name);
            }
        }
        Ok(ServerCmdOutcome::Restored(name)) => {
            // 面板替换失败、本地恢复了覆盖前的旧配置：替换期间的在途尝试
            // 一律作废，健康状态按恢复后的旧配置重置。服务端已经把旧注册
            // 恢复好了，**不能**再补 CloseProxy（否则会把旧监听器注销）。
            //
            // 但替换配置的健康探测可能已经先于回滚发出了 `CloseProxy`（或
            // 失败后又恢复、发出过替换配置的 `NewProxy`）：服务端控制循环在
            // 等回滚回执时按名读这些消息，刚恢复的旧注册会被那条 CloseProxy
            // 一起关掉；回滚回执的 `restored_old` 分支又假定旧注册仍在，不会
            // 再恢复（x12-health）。`last_health` 在 `Added` 时已清空该名字，
            // 之后只有健康分支会写回它 —— 因此这里仍能查到名字，就说明健康
            // 分支确实观察过替换配置的快照、可能动过服务端注册。此时按恢复
            // 后的旧配置补发一次 `NewProxy`：旧注册还在时服务端按同名重注册
            // （幂等），被关掉时正好补回，避免“本地显示旧配置已恢复且健康、
            // 服务端却没有旧监听器”的静默断流。
            attempts.replace(name);
            proxies.clear_wire_alias(name);
            let health_observed_replacement = last_health.contains_key(name);
            let restored = proxies.get(name);
            match &restored {
                Some(p) => health.reset(p),
                None => health.remove(name),
            }
            last_health.remove(name);
            if health_observed_replacement {
                if let Some(p) = &restored {
                    info!(
                        proxy = %name,
                        "回滚恢复旧配置：替换配置的健康探测可能已关闭旧注册，补发 NewProxy 重新注册"
                    );
                    let mut msg = effective_new_proxy(p, cfg);
                    let id = attempts.begin(name);
                    stamp_request_id(conn, &mut msg, id);
                    conn.send_msg(&FrpMessage::NewProxy(msg)).await?;
                    re_registered.push(name.clone());
                }
            }
            if let Some(h) = hub {
                h.note_proxy_ok(name);
            }
        }
        Ok(ServerCmdOutcome::Removed(name)) => {
            // 替换前仍在途的同名尝试都过期：迟到的成功回执会按“本地已删”
            // 走 CloseProxy，迟到失败回执只丢弃。
            attempts.replace(name);
            health.remove(name);
            last_health.remove(name);
            if let Some(h) = hub {
                h.forget_proxy(name);
            }
            let wire_name = proxies.wire_name(name, &cfg.wire_user());
            debug!(proxy = %name, wire = %wire_name, "面板删除 / 回滚：补发幂等 CloseProxy");
            conn.send_msg(&FrpMessage::CloseProxy(CloseProxy {
                proxy_name: wire_name,
            }))
            .await?;
            proxies.clear_wire_alias(name);
        }
        // 回滚针对的旧新增已被更晚的新增替换（或已删除）：当前条目保持不动，
        // 健康状态 / 在途尝试也不要再动；更不能补 CloseProxy 把新条目关掉。
        Ok(ServerCmdOutcome::RollbackSkipped(_)) => {}
        Err(_) => {}
    }
    Ok(re_registered)
}

pub(crate) async fn run_session(deps: SessionDeps) -> Result<()> {
    // 解构出来而不是满篇写 `deps.cfg` —— 下面这段是本文件最长的一段代码，
    // 到处加前缀只会让它更难读。
    let SessionDeps {
        cfg,
        session_tx,
        health,
        logged_in_once,
        token_source,
        store,
        proxies,
        hub,
        previous_run_id,
        register_timeouts,
    } = deps;
    let server = format!("{}:{}", cfg.server_addr, cfg.server_port);
    // 拨号阶段、以及握手 / 等 LoginResp 阶段**各自**的墙钟上限。
    // （不是整段登录的总预算：OIDC token 获取在这两段之外单独有界，见下方。）
    //
    // 官方 frpc 在 `exchangeLogin` 里给读取设了 10 秒死线；这里分别包住拨号
    // 与握手。否则 KCP/UDP（建"连接"不发包）或"TCP 已建立但服务端不回"会
    // **永久挂住** —— 既不退出也不重试，比直接退出更糟，开机自启时无从恢复。
    let login_timeout = login_stage_timeout(&cfg);

    // 每次（重）连都先取一次凭证：OIDC 的 access token 会过期，
    // 复用上一次的会让"重连"变成"用过期 token 再失败一次"。
    // TokenSource 内部有缓存，没到期时不会真的去打 IdP。
    //
    // **必须在 `ServerLink::open` 之前取**：`tcpMux`（默认开）的 yamux 会话、
    // 标准 QUIC 与 NLink QUIC 一旦建好，服务端的登录前闸门
    // （`PRE_LOGIN_TIMEOUT`，默认 30 秒，从会话建立起算）就开始计时。
    // 如果先建链再去等最多 45 秒（`OIDC_TOKEN_FETCH_TIMEOUT`）的 token，
    // 慢 IdP 会让服务端先关闭会话（yamux 分支还可能先被首字节探测的 10 秒
    // 超时断开），登录被截成下一轮重试 —— token 预算并没有真正生效。
    // 先取 token 再建链，闸门只覆盖真正的握手 / 等 LoginResp，与
    // `login_timeout`（默认 10 秒）匹配。
    //
    // 取 token 也必须在下面 `timeout(login_timeout, handshake)` 之外：
    // OIDC token 获取有自己的有界预算（`OIDC_TOKEN_FETCH_TIMEOUT`：单次
    // 请求沿用 httpc 的 20 秒，Basic→Form 回退时最多两次），而
    // `login_timeout`（默认 10 秒）要完整留给 `link.connect()` 与
    // `LoginResp` 的等待。旧实现把两者放在同一个 `timeout` 里，慢 IdP
    // 或回退重试会在 httpc 的 20 秒预算用完前就被登录死线取消。
    // 与上游 frpc 一致：先取 token，再建链给读取 LoginResp 设完整死线。
    //
    // 整个登录仍是有界的：取 token ≤ TokenSource 的 fetch_timeout（默认 45 秒）
    // + 拨号 ≤ login_timeout（`ServerLink::open` 的外层 timeout）
    // + 握手 / 等 LoginResp ≤ login_timeout。
    let cred = current_credential(&cfg, &token_source).await?;

    let link = Arc::new(
        tokio::time::timeout(
            login_timeout,
            ServerLink::open(cfg.clone(), token_source.clone()),
        )
        .await
        .map_err(|_| {
            anyhow!(
                "连接服务端超时（{} 秒）：网络 / 代理 / KCP(UDP) 可能尚未就绪",
                login_timeout.as_secs()
            )
        })??,
    );
    // 走 NLink QUIC 且开了迁移时，起一个"出口 IP 变了就 rebind"的看门狗。
    if cfg.nlink.enable && cfg.nlink.quic && cfg.nlink.quic_migrate {
        spawn_quic_migrator(Arc::downgrade(&link), cfg.clone());
    }
    info!(%server, "已连接到服务端，开始握手");

    // NLink：一个进程一份状态（connection id 跨重连不变，续传要它）。
    let nlink = nlink::install(&cfg);
    let previous_login_run_id = previous_run_id
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    // 本次握手是否真的写出了 preamble：`link.connect()` 阶段的失败（DNS /
    // TCP / yamux 建链）根本还没发 preamble，不能据此把 NLink 标记为不兼容。
    let preamble_sent = std::sync::atomic::AtomicBool::new(false);
    let handshake = async {
        match handshake_once(
            &cfg,
            &link,
            &cred,
            &nlink,
            true,
            previous_login_run_id.as_deref(),
            &preamble_sent,
        )
        .await
        {
            Ok(v) => Ok(v),
            // 自动回退：对端不认 preamble 时（官方 frps 会把 `NFRPLNK1` 当成
            //   v1 消息头直接报错），立刻用标准模式重连一次。用户只会在日志里
            //   看到一行 warn，隧道照常工作。
            //
            // 只有“preamble 已真的发出、且不是服务端明确 LoginRejected”
            // 才尝试标准模式回退：
            // * `link.connect()` 阶段失败（DNS/TCP/yamux 建链）根本没发
            //   preamble，直接返回错误让外层重连，NLink 保持可用；
            // * `LoginRejected` 是服务端明确拒绝登录（token 错/插件拒绝/
            //   满员等），重试标准模式只会重复一次注定失败的登录，也不该
            //   把一次瞬时鉴权失败当成“对端不支持 NLink”。
            // 只有标准模式重试成功后才 mark_fallback（限时 30s）：这说明
            // 标准握手本身没问题、失败很可能确实来自对端不认 preamble；
            // 若标准模式也失败（网络抖动 / 服务端暂时不可用 / 鉴权问题），
            // 不标记回退，下一次重连仍会尝试 preamble。
            Err(e) if nlink.want_preamble() => {
                let preamble_was_sent = preamble_sent.load(std::sync::atomic::Ordering::Relaxed);
                if !preamble_was_sent || is_login_rejected_error(&e) {
                    Err(e)
                } else {
                    warn!(
                        "NLink 握手未成功（对端可能不支持扩展层或暂时不可用），\
                         本次尝试回退标准模式：{e:#}"
                    );
                    let standard = handshake_once(
                        &cfg,
                        &link,
                        &cred,
                        &nlink,
                        false,
                        previous_login_run_id.as_deref(),
                        &preamble_sent,
                    )
                    .await;
                    if standard.is_ok() {
                        // 标准模式成功 ⇒ 大概率是对端不认 preamble。只做限时
                        // 回退，避免一次瞬时握手失败把 NLink 永久关掉。
                        nlink.mark_fallback();
                    }
                    standard
                }
            }
            Err(e) => Err(e),
        }
    };
    let (mut conn, run_id, udp_binary, caps, effective_user) =
        tokio::time::timeout(login_timeout, handshake)
            .await
            .map_err(|_| {
                anyhow!(
                    "等待登录应答超时（{} 秒）：服务端未回 LoginResp",
                    login_timeout.as_secs()
                )
            })??;
    // 服务端可能用验签后的 OIDC `sub`（或 httpPlugins 改写后的 user）覆盖
    // 客户端自报的 `Login.user`。后续注册 / 解析 `{user}.{name}` 全名必须用
    // 服务端实际生效的身份，否则 OIDC 空 cfg.user 时客户端把回显的
    // `{sub}.{name}` 当成"已删除代理"。
    //
    // 三种服务端回执：
    // * **当前 NFRP**：回显 `user`（OIDC 是 sub），按回显更新；
    // * **旧版 NFRP**：没回显 `user`，但回显了 `_nfrp` 能力（如 work_conn_cred）
    //   —— 它仍按 `{sub}.` 命名空间处理，保留启动时预读的 sub；
    // * **官方 frps**：既没有 `user` 也没有 `_nfrp`。官方 frpc 只按自己配置的
    //   顶层 user 拼/剥线上名（常为空 ⇒ `echo`），且不认 `LoginResp.user`。
    //   这里必须清掉预读的 sub、回退配置 `user`，否则连官方 frps 时 NFRP 会
    //   注册 `{sub}.echo`，与官方 frpc / visitor 的 `echo` 对不上（OS-NC 的
    //   stcp / xtcp 访客等混用场景会找不到隧道）。
    if let Some(user) = effective_user {
        cfg.set_effective_user(Some(user));
    } else if !caps.any() {
        cfg.set_effective_user(None);
    }
    link.udp_binary
        .store(udp_binary, std::sync::atomic::Ordering::Relaxed);
    // v1 大报文上限同样只认服务端回显（官方 frps / 旧版 FrpX 不回显 ⇒ false）。
    link.udp_large
        .store(caps.udp_large, std::sync::atomic::Ordering::Relaxed);
    if udp_binary {
        debug!("服务端选择了二进制 UDP 报文编码");
    }
    if caps.udp_large {
        debug!("服务端已启用 v1 UDP 大报文（单条消息上限 66,060 字节，支持 65,507 B 载荷）");
    }
    if caps.server_cmd {
        debug!("服务端已启用私有管理命令（面板可增删本端代理）");
    }
    match conn.nlink() {
        Some(st) => {
            link.set_nlink_caps(st.caps);
            info!(
                caps = %st.caps,
                trace = %st.trace,
                session = %st.session,
                "NLink v1 协商成功"
            )
        }
        None => {
            if nlink.want_preamble() {
                // preamble 发出去了但服务端没回显：本次按标准模式跑；回退是
                // 限时的，到期后的新连接会重新尝试 preamble（服务端升级 /
                // 改配置开启 NLink 后无需重启客户端）。
                warn!("服务端未回显 NLink 能力，本次按标准模式运行（稍后会重新尝试 NLink）");
                nlink.mark_fallback();
            }
        }
    }
    info!(%run_id, wire = %link.wire, "登录成功（控制通道已加密）");
    if let Ok(mut slot) = previous_run_id.lock() {
        *slot = Some(run_id.clone());
    }

    // 登录成功 ⇒ 清掉上一轮的失败原因与注册结果：面板上的状态必须反映
    // **这一次**会话，而不是上一次重试留下的旧错误。
    if let Some(h) = &hub {
        h.on_session_started();
    }

    // 记下"这个进程登录成功过"。上面那行之前的任何失败都算**首次登录失败**，
    // 由 main 的循环按 `loginFailExit` 决定是退出还是重试。
    logged_in_once.store(true, std::sync::atomic::Ordering::SeqCst);

    let run_id = Arc::new(run_id);

    // 本地管理界面（`[webServer]`）的写请求通道。
    //
    // `_web_guard` 负责在会话结束时摘掉通道 —— 包括下面各种提前 `?` 返回。
    // 不摘的话，重连窗口期的请求会被投进一个没人读的队列，
    // 用户只能干等 20 秒超时，而不是立刻被告知"客户端没连上"。
    //
    // 没开管理界面时 `hub` 是 None：闭包不执行，`web_tx` 随之被丢弃，
    // `web_rx.recv()` 立刻返回 None，下面那个 select 分支被自动禁用。
    let (web_tx, mut web_rx) = tokio::sync::mpsc::unbounded_channel::<web::Request>();
    let _web_guard = hub
        .as_ref()
        .map(|h| web::SessionGuard::new(h.clone(), web_tx));

    // 以 ProxyTable 的当前快照为准（而非启动时的 cfg.proxies）：管理界面
    // 动态新增/删除的代理会在重连后按最新状态重新注册。
    let active_proxies = proxies.list();
    // xtcp 真 P2P：只有配置了 p2p_port 才建立打洞中枢
    let (p2p_route, mut punch_rx) = match p2p::setup(&cfg).await {
        Some((route, rx)) => (Some(route), Some(rx)),
        None => (None, None),
    };
    // 会话一结束（正常断开 / 出错 / future 被取消）就丢掉本代 manager，
    // 避免连接重连后仍从缓存里拿到绑定旧 PunchBus 的 manager。
    let _p2p_tunnel_guard = p2p_route.as_ref().map(|route| P2PTunnelSessionGuard {
        generation: route.generation,
    });
    if p2p_route.is_none() && active_proxies.iter().any(|p| p.proxy_type == "xtcp") {
        warn!("有 xtcp 代理但未配置 p2p_port，xtcp 将退化为中继（与 stcp 相同）");
    }

    // 把当前会话公布出去，visitor 从这里取连接与 run_id
    let _ = session_tx.send(Some(Arc::new(ClientSession {
        link: link.clone(),
        run_id: run_id.clone(),
        p2p: p2p_route.clone(),
    })));

    // 注册代理
    //
    // 注意：官方 frps 会在 NewProxyResp 之间插入 ReqWorkConn（填充工作连接池），
    // 所以不能发送一个就死等一个响应，必须边读边按代理名匹配。
    //
    // 本地映射表按配置里的**原始 `name`** 建。
    //
    // 服务端回包里的 `proxy_name` 是**线上全名** `{user}.{name}`
    // （我们发上去的就是这个，官方 frps 会原样回显），所以先 `strip_user_prefix`
    // 剥一层再查表；万一遇到不回显前缀的实现，strip 对不带前缀的名字也是恒等的。
    // 代理表由 `main` 建好传进来（与本地管理界面共用同一张），这里**不重建** ——
    // 重建会把界面上刚加进去的代理抹掉。
    //
    // 健康检查：先订阅状态变化并取一份快照。首轮**只注册当前健康的代理** ——
    // 配了健康检查但首次探测还没成功（或已判定不健康）的先不注册，与上游
    // `health = 1` 的初始状态一致；探测恢复后由主循环的 health 分支补发
    // `NewProxy`，探测失败则发 `CloseProxy` 把它从服务端（及负载均衡组）摘掉。
    let mut health_rx = health.subscribe();
    let mut last_health = health_rx.borrow_and_update().clone();

    let mut pending: HashSet<String> = HashSet::new();
    // 每个代理名在途的 `NewProxy` 尝试账本（见 [`ProxyAttempts`]）。
    let mut attempts = ProxyAttempts::default();
    // 面板 `add_proxy` 的回滚/尝试归属账本（见 [`PanelAddState`]）。
    let mut panel = PanelAddState::default();
    // 本次会话里已经确认可用的代理：收到成功 `NewProxyResp`（新注册或被续传
    // 会话沿用），或在注册窗口内被面板 `ServerCmd` 新增（服务端 admin 路径
    // 已经直接 `register_proxy` 过它）。续传对账只上报「已注册 ∩ 当前健康」
    // 的代理；不能拿全部 active_proxies 上报，否则暂停期间变得不健康的旧注册
    // 会被服务端继续保留。
    let mut registered: HashSet<String> = HashSet::new();
    // 启动时因健康检查尚未通过而被跳过的代理。若本次确实是续传会话，服务端
    // 可能还留着它们暂停前的旧注册，需要显式 CloseProxy（见下方）。
    let mut skipped_unhealthy: Vec<String> = Vec::new();
    // 服务端通过 ResumeResp 确认本次续传命中；注册等待期间顺带读取。
    let mut resumed = false;
    // Round 18：初始 `NewProxy` 先只编码进发送缓冲、不在这里阻塞写。随后
    // 的循环一边非阻塞推进写、一边读 `NewProxyResp`，两边都不会因为只写不读
    // 而把对端的 TCP 缓冲区写满（几个 60 KB 长名字就能触发互锁）。
    conn.begin_buffered_send();
    for p in &active_proxies {
        if !last_health.get(&p.name).copied().unwrap_or(true) {
            skipped_unhealthy.push(p.name.clone());
            info!(
                proxy = %p.name,
                "健康检查尚未通过：暂不向服务端注册（恢复后自动注册）"
            );
            if let Some(h) = &hub {
                h.note_proxy_err(&p.name, "健康检查未通过，暂未注册（恢复后自动注册）");
            }
            continue;
        }
        // 官方语义：`[transport].useEncryption` 是**客户端级**开关，作用于所有代理。
        // 代理级字段是 NFRP 的扩展（允许单条代理单独开），两者取或。
        // 服务端就是按这个字段决定要不要解密/解压的，漏传会导致"客户端加密、
        // 服务端明文透传"—— 用户看到的是能连上但数据全乱。
        let mut msg = effective_new_proxy(p, &cfg);
        let id = attempts.begin(&p.name);
        stamp_request_id(&conn, &mut msg, id);
        conn.send_msg(&FrpMessage::NewProxy(msg)).await?;
        pending.insert(p.name.clone());
    }

    // 注册窗口的两个独立时限（见 [`RegisterTimeouts`]）：
    // * `reply_deadline` 只在 outbox 排空 / 有写入进展 / 收到事件时（重新）
    //   起算 —— 初始的大 `NewProxy` 还在写的时候，不拿回执窗口去卡它；
    // * `write_deadline` 在 outbox 非空时计时，只在**写入有进展**时重置。
    //   写不出去（socket 满）且一直没有进展时才报「写注册请求超时」，
    //   不会把写停滞误报成等待 `NewProxyResp` 超时。
    // 有效时限：outbox 还有数据 ⇒ 只看写停滞窗口（写不出去时回执窗口无从谈起）；
    // outbox 排空后 ⇒ 只看回执窗口。
    let reply_timeout = register_timeouts.reply;
    let write_stall_timeout = register_timeouts.write_stall;
    let register_timeout_error = |write_stalled: bool| -> anyhow::Error {
        if write_stalled {
            anyhow!("向服务端发送注册请求超时（{write_stall_timeout:?} 内没有写入进展）")
        } else {
            anyhow!("等待 NewProxyResp 超时")
        }
    };
    let mut reply_deadline: Option<tokio::time::Instant> = None;
    let mut write_deadline: Option<tokio::time::Instant> = None;
    loop {
        // 非阻塞推进注册发送缓冲：写不出去（socket 满）就先别死等写，
        // 转去读服务端回执 / 处理其它事件，下一轮再试写。
        if conn.has_buffered_output() {
            let before = conn.buffered_output_remaining();
            let drained = conn.poll_flush_outbox()?;
            let after = conn.buffered_output_remaining();
            let progressed = drained || after < before;
            if progressed {
                let now = tokio::time::Instant::now();
                // 写入有进展 ⇒ 服务端已经能收到（至少一部分）请求：回执窗口
                // 从现在重新起算；写停滞窗口也随进展重置。
                reply_deadline = Some(now + reply_timeout);
                write_deadline = Some(now + write_stall_timeout);
            } else if write_deadline.is_none() {
                // 第一次尝试就没写出去（socket 一开始就是满的）：只启用写
                // 停滞窗口，不启用回执窗口。
                write_deadline = Some(tokio::time::Instant::now() + write_stall_timeout);
            }
            if drained {
                write_deadline = None;
                reply_deadline = Some(tokio::time::Instant::now() + reply_timeout);
            }
        } else {
            write_deadline = None;
            if reply_deadline.is_none() {
                reply_deadline = Some(tokio::time::Instant::now() + reply_timeout);
            }
        }
        if pending.is_empty() && !conn.has_buffered_output() {
            break;
        }
        let next_deadline = if conn.has_buffered_output() {
            write_deadline
        } else {
            reply_deadline
        };
        let left = next_deadline
            .expect("注册窗口仍在等待时至少应有一个截止时间")
            .saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            return Err(register_timeout_error(conn.has_buffered_output()));
        }
        let event = tokio::select! {
            ev = tokio::time::timeout(left, conn.recv_event()) => {
                match ev {
                    Ok(res) => res.context("等待 NewProxyResp 超时")?,
                    Err(_) => {
                        return Err(register_timeout_error(conn.has_buffered_output()));
                    }
                }
            }
            Some(req) = async {
                match punch_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                // 注册等待期间 visitor 已经可能发起打洞：请求必须立刻发出去，
                // 否则要等全部 NewProxyResp 到齐才开始走控制连接。
                conn.send_msg(&req).await?;
                reply_deadline = Some(tokio::time::Instant::now() + reply_timeout);
                continue;
            }
            _ = health_rx.changed() => {
                // 注册窗口期内健康状态也可能翻转：不健康 → CloseProxy；
                // 恢复 → 补发 NewProxy 并纳入 pending 等它的响应。
                let next = health_rx.borrow_and_update().clone();
                let (reg, closed) = apply_health_changes(
                    &mut conn,
                    &proxies,
                    &cfg,
                    hub.as_ref(),
                    &mut last_health,
                    next,
                    &mut attempts,
                )
                .await?;
                for name in closed {
                    registered.remove(&name);
                }
                pending.extend(reg);
                reply_deadline = Some(tokio::time::Instant::now() + reply_timeout);
                continue;
            }
            // 写缓冲还没推完、且暂时没有可读事件：1ms 后重试非阻塞写。
            // （不能只等 recv_event：对端可能正阻塞在写回显我们的请求。）
            _ = tokio::time::sleep(Duration::from_millis(1)), if conn.has_buffered_output() => {
                continue;
            }
        };
        reply_deadline = Some(tokio::time::Instant::now() + reply_timeout);
        let msg = match event {
            nfrp_common::frp::conn::ConnEvent::Msg(m) => Some(*m),
            nfrp_common::frp::conn::ConnEvent::Closed => None,
            nfrp_common::frp::conn::ConnEvent::NLink(f) => {
                // 注册窗口期内就可能收到身份令牌 / 续传回执，必须立刻处理：
                // 令牌丢了会导致之后每一条工作连接都被服务端拒绝。
                resumed |=
                    handle_nlink_frame(&f, &nlink, &link, &run_id, &proxies, &health, &p2p_route)
                        .await;
                reply_deadline = Some(tokio::time::Instant::now() + reply_timeout);
                continue;
            }
        };
        match msg {
            Some(FrpMessage::NewProxyResp(r)) => {
                let matched = attempts.match_response(&r, &cfg.wire_user());
                let raw = matched.local_name.clone();
                let outcome = matched.outcome;
                let stale = outcome.is_some_and(|o| o.stale);
                let has_newer = outcome.is_some_and(|o| o.has_newer);
                // 同一名字可能有多条在途 `NewProxy`（健康反复翻转 / 面板替换）：
                // 只有最后一条也收到回执后才能把名字从 `pending` 移除。
                if !has_newer && !raw.is_empty() {
                    pending.remove(&raw);
                }
                // 只有服务端明确确认成功、本地代理仍在、且此刻仍然健康，
                // 才算本次会话真正持有这个注册（供续传对账使用）；失败 /
                // 已转不健康则去掉。若本地代理已被面板删掉，helper 会补发
                // `CloseProxy`，不要把它当成本次持有的注册。
                let held = route_new_proxy_resp(
                    &r,
                    &matched,
                    &cfg,
                    &proxies,
                    &health,
                    hub.as_ref(),
                    &mut conn,
                )
                .await?;
                if held {
                    if !raw.is_empty() {
                        registered.insert(raw);
                    }
                } else if (!stale && !has_newer) || (!raw.is_empty() && proxies.get(&raw).is_none())
                {
                    // 若还有更晚的在途尝试，先别清 `registered`：等那条回执
                    // 落地时再按它的成败决定（避免中间态误删）。
                    if !raw.is_empty() {
                        registered.remove(&raw);
                    }
                }
            }
            Some(FrpMessage::ReqWorkConn) => {
                spawn_work_conn(
                    link.clone(),
                    run_id.clone(),
                    proxies.clone(),
                    health.clone(),
                    nlink.clone(),
                    // 官方 frps 在登录后（注册窗口内）就会先要一条 work conn 放进
                    // 自己的池子，随后 xtcp 的 NatHole 信令可能选中的正是它。
                    // 这里必须带上 p2p 上下文，否则这条工作连接收到 `NatHoleSid`
                    // 时会走普通中继分支、把 SID 帧当业务数据转发给内网服务。
                    p2p_route.clone(),
                );
            }
            Some(FrpMessage::ServerCmd(cmd)) => {
                if !caps.server_cmd {
                    warn!(op = %cmd.op, "收到未协商的私有管理命令，忽略");
                    continue;
                }
                let resp =
                    apply_server_cmd(&proxies, &cfg, &store, &cmd, &mut panel, &mut conn).await;
                // 健康探测 / 尝试账本 / 续传基线统一同步；Removed 还会补发
                // 幂等 CloseProxy（回滚时清理旧在途 NewProxy 的服务端注册）。
                let re_registered = settle_server_cmd(
                    &resp,
                    &proxies,
                    &health,
                    hub.as_ref(),
                    &mut last_health,
                    &mut attempts,
                    &cfg,
                    &mut conn,
                )
                .await?;
                // 回滚恢复旧配置时若补发了 NewProxy，必须把它纳入 pending 等
                // 回执；否则注册窗口可能在回执到达前就结束、ResumeCommit 漏报。
                pending.extend(re_registered);
                // 面板在注册窗口内新增的代理由服务端 admin 路径直接注册，
                // 不会再有一条 `NewProxyResp` 回来。若不在 `registered` 里
                // 记上，注册循环结束后发出的 ResumeCommit 会把这条刚加好的
                // 代理当成"上次会话残留、本次已删掉"而回收。
                if let Ok(outcome) = &resp {
                    match outcome {
                        // 面板新增 / 回滚恢复：服务端侧都已经持有一条注册
                        // （新增由 admin 直接注册；恢复由控制循环重新注册旧配置）。
                        ServerCmdOutcome::Added(name) | ServerCmdOutcome::Restored(name) => {
                            skipped_unhealthy.retain(|n| n != name);
                            registered.insert(name.clone());
                        }
                        ServerCmdOutcome::Removed(name) => {
                            skipped_unhealthy.retain(|n| n != name);
                            registered.remove(name);
                        }
                        // 回滚针对的是已被更晚新增替换掉的旧尝试：当前条目
                        // （由更晚的 `Added` 记过 `registered`）保持不动。
                        ServerCmdOutcome::RollbackSkipped(_) => {}
                    }
                }
                if let Err(e) = &resp {
                    warn!(op = %cmd.op, "服务端管理命令执行失败：{e:#}");
                }
            }
            Some(other) => {
                let name = other.name();
                if !handle_p2p_control(&other, &cfg, &proxies, &health, &p2p_route).await {
                    debug!("注册期间收到 {}，忽略", name);
                }
            }
            None => bail!("服务端在代理注册完成前断开"),
        }
    }
    // 注册窗口结束：发送缓冲此时必须已全部写出（循环退出条件保证）。
    conn.end_buffered_send();

    // 续传会话的特殊情况：启动时因不健康被跳过、本次**没有重新注册**的代理，
    // 其暂停前的旧注册仍被服务端挂着（端口 / 域名 / 负载均衡组）。健康状态
    // 一直是 false，不会再有 watch 翻转来触发 CloseProxy，所以这里必须补发。
    // 只有 ResumeResp 确认续传命中才需要（普通新会话服务端没有旧状态）。
    if resumed {
        for name in &skipped_unhealthy {
            if health.is_healthy(name) {
                // 注册窗口期内已恢复：pending 循环里已重新注册（或已由对账
                // 名单覆盖），不必再注销。
                continue;
            }
            // 上一次会话里被插件改写过的注册要按确认过的线上别名注销，不能
            // 重新拼 `{user}.{local}` —— 否则服务端的旧注册（`alice.renamed`）
            // 关不掉，而 `ResumeCommit` 名单又已经不包含它。
            let wire_name = proxies.wire_name(name, &cfg.wire_user());
            info!(
                proxy = %name,
                "续传会话：暂停期间健康检查已失败，向服务端注销暂停前的旧注册（CloseProxy）"
            );
            conn.send_msg(&FrpMessage::CloseProxy(CloseProxy {
                proxy_name: wire_name,
            }))
            .await?;
            if let Some(h) = &hub {
                h.note_proxy_err(name, "健康检查未通过，已向服务端注销");
            }
        }
    }

    // 续传对账：把**本次会话真正持有且仍健康**的代理清单交给服务端，让它
    // 回收"上次会话有、这次配置里已经删掉 / 健康检查不再通过"的监听器 /
    // 域名 / 端口 / 负载均衡组成员。
    //
    // 只有在 NLink 已协商且服务端也确认支持续传时才发送：普通新会话 /
    // 回退到标准模式的连接上 `conn.nlink()` 为 None，既不能发扩展帧，服务端
    // 也没有旧状态可对账（此前只检查客户端配置，回退后 `send_nlink` 会失败）。
    // 即使 0 个代理、注册循环一次都没跑，也会发一份空名单完成对账。
    //
    // 编码必须看协商结果（Round 16）：只有服务端回显 `CAP_RESUME_COMMIT_V2`
    // 时才发 v2（`TAG_COMMIT_NAMES_V2`）。0.7.10/0.7.11 旧服务端只读
    // `TAG_DETAIL`，缺失时会当成空名单并关掉该会话的全部代理；未协商 v2
    // 且名单里有旧换行格式无法安全承载的名字时，`encode_resume_commit_for_peer`
    // 返回空帧集（整份跳过对账），旧服务端保守保留全部旧代理。
    if nlink.resume
        && nlink
            .features
            .active()
            .contains(nfrp_common::nlink::CAP_RESUME)
        && conn
            .nlink()
            .is_some_and(|st| st.caps.contains(nfrp_common::nlink::CAP_RESUME))
    {
        let names = resume_commit_names(&proxies, &registered, &health, &cfg.wire_user());
        let peer_caps = conn.nlink().map(|st| st.caps).unwrap_or_default();
        let plan = nfrp_common::nlink::frame::encode_resume_commit_for_peer(&names, peer_caps);
        if !plan.skipped.is_empty() {
            warn!(
                skipped = plan.skipped.len(),
                proxies = names.len(),
                "对端未协商 ResumeCommit v2，且名单含旧换行格式无法安全承载的名字；\
                 跳过本次对账以保留旧服务端的全部代理（宽限期后回收）"
            );
        }
        // 名单超过单帧上限时自动分片（0.7.2 起）。
        // 只有一片时线上格式与 0.7.1 完全相同，老服务端照常解析。
        if plan.frames.len() > 1 {
            debug!(
                chunks = plan.frames.len(),
                proxies = names.len(),
                "代理名单较大，ResumeCommit 拆成多帧发送"
            );
        }
        for frame in plan.frames {
            conn.send_nlink(&frame).await?;
        }
    }

    // 预建工作连接（与官方 frpc 的 pool_count 行为一致）
    for _ in 0..cfg.pool_count.max(0) {
        spawn_work_conn(
            link.clone(),
            run_id.clone(),
            proxies.clone(),
            health.clone(),
            nlink.clone(),
            p2p_route.clone(),
        );
    }

    // 官方 `control.go`：`heartbeatInterval > 0` 才发送 Ping，`heartbeatInterval`
    // 与 `heartbeatTimeout` 都 > 0 才做 Pong 超时判定；负数表示关闭。
    let mut ticker = if cfg.heartbeat_interval > 0 {
        let mut t = interval(Duration::from_secs(cfg.heartbeat_interval as u64));
        t.tick().await; // 丢掉立即触发的第一次
        Some(t)
    } else {
        None
    };
    let mut last_pong = std::time::Instant::now();
    let mut reports = crate::reports::subscribe();

    loop {
        tokio::select! {
            Some(ip) = async { reports.as_mut()?.recv().await }, if reports.is_some() => {
                conn.send_msg(&FrpMessage::ServerCmdResp(nfrp_common::frp::msg::ServerCmdResp {
                    op: "frpx.ban.v1".into(),
                    id: crate::reports::signed(&run_id,ip),
                    ..Default::default()
                })).await?;
            }
            event = conn.recv_event() => {
                let msg = match event? {
                    nfrp_common::frp::conn::ConnEvent::Msg(m) => *m,
                    nfrp_common::frp::conn::ConnEvent::Closed => {
                        info!("服务端关闭了控制连接");
                        // 控制连接没了：还在等的打洞请求必须立刻失败，
                        // 否则 visitor 会干等到超时才回退中继
                        if let Some(route) = &p2p_route {
                            route.bus.clear();
                        }
                        break;
                    }
                    nfrp_common::frp::conn::ConnEvent::NLink(f) => {
                        let _ = handle_nlink_frame(
                            &f, &nlink, &link, &run_id, &proxies, &health, &p2p_route,
                        )
                        .await;
                        continue;
                    }
                };
                // 官方 NatHole 响应 / 私有 NatHole 通知与注册等待期走同一个入口。
                if handle_p2p_control(&msg, &cfg, &proxies, &health, &p2p_route).await {
                    continue;
                }
                match msg {
                    FrpMessage::ReqWorkConn => {
                        debug!("收到 ReqWorkConn，建立工作连接");
                        spawn_work_conn(
                    link.clone(),
                    run_id.clone(),
                    proxies.clone(),
                    health.clone(),
                    nlink.clone(),
                    p2p_route.clone(),
                );
                    }
                    FrpMessage::Pong(p) => {
                        if !p.error.is_empty() {
                            warn!("服务端 Pong 返回错误：{}", p.error);
                            // 官方 `control.go` 的 `handlePong`：服务端明确报 Pong
                            // 错误（心跳凭证失效、httpPlugins 拒绝等）时关闭控制
                            // 会话，让外层重连并重新登录；不能只提示后继续用这条
                            // 已被服务端判定无效的会话。
                            bail!("服务端 Pong 返回错误：{}", p.error);
                        }
                        last_pong = std::time::Instant::now();
                    }
                    // 健康恢复后补发的 NewProxy，或其它重注册路径的响应。
                    FrpMessage::NewProxyResp(r) => {
                        let matched = attempts.match_response(&r, &cfg.wire_user());
                        // 同样回查本地表：健康恢复后发出的 NewProxy 在回执到达前
                        // 也可能被面板删掉，迟到的成功回执必须补 CloseProxy。
                        // 面板替换后的旧失败回执由 helper 识别并忽略。
                        let _ = route_new_proxy_resp(
                            &r,
                            &matched,
                            &cfg,
                            &proxies,
                            &health,
                            hub.as_ref(),
                            &mut conn,
                        )
                        .await?;
                    }
                    // 面板下发的管理命令（增删代理）
                    FrpMessage::ServerCmd(cmd) => {
                        if !caps.server_cmd {
                            // 服务端没回显过这个能力却发了命令：要么是 bug，
                            // 要么是对端不规矩。忽略比照做更安全。
                            warn!(op = %cmd.op, "收到未协商的私有管理命令，忽略");
                            continue;
                        }
                        let resp =
                            apply_server_cmd(&proxies, &cfg, &store, &cmd, &mut panel, &mut conn)
                                .await;
                        // 注册窗口结束后新增 / 替换动态代理时，同样重置旧配置
                        // 残留的健康状态与探测任务；删除 / 回滚时补发幂等
                        // CloseProxy，清掉服务端可能残留的旧在途注册。
                        let _ = settle_server_cmd(
                            &resp,
                            &proxies,
                            &health,
                            hub.as_ref(),
                            &mut last_health,
                            &mut attempts,
                            &cfg,
                            &mut conn,
                        )
                        .await?;
                        if let Err(e) = &resp {
                            warn!(op = %cmd.op, "服务端管理命令执行失败：{e:#}");
                        }
                    }
                    other => debug!("忽略消息：{}", other.name()),
                }
            }
            Some(req) = async {
                match punch_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    // 没开 P2P 时这个分支永不就绪，否则会空转烧 CPU
                    None => std::future::pending().await,
                }
            } => {
                conn.send_msg(&req).await?;
            }
            // 本地管理界面（`[webServer]`）发来的写请求。
            //
            // 必须在这里处理：控制连接被本循环独占，也只有在这里才能
            // "一边等 `NewProxyResp`、一边顺手处理 `ReqWorkConn`" ——
            // 服务端正等着工作连接，慢一步它就认为本端掉线了。
            Some(req) = web_rx.recv() => {
                let mut web_ctx = web::RequestContext {
                    attempts: &mut attempts,
                    last_health: &mut last_health,
                    panel: &mut panel,
                    hub: hub.as_ref(),
                    server_cmd: caps.server_cmd,
                };
                let touched = web::handle_request(
                    req,
                    &mut conn,
                    &link,
                    &run_id,
                    &proxies,
                    &store,
                    &health,
                    &cfg,
                    &mut web_ctx,
                )
                .await;
                if let Some(name) = touched {
                    // web 的 add / remove 同样调用了 `Monitor::reset` / `remove`
                    // （健康状态由“缺失 ⇒ 健康”重新对齐）。像 `ServerCmd` 分支
                    // 一样清掉该名字的 `last_health` 基线，避免旧 `false` 在
                    // 下一次 `health_rx.changed()` 里被误当成恢复翻转而重复
                    // 补发 `NewProxy`（尤其“删掉后立即同名重建”）。
                    last_health.remove(&name);
                }
            }
            // 健康状态翻转：不健康 → CloseProxy（从服务端 / 负载均衡组摘掉），
            // 恢复 → NewProxy（重新注册）。watch 快照不会丢翻转；这里拿着
            // 控制连接独占权，发送顺序与状态变化顺序一致。
            _ = health_rx.changed() => {
                let next = health_rx.borrow_and_update().clone();
                let (reg, _closed) = apply_health_changes(
                    &mut conn,
                    &proxies,
                    &cfg,
                    hub.as_ref(),
                    &mut last_health,
                    next,
                    &mut attempts,
                )
                .await?;
                let _ = reg;
            }
            _ = async {
                match ticker.as_mut() {
                    Some(t) => {
                        t.tick().await;
                    }
                    None => std::future::pending::<()>().await,
                }
            } => {
                let ts = util::now_unix_secs() as i64;
                let mut ping = Ping { timestamp: ts, ..Default::default() };
                if cfg
                    .auth
                    .additional_scopes
                    .iter()
                    .any(|s| s == "HeartBeats")
                {
                    let cred = current_credential(&cfg, &token_source).await?;
                    ping.privilege_key = cred.wire_value(ts);
                }
                conn.send_msg(&FrpMessage::Ping(ping))
                .await?;
                if cfg.heartbeat_timeout > 0
                    && last_pong.elapsed() > Duration::from_secs(cfg.heartbeat_timeout as u64)
                {
                    bail!("{} 秒未收到 Pong，判定连接已死", cfg.heartbeat_timeout);
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nfrp_common::config::ProxyConfig;
    use nfrp_common::frp::WireVersion;

    use crate::tests::full_tcp_config;

    /// 测试内等待事件 / 对账帧 / 假服务端任务收尾的上限。
    ///
    /// 这些不是生产死线：只用于在实现真的挂住时让用例报错而不是永久卡住。
    /// `cargo test --workspace` 并发跑多个测试进程、机器满载时，异步任务可能
    /// 十几秒才被调度到；旧值 10s（以及 join 用的 3s）会产生「重跑即过」的
    /// 假失败。放宽后真实回归仍会失败，只是失败前多等一会儿；生产代码里的
    /// 超时（登录、注册窗口、握手）与相关断言一律不变。
    const TEST_WAIT: Duration = Duration::from_secs(60);

    // -----------------------------------------------------------------------
    // resolve_uploaded_proxy：服务端下发名 → 本地配置
    //
    // xtcp 就是栽在这里的：`NatHoleClient.proxy_name` 是线上全名 `alice.p2p-echo`，
    // 本地表键是 `p2p-echo`，漏剥前缀就被当「未知代理」忽略，
    // P2P **静默退化成中继**（数据照样通，只有"走没走直连"这条断言会红）。
    // -----------------------------------------------------------------------

    /// 本地映射表：键是配置里的**原始** `name`（与 `run_session` 里一致）。
    fn local_map(names: &[&str]) -> std::collections::HashMap<String, ProxyConfig> {
        names
            .iter()
            .map(|n| {
                let mut cfg = full_tcp_config();
                cfg.name = (*n).to_string();
                ((*n).to_string(), cfg)
            })
            .collect()
    }

    /// 服务端下发**带前缀的线上全名**时必须能查到。
    #[test]
    fn 带前缀的下发名能查到本地代理() {
        let m = registry::ProxyTable::from_iter(local_map(&["p2p-echo"]).into_values());
        let (raw, p) = resolve_uploaded_proxy("alice", "alice.p2p-echo", &m)
            .expect("带 user 前缀的线上全名应当能查到");
        assert_eq!(raw, "p2p-echo", "查到的应当是配置里的原始名");
        assert_eq!(p.name, "p2p-echo");
    }

    /// 服务端若原样回显（不带前缀），也要能查到 —— strip 对不带前缀的名字是恒等的。
    #[test]
    fn 不带前缀的下发名同样能查到() {
        let m = registry::ProxyTable::from_iter(local_map(&["p2p-echo"]).into_values());
        let (raw, _) = resolve_uploaded_proxy("alice", "p2p-echo", &m).expect("应当能查到");
        assert_eq!(raw, "p2p-echo");
    }

    /// 没配 `user` 时表键就是原名。
    #[test]
    fn 无_user_时能查到() {
        let m = registry::ProxyTable::from_iter(local_map(&["web-a"]).into_values());
        assert!(resolve_uploaded_proxy("", "web-a", &m).is_some());
    }

    /// 别人的前缀不该被剥掉：`bob` 的客户端收到 `alice.web-a` 必须查不到，
    /// 否则它会去服务别人的代理。
    #[test]
    fn 别人的前缀不会被剥掉() {
        let m = registry::ProxyTable::from_iter(local_map(&["web-a"]).into_values());
        assert!(
            resolve_uploaded_proxy("bob", "alice.web-a", &m).is_none(),
            "非本用户的代理名必须查不到"
        );
    }

    /// 完全不认识的代理名 → `None`（调用方据此走「未知代理」分支）。
    #[test]
    fn 未知代理返回_none() {
        let m = registry::ProxyTable::from_iter(local_map(&["web-a"]).into_values());
        assert!(resolve_uploaded_proxy("alice", "alice.nope", &m).is_none());
    }

    /// Round 22：OIDC 下服务端用 `sub` 覆盖 `Login.user`。客户端配置的 `user`
    /// 为空时，必须用 `LoginResp.user` 回显的 sub 拼/剥线上全名；否则旧实现
    /// 会把服务端回显的 `alice@example.com.oidc-tcp` 当成"已删除代理"并补发
    /// `CloseProxy`，隧道永远起不来。
    #[tokio::test]
    async fn oidc_echoed_sub_resolves_new_proxy_resp_instead_of_deleting_it() {
        let mut cfg = ClientConfig::default();
        cfg.user.clear(); // 真实 OIDC 配置通常不写顶层 user
        cfg.set_effective_user(Some("alice@example.com".into()));

        let mut proxy = full_tcp_config();
        proxy.name = "oidc-tcp".into();
        let proxies = registry::ProxyTable::from_iter([proxy.clone()]);

        // 注册请求必须按服务端生效身份（sub）加前缀。
        let msg = effective_new_proxy(&proxy, &cfg);
        assert_eq!(
            msg.proxy_name, "alice@example.com.oidc-tcp",
            "NewProxy 的线上全名必须带 OIDC sub 前缀"
        );
        assert!(
            resolve_uploaded_proxy(&cfg.wire_user(), &msg.proxy_name, &proxies).is_some(),
            "服务端回显的 sub 前缀名必须能解析回本地原始名"
        );

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let mut conn = FrpConn::new(Box::pin(client_io), WireVersion::V1);
        let mut peer = FrpConn::new(Box::pin(server_io), WireVersion::V1);
        let health = health::Monitor::detached();
        let resp = NewProxyResp {
            proxy_name: "alice@example.com.oidc-tcp".into(),
            remote_addr: "127.0.0.1:7000".into(),
            error: String::new(),
            ..Default::default()
        };
        let kept = handle_new_proxy_resp(&resp, &cfg, &proxies, &health, None, &mut conn)
            .await
            .expect("处理 NewProxyResp 不应报错");
        assert!(kept, "回显名解析成功：本地代理仍在，不能当成已删除");
        assert!(
            tokio::time::timeout(Duration::from_millis(200), peer.recv_msg())
                .await
                .is_err(),
            "解析成功后不应向服务端补发 CloseProxy 注销刚注册的代理"
        );
    }

    /// 注册窗口期（`pending` 非空）到达的 `NatHoleResp` 必须立即交到等待者，
    /// 不能像旧注册循环那样丢进 `Some(other) => 忽略`，否则 visitor 会一直
    /// 等到 `PUNCH_TIMEOUT`（/ 直接失败）。
    #[tokio::test]
    #[allow(clippy::field_reassign_with_default)]
    async fn nat_hole_resp_during_registration_reaches_waiter() {
        let mut cfg = nfrp_common::config::ClientConfig::default();
        cfg.server_addr = "127.0.0.1".into();
        cfg.p2p_enable = true;
        cfg.p2p_port = Some(12345);
        let cfg = Arc::new(cfg);
        let (route, mut punch_rx) = p2p::setup(&cfg).await.expect("p2p setup");
        let route = Some(route);

        let waiter = route
            .as_ref()
            .unwrap()
            .bus
            .request(msg::NatHoleVisitor {
                transaction_id: "txn-reg".into(),
                proxy_name: "alice.p2p".into(),
                ..Default::default()
            })
            .expect("登记打洞等待者");
        // 模拟注册循环中 visitor 已经发起打洞：punch_rx 里应有一条待发请求。
        let req = tokio::time::timeout(TEST_WAIT, punch_rx.recv())
            .await
            .expect("punch 请求应当立即可用")
            .expect("punch 通道");
        assert!(matches!(req, FrpMessage::NatHoleVisitor(_)));

        let proxies = registry::ProxyTable::from_iter(std::iter::empty::<ProxyConfig>());
        let health = health::Monitor::start(&cfg);
        let mut pending = std::collections::HashSet::from(["web".to_string()]);
        let resp = FrpMessage::NatHoleResp(msg::NatHoleResp {
            transaction_id: "txn-reg".into(),
            sid: "sid-reg".into(),
            ..Default::default()
        });
        assert!(
            handle_p2p_control(&resp, &cfg, &proxies, &health, &route).await,
            "NatHoleResp 必须在注册等待期内被消费"
        );
        assert!(
            !pending.is_empty(),
            "NewProxyResp 尚未到达，注册循环确实还在等待"
        );
        pending.remove("web");

        let got = tokio::time::timeout(TEST_WAIT, waiter)
            .await
            .expect("等待者必须立即完成，而不是等 PUNCH_TIMEOUT")
            .expect("等待通道关闭");
        assert_eq!(got.sid, "sid-reg");

        // 无关消息仍返回 false，注册循环继续走原有的忽略逻辑。
        assert!(
            !handle_p2p_control(
                &FrpMessage::NewProxyResp(Default::default()),
                &cfg,
                &proxies,
                &health,
                &route
            )
            .await
        );
    }

    /// Round 29：注册窗口内（`NewProxyResp` 尚未到达）收到的 `ReqWorkConn`
    /// 所创建的工作连接必须带上当前会话的 `p2p_route`。
    ///
    /// 官方 frps 登录后马上就向客户端要一条工作连接放进自己的池子（早于
    /// `NewProxyResp`）。如果这条连接随后被 xtcp 的 `NatHoleSid` 选中，而它
    /// 在生成时 `p2p_route == None`，客户端会把它当成普通中继：把 SID 帧写进
    /// 内网服务，也永远不会回 `NatHoleClient`。官方 frps + NFRP provider 的
    /// `ONN` 混合互操作实测 3/3 卡死（10 秒超时，随后回退中继失败）。
    #[tokio::test]
    #[allow(clippy::field_reassign_with_default)]
    async fn req_work_conn_during_registration_keeps_p2p_route_for_nathole() {
        use nfrp_common::frp::conn::{ConnEvent, FrpConn};
        use nfrp_common::frp::msg::{NatHoleSid, StartWorkConn};
        use tokio::net::{TcpListener, UdpSocket};

        const SID: &str = "r29-registration-nathole-sid";

        /// 最小 STUN Binding Response：XOR-MAPPED-ADDRESS = `mapped`。
        fn xor_mapped_response(txn: &[u8; 12], mapped: std::net::SocketAddr) -> Vec<u8> {
            const MAGIC_COOKIE: u32 = 0x2112_A442;
            let c = MAGIC_COOKIE.to_be_bytes();
            let mut attr = vec![0x00u8, if mapped.is_ipv4() { 0x01 } else { 0x02 }];
            let enc_port = mapped.port() ^ ((MAGIC_COOKIE >> 16) as u16);
            attr.extend_from_slice(&enc_port.to_be_bytes());
            match mapped.ip() {
                std::net::IpAddr::V4(ip) => {
                    let mut oct = ip.octets();
                    for i in 0..4 {
                        oct[i] ^= c[i];
                    }
                    attr.extend_from_slice(&oct);
                }
                std::net::IpAddr::V6(ip) => {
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
            resp.extend_from_slice(&0x0101u16.to_be_bytes());
            resp.extend_from_slice(&((attr.len() + 4) as u16).to_be_bytes());
            resp.extend_from_slice(&MAGIC_COOKIE.to_be_bytes());
            resp.extend_from_slice(txn);
            resp.extend_from_slice(&0x0020u16.to_be_bytes());
            resp.extend_from_slice(&(attr.len() as u16).to_be_bytes());
            resp.extend_from_slice(&attr);
            resp
        }

        // 官方 NatHole Prepare 会先做 STUN；没有它 official_provider 会在
        // 发 NatHoleClient 之前就退出去打日志，测不到工作连接路由。
        let stun = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let stun_port = stun.local_addr().unwrap().port();
        let stun_task = tokio::spawn(async move {
            let mut buf = [0u8; 1500];
            while let Ok((n, peer)) = stun.recv_from(&mut buf).await {
                if n >= 20 {
                    let mut txn = [0u8; 12];
                    txn.copy_from_slice(&buf[8..20]);
                    let _ = stun.send_to(&xor_mapped_response(&txn, peer), peer).await;
                }
            }
        });

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (got_tx, got_rx) = tokio::sync::oneshot::channel::<String>();
        let server = tokio::spawn(async move {
            let mut ctrl =
                accept_control_with_nlink(&listener, "run-r29-nathole-registration", false, &[])
                    .await;
            // 只等 NewProxy 发出；故意先不回 NewProxyResp，让客户端停在注册窗口内。
            loop {
                match ctrl.recv_event().await.expect("读控制连接") {
                    ConnEvent::Msg(m) if matches!(&*m, FrpMessage::NewProxy(_)) => break,
                    ConnEvent::Msg(_) | ConnEvent::NLink(_) => {}
                    ConnEvent::Closed => panic!("控制连接提前关闭"),
                }
            }
            // 官方 frps 的 pool_count 行为：注册窗口内就发 ReqWorkConn。
            ctrl.send_msg(&FrpMessage::ReqWorkConn)
                .await
                .expect("发送 ReqWorkConn");
            let (raw, _) = listener.accept().await.expect("应收到客户端工作连接");
            let mut work = FrpConn::new(Box::pin(raw), WireVersion::V1);
            let first = work
                .recv_msg()
                .await
                .expect("读 NewWorkConn")
                .expect("工作连接提前关闭");
            assert!(
                matches!(first, FrpMessage::NewWorkConn(_)),
                "首帧应为 NewWorkConn"
            );
            work.send_msg(&FrpMessage::StartWorkConn(StartWorkConn {
                proxy_name: "xtcp-echo".into(),
                ..Default::default()
            }))
            .await
            .expect("发送 StartWorkConn");
            work.send_msg(&FrpMessage::NatHoleSid(NatHoleSid {
                sid: SID.into(),
                ..Default::default()
            }))
            .await
            .expect("发送 NatHoleSid");
            work.shutdown().await.expect("优雅关闭工作连接");
            // 客户端必须把 SID 交给 official_provider 并发回 NatHoleClient（走
            // 控制连接）；若是 None route 会去连内网服务、这里永远等不到。
            let got = tokio::time::timeout(Duration::from_secs(15), async {
                loop {
                    match ctrl.recv_event().await.expect("读控制连接") {
                        ConnEvent::Msg(m) => {
                            if let FrpMessage::NatHoleClient(m) = *m {
                                return m.sid;
                            }
                        }
                        ConnEvent::NLink(_) => {}
                        ConnEvent::Closed => panic!("控制连接提前关闭"),
                    }
                }
            })
            .await
            .expect("注册窗口内 ReqWorkConn 的工作连接必须识别 NatHoleSid 并回 NatHoleClient");
            let _ = got_tx.send(got);
            tokio::time::sleep(Duration::from_secs(1)).await;
        });

        let mut cfg = ClientConfig::default();
        cfg.server_addr = "127.0.0.1".into();
        cfg.server_port = i64::from(port);
        cfg.tls_enable = false;
        cfg.tcp_mux = false;
        cfg.pool_count = 0;
        cfg.heartbeat_interval = 3600;
        cfg.heartbeat_timeout = 7200;
        cfg.nlink.enable = true;
        cfg.nlink.resume = true;
        cfg.p2p_enable = true;
        cfg.nat_hole_stun_server = format!("127.0.0.1:{stun_port}");
        cfg.proxies.push(ProxyConfig {
            name: "xtcp-echo".into(),
            proxy_type: "xtcp".into(),
            secret_key: "sk".into(),
            local_addr: "127.0.0.1:1".into(),
            ..Default::default()
        });

        let session = spawn_session_with_timeouts(Arc::new(cfg), RegisterTimeouts::default());
        let sid = tokio::time::timeout(TEST_WAIT, got_rx)
            .await
            .expect("等待 NatHoleClient 超时")
            .expect("假服务端任务丢失");
        assert_eq!(sid, SID, "provider 必须回传收到的那条 NatHoleSid");
        session.abort();
        let _ = session.await;
        server.abort();
        let _ = server.await;
        stun_task.abort();
    }

    // -----------------------------------------------------------------------
    // Round 10：健康状态翻转 → CloseProxy / NewProxy
    // -----------------------------------------------------------------------

    fn group_member_cfg(name: &str) -> ProxyConfig {
        ProxyConfig {
            name: name.into(),
            proxy_type: "tcp".into(),
            local_addr: "127.0.0.1:1".into(),
            remote_port: 6200,
            group: "g".into(),
            group_key: "k".into(),
            health_check_type: "tcp".into(),
            health_check_interval_s: 1,
            health_check_timeout_s: 1,
            health_check_max_failed: 1,
            ..Default::default()
        }
    }

    /// 假服务端控制面握手（开启 NLink），并按需回一条 `ResumeResp`。
    ///
    /// 客户端测试必须和控制面一样走 NLink 协商，否则 `run_session` 不会认为
    /// 服务端支持续传（`conn.nlink()` 为 None 时 `send_nlink` 无从发送）。
    /// `restored` 列在 `ResumeResp` 的 detail 里，表示服务端暂停前仍挂着的
    /// 代理（客户端当前只读 ok / token，不消费该列表）。
    async fn accept_control_with_nlink(
        listener: &tokio::net::TcpListener,
        run_id: &str,
        resume_ok: bool,
        restored: &[&str],
    ) -> FrpConn {
        let (stream, _) = listener.accept().await.expect("假服务端 accept");
        control_handshake_with_nlink(Box::pin(stream), run_id, resume_ok, restored).await
    }

    /// 同 [`accept_control_with_nlink`]，但服务端走 `tcpMux`（yamux）：
    /// 握手在客户端打开的第一条 yamux 控制流上完成，返回的 `MuxAcceptor`
    /// 必须由调用方保活（丢弃它不影响已接受的流，但不再接新流）。
    async fn accept_control_with_nlink_mux(
        listener: &tokio::net::TcpListener,
        run_id: &str,
        resume_ok: bool,
        restored: &[&str],
    ) -> (FrpConn, nfrp_common::frp::mux::MuxAcceptor) {
        let (stream, _) = listener.accept().await.expect("假服务端 accept");
        let mut acc = nfrp_common::frp::mux::serve(Box::pin(stream), None);
        let ctrl = acc.accept().await.expect("应收到 yamux 控制流");
        let conn = control_handshake_with_nlink(ctrl, run_id, resume_ok, restored).await;
        (conn, acc)
    }

    /// 在任意已建立的流（裸 TCP / yamux 流）上完成假服务端握手并回 ResumeResp。
    async fn control_handshake_with_nlink(
        stream: nfrp_common::frp::stream::BoxStream,
        run_id: &str,
        resume_ok: bool,
        restored: &[&str],
    ) -> FrpConn {
        use nfrp_common::frp::conn::ServerAccept;
        use nfrp_common::nlink::frame::{Frame, FrameKind, TAG_DETAIL, TAG_OK};

        let accepted = conn::server_handshake_authz_ext(
            stream,
            &nfrp_common::security::AuthProvider::Token(String::new()),
            run_id,
            |_| Ok(nfrp_common::security::Role::unrestricted()),
            0,
            None,
            None,
            Some(nfrp_common::nlink::compiled_caps().bits()),
        )
        .await
        .expect("假服务端握手");
        let ServerAccept::Control { mut conn, .. } = accepted else {
            panic!("应得到控制连接");
        };
        let mut resp = Frame::new(FrameKind::ResumeResp).with(TAG_OK, vec![u8::from(resume_ok)]);
        if !restored.is_empty() {
            resp = resp.with(TAG_DETAIL, restored.join("\n").into_bytes());
        }
        conn.send_nlink(&resp).await.expect("发送 ResumeResp");
        conn
    }

    async fn next_msg(rx: &mut tokio::sync::mpsc::UnboundedReceiver<FrpMessage>) -> FrpMessage {
        tokio::time::timeout(TEST_WAIT, rx.recv())
            .await
            .expect("等控制消息超时")
            .expect("假服务端通道关闭")
    }

    /// 纯 diff：两个同组代理里只有变不健康的那一个会被 CloseProxy，恢复时
    /// 也只重注册它；健康成员不会被误伤。没配健康检查 / 已被删掉的代理无动作。
    #[test]
    fn health_changes_only_touches_the_member_that_flipped() {
        let proxies = registry::ProxyTable::from_iter([
            group_member_cfg("healthy-member"),
            group_member_cfg("dead-member"),
        ]);
        let mut prev = std::collections::HashMap::new();
        prev.insert("healthy-member".to_string(), true);
        prev.insert("dead-member".to_string(), true);
        let mut next = prev.clone();
        next.insert("dead-member".to_string(), false);

        let (reg, close) = health_changes(&prev, &next, &proxies);
        assert!(reg.is_empty(), "没有成员恢复时不该重注册：{reg:?}");
        assert_eq!(close, vec!["dead-member".to_string()]);

        // 恢复：只重新注册刚恢复的那个组成员。
        let (reg, close) = health_changes(&next, &prev, &proxies);
        assert_eq!(reg, vec!["dead-member".to_string()]);
        assert!(close.is_empty());

        // 没配健康检查的代理不出现在快照里 → 前后都按健康处理，无动作。
        let empty = registry::ProxyTable::from_iter(std::iter::empty::<ProxyConfig>());
        let (reg, close) = health_changes(
            &std::collections::HashMap::new(),
            &std::collections::HashMap::new(),
            &proxies,
        );
        assert!(reg.is_empty() && close.is_empty());
        // 已被面板 / ServerCmd 删掉的代理：快照翻转也不再向服务端发消息。
        let (reg, close) = health_changes(&prev, &next, &empty);
        assert!(reg.is_empty() && close.is_empty());
    }

    /// Round 12 回归：续传对账的名单必须是「本次会话实际注册成功 ∩ 当前健康」。
    /// 不健康 / 注册失败 / 本次没注册的代理都不能列进去 —— 服务端会保留
    /// `ResumeCommit` 名单里的旧注册，漏掉它们就等于把死后端留在负载均衡组。
    #[test]
    fn resume_commit_only_lists_healthy_registered_proxies() {
        let proxies = registry::ProxyTable::from_iter([
            group_member_cfg("serving"),
            group_member_cfg("unhealthy"),
            group_member_cfg("failed-register"),
            group_member_cfg("plain"),
        ]);
        let health = health::Monitor::detached();
        health.record("serving", "serving", true, 1);
        health.record("unhealthy", "unhealthy", true, 1);
        health.record("unhealthy", "unhealthy", false, 1);
        health.record("failed-register", "failed-register", true, 1);

        let registered = HashSet::from([
            "serving".to_string(),
            "unhealthy".to_string(),
            "plain".to_string(),
        ]);
        let names = resume_commit_names(&proxies, &registered, &health, "alice");
        assert_eq!(
            names,
            vec!["alice.plain".to_string(), "alice.serving".to_string()],
            "只有已注册且仍健康的代理可以出现在 ResumeCommit"
        );

        // 一个都不剩时必须上报空名单：服务端据此把旧端口 / 域名 / 组成员全回收。
        let none = resume_commit_names(
            &proxies,
            &HashSet::from(["unhealthy".to_string()]),
            &health,
            "alice",
        );
        assert!(
            none.is_empty(),
            "没有健康且已注册的代理时必须上报空名单：{none:?}"
        );
    }

    /// Round 10 回归（2 成员负载均衡组）：假服务端走 NLink 控制面握手 + 收消息。
    /// 组里 `dead-member` 健康翻转时必须收到 `CloseProxy("alice.dead-member")`
    /// （服务端据此把它从 PortGroup 摘掉，轮询不会再打到死后端），恢复后再
    /// 收到同一成员的 `NewProxy` 重新加入组；健康成员全程不受影响。
    #[tokio::test]
    #[allow(clippy::field_reassign_with_default)]
    async fn health_transition_closes_and_reregisters_unhealthy_group_member() {
        crate::tests::install_test_nlink();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, mut seen) = tokio::sync::mpsc::unbounded_channel::<FrpMessage>();
        let server = tokio::spawn(async move {
            let mut conn =
                accept_control_with_nlink(&listener, "run-health-group", false, &[]).await;
            while let Ok(Some(m)) = conn.recv_msg().await {
                if let FrpMessage::NewProxy(np) = &m {
                    conn.send_msg(&FrpMessage::NewProxyResp(
                        nfrp_common::frp::msg::NewProxyResp {
                            proxy_name: np.proxy_name.clone(),
                            remote_addr: "127.0.0.1:6200".into(),
                            error: String::new(),
                            ..Default::default()
                        },
                    ))
                    .await
                    .expect("回 NewProxyResp");
                }
                let _ = tx.send(m);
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
        // 与续传用例共用进程级 NLink 单例：必须协商 NLink，否则客户端会
        // 回退标准模式，而续传用例需要 `conn.nlink()` 存在。
        cfg.nlink.enable = true;
        cfg.nlink.resume = true;
        cfg.proxies.push(group_member_cfg("healthy-member"));
        cfg.proxies.push(group_member_cfg("dead-member"));
        let cfg = Arc::new(cfg);

        // 不走真实探测（间隔是秒级），测试直接驱动健康状态。
        let health = health::Monitor::detached();
        health.record("healthy-member", "healthy-member", true, 1);
        health.record("dead-member", "dead-member", true, 1);

        let store = Arc::new(store::Store::from_config(&cfg).expect("默认配置不落盘"));
        let proxies = registry::ProxyTable::from_iter(cfg.proxies.iter().cloned());
        let (session_tx, _session_rx) =
            tokio::sync::watch::channel::<Option<Arc<ClientSession>>>(None);
        let session = tokio::spawn(run_session(SessionDeps {
            cfg: cfg.clone(),
            session_tx,
            health: health.clone(),
            logged_in_once: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            token_source: None,
            store,
            proxies,
            hub: None,
            previous_run_id: Arc::new(std::sync::Mutex::new(None)),
            register_timeouts: RegisterTimeouts::default(),
        }));

        // 前提：首轮把组里的两个成员都注册上去。
        let mut registered: Vec<String> = Vec::new();
        for _ in 0..2 {
            match next_msg(&mut seen).await {
                FrpMessage::NewProxy(np) => {
                    assert_eq!(np.proxy_type, "tcp");
                    assert_eq!(np.group, "g", "两个成员应同属一个负载均衡组");
                    assert_eq!(np.group_key, "k");
                    registered.push(np.proxy_name);
                }
                other => panic!("首轮应先注册两个组成员，实际收到 {}", other.name()),
            }
        }
        registered.sort();
        assert_eq!(
            registered,
            vec![
                "alice.dead-member".to_string(),
                "alice.healthy-member".to_string()
            ],
            "前提：2 成员组都已注册"
        );

        // 不健康：只注销 dead-member；服务端收到 CloseProxy 会把它从 PortGroup 摘掉。
        health.record("dead-member", "dead-member", false, 1);
        match next_msg(&mut seen).await {
            FrpMessage::CloseProxy(c) => {
                assert_eq!(
                    c.proxy_name, "alice.dead-member",
                    "CloseProxy 必须用带 user 前缀的线上全名"
                );
                registered.retain(|n| n != &c.proxy_name);
            }
            other => panic!(
                "dead-member 变不健康应收到 CloseProxy，实际收到 {}",
                other.name()
            ),
        }
        assert_eq!(
            registered,
            vec!["alice.healthy-member".to_string()],
            "组里只剩健康成员，负载均衡不会再轮询到死后端"
        );

        // 恢复：重新注册 dead-member，回到 2 成员组。
        health.record("dead-member", "dead-member", true, 1);
        match next_msg(&mut seen).await {
            FrpMessage::NewProxy(np) => {
                assert_eq!(np.proxy_name, "alice.dead-member");
                assert_eq!(np.group, "g");
                registered.push(np.proxy_name);
            }
            other => panic!(
                "dead-member 恢复后应重新收到 NewProxy，实际收到 {}",
                other.name()
            ),
        }
        registered.sort();
        assert_eq!(
            registered.len(),
            2,
            "恢复后 dead-member 应重新加入组：{registered:?}"
        );

        // 等一小会儿确认没有多发的 NewProxy / CloseProxy 误伤健康成员。
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            seen.try_recv().is_err(),
            "健康成员不应被重复注册或注销，也不应有多余控制消息"
        );

        session.abort();
        let _ = session.await;
        let _ = tokio::time::timeout(TEST_WAIT, server).await;
    }

    /// Round 12 回归（Round 10 健康状态转换的续传缺口）：健康检查过的成员
    /// 在 NLink 控制连接暂停期间变不健康。续传成功后服务端会沿用暂停前的
    /// 代理表（端口 / 域名 / 负载均衡组），只回收 `ResumeCommit` 名单之外的
    /// 名字；而该成员健康状态一直是 false，不会再有 watch 翻转触发 CloseProxy。
    ///
    /// 客户端必须同时做到：
    /// 1. 续传命中后，为启动时因不健康被跳过、服务端可能仍恢复着的代理补发
    ///    `CloseProxy`；被插件改写过的代理要用上次 `NewProxyResp` 确认过的
    ///    线上别名（这里把 dead-member 改写成 `alice.dead-renamed`）；
    /// 2. `ResumeCommit` 只列出本次实际注册成功且仍健康的成员，不再像旧代码
    ///    那样列出全部 `active_proxies`。
    ///
    /// 假服务端模拟“上次会话两个成员都注册过，本次 ResumeResp 表示续传命中并
    /// 返回旧代理名单”，验证两个条件都成立。
    #[tokio::test]
    #[allow(clippy::field_reassign_with_default)]
    async fn resume_after_unhealthy_member_is_omitted_from_commit_and_closed() {
        use nfrp_common::frp::conn::ConnEvent;
        use nfrp_common::nlink::frame::{FrameKind, TAG_DETAIL};

        crate::tests::install_test_nlink();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, mut seen) = tokio::sync::mpsc::unbounded_channel::<FrpMessage>();
        let (commit_tx, mut commit_rx) = tokio::sync::oneshot::channel::<Vec<String>>();
        let server = tokio::spawn(async move {
            let mut conn = accept_control_with_nlink(
                &listener,
                "run-resume-unhealthy",
                true,
                &["alice.healthy-member", "alice.dead-renamed"],
            )
            .await;
            let mut commit_tx = Some(commit_tx);
            while let Ok(ev) = conn.recv_event().await {
                match ev {
                    ConnEvent::Msg(m) => {
                        let m = *m;
                        if let FrpMessage::NewProxy(np) = &m {
                            conn.send_msg(&FrpMessage::NewProxyResp(
                                nfrp_common::frp::msg::NewProxyResp {
                                    proxy_name: np.proxy_name.clone(),
                                    remote_addr: "127.0.0.1:6200".into(),
                                    error: String::new(),
                                    ..Default::default()
                                },
                            ))
                            .await
                            .expect("回 NewProxyResp");
                        }
                        let _ = tx.send(m);
                    }
                    ConnEvent::NLink(f) => {
                        if f.kind == FrameKind::ResumeCommit {
                            let names = f
                                .tlvs
                                .get_str(TAG_DETAIL)
                                .unwrap_or_default()
                                .lines()
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(str::to_string)
                                .collect::<Vec<_>>();
                            if let Some(tx) = commit_tx.take() {
                                let _ = tx.send(names);
                            }
                        }
                    }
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
        cfg.proxies.push(group_member_cfg("healthy-member"));
        cfg.proxies.push(group_member_cfg("dead-member"));
        let cfg = Arc::new(cfg);

        // 上次会话两个成员都已注册；控制连接暂停期间 dead-member 变不健康
        // （健康状态进程级保留），healthy-member 仍健康。
        let health = health::Monitor::detached();
        health.record("healthy-member", "healthy-member", true, 1);
        health.record("dead-member", "dead-member", true, 1);
        health.record("dead-member", "dead-member", false, 1);

        let store = Arc::new(store::Store::from_config(&cfg).expect("默认配置不落盘"));
        let proxies = registry::ProxyTable::from_iter(cfg.proxies.iter().cloned());
        // 上次会话里 dead-member 被插件改写为 `alice.dead-renamed`，别名随
        // 进程级代理表保留；续传时它已不健康，补发的 CloseProxy 必须用这个
        // 服务端确认过的线上名，而不是重新拼 `alice.dead-member`。
        proxies.set_wire_alias("dead-member", "alice.dead-renamed");
        let (session_tx, _session_rx) =
            tokio::sync::watch::channel::<Option<Arc<ClientSession>>>(None);
        let session = tokio::spawn(run_session(SessionDeps {
            cfg: cfg.clone(),
            session_tx,
            health: health.clone(),
            logged_in_once: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            token_source: None,
            store,
            proxies,
            hub: None,
            previous_run_id: Arc::new(std::sync::Mutex::new(None)),
            register_timeouts: RegisterTimeouts::default(),
        }));

        // 1) 续传启动时：healthy-member 正常发 NewProxy；dead-member 不发
        //    NewProxy，而是由续传路径补发 CloseProxy 摘掉旧注册。
        //    NewProxy 在读到 ResumeResp 之前就已发出，所以先收集消息直到
        //    CloseProxy 到达，不假定两者顺序（只假定 CloseProxy 在 commit 之前）。
        let mut new_proxies: Vec<String> = Vec::new();
        let mut closed: Vec<String> = Vec::new();
        while closed.is_empty() {
            match next_msg(&mut seen).await {
                FrpMessage::NewProxy(np) => {
                    assert_ne!(
                        np.proxy_name, "alice.dead-member",
                        "dead-member 健康检查未通过，不应在续传启动时重新注册"
                    );
                    new_proxies.push(np.proxy_name);
                }
                FrpMessage::CloseProxy(c) => closed.push(c.proxy_name),
                other => panic!("续传启动时不应收到 {}", other.name()),
            }
        }
        assert_eq!(
            new_proxies,
            vec!["alice.healthy-member".to_string()],
            "续传启动时只应重新注册健康的组成员"
        );
        assert_eq!(
            closed,
            vec!["alice.dead-renamed".to_string()],
            "暂停期间已不健康的旧注册必须按上次确认的插件改写名补发 CloseProxy"
        );

        // 2) 对账名单只能包含本次真正注册且仍健康的成员；服务端据此回收
        //    其余旧注册（即使 CloseProxy 丢失也不会把 dead-member 留下）。
        let names = tokio::time::timeout(TEST_WAIT, &mut commit_rx)
            .await
            .expect("等 ResumeCommit 超时")
            .expect("假服务端通道关闭");
        assert_eq!(
            names,
            vec!["alice.healthy-member".to_string()],
            "ResumeCommit 不能列出暂停期间已不健康的代理，否则服务端会保留其旧注册"
        );

        // 确认没有多发消息把健康成员误伤（dead-member 只有那一条 CloseProxy）。
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(
            seen.try_recv().is_err(),
            "续传启动完成后不应再有多余的 NewProxy / CloseProxy"
        );

        session.abort();
        let _ = session.await;
        let _ = tokio::time::timeout(TEST_WAIT, server).await;
    }

    /// Round 13：NLink 续传的注册窗口内，面板 `ServerCmd(add_proxy)` 新增的代理
    /// 必须计入 ResumeCommit 名单。
    ///
    /// 服务端 admin 路径新增代理时直接 `register_proxy` —— 它不会向客户端发
    /// `NewProxy`，客户端也不会收到 `NewProxyResp`；客户端只是按 `ServerCmd`
    /// 把代理加进本地表。若不在 `registered` 里记上这条，注册窗口结束后发送的
    /// ResumeCommit 只列收到过 `NewProxyResp` 的代理，服务端对账时就会把刚
    /// 新增好的代理当成"上次会话残留、本次已删掉"而回收（端口 / 域名当场关掉）。
    #[tokio::test]
    #[allow(clippy::field_reassign_with_default)]
    async fn resume_commit_includes_panel_added_proxy_during_registration_window() {
        use nfrp_common::frp::conn::ConnEvent;
        use nfrp_common::frp::msg::{ServerCmd, CMD_ADD_PROXY};
        use nfrp_common::nlink::frame::{FrameKind, TAG_DETAIL};

        crate::tests::install_test_nlink();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, mut seen) = tokio::sync::mpsc::unbounded_channel::<FrpMessage>();
        let (commit_tx, mut commit_rx) = tokio::sync::oneshot::channel::<Vec<String>>();
        let server = tokio::spawn(async move {
            let mut conn = accept_control_with_nlink(
                &listener,
                "run-resume-panel-add",
                true,
                &["alice.initial"],
            )
            .await;
            let mut commit_tx = Some(commit_tx);
            let mut saw_initial = false;
            while let Ok(ev) = conn.recv_event().await {
                match ev {
                    ConnEvent::Msg(m) => {
                        let m = *m;
                        match &m {
                            FrpMessage::NewProxy(np) => {
                                assert_eq!(np.proxy_name, "alice.initial");
                                assert!(!saw_initial, "只应收到初始代理的 NewProxy");
                                saw_initial = true;
                                // 故意先不回 NewProxyResp：让客户端停在注册窗口内，
                                // 此时下发面板新增代理的命令。
                                let added = ProxyConfig {
                                    name: "panel-added".into(),
                                    proxy_type: "tcp".into(),
                                    local_addr: "127.0.0.1:8080".into(),
                                    remote_port: 7000,
                                    ..Default::default()
                                };
                                conn.send_msg(&FrpMessage::ServerCmd(ServerCmd {
                                    id: "cmd-panel-add".into(),
                                    op: CMD_ADD_PROXY.into(),
                                    proxy_name: "panel-added".into(),
                                    proxy: Some(serde_json::to_value(&added).unwrap()),
                                    reason: "dashboard".into(),
                                    ..Default::default()
                                }))
                                .await
                                .expect("发送面板新增命令");
                            }
                            FrpMessage::ServerCmdResp(resp) => {
                                assert_eq!(resp.id, "cmd-panel-add");
                                assert!(resp.error.is_empty(), "面板新增应成功：{}", resp.error);
                                // 客户端已确认收下新增代理；此时才完成初始代理注册，
                                // 让注册窗口在"面板代理已存在"之后结束。
                                conn.send_msg(&FrpMessage::NewProxyResp(
                                    nfrp_common::frp::msg::NewProxyResp {
                                        proxy_name: "alice.initial".into(),
                                        remote_addr: "127.0.0.1:6200".into(),
                                        error: String::new(),
                                        ..Default::default()
                                    },
                                ))
                                .await
                                .expect("回初始 NewProxyResp");
                            }
                            other => panic!("注册窗口内不应收到 {}", other.name()),
                        }
                        let _ = tx.send(m);
                    }
                    ConnEvent::NLink(f) => {
                        if f.kind == FrameKind::ResumeCommit {
                            let names = f
                                .tlvs
                                .get_str(TAG_DETAIL)
                                .unwrap_or_default()
                                .lines()
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(str::to_string)
                                .collect::<Vec<_>>();
                            if let Some(tx) = commit_tx.take() {
                                let _ = tx.send(names);
                            }
                        }
                    }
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
        let store = Arc::new(store::Store::from_config(&cfg).expect("默认配置不落盘"));
        let proxies = registry::ProxyTable::from_iter(cfg.proxies.iter().cloned());
        let proxies_for_assert = proxies.clone();
        let (session_tx, _session_rx) =
            tokio::sync::watch::channel::<Option<Arc<ClientSession>>>(None);
        let session = tokio::spawn(run_session(SessionDeps {
            cfg: cfg.clone(),
            session_tx,
            health: health.clone(),
            logged_in_once: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            token_source: None,
            store,
            proxies,
            hub: None,
            previous_run_id: Arc::new(std::sync::Mutex::new(None)),
            register_timeouts: RegisterTimeouts::default(),
        }));

        let names = tokio::time::timeout(TEST_WAIT, &mut commit_rx)
            .await
            .expect("等 ResumeCommit 超时")
            .expect("假服务端通道关闭");
        assert_eq!(
            names,
            vec!["alice.initial".to_string(), "alice.panel-added".to_string()],
            "注册窗口内被面板 ServerCmd 新增的代理必须进入 ResumeCommit，\
             否则服务端对账会把它当旧残留回收"
        );
        assert!(
            proxies_for_assert.get("panel-added").is_some(),
            "面板新增的代理应已进入本地代理表"
        );

        // 确认没有把已成功的 ServerCmd 再补发成 NewProxy（admin 路径由服务端
        // 直接注册）：客户端多发的 NewProxy 会让服务端把已存在代理重新注册。
        tokio::time::sleep(Duration::from_millis(200)).await;
        while let Ok(m) = seen.try_recv() {
            if let FrpMessage::NewProxy(np) = m {
                assert_eq!(
                    np.proxy_name, "alice.initial",
                    "面板新增代理已由服务端直接注册，客户端不应再为它补发 NewProxy"
                );
            }
        }

        session.abort();
        let _ = session.await;
        let joined = tokio::time::timeout(TEST_WAIT, server)
            .await
            .expect("假服务端未在超时内退出");
        joined.expect("假服务端任务 panic");
    }

    /// Round 14：用户 alice 的配置里有 `web`，同时还有动态代理 `alice.web`。
    /// 面板删除动态 `alice.web` 时，客户端按“原样先查、再剥 user 前缀”的精确
    /// 优先口径只删动态那条；`session` 维护 `registered` 时也只能移除**实际
    /// 被删掉的本地名**。
    ///
    /// 修复前 `registered.remove(&cmd.proxy_name)` 之后又无条件
    /// `registered.remove(strip_user_prefix(...))`：删 `alice.web` 会把剥出来
    /// 的 `web`（健康的配置代理）也从名单里抹掉，ResumeCommit 漏报它，服务端
    /// 对账随即回收配置代理的监听器 / 域名 / 负载均衡组成员。
    #[tokio::test]
    #[allow(clippy::field_reassign_with_default)]
    async fn resume_commit_keeps_shadowed_config_proxy_after_dynamic_remove() {
        use nfrp_common::frp::conn::ConnEvent;
        use nfrp_common::frp::msg::{ServerCmd, CMD_REMOVE_PROXY};
        use nfrp_common::nlink::frame::{FrameKind, TAG_DETAIL};

        crate::tests::install_test_nlink();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, mut seen) = tokio::sync::mpsc::unbounded_channel::<FrpMessage>();
        let (commit_tx, mut commit_rx) = tokio::sync::oneshot::channel::<Vec<String>>();
        let server = tokio::spawn(async move {
            async fn reply_ok(conn: &mut FrpConn, wire: &str) {
                conn.send_msg(&FrpMessage::NewProxyResp(NewProxyResp {
                    proxy_name: wire.to_string(),
                    remote_addr: "127.0.0.1:6200".into(),
                    error: String::new(),
                    ..Default::default()
                }))
                .await
                .expect("回 NewProxyResp");
            }

            let mut conn = accept_control_with_nlink(
                &listener,
                "run-resume-shadowed-remove",
                true,
                &["alice.alice.web", "alice.held", "alice.web"],
            )
            .await;
            let mut commit_tx = Some(commit_tx);
            let mut held_seen = false;
            let mut replied = 0usize;
            let mut cmd_sent = false;
            while let Ok(ev) = conn.recv_event().await {
                match ev {
                    ConnEvent::Msg(m) => {
                        let m = *m;
                        match &m {
                            FrpMessage::NewProxy(np) => match np.proxy_name.as_str() {
                                "alice.held" => {
                                    // 留到最后才回，让注册窗口在删动态代理时仍开着。
                                    held_seen = true;
                                    if cmd_sent {
                                        reply_ok(&mut conn, "alice.held").await;
                                    }
                                }
                                "alice.alice.web" | "alice.web" => {
                                    reply_ok(&mut conn, &np.proxy_name).await;
                                    replied += 1;
                                    if replied == 2 && !cmd_sent {
                                        cmd_sent = true;
                                        // 当前服务端同款口径：下发的已是本地名。
                                        conn.send_msg(&FrpMessage::ServerCmd(ServerCmd {
                                            id: "cmd-rm-shadow".into(),
                                            op: CMD_REMOVE_PROXY.into(),
                                            proxy_name: "alice.web".into(),
                                            reason: "dashboard".into(),
                                            ..Default::default()
                                        }))
                                        .await
                                        .expect("发送面板移除命令");
                                        if held_seen {
                                            reply_ok(&mut conn, "alice.held").await;
                                        }
                                    }
                                }
                                other => panic!("意外的 NewProxy：{other}"),
                            },
                            FrpMessage::ServerCmdResp(resp) => {
                                assert_eq!(resp.id, "cmd-rm-shadow");
                                assert!(
                                    resp.error.is_empty(),
                                    "动态 alice.web 应删除成功：{}",
                                    resp.error
                                );
                            }
                            // 删动态 alice.web 不应触发任何 CloseProxy；先允许它
                            // 到达，测试会在 commit 后统一断言没有误伤。
                            FrpMessage::CloseProxy(_) => {}
                            other => panic!("注册窗口内不应收到 {}", other.name()),
                        }
                        let _ = tx.send(m);
                    }
                    ConnEvent::NLink(f) => {
                        if f.kind == FrameKind::ResumeCommit {
                            let names = f
                                .tlvs
                                .get_str(TAG_DETAIL)
                                .unwrap_or_default()
                                .lines()
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(str::to_string)
                                .collect::<Vec<_>>();
                            if let Some(tx) = commit_tx.take() {
                                let _ = tx.send(names);
                            }
                        }
                    }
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
            name: "web".into(),
            proxy_type: "tcp".into(),
            local_addr: "127.0.0.1:1".into(),
            remote_port: 6200,
            ..Default::default()
        });
        cfg.proxies.push(ProxyConfig {
            name: "held".into(),
            proxy_type: "tcp".into(),
            local_addr: "127.0.0.1:1".into(),
            remote_port: 6201,
            ..Default::default()
        });
        let cfg = Arc::new(cfg);

        let health = health::Monitor::detached();
        let store = Arc::new(store::Store::from_config(&cfg).expect("默认配置不落盘"));
        let proxies = registry::ProxyTable::from_iter(cfg.proxies.iter().cloned());
        // 动态代理的本地名恰好是 `{user}.{config_name}`：与配置 `web` 的线上
        // 全名相同，但它在本地表里是独立的一条（`alice.web`）。
        proxies.load_dynamic([ProxyConfig {
            name: "alice.web".into(),
            proxy_type: "tcp".into(),
            local_addr: "127.0.0.1:1".into(),
            remote_port: 6202,
            ..Default::default()
        }]);
        let proxies_for_assert = proxies.clone();
        let (session_tx, _session_rx) =
            tokio::sync::watch::channel::<Option<Arc<ClientSession>>>(None);
        let session = tokio::spawn(run_session(SessionDeps {
            cfg: cfg.clone(),
            session_tx,
            health: health.clone(),
            logged_in_once: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            token_source: None,
            store,
            proxies,
            hub: None,
            previous_run_id: Arc::new(std::sync::Mutex::new(None)),
            register_timeouts: RegisterTimeouts::default(),
        }));

        let names = tokio::time::timeout(TEST_WAIT, &mut commit_rx)
            .await
            .expect("等 ResumeCommit 超时")
            .expect("假服务端通道关闭");
        assert_eq!(
            names,
            vec!["alice.held".to_string(), "alice.web".to_string()],
            "删除动态 alice.web 只能从 registered 移除 alice.web；\
             配置代理 web（线上名 alice.web）仍健康且已注册，必须留在 ResumeCommit"
        );
        assert!(
            proxies_for_assert.get("web").is_some(),
            "配置代理 web 必须仍在本地表中"
        );
        assert!(
            proxies_for_assert.get("alice.web").is_none(),
            "动态代理 alice.web 应已删除"
        );
        assert_eq!(
            proxies_for_assert.origin_of("web"),
            Some(registry::ProxyOrigin::Config)
        );

        let mut closed = Vec::new();
        while let Ok(m) = seen.try_recv() {
            if let FrpMessage::CloseProxy(cp) = m {
                closed.push(cp.proxy_name);
            }
        }
        assert!(
            closed == vec!["alice.alice.web".to_string()],
            "删除动态 alice.web 后必须补发幂等 CloseProxy（线上全名 alice.alice.web），\
             且绝不能误关配置代理 web（线上全名 alice.web）：{closed:?}"
        );

        session.abort();
        let _ = session.await;
        let _ = tokio::time::timeout(TEST_WAIT, server).await;
    }

    /// Round 14：续传注册窗口内，面板 `ServerCmd(add_proxy)` 用新配置**替换**
    /// 一条因健康检查未通过而被跳过的同名动态代理。
    ///
    /// 新配置成功落表且服务端 admin 路径已直接注册后，客户端必须：
    /// 1. 清掉 `skipped_unhealthy` 里的同名旧条目，不能再补发 `CloseProxy`
    ///    把服务端刚加好的新代理注销；
    /// 2. 清掉旧配置残留的健康状态并按“已注册”记账，让 ResumeCommit 包含
    ///    这条新代理（否则对账会把它当旧残留回收）。
    #[tokio::test]
    #[allow(clippy::field_reassign_with_default)]
    async fn resume_window_panel_add_replacing_unhealthy_dynamic_proxy_is_committed() {
        use nfrp_common::frp::conn::ConnEvent;
        use nfrp_common::frp::msg::{ServerCmd, CMD_ADD_PROXY};
        use nfrp_common::nlink::frame::{FrameKind, TAG_DETAIL};

        crate::tests::install_test_nlink();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, mut seen) = tokio::sync::mpsc::unbounded_channel::<FrpMessage>();
        let (commit_tx, mut commit_rx) = tokio::sync::oneshot::channel::<Vec<String>>();
        let server = tokio::spawn(async move {
            let mut conn = accept_control_with_nlink(
                &listener,
                "run-resume-replace-unhealthy",
                true,
                &["alice.initial", "alice.target"],
            )
            .await;
            let mut commit_tx = Some(commit_tx);
            let mut saw_initial = false;
            while let Ok(ev) = conn.recv_event().await {
                match ev {
                    ConnEvent::Msg(m) => {
                        let m = *m;
                        match &m {
                            FrpMessage::NewProxy(np) => {
                                assert_eq!(
                                    np.proxy_name, "alice.initial",
                                    "target 启动时健康检查未通过被跳过，只应收到 initial 的 NewProxy"
                                );
                                assert!(!saw_initial, "只应收到一次 initial 的 NewProxy");
                                saw_initial = true;
                                let replacement = ProxyConfig {
                                    name: "target".into(),
                                    proxy_type: "tcp".into(),
                                    local_addr: "127.0.0.1:2".into(),
                                    remote_port: 7001,
                                    health_check_type: "tcp".into(),
                                    health_check_interval_s: 1,
                                    health_check_timeout_s: 1,
                                    health_check_max_failed: 1,
                                    ..Default::default()
                                };
                                conn.send_msg(&FrpMessage::ServerCmd(ServerCmd {
                                    id: "cmd-replace-target".into(),
                                    op: CMD_ADD_PROXY.into(),
                                    proxy_name: "target".into(),
                                    proxy: Some(serde_json::to_value(&replacement).unwrap()),
                                    reason: "dashboard".into(),
                                    ..Default::default()
                                }))
                                .await
                                .expect("发送面板替换命令");
                            }
                            FrpMessage::ServerCmdResp(resp) => {
                                assert_eq!(resp.id, "cmd-replace-target");
                                assert!(
                                    resp.error.is_empty(),
                                    "替换同名动态代理应成功：{}",
                                    resp.error
                                );
                                // 面板新增已生效后才完成 initial 的注册，让窗口在
                                // “新 target 已在本地表、registered 已更新”之后结束。
                                conn.send_msg(&FrpMessage::NewProxyResp(NewProxyResp {
                                    proxy_name: "alice.initial".into(),
                                    remote_addr: "127.0.0.1:6200".into(),
                                    error: String::new(),
                                    ..Default::default()
                                }))
                                .await
                                .expect("回初始 NewProxyResp");
                            }
                            // 若客户端按旧行为补发了 CloseProxy，也让它到达测试
                            // 并继续等 commit，便于断言失败时给出具体名字。
                            FrpMessage::CloseProxy(_) => {}
                            other => panic!("注册窗口内不应收到 {}", other.name()),
                        }
                        let _ = tx.send(m);
                    }
                    ConnEvent::NLink(f) => {
                        if f.kind == FrameKind::ResumeCommit {
                            let names = f
                                .tlvs
                                .get_str(TAG_DETAIL)
                                .unwrap_or_default()
                                .lines()
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(str::to_string)
                                .collect::<Vec<_>>();
                            if let Some(tx) = commit_tx.take() {
                                let _ = tx.send(names);
                            }
                        }
                    }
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

        // target 是 store 恢复出来的动态代理，启动时健康检查状态是 false。
        let health = health::Monitor::detached();
        health.record("target", "target", true, 1);
        health.record("target", "target", false, 1);
        let store = Arc::new(store::Store::from_config(&cfg).expect("默认配置不落盘"));
        let proxies = registry::ProxyTable::from_iter(cfg.proxies.iter().cloned());
        proxies.load_dynamic([ProxyConfig {
            name: "target".into(),
            proxy_type: "tcp".into(),
            local_addr: "127.0.0.1:1".into(),
            remote_port: 7000,
            health_check_type: "tcp".into(),
            health_check_interval_s: 1,
            health_check_timeout_s: 1,
            health_check_max_failed: 1,
            ..Default::default()
        }]);
        let proxies_for_assert = proxies.clone();
        let (session_tx, _session_rx) =
            tokio::sync::watch::channel::<Option<Arc<ClientSession>>>(None);
        let session = tokio::spawn(run_session(SessionDeps {
            cfg: cfg.clone(),
            session_tx,
            health: health.clone(),
            logged_in_once: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            token_source: None,
            store,
            proxies,
            hub: None,
            previous_run_id: Arc::new(std::sync::Mutex::new(None)),
            register_timeouts: RegisterTimeouts::default(),
        }));

        let names = tokio::time::timeout(TEST_WAIT, &mut commit_rx)
            .await
            .expect("等 ResumeCommit 超时")
            .expect("假服务端通道关闭");
        assert_eq!(
            names,
            vec!["alice.initial".to_string(), "alice.target".to_string()],
            "替换后的 target 已经由服务端直接注册且本地存在，必须进入 ResumeCommit；\
             不能被旧健康状态漏掉，也不能被 skipped_unhealthy 的旧条目当成未注册"
        );
        assert_eq!(
            proxies_for_assert
                .get("target")
                .expect("替换后的 target 应在本地表")
                .remote_port,
            7001,
            "本地应已换成面板下发的新配置"
        );
        assert_eq!(
            proxies_for_assert.origin_of("target"),
            Some(registry::ProxyOrigin::Dynamic)
        );
        assert!(
            health.is_healthy("target"),
            "旧配置的健康状态必须被清掉，不能继续把新配置判为不健康"
        );

        let mut closed = Vec::new();
        while let Ok(m) = seen.try_recv() {
            if let FrpMessage::CloseProxy(cp) = m {
                closed.push(cp.proxy_name);
            }
        }
        assert!(
            closed.is_empty(),
            "替换成功的新代理不应被 skipped_unhealthy 补发的 CloseProxy 注销：{closed:?}"
        );

        session.abort();
        let _ = session.await;
        let joined = tokio::time::timeout(TEST_WAIT, server)
            .await
            .expect("假服务端未在超时内退出");
        joined.expect("假服务端任务 panic");
    }

    /// Round 14：非续传会话的注册窗口内，面板先删掉一条动态代理，之后这条
    /// 代理此前 `NewProxy` 的成功回执才到。服务端此时已经 `register_proxy`
    /// 成功；非续传会话不会发送 ResumeCommit（服务端也只对续传会话处理它），
    /// 客户端若不补 `CloseProxy`，本地表里不存在的“僵尸代理”会一直占着
    /// 服务端端口 / 域名。
    #[tokio::test]
    #[allow(clippy::field_reassign_with_default)]
    async fn late_new_proxy_resp_after_panel_remove_closes_zombie_proxy() {
        use nfrp_common::frp::conn::ConnEvent;
        use nfrp_common::frp::msg::{ServerCmd, CMD_REMOVE_PROXY};

        crate::tests::install_test_nlink();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, mut seen) = tokio::sync::mpsc::unbounded_channel::<FrpMessage>();
        let server = tokio::spawn(async move {
            let mut conn =
                accept_control_with_nlink(&listener, "run-zombie-remove", false, &[]).await;
            while let Ok(ev) = conn.recv_event().await {
                match ev {
                    ConnEvent::Msg(m) => {
                        let m = *m;
                        match &m {
                            FrpMessage::NewProxy(np) => {
                                assert_eq!(np.proxy_name, "alice.victim");
                                conn.send_msg(&FrpMessage::ServerCmd(ServerCmd {
                                    id: "cmd-rm-victim".into(),
                                    op: CMD_REMOVE_PROXY.into(),
                                    proxy_name: "victim".into(),
                                    reason: "dashboard".into(),
                                    ..Default::default()
                                }))
                                .await
                                .expect("发送面板移除命令");
                            }
                            FrpMessage::ServerCmdResp(resp) => {
                                assert_eq!(resp.id, "cmd-rm-victim");
                                assert!(
                                    resp.error.is_empty(),
                                    "本地删除动态 victim 应成功：{}",
                                    resp.error
                                );
                                // 客户端已经按面板命令删掉了本地代理，这时之前
                                // 那条 NewProxy 的成功回执才到达。
                                conn.send_msg(&FrpMessage::NewProxyResp(NewProxyResp {
                                    proxy_name: "alice.victim".into(),
                                    remote_addr: "127.0.0.1:6200".into(),
                                    error: String::new(),
                                    ..Default::default()
                                }))
                                .await
                                .expect("回迟到的 NewProxyResp");
                            }
                            // CloseProxy 交给测试断言；其它意外消息同样转发。
                            _ => {}
                        }
                        let _ = tx.send(m);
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
        // 普通新会话：假服务端回 ResumeResp(ok=false)，客户端按“续传未命中”
        // 处理（resumed=false），不能指望对账兜底。NLink 单例是进程级共享的，
        // 统一由 `install_test_nlink` 以 enable + resume 安装（见函数开头）；
        // 这里是否续传由服务端的 ResumeResp 表达，而不是客户端 cfg。

        let cfg = Arc::new(cfg);

        let health = health::Monitor::detached();
        let store = Arc::new(store::Store::from_config(&cfg).expect("默认配置不落盘"));
        let proxies = registry::ProxyTable::default();
        proxies.load_dynamic([ProxyConfig {
            name: "victim".into(),
            proxy_type: "tcp".into(),
            local_addr: "127.0.0.1:1".into(),
            remote_port: 6200,
            ..Default::default()
        }]);
        let proxies_for_assert = proxies.clone();
        let (session_tx, _session_rx) =
            tokio::sync::watch::channel::<Option<Arc<ClientSession>>>(None);
        let session = tokio::spawn(run_session(SessionDeps {
            cfg: cfg.clone(),
            session_tx,
            health: health.clone(),
            logged_in_once: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            token_source: None,
            store,
            proxies,
            hub: None,
            previous_run_id: Arc::new(std::sync::Mutex::new(None)),
            register_timeouts: RegisterTimeouts::default(),
        }));

        let mut saw_new_proxy = false;
        let mut saw_remove_resp = false;
        let mut closed = Vec::new();
        loop {
            match next_msg(&mut seen).await {
                FrpMessage::NewProxy(np) => {
                    assert_eq!(np.proxy_name, "alice.victim");
                    saw_new_proxy = true;
                }
                FrpMessage::ServerCmdResp(resp) => {
                    assert_eq!(resp.id, "cmd-rm-victim");
                    assert!(
                        resp.error.is_empty(),
                        "删除动态 victim 应成功：{}",
                        resp.error
                    );
                    saw_remove_resp = true;
                }
                FrpMessage::CloseProxy(cp) => {
                    closed.push(cp.proxy_name);
                    if closed.len() >= 2 {
                        break;
                    }
                }
                other => panic!("非续传会话注册窗口内不应收到 {}", other.name()),
            }
        }
        assert!(
            saw_new_proxy && saw_remove_resp,
            "前提：先注册、再被面板删除"
        );
        assert_eq!(
            closed,
            vec!["alice.victim".to_string(), "alice.victim".to_string()],
            "Removed 时先补一条幂等 CloseProxy 清掉回滚可能残留的旧在途注册；\
             迟到的成功 NewProxyResp 到达时本地代理已不存在，必须再补一条注销僵尸注册"
        );
        assert!(
            proxies_for_assert.get("victim").is_none(),
            "本地代理已按面板命令删除"
        );

        // 确认没有第三条重复、也没有误关别的代理。
        tokio::time::sleep(Duration::from_millis(200)).await;
        while let Ok(m) = seen.try_recv() {
            if let FrpMessage::CloseProxy(cp) = m {
                panic!("多余的 CloseProxy：{}", cp.proxy_name);
            }
        }

        session.abort();
        let _ = session.await;
        let _ = tokio::time::timeout(TEST_WAIT, server).await;
    }

    /// Round 15：面板新增一条**没有健康检查**的代理后，另一条带健康检查的
    /// 配置代理发生翻转时，只应对后者发 CloseProxy / NewProxy，绝不能给
    /// 面板新增的代理补发 NewProxy。
    ///
    /// 修复前 `ServerCmdOutcome::Added` 里会写 `last_health[panel-added]=false`；
    /// 没有 monitor 状态的代理从不出现在快照里，而 `health_changes` 把缺失
    /// 当健康。于是下一次任意代理翻转都被它误判为 false→true 的恢复，补发
    /// 一条多余的 NewProxy（服务端会先 close 再 rebind，并非幂等）。
    #[tokio::test]
    #[allow(clippy::field_reassign_with_default)]
    async fn panel_added_proxy_gets_no_spurious_new_proxy_on_unrelated_health_flip() {
        use nfrp_common::frp::conn::ConnEvent;
        use nfrp_common::frp::msg::{ServerCmd, CMD_ADD_PROXY};
        use nfrp_common::nlink::frame::FrameKind;

        crate::tests::install_test_nlink();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let health = health::Monitor::detached();
        health.record("initial", "initial", true, 1);
        let health_srv = health.clone();
        let (tx, mut seen) = tokio::sync::mpsc::unbounded_channel::<FrpMessage>();
        let server = tokio::spawn(async move {
            let mut conn = accept_control_with_nlink(
                &listener,
                "run-r15-panel-flip",
                true,
                &["alice.initial"],
            )
            .await;
            let mut cmd_sent = false;
            let mut closed_once = false;
            while let Ok(ev) = conn.recv_event().await {
                match ev {
                    ConnEvent::Msg(m) => {
                        let m = *m;
                        match &m {
                            FrpMessage::NewProxy(np) => {
                                // 对任何 NewProxy 都回成功：面板新增由服务端 admin
                                // 路径直接注册，若客户端误发 NewProxy 服务端仍会收下。
                                conn.send_msg(&FrpMessage::NewProxyResp(NewProxyResp {
                                    proxy_name: np.proxy_name.clone(),
                                    remote_addr: "127.0.0.1:6200".into(),
                                    error: String::new(),
                                    ..Default::default()
                                }))
                                .await
                                .expect("回 NewProxyResp");
                                let _ = tx.send(m);
                            }
                            FrpMessage::ServerCmdResp(resp) => {
                                assert_eq!(resp.id, "cmd-r15-panel-add");
                                assert!(resp.error.is_empty(), "面板新增应成功：{}", resp.error);
                                let _ = tx.send(m);
                                // 新增已生效：让另一条带健康检查的配置代理发生
                                // 一次翻转。此时 panel-added 没有 monitor 状态。
                                health_srv.record("initial", "initial", false, 1);
                            }
                            FrpMessage::CloseProxy(cp) => {
                                assert!(!closed_once, "initial 只应被 CloseProxy 一次");
                                closed_once = true;
                                assert_eq!(cp.proxy_name, "alice.initial");
                                let _ = tx.send(m);
                                // 恢复 initial，观察下一次翻转会不会给
                                // panel-added 误发 NewProxy。
                                health_srv.record("initial", "initial", true, 1);
                            }
                            _ => {
                                let _ = tx.send(m);
                            }
                        }
                    }
                    ConnEvent::NLink(f) => {
                        if f.kind == FrameKind::ResumeCommit && !cmd_sent {
                            cmd_sent = true;
                            let added = ProxyConfig {
                                name: "panel-added".into(),
                                proxy_type: "tcp".into(),
                                local_addr: "127.0.0.1:18081".into(),
                                remote_port: 7000,
                                ..Default::default()
                            };
                            conn.send_msg(&FrpMessage::ServerCmd(ServerCmd {
                                id: "cmd-r15-panel-add".into(),
                                op: CMD_ADD_PROXY.into(),
                                proxy_name: "panel-added".into(),
                                proxy: Some(serde_json::to_value(&added).unwrap()),
                                reason: "dashboard".into(),
                                ..Default::default()
                            }))
                            .await
                            .expect("发送面板新增");
                        }
                    }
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
            health_check_type: "tcp".into(),
            health_check_interval_s: 1,
            health_check_timeout_s: 1,
            health_check_max_failed: 1,
            ..Default::default()
        });
        let cfg = Arc::new(cfg);
        let store = Arc::new(store::Store::from_config(&cfg).expect("默认配置不落盘"));
        let proxies = registry::ProxyTable::from_iter(cfg.proxies.iter().cloned());
        let proxies_for_assert = proxies.clone();
        let (session_tx, _session_rx) =
            tokio::sync::watch::channel::<Option<Arc<ClientSession>>>(None);
        let session = tokio::spawn(run_session(SessionDeps {
            cfg: cfg.clone(),
            session_tx,
            health: health.clone(),
            logged_in_once: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            token_source: None,
            store,
            proxies,
            hub: None,
            previous_run_id: Arc::new(std::sync::Mutex::new(None)),
            register_timeouts: RegisterTimeouts::default(),
        }));

        // 等到面板新增成功的回执（服务端任务随后立即触发 initial 的翻转）。
        loop {
            match next_msg(&mut seen).await {
                FrpMessage::ServerCmdResp(resp) => {
                    assert_eq!(resp.id, "cmd-r15-panel-add");
                    assert!(resp.error.is_empty(), "面板新增应成功：{}", resp.error);
                    break;
                }
                FrpMessage::NewProxy(_) | FrpMessage::CloseProxy(_) => {}
                other => panic!("面板新增前收到意外消息：{}", other.name()),
            }
        }

        // 第一次翻转：只关带健康检查的 initial。
        match next_msg(&mut seen).await {
            FrpMessage::CloseProxy(cp) => assert_eq!(cp.proxy_name, "alice.initial"),
            other => panic!(
                "initial 变不健康应只收到 CloseProxy，实际收到 {}",
                other.name()
            ),
        }
        // 恢复翻转：只重注册 initial；无健康检查的 panel-added 不能被补发 NewProxy。
        match next_msg(&mut seen).await {
            FrpMessage::NewProxy(np) => assert_eq!(
                np.proxy_name, "alice.initial",
                "恢复时只应重新注册带健康检查的 initial"
            ),
            other => panic!("initial 恢复应只收到 NewProxy，实际收到 {}", other.name()),
        }

        tokio::time::sleep(Duration::from_millis(500)).await;
        let mut extra = Vec::new();
        while let Ok(m) = seen.try_recv() {
            extra.push(m.name().to_string());
        }
        assert!(
            extra.is_empty(),
            "面板新增且无健康检查的代理不应因别的代理翻转被补发 NewProxy：{extra:?}"
        );
        assert!(
            proxies_for_assert.get("panel-added").is_some(),
            "面板新增的代理应仍在本地表"
        );
        let snap = health.subscribe();
        assert_eq!(
            snap.borrow().get("panel-added"),
            None,
            "无健康检查的代理不应出现在健康快照里"
        );

        session.abort();
        let _ = session.await;
        let joined = tokio::time::timeout(TEST_WAIT, server)
            .await
            .expect("假服务端未在超时内退出");
        joined.expect("假服务端任务 panic");
    }

    /// Round 15：续传注册窗口内，面板用新配置替换一条旧的不健康动态代理后，
    /// 旧探测任务下一拍才落地的 `false`（这里用旧世代 `record_stale` 模拟）
    /// 不能再把新配置毒化：`health.is_healthy(target)` 必须保持 true，新代理
    /// 必须留在 `ResumeCommit` 里。
    ///
    /// 修复前旧任务仍按旧 `local_addr` 探测：`reset` 删掉状态后，它的
    /// `record(false)` 会重新插入 `target=false`（`is_new`），`ResumeCommit`
    /// 随即漏报 `alice.target`，服务端对账会把刚替换的新代理关掉；工作连接
    /// 也会被 `work_conn` 以“不健康”为由拒绝。
    #[tokio::test]
    #[allow(clippy::field_reassign_with_default)]
    async fn stale_probe_tick_after_panel_replace_keeps_proxy_in_resume_commit() {
        use nfrp_common::frp::conn::ConnEvent;
        use nfrp_common::frp::msg::{ServerCmd, CMD_ADD_PROXY};
        use nfrp_common::nlink::frame::{FrameKind, TAG_DETAIL};

        crate::tests::install_test_nlink();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let health = health::Monitor::detached();
        health.record("target", "target", true, 1);
        health.record("target", "target", false, 1);
        let old_gen = health.generation_of("target").expect("旧状态应有探测世代");
        let health_srv = health.clone();
        let (commit_tx, mut commit_rx) = tokio::sync::oneshot::channel::<Vec<String>>();
        let server = tokio::spawn(async move {
            let mut conn = accept_control_with_nlink(
                &listener,
                "run-r15-replace-stale-tick",
                true,
                &["alice.initial", "alice.target"],
            )
            .await;
            let mut commit_tx = Some(commit_tx);
            while let Ok(ev) = conn.recv_event().await {
                match ev {
                    ConnEvent::Msg(m) => {
                        let m = *m;
                        match &m {
                            FrpMessage::NewProxy(np) => {
                                assert_eq!(np.proxy_name, "alice.initial");
                                let replacement = ProxyConfig {
                                    name: "target".into(),
                                    proxy_type: "tcp".into(),
                                    local_addr: "127.0.0.1:18082".into(),
                                    remote_port: 7001,
                                    ..Default::default()
                                };
                                conn.send_msg(&FrpMessage::ServerCmd(ServerCmd {
                                    id: "cmd-r15-replace".into(),
                                    op: CMD_ADD_PROXY.into(),
                                    proxy_name: "target".into(),
                                    proxy: Some(serde_json::to_value(&replacement).unwrap()),
                                    reason: "dashboard".into(),
                                    ..Default::default()
                                }))
                                .await
                                .expect("发送面板替换");
                            }
                            FrpMessage::ServerCmdResp(resp) => {
                                assert_eq!(resp.id, "cmd-r15-replace");
                                assert!(resp.error.is_empty(), "面板替换应成功：{}", resp.error);
                                // 等客户端把 `ServerCmdResp` 处理完（含
                                // `health.reset`：旧状态 false 被清掉 ⇒
                                // is_healthy=true），再模拟旧 probe 在 reset 之后
                                // 才落地的那一拍：旧世代、仍按旧地址探测失败。
                                tokio::time::timeout(TEST_WAIT, async {
                                    while !health_srv.is_healthy("target") {
                                        tokio::time::sleep(Duration::from_millis(5)).await;
                                    }
                                })
                                .await
                                .expect("客户端应已处理 ServerCmd 并重置旧健康状态");
                                health_srv.record_stale("target", "target", old_gen, false, 1);
                                conn.send_msg(&FrpMessage::NewProxyResp(NewProxyResp {
                                    proxy_name: "alice.initial".into(),
                                    remote_addr: "127.0.0.1:6200".into(),
                                    error: String::new(),
                                    ..Default::default()
                                }))
                                .await
                                .expect("回初始 NewProxyResp");
                            }
                            FrpMessage::CloseProxy(cp) => {
                                panic!(
                                    "替换后旧 probe 的迟到失败不应触发 CloseProxy：{}",
                                    cp.proxy_name
                                );
                            }
                            other => panic!("注册窗口内不应收到 {}", other.name()),
                        }
                    }
                    ConnEvent::NLink(f) => {
                        if f.kind == FrameKind::ResumeCommit {
                            let names = f
                                .tlvs
                                .get_str(TAG_DETAIL)
                                .unwrap_or_default()
                                .lines()
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(str::to_string)
                                .collect::<Vec<_>>();
                            if let Some(tx) = commit_tx.take() {
                                let _ = tx.send(names);
                            }
                        }
                    }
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
        let store = Arc::new(store::Store::from_config(&cfg).expect("默认配置不落盘"));
        let proxies = registry::ProxyTable::from_iter(cfg.proxies.iter().cloned());
        proxies.load_dynamic([ProxyConfig {
            name: "target".into(),
            proxy_type: "tcp".into(),
            local_addr: "127.0.0.1:1".into(),
            remote_port: 7000,
            health_check_type: "tcp".into(),
            health_check_interval_s: 1,
            health_check_timeout_s: 1,
            health_check_max_failed: 1,
            ..Default::default()
        }]);
        let proxies_for_assert = proxies.clone();
        let (session_tx, _session_rx) =
            tokio::sync::watch::channel::<Option<Arc<ClientSession>>>(None);
        let session = tokio::spawn(run_session(SessionDeps {
            cfg: cfg.clone(),
            session_tx,
            health: health.clone(),
            logged_in_once: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            token_source: None,
            store,
            proxies,
            hub: None,
            previous_run_id: Arc::new(std::sync::Mutex::new(None)),
            register_timeouts: RegisterTimeouts::default(),
        }));

        let names = tokio::time::timeout(TEST_WAIT, &mut commit_rx)
            .await
            .expect("等 ResumeCommit 超时")
            .expect("假服务端通道关闭");
        assert_eq!(
            names,
            vec!["alice.initial".to_string(), "alice.target".to_string()],
            "替换后的 target 必须进入 ResumeCommit；旧 probe 迟到的 false 不能把新代理毒化"
        );
        assert!(
            health.is_healthy("target"),
            "旧 probe 的迟到失败不应把替换后的新代理标成不健康"
        );
        assert_eq!(
            proxies_for_assert
                .get("target")
                .expect("替换后的 target 应在本地表")
                .remote_port,
            7001,
            "本地应已换成面板下发的新配置"
        );

        session.abort();
        let _ = session.await;
        let joined = tokio::time::timeout(TEST_WAIT, server)
            .await
            .expect("假服务端未在超时内退出");
        joined.expect("假服务端任务 panic");
    }

    /// `ProxyAttempts` 的纯逻辑：`ServerCmd` 替换只让替换前的在途尝试过期，
    /// 之后新发出的尝试仍按当前世代结算；同名多条在途按 FIFO 匹配。
    #[test]
    fn proxy_attempts_marks_only_pre_replace_attempts_stale() {
        let mut a = ProxyAttempts::default();
        let old = a.begin("x");
        a.replace("x");
        let out = a.finish("x").expect("旧尝试应可结算");
        assert_eq!(out.id, old);
        assert!(out.stale, "替换前发出的尝试属于旧世代");
        assert!(!out.has_newer);

        let mid = a.begin("x");
        a.replace("x");
        let newest = a.begin("x");
        let first = a.finish("x").expect("mid 应可结算");
        assert_eq!(first.id, mid);
        assert!(
            first.stale && first.has_newer,
            "mid 属于第 1 代，当前是第 2 代"
        );
        let second = a.finish("x").expect("newest 应可结算");
        assert_eq!(second.id, newest);
        assert!(!second.stale && !second.has_newer);
        assert!(a.finish("x").is_none(), "没有在途尝试后应返回 None");
    }

    /// Round 23：`NewProxyResp` 关联优先用 request_id；没有 ID 的旧对端按回显名
    /// 匹配；空回显名（近帧上限的失败回执）与旧对端的插件改名成功回执按全局
    /// FIFO 结算；对不上任何在途尝试的失败回执不能吃掉队首尝试。
    #[test]
    fn new_proxy_resp_matches_request_id_then_name_then_fifo() {
        let mut a = ProxyAttempts::default();
        let first = a.begin("first");
        let second = a.begin("second");
        // request_id 精确匹配：回显名被插件改写且不是队首，也能结算到 second。
        let m = a.match_response(
            &NewProxyResp {
                proxy_name: "alice.renamed".into(),
                request_id: ProxyAttempts::request_id_for(second),
                ..Default::default()
            },
            "alice",
        );
        assert_eq!(m.outcome.expect("按 ID 应匹配").id, second);
        assert_eq!(m.local_name, "second");
        assert_eq!(m.wire_name.as_deref(), Some("alice.renamed"));
        // 空回显名（帧上限被省略）且没有 ID：按发送顺序弹最早在途尝试。
        let m = a.match_response(
            &NewProxyResp {
                proxy_name: String::new(),
                error: "new proxy [x] error".into(),
                ..Default::default()
            },
            "alice",
        );
        assert_eq!(m.outcome.expect("空名应按 FIFO 匹配").id, first);
        assert_eq!(m.local_name, "first");
        assert!(m.wire_name.is_none());
        assert!(a
            .match_response(&NewProxyResp::default(), "alice")
            .outcome
            .is_none());

        // 旧对端：回显名匹配同名尝试。
        let mut b = ProxyAttempts::default();
        let id = b.begin("target");
        let m = b.match_response(
            &NewProxyResp {
                proxy_name: "alice.target".into(),
                ..Default::default()
            },
            "alice",
        );
        assert_eq!(m.outcome.expect("按名应匹配").id, id);

        // 旧服务端的插件改名成功回执（无 request_id）：按全局 FIFO 结算。
        let mut c = ProxyAttempts::default();
        let id = c.begin("target");
        let m = c.match_response(
            &NewProxyResp {
                proxy_name: "alice.renamed".into(),
                remote_addr: "127.0.0.1:7000".into(),
                ..Default::default()
            },
            "alice",
        );
        assert_eq!(m.outcome.expect("改名成功按 FIFO 匹配").id, id);
        assert_eq!(m.local_name, "target");

        // 对不上任何在途尝试的失败回执（foreign）不能吃掉队首尝试。
        let mut d = ProxyAttempts::default();
        let z = d.begin("z");
        let m = d.match_response(
            &NewProxyResp {
                proxy_name: "alice.other".into(),
                error: "other failed".into(),
                ..Default::default()
            },
            "alice",
        );
        assert!(m.outcome.is_none());
        assert_eq!(m.local_name, "other");
        let m = d.match_response(
            &NewProxyResp {
                proxy_name: "alice.z".into(),
                ..Default::default()
            },
            "alice",
        );
        assert_eq!(m.outcome.expect("foreign 回执不能吃掉 z 的尝试").id, z);
    }

    /// 未知 request_id（迟到 / 已撤回）和已 abandon 的尝试都不能错配队首。
    #[test]
    fn unknown_request_id_and_abandoned_attempts_do_not_steal_fifo_slot() {
        let mut a = ProxyAttempts::default();
        let z = a.begin("z");
        let m = a.match_response(
            &NewProxyResp {
                proxy_name: "alice.other".into(),
                request_id: "nfrp-999".into(),
                error: "late".into(),
                ..Default::default()
            },
            "alice",
        );
        assert!(m.outcome.is_none());
        assert_eq!(m.local_name, "other");
        let m = a.match_response(
            &NewProxyResp {
                proxy_name: "alice.z".into(),
                ..Default::default()
            },
            "alice",
        );
        assert_eq!(m.outcome.expect("未知 ID 不能消费 z").id, z);

        let mut b = ProxyAttempts::default();
        let slow = b.begin("slow");
        b.abandon("slow", slow);
        let other = b.begin("other");
        let m = b.match_response(
            &NewProxyResp {
                proxy_name: "alice.slow".into(),
                error: "late".into(),
                ..Default::default()
            },
            "alice",
        );
        assert!(m.outcome.is_none());
        assert_eq!(m.local_name, "slow");
        let m = b.match_response(
            &NewProxyResp {
                proxy_name: "alice.other".into(),
                ..Default::default()
            },
            "alice",
        );
        assert_eq!(m.outcome.expect("other 仍在途").id, other);
    }

    /// 插件改名后的线上别名：下发名解析与反向取线上名都要用别名。
    #[test]
    fn wire_alias_resolves_plugin_renamed_wire_names() {
        let proxies = registry::ProxyTable::from_iter([ProxyConfig {
            name: "target".into(),
            proxy_type: "tcp".into(),
            local_addr: "127.0.0.1:1".into(),
            remote_port: 7000,
            ..Default::default()
        }]);
        assert_eq!(proxies.wire_name("target", "alice"), "alice.target");
        assert_eq!(
            resolve_uploaded_proxy("alice", "alice.target", &proxies)
                .expect("别名前按默认名可解析")
                .0,
            "target"
        );
        proxies.set_wire_alias("target", "alice.renamed");
        assert_eq!(proxies.wire_name("target", "alice"), "alice.renamed");
        let (local, p) = resolve_uploaded_proxy("alice", "alice.renamed", &proxies)
            .expect("服务端确认的改写名必须解析回本地 target");
        assert_eq!(local, "target");
        assert_eq!(p.name, "target");
        assert_eq!(
            resolve_uploaded_proxy("alice", "alice.target", &proxies)
                .expect("旧线上名仍按剥前缀的旧规则命中")
                .0,
            "target"
        );
        proxies.clear_wire_alias("target");
        assert_eq!(proxies.wire_name("target", "alice"), "alice.target");
    }

    /// Round 16：续传注册窗口内，面板 `ServerCmd(add_proxy)` 用新配置替换
    /// 一条仍健康的动态代理；替换前发出的那条 `NewProxy` 的回执（这里是
    /// **失败**回执）在 `ServerCmdResp` 之后才到。
    ///
    /// 旧实现收到失败回执就 `registered.remove(target)`：服务端 admin 路径
    /// 明明已经把新 target 直接注册好了，`ResumeCommit` 却漏报它，服务端
    /// 对账随后把这个健康替换回收掉。修好后旧世代回执被识别为 stale，
    /// 既不影响 `registered`，也不在 ResumeCommit 前触发 CloseProxy。
    #[tokio::test]
    #[allow(clippy::field_reassign_with_default)]
    async fn stale_new_proxy_resp_error_after_panel_replace_keeps_proxy_in_resume_commit() {
        use nfrp_common::frp::conn::ConnEvent;
        use nfrp_common::frp::msg::{ServerCmd, CMD_ADD_PROXY};
        use nfrp_common::nlink::frame::{FrameKind, TAG_DETAIL};

        crate::tests::install_test_nlink();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (commit_tx, mut commit_rx) = tokio::sync::oneshot::channel::<Vec<String>>();
        let server = tokio::spawn(async move {
            let mut conn = accept_control_with_nlink(
                &listener,
                "run-r16-stale-resp-error",
                true,
                &["alice.initial", "alice.target"],
            )
            .await;
            let mut commit_tx = Some(commit_tx);
            let mut closed: Vec<String> = Vec::new();
            let mut target_seen = false;
            while let Ok(ev) = conn.recv_event().await {
                match ev {
                    ConnEvent::Msg(m) => {
                        let m = *m;
                        match &m {
                            FrpMessage::NewProxy(np) => match np.proxy_name.as_str() {
                                "alice.initial" => {
                                    conn.send_msg(&FrpMessage::NewProxyResp(NewProxyResp {
                                        proxy_name: "alice.initial".into(),
                                        remote_addr: "127.0.0.1:6200".into(),
                                        error: String::new(),
                                        ..Default::default()
                                    }))
                                    .await
                                    .expect("回 initial 的 NewProxyResp");
                                }
                                "alice.target" => {
                                    assert_eq!(
                                        np.remote_port, 7000,
                                        "面板替换前发出的应是旧配置（remote_port=7000）"
                                    );
                                    assert!(!target_seen, "target 的初始 NewProxy 只应发一次");
                                    target_seen = true;
                                    // 先不回 target 的 NewProxyResp：让它在途，
                                    // 期间面板用新配置替换同名代理（新端口 7001）。
                                    let replacement = ProxyConfig {
                                        name: "target".into(),
                                        proxy_type: "tcp".into(),
                                        local_addr: "127.0.0.1:18082".into(),
                                        remote_port: 7001,
                                        health_check_type: "tcp".into(),
                                        health_check_interval_s: 1,
                                        health_check_timeout_s: 1,
                                        health_check_max_failed: 1,
                                        ..Default::default()
                                    };
                                    conn.send_msg(&FrpMessage::ServerCmd(ServerCmd {
                                        id: "cmd-r16-replace".into(),
                                        op: CMD_ADD_PROXY.into(),
                                        proxy_name: "target".into(),
                                        proxy: Some(serde_json::to_value(&replacement).unwrap()),
                                        reason: "dashboard".into(),
                                        ..Default::default()
                                    }))
                                    .await
                                    .expect("发送面板替换");
                                }
                                other => panic!("意外的 NewProxy：{other}"),
                            },
                            FrpMessage::ServerCmdResp(resp) => {
                                assert_eq!(resp.id, "cmd-r16-replace");
                                assert!(resp.error.is_empty(), "面板替换应成功：{}", resp.error);
                                assert!(target_seen, "应先收到 target 的初始 NewProxy");
                                // 面板替换已生效后，旧配置那条 NewProxy 的失败
                                // 回执才到达 —— 它不能把新 target 从 ResumeCommit
                                // 名单里删掉。
                                conn.send_msg(&FrpMessage::NewProxyResp(NewProxyResp {
                                    proxy_name: "alice.target".into(),
                                    remote_addr: String::new(),
                                    error: "old target registration failed".into(),
                                    ..Default::default()
                                }))
                                .await
                                .expect("回旧 target 的失败 NewProxyResp");
                            }
                            FrpMessage::CloseProxy(cp) => closed.push(cp.proxy_name.clone()),
                            other => panic!("注册窗口内不应收到 {}", other.name()),
                        }
                    }
                    ConnEvent::NLink(f) => {
                        if f.kind == FrameKind::ResumeCommit {
                            let names = f
                                .tlvs
                                .get_str(TAG_DETAIL)
                                .unwrap_or_default()
                                .lines()
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .map(str::to_string)
                                .collect::<Vec<_>>();
                            if let Some(tx) = commit_tx.take() {
                                let _ = tx.send(names);
                            }
                            break;
                        }
                    }
                    ConnEvent::Closed => break,
                }
            }
            closed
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

        // 旧 target 启动时健康检查是 true，因此初始注册会发出它的 NewProxy。
        let health = health::Monitor::detached();
        health.record("target", "target", true, 1);
        let store = Arc::new(store::Store::from_config(&cfg).expect("默认配置不落盘"));
        let proxies = registry::ProxyTable::from_iter(cfg.proxies.iter().cloned());
        proxies.load_dynamic([ProxyConfig {
            name: "target".into(),
            proxy_type: "tcp".into(),
            local_addr: "127.0.0.1:1".into(),
            remote_port: 7000,
            health_check_type: "tcp".into(),
            health_check_interval_s: 1,
            health_check_timeout_s: 1,
            health_check_max_failed: 1,
            ..Default::default()
        }]);
        let proxies_for_assert = proxies.clone();
        let (session_tx, _session_rx) =
            tokio::sync::watch::channel::<Option<Arc<ClientSession>>>(None);
        let session = tokio::spawn(run_session(SessionDeps {
            cfg: cfg.clone(),
            session_tx,
            health: health.clone(),
            logged_in_once: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            token_source: None,
            store,
            proxies,
            hub: None,
            previous_run_id: Arc::new(std::sync::Mutex::new(None)),
            register_timeouts: RegisterTimeouts::default(),
        }));

        let names = tokio::time::timeout(TEST_WAIT, &mut commit_rx)
            .await
            .expect("等 ResumeCommit 超时")
            .expect("假服务端通道关闭");
        assert_eq!(
            names,
            vec!["alice.initial".to_string(), "alice.target".to_string()],
            "面板替换后的健康 target 必须留在 ResumeCommit；旧 NewProxy 的失败回执不能把它删掉"
        );
        assert_eq!(
            proxies_for_assert
                .get("target")
                .expect("替换后的 target 应在本地表")
                .remote_port,
            7001,
            "本地应已换成面板下发的新配置"
        );
        assert!(
            health.is_healthy("target"),
            "旧世代失败回执不应把替换后的新代理标成不健康"
        );

        session.abort();
        let _ = session.await;
        let closed = tokio::time::timeout(TEST_WAIT, server)
            .await
            .expect("假服务端未在超时内退出")
            .expect("假服务端任务 panic");
        assert!(
            closed.is_empty(),
            "旧 NewProxy 的失败回执不应触发 CloseProxy / 其它注销：{closed:?}"
        );
    }

    // -----------------------------------------------------------------------
    // Round 18：长名字初始注册读写互锁 / 面板替换回滚恢复 / 迟到回滚归属
    // -----------------------------------------------------------------------

    /// Round 18 Finding 1（server-control #2）：10 个 60 KB 名字的初始注册。
    ///
    /// 旧实现先把所有 `NewProxy` 写完再开始读；假服务端与真实服务端一样
    /// "读一条 → 回显全名的 `NewProxyResp` → 再读下一条"。名字足够长时
    /// 两边都会把对端接收缓冲区写满，谁都不读 ⇒ 启动永久卡死。
    /// 修复后客户端边推进发送缓冲边读回执，10 条必须全部完成。
    #[tokio::test]
    #[allow(clippy::field_reassign_with_default)]
    async fn round18_initial_registration_of_ten_60kb_names_does_not_deadlock() {
        use nfrp_common::config::Protocol;
        use nfrp_common::frp::conn::ConnEvent;

        crate::tests::install_test_nlink();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<Vec<String>>();
        let server = tokio::spawn(async move {
            let mut conn =
                accept_control_with_nlink(&listener, "run-r18-long-names", false, &[]).await;
            let mut seen: Vec<String> = Vec::new();
            let mut done_tx = Some(done_tx);
            while let Ok(ev) = conn.recv_event().await {
                match ev {
                    ConnEvent::Msg(m) => {
                        if let FrpMessage::NewProxy(np) = *m {
                            // 与真实服务端一致：必须先完整读入这条 NewProxy，
                            // 再写回显全名的 NewProxyResp，之后才读下一条。
                            conn.send_msg(&FrpMessage::NewProxyResp(NewProxyResp {
                                proxy_name: np.proxy_name.clone(),
                                remote_addr: "127.0.0.1:7000".into(),
                                error: String::new(),
                                ..Default::default()
                            }))
                            .await
                            .expect("回 NewProxyResp");
                            seen.push(np.proxy_name);
                            if seen.len() == 10 {
                                if let Some(tx) = done_tx.take() {
                                    let _ = tx.send(seen.clone());
                                }
                            }
                        }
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
        // 60 KB 的名字超过 v1 的 10 KB 单条上限，必须走 v2 的 64 KiB 帧。
        cfg.protocol = Protocol::FrpV2;
        cfg.nlink.enable = true;
        for i in 0..10 {
            let mut name = "x".repeat(59_997);
            name.push_str(&format!("{i:03}"));
            cfg.proxies.push(ProxyConfig {
                name,
                proxy_type: "tcp".into(),
                local_addr: "127.0.0.1:1".into(),
                remote_port: 0,
                ..Default::default()
            });
        }
        let cfg = Arc::new(cfg);

        let health = health::Monitor::detached();
        let store = Arc::new(store::Store::from_config(&cfg).expect("store"));
        let proxies = registry::ProxyTable::from_iter(cfg.proxies.iter().cloned());
        let (session_tx, _session_rx) =
            tokio::sync::watch::channel::<Option<Arc<ClientSession>>>(None);
        let session = tokio::spawn(run_session(SessionDeps {
            cfg: cfg.clone(),
            session_tx,
            health,
            logged_in_once: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            token_source: None,
            store,
            proxies,
            hub: None,
            previous_run_id: Arc::new(std::sync::Mutex::new(None)),
            register_timeouts: RegisterTimeouts::default(),
        }));

        let seen = tokio::time::timeout(TEST_WAIT, done_rx)
            .await
            .expect("10 x 60KB 初始注册卡死（客户端写满后不读 / 服务端写完才读）")
            .expect("服务端任务提前退出");
        assert_eq!(seen.len(), 10, "10 个长名字代理必须全部注册完成：{seen:?}");
        assert!(
            seen.iter()
                .all(|n| n.starts_with("alice.") && n.len() == 60_006),
            "收到的应是带 user 前缀的 60 KB 全名"
        );

        session.abort();
        let _ = session.await;
        let _ = tokio::time::timeout(TEST_WAIT, server).await;
    }

    /// Round 18 Finding 1（client-core #1）：面板替换的新配置在服务端注册失败，
    /// 服务端恢复旧注册并下发 `rollback_restore=true` 的回滚。客户端必须把
    /// 覆盖前的旧配置恢复回本地表，并且**不能**补发 `CloseProxy` 把服务端
    /// 刚恢复的旧监听器注销掉。
    #[tokio::test]
    #[allow(clippy::field_reassign_with_default)]
    async fn round18_rollback_restore_keeps_old_local_config_and_sends_no_close_proxy() {
        use nfrp_common::frp::conn::ConnEvent;
        use nfrp_common::frp::msg::{ServerCmd, CMD_ADD_PROXY, CMD_REMOVE_PROXY};

        crate::tests::install_test_nlink();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let mut conn =
                accept_control_with_nlink(&listener, "run-r18-rb-restore", false, &[]).await;
            let mut closed: Vec<String> = Vec::new();
            let mut sent_add = false;
            let mut add_resp: Option<msg::ServerCmdResp> = None;
            while let Ok(ev) = conn.recv_event().await {
                match ev {
                    ConnEvent::Msg(m) => match *m {
                        FrpMessage::NewProxy(np) => {
                            assert_eq!(np.proxy_name, "alice.target");
                            assert_eq!(np.remote_port, 7000, "初始注册的应是旧配置");
                            conn.send_msg(&FrpMessage::NewProxyResp(NewProxyResp {
                                proxy_name: np.proxy_name.clone(),
                                remote_addr: "127.0.0.1:7000".into(),
                                error: String::new(),
                                ..Default::default()
                            }))
                            .await
                            .expect("回旧配置的 NewProxyResp");
                            if !sent_add {
                                sent_add = true;
                                let replacement = ProxyConfig {
                                    name: "target".into(),
                                    proxy_type: "tcp".into(),
                                    local_addr: "127.0.0.1:18082".into(),
                                    remote_port: 7001,
                                    ..Default::default()
                                };
                                conn.send_msg(&FrpMessage::ServerCmd(ServerCmd {
                                    id: "cmd-r18-add".into(),
                                    op: CMD_ADD_PROXY.into(),
                                    proxy_name: "target".into(),
                                    proxy: Some(serde_json::to_value(&replacement).unwrap()),
                                    reason: "dashboard".into(),
                                    ..Default::default()
                                }))
                                .await
                                .expect("发送替换新增");
                            }
                        }
                        FrpMessage::ServerCmdResp(resp) if resp.id == "cmd-r18-add" => {
                            assert!(resp.error.is_empty(), "{}", resp.error);
                            assert_eq!(
                                resp.previous_proxy
                                    .as_ref()
                                    .and_then(|v| v.get("remote_port"))
                                    .and_then(|v| v.as_u64()),
                                Some(7000),
                                "新增回执必须带覆盖前的旧配置（服务端据此恢复旧注册）"
                            );
                            add_resp = Some(resp);
                            conn.send_msg(&FrpMessage::ServerCmd(ServerCmd {
                                id: "cmd-r18-rb".into(),
                                op: CMD_REMOVE_PROXY.into(),
                                proxy_name: "target".into(),
                                reason: "rollback".into(),
                                rollback_of: "cmd-r18-add".into(),
                                rollback_restore: true,
                                ..Default::default()
                            }))
                            .await
                            .expect("发送回滚");
                        }
                        FrpMessage::ServerCmdResp(resp) if resp.id == "cmd-r18-rb" => {
                            assert!(resp.error.is_empty(), "{}", resp.error);
                            tokio::time::sleep(Duration::from_millis(300)).await;
                            break;
                        }
                        FrpMessage::CloseProxy(cp) => closed.push(cp.proxy_name),
                        other => {
                            let _ = other;
                        }
                    },
                    ConnEvent::NLink(_) => {}
                    ConnEvent::Closed => break,
                }
            }
            (closed, add_resp)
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
        let cfg = Arc::new(cfg);

        let health = health::Monitor::detached();
        let store = Arc::new(store::Store::from_config(&cfg).expect("store"));
        let proxies = registry::ProxyTable::default();
        proxies.load_dynamic([ProxyConfig {
            name: "target".into(),
            proxy_type: "tcp".into(),
            local_addr: "127.0.0.1:1".into(),
            remote_port: 7000,
            ..Default::default()
        }]);
        let proxies_for_assert = proxies.clone();
        let (session_tx, _session_rx) =
            tokio::sync::watch::channel::<Option<Arc<ClientSession>>>(None);
        let session = tokio::spawn(run_session(SessionDeps {
            cfg: cfg.clone(),
            session_tx,
            health: health.clone(),
            logged_in_once: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            token_source: None,
            store,
            proxies,
            hub: None,
            previous_run_id: Arc::new(std::sync::Mutex::new(None)),
            register_timeouts: RegisterTimeouts::default(),
        }));

        let (closed, add_resp) = tokio::time::timeout(TEST_WAIT, server)
            .await
            .expect("假服务端等回滚回执超时")
            .expect("假服务端任务 panic");
        assert!(add_resp.is_some(), "应收到新增回执");
        assert!(
            closed.is_empty(),
            "服务端已恢复旧注册时客户端不能再补 CloseProxy：{closed:?}"
        );
        assert_eq!(
            proxies_for_assert
                .get("target")
                .expect("旧配置必须被恢复")
                .remote_port,
            7000,
            "回滚后本地必须恢复覆盖前的旧配置，而不是只剩空表"
        );
        assert!(
            health.is_healthy("target"),
            "恢复旧配置后健康状态必须重置（旧探测状态不能毒化恢复后的条目）"
        );

        session.abort();
        let _ = session.await;
    }

    /// Round 18 Finding 2（client-core #2）：A(bad) 与 B(good) 两条同名新增
    /// 重叠；B 已成功生效后 A 的迟到回滚才到。客户端必须按 `rollback_of`
    /// 认出 A 已被 B 替换：保留 B、**不**补 `CloseProxy`（否则服务端 B 的
    /// 监听器会被关掉）。
    #[tokio::test]
    #[allow(clippy::field_reassign_with_default)]
    async fn round18_late_rollback_of_failed_add_keeps_later_successful_add() {
        use nfrp_common::frp::conn::ConnEvent;
        use nfrp_common::frp::msg::{ServerCmd, CMD_ADD_PROXY, CMD_REMOVE_PROXY};

        crate::tests::install_test_nlink();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let mut conn =
                accept_control_with_nlink(&listener, "run-r18-rb-overlap", false, &[]).await;
            let mut closed: Vec<String> = Vec::new();
            let mut sent_b = false;
            let mut sent_rollback = false;
            let mut rollback_resp: Option<msg::ServerCmdResp> = None;
            let a = ServerCmd {
                id: "cmd-a".into(),
                op: CMD_ADD_PROXY.into(),
                proxy_name: "target".into(),
                proxy: Some(
                    serde_json::to_value(ProxyConfig {
                        name: "target".into(),
                        proxy_type: "tcp".into(),
                        local_addr: "127.0.0.1:18081".into(),
                        remote_port: 7001,
                        ..Default::default()
                    })
                    .unwrap(),
                ),
                reason: "dashboard".into(),
                ..Default::default()
            };
            let b = ServerCmd {
                id: "cmd-b".into(),
                op: CMD_ADD_PROXY.into(),
                proxy_name: "target".into(),
                proxy: Some(
                    serde_json::to_value(ProxyConfig {
                        name: "target".into(),
                        proxy_type: "tcp".into(),
                        local_addr: "127.0.0.1:18082".into(),
                        remote_port: 7002,
                        ..Default::default()
                    })
                    .unwrap(),
                ),
                reason: "dashboard".into(),
                ..Default::default()
            };
            conn.send_msg(&FrpMessage::ServerCmd(a))
                .await
                .expect("发送 A");
            while let Ok(ev) = conn.recv_event().await {
                match ev {
                    ConnEvent::Msg(m) => match *m {
                        FrpMessage::ServerCmdResp(resp) => match resp.id.as_str() {
                            "cmd-a" => {
                                assert!(resp.error.is_empty(), "{}", resp.error);
                                if !sent_b {
                                    sent_b = true;
                                    conn.send_msg(&FrpMessage::ServerCmd(b.clone()))
                                        .await
                                        .expect("发送 B");
                                }
                            }
                            "cmd-b" => {
                                assert!(resp.error.is_empty(), "{}", resp.error);
                                if !sent_rollback {
                                    sent_rollback = true;
                                    // B 已成功生效后才下发 A 的迟到回滚。
                                    conn.send_msg(&FrpMessage::ServerCmd(ServerCmd {
                                        id: "cmd-rb-a".into(),
                                        op: CMD_REMOVE_PROXY.into(),
                                        proxy_name: "target".into(),
                                        reason: "rollback".into(),
                                        rollback_of: "cmd-a".into(),
                                        rollback_restore: false,
                                        ..Default::default()
                                    }))
                                    .await
                                    .expect("发送 A 的迟到回滚");
                                }
                            }
                            "cmd-rb-a" => {
                                assert!(
                                    resp.error.is_empty(),
                                    "A 的迟到回滚必须仍回成功（跳过而不是报错）：{}",
                                    resp.error
                                );
                                rollback_resp = Some(resp);
                                tokio::time::sleep(Duration::from_millis(350)).await;
                                break;
                            }
                            other => panic!("意外的 ServerCmdResp id={other}"),
                        },
                        FrpMessage::CloseProxy(cp) => closed.push(cp.proxy_name),
                        other => {
                            let _ = other;
                        }
                    },
                    ConnEvent::NLink(_) => {}
                    ConnEvent::Closed => break,
                }
            }
            (closed, rollback_resp)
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
        let cfg = Arc::new(cfg);

        let health = health::Monitor::detached();
        let store = Arc::new(store::Store::from_config(&cfg).expect("store"));
        let proxies = registry::ProxyTable::default();
        let proxies_for_assert = proxies.clone();
        let (session_tx, _session_rx) =
            tokio::sync::watch::channel::<Option<Arc<ClientSession>>>(None);
        let session = tokio::spawn(run_session(SessionDeps {
            cfg: cfg.clone(),
            session_tx,
            health,
            logged_in_once: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            token_source: None,
            store,
            proxies,
            hub: None,
            previous_run_id: Arc::new(std::sync::Mutex::new(None)),
            register_timeouts: RegisterTimeouts::default(),
        }));

        let (closed, rollback_resp) = tokio::time::timeout(TEST_WAIT, server)
            .await
            .expect("假服务端等迟到回滚回执超时")
            .expect("假服务端任务 panic");
        assert!(rollback_resp.is_some(), "应收到迟到回滚的成功回执");
        assert!(
            closed.is_empty(),
            "A 的迟到回滚不能补 CloseProxy 把后来成功的 B 关掉：{closed:?}"
        );
        assert_eq!(
            proxies_for_assert
                .get("target")
                .expect("后来成功的 B 必须留在本地表")
                .remote_port,
            7002,
            "A 的迟到回滚不能删掉 B 的配置"
        );

        session.abort();
        let _ = session.await;
    }

    /// Round 18 Finding 3：客户端级 `use_encryption` / `use_compression` 打开时，
    /// 面板 `ServerCmd(add_proxy)` 的回执必须把**有效开关**告诉服务端，否则
    /// 服务端按明文注册、客户端按加密写工作连接 ⇒ 能连上但数据全乱。
    #[tokio::test]
    #[allow(clippy::field_reassign_with_default)]
    async fn round18_dashboard_add_response_carries_client_level_transport_flags() {
        use nfrp_common::frp::conn::ConnEvent;
        use nfrp_common::frp::msg::{ServerCmd, CMD_ADD_PROXY};

        crate::tests::install_test_nlink();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let mut conn =
                accept_control_with_nlink(&listener, "run-r18-enc-add", false, &[]).await;
            let added = ProxyConfig {
                name: "dyn".into(),
                proxy_type: "tcp".into(),
                local_addr: "127.0.0.1:1".into(),
                remote_port: 7000,
                ..Default::default()
            };
            conn.send_msg(&FrpMessage::ServerCmd(ServerCmd {
                id: "cmd-r18-enc".into(),
                op: CMD_ADD_PROXY.into(),
                proxy_name: "dyn".into(),
                proxy: Some(serde_json::to_value(&added).unwrap()),
                reason: "dashboard".into(),
                ..Default::default()
            }))
            .await
            .expect("发送面板新增");
            while let Ok(ev) = conn.recv_event().await {
                if let ConnEvent::Msg(m) = ev {
                    if let FrpMessage::ServerCmdResp(resp) = *m {
                        if resp.id == "cmd-r18-enc" {
                            return resp;
                        }
                    }
                }
            }
            panic!("控制连接在收到 ServerCmdResp 前关闭");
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
        cfg.use_encryption = true;
        cfg.use_compression = true;
        let cfg = Arc::new(cfg);

        let health = health::Monitor::detached();
        let store = Arc::new(store::Store::from_config(&cfg).expect("store"));
        let proxies = registry::ProxyTable::default();
        let proxies_for_assert = proxies.clone();
        let (session_tx, _session_rx) =
            tokio::sync::watch::channel::<Option<Arc<ClientSession>>>(None);
        let session = tokio::spawn(run_session(SessionDeps {
            cfg: cfg.clone(),
            session_tx,
            health,
            logged_in_once: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            token_source: None,
            store,
            proxies,
            hub: None,
            previous_run_id: Arc::new(std::sync::Mutex::new(None)),
            register_timeouts: RegisterTimeouts::default(),
        }));

        let resp = tokio::time::timeout(TEST_WAIT, server)
            .await
            .expect("等面板新增回执超时")
            .expect("假服务端任务 panic");
        assert!(resp.error.is_empty(), "{}", resp.error);
        assert!(
            resp.use_encryption,
            "客户端级 use_encryption=true 必须随 add 回执带给服务端"
        );
        assert!(
            resp.use_compression,
            "客户端级 use_compression=true 必须随 add 回执带给服务端"
        );
        assert!(resp.previous_proxy.is_none());
        assert!(
            proxies_for_assert.get("dyn").is_some(),
            "面板新增应已进入本地表"
        );

        session.abort();
        let _ = session.await;
    }

    // -----------------------------------------------------------------------
    // Round 19：注册窗口的回复截止时间不能把初始 outbox 的写入时间算进去
    // -----------------------------------------------------------------------

    /// 造一份 `count` 个 60 KB 长名字代理的 v2 注册配置（总 outbox 数 MB）。
    ///
    /// 单个 60 KB 名帧合法（< 65,536），多个帧加起来远超 yamux 单流 256 KiB
    /// 流控窗口；这样对端只要不读控制流，写就一定会真正停滞。
    #[allow(clippy::field_reassign_with_default)]
    fn long_name_registration_cfg(port: u16, count: usize) -> Arc<ClientConfig> {
        use nfrp_common::config::Protocol;

        let mut cfg = ClientConfig::default();
        cfg.server_addr = "127.0.0.1".into();
        cfg.server_port = i64::from(port);
        cfg.tls_enable = false;
        // 走生产默认的 tcpMux 路径：yamux 单流有 256 KiB 流控窗口，对端不读
        // 时写会在窗口耗尽后真正 Pending（裸 TCP 在 Windows 上会把整份大
        // outbox 一次性吞进 AFD 缓冲，测不出写停滞）。
        cfg.tcp_mux = true;
        cfg.pool_count = 0;
        cfg.heartbeat_interval = 3600;
        cfg.heartbeat_timeout = 7200;
        cfg.user = "alice".into();
        cfg.protocol = Protocol::FrpV2;
        cfg.nlink.enable = true;
        for i in 0..count {
            let mut name = "x".repeat(59_997);
            name.push_str(&format!("{i:03}"));
            cfg.proxies.push(ProxyConfig {
                name,
                proxy_type: "tcp".into(),
                local_addr: "127.0.0.1:1".into(),
                remote_port: 0,
                ..Default::default()
            });
        }
        Arc::new(cfg)
    }

    fn spawn_session_with_timeouts(
        cfg: Arc<ClientConfig>,
        register_timeouts: RegisterTimeouts,
    ) -> tokio::task::JoinHandle<Result<()>> {
        crate::tests::install_test_nlink();
        let health = health::Monitor::detached();
        let store = Arc::new(store::Store::from_config(&cfg).expect("store"));
        let proxies = registry::ProxyTable::from_iter(cfg.proxies.iter().cloned());
        let (session_tx, _session_rx) =
            tokio::sync::watch::channel::<Option<Arc<ClientSession>>>(None);
        tokio::spawn(run_session(SessionDeps {
            cfg,
            session_tx,
            health,
            logged_in_once: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            token_source: None,
            store,
            proxies,
            hub: None,
            previous_run_id: Arc::new(std::sync::Mutex::new(None)),
            register_timeouts,
        }))
    }

    /// Round 19 Finding 2（client-plugins-web）：对端不读（发送缓冲写满）时，
    /// 注册窗口必须由**独立的写停滞上限**收尾，而不是 15 秒回执截止时间。
    ///
    /// 旧实现在初始 outbox flush 之前就开始算回执截止时间，写停滞会被误报成
    /// 「等待 NewProxyResp 超时」；这里把回执时限设得比写停滞时限长，断言
    /// 错误来自写停滞分支、且聚合耗时由写停滞上限决定。
    #[tokio::test]
    #[allow(clippy::field_reassign_with_default)]
    async fn round19_stalled_registration_socket_hits_write_stall_bound() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (conn, _acc) =
                accept_control_with_nlink_mux(&listener, "run-r19-stalled", false, &[]).await;
            // 故意不读：客户端的初始 NewProxy outbox 写满 yamux 流控窗口后停住。
            tokio::time::sleep(Duration::from_secs(10)).await;
            drop(conn);
        });

        let cfg = long_name_registration_cfg(port, 64);
        let session = spawn_session_with_timeouts(
            cfg,
            RegisterTimeouts {
                reply: Duration::from_secs(5),
                write_stall: Duration::from_millis(250),
            },
        );

        let started = tokio::time::Instant::now();
        let result = tokio::time::timeout(Duration::from_secs(4), session)
            .await
            .expect("写停滞必须被上限收尾，不能挂到回执时限 / 永久等待")
            .expect("会话任务 panic");
        let err = result.expect_err("对端不读时注册必须失败");
        let text = format!("{err:#}");
        assert!(
            text.contains("发送注册请求超时") && text.contains("没有写入进展"),
            "应报独立的写停滞超时，而不是回执超时：{text}"
        );
        assert!(
            !text.contains("等待 NewProxyResp 超时"),
            "写停滞不能被误报成等待 NewProxyResp 超时：{text}"
        );
        assert!(
            started.elapsed() >= Duration::from_millis(200),
            "应在写停滞窗口（250ms）之后才判定失败，实际 {:?}",
            started.elapsed()
        );
        assert!(
            started.elapsed() < Duration::from_secs(4),
            "写停滞应在远小于回执时限（5s）内收尾，实际 {:?}",
            started.elapsed()
        );

        server.abort();
        let _ = server.await;
    }

    /// Round 19 Finding 2（client-plugins-web）：初始 outbox 的写入耗时不能算进
    /// 15 秒 `NewProxyResp` 回复窗口。
    ///
    /// 假服务端在握手后先停 800ms 不读（> 回执时限 500ms、< 写停滞 1000ms），
    /// 再一口气把 64 条 `NewProxy` 读完并回执。旧逻辑会在 500ms 时按回执
    /// 超时掐断；修复后写停滞上限撑住这段写阻塞，写入一有进展就重置回执
    /// 截止时间，全部 64 条都应注册成功。
    #[tokio::test]
    #[allow(clippy::field_reassign_with_default)]
    async fn round19_slow_registration_write_progress_resets_reply_deadline() {
        use nfrp_common::frp::conn::ConnEvent;
        use nfrp_common::frp::msg::NewProxyResp;

        const PROXIES: usize = 64;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<usize>();
        let server = tokio::spawn(async move {
            let (mut conn, _acc) =
                accept_control_with_nlink_mux(&listener, "run-r19-slow", false, &[]).await;
            // 慢 / 堵塞的上行：先让客户端写满发送缓冲并等 800ms。
            tokio::time::sleep(Duration::from_millis(800)).await;
            let mut seen = 0usize;
            let mut done_tx = Some(done_tx);
            while seen < PROXIES {
                match conn.recv_event().await {
                    Ok(ConnEvent::Msg(m)) => {
                        if let FrpMessage::NewProxy(np) = *m {
                            conn.send_msg(&FrpMessage::NewProxyResp(NewProxyResp {
                                proxy_name: np.proxy_name,
                                remote_addr: "127.0.0.1:7000".into(),
                                error: String::new(),
                                ..Default::default()
                            }))
                            .await
                            .expect("回 NewProxyResp");
                            seen += 1;
                            if seen == PROXIES {
                                if let Some(tx) = done_tx.take() {
                                    let _ = tx.send(seen);
                                }
                            }
                        }
                    }
                    Ok(ConnEvent::NLink(_)) => {}
                    Ok(ConnEvent::Closed) => break,
                    Err(e) => panic!("假服务端接收 NewProxy 出错：{e:#}"),
                }
            }
        });

        let cfg = long_name_registration_cfg(port, PROXIES);
        let session = spawn_session_with_timeouts(
            cfg,
            RegisterTimeouts {
                reply: Duration::from_millis(500),
                write_stall: Duration::from_millis(1000),
            },
        );

        let got = tokio::time::timeout(Duration::from_secs(8), done_rx)
            .await
            .expect("慢上行下 64 条长名字注册不应超时（写入耗时不应计入回执窗口）")
            .expect("假服务端任务提前结束（客户端可能已按回执超时退出）");
        assert_eq!(got, PROXIES, "64 条 NewProxy 必须全部送达并收到回执");

        session.abort();
        let _ = session.await;
        server.abort();
        let _ = server.await;
    }

    /// Round 22 / v05-ws-origin-outbox：`ws` + `tcpMux=false` 时大的初始
    /// `NewProxy` outbox 不能死锁。
    ///
    /// 64 × 60 KB 名字的初始 outbox 约 3.84 MB。`WsStream::poll_write` 把
    /// `tx` 维持在 256 KiB 软上限后，客户端写侧常态 Pending；服务端同时
    /// 在回显 60 KB 的 `NewProxyResp`，它自己的发送缓冲很快满掉。旧
    /// `WsStream::poll_read` 在 `tx` 非空且 `poll_drain` Pending 时直接返回
    /// Pending，客户端于是不读回执 → 服务端不读后续 NewProxy → 客户端 tx
    /// 排不空，30 s 后报「写注册请求超时」。修复后读侧在写背压时仍会读，
    /// 两个方向都能继续推进。
    async fn ws_long_name_registration_completes(proxies: usize) {
        use nfrp_common::frp::conn::ConnEvent;
        use nfrp_common::frp::msg::NewProxyResp;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<usize>();
        let server = tokio::spawn(async move {
            let (raw, _) = listener.accept().await.expect("假服务端 accept");
            let ws = nfrp_common::ws::accept(raw)
                .await
                .expect("假服务端 WS 升级");
            let mut conn =
                control_handshake_with_nlink(Box::pin(ws), "run-r21-ws-outbox", false, &[]).await;
            let mut seen = 0usize;
            let mut done_tx = Some(done_tx);
            while let Ok(ev) = conn.recv_event().await {
                match ev {
                    ConnEvent::Msg(m) => {
                        if let FrpMessage::NewProxy(np) = *m {
                            // 与真实服务端一致：读完一条 NewProxy 才回显全名的 NewProxyResp。
                            conn.send_msg(&FrpMessage::NewProxyResp(NewProxyResp {
                                proxy_name: np.proxy_name,
                                remote_addr: "127.0.0.1:7000".into(),
                                error: String::new(),
                                ..Default::default()
                            }))
                            .await
                            .expect("回 NewProxyResp");
                            seen += 1;
                            if seen == proxies {
                                if let Some(tx) = done_tx.take() {
                                    let _ = tx.send(seen);
                                }
                            }
                        }
                    }
                    ConnEvent::NLink(_) => {}
                    ConnEvent::Closed => break,
                }
            }
            seen
        });

        let mut cfg = (*long_name_registration_cfg(port, proxies)).clone();
        cfg.tcp_mux = false;
        cfg.transport_protocol = "websocket".into();
        let session = spawn_session_with_timeouts(
            Arc::new(cfg),
            RegisterTimeouts {
                reply: Duration::from_secs(8),
                write_stall: Duration::from_secs(5),
            },
        );

        let got = tokio::time::timeout(TEST_WAIT, done_rx)
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "ws+tcpMux=false：{proxies} × 60 KB 初始 NewProxy 注册卡死（约 768 KiB 写上限互锁）"
                )
            })
            .unwrap_or_else(|_| {
                panic!(
                    "ws+tcpMux=false：{proxies} × 60 KB：服务端任务提前结束（客户端可能写停滞超时）"
                )
            });
        assert_eq!(got, proxies, "全部 NewProxy 都必须收到回执");

        session.abort();
        let _ = session.await;
        let _ = tokio::time::timeout(TEST_WAIT, server).await;
    }

    /// Round 22 / v05-ws-origin-outbox 回归：`ws + tcpMux=false` 的大初始
    /// outbox。10 条（600 KB）验证常规大批次，64 条（3.84 MB）覆盖 v05 在
    /// ~768 KiB 处复现的读写互锁。两者都必须全部注册完成。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn round21_ws_without_mux_large_initial_outbox_does_not_deadlock() {
        ws_long_name_registration_completes(10).await;
        ws_long_name_registration_completes(64).await;
    }

    /// Round 19（cross-cutting #1）：初始 `NewProxy` 超过 v2 帧上限时，
    /// `run_session` 必须在本地拿到编码错误并退出，而不是把超限帧写出去
    /// 让服务端 `take_frame` 断开整条控制连接（旧缓冲编码路径没有上限检查）。
    #[tokio::test]
    #[allow(clippy::field_reassign_with_default)]
    async fn round19_oversized_initial_new_proxy_is_rejected_locally() {
        use nfrp_common::config::Protocol;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let conn = accept_control_with_nlink(&listener, "run-r19-oversized", false, &[]).await;
            // 不读：只要客户端写出了超限帧，这里就会在服务端解析阶段断连。
            tokio::time::sleep(Duration::from_secs(5)).await;
            drop(conn);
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
        cfg.protocol = Protocol::FrpV2;
        cfg.nlink.enable = true;
        cfg.proxies.push(ProxyConfig {
            name: "big".into(),
            proxy_type: "tcp".into(),
            local_addr: "127.0.0.1:1".into(),
            remote_port: 0,
            annotations: std::collections::HashMap::from([("pad".into(), "x".repeat(70_000))]),
            ..Default::default()
        });
        let cfg = Arc::new(cfg);

        let session = spawn_session_with_timeouts(
            cfg,
            RegisterTimeouts {
                reply: Duration::from_millis(500),
                write_stall: Duration::from_millis(1000),
            },
        );
        let started = tokio::time::Instant::now();
        let err = tokio::time::timeout(Duration::from_secs(5), session)
            .await
            .expect("超限初始 NewProxy 必须在本地立刻报错，而不是写出后等回执")
            .expect("会话任务 panic")
            .expect_err("超过 v2 帧上限的初始 NewProxy 必须本地失败");
        let text = format!("{err:#}");
        assert!(
            text.contains("v2 帧负载") && text.contains("超过上限 65536"),
            "错误必须指出是 v2 帧超限（而不是服务端断连 / 回执超时）：{text}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "应在初始编码阶段立刻失败，不应等到回执 / 写停滞超时（实际 {:?}）",
            started.elapsed()
        );

        server.abort();
        let _ = server.await;
    }

    // -----------------------------------------------------------------------
    // Round 21（auth-oidc）：OIDC token 获取有自己的预算，不共享登录死线
    // -----------------------------------------------------------------------

    use nfrp_common::auth::oidc::{ClientOidcConfig, TokenSource};

    const SLOW_IDP_TOKEN: &str = "slow-idp-access-token";
    const SLOW_IDP_BODY: &str =
        r#"{"access_token":"slow-idp-access-token","token_type":"Bearer","expires_in":3600}"#;

    /// 假 IdP 的一次响应：延迟 `delay` 后回 `status`；`status == 0` 表示
    /// 收下请求但一直不回（由客户端 token 预算决定何时放弃）。
    #[derive(Clone, Copy)]
    struct SlowIdpStep {
        status: u16,
        delay: Duration,
    }

    #[derive(Debug, Clone)]
    struct SeenIdpRequest {
        has_basic_auth: bool,
        body: String,
    }

    fn idp_http_response(status: u16) -> String {
        let (reason, body) = match status {
            200 => ("OK", SLOW_IDP_BODY),
            401 => ("Unauthorized", r#"{"error":"invalid_client"}"#),
            _ => ("Internal Server Error", r#"{"error":"server_error"}"#),
        };
        format!(
            "HTTP/1.1 {status} {reason}\r\n\
             Content-Type: application/json\r\n\
             Content-Length: {}\r\n\
             Connection: close\r\n\r\n{body}",
            body.len()
        )
    }

    /// 从 mock IdP 的连接上读完一个 HTTP 请求（头 + Content-Length 指定的 body）。
    async fn read_idp_request(s: &mut tokio::net::TcpStream) -> SeenIdpRequest {
        use tokio::io::AsyncReadExt;
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let header_end = loop {
            let n = s.read(&mut tmp).await.unwrap_or(0);
            if n == 0 {
                break buf.len();
            }
            buf.extend_from_slice(&tmp[..n]);
            if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break p;
            }
        };
        let head = String::from_utf8_lossy(&buf[..header_end.min(buf.len())]).to_string();
        let content_length = head
            .lines()
            .find_map(|line| {
                let (k, v) = line.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("content-length")
                    .then(|| v.trim().parse::<usize>().ok())
                    .flatten()
            })
            .unwrap_or(0);
        let body_start = (header_end + 4).min(buf.len());
        while buf.len() < body_start + content_length {
            let n = s.read(&mut tmp).await.unwrap_or(0);
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        let body_end = (body_start + content_length).min(buf.len());
        SeenIdpRequest {
            has_basic_auth: head.to_ascii_lowercase().contains("authorization: basic "),
            body: String::from_utf8_lossy(&buf[body_start..body_end]).to_string(),
        }
    }

    /// 起一个最小 token 端点：按 `steps` 依次处理每个请求（每次新连接）。
    /// 返回 `(base_url, 已记录的请求)`。
    async fn spawn_slow_idp(
        steps: Vec<SlowIdpStep>,
    ) -> (String, Arc<std::sync::Mutex<Vec<SeenIdpRequest>>>) {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen_task = seen.clone();
        tokio::spawn(async move {
            for step in steps {
                let Ok((mut s, _)) = listener.accept().await else {
                    break;
                };
                let req = read_idp_request(&mut s).await;
                seen_task.lock().unwrap().push(req);
                tokio::time::sleep(step.delay).await;
                if step.status == 0 {
                    // 收下请求但不回：测试里用较短的 token 预算验证有界性。
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    continue;
                }
                let _ = s.write_all(idp_http_response(step.status).as_bytes()).await;
                let _ = s.flush().await;
                let _ = s.shutdown().await;
            }
        });
        (format!("http://{addr}"), seen)
    }

    #[derive(Debug)]
    struct SeenOidcLogin {
        privilege_key: String,
    }

    /// 在任意一条已建立的流（裸 TCP / yamux 控制流）上读一帧明文 v1 Login，
    /// 返回其中的 `privilege_key`。
    ///
    /// NLink 的 `install()` 是进程级 OnceLock：同进程其它测试可能已用
    /// `nlink.enable = true` 初始化过它，于是客户端在 Login 之前可能先发
    /// 36 字节 preamble。两种形态都接受：有 `NFRPLNK1` 魔术字就跳过
    /// preamble，再读 v1 Login；没有就直接把这 8 字节当帧头。
    async fn read_oidc_login<S>(socket: &mut S) -> Option<SeenOidcLogin>
    where
        S: tokio::io::AsyncRead + Unpin,
    {
        use tokio::io::AsyncReadExt;
        let mut head = [0u8; 9];
        let mut first = [0u8; 8];
        if socket.read_exact(&mut first).await.is_err() {
            return None;
        }
        if first == nfrp_common::nlink::MAGIC {
            let fixed_rest = nfrp_common::nlink::frame::PREAMBLE_FIXED - first.len();
            let mut rest = vec![0u8; fixed_rest];
            if socket.read_exact(&mut rest).await.is_err() {
                return None;
            }
            let tlv_len = u16::from_be_bytes([rest[26], rest[27]]) as usize;
            let mut tlvs = vec![0u8; tlv_len];
            if socket.read_exact(&mut tlvs).await.is_err() {
                return None;
            }
            if socket.read_exact(&mut head).await.is_err() {
                return None;
            }
        } else {
            head[..8].copy_from_slice(&first);
            if socket.read_exact(&mut head[8..9]).await.is_err() {
                return None;
            }
        }
        assert_eq!(
            head[0],
            nfrp_common::frp::v1::TYPE_LOGIN,
            "OIDC 登录首帧必须是明文 Login"
        );
        let len = i64::from_be_bytes(head[1..9].try_into().unwrap());
        assert!(
            (0..=1024 * 1024).contains(&len),
            "Login 正文长度异常：{len}"
        );
        let mut body = vec![0u8; len as usize];
        if socket.read_exact(&mut body).await.is_err() {
            return None;
        }
        let login: serde_json::Value = serde_json::from_slice(&body).expect("Login 是 JSON");
        Some(SeenOidcLogin {
            privilege_key: login["privilege_key"]
                .as_str()
                .unwrap_or_default()
                .to_string(),
        })
    }

    /// 假服务端回一条成功的 LoginResp（含 NLink ack）；`nfrp` 模拟 NFRP 服务端
    /// 回显的 `_nfrp` 能力（官方 frps 为 `None`）。
    async fn send_oidc_login_resp<S>(socket: &mut S, nfrp: Option<nfrp_common::frp::msg::NfrpCaps>)
    where
        S: tokio::io::AsyncWrite + Unpin,
    {
        use tokio::io::AsyncWriteExt;
        // 回显 NLink ack：否则客户端会把“服务端没回显”当成对端不支持
        // 而调用 `mark_fallback()`，改掉进程级 OnceLock 的全局状态，
        // 影响同进程并行运行的其它 NLink 用例。
        let resp = nfrp_common::frp::msg::LoginResp {
            version: nfrp_common::frp::FRP_WIRE_VERSION.to_string(),
            run_id: "run-oidc-slow-idp".to_string(),
            nfrp,
            #[cfg(feature = "nlink")]
            nlink: Some(nfrp_common::nlink::LoginAck {
                version: nfrp_common::nlink::PROTOCOL_VERSION,
                caps: nfrp_common::nlink::compiled_caps().bits(),
                trace_id: String::new(),
                session: String::new(),
            }),
            ..Default::default()
        };
        let body = serde_json::to_vec(&resp).expect("序列化 LoginResp");
        let frame = nfrp_common::frp::v1::encode_msg(nfrp_common::frp::v1::TYPE_LOGIN_RESP, &body);
        let _ = socket.write_all(&frame).await;
        let _ = socket.flush().await;
    }

    /// 假 frps：读一帧明文 v1 Login，记录 `privilege_key`；`reply_login` 为真
    /// 时回一条成功的 LoginResp，否则保持沉默（用来验证 LoginResp 等待有界）。
    async fn spawn_oidc_login_server(
        reply_login: bool,
    ) -> (u16, tokio::sync::oneshot::Receiver<SeenOidcLogin>) {
        spawn_oidc_login_server_with_nfrp(reply_login, None).await
    }

    /// 同 [`spawn_oidc_login_server`]，但可指定 LoginResp 里回显的 `_nfrp` 能力。
    async fn spawn_oidc_login_server_with_nfrp(
        reply_login: bool,
        nfrp: Option<nfrp_common::frp::msg::NfrpCaps>,
    ) -> (u16, tokio::sync::oneshot::Receiver<SeenOidcLogin>) {
        use tokio::io::AsyncReadExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let Some(seen) = read_oidc_login(&mut socket).await else {
                return;
            };
            let _ = tx.send(seen);
            if reply_login {
                send_oidc_login_resp(&mut socket, nfrp).await;
            }
            // 保持连接直到客户端关闭（成功用例由测试 abort；超时用例由客户端 drop）。
            let mut tmp = [0u8; 1024];
            loop {
                match socket.read(&mut tmp).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        });
        (port, rx)
    }

    /// 假 frps 的 `tcpMux`（yamux）分支：从收到 TCP 起就启动登录前闸门，
    /// `prelogin_gate` 内必须出现第一条控制流，否则整条会话关闭。
    ///
    /// 真实服务端在 yamux / QUIC 会话建立时启动 30 秒的 `PRE_LOGIN_TIMEOUT`
    /// （官方 `prelogin_gate.go`）；测试里缩短到几秒，以便用慢 IdP 验证客户端
    /// **先取 token 再建链**，而不是建链后才去等 token。第三个通道返回
    /// `true` 表示控制流在闸门内到达，`false` 表示闸门先超时。
    async fn spawn_oidc_mux_login_server(
        prelogin_gate: Duration,
        reply_login: bool,
    ) -> (
        u16,
        tokio::sync::oneshot::Receiver<SeenOidcLogin>,
        tokio::sync::oneshot::Receiver<bool>,
    ) {
        use tokio::io::AsyncReadExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = tokio::sync::oneshot::channel();
        let (gate_tx, gate_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let Ok((socket, _)) = listener.accept().await else {
                return;
            };
            let mut acceptor = nfrp_common::frp::mux::serve(Box::pin(socket), None);
            let gate_deadline = tokio::time::Instant::now() + prelogin_gate;
            let mut ctrl = match tokio::time::timeout_at(gate_deadline, acceptor.accept()).await {
                Ok(Some(stream)) => {
                    let _ = gate_tx.send(true);
                    stream
                }
                // 客户端在闸门内没开控制流（或 yamux 会话直接断了）：关会话。
                _ => {
                    let _ = gate_tx.send(false);
                    return;
                }
            };
            let Some(seen) = read_oidc_login(&mut ctrl).await else {
                return;
            };
            let _ = tx.send(seen);
            if reply_login {
                send_oidc_login_resp(&mut ctrl, None).await;
            }
            // 保持控制流直到客户端关闭，避免客户端在 LoginResp 之后立刻看到 EOF。
            let mut tmp = [0u8; 1024];
            loop {
                match ctrl.read(&mut tmp).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        });
        (port, rx, gate_rx)
    }

    /// `dialServerTimeout = 2s` 的 OIDC 客户端配置。
    #[allow(clippy::field_reassign_with_default)]
    fn oidc_session_cfg(port: u16, idp_base: &str) -> Arc<ClientConfig> {
        let mut cfg = ClientConfig::default();
        cfg.server_addr = "127.0.0.1".into();
        cfg.server_port = i64::from(port);
        cfg.tls_enable = false;
        cfg.tcp_mux = false;
        cfg.pool_count = 0;
        cfg.heartbeat_interval = 3600;
        cfg.heartbeat_timeout = 7200;
        cfg.user = "alice".into();
        // `nlink::install` 是进程级 OnceLock，且现有 run_session 测试都按
        // `nlink.enable = true` 初始化它；这里保持同样口径（并带上 resume），
        // 避免本测试抢先初始化时把 NLink 关掉、影响同进程其它用例。
        // 假服务端会同时接受“带 preamble”和“不带 preamble”两种登录形态。
        cfg.nlink.enable = true;
        cfg.nlink.resume = true;
        // 比默认 10 秒短得多：旧实现把 OIDC token 获取也塞进这 2 秒死线里，
        // 慢 IdP（3 秒）还没回 token 就被取消，根本发不出 Login。
        cfg.dial_server_timeout = 2;
        cfg.auth.method = nfrp_common::security::AuthMethod::Oidc;
        cfg.auth.oidc = ClientOidcConfig {
            client_id: "slow-idp-client".into(),
            client_secret: "slow-idp-secret".into(),
            token_endpoint_url: format!("{idp_base}/token"),
            ..Default::default()
        };
        Arc::new(cfg)
    }

    fn spawn_oidc_session(
        cfg: Arc<ClientConfig>,
        token_source: Arc<TokenSource>,
    ) -> (
        tokio::task::JoinHandle<Result<()>>,
        Arc<std::sync::atomic::AtomicBool>,
    ) {
        crate::tests::install_test_nlink();
        let logged_in_once = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let health = health::Monitor::detached();
        let store = Arc::new(store::Store::from_config(&cfg).expect("store"));
        let proxies = registry::ProxyTable::from_iter(cfg.proxies.iter().cloned());
        let (session_tx, _session_rx) =
            tokio::sync::watch::channel::<Option<Arc<ClientSession>>>(None);
        let session = tokio::spawn(run_session(SessionDeps {
            cfg,
            session_tx,
            health,
            logged_in_once: logged_in_once.clone(),
            token_source: Some(token_source),
            store,
            proxies,
            hub: None,
            previous_run_id: Arc::new(std::sync::Mutex::new(None)),
            register_timeouts: RegisterTimeouts::default(),
        }));
        (session, logged_in_once)
    }

    async fn wait_logged_in(
        logged_in_once: &std::sync::atomic::AtomicBool,
        timeout: Duration,
    ) -> bool {
        let deadline = tokio::time::Instant::now() + timeout;
        while tokio::time::Instant::now() < deadline {
            if logged_in_once.load(std::sync::atomic::Ordering::SeqCst) {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        logged_in_once.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Round 21（auth-oidc Finding 1）：`dialServerTimeout = 2s`、IdP 延迟 3s。
    ///
    /// 旧实现把 token 获取塞进同一个 2 秒登录死线，token 还没回来就被取消；
    /// 现在 token 获取有自己的预算，3 秒后拿到 token 仍能把 Login 发出去并登录成功。
    #[tokio::test]
    #[allow(clippy::field_reassign_with_default)]
    async fn round21_slow_idp_outlives_login_stage_timeout_and_logs_in() {
        let (idp_base, _seen_idp) = spawn_slow_idp(vec![SlowIdpStep {
            status: 200,
            delay: Duration::from_secs(3),
        }])
        .await;
        let (port, login_rx) = spawn_oidc_login_server(true).await;
        let cfg = oidc_session_cfg(port, &idp_base);
        let token_source = TokenSource::new(cfg.auth.oidc.clone()).expect("TokenSource");
        let (session, logged_in_once) = spawn_oidc_session(cfg, token_source);

        let started = tokio::time::Instant::now();
        let login = tokio::time::timeout(Duration::from_secs(8), login_rx)
            .await
            .expect("IdP 延迟 3s 时客户端仍应在 token 预算内完成登录（旧实现 2s 即被登录死线取消）")
            .expect("假服务端应收到 Login 帧");
        assert_eq!(
            login.privilege_key, SLOW_IDP_TOKEN,
            "OIDC 登录的 privilege_key 必须是 access token 原文"
        );
        assert!(
            started.elapsed() >= Duration::from_secs(3),
            "必须等 IdP 3 秒后才发出 Login（实际 {:?}）",
            started.elapsed()
        );
        assert!(
            wait_logged_in(&logged_in_once, Duration::from_secs(3)).await,
            "LoginResp 应被接受、logged_in_once 应置真（实际耗时 {:?}）",
            started.elapsed()
        );
        session.abort();
        let _ = session.await;
    }

    /// Round 21（auth-oidc Finding 1）：慢 IdP 不能吃掉等 `LoginResp` 的完整登录预算。
    ///
    /// IdP 延迟 2.5s（> 2s 登录预算），假服务端收到 Login 后故意不回：
    /// 修复后应在 ~2.5s + 2s 才报「等待登录应答超时」，旧实现 ~2s 就因 token
    /// 获取被登录死线取消而失败（Login 根本没发出去）。
    #[tokio::test]
    #[allow(clippy::field_reassign_with_default)]
    async fn round21_slow_idp_keeps_full_login_resp_wait_budget() {
        let (idp_base, _seen_idp) = spawn_slow_idp(vec![SlowIdpStep {
            status: 200,
            delay: Duration::from_millis(2500),
        }])
        .await;
        let (port, login_rx) = spawn_oidc_login_server(false).await;
        let cfg = oidc_session_cfg(port, &idp_base);
        let token_source = TokenSource::new(cfg.auth.oidc.clone()).expect("TokenSource");
        let (session, _logged_in_once) = spawn_oidc_session(cfg, token_source);

        let started = tokio::time::Instant::now();
        let err = tokio::time::timeout(Duration::from_secs(9), session)
            .await
            .expect("登录必须仍被有界地收尾，不能因为取 token 独立预算而无限等待 LoginResp")
            .expect("会话任务 panic")
            .expect_err("服务端不回 LoginResp 时登录必须超时失败");
        let text = format!("{err:#}");
        assert!(
            text.contains("等待登录应答超时（2 秒）"),
            "应报 LoginResp 等待超时，实际：{text}"
        );
        let elapsed = started.elapsed();
        assert!(
            elapsed >= Duration::from_millis(4300),
            "2.5s 取 token 之后还应拿到完整的 2s LoginResp 预算（至少 ~4.5s），实际 {elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_secs(8),
            "整体登录必须有界（实际 {elapsed:?}）"
        );
        let login = tokio::time::timeout(Duration::from_secs(2), login_rx)
            .await
            .expect("假服务端应已收到 Login")
            .expect("假服务端记录通道");
        assert_eq!(login.privilege_key, SLOW_IDP_TOKEN);
    }

    /// Round 21（auth-oidc Finding 1）：Basic 401 → Form 回退的串行重试
    /// 也要有完整预算。两次请求各延迟 1.2s，总耗时 ~2.4s；旧实现在 2s
    /// 登录死线处砍掉了还没返回的 Form 请求。
    #[tokio::test]
    #[allow(clippy::field_reassign_with_default)]
    async fn round21_basic_form_fallback_outlives_login_stage_timeout() {
        let (idp_base, seen_idp) = spawn_slow_idp(vec![
            SlowIdpStep {
                status: 401,
                delay: Duration::from_millis(1200),
            },
            SlowIdpStep {
                status: 200,
                delay: Duration::from_millis(1200),
            },
        ])
        .await;
        let (port, login_rx) = spawn_oidc_login_server(true).await;
        let cfg = oidc_session_cfg(port, &idp_base);
        let token_source = TokenSource::new(cfg.auth.oidc.clone()).expect("TokenSource");
        let (session, logged_in_once) = spawn_oidc_session(cfg, token_source);

        let started = tokio::time::Instant::now();
        let login = tokio::time::timeout(Duration::from_secs(8), login_rx)
            .await
            .expect("Basic→Form 回退总耗时 2.4s，旧实现 2s 登录死线会砍掉 Form 请求")
            .expect("假服务端应收到 Login 帧");
        assert_eq!(login.privilege_key, SLOW_IDP_TOKEN);
        assert!(
            started.elapsed() >= Duration::from_millis(2400),
            "必须等 Basic + Form 两次响应后才发出 Login（实际 {:?}）",
            started.elapsed()
        );
        assert!(
            wait_logged_in(&logged_in_once, Duration::from_secs(3)).await,
            "Basic→Form 回退成功后应能完成登录"
        );

        {
            let reqs = seen_idp.lock().unwrap();
            assert_eq!(reqs.len(), 2, "应发出 Basic + Form 两次请求");
            assert!(
                reqs[0].has_basic_auth,
                "第一次请求必须是 client_secret_basic"
            );
            assert!(
                !reqs[1].has_basic_auth,
                "回退后的第二次请求必须不带 Basic 头"
            );
            assert!(
                reqs[1].body.contains("client_secret="),
                "回退后的请求必须用 client_secret_post 把凭证放进 form：{}",
                reqs[1].body
            );
        }
        session.abort();
        let _ = session.await;
    }

    /// Round 29（OS-NC 混用 wire-name）：官方 frps 既没有 `LoginResp.user` 也没有
    /// `_nfrp` 回显；官方 frpc 只按配置的顶层 `user` 拼/剥线上名。客户端启动时
    /// 从 OIDC token 预读的 sub 只适用于 NFRP 服务端的 `{sub}.` 命名空间 ——
    /// 连官方 frps 时必须回退配置 user，否则 provider 注册 `{sub}.echo`、官方
    /// visitor 访问 `echo` 会找不到隧道（stcp/xtcp 互操作失败）。
    #[tokio::test]
    #[allow(clippy::field_reassign_with_default)]
    async fn oidc_official_frps_falls_back_to_config_user_for_wire_names() {
        let (idp_base, _seen_idp) = spawn_slow_idp(vec![SlowIdpStep {
            status: 200,
            delay: Duration::ZERO,
        }])
        .await;
        let (port, login_rx) = spawn_oidc_login_server(true).await;
        let cfg = oidc_session_cfg(port, &idp_base);
        // 模拟 main.rs 启动时从 OIDC token 预读的 sub。
        cfg.set_effective_user(Some("pre-read-sub".into()));
        let token_source = TokenSource::new(cfg.auth.oidc.clone()).expect("TokenSource");
        let (session, logged_in_once) = spawn_oidc_session(cfg.clone(), token_source);

        let _login = tokio::time::timeout(Duration::from_secs(5), login_rx)
            .await
            .expect("假官方 frps 应收到 Login")
            .expect("假服务端记录通道");
        assert!(
            wait_logged_in(&logged_in_once, Duration::from_secs(3)).await,
            "官方 frps 风格 LoginResp 应能完成登录"
        );
        assert_eq!(
            cfg.wire_user(),
            "alice",
            "官方 frps 不回显 user / _nfrp：线上名前缀必须回退配置 user（官方 frpc 语义），\
             不能沿用预读 sub"
        );
        session.abort();
        let _ = session.await;
    }

    /// 旧版 NFRP 服务端：没有 `LoginResp.user` 但回显了 `_nfrp` 能力 —— 它仍按
    /// `{sub}.` 命名空间处理，客户端必须保留预读的 sub（不能回退配置 user）。
    #[tokio::test]
    #[allow(clippy::field_reassign_with_default)]
    async fn oidc_old_nfrp_server_without_user_echo_keeps_preread_sub() {
        let (idp_base, _seen_idp) = spawn_slow_idp(vec![SlowIdpStep {
            status: 200,
            delay: Duration::ZERO,
        }])
        .await;
        let caps = nfrp_common::frp::msg::NfrpCaps {
            work_conn_cred: true,
            ..Default::default()
        };
        let (port, login_rx) = spawn_oidc_login_server_with_nfrp(true, Some(caps)).await;
        let cfg = oidc_session_cfg(port, &idp_base);
        cfg.set_effective_user(Some("pre-read-sub".into()));
        let token_source = TokenSource::new(cfg.auth.oidc.clone()).expect("TokenSource");
        let (session, logged_in_once) = spawn_oidc_session(cfg.clone(), token_source);

        let _login = tokio::time::timeout(Duration::from_secs(5), login_rx)
            .await
            .expect("假旧版 NFRP 服务端应收到 Login")
            .expect("假服务端记录通道");
        assert!(
            wait_logged_in(&logged_in_once, Duration::from_secs(3)).await,
            "旧版 NFRP 风格 LoginResp 应能完成登录"
        );
        assert_eq!(
            cfg.wire_user(),
            "pre-read-sub",
            "回显了 _nfrp 的旧版 NFRP 服务端仍按 sub 命名空间：必须保留预读 sub"
        );
        session.abort();
        let _ = session.await;
    }

    /// Round 21（auth-oidc Finding 1）：IdP 收下请求但不回时，token 获取
    /// 自身必须有界 —— 不能因为脱离登录死线就无限挂起。用 500ms 注入预算
    /// （默认 45 秒）验证超时错误在有限时间内浮出、登录任务随之结束。
    #[tokio::test]
    #[allow(clippy::field_reassign_with_default)]
    async fn round21_hanging_idp_is_bounded_by_token_fetch_timeout() {
        let (idp_base, _seen_idp) = spawn_slow_idp(vec![SlowIdpStep {
            status: 0,
            delay: Duration::ZERO,
        }])
        .await;
        let (port, login_rx) = spawn_oidc_login_server(true).await;
        let cfg = oidc_session_cfg(port, &idp_base);
        let token_source =
            TokenSource::new_with_fetch_timeout(cfg.auth.oidc.clone(), Duration::from_millis(500))
                .expect("TokenSource");
        let (session, logged_in_once) = spawn_oidc_session(cfg, token_source);

        let started = tokio::time::Instant::now();
        let err = tokio::time::timeout(Duration::from_secs(5), session)
            .await
            .expect("IdP 挂住时 token 预算必须收尾，不能无限等")
            .expect("会话任务 panic")
            .expect_err("IdP 不回时登录必须失败");
        let text = format!("{err:#}");
        assert!(
            text.contains("获取 OIDC access token 超时"),
            "应报 token 获取预算超时（而不是无限等待 / 其它错误）：{text}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "500ms token 预算应在远小于 3s 内收尾（实际 {:?}）",
            started.elapsed()
        );
        assert!(!logged_in_once.load(std::sync::atomic::Ordering::SeqCst));
        drop(login_rx);
    }

    /// Round 22（auth-oidc / tcpMux 登录前闸门）：默认 `tcpMux = true` 时，
    /// OIDC token 必须在建立 yamux 会话之前取好。
    ///
    /// 服务端对多路复用会话有登录前闸门（官方 `prelogin_gate.go`：会话建立后
    /// 30 秒内必须完成登录）。旧实现先 `ServerLink::open` 建好 TCP / yamux，
    /// 再去等最多 45 秒的 token；只要 IdP 比闸门慢，服务端就先把会话关掉，
    /// 慢 IdP 的成功登录被截成下一轮重试。这里把假服务端闸门缩短为 4 秒、
    /// IdP 延迟 6 秒：客户端必须先等 token 回来才建链，并在闸门内完成登录。
    #[tokio::test]
    #[allow(clippy::field_reassign_with_default)]
    async fn round22_slow_idp_with_default_tcpmux_logs_in_before_prelogin_gate() {
        let idp_delay = Duration::from_secs(6);
        let prelogin_gate = Duration::from_secs(4);
        let (idp_base, _seen_idp) = spawn_slow_idp(vec![SlowIdpStep {
            status: 200,
            delay: idp_delay,
        }])
        .await;
        let (port, login_rx, gate_rx) = spawn_oidc_mux_login_server(prelogin_gate, true).await;

        assert!(
            ClientConfig::default().tcp_mux,
            "默认配置必须开启 tcpMux（本回归用例针对默认行为）"
        );
        let mut base = (*oidc_session_cfg(port, &idp_base)).clone();
        base.tcp_mux = true;
        let cfg = Arc::new(base);
        let token_source = TokenSource::new(cfg.auth.oidc.clone()).expect("TokenSource");
        let (session, logged_in_once) = spawn_oidc_session(cfg, token_source);

        let started = tokio::time::Instant::now();
        let login = tokio::time::timeout(Duration::from_secs(12), login_rx)
            .await
            .expect("IdP 延迟超过登录前闸门时仍应完成登录（旧实现先建链会被闸门截成重试）")
            .expect("假服务端应收到 Login 帧");
        assert_eq!(
            login.privilege_key, SLOW_IDP_TOKEN,
            "OIDC 登录的 privilege_key 必须是 access token 原文"
        );
        assert!(
            started.elapsed() >= idp_delay,
            "必须先等 IdP 6 秒拿到 token 才建链 / 发出 Login（实际 {:?}）",
            started.elapsed()
        );
        assert!(
            tokio::time::timeout(Duration::from_secs(2), gate_rx)
                .await
                .expect("等待登录前闸门结果超时")
                .expect("闸门结果通道"),
            "控制流必须在服务端登录前闸门内到达（闸门应等 token 取完后建链才开始计时）"
        );
        assert!(
            wait_logged_in(&logged_in_once, Duration::from_secs(3)).await,
            "LoginResp 应被接受、logged_in_once 应置真（实际耗时 {:?}）",
            started.elapsed()
        );
        assert!(
            started.elapsed() < Duration::from_secs(12),
            "慢 IdP 只应等待一次 token 获取，不应被闸门截成重试（实际 {:?}）",
            started.elapsed()
        );

        session.abort();
        let _ = session.await;
    }

    /// Round 21 extra（x12-health）：面板替换失败、服务端恢复旧注册期间，替换
    /// 配置的健康探测先失败并发出 `CloseProxy`；服务端按名处理它时会把刚恢复
    /// 的旧注册一起关掉。客户端在 `Restored` 结算里必须识别“健康分支已经观察
    /// 过替换配置”这一事实，并按恢复后的旧配置补发 `NewProxy`；否则客户端
    /// 显示旧配置健康、服务端却已没有旧监听器，隧道一直断到下次重连。
    #[tokio::test]
    #[allow(clippy::field_reassign_with_default)]
    async fn round21_restored_rollback_reregisters_old_after_health_close() {
        use nfrp_common::frp::conn::ConnEvent;
        use nfrp_common::frp::msg::{ServerCmd, CMD_ADD_PROXY, CMD_REMOVE_PROXY};

        crate::tests::install_test_nlink();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        // 替换配置的健康检查目标是立刻回 503 的 HTTP 服务：探测毫秒级失败，
        // 会在回滚命令到达前发出 CloseProxy（Windows 上闭合 TCP 端口要 ~2s）。
        let unhealthy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let unhealthy_addr = unhealthy.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = unhealthy.accept().await {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(
                        b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
            }
        });
        let server = tokio::spawn(async move {
            let mut conn =
                accept_control_with_nlink(&listener, "run-r21-health-rb", false, &[]).await;
            let mut saw_health_close = false;
            let mut add_sent = false;
            let mut rollback_sent = false;
            let mut rollback_ack = false;
            let mut new_proxy_after_rollback = 0usize;
            let mut old_registered = false;
            loop {
                let ev = if rollback_ack {
                    // 回滚回执之后的 500ms 内等客户端补发的 NewProxy；避免在
                    // 回执处直接 break 而漏掉紧随其后的重新注册。
                    match tokio::time::timeout(Duration::from_millis(500), conn.recv_event()).await
                    {
                        Ok(Ok(ev)) => ev,
                        _ => break,
                    }
                } else {
                    match conn.recv_event().await {
                        Ok(ev) => ev,
                        Err(_) => break,
                    }
                };
                match ev {
                    ConnEvent::Msg(m) => match *m {
                        FrpMessage::NewProxy(np) => {
                            assert_eq!(np.proxy_name, "alice.target");
                            assert_eq!(
                                np.remote_port, 7000,
                                "初始注册 / 回滚恢复后重注册的都应是旧配置（7000）"
                            );
                            if rollback_sent {
                                new_proxy_after_rollback += 1;
                            }
                            old_registered = true;
                            conn.send_msg(&FrpMessage::NewProxyResp(NewProxyResp {
                                proxy_name: np.proxy_name.clone(),
                                remote_addr: "127.0.0.1:7000".into(),
                                error: String::new(),
                                ..Default::default()
                            }))
                            .await
                            .expect("回 NewProxyResp");
                            if !add_sent {
                                add_sent = true;
                                let replacement = ProxyConfig {
                                    name: "target".into(),
                                    proxy_type: "tcp".into(),
                                    local_addr: unhealthy_addr.clone(),
                                    remote_port: 7001,
                                    health_check_type: "http".into(),
                                    health_check_url: "/healthz".into(),
                                    health_check_interval_s: 10,
                                    health_check_timeout_s: 1,
                                    health_check_max_failed: 1,
                                    ..Default::default()
                                };
                                conn.send_msg(&FrpMessage::ServerCmd(ServerCmd {
                                    id: "cmd-r21-health-add".into(),
                                    op: CMD_ADD_PROXY.into(),
                                    proxy_name: "target".into(),
                                    proxy: Some(serde_json::to_value(&replacement).unwrap()),
                                    reason: "dashboard".into(),
                                    ..Default::default()
                                }))
                                .await
                                .expect("发送替换新增");
                            }
                        }
                        FrpMessage::CloseProxy(cp) => {
                            if cp.proxy_name == "alice.target" {
                                saw_health_close = true;
                                // 服务端在等回滚回执时读到健康探测发出的
                                // CloseProxy：按名关掉刚恢复的旧注册。
                                old_registered = false;
                                if !rollback_sent {
                                    rollback_sent = true;
                                    conn.send_msg(&FrpMessage::ServerCmd(ServerCmd {
                                        id: "cmd-r21-health-rb".into(),
                                        op: CMD_REMOVE_PROXY.into(),
                                        proxy_name: "target".into(),
                                        reason: "rollback".into(),
                                        rollback_of: "cmd-r21-health-add".into(),
                                        rollback_restore: true,
                                        ..Default::default()
                                    }))
                                    .await
                                    .expect("发送回滚");
                                }
                            }
                        }
                        FrpMessage::ServerCmdResp(resp) if resp.id == "cmd-r21-health-add" => {
                            assert!(resp.error.is_empty(), "{}", resp.error);
                        }
                        FrpMessage::ServerCmdResp(resp) if resp.id == "cmd-r21-health-rb" => {
                            assert!(resp.error.is_empty(), "{}", resp.error);
                            rollback_ack = true;
                        }
                        other => {
                            let _ = other;
                        }
                    },
                    ConnEvent::NLink(_) => {}
                    ConnEvent::Closed => break,
                }
            }
            (
                old_registered,
                saw_health_close,
                new_proxy_after_rollback,
                add_sent,
                rollback_sent,
                rollback_ack,
            )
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
        let cfg = Arc::new(cfg);
        // 真 monitor：替换配置的健康探测真跑，才能复现“先发 CloseProxy”。
        let health = health::Monitor::start(&cfg);
        let store = Arc::new(store::Store::from_config(&cfg).expect("store"));
        let proxies = registry::ProxyTable::default();
        proxies.load_dynamic([ProxyConfig {
            name: "target".into(),
            proxy_type: "tcp".into(),
            local_addr: "127.0.0.1:1".into(),
            remote_port: 7000,
            ..Default::default()
        }]);
        let proxies_for_assert = proxies.clone();
        let (session_tx, _session_rx) =
            tokio::sync::watch::channel::<Option<Arc<ClientSession>>>(None);
        let session = tokio::spawn(run_session(SessionDeps {
            cfg: cfg.clone(),
            session_tx,
            health: health.clone(),
            logged_in_once: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            token_source: None,
            store,
            proxies,
            hub: None,
            previous_run_id: Arc::new(std::sync::Mutex::new(None)),
            register_timeouts: RegisterTimeouts::default(),
        }));

        let (
            old_registered,
            saw_health_close,
            new_proxy_after_rollback,
            add_sent,
            rollback_sent,
            rollback_ack,
        ) = tokio::time::timeout(TEST_WAIT, server)
            .await
            .expect("假服务端等健康 CloseProxy / 回滚回执 / 重注册超时")
            .expect("假服务端任务 panic");
        assert!(
            add_sent && rollback_sent && rollback_ack,
            "测试时序前提未满足：add_sent={add_sent} rollback_sent={rollback_sent} rollback_ack={rollback_ack}"
        );
        assert!(
            saw_health_close,
            "替换配置探测失败后应发出健康 CloseProxy（前提）"
        );
        assert_eq!(
            proxies_for_assert
                .get("target")
                .expect("旧配置必须被恢复")
                .remote_port,
            7000,
            "回滚后本地必须恢复覆盖前的旧配置"
        );
        assert!(health.is_healthy("target"));
        assert!(
            new_proxy_after_rollback >= 1,
            "健康 CloseProxy 可能已关掉服务端恢复的旧注册：回滚恢复后必须补发旧配置的 NewProxy 重新注册"
        );
        assert!(
            old_registered,
            "回滚恢复后旧配置应重新处于已注册状态（new_proxy_after_rollback={new_proxy_after_rollback}）"
        );

        session.abort();
        let _ = session.await;
    }

    // -----------------------------------------------------------------------
    // Round 23 Finding 2：无名 / 被插件改名的 NewProxyResp 匹配
    // -----------------------------------------------------------------------

    /// 近帧上限的长名被拒时，服务端为装进帧会清空
    /// `NewProxyResp.proxy_name`。客户端必须仍能把回执结算到在途尝试：不能等
    /// 满回执窗口后断开控制连接并无限重连。
    ///
    /// 这里故意让假服务端不回显 `request_id`（模拟旧服务端），验证空名时的
    /// 全局 FIFO 回退。
    #[tokio::test]
    #[allow(clippy::field_reassign_with_default)]
    async fn unnamed_new_proxy_resp_error_settles_registration_without_stalling() {
        use nfrp_common::config::Protocol;
        use nfrp_common::frp::conn::ConnEvent;
        use nfrp_common::nlink::frame::{FrameKind, TAG_DETAIL};

        crate::tests::install_test_nlink();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (commit_tx, mut commit_rx) = tokio::sync::oneshot::channel::<Vec<String>>();
        let (seen_tx, mut seen_rx) = tokio::sync::oneshot::channel::<(usize, String)>();
        let (alive_tx, mut alive_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            let mut conn =
                accept_control_with_nlink(&listener, "run-r23-unnamed-resp", false, &[]).await;
            let mut commit_tx = Some(commit_tx);
            let mut seen_tx = Some(seen_tx);
            let mut alive_tx = Some(alive_tx);
            let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
            loop {
                let ev = match tokio::time::timeout_at(deadline, conn.recv_event()).await {
                    Ok(Ok(ev)) => ev,
                    _ => break,
                };
                match ev {
                    ConnEvent::Msg(m) => match *m {
                        FrpMessage::NewProxy(np) => {
                            if let Some(tx) = seen_tx.take() {
                                let _ = tx.send((np.proxy_name.len(), np.request_id.clone()));
                            }
                            // 服务端 fit_new_proxy_resp 在名字占满整帧时省掉
                            // proxy_name、只保留非空 error；旧服务端不回显 ID。
                            conn.send_msg(&FrpMessage::NewProxyResp(NewProxyResp {
                                proxy_name: String::new(),
                                error: "new proxy [x] error".into(),
                                ..Default::default()
                            }))
                            .await
                            .expect("回空名失败回执");
                        }
                        FrpMessage::Ping(_) => {
                            if let Some(tx) = alive_tx.take() {
                                let _ = tx.send(());
                            }
                            break;
                        }
                        other => panic!("注册后只应收到 Ping，实际 {}", other.name()),
                    },
                    ConnEvent::NLink(f) if f.kind == FrameKind::ResumeCommit => {
                        let names = f
                            .tlvs
                            .get_str(TAG_DETAIL)
                            .unwrap_or_default()
                            .lines()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string)
                            .collect::<Vec<_>>();
                        if let Some(tx) = commit_tx.take() {
                            let _ = tx.send(names);
                        }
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
        cfg.heartbeat_interval = 1;
        cfg.heartbeat_timeout = 60;
        cfg.user = "alice".into();
        cfg.protocol = Protocol::FrpV2;
        cfg.nlink.enable = true;
        cfg.nlink.resume = true;
        // 足够长、加 request_id 后仍能放进 v2 帧；回显名 + error 则放不下。
        let long_name = "x".repeat(65_300);
        cfg.proxies.push(ProxyConfig {
            name: long_name,
            proxy_type: "tcp".into(),
            local_addr: "127.0.0.1:1".into(),
            remote_port: 7000,
            ..Default::default()
        });
        let cfg = Arc::new(cfg);

        let health = health::Monitor::detached();
        let store = Arc::new(store::Store::from_config(&cfg).expect("store"));
        let proxies = registry::ProxyTable::from_iter(cfg.proxies.iter().cloned());
        let (session_tx, _session_rx) =
            tokio::sync::watch::channel::<Option<Arc<ClientSession>>>(None);
        let session = tokio::spawn(run_session(SessionDeps {
            cfg: cfg.clone(),
            session_tx,
            health,
            logged_in_once: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            token_source: None,
            store,
            proxies,
            hub: None,
            previous_run_id: Arc::new(std::sync::Mutex::new(None)),
            register_timeouts: RegisterTimeouts {
                reply: Duration::from_millis(300),
                write_stall: Duration::from_secs(5),
            },
        }));

        let names = tokio::time::timeout(TEST_WAIT, &mut commit_rx)
            .await
            .expect("空 proxy_name 的失败回执没有被匹配：注册窗口超时并断开控制连接")
            .expect("假服务端通道关闭");
        assert!(
            names.is_empty(),
            "被服务端拒绝的代理不应进入 ResumeCommit：{names:?}"
        );
        let (len, request_id) = tokio::time::timeout(TEST_WAIT, &mut seen_rx)
            .await
            .expect("等 NewProxy 超时")
            .expect("假服务端未看到 NewProxy");
        assert_eq!(
            len,
            "alice.".len() + 65_300,
            "长名应按 {{user}}. 前缀原样到达服务端"
        );
        assert!(
            !request_id.is_empty(),
            "未顶到帧上限的长名 NewProxy 应带 request_id（供服务端精确回显）"
        );
        tokio::time::timeout(TEST_WAIT, &mut alive_rx)
            .await
            .expect("失败回执结算后控制连接应保持存活并继续发心跳")
            .expect("假服务端未等到 Ping");

        session.abort();
        let _ = session.await;
        let _ = tokio::time::timeout(TEST_WAIT, server).await;
    }

    /// 服务端 HTTP 插件改写 `proxy_name` 后：回执要按 request_id 结算到原
    /// 尝试；线上别名必须用于 ResumeCommit / CloseProxy；不能因为本地找不到
    /// 改写后的名字就补发 CloseProxy 把刚注册的代理关掉。
    #[tokio::test]
    #[allow(clippy::field_reassign_with_default)]
    async fn plugin_renamed_new_proxy_resp_settles_and_tracks_wire_alias() {
        use nfrp_common::frp::conn::ConnEvent;
        use nfrp_common::frp::msg::{ServerCmd, CMD_REMOVE_PROXY};
        use nfrp_common::nlink::frame::{FrameKind, TAG_DETAIL};

        crate::tests::install_test_nlink();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (commit_tx, mut commit_rx) = tokio::sync::oneshot::channel::<Vec<String>>();
        let (closed_tx, mut closed_rx) = tokio::sync::oneshot::channel::<String>();
        let server = tokio::spawn(async move {
            let mut conn = accept_control_with_nlink(&listener, "run-r23-rename", false, &[]).await;
            let mut commit_tx = Some(commit_tx);
            let mut closed_tx = Some(closed_tx);
            let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
            loop {
                let ev = match tokio::time::timeout_at(deadline, conn.recv_event()).await {
                    Ok(Ok(ev)) => ev,
                    _ => break,
                };
                match ev {
                    ConnEvent::Msg(m) => match *m {
                        FrpMessage::NewProxy(np) => {
                            assert_eq!(np.proxy_name, "alice.target");
                            assert!(!np.request_id.is_empty(), "NewProxy 应带 request_id");
                            conn.send_msg(&FrpMessage::NewProxyResp(NewProxyResp {
                                // 插件把名字改写成 renamed；服务端回显最终线上名。
                                proxy_name: "alice.renamed".into(),
                                request_id: np.request_id.clone(),
                                remote_addr: "127.0.0.1:7000".into(),
                                ..Default::default()
                            }))
                            .await
                            .expect("回改名后的成功回执");
                        }
                        FrpMessage::ServerCmdResp(r) => {
                            assert_eq!(r.id, "cmd-r23-remove");
                            assert!(r.error.is_empty(), "删除回执应成功：{}", r.error);
                        }
                        FrpMessage::CloseProxy(cp) => {
                            if let Some(tx) = closed_tx.take() {
                                let _ = tx.send(cp.proxy_name);
                            }
                            break;
                        }
                        other => panic!("意外消息 {}", other.name()),
                    },
                    ConnEvent::NLink(f) if f.kind == FrameKind::ResumeCommit => {
                        let names = f
                            .tlvs
                            .get_str(TAG_DETAIL)
                            .unwrap_or_default()
                            .lines()
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(str::to_string)
                            .collect::<Vec<_>>();
                        if let Some(tx) = commit_tx.take() {
                            let _ = tx.send(names);
                        }
                        conn.send_msg(&FrpMessage::ServerCmd(ServerCmd {
                            id: "cmd-r23-remove".into(),
                            op: CMD_REMOVE_PROXY.into(),
                            proxy_name: "target".into(),
                            ..Default::default()
                        }))
                        .await
                        .expect("下发删除");
                    }
                    ConnEvent::NLink(_) => {}
                    ConnEvent::Closed => break,
                }
            }
        });

        let target = ProxyConfig {
            name: "target".into(),
            proxy_type: "tcp".into(),
            local_addr: "127.0.0.1:1".into(),
            remote_port: 7000,
            ..Default::default()
        };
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
        cfg.proxies.push(target.clone());
        let cfg = Arc::new(cfg);

        let health = health::Monitor::detached();
        let store = Arc::new(store::Store::from_config(&cfg).expect("store"));
        // 动态来源：后面的面板 remove_proxy 才能删掉它。
        let proxies = registry::ProxyTable::default();
        proxies.load_dynamic([target]);
        let proxies_for_assert = proxies.clone();
        let (session_tx, _session_rx) =
            tokio::sync::watch::channel::<Option<Arc<ClientSession>>>(None);
        let session = tokio::spawn(run_session(SessionDeps {
            cfg: cfg.clone(),
            session_tx,
            health,
            logged_in_once: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            token_source: None,
            store,
            proxies,
            hub: None,
            previous_run_id: Arc::new(std::sync::Mutex::new(None)),
            register_timeouts: RegisterTimeouts::default(),
        }));

        let names = tokio::time::timeout(TEST_WAIT, &mut commit_rx)
            .await
            .expect("改名回执未结算导致 ResumeCommit 超时")
            .expect("假服务端通道关闭");
        assert_eq!(
            names,
            vec!["alice.renamed".to_string()],
            "ResumeCommit 必须报服务端实际持有的插件改写名，而不是本地原名"
        );
        let closed = tokio::time::timeout(TEST_WAIT, &mut closed_rx)
            .await
            .expect("面板删除后应按线上别名发 CloseProxy")
            .expect("假服务端未看到 CloseProxy");
        assert_eq!(
            closed, "alice.renamed",
            "被插件改名的代理必须用服务端确认的线上名注销"
        );
        assert_eq!(
            proxies_for_assert.wire_name("target", "alice"),
            "alice.target",
            "删除并清理别名后回到默认名"
        );

        session.abort();
        let _ = session.await;
        let _ = tokio::time::timeout(TEST_WAIT, server).await;
    }

    /// Round 24 Finding 2：健康恢复重注册的回执到达前健康再次翻转时，
    /// `CloseProxy` 必须仍用上一次 `NewProxyResp` 确认的插件改写名。
    ///
    /// 旧实现在健康 `CloseProxy` 之后与重发 `NewProxy` 之前都清掉
    /// `wire_alias`。`healthy→unhealthy→healthy→unhealthy`（最后一步在回执前）
    /// 时最后一条 `CloseProxy` 退回 `alice.target`，服务端上插件改写的
    /// `alice.renamed` 注册关不掉。别名要保留到 `handle_new_proxy_resp_for`
    /// 处理回执时才按回显更新 / 清除。
    #[tokio::test]
    async fn round24_close_after_health_reregister_uses_old_wire_alias() {
        let cfg = ClientConfig {
            user: "alice".into(),
            ..Default::default()
        };
        let target = ProxyConfig {
            name: "target".into(),
            proxy_type: "tcp".into(),
            local_addr: "127.0.0.1:1".into(),
            remote_port: 7000,
            health_check_type: "tcp".into(),
            health_check_interval_s: 1,
            health_check_timeout_s: 1,
            health_check_max_failed: 1,
            ..Default::default()
        };
        let proxies = registry::ProxyTable::default();
        proxies.load_dynamic([target]);
        proxies.set_wire_alias("target", "alice.renamed");
        let health = health::Monitor::detached();
        let mut last_health = health::HealthSnapshot::new();
        last_health.insert("target".into(), true);
        let mut attempts = ProxyAttempts::default();
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let mut conn = FrpConn::new(Box::pin(client_io), WireVersion::V1);
        let mut peer = FrpConn::new(Box::pin(server_io), WireVersion::V1);

        async fn expect_close(peer: &mut FrpConn, expected: &str) {
            let msg = tokio::time::timeout(Duration::from_secs(5), peer.recv_msg())
                .await
                .unwrap_or_else(|_| panic!("等 CloseProxy({expected}) 超时"))
                .expect("读 CloseProxy");
            match msg {
                Some(FrpMessage::CloseProxy(cp)) => assert_eq!(
                    cp.proxy_name, expected,
                    "健康关闭必须用服务端确认过的线上名"
                ),
                other => panic!("期望 CloseProxy({expected})，实际：{other:?}"),
            }
        }
        async fn expect_new_proxy(peer: &mut FrpConn) -> String {
            let msg = tokio::time::timeout(Duration::from_secs(5), peer.recv_msg())
                .await
                .expect("等 NewProxy 超时")
                .expect("读 NewProxy");
            match msg {
                Some(FrpMessage::NewProxy(np)) => {
                    assert_eq!(
                        np.proxy_name, "alice.target",
                        "重注册请求本身仍按本地原名加前缀"
                    );
                    np.request_id
                }
                other => panic!("期望 NewProxy，实际：{other:?}"),
            }
        }

        // 1) healthy → unhealthy：按别名 CloseProxy，别名保留到下一次回执。
        let mut next = last_health.clone();
        next.insert("target".into(), false);
        let (reg, close) = apply_health_changes(
            &mut conn,
            &proxies,
            &cfg,
            None,
            &mut last_health,
            next,
            &mut attempts,
        )
        .await
        .expect("健康关闭");
        assert!(reg.is_empty());
        assert_eq!(close, vec!["target".to_string()]);
        expect_close(&mut peer, "alice.renamed").await;
        assert_eq!(
            proxies.wire_name("target", "alice"),
            "alice.renamed",
            "CloseProxy 后别名不能提前清掉"
        );

        // 2) unhealthy → healthy：发 NewProxy 等回执，别名仍保留。
        let mut next = last_health.clone();
        next.insert("target".into(), true);
        let (reg, close) = apply_health_changes(
            &mut conn,
            &proxies,
            &cfg,
            None,
            &mut last_health,
            next,
            &mut attempts,
        )
        .await
        .expect("健康恢复");
        assert_eq!(reg, vec!["target".to_string()]);
        assert!(close.is_empty());
        let first_id = expect_new_proxy(&mut peer).await;
        assert!(!first_id.is_empty(), "重注册应带 request_id");
        assert_eq!(
            proxies.wire_name("target", "alice"),
            "alice.renamed",
            "NewProxyResp 到达前必须保留旧别名"
        );

        // 3) 回执到达前又转不健康（本轮 bug）：最后一条 CloseProxy 仍须用别名。
        let mut next = last_health.clone();
        next.insert("target".into(), false);
        let (reg, close) = apply_health_changes(
            &mut conn,
            &proxies,
            &cfg,
            None,
            &mut last_health,
            next,
            &mut attempts,
        )
        .await
        .expect("回执前健康再次关闭");
        assert!(reg.is_empty());
        assert_eq!(close, vec!["target".to_string()]);
        expect_close(&mut peer, "alice.renamed").await;
        assert_eq!(
            proxies.wire_name("target", "alice"),
            "alice.renamed",
            "回执到达前再次翻转必须仍用旧别名"
        );

        // 4) 再恢复并收到改名为 renamed2 的成功回执：别名随之更新。
        let mut next = last_health.clone();
        next.insert("target".into(), true);
        apply_health_changes(
            &mut conn,
            &proxies,
            &cfg,
            None,
            &mut last_health,
            next,
            &mut attempts,
        )
        .await
        .expect("再次恢复");
        let _ = expect_new_proxy(&mut peer).await;
        let renamed = NewProxyResp {
            proxy_name: "alice.renamed2".into(),
            remote_addr: "127.0.0.1:7000".into(),
            ..Default::default()
        };
        let kept = handle_new_proxy_resp_for(
            "target",
            Some("alice.renamed2"),
            &renamed,
            &cfg,
            &proxies,
            &health,
            None,
            &mut conn,
        )
        .await
        .expect("处理改名成功回执");
        assert!(kept, "成功回执且本地仍在，应视为已注册");
        assert_eq!(
            proxies.wire_name("target", "alice"),
            "alice.renamed2",
            "新回执的改名要更新旧别名"
        );

        // 5) 再翻转：CloseProxy 用新别名。
        let mut next = last_health.clone();
        next.insert("target".into(), false);
        apply_health_changes(
            &mut conn,
            &proxies,
            &cfg,
            None,
            &mut last_health,
            next,
            &mut attempts,
        )
        .await
        .expect("按新别名关闭");
        expect_close(&mut peer, "alice.renamed2").await;

        // 6) 恢复后收到未改名的成功回执：旧别名必须清掉，回到默认线上名。
        let mut next = last_health.clone();
        next.insert("target".into(), true);
        apply_health_changes(
            &mut conn,
            &proxies,
            &cfg,
            None,
            &mut last_health,
            next,
            &mut attempts,
        )
        .await
        .expect("恢复等未改名回执");
        let _ = expect_new_proxy(&mut peer).await;
        let plain = NewProxyResp {
            proxy_name: "alice.target".into(),
            remote_addr: "127.0.0.1:7000".into(),
            ..Default::default()
        };
        let kept = handle_new_proxy_resp_for(
            "target",
            Some("alice.target"),
            &plain,
            &cfg,
            &proxies,
            &health,
            None,
            &mut conn,
        )
        .await
        .expect("处理未改名成功回执");
        assert!(kept);
        assert_eq!(
            proxies.wire_name("target", "alice"),
            "alice.target",
            "未改名的成功回执要清掉旧别名"
        );
        let mut next = last_health.clone();
        next.insert("target".into(), false);
        apply_health_changes(
            &mut conn,
            &proxies,
            &cfg,
            None,
            &mut last_health,
            next,
            &mut attempts,
        )
        .await
        .expect("清别名后关闭");
        expect_close(&mut peer, "alice.target").await;

        // 7) 失败回执也要清别名：下一次翻转不能再按旧改写名乱关。
        proxies.set_wire_alias("target", "alice.renamed3");
        let mut next = last_health.clone();
        next.insert("target".into(), true);
        apply_health_changes(
            &mut conn,
            &proxies,
            &cfg,
            None,
            &mut last_health,
            next,
            &mut attempts,
        )
        .await
        .expect("恢复等失败回执");
        let _ = expect_new_proxy(&mut peer).await;
        let failed = NewProxyResp {
            proxy_name: "alice.target".into(),
            error: "port busy".into(),
            ..Default::default()
        };
        let kept = handle_new_proxy_resp_for(
            "target",
            Some("alice.target"),
            &failed,
            &cfg,
            &proxies,
            &health,
            None,
            &mut conn,
        )
        .await
        .expect("处理失败回执");
        assert!(!kept, "失败回执不算已注册");
        assert_eq!(
            proxies.wire_name("target", "alice"),
            "alice.target",
            "失败回执要清掉旧别名"
        );
    }

    /// 官方 `handlePong`：Pong 带非空 `error` 时关闭控制会话并交给外层重连。
    /// 旧实现只打 warn 并刷新 `last_pong`，于是服务端明确拒绝心跳后仍继续用
    /// 这条会话。这里让假服务端回一条带错误 Pong 后保持连接，断言客户端主动
    /// 结束 `run_session` 并关闭连接（而不是等服务端踢掉或超时）。
    #[tokio::test]
    #[allow(clippy::field_reassign_with_default)]
    async fn pong_error_ends_session_so_main_can_reconnect() {
        use nfrp_common::frp::conn::ConnEvent;
        use nfrp_common::frp::msg::Pong;

        crate::tests::install_test_nlink();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let mut conn = accept_control_with_nlink(&listener, "run-pong-error", false, &[]).await;
            let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
            loop {
                let ev = match tokio::time::timeout_at(deadline, conn.recv_event()).await {
                    Ok(Ok(ev)) => ev,
                    _ => return false,
                };
                match ev {
                    ConnEvent::Msg(m) => {
                        if matches!(*m, FrpMessage::Ping(_)) {
                            conn.send_msg(&FrpMessage::Pong(Pong {
                                error: "invalid ping".into(),
                            }))
                            .await
                            .expect("发送带错误的 Pong 失败");
                            let closed =
                                tokio::time::timeout(Duration::from_secs(5), conn.recv_event())
                                    .await;
                            return matches!(closed, Ok(Ok(ConnEvent::Closed)) | Ok(Err(_)));
                        }
                    }
                    ConnEvent::NLink(_) => {}
                    ConnEvent::Closed => return false,
                }
            }
        });

        let mut cfg = ClientConfig::default();
        cfg.server_addr = "127.0.0.1".into();
        cfg.server_port = i64::from(port);
        cfg.tls_enable = false;
        cfg.tcp_mux = false;
        cfg.pool_count = 0;
        cfg.heartbeat_interval = 1;
        cfg.heartbeat_timeout = 60;
        cfg.nlink.enable = true;
        cfg.nlink.resume = false;
        let cfg = Arc::new(cfg);

        let health = health::Monitor::detached();
        let store = Arc::new(store::Store::from_config(&cfg).expect("store"));
        let proxies = registry::ProxyTable::default();
        let (session_tx, _session_rx) =
            tokio::sync::watch::channel::<Option<Arc<ClientSession>>>(None);
        let session = tokio::spawn(run_session(SessionDeps {
            cfg: cfg.clone(),
            session_tx,
            health,
            logged_in_once: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            token_source: None,
            store,
            proxies,
            hub: None,
            previous_run_id: Arc::new(std::sync::Mutex::new(None)),
            register_timeouts: RegisterTimeouts::default(),
        }));

        let result = tokio::time::timeout(TEST_WAIT, session)
            .await
            .expect("Pong 带错误后 run_session 未结束：会话没有触发重连")
            .expect("session 任务不应 panic");
        let err = result.expect_err("非空 Pong error 必须结束控制会话");
        let text = format!("{err:#}");
        assert!(
            text.contains("Pong") && text.contains("invalid ping"),
            "错误应保留服务端给出的原因：{text}"
        );

        assert!(
            tokio::time::timeout(Duration::from_secs(5), server)
                .await
                .expect("假服务端任务收尾超时")
                .expect("假服务端任务不应 panic"),
            "客户端应在 Pong 错误后主动关闭控制连接（供外层重连）"
        );
    }

    /// 官方 frpc 展示口径：tcp/udp 的 wire `remote_addr` 是 `:<port>`，展示时
    /// 拼 `serverAddr`；vhost 与 visitor 原样；旧 NFRP 服务端的 `host:port` /
    /// `host:port/udp` 不再重复拼 host。
    #[test]
    fn display_remote_addr_matches_official_frpc_display() {
        assert_eq!(
            display_remote_addr("127.0.0.1", "tcp", ":44593"),
            "127.0.0.1:44593"
        );
        assert_eq!(
            display_remote_addr("127.0.0.1", "udp", ":44593"),
            "127.0.0.1:44593"
        );
        assert_eq!(
            display_remote_addr("127.0.0.1", "http", "a.test:8080"),
            "a.test:8080"
        );
        assert_eq!(display_remote_addr("127.0.0.1", "http", "a.test"), "a.test");
        assert_eq!(
            display_remote_addr("127.0.0.1", "https", "a.test"),
            "a.test"
        );
        assert_eq!(
            display_remote_addr("127.0.0.1", "tcpmux", "a.test:8080"),
            "a.test:8080"
        );
        assert_eq!(display_remote_addr("127.0.0.1", "stcp", ""), "");
        assert_eq!(
            display_remote_addr("127.0.0.1", "tcp", "127.0.0.1:44593"),
            "127.0.0.1:44593"
        );
        assert_eq!(
            display_remote_addr("127.0.0.1", "udp", "127.0.0.1:44593/udp"),
            "127.0.0.1:44593/udp"
        );
    }

    /// NLink 自动回退的判据：服务端明确 `LoginRejected`（token/插件/满员）
    /// 时不再重复标准登录，也不把瞬时错误标记成“对端不支持”。
    #[test]
    fn nlink_回退判据_明确登录拒绝与瞬时错误分开() {
        let rejected = anyhow::Error::new(conn::LoginRejected {
            message: "token mismatch".into(),
        });
        assert!(is_login_rejected_error(&rejected));
        assert!(is_login_rejected_error(&rejected.context("登录失败")));

        let transient = anyhow!("服务端在 LoginResp 之前断开连接");
        assert!(!is_login_rejected_error(&transient));
        let timeout = anyhow!("等待登录应答超时（10 秒）：服务端未回 LoginResp");
        assert!(!is_login_rejected_error(&timeout));
    }
}
