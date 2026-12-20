//! 控制连接状态机。
//!
//! 职责：`handle_control` 的事件循环（NLink 扩展帧、`NewProxy` / `Ping` /
//! `CloseProxy` / NatHole* / 命令回执、请求工作连接、心跳与踢出），以及
//! 续传复用判据 `proxy_signature` 与按名回收 `close_proxy_by_name`。
//!
//! 锁顺序契约：registry → client state → pool。`registry.security()` /
//! `registry.plugins()` / `registry.nlink()` 只取短锁快照后释放；
//! `ClientState` 内部锁只在注册 / 关闭代理时短暂持有；`VhostTable` 锁在
//! `ClientState` 锁之外获取，从不反向。`proxy_signature` 纯计算，不加锁。
//!
//! 不变量：`ClientState` 由本模块创建并唯一写入（受 `ClientGuard` 保护），
//! 工作连接 / 面板只读；`allow_resume` 只在 `Ping` 校验失败等主动断开时置 false。

use std::{
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::Result;
use frpx_common::{
    auth::oidc::PendingSubjectBinding,
    config::ServerConfig,
    frp::{
        conn::{FrpConn, CONN_WRITE_TIMEOUT},
        msg::{self, FrpMessage, Login, NewProxy, NewProxyResp, Pong, ServerCmd},
    },
    util,
};
use tracing::{debug, info, warn};

use crate::{
    pool::{ClientState, CtrlCmd, RegisteredWire},
    registry::{ClientGuard, Registry},
};

use super::conn::SessionLoginGate;
#[cfg(test)]
use super::register::register_proxy;
use super::register::{
    close_proxy_by_name, effective_auto_ports, is_resource_conflict,
    register_proxy_with_resume_port, udp_port_from_remote_addr,
};

/// 控制循环里等待回执的管理命令。
enum PendingServerCmd {
    /// 普通管理命令：只等客户端回执，结果原样交还调用方。
    Ack {
        ack: tokio::sync::oneshot::Sender<Result<Option<String>, String>>,
    },
    /// 面板 `add_proxy`：客户端确认后由控制循环自己执行服务端注册。
    ///
    /// 这样面板替换和同一条控制连接上的 `NewProxy` 严格串行：已缓冲的旧
    /// `NewProxy` 要么先被处理（随后被新注册替换掉），要么在替换成功后才
    /// 到达（被 [`AdminGrant`] 识别为过期请求）。
    Add {
        ack: tokio::sync::oneshot::Sender<Result<Option<String>, String>>,
        wire: Box<NewProxy>,
        local_name: String,
        /// 控制循环给每次面板新增分配的单调序号（只在本次控制连接内有效）。
        /// 回滚时据此判断它是不是"较旧那次失败新增"的回滚。
        epoch: u64,
    },
    /// `add_proxy` 注册失败后的回滚命令：等客户端回执后把预先准备的错误
    /// 交还面板；回执时再幂等清一次同名注册，堵住回滚等待期间才落地的
    /// 旧 `NewProxy`。
    AddRollback {
        ack: tokio::sync::oneshot::Sender<Result<Option<String>, String>>,
        error: String,
        wire_name: String,
        /// 失败的那次新增命令 id（回滚命令的 `rollback_of` 就是它）。
        failed_add_id: String,
        /// 失败那次新增的单调序号：只有序号更大的成功新增才算"更新"。
        failed_epoch: u64,
        /// 旧配置是否已在服务端恢复（或原本就仍完好）。为真时回滚回执不能
        /// 再按名关闭旧注册；为假时才做"兜底清同名旧在途注册"。
        restored_old: bool,
    },
}

impl PendingServerCmd {
    /// 面板等待回执的 oneshot 是否已经没人接收（超时 / 调用方被取消）。
    fn ack_closed(&self) -> bool {
        match self {
            PendingServerCmd::Ack { ack }
            | PendingServerCmd::Add { ack, .. }
            | PendingServerCmd::AddRollback { ack, .. } => ack.is_closed(),
        }
    }
}

/// 面板成功替换后记住的新配置，用于识别替换**之后**才迟到的旧 `NewProxy`。
struct AdminGrant {
    /// 对应的面板新增命令 id。
    add_id: String,
    /// 面板新增的单调序号（用于区分同名并发 / 重叠的新增代次）。
    epoch: u64,
    signature: String,
    remote_addr: String,
    /// 写入时刻，用于 TTL 清理。
    granted_at: Instant,
}

/// `admin_grants` 的存活时间：替换前遗留的旧 `NewProxy` 只会迟到几秒，
/// 没有必要在整条长连接里一直留着。
const ADMIN_GRANT_TTL: Duration = Duration::from_secs(300);
/// `admin_grants` 的条目上限（LRU 近似：超限时淘汰最旧写入的条目）。
const ADMIN_GRANT_MAX: usize = 512;

/// 控制连接上的单次回复写统一受 `CONN_WRITE_TIMEOUT` 约束。
///
/// 覆盖两条路径：
/// * 登录后的控制循环回复（`Pong` / `NewProxyResp` / `ReqWorkConn` /
///   `ServerCmd` / 令牌刷新帧）；
/// * `handle_control` 在 `registry.insert` 之前发送的 NLink 续传 / 身份帧
///   与 `max_clients` 拒绝帧（登录前回复）。
///
/// 对端不读时，单次写最多阻塞 `CONN_WRITE_TIMEOUT`，随后返回错误让控制循环
/// 走正常的暂停 / 清理路径，而不是永久停在 `write_all` 上占住任务与连接。
async fn send_control_msg(conn: &mut FrpConn, msg: &FrpMessage) -> Result<()> {
    conn.send_msg_with_timeout(msg, CONN_WRITE_TIMEOUT).await
}

/// [`send_control_msg`] 的 NLink 扩展帧版本。
async fn send_control_nlink(conn: &mut FrpConn, frame: &frpx_common::nlink::Frame) -> Result<()> {
    conn.send_nlink_with_timeout(frame, CONN_WRITE_TIMEOUT)
        .await
}

fn prune_admin_grants(grants: &mut std::collections::HashMap<String, AdminGrant>, now: Instant) {
    grants.retain(|_, g| now.saturating_duration_since(g.granted_at) < ADMIN_GRANT_TTL);
}

/// 写入一条 grant，并顺手做 TTL + 条目上限清理，防止长连接上无限增长。
fn insert_admin_grant(
    grants: &mut std::collections::HashMap<String, AdminGrant>,
    name: String,
    grant: AdminGrant,
) {
    prune_admin_grants(grants, grant.granted_at);
    if grants.len() >= ADMIN_GRANT_MAX {
        let mut by_age: Vec<(String, Instant)> = grants
            .iter()
            .map(|(k, g)| (k.clone(), g.granted_at))
            .collect();
        by_age.sort_by_key(|(_, at)| *at);
        let remove = grants.len() + 1 - ADMIN_GRANT_MAX;
        for (k, _) in by_age.into_iter().take(remove) {
            grants.remove(&k);
        }
    }
    grants.insert(name, grant);
}

/// 同名是不是已经有一条比 `failed_epoch` 更新的**成功**新增。
fn admin_grant_is_newer(
    grants: &std::collections::HashMap<String, AdminGrant>,
    wire_name: &str,
    failed_epoch: u64,
) -> bool {
    grants
        .get(wire_name)
        .is_some_and(|g| g.epoch > failed_epoch)
}

/// 解析客户端回报的 `ServerCmdResp.previous_proxy`（仅在服务端没有
/// `registered_wires` 快照时作为兜底）。
///
/// Round 19 起，客户端为把回执塞进帧上限可能省掉 `previous_proxy.proxy_name`
/// （名字由服务端用正在等待的 `add_proxy` 的线上名回填）；旧客户端仍会带
/// 完整名字。带了名字时必须与本次面板新增的线上名一致，避免拿别条代理的
/// 旧配置来恢复。
fn parse_previous_proxy(
    raw: Option<&serde_json::Value>,
    wire_name: &str,
    user: &str,
    add_id: &str,
) -> Option<NewProxy> {
    let raw = raw?;
    match serde_json::from_value::<NewProxy>(raw.clone()) {
        Ok(mut p) => {
            p.proxy_name = if p.proxy_name.is_empty() {
                wire_name.to_string()
            } else {
                util::canonical_wire_name(user, &p.proxy_name)
            };
            if p.proxy_name != wire_name {
                warn!(
                    add_id = %add_id,
                    expected = %wire_name,
                    got = %p.proxy_name,
                    "ServerCmdResp.previous_proxy 的 proxy_name 与本次新增不一致，忽略"
                );
                return None;
            }
            Some(p)
        }
        Err(e) => {
            warn!(
                add_id = %add_id,
                "ServerCmdResp.previous_proxy 无法解析为 NewProxy：{e:#}"
            );
            None
        }
    }
}

/// 当前控制连接上单条非 UDP 消息体（JSON）可承载的字节上限。
///
/// v2 帧载荷 = 2 字节类型号 + JSON，上限 `MAX_FRAME_PAYLOAD`（65,536）；
/// v1 的消息体上限由协商决定（默认 10,240，`udp_large` 66,060）。
fn control_message_body_limit(conn: &FrpConn) -> usize {
    match conn.version() {
        frpx_common::frp::WireVersion::V2 => frpx_common::frp::wire::MAX_FRAME_PAYLOAD - 2,
        frpx_common::frp::WireVersion::V1 => conn.v1_max_msg_len().max(0) as usize,
    }
}

fn new_proxy_resp_fits(resp: &NewProxyResp, limit: usize) -> bool {
    serde_json::to_vec(resp).is_ok_and(|body| body.len() <= limit)
}

/// 在不改 `resp` 其它字段的前提下，`limit` 内能放下的 `error` 最长前缀的
/// 字节边界；`None` 表示连空 `error` 都放不下。
fn max_error_prefix_fitting(resp: &NewProxyResp, error: &str, limit: usize) -> Option<usize> {
    let mut probe = resp.clone();
    probe.error.clear();
    if !new_proxy_resp_fits(&probe, limit) {
        return None;
    }
    // 只在字符边界上二分，避免把多字节 UTF-8 截成非法字节。
    let mut bounds: Vec<usize> = error.char_indices().map(|(i, _)| i).collect();
    bounds.push(error.len());
    let (mut lo, mut hi) = (0usize, bounds.len() - 1);
    let mut best = None;
    while lo <= hi {
        let mid = lo + (hi - lo) / 2;
        probe.error = error[..bounds[mid]].to_string();
        if new_proxy_resp_fits(&probe, limit) {
            best = Some(bounds[mid]);
            lo = mid + 1;
        } else if mid == 0 {
            break;
        } else {
            hi = mid - 1;
        }
    }
    best
}

/// 把 `NewProxyResp` 收缩进当前线协议的帧上限。
///
/// Round 20：近帧上限的长名被拒时，`error` 里重复一份完整名字 + `proxy_name`
/// 一份就会超过 v2 的 65,536 / v1 `udp_large` 66,060；v2 的 `send_msg` 直接
/// 报错让控制循环退出，v1 则写到对端后由对端判超限断开 —— 客户端于是每 5 秒
/// 重连一次，形成无限循环。
///
/// 收缩顺序按客户端最需要的语义排：
/// 1. 成功回执（`error` 为空）先省掉只用于展示的 `remote_addr`；
/// 2. 失败回执优先保留 `proxy_name`（客户端按它匹配在途 `NewProxy` 尝试），
///    只截断 `error`（error 非空才能被当成失败）；
/// 3. 只有 `proxy_name` 占满整帧、放不下任何非空 error 时才省掉它，此时保留
///    完整的 error（error 为空会被客户端误当成成功，绝不能截成空串）。
///
/// 正常大小的回执原样返回，不产生额外拷贝。
fn fit_new_proxy_resp(mut resp: NewProxyResp, limit: usize) -> NewProxyResp {
    if new_proxy_resp_fits(&resp, limit) {
        return resp;
    }
    if resp.error.is_empty() && !resp.remote_addr.is_empty() {
        resp.remote_addr.clear();
        if new_proxy_resp_fits(&resp, limit) {
            return resp;
        }
    }
    let full_error = std::mem::take(&mut resp.error);
    let had_error = !full_error.is_empty();
    // 失败回执的 error 必须保持非空：空的 error 会被客户端当成"注册成功"。
    // 若名字 + 非空 error 一个字节都放不下（名字几乎占满整帧），走下面的
    // "省掉 proxy_name、保留 error" 分支，而不是把 error 截成空串。
    if let Some(end) = max_error_prefix_fitting(&resp, &full_error, limit) {
        if !had_error || end > 0 {
            resp.error = full_error[..end].to_string();
            return resp;
        }
    }
    // `proxy_name` 本身放不下（或放不下非空 error）：省掉名字，优先保留对人
    // 最有用的 error。
    resp.proxy_name.clear();
    if let Some(end) = max_error_prefix_fitting(&resp, &full_error, limit) {
        if !had_error || end > 0 {
            resp.error = full_error[..end].to_string();
            return resp;
        }
    }
    // request_id 只是可选的关联优化：连缩短后的 error 都放不下时先丢掉它，
    // 让回执仍能保持非空 error 的“失败”语义（客户端退回按名字 / FIFO 结算）。
    resp.request_id.clear();
    if let Some(end) = max_error_prefix_fitting(&resp, &full_error, limit) {
        if !had_error || end > 0 {
            resp.error = full_error[..end].to_string();
            return resp;
        }
    }
    // 极端兜底：连非空 error 都放不下时，至少保证帧不超限且语义仍是失败。
    resp.error = "error".to_string();
    if !new_proxy_resp_fits(&resp, limit) {
        resp.error.clear();
    }
    resp
}

/// 回给客户端的 `NewProxy` 拒绝 / 失败文案：**不重复完整长名**。
///
/// 官方 summary 是 `new proxy [<name>] error`；`detailed_errors_to_client = true`
/// 时 detail 里也常带完整代理名（如 `allowVisitors = false` 的拒绝）。60 KB 的
/// 名字再与 `NewProxyResp.proxy_name` 相加会把回包撑到 ~120 KB。这里用短名
/// 生成 summary，并把 detail 中出现的完整名替换成短名；短名逐字不变，因此
/// 普通代理的文案与官方 / 旧版完全一致。
fn new_proxy_error_to_client(cfg: &ServerConfig, name: &str, detail: &str) -> String {
    let shown = frpx_common::security::error_display_name(name);
    let summary = format!("new proxy [{shown}] error");
    if shown == name {
        cfg.error_to_client(&summary, detail)
    } else {
        let detail = detail.replace(name, &shown);
        cfg.error_to_client(&summary, &detail)
    }
}

/// 把 `ServerCmd` 收缩进当前控制连接的消息体上限；放不下返回 `None`。
///
/// `add_proxy` 的外层 `proxy_name` 与 `proxy.name` 重复（32.6 KB 名字时
/// 2×32.6 KB + 开销 > v2 65,536 / v1 `udp_large` 66,060）。先省它，再省仅用于
/// 展示的 `reason`；`proxy` / `rollback_of` 等是命令语义本身，不能悄悄裁剪。
/// 调用方对 `None` 必须回给面板一个明确错误，而不是写出超限帧或断开控制连接。
fn fit_server_cmd(mut cmd: ServerCmd, limit: usize) -> Option<ServerCmd> {
    let fits = |c: &ServerCmd| serde_json::to_vec(c).is_ok_and(|body| body.len() <= limit);
    if fits(&cmd) {
        return Some(cmd);
    }
    if cmd.op == msg::CMD_ADD_PROXY && !cmd.proxy_name.is_empty() {
        cmd.proxy_name.clear();
        if fits(&cmd) {
            return Some(cmd);
        }
    }
    if !cmd.reason.is_empty() {
        cmd.reason.clear();
        if fits(&cmd) {
            return Some(cmd);
        }
    }
    None
}

// ---------------------------------------------------------------------------
// 控制连接
// ---------------------------------------------------------------------------

// 测试 / 直接调用方仍走这个兼容入口；生产路径（conn.rs）走 `handle_control_with_gate`。
#[allow(clippy::too_many_arguments, dead_code)]
pub(super) async fn handle_control(
    conn: FrpConn,
    login: Login,
    run_id: String,
    udp_binary: bool,
    caps: frpx_common::frp::msg::FrpxCaps,
    wire_version: frpx_common::frp::WireVersion,
    peer: SocketAddr,
    role: frpx_common::security::Role,
    cfg: Arc<ServerConfig>,
    registry: Arc<Registry>,
    oidc_binding: Option<PendingSubjectBinding>,
) -> Result<()> {
    handle_control_with_gate(
        conn,
        login,
        run_id,
        udp_binary,
        caps,
        wire_version,
        peer,
        role,
        cfg,
        registry,
        oidc_binding,
        None,
    )
    .await
}

/// [`handle_control`] + `session_gate`：在 `Registry::insert` / 续传 `reattach`
/// 成功之后调用 [`SessionLoginGate::note_admitted`]，让登录前闸门只在真正接纳
/// 之后 commit（Round 28；登记前失败由调用方回滚 provisional）。
#[allow(clippy::too_many_arguments)]
pub(super) async fn handle_control_with_gate(
    mut conn: FrpConn,
    login: Login,
    run_id: String,
    udp_binary: bool,
    caps: frpx_common::frp::msg::FrpxCaps,
    wire_version: frpx_common::frp::WireVersion,
    peer: SocketAddr,
    role: frpx_common::security::Role,
    cfg: Arc<ServerConfig>,
    registry: Arc<Registry>,
    oidc_binding: Option<PendingSubjectBinding>,
    session_gate: Option<Arc<SessionLoginGate>>,
) -> Result<()> {
    let sec = registry.security();
    let client_id = if login.client_id.is_empty() {
        run_id.clone()
    } else {
        login.client_id.clone()
    };
    // 线上代理名 `{user}.` 命名空间用谁：官方 OIDC 客户端只按自己配置的顶层
    // `user` 拼全名（常见为空 ⇒ 无前缀），**不认** `LoginResp.user` 回显；FrpX
    // OIDC 客户端则按服务端回显的 `sub` 拼全名。服务端如果一律拿 subject 补
    // 前缀，官方 frpc 的 `StartProxy` 会在本地表里找不到 `echo`（只收到
    // `NewProxyResp.proxy_name = "subject.echo"`），表现为代理 not found、无数据。
    //
    // 识别 FrpX 客户端看 `_frpx`：真实 FrpX 客户端恒带 `work_conn_cred` 能力，
    // 官方 frpc 从不发这个未知字段。官方 OIDC 客户端用空 `wire_user` 表示
    // “原样接受客户端发来的线上名”（官方 frpc 已按自己的 user 拼好）。
    let wire_user =
        if sec.auth_method() == frpx_common::security::AuthMethod::Oidc && login.frpx.is_none() {
            String::new()
        } else {
            login.user.clone()
        };
    info!(
        client_id = %frpx_common::util::LogSafe(&client_id), %run_id, os = %login.os, arch = %login.arch,
        wire = %wire_version, "客户端登录成功"
    );

    let (req_tx, mut req_rx) = tokio::sync::mpsc::unbounded_channel::<CtrlCmd>();
    // **补上上界钳制**。
    //
    // 原先只有 `.max(5)` —— 只挡了 0（免得"0 = 立刻超时"），
    // **没有上界**。于是配置里写一个极大的值（比如 `u64::MAX` 秒）
    // 就让空闲工作连接**永不回收**：
    //
    // * 每个客户端还能预建多条代理的空闲工作连接（官方 `maxPoolCount`
    // 默认 5；FrpX 同样按官方把 0 / 缺省折成 5（effective_max_pool_count））；
    // * 客户端重连后旧连接不会被及时清掉 ⇒ `idle_work_conns` 持续累积
    //   ⇒ fd / 内存缓慢增长，且它**不是**由攻击流量触发的，
    //   运维很难把它和配置项联系起来。
    //
    // 上界取 3600 秒（1 小时）：远大于任何合理配置
    // （默认 60 秒、官方同款），但保证空闲连接**一定**会被回收。
    // 下界 5 秒维持原样（挡住 0 造成的立刻超时）。
    const IDLE_MIN: u64 = 5;
    const IDLE_MAX: u64 = 3600;
    let idle_secs = cfg.work_conn_idle_timeout.clamp(IDLE_MIN, IDLE_MAX);
    if cfg.work_conn_idle_timeout != idle_secs {
        warn!(
            configured = cfg.work_conn_idle_timeout,
            applied = idle_secs,
            "work_conn_idle_timeout 超出 [{IDLE_MIN}, {IDLE_MAX}] 秒，已钳制到 {idle_secs}"
        );
    }
    let idle_timeout = Duration::from_secs(idle_secs);
    let limits = registry.limits().clone();
    let (conn_limit, backlog_limit, proxy_limit) = limits.per_client();
    // 用户连接等配工作连接的超时（`userConnTimeout`）：官方语义是
    // "等不到工作连接就放弃这条用户连接"，默认 10 秒；配 0 折算默认
    // （官方 `EmptyOr` 口径），不会变成"无限等"。
    let user_conn_timeout = cfg.user_conn_timeout();
    let fresh_client = Arc::new(ClientState::new(
        run_id.clone(),
        client_id.clone(),
        login.user.clone(),
        req_tx.clone(),
        idle_timeout,
        user_conn_timeout,
        caps.clone(),
        udp_binary,
        wire_version,
        conn_limit,
        backlog_limit,
        // 单客户端空闲工作连接池上限（`maxPoolCount`；官方 `Complete()` 把
        // 0 / 缺省折成默认 5，与 API v2 的展示一致；与
        // `max_pending_per_client` 取更小者，见 `ClientState::new`）。
        cfg.effective_max_pool_count(),
        proxy_limit,
        // 控制连接的源 IP：工作连接的空凭证回退校验要用（见 handle_work）
        peer.ip(),
    ));
    // 角色的 `allowManage` 在这里落地：面板能不能增删这个客户端的代理。
    // 角色是在握手函数内部解析出来的，`ClientState::new` 时还拿不到，
    // 所以补写一次。未启用 RBAC 时 role 是 unrestricted（allow_manage = true），
    // 行为与老版本完全一致。
    fresh_client.set_allow_manage(role.allow_manage);
    fresh_client.set_wire_user(wire_user.clone());

    // ---- NLink v1：协商结果落地 ----
    //
    // 协商本身已经在握手阶段完成（preamble 进、LoginResp._nlink 出），
    // 这里只做三件必须已经拿到 `ClientState` 才能做的事：
    // 落能力位、发身份令牌、处理续传。
    let mut nlink_state = conn.nlink().cloned();
    let rt = registry.nlink();
    // 新登录的一次性续传令牌会在 `Registry::insert` 之前先签发并通过
    // ResumeResp 下发；提前把 NLink 状态写到 `fresh_client` 上，后续
    // `claim_resume_token_owner` 与旧会话 cleanup 才能凭 session 认出它是
    // 同一会话的新持有者（不必等 `insert` 返回后的那次写入）。
    if let Some(st) = &nlink_state {
        fresh_client.set_nlink(st.clone());
        if st.caps.contains(frpx_common::nlink::CAP_BATCH_WORK) {
            fresh_client.set_nlink_batch(frpx_common::nlink::effective_batch_work_conn(
                rt.cfg.batch_work_conn,
                st.batch_work_conn,
            ));
        }
    }

    // 断线续传：preamble 里要求了、能力也协商了，才去查续传票。
    //
    // 真正的恢复发生在这一小段：把**暂停中的同一个 `ClientState`**
    // （连同它的代理表、监听器、端口、配额）挂到新控制连接上，
    // 而不是像 0.7.0 那样只回一个 ok=1 然后一切照旧重来。
    let mut resumed_session: Option<crate::registry::SuspendedSession> = None;
    // 续传会话一旦 `reattach` 就立刻建好守卫（见下方）。放在块外是因为它
    // 要一直活到控制循环结束。
    let mut resumed_guard: Option<ClientGuard> = None;
    // 最近一次成功下发给客户端的一次性续传令牌（诊断 / 测试用；刷新丢失
    // 的兜底现在由 PendingTokens 的宽限令牌承担，见 refresh_resume_token_if_due）。
    let mut resume_token_last_issued: Option<String> = None;
    // 最近一次签发（含滚动刷新）的续传令牌代次；记到会话上供最终回收时
    // 只删自己那一代（见 Registry::cleanup_client / PendingTokens::forget_generation）。
    let mut resume_token_generation: Option<u64> = None;
    // 若因为 session id 冲突而换发了新的 connection id，这里记下旧 id，
    // 待回收同身份旧暂停会话后清掉它可能残留的待用令牌。
    let mut rerolled_session_from: Option<frpx_common::nlink::ConnectionId> = None;
    // Round 24 F1：是否允许旧客户端回传的陈旧令牌走旧式回退，以及是否要
    // 给它补发一张新令牌。
    //
    // 0.7.2–0.7.11 的客户端会无条件回传旧服务端签发的 `TAG_RESUME_TOKEN`，
    // 但它们不认识 Round 23 才新增的 `CAP_RESUME_TOKEN` 能力位。服务端升级 /
    // 重启后待用表为空，这些客户端带来的令牌必然校验失败；若继续只认
    // `consume` 成功，它们会永远卡在陈旧令牌上。只在**未协商 token 能力且
    // 该 session 没有待用令牌**时忽略陈旧令牌（仍有待用令牌时不能降级），
    // 并凭“客户端主动出示了令牌”判断它认识令牌，随后补发一张新令牌。
    let peer_token_cap = nlink_state
        .as_ref()
        .is_some_and(resume_token_required_by_peer);
    let legacy_token_heal = nlink_state.as_ref().is_some_and(|st| {
        st.caps.contains(frpx_common::nlink::CAP_RESUME)
            && !resume_token_required_by_peer(st)
            && st.resume_token.is_some()
    });
    let reissue_resume_token = peer_token_cap || legacy_token_heal;
    if let Some(mut st) = nlink_state.clone() {
        info!(
            caps = %st.caps,
            trace = %st.trace,
            session = %st.session,
            "NLink v1 协商成功"
        );
        if st.caps.contains(frpx_common::nlink::CAP_RESUME) && st.resume {
            let mut restored: Vec<String> = Vec::new();

            // 客户端在 preamble TLV 里出示的一次性令牌（0.7.1 及更早没有这个）。
            let preamble_token: Option<String> = st.resume_token.clone();

            // 第一步：校验一次性续传令牌（0.7.2 起）。
            //
            // 只靠 user + client_id + session_id 是不够的：那三个值都是**标识**
            // 而不是凭证，明文链路上的观察者抄走 preamble 就能冒充。
            // 令牌用 HMAC 绑定四项且登记在待用表里，**用一次就作废**。
            //
            // 顺序很关键：令牌校验必须**先于** take_suspended_if。反过来的话，
            // 一个带错令牌的请求已经把会话取走了，合法客户端回来时就续不上了。
            let presented = preamble_token.as_deref();
            // Round 23 F1：缺令牌不能再默认 token_ok=true。
            //
            // * 协商了 `resume-token` 子能力 ⇒ 本会话一定收到过令牌，续传
            //   必须出示（哪怕待用表恰好为空，也不降级回旧式标识校验）；
            // * 没有这一位的旧客户端 ⇒ 仅当该 session 没有待用令牌时，
            //   才允许旧式校验。存在待用令牌说明它曾被令牌保护，省略能力位
            //   不能把这次续传降级成只认 session_id + user + client_id。
            let pending_token = rt.resume_tokens.has_pending(st.session);
            let token_required = peer_token_cap || pending_token;
            let token_ok = match presented {
                Some(tok) if token_required => rt
                    .resume_tokens
                    .consume(
                        st.session,
                        tok,
                        &login.user,
                        &client_id,
                        &rt.resume_key,
                        std::time::SystemTime::now(),
                    )
                    .map_err(|e| {
                        warn!(
                            session = %st.session,
                            client_id = %frpx_common::util::LogSafe(&client_id),
                            "续传令牌校验失败：{e:#}"
                        );
                        e
                    })
                    .is_ok(),
                Some(_) => {
                    // Round 24 F1：旧客户端（未协商 `resume-token`）且该
                    // session 没有待用令牌。它手里的是旧服务端签发、升级后
                    // 已失效的陈旧令牌 —— 忽略它，按旧式会话标识校验放行。
                    // 有待用令牌时不会走这里（`token_required` 为真），所以
                    // 省略能力位 / 带任意旧令牌都不能把新式会话降级。
                    warn!(
                        session = %st.session,
                        client_id = %frpx_common::util::LogSafe(&client_id),
                        "旧客户端回传的续传令牌已无待用条目（服务端升级 / 重启后失效），忽略陈旧令牌并按旧式会话标识校验"
                    );
                    true
                }
                None if token_required => {
                    warn!(
                        session = %st.session,
                        client_id = %frpx_common::util::LogSafe(&client_id),
                        token_cap = peer_token_cap,
                        pending_token,
                        "续传请求缺少一次性令牌，拒绝续传（不能省略令牌降级为旧式会话标识校验）"
                    );
                    false
                }
                None => {
                    // 真正的旧客户端（未协商 resume-token 且该 session 从未
                    // 签发过令牌）。保留旧式会话标识校验，明确记一条 warn。
                    warn!(
                        session = %st.session,
                        client_id = %frpx_common::util::LogSafe(&client_id),
                        "续传请求没有携带一次性令牌（旧客户端未协商 resume-token 且无待用令牌），按旧式会话标识校验"
                    );
                    true
                }
            };

            // 注意顺序：**先校验身份再取走**。身份不符时条目原样留在表里，
            // 真正的客户端回来仍然能续上；否则任何人都能用同一个 session id
            // 把别人的暂停会话"取走并回收"，等于一个 DoS。
            if token_ok {
                if let Some(sess) = registry.take_suspended_if(st.session, &login.user, &client_id)
                {
                    // 传输参数（wire / caps / UDP 编码）必须与暂停前一致：
                    // 换了这些还复用旧监听器，后续工作连接会按错误的协议解析。
                    let same_transport = sess.client.wire_version() == wire_version
                        && sess.client.udp_codec_is_binary() == udp_binary
                        && sess.client.caps() == caps;
                    if same_transport && !sess.client.is_stopped() {
                        // 到这里才消费元数据票（它只是可观测性 / 日志用的副本）。
                        let _ = rt.resume.take(st.session);
                        restored = sess.client.proxy_names();
                        // 新 run_id 必须落到 ClientState 上：工作连接查找、
                        // 面板踢出、审计都靠它。
                        sess.client
                            .rebind_control(&run_id, req_tx.clone(), peer.ip());
                        // 续传也可能来自升级/换配置后的客户端：线上名前缀口径以
                        // 本次登录为准（FrpX 客户端仍为 subject；官方为原样接受）。
                        sess.client.set_wire_user(wire_user.clone());
                        registry.reattach(sess.client.clone());
                        // 已经挂回在线表：**立刻**装好 ClientGuard。
                        //
                        // 后面还有 ResumeResp / Identity 等 `send_nlink` 可能失败
                        // （比如回执里的代理名列表超过单帧上限、连接突然断开）。
                        // 若等到函数末尾才建 guard，提前返回时 registry 里会留下
                        // 一个没人回收的 ClientState，而名额（`sess.slot`）又随
                        // 局部变量一起 drop —— 在线表有它、配额却不占，后续所有
                        // 清理（端口 / vhost / visitor）也全部漏掉。守卫先建好 ⇒
                        // 任何提前返回都由 Drop 按 owner 身份清理。
                        resumed_guard = Some(ClientGuard::new_with_owner(
                            registry.clone(),
                            run_id.clone(),
                            sess.client.clone(),
                        ));
                        info!(
                            session = %st.session,
                            restored = restored.len(),
                            "断线续传命中：沿用上次的代理与监听端口"
                        );
                        resumed_session = Some(sess);
                    } else {
                        // 传输参数不符（例如客户端换了 wire 版本）：把会话放回，
                        // 既不复用也不销毁 —— 监听器继续等下一次合法续传。
                        warn!(
                            session = %st.session,
                            "续传会话的传输参数与暂停前不一致，保留旧会话并拒绝本次复用"
                        );
                        registry.suspend(st.session, sess);
                    }
                }
            }
            // Round 23 F2：续传没命中时，本次连接会按全新会话登记。若客户端
            // 带来的 session id 仍被别的在线 / 暂停会话、待用令牌或预登记
            // 归属占用，就不能把新令牌绑到这个 id 上 —— 否则任何拿到
            // victim 的 session_id + user + client_id 且能通过登录认证的人，
            // 都能替在线 victim 签出一张令牌，等它断线后 hijack 其监听器。
            // 换一个随机 session id，并通过 ResumeResp 的 TAG_SESSION 告知
            // 客户端（新客户端会据此更新下一次 preamble）。
            if resumed_session.is_none() {
                if let Some(old_session) =
                    reroll_conflicting_resume_session(&registry, &mut conn, &mut st, &fresh_client)
                {
                    rerolled_session_from = Some(old_session);
                }
            }
            let mut resp =
                frpx_common::nlink::Frame::new(frpx_common::nlink::FrameKind::ResumeResp).with(
                    frpx_common::nlink::frame::TAG_OK,
                    vec![u8::from(resumed_session.is_some())],
                );
            if reissue_resume_token || rerolled_session_from.is_some() {
                // 告知客户端服务端实际绑定的 session id。未换发时与 preamble
                // 一致（幂等）；换发后客户端必须用新 id 做下一次续传。
                resp = resp.with(
                    frpx_common::nlink::frame::TAG_SESSION,
                    st.session.as_bytes().to_vec(),
                );
            }
            // 协商了 `resume-token`（或旧客户端出示过旧令牌、已按
            // `legacy_token_heal` 补发）时，无论本次是否续传成功，都签发
            // **下一轮**用的一次性令牌。
            //
            // 续传成功 ⇒ 客户端拿新令牌，下次断线用；旧令牌已在 consume 时作废。
            // 续传失败 ⇒ 仍给一个新令牌，让客户端这次建立的会话也能在未来续传
            //            （否则第一次连上就没凭证，等于续传永远用不了）；但
            //            只在 session id 没被别的持有者占用时（或已换发新 id）
            //            才签发，见上面的 reroll。
            //
            // 令牌通过这条帧下发，因为此刻控制连接还在 —— 断了就发不出去了，
            // 所以必须"提前给"而不是"断线时给"。
            //
            // 归属必须在签发**之前**登记：新会话此刻还没 insert，旧控制循环
            // 若正好在预登记窗口刷新 / 回收，只能靠归属登记看到新会话，不会
            // 签出更晚一代或按旧代次把刚签发的令牌删掉。
            let token_owner = resumed_session
                .as_ref()
                .map(|sess| sess.client.clone())
                .unwrap_or_else(|| fresh_client.clone());
            //
            // 协商了 `resume-token` 的连接必须签发 / 登记待用令牌；未协商
            // 但出示过旧令牌的 0.7.2–0.7.11 旧客户端也补发一张，让它们从
            // 旧式标识校验回到一次性令牌（它们本来就会回传并保存令牌）。
            // 从未出示过令牌的旧客户端不签发，否则 0.7.1 这类不认令牌的
            // 客户端会被待用表里凭空多出的条目卡在后续的“缺令牌拒绝”上。
            if reissue_resume_token {
                if let Some((tok, generation)) = issue_owned_resume_token(
                    &registry,
                    st.session,
                    &login.user,
                    &client_id,
                    rt.resume_token_ttl_secs(),
                    &token_owner,
                ) {
                    resume_token_last_issued = Some(tok.clone());
                    resume_token_generation = Some(generation);
                    resp = resp.with(
                        frpx_common::nlink::frame::TAG_RESUME_TOKEN,
                        tok.into_bytes(),
                    );
                }
            }
            if resumed_session.is_some() {
                // 代理名可能多到让 `TAG_DETAIL` 超过单帧上限（8192）：0.7.1
                // 起的客户端只会收到整帧 ResumeResp，服务端若直接 `send_nlink`
                // 会在编码检查里报"扩展帧过大"，把一次本应成功的续传打断。
                // 这条 detail 是信息性回执（客户端只读 ok / resume token），
                // 因此按**整帧预算**裁到代理名边界以内；完整名单仍由客户端
                // 随后的 ResumeCommit 对账。
                let used = resp.encode().len();
                let budget = frpx_common::nlink::frame::MAX_FRAME.saturating_sub(
                    used + 6, // TAG_DETAIL 的 TLV 头（tag 2 + len 4）
                );
                resp = resp.with(
                    frpx_common::nlink::frame::TAG_DETAIL,
                    bounded_resume_detail(&restored, budget),
                );
            }
            send_control_nlink(&mut conn, &resp).await?;
            if resumed_session.is_none() {
                info!(
                    session = %st.session,
                    "没有可用的续传会话（不存在 / 已过期 / 身份不匹配），按新会话处理"
                );
            }
        }
        // 零信任身份：每会话一张短时令牌，工作连接必须出示。
        //
        // 必须在续传判定之后：令牌绑定的是**新** run_id，先发会把旧 id 签进去。
        if st.caps.contains(frpx_common::nlink::CAP_IDENTITY) {
            let token = rt.identity.issue(
                &run_id,
                &login.user,
                rt.identity_ttl(),
                std::time::SystemTime::now(),
            );
            let frame = frpx_common::nlink::Frame::new(frpx_common::nlink::FrameKind::Identity)
                .with(frpx_common::nlink::frame::TAG_IDENTITY, token.into_bytes());
            tracing::debug!(run_id = %run_id, "下发 NLink 身份令牌");
            send_control_nlink(&mut conn, &frame).await?;
        }

        // 一次性续传令牌：**首连也要下发**。
        //
        // 续传判定那一支里已经发过一次（覆盖"带着令牌回来"的路径）；
        // 但首次连接根本不带 FLAG_RESUME，压根不会走进那一支 ——
        // 如果这里不补，客户端第一次连上就永远拿不到令牌，续传等于白做。
        //
        // 两条路径不会重复发：`st.resume` 为真时走上面那一支，为假时走这里。
        if !st.resume {
            // 首连（未带 FLAG_RESUME）：同样先解决 session id 冲突，绝不
            // 为别人正在用的 id 签发令牌。
            if let Some(old_session) =
                reroll_conflicting_resume_session(&registry, &mut conn, &mut st, &fresh_client)
            {
                rerolled_session_from = Some(old_session);
            }
            if reissue_resume_token || rerolled_session_from.is_some() {
                let mut frame =
                    frpx_common::nlink::Frame::new(frpx_common::nlink::FrameKind::ResumeResp)
                        // ok=0：这不是"续传成功"，只是一张预授令牌
                        .with(frpx_common::nlink::frame::TAG_OK, vec![0u8])
                        .with(
                            frpx_common::nlink::frame::TAG_SESSION,
                            st.session.as_bytes().to_vec(),
                        );
                if reissue_resume_token {
                    if let Some((tok, generation)) = issue_owned_resume_token(
                        &registry,
                        st.session,
                        &login.user,
                        &client_id,
                        rt.resume_token_ttl_secs(),
                        &fresh_client,
                    ) {
                        resume_token_last_issued = Some(tok.clone());
                        resume_token_generation = Some(generation);
                        frame = frame.with(
                            frpx_common::nlink::frame::TAG_RESUME_TOKEN,
                            tok.into_bytes(),
                        );
                    }
                }
                tracing::debug!(run_id = %run_id, "下发一次性续传令牌 / session id（首连预授）");
                send_control_nlink(&mut conn, &frame).await?;
            }
        }
        // 把可能被 reroll 改过 session id 的状态写回，供后面的登记 / 暂停 /
        // 刷新逻辑与 `conn.nlink()` 共用同一份。
        nlink_state = Some(st);
    }

    // 续传命中 → 复用同一份 ClientState（名额沿用暂停时保留的那个）；
    // 否则照常登记新客户端，并受 `max_clients` 约束。
    let (client, client_slot) = match resumed_session {
        Some(sess) => {
            sess.client.set_limit_guard(sess.slot);
            (sess.client, None)
        }
        None => {
            // 全新登录（没有命中 NLink 续传）：旧进程重启或续传失败留下的
            // 暂停会话还占着端口 / 域名 / visitor 名。按身份先回收同一
            // 客户端的暂停会话，避免紧随其后的 `NewProxy` 撞上"已被占用"。
            //
            // 但本次带来的 session id 若仍是一条**有待用令牌**的暂停会话，
            // 且续传未命中（没出示正确令牌），不要把它回收：否则一次无令牌
            // 尝试就能毁掉受害者仍可续传的隧道。真正的客户端之后还能带令牌
            // 回来；确实丢了令牌的合法客户端由后续 NewProxy 冲突回收兜底。
            let attempted_session =
                rerolled_session_from.or_else(|| nlink_state.as_ref().map(|st| st.session));
            let reclaimed = registry.reclaim_suspended_for_login_except(
                &login.user,
                &client_id,
                &run_id,
                attempted_session,
            );
            if reclaimed > 0 {
                info!(
                    client_id = %frpx_common::util::LogSafe(&client_id),
                    reclaimed,
                    "全新登录回收了同身份的暂停会话（重启 / 续传失败），已释放其端口与域名"
                );
            }
            if let Some(old_session) = rerolled_session_from {
                // 本次会话换了 session id：旧 id 的待用令牌不再对应任何存活
                // 持有者（同身份旧暂停会话刚被回收 / 只剩一条陈旧令牌）时
                // 趁机清掉，别让旧 id 一直“看起来有待用令牌”。若旧 id 还有
                // 在线的其他持有者（例如 attacker 登录时真正的 victim 仍
                // 在线），必须保留它的令牌。
                if !registry.resume_session_has_live_owner(old_session, &fresh_client) {
                    rt.resume_tokens.forget(old_session);
                }
            }
            let slot = match registry.insert(fresh_client.clone()) {
                Some(slot) => slot,
                None => {
                    registry.metrics().clients_rejected.inc();
                    warn!(
                        client_id = %frpx_common::util::LogSafe(&client_id),
                        "客户端数量已达上限 {}，拒绝本次登录", limits.max_clients
                    );
                    // 登录前回复：写与优雅关闭都套总时限，慢读对端不能卡住
                    // `handle_control`（此时尚未登记 ClientState，也没有登录闸门之外的兜底）。
                    let rejected = send_control_msg(
                        &mut conn,
                        &FrpMessage::NewProxyResp(NewProxyResp {
                            proxy_name: String::new(),
                            error: format!(
                                "too many clients (limit = {}), login rejected",
                                limits.max_clients
                            ),
                            ..Default::default()
                        }),
                    )
                    .await;
                    if rejected.is_ok() {
                        let _ = conn.shutdown_with_timeout(CONN_WRITE_TIMEOUT).await;
                    }
                    anyhow::bail!("客户端数量达到上限 {}", limits.max_clients);
                }
            };
            (fresh_client, Some(slot))
        }
    };
    if let Some(slot) = client_slot {
        client.set_limit_guard(Some(slot));
    }
    // Round 28：到这里才算真正被 Registry 接纳（fresh insert 成功 / 续传
    // reattach 完成）；登录前闸门只有此刻才从 provisional 提交为已登录。
    // 上面的 max_clients 拒绝 / NLink 帧写失败等提前返回都不会走到这里，
    // 调用方随后以 `finish_control(false)` 回滚 provisional。
    if let Some(gate) = &session_gate {
        gate.note_admitted(&run_id);
    }
    // 登录上报的 `Login.metas` 要留给之后的 `NewWorkConn` / `NewUserConn`
    // 插件 `user_info`。续传命中时也刷新成本次 Login 的值（ClientState 是
    // 复用的旧对象，不能只在首次创建时写）。
    client.set_login_metas(login.metas.clone());
    // 官方管理 API：hostname / version 来自 Login（不是 metas），记到客户端
    // 历史表；`firstConnectedAt` 在首次 `Registry::insert` 时已经落盘。
    registry.note_client_login(&run_id, &login.hostname, &login.version);
    if let Some(st) = &nlink_state {
        client.set_nlink(st.clone());
        // 批量工作连接：只有客户端也协商了才生效。
        if st.caps.contains(frpx_common::nlink::CAP_BATCH_WORK) {
            client.set_nlink_batch(frpx_common::nlink::effective_batch_work_conn(
                rt.cfg.batch_work_conn,
                st.batch_work_conn,
            ));
        }
    }
    if let Some(generation) = resume_token_generation {
        // 续传命中时上面已写在同一个 Arc 上；这里再补齐一次（fresh 路径）。
        client.set_resume_token_generation(generation);
    }
    // 续传命中后，本次控制连接从"暂停"恢复为在线。
    client.set_suspended(false);

    let mut _guard = resumed_guard.unwrap_or_else(|| {
        ClientGuard::new_with_owner(registry.clone(), run_id.clone(), client.clone())
    });
    // OIDC 的 subject 绑定到这里才提交：上面的所有失败路径（RBAC 授权、
    // `LoginResp` / NLink 帧发送、`max_clients` 拒绝，以及续传时的
    // `send_nlink`）发生时 pending 还只是被 drop ⇒ 绑定表保持原样。
    if let Some(pending) = oidc_binding {
        let generation = pending.commit();
        _guard.set_subject_generation(generation);
    }

    let mut hb_ticker = tokio::time::interval(Duration::from_secs(5));
    // 官方 `heartbeatWorker`（`server/control.go:647-660`）：独立的 1s 定时器，
    // 只看 `lastPing`。`hb_ticker` 仍保留 5s 的既有节拍（令牌刷新 / 挂起命令 /
    // 踢出清理）。
    let mut heartbeat_ticker = tokio::time::interval(Duration::from_secs(1));
    // 最近一次通过插件 / 凭证校验的 `Ping` 时刻。官方只在 `handlePing` 里更新
    // `lastPing`（`server/control.go:799`）；`NewProxy` 等普通消息和 NLink
    // 扩展帧不续命，否则显式 `heartbeatTimeout` 会被非心跳流量绕过。
    let mut last_ping = tokio::time::Instant::now();
    // 上一次下发 NLink 身份令牌的时刻。登录时已发过一张，之后在达到半个
    // TTL 时（Ping / ReqWorkConn / 5s tick）重签并推送新令牌，避免默认
    // 300s TTL 到期后所有新工作连接被拒。
    let mut identity_issued_at = tokio::time::Instant::now();
    // 上一次下发一次性续传令牌的时刻。登录时已发过一张（见上方 ResumeResp），
    // 之后在达到半个令牌有效期时（Ping / ReqWorkConn / 5s tick）重签；
    // 否则会话一旦活得比 `resume_ttl` 久，客户端手里就只剩过期令牌。
    let mut resume_token_issued_at = tokio::time::Instant::now();
    // 本次连接协商出的 NLink session；未协商时没有续传令牌可刷新。
    let resume_session = nlink_state.as_ref().map(|st| st.session);
    // 续传对账名单的分片组装器。名单可能超过单帧上限被拆成多帧，
    // 收齐一片才算一轮结算。只有续传会话才会用到，其它会话保持 idle。
    let mut commit_asm = frpx_common::nlink::frame::CommitAssembler::new();
    // 已下发、还在等回执的管理命令：key 是命令 id
    let mut pending_cmds: std::collections::HashMap<String, PendingServerCmd> =
        std::collections::HashMap::new();
    // 面板成功替换过的代理：`wire_name -> 新配置指纹 + remote_addr`。
    // 只在本控制连接的循环里使用，不跨会话共享；用于拦截替换前遗留、
    // 却在替换之后才到的旧 `NewProxy`。
    let mut admin_grants: std::collections::HashMap<String, AdminGrant> =
        std::collections::HashMap::new();
    // 最近一次成功注册的线上配置（`wire_name -> RegisteredWire`）：生效配置 +
    // 客户端本地（pre-plugin）配置。
    //
    // 面板替换失败时，注册表已经把旧监听器拆掉了；靠它才能把旧配置原样
    // 重新注册回来（客户端 `ServerCmdResp.previous_proxy` 也会带一份，二者
    // 互为兜底）。正常关闭 / 替换时同步清理。
    //
    // Round 20：NLink 续传命中时，上一个控制循环在暂停前把快照存进了同一个
    // `ClientState`；这里取回它，否则续传后的新循环从空表开始，近帧上限的
    // 旧配置一旦在回执里被裁掉 `previous_proxy`，失败的替换会把续传保住的
    // 旧注册直接关掉。全新登录的 `ClientState` 没有快照，取回空表。
    //
    // 每条同时记下插件改写前的客户端本地配置：面板替换失败时客户端只在
    // `previous_proxy` 里回报这一份，快照预算要按它（而不只是插件改写后的
    // 生效 wire）判断回退兜底是否装得下（Round 21 v12 follow-up）。
    let mut registered_wires: std::collections::HashMap<String, RegisteredWire> =
        client.take_registered_wire_entries();
    // 本次控制连接里面板 `add_proxy` 的单调序号（跨名字共用，单调整体递增），
    // 用于给每次尝试打代次、避免旧尝试的失败回滚误伤更新的成功新增。
    let mut next_admin_epoch: u64 = 0;
    // 只有"网络断开 / 心跳超时"这类**被动**结束才允许续传。
    // 被插件拒绝、心跳凭证复核失败等**主动**策略断开必须彻底清理，
    // 不能留一个可续传的壳。
    let mut allow_resume = true;

    // 循环体里的错误**不能**用 `?` 直接返回：NLink 的暂停分支在循环之后，
    // 直接返回会让 `ClientGuard` 把本应保留的监听器 / 端口全部回收
    // （断线重连就再也续不上）。统一收进 `loop_result`，先走下面公共的
    // 暂停 / 清理路径，最后再把错误原样返回。
    let loop_result: Result<()> = loop {
        if client.is_replaced() {
            info!(
                client_id = %frpx_common::util::LogSafe(&client_id),
                "控制连接已被同一 run_id 的新连接替换，旧会话退出"
            );
            break Ok(());
        }
        tokio::select! {
            _ = client.replaced() => {
                info!(
                    client_id = %frpx_common::util::LogSafe(&client_id),
                    "控制连接已被同一 run_id 的新连接替换，旧会话退出"
                );
                break Ok(());
            }
            event = conn.recv_event() => {
                // NLink 扩展帧与普通消息走同一个 select：扩展帧**立刻**被处理，
                // 不会因为"等下一条普通消息"而延迟（敲门 / 探测都是时序敏感的）。
                let msg = match event {
                    Ok(frpx_common::frp::conn::ConnEvent::Msg(m)) => *m,
                    Ok(frpx_common::frp::conn::ConnEvent::Closed) => break Ok(()),
                    Ok(frpx_common::frp::conn::ConnEvent::NLink(f)) => {
                        if f.kind == frpx_common::nlink::FrameKind::ResumeCommit
                            && client.is_resumed_session()
                        {
                            // 续传后客户端把"最终还在的代理"报上来；没报的一律回收，
                            // 否则配置里删掉的代理会一直占着域名 / 端口。
                            //
                            // 名单可能被拆成多帧（0.7.2 起）：单帧上限 8192 字节，
                            // 代理多的会话一份名单装不下。这里按片组装，收齐才结算。
                            //
                            // 两种载荷编码（Round 15）：
                            // * 旧格式：`TAG_DETAIL` 的换行分隔名单。服务端**精确**
                            //   按 `\n` 切分（不 trim、不丢空行），新客户端只对
                            //   普通名单沿用；
                            // * v2：`TAG_COMMIT_NAMES_V2` 的长度前缀名单，能无损
                            //   承载含换行 / 回车 / 空名 / 超预算的名字。
                            //
                            // 发送端（Round 16 起）只在对端回显 `CAP_RESUME_COMMIT_V2`
                            // 时才发 v2；**接收端两种都收**：0.7.11 客户端还没有该
                            // 能力位，遇到特殊名字仍会直接发 v2，不能因未协商就拒收。
                            // 旧服务端没有 v2 解码器，由发送端负责回退 legacy / 跳过。
                            let encoding =
                                frpx_common::nlink::frame::CommitEncoding::detect(&f.tlvs);
                            if encoding == frpx_common::nlink::frame::CommitEncoding::V2
                                && !client.nlink_has(frpx_common::nlink::CAP_RESUME_COMMIT_V2)
                            {
                                debug!(
                                    client_id = %frpx_common::util::LogSafe(&client_id),
                                    "收到未协商 v2 能力位的历史客户端 ResumeCommit（0.7.11 兼容），仍按 v2 解码"
                                );
                            }
                            let part = encoding.payload(&f.tlvs);

                            let maybe_wanted = if let Some((idx, total)) =
                                f.tlvs.commit_chunk_info()
                            {
                                match commit_asm.push(idx, total, encoding, part) {
                                    Ok(done) => done,
                                    Err(e) => {
                                        // 畸形分片不能让整条会话崩掉，记 warn 后继续
                                        warn!(
                                            client_id = %frpx_common::util::LogSafe(&client_id),
                                            "ResumeCommit 分片被拒：{e:#}"
                                        );
                                        continue;
                                    }
                                }
                            } else {
                                // 没带分片标记 = 单帧（0.7.1 的格式），直接结算
                                match frpx_common::nlink::frame::decode_commit_names(
                                    encoding, part,
                                ) {
                                    Ok(names) => Some(names),
                                    Err(e) => {
                                        warn!(
                                            client_id = %frpx_common::util::LogSafe(&client_id),
                                            "ResumeCommit 名单无法解析：{e:#}"
                                        );
                                        continue;
                                    }
                                }
                            };

                            let Some(wanted) = maybe_wanted else {
                                // 还差几片，等下一帧
                                continue;
                            };
                            let mut closed = 0usize;
                            for name in client.proxy_names() {
                                if !wanted.iter().any(|w| w == &name)
                                    && close_proxy_by_name(&registry, &client, &name)
                                {
                                    admin_grants.remove(&name);
                                    registered_wires.remove(&name);
                                    closed += 1;
                                }
                            }
                            client.finish_resume();
                            debug!(
                                kept = wanted.len(),
                                closed, "续传代理清单已对账，配置里删掉的代理已回收"
                            );
                        } else if let Err(e) =
                            crate::nlink::handle_control_frame(&mut conn, &f, &run_id).await
                        {
                            break Err(e);
                        }
                        continue;
                    }
                    Err(e) => break Err(e),
                };
                match msg {
                    FrpMessage::NewProxy(mut m) => {
                        // 先归一化线上名，后续的指纹比对 / 回包都用同一个名字。
                        m.proxy_name = util::canonical_wire_name(&client.wire_user(), &m.proxy_name);
                        // 可选请求关联 ID：只接受短的 ASCII 标识，避免客户端用超长
                        // ID 把回执帧撑爆（超长 / 非法就当没带，客户端退回按名/FIFO）。
                        if m.request_id.len() > 64
                            || !m
                                .request_id
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                        {
                            m.request_id.clear();
                        }
                        let response_request_id = m.request_id.clone();
                        let wire_name = m.proxy_name.clone();
                        let sig = proxy_signature(&m);
                        // 插件改写前的客户端本地配置：注册成功后与生效 wire 一起
                        // 记入 `registered_wires`，供快照预算判断客户端
                        // `previous_proxy` 兜底是否装得下。
                        let client_wire = m.clone();
                        prune_admin_grants(&mut admin_grants, Instant::now());
                        // 面板刚成功替换过这条代理：若在它之后才到一个**配置
                        // 不同**的 `NewProxy`，那就是替换前遗留的旧请求（客户端
                        // 已收到新配置）。此时若当前确实注册着面板的新配置，
                        // 就直接回成功（指向新 remote），不再重新注册旧端口 ——
                        // 否则旧配置会覆盖新配置 / 留下孤儿监听器。
                        // 若当前没有注册（例如健康检查刚 CloseProxy），允许
                        // 客户端重新注册，并让掉这条 grant：之后同名的新配置
                        // （本地 Web 删除后重建等）仍能正常注册。
                        let mut suppressed = None;
                        let mut drop_grant = false;
                        if let Some(g) = admin_grants.get(&wire_name) {
                            if g.signature != sig {
                                if client.reusable_proxy(&wire_name, &g.signature).is_some() {
                                    suppressed = Some(g.remote_addr.clone());
                                } else {
                                    drop_grant = true;
                                }
                            }
                        }
                        if drop_grant {
                            admin_grants.remove(&wire_name);
                        }
                        if let Some(remote_addr) = suppressed {
                            debug!(
                                proxy = %wire_name,
                                remote = %remote_addr,
                                "忽略面板替换前遗留的同名 NewProxy（保留面板替换）"
                            );
                            let limit = control_message_body_limit(&conn);
                            send_control_msg(
                                &mut conn,
                                &FrpMessage::NewProxyResp(fit_new_proxy_resp(
                                    NewProxyResp {
                                        proxy_name: wire_name,
                                        request_id: response_request_id,
                                        remote_addr,
                                        ..Default::default()
                                    },
                                    limit,
                                )),
                            )
                            .await?;
                            continue;
                        }
                        match handle_new_proxy(
                            &mut conn, m, &client, &role, &cfg, &registry, &run_id, &login, peer,
                            &sec,
                        )
                        .await
                        {
                            Ok(Some(registered)) => {
                                // 只记录真正注册成功的配置（插件可能改写过字段，
                                // 以 handle_new_proxy 返回的最终版本为准）。
                                registered_wires
                                    .insert(
                                        registered.proxy_name.clone(),
                                        RegisteredWire::from_pair(registered, client_wire),
                                    );
                            }
                            Ok(None) => {
                                // 失败 / 被拒可能已经把同名旧注册摘掉了；被拒但旧
                                // 注册仍在时保留旧快照，供之后替换失败时恢复。
                                if !client.has_proxy(&wire_name) {
                                    registered_wires.remove(&wire_name);
                                }
                            }
                            Err(e) => break Err(e),
                        }
                    }
                    FrpMessage::Ping(p) => {
                        match handle_ping(
                            &mut conn, p, &client, &cfg, &registry, &run_id, &login, peer, &sec,
                            &mut allow_resume,
                        )
                        .await
                        {
                            Ok(true) => break Ok(()),
                            Ok(false) => last_ping = tokio::time::Instant::now(),
                            Err(e) => break Err(e),
                        }
                        if let Err(e) = refresh_identity_if_due(
                            &mut conn,
                            &client,
                            &registry,
                            &run_id,
                            &mut identity_issued_at,
                        )
                        .await
                        {
                            break Err(e);
                        }
                        if let Err(e) = refresh_resume_token_if_due(
                            &mut conn,
                            &client,
                            &registry,
                            resume_session,
                            &login.user,
                            &client_id,
                            &mut resume_token_issued_at,
                            &mut resume_token_last_issued,
                        )
                        .await
                        {
                            break Err(e);
                        }
                    }
                    FrpMessage::CloseProxy(mut m) => {
                        // 归一到线上全名，用于清理 grant / 快照；旧客户端发来的
                        // 原始名也能命中（幂等）。
                        m.proxy_name = util::canonical_wire_name(&client.wire_user(), &m.proxy_name);
                        admin_grants.remove(&m.proxy_name);
                        registered_wires.remove(&m.proxy_name);
                        if let Err(e) =
                            handle_close(&client, m, &registry, &run_id, &login, peer).await
                        {
                            break Err(e);
                        }
                    }
                    FrpMessage::NatHoleVisitor(m) => {
                        if let Err(e) =
                            crate::p2p::handle_nat_hole_visitor(&registry, &client, &m, peer)
                                .await
                        {
                            break Err(e.into());
                        }
                    }
                    FrpMessage::NatHoleClient(m) => {
                        // 官方 frpc 的 provider 收到 NatHoleClient{sid} 后，
                        // 会回一条带自己 mapped_addrs 的 NatHoleClient。
                        // 这是打洞配对的关键一步，不能只记日志丢掉。
                        if !crate::nathole_official::handle_client(&registry, &client, &m) {
                            debug!(proxy = %m.proxy_name, sid = %m.sid,
                                "收到无法配对的 NatHoleClient（会话不存在/已超时/不是该 provider）");
                        }
                    }
                    FrpMessage::NatHoleReport(m) => {
                        crate::nathole_official::handle_report(&registry, &m);
                    }
                    FrpMessage::ServerCmdResp(r) if r.op == "frpx.ban.v1" => {
                        if let Some(reports) = &registry.security().reports {
                            reports.accept(&run_id, &r.id);
                        }
                    }
                    FrpMessage::ServerCmdResp(r) => {
                        let client_outcome = if r.error.is_empty() {
                            Ok(())
                        } else {
                            Err(r.error.clone())
                        };
                        let add_id = r.id.clone();
                        let effective_enc = r.use_encryption;
                        let effective_comp = r.use_compression;
                        // 客户端告知它在覆盖前看到的旧动态配置（有效 NewProxy
                        // 形态，已带客户端级加密 / 压缩开关）。先原样留着：服务端
                        // 自己的 `registered_wires` 快照优先，只有快照缺失时才在
                        // Add 分支里解析它作兜底（并重过插件 / RBAC 闸）。
                        let previous_raw = r.previous_proxy.clone();
                        match pending_cmds.remove(&r.id) {
                            Some(PendingServerCmd::Ack { ack }) => {
                                let _ = ack.send(client_outcome.map(|()| None));
                            }
                            Some(PendingServerCmd::AddRollback {
                                ack,
                                error,
                                wire_name,
                                failed_add_id,
                                failed_epoch,
                                restored_old,
                            }) => {
                                if let Some(newer) = admin_grants
                                    .get(&wire_name)
                                    .filter(|g| g.epoch > failed_epoch)
                                {
                                    // 失败的那次新增 A 还在等回滚回执时，同名的新增
                                    // B 已经成功注册。A 的回滚绝不能按名把 B 关掉。
                                    debug!(
                                        proxy = %wire_name,
                                        failed_add_id = %failed_add_id,
                                        newer_add_id = %newer.add_id,
                                        "回滚回执晚于较新的成功新增，跳过关闭"
                                    );
                                } else if restored_old {
                                    // 旧配置已经恢复（或原本就没被拆）；此时再按名
                                    // 关闭会把刚恢复的旧代理一起删掉。
                                    debug!(
                                        proxy = %wire_name,
                                        "旧配置已恢复，回滚回执不再关闭同名注册"
                                    );
                                } else if close_proxy_by_name(&registry, &client, &wire_name) {
                                    // 没有可恢复的旧配置：回滚等待期间若有旧的在途
                                    // `NewProxy` 落地，这里再幂等清一次。
                                    registered_wires.remove(&wire_name);
                                    admin_grants.remove(&wire_name);
                                    debug!(
                                        proxy = %wire_name,
                                        "面板回滚回执后再次回收同名旧注册"
                                    );
                                } else {
                                    registered_wires.remove(&wire_name);
                                }
                                let _ = ack.send(Err(error));
                            }
                            Some(PendingServerCmd::Add {
                                ack,
                                wire,
                                local_name,
                                epoch,
                            }) => {
                                if let Err(e) = client_outcome {
                                    let _ = ack.send(Err(format!("客户端拒绝新增代理：{e}")));
                                } else {
                                    let mut wire = *wire;
                                    // 客户端实际使用的有效开关 = 代理级 OR 客户端级；
                                    // 服务端必须用同一份指纹 / 注册配置，否则数据面
                                    // 加解密不一致，续传复用也会永远 miss。
                                    wire.use_encryption |= effective_enc;
                                    wire.use_compression |= effective_comp;
                                    let wire_name = wire.proxy_name.clone();
                                    // 下发给客户端的本地配置 + 客户端回报的级开关，
                                    // 就是客户端本地（pre-plugin）wire；成功注册后与
                                    // 插件改写后的生效 wire 一起留存，供快照预算判断
                                    // 客户端 `previous_proxy` 兜底是否装得下。
                                    let client_wire_for_new = wire.clone();
                                    if admin_grant_is_newer(&admin_grants, &wire_name, epoch) {
                                        // 这是更旧的一次新增回执（例如并发时它的回执
                                        // 晚于后面的成功新增）：不要再覆盖新配置。
                                        let _ = ack.send(Err(format!(
                                            "服务端注册代理失败（已回滚）：较新的面板新增已生效，本次新增 [{local_name}] 未再注册"
                                        )));
                                        continue;
                                    }
                                    // 替换前先把旧配置 / 旧注册快照出来：新注册
                                    // 失败时要把它原样恢复。
                                    //
                                    // **优先服务端 `registered_wires` 快照**：它
                                    // 是上次成功注册的最终配置（已经过插件与
                                    // RBAC），不会被客户端伪造；客户端回报的
                                    // `previous_proxy` 只在快照缺失时兜底，而且
                                    // 恢复前还要重过插件与 RBAC（见
                                    // `authorize_restored_wire`）。
                                    let snapshot = registered_wires.get(&wire_name).cloned();
                                    let previous_from_snapshot = snapshot.is_some();
                                    // 客户端本地（pre-plugin）旧配置：快照条目直接带；
                                    // 快照缺失时客户端回报的 `previous_proxy` 本身就是
                                    // 客户端本地的 pre-plugin 配置。
                                    let (old_wire, old_client_wire) = match snapshot {
                                        Some(entry) => {
                                            let client_wire = entry.client_wire().clone();
                                            (Some(entry.wire), Some(client_wire))
                                        }
                                        None => match parse_previous_proxy(
                                            previous_raw.as_ref(),
                                            &wire_name,
                                            &client.wire_user(),
                                            &add_id,
                                        ) {
                                            Some(wire) => {
                                                let client_wire = wire.clone();
                                                (Some(wire), Some(client_wire))
                                            }
                                            None => (None, None),
                                        },
                                    };
                                    admin_grants.remove(&wire_name);
                                    registered_wires.remove(&wire_name);
                                    // 客户端已认下新配置，现在由控制循环自己注册：
                                    // 与同连接上的 `NewProxy` 严格串行，面板替换
                                    // 永远排在已缓冲的旧 `NewProxy` 之后。
                                    match finish_admin_add(
                                        &cfg,
                                        &registry,
                                        &client,
                                        &run_id,
                                        &local_name,
                                        &wire,
                                        old_wire.as_ref(),
                                        previous_from_snapshot,
                                        &role,
                                        &sec,
                                        &login,
                                    )
                                    .await
                                    {
                                        Ok((remote, effective_wire)) => {
                                            if ack.is_closed() {
                                                // 面板已经超时放弃等待（或调用方被
                                                // 取消）：这次注册是"迟到"的。不能
                                                // 留下没人认领的监听器 / 新配置，把
                                                // 刚注册的新代理撤掉并恢复旧配置。
                                                let closed = close_proxy_by_name(
                                                    &registry,
                                                    &client,
                                                    &wire_name,
                                                );
                                                let mut restored = false;
                                                if let Some(old) = old_wire.as_ref() {
                                                    match restore_admin_previous(
                                                        &cfg,
                                                        &registry,
                                                        &client,
                                                        &run_id,
                                                        &local_name,
                                                        Some(old),
                                                        previous_from_snapshot,
                                                        "面板新增回执超时",
                                                        &role,
                                                        &sec,
                                                        &login,
                                                    )
                                                    .await
                                                    {
                                                        Ok(restored_wire) => {
                                                            restored = true;
                                                            let name =
                                                                restored_wire.proxy_name.clone();
                                                            let entry = match old_client_wire.clone()
                                                            {
                                                                Some(client_wire) => {
                                                                    RegisteredWire::from_pair(
                                                                        restored_wire,
                                                                        client_wire,
                                                                    )
                                                                }
                                                                None => {
                                                                    RegisteredWire::identical(
                                                                        restored_wire,
                                                                    )
                                                                }
                                                            };
                                                            registered_wires.insert(
                                                                name, entry,
                                                            );
                                                        }
                                                        Err(e) => warn!(
                                                            proxy = %wire_name,
                                                            error = %e,
                                                            "面板新增回执超时后恢复旧配置失败"
                                                        ),
                                                    }
                                                }
                                                let error = "面板等待回执超时，本次新增已取消并回滚"
                                                    .to_string();
                                                let rollback_id = match send_admin_rollback(
                                                    &mut conn,
                                                    &local_name,
                                                    &add_id,
                                                    restored,
                                                )
                                                .await
                                                {
                                                    Ok(id) => id,
                                                    Err(e) => {
                                                        let _ = ack.send(Err(error));
                                                        break Err(e);
                                                    }
                                                };
                                                debug!(
                                                    proxy = %wire_name,
                                                    closed,
                                                    restored,
                                                    "面板等待回执超时：已撤销迟到的注册并回滚"
                                                );
                                                pending_cmds.insert(
                                                    rollback_id,
                                                    PendingServerCmd::AddRollback {
                                                        ack,
                                                        error,
                                                        wire_name,
                                                        failed_add_id: add_id,
                                                        failed_epoch: epoch,
                                                        restored_old: restored,
                                                    },
                                                );
                                            } else {
                                                insert_admin_grant(
                                                    &mut admin_grants,
                                                    wire_name.clone(),
                                                    AdminGrant {
                                                        add_id,
                                                        epoch,
                                                        // 快照 / grant 都记插件改写后的最终配置：
                                                        // 之后回滚按它恢复，不能再把未改写的
                                                        // 配置注册一遍（否则插件改写会叠加两次）。
                                                        signature: proxy_signature(&effective_wire),
                                                        remote_addr: remote.clone(),
                                                        granted_at: Instant::now(),
                                                    },
                                                );
                                                registered_wires.insert(
                                                    effective_wire.proxy_name.clone(),
                                                    RegisteredWire::from_pair(
                                                        effective_wire,
                                                        client_wire_for_new,
                                                    ),
                                                );
                                                let _ = ack.send(Ok(Some(remote)));
                                            }
                                        }
                                        Err(failure) => {
                                            let error = failure.error;
                                            let restored = failure.restored_old;
                                            if let Some(old) = failure.restored_wire {
                                                let name = old.proxy_name.clone();
                                                let entry = match old_client_wire.clone() {
                                                    Some(client_wire) => {
                                                        RegisteredWire::from_pair(old, client_wire)
                                                    }
                                                    None => RegisteredWire::identical(old),
                                                };
                                                registered_wires.insert(name, entry);
                                            }
                                            // 失败回滚：先让客户端把刚认下的配置
                                            // 摘掉（或让客户端恢复旧配置）；等它
                                            // 回执后再把错误交还面板。
                                            let rollback_id = match send_admin_rollback(
                                                &mut conn,
                                                &local_name,
                                                &add_id,
                                                restored,
                                            )
                                            .await
                                            {
                                                Ok(id) => id,
                                                Err(e) => {
                                                    let _ = ack.send(Err(error));
                                                    break Err(e);
                                                }
                                            };
                                            pending_cmds.insert(
                                                rollback_id,
                                                PendingServerCmd::AddRollback {
                                                    ack,
                                                    error,
                                                    wire_name,
                                                    failed_add_id: add_id,
                                                    failed_epoch: epoch,
                                                    restored_old: restored,
                                                },
                                            );
                                        }
                                    }
                                }
                            }
                            None => debug!(
                                id = %r.id, op = %r.op,
                                "收到没有等待者的命令回执，忽略"
                            ),
                        }
                    }
                    other => {
                        debug!("忽略消息：{}", other.name());
                    }
                }
            }
            Some(cmd) = req_rx.recv() => {
                match cmd {
                    // 有用户连接排队，向客户端索要一条工作连接
                    CtrlCmd::RequestWork => {
                        // 先刷新（若到期）再索要工作连接：客户端收到新的
                        // Identity 后会先更新内存里的令牌，随后响应
                        // ReqWorkConn 建出的工作连接就是新令牌。
                        if let Err(e) = refresh_identity_if_due(
                            &mut conn,
                            &client,
                            &registry,
                            &run_id,
                            &mut identity_issued_at,
                        )
                        .await
                        {
                            break Err(e);
                        }
                        if let Err(e) = refresh_resume_token_if_due(
                            &mut conn,
                            &client,
                            &registry,
                            resume_session,
                            &login.user,
                            &client_id,
                            &mut resume_token_issued_at,
                            &mut resume_token_last_issued,
                        )
                        .await
                        {
                            break Err(e);
                        }
                        if let Err(e) = handle_req_work_conn(&mut conn, &client).await {
                            break Err(e);
                        }
                    }
                    // 其他路径（xtcp 打洞协调）要发给客户端的消息，原样下发
                    CtrlCmd::Send(msg) => {
                        if let Err(e) = send_control_msg(&mut conn, &msg).await {
                            break Err(e);
                        }
                    }
                    // 面板下发的管理命令：发出去并登记等待者
                    CtrlCmd::ServerCmd { cmd, ack } => {
                        if !client.caps().server_cmd {
                            // 这个客户端没协商过这个能力（官方 frpc、或者
                            // private_caps=false），发过去它只会忽略。
                            // 与其让面板干等到超时，不如立刻明确报错。
                            let _ = ack.send(Err(
                                "该客户端未启用管理命令（官方 frpc，或 private_caps=false）"
                                    .to_string(),
                            ));
                            continue;
                        }
                        // 面板移除：服务端状态在 admin::remove_proxy 里已经先摘
                        // 掉了，这里同步清掉面板替换 grant 与旧配置快照，避免
                        // 同一名字旧 grant 一直留到重连。
                        if cmd.op == msg::CMD_REMOVE_PROXY {
                            let wire_name =
                                util::canonical_wire_name(&client.wire_user(), &cmd.proxy_name);
                            admin_grants.remove(&wire_name);
                            registered_wires.remove(&wire_name);
                        }
                        // 面板新增尝试的代次：每发一条 Add 都递增；回滚与
                        // 较新成功新增的比较都靠它。
                        let add_epoch = if cmd.op == msg::CMD_ADD_PROXY {
                            next_admin_epoch = next_admin_epoch.saturating_add(1);
                            Some(next_admin_epoch)
                        } else {
                            None
                        };
                        // `add_proxy` 的服务端注册由本循环在客户端回执后完成
                        // （见 `pending_cmds` / `finish_admin_add`），因此先把
                        // 客户端配置对应的 `NewProxy` 准备好。
                        let add = if cmd.op == msg::CMD_ADD_PROXY {
                            let parsed = match cmd.proxy.as_ref() {
                                Some(v) => serde_json::from_value::<
                                    frpx_common::config::ProxyConfig,
                                >(v.clone())
                                .map_err(|e| format!("面板新增命令的代理配置无法解析：{e}")),
                                None => Err("面板新增命令缺少代理配置".to_string()),
                            };
                            match parsed {
                                // 客户端本地表键是 `proxy.name`；服务端下发的
                                // 外层 `ServerCmd.proxy_name` 只是它的重复（Round 20
                                // 起 add 不再发它，旧客户端也以 `proxy.name` 为准）。
                                // 因此本地名必须取自解析出的 `ProxyConfig.name`，
                                // 不能用可能为空 / 被旧调用方填错的 `cmd.proxy_name`。
                                Ok(p) => Some((
                                    NewProxy::from_config(&p, &client.wire_user()),
                                    p.name.clone(),
                                )),
                                Err(e) => {
                                    let _ = ack.send(Err(e));
                                    continue;
                                }
                            }
                        } else {
                            None
                        };
                        let id = cmd.id.clone();
                        // Round 20：32.6 KB 的代理名会让「proxy_name + proxy.name」
                        // 的 add 命令超过 v2 65,536 / v1 `udp_large` 66,060；v2
                        // `send_msg` 报错会让整个控制循环退出（所有隧道重连）。
                        // 先按当前线协议收缩（去掉重复外层名 / reason），仍放不下
                        // 就明确回给面板，不写出超限帧、也不断开这条控制连接。
                        let limit = control_message_body_limit(&conn);
                        let needed = serde_json::to_vec(&*cmd).map(|b| b.len()).unwrap_or(0);
                        let Some(cmd) = fit_server_cmd(*cmd, limit) else {
                            let _ = ack.send(Err(format!(
                                "面板命令超出当前控制连接的帧上限（需要 {needed} 字节，上限 {limit} 字节）；请缩短代理名，或让客户端使用 frp-v2 / udp_large 连接"
                            )));
                            continue;
                        };
                        if let Err(e) = send_control_msg(&mut conn, &FrpMessage::ServerCmd(cmd)).await
                        {
                            break Err(e);
                        }
                        match add {
                            Some((wire, local_name)) => {
                                pending_cmds.insert(
                                    id,
                                    PendingServerCmd::Add {
                                        ack,
                                        wire: Box::new(wire),
                                        local_name,
                                        epoch: add_epoch.unwrap_or_default(),
                                    },
                                );
                            }
                            None => {
                                pending_cmds.insert(id, PendingServerCmd::Ack { ack });
                            }
                        }
                    }
                }
            }
            _ = hb_ticker.tick() => {
                // 即使客户端不常发 Ping / 没有用户连接，也由服务端定时推动
                // 身份令牌刷新（5s 粒度，远小于 TTL）。
                if let Err(e) = refresh_identity_if_due(
                    &mut conn,
                    &client,
                    &registry,
                    &run_id,
                    &mut identity_issued_at,
                )
                .await
                {
                    break Err(e);
                }
                if let Err(e) = refresh_resume_token_if_due(
                    &mut conn,
                    &client,
                    &registry,
                    resume_session,
                    &login.user,
                    &client_id,
                    &mut resume_token_issued_at,
                    &mut resume_token_last_issued,
                )
                .await
                {
                    break Err(e);
                }
                // 续传兜底对账：0.7.0 及更早的客户端只重发 `NewProxy`，
                // 不认识 `ResumeCommit`。给 10 秒宽限期，还没被重发 / 复用的
                // 代理（配置里已删除）在这里回收 —— 否则旧端口会一直被占着。
                if client.is_resumed_session()
                    && client.resume_grace_expired(Duration::from_secs(10))
                {
                    let stale = client.stale_proxies();
                    for name in &stale {
                        if close_proxy_by_name(&registry, &client, name) {
                            admin_grants.remove(name);
                            registered_wires.remove(name);
                            debug!(proxy = %name, "续传兜底：回收未被重新注册的代理");
                        }
                    }
                    client.finish_resume();
                }
                // 过期的面板 grant 顺手清掉；也处理"面板已经超时放弃等待"
                // 的挂起命令（已在下面函数里取消并回滚）。
                prune_admin_grants(&mut admin_grants, Instant::now());
                if let Err(e) = sweep_abandoned_pending_cmds(
                    &mut conn,
                    &mut pending_cmds,
                    &mut admin_grants,
                    &mut registered_wires,
                    &registry,
                    &client,
                )
                .await
                {
                    break Err(e);
                }
                // 被面板踢出：`stop()` 之后必须主动断开，
                // 否则这条控制连接会一直活到心跳超时，
                // 期间还能继续建立工作连接 —— "踢了但没完全踢"。
                if client.is_stopped() {
                    warn!(client_id = %frpx_common::util::LogSafe(&client_id), "客户端已被面板踢出，断开控制连接");
                    break Ok(());
                }
            }
            _ = heartbeat_ticker.tick() => {
                // 官方 `heartbeatWorker` 不按 `tcpMux` 开关门：只要
                // `HeartbeatTimeout > 0` 就执行（`server/control.go:647-660`）。
                // `tcpMux = true` 只把缺省值改成 -1；显式正数仍须生效，
                // 否则半开 / 静默会话会一直挂着。
                if cfg.heartbeat_timeout > 0
                    && last_ping.elapsed() > Duration::from_secs(cfg.heartbeat_timeout as u64)
                {
                    warn!(client_id = %frpx_common::util::LogSafe(&client_id), "心跳超时 {}s，断开控制连接", cfg.heartbeat_timeout);
                    break Ok(());
                }
            }
        }
    };
    if let Err(e) = &loop_result {
        debug!(
            run_id = %run_id,
            "控制连接异常结束，进入 NLink 暂停 / 资源清理路径：{e:#}"
        );
    }

    // ---- 控制连接结束：暂停会话，等续传 ----
    //
    // 与 0.7.0 的区别：这里**不再**只写一份元数据就顺手 `registry.remove()`。
    // 监听器、端口、vhost 路由、visitor 记录全部原地保留 `resume_ttl` 秒；
    // 续传命中时新控制连接直接接管这份状态，公网端口在切换窗口里不需要
    // 重新 bind，也不会被别人抢走。
    if client.is_replaced() {
        // 新控制连接已经接管这个 run_id；它的资源由新 ClientState 自己持有。
        // guard 的对象身份检查会跳过旧会话的 remove/forget_session。
        return Ok(());
    }

    if let Some(st) = &nlink_state {
        if allow_resume
            && st.caps.contains(frpx_common::nlink::CAP_RESUME)
            && st.resume
            && !client.is_stopped()
        {
            let rt = registry.nlink();
            let ttl = rt.resume_ttl();
            if let Some(c) = registry.detach(&run_id) {
                c.set_suspended(true);
                // Round 20：把本连接维护的 `registered_wires` 交给暂停中的
                // `ClientState`，续传命中后由新控制循环 `take_registered_wires`
                // 接回。必须早于 `SuspendedSession` 构造：续传可能在任何 await
                // 之后立刻命中，晚写会让新循环读到空快照。
                c.save_registered_wire_entries(std::mem::take(&mut registered_wires));
                let entry = crate::registry::SuspendedSession {
                    client: c,
                    slot: client.take_limit_guard(),
                    run_id: run_id.clone(),
                    user: client.user.clone(),
                    client_id: client.client_id.clone(),
                    expires_at: std::time::Instant::now() + ttl,
                };
                if registry.suspend(st.session, entry) {
                    rt.resume.put(
                        st.session,
                        frpx_common::nlink::ResumeEntry {
                            run_id: run_id.clone(),
                            user: client.user.clone(),
                            trace: st.trace,
                            proxies: client.proxy_names(),
                            expires_at: std::time::Instant::now(),
                        },
                        ttl,
                    );
                    // 会话没结束：别让 `ClientGuard` 把刚保住的资源清掉。
                    _guard.disarm();
                    // 旧 run_id 的 OIDC 绑定随旧会话一起作废；新会话会重新绑定。
                    registry.security().forget_session(&run_id);
                    info!(
                        session = %st.session,
                        ttl = ttl.as_secs(),
                        "控制连接断开：会话已暂停，等待续传"
                    );
                    return loop_result;
                }
                warn!(
                    session = %st.session,
                    "暂停会话登记冲突：本次连接按普通断开回收"
                );
            }
        }
    }

    loop_result
}

/// 身份令牌是否到了刷新点。
///
/// 用掉一半 TTL 就重签：默认 TTL 300s ⇒ 150s 刷新，旧令牌在
/// `ttl + 30s` 校验宽限内仍有效，新令牌已有至少半个 TTL 的余量。
/// 单独成函数便于单测阈值，不必真的等 5 分钟。
fn identity_refresh_due(
    issued_at: tokio::time::Instant,
    now: tokio::time::Instant,
    ttl: Duration,
) -> bool {
    now.saturating_duration_since(issued_at) >= ttl / 2
}

/// 若 NLink 身份令牌已到刷新点，重签一张并下发 `Identity` 帧。
///
/// 客户端本来就处理 `FrameKind::Identity`（`client/src/session.rs` 的
/// `handle_nlink_frame` 会把新令牌写回 `ClientNLink`），所以服务端只需在
/// 过期前补发。Ping / ReqWorkConn / 5s tick 三条路径都调用它，避免默认
/// 300s TTL 之后所有新建工作连接都因"身份令牌已过期"被拒。
async fn refresh_identity_if_due(
    conn: &mut FrpConn,
    client: &Arc<ClientState>,
    registry: &Arc<Registry>,
    run_id: &str,
    issued_at: &mut tokio::time::Instant,
) -> Result<()> {
    if !client.nlink_has(frpx_common::nlink::CAP_IDENTITY) {
        return Ok(());
    }
    let rt = registry.nlink();
    let ttl = rt.identity_ttl();
    let now = tokio::time::Instant::now();
    if !identity_refresh_due(*issued_at, now, ttl) {
        return Ok(());
    }
    let token = rt
        .identity
        .issue(run_id, &client.user, ttl, std::time::SystemTime::now());
    let frame = frpx_common::nlink::Frame::new(frpx_common::nlink::FrameKind::Identity)
        .with(frpx_common::nlink::frame::TAG_IDENTITY, token.into_bytes());
    debug!(run_id, "NLink 身份令牌临近过期，已重签下发");
    send_control_nlink(conn, &frame).await?;
    *issued_at = now;
    Ok(())
}

/// 续传令牌是否到了刷新点：用掉一半有效期就重签。
///
/// 令牌有效期是 `max(2 × resume_ttl, 1 小时)`，所以半程刷新时旧令牌仍留有
/// `max(resume_ttl, 30 分钟)` 的余量，足够覆盖控制连接断开后的整个
/// `resume_ttl` 暂停窗口，也给登录后迟迟没断线的会话留出充足寿命。
fn resume_token_refresh_due(
    issued_at: tokio::time::Instant,
    now: tokio::time::Instant,
    ttl: Duration,
) -> bool {
    now.saturating_duration_since(issued_at) >= ttl / 2
}

/// 为 `owner` 签发并登记一张一次性续传令牌，返回 `(令牌, 代次)`。
///
/// 顺序是关键：先 [`Registry::claim_resume_token_owner`] 登记归属，再签发并
/// 写回会话代次。新登录在 `Registry::insert` 之前就会调用它；旧控制循环的
/// 并发刷新 / cleanup 即使在这段预登记窗口发生，也能通过归属登记看到新
/// 会话 —— 不会签出更晚一代，也不会按旧代次把刚签发的新令牌删掉。
fn issue_owned_resume_token(
    registry: &Registry,
    session: frpx_common::nlink::ConnectionId,
    user: &str,
    client_id: &str,
    ttl_secs: u64,
    owner: &Arc<ClientState>,
) -> Option<(String, u64)> {
    registry.claim_resume_token_owner(session, owner);
    let rt = registry.nlink();
    let (token, generation) =
        crate::nlink::issue_resume_token(&rt, session, user, client_id, ttl_secs)?;
    owner.set_resume_token_generation(generation);
    Some((token, generation))
}

/// 本次连接是否协商了“一次性续传令牌必须出示”的认证子能力。
///
/// 该位是 `resume` 的子能力（启用 `resume` 时自动声明），所以要求两个位
/// 同时在交集里；只声明 `resume-token` 而没有 `resume` 的连接不参与续传。
fn resume_token_required_by_peer(st: &frpx_common::frp::conn::NLinkState) -> bool {
    st.caps.contains(frpx_common::nlink::CAP_RESUME)
        && st.caps.contains(frpx_common::nlink::CAP_RESUME_TOKEN)
}

/// 全新会话（续传未命中 / 首连）若带来的 `session` 已被别的持有者占用，就
/// 换一个随机 `session` 并同步到 `conn` 与 `fresh_client`；返回被换掉的旧 id。
///
/// Round 23 F2：签发续传令牌前必须保证这个 id 只属于本次会话。若别的在线 /
/// 暂停会话、待用令牌或预登记归属还在用它，把新令牌绑上去就等于替别人签了
/// 一张“等它断线就能续传”的票。
///
/// Round 24 F2：换发不再只看对端自报的 `resume-token` 能力位。旧式
/// `CAP_RESUME` 登录同样可以复用 victim 的 session id，然后 `suspend` 顶掉
/// victim 的暂停会话；所以只要 id 被占用就一律换发。旧客户端不认
/// `TAG_SESSION`，下一次可能仍带旧 id 回来，但到那时冲突仍在会再次换发，
/// 至少不会把新会话记到别人的 id 下；认识 `TAG_SESSION` 的客户端会立即改用新 id。
fn reroll_conflicting_resume_session(
    registry: &Registry,
    conn: &mut FrpConn,
    st: &mut frpx_common::frp::conn::NLinkState,
    fresh_client: &Arc<ClientState>,
) -> Option<frpx_common::nlink::ConnectionId> {
    if !registry.resume_session_occupied(st.session, fresh_client) {
        return None;
    }
    let old_session = st.session;
    st.session = frpx_common::nlink::ConnectionId::random();
    // 客户端带来的令牌绑定的是旧 session：本次校验已消费 / 已失效。
    st.resume_token = None;
    conn.enable_nlink(st.clone());
    fresh_client.set_nlink(st.clone());
    info!(
        old_session = %old_session,
        new_session = %st.session,
        client_id = %frpx_common::util::LogSafe(&fresh_client.client_id),
        "续传未命中且 session id 已被占用：换发随机 session id，避免替他人会话签发续传令牌"
    );
    Some(old_session)
}

/// 本次续传刷新是否已经不再属于当前控制循环：被同 run_id 新会话替换、
/// 已被停止（`cleanup_client` 会先 `stop()`），或在线表已经指向另一个
/// `ClientState`（`Registry::insert` 先换表、随后才 `mark_replaced`，这段
/// 窗口里 `is_replaced()` 还是 false）。新登录在 `insert` 之前已通过
/// [`Registry::claim_resume_token_owner`] 登记令牌归属时，旧循环同样必须
/// 停手 —— 否则会签出比新会话更晚的一代，把新令牌挤到 previous，甚至让
/// 旧 cleanup 按这一代误删整条。
fn resume_refresh_superseded(client: &Arc<ClientState>, registry: &Registry) -> bool {
    client.is_replaced()
        || client.is_stopped()
        || registry
            .get(&client.run_id())
            .is_some_and(|current| !Arc::ptr_eq(&current, client))
        || client
            .nlink()
            .is_some_and(|st| registry.has_other_token_claim(client, st.session))
}

/// 若一次性续传令牌已到刷新点，重签一张并通过 `ResumeResp` 下发。
///
/// 客户端在 `client/src/session.rs::handle_nlink_frame` 里处理 `ResumeResp`
/// 时会用 `TAG_RESUME_TOKEN` 覆盖内存里的旧令牌，所以这里只需滚动补发。
/// `ok=0` 表示这不是"续传成功"回执，只是预授 / 刷新令牌。
///
/// Round 10：重签时 `PendingTokens` 把旧令牌降级为**宽限令牌**而不是立刻
/// 覆盖 —— 刷新帧可能在断线时丢掉，对端手里仍是旧令牌；旧令牌直到自己签名
/// 过期前都能续传。因此发送失败不再需要回滚待用表（旧令牌仍被接受）。
///
/// Ping / ReqWorkConn / 5s tick 三条路径都调用它：即使客户端不常发 Ping、
/// 也没有用户连接，5s tick 也会在令牌过半时重签，不会让长会话「裸奔」到期。
#[allow(clippy::too_many_arguments)]
async fn refresh_resume_token_if_due(
    conn: &mut FrpConn,
    client: &Arc<ClientState>,
    registry: &Arc<Registry>,
    session: Option<frpx_common::nlink::ConnectionId>,
    user: &str,
    client_id: &str,
    issued_at: &mut tokio::time::Instant,
    last_issued: &mut Option<String>,
) -> Result<()> {
    let Some(session) = session else {
        return Ok(());
    };
    // 协商了 `resume-token` 的连接必须滚动刷新令牌。Round 24 F1：旧客户端
    // 虽然没协商这一位，但若它出示过旧令牌，登录时已补发过一张新令牌
    // （`resume_token_generation` 非 0）；这类客户端也认识 `TAG_RESUME_TOKEN`，
    // 必须同样滚动补发，否则会话活得比令牌 TTL 久之后又会拿着一张过期令牌
    // 续传失败。从未拿到过令牌的旧客户端（generation 为 0）仍不签发。
    if !client.nlink_has(frpx_common::nlink::CAP_RESUME)
        || (!client.nlink_has(frpx_common::nlink::CAP_RESUME_TOKEN)
            && client.resume_token_generation().is_none())
    {
        return Ok(());
    }
    // 入口检查：调用方可能刚跨过 `handle_ping` / `refresh_identity_if_due`
    // 等 await，同 run_id 的新登录也许已经完成替换。被替换的旧循环再刷新
    // 会签出比新会话更晚的一代（把新会话令牌挤到 previous），旧 cleanup
    // 随后若按这一代回收会误删整条，所以这里先确认仍归本循环所有。
    if resume_refresh_superseded(client, registry) {
        return Ok(());
    }
    let rt = registry.nlink();
    let ttl = rt.resume_token_ttl();
    let now = tokio::time::Instant::now();
    if !resume_token_refresh_due(*issued_at, now, ttl) {
        return Ok(());
    }
    // 判定到期与签发之间再核对一次，避免向已被替换 / 停止的旧连接签发
    // 一代比新会话更晚的令牌。
    if resume_refresh_superseded(client, registry) {
        return Ok(());
    }
    let Some((tok, _generation)) = issue_owned_resume_token(
        registry,
        session,
        user,
        client_id,
        rt.resume_token_ttl_secs(),
        client,
    ) else {
        return Ok(());
    };
    // 归属登记与代次已由 helper 在签发时写入：即便下面的 `send_nlink` 失败，
    // 这一代（新令牌为当前、旧令牌降级为宽限）就是当前登记项；会话随后回收
    // 时按这一代清理。
    let frame = frpx_common::nlink::Frame::new(frpx_common::nlink::FrameKind::ResumeResp)
        // ok=0：这不是"续传成功"，只是一张滚动重签的续传票
        .with(frpx_common::nlink::frame::TAG_OK, vec![0u8])
        .with(
            frpx_common::nlink::frame::TAG_RESUME_TOKEN,
            tok.clone().into_bytes(),
        );
    debug!(
        run_id = client.run_id(),
        "NLink 续传令牌临近过期，已重签下发"
    );
    // 发送失败（`?` 直接向上返回）：客户端手里还是上一张旧令牌。待用表里
    // 旧令牌已降级为**宽限令牌**（新令牌登记时没有立刻作废旧令牌），所以
    // 不需要回滚 —— 客户端拿旧令牌回来仍能续传成功；若它其实收到了新令牌，
    // 用新令牌同样能续传。
    send_control_nlink(conn, &frame).await?;
    // 发送 await 期间也可能被替换 / 停止：此时新会话的令牌已由
    // `cleanup_client` 的存活持有者判断保护（可能位于 previous 宽限位），
    // 这里不再推进本循环的本地刷新状态。
    if resume_refresh_superseded(client, registry) {
        return Ok(());
    }
    *last_issued = Some(tok);
    *issued_at = now;
    Ok(())
}

/// 面板 `add_proxy` 服务端注册失败的结果。
#[derive(Debug)]
pub(crate) struct AdminAddFailure {
    /// 给面板看的人话错误（含"已回滚"及旧配置是否恢复）。
    pub error: String,
    /// 旧配置是否已经恢复（或原本就没被拆掉）。
    pub restored_old: bool,
    /// 实际恢复注册的配置（可能是插件改写后的最终形态），供控制循环更新
    /// `registered_wires` 快照。未恢复时为 `None`。
    pub restored_wire: Option<NewProxy>,
}

/// 下发一条回滚 `remove_proxy` 命令，返回它的命令 id。
///
/// `rollback_of` 供客户端识别"这是哪一次新增的回滚"；`rollback_restore`
/// 明确告诉客户端要不要恢复旧快照，避免"服务端恢复了旧注册、客户端却把
/// 旧配置删了"的错位。
async fn send_admin_rollback(
    conn: &mut FrpConn,
    local_name: &str,
    add_id: &str,
    restored_old: bool,
) -> Result<String> {
    let rollback = ServerCmd {
        id: util::new_run_id(),
        op: msg::CMD_REMOVE_PROXY.to_string(),
        proxy_name: local_name.to_string(),
        reason: "rollback".to_string(),
        rollback_of: add_id.to_string(),
        rollback_restore: restored_old,
        ..Default::default()
    };
    let id = rollback.id.clone();
    let limit = control_message_body_limit(conn);
    let Some(rollback) = fit_server_cmd(rollback, limit) else {
        anyhow::bail!(
            "回滚命令超出当前控制连接的帧上限（上限 {limit} 字节）：代理名过长，无法安全下发"
        );
    };
    send_control_msg(conn, &FrpMessage::ServerCmd(rollback)).await?;
    Ok(id)
}

/// `[[httpPlugins]]` 的 `NewProxy` 可变钩子结果。
enum NewProxyPluginResult {
    /// 插件放行，带上（可能被改写的）最终配置。
    Allowed(Box<NewProxy>),
    /// 插件拒绝 / 调用失败（含原因）：按注册被拒处理，不是连接级错误。
    Rejected(String),
}

/// 跑 `[[httpPlugins]]` 的 `NewProxy` 可变钩子。
///
/// 客户端 `NewProxy`、面板新增与回滚恢复客户端回报的 `previous_proxy` 共用
/// 这一份实现：插件是第一道闸，拒绝 / 调用失败 / 返回的 `content` 无法解析
/// 都算这一次注册失败（回 `NewProxyResp { error }`，不拆控制连接）；成功时
/// 以插件改写后的内容为准，并把名字重新归一化为线上全名。
///
/// 官方 frps 的 HTTP 插件把 `content` 反序列化到具体类型，失败时
/// `PluginManager.NewProxy` 返回错误，`handleNewProxy` 仍只回一条
/// `NewProxyResp { error }` 并保留控制连接。这里保持一致：插件返回的 JSON
/// 信封合法、但 `content` 字段类型不对，也只拒绝这一条代理。
async fn run_new_proxy_plugins(
    registry: &Arc<Registry>,
    client: &Arc<ClientState>,
    login: &Login,
    run_id: &str,
    mut m: NewProxy,
) -> Result<NewProxyPluginResult> {
    if registry.plugins().is_empty() {
        return Ok(NewProxyPluginResult::Allowed(Box::new(m)));
    }
    let plugins = registry.plugins();
    let user = frpx_common::plugin::user_info(login, run_id);
    let content = frpx_common::plugin::content_with_user(&m, user)?;
    let v = match plugins
        .handle_mutable(frpx_common::plugin::OP_NEW_PROXY, content)
        .await
    {
        Ok(v) => v,
        Err(e) => return Ok(NewProxyPluginResult::Rejected(e.to_string())),
    };
    m = match serde_json::from_value::<NewProxy>(v) {
        Ok(m) => m,
        Err(e) => {
            let reason = format!(
                "send {} request to plugin error: 插件返回的 NewProxy 内容无法解析：{e}",
                frpx_common::plugin::OP_NEW_PROXY
            );
            return Ok(NewProxyPluginResult::Rejected(reason));
        }
    };
    m.proxy_name = util::canonical_wire_name(&client.wire_user(), &m.proxy_name);
    Ok(NewProxyPluginResult::Allowed(Box::new(m)))
}

/// 回滚恢复前的授权复核。
///
/// 客户端回报的 `previous_proxy` 是服务端不掌握的输入：必须像一次正常
/// `NewProxy` 那样重跑插件闸（并以插件输出为准）和 `check_proxy`，否则受限
/// 角色可以靠伪造它恢复出超出 `allowProxyTypes` / `portRange` /
/// `allowVisitors` / `maxProxies` 的代理。
///
/// 服务端 `registered_wires` 快照则是上次成功注册的最终配置（插件改写后、
/// 当时已过 RBAC），只需按当前角色重查 `check_proxy`；不再重跑插件，避免
/// 非幂等改写（例如“端口 +1”）在恢复时被叠加两次。
#[allow(clippy::too_many_arguments)]
async fn authorize_restored_wire(
    registry: &Arc<Registry>,
    client: &Arc<ClientState>,
    run_id: &str,
    login: &Login,
    role: &frpx_common::security::Role,
    sec: &Arc<crate::guard::SecurityContext>,
    expected_name: &str,
    wire: NewProxy,
    previous_from_snapshot: bool,
) -> Result<NewProxy, String> {
    let mut wire = wire;
    if !previous_from_snapshot {
        wire = match run_new_proxy_plugins(registry, client, login, run_id, wire)
            .await
            .map_err(|e| format!("旧配置未通过 NewProxy 插件校验：{e}"))?
        {
            NewProxyPluginResult::Allowed(wire) => *wire,
            NewProxyPluginResult::Rejected(reason) => {
                return Err(format!("旧配置未通过 NewProxy 插件校验：{reason}"));
            }
        };
        // 恢复的必须是本次失败新增覆盖的那条同名旧代理：插件可以改类型 /
        // 端口 / 域名，但不能把恢复目标改到别的名字上（否则会和客户端本地
        // 恢复的旧配置、以及 pending 回滚清理对不上）。
        if wire.proxy_name != expected_name {
            wire.proxy_name = expected_name.to_string();
        }
    }
    // 与正常 `NewProxy` 路径同口径：同名旧代理按“可复用”先扣掉名额。
    let used_proxies = client
        .proxy_count()
        .saturating_sub(usize::from(client.has_proxy(&wire.proxy_name)));
    sec.check_proxy(
        role,
        &wire.proxy_name,
        &wire.proxy_type,
        wire.remote_port,
        used_proxies,
    )
    .map_err(|e| format!("旧配置被角色权限模型拒绝：{e}"))?;
    Ok(wire)
}

/// 把面板替换前的旧配置重新注册回来。
///
/// 旧注册还在且指纹一致时直接沿用（例如新注册在拆旧之前就失败）；否则
/// 先重跑授权复核（插件 + RBAC），再重新走 `register_proxy`，并把指标 /
/// 审计按一次成功恢复记账。返回实际恢复注册的最终配置（可能经插件改写），
/// 供控制循环更新 `registered_wires` 快照。
#[allow(clippy::too_many_arguments)]
async fn restore_admin_previous(
    cfg: &Arc<ServerConfig>,
    registry: &Arc<Registry>,
    client: &Arc<ClientState>,
    run_id: &str,
    local_name: &str,
    previous: Option<&NewProxy>,
    previous_from_snapshot: bool,
    reason: &str,
    role: &frpx_common::security::Role,
    sec: &Arc<crate::guard::SecurityContext>,
    login: &Login,
) -> Result<NewProxy, String> {
    let Some(old) = previous else {
        return Err("没有可恢复的旧配置".to_string());
    };
    let old_sig = proxy_signature(old);
    if let Some(remote) = client.reusable_proxy(&old.proxy_name, &old_sig) {
        debug!(
            %run_id,
            proxy = %local_name,
            remote = %remote,
            "面板替换回滚：旧注册仍完好，直接沿用"
        );
        return Ok(old.clone());
    }
    let old = match authorize_restored_wire(
        registry,
        client,
        run_id,
        login,
        role,
        sec,
        &old.proxy_name,
        old.clone(),
        previous_from_snapshot,
    )
    .await
    {
        Ok(wire) => wire,
        Err(re) => {
            let closed = close_proxy_by_name(registry, client, &old.proxy_name);
            warn!(
                %run_id,
                proxy = %local_name,
                closed,
                error = %re,
                reason,
                "面板替换回滚：旧配置未通过授权校验，不恢复并已回收同名残留"
            );
            registry.audit().record(
                crate::audit::AuditEvent::new(crate::audit::kind::ADMIN_ACTION, false)
                    .client(run_id.to_string())
                    .target(local_name.to_string())
                    .detail(format!("{reason}：旧配置未通过授权校验，未恢复：{re}")),
            );
            return Err(re);
        }
    };
    match crate::serve::register_proxy(cfg, registry, client, &old).await {
        Ok(outcome) => {
            if !outcome.adopted {
                registry.metrics().proxies_total.inc();
                registry.metrics().proxies_active.inc();
            }
            let remote = outcome.remote_addr;
            info!(
                %run_id,
                proxy = %local_name,
                remote = %remote,
                reason,
                "面板替换回滚：旧配置已恢复"
            );
            registry.audit().record(
                crate::audit::AuditEvent::new(crate::audit::kind::ADMIN_ACTION, true)
                    .client(run_id.to_string())
                    .target(local_name.to_string())
                    .detail(format!("{reason}：旧配置已恢复 remote={remote}")),
            );
            Ok(old)
        }
        Err(e) => {
            let closed = close_proxy_by_name(registry, client, &old.proxy_name);
            warn!(
                %run_id,
                proxy = %local_name,
                closed,
                error = %e,
                "面板替换回滚：旧配置恢复失败，已回收同名残留"
            );
            Err(e.to_string())
        }
    }
}

/// 在控制循环里完成面板 `add_proxy` 的服务端注册（客户端已确认之后）。
///
/// 返回成功时的 `remote_addr` 与**最终生效的** `NewProxy`（可能经插件改写，
/// 调用方据此更新 `registered_wires` 快照，避免回滚时把未改写的配置重新
/// 注册一遍）。失败时先把新注册的残留回收，再按 `previous_wire` **恢复旧
/// 配置**（旧监听器 / 域名 / 端口 / 指标一起回来），最后把错误交还面板。
/// 只有没有旧配置可恢复（例如全新名字，或旧客户端没上报 `previous_proxy`）
/// 时才保持"清掉同名旧在途注册"的旧行为。
#[allow(clippy::too_many_arguments, clippy::result_large_err)]
pub(crate) async fn finish_admin_add(
    cfg: &Arc<ServerConfig>,
    registry: &Arc<Registry>,
    client: &Arc<ClientState>,
    run_id: &str,
    local_name: &str,
    wire: &NewProxy,
    previous_wire: Option<&NewProxy>,
    previous_from_snapshot: bool,
    role: &frpx_common::security::Role,
    sec: &Arc<crate::guard::SecurityContext>,
    login: &Login,
) -> Result<(String, NewProxy), AdminAddFailure> {
    // Round 20 Finding 3：面板新增此前完全跳过 `[[httpPlugins]]` 的 NewProxy
    // 钩子（只有普通 NewProxy 与 rollback restore 的客户端回报路径会跑），
    // 导致插件对面板新增的 reject / 改写策略失效。这里与客户端 NewProxy
    // 路径同序：先插件（可拒绝 / 改写），再按改写后的最终配置重过 RBAC，然后
    // 才注册 —— 插件不能借改写绕过角色的类型 / 端口 / 配额限制。
    let gated: Result<NewProxy, anyhow::Error> =
        match run_new_proxy_plugins(registry, client, login, run_id, wire.clone()).await {
            Ok(NewProxyPluginResult::Allowed(mut rewritten)) => {
                // 面板新增的线上名以命令里的 `ProxyConfig.name` 为准：客户端
                // 本地表 / 回滚目标 / `registered_wires` 键都按它建立。插件可以
                // 改类型 / 端口 / 域名，但不能改名把两端对错位。
                rewritten.proxy_name = wire.proxy_name.clone();
                Ok(*rewritten)
            }
            Ok(NewProxyPluginResult::Rejected(reason)) => {
                Err(anyhow::anyhow!("NewProxy 插件拒绝新增代理：{reason}"))
            }
            Err(e) => Err(anyhow::anyhow!("NewProxy 插件调用失败：{e:#}")),
        };
    let outcome = match gated {
        Ok(effective_wire) => {
            let used_proxies = client
                .proxy_count()
                .saturating_sub(usize::from(client.has_proxy(&effective_wire.proxy_name)));
            if let Err(e) = sec.check_proxy(
                role,
                &effective_wire.proxy_name,
                &effective_wire.proxy_type,
                effective_wire.remote_port,
                used_proxies,
            ) {
                Err(anyhow::anyhow!(
                    "面板新增（插件改写后）被角色权限模型拒绝：{e}"
                ))
            } else {
                match crate::serve::register_proxy(cfg, registry, client, &effective_wire).await {
                    Ok(outcome) => Ok((outcome, effective_wire)),
                    Err(e) => Err(e),
                }
            }
        }
        Err(e) => Err(e),
    };
    match outcome {
        Ok((outcome, effective_wire)) => {
            if !outcome.adopted {
                registry.metrics().proxies_total.inc();
                registry.metrics().proxies_active.inc();
            }
            let remote = outcome.remote_addr;
            info!(%run_id, proxy = %local_name, remote = %remote, "面板新增代理成功");
            registry.audit().record(
                crate::audit::AuditEvent::new(crate::audit::kind::ADMIN_ACTION, true)
                    .client(run_id.to_string())
                    .target(local_name.to_string())
                    .detail(format!("add_proxy：已生效 remote={remote}")),
            );
            Ok((remote, effective_wire))
        }
        Err(e) => {
            // 旧注册还在且指纹一致：说明新注册在拆旧之前就失败了，别按名
            // 把完好的旧监听器一起关掉。
            let old_intact = previous_wire.is_some_and(|old| {
                client
                    .reusable_proxy(&old.proxy_name, &proxy_signature(old))
                    .is_some()
            });
            let mut closed = false;
            let mut restored_old = old_intact;
            let mut restored_wire = if old_intact {
                previous_wire.cloned()
            } else {
                None
            };
            let mut restore_error: Option<String> = None;
            if !old_intact {
                closed = close_proxy_by_name(registry, client, &wire.proxy_name);
                if previous_wire.is_some() {
                    match restore_admin_previous(
                        cfg,
                        registry,
                        client,
                        run_id,
                        local_name,
                        previous_wire,
                        previous_from_snapshot,
                        "面板替换失败",
                        role,
                        sec,
                        login,
                    )
                    .await
                    {
                        Ok(restored) => {
                            restored_old = true;
                            restored_wire = Some(restored);
                        }
                        Err(re) => restore_error = Some(re),
                    }
                }
            }
            warn!(
                %run_id,
                proxy = %local_name,
                closed,
                restored_old,
                error = %e,
                "面板新增代理的服务端注册失败，已回滚"
            );
            let error = match restore_error {
                Some(re) => {
                    format!("服务端注册代理失败，旧配置恢复失败（已回滚）：{e}；恢复失败：{re}")
                }
                None if restored_old => {
                    format!("服务端注册代理失败（已回滚并恢复旧配置）：{e}")
                }
                None => format!("服务端注册代理失败（已回滚）：{e}"),
            };
            Err(AdminAddFailure {
                error,
                restored_old,
                restored_wire,
            })
        }
    }
}

/// 清理"面板已经放弃等待（oneshot 接收端已关闭）"的挂起管理命令。
///
/// 重点处理挂起的 `Add`：客户端可能过一会儿才回 `ServerCmdResp`，若不管它，
/// 控制循环仍会按客户端回执把新代理注册 / 绑端口（迟到孤儿）。这里在 5s
/// 心跳 tick 里把它取消，并下发回滚命令让客户端恢复旧配置；之后迟到的
/// 那条 `ServerCmdResp` 因为没有 pending 项而被安全忽略。
async fn sweep_abandoned_pending_cmds(
    conn: &mut FrpConn,
    pending_cmds: &mut std::collections::HashMap<String, PendingServerCmd>,
    admin_grants: &mut std::collections::HashMap<String, AdminGrant>,
    registered_wires: &mut std::collections::HashMap<String, RegisteredWire>,
    registry: &Arc<Registry>,
    client: &Arc<ClientState>,
) -> Result<()> {
    let abandoned: Vec<String> = pending_cmds
        .iter()
        .filter(|(_, p)| p.ack_closed())
        .map(|(id, _)| id.clone())
        .collect();
    for add_id in abandoned {
        let Some(pending) = pending_cmds.remove(&add_id) else {
            continue;
        };
        match pending {
            PendingServerCmd::Ack { ack } => {
                let _ = ack.send(Err("面板等待回执超时，命令结果未知".to_string()));
            }
            PendingServerCmd::Add {
                ack,
                wire,
                local_name,
                epoch,
            } => {
                let wire_name = wire.proxy_name.clone();
                // 服务端还没处理过这条 Add 的回执：旧注册（若有）仍完好，
                // 只清 grant，不删旧快照。回滚让客户端恢复旧配置。
                admin_grants.remove(&wire_name);
                let rollback_id = send_admin_rollback(conn, &local_name, &add_id, true).await?;
                pending_cmds.insert(
                    rollback_id,
                    PendingServerCmd::AddRollback {
                        ack,
                        error: "面板等待回执超时，本次新增已取消并回滚".to_string(),
                        wire_name: wire_name.clone(),
                        failed_add_id: add_id,
                        failed_epoch: epoch,
                        restored_old: true,
                    },
                );
                debug!(
                    proxy = %wire_name,
                    "面板新增等待超时，已取消挂起的 Add 并下发回滚"
                );
            }
            PendingServerCmd::AddRollback {
                ack,
                error,
                wire_name,
                failed_add_id,
                failed_epoch,
                restored_old,
            } => {
                if !restored_old && !admin_grant_is_newer(admin_grants, &wire_name, failed_epoch) {
                    let _ = close_proxy_by_name(registry, client, &wire_name);
                    registered_wires.remove(&wire_name);
                }
                let _ = ack.send(Err(error));
                debug!(
                    proxy = %wire_name,
                    failed_add_id = %failed_add_id,
                    "回滚回执等待超时，清理挂起命令"
                );
            }
        }
    }
    Ok(())
}

/// `NewProxy` 阶段：命名空间归一化、插件闸、RBAC 与注册。
///
/// 从 `handle_control` 内联分支原样搬出：原来的 `continue`（跳过本分支剩余
/// 逻辑）对应这里的提前 `return Ok(None)`；判断顺序、日志文案、错误文案、
/// 指标与审计更新时点均未改变。
///
/// 返回值：真正注册成功时带上插件改写后的最终 `NewProxy`（供控制循环记下
/// 旧配置快照，面板替换失败时据此恢复）；被拒 / 注册失败返回 `None`。
#[allow(clippy::too_many_arguments)]
async fn handle_new_proxy(
    conn: &mut FrpConn,
    mut m: frpx_common::frp::msg::NewProxy,
    client: &Arc<ClientState>,
    role: &frpx_common::security::Role,
    cfg: &Arc<ServerConfig>,
    registry: &Arc<Registry>,
    run_id: &str,
    login: &Login,
    peer: SocketAddr,
    sec: &Arc<crate::guard::SecurityContext>,
) -> Result<Option<NewProxy>> {
    // 客户端可选关联 ID（`NewProxy.request_id`）：所有回执原样带回，客户端
    // 据此把回执对回在途尝试；插件改写 `proxy_name` / 帧上限省略名字都不影响。
    let request_id = m.request_id.clone();
    // 命名空间隔离：代理对外（注册表 / 工作连接 / 访问控制）用
    // `{user}.{name}` 这个全名。
    //
    // 官方 frpc 在**客户端**就加好了前缀再发上来
    //   （`client/proxy/proxy_wrapper.go` 的 `wireName` =
    //   `naming.AddUserPrefix(clientCfg.User, name)`），
    //   实测抓包：`user = '2569'` 时线上就是
    //   `"proxy_name":"2569.c0462d9ce7e44bce97e626c4ae880905"`。
    //
    //   这里额外做一次「先 strip 再 add」是为了**幂等**：
    //   收原始名（老版 FrpX 客户端、手写报文）也会被补成
    //   全名，收带前缀的名字也不会叠成 `2569.2569.xxx`。
    //
    //   之所以要兜这一层：早期判断反了 —— 以为客户端该发原始名，
    //   结果第三方 frps（LoliaFRP）按全名查隧道，查不到就回
    //   「FRPC 配置文件错误,请检查后重试」。
    // 抽成 `canonical_wire_name()`，与面板管理
    //   路径（`admin.rs`）共用 —— 原先面板那条漏了 strip，
    //   于是全名会被叠成 `alice.alice.web`（端口/域名泄漏）。
    //
    // **前缀身份用 `client.wire_user()`，不是 `client.user`**：OIDC 下
    //   `client.user` 是验签后的 `sub`，但官方 frpc 只按自己配置的顶层 user
    //   拼线上名（`user=""` 时就是 `echo`），且不认 `LoginResp.user` 这个
    //   FrpX 扩展回显。若硬拿 sub 补前缀，官方客户端收到的
    //   `NewProxyResp.proxy_name` 是 `subject.echo`，它会在本地
    //   `StartProxy("subject.echo")` 找不到 `echo`（Round 28 NS+OC 回归）。
    //   官方客户端（无 `_frpx`）的 `wire_user` 是空串 ⇒ 原样接受它发来的名字。
    m.proxy_name = util::canonical_wire_name(&client.wire_user(), &m.proxy_name);
    // ---- 官方 `[[httpPlugins]]`：NewProxy ----
    //
    // 插件可以拒绝注册（返回 reject），也可以改写端口 /
    // 名字 / 类型。放在权限检查之前，让插件成为第一道闸；
    // 之后仍然要过 RBAC，插件不能借改写绕过角色限制。
    if !registry.plugins().is_empty() {
        // 传进插件后 `m` 会被 move 走；拒绝分支的日志 / 回包沿用归一化后的原名。
        let plugin_proxy_name = m.proxy_name.clone();
        match run_new_proxy_plugins(registry, client, login, run_id, m).await? {
            NewProxyPluginResult::Allowed(rewritten) => m = *rewritten,
            NewProxyPluginResult::Rejected(reason) => {
                registry.metrics().proxy_failures.inc();
                warn!(proxy = %plugin_proxy_name, "HTTP 插件拒绝代理注册：{reason}");
                let resp = NewProxyResp {
                    proxy_name: plugin_proxy_name.clone(),
                    request_id: request_id.clone(),
                    error: new_proxy_error_to_client(cfg, &plugin_proxy_name, &reason),
                    ..Default::default()
                };
                let resp = fit_new_proxy_resp(resp, control_message_body_limit(conn));
                send_control_msg(conn, &FrpMessage::NewProxyResp(resp)).await?;
                return Ok(None);
            }
        }
    }
    let name = m.proxy_name.clone();
    let port = m.remote_port;
    // (3) 授权：这个角色允许注册这种类型的代理 / 占这个端口吗？
    //
    // 放在 register_proxy **之前**：注册会真的去占端口、
    // 建 vhost 路由，先拦下来才不会有"拒绝了一半"的状态。
    //
    // 已有同名代理时它会被 `register_proxy` 复用（adopt）或原地重注册，
    // 并不会多占一个名额。NLink 续传时客户端会重发所有代理的 `NewProxy`：
    // 若这里仍把 `client.proxy_count()`（已含同名那条）原样交给
    // `check_proxy`，`maxProxies` 恰好用满的会话会因 `used >= max` 被拒，
    // 紧接着 ResumeCommit 对账还会把服务端保留的旧代理全部回收。
    // 所以同名代理按"可复用"先减掉，只有真正新增的代理才占新名额。
    let used_proxies = client
        .proxy_count()
        .saturating_sub(usize::from(client.has_proxy(&name)));
    if let Err(e) = sec.check_proxy(role, &name, &m.proxy_type, port, used_proxies) {
        registry.metrics().proxy_failures.inc();
        registry.audit().record(
            crate::audit::AuditEvent::new(crate::audit::kind::PROXY_REJECTED, false)
                .client(run_id.to_string())
                .user(client.user.clone())
                .ip(peer.ip().to_string())
                .target(name.clone())
                .detail(e.to_string()),
        );
        warn!(proxy = %name, "代理注册被权限模型拒绝：{e:#}");
        let resp = NewProxyResp {
            proxy_name: name.clone(),
            request_id: request_id.clone(),
            // 详细错误里往往带着"别人的代理名 / 端口占用"这类
            // 信息，detailedErrorsToClient = false 时必须脱敏。
            // 短句与官方 `handleNewProxy` 的 summary 逐字一致（长名截断）。
            error: new_proxy_error_to_client(cfg, &name, &e.to_string()),
            ..Default::default()
        };
        let resp = fit_new_proxy_resp(resp, control_message_body_limit(conn));
        send_control_msg(conn, &FrpMessage::NewProxyResp(resp)).await?;
        return Ok(None);
    }
    // 续传重建的 UDP 自动端口：在第一次 `register_proxy` 之前捕获旧端口，
    // 失败重试时也带回去（第一次尝试已经把旧注册摘掉，`reusable_proxy`
    // 查不到它了）；否则重试会重新分配，公网端口可能变化。
    let resume_udp_auto_port = if m.proxy_type == "udp" && m.remote_port == 0 {
        client
            .reusable_proxy(&m.proxy_name, &proxy_signature(&m))
            .and_then(|addr| udp_port_from_remote_addr(&addr))
    } else {
        None
    };
    let outcome = match register_proxy_with_resume_port(
        cfg,
        registry,
        client,
        &m,
        resume_udp_auto_port,
    )
    .await
    {
        Ok(outcome) => Ok(outcome),
        Err(first_err) => {
            // 新会话（非 NLink 续传）的第一次注册撞上暂停会话遗留的端口 /
            // 域名 / visitor 名：回收真正占着冲突资源的旧会话后重试一次。
            //
            // 为什么必须在这里兜底：客户端收到 `NewProxyResp.error` 后只会
            // 记日志，不会重试；旧暂停会话到 TTL 才被回收，那时监听器已经
            // 关闭，而新客户端还在心跳 —— 隧道会一直断到下次重连。
            // 只回收与本次 `NewProxy` 冲突的暂停会话，不影响其他正在等待
            // 续传的客户端；续传命中（`is_resumed_session()`）不能去回收
            // 别的暂停会话，但注册失败本身仍要短暂重试（Round 15：旧 UDP
            // listener / 读循环的异步退出可能让重绑短暂 EADDRINUSE）。
            // 只有**真实资源冲突**才回收；像 tcpmux multiplexer 非法这种
            // 非冲突失败不能顺手清掉占着同域名的暂停会话。回收也只限同一
            // user 的暂停会话（见 `Registry::reclaim_suspended_conflicts`）。
            let conflict = is_resource_conflict(&first_err);
            let resumed_conflict = conflict && client.is_resumed_session();
            let reclaimed = if resumed_conflict || !conflict {
                0
            } else {
                let auto_ports = effective_auto_ports(cfg, role);
                registry.reclaim_suspended_conflicts(cfg, &client.user, auto_ports.as_deref(), &m)
            };
            if !resumed_conflict && reclaimed == 0 {
                Err(first_err)
            } else {
                if reclaimed > 0 {
                    info!(
                        proxy = %name,
                        reclaimed,
                        first_error = %first_err,
                        "新会话注册撞上暂停会话遗留资源，已回收旧会话并重试"
                    );
                } else {
                    info!(
                        proxy = %name,
                        first_error = %first_err,
                        "续传注册遇到资源冲突，等待旧资源释放后重试"
                    );
                }
                // 旧监听器是 `AbortHandle::abort()` 异步回收的：即便
                // `register_proxy` 已经 await 过自己摘掉的 listener，被回收的
                // 暂停会话 / 端口仍要等任务真正退出。短暂重试，最多约 200ms。
                let mut last_err = first_err;
                let mut registered = None;
                for attempt in 0..10 {
                    match register_proxy_with_resume_port(
                        cfg,
                        registry,
                        client,
                        &m,
                        resume_udp_auto_port,
                    )
                    .await
                    {
                        Ok(outcome) => {
                            registered = Some(outcome);
                            break;
                        }
                        Err(e) => {
                            last_err = e;
                            if attempt + 1 < 10 {
                                tokio::time::sleep(Duration::from_millis(20)).await;
                            }
                        }
                    }
                }
                match registered {
                    Some(outcome) => Ok(outcome),
                    None => Err(last_err),
                }
            }
        }
    };
    let (resp, registered) = match outcome {
        Ok(outcome) => {
            if !outcome.adopted {
                registry.metrics().proxies_total.inc();
                registry.metrics().proxies_active.inc();
            }
            let remote_addr = outcome.remote_addr;
            info!(proxy = %name, port, remote = %remote_addr, "代理注册成功");
            registry.audit().record(
                crate::audit::AuditEvent::new(crate::audit::kind::PROXY_ADD, true)
                    .client(run_id.to_string())
                    .user(client.user.clone())
                    .ip(peer.ip().to_string())
                    .target(name.clone())
                    .detail(format!(
                        "type={} remote_port={port} remote={remote_addr}",
                        m.proxy_type
                    )),
            );
            (
                NewProxyResp {
                    proxy_name: name.clone(),
                    request_id: request_id.clone(),
                    remote_addr,
                    ..Default::default()
                },
                Some(m),
            )
        }
        Err(e) => {
            registry.metrics().proxy_failures.inc();
            warn!(proxy = %name, port, "代理注册失败：{e:#}");
            (
                NewProxyResp {
                    proxy_name: name.clone(),
                    request_id: request_id.clone(),
                    // 同上：`detailedErrorsToClient = false` 时只回短句；
                    // 长名不重复进 error，避免回包超帧。
                    error: new_proxy_error_to_client(cfg, &name, &e.to_string()),
                    ..Default::default()
                },
                None,
            )
        }
    };
    let resp = fit_new_proxy_resp(resp, control_message_body_limit(conn));
    send_control_msg(conn, &FrpMessage::NewProxyResp(resp)).await?;
    Ok(registered)
}

/// `Ping` 阶段：插件闸 + 心跳凭证复核。
///
/// 返回 `Ok(true)` 表示原分支里的 `break`（主动断开且禁止续传），
/// `Ok(false)` 表示继续循环。`allow_resume` 由调用方持有并原样传引用，
/// 保证置 false 的时点与原先一致。
#[allow(clippy::too_many_arguments)]
async fn handle_ping(
    conn: &mut FrpConn,
    mut p: frpx_common::frp::msg::Ping,
    client: &Arc<ClientState>,
    cfg: &Arc<ServerConfig>,
    registry: &Arc<Registry>,
    run_id: &str,
    login: &Login,
    peer: SocketAddr,
    sec: &Arc<crate::guard::SecurityContext>,
    allow_resume: &mut bool,
) -> Result<bool> {
    // 官方 `[[httpPlugins]]`：Ping。插件可以拒绝心跳
    // （管理端强制下线）或改写心跳内容。
    if !registry.plugins().is_empty() {
        let plugins = registry.plugins();
        let user = frpx_common::plugin::user_info(login, run_id);
        let content = frpx_common::plugin::content_with_user(&p, user)?;
        let parsed = match plugins
            .handle_mutable(frpx_common::plugin::OP_PING, content)
            .await
        {
            Ok(v) => serde_json::from_value::<frpx_common::frp::msg::Ping>(v).map_err(|e| {
                format!(
                    "send {} request to plugin error: 插件返回的 Ping 内容无法解析：{e}",
                    frpx_common::plugin::OP_PING
                )
            }),
            Err(e) => Err(e.to_string()),
        };
        match parsed {
            Ok(new_ping) => p = new_ping,
            Err(e) => {
                warn!("HTTP 插件拒绝心跳或返回无法解析的内容，断开控制连接：{e}");
                *allow_resume = false;
                let _ = send_control_msg(
                    conn,
                    &FrpMessage::Pong(Pong {
                        error: cfg.error_to_client("invalid ping", &e),
                    }),
                )
                .await;
                return Ok(true);
            }
        }
    }
    // `additionalScopes` 含 HeartBeats 时，每个心跳上的凭证都要复核：
    // token 模式比 `auth_key(token, ts)` 并查时间戳新鲜性，OIDC 验签且
    // subject 与登录时一致。判据**与 auth method 无关**（官方 token / OIDC
    // 的 VerifyPing 都只看这个 scope）。少了这一步，"登录时验过一次"就
    // 等于之后永久信任。
    if sec.auth_cfg.check_heartbeats() {
        if let Err(e) = sec.verify_followup(&p.privilege_key, p.timestamp, "心跳", run_id) {
            registry.audit().record(
                crate::audit::AuditEvent::new(crate::audit::kind::LOGIN_DENIED, false)
                    .client(run_id.to_string())
                    .user(client.user.clone())
                    .ip(peer.ip().to_string())
                    .detail(format!("心跳凭证复核失败：{e:#}")),
            );
            warn!("心跳凭证复核失败，断开控制连接：{e:#}");
            *allow_resume = false;
            // 先回一条带错误的 Pong 再断，客户端才拿得到原因；
            // 短句与官方 `handlePing` 的 summary 逐字一致
            // （官方那边同样受 detailedErrorsToClient 控制）。
            let _ = send_control_msg(
                conn,
                &FrpMessage::Pong(Pong {
                    error: cfg.error_to_client("invalid ping", &e.to_string()),
                }),
            )
            .await;
            return Ok(true);
        }
    }
    send_control_msg(conn, &FrpMessage::Pong(Pong::default())).await?;
    Ok(false)
}

/// `CloseProxy` 阶段：审计、visitor / vhost / 端口回收与插件通知。
///
/// 与内联分支逐行等价（含 `proxies_active` 只在确实摘掉后才递减）。
async fn handle_close(
    client: &Arc<ClientState>,
    m: frpx_common::frp::msg::CloseProxy,
    registry: &Arc<Registry>,
    run_id: &str,
    login: &Login,
    peer: SocketAddr,
) -> Result<()> {
    info!(proxy = %m.proxy_name, "客户端关闭代理");
    // `proxies_active.dec()`
    //   **不能无条件执行**。
    //
    // 原先它在这里就先减了，而下面 `stop_proxy` 可能返回 `None`
    // （名字拼错、重复发、发别人的名字）—— 那种情况下什么都没
    // 清理，gauge 却已经减了一次。
    //
    // 攻击：任意客户端反复发 `CloseProxy`，每次让 gauge 减 1
    // ⇒ 变成负数并持续走低，面板显示"生效代理 -37"，
    // 管理员据此发现异常的能力被破坏。
    //
    // 正确写法是"确实摘掉了才减"，与 `admin.rs` 那条对齐。
    registry.audit().record(
        crate::audit::AuditEvent::new(crate::audit::kind::PROXY_REMOVE, true)
            .client(run_id.to_string())
            .user(client.user.clone())
            .ip(peer.ip().to_string())
            .target(m.proxy_name.clone())
            .detail("客户端主动关闭"),
    );
    // stcp / xtcp 的代理名
    //
    // 同样必须带上发起方的 client ——
    //   只按名字摘会摘掉别的租户的同名 visitor 记录（跨租户 DoS）。
    // 这是 H1 修复漏掉的第二处（同一根因）。
    registry.visitors.remove(client, &m.proxy_name);
    // 客户端主动关代理时，它占的 http/https 域名也得摘掉，
    // 否则域名会一直被占着、重连注册同一个域名会被判冲突
    //
    // 必须带上**发起方**的 client ——
    //   只按名字摘会把别的租户的同名路由一起摘掉（跨租户 DoS）。
    if let Some(t) = registry.vhosts() {
        t.remove_proxy(client, &m.proxy_name);
    }
    // tcp / udp 的公网端口同理：客户端这边只是记账，
    // 端口是注册表管的，必须显式还回去
    //
    // `dec()` 挪到这里 —— **确实摘掉了才减**。
    // `stop_proxy` 会把代理从表里摘掉，协议要在它之前取。
    let proxy_type = client.proxy_type(&m.proxy_name);
    let proto = crate::registry::PortProtocol::for_proxy_type(&proxy_type);
    let existed = client.has_proxy(&m.proxy_name);
    // `stop_proxy` 返回 `None` **不一定**表示代理不存在：`http` / `https` /
    // `tcpmux` / `stcp` / `xtcp` / `sudp` 没有公网端口，成功摘除也返回 None。
    // 旧代码只在 `Some(port)` 分支 `proxies_active.dec()`，因此客户端主动关闭
    // 这类代理时 gauge 不回落（只能等整条控制连接断开才被 cleanup 兜底）。
    // 官方 `frp_server_proxy_counts` 以真实在线代理表为准，这里同步修正旧 gauge。
    let released_port = client.stop_proxy(&m.proxy_name);
    if existed {
        registry.metrics().proxies_active.dec();
        registry.note_proxy_closed(&m.proxy_name);
        if let Some(port) = released_port {
            registry.release_port(proto, port, client, &m.proxy_name);
        }
        // Round 22 Finding 2：关闭代理后立刻释放其 NLink 限流桶（否则要等
        // 空闲 TTL）。对 stcp/xtcp 这类无公网端口的代理，`stop_proxy`
        // 的返回值是 `None`，所以这里用 `existed` 而不是端口分支判断。
        registry.forget_nlink_rate_bucket(&client.user, &m.proxy_name);
    } else {
        // 名字对不上：什么都没清理。留一条 debug 便于排查
        // （不改指标 —— 这正是 M8 的修法）。
        debug!(proxy = %m.proxy_name, "CloseProxy 的名字不在本客户端的表里，未做任何清理");
    }
    // 官方 `[[httpPlugins]]`：CloseProxy 是**通知型** op，
    // 插件失败/拒绝只记日志，不影响本地清理（官方同语义）。
    if !registry.plugins().is_empty() {
        let plugins = registry.plugins();
        let user = frpx_common::plugin::user_info(login, run_id);
        let content = frpx_common::plugin::content_with_user(&m, user)?;
        plugins
            .notify(frpx_common::plugin::OP_CLOSE_PROXY, content)
            .await;
    }
    Ok(())
}

/// `CtrlCmd::RequestWork` 阶段：按协商结果发 `BatchReq` 或单字节 `ReqWorkConn`。
async fn handle_req_work_conn(conn: &mut FrpConn, client: &Arc<ClientState>) -> Result<()> {
    // NLink 批量：并发用户 >1 且协商了能力时，一条帧换 N 条连接。
    // 条件不满足就退回原来的一字节 `ReqWorkConn`。
    if let Some(n) = client.take_batch_request() {
        let frame = frpx_common::nlink::Frame::new(frpx_common::nlink::FrameKind::BatchReq).with(
            frpx_common::nlink::frame::TAG_COUNT,
            n.to_be_bytes().to_vec(),
        );
        debug!(count = n, "用一条 BatchReq 向客户端要工作连接");
        send_control_nlink(conn, &frame).await?;
    } else {
        send_control_msg(conn, &FrpMessage::ReqWorkConn).await?;
    }
    Ok(())
}

/// 把 ResumeResp 的 `TAG_DETAIL` 代理名单裁到 `budget` 字节以内。
///
/// 只按**整行（代理名）边界**截断，不切 UTF-8 字符；只有单个代理名本身就
/// 超过预算时才会在字符边界处截短。`budget == 0` 返回空列表。
///
/// 为什么需要：`nlink::frame::MAX_FRAME`（8192）是单帧硬上限，而 ResumeResp
/// 的 detail 是所有恢复代理名用 `\n` 拼起来的。代理多的会话会直接超过它，
/// `send_nlink` 返回 "扩展帧过大" —— 但那条 detail 只用于信息展示，不该让
/// 续传失败。裁到帧预算内（按名字边界）比让整条 ResumeResp 发送失败好。
pub(super) fn bounded_resume_detail(names: &[String], budget: usize) -> Vec<u8> {
    if budget == 0 {
        return Vec::new();
    }
    let mut out = String::new();
    for name in names {
        let add = name.len() + usize::from(!out.is_empty());
        if out.len() + add > budget {
            if out.is_empty() {
                // 单个名字就超预算：尽量保留一个合法 UTF-8 前缀。
                let mut end = budget.min(name.len());
                while !name.is_char_boundary(end) {
                    end -= 1;
                }
                out.push_str(&name[..end]);
            }
            break;
        }
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(name);
    }
    out.into_bytes()
}

/// `NewProxy` 的确定性指纹（续传复用判据）。
///
/// **不能用 `serde_json::to_string(m)`**：`metas` / `headers` 等是
/// `HashMap`，每次构造的随机种子不同，序列化顺序会变 —— 同一份配置两次
/// 算出的字符串不同，续传就永远复用不了，随后重新 bind 直接 `EADDRINUSE`。
/// 这里把所有集合排序后再做结构化序列化，保证跨进程、跨重启稳定。
///
/// 之前是 `format!` 拼接：map 用 `&` 连接 `k=v`、list 用 `,` 连接，且
/// 键 / 值 / 元素都不转义。于是 `headers={"a":"b","c":"d"}` 与
/// `headers={"a":"b&c=d"}` 都得到 `a=b&c=d`；`allow_users=["a","b"]` 与
/// `["a,b"]` 都得到 `a,b`；`locations=["/a","/b"]` 与 `["/a,b"]` 都得到
/// `/a,/b`。续传时 `register_proxy` 会误判配置未变而 `adopted`，继续复用
/// 旧监听器 / 旧 vhost 路由（旧 header 改写、旧 locations、旧 allow_users）。
///
/// 现在改用「排序后的结构 + `serde_json`」：JSON 字符串自带引号 / 转义，
/// map 与 list 有明确的容器边界，不同字段再也不会拼出同一个串。字段集合
/// 与旧实现一一对应（只是编码方式变了，判据语义不变）。
pub(crate) fn proxy_signature(m: &frpx_common::frp::msg::NewProxy) -> String {
    use std::collections::BTreeMap;

    #[derive(serde::Serialize)]
    struct CanonicalProxy<'a> {
        proxy_name: &'a str,
        proxy_type: &'a str,
        use_encryption: bool,
        use_compression: bool,
        bandwidth_limit: &'a str,
        bandwidth_limit_mode: &'a str,
        group: &'a str,
        group_key: &'a str,
        metas: BTreeMap<&'a str, &'a str>,
        annotations: BTreeMap<&'a str, &'a str>,
        remote_port: u16,
        custom_domains: Vec<&'a str>,
        subdomain: &'a str,
        locations: Vec<&'a str>,
        http_user: &'a str,
        http_pwd: &'a str,
        host_header_rewrite: &'a str,
        headers: BTreeMap<&'a str, &'a str>,
        response_headers: BTreeMap<&'a str, &'a str>,
        route_by_http_user: &'a str,
        multiplexer: &'a str,
        sk: &'a str,
        allow_users: Vec<&'a str>,
    }

    fn sorted_map(m: &std::collections::HashMap<String, String>) -> BTreeMap<&str, &str> {
        // BTreeMap 会把键按字典序排好，不受 HashMap 迭代顺序影响。
        m.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect()
    }
    fn sorted_vec(v: &[String]) -> Vec<&str> {
        let mut out: Vec<&str> = v.iter().map(String::as_str).collect();
        out.sort_unstable();
        out
    }

    serde_json::to_string(&CanonicalProxy {
        proxy_name: &m.proxy_name,
        proxy_type: &m.proxy_type,
        use_encryption: m.use_encryption,
        use_compression: m.use_compression,
        bandwidth_limit: &m.bandwidth_limit,
        bandwidth_limit_mode: &m.bandwidth_limit_mode,
        group: &m.group,
        group_key: &m.group_key,
        metas: sorted_map(&m.metas),
        annotations: sorted_map(&m.annotations),
        remote_port: m.remote_port,
        custom_domains: sorted_vec(&m.custom_domains),
        subdomain: &m.subdomain,
        locations: sorted_vec(&m.locations),
        http_user: &m.http_user,
        http_pwd: &m.http_pwd,
        host_header_rewrite: &m.host_header_rewrite,
        headers: sorted_map(&m.headers),
        response_headers: sorted_map(&m.response_headers),
        route_by_http_user: &m.route_by_http_user,
        multiplexer: &m.multiplexer,
        sk: &m.sk,
        allow_users: sorted_vec(&m.allow_users),
    })
    .expect("NewProxy 的规范字段都是可 JSON 序列化的基本类型")
}

#[cfg(test)]
mod tests {
    //! Round 6 回归：重启 / 失败续传回收暂停会话；续传指纹的边界字符碰撞。
    //!
    //! 用真实的 `handle_control` + duplex 控制连接驱动 NLink `resume` 分支：
    //! 首连注册 → 断开（进入 `Registry::suspended`）→ 新连接重登 / 续传，
    //! 断言新会话能重新注册同一端口 / 域名，且 NLink 合法续传路径不受影响。

    use super::*;
    use crate::{
        pool::{ClientState, CtrlCmd},
        vhost::{VhostKind, VhostTable},
    };
    use frpx_common::{
        frp::{
            conn::{ConnEvent, FrpConn, NLinkState},
            msg::{self, CloseProxy, FrpMessage, Login, NewProxy, NewProxyResp, ServerCmdResp},
            WireVersion,
        },
        nlink::{
            session::{ConnectionId, TraceId},
            Caps, CAP_RESUME, CAP_RESUME_TOKEN,
        },
        security::Role,
    };
    use std::{
        collections::HashMap,
        pin::Pin,
        sync::Arc,
        task::{Context, Poll},
    };
    use tokio::{
        io::{AsyncRead, AsyncWrite, ReadBuf},
        sync::mpsc,
        task::JoinHandle,
        time::{timeout, Duration},
    };

    fn test_cfg(vhost_http_port: Option<u16>) -> Arc<ServerConfig> {
        Arc::new(ServerConfig {
            bind_addr: "127.0.0.1".into(),
            nlink: frpx_common::nlink::ServerNLinkConfig {
                enable: true,
                features: vec!["resume".into()],
                resume_ttl: 60,
                ..Default::default()
            },
            vhost_http_port,
            ..Default::default()
        })
    }

    fn test_registry(cfg: &Arc<ServerConfig>) -> Arc<Registry> {
        let registry = Arc::new(Registry::unlimited());
        registry.set_nlink(Arc::new(crate::nlink::NLinkRuntime::from_config(
            cfg,
            "round6-test-secret",
        )));
        registry
    }

    fn nlink_state(session: ConnectionId, resume: bool, resume_token: Option<&str>) -> NLinkState {
        // 与当前客户端一致：启用 resume 时自动声明 resume-token 子能力，
        // 所以默认测试会话走“一次性令牌强制出示”的新路径；需要旧式回退的
        // 用例自己把 caps 改回 `Caps(CAP_RESUME)`。
        let mut st = NLinkState::new(
            Caps(CAP_RESUME | CAP_RESUME_TOKEN),
            session,
            TraceId::random(),
        );
        st.resume = resume;
        st.resume_token = resume_token.map(str::to_string);
        st
    }

    /// 旧客户端（0.7.11 及更早）协商出的能力交集：只有 `CAP_RESUME`，
    /// 不认识 Round 23 新增的 `CAP_RESUME_TOKEN`；但 0.7.2 起它们仍会
    /// 回传旧服务端签发的一次性令牌。
    fn legacy_nlink_state(
        session: ConnectionId,
        resume: bool,
        resume_token: Option<&str>,
    ) -> NLinkState {
        let mut st = nlink_state(session, resume, resume_token);
        st.caps = Caps(CAP_RESUME);
        st
    }

    /// 一条已进入 `handle_control` 的服务端会话 + 对应的测试客户端连接。
    struct Session {
        task: JoinHandle<Result<()>>,
        conn: FrpConn,
    }

    async fn spawn_session(
        cfg: &Arc<ServerConfig>,
        registry: &Arc<Registry>,
        run_id: &str,
        user: &str,
        client_id: &str,
        st: NLinkState,
    ) -> Session {
        spawn_session_with_role(
            cfg,
            registry,
            run_id,
            user,
            client_id,
            Role::unrestricted(),
            st,
        )
        .await
    }

    /// 同 [`spawn_session`]，但使用指定的 RBAC 角色（用于 `maxProxies` 等配额回归）。
    async fn spawn_session_with_role(
        cfg: &Arc<ServerConfig>,
        registry: &Arc<Registry>,
        run_id: &str,
        user: &str,
        client_id: &str,
        role: Role,
        st: NLinkState,
    ) -> Session {
        let login = Login {
            user: user.to_string(),
            client_id: client_id.to_string(),
            ..Default::default()
        };
        spawn_session_with_login_role(cfg, registry, run_id, login, role, st).await
    }

    async fn spawn_session_with_login(
        cfg: &Arc<ServerConfig>,
        registry: &Arc<Registry>,
        run_id: &str,
        login: Login,
        st: NLinkState,
    ) -> Session {
        spawn_session_with_login_role(cfg, registry, run_id, login, Role::unrestricted(), st).await
    }

    async fn spawn_session_with_login_role(
        cfg: &Arc<ServerConfig>,
        registry: &Arc<Registry>,
        run_id: &str,
        login: Login,
        role: Role,
        st: NLinkState,
    ) -> Session {
        let (server_io, client_io) = tokio::io::duplex(64 * 1024);
        let mut server = FrpConn::new(Box::pin(server_io), WireVersion::V1);
        let mut client = FrpConn::new(Box::pin(client_io), WireVersion::V1);
        // 握手阶段由 conn.rs 写进 conn.nlink()；这里直接构造等价状态。
        server.enable_nlink(st.clone());
        client.enable_nlink(st);
        let task = tokio::spawn(handle_control(
            server,
            login,
            run_id.to_string(),
            false,
            Default::default(),
            WireVersion::V1,
            "127.0.0.1:40000".parse().unwrap(),
            role,
            cfg.clone(),
            registry.clone(),
            None,
        ));
        Session { task, conn: client }
    }

    /// 与 [`spawn_session`] 相同，但控制连接走真实 TCP，并把客户端侧设为
    /// `SO_LINGER=0`：drop 时会发送 RST，服务端读到的是一次真实的异常控制
    /// 连接错误（`ConnectionReset`），而不是干净的 `ConnEvent::Closed`。
    ///
    /// 用于模拟 `tcpMux = false` 下控制连接被对端 abrupt reset 的路径。
    async fn spawn_session_over_tcp(
        cfg: &Arc<ServerConfig>,
        registry: &Arc<Registry>,
        run_id: &str,
        user: &str,
        client_id: &str,
        st: NLinkState,
    ) -> Session {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("绑定测试 TCP 监听器");
        let addr = listener.local_addr().expect("取监听地址");
        let accept = tokio::spawn(async move { listener.accept().await.expect("accept").0 });
        let client_stream = tokio::net::TcpStream::connect(addr)
            .await
            .expect("连接测试控制端口");
        client_stream
            .set_zero_linger()
            .expect("设置 SO_LINGER=0（drop 时发送 RST）");
        let server_stream = accept.await.expect("accept 任务不应 panic");

        let mut server = FrpConn::new(Box::pin(server_stream), WireVersion::V1);
        let mut client = FrpConn::new(Box::pin(client_stream), WireVersion::V1);
        server.enable_nlink(st.clone());
        client.enable_nlink(st);
        let login = Login {
            user: user.to_string(),
            client_id: client_id.to_string(),
            ..Default::default()
        };
        let task = tokio::spawn(handle_control(
            server,
            login,
            run_id.to_string(),
            false,
            Default::default(),
            WireVersion::V1,
            "127.0.0.1:40000".parse().unwrap(),
            Role::unrestricted(),
            cfg.clone(),
            registry.clone(),
            None,
        ));
        Session { task, conn: client }
    }

    impl Session {
        /// 发送一条 `NewProxy`，跳过扩展帧，等对应的 `NewProxyResp`。
        async fn proxy(&mut self, m: NewProxy) -> NewProxyResp {
            self.conn
                .send_msg(&FrpMessage::NewProxy(m))
                .await
                .expect("发送 NewProxy");
            timeout(Duration::from_secs(5), async {
                loop {
                    match self.conn.recv_event().await.expect("读取控制消息") {
                        ConnEvent::NLink(_) => continue,
                        ConnEvent::Msg(msg) => match *msg {
                            FrpMessage::NewProxyResp(r) => return r,
                            other => panic!("等待 NewProxyResp 时收到 {}", other.name()),
                        },
                        ConnEvent::Closed => panic!("收到 NewProxyResp 前控制连接已关闭"),
                    }
                }
            })
            .await
            .expect("等待 NewProxyResp 超时")
        }

        /// 发一条 `Ping` 并读回 `Pong`（跳过 NLink 扩展帧）。
        async fn ping(&mut self) -> frpx_common::frp::msg::Pong {
            self.ping_with(frpx_common::frp::msg::Ping::default()).await
        }

        /// 发一条指定内容的 `Ping` 并读回 `Pong`（心跳凭证 scope 回归用）。
        async fn ping_with(
            &mut self,
            ping: frpx_common::frp::msg::Ping,
        ) -> frpx_common::frp::msg::Pong {
            self.conn
                .send_msg(&FrpMessage::Ping(ping))
                .await
                .expect("发送 Ping");
            timeout(Duration::from_secs(5), async {
                loop {
                    match self.conn.recv_event().await.expect("读取控制消息") {
                        ConnEvent::NLink(_) => continue,
                        ConnEvent::Msg(msg) => match *msg {
                            FrpMessage::Pong(p) => return p,
                            other => panic!("等待 Pong 时收到 {}", other.name()),
                        },
                        ConnEvent::Closed => panic!("收到 Pong 前控制连接已关闭"),
                    }
                }
            })
            .await
            .expect("等待 Pong 超时")
        }

        /// 关闭客户端一侧控制连接，等 `handle_control` 退出。
        ///
        /// 开了 `resume` 的会话此时会进入 `Registry::suspended`（TTL 内保留
        /// 监听器 / 端口 / 路由 / visitor），正是本组回归的起点。
        async fn close(self) {
            let Session { task, conn } = self;
            drop(conn);
            timeout(Duration::from_secs(5), task)
                .await
                .expect("控制任务未在超时内退出")
                .expect("控制任务 panic")
                .expect("handle_control 应正常返回");
        }
    }

    async fn wait_registered(registry: &Registry, run_id: &str) -> Arc<ClientState> {
        for _ in 0..400 {
            if let Some(c) = registry.get(run_id) {
                return c;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("客户端 {run_id} 未在超时内登记");
    }

    fn free_tcp_port() -> u16 {
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("取临时端口");
        let port = l.local_addr().unwrap().port();
        drop(l);
        port
    }

    fn tcp_proxy(name: &str, port: u16) -> NewProxy {
        NewProxy {
            proxy_name: name.into(),
            proxy_type: "tcp".into(),
            remote_port: port,
            ..Default::default()
        }
    }

    fn tcpmux_proxy(name: &str, domain: &str, multiplexer: &str) -> NewProxy {
        NewProxy {
            proxy_name: name.into(),
            proxy_type: "tcpmux".into(),
            custom_domains: vec![domain.into()],
            multiplexer: multiplexer.into(),
            ..Default::default()
        }
    }

    /// 从控制连接读出下一条 NLink Identity 帧并返回令牌。
    async fn read_identity_token(conn: &mut FrpConn) -> String {
        let frame = timeout(Duration::from_secs(5), async {
            loop {
                match conn.recv_event().await.expect("读取控制消息") {
                    ConnEvent::NLink(f) if f.kind == frpx_common::nlink::FrameKind::Identity => {
                        return f;
                    }
                    ConnEvent::NLink(_) | ConnEvent::Msg(_) => continue,
                    ConnEvent::Closed => panic!("等待 Identity 前控制连接已关闭"),
                }
            }
        })
        .await
        .expect("等待 Identity 帧超时");
        frame
            .tlvs
            .get_str(frpx_common::nlink::frame::TAG_IDENTITY)
            .expect("Identity 帧应带令牌")
    }

    /// 从控制连接读出下一条 NLink ResumeResp 里的续传令牌。
    ///
    /// 超时放宽到 8s：长会话刷新测试要等 5s tick，别让辅助函数的 5s
    /// 超时比 tick 还紧。
    async fn read_resume_token(conn: &mut FrpConn) -> String {
        let frame = timeout(Duration::from_secs(8), async {
            loop {
                match conn.recv_event().await.expect("读取控制消息") {
                    ConnEvent::NLink(f) if f.kind == frpx_common::nlink::FrameKind::ResumeResp => {
                        return f;
                    }
                    ConnEvent::NLink(_) | ConnEvent::Msg(_) => continue,
                    ConnEvent::Closed => panic!("等待 ResumeResp 前控制连接已关闭"),
                }
            }
        })
        .await
        .expect("等待 ResumeResp 帧超时");
        frame
            .tlvs
            .get_str(frpx_common::nlink::frame::TAG_RESUME_TOKEN)
            .expect("ResumeResp 应带续传令牌")
            .to_string()
    }

    /// 从控制连接读出下一条 NLink ResumeResp（不校验 ok）。
    async fn read_resume_resp(conn: &mut FrpConn) -> frpx_common::nlink::Frame {
        timeout(Duration::from_secs(8), async {
            loop {
                match conn.recv_event().await.expect("读取控制消息") {
                    ConnEvent::NLink(f) if f.kind == frpx_common::nlink::FrameKind::ResumeResp => {
                        return f;
                    }
                    ConnEvent::NLink(_) | ConnEvent::Msg(_) => continue,
                    ConnEvent::Closed => panic!("等待 ResumeResp 前控制连接已关闭"),
                }
            }
        })
        .await
        .expect("等待 ResumeResp 帧超时")
    }

    fn resume_resp_ok(frame: &frpx_common::nlink::Frame) -> bool {
        frame
            .tlvs
            .get(frpx_common::nlink::frame::TAG_OK)
            .and_then(|v| v.first().copied())
            .map(|b| b != 0)
            .unwrap_or(false)
    }

    /// 固定 `client_id` 重启（新 run_id / 新 session id）：登录时按身份回收
    /// 旧暂停会话，新会话在同一端口上的 `NewProxy` 直接成功。
    #[tokio::test]
    async fn fixed_client_id_restart_within_ttl_reclaims_suspended_port() {
        let cfg = test_cfg(None);
        let registry = test_registry(&cfg);
        let port = free_tcp_port();

        let old_run = "run-fixed-old";
        let mut old = spawn_session(
            &cfg,
            &registry,
            old_run,
            "alice",
            "fixed-client",
            nlink_state(ConnectionId::random(), true, None),
        )
        .await;
        let resp = old.proxy(tcp_proxy("alice.web", port)).await;
        assert!(resp.error.is_empty(), "首连注册应成功：{}", resp.error);
        let old_client = wait_registered(&registry, old_run).await;

        old.close().await;
        assert_eq!(registry.suspended_count(), 1, "断线后应进入暂停等待续传");
        assert!(old_client.is_suspended());
        assert!(registry.get(old_run).is_none());
        assert!(
            registry.reserved_ports().contains(&port),
            "暂停期间端口应保留给旧监听器"
        );

        let new_run = "run-fixed-new";
        let mut new = spawn_session(
            &cfg,
            &registry,
            new_run,
            "alice",
            "fixed-client",
            nlink_state(ConnectionId::random(), true, None),
        )
        .await;
        let new_client = wait_registered(&registry, new_run).await;
        assert_eq!(
            registry.suspended_count(),
            0,
            "同 client_id 的全新登录应在登记前回收旧暂停会话"
        );
        assert!(
            old_client.is_stopped(),
            "旧暂停会话的监听器 / 端口必须已回收"
        );

        let resp = new.proxy(tcp_proxy("alice.web", port)).await;
        assert!(
            resp.error.is_empty(),
            "重启后同一端口必须能重新注册：{}",
            resp.error
        );
        assert!(new_client.has_proxy("alice.web"));
        assert!(registry.reserved_ports().contains(&port));
        registry.remove(new_run);
        new.close().await;
    }

    /// 续传失败（一次性令牌无效）但 run_id / client_id 相同：不能把旧的
    /// 暂停会话留在表里与新会话并存；全新登录必须回收它，`NewProxy` 才能
    /// 重新注册同一端口。
    #[tokio::test]
    async fn failed_resume_same_run_id_reclaims_suspended_session() {
        let cfg = test_cfg(None);
        let registry = test_registry(&cfg);
        let port = free_tcp_port();

        let run_id = "run-resume-failed";
        let mut old = spawn_session(
            &cfg,
            &registry,
            run_id,
            "alice",
            "fixed-client",
            nlink_state(ConnectionId::random(), true, None),
        )
        .await;
        let resp = old.proxy(tcp_proxy("alice.web", port)).await;
        assert!(resp.error.is_empty(), "首连注册应成功：{}", resp.error);
        let old_client = wait_registered(&registry, run_id).await;
        old.close().await;
        assert_eq!(registry.suspended_count(), 1);

        // 客户端带错一次性令牌回来（session id 是新的 / 或旧 session 的
        // 令牌校验失败）：`resumed_session == None`，按全新登录处理。
        let mut retry = spawn_session(
            &cfg,
            &registry,
            run_id,
            "alice",
            "fixed-client",
            nlink_state(ConnectionId::random(), true, Some("bogus-resume-token")),
        )
        .await;
        let retry_client = wait_registered(&registry, run_id).await;
        assert_eq!(
            registry.suspended_count(),
            0,
            "failed resume 后的全新登录应回收同 run_id 的暂停会话"
        );
        assert!(old_client.is_stopped());

        let resp = retry.proxy(tcp_proxy("alice.web", port)).await;
        assert!(
            resp.error.is_empty(),
            "failed resume 后必须能用同一端口重新注册：{}",
            resp.error
        );
        assert!(retry_client.has_proxy("alice.web"));
        registry.remove(run_id);
        retry.close().await;
    }

    /// Round 23 F1：有待用令牌的暂停会话，缺 `TAG_RESUME_TOKEN` 必须拒绝续传
    /// （ok=0），且本次失败不能取走 / 回收暂停会话；随后带正确令牌仍可续上。
    #[tokio::test]
    async fn resume_token_missing_is_rejected_and_keeps_suspended_session() {
        let cfg = test_cfg(None);
        let registry = test_registry(&cfg);
        let port = free_tcp_port();
        let session = ConnectionId::random();

        let mut old = spawn_session(
            &cfg,
            &registry,
            "run-token-old",
            "alice",
            "cid-token",
            nlink_state(session, true, None),
        )
        .await;
        let token = read_resume_token(&mut old.conn).await;
        let resp = old.proxy(tcp_proxy("alice.web", port)).await;
        assert!(resp.error.is_empty(), "首连注册应成功：{}", resp.error);
        let old_client = wait_registered(&registry, "run-token-old").await;
        old.close().await;
        assert_eq!(registry.suspended_count(), 1);

        // 不带令牌回来：token_ok=false，不能 take_suspended_if / 复用旧对象。
        let mut missing = spawn_session(
            &cfg,
            &registry,
            "run-token-missing",
            "alice",
            "cid-token",
            nlink_state(session, true, None),
        )
        .await;
        let frame = read_resume_resp(&mut missing.conn).await;
        assert!(!resume_resp_ok(&frame), "缺少一次性令牌时续传必须失败");
        assert!(
            frame
                .tlvs
                .get(frpx_common::nlink::frame::TAG_DETAIL)
                .is_none(),
            "续传未命中时不能回传受害者代理列表"
        );
        let new_session = frame
            .tlvs
            .get(frpx_common::nlink::frame::TAG_SESSION)
            .expect("协商 resume-token 时 ResumeResp 应回传实际 session id");
        assert_ne!(
            new_session,
            session.as_bytes(),
            "原 session 已被占用时必须换发新 id，不能替它签令牌"
        );
        let missing_client = wait_registered(&registry, "run-token-missing").await;
        assert!(!Arc::ptr_eq(&missing_client, &old_client));
        assert!(
            old_client.is_suspended(),
            "缺令牌的失败尝试不得取走 / 回收仍待续传的暂停会话"
        );
        assert!(registry.reserved_ports().contains(&port));
        registry.remove("run-token-missing");
        missing.close().await;

        // 带正确令牌回来：仍能命中暂停会话并复用同一个 ClientState。
        let mut resumed = spawn_session(
            &cfg,
            &registry,
            "run-token-resumed",
            "alice",
            "cid-token",
            nlink_state(session, true, Some(token.as_str())),
        )
        .await;
        let frame = read_resume_resp(&mut resumed.conn).await;
        assert!(resume_resp_ok(&frame), "带正确一次性令牌的续传必须成功");
        let resumed_client = wait_registered(&registry, "run-token-resumed").await;
        assert!(Arc::ptr_eq(&resumed_client, &old_client));
        assert!(resumed_client.has_proxy("alice.web"));
        registry.remove("run-token-resumed");
        resumed.close().await;
    }

    /// Round 23 F2：攻击者用合法登录 + 受害者在线 session id 做全新登录时，
    /// 服务端必须给他换一个随机 session id 并为新 id 签发令牌，而不是替受害者
    /// 的在线 session 签一张令牌（之后可用来续传 hijack 其监听器）。
    #[tokio::test]
    async fn fresh_login_for_foreign_online_session_gets_new_session_and_own_token() {
        let cfg = test_cfg(None);
        let registry = test_registry(&cfg);
        let port = free_tcp_port();
        let session = ConnectionId::random();

        let mut victim = spawn_session(
            &cfg,
            &registry,
            "run-f2-victim",
            "alice",
            "cid-f2",
            nlink_state(session, true, None),
        )
        .await;
        let victim_token = read_resume_token(&mut victim.conn).await;
        let resp = victim.proxy(tcp_proxy("alice.victim", port)).await;
        assert!(resp.error.is_empty(), "受害者注册应成功：{}", resp.error);
        let victim_client = wait_registered(&registry, "run-f2-victim").await;

        // 攻击者全新登录（不带 FLAG_RESUME），带受害者的 session id 与同一身份。
        let mut attacker = spawn_session(
            &cfg,
            &registry,
            "run-f2-attacker",
            "alice",
            "cid-f2",
            nlink_state(session, false, None),
        )
        .await;
        let frame = read_resume_resp(&mut attacker.conn).await;
        assert!(!resume_resp_ok(&frame), "首连预授的 ok 必须为 0");
        let new_session_bytes = frame
            .tlvs
            .get(frpx_common::nlink::frame::TAG_SESSION)
            .expect("首连预授也应回传实际 session id")
            .to_vec();
        assert_ne!(
            new_session_bytes,
            session.as_bytes(),
            "受害者 session 仍在线：必须换发新 id"
        );
        let attacker_token = frame
            .tlvs
            .get_str(frpx_common::nlink::frame::TAG_RESUME_TOKEN)
            .expect("攻击者的新会话应拿到自己的令牌");
        let new_session = ConnectionId::from_bytes(
            new_session_bytes
                .as_slice()
                .try_into()
                .expect("TAG_SESSION 必须是 16 字节"),
        );
        let rt = registry.nlink();
        assert!(
            rt.resume_key
                .verify(
                    &attacker_token,
                    new_session,
                    "alice",
                    "cid-f2",
                    std::time::SystemTime::now()
                )
                .is_ok(),
            "新令牌必须绑定换发后的 session id"
        );
        assert!(
            rt.resume_key
                .verify(
                    &attacker_token,
                    session,
                    "alice",
                    "cid-f2",
                    std::time::SystemTime::now()
                )
                .is_err(),
            "新令牌不能绑定受害者仍在线使用的 session id"
        );

        // 受害者断线 → 正常进入暂停（攻击者占用的是另一个 id，不冲突）。
        victim.close().await;
        assert_eq!(registry.suspended_count(), 1);
        assert!(victim_client.is_suspended());

        // 攻击者拿自己刚得到的令牌 + 受害者 session id 回来：不能命中。
        let mut attacker_resume = spawn_session(
            &cfg,
            &registry,
            "run-f2-attacker-resume",
            "alice",
            "cid-f2",
            nlink_state(session, true, Some(attacker_token.as_str())),
        )
        .await;
        let frame = read_resume_resp(&mut attacker_resume.conn).await;
        assert!(
            !resume_resp_ok(&frame),
            "攻击者为新 session 拿到的令牌不能续传受害者的 session"
        );
        assert!(victim_client.is_suspended(), "受害者暂停会话必须保留");
        assert!(registry.reserved_ports().contains(&port));
        registry.remove("run-f2-attacker-resume");
        attacker_resume.close().await;

        // 受害者带自己的原令牌回来：成功复用自己的代理与监听器。
        let mut resumed = spawn_session(
            &cfg,
            &registry,
            "run-f2-resumed",
            "alice",
            "cid-f2",
            nlink_state(session, true, Some(victim_token.as_str())),
        )
        .await;
        let frame = read_resume_resp(&mut resumed.conn).await;
        assert!(resume_resp_ok(&frame), "受害者带原令牌必须仍能续传");
        let resumed_client = wait_registered(&registry, "run-f2-resumed").await;
        assert!(Arc::ptr_eq(&resumed_client, &victim_client));
        assert!(resumed_client.has_proxy("alice.victim"));
        assert!(registry.reserved_ports().contains(&port));
        registry.remove("run-f2-resumed");
        resumed.close().await;
        registry.remove("run-f2-attacker");
        attacker.close().await;
    }

    /// 合法 NLink 续传仍要沿用同一个 `ClientState` / 监听器 / 端口：
    /// 同一 session id、同配置的 `NewProxy` 必须被 `adopted`，不重复计数、
    /// 不重新 bind，也不能被新加的"全新登录回收"误伤。
    #[tokio::test]
    async fn valid_nlink_resume_still_adopts_existing_listener() {
        let cfg = test_cfg(None);
        let registry = test_registry(&cfg);
        let port = free_tcp_port();
        let session = ConnectionId::random();

        let old_run = "run-valid-old";
        let mut old = spawn_session(
            &cfg,
            &registry,
            old_run,
            "alice",
            "cid-valid",
            nlink_state(session, true, None),
        )
        .await;
        // 协商了 resume-token 的会话，续传必须出示登录时下发的一次性令牌。
        let resume_token = read_resume_token(&mut old.conn).await;
        let resp = old.proxy(tcp_proxy("alice.web", port)).await;
        assert!(resp.error.is_empty(), "首连注册应成功：{}", resp.error);
        let old_client = wait_registered(&registry, old_run).await;
        assert_eq!(registry.metrics().proxies_total.get(), 1);
        old.close().await;
        assert_eq!(registry.suspended_count(), 1);

        // 同一 client_id + 同一 session id 带 resume 回来：命中 NLink 续传。
        let new_run = "run-valid-new";
        let mut resumed = spawn_session(
            &cfg,
            &registry,
            new_run,
            "alice",
            "cid-valid",
            nlink_state(session, true, Some(resume_token.as_str())),
        )
        .await;
        let resumed_client = wait_registered(&registry, new_run).await;
        assert_eq!(registry.suspended_count(), 0);
        assert!(
            Arc::ptr_eq(&resumed_client, &old_client),
            "续传必须复用同一个 ClientState / 监听器"
        );
        assert!(resumed_client.is_resumed_session());
        assert!(!old_client.is_stopped());

        let resp = resumed.proxy(tcp_proxy("alice.web", port)).await;
        assert!(
            resp.error.is_empty(),
            "续传后同配置注册应成功：{}",
            resp.error
        );
        assert_eq!(
            registry.metrics().proxies_total.get(),
            1,
            "adopted 的代理不能重复计入 proxies_total"
        );
        assert_eq!(registry.metrics().proxies_active.get(), 1);
        assert!(resumed_client.has_proxy("alice.web"));
        assert!(resumed_client.is_resumed_session());
        registry.remove(new_run);
        resumed.close().await;
    }

    /// Round 13：角色 `maxProxies` 恰好用满时的 NLink 续传必须仍然成功。
    ///
    /// 续传时客户端会重发已有代理的 `NewProxy`；它在服务端会被直接复用
    /// （同一个 `ClientState` / 监听器），并不新增名额。之前 `check_proxy`
    /// 拿的是含同名旧代理的 `client.proxy_count()`：`used == maxProxies`
    /// 命中 `used >= max` 被拒 → 客户端续传注册失败 → 随后的 ResumeCommit
    /// 对账把服务端保留的旧代理全部回收。这里同时验证：
    /// 1. 同名代理续传在满额时仍可复用；
    /// 2. 真正新增一条时配额仍然拦得住。
    #[tokio::test]
    async fn nlink_resume_at_rbac_max_proxies_reuses_existing_slot() {
        let cfg = test_cfg(None);
        let registry = test_registry(&cfg);
        let port = free_tcp_port();
        let session = ConnectionId::random();
        let role = Role {
            max_proxies: 1,
            ..Role::unrestricted()
        };

        let old_run = "run-rbac-cap-old";
        let mut old = spawn_session_with_role(
            &cfg,
            &registry,
            old_run,
            "alice",
            "cid-rbac-cap",
            role.clone(),
            nlink_state(session, true, None),
        )
        .await;
        let resume_token = read_resume_token(&mut old.conn).await;
        let resp = old.proxy(tcp_proxy("alice.web", port)).await;
        assert!(resp.error.is_empty(), "首连注册应成功：{}", resp.error);
        let old_client = wait_registered(&registry, old_run).await;
        assert_eq!(old_client.proxy_count(), 1);
        assert_eq!(role.max_proxies, 1, "前提：角色配额已用满");
        old.close().await;
        assert_eq!(registry.suspended_count(), 1);

        // 同一 session / client_id 带 resume 回来：命中原 ClientState。
        let new_run = "run-rbac-cap-new";
        let mut resumed = spawn_session_with_role(
            &cfg,
            &registry,
            new_run,
            "alice",
            "cid-rbac-cap",
            role,
            nlink_state(session, true, Some(resume_token.as_str())),
        )
        .await;
        let resumed_client = wait_registered(&registry, new_run).await;
        assert!(
            Arc::ptr_eq(&resumed_client, &old_client),
            "续传必须复用同一个 ClientState / 监听器"
        );
        assert!(resumed_client.is_resumed_session());

        let resp = resumed.proxy(tcp_proxy("alice.web", port)).await;
        assert!(
            resp.error.is_empty(),
            "maxProxies 用满时同名代理续传必须按复用放行：{}",
            resp.error
        );
        assert!(resumed_client.has_proxy("alice.web"));
        assert_eq!(resumed_client.proxy_count(), 1, "复用不能重复记账");
        assert_eq!(registry.metrics().proxies_total.get(), 1);
        assert_eq!(registry.metrics().proxies_active.get(), 1);

        // 配额仍生效：满额时再新增一条不同名的代理必须被拒。
        let extra_port = free_tcp_port();
        let resp = resumed.proxy(tcp_proxy("alice.extra", extra_port)).await;
        assert!(
            !resp.error.is_empty(),
            "maxProxies=1 时新增第二条代理应被拦截"
        );
        assert!(
            resp.error.contains("上限"),
            "错误应说明代理数达到上限：{}",
            resp.error
        );
        assert!(!resumed_client.has_proxy("alice.extra"));
        assert_eq!(resumed_client.proxy_count(), 1);

        registry.remove(new_run);
        resumed.close().await;
    }

    /// 真正重启（默认 client_id 随 pid 变、run_id / session id 全新）：登录时
    /// 身份不匹配，但 `NewProxy` 撞上旧暂停会话的端口时必须回收旧会话并
    /// 重试注册；不能像审计复现那样一直报"端口已被占用"到 TTL 之后。
    #[tokio::test]
    async fn random_identity_restart_conflicting_port_reclaims_and_retries() {
        let cfg = test_cfg(None);
        let registry = test_registry(&cfg);
        let port = free_tcp_port();

        let old_run = "run-pid-old";
        let mut old = spawn_session(
            &cfg,
            &registry,
            old_run,
            "alice",
            "client-1001",
            nlink_state(ConnectionId::random(), true, None),
        )
        .await;
        let resp = old.proxy(tcp_proxy("alice.web", port)).await;
        assert!(resp.error.is_empty(), "首连注册应成功：{}", resp.error);
        let old_client = wait_registered(&registry, old_run).await;
        old.close().await;
        assert_eq!(registry.suspended_count(), 1);

        let new_run = "run-pid-new";
        let mut new = spawn_session(
            &cfg,
            &registry,
            new_run,
            "alice",
            "client-2002",
            nlink_state(ConnectionId::random(), true, None),
        )
        .await;
        let new_client = wait_registered(&registry, new_run).await;
        assert_eq!(
            registry.suspended_count(),
            1,
            "身份不同时，登录阶段不应误回收仍可能续传的旧会话"
        );
        assert!(old_client.is_suspended());

        let resp = new.proxy(tcp_proxy("alice.web", port)).await;
        assert!(
            resp.error.is_empty(),
            "新会话撞上暂停会话端口时，回收旧会话并重试后应成功：{}",
            resp.error
        );
        assert_eq!(registry.suspended_count(), 0);
        assert!(old_client.is_stopped(), "冲突的旧暂停会话必须被回收");
        assert!(new_client.has_proxy("alice.web"));
        assert!(registry.reserved_ports().contains(&port));
        registry.remove(new_run);
        new.close().await;
    }

    /// 同上的 vhost 版本：随机身份重启后重新注册被暂停会话占用的域名，
    /// 应回收旧会话并把路由改挂到新客户端（不是继续把流量给旧对象）。
    #[tokio::test]
    async fn random_identity_restart_conflicting_vhost_reclaims_and_routes_to_new_client() {
        let cfg = test_cfg(Some(18080));
        let registry = test_registry(&cfg);
        let table = Arc::new(VhostTable::default());
        registry.attach_vhosts(table.clone());
        let domain = "restart-vhost.example";
        let m = NewProxy {
            proxy_name: "alice.site".into(),
            proxy_type: "http".into(),
            custom_domains: vec![domain.into()],
            ..Default::default()
        };

        let old_run = "run-vhost-old";
        let mut old = spawn_session(
            &cfg,
            &registry,
            old_run,
            "alice",
            "client-vh-old",
            nlink_state(ConnectionId::random(), true, None),
        )
        .await;
        let resp = old.proxy(m.clone()).await;
        assert!(
            resp.error.is_empty(),
            "首个 vhost 注册应成功：{}",
            resp.error
        );
        let old_client = wait_registered(&registry, old_run).await;
        let route = table
            .lookup(domain, "/", None, VhostKind::Http)
            .expect("旧路由应存在")
            .0;
        assert!(Arc::ptr_eq(&route.client, &old_client));
        old.close().await;
        assert_eq!(registry.suspended_count(), 1);

        let new_run = "run-vhost-new";
        let mut new = spawn_session(
            &cfg,
            &registry,
            new_run,
            "alice",
            "client-vh-new",
            nlink_state(ConnectionId::random(), true, None),
        )
        .await;
        let new_client = wait_registered(&registry, new_run).await;
        assert_eq!(registry.suspended_count(), 1);

        let resp = new.proxy(m).await;
        assert!(
            resp.error.is_empty(),
            "新会话撞上暂停会话域名时，回收旧会话并重试后应成功：{}",
            resp.error
        );
        assert_eq!(registry.suspended_count(), 0);
        assert!(old_client.is_stopped());
        let route = table
            .lookup(domain, "/", None, VhostKind::Http)
            .expect("新路由应存在")
            .0;
        assert!(
            Arc::ptr_eq(&route.client, &new_client),
            "域名路由必须改挂到新会话，不能继续指向被回收的旧对象"
        );
        registry.remove(new_run);
        new.close().await;
    }

    /// 续传指纹：`headers` / `response_headers` / `locations` / `allow_users`
    /// 里的 `&` `=` `,` 不能让两种不同配置得到同一个指纹。
    #[test]
    fn proxy_signature_is_collision_free_for_delimited_fields() {
        let base = NewProxy {
            proxy_name: "alice.web".into(),
            proxy_type: "http".into(),
            remote_port: 28080,
            custom_domains: vec!["collision.example".into()],
            ..Default::default()
        };

        // headers={"a":"b","c":"d"} vs headers={"a":"b&c=d"}
        let mut old_headers = base.clone();
        old_headers.headers = HashMap::from([
            ("a".to_string(), "b".to_string()),
            ("c".to_string(), "d".to_string()),
        ]);
        let mut new_headers = base.clone();
        new_headers.headers = HashMap::from([("a".to_string(), "b&c=d".to_string())]);
        assert_ne!(
            proxy_signature(&old_headers),
            proxy_signature(&new_headers),
            "headers 的 & / = 不得与多个键值对碰撞"
        );

        // response_headers 同样有边界字符
        let mut old_resp = base.clone();
        old_resp.response_headers = HashMap::from([
            ("x".to_string(), "1".to_string()),
            ("y".to_string(), "2".to_string()),
        ]);
        let mut new_resp = base.clone();
        new_resp.response_headers = HashMap::from([("x".to_string(), "1&y=2".to_string())]);
        assert_ne!(proxy_signature(&old_resp), proxy_signature(&new_resp));

        // locations=["/a","/b"] vs locations=["/a,b"]
        let mut old_loc = base.clone();
        old_loc.locations = vec!["/a".into(), "/b".into()];
        let mut new_loc = base.clone();
        new_loc.locations = vec!["/a,b".into()];
        assert_ne!(
            proxy_signature(&old_loc),
            proxy_signature(&new_loc),
            "locations 的逗号不得与多个路径碰撞"
        );

        // allow_users=["a","b"] vs allow_users=["a,b"]
        let mut old_allow = base.clone();
        old_allow.allow_users = vec!["a".into(), "b".into()];
        let mut new_allow = base.clone();
        new_allow.allow_users = vec!["a,b".into()];
        assert_ne!(
            proxy_signature(&old_allow),
            proxy_signature(&new_allow),
            "allow_users 的逗号不得与多个用户碰撞"
        );

        // 只是顺序不同仍是同一份配置（规范化排序不能丢）。
        let mut reordered = old_headers.clone();
        reordered.headers = HashMap::from([
            ("c".to_string(), "d".to_string()),
            ("a".to_string(), "b".to_string()),
        ]);
        assert_eq!(proxy_signature(&old_headers), proxy_signature(&reordered));
        let mut reordered_allow = old_allow.clone();
        reordered_allow.allow_users = vec!["b".into(), "a".into()];
        assert_eq!(
            proxy_signature(&old_allow),
            proxy_signature(&reordered_allow)
        );
    }

    fn plain_client(
        registry: &Registry,
        user: &str,
        client_id: &str,
        run_id: &str,
    ) -> (Arc<ClientState>, mpsc::UnboundedSender<CtrlCmd>) {
        let (tx, rx) = mpsc::unbounded_channel::<CtrlCmd>();
        std::mem::forget(rx);
        let (conn, backlog, proxy) = registry.limits().per_client();
        let client = Arc::new(ClientState::new(
            run_id.into(),
            client_id.into(),
            user.into(),
            tx.clone(),
            Duration::from_secs(60),
            Duration::from_secs(10),
            Default::default(),
            false,
            WireVersion::V1,
            conn,
            backlog,
            0,
            proxy,
            "127.0.0.1".parse().unwrap(),
        ));
        (client, tx)
    }

    /// 续传时改了会与旧编码碰撞的配置：`register_proxy` 必须走重新注册，
    /// 不能 `adopted` 旧路由（否则新的 locations / headers / allow_users 不生效）。
    #[tokio::test]
    async fn resumed_client_reregisters_when_delimited_fields_change() {
        let cfg = test_cfg(Some(18081));
        let registry = Arc::new(Registry::unlimited());
        let table = Arc::new(VhostTable::default());
        registry.attach_vhosts(table.clone());

        let (client, tx) = plain_client(&registry, "alice", "cid-resume", "run-resume-1");
        let old = NewProxy {
            proxy_name: "alice.site".into(),
            proxy_type: "http".into(),
            custom_domains: vec!["resume-collision.example".into()],
            locations: vec!["/a".into(), "/b".into()],
            headers: HashMap::from([("a".into(), "b".into()), ("c".into(), "d".into())]),
            ..Default::default()
        };
        let first = register_proxy(&cfg, &registry, &client, &old)
            .await
            .expect("首次注册");
        assert!(!first.adopted);
        registry.metrics().proxies_active.inc();

        // 模拟 NLink 续传命中：同一 ClientState 换新 run_id → is_resumed_session()。
        client.rebind_control("run-resume-2", tx.clone(), "127.0.0.1".parse().unwrap());
        assert!(client.is_resumed_session());

        let mut new = old.clone();
        new.locations = vec!["/a,b".into()];
        new.headers = HashMap::from([("a".into(), "b&c=d".into())]);
        let second = register_proxy(&cfg, &registry, &client, &new)
            .await
            .expect("续传后应重新注册变更的配置");
        assert!(
            !second.adopted,
            "locations / headers 的边界碰撞必须被识别成配置已变"
        );
        let route = table
            .lookup("resume-collision.example", "/a,b", None, VhostKind::Http)
            .expect("新路由应按新 locations 命中")
            .0;
        assert_eq!(route.locations, vec!["/a,b".to_string()]);
        assert_eq!(route.req_headers.len(), 1);
        assert_eq!(
            route.req_headers.get("a").map(String::as_str),
            Some("b&c=d")
        );
        assert!(
            table
                .lookup("resume-collision.example", "/a", None, VhostKind::Http)
                .is_none(),
            "旧 /a 路由应已摘掉"
        );

        // allow_users 碰撞：stcp visitor 的旧白名单 ["a","b"] 必须被 ["a,b"] 替换。
        let (vclient, vtx) = plain_client(&registry, "alice", "cid-vis", "run-vis-1");
        let old_vis = NewProxy {
            proxy_name: "alice.secret".into(),
            proxy_type: "stcp".into(),
            sk: "s3cret".into(),
            allow_users: vec!["a".into(), "b".into()],
            ..Default::default()
        };
        let first = register_proxy(&cfg, &registry, &vclient, &old_vis)
            .await
            .expect("stcp 首次注册");
        assert!(!first.adopted);
        registry.metrics().proxies_active.inc();
        vclient.rebind_control("run-vis-2", vtx.clone(), "127.0.0.1".parse().unwrap());
        let mut new_vis = old_vis.clone();
        new_vis.allow_users = vec!["a,b".into()];
        let second = register_proxy(&cfg, &registry, &vclient, &new_vis)
            .await
            .expect("stcp 续传后应重新注册");
        assert!(!second.adopted, "allow_users 边界碰撞必须重新注册");
        let entry = registry
            .visitors
            .get("alice.secret")
            .expect("visitor 记录应存在");
        assert_eq!(entry.allow_users, vec!["a,b".to_string()]);
    }

    /// Round 7：`allowPorts` 只剩一个端口、旧暂停会话占着它时，新会话的
    /// `remote_port = 0`（自动分配）也必须回收旧会话并重试成功。
    #[tokio::test]
    async fn auto_port_restart_with_single_allowed_port_reclaims_suspended_owner() {
        let port = free_tcp_port();
        let mut raw = (*test_cfg(None)).clone();
        raw.allow_ports = frpx_common::config::parse_port_ranges(&port.to_string()).unwrap();
        let cfg = Arc::new(raw);
        let registry = test_registry(&cfg);

        let old_run = "run-auto-old";
        let mut old = spawn_session(
            &cfg,
            &registry,
            old_run,
            "alice",
            "client-1001",
            nlink_state(ConnectionId::random(), true, None),
        )
        .await;
        let resp = old.proxy(tcp_proxy("alice.auto", 0)).await;
        assert!(
            resp.error.is_empty(),
            "首连自动端口注册应成功：{}",
            resp.error
        );
        assert!(
            resp.remote_addr.ends_with(&format!(":{port}")),
            "自动分配应落在唯一 allowPorts 端口 {port}，实际：{}",
            resp.remote_addr
        );
        let old_client = wait_registered(&registry, old_run).await;
        old.close().await;
        assert_eq!(registry.suspended_count(), 1);
        assert!(
            registry.reserved_ports().contains(&port),
            "暂停期间唯一候选端口应保留给旧监听器"
        );

        let new_run = "run-auto-new";
        let mut new = spawn_session(
            &cfg,
            &registry,
            new_run,
            "alice",
            "client-2002",
            nlink_state(ConnectionId::random(), true, None),
        )
        .await;
        let new_client = wait_registered(&registry, new_run).await;
        assert_eq!(
            registry.suspended_count(),
            1,
            "身份不同的新登录不应在登录阶段误回收旧暂停会话"
        );

        let resp = new.proxy(tcp_proxy("alice.auto", 0)).await;
        assert!(
            resp.error.is_empty(),
            "唯一 allowPorts 端口被暂停会话占满时，自动分配应回收旧会话并重试成功：{}",
            resp.error
        );
        assert!(
            resp.remote_addr.ends_with(&format!(":{port}")),
            "重试后应分配到被释放的 allowPorts 端口 {port}，实际：{}",
            resp.remote_addr
        );
        assert_eq!(registry.suspended_count(), 0);
        assert!(
            old_client.is_stopped(),
            "占着唯一候选端口的旧会话必须被回收"
        );
        assert!(new_client.has_proxy("alice.auto"));
        assert!(registry.reserved_ports().contains(&port));
        registry.remove(new_run);
        new.close().await;
    }

    /// Round 7：非资源冲突的 `NewProxy` 失败（如 tcpmux multiplexer 非法）
    /// 不能顺手回收占着同域名的暂停会话；跨 user 的真实资源冲突也不能
    /// 回收对方的暂停会话。同 user 的真实冲突仍应回收并重试成功。
    #[tokio::test]
    async fn invalid_tcpmux_and_cross_user_conflict_do_not_evict_suspended_victims() {
        let mut raw = (*test_cfg(None)).clone();
        raw.tcpmux_http_connect_port = Some(18082);
        let cfg = Arc::new(raw);
        let registry = test_registry(&cfg);
        let table = Arc::new(VhostTable::default());
        registry.attach_vhosts(table.clone());

        let same_domain = "invalid-same.example";
        let mut old_same = spawn_session(
            &cfg,
            &registry,
            "run-invalid-same-old",
            "alice",
            "cid-valid-1",
            nlink_state(ConnectionId::random(), true, None),
        )
        .await;
        let resp = old_same
            .proxy(tcpmux_proxy("alice.same", same_domain, "httpconnect"))
            .await;
        assert!(
            resp.error.is_empty(),
            "旧同 user tcpmux 应注册成功：{}",
            resp.error
        );
        let same_victim = wait_registered(&registry, "run-invalid-same-old").await;
        old_same.close().await;

        let cross_domain = "invalid-cross.example";
        let cross_port = free_tcp_port();
        let mut old_cross = spawn_session(
            &cfg,
            &registry,
            "run-invalid-cross-old",
            "bob",
            "cid-valid-2",
            nlink_state(ConnectionId::random(), true, None),
        )
        .await;
        let resp = old_cross
            .proxy(tcpmux_proxy("bob.cross", cross_domain, "httpconnect"))
            .await;
        assert!(
            resp.error.is_empty(),
            "旧跨 user tcpmux 应注册成功：{}",
            resp.error
        );
        let resp = old_cross
            .proxy(tcp_proxy("bob.cross-tcp", cross_port))
            .await;
        assert!(
            resp.error.is_empty(),
            "旧跨 user tcp 应注册成功：{}",
            resp.error
        );
        let cross_victim = wait_registered(&registry, "run-invalid-cross-old").await;
        old_cross.close().await;
        assert_eq!(registry.suspended_count(), 2);

        let new_run = "run-invalid-new";
        let mut new = spawn_session(
            &cfg,
            &registry,
            new_run,
            "alice",
            "cid-new",
            nlink_state(ConnectionId::random(), true, None),
        )
        .await;
        let new_client = wait_registered(&registry, new_run).await;
        assert_eq!(
            registry.suspended_count(),
            2,
            "身份不同的新登录不应在登录阶段误回收旧暂停会话"
        );

        // 同 user、同域名，但 multiplexer 非法：失败点在资源申请之前，不能回收。
        let resp = new
            .proxy(tcpmux_proxy("alice.bad-same", same_domain, "bogus"))
            .await;
        assert!(!resp.error.is_empty(), "非法 multiplexer 必须失败");
        assert!(
            resp.error.contains("multiplexer"),
            "错误应说明 multiplexer 非法：{}",
            resp.error
        );
        assert_eq!(
            registry.suspended_count(),
            2,
            "非资源冲突的失败不能回收同 user 的暂停会话"
        );
        assert!(!same_victim.is_stopped());
        assert!(table
            .lookup(same_domain, "", None, VhostKind::TcpMux)
            .is_some());

        // 跨 user、同域名，同样 multiplexer 非法：不能回收 bob。
        let resp = new
            .proxy(tcpmux_proxy("alice.bad-cross", cross_domain, "bogus"))
            .await;
        assert!(!resp.error.is_empty());
        assert_eq!(registry.suspended_count(), 2);
        assert!(!cross_victim.is_stopped());
        assert!(table
            .lookup(cross_domain, "", None, VhostKind::TcpMux)
            .is_some());

        // 跨 user 的真实端口冲突：alice 请求 bob 暂停会话占着的端口，
        // 注册应失败，且不能回收 bob 的暂停会话。
        let resp = new.proxy(tcp_proxy("alice.steal", cross_port)).await;
        assert!(!resp.error.is_empty(), "跨 user 端口冲突应失败");
        assert_eq!(
            registry.suspended_count(),
            2,
            "跨 user 的真实冲突也不能回收对方的暂停会话"
        );
        assert!(!cross_victim.is_stopped());
        assert!(registry.reserved_ports().contains(&cross_port));
        assert!(!new_client.has_proxy("alice.steal"));

        // 同 user 的真实冲突仍应回收旧会话并重试成功（既有回归）。
        let resp = new
            .proxy(tcpmux_proxy("alice.same-ok", same_domain, "httpconnect"))
            .await;
        assert!(
            resp.error.is_empty(),
            "同 user 真实冲突应回收旧会话后重试成功：{}",
            resp.error
        );
        assert!(same_victim.is_stopped());
        assert!(!cross_victim.is_stopped());
        assert_eq!(registry.suspended_count(), 1);
        assert_eq!(
            registry
                .vhosts()
                .unwrap()
                .conflicting_owners(same_domain, VhostKind::TcpMux, &[String::new()])
                .len(),
            1,
            "同 user 真实冲突回收重试后，域名路由应归属新会话"
        );

        registry.remove(new_run);
        new.close().await;
    }

    /// Round 7：NLink 身份令牌必须在 TTL 到期前刷新，否则默认 300s 之后
    /// 每条新建工作连接都会因令牌过期被拒。这里验证刷新阈值与刷新帧：
    /// 旧令牌过了 `ttl + 30s` 宽限必须失效，而刷新出的令牌在同一时刻仍有效。
    #[tokio::test]
    async fn identity_refresh_sends_fresh_token_past_old_ttl_and_grace() {
        let mut raw = (*test_cfg(None)).clone();
        raw.nlink.features = vec!["resume".into(), "identity".into()];
        let cfg = Arc::new(raw);
        let registry = test_registry(&cfg);
        let (client, _tx) = plain_client(&registry, "alice", "cid-id-refresh", "run-id-refresh");
        let mut st = NLinkState::new(
            Caps(CAP_RESUME | CAP_RESUME_TOKEN | frpx_common::nlink::CAP_IDENTITY),
            ConnectionId::random(),
            TraceId::random(),
        );
        st.resume = true;
        client.set_nlink(st.clone());

        let (server_io, client_io) = tokio::io::duplex(64 * 1024);
        let mut server = FrpConn::new(Box::pin(server_io), WireVersion::V1);
        let mut peer_conn = FrpConn::new(Box::pin(client_io), WireVersion::V1);
        server.enable_nlink(st.clone());
        peer_conn.enable_nlink(st);

        let rt = registry.nlink();
        let ttl = rt.identity_ttl();
        assert_eq!(ttl, Duration::from_secs(300), "默认身份 TTL 应为 300s");

        // 刷新阈值：用掉一半 TTL 就重签（默认 150s），不必等到过期。
        let base = tokio::time::Instant::now();
        assert!(!identity_refresh_due(
            base,
            base + ttl / 2 - Duration::from_secs(1),
            ttl
        ));
        assert!(identity_refresh_due(base, base + ttl / 2, ttl));

        // 用合成的签发时间验证：旧令牌 ttl+grace 后失效，而半程刷新的令牌
        // 在同一时刻仍有效（即默认 150s 刷新足以覆盖 330s 的旧令牌寿命）。
        let now = std::time::SystemTime::now();
        let old_issued = now - Duration::from_secs(331);
        let old = rt
            .identity
            .issue("run-id-refresh", "alice", ttl, old_issued);
        assert!(
            rt.identity
                .verify(
                    &old,
                    "run-id-refresh",
                    "alice",
                    now - Duration::from_secs(1)
                )
                .is_ok(),
            "旧令牌在 ttl+30s 宽限边界内仍应有效"
        );
        assert!(
            rt.identity
                .verify(&old, "run-id-refresh", "alice", now)
                .is_err(),
            "旧令牌过了 ttl+30s 宽限必须失效"
        );
        let refreshed = rt
            .identity
            .issue("run-id-refresh", "alice", ttl, old_issued + ttl / 2);
        assert!(
            rt.identity
                .verify(&refreshed, "run-id-refresh", "alice", now)
                .is_ok(),
            "半程刷新出的新令牌在旧令牌过期后仍应有效"
        );

        // 模拟登录时签的令牌已经用了 160s（>150s 刷新点）：应补发一张新令牌。
        let mut issued_at = tokio::time::Instant::now() - Duration::from_secs(160);
        refresh_identity_if_due(
            &mut server,
            &client,
            &registry,
            "run-id-refresh",
            &mut issued_at,
        )
        .await
        .expect("身份令牌刷新应成功");
        let event = timeout(Duration::from_secs(2), peer_conn.recv_event())
            .await
            .expect("等待 Identity 刷新帧超时")
            .expect("读取 Identity 刷新帧失败");
        let frame = match event {
            ConnEvent::NLink(f) => f,
            _ => panic!("期望 NLink Identity 刷新帧"),
        };
        assert_eq!(frame.kind, frpx_common::nlink::FrameKind::Identity);
        let token = frame
            .tlvs
            .get_str(frpx_common::nlink::frame::TAG_IDENTITY)
            .expect("Identity 帧应携带刷新后的令牌");
        assert!(
            rt.identity
                .verify(
                    &token,
                    "run-id-refresh",
                    "alice",
                    std::time::SystemTime::now()
                )
                .is_ok(),
            "服务端下发的刷新令牌必须能通过校验"
        );
        // 刚刷新过，未到下一个刷新点，不应重复下发。
        assert!(
            timeout(Duration::from_millis(80), peer_conn.recv_event())
                .await
                .is_err(),
            "未到刷新点不应重复下发 Identity"
        );
    }

    /// Round 7：登录时的 `Login.metas` 必须存进 `ClientState`，供后续
    /// `NewWorkConn` / `NewUserConn` 插件的 `user_info` 使用。
    #[tokio::test]
    async fn login_metas_are_persisted_on_client_state() {
        let cfg = test_cfg(None);
        let registry = test_registry(&cfg);
        let mut login = Login {
            user: "alice".into(),
            client_id: "cid-meta".into(),
            ..Default::default()
        };
        login.metas = HashMap::from([
            ("region".into(), "eu-west".into()),
            ("tier".into(), "gold".into()),
        ]);
        let sess = spawn_session_with_login(
            &cfg,
            &registry,
            "run-meta",
            login.clone(),
            nlink_state(ConnectionId::random(), true, None),
        )
        .await;
        let c = wait_registered(&registry, "run-meta").await;
        assert_eq!(
            c.login_metas(),
            login.metas,
            "登录 metas 必须原样存进 ClientState"
        );
        registry.remove("run-meta");
        sess.close().await;
    }

    /// Round 7：真实控制循环中，走过半个身份 TTL 后由 5s tick 主动下发新的
    /// `Identity` 帧（客户端收到后会替换内存里的令牌）。用暂停时钟快进，
    /// 避免真的等默认 150s 刷新点、330s 旧令牌过期。
    #[tokio::test(start_paused = true)]
    async fn control_loop_refreshes_identity_token_before_expiry() {
        let mut raw = (*test_cfg(None)).clone();
        raw.nlink.features = vec!["resume".into(), "identity".into()];
        let cfg = Arc::new(raw);
        let registry = test_registry(&cfg);
        let mut st = nlink_state(ConnectionId::random(), true, None);
        st.caps = Caps(CAP_RESUME | CAP_RESUME_TOKEN | frpx_common::nlink::CAP_IDENTITY);

        let mut sess =
            spawn_session(&cfg, &registry, "run-id-live", "alice", "cid-id-live", st).await;

        let first = read_identity_token(&mut sess.conn).await;
        let rt = registry.nlink();
        assert!(
            rt.identity
                .verify(&first, "run-id-live", "alice", std::time::SystemTime::now())
                .is_ok(),
            "登录时下发的 Identity 令牌应有效"
        );

        // 快进 160s（超过默认 150s 的半程刷新点）：控制循环的 5s tick 会补发
        // 一张新 Identity。不真的等待 5 分钟。
        tokio::time::advance(Duration::from_secs(160)).await;
        let refreshed = read_identity_token(&mut sess.conn).await;
        assert!(
            rt.identity
                .verify(
                    &refreshed,
                    "run-id-live",
                    "alice",
                    std::time::SystemTime::now()
                )
                .is_ok(),
            "刷新后的 Identity 令牌应通过校验"
        );

        registry.remove("run-id-live");
        sess.close().await;
    }

    fn tokens_exp_secs(token: &str) -> u64 {
        token
            .split('.')
            .nth(1)
            .expect("令牌第二段应为过期时间")
            .parse()
            .expect("令牌过期时间应为数字")
    }

    /// Round 8：`tcpMux = false` 下控制连接被对端 RST（真实 socket 异常错误，
    /// 不是干净的 `Closed`）时，循环里的 `?` 曾直接返回、跳过 NLink 暂停分支。
    /// 现在必须暂停会话、保留端口，并允许同一 session 合法续传复用监听器。
    #[tokio::test]
    async fn abrupt_tcp_control_error_still_suspends_nlink_session() {
        let mut raw = (*test_cfg(None)).clone();
        raw.tcp_mux = false;
        let cfg = Arc::new(raw);
        let registry = test_registry(&cfg);
        let port = free_tcp_port();
        let session = ConnectionId::random();
        let run_id = "run-abrupt-tcp";

        let mut old = spawn_session_over_tcp(
            &cfg,
            &registry,
            run_id,
            "alice",
            "cid-abrupt-tcp",
            nlink_state(session, true, None),
        )
        .await;
        let resume_token = read_resume_token(&mut old.conn).await;
        let resp = old.proxy(tcp_proxy("alice.abrupt", port)).await;
        assert!(resp.error.is_empty(), "首连注册应成功：{}", resp.error);
        let old_client = wait_registered(&registry, run_id).await;

        // zero-linger socket 直接 drop ⇒ 对端发送 RST ⇒ recv_event 返回 Err。
        let Session { task, conn } = old;
        drop(conn);
        let result = timeout(Duration::from_secs(5), task)
            .await
            .expect("控制任务未在超时内退出")
            .expect("控制任务 panic");
        assert_eq!(
            registry.suspended_count(),
            1,
            "异常控制连接错误后必须进入 NLink 暂停，不能由 ClientGuard 直接清理"
        );
        assert!(
            result.is_err(),
            "原始控制连接错误应保留并向上返回（同时已完成暂停）"
        );
        assert!(old_client.is_suspended());
        assert!(
            registry.reserved_ports().contains(&port),
            "暂停期间端口必须保留，续传才能复用监听器"
        );

        // 同一 session / client_id 带 resume 回来：复用旧 ClientState 与监听器。
        let new_run = "run-abrupt-tcp-new";
        let mut resumed = spawn_session(
            &cfg,
            &registry,
            new_run,
            "alice",
            "cid-abrupt-tcp",
            nlink_state(session, true, Some(resume_token.as_str())),
        )
        .await;
        let resumed_client = wait_registered(&registry, new_run).await;
        assert_eq!(registry.suspended_count(), 0);
        assert!(
            Arc::ptr_eq(&resumed_client, &old_client),
            "续传命中应复用暂停的同一 ClientState / 监听器"
        );
        let resp = resumed.proxy(tcp_proxy("alice.abrupt", port)).await;
        assert!(
            resp.error.is_empty(),
            "异常断开后续传应能继续使用同一端口：{}",
            resp.error
        );
        registry.remove(new_run);
        resumed.close().await;
    }

    /// Round 8：处理 `Ping` 时 `Pong` 写回失败是 handler 内部的 `?` 错误。
    /// 不能因此跳过 NLink 暂停；`tcpMux = false` 场景同样必须保留会话。
    #[tokio::test]
    async fn pong_send_error_still_suspends_nlink_session() {
        let mut raw = (*test_cfg(None)).clone();
        raw.tcp_mux = false;
        let cfg = Arc::new(raw);
        let registry = test_registry(&cfg);
        let port = free_tcp_port();
        let run_id = "run-pong-error";

        let mut old = spawn_session(
            &cfg,
            &registry,
            run_id,
            "alice",
            "cid-pong-error",
            nlink_state(ConnectionId::random(), true, None),
        )
        .await;
        let resp = old.proxy(tcp_proxy("alice.pong", port)).await;
        assert!(resp.error.is_empty(), "首连注册应成功：{}", resp.error);
        let old_client = wait_registered(&registry, run_id).await;

        let Session { task, mut conn } = old;
        conn.send_msg(&FrpMessage::Ping(frpx_common::frp::msg::Ping::default()))
            .await
            .expect("发送 Ping");
        // 把客户端侧整条连接丢掉：服务端读完 Ping 后回 Pong 时写端已关闭。
        drop(conn);
        let result = timeout(Duration::from_secs(5), task)
            .await
            .expect("控制任务未在超时内退出")
            .expect("控制任务 panic");
        assert_eq!(
            registry.suspended_count(),
            1,
            "Pong 写回失败后必须进入 NLink 暂停，不能跳过暂停分支直接清理"
        );
        assert!(
            result.is_err(),
            "Pong 写回错误应被捕获并向上返回（同时已完成暂停）"
        );
        assert!(old_client.is_suspended());
        assert!(registry.reserved_ports().contains(&port));

        registry.remove(run_id);
    }

    /// Round 8 / Round 9：控制面签发一次性续传令牌 / 身份令牌的 TTL 必须使用
    /// `NLinkRuntime::resume_ttl()` / `identity_ttl()` 归一化 + 钳制后的值：
    /// `resume_ttl = 4` ⇒ 5s（不是旧的 `.max(30)` 得到 30s）；
    /// `identity_ttl = 0` ⇒ 默认 300s（不是旧 clamp 得到 30s）。
    ///
    /// Round 9 起续传令牌有效期是 `max(2 × resume_ttl, 1 小时)`：会话活得比
    /// `resume_ttl` 久时，登录时那张令牌仍然有效（旧实现里 5s 后便续不上）。
    #[tokio::test]
    async fn control_tokens_use_normalized_and_clamped_nlink_ttls() {
        let mut raw = (*test_cfg(None)).clone();
        raw.nlink.features = vec!["resume".into(), "identity".into()];
        raw.nlink.resume_ttl = 4;
        raw.nlink.identity_ttl = 0;
        let cfg = Arc::new(raw);
        let registry = test_registry(&cfg);
        let session = ConnectionId::random();
        let run_id = "run-ttl";

        let mut st = nlink_state(session, true, None);
        st.caps = Caps(CAP_RESUME | CAP_RESUME_TOKEN | frpx_common::nlink::CAP_IDENTITY);
        let mut sess = spawn_session(&cfg, &registry, run_id, "alice", "cid-ttl", st).await;

        let mut resume_token: Option<String> = None;
        let mut identity_token: Option<String> = None;
        timeout(Duration::from_secs(2), async {
            while resume_token.is_none() || identity_token.is_none() {
                match sess.conn.recv_event().await.expect("读取控制帧") {
                    ConnEvent::NLink(f) if f.kind == frpx_common::nlink::FrameKind::ResumeResp => {
                        if let Some(t) = f.tlvs.get_str(frpx_common::nlink::frame::TAG_RESUME_TOKEN)
                        {
                            resume_token = Some(t.to_string());
                        }
                    }
                    ConnEvent::NLink(f) if f.kind == frpx_common::nlink::FrameKind::Identity => {
                        if let Some(t) = f.tlvs.get_str(frpx_common::nlink::frame::TAG_IDENTITY) {
                            identity_token = Some(t.to_string());
                        }
                    }
                    ConnEvent::NLink(_) | ConnEvent::Msg(_) => {}
                    ConnEvent::Closed => panic!("等待 TTL 令牌帧时控制连接已关闭"),
                }
            }
        })
        .await
        .expect("等待 ResumeResp / Identity 帧超时");

        let resume_token = resume_token.expect("ResumeResp 应携带续传令牌");
        let identity_token = identity_token.expect("Identity 帧应携带身份令牌");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("系统时间早于 UNIX_EPOCH")
            .as_secs();
        let rt = registry.nlink();
        assert_eq!(rt.resume_ttl_secs(), 5, "resume_ttl=4 应归一化到最小值 5s");
        assert_eq!(
            rt.resume_token_ttl_secs(),
            3600,
            "续传令牌有效期取 max(2×resume_ttl, 1h)：默认至少 1 小时"
        );
        let resume_exp = tokens_exp_secs(&resume_token);
        let identity_exp = tokens_exp_secs(&identity_token);
        assert!(
            (now + 3599..=now + 3601).contains(&resume_exp),
            "续传令牌有效期应约 1 小时，实际 exp={resume_exp}, now={now}"
        );
        assert!(
            (now + 299..=now + 301).contains(&identity_exp),
            "identity_ttl=0 应折算默认 300s，实际 exp={identity_exp}, now={now}"
        );

        // 登录时签发的令牌立即登记在 PendingTokens 中（一次性凭证）。
        rt.resume_tokens
            .consume(
                session,
                &resume_token,
                "alice",
                "cid-ttl",
                &rt.resume_key,
                std::time::SystemTime::now(),
            )
            .expect("登录签发的续传令牌应能正常消费");

        registry.remove(run_id);
        sess.close().await;
    }

    #[test]
    fn resume_token_refresh_threshold_is_half_of_token_ttl() {
        let base = tokio::time::Instant::now();
        let ttl = Duration::from_secs(60);
        assert!(
            !resume_token_refresh_due(base, base + Duration::from_secs(29), ttl),
            "未到半程不应重签"
        );
        assert!(
            resume_token_refresh_due(base, base + Duration::from_secs(30), ttl),
            "到半程必须重签"
        );
    }

    /// Round 9：会话不能因为「只在登录时签发一次令牌」而断线无票可用。
    /// 过半有效期后，Ping / ReqWorkConn / 5s tick 共用的入口会通过
    /// `ResumeResp` 滚动重签新令牌并覆盖待用表。这里直接驱动刷新函数
    /// （把签发时刻拨到半程之前，无需真等 30 分钟）。
    #[tokio::test]
    async fn resume_token_refresh_reissues_via_resume_resp() {
        let cfg = test_cfg(None);
        let registry = test_registry(&cfg);
        let session = ConnectionId::random();
        let (client, _tx) = plain_client(
            &registry,
            "alice",
            "cid-resume-refresh",
            "run-resume-refresh",
        );
        let st = nlink_state(session, true, None);
        client.set_nlink(st.clone());

        let (server_io, client_io) = tokio::io::duplex(64 * 1024);
        let mut server = FrpConn::new(Box::pin(server_io), WireVersion::V1);
        let mut peer = FrpConn::new(Box::pin(client_io), WireVersion::V1);
        server.enable_nlink(st.clone());
        peer.enable_nlink(st);

        let rt = registry.nlink();
        let token_ttl = rt.resume_token_ttl();
        assert_eq!(token_ttl, Duration::from_secs(3600));
        let (first, first_generation) = crate::nlink::issue_resume_token(
            &rt,
            session,
            "alice",
            "cid-resume-refresh",
            rt.resume_token_ttl_secs(),
        )
        .expect("resume 能力开启时应签发令牌");
        client.set_resume_token_generation(first_generation);
        let mut last_issued = Some(first.clone());

        // 未到半程（1800s）不应重签。
        let mut not_due = tokio::time::Instant::now();
        refresh_resume_token_if_due(
            &mut server,
            &client,
            &registry,
            Some(session),
            "alice",
            "cid-resume-refresh",
            &mut not_due,
            &mut last_issued,
        )
        .await
        .expect("未到刷新点不算错误");
        assert!(
            timeout(Duration::from_millis(80), peer.recv_event())
                .await
                .is_err(),
            "未到刷新点不应下发 ResumeResp"
        );

        // 把签发时刻拨到 1801s 前：过了半程，应补发一张新令牌。
        let mut issued_at = tokio::time::Instant::now() - Duration::from_secs(1801);
        refresh_resume_token_if_due(
            &mut server,
            &client,
            &registry,
            Some(session),
            "alice",
            "cid-resume-refresh",
            &mut issued_at,
            &mut last_issued,
        )
        .await
        .expect("续传令牌刷新应成功");
        let event = timeout(Duration::from_secs(2), peer.recv_event())
            .await
            .expect("等待 ResumeResp 刷新帧超时")
            .expect("读取 ResumeResp 刷新帧失败");
        let frame = match event {
            ConnEvent::NLink(f) => f,
            _ => panic!("期望 NLink ResumeResp 刷新帧"),
        };
        assert_eq!(frame.kind, frpx_common::nlink::FrameKind::ResumeResp);
        assert_eq!(
            frame
                .tlvs
                .get(frpx_common::nlink::frame::TAG_OK)
                .and_then(|v| v.first().copied()),
            Some(0u8),
            "刷新帧的 ok 必须为 0（不是续传成功回执）"
        );
        let refreshed = frame
            .tlvs
            .get_str(frpx_common::nlink::frame::TAG_RESUME_TOKEN)
            .expect("ResumeResp 应携带刷新后的令牌");
        assert_ne!(refreshed, first, "刷新必须换一张新令牌");
        assert_eq!(last_issued.as_deref(), Some(refreshed.as_str()));
        assert!(
            client.resume_token_generation().unwrap_or(0) > first_generation,
            "刷新后会话上记的代次必须换代（最终回收只删这一代）"
        );

        // Round 10：滚动刷新后旧令牌进入**宽限期**，刷新帧丢失时客户端
        // 手里仍是旧令牌 —— 它必须仍能续传成功（旧实现立刻覆盖 ⇒ 必失败）。
        rt.resume_tokens
            .consume(
                session,
                &first,
                "alice",
                "cid-resume-refresh",
                &rt.resume_key,
                std::time::SystemTime::now(),
            )
            .expect("刷新后旧令牌在宽限期内仍应可消费（刷新丢失场景）");
        // 任一令牌成功消费后整条移除：刷新后的新令牌不能重放。
        rt.resume_tokens
            .consume(
                session,
                &refreshed,
                "alice",
                "cid-resume-refresh",
                &rt.resume_key,
                std::time::SystemTime::now(),
            )
            .expect_err("旧令牌消费成功后，新令牌也必须随之作废（防重放）");
    }

    /// Round 21：被同 run_id 新会话替换（或已被停止）的旧控制循环，可能在
    /// `handle_ping` / `refresh_identity_if_due` 等 await 之后才轮到半程刷新。
    /// 刷新入口必须先看 `is_replaced()` / `is_stopped()` / 在线表 owner，
    /// 否则旧循环会签出比新会话更晚的一代（把新会话令牌挤到 previous），
    /// 随后旧 cleanup 按自己的新代次回收时会把整条删掉，新会话下次断线
    /// 续传必失败。这里直接驱动刷新入口验证“旧循环不再签发 / 下发”。
    #[tokio::test]
    async fn resume_token_refresh_gated_for_replaced_and_stopped_loop() {
        let cfg = test_cfg(None);
        let registry = test_registry(&cfg);
        let rt = registry.nlink();
        let session = ConnectionId::random();
        let run_id = "run-refresh-gate";
        let client_id = "cid-refresh-gate";

        let (old, _tx) = plain_client(&registry, "alice", client_id, run_id);
        old.set_nlink(nlink_state(session, false, None));
        let (t0, g0) = crate::nlink::issue_resume_token(
            &rt,
            session,
            "alice",
            client_id,
            rt.resume_token_ttl_secs(),
        )
        .expect("旧会话首次签发");
        old.set_resume_token_generation(g0);
        let slot = registry.insert(old.clone()).expect("insert old");
        old.set_limit_guard(Some(slot));

        // 同 run_id 的新登录完成替换：先签 T_F，再 insert（旧会话被 mark_replaced
        // + stop；cleanup 时旧代次 g0 与当前 g_F 不同，所以不删条目）。
        let (fresh, _tx2) = plain_client(&registry, "alice", client_id, run_id);
        fresh.set_nlink(nlink_state(session, false, None));
        let (tf, gf) = crate::nlink::issue_resume_token(
            &rt,
            session,
            "alice",
            client_id,
            rt.resume_token_ttl_secs(),
        )
        .expect("新会话签发");
        fresh.set_resume_token_generation(gf);
        let slot = registry.insert(fresh.clone()).expect("insert fresh");
        fresh.set_limit_guard(Some(slot));
        assert!(gf > g0, "新会话代次必须晚于旧会话");
        assert!(
            old.is_replaced() && old.is_stopped(),
            "替换后旧会话应已标记替换并停止"
        );

        let (server_io, client_io) = tokio::io::duplex(64 * 1024);
        let mut server = FrpConn::new(Box::pin(server_io), WireVersion::V1);
        let mut peer = FrpConn::new(Box::pin(client_io), WireVersion::V1);
        let st = nlink_state(session, false, None);
        server.enable_nlink(st.clone());
        peer.enable_nlink(st);

        let mut issued_at = tokio::time::Instant::now() - Duration::from_secs(1801);
        let mut last_issued = Some(t0.clone());
        refresh_resume_token_if_due(
            &mut server,
            &old,
            &registry,
            Some(session),
            "alice",
            client_id,
            &mut issued_at,
            &mut last_issued,
        )
        .await
        .expect("被替换的旧循环刷新应是空操作");
        assert_eq!(
            old.resume_token_generation(),
            Some(g0),
            "旧循环不得再签发一代比新会话更晚的令牌"
        );
        assert_eq!(
            rt.resume_tokens.generation(session),
            Some(gf),
            "令牌表当前条目仍必须是新会话的 g_F"
        );
        assert!(
            timeout(Duration::from_millis(120), peer.recv_event())
                .await
                .is_err(),
            "被替换的旧循环不应再下发 ResumeResp"
        );

        // 旧 guard 以 owner 身份退出：remove_if_owner 返回 None → cleanup_client(old)。
        drop(crate::registry::ClientGuard::new_with_owner(
            registry.clone(),
            run_id.to_string(),
            old.clone(),
        ));
        rt.resume_tokens
            .consume(
                session,
                &tf,
                "alice",
                client_id,
                &rt.resume_key,
                std::time::SystemTime::now(),
            )
            .expect("旧循环 no-op 刷新 + 回收后，新会话的 T_F 必须仍可用");

        // 已被 stop（如被面板踢出）但尚未退出循环的会话同样不能再刷新。
        let stopped_session = ConnectionId::random();
        let stopped_run = "run-refresh-stopped";
        let stopped_client_id = "cid-refresh-stopped";
        let (stopped, _tx3) = plain_client(&registry, "alice", stopped_client_id, stopped_run);
        stopped.set_nlink(nlink_state(stopped_session, false, None));
        let (ts, gs) = crate::nlink::issue_resume_token(
            &rt,
            stopped_session,
            "alice",
            stopped_client_id,
            rt.resume_token_ttl_secs(),
        )
        .expect("停止前签发");
        stopped.set_resume_token_generation(gs);
        stopped.stop();

        let (server_io2, client_io2) = tokio::io::duplex(64 * 1024);
        let mut server2 = FrpConn::new(Box::pin(server_io2), WireVersion::V1);
        let mut peer2 = FrpConn::new(Box::pin(client_io2), WireVersion::V1);
        let st2 = nlink_state(stopped_session, false, None);
        server2.enable_nlink(st2.clone());
        peer2.enable_nlink(st2);
        let mut issued_at2 = tokio::time::Instant::now() - Duration::from_secs(1801);
        let mut last_issued2 = Some(ts);
        refresh_resume_token_if_due(
            &mut server2,
            &stopped,
            &registry,
            Some(stopped_session),
            "alice",
            stopped_client_id,
            &mut issued_at2,
            &mut last_issued2,
        )
        .await
        .expect("已停止的会话刷新应是空操作");
        assert_eq!(
            stopped.resume_token_generation(),
            Some(gs),
            "stop 后旧循环不得再签出无人回收的令牌"
        );
        assert_eq!(rt.resume_tokens.generation(stopped_session), Some(gs));
        assert!(
            timeout(Duration::from_millis(120), peer2.recv_event())
                .await
                .is_err(),
            "已停止的会话不应再下发 ResumeResp"
        );
    }

    /// Round 21 后续：新登录在 `insert` 之前已写 nlink、claim 令牌归属并
    /// 签发 T_F。旧循环此时仍是在线 owner（`is_replaced` / 在线表 owner 都
    /// 看不出替换），但半程刷新必须被归属登记挡下，不能签出更晚一代覆盖
    /// T_F；随后旧 owner 在 fresh insert 前被回收，也不能删掉 T_F。
    #[tokio::test]
    async fn resume_token_refresh_gated_when_fresh_login_claims_before_insert() {
        let cfg = test_cfg(None);
        let registry = test_registry(&cfg);
        let rt = registry.nlink();
        let session = ConnectionId::random();
        let run_id = "run-refresh-preinsert";
        let client_id = "cid-refresh-preinsert";

        let (old, _tx) = plain_client(&registry, "alice", client_id, run_id);
        old.set_nlink(nlink_state(session, false, None));
        let (t0, g0) = crate::nlink::issue_resume_token(
            &rt,
            session,
            "alice",
            client_id,
            rt.resume_token_ttl_secs(),
        )
        .expect("旧会话首次签发");
        old.set_resume_token_generation(g0);
        let slot = registry.insert(old.clone()).expect("insert old");
        old.set_limit_guard(Some(slot));

        // 新登录的预登记窗口：写 nlink + claim 令牌归属 + 签 T_F，但还没 insert。
        let (fresh, _tx2) = plain_client(&registry, "alice", client_id, run_id);
        fresh.set_nlink(nlink_state(session, false, None));
        registry.claim_resume_token_owner(session, &fresh);
        let (tf, gf) = crate::nlink::issue_resume_token(
            &rt,
            session,
            "alice",
            client_id,
            rt.resume_token_ttl_secs(),
        )
        .expect("新会话签发");
        fresh.set_resume_token_generation(gf);
        assert!(gf > g0, "新会话代次必须晚于旧会话");
        assert!(
            !old.is_replaced(),
            "新登录尚未 insert，旧循环仍应是在线 owner"
        );
        assert!(
            registry
                .get(run_id)
                .is_some_and(|current| Arc::ptr_eq(&current, &old)),
            "预登记窗口内在线表仍应指向旧会话"
        );

        let (server_io, client_io) = tokio::io::duplex(64 * 1024);
        let mut server = FrpConn::new(Box::pin(server_io), WireVersion::V1);
        let mut peer = FrpConn::new(Box::pin(client_io), WireVersion::V1);
        let st = nlink_state(session, false, None);
        server.enable_nlink(st.clone());
        peer.enable_nlink(st);

        let mut issued_at = tokio::time::Instant::now() - Duration::from_secs(1801);
        let mut last_issued = Some(t0.clone());
        refresh_resume_token_if_due(
            &mut server,
            &old,
            &registry,
            Some(session),
            "alice",
            client_id,
            &mut issued_at,
            &mut last_issued,
        )
        .await
        .expect("预登记窗口内旧循环刷新应是空操作");
        assert_eq!(
            old.resume_token_generation(),
            Some(g0),
            "新会话已 claim 时，旧循环不得再签出更晚一代把 T_F 挤到 previous"
        );
        assert_eq!(
            rt.resume_tokens.generation(session),
            Some(gf),
            "令牌表当前条目必须仍是新会话的 T_F"
        );
        assert!(
            timeout(Duration::from_millis(120), peer.recv_event())
                .await
                .is_err(),
            "被归属登记挡下的旧循环不应再下发 ResumeResp"
        );

        // 旧 owner 在 fresh insert 之前被回收（普通断开 / 被踢）：在线表里还
        // 没有 fresh，只有令牌归属登记能保住 T_F。
        assert!(registry.remove(run_id).is_some());
        assert!(old.is_stopped());
        assert_eq!(
            rt.resume_tokens.generation(session),
            Some(gf),
            "fresh insert 前回收旧 owner 不得按旧代次删掉 T_F"
        );

        let slot = registry.insert(fresh.clone()).expect("insert fresh");
        fresh.set_limit_guard(Some(slot));
        rt.resume_tokens
            .consume(
                session,
                &tf,
                "alice",
                client_id,
                &rt.resume_key,
                std::time::SystemTime::now(),
            )
            .expect("预登记窗口后新会话的 T_F 必须仍可续传");
        registry.remove(run_id);
    }

    /// Round 10：**刷新丢失后的续传** —— 服务端已滚动签发 T1（并登记进
    /// `PendingTokens`），但客户端没收到刷新帧、手里只有 T0 就断线了。
    /// 新控制连接出示 T0 时必须仍能命中暂停会话（复用同一 ClientState），
    /// 而不是退回全新登录把监听器 / 端口 / 队列全部回收。
    #[tokio::test]
    async fn resume_token_refresh_loss_still_resumes_with_old_token() {
        let cfg = test_cfg(None);
        let registry = test_registry(&cfg);
        let session = ConnectionId::random();
        let old_run = "run-refresh-loss-old";
        let client_id = "cid-refresh-loss";

        let mut old = spawn_session(
            &cfg,
            &registry,
            old_run,
            "alice",
            client_id,
            nlink_state(session, true, None),
        )
        .await;
        let old_client = wait_registered(&registry, old_run).await;
        let t0 = read_resume_token(&mut old.conn).await;

        // 模拟控制循环已到半程刷新点：T1 已签发并登记，但客户端还没收到
        // （刷新帧在旧控制连接上丢了）。
        let rt = registry.nlink();
        let (t1, _) = crate::nlink::issue_resume_token(
            &rt,
            session,
            "alice",
            client_id,
            rt.resume_token_ttl_secs(),
        )
        .expect("resume 能力开启时应签发刷新令牌");
        assert_ne!(t0, t1, "刷新必须产生新令牌");

        // 旧控制连接断开；客户端手里只有 T0。
        old.close().await;
        assert_eq!(registry.suspended_count(), 1, "断线后应进入续传窗口");

        let new_run = "run-refresh-loss-new";
        let mut resumed = spawn_session(
            &cfg,
            &registry,
            new_run,
            "alice",
            client_id,
            nlink_state(session, true, Some(t0.as_str())),
        )
        .await;
        let resumed_client = wait_registered(&registry, new_run).await;
        assert_eq!(
            registry.suspended_count(),
            0,
            "刷新帧丢失后拿旧令牌回来必须命中原暂停会话"
        );
        assert!(
            Arc::ptr_eq(&resumed_client, &old_client),
            "刷新丢失后的续传必须复用同一个 ClientState（监听器 / 端口 / 队列不回收）"
        );
        assert!(resumed_client.is_resumed_session());
        // 恢复成功后服务端会再签发下一轮令牌；旧表项已被消费。
        let _ = read_resume_token(&mut resumed.conn).await;
        registry.remove(new_run);
        resumed.close().await;
    }

    /// Round 9：会话活得比 `resume_ttl` 久时，登录时拿到的续传令牌仍必须有效。
    /// 用最小 `resume_ttl=5s` 真等过一个 TTL 周期，再拿登录时那张令牌续传，
    /// 必须命中旧 ClientState（旧实现里令牌 5s 后就过期，续传永远失败）。
    #[tokio::test]
    async fn long_lived_session_resumes_after_resume_ttl() {
        let mut raw = (*test_cfg(None)).clone();
        raw.nlink.resume_ttl = 5;
        let cfg = Arc::new(raw);
        let registry = test_registry(&cfg);
        let session = ConnectionId::random();
        let run_id = "run-long-lived";
        let started = Instant::now();

        let mut old = spawn_session(
            &cfg,
            &registry,
            run_id,
            "alice",
            "cid-long-lived",
            nlink_state(session, true, None),
        )
        .await;
        let old_client = wait_registered(&registry, run_id).await;

        let first_token = read_resume_token(&mut old.conn).await;
        // 让会话活得比 resume_ttl（=5s）更久；旧实现里这张登录时签发的
        // 令牌此刻已经过期（PendingTokens 的 Instant 到期），续传必失败。
        tokio::time::sleep(Duration::from_millis(5_200)).await;
        assert!(
            started.elapsed() >= Duration::from_secs(5),
            "会话应已活过 resume_ttl，实际 {:?}",
            started.elapsed()
        );

        old.close().await;
        assert_eq!(registry.suspended_count(), 1, "断线后应进入续传窗口");

        let new_run = "run-long-lived-resumed";
        let resumed = spawn_session(
            &cfg,
            &registry,
            new_run,
            "alice",
            "cid-long-lived",
            nlink_state(session, true, Some(first_token.as_str())),
        )
        .await;
        let resumed_client = wait_registered(&registry, new_run).await;
        assert_eq!(
            registry.suspended_count(),
            0,
            "会话活过 resume_ttl 后，登录时拿到的令牌必须仍能续传成功"
        );
        assert!(
            Arc::ptr_eq(&resumed_client, &old_client),
            "续传命中应复用同一个 ClientState / 监听器"
        );
        assert!(resumed_client.is_resumed_session());

        registry.remove(new_run);
        resumed.close().await;
    }

    /// Round 10：http / https / tcpmux 的 `loadBalancer.group` 必须走通
    /// `handle_control` 的注册 / 关闭路径：同组第二成员成功注册、按请求
    /// 轮询；错误 group_key 拒绝；CloseProxy 只摘自己那个成员。
    #[tokio::test]
    async fn vhost_group_registers_second_member_round_robins_and_close_keeps_other() {
        let cfg = test_cfg(Some(18080));
        let registry = test_registry(&cfg);
        let table = Arc::new(VhostTable::default());
        registry.attach_vhosts(table.clone());
        let domain = "group.example";

        let group_proxy = |name: &str, key: &str| NewProxy {
            proxy_name: name.into(),
            proxy_type: "http".into(),
            custom_domains: vec![domain.into()],
            group: "webgrp".into(),
            group_key: key.into(),
            ..Default::default()
        };
        let hit = || -> String {
            table
                .lookup(domain, "/", None, VhostKind::Http)
                .expect("组路由应存在")
                .0
                .proxy_name
                .clone()
        };

        let mut a = spawn_session(
            &cfg,
            &registry,
            "run-grp-a",
            "alice",
            "cid-grp-a",
            nlink_state(ConnectionId::random(), true, None),
        )
        .await;
        let mut b = spawn_session(
            &cfg,
            &registry,
            "run-grp-b",
            "alice",
            "cid-grp-b",
            nlink_state(ConnectionId::random(), true, None),
        )
        .await;
        let mut bad = spawn_session(
            &cfg,
            &registry,
            "run-grp-bad",
            "alice",
            "cid-grp-bad",
            nlink_state(ConnectionId::random(), true, None),
        )
        .await;

        let r1 = a.proxy(group_proxy("web-a", "k")).await;
        assert!(r1.error.is_empty(), "组首成员应注册成功：{}", r1.error);
        // 错误 group_key：必须被拒，且不能污染组（之后正确 key 仍可加入）。
        let rbad = bad.proxy(group_proxy("web-bad", "wrong")).await;
        assert!(!rbad.error.is_empty(), "group_key 不一致的成员必须被拒");
        assert!(
            rbad.error.contains("已被占用"),
            "应回统一的冲突文案（不泄露组名 / 占用者）：{}",
            rbad.error
        );
        assert_eq!(hit(), "alice.web-a", "被拒的成员不能进入路由表");

        let r2 = b.proxy(group_proxy("web-b", "k")).await;
        assert!(
            r2.error.is_empty(),
            "同组第二成员（group_key 正确）应注册成功，而不是报路径占用：{}",
            r2.error
        );

        let hits: Vec<String> = (0..4).map(|_| hit()).collect();
        assert_eq!(
            hits.iter().filter(|n| n.as_str() == "alice.web-a").count(),
            2,
            "应轮询到 web-a：{hits:?}"
        );
        assert_eq!(
            hits.iter().filter(|n| n.as_str() == "alice.web-b").count(),
            2,
            "应轮询到 web-b：{hits:?}"
        );
        for pair in hits.windows(2) {
            assert_ne!(pair[0], pair[1], "连续请求应交替：{hits:?}");
        }

        // CloseProxy 只摘掉自己的成员，另一个继续服务。
        a.conn
            .send_msg(&FrpMessage::CloseProxy(CloseProxy {
                proxy_name: "alice.web-a".into(),
            }))
            .await
            .expect("发送 CloseProxy");
        timeout(Duration::from_secs(3), async {
            while hit() != "alice.web-b" {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("CloseProxy 后应只剩 web-b 成员");
        for _ in 0..3 {
            assert_eq!(hit(), "alice.web-b", "CloseProxy 不能把同组其他成员带走");
        }

        // 最后一个成员也关掉后，路由应彻底移除（域名可重新注册）。
        b.conn
            .send_msg(&FrpMessage::CloseProxy(CloseProxy {
                proxy_name: "alice.web-b".into(),
            }))
            .await
            .expect("发送 CloseProxy");
        timeout(Duration::from_secs(3), async {
            while table.lookup(domain, "/", None, VhostKind::Http).is_some() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("最后一个成员 CloseProxy 后路由应被移除");

        drop((a, b, bad));
    }

    /// Round 21 extra：暂停中的 vhost 分组成员不能被同 user、新 `client_id` 但
    /// 携带错误 `groupKey` 的新会话借冲突回收顶掉。
    ///
    /// 修复前：错误 key 的注册返回 resource conflict ⇒ control 回收暂停会话 ⇒
    /// 重试时域名桶为空、错误 key 的候选成了首个成员而注册成功。修复后：错误
    /// key 仍被拒、暂停会话原样保留（仍可续传）；正确 key 的成员直接作为新
    /// 成员加入，`lookup` 跳过暂停成员，且旧会话之后仍能用原续传令牌恢复。
    #[tokio::test]
    async fn suspended_vhost_group_wrong_key_keeps_session_and_correct_key_joins() {
        let cfg = test_cfg(Some(18080));
        let registry = test_registry(&cfg);
        let table = Arc::new(VhostTable::default());
        registry.attach_vhosts(table.clone());
        let domain = "x17-suspended-group.example";
        let session = ConnectionId::random();

        let group_proxy = |name: &str, key: &str| NewProxy {
            proxy_name: name.into(),
            proxy_type: "http".into(),
            custom_domains: vec![domain.into()],
            group: "x17grp".into(),
            group_key: key.into(),
            ..Default::default()
        };
        let route_owner = || -> Arc<ClientState> {
            table
                .lookup(domain, "/", None, VhostKind::Http)
                .expect("组路由应仍在路由表中")
                .0
                .client
                .clone()
        };

        let mut victim = spawn_session(
            &cfg,
            &registry,
            "run-x17-victim",
            "alice",
            "cid-x17-victim",
            nlink_state(session, true, None),
        )
        .await;
        let victim_client = wait_registered(&registry, "run-x17-victim").await;
        let resume_token = read_resume_token(&mut victim.conn).await;
        let resp = victim.proxy(group_proxy("victim-web", "secret-key")).await;
        assert!(
            resp.error.is_empty(),
            "暂停前的组首成员应注册成功：{}",
            resp.error
        );
        assert!(Arc::ptr_eq(&route_owner(), &victim_client));
        victim.close().await;
        assert_eq!(registry.suspended_count(), 1, "断线后应进入续传窗口");
        assert!(victim_client.is_suspended());

        // 同 user、不同 client_id，但 groupKey 错误的新会话：不能被当作重启回收旧会话。
        let mut attacker = spawn_session(
            &cfg,
            &registry,
            "run-x17-attacker",
            "alice",
            "cid-x17-attacker",
            nlink_state(ConnectionId::random(), true, None),
        )
        .await;
        let attacker_client = wait_registered(&registry, "run-x17-attacker").await;
        assert_eq!(
            registry.suspended_count(),
            1,
            "登录阶段不应按身份误回收旧会话"
        );
        let resp = attacker
            .proxy(group_proxy("attacker-web", "wrong-key"))
            .await;
        assert!(!resp.error.is_empty(), "错误 groupKey 必须被拒绝");
        assert!(
            resp.error.contains("已被占用"),
            "错误应仍是组身份冲突文案：{}",
            resp.error
        );
        assert_eq!(
            registry.suspended_count(),
            1,
            "错误 groupKey 不得回收暂停中的组会话"
        );
        assert!(victim_client.is_suspended(), "旧会话应仍在续传窗口");
        assert!(!victim_client.is_stopped(), "旧会话不得被停止");
        assert!(
            Arc::ptr_eq(&route_owner(), &victim_client),
            "错误 key 尝试后域名路由仍必须归暂停会话"
        );
        assert!(!attacker_client.has_proxy("alice.attacker-web"));

        // 正确 groupKey：直接加入同一组，不回收旧成员；lookup 跳过暂停成员。
        let mut good = spawn_session(
            &cfg,
            &registry,
            "run-x17-good",
            "alice",
            "cid-x17-good",
            nlink_state(ConnectionId::random(), true, None),
        )
        .await;
        let good_client = wait_registered(&registry, "run-x17-good").await;
        let resp = good.proxy(group_proxy("good-web", "secret-key")).await;
        assert!(
            resp.error.is_empty(),
            "正确 groupKey 应能直接加入暂停中的组：{}",
            resp.error
        );
        assert_eq!(
            registry.suspended_count(),
            1,
            "正确 key 加入不应回收暂停成员"
        );
        assert!(victim_client.is_suspended());
        assert!(!victim_client.is_stopped());
        assert!(good_client.has_proxy("alice.good-web"));
        let (picked, _) = table
            .lookup(domain, "/", None, VhostKind::Http)
            .expect("组路由应命中");
        assert!(
            Arc::ptr_eq(&picked.client, &good_client),
            "lookup 必须跳过暂停成员，把请求交给新成员"
        );

        // 旧会话仍可凭原续传令牌恢复：证明保留下来的是真正可续传的暂停会话。
        let mut resumed = spawn_session(
            &cfg,
            &registry,
            "run-x17-resumed",
            "alice",
            "cid-x17-victim",
            nlink_state(session, true, Some(resume_token.as_str())),
        )
        .await;
        let resumed_client = wait_registered(&registry, "run-x17-resumed").await;
        assert_eq!(registry.suspended_count(), 0, "暂停会话必须仍可续传");
        assert!(
            Arc::ptr_eq(&resumed_client, &victim_client),
            "续传应复用原 ClientState"
        );
        assert!(resumed_client.is_resumed_session());
        let _ = read_resume_token(&mut resumed.conn).await;

        registry.remove("run-x17-resumed");
        resumed.close().await;
        registry.remove("run-x17-good");
        good.close().await;
        registry.remove("run-x17-attacker");
        attacker.close().await;
    }

    /// Round 21 sibling follow-up：暂停会话同时挂着普通代理与受保护分组代理
    /// 时，普通兄弟代理的冲突回收只能做**路由级**回收（保留分组路由）；随后
    /// 错误 groupKey 的会话仍不能抢注分组域名，正确 key 的会话仍按组身份加入。
    ///
    /// 修复前 `reclaim_suspended_conflicts` 会整会话清理，普通兄弟冲突把
    /// 分组路由一起删掉，错误 key 的候选随后成为空桶里的首个成员。
    #[tokio::test]
    async fn suspended_vhost_group_plain_sibling_reclaim_preserves_group_key() {
        let cfg = test_cfg(Some(18080));
        let registry = test_registry(&cfg);
        let table = Arc::new(VhostTable::default());
        registry.attach_vhosts(table.clone());
        const PLAIN_DOMAIN: &str = "x21-sibling-plain.example";
        const GROUP_DOMAIN: &str = "x21-sibling-group.example";
        let session = ConnectionId::random();

        let plain_proxy = |name: &str| NewProxy {
            proxy_name: name.into(),
            proxy_type: "http".into(),
            custom_domains: vec![PLAIN_DOMAIN.into()],
            ..Default::default()
        };
        let group_proxy = |name: &str, key: &str| NewProxy {
            proxy_name: name.into(),
            proxy_type: "http".into(),
            custom_domains: vec![GROUP_DOMAIN.into()],
            group: "x21sibgrp".into(),
            group_key: key.into(),
            ..Default::default()
        };
        let group_owner = || -> Arc<ClientState> {
            table
                .lookup(GROUP_DOMAIN, "/", None, VhostKind::Http)
                .expect("分组路由应仍在路由表中")
                .0
                .client
                .clone()
        };

        let mut victim = spawn_session(
            &cfg,
            &registry,
            "run-x21-sibling-victim",
            "alice",
            "cid-x21-sibling-victim",
            nlink_state(session, true, None),
        )
        .await;
        let victim_client = wait_registered(&registry, "run-x21-sibling-victim").await;
        assert!(
            read_resume_token(&mut victim.conn).await.len() > 8,
            "暂停前应拿到续传令牌"
        );
        let resp = victim.proxy(plain_proxy("victim-plain")).await;
        assert!(
            resp.error.is_empty(),
            "暂停前的普通代理应注册成功：{}",
            resp.error
        );
        let resp = victim
            .proxy(group_proxy("victim-group", "secret-key"))
            .await;
        assert!(
            resp.error.is_empty(),
            "暂停前的分组代理应注册成功：{}",
            resp.error
        );
        assert!(Arc::ptr_eq(&group_owner(), &victim_client));
        victim.close().await;
        assert_eq!(registry.suspended_count(), 1, "断线后应进入续传窗口");
        assert!(victim_client.is_suspended());

        // 同 user、不同 client_id、普通兄弟路由（未带 group / key）：可以回收
        // 普通路由并重试成功，但只能路由级回收，不能停止整个暂停会话。
        let mut attacker = spawn_session(
            &cfg,
            &registry,
            "run-x21-sibling-attacker",
            "alice",
            "cid-x21-sibling-attacker",
            nlink_state(ConnectionId::random(), true, None),
        )
        .await;
        let attacker_client = wait_registered(&registry, "run-x21-sibling-attacker").await;
        let resp = attacker.proxy(plain_proxy("attacker-plain")).await;
        assert!(
            resp.error.is_empty(),
            "普通兄弟路由应走路由级回收并重试成功：{}",
            resp.error
        );
        assert_eq!(registry.suspended_count(), 1, "普通兄弟冲突不得整会话回收");
        assert!(victim_client.is_suspended());
        assert!(!victim_client.is_stopped(), "路由级回收不能停止暂停会话");
        assert!(attacker_client.has_proxy("alice.attacker-plain"));
        let (plain_route, _) = table
            .lookup(PLAIN_DOMAIN, "/", None, VhostKind::Http)
            .expect("普通兄弟域名应已归候选");
        assert!(Arc::ptr_eq(&plain_route.client, &attacker_client));
        assert!(
            Arc::ptr_eq(&group_owner(), &victim_client),
            "普通兄弟冲突后，受保护的分组路由必须仍归暂停会话"
        );

        // 错误 groupKey：普通兄弟路由已被摘掉，但分组路由还在；错误 key 仍
        // 被真实冲突拒绝，既不能注册也不能再触发整会话回收。
        let resp = attacker
            .proxy(group_proxy("attacker-group-wrong", "wrong-key"))
            .await;
        assert!(!resp.error.is_empty(), "错误 groupKey 必须被拒绝");
        assert!(
            resp.error.contains("已被占用"),
            "错误应为组身份冲突文案：{}",
            resp.error
        );
        assert_eq!(
            registry.suspended_count(),
            1,
            "错误 groupKey 不得回收仍保留分组路由的暂停会话"
        );
        assert!(victim_client.is_suspended());
        assert!(!victim_client.is_stopped());
        assert!(!attacker_client.has_proxy("alice.attacker-group-wrong"));
        assert!(
            Arc::ptr_eq(&group_owner(), &victim_client),
            "错误 key 尝试后分组域名仍必须归暂停会话"
        );

        // 正确 groupKey：直接加入同组，不回收旧成员；lookup 跳过暂停成员。
        let mut good = spawn_session(
            &cfg,
            &registry,
            "run-x21-sibling-good",
            "alice",
            "cid-x21-sibling-good",
            nlink_state(ConnectionId::random(), true, None),
        )
        .await;
        let good_client = wait_registered(&registry, "run-x21-sibling-good").await;
        let resp = good.proxy(group_proxy("good-group", "secret-key")).await;
        assert!(
            resp.error.is_empty(),
            "正确 groupKey 应能直接加入暂停中的组：{}",
            resp.error
        );
        assert_eq!(registry.suspended_count(), 1);
        assert!(victim_client.is_suspended());
        assert!(!victim_client.is_stopped());
        assert!(good_client.has_proxy("alice.good-group"));
        let (picked, _) = table
            .lookup(GROUP_DOMAIN, "/", None, VhostKind::Http)
            .expect("组路由应命中");
        assert!(
            Arc::ptr_eq(&picked.client, &good_client),
            "lookup 必须跳过暂停成员，把请求交给新成员"
        );

        registry.remove("run-x21-sibling-good");
        good.close().await;
        registry.remove("run-x21-sibling-attacker");
        attacker.close().await;
    }

    // ------------------------------------------------------------------
    // Round 17：面板替换 / 回滚与在途 NewProxy 的串行化
    // ------------------------------------------------------------------

    /// 带 `server_cmd` 能力的控制会话，用于驱动面板 `add_proxy` 的服务端
    /// 注册 / 回滚路径（`spawn_session` 默认 caps 没开管理命令）。
    async fn spawn_admin_session(
        cfg: &Arc<ServerConfig>,
        registry: &Arc<Registry>,
        run_id: &str,
    ) -> Session {
        spawn_admin_session_with_role(cfg, registry, run_id, Role::unrestricted()).await
    }

    /// 同 [`spawn_admin_session`]，但使用指定的 RBAC 角色。
    async fn spawn_admin_session_with_role(
        cfg: &Arc<ServerConfig>,
        registry: &Arc<Registry>,
        run_id: &str,
        role: Role,
    ) -> Session {
        spawn_admin_session_with_role_wire(cfg, registry, run_id, role, WireVersion::V1).await
    }

    /// 同 [`spawn_admin_session`]，但控制连接走 v2（近帧上限的 `NewProxy` 测试用）。
    async fn spawn_admin_session_v2(
        cfg: &Arc<ServerConfig>,
        registry: &Arc<Registry>,
        run_id: &str,
    ) -> Session {
        spawn_admin_session_with_role_wire(
            cfg,
            registry,
            run_id,
            Role::unrestricted(),
            WireVersion::V2,
        )
        .await
    }

    async fn spawn_admin_session_with_role_wire(
        cfg: &Arc<ServerConfig>,
        registry: &Arc<Registry>,
        run_id: &str,
        role: Role,
        wire_version: WireVersion,
    ) -> Session {
        spawn_admin_session_with_role_wire_opts(cfg, registry, run_id, role, wire_version, false)
            .await
    }

    /// 同 [`spawn_admin_session_with_role_wire`]，并可协商 v1 `udp_large`
    /// （66,060 字节上限；Round 20 的长名 `ServerCmd` / `NewProxyResp` 测试用）。
    async fn spawn_admin_session_with_role_wire_opts(
        cfg: &Arc<ServerConfig>,
        registry: &Arc<Registry>,
        run_id: &str,
        role: Role,
        wire_version: WireVersion,
        udp_large: bool,
    ) -> Session {
        // v2 近 64 KiB 的 NewProxy / ServerCmdResp 需要足够的管道容量。
        let (server_io, client_io) = tokio::io::duplex(1024 * 1024);
        let mut server = FrpConn::new(Box::pin(server_io), wire_version);
        let mut client = FrpConn::new(Box::pin(client_io), wire_version);
        if udp_large {
            server.set_udp_large(true);
            client.set_udp_large(true);
        }
        let st = nlink_state(ConnectionId::random(), false, None);
        server.enable_nlink(st.clone());
        client.enable_nlink(st);
        let login = Login {
            user: "alice".into(),
            client_id: run_id.into(),
            ..Default::default()
        };
        let task = tokio::spawn(handle_control(
            server,
            login,
            run_id.to_string(),
            false,
            frpx_common::frp::msg::FrpxCaps {
                server_cmd: true,
                ..Default::default()
            },
            wire_version,
            "127.0.0.1:40000".parse().unwrap(),
            role,
            cfg.clone(),
            registry.clone(),
            None,
        ));
        Session { task, conn: client }
    }

    /// 带 NLink 续传 + `server_cmd` 能力的 v2 控制会话（Round 20 续传快照测试用）。
    ///
    /// 第一次用某个 `(client_id, session_id)` 建连后注册代理并 `close()`，会话
    /// 进入暂停；用同一对 `(client_id, session_id)` 再建一条即命中续传，复用
    /// 同一个 `ClientState` / 监听器。
    async fn spawn_resume_admin_session_v2(
        cfg: &Arc<ServerConfig>,
        registry: &Arc<Registry>,
        run_id: &str,
        client_id: &str,
        session_id: ConnectionId,
        resume_token: Option<&str>,
    ) -> Session {
        let (server_io, client_io) = tokio::io::duplex(1024 * 1024);
        let mut server = FrpConn::new(Box::pin(server_io), WireVersion::V2);
        let mut client = FrpConn::new(Box::pin(client_io), WireVersion::V2);
        let st = nlink_state(session_id, true, resume_token);
        server.enable_nlink(st.clone());
        client.enable_nlink(st);
        let login = Login {
            user: "alice".into(),
            client_id: client_id.into(),
            ..Default::default()
        };
        let task = tokio::spawn(handle_control(
            server,
            login,
            run_id.to_string(),
            false,
            frpx_common::frp::msg::FrpxCaps {
                server_cmd: true,
                ..Default::default()
            },
            WireVersion::V2,
            "127.0.0.1:40000".parse().unwrap(),
            Role::unrestricted(),
            cfg.clone(),
            registry.clone(),
            None,
        ));
        Session { task, conn: client }
    }

    async fn recv_control_msg(conn: &mut FrpConn) -> FrpMessage {
        recv_control_msg_within(conn, Duration::from_secs(5)).await
    }

    async fn recv_control_msg_within(conn: &mut FrpConn, within: Duration) -> FrpMessage {
        timeout(within, async {
            loop {
                match conn.recv_event().await.expect("读取控制消息") {
                    ConnEvent::NLink(_) => continue,
                    ConnEvent::Msg(m) => return *m,
                    ConnEvent::Closed => panic!("等待控制消息前控制连接已关闭"),
                }
            }
        })
        .await
        .expect("等待控制消息超时")
    }

    fn free_port_pair() -> (u16, u16) {
        loop {
            let a = free_tcp_port();
            let b = free_tcp_port();
            if a != b {
                return (a, b);
            }
        }
    }

    fn admin_new_proxy(port: u16) -> frpx_common::config::ProxyConfig {
        frpx_common::config::ProxyConfig {
            name: "target".into(),
            proxy_type: "tcp".into(),
            local_addr: "127.0.0.1:1".into(),
            remote_port: port,
            ..Default::default()
        }
    }

    fn ok_server_cmd_resp(cmd: &ServerCmd) -> ServerCmdResp {
        ServerCmdResp {
            id: cmd.id.clone(),
            op: cmd.op.clone(),
            proxy_name: cmd.proxy_name.clone(),
            error: String::new(),
            ..Default::default()
        }
    }

    /// 带旧配置 / 有效加密开关的 `ServerCmdResp`（Round 18 客户端回执）。
    fn server_cmd_resp_with_previous(
        cmd: &ServerCmd,
        previous: Option<&NewProxy>,
        use_encryption: bool,
        use_compression: bool,
    ) -> ServerCmdResp {
        ServerCmdResp {
            id: cmd.id.clone(),
            op: cmd.op.clone(),
            proxy_name: cmd.proxy_name.clone(),
            error: String::new(),
            use_encryption,
            use_compression,
            previous_proxy: previous
                .map(|p| serde_json::to_value(p).expect("旧 NewProxy 可序列化")),
        }
    }

    /// 直接向控制循环发一条面板 `add_proxy` 命令（绕过 admin 任务 / 串行锁），
    /// 返回控制循环实际下发的 `ServerCmd` 与结果 oneshot。
    async fn send_raw_admin_add(
        sess: &mut Session,
        client: &Arc<ClientState>,
        cmd: ServerCmd,
    ) -> (
        ServerCmd,
        tokio::sync::oneshot::Receiver<Result<Option<String>, String>>,
    ) {
        let (tx, rx) = tokio::sync::oneshot::channel();
        client
            .req_tx()
            .send(CtrlCmd::ServerCmd {
                cmd: Box::new(cmd),
                ack: tx,
            })
            .expect("发送面板命令");
        let sent = match recv_control_msg(&mut sess.conn).await {
            FrpMessage::ServerCmd(cmd) => cmd,
            other => panic!("期望 ServerCmd，实际 {}", other.name()),
        };
        (sent, rx)
    }

    /// Round 17：面板替换与在途旧 `NewProxy`。
    ///
    /// 控制循环收到客户端 `ServerCmdResp` 后先自己注册新配置；随后才读到
    /// 那条替换前已排队的旧 `NewProxy`（最坏顺序：旧请求在面板替换成功之后
    /// 才到）。旧实现里 admin 在循环外并发 `register_proxy(new)`，两边可能
    /// 都看到 `has_proxy == false` 各绑一个端口，或者旧请求后到把新端口覆盖
    /// 掉、面板却回报成功。现在必须只剩新端口、且只有一个代理名额。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn round17_panel_replacement_after_inflight_newproxy_keeps_only_new_listener() {
        for iter in 0..8 {
            let (p_old, p_new) = free_port_pair();
            let cfg = test_cfg(None);
            let registry = test_registry(&cfg);
            let run_id = format!("run-r17-replace-{iter}");
            let mut sess = spawn_admin_session(&cfg, &registry, &run_id).await;
            let c = wait_registered(&registry, &run_id).await;
            let add = tokio::spawn({
                let cfg = cfg.clone();
                let registry = registry.clone();
                let run_id = run_id.clone();
                async move {
                    crate::admin::add_proxy(&cfg, &registry, &run_id, admin_new_proxy(p_new)).await
                }
            });

            let cmd = match recv_control_msg(&mut sess.conn).await {
                FrpMessage::ServerCmd(cmd) => cmd,
                other => panic!("iter {iter}: 期望 ServerCmd，实际 {}", other.name()),
            };
            assert_eq!(cmd.op, msg::CMD_ADD_PROXY);
            // Round 20：add 的外层 `proxy_name` 已省掉，本地名在 `proxy.name` 里。
            assert!(cmd.proxy_name.is_empty());
            assert_eq!(
                cmd.proxy
                    .as_ref()
                    .and_then(|v| v.get("name"))
                    .and_then(|v| v.as_str()),
                Some("target")
            );
            sess.conn
                .send_msg(&FrpMessage::ServerCmdResp(ok_server_cmd_resp(&cmd)))
                .await
                .expect("回 ServerCmdResp");
            // 已缓冲 / 迟到的旧 NewProxy：remote_port 仍是旧端口。
            sess.conn
                .send_msg(&FrpMessage::NewProxy(tcp_proxy("alice.target", p_old)))
                .await
                .expect("发送旧 NewProxy");

            let old_resp = match recv_control_msg(&mut sess.conn).await {
                FrpMessage::NewProxyResp(r) => r,
                other => panic!("iter {iter}: 期望 NewProxyResp，实际 {}", other.name()),
            };
            assert_eq!(old_resp.proxy_name, "alice.target");
            assert!(
                old_resp.error.is_empty(),
                "iter {iter}: 旧的已过期请求应得到幂等成功回执，不能影响面板替换：{old_resp:?}"
            );

            let add_res = timeout(Duration::from_secs(5), add)
                .await
                .expect("add_proxy 超时")
                .expect("add 任务 panic");
            assert!(add_res.is_ok(), "iter {iter}: 面板替换应成功：{add_res:?}");
            let ports = registry.reserved_ports();
            assert_eq!(
                ports.len(),
                1,
                "iter {iter}: 不能同时留下新旧两个监听器（p_old={p_old}, p_new={p_new}）：{ports:?}"
            );
            assert!(
                ports.contains(&p_new) && !ports.contains(&p_old),
                "iter {iter}: 面板替换的新端口 p_new={p_new} 必须存活，旧端口 p_old={p_old} 不能残留：{ports:?}"
            );
            assert_eq!(c.proxy_count(), 1, "iter {iter}: 只应占一个代理名额");
            assert!(c.has_proxy("alice.target"));
            sess.close().await;
        }
    }

    /// Round 17：面板替换失败（新端口不在 allowPorts）时，旧的在途 `NewProxy`
    /// 可能在回滚前落地注册成功。旧实现 rollback 只让客户端删本地配置；客户端
    /// 也不补 `CloseProxy`，旧端口 / 监听器就永久留在服务端。现在控制循环在
    /// 注册失败时先幂等回收同名注册，回滚回执后还会再清一次；测试故意让
    /// **客户端不补 CloseProxy**，验证服务端自己就清干净。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn round17_failed_panel_replacement_closes_old_inflight_registration() {
        let (p_old, p_new) = free_port_pair();
        let mut raw = (*test_cfg(None)).clone();
        raw.allow_ports =
            frpx_common::config::parse_port_ranges(&p_old.to_string()).expect("构造 allowPorts");
        let cfg = Arc::new(raw);
        let registry = test_registry(&cfg);
        let run_id = "run-r17-rollback";
        let mut sess = spawn_admin_session(&cfg, &registry, run_id).await;
        let c = wait_registered(&registry, run_id).await;
        let add = tokio::spawn({
            let cfg = cfg.clone();
            let registry = registry.clone();
            async move { crate::admin::add_proxy(&cfg, &registry, run_id, admin_new_proxy(p_new)).await }
        });

        let cmd = match recv_control_msg(&mut sess.conn).await {
            FrpMessage::ServerCmd(cmd) => cmd,
            other => panic!("期望 ServerCmd，实际 {}", other.name()),
        };
        assert_eq!(cmd.op, msg::CMD_ADD_PROXY);
        sess.conn
            .send_msg(&FrpMessage::ServerCmdResp(ok_server_cmd_resp(&cmd)))
            .await
            .expect("回 ServerCmdResp");
        // 客户端刚回执，旧的 NewProxy 就到达（且排在回滚 ServerCmdResp 之前）。
        sess.conn
            .send_msg(&FrpMessage::NewProxy(tcp_proxy("alice.target", p_old)))
            .await
            .expect("发送旧 NewProxy");

        let mut rollback_seen = false;
        let mut old_resp_seen = false;
        while !rollback_seen || !old_resp_seen {
            match recv_control_msg(&mut sess.conn).await {
                FrpMessage::ServerCmd(rollback) => {
                    assert_eq!(rollback.op, msg::CMD_REMOVE_PROXY);
                    assert_eq!(rollback.proxy_name, "target");
                    assert_eq!(rollback.reason, "rollback");
                    assert!(!rollback_seen, "回滚命令只应下发一次");
                    rollback_seen = true;
                    sess.conn
                        .send_msg(&FrpMessage::ServerCmdResp(ok_server_cmd_resp(&rollback)))
                        .await
                        .expect("回滚 ServerCmdResp");
                }
                FrpMessage::NewProxyResp(r) => {
                    assert_eq!(r.proxy_name, "alice.target");
                    assert!(r.error.is_empty(), "旧在途注册在回滚前应成功：{r:?}");
                    old_resp_seen = true;
                }
                other => panic!("意外控制消息：{}", other.name()),
            }
        }

        let add_res = timeout(Duration::from_secs(5), add)
            .await
            .expect("add_proxy 超时")
            .expect("add 任务 panic");
        assert!(
            add_res.is_err(),
            "新端口 p_new={p_new} 不在 allowPorts，面板替换应失败：{add_res:?}"
        );
        assert!(
            add_res.unwrap_err().contains("已回滚"),
            "错误文案应说明已回滚"
        );
        let ports = registry.reserved_ports();
        assert!(
            ports.is_empty(),
            "回滚后不能残留旧在途注册的端口 / 监听器（p_old={p_old}）：{ports:?}"
        );
        assert!(
            !c.has_proxy("alice.target"),
            "ClientState 里不能残留旧代理条目"
        );
        assert_eq!(c.proxy_count(), 0);
        sess.close().await;
    }

    // ------------------------------------------------------------------
    // Round 18：失败替换恢复旧配置、回滚代次、grant 有界与回执超时清理
    // ------------------------------------------------------------------

    /// Round 18：同名面板替换失败时必须把旧的可用代理**恢复**回来，而不是
    /// 只把新代理删掉、让旧监听器 / 域名 / 指标一起消失。
    ///
    /// 两种旧配置来源都要覆盖：
    /// * `from_client=true`：新客户端在 `ServerCmdResp.previous_proxy` 里回报
    ///   被覆盖的旧动态配置（有效 NewProxy 形态）；
    /// * `from_client=false`：旧客户端 / 没带字段时，用控制循环自己保存的
    ///   `registered_wires` 快照兜底。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn round18_failed_panel_replacement_restores_old_registration() {
        for from_client in [true, false] {
            let (p_old, p_new) = free_port_pair();
            let mut raw = (*test_cfg(None)).clone();
            // 只允许旧端口 ⇒ 新注册必失败（而且是在拆掉旧监听器之后失败）。
            raw.allow_ports = frpx_common::config::parse_port_ranges(&p_old.to_string())
                .expect("构造 allowPorts");
            let cfg = Arc::new(raw);
            let registry = test_registry(&cfg);
            let run_id = format!("run-r18-restore-{}", u8::from(from_client));
            let mut sess = spawn_admin_session(&cfg, &registry, &run_id).await;
            let c = wait_registered(&registry, &run_id).await;

            let old_wire = tcp_proxy("alice.target", p_old);
            let old_resp = sess.proxy(old_wire.clone()).await;
            assert!(
                old_resp.error.is_empty(),
                "前置：旧代理应能注册：{old_resp:?}"
            );
            assert_eq!(c.proxy_count(), 1);
            assert_eq!(registry.metrics().proxies_active.get(), 1);

            let add = tokio::spawn({
                let cfg = cfg.clone();
                let registry = registry.clone();
                let run_id = run_id.clone();
                async move {
                    crate::admin::add_proxy(&cfg, &registry, &run_id, admin_new_proxy(p_new)).await
                }
            });
            let cmd = match recv_control_msg(&mut sess.conn).await {
                FrpMessage::ServerCmd(cmd) => cmd,
                other => panic!(
                    "from_client={from_client}: 期望 ServerCmd，实际 {}",
                    other.name()
                ),
            };
            assert_eq!(cmd.op, msg::CMD_ADD_PROXY);
            let resp =
                server_cmd_resp_with_previous(&cmd, from_client.then_some(&old_wire), false, false);
            sess.conn
                .send_msg(&FrpMessage::ServerCmdResp(resp))
                .await
                .expect("回 ServerCmdResp");

            let rollback = match recv_control_msg(&mut sess.conn).await {
                FrpMessage::ServerCmd(cmd) => cmd,
                other => panic!(
                    "from_client={from_client}: 期望回滚 ServerCmd，实际 {}",
                    other.name()
                ),
            };
            assert_eq!(rollback.op, msg::CMD_REMOVE_PROXY);
            assert_eq!(rollback.reason, "rollback");
            assert_eq!(rollback.rollback_of, cmd.id, "回滚必须标出是哪一次新增失败");
            assert!(
                rollback.rollback_restore,
                "旧配置已恢复时必须让客户端也恢复旧快照"
            );
            sess.conn
                .send_msg(&FrpMessage::ServerCmdResp(ok_server_cmd_resp(&rollback)))
                .await
                .expect("回滚 ServerCmdResp");

            let add_res = timeout(Duration::from_secs(5), add)
                .await
                .expect("add_proxy 超时")
                .expect("add 任务 panic");
            let e = add_res.expect_err("新端口不在 allowPorts，替换应失败");
            assert!(
                e.contains("已回滚") && e.contains("恢复旧配置"),
                "错误应说明已回滚并恢复旧配置：{e}"
            );

            assert_eq!(
                registry.reserved_ports(),
                vec![p_old],
                "from_client={from_client}: 旧端口必须恢复，新端口不能残留（p_old={p_old}, p_new={p_new}）"
            );
            assert!(c.has_proxy("alice.target"));
            assert_eq!(c.proxy_count(), 1);
            assert!(
                c.reusable_proxy("alice.target", &proxy_signature(&old_wire))
                    .is_some(),
                "from_client={from_client}: 恢复后的登记必须还是旧配置指纹"
            );
            assert_eq!(
                registry.metrics().proxies_active.get(),
                1,
                "from_client={from_client}: 恢复旧配置后活跃代理数必须回到 1"
            );
            sess.close().await;
        }
    }

    /// Round 18：失败的**较旧**新增 A 的回滚回执晚到时，不能按名把同名
    /// **较新**成功新增 B 的注册关闭。
    ///
    /// 这里绕过 admin 层的同名串行锁，直接给控制循环喂两次 Add，专门验证
    /// 控制循环自己的代次保护（`AddRollback.failed_epoch` 与 `AdminGrant.epoch`）。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn round18_older_rollback_ack_does_not_close_newer_add_success() {
        let (p_bad, p_ok) = free_port_pair();
        let mut raw = (*test_cfg(None)).clone();
        raw.allow_ports =
            frpx_common::config::parse_port_ranges(&p_ok.to_string()).expect("构造 allowPorts");
        let cfg = Arc::new(raw);
        let registry = test_registry(&cfg);
        let run_id = "run-r18-rollback-late-ack";
        let mut sess = spawn_admin_session(&cfg, &registry, run_id).await;
        let c = wait_registered(&registry, run_id).await;

        let add_a = ServerCmd {
            id: "r18-add-a".to_string(),
            op: msg::CMD_ADD_PROXY.to_string(),
            proxy_name: "target".to_string(),
            proxy: Some(serde_json::to_value(admin_new_proxy(p_bad)).expect("序列化新增 A 配置")),
            reason: "dashboard".to_string(),
            ..Default::default()
        };
        let (cmd_a, ack_a) = send_raw_admin_add(&mut sess, &c, add_a).await;
        assert_eq!(cmd_a.id, "r18-add-a");
        sess.conn
            .send_msg(&FrpMessage::ServerCmdResp(ok_server_cmd_resp(&cmd_a)))
            .await
            .expect("回 A 的 ServerCmdResp");
        let rollback_a = match recv_control_msg(&mut sess.conn).await {
            FrpMessage::ServerCmd(cmd) => cmd,
            other => panic!("期望 A 的回滚命令，实际 {}", other.name()),
        };
        assert_eq!(rollback_a.rollback_of, "r18-add-a");
        assert_eq!(rollback_a.reason, "rollback");
        assert!(!rollback_a.rollback_restore);

        // A 的回滚回执先不回。此时同名新增 B 成功落地。
        let add_b = ServerCmd {
            id: "r18-add-b".to_string(),
            op: msg::CMD_ADD_PROXY.to_string(),
            proxy_name: "target".to_string(),
            proxy: Some(serde_json::to_value(admin_new_proxy(p_ok)).expect("序列化新增 B 配置")),
            reason: "dashboard".to_string(),
            ..Default::default()
        };
        let (cmd_b, mut ack_b) = send_raw_admin_add(&mut sess, &c, add_b).await;
        assert_eq!(cmd_b.id, "r18-add-b");
        sess.conn
            .send_msg(&FrpMessage::ServerCmdResp(ok_server_cmd_resp(&cmd_b)))
            .await
            .expect("回 B 的 ServerCmdResp");
        let b_result = timeout(Duration::from_secs(5), &mut ack_b)
            .await
            .expect("等待 B 的 ack 超时")
            .expect("B 的 ack 通道");
        assert!(b_result.is_ok(), "B 应注册成功：{b_result:?}");
        let sig_b = proxy_signature(&tcp_proxy("alice.target", p_ok));
        assert!(c.reusable_proxy("alice.target", &sig_b).is_some());

        // 现在才让 A 的回滚回执到达：不能关掉已经成功的 B。
        sess.conn
            .send_msg(&FrpMessage::ServerCmdResp(ok_server_cmd_resp(&rollback_a)))
            .await
            .expect("回 A 的回滚 ServerCmdResp");
        let a_result = timeout(Duration::from_secs(5), ack_a)
            .await
            .expect("等待 A 的 ack 超时")
            .expect("A 的 ack 通道");
        assert!(a_result.is_err(), "A 应返回失败：{a_result:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;

        assert_eq!(
            registry.reserved_ports(),
            vec![p_ok],
            "较旧回滚回执不能关闭较新成功的 B（p_bad={p_bad}, p_ok={p_ok}）"
        );
        assert!(c.has_proxy("alice.target"));
        assert_eq!(c.proxy_count(), 1);
        assert!(
            c.reusable_proxy("alice.target", &sig_b).is_some(),
            "最终登记的必须是 B 的配置"
        );
        sess.close().await;
    }

    /// Round 18：两个同名 `admin::add_proxy` 并发时，第一个失败回滚完成前，
    /// 第二个的 `ServerCmd` 不应下发；第一个回滚结束后第二个成功且不被误关。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn round18_concurrent_same_name_admin_adds_are_serialized() {
        let (p_bad, p_ok) = free_port_pair();
        let mut raw = (*test_cfg(None)).clone();
        raw.allow_ports =
            frpx_common::config::parse_port_ranges(&p_ok.to_string()).expect("构造 allowPorts");
        let cfg = Arc::new(raw);
        let registry = test_registry(&cfg);
        let run_id = "run-r18-admin-serialize";
        let mut sess = spawn_admin_session(&cfg, &registry, run_id).await;
        let c = wait_registered(&registry, run_id).await;

        let add_a = tokio::spawn({
            let cfg = cfg.clone();
            let registry = registry.clone();
            async move { crate::admin::add_proxy(&cfg, &registry, run_id, admin_new_proxy(p_bad)).await }
        });
        let cmd_a = match recv_control_msg(&mut sess.conn).await {
            FrpMessage::ServerCmd(cmd) => cmd,
            other => panic!("期望 A 的 ServerCmd，实际 {}", other.name()),
        };
        sess.conn
            .send_msg(&FrpMessage::ServerCmdResp(ok_server_cmd_resp(&cmd_a)))
            .await
            .expect("回 A 的 ServerCmdResp");
        let rollback_a = match recv_control_msg(&mut sess.conn).await {
            FrpMessage::ServerCmd(cmd) => cmd,
            other => panic!("期望 A 的回滚命令，实际 {}", other.name()),
        };
        assert_eq!(rollback_a.rollback_of, cmd_a.id);

        let add_b = tokio::spawn({
            let cfg = cfg.clone();
            let registry = registry.clone();
            async move { crate::admin::add_proxy(&cfg, &registry, run_id, admin_new_proxy(p_ok)).await }
        });
        tokio::time::sleep(Duration::from_millis(100)).await;

        // A 还在等回滚回执 ⇒ 同名 B 必须被串行锁挡住，不能抢先下发 / 注册。
        let early = timeout(Duration::from_millis(200), async {
            loop {
                match sess.conn.recv_event().await.expect("读取控制消息") {
                    ConnEvent::NLink(_) => continue,
                    ConnEvent::Msg(m) => return *m,
                    ConnEvent::Closed => panic!("控制连接提前关闭"),
                }
            }
        })
        .await;
        assert!(
            early.is_err(),
            "同名第二个 admin 新增应等第一个回滚完成；提前收到 {}",
            early.map(|m| m.name()).unwrap_or_default()
        );

        sess.conn
            .send_msg(&FrpMessage::ServerCmdResp(ok_server_cmd_resp(&rollback_a)))
            .await
            .expect("回 A 的回滚 ServerCmdResp");
        let a_res = timeout(Duration::from_secs(5), add_a)
            .await
            .expect("A add 超时")
            .expect("A add 任务 panic");
        assert!(a_res.is_err(), "A 应失败：{a_res:?}");

        let cmd_b = match recv_control_msg(&mut sess.conn).await {
            FrpMessage::ServerCmd(cmd) => cmd,
            other => panic!("期望 B 的 ServerCmd，实际 {}", other.name()),
        };
        assert_eq!(cmd_b.op, msg::CMD_ADD_PROXY);
        assert_ne!(cmd_b.id, cmd_a.id);
        sess.conn
            .send_msg(&FrpMessage::ServerCmdResp(ok_server_cmd_resp(&cmd_b)))
            .await
            .expect("回 B 的 ServerCmdResp");
        let b_res = timeout(Duration::from_secs(5), add_b)
            .await
            .expect("B add 超时")
            .expect("B add 任务 panic");
        assert!(b_res.is_ok(), "B 应成功：{b_res:?}");

        assert_eq!(registry.reserved_ports(), vec![p_ok]);
        assert_eq!(c.proxy_count(), 1);
        assert!(c
            .reusable_proxy(
                "alice.target",
                &proxy_signature(&tcp_proxy("alice.target", p_ok))
            )
            .is_some());
        sess.close().await;
    }

    /// Round 18：面板等待回执的 oneshot 已关闭（超时 / 调用方取消）时，
    /// 迟到的 Add 回执不能把新代理真的留在服务端：应撤销新注册、恢复旧配置，
    /// 并给客户端发 `rollback_restore=true` 的回滚。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn round18_add_resp_with_closed_ack_rolls_back_late_registration() {
        let (p_old, p_new) = free_port_pair();
        let cfg = test_cfg(None);
        let registry = test_registry(&cfg);
        let run_id = "run-r18-closed-ack";
        let mut sess = spawn_admin_session(&cfg, &registry, run_id).await;
        let c = wait_registered(&registry, run_id).await;
        let old_wire = tcp_proxy("alice.target", p_old);
        assert!(sess.proxy(old_wire.clone()).await.error.is_empty());
        assert_eq!(registry.reserved_ports(), vec![p_old]);

        let (tx, rx) = tokio::sync::oneshot::channel::<Result<Option<String>, String>>();
        drop(rx); // 模拟面板已经超时 / 不再等回执
        let add = ServerCmd {
            id: "r18-closed-ack".to_string(),
            op: msg::CMD_ADD_PROXY.to_string(),
            proxy_name: "target".to_string(),
            proxy: Some(serde_json::to_value(admin_new_proxy(p_new)).expect("序列化配置")),
            reason: "dashboard".to_string(),
            ..Default::default()
        };
        c.req_tx()
            .send(CtrlCmd::ServerCmd {
                cmd: Box::new(add),
                ack: tx,
            })
            .expect("发送面板命令");
        let sent = match recv_control_msg(&mut sess.conn).await {
            FrpMessage::ServerCmd(cmd) => cmd,
            other => panic!("期望 ServerCmd，实际 {}", other.name()),
        };
        sess.conn
            .send_msg(&FrpMessage::ServerCmdResp(server_cmd_resp_with_previous(
                &sent,
                Some(&old_wire),
                false,
                false,
            )))
            .await
            .expect("回 ServerCmdResp");

        let rollback = match recv_control_msg(&mut sess.conn).await {
            FrpMessage::ServerCmd(cmd) => cmd,
            other => panic!("期望回滚 ServerCmd，实际 {}", other.name()),
        };
        assert_eq!(rollback.op, msg::CMD_REMOVE_PROXY);
        assert_eq!(rollback.reason, "rollback");
        assert_eq!(rollback.rollback_of, sent.id);
        assert!(rollback.rollback_restore, "迟到注册被撤销后应恢复旧配置");
        sess.conn
            .send_msg(&FrpMessage::ServerCmdResp(ok_server_cmd_resp(&rollback)))
            .await
            .expect("回滚 ServerCmdResp");
        tokio::time::sleep(Duration::from_millis(100)).await;

        assert_eq!(
            registry.reserved_ports(),
            vec![p_old],
            "ack 已关闭时迟到的注册（p_new={p_new}）不能留下；旧端口 {p_old} 应恢复"
        );
        assert!(c.has_proxy("alice.target"));
        assert_eq!(c.proxy_count(), 1);
        assert!(c
            .reusable_proxy("alice.target", &proxy_signature(&old_wire))
            .is_some());
        assert_eq!(registry.metrics().proxies_active.get(), 1);
        sess.close().await;
    }

    /// Round 18：回执超时**发生在客户端回复之前**：5s tick 应取消挂起的 Add，
    /// 向客户端下发回滚；之后迟到的 `ServerCmdResp` 被忽略，不能再注册 / 绑端口。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn round18_timed_out_pending_add_is_cancelled_and_late_resp_ignored() {
        let (p_old, p_new) = free_port_pair();
        let cfg = test_cfg(None);
        let registry = test_registry(&cfg);
        let run_id = "run-r18-timeout-sweep";
        let mut sess = spawn_admin_session(&cfg, &registry, run_id).await;
        let c = wait_registered(&registry, run_id).await;
        let old_wire = tcp_proxy("alice.target", p_old);
        assert!(sess.proxy(old_wire.clone()).await.error.is_empty());

        let (tx, rx) = tokio::sync::oneshot::channel::<Result<Option<String>, String>>();
        drop(rx);
        let add = ServerCmd {
            id: "r18-sweep".to_string(),
            op: msg::CMD_ADD_PROXY.to_string(),
            proxy_name: "target".to_string(),
            proxy: Some(serde_json::to_value(admin_new_proxy(p_new)).expect("序列化配置")),
            reason: "dashboard".to_string(),
            ..Default::default()
        };
        c.req_tx()
            .send(CtrlCmd::ServerCmd {
                cmd: Box::new(add),
                ack: tx,
            })
            .expect("发送面板命令");
        let sent = match recv_control_msg(&mut sess.conn).await {
            FrpMessage::ServerCmd(cmd) => cmd,
            other => panic!("期望 ServerCmd，实际 {}", other.name()),
        };
        // 故意不回 ServerCmdResp，等 5s 心跳 tick 的清理器取消它。
        let rollback = match recv_control_msg_within(&mut sess.conn, Duration::from_secs(12)).await
        {
            FrpMessage::ServerCmd(cmd) => cmd,
            other => panic!("期望超时回滚 ServerCmd，实际 {}", other.name()),
        };
        assert_eq!(rollback.op, msg::CMD_REMOVE_PROXY);
        assert_eq!(rollback.rollback_of, sent.id);
        assert_eq!(rollback.reason, "rollback");
        assert!(rollback.rollback_restore);
        sess.conn
            .send_msg(&FrpMessage::ServerCmdResp(ok_server_cmd_resp(&rollback)))
            .await
            .expect("回滚 ServerCmdResp");

        // 迟到的 Add 回执：pending 已被清理，不能再触发任何注册。
        sess.conn
            .send_msg(&FrpMessage::ServerCmdResp(server_cmd_resp_with_previous(
                &sent,
                Some(&old_wire),
                false,
                false,
            )))
            .await
            .expect("迟到 ServerCmdResp");
        tokio::time::sleep(Duration::from_millis(150)).await;

        assert_eq!(
            registry.reserved_ports(),
            vec![p_old],
            "超时取消后迟到回执不能注册 p_new={p_new}，旧端口 {p_old} 必须还在"
        );
        assert!(c.has_proxy("alice.target"));
        assert_eq!(c.proxy_count(), 1);
        assert!(c
            .reusable_proxy("alice.target", &proxy_signature(&old_wire))
            .is_some());
        assert_eq!(registry.metrics().proxies_active.get(), 1);
        sess.close().await;
    }

    /// Round 18：客户端回执里的有效加密 / 压缩开关（代理级 OR 客户端级）必须
    /// 进入服务端注册配置与指纹，而且成功 ack 直接带回 `remote_addr`。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn round18_panel_add_ack_effective_flags_are_registered_and_remote_returned() {
        let p_new = free_tcp_port();
        let cfg = test_cfg(None);
        let registry = test_registry(&cfg);
        let run_id = "run-r18-effective-flags";
        let mut sess = spawn_admin_session(&cfg, &registry, run_id).await;
        let c = wait_registered(&registry, run_id).await;

        let add = tokio::spawn({
            let cfg = cfg.clone();
            let registry = registry.clone();
            async move { crate::admin::add_proxy(&cfg, &registry, run_id, admin_new_proxy(p_new)).await }
        });
        let cmd = match recv_control_msg(&mut sess.conn).await {
            FrpMessage::ServerCmd(cmd) => cmd,
            other => panic!("期望 ServerCmd，实际 {}", other.name()),
        };
        sess.conn
            .send_msg(&FrpMessage::ServerCmdResp(server_cmd_resp_with_previous(
                &cmd, None, true, true,
            )))
            .await
            .expect("回 ServerCmdResp");
        let res = timeout(Duration::from_secs(5), add)
            .await
            .expect("add 超时")
            .expect("add 任务 panic")
            .expect("带有效 flags 的新增应成功");
        assert!(
            res.contains(&p_new.to_string()),
            "成功文案应带回服务端分配的 remote_addr：{res}"
        );
        assert_eq!(
            c.proxy_flags("alice.target"),
            (true, true),
            "服务端登记的加密 / 压缩开关必须是回执里的有效值"
        );
        let mut effective = tcp_proxy("alice.target", p_new);
        effective.use_encryption = true;
        effective.use_compression = true;
        assert!(
            c.reusable_proxy("alice.target", &proxy_signature(&effective))
                .is_some(),
            "成功 grant / 登记指纹必须使用带有效 flags 的 wire"
        );
        sess.close().await;
    }

    /// Round 18：`admin_grants` 不能无限增长：TTL 到期会清、超过上限淘汰最旧。
    #[test]
    fn round18_admin_grants_are_ttl_and_size_bounded() {
        let now = Instant::now();
        let grant = |epoch: u64, add_id: &str, granted_at: Instant| AdminGrant {
            add_id: add_id.to_string(),
            epoch,
            signature: format!("sig-{epoch}"),
            remote_addr: format!("remote-{epoch}"),
            granted_at,
        };
        let mut grants = HashMap::new();
        grants.insert(
            "stale".to_string(),
            grant(1, "old", now - ADMIN_GRANT_TTL - Duration::from_secs(1)),
        );
        grants.insert("fresh".to_string(), grant(2, "new", now));
        prune_admin_grants(&mut grants, now);
        assert!(!grants.contains_key("stale"), "过期 grant 应被清掉");
        assert!(grants.contains_key("fresh"));

        for i in 0..(ADMIN_GRANT_MAX + 16) {
            insert_admin_grant(
                &mut grants,
                format!("n{i}"),
                grant(
                    10 + i as u64,
                    &format!("id-{i}"),
                    now + Duration::from_millis(i as u64),
                ),
            );
        }
        assert!(
            grants.len() <= ADMIN_GRANT_MAX,
            "grant 数量必须有上限：{}",
            grants.len()
        );
        let last = format!("n{}", ADMIN_GRANT_MAX + 15);
        assert!(grants.contains_key(&last), "最新写入的 grant 不应被淘汰");
        assert!(
            admin_grant_is_newer(&grants, &last, 0),
            "代次更大的成功新增应被识别为更新"
        );
        assert!(
            !admin_grant_is_newer(&grants, &last, 1_000_000),
            "代次更小的新增不应盖过更新成功"
        );
    }

    /// Round 18：同端口替换失败（旧监听器已经先被拆掉，新配置在类型分派阶段
    /// 失败）时，旧端口必须能原样重绑回来，不能因 teardown 未完成而 EADDRINUSE。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn round18_failed_same_port_replacement_rebinds_old_listener() {
        let p_old = free_tcp_port();
        let cfg = test_cfg(None);
        let registry = test_registry(&cfg);
        let run_id = "run-r18-same-port-restore";
        let mut sess = spawn_admin_session(&cfg, &registry, run_id).await;
        let c = wait_registered(&registry, run_id).await;
        let old_wire = tcp_proxy("alice.target", p_old);
        assert!(
            sess.proxy(old_wire.clone()).await.error.is_empty(),
            "前置：旧代理应能注册"
        );

        let bad = frpx_common::config::ProxyConfig {
            name: "target".into(),
            proxy_type: "bogus".into(),
            local_addr: "127.0.0.1:1".into(),
            remote_port: p_old,
            ..Default::default()
        };
        let add = tokio::spawn({
            let cfg = cfg.clone();
            let registry = registry.clone();
            async move { crate::admin::add_proxy(&cfg, &registry, run_id, bad).await }
        });
        let cmd = match recv_control_msg(&mut sess.conn).await {
            FrpMessage::ServerCmd(cmd) => cmd,
            other => panic!("期望 ServerCmd，实际 {}", other.name()),
        };
        sess.conn
            .send_msg(&FrpMessage::ServerCmdResp(server_cmd_resp_with_previous(
                &cmd,
                Some(&old_wire),
                false,
                false,
            )))
            .await
            .expect("回 ServerCmdResp");
        let rollback = match recv_control_msg(&mut sess.conn).await {
            FrpMessage::ServerCmd(cmd) => cmd,
            other => panic!("期望回滚 ServerCmd，实际 {}", other.name()),
        };
        assert_eq!(rollback.rollback_of, cmd.id);
        assert!(rollback.rollback_restore);
        sess.conn
            .send_msg(&FrpMessage::ServerCmdResp(ok_server_cmd_resp(&rollback)))
            .await
            .expect("回滚 ServerCmdResp");
        let res = timeout(Duration::from_secs(5), add)
            .await
            .expect("add 超时")
            .expect("add 任务 panic");
        let e = res.expect_err("未知代理类型应失败");
        assert!(
            e.contains("已回滚") && e.contains("恢复旧配置"),
            "错误应说明已回滚并恢复旧配置：{e}"
        );
        assert_eq!(
            registry.reserved_ports(),
            vec![p_old],
            "同端口替换失败后旧监听器必须重绑成功"
        );
        assert!(c
            .reusable_proxy("alice.target", &proxy_signature(&old_wire))
            .is_some());
        assert_eq!(c.proxy_count(), 1);
        assert_eq!(registry.metrics().proxies_active.get(), 1);
        sess.close().await;
    }

    // ------------------------------------------------------------------
    // Round 19：回滚恢复的 RBAC / 插件复核与近帧上限旧配置
    // ------------------------------------------------------------------

    /// 把一个 `NewProxy` 的 v2 载荷（2 字节类型号 + JSON）垫到指定大小。
    fn padded_new_proxy(name: &str, port: u16, target_payload: usize) -> NewProxy {
        let mut base = tcp_proxy(name, port);
        let payload_len = |m: &NewProxy| {
            FrpMessage::NewProxy(m.clone())
                .encode()
                .expect("编码 NewProxy")
                .len()
        };
        assert!(
            payload_len(&base) <= target_payload,
            "目标载荷 {target_payload} 小于空 NewProxy 的 {}",
            payload_len(&base)
        );
        let mut lo = 0usize;
        let mut hi = target_payload;
        while lo < hi {
            let mid = (lo + hi).div_ceil(2);
            base.annotations.insert("pad".into(), "x".repeat(mid));
            if payload_len(&base) <= target_payload {
                lo = mid;
            } else {
                hi = mid - 1;
            }
        }
        base.annotations.insert("pad".into(), "x".repeat(lo));
        assert_eq!(payload_len(&base), target_payload, "垫到目标载荷");
        base
    }

    /// 一个总是拒绝 `NewProxy` 的 HTTP 插件（回滚恢复的插件闸测试用）。
    async fn spawn_new_proxy_reject_plugin(reason: &'static str) -> std::net::SocketAddr {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind plugin");
        let addr = listener.local_addr().expect("plugin local_addr");
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut all = Vec::new();
                    let mut buf = [0u8; 4096];
                    loop {
                        let n = stream.read(&mut buf).await.unwrap_or(0);
                        if n == 0 {
                            break;
                        }
                        all.extend_from_slice(&buf[..n]);
                        let Some(head_end) = all.windows(4).position(|w| w == b"\r\n\r\n") else {
                            continue;
                        };
                        let head = String::from_utf8_lossy(&all[..head_end]).to_ascii_lowercase();
                        let want = head
                            .lines()
                            .find_map(|l| {
                                l.strip_prefix("content-length:")
                                    .and_then(|v| v.trim().parse::<usize>().ok())
                            })
                            .unwrap_or(0);
                        if all.len() >= head_end + 4 + want {
                            break;
                        }
                    }
                    let body = serde_json::json!({
                        "reject": true,
                        "reject_reason": reason,
                        "unchange": true,
                    })
                    .to_string();
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(head.as_bytes()).await;
                    let _ = stream.write_all(body.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        addr
    }

    async fn expect_rollback(sess: &mut Session, add_id: &str) -> ServerCmd {
        let rollback = match recv_control_msg(&mut sess.conn).await {
            FrpMessage::ServerCmd(cmd) => cmd,
            other => panic!("期望回滚 ServerCmd，实际 {}", other.name()),
        };
        assert_eq!(rollback.op, msg::CMD_REMOVE_PROXY);
        assert_eq!(rollback.reason, "rollback");
        assert_eq!(rollback.rollback_of, add_id);
        rollback
    }

    /// Round 19 Finding 1a：客户端伪造的 `previous_proxy` 端口越出角色
    /// `portRange` 时不能恢复（旧实现直接 register_proxy，越权监听器能绑上）。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn round19_rollback_restore_rechecks_role_port_range() {
        let (p_old, p_new) = free_port_pair();
        let mut raw = (*test_cfg(None)).clone();
        raw.allow_ports = frpx_common::config::parse_port_ranges(&format!("{p_old},{p_new}"))
            .expect("构造 allowPorts");
        let cfg = Arc::new(raw);
        let registry = test_registry(&cfg);
        let run_id = "run-r19-rbac-port-range";
        let role = Role {
            name: "narrow-port".into(),
            users: vec!["alice".into()],
            allow_proxy_types: vec!["tcp".into()],
            port_range: Some(frpx_common::security::PortRange {
                lo: p_new,
                hi: p_new,
            }),
            allow_manage: true,
            allow_visitors: true,
            max_proxies: 0,
        };
        let mut sess = spawn_admin_session_with_role(&cfg, &registry, run_id, role).await;
        let c = wait_registered(&registry, run_id).await;

        // 占住 p_new，让面板新增在服务端注册阶段失败（旧端口 p_old 仍是空的）。
        let filler = sess.proxy(tcp_proxy("alice.filler", p_new)).await;
        assert!(
            filler.error.is_empty(),
            "前置：filler 应注册成功：{filler:?}"
        );
        assert_eq!(registry.reserved_ports(), vec![p_new]);

        let add = tokio::spawn({
            let cfg = cfg.clone();
            let registry = registry.clone();
            let run_id = run_id.to_string();
            async move {
                crate::admin::add_proxy(&cfg, &registry, &run_id, admin_new_proxy(p_new)).await
            }
        });
        let cmd = match recv_control_msg(&mut sess.conn).await {
            FrpMessage::ServerCmd(cmd) => cmd,
            other => panic!("期望 ServerCmd，实际 {}", other.name()),
        };
        let forged_old = tcp_proxy("alice.target", p_old);
        sess.conn
            .send_msg(&FrpMessage::ServerCmdResp(server_cmd_resp_with_previous(
                &cmd,
                Some(&forged_old),
                false,
                false,
            )))
            .await
            .expect("回 ServerCmdResp");
        let rollback = expect_rollback(&mut sess, &cmd.id).await;
        assert!(
            !rollback.rollback_restore,
            "越出角色端口范围的旧配置不能恢复，不能告诉客户端 restore=true"
        );
        sess.conn
            .send_msg(&FrpMessage::ServerCmdResp(ok_server_cmd_resp(&rollback)))
            .await
            .expect("回滚 ServerCmdResp");

        let res = timeout(Duration::from_secs(5), add)
            .await
            .expect("add_proxy 超时")
            .expect("add 任务 panic");
        let e = res.expect_err("新端口被占用，替换应失败");
        assert!(
            e.contains("权限模型") && e.contains("恢复失败"),
            "错误应说明旧配置未通过角色权限校验：{e}"
        );
        assert_eq!(
            registry.reserved_ports(),
            vec![p_new],
            "只能剩 filler 的 p_new，越权旧端口 p_old={p_old} 不能绑定"
        );
        assert!(c.has_proxy("alice.filler"));
        assert!(!c.has_proxy("alice.target"));
        assert_eq!(c.proxy_count(), 1);
        sess.close().await;
    }

    /// Round 19 Finding 1b：`previous_proxy` 的类型越出角色 `allowProxyTypes`
    /// 时不能恢复（角色只允许 http，客户端却回报 tcp 旧配置）。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn round19_rollback_restore_rechecks_role_proxy_types() {
        let p_old = free_tcp_port();
        let cfg = test_cfg(None);
        let registry = test_registry(&cfg);
        let run_id = "run-r19-rbac-type";
        let role = Role {
            name: "http-only".into(),
            users: vec!["alice".into()],
            allow_proxy_types: vec!["http".into()],
            port_range: None,
            allow_manage: true,
            allow_visitors: false,
            max_proxies: 0,
        };
        let mut sess = spawn_admin_session_with_role(&cfg, &registry, run_id, role).await;
        let c = wait_registered(&registry, run_id).await;
        // http 新增在 test_cfg(None) 下必然失败（没配 vhost_http_port），
        // 从而走到 `finish_admin_add` 的恢复分支。
        let new_http = frpx_common::config::ProxyConfig {
            name: "target".into(),
            proxy_type: "http".into(),
            local_addr: "127.0.0.1:1".into(),
            ..Default::default()
        };
        let add = tokio::spawn({
            let cfg = cfg.clone();
            let registry = registry.clone();
            let run_id = run_id.to_string();
            async move { crate::admin::add_proxy(&cfg, &registry, &run_id, new_http).await }
        });
        let cmd = match recv_control_msg(&mut sess.conn).await {
            FrpMessage::ServerCmd(cmd) => cmd,
            other => panic!("期望 ServerCmd，实际 {}", other.name()),
        };
        let forged_old = tcp_proxy("alice.target", p_old);
        sess.conn
            .send_msg(&FrpMessage::ServerCmdResp(server_cmd_resp_with_previous(
                &cmd,
                Some(&forged_old),
                false,
                false,
            )))
            .await
            .expect("回 ServerCmdResp");
        let rollback = expect_rollback(&mut sess, &cmd.id).await;
        assert!(!rollback.rollback_restore);
        sess.conn
            .send_msg(&FrpMessage::ServerCmdResp(ok_server_cmd_resp(&rollback)))
            .await
            .expect("回滚 ServerCmdResp");
        let res = timeout(Duration::from_secs(5), add)
            .await
            .expect("add_proxy 超时")
            .expect("add 任务 panic");
        let e = res.expect_err("http 新增必然失败");
        assert!(
            e.contains("tcp") || e.contains("权限模型"),
            "错误应指明 tcp 旧配置被角色类型限制拒绝：{e}"
        );
        assert!(
            registry.reserved_ports().is_empty(),
            "不能为禁用的 tcp 旧配置绑端口"
        );
        assert!(!c.has_proxy("alice.target"));
        sess.close().await;
    }

    /// Round 19 Finding 1c：角色 `allowVisitors=false` 时，客户端回报 stcp
    /// 旧配置也不能借回滚恢复。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn round19_rollback_restore_rechecks_allow_visitors() {
        let cfg = test_cfg(None);
        let registry = test_registry(&cfg);
        let run_id = "run-r19-rbac-visitors";
        let role = Role {
            name: "no-visitors".into(),
            users: vec!["alice".into()],
            allow_proxy_types: vec!["http".into(), "stcp".into()],
            port_range: None,
            allow_manage: true,
            allow_visitors: false,
            max_proxies: 0,
        };
        let mut sess = spawn_admin_session_with_role(&cfg, &registry, run_id, role).await;
        let c = wait_registered(&registry, run_id).await;
        let new_http = frpx_common::config::ProxyConfig {
            name: "target".into(),
            proxy_type: "http".into(),
            local_addr: "127.0.0.1:1".into(),
            ..Default::default()
        };
        let add = tokio::spawn({
            let cfg = cfg.clone();
            let registry = registry.clone();
            let run_id = run_id.to_string();
            async move { crate::admin::add_proxy(&cfg, &registry, &run_id, new_http).await }
        });
        let cmd = match recv_control_msg(&mut sess.conn).await {
            FrpMessage::ServerCmd(cmd) => cmd,
            other => panic!("期望 ServerCmd，实际 {}", other.name()),
        };
        let forged_old = NewProxy {
            proxy_name: "alice.target".into(),
            proxy_type: "stcp".into(),
            sk: "secret".into(),
            ..Default::default()
        };
        sess.conn
            .send_msg(&FrpMessage::ServerCmdResp(server_cmd_resp_with_previous(
                &cmd,
                Some(&forged_old),
                false,
                false,
            )))
            .await
            .expect("回 ServerCmdResp");
        let rollback = expect_rollback(&mut sess, &cmd.id).await;
        assert!(!rollback.rollback_restore);
        sess.conn
            .send_msg(&FrpMessage::ServerCmdResp(ok_server_cmd_resp(&rollback)))
            .await
            .expect("回滚 ServerCmdResp");
        let res = timeout(Duration::from_secs(5), add)
            .await
            .expect("add_proxy 超时")
            .expect("add 任务 panic");
        let e = res.expect_err("http 新增必然失败");
        assert!(
            e.contains("访客类") || e.contains("权限模型"),
            "错误应说明 allowVisitors=false 拒绝了旧 stcp 配置：{e}"
        );
        assert!(!c.has_proxy("alice.target"));
        sess.close().await;
    }

    /// 对照：角色允许时，快照缺失下客户端回报的 `previous_proxy` 仍能兜底恢复。
    /// 新客户端在回执里省掉 `previous_proxy.proxy_name`，服务端必须用 pending
    /// 的线上名回填后通过同一套授权检查并恢复。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn round19_rollback_client_previous_fallback_and_name_fill_still_work() {
        let (p_old, p_new) = free_port_pair();
        let mut raw = (*test_cfg(None)).clone();
        raw.allow_ports = frpx_common::config::parse_port_ranges(&format!("{p_old},{p_new}"))
            .expect("构造 allowPorts");
        let cfg = Arc::new(raw);
        let registry = test_registry(&cfg);
        let run_id = "run-r19-fallback-ok";
        let role = Role {
            name: "wide-enough".into(),
            users: vec!["alice".into()],
            allow_proxy_types: vec!["tcp".into()],
            port_range: Some(frpx_common::security::PortRange {
                lo: p_old.min(p_new),
                hi: p_old.max(p_new),
            }),
            allow_manage: true,
            allow_visitors: true,
            max_proxies: 0,
        };
        let mut sess = spawn_admin_session_with_role(&cfg, &registry, run_id, role).await;
        let c = wait_registered(&registry, run_id).await;
        let filler = sess.proxy(tcp_proxy("alice.filler", p_new)).await;
        assert!(
            filler.error.is_empty(),
            "前置：filler 应注册成功：{filler:?}"
        );

        let add = tokio::spawn({
            let cfg = cfg.clone();
            let registry = registry.clone();
            let run_id = run_id.to_string();
            async move {
                crate::admin::add_proxy(&cfg, &registry, &run_id, admin_new_proxy(p_new)).await
            }
        });
        let cmd = match recv_control_msg(&mut sess.conn).await {
            FrpMessage::ServerCmd(cmd) => cmd,
            other => panic!("期望 ServerCmd，实际 {}", other.name()),
        };
        let old = tcp_proxy("alice.target", p_old);
        let mut old_value = serde_json::to_value(&old).expect("序列化旧配置");
        old_value
            .as_object_mut()
            .expect("NewProxy JSON 是对象")
            .remove("proxy_name");
        // 模拟大回执裁剪后的新客户端：外层 proxy_name 与 previous_proxy 内层
        // proxy_name 都被省掉。
        let resp = ServerCmdResp {
            id: cmd.id.clone(),
            op: cmd.op.clone(),
            proxy_name: String::new(),
            error: String::new(),
            previous_proxy: Some(old_value),
            ..Default::default()
        };
        sess.conn
            .send_msg(&FrpMessage::ServerCmdResp(resp))
            .await
            .expect("回 ServerCmdResp");
        let rollback = expect_rollback(&mut sess, &cmd.id).await;
        assert!(
            rollback.rollback_restore,
            "在角色允许且快照缺失时，客户端回报的旧配置应被回填名字并恢复"
        );
        sess.conn
            .send_msg(&FrpMessage::ServerCmdResp(ok_server_cmd_resp(&rollback)))
            .await
            .expect("回滚 ServerCmdResp");
        let res = timeout(Duration::from_secs(5), add)
            .await
            .expect("add_proxy 超时")
            .expect("add 任务 panic");
        let e = res.expect_err("新端口被占用，替换应失败");
        assert!(
            e.contains("已回滚") && e.contains("恢复旧配置"),
            "兜底恢复应成功并如实告知：{e}"
        );
        let ports = registry.reserved_ports();
        assert!(
            ports.contains(&p_old) && ports.contains(&p_new),
            "{ports:?}"
        );
        assert!(
            c.reusable_proxy("alice.target", &proxy_signature(&old))
                .is_some(),
            "回填名字后的旧配置应与原 tcp 配置指纹一致"
        );
        sess.close().await;
    }

    /// Round 19 Finding 1d：客户端回报的旧配置必须重过 NewProxy 插件闸；
    /// 插件拒绝时不能恢复（旧实现完全跳过插件）。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn round19_rollback_restore_runs_new_proxy_plugin_gate() {
        let (p_old, p_new) = free_port_pair();
        let mut raw = (*test_cfg(None)).clone();
        // 新端口 p_new 不在 allowPorts ⇒ 新注册失败；p_old 允许，若插件闸
        // 被跳过就会真的绑上。
        raw.allow_ports =
            frpx_common::config::parse_port_ranges(&p_old.to_string()).expect("构造 allowPorts");
        let cfg = Arc::new(raw);
        let registry = test_registry(&cfg);
        let plugin_addr = spawn_new_proxy_reject_plugin("old proxy blocked by plugin").await;
        registry.set_plugins(Arc::new(
            frpx_common::plugin::PluginManager::from_config(&[
                frpx_common::config::HttpPluginConfig {
                    name: "rollback-gate".into(),
                    addr: plugin_addr.to_string(),
                    path: "/handler".into(),
                    ops: vec![frpx_common::plugin::OP_NEW_PROXY.into()],
                    tls_verify: false,
                },
            ])
            .expect("构造插件管理器"),
        ));
        let run_id = "run-r19-plugin-gate";
        let mut sess = spawn_admin_session(&cfg, &registry, run_id).await;
        let c = wait_registered(&registry, run_id).await;

        let add = tokio::spawn({
            let cfg = cfg.clone();
            let registry = registry.clone();
            let run_id = run_id.to_string();
            async move {
                crate::admin::add_proxy(&cfg, &registry, &run_id, admin_new_proxy(p_new)).await
            }
        });
        let cmd = match recv_control_msg(&mut sess.conn).await {
            FrpMessage::ServerCmd(cmd) => cmd,
            other => panic!("期望 ServerCmd，实际 {}", other.name()),
        };
        let old = tcp_proxy("alice.target", p_old);
        sess.conn
            .send_msg(&FrpMessage::ServerCmdResp(server_cmd_resp_with_previous(
                &cmd,
                Some(&old),
                false,
                false,
            )))
            .await
            .expect("回 ServerCmdResp");
        let rollback = expect_rollback(&mut sess, &cmd.id).await;
        assert!(
            !rollback.rollback_restore,
            "插件拒绝的旧配置不能恢复，必须让客户端删掉这次尝试"
        );
        sess.conn
            .send_msg(&FrpMessage::ServerCmdResp(ok_server_cmd_resp(&rollback)))
            .await
            .expect("回滚 ServerCmdResp");
        let res = timeout(Duration::from_secs(5), add)
            .await
            .expect("add_proxy 超时")
            .expect("add 任务 panic");
        let e = res.expect_err("新端口不在 allowPorts，替换应失败");
        assert!(
            e.contains("插件") && e.contains("恢复失败"),
            "错误应说明旧配置被 NewProxy 插件拒绝：{e}"
        );
        assert!(
            registry.reserved_ports().is_empty(),
            "插件拒绝后不能留下 p_old 监听器"
        );
        assert!(!c.has_proxy("alice.target"));
        sess.close().await;
    }

    /// Round 19 Finding 1e：服务端 `registered_wires` 快照优先于客户端
    /// 回报的 `previous_proxy` —— 客户端即使伪造了别的旧端口，也只恢复
    /// 服务端真正登记过的那一份。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn round19_rollback_prefers_registered_snapshot_over_client_previous() {
        let (p_old, p_new, p_evil) = {
            loop {
                let a = free_tcp_port();
                let b = free_tcp_port();
                let c = free_tcp_port();
                if a != b && b != c && a != c {
                    break (a, b, c);
                }
            }
        };
        let mut raw = (*test_cfg(None)).clone();
        raw.allow_ports = frpx_common::config::parse_port_ranges(&format!("{p_old},{p_evil}"))
            .expect("构造 allowPorts");
        let cfg = Arc::new(raw);
        let registry = test_registry(&cfg);
        let run_id = "run-r19-snapshot-priority";
        let mut sess = spawn_admin_session(&cfg, &registry, run_id).await;
        let c = wait_registered(&registry, run_id).await;
        let old = tcp_proxy("alice.target", p_old);
        assert!(
            sess.proxy(old.clone()).await.error.is_empty(),
            "前置：旧代理应能注册"
        );
        assert_eq!(registry.reserved_ports(), vec![p_old]);

        let add = tokio::spawn({
            let cfg = cfg.clone();
            let registry = registry.clone();
            let run_id = run_id.to_string();
            async move {
                crate::admin::add_proxy(&cfg, &registry, &run_id, admin_new_proxy(p_new)).await
            }
        });
        let cmd = match recv_control_msg(&mut sess.conn).await {
            FrpMessage::ServerCmd(cmd) => cmd,
            other => panic!("期望 ServerCmd，实际 {}", other.name()),
        };
        let forged_old = tcp_proxy("alice.target", p_evil);
        sess.conn
            .send_msg(&FrpMessage::ServerCmdResp(server_cmd_resp_with_previous(
                &cmd,
                Some(&forged_old),
                false,
                false,
            )))
            .await
            .expect("回 ServerCmdResp");
        let rollback = expect_rollback(&mut sess, &cmd.id).await;
        assert!(rollback.rollback_restore);
        sess.conn
            .send_msg(&FrpMessage::ServerCmdResp(ok_server_cmd_resp(&rollback)))
            .await
            .expect("回滚 ServerCmdResp");
        let res = timeout(Duration::from_secs(5), add)
            .await
            .expect("add_proxy 超时")
            .expect("add 任务 panic");
        let e = res.expect_err("p_new 不在 allowPorts，替换应失败");
        assert!(e.contains("已回滚") && e.contains("恢复旧配置"), "{e}");
        assert_eq!(
            registry.reserved_ports(),
            vec![p_old],
            "必须恢复服务端快照里的 p_old={p_old}，不能用客户端伪造的 p_evil={p_evil}"
        );
        assert!(c
            .reusable_proxy("alice.target", &proxy_signature(&old))
            .is_some());
        assert!(c
            .reusable_proxy("alice.target", &proxy_signature(&forged_old))
            .is_none());
        sess.close().await;
    }

    /// Round 19 Finding 2：旧 `NewProxy` 已贴近 v2 帧上限时，新客户端回执会
    /// 省掉 `previous_proxy` 与外层 `proxy_name`；服务端必须用快照恢复旧注册，
    /// 而不是让面板等 5s 超时或丢旧监听器。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn round19_near_limit_previous_proxy_restores_from_snapshot_without_timeout() {
        let (p_old, p_new) = free_port_pair();
        let mut raw = (*test_cfg(None)).clone();
        raw.allow_ports =
            frpx_common::config::parse_port_ranges(&p_old.to_string()).expect("构造 allowPorts");
        let cfg = Arc::new(raw);
        let registry = test_registry(&cfg);
        let run_id = "run-r19-near-limit";
        let mut sess = spawn_admin_session_v2(&cfg, &registry, run_id).await;
        let c = wait_registered(&registry, run_id).await;
        // 旧 NewProxy 的 v2 载荷恰好是 65,536 上限；完整回执（再带外层
        // proxy_name + envelope）必然超限，新客户端会丢掉 previous_proxy。
        let old = padded_new_proxy(
            "alice.target",
            p_old,
            frpx_common::frp::wire::MAX_FRAME_PAYLOAD,
        );
        let old_resp = sess.proxy(old.clone()).await;
        assert!(
            old_resp.error.is_empty(),
            "前置：近帧上限的旧代理应能注册：{old_resp:?}"
        );
        assert_eq!(registry.reserved_ports(), vec![p_old]);

        let add = tokio::spawn({
            let cfg = cfg.clone();
            let registry = registry.clone();
            let run_id = run_id.to_string();
            async move {
                crate::admin::add_proxy(&cfg, &registry, &run_id, admin_new_proxy(p_new)).await
            }
        });
        let cmd = match recv_control_msg(&mut sess.conn).await {
            FrpMessage::ServerCmd(cmd) => cmd,
            other => panic!("期望 ServerCmd，实际 {}", other.name()),
        };
        // 模拟新版客户端裁剪后的回执：既不重复外层 proxy_name，也不带
        // previous_proxy（服务端快照兜底）。
        let mut resp = server_cmd_resp_with_previous(&cmd, None, false, false);
        resp.proxy_name.clear();
        sess.conn
            .send_msg(&FrpMessage::ServerCmdResp(resp))
            .await
            .expect("回裁剪后的 ServerCmdResp");
        let rollback = expect_rollback(&mut sess, &cmd.id).await;
        assert!(
            rollback.rollback_restore,
            "快照里仍有近帧上限的旧配置，必须恢复并置 restore=true"
        );
        sess.conn
            .send_msg(&FrpMessage::ServerCmdResp(ok_server_cmd_resp(&rollback)))
            .await
            .expect("回滚 ServerCmdResp");
        let res = timeout(Duration::from_secs(5), add)
            .await
            .expect("add_proxy 不能在回执超时后才结束")
            .expect("add 任务 panic");
        let e = res.expect_err("p_new 不在 allowPorts，替换应失败");
        assert!(
            e.contains("已回滚") && e.contains("恢复旧配置") && !e.contains("超时"),
            "应正常失败并已恢复旧配置，而不是超时：{e}"
        );
        assert_eq!(
            registry.reserved_ports(),
            vec![p_old],
            "近帧上限旧配置必须从快照原样恢复"
        );
        assert!(
            c.reusable_proxy("alice.target", &proxy_signature(&old))
                .is_some(),
            "恢复出的旧配置必须保留原来的大 annotations 指纹"
        );
        assert_eq!(c.proxy_count(), 1);
        assert_eq!(registry.metrics().proxies_active.get(), 1);
        sess.close().await;
    }

    /// 新客户端会省掉 `previous_proxy.proxy_name` / 外层 `proxy_name`；
    /// 服务端解析时必须用 pending 的线上名回填，并拒绝名字不匹配的旧配置。
    #[test]
    fn round19_previous_proxy_name_is_filled_from_pending_wire_name() {
        let mut v = serde_json::to_value(tcp_proxy("alice.target", 7000)).unwrap();
        v.as_object_mut().unwrap().remove("proxy_name");
        let parsed = parse_previous_proxy(Some(&v), "alice.target", "alice", "add-1")
            .expect("缺 proxy_name 时应用 pending 线上名回填");
        assert_eq!(parsed.proxy_name, "alice.target");
        assert_eq!(parsed.remote_port, 7000);

        let other = serde_json::to_value(tcp_proxy("alice.other", 7001)).unwrap();
        assert!(
            parse_previous_proxy(Some(&other), "alice.target", "alice", "add-1").is_none(),
            "名字与本次新增不一致的 previous_proxy 必须忽略"
        );
        assert!(
            parse_previous_proxy(None, "alice.target", "alice", "add-1").is_none(),
            "没有 previous_proxy 时返回 None"
        );
    }

    // ------------------------------------------------------------------
    // Round 20：长名 NewProxyResp / ServerCmd 的帧适配、面板新增插件闸、
    // 续传后的 registered_wires 快照
    // ------------------------------------------------------------------

    /// Round 20 长名拒绝场景下的角色：允许 stcp / tcp 类型，但关闭访客类代理。
    /// `allowVisitors = false` 的拒绝文案里带完整代理名（detailed 模式），
    /// `detailed_errors_to_client = false` 的 summary 也带完整名字 —— 两者都会
    /// 让 60 KB 名字在 `NewProxyResp` 里出现两次。
    fn no_visitors_role() -> Role {
        Role {
            name: "no-visitors".into(),
            users: vec!["alice".into()],
            allow_proxy_types: vec!["stcp".into(), "tcp".into()],
            port_range: None,
            allow_manage: true,
            allow_visitors: false,
            max_proxies: 0,
        }
    }

    /// 把 `NewProxy` 的 v2 载荷（类型号 + JSON）长度断言出来，便于检查是否
    /// 确实能装进当前协议上限。
    fn v2_new_proxy_payload_len(name: &str, proxy_type: &str) -> usize {
        FrpMessage::NewProxy(NewProxy {
            proxy_name: name.into(),
            proxy_type: proxy_type.into(),
            ..Default::default()
        })
        .encode()
        .expect("编码 NewProxy")
        .len()
    }

    /// Round 20 Finding 1：60 KB 长名被 RBAC（allowVisitors=false）拒绝时，
    /// v2 的 `NewProxyResp` 不能再把完整名字重复进 error；回包适配 65,536
    /// 帧上限、`proxy_name` 保留完整，控制连接必须仍可用（旧实现 120 KB
    /// 触发 `v2 帧负载 ... 超过上限`，控制循环退出后客户端每 5 秒重连）。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn round20_long_name_new_proxy_rejection_resp_fits_v2() {
        for detailed in [true, false] {
            let mut raw = (*test_cfg(None)).clone();
            raw.detailed_errors_to_client = detailed;
            let cfg = Arc::new(raw);
            let registry = test_registry(&cfg);
            let run_id = format!("run-r20-long-v2-{detailed}");
            let mut sess = spawn_admin_session_with_role_wire_opts(
                &cfg,
                &registry,
                &run_id,
                no_visitors_role(),
                WireVersion::V2,
                false,
            )
            .await;
            let c = wait_registered(&registry, &run_id).await;
            let long = format!("alice.{}", "a".repeat(60_000));
            assert!(
                v2_new_proxy_payload_len(&long, "stcp")
                    <= frpx_common::frp::wire::MAX_FRAME_PAYLOAD
            );

            let resp = sess
                .proxy(NewProxy {
                    proxy_name: long.clone(),
                    proxy_type: "stcp".into(),
                    ..Default::default()
                })
                .await;
            assert!(!resp.error.is_empty(), "detailed={detailed}: 应回拒绝");
            assert_eq!(
                resp.proxy_name, long,
                "detailed={detailed}: 完整 proxy_name 必须保留（客户端按名字匹配在途尝试）"
            );
            assert!(
                resp.error.len() < 1024,
                "detailed={detailed}: error 不得重复 60KB 名字（len={}）",
                resp.error.len()
            );
            assert!(
                FrpMessage::NewProxyResp(resp.clone())
                    .encode()
                    .unwrap()
                    .len()
                    <= frpx_common::frp::wire::MAX_FRAME_PAYLOAD,
                "detailed={detailed}: NewProxyResp 必须装进 v2 帧上限"
            );
            // 回包已被客户端按 v2 上限成功解出；连接必须还能继续注册别的代理。
            let ok = sess.proxy(tcp_proxy("alice.after", free_tcp_port())).await;
            assert!(
                ok.error.is_empty(),
                "detailed={detailed}: 拒绝长名后控制连接仍应可用：{ok:?}"
            );
            assert!(c.has_proxy("alice.after"));
            sess.close().await;
        }
    }

    /// Round 20 Finding 1（v1 `udp_large`，66,060 上限）：同上的 60 KB 长名拒绝。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn round20_long_name_new_proxy_rejection_resp_fits_v1_udp_large() {
        for detailed in [true, false] {
            let mut raw = (*test_cfg(None)).clone();
            raw.detailed_errors_to_client = detailed;
            let cfg = Arc::new(raw);
            let registry = test_registry(&cfg);
            let run_id = format!("run-r20-long-v1-large-{detailed}");
            let mut sess = spawn_admin_session_with_role_wire_opts(
                &cfg,
                &registry,
                &run_id,
                no_visitors_role(),
                WireVersion::V1,
                true,
            )
            .await;
            let c = wait_registered(&registry, &run_id).await;
            let long = format!("alice.{}", "a".repeat(60_000));
            let req_body = FrpMessage::NewProxy(NewProxy {
                proxy_name: long.clone(),
                proxy_type: "stcp".into(),
                ..Default::default()
            })
            .encode_body()
            .unwrap();
            assert!(
                req_body.len() <= 66_060,
                "前置：60KB NewProxy 应能进入 v1 udp_large 66,060：{}",
                req_body.len()
            );

            let resp = sess
                .proxy(NewProxy {
                    proxy_name: long.clone(),
                    proxy_type: "stcp".into(),
                    ..Default::default()
                })
                .await;
            assert!(!resp.error.is_empty(), "detailed={detailed}: 应回拒绝");
            assert_eq!(resp.proxy_name, long);
            assert!(resp.error.len() < 1024, "len={}", resp.error.len());
            assert!(
                FrpMessage::NewProxyResp(resp.clone())
                    .encode_body()
                    .unwrap()
                    .len()
                    <= 66_060,
                "detailed={detailed}: NewProxyResp 必须装进 v1 udp_large 66,060"
            );
            let ok = sess.proxy(tcp_proxy("alice.after", free_tcp_port())).await;
            assert!(
                ok.error.is_empty(),
                "detailed={detailed}: 拒绝后连接仍应可用：{ok:?}"
            );
            assert!(c.has_proxy("alice.after"));
            sess.close().await;
        }
    }

    /// Round 20 Finding 1（v1 默认 10,240 上限）：名字取到能进入默认帧的最大
    /// 量级（9,000 字节），旧实现 error 重复名字后回包 ~18 KB 超限；新实现
    /// 截断 error 后仍能保留完整 `proxy_name` 并装进 10,240。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn round20_long_name_new_proxy_rejection_resp_fits_v1_default() {
        // 9,000：旧实现 error 里重复名字 → ~18 KB 超限，新实现只需短 error。
        // 10,100：名字本身几乎占满 10,240，新实现还必须把 error 截到剩余预算
        // 内（但仍非空，不能把失败回执变成"成功"）。
        for (detailed, name_len) in [
            (true, 9_000usize),
            (false, 9_000),
            (true, 10_100),
            (false, 10_100),
        ] {
            let mut raw = (*test_cfg(None)).clone();
            raw.detailed_errors_to_client = detailed;
            let cfg = Arc::new(raw);
            let registry = test_registry(&cfg);
            let run_id = format!("run-r20-long-v1-default-{detailed}-{name_len}");
            let mut sess = spawn_admin_session_with_role_wire_opts(
                &cfg,
                &registry,
                &run_id,
                no_visitors_role(),
                WireVersion::V1,
                false,
            )
            .await;
            let c = wait_registered(&registry, &run_id).await;
            let long = format!("alice.{}", "a".repeat(name_len));
            let req_body = FrpMessage::NewProxy(NewProxy {
                proxy_name: long.clone(),
                proxy_type: "stcp".into(),
                ..Default::default()
            })
            .encode_body()
            .unwrap();
            assert!(
                req_body.len() <= 10_240,
                "前置：{name_len} 字节名字的 NewProxy 应能进入 v1 默认 10,240：{}",
                req_body.len()
            );

            let resp = sess
                .proxy(NewProxy {
                    proxy_name: long.clone(),
                    proxy_type: "stcp".into(),
                    ..Default::default()
                })
                .await;
            assert!(
                !resp.error.is_empty(),
                "detailed={detailed} name_len={name_len}: 应回拒绝"
            );
            assert_eq!(resp.proxy_name, long, "完整 proxy_name 必须保留");
            let resp_body = FrpMessage::NewProxyResp(resp.clone())
                .encode_body()
                .unwrap();
            assert!(
                resp_body.len() <= 10_240,
                "detailed={detailed} name_len={name_len}: 回包 {} 字节必须装进 v1 默认 10,240",
                resp_body.len()
            );
            let ok = sess.proxy(tcp_proxy("alice.after", free_tcp_port())).await;
            assert!(
                ok.error.is_empty(),
                "detailed={detailed} name_len={name_len}: 拒绝后连接仍应可用：{ok:?}"
            );
            assert!(c.has_proxy("alice.after"));
            sess.close().await;
        }
    }

    /// Round 20 Finding 1（插件拒绝分支）：插件拒绝 60 KB 长名时，summary 里
    /// 不再重复完整名字；回包必须适配 v2 上限且连接保持可用。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn round20_long_name_plugin_rejection_resp_fits_v2() {
        let mut raw = (*test_cfg(None)).clone();
        // 关掉 detailed 时 summary 是唯一 error 文案：旧实现会带 60KB 名字。
        raw.detailed_errors_to_client = false;
        let cfg = Arc::new(raw);
        let registry = test_registry(&cfg);
        let plugin_addr = spawn_new_proxy_reject_plugin("long name blocked by plugin").await;
        registry.set_plugins(Arc::new(
            frpx_common::plugin::PluginManager::from_config(&[
                frpx_common::config::HttpPluginConfig {
                    name: "long-name-gate".into(),
                    addr: plugin_addr.to_string(),
                    path: "/handler".into(),
                    ops: vec![frpx_common::plugin::OP_NEW_PROXY.into()],
                    tls_verify: false,
                },
            ])
            .expect("构造插件管理器"),
        ));
        let run_id = "run-r20-long-plugin";
        let mut sess = spawn_admin_session_v2(&cfg, &registry, run_id).await;
        let c = wait_registered(&registry, run_id).await;
        let long = format!("alice.{}", "a".repeat(60_000));
        let resp = sess
            .proxy(NewProxy {
                proxy_name: long.clone(),
                proxy_type: "tcp".into(),
                ..Default::default()
            })
            .await;
        assert!(!resp.error.is_empty(), "插件拒绝应返回 error");
        assert_eq!(resp.proxy_name, long);
        assert!(
            resp.error.len() < 1024,
            "插件拒绝的 error 不得重复长名：len={}",
            resp.error.len()
        );
        assert!(resp.error.starts_with("new proxy ["), "{}", resp.error);
        assert!(
            FrpMessage::NewProxyResp(resp.clone())
                .encode()
                .unwrap()
                .len()
                <= frpx_common::frp::wire::MAX_FRAME_PAYLOAD
        );
        // 连接仍可用：再来一条（同样被插件拒绝）也应有回包而不是断链。
        let again = sess.proxy(tcp_proxy("alice.after", free_tcp_port())).await;
        assert!(!again.error.is_empty(), "插件应继续拒绝新代理：{again:?}");
        assert!(!sess.task.is_finished(), "拒绝后控制连接不能退出");
        assert!(!c.has_proxy("alice.after"));
        sess.close().await;
    }

    /// Round 20 Finding 1（注册失败分支，detailed=true）：tcpmux multiplexer
    /// 错误细节里带完整线上名；旧实现 detail + proxy_name 双份 60 KB → 120 KB。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn round20_long_name_registration_failure_resp_fits_v2_detailed() {
        let mut raw = (*test_cfg(None)).clone();
        raw.tcpmux_http_connect_port = Some(18082);
        let cfg = Arc::new(raw);
        let registry = test_registry(&cfg);
        registry.attach_vhosts(Arc::new(VhostTable::default()));
        let run_id = "run-r20-long-reg-detailed";
        let mut sess = spawn_admin_session_v2(&cfg, &registry, run_id).await;
        let _c = wait_registered(&registry, run_id).await;
        let long = format!("alice.{}", "a".repeat(60_000));
        let resp = sess.proxy(tcpmux_proxy(&long, "x.example", "bogus")).await;
        assert!(!resp.error.is_empty(), "bogus multiplexer 应被拒");
        assert!(
            resp.error.contains("multiplexer"),
            "detailed=true 应保留错误细节：{}",
            resp.error
        );
        assert!(
            resp.error.len() < 1024,
            "error 不应重复完整长名：len={}",
            resp.error.len()
        );
        assert_eq!(resp.proxy_name, long);
        assert!(
            FrpMessage::NewProxyResp(resp.clone())
                .encode()
                .unwrap()
                .len()
                <= frpx_common::frp::wire::MAX_FRAME_PAYLOAD
        );
        let ok = sess.proxy(tcp_proxy("alice.after", free_tcp_port())).await;
        assert!(ok.error.is_empty(), "失败回包后连接仍应可用：{ok:?}");
        sess.close().await;
    }

    /// Round 20 Finding 1（注册失败分支，detailed=false）：端口冲突回包的
    /// summary 不能重复长名；旧实现 60KB 名字 → ~120KB 回包。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn round20_long_name_registration_failure_resp_fits_v2_summary() {
        let mut raw = (*test_cfg(None)).clone();
        raw.detailed_errors_to_client = false;
        let cfg = Arc::new(raw);
        let registry = test_registry(&cfg);
        let run_id = "run-r20-long-reg-summary";
        let mut sess = spawn_admin_session_v2(&cfg, &registry, run_id).await;
        let c = wait_registered(&registry, run_id).await;
        let port = free_tcp_port();
        assert!(
            sess.proxy(tcp_proxy("alice.fill", port))
                .await
                .error
                .is_empty(),
            "前置：filler 应注册成功"
        );
        let long = format!("alice.{}", "a".repeat(60_000));
        let resp = sess.proxy(tcp_proxy(&long, port)).await;
        assert!(!resp.error.is_empty(), "端口冲突应失败");
        assert!(resp.error.starts_with("new proxy ["), "{}", resp.error);
        assert!(resp.error.ends_with("] error"), "{}", resp.error);
        assert!(resp.error.len() < 1024, "len={}", resp.error.len());
        assert_eq!(resp.proxy_name, long);
        assert!(
            FrpMessage::NewProxyResp(resp.clone())
                .encode()
                .unwrap()
                .len()
                <= frpx_common::frp::wire::MAX_FRAME_PAYLOAD
        );
        assert!(c.has_proxy("alice.fill"));
        let ok = sess.proxy(tcp_proxy("alice.after", free_tcp_port())).await;
        assert!(ok.error.is_empty(), "失败回包后连接仍应可用：{ok:?}");
        sess.close().await;
    }

    /// Round 20 Finding 2 的纯函数边界：add 的重复外层名可省，`proxy` 里的
    /// 名字绝不能截断；放进 v1 默认 10,240 时放不下就返回 None（由调用方
    /// 回给面板明确错误），而不是写超限帧。
    #[test]
    fn round20_fit_server_cmd_drops_duplicate_add_name_but_keeps_proxy() {
        // 默认字段现在会被省略（不再写出空的 hostHeaderRewrite/remotePort/
        // useEncryption 等），名字比旧值略长以保证 raw 仍超过 v2 单帧上限。
        let long = "a".repeat(32_660);
        let proxy = frpx_common::config::ProxyConfig {
            name: long.clone(),
            proxy_type: "tcp".into(),
            local_addr: "127.0.0.1:1".into(),
            remote_port: 0,
            ..Default::default()
        };
        let make_add = || ServerCmd {
            // 与生产一致：`new_cmd_id()` 是 32 位十六进制串（短 id 会把
            // 32,600 名字的重复 add 刚好压到 v2 上限以内，测不到超限）。
            id: "0123456789abcdef0123456789abcdef".into(),
            op: msg::CMD_ADD_PROXY.into(),
            proxy_name: long.clone(),
            proxy: Some(serde_json::to_value(&proxy).unwrap()),
            reason: "dashboard".into(),
            ..Default::default()
        };
        let limit = frpx_common::frp::wire::MAX_FRAME_PAYLOAD - 2;
        let raw = make_add();
        assert!(
            serde_json::to_vec(&raw).unwrap().len() > limit,
            "前置：重复名字的 add 必须超过 v2 上限（raw={} limit={limit}）",
            serde_json::to_vec(&raw).unwrap().len()
        );
        let fitted = fit_server_cmd(raw, limit).expect("v2 应能通过省掉重复名放下");
        assert!(fitted.proxy_name.is_empty(), "重复外层名应被省掉");
        assert_eq!(
            fitted
                .proxy
                .as_ref()
                .and_then(|v| v.get("name"))
                .and_then(|v| v.as_str()),
            Some(long.as_str()),
            "proxy.name 必须原样保留"
        );
        assert!(serde_json::to_vec(&fitted).unwrap().len() <= limit);

        let v1_default = fit_server_cmd(make_add(), 10_240);
        assert!(
            v1_default.is_none(),
            "32.6KB 名字放不进 v1 默认 10,240，必须报错而不是截断"
        );

        // remove / rollback 的 proxy_name 是命令语义，不能像 add 一样被省掉。
        let remove = ServerCmd {
            id: "cmd-2".into(),
            op: msg::CMD_REMOVE_PROXY.into(),
            proxy_name: "alice.target".into(),
            reason: "dashboard".into(),
            ..Default::default()
        };
        let remove = fit_server_cmd(remove, 10_240).expect("短 remove 命令应放得下");
        assert_eq!(remove.proxy_name, "alice.target");

        // 只差 `reason` 这一点空间时，可以省掉仅展示用的 reason 让 add 通过。
        let near = "a".repeat(9_900);
        let near_proxy = frpx_common::config::ProxyConfig {
            name: near.clone(),
            proxy_type: "tcp".into(),
            local_addr: "127.0.0.1:1".into(),
            remote_port: 0,
            ..Default::default()
        };
        let near_add = ServerCmd {
            id: "0123456789abcdef0123456789abcdef".into(),
            op: msg::CMD_ADD_PROXY.into(),
            proxy_name: String::new(),
            proxy: Some(serde_json::to_value(&near_proxy).unwrap()),
            reason: "dashboard".into(),
            ..Default::default()
        };
        let full = serde_json::to_vec(&near_add).unwrap().len();
        let mut no_reason = near_add.clone();
        no_reason.reason.clear();
        let without_reason = serde_json::to_vec(&no_reason).unwrap().len();
        assert!(without_reason < full, "前置：reason 确实占空间");
        let fitted = fit_server_cmd(near_add, full - 1).expect("省掉 reason 后应能放下");
        assert!(fitted.reason.is_empty());
        assert_eq!(fitted.proxy_name, "");

        // remove 的 proxy_name 是语义本身：名字过长只能报错，不能截断 / 清空。
        let long_remove = ServerCmd {
            id: "0123456789abcdef0123456789abcdef".into(),
            op: msg::CMD_REMOVE_PROXY.into(),
            proxy_name: "a".repeat(20_000),
            reason: "dashboard".into(),
            ..Default::default()
        };
        assert!(fit_server_cmd(long_remove, 10_240).is_none());
    }

    /// Round 20 Finding 1 的适配优先级：失败回执的 error 必须保持非空（空
    /// error 会被客户端当成成功）；名字与 error 二者不可兼得时省名字保 error，
    /// 成功回执则先省仅展示用的 remote_addr、保留 proxy_name。
    #[test]
    fn round20_fit_new_proxy_resp_preserves_error_semantics() {
        let name = "a".repeat(1_000);
        let name_only = serde_json::to_vec(&NewProxyResp {
            proxy_name: name.clone(),
            ..Default::default()
        })
        .unwrap()
        .len();
        let error_resp = NewProxyResp {
            proxy_name: name.clone(),
            error: "boom".into(),
            ..Default::default()
        };
        let with_error = serde_json::to_vec(&error_resp).unwrap().len();
        assert!(with_error > name_only + 2, "前置：error 确实占空间");

        // 名字单独能放下，但名字 + 非空 error 放不下：必须省掉名字、保住 error，
        // 不能把 error 截成空串（否则客户端把拒绝当成功）。
        let fitted = fit_new_proxy_resp(error_resp.clone(), name_only + 2);
        assert_eq!(fitted.error, "boom", "失败回执必须保留非空 error");
        assert!(
            fitted.proxy_name.is_empty(),
            "名字放不下非空 error 时应省 name 保 error"
        );

        // 放得下完整名字 + error 时，两者都保留（客户端按名字匹配在途尝试）。
        let fitted = fit_new_proxy_resp(error_resp.clone(), with_error);
        assert_eq!(fitted.error, "boom");
        assert_eq!(fitted.proxy_name, name);

        // 成功回执：名字 + remote_addr 放不下时先省 remote_addr，保留名字与
        // 空 error（仍是被客户端按名字匹配的成功回执）。
        let ok_resp = NewProxyResp {
            proxy_name: name.clone(),
            remote_addr: "127.0.0.1:12345".into(),
            ..Default::default()
        };
        assert!(serde_json::to_vec(&ok_resp).unwrap().len() > name_only + 2);
        let fitted = fit_new_proxy_resp(ok_resp, name_only + 2);
        assert!(fitted.error.is_empty());
        assert_eq!(fitted.proxy_name, name, "成功回执必须保留 proxy_name");
        assert!(
            fitted.remote_addr.is_empty(),
            "放不下时应先省仅展示用的 remote_addr"
        );
    }

    /// Round 20 Finding 2：32.6 KB 代理名的面板 add 在 v2 下必须成功。旧实现
    /// `ServerCmd` 里 `proxy_name` + `proxy.name` 重复 → 65,542 > 65,536，写端
    /// 判超限使控制循环退出（所有隧道重连）；Round 19 只适配了回执。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn round20_panel_add_32_6kb_name_fits_v2() {
        let cfg = test_cfg(None);
        let registry = test_registry(&cfg);
        let run_id = "run-r20-add-long-v2";
        let mut sess = spawn_admin_session_v2(&cfg, &registry, run_id).await;
        let c = wait_registered(&registry, run_id).await;
        let name = "a".repeat(32_600);
        let add = tokio::spawn({
            let cfg = cfg.clone();
            let registry = registry.clone();
            let run_id = run_id.to_string();
            let name = name.clone();
            async move {
                crate::admin::add_proxy(
                    &cfg,
                    &registry,
                    &run_id,
                    frpx_common::config::ProxyConfig {
                        name,
                        proxy_type: "tcp".into(),
                        local_addr: "127.0.0.1:1".into(),
                        remote_port: 0,
                        ..Default::default()
                    },
                )
                .await
            }
        });
        let cmd = match recv_control_msg(&mut sess.conn).await {
            FrpMessage::ServerCmd(cmd) => cmd,
            other => panic!("期望 ServerCmd，实际 {}", other.name()),
        };
        assert_eq!(cmd.op, msg::CMD_ADD_PROXY);
        assert!(cmd.proxy_name.is_empty(), "add 不应重复外层 proxy_name");
        assert_eq!(
            cmd.proxy
                .as_ref()
                .and_then(|v| v.get("name"))
                .and_then(|v| v.as_str()),
            Some(name.as_str())
        );
        let payload = FrpMessage::ServerCmd(cmd.clone())
            .encode()
            .expect("编码 ServerCmd");
        assert!(
            payload.len() <= frpx_common::frp::wire::MAX_FRAME_PAYLOAD,
            "32.6KB 名字的 ServerCmd 应装进 v2 65,536：{}",
            payload.len()
        );
        // 新版客户端以 proxy.name 为准，并在回执里回显它（这里模拟）。
        let resp = ServerCmdResp {
            id: cmd.id.clone(),
            op: cmd.op.clone(),
            proxy_name: name.clone(),
            ..Default::default()
        };
        assert!(
            serde_json::to_vec(&resp).unwrap().len()
                <= frpx_common::frp::wire::MAX_FRAME_PAYLOAD - 2
        );
        sess.conn
            .send_msg(&FrpMessage::ServerCmdResp(resp))
            .await
            .expect("回 ServerCmdResp");
        let res = timeout(Duration::from_secs(5), add)
            .await
            .expect("add 超时")
            .expect("add 任务 panic");
        assert!(res.is_ok(), "32.6KB 名字的 v2 面板 add 应成功：{res:?}");
        let wire = format!("alice.{name}");
        assert!(c.has_proxy(&wire), "新代理应按线上全名注册");
        assert_eq!(c.proxy_count(), 1);
        assert_eq!(registry.reserved_ports().len(), 1);
        assert!(
            registry.get(run_id).is_some(),
            "控制连接不能断开（clients 仍 1）"
        );
        let after = sess.proxy(tcp_proxy("alice.keep", free_tcp_port())).await;
        assert!(
            after.error.is_empty(),
            "面板 add 后控制连接应仍可用：{after:?}"
        );
        sess.close().await;
    }

    /// Round 20 Finding 2（v1 `udp_large`）：33,000 字节名字的面板 add 应成功；
    /// 旧实现 2×33,000+342 = 66,342 > 66,060，客户端直接判超限断开。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn round20_panel_add_33kb_name_fits_v1_udp_large() {
        let cfg = test_cfg(None);
        let registry = test_registry(&cfg);
        let run_id = "run-r20-add-long-v1-large";
        let mut sess = spawn_admin_session_with_role_wire_opts(
            &cfg,
            &registry,
            run_id,
            Role::unrestricted(),
            WireVersion::V1,
            true,
        )
        .await;
        let c = wait_registered(&registry, run_id).await;
        let name = "a".repeat(33_000);
        let add = tokio::spawn({
            let cfg = cfg.clone();
            let registry = registry.clone();
            let run_id = run_id.to_string();
            let name = name.clone();
            async move {
                crate::admin::add_proxy(
                    &cfg,
                    &registry,
                    &run_id,
                    frpx_common::config::ProxyConfig {
                        name,
                        proxy_type: "tcp".into(),
                        local_addr: "127.0.0.1:1".into(),
                        remote_port: 0,
                        ..Default::default()
                    },
                )
                .await
            }
        });
        let cmd = match recv_control_msg(&mut sess.conn).await {
            FrpMessage::ServerCmd(cmd) => cmd,
            other => panic!("期望 ServerCmd，实际 {}", other.name()),
        };
        assert_eq!(cmd.op, msg::CMD_ADD_PROXY);
        assert!(cmd.proxy_name.is_empty());
        let body = FrpMessage::ServerCmd(cmd.clone())
            .encode_body()
            .expect("编码 ServerCmd");
        assert!(
            body.len() <= 66_060,
            "33KB 名字的 ServerCmd 应装进 66,060：{}",
            body.len()
        );
        let resp = ServerCmdResp {
            id: cmd.id.clone(),
            op: cmd.op.clone(),
            proxy_name: name.clone(),
            ..Default::default()
        };
        assert!(serde_json::to_vec(&resp).unwrap().len() <= 66_060);
        sess.conn
            .send_msg(&FrpMessage::ServerCmdResp(resp))
            .await
            .expect("回 ServerCmdResp");
        let res = timeout(Duration::from_secs(5), add)
            .await
            .expect("add 超时")
            .expect("add 任务 panic");
        assert!(
            res.is_ok(),
            "33KB 名字的 v1 udp_large 面板 add 应成功：{res:?}"
        );
        let wire = format!("alice.{name}");
        assert!(c.has_proxy(&wire));
        assert_eq!(registry.reserved_ports().len(), 1);
        assert!(registry.get(run_id).is_some(), "控制连接不能断开");
        let after = sess.proxy(tcp_proxy("alice.keep", free_tcp_port())).await;
        assert!(
            after.error.is_empty(),
            "面板 add 后控制连接应仍可用：{after:?}"
        );
        sess.close().await;
    }

    /// Round 20 Finding 2（v1 默认 10,240）：32.6 KB 名字放不进任何一帧。
    /// 服务端必须**在写之前**判定，回给面板明确错误并保持控制连接 / 客户端
    /// 在线（旧实现仍写超限帧，客户端判超限后断开；面板等 5 秒超时）。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn round20_panel_add_32_6kb_name_v1_default_fails_cleanly_and_keeps_link() {
        let cfg = test_cfg(None);
        let registry = test_registry(&cfg);
        let run_id = "run-r20-add-long-v1-default";
        let mut sess = spawn_admin_session(&cfg, &registry, run_id).await;
        let c = wait_registered(&registry, run_id).await;
        let name = "a".repeat(32_600);
        let add = tokio::spawn({
            let cfg = cfg.clone();
            let registry = registry.clone();
            let run_id = run_id.to_string();
            let name = name.clone();
            async move {
                crate::admin::add_proxy(
                    &cfg,
                    &registry,
                    &run_id,
                    frpx_common::config::ProxyConfig {
                        name,
                        proxy_type: "tcp".into(),
                        local_addr: "127.0.0.1:1".into(),
                        remote_port: 0,
                        ..Default::default()
                    },
                )
                .await
            }
        });
        let res = timeout(Duration::from_secs(3), add)
            .await
            .expect("v1 默认放不下时应立即回错，而不是等回执超时")
            .expect("add 任务 panic");
        let e = res.expect_err("32.6KB 名字放不进 v1 默认帧，应明确失败");
        assert!(e.contains("帧上限"), "错误应说明帧上限：{e}");
        assert!(
            !e.contains("客户端拒绝新增代理"),
            "应说明是面板命令超限而不是客户端拒绝：{e}"
        );
        assert!(!c.has_proxy(&format!("alice.{name}")));
        assert!(
            registry.reserved_ports().is_empty(),
            "超限命令不能留下任何监听器"
        );
        assert!(registry.get(run_id).is_some(), "超限报错后客户端必须仍在线");

        // 控制连接完好：普通 NewProxy 仍能注册；小名字的面板 add 也仍能成功。
        let ok = sess.proxy(tcp_proxy("alice.keep", free_tcp_port())).await;
        assert!(ok.error.is_empty(), "超限报错后控制连接应仍可用：{ok:?}");
        let small = "b".repeat(9_000);
        let add_small = tokio::spawn({
            let cfg = cfg.clone();
            let registry = registry.clone();
            let run_id = run_id.to_string();
            let small = small.clone();
            async move {
                crate::admin::add_proxy(
                    &cfg,
                    &registry,
                    &run_id,
                    frpx_common::config::ProxyConfig {
                        name: small,
                        proxy_type: "tcp".into(),
                        local_addr: "127.0.0.1:1".into(),
                        remote_port: 0,
                        ..Default::default()
                    },
                )
                .await
            }
        });
        let cmd = match recv_control_msg(&mut sess.conn).await {
            FrpMessage::ServerCmd(cmd) => cmd,
            other => panic!("期望 ServerCmd，实际 {}", other.name()),
        };
        assert_eq!(cmd.op, msg::CMD_ADD_PROXY);
        assert!(cmd.proxy_name.is_empty());
        assert!(
            FrpMessage::ServerCmd(cmd.clone())
                .encode_body()
                .unwrap()
                .len()
                <= 10_240,
            "9KB 名字的 ServerCmd 应能放进 v1 默认帧"
        );
        let resp = ServerCmdResp {
            id: cmd.id.clone(),
            op: cmd.op.clone(),
            proxy_name: small.clone(),
            ..Default::default()
        };
        assert!(serde_json::to_vec(&resp).unwrap().len() <= 10_240);
        sess.conn
            .send_msg(&FrpMessage::ServerCmdResp(resp))
            .await
            .expect("回 ServerCmdResp");
        let res = timeout(Duration::from_secs(5), add_small)
            .await
            .expect("小名字 add 超时")
            .expect("任务 panic");
        assert!(res.is_ok(), "9KB 名字在 v1 默认下应能正常 add：{res:?}");
        assert!(c.has_proxy(&format!("alice.{small}")));
        sess.close().await;
    }

    /// 一个把 `remote_port` 加 1 的 `NewProxy` 改写插件；返回 `(addr, 调用次数)`。
    async fn spawn_new_proxy_increment_port_plugin(
    ) -> (std::net::SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let calls = Arc::new(AtomicUsize::new(0));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind rewrite plugin");
        let addr = listener.local_addr().expect("rewrite plugin local_addr");
        let calls_ref = calls.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let calls = calls_ref.clone();
                tokio::spawn(async move {
                    let mut all = Vec::new();
                    let mut buf = [0u8; 4096];
                    let body_at;
                    loop {
                        let n = stream.read(&mut buf).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        all.extend_from_slice(&buf[..n]);
                        let Some(head_end) = all.windows(4).position(|w| w == b"\r\n\r\n") else {
                            continue;
                        };
                        let head = String::from_utf8_lossy(&all[..head_end]).to_ascii_lowercase();
                        let want = head
                            .lines()
                            .find_map(|l| {
                                l.strip_prefix("content-length:")
                                    .and_then(|v| v.trim().parse::<usize>().ok())
                            })
                            .unwrap_or(0);
                        if all.len() >= head_end + 4 + want {
                            body_at = head_end + 4;
                            break;
                        }
                    }
                    let mut req: serde_json::Value =
                        serde_json::from_slice(&all[body_at..]).expect("plugin request json");
                    calls.fetch_add(1, Ordering::SeqCst);
                    let mut content = req
                        .get_mut("content")
                        .cloned()
                        .expect("plugin request 应有 content");
                    if let Some(port) = content.get("remote_port").and_then(|v| v.as_u64()) {
                        content["remote_port"] = serde_json::json!(port + 1);
                    }
                    let body = serde_json::json!({
                        "unchange": false,
                        "content": content,
                    })
                    .to_string();
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(head.as_bytes()).await;
                    let _ = stream.write_all(body.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        (addr, calls)
    }

    /// Round 20 Finding 3：面板 add 必须与普通 NewProxy 一样跑 `httpPlugins`
    /// 的 NewProxy 闸。插件拒绝时：面板得到带插件原因的错误、客户端收到
    /// 回滚回执、服务端不留下端口 / 代理，控制连接也不被断开。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn round20_panel_add_runs_new_proxy_plugin_gate() {
        let cfg = test_cfg(None);
        let registry = test_registry(&cfg);
        let plugin_addr = spawn_new_proxy_reject_plugin("panel add blocked by plugin").await;
        registry.set_plugins(Arc::new(
            frpx_common::plugin::PluginManager::from_config(&[
                frpx_common::config::HttpPluginConfig {
                    name: "panel-add-gate".into(),
                    addr: plugin_addr.to_string(),
                    path: "/handler".into(),
                    ops: vec![frpx_common::plugin::OP_NEW_PROXY.into()],
                    tls_verify: false,
                },
            ])
            .expect("构造插件管理器"),
        ));
        let run_id = "run-r20-panel-plugin-reject";
        let mut sess = spawn_admin_session(&cfg, &registry, run_id).await;
        let c = wait_registered(&registry, run_id).await;
        let port = free_tcp_port();
        let add = tokio::spawn({
            let cfg = cfg.clone();
            let registry = registry.clone();
            let run_id = run_id.to_string();
            async move { crate::admin::add_proxy(&cfg, &registry, &run_id, admin_new_proxy(port)).await }
        });
        let cmd = match recv_control_msg(&mut sess.conn).await {
            FrpMessage::ServerCmd(cmd) => cmd,
            other => panic!("期望 ServerCmd，实际 {}", other.name()),
        };
        assert_eq!(cmd.op, msg::CMD_ADD_PROXY);
        // 模拟客户端视 cmd.proxy.name 为准的 Add 回执（新客户端回显 resolved name）。
        sess.conn
            .send_msg(&FrpMessage::ServerCmdResp(ServerCmdResp {
                id: cmd.id.clone(),
                op: cmd.op.clone(),
                proxy_name: "target".into(),
                ..Default::default()
            }))
            .await
            .expect("回 ServerCmdResp");
        let rollback = expect_rollback(&mut sess, &cmd.id).await;
        assert!(
            !rollback.rollback_restore,
            "全新名字没有旧配置可恢复，rollback_restore 应为 false"
        );
        sess.conn
            .send_msg(&FrpMessage::ServerCmdResp(ok_server_cmd_resp(&rollback)))
            .await
            .expect("回滚回执");
        let res = timeout(Duration::from_secs(5), add)
            .await
            .expect("add 超时")
            .expect("add 任务 panic");
        let e = res.expect_err("插件拒绝的新增不能成功");
        assert!(
            e.contains("插件") && e.contains("panel add blocked by plugin"),
            "错误应带回插件拒绝原因：{e}"
        );
        assert!(
            registry.reserved_ports().is_empty(),
            "插件拒绝后不能绑定端口"
        );
        assert!(!c.has_proxy("alice.target"));
        assert!(!sess.task.is_finished(), "插件拒绝不能断开控制连接");
        // 连接仍可处理下一条消息（NewProxy 同样会经过插件并被拒，但有回包）。
        let again = sess.proxy(tcp_proxy("alice.after", free_tcp_port())).await;
        assert!(
            !again.error.is_empty(),
            "插件应继续拒绝 NewProxy：{again:?}"
        );
        sess.close().await;
    }

    /// Round 20 Finding 3：插件对面板新增的**改写**必须生效并被记入
    /// `registered_wires` 快照；之后替换失败按快照恢复时**不能**再套一次改写。
    /// 若快照记录的是改写前配置 / 恢复时重跑插件，目标会落在 p_rw+1 而不是 p_rw。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn round20_panel_add_plugin_rewrite_applied_once_and_snapshot_not_rewritten_twice() {
        use std::sync::atomic::Ordering;
        let cfg = test_cfg(None);
        let registry = test_registry(&cfg);
        let run_id = "run-r20-panel-plugin-rewrite";
        let mut sess = spawn_admin_session(&cfg, &registry, run_id).await;
        let c = wait_registered(&registry, run_id).await;
        // filler 在装插件前用普通 NewProxy 注册，不会被 +1 改写。
        // p_rw 与 filler 的 p_taken 至少相隔 1 个端口：避免 p_taken 恰好等于
        // p_rw±1 时，把 filler 自己算成"插件再次改写"或"请求端口"的证据。
        let p_taken = free_tcp_port();
        let mut p_rw = free_tcp_port();
        while p_rw <= 1 || p_rw.abs_diff(p_taken) <= 1 {
            p_rw = free_tcp_port();
        }
        assert!(
            sess.proxy(tcp_proxy("alice.filler", p_taken))
                .await
                .error
                .is_empty(),
            "前置：filler 应注册成功"
        );
        let (plugin_addr, plugin_calls) = spawn_new_proxy_increment_port_plugin().await;
        registry.set_plugins(Arc::new(
            frpx_common::plugin::PluginManager::from_config(&[
                frpx_common::config::HttpPluginConfig {
                    name: "increment-port".into(),
                    addr: plugin_addr.to_string(),
                    path: "/handler".into(),
                    ops: vec![frpx_common::plugin::OP_NEW_PROXY.into()],
                    tls_verify: false,
                },
            ])
            .expect("构造插件管理器"),
        ));
        let target_cfg = |port: u16| frpx_common::config::ProxyConfig {
            name: "target".into(),
            proxy_type: "tcp".into(),
            local_addr: "127.0.0.1:1".into(),
            remote_port: port,
            ..Default::default()
        };

        // 第一次 add：请求 p_rw-1，插件改成 p_rw；应绑定 p_rw 并记入快照。
        let add = tokio::spawn({
            let cfg = cfg.clone();
            let registry = registry.clone();
            let run_id = run_id.to_string();
            async move { crate::admin::add_proxy(&cfg, &registry, &run_id, target_cfg(p_rw - 1)).await }
        });
        let cmd = match recv_control_msg(&mut sess.conn).await {
            FrpMessage::ServerCmd(cmd) => cmd,
            other => panic!("期望 ServerCmd，实际 {}", other.name()),
        };
        assert_eq!(cmd.op, msg::CMD_ADD_PROXY);
        assert_eq!(
            cmd.proxy
                .as_ref()
                .and_then(|v| v.get("remote_port"))
                .and_then(|v| v.as_u64()),
            Some(u64::from(p_rw - 1)),
            "下发给客户端的仍是未改写的请求配置"
        );
        sess.conn
            .send_msg(&FrpMessage::ServerCmdResp(ServerCmdResp {
                id: cmd.id.clone(),
                op: cmd.op.clone(),
                proxy_name: "target".into(),
                ..Default::default()
            }))
            .await
            .expect("回 ServerCmdResp");
        let res = timeout(Duration::from_secs(5), add)
            .await
            .expect("add 超时")
            .expect("add 任务 panic");
        assert!(res.is_ok(), "插件改写后的面板 add 应成功：{res:?}");
        let ports = registry.reserved_ports();
        // 只对 target 自己的端口断言：并行测试可能占用相邻端口，不能用
        // "全局 reserved_ports 里没有 p_rw-1"当证据。
        assert!(
            ports.contains(&p_rw) && ports.contains(&p_taken),
            "应绑定插件改写后的 p_rw={p_rw} 并保留 filler 的 p_taken={p_taken}：{ports:?}"
        );
        assert_eq!(
            plugin_calls.load(Ordering::SeqCst),
            1,
            "第一次 add 应恰好调用一次 NewProxy 插件"
        );
        assert!(
            c.reusable_proxy(
                "alice.target",
                &proxy_signature(&tcp_proxy("alice.target", p_rw))
            )
            .is_some(),
            "快照必须是插件改写后的最终配置（p_rw）"
        );
        assert!(
            c.reusable_proxy(
                "alice.target",
                &proxy_signature(&tcp_proxy("alice.target", p_rw - 1))
            )
            .is_none(),
            "未改写的请求配置不能是生效注册"
        );

        // 第二次 add：请求 p_taken-1，插件改成 p_taken（被 filler 占用）⇒ 注册失败。
        let add2 = tokio::spawn({
            let cfg = cfg.clone();
            let registry = registry.clone();
            let run_id = run_id.to_string();
            async move {
                crate::admin::add_proxy(&cfg, &registry, &run_id, target_cfg(p_taken - 1)).await
            }
        });
        let cmd2 = match recv_control_msg(&mut sess.conn).await {
            FrpMessage::ServerCmd(cmd) => cmd,
            other => panic!("期望 ServerCmd，实际 {}", other.name()),
        };
        assert_eq!(cmd2.op, msg::CMD_ADD_PROXY);
        sess.conn
            .send_msg(&FrpMessage::ServerCmdResp(ServerCmdResp {
                id: cmd2.id.clone(),
                op: cmd2.op.clone(),
                proxy_name: "target".into(),
                ..Default::default()
            }))
            .await
            .expect("回 ServerCmdResp");
        let rollback = expect_rollback(&mut sess, &cmd2.id).await;
        assert!(
            rollback.rollback_restore,
            "快照里存在改写后的旧配置（p_rw），替换失败必须恢复并置 restore=true"
        );
        sess.conn
            .send_msg(&FrpMessage::ServerCmdResp(ok_server_cmd_resp(&rollback)))
            .await
            .expect("回滚回执");
        let res = timeout(Duration::from_secs(5), add2)
            .await
            .expect("add2 超时")
            .expect("add2 任务 panic");
        let e = res.expect_err("插件改写后的 p_taken 被 filler 占用，替换应失败");
        assert!(e.contains("已回滚") && e.contains("恢复旧配置"), "{e}");
        let ports = registry.reserved_ports();
        assert!(
            ports.contains(&p_rw) && ports.contains(&p_taken),
            "应恢复快照里的 p_rw={p_rw} 且保留 filler 的 p_taken={p_taken}：{ports:?}"
        );
        assert!(
            c.reusable_proxy(
                "alice.target",
                &proxy_signature(&tcp_proxy("alice.target", p_rw))
            )
            .is_some(),
            "恢复出的旧配置必须仍是 p_rw"
        );
        assert!(
            c.reusable_proxy(
                "alice.target",
                &proxy_signature(&tcp_proxy("alice.target", p_rw + 1))
            )
            .is_none(),
            "从快照恢复时不能再次套用插件改写（target 不能落在 p_rw+1）"
        );
        assert_eq!(
            plugin_calls.load(Ordering::SeqCst),
            2,
            "只有两次新增加入了插件；快照恢复不应再跑 NewProxy 插件"
        );
        sess.close().await;
    }

    /// 找一对相邻的空闲 TCP 端口（先释放 `a`，再验证 `a+1` 也能绑）。
    fn free_consecutive_tcp_ports() -> (u16, u16) {
        for _ in 0..200 {
            let a = free_tcp_port();
            if a == u16::MAX {
                continue;
            }
            if let Ok(l) = std::net::TcpListener::bind(("127.0.0.1", a + 1)) {
                let b = l.local_addr().unwrap().port();
                drop(l);
                return (a, b);
            }
        }
        panic!("找不到相邻的空闲 TCP 端口");
    }

    /// Round 20 Finding 3（RBAC 顺序）：与普通 NewProxy 一样先插件后 RBAC。
    /// 插件把端口从角色允许的 p_allowed 改写到角色禁止的 p_allowed+1 时，
    /// 必须在注册前重新 `check_proxy` 拦住（否则插件改写可绕过 portRange）。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn round20_panel_add_rechecks_rbac_after_plugin_rewrite() {
        let (allowed, forbidden) = free_consecutive_tcp_ports();
        let mut raw = (*test_cfg(None)).clone();
        // 服务端 allowPorts 两个都放行；角色 portRange 只允许 allowed。
        raw.allow_ports = frpx_common::config::parse_port_ranges(&format!("{allowed},{forbidden}"))
            .expect("构造 allowPorts");
        let cfg = Arc::new(raw);
        let registry = test_registry(&cfg);
        let role = Role {
            name: "only-allowed".into(),
            users: vec!["alice".into()],
            allow_proxy_types: vec!["tcp".into()],
            port_range: Some(frpx_common::security::PortRange {
                lo: allowed,
                hi: allowed,
            }),
            allow_manage: true,
            allow_visitors: true,
            max_proxies: 0,
        };
        let run_id = "run-r20-panel-plugin-rbac";
        let mut sess = spawn_admin_session_with_role_wire_opts(
            &cfg,
            &registry,
            run_id,
            role,
            WireVersion::V1,
            false,
        )
        .await;
        let c = wait_registered(&registry, run_id).await;
        let (plugin_addr, _calls) = spawn_new_proxy_increment_port_plugin().await;
        registry.set_plugins(Arc::new(
            frpx_common::plugin::PluginManager::from_config(&[
                frpx_common::config::HttpPluginConfig {
                    name: "increment-port".into(),
                    addr: plugin_addr.to_string(),
                    path: "/handler".into(),
                    ops: vec![frpx_common::plugin::OP_NEW_PROXY.into()],
                    tls_verify: false,
                },
            ])
            .expect("构造插件管理器"),
        ));
        let add = tokio::spawn({
            let cfg = cfg.clone();
            let registry = registry.clone();
            let run_id = run_id.to_string();
            async move {
                crate::admin::add_proxy(
                    &cfg,
                    &registry,
                    &run_id,
                    frpx_common::config::ProxyConfig {
                        name: "target".into(),
                        proxy_type: "tcp".into(),
                        local_addr: "127.0.0.1:1".into(),
                        remote_port: allowed,
                        ..Default::default()
                    },
                )
                .await
            }
        });
        let cmd = match recv_control_msg(&mut sess.conn).await {
            FrpMessage::ServerCmd(cmd) => cmd,
            other => panic!("期望 ServerCmd，实际 {}", other.name()),
        };
        assert_eq!(cmd.op, msg::CMD_ADD_PROXY);
        // 面板侧 RBAC 看的是原始 allowed ⇒ 放行并问了客户端；插件随后改成 forbidden。
        sess.conn
            .send_msg(&FrpMessage::ServerCmdResp(ServerCmdResp {
                id: cmd.id.clone(),
                op: cmd.op.clone(),
                proxy_name: "target".into(),
                ..Default::default()
            }))
            .await
            .expect("回 ServerCmdResp");
        let rollback = expect_rollback(&mut sess, &cmd.id).await;
        assert!(!rollback.rollback_restore);
        sess.conn
            .send_msg(&FrpMessage::ServerCmdResp(ok_server_cmd_resp(&rollback)))
            .await
            .expect("回滚回执");
        let res = timeout(Duration::from_secs(5), add)
            .await
            .expect("add 超时")
            .expect("add 任务 panic");
        let e = res.expect_err("插件改写到角色 portRange 之外的端口应被拒");
        assert!(
            e.contains("权限模型") && e.contains(&forbidden.to_string()),
            "错误应说明插件改写后的端口被 RBAC 拒绝：{e}"
        );
        assert!(
            registry.reserved_ports().is_empty(),
            "越权的 forbidden={forbidden} 不能真的绑定：{:?}",
            registry.reserved_ports()
        );
        assert!(!c.has_proxy("alice.target"));
        sess.close().await;
    }

    /// Round 20 Finding 4（client-plugins-web）：续传复用旧 `ClientState` 时，
    /// 新控制循环的 `registered_wires` 必须从暂停快照回填。旧配置占满 v2 帧，
    /// 新客户端回执会按 round-19 裁剪规则丢掉 `previous_proxy` 与外层名；
    /// 没有快照的话，失败替换会把续传保住的旧注册 / 端口一起清掉。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn round20_resumed_snapshot_restores_near_limit_old_proxy() {
        let (p_old, p_new) = free_port_pair();
        let mut raw = (*test_cfg(None)).clone();
        raw.allow_ports =
            frpx_common::config::parse_port_ranges(&p_old.to_string()).expect("构造 allowPorts");
        let cfg = Arc::new(raw);
        let registry = test_registry(&cfg);
        let session_id = ConnectionId::random();
        let client_id = "cid-r20-resume-snapshot";
        let old_run = "run-r20-resume-snapshot-old";
        let mut old =
            spawn_resume_admin_session_v2(&cfg, &registry, old_run, client_id, session_id, None)
                .await;
        let old_client = wait_registered(&registry, old_run).await;
        let resume_token = read_resume_token(&mut old.conn).await;
        // 旧 NewProxy 的 v2 载荷恰好是 65,536 上限：完整回执（带外层名 +
        // previous_proxy）必然超限，新客户端会丢掉 previous_proxy。
        let old_wire = padded_new_proxy(
            "alice.target",
            p_old,
            frpx_common::frp::wire::MAX_FRAME_PAYLOAD,
        );
        let resp = old.proxy(old_wire.clone()).await;
        assert!(
            resp.error.is_empty(),
            "前置：近帧上限旧代理应能注册：{resp:?}"
        );
        old.close().await;
        assert_eq!(registry.suspended_count(), 1);
        assert!(
            old_client.has_registered_wire("alice.target"),
            "暂停前必须把 registered_wires 快照存入 ClientState"
        );

        let new_run = "run-r20-resume-snapshot-new";
        let mut resumed = spawn_resume_admin_session_v2(
            &cfg,
            &registry,
            new_run,
            client_id,
            session_id,
            Some(resume_token.as_str()),
        )
        .await;
        let c = wait_registered(&registry, new_run).await;
        assert!(Arc::ptr_eq(&c, &old_client), "续传应复用同一个 ClientState");
        assert!(c.is_resumed_session());
        assert!(c.has_proxy("alice.target"), "前提：旧注册随续传保留");
        assert_eq!(registry.suspended_count(), 0);
        assert!(
            !c.has_registered_wire("alice.target"),
            "快照已被新控制循环取走（take 即清空）"
        );

        let add = tokio::spawn({
            let cfg = cfg.clone();
            let registry = registry.clone();
            let run_id = new_run.to_string();
            async move {
                crate::admin::add_proxy(&cfg, &registry, &run_id, admin_new_proxy(p_new)).await
            }
        });
        let cmd = match recv_control_msg(&mut resumed.conn).await {
            FrpMessage::ServerCmd(cmd) => cmd,
            other => panic!("期望 ServerCmd，实际 {}", other.name()),
        };
        // 与 `fit_server_cmd_resp` 在旧配置占满一帧时的输出一致：
        // previous_proxy 被整条丢弃，外层 proxy_name 也省掉。
        let mut resp = server_cmd_resp_with_previous(&cmd, None, false, false);
        resp.proxy_name.clear();
        resumed
            .conn
            .send_msg(&FrpMessage::ServerCmdResp(resp))
            .await
            .expect("回裁剪后的 ServerCmdResp");
        let rollback = expect_rollback(&mut resumed, &cmd.id).await;
        assert!(
            rollback.rollback_restore,
            "续传快照已回填 registered_wires：即使回执丢了 previous_proxy 也必须恢复旧配置"
        );
        resumed
            .conn
            .send_msg(&FrpMessage::ServerCmdResp(ok_server_cmd_resp(&rollback)))
            .await
            .expect("回滚回执");
        let res = timeout(Duration::from_secs(5), add)
            .await
            .expect("add_proxy 不能等回执超时才结束")
            .expect("add 任务 panic");
        let e = res.expect_err("p_new 不在 allowPorts，替换应失败");
        assert!(
            e.contains("已回滚") && e.contains("恢复旧配置") && !e.contains("超时"),
            "应正常失败并已恢复旧配置，而不是超时：{e}"
        );
        assert_eq!(
            registry.reserved_ports(),
            vec![p_old],
            "续传保住的旧端口 p_old={p_old} 必须从快照恢复，不能随失败替换丢失"
        );
        assert!(
            c.reusable_proxy("alice.target", &proxy_signature(&old_wire))
                .is_some(),
            "恢复出的旧配置必须保留原来的近帧上限 annotations 指纹"
        );
        assert_eq!(c.proxy_count(), 1);
        resumed.close().await;
    }

    // ------------------------------------------------------------------
    // Round 21 extra：httpPlugins 返回类型不对的 content
    // ------------------------------------------------------------------

    /// 一个对所有请求都回固定 JSON 的 `httpPlugins` 测试桩；返回 `(addr, 调用次数)`。
    ///
    /// 用合法 JSON 信封包住类型不对的 `content`，验证插件“返回了畸形内容”时
    /// 服务端只拒绝当前操作 / 心跳，而不是把解析错误当成连接级错误。
    async fn spawn_fixed_json_plugin(
        response_body: &'static str,
    ) -> (std::net::SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let calls = Arc::new(AtomicUsize::new(0));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind fixed-response plugin");
        let addr = listener
            .local_addr()
            .expect("fixed-response plugin local_addr");
        let calls_ref = calls.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let calls = calls_ref.clone();
                tokio::spawn(async move {
                    let mut all = Vec::new();
                    let mut buf = [0u8; 4096];
                    loop {
                        let n = stream.read(&mut buf).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        all.extend_from_slice(&buf[..n]);
                        let Some(head_end) = all.windows(4).position(|w| w == b"\r\n\r\n") else {
                            continue;
                        };
                        let head = String::from_utf8_lossy(&all[..head_end]).to_ascii_lowercase();
                        let want = head
                            .lines()
                            .find_map(|l| {
                                l.strip_prefix("content-length:")
                                    .and_then(|v| v.trim().parse::<usize>().ok())
                            })
                            .unwrap_or(0);
                        if all.len() >= head_end + 4 + want {
                            break;
                        }
                    }
                    calls.fetch_add(1, Ordering::SeqCst);
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        response_body.len()
                    );
                    let _ = stream.write_all(head.as_bytes()).await;
                    let _ = stream.write_all(response_body.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        (addr, calls)
    }

    /// Round 21 extra x15-plugin-http：`httpPlugins` 返回合法 JSON 信封、但
    /// `content` 字段类型不对时，不能在 `serde_json::from_value(...)?` 处把
    /// 错误冒泡成连接级错误（控制循环 `break Err`，客户端 5 秒重连并反复
    /// 失败）。官方只回一条 `NewProxyResp { error }` 并保留控制连接。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn round21_malformed_new_proxy_plugin_content_keeps_control_link() {
        use std::sync::atomic::Ordering;

        let cfg = test_cfg(None);
        let registry = test_registry(&cfg);
        let run_id = "run-r21-malformed-newproxy";
        let mut sess = spawn_admin_session(&cfg, &registry, run_id).await;
        let c = wait_registered(&registry, run_id).await;
        let keep_port = free_tcp_port();
        let keep = sess.proxy(tcp_proxy("alice.keep", keep_port)).await;
        assert!(
            keep.error.is_empty(),
            "前置：alice.keep 应注册成功：{keep:?}"
        );
        assert_eq!(registry.reserved_ports(), vec![keep_port]);

        // (a) 与官方 probe 相同的坏内容：合法信封，但 remote_port 是字符串。
        let (bad_port_addr, bad_port_calls) = spawn_fixed_json_plugin(
            r#"{"unchange":false,"content":{"proxy_name":"alice.badport","proxy_type":"tcp","remote_port":"not-a-number"}}"#,
        )
        .await;
        registry.set_plugins(Arc::new(
            frpx_common::plugin::PluginManager::from_config(&[
                frpx_common::config::HttpPluginConfig {
                    name: "malformed-port".into(),
                    addr: bad_port_addr.to_string(),
                    path: "/handler".into(),
                    ops: vec![frpx_common::plugin::OP_NEW_PROXY.into()],
                    tls_verify: false,
                },
            ])
            .expect("构造插件管理器"),
        ));
        let bad_port = free_tcp_port();
        let resp = sess.proxy(tcp_proxy("alice.badport", bad_port)).await;
        assert_eq!(resp.proxy_name, "alice.badport");
        assert!(
            !resp.error.is_empty(),
            "畸形 content 必须回 error（不能被当成注册成功）：{resp:?}"
        );
        assert!(
            resp.error.contains("send NewProxy request to plugin error")
                && resp.error.contains("插件返回的 NewProxy 内容无法解析"),
            "error 应说明插件返回的 NewProxy content 无法解析：{}",
            resp.error
        );
        assert_eq!(
            bad_port_calls.load(Ordering::SeqCst),
            1,
            "同一条 NewProxy 只调用一次插件；若控制连接被拆客户端会重连并重复调用"
        );
        assert!(!sess.task.is_finished(), "畸形插件响应不能断开控制连接");
        assert!(c.has_proxy("alice.keep"), "既有代理不能随坏响应一起掉");
        assert!(!c.has_proxy("alice.badport"));
        assert_eq!(
            registry.reserved_ports(),
            vec![keep_port],
            "畸形 content 被拒后不能遗留坏代理的端口绑定"
        );
        let pong = sess.ping().await;
        assert!(
            pong.error.is_empty(),
            "坏响应后控制循环仍应能正常处理 Ping/Pong：{pong:?}"
        );

        // (b) 合法信封，但 content 整个不是对象。
        let (bad_shape_addr, bad_shape_calls) =
            spawn_fixed_json_plugin(r#"{"unchange":false,"content":"not-a-proxy-object"}"#).await;
        registry.set_plugins(Arc::new(
            frpx_common::plugin::PluginManager::from_config(&[
                frpx_common::config::HttpPluginConfig {
                    name: "malformed-shape".into(),
                    addr: bad_shape_addr.to_string(),
                    path: "/handler".into(),
                    ops: vec![frpx_common::plugin::OP_NEW_PROXY.into()],
                    tls_verify: false,
                },
            ])
            .expect("构造插件管理器"),
        ));
        let resp = sess
            .proxy(tcp_proxy("alice.badshape", free_tcp_port()))
            .await;
        assert_eq!(resp.proxy_name, "alice.badshape");
        assert!(
            !resp.error.is_empty() && resp.error.contains("插件返回的 NewProxy 内容无法解析"),
            "content 不是对象时也必须回可读的 NewProxy 错误：{resp:?}"
        );
        assert_eq!(bad_shape_calls.load(Ordering::SeqCst), 1);
        assert!(!sess.task.is_finished(), "畸形插件响应不能断开控制连接");
        assert!(c.has_proxy("alice.keep"));
        assert!(!c.has_proxy("alice.badshape"));
        assert_eq!(registry.reserved_ports(), vec![keep_port]);
        let pong = sess.ping().await;
        assert!(
            pong.error.is_empty(),
            "第二种坏 content 后控制循环仍应可用：{pong:?}"
        );
        sess.close().await;
    }

    /// Round 21 extra x15-plugin-http：`Ping` 钩子返回类型不对的 `content` 时，
    /// 不能静默 `?` 掉控制循环；应与插件拒绝走同一分支：先回带 error 的
    /// `Pong`（让客户端看到原因），再干净断开且禁止续传。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn round21_malformed_ping_plugin_content_reports_pong_error() {
        use std::sync::atomic::Ordering;

        let cfg = test_cfg(None);
        let registry = test_registry(&cfg);
        let (ping_addr, ping_calls) = spawn_fixed_json_plugin(
            r#"{"unchange":false,"content":{"privilege_key":123,"timestamp":"not-a-number"}}"#,
        )
        .await;
        registry.set_plugins(Arc::new(
            frpx_common::plugin::PluginManager::from_config(&[
                frpx_common::config::HttpPluginConfig {
                    name: "malformed-ping".into(),
                    addr: ping_addr.to_string(),
                    path: "/handler".into(),
                    ops: vec![frpx_common::plugin::OP_PING.into()],
                    tls_verify: false,
                },
            ])
            .expect("构造插件管理器"),
        ));
        let run_id = "run-r21-malformed-ping";
        let mut sess = spawn_admin_session(&cfg, &registry, run_id).await;
        let _c = wait_registered(&registry, run_id).await;

        let pong = sess.ping().await;
        assert!(
            pong.error.contains("invalid ping") || pong.error.contains("Ping"),
            "畸形 Ping content 必须回带原因的错误 Pong：{pong:?}"
        );
        assert!(
            pong.error.contains("插件返回的 Ping 内容无法解析"),
            "Pong.error 应说明插件返回的 Ping content 无法解析：{}",
            pong.error
        );
        assert_eq!(ping_calls.load(Ordering::SeqCst), 1);
        // 与插件拒绝同一策略：带错 Pong 后干净退出（不允许续传）。
        let Session { task, conn: _conn } = sess;
        let res = timeout(Duration::from_secs(5), task)
            .await
            .expect("控制任务未在超时内退出")
            .expect("控制任务 panic");
        assert!(
            res.is_ok(),
            "可预期的插件内容错误不应表现成连接级错误：{res:?}"
        );
    }

    /// Round 21（client-session-resume Finding 1）：16 条 v2 近帧上限代理合计
    /// 1,052,640 B > 1 MiB 快照预算。旧实现只保留 15 条，裁掉按名字最后的
    /// `alice.near-15`；它尚未重注册时发生面板替换，客户端回执的
    /// `previous_proxy` 也塞不进 65,534 上限，失败回滚只能把续传保住的旧注册 /
    /// 端口关掉。修复后近帧上限条目全部进快照，替换失败必须恢复旧注册。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn round21_sixteen_near_limit_resume_survivor_restores_on_failed_replace() {
        let mut ports = std::collections::HashSet::new();
        while ports.len() < 16 {
            ports.insert(free_tcp_port());
        }
        let mut old_ports: Vec<u16> = ports.into_iter().collect();
        old_ports.sort_unstable();
        let p_forbidden = loop {
            let p = free_tcp_port();
            if !old_ports.contains(&p) {
                break p;
            }
        };
        let mut raw = (*test_cfg(None)).clone();
        raw.allow_ports = frpx_common::config::parse_port_ranges(
            &old_ports
                .iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join(","),
        )
        .expect("构造 allowPorts");
        let cfg = Arc::new(raw);
        let registry = test_registry(&cfg);
        let session_id = ConnectionId::random();
        let client_id = "cid-r21-resume-near-limit";
        let old_run = "run-r21-resume-near-limit-old";
        let mut old =
            spawn_resume_admin_session_v2(&cfg, &registry, old_run, client_id, session_id, None)
                .await;
        let old_client = wait_registered(&registry, old_run).await;
        let resume_token = read_resume_token(&mut old.conn).await;
        for (i, port) in old_ports.iter().enumerate() {
            let name = format!("alice.near-{i:02}");
            let wire = padded_new_proxy(&name, *port, frpx_common::frp::wire::MAX_FRAME_PAYLOAD);
            let resp = old.proxy(wire).await;
            assert!(
                resp.error.is_empty(),
                "前置：近帧上限代理 {name} 应注册成功：{resp:?}"
            );
        }
        old.close().await;
        assert_eq!(registry.suspended_count(), 1);
        assert_eq!(
            old_client.saved_registered_wire_count(),
            16,
            "16 条近帧上限配置超 1 MiB 预算，但都装不进 previous_proxy 回执，必须全部进快照"
        );
        assert!(
            old_client.has_registered_wire("alice.near-15"),
            "旧实现会把按名字排序最后的 alice.near-15 裁掉"
        );

        let new_run = "run-r21-resume-near-limit-new";
        let mut resumed = spawn_resume_admin_session_v2(
            &cfg,
            &registry,
            new_run,
            client_id,
            session_id,
            Some(resume_token.as_str()),
        )
        .await;
        let c = wait_registered(&registry, new_run).await;
        assert!(Arc::ptr_eq(&c, &old_client), "续传应复用同一个 ClientState");
        let survivor = "alice.near-15";
        assert!(
            c.has_proxy(survivor),
            "前提：被旧实现裁掉的旧注册仍随续传保留"
        );
        assert!(
            !c.has_registered_wire(survivor),
            "快照已被新控制循环取走（take 即清空）"
        );
        let survivor_port = old_ports[15];

        let replacement = frpx_common::config::ProxyConfig {
            name: "near-15".into(),
            proxy_type: "tcp".into(),
            local_addr: "127.0.0.1:1".into(),
            remote_port: p_forbidden,
            ..Default::default()
        };
        let add = tokio::spawn({
            let cfg = cfg.clone();
            let registry = registry.clone();
            let run_id = new_run.to_string();
            async move { crate::admin::add_proxy(&cfg, &registry, &run_id, replacement).await }
        });
        let cmd = match recv_control_msg(&mut resumed.conn).await {
            FrpMessage::ServerCmd(cmd) => cmd,
            other => panic!("期望 ServerCmd，实际 {}", other.name()),
        };
        assert_eq!(cmd.op, msg::CMD_ADD_PROXY);
        // 模拟客户端 fit_server_cmd_resp 在近帧上限旧配置下整条丢掉 previous_proxy。
        let mut resp = server_cmd_resp_with_previous(&cmd, None, false, false);
        resp.proxy_name.clear();
        resumed
            .conn
            .send_msg(&FrpMessage::ServerCmdResp(resp))
            .await
            .expect("回裁剪后的 ServerCmdResp");
        let rollback = expect_rollback(&mut resumed, &cmd.id).await;
        assert!(
            rollback.rollback_restore,
            "快照命中：近帧上限旧配置必须恢复，rollback_restore=true"
        );
        assert!(c.has_proxy(survivor), "回滚命令发出时旧注册应仍在 / 已恢复");
        assert!(
            registry.reserved_ports().contains(&survivor_port),
            "旧端口 {survivor_port} 应仍被占用：{:?}",
            registry.reserved_ports()
        );
        resumed
            .conn
            .send_msg(&FrpMessage::ServerCmdResp(ok_server_cmd_resp(&rollback)))
            .await
            .expect("回滚回执");
        let res = timeout(Duration::from_secs(5), add)
            .await
            .expect("add_proxy 不能等回执超时")
            .expect("add 任务 panic");
        let e = res.expect_err("p_forbidden 不在 allowPorts，替换应失败");
        assert!(
            e.contains("已回滚并恢复旧配置"),
            "失败应报告已回滚并恢复旧配置：{e}"
        );
        assert!(c.has_proxy(survivor), "失败替换后旧代理必须仍然存在");
        assert!(
            registry.reserved_ports().contains(&survivor_port),
            "失败替换后旧端口 {survivor_port} 必须仍被占用：{:?}",
            registry.reserved_ports()
        );
        resumed.close().await;
    }

    /// 一个把 `annotations` 整段删掉的 `NewProxy` 改写插件；返回 `(addr, 调用次数)`。
    ///
    /// 用于复现「客户端本地近帧上限、插件把生效 wire 改小」：清空大
    /// annotations 后生效 wire 只剩几十字节，但客户端手里的旧配置仍是 65.5 KB。
    async fn spawn_new_proxy_strip_annotations_plugin(
    ) -> (std::net::SocketAddr, Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let calls = Arc::new(AtomicUsize::new(0));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind strip-annotations plugin");
        let addr = listener
            .local_addr()
            .expect("strip-annotations plugin local_addr");
        let calls_ref = calls.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let calls = calls_ref.clone();
                tokio::spawn(async move {
                    let mut all = Vec::new();
                    let mut buf = [0u8; 4096];
                    let body_at;
                    loop {
                        let n = stream.read(&mut buf).await.unwrap_or(0);
                        if n == 0 {
                            return;
                        }
                        all.extend_from_slice(&buf[..n]);
                        let Some(head_end) = all.windows(4).position(|w| w == b"\r\n\r\n") else {
                            continue;
                        };
                        let head = String::from_utf8_lossy(&all[..head_end]).to_ascii_lowercase();
                        let want = head
                            .lines()
                            .find_map(|l| {
                                l.strip_prefix("content-length:")
                                    .and_then(|v| v.trim().parse::<usize>().ok())
                            })
                            .unwrap_or(0);
                        if all.len() >= head_end + 4 + want {
                            body_at = head_end + 4;
                            break;
                        }
                    }
                    let mut req: serde_json::Value =
                        serde_json::from_slice(&all[body_at..]).expect("plugin request json");
                    calls.fetch_add(1, Ordering::SeqCst);
                    let mut content = req
                        .get_mut("content")
                        .cloned()
                        .expect("plugin request 应有 content");
                    if let Some(obj) = content.as_object_mut() {
                        obj.remove("annotations");
                    }
                    let body = serde_json::json!({
                        "unchange": false,
                        "content": content,
                    })
                    .to_string();
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = stream.write_all(head.as_bytes()).await;
                    let _ = stream.write_all(body.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        (addr, calls)
    }

    /// Round 21 v12 follow-up（snapshot budget pre-plugin）：16 条近帧上限代理
    /// 占满 1 MiB 快照预算后，第 17 条客户端本地配置同样近帧上限，但
    /// `NewProxy` 插件把生效 wire 的 annotations 清空。旧实现按缩小后的生效
    /// wire 判断它能走 previous_proxy 兜底，于是超预算时把它裁掉；客户端
    /// 回执里的 previous_proxy 其实是 65.5 KB 的本地旧配置、装不进 v2 帧，
    /// 失败替换后旧注册 / 端口被关掉。修复后快照必须保留并恢复旧端口。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn round21_shrinking_plugin_near_limit_snapshot_survives_failed_replace() {
        let mut ports = std::collections::HashSet::new();
        while ports.len() < 17 {
            ports.insert(free_tcp_port());
        }
        let mut old_ports: Vec<u16> = ports.into_iter().collect();
        old_ports.sort_unstable();
        let p_forbidden = loop {
            let p = free_tcp_port();
            if !old_ports.contains(&p) {
                break p;
            }
        };
        let mut raw = (*test_cfg(None)).clone();
        raw.allow_ports = frpx_common::config::parse_port_ranges(
            &old_ports
                .iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join(","),
        )
        .expect("构造 allowPorts");
        let cfg = Arc::new(raw);
        let registry = test_registry(&cfg);
        let session_id = ConnectionId::random();
        let client_id = "cid-r21-resume-preplugin-shrink";
        let old_run = "run-r21-resume-preplugin-shrink-old";
        let mut old =
            spawn_resume_admin_session_v2(&cfg, &registry, old_run, client_id, session_id, None)
                .await;
        let old_client = wait_registered(&registry, old_run).await;
        let resume_token = read_resume_token(&mut old.conn).await;
        let shrunk = "alice.shrunk";
        let shrunk_port = old_ports[16];

        // 16 条近帧上限代理先用普通 NewProxy 注册（客户端本地 = 生效，都装不进
        // previous_proxy）；之后才装「删 annotations」插件，让第 17 条的生效
        // wire 被改小，而客户端手里的本地配置仍是近帧上限。
        for (i, port) in old_ports[..16].iter().enumerate() {
            let name = format!("alice.near-{i:02}");
            let wire = padded_new_proxy(&name, *port, frpx_common::frp::wire::MAX_FRAME_PAYLOAD);
            let resp = old.proxy(wire).await;
            assert!(
                resp.error.is_empty(),
                "前置：近帧上限代理 {name} 应注册成功：{resp:?}"
            );
        }
        let (plugin_addr, plugin_calls) = spawn_new_proxy_strip_annotations_plugin().await;
        registry.set_plugins(Arc::new(
            frpx_common::plugin::PluginManager::from_config(&[
                frpx_common::config::HttpPluginConfig {
                    name: "strip-annotations".into(),
                    addr: plugin_addr.to_string(),
                    path: "/handler".into(),
                    ops: vec![frpx_common::plugin::OP_NEW_PROXY.into()],
                    tls_verify: false,
                },
            ])
            .expect("构造插件管理器"),
        ));
        let client_wire = padded_new_proxy(
            shrunk,
            shrunk_port,
            frpx_common::frp::wire::MAX_FRAME_PAYLOAD,
        );
        let resp = old.proxy(client_wire.clone()).await;
        assert!(
            resp.error.is_empty(),
            "前置：插件改小的近帧上限代理应注册成功：{resp:?}"
        );
        let effective_wire = tcp_proxy(shrunk, shrunk_port);
        assert!(
            client_wire.annotations.contains_key("pad"),
            "客户端本地 pre-plugin wire 应是近帧上限的大 annotations 配置"
        );
        assert!(
            effective_wire.annotations.is_empty(),
            "插件改写后的生效 wire 应不再带 annotations"
        );
        assert!(
            old_client
                .reusable_proxy(shrunk, &proxy_signature(&effective_wire))
                .is_some(),
            "生效注册应是插件删掉 annotations 后的配置"
        );
        assert_eq!(plugin_calls.load(std::sync::atomic::Ordering::SeqCst), 1);

        old.close().await;
        assert_eq!(registry.suspended_count(), 1);
        assert_eq!(
            old_client.saved_registered_wire_count(),
            17,
            "16 条近帧上限 + 1 条被插件改小的近帧上限本地配置都必须进快照"
        );
        assert!(
            old_client.has_registered_wire(shrunk),
            "插件缩小生效 wire 不能把客户端 previous_proxy 装不下的 alice.shrunk 裁掉"
        );

        let new_run = "run-r21-resume-preplugin-shrink-new";
        let mut resumed = spawn_resume_admin_session_v2(
            &cfg,
            &registry,
            new_run,
            client_id,
            session_id,
            Some(resume_token.as_str()),
        )
        .await;
        let c = wait_registered(&registry, new_run).await;
        assert!(Arc::ptr_eq(&c, &old_client), "续传应复用同一个 ClientState");
        assert!(c.has_proxy(shrunk), "前提：被插件改小的旧注册仍随续传保留");
        assert!(
            !c.has_registered_wire(shrunk),
            "快照已被新控制循环取走（take 即清空）"
        );

        let replacement = frpx_common::config::ProxyConfig {
            name: "shrunk".into(),
            proxy_type: "tcp".into(),
            local_addr: "127.0.0.1:1".into(),
            remote_port: p_forbidden,
            ..Default::default()
        };
        let add = tokio::spawn({
            let cfg = cfg.clone();
            let registry = registry.clone();
            let run_id = new_run.to_string();
            async move { crate::admin::add_proxy(&cfg, &registry, &run_id, replacement).await }
        });
        let cmd = match recv_control_msg(&mut resumed.conn).await {
            FrpMessage::ServerCmd(cmd) => cmd,
            other => panic!("期望 ServerCmd，实际 {}", other.name()),
        };
        assert_eq!(cmd.op, msg::CMD_ADD_PROXY);
        // 客户端本地旧配置是 65.5 KB 的 pre-plugin wire：模拟 fit_server_cmd_resp
        // 整条丢掉 previous_proxy 并省掉外层 proxy_name。
        let mut resp = server_cmd_resp_with_previous(&cmd, None, false, false);
        resp.proxy_name.clear();
        resumed
            .conn
            .send_msg(&FrpMessage::ServerCmdResp(resp))
            .await
            .expect("回裁剪后的 ServerCmdResp");
        let rollback = expect_rollback(&mut resumed, &cmd.id).await;
        assert!(
            rollback.rollback_restore,
            "快照命中：插件缩小过生效 wire 的近帧上限旧配置也必须恢复，rollback_restore=true"
        );
        assert!(c.has_proxy(shrunk), "回滚命令发出时旧注册应仍在 / 已恢复");
        assert!(
            registry.reserved_ports().contains(&shrunk_port),
            "旧端口 {shrunk_port} 应仍被占用：{:?}",
            registry.reserved_ports()
        );
        resumed
            .conn
            .send_msg(&FrpMessage::ServerCmdResp(ok_server_cmd_resp(&rollback)))
            .await
            .expect("回滚回执");
        let res = timeout(Duration::from_secs(5), add)
            .await
            .expect("add_proxy 不能等回执超时")
            .expect("add 任务 panic");
        let e = res.expect_err("p_forbidden 不在 allowPorts，替换应失败");
        assert!(
            e.contains("已回滚并恢复旧配置"),
            "失败应报告已回滚并恢复旧配置：{e}"
        );
        assert!(c.has_proxy(shrunk), "失败替换后旧代理必须仍然存在");
        assert!(
            registry.reserved_ports().contains(&shrunk_port),
            "失败替换后旧端口 {shrunk_port} 必须仍被占用：{:?}",
            registry.reserved_ports()
        );
        assert!(
            c.reusable_proxy(shrunk, &proxy_signature(&effective_wire))
                .is_some(),
            "恢复出的旧配置必须仍是插件改写后的生效 wire（不重跑插件、不恢复大 annotations）"
        );
        assert_eq!(
            plugin_calls.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "只有注册 + 失败新增各调用一次插件；从快照恢复不应再跑插件"
        );
        resumed.close().await;
    }

    // ------------------------------------------------------------------
    // Round 23 config-auth F1：token 模式 HeartBeats scope 必须复核心跳凭证
    // ------------------------------------------------------------------

    fn heartbeat_cfg(scopes: &[&str]) -> Arc<ServerConfig> {
        let mut raw = (*test_cfg(None)).clone();
        raw.token = "r23-heartbeat-token".into();
        raw.auth.additional_scopes = scopes.iter().map(|s| s.to_string()).collect();
        Arc::new(raw)
    }

    fn heartbeat_registry(cfg: &Arc<ServerConfig>) -> Arc<Registry> {
        let registry = test_registry(cfg);
        registry.set_security(Arc::new(
            crate::guard::SecurityContext::from_config(cfg).expect("构造心跳测试安全上下文"),
        ));
        registry
    }

    /// Round 23 config-auth F1：token 模式 + `HeartBeats` 时，每个 Ping 都必须
    /// 带 `auth_key(token, ts)` 且时间戳新鲜；垃圾/过期凭证要回带错误的 Pong
    /// 并断开（与官方 `VerifyPing` 对齐，另加新鲜性）。
    ///
    /// 修前 `check_heartbeats()` 额外门了 `method == Oidc`：token 模式开了
    /// `HeartBeats` 也永远不进复核，垃圾凭证照样收到 `Pong{error:""}`。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn round23_token_heartbeats_scope_verifies_proof_with_freshness() {
        let token = "r23-heartbeat-token";
        let now = frpx_common::util::now_unix_secs() as i64;

        // 正确凭证 + 新鲜时间戳 ⇒ Pong 无 error。
        let cfg = heartbeat_cfg(&["HeartBeats"]);
        let registry = heartbeat_registry(&cfg);
        let mut sess = spawn_admin_session(&cfg, &registry, "run-hb-good").await;
        let _c = wait_registered(&registry, "run-hb-good").await;
        let pong = sess
            .ping_with(frpx_common::frp::msg::Ping {
                privilege_key: msg::auth_key(token, now),
                timestamp: now,
            })
            .await;
        assert!(pong.error.is_empty(), "正确心跳凭证应通过：{pong:?}");
        sess.close().await;

        // 垃圾凭证（时间戳新鲜）⇒ 官方同款错误 Pong。
        let cfg = heartbeat_cfg(&["HeartBeats"]);
        let registry = heartbeat_registry(&cfg);
        let mut sess = spawn_admin_session(&cfg, &registry, "run-hb-bad").await;
        let _c = wait_registered(&registry, "run-hb-bad").await;
        let pong = sess
            .ping_with(frpx_common::frp::msg::Ping {
                privilege_key: "garbage".into(),
                timestamp: now,
            })
            .await;
        assert!(
            pong.error
                .contains("token in heartbeat doesn't match token from configuration"),
            "垃圾心跳凭证应回官方错误：{pong:?}"
        );
        sess.close().await;

        // 空凭证 ⇒ 同样拒（官方比 `auth_key(token, ts)` 与 "" 不等）。
        let cfg = heartbeat_cfg(&["HeartBeats"]);
        let registry = heartbeat_registry(&cfg);
        let mut sess = spawn_admin_session(&cfg, &registry, "run-hb-empty").await;
        let _c = wait_registered(&registry, "run-hb-empty").await;
        let pong = sess
            .ping_with(frpx_common::frp::msg::Ping {
                privilege_key: String::new(),
                timestamp: now,
            })
            .await;
        assert!(
            pong.error
                .contains("token in heartbeat doesn't match token from configuration"),
            "空心跳凭证应被拒：{pong:?}"
        );
        sess.close().await;

        // 凭证内容正确但时间戳过期（重放旧 Ping）⇒ 新鲜性拒绝。
        let stale_ts = now - 3600;
        let cfg = heartbeat_cfg(&["HeartBeats"]);
        let registry = heartbeat_registry(&cfg);
        let mut sess = spawn_admin_session(&cfg, &registry, "run-hb-stale").await;
        let _c = wait_registered(&registry, "run-hb-stale").await;
        let pong = sess
            .ping_with(frpx_common::frp::msg::Ping {
                privilege_key: msg::auth_key(token, stale_ts),
                timestamp: stale_ts,
            })
            .await;
        assert!(
            !pong.error.is_empty() && pong.error.contains("偏差"),
            "过期心跳凭证应被新鲜性窗口拒绝：{pong:?}"
        );
        sess.close().await;

        // 未开 HeartBeats scope：空 Ping 仍按官方默认放行。
        let cfg = heartbeat_cfg(&[]);
        let registry = heartbeat_registry(&cfg);
        let mut sess = spawn_admin_session(&cfg, &registry, "run-hb-default").await;
        let _c = wait_registered(&registry, "run-hb-default").await;
        let pong = sess.ping().await;
        assert!(
            pong.error.is_empty(),
            "未开 HeartBeats 时空 Ping 必须放行：{pong:?}"
        );
        sess.close().await;
    }

    /// Round 23：`NewProxy.request_id` 在所有回执路径原样回显（客户端据此把
    /// 插件改名 / 空 proxy_name 的回执精确对回在途尝试）；超长 / 非法 ID 被
    /// 忽略以免撑爆回执帧。`fit_new_proxy_resp` 在省掉名字时尽量保留 ID，
    /// 装不下时先丢 ID、仍保持非空 error 的失败语义。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn round23_new_proxy_resp_echoes_request_id_and_fit_keeps_failure_semantics() {
        let cfg = test_cfg(None);
        let registry = test_registry(&cfg);
        let mut sess = spawn_admin_session(&cfg, &registry, "run-r23-req-id").await;
        let _c = wait_registered(&registry, "run-r23-req-id").await;
        let mut m = tcp_proxy("alice.rid", 0);
        m.request_id = "frpx-7".into();
        let resp = sess.proxy(m).await;
        assert_eq!(
            resp.request_id, "frpx-7",
            "成功 NewProxyResp 必须回显 request_id"
        );
        assert!(resp.error.is_empty(), "{resp:?}");

        let mut m2 = tcp_proxy("alice.rid2", 0);
        m2.request_id = "x".repeat(100);
        let resp2 = sess.proxy(m2).await;
        assert_eq!(resp2.request_id, "", "超长 request_id 应被忽略");
        assert!(resp2.error.is_empty(), "{resp2:?}");
        sess.close().await;

        let name = "x".repeat(100);
        let resp = NewProxyResp {
            proxy_name: name.clone(),
            request_id: "frpx-7".into(),
            error: "new proxy [x] error".into(),
            ..Default::default()
        };
        let name_only = serde_json::to_vec(&NewProxyResp {
            proxy_name: name,
            ..Default::default()
        })
        .unwrap()
        .len();
        let fitted = fit_new_proxy_resp(resp.clone(), name_only + 2);
        assert!(
            fitted.proxy_name.is_empty(),
            "名字放不下时应省掉 proxy_name"
        );
        assert_eq!(
            fitted.request_id, "frpx-7",
            "省掉名字后仍有空间，应保留 request_id 给客户端精确匹配"
        );
        assert!(!fitted.error.is_empty(), "失败回执的 error 必须非空");
        assert!(serde_json::to_vec(&fitted).unwrap().len() <= name_only + 2);

        let bare = serde_json::to_vec(&NewProxyResp {
            error: "x".into(),
            ..Default::default()
        })
        .unwrap()
        .len();
        let fitted = fit_new_proxy_resp(resp, bare);
        assert!(
            fitted.request_id.is_empty(),
            "连非空 error 都放不下时先丢可选的 request_id"
        );
        assert!(!fitted.error.is_empty(), "丢 ID 后仍必须保持失败语义");
        assert!(serde_json::to_vec(&fitted).unwrap().len() <= bare);
    }

    /// Round 24 F1：0.7.2–0.7.11 旧客户端不认识 `CAP_RESUME_TOKEN`，但会回传
    /// 旧服务端签发的令牌。服务端升级后该 session 已无待用令牌，不能因为
    /// `consume` 失败就让旧客户端永远续传不了：忽略陈旧令牌走旧式标识校验，
    /// 并补发一张新令牌让后续续传重新回到一次性令牌路径。
    #[tokio::test]
    async fn round24_legacy_stale_token_resumes_suspended_session_and_heals() {
        let cfg = test_cfg(None);
        let registry = test_registry(&cfg);
        let port = free_tcp_port();
        let session = ConnectionId::random();

        // 旧服务端留下的暂停会话：有代理和监听端口，但升级后没有待用令牌。
        let mut old = spawn_session(
            &cfg,
            &registry,
            "r24-legacy-stale-old",
            "alice",
            "cid-legacy-stale",
            legacy_nlink_state(session, true, None),
        )
        .await;
        let resp = old.proxy(tcp_proxy("alice.legacy-stale", port)).await;
        assert!(resp.error.is_empty(), "首连注册应成功：{}", resp.error);
        let old_client = wait_registered(&registry, "r24-legacy-stale-old").await;
        old.close().await;
        assert_eq!(registry.suspended_count(), 1);

        let stale = "r1.9999999999.00000000000000000000000000000000.00";
        let mut healed = spawn_session(
            &cfg,
            &registry,
            "r24-legacy-stale-healed",
            "alice",
            "cid-legacy-stale",
            legacy_nlink_state(session, true, Some(stale)),
        )
        .await;
        let frame = read_resume_resp(&mut healed.conn).await;
        assert!(
            resume_resp_ok(&frame),
            "该 session 无待用令牌时，旧客户端的陈旧令牌必须被忽略，旧式续传应成功"
        );
        assert_eq!(
            frame
                .tlvs
                .get(frpx_common::nlink::frame::TAG_SESSION)
                .expect("补发令牌的 ResumeResp 应回传实际 session id"),
            session.as_bytes(),
            "未发生冲突时 session id 必须保持不变"
        );
        let token = frame
            .tlvs
            .get_str(frpx_common::nlink::frame::TAG_RESUME_TOKEN)
            .expect("旧客户端出示过令牌，服务端必须补发一张新令牌")
            .to_string();
        let rt = registry.nlink();
        rt.resume_key
            .verify(
                &token,
                session,
                "alice",
                "cid-legacy-stale",
                std::time::SystemTime::now(),
            )
            .expect("补发的新令牌必须绑定原 session / 身份");
        assert!(
            rt.resume_tokens.has_pending(session),
            "补发的新令牌必须登记到待用表，下一次续传才能校验"
        );
        let healed_client = wait_registered(&registry, "r24-legacy-stale-healed").await;
        assert!(Arc::ptr_eq(&healed_client, &old_client), "应沿用原暂停会话");
        assert!(healed_client.has_proxy("alice.legacy-stale"));
        assert!(registry.reserved_ports().contains(&port));
        healed.close().await;
        assert_eq!(registry.suspended_count(), 1);

        // 下一轮带新令牌回来：回到一次性令牌校验，且继续滚动补发。
        let mut resumed = spawn_session(
            &cfg,
            &registry,
            "r24-legacy-stale-resumed",
            "alice",
            "cid-legacy-stale",
            legacy_nlink_state(session, true, Some(token.as_str())),
        )
        .await;
        let frame = read_resume_resp(&mut resumed.conn).await;
        assert!(resume_resp_ok(&frame), "补发的新令牌必须能成功续传");
        let rotated = frame
            .tlvs
            .get_str(frpx_common::nlink::frame::TAG_RESUME_TOKEN)
            .expect("旧客户端续传成功后也必须再拿到下一轮令牌")
            .to_string();
        assert_ne!(rotated, token, "每次续传都必须换发新令牌");
        let resumed_client = wait_registered(&registry, "r24-legacy-stale-resumed").await;
        assert!(Arc::ptr_eq(&resumed_client, &old_client));
        assert!(resumed_client.has_proxy("alice.legacy-stale"));
        registry.remove("r24-legacy-stale-resumed");
        resumed.close().await;
    }

    /// Round 24 F1：升级后没有暂停会话、只有陈旧令牌的旧客户端也应拿到一张
    /// 新令牌；下一次带着它回来必须能续传，而不是永远 `ok=0`。
    #[tokio::test]
    async fn round24_legacy_stale_token_without_pending_gets_fresh_token_and_recovers() {
        let cfg = test_cfg(None);
        let registry = test_registry(&cfg);
        let session = ConnectionId::random();
        let stale = "r1.9999999999.00000000000000000000000000000000.00";

        let mut first = spawn_session(
            &cfg,
            &registry,
            "r24-legacy-recover-first",
            "alice",
            "cid-legacy-recover",
            legacy_nlink_state(session, true, Some(stale)),
        )
        .await;
        let frame = read_resume_resp(&mut first.conn).await;
        assert!(
            !resume_resp_ok(&frame),
            "升级后没有暂停会话可复用，首次只能按新会话处理"
        );
        assert_eq!(
            frame
                .tlvs
                .get(frpx_common::nlink::frame::TAG_SESSION)
                .expect("补发令牌的 ResumeResp 应回传实际 session id"),
            session.as_bytes()
        );
        let token = frame
            .tlvs
            .get_str(frpx_common::nlink::frame::TAG_RESUME_TOKEN)
            .expect("旧客户端出示过陈旧令牌，必须收到可替换它的新令牌")
            .to_string();
        let first_client = wait_registered(&registry, "r24-legacy-recover-first").await;
        assert_eq!(
            first_client.nlink().map(|st| st.session),
            Some(session),
            "首次失败续传必须仍绑定原 session id（未被占用）"
        );
        first.close().await;
        assert_eq!(registry.suspended_count(), 1);

        let mut second = spawn_session(
            &cfg,
            &registry,
            "r24-legacy-recover-second",
            "alice",
            "cid-legacy-recover",
            legacy_nlink_state(session, true, Some(token.as_str())),
        )
        .await;
        let frame = read_resume_resp(&mut second.conn).await;
        assert!(
            resume_resp_ok(&frame),
            "拿到补发的新令牌后下一次续传必须成功"
        );
        let second_client = wait_registered(&registry, "r24-legacy-recover-second").await;
        assert!(
            Arc::ptr_eq(&second_client, &first_client),
            "补发令牌续传成功必须沿用同一 ClientState"
        );
        registry.remove("r24-legacy-recover-second");
        second.close().await;
    }

    /// Round 24 F2：`CAP_RESUME`-only 的续传登录复用 victim 在线 session id
    /// 时必须同样换发随机 id；否则它的 `suspend` 会占住 victim 的 id，让
    /// victim 随后断线时反被 reclaim，令牌续传失败。
    #[tokio::test]
    async fn round24_legacy_caps_reroll_occupied_session_and_preserve_victim_suspend() {
        let cfg = test_cfg(None);
        let registry = test_registry(&cfg);
        let port = free_tcp_port();
        let session = ConnectionId::random();

        let mut victim = spawn_session(
            &cfg,
            &registry,
            "r24-legacy-reroll-victim",
            "alice",
            "cid-legacy-reroll",
            nlink_state(session, true, None),
        )
        .await;
        let token = read_resume_token(&mut victim.conn).await;
        let resp = victim.proxy(tcp_proxy("alice.legacy-reroll", port)).await;
        assert!(resp.error.is_empty(), "victim 注册应成功：{}", resp.error);
        let victim_client = wait_registered(&registry, "r24-legacy-reroll-victim").await;

        // 攻击者只声明旧式 CAP_RESUME、不带令牌，复用 victim 的 session id。
        let mut attacker = spawn_session(
            &cfg,
            &registry,
            "r24-legacy-reroll-attacker",
            "alice",
            "cid-legacy-reroll",
            legacy_nlink_state(session, true, None),
        )
        .await;
        let frame = read_resume_resp(&mut attacker.conn).await;
        assert!(
            !resume_resp_ok(&frame),
            "有待用令牌时旧式无令牌尝试必须失败"
        );
        let rerolled_session = frame
            .tlvs
            .get(frpx_common::nlink::frame::TAG_SESSION)
            .expect("旧式登录发生 session id 冲突时也必须换发并回传新 id")
            .to_vec();
        assert_ne!(
            rerolled_session.as_slice(),
            session.as_bytes(),
            "victim 仍在线：CAP_RESUME-only 登录必须换发 session id"
        );
        let attacker_client = wait_registered(&registry, "r24-legacy-reroll-attacker").await;
        assert_ne!(
            attacker_client.nlink().unwrap().session,
            session,
            "攻击者的 ClientState 不能登记到 victim 的 session id 上"
        );
        assert_eq!(
            attacker_client.nlink().unwrap().session.as_bytes(),
            rerolled_session.as_slice()
        );
        assert!(!victim_client.is_stopped());
        assert_eq!(victim_client.nlink().unwrap().session, session);

        // 攻击者先断线：它挂在换发后的 id 上，不应占用 victim 的 id。
        attacker.close().await;
        assert_eq!(registry.suspended_count(), 1);

        // victim 再断线：应能正常进入暂停（而不是被后到会话顶掉）。
        victim.close().await;
        assert!(
            !victim_client.is_stopped(),
            "victim 的 suspend 不得因旧式攻击者复用 session id 而被 reclaim"
        );
        assert_eq!(
            registry.suspended_count(),
            2,
            "攻击者与 victim 应各自挂在换发后的 id / 原 id 下"
        );

        // victim 带有效令牌回来：仍应续传成功并拿回原代理。
        let mut resumed = spawn_session(
            &cfg,
            &registry,
            "r24-legacy-reroll-resumed",
            "alice",
            "cid-legacy-reroll",
            nlink_state(session, true, Some(token.as_str())),
        )
        .await;
        let frame = read_resume_resp(&mut resumed.conn).await;
        assert!(resume_resp_ok(&frame), "victim 带有效令牌必须续传成功");
        let resumed_client = wait_registered(&registry, "r24-legacy-reroll-resumed").await;
        assert!(Arc::ptr_eq(&resumed_client, &victim_client));
        assert!(resumed_client.has_proxy("alice.legacy-reroll"));
        assert!(registry.reserved_ports().contains(&port));
        registry.remove("r24-legacy-reroll-resumed");
        resumed.close().await;
    }

    /// Round 24 F2：未带 FLAG_RESUME 的 `CAP_RESUME`-only 首连登录同样不能
    /// 直接占用 victim 在线的 session id；不做换发时它稍后 suspend 一样会
    /// 顶掉 victim 的暂停会话。
    #[tokio::test]
    async fn round24_legacy_caps_fresh_login_rerolls_occupied_session() {
        let cfg = test_cfg(None);
        let registry = test_registry(&cfg);
        let session = ConnectionId::random();

        let mut victim = spawn_session(
            &cfg,
            &registry,
            "r24-legacy-fresh-victim",
            "alice",
            "cid-legacy-fresh",
            nlink_state(session, true, None),
        )
        .await;
        let token = read_resume_token(&mut victim.conn).await;
        let victim_client = wait_registered(&registry, "r24-legacy-fresh-victim").await;

        let mut attacker = spawn_session(
            &cfg,
            &registry,
            "r24-legacy-fresh-attacker",
            "alice",
            "cid-legacy-fresh",
            legacy_nlink_state(session, false, None),
        )
        .await;
        let frame = read_resume_resp(&mut attacker.conn).await;
        assert!(!resume_resp_ok(&frame), "首连预授的 ok 必须为 0");
        let rerolled = frame
            .tlvs
            .get(frpx_common::nlink::frame::TAG_SESSION)
            .expect("旧式首连遇到被占用的 session id 也必须回传新 id")
            .to_vec();
        assert_ne!(
            rerolled.as_slice(),
            session.as_bytes(),
            "victim 在线时旧式首连不得沿用其 session id"
        );
        let attacker_client = wait_registered(&registry, "r24-legacy-fresh-attacker").await;
        assert_ne!(attacker_client.nlink().unwrap().session, session);
        assert!(!victim_client.is_stopped());
        assert_eq!(victim_client.nlink().unwrap().session, session);

        attacker.close().await;
        assert_eq!(
            registry.suspended_count(),
            0,
            "未带 FLAG_RESUME 的首连会话断开后不进入暂停表"
        );
        victim.close().await;
        assert!(
            !victim_client.is_stopped(),
            "victim 的 suspend 不得被后登录的旧式会话顶掉"
        );
        assert_eq!(registry.suspended_count(), 1);

        let mut resumed = spawn_session(
            &cfg,
            &registry,
            "r24-legacy-fresh-resumed",
            "alice",
            "cid-legacy-fresh",
            nlink_state(session, true, Some(token.as_str())),
        )
        .await;
        let frame = read_resume_resp(&mut resumed.conn).await;
        assert!(resume_resp_ok(&frame), "victim 带令牌必须仍可续传");
        let resumed_client = wait_registered(&registry, "r24-legacy-fresh-resumed").await;
        assert!(Arc::ptr_eq(&resumed_client, &victim_client));
        registry.remove("r24-legacy-fresh-resumed");
        resumed.close().await;
    }

    /// Round 24 F1：旧客户端拿到补发的新令牌后也必须参与半程滚动刷新，
    /// 否则长会话超过令牌 TTL 就又会拿着一张过期令牌续传失败。
    /// 从未拿到令牌的旧客户端（generation 为 0）仍不应被凭空签发。
    #[tokio::test]
    async fn round24_legacy_token_holder_is_rolled_by_refresh() {
        let cfg = test_cfg(None);
        let registry = test_registry(&cfg);
        let rt = registry.nlink();
        let session = ConnectionId::random();
        let (client, _tx) = plain_client(
            &registry,
            "alice",
            "cid-legacy-refresh",
            "run-legacy-refresh",
        );
        let legacy = legacy_nlink_state(session, true, None);
        client.set_nlink(legacy.clone());
        let (server_io, client_io) = tokio::io::duplex(64 * 1024);
        let mut server = FrpConn::new(Box::pin(server_io), WireVersion::V1);
        let mut peer = FrpConn::new(Box::pin(client_io), WireVersion::V1);
        server.enable_nlink(legacy.clone());
        peer.enable_nlink(legacy);
        let mut last_issued = None;
        let mut issued_at = tokio::time::Instant::now() - Duration::from_secs(1801);

        // 没有签发过令牌的旧客户端：刷新入口必须直接跳过，不凭空造 token。
        refresh_resume_token_if_due(
            &mut server,
            &client,
            &registry,
            Some(session),
            "alice",
            "cid-legacy-refresh",
            &mut issued_at,
            &mut last_issued,
        )
        .await
        .expect("未签发过令牌的旧客户端刷新应直接跳过");
        assert!(
            timeout(Duration::from_millis(80), peer.recv_event())
                .await
                .is_err(),
            "从未拿到令牌的旧客户端不应收到滚动刷新的 ResumeResp"
        );

        // 模拟旧客户端出示过旧令牌后服务端已补发新令牌（generation 非 0）。
        let (first, generation) = crate::nlink::issue_resume_token(
            &rt,
            session,
            "alice",
            "cid-legacy-refresh",
            rt.resume_token_ttl_secs(),
        )
        .expect("resume 能力开启时应签发令牌");
        client.set_resume_token_generation(generation);
        last_issued = Some(first.clone());
        refresh_resume_token_if_due(
            &mut server,
            &client,
            &registry,
            Some(session),
            "alice",
            "cid-legacy-refresh",
            &mut issued_at,
            &mut last_issued,
        )
        .await
        .expect("旧令牌持有者到期也必须滚动刷新");
        let event = timeout(Duration::from_secs(2), peer.recv_event())
            .await
            .expect("等待旧客户端 ResumeResp 刷新帧超时")
            .expect("读取刷新帧失败");
        let frame = match event {
            ConnEvent::NLink(f) => f,
            _ => panic!("期望 NLink ResumeResp 刷新帧"),
        };
        assert_eq!(frame.kind, frpx_common::nlink::FrameKind::ResumeResp);
        let refreshed = frame
            .tlvs
            .get_str(frpx_common::nlink::frame::TAG_RESUME_TOKEN)
            .expect("旧令牌持有者的刷新帧必须带新令牌");
        assert_ne!(refreshed, first, "刷新必须换一张新令牌");
        assert!(
            !client.nlink_has(frpx_common::nlink::CAP_RESUME_TOKEN),
            "该用例必须确实是未协商 resume-token 的旧客户端"
        );
        assert!(
            client.resume_token_generation().unwrap_or(0) > generation,
            "刷新后会话上记的代次必须换代"
        );
    }

    // -------------------------------------------------------------------
    // Round 25：登录前 / 控制循环回复写超时
    // -------------------------------------------------------------------

    /// 读方向仍可用、写方向永远 Pending 的对端：模拟只发请求不读响应的慢 peer。
    struct StalledWrites<S> {
        inner: S,
    }

    impl<S> StalledWrites<S> {
        fn new(inner: S) -> Self {
            Self { inner }
        }
    }

    impl<S: AsyncRead + Unpin> AsyncRead for StalledWrites<S> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl<S: Unpin> AsyncWrite for StalledWrites<S> {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Pending
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Pending
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Pending
        }
    }

    /// 首连的 NLink `ResumeResp` 在 `registry.insert` 之前发送；对端只发 Login
    /// 不读后续响应时，写超时必须在登记前把 handler 结束，不能拿一条未登记会话
    /// 永久占住任务。
    #[tokio::test(start_paused = true)]
    async fn prelogin_nlink_reply_write_is_bounded_before_registration() {
        let cfg = test_cfg(None);
        let registry = test_registry(&cfg);
        let run_id = "run-prelogin-nlink-write-timeout";
        let (server_io, _client_io) = tokio::io::duplex(64 * 1024);
        let mut server = FrpConn::new(Box::pin(StalledWrites::new(server_io)), WireVersion::V1);
        server.enable_nlink(nlink_state(ConnectionId::random(), false, None));

        let started = tokio::time::Instant::now();
        let result = timeout(
            Duration::from_secs(20),
            handle_control(
                server,
                Login {
                    user: "alice".into(),
                    client_id: "cid-prelogin-write".into(),
                    ..Default::default()
                },
                run_id.to_string(),
                false,
                Default::default(),
                WireVersion::V1,
                "127.0.0.1:40000".parse().unwrap(),
                Role::unrestricted(),
                cfg.clone(),
                registry.clone(),
                None,
            ),
        )
        .await
        .expect("登录前 NLink 回复写超时必须及时结束控制任务");
        let err = result.expect_err("ResumeResp 写不出去时 handle_control 必须失败");
        assert!(err.to_string().contains("超时"), "应报告写超时：{err:#}");
        assert!(
            started.elapsed() >= CONN_WRITE_TIMEOUT,
            "必须等满 CONN_WRITE_TIMEOUT 才放弃：{:?}",
            started.elapsed()
        );
        assert!(
            registry.get(run_id).is_none(),
            "写超时发生在 registry.insert 之前，不能留下 ClientState"
        );
    }

    /// 控制循环里回 `Pong` 时对端不读：写超时后控制任务必须退出并返回错误，
    /// 不能永久停在 `write_all` 上（登录后 handler 也不能被慢 peer 钉住）。
    #[tokio::test(start_paused = true)]
    async fn pong_write_timeout_aborts_control_loop() {
        let cfg = test_cfg(None);
        let registry = test_registry(&cfg);
        let run_id = "run-pong-write-timeout";
        let (server_io, client_io) = tokio::io::duplex(64 * 1024);
        let server = FrpConn::new(Box::pin(StalledWrites::new(server_io)), WireVersion::V1);
        let mut client = FrpConn::new(Box::pin(client_io), WireVersion::V1);

        let task = tokio::spawn(handle_control(
            server,
            Login {
                user: "alice".into(),
                client_id: "cid-pong-write".into(),
                ..Default::default()
            },
            run_id.to_string(),
            false,
            Default::default(),
            WireVersion::V1,
            "127.0.0.1:40000".parse().unwrap(),
            Role::unrestricted(),
            cfg.clone(),
            registry.clone(),
            None,
        ));
        // 先确认控制会话已真正登记（此时客户端尚未发任何消息）。
        let _ = wait_registered(&registry, run_id).await;
        let started = tokio::time::Instant::now();
        client
            .send_msg(&FrpMessage::Ping(Default::default()))
            .await
            .expect("发送 Ping");

        let result = timeout(Duration::from_secs(20), task)
            .await
            .expect("Pong 写超时必须让控制任务及时退出")
            .expect("控制任务不应 panic");
        let err = result.expect_err("Pong 写不出去时控制循环必须返回错误");
        assert!(err.to_string().contains("超时"), "应报告写超时：{err:#}");
        assert!(
            started.elapsed() >= CONN_WRITE_TIMEOUT,
            "必须等满 CONN_WRITE_TIMEOUT 才放弃：{:?}",
            started.elapsed()
        );
        assert!(
            registry.get(run_id).is_none(),
            "控制任务退出后必须清理已登记会话（无 NLink 暂停）"
        );
    }

    /// Round 25 config-auth F2：`tcpMux = true`（默认）下显式正数
    /// `heartbeatTimeout` 必须生效 —— 官方 `heartbeatWorker` 不按 `tcpMux`
    /// 开关门（`server/control.go:647-660`）。客户端不发 `Ping` 时控制循环要在
    /// 超时后退出；`NewProxy` 等普通消息不能刷新 `lastPing`（官方只在
    /// `handlePing` 里更新，`:799`）。
    #[tokio::test(start_paused = true)]
    async fn round25_tcp_mux_true_explicit_heartbeat_timeout_closes_idle_session() {
        let mut raw = (*test_cfg(None)).clone();
        raw.tcp_mux = true;
        raw.heartbeat_timeout = 2;
        let cfg = Arc::new(raw);
        let registry = test_registry(&cfg);
        let run_id = "run-heartbeat-timeout-mux";
        let mut sess = spawn_session(
            &cfg,
            &registry,
            run_id,
            "alice",
            "cid-heartbeat-timeout-mux",
            nlink_state(ConnectionId::random(), false, None),
        )
        .await;
        let _client = wait_registered(&registry, run_id).await;

        // 1s 后发一条非 Ping 消息：它不能给心跳续命。
        tokio::time::advance(Duration::from_secs(1)).await;
        let port = free_tcp_port();
        let resp = sess.proxy(tcp_proxy("alice.hb-timeout", port)).await;
        assert!(resp.error.is_empty(), "NewProxy 应成功：{}", resp.error);

        // timeout = 2：1s tick 在 elapsed == 2s 时还不算超时（官方用 `>`），
        // 3s 时 elapsed > 2s 必须断开。
        let result = timeout(Duration::from_secs(5), sess.task)
            .await
            .expect("tcpMux=true 下显式 heartbeatTimeout 必须让空闲控制连接超时退出")
            .expect("控制任务不应 panic");
        assert!(
            result.is_ok(),
            "心跳超时应走正常断开（允许 NLink 续传）：{result:?}"
        );
        assert!(
            registry.get(run_id).is_none(),
            "未协商续传的会话超时后应从 registry 清理"
        );
    }

    /// Round 25 config-auth F2：`tcpMux = true` 的缺省 `heartbeatTimeout`
    /// 是 `-1`（官方 `Complete()`），控制循环不判超时；旧实现缺省 90。
    #[tokio::test(start_paused = true)]
    async fn round25_tcp_mux_true_default_heartbeat_timeout_is_disabled() {
        let cfg = test_cfg(None);
        assert!(cfg.tcp_mux);
        assert_eq!(cfg.heartbeat_timeout, -1);
        let registry = test_registry(&cfg);
        let run_id = "run-heartbeat-default-mux";
        let mut sess = spawn_session(
            &cfg,
            &registry,
            run_id,
            "alice",
            "cid-heartbeat-default-mux",
            nlink_state(ConnectionId::random(), false, None),
        )
        .await;
        let _client = wait_registered(&registry, run_id).await;

        // 超过旧的 90s 缺省仍应存活：缺省是 -1（关闭），不是 90。
        tokio::time::advance(Duration::from_secs(120)).await;
        let pong = sess.ping().await;
        assert!(
            pong.error.is_empty(),
            "缺省关闭超时后 Ping 应正常：{pong:?}"
        );
        assert!(!sess.task.is_finished(), "缺省 -1 不应因心跳超时退出");

        registry.remove(run_id);
        sess.close().await;
    }

    /// Round 25 config-auth F2：`Ping` 通过插件 / 凭证校验后才刷新 `lastPing`，
    /// 1s 定时器按 `heartbeatTimeout` 判定（不再等 5s `hb_ticker`）；心跳间隔
    /// 小于超时的会话不能被误杀。
    #[tokio::test(start_paused = true)]
    async fn round25_heartbeat_ping_refreshes_last_ping_on_tcp_mux() {
        let mut raw = (*test_cfg(None)).clone();
        raw.tcp_mux = true;
        raw.heartbeat_timeout = 2;
        let cfg = Arc::new(raw);
        let registry = test_registry(&cfg);
        let run_id = "run-heartbeat-ping-refresh";
        let mut sess = spawn_session(
            &cfg,
            &registry,
            run_id,
            "alice",
            "cid-heartbeat-ping-refresh",
            nlink_state(ConnectionId::random(), false, None),
        )
        .await;
        let _client = wait_registered(&registry, run_id).await;

        // t=1s 发 Ping，lastPing 刷新到 1s。
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(sess.ping().await.error.is_empty(), "第一次 Ping 应成功");

        // t=3s：距 lastPing 恰好 2s（官方 `>`），不应被判超时。
        tokio::time::advance(Duration::from_secs(2)).await;
        tokio::task::yield_now().await;
        assert!(
            !sess.task.is_finished(),
            "Ping 后恰好到阈值（elapsed == timeout）不应退出"
        );
        assert!(sess.ping().await.error.is_empty(), "第二次 Ping 应成功");

        // 第二次 Ping 在 t=3s 刷新；t=6s 时 elapsed 3s > 2s ⇒ 超时退出。
        tokio::time::advance(Duration::from_secs(3)).await;
        let result = timeout(Duration::from_secs(5), sess.task)
            .await
            .expect("Ping 停止后应在 1s 定时器上按 heartbeatTimeout 超时退出")
            .expect("控制任务不应 panic");
        assert!(result.is_ok(), "心跳超时应走正常断开：{result:?}");
        assert!(
            registry.get(run_id).is_none(),
            "超时的非续传会话应从 registry 清理"
        );
    }

    /// `max_clients` 满员的 `NewProxyResp` 是登记前的错误回复；写端卡死时
    /// 同样必须按 `CONN_WRITE_TIMEOUT` 结束，不能把 `handle_control` 无限挂住。
    #[tokio::test(start_paused = true)]
    async fn max_clients_rejection_write_is_bounded_before_registration() {
        let cfg = test_cfg(None);
        let registry = Arc::new(Registry::new(crate::registry::ServerLimits {
            max_clients: 1,
            ..Default::default()
        }));
        registry.set_nlink(Arc::new(crate::nlink::NLinkRuntime::from_config(
            &cfg,
            "round6-test-secret",
        )));

        let (tx, _rx) = mpsc::unbounded_channel();
        let (conn_limit, backlog_limit, proxy_limit) = registry.limits().per_client();
        let occupant = Arc::new(ClientState::new(
            "run-occupant".into(),
            "cid-occupant".into(),
            "alice".into(),
            tx,
            Duration::from_secs(60),
            Duration::from_secs(10),
            Default::default(),
            false,
            WireVersion::V1,
            conn_limit,
            backlog_limit,
            0,
            proxy_limit,
            "127.0.0.1".parse().unwrap(),
        ));
        // 必须把 `Registry::insert` 返回的名额守卫留到作用域结束：立刻 drop
        // 会归还 `max_clients` 名额，后面的登录就不会再走满员拒绝路径。
        let _occupant_slot = registry.insert(occupant);
        assert!(_occupant_slot.is_some(), "先占满唯一的 max_clients 名额");

        let run_id = "run-over-max-clients-write-timeout";
        let (server_io, _client_io) = tokio::io::duplex(64 * 1024);
        let server = FrpConn::new(Box::pin(StalledWrites::new(server_io)), WireVersion::V1);
        let started = tokio::time::Instant::now();
        let result = timeout(
            Duration::from_secs(20),
            handle_control(
                server,
                Login {
                    user: "alice".into(),
                    client_id: "cid-over-limit".into(),
                    ..Default::default()
                },
                run_id.to_string(),
                false,
                Default::default(),
                WireVersion::V1,
                "127.0.0.1:40001".parse().unwrap(),
                Role::unrestricted(),
                cfg.clone(),
                registry.clone(),
                None,
            ),
        )
        .await
        .expect("max_clients 拒绝帧写超时必须及时结束控制任务");
        let err = result.expect_err("超过 max_clients 的登录必须被拒");
        assert!(
            err.to_string().contains("客户端数量达到上限"),
            "应保留 max_clients 拒绝原因：{err:#}"
        );
        assert!(
            started.elapsed() >= CONN_WRITE_TIMEOUT,
            "必须等满 CONN_WRITE_TIMEOUT 才放弃：{:?}",
            started.elapsed()
        );
        assert!(registry.get(run_id).is_none(), "被拒会话不能登记");
        registry.remove("run-occupant");
    }
}
