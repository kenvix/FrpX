//! visitor 准入与工作连接认证 / 配对。
//!
//! 职责：`admit_user` 的用户连接配额与排队、`handle_work` 的工作连接身份
//! 校验（NLink 令牌 / 插件 / 凭证 / 同源 IP / 线协议）与配对、
//! `handle_visitor` 的 stcp / xtcp / sudp 准入，以及 `reject` / `reject_with`
//! 的脱敏拒绝响应。
//!
//! 锁顺序契约：registry → client state → pool。工作连接只从 `Registry` 取
//! `ClientState` 快照后操作其内部锁；`admit_user` 先读 `Registry` 指标与上限，
//! 再进 `ClientState` 队列。`reject_with` 只读指标原子量并写连接，不加锁。
//!
//! 不变量：`conns_total` 只在准入成功时 +1；`conns_active` 只由 `bridge`
//! 的 `ConnGuard` 在配对成功那一刻 +1；`visitor_rejected` 每条拒绝 +1。

use std::{
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{anyhow, Context, Result};
use frpx_common::{
    config::ServerConfig,
    frp::{
        conn::{FrpConn, CONN_WRITE_TIMEOUT},
        msg::{FrpMessage, Login, NewVisitorConn, NewVisitorConnResp, NewWorkConn, StartWorkConn},
        stream::PrefixedStream,
    },
};
use tracing::{debug, info, warn};

use crate::{
    pool::{ClientState, ConnSlot, PendingUser, Submit, WorkItem},
    registry::Registry,
};

use super::bridge::{spawn_bridge, spawn_sudp_bridge, NewUserConnCtx};

/// 把一条用户连接交给客户端：先过配额，再排队配对。
///
/// 三条验收规则：
/// 1. **没有转发配额**（命中全局或单客户端上限）——立刻关连接，不留尾巴；
/// 2. **队列已满**——同样立刻关，别让它无限堆积；
/// 3. 成功入队——记得向控制连接索要一条新的工作连接。
pub fn admit_user(user: PendingUser, client: &Arc<ClientState>, registry: &Arc<Registry>) {
    if user.slot.is_none() {
        registry.metrics().conns_rejected.inc();
        warn!(
            proxy = %user.proxy,
            "转发连接数已达上限（全局 {} / 客户端 {}），拒绝本次连接",
            registry.limits().max_total_conns,
            registry.limits().max_conns_per_client
        );
        return;
    }
    registry.metrics().conns_total.inc();
    // `conns_active.inc()` **不在这里**。
    //
    // 原先 `admit_user` 与 `handle_work` 各 inc 一次，而 `finish_conn` 只 dec 一次
    // ⇒ "用户先到、工作连接后到"这条路径 **+2 / -1**，每来一条连接就虚高 1。
    // 现在把 +1 收敛到配对成功的**唯一那一刻**（`bridge` 里的 `ConnGuard`）。
    match client.submit_user(user) {
        Submit::Paired(pair) => {
            let p = *pair;
            spawn_bridge(p.user, p.work, registry.clone())
        }
        Submit::Queued => client.request_work_conn(),
        Submit::Full(_u) => {
            registry.metrics().conns_rejected.inc();
            warn!(proxy = %_u.proxy, "待配对队列已满，拒绝本次连接");
        }
    }
}

// ---------------------------------------------------------------------------
// 工作连接
// ---------------------------------------------------------------------------

pub(super) async fn handle_work(
    conn: FrpConn,
    msg: NewWorkConn,
    sec: &crate::guard::SecurityContext,
    registry: Arc<Registry>,
    peer: SocketAddr,
    cfg: &ServerConfig,
) -> Result<()> {
    // 拒绝一条工作连接时，除了记日志 / 审计，还要**给对端回一条
    // `StartWorkConn{error}` 再关**（官方 `server/service.go:611-626` 同款）：
    // 只 drop 的话对端只看到裸 EOF，无法区分"凭证错了 / run_id 过期了 /
    // 插件拒了"，官方 frpc 只能打一句笼统的"握手前断开"。
    //
    // 正文按 `detailedErrorsToClient` 脱敏：默认 true 回完整原因；
    // false 时只回官方那句摘要 `invalid NewWorkConn`，细节留在服务端日志。
    let mut slot = Some(conn);
    match handle_work_inner(&mut slot, msg, sec, registry, peer).await {
        Ok(()) => Ok(()),
        Err(e) => {
            if let Some(mut conn) = slot {
                send_start_work_conn_error(&mut conn, cfg.detailed_errors_to_client, &e).await;
            }
            Err(e)
        }
    }
}

/// `StartWorkConn.error` 的脱敏摘要（对齐官方
/// `util.GenerateResponseErrorString("invalid NewWorkConn", err, detailed)`）。
const WORK_CONN_ERROR_SUMMARY: &str = "invalid NewWorkConn";
/// 回送错误帧的写超时：对端不读时不能把任务永久挂住。
const START_WORK_CONN_ERROR_TIMEOUT: Duration = Duration::from_secs(5);

/// 在关闭前把 `StartWorkConn{error}` 回给对端；失败只记 debug，不覆盖原错误。
async fn send_start_work_conn_error(conn: &mut FrpConn, detailed: bool, err: &anyhow::Error) {
    let detail = format!("{err:#}");
    let shown = if detailed {
        detail
    } else {
        WORK_CONN_ERROR_SUMMARY.to_string()
    };
    let frame = FrpMessage::StartWorkConn(StartWorkConn {
        error: shown,
        ..Default::default()
    });
    match tokio::time::timeout(START_WORK_CONN_ERROR_TIMEOUT, conn.send_msg(&frame)).await {
        Ok(Ok(())) => {
            // 必须优雅关闭：直接 drop 可能变成 RST，对端读不到刚写的 error。
            let _ = tokio::time::timeout(START_WORK_CONN_ERROR_TIMEOUT, conn.shutdown()).await;
        }
        Ok(Err(e)) => debug!(error = %e, "回送 StartWorkConn 错误帧失败"),
        Err(_) => debug!("回送 StartWorkConn 错误帧超时"),
    }
}

/// [`handle_work`] 的本体：`conn` 放进 `Option` 是因为成功时要把它交给
/// `WorkItem`（取走），失败时要留给外层回 `StartWorkConn{error}`。
async fn handle_work_inner(
    conn: &mut Option<FrpConn>,
    mut msg: NewWorkConn,
    sec: &crate::guard::SecurityContext,
    registry: Arc<Registry>,
    peer: SocketAddr,
) -> Result<()> {
    let mut client = registry
        .get(&msg.run_id)
        .ok_or_else(|| anyhow!("找不到 run_id={} 对应的客户端", msg.run_id))?;

    // ---- NLink 零信任身份 ----
    //
    // 会话协商了 `identity` 才要求令牌。令牌绑定 `run_id + user + 过期时间`，
    // 由服务端 HMAC 签发 —— 比"源 IP 相同"强得多：拿到 run_id 也伪造不出来，
    // 而且过期就作废。官方 frpc 不会协商这个能力，所以永远走不到这里。
    if client.nlink_has(frpx_common::nlink::CAP_IDENTITY) {
        let rt = registry.nlink();
        // `nlink` feature 关掉时 NewWorkConn 没有同名字段，只提供 `nlink()`
        // 只读访问器（恒为 None）；两种配置下都要能编译。
        #[cfg(feature = "nlink")]
        let token = msg.nlink.clone().unwrap_or_default();
        #[cfg(not(feature = "nlink"))]
        let token = msg.nlink().unwrap_or_default().to_string();
        if let Err(e) = rt.identity.verify(
            &token,
            &msg.run_id,
            &client.user,
            std::time::SystemTime::now(),
        ) {
            tracing::debug!(run_id = %msg.run_id, user = %client.user, "身份令牌校验失败：{e:#}");
            registry.audit().record(
                crate::audit::AuditEvent::new(crate::audit::kind::LOGIN_DENIED, false)
                    .client(msg.run_id.clone())
                    .ip(peer.ip().to_string())
                    .detail(format!("工作连接身份令牌校验失败：{e:#}")),
            );
            anyhow::bail!("工作连接身份令牌校验失败：{e:#}");
        }
    }

    // 官方 `[[httpPlugins]]`：NewWorkConn。插件在凭证校验之前执行，
    // 可以拒绝（例如池被盗用）或改写 run_id / privilege_key。
    if !registry.plugins().is_empty() {
        let plugins = registry.plugins();
        let user = frpx_common::plugin::user_info(
            &Login {
                user: client.user.clone(),
                metas: client.login_metas(),
                ..Default::default()
            },
            &client.run_id(),
        );
        let content = frpx_common::plugin::content_with_user(&msg, user)?;
        let new_content = plugins
            .handle_mutable(frpx_common::plugin::OP_NEW_WORK_CONN, content)
            .await
            .map_err(|e| anyhow!("HTTP 插件拒绝工作连接：{e}"))?;
        msg = serde_json::from_value(new_content).context("插件返回的 NewWorkConn 内容无法解析")?;
        client = registry
            .get(&msg.run_id)
            .ok_or_else(|| anyhow!("插件改写后的 run_id={} 不存在", msg.run_id))?;
    }

    // 工作连接必须绑定到**发起它的那个客户端**。
    //
    // 历史教训（A-1）：这里原先被 `auth_method() == Oidc` 门住 ⇒ token 模式下
    // `msg.privilege_key` / `msg.timestamp` 从头到尾没人读，`run_id` 成了唯一
    // 门槛（v1 的 `LoginResp` 明文下发 `run_id`，拿到它就能往受害者空闲池灌
    // 连接 ⇒ 完整 MITM）。
    //
    // 官方两种认证方式的 `VerifyNewWorkConn` 都以 `additionalScopes` 含
    // `NewWorkConns` 为开关（`pkg/auth/token.go` / `pkg/auth/oidc.go`）：
    //   * token：`auth_key(token, ts)` 必须等于 `privilege_key`；
    //   * OIDC：验签通过，且 `sub` 与本会话登录时一致。
    // 开启该 scope 后**每条**工作连接都必须带有效证明 —— 空凭证也要比
    // `auth_key(token, ts)`，官方同样会判不等，没有"同源 IP"回退。
    //
    // 默认 scope 为空（官方 frpc 只在开启 scope 时才填凭证）：
    //
    // | 凭证 | 处理 |
    // |---|---|
    // | **非空** | 必须验证通过（FrpX 客户端恒带；OIDC 下带的是原始 JWT） |
    // | **为空**且会话声明 `workConnCred` | 拒绝（FrpX ≥ 0.5.5 恒声明） |
    // | **为空**且未声明（官方 frpc） | 要求工作连接与控制连接**同源 IP** |
    //
    // 为什么默认不能一刀切要求凭证：官方 `SetNewWorkConn` 在未配
    // `NewWorkConns` 时直接 `return nil`、保持空凭证（实测一刀切会打断官方
    // frpc 的 tcp 代理）。`workConnCred` 是**受害者自己**登录时声明的能力位，
    // 攻击者改不了；官方客户端则退回同源 IP。
    //
    // Round 23（config-auth F1 / server-control F1）：
    //   * token 模式此前把 `additionalScopes` 当"仅 OIDC 的选项"，
    //     `HeartBeats` / `NewWorkConns` 静默失效；现在 scope 判定与 auth
    //     method 无关（`ServerAuthConfig::check_heartbeats` / `check_new_work_conns`），
    //     token 的证明比 `auth_key(token, ts)` 并校验时间戳新鲜性。
    //   * OIDC 分支此前只在 `NewWorkConns` 开启时才验：默认配置下非空伪造
    //     凭证、空凭证的源 IP、`work_conn_cred` 声明全被跳过。现在 OIDC 与
    //     token 共用同一套判据（非空必验；空凭证依次看能力位和同源 IP）。
    let nwc_required = sec.auth_cfg.check_new_work_conns();
    // token 为空且未开 NewWorkConns：登录阶段本就不校验凭证（"空 token =
    // 不做认证"）。保持旧语义 —— 带不带凭证都只查同源 IP，避免误拒
    // "服务端关闭认证、客户端仍配了 token" 的部署。
    let legacy_token_no_secret = sec.auth_method() == frpx_common::security::AuthMethod::Token
        && sec.auth().secret().is_empty();

    if nwc_required || (!msg.privilege_key.is_empty() && !legacy_token_no_secret) {
        // 开启 scope（必须证明，空凭证也验）或带了凭证（FrpX 客户端恒带）⇒
        // 必须验证通过。
        if let Err(e) =
            sec.verify_followup(&msg.privilege_key, msg.timestamp, "新工作连接", &msg.run_id)
        {
            registry.audit().record(
                crate::audit::AuditEvent::new(crate::audit::kind::LOGIN_DENIED, false)
                    .client(msg.run_id.clone())
                    .ip(peer.ip().to_string())
                    .detail(format!("工作连接凭证复核失败：{e:#}")),
            );
            anyhow::bail!("工作连接凭证复核失败：{e:#}");
        }
    } else if msg.privilege_key.is_empty() && client.caps().work_conn_cred {
        // 这条会话**自己声明过**"我的工作连接带凭证"（FrpX ≥ 0.5.5 恒声明，
        // 见 `client/src/main.rs`）。那它就必须带，且必须正确 —— **空凭证也拒**。
        //
        // 这是最有说服力的判据：`work_conn_cred` 是**受害者自己**在登录时
        // 声明的，攻击者改不了它。所以"拿 run_id 冒充"这条路在这里彻底断了，
        // 不必依赖源 IP（同 NAT 后的攻击者也拦得住）。
        registry.audit().record(
            crate::audit::AuditEvent::new(crate::audit::kind::LOGIN_DENIED, false)
                .client(msg.run_id.clone())
                .ip(peer.ip().to_string())
                .detail("会话声明了 workConnCred 能力，但工作连接未携带凭证".to_string()),
        );
        anyhow::bail!("该会话声明了工作连接凭证能力，但本次工作连接未携带凭证");
    } else if peer.ip() != client.peer_ip() {
        // 没声明这个能力（官方 frpc、或老版 FrpX）：官方默认**不带凭证**，
        // 所以不能拦。退而求其次 —— 要求同源 IP。
        //
        // **把"可能是误拒"说清楚**。
        //
        // 这条判据在**混合传输**下可能误伤合法用户：控制连接走 TCP、
        // 工作连接走 QUIC（`protocol = "quic"`）时，两条连接的出口 IP
        // 可能不同 —— 多宿主机、多网卡、或 NAT 池有多个公网 IP 时都会发生。
        // 而官方 frpc 不带凭证，所以它**必然**走这条分支。
        //
        // 现状下用户的症状是：**控制连接登录成功、但每条用户连接都失败**，
        // 日志里只有一句"来源与登录来源不一致" —— 完全指不到"是网络路径不同"。
        //
        // 为什么**不**放宽判据（如实说明）：
        // 放宽就等于让"拿 run_id 冒充"重新变得容易（那正是 A-1 要堵的）。
        //   在"可用性"和"防冒充"之间，这里选择**保住防线**，
        //   但把诊断信息补足，让人能一眼看出自己踩的是哪种情况。
        // 提示语之所以**不**按"哪种传输"分支：`handle_work` 里拿不到
        //   服务端配置（它只收 registry / peer / conn），而为了写一句提示
        //   去把 `Arc<ServerConfig>` 一路传进来，代价大于收益。
        //   两种情况合并成一条，信息量一样够用。
        let hint = "（常见原因：多网卡 / NAT 池有多个出口 IP / 中间有代理，\
                    或控制连接与工作连接走了不同传输（TCP vs QUIC/KCP）\
                    导致出口 IP 不同；\
                    升级到 FrpX ≥0.5.5 客户端可改用凭证校验，不再依赖源 IP）";
        registry.audit().record(
            crate::audit::AuditEvent::new(crate::audit::kind::LOGIN_DENIED, false)
                .client(msg.run_id.clone())
                .ip(peer.ip().to_string())
                .detail(format!(
                    "工作连接源 IP {} 与控制连接 {} 不一致（无凭证时必须同源）",
                    peer.ip(),
                    client.peer_ip()
                )),
        );
        warn!(
            run_id = %msg.run_id,
            work_ip = %peer.ip(),
            control_ip = %client.peer_ip(),
            "工作连接与控制连接来源 IP 不一致，已拒绝 —— 若你确认是同一台机器，\
             多半是两条连接走了不同网络路径"
        );
        anyhow::bail!(
            "工作连接来源与登录来源不一致（{} vs {}）—— 无凭证时必须同源。{hint}",
            peer.ip(),
            client.peer_ip()
        );
    } else {
        // **放行分支也必须审计**。
        //
        // 原先这条"无凭证 + 同源 IP ⇒ 放行"的路径**零审计** ——
        // 上面三条拒绝路径全都记了审计事件，唯独**真正放行**的这条什么都没记。
        //
        // 为什么这条特别值得记：它正是 A-1（工作连接凭证）修复的**兼容回退**
        // 分支，也是**最弱**的一条认证路径 —— 只靠源 IP 判断。
        // 攻击者若与受害者在同一出口 IP（同 NAT、同办公网、云上同 VPC），
        // 这里就是唯一还能拦住他的地方，而它**原本在日志里完全不可见**。
        //
        // ⇒ 事后审计时，"哪些工作连接是靠最弱判据放行的"必须是可回答的。
        //   记成 `detail` 而不是独立事件类型，是为了不改变既有事件 schema
        //   （避免下游解析器被新类型打乱）。
        let detail = if msg.privilege_key.is_empty() {
            format!(
                "工作连接以无凭证 + 同源 IP 放行（客户端未声明 workConnCred 能力，\
                 判据仅源 IP={}）；若要收紧请升级客户端到 ≥0.5.5",
                peer.ip()
            )
        } else {
            format!(
                "工作连接在空 token（认证未开启）模式下以同源 IP={} 放行；\
                 凭证未校验",
                peer.ip()
            )
        };
        registry.audit().record(
            crate::audit::AuditEvent::new(crate::audit::kind::LOGIN, true)
                .client(msg.run_id.clone())
                .user(client.user.clone())
                .ip(peer.ip().to_string())
                .target(msg.run_id.clone())
                .detail(detail),
        );
    }
    // 工作连接必须与控制连接用同一套线协议 —— 与官方 frps 的
    // `work connection wire protocol mismatch` 检查对齐。
    // 对不上的话后面收发消息会直接解析失败，报错信息离原因很远，所以先挡下来。
    let work_wire_version = conn.as_ref().expect("工作连接已被取走").version();
    if work_wire_version != client.wire_version() {
        anyhow::bail!(
            "run_id={} 的工作连接线协议是 {}，控制连接是 {}",
            msg.run_id,
            work_wire_version,
            client.wire_version()
        );
    }
    // 工作连接继承控制连接协商出的 UDP 能力：二进制 codec 与 v1 `udp_large`
    // 大报文上限（66,060）。官方 v1 客户端不回显 udp_large ⇒ 仍是 10,240。
    {
        let work_conn = conn.as_mut().expect("工作连接已被取走");
        work_conn.set_udp_codec(client.udp_codec_is_binary());
        work_conn.set_udp_large(client.caps().udp_large);
    }
    let work = WorkItem::new(conn.take().expect("工作连接已被取走"));
    match client.submit_work(work) {
        Some(p) => {
            debug!(proxy = %p.user.proxy, "工作连接与排队用户配对");
            // 这里**不再** inc —— 计数收敛到 `bridge` 的
            //   `ConnGuard`（配对成功那一刻 +1，作用域结束 -1）。
            //   原先这里与 `admit_user` 各加一次，于是 +2/-1 虚高。
            spawn_bridge(p.user, p.work, registry.clone());
        }
        None => debug!(client = %client.client_id, "工作连接进入空闲池"),
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// visitor 连接（stcp / xtcp 的接入方）
// ---------------------------------------------------------------------------

/// 回一条错误响应并结束（官方 frpc 会把 error 原样打到日志上）。
pub(super) async fn reject(
    conn: &mut FrpConn,
    proxy_name: &str,
    err: String,
    registry: &Registry,
) -> Result<()> {
    reject_with(conn, proxy_name, err, registry, None).await
}

/// 同上，但把"回给对端的文案"与"日志里的详情"分开。
///
/// visitor 这条路径原来**完全没走** `detailed_errors_to_client`
/// 开关，把内部细节原样回给了**尚未通过任何认证**的来访者，包括：
///
/// * 代理名是否存在（可用来枚举 stcp 隧道名）；
/// * `allow_users` 里的真实用户名（`visitor connection of [x] user [alice] not allowed`）；
/// * `run_id` 是否在线。
///
/// 现在：`client_msg = None` 时按开关脱敏成短句，详情只留在服务端日志/审计里。
pub(super) async fn reject_with(
    conn: &mut FrpConn,
    proxy_name: &str,
    err: String,
    registry: &Registry,
    client_msg: Option<String>,
) -> Result<()> {
    registry.metrics().visitor_rejected.inc();
    // 日志始终保留完整详情（排障需要），但对端只看到脱敏后的文案
    let shown = shorten_visitor_error_name(client_msg.unwrap_or_else(|| err.clone()), proxy_name);
    // Round 21 验证低危：回包必须装进当前线协议上限（v2 65,534；v1 默认
    // 10,240 / `udp_large` 66,060）。旧实现把超限帧直接交给 `send_msg`，又用
    // `let _ =` 静默丢掉错误后 shutdown —— visitor 只看到握手前断开，拿不到
    // 拒绝原因。现在先按上限收缩（保留完整 error，必要时截短 name）。
    let resp = fit_visitor_conn_resp(
        NewVisitorConnResp {
            proxy_name: proxy_name.to_string(),
            error: shown,
        },
        visitor_resp_body_limit(conn),
    );
    // 拒绝回包必须先发出去再优雅关闭；两者都不能被不读响应的对端无限挂住。
    // Round 25：与官方 v0.72.1 的 `connWriteTimeout` 对齐，整次发送 + flush
    // 受 CONN_WRITE_TIMEOUT 约束。发送已超时就不必再等 shutdown（那条连接
    // 可能已经半帧 / 写端卡死）。
    match conn
        .send_msg_with_timeout(&FrpMessage::NewVisitorConnResp(resp), CONN_WRITE_TIMEOUT)
        .await
    {
        Ok(()) => {
            // 必须优雅关闭：直接 drop 会变成 RST，对端读不到 error，只会看到
            // connection reset。shutdown 的 flush / shutdown 同样套总时限。
            if let Err(e) = conn.shutdown_with_timeout(CONN_WRITE_TIMEOUT).await {
                debug!(error = %e, "回送 NewVisitorConnResp 后关闭连接失败");
            }
        }
        // 不覆盖原拒绝错误；但要留痕，别再"静默"丢掉。
        Err(e) => warn!(error = %e, "回送 NewVisitorConnResp 拒绝帧失败"),
    }
    anyhow::bail!("visitor 接入被拒绝：{err}");
}

/// 回给 visitor 的拒绝文案里，长代理名只保留可辨识的短前缀。
///
/// `NewVisitorConnResp` 已经带着完整 `proxy_name`；`allow_users` 拒绝的
/// detailed 文案还会把名字再写进 `error`。60 KB 的名字重复一次就会把回包
/// 撑到 ~120 KB，超过 v2 帧上限（65,536）与 v1 `udp_large`（66,060）。
///
/// 短名逐字不变，因此普通长度代理的拒绝文案与旧版完全一致。
fn shorten_visitor_error_name(shown: String, proxy_name: &str) -> String {
    let short = frpx_common::security::error_display_name(proxy_name);
    if short == proxy_name {
        shown
    } else {
        shown.replace(proxy_name, &short)
    }
}

/// 当前 visitor 连接上 `NewVisitorConnResp` 的 JSON 消息体上限。
///
/// v2 帧载荷 = 2 字节消息号 + JSON，上限 `MAX_FRAME_PAYLOAD`（65,536）；
/// v1 的消息体上限由控制会话协商决定（默认 10,240，`udp_large` 66,060）。
fn visitor_resp_body_limit(conn: &FrpConn) -> usize {
    match conn.version() {
        frpx_common::frp::WireVersion::V2 => frpx_common::frp::wire::MAX_FRAME_PAYLOAD - 2,
        frpx_common::frp::WireVersion::V1 => conn.v1_max_msg_len().max(0) as usize,
    }
}

fn visitor_resp_fits(resp: &NewVisitorConnResp, limit: usize) -> bool {
    serde_json::to_vec(resp).is_ok_and(|body| body.len() <= limit)
}

/// 在其余字段不变的前提下，`value` 能放进 `probe` 指定字段的最长前缀
/// （只在 UTF-8 字符边界上切）；`None` 表示该字段为空时整条消息都已超限。
fn longest_prefix_fitting_visitor_resp(
    mut probe: NewVisitorConnResp,
    value: &str,
    set: impl Fn(&mut NewVisitorConnResp, &str),
    limit: usize,
) -> Option<usize> {
    set(&mut probe, "");
    if !visitor_resp_fits(&probe, limit) {
        return None;
    }
    // 只在字符边界上二分，避免把多字节 UTF-8 截成非法字节。
    let mut bounds: Vec<usize> = value.char_indices().map(|(i, _)| i).collect();
    bounds.push(value.len());
    let (mut lo, mut hi) = (0usize, bounds.len() - 1);
    let mut best = Some(0);
    while lo <= hi {
        let mid = lo + (hi - lo) / 2;
        set(&mut probe, &value[..bounds[mid]]);
        if visitor_resp_fits(&probe, limit) {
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

/// 把 `NewVisitorConnResp` 收缩进当前 visitor 连接的帧上限。
///
/// 与 `NewProxyResp` 不同，visitor 客户端只凭 `error` 非空判定拒绝，
/// `proxy_name` 只是回显、不参与匹配。收缩顺序因此是：
///
/// 1. 保留完整 `error`，把 `proxy_name` 截短到能放下（正常 60 KB 长名在
///    [`shorten_visitor_error_name`] 后这一步都不会触发）；
/// 2. `error` 连空 `proxy_name` 都放不下时，才把 `error` 截到最长非空前缀
///    —— 空 `error` 会被客户端当成接入成功，绝不能截成空串；
/// 3. 极端兜底（上限小于 JSON 骨架）：退回固定短句。
///
/// 正常大小的回执原样返回，不产生额外拷贝。
fn fit_visitor_conn_resp(resp: NewVisitorConnResp, limit: usize) -> NewVisitorConnResp {
    if visitor_resp_fits(&resp, limit) {
        return resp;
    }
    let full_error = resp.error;
    let full_name = resp.proxy_name;

    // 1) 优先保留完整 error，把 proxy_name 截成能放下的最长前缀。
    let mut fitted = NewVisitorConnResp {
        proxy_name: String::new(),
        error: full_error.clone(),
    };
    if let Some(end) = longest_prefix_fitting_visitor_resp(
        fitted.clone(),
        &full_name,
        |r, s| r.proxy_name = s.to_string(),
        limit,
    ) {
        fitted.proxy_name = full_name[..end].to_string();
        return fitted;
    }

    // 2) 完整 error 连空 proxy_name 都放不下：截到最长非空前缀。
    fitted.proxy_name.clear();
    fitted.error.clear();
    if let Some(end) = longest_prefix_fitting_visitor_resp(
        fitted.clone(),
        &full_error,
        |r, s| r.error = s.to_string(),
        limit,
    ) {
        if end > 0 {
            fitted.error = full_error[..end].to_string();
            return fitted;
        }
    }

    // 3) 连非空 error 都放不下（理论上限极小）：至少保证 ERROR 非空且不超限。
    fitted.error = "visitor connection failed".to_string();
    if !visitor_resp_fits(&fitted, limit) {
        fitted.error = "denied".to_string();
    }
    if !visitor_resp_fits(&fitted, limit) {
        fitted.error.clear();
    }
    fitted
}

/// 处理一条 visitor 连接：校验 -> 回 Resp -> 与 provider 的工作连接配对。
///
/// 配对成功后这条 visitor 连接就变成"用户连接"，转发逻辑与 tcp 完全一样。
/// SUDP 例外：数据面是 UDP 帧（`UdpPacket` 消息），走 [`sudp_bridge`] 而不是裸字节 relay。
pub(super) async fn handle_visitor(
    mut conn: FrpConn,
    msg: NewVisitorConn,
    registry: Arc<Registry>,
    cfg: Arc<ServerConfig>,
    peer: SocketAddr,
    local_addr: Option<SocketAddr>,
) -> Result<()> {
    let proxy_name = msg.proxy_name.clone();

    // 1) run_id 必须能对上一条已登录的控制会话（对应 frps 的 admitVisitorByRunID）
    //
    // **空 `run_id` 不再被放行**。
    //
    // # 原先为什么错了
    //
    // 原判据是 `if !msg.run_id.is_empty() && registry.get(&msg.run_id).is_none()`
    // —— `run_id` 为空时**整条判断被短路**，于是"会话存在性"这一环被整个跳过。
    // 接着身份推导 `registry.get(&msg.run_id).map(|c| c.user).unwrap_or_default()`
    // 在空 `run_id` 下退化成**空串**，而 `check_user` 里
    // `.any(|u| u == "*" || u == visitor_user)` 让空串**命中 `"*"`** ⇒
    // **一条完全没有登录、没有 token、没有 run_id 的连接**被判定为合法访客。
    //
    // 实测（`tmp/audit6-d/_repro_d2_anon.py`）端到端确认：匿名连接发出的
    // `ANON-PAYLOAD-FROM-NOBODY` **真的到达了 alice 的工作连接**。
    //
    // # 为什么可以要求非空
    //
    // 官方 frpc 的 visitor **一定**会带自己的 `run_id`
    // （`common/src/frp/msg.rs` 的 `NewVisitorConn.run_id` 字段注释），
    // 所以这个收紧对官方客户端**零影响**；而"字段缺失 ⇒ 跳过校验"
    // 本来就是认证路径上最危险的模式之一。
    //
    // 文案与下面所有拒绝路径**完全一致**（不新增可区分信息）——
    // 否则"空 run_id 被单独拒绝"本身又成了一个可区分信号。
    let Some(session) = registry.get(&msg.run_id) else {
        // **这一条无论如何都只回通用文案**，
        // 不受 `detailed_errors_to_client` 影响。
        //
        // 为什么单独处理它：它本质上是一个 **run_id 在线预言机** ——
        // 攻击者可以拿任意 run_id 来问"这个会话在线吗"。而
        // `detailed_errors_to_client` 默认是 `true`（与官方一致），
        // 于是默认配置下这个预言机是**敞开的**（实弹 `tmp/a4_t10_state.py`
        // 打出三条可区分文本）。现在空 run_id 也走这一条。
        //
        // 为什么可以直接忽略那个开关：`run_id` 是**服务端/客户端内部**生成的，
        // 合法的 visitor 从来不需要"我这条 run_id 在不在线"这个细节 ——
        // 那个开关的存在意义是帮用户排查**自己的配置**（代理名、密钥），
        // 而这条错误里没有任何用户配置信息。所以对它脱敏**不损失可用性**，
        // 只堵掉探测面。详情仍然进服务端日志与审计。
        warn!(
            %proxy_name,
            run_id_empty = msg.run_id.is_empty(),
            "visitor 的 run_id 为空或找不到对应会话"
        );
        return reject_with(
            &mut conn,
            &proxy_name,
            format!("no client control found for run id [{}]", msg.run_id),
            &registry,
            Some("visitor connection failed".to_string()),
        )
        .await;
    };

    // 与官方 v0.72.1 `Service.RegisterVisitorConn` 一致：visitor 数据连接
    // 必须和控制会话使用同一种线协议（`visitor connection wire protocol
    // mismatch: got X want Y`）。旧实现只校验了 work conn；visitor 连接
    // 线协议不一致时，后面按控制会话协商出来的 UDP 编码去解析另一套帧格式
    // 会得到很难定位的握手/超时错误。
    let visitor_wire = conn.version();
    let control_wire = session.wire_version();
    if visitor_wire != control_wire {
        warn!(
            %proxy_name,
            got = %visitor_wire,
            want = %control_wire,
            "visitor 连接线协议与控制会话不一致"
        );
        let detail = format!(
            "visitor connection wire protocol mismatch: got {visitor_wire} want {control_wire}"
        );
        return reject_with(
            &mut conn,
            &proxy_name,
            detail.clone(),
            &registry,
            Some(cfg.error_to_client("visitor connection failed", &detail)),
        )
        .await;
    }

    // 2) 代理必须已注册
    //
    // **两条拒绝路径共用同一条文案**。
    //
    // # 原先为什么错了
    //
    // 原注释写着"短句与『密钥不对』保持同一形态，攻击者无法据此区分
    // 『名字错』还是『名字对但密钥错』" —— **但代码没有做到**：
    // 这里回 `custom listener for [X] doesn't exist`，
    // 下面密钥失败回 `visitor connection of [X] auth failed`，
    // 两条**结构完全不同**；而且它们都经过 `cfg.error_to_client(...)`，
    // 受 `detailed_errors_to_client` 控制 —— 那个开关**默认为 `true`**，
    // 所以注释声称的"无法区分"**在默认配置下完全不成立**。
    //
    // 实测（`tmp/audit6-d/d06c_oracle.py`）：4/4 真实隧道名被识别为"存在"、
    // 3/3 假名被排除，**准确率 100%**，而且**不需要登录 / token / run_id**
    // （配合上面 D-2 的匿名路径）。
    //
    // # 修法：抄同一文件里已经做对的那一处
    //
    // 上面 run_id 预言机（A-3）用的是**硬编码固定文案 + 不经过开关** ——
    // 同一个文件里同类问题的两种处理方式，这次统一成对的那种。
    // 用户排查自己配置所需的信息（"代理名/密钥配错了"）仍然进服务端日志
    // 与审计，只是不再回给未认证的对端。
    // 访客身份（已登录会话的用户；OIDC 下是验签后的 sub）。既用于混用线上名
    // 的兼容查找，也用于后面的 allow_users 校验。
    let visitor_user = session.user.clone();
    let Some(entry) = registry
        .visitors
        .get_for_visitor(&visitor_user, &proxy_name)
    else {
        warn!(%proxy_name, "visitor 请求的代理名不存在（细节仅服务端可见）");
        return reject_with(
            &mut conn,
            &proxy_name,
            "visitor connection failed".to_string(),
            &registry,
            Some("visitor connection failed".to_string()),
        )
        .await;
    };

    // 3) 密钥签名校验：hex(md5(secret_key + timestamp))
    //
    // 把 `registry` 的时钟窗口传进去 ——
    //   新鲜性校验在 `check_sign` 内部，不是可选项。
    if !entry.check_sign(
        &msg.sign_key,
        msg.timestamp,
        registry.security().max_clock_skew_secs(),
    ) {
        warn!(proxy = %proxy_name, "visitor 密钥校验失败");
        // 文案与"代理名不存在"那条**逐字一致**，
        //   且不经过 `detailed_errors_to_client`（那个开关默认 true，
        //   经过它就等于把"名字对不对"送出去）。
        //   排查信息进服务端日志，不回给未认证的对端。
        return reject_with(
            &mut conn,
            &proxy_name,
            "visitor connection failed".to_string(),
            &registry,
            Some("visitor connection failed".to_string()),
        )
        .await;
    }

    // 4) 访客用户白名单
    //
    // 与官方 frps 一致：比对的**不是** visitor 的 name，而是发起这条 visitor 连接的那个
    // frpc 在 Login 里声明的顶层 `user`（对应 frpc.toml 的 `user = "alice"`）。
    //
    // **从上面已经取到的 `session` 直接拿**，
    //   不再 `registry.get(&msg.run_id).unwrap_or_default()`。
    //
    //   后者在 `run_id` 为空（或会话刚好掉线）时退化成**空串**，而
    //   `check_user` 里 `.any(|u| u == "*" || u == visitor_user)` 会让
    //   空串**命中 `"*"`** ⇒ 匿名连接被当成合法访客。
    //   现在第 1 步已经保证会话存在，`user` 必然是真实身份。
    if !entry.check_user(&visitor_user) {
        warn!(proxy = %proxy_name, user = %visitor_user, "visitor 用户不在 allow_users 白名单内");
        // 脱敏：**绝不能**把 allow_users 里的真实用户名回显出去 ——
        //   那直接泄露了"谁被允许访问这条隧道"，也等于确认了这个用户名有效。
        return reject_with(
            &mut conn,
            &proxy_name,
            format!("visitor connection of [{proxy_name}] user [{visitor_user}] not allowed"),
            &registry,
            Some(cfg.error_to_client(
                "visitor connection failed",
                &format!("visitor connection of [{proxy_name}] user not allowed"),
            )),
        )
        .await;
    }

    // 5) 转发配额（stcp 走中继时同样占用一条连接）
    let slot = ConnSlot::acquire(&registry.conn_limit, &entry.client);
    if slot.is_none() {
        registry.metrics().conns_rejected.inc();
        return reject(
            &mut conn,
            &proxy_name,
            "server is busy: too many active connections".to_string(),
            &registry,
        )
        .await;
    }

    // 5b) 待配对名额（`max_pending_per_client`）
    //
    // `handle_visitor` 不经过 `admit_user` / `submit_user` 的待配对队列，
    // 而是直接 `acquire_work_conn()`；若不在这里占用 `try_acquire_backlog`，
    // `max_pending_per_client` 对 stcp / xtcp / sudp 就完全不生效（TCP 的
    // `submit_user` 与 vhost 的 `wait_work_conn` 都会占这枚名额）。
    // 待配对中的 visitor 同样持有 visitor 连接、`ConnSlot` 与 task 直到
    // `userConnTimeout`，所以必须封顶。
    //
    // 空闲池里已有工作连接时马上就能配对，不占名额 —— 与 `submit_user`
    //（有空闲就直接配对、不入队）和 vhost `wait_work_conn` 的语义一致。
    // 名额只覆盖「等 provider 工作连接」这一段：拿到 / 超时后即归还
    //（活跃连接由 `ConnSlot` 计数，不靠这个名额）。
    let pending_permit = match entry.client.try_acquire_backlog() {
        Some(p) => Some(p),
        None if entry.client.idle_work_conns() > 0 => None,
        None => {
            registry.metrics().conns_rejected.inc();
            return reject(
                &mut conn,
                &proxy_name,
                "server is busy: too many pending connections".to_string(),
                &registry,
            )
            .await;
        }
    };

    // 6) 先回成功（官方 frps 也是先 PutConn 再回 ok，之后才去池里取工作连接）
    // Visitor 的 visitor 连接继承其控制会话协商出的 UDP 能力（SUDP 二进制
    // codec 是 v2 握手协商 / v1 私有能力回显的结果；v1 `udp_large` 同理）。
    conn.set_udp_codec(session.udp_codec_is_binary());
    conn.set_udp_large(session.caps().udp_large);
    // 登录前（visitor 尚未配对）的响应写：对端不读时最多等
    // CONN_WRITE_TIMEOUT，随后回收已占的 ConnSlot / 待配对名额。
    conn.send_msg_with_timeout(
        &FrpMessage::NewVisitorConnResp(NewVisitorConnResp {
            proxy_name: proxy_name.clone(),
            error: String::new(),
        }),
        CONN_WRITE_TIMEOUT,
    )
    .await
    .context("发送 NewVisitorConnResp 失败")?;
    registry.metrics().visitor_conns.inc();
    registry.metrics().conns_total.inc();
    if msg.use_encryption || msg.use_compression {
        let wire = conn.version();
        let codec = conn.udp_codec_is_binary();
        let udp_large = conn.udp_large_cap();
        let (stream, leftover) = conn.into_stream();
        let key = msg
            .use_encryption
            .then(|| frpx_common::frp::v1::derive_key(entry.secret_key.as_bytes()));
        let wrapped = frpx_common::frp::proxy_stream::ProxyStream::new(
            PrefixedStream::new(leftover, stream),
            key,
            msg.use_compression,
        );
        conn = FrpConn::new(Box::pin(wrapped), wire);
        conn.set_udp_codec(codec);
        // 重建 FrpConn 会丢上限状态，必须按重包前的值恢复。
        conn.set_udp_large(udp_large);
    }
    // 这里**不再** inc —— `bridge` / `spawn_sudp_bridge`
    //   里的守卫会各自在配对成功那一刻 +1，并在离开作用域时 -1。
    //   原先这里 inc + `acquire_work_conn` 失败时手工 dec，是"配对前就加、
    //   失败要手工回滚"的脆弱写法。

    // 7) 向 provider 要一条工作连接并配对
    let work = entry.client.acquire_work_conn().await;
    // 无论拿到工作连接还是等待超时，待配对名额都在这里归还（与 vhost
    // `wait_work_conn` 一致）；后续活跃连接由 `ConnSlot` 计数。
    drop(pending_permit);
    let Some(work) = work else {
        anyhow::bail!("provider [{proxy_name}] 没有可用的工作连接，visitor 连接关闭");
    };

    // SUDP：数据面是 UDP 帧，走专门的搬运路径（与 stcp / xtcp 的裸字节 relay 区分）
    // UDP 编码用该 visitor 连接所属控制会话协商出的值（`ServerAccept::Visitor` 里带过来）
    if entry.proxy_type == "sudp" {
        info!(proxy = %proxy_name, kind = "sudp", "SUDP visitor 接入成功，开始 UDP 帧中继");
        // provider 侧查表 / 下发 StartWorkConn 必须用 provider 实际注册的
        // `entry.proxy_name`，不能用 visitor 请求的别名（混用 OIDC 线上名时
        // 可能是 `name` vs `{sub}.name`）；否则 provider 按名找不到本地代理。
        let (enc, comp) = entry.client.proxy_flags(&entry.proxy_name);
        // 与普通 visitor（stcp / xtcp）走 `spawn_bridge` 时相同的 `NewUserConn`
        // 插件内容。来源地址用 visitor 连接的对端（与官方 frps 把 visitor
        // 连接当 userConn 的 `RemoteAddr()` 一致），不再写死 0.0.0.0:0。
        let gate = NewUserConnCtx {
            proxy: entry.proxy_name.clone(),
            proxy_type: entry.proxy_type.clone(),
            client_user: entry.client.user.clone(),
            client_run_id: entry.client.run_id(),
            client_metas: entry.client.login_metas(),
            peer,
        };
        let bandwidth_limiter = entry.client.proxy_bandwidth_limiter(&entry.proxy_name);
        spawn_sudp_bridge(
            conn,
            work,
            registry.clone(),
            gate,
            enc,
            comp,
            bandwidth_limiter,
            slot.expect("SUDP 连接名额已在前面检查为非空"),
        );
        return Ok(());
    }

    let (stream, leftover) = conn.into_stream();
    let (use_encryption, use_compression) = entry.client.proxy_flags(&entry.proxy_name);
    let data_key = use_encryption
        .then(|| frpx_common::frp::v1::derive_key(registry.security().auth_cfg.token.as_bytes()));
    let user = PendingUser {
        proxy: entry.proxy_name.clone(),
        proxy_type: entry.proxy_type.clone(),
        client_user: entry.client.user.clone(),
        client_run_id: entry.client.run_id(),
        client_metas: entry.client.login_metas(),
        use_encryption,
        use_compression,
        data_key,
        bandwidth_limiter: entry.client.proxy_bandwidth_limiter(&entry.proxy_name),
        // visitor 没有公网端口概念
        remote_port: 0,
        // 官方 `userConn.LocalAddr()`（visitor 的本地连接地址）；PROXY 头的
        // 目的地址与官方保持同一来源。
        local_addr,
        stream: Box::pin(PrefixedStream::new(leftover, stream)),
        // visitor 连接的对端地址：provider 侧的 StartWorkConn.src / 插件
        // remote_addr 都要靠它，0.0.0.0:0 会使 PROXY 头与客户端 IP 全部丢失。
        peer,
        at: Instant::now(),
        slot,
        queue_permit: None,
        load: None,
    };
    info!(proxy = %proxy_name, kind = %entry.proxy_type, "visitor 接入成功，开始中继");
    spawn_bridge(user, work, registry.clone());
    Ok(())
}

#[cfg(test)]
mod tests {
    //! Round 6：visitor 连接的真实来源地址必须一路带进 `PendingUser.peer` 与
    //! SUDP 的 `NewUserConnCtx.peer` / `StartWorkConn.src_*`。
    //!
    //! 修前这里写死 `0.0.0.0:0` ⇒ provider 的 frpc 收到的 `src_addr` 是
    //! `0.0.0.0` / `src_port=0`，于是 PROXY 头被整个跳过、插件 `NewUserConn`
    //! 的 `remote_addr` 永远是 `0.0.0.0:0`。

    use super::*;
    use crate::{pool::WorkItem, visitor::VisitorEntry};
    use frpx_common::{
        config::{HttpPluginConfig, ServerConfig},
        frp::{
            msg::{auth_key, NewVisitorConn, NewVisitorConnResp, StartWorkConn},
            WireVersion,
        },
        plugin::{PluginManager, OP_NEW_USER_CONN},
    };
    use std::{collections::HashMap, time::Duration};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    fn test_client(run_id: &str, user: &str, registry: &Registry) -> Arc<ClientState> {
        test_client_with_caps(
            run_id,
            user,
            registry,
            frpx_common::frp::msg::FrpxCaps::default(),
            false,
        )
    }

    fn test_client_with_caps(
        run_id: &str,
        user: &str,
        registry: &Registry,
        caps: frpx_common::frp::msg::FrpxCaps,
        udp_binary: bool,
    ) -> Arc<ClientState> {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        std::mem::forget(rx);
        let (conn_limit, backlog, proxy_limit) = registry.limits().per_client();
        Arc::new(ClientState::new(
            run_id.into(),
            run_id.into(),
            user.into(),
            tx,
            Duration::from_secs(60),
            Duration::from_secs(10),
            caps,
            udp_binary,
            WireVersion::V1,
            conn_limit,
            backlog,
            0,
            proxy_limit,
            "127.0.0.1".parse().unwrap(),
        ))
    }

    /// 起一个回固定 OK JSON 的 HTTP 插件服务；返回 URL 与收到完整请求文本的句柄。
    async fn plugin_stub() -> (String, tokio::task::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut all = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let n = stream.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                all.extend_from_slice(&buf[..n]);
                if let Some(pos) = all.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&all[..pos]).to_string();
                    let want = head
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.trim()
                                .eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    if all.len() >= pos + 4 + want {
                        break;
                    }
                }
            }
            let body = r#"{"reject":false,"reject_reason":"","unchange":true,"content":null}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.flush().await;
            String::from_utf8_lossy(&all).to_string()
        });
        (format!("http://{addr}/handler"), handle)
    }

    struct VisitorRun {
        start: StartWorkConn,
        provider_conn: FrpConn,
        visitor_conn: FrpConn,
        task: tokio::task::JoinHandle<Result<()>>,
    }

    /// 走一遍 `handle_visitor`：预放一条 provider 工作连接，等 visitor 收到
    /// `NewVisitorConnResp`，再读出 provider 侧收到的 `StartWorkConn`。
    async fn drive_visitor(
        proxy_type: &str,
        peer: SocketAddr,
        registry: Arc<Registry>,
        provider: Arc<ClientState>,
    ) -> VisitorRun {
        drive_visitor_with_caps(
            proxy_type,
            peer,
            registry,
            provider,
            frpx_common::frp::msg::FrpxCaps::default(),
            false,
            false,
        )
        .await
    }

    /// [`drive_visitor`] 的参数化版本：可指定 visitor 控制会话协商到的 UDP
    /// 能力（`udp_binary` / `udp_large`）以及 visitor 连接是否加密。
    #[allow(clippy::too_many_arguments)]
    async fn drive_visitor_with_caps(
        proxy_type: &str,
        peer: SocketAddr,
        registry: Arc<Registry>,
        provider: Arc<ClientState>,
        visitor_caps: frpx_common::frp::msg::FrpxCaps,
        visitor_udp_binary: bool,
        use_encryption: bool,
    ) -> VisitorRun {
        let visitor_run_id = "visitor-run";
        let visitor = test_client_with_caps(
            visitor_run_id,
            "bob",
            &registry,
            visitor_caps.clone(),
            visitor_udp_binary,
        );
        let _ = registry.insert(visitor);

        let wire_name = format!("bob.{proxy_type}");
        registry
            .visitors
            .register(VisitorEntry {
                proxy_name: wire_name.clone(),
                secret_key: "visitor-secret".into(),
                allow_users: vec![],
                provider_user: "bob".into(),
                client: provider.clone(),
                proxy_type: proxy_type.into(),
            })
            .expect("注册 visitor 条目");

        // provider 侧预放一条空闲工作连接（handle_visitor 会从池里取走）。
        let (work_srv, work_peer) = tokio::io::duplex(256 * 1024);
        let mut work_conn = FrpConn::new(Box::pin(work_srv), WireVersion::V1);
        // 模拟 `handle_work` 已把 provider 控制会话协商出的 UDP 能力落到工作连接上。
        work_conn.set_udp_codec(provider.udp_codec_is_binary());
        work_conn.set_udp_large(provider.caps().udp_large);
        assert!(
            provider.submit_work(WorkItem::new(work_conn)).is_none(),
            "没有用户排队时工作连接应进入空闲池"
        );
        let mut provider_conn = FrpConn::new(Box::pin(work_peer), WireVersion::V1);

        // visitor 连接（测试侧持有的另一端）。
        let (vis_srv, vis_peer) = tokio::io::duplex(256 * 1024);
        let server_visitor_conn = FrpConn::new(Box::pin(vis_srv), WireVersion::V1);
        let mut visitor_conn = FrpConn::new(Box::pin(vis_peer), WireVersion::V1);

        let ts = frpx_common::util::now_unix_secs() as i64;
        let msg = NewVisitorConn {
            run_id: visitor_run_id.into(),
            proxy_name: wire_name,
            sign_key: auth_key("visitor-secret", ts),
            timestamp: ts,
            use_encryption,
            ..Default::default()
        };

        let task = tokio::spawn(async move {
            handle_visitor(
                server_visitor_conn,
                msg,
                registry,
                Arc::new(ServerConfig::default()),
                peer,
                None,
            )
            .await
        });

        // 1) visitor 必须收到成功响应（否则后面的 StartWorkConn 也不会出现）。
        let resp = tokio::time::timeout(Duration::from_secs(3), visitor_conn.recv_msg())
            .await
            .expect("等待 NewVisitorConnResp 超时")
            .expect("读取 NewVisitorConnResp 失败")
            .expect("应收到 NewVisitorConnResp");
        match resp {
            FrpMessage::NewVisitorConnResp(NewVisitorConnResp { error, .. }) => {
                assert_eq!(error, "", "visitor 鉴权/校验应成功")
            }
            other => panic!("期望 NewVisitorConnResp，收到 {}", other.name()),
        }

        // visitor 连接在 Resp 之后才包 ProxyStream（与真实客户端一致）：
        // 测试侧同样要在读完明文 Resp 后包一层，才能与服务端解出的字节对齐。
        if use_encryption {
            let (stream, leftover) = visitor_conn.into_stream();
            let key = frpx_common::frp::v1::derive_key(b"visitor-secret");
            let wrapped = frpx_common::frp::proxy_stream::ProxyStream::new(
                frpx_common::frp::stream::PrefixedStream::new(leftover, stream),
                Some(key),
                false,
            );
            let mut wrapped_conn = FrpConn::new(Box::pin(wrapped), WireVersion::V1);
            wrapped_conn.set_udp_codec(visitor_udp_binary);
            wrapped_conn.set_udp_large(visitor_caps.udp_large);
            visitor_conn = wrapped_conn;
        }

        // 2) provider 侧第一条消息必须是带真实来源地址的 StartWorkConn。
        let start = tokio::time::timeout(Duration::from_secs(3), provider_conn.recv_msg())
            .await
            .expect("等待 provider 的 StartWorkConn 超时")
            .expect("读取 StartWorkConn 失败")
            .expect("应收到 StartWorkConn");
        let start = match start {
            FrpMessage::StartWorkConn(s) => s,
            other => panic!("期望 StartWorkConn，收到 {}", other.name()),
        };

        VisitorRun {
            start,
            provider_conn,
            visitor_conn,
            task,
        }
    }

    /// stcp visitor：`StartWorkConn.src_*` 必须是 visitor 连接的对端地址，而不是
    /// 0.0.0.0:0；同时 HTTP 插件 `NewUserConn` 的 `remote_addr` 也要是同一个地址。
    #[tokio::test]
    async fn visitor_stcp_startwork_and_plugin_get_visitor_peer() {
        let registry = Arc::new(Registry::unlimited());
        let provider = test_client("provider-run", "bob", &registry);
        let peer: SocketAddr = "198.51.100.7:45678".parse().unwrap();

        let (plugin_url, plugin_handle) = plugin_stub().await;
        let plugins = PluginManager::from_config(&[HttpPluginConfig {
            name: "capture".into(),
            addr: plugin_url,
            path: String::new(),
            ops: vec![OP_NEW_USER_CONN.into()],
            tls_verify: false,
        }])
        .expect("构造插件管理器");
        registry.set_plugins(Arc::new(plugins));

        let mut run = drive_visitor("stcp", peer, registry, provider).await;

        assert_eq!(
            run.start.src_addr,
            peer.ip().to_string(),
            "visitor 的 StartWorkConn 必须带真实来源 IP（PROXY 头靠它）"
        );
        assert_eq!(
            run.start.src_port,
            peer.port(),
            "visitor 的 StartWorkConn 必须带真实来源端口（PROXY 头靠它）"
        );
        assert_eq!(run.start.proxy_name, "bob.stcp");

        let raw = tokio::time::timeout(Duration::from_secs(5), plugin_handle)
            .await
            .expect("HTTP 插件未被调用（NewUserConn 闸门没生效？）")
            .expect("插件桩任务失败");
        let (_, body) = raw
            .split_once("\r\n\r\n")
            .expect("插件请求应含 HTTP 头与 JSON 体");
        let json: serde_json::Value = serde_json::from_str(body).expect("插件请求体不是 JSON");
        assert_eq!(
            json["content"]["remote_addr"],
            peer.to_string(),
            "NewUserConn.remote_addr 必须是 visitor 对端地址，不能是 0.0.0.0:0"
        );
        assert_eq!(json["content"]["proxy_name"], "bob.stcp");
        assert_eq!(json["op"], OP_NEW_USER_CONN);

        // 配对后的数据面仍然要通：visitor 侧写一帧，provider 侧应原样收到。
        run.visitor_conn
            .send_msg(&FrpMessage::Ping(Default::default()))
            .await
            .expect("visitor 侧发送数据");
        let got = tokio::time::timeout(Duration::from_secs(3), run.provider_conn.recv_msg())
            .await
            .expect("等待 provider 收到转发数据超时")
            .expect("读取转发数据失败")
            .expect("应收到转发数据");
        assert!(
            matches!(got, FrpMessage::Ping(_)),
            "visitor 数据应原样到达 provider"
        );

        run.task.await.unwrap().expect("handle_visitor 应成功返回");
    }

    /// SUDP visitor：`sudp_bridge` 发出的 `StartWorkConn` 同样必须带 visitor 的
    /// 真实来源地址（provider 的插件 `NewUserConn` 与 PROXY 头都依赖它）。
    #[tokio::test]
    async fn visitor_sudp_startwork_gets_visitor_peer() {
        let registry = Arc::new(Registry::unlimited());
        let provider = test_client("provider-run", "bob", &registry);
        let peer: SocketAddr = "203.0.113.9:40001".parse().unwrap();

        let run = drive_visitor("sudp", peer, registry, provider).await;

        assert_eq!(run.start.src_addr, "203.0.113.9");
        assert_eq!(run.start.src_port, 40001);
        assert_eq!(run.start.proxy_name, "bob.sudp");
        // 这两条连接是 SUDP 的 UdpPacket 帧通道，读完 StartWorkConn 后保持打开
        // 直到测试结束，避免在断言前把 relay 协程提前打断。
        drop(run.visitor_conn);
        drop(run.provider_conn);

        run.task.await.unwrap().expect("handle_visitor 应成功返回");
    }

    /// Round 30：visitor 数据连接的线协议必须与其控制会话一致（官方
    /// `RegisterVisitorConn` 的 `visitor connection wire protocol mismatch`）。
    /// 控制会话 v1、visitor 连接 v2 要在握手阶段被拒，而不是等到按错编码
    /// 解析数据帧时才出现难定位的断链。
    #[tokio::test]
    async fn visitor_wire_protocol_mismatch_is_rejected() {
        let registry = Arc::new(Registry::unlimited());
        let provider = test_client("provider-run", "bob", &registry);
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        std::mem::forget(rx);
        let (conn_limit, backlog, proxy_limit) = registry.limits().per_client();
        let visitor = Arc::new(ClientState::new(
            "visitor-wire-run".into(),
            "visitor-wire-run".into(),
            "bob".into(),
            tx,
            Duration::from_secs(60),
            Duration::from_secs(10),
            Default::default(),
            false,
            WireVersion::V1,
            conn_limit,
            backlog,
            0,
            proxy_limit,
            "127.0.0.1".parse().unwrap(),
        ));
        assert!(registry.insert(visitor).is_some());
        registry
            .visitors
            .register(VisitorEntry {
                proxy_name: "bob.sudp".into(),
                secret_key: "visitor-secret".into(),
                allow_users: vec![],
                provider_user: "bob".into(),
                client: provider,
                proxy_type: "sudp".into(),
            })
            .expect("注册 visitor 条目");

        // visitor 数据连接是 v2，而 run_id 指向的控制会话是 v1。
        let (server_io, client_io) = tokio::io::duplex(256 * 1024);
        let server_conn = FrpConn::new(Box::pin(server_io), WireVersion::V2);
        let mut client_conn = FrpConn::new(Box::pin(client_io), WireVersion::V2);
        let ts = frpx_common::util::now_unix_secs() as i64;
        let msg = NewVisitorConn {
            run_id: "visitor-wire-run".into(),
            proxy_name: "bob.sudp".into(),
            sign_key: auth_key("visitor-secret", ts),
            timestamp: ts,
            ..Default::default()
        };
        let task = tokio::spawn(handle_visitor(
            server_conn,
            msg,
            registry,
            Arc::new(ServerConfig::default()),
            "198.51.100.7:45678".parse().unwrap(),
            None,
        ));
        let resp = tokio::time::timeout(Duration::from_secs(3), client_conn.recv_msg())
            .await
            .expect("等待 NewVisitorConnResp 超时")
            .expect("读取 NewVisitorConnResp 失败")
            .expect("应收到 NewVisitorConnResp");
        match resp {
            FrpMessage::NewVisitorConnResp(r) => {
                assert!(
                    r.error.contains("wire protocol mismatch"),
                    "应以协议不匹配拒绝，实际：{:?}",
                    r.error
                );
            }
            other => panic!("期望 NewVisitorConnResp，得到 {}", other.name()),
        }
        let err = tokio::time::timeout(Duration::from_secs(3), task)
            .await
            .expect("handle_visitor 应及时结束")
            .expect("handle_visitor 不应 panic");
        assert!(err.is_err(), "线协议不匹配必须拒绝");
    }

    /// Round 7：`NewWorkConn` 的 `user_info` 必须带上登录时的 `metas`。
    ///
    /// 修前 `handle_work` 手工构造 `Login { user, ..Default::default() }`，
    /// 插件看到的 `user.metas` 永远是空对象。
    #[tokio::test]
    async fn new_work_conn_plugin_receives_login_metas() {
        let registry = Arc::new(Registry::unlimited());
        let provider = test_client("work-meta-run", "bob", &registry);
        provider.set_login_metas(HashMap::from([
            ("region".to_string(), "eu-west".to_string()),
            ("tier".to_string(), "gold".to_string()),
        ]));
        assert!(registry.insert(provider).is_some(), "登记客户端");

        let (plugin_url, plugin_handle) = plugin_stub().await;
        let plugins = PluginManager::from_config(&[HttpPluginConfig {
            name: "capture".into(),
            addr: plugin_url,
            path: String::new(),
            ops: vec![frpx_common::plugin::OP_NEW_WORK_CONN.into()],
            tls_verify: false,
        }])
        .expect("构造插件管理器");
        registry.set_plugins(Arc::new(plugins));

        let (server_io, _client_io) = tokio::io::duplex(64 * 1024);
        let conn = FrpConn::new(Box::pin(server_io), WireVersion::V1);
        let msg = frpx_common::frp::msg::NewWorkConn {
            run_id: "work-meta-run".into(),
            ..Default::default()
        };
        handle_work(
            conn,
            msg,
            &registry.security(),
            registry.clone(),
            "127.0.0.1:40000".parse().unwrap(),
            &ServerConfig::default(),
        )
        .await
        .expect("工作连接应被接受");

        let raw = tokio::time::timeout(Duration::from_secs(5), plugin_handle)
            .await
            .expect("HTTP 插件未被调用（NewWorkConn 闸门没生效？）")
            .expect("插件桩任务失败");
        let (_, body) = raw
            .split_once("\r\n\r\n")
            .expect("插件请求应含 HTTP 头与 JSON 体");
        let json: serde_json::Value = serde_json::from_str(body).expect("插件请求体不是 JSON");
        assert_eq!(json["op"], frpx_common::plugin::OP_NEW_WORK_CONN);
        assert_eq!(json["content"]["user"]["user"], "bob");
        assert_eq!(json["content"]["user"]["run_id"], "work-meta-run");
        assert_eq!(
            json["content"]["user"]["metas"]["region"], "eu-west",
            "NewWorkConn 的 user.metas 不能丢：{:?}",
            json["content"]["user"]["metas"]
        );
        assert_eq!(json["content"]["user"]["metas"]["tier"], "gold");
    }

    /// Round 7：`NewUserConn`（普通用户连接 / visitor）的 `user_info` 同样
    /// 必须带上登录时的 `metas`。`gate_new_user_conn` 之前只塞了 user / run_id。
    #[tokio::test]
    async fn new_user_conn_plugin_receives_login_metas() {
        let registry = Arc::new(Registry::unlimited());
        let provider = test_client("provider-meta-run", "bob", &registry);
        provider.set_login_metas(HashMap::from([
            ("region".to_string(), "eu-west".to_string()),
            ("tier".to_string(), "gold".to_string()),
        ]));
        let peer: SocketAddr = "198.51.100.8:45679".parse().unwrap();

        let (plugin_url, plugin_handle) = plugin_stub().await;
        let plugins = PluginManager::from_config(&[HttpPluginConfig {
            name: "capture".into(),
            addr: plugin_url,
            path: String::new(),
            ops: vec![OP_NEW_USER_CONN.into()],
            tls_verify: false,
        }])
        .expect("构造插件管理器");
        registry.set_plugins(Arc::new(plugins));

        let run = drive_visitor("stcp", peer, registry, provider).await;
        let raw = tokio::time::timeout(Duration::from_secs(5), plugin_handle)
            .await
            .expect("HTTP 插件未被调用（NewUserConn 闸门没生效？）")
            .expect("插件桩任务失败");
        let (_, body) = raw
            .split_once("\r\n\r\n")
            .expect("插件请求应含 HTTP 头与 JSON 体");
        let json: serde_json::Value = serde_json::from_str(body).expect("插件请求体不是 JSON");
        assert_eq!(json["op"], OP_NEW_USER_CONN);
        assert_eq!(json["content"]["user"]["user"], "bob");
        assert_eq!(
            json["content"]["user"]["metas"]["region"], "eu-west",
            "NewUserConn 的 user.metas 不能丢：{:?}",
            json["content"]["user"]["metas"]
        );
        assert_eq!(json["content"]["user"]["metas"]["tier"], "gold");

        // 结束转发任务，避免测试结束时仍有后台任务引用连接。
        drop(run.visitor_conn);
        drop(run.provider_conn);
        run.task.await.unwrap().expect("handle_visitor 应成功返回");
    }

    /// Round 10：被拒的工作连接必须**先回一条 `StartWorkConn{error}` 再关**，
    /// v1 / v2 两条线协议都要回（官方 `server/service.go:611-626` 同款）。
    ///
    /// 旧行为是直接 drop ⇒ 对端只看到裸 EOF，官方 frpc 只能打一句
    /// "握手完成前断开"，分不清是 run_id 过期、凭证错还是插件拒。
    #[tokio::test]
    async fn rejected_work_conn_replies_start_work_conn_error_v1_v2() {
        for wire in [WireVersion::V1, WireVersion::V2] {
            let registry = Arc::new(Registry::unlimited());
            let (server_io, client_io) = tokio::io::duplex(64 * 1024);
            let server = FrpConn::new(Box::pin(server_io), wire);
            let mut client = FrpConn::new(Box::pin(client_io), wire);
            let cfg = ServerConfig {
                detailed_errors_to_client: true,
                ..Default::default()
            };

            let err = handle_work(
                server,
                NewWorkConn {
                    run_id: "no-such-run-r10".into(),
                    ..Default::default()
                },
                &registry.security(),
                registry.clone(),
                "127.0.0.1:40000".parse().unwrap(),
                &cfg,
            )
            .await
            .expect_err("未知 run_id 的工作连接必须被拒");
            assert!(
                err.to_string().contains("no-such-run-r10"),
                "{wire:?}: 服务端日志仍应保留细节：{err:#}"
            );

            let reply = tokio::time::timeout(Duration::from_secs(2), client.recv_msg())
                .await
                .expect("等待 StartWorkConn 错误帧超时")
                .expect("读取错误帧失败")
                .expect("错误帧之前连接不应关闭");
            match reply {
                FrpMessage::StartWorkConn(s) => {
                    assert!(
                        s.error.contains("no-such-run-r10"),
                        "{wire:?}: detailedErrorsToClient=true 时应回完整原因：{:?}",
                        s.error
                    );
                }
                other => panic!("期望 StartWorkConn，收到 {}", other.name()),
            }
            // 错误帧之后必须优雅关闭：读端应看到 EOF 而不是超时。
            let eof = tokio::time::timeout(Duration::from_secs(2), client.recv_msg())
                .await
                .expect("错误帧之后连接应立即关闭")
                .expect("读取 EOF 失败");
            assert!(eof.is_none(), "{wire:?}: 错误帧之后连接应关闭");
        }
    }

    /// Round 10：`detailedErrorsToClient = false` 时错误帧只回官方摘要文案，
    /// 内部细节（run_id 等）不能外泄；服务端日志仍保留完整原因。
    #[tokio::test]
    async fn rejected_work_conn_error_respects_detailed_errors_to_client() {
        for wire in [WireVersion::V1, WireVersion::V2] {
            let registry = Arc::new(Registry::unlimited());
            let (server_io, client_io) = tokio::io::duplex(64 * 1024);
            let server = FrpConn::new(Box::pin(server_io), wire);
            let mut client = FrpConn::new(Box::pin(client_io), wire);
            let cfg = ServerConfig {
                detailed_errors_to_client: false,
                ..Default::default()
            };

            let err = handle_work(
                server,
                NewWorkConn {
                    run_id: "hidden-run-id".into(),
                    ..Default::default()
                },
                &registry.security(),
                registry.clone(),
                "127.0.0.1:40000".parse().unwrap(),
                &cfg,
            )
            .await
            .expect_err("未知 run_id 的工作连接必须被拒");
            assert!(err.to_string().contains("hidden-run-id"));

            let reply = tokio::time::timeout(Duration::from_secs(2), client.recv_msg())
                .await
                .expect("等待 StartWorkConn 错误帧超时")
                .expect("读取错误帧失败")
                .expect("错误帧之前连接不应关闭");
            match reply {
                FrpMessage::StartWorkConn(s) => {
                    assert_eq!(
                        s.error, WORK_CONN_ERROR_SUMMARY,
                        "{wire:?}: detailedErrorsToClient=false 时只应回摘要"
                    );
                    assert!(
                        !s.error.contains("hidden-run-id"),
                        "{wire:?}: 脱敏后不能带内部 run_id"
                    );
                }
                other => panic!("期望 StartWorkConn，收到 {}", other.name()),
            }
        }
    }

    /// Round 12：控制会话协商出的 v1 `udp_large` 必须落到服务端工作连接上，
    /// 否则 65,507 B 的二进制 UDP 帧会被 10,240 的入站上限拒掉。
    #[tokio::test]
    async fn work_conn_inherits_v1_udp_large_cap() {
        let registry = Arc::new(Registry::unlimited());
        let caps = frpx_common::frp::msg::FrpxCaps {
            udp_binary: true,
            udp_large: true,
            ..Default::default()
        };
        let provider = test_client_with_caps("udp-large-run", "bob", &registry, caps, true);
        assert!(registry.insert(provider.clone()).is_some(), "登记客户端");

        let (server_io, peer_io) = tokio::io::duplex(256 * 1024);
        let server_conn = FrpConn::new(Box::pin(server_io), WireVersion::V1);
        handle_work(
            server_conn,
            NewWorkConn {
                run_id: "udp-large-run".into(),
                ..Default::default()
            },
            &registry.security(),
            registry.clone(),
            "127.0.0.1:40000".parse().unwrap(),
            &ServerConfig::default(),
        )
        .await
        .expect("工作连接应进入空闲池");

        let mut work = provider.acquire_work_conn().await.expect("应取到工作连接");
        assert!(work.conn.udp_is_binary(), "工作连接应继承 udp_binary");
        assert!(work.conn.udp_large_cap(), "工作连接应继承 udp_large");
        assert_eq!(
            work.conn.v1_max_msg_len(),
            frpx_common::frp::v1::LARGE_UDP_MAX_MSG_LENGTH
        );

        // 对端发 65,507 B 的二进制 UDP 帧：服务端工作连接必须完整收到。
        let mut peer = FrpConn::new(Box::pin(peer_io), WireVersion::V1);
        peer.set_v1_udp_binary(true);
        peer.set_udp_large(true);
        let payload: Vec<u8> = (0..frpx_common::frp::msg::MAX_UDP_PAYLOAD_SIZE)
            .map(|i| (i % 251) as u8)
            .collect();
        let pkt = frpx_common::frp::msg::UdpPacket::new(
            &payload,
            &"[2001:db8::1]:65535".parse().unwrap(),
        );
        peer.send_msg(&FrpMessage::UdpPacket(pkt.clone()))
            .await
            .unwrap();
        let got = tokio::time::timeout(Duration::from_secs(5), work.conn.recv_msg())
            .await
            .expect("等待 65,507 B 工作帧超时")
            .expect("读取 65,507 B 工作帧失败")
            .expect("应收到 UdpPacket");
        match got {
            FrpMessage::UdpPacket(got) => assert_eq!(got, pkt),
            other => panic!("期望 UdpPacket，收到 {}", other.name()),
        }
    }

    /// Round 12：SUDP 的 visitor 连接与 provider 工作连接都要继承 v1
    /// `udp_large`；65,507 B 的 UdpPacket 能经 `handle_visitor` +
    /// `spawn_sudp_bridge` 完整中继（两端各 66,060 的消息上限）。
    #[tokio::test]
    async fn sudp_conns_inherit_v1_udp_large_and_relay_65507() {
        let registry = Arc::new(Registry::unlimited());
        let caps = frpx_common::frp::msg::FrpxCaps {
            udp_binary: true,
            udp_large: true,
            ..Default::default()
        };
        let provider =
            test_client_with_caps("provider-large-run", "bob", &registry, caps.clone(), true);
        let peer: SocketAddr = "198.51.100.7:45678".parse().unwrap();
        let run =
            drive_visitor_with_caps("sudp", peer, registry, provider, caps, true, false).await;

        let mut visitor_conn = run.visitor_conn;
        let mut provider_conn = run.provider_conn;
        for c in [&mut visitor_conn, &mut provider_conn] {
            c.set_v1_udp_binary(true);
            c.set_udp_large(true);
        }
        let payload: Vec<u8> = (0..frpx_common::frp::msg::MAX_UDP_PAYLOAD_SIZE)
            .map(|i| (i % 251) as u8)
            .collect();
        let pkt =
            frpx_common::frp::msg::UdpPacket::new(&payload, &"203.0.113.9:40001".parse().unwrap());
        visitor_conn
            .send_msg(&FrpMessage::UdpPacket(pkt.clone()))
            .await
            .expect("visitor 侧发 65,507 B 不应报错");
        let got = tokio::time::timeout(Duration::from_secs(10), provider_conn.recv_msg())
            .await
            .expect("等待 provider 收到 65,507 B 超时")
            .expect("provider 读取 65,507 B 失败")
            .expect("应收到 UdpPacket");
        match got {
            FrpMessage::UdpPacket(got) => {
                assert_eq!(
                    got.payload().len(),
                    frpx_common::frp::msg::MAX_UDP_PAYLOAD_SIZE
                );
                assert_eq!(got, pkt);
            }
            other => panic!("期望 UdpPacket，收到 {}", other.name()),
        }
        drop(visitor_conn);
        drop(provider_conn);
        run.task.await.unwrap().expect("handle_visitor 应成功返回");
    }

    /// Round 12：`handle_visitor` 在 `use_encryption` 时会用 `ProxyStream`
    /// 重建 visitor `FrpConn`；重建后必须恢复 v1 `udp_large` 上限，否则
    /// 65,507 B 帧会在解密后的 `take_msg` 被 10,240 拒掉、SUDP 中继中断。
    #[tokio::test]
    async fn sudp_visitor_v1_udp_large_survives_encryption_wrap() {
        let registry = Arc::new(Registry::unlimited());
        let caps = frpx_common::frp::msg::FrpxCaps {
            udp_binary: true,
            udp_large: true,
            ..Default::default()
        };
        let provider =
            test_client_with_caps("provider-enc-large", "bob", &registry, caps.clone(), true);
        let peer: SocketAddr = "198.51.100.8:45679".parse().unwrap();
        let run = drive_visitor_with_caps("sudp", peer, registry, provider, caps, true, true).await;

        // 测试侧：visitor 连接已在 drive_visitor_with_caps 里按服务端同样的
        // ProxyStream 包装；provider 侧无加密（只是普通 UdpPacket 帧）。
        let mut visitor_conn = run.visitor_conn;
        let mut provider_conn = run.provider_conn;
        for c in [&mut visitor_conn, &mut provider_conn] {
            c.set_v1_udp_binary(true);
            c.set_udp_large(true);
        }
        let payload: Vec<u8> = (0..frpx_common::frp::msg::MAX_UDP_PAYLOAD_SIZE)
            .map(|i| (i % 247) as u8)
            .collect();
        let pkt =
            frpx_common::frp::msg::UdpPacket::new(&payload, &"203.0.113.10:40002".parse().unwrap());
        visitor_conn
            .send_msg(&FrpMessage::UdpPacket(pkt.clone()))
            .await
            .expect("加密 visitor 连接发 65,507 B 不应报错");
        let got = tokio::time::timeout(Duration::from_secs(10), provider_conn.recv_msg())
            .await
            .expect("等待 provider 收到加密转发的 65,507 B 超时")
            .expect("provider 读取加密转发帧失败")
            .expect("应收到 UdpPacket");
        match got {
            FrpMessage::UdpPacket(got) => {
                assert_eq!(
                    got.payload().len(),
                    frpx_common::frp::msg::MAX_UDP_PAYLOAD_SIZE
                );
                assert_eq!(got, pkt);
            }
            other => panic!("期望 UdpPacket，收到 {}", other.name()),
        }
        drop(visitor_conn);
        drop(provider_conn);
        run.task.await.unwrap().expect("handle_visitor 应成功返回");
    }

    /// Round 12：走完整的 UDP 代理服务端路径（`udp_proxy::spawn` → `run_session`）：
    /// 协商了 v1 `udp_large` 的客户端能用 binary 帧承载 65,507 B 的访客 UDP 数据报，
    /// 回程同样不被 10,240 截断。
    #[tokio::test]
    #[cfg_attr(
        target_os = "macos",
        ignore = "macOS 默认 net.inet.udp.maxdgram=9216，访客侧无法发送 65,507 B 的 UDP 数据报（EMSGSIZE）；Linux/Windows 覆盖该上限"
    )]
    async fn udp_proxy_session_v1_udp_large_relays_65507_end_to_end() {
        let registry = Arc::new(Registry::unlimited());
        let caps = frpx_common::frp::msg::FrpxCaps {
            udp_binary: true,
            udp_large: true,
            ..Default::default()
        };
        let provider = test_client_with_caps("udp-proxy-large-run", "bob", &registry, caps, true);
        assert!(registry.insert(provider.clone()).is_some());

        // 服务端预放一条按 `handle_work` 同样方式设置过能力的 v1 工作连接。
        let (work_srv, work_peer) = tokio::io::duplex(256 * 1024);
        let mut work_conn = FrpConn::new(Box::pin(work_srv), WireVersion::V1);
        work_conn.set_udp_codec(provider.udp_codec_is_binary());
        work_conn.set_udp_large(provider.caps().udp_large);
        assert!(provider.submit_work(WorkItem::new(work_conn)).is_none());

        let udp = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let udp_addr = udp.local_addr().unwrap();
        let server_task = crate::udp_proxy::spawn(
            udp,
            "bob.udp-large".to_string(),
            provider.clone(),
            registry.security(),
            frpx_common::frp::msg::MAX_UDP_PAYLOAD_SIZE,
            registry.metrics(),
        );

        // 测试侧扮演 frpc：握手后的 v1 工作连接，binary + large。
        let mut peer = FrpConn::new(Box::pin(work_peer), WireVersion::V1);
        peer.set_v1_udp_binary(true);
        peer.set_udp_large(true);
        let start = tokio::time::timeout(Duration::from_secs(5), peer.recv_msg())
            .await
            .expect("等待 StartWorkConn 超时")
            .expect("读取 StartWorkConn 失败")
            .expect("应收到 StartWorkConn");
        match start {
            FrpMessage::StartWorkConn(s) => assert_eq!(s.proxy_name, "bob.udp-large"),
            other => panic!("期望 StartWorkConn，收到 {}", other.name()),
        }

        // 访客发 65,507 B UDP 数据报（IPv4 UDP 最大载荷）。
        let visitor = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let visitor_addr = visitor.local_addr().unwrap();
        let payload: Vec<u8> = (0..frpx_common::frp::msg::MAX_UDP_PAYLOAD_SIZE)
            .map(|i| (i % 251) as u8)
            .collect();
        visitor.send_to(&payload, udp_addr).await.unwrap();

        // 服务端 → 客户端：完整 65,507 B 二进制 UdpPacket（未被 10,240 截断）。
        let got = tokio::time::timeout(Duration::from_secs(10), peer.recv_msg())
            .await
            .expect("等待 65,507 B UdpPacket 超时")
            .expect("读取 65,507 B UdpPacket 失败")
            .expect("应收到 UdpPacket");
        let pkt = match got {
            FrpMessage::UdpPacket(pkt) => pkt,
            other => panic!("期望 UdpPacket，收到 {}", other.name()),
        };
        assert_eq!(
            pkt.payload().len(),
            frpx_common::frp::msg::MAX_UDP_PAYLOAD_SIZE
        );
        assert_eq!(pkt.payload(), &payload[..]);
        assert_eq!(
            pkt.remote_addr.as_ref().and_then(|a| a.to_socket()),
            Some(visitor_addr),
            "remote_addr 应是访客 UDP 地址"
        );

        // 客户端 → 访客：用服务端给出的 remote_addr 回 65,507 B，服务端原样回写。
        let reply: Vec<u8> = (0..frpx_common::frp::msg::MAX_UDP_PAYLOAD_SIZE)
            .map(|i| (i % 249) as u8)
            .collect();
        let mut reply_pkt = frpx_common::frp::msg::UdpPacket::new(&reply, &visitor_addr);
        reply_pkt.remote_addr = pkt.remote_addr.clone();
        peer.send_msg(&FrpMessage::UdpPacket(reply_pkt))
            .await
            .unwrap();
        let mut buf = vec![0u8; frpx_common::frp::msg::MAX_UDP_PAYLOAD_SIZE];
        let (n, from) = tokio::time::timeout(Duration::from_secs(10), visitor.recv_from(&mut buf))
            .await
            .expect("等待访客收到 65,507 B 回包超时")
            .expect("访客读 UDP 回包失败");
        assert_eq!(n, frpx_common::frp::msg::MAX_UDP_PAYLOAD_SIZE);
        assert_eq!(&buf[..n], &reply[..]);
        assert_eq!(from, udp_addr);

        server_task.abort();
    }

    // -----------------------------------------------------------------------
    // Round 21 extra x32：visitor 配对必须受 `max_pending_per_client` 约束
    // -----------------------------------------------------------------------

    fn pending_limited_registry() -> Arc<Registry> {
        Arc::new(Registry::new(crate::registry::ServerLimits {
            max_pending_per_client: 1,
            ..Default::default()
        }))
    }

    /// 同 [`test_client`]，但可指定 `userConnTimeout`，便于测「等待超时后
    /// 待配对名额归还」。
    fn test_client_with_user_timeout(
        run_id: &str,
        user: &str,
        registry: &Registry,
        user_conn_timeout: Duration,
    ) -> Arc<ClientState> {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        std::mem::forget(rx);
        let (conn_limit, backlog, proxy_limit) = registry.limits().per_client();
        Arc::new(ClientState::new(
            run_id.into(),
            run_id.into(),
            user.into(),
            tx,
            Duration::from_secs(60),
            user_conn_timeout,
            frpx_common::frp::msg::FrpxCaps::default(),
            false,
            WireVersion::V1,
            conn_limit,
            backlog,
            0,
            proxy_limit,
            "127.0.0.1".parse().unwrap(),
        ))
    }

    /// 为 `provider` 注册一条 visitor 表项。
    fn register_visitor_for(
        registry: &Arc<Registry>,
        provider: &Arc<ClientState>,
        proxy_type: &str,
    ) {
        registry
            .visitors
            .register(VisitorEntry {
                proxy_name: format!("bob.{proxy_type}"),
                secret_key: "visitor-secret".into(),
                allow_users: vec![],
                provider_user: "bob".into(),
                client: provider.clone(),
                proxy_type: proxy_type.into(),
            })
            .expect("注册 visitor 条目");
    }

    /// 起一条 visitor 连接（`bob` 身份），返回测试侧连接与 `handle_visitor` 任务。
    async fn spawn_visitor(
        proxy_type: &str,
        registry: &Arc<Registry>,
        peer: SocketAddr,
    ) -> (FrpConn, tokio::task::JoinHandle<Result<()>>) {
        let visitor_run_id = "visitor-run";
        let visitor = test_client(visitor_run_id, "bob", registry);
        let _ = registry.insert(visitor);

        let (vis_srv, vis_peer) = tokio::io::duplex(256 * 1024);
        let server_conn = FrpConn::new(Box::pin(vis_srv), WireVersion::V1);
        let visitor_conn = FrpConn::new(Box::pin(vis_peer), WireVersion::V1);

        let ts = frpx_common::util::now_unix_secs() as i64;
        let msg = NewVisitorConn {
            run_id: visitor_run_id.into(),
            proxy_name: format!("bob.{proxy_type}"),
            sign_key: auth_key("visitor-secret", ts),
            timestamp: ts,
            ..Default::default()
        };
        let registry = registry.clone();
        let task = tokio::spawn(async move {
            handle_visitor(
                server_conn,
                msg,
                registry,
                Arc::new(ServerConfig::default()),
                peer,
                None,
            )
            .await
        });
        (visitor_conn, task)
    }

    /// 读取 `NewVisitorConnResp`（不要求 `error` 为空）。
    async fn recv_visitor_resp(conn: &mut FrpConn) -> NewVisitorConnResp {
        let msg = tokio::time::timeout(Duration::from_secs(3), conn.recv_msg())
            .await
            .expect("等待 NewVisitorConnResp 超时")
            .expect("读取 NewVisitorConnResp 失败")
            .expect("应收到 NewVisitorConnResp");
        match msg {
            FrpMessage::NewVisitorConnResp(resp) => resp,
            other => panic!("期望 NewVisitorConnResp，收到 {}", other.name()),
        }
    }

    /// **回归**：`max_pending_per_client = 1` 时，第二个等待 provider 工作连接
    /// 的 visitor 必须立刻被拒，而不是无限排队。
    ///
    /// 旧行为：`handle_visitor` 直接 `acquire_work_conn()`，从不
    /// `try_acquire_backlog`，所以任意多个 visitor 全都被接受（回 success），
    /// 各自占住 visitor 连接 / `ConnSlot` / task 直到 `userConnTimeout`。
    #[tokio::test]
    async fn visitor_pending_limit_rejects_excess_stcp_xtcp_sudp() {
        for proxy_type in ["stcp", "xtcp", "sudp"] {
            let registry = pending_limited_registry();
            // 300ms 让超时段落不用等默认 10s。
            let provider = test_client_with_user_timeout(
                "provider-run",
                "bob",
                &registry,
                Duration::from_millis(300),
            );
            register_visitor_for(&registry, &provider, proxy_type);
            let peer: SocketAddr = "198.51.100.7:45678".parse().unwrap();

            // 1) 没有工作连接：第一条 visitor 被接受并等在池外，占住唯一待配对名额。
            let (mut first_visitor, first_task) = spawn_visitor(proxy_type, &registry, peer).await;
            let first_resp = recv_visitor_resp(&mut first_visitor).await;
            assert_eq!(first_resp.error, "", "{proxy_type}: 第一条 visitor 应通过");
            assert!(
                provider.try_acquire_backlog().is_none(),
                "{proxy_type}: 等待中的 visitor 必须占用待配对名额"
            );

            // 2) 第二个 visitor：名额已满 ⇒ 立即回 server is busy 并关闭，不再排队。
            let before_conns_rejected = registry.metrics().conns_rejected.get();
            let before_visitor_rejected = registry.metrics().visitor_rejected.get();
            let (mut second_visitor, second_task) =
                spawn_visitor(proxy_type, &registry, peer).await;
            let second_resp = recv_visitor_resp(&mut second_visitor).await;
            assert!(
                second_resp.error.contains("server is busy"),
                "{proxy_type}: 待配对队列满应回 server is busy，实际：{:?}",
                second_resp.error
            );
            assert!(
                second_resp.error.contains("pending"),
                "{proxy_type}: 文案应点明是待配对名额：{:?}",
                second_resp.error
            );
            let err = tokio::time::timeout(Duration::from_secs(2), second_task)
                .await
                .expect("被拒的 visitor 任务应立刻结束")
                .expect("handle_visitor 任务不应 panic");
            assert!(err.is_err(), "{proxy_type}: 第二条 visitor 必须被拒");
            assert_eq!(
                registry.metrics().conns_rejected.get(),
                before_conns_rejected + 1,
                "{proxy_type}: 待配对满的拒绝必须计入 conns_rejected"
            );
            assert_eq!(
                registry.metrics().visitor_rejected.get(),
                before_visitor_rejected + 1,
                "{proxy_type}: 待配对满的拒绝必须计入 visitor_rejected"
            );
            assert!(
                provider.try_acquire_backlog().is_none(),
                "{proxy_type}: 被拒方不得归还第一条 visitor 占用的名额"
            );

            // 3) provider 补一条工作连接：第一条配对成功，名额随之归还。
            let (work_srv, work_peer) = tokio::io::duplex(256 * 1024);
            let mut work = FrpConn::new(Box::pin(work_srv), WireVersion::V1);
            let mut work_peer = FrpConn::new(Box::pin(work_peer), WireVersion::V1);
            work.set_udp_codec(provider.udp_codec_is_binary());
            work.set_udp_large(provider.caps().udp_large);
            assert!(
                provider.submit_work(WorkItem::new(work)).is_none(),
                "无排队用户时工作连接应进入空闲池"
            );
            let start = tokio::time::timeout(Duration::from_secs(3), work_peer.recv_msg())
                .await
                .expect("等待配对后的 StartWorkConn 超时")
                .expect("读取 StartWorkConn 失败")
                .expect("应收到 StartWorkConn");
            match start {
                FrpMessage::StartWorkConn(s) => {
                    assert_eq!(s.proxy_name, format!("bob.{proxy_type}"))
                }
                other => panic!("期望 StartWorkConn，收到 {}", other.name()),
            }
            tokio::time::timeout(Duration::from_secs(3), first_task)
                .await
                .expect("第一条 visitor 配对后应返回")
                .expect("handle_visitor 任务不应 panic")
                .expect("第一条 visitor 配对应成功");
            assert!(
                provider.try_acquire_backlog().is_some(),
                "{proxy_type}: 配对成功后待配对名额应归还"
            );

            // 4) 再来的 visitor 又能等待；等满 userConnTimeout 后名额再次归还。
            let (mut third_visitor, third_task) = spawn_visitor(proxy_type, &registry, peer).await;
            let third_resp = recv_visitor_resp(&mut third_visitor).await;
            assert_eq!(
                third_resp.error, "",
                "{proxy_type}: 名额归还后新的 visitor 应被接受"
            );
            assert!(
                provider.try_acquire_backlog().is_none(),
                "{proxy_type}: 超时等待中的 visitor 应占住名额"
            );
            let err = tokio::time::timeout(Duration::from_secs(3), third_task)
                .await
                .expect("等待 userConnTimeout 超时")
                .expect("handle_visitor 任务不应 panic");
            assert!(err.is_err(), "{proxy_type}: 等不到工作连接应超时退出");
            assert!(
                provider.try_acquire_backlog().is_some(),
                "{proxy_type}: 等待超时后待配对名额必须归还"
            );

            drop((work_peer, first_visitor, second_visitor, third_visitor));
        }
    }

    /// 池里已有空闲工作连接时 visitor 立即配对、不占待配对名额；不能因为别处
    /// 已占满 `max_pending_per_client` 而误拒（与 vhost `wait_work_conn` 一致）。
    #[tokio::test]
    async fn visitor_with_idle_work_conn_needs_no_pending_permit() {
        let registry = pending_limited_registry();
        let provider = test_client("provider-run", "bob", &registry);
        register_visitor_for(&registry, &provider, "stcp");
        let peer: SocketAddr = "198.51.100.7:45678".parse().unwrap();

        // 待配对名额已被占满（模拟队列里已有一条在等）。
        let held = provider.try_acquire_backlog().expect("占住唯一待配对名额");
        // 但池里已有一条空闲工作连接，visitor 可以立刻配对、无需入队。
        let (work_srv, work_peer) = tokio::io::duplex(256 * 1024);
        let mut work = FrpConn::new(Box::pin(work_srv), WireVersion::V1);
        let mut work_peer = FrpConn::new(Box::pin(work_peer), WireVersion::V1);
        work.set_udp_codec(provider.udp_codec_is_binary());
        work.set_udp_large(provider.caps().udp_large);
        assert!(
            provider.submit_work(WorkItem::new(work)).is_none(),
            "空闲工作连接应进入池"
        );
        assert_eq!(provider.idle_work_conns(), 1);

        let (mut visitor_conn, task) = spawn_visitor("stcp", &registry, peer).await;
        let resp = recv_visitor_resp(&mut visitor_conn).await;
        assert_eq!(
            resp.error, "",
            "池里已有空闲工作连接时不能因待配对名额满而误拒: {:?}",
            resp.error
        );
        let start = tokio::time::timeout(Duration::from_secs(3), work_peer.recv_msg())
            .await
            .expect("等待 StartWorkConn 超时")
            .expect("读取 StartWorkConn 失败")
            .expect("应收到 StartWorkConn");
        assert!(matches!(start, FrpMessage::StartWorkConn(_)));
        tokio::time::timeout(Duration::from_secs(3), task)
            .await
            .expect("visitor 配对后应返回")
            .expect("handle_visitor 任务不应 panic")
            .expect("已有空闲工作连接应配对成功");
        drop(held);
    }

    // -----------------------------------------------------------------------
    // Round 21 验证低危：长名 visitor 拒绝回包必须装进当前线协议上限并到达
    // -----------------------------------------------------------------------

    #[test]
    fn shorten_visitor_error_name_只缩短长名() {
        let long = format!("alice.{}", "n".repeat(60_000));
        let detail = format!("visitor connection of [{long}] user not allowed");
        let shown = shorten_visitor_error_name(detail, &long);
        assert!(
            shown.contains("user not allowed"),
            "缩短名字后仍应保留完整拒绝原因"
        );
        assert!(shown.contains('…'), "长名应带省略号：{shown}");
        assert!(!shown.contains(&long), "error 不得再重复 60 KB 完整名字");
        assert!(
            shown.len() < 512,
            "缩短后的 error 应远小于帧上限，实际 {} 字节",
            shown.len()
        );

        let short = "alice.web";
        let detail = format!("visitor connection of [{short}] user not allowed");
        assert_eq!(
            shorten_visitor_error_name(detail.clone(), short),
            detail,
            "短名的拒绝文案必须逐字不变"
        );
    }

    #[test]
    fn fit_visitor_conn_resp_正常大小原样返回() {
        let resp = NewVisitorConnResp {
            proxy_name: "alice.web".into(),
            error: "visitor connection failed".into(),
        };
        let fitted = fit_visitor_conn_resp(resp.clone(), 1024);
        assert_eq!(fitted.proxy_name, resp.proxy_name);
        assert_eq!(fitted.error, resp.error);
    }

    #[test]
    fn fit_visitor_conn_resp_优先保留完整_error_只截短_proxy_name() {
        let name = "n".repeat(400);
        let error = "visitor connection of [alice.web] user not allowed".to_string();
        let full = NewVisitorConnResp {
            proxy_name: name.clone(),
            error: error.clone(),
        };
        let full_len = serde_json::to_vec(&full).unwrap().len();
        // 留出的空间足以放下完整 error（~60 B），但放不下完整长名。
        let limit = full_len - 30;
        let fitted = fit_visitor_conn_resp(full, limit);
        assert_eq!(
            fitted.error, error,
            "visitor 客户端只靠 error 判定拒绝，必须完整保留"
        );
        assert!(fitted.proxy_name.len() < name.len(), "proxy_name 应被截短");
        assert!(
            name.starts_with(&fitted.proxy_name),
            "应保留 proxy_name 的合法前缀"
        );
        assert!(visitor_resp_fits(&fitted, limit));
    }

    #[test]
    fn fit_visitor_conn_resp_error_自身超限时截到非空且_utf8_合法前缀() {
        let error = "拒绝原因".repeat(100);
        let full = NewVisitorConnResp {
            proxy_name: "n".repeat(200),
            error: error.clone(),
        };
        // 空 proxy_name + 完整 error（~1,228 B）都放不下，只能截断 error。
        let limit = 101;
        let fitted = fit_visitor_conn_resp(full, limit);
        assert!(
            fitted.proxy_name.is_empty(),
            "放不下完整 error 时应让出 proxy_name"
        );
        assert!(
            !fitted.error.is_empty(),
            "error 绝不能截成空串（会被当成成功）"
        );
        assert!(fitted.error.len() < error.len(), "error 应被截短");
        assert!(error.starts_with(&fitted.error), "截断必须落在字符边界");
        assert_eq!(
            fitted.error.chars().count() * 3,
            fitted.error.len(),
            "不得切出半个 UTF-8 字符"
        );
        assert!(visitor_resp_fits(&fitted, limit));
    }

    #[test]
    fn fit_visitor_conn_resp_极小上限也不_panic() {
        let resp = NewVisitorConnResp {
            proxy_name: "n".repeat(100),
            error: "x".repeat(100),
        };
        for limit in [0usize, 10, 28, 40, 100, 200] {
            let fitted = fit_visitor_conn_resp(resp.clone(), limit);
            if limit >= 28 {
                assert!(visitor_resp_fits(&fitted, limit), "limit={limit}");
            }
        }
    }

    /// 旧实现：60 KB 名字的 allow_users 详细拒绝文案（error 里又重复一次名字）
    /// 让回包 ~120 KB；`reject_with` 把 `send_msg` 的 Err 静默丢掉并 shutdown，
    /// 对端只读到 EOF。现在 v1（默认 10,240 / `udp_large` 66,060）与 v2
    /// （65,534）都必须收到带完整拒绝原因、且消息体不超限的 `NewVisitorConnResp`。
    #[tokio::test]
    async fn reject_with_长名拒绝回包_v1_v2_都装得下且到达对端() {
        for (wire, limit, name_bytes) in [
            (
                WireVersion::V1,
                frpx_common::frp::v1::DEFAULT_MAX_MSG_LENGTH as usize,
                9_000usize,
            ),
            (
                WireVersion::V1,
                frpx_common::frp::v1::LARGE_UDP_MAX_MSG_LENGTH as usize,
                60_000usize,
            ),
            (
                WireVersion::V2,
                frpx_common::frp::wire::MAX_FRAME_PAYLOAD - 2,
                60_000usize,
            ),
        ] {
            let registry = Registry::unlimited();
            let name = format!("alice.{}", "n".repeat(name_bytes));
            let (server_io, peer_io) = tokio::io::duplex(limit * 4);
            let mut server = FrpConn::new(Box::pin(server_io), wire);
            let mut peer = FrpConn::new(Box::pin(peer_io), wire);
            if wire == WireVersion::V1 {
                server.set_v1_max_msg_len(limit as i64);
                peer.set_v1_max_msg_len(limit as i64);
            }

            let err = reject_with(
                &mut server,
                &name,
                format!("visitor connection of [{name}] user [guest] not allowed"),
                &registry,
                Some(format!("visitor connection of [{name}] user not allowed")),
            )
            .await
            .expect_err("必须拒绝");
            assert!(
                err.to_string().contains("user [guest] not allowed"),
                "服务端日志仍须保留完整详情"
            );

            let Some(FrpMessage::NewVisitorConnResp(resp)) =
                peer.recv_msg().await.expect("读取响应")
            else {
                panic!("wire={wire:?}: 旧实现超限后静默丢弃，对端没收到 NewVisitorConnResp");
            };
            assert!(
                resp.error.contains("user not allowed"),
                "wire={wire:?}: 回包应带完整拒绝原因：{:?}",
                resp.error
            );
            assert_eq!(
                resp.proxy_name, name,
                "wire={wire:?}: error 缩短后应保留完整 proxy_name"
            );
            let body_len = FrpMessage::NewVisitorConnResp(resp.clone())
                .encode_body()
                .unwrap()
                .len();
            assert!(
                body_len <= limit,
                "wire={wire:?}: 回包 {body_len} 字节超过上限 {limit}"
            );
        }
    }

    // ------------------------------------------------------------------
    // Round 23：additionalScopes（token + OIDC）与 OIDC 默认工作连接认证
    // ------------------------------------------------------------------

    fn oidc_test_registry(
        scopes: &[&str],
        run_id: &str,
        caps: frpx_common::frp::msg::FrpxCaps,
        verifier: &Arc<frpx_common::auth::oidc::OidcVerifier>,
    ) -> Arc<Registry> {
        let mut cfg = ServerConfig::default();
        cfg.auth.method = frpx_common::security::AuthMethod::Oidc;
        cfg.auth.oidc.issuer = "https://idp.test".into();
        cfg.auth.additional_scopes = scopes.iter().map(|s| s.to_string()).collect();
        let registry = Arc::new(Registry::unlimited());
        let sec = crate::guard::SecurityContext::from_config(&cfg).expect("构造 OIDC 安全上下文");
        *sec.auth.write().unwrap_or_else(|e| e.into_inner()) =
            frpx_common::security::AuthProvider::Oidc(verifier.clone());
        registry.set_security(Arc::new(sec));
        let client = test_client_with_caps(run_id, "victim", &registry, caps, false);
        assert!(registry.insert(client).is_some(), "登记客户端");
        registry
    }

    fn token_test_registry(
        token: &str,
        scopes: &[&str],
        run_id: &str,
        caps: frpx_common::frp::msg::FrpxCaps,
    ) -> Arc<Registry> {
        let mut cfg = ServerConfig {
            token: token.into(),
            ..Default::default()
        };
        cfg.auth.additional_scopes = scopes.iter().map(|s| s.to_string()).collect();
        let registry = Arc::new(Registry::unlimited());
        registry.set_security(Arc::new(
            crate::guard::SecurityContext::from_config(&cfg).expect("构造 token 安全上下文"),
        ));
        let client = test_client_with_caps(run_id, "victim", &registry, caps, false);
        assert!(registry.insert(client).is_some(), "登记客户端");
        registry
    }

    async fn handle_work_for_auth(
        registry: &Arc<Registry>,
        run_id: &str,
        privilege_key: &str,
        timestamp: i64,
        peer: &str,
    ) -> Result<()> {
        let (server_io, _client_io) = tokio::io::duplex(64 * 1024);
        handle_work(
            FrpConn::new(Box::pin(server_io), WireVersion::V1),
            NewWorkConn {
                run_id: run_id.into(),
                privilege_key: privilege_key.into(),
                timestamp,
                ..Default::default()
            },
            &registry.security(),
            registry.clone(),
            peer.parse().expect("peer"),
            &ServerConfig::default(),
        )
        .await
    }

    /// Round 23 config-auth F1：token 模式 + `NewWorkConns` 时，空凭证不能
    /// 被"同源 IP"/能力位回退放行 —— 官方比对 `auth_key(token, ts)` 与 `""`
    /// 同样失败；凭证还必须新鲜。
    #[tokio::test]
    async fn round23_token_new_work_conns_scope_requires_proof_with_freshness() {
        let token = "r23-workconn-secret";
        let now = frpx_common::util::now_unix_secs() as i64;
        let plain = frpx_common::frp::msg::FrpxCaps::default();

        // 空凭证：同源 IP、未声明能力位（官方 frpc 形态）也必须拒。
        for (run, peer) in [
            ("run-nwc-empty-same", "127.0.0.1:40000"),
            ("run-nwc-empty-other", "198.51.100.7:45678"),
        ] {
            let registry = token_test_registry(token, &["NewWorkConns"], run, plain.clone());
            let err = handle_work_for_auth(&registry, run, "", 0, peer)
                .await
                .expect_err("NewWorkConns 开启时空凭证必须被拒");
            assert!(
                err.to_string()
                    .contains("token in NewWorkConn doesn't match token from configuration"),
                "应返回官方 NewWorkConn 错误：{err:#}"
            );
        }

        // 垃圾凭证。
        let registry = token_test_registry(token, &["NewWorkConns"], "run-nwc-bad", plain.clone());
        let err = handle_work_for_auth(&registry, "run-nwc-bad", "garbage", now, "127.0.0.1:40000")
            .await
            .expect_err("垃圾凭证必须被拒");
        assert!(err.to_string().contains("token in NewWorkConn"), "{err:#}");

        // 内容正确但时间戳过期（重放）：拒。
        let stale_ts = now - 3600;
        let stale = auth_key(token, stale_ts);
        let registry =
            token_test_registry(token, &["NewWorkConns"], "run-nwc-stale", plain.clone());
        let err = handle_work_for_auth(
            &registry,
            "run-nwc-stale",
            &stale,
            stale_ts,
            "127.0.0.1:40000",
        )
        .await
        .expect_err("过期凭证必须被拒");
        assert!(err.to_string().contains("偏差"), "{err:#}");

        // 正确且新鲜的凭证：即使不同源 IP 也接受（凭证已认证，不依赖 IP）。
        let key = auth_key(token, now);
        let registry = token_test_registry(token, &["NewWorkConns"], "run-nwc-good", plain);
        handle_work_for_auth(&registry, "run-nwc-good", &key, now, "198.51.100.7:45678")
            .await
            .expect("正确凭证应被接受");
    }

    /// Round 23：token 模式默认 scope（不带凭证的官方 frpc 互通）不能回归。
    #[tokio::test]
    async fn round23_token_default_scope_keeps_official_interop_and_claim_gate() {
        let token = "r23-default-token";
        let now = frpx_common::util::now_unix_secs() as i64;
        let plain = frpx_common::frp::msg::FrpxCaps::default();
        let cred = frpx_common::frp::msg::FrpxCaps {
            work_conn_cred: true,
            ..Default::default()
        };

        // 官方 frpc（无凭证、无能力位）+ 同源 IP ⇒ 放行；异源 ⇒ 拒。
        let registry = token_test_registry(token, &[], "run-def-official", plain.clone());
        handle_work_for_auth(&registry, "run-def-official", "", 0, "127.0.0.1:40000")
            .await
            .expect("官方默认同源空凭证应放行");
        let registry = token_test_registry(token, &[], "run-def-other", plain.clone());
        assert!(
            handle_work_for_auth(&registry, "run-def-other", "", 0, "198.51.100.7:45678")
                .await
                .is_err(),
            "异源空凭证必须被拒"
        );

        // 声明 workConnCred 的会话空凭证 ⇒ 拒。
        let registry = token_test_registry(token, &[], "run-def-caps", cred);
        assert!(
            handle_work_for_auth(&registry, "run-def-caps", "", 0, "127.0.0.1:40000")
                .await
                .is_err(),
            "声明 workConnCred 的会话空凭证必须被拒"
        );

        // 非空伪造凭证 ⇒ 拒；非空正确凭证 ⇒ 接受（即使异源 IP）。
        let registry = token_test_registry(token, &[], "run-def-forged", plain.clone());
        assert!(
            handle_work_for_auth(
                &registry,
                "run-def-forged",
                "garbage",
                now,
                "127.0.0.1:40000"
            )
            .await
            .is_err(),
            "非空伪造凭证必须被拒"
        );
        let key = auth_key(token, now);
        let registry = token_test_registry(token, &[], "run-def-good", plain);
        handle_work_for_auth(&registry, "run-def-good", &key, now, "198.51.100.7:45678")
            .await
            .expect("正确凭证应被接受");
    }

    /// Round 23 server-control F1：OIDC 默认配置（`additionalScopes=[]`）下，
    /// 非空（伪造）凭证也必须始终走 `verify_followup`，不能只在
    /// `NewWorkConns` 开启时才验。
    #[tokio::test]
    async fn round23_oidc_default_forged_nonempty_credential_rejected() {
        let verifier =
            frpx_common::auth::oidc::OidcVerifier::new(frpx_common::auth::oidc::ServerOidcConfig {
                issuer: "https://idp.test".into(),
                ..Default::default()
            })
            .expect("构造 OIDC verifier");
        verifier.bind_subject_for_test("run-oidc-forged", "victim");
        let registry = oidc_test_registry(
            &[],
            "run-oidc-forged",
            frpx_common::frp::msg::FrpxCaps::default(),
            &verifier,
        );
        let err = handle_work_for_auth(
            &registry,
            "run-oidc-forged",
            "not-a-valid-oidc-jwt",
            1,
            "127.0.0.1:40000",
        )
        .await
        .expect_err("OIDC 默认配置下伪造凭证必须被拒");
        assert!(
            err.to_string().contains("工作连接凭证复核失败"),
            "应走 verify_followup 拒绝：{err:#}"
        );
    }

    /// Round 23 server-control F1：OIDC 默认配置下的空凭证判据 ——
    /// 声明 `workConnCred` ⇒ 拒；未声明 ⇒ 必须同源 IP（保留官方互通）；
    /// 带正确 JWT ⇒ 验签 + subject 绑定通过，不依赖源 IP。
    #[tokio::test]
    async fn round23_oidc_default_empty_credential_requires_claim_or_same_source_ip() {
        let verifier =
            frpx_common::auth::oidc::OidcVerifier::new(frpx_common::auth::oidc::ServerOidcConfig {
                issuer: "https://idp.test".into(),
                ..Default::default()
            })
            .expect("构造 OIDC verifier");
        let caps_cred = frpx_common::frp::msg::FrpxCaps {
            work_conn_cred: true,
            ..Default::default()
        };

        // 1) 声明 workConnCred（FrpX 客户端）却空凭证 ⇒ 拒（即使同源 IP）。
        verifier.bind_subject_for_test("run-oidc-caps", "victim");
        let registry = oidc_test_registry(&[], "run-oidc-caps", caps_cred, &verifier);
        let err = handle_work_for_auth(&registry, "run-oidc-caps", "", 0, "127.0.0.1:40000")
            .await
            .expect_err("声明 workConnCred 的 OIDC 会话空凭证必须被拒");
        assert!(
            err.to_string().contains("未携带凭证"),
            "应命中能力位判据：{err:#}"
        );

        // 2) 未声明能力位 + 不同源 IP ⇒ 拒（旧实现从任意 IP 接受）。
        verifier.bind_subject_for_test("run-oidc-ip", "victim");
        let registry = oidc_test_registry(
            &[],
            "run-oidc-ip",
            frpx_common::frp::msg::FrpxCaps::default(),
            &verifier,
        );
        let err = handle_work_for_auth(&registry, "run-oidc-ip", "", 0, "198.51.100.7:45678")
            .await
            .expect_err("异源空凭证必须被拒");
        assert!(err.to_string().contains("来源"), "{err:#}");

        // 3) 未声明能力位 + 同源 IP（官方 frpc 默认）⇒ 放行（互通回退保留）。
        verifier.bind_subject_for_test("run-oidc-official", "victim");
        let registry = oidc_test_registry(
            &[],
            "run-oidc-official",
            frpx_common::frp::msg::FrpxCaps::default(),
            &verifier,
        );
        handle_work_for_auth(&registry, "run-oidc-official", "", 0, "127.0.0.1:40000")
            .await
            .expect("官方同源空凭证应放行");

        // 4) 正确 JWT（即使不同源 IP）⇒ 验签 + subject 绑定通过。
        let tok = verifier.issue_token_for_test("victim");
        verifier.bind_subject_for_test("run-oidc-valid", "victim");
        let registry = oidc_test_registry(
            &[],
            "run-oidc-valid",
            frpx_common::frp::msg::FrpxCaps::default(),
            &verifier,
        );
        handle_work_for_auth(&registry, "run-oidc-valid", &tok, 0, "198.51.100.7:45678")
            .await
            .expect("正确 JWT 不依赖源 IP");
    }

    /// Round 23 server-control F1：OIDC + `NewWorkConns` 时，空凭证即使
    /// 同源 IP / 未声明能力位也须拒（官方 `VerifyNewWorkConn` 对 `""` 失败）；
    /// 正确 JWT 仍需 subject 绑定，别的 subject 合法 JWT 也要拒。
    #[tokio::test]
    async fn round23_oidc_new_work_conns_scope_requires_nonempty_proof() {
        let verifier =
            frpx_common::auth::oidc::OidcVerifier::new(frpx_common::auth::oidc::ServerOidcConfig {
                issuer: "https://idp.test".into(),
                ..Default::default()
            })
            .expect("构造 OIDC verifier");
        let tok = verifier.issue_token_for_test("victim");
        let plain = frpx_common::frp::msg::FrpxCaps::default();

        // 空凭证 + 同源 IP + 未声明能力位：scope 开启时必须拒。
        verifier.bind_subject_for_test("run-nwc-empty", "victim");
        let registry =
            oidc_test_registry(&["NewWorkConns"], "run-nwc-empty", plain.clone(), &verifier);
        let err = handle_work_for_auth(&registry, "run-nwc-empty", "", 0, "127.0.0.1:40000")
            .await
            .expect_err("NewWorkConns 开启时 OIDC 空凭证必须被拒");
        assert!(
            err.to_string().contains("工作连接凭证复核失败"),
            "应走 verify_followup 拒绝：{err:#}"
        );

        // 伪造非空凭证：拒。
        verifier.bind_subject_for_test("run-nwc-forged", "victim");
        let registry = oidc_test_registry(
            &["NewWorkConns"],
            "run-nwc-forged",
            plain.clone(),
            &verifier,
        );
        assert!(
            handle_work_for_auth(
                &registry,
                "run-nwc-forged",
                "not-a-valid-oidc-jwt",
                1,
                "127.0.0.1:40000"
            )
            .await
            .is_err(),
            "伪造凭证必须被拒"
        );

        // 正确 JWT + 绑定 subject：不同源 IP 也接受。
        verifier.bind_subject_for_test("run-nwc-valid", "victim");
        let registry =
            oidc_test_registry(&["NewWorkConns"], "run-nwc-valid", plain.clone(), &verifier);
        handle_work_for_auth(&registry, "run-nwc-valid", &tok, 0, "198.51.100.7:45678")
            .await
            .expect("正确 JWT 应被接受");

        // 另一个 subject 的合法 JWT：subject 绑定不一致 ⇒ 拒。
        let other = verifier.issue_token_for_test("other");
        verifier.bind_subject_for_test("run-nwc-sub", "victim");
        let registry = oidc_test_registry(&["NewWorkConns"], "run-nwc-sub", plain, &verifier);
        let err = handle_work_for_auth(&registry, "run-nwc-sub", &other, 0, "127.0.0.1:40000")
            .await
            .expect_err("subject 不一致必须被拒");
        assert!(err.to_string().contains("不一致"), "{err:#}");
    }

    /// Round 25：visitor 拒绝回包写不出去时，`reject_with` 必须受
    /// `CONN_WRITE_TIMEOUT` 约束并仍返回原拒绝错误，不能永久挂住准入任务。
    #[tokio::test(start_paused = true)]
    async fn reject_with_write_timeout_bounds_stalled_visitor() {
        use std::{
            pin::Pin,
            task::{Context, Poll},
        };
        use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

        struct StalledWrites;
        impl AsyncRead for StalledWrites {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &mut ReadBuf<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Pending
            }
        }
        impl AsyncWrite for StalledWrites {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &[u8],
            ) -> Poll<std::io::Result<usize>> {
                Poll::Pending
            }

            fn poll_flush(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Pending
            }

            fn poll_shutdown(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<std::io::Result<()>> {
                Poll::Pending
            }
        }

        let registry = Registry::unlimited();
        let mut conn = FrpConn::new(Box::pin(StalledWrites), WireVersion::V1);
        let started = tokio::time::Instant::now();
        let err = reject_with(
            &mut conn,
            "alice.stcp",
            "visitor connection failed".into(),
            &registry,
            None,
        )
        .await
        .expect_err("必须拒绝");
        assert!(
            err.to_string().contains("visitor 接入被拒绝"),
            "超时不能覆盖原拒绝错误：{err:#}"
        );
        assert!(
            started.elapsed() >= CONN_WRITE_TIMEOUT,
            "必须等满 CONN_WRITE_TIMEOUT 才放弃：{:?}",
            started.elapsed()
        );
        assert!(
            started.elapsed() < CONN_WRITE_TIMEOUT + Duration::from_secs(2),
            "发送超时后不应再卡在 shutdown：{:?}",
            started.elapsed()
        );
        assert_eq!(registry.metrics().visitor_rejected.get(), 1);
    }
}
