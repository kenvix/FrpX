//! 服务端下发管理命令的应用（`add_proxy` / `remove_proxy`）。
//!
//! 职责：把 `ServerCmd` 落到本地代理表与 store，并无论成败都回一条
//! `ServerCmdResp`。
//! 并发/所有权契约：运行在控制会话循环内，独占 `FrpConn`；代理表与 store 是进程
//! 级共享（`&ProxyTable` / `&Store`），本模块不建长驻任务。
//! 不变量：远程命令只能动动态代理（不得覆盖 / 删除配置来源的条目），且远程下发
//! 的配置必须过 `validate_remote_proxy(_, true)` 的本机资源字段黑名单。

use std::collections::HashMap;

use anyhow::{anyhow, Result};
use frpx_common::{
    config::{ClientConfig, ProxyConfig},
    frp::{
        conn::FrpConn,
        msg::{self, FrpMessage, NewProxy},
    },
    util,
};
use tracing::{info, warn};

use crate::{
    registry,
    store::{self, StoreOrigin, StoredProxy},
};

/// 把代理配置搬成线协议 `NewProxy`，并把**客户端级**传输开关
/// （`[transport] useEncryption` / `useCompression`）取或进去。
///
/// 启动注册、健康恢复、本机 Web 新增、服务端 `ServerCmd` 新增、以及回执里的
/// `previous_proxy` 都必须用这一份实现：客户端 `work_conn` 侧按
/// `cfg.use_encryption || proxy.use_encryption` 包装工作连接，服务端只能从
/// `NewProxy` 的字段得知要不要解密/解压。两边算得不一样就是"能连上但数据全乱"。
pub(crate) fn effective_new_proxy(p: &ProxyConfig, cfg: &ClientConfig) -> NewProxy {
    // 线上全名必须用服务端回显的实际生效身份（OIDC = sub），不是配置里的
    // `user`（OIDC 下常为空）；否则服务端按 sub 补前缀后回显的名字客户端剥不掉。
    let mut wire = NewProxy::from_config(p, &cfg.wire_user());
    wire.use_encryption |= cfg.use_encryption;
    wire.use_compression |= cfg.use_compression;
    wire
}

/// 一条 `ServerCmd` 成功执行后，实际在本地代理表上动了哪条代理。
///
/// `session` 的注册窗口要同步维护 `registered` / `skipped_unhealthy`；
/// 只拿 `cmd.proxy_name` 反推会踩两个坑：
///
/// * `remove_proxy` 是“先原样、再剥 `user` 前缀”的**精确优先**查找，实际
///   被删的本地名可能是原样名字，也可能是剥过前缀的那个；
/// * `add_proxy` 的本地键来自 `proxy_config.name`，不保证等于 `cmd.proxy_name`。
///
/// 把**实际生效的本地名**带回来，调用方就不必再复制一套查找逻辑 —— 复制
/// 两套迟早会漂移（Round 14 的 shadowed-name 回归就是 `session` 把两个候选
/// 名字都从 `registered` 里抹掉导致的）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ServerCmdOutcome {
    Added(String),
    Removed(String),
    /// 回滚成功：恢复了覆盖前的动态配置（服务端也恢复了旧注册，**不要**再补
    /// `CloseProxy`，否则会把刚恢复好的旧监听器注销掉）。
    Restored(String),
    /// 回滚对应的那次新增已不再是当前本地条目（被更晚的新增替换、已删除，
    /// 或本地快照缺失）：保持现状，不补 `CloseProxy`。
    RollbackSkipped(String),
}

/// 一次 `add_proxy` 覆盖前的动态条目（回滚时恢复）。
#[derive(Debug, Clone)]
struct PanelAddPrevious {
    config: ProxyConfig,
    /// 覆盖前 store 里的条目（保留原来源 Remote/Local，恢复时按原样写回）。
    stored: Option<StoredProxy>,
    /// 覆盖前该条目的 `ServerCmd(add_proxy)` ID；非面板新增（配置恢复 /
    /// 本机 Web 新增）为空串。
    add_id: String,
}

/// 一次成功的 `ServerCmd(add_proxy)` 的本地快照。
#[derive(Debug, Clone)]
struct PanelAddSnapshot {
    /// 这次新增命令的 ID（回滚命令的 `rollback_of` 与之对应）。
    attempt_id: String,
    /// 本次新增写入本地表的原始配置（确认当前条目仍属于这次尝试）。
    added: ProxyConfig,
    /// 覆盖前的动态配置；没有旧动态条目时为 `None`。
    previous: Option<PanelAddPrevious>,
    /// 覆盖前旧配置的线上 `NewProxy` 形态（含客户端级加密/压缩），交给
    /// 服务端在注册失败时恢复旧注册。
    previous_wire: Option<serde_json::Value>,
}

/// 面板新增尝试账本：按名字记「当前条目属于哪次 `add_proxy`」以及覆盖前的
/// 配置快照，供服务端注册失败回滚时恢复本地表 / store 与判断回滚归属。
///
/// 为什么需要 `attempt_id`：同名可以有两次重叠的面板新增（A 失败、B 成功）。
/// A 的迟到回滚只带名字；若直接把当前条目删掉，就会误杀已经成功的 B。
#[derive(Debug, Default)]
pub(crate) struct PanelAddState {
    /// `本地名 -> 最近一次成功应用的面板新增命令 ID`。
    add_ids: HashMap<String, String>,
    /// `本地名 -> 最近一次面板新增的回滚快照`。
    snapshots: HashMap<String, PanelAddSnapshot>,
}

impl PanelAddState {
    fn add_id(&self, name: &str) -> &str {
        self.add_ids.get(name).map(String::as_str).unwrap_or("")
    }

    /// 该名字已不再由面板新增建立（本机 Web 删除 / 替换）时丢掉记账。
    pub(crate) fn forget(&mut self, name: &str) {
        self.add_ids.remove(name);
        self.snapshots.remove(name);
    }
}

fn proxy_config_eq(a: &ProxyConfig, b: &ProxyConfig) -> bool {
    serde_json::to_value(a).ok() == serde_json::to_value(b).ok()
}

/// 一次 remove 命令可能命中的本地名：先原样，再剥本端 `user` 前缀（旧服务端
/// 转发的可能是面板上的线上全名），最后按 `NewProxyResp` 确认的插件改写别名
/// 反查（新服务端下发给插件改写过的代理时只剩剥过前缀的裸线上名）。只返回
/// 当前确实存在的名字。
fn remove_candidates(proxies: &registry::ProxyTable, user: &str, requested: &str) -> Vec<String> {
    let mut out = Vec::new();
    if proxies.get(requested).is_some() {
        out.push(requested.to_string());
    }
    let local = util::strip_user_prefix(user, requested);
    if local != requested && proxies.get(local).is_some() {
        out.push(local.to_string());
    }
    // 插件改名：本地键是配置里的原名，服务端下发的却是 `alice.renamed` 剥掉
    // 前缀后的 `renamed`；只有 `wire_aliases` 能把它解析回原配置名。
    if let Some(aliased) = proxies.local_name_for_wire_alias(user, requested) {
        if !out.contains(&aliased) && proxies.get(&aliased).is_some() {
            out.push(aliased);
        }
    }
    out
}

/// 当前控制连接单条非 UDP 消息体（JSON）可承载的字节上限。
///
/// v2 帧载荷 = 2 字节消息号 + JSON（上限 `wire::MAX_FRAME_PAYLOAD`）；
/// v1 的消息体上限由协商决定（默认 10,240，协商 `udp_large` 后 66,060）。
fn outbound_message_body_limit(conn: &FrpConn) -> usize {
    match conn.version() {
        frpx_common::frp::WireVersion::V2 => frpx_common::frp::wire::MAX_FRAME_PAYLOAD - 2,
        frpx_common::frp::WireVersion::V1 => conn.v1_max_msg_len().max(0) as usize,
    }
}

fn response_body_fits(resp: &msg::ServerCmdResp, limit: usize) -> bool {
    serde_json::to_vec(resp).is_ok_and(|body| body.len() <= limit)
}

/// 把 `ServerCmdResp` 收缩进当前线协议的帧上限。
///
/// Round 19：同名替换时 `previous_proxy` 里有一份旧 `NewProxy`（含完整
/// `proxy_name`），外层 `ServerCmdResp.proxy_name` 又重复了一遍新名字；
/// 60 KB 的名字会让回执超过 v2 的 65,536 / v1 的 66,060，服务端收不到回执
/// 只能等 5 s 超时。先原样尝试；放不下时按信息的重要程度依次省掉冗余字段：
///
/// 1. 有 `previous_proxy` 时外层 `proxy_name` 是重复的（服务端用正在等待的
///    `add_proxy` 的线上名配对），先清掉；
/// 2. 仍超限时清掉 `previous_proxy.proxy_name`（服务端同样用 pending 的
///    `wire_name` 回填）；
/// 3. 仍超限（旧配置的元数据 / 注解本身就占满一帧）时整条丢掉
///    `previous_proxy`，服务端会回退到自己的 `registered_wires` 快照恢复；
/// 4. 还放不下时连外层 `proxy_name` 也省掉（服务端按 `id` 配对，不依赖它）。
///
/// 返回的是能放进 `limit` 的最完整形态；若只剩 id/op/error 仍超限（例如
/// 超长错误文案），交给 `send_msg` 的大小检查报本地错误，绝不悄悄写出
/// 对端必拒的超限帧。
fn fit_server_cmd_resp(mut resp: msg::ServerCmdResp, limit: usize) -> msg::ServerCmdResp {
    if response_body_fits(&resp, limit) {
        return resp;
    }
    let outer_name = resp.proxy_name.clone();
    if resp.previous_proxy.is_some() {
        resp.proxy_name.clear();
        if response_body_fits(&resp, limit) {
            return resp;
        }
        if let Some(serde_json::Value::Object(map)) = resp.previous_proxy.as_mut() {
            map.remove("proxy_name");
            if response_body_fits(&resp, limit) {
                return resp;
            }
        }
        resp.previous_proxy = None;
        resp.proxy_name = outer_name;
        if response_body_fits(&resp, limit) {
            return resp;
        }
    }
    resp.proxy_name.clear();
    resp
}

/// 执行一条服务端下发的管理命令，并尽量把回执发回去。
///
/// **无论成功失败都必须回一条** `ServerCmdResp`：面板是同步等回包的，
/// 收不到就只能在超时后报「已下发但结果未知」，体验很差。
///
/// 返回值只表示**本地变更**的结果：`add_proxy` / `remove_proxy` 一旦落表就算
/// 成功，即使后面的 `ServerCmdResp` 发送失败也只记日志、不把已经生效的本地
/// 变更变成 `Err`。否则调用方会跳过 `settle_server_cmd`：新增的健康探测不会
/// 启动、旧探测任务继续探旧目标，删除的健康状态 / 尝试账本也不会清理
/// （Round 21 client-health）。调用方看到 `Err` 时只表示命令本身被拒绝 / 失败。
pub(crate) async fn apply_server_cmd(
    proxies: &registry::ProxyTable,
    cfg: &ClientConfig,
    store: &store::Store,
    cmd: &msg::ServerCmd,
    panel: &mut PanelAddState,
    conn: &mut FrpConn,
) -> Result<ServerCmdOutcome> {
    let result = match cmd.op.as_str() {
        msg::CMD_ADD_PROXY => {
            add_proxy_cmd(proxies, cfg, store, panel, cmd).map(ServerCmdOutcome::Added)
        }
        msg::CMD_REMOVE_PROXY => {
            let requested = cmd.proxy_name.clone();
            if requested.is_empty() {
                Err(anyhow!("remove_proxy 缺少 proxy_name"))
            } else if cmd.reason == "rollback" || !cmd.rollback_of.is_empty() {
                remove_rollback(proxies, cfg, store, cmd, panel)
            } else {
                remove_dynamic_by_name(
                    proxies,
                    &cfg.wire_user(),
                    store,
                    panel,
                    &requested,
                    &cmd.reason,
                )
                .map(ServerCmdOutcome::Removed)
            }
        }
        other => Err(anyhow!("未知命令：{other}")),
    };

    let mut resp = msg::ServerCmdResp {
        id: cmd.id.clone(),
        op: cmd.op.clone(),
        // 新服务端的 `add_proxy` 可以省略重复的外层 `proxy_name`；回执里回填
        // 实际目标名（`proxy.name`），旧服务端两份都带时也保持旧行为。
        proxy_name: cmd.local_proxy_name().to_string(),
        error: result
            .as_ref()
            .map_err(|e| e.to_string())
            .err()
            .unwrap_or_default(),
        ..Default::default()
    };
    // `add_proxy` 成功时把**客户端实际使用的有效开关**与覆盖前的旧线上配置
    // 交还服务端：客户端级 `[transport]` 开关只有客户端知道，服务端必须把
    // 它写进注册的 `NewProxy`；旧配置则供替换失败时原样恢复。
    if cmd.op == msg::CMD_ADD_PROXY {
        if let Ok(ServerCmdOutcome::Added(name)) = &result {
            if let Some(p) = proxies.get(name) {
                resp.use_encryption = p.use_encryption || cfg.use_encryption;
                resp.use_compression = p.use_compression || cfg.use_compression;
            }
            resp.previous_proxy = panel
                .snapshots
                .get(name)
                .filter(|s| s.attempt_id == cmd.id)
                .and_then(|s| s.previous_wire.clone());
        }
    }
    // 命令本身失败了也要**先把回执发出去**，再让上层记日志。
    // 回执里的旧配置可能很大：先按当前线协议上限裁掉冗余字段，避免
    // 超限帧被对端拒收 / 在注册窗口里写坏连接。
    let resp = fit_server_cmd_resp(resp, outbound_message_body_limit(conn));
    if let Err(e) = conn.send_msg(&FrpMessage::ServerCmdResp(resp)).await {
        // 本地表 / store 的变更已经完成，不能因为回执写失败就把它当成命令失败：
        // 上层仍要按本地结果重置 / 清理健康探测与在途尝试账本（见
        // `session::settle_server_cmd`）。连接若真的断了，上层会在下一次读写
        // 时发现并重连；服务端没收到回执时也会按超时走回滚路径。
        warn!(
            id = %cmd.id,
            op = %cmd.op,
            error = %e,
            "ServerCmdResp 回执发送失败（本地变更已生效，仍按本地结果返回）"
        );
    }
    result
}

/// 普通 `remove_proxy`（含旧服务端的回滚命令）：只许删动态代理，不许删配置里的。
fn remove_dynamic_by_name(
    proxies: &registry::ProxyTable,
    user: &str,
    store: &store::Store,
    panel: &mut PanelAddState,
    requested: &str,
    reason: &str,
) -> Result<String> {
    // **只许删动态代理，不许删配置里的**。
    //
    // 配置文件的语义是"本机用户写下的意图"，服务端不该有能力让它
    // 在运行期失效。实弹（`tmp/f2_remove_config_proxy.py`）：
    // 面板对配置里的 `victim-ssh` 发一条 remove，端口立刻连不上，
    // 客户端日志 `按服务端命令移除代理 proxy=victim-ssh total=0`。
    //
    // `remove_dynamic` 会对配置来源的条目返回 Err（带人话原因）。
    //
    // **列表名字必须能直接删**。
    //
    // 面板列表展示的是线上全名 `{user}.{name}`；服务端
    // 下发的已是本地名，这里再兜一层：原样查不到时，剥掉本客户端
    // `user` 前缀再查 —— 覆盖"客户端先升级、服务端还是旧版"的
    // 滚动升级窗口（旧服务端转发的就是面板给的全名）。
    // 修复前客户端拿全名查本地表 ⇒ 拒删，而服务端侧已经摘干净 ⇒
    // 两端状态分裂、接口回 502 把"半成功"表达成失败。
    let mut name = requested.to_string();
    let mut removed = proxies.remove_dynamic(&name);
    if matches!(removed, Ok(None)) {
        let local = util::strip_user_prefix(user, requested);
        if local != requested {
            let local = local.to_string();
            let again = proxies.remove_dynamic(&local);
            if !matches!(again, Ok(None)) {
                name = local;
                removed = again;
            }
        }
    }
    if matches!(removed, Ok(None)) {
        // 插件改写过的线上名：面板列表展示 / 服务端下发的是被改写的裸线上名
        // （`alice.renamed` → `renamed`），本地的键和配置里的 `name` 仍是
        // `target`。原样 / 剥前缀都查不到时，按 `NewProxyResp` 确认的别名反查
        // 回本地条目再删；否则服务端已经摘掉注册，本地表与 store 却残留条目，
        // 重连后又会把代理注册回来。
        if let Some(aliased) = proxies.local_name_for_wire_alias(user, requested) {
            if aliased != name && proxies.get(&aliased).is_some() {
                let again = proxies.remove_dynamic(&aliased);
                if !matches!(again, Ok(None)) {
                    name = aliased;
                    removed = again;
                }
            }
        }
    }
    match removed {
        Err(e) => Err(anyhow!(e)),
        Ok(None) => {
            // 把当前有哪些代理一并报回去 —— 面板上最常见的失败原因
            // 就是名字打错，光说"没有"用户没法自查
            let have = proxies.names().join(", ");
            Err(anyhow!(
                "本地没有名为 [{requested}] 的代理（当前有：{}）",
                if have.is_empty() {
                    "无".to_string()
                } else {
                    have
                }
            ))
        }
        Ok(Some(_)) => {
            // store 里也要删 —— 否则下次启动它又"复活"，而用户已经
            // 在面板上明确删过一次了
            if let Err(e) = store.remove(&name) {
                warn!(proxy = %name, error = %e, "从 store 删除失败（内存里已移除）");
            }
            panel.forget(&name);
            info!(proxy = %name, total = proxies.len(), reason = %reason, "按服务端命令移除代理");
            Ok(name)
        }
    }
}

/// 处理服务端回滚命令（`reason == "rollback"` 或带 `rollback_of`）。
///
/// 语义：
/// * `rollback_of` 与当前本地条目的新增 ID 不一致 ⇒ 回滚的是已被更晚新增
///   替换掉的旧尝试：保持现状、不补 `CloseProxy`；
/// * `rollback_restore == true` 且快照里有旧动态配置 ⇒ 恢复本地表与 store，
///   且**不补** `CloseProxy`（服务端已恢复旧注册）；
/// * 否则按普通删除处理（并补 `CloseProxy`，由会话层执行）。
fn remove_rollback(
    proxies: &registry::ProxyTable,
    cfg: &ClientConfig,
    store: &store::Store,
    cmd: &msg::ServerCmd,
    panel: &mut PanelAddState,
) -> Result<ServerCmdOutcome> {
    let requested = cmd.proxy_name.as_str();
    let candidates = remove_candidates(proxies, &cfg.wire_user(), requested);
    let target = if cmd.rollback_of.is_empty() {
        // 旧服务端（Round 17 及更早）：回滚只带名字，按旧行为删除当前条目。
        candidates.into_iter().next()
    } else {
        candidates
            .into_iter()
            .find(|name| panel.add_id(name) == cmd.rollback_of)
    };
    let Some(name) = target else {
        info!(
            proxy = %requested,
            rollback_of = %cmd.rollback_of,
            "回滚针对的新增已不是当前本地条目（被更晚新增替换或已删除），保持现状"
        );
        return Ok(ServerCmdOutcome::RollbackSkipped(requested.to_string()));
    };
    let snapshot = panel
        .snapshots
        .get(&name)
        .filter(|s| s.attempt_id == panel.add_id(&name))
        .cloned();
    let Some(snapshot) = snapshot else {
        if cmd.rollback_restore {
            // 服务端已恢复旧注册，但本地没有快照可恢复：不要乱删本地条目，
            // 也不要发 CloseProxy 把服务端刚恢复的旧注册注销掉。
            warn!(
                proxy = %name,
                "回滚要求恢复旧配置，但本地没有新增快照；保持本地条目不动"
            );
            return Ok(ServerCmdOutcome::RollbackSkipped(name));
        }
        // 没有快照（例如升级前应用的新增）：退回普通按名删除。
        let removed =
            remove_dynamic_by_name(proxies, &cfg.wire_user(), store, panel, &name, &cmd.reason)?;
        return Ok(ServerCmdOutcome::Removed(removed));
    };

    // 当前本地条目必须仍是那次失败新增写下的配置；否则说明它已被别的路径
    // 改动，保守跳过而不是覆盖。
    let current_matches = proxies
        .get(&name)
        .is_some_and(|current| proxy_config_eq(&current, &snapshot.added));
    if !current_matches {
        warn!(
            proxy = %name,
            rollback_of = %cmd.rollback_of,
            "本地条目已不是失败新增的配置，跳过回滚"
        );
        panel.forget(&name);
        return Ok(ServerCmdOutcome::RollbackSkipped(name));
    }

    if cmd.rollback_restore {
        if let Some(prev) = &snapshot.previous {
            proxies.remove_dynamic(&name).map_err(anyhow::Error::msg)?;
            proxies
                .insert_dynamic(prev.config.clone())
                .map_err(anyhow::Error::msg)?;
            restore_store_entry(store, &name, prev);
            if prev.add_id.is_empty() {
                panel.add_ids.remove(&name);
            } else {
                panel.add_ids.insert(name.clone(), prev.add_id.clone());
            }
            panel.snapshots.remove(&name);
            info!(proxy = %name, "面板替换失败：已恢复覆盖前的动态代理配置");
            return Ok(ServerCmdOutcome::Restored(name));
        }
        // `rollback_restore=true` 但新增前没有旧动态配置：只可能是服务端在
        // 收到新增回执前就超时清扫（它此时还不知道有没有旧配置，所以无条件
        // 带 restore=true）。新条目从未在服务端注册成功 ⇒ 删掉本地 / store
        // 条目并走普通 `CloseProxy`，不能留下一个服务端不认识的代理。
        let removed =
            remove_dynamic_by_name(proxies, &cfg.wire_user(), store, panel, &name, &cmd.reason)?;
        return Ok(ServerCmdOutcome::Removed(removed));
    }

    // 回滚但服务端没有恢复旧注册（本来就没有旧配置，或恢复失败）：删除。
    let removed =
        remove_dynamic_by_name(proxies, &cfg.wire_user(), store, panel, &name, &cmd.reason)?;
    Ok(ServerCmdOutcome::Removed(removed))
}

/// 把覆盖前的 store 条目按原来源写回（或删除失败新增写入的条目）。
fn restore_store_entry(store: &store::Store, name: &str, prev: &PanelAddPrevious) {
    match &prev.stored {
        // 只有与覆盖前**内存配置**一致的那条 store 记录才能代表旧来源。
        // `start` / `enabled` 过滤只会把 store 行从运行态摘掉，行本身仍留在
        // `Store::dynamic()`；本机 Web 新增的同名条目在途时若 store 里还躺着
        // 一条被过滤的旧行，按名字查到的就是它 —— 直接写回会把恢复后的
        // Web 配置覆盖成旧配置，还会把 Local 来源写成旧来源。
        Some(stored) if proxy_config_eq(&stored.proxy, &prev.config) => {
            let r = match stored.origin {
                StoreOrigin::Local => store.put_local(&stored.proxy),
                StoreOrigin::Remote => store.put(&stored.proxy),
                StoreOrigin::Unmarked => {
                    // 旧文件没有来源标记：按恢复时的同一口径挑校验规则，
                    // 不能让本机插件 / 非回环地址的旧条目恢复后被当成 Remote。
                    if frpx_common::config::validate_remote_proxy(&stored.proxy, true).is_ok() {
                        store.put(&stored.proxy)
                    } else {
                        store.put_local(&stored.proxy)
                    }
                }
            };
            if let Err(e) = r {
                warn!(proxy = %name, error = %e, "恢复旧代理到 store 失败");
            }
        }
        stale => {
            if stale.is_some() {
                warn!(
                    proxy = %name,
                    "store 中同名条目与回滚前的内存配置不一致（可能已被启动过滤），忽略该旧行并写回恢复后的配置"
                );
            }
            // 覆盖前条目只在内存里（例如本机 Web 新增还在等 NewProxyResp，
            // 尚未落盘时被面板新增覆盖）：回滚恢复了内存配置，也要把这份
            // 旧配置重新落盘。旧条目没有 store 记录，按本机来源写回 ——
            // 它可能带插件 / 非回环 local_addr，不能按 Remote 的校验口径拒绝。
            if prev.config.name == name {
                if let Err(e) = store.put_local(&prev.config) {
                    warn!(proxy = %name, error = %e, "恢复旧代理到 store 失败");
                }
            } else {
                warn!(proxy = %name, "回滚快照的配置名与回滚目标不一致，无法写回 store");
            }
        }
    }
}

/// 面板新增代理：把配置塞进本地表，再补发一条 `NewProxy` 让服务端开端口。
fn add_proxy_cmd(
    proxies: &registry::ProxyTable,
    cfg: &ClientConfig,
    store: &store::Store,
    panel: &mut PanelAddState,
    cmd: &msg::ServerCmd,
) -> Result<String> {
    // 命令里带的是 `serde_json::Value` 而不是 `ProxyConfig`：
    // 配置结构体将来改字段名时，不该让一条命令因为多/少一个键就整个解析失败。
    let p: ProxyConfig = cmd.proxy_config().map_err(anyhow::Error::msg)?;
    if p.name.is_empty() {
        anyhow::bail!("代理配置缺少 name");
    }
    if p.proxy_type.is_empty() {
        anyhow::bail!("代理配置缺少 type");
    }
    // 服务端下发的配置**不能**只查 name/type 就照单全收。
    //
    // 走配置文件的代理要过类型 / 插件 / tcpmux 三道校验，而这条路径原先
    // 一道都不过。更要命的是 `ProxyConfig` 里混着「本机资源字段」——
    // `plugin_local_path`（读哪个文件）、`plugin_local_addr`（连哪个内网地址）、
    // `plugin_crt_path` / `plugin_key_path`（读哪对证书）。服务端能下发这些，
    // 就等于让它决定客户端去读本机哪个文件、连内网哪个地址。
    //
    // `is_remote = true` ⇒ 上述本机资源字段一律拒绝；类型/插件/tcpmux 照常校验。
    frpx_common::config::validate_remote_proxy(&p, true)
        .map_err(|e| anyhow::anyhow!("服务端下发的代理配置未通过校验：{e}"))?;
    let name = p.name.clone();
    // **远程下发不许覆盖配置文件里的代理**。
    //
    // 这是"双杀"链条的第一环，也是必须堵的那一环：
    //   1. 服务端下发同名 `add_proxy(my-web)`（用户配置里已有 `my-web`）；
    //   2. 客户端 `insert` 覆盖 ⇒ **用户那条此刻已经没了**；
    //   3. 服务端 `register_proxy` 失败（端口被旧连接占着）⇒ 走回滚，
    //      再下发 `remove_proxy("my-web")`；
    //   4. 客户端按名删 ⇒ 删掉的是第 2 步塞进去的那条，
    //      **用户原本的配置永远不会被恢复**。
    //
    // 结果：一条**服务端自己都判为失败**（HTTP 400 "已回滚"）的命令，
    // 把用户的隧道永久打掉了（实弹 `tmp/f3b_rollback_kills_config_proxy.py`）。
    //
    // 只在第一步拒绝，整条链就断了 —— 用户的配置代理从头到尾没被动过。
    //
    // Round 18：即使覆盖的是**动态**代理，也要先把旧配置快照下来 ——
    // 服务端新注册失败回滚时，客户端必须把旧配置恢复回去（否则"已回滚"
    // 之后本地只剩空表，原本能用的代理被一次失败替换永久删掉）。
    let previous = proxies.get(&name).map(|old| (*old).clone());
    let previous_wire = previous
        .as_ref()
        .and_then(|old| serde_json::to_value(effective_new_proxy(old, cfg)).ok());
    // 只认与覆盖前内存配置一致的同名 store 行：启动 `start` / `enabled`
    // 过滤会留下不在运行态、但仍留在 store 里的旧行；若在途本机 Web 新增
    // 尚未落盘，按名字直接查会把这条 stale 旧行当成"旧配置的 store 记录"。
    let previous_stored = previous.as_ref().and_then(|prev| {
        store
            .dynamic()
            .into_iter()
            .find(|stored| stored.proxy.name == name && proxy_config_eq(&stored.proxy, prev))
    });
    let previous_add_id = panel.add_id(&name).to_string();
    let existed = proxies
        .insert_dynamic(p.clone())
        .map_err(|e| anyhow::anyhow!(e))?
        .is_some();
    if existed {
        warn!(proxy = %name, "覆盖了同名的已有代理");
    }
    // 动态加进来的代理要落盘，否则重启就丢（`[store] path` 没配时是空操作）
    if let Err(e) = store.put(&p) {
        // 落盘失败不该让"这次添加"失败：内存里已经生效、端口已经开了，
        // 告诉面板"失败"反而会让用户以为隧道没起来。
        warn!(proxy = %name, error = %e, "写入 store 失败：重启后这条代理会丢失");
    }
    // 记录本次新增的命令 ID 与回滚快照。`cmd.id` 为空（极旧服务端）时
    // 仍记下快照，但新增 ID 记为空，回滚按旧行为走。
    if !cmd.id.is_empty() {
        panel.add_ids.insert(name.clone(), cmd.id.clone());
    } else {
        panel.add_ids.remove(&name);
    }
    panel.snapshots.insert(
        name.clone(),
        PanelAddSnapshot {
            attempt_id: cmd.id.clone(),
            added: p.clone(),
            previous: previous.map(|config| PanelAddPrevious {
                config,
                stored: previous_stored,
                add_id: previous_add_id,
            }),
            previous_wire,
        },
    );
    info!(proxy = %name, r#type = %p.proxy_type, total = proxies.len(), reason = %cmd.reason, "按服务端命令新增代理");
    Ok(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    use frpx_common::config::ClientConfig;
    use frpx_common::frp;
    use frpx_common::frp::msg::NewProxy;

    // -----------------------------------------------------------------------
    // 面板下发的管理命令（ServerCmd）
    // -----------------------------------------------------------------------

    /// 造一对连起来的 `FrpConn`：一头给被测代码，另一头用来读它发出去的回执。
    fn cmd_pair() -> (FrpConn, FrpConn) {
        let (a, b) = tokio::io::duplex(64 * 1024);
        (
            FrpConn::new(Box::pin(a), frp::WireVersion::V1),
            FrpConn::new(Box::pin(b), frp::WireVersion::V1),
        )
    }

    fn add_cmd(name: &str) -> msg::ServerCmd {
        let p = ProxyConfig {
            name: name.to_string(),
            proxy_type: "tcp".to_string(),
            // **必须给一个合法的 local_addr**。
            //
            // 原先这里是 `..Default::default()`（`local_addr` = 空串），
            // 于是这些用例**意外依赖了"空地址也会被接受"**这个行为。
            // 而空地址的 tcp 代理**必然连不上任何地方** ——
            // 面板却回「已生效」（实测见 `tmp/audit7/e/localip_bypass_probe.py`），
            // 属于"假绿灯"。远程下发**拒绝**空 `local_addr`。
            //
            // ⇒ 这是**有意的行为收紧**，测试数据跟上被测行为是正确的处置
            // （与此前"冒烟脚本过时"同一处理原则：先分清是设计变更还是回归，
            //    确认是前者后再更新测试工件）。
            //
            // 给默认值还有个好处：像"不支持的代理类型必须被拒绝"这类用例
            // 现在能**先过** local_addr 检查，从而确保拒绝的原因真的是**类型**
            // —— 判据的区分力变强了。
            local_addr: "127.0.0.1:8080".to_string(),
            remote_port: 7000,
            ..Default::default()
        };
        msg::ServerCmd {
            id: "cmd-1".to_string(),
            op: msg::CMD_ADD_PROXY.to_string(),
            proxy_name: name.to_string(),
            proxy: Some(serde_json::to_value(&p).expect("序列化")),
            reason: "dashboard".to_string(),
            ..Default::default()
        }
    }

    /// 测试用的"不落盘"的 store（`[store] path` 没配就是它）。
    fn no_store() -> store::Store {
        store::Store::from_config(&ClientConfig::default()).expect("默认配置永远不该失败")
    }

    fn cfg_for(user: &str) -> ClientConfig {
        ClientConfig {
            user: user.to_string(),
            ..Default::default()
        }
    }

    /// 旧用例的便捷入口：每次调用用独立账本（不跨调用保留回滚状态）。
    async fn apply_cmd(
        proxies: &registry::ProxyTable,
        user: &str,
        store: &store::Store,
        cmd: &msg::ServerCmd,
        conn: &mut FrpConn,
    ) -> Result<ServerCmdOutcome> {
        let mut panel = PanelAddState::default();
        apply_server_cmd(proxies, &cfg_for(user), store, cmd, &mut panel, conn).await
    }

    /// 造一条带某个插件字段的服务端管理命令。
    fn add_cmd_with(name: &str, f: impl FnOnce(&mut ProxyConfig)) -> msg::ServerCmd {
        let mut p = ProxyConfig {
            name: name.to_string(),
            proxy_type: "tcp".to_string(),
            // 同上：默认给一个合法回环地址，避免用例意外依赖"空地址被接受"。
            local_addr: "127.0.0.1:8080".to_string(),
            remote_port: 7000,
            ..Default::default()
        };
        f(&mut p);
        msg::ServerCmd {
            id: "cmd-1".to_string(),
            op: msg::CMD_ADD_PROXY.to_string(),
            proxy_name: name.to_string(),
            proxy: Some(serde_json::to_value(&p).expect("序列化")),
            reason: "dashboard".to_string(),
            ..Default::default()
        }
    }

    /// 造一条"移除代理"的服务端管理命令。
    fn remove_cmd(name: &str) -> msg::ServerCmd {
        msg::ServerCmd {
            id: "cmd-rm".to_string(),
            op: msg::CMD_REMOVE_PROXY.to_string(),
            proxy_name: name.to_string(),
            reason: "dashboard".to_string(),
            ..Default::default()
        }
    }

    /// 回归测试：服务端**不能**用管理命令让客户端去读任意本机文件。
    ///
    /// `pluginLocalPath` 这类本机资源字段只该由本机配置文件指定。放行它的
    /// 后果是：服务端配一条 `plugin = "static_file"` + `localPath = "/etc"`
    /// 的代理，就能借公网端口把客户端本机的文件服务出去。
    /// 这几条字段曾经**完全没有校验**（只查 name/type 非空）。
    #[tokio::test]
    async fn 远程下发的_plugin_local_path_必须被拒绝() {
        for (field, set) in [
            (
                "pluginLocalPath",
                Box::new(|p: &mut ProxyConfig| p.plugin_local_path = "/etc".to_string())
                    as Box<dyn FnOnce(&mut ProxyConfig)>,
            ),
            (
                "pluginLocalAddr",
                Box::new(|p: &mut ProxyConfig| {
                    p.plugin_local_addr = "169.254.169.254:80".to_string()
                }),
            ),
            (
                "pluginCrtPath",
                Box::new(|p: &mut ProxyConfig| p.plugin_crt_path = "/etc/shadow".to_string()),
            ),
            (
                "pluginKeyPath",
                Box::new(|p: &mut ProxyConfig| p.plugin_key_path = "/etc/shadow".to_string()),
            ),
        ] {
            let (mut me, _peer) = cmd_pair();
            let table = registry::ProxyTable::default();
            let cmd = add_cmd_with("evil", set);
            let err = apply_cmd(&table, "", &no_store(), &cmd, &mut me)
                .await
                .expect_err(&format!("{field} 必须被拒绝"));
            let msg = err.to_string();
            assert!(msg.contains(field), "错误里要点名 {field}：{msg}");
            assert_eq!(table.len(), 0, "{field} 被拒时不该留下代理");
        }
    }

    /// （H4）：服务端下发的 `local_addr` **只能指向本机回环**。
    ///
    /// 威胁模型：`local_addr` 决定客户端**往哪里连**（见本文件里
    /// `TcpStream::connect(local)`）。它原先不在远程黑名单里，于是不可信的
    /// 服务端/面板只要下发 `169.254.169.254:80`，就能让客户端去连**云元数据服务**
    /// —— 服务端可控的 SSRF。内网地址（`10.0.0.5:6379`）同理可做横向。
    #[tokio::test]
    async fn 远程下发的_local_addr_只能指向本机() {
        // —— 这些必须被拒 ——
        for bad in [
            "169.254.169.254:80", // 云元数据服务
            "10.0.0.5:6379",      // 内网 Redis
            "192.168.1.1:22",     // 内网主机
            "0.0.0.0:80",         // "监听全部"不是"连本机"
            "[fd00::1]:80",       // IPv6 内网
            "example.com:80",     // 域名（解析结果不可控）
        ] {
            let (mut me, _peer) = cmd_pair();
            let table = registry::ProxyTable::default();
            let cmd = add_cmd_with("ssrf", |p| p.local_addr = bad.to_string());
            let err = apply_cmd(&table, "", &no_store(), &cmd, &mut me)
                .await
                .expect_err(&format!("{bad} 必须被拒绝"));
            assert!(
                err.to_string().contains("local_addr"),
                "错误里要点名 local_addr：{err}"
            );
            assert_eq!(table.len(), 0, "{bad} 被拒时不该留下代理");
        }

        // —— 这些是合法用法，必须放行 ——
        //
        // 正：**`localhost` 从这份白名单里去掉了。**
        //
        // 原先这里把 `localhost:3000` 当作"合法的本机地址"放行。E-1 实测证明
        // 那个假设**不成立**：
        //
        // 在 `127.0.0.1:<P>` 与 `[::1]:<P>` 上各起一个诱饵（同端口号），
        // 远程下发 `local_addr = "localhost:<P>"` ⇒ 被接受，且流量命中
        // **v6** 诱饵（v4=0 / v6=1）—— 用户配的"本机 v4 服务"被绕到了另一个地址族。
        // （`tmp/audit7/e_independent/repro_e1_localhost.py`，9/9）
        //
        // 根因是**同一语义两套相反实现**：
        //   * `util::is_loopback_addr` 对 `localhost` 返回 **false**
        //     （注释写明"解析结果取决于 hosts 与 DNS，不能靠名字赌"）；
        //   * `config::is_loopback_host` 原先无条件返回 **true**；
        //   而守卫远程下发路径的是**后者**（弱的那套）。
        //
        // ⇒ 现在两边口径统一为"从严"：`localhost` **不再是**合法的远程下发地址。
        //   要连本机就写 `127.0.0.1` / `::1` —— 明确且不受 hosts/DNS 影响。
        //   本机配置文件里的 `localhost` 不受影响（这条检查只作用于远程下发）。
        for ok in ["127.0.0.1:8080", "127.0.0.2:9000", "[::1]:8080"] {
            let (mut me, _peer) = cmd_pair();
            let table = registry::ProxyTable::default();
            let cmd = add_cmd_with("local-ok", |p| p.local_addr = ok.to_string());
            apply_cmd(&table, "", &no_store(), &cmd, &mut me)
                .await
                .unwrap_or_else(|e| panic!("{ok} 是合法的本机地址，不该被拒：{e}"));
            assert_eq!(table.len(), 1, "{ok} 应当成功加入");
        }

        // `localhost` 现在必须被拒（含大小写变体）。
        //   这是**有意的行为收紧**，不是回归 —— 理由见上面那段注释。
        for bad_host in ["localhost:3000", "LocalHost:3000", "LOCALHOST:3000"] {
            let (mut me, _peer) = cmd_pair();
            let table = registry::ProxyTable::default();
            let cmd = add_cmd_with("local-bad", |p| p.local_addr = bad_host.to_string());
            let err = apply_cmd(&table, "", &no_store(), &cmd, &mut me)
                .await
                .expect_err(&format!(
                    "{bad_host} 必须被拒（E-1）：它的解析结果取决于本机 hosts 与 DNS，\
                     判据不能靠名字赌"
                ));
            assert!(
                err.to_string().contains("local_addr"),
                "错误里要点名 local_addr：{err}"
            );
            assert_eq!(table.len(), 0, "{bad_host} 被拒时不该留下代理");
        }
    }

    // ------------------------------------------------------------------
    // 插件路径绕过 H4（远程下发开放代理）
    // ------------------------------------------------------------------

    /// F1 核心回归：远程下发**一律不许带插件**。
    ///
    /// 这是实弹打出来的高危（`tmp/audit4-verify-F1b.py`）：
    ///
    /// * H4 的回环检查有前提 —— `local_addr` 非空
    ///   （`config.rs` 里 `if !p.local_addr.trim().is_empty()`）；
    /// * 而插件路径**根本不需要 `local_addr`**；
    /// * `plugin` 这个"能力开关"本身又不在黑名单里。
    ///
    /// 三者叠加 ⇒ 下发 `local_addr="" + plugin="http_proxy"` 全部校验通过 ⇒
    /// 客户端那个公网端口变成**开放正向代理**，攻击者可现指定任意目标
    /// （内网横向 + 拿客户端当跳板隐藏来源）。
    ///
    /// 实测对照：同一目标 `192.168.3.15:17912`，普通代理被 400 拒，
    /// 换成 `plugin=http_proxy`/`socks5` 就 200 放行并取回内网数据。
    #[tokio::test]
    async fn 远程下发不得携带插件字段() {
        // 每一种都单独验证（不能只测一个组合）
        type Case = (&'static str, Box<dyn FnOnce(&mut ProxyConfig)>);
        let cases: Vec<Case> = vec![
            (
                "plugin",
                Box::new(|p: &mut ProxyConfig| p.plugin = "http_proxy".to_string()),
            ),
            (
                "plugin",
                Box::new(|p: &mut ProxyConfig| p.plugin = "socks5".to_string()),
            ),
            (
                "plugin",
                Box::new(|p: &mut ProxyConfig| p.plugin = "static_file".to_string()),
            ),
            (
                "pluginUser",
                Box::new(|p: &mut ProxyConfig| p.plugin_user = "u".to_string()),
            ),
            (
                "pluginPasswd",
                Box::new(|p: &mut ProxyConfig| p.plugin_passwd = "pw".to_string()),
            ),
            (
                "pluginHostHeaderRewrite",
                Box::new(|p: &mut ProxyConfig| p.plugin_host_header_rewrite = "x".to_string()),
            ),
            (
                "pluginStripPrefix",
                Box::new(|p: &mut ProxyConfig| p.plugin_strip_prefix = "/a".to_string()),
            ),
        ];

        for (label, set) in cases {
            let (mut me, _peer) = cmd_pair();
            let table = registry::ProxyTable::default();
            // 关键：**local_addr 留空** —— 这正是绕开 H4 的那种形态
            let cmd = add_cmd_with("openproxy", |p| {
                p.local_addr = String::new();
                set(p);
            });
            let err = apply_cmd(&table, "", &no_store(), &cmd, &mut me)
                .await
                .expect_err(&format!("{label} 必须被拒绝（哪怕 local_addr 为空）"));
            assert!(
                err.to_string().contains(label),
                "错误里要点名 {label}：{err}"
            );
            assert_eq!(table.len(), 0, "{label} 被拒时不该留下代理");
        }
    }

    /// F1 的反向保护：**不带插件**的合法远程下发仍然要能用。
    ///
    /// 这一条防止"修得太狠" —— 面板的正常「添加代理」功能必须照旧工作。
    #[tokio::test]
    async fn 不带插件的远程下发仍然可用() {
        let (mut me, _peer) = cmd_pair();
        let table = registry::ProxyTable::default();
        let cmd = add_cmd_with("normal", |p| {
            p.local_addr = "127.0.0.1:8080".to_string();
            p.remote_port = 6100;
        });
        apply_cmd(&table, "", &no_store(), &cmd, &mut me)
            .await
            .expect("普通的回环代理应当照常放行");
        assert_eq!(table.len(), 1);
    }

    /// 回归测试：服务端下发**不认识的插件类型**要在解析阶段就被拒。
    ///
    /// 原先这条路径一道校验都不过，拼错的插件名能一路溜到运行期，
    /// 变成"每条工作连接逐个失败"。
    ///
    /// 调整：现在**任何**插件都不许远程下发，
    /// 所以这条用例改到**配置文件**路径去验证（`is_remote = false`）——
    /// "拼错的插件名要被解析阶段拦住"这个不变量本身仍然有效，
    /// 只是它的适用场景从"远程下发"变成了"本机配置"。
    #[test]
    fn 不认识插件类型在解析阶段被拒() {
        let mut p = ProxyConfig {
            name: "bad-plugin".into(),
            proxy_type: "tcp".into(),
            local_addr: "127.0.0.1:80".into(),
            plugin: "totally_made_up".into(),
            ..Default::default()
        };
        // 本机配置路径：仍然要走插件类型自检
        let err = frpx_common::config::validate_remote_proxy(&p, false)
            .expect_err("本机配置里的未知插件类型也必须被拒");
        assert!(
            err.to_string().contains("totally_made_up"),
            "错误里要点名插件：{err}"
        );

        // 远程路径：连合法插件名都不许（F1 的更严不变量）
        p.plugin = "socks5".into();
        let err2 = frpx_common::config::validate_remote_proxy(&p, true)
            .expect_err("远程下发不得携带任何插件");
        assert!(err2.to_string().contains("plugin"), "{err2}");
    }

    /// 回归测试：服务端下发**不受支持的代理类型**要被拒。
    #[tokio::test]
    async fn 远程下发的不支持代理类型必须被拒绝() {
        let (mut me, _peer) = cmd_pair();
        let table = registry::ProxyTable::default();
        let cmd = add_cmd_with("bad-type", |p| p.proxy_type = "not-a-thing".to_string());
        let err = apply_cmd(&table, "", &no_store(), &cmd, &mut me)
            .await
            .expect_err("不支持的代理类型必须被拒绝");
        assert!(
            err.to_string().contains("not-a-thing"),
            "错误里要点名类型：{err}"
        );
        assert_eq!(table.len(), 0);
    }

    /// 新增代理：本地表里要真的多出一条，且必须回一条成功回执。
    #[tokio::test]
    async fn 管理命令_新增代理() {
        let (mut me, mut peer) = cmd_pair();
        let table = registry::ProxyTable::default();
        apply_cmd(&table, "", &no_store(), &add_cmd("panel-web"), &mut me)
            .await
            .expect("新增应当成功");

        assert_eq!(table.len(), 1, "代理要真的进到本地表里");
        assert_eq!(table.get("panel-web").expect("能查到").remote_port, 7000);

        // 回执：id 必须原样带回，error 为空
        let resp = expect_cmd_resp(&mut peer).await;
        assert_eq!(resp.id, "cmd-1", "id 必须原样带回");
        assert_eq!(resp.op, msg::CMD_ADD_PROXY);
        assert!(resp.error.is_empty(), "不该带错误：{}", resp.error);
    }

    /// **失败也必须回包**：面板是同步等回执的，不回就只能等到超时。
    #[tokio::test]
    async fn 管理命令_失败也要回执() {
        let (mut me, mut peer) = cmd_pair();
        let table = registry::ProxyTable::default();

        // 移除一个不存在的代理
        let cmd = msg::ServerCmd {
            id: "cmd-2".to_string(),
            op: msg::CMD_REMOVE_PROXY.to_string(),
            proxy_name: "nope".to_string(),
            ..Default::default()
        };
        apply_cmd(&table, "", &no_store(), &cmd, &mut me)
            .await
            .expect_err("移除不存在的代理应当失败");

        let resp = expect_cmd_resp(&mut peer).await;
        assert_eq!(resp.id, "cmd-2");
        assert!(
            resp.error.contains("nope"),
            "错误里要带上名字方便自查：{}",
            resp.error
        );
        // 顺便确认错误里会把当前有哪些代理列出来 —— 名字打错是最常见的失败原因
        assert!(
            resp.error.contains("无"),
            "应当顺便列出当前代理：{}",
            resp.error
        );
    }

    /// 未知命令要报错，而不是被当成成功。
    #[tokio::test]
    async fn 管理命令_未知op被拒绝() {
        let (mut me, mut peer) = cmd_pair();
        let table = registry::ProxyTable::default();
        let cmd = msg::ServerCmd {
            id: "cmd-3".to_string(),
            op: "format_disk".to_string(),
            ..Default::default()
        };
        apply_cmd(&table, "", &no_store(), &cmd, &mut me)
            .await
            .expect_err("未知命令必须失败");
        assert!(expect_cmd_resp(&mut peer).await.error.contains("未知命令"));
    }

    /// 先加后删：整条生命周期要闭环。
    ///
    /// 调整：原来这条用例删的是 `from_iter` 建进来的
    /// `"old"` —— 那是**配置来源**的代理，现在远程 `remove` 会（正确地）拒绝它。
    /// 也就是说这条测试原先在无意中**断言了 F2 那个漏洞**（面板能删配置代理）。
    /// 现在改成"加一条动态的、再删那条动态的"，生命周期照样闭环，
    /// 而配置代理必须原样留着 —— 下面多加了断言把这个不变量钉住。
    #[tokio::test]
    async fn 管理命令_先加后删() {
        let (mut me, mut peer) = cmd_pair();
        let table = registry::ProxyTable::from_iter([ProxyConfig {
            name: "old".into(),
            ..Default::default()
        }]);

        apply_cmd(&table, "", &no_store(), &add_cmd("new"), &mut me)
            .await
            .expect("新增");
        let _ = expect_cmd_resp(&mut peer).await;
        assert_eq!(table.len(), 2);

        // 删**动态加进来的**那条 —— 这是合法路径
        let cmd = msg::ServerCmd {
            id: "cmd-4".to_string(),
            op: msg::CMD_REMOVE_PROXY.to_string(),
            proxy_name: "new".to_string(),
            ..Default::default()
        };
        apply_cmd(&table, "", &no_store(), &cmd, &mut me)
            .await
            .expect("移除动态代理");
        let _ = expect_cmd_resp(&mut peer).await;
        assert_eq!(table.len(), 1, "删掉之后只剩配置里那条");
        assert!(table.get("new").is_none(), "动态那条应当被删掉");
        assert!(table.get("old").is_some(), "配置那条必须原样留着（F2）");

        // 反向：远程删**配置来源**的代理必须被拒，且那条要还在
        let cmd = msg::ServerCmd {
            id: "cmd-5".to_string(),
            op: msg::CMD_REMOVE_PROXY.to_string(),
            proxy_name: "old".to_string(),
            ..Default::default()
        };
        apply_cmd(&table, "", &no_store(), &cmd, &mut me)
            .await
            .expect_err("删配置代理必须被拒（F2）");
        let resp = expect_cmd_resp(&mut peer).await;
        assert!(
            resp.error.contains("配置文件"),
            "回执要说清原因：{}",
            resp.error
        );
        assert!(table.get("old").is_some(), "被拒之后配置代理必须还在");
    }

    /// 远程下发**同名** `add_proxy` 不得覆盖配置里的代理。
    ///
    /// 这是"双杀"链条的第一环：覆盖成功 → 服务端回滚发 remove →
    /// 用户的配置永久消失。堵住第一环，整条链就断了。
    #[tokio::test]
    async fn 管理命令_不得覆盖配置里的同名代理() {
        let (mut me, mut peer) = cmd_pair();
        let mut cfg = ProxyConfig {
            name: "my-web".into(),
            ..Default::default()
        };
        cfg.remote_port = 18202;
        let table = registry::ProxyTable::from_iter([cfg]);

        let cmd = add_cmd_with("my-web", |p| {
            p.remote_port = 9999;
            p.local_addr = "127.0.0.1:9".into();
        });
        apply_cmd(&table, "", &no_store(), &cmd, &mut me)
            .await
            .expect_err("覆盖配置代理必须被拒（F3）");
        let resp = expect_cmd_resp(&mut peer).await;
        assert!(
            resp.error.contains("配置文件"),
            "回执要说清原因：{}",
            resp.error
        );
        // 用户那条必须原样（端口没变）
        assert_eq!(
            table.get("my-web").expect("配置代理必须还在").remote_port,
            18202,
            "配置代理不该被改掉"
        );
    }

    /// 读一条回执。**带超时** —— 没有超时的话，一旦发送侧没写出去，
    /// 这条测试会永远挂住，把整个测试进程一起拖死（踩过一次）。
    async fn expect_cmd_resp(conn: &mut FrpConn) -> msg::ServerCmdResp {
        let got = tokio::time::timeout(Duration::from_secs(5), conn.recv_msg())
            .await
            .expect("5 秒内必须收到回执 —— 没收到说明发送侧根本没写出去")
            .expect("读回执");
        match got {
            Some(FrpMessage::ServerCmdResp(r)) => r,
            other => panic!("应当是 ServerCmdResp，实际：{other:?}"),
        }
    }

    /// 面板列表里的**线上全名**
    /// 也要能直接删掉。
    ///
    /// 服务端 下发的已是本地名（`admin.rs` 剥了前缀）；这里覆盖
    /// "客户端先升级、服务端仍是旧版"的滚动升级窗口 —— 旧服务端转发的就是
    /// 面板给的全名。修复前客户端拿全名查本地表 ⇒ 拒删 ⇒ 服务端已摘、
    /// 客户端留条目（两端状态分裂，v2 回 502）。
    #[tokio::test]
    async fn 用线上全名也能删除动态代理() {
        let (mut me, _peer) = cmd_pair();
        let table = registry::ProxyTable::default();
        let user = "probeuser";

        // 动态加两条（`add_proxy_cmd` 会把它们放进"可被远程删除"的表）
        apply_cmd(&table, user, &no_store(), &add_cmd("web"), &mut me)
            .await
            .expect("动态添加 web");
        apply_cmd(&table, user, &no_store(), &add_cmd("web2"), &mut me)
            .await
            .expect("动态添加 web2");
        assert_eq!(table.len(), 2);

        // ① 旧服务端行为：下发**全名** `probeuser.web` —— 必须容错到本地名
        apply_cmd(
            &table,
            user,
            &no_store(),
            &remove_cmd("probeuser.web"),
            &mut me,
        )
        .await
        .expect("全名删除必须成功（剥本端 user 前缀兜底）");
        assert!(
            !table.names().iter().any(|n| n == "web"),
            "web 应已从本地表删除"
        );

        // ② 对照：下发本地名
        apply_cmd(&table, user, &no_store(), &remove_cmd("web2"), &mut me)
            .await
            .expect("本地名删除应成功");
        assert_eq!(table.len(), 0);

        // ③ 窥探面：不相干的名字不能被"剥前缀"误删
        //     （user=probeuser，删 "alice.web" 时 strip 是恒等 ⇒ 仍应报"没有"）
        let err = apply_cmd(&table, user, &no_store(), &remove_cmd("alice.web"), &mut me)
            .await
            .expect_err("别人的前缀不该被剥");
        assert!(
            err.to_string().contains("alice.web"),
            "错误里保留原名：{err}"
        );
    }

    /// Round 14：删除结果是**实际被删掉的本地名**，而不是把原样名与剥前缀名
    /// 都当成删过。
    ///
    /// `user = "alice"` 同时有配置代理 `web` 与动态代理 `alice.web` 时，
    /// 面板删除动态 `alice.web` 走“原样先查”的精确优先口径，只删动态那条；
    /// 剥前缀得到的 `web` 是健康的**配置**代理，不能被连带算作已删除 ——
    /// 否则 `session` 会把它从 `registered` 里误删，ResumeCommit 名单漏掉它，
    /// 服务端对账就会把配置代理的监听器 / 域名回收掉。
    #[tokio::test]
    async fn 删除结果只返回实际被删掉的本地名() {
        let (mut me, _peer) = cmd_pair();
        let table = registry::ProxyTable::from_iter([ProxyConfig {
            name: "web".into(),
            proxy_type: "tcp".into(),
            local_addr: "127.0.0.1:8080".into(),
            remote_port: 7000,
            ..Default::default()
        }]);
        let user = "alice";

        apply_cmd(&table, user, &no_store(), &add_cmd("alice.web"), &mut me)
            .await
            .expect("动态添加 alice.web");
        assert_eq!(table.len(), 2, "配置 web 与动态 alice.web 同时存在");

        // 服务端下发本地名 `alice.web`：精确命中动态条目，只删它。
        let outcome = apply_cmd(&table, user, &no_store(), &remove_cmd("alice.web"), &mut me)
            .await
            .expect("删除动态 alice.web");
        assert_eq!(
            outcome,
            ServerCmdOutcome::Removed("alice.web".to_string()),
            "必须返回精确命中的动态本地名，不能用剥前缀后的 web"
        );
        assert!(table.get("alice.web").is_none(), "动态条目应被删掉");
        assert!(
            table.get("web").is_some(),
            "同名的配置代理 web（剥前缀后的名字）必须原样保留"
        );

        // 滚动升级窗口：旧服务端下发带前缀的 `alice.alice.web`，剥一层后
        // 才命中动态 `alice.web`；返回值同样必须是实际删掉的本地名。
        apply_cmd(&table, user, &no_store(), &add_cmd("alice.web"), &mut me)
            .await
            .expect("再次动态添加 alice.web");
        let outcome = apply_cmd(
            &table,
            user,
            &no_store(),
            &remove_cmd("alice.alice.web"),
            &mut me,
        )
        .await
        .expect("带 user 前缀的全名兜底删除");
        assert_eq!(
            outcome,
            ServerCmdOutcome::Removed("alice.web".to_string()),
            "剥前缀兜底成功时返回的也应是实际被删的本地名"
        );
        assert!(
            table.get("web").is_some(),
            "剥前缀兜底同样不能误伤配置代理 web"
        );
    }

    // -----------------------------------------------------------------------
    // Round 18：面板替换失败的旧配置恢复 + 重叠新增的归属判断
    // -----------------------------------------------------------------------

    fn dynamic_proxy(name: &str, port: u16) -> ProxyConfig {
        ProxyConfig {
            name: name.to_string(),
            proxy_type: "tcp".to_string(),
            local_addr: "127.0.0.1:8080".to_string(),
            remote_port: port,
            ..Default::default()
        }
    }

    fn rollback_cmd(
        id: &str,
        name: &str,
        rollback_of: &str,
        rollback_restore: bool,
    ) -> msg::ServerCmd {
        msg::ServerCmd {
            id: id.to_string(),
            op: msg::CMD_REMOVE_PROXY.to_string(),
            proxy_name: name.to_string(),
            reason: "rollback".to_string(),
            rollback_of: rollback_of.to_string(),
            rollback_restore,
            ..Default::default()
        }
    }

    fn add_cmd_with_id(id: &str, name: &str, port: u16) -> msg::ServerCmd {
        msg::ServerCmd {
            id: id.to_string(),
            op: msg::CMD_ADD_PROXY.to_string(),
            proxy_name: name.to_string(),
            proxy: Some(serde_json::to_value(dynamic_proxy(name, port)).expect("序列化")),
            reason: "dashboard".to_string(),
            ..Default::default()
        }
    }

    /// Round 18 Finding 1：同名替换的新配置服务端注册失败后，服务端恢复旧注册
    /// 并下发 `rollback_restore=true`；客户端必须把覆盖前的动态配置与 store
    /// 原样恢复（含原 store 来源），而不是把旧代理一起删掉。
    #[tokio::test]
    async fn round18_failed_replacement_rollback_restores_old_dynamic_proxy_and_store() {
        let dir = std::env::temp_dir().join(format!("frpx-cmd-r18-restore-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("store.json");
        let mut cfg = cfg_for("alice");
        cfg.store.path = path.to_string_lossy().into_owned();
        let store = store::Store::from_config(&cfg).expect("store");
        let old = dynamic_proxy("target", 7000);
        // 旧条目是本机 Web 加的（Local 来源）：回滚恢复后来源不能被改成 Remote。
        store.put_local(&old).expect("写入旧 store 条目");
        let table = registry::ProxyTable::default();
        table.load_dynamic([old]);
        let mut panel = PanelAddState::default();
        let (mut me, mut peer) = cmd_pair();

        let add = add_cmd_with_id("cmd-add-target", "target", 7001);
        let outcome = apply_server_cmd(&table, &cfg, &store, &add, &mut panel, &mut me)
            .await
            .expect("替换新增应先在本地生效");
        assert_eq!(outcome, ServerCmdOutcome::Added("target".into()));
        let resp = expect_cmd_resp(&mut peer).await;
        assert!(resp.error.is_empty(), "{}", resp.error);
        assert_eq!(
            table.get("target").expect("新配置").remote_port,
            7001,
            "新增后本地应是新配置"
        );
        let previous: NewProxy = serde_json::from_value(
            resp.previous_proxy
                .clone()
                .expect("覆盖已有动态代理时必须带 previous_proxy"),
        )
        .expect("previous_proxy 应为 NewProxy");
        assert_eq!(previous.proxy_name, "alice.target");
        assert_eq!(previous.remote_port, 7000, "previous_proxy 应是旧配置");

        let rb = rollback_cmd("cmd-rb-target", "target", "cmd-add-target", true);
        let outcome = apply_server_cmd(&table, &cfg, &store, &rb, &mut panel, &mut me)
            .await
            .expect("回滚应成功");
        assert_eq!(
            outcome,
            ServerCmdOutcome::Restored("target".into()),
            "带 rollback_restore 的匹配回滚应恢复旧配置"
        );
        let resp = expect_cmd_resp(&mut peer).await;
        assert!(resp.error.is_empty(), "{}", resp.error);
        assert_eq!(
            table.get("target").expect("旧配置应被恢复").remote_port,
            7000,
            "回滚后必须恢复覆盖前的旧代理配置，不能只剩空表"
        );
        let stored = store.dynamic();
        assert_eq!(stored.len(), 1, "store 里也应只剩恢复后的旧条目");
        assert_eq!(stored[0].proxy.remote_port, 7000);
        assert_eq!(
            stored[0].origin,
            StoreOrigin::Local,
            "恢复 store 时不能丢掉原来源（Local 条目不应被写成 Remote）"
        );

        // 同一条回滚重复到达：当前条目已不是失败新增的配置（旧 add id 已恢复
        // 为 Local 条目的空 ID），必须幂等跳过。
        let outcome = apply_server_cmd(&table, &cfg, &store, &rb, &mut panel, &mut me)
            .await
            .expect("重复回滚也应回成功");
        assert_eq!(outcome, ServerCmdOutcome::RollbackSkipped("target".into()));
        let resp = expect_cmd_resp(&mut peer).await;
        assert!(resp.error.is_empty(), "{}", resp.error);
        assert_eq!(
            table.get("target").expect("旧配置仍在").remote_port,
            7000,
            "重复回滚不能把已恢复的旧代理删掉"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Round 18 Finding 2：A(bad) 之后 B(good) 成功新增；A 的迟到回滚
    /// （`rollback_of` 指向 A）不能删掉当前属于 B 的本地条目。
    #[tokio::test]
    async fn round18_rollback_of_older_add_keeps_later_add() {
        let cfg = cfg_for("alice");
        let table = registry::ProxyTable::default();
        let store = no_store();
        let mut panel = PanelAddState::default();
        let (mut me, mut peer) = cmd_pair();

        let a = add_cmd_with_id("cmd-a", "target", 7001);
        apply_server_cmd(&table, &cfg, &store, &a, &mut panel, &mut me)
            .await
            .expect("A 本地应用");
        let _ = expect_cmd_resp(&mut peer).await;
        let b = add_cmd_with_id("cmd-b", "target", 7002);
        apply_server_cmd(&table, &cfg, &store, &b, &mut panel, &mut me)
            .await
            .expect("B 本地应用");
        let _ = expect_cmd_resp(&mut peer).await;
        assert_eq!(
            table.get("target").expect("B 在表").remote_port,
            7002,
            "B 应已替换 A"
        );

        let rb_a = rollback_cmd("cmd-rb-a", "target", "cmd-a", false);
        let outcome = apply_server_cmd(&table, &cfg, &store, &rb_a, &mut panel, &mut me)
            .await
            .expect("A 的迟到回滚应回成功");
        assert_eq!(
            outcome,
            ServerCmdOutcome::RollbackSkipped("target".into()),
            "A 的回滚不能动当前属于 B 的条目"
        );
        let resp = expect_cmd_resp(&mut peer).await;
        assert!(resp.error.is_empty(), "{}", resp.error);
        assert_eq!(
            table.get("target").expect("B 必须还在").remote_port,
            7002,
            "B 的本地配置必须被保留"
        );
        assert!(
            !matches!(outcome, ServerCmdOutcome::Removed(_)),
            "跳过回滚时不能返回 Removed，否则会话层会补发 CloseProxy 把 B 的监听器关掉"
        );

        // 对照：B 自己的回滚（`rollback_of` 匹配）仍然正常删除。
        let rb_b = rollback_cmd("cmd-rb-b", "target", "cmd-b", false);
        let outcome = apply_server_cmd(&table, &cfg, &store, &rb_b, &mut panel, &mut me)
            .await
            .expect("B 的回滚应成功");
        assert_eq!(outcome, ServerCmdOutcome::Removed("target".into()));
        let _ = expect_cmd_resp(&mut peer).await;
        assert!(table.get("target").is_none(), "B 的回滚应删掉 B");
    }

    /// Round 18 Finding 2 / 超时清扫：服务端在客户端还没回 add 回执时超时，
    /// 此时它不知道有没有旧配置，会无条件带 `rollback_restore=true`。
    /// 本地快照显示新增前没有旧动态配置 ⇒ 必须删掉新条目（并让会话层补
    /// `CloseProxy`），不能当成"无可回滚"而留下服务端从未注册的代理。
    #[tokio::test]
    async fn round18_rollback_restore_without_previous_removes_new_add() {
        let cfg = cfg_for("alice");
        let table = registry::ProxyTable::default();
        let store = no_store();
        let mut panel = PanelAddState::default();
        let (mut me, mut peer) = cmd_pair();

        let add = add_cmd_with_id("cmd-new", "fresh", 7010);
        apply_server_cmd(&table, &cfg, &store, &add, &mut panel, &mut me)
            .await
            .expect("新增");
        let _ = expect_cmd_resp(&mut peer).await;
        assert!(table.get("fresh").is_some());

        let rb = rollback_cmd("cmd-rb-new", "fresh", "cmd-new", true);
        let outcome = apply_server_cmd(&table, &cfg, &store, &rb, &mut panel, &mut me)
            .await
            .expect("超时清扫回滚应成功");
        assert_eq!(
            outcome,
            ServerCmdOutcome::Removed("fresh".into()),
            "没有旧配置时回滚应删除新条目（并走普通 CloseProxy）"
        );
        let resp = expect_cmd_resp(&mut peer).await;
        assert!(resp.error.is_empty(), "{}", resp.error);
        assert!(table.get("fresh").is_none(), "超时新增的条目必须被删掉");
    }

    /// Round 18 Finding 2 / 服务端恢复失败：`rollback_restore=false` 的匹配
    /// 回滚仍是普通删除（依赖会话层补 `CloseProxy`），不能误走"恢复旧配置"。
    #[tokio::test]
    async fn round18_rollback_without_restore_removes_replacement() {
        let cfg = cfg_for("alice");
        let table = registry::ProxyTable::default();
        table.load_dynamic([dynamic_proxy("target", 7000)]);
        let store = no_store();
        let mut panel = PanelAddState::default();
        let (mut me, mut peer) = cmd_pair();

        let add = add_cmd_with_id("cmd-add", "target", 7001);
        apply_server_cmd(&table, &cfg, &store, &add, &mut panel, &mut me)
            .await
            .expect("替换新增");
        let _ = expect_cmd_resp(&mut peer).await;

        let rb = rollback_cmd("cmd-rb", "target", "cmd-add", false);
        let outcome = apply_server_cmd(&table, &cfg, &store, &rb, &mut panel, &mut me)
            .await
            .expect("回滚");
        assert_eq!(
            outcome,
            ServerCmdOutcome::Removed("target".into()),
            "服务端没能恢复旧注册时应删掉新条目"
        );
        let _ = expect_cmd_resp(&mut peer).await;
        assert!(table.get("target").is_none());
    }

    /// 滚动升级：旧服务端（Round 17 及更早）的回滚命令只有 `reason=rollback`、
    /// 没有 `rollback_of` / `rollback_restore`，必须保持按名字删除的旧行为。
    #[tokio::test]
    async fn round18_legacy_rollback_without_rollback_of_still_removes() {
        let cfg = cfg_for("alice");
        let table = registry::ProxyTable::default();
        table.load_dynamic([dynamic_proxy("target", 7000)]);
        let store = no_store();
        let mut panel = PanelAddState::default();
        let (mut me, mut peer) = cmd_pair();

        let add = add_cmd_with_id("cmd-legacy-add", "target", 7001);
        apply_server_cmd(&table, &cfg, &store, &add, &mut panel, &mut me)
            .await
            .expect("新增");
        let _ = expect_cmd_resp(&mut peer).await;

        let legacy = msg::ServerCmd {
            id: "cmd-legacy-rb".into(),
            op: msg::CMD_REMOVE_PROXY.into(),
            proxy_name: "target".into(),
            reason: "rollback".into(),
            ..Default::default()
        };
        let outcome = apply_server_cmd(&table, &cfg, &store, &legacy, &mut panel, &mut me)
            .await
            .expect("旧式回滚");
        assert_eq!(outcome, ServerCmdOutcome::Removed("target".into()));
        let resp = expect_cmd_resp(&mut peer).await;
        assert!(resp.error.is_empty(), "{}", resp.error);
        assert!(table.get("target").is_none(), "旧式回滚仍按名字删除");
    }

    /// 服务端恢复了旧注册（`rollback_restore=true`），但客户端没有对应快照
    /// （例如新增根本没应用到本地）：不能乱删当前条目，也不能补 `CloseProxy`。
    #[tokio::test]
    async fn round18_rollback_restore_with_missing_snapshot_keeps_entry() {
        let cfg = cfg_for("alice");
        let table = registry::ProxyTable::default();
        let store = no_store();
        let mut panel = PanelAddState::default();
        let (mut me, mut peer) = cmd_pair();

        let add = add_cmd_with_id("cmd-lost", "kept", 7010);
        apply_server_cmd(&table, &cfg, &store, &add, &mut panel, &mut me)
            .await
            .expect("新增");
        let _ = expect_cmd_resp(&mut peer).await;
        // 模拟本地快照丢失。
        panel.snapshots.remove("kept");

        let rb = rollback_cmd("cmd-rb-lost", "kept", "cmd-lost", true);
        let outcome = apply_server_cmd(&table, &cfg, &store, &rb, &mut panel, &mut me)
            .await
            .expect("缺快照的回滚应回成功");
        assert_eq!(outcome, ServerCmdOutcome::RollbackSkipped("kept".into()));
        let resp = expect_cmd_resp(&mut peer).await;
        assert!(resp.error.is_empty(), "{}", resp.error);
        assert!(
            table.get("kept").is_some(),
            "缺快照时不能把服务端已恢复的旧注册对应条目乱删"
        );
    }

    /// Round 18 Finding 3：面板/API 新增的 `ServerCmdResp` 必须带上客户端级
    /// `use_encryption` / `use_compression`（代理级取或客户端级），否则服务端
    /// 按未加密/未压缩注册，而客户端 work conn 仍按 cfg 包装 ⇒ 数据全乱。
    #[tokio::test]
    async fn round18_add_response_reports_effective_client_level_flags() {
        let mut cfg = cfg_for("alice");
        cfg.use_encryption = true;
        cfg.use_compression = true;
        let table = registry::ProxyTable::default();
        table.load_dynamic([ProxyConfig {
            name: "target".to_string(),
            proxy_type: "tcp".to_string(),
            local_addr: "127.0.0.1:8080".to_string(),
            remote_port: 7000,
            use_encryption: true,
            ..Default::default()
        }]);
        let store = no_store();
        let mut panel = PanelAddState::default();
        let (mut me, mut peer) = cmd_pair();

        let add = add_cmd_with_id("cmd-enc", "target", 7001);
        apply_server_cmd(&table, &cfg, &store, &add, &mut panel, &mut me)
            .await
            .expect("新增");
        let resp = expect_cmd_resp(&mut peer).await;
        assert!(resp.error.is_empty(), "{}", resp.error);
        assert!(
            resp.use_encryption,
            "客户端级 use_encryption=true 必须随 add 回执告诉服务端"
        );
        assert!(
            resp.use_compression,
            "客户端级 use_compression=true 必须随 add 回执告诉服务端"
        );
        let previous: NewProxy = serde_json::from_value(
            resp.previous_proxy
                .clone()
                .expect("覆盖动态代理时应带 previous_proxy"),
        )
        .expect("previous_proxy 应为 NewProxy");
        assert!(
            previous.use_encryption && previous.use_compression,
            "旧配置的 previous_proxy 同样要带客户端级有效开关（服务端恢复旧注册时要用）"
        );
        assert_eq!(previous.remote_port, 7000);

        // 没有覆盖旧条目时 previous_proxy 为空。
        let add_new = add_cmd_with_id("cmd-enc2", "fresh", 7002);
        apply_server_cmd(&table, &cfg, &store, &add_new, &mut panel, &mut me)
            .await
            .expect("新增 fresh");
        let resp = expect_cmd_resp(&mut peer).await;
        assert!(resp.use_encryption && resp.use_compression);
        assert!(
            resp.previous_proxy.is_none(),
            "没有旧动态条目时 previous_proxy 应为空"
        );

        // 对照：客户端级全关 + 代理级显式打开 ⇒ 有效开关仍应为 true。
        let cfg_off = cfg_for("alice");
        let table2 = registry::ProxyTable::default();
        let (mut me2, mut peer2) = cmd_pair();
        let mut proxy_on = dynamic_proxy("proxy-on", 7003);
        proxy_on.use_encryption = true;
        let cmd_on = msg::ServerCmd {
            id: "cmd-proxy-on".into(),
            op: msg::CMD_ADD_PROXY.into(),
            proxy_name: "proxy-on".into(),
            proxy: Some(serde_json::to_value(&proxy_on).unwrap()),
            reason: "dashboard".into(),
            ..Default::default()
        };
        apply_server_cmd(&table2, &cfg_off, &store, &cmd_on, &mut panel, &mut me2)
            .await
            .expect("新增 proxy-on");
        let resp = expect_cmd_resp(&mut peer2).await;
        assert!(
            resp.use_encryption,
            "代理级 use_encryption=true 也必须出现在有效开关里"
        );
        assert!(!resp.use_compression);
    }

    // -----------------------------------------------------------------------
    // Round 19：大 `previous_proxy` 回执的帧上限裁剪
    // -----------------------------------------------------------------------

    fn cmd_pair_v2() -> (FrpConn, FrpConn) {
        let (a, b) = tokio::io::duplex(1024 * 1024);
        (
            FrpConn::new(Box::pin(a), frp::WireVersion::V2),
            FrpConn::new(Box::pin(b), frp::WireVersion::V2),
        )
    }

    fn cmd_pair_v1_large() -> (FrpConn, FrpConn) {
        let (a, b) = tokio::io::duplex(1024 * 1024);
        let mut a = FrpConn::new(Box::pin(a), frp::WireVersion::V1);
        let mut b = FrpConn::new(Box::pin(b), frp::WireVersion::V1);
        a.set_v1_max_msg_len(frp::v1::LARGE_UDP_MAX_MSG_LENGTH);
        b.set_v1_max_msg_len(frp::v1::LARGE_UDP_MAX_MSG_LENGTH);
        (a, b)
    }

    /// 把旧动态 `ProxyConfig` 的 `NewProxy` v2 载荷（2 字节类型号 + JSON）垫到
    /// 指定大小，用来构造贴近 65,536 上限的替换场景。
    fn padded_old_proxy(cfg: &ClientConfig, name: &str, target_payload: usize) -> ProxyConfig {
        let mut old = dynamic_proxy(name, 7000);
        let payload_len = |p: &ProxyConfig| {
            FrpMessage::NewProxy(effective_new_proxy(p, cfg))
                .encode()
                .expect("编码 NewProxy")
                .len()
        };
        assert!(
            payload_len(&old) <= target_payload,
            "目标载荷小于空 NewProxy 的 {}",
            payload_len(&old)
        );
        let mut lo = 0usize;
        let mut hi = target_payload;
        while lo < hi {
            let mid = (lo + hi).div_ceil(2);
            old.annotations.insert("pad".into(), "x".repeat(mid));
            if payload_len(&old) <= target_payload {
                lo = mid;
            } else {
                hi = mid - 1;
            }
        }
        old.annotations.insert("pad".into(), "x".repeat(lo));
        assert_eq!(payload_len(&old), target_payload, "垫到目标载荷");
        old
    }

    async fn recv_cmd_resp_within(peer: &mut FrpConn, within: Duration) -> msg::ServerCmdResp {
        let got = tokio::time::timeout(within, peer.recv_msg())
            .await
            .expect("回执必须在超时内到达")
            .expect("读回执");
        match got {
            Some(FrpMessage::ServerCmdResp(r)) => r,
            other => panic!("应当是 ServerCmdResp，实际：{other:?}"),
        }
    }

    /// Round 19 Finding 2a：60 KB 长名字替换。旧 `NewProxy` 与新外层
    /// `proxy_name` 各带一份 60 KB 名字，会把 v2 回执撑到 ~120 KB；清掉重复的
    /// 外层名字后应能放进 65,536 并正常收到回执。
    #[tokio::test]
    async fn round19_long_name_replacement_fits_v2_response() {
        let cfg = cfg_for("alice");
        let name = "x".repeat(60_000);
        let table = registry::ProxyTable::default();
        table.load_dynamic([dynamic_proxy(&name, 7000)]);
        let store = no_store();
        let mut panel = PanelAddState::default();
        let (mut me, mut peer) = cmd_pair_v2();
        assert_eq!(
            outbound_message_body_limit(&me),
            frp::wire::MAX_FRAME_PAYLOAD - 2,
            "v2 消息体上限应扣除 2 字节类型号"
        );

        let add = add_cmd_with_id("cmd-add-long", &name, 7001);
        let outcome = tokio::time::timeout(
            Duration::from_secs(5),
            apply_server_cmd(&table, &cfg, &store, &add, &mut panel, &mut me),
        )
        .await
        .expect("长名字替换不能卡在发送上")
        .expect("长名字替换应能发出回执");
        assert_eq!(outcome, ServerCmdOutcome::Added(name.clone()));

        let resp = recv_cmd_resp_within(&mut peer, Duration::from_secs(5)).await;
        assert!(resp.error.is_empty(), "{}", resp.error);
        let encoded = FrpMessage::ServerCmdResp(resp.clone())
            .encode()
            .expect("编码回执");
        assert!(
            encoded.len() <= frp::wire::MAX_FRAME_PAYLOAD,
            "回执帧载荷 {} 仍超过 v2 上限 {}",
            encoded.len(),
            frp::wire::MAX_FRAME_PAYLOAD
        );
        assert!(
            resp.proxy_name.is_empty(),
            "有 previous_proxy 时应省掉重复的外层 proxy_name"
        );
        let previous: NewProxy = serde_json::from_value(
            resp.previous_proxy
                .clone()
                .expect("去掉重复外层名字后 previous_proxy 应仍放得下"),
        )
        .expect("previous_proxy 应为 NewProxy");
        assert_eq!(previous.remote_port, 7000, "旧配置应保留旧端口");
        assert_eq!(
            previous.proxy_name,
            format!("alice.{name}"),
            "previous_proxy 内层名字应保留（服务端据此匹配本次新增）"
        );
        // 对照：若外层名字不去重，回执确实会超出上限。
        let mut full = resp.clone();
        full.proxy_name = name.clone();
        assert!(
            FrpMessage::ServerCmdResp(full)
                .encode()
                .expect("encode")
                .len()
                > frp::wire::MAX_FRAME_PAYLOAD
        );
        assert_eq!(
            table.get(&name).expect("新配置").remote_port,
            7001,
            "本地新增仍应生效"
        );
    }

    /// Round 19 Finding 2b：v1 默认 10,240 上限下，60 KB 名字替换连
    /// `previous_proxy` 里的名字也放不下；此时应再省掉内层名字（服务端用
    /// pending 的线上名回填），回执仍能送达且旧配置信息不丢。
    #[tokio::test]
    async fn round19_long_name_v1_default_limit_drops_inner_previous_name() {
        let cfg = cfg_for("alice");
        let name = "x".repeat(60_000);
        let table = registry::ProxyTable::default();
        table.load_dynamic([dynamic_proxy(&name, 7000)]);
        let store = no_store();
        let mut panel = PanelAddState::default();
        let (mut me, mut peer) = cmd_pair();
        assert_eq!(
            outbound_message_body_limit(&me),
            frp::v1::DEFAULT_MAX_MSG_LENGTH as usize,
            "未协商 udp_large 的 v1 上限应是 10,240"
        );

        let add = add_cmd_with_id("cmd-add-long-v1", &name, 7001);
        let outcome = tokio::time::timeout(
            Duration::from_secs(5),
            apply_server_cmd(&table, &cfg, &store, &add, &mut panel, &mut me),
        )
        .await
        .expect("v1 长名字替换不能卡在发送上")
        .expect("v1 长名字替换应通过裁剪发出回执");
        assert_eq!(outcome, ServerCmdOutcome::Added(name.clone()));

        let resp = recv_cmd_resp_within(&mut peer, Duration::from_secs(5)).await;
        assert!(resp.error.is_empty(), "{}", resp.error);
        let body = FrpMessage::ServerCmdResp(resp.clone())
            .encode_body()
            .expect("编码回执体");
        assert!(
            body.len() <= frp::v1::DEFAULT_MAX_MSG_LENGTH as usize,
            "v1 回执体 {} 超过默认上限 10,240",
            body.len()
        );
        assert!(resp.proxy_name.is_empty(), "外层 proxy_name 已在下沉前省掉");
        let raw_previous = resp
            .previous_proxy
            .clone()
            .expect("去掉两层冗余名字后旧配置本身应仍放得下");
        assert!(
            raw_previous.get("proxy_name").is_none(),
            "previous_proxy 内层名字应被省掉，由服务端回填"
        );
        let previous: NewProxy =
            serde_json::from_value(raw_previous).expect("previous_proxy 应为 NewProxy");
        assert_eq!(previous.remote_port, 7000);
        assert!(previous.proxy_name.is_empty());
        assert_eq!(
            table.get(&name).expect("新配置").remote_port,
            7001,
            "本地新增仍应生效"
        );
    }

    /// Round 19 Finding 2b（协商 udp_large 的 v1）：上限 66,060 下，60 KB 名字
    /// 替换去掉重复外层名字后应能连同 `previous_proxy` 一起放下（对照默认
    /// 10,240 的裁剪分支）。
    #[tokio::test]
    async fn round19_long_name_v1_large_limit_fits_with_previous_proxy() {
        let cfg = cfg_for("alice");
        let name = "x".repeat(60_000);
        let table = registry::ProxyTable::default();
        table.load_dynamic([dynamic_proxy(&name, 7000)]);
        let store = no_store();
        let mut panel = PanelAddState::default();
        let (mut me, mut peer) = cmd_pair_v1_large();
        assert_eq!(outbound_message_body_limit(&me), 66_060);

        let add = add_cmd_with_id("cmd-add-long-v1-large", &name, 7001);
        let outcome = tokio::time::timeout(
            Duration::from_secs(5),
            apply_server_cmd(&table, &cfg, &store, &add, &mut panel, &mut me),
        )
        .await
        .expect("v1 udp_large 长名字替换不能卡在发送上")
        .expect("66,060 上限下应能发出裁剪后的回执");
        assert_eq!(outcome, ServerCmdOutcome::Added(name.clone()));

        let resp = recv_cmd_resp_within(&mut peer, Duration::from_secs(5)).await;
        assert!(resp.error.is_empty(), "{}", resp.error);
        let body = FrpMessage::ServerCmdResp(resp.clone())
            .encode_body()
            .expect("编码回执体");
        assert!(
            body.len() <= frp::v1::LARGE_UDP_MAX_MSG_LENGTH as usize,
            "v1 回执体 {} 超过 udp_large 上限 66,060",
            body.len()
        );
        assert!(resp.proxy_name.is_empty(), "重复的外层名字应被省掉");
        let previous: NewProxy = serde_json::from_value(
            resp.previous_proxy
                .clone()
                .expect("66,060 上限下去掉外层名字后旧配置应仍放得下"),
        )
        .expect("previous_proxy 应为 NewProxy");
        assert_eq!(previous.remote_port, 7000);
        assert_eq!(previous.proxy_name, format!("alice.{name}"));
        assert_eq!(
            table.get(&name).expect("新配置").remote_port,
            7001,
            "本地新增仍应生效"
        );
    }

    /// Round 19 Finding 2c：旧配置元数据 / 注解本身已占满 65,536 帧时，
    /// 任何形式的 `previous_proxy` 都放不下，回执必须省略它并保留外层名字；
    /// 服务端会回退 `registered_wires` 快照。注册窗口的缓冲发送路径同样
    /// 不能把超限帧塞进 outbox。
    #[tokio::test]
    async fn round19_near_limit_annotation_replacement_omits_previous_proxy() {
        let cfg = cfg_for("alice");
        let old = padded_old_proxy(&cfg, "target", frp::wire::MAX_FRAME_PAYLOAD);
        let old_value =
            serde_json::to_value(effective_new_proxy(&old, &cfg)).expect("序列化旧配置");
        let table = registry::ProxyTable::default();
        table.load_dynamic([old]);
        let store = no_store();
        let mut panel = PanelAddState::default();
        let (mut me, mut peer) = cmd_pair_v2();

        // 模拟注册窗口：回执走 buffered outbox（只入队、随后统一 flush）。
        me.begin_buffered_send();
        let add = add_cmd_with_id("cmd-add-near", "target", 7001);
        let outcome = tokio::time::timeout(
            Duration::from_secs(5),
            apply_server_cmd(&table, &cfg, &store, &add, &mut panel, &mut me),
        )
        .await
        .expect("近上限替换不能卡在 outbox 编码上")
        .expect("近上限替换应能入队回执");
        me.end_buffered_send();
        assert_eq!(outcome, ServerCmdOutcome::Added("target".into()));
        me.flush_outbox().await.expect("flush 裁剪后的回执");

        let resp = recv_cmd_resp_within(&mut peer, Duration::from_secs(5)).await;
        assert!(resp.error.is_empty(), "{}", resp.error);
        let encoded = FrpMessage::ServerCmdResp(resp.clone())
            .encode()
            .expect("编码回执");
        assert!(
            encoded.len() <= frp::wire::MAX_FRAME_PAYLOAD,
            "回执帧载荷 {} 超过 v2 上限 {}",
            encoded.len(),
            frp::wire::MAX_FRAME_PAYLOAD
        );
        assert!(
            resp.previous_proxy.is_none(),
            "旧配置已占满一帧时只能省略 previous_proxy，让服务端用 registered_wires 快照"
        );
        assert_eq!(
            resp.proxy_name, "target",
            "丢弃 previous_proxy 后应保留外层名字（服务端用于日志 / 兼容）"
        );
        // 对照：带完整 previous_proxy 的回执一定超 v2 上限。
        let full = msg::ServerCmdResp {
            previous_proxy: Some(old_value),
            proxy_name: "target".into(),
            ..resp.clone()
        };
        assert!(
            FrpMessage::ServerCmdResp(full)
                .encode()
                .expect("encode")
                .len()
                > frp::wire::MAX_FRAME_PAYLOAD
        );
        assert_eq!(
            table.get("target").expect("新配置").remote_port,
            7001,
            "本地新增仍应生效"
        );
    }

    /// 限流上限函数本身的口径：v1 默认 10,240 / 协商 udp_large 66,060；
    /// v2 是帧上限减去 2 字节类型号。
    #[tokio::test]
    async fn round19_outbound_body_limit_matches_active_wire_version() {
        let (v2, _) = cmd_pair_v2();
        assert_eq!(outbound_message_body_limit(&v2), 65_534);

        let (v1, _) = cmd_pair();
        assert_eq!(outbound_message_body_limit(&v1), 10_240);

        let (v1_large, _) = cmd_pair_v1_large();
        assert_eq!(
            outbound_message_body_limit(&v1_large),
            frp::v1::LARGE_UDP_MAX_MSG_LENGTH as usize
        );
        assert_eq!(outbound_message_body_limit(&v1_large), 66_060);
    }

    /// Round 19（配合本机 Web 新增在途场景）：覆盖前旧动态条目只存在于内存、
    /// 尚未落盘时，回滚恢复了内存配置也必须把它按 Local 来源写回 store；
    /// 旧实现在这里执行 `store.remove`，导致"内存里恢复了、store 里仍为空"。
    #[tokio::test]
    async fn round19_rollback_restore_persists_inflight_unstored_previous_to_local() {
        let dir = std::env::temp_dir().join(format!("frpx-cmd-r19-store-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("store.json");
        let mut cfg = cfg_for("alice");
        cfg.store.path = path.to_string_lossy().into_owned();
        let store = store::Store::from_config(&cfg).expect("store");
        let old = dynamic_proxy("target", 7000);
        let table = registry::ProxyTable::default();
        // 模拟本机 Web 新增仍在等 NewProxyResp：内存表已有条目，但 store 尚未落盘。
        table.load_dynamic([old]);
        assert!(store.dynamic().is_empty(), "前置：store 里还没有旧条目");
        let mut panel = PanelAddState::default();
        let (mut me, mut peer) = cmd_pair();

        let add = add_cmd_with_id("cmd-add-inflight", "target", 7001);
        apply_server_cmd(&table, &cfg, &store, &add, &mut panel, &mut me)
            .await
            .expect("面板新增应先在本地生效");
        let resp = expect_cmd_resp(&mut peer).await;
        assert!(resp.error.is_empty(), "{}", resp.error);
        assert!(
            resp.previous_proxy.is_some(),
            "覆盖内存里的旧动态条目时仍应带 previous_proxy"
        );

        let rb = rollback_cmd("cmd-rb-inflight", "target", "cmd-add-inflight", true);
        let outcome = apply_server_cmd(&table, &cfg, &store, &rb, &mut panel, &mut me)
            .await
            .expect("回滚应成功");
        assert_eq!(outcome, ServerCmdOutcome::Restored("target".into()));
        let resp = expect_cmd_resp(&mut peer).await;
        assert!(resp.error.is_empty(), "{}", resp.error);
        assert_eq!(
            table.get("target").expect("旧配置应恢复到内存").remote_port,
            7000
        );
        let stored = store.dynamic();
        assert_eq!(stored.len(), 1, "恢复的旧配置必须写回 store，不能是空");
        assert_eq!(stored[0].proxy.remote_port, 7000);
        assert_eq!(
            stored[0].origin,
            StoreOrigin::Local,
            "在途 Web 新增的旧条目只能按本机 Local 来源写回"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Round 20：`start` / `enabled` 启动过滤只会把 store 行从运行态摘掉，
    /// 行本身仍留在 `Store::dynamic()`。本机 Web 新增还在等 `NewProxyResp`
    /// （尚未落盘）时，同名面板新增若在 store 里按名字查到那条被过滤的旧行，
    /// 回滚时会把 6900 的旧行写回去，覆盖内存里已恢复的 7000 Web 配置。
    ///
    /// 现在只有与覆盖前内存配置一致的 store 行才代表旧来源；stale 行必须
    /// 忽略，恢复后的 Web 配置按 Local 重新落盘，重启后仍是 7000。
    #[tokio::test]
    #[allow(clippy::field_reassign_with_default)]
    async fn round20_rollback_restore_ignores_stale_filtered_store_row_and_persists_web_local() {
        let dir =
            std::env::temp_dir().join(format!("frpx-cmd-r20-stale-store-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("store.json");
        let mut cfg = cfg_for("alice");
        cfg.store.path = path.to_string_lossy().into_owned();
        let store = store::Store::from_config(&cfg).expect("store");
        // 被启动过滤掉的旧行：同名、6900、而且来源是 Remote（若恢复时直接
        // 沿用 stored.origin，会使 Web 配置在重启时按远程口径校验失败）。
        store
            .put(&dynamic_proxy("target", 6900))
            .expect("写入 stale 旧 store 行");

        // 在途本机 Web 新增：内存表是 7000，且带只有本机来源才允许的非回环
        // `local_addr`；store 里仍是上面那条被过滤的旧行。
        let mut web = dynamic_proxy("target", 7000);
        web.local_addr = "10.1.2.3:8080".to_string();
        let table = registry::ProxyTable::default();
        table.load_dynamic([web.clone()]);
        assert_eq!(
            store.dynamic()[0].proxy.remote_port,
            6900,
            "前置：store 里是与内存 7000 不一致的 stale 旧行"
        );
        let mut panel = PanelAddState::default();
        let (mut me, mut peer) = cmd_pair();

        let add = add_cmd_with_id("cmd-add-stale-row", "target", 7001);
        let outcome = apply_server_cmd(&table, &cfg, &store, &add, &mut panel, &mut me)
            .await
            .expect("面板新增应先在本地生效");
        assert_eq!(outcome, ServerCmdOutcome::Added("target".into()));
        let resp = expect_cmd_resp(&mut peer).await;
        assert!(resp.error.is_empty(), "{}", resp.error);
        assert_eq!(
            resp.previous_proxy
                .as_ref()
                .expect("previous_proxy")
                .get("remote_port")
                .and_then(|v| v.as_u64()),
            Some(7000),
            "previous_proxy 必须来自覆盖前的内存 Web 配置，而不是 stale store 行"
        );

        let rb = rollback_cmd("cmd-rb-stale-row", "target", "cmd-add-stale-row", true);
        let outcome = apply_server_cmd(&table, &cfg, &store, &rb, &mut panel, &mut me)
            .await
            .expect("回滚应成功");
        assert_eq!(outcome, ServerCmdOutcome::Restored("target".into()));
        let resp = expect_cmd_resp(&mut peer).await;
        assert!(resp.error.is_empty(), "{}", resp.error);

        let live = table.get("target").expect("恢复后的 Web 配置应在本地表");
        assert_eq!(live.remote_port, 7000, "内存必须恢复回 Web 配置");
        assert_eq!(live.local_addr, "10.1.2.3:8080");

        let stored = store.dynamic();
        assert_eq!(stored.len(), 1, "store 应有唯一一条恢复后的配置");
        assert_eq!(
            stored[0].proxy.remote_port, 7000,
            "store 必须写回恢复后的 Web 配置，不能被 stale 的 6900 覆盖"
        );
        assert_eq!(
            stored[0].origin,
            StoreOrigin::Local,
            "恢复的 Web 配置必须按 Local 来源落盘"
        );

        // 重启视角：带非回环 local_addr 的 Web 配置必须能按 Local 口径恢复。
        let reloaded = store::Store::from_config(&cfg).expect("重新加载 store");
        let entries = reloaded.dynamic();
        assert_eq!(entries.len(), 1, "重启后 Web 配置不能丢");
        assert_eq!(entries[0].proxy.remote_port, 7000);
        assert_eq!(entries[0].proxy.local_addr, "10.1.2.3:8080");
        assert_eq!(entries[0].origin, StoreOrigin::Local);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Round 20 对照：与覆盖前内存配置**一致**的同名 store 行仍代表旧来源，
    /// 回滚恢复时必须保留 Remote（不能因为新加的 stale 过滤把原来源改成 Local）。
    #[tokio::test]
    async fn round20_rollback_restore_keeps_origin_for_matching_stored_row() {
        let dir =
            std::env::temp_dir().join(format!("frpx-cmd-r20-keep-origin-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("store.json");
        let mut cfg = cfg_for("alice");
        cfg.store.path = path.to_string_lossy().into_owned();
        let store = store::Store::from_config(&cfg).expect("store");
        let old = dynamic_proxy("target", 7000);
        store.put(&old).expect("写入旧的 Remote store 行");
        let table = registry::ProxyTable::default();
        table.load_dynamic([old]);
        let mut panel = PanelAddState::default();
        let (mut me, mut peer) = cmd_pair();

        let add = add_cmd_with_id("cmd-add-match", "target", 7001);
        apply_server_cmd(&table, &cfg, &store, &add, &mut panel, &mut me)
            .await
            .expect("面板新增应先在本地生效");
        let resp = expect_cmd_resp(&mut peer).await;
        assert!(resp.error.is_empty(), "{}", resp.error);

        let rb = rollback_cmd("cmd-rb-match", "target", "cmd-add-match", true);
        let outcome = apply_server_cmd(&table, &cfg, &store, &rb, &mut panel, &mut me)
            .await
            .expect("回滚应成功");
        assert_eq!(outcome, ServerCmdOutcome::Restored("target".into()));
        let resp = expect_cmd_resp(&mut peer).await;
        assert!(resp.error.is_empty(), "{}", resp.error);

        let stored = store.dynamic();
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].proxy.remote_port, 7000);
        assert_eq!(
            stored[0].origin,
            StoreOrigin::Remote,
            "匹配的旧 Remote 行恢复后来源应保持 Remote"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Round 20：新服务端省略 `ServerCmd(add_proxy)` 重复的 `proxy_name` 后，
    /// 客户端必须从 `proxy.name` 取目标名，并在回执里回填实际名字。
    /// 旧服务端（两份都带）由其它已有用例覆盖。
    #[tokio::test]
    async fn round20_add_command_without_outer_proxy_name_uses_proxy_name() {
        let cfg = cfg_for("alice");
        let table = registry::ProxyTable::default();
        let store = no_store();
        let mut panel = PanelAddState::default();
        let (mut me, mut peer) = cmd_pair();

        let mut add = add_cmd_with_id("cmd-no-outer-name", "target", 7001);
        add.proxy_name.clear();
        let outcome = apply_server_cmd(&table, &cfg, &store, &add, &mut panel, &mut me)
            .await
            .expect("省略外层 proxy_name 的 add_proxy 必须能正常执行");
        assert_eq!(outcome, ServerCmdOutcome::Added("target".into()));
        let resp = expect_cmd_resp(&mut peer).await;
        assert!(resp.error.is_empty(), "{}", resp.error);
        assert_eq!(
            resp.proxy_name, "target",
            "回执必须回填 proxy.name，不能留下空名字"
        );
        assert_eq!(table.get("target").expect("新增应落表").remote_port, 7001);
    }

    /// Round 21 client-health：`add_proxy` 已经在本地落表，但随后的
    /// `ServerCmdResp` 发送失败时，不能把已经生效的本地结果丢掉。
    ///
    /// 旧实现用 `conn.send_msg(...).await?` 直接返回 `Err`，调用方
    /// `settle_server_cmd` 的 `Err(_) => {}` 便跳过 `health.reset` 与
    /// `last_health.remove`：新配置的健康探测不启动，旧配置的探测任务继续
    /// 探旧地址并在重连后污染新配置。
    #[tokio::test]
    async fn round21_add_applied_before_failed_ack_still_resets_health() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        use crate::health;
        use crate::session::{settle_server_cmd, ProxyAttempts};

        // 新配置的 local_addr 指向这个真监听：若 reset 启动探测，应立即命中。
        let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits2 = hits.clone();
        tokio::spawn(async move {
            while let Ok((s, _)) = target.accept().await {
                hits2.fetch_add(1, Ordering::SeqCst);
                drop(s);
            }
        });

        let cfg = cfg_for("alice");
        let old = ProxyConfig {
            name: "target".into(),
            proxy_type: "tcp".into(),
            local_addr: "127.0.0.1:1".into(),
            remote_port: 7000,
            ..Default::default()
        };
        let table = registry::ProxyTable::default();
        table.insert_dynamic(old).expect("旧动态代理应可插入");
        let store = no_store();
        let health = health::Monitor::start(&cfg);

        let newp = ProxyConfig {
            name: "target".into(),
            proxy_type: "tcp".into(),
            local_addr: target_addr.to_string(),
            remote_port: 7001,
            health_check_type: "tcp".into(),
            health_check_interval_s: 1,
            health_check_timeout_s: 1,
            health_check_max_failed: 1,
            ..Default::default()
        };
        let mut add = add_cmd_with_id("cmd-dead-ack", "target", 7001);
        add.proxy = Some(serde_json::to_value(&newp).unwrap());

        // 控制连接的读半端已 drop：本地应用成功后，回执 send 必然失败。
        let (io, peer) = tokio::io::duplex(4096);
        drop(peer);
        let mut conn = FrpConn::new(Box::pin(io), frp::WireVersion::V1);

        let mut panel = PanelAddState::default();
        let outcome = apply_server_cmd(&table, &cfg, &store, &add, &mut panel, &mut conn).await;
        assert_eq!(
            outcome.expect("回执发送失败不应丢弃已生效的本地 add 结果"),
            ServerCmdOutcome::Added("target".into())
        );
        assert_eq!(
            table.get("target").map(|p| p.local_addr.clone()),
            Some(target_addr.to_string()),
            "add_proxy_cmd 已在返回前把新配置写入本地表（前提）"
        );

        let mut last_health = health::HealthSnapshot::new();
        let mut attempts = ProxyAttempts::default();
        let re_registered = settle_server_cmd(
            &Ok(ServerCmdOutcome::Added("target".into())),
            &table,
            &health,
            None,
            &mut last_health,
            &mut attempts,
            &cfg,
            &mut conn,
        )
        .await
        .expect("settle 不应因回执失败再报错");
        assert!(re_registered.is_empty(), "Added 无需补发 NewProxy");
        assert!(
            !last_health.contains_key("target"),
            "Added 必须清掉该名字的 last_health 基线"
        );

        tokio::time::sleep(Duration::from_millis(500)).await;
        let snap = health.subscribe().borrow().clone();
        assert!(
            hits.load(Ordering::SeqCst) >= 1,
            "回执发送失败不改变“add 已在本地生效”的事实：新配置的 health 探测应已启动；hits={} snapshot={snap:?}",
            hits.load(Ordering::SeqCst)
        );
        assert_eq!(
            snap.get("target"),
            Some(&true),
            "新配置 reset 后快照应包含 target=true"
        );
    }

    /// Round 21 client-health：`remove_proxy` 回执发送失败时，本地删除同样
    /// 已经生效：`settle_server_cmd` 必须先清掉健康状态 / 基线与尝试账本，再
    /// 尝试补发 `CloseProxy`（该发送失败会把错误上抛给会话触发重连）。
    #[tokio::test]
    async fn round21_remove_applied_before_failed_ack_still_clears_health() {
        use crate::health;
        use crate::session::{settle_server_cmd, ProxyAttempts};

        let cfg = cfg_for("alice");
        let table = registry::ProxyTable::default();
        table
            .insert_dynamic(dynamic_proxy("target", 7000))
            .expect("旧动态代理应可插入");
        let store = no_store();
        let mut panel = PanelAddState::default();

        let (io, peer) = tokio::io::duplex(4096);
        drop(peer);
        let mut conn = FrpConn::new(Box::pin(io), frp::WireVersion::V1);

        let outcome = apply_server_cmd(
            &table,
            &cfg,
            &store,
            &remove_cmd("target"),
            &mut panel,
            &mut conn,
        )
        .await
        .expect("回执发送失败不应丢弃已生效的本地 remove 结果");
        assert_eq!(outcome, ServerCmdOutcome::Removed("target".into()));
        assert!(table.get("target").is_none(), "本地表应已删除 target");

        let health = health::Monitor::detached();
        health.record("target", "target", false, 1);
        assert!(!health.is_healthy("target"), "前提：删除前健康状态为 false");
        let mut last_health = health::HealthSnapshot::new();
        last_health.insert("target".into(), false);
        let mut attempts = ProxyAttempts::default();
        attempts.begin("target");

        let _err = settle_server_cmd(
            &Ok(outcome),
            &table,
            &health,
            None,
            &mut last_health,
            &mut attempts,
            &cfg,
            &mut conn,
        )
        .await
        .expect_err("连接已断，补发 CloseProxy 失败应把错误上抛给会话触发重连");
        assert!(
            health.is_healthy("target"),
            "删除后健康状态必须已清掉（缺失 ⇒ 健康），不能留下旧 false 快照"
        );
        assert!(
            !last_health.contains_key("target"),
            "删除后 last_health 基线必须已清掉"
        );
        let settled = attempts.finish("target").expect("删除应结算旧尝试");
        assert!(settled.stale, "删除应让删除前的在途尝试过期");
    }

    /// Round 24 Finding 1：面板删除插件改写过的动态代理。
    ///
    /// 服务端 admin 会把面板上的线上全名剥成裸线上名（`alice.renamed` →
    /// `renamed`）再下发；本地键与配置名仍是 `target`。原样 / 剥前缀都查不到
    /// 时只能按 `NewProxyResp` 确认的 `wire_aliases` 反查。修复前 remove 返回
    /// “本地没有名为 [renamed] 的代理”，而服务端已经摘掉注册：本地表与 store
    /// 的条目残留，重连后代理又会复活。旧服务端下发的完整线上名同样要能反查。
    #[tokio::test]
    async fn round24_remove_renamed_dynamic_proxy_by_wire_name() {
        let dir = std::env::temp_dir().join(format!("frpx-cmd-r24-alias-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("store.json");
        let mut cfg = cfg_for("alice");
        cfg.store.path = path.to_string_lossy().into_owned();
        let store = store::Store::from_config(&cfg).expect("store");
        let table = registry::ProxyTable::default();
        let (mut me, mut peer) = cmd_pair();

        apply_cmd(&table, "alice", &store, &add_cmd("target"), &mut me)
            .await
            .expect("动态添加 target");
        let resp = expect_cmd_resp(&mut peer).await;
        assert!(resp.error.is_empty(), "{}", resp.error);
        table.set_wire_alias("target", "alice.renamed");
        assert!(
            store.dynamic().iter().any(|s| s.proxy.name == "target"),
            "前提：target 已落 store"
        );

        // 新服务端：面板显示 `alice.renamed`，下发的是剥掉前缀的 `renamed`。
        let outcome = apply_cmd(&table, "alice", &store, &remove_cmd("renamed"), &mut me)
            .await
            .expect("插件改名后的裸线上名必须能反查到本地 target 并删除");
        assert_eq!(outcome, ServerCmdOutcome::Removed("target".into()));
        let resp = expect_cmd_resp(&mut peer).await;
        assert!(resp.error.is_empty(), "{}", resp.error);
        assert!(table.get("target").is_none(), "本地 target 应已删除");
        assert!(
            store.dynamic().iter().all(|s| s.proxy.name != "target"),
            "store 里的 target 也要删掉，否则重启 / 重连后复活"
        );
        assert_eq!(
            table.wire_name("target", "alice"),
            "alice.renamed",
            "删除后别名要留给 settle_server_cmd 补发的 CloseProxy"
        );

        // 旧服务端：转发面板上的完整线上名 `alice.renamed2` 也必须能反查。
        apply_cmd(&table, "alice", &store, &add_cmd("target2"), &mut me)
            .await
            .expect("动态添加 target2");
        let resp = expect_cmd_resp(&mut peer).await;
        assert!(resp.error.is_empty(), "{}", resp.error);
        table.set_wire_alias("target2", "alice.renamed2");
        let outcome = apply_cmd(
            &table,
            "alice",
            &store,
            &remove_cmd("alice.renamed2"),
            &mut me,
        )
        .await
        .expect("完整线上名也必须能按别名反查删除");
        assert_eq!(outcome, ServerCmdOutcome::Removed("target2".into()));
        let resp = expect_cmd_resp(&mut peer).await;
        assert!(resp.error.is_empty(), "{}", resp.error);
        assert!(table.get("target2").is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Round 24 Finding 1 的边界：别名反查不能绕过“只许删动态代理”的保护，
    /// 也不能让别人的 user 前缀 / 不匹配的别名误删条目。
    #[tokio::test]
    async fn round24_remove_alias_fallback_respects_origin_and_unknown_names() {
        let (mut me, mut peer) = cmd_pair();

        // 配置来源的代理被插件改名：按线上别名删除仍必须拒绝，不能删配置代理。
        let table = registry::ProxyTable::from_iter([dynamic_proxy("cfg", 7000)]);
        table.set_wire_alias("cfg", "alice.cfg-renamed");
        let err = apply_cmd(
            &table,
            "alice",
            &no_store(),
            &remove_cmd("cfg-renamed"),
            &mut me,
        )
        .await
        .expect_err("配置来源的代理不能被远程删除");
        assert!(err.to_string().contains("配置文件"), "{err}");
        let resp = expect_cmd_resp(&mut peer).await;
        assert!(!resp.error.is_empty());
        assert!(table.get("cfg").is_some(), "配置代理必须原样保留");

        // 别名对不上 / 别人的前缀不剥：只报“没有”，不能误删当前条目。
        let table = registry::ProxyTable::default();
        table
            .insert_dynamic(dynamic_proxy("keep", 7000))
            .expect("动态添加 keep");
        table.set_wire_alias("keep", "alice.keep-renamed");
        let err = apply_cmd(
            &table,
            "alice",
            &no_store(),
            &remove_cmd("someone-else"),
            &mut me,
        )
        .await
        .expect_err("不匹配的别名不能删掉任何条目");
        assert!(err.to_string().contains("someone-else"), "{err}");
        let _ = expect_cmd_resp(&mut peer).await;
        let err = apply_cmd(
            &table,
            "bob",
            &no_store(),
            &remove_cmd("keep-renamed"),
            &mut me,
        )
        .await
        .expect_err("别人的 user 前缀不能剥，别名也不能跨租户命中");
        assert!(err.to_string().contains("keep-renamed"), "{err}");
        let _ = expect_cmd_resp(&mut peer).await;
        assert!(table.get("keep").is_some(), "keep 必须原样保留");
    }

    /// Round 24 Finding 1：回滚命令按（可能被插件改写的）线上名匹配候选时
    /// 也要查别名，否则 `rollback_of` 明明对得上当前新增，条目却被当成
    /// “已不是当前条目”而跳过，残留一个服务端已回滚的本地代理。
    #[tokio::test]
    async fn round24_rollback_renamed_dynamic_proxy_by_wire_name() {
        let (mut me, mut peer) = cmd_pair();
        let cfg = cfg_for("alice");
        let store = no_store();
        let table = registry::ProxyTable::default();
        let mut panel = PanelAddState::default();

        let add = add_cmd_with_id("cmd-r24-add-renamed", "target", 7000);
        let outcome = apply_server_cmd(&table, &cfg, &store, &add, &mut panel, &mut me)
            .await
            .expect("动态添加 target");
        assert_eq!(outcome, ServerCmdOutcome::Added("target".into()));
        let _ = expect_cmd_resp(&mut peer).await;
        table.set_wire_alias("target", "alice.renamed");

        let rb = rollback_cmd(
            "cmd-r24-rollback-renamed",
            "renamed",
            "cmd-r24-add-renamed",
            false,
        );
        let outcome = apply_server_cmd(&table, &cfg, &store, &rb, &mut panel, &mut me)
            .await
            .expect("按线上别名回滚当前新增应删除 target");
        assert_eq!(
            outcome,
            ServerCmdOutcome::Removed("target".into()),
            "rollback_of 与别名反查出的 target 匹配，不能误判为 RollbackSkipped"
        );
        let resp = expect_cmd_resp(&mut peer).await;
        assert!(resp.error.is_empty(), "{}", resp.error);
        assert!(table.get("target").is_none(), "回滚后本地不应残留 target");
    }
}
