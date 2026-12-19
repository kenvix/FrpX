//! 代理注册（按类型分发）与公网端口 accept 循环。
//!
//! 职责：`register_proxy` 的续传复用 / 名额 / 端口管控与按类型分发，
//! tcp / udp / vhost / stcp / xtcp / sudp 的注册实现，以及
//! `proxy_accept_loop`（数据面 ACL、端口敲门、group 负载均衡后 `admit_user`）。
//!
//! 锁顺序契约：registry → client state → pool。`reserve_port` / `release_port`
//! / `attach_listener` 在 `Registry` 内部锁内完成且不回调 `ClientState`；
//! `ClientState` 的代理表 / 端口计数锁在其后获取；`VhostTable` 锁最后获取。
//! 端口 accept 循环每轮只读安全上下文与 nlink（短锁），不持有跨 await 的锁。
//!
//! 不变量：代理名 / 端口 / 域名在注册成功后由 `ClientState` 唯一持有，
//! `close_proxy_by_name` 是唯一的回收写者；TCP 端口组的监听器通常由
//! `PortClaim::Fresh` 成员 bind 后交给端口托管，监听器尚未就绪时加入的
//! `Joined` 成员会补 bind。任何成员返回成功前，端口组必须已有监听器。

use std::{
    future::Future,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{anyhow, Context, Result};
use nfrp_common::{config::ServerConfig, util};
use tokio::net::TcpListener;
use tracing::{debug, info};

use crate::{
    limits::Permit,
    pool::{ClientState, ConnSlot, PendingUser},
    registry::{PortClaim, PortProtocol, Registry},
    udp_proxy,
    vhost::{VhostKind, VhostRoute},
    visitor::VisitorEntry,
};

use super::control::proxy_signature;
use super::work::admit_user;

/// `remote_port = 0` 时自动分配端口用的「允许范围」。
///
/// 返回值必须区分两种"空"：
/// - `None`：`allowPorts` 为空**且**角色没有 `portRange` ⇒ 不限制（全端口）；
/// - `Some(ranges)`：只允许这些范围（空 `Vec` = **一个端口都不允许**）。
///
/// 不能直接返回 `Vec` 并把空当成"不限"：`allowPorts` 与角色 `portRange`
/// 不相交时交集为空，旧实现会把它理解为不限，于是 auto 端口绕过了
/// `allowPorts` / RBAC。`None` 与 `Some(vec![])` 必须在这里就分开。
pub(super) fn effective_auto_ports(
    cfg: &ServerConfig,
    role: &nfrp_common::security::Role,
) -> Option<Vec<nfrp_common::config::PortRange>> {
    use nfrp_common::config::PortRange;

    let base: Option<Vec<PortRange>> = if cfg.allow_ports.is_empty() {
        // allowPorts 未配 = 这一层不限制；由角色决定是否收窄。
        role.port_range.map(|r| {
            vec![PortRange {
                start: r.lo,
                end: r.hi,
            }]
        })
    } else {
        Some(cfg.allow_ports.clone())
    };
    match (base, role.port_range) {
        // 两边都没有限制 ⇒ 全端口（保持默认行为不变）。
        (None, _) => None,
        // 只有 allowPorts 限制。
        (Some(base), None) => Some(base),
        // 两边都限制 ⇒ 取交集；空交集是 `Some(vec![])`（没有可用端口），
        // 绝不能退回 None（不限）。
        (Some(base), Some(rr)) => Some(
            base.into_iter()
                .filter_map(|r| {
                    let start = r.start.max(rr.lo);
                    let end = r.end.min(rr.hi);
                    (start <= end).then_some(PortRange { start, end })
                })
                .collect(),
        ),
    }
}

/// 自动分配端口失败时的错误：显式空交集给出可排查的文案；其它情况保持原样。
fn no_auto_port_error(auto_ports: &Option<Vec<nfrp_common::config::PortRange>>) -> anyhow::Error {
    match auto_ports {
        Some(ranges) if ranges.is_empty() => {
            anyhow!("没有可自动分配的端口：allowPorts 与角色 portRange 的可用范围为空（交集为空）")
        }
        _ => anyhow!("no available port"),
    }
}

/// 客户端是否已在注册 await 期间被踢出 / 被同 run_id 的新控制连接替换。
fn client_gone(client: &ClientState) -> bool {
    client.is_stopped() || client.is_replaced()
}

/// `register_proxy` 的结果。
#[derive(Debug)]
pub(crate) struct RegisterOutcome {
    /// 回给客户端的 `remote_addr` 文案。
    pub remote_addr: String,
    /// `true` = 续传时复用了原监听器，**没有**新建资源。
    ///
    /// 调用方据此决定要不要 `proxies_total/active.inc()`：复用的条目在
    /// 暂停期间从未减过，再 inc 一次会让面板统计永久偏高。
    pub adopted: bool,
}

/// 标记「这次注册失败是资源冲突（端口 / 域名 / visitor 名被占）」的包装错误。
///
/// `handle_new_proxy` 只有在**真实资源冲突**之后才尝试回收暂停会话并重试。
/// 早先它只看 `register_proxy` 是否返回 `Err`：像 tcpmux `multiplexer` 非法
/// 这种根本还没走到资源申请的失败，也会顺手把占着同域名的暂停会话清掉。
///
/// 包装后的 `Display` / cause 链与内层一致，因此既有错误文案不变。
#[derive(Debug)]
struct ResourceConflictError(anyhow::Error);

impl std::fmt::Display for ResourceConflictError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.0, f)
    }
}

impl std::error::Error for ResourceConflictError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        std::error::Error::source(&*self.0)
    }
}

/// 给真实的资源冲突错误打标；非冲突错误不要经过这里。
fn resource_conflict(err: anyhow::Error) -> anyhow::Error {
    anyhow::Error::new(ResourceConflictError(err))
}

/// 这次 `register_proxy` 失败是否由资源冲突引起。
///
/// 调用方据此决定要不要回收「占着冲突资源的暂停会话」后重试。
pub(crate) fn is_resource_conflict(err: &anyhow::Error) -> bool {
    err.downcast_ref::<ResourceConflictError>().is_some()
}

/// 按代理类型注册：tcp / udp 绑端口，http / https 注册虚拟主机域名。
///
/// 返回给客户端的 `remote_addr` 文案（frp 用它展示"暴露在哪"），格式与
/// 官方 frps v0.72.1 逐字一致（见 [`canonical_vhost_addr`]）。
pub(crate) async fn register_proxy(
    cfg: &Arc<ServerConfig>,
    registry: &Arc<Registry>,
    client: &Arc<ClientState>,
    m: &nfrp_common::frp::msg::NewProxy,
) -> Result<RegisterOutcome> {
    register_proxy_with_resume_port(cfg, registry, client, m, None).await
}

/// 同 [`register_proxy`]，额外接收调用方事先捕获的「续传前的自动分配端口」。
///
/// 续传的 UDP 代理若在 `register_proxy` 内失败后由控制层重试，第一次
/// `register_proxy` 已经把旧注册摘掉，第二次进来时 `reusable_proxy` 已查不到
/// 原端口；把端口作为参数带进来，重试也仍然复用同一个公网端口。
pub(crate) async fn register_proxy_with_resume_port(
    cfg: &Arc<ServerConfig>,
    registry: &Arc<Registry>,
    client: &Arc<ClientState>,
    m: &nfrp_common::frp::msg::NewProxy,
    resume_udp_auto_port_hint: Option<u16>,
) -> Result<RegisterOutcome> {
    if m.proxy_name.is_empty() {
        anyhow::bail!("代理名为空");
    }
    // 已停止（被面板踢出）或已被同 run_id 新控制连接替换的会话，不能再开
    // 新资源。控制循环在收到 `stop()` / 替换信号后，要等到下一个 5s 心跳
    // tick 才会退出；这期间仍可能收到 `NewProxy`。此时 registry 的在线表
    // 已经不再指向这个 ClientState，放行会让迟到的端口 / vhost / visitor
    // 记录失去回收者（见 `ClientGuard::drop` 的 owner 分支）。
    if client.is_stopped() || client.is_replaced() {
        anyhow::bail!("客户端已停止或已被替换，拒绝注册新代理");
    }
    // 续传复用：只有"本次控制连接是续传出来的"才允许跳过重新绑定。
    // 指纹覆盖端口 / 域名 / 密钥等全部字段 —— 同名但配置改过时必须重新注册，
    // 否则用户改了端口却仍指向旧监听器，且不会有任何报错。
    let signature = proxy_signature(m);
    // 自动分配端口（`remotePort = 0`）的**粘性提示**：TCP / UDP 都适用。
    //
    // 需要它的三条路径：
    // * 续传重建（UDP 会重绑监听器，或控制层重试时带上事前捕获的旧端口）；
    // * 同名同指纹重复注册（`remotePort = 0` 的语义是"服务端分配一个"，
    //   不是"每次重注册都换一个"）；
    // * 健康检查失败发 `CloseProxy` 被注销后，恢复时客户端重新发
    //   `remotePort = 0` 的同一个 `NewProxy` —— 此时旧代理条目已被回收，
    //   `reusable_proxy` 查不到，只能靠 `Registry` 记住的上次自动分配端口
    //   （`Registry::last_auto_assigned_port`，对应上游 `reservedPorts` 的
    //   端口粘性；键为 `(user, 线上代理名, 协议)`，24h 过期 + 有界 LRU）。
    //
    // 提示存在 `Registry` 而不是 `ClientState`：上游按代理名 server-wide 保留，
    // 所以普通（非续传）重连、同 run_id 替换、会话回收后也仍要优先拿回旧端口。
    //
    // 不保留的话，只要期间 `allowPorts` 里有更小的端口被释放，重注册就会
    // 拿到另一个公网端口，访客按旧 `remote_addr` 再也连不上。
    let mut auto_port_hint: Option<u16> =
        if m.remote_port == 0 && matches!(m.proxy_type.as_str(), "tcp" | "udp") {
            registry.last_auto_assigned_port(
                &client.user,
                &m.proxy_name,
                PortProtocol::for_proxy_type(&m.proxy_type),
            )
        } else {
            None
        };
    // 仍在册的同名代理（同指纹）上次回给客户端的 `remote_addr` 更权威；
    // 续传重试由控制层提前捕获的 UDP 端口也要覆盖记忆值。
    if m.remote_port == 0 && matches!(m.proxy_type.as_str(), "tcp" | "udp") {
        if m.proxy_type == "udp" {
            if let Some(hint) = resume_udp_auto_port_hint {
                auto_port_hint = Some(hint);
            }
        }
        if let Some(addr) = client.reusable_proxy(&m.proxy_name, &signature) {
            if let Some(port) = remote_addr_port(&addr) {
                auto_port_hint = Some(port);
            }
        }
    }
    if client.is_resumed_session() {
        if let Some(addr) = client.reusable_proxy(&m.proxy_name, &signature) {
            // 续传直接复用旧注册时**不会**走 close / register 路径，所以
            // Round 13 挂在路由替换 / 摘除上的 HTTP 上游池失效钩子不会触发。
            // 而 `proxy_signature` 只覆盖 wire 字段，看不到客户端侧的
            // `localAddr` / plugin target：目标变了也会得到同一个指纹。
            // ⇒ 先清掉该代理的空闲 HTTP work-conn（它们仍连着旧后端）。
            if let Some(t) = registry.vhosts() {
                t.purge_proxy_upstreams(client, &m.proxy_name);
            }
            // UDP/SUDP 还额外持有一条**常驻**工作连接（SUDP 还有 visitor
            // entry）：只清 HTTP 池不够，沿用旧监听器 / 旧 entry 会继续把
            // 新流量送向旧后端（直到旧 work-conn 自己断，而不是 60s）。
            // 所以不原地复用，落下去走 `close_proxy_by_name` + 重新注册，
            // 由 `register_udp` / `register_visitor_proxy` 重建监听器并重新
            // 向客户端要一条指向新目标的工作连接。
            if matches!(m.proxy_type.as_str(), "udp" | "sudp") {
                if m.proxy_type == "udp" && m.remote_port == 0 {
                    if let Some(port) = remote_addr_port(&addr) {
                        auto_port_hint = Some(port);
                    }
                }
                debug!(
                    proxy = %m.proxy_name,
                    "续传：UDP/SUDP 持有常驻工作连接，重新注册以刷新客户端目标"
                );
            } else {
                debug!(
                    proxy = %m.proxy_name,
                    remote = %addr,
                    "续传：同名同配置代理直接复用原监听器（已清理 HTTP 上游池）"
                );
                // 刷新代次：本次续传确实"碰过"它，宽限期对账时不能当成陈旧条目。
                client.set_proxy_registration(&m.proxy_name, addr.clone(), signature.clone());
                // 续传可能带着同一份配置（也可能换了 annotations 等展示字段）；
                // 管理 API 始终回显最近一次收到的原始 `NewProxy`。
                client.set_proxy_api_config(&m.proxy_name, m);
                remember_auto_assigned_port(registry, client, m, &addr);
                registry.note_proxy_started(
                    &m.proxy_name,
                    &m.proxy_type,
                    &client.user,
                    &client.client_id,
                );
                return Ok(RegisterOutcome {
                    remote_addr: addr,
                    adopted: true,
                });
            }
        }
    }
    // 同名但配置变了（或普通会话重复注册同名代理）：先把旧监听器 / 域名 /
    // visitor 记录彻底摘掉，再走新注册。
    //
    // 这一步不能只在续传路径做：普通会话只要重复发同一个 `NewProxy`，旧条目
    // 就会被 `add_proxy` 覆盖，而旧监听器没人 abort —— 客户端可以用一个代理名
    // 反复换端口，把 allowPorts 白名单里的端口一个个占住且永不释放。
    if client.has_proxy(&m.proxy_name) {
        debug!(proxy = %m.proxy_name, "同名代理重新注册，先回收旧注册");
        let (_, teardown) = close_proxy_by_name_with_teardown(registry, client, &m.proxy_name);
        // Round 15：`AbortHandle::abort()` 是异步的（多线程 runtime 上旧 UDP
        // listener 的读循环 / socket 不会在 `yield_now` 前就 drop）。这里
        // **await 旧任务真正退出**，确认 socket 已关闭后再去 bind 同端口；
        // 否则续传重建会间歇性 `EADDRINUSE`。旧的 `yield_now()` 不够。
        if let Some(teardown) = teardown {
            let _ = teardown.await;
        }
    }
    // 代理数必须在分配端口/域名之前拦住，否则失败路径还要回头回收资源。
    // 名额由 add_proxy 接管，随代理一起存活。
    let slot = client.reserve_proxy().ok_or_else(|| {
        anyhow!(
            "代理数量已达上限 {}，注册被拒绝",
            registry.limits().max_proxies_per_client
        )
    })?;

    // ---- 端口管控（allowPorts / maxPortsPerClient）----
    //
    // 只对**真的会绑公网端口**的 tcp / udp 生效：http / https / tcpmux / stcp /
    // xtcp / sudp 都走虚拟主机或 visitor 配对，一个公网端口都不占。
    // 官方同样如此（`Control.RegisterProxy` 累的是 `pxy.GetUsedPortsNum()`，
    // 只有 tcp / udp 返回 1）。
    //
    // `remote_port == 0` 时不在这里拦：交给 register_tcp / register_udp 报
    // "必须指定 remote_port"，那条错误信息比"端口 0 不在白名单"有用得多。
    if matches!(m.proxy_type.as_str(), "tcp" | "udp") {
        if m.remote_port != 0 && !cfg.port_allowed(m.remote_port) {
            anyhow::bail!(
                "远端端口 {} 不在服务端 allowPorts 白名单内（已允许：{}）",
                m.remote_port,
                nfrp_common::config::format_port_ranges(&cfg.allow_ports)
            );
        }
        if cfg.max_ports_per_client > 0 {
            let used = client.ports_used() as i64;
            if used + 1 > cfg.max_ports_per_client {
                anyhow::bail!(
                    "本客户端已占用 {used} 个端口，再加这一个会超过 maxPortsPerClient = {}",
                    cfg.max_ports_per_client
                );
            }
        }
    }
    let result = match m.proxy_type.as_str() {
        "tcp" => register_tcp(cfg, registry, client, m, slot, auto_port_hint).await,
        "udp" => match auto_port_hint {
            Some(port) => {
                register_udp_with_resume(cfg, registry, client, m, slot, Some(port)).await
            }
            None => register_udp(cfg, registry, client, m, slot).await,
        },
        "http" => register_vhost(cfg, registry, client, m, VhostKind::Http, slot).await,
        "https" => register_vhost(cfg, registry, client, m, VhostKind::Https, slot).await,
        // tcpmux：不绑端口，挂到服务端那个共享的 CONNECT 复用端口上按域名分发
        "tcpmux" => register_vhost(cfg, registry, client, m, VhostKind::TcpMux, slot).await,
        "stcp" => register_visitor_proxy(registry, client, m, "stcp", slot).await,
        "xtcp" => register_visitor_proxy(registry, client, m, "xtcp", slot).await,
        // SUDP：秘密 UDP。与 stcp 同一套鉴权（secret_key + allow_users），
        // 只是数据面是 UDP。不需要公网端口，visitor 主动连进来时配对。
        "sudp" => register_visitor_proxy(registry, client, m, "sudp", slot).await,
        other => anyhow::bail!(
            "暂不支持的代理类型：{other}\
             （支持 tcp / udp / http / https / tcpmux / stcp / xtcp / sudp）"
        ),
    };
    // 记下回给客户端的地址 + 指纹：续传时据此判断"同名同配置，直接复用"。
    if let Ok(addr) = &result {
        // 注册过程中（bind / resolve 等 await）也可能被踢或被新连接替换。
        // 这里再确认一次，避免把资源留给一个已经不在线表里的 ClientState。
        // 注意此时调用方还没为这条代理加 `proxies_active`，所以回滚只摘资源、
        // 不碰指标（与 `close_proxy_by_name` 不同）。
        if client.is_stopped() || client.is_replaced() {
            registry.visitors.remove(client, &m.proxy_name);
            if let Some(t) = registry.vhosts() {
                t.remove_proxy(client, &m.proxy_name);
            }
            let port = client.stop_proxy(&m.proxy_name);
            if let Some(port) = port {
                registry.release_port(
                    PortProtocol::for_proxy_type(&m.proxy_type),
                    port,
                    client,
                    &m.proxy_name,
                );
            }
            registry.forget_nlink_rate_bucket(&client.user, &m.proxy_name);
            anyhow::bail!("客户端已停止或已被替换，代理注册已回滚");
        }
        // 官方管理 API：记录本代理的最近启动时间 / 归属与今日流量桶。
        registry.note_proxy_started(
            &m.proxy_name,
            &m.proxy_type,
            &client.user,
            &client.client_id,
        );
        client.set_proxy_registration(&m.proxy_name, addr.clone(), signature);
        // 管理 API 回显用的原始配置（`subdomain` / `annotations` / 原始
        // `locations` 等；注册各分支已经 `add_proxy`，这里统一回填）。
        client.set_proxy_api_config(&m.proxy_name, m);
        // 记下 `remotePort = 0` 实际分到的端口：之后被 CloseProxy（健康检查
        // 失败）/ 面板移除时条目会被删掉，但重注册仍能凭它拿回同一公网端口。
        remember_auto_assigned_port(registry, client, m, addr);
    }
    result.map(|remote_addr| RegisterOutcome {
        remote_addr,
        adopted: false,
    })
}

/// 按名字摘掉一条代理并回收它占用的域名 / visitor 记录 / 公网端口。
///
/// 与 `CloseProxy` 走同一套清理语义，但**不**触发 HTTP 插件（这是服务端
/// 自己的对账动作，不是客户端发起的关闭）。返回 `true` 表示确实摘掉了。
pub(super) fn close_proxy_by_name(
    registry: &Arc<Registry>,
    client: &Arc<ClientState>,
    name: &str,
) -> bool {
    close_proxy_by_name_with_teardown(registry, client, name).0
}

/// 与 [`close_proxy_by_name`] 相同的回收语义，但返回被 abort 的监听器任务
/// handle；调用方可以 `await` 它，确认旧 socket 已经释放后再重绑同一端口。
fn close_proxy_by_name_with_teardown(
    registry: &Arc<Registry>,
    client: &Arc<ClientState>,
    name: &str,
) -> (bool, Option<tokio::task::JoinHandle<()>>) {
    registry.visitors.remove(client, name);
    if let Some(t) = registry.vhosts() {
        t.remove_proxy(client, name);
    }
    if !client.has_proxy(name) {
        return (false, None);
    }
    // 必须在 `stop_proxy` 清空代理表之前取出协议：TCP / UDP 的端口空间独立。
    let proto = PortProtocol::for_proxy_type(&client.proxy_type(name));
    let port = client.stop_proxy(name);
    registry.metrics().proxies_active.dec();
    registry.note_proxy_closed(name);
    let teardown = port.and_then(|port| registry.release_port_teardown(proto, port, client, name));
    // Round 22 Finding 2：关闭后立即丢弃该 user + proxy 的 NLink 限流桶。
    // 同名代理重新注册视为新的限流周期（与官方按 Proxy 对象创建限流器的
    // 生命周期一致）；漏调时由 5s sweep / LRU 上限兜底。
    registry.forget_nlink_rate_bucket(&client.user, name);
    (true, teardown)
}

/// stcp / xtcp：**不需要公网端口**，只在 visitor 表里登记一条记录。
///
/// 之后 visitor 主动连进来时才会校验密钥并配对工作连接。
///
/// 说明：`xtcp` 在 P2P 打洞失败时会回退成本模块的中继路径（与 stcp 一致）。
async fn register_visitor_proxy(
    registry: &Arc<Registry>,
    client: &Arc<ClientState>,
    m: &nfrp_common::frp::msg::NewProxy,
    kind: &str,
    slot: Permit,
) -> Result<String> {
    if m.sk.is_empty() {
        anyhow::bail!("{kind} 代理必须配置 secret_key（frpc 里叫 secretKey）");
    }
    registry
        .visitors
        .register(VisitorEntry {
            proxy_name: m.proxy_name.clone(),
            secret_key: m.sk.clone(),
            allow_users: m.allow_users.clone(),
            provider_user: client.user.clone(),
            client: client.clone(),
            proxy_type: kind.to_string(),
        })
        .map_err(|e| resource_conflict(anyhow!(e)))?;
    client.add_proxy(m.proxy_name.clone(), None, slot);
    // 把数据面标志记下来，工作连接那一侧要用它决定是否解密/解压
    client.set_proxy_flags(&m.proxy_name, m.use_encryption, m.use_compression);
    client.set_proxy_bandwidth(&m.proxy_name, &m.bandwidth_limit, &m.bandwidth_limit_mode);
    client.set_proxy_type(&m.proxy_name, &m.proxy_type);
    // 与官方 frps 一致：visitor 类代理没有公网地址，remote_addr 留空
    Ok(String::new())
}

/// TCP：绑定公网端口，用户连进来时向客户端要工作连接配对。
async fn register_tcp(
    cfg: &Arc<ServerConfig>,
    registry: &Arc<Registry>,
    client: &Arc<ClientState>,
    m: &nfrp_common::frp::msg::NewProxy,
    slot: Permit,
    auto_port_hint: Option<u16>,
) -> Result<String> {
    // 数据面端口跟随 `proxyBindAddr`（官方
    //   `ports.NewManager("tcp", cfg.ProxyBindAddr, ...)` 与 tcp.go 的
    //   `net.Listen(..., ProxyBindAddr, ...)`；留空 = `bindAddr`）。
    let proxy_host = cfg.effective_proxy_bind_addr();
    let role = registry.security().role_for(&client.user)?;
    let auto_ports = effective_auto_ports(cfg, &role);
    let explicit_port = m.remote_port != 0;
    let group_auto = !explicit_port && !m.group.is_empty();
    // `remotePort = 0` 时优先复用上次自动分配的端口提示（例如健康检查失败
    // 发 CloseProxy 后恢复重注册）；提示不在当前 allowPorts / 角色范围内则忽略。
    let allowed_hint = if explicit_port {
        0
    } else {
        auto_port_hint
            .filter(|p| auto_port_allowed(*p, auto_ports.as_deref()))
            .unwrap_or(0)
    };
    // 非 group 的自动分配沿用「提示端口 -> 冲突后回退重新分配」的循环；
    // group 的自动分配交给 `claim_auto_tcp_group_port` 在 registry 的端口锁
    // 内一次性完成「加入已有同组 / 没有同组则选空闲端口新建组」。端口粘性
    // 提示只作为优先候选传入：选不到 / 被占时同一次裁决里直接改选其它
    // 空闲端口，两个首成员并发注册也不会各自挑到不同端口把组拆开。
    let mut requested_port = if explicit_port {
        m.remote_port
    } else if group_auto {
        0
    } else {
        allowed_hint
    };
    let mut reuse_auto_port = !explicit_port && !group_auto && requested_port != 0;
    let mut tried: Vec<u16> = Vec::new();
    loop {
        let mut group_claim: Option<PortClaim> = None;
        let remote_port = if group_auto {
            // Round 22：非空 group + `remotePort = 0` 的成员先按同租户同组
            // 复用已有端口（官方 `TCPGroup` 的 `realPort`）；没有可用同组
            // （组已释放 / 不在当前允许范围）时在**同一把锁内**选空闲端口并
            // 以 `Fresh` 建组。`group_key` 不符时保留与 `reserve_port` 相同
            // 的冲突错误，不静默另分新端口。
            let preferred =
                (allowed_hint != 0 && !tried.contains(&allowed_hint)).then_some(allowed_hint);
            match registry.claim_auto_tcp_group_port(
                &m.group,
                &m.group_key,
                &m.proxy_name,
                client.clone(),
                auto_ports.as_deref(),
                &tried,
                preferred,
            ) {
                Ok(Some((port, claim))) => {
                    group_claim = Some(claim);
                    if claim == PortClaim::Joined {
                        // 加入已有组：端口已由组固定，监听失败不能回退到别的
                        // 自动端口（否则同名组会被拆到两个端口上）。
                        requested_port = port;
                    }
                    port
                }
                Ok(None) => return Err(resource_conflict(no_auto_port_error(&auto_ports))),
                Err(e) => return Err(resource_conflict(anyhow!("{e}"))),
            }
        } else if requested_port == 0 {
            let candidate = registry
                .pick_free_allowed_port(PortProtocol::Tcp, auto_ports.as_deref(), &tried)
                .ok_or_else(|| resource_conflict(no_auto_port_error(&auto_ports)))?;
            candidate
        } else {
            requested_port
        };
        // group 共享端口时通常只有第一个成员 bind，后来者直接复用已有监听器。
        // 但 `Joined` 只代表进了成员表：`Fresh` 成员还在 bind（甚至已经失败）
        // 时 `handle` 仍为 `None`，这时加入的成员必须自己补 bind；否则
        // `Fresh` 失败后组里只剩没有监听器的 `Joined` 成员（详见下方）。
        let claim = match group_claim {
            Some(claim) => claim,
            None => match registry.reserve_port(
                PortProtocol::Tcp,
                remote_port,
                &m.group,
                &m.group_key,
                &m.proxy_name,
                client.clone(),
            ) {
                Ok(c) => c,
                Err(e) => {
                    if requested_port == 0 && tried.len() < 32 {
                        tried.push(remote_port);
                        continue;
                    }
                    if reuse_auto_port {
                        debug!(
                            proxy = %m.proxy_name,
                            port = remote_port,
                            "重注册复用的自动端口已被占用，退回重新分配：{e}"
                        );
                        tried.push(remote_port);
                        requested_port = 0;
                        reuse_auto_port = false;
                        continue;
                    }
                    return Err(resource_conflict(anyhow!("{e}")));
                }
            },
        };

        // `Joined` 不能直接当“监听器已在运行”：`PortGroup` 在 `reserve_port`
        // 时就建立了，而监听器要等 `Fresh` 成员 resolve → bind → attach 之后
        // 才存在。若 `Fresh` 的 bind 失败（例如端口被外部进程占着，重试 500ms
        // 后放弃），它只摘掉自己；此时组里若只剩 `Joined` 成员，`handle` 永远
        // 是 `None` —— 客户端却已收到“注册成功”，端口被占着却没人监听。
        //
        // 对齐官方 `TCPGroup.Listen`：`len(tg.lns) == 0` 时由当前成员去
        // `net.Listen`，有监听器后其余成员才只加入共享。所以监听器未就绪
        // （`Fresh`，或 `handle == None` 的 `Joined`）时都实际尝试 bind：
        // 绑定成功就由这个成员 attach；若别的成员抢先挂上监听器，则改按
        // `Joined` 复用（`bind_tcp_or_join` 返回 `AlreadyListening`）。
        let listener_pending = claim == PortClaim::Fresh
            || !registry.has_listener(PortProtocol::Tcp, remote_port, client, &m.proxy_name);
        if listener_pending {
            let addr = match util::resolve_addr(&format!("{proxy_host}:{remote_port}")).await {
                Ok(a) => a,
                Err(e) => {
                    registry.release_port(PortProtocol::Tcp, remote_port, client, &m.proxy_name);
                    if requested_port == 0 && tried.len() < 32 {
                        tried.push(remote_port);
                        continue;
                    }
                    if reuse_auto_port {
                        debug!(
                            proxy = %m.proxy_name,
                            port = remote_port,
                            "重注册复用的自动端口解析失败，退回重新分配：{e}"
                        );
                        tried.push(remote_port);
                        requested_port = 0;
                        reuse_auto_port = false;
                        continue;
                    }
                    return Err(e).with_context(|| format!("解析 {proxy_host}:{remote_port} 失败"));
                }
            };
            // resolve 也是 await：这期间客户端可能已被踢 / 被替换，cleanup_client
            // 已经把端口组收走。此时继续 spawn 会留下无人托管的监听任务，
            // 所以在 bind 之前先回滚并退出。
            if client_gone(client) {
                registry.release_port(PortProtocol::Tcp, remote_port, client, &m.proxy_name);
                anyhow::bail!("客户端已停止或已被替换，代理注册已取消");
            }
            // `Joined` 的监听器可能由正在 bind 的 `Fresh` 成员马上挂上；即便
            // 端口本来只是自动候选（`requested_port == 0`），也给同样的重试
            // 窗口去确认监听器出现，而不是立刻把它当冲突换端口。
            let bind_retries = if requested_port != 0 || claim == PortClaim::Joined {
                PORT_REBIND_RETRIES
            } else {
                0
            };
            let binding = match bind_tcp_or_join(
                addr,
                bind_retries,
                registry,
                remote_port,
                client,
                &m.proxy_name,
            )
            .await
            {
                Ok(b) => b,
                Err(e) => {
                    registry.release_port(PortProtocol::Tcp, remote_port, client, &m.proxy_name);
                    if requested_port == 0 && tried.len() < 32 {
                        tried.push(remote_port);
                        continue;
                    }
                    if reuse_auto_port {
                        debug!(
                            proxy = %m.proxy_name,
                            port = remote_port,
                            "重注册复用的自动端口监听失败，退回重新分配：{e}"
                        );
                        tried.push(remote_port);
                        requested_port = 0;
                        reuse_auto_port = false;
                        continue;
                    }
                    return Err(resource_conflict(
                        anyhow::Error::new(e).context(format!("监听 {addr} 失败")),
                    ));
                }
            };
            if let TcpBindOutcome::Bound(listener) = binding {
                // bind 也是 await，再查一次；此时监听器已在本地绑定，回滚直接
                // drop（关掉 socket），不能 spawn 出去。
                if client_gone(client) {
                    drop(listener);
                    registry.release_port(PortProtocol::Tcp, remote_port, client, &m.proxy_name);
                    anyhow::bail!("客户端已停止或已被替换，代理注册已取消");
                }
                // 监听器交给**端口**（而不是这个客户端）托管：组里其他成员还在时，
                // 创建者掉线不该把端口一起带走。若端口组在这最后一段窗口里也被
                // 回收，helper 会 abort 并等刚 spawn 的监听任务退出。
                if !spawn_tcp_listener(listener, remote_port, registry, client, &m.proxy_name).await
                {
                    registry.release_port(PortProtocol::Tcp, remote_port, client, &m.proxy_name);
                    anyhow::bail!("端口 {remote_port} 的占位在绑定期间已被回收，代理注册已取消");
                }
            }
        }

        client.add_proxy(m.proxy_name.clone(), Some(remote_port), slot);
        client.set_proxy_flags(&m.proxy_name, m.use_encryption, m.use_compression);
        client.set_proxy_bandwidth(&m.proxy_name, &m.bandwidth_limit, &m.bandwidth_limit_mode);
        client.set_proxy_type(&m.proxy_name, &m.proxy_type);
        // 官方 `TCPProxy.Run`：`remoteAddr = fmt.Sprintf(":%d", realBindPort)`。
        // 不含 `proxyBindAddr`（bindAddr 只决定监听地址，不是客户端可达地址），
        // 也不含 `/tcp` 后缀；group / remotePort=0 同样返回实际绑定端口。
        // 官方 frpc 在展示时会自行拼上 `serverAddr`。
        return Ok(format!(":{remote_port}"));
    }
}

/// spawn TCP accept 循环并把监听任务（`JoinHandle`）交给端口组。
///
/// 返回 `false` 表示端口组在 spawn 后已经不存在（`bind` await 期间被踢 /
/// 被替换 / 被同名重注册回收）：`attach_listener` 没有保存 handle，必须
/// 立刻 abort 并等监听任务退出 —— 否则它会脱离注册表、永久监听端口。
async fn spawn_tcp_listener(
    listener: TcpListener,
    remote_port: u16,
    registry: &Arc<Registry>,
    client: &Arc<ClientState>,
    proxy_name: &str,
) -> bool {
    let registry2 = registry.clone();
    let handle = tokio::spawn(async move {
        proxy_accept_loop(listener, remote_port, registry2).await;
    });
    match registry.attach_listener(PortProtocol::Tcp, remote_port, client, proxy_name, handle) {
        Ok(()) => true,
        Err(handle) => {
            handle.abort();
            let _ = handle.await;
            false
        }
    }
}

/// 旧任务退出 / 操作系统回收 socket 需要一点时间。重绑同一端口时遇到
/// `AddrInUse` 短暂重试（最多约 500ms），而不是立刻把续传注册判死。
const PORT_REBIND_RETRIES: u32 = 20;
const PORT_REBIND_BACKOFF: Duration = Duration::from_millis(25);

/// 从回给客户端的 `remote_addr` 解析端口。
///
/// 官方 v0.72.1 的格式：TCP / UDP 是 `:<port>`；http / https / tcpmux 是
/// `host:port`（vhost 端口为 80 / 443 时官方只给裸域名，没有端口可解析）。
/// 同时兼容旧版 NFRP 的 `host:port` 与 `host:port/udp`，旧注册条目在续传 /
/// 自动端口粘性路径上仍能取回端口。
fn remote_addr_port(addr: &str) -> Option<u16> {
    let addr = addr.trim();
    let hostport = addr.strip_suffix("/udp").unwrap_or(addr);
    // `:<port>` 的 `rsplit_once` 返回空 host；旧格式带 host（含 IPv6 `[::1]`）。
    hostport.rsplit_once(':')?.1.parse().ok()
}

/// 从 UDP `remote_addr`（官方 `:<port>`；兼容旧 `host:port/udp`）解析端口
/// （保留旧名给控制层用）。
pub(super) fn udp_port_from_remote_addr(addr: &str) -> Option<u16> {
    remote_addr_port(addr)
}

/// 自动分配提示端口是否仍在当前 allowPorts / 角色 portRange 内。
///
/// 与 `Registry::pick_free_allowed_port` 同口径：`None`（两侧都不限）时自动
/// 分配只从 1024 起；`Some(ranges)` 时必须落在某个范围内（空集 = 一个都不许）。
/// 之前按旧范围自动分到的端口，在角色范围收窄后不能绕过新限制。
fn auto_port_allowed(port: u16, allow: Option<&[nfrp_common::config::PortRange]>) -> bool {
    match allow {
        Some(ranges) => ranges.iter().any(|r| r.start <= port && port <= r.end),
        None => port >= 1024,
    }
}

/// `remotePort = 0` 成功注册后，把服务端实际分到的端口记到 `Registry`
/// 上作为下次重注册 / 重连的粘性提示（`TCP` / `UDP` 都适用）。
///
/// 键带上 `user` 与协议：同名代理在不同租户或 TCP / UDP 端口空间下互不串提示。
fn remember_auto_assigned_port(
    registry: &Registry,
    client: &ClientState,
    m: &nfrp_common::frp::msg::NewProxy,
    addr: &str,
) {
    if m.remote_port == 0 && matches!(m.proxy_type.as_str(), "tcp" | "udp") {
        if let Some(port) = remote_addr_port(addr) {
            registry.remember_auto_assigned_port(
                &client.user,
                &m.proxy_name,
                PortProtocol::for_proxy_type(&m.proxy_type),
                port,
            );
        }
    }
}

fn is_addr_in_use(err: &std::io::Error) -> bool {
    err.kind() == std::io::ErrorKind::AddrInUse
        // Windows WSAEADDRINUSE / Linux EADDRINUSE / macOS EADDRINUSE
        || matches!(err.raw_os_error(), Some(10048) | Some(98) | Some(48))
}

fn anyhow_is_addr_in_use(err: &anyhow::Error) -> bool {
    err.chain()
        .filter_map(|e| e.downcast_ref::<std::io::Error>())
        .any(is_addr_in_use)
}

/// TCP 端口组取得监听器的结果。
enum TcpBindOutcome {
    /// 当前成员 bind 成功；调用方要 spawn accept 循环并 `attach_listener`。
    Bound(TcpListener),
    /// bind 期间别的成员已经挂上了监听器，当前成员按 `Joined` 复用即可。
    AlreadyListening,
}

/// 为 TCP 端口组取得监听器：自己 bind，或确认别的成员已经挂上。
///
/// 正常由 `Fresh` 成员绑定；但 `Joined` 到达时监听器可能还没 attach
/// （`Fresh` 正在 [`PORT_REBIND_RETRIES`] 的重试窗口里，或已经 bind 失败
/// 退出）。这时当前成员也走 bind 路径 —— 成功了就由它接管监听器，失败则
/// 由调用方回滚并返回错误，绝不能让 `Joined` 在 `handle == None` 时直接
/// 报成功（官方 `TCPGroup.Listen` 也是在 `len(tg.lns) == 0` 时自己 bind）。
///
/// 遇到 `AddrInUse` 时短暂重试（旧 listener abort 后等待它真正退出）。
/// 每轮重试前先看监听器是否已就绪：另一个成员可能刚 bind + attach 成功，
/// 此时返回 [`TcpBindOutcome::AlreadyListening`]，不必白等满整个重试窗口。
async fn bind_tcp_or_join(
    addr: std::net::SocketAddr,
    retries: u32,
    registry: &Registry,
    remote_port: u16,
    client: &Arc<ClientState>,
    proxy_name: &str,
) -> std::io::Result<TcpBindOutcome> {
    let mut attempt = 0u32;
    loop {
        if registry.has_listener(PortProtocol::Tcp, remote_port, client, proxy_name) {
            return Ok(TcpBindOutcome::AlreadyListening);
        }
        match TcpListener::bind(addr).await {
            Ok(listener) => return Ok(TcpBindOutcome::Bound(listener)),
            Err(e) if is_addr_in_use(&e) && attempt < retries => {
                attempt += 1;
                tokio::time::sleep(PORT_REBIND_BACKOFF).await;
            }
            Err(e) => {
                // 最后一次尝试失败时，别的成员可能刚好在这期间 bind + attach
                // 成功（我们撞上的是它已经绑好的端口）；这种“失败”应按
                // Joined 复用，而不是把已经活着的组员判死。
                if registry.has_listener(PortProtocol::Tcp, remote_port, client, proxy_name) {
                    return Ok(TcpBindOutcome::AlreadyListening);
                }
                return Err(e);
            }
        }
    }
}

/// 绑定 UDP socket，遇到 `AddrInUse` 时短暂重试（同 [`bind_tcp_or_join`]）。
async fn bind_udp_with_retry(
    proxy_host: &str,
    port: u16,
    retries: u32,
) -> Result<tokio::net::UdpSocket> {
    let mut attempt = 0u32;
    loop {
        match udp_proxy::bind_udp(proxy_host, port).await {
            Ok(sock) => return Ok(sock),
            Err(e) if anyhow_is_addr_in_use(&e) && attempt < retries => {
                attempt += 1;
                tokio::time::sleep(PORT_REBIND_BACKOFF).await;
            }
            Err(e) => return Err(e),
        }
    }
}

/// UDP：绑定 UDP 端口 + 维持一条专用工作连接。
async fn register_udp(
    cfg: &Arc<ServerConfig>,
    registry: &Arc<Registry>,
    client: &Arc<ClientState>,
    m: &nfrp_common::frp::msg::NewProxy,
    slot: Permit,
) -> Result<String> {
    register_udp_with_resume(cfg, registry, client, m, slot, None).await
}

/// 同 [`register_udp`]，额外接收续传前的自动分配端口（`remotePort = 0`）：
/// 续传重建监听器时优先复用它，避免公网端口在透明续传时发生变化。
async fn register_udp_with_resume(
    cfg: &Arc<ServerConfig>,
    registry: &Arc<Registry>,
    client: &Arc<ClientState>,
    m: &nfrp_common::frp::msg::NewProxy,
    slot: Permit,
    resume_auto_port: Option<u16>,
) -> Result<String> {
    // 数据面端口跟随 `proxyBindAddr`（官方 udp.go：
    //   `ResolveUDPAddr(..., ProxyBindAddr, ...)`；留空 = `bindAddr`）。
    let proxy_host = cfg.effective_proxy_bind_addr();
    let role = registry.security().role_for(&client.user)?;
    let auto_ports = effective_auto_ports(cfg, &role);
    // 显式 remotePort 优先；续传 / 健康恢复重注册仍发 0 时复用上次自动分配的
    // 端口（必须在当前 allowPorts / 角色 portRange 内，否则忽略并退回重新分配）。
    let mut requested_port = if m.remote_port != 0 {
        m.remote_port
    } else {
        resume_auto_port
            .filter(|p| auto_port_allowed(*p, auto_ports.as_deref()))
            .unwrap_or(0)
    };
    // 复用的自动端口若在续传窗口里被别人抢走，退回自动分配（而不是直接失败）。
    let mut reuse_resume_port = requested_port != 0 && m.remote_port == 0;
    let mut tried: Vec<u16> = Vec::new();
    loop {
        let remote_port = if requested_port == 0 {
            let candidate = registry
                .pick_free_allowed_port(PortProtocol::Udp, auto_ports.as_deref(), &tried)
                .ok_or_else(|| resource_conflict(no_auto_port_error(&auto_ports)))?;
            candidate
        } else {
            requested_port
        };
        // 同 tcp：只有第一个成员负责绑定，后来者复用。UDP 的 group
        // 负载均衡不实现（无连接会话会被拆散）。
        let claim = match registry.reserve_port(
            PortProtocol::Udp,
            remote_port,
            &m.group,
            &m.group_key,
            &m.proxy_name,
            client.clone(),
        ) {
            Ok(c) => c,
            Err(e) => {
                if requested_port == 0 && tried.len() < 32 {
                    tried.push(remote_port);
                    continue;
                }
                if reuse_resume_port {
                    debug!(
                        proxy = %m.proxy_name,
                        port = remote_port,
                        "续传复用的自动端口已被占用，退回重新分配：{e}"
                    );
                    tried.push(remote_port);
                    requested_port = 0;
                    reuse_resume_port = false;
                    continue;
                }
                return Err(resource_conflict(anyhow!("{e}")));
            }
        };
        if claim == PortClaim::Joined {
            registry.release_port(PortProtocol::Udp, remote_port, client, &m.proxy_name);
            // Round 21 验证低危：`remotePort = 0` 时提示端口 / 自动候选只是
            // "优先选择"。命中同组兄弟的端口时 `reserve_port` 会返回
            // `Joined`，但 UDP 不共享监听器（不支持 group 负载均衡）；不能
            // 因此让一次自动分配失败 —— 把该端口当作"提示已被占用"，回退
            // 重新分配（与上面 reserve / bind 冲突的回退同口径）。
            // 显式 `remotePort` 仍返回下方错误：用户明确要求复用同组端口，
            // 而 UDP 无法共享。
            if m.remote_port == 0 && tried.len() < 32 {
                debug!(
                    proxy = %m.proxy_name,
                    port = remote_port,
                    "自动分配端口命中同组兄弟，UDP 不共享监听器，回退重新分配"
                );
                tried.push(remote_port);
                requested_port = 0;
                reuse_resume_port = false;
                continue;
            }
            return Err(resource_conflict(anyhow!(
                "端口 {} 已被同组 [{}] 的其他代理占用；UDP 暂不支持 group 负载均衡，请改用 tcp",
                remote_port,
                m.group
            )));
        }

        // 显式 / 复用的固定端口最可能与旧 listener 的异步退出赛跑；
        // 短暂重试。自动分配的新候选端口冲突时直接换下一个候选。
        let bind_retries = if requested_port != 0 {
            PORT_REBIND_RETRIES
        } else {
            0
        };
        let udp = match bind_udp_with_retry(proxy_host, remote_port, bind_retries).await {
            Ok(u) => u,
            Err(e) => {
                registry.release_port(PortProtocol::Udp, remote_port, client, &m.proxy_name);
                if requested_port == 0 && tried.len() < 32 {
                    tried.push(remote_port);
                    continue;
                }
                if reuse_resume_port {
                    debug!(
                        proxy = %m.proxy_name,
                        port = remote_port,
                        "续传复用的自动端口重绑失败，退回重新分配：{e:#}"
                    );
                    tried.push(remote_port);
                    requested_port = 0;
                    reuse_resume_port = false;
                    continue;
                }
                return Err(resource_conflict(e));
            }
        };
        // bind_udp 也是 await：期间可能被踢 / 被替换（端口组被 cleanup 收走）。
        // 此时不能再 spawn；本地 socket 直接 drop 即关闭。
        if client_gone(client) {
            drop(udp);
            registry.release_port(PortProtocol::Udp, remote_port, client, &m.proxy_name);
            anyhow::bail!("客户端已停止或已被替换，代理注册已取消");
        }
        // 把安全上下文传进去，让 UDP 数据面也过 ACL。
        if !spawn_udp_listener(udp, cfg, registry, client, m, remote_port).await {
            registry.release_port(PortProtocol::Udp, remote_port, client, &m.proxy_name);
            anyhow::bail!("端口 {remote_port} 的占位在绑定期间已被回收，代理注册已取消");
        }
        client.add_proxy(m.proxy_name.clone(), Some(remote_port), slot);
        // udp 此前漏记数据面标志与代理类型。
        client.set_proxy_flags(&m.proxy_name, m.use_encryption, m.use_compression);
        client.set_proxy_bandwidth(&m.proxy_name, &m.bandwidth_limit, &m.bandwidth_limit_mode);
        client.set_proxy_type(&m.proxy_name, &m.proxy_type);
        // 官方 `UDPProxy.Run`：`remoteAddr = fmt.Sprintf(":%d", realBindPort)`，
        // 没有 `/udp` 后缀（官方 frpc 只在 tcp/udp 展示时拼 `serverAddr`）。
        return Ok(format!(":{remote_port}"));
    }
}

/// 启动 UDP 数据面并把监听任务（`JoinHandle`）交给端口组；失败时 abort 并
/// 等待任务退出（该任务现在是 `Arc<UdpSocket>` 的唯一持有者，退出即释放端口）。
async fn spawn_udp_listener(
    udp: tokio::net::UdpSocket,
    cfg: &ServerConfig,
    registry: &Arc<Registry>,
    client: &Arc<ClientState>,
    m: &nfrp_common::frp::msg::NewProxy,
    remote_port: u16,
) -> bool {
    let handle = udp_proxy::spawn(
        Arc::new(udp),
        m.proxy_name.clone(),
        client.clone(),
        registry.security(),
        nfrp_common::config::clamp_udp_packet_size(cfg.udp_packet_size),
        registry.metrics(),
    );
    match registry.attach_listener(
        PortProtocol::Udp,
        remote_port,
        client,
        &m.proxy_name,
        handle,
    ) {
        Ok(()) => true,
        Err(handle) => {
            handle.abort();
            let _ = handle.await;
            false
        }
    }
}

/// http / https / tcpmux：把域名注册进虚拟主机路由表（都不需要额外端口）。
///
/// 三者的域名解析规则完全一样（`customDomains` + `subDomain`.配 `subdomain_host`），
/// 所以合用一条路径；差别只在路由表里的 `kind`，以及**路径前缀**：
/// tcpmux 的 CONNECT 请求没有路径，官方 `TCPMuxProxyConfig` 也没有 `locations`，
/// 所以它注册的前缀是空串（匹配一切），而 http 默认 `/`。
async fn register_vhost(
    cfg: &Arc<ServerConfig>,
    registry: &Arc<Registry>,
    client: &Arc<ClientState>,
    m: &nfrp_common::frp::msg::NewProxy,
    kind: VhostKind,
    slot: Permit,
) -> Result<String> {
    let name = kind.label();
    let vhost_port = match kind {
        VhostKind::Http if !cfg.nginx_bridge.is_empty() => Some(443),
        VhostKind::Http => cfg.vhost_http_port,
        VhostKind::Https => cfg.vhost_https_port,
        VhostKind::TcpMux => cfg.tcpmux_http_connect_port,
    };
    let Some(vhost_port) = vhost_port else {
        anyhow::bail!(
            "服务端未配置 {}，无法注册 {name} 代理",
            match kind {
                VhostKind::Http => "vhost_http_port",
                VhostKind::Https => "vhost_https_port",
                VhostKind::TcpMux =>
                    "tcpmux_http_connect_port（frps.toml 里叫 tcpmuxHTTPConnectPort）",
            }
        );
    };
    if kind == VhostKind::TcpMux && m.multiplexer != "httpconnect" {
        // 官方 `server/proxy/tcpmux.go` 的 `Run()`：`unknown multiplexer [%s]`
        anyhow::bail!(
            "tcpmux 代理 [{}] 的 multiplexer 是 {:?}，只支持 \"httpconnect\"",
            m.proxy_name,
            m.multiplexer
        );
    }
    // 对齐官方 `validateDomainConfigForServer`（frps `NewProxy` → `ValidateProxyConfigurerForServer`）：
    // * `customDomains` 不能落在 `subdomainHost` 之下（大小写不敏感）—— 否则会与
    //   `{subdomain}.{subdomainHost}` 的自动子域名路由重叠/遮蔽；
    // * `subdomain` 不能含 `.` / `*` —— 否则会注册成 `a.b.host` / 字面 `*.host`；
    // * 未配 `subdomainHost` 却用了 `subdomain` 也要拒绝。
    //
    // 放在这里（所有 http / https / tcpmux 共用的入口、且端口/多路复用器检查
    // 之后，与上游的校验顺序一致）而不是各类型分支里，保证三条路径同一口径、
    // 先于任何路由表写入执行。
    nfrp_common::config::validate_domain_config_for_server(
        &m.custom_domains,
        &m.subdomain,
        &cfg.subdomain_host,
    )?;
    let table = registry
        .vhosts()
        .ok_or_else(|| anyhow!("虚拟主机路由表未初始化"))?;

    let mut domains: Vec<String> = m
        .custom_domains
        .iter()
        .map(|d| d.trim().to_ascii_lowercase())
        .filter(|d| !d.is_empty())
        .collect();
    if !m.subdomain.is_empty() {
        if cfg.subdomain_host.is_empty() {
            anyhow::bail!("客户端用了 subdomain，但服务端未配置 subdomain_host");
        }
        domains.push(format!(
            "{}.{}",
            m.subdomain.trim().to_ascii_lowercase(),
            cfg.subdomain_host.trim().to_ascii_lowercase()
        ));
    }
    if domains.is_empty() {
        anyhow::bail!("{name} 代理必须配置 custom_domains 或 subdomain");
    }

    // 官方 `NewProxyResp.remote_addr` 用客户端上报的**原始域名**（保留大小写
    // 与顺序，只跳过空串），而路由表内部用规范化后的小写键查询。`buildDomains`
    // 还会把 `subdomain + "." + subdomainHost` 追加在 customDomains 之后。
    let mut display_domains: Vec<String> = m
        .custom_domains
        .iter()
        .filter(|d| !d.is_empty())
        .cloned()
        .collect();
    if !m.subdomain.is_empty() {
        display_domains.push(format!("{}.{}", m.subdomain, cfg.subdomain_host));
    }

    let mut locations: Vec<String> = match kind {
        VhostKind::TcpMux => vec![String::new()],
        _ if m.locations.is_empty() => vec!["/".to_string()],
        _ => m.locations.clone(),
    };
    // 长前缀优先匹配（frp 的路由优先级规则）
    locations.sort_by_key(|a| std::cmp::Reverse(a.len()));
    let routes: Vec<Arc<VhostRoute>> = domains
        .iter()
        .map(|domain| {
            Arc::new(VhostRoute {
                proxy_name: m.proxy_name.clone(),
                client: client.clone(),
                domain: domain.clone(),
                locations: locations.clone(),
                http_user: m.http_user.clone(),
                http_pwd: m.http_pwd.clone(),
                route_by_http_user: m.route_by_http_user.clone(),
                rewrite_host: m.host_header_rewrite.clone(),
                req_headers: m.headers.clone(),
                resp_headers: m.response_headers.clone(),
                kind,
                // http / https / tcpmux 的 `loadBalancer.group`：路由表按
                // (kind, domain, locations, routeByHTTPUser, group) 归组轮询。
                group: m.group.clone(),
                group_key: m.group_key.clone(),
                pool_epoch: std::sync::atomic::AtomicU64::new(0),
            })
        })
        .collect();
    // 多域名必须整体生效：任一路由注册失败时由 `register_many` 回滚本次已插入
    // 的其它域名，否则这些路由会在线服务却未进 `ClientState.proxies`（绕过
    // maxProxies、proxies_active 不计、/api/status 看不到）。
    table.register_many(routes).map_err(resource_conflict)?;
    client.add_proxy(m.proxy_name.clone(), None, slot);
    // vhost（http / https / tcpmux）此前**既没记类型，也没记
    // 加密/压缩标志** —— tcp / stcp / xtcp 都记了，只有这三条漏了。
    //
    // 后果不是"少个字段"，而是数据面错误：客户端开了 `useEncryption` 后
    // 工作连接上是密文，而 vhost 转发路径按明文透传（还不做解压），
    // 表现为"隧道建立了、页面空白或连接超时"，日志里却没有任何报错。
    client.set_proxy_flags(&m.proxy_name, m.use_encryption, m.use_compression);
    client.set_proxy_bandwidth(&m.proxy_name, &m.bandwidth_limit, &m.bandwidth_limit_mode);
    client.set_proxy_type(&m.proxy_name, &m.proxy_type);
    // 官方 `HTTPProxy.Run` 对每个域名再按 `locations` 循环，所以 remote_addr
    // 里同一域名会重复 len(locations) 次；HTTPS / tcpmux 没有 locations 循环，
    // 每个域名只出现一次。结果按域名顺序、`CanonicalAddr` 格式化、逗号连接。
    let per_domain = match kind {
        VhostKind::Http => m.locations.len().max(1),
        VhostKind::Https | VhostKind::TcpMux => 1,
    };
    let mut remote_addrs = Vec::with_capacity(display_domains.len() * per_domain);
    for domain in &display_domains {
        let addr = canonical_vhost_addr(domain, vhost_port);
        for _ in 0..per_domain {
            remote_addrs.push(addr.clone());
        }
    }
    Ok(remote_addrs.join(","))
}

/// 官方 `pkg/util/util.CanonicalAddr`（v0.72.1）：
///
/// * 端口为 `80` 或 `443` 时只返回 host（`host` 原样，不加方括号）；
/// * 否则等价于 Go `net.JoinHostPort(host, port)`：host 含 `:` 时按 IPv6
///   加方括号，其余直接 `host:port`。
fn canonical_vhost_addr(host: &str, port: u16) -> String {
    if port == 80 || port == 443 {
        return host.to_string();
    }
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

async fn proxy_accept_loop(listener: TcpListener, remote_port: u16, registry: Arc<Registry>) {
    proxy_accept_loop_with(|| listener.accept(), remote_port, registry).await;
}

/// accept 连续失败后的重试间隔：5ms 起指数退避，封顶 1s。
///
/// 上游 frp 对 accept 错误同样是「记日志 → sleep → 继续」而不是退出监听
/// 循环。`EMFILE` / `ENFILE` 这类错误往往是瞬态资源不足：立刻重试会把 CPU
/// 打满，永久 `break` 则让整个端口从此拒绝所有连接（且注册表还以为它在）。
const ACCEPT_BACKOFF_INITIAL: Duration = Duration::from_millis(5);
const ACCEPT_BACKOFF_MAX: Duration = Duration::from_secs(1);

pub(super) fn accept_backoff(consecutive_failures: u32) -> Duration {
    let shift = consecutive_failures.saturating_sub(1).min(16);
    ACCEPT_BACKOFF_INITIAL
        .saturating_mul(1u32 << shift)
        .min(ACCEPT_BACKOFF_MAX)
}

/// accept 循环本体。`accept` 参数化成闭包，测试才能注入一次 `EMFILE` 这类
/// 无法在单测里真实制造的错误。
async fn proxy_accept_loop_with<F, Fut>(mut accept: F, remote_port: u16, registry: Arc<Registry>)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = std::io::Result<(tokio::net::TcpStream, std::net::SocketAddr)>>,
{
    let mut consecutive_failures: u32 = 0;
    // 优雅关闭：收到退出信号后停止接受新用户连接并 drop listener（端口即刻
    // 释放；已在途的 relay 由 `bridge` 侧的任务守卫计入排空等待）。
    // 未安装协调器（直接调用的单测）时 `wait_opt` 永远 pending，行为不变。
    let shutdown = registry.shutdown();
    loop {
        if shutdown.as_ref().is_some_and(|s| s.is_shutting_down()) {
            info!(port = remote_port, "优雅关闭：TCP 代理端口停止接受新连接");
            break;
        }
        let accepted = tokio::select! {
            biased;
            _ = crate::serve::Shutdown::wait_opt(&shutdown) => {
                info!(port = remote_port, "优雅关闭：TCP 代理端口停止接受新连接");
                break;
            }
            accepted = accept() => accepted,
        };
        match accepted {
            Ok((stream, peer)) => {
                consecutive_failures = 0;
                // **数据面也要过 ACL**。
                //
                // # 原先为什么错了
                //
                // `[acl]`（IP 白/黑名单）的唯一判定入口是
                // `SecurityContext::check_ip`，而它全仓只有 2 处调用：
                // 控制连接握手（`handle_frp_stream`）与 VirtualNet 注册。
                // **公网代理端口这条承载用户流量的路径上完全没有它。**
                //
                // 实测（`tmp/audit7/f/acl_dataplane_v3.py`，9/9 判据通过）：
                // 同一个服务端、同一份配置 `deny = ["127.0.0.1"]`，
                // 只改源地址 ——
                //
                // | 路径 | 源地址 | 结果 |
                // |---|---|---|
                // | 控制面 | 127.0.0.1（被 deny） | 被拒 ✓ |
                // | 控制面 | 192.168.3.15（放行） | 登录成功 ✓ |
                // | 数据面 | 192.168.3.15（正对照） | 转发成功 ✓ |
                // | **数据面** | **127.0.0.1（被 deny）** | **照常转发** ✗ |
                //
                // ⇒ 管理员用 ACL 表达"只允许某些来源访问"，实际只挡住了管理面，
                //   业务端口对全网开放。用**白名单**模式时更糟 —— 白名单形同虚设。
                //
                // 这与本项目连续六轮的模式一致："防线写对了，但没铺满它声称
                // 保护的所有路径"。修法就是把它铺到数据面的 accept 点上。
                //
                // 顺序与 `handle_frp_stream` 一致：ACL 是位运算，放在最前面最便宜。
                // 拒绝时**静默关连接**（不回任何数据）：这条路径上面对的是
                // 陌生访客，不该泄露"你被 ACL 拒了"这类可区分信息。
                let sec = registry.security();
                if let Err(reason) = sec.check_ip(peer.ip()) {
                    registry.audit().record(
                        crate::audit::AuditEvent::new(crate::audit::kind::LOGIN_DENIED, false)
                            .ip(peer.ip().to_string())
                            .detail(format!("{reason}（公网端口 {remote_port} 数据面）")),
                    );
                    debug!(%peer, port = remote_port, "数据面 IP 访问控制拒绝：{reason}");
                    continue;
                }
                // 小包请求-响应式流量（HTTP / RPC 等）关闭 Nagle：避免攒包引入
                // 毫秒级延迟；与 `vhost` / `vnet` 等其它数据面入口的处理一致。
                // 纯套接字选项，设置失败不影响转发。
                stream.set_nodelay(true).ok();
                // ---- NLink 端口敲门 ----
                //
                // 配了规则就默认**不信任任何来源**：必须先把敲门序列发上来，
                // 放行窗口内才允许真正的业务连接。
                //
                // 两条路径都关连接：
                // * 敲门成功 —— 这条连接本身不是业务流量（它只发了 33 字节）；
                // * 敲门失败/超时 —— 对外表现与"端口没开放"一致，不泄露存在性。
                //
                // 没配规则时这一段完全不执行（`knock_rule` 返回 None）。
                {
                    let nlink_rt = registry.nlink();
                    if let Some(rule) = nlink_rt.knock_rule(remote_port) {
                        if !nlink_rt.knock.is_allowed(peer.ip(), remote_port) {
                            let rule = rule.clone();
                            let knock_rt = nlink_rt.clone();
                            let peer_ip = peer.ip();
                            // 不能内联 await 2s：一个沉默连接会堵住 accept 循环，
                            // 连已放行/正在敲门的其他连接也被拖住。
                            tokio::spawn(async move {
                                let mut probe = stream;
                                let _ = crate::nlink::try_knock(
                                    &mut probe,
                                    &rule,
                                    peer_ip,
                                    &knock_rt.knock,
                                )
                                .await;
                            });
                            debug!(%peer, port = remote_port, "未敲门的连接已关闭");
                            continue;
                        }
                    }
                }
                // group 负载均衡：这个端口背后可能挂着多个客户端（同组代理），
                // 每条新连接轮询挑一个；挑不到说明后端全掉了，直接关掉。
                // 选**在途连接最少**的后端，并立刻给它记一条 ——
                // 计数令牌一路带进 PendingUser，转发结束（或被拒）时自动减回去。
                let Some((backend, load)) = registry.pick_and_hold(PortProtocol::Tcp, remote_port)
                else {
                    debug!(%peer, port = remote_port, "端口没有可用后端，关闭连接");
                    continue;
                };
                // 官方 `GetWorkConnFromPool(userConn.RemoteAddr(), userConn.LocalAddr())`：
                // 把本机 accept 地址带进 StartWorkConn，客户端 PROXY 头的目的
                // 地址才是真实监听地址，而不是回落的 127.0.0.1。
                let local_addr = stream.local_addr().ok();
                let client = backend.client;
                let user = PendingUser {
                    // 必须用**被选中那个后端自己的**代理名：服务端就是靠它
                    // 在 StartWorkConn 里告诉客户端该服务哪条代理，
                    // 组内各成员的 name 可以完全不同（alice.web-a / bob.web-b），
                    // 拿创建监听器那个成员的名字下发，其他成员会找不到这条代理。
                    proxy: backend.proxy_name.clone(),
                    proxy_type: client.proxy_type(&backend.proxy_name),
                    client_user: client.user.clone(),
                    client_run_id: client.run_id(),
                    client_metas: client.login_metas(),
                    // 数据面标志随用户连接带下去
                    use_encryption: {
                        let (e, _) = client.proxy_flags(&backend.proxy_name);
                        e
                    },
                    use_compression: {
                        let (_, c) = client.proxy_flags(&backend.proxy_name);
                        c
                    },
                    data_key: {
                        let (e, _) = client.proxy_flags(&backend.proxy_name);
                        e.then(|| nfrp_common::frp::v1::derive_key(sec.auth_cfg.token.as_bytes()))
                    },
                    bandwidth_limiter: client.proxy_bandwidth_limiter(&backend.proxy_name),
                    remote_port,
                    local_addr,
                    stream: Box::pin(stream),
                    peer,
                    at: Instant::now(),
                    slot: ConnSlot::acquire(&registry.conn_limit, &client),
                    queue_permit: None,
                    load: Some(load),
                };
                admit_user(user, &client, &registry);
            }
            Err(e) => {
                consecutive_failures = consecutive_failures.saturating_add(1);
                let delay = accept_backoff(consecutive_failures);
                tracing::error!(
                    port = remote_port,
                    error = %e,
                    failures = consecutive_failures,
                    retry_in_ms = delay.as_millis() as u64,
                    "监听 accept 失败，退避后继续监听"
                );
                tokio::time::sleep(delay).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    //! Round 5 回归：自动分配端口的空交集、bind 期间被踢/替换的监听器回收。

    use super::*;
    use crate::guard::SecurityContext;
    use crate::limits::Limit;
    use crate::pool::CtrlCmd;
    use crate::registry::AUTO_PORT_RESERVATION_MAX_BYTES;
    use nfrp_common::{
        config::PortRange,
        frp::msg::NewProxy,
        security::{Role, RoleConfig},
    };
    use std::time::Duration;
    use tokio::time::timeout;

    /// 真正绑定端口的自动分配测试共用的串行锁。
    ///
    /// 这些测试都依赖「allowPorts 的低位被占、回退高位」的断言；并行跑时若
    /// 共享同一对 OS 端口，会一方 bind 成功、另一方被迫回退到高位，造成随机
    /// 失败。锁只在测试内使用，不参与生产代码。
    static AUTO_PORT_BIND_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    fn test_client(registry: &Registry, user: &str, conn: Limit) -> Arc<ClientState> {
        test_client_with_run(registry, user, &format!("run-{user}"), conn)
    }

    fn test_client_with_run(
        registry: &Registry,
        user: &str,
        run_id: &str,
        conn: Limit,
    ) -> Arc<ClientState> {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<CtrlCmd>();
        std::mem::forget(rx);
        let (_, backlog, proxy) = registry.limits().per_client();
        Arc::new(ClientState::new(
            run_id.to_string(),
            format!("client-{user}"),
            user.to_string(),
            tx,
            Duration::from_secs(60),
            Duration::from_secs(10),
            Default::default(),
            false,
            nfrp_common::frp::WireVersion::V1,
            conn,
            backlog,
            0,
            proxy,
            "127.0.0.1".parse().unwrap(),
        ))
    }

    fn role_with_range(lo: u16, hi: u16) -> Role {
        let mut role = Role::unrestricted();
        role.port_range = Some(nfrp_common::security::PortRange { lo, hi });
        role
    }

    fn proxy(kind: &str, name: &str, port: u16) -> NewProxy {
        NewProxy {
            proxy_name: name.to_string(),
            proxy_type: kind.to_string(),
            remote_port: port,
            ..Default::default()
        }
    }

    fn bound_config(allow: &str) -> Arc<ServerConfig> {
        Arc::new(ServerConfig {
            bind_addr: "127.0.0.1".into(),
            allow_ports: nfrp_common::config::parse_port_ranges(allow).unwrap(),
            ..Default::default()
        })
    }

    /// 已被踢出（`remove` 会 `stop()` + `release_ports_of`）的客户端。
    fn kicked_client(registry: &Arc<Registry>) -> Arc<ClientState> {
        let client = test_client(registry, "alice", Limit::unlimited());
        registry.insert(client.clone()).expect("登记客户端");
        registry.remove("run-alice").expect("踢出客户端");
        client
    }

    /// `effective_auto_ports` 必须把「不限」与「空交集」分开。
    #[test]
    fn effective_auto_ports_把不限与空交集分开() {
        let no_allow = ServerConfig::default();
        let allow = ServerConfig {
            allow_ports: nfrp_common::config::parse_port_ranges("20000-30000").unwrap(),
            ..Default::default()
        };
        let unrestricted = Role::unrestricted();
        assert!(
            effective_auto_ports(&no_allow, &unrestricted).is_none(),
            "allowPorts 为空且角色无 portRange ⇒ 不限制（全端口）"
        );
        assert_eq!(
            effective_auto_ports(&allow, &unrestricted),
            Some(vec![PortRange {
                start: 20000,
                end: 30000
            }])
        );
        assert_eq!(
            effective_auto_ports(&no_allow, &role_with_range(40000, 40100)),
            Some(vec![PortRange {
                start: 40000,
                end: 40100
            }]),
            "allowPorts 为空但角色有 portRange ⇒ 只允许角色范围"
        );
        assert_eq!(
            effective_auto_ports(&allow, &role_with_range(25000, 35000)),
            Some(vec![PortRange {
                start: 25000,
                end: 30000
            }]),
            "两边都限制时取交集"
        );
        assert_eq!(
            effective_auto_ports(&allow, &role_with_range(40000, 40100)),
            Some(vec![]),
            "不相交必须是显式空集，不能是 None（那会退回全端口）"
        );
    }

    /// 两侧范围相交时，自动分配只能落在交集内。
    #[test]
    fn auto_port_uses_intersection_when_ranges_overlap() {
        let cfg = ServerConfig {
            allow_ports: nfrp_common::config::parse_port_ranges("32010-32020").unwrap(),
            ..Default::default()
        };
        let ranges =
            effective_auto_ports(&cfg, &role_with_range(32015, 32030)).expect("两边都限制了");
        assert_eq!(
            ranges,
            vec![PortRange {
                start: 32015,
                end: 32020
            }]
        );
        let registry = Registry::unlimited();
        let port = registry
            .pick_free_allowed_port(PortProtocol::Tcp, Some(&ranges), &[])
            .expect("交集内应能分配");
        assert!((32015..=32020).contains(&port), "分配到了交集外的 {port}");
    }

    async fn assert_disjoint_ranges_rejected(kind: &str) {
        let cfg = Arc::new(ServerConfig {
            bind_addr: "127.0.0.1".into(),
            allow_ports: nfrp_common::config::parse_port_ranges("32200-32210").unwrap(),
            roles: vec![RoleConfig {
                name: "restricted".into(),
                users: vec!["alice".into()],
                port_range: Some("42200-42210".into()),
                ..Default::default()
            }],
            ..Default::default()
        });
        let registry = Arc::new(Registry::unlimited());
        registry.set_security(Arc::new(
            SecurityContext::from_config(&cfg).expect("安全上下文"),
        ));
        let client = test_client(&registry, "alice", Limit::unlimited());

        let err = register_proxy(&cfg, &registry, &client, &proxy(kind, "auto", 0))
            .await
            .expect_err("allowPorts 与角色 portRange 不相交时不得自动分配端口")
            .to_string();
        assert!(
            err.contains("allowPorts") && err.contains("portRange"),
            "{kind}: 错误应指明 allowPorts / portRange 交集为空：{err}"
        );
        assert!(
            registry.reserved_ports().is_empty(),
            "{kind}: 失败后不得残留端口占位：{:?}",
            registry.reserved_ports()
        );
        assert_eq!(client.proxy_count(), 0, "{kind}: 失败后不得登记代理");
    }

    #[tokio::test]
    async fn auto_port_disjoint_ranges_tcp_rejected() {
        assert_disjoint_ranges_rejected("tcp").await;
    }

    #[tokio::test]
    async fn auto_port_disjoint_ranges_udp_rejected() {
        assert_disjoint_ranges_rejected("udp").await;
    }

    /// TCP：resolve 的 await 期间被踢 ⇒ 必须回滚端口组且不 spawn 监听器。
    #[tokio::test]
    async fn tcp_stopped_during_resolve_rolls_back_port() {
        let registry = Arc::new(Registry::unlimited());
        let cfg = bound_config("32100-32110");
        let client = kicked_client(&registry);
        assert!(client.is_stopped());
        let slot = client.reserve_proxy().expect("代理名额");
        let err = register_tcp(
            &cfg,
            &registry,
            &client,
            &proxy("tcp", "late", 0),
            slot,
            None,
        )
        .await
        .expect_err("已停止的客户端不得继续注册");
        assert!(err.to_string().contains("已停止"), "{err}");
        assert!(
            registry.reserved_ports().is_empty(),
            "端口组必须回滚：{:?}",
            registry.reserved_ports()
        );
        assert_eq!(client.proxy_count(), 0);
    }

    /// UDP：bind 的 await 期间被踢 ⇒ 必须放下本地 socket 并回滚端口组。
    #[tokio::test]
    async fn udp_stopped_during_bind_rolls_back_socket() {
        let registry = Arc::new(Registry::unlimited());
        let cfg = bound_config("32120-32130");
        let client = kicked_client(&registry);
        let slot = client.reserve_proxy().expect("代理名额");
        let err = register_udp(&cfg, &registry, &client, &proxy("udp", "late", 0), slot)
            .await
            .expect_err("已停止的客户端不得继续注册");
        assert!(err.to_string().contains("已停止"), "{err}");
        assert!(
            registry.reserved_ports().is_empty(),
            "端口组必须回滚：{:?}",
            registry.reserved_ports()
        );
        // bind_udp 已成功过；回滚必须把它关掉，端口能立刻重新绑定
        let sock = udp_proxy::bind_udp("127.0.0.1", 32120)
            .await
            .expect("UDP socket 应已关闭");
        drop(sock);
    }

    /// 端口组在 spawn 之后、attach 之前消失（被踢 / 被替换 / 被重注册）：
    /// 必须 abort 刚 spawn 的监听任务，否则它会永远占着端口且无人能停。
    #[tokio::test]
    async fn tcp_attach_failure_aborts_spawned_listener() {
        let registry = Arc::new(Registry::unlimited());
        let client = test_client(&registry, "alice", Limit::unlimited());
        assert!(registry
            .reserve_port(PortProtocol::Tcp, 32140, "", "", "late", client.clone())
            .is_ok());
        // 模拟 bind await 期间被踢 / 被替换：cleanup_client 已把端口组收走
        registry.release_ports_of(&client);
        let listener = TcpListener::bind(("127.0.0.1", 32140))
            .await
            .expect("本地 bind 成功");
        assert!(
            !spawn_tcp_listener(listener, 32140, &registry, &client, "late").await,
            "端口组已不在，attach 必须返回 false"
        );
        // helper 已 abort 并 await：监听任务退出后端口应可立刻重新绑定
        let again = TcpListener::bind(("127.0.0.1", 32140))
            .await
            .expect("监听任务应已退出，端口可重新绑定");
        drop(again);
    }

    /// UDP 版：attach 失败时必须 abort 并等任务退出（socket 随任务结束释放）。
    #[tokio::test]
    async fn udp_attach_failure_aborts_spawned_listener() {
        let registry = Arc::new(Registry::unlimited());
        let client = test_client(&registry, "alice", Limit::unlimited());
        assert!(registry
            .reserve_port(PortProtocol::Udp, 32150, "", "", "late", client.clone())
            .is_ok());
        registry.release_ports_of(&client);
        let cfg = bound_config("32150-32160");
        let udp = udp_proxy::bind_udp("127.0.0.1", 32150)
            .await
            .expect("本地 UDP bind 成功");
        let m = proxy("udp", "late", 32150);
        assert!(
            !spawn_udp_listener(udp, &cfg, &registry, &client, &m, 32150).await,
            "端口组已不在，attach 必须返回 false"
        );
        let again = udp_proxy::bind_udp("127.0.0.1", 32150)
            .await
            .expect("UDP socket 应已随任务退出而释放");
        drop(again);
    }

    /// Round 8：同一个数字的远端端口可以同时给 TCP 与 UDP 代理使用。
    /// 从 `register_proxy` 入口验证真正的 bind / listener 注册，而不仅是注册表。
    #[tokio::test]
    async fn tcp_and_udp_proxies_can_share_the_same_remote_port() {
        let registry = Arc::new(Registry::unlimited());
        // 先选一个 TCP / UDP 都能 bind 的临时端口。Windows 上 TCP 与 UDP 的
        // 临时端口排除区间可能不同：TCP 先 bind 到的端口偶尔会在 UDP 上报
        // WSAEACCES，所以多重试几个候选，而不是拿第一个 TCP 临时端口硬用。
        let mut selected = None;
        for _ in 0..64 {
            let udp_probe = match std::net::UdpSocket::bind("127.0.0.1:0") {
                Ok(s) => s,
                Err(_) => continue,
            };
            let candidate = udp_probe.local_addr().unwrap().port();
            drop(udp_probe);
            if std::net::TcpListener::bind(("127.0.0.1", candidate)).is_ok() {
                selected = Some(candidate);
                break;
            }
        }
        if selected.is_none() {
            // 大量并行测试后 Windows 临时端口区间可能持续与 UDP 排除区间
            // 冲突；扫描固定高端口区，避免测试随机失败。
            for candidate in 30000..45000u16 {
                let Ok(udp_probe) = std::net::UdpSocket::bind(("127.0.0.1", candidate)) else {
                    continue;
                };
                if std::net::TcpListener::bind(("127.0.0.1", candidate)).is_ok() {
                    drop(udp_probe);
                    selected = Some(candidate);
                    break;
                }
            }
        }
        let port = selected.expect("找不到 TCP / UDP 同时可用的临时端口");
        let cfg = bound_config(&port.to_string());
        let client = test_client(&registry, "alice", Limit::unlimited());

        let tcp = register_proxy(
            &cfg,
            &registry,
            &client,
            &proxy("tcp", "alice.tcp-share", port),
        )
        .await
        .expect("TCP 代理应能占用该端口");
        assert_eq!(
            tcp.remote_addr,
            format!(":{port}"),
            "官方 TCP remote_addr 是 `:<实际端口>`，不含 host"
        );
        let udp = register_proxy(
            &cfg,
            &registry,
            &client,
            &proxy("udp", "alice.udp-share", port),
        )
        .await
        .expect("同号 UDP 代理必须能与 TCP 共用数字端口");
        assert_eq!(
            udp.remote_addr,
            format!(":{port}"),
            "官方 UDP remote_addr 也是 `:<实际端口>`，没有 `/udp` 后缀"
        );
        assert_eq!(registry.backend_count(PortProtocol::Tcp, port), 1);
        assert_eq!(registry.backend_count(PortProtocol::Udp, port), 1);

        // 关闭其中一条只回收对应协议；另一条仍可用。
        assert!(close_proxy_by_name(&registry, &client, "alice.tcp-share"));
        assert_eq!(registry.backend_count(PortProtocol::Tcp, port), 0);
        assert_eq!(registry.backend_count(PortProtocol::Udp, port), 1);
        assert!(close_proxy_by_name(&registry, &client, "alice.udp-share"));
        assert_eq!(registry.backend_count(PortProtocol::Udp, port), 0);
        assert!(registry.reserved_ports().is_empty());
    }

    /// Round 5：注册时要把 `NewProxy` 的带宽字段存进 ClientState，并且
    /// 只有 `server` 模式才创建 frps 侧的共享限流器。`client` / 默认模式
    /// 必须返回 `None`，否则会与 frpc 的本地限流叠加。
    #[tokio::test]
    async fn register_proxy_按模式保存带宽限流器() {
        let registry = Arc::new(Registry::unlimited());
        let cfg = bound_config("32200-32210");

        let server_client = test_client(&registry, "alice", Limit::unlimited());
        let server_mode = NewProxy {
            bandwidth_limit: "40KB".into(),
            bandwidth_limit_mode: "server".into(),
            ..proxy("tcp", "bw-server", 32200)
        };
        register_proxy(&cfg, &registry, &server_client, &server_mode)
            .await
            .expect("server 模式代理应注册成功");
        assert_eq!(
            server_client.proxy_bandwidth("bw-server"),
            (40 * 1024, "server".to_string())
        );
        let limiter = server_client
            .proxy_bandwidth_limiter("bw-server")
            .expect("server 模式必须创建共享限流器");
        assert_eq!(limiter.rate(), 40 * 1024);
        close_proxy_by_name(&registry, &server_client, "bw-server");

        let client_mode = NewProxy {
            bandwidth_limit: "40KB".into(),
            bandwidth_limit_mode: "client".into(),
            ..proxy("tcp", "bw-client", 32201)
        };
        register_proxy(&cfg, &registry, &server_client, &client_mode)
            .await
            .expect("client 模式代理应注册成功");
        assert_eq!(
            server_client.proxy_bandwidth("bw-client"),
            (40 * 1024, "client".to_string())
        );
        assert!(
            server_client.proxy_bandwidth_limiter("bw-client").is_none(),
            "client 模式应由 frpc 限流，frps 不能重复限流"
        );
        close_proxy_by_name(&registry, &server_client, "bw-client");
    }

    /// Round 22 Finding 2：CloseProxy / 面板移除 / 对账回收共用的
    /// `close_proxy_by_name` 必须立刻丢掉该 user + proxy 的 NLink 限流桶。
    #[test]
    fn close_proxy_by_name_forgets_nlink_rate_bucket() {
        use nfrp_common::nlink::ratelimit::RateLimitRule;
        use nfrp_common::nlink::ServerNLinkConfig;

        let registry = Arc::new(Registry::unlimited());
        let client = test_client(&registry, "alice", Limit::unlimited());
        let slot = client.reserve_proxy().expect("代理名额");
        client.add_proxy("alice.web".into(), None, slot);
        let cfg = ServerConfig {
            nlink: ServerNLinkConfig {
                enable: true,
                features: vec!["rate-limit".into()],
                limits: vec![RateLimitRule {
                    user: "*".into(),
                    proxy: "*".into(),
                    rate: 1000,
                    burst: 1000,
                }],
                ..Default::default()
            },
            ..Default::default()
        };
        registry.set_nlink(Arc::new(crate::nlink::NLinkRuntime::from_config(&cfg, "s")));
        let rt = registry.nlink();
        assert!(rt.rate_limit_enabled());
        assert!(rt
            .limiter
            .acquire_at("alice", "alice.web", 1000, Instant::now())
            .is_zero());
        assert_eq!(rt.limiter.bucket_count(), 1);

        assert!(close_proxy_by_name(&registry, &client, "alice.web"));
        assert_eq!(
            rt.limiter.bucket_count(),
            0,
            "CloseProxy 路径应立即释放该代理的 NLink 限流桶"
        );
    }

    #[test]
    fn accept_backoff_grows_and_caps() {
        assert_eq!(accept_backoff(1), Duration::from_millis(5));
        assert_eq!(accept_backoff(2), Duration::from_millis(10));
        assert_eq!(accept_backoff(3), Duration::from_millis(20));
        assert_eq!(
            accept_backoff(100),
            Duration::from_secs(1),
            "退避必须封顶在 1s，不能无限增长"
        );
    }

    /// Round 9：accept 的一次错误（如 EMFILE）不能让整个 TCP 监听循环退出。
    /// 注入一次错误后，循环必须退避重试，并在下一个 accept 正常工作；
    /// 旧实现 `break` 后这个端口就再也收不到连接（注册表却还挂着它）。
    #[tokio::test]
    async fn accept_error_backs_off_and_keeps_accepting() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let registry = Arc::new(Registry::unlimited());
        let listener = Arc::new(TcpListener::bind("127.0.0.1:0").await.expect("bind"));
        let addr = listener.local_addr().unwrap();
        let calls = Arc::new(AtomicUsize::new(0));

        let calls2 = calls.clone();
        let listener2 = listener.clone();
        let handle = tokio::spawn(proxy_accept_loop_with(
            move || {
                let calls2 = calls2.clone();
                let listener2 = listener2.clone();
                async move {
                    let n = calls2.fetch_add(1, Ordering::SeqCst);
                    if n == 0 {
                        // EMFILE 的错误码（Linux 24；Windows 上等价的
                        // WSAEMFILE 是 10024，这里只用作注入的任意错误）。
                        Err(std::io::Error::from_raw_os_error(24))
                    } else {
                        listener2.accept().await
                    }
                }
            },
            0,
            registry,
        ));

        // 第一次 accept 返回错误后，循环必须继续调用第二次 accept。
        timeout(Duration::from_secs(2), async {
            while calls.load(Ordering::SeqCst) < 2 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("accept 报错后必须继续重试，而不是退出整个监听循环");

        // 让第二次 accept 成功返回；随后循环应再次调用 accept（calls → 3）。
        let _client = tokio::net::TcpStream::connect(addr)
            .await
            .expect("连接监听端口");
        timeout(Duration::from_secs(2), async {
            while calls.load(Ordering::SeqCst) < 3 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("accept 成功后应继续接受后续连接");

        handle.abort();
        let _ = handle.await;
    }

    // ---- Round 10：服务端域名规则（http / https / tcpmux 共用 register_vhost） ----

    fn vhost_config(http_port: u16, subdomain_host: &str) -> Arc<ServerConfig> {
        Arc::new(ServerConfig {
            bind_addr: "127.0.0.1".into(),
            vhost_http_port: Some(http_port),
            subdomain_host: subdomain_host.into(),
            ..Default::default()
        })
    }

    fn http_proxy(name: &str, custom_domains: &[&str], subdomain: &str) -> NewProxy {
        NewProxy {
            proxy_name: name.into(),
            proxy_type: "http".into(),
            custom_domains: custom_domains.iter().map(|d| d.to_string()).collect(),
            subdomain: subdomain.into(),
            ..Default::default()
        }
    }

    fn vhost_registry() -> Arc<Registry> {
        let registry = Arc::new(Registry::unlimited());
        registry.attach_vhosts(Arc::new(crate::vhost::VhostTable::default()));
        registry
    }

    /// 官方 `validateDomainConfigForServer`（`customDomains` 不能落在
    /// `subdomainHost` 下、`subdomain` 不能含 `.`/`*`）必须在**注册时**生效：
    /// 原先这些路由会被原样注册（大小写不敏感也没查），与官方 frps 行为不同。
    #[tokio::test]
    async fn vhost_register_rejects_domain_rule_violations() {
        let registry = vhost_registry();
        let cfg = vhost_config(18080, "frp.example.com");
        let client = test_client(&registry, "alice", Limit::unlimited());

        // customDomains 落在 subdomainHost 下：大小写不敏感，含 `*.` 泛域名。
        for (i, domain) in [
            "victim.frp.example.com",
            "victim.FRP.example.com",
            "*.FRP.example.com",
        ]
        .iter()
        .enumerate()
        {
            let p = http_proxy(&format!("conflict-{i}"), &[domain], "");
            let err = register_proxy(&cfg, &registry, &client, &p)
                .await
                .expect_err("subdomainHost 冲突的 customDomain 必须被拒")
                .to_string();
            assert!(
                err.contains("should not belong to subdomain host"),
                "{domain}: {err}"
            );
        }
        assert_eq!(client.proxy_count(), 0, "被拒的注册不得留下代理记录 / 路由");

        // subdomain 含点号或星号。
        for (i, sub) in ["a.b", "*", "a.*"].iter().enumerate() {
            let p = http_proxy(&format!("bad-sub-{i}"), &[], sub);
            let err = register_proxy(&cfg, &registry, &client, &p)
                .await
                .expect_err("含 . / * 的 subdomain 必须被拒")
                .to_string();
            assert!(
                err.contains("'.' and '*' are not supported in subdomain"),
                "{sub}: {err}"
            );
        }
        assert_eq!(client.proxy_count(), 0);

        // 合法外部域名 + 合法 subdomain 应照常注册。
        let external = http_proxy("ok-external", &["victim.example.net"], "");
        let out = register_proxy(&cfg, &registry, &client, &external)
            .await
            .expect("外部 customDomain 应放行");
        assert!(out.remote_addr.contains("victim.example.net"));
        let sub = http_proxy("ok-sub", &[], "web01");
        let out = register_proxy(&cfg, &registry, &client, &sub)
            .await
            .expect("合法 subdomain 应放行");
        assert!(out.remote_addr.contains("web01.frp.example.com"));
        assert_eq!(client.proxy_count(), 2);
    }

    /// 用了 subdomain 但服务端 `subdomainHost` 为空：官方明确拒绝。
    #[tokio::test]
    async fn vhost_register_rejects_subdomain_without_subdomain_host() {
        let registry = vhost_registry();
        let cfg = vhost_config(18080, "");
        let client = test_client(&registry, "alice", Limit::unlimited());
        let p = http_proxy("sub-no-host", &[], "web01");
        let err = register_proxy(&cfg, &registry, &client, &p)
            .await
            .expect_err("无 subdomainHost 的 subdomain 必须被拒")
            .to_string();
        assert!(
            err.contains(
                "subdomain is not supported because this feature is not enabled in server"
            ),
            "{err}"
        );
        assert_eq!(client.proxy_count(), 0);
    }

    /// Round 22 security finding #1：多域名 `NewProxy` 必须原子注册。
    ///
    /// 旧实现逐域名 `table.register`，后一个域名冲突时前面已插入的路由不会
    /// 回滚；`client.add_proxy` 又只在循环之后调用 ⇒ 这些域名在线可用，但不在
    /// `ClientState.proxies` 里，绕过 `maxProxies` 且 `/api/status` 不可见。
    ///
    /// 这里走真实 `register_proxy` + 已挂载的 `VhostTable`：客户端 A 占住
    /// `occupied.example`，客户端 B 在 `max_proxies_per_client = 1` 下反复用
    /// 新的首域名 + 冲突的第二域名注册。每次失败后首域名都不得仍可路由，
    /// 且 B 的配额必须完好，之后仍能成功注册一条代理。
    #[tokio::test]
    async fn vhost_multi_domain_conflict_rolls_back_and_keeps_max_proxies_accounted() {
        let registry = Arc::new(Registry::new(crate::registry::ServerLimits {
            max_proxies_per_client: 1,
            ..Default::default()
        }));
        registry.attach_vhosts(Arc::new(crate::vhost::VhostTable::default()));
        let table = registry.vhosts().expect("vhost 表");
        let cfg = vhost_config(18080, "frp.example.com");
        let metrics = registry.metrics();

        let owner = test_client(&registry, "alice", Limit::unlimited());
        register_proxy(
            &cfg,
            &registry,
            &owner,
            &http_proxy("owner", &["occupied.example"], ""),
        )
        .await
        .expect("A 先占用 occupied.example");
        metrics.proxies_total.inc();
        metrics.proxies_active.inc();
        let active_after_owner = metrics.proxies_active.get();
        assert_eq!(owner.proxy_count(), 1);

        let squat = test_client(&registry, "bob", Limit::unlimited());
        let mut squatted = Vec::new();
        for attempt in 0..3 {
            let first = format!("squat-{attempt}.example");
            let err = register_proxy(
                &cfg,
                &registry,
                &squat,
                &http_proxy(
                    &format!("squat-{attempt}"),
                    &[first.as_str(), "occupied.example"],
                    "",
                ),
            )
            .await
            .expect_err("第二个域名冲突，整条 NewProxy 必须失败");
            assert!(err.to_string().contains("已被占用"), "{err}");

            // 关键回归：前面的域名没有成为在线但未记账的孤儿路由。
            assert!(
                table
                    .lookup(&first, "/", None, crate::vhost::VhostKind::Http,)
                    .is_none(),
                "attempt {attempt}: 冲突失败后 {first} 不得仍可路由"
            );
            assert_eq!(
                squat.proxy_count(),
                0,
                "attempt {attempt}: 失败尝试不得留下代理记录"
            );
            assert_eq!(
                metrics.proxies_active.get(),
                active_after_owner,
                "attempt {attempt}: 失败尝试不得改变 proxies_active"
            );
            squatted.push(first);
        }

        // 失败尝试不能偷偷花掉 B 的 maxProxies=1 名额：现在再注册应成功。
        let out = register_proxy(
            &cfg,
            &registry,
            &squat,
            &http_proxy("real", &["real.example"], ""),
        )
        .await
        .expect("失败尝试后 B 仍应有 1 个可用代理名额");
        assert!(
            out.remote_addr.contains("real.example"),
            "{}",
            out.remote_addr
        );
        metrics.proxies_total.inc();
        metrics.proxies_active.inc();
        assert_eq!(squat.proxy_count(), 1);
        assert!(table
            .lookup("real.example", "/", None, crate::vhost::VhostKind::Http)
            .is_some());
        for domain in &squatted {
            assert!(
                table
                    .lookup(domain, "/", None, crate::vhost::VhostKind::Http)
                    .is_none(),
                "成功注册另一条代理后，旧失败尝试的孤儿域名 {domain} 仍不得出现"
            );
        }

        // 配额确实按 1 生效：B 再注册第二条代理必须被拒且不留下路由。
        let err = register_proxy(
            &cfg,
            &registry,
            &squat,
            &http_proxy("extra", &["extra.example"], ""),
        )
        .await
        .expect_err("max_proxies_per_client = 1 必须拦住第二条代理");
        assert!(err.to_string().contains("代理数量已达上限"), "{err}");
        assert!(table
            .lookup("extra.example", "/", None, crate::vhost::VhostKind::Http)
            .is_none());
    }

    // ---- Round 14：NLink 续传复用的数据面失效 ----

    /// 找一个可用的 UDP 端口（Windows 上 TCP/UDP 排除区间不同，端口只在
    /// 真的 bind 过之后才算可信；这里只需 UDP）。
    fn free_udp_port() -> u16 {
        let s = std::net::UdpSocket::bind("127.0.0.1:0").expect("绑定临时 UDP 端口");
        s.local_addr().expect("读取临时 UDP 端口").port()
    }

    /// Round 14：NLink 续传时相同 wire 指纹的 UDP 代理不能直接复用旧监听器。
    ///
    /// `proxy_signature` 看不到客户端侧的 `localAddr` / plugin target；UDP
    /// 监听器又常驻握着一条旧工作连接。若走 `reusable_proxy` 的 fast path，
    /// 新的数据报仍会发给旧后端。修复后必须重建监听器（`adopted = false`），
    /// 新监听器要一条新工作连接；旧工作连接随旧监听器 abort 一起关闭。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn nlink_resume_adoption_restarts_udp_listener_and_uses_new_backend() {
        use crate::pool::WorkItem;
        use nfrp_common::frp::{
            conn::FrpConn,
            msg::{FrpMessage, UdpPacket},
            WireVersion,
        };

        let registry = Arc::new(Registry::unlimited());
        let cfg = Arc::new(ServerConfig {
            bind_addr: "127.0.0.1".into(),
            ..Default::default()
        });
        let client = test_client(&registry, "alice", Limit::unlimited());
        let port = free_udp_port();
        let m = proxy("udp", "alice.udp", port);

        // 旧后端：一开始就把旧 work conn 交给 UDP listener。
        let (old_srv, old_backend) = tokio::io::duplex(64 * 1024);
        client.submit_work(WorkItem::new(FrpConn::new(
            Box::pin(old_srv),
            WireVersion::V1,
        )));
        let mut old_backend = FrpConn::new(Box::pin(old_backend), WireVersion::V1);

        let first = register_proxy(&cfg, &registry, &client, &m)
            .await
            .expect("首次 UDP 注册");
        assert!(!first.adopted);

        let msg = timeout(Duration::from_secs(2), old_backend.recv_msg())
            .await
            .expect("旧工作连接应收到 StartWorkConn")
            .expect("读取旧工作连接")
            .expect("旧工作连接不应已 EOF");
        assert!(
            matches!(msg, FrpMessage::StartWorkConn(_)),
            "期望 StartWorkConn，实际 {msg:?}"
        );

        // 对照：修复前第一条数据报就是走这条旧工作连接。
        let visitor = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("访客 UDP socket");
        visitor
            .send_to(b"old-target", ("127.0.0.1", port))
            .await
            .expect("发送旧数据报");
        let msg = timeout(Duration::from_secs(2), old_backend.recv_msg())
            .await
            .expect("旧后端应收到旧数据报")
            .expect("读取旧数据报")
            .expect("旧工作连接不应已 EOF");
        match msg {
            FrpMessage::UdpPacket(UdpPacket { .. }) => {}
            other => panic!("期望 UdpPacket，实际 {other:?}"),
        }

        // NLink 续传：同一 client 被重新绑定控制连接，随后重发同一个
        // NewProxy（wire 字段完全一致，但客户端 localAddr 可能已换）。
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel::<CtrlCmd>();
        client.rebind_control(
            "run-alice-resumed",
            tx,
            "127.0.0.1".parse::<std::net::IpAddr>().unwrap(),
        );
        assert!(client.is_resumed_session());

        let second = timeout(
            Duration::from_secs(3),
            register_proxy(&cfg, &registry, &client, &m),
        )
        .await
        .expect("续传注册超时")
        .expect("续传 UDP 重新注册应成功");
        assert!(
            !second.adopted,
            "UDP 续传必须重建监听器，不能直接复用旧 work conn"
        );
        assert_eq!(second.remote_addr, first.remote_addr);

        // 旧 listener 被 abort ⇒ 旧工作连接关闭。
        let old_done = timeout(Duration::from_secs(2), old_backend.recv_msg()).await;
        match old_done {
            Ok(Ok(None)) | Ok(Err(_)) => {}
            other => panic!("旧 UDP 工作连接应已随旧监听器关闭，实际 {other:?}"),
        }

        // 新监听器会重新向客户端要工作连接：交一条"新后端"给它。
        let (new_srv, new_backend) = tokio::io::duplex(64 * 1024);
        let mut new_backend = FrpConn::new(Box::pin(new_backend), WireVersion::V1);
        client.submit_work(WorkItem::new(FrpConn::new(
            Box::pin(new_srv),
            WireVersion::V1,
        )));
        let msg = timeout(Duration::from_secs(2), new_backend.recv_msg())
            .await
            .expect("新工作连接应收到 StartWorkConn")
            .expect("读取新工作连接")
            .expect("新工作连接不应已 EOF");
        assert!(
            matches!(msg, FrpMessage::StartWorkConn(_)),
            "期望 StartWorkConn，实际 {msg:?}"
        );

        visitor
            .send_to(b"new-target", ("127.0.0.1", port))
            .await
            .expect("发送新数据报");
        let msg = timeout(Duration::from_secs(2), new_backend.recv_msg())
            .await
            .expect("新后端应收到新数据报")
            .expect("读取新数据报")
            .expect("新工作连接不应已 EOF");
        match msg {
            FrpMessage::UdpPacket(pkt) => assert_eq!(
                pkt.payload(),
                b"new-target",
                "续传后的新数据报必须走新工作连接 / 新 localAddr"
            ),
            other => panic!("期望 UdpPacket，实际 {other:?}"),
        }
    }

    /// Round 21 extra x09：`spawn_udp_listener` 必须把 `registry.metrics()`
    /// 接到普通 UDP 数据面；此前 `udp_proxy::relay_loop` 从不更新
    /// `bytes_up` / `bytes_down`，导致 /metrics、/api/status 和面板对 `udp`
    /// 代理恒报 0（SUDP / TCP / vhost 都正常计数）。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn udp_listener_counts_payload_bytes_in_registry_metrics() {
        use crate::pool::WorkItem;
        use nfrp_common::frp::{
            conn::FrpConn,
            msg::{FrpMessage, UdpPacket},
            WireVersion,
        };

        let registry = Arc::new(Registry::unlimited());
        let cfg = Arc::new(ServerConfig {
            bind_addr: "127.0.0.1".into(),
            ..Default::default()
        });
        let client = test_client(&registry, "alice", Limit::unlimited());
        let port = free_udp_port();
        let m = proxy("udp", "alice.udp-metrics", port);
        let metrics = registry.metrics();
        let up_before = metrics.bytes_up.get();
        let down_before = metrics.bytes_down.get();

        let (work_srv, work_backend) = tokio::io::duplex(64 * 1024);
        client.submit_work(WorkItem::new(FrpConn::new(
            Box::pin(work_srv),
            WireVersion::V1,
        )));
        let mut backend = FrpConn::new(Box::pin(work_backend), WireVersion::V1);

        register_proxy(&cfg, &registry, &client, &m)
            .await
            .expect("注册普通 UDP 代理");
        let start = timeout(Duration::from_secs(2), backend.recv_msg())
            .await
            .expect("等待 StartWorkConn 超时")
            .expect("读取 StartWorkConn 失败")
            .expect("工作连接不应提前关闭");
        assert!(
            matches!(start, FrpMessage::StartWorkConn(_)),
            "期望 StartWorkConn，实际 {start:?}"
        );
        assert_eq!(
            metrics.bytes_up.get() - up_before,
            0,
            "StartWorkConn 不应计入流量"
        );
        assert_eq!(
            metrics.bytes_down.get() - down_before,
            0,
            "StartWorkConn 不应计入流量"
        );

        let visitor = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("绑定访客 socket");
        let visitor_addr = visitor.local_addr().expect("读取访客地址");
        let server_addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));

        // 用两包不同长度验证逐包累加（不是覆盖为最后一包），且不含 v1 帧信封。
        let up_payloads: [&[u8]; 2] = [b"up-one", b"up-two-longer"];
        for payload in up_payloads {
            visitor
                .send_to(payload, server_addr)
                .await
                .expect("访客发送数据报");
            let msg = timeout(Duration::from_secs(2), backend.recv_msg())
                .await
                .expect("等待工作连接收到数据报超时")
                .expect("读取工作连接数据报失败")
                .expect("工作连接不应提前关闭");
            match msg {
                FrpMessage::UdpPacket(pkt) => assert_eq!(pkt.payload(), payload),
                other => panic!("期望 UdpPacket，实际 {other:?}"),
            }
        }
        let up_expected = up_payloads.iter().map(|p| p.len() as u64).sum::<u64>();
        timeout(Duration::from_secs(2), async {
            while metrics.bytes_up.get() - up_before < up_expected {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("registry bytes_up 应累计普通 UDP 上行 payload");
        assert_eq!(
            metrics.bytes_up.get() - up_before,
            up_expected,
            "bytes_up 必须按 payload 累计，且只计成功写入工作连接的两包"
        );
        assert_eq!(
            metrics.bytes_down.get() - down_before,
            0,
            "上行不应计入 bytes_down"
        );

        let down_payloads: [&[u8]; 2] = [b"down-one", b"down-two-longer"];
        let mut buf = [0u8; 64];
        for payload in down_payloads {
            backend
                .send_msg(&FrpMessage::UdpPacket(UdpPacket::new(
                    payload,
                    &visitor_addr,
                )))
                .await
                .expect("工作连接发送回包");
            let (n, from) = timeout(Duration::from_secs(2), visitor.recv_from(&mut buf))
                .await
                .expect("等待访客收到回包超时")
                .expect("访客读取回包失败");
            assert_eq!(&buf[..n], payload);
            assert_eq!(from, server_addr);
        }
        let down_expected = down_payloads.iter().map(|p| p.len() as u64).sum::<u64>();
        timeout(Duration::from_secs(2), async {
            while metrics.bytes_down.get() - down_before < down_expected {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("registry bytes_down 应累计普通 UDP 下行 payload");
        assert_eq!(
            metrics.bytes_down.get() - down_before,
            down_expected,
            "bytes_down 必须按 payload 累计，且只计工作连接读到的两包"
        );
        assert_eq!(
            metrics.bytes_up.get() - up_before,
            up_expected,
            "下行回包不应改变 bytes_up"
        );

        drop(backend);
        drop(visitor);
        for handle in registry.release_ports_of_teardown(&client) {
            let _ = handle.await;
        }
    }

    /// Round 15：`remotePort = 0` 的 UDP 代理在 NLink 续传重建时，必须复用
    /// 上次服务端自动分配的端口；不能因为期间低位端口被释放就换一个端口，
    /// 否则访客按旧 `remote_addr` 再也连不上。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn nlink_resume_adoption_reuses_auto_assigned_udp_port() {
        let _auto_port_guard = AUTO_PORT_BIND_LOCK.lock().await;
        let (low, high) = free_auto_port_pair(PortProtocol::Udp);
        let registry = Arc::new(Registry::unlimited());
        let cfg = Arc::new(ServerConfig {
            bind_addr: "127.0.0.1".into(),
            allow_ports: nfrp_common::config::parse_port_ranges(&format!("{low}-{high}"))
                .expect("解析 allowPorts"),
            ..Default::default()
        });
        let client = test_client(&registry, "alice", Limit::unlimited());

        // 低位端口先被 filler 占住；目标代理的自动端口只能落到高位。
        let filler = register_proxy(&cfg, &registry, &client, &proxy("udp", "alice.filler", 0))
            .await
            .expect("filler 注册");
        assert_eq!(filler.remote_addr, format!(":{low}"));
        let m = proxy("udp", "alice.target", 0);
        let first = register_proxy(&cfg, &registry, &client, &m)
            .await
            .expect("目标自动分配注册");
        assert_eq!(first.remote_addr, format!(":{high}"));

        // 释放低位端口，使"重新分配"一定会拿 low（旧实现续传后就会变端口）。
        assert!(close_proxy_by_name(&registry, &client, "alice.filler"));
        assert!(registry.pick(PortProtocol::Udp, low).is_none());

        // NLink 续传：控制连接重绑后客户端仍发 `remotePort = 0` 的同一个 NewProxy。
        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel::<CtrlCmd>();
        client.rebind_control(
            "run-alice-resumed-auto",
            tx,
            "127.0.0.1".parse::<std::net::IpAddr>().unwrap(),
        );
        assert!(client.is_resumed_session());
        let second = timeout(
            Duration::from_secs(5),
            register_proxy(&cfg, &registry, &client, &m),
        )
        .await
        .expect("续传注册超时")
        .expect("续传重建 UDP 监听器应成功");
        assert!(!second.adopted, "UDP 续传仍必须重建监听器");
        assert_eq!(
            second.remote_addr, first.remote_addr,
            "续传必须复用上次自动分配的 UDP 端口（不能因低位端口释放而漂移）"
        );
        assert_eq!(second.remote_addr, format!(":{high}"));
    }

    /// Round 14：SUDP 续传同样重新注册 visitor entry（重建 provider 工作连接
    /// 目标）；已建立的 `sudp_bridge` 仍握旧连接，这是 per-visitor 数据面的
    /// 固有限制（新 visitor 连接会拿到新的 work conn）。
    #[tokio::test]
    async fn nlink_resume_adoption_re_registers_sudp_visitor_entry() {
        let registry = Arc::new(Registry::unlimited());
        let cfg = Arc::new(ServerConfig::default());
        let client = test_client(&registry, "alice", Limit::unlimited());
        let m = NewProxy {
            proxy_name: "alice.sudp".into(),
            proxy_type: "sudp".into(),
            sk: "shared-secret".into(),
            ..Default::default()
        };

        let first = register_proxy(&cfg, &registry, &client, &m)
            .await
            .expect("首次 SUDP 注册");
        assert!(!first.adopted);
        let old_entry = registry
            .visitors
            .get("alice.sudp")
            .expect("SUDP visitor entry 应存在");

        let (tx, _rx) = tokio::sync::mpsc::unbounded_channel::<CtrlCmd>();
        client.rebind_control(
            "run-alice-resumed",
            tx,
            "127.0.0.1".parse::<std::net::IpAddr>().unwrap(),
        );
        assert!(client.is_resumed_session());

        let second = register_proxy(&cfg, &registry, &client, &m)
            .await
            .expect("SUDP 续传重新注册应成功");
        assert!(
            !second.adopted,
            "SUDP 续传应重新注册 visitor entry，而不是直接复用"
        );
        let new_entry = registry
            .visitors
            .get("alice.sudp")
            .expect("重新注册后 SUDP visitor entry 应存在");
        assert!(
            !Arc::ptr_eq(&old_entry, &new_entry),
            "visitor entry 应是本次续传重新创建的新注册代次"
        );
        assert_eq!(client.proxy_count(), 1, "重新注册不能重复记账");
    }

    /// 找一对连续可用的端口 `(low, high)`，供自动分配测试占住低位、目标落高位。
    /// TCP / UDP 分开探测（Windows 上两者的排除区间不同）。
    ///
    /// 范围故意选在 12000-15999：Windows / Linux / macOS 的 OS 临时端口池都在
    /// 32768 以上，其它测试用 `bind(0)` 拿到的端口不会落进来；再配合
    /// `AUTO_PORT_BIND_LOCK` 串行化本模块所有会真实 bind 的自动分配测试，
    /// 避免并行测试抢同一对端口导致随机回退（Round 17 全套测试复现）。
    fn free_auto_port_pair(proto: PortProtocol) -> (u16, u16) {
        fn can_bind(proto: PortProtocol, port: u16) -> bool {
            match proto {
                PortProtocol::Tcp => std::net::TcpListener::bind(("127.0.0.1", port)).is_ok(),
                PortProtocol::Udp => std::net::UdpSocket::bind(("127.0.0.1", port)).is_ok(),
            }
        }
        for base in (12000..16000u16).step_by(2) {
            if can_bind(proto, base) && can_bind(proto, base + 1) {
                return (base, base + 1);
            }
        }
        panic!("在 12000-16000 找不到两个连续可用的 {proto:?} 端口");
    }

    /// Round 16：`remotePort = 0` 的自动分配端口必须跨 `CloseProxy` 保持粘性。
    ///
    /// 场景即健康检查翻转：target 原本因低位被 filler 占住而分到高位；
    /// 健康失败后客户端发 `CloseProxy` 注销 target，随后 filler 也被关掉，
    /// allowPorts 里更小的端口空了出来。健康恢复时客户端重新发
    /// `remotePort = 0` 的同一个 `NewProxy`，服务端必须优先复用记住的高位
    /// 端口（上游 `reservedPorts` 的端口粘性），否则访客按旧 `remote_addr`
    /// 就连不上了。TCP / UDP 都覆盖；端口提示被占 / 超出 allowPorts 时
    /// 仍应回退重新分配（见 `auto_port_allowed`）。
    async fn auto_port_sticky_across_close_proxy(proto: PortProtocol) {
        let _auto_port_guard = AUTO_PORT_BIND_LOCK.lock().await;
        let kind = proto.as_str();
        let (low, high) = free_auto_port_pair(proto);
        let registry = Arc::new(Registry::unlimited());
        let cfg = Arc::new(ServerConfig {
            bind_addr: "127.0.0.1".into(),
            allow_ports: nfrp_common::config::parse_port_ranges(&format!("{low}-{high}"))
                .expect("解析 allowPorts"),
            ..Default::default()
        });
        let client = test_client(&registry, "alice", Limit::unlimited());

        // filler 占住低位；target 自动分配只能落到高位。
        let filler_name = format!("alice.{kind}-filler");
        let filler = register_proxy(&cfg, &registry, &client, &proxy(kind, &filler_name, 0))
            .await
            .expect("filler 注册");
        assert_eq!(
            remote_addr_port(&filler.remote_addr),
            Some(low),
            "{kind}: filler 应分到低位 {low}，实际 {}",
            filler.remote_addr
        );
        let m = proxy(kind, &format!("alice.{kind}-sticky"), 0);
        let first = register_proxy(&cfg, &registry, &client, &m)
            .await
            .expect("目标自动分配注册");
        assert_eq!(
            remote_addr_port(&first.remote_addr),
            Some(high),
            "{kind}: 目标应分到高位 {high}，实际 {}",
            first.remote_addr
        );

        // 健康检查失败：客户端 `CloseProxy` 注销 target；filler 也被关掉，
        // 低位端口重新空闲（旧实现此时重注册必然重新挑中 low）。
        assert!(
            close_proxy_by_name(&registry, &client, &m.proxy_name),
            "{kind}: target 应确实被 CloseProxy 摘掉"
        );
        assert!(close_proxy_by_name(&registry, &client, &filler_name));
        assert!(
            registry.pick(proto, low).is_none(),
            "{kind}: CloseProxy 后低位 {low} 应已释放"
        );

        // 健康恢复：客户端重发 remotePort = 0 的同一个 NewProxy。
        let second = register_proxy(&cfg, &registry, &client, &m)
            .await
            .expect("CloseProxy 后重新注册应成功");
        assert_eq!(
            second.remote_addr, first.remote_addr,
            "{kind}: CloseProxy / 重注册后自动分配端口必须保持 {high}（低位 {low} 已释放）"
        );
        assert_eq!(remote_addr_port(&second.remote_addr), Some(high));
        assert!(
            registry.pick(proto, low).is_none(),
            "{kind}: 低位 {low} 不应被重注册的提示端口占用"
        );
        assert!(
            registry.reserved_ports().contains(&high),
            "{kind}: 高位 {high} 应仍在监听"
        );
        assert!(
            !registry.reserved_ports().contains(&low),
            "{kind}: 不应回落到已释放的低位 {low}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn close_proxy_reuses_auto_assigned_udp_port() {
        auto_port_sticky_across_close_proxy(PortProtocol::Udp).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn close_proxy_reuses_auto_assigned_tcp_port() {
        auto_port_sticky_across_close_proxy(PortProtocol::Tcp).await;
    }

    /// Round 18：长代理名（Round 15/16 `ResumeCommit` v2 测试里已有 ~16 KiB 的名字）
    /// 不能因为粘性表的内存修复被拒绝。自动端口粘性改由字节预算控制；16 KiB
    /// 名称仍应正常注册、`CloseProxy` 后保活，并在重注册时拿回原端口。
    ///
    /// 这也是「不设 255 字节名字上限」的选择的回归保护：官方 frp 同样没有
    /// 255 字节的代理名限制，直接拒绝会破坏既有 ResumeCommit v2 用例。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn auto_port_sticky_for_16kib_proxy_name() {
        let _auto_port_guard = AUTO_PORT_BIND_LOCK.lock().await;
        let (low, high) = free_auto_port_pair(PortProtocol::Tcp);
        let registry = Arc::new(Registry::unlimited());
        let cfg = Arc::new(ServerConfig {
            bind_addr: "127.0.0.1".into(),
            allow_ports: nfrp_common::config::parse_port_ranges(&format!("{low}-{high}"))
                .expect("解析 allowPorts"),
            ..Default::default()
        });
        let client = test_client(&registry, "alice", Limit::unlimited());
        // filler 占住低位，target（16 KiB 名称）自动分到高位。
        let filler = register_proxy(&cfg, &registry, &client, &proxy("tcp", "alice.filler", 0))
            .await
            .expect("filler 注册");
        assert_eq!(remote_addr_port(&filler.remote_addr), Some(low));
        let name = format!("alice.long-{}", "x".repeat(16 * 1024));
        assert!(name.len() > 255, "前提：名称超过 255 字节");
        let m = proxy("tcp", &name, 0);
        let first = register_proxy(&cfg, &registry, &client, &m)
            .await
            .expect("16 KiB 代理名应仍可注册（不能因粘性表内存修复被拒绝）");
        assert_eq!(
            remote_addr_port(&first.remote_addr),
            Some(high),
            "长名 target 应分到高位 {high}"
        );

        assert!(close_proxy_by_name(&registry, &client, &name));
        assert!(close_proxy_by_name(&registry, &client, "alice.filler"));
        assert_eq!(
            registry.last_auto_assigned_port("alice", &name, PortProtocol::Tcp),
            Some(high),
            "16 KiB 名称的粘性提示应保留"
        );
        let bytes = registry.auto_port_reservation_bytes();
        assert!(
            bytes >= name.len(),
            "长名提示应真的被保留（当前 {bytes} 字节）"
        );
        assert!(
            bytes <= AUTO_PORT_RESERVATION_MAX_BYTES,
            "长名提示不能突破字节预算：{bytes} > {AUTO_PORT_RESERVATION_MAX_BYTES}"
        );

        let second = register_proxy(&cfg, &registry, &client, &m)
            .await
            .expect("长名 CloseProxy 后重注册应成功");
        assert_eq!(
            second.remote_addr, first.remote_addr,
            "16 KiB 名称的自动端口粘性仍须生效（应回到高位 {high}）"
        );
        assert_eq!(remote_addr_port(&second.remote_addr), Some(high));
    }

    /// 自动分配提示只是“提示”：必须按当前的 allowPorts / 角色范围校验，
    /// 不能拿旧范围分到的端口绕过收窄后的白名单；不限时与自动分配同口径
    /// （从 1024 起）。
    #[test]
    fn auto_port_hint_must_stay_within_current_allowed_ports() {
        let ranges = nfrp_common::config::parse_port_ranges("40000-40010").unwrap();
        assert!(auto_port_allowed(40000, Some(&ranges)));
        assert!(auto_port_allowed(40010, Some(&ranges)));
        assert!(!auto_port_allowed(40011, Some(&ranges)));
        assert!(!auto_port_allowed(39999, Some(&ranges)));
        assert!(
            !auto_port_allowed(40005, Some(&[])),
            "空交集（一个端口都不许）时任何提示都不能放行"
        );
        assert!(auto_port_allowed(1024, None));
        assert!(!auto_port_allowed(1023, None));
        assert!(
            auto_port_allowed(
                80,
                Some(&nfrp_common::config::parse_port_ranges("80").unwrap())
            ),
            "显式 allowPorts 含低位端口时应允许"
        );
    }

    /// 提示端口在重注册窗口被别人占用时，必须像续传复用一样回退重新分配，
    /// 不能让一次健康恢复注册因为“记住的端口不巧被占了”而失败。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn auto_port_hint_falls_back_when_occupied() {
        let _auto_port_guard = AUTO_PORT_BIND_LOCK.lock().await;
        let (low, high) = free_auto_port_pair(PortProtocol::Tcp);
        let registry = Arc::new(Registry::unlimited());
        let cfg = Arc::new(ServerConfig {
            bind_addr: "127.0.0.1".into(),
            allow_ports: nfrp_common::config::parse_port_ranges(&format!("{low}-{high}"))
                .expect("解析 allowPorts"),
            ..Default::default()
        });
        let client = test_client(&registry, "alice", Limit::unlimited());
        let m = proxy("tcp", "alice.hinted", 0);
        let first = register_proxy(&cfg, &registry, &client, &m)
            .await
            .expect("首次自动分配");
        assert_eq!(remote_addr_port(&first.remote_addr), Some(low));

        // CloseProxy 后，另一个代理（显式端口）占住了记忆中的 low。
        assert!(close_proxy_by_name(&registry, &client, &m.proxy_name));
        let other = register_proxy(&cfg, &registry, &client, &proxy("tcp", "alice.other", low))
            .await
            .expect("另一个代理应能显式占用 low");
        assert_eq!(remote_addr_port(&other.remote_addr), Some(low));

        let second = register_proxy(&cfg, &registry, &client, &m)
            .await
            .expect("提示端口被占时应回退重新分配，而不是注册失败");
        assert_eq!(
            remote_addr_port(&second.remote_addr),
            Some(high),
            "提示 low 被占后应回退到唯一空闲的 high，且不能抢占 other"
        );
        assert!(
            registry.pick(PortProtocol::Tcp, low).is_some(),
            "low 仍归 other"
        );
    }

    /// Round 17：自动分配端口粘性属于 `Registry`（`user + 线上代理名 + 协议`），
    /// 不是 `ClientState` 会话内的临时记忆。普通（非 NLink 续传）重连 —— 旧会话
    /// 已回收、新 `ClientState` / 新 `run_id` —— 仍应优先拿回上次端口，即便期间
    /// 更小的 allowPorts 端口已经释放。
    async fn auto_port_sticky_across_non_resume_reconnect(proto: PortProtocol) {
        let _auto_port_guard = AUTO_PORT_BIND_LOCK.lock().await;
        let kind = proto.as_str();
        let (low, high) = free_auto_port_pair(proto);
        let registry = Arc::new(Registry::unlimited());
        let cfg = Arc::new(ServerConfig {
            bind_addr: "127.0.0.1".into(),
            allow_ports: nfrp_common::config::parse_port_ranges(&format!("{low}-{high}"))
                .expect("解析 allowPorts"),
            ..Default::default()
        });

        // 旧会话：filler 占住低位，target 自动分到高位。
        let old = test_client_with_run(&registry, "alice", "run-alice-old", Limit::unlimited());
        registry.insert(old.clone()).expect("登记旧会话");
        let filler_name = format!("alice.{kind}-filler");
        register_proxy(&cfg, &registry, &old, &proxy(kind, &filler_name, 0))
            .await
            .expect("filler 注册");
        let m = proxy(kind, &format!("alice.{kind}-target"), 0);
        let first = register_proxy(&cfg, &registry, &old, &m)
            .await
            .expect("目标自动分配注册");
        assert_eq!(
            remote_addr_port(&first.remote_addr),
            Some(high),
            "{kind}: target 应分到高位 {high}，实际 {}",
            first.remote_addr
        );

        // 非续传断线：旧会话最终回收，监听器 / 端口全释放，低位也空出来。
        registry.remove(&old.run_id()).expect("移除旧会话");
        assert!(old.is_stopped());
        assert!(
            registry.pick(proto, low).is_none(),
            "{kind}: 旧会话回收后低位 {low} 应已释放"
        );
        assert!(
            registry.pick(proto, high).is_none(),
            "{kind}: 旧会话回收后高位 {high} 应已释放"
        );

        // 普通新登录：新 run_id + 新 ClientState，不是 NLink 续传。
        let new = test_client_with_run(&registry, "alice", "run-alice-new", Limit::unlimited());
        registry.insert(new.clone()).expect("登记新会话");
        assert!(!new.is_resumed_session());
        let second = register_proxy(&cfg, &registry, &new, &m)
            .await
            .expect("非续传重连后注册应成功");
        assert_eq!(
            second.remote_addr, first.remote_addr,
            "{kind}: 非续传重连必须复用旧自动端口 {high}，不能因低位 {low} 已释放而漂移"
        );
        assert_eq!(remote_addr_port(&second.remote_addr), Some(high));
        assert_eq!(
            registry.backend_count(proto, high),
            1,
            "{kind}: 复用后高位端口只能有一个后端，不能与旧会话残留双占"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn auto_port_sticky_across_non_resume_reconnect_tcp() {
        auto_port_sticky_across_non_resume_reconnect(PortProtocol::Tcp).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn auto_port_sticky_across_non_resume_reconnect_udp() {
        auto_port_sticky_across_non_resume_reconnect(PortProtocol::Udp).await;
    }

    /// Round 17：同 `run_id` 的新控制连接替换旧会话（非 NLink 续传）时，
    /// 旧 `ClientState` 被 cleanup，但自动端口提示仍留在 `Registry` 并保活；
    /// 新会话重新发 `remotePort = 0` 的同一 `NewProxy` 应拿回原端口。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn auto_port_sticky_across_same_run_id_replacement() {
        let _auto_port_guard = AUTO_PORT_BIND_LOCK.lock().await;
        let (low, high) = free_auto_port_pair(PortProtocol::Tcp);
        let registry = Arc::new(Registry::unlimited());
        let cfg = Arc::new(ServerConfig {
            bind_addr: "127.0.0.1".into(),
            allow_ports: nfrp_common::config::parse_port_ranges(&format!("{low}-{high}"))
                .expect("解析 allowPorts"),
            ..Default::default()
        });
        let old = test_client(&registry, "alice", Limit::unlimited());
        registry.insert(old.clone()).expect("登记旧会话");
        register_proxy(&cfg, &registry, &old, &proxy("tcp", "alice.filler", 0))
            .await
            .expect("filler 注册");
        let m = proxy("tcp", "alice.target", 0);
        let first = register_proxy(&cfg, &registry, &old, &m)
            .await
            .expect("目标自动分配注册");
        assert_eq!(remote_addr_port(&first.remote_addr), Some(high));

        // 关掉 filler 让低位空闲；随后同 run_id 的新连接替换旧会话。
        assert!(close_proxy_by_name(&registry, &old, "alice.filler"));
        let new = test_client(&registry, "alice", Limit::unlimited());
        assert_eq!(new.run_id(), old.run_id(), "应模拟同 run_id 替换");
        registry.insert(new.clone()).expect("同 run_id 替换");
        assert!(
            old.is_stopped() && old.is_replaced(),
            "旧会话应被替换并停止"
        );
        assert!(
            registry.pick(PortProtocol::Tcp, high).is_none(),
            "旧会话的监听器 / 端口应随替换回收"
        );
        assert!(!new.is_resumed_session(), "同 run_id 替换不是 NLink 续传");

        let second = register_proxy(&cfg, &registry, &new, &m)
            .await
            .expect("同 run_id 替换后注册应成功");
        assert_eq!(
            second.remote_addr, first.remote_addr,
            "同 run_id 替换后仍应复用旧自动端口 {high}"
        );
        assert_eq!(remote_addr_port(&second.remote_addr), Some(high));
        assert_eq!(
            registry.backend_count(PortProtocol::Tcp, high),
            1,
            "替换后高位端口只能有新会话这一个后端"
        );
        assert_eq!(
            registry
                .pick(PortProtocol::Tcp, high)
                .expect("应能选中新会话后端")
                .client
                .run_id(),
            new.run_id()
        );
    }

    /// Round 17：粘性提示只是提示。若提示端口在重连前被**另一个客户端的
    /// 活跃代理**占住，重连的自动分配必须回退新端口，不能抢占、也不能双占；
    /// 原占用者继续持有该端口。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn auto_port_hint_falls_back_when_occupied_by_another_client() {
        let _auto_port_guard = AUTO_PORT_BIND_LOCK.lock().await;
        let (low, high) = free_auto_port_pair(PortProtocol::Tcp);
        let registry = Arc::new(Registry::unlimited());
        let cfg = Arc::new(ServerConfig {
            bind_addr: "127.0.0.1".into(),
            allow_ports: nfrp_common::config::parse_port_ranges(&format!("{low}-{high}"))
                .expect("解析 allowPorts"),
            ..Default::default()
        });
        let old = test_client_with_run(&registry, "alice", "run-alice-old", Limit::unlimited());
        registry.insert(old.clone()).expect("登记旧会话");
        let m = proxy("tcp", "alice.target", 0);
        let first = register_proxy(&cfg, &registry, &old, &m)
            .await
            .expect("目标应分到低位");
        assert_eq!(remote_addr_port(&first.remote_addr), Some(low));
        // 客户端 CloseProxy：提示 low 保留，端口释放。
        assert!(close_proxy_by_name(&registry, &old, &m.proxy_name));
        // 旧会话随后退出（非续传），提示仍应保留。
        registry.remove(&old.run_id()).expect("移除旧会话");
        assert!(old.is_stopped());

        // 另一个客户端（同 user）的活跃代理显式占住提示端口 low。
        let other = test_client_with_run(&registry, "alice", "run-alice-other", Limit::unlimited());
        registry.insert(other.clone()).expect("登记另一客户端");
        let occupied = register_proxy(&cfg, &registry, &other, &proxy("tcp", "alice.other", low))
            .await
            .expect("其他代理应能显式占用 low");
        assert_eq!(remote_addr_port(&occupied.remote_addr), Some(low));

        // 旧客户端普通重连，再次发 remotePort = 0 的同一个 NewProxy。
        let new = test_client_with_run(&registry, "alice", "run-alice-new", Limit::unlimited());
        registry.insert(new.clone()).expect("登记重连会话");
        assert!(!new.is_resumed_session());
        let second = register_proxy(&cfg, &registry, &new, &m)
            .await
            .expect("提示被占时应回退新的自动端口而不是抢占失败");
        assert_eq!(
            remote_addr_port(&second.remote_addr),
            Some(high),
            "提示 low 被占后应回退到唯一空闲的 high"
        );
        assert_eq!(
            registry
                .pick(PortProtocol::Tcp, low)
                .expect("low 仍应由 other 持有")
                .client
                .run_id(),
            other.run_id(),
            "原占用者不能因目标重连而丢失端口"
        );
        assert_eq!(registry.backend_count(PortProtocol::Tcp, low), 1);
        assert_eq!(registry.backend_count(PortProtocol::Tcp, high), 1);
        assert_eq!(
            registry
                .pick(PortProtocol::Tcp, high)
                .expect("high 应归重连后的 target")
                .client
                .run_id(),
            new.run_id()
        );
    }

    /// Round 21 验证低危：`remotePort = 0` 的 UDP 自动端口提示命中**同组兄弟**
    /// 的端口时，`reserve_port` 返回 `Joined`。UDP 不共享监听器（无 group 负
    /// 载均衡），旧实现直接在这里报错；自动分配路径应把提示当作已被占用，
    /// 回退到新的自动端口并成功注册。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn auto_port_udp_hint_falls_back_when_same_group_sibling_occupies_it() {
        let _auto_port_guard = AUTO_PORT_BIND_LOCK.lock().await;
        let (low, high) = free_auto_port_pair(PortProtocol::Udp);
        let registry = Arc::new(Registry::unlimited());
        let cfg = Arc::new(ServerConfig {
            bind_addr: "127.0.0.1".into(),
            allow_ports: nfrp_common::config::parse_port_ranges(&format!("{low}-{high}"))
                .expect("解析 allowPorts"),
            ..Default::default()
        });
        let client = test_client(&registry, "alice", Limit::unlimited());
        let grouped = |name: &str| NewProxy {
            proxy_name: name.into(),
            proxy_type: "udp".into(),
            remote_port: 0,
            group: "grp".into(),
            group_key: "k".into(),
            ..Default::default()
        };
        let ga = grouped("alice.ga");
        let gb = grouped("alice.gb");

        // ga 首次自动分配拿到低位，随后 CloseProxy：端口释放，粘性提示保留。
        let first = register_proxy(&cfg, &registry, &client, &ga)
            .await
            .expect("ga 首次自动分配");
        assert_eq!(remote_addr_port(&first.remote_addr), Some(low));
        let (closed, teardown) =
            close_proxy_by_name_with_teardown(&registry, &client, &ga.proxy_name);
        assert!(closed, "ga 应被 CloseProxy 摘掉");
        if let Some(handle) = teardown {
            let _ = handle.await;
        }
        assert_eq!(
            registry.last_auto_assigned_port("alice", &ga.proxy_name, PortProtocol::Udp),
            Some(low),
            "CloseProxy 后 ga 的自动端口提示应保留"
        );

        // 同组兄弟 gb 自动分配到刚释放的低位（成为该端口唯一的 Fresh 成员）。
        let sibling = register_proxy(&cfg, &registry, &client, &gb)
            .await
            .expect("gb 自动分配");
        assert_eq!(remote_addr_port(&sibling.remote_addr), Some(low));
        assert_eq!(registry.backend_count(PortProtocol::Udp, low), 1);

        // ga 重注册仍发 remotePort = 0：粘性提示 low 指向同组兄弟 gb 的端口，
        // reserve_port 会返回 Joined（UDP 不能共享 gb 的监听器）。旧实现直接
        // 返回 Joined 错误；这里必须把 low 视为被占并回退到空闲的 high。
        let second = register_proxy(&cfg, &registry, &client, &ga)
            .await
            .expect("自动端口提示命中同组兄弟时应回退重新分配，而不是报 Joined 错误");
        assert_eq!(
            remote_addr_port(&second.remote_addr),
            Some(high),
            "应回退到唯一空闲的 high；实际 {}",
            second.remote_addr
        );
        assert_eq!(second.remote_addr, format!(":{high}"));
        assert_eq!(
            registry.backend_count(PortProtocol::Udp, low),
            1,
            "gb 必须仍独占 low（ga 回退后不能留在同组端口组里）"
        );
        assert_eq!(
            registry.backend_count(PortProtocol::Udp, high),
            1,
            "ga 应在 high 上建立新的 UDP 监听器"
        );
        assert_eq!(
            registry
                .pick(PortProtocol::Udp, low)
                .expect("low 应仍归 gb")
                .proxy_name,
            gb.proxy_name,
            "low 的后端应仍是同组兄弟 gb"
        );
        assert_eq!(
            registry
                .pick(PortProtocol::Udp, high)
                .expect("high 应归 ga")
                .proxy_name,
            ga.proxy_name,
            "high 的后端应是回退后的 ga"
        );
        assert_eq!(
            registry.last_auto_assigned_port("alice", &ga.proxy_name, PortProtocol::Udp),
            Some(high),
            "回退成功后粘性提示应更新为 high"
        );
        assert_eq!(client.proxy_count(), 2, "gb 与 ga 两条代理都应登记");

        let mut teardown = registry.release_ports_of_teardown(&client);
        for handle in teardown.drain(..) {
            let _ = handle.await;
        }
        assert!(
            registry.reserved_ports().is_empty(),
            "收尾后不应残留端口占位：{:?}",
            registry.reserved_ports()
        );
    }

    // ---- Round 21：TCP group 监听器未就绪时 Joined 不能直接报成功 ----

    fn group_tcp_proxy(name: &str, port: u16) -> NewProxy {
        NewProxy {
            proxy_name: name.into(),
            proxy_type: "tcp".into(),
            remote_port: port,
            group: "grp".into(),
            group_key: "k".into(),
            ..Default::default()
        }
    }

    async fn wait_tcp_group_members(registry: &Registry, port: u16, want: usize) {
        timeout(Duration::from_secs(3), async {
            while registry.backend_count(PortProtocol::Tcp, port) != want {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("等待端口 {port} 的组成员数达到 {want} 超时"));
    }

    /// Round 21：`Fresh` 的 bind 失败后，`Joined` 成员不能留下一个
    /// `handle == None` 的端口组却已向客户端回了“注册成功”。
    ///
    /// 外部占位者让 `ga`（Fresh）的 OS bind 在 20 × 25ms 重试后失败；`gb`
    /// 在重试窗口内以 Joined 加入。旧实现在加入成员表时就立刻成功，`ga`
    /// 失败只摘掉自己 ⇒ 端口仍被 `gb` 占着，但没有任何监听器，外部占位
    /// 释放后连接被拒。修复后 `gb` 发现监听器未就绪会自己尝试 bind，
    /// 失败则回滚并返回错误。成功返回前端口组一定有监听器。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn tcp_group_joined_member_does_not_succeed_when_fresh_bind_fails() {
        let _auto_port_guard = AUTO_PORT_BIND_LOCK.lock().await;
        let (port, _) = free_auto_port_pair(PortProtocol::Tcp);
        let holder = std::net::TcpListener::bind(("127.0.0.1", port)).expect("外部占位目标端口");
        let cfg = bound_config(&port.to_string());
        let registry = Arc::new(Registry::unlimited());
        let a = test_client_with_run(&registry, "alice", "run-group-bind-a", Limit::unlimited());
        let b = test_client_with_run(&registry, "alice", "run-group-bind-b", Limit::unlimited());

        let task_a = tokio::spawn({
            let (cfg, registry, a) = (cfg.clone(), registry.clone(), a.clone());
            async move { register_proxy(&cfg, &registry, &a, &group_tcp_proxy("ga", port)).await }
        });
        wait_tcp_group_members(&registry, port, 1).await;
        let task_b = tokio::spawn({
            let (cfg, registry, b) = (cfg.clone(), registry.clone(), b.clone());
            async move { register_proxy(&cfg, &registry, &b, &group_tcp_proxy("gb", port)).await }
        });
        wait_tcp_group_members(&registry, port, 2).await;

        let ra = timeout(Duration::from_secs(3), task_a)
            .await
            .expect("ga 注册不得挂起")
            .expect("ga task");
        let rb = timeout(Duration::from_secs(3), task_b)
            .await
            .expect("gb 注册不得挂起")
            .expect("gb task");

        let ea = ra.expect_err("外部占位未释放，ga 的 Fresh bind 应失败");
        let eb = rb.expect_err(
            "监听器未就绪时 Joined 不能直接报成功（旧实现会 Ok，留下 handle=None 的空组）",
        );
        assert!(
            ea.to_string().contains("监听"),
            "ga 错误应说明监听失败：{ea}"
        );
        assert!(
            eb.to_string().contains("监听"),
            "gb 错误应说明监听失败：{eb}"
        );
        assert!(
            registry.reserved_ports().is_empty(),
            "两个成员都失败后端口组必须回滚：{:?}",
            registry.reserved_ports()
        );
        assert_eq!(registry.backend_count(PortProtocol::Tcp, port), 0);
        assert_eq!(a.proxy_count(), 0, "ga 失败后不得留下代理记录");
        assert_eq!(b.proxy_count(), 0, "gb 失败后不得留下代理记录");

        // 外部占位释放后端口应可重新绑定：没有遗留“空占位”或孤儿监听器。
        drop(holder);
        let probe = TcpListener::bind(("127.0.0.1", port))
            .await
            .expect("回滚后端口应可重新绑定");
        drop(probe);
    }

    /// Round 21：`Fresh` 还在 bind 重试窗口、`Joined` 已加入时释放外部占位，
    /// 组必须由其中一个成员补上监听器（官方 `TCPGroup.Listen` 同样在
    /// `len(tg.lns) == 0` 时由当前成员 bind），而不是 `Fresh` 失败后剩下
    /// 一个无人监听的 `Joined` 端口组。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn tcp_group_join_promotes_a_listener_when_fresh_bind_stalls_then_frees() {
        let _auto_port_guard = AUTO_PORT_BIND_LOCK.lock().await;
        let (port, _) = free_auto_port_pair(PortProtocol::Tcp);
        let holder = std::net::TcpListener::bind(("127.0.0.1", port)).expect("外部占位目标端口");
        let cfg = bound_config(&port.to_string());
        let registry = Arc::new(Registry::unlimited());
        let a = test_client_with_run(
            &registry,
            "alice",
            "run-group-promote-a",
            Limit::unlimited(),
        );
        let b = test_client_with_run(
            &registry,
            "alice",
            "run-group-promote-b",
            Limit::unlimited(),
        );

        let task_a = tokio::spawn({
            let (cfg, registry, a) = (cfg.clone(), registry.clone(), a.clone());
            async move { register_proxy(&cfg, &registry, &a, &group_tcp_proxy("ga", port)).await }
        });
        wait_tcp_group_members(&registry, port, 1).await;
        let task_b = tokio::spawn({
            let (cfg, registry, b) = (cfg.clone(), registry.clone(), b.clone());
            async move { register_proxy(&cfg, &registry, &b, &group_tcp_proxy("gb", port)).await }
        });
        wait_tcp_group_members(&registry, port, 2).await;

        // 此时 ga 还在 500ms bind 重试窗口里，gb 已加入但 handle 仍为 None；
        // 释放外部占位，让其中某个成员补绑成功。
        drop(holder);

        let ra = timeout(Duration::from_secs(3), task_a)
            .await
            .expect("ga 注册不得挂起")
            .expect("ga task");
        let rb = timeout(Duration::from_secs(3), task_b)
            .await
            .expect("gb 注册不得挂起")
            .expect("gb task");
        let oa = ra.expect("Fresh 成员或 Joined 成员应补绑成功，而不是双双失败");
        let ob = rb.expect("后到的成员应复用刚挂上的监听器，而不是报 AddrInUse");
        assert_eq!(oa.remote_addr, format!(":{port}"));
        assert_eq!(ob.remote_addr, format!(":{port}"));
        assert!(a.has_proxy("ga") && b.has_proxy("gb"));
        assert_eq!(registry.backend_count(PortProtocol::Tcp, port), 2);
        assert!(
            registry.has_listener(PortProtocol::Tcp, port, &a, "ga"),
            "ga 成功返回前端口组必须已有监听器"
        );
        assert!(
            registry.has_listener(PortProtocol::Tcp, port, &b, "gb"),
            "gb 成功返回前端口组必须已有监听器"
        );

        // 端到端确认监听器真的在 accept：旧实现中 gb 提前报成功、ga 失败
        // 后组里 handle 仍是 None，这里 connect 会 refused。
        let stream = timeout(
            Duration::from_secs(2),
            tokio::net::TcpStream::connect(("127.0.0.1", port)),
        )
        .await
        .expect("连接监听端口超时")
        .expect("成功返回的代理端口必须真的可连接");
        drop(stream);

        // 收尾：释放两个成员并等监听任务退出，避免给后续测试留下占位。
        let mut teardown = registry.release_ports_of_teardown(&a);
        teardown.extend(registry.release_ports_of_teardown(&b));
        for handle in teardown {
            let _ = handle.await;
        }
        assert!(registry.reserved_ports().is_empty());
    }

    // ---- Round 22 finding 1：TCP group + remotePort = 0 共享自动分配端口 ----

    fn auto_group_tcp_proxy(name: &str, key: &str) -> NewProxy {
        NewProxy {
            proxy_name: name.into(),
            proxy_type: "tcp".into(),
            remote_port: 0,
            group: "grp".into(),
            group_key: key.into(),
            ..Default::default()
        }
    }

    async fn release_group_test_clients(registry: &Registry, clients: &[&Arc<ClientState>]) {
        let mut teardown = Vec::new();
        for client in clients {
            teardown.extend(registry.release_ports_of_teardown(client));
        }
        for handle in teardown {
            let _ = handle.await;
        }
        assert!(
            registry.reserved_ports().is_empty(),
            "收尾后不应残留端口占位：{:?}",
            registry.reserved_ports()
        );
    }

    /// Round 22 finding 1：窄 `allowPorts`（只允许一个端口）下，两个
    /// `remotePort = 0` 的同组 TCP 成员必须都注册成功并落在同一个端口上。
    ///
    /// 旧实现：首成员占用唯一允许端口 P；第二成员仍从 `pick_free_allowed_port`
    /// 选端口，P 已被占 ⇒ 直接 `no available port`（官方会复用 P）。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn auto_port_tcp_group_shares_the_only_allowed_port() {
        let _auto_port_guard = AUTO_PORT_BIND_LOCK.lock().await;
        let (port, _) = free_auto_port_pair(PortProtocol::Tcp);
        let cfg = bound_config(&port.to_string());
        let registry = Arc::new(Registry::unlimited());
        let a = test_client_with_run(&registry, "alice", "run-group-auto-a", Limit::unlimited());
        let b = test_client_with_run(&registry, "alice", "run-group-auto-b", Limit::unlimited());

        let first = register_proxy(&cfg, &registry, &a, &auto_group_tcp_proxy("ga", "k"))
            .await
            .expect("首成员应自动分配到唯一允许端口");
        assert_eq!(first.remote_addr, format!(":{port}"));
        assert_eq!(registry.backend_count(PortProtocol::Tcp, port), 1);
        assert_eq!(registry.reserved_ports(), vec![port]);

        let second = register_proxy(&cfg, &registry, &b, &auto_group_tcp_proxy("gb", "k"))
            .await
            .expect("同组第二成员必须复用唯一允许端口，而不是报 no available port");
        assert_eq!(
            second.remote_addr,
            format!(":{port}"),
            "同组第二成员应复用首成员的端口"
        );
        assert_eq!(
            registry.reserved_ports(),
            vec![port],
            "同组只能占用一个端口（不能偷偷另分端口）"
        );
        assert_eq!(
            registry.backend_count(PortProtocol::Tcp, port),
            2,
            "两个成员必须进入同一个端口组的后端表"
        );
        assert!(a.has_proxy("ga") && b.has_proxy("gb"));
        assert!(registry.has_listener(PortProtocol::Tcp, port, &a, "ga"));
        assert!(registry.has_listener(PortProtocol::Tcp, port, &b, "gb"));

        // 轮询取两次应覆盖两个成员：同组共享而不是各自另开端口组。
        let mut names: Vec<String> = (0..2)
            .map(|_| {
                registry
                    .pick(PortProtocol::Tcp, port)
                    .expect("端口组应有两个后端")
                    .proxy_name
            })
            .collect();
        names.sort();
        assert_eq!(names, vec!["ga".to_string(), "gb".to_string()]);

        release_group_test_clients(&registry, &[&a, &b]).await;
    }

    /// Round 22 finding 1（未配置 `allowPorts`）：两个 `remotePort = 0` 的
    /// 同组成员必须拿到同一个自动分配端口。
    ///
    /// 旧实现会分别自动分到相邻的两个端口（例如 1024、1025），于是同一组
    /// 的流量被拆到两个监听器上，一个端口只能到达一个后端（官方两个成员
    /// 共享同一个 `realPort`）。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn auto_port_tcp_group_without_allow_ports_shares_one_port() {
        let _auto_port_guard = AUTO_PORT_BIND_LOCK.lock().await;
        let cfg = Arc::new(ServerConfig {
            bind_addr: "127.0.0.1".into(),
            ..Default::default()
        });
        assert!(
            cfg.allow_ports.is_empty(),
            "前提：未配置 allowPorts（空 = 不限制）"
        );
        let registry = Arc::new(Registry::unlimited());
        let a = test_client_with_run(
            &registry,
            "alice",
            "run-group-noallow-a",
            Limit::unlimited(),
        );
        let b = test_client_with_run(
            &registry,
            "alice",
            "run-group-noallow-b",
            Limit::unlimited(),
        );

        let first = register_proxy(&cfg, &registry, &a, &auto_group_tcp_proxy("ga", "k"))
            .await
            .expect("首成员应自动分配到空闲端口");
        let port = remote_addr_port(&first.remote_addr).expect("首成员 remote_addr 应带端口");
        assert_eq!(first.remote_addr, format!(":{port}"));

        let second = register_proxy(&cfg, &registry, &b, &auto_group_tcp_proxy("gb", "k"))
            .await
            .expect("第二成员应复用同组端口");
        assert_eq!(
            remote_addr_port(&second.remote_addr),
            Some(port),
            "未配置 allowPorts 时两个同组成员也必须共用同一端口：first={} second={}",
            first.remote_addr,
            second.remote_addr
        );
        assert_eq!(registry.reserved_ports(), vec![port]);
        assert_eq!(registry.backend_count(PortProtocol::Tcp, port), 2);

        release_group_test_clients(&registry, &[&a, &b]).await;
    }

    /// Round 22 finding 1：同组但 `group_key` 不匹配的自动端口成员必须被拒，
    /// 且不能悄悄再分配一个端口另起同名组（旧实现会 success，把同一组拆成
    /// 两个端口，group_key 校验实际上被绕过）。
    ///
    /// 这里用未配置 `allowPorts` 的配置 + 给首成员一个自动端口提示来固定
    /// 端口：旧实现下第二成员会分到 1024 并成功（若 P != 1024），修复后应
    /// 返回与显式端口冲突相同的 `reserve_port` 文案。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn auto_port_tcp_group_wrong_key_is_rejected_without_new_port() {
        let _auto_port_guard = AUTO_PORT_BIND_LOCK.lock().await;
        let (port, _) = free_auto_port_pair(PortProtocol::Tcp);
        let cfg = Arc::new(ServerConfig {
            bind_addr: "127.0.0.1".into(),
            ..Default::default()
        });
        assert!(cfg.allow_ports.is_empty());
        let registry = Arc::new(Registry::unlimited());
        // 让首成员的自动端口落到确定的空闲端口 P（等价于它上次自动分配过 P）。
        registry.remember_auto_assigned_port("alice", "ga", PortProtocol::Tcp, port);
        let a = test_client_with_run(&registry, "alice", "run-group-key-a", Limit::unlimited());
        let b = test_client_with_run(&registry, "alice", "run-group-key-b", Limit::unlimited());
        let c = test_client_with_run(&registry, "alice", "run-group-key-c", Limit::unlimited());

        let first = register_proxy(&cfg, &registry, &a, &auto_group_tcp_proxy("ga", "k"))
            .await
            .expect("首成员应自动分配到提示端口");
        assert_eq!(first.remote_addr, format!(":{port}"));

        let err = register_proxy(
            &cfg,
            &registry,
            &b,
            &auto_group_tcp_proxy("gb", "wrong-key"),
        )
        .await
        .expect_err("同组 group_key 不一致的自动端口成员必须被拒");
        assert!(
            err.to_string().contains("已被占用"),
            "应保留端口冲突 / group_key 校验错误，实际：{err}"
        );
        assert!(
            err.to_string().contains(&port.to_string()),
            "错误应指出冲突的是哪个端口，实际：{err}"
        );
        assert_eq!(registry.backend_count(PortProtocol::Tcp, port), 1);
        assert_eq!(
            registry.reserved_ports(),
            vec![port],
            "错 key 不能另分新端口（否则同名组被拆成两个端口）"
        );
        assert_eq!(b.proxy_count(), 0, "被拒成员不得留下代理记录");
        assert_eq!(
            registry.last_auto_assigned_port("alice", "gb", PortProtocol::Tcp),
            None,
            "被拒的自动端口注册不应记下粘性提示"
        );

        // 错误 key 的尝试不能污染组：正确 key 的成员仍加入原端口。
        let third = register_proxy(&cfg, &registry, &c, &auto_group_tcp_proxy("gc", "k"))
            .await
            .expect("正确 key 的成员应能加入原组");
        assert_eq!(third.remote_addr, format!(":{port}"));
        assert_eq!(registry.backend_count(PortProtocol::Tcp, port), 2);

        release_group_test_clients(&registry, &[&a, &b, &c]).await;
    }

    /// Round 22 finding 1（当前限制校验）：已有组端口若已不在当前允许的
    /// `allowPorts` 范围内，不能被"复用"绕过限制；应回退正常自动分配。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn auto_port_tcp_group_port_outside_current_allow_ports_falls_back_to_auto() {
        let _auto_port_guard = AUTO_PORT_BIND_LOCK.lock().await;
        let (low, high) = free_auto_port_pair(PortProtocol::Tcp);
        let registry = Arc::new(Registry::unlimited());
        let a = test_client_with_run(&registry, "alice", "run-group-range-a", Limit::unlimited());
        let b = test_client_with_run(&registry, "alice", "run-group-range-b", Limit::unlimited());

        // 旧配置允许 low-high：首成员用显式 low 建组。
        let wide = bound_config(&format!("{low}-{high}"));
        let first = register_proxy(&wide, &registry, &a, &group_tcp_proxy("ga", low))
            .await
            .expect("首成员用显式 low 建组");
        assert_eq!(first.remote_addr, format!(":{low}"));
        assert_eq!(registry.backend_count(PortProtocol::Tcp, low), 1);

        // 配置热重载收窄到只允许 high：同组自动端口成员不能沿用范围外 low。
        let narrow = bound_config(&high.to_string());
        let second = register_proxy(&narrow, &registry, &b, &auto_group_tcp_proxy("gb", "k"))
            .await
            .expect("旧组端口不在当前允许范围时应回退正常自动分配");
        assert_eq!(
            second.remote_addr,
            format!(":{high}"),
            "不应复用 allowPorts 范围外的旧组端口 low={low}"
        );
        assert_eq!(registry.backend_count(PortProtocol::Tcp, low), 1);
        assert_eq!(registry.backend_count(PortProtocol::Tcp, high), 1);
        assert_eq!(registry.reserved_ports(), vec![low, high]);

        release_group_test_clients(&registry, &[&a, &b]).await;
    }

    /// Round 22 finding 1（并发首成员）：两个都携带 `remotePort = 0` 的首成员
    /// 同时注册同一 group 时，也必须在同一个端口上成组。
    ///
    /// 若"反查同组"与"另选自动端口"分两次加锁：两个首成员都可能先查到
    /// "还没有组"，随后一个占用 1024、另一个选到 1025，同一组就被拆成两个
    /// 端口。`claim_auto_tcp_group_port` 把反查 + 选端口 + 占用放进同一把
    /// 端口锁：后到者要么看到组并 `Joined`，要么也在同一候选端口上由
    /// `reserve_port_locked` 判成 `Joined`。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_first_auto_port_tcp_group_members_share_one_port() {
        let _auto_port_guard = AUTO_PORT_BIND_LOCK.lock().await;
        let cfg = Arc::new(ServerConfig {
            bind_addr: "127.0.0.1".into(),
            ..Default::default()
        });
        for round in 0..8 {
            let registry = Arc::new(Registry::unlimited());
            let a = test_client_with_run(
                &registry,
                "alice",
                &format!("run-group-race-a-{round}"),
                Limit::unlimited(),
            );
            let b = test_client_with_run(
                &registry,
                "alice",
                &format!("run-group-race-b-{round}"),
                Limit::unlimited(),
            );
            let barrier = Arc::new(tokio::sync::Barrier::new(2));
            let task_a = tokio::spawn({
                let (cfg, registry, a, barrier) =
                    (cfg.clone(), registry.clone(), a.clone(), barrier.clone());
                async move {
                    barrier.wait().await;
                    register_proxy(&cfg, &registry, &a, &auto_group_tcp_proxy("ga", "k")).await
                }
            });
            let task_b = tokio::spawn({
                let (cfg, registry, b, barrier) =
                    (cfg.clone(), registry.clone(), b.clone(), barrier.clone());
                async move {
                    barrier.wait().await;
                    register_proxy(&cfg, &registry, &b, &auto_group_tcp_proxy("gb", "k")).await
                }
            });
            let ra = timeout(Duration::from_secs(5), task_a)
                .await
                .expect("并发首成员注册不得挂起")
                .expect("ga task");
            let rb = timeout(Duration::from_secs(5), task_b)
                .await
                .expect("并发首成员注册不得挂起")
                .expect("gb task");
            let oa = ra.expect("并发首成员 ga 应注册成功");
            let ob = rb.expect("并发首成员 gb 应注册成功");
            let pa = remote_addr_port(&oa.remote_addr);
            let pb = remote_addr_port(&ob.remote_addr);
            assert_eq!(
                pa, pb,
                "round {round}: 并发首成员必须共享一个端口，实际 ga={} gb={}",
                oa.remote_addr, ob.remote_addr
            );
            let port = pa.expect("自动分配应返回具体端口");
            assert_eq!(
                registry.reserved_ports(),
                vec![port],
                "round {round}: 同一组只能占用一个端口"
            );
            assert_eq!(
                registry.backend_count(PortProtocol::Tcp, port),
                2,
                "round {round}: 两个并发首成员都必须进同一个端口组"
            );
            release_group_test_clients(&registry, &[&a, &b]).await;
        }
    }

    // ---- Round 27：`NewProxyResp.remote_addr` 与官方 frps v0.72.1 逐字一致 ----

    /// 官方 `pkg/util/util.CanonicalAddr`：80/443 省略端口，其它等价于
    /// Go `net.JoinHostPort`（含冒号的 host 加方括号）。
    #[test]
    fn canonical_vhost_addr_matches_official_canonical_addr() {
        assert_eq!(canonical_vhost_addr("example.com", 80), "example.com");
        assert_eq!(canonical_vhost_addr("example.com", 443), "example.com");
        assert_eq!(
            canonical_vhost_addr("example.com", 8080),
            "example.com:8080"
        );
        assert_eq!(canonical_vhost_addr("::1", 443), "::1");
        assert_eq!(canonical_vhost_addr("::1", 8443), "[::1]:8443");
    }

    /// 端口解析器要同时吃官方新格式（`:port` / `host:port`）和旧 NFRP 格式
    /// （`host:port` / `host:port/udp`），保证续传 / `reservedPorts` 粘性仍能
    /// 从 `remote_addr` 取回端口；80/443 的裸域名没有端口。
    #[test]
    fn remote_addr_port_parses_official_and_legacy_forms() {
        assert_eq!(remote_addr_port(":44593"), Some(44593));
        assert_eq!(remote_addr_port("127.0.0.1:44593"), Some(44593));
        assert_eq!(remote_addr_port("127.0.0.1:44593/udp"), Some(44593));
        assert_eq!(remote_addr_port("example.com:8080"), Some(8080));
        assert_eq!(remote_addr_port("[::1]:8080"), Some(8080));
        assert_eq!(remote_addr_port("example.com"), None);
        assert_eq!(udp_port_from_remote_addr(":53000"), Some(53000));
        assert_eq!(
            udp_port_from_remote_addr("127.0.0.1:53000/udp"),
            Some(53000)
        );
        assert_eq!(udp_port_from_remote_addr("example.com"), None);
    }

    /// 官方 `TCPProxy.Run` / `UDPProxy.Run`：remote_addr 只返回 `:<实际端口>`。
    ///
    /// 覆盖显式端口、`remotePort = 0` 自动分配、`proxyBindAddr = 0.0.0.0`、
    /// `bindAddr = 0.0.0.0`（proxyBindAddr 留空跟随）；host / `/udp` 后缀都
    /// 不能出现。
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn tcp_udp_remote_addr_is_official_colon_port() {
        let _auto_port_guard = AUTO_PORT_BIND_LOCK.lock().await;
        let (tcp_explicit, _) = free_auto_port_pair(PortProtocol::Tcp);
        // `free_auto_port_pair` 只探测不占位：连续调用会拿到同一对端口。
        // 先各自 bind 占住，确保 5 个端点互不重复，再统一释放给注册流程。
        let hold_tcp_explicit = std::net::TcpListener::bind(("127.0.0.1", tcp_explicit)).unwrap();
        let (tcp_auto, _) = free_auto_port_pair(PortProtocol::Tcp);
        let hold_tcp_auto = std::net::TcpListener::bind(("127.0.0.1", tcp_auto)).unwrap();
        let (udp_explicit, _) = free_auto_port_pair(PortProtocol::Udp);
        let hold_udp_explicit = std::net::UdpSocket::bind(("127.0.0.1", udp_explicit)).unwrap();
        let (udp_auto, _) = free_auto_port_pair(PortProtocol::Udp);
        let hold_udp_auto = std::net::UdpSocket::bind(("127.0.0.1", udp_auto)).unwrap();
        let (bind_only, _) = free_auto_port_pair(PortProtocol::Tcp);
        let hold_bind_only = std::net::TcpListener::bind(("127.0.0.1", bind_only)).unwrap();
        drop((
            hold_tcp_explicit,
            hold_tcp_auto,
            hold_udp_explicit,
            hold_udp_auto,
            hold_bind_only,
        ));
        let registry = Arc::new(Registry::unlimited());

        // proxyBindAddr 显式设为 0.0.0.0：官方 remote_addr 仍只有 `:port`，
        // 不能把监听地址当客户端可达地址拼进去。
        let proxy_bind_cfg = Arc::new(ServerConfig {
            bind_addr: "127.0.0.1".into(),
            proxy_bind_addr: "0.0.0.0".into(),
            allow_ports: nfrp_common::config::parse_port_ranges(&format!(
                "{tcp_explicit},{tcp_auto}"
            ))
            .unwrap(),
            ..Default::default()
        });
        let udp_proxy_bind_cfg = Arc::new(ServerConfig {
            bind_addr: "127.0.0.1".into(),
            proxy_bind_addr: "0.0.0.0".into(),
            allow_ports: nfrp_common::config::parse_port_ranges(&format!(
                "{udp_explicit},{udp_auto}"
            ))
            .unwrap(),
            ..Default::default()
        });
        let proxy_bind_client = test_client(&registry, "alice", Limit::unlimited());
        let tcp = register_proxy(
            &proxy_bind_cfg,
            &registry,
            &proxy_bind_client,
            &proxy("tcp", "alice.explicit-tcp", tcp_explicit),
        )
        .await
        .expect("显式 TCP 注册");
        assert_eq!(tcp.remote_addr, format!(":{tcp_explicit}"));
        let tcp_auto_out = register_proxy(
            &proxy_bind_cfg,
            &registry,
            &proxy_bind_client,
            &proxy("tcp", "alice.auto-tcp", 0),
        )
        .await
        .expect("自动分配 TCP 注册");
        assert_eq!(
            tcp_auto_out.remote_addr,
            format!(":{tcp_auto}"),
            "remotePort=0 要返回实际分配到的端口"
        );
        let udp = register_proxy(
            &udp_proxy_bind_cfg,
            &registry,
            &proxy_bind_client,
            &proxy("udp", "alice.explicit-udp", udp_explicit),
        )
        .await
        .expect("显式 UDP 注册");
        assert_eq!(udp.remote_addr, format!(":{udp_explicit}"));
        let udp_auto_out = register_proxy(
            &udp_proxy_bind_cfg,
            &registry,
            &proxy_bind_client,
            &proxy("udp", "alice.auto-udp", 0),
        )
        .await
        .expect("自动分配 UDP 注册");
        assert_eq!(
            udp_auto_out.remote_addr,
            format!(":{udp_auto}"),
            "UDP remotePort=0 同样返回实际端口且不带 /udp"
        );

        // proxyBindAddr 留空 = 跟随 bindAddr=0.0.0.0，同样不能出现在 remote_addr。
        let bind_cfg = Arc::new(ServerConfig {
            bind_addr: "0.0.0.0".into(),
            allow_ports: nfrp_common::config::parse_port_ranges(&bind_only.to_string()).unwrap(),
            ..Default::default()
        });
        let bind_client = test_client(&registry, "bob", Limit::unlimited());
        let out = register_proxy(
            &bind_cfg,
            &registry,
            &bind_client,
            &proxy("tcp", "bob.bind-follow", bind_only),
        )
        .await
        .expect("bindAddr 跟随注册");
        assert_eq!(out.remote_addr, format!(":{bind_only}"));

        release_group_test_clients(&registry, &[&proxy_bind_client, &bind_client]).await;
    }

    /// 官方 vhost `remote_addr` 规则：
    /// * `CanonicalAddr(domain, vhostPort)`：80/443 只给域名，否则 `domain:port`；
    /// * http 按 domain × location 展开（多 location 时同一地址重复）；
    /// * https / tcpmux 每个域名只出现一次（忽略 locations）；
    /// * 域名保留客户端上报的原始大小写与顺序；subdomain 追加在 customDomains 后。
    #[tokio::test]
    async fn vhost_remote_addr_matches_official_canonical_addr() {
        let registry = vhost_registry();
        let client = test_client(&registry, "alice", Limit::unlimited());
        let cfg = Arc::new(ServerConfig {
            bind_addr: "127.0.0.1".into(),
            vhost_http_port: Some(18080),
            vhost_https_port: Some(18443),
            tcpmux_http_connect_port: Some(18081),
            subdomain_host: "FRP.Remote.Test".into(),
            ..Default::default()
        });

        let http = register_proxy(
            &cfg,
            &registry,
            &client,
            &NewProxy {
                proxy_name: "alice.http-format".into(),
                proxy_type: "http".into(),
                custom_domains: vec!["B.REMOTE.TEST".into(), "a.remote.test".into()],
                locations: vec!["/".into(), "/api".into()],
                ..Default::default()
            },
        )
        .await
        .expect("http 多域名 / 多 location 注册");
        assert_eq!(
            http.remote_addr,
            "B.REMOTE.TEST:18080,B.REMOTE.TEST:18080,a.remote.test:18080,a.remote.test:18080",
            "http 要按 domain × location 展开，保留原始大小写与顺序"
        );

        let http_sub = register_proxy(
            &cfg,
            &registry,
            &client,
            &NewProxy {
                proxy_name: "alice.http-sub-format".into(),
                proxy_type: "http".into(),
                subdomain: "Sub".into(),
                ..Default::default()
            },
        )
        .await
        .expect("http subdomain 注册");
        assert_eq!(http_sub.remote_addr, "Sub.FRP.Remote.Test:18080");

        let https = register_proxy(
            &cfg,
            &registry,
            &client,
            &NewProxy {
                proxy_name: "alice.https-format".into(),
                proxy_type: "https".into(),
                custom_domains: vec!["secure.remote.test".into()],
                locations: vec!["/".into(), "/api".into()],
                ..Default::default()
            },
        )
        .await
        .expect("https 注册");
        assert_eq!(
            https.remote_addr, "secure.remote.test:18443",
            "https 不走 locations 循环，每个域名只出现一次"
        );

        let tcpmux = register_proxy(
            &cfg,
            &registry,
            &client,
            &NewProxy {
                proxy_name: "alice.tcpmux-format".into(),
                proxy_type: "tcpmux".into(),
                multiplexer: "httpconnect".into(),
                custom_domains: vec!["mux.remote.test".into()],
                locations: vec!["/".into(), "/api".into()],
                ..Default::default()
            },
        )
        .await
        .expect("tcpmux 注册");
        assert_eq!(
            tcpmux.remote_addr, "mux.remote.test:18081",
            "tcpmux 不走 locations 循环，每个域名只出现一次"
        );

        // vhost 端口为 80 / 443：官方 CanonicalAddr 只返回域名、不带端口。
        let http80_cfg = Arc::new(ServerConfig {
            bind_addr: "127.0.0.1".into(),
            vhost_http_port: Some(80),
            ..Default::default()
        });
        let http80 = register_proxy(
            &http80_cfg,
            &registry,
            &client,
            &http_proxy("alice.http80-format", &["plain80.remote.test"], ""),
        )
        .await
        .expect("http 端口 80 注册");
        assert_eq!(http80.remote_addr, "plain80.remote.test");

        let https443_cfg = Arc::new(ServerConfig {
            bind_addr: "127.0.0.1".into(),
            vhost_https_port: Some(443),
            ..Default::default()
        });
        let https443 = register_proxy(
            &https443_cfg,
            &registry,
            &client,
            &NewProxy {
                proxy_name: "alice.https443-format".into(),
                proxy_type: "https".into(),
                custom_domains: vec!["secure443.remote.test".into()],
                ..Default::default()
            },
        )
        .await
        .expect("https 端口 443 注册");
        assert_eq!(https443.remote_addr, "secure443.remote.test");

        let mux443_cfg = Arc::new(ServerConfig {
            bind_addr: "127.0.0.1".into(),
            tcpmux_http_connect_port: Some(443),
            ..Default::default()
        });
        let mux443 = register_proxy(
            &mux443_cfg,
            &registry,
            &client,
            &NewProxy {
                proxy_name: "alice.mux443-format".into(),
                proxy_type: "tcpmux".into(),
                multiplexer: "httpconnect".into(),
                custom_domains: vec!["mux443.remote.test".into()],
                ..Default::default()
            },
        )
        .await
        .expect("tcpmux 端口 443 注册");
        assert_eq!(mux443.remote_addr, "mux443.remote.test");
    }

    /// 官方 `STCPProxy` / `XTCPProxy` / `SUDPProxy` 的 `Run()` 不返回地址，
    /// 因此 visitor 类代理的 `remote_addr` 为空串（HTTP 插件里的
    /// `NewUserConn.remote_addr` 是另一回事，不受影响）。
    #[tokio::test]
    async fn visitor_proxy_remote_addr_is_empty_like_official() {
        let registry = Arc::new(Registry::unlimited());
        let cfg = Arc::new(ServerConfig::default());
        let client = test_client(&registry, "alice", Limit::unlimited());
        for kind in ["stcp", "xtcp", "sudp"] {
            let out = register_proxy(
                &cfg,
                &registry,
                &client,
                &NewProxy {
                    proxy_name: format!("alice.{kind}-visitor"),
                    proxy_type: kind.into(),
                    sk: "shared-secret".into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap_or_else(|e| panic!("{kind} visitor 代理注册失败：{e}"));
            assert_eq!(
                out.remote_addr, "",
                "{kind} 没有公网地址，remote_addr 必须为空"
            );
        }
    }
}
