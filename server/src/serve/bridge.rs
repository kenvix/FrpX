//! 配对后的双向转发与 SUDP 帧中继。
//!
//! 职责：`ConnGuard` 的活跃连接 / 流量 RAII 记账、共用的 `NewUserConn`
//! 插件闸、`bridge` 的 `StartWorkConn` + 加解密 / NLink 限流 / 代理
//! `bandwidthLimitMode=server` 限流中继，以及
//! `spawn_sudp_bridge` / `sudp_bridge` / `relay_sudp_frames`。
//!
//! 锁顺序契约：本模块不获取 `Registry` / `ClientState` 的锁；`registry.plugins()`
//! 与 `registry.nlink()` 只取短锁快照。指标计数均为原子量，中继阶段无锁。
//!
//! 不变量：`ConnGuard` 在配对成功那一刻 +1，`Drop` 时恰好 -1（含所有提前返回）；
//! 字节数只由 `record_bytes` 写入、`Drop` 读取；`relay_sudp_frames` 中每条
//! `FrpConn` 只被一个协程独占。

use std::{net::SocketAddr, sync::Arc};

use anyhow::{Context, Result};
use frpx_common::{
    frp::{
        conn::{FrpConn, CONN_WRITE_TIMEOUT},
        msg::{FrpMessage, Login, StartWorkConn, UdpPacket},
    },
    throttle, util,
};
use tracing::{debug, warn};

use crate::{
    observability::ProxySeriesHandle,
    pool::{PendingUser, WorkItem},
    registry::Registry,
};

/// 活跃转发连接的**计数守卫**。
///
/// # 为什么用 RAII 而不是手工 `dec()`
///
/// 审计报告在 `serve.rs` 里找出**四处**同类问题：
///
/// | 位置 | 问题 |
/// |---|---|
/// | `admit_user` + `handle_work` | **重复 inc**（用户先到 + 工作后到 ⇒ +2 只 -1） |
/// | `CloseProxy` 分支 | 无条件 dec（对不存在的名字也减）—— 同 M8，已修 |
/// | `bridge` 里两处 `?` | 提前返回**漏 dec** |
/// | `sudp_bridge` 里两处 `?` | 同上 |
///
/// ⇒ 攻击者持合法凭证反复"建连接 → 立刻断开"，就能让 `conns_active`
/// **单调上涨**（指标不可信，削弱管理员发现异常的能力；**不构成配额绕过**，
/// 配额走信号量）。
///
/// 关键洞察：这四处**不是四个 bug，是同一个 bug 的四个表现** ——
///   "配对的 +1 与结束的 -1 分散在两处，中间任何一条提前返回都会漏掉 -1"。
///   手工在每个返回点补 `dec()` 只会把"四处"变成"更多处"，下次加一个
///   `?` 又漏。**用 Drop 把 -1 绑到作用域上，就再也不可能漏**。
///
/// 用法：**配对成功那一刻**创建守卫，之后函数怎么返回都无所谓：
///
/// ```ignore
/// let _guard = ConnGuard::new(&registry);   // +1
/// ... 任意多个 `?` ...
/// ```                                       // 作用域结束自动 -1
pub(super) struct ConnGuard<'a> {
    registry: &'a Registry,
    /// 结束时要把流量统计一起记账（`relay_between` 的返回值）。
    bytes: std::cell::Cell<(u64, u64)>,
    /// 官方 `frp_server_*` 的按 `(name, type)` 序列；`new` 只记聚合指标时为 None。
    series: Option<ProxySeriesHandle>,
}

impl<'a> ConnGuard<'a> {
    pub(super) fn new(registry: &'a Registry) -> Self {
        registry.metrics().conns_active.inc();
        Self {
            registry,
            bytes: std::cell::Cell::new((0, 0)),
            series: None,
        }
    }

    /// 带代理身份的守卫：同时维护旧聚合指标与官方按代理序列。
    pub(super) fn for_proxy(registry: &'a Registry, proxy: &str, proxy_type: &str) -> Self {
        let mut guard = Self::new(registry);
        let series = registry.metrics().proxy_series(proxy, proxy_type);
        series.connection_opened();
        guard.series = Some(series);
        guard
    }

    /// 记下本次转发的字节数（由 relay 的返回值提供）。
    pub(super) fn record_bytes(&self, up: u64, down: u64) {
        self.bytes.set((up, down));
    }
}

impl Drop for ConnGuard<'_> {
    fn drop(&mut self) {
        let (up, down) = self.bytes.get();
        self.registry.metrics().bytes_up.inc_by(up);
        self.registry.metrics().bytes_down.inc_by(down);
        self.registry.metrics().conns_active.dec();
        if let Some(series) = &self.series {
            series.record_traffic(up, down);
            series.connection_closed();
        }
    }
}

/// 一次用户连接的 `NewUserConn` 插件上下文。
///
/// 普通用户连接从 [`PendingUser`] 构造；SUDP visitor 不构造 `PendingUser`，
/// 但必须把同一组身份信息交给插件，否则 `NewUserConn` 策略只能拦住普通连接。
#[derive(Debug, Clone)]
pub(crate) struct NewUserConnCtx {
    pub proxy: String,
    pub proxy_type: String,
    pub client_user: String,
    pub client_run_id: String,
    /// 登录上报的 `Login.metas` 快照，`user_info` 要原样带给插件。
    pub client_metas: std::collections::HashMap<String, String>,
    /// 真实用户连接的来源地址（普通用户连接是 accept 到的对端；visitor 则是
    /// visitor 连接的对端）。`NewUserConn` 的 `remote_addr` 与 `StartWorkConn`
    /// 的 `src_addr/src_port` 都从这里取，不能再写死 `0.0.0.0:0`。
    pub peer: SocketAddr,
}

/// 所有用户连接共用的官方 `[[httpPlugins]]` `NewUserConn` 闸。
///
/// 普通配对路径（`spawn_bridge`：tcp / ssh / stcp / xtcp 等）与 SUDP 的
/// `spawn_sudp_bridge` 都调用本函数；不走 `admit_user` / `spawn_bridge` 的
/// vhost 访客连接（`vhost::https::handle_https` / `vhost::tcpmux::handle_tcpmux`）
/// 也必须直接调用它，避免任何一条用户连接路径绕过插件策略。官方对 HTTPS /
/// tcpmux 的公共 TCP 监听入口（`server/proxy/proxy.go:275-288`）同样先跑
/// `NewUserConn`，HTTP vhost 则按上游行为不经过本闸。
/// 插件拒绝（或调用失败）时：`conns_rejected` +1、记审计并返回 `Err`；
/// 调用方结束这条用户连接，工作连接与配额随作用域释放。
pub(crate) async fn gate_new_user_conn(registry: &Registry, ctx: &NewUserConnCtx) -> Result<()> {
    if registry.plugins().is_empty() {
        return Ok(());
    }
    let plugins = registry.plugins();
    let info = frpx_common::plugin::user_info(
        &Login {
            user: ctx.client_user.clone(),
            metas: ctx.client_metas.clone(),
            ..Default::default()
        },
        &ctx.client_run_id,
    );
    let content = serde_json::json!({
        "user": info,
        "proxy_name": ctx.proxy,
        "proxy_type": ctx.proxy_type,
        "remote_addr": ctx.peer.to_string(),
    });
    if let Err(e) = plugins
        .handle_mutable(frpx_common::plugin::OP_NEW_USER_CONN, content)
        .await
    {
        registry.metrics().conns_rejected.inc();
        registry.audit().record(
            crate::audit::AuditEvent::new(crate::audit::kind::LOGIN_DENIED, false)
                .client(ctx.client_run_id.clone())
                .user(ctx.client_user.clone())
                .target(ctx.proxy.clone())
                .detail(format!("HTTP 插件拒绝用户连接：{e:#}")),
        );
        warn!(proxy = %ctx.proxy, "HTTP 插件拒绝用户连接：{e:#}");
        return Err(e);
    }
    Ok(())
}

pub fn spawn_bridge(user: PendingUser, work: WorkItem, registry: Arc<Registry>) {
    let shutdown = registry.shutdown();
    let relay = async move {
        // 官方 `[[httpPlugins]]`：NewUserConn。
        //
        // 走 `spawn_bridge` 的用户连接路径（tcp / ssh / visitor 的 stcp /
        // xtcp 等）都在这里过闸；SUDP 走 `spawn_sudp_bridge`，HTTPS / tcpmux
        // vhost 在各自 handler 里直接调用同一个 `gate_new_user_conn`。
        // 插件拒绝时直接关闭这条用户连接。
        let ctx = NewUserConnCtx {
            proxy: user.proxy.clone(),
            proxy_type: user.proxy_type.clone(),
            client_user: user.client_user.clone(),
            client_run_id: user.client_run_id.clone(),
            client_metas: user.client_metas.clone(),
            peer: user.peer,
        };
        if gate_new_user_conn(&registry, &ctx).await.is_err() {
            return;
        }
        if let Err(e) = bridge(user, work, &registry).await {
            debug!("转发结束：{e:#}");
        }
    };
    // 优雅关闭：把整条 relay 任务挂到协调器下。收到退出信号后，已有 relay
    // 会被等到宽限期结束；宽限期到仍未结束的由 `abort_tracked` 显式 abort
    // （drop 用户 / 工作流，对端看到连接关闭）。未安装协调器（直接调用的
    // 单元测试）时与原先完全一致，仍是裸 `tokio::spawn`。
    match shutdown {
        Some(shutdown) => shutdown.spawn_tracked(relay),
        None => {
            tokio::spawn(relay);
        }
    }
}

/// 通知客户端这条工作连接属于哪个代理，然后开始双向转发原始字节。
pub async fn bridge(user: PendingUser, work: WorkItem, registry: &Arc<Registry>) -> Result<()> {
    let PendingUser {
        proxy,
        proxy_type,
        remote_port,
        client_user,
        stream: mut user_stream,
        peer,
        use_encryption: user_enc,
        use_compression: user_comp,
        data_key: user_key,
        bandwidth_limiter,
        local_addr,
        ..
    } = user;
    let mut work_conn = work.conn;

    // **配对成功这一刻**建守卫 ⇒ +1，且保证**只有一次**。
    //   于是 `admit_user` 与 `handle_work` 里那两处 inc 都不需要了
    //   （它们分别在"用户到达"和"工作连接配对"时各加一次，导致 +2/-1）。
    let guard = ConnGuard::for_proxy(registry, &proxy, &proxy_type);

    // 配对成功后的第一条工作连接消息同样是对端的登录前握手回复：对端不读
    // 时不能永久占住 bridge 任务 / ConnGuard / 用户连接。
    // 官方 `StartWorkConn` 的 `dst_addr/dst_port` = `userConn.LocalAddr()`：
    // 客户端只在 PROXY 协议开启时把它当目的地址解析（`DstAddr==""` 时回落
    // `127.0.0.1`）。有本机地址就照实下发；拿不到（如 visitor / 测试）保持
    // 旧行为（空 dst_addr + remote_port）。
    let (dst_addr, dst_port) = match local_addr {
        Some(a) => (a.ip().to_string(), a.port()),
        None => (String::new(), remote_port),
    };
    work_conn
        .send_msg_with_timeout(
            &FrpMessage::StartWorkConn(StartWorkConn {
                proxy_name: proxy.clone(),
                src_addr: peer.ip().to_string(),
                dst_addr,
                src_port: peer.port(),
                dst_port,
                ..Default::default()
            }),
            CONN_WRITE_TIMEOUT,
        )
        .await
        .context("发送 StartWorkConn 失败")?;

    let (work_stream, leftover) = work_conn.into_stream();

    // leftover 是 frpc → frps 方向多读到的字节。明文时它就是响应的
    // 开头，直接写给用户是对的；但**开了加密/压缩时它是密文前缀**，
    // 直接写给用户会把响应破坏成乱码（实测：用户收到的
    // HTTP 响应长度对不上 / 完全超时）。
    //
    // 所以这里只在"不包" 的情况下直接写；要包的话把 leftover
    // 当作 work_stream 的前缀拼回去，交给 ProxyStream 去解。
    // 标志已随 PendingUser 带下来，这里直接用
    let will_wrap = user_enc || user_comp;
    if !leftover.is_empty() && !will_wrap {
        use tokio::io::AsyncWriteExt;
        user_stream.write_all(&leftover).await?;
    }
    let mut work_stream: frpx_common::frp::stream::BoxStream = if will_wrap {
        Box::pin(frpx_common::frp::stream::PrefixedStream::new(
            leftover,
            work_stream,
        ))
    } else {
        Box::pin(work_stream)
    };

    // 无论成功、失败、还是上面某个 `?` 提前返回，`guard` 都会在作用域结束时
    // 归还计数 —— 这就是 RAII 修法的全部价值。
    // 数据面解密 / 解压（官方 transport.useEncryption / useCompression）
    //
    // 与客户端对称：包在**工作连接**这一侧（work_stream = 到 frpc 的那条），
    // 用户连接（user_stream）保持明文。
    //
    // 标志来自注册时记下的 NewProxy 字段。查不到就当没配（明文透传）——
    // 绝不能“查不到就按密文解”，那会把正常流量解成垃圾。
    let (enc, comp) = (user_enc, user_comp);
    if enc || comp {
        debug!(proxy = %proxy, enc, comp, "服务端数据面已启用解密/解压");
        work_stream = Box::pin(frpx_common::frp::proxy_stream::ProxyStream::new(
            work_stream,
            user_key,
            comp,
        ));
    }
    // NLink 限流：规则表为空时**完全走原来的路径**（零额外开销、零行为差异）。
    let nlink_rt = registry.nlink();
    let nlink_limiter = if nlink_rt.rate_limit_enabled() {
        Some(&nlink_rt.limiter)
    } else {
        None
    };
    // 代理级 `bandwidthLimitMode=server`：限流器在注册时按代理创建并共享，
    // 这里只负责把它套到工作连接上。`client` / 默认模式为 `None` —— 由
    // frpc 自己限流，服务端绝不能重复限流。
    //
    // 与 NLink 规则同时命中时两个约束都生效：NLink 的 `relay_throttled`
    // 负责 per-user/proxy 规则表，工作连接外面再套一层代理带宽令牌桶。
    let relay_result = match (nlink_limiter, bandwidth_limiter) {
        (Some(lim), Some(bw)) => {
            debug!(
                proxy = %proxy,
                rate = bw.rate(),
                "NLink 规则与服务端带宽限流同时生效"
            );
            let mut limited = throttle::ThrottledStream::new(work_stream, bw);
            crate::nlink::relay_throttled(lim, &client_user, &proxy, &mut user_stream, &mut limited)
                .await
        }
        (Some(lim), None) => {
            crate::nlink::relay_throttled(
                lim,
                &client_user,
                &proxy,
                &mut user_stream,
                &mut work_stream,
            )
            .await
        }
        (None, Some(bw)) => {
            debug!(
                proxy = %proxy,
                rate = bw.rate(),
                "服务端带宽限流已启用（bandwidthLimitMode=server）"
            );
            throttle::relay_throttled_shared(user_stream, work_stream, bw).await
        }
        (None, None) => util::relay_between(&mut user_stream, &mut work_stream).await,
    };

    match relay_result {
        Ok((up, down)) => {
            debug!(proxy = %proxy, "转发结束：上行 {up}B / 下行 {down}B");
            guard.record_bytes(up, down);
        }
        Err(e) => {
            debug!(proxy = %proxy, "转发中断：{e}");
        }
    }
    drop(guard);
    Ok(())
}

/// SUDP 配对：把一条已握手成功的 visitor 连接（`conn`）与 provider 的一条工作连接（`work`）
/// 组成一条 UDP 帧双向通道。
///
/// 与官方 SUDP 一致：
/// * visitor 侧跑 `UdpPacket` 帧（type 13），`remote_addr` 标识"本地应用进程"；
/// * provider 侧同样跑 `UdpPacket` 帧（`udp_proxy::run` 里的那套）；
/// * 服务端只是把**整条 `UdpPacket` 帧（含 `remote_addr`）**原样在两端之间搬过来，
///   不解析 payload —— 这样 provider 侧仍能按 `remote_addr` 把响应写回正确的本地应用；
/// * UDP 编码（JSON / 二进制）必须跟控制会话协商值一致。
#[allow(clippy::too_many_arguments)]
pub(super) fn spawn_sudp_bridge(
    conn: FrpConn,
    work: WorkItem,
    registry: Arc<Registry>,
    ctx: NewUserConnCtx,
    use_encryption: bool,
    use_compression: bool,
    bandwidth_limiter: Option<Arc<throttle::SharedLimiter>>,
    slot: crate::pool::ConnSlot,
) {
    let shutdown = registry.shutdown();
    let relay = async move {
        let _slot = slot;
        // SUDP visitor 不经过 `spawn_bridge`，这里补上同一个 `NewUserConn`
        // 插件闸；拒绝语义与普通用户连接一致（计数、审计、关闭并释放配额）。
        if let Err(e) = gate_new_user_conn(&registry, &ctx).await {
            debug!(proxy = %ctx.proxy, "SUDP visitor 被 HTTP 插件拒绝：{e:#}");
            return;
        }
        if let Err(e) = sudp_bridge(
            conn,
            work,
            &registry,
            &ctx,
            use_encryption,
            use_compression,
            bandwidth_limiter,
        )
        .await
        {
            debug!("SUDP 转发结束：{e:#}");
        }
    };
    match shutdown {
        Some(shutdown) => shutdown.spawn_tracked(relay),
        None => {
            tokio::spawn(relay);
        }
    }
}

async fn sudp_bridge(
    visitor_conn: FrpConn,
    work: WorkItem,
    registry: &Arc<Registry>,
    ctx: &NewUserConnCtx,
    use_encryption: bool,
    use_compression: bool,
    bandwidth_limiter: Option<Arc<throttle::SharedLimiter>>,
) -> Result<()> {
    let mut provider_conn = work.conn;

    // 配对成功这一刻建守卫 ⇒ +1，且离开作用域必然 -1。
    //   原先 `finish_conn` 只在最后一行调用，而下面 `?` 提前返回时会漏掉
    //   （审计报告指出的 `:1905` / `:1913` 两处）。
    let guard = ConnGuard::for_proxy(registry, &ctx.proxy, &ctx.proxy_type);

    // 与官方 frps 一致：拿到工作连接后**先**发 `StartWorkConn` 告诉客户端
    //   "这条连接服务哪个代理"，之后才谈业务帧。
    //   少了这一步，客户端的 `client_work_conn` 还停在等 StartWorkConn，
    //   收到我们的 UdpPacket 只会报"期望 StartWorkConn"并关掉连接 ——
    //   症状很迷惑：上行有字节、下行永远 0，通道每隔几秒重建一次。
    provider_conn
        .send_msg_with_timeout(
            &FrpMessage::StartWorkConn(StartWorkConn {
                // 必须用**线上全名**（带 `{user}.` 前缀），客户端按它查本地代理表
                proxy_name: ctx.proxy.clone(),
                // visitor（SUDP）同样要把真实访客来源地址带给 provider：否则
                // 客户端那边的 PROXY 头 / 插件 remote_addr 只能拿到 0.0.0.0:0。
                src_addr: ctx.peer.ip().to_string(),
                src_port: ctx.peer.port(),
                ..Default::default()
            }),
            CONN_WRITE_TIMEOUT,
        )
        .await
        .context("发送 StartWorkConn 失败")?;

    // 与官方 SUDP 一致：server 模式带宽限流套在 **provider 工作连接**上
    // （`server/proxy/proxy.go:310-311` 的 `limit.NewReader/Writer` 在
    // `joinUserConnection` 之前、加密/压缩包装之外；SUDP 混编码分支也复用
    // 同一条带限流的 `local`）。限流器必须在 `UdpPacket` 帧层之下，才能把
    // 类型/长度头与 JSON/base64 或二进制编码的整帧字节一起计费；visitor
    // 连接本身不套限流器（官方同样只限工作连接）。
    if use_encryption || use_compression || bandwidth_limiter.is_some() {
        let wire = provider_conn.version();
        let udp_binary = provider_conn.udp_codec_is_binary();
        let udp_large = provider_conn.udp_large_cap();
        let (stream, leftover) = provider_conn.into_stream();
        let key = use_encryption.then(|| {
            frpx_common::frp::v1::derive_key(registry.security().auth_cfg.token.as_bytes())
        });
        let wrapped = throttle::wrap_udp_work_stream(
            stream,
            leftover,
            key,
            use_compression,
            bandwidth_limiter,
        );
        provider_conn = FrpConn::new(wrapped, wire);
        provider_conn.set_udp_codec(udp_binary);
        provider_conn.set_udp_large(udp_large);
    }

    // UDP 编码用每条连接**自己**协商出来的值：visitor 连接在握手时定，
    //   provider 工作连接在 `handle_work` 里已从控制会话继承。这里再覆盖一次
    //   （哪怕是"正确"的值）都会与官方 frpc 分叉——它只认协商结果。
    //
    // 双向搬运整条 UdpPacket 帧（含 remote_addr），直到任一端断开。
    // 注意这里按值交出连接：relay_sudp_frames 内部要把每条连接独占给一个协程。
    let (up, down) = relay_sudp_frames(visitor_conn, provider_conn).await?;
    debug!(proxy = %ctx.proxy, "SUDP 转发结束：上行 {up}B / 下行 {down}B");
    guard.record_bytes(up, down);
    drop(guard);
    Ok(())
}

/// 在两条 frp 连接之间双向搬运整条 `UdpPacket` 帧。
///
/// 搬运的是**完整帧**（保留 `remote_addr`），`Ping` 不转发（各端自己心跳即可），
/// 任一端读关闭（`recv_msg` 返回 `None`）即整体结束。
///
/// 实现：`FrpConn` 是**单所有者**，读写必须收敛进同一个协程的 `select!`
/// （与 `udp_proxy::run_session` 一个套路——它的三个分支都在借用同一个 conn）。
/// 所以这里不是「两读两写四个协程」，而是**两条连接各归一个协程独占**：
/// 协程 A 独占 visitor 连接、协程 B 独占 provider 工作连接，两者用两条 mpsc
/// 通道交换报文。任一端退出会 drop 掉自己那侧的 sender，对侧 `recv` 因此
/// 返回 `None` 而连锁收工，不会留下半边悬挂。
///
/// 带宽限流已经由 `sudp_bridge` 套在 provider 工作连接（`b`）的
/// `ThrottledStream` 上；这里只按 payload 记流量指标，**不得**再按
/// `pkt.payload().len()` 扣一次令牌（否则会与整帧计费重复）。
async fn relay_sudp_frames(a: FrpConn, b: FrpConn) -> Result<(u64, u64)> {
    use portable_atomic::{AtomicU64, Ordering};
    use tokio::sync::mpsc;

    // a -> b 方向：协程 A 读 a，协程 B 写 b（上行，访客请求）
    let (to_b_tx, to_b_rx) = mpsc::channel::<UdpPacket>(1024);
    // b -> a 方向：协程 B 读 b，协程 A 写 a（下行，服务回包 + provider 心跳）。
    //
    // 官方 frps `bridgeSUDPProxyToVisitor` 会把 provider 工作连接上的 `Ping`
    // **原样转发给 visitor**（`bridgeSUDPVisitorToProxy` 则丢弃 visitor 的
    // Ping）。官方 visitor 对工作连接设了 60 秒读超时，靠 provider frpc 每
    // 30 秒的 Ping 保活 —— 旧实现把两边 Ping 都吞掉，官方 visitor 接 FrpX
    // frps 时空闲 60 秒就会超时断链重连。这里通道元素改成完整 `FrpMessage`。
    let (to_a_tx, to_a_rx) = mpsc::channel::<FrpMessage>(1024);

    let up = std::sync::Arc::new(AtomicU64::new(0));
    let down = std::sync::Arc::new(AtomicU64::new(0));

    // 协程 A：独占 visitor 连接
    let side_a = {
        let mut a = a;
        let tx = to_b_tx;
        let mut rx = to_a_rx;
        let down = std::sync::Arc::clone(&down);
        async move {
            loop {
                tokio::select! {
                    msg = a.recv_msg() => {
                        let Ok(Some(m)) = msg else { break };
                        // visitor -> provider 方向只搬 UdpPacket；visitor 的
                        // Ping 与官方 bridge 一样丢弃（provider 自己会发心跳）。
                        if let FrpMessage::UdpPacket(pkt) = m {
                            if tx.send(pkt).await.is_err() {
                                break;
                            }
                        }
                    }
                    pkt = rx.recv() => match pkt {
                        Some(msg) => {
                            let n = match &msg {
                                FrpMessage::UdpPacket(pkt) => pkt.payload().len() as u64,
                                // provider Ping：原样给 visitor（官方也保留时间戳）
                                _ => 0,
                            };
                            if a.send_msg(&msg).await.is_err() {
                                break;
                            }
                            down.fetch_add(n, Ordering::Relaxed);
                        }
                        // 对侧协程已收工，队列不再有数据
                        None => break,
                    },
                }
            }
        }
    };

    // 协程 B：独占 provider 工作连接
    let side_b = {
        let mut b = b;
        let tx = to_a_tx;
        let mut rx = to_b_rx;
        let up = std::sync::Arc::clone(&up);
        async move {
            loop {
                tokio::select! {
                    msg = b.recv_msg() => {
                        let Ok(Some(m)) = msg else { break };
                        match m {
                            FrpMessage::UdpPacket(pkt) => {
                                if tx.send(FrpMessage::UdpPacket(pkt)).await.is_err() {
                                    break;
                                }
                            }
                            FrpMessage::Ping(ping) => {
                                // 官方 bridgeSUDPProxyToVisitor：provider Ping
                                // 必须转给 visitor 以刷新其 60 秒读超时。
                                if tx.send(FrpMessage::Ping(ping)).await.is_err() {
                                    break;
                                }
                            }
                            other => {
                                debug!(msg = other.name(), "SUDP provider 侧忽略未知消息");
                            }
                        }
                    }
                    pkt = rx.recv() => match pkt {
                        Some(pkt) => {
                            let n = pkt.payload().len() as u64;
                            if b.send_msg(&FrpMessage::UdpPacket(pkt)).await.is_err() {
                                break;
                            }
                            up.fetch_add(n, Ordering::Relaxed);
                        }
                        None => break,
                    },
                }
            }
        }
    };

    // 就地并发（不用 spawn：&mut 借用跨不了 'static，而这里已经按值交出所有权）
    tokio::join!(side_a, side_b);

    Ok((up.load(Ordering::Relaxed), down.load(Ordering::Relaxed)))
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use frpx_common::frp::WireVersion;

    use super::*;
    use crate::pool::{PendingUser, WorkItem};
    use crate::registry::Registry;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Round 12：SUDP 的 server 模式限流必须按 provider 工作连接上的**整帧字节**
    /// 计费（v1 JSON 下 16B payload 约 90B 整帧），而不是只扣
    /// `UdpPacket.payload().len()`。修复前上下行都只扣 16 token，实测吞吐可超过
    /// 配置速率约 5 倍。
    #[tokio::test]
    async fn sudp_服务端带宽限流按provider工作流整帧字节计费() {
        let rate = 500u64;
        let payload = vec![0x5Au8; 16];
        let (visitor_server, visitor_client) = tokio::io::duplex(64 * 1024);
        let (provider_server, provider_client) = tokio::io::duplex(64 * 1024);
        let visitor_conn = FrpConn::new(Box::pin(visitor_server), WireVersion::V1);
        let mut visitor_client = FrpConn::new(Box::pin(visitor_client), WireVersion::V1);
        let mut provider_client = FrpConn::new(Box::pin(provider_client), WireVersion::V1);
        let work = WorkItem::new(FrpConn::new(Box::pin(provider_server), WireVersion::V1));
        let registry = Arc::new(Registry::unlimited());
        let ctx = NewUserConnCtx {
            proxy: "provider.udpsvc".into(),
            proxy_type: "sudp".into(),
            client_user: "provider".into(),
            client_run_id: "run-bw".into(),
            client_metas: Default::default(),
            peer: "127.0.0.1:40000".parse().unwrap(),
        };
        let limiter = Arc::new(throttle::SharedLimiter::new(rate));

        let task = tokio::spawn({
            let registry = registry.clone();
            async move {
                sudp_bridge(
                    visitor_conn,
                    work,
                    &registry,
                    &ctx,
                    false,
                    false,
                    Some(limiter),
                )
                .await
            }
        });

        // StartWorkConn 与官方一致在安装限流器前发送，无需计时。
        match tokio::time::timeout(Duration::from_secs(3), provider_client.recv_msg())
            .await
            .expect("等待 StartWorkConn 超时")
            .expect("读取 StartWorkConn 失败")
            .expect("provider 在 StartWorkConn 前关闭")
        {
            FrpMessage::StartWorkConn(m) => assert_eq!(m.proxy_name, "provider.udpsvc"),
            other => panic!("期望 StartWorkConn，得到 {}", other.name()),
        }

        let peer: SocketAddr = "127.0.0.1:40001".parse().unwrap();
        let request = UdpPacket::new(&payload, &peer);
        let request_frame_len = frpx_common::frp::v1::encode_msg(
            frpx_common::frp::v1::TYPE_UDP_PACKET,
            &FrpMessage::UdpPacket(request.clone())
                .encode_body()
                .expect("encode request"),
        )
        .len() as u64;

        // 上行：visitor -> provider，写入经 provider 工作流的 ThrottledStream。
        let t0 = Instant::now();
        visitor_client
            .send_msg(&FrpMessage::UdpPacket(request.clone()))
            .await
            .expect("visitor 发送");
        let got = tokio::time::timeout(Duration::from_secs(5), provider_client.recv_msg())
            .await
            .expect("等待上行 UdpPacket 超时")
            .expect("读取上行 UdpPacket 失败")
            .expect("provider 连接被关闭");
        let up_elapsed = t0.elapsed();
        let pkt = match got {
            FrpMessage::UdpPacket(pkt) => pkt,
            other => panic!("期望 UdpPacket，得到 {}", other.name()),
        };
        assert_eq!(pkt.payload(), payload.as_slice());
        assert_eq!(pkt.remote_addr.as_ref(), request.remote_addr.as_ref());
        let expected_up = Duration::from_secs_f64(request_frame_len as f64 / rate as f64);
        assert!(
            up_elapsed >= expected_up.mul_f64(0.6),
            "上行应按 {request_frame_len}B 整帧计费（@{rate}B/s 约 {expected_up:?}），实际 {up_elapsed:?}"
        );

        // 下行：provider -> visitor，经 provider 工作流的 ThrottledStream 读取。
        let reply_payload = vec![0xA5u8; 16];
        let reply = UdpPacket::new(&reply_payload, &peer);
        let reply_frame_len = frpx_common::frp::v1::encode_msg(
            frpx_common::frp::v1::TYPE_UDP_PACKET,
            &FrpMessage::UdpPacket(reply.clone())
                .encode_body()
                .expect("encode reply"),
        )
        .len() as u64;
        let t1 = Instant::now();
        provider_client
            .send_msg(&FrpMessage::UdpPacket(reply))
            .await
            .expect("provider 回包");
        let got = tokio::time::timeout(Duration::from_secs(5), visitor_client.recv_msg())
            .await
            .expect("等待下行 UdpPacket 超时")
            .expect("读取下行 UdpPacket 失败")
            .expect("visitor 连接被关闭");
        let down_elapsed = t1.elapsed();
        let pkt = match got {
            FrpMessage::UdpPacket(pkt) => pkt,
            other => panic!("期望 UdpPacket，得到 {}", other.name()),
        };
        assert_eq!(pkt.payload(), reply_payload.as_slice());
        let expected_down = Duration::from_secs_f64(reply_frame_len as f64 / rate as f64);
        assert!(
            down_elapsed >= expected_down.mul_f64(0.6),
            "下行应按 {reply_frame_len}B 整帧计费（@{rate}B/s 约 {expected_down:?}），实际 {down_elapsed:?}"
        );

        drop(visitor_client);
        drop(provider_client);
        task.abort();
        let _ = task.await;
    }

    /// Round 25：贴 `NewProxy` 帧上限的 TCP 代理名在 v1 默认 / v1 `udp_large`
    /// / v2 下，`bridge` 发出的真实 `StartWorkConn` 必须能到达对端并继续转发。
    ///
    /// 修复前 `bridge` 的 `src_*/dst_*` 使消息体超出工作连接上限 18 字节，
    /// `send_msg` 返回 Err，访客连接被直接丢掉；这里既断言收到完整代理名，
    /// 也做一次 `ping`/`pong` 双向转发确认没有只是"握手成功"。
    #[tokio::test]
    async fn round25_bridge_贴上限_tcp_名_v1_v1_large_v2_可转发() {
        use frpx_common::frp::msg::NewProxy;

        for (wire, limit) in [
            (
                WireVersion::V1,
                frpx_common::frp::v1::DEFAULT_MAX_MSG_LENGTH as usize,
            ),
            (
                WireVersion::V1,
                frpx_common::frp::v1::LARGE_UDP_MAX_MSG_LENGTH as usize,
            ),
            (
                WireVersion::V2,
                frpx_common::frp::wire::MAX_FRAME_PAYLOAD - 2,
            ),
        ] {
            // 与服务端注册口径一致：proxy_type=tcp、remote_port=7000 的 NewProxy
            // 正好装满当前消息体上限时允许的最长代理名。
            let probe = FrpMessage::NewProxy(NewProxy {
                proxy_name: "x".into(),
                proxy_type: "tcp".into(),
                remote_port: 7000,
                ..Default::default()
            });
            let max_name_len = limit - (probe.encode_body().unwrap().len() - 1);
            let name = "n".repeat(max_name_len);
            let new_proxy = FrpMessage::NewProxy(NewProxy {
                proxy_name: name.clone(),
                proxy_type: "tcp".into(),
                remote_port: 7000,
                ..Default::default()
            });
            assert_eq!(
                new_proxy.encode_body().unwrap().len(),
                limit,
                "{wire:?}: 代理名必须正好顶到 NewProxy 上限"
            );
            let start_before_fit = FrpMessage::StartWorkConn(StartWorkConn {
                proxy_name: name.clone(),
                src_addr: "203.0.113.9".into(),
                src_port: 40001,
                dst_port: 7000,
                ..Default::default()
            });
            assert!(
                start_before_fit.encode_body().unwrap().len() > limit,
                "{wire:?}: 未收缩的 StartWorkConn 必须复现 finding 的 +18 字节"
            );

            let (mut user_client, user_server) = tokio::io::duplex(64 * 1024);
            let (work_peer_io, work_server_io) = tokio::io::duplex(limit * 4);
            let mut work_peer = FrpConn::new(Box::pin(work_peer_io), wire);
            let mut work_server = FrpConn::new(Box::pin(work_server_io), wire);
            if wire == WireVersion::V1 {
                // 与 handle_work 继承 udp_large 后的真实工作连接一致。
                work_peer.set_v1_max_msg_len(limit as i64);
                work_server.set_v1_max_msg_len(limit as i64);
            }

            let registry = Arc::new(Registry::unlimited());
            let peer: SocketAddr = "203.0.113.9:40001".parse().unwrap();
            let user = PendingUser {
                proxy: name.clone(),
                proxy_type: "tcp".into(),
                client_user: "alice".into(),
                client_run_id: "round25-long-name-run".into(),
                client_metas: Default::default(),
                use_encryption: false,
                use_compression: false,
                bandwidth_limiter: None,
                data_key: None,
                remote_port: 7000,
                local_addr: None,
                stream: Box::pin(user_server),
                peer,
                at: Instant::now(),
                slot: None,
                queue_permit: None,
                load: None,
            };
            let work = WorkItem::new(work_server);
            let task = tokio::spawn({
                let registry = registry.clone();
                async move { bridge(user, work, &registry).await }
            });

            let got = match tokio::time::timeout(Duration::from_secs(5), work_peer.recv_msg()).await
            {
                Ok(Ok(Some(msg))) => msg,
                other => {
                    let bridge_end = tokio::time::timeout(Duration::from_secs(5), task).await;
                    panic!(
                        "{wire:?}: provider 未收到 StartWorkConn 就结束了：recv={other:?}, bridge={bridge_end:?}"
                    );
                }
            };
            match got {
                FrpMessage::StartWorkConn(s) => {
                    assert_eq!(s.proxy_name, name, "{wire:?}: 代理名必须逐字保留");
                    assert_eq!(
                        s.src_addr, "203.0.113.9",
                        "{wire:?}: 贴上限时仍应尽量保留来源 IP"
                    );
                    assert_eq!(s.src_port, 0, "{wire:?}: 来源端口应作为可选字段被让出");
                    assert_eq!(s.dst_port, 0, "{wire:?}: 目的端口应作为可选字段被让出");
                }
                other => panic!("期望 StartWorkConn，收到 {}", other.name()),
            }
            // 读完 StartWorkConn 后把 FrpConn 退回裸流（连同可能预读的字节），
            // 与 bridge 进入 relay 之后的真实形态一致。
            let (work_stream, leftover) = work_peer.into_stream();
            let mut work_peer = Box::pin(frpx_common::frp::stream::PrefixedStream::new(
                leftover,
                work_stream,
            ));

            // StartWorkConn 之后必须真的进入双向转发，而不是只把首帧发出去。
            user_client.write_all(b"ping").await.expect("访客写 ping");
            let mut buf = [0u8; 4];
            tokio::time::timeout(Duration::from_secs(5), work_peer.read_exact(&mut buf))
                .await
                .expect("等待 provider 收到 ping 超时")
                .expect("provider 读取 ping 失败");
            assert_eq!(&buf, b"ping", "{wire:?}");
            work_peer
                .write_all(b"pong")
                .await
                .expect("provider 写 pong");
            let mut buf = [0u8; 4];
            tokio::time::timeout(Duration::from_secs(5), user_client.read_exact(&mut buf))
                .await
                .expect("等待访客收到 pong 超时")
                .expect("访客读取 pong 失败");
            assert_eq!(&buf, b"pong", "{wire:?}");

            drop(user_client);
            drop(work_peer);
            let result = tokio::time::timeout(Duration::from_secs(5), task)
                .await
                .expect("bridge 收尾超时")
                .expect("bridge 任务 panic");
            result.expect("bridge 应正常结束");
        }
    }

    /// Round 30：SUDP bridge 两个方向的官方语义（对齐 v0.72.1 的
    /// `bridgeSUDPProxyToVisitor` / `bridgeSUDPVisitorToProxy`）：
    /// * provider -> visitor 的 `Ping` 必须原样转发（时间戳保留），供官方
    ///   visitor 的 60 秒读超时保活；
    /// * visitor -> provider 的 `Ping` 丢弃；
    /// * 两边线协议 / UDP 编码不同时仍能逐帧转码（v2 binary visitor ↔ v1 JSON provider）。
    #[tokio::test]
    async fn sudp_bridge_转码混合编码并转发_provider_ping() {
        let (visitor_server_io, visitor_client_io) = tokio::io::duplex(256 * 1024);
        let (provider_server_io, provider_client_io) = tokio::io::duplex(256 * 1024);
        let mut visitor_server = FrpConn::new(Box::pin(visitor_server_io), WireVersion::V2);
        visitor_server.set_udp_codec(true);
        let mut visitor_client = FrpConn::new(Box::pin(visitor_client_io), WireVersion::V2);
        visitor_client.set_udp_codec(true);
        let work = WorkItem::new(FrpConn::new(Box::pin(provider_server_io), WireVersion::V1));
        let mut provider_client = FrpConn::new(Box::pin(provider_client_io), WireVersion::V1);
        let registry = Arc::new(Registry::unlimited());
        let ctx = NewUserConnCtx {
            proxy: "provider.mixed".into(),
            proxy_type: "sudp".into(),
            client_user: "provider".into(),
            client_run_id: "run-mixed".into(),
            client_metas: Default::default(),
            peer: "127.0.0.1:40000".parse().unwrap(),
        };
        let task = tokio::spawn({
            let registry = registry.clone();
            async move { sudp_bridge(visitor_server, work, &registry, &ctx, false, false, None).await }
        });

        match tokio::time::timeout(Duration::from_secs(3), provider_client.recv_msg())
            .await
            .expect("等待 StartWorkConn 超时")
            .expect("读取 StartWorkConn 失败")
            .expect("provider 在 StartWorkConn 前关闭")
        {
            FrpMessage::StartWorkConn(m) => assert_eq!(m.proxy_name, "provider.mixed"),
            other => panic!("期望 StartWorkConn，得到 {}", other.name()),
        }

        // provider -> visitor 的 Ping 必须到达；官方 visitor 依赖它重置 60s deadline。
        provider_client
            .send_msg(&FrpMessage::Ping(frpx_common::frp::msg::Ping {
                timestamp: 987_654_321,
                ..Default::default()
            }))
            .await
            .expect("provider 发 Ping");
        match tokio::time::timeout(Duration::from_secs(3), visitor_client.recv_msg())
            .await
            .expect("等待 visitor 收到 provider Ping 超时")
            .expect("读取 provider Ping 失败")
            .expect("visitor 连接被关闭")
        {
            FrpMessage::Ping(p) => assert_eq!(p.timestamp, 987_654_321),
            other => panic!("期望转发 Ping，得到 {}", other.name()),
        }

        // visitor -> provider 的 Ping 丢弃；下一条应是真正的 UdpPacket（v2 binary
        // 解码后按 provider 的 v1 JSON 重新编码）。
        visitor_client
            .send_msg(&FrpMessage::Ping(Default::default()))
            .await
            .expect("visitor 发 Ping");
        let up = UdpPacket::new(b"mixed-up", &"198.51.100.5:5555".parse().unwrap());
        visitor_client
            .send_msg(&FrpMessage::UdpPacket(up.clone()))
            .await
            .expect("visitor 发 UdpPacket");
        match tokio::time::timeout(Duration::from_secs(3), provider_client.recv_msg())
            .await
            .expect("等待 provider 收到上行 UdpPacket 超时")
            .expect("读取上行 UdpPacket 失败")
            .expect("provider 连接被关闭")
        {
            FrpMessage::UdpPacket(got) => assert_eq!(got, up),
            other => panic!(
                "visitor Ping 应被丢弃；期望 UdpPacket，得到 {}",
                other.name()
            ),
        }

        // provider v1 JSON -> visitor v2 binary 的下行也要通。
        let down = UdpPacket::new(b"mixed-down", &"198.51.100.5:5555".parse().unwrap());
        provider_client
            .send_msg(&FrpMessage::UdpPacket(down.clone()))
            .await
            .expect("provider 发 UdpPacket");
        match tokio::time::timeout(Duration::from_secs(3), visitor_client.recv_msg())
            .await
            .expect("等待 visitor 收到下行 UdpPacket 超时")
            .expect("读取下行 UdpPacket 失败")
            .expect("visitor 连接被关闭")
        {
            FrpMessage::UdpPacket(got) => assert_eq!(got, down),
            other => panic!("期望 UdpPacket，得到 {}", other.name()),
        }

        drop(visitor_client);
        drop(provider_client);
        task.abort();
        let _ = task.await;
    }

    /// Round 30：`StartWorkConn.dst_addr/dst_port` 必须是用户连接的本机地址
    /// （官方 `GetWorkConnFromPool(userConn.RemoteAddr(), userConn.LocalAddr())`）。
    /// 丢了它，客户端 PROXY 协议头里的目的地址就回落成 `127.0.0.1`，与官方不同。
    #[tokio::test]
    async fn bridge_start_work_conn_dst_addr_来自本地地址() {
        let (_user_client, user_server) = tokio::io::duplex(64 * 1024);
        let (work_peer_io, work_server_io) = tokio::io::duplex(64 * 1024);
        let mut work_peer = FrpConn::new(Box::pin(work_peer_io), WireVersion::V2);
        let work_server = FrpConn::new(Box::pin(work_server_io), WireVersion::V2);
        let registry = Arc::new(Registry::unlimited());
        let peer: SocketAddr = "203.0.113.9:40001".parse().unwrap();
        let local_addr: SocketAddr = "192.0.2.44:7000".parse().unwrap();
        let user = PendingUser {
            proxy: "tcp-pp".into(),
            proxy_type: "tcp".into(),
            client_user: "alice".into(),
            client_run_id: "round30-dst-run".into(),
            client_metas: Default::default(),
            use_encryption: false,
            use_compression: false,
            bandwidth_limiter: None,
            data_key: None,
            remote_port: 7000,
            local_addr: Some(local_addr),
            stream: Box::pin(user_server),
            peer,
            at: Instant::now(),
            slot: None,
            queue_permit: None,
            load: None,
        };
        let task = tokio::spawn({
            let registry = registry.clone();
            async move { bridge(user, WorkItem::new(work_server), &registry).await }
        });
        let got = tokio::time::timeout(Duration::from_secs(3), work_peer.recv_msg())
            .await
            .expect("等待 StartWorkConn 超时")
            .expect("读取 StartWorkConn 失败")
            .expect("工作连接在 StartWorkConn 前关闭");
        match got {
            FrpMessage::StartWorkConn(s) => {
                assert_eq!(s.src_addr, "203.0.113.9");
                assert_eq!(s.src_port, 40001);
                assert_eq!(s.dst_addr, "192.0.2.44", "dst_addr 必须是 LocalAddr 的 IP");
                assert_eq!(s.dst_port, 7000, "dst_port 必须是 LocalAddr 的端口");
            }
            other => panic!("期望 StartWorkConn，得到 {}", other.name()),
        }
        drop(work_peer);
        task.abort();
        let _ = task.await;
    }
}
