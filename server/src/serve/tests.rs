//! `serve` 模块的单元测试（拆分前内嵌于 `serve.rs`）。
//!
//! 职责：钉死配额 / 端口管控 / 脱敏文案 / 限流闸门 / 续传指纹 / 连接计数
//! 等可观测行为。
//!
//! 锁顺序契约：测试只使用 `Registry::unlimited()` / 独立信号量，
//! 不构造跨模块锁嵌套。
//!
//! 不变量：所有断言针对公开或 `pub(super)` 的内部函数，不改变业务可见性。

use std::{
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::Result;
use frpx_common::{
    config::ServerConfig,
    frp::{conn::FrpConn, msg::FrpMessage, stream::BoxStream},
};

use crate::{
    pool::{ClientState, ConnSlot, CtrlCmd, PendingUser},
    registry::Registry,
};

use super::bridge::ConnGuard;
use super::control::{bounded_resume_detail, handle_control, proxy_signature};
use super::preauth::acquire_preauth_slot_with;
use super::register::register_proxy;
use super::work::{reject, reject_with};

/// 供单元测试构造 pending user 的辅助函数。
#[cfg(test)]
pub(crate) fn test_pending(proxy: &str, slot: Option<ConnSlot>) -> PendingUser {
    PendingUser {
        proxy: proxy.to_string(),
        proxy_type: "tcp".to_string(),
        client_user: "test".to_string(),
        client_run_id: "test-run".to_string(),
        client_metas: Default::default(),
        use_encryption: false,
        use_compression: false,
        bandwidth_limiter: None,
        data_key: None,
        remote_port: 0,
        local_addr: None,
        stream: Box::pin(tokio::io::empty()),
        peer: SocketAddr::from(([127, 0, 0, 1], 8080)),
        at: Instant::now(),
        slot,
        queue_permit: None,
        load: None,
    }
}

use super::*;
use crate::limits::Limit;
use crate::registry::ServerLimits;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;

fn client_with(conn_limit: Limit, registry: &Registry) -> Arc<ClientState> {
    let (tx, rx) = mpsc::unbounded_channel::<CtrlCmd>();
    std::mem::forget(rx);
    let (_, backlog, proxy) = registry.limits().per_client();
    Arc::new(ClientState::new(
        "run".into(),
        "id".into(),
        String::new(),
        tx,
        Duration::from_secs(60),
        Duration::from_secs(10),
        Default::default(),
        false,
        frpx_common::frp::WireVersion::V1,
        conn_limit,
        backlog,
        0,
        proxy,
        "127.0.0.1".parse::<std::net::IpAddr>().unwrap(),
    ))
}

/// 指定 run_id 的测试客户端（用于 max_clients / OIDC 生命周期测试）。
fn client_named(run_id: &str, registry: &Registry) -> Arc<ClientState> {
    let (tx, rx) = mpsc::unbounded_channel::<CtrlCmd>();
    std::mem::forget(rx);
    let (_, backlog, proxy) = registry.limits().per_client();
    Arc::new(ClientState::new(
        run_id.into(),
        run_id.into(),
        String::new(),
        tx,
        Duration::from_secs(60),
        Duration::from_secs(10),
        Default::default(),
        false,
        frpx_common::frp::WireVersion::V1,
        Limit::unlimited(),
        backlog,
        0,
        proxy,
        "127.0.0.1".parse::<std::net::IpAddr>().unwrap(),
    ))
}

#[test]
fn limits_from_config_defaults_to_unlimited() {
    let cfg = ServerConfig::default();
    let l = limits_from(&cfg);
    assert_eq!(l.max_total_conns, 0, "默认必须保持向后兼容：不限制");
    assert_eq!(l.max_clients, 0);
}

/// characterization：`limits_from` 必须逐字段映射，不能漏项或串位。
#[test]
fn limits_from_映射全部上限字段() {
    let cfg = ServerConfig {
        max_total_conns: 7,
        max_clients: 3,
        max_conns_per_client: 11,
        max_pending_per_client: 5,
        max_proxies_per_client: 9,
        ..Default::default()
    };
    let l = limits_from(&cfg);
    assert_eq!(l.max_total_conns, 7);
    assert_eq!(l.max_clients, 3);
    assert_eq!(l.max_conns_per_client, 11);
    assert_eq!(l.max_pending_per_client, 5);
    assert_eq!(l.max_proxies_per_client, 9);
}

/// characterization：`reject` 的日志文案必须带上完整详情，并计入 visitor 拒绝数。
#[tokio::test]
async fn visitor_reject_文案带详情并计数() {
    let registry = Registry::unlimited();
    let (server_io, _peer_io) = tokio::io::duplex(4096);
    let mut conn = FrpConn::new(Box::pin(server_io), frpx_common::frp::WireVersion::V1);
    let before = registry.metrics().visitor_rejected.get();

    let err = reject(&mut conn, "web", "代理名不存在".to_string(), &registry)
        .await
        .expect_err("reject 必须返回错误");
    assert_eq!(err.to_string(), "visitor 接入被拒绝：代理名不存在");
    assert_eq!(
        registry.metrics().visitor_rejected.get(),
        before + 1,
        "拒绝必须计数"
    );
}

/// characterization：`reject_with` 回给对端的只能是脱敏文案，详情留在错误里。
#[tokio::test]
async fn visitor_reject_with_对端只看脱敏文案() {
    let registry = Registry::unlimited();
    let (server_io, peer_io) = tokio::io::duplex(4096);
    let mut server = FrpConn::new(Box::pin(server_io), frpx_common::frp::WireVersion::V1);
    let mut peer = FrpConn::new(Box::pin(peer_io), frpx_common::frp::WireVersion::V1);

    let err = reject_with(
        &mut server,
        "web",
        "visitor connection of [web] user [alice] not allowed".to_string(),
        &registry,
        Some("visitor connection failed".to_string()),
    )
    .await
    .expect_err("必须拒绝");
    assert!(
        err.to_string().contains("user [alice] not allowed"),
        "日志详情必须保留：{err}"
    );

    match peer.recv_msg().await.expect("读取响应") {
        Some(FrpMessage::NewVisitorConnResp(resp)) => {
            assert_eq!(resp.proxy_name, "web");
            assert_eq!(
                resp.error, "visitor connection failed",
                "对端只能看到脱敏文案"
            );
        }
        _other => panic!("期望 NewVisitorConnResp"),
    }
}

/// characterization：未给脱敏文案时，`reject_with` 回给对端的就是原始详情。
#[tokio::test]
async fn visitor_reject_with_缺省回详情() {
    let registry = Registry::unlimited();
    let (server_io, peer_io) = tokio::io::duplex(4096);
    let mut server = FrpConn::new(Box::pin(server_io), frpx_common::frp::WireVersion::V1);
    let mut peer = FrpConn::new(Box::pin(peer_io), frpx_common::frp::WireVersion::V1);

    let err = reject_with(
        &mut server,
        "web",
        "server is busy: too many active connections".to_string(),
        &registry,
        None,
    )
    .await
    .expect_err("必须拒绝");
    assert!(err.to_string().contains("server is busy"));

    match peer.recv_msg().await.expect("读取响应") {
        Some(FrpMessage::NewVisitorConnResp(resp)) => {
            assert_eq!(resp.error, "server is busy: too many active connections");
        }
        _other => panic!("期望 NewVisitorConnResp"),
    }
}

/// C9-3 修复的回归锁：闸门排满后必须**排队超时放弃**，而不是无限等待。
#[tokio::test]
async fn 未认证闸门排满后排队超时放弃() {
    let gate = tokio::sync::Semaphore::new(1);
    let held = gate.acquire().await.expect("拿住唯一名额");
    let got = acquire_preauth_slot_with(&gate, Duration::from_millis(50)).await;
    assert!(got.is_none(), "排满时必须超时放弃");
    drop(held);
    let got2 = acquire_preauth_slot_with(&gate, Duration::from_millis(50)).await;
    assert!(got2.is_some(), "名额释放后应当立刻拿到");
}

// ---- allowPorts / maxPortsPerClient ----

fn tcp_proxy(name: &str, port: u16) -> frpx_common::frp::msg::NewProxy {
    frpx_common::frp::msg::NewProxy {
        proxy_name: name.to_string(),
        proxy_type: "tcp".to_string(),
        remote_port: port,
        ..Default::default()
    }
}

/// `allowPorts` 是安全项：白名单外的端口必须在**绑定之前**就被拒。
#[tokio::test]
async fn allow_ports_拦下白名单外的端口() {
    let registry = Arc::new(Registry::unlimited());
    let client = client_with(Limit::unlimited(), &registry);
    let cfg = Arc::new(ServerConfig {
        bind_addr: "127.0.0.1".into(),
        allow_ports: frpx_common::config::parse_port_ranges("20000-30000,8443").unwrap(),
        ..Default::default()
    });

    // 22 不在白名单
    let err = register_proxy(&cfg, &registry, &client, &tcp_proxy("sshd", 22))
        .await
        .expect_err("白名单外的端口必须被拒")
        .to_string();
    assert!(err.contains("allowPorts"), "错误里要点名配置项：{err}");
    assert!(err.contains("22"), "错误里要带上是哪个端口：{err}");
    assert!(err.contains("20000-30000"), "错误里要带上允许范围：{err}");

    // 30001 刚好越过上界
    assert!(
        register_proxy(&cfg, &registry, &client, &tcp_proxy("p", 30001))
            .await
            .is_err()
    );
    // 8443 是 single 项，必须算数
    assert!(cfg.port_allowed(8443));
}

/// 白名单**内**的端口不能被这道闸拦下 —— 它应该一路走到"真的去 bind"。
/// 这里把 `bind_addr` 故意写成一个解析不了的地址，于是错误一定是"解析失败"，
/// 从而能确定地证明 allowPorts 这一关放行了（不依赖任何"空闲端口"的运气）。
#[tokio::test]
async fn allow_ports_放行白名单内的端口() {
    let registry = Arc::new(Registry::unlimited());
    let client = client_with(Limit::unlimited(), &registry);
    let cfg = Arc::new(ServerConfig {
        bind_addr: "300.300.300.300".into(),
        allow_ports: frpx_common::config::parse_port_ranges("20000-30000").unwrap(),
        ..Default::default()
    });

    let err = register_proxy(&cfg, &registry, &client, &tcp_proxy("ok", 25000))
        .await
        .expect_err("地址解析不了，后面必然失败")
        .to_string();
    assert!(
        !err.contains("allowPorts"),
        "白名单内的端口不该被 allowPorts 拦下：{err}"
    );
    assert!(err.contains("解析"), "应该走到解析地址那一步：{err}");
}

/// `maxPortsPerClient`：按**端口数**（不是代理数）封顶。
#[tokio::test]
async fn max_ports_per_client_按端口数封顶() {
    let registry = Arc::new(Registry::unlimited());
    let client = client_with(Limit::unlimited(), &registry);
    let cfg = Arc::new(ServerConfig {
        bind_addr: "300.300.300.300".into(),
        max_ports_per_client: 2,
        ..Default::default()
    });

    // 先手工占掉 2 个端口（注册内存里的条目就够，不必真的 bind）
    for (i, name) in ["a", "b"].iter().enumerate() {
        let slot = client.reserve_proxy().expect("名额充足");
        client.add_proxy(name.to_string(), Some(20000 + i as u16), slot);
    }
    assert_eq!(client.ports_used(), 2);

    let err = register_proxy(&cfg, &registry, &client, &tcp_proxy("c", 20099))
        .await
        .expect_err("已经占满 2 个端口，第 3 个必须被拒")
        .to_string();
    assert!(err.contains("maxPortsPerClient"), "{err}");
    assert!(err.contains("2 个端口"), "错误里要说明已占用几个：{err}");
}

/// 上限为 0 = 不限制（默认），不能误伤。
#[tokio::test]
async fn max_ports_per_client_为零时不限制() {
    let registry = Arc::new(Registry::unlimited());
    let client = client_with(Limit::unlimited(), &registry);
    let cfg = Arc::new(ServerConfig {
        bind_addr: "300.300.300.300".into(),
        ..Default::default()
    });

    for i in 0..5 {
        let slot = client.reserve_proxy().expect("名额充足");
        client.add_proxy(format!("p{i}"), Some(21000 + i), slot);
    }
    let err = register_proxy(&cfg, &registry, &client, &tcp_proxy("more", 21099))
        .await
        .expect_err("地址解析不了")
        .to_string();
    assert!(!err.contains("maxPortsPerClient"), "0 语义是不限制：{err}");
}

/// `remote_port = 0` 时从 allowPorts 里原子选一个空闲端口并报告实际端口
/// （官方 `TCPPortManager.Acquire(..., 0)`）。
#[tokio::test]
async fn 没填端口时从白名单自动分配() {
    let registry = Arc::new(Registry::unlimited());
    let client = client_with(Limit::unlimited(), &registry);
    let cfg = Arc::new(ServerConfig {
        allow_ports: frpx_common::config::parse_port_ranges("20000-30000").unwrap(),
        ..Default::default()
    });

    let out = register_proxy(&cfg, &registry, &client, &tcp_proxy("noport", 0))
        .await
        .expect("remote_port=0 必须自动分配可用端口");
    let port = out
        .remote_addr
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse::<u16>().ok())
        .expect("remote_addr 应带分配到的实际端口");
    assert!(
        (20000..=30000).contains(&port),
        "分配端口 {port} 必须落在 allowPorts"
    );
    assert!(
        registry
            .pick(crate::registry::PortProtocol::Tcp, port)
            .is_some(),
        "端口表里应登记实际分配的端口"
    );
}

/// `detailedErrorsToClient = false` 时回给客户端的必须是短句，
/// 不能把"域名已被代理 xxx 占用"这类**别人的代理名**泄露出去。
#[test]
fn 关闭详细错误后回给客户端的是短句() {
    let mut cfg = ServerConfig::default();
    assert!(cfg.detailed_errors_to_client, "官方默认是 true");
    let summary = "new proxy [alice.web] error";
    let detail = "域名 web.example.com 的路径已被代理 bob.web 占用";
    assert_eq!(cfg.error_to_client(summary, detail), detail);

    cfg.detailed_errors_to_client = false;
    assert_eq!(cfg.error_to_client(summary, detail), summary);
    assert_eq!(
        cfg.error_to_client("invalid ping", "签名过期"),
        "invalid ping"
    );
}

#[test]
fn admit_user_without_slot_is_dropped_and_counted() {
    let registry = Arc::new(Registry::unlimited());
    let client = client_with(Limit::new(1), &registry);
    // 先把唯一的客户端连接配额占住
    let held = client.try_acquire_conn().expect("占住");
    let before = registry.metrics().conns_rejected.get();

    admit_user(test_pending("ssh", None), &client, &registry);
    assert_eq!(
        registry.metrics().conns_rejected.get(),
        before + 1,
        "没有配额的连接必须被拒绝并计数"
    );
    assert_eq!(
        registry.metrics().conns_total.get(),
        0,
        "被拒的连接不该计入"
    );
    drop(held);
}

#[test]
fn admit_user_over_backlog_is_dropped() {
    let limits = ServerLimits {
        max_pending_per_client: 1,
        ..Default::default()
    };
    let registry = Arc::new(Registry::new(limits));
    let client = client_with(Limit::unlimited(), &registry);

    admit_user(
        test_pending("a", Some(ConnSlot::default())),
        &client,
        &registry,
    );
    assert_eq!(client.backlog(), 1);
    admit_user(
        test_pending("b", Some(ConnSlot::default())),
        &client,
        &registry,
    );
    assert_eq!(client.backlog(), 1, "队列满了之后不能再入队");
    assert_eq!(registry.metrics().conns_rejected.get(), 1);
}

#[test]
fn admit_user_queues_when_no_idle_work_conn() {
    let registry = Arc::new(Registry::unlimited());
    let client = client_with(Limit::unlimited(), &registry);
    admit_user(
        test_pending("ssh", Some(ConnSlot::default())),
        &client,
        &registry,
    );
    assert_eq!(client.backlog(), 1);
    assert_eq!(registry.metrics().conns_total.get(), 1);
    assert_eq!(registry.metrics().conns_rejected.get(), 0);
}

/// 只有 `frpx` 自研协议会被拒；v1 / v2 都放行 ——
/// 服务端本来就按魔术字自动识别对端，同一端口同时服务两种客户端。
#[test]
fn ensure_protocol_allows_both_frp_wire_versions() {
    use frpx_common::config::Protocol;
    // 默认就是 frp-v1（跟随官方 frpc 的默认值）
    let mut cfg = ServerConfig::default();
    assert_eq!(cfg.protocol, Protocol::FrpV1);
    assert!(ensure_protocol(&cfg).is_ok());

    cfg.protocol = Protocol::FrpV2;
    assert!(ensure_protocol(&cfg).is_ok(), "v2 也必须被接受");

    cfg.protocol = Protocol::FrpX;
    assert!(ensure_protocol(&cfg).is_err());
}

/// 续传复用指纹必须**跨 HashMap 插入顺序**稳定。
///
/// 这是真机上会踩的坑：`metas` / `headers` 是 `HashMap`，直接
/// `serde_json::to_string` 两次可能得到不同顺序 —— 指纹一变就不复用，
/// 下一步重新 bind 报 `Address already in use`，而用户配置根本没改。
#[test]
fn 续传指纹跨_map_插入顺序稳定() {
    use std::collections::HashMap;
    let mut a = tcp_proxy("web", 28080);
    let mut m1 = HashMap::new();
    m1.insert("b".to_string(), "2".to_string());
    m1.insert("a".to_string(), "1".to_string());
    a.metas = m1;
    let mut h1 = HashMap::new();
    h1.insert("X-B".to_string(), "2".to_string());
    h1.insert("X-A".to_string(), "1".to_string());
    a.headers = h1;

    let mut b = tcp_proxy("web", 28080);
    let mut m2 = HashMap::new();
    m2.insert("a".to_string(), "1".to_string());
    m2.insert("b".to_string(), "2".to_string());
    b.metas = m2;
    let mut h2 = HashMap::new();
    h2.insert("X-A".to_string(), "1".to_string());
    h2.insert("X-B".to_string(), "2".to_string());
    b.headers = h2;

    assert_eq!(proxy_signature(&a), proxy_signature(&b));

    // 改端口 / 改密钥必须变，不能误复用旧监听器。
    let mut c = b.clone();
    c.remote_port = 28081;
    assert_ne!(proxy_signature(&a), proxy_signature(&c));
    let mut d = b.clone();
    d.sk = "other-secret".into();
    assert_ne!(proxy_signature(&a), proxy_signature(&d));
}

// ==================================================================
// 活跃连接计数必须收支平衡
//
// 审计找出**四处**同类问题（重复 inc / 无条件 dec / 两处 `?` 漏 dec），
// 但它们其实是**同一个 bug 的四个表现**：
// "配对的 +1 与结束的 -1 分散在两处，中间任何提前返回都会漏掉 -1"。
// 修法用 RAII 把 -1 绑到作用域上 —— 下面这几条锁住这个不变量。
// ==================================================================

/// 守卫创建 +1、离开作用域 -1（**无论怎么离开**）。
#[test]
fn 连接守卫必须收支平衡() {
    let r = Registry::unlimited();
    assert_eq!(r.metrics().conns_active.get(), 0, "起点为 0");

    {
        let _g = ConnGuard::new(&r);
        assert_eq!(r.metrics().conns_active.get(), 1, "建守卫后 +1");
    }
    assert_eq!(r.metrics().conns_active.get(), 0, "离开作用域必须 -1");

    // 嵌套多个也一样
    let g1 = ConnGuard::new(&r);
    let g2 = ConnGuard::new(&r);
    assert_eq!(r.metrics().conns_active.get(), 2);
    drop(g1);
    assert_eq!(r.metrics().conns_active.get(), 1, "只减自己那一份");
    drop(g2);
    assert_eq!(r.metrics().conns_active.get(), 0);
}

/// **提前返回（`?` 路径）也必须把计数还回来**。
///
/// 这是原先漏 dec 的那两条路径的等价物：函数在守卫建好之后、
/// `finish_conn` 之前就 return 了。
#[test]
fn 提前返回也要归还计数() {
    let r = Registry::unlimited();

    fn early_return(r: &Registry) -> Result<()> {
        let _g = ConnGuard::new(r);
        // 模拟 `send_msg(...).context(...)?` 失败提前返回
        anyhow::bail!("模拟发送 StartWorkConn 失败");
    }

    assert!(early_return(&r).is_err());
    assert_eq!(
        r.metrics().conns_active.get(),
        0,
        "提前返回绝不能漏掉 -1（M7 的核心）"
    );
}

/// 流量统计同样由守卫记账（成功路径）。
#[test]
fn 守卫要记账流量() {
    let r = Registry::unlimited();
    {
        let g = ConnGuard::new(&r);
        g.record_bytes(1234, 5678);
    }
    assert_eq!(r.metrics().bytes_up.get(), 1234);
    assert_eq!(r.metrics().bytes_down.get(), 5678);
}

// ==================================================================
// Round 4 生命周期回归：停止 / 替换后的迟到注册、OIDC 绑定、续传帧上限
// ==================================================================

/// 已停止（被踢）或被同 run_id 新会话替换的客户端，不能再注册新代理。
///
/// 旧实现在控制循环等下一个 5s 心跳 tick 期间还会处理 NewProxy：端口 / vhost /
/// visitor 照常登记，而 `ClientGuard::drop` 见 registry 里已经不是它就早退，
/// 这些资源与 `max_clients` 名额全部泄漏。入口处直接拒绝是第一道闸。
#[tokio::test]
async fn 已停止或已被替换的客户端拒绝迟到注册() {
    let registry = Arc::new(Registry::unlimited());
    let cfg = Arc::new(ServerConfig::default());

    let stopped = client_with(Limit::unlimited(), &registry);
    stopped.stop();
    let err = register_proxy(&cfg, &registry, &stopped, &tcp_proxy("late", 0))
        .await
        .expect_err("已停止的客户端不能再注册代理");
    let text = err.to_string();
    assert!(
        text.contains("停止") || text.contains("替换"),
        "错误要说明是已停止 / 已被替换：{text}"
    );
    assert_eq!(stopped.proxy_count(), 0);
    assert!(
        registry.reserved_ports().is_empty(),
        "被拒的迟到注册不能留下端口占用"
    );

    // 同一 run_id 被新会话替换（`Registry::insert` 会 mark_replaced 旧对象）。
    let old = client_with(Limit::unlimited(), &registry);
    let old_slot = registry.insert(old.clone()).expect("登记旧会话");
    old.set_limit_guard(Some(old_slot));
    let fresh = client_with(Limit::unlimited(), &registry);
    let fresh_slot = registry.insert(fresh.clone()).expect("同 run_id 替换");
    fresh.set_limit_guard(Some(fresh_slot));
    assert!(old.is_replaced());
    let err = register_proxy(&cfg, &registry, &old, &tcp_proxy("late", 0))
        .await
        .expect_err("已被替换的客户端不能再注册代理");
    let text = err.to_string();
    assert!(
        text.contains("停止") || text.contains("替换"),
        "错误要说明是已停止 / 已被替换：{text}"
    );
    assert_eq!(old.proxy_count(), 0);
    assert!(registry.reserved_ports().is_empty());
    assert!(Arc::ptr_eq(&registry.get("run").unwrap(), &fresh));
}

/// `max_clients` 拒绝时，OIDC pending 绑定不能留表，也不能覆盖已有绑定。
#[tokio::test]
async fn oidc_max_clients_拒绝时不提交_subject_绑定() {
    use frpx_common::auth::oidc::{OidcVerifier, ServerOidcConfig};

    let verifier = OidcVerifier::new(ServerOidcConfig {
        issuer: "https://idp.test".into(),
        ..Default::default()
    })
    .unwrap();
    // 模拟同 run_id 上已有绑定（例如旧会话遗留 / 另一条登录路径）；
    // 失败的登录不能把它覆盖成 bob，也不能留下新条目。
    verifier.bind_subject_for_test("run-over-limit", "alice");
    let pending = verifier
        .pending_binding("run-over-limit", "bob")
        .expect("run 非空时应构造 pending");

    let registry = Arc::new(Registry::new(ServerLimits {
        max_clients: 1,
        ..Default::default()
    }));
    {
        let sec = registry.security();
        *sec.auth.write().unwrap_or_else(|e| e.into_inner()) =
            frpx_common::security::AuthProvider::Oidc(verifier.clone());
    }
    let _keep = registry
        .insert(client_named("already-online", &registry))
        .expect("第一个客户端应当能登记");
    let (server_io, _client_io) = tokio::io::duplex(64 * 1024);
    let conn = FrpConn::new(Box::pin(server_io), frpx_common::frp::WireVersion::V1);
    let res = handle_control(
        conn,
        frpx_common::frp::msg::Login::default(),
        "run-over-limit".into(),
        false,
        Default::default(),
        frpx_common::frp::WireVersion::V1,
        "127.0.0.1:41000".parse().unwrap(),
        frpx_common::security::Role::unrestricted(),
        Arc::new(ServerConfig::default()),
        registry.clone(),
        Some(pending),
    )
    .await;
    assert!(res.is_err(), "max_clients 满时必须拒绝登录");
    assert_eq!(registry.client_count(), 1, "被拒会话不能留在 online 表");
    assert_eq!(
        verifier.subject_for("run-over-limit").as_deref(),
        Some("alice"),
        "max_clients 失败不能覆盖同 run_id 的已有绑定"
    );
    assert_eq!(verifier.subject_count(), 1, "不能留下孤儿绑定");
}

/// 成功登记的 OIDC 会话：绑定在登记（控 guard 装好）后才提交，控制连接退出时
/// 由 `ClientGuard` 清掉。
#[tokio::test]
async fn oidc_控制会话登记后提交绑定_退出时清理() {
    use frpx_common::auth::oidc::{OidcVerifier, ServerOidcConfig};

    let verifier = OidcVerifier::new(ServerOidcConfig {
        issuer: "https://idp.test".into(),
        ..Default::default()
    })
    .unwrap();
    let pending = verifier
        .pending_binding("run-ok", "bob")
        .expect("run 非空时应构造 pending");

    let registry = Arc::new(Registry::unlimited());
    {
        let sec = registry.security();
        *sec.auth.write().unwrap_or_else(|e| e.into_inner()) =
            frpx_common::security::AuthProvider::Oidc(verifier.clone());
    }
    let (server_io, client_io) = tokio::io::duplex(64 * 1024);
    let conn = FrpConn::new(Box::pin(server_io), frpx_common::frp::WireVersion::V1);
    let task = tokio::spawn(handle_control(
        conn,
        frpx_common::frp::msg::Login::default(),
        "run-ok".into(),
        false,
        Default::default(),
        frpx_common::frp::WireVersion::V1,
        "127.0.0.1:41001".parse().unwrap(),
        frpx_common::security::Role::unrestricted(),
        Arc::new(ServerConfig::default()),
        registry.clone(),
        Some(pending),
    ));

    // 等登记 + 提交完成（同步段，不应等太久）。
    let mut ready = false;
    for _ in 0..200 {
        if registry.get("run-ok").is_some()
            && verifier.subject_for("run-ok").as_deref() == Some("bob")
        {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(ready, "成功登记后应能看到在线客户端与已提交的 OIDC 绑定");

    // 关闭对端控制连接：控制循环退出 → guard drop → 摘表 + 清绑定。
    drop(client_io);
    let _ = tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("控制任务应随对端关闭退出")
        .expect("控制任务不应 panic");
    assert!(
        registry.get("run-ok").is_none(),
        "会话退出后必须从在线表摘除"
    );
    assert_eq!(
        verifier.subject_for("run-ok"),
        None,
        "会话退出后 OIDC 绑定必须被清掉"
    );
}

/// ResumeResp 的代理名单 detail 超过单帧上限时必须按预算裁剪，而不是让
/// `send_nlink` 直接失败（否则续传成功路径会被一个"信息性"字段打断）。
#[test]
fn 续传回执名单按预算截断且不切字符() {
    let names: Vec<String> = (0..200)
        .map(|i| format!("user.{i}-{}", "代理".repeat(8)))
        .collect();
    let out = bounded_resume_detail(&names, 300);
    assert!(out.len() <= 300, "裁剪后必须落在预算内：{}", out.len());
    let text = String::from_utf8(out).expect("裁剪不能破坏 UTF-8");
    assert!(!text.is_empty());
    for line in text.lines() {
        assert!(
            names.iter().any(|n| n == line),
            "正常预算下应只保留完整的代理名：{line}"
        );
    }
    assert!(text.lines().count() < names.len(), "应当确实发生了截断");

    // 预算为 0：不能返回任何字节。
    assert!(bounded_resume_detail(&names, 0).is_empty());
    // 预算充足：完整名单，逐行一致。
    let full = bounded_resume_detail(&names, 1_000_000);
    assert_eq!(String::from_utf8(full).unwrap(), names.join("\n"));
    // 单个名字本身超过预算：保留合法 UTF-8 前缀，且不超过预算。
    let huge = vec!["代理名".repeat(100)];
    let out = bounded_resume_detail(&huge, 8);
    assert!(out.len() <= 8);
    assert!(std::str::from_utf8(&out).is_ok());
}

/// Round 5：`bandwidthLimitMode=server` 时 frps 的 relay 必须**真的**限速，
/// 且不能丢字节。用一条普通 TCP 风格的双向流（20KB 往返）在 40KB/s 下
/// 至少应耗时约 1 秒（40KB / 40KB/s）；不限流时回环几乎瞬时完成。
#[tokio::test]
async fn 服务端带宽限流真的生效且双向不丢字节() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let registry = Arc::new(Registry::unlimited());
    let rate = 40_000u64;
    let (user_server, mut user_client) = tokio::io::duplex(64 * 1024);
    let (work_server, work_client) = tokio::io::duplex(64 * 1024);

    let mut pending = test_pending("bw-server", None);
    pending.stream = Box::pin(user_server);
    pending.bandwidth_limiter = Some(Arc::new(frpx_common::throttle::SharedLimiter::new(rate)));
    let work = crate::pool::WorkItem::new(FrpConn::new(
        Box::pin(work_server),
        frpx_common::frp::WireVersion::V1,
    ));
    let registry_for_task = registry.clone();
    let bridge_task = tokio::spawn(async move { bridge(pending, work, &registry_for_task).await });

    let mut work_conn = FrpConn::new(Box::pin(work_client), frpx_common::frp::WireVersion::V1);
    match work_conn
        .recv_msg()
        .await
        .expect("读取 StartWorkConn")
        .expect("工作连接未关闭")
    {
        FrpMessage::StartWorkConn(m) => assert_eq!(m.proxy_name, "bw-server"),
        other => panic!("期望 StartWorkConn，得到 {}", other.name()),
    }
    let (stream, leftover) = work_conn.into_stream();
    let mut echo_stream = frpx_common::frp::stream::PrefixedStream::new(leftover, stream);
    let payload = vec![0x5Au8; 20_000];
    let echo_len = payload.len();
    let echo_task = tokio::spawn(async move {
        let mut buf = vec![0u8; echo_len];
        echo_stream
            .read_exact(&mut buf)
            .await
            .expect("echo 读取请求");
        echo_stream.write_all(&buf).await.expect("echo 写回响应");
        echo_stream.flush().await.expect("echo flush");
    });

    let t0 = Instant::now();
    user_client.write_all(&payload).await.expect("用户写入");
    let mut back = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(10), user_client.read_exact(&mut back))
        .await
        .expect("限流后 20KB 往返应在 10 秒内完成")
        .expect("读取回显失败");
    let elapsed = t0.elapsed();
    assert_eq!(back, payload, "限流路径不能丢字节或改写内容");
    assert!(
        elapsed >= Duration::from_millis(600),
        "40KB/s 下 20KB 往返（合计 40KB）应至少约 1 秒，实际 {elapsed:?} —— 服务端限流没生效？"
    );

    drop(user_client);
    echo_task.await.expect("echo 任务不应 panic");
    let r = tokio::time::timeout(Duration::from_secs(2), bridge_task)
        .await
        .expect("bridge 应在用户关闭后结束")
        .expect("bridge 任务不应 panic");
    assert!(r.is_ok(), "bridge 应正常返回：{r:?}");
}

// ==================================================================
// Round 6 登录前闸门 / NLink 身份密钥回归
// ==================================================================

/// 观察底层 TCP 是否读到 EOF / 错误的探针。
///
/// `MuxSession` 必须完整拥有底层流；套一层 `EofTap` 后，测试在会话仍被持有
/// （不能直接 read TCP）时也能判断服务端是否已经关闭整条 yamux 连接。
struct EofTap {
    inner: tokio::net::TcpStream,
    eof: Arc<std::sync::atomic::AtomicBool>,
}

impl AsyncRead for EofTap {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let r = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(r, std::task::Poll::Ready(Ok(()))) && buf.filled().len() == before {
            self.eof.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        if matches!(r, std::task::Poll::Ready(Err(_))) {
            self.eof.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        r
    }
}

impl AsyncWrite for EofTap {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// 连接服务端并返回带 EOF 探针的 `MuxSession`。
async fn open_eof_mux(
    port: u16,
) -> (
    frpx_common::frp::mux::MuxSession,
    Arc<std::sync::atomic::AtomicBool>,
) {
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect");
    let _ = tcp.set_nodelay(true);
    let eof = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let tap = EofTap {
        inner: tcp,
        eof: eof.clone(),
    };
    (
        frpx_common::frp::mux::MuxSession::new(Box::pin(tap), None),
        eof,
    )
}

/// 等服务端把当前在线客户端数清零（最多 `timeout`）。
async fn wait_client_count(registry: &Registry, want: usize, timeout: Duration) -> bool {
    tokio::time::timeout(timeout, async {
        while registry.client_count() != want {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .is_ok()
}

/// 等 EOF 探针变成 true（最多 `timeout`）。
async fn wait_eof(eof: &Arc<std::sync::atomic::AtomicBool>, timeout: Duration) -> bool {
    tokio::time::timeout(timeout, async {
        while !eof.load(std::sync::atomic::Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .is_ok()
}

/// OIDC-only（`auth.token` 为空）时，NLink 身份 / 续传令牌的 HMAC 密钥必须
/// 是每进程随机密钥，而不是公开的 `sha256("nlink-identity|")`。
///
/// 旧实现把空的 `effective_auth().token` 直接传给 `IdentityKey::derive`：
/// 任何知道 victim 的 run_id + OIDC subject 的人都能离线算出 HMAC，
/// 伪造工作连接身份令牌。
#[test]
fn oidc无token时_nlink身份与续传密钥使用随机密钥() {
    use frpx_common::{
        nlink::{
            session::{IdentityKey, ResumeKey},
            ConnectionId,
        },
        security::AuthMethod,
    };

    let mut cfg = ServerConfig::default();
    cfg.auth.method = AuthMethod::Oidc;
    cfg.auth.oidc.issuer = "https://idp.example".into();
    cfg.nlink.enable = true;
    cfg.nlink.features = vec!["identity".into(), "resume".into()];
    assert!(
        cfg.effective_auth().token.is_empty(),
        "OIDC-only 下 effective token 必须为空"
    );

    let now = std::time::SystemTime::now();
    let (run_id, user) = ("victim-run", "alice");
    let rt = super::startup::nlink_runtime_for(&cfg);

    // 旧密钥（空串派生）签出来的身份令牌不能被接受。
    let forged = IdentityKey::derive("").issue(run_id, user, Duration::from_secs(300), now);
    assert!(
        rt.identity.verify(&forged, run_id, user, now).is_err(),
        "空 token 公开密钥签出的身份令牌不能通过校验"
    );
    let issued = rt
        .identity
        .issue(run_id, user, Duration::from_secs(300), now);
    assert!(
        rt.identity.verify(&issued, run_id, user, now).is_ok(),
        "真实签发的身份令牌必须能通过校验"
    );

    // ResumeKey 同一个空串问题：空密钥签出的续传令牌也不能通过。
    let sid = ConnectionId::random();
    let forged_resume =
        ResumeKey::derive("").issue(sid, user, "client-1", Duration::from_secs(60), now);
    assert!(
        rt.resume_key
            .verify(&forged_resume, sid, user, "client-1", now)
            .is_err(),
        "空 token 公开密钥签出的续传令牌不能通过校验"
    );
    let issued_resume = rt
        .resume_key
        .issue(sid, user, "client-1", Duration::from_secs(60), now);
    assert!(rt
        .resume_key
        .verify(&issued_resume, sid, user, "client-1", now)
        .is_ok());

    // 每进程随机：两次构造出的密钥互不相同。
    let rt2 = super::startup::nlink_runtime_for(&cfg);
    assert!(
        rt2.identity.verify(&issued, run_id, user, now).is_err(),
        "两次启动应使用不同随机密钥，旧令牌不能跨实例验过"
    );

    // OIDC + auth.token 的混合部署仍从 token 派生（换 token 即吊销旧令牌）。
    cfg.auth.token = "shared-secret".into();
    let rt3 = super::startup::nlink_runtime_for(&cfg);
    let from_token =
        IdentityKey::derive("shared-secret").issue(run_id, user, Duration::from_secs(300), now);
    assert!(
        rt3.identity.verify(&from_token, run_id, user, now).is_ok(),
        "配置了 auth.token 时应继续从 token 派生"
    );
    assert!(
        rt3.identity.verify(&forged, run_id, user, now).is_err(),
        "配置了 auth.token 时空密钥签出的令牌不应通过"
    );
}

/// 登录前闸门的核心不变量：控制流握手返回 ≠ 已被 `Registry` 接纳。
/// `max_clients` 拒绝（`handle_control` 在 `registry.insert` 前返回 Err）时
/// 会话必须继续受 2 流预算约束；`note_admitted` 确认真正登记之后才免闸。
#[test]
fn 登录闸门在max_clients拒绝后继续计数并在登记后放开() {
    use super::conn::SessionLoginGate;

    let registry = Arc::new(Registry::new(ServerLimits {
        max_clients: 1,
        ..Default::default()
    }));
    let occupant = registry
        .insert(client_named("occupant", &registry))
        .expect("先占满 max_clients=1");

    let gate = SessionLoginGate::new();
    // 控制流握手通过：只记待定 run_id；此时尚未 registry.insert。
    gate.begin_control("rejected-run");
    assert!(
        !gate.is_logged_in(),
        "未登记进在线表的 run_id 不能算登录成功"
    );
    // 旧代码此时已置 authed=true，于是下面 3 条全放行（绕过 2 流预算）。
    assert!(gate.allow_stream(), "登录前第 1 条流应放行");
    assert!(gate.allow_stream(), "登录前第 2 条流应放行");
    assert!(
        !gate.allow_stream(),
        "登录前第 3 条流必须触发上限（否则 max_clients 拒绝的会话绕过预算）"
    );
    // handle_control 在登记前失败（max_clients 拒绝路径）⇒ 清掉待定项。
    gate.finish_control("rejected-run", false);
    assert!(!gate.is_logged_in());

    // 名额释放后，一个新会话真正被接纳 ⇒ 之后流免闸。
    drop(occupant);
    let admitted = client_named("admitted-run", &registry);
    let _guard = registry.insert(admitted).expect("名额已释放");
    gate.begin_control("admitted-run");
    gate.note_admitted("admitted-run");
    assert!(gate.is_logged_in(), "登记进在线表后应确认登录成功");
    for i in 0..10 {
        assert!(gate.allow_stream(), "登录后第 {i} 条流应免闸");
    }

    // handle_control 正常返回（Ok）也视为已登录（续传 / 断开场景）。
    let gate2 = SessionLoginGate::new();
    gate2.begin_control("resumed-run");
    gate2.finish_control("resumed-run", true);
    assert!(gate2.is_logged_in());
}

fn free_udp_port() -> u16 {
    let s = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind ephemeral udp");
    s.local_addr().expect("udp local_addr").port()
}

/// 通过真实 `serve_on` 起的标准 QUIC 监听：未登录时开 3 条停滞流必须关闭
/// 整条 QUIC 连接（官方 `prelogin_gate.go` 的 2 流上限）。
///
/// 旧实现只在 yamux 分支有闸门：QUIC 每条流单独 spawn，开 4 条、35 秒后
/// 会话仍然存活（见 round 6 审计 `cross-cutting.md`）。
#[tokio::test]
async fn quic_登录前超过两条流时关闭会话() {
    use frpx_common::frp::{quic, wire::MAGIC_V2};

    let qport = free_udp_port();
    let cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        token: "tok".into(),
        quic_bind_port: Some(qport),
        ..Default::default()
    };
    let registry = Arc::new(Registry::unlimited());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind tcp");
    let server = tokio::spawn(async move {
        let _ = super::serve_on(listener, Arc::new(cfg), registry).await;
    });
    let addr = SocketAddr::from(([127, 0, 0, 1], qport));
    let mut pair = None;
    for _ in 0..80 {
        if let Ok(p) = quic::connect_with_timeout(&addr, None, Duration::from_millis(300)).await {
            pair = Some(p);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (_endpoint, conn) = pair.expect("QUIC 监听应在超时内就绪");

    // 三条流各写 v2 魔术字后停滞（只发 7 字节：服务端按 8 字节探测，会等）。
    for _ in 0..3 {
        let (mut send, _recv) = conn.open_bi().await.expect("开流");
        send.write_all(MAGIC_V2).await.expect("写魔术字");
    }

    let closed = tokio::time::timeout(Duration::from_secs(5), conn.closed()).await;
    assert!(
        closed.is_ok(),
        "登录前第 3 条流应触发 2 流上限并关闭整条 QUIC 连接"
    );
    server.abort();
}

/// NLink 的独立 QUIC 监听（`frpx-nlink` ALPN）必须走同一套登录前闸门。
#[tokio::test]
async fn nlink_quic_登录前超过两条流时关闭会话() {
    use frpx_common::{
        frp::quic,
        nlink::{ALPN, MAGIC},
    };

    let qport = free_udp_port();
    let mut cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        token: "tok".into(),
        ..Default::default()
    };
    cfg.nlink.enable = true;
    cfg.nlink.features = vec!["quic".into()];
    cfg.nlink.quic_listen = format!("127.0.0.1:{qport}");
    let registry = Arc::new(Registry::unlimited());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind tcp");
    let server = tokio::spawn(async move {
        let _ = super::serve_on(listener, Arc::new(cfg), registry).await;
    });
    let addr = SocketAddr::from(([127, 0, 0, 1], qport));
    let mut pair = None;
    for _ in 0..80 {
        if let Ok(p) =
            quic::connect_with_timeout_alpn(&addr, None, ALPN, Duration::from_millis(300)).await
        {
            pair = Some(p);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (_endpoint, conn) = pair.expect("NLink QUIC 监听应在超时内就绪");

    for _ in 0..3 {
        let (mut send, _recv) = conn.open_bi().await.expect("开流");
        send.write_all(&MAGIC).await.expect("写 NLink 魔术字");
    }
    let closed = tokio::time::timeout(Duration::from_secs(5), conn.closed()).await;
    assert!(
        closed.is_ok(),
        "NLink QUIC 登录前第 3 条流也应触发上限并关闭连接"
    );
    server.abort();
}

/// 无流（或流一直不完成登录）的 QUIC 会话在登录期限到点后必须被关闭。
///
/// 用短阈值直接驱动 `serve_quic_connection_with`，避免测试等 30 秒。
#[tokio::test]
async fn quic_登录期限内未登录的空闲会话被关闭() {
    use frpx_common::frp::quic;

    let endpoint = quic::listen(&"127.0.0.1:0".parse().expect("addr"))
        .await
        .expect("listen");
    let addr = endpoint.local_addr().expect("local_addr");
    let server = tokio::spawn(async move {
        let incoming = endpoint.accept().await.expect("accept");
        let conn = incoming
            .accept()
            .expect("incoming")
            .await
            .expect("handshake");
        let peer = conn.remote_address();
        super::conn::serve_quic_connection_with(
            conn,
            peer,
            Arc::new(ServerConfig::default()),
            Arc::new(Registry::unlimited()),
            Duration::from_millis(300),
        )
        .await;
    });
    let (_ep, conn) = quic::connect_with_timeout(&addr, None, Duration::from_secs(3))
        .await
        .expect("connect");
    let closed = tokio::time::timeout(Duration::from_secs(5), conn.closed()).await;
    assert!(closed.is_ok(), "没有任何流的 QUIC 会话必须在登录期限后关闭");
    let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
}

/// 真实 yamux 会话：`max_clients` 满员导致登录被拒后，会话不能继续假装
/// 已认证 —— 后续未登录流仍受 2 流预算约束，超限即关闭会话。
///
/// 旧实现里握手一返回就 `session_authed=true`，`max_clients` 拒绝后该会话
/// 仍能以 `Bypassed` 无限开流、绕过 2 流/30 秒闸门与 `PREAUTH_MAX`。
#[tokio::test]
async fn yamux_max_clients拒绝后登录前流预算仍生效() {
    use frpx_common::{
        frp::{conn, mux::MuxSession, wire::MAGIC_V2, WireVersion},
        security::Credential,
    };
    use tokio::io::AsyncWriteExt;

    let cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        token: "tok".into(),
        tcp_mux: true,
        ..Default::default()
    };
    let registry = Arc::new(Registry::new(ServerLimits {
        max_clients: 1,
        ..Default::default()
    }));
    // 先把唯一名额占住：新登录会在 handle_control 的 registry.insert 处被拒。
    let occupant = registry
        .insert(client_named("occupant", &registry))
        .expect("先占满 max_clients=1");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind tcp");
    let addr = listener.local_addr().expect("local_addr");
    let server = tokio::spawn(async move {
        let _ = super::serve_on(listener, Arc::new(cfg), registry).await;
    });
    tokio::time::sleep(Duration::from_millis(80)).await;

    let tcp = tokio::net::TcpStream::connect(addr).await.expect("connect");
    let mux = MuxSession::new(Box::pin(tcp), None);
    let ctrl_stream = mux.open_stream().await.expect("开控制流");
    let (mut ctrl, _run_id, _, _) = conn::client_handshake(
        ctrl_stream,
        WireVersion::V2,
        &Credential::Token("tok".into()),
        "mc-client",
        "alice",
        &std::collections::HashMap::new(),
        0,
        Default::default(),
    )
    .await
    .expect("控制握手（认证）应通过，max_clients 在 handle_control 里才拒绝");

    // 读拒绝消息，确认确实走了 max_clients 拒绝路径（而不是登录成功）。
    let rejected = tokio::time::timeout(Duration::from_secs(2), ctrl.recv_msg())
        .await
        .expect("等待拒绝消息超时")
        .expect("读取拒绝消息失败");
    match rejected {
        Some(FrpMessage::NewProxyResp(resp)) => assert!(
            resp.error.contains("too many clients"),
            "应收到 max_clients 拒绝：{}",
            resp.error
        ),
        other => panic!("期望 max_clients 拒绝消息，得到 {other:?}"),
    }

    // 控制流已占 1 条登录前流；再开 2 条停滞流仍应被接纳（第 2、3 条）。
    let mut stalled = Vec::new();
    for _ in 0..2 {
        let mut s = mux.open_stream().await.expect("开停滞流");
        s.write_all(MAGIC_V2).await.expect("写魔术字");
        stalled.push(s);
    }
    tokio::time::sleep(Duration::from_millis(100)).await;

    // 第 3 条停滞流（总第 4 条）超过 2 流上限 ⇒ 服务端关闭会话。
    // 再开流 / 写数据触发 yamux 驱动感知接收端已关闭，之后 open_stream 失败。
    let mut closed = false;
    for _ in 0..20 {
        match tokio::time::timeout(Duration::from_millis(500), mux.open_stream()).await {
            Ok(Ok(mut s)) => {
                let _ = s.write_all(MAGIC_V2).await;
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            Ok(Err(_)) => {
                closed = true;
                break;
            }
            Err(_) => {}
        }
    }
    assert!(
        closed,
        "max_clients 拒绝后的会话超过登录前流预算时应被关闭（后续开流必须失败）"
    );
    drop(stalled);
    drop(occupant);
    server.abort();
}

// ==================================================================
// Round 27 F1/F2/F3/F5：登录闸门时序 + yamux 会话生命周期回归
// ==================================================================

/// 启一个仅供这些回归使用的真实 TCP 服务端（随机端口）。
async fn start_core_test_server(
    cfg: ServerConfig,
    registry: Arc<Registry>,
) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind tcp");
    let port = listener.local_addr().expect("local_addr").port();
    let server = tokio::spawn(async move {
        let _ = super::serve_on(listener, Arc::new(cfg), registry).await;
    });
    tokio::time::sleep(Duration::from_millis(80)).await;
    (port, server)
}

/// 在给定 mux 会话上做一次普通（非 NLink）v2 登录。
async fn login_plain_mux(
    mux: &frpx_common::frp::mux::MuxSession,
    previous_run_id: Option<&str>,
) -> (FrpConn, String) {
    use frpx_common::{
        frp::{conn, WireVersion},
        security::Credential,
    };
    let stream = tokio::time::timeout(Duration::from_secs(3), mux.open_stream())
        .await
        .expect("open_stream 超时")
        .expect("open_stream 失败");
    let (conn, run_id, _, _) = tokio::time::timeout(
        Duration::from_secs(5),
        conn::client_handshake_with_run_id(
            stream,
            WireVersion::V2,
            &Credential::Token("tok".into()),
            "r27-core-test",
            "alice",
            &std::collections::HashMap::new(),
            0,
            Default::default(),
            None,
            previous_run_id,
        ),
    )
    .await
    .expect("登录握手超时")
    .expect("登录握手失败");
    (conn, run_id)
}

/// Round 28 闸门状态机：
///
/// * `mark_login_resp(..., true)` 只提供 provisional 免闸；实际登记前失败
///   （`finish_control(false)`）必须回滚，后续流重新受 2 流预算约束；
/// * `note_admitted`（`handle_control` 真正 insert / reattach 后调用）之后即使
///   控制异常退出也算已登录，并关闭 yamux 会话；
/// * 未实际接纳的失败退出不关闭 yamux，保留会话给登录前预算（`max_clients`
///   拒绝契约；旧实现因 `committed` 残留会立即关会话）。
#[tokio::test]
async fn 登录闸门_未实际登记前不永久提交且可回滚() {
    use super::conn::SessionLoginGate;

    let (srv, _cli) = tokio::io::duplex(4096);
    let mut acc = frpx_common::frp::mux::serve(Box::pin(srv), None);
    let gate = SessionLoginGate::new_with_close(acc.close_handle());

    // 成功 LoginResp 已写：provisional 期间并发流免闸。
    gate.mark_login_resp("race-run", true);
    assert!(gate.is_logged_in(), "provisional 期间应免闸");
    for i in 0..10 {
        assert!(gate.allow_stream(), "provisional 期间第 {i} 条流应免闸");
    }

    // 实际登记前失败（如 may_admit 为真但 registry.insert 因并发 / 错误失败）。
    gate.finish_control("race-run", false);
    assert!(
        !gate.is_logged_in(),
        "未实际登记的成功 LoginResp 在控制失败后必须回滚，不能永久 committed"
    );
    assert!(gate.allow_stream(), "回滚后第 1 条登录前流应放行");
    assert!(gate.allow_stream(), "回滚后第 2 条登录前流应放行");
    assert!(
        !gate.allow_stream(),
        "回滚后仍受登录前 2 流预算约束（旧实现 committed 残留会无限放行）"
    );
    gate.on_control_task_end(Some("race-run"));
    let held = tokio::time::timeout(Duration::from_millis(200), acc.accept()).await;
    assert!(
        held.is_err(),
        "yamux 未实际接纳的控制失败退出不应关闭会话（要保留 2 流 / 30 秒预算）"
    );

    // 真正登记（note_admitted）后才算已登录；此后的失败退出仍关闭 yamux。
    gate.mark_login_resp("admitted-run", true);
    gate.note_admitted("admitted-run");
    assert!(gate.is_logged_in());
    gate.finish_control("admitted-run", false);
    assert!(
        gate.is_logged_in(),
        "已实际登记的控制即使异常退出也应算已登录"
    );
    gate.on_control_task_end(Some("admitted-run"));
    let end = tokio::time::timeout(Duration::from_secs(1), acc.accept())
        .await
        .expect("实际登记的控制退出后 accept 应立即返回");
    assert!(
        end.is_none(),
        "已实际登记的控制退出后必须立即关闭 yamux 会话"
    );
}

/// Round 28：provisional 到点不能直接杀会话；回滚后必须重新武装原 30s 截止
/// （否则 `may_admit` 失败后 yamux accept 循环会永久停在无截止的等待上）。
#[tokio::test]
async fn yamux_登录闸门provisional超时回滚后重新武装截止() {
    use super::conn::{wait_next_mux_stream, NextMuxStream, SessionLoginGate};

    let (srv, _cli) = tokio::io::duplex(4096);
    let mut acc = frpx_common::frp::mux::serve(Box::pin(srv), None);
    let gate = SessionLoginGate::new_with_close(acc.close_handle());
    gate.mark_login_resp("late-register", true);
    let short_deadline = tokio::time::Instant::now() + Duration::from_millis(60);

    // 到点时仍只是 provisional：返回 ProvisionalTimeout（调用方会解除截止，
    // 暂不杀会话）。
    let mut provisional_timeout = false;
    for _ in 0..8 {
        match wait_next_mux_stream(&mut acc, &gate, short_deadline, true).await {
            NextMuxStream::GateChanged => continue,
            NextMuxStream::ProvisionalTimeout => {
                provisional_timeout = true;
                break;
            }
            NextMuxStream::Stream(_) => panic!("会话不应交出流"),
            NextMuxStream::Timeout => panic!("provisional 到点不应直接关闭会话"),
        }
    }
    assert!(
        provisional_timeout,
        "provisional 到点应返回 ProvisionalTimeout"
    );

    // 实际登记前失败 → 回滚；原 deadline 已过，重新武装后应立刻 Timeout。
    gate.finish_control("late-register", false);
    assert!(!gate.is_logged_in(), "回滚后不得保持已登录");
    let timed_out = tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            match wait_next_mux_stream(&mut acc, &gate, short_deadline, true).await {
                NextMuxStream::GateChanged => continue,
                other => return matches!(other, NextMuxStream::Timeout),
            }
        }
    })
    .await;
    assert!(
        timed_out.unwrap_or(false),
        "回滚后应重新按原截止时间判断，并在已超时时返回 Timeout"
    );
}

/// Round 27 F1：控制连接退出后，旧 yamux TCP 必须立即关闭，不能等 30s 空闲
/// 看门狗，也不能继续接受新的控制登录。
#[tokio::test]
async fn yamux_控制退出后旧会话立即关闭() {
    let cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        token: "tok".into(),
        tcp_mux: true,
        ..Default::default()
    };
    let registry = Arc::new(Registry::unlimited());
    let (port, server) = start_core_test_server(cfg, registry.clone()).await;
    let (mux, eof) = open_eof_mux(port).await;
    let (ctrl, run_id) = login_plain_mux(&mux, None).await;
    assert!(!run_id.is_empty());
    assert!(
        wait_client_count(&registry, 1, Duration::from_secs(2)).await,
        "登录后应进入在线表"
    );

    drop(ctrl);
    assert!(
        wait_client_count(&registry, 0, Duration::from_secs(2)).await,
        "控制退出后应摘掉在线客户端"
    );
    assert!(
        wait_eof(&eof, Duration::from_secs(2)).await,
        "控制退出后旧 yamux TCP 必须立即关闭（旧实现会留到 ~30s 空闲超时）"
    );
    server.abort();
}

/// Round 27 F1：同 run_id 的控制替换后，旧 yamux 会话立即关闭，而新会话仍
/// 可用（不能误关新控制）。
#[tokio::test]
async fn yamux_同run_id替换后旧会话立即关闭新会话仍可用() {
    use frpx_common::frp::msg::{FrpMessage, Ping};

    let cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        token: "tok".into(),
        tcp_mux: true,
        ..Default::default()
    };
    let registry = Arc::new(Registry::unlimited());
    let (port, server) = start_core_test_server(cfg, registry.clone()).await;

    let (mux1, eof1) = open_eof_mux(port).await;
    let (ctrl1, run_id) = login_plain_mux(&mux1, None).await;
    assert!(wait_client_count(&registry, 1, Duration::from_secs(2)).await);

    let (mux2, eof2) = open_eof_mux(port).await;
    let (mut ctrl2, run_id2) = login_plain_mux(&mux2, Some(&run_id)).await;
    assert_eq!(run_id, run_id2, "替换登录应沿用同一 run_id");
    assert!(
        wait_eof(&eof1, Duration::from_secs(2)).await,
        "被替换的旧 yamux 会话必须立即关闭"
    );
    assert!(
        !eof2.load(std::sync::atomic::Ordering::SeqCst),
        "新 yamux 会话不能被旧控制的退出误关"
    );
    assert_eq!(
        registry.client_count(),
        1,
        "run_id 替换后仍应只有一个在线客户端"
    );

    let pong = tokio::time::timeout(Duration::from_secs(2), async {
        if ctrl2
            .send_msg(&FrpMessage::Ping(Ping::default()))
            .await
            .is_err()
        {
            return false;
        }
        loop {
            match ctrl2.recv_msg().await {
                Ok(Some(FrpMessage::Pong(_))) => return true,
                Ok(Some(_)) => continue,
                _ => return false,
            }
        }
    })
    .await
    .unwrap_or(false);
    assert!(pong, "新控制连接应仍能 Ping/Pong");

    drop((ctrl1, ctrl2));
    server.abort();
}

/// Round 27 F3：登录前第 3 条流触发 2 流上限后，yamux 会话必须立刻关闭
/// （旧实现只 break 接受循环，TCP 还要等 ~30s 空闲 / 握手超时）。
#[tokio::test]
async fn yamux_登录前第三条流立即关闭会话() {
    use frpx_common::frp::wire::MAGIC_V2;
    use tokio::io::AsyncWriteExt;

    let cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        token: "tok".into(),
        tcp_mux: true,
        ..Default::default()
    };
    let registry = Arc::new(Registry::unlimited());
    let (port, server) = start_core_test_server(cfg, registry.clone()).await;
    let (mux, eof) = open_eof_mux(port).await;

    let mut s1 = mux.open_stream().await.expect("s1");
    s1.write_all(MAGIC_V2).await.expect("写 s1 魔术字");
    let mut s2 = mux.open_stream().await.expect("s2");
    s2.write_all(MAGIC_V2).await.expect("写 s2 魔术字");
    tokio::time::sleep(Duration::from_millis(150)).await;
    let mut s3 = mux.open_stream().await.expect("s3");
    s3.write_all(MAGIC_V2).await.expect("写 s3 魔术字");

    assert!(
        wait_eof(&eof, Duration::from_secs(2)).await,
        "登录前第 3 条流后应立刻关闭 yamux 会话（旧实现要等 ~30s）"
    );
    drop((s1, s2, s3, mux, eof));
    server.abort();
}

/// Round 27 F5：新 mux 会话上的一条工作连接不能把整条会话标成"已登录"，
/// 否则登录前 2 流 / 30 秒网关就被绕过（官方只在控制登录时 `markLoggedIn`）。
#[tokio::test]
async fn yamux_工作连接不替代控制登录置位登录闸门() {
    use frpx_common::{
        frp::{
            conn,
            msg::{FrpMessage, NewWorkConn},
            wire::MAGIC_V2,
            WireVersion,
        },
        security::Credential,
    };
    use tokio::io::AsyncWriteExt;

    let cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        token: "tok".into(),
        tcp_mux: true,
        ..Default::default()
    };
    let registry = Arc::new(Registry::unlimited());
    let (port, server) = start_core_test_server(cfg, registry.clone()).await;

    // victim：默认 FrpxCaps（不要求 workConnCred，官方 frpc 风格，空凭证走同源 IP）。
    let (victim_mux, _victim_eof) = open_eof_mux(port).await;
    let vstream = victim_mux.open_stream().await.expect("victim 控制流");
    let (victim_ctrl, run_id, _, _) = tokio::time::timeout(
        Duration::from_secs(5),
        conn::client_handshake(
            vstream,
            WireVersion::V2,
            &Credential::Token("tok".into()),
            "r27-victim",
            "alice",
            &std::collections::HashMap::new(),
            0,
            Default::default(),
        ),
    )
    .await
    .expect("victim 登录超时")
    .expect("victim 登录应成功");
    assert!(wait_client_count(&registry, 1, Duration::from_secs(2)).await);

    // 攻击者：全新的 mux 会话，先送一条空凭证 work conn（同源 IP 回退，合法）。
    let (att_mux, att_eof) = open_eof_mux(port).await;
    let mut work_stream = att_mux.open_stream().await.expect("work 流");
    work_stream.write_all(MAGIC_V2).await.expect("写 v2 魔术字");
    let mut work_conn = FrpConn::new(work_stream, WireVersion::V2);
    work_conn
        .send_msg(&FrpMessage::NewWorkConn(NewWorkConn {
            run_id: run_id.clone(),
            ..Default::default()
        }))
        .await
        .expect("发送 NewWorkConn");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !att_eof.load(std::sync::atomic::Ordering::SeqCst),
        "work conn 握手不应关闭新会话"
    );

    // work 流已占 1 条登录前额度；再开 3 条停滞流，第 3 条（总第 4 条）应触发
    // 上限并立即关闭会话。旧实现 `mark_authed()` 后这里会一直放行。
    let mut stalled = Vec::new();
    for _ in 0..3 {
        let mut s = att_mux.open_stream().await.expect("停滞流");
        s.write_all(MAGIC_V2).await.expect("写魔术字");
        stalled.push(s);
    }
    assert!(
        wait_eof(&att_eof, Duration::from_secs(2)).await,
        "work 连接不能把新会话标成已登录；登录前超限后应立即关闭会话"
    );
    assert_eq!(
        registry.client_count(),
        1,
        "victim 的在线会话不应被攻击者会话的关闭影响"
    );

    drop((stalled, work_conn, victim_ctrl, att_mux, victim_mux));
    server.abort();
}

/// Round 27 F2：NLink 登录后客户端立刻并发打开多条流，不能把后 LoginResp
/// 的流误算为登录前流（旧实现第 3 条就杀 accept 循环，control 变僵尸）。
#[cfg(feature = "nlink")]
#[tokio::test]
async fn yamux_登录resp后并发流不再误触登录前上限() {
    use frpx_common::{
        frp::{conn, WireVersion},
        nlink::{
            frame::Preamble, Caps, ConnectionId, CAP_IDENTITY, CAP_RESUME, CAP_RESUME_COMMIT_V2,
            CAP_RESUME_TOKEN, CAP_TRACE, FLAG_RESUME,
        },
        security::Credential,
    };
    use tokio::io::AsyncWriteExt;

    let mut cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        token: "tok".into(),
        tcp_mux: true,
        ..Default::default()
    };
    cfg.nlink.enable = true;
    cfg.nlink.features = vec!["identity".into(), "resume".into(), "trace".into()];
    let registry = Arc::new(Registry::unlimited());
    let (port, server) = start_core_test_server(cfg, registry.clone()).await;

    for attempt in 0..3 {
        let (mux, eof) = open_eof_mux(port).await;
        let ctrl_stream = mux.open_stream().await.expect("开控制流");
        let caps = Caps::new(
            CAP_IDENTITY | CAP_RESUME | CAP_RESUME_COMMIT_V2 | CAP_RESUME_TOKEN | CAP_TRACE,
        );
        let mut pre = Preamble::new(caps, ConnectionId::random());
        pre.flags |= FLAG_RESUME;
        let (ctrl, run_id, _, _) = tokio::time::timeout(
            Duration::from_secs(5),
            conn::client_handshake_with_run_id(
                ctrl_stream,
                WireVersion::V2,
                &Credential::Token("tok".into()),
                "r27-postlogin-storm",
                "alice",
                &std::collections::HashMap::new(),
                0,
                Default::default(),
                Some(pre),
                None,
            ),
        )
        .await
        .expect("NLink 登录握手超时")
        .expect("NLink 登录应成功");

        // 客户端一读到 LoginResp 就并发开流（旧实现：control 占 1 条，这些流
        // 再数 2 条就超限，第 3 条把 accept 循环 break 掉 → 控制僵尸）。
        let mut tasks = Vec::new();
        for _ in 0..4 {
            let m = mux.clone();
            tasks.push(tokio::spawn(async move {
                if let Ok(Ok(mut s)) =
                    tokio::time::timeout(Duration::from_secs(2), m.open_stream()).await
                {
                    let _ = s.write_all(&[0u8; 9]).await;
                    tokio::time::sleep(Duration::from_secs(10)).await;
                }
            }));
        }
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(
            !eof.load(std::sync::atomic::Ordering::SeqCst),
            "第 {attempt} 次：登录后的并发流不得关闭 yamux 会话"
        );
        assert_eq!(
            registry.client_count(),
            1,
            "第 {attempt} 次：原控制会话必须仍在线"
        );

        // accept 循环必须还活着：新流可以完成一次新的登录。
        let new_stream = tokio::time::timeout(Duration::from_secs(3), mux.open_stream())
            .await
            .unwrap_or_else(|_| panic!("第 {attempt} 次：旧 session 应仍能开流"))
            .unwrap_or_else(|e| panic!("第 {attempt} 次：开新流失败：{e}"));
        let (new_ctrl, new_run_id, _, _) = tokio::time::timeout(
            Duration::from_secs(3),
            conn::client_handshake_with_run_id(
                new_stream,
                WireVersion::V2,
                &Credential::Token("tok".into()),
                "r27-postlogin-probe",
                "alice",
                &std::collections::HashMap::new(),
                0,
                Default::default(),
                None,
                None,
            ),
        )
        .await
        .unwrap_or_else(|_| panic!("第 {attempt} 次：新流登录超时（accept 循环可能已死）"))
        .unwrap_or_else(|e| panic!("第 {attempt} 次：新流登录失败：{e}"));
        assert!(!new_run_id.is_empty());
        assert!(!run_id.is_empty());
        drop(new_ctrl);

        drop(ctrl);
        for t in tasks {
            t.abort();
        }
        let _ = wait_client_count(&registry, 0, Duration::from_secs(2)).await;
        drop(mux);
    }
    server.abort();
}

/// Round 28：`may_admit=true` 来自 NLink `resume_requested`，但实际 `insert`
/// 因 `max_clients` 失败——旧实现把 gate 永久 committed 并在控制退出时关闭
/// yamux 会话；现在必须回滚，保留会话继续按 2 流登录前预算计数。
#[cfg(feature = "nlink")]
#[tokio::test]
async fn yamux_nlink续传被拒后仍受登录前流预算约束() {
    use frpx_common::{
        frp::{conn, msg::FrpMessage, wire::MAGIC_V2, WireVersion},
        nlink::{frame::Preamble, Caps, ConnectionId, CAP_RESUME, FLAG_RESUME},
        security::Credential,
    };
    use tokio::io::AsyncWriteExt;

    let mut cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        token: "tok".into(),
        tcp_mux: true,
        ..Default::default()
    };
    cfg.nlink.enable = true;
    cfg.nlink.features = vec!["resume".into()];
    let registry = Arc::new(Registry::new(ServerLimits {
        max_clients: 1,
        ..Default::default()
    }));
    let occupant = registry
        .insert(client_named("occupant", &registry))
        .expect("先占满 max_clients=1");
    let (port, server) = start_core_test_server(cfg, registry.clone()).await;

    let (mux, eof) = open_eof_mux(port).await;
    let ctrl_stream = mux.open_stream().await.expect("开控制流");
    let mut pre = Preamble::new(Caps::new(CAP_RESUME), ConnectionId::random());
    pre.flags |= FLAG_RESUME;
    let (mut ctrl, _run_id, _, _) = tokio::time::timeout(
        Duration::from_secs(5),
        conn::client_handshake_with_run_id(
            ctrl_stream,
            WireVersion::V2,
            &Credential::Token("tok".into()),
            "r28-resume-rejected",
            "alice",
            &std::collections::HashMap::new(),
            0,
            Default::default(),
            Some(pre),
            None,
        ),
    )
    .await
    .expect("握手超时")
    .expect("认证 / 授权应通过（max_clients 在 handle_control 内拒绝）");

    // 读拒绝消息；NLink ResumeResp 会被 recv_msg 收入 inbox 并继续读。
    let rejected = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match ctrl.recv_msg().await {
                Ok(Some(FrpMessage::NewProxyResp(resp))) => return resp,
                Ok(Some(_)) => continue,
                other => panic!("等待 max_clients 拒绝时连接结束：{other:?}"),
            }
        }
    })
    .await
    .expect("等待 max_clients 拒绝超时");
    assert!(
        rejected.error.contains("too many clients"),
        "应收到 max_clients 拒绝：{}",
        rejected.error
    );

    // 关键：may_admit=true 但实际登记失败后 gate 必须回滚，且 yamux 会话保留。
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !eof.load(std::sync::atomic::Ordering::SeqCst),
        "NLink 续传被 max_clients 拒绝后，yamux 会话应保留给 2 流登录前预算（旧实现会立即关闭）"
    );

    // control 流已占 1 条登录前额度；再开 2 条停滞流 → 第 2 条触发上限并关闭。
    let mut stalled = Vec::new();
    for _ in 0..2 {
        let mut s = mux.open_stream().await.expect("停滞流");
        s.write_all(MAGIC_V2).await.expect("写魔术字");
        stalled.push(s);
    }
    assert!(
        wait_eof(&eof, Duration::from_secs(2)).await,
        "回滚后超过登录前 2 流预算应立即关闭 yamux 会话"
    );
    drop((stalled, ctrl, occupant, mux, eof));
    server.abort();
}

/// Round 28：QUIC 控制连接正常退出后整条 QUIC 连接必须关闭。旧实现 gate 没有
/// 关闭句柄，`handle_control` 退出后 gate 永久已登录（无 30 秒截止、流无限）。
#[tokio::test]
async fn quic_控制退出后关闭整条会话() {
    use frpx_common::{
        frp::{conn, quic, WireVersion},
        security::Credential,
    };

    let qport = free_udp_port();
    let cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        token: "tok".into(),
        quic_bind_port: Some(qport),
        ..Default::default()
    };
    let registry = Arc::new(Registry::unlimited());
    let server_registry = registry.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind tcp");
    let server = tokio::spawn(async move {
        let _ = super::serve_on(listener, Arc::new(cfg), server_registry).await;
    });
    let addr = SocketAddr::from(([127, 0, 0, 1], qport));
    let mut pair = None;
    for _ in 0..80 {
        if let Ok(p) = quic::connect_with_timeout(&addr, None, Duration::from_millis(300)).await {
            pair = Some(p);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (_endpoint, qconn) = pair.expect("QUIC 监听应在超时内就绪");
    let (send, recv) = qconn.open_bi().await.expect("开控制流");
    let stream: BoxStream = Box::pin(quic::QuicStream::new(send, recv));
    let (ctrl, _run_id, _, _) = tokio::time::timeout(
        Duration::from_secs(5),
        conn::client_handshake(
            stream,
            WireVersion::V2,
            &Credential::Token("tok".into()),
            "r28-quic-control",
            "alice",
            &std::collections::HashMap::new(),
            0,
            Default::default(),
        ),
    )
    .await
    .expect("QUIC 登录握手超时")
    .expect("QUIC 登录应成功");
    assert!(wait_client_count(&registry, 1, Duration::from_secs(2)).await);

    drop(ctrl);
    assert!(wait_client_count(&registry, 0, Duration::from_secs(2)).await);
    let closed = tokio::time::timeout(Duration::from_secs(2), qconn.closed()).await;
    assert!(
        closed.is_ok(),
        "QUIC 控制退出后整条 QUIC 连接必须关闭（旧实现 gate 永久已登录、连接悬空）"
    );
    server.abort();
}

/// Round 28：QUIC 控制登录被 `max_clients` 拒绝后必须关闭整条 QUIC 连接
/// （不能只丢控制流，把 gate 留在半登录 / 无截止状态）。
#[tokio::test]
async fn quic_登录被max_clients拒绝后关闭会话() {
    use frpx_common::{
        frp::{conn, msg::FrpMessage, quic, WireVersion},
        security::Credential,
    };

    let qport = free_udp_port();
    let cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        token: "tok".into(),
        quic_bind_port: Some(qport),
        ..Default::default()
    };
    let registry = Arc::new(Registry::new(ServerLimits {
        max_clients: 1,
        ..Default::default()
    }));
    let occupant = registry
        .insert(client_named("occupant", &registry))
        .expect("先占满 max_clients=1");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind tcp");
    let server = tokio::spawn(async move {
        let _ = super::serve_on(listener, Arc::new(cfg), registry).await;
    });
    let addr = SocketAddr::from(([127, 0, 0, 1], qport));
    let mut pair = None;
    for _ in 0..80 {
        if let Ok(p) = quic::connect_with_timeout(&addr, None, Duration::from_millis(300)).await {
            pair = Some(p);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let (_endpoint, qconn) = pair.expect("QUIC 监听应在超时内就绪");
    let (send, recv) = qconn.open_bi().await.expect("开控制流");
    let stream: BoxStream = Box::pin(quic::QuicStream::new(send, recv));
    let (mut ctrl, _run_id, _, _) = tokio::time::timeout(
        Duration::from_secs(5),
        conn::client_handshake(
            stream,
            WireVersion::V2,
            &Credential::Token("tok".into()),
            "r28-quic-rejected",
            "alice",
            &std::collections::HashMap::new(),
            0,
            Default::default(),
        ),
    )
    .await
    .expect("QUIC 登录握手超时")
    .expect("认证 / 授权应通过（max_clients 在 handle_control 内拒绝）");

    let rejected = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            match ctrl.recv_msg().await {
                Ok(Some(FrpMessage::NewProxyResp(resp))) => return resp,
                Ok(Some(_)) => continue,
                other => panic!("等待 max_clients 拒绝时连接结束：{other:?}"),
            }
        }
    })
    .await
    .expect("等待 max_clients 拒绝超时");
    assert!(
        rejected.error.contains("too many clients"),
        "应收到 max_clients 拒绝：{}",
        rejected.error
    );
    drop(ctrl);

    let closed = tokio::time::timeout(Duration::from_secs(2), qconn.closed()).await;
    assert!(
        closed.is_ok(),
        "被 max_clients 拒绝的 QUIC 控制连接应关闭整条 QUIC 会话"
    );
    drop(occupant);
    server.abort();
}

/// Round 28：QUIC gate 在 provisional 失败后回滚，并通过 `conn.close(...)`
/// 关闭整条连接（不留下永久已登录 / 无截止的 QUIC 会话）。
#[tokio::test]
async fn 登录闸门_quic未接纳控制失败关闭连接() {
    use super::conn::SessionLoginGate;
    use frpx_common::frp::quic;

    let endpoint = quic::listen(&"127.0.0.1:0".parse().expect("addr"))
        .await
        .expect("listen");
    let addr = endpoint.local_addr().expect("local_addr");
    let server = tokio::spawn(async move {
        let incoming = endpoint.accept().await.expect("accept");
        incoming
            .accept()
            .expect("incoming")
            .await
            .expect("handshake")
    });
    let (_client_ep, client_conn) = quic::connect_with_timeout(&addr, None, Duration::from_secs(3))
        .await
        .expect("connect");
    let server_conn = server.await.expect("server task");

    let gate = SessionLoginGate::new_with_quic_close(server_conn);
    gate.mark_login_resp("rejected-quic", true);
    assert!(gate.is_logged_in(), "provisional 期间 QUIC gate 应临时免闸");
    gate.finish_control("rejected-quic", false);
    assert!(
        !gate.is_logged_in(),
        "未实际登记的控制失败必须回滚 QUIC gate（旧实现永久已登录）"
    );
    gate.on_control_task_end(Some("rejected-quic"));
    let closed = tokio::time::timeout(Duration::from_secs(2), client_conn.closed()).await;
    assert!(
        closed.is_ok(),
        "QUIC gate 未接纳控制失败时应 conn.close 整条连接"
    );
}

/// Round 28 review：同一条 QUIC 连接上两条已接纳控制流（NLink 多路复用）时，
/// 先结束的一条不能把仍在运行的会话一起关掉；最后一条结束后宽限到期才关闭。
#[tokio::test]
async fn quic_多控制流_先结束一条不能关掉仍在运行的另一条() {
    use super::conn::SessionLoginGate;
    use frpx_common::frp::quic;

    let endpoint = quic::listen(&"127.0.0.1:0".parse().expect("addr"))
        .await
        .expect("listen");
    let addr = endpoint.local_addr().expect("local_addr");
    let server = tokio::spawn(async move {
        let incoming = endpoint.accept().await.expect("accept");
        incoming
            .accept()
            .expect("incoming")
            .await
            .expect("handshake")
    });
    let (_client_ep, client_conn) = quic::connect_with_timeout(&addr, None, Duration::from_secs(3))
        .await
        .expect("connect");
    let server_conn = server.await.expect("server task");
    let gate = SessionLoginGate::new_with_quic_close(server_conn);
    for id in ["ctrl-a", "ctrl-b"] {
        gate.begin_control(id);
        gate.mark_login_resp(id, true);
        gate.note_admitted(id);
    }
    gate.finish_control("ctrl-a", true);
    gate.on_control_task_end(Some("ctrl-a"));
    tokio::time::sleep(Duration::from_millis(1300)).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(100), client_conn.closed())
            .await
            .is_err(),
        "另一条已接纳控制流仍存活时，共享 QUIC 连接不能被宽限定时器关闭"
    );
    gate.finish_control("ctrl-b", true);
    gate.on_control_task_end(Some("ctrl-b"));
    assert!(
        tokio::time::timeout(Duration::from_secs(2), client_conn.closed())
            .await
            .is_ok(),
        "最后一条控制流结束后，宽限期到点应关闭整条 QUIC 连接"
    );
}

/// Round 21 x25/x44：OIDC 无 `sub` token 走**真实接入路径**（`handle_frp_stream`
/// → 握手 → `sec.role_for` → `handle_control` → `ClientState`）。
///
/// `Login.user = "admin"` 是客户端自报值；令牌验签后的 subject 是空串。
/// RBAC 里 `admin` 角色（`users = ["admin"]`，`allowManage = true`）与
/// 通配角色 `anyone`（`users = ["*"]`，`allowManage = false`）并存且
/// `denyUnknown = true`：
///
/// * 旧行为（空 subject 回退 `Login.user`）：命中 admin，`user = "admin"`、
///   `allow_manage = true`；
/// * 修复后：只能由 `users = ["*"]` 显式放行，`user = ""`（已验证 subject）、
///   `allow_manage = false`。
///
/// 断言到 `ClientState.user` 是有意的：`allowUsers` 访客校验、`{user}.`
/// 线上命名空间与审计读的都是这个字段，不能是客户端自报值。
#[tokio::test]
async fn oidc_空_sub_登录后_session_user_是已验证_sub_不是自报_admin() {
    use frpx_common::{
        auth::oidc::{OidcVerifier, ServerOidcConfig},
        frp::{conn, WireVersion},
        security::{AuthMethod, AuthProvider, Credential, RoleConfig},
    };
    use std::collections::HashMap;

    let verifier = OidcVerifier::new(ServerOidcConfig {
        issuer: "https://idp.test".into(),
        ..Default::default()
    })
    .expect("构造 OIDC verifier");
    let token = verifier.issue_token_for_test(""); // 已验证 subject 为空

    let mut cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        deny_unknown: true,
        roles: vec![
            RoleConfig {
                name: "admin".into(),
                users: vec!["admin".into()],
                allow_manage: true,
                ..Default::default()
            },
            RoleConfig {
                name: "anyone".into(),
                users: vec!["*".into()],
                allow_manage: false,
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    cfg.auth.method = AuthMethod::Oidc;
    cfg.auth.oidc.issuer = "https://idp.test".into();
    let cfg = Arc::new(cfg);

    let registry = Arc::new(Registry::unlimited());
    // `from_config` 的 OIDC 初始是 OidcUnavailable（JWKS 尚未拉取）；测试里
    // 用 `issue_token_for_test` 已装好测试 JWKS 的 verifier 直接替换。
    let sec = crate::guard::SecurityContext::from_config(&cfg).expect("安全上下文");
    *sec.auth.write().unwrap_or_else(|e| e.into_inner()) = AuthProvider::Oidc(verifier.clone());
    registry.set_security(Arc::new(sec));

    let (server_io, client_io) = tokio::io::duplex(64 * 1024);
    let server = tokio::spawn(super::conn::handle_frp_stream(
        Box::pin(server_io),
        "127.0.0.1:41000".parse().unwrap(),
        cfg.clone(),
        registry.clone(),
        super::preauth::PreauthSlot::Deferred,
        None,
        None,
    ));

    let (client, run_id, _, _) = conn::client_handshake(
        Box::pin(client_io),
        WireVersion::V1,
        &Credential::Oidc {
            access_token: token,
            token: String::new(),
        },
        "cid",
        "admin", // 客户端自报值，非验签结果
        &HashMap::new(),
        0,
        Default::default(),
    )
    .await
    .expect("空 sub + users=[\"*\"] 角色应允许登录");

    // 等待 handle_control 把会话登记进 registry（成功登录后是同步段）。
    let mut found = None;
    for _ in 0..200 {
        if let Some(c) = registry.get(&run_id) {
            found = Some(c);
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let client_state = found.expect("登录成功后应登记到 registry");
    assert_eq!(
        client_state.user, "",
        "ClientState.user 必须是已验证的空 sub，不能是客户端自报的 admin"
    );
    assert!(
        !client_state.allow_manage(),
        "命中的应是 users=[\"*\"] 的 anyone 角色（allowManage=false），而不是 admin 角色"
    );

    // 关掉控制连接，让 handle_frp_stream 退出，避免遗留任务。
    drop(client);
    let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
}

// ---------------------------------------------------------------------------
// Round 28 NS+OC：OIDC 官方客户端线上名（`{user}.` 前缀）互操作
// ---------------------------------------------------------------------------

fn free_loopback_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").expect("取临时端口");
    let p = l.local_addr().unwrap().port();
    drop(l);
    p
}

/// 起一个已过 OIDC 认证的 `handle_control` 控制会话（跳过握手以单独测线上名
/// 归一化）。`login_user` 是 OIDC 认证后**生效**的 `Login.user`（即 subject）；
/// `frpx` 为 `Some` 模拟 FrpX 客户端，`None` 模拟官方 frpc（不发 `_frpx`）。
#[allow(clippy::type_complexity)]
async fn spawn_oidc_control_for_wire_test(
    run_id: &str,
    login_user: &str,
    frpx: Option<frpx_common::frp::msg::FrpxCaps>,
) -> (
    Arc<ClientState>,
    FrpConn,
    tokio::task::JoinHandle<Result<()>>,
) {
    use frpx_common::{
        auth::oidc::{OidcVerifier, ServerOidcConfig},
        security::{AuthMethod, AuthProvider, Role},
    };

    let mut cfg = ServerConfig::default();
    cfg.auth.method = AuthMethod::Oidc;
    cfg.auth.oidc.issuer = "https://idp.test".into();
    let cfg = Arc::new(cfg);
    let registry = Arc::new(Registry::unlimited());
    let verifier = OidcVerifier::new(ServerOidcConfig {
        issuer: "https://idp.test".into(),
        ..Default::default()
    })
    .expect("构造 OIDC verifier");
    let sec = crate::guard::SecurityContext::from_config(&cfg).expect("安全上下文");
    *sec.auth.write().unwrap_or_else(|e| e.into_inner()) = AuthProvider::Oidc(verifier);
    registry.set_security(Arc::new(sec));

    let (server_io, client_io) = tokio::io::duplex(128 * 1024);
    let server = FrpConn::new(Box::pin(server_io), frpx_common::frp::WireVersion::V1);
    let client = FrpConn::new(Box::pin(client_io), frpx_common::frp::WireVersion::V1);
    let login = frpx_common::frp::msg::Login {
        user: login_user.into(),
        client_id: format!("cid-{run_id}"),
        frpx,
        ..Default::default()
    };
    let task = tokio::spawn(handle_control(
        server,
        login,
        run_id.to_string(),
        false,
        Default::default(),
        frpx_common::frp::WireVersion::V1,
        "127.0.0.1:40000".parse().unwrap(),
        Role::unrestricted(),
        cfg,
        registry.clone(),
        None,
    ));

    for _ in 0..400 {
        if let Some(c) = registry.get(run_id) {
            return (c, client, task);
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("OIDC 会话 `{run_id}` 未在超时内登记");
}

async fn recv_new_proxy_resp(client: &mut FrpConn) -> frpx_common::frp::msg::NewProxyResp {
    let msg = tokio::time::timeout(Duration::from_secs(3), client.recv_msg())
        .await
        .expect("等待 NewProxyResp 超时")
        .expect("读取 NewProxyResp 失败")
        .expect("应收到 NewProxyResp");
    match msg {
        FrpMessage::NewProxyResp(r) => r,
        other => panic!("期望 NewProxyResp，收到 {}", other.name()),
    }
}

/// **NS+OC（官方 frpc + FrpX OIDC 服务端）**：官方 frpc 在 OIDC 下仍按自己
/// 配置的顶层 `user` 拼线上名（默认空 ⇒ `echo`），且不认 `LoginResp.user`。
/// FrpX 服务端把 `Login.user` 覆盖成 subject 后，不能用 subject 给线上名补
/// 前缀；否则 `NewProxyResp.proxy_name` 变成 `subject.echo`，官方 frpc
/// 的 `StartProxy("subject.echo")` 找不到本地 `echo` ⇒ 隧道无数据。
#[tokio::test]
async fn oidc_官方客户端线上名不能被_sub_前缀改写() {
    use frpx_common::frp::msg::CloseProxy;

    let (client_state, mut client, task) =
        spawn_oidc_control_for_wire_test("run-oidc-official-wire", "alice", None).await;
    assert_eq!(client_state.user, "alice", "OIDC 授权身份仍是验签后的 sub");
    assert_eq!(
        client_state.wire_user(),
        "",
        "官方 frpc（无 _frpx）不认 LoginResp.user：线上名前缀必须原样接受，不拿 sub 补"
    );

    // 官方 frpc 默认 user=""：发 `echo`，服务端必须原样注册 / 回显。
    let port = free_loopback_port();
    client
        .send_msg(&FrpMessage::NewProxy(tcp_proxy("echo", port)))
        .await
        .expect("发送 NewProxy");
    let resp = recv_new_proxy_resp(&mut client).await;
    assert_eq!(
        resp.proxy_name, "echo",
        "官方 frpc 必须收到它自己发来的名字（不能是 alice.echo），否则本地 StartProxy 找不到"
    );
    assert!(resp.error.is_empty(), "注册应成功：{}", resp.error);
    assert!(
        client_state.has_proxy("echo"),
        "代理必须按官方客户端发来的 `echo` 注册，而不是 subject 前缀名"
    );

    // 官方 frpc 配了顶层 user=alice：发 `alice.echo`，服务端也必须原样接受
    // （不能再叠成 alice.alice.echo / subject.alice.echo）。
    let port2 = free_loopback_port();
    client
        .send_msg(&FrpMessage::NewProxy(tcp_proxy("alice.prefixed", port2)))
        .await
        .expect("发送带官方前缀的 NewProxy");
    let resp = recv_new_proxy_resp(&mut client).await;
    assert_eq!(resp.proxy_name, "alice.prefixed");
    assert!(client_state.has_proxy("alice.prefixed"));

    // 官方 frpc 的 CloseProxy 也只发配置 user 前缀后的名字（空 user ⇒ `echo`）。
    // 旧实现会把它规范成 alice.echo，导致按 `echo` 根本摘不掉。
    client
        .send_msg(&FrpMessage::CloseProxy(CloseProxy {
            proxy_name: "echo".into(),
        }))
        .await
        .expect("发送 CloseProxy");
    let mut removed = false;
    for _ in 0..200 {
        if !client_state.has_proxy("echo") {
            removed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        removed,
        "官方客户端 CloseProxy(echo) 必须按原样名字摘除（不能只摘 alice.echo）"
    );

    drop(client);
    let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
}

/// **NS+NC（FrpX OIDC 客户端）**：FrpX 客户端按 `LoginResp.user` 回显的 subject
/// 拼线上名；服务端仍必须按 subject 归一并保留旧的“原始名补前缀”行为。
#[tokio::test]
async fn oidc_frpx_客户端线上名保持_sub_前缀() {
    let caps = frpx_common::frp::msg::FrpxCaps {
        work_conn_cred: true,
        ..Default::default()
    };
    let (client_state, mut client, task) =
        spawn_oidc_control_for_wire_test("run-oidc-frpx-wire", "alice", Some(caps)).await;
    assert_eq!(
        client_state.wire_user(),
        "alice",
        "FrpX OIDC 客户端按 LoginResp.user(subject) 拼全名，服务端沿用 subject 前缀"
    );

    // FrpX 客户端实际发的是 `{subject}.{name}`；不能叠成 alice.alice.echo。
    let port = free_loopback_port();
    client
        .send_msg(&FrpMessage::NewProxy(tcp_proxy("alice.echo", port)))
        .await
        .expect("发送 NewProxy");
    let resp = recv_new_proxy_resp(&mut client).await;
    assert_eq!(resp.proxy_name, "alice.echo");
    assert!(client_state.has_proxy("alice.echo"));

    // 老 FrpX 客户端 / 手写报文只发原始名：仍按 subject 补全（保持旧行为）。
    let port2 = free_loopback_port();
    client
        .send_msg(&FrpMessage::NewProxy(tcp_proxy("raw", port2)))
        .await
        .expect("发送原始名 NewProxy");
    let resp = recv_new_proxy_resp(&mut client).await;
    assert_eq!(resp.proxy_name, "alice.raw");
    assert!(client_state.has_proxy("alice.raw"));

    drop(client);
    let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
}

/// Round 22：走真实 OIDC 空 `sub` 登录（`users=["*"]` 角色放行）后，用该
/// 会话（`ClientState.user == ""`）作为 visitor 去连 `allow_users=["*"]` 的
/// stcp 监听器：`handle_visitor` 必须放行并完成配对（官方 frps 的
/// `slices.Contains(allowUsers, "*")` 与 RBAC 的 `"*"` 都接受空身份）；
/// 具名 `allow_users=["bob"]` 仍拒绝它。
///
/// 覆盖 Round 21 修复后的跨模块一致性：登录身份（common）→
/// `ClientState.user`（serve）→ `VisitorEntry::check_user`（visitor）。
#[tokio::test]
async fn oidc_空_sub_访客被星号_allow_users_放行_具名白名单仍拒绝() {
    use crate::pool::WorkItem;
    use crate::visitor::VisitorEntry;
    use frpx_common::{
        auth::oidc::{OidcVerifier, ServerOidcConfig},
        frp::{
            conn,
            msg::{auth_key, NewVisitorConn, NewVisitorConnResp},
            WireVersion,
        },
        security::{AuthMethod, AuthProvider, Credential, RoleConfig},
    };
    use std::collections::HashMap;

    let verifier = OidcVerifier::new(ServerOidcConfig {
        issuer: "https://idp.test".into(),
        ..Default::default()
    })
    .expect("构造 OIDC verifier");
    let token = verifier.issue_token_for_test("");

    let mut cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        deny_unknown: true,
        roles: vec![RoleConfig {
            name: "anyone".into(),
            users: vec!["*".into()],
            ..Default::default()
        }],
        ..Default::default()
    };
    cfg.auth.method = AuthMethod::Oidc;
    cfg.auth.oidc.issuer = "https://idp.test".into();
    let cfg = Arc::new(cfg);

    let registry = Arc::new(Registry::unlimited());
    let sec = crate::guard::SecurityContext::from_config(&cfg).expect("安全上下文");
    *sec.auth.write().unwrap_or_else(|e| e.into_inner()) = AuthProvider::Oidc(verifier);
    registry.set_security(Arc::new(sec));

    let (server_io, client_io) = tokio::io::duplex(64 * 1024);
    let server = tokio::spawn(super::conn::handle_frp_stream(
        Box::pin(server_io),
        "127.0.0.1:41001".parse().unwrap(),
        cfg.clone(),
        registry.clone(),
        super::preauth::PreauthSlot::Deferred,
        None,
        None,
    ));

    let (client, run_id, _, _) = conn::client_handshake(
        Box::pin(client_io),
        WireVersion::V1,
        &Credential::Oidc {
            access_token: token,
            token: String::new(),
        },
        "cid",
        "admin", // 自报值，未经验签
        &HashMap::new(),
        0,
        Default::default(),
    )
    .await
    .expect("OIDC 空 sub 会话应被 users=[\"*\"] 角色放行");

    let mut found = None;
    for _ in 0..200 {
        if let Some(c) = registry.get(&run_id) {
            found = Some(c);
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let visitor_state = found.expect("登录成功后应登记到 registry");
    assert_eq!(
        visitor_state.user, "",
        "前置：OIDC 空 sub 会话进入 ClientState.user 的身份是空串"
    );

    let peer: SocketAddr = "198.51.100.7:45678".parse().unwrap();

    // ---- 1) allow_users=["*"]：空 sub visitor 必须通过并完成配对 ----
    registry
        .visitors
        .register(VisitorEntry {
            proxy_name: "alice.stcp".into(),
            secret_key: "visitor-secret".into(),
            allow_users: vec!["*".into()],
            provider_user: "alice".into(),
            client: visitor_state.clone(),
            proxy_type: "stcp".into(),
        })
        .expect("注册 stcp 监听器");

    // provider 侧预放一条空闲工作连接；handle_visitor 会取它配对。
    let (work_srv, work_peer) = tokio::io::duplex(64 * 1024);
    let mut work_conn = FrpConn::new(Box::pin(work_srv), WireVersion::V1);
    work_conn.set_udp_codec(visitor_state.udp_codec_is_binary());
    work_conn.set_udp_large(visitor_state.caps().udp_large);
    assert!(
        visitor_state
            .submit_work(WorkItem::new(work_conn))
            .is_none(),
        "没有用户排队时工作连接应进入空闲池"
    );
    let mut provider_conn = FrpConn::new(Box::pin(work_peer), WireVersion::V1);

    let (vis_srv, vis_peer) = tokio::io::duplex(64 * 1024);
    let server_vis = FrpConn::new(Box::pin(vis_srv), WireVersion::V1);
    let mut visitor_conn = FrpConn::new(Box::pin(vis_peer), WireVersion::V1);
    let ts = frpx_common::util::now_unix_secs() as i64;
    let task = tokio::spawn(super::work::handle_visitor(
        server_vis,
        NewVisitorConn {
            run_id: run_id.clone(),
            proxy_name: "alice.stcp".into(),
            sign_key: auth_key("visitor-secret", ts),
            timestamp: ts,
            ..Default::default()
        },
        registry.clone(),
        Arc::new(ServerConfig::default()),
        peer,
        None,
    ));

    let resp = tokio::time::timeout(Duration::from_secs(3), visitor_conn.recv_msg())
        .await
        .expect("等待 NewVisitorConnResp 超时")
        .expect("读取 NewVisitorConnResp 失败")
        .expect("应收到 NewVisitorConnResp");
    match resp {
        FrpMessage::NewVisitorConnResp(NewVisitorConnResp { error, .. }) => {
            assert_eq!(
                error, "",
                "空 sub visitor 访问 allow_users=[\"*\"] 必须放行（官方语义）"
            );
        }
        other => panic!("期望 NewVisitorConnResp，收到 {}", other.name()),
    }

    // 配对成功：provider 侧应收到 StartWorkConn，且数据面能通。
    let start = tokio::time::timeout(Duration::from_secs(3), provider_conn.recv_msg())
        .await
        .expect("等待 StartWorkConn 超时")
        .expect("读取 StartWorkConn 失败")
        .expect("应收到 StartWorkConn");
    assert!(
        matches!(start, FrpMessage::StartWorkConn(_)),
        "空 sub visitor 应能与 provider 工作连接配对"
    );
    visitor_conn
        .send_msg(&FrpMessage::Ping(Default::default()))
        .await
        .expect("visitor 侧发送数据");
    let got = tokio::time::timeout(Duration::from_secs(3), provider_conn.recv_msg())
        .await
        .expect("等待 provider 收到转发数据超时")
        .expect("读取转发数据失败")
        .expect("应收到转发数据");
    assert!(matches!(got, FrpMessage::Ping(_)));
    tokio::time::timeout(Duration::from_secs(3), task)
        .await
        .expect("handle_visitor 配对后应返回")
        .expect("handle_visitor 任务不应 panic")
        .expect("允许的 visitor 应配对成功");
    drop((visitor_conn, provider_conn));

    // ---- 2) 具名 allow_users=["bob"]：同一个空 sub visitor 仍被拒绝 ----
    registry
        .visitors
        .register(VisitorEntry {
            proxy_name: "alice.named".into(),
            secret_key: "visitor-secret".into(),
            allow_users: vec!["bob".into()],
            provider_user: "alice".into(),
            client: visitor_state.clone(),
            proxy_type: "stcp".into(),
        })
        .expect("注册具名白名单监听器");
    let (vis_srv, vis_peer) = tokio::io::duplex(64 * 1024);
    let server_vis = FrpConn::new(Box::pin(vis_srv), WireVersion::V1);
    let mut visitor_conn = FrpConn::new(Box::pin(vis_peer), WireVersion::V1);
    let ts = frpx_common::util::now_unix_secs() as i64;
    let named_task = tokio::spawn(super::work::handle_visitor(
        server_vis,
        NewVisitorConn {
            run_id: run_id.clone(),
            proxy_name: "alice.named".into(),
            sign_key: auth_key("visitor-secret", ts),
            timestamp: ts,
            ..Default::default()
        },
        registry.clone(),
        Arc::new(ServerConfig::default()),
        peer,
        None,
    ));
    let resp = tokio::time::timeout(Duration::from_secs(3), visitor_conn.recv_msg())
        .await
        .expect("等待具名白名单拒绝响应超时")
        .expect("读取 NewVisitorConnResp 失败")
        .expect("应收到 NewVisitorConnResp");
    match resp {
        FrpMessage::NewVisitorConnResp(NewVisitorConnResp { error, .. }) => {
            assert!(
                error.contains("not allowed"),
                "空 sub visitor 不应命中具名白名单：{error:?}"
            );
        }
        other => panic!("期望 NewVisitorConnResp，收到 {}", other.name()),
    }
    assert!(
        tokio::time::timeout(Duration::from_secs(2), named_task)
            .await
            .expect("被拒 visitor 任务应结束")
            .expect("handle_visitor 任务不应 panic")
            .is_err(),
        "具名白名单拒绝应返回错误"
    );

    // 关掉控制连接，让 handle_frp_stream 退出，避免遗留任务。
    drop(client);
    let _ = tokio::time::timeout(Duration::from_secs(2), server).await;
}
