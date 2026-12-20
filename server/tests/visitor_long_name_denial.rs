//! Round 21 验证低危：长名 visitor 被拒时，`NewVisitorConnResp` 必须装进当前
//! 线协议的消息体上限并真正到达 visitor。
//!
//! 旧实现把完整代理名同时放进 `proxy_name` 与 `error`（`allow_users` 拒绝
//! 的 detailed 文案会再重复一次名字），60 KB 名字的回包 ~120 KB：v2 的
//! `send_msg` 直接报超限、v1 也报超过 66,060，而 `reject_with` 用 `let _ =`
//! 把发送错误静默丢掉再 shutdown —— visitor 只看到"握手完成前断开"，拿不到
//! 拒绝原因。
//!
//! 这里走真实 TCP + `serve_on`：注册 60 KB 名字的 stcp，让 guest 被
//! `allow_users` 拒绝，断言 visitor 收到非空 `error` 的 `NewVisitorConnResp`，
//! 且消息体不超过 v2 65,534 / v1 `udp_large` 66,060 / v1 默认 10,240。
//! 另加一组"名字顶到当前请求上限"的边界用例，确认 `proxy_name` 让位后完整
//! 的拒绝原因仍能到达 visitor。

use std::{sync::Arc, time::Duration};

use frpx_common::{
    config::ServerConfig,
    frp::{
        conn::{self, FrpConn},
        msg::{auth_key, FrpMessage, NewProxy, NewProxyResp, NewVisitorConn, NewVisitorConnResp},
        v1, WireVersion,
    },
    util,
};
use frpx_server::{serve_on, Registry};
use tokio::{
    net::{TcpListener, TcpStream},
    time::timeout,
};

const TOKEN: &str = "e2e-token";

fn base_cfg() -> ServerConfig {
    ServerConfig {
        bind_addr: "127.0.0.1".into(),
        token: TOKEN.to_string(),
        ..Default::default()
    }
}

async fn start_server() -> (u16, Arc<Registry>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("local_addr").port();
    let registry = Arc::new(Registry::unlimited());
    let reg = registry.clone();
    tokio::spawn(async move {
        if let Err(e) = serve_on(listener, Arc::new(base_cfg()), reg).await {
            eprintln!("服务端退出：{e:#}");
        }
    });
    tokio::time::sleep(Duration::from_millis(80)).await;
    (port, registry)
}

/// 用指定线协议登录；`udp_large` 只在 v1 下有意义（v2 固定用帧上限）。
async fn login(port: u16, user: &str, wire: WireVersion, udp_large: bool) -> (FrpConn, String) {
    let stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("连接服务端");
    let caps = frpx_common::frp::msg::FrpxCaps {
        udp_binary: udp_large,
        udp_large,
        ..Default::default()
    };
    let (conn, run_id, _, accepted) = conn::client_handshake(
        Box::pin(stream),
        wire,
        &frpx_common::security::Credential::Token(TOKEN.to_string()),
        "long-name-visitor-test",
        user,
        &Default::default(),
        0,
        caps,
    )
    .await
    .expect("frp 握手");
    assert_eq!(accepted.udp_large, udp_large, "v1 udp_large 协商结果");
    if wire == WireVersion::V1 {
        let want = if udp_large {
            v1::LARGE_UDP_MAX_MSG_LENGTH
        } else {
            v1::DEFAULT_MAX_MSG_LENGTH
        };
        assert_eq!(conn.v1_max_msg_len(), want, "v1 控制连接应按协商上限工作");
    }
    (conn, run_id)
}

/// 后台读控制连接，保证 `run_id` 对应的会话一直在线。
fn drain(mut conn: FrpConn) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move { while conn.recv_msg().await.ok().flatten().is_some() {} })
}

async fn register_proxy(conn: &mut FrpConn, proxy: NewProxy) -> NewProxyResp {
    conn.send_msg(&FrpMessage::NewProxy(proxy))
        .await
        .expect("发送 NewProxy");
    loop {
        match conn
            .recv_msg()
            .await
            .expect("读取服务端消息")
            .expect("连接未关闭")
        {
            FrpMessage::NewProxyResp(resp) => return resp,
            _other => {}
        }
    }
}

fn body_limit(wire: WireVersion, udp_large: bool) -> usize {
    match wire {
        WireVersion::V2 => frpx_common::frp::wire::MAX_FRAME_PAYLOAD - 2,
        WireVersion::V1 if udp_large => v1::LARGE_UDP_MAX_MSG_LENGTH as usize,
        WireVersion::V1 => v1::DEFAULT_MAX_MSG_LENGTH as usize,
    }
}

/// 注册一条长名 stcp（`allow_users` 不含 guest），用 guest 发起 visitor
/// 接入并返回服务端回的 `NewVisitorConnResp`。
async fn denial_resp_for(
    wire: WireVersion,
    udp_large: bool,
    proxy_name: &str,
) -> NewVisitorConnResp {
    let (port, registry) = start_server().await;
    let secret = "long-name-denial-secret";
    let (mut provider, _provider_run) = login(port, "alice", wire, udp_large).await;
    let reg = timeout(
        Duration::from_secs(10),
        register_proxy(
            &mut provider,
            NewProxy {
                proxy_name: proxy_name.to_string(),
                proxy_type: "stcp".into(),
                sk: secret.into(),
                allow_users: vec!["someone-else".into()],
                ..Default::default()
            },
        ),
    )
    .await
    .expect("注册 stcp 超时");
    assert!(
        reg.error.is_empty(),
        "长名 stcp 应能注册（{} 字节）：{}",
        proxy_name.len(),
        reg.error
    );
    assert_eq!(reg.proxy_name, proxy_name);
    let _provider = drain(provider);

    let (visitor_ctrl, visitor_run) = login(port, "guest", wire, udp_large).await;
    let _visitor_ctrl = drain(visitor_ctrl);

    let ts = util::now_unix_secs() as i64;
    let stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("连接服务端");
    let mut visitor = FrpConn::new(Box::pin(stream), wire);
    if wire == WireVersion::V1 {
        visitor.set_v1_max_msg_len(body_limit(wire, udp_large) as i64);
    }
    visitor.write_magic().await.expect("write magic");
    visitor
        .send_msg(&FrpMessage::NewVisitorConn(NewVisitorConn {
            run_id: visitor_run,
            proxy_name: proxy_name.to_string(),
            sign_key: auth_key(secret, ts),
            timestamp: ts,
            ..Default::default()
        }))
        .await
        .expect("发送 NewVisitorConn");

    let msg = timeout(Duration::from_secs(10), visitor.recv_msg())
        .await
        .expect("等待 NewVisitorConnResp 超时")
        .expect("读取 NewVisitorConnResp 失败")
        .expect(
            "visitor 应收到 NewVisitorConnResp；旧实现超限回包被静默丢弃，只剩 EOF（握手完成前断开）",
        );
    let resp = match msg {
        FrpMessage::NewVisitorConnResp(resp) => resp,
        other => panic!("期望 NewVisitorConnResp，收到 {}", other.name()),
    };
    assert_eq!(
        registry.metrics().visitor_rejected.get(),
        1,
        "每条拒绝必须计入 visitor_rejected"
    );
    resp
}

fn assert_denial_resp_fits(resp: &NewVisitorConnResp, wire: WireVersion, udp_large: bool) {
    let limit = body_limit(wire, udp_large);
    let body_len = FrpMessage::NewVisitorConnResp(resp.clone())
        .encode_body()
        .expect("编码 NewVisitorConnResp")
        .len();
    assert!(
        body_len <= limit,
        "wire={wire:?}: NewVisitorConnResp 消息体 {body_len} 字节超过上限 {limit}"
    );
}

/// 让 `NewVisitorConn` 的消息体刚好不超过 `limit` 的最大 `proxy_name` 字节数。
///
/// 服务端生成的 run_id 恒为 32 位 hex，签名恒为 32 位 hex、timestamp 为 10
/// 位十进制；这里用同长度的占位串二分，实际发送时字段长度一致。
fn max_visitor_name_len(limit: usize) -> usize {
    let run_id = "0".repeat(32);
    let sign_key = "0".repeat(32);
    let ts = 1_700_000_000i64;
    let fits = |n: usize| {
        let msg = NewVisitorConn {
            run_id: run_id.clone(),
            proxy_name: "a".repeat(n),
            sign_key: sign_key.clone(),
            timestamp: ts,
            ..Default::default()
        };
        FrpMessage::NewVisitorConn(msg)
            .encode_body()
            .expect("编码 NewVisitorConn")
            .len()
            <= limit
    };
    let (mut lo, mut hi) = (0usize, limit);
    while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        if fits(mid) {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    lo
}

#[tokio::test]
async fn v1_udp_large_60kb_name_visitor_denial_resp_fits_and_reaches_visitor() {
    let name = format!("alice.{}", "y".repeat(60_000));
    let resp = denial_resp_for(WireVersion::V1, true, &name).await;
    assert_eq!(
        resp.proxy_name, name,
        "error 缩短后 60 KB 全名应原样保留在 proxy_name 里"
    );
    assert!(
        !resp.error.is_empty(),
        "被拒的 visitor 必须拿到非空 error（空 error 会被当成接入成功）"
    );
    assert!(
        resp.error.contains("user not allowed"),
        "应收到完整的 allow_users 拒绝原因：{:?}",
        resp.error
    );
    assert!(
        !resp.error.contains(&name),
        "error 不应再重复 60 KB 完整名字"
    );
    assert_denial_resp_fits(&resp, WireVersion::V1, true);
}

#[tokio::test]
async fn v2_60kb_name_visitor_denial_resp_fits_and_reaches_visitor() {
    let name = format!("alice.{}", "y".repeat(60_000));
    let resp = denial_resp_for(WireVersion::V2, false, &name).await;
    assert_eq!(resp.proxy_name, name, "error 缩短后 60 KB 全名应原样保留");
    assert!(!resp.error.is_empty(), "被拒的 visitor 必须拿到非空 error");
    assert!(
        resp.error.contains("user not allowed"),
        "应收到完整的 allow_users 拒绝原因：{:?}",
        resp.error
    );
    assert!(
        !resp.error.contains(&name),
        "error 不应再重复 60 KB 完整名字"
    );
    assert_denial_resp_fits(&resp, WireVersion::V2, false);
}

#[tokio::test]
async fn v1_default_9kb_name_visitor_denial_resp_fits_and_reaches_visitor() {
    let name = format!("alice.{}", "z".repeat(9_000));
    let resp = denial_resp_for(WireVersion::V1, false, &name).await;
    assert_eq!(resp.proxy_name, name, "error 缩短后 9 KB 全名应原样保留");
    assert!(!resp.error.is_empty(), "被拒的 visitor 必须拿到非空 error");
    assert!(
        resp.error.contains("user not allowed"),
        "应收到完整的 allow_users 拒绝原因：{:?}",
        resp.error
    );
    assert_denial_resp_fits(&resp, WireVersion::V1, false);
}

/// 边界：名字大到刚好顶住当前协议的 `NewVisitorConn` 上限。只要 `error`
/// 仍重复完整名字（或与 `proxy_name` 相加），回包就放不下。修复后应把
/// `proxy_name` 截短、保留完整拒绝原因，且回包不超过上限。
#[tokio::test]
async fn near_limit_name_visitor_denial_resp_truncates_name_keeps_error() {
    for (wire, udp_large) in [
        (WireVersion::V1, false),
        (WireVersion::V1, true),
        (WireVersion::V2, false),
    ] {
        let limit = body_limit(wire, udp_large);
        let max = max_visitor_name_len(limit);
        let name = format!("alice.{}", "b".repeat(max - "alice.".len()));
        let resp = denial_resp_for(wire, udp_large, &name).await;
        assert!(
            !resp.error.is_empty(),
            "wire={wire:?}: 边界长名被拒也必须带回非空 error"
        );
        assert!(
            resp.error.contains("user not allowed"),
            "wire={wire:?}: 边界长名也必须收到完整拒绝原因，不能被截掉：{:?}",
            resp.error
        );
        assert!(
            resp.proxy_name.len() < name.len(),
            "wire={wire:?}: 边界长名的 proxy_name 应让位给完整 error（{} vs {}）",
            resp.proxy_name.len(),
            name.len()
        );
        assert!(
            name.starts_with(&resp.proxy_name),
            "wire={wire:?}: 截短的 proxy_name 必须是原名的 UTF-8 前缀"
        );
        assert_denial_resp_fits(&resp, wire, udp_large);
    }
}
