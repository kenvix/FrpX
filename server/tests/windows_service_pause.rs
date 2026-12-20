#![cfg(windows)]
//! Round 32：Windows 服务 `pause` / `continue` 的真实主端口门控回归测试。
//!
//! 用核心的测试钩子 [`frpx_common::windows_service::__test_set_paused`] 模拟
//! SCM 的 `SERVICE_CONTROL_PAUSE`（不需要管理员权限、不需要真的安装服务），
//! 通过公开的 `serve_on_with_shutdown` 起一个真实监听的服务端：
//!
//! 1. 暂停期间连到主端口的新连接**不会**被分发处理：客户端发完 Login 后，
//!    真实 `frp::conn::client_handshake` 在暂停期间不会完成（read 超时）；
//! 2. `continue` 后同一条被挂起的连接立即被处理，登录在时限内成功；
//! 3. 关闭信号仍能让服务端在暂停等待期间退出（不会卡在暂停里）。
//!
//! 该测试文件只有这一个用例，且进程级 paused 标志天然不会影响其它测试
//! 二进制（每个 integration test 文件是独立进程）。

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use frpx_common::config::ServerConfig;
use frpx_common::frp::{conn, WireVersion};
use frpx_common::security::Credential;
use frpx_common::windows_service::{__test_reset_globals, __test_set_paused};
use frpx_server::{serve_on_with_shutdown, Registry, ServeExtras};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

const TOKEN: &str = "pause-gate-token-123456";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn paused_service_holds_new_main_port_connection_until_continue() {
    __test_reset_globals();
    __test_set_paused(true);

    let listener = TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind main listener");
    let port = listener.local_addr().expect("local_addr").port();
    let cfg = ServerConfig {
        bind_addr: "127.0.0.1".into(),
        bind_port: Some(port),
        token: TOKEN.into(),
        // 测试只关心主 accept 循环的门控；禁用 HTTP.sys 避免其它监听干扰。
        http_sys: frpx_common::config::HttpSysConfig {
            enable: false,
            ..Default::default()
        },
        ..Default::default()
    };
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        serve_on_with_shutdown(
            listener,
            Arc::new(cfg),
            Arc::new(Registry::unlimited()),
            ServeExtras::default(),
            async move {
                let _ = shutdown_rx.await;
            },
            Duration::from_millis(500),
        )
        .await
    });

    // 给主 accept 循环时间进入“等待暂停”的路径（listener 已 bind）。
    tokio::time::sleep(Duration::from_millis(100)).await;

    // 暂停期间建立新主端口连接并完成真实的 frp v2 登录握手。若暂停门没
    // 生效，服务端会立刻 accept/读取并回 LoginResp，handshake 在 700ms 内
    // 就会完成；正确行为是它被挂起，超时仍未完成。
    let stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect while paused");
    let cred = Credential::Token(TOKEN.to_string());
    let metas = HashMap::new();
    let mut handshake = Box::pin(async move {
        conn::client_handshake(
            Box::pin(stream),
            WireVersion::V2,
            &cred,
            "pause-gate-client",
            "pause-gate-user",
            &metas,
            0,
            Default::default(),
        )
        .await
    });
    let while_paused = tokio::time::timeout(Duration::from_millis(700), &mut handshake).await;
    assert!(
        while_paused.is_err(),
        "暂停期间新主端口连接不应被分发处理（不应完成 frp 登录）"
    );

    // continue：被挂起的连接应马上进入正常处理流程，登录成功。
    __test_set_paused(false);
    let (conn, _run_id, _udp_binary, _caps) =
        tokio::time::timeout(Duration::from_secs(10), handshake)
            .await
            .expect("continue 后挂起的新连接应被处理并完成 frp 登录")
            .expect("continue 后登录应成功");
    drop(conn);

    // 正常关闭：暂停等待不能妨碍 STOP/退出信号。
    let _ = shutdown_tx.send(());
    let joined = tokio::time::timeout(Duration::from_secs(10), server)
        .await
        .expect("服务端应在关闭信号后及时退出")
        .expect("server task join");
    joined.expect("serve_on_with_shutdown 应 Ok 返回");
    __test_reset_globals();
}
