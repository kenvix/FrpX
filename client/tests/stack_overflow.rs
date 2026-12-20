//! Round 19：Windows debug 客户端主线程栈溢出回归（真进程 + 真 TLS/frp-v2 握手）。
//!
//! 背景：Windows 主线程默认只有 1 MiB 栈。debug 构建下 `run_session` 的握手
//! future 很大，`#[tokio::main]` 又把它放在主 future 里直接 `.await` ⇒ 在
//! `protocol = "frp-v2"` + `tls_enable = true` + `tcp_mux = false` 时，打印
//! 「开始握手」后进程以 `0xc00000fd`（STATUS_STACK_OVERFLOW）退出。
//! `Box::pin` 只把状态搬上堆，轮询栈还在主线程；修复是 `tokio::spawn` 把
//! 会话放到 worker 线程（默认 2 MiB 栈）上，main 只等待 `JoinHandle`。
//!
//! 该用例起一个**真实 TLS + frp-v2** 假服务端（与 Round 18 的明文 boot_retry
//! 不同），确保溢出路径被覆盖：握手完成后客户端进程必须还活着并打出登录成功。
//! 只在 Windows debug 构建运行 —— release / 其它平台优化后的栈布局不同。

#![cfg(all(windows, debug_assertions))]

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use frpx_common::frp::{conn, tls};
use frpx_common::security::{AuthProvider, Role};
use tokio::net::TcpListener;

/// 工作区里真实构建出来的客户端二进制（Cargo 保证 build 先于测试）。
const BIN: &str = env!("CARGO_BIN_EXE_frpx-client");

const TOKEN: &str = "round19-stack-overflow-token-1234567890";

fn unique_dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "frpx-stack-overflow-{tag}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("创建临时目录");
    dir
}

fn write_config(dir: &Path, port: u16) -> PathBuf {
    let path = dir.join("frpc.toml");
    let body = format!(
        "server_addr = \"127.0.0.1\"\n\
         server_port = {port}\n\
         token = \"{TOKEN}\"\n\
         protocol = \"frp-v2\"\n\
         tls_enable = true\n\
         tcp_mux = false\n\
         login_fail_exit = true\n\
         log_level = \"info\"\n"
    );
    std::fs::write(&path, body).expect("写测试配置");
    path
}

fn output_text(child: Child) -> String {
    let out = child.wait_with_output().expect("收集进程输出");
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// Windows debug：TLS + frp-v2 + tcpMux=false 的登录阶段不得把客户端打崩。
///
/// 旧实现（`run_session` 直接挂在 main 的 `select!` 上）会在这里以
/// `0xc00000fd` 退出；修复后服务端握手成功、客户端继续保活并留下「登录成功」。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn windows_debug_tls_frp_v2_tcp_mux_off_does_not_overflow_main_stack() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind 假服务端");
    let port = listener.local_addr().unwrap().port();
    let dir = unique_dir("tls-v2-nomux");
    let config = write_config(&dir, port);

    // 服务端握手完成后通过它通知主测试线程；错误也回传，避免只看到超时。
    let (handshake_tx, handshake_rx) = tokio::sync::oneshot::channel::<Result<(), String>>();
    let server = tokio::spawn(async move {
        let (stream, _) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                let _ = handshake_tx.send(Err(format!("accept 失败：{e}")));
                return;
            }
        };
        // 与真实 frps 一样：先吃 frp 自定义 TLS 首字节（0x17）并完成 TLS，
        // 再做 frp-v2 的 ClientHello/Login 握手并回 LoginResp。
        let stream = match tls::accept_server(Box::pin(stream), true, false).await {
            Ok(s) => s,
            Err(e) => {
                let _ = handshake_tx.send(Err(format!("TLS 握手失败：{e:#}")));
                return;
            }
        };
        let accepted = conn::server_handshake_authz_ext(
            stream,
            &AuthProvider::Token(TOKEN.to_string()),
            "run-r19-stack-overflow",
            |_| Ok(Role::unrestricted()),
            0,
            None,
            None,
            None,
        )
        .await;
        match accepted {
            Ok(conn::ServerAccept::Control { mut conn, .. }) => {
                // LoginResp 已由 server_handshake_authz_ext 发回；现在通知测试
                // 「客户端至少已经走完 TLS + v2 握手」。
                let _ = handshake_tx.send(Ok(()));
                // 让控制连接活着直到客户端退出（保活期覆盖溢出发生的时机）。
                loop {
                    match conn.recv_event().await {
                        Ok(conn::ConnEvent::Closed) => break,
                        Ok(_) => {}
                        Err(_) => break,
                    }
                }
            }
            Ok(_) => {
                let _ = handshake_tx.send(Err("应得到控制连接".into()));
            }
            Err(e) => {
                let _ = handshake_tx.send(Err(format!("frp-v2 握手失败：{e:#}")));
            }
        }
    });

    let mut child = Command::new(BIN)
        .arg("-c")
        .arg(&config)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("启动 frpx-client");

    let handshake = tokio::time::timeout(Duration::from_secs(20), handshake_rx)
        .await
        .expect("等待假服务端握手超时（客户端可能卡在握手前）");
    if let Err(e) = handshake {
        child.kill().ok();
        let text = output_text(child);
        panic!("TLS/frp-v2 假服务端握手失败：{e}\n客户端输出：\n{text}");
    }

    // 溢出发生在「开始握手」之后、LoginResp 处理期间；再留 3 秒观察进程，
    // 确保它已经进入控制会话循环而不是握手后立刻崩。
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait().expect("try_wait") {
            let exit = status.code();
            let text = output_text(child);
            panic!(
                "客户端在 TLS/frp-v2 登录后退出（code={exit:?}，Windows 0xc00000fd = \
                 STATUS_STACK_OVERFLOW，应已由 tokio::spawn 移出主线程栈）\n输出：\n{text}"
            );
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    child.kill().ok();
    let text = output_text(child);
    assert!(
        text.contains("登录成功"),
        "客户端必须完成 TLS/frp-v2 登录并打出「登录成功」；输出：\n{text}"
    );

    server.abort();
    let _ = std::fs::remove_dir_all(&dir);
}
