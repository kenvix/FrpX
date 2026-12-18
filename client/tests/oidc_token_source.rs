//! Round 23（config-auth Finding 2）：官方 v0.72.1 的 `auth.oidc.tokenSource`
//! 运行时行为回归（**真客户端进程** + 假 frps）。
//!
//! `nfrp-client verify` 只验证配置形状，另见 `verify_token_source.rs`。这里锁死
//! 真正登录 / 心跳 / 工作连接时的语义：
//!
//! * OIDC 的 `privilege_key` 必须是 tokenSource 解析出的 access token **原文**
//!   （bearer raw token，不是 `auth_key(token, ts)` 派生值），且不再要求
//!   `clientID` / `tokenEndpointURL` / 任何 IdP；
//! * 与官方 `OidcTokenSourceAuthProvider` 一致，file 源每次 `SetLogin` /
//!   `SetPing` / `SetNewWorkConn` 都重新解析 —— 轮换文件后心跳与工作连接
//!   立刻用新 token；
//! * `exec` 源每次登录只执行一次：启动期为了预读 OIDC `sub` 的 `prefetch`
//!   不得让首次 `SetLogin` 再执行一遍（官方只 Resolve 一次）；
//! * 启动（不只是 `verify`）同样要求显式 `--allow-unsafe TokenSourceExec`，
//!   未放行时不能执行外部命令。
//!
//! 假服务端用 `server_handshake_authz` 完成真实 v1 握手（含控制通道加密），
//! 因此能读到登录之后加密的 `Ping`，也能在第二条连接上检查 `NewWorkConn`。
//! 认证方用真实的 `OidcVerifier` + `OidcVerifier::issue_token_for_test()`：
//! tokenSource 的 stdout / 文件内容就是该 verifier 签出的 JWT，因此既保留
//! “privilege_key 是原始 bearer token”的断言，又不再依赖旧实现
//! “空 token 跳过登录校验接受任意凭证”的语义。

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use nfrp_common::auth::oidc::{OidcVerifier, ServerOidcConfig};
use nfrp_common::frp::conn::{self, FrpConn, ServerAccept};
use nfrp_common::frp::msg::{self, FrpMessage};
use nfrp_common::security::{AuthProvider, Role};
use tokio::net::TcpListener;
use tokio::time::timeout;

/// 工作区里真实构建出来的客户端二进制（Cargo 保证 build 先于测试）。
const BIN: &str = env!("CARGO_BIN_EXE_nfrp-client");
const WAIT: Duration = Duration::from_secs(20);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "nfrp-oidc-token-source-{tag}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("创建临时目录");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// TOML 字符串：优先单引号字面量（Windows 路径里的 `\` 不用转义）。
fn toml_str(s: &str) -> String {
    if s.contains('\'') {
        format!("{s:?}")
    } else {
        format!("'{s}'")
    }
}

/// 生成一份 OIDC + tokenSource 的客户端配置。
///
/// `token_source_body` 是 `[auth.oidc.tokenSource]` 段里的 TOML 正文（可含
/// `[auth.oidc.tokenSource.file]` / `[auth.oidc.tokenSource.exec]` 子表）。
fn write_config(
    dir: &Path,
    port: u16,
    token_source_body: &str,
    scopes: &str,
    heartbeat_interval: u64,
) -> PathBuf {
    let path = dir.join("frpc.toml");
    let body = format!(
        "serverAddr = \"127.0.0.1\"\n\
         serverPort = {port}\n\
         loginFailExit = true\n\
         [auth]\n\
         method = \"oidc\"\n\
         {scopes}\n\
         [auth.oidc.tokenSource]\n\
         {token_source_body}\n\
         [transport]\n\
         tls.enable = false\n\
         tcpMux = false\n\
         poolCount = 0\n\
         heartbeatInterval = {heartbeat_interval}\n\
         heartbeatTimeout = 120\n"
    );
    std::fs::write(&path, body).expect("写测试配置");
    path
}

fn spawn_client(config: &Path, allow_unsafe: bool) -> Child {
    let mut cmd = Command::new(BIN);
    if allow_unsafe {
        cmd.args(["--allow-unsafe", "TokenSourceExec"]);
    }
    cmd.arg("-c").arg(config);
    cmd.stdout(Stdio::null()).stderr(Stdio::null());
    hide_window(&mut cmd);
    cmd.spawn().expect("启动 nfrp-client")
}

fn spawn_client_captured(config: &Path) -> Child {
    let mut cmd = Command::new(BIN);
    cmd.arg("-c").arg(config);
    cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
    hide_window(&mut cmd);
    cmd.spawn().expect("启动 nfrp-client")
}

#[cfg(windows)]
fn hide_window(cmd: &mut Command) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    cmd.creation_flags(CREATE_NO_WINDOW);
}

#[cfg(not(windows))]
fn hide_window(_cmd: &mut Command) {}

/// 测试提前失败时也要收掉自己拉起的进程（只 kill 本测试的 PID）。
struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// 假 frps 接收控制连接：真实登录握手 + 登录应答；返回可读写加密帧的连接和
/// 客户端实际发出的 Login。
async fn accept_control(
    listener: &TcpListener,
    verifier: &Arc<OidcVerifier>,
) -> (FrpConn, msg::Login) {
    let (stream, _) = timeout(WAIT, listener.accept())
        .await
        .expect("等待客户端控制连接超时")
        .expect("accept 控制连接");
    let auth = AuthProvider::Oidc(verifier.clone());
    let accepted = timeout(
        WAIT,
        conn::server_handshake_authz(
            Box::pin(stream),
            &auth,
            "run-oidc-token-source",
            |_| Ok(Role::unrestricted()),
            0,
        ),
    )
    .await
    .expect("等待客户端登录握手超时")
    .expect("服务端握手应成功（测试 verifier 签发的 OIDC token 应验签通过）");
    match accepted {
        ServerAccept::Control { conn, login, .. } => (conn, *login),
        _ => panic!("首条消息应为 Login，而不是工作 / visitor 连接"),
    }
}

fn test_oidc_verifier() -> Arc<OidcVerifier> {
    OidcVerifier::new(ServerOidcConfig {
        issuer: "https://idp.test".into(),
        ..Default::default()
    })
    .expect("构造测试 OIDC verifier")
}

/// 在已加密的控制连接上读到下一条 `Ping`（忽略其它帧）。
async fn read_ping(conn: &mut FrpConn) -> msg::Ping {
    loop {
        let frame = timeout(WAIT, conn.recv_msg())
            .await
            .expect("等待心跳超时")
            .expect("读取控制帧失败")
            .expect("控制连接提前关闭");
        match frame {
            FrpMessage::Ping(p) => return p,
            other => eprintln!("假服务端忽略非 Ping 帧：{other:?}"),
        }
    }
}

/// 写一个会自增计数并把固定 token 打到 stdout 的 tokenSource exec 脚本。
///
/// 返回 `(command, args, counter_path)`。
fn write_exec_source(dir: &Path, token: &str) -> (String, Vec<String>, PathBuf) {
    let counter = dir.join("exec-count.txt");
    #[cfg(windows)]
    {
        let script = dir.join("source.cmd");
        let body = format!(
            "@echo off\r\necho x>>\"{}\"\r\necho {}\r\n",
            counter.display(),
            token
        );
        std::fs::write(&script, body).expect("写 exec tokenSource 脚本");
        (
            "cmd.exe".to_string(),
            vec!["/c".to_string(), script.to_string_lossy().into_owned()],
            counter,
        )
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::PermissionsExt;
        let script = dir.join("source.sh");
        let body = format!(
            "#!/bin/sh\necho x >> \"{}\"\necho {}\n",
            counter.display(),
            token
        );
        std::fs::write(&script, body).expect("写 exec tokenSource 脚本");
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755))
            .expect("chmod exec tokenSource 脚本");
        (script.to_string_lossy().into_owned(), Vec::new(), counter)
    }
}

fn exec_count(counter: &Path) -> usize {
    std::fs::read_to_string(counter)
        .map(|s| s.lines().filter(|l| !l.trim().is_empty()).count())
        .unwrap_or(0)
}

fn verify_output(config: &Path) -> std::process::Output {
    let mut cmd = Command::new(BIN);
    cmd.args(["--allow-unsafe", "TokenSourceExec", "verify", "-c"])
        .arg(config);
    hide_window(&mut cmd);
    cmd.output().expect("运行 nfrp-client verify")
}

fn args_toml(args: &[String]) -> String {
    args.iter()
        .map(|a| toml_str(a))
        .collect::<Vec<_>>()
        .join(", ")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn file_token_source_login_is_raw_bearer_and_refreshes_for_work_conn_and_heartbeat() {
    let dir = TempDir::new("file");
    let token_file = dir.path().join("oidc-token.txt");
    let verifier = test_oidc_verifier();
    let token1 = verifier.issue_token_for_test("alice");
    std::fs::write(&token_file, format!("{token1}\n")).expect("写初始 token");

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind 假服务端");
    let port = listener.local_addr().unwrap().port();
    let token_source = format!(
        "type = \"file\"\n[auth.oidc.tokenSource.file]\npath = {}\n",
        toml_str(&token_file.to_string_lossy())
    );
    let cfg = write_config(
        dir.path(),
        port,
        &token_source,
        "additionalScopes = [\"HeartBeats\", \"NewWorkConns\"]",
        1,
    );
    let mut client = KillOnDrop(spawn_client(&cfg, false));

    // 1) 登录：privilege_key 必须是文件里的 access token 原文。
    let (mut ctrl, login) = accept_control(&listener, &verifier).await;
    assert_eq!(
        login.privilege_key, token1,
        "OIDC 的 privilege_key 必须是 tokenSource 原文（不能是 auth_key 派生值）"
    );

    // 2) 轮换文件后发 ReqWorkConn：新工作连接应现取 token2（不是登录时的旧值）。
    let token2 = verifier.issue_token_for_test("alice");
    std::fs::write(&token_file, format!("{token2}\n")).expect("轮换 token");
    ctrl.send_msg(&FrpMessage::ReqWorkConn)
        .await
        .expect("发送 ReqWorkConn");
    let (work_stream, _) = timeout(WAIT, listener.accept())
        .await
        .expect("等待工作连接超时")
        .expect("accept 工作连接");
    let work_accepted = timeout(
        WAIT,
        conn::server_handshake_authz(
            Box::pin(work_stream),
            &AuthProvider::Oidc(verifier.clone()),
            "run-oidc-token-source",
            |_| Ok(Role::unrestricted()),
            0,
        ),
    )
    .await
    .expect("等待工作连接握手超时")
    .expect("工作连接握手应成功");
    let work = match work_accepted {
        ServerAccept::Work { msg, .. } => msg,
        _ => panic!("第二条连接首条消息应为 NewWorkConn"),
    };
    assert_eq!(
        work.privilege_key, token2,
        "工作连接必须像官方 SetNewWorkConn 一样重新从 tokenSource 取值"
    );
    assert!(work.timestamp > 0, "OIDC 工作连接也应带当前时间戳");

    // 3) 再轮换文件，心跳（HeartBeats scope）应现取 token3。
    let token3 = verifier.issue_token_for_test("alice");
    std::fs::write(&token_file, format!("{token3}\n")).expect("再次轮换 token");
    let ping = read_ping(&mut ctrl).await;
    assert_eq!(
        ping.privilege_key, token3,
        "心跳必须像官方 SetPing 一样重新从 tokenSource 取值，而不是复用登录 token"
    );
    let _ = ctrl.send_msg(&FrpMessage::Pong(Default::default())).await;

    drop(ctrl);
    client.0.kill().ok();
    let _ = client.0.wait();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exec_token_source_runs_once_per_login_and_uses_stdout_token() {
    let dir = TempDir::new("exec");
    let verifier = test_oidc_verifier();
    let token = verifier.issue_token_for_test("alice");
    let (command, args, counter) = write_exec_source(dir.path(), &token);
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind 假服务端");
    let port = listener.local_addr().unwrap().port();
    let token_source = format!(
        "type = \"exec\"\n[auth.oidc.tokenSource.exec]\ncommand = {}\nargs = [{}]\n",
        toml_str(&command),
        args_toml(&args)
    );
    let cfg = write_config(dir.path(), port, &token_source, "", 60);
    let mut client = KillOnDrop(spawn_client(&cfg, true));

    let (_ctrl, login) = accept_control(&listener, &verifier).await;
    assert_eq!(
        login.privilege_key, token,
        "exec tokenSource 的 stdout 必须作为原始 OIDC bearer token 发送"
    );
    assert_eq!(
        exec_count(&counter),
        1,
        "官方每个 SetLogin 只 Resolve 一次：启动预读 sub 后，首次登录不能把 exec \
         命令再执行一次（旧实现是 2 次）"
    );

    client.0.kill().ok();
    let _ = client.0.wait();
}

#[test]
fn exec_token_source_startup_requires_allow_unsafe_before_running_command() {
    let dir = TempDir::new("unsafe-gate");
    let (command, args, counter) = write_exec_source(dir.path(), "gate-token");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind 假服务端");
    let port = listener.local_addr().unwrap().port();
    let token_source = format!(
        "type = \"exec\"\n[auth.oidc.tokenSource.exec]\ncommand = {}\nargs = [{}]\n",
        toml_str(&command),
        args_toml(&args)
    );
    let cfg = write_config(dir.path(), port, &token_source, "", 60);

    // 不传 --allow-unsafe TokenSourceExec：启动必须在取 token / 执行命令前拒绝。
    let mut child = spawn_client_captured(&cfg);
    let deadline = Instant::now() + WAIT;
    let status = loop {
        if let Some(status) = child.try_wait().expect("try_wait") {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("未放行 TokenSourceExec 时客户端应立即失败退出，而不是继续运行");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let out = child.wait_with_output().expect("收集客户端输出");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !status.success(),
        "缺少 --allow-unsafe 时应非 0 退出：{text}"
    );
    assert!(
        text.contains("TokenSourceExec") && text.contains("--allow-unsafe"),
        "错误信息要点明缺 TokenSourceExec 与 --allow-unsafe：\n{text}"
    );
    assert_eq!(
        exec_count(&counter),
        0,
        "安全门拒绝前不应执行 auth.oidc.tokenSource.exec 命令"
    );
}

/// 官方 `ExecSource.Validate` 还会拒绝空的 env name 和含 `=` 的 env name。
/// NFRP 以前只在 `execute` 时查空 name（且不查 `=`），`verify` 会给这类配置
/// 假的绿灯；这里锁死 `auth.oidc.tokenSource` 的 `verify` 形状校验也覆盖它们。
#[test]
fn verify_rejects_invalid_exec_env_names_in_oidc_token_source() {
    let dir = TempDir::new("verify-env");
    let command = if cfg!(windows) {
        "cmd.exe"
    } else {
        "/bin/true"
    };
    for (bad_name, needle) in [("", "不能为空"), ("A=B", "不能包含")] {
        let token_source = format!(
            "type = \"exec\"\n[auth.oidc.tokenSource.exec]\ncommand = {}\n\
             env = [{{ name = {}, value = \"v\" }}]\n",
            toml_str(command),
            toml_str(bad_name)
        );
        let cfg = write_config(dir.path(), 7000, &token_source, "", 60);
        let out = verify_output(&cfg);
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(
            out.status.code(),
            Some(1),
            "env name={bad_name:?} 应被 verify 拒绝（官方 ExecSource.Validate）：\n{text}"
        );
        assert!(
            text.contains("auth.oidc.tokenSource") && text.contains("env"),
            "错误要指出 auth.oidc.tokenSource.exec.env：\n{text}"
        );
        assert!(text.contains(needle), "要说明 env 形状错在哪：\n{text}");
    }
}
