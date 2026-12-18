//! Round 28：客户端本地管理界面的官方兼容契约（真进程 / 真 HTTP）。
//!
//! 覆盖本轮修复的、只在真实 socket + 真进程上才能验证的部分：
//! 1. 官方 v0.72.1 `frpc status` 的 SDK 形状：`GET /api/status` 顶层是
//!    `proxyType -> []ProxyStatusResp`（没有 `{"data":...}`）；`?format=nfrp`
//!    仍回 NFRP 富状态；
//! 2. 官方 `frpc stop` 的请求形状（Basic Auth + POST /api/stop，**不带**
//!    `X-Nfrp-Client`）能停掉客户端；`nfrp-client stop` 成功后打印 `stop success`；
//! 3. `webServer.assetsDir` 的官方布局：`/` → 301 `/static/`、`/static/` →
//!    assetsDir/index.html、目录穿越不泄露 assets 外文件、HEAD 静态路由 405；
//! 4. `nfrp-client status` 查询官方形状时按官方表格输出（含列宽、顺序）。

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};

const CLIENT_BIN: &str = env!("CARGO_BIN_EXE_nfrp-client");

fn unique_dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "nfrp-client-admin-{tag}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("创建临时目录");
    dir
}

fn closed_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind 临时端口");
    let port = l.local_addr().unwrap().port();
    drop(l);
    port
}

#[cfg(windows)]
fn hide_window(cmd: &mut Command) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    cmd.creation_flags(CREATE_NO_WINDOW);
}

#[cfg(not(windows))]
fn hide_window(_cmd: &mut Command) {}

/// 起一个只服务 `n` 个请求的假管理界面；返回 `(port, 请求日志, 线程)`。
fn mock_admin(
    n: usize,
    responses: Vec<(u16, String)>,
) -> (u16, Arc<Mutex<Vec<String>>>, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind 假管理界面");
    let port = listener.local_addr().unwrap().port();
    let log = Arc::new(Mutex::new(Vec::new()));
    let log2 = log.clone();
    let handle = std::thread::spawn(move || {
        for i in 0..n {
            let (mut sock, _) = listener.accept().expect("accept admin request");
            sock.set_read_timeout(Some(Duration::from_secs(5))).ok();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 1024];
            loop {
                let got = sock.read(&mut chunk).unwrap_or(0);
                if got == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..got]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            log2.lock()
                .unwrap()
                .push(String::from_utf8_lossy(&buf).into_owned());
            let (status, body) = responses.get(i).cloned().unwrap_or((500, String::new()));
            let reason = match status {
                200 => "OK",
                _ => "Error",
            };
            let resp = format!(
                "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes());
            let _ = sock.flush();
        }
    });
    (port, log, handle)
}

fn write_web_config(dir: &Path, web_port: u16, assets_dir: &Path) -> PathBuf {
    let path = dir.join("frpc.toml");
    let assets = assets_dir.to_string_lossy().replace('\\', "/");
    let body = format!(
        "serverAddr = \"127.0.0.1\"\n\
         serverPort = {}\n\
         loginFailExit = false\n\
         log.level = \"warn\"\n\
         [webServer]\n\
         addr = \"127.0.0.1\"\n\
         port = {web_port}\n\
         user = \"admin\"\n\
         password = \"pw\"\n\
         assetsDir = \"{assets}\"\n",
        closed_port()
    );
    std::fs::write(&path, body).expect("写测试配置");
    path
}

fn raw_http(port: u16, raw: &str) -> (u16, String) {
    let mut sock = TcpStream::connect(("127.0.0.1", port)).expect("connect webServer");
    sock.set_read_timeout(Some(Duration::from_secs(10))).ok();
    sock.write_all(raw.as_bytes()).expect("write request");
    let mut buf = Vec::new();
    sock.read_to_end(&mut buf).expect("read response");
    let text = String::from_utf8_lossy(&buf).into_owned();
    let code = text
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (code, text)
}

fn basic_header() -> String {
    format!("Authorization: Basic {}", BASE64.encode("admin:pw"))
}

struct KillOnDrop(Child);

impl KillOnDrop {
    fn child(&mut self) -> &mut Child {
        &mut self.0
    }
}

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn wait_port(port: u16, timeout: Duration) -> bool {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

fn wait_exit(child: &mut Child, timeout: Duration) -> Option<std::process::ExitStatus> {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if let Ok(Some(status)) = child.try_wait() {
            return Some(status);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    None
}

/// cobra 风格的 CLI 退出码：未知 flag / 非法 duration → 1（不是 clap 默认的 2）；
/// `--help` / `nathole`（无子命令或未知子命令）→ 0。
#[test]
fn cli_exit_codes_and_nathole_help_match_official() {
    let bad = Command::new(CLIENT_BIN)
        .arg("--definitely-not-a-flag")
        .output()
        .expect("run nfrp-client --badflag");
    assert_eq!(
        bad.status.code(),
        Some(1),
        "未知 flag 官方退出 1（clap 默认 2 不是官方口径）"
    );

    let help = Command::new(CLIENT_BIN)
        .arg("--help")
        .output()
        .expect("run nfrp-client --help");
    assert_eq!(help.status.code(), Some(0), "--help 必须仍退出 0");
    assert!(
        String::from_utf8_lossy(&help.stdout)
            .to_lowercase()
            .contains("usage"),
        "help 应打到 stdout"
    );

    for args in [vec!["nathole"], vec!["nathole", "not-a-subcommand"]] {
        let out = Command::new(CLIENT_BIN)
            .args(&args)
            .output()
            .expect("run nathole help");
        assert_eq!(
            out.status.code(),
            Some(0),
            "官方 frpc nathole（无 / 未知子命令）打印 help 并退出 0：{args:?} stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(
            text.to_lowercase().contains("usage") || text.contains("discover"),
            "{args:?} 应打印 nathole help：{text}"
        );
    }

    // Go duration 的非法值：即使配置不存在，也应先报 flag 错误并退出 1。
    let missing = std::env::temp_dir().join(format!(
        "nfrp-client-admin-no-such-config-{}.toml",
        std::process::id()
    ));
    for sub in ["status", "stop", "reload"] {
        let out = Command::new(CLIENT_BIN)
            .args([sub, "-c", missing.to_str().unwrap(), "--api-timeout", "30"])
            .output()
            .expect("run client with non-Go duration");
        assert_eq!(out.status.code(), Some(1), "{sub}: {out:?}");
        let err = String::from_utf8_lossy(&out.stderr);
        let out_text = String::from_utf8_lossy(&out.stdout);
        assert!(
            err.contains("缺少单位") || err.contains("api-timeout") || out_text.contains("缺少单位"),
            "{sub} 应报 --api-timeout 格式错误（而不是先报配置不存在）：stdout={out_text} stderr={err}"
        );
    }
}

/// 官方 `frpc status`（SDK）的 JSON 形状 → NFRP `status` 命令按官方表格打印；
/// 官方 `frpc stop` 没有 `X-Nfrp-Client`，`nfrp-client stop` 仍必须能停。
#[test]
fn status_renders_official_table_and_stop_omits_custom_header() {
    let dir = unique_dir("mock");
    let official_status = r#"{
        "tcp": [
            {"name":"web","type":"tcp","status":"running","err":"",
             "local_addr":"127.0.0.1:80","plugin":"","remote_addr":"1.2.3.4:7000"},
            {"name":"web2","type":"tcp","status":"start error","err":"port already used",
             "local_addr":"127.0.0.1:81","plugin":"static_file","remote_addr":"","source":"store"}
        ],
        "http": [
            {"name":"site","type":"http","status":"running","err":"",
             "local_addr":"127.0.0.1:8080","plugin":"","remote_addr":"example.com"}
        ]
    }"#;
    let (port, log, handle) = mock_admin(
        2,
        vec![(200, official_status.to_string()), (200, String::new())],
    );
    let cfg = write_web_config(&dir, port, &dir);

    let status = Command::new(CLIENT_BIN)
        .arg("status")
        .arg("-c")
        .arg(&cfg)
        .output()
        .expect("run nfrp-client status");
    let stdout = String::from_utf8_lossy(&status.stdout);
    assert!(
        status.status.success(),
        "status 应成功：rc={:?} stdout={stdout} stderr={}",
        status.status.code(),
        String::from_utf8_lossy(&status.stderr)
    );
    assert_eq!(
        stdout,
        "Proxy Status...\n\nTCP\n\
         Name  Status       LocalAddr     Plugin       RemoteAddr    Error              \n\
         web   running      127.0.0.1:80               1.2.3.4:7000                     \n\
         web2  start error  127.0.0.1:81  static_file                port already used  \n\
         \nHTTP\n\
         Name  Status   LocalAddr       Plugin  RemoteAddr   Error  \n\
         site  running  127.0.0.1:8080          example.com         \n\n",
        "status 输出必须与官方 frpc 0.72.1 逐字节一致"
    );

    let stop = Command::new(CLIENT_BIN)
        .arg("stop")
        .arg("-c")
        .arg(&cfg)
        .output()
        .expect("run nfrp-client stop");
    assert!(
        stop.status.success(),
        "stop 应成功：stdout={} stderr={}",
        String::from_utf8_lossy(&stop.stdout),
        String::from_utf8_lossy(&stop.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&stop.stdout).trim(), "stop success");

    handle.join().expect("mock admin thread");
    let reqs = log.lock().unwrap();
    assert_eq!(reqs.len(), 2, "一次 status + 一次 stop");
    assert!(reqs[0].starts_with("GET /api/status "), "{}", reqs[0]);
    assert!(reqs[1].starts_with("POST /api/stop "), "{}", reqs[1]);
    for req in reqs.iter() {
        assert!(
            req.to_ascii_lowercase().contains("authorization: basic "),
            "必须带 Basic Auth：{req}"
        );
        assert!(
            !req.to_ascii_lowercase().contains("x-nfrp-client"),
            "NFRP 自己的 stop/status 也不该依赖自定义头（兼容官方 frpc）：{req}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// 真进程：`/api/status` 官方形状、`?format=nfrp`、assetsDir 布局、官方停止请求。
#[test]
fn client_web_official_status_assets_and_stop_contract() {
    let dir = unique_dir("live");
    let assets = dir.join("assets");
    std::fs::create_dir_all(assets.join("sub")).expect("mkdir assets");
    std::fs::write(assets.join("index.html"), b"INTEGRATION INDEX\n").expect("index");
    std::fs::write(assets.join("app.js"), b"console.log('integration');\n").expect("app.js");
    std::fs::write(assets.join("sub").join("index.html"), b"SUB INDEX\n").expect("sub index");
    std::fs::write(dir.join("secret.txt"), b"SECRET-OUTSIDE\n").expect("secret");

    let web_port = closed_port();
    let cfg = write_web_config(&dir, web_port, &assets);
    let mut cmd = Command::new(CLIENT_BIN);
    cmd.arg("-c")
        .arg(&cfg)
        .env_remove("HTTP_PROXY")
        .env_remove("http_proxy")
        .env_remove("HTTPS_PROXY")
        .env_remove("https_proxy")
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    hide_window(&mut cmd);
    let child = KillOnDrop(cmd.spawn().expect("启动 nfrp-client"));
    let mut child = child;
    assert!(
        wait_port(web_port, Duration::from_secs(20)),
        "20s 内未等到客户端 webServer 监听 {web_port}"
    );

    let auth = basic_header();
    let get = |path: &str| {
        raw_http(
            web_port,
            &format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{web_port}\r\n{auth}\r\nConnection: close\r\n\r\n"),
        )
    };

    // 官方 frpc status 的 SDK 形状：顶层 map。
    let (code, resp) = get("/api/status");
    assert_eq!(code, 200, "{resp}");
    let (_, body) = resp.split_once("\r\n\r\n").unwrap_or(("", ""));
    let v: serde_json::Value = serde_json::from_str(body).expect("官方状态 JSON");
    assert!(v.is_object(), "顶层必须是 map：{body}");
    assert!(v.get("data").is_none(), "默认不能是 NFRP 信封：{body}");

    // NFRP 自身 UI 的富状态仍可用（显式协商）。
    let (code, resp) = get("/api/status?format=nfrp");
    assert_eq!(code, 200, "{resp}");
    let (_, body) = resp.split_once("\r\n\r\n").unwrap_or(("", ""));
    let v: serde_json::Value = serde_json::from_str(body).expect("NFRP 状态 JSON");
    assert_eq!(v["data"]["connected"], false, "{body}");
    assert_eq!(v["data"]["proxies"], serde_json::json!([]), "{body}");

    // 官方 assetsDir 布局。
    let (code, resp) = raw_http(
        web_port,
        &format!(
            "GET / HTTP/1.1\r\nHost: 127.0.0.1:{web_port}\r\n{auth}\r\nConnection: close\r\n\r\n"
        ),
    );
    assert_eq!(code, 301, "{resp}");
    assert!(resp.contains("Location: /static/"), "{resp}");
    let (code, resp) = get("/static/");
    assert_eq!(code, 200, "{resp}");
    assert!(resp.contains("INTEGRATION INDEX"), "{resp}");
    let (code, resp) = get("/static/app.js");
    assert_eq!(code, 200, "{resp}");
    assert!(resp.contains("application/javascript"), "{resp}");
    let (code, resp) = get("/static/../secret.txt");
    assert_eq!(code, 404, "{resp}");
    assert!(!resp.contains("SECRET-OUTSIDE"), "{resp}");
    let (code, resp) = get("/index.html");
    assert_eq!(code, 404, "{resp}");
    let (code, resp) = raw_http(
        web_port,
        &format!("HEAD /static/app.js HTTP/1.1\r\nHost: 127.0.0.1:{web_port}\r\n{auth}\r\nConnection: close\r\n\r\n"),
    );
    assert_eq!(code, 405, "官方静态路由只认 GET（HEAD 也是 405）：{resp}");

    // 官方 frpc stop 的请求：Basic Auth，无 X-Nfrp-Client。
    let (code, resp) = raw_http(
        web_port,
        &format!(
            "POST /api/stop HTTP/1.1\r\nHost: 127.0.0.1:{web_port}\r\n{auth}\r\n\
             Content-Length: 0\r\nConnection: close\r\n\r\n"
        ),
    );
    assert_eq!(code, 200, "{resp}");
    assert!(
        wait_exit(child.child(), Duration::from_secs(15)).is_some(),
        "官方形状的 POST /api/stop 后客户端应退出"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
