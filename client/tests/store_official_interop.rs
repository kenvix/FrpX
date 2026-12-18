//! Round 28：NFRP 与**官方 frpc v0.72.1** 的 `[store] path` 文件双向互操作。
//!
//! 这是真进程 / 真 socket 的端到端回归，覆盖单元测试无法证明的部分：
//!
//! 1. 官方 frpc 通过管理 API 写出的 store（camelCase `proxies` + `visitors`）
//!    被 NFRP 客户端读入并真正注册运行（官方写入的 tcp 代理能从公网端口回显）；
//! 2. NFRP 在同一个 store 上增删（改写成官方形状）后，按官方 `TypedProxyConfig` /
//!    `TypedVisitorConfig` 解码仍能加载：重启官方 frpc 后 `off-tcp`、`nfrp-added`
//!    与两个 visitor 的 `proxy added` / `visitor added` 日志都在，且两条 tcp 隧道
//!    依然可用；
//! 3. 官方 frpc `/api/reload` 与 NFRP `/api/store/visitors` 写后即时 reload 都不丢
//!    store 里的官方访问者；
//! 4. 官方 v0.72.1 的 `localIP` + `localPort`（不是 `localAddr`）才是磁盘格式。
//!
//! 需要官方二进制：环境变量 `NFRP_OFFICIAL_DIR`（含 frpc/frps）、`NFRP_OFFICIAL_FRPC`
//! + `NFRP_OFFICIAL_FRPS`，或仓库 `tmp/interop-cache/official-0.72.1/`。
//!
//! 没装官方二进制时打印 skip 并直接返回（与 `official_frps_ws_origin.rs` 一致）。

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const CLIENT_BIN: &str = env!("CARGO_BIN_EXE_nfrp-client");

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("client crate 在仓库根下")
        .to_path_buf()
}

fn find_exe(dir: &Path, name: &str) -> Option<PathBuf> {
    let exe = dir.join(format!("{name}.exe"));
    if exe.is_file() {
        return Some(exe);
    }
    let plain = dir.join(name);
    plain.is_file().then_some(plain)
}

/// 找官方 frpc / frps v0.72.1。返回 `(frpc, frps)`；缺任何一个都返回 `None`。
fn official_bins() -> Option<(PathBuf, PathBuf)> {
    if let Some(dir) = std::env::var_os("NFRP_OFFICIAL_DIR") {
        let dir = PathBuf::from(dir);
        if let (Some(frpc), Some(frps)) = (find_exe(&dir, "frpc"), find_exe(&dir, "frps")) {
            return Some((frpc, frps));
        }
    }
    if let (Some(frpc), Some(frps)) = (
        std::env::var_os("NFRP_OFFICIAL_FRPC"),
        std::env::var_os("NFRP_OFFICIAL_FRPS"),
    ) {
        let (frpc, frps) = (PathBuf::from(frpc), PathBuf::from(frps));
        if frpc.is_file() && frps.is_file() {
            return Some((frpc, frps));
        }
    }
    let cache = repo_root().join("tmp/interop-cache/official-0.72.1");
    match (find_exe(&cache, "frpc"), find_exe(&cache, "frps")) {
        (Some(frpc), Some(frps)) => Some((frpc, frps)),
        _ => None,
    }
}

fn unique_dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "nfrp-store-interop-{tag}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("创建临时目录");
    dir
}

/// 拿一个当前空闲的 TCP 端口（bind 后立即释放，存在很小的竞争窗口）。
fn closed_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind 临时端口");
    let port = l.local_addr().expect("local_addr").port();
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

struct KillOnDrop(Option<Child>);

impl KillOnDrop {
    fn spawn(bin: &Path, cfg: &Path, out: &Path, err: &Path) -> Self {
        let mut cmd = Command::new(bin);
        cmd.arg("-c")
            .arg(cfg)
            .stdout(Stdio::from(
                fs::File::create(out).expect("创建 stdout 日志"),
            ))
            .stderr(Stdio::from(
                fs::File::create(err).expect("创建 stderr 日志"),
            ));
        hide_window(&mut cmd);
        let child = cmd
            .spawn()
            .unwrap_or_else(|e| panic!("启动 {} 失败: {e}", bin.display()));
        Self(Some(child))
    }

    fn stop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        self.stop();
    }
}

fn read_lossy(path: &Path) -> String {
    fs::read(path)
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_default()
}

fn wait_until(mut cond: impl FnMut() -> bool, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if cond() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn wait_for_log(path: &Path, needle: &str, timeout: Duration) -> bool {
    wait_until(|| read_lossy(path).contains(needle), timeout)
}

/// 官方 frpc 的 `proxy added: [...]` / `visitor added: [...]` 是**一条日志里
/// 列出本轮全部名字**（按 map 顺序），所以按多个子串而非单独一行去等。
fn wait_for_all_logs(path: &Path, needles: &[&str], timeout: Duration) -> bool {
    wait_until(
        || {
            let text = read_lossy(path);
            needles.iter().all(|needle| text.contains(needle))
        },
        timeout,
    )
}

fn wait_for_tcp(port: u16, timeout: Duration) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    wait_until(
        || TcpStream::connect_timeout(&addr, Duration::from_millis(300)).is_ok(),
        timeout,
    )
}

/// 测试内的 echo 后端：任意连接原样回写。
struct EchoServer {
    port: u16,
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl EchoServer {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind echo 后端");
        let port = listener.local_addr().expect("echo local_addr").port();
        listener.set_nonblocking(true).expect("echo nonblocking");
        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = Arc::clone(&stop);
        let handle = std::thread::spawn(move || {
            while !stop2.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        std::thread::spawn(move || {
                            let mut buf = [0u8; 4096];
                            loop {
                                match stream.read(&mut buf) {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => {
                                        if stream.write_all(&buf[..n]).is_err() {
                                            break;
                                        }
                                    }
                                }
                            }
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            port,
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for EchoServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn echo_once(port: u16, payload: &[u8]) -> bool {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, Duration::from_millis(500)) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(1500)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(1500)));
    if stream.write_all(payload).is_err() {
        return false;
    }
    let mut buf = vec![0u8; payload.len()];
    stream.read_exact(&mut buf).is_ok() && buf == payload
}

fn wait_echo(port: u16, payload: &[u8], timeout: Duration) -> bool {
    wait_until(|| echo_once(port, payload), timeout)
}

/// 最小原始 HTTP/1.1 请求（测试只连 127.0.0.1 的管理端口）。
/// 返回 `(状态码, 完整响应文本)`。
fn raw_http(port: u16, method: &str, path: &str, body: Option<&str>) -> (u16, String) {
    let body = body.unwrap_or("");
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(3))
        .unwrap_or_else(|e| panic!("连接管理端口 {port} 失败: {e}"));
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
    stream.write_all(req.as_bytes()).expect("写 HTTP 请求");
    let mut buf = Vec::new();
    // 某些响应是 Connection: close；读到 EOF 即结束。
    let _ = stream.read_to_end(&mut buf);
    let text = String::from_utf8_lossy(&buf).into_owned();
    let code = text
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (code, text)
}

fn http_json(port: u16, method: &str, path: &str, body: Option<&str>) -> (u16, serde_json::Value) {
    let (code, text) = raw_http(port, method, path, body);
    let json_part = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b)
        .unwrap_or(text.as_str());
    let value = serde_json::from_str(json_part.trim()).unwrap_or(serde_json::Value::Null);
    (code, value)
}

fn wait_admin(port: u16, timeout: Duration) -> bool {
    wait_until(
        || {
            let (code, _) = raw_http(port, "GET", "/api/status", None);
            code != 0
        },
        timeout,
    )
}

fn write_official_server_cfg(path: &Path, server_port: u16, token: &str) {
    fs::write(
        path,
        format!(
            "bindAddr = \"127.0.0.1\"\n\
             bindPort = {server_port}\n\
             auth.token = \"{token}\"\n\
             log.level = \"debug\"\n"
        ),
    )
    .expect("写官方 frps 配置");
}

fn write_official_client_cfg(
    path: &Path,
    server_port: u16,
    admin_port: u16,
    token: &str,
    store: &Path,
) {
    let store = store.to_string_lossy().replace('\\', "/");
    fs::write(
        path,
        format!(
            "serverAddr = \"127.0.0.1\"\n\
             serverPort = {server_port}\n\
             auth.token = \"{token}\"\n\
             loginFailExit = false\n\
             log.level = \"debug\"\n\
             webServer.addr = \"127.0.0.1\"\n\
             webServer.port = {admin_port}\n\
             \n\
             [store]\n\
             path = \"{store}\"\n"
        ),
    )
    .expect("写官方 frpc 配置");
}

fn write_nfrp_client_cfg(
    path: &Path,
    server_port: u16,
    admin_port: u16,
    token: &str,
    store: &Path,
) {
    let store = store.to_string_lossy().replace('\\', "/");
    fs::write(
        path,
        format!(
            "serverAddr = \"127.0.0.1\"\n\
             serverPort = {server_port}\n\
             auth.token = \"{token}\"\n\
             loginFailExit = false\n\
             logLevel = \"debug\"\n\
             \n\
             [webServer]\n\
             addr = \"127.0.0.1\"\n\
             port = {admin_port}\n\
             \n\
             [store]\n\
             path = \"{store}\"\n\
             \n\
             [transport.tls]\n\
             enable = false\n"
        ),
    )
    .expect("写 NFRP 客户端配置");
}

fn store_value(path: &Path) -> serde_json::Value {
    serde_json::from_str(&fs::read_to_string(path).expect("读 store")).expect("store 是合法 JSON")
}

fn array_has_name(value: &serde_json::Value, array: &str, name: &str) -> bool {
    value[array]
        .as_array()
        .is_some_and(|items| items.iter().any(|item| item["name"] == name))
}

/// NFRP ↔ 官方 frpc v0.72.1 的 `[store] path` 往返 + 官方 reload/restart。
#[test]
fn official_frpc_store_roundtrip_reload_and_restart() {
    let Some((frpc_bin, frps_bin)) = official_bins() else {
        eprintln!(
            "skip: 找不到官方 frpc/frps v0.72.1（设 NFRP_OFFICIAL_DIR 或 \
             放到 tmp/interop-cache/official-0.72.1/）"
        );
        return;
    };

    let dir = unique_dir("roundtrip");
    let echo = EchoServer::start();
    let echo_port = echo.port;
    let server_port = closed_port();
    let token = "r28-store-interop-token";
    let store = dir.join("store.json");
    let frps_cfg = dir.join("frps.toml");

    let official_admin_1 = closed_port();
    let official_admin_2 = closed_port();
    let nfrp_admin = closed_port();
    let remote_off = closed_port();
    let remote_nfrp = closed_port();
    let remote_plugin = closed_port();
    let visitor_bind_off = closed_port();
    let visitor_bind_nfrp = closed_port();

    // ---- 1. 官方 frps + frpc 启动，并通过官方 store API 写入 proxy + visitor ----
    write_official_server_cfg(&frps_cfg, server_port, token);

    let frps_out = dir.join("frps.out.log");
    let frps_err = dir.join("frps.err.log");
    let mut frps = KillOnDrop::spawn(&frps_bin, &frps_cfg, &frps_out, &frps_err);

    let frpc_cfg_1 = dir.join("frpc-1.toml");
    let frpc_out_1 = dir.join("frpc-1.out.log");
    let frpc_err_1 = dir.join("frpc-1.err.log");
    write_official_client_cfg(&frpc_cfg_1, server_port, official_admin_1, token, &store);
    let mut frpc_1 = KillOnDrop::spawn(&frpc_bin, &frpc_cfg_1, &frpc_out_1, &frpc_err_1);

    assert!(
        wait_for_log(
            &frpc_out_1,
            "login to server success",
            Duration::from_secs(20)
        ),
        "官方 frpc 未登录官方 frps：\n{}\n{}",
        read_lossy(&frpc_out_1),
        read_lossy(&frpc_err_1)
    );
    assert!(wait_admin(official_admin_1, Duration::from_secs(15)));

    let off_proxy = serde_json::json!({
        "name": "off-tcp",
        "type": "tcp",
        "tcp": { "localIP": "127.0.0.1", "localPort": echo_port, "remotePort": remote_off }
    })
    .to_string();
    let (code, text) = raw_http(
        official_admin_1,
        "POST",
        "/api/store/proxies",
        Some(&off_proxy),
    );
    assert_eq!(code, 200, "官方 store 写 proxy 失败: {text}");

    let off_visitor = serde_json::json!({
        "name": "off-visitor",
        "type": "stcp",
        "stcp": {
            "serverName": "off-tcp",
            "secretKey": "sk-off",
            "bindAddr": "127.0.0.1",
            "bindPort": visitor_bind_off
        }
    })
    .to_string();
    let (code, text) = raw_http(
        official_admin_1,
        "POST",
        "/api/store/visitors",
        Some(&off_visitor),
    );
    assert_eq!(code, 200, "官方 store 写 visitor 失败: {text}");

    assert!(wait_for_log(
        &frpc_out_1,
        "proxy added: [off-tcp]",
        Duration::from_secs(10)
    ));
    assert!(wait_for_log(
        &frpc_out_1,
        "visitor added: [off-visitor]",
        Duration::from_secs(10)
    ));
    assert!(
        wait_echo(remote_off, b"official-before-nfrp", Duration::from_secs(10)),
        "官方 frpc 自己建的隧道应可用"
    );

    let official_store = store_value(&store);
    assert!(array_has_name(&official_store, "proxies", "off-tcp"));
    assert!(array_has_name(&official_store, "visitors", "off-visitor"));
    let off_raw = official_store["proxies"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "off-tcp")
        .unwrap();
    assert_eq!(off_raw["localIP"], "127.0.0.1");
    assert_eq!(off_raw["localPort"], echo_port as u64);

    // 停官方 frpc（保留 frps；NFRP 接下来登录同一个官方 frps）。
    frpc_1.stop();
    assert!(
        wait_until(|| !echo_once(remote_off, b""), Duration::from_secs(5)),
        "停掉官方 frpc 后 remote_off 应不再可用"
    );

    // ---- 2. NFRP 读官方 store：代理真正恢复并注册到官方 frps，访客任务也启动 ----
    let nfrp_cfg = dir.join("nfrp.toml");
    let nfrp_out = dir.join("nfrp.out.log");
    let nfrp_err = dir.join("nfrp.err.log");
    write_nfrp_client_cfg(&nfrp_cfg, server_port, nfrp_admin, token, &store);
    let mut nfrp = KillOnDrop::spawn(&PathBuf::from(CLIENT_BIN), &nfrp_cfg, &nfrp_out, &nfrp_err);

    assert!(
        wait_for_log(&nfrp_out, "登录成功", Duration::from_secs(20))
            || wait_for_log(&nfrp_err, "登录成功", Duration::from_secs(5)),
        "NFRP 客户端未登录官方 frps：\n{}\n{}",
        read_lossy(&nfrp_out),
        read_lossy(&nfrp_err)
    );
    assert!(wait_admin(nfrp_admin, Duration::from_secs(15)));
    assert!(
        wait_for_log(
            &nfrp_out,
            "从 store 恢复了动态添加的代理",
            Duration::from_secs(10)
        ),
        "NFRP 应报告从官方 store 恢复代理：\n{}",
        read_lossy(&nfrp_out)
    );
    assert!(
        wait_echo(remote_off, b"nfrp-loaded-official", Duration::from_secs(20)),
        "NFRP 恢复官方 store 的 off-tcp 后应能经官方 frps 回显：\n{}\n{}",
        read_lossy(&nfrp_out),
        read_lossy(&nfrp_err)
    );
    assert!(
        wait_for_tcp(visitor_bind_off, Duration::from_secs(15)),
        "NFRP 应把官方 store 的 off-visitor 恢复成真实 visitor 监听端口（store + main 合并 + reload 生效）"
    );

    let (code, body) = http_json(nfrp_admin, "GET", "/api/store/proxies", None);
    assert_eq!(
        code, 200,
        "NFRP /api/store/proxies 应列出官方 store 的代理: {body}"
    );
    assert!(
        body["proxies"]
            .as_array()
            .is_some_and(|a| a.iter().any(|p| p["name"] == "off-tcp")),
        "NFRP store 代理列表缺 off-tcp: {body}"
    );
    let (code, body) = http_json(nfrp_admin, "GET", "/api/store/visitors", None);
    assert_eq!(
        code, 200,
        "NFRP /api/store/visitors 应列出官方 store 的访客: {body}"
    );
    assert!(
        body["visitors"]
            .as_array()
            .is_some_and(|a| a.iter().any(|v| v["name"] == "off-visitor")),
        "NFRP store visitor 列表缺 off-visitor: {body}"
    );

    // ---- 3. NFRP 增改 store（官方形状）：新增 tcp 代理 + 新增 visitor ----
    let nfrp_proxy = serde_json::json!({
        "name": "nfrp-added",
        "type": "tcp",
        "tcp": { "localIP": "127.0.0.1", "localPort": echo_port, "remotePort": remote_nfrp }
    })
    .to_string();
    let (code, body) = http_json(nfrp_admin, "POST", "/api/store/proxies", Some(&nfrp_proxy));
    assert_eq!(code, 200, "NFRP 新增 store proxy 失败: {body}");
    assert!(
        wait_echo(remote_nfrp, b"nfrp-added-echo", Duration::from_secs(20)),
        "NFRP 新增的 nfrp-added 应立即可用：\n{}\n{}",
        read_lossy(&nfrp_out),
        read_lossy(&nfrp_err)
    );

    let nfrp_visitor = serde_json::json!({
        "name": "nfrp-visitor",
        "type": "stcp",
        "stcp": {
            "serverName": "off-tcp",
            "secretKey": "sk-nfrp",
            "bindAddr": "127.0.0.1",
            "bindPort": visitor_bind_nfrp
        }
    })
    .to_string();
    let (code, body) = http_json(
        nfrp_admin,
        "POST",
        "/api/store/visitors",
        Some(&nfrp_visitor),
    );
    assert_eq!(code, 200, "NFRP 新增 store visitor 失败: {body}");
    assert!(
        wait_for_tcp(visitor_bind_nfrp, Duration::from_secs(15)),
        "NFRP 新增的 store visitor 应经即时 reload 立即监听本地端口"
    );

    // NFRP 创建一个带官方 `https2http`/`static_file` 插件形状的代理：官方 frpc
    // 重启后必须能按 `TypedClientPluginOptions` 解码（NFRP 写的 plugin 对象是 camelCase）。
    let plugin_local = dir.to_string_lossy().replace('\\', "/");
    let nfrp_plugin = serde_json::json!({
        "name": "nfrp-plugin",
        "type": "tcp",
        "tcp": {
            "remotePort": remote_plugin,
            "plugin": { "type": "static_file", "localPath": plugin_local }
        }
    })
    .to_string();
    let (code, body) = http_json(nfrp_admin, "POST", "/api/store/proxies", Some(&nfrp_plugin));
    assert_eq!(code, 200, "NFRP 新增 store 插件代理失败: {body}");

    // 磁盘上必须是官方 v0.72.1 的形状，且原有官方数据没丢。
    let nfrp_written = store_value(&store);
    assert_eq!(nfrp_written["version"], 1, "NFRP 版本扩展字段");
    for name in ["off-tcp", "nfrp-added", "nfrp-plugin"] {
        assert!(
            array_has_name(&nfrp_written, "proxies", name),
            "NFRP 写回后缺代理 {name}: {nfrp_written}"
        );
    }
    for name in ["off-visitor", "nfrp-visitor"] {
        assert!(
            array_has_name(&nfrp_written, "visitors", name),
            "NFRP 写回后缺访客 {name}: {nfrp_written}"
        );
    }
    let nfrp_added_raw = nfrp_written["proxies"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "nfrp-added")
        .unwrap();
    assert_eq!(nfrp_added_raw["type"], "tcp");
    assert_eq!(nfrp_added_raw["localIP"], "127.0.0.1");
    assert_eq!(nfrp_added_raw["localPort"], echo_port as u64);
    assert_eq!(nfrp_added_raw["remotePort"], remote_nfrp as u64);
    assert!(nfrp_added_raw.get("local_addr").is_none());
    assert!(nfrp_added_raw.get("remote_port").is_none());
    assert_eq!(nfrp_added_raw["origin"], "local");
    let nfrp_plugin_raw = nfrp_written["proxies"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "nfrp-plugin")
        .unwrap();
    assert_eq!(nfrp_plugin_raw["plugin"]["type"], "static_file");
    assert_eq!(nfrp_plugin_raw["plugin"]["localPath"], plugin_local);
    let off_nfrp_raw = nfrp_written["proxies"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "off-tcp")
        .unwrap();
    assert_eq!(off_nfrp_raw["localIP"], "127.0.0.1");
    assert_eq!(off_nfrp_raw["localPort"], echo_port as u64);
    assert_eq!(off_nfrp_raw["remotePort"], remote_off as u64);

    // 再测一次 NFRP `/api/reload`：store 里的官方访客 / 代理不能被 reload 停掉。
    let (code, body) = http_json(nfrp_admin, "GET", "/api/reload", None);
    assert!(
        code == 200 || code == 204 || code == 400,
        "NFRP /api/reload 响应异常: {code} {body}"
    );
    assert!(
        wait_for_tcp(visitor_bind_off, Duration::from_secs(10)),
        "NFRP reload 后 store 里的 off-visitor 仍应监听"
    );

    nfrp.stop();
    assert!(
        wait_until(|| !echo_once(remote_nfrp, b""), Duration::from_secs(5)),
        "停掉 NFRP 后 nfrp-added 应不再可用"
    );

    // ---- 4. 官方 frpc 重新读取 NFRP 写出的 store（重启 + 官方 reload）----
    let frpc_cfg_2 = dir.join("frpc-2.toml");
    let frpc_out_2 = dir.join("frpc-2.out.log");
    let frpc_err_2 = dir.join("frpc-2.err.log");
    write_official_client_cfg(&frpc_cfg_2, server_port, official_admin_2, token, &store);
    let mut frpc_2 = KillOnDrop::spawn(&frpc_bin, &frpc_cfg_2, &frpc_out_2, &frpc_err_2);

    assert!(
        wait_for_log(
            &frpc_out_2,
            "login to server success",
            Duration::from_secs(20)
        ),
        "官方 frpc 重启后没登录上：\n{}\n{}",
        read_lossy(&frpc_out_2),
        read_lossy(&frpc_err_2)
    );
    assert!(
        wait_for_all_logs(
            &frpc_out_2,
            &["proxy added:", "off-tcp"],
            Duration::from_secs(15)
        ),
        "官方 frpc 重启后没加载被 NFRP 改写过的 off-tcp：\n{}\n{}",
        read_lossy(&frpc_out_2),
        read_lossy(&frpc_err_2)
    );
    assert!(
        wait_for_all_logs(
            &frpc_out_2,
            &["proxy added:", "nfrp-added"],
            Duration::from_secs(15)
        ),
        "官方 frpc 读不了 NFRP 创建的 nfrp-added（NFRP 写出的 store 必须官方兼容）：\n{}\n{}",
        read_lossy(&frpc_out_2),
        read_lossy(&frpc_err_2)
    );
    assert!(
        wait_for_all_logs(
            &frpc_out_2,
            &["proxy added:", "nfrp-plugin"],
            Duration::from_secs(15)
        ),
        "官方 frpc 读不了 NFRP 创建的插件代理 nfrp-plugin：\n{}\n{}",
        read_lossy(&frpc_out_2),
        read_lossy(&frpc_err_2)
    );
    assert!(
        wait_for_log(
            &frpc_out_2,
            "[nfrp-plugin] start proxy success",
            Duration::from_secs(15)
        ),
        "nfrp-plugin 未在官方 frpc 上启动成功：\n{}",
        read_lossy(&frpc_out_2)
    );
    assert!(
        wait_for_all_logs(
            &frpc_out_2,
            &["visitor added:", "off-visitor"],
            Duration::from_secs(15)
        ),
        "官方 frpc 重启后丢了官方原本的 off-visitor：\n{}\n{}",
        read_lossy(&frpc_out_2),
        read_lossy(&frpc_err_2)
    );
    assert!(
        wait_for_all_logs(
            &frpc_out_2,
            &["visitor added:", "nfrp-visitor"],
            Duration::from_secs(15)
        ),
        "官方 frpc 读不了 NFRP 创建的 nfrp-visitor：\n{}\n{}",
        read_lossy(&frpc_out_2),
        read_lossy(&frpc_err_2)
    );
    assert!(
        wait_echo(
            remote_off,
            b"official-after-nfrp-off",
            Duration::from_secs(10)
        ),
        "官方 frpc 重启后 off-tcp 应仍可回显"
    );
    assert!(
        wait_echo(
            remote_nfrp,
            b"official-after-nfrp-added",
            Duration::from_secs(10)
        ),
        "官方 frpc 重启后 nfrp-added 应可回显"
    );

    // 官方 /api/reload 后仍保留 visitors（NFRP 写入的 origin/version 扩展不影响协议）。
    assert!(wait_admin(official_admin_2, Duration::from_secs(15)));
    let (code, text) = raw_http(official_admin_2, "GET", "/api/reload", None);
    assert_eq!(code, 200, "官方 reload 失败: {text}");
    assert!(
        wait_for_log(&frpc_out_2, "success reload conf", Duration::from_secs(10)),
        "官方 reload 未成功：\n{}",
        read_lossy(&frpc_out_2)
    );
    assert!(
        wait_for_tcp(visitor_bind_off, Duration::from_secs(10))
            && wait_for_tcp(visitor_bind_nfrp, Duration::from_secs(10)),
        "官方 reload 后两个 visitor 仍应监听"
    );
    let after_reload = store_value(&store);
    assert!(array_has_name(&after_reload, "proxies", "nfrp-added"));
    assert!(array_has_name(&after_reload, "visitors", "nfrp-visitor"));

    // 收尾：显式停掉进程再删目录（Drop 也会兜底 kill）。
    frpc_2.stop();
    frps.stop();
    drop(echo);
    let _ = fs::remove_dir_all(&dir);
}
