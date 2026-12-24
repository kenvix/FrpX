//! Round 27 P1：客户端 `reload` 必须像官方 frp v0.72.1 一样按**证书内容**刷新
//! 未变化的 `https2http` / `https2https` / `tls2raw` 插件，而不是只靠
//! mtime + size 的惰性缓存。
//!
//! 真进程端到端回归（真实 `frpx-server` + `frpx-client`）：
//! 1. 初始 `https2http` 代理发 cert1；
//! 2. 把 cert1 换成**同长度** cert2 并把文件 mtime 恢复到原值（stamp 完全不变），
//!    跑 `frpx-client reload -c` 后，vhost TLS 必须开始发 cert2；
//! 3. 写入坏证书再 reload：reload 仍成功（rc 0），旧 cert2 继续生效，且
//!    官方形状的 `/api/status` 对应代理 `err` 带 `reload plugin https2http: ...`
//!    （`status` 仍为 `running`）；恢复 cert2 并 reload 后错误清掉。
//!
//! 同目录下找不到 `frpx-server` 时打印 skip（与 `http_upgrade_e2e.rs` 一致）。

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant, SystemTime};

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};

const CLIENT_BIN: &str = env!("CARGO_BIN_EXE_frpx-client");
const TOKEN: &str = "round27-reload-cert-token";
const CERT_HOST: &str = "reload.example.com";

fn server_binary() -> Option<PathBuf> {
    let name = if cfg!(windows) {
        "frpx-server.exe"
    } else {
        "frpx-server"
    };
    let next_to_client = Path::new(CLIENT_BIN).with_file_name(name);
    if next_to_client.is_file() {
        return Some(next_to_client);
    }
    if let Some(dir) = std::env::var_os("CARGO_TARGET_DIR") {
        let p = PathBuf::from(dir).join("debug").join(name);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn unique_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "frpx-reload-cert-e2e-{tag}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("创建临时目录");
    dir
}

fn reserve_loopback_listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").expect("保留本机回环端口")
}

fn read_lossy(path: &Path) -> String {
    let mut bytes = Vec::new();
    if let Ok(mut f) = fs::File::open(path) {
        let _ = f.read_to_end(&mut bytes);
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

#[cfg(windows)]
fn hide_window(cmd: &mut Command) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    cmd.creation_flags(CREATE_NO_WINDOW);
}

#[cfg(not(windows))]
fn hide_window(_cmd: &mut Command) {}

struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// 本机 HTTP 上游：回一个固定 200，证明证书刷新后代理仍在正常转发。
fn spawn_http_backend() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind 本机 HTTP 上游");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 1024];
                loop {
                    match stream.read(&mut chunk) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            buf.extend_from_slice(&chunk[..n]);
                            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                let body = b"reload-cert-backend-ok";
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(body);
                let _ = stream.flush();
            });
        }
    });
    port
}

/// 生成同一私钥签发、PEM 字节长度相同的两张自签证书，返回
/// `(cert1_pem, cert2_pem, key_pem, cert1_der, cert2_der)`。
fn same_size_cert_pair() -> (String, String, String, Vec<u8>, Vec<u8>) {
    let key = rcgen::KeyPair::generate().expect("生成测试私钥");
    let make = |serial: u8| {
        let mut params = rcgen::CertificateParams::new(vec![CERT_HOST.to_string()]).unwrap();
        params.serial_number = Some(rcgen::SerialNumber::from_slice(&[serial; 8]));
        params.self_signed(&key).unwrap()
    };
    let c1 = make(1);
    let c2 = make(2);
    let c1_der = c1.der().as_ref().to_vec();
    let c2_der = c2.der().as_ref().to_vec();
    let (pem1, pem2) = (c1.pem(), c2.pem());
    let target = pem1.len().max(pem2.len());
    let pad = |mut pem: String| {
        while pem.len() < target {
            pem.push('\n');
        }
        pem
    };
    (pad(pem1), pad(pem2), key.serialize_pem(), c1_der, c2_der)
}

fn restore_mtime(path: &Path, modified: SystemTime) {
    let f = fs::OpenOptions::new()
        .write(true)
        .open(path)
        .expect("打开证书文件以恢复 mtime");
    f.set_times(fs::FileTimes::new().set_modified(modified))
        .expect("恢复证书文件 mtime");
}

/// 走 vhost HTTPS 端口做一次 TLS 握手 + GET，返回 `(对端叶子证书 DER, 响应)`。
fn tls_fetch(port: u16) -> Result<(Vec<u8>, String), String> {
    let cfg = frpx_common::frp::tls::client_config().map_err(|e| format!("{e:#}"))?;
    let name = rustls::pki_types::ServerName::try_from(CERT_HOST).map_err(|e| e.to_string())?;
    let conn = rustls::ClientConnection::new(cfg, name).map_err(|e| e.to_string())?;
    let sock = TcpStream::connect(("127.0.0.1", port)).map_err(|e| format!("connect: {e}"))?;
    sock.set_read_timeout(Some(Duration::from_secs(3))).ok();
    sock.set_write_timeout(Some(Duration::from_secs(3))).ok();
    let mut tls = rustls::StreamOwned::new(conn, sock);
    tls.write_all(b"GET / HTTP/1.1\r\nHost: reload.example.com\r\nConnection: close\r\n\r\n")
        .map_err(|e| format!("write: {e}"))?;
    tls.flush().map_err(|e| format!("flush: {e}"))?;
    let leaf = tls
        .conn
        .peer_certificates()
        .and_then(|certs| certs.first())
        .map(|c| c.as_ref().to_vec())
        .ok_or_else(|| "server sent no certificate".to_string())?;
    let mut resp = Vec::new();
    tls.read_to_end(&mut resp)
        .map_err(|e| format!("read: {e}"))?;
    Ok((leaf, String::from_utf8_lossy(&resp).into_owned()))
}

/// 直接走本地管理 HTTP API 读 `/api/status`，返回 body 文本。
fn http_get_status(port: u16) -> Result<String, String> {
    let mut sock =
        TcpStream::connect(("127.0.0.1", port)).map_err(|e| format!("connect web: {e}"))?;
    sock.set_read_timeout(Some(Duration::from_secs(5))).ok();
    let cred = BASE64.encode("admin:pw");
    let req = format!(
        "GET /api/status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Basic {cred}\r\nConnection: close\r\n\r\n"
    );
    sock.write_all(req.as_bytes())
        .map_err(|e| format!("write web: {e}"))?;
    let mut raw = Vec::new();
    sock.read_to_end(&mut raw)
        .map_err(|e| format!("read web: {e}"))?;
    let text = String::from_utf8_lossy(&raw);
    let (_, body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| format!("malformed admin response: {text}"))?;
    Ok(body.to_string())
}

/// 在官方形状的 `/api/status`（顶层 `type -> []ProxyStatusResp`）里按名字找
/// 一条，返回 `(registered, err)`：`running` 等价于「已注册」，`err` 即
/// 官方 `WorkingStatus.Err`。这个 helper 同时钉住：FrpX 客户端的 `/api/status`
/// 必须能被官方 frpc 的 SDK 形状直接解码（不能再包 `{"data": ...}`）。
fn status_proxy(port: u16, name: &str) -> Result<(bool, String), String> {
    let body = http_get_status(port)?;
    let v: serde_json::Value =
        serde_json::from_str(&body).map_err(|e| format!("bad status JSON: {e}: {body}"))?;
    for proxies in v
        .as_object()
        .ok_or_else(|| format!("status is not a map: {body}"))?
        .values()
    {
        let Some(proxies) = proxies.as_array() else {
            continue;
        };
        if let Some(p) = proxies.iter().find(|p| p["name"] == name) {
            return Ok((
                p["status"] == "running",
                p["err"].as_str().unwrap_or_default().to_string(),
            ));
        }
    }
    Err(format!("status missing proxy {name}: {body}"))
}

fn wait_until<T>(timeout: Duration, mut f: impl FnMut() -> Option<T>) -> Option<T> {
    let start = Instant::now();
    loop {
        if let Some(v) = f() {
            return Some(v);
        }
        if start.elapsed() >= timeout {
            return None;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn run_reload(config: &Path) -> (bool, String) {
    let out = Command::new(CLIENT_BIN)
        .arg("reload")
        .arg("-c")
        .arg(config)
        .output()
        .expect("运行 frpx-client reload");
    (
        out.status.success(),
        format!(
            "rc={:?} stdout={} stderr={}",
            out.status.code(),
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

#[test]
fn reload_refreshes_same_stamp_cert_and_reports_invalid_pem_in_status() {
    let Some(server_bin) = server_binary() else {
        eprintln!("skip: 找不到同目录的 frpx-server 二进制（先构建整个 workspace 再跑此测试）");
        return;
    };

    let dir = unique_dir("same-stamp");
    let control_listener = reserve_loopback_listener();
    let control_port = control_listener.local_addr().expect("读取控制端口").port();
    let https_listener = reserve_loopback_listener();
    let https_port = https_listener.local_addr().expect("读取 HTTPS 端口").port();
    let web_listener = reserve_loopback_listener();
    let web_port = web_listener.local_addr().expect("读取面板端口").port();
    let backend_port = spawn_http_backend();
    let (c1_pem, c2_pem, key_pem, c1_der, c2_der) = same_size_cert_pair();

    let crt = dir.join("cert.pem");
    let key = dir.join("key.pem");
    fs::write(&crt, &c1_pem).unwrap();
    fs::write(&key, &key_pem).unwrap();
    let original_mtime = fs::metadata(&crt).unwrap().modified().unwrap();

    let server_cfg = dir.join("server.toml");
    let client_cfg = dir.join("client.toml");
    fs::write(
        &server_cfg,
        format!(
            "bindPort = {control_port}\n\
             vhostHTTPSPort = {https_port}\n\
             auth.method = \"token\"\n\
             auth.token = \"{TOKEN}\"\n\
             [httpSys]\n\
             enable = false\n"
        ),
    )
    .expect("写 server.toml");
    fs::write(
        &client_cfg,
        format!(
            "serverAddr = \"127.0.0.1\"\n\
             serverPort = {control_port}\n\
             auth.method = \"token\"\n\
             auth.token = \"{TOKEN}\"\n\
             webServer.addr = \"127.0.0.1\"\n\
             webServer.port = {web_port}\n\
             webServer.user = \"admin\"\n\
             webServer.password = \"pw\"\n\
             [[proxies]]\n\
             name = \"tls\"\n\
             type = \"https\"\n\
             customDomains = [\"{CERT_HOST}\"]\n\
             [proxies.plugin]\n\
             type = \"https2http\"\n\
             localAddr = \"127.0.0.1:{backend_port}\"\n\
             crtPath = \"{}\"\n\
             keyPath = \"{}\"\n",
            crt.to_string_lossy().replace('\\', "/"),
            key.to_string_lossy().replace('\\', "/"),
        ),
    )
    .expect("写 client.toml");

    let server_out = dir.join("server.out.log");
    let server_err = dir.join("server.err.log");
    let client_out = dir.join("client.out.log");
    let client_err = dir.join("client.err.log");

    let mut srv_cmd = Command::new(&server_bin);
    srv_cmd
        .arg("-c")
        .arg(&server_cfg)
        .stdout(Stdio::from(fs::File::create(&server_out).unwrap()))
        .stderr(Stdio::from(fs::File::create(&server_err).unwrap()));
    hide_window(&mut srv_cmd);
    drop(control_listener);
    drop(https_listener);
    let _srv = KillOnDrop(srv_cmd.spawn().expect("启动 frpx-server"));

    let mut cli_cmd = Command::new(CLIENT_BIN);
    cli_cmd
        .arg("-c")
        .arg(&client_cfg)
        .stdout(Stdio::from(fs::File::create(&client_out).unwrap()))
        .stderr(Stdio::from(fs::File::create(&client_err).unwrap()));
    hide_window(&mut cli_cmd);
    drop(web_listener);
    let _cli = KillOnDrop(cli_cmd.spawn().expect("启动 frpx-client"));

    let dump_logs = || {
        format!(
            "--- frpx-client stdout ---\n{}\n--- frpx-client stderr ---\n{}\n\
             --- frpx-server stdout ---\n{}\n--- frpx-server stderr ---\n{}",
            read_lossy(&client_out),
            read_lossy(&client_err),
            read_lossy(&server_out),
            read_lossy(&server_err),
        )
    };

    // 初始：vhost HTTPS 必须能握手并发出 cert1（同时验证后端可用）。
    let initial = wait_until(Duration::from_secs(25), || {
        tls_fetch(https_port)
            .ok()
            .filter(|(leaf, _)| leaf == &c1_der)
    });
    assert!(
        initial.is_some(),
        "25 秒内没有等到 https2http 代理发出 cert1。\n{}",
        dump_logs()
    );
    let (_, resp) = tls_fetch(https_port).expect("初始 TLS 请求");
    assert!(
        resp.contains("reload-cert-backend-ok"),
        "初始代理应正常转发到后端：{resp}\n{}",
        dump_logs()
    );

    // 同大小 cert1 -> cert2，并恢复原 mtime：mtime + size stamp 完全不变。
    fs::write(&crt, &c2_pem).unwrap();
    assert_eq!(fs::read(&crt).unwrap().len(), c1_pem.len());
    restore_mtime(&crt, original_mtime);
    assert_eq!(
        fs::metadata(&crt).unwrap().modified().unwrap(),
        original_mtime,
        "前提：恢复后 mtime 必须与原来完全一致"
    );

    let (ok, reload_out) = run_reload(&client_cfg);
    assert!(ok, "证书轮换后的 reload 必须成功：{reload_out}");

    // reload 请求返回时主循环已刷新缓存；给新握手一点时间。
    let refreshed = wait_until(Duration::from_secs(10), || {
        tls_fetch(https_port)
            .ok()
            .filter(|(leaf, _)| leaf == &c2_der)
    });
    assert!(
        refreshed.is_some(),
        "同大小同 mtime 轮换后 reload 必须开始发 cert2。\nreload: {reload_out}\n{}",
        dump_logs()
    );
    let (_, resp2) = tls_fetch(https_port).expect("换证后的 TLS 请求");
    assert!(
        resp2.contains("reload-cert-backend-ok"),
        "换证后代理仍应正常转发：{resp2}\n{}",
        dump_logs()
    );

    // 写坏证书：reload 仍须 rc 0、旧 cert2 继续可用、状态里出现错误。
    let mut invalid = b"not a certificate\n".to_vec();
    invalid.resize(c1_pem.len(), b'\n');
    fs::write(&crt, &invalid).unwrap();
    restore_mtime(&crt, original_mtime);

    let (ok, reload_out) = run_reload(&client_cfg);
    assert!(
        ok,
        "坏证书不应让 reload 失败（官方仍返回成功）：{reload_out}"
    );

    let bad_status = wait_until(Duration::from_secs(5), || {
        let (registered, error) = status_proxy(web_port, "tls").ok()?;
        (!error.is_empty()).then_some((registered, error))
    });
    let (registered, error) = bad_status.unwrap_or_else(|| {
        panic!(
            "坏证书 reload 后 /api/status 的 tls.err 必须非空。\nreload: {reload_out}\n{}",
            dump_logs()
        )
    });
    assert!(registered, "证书错误不应把已注册代理标成未注册：{error}");
    assert!(
        error.contains("reload plugin https2http") && error.contains("PEM"),
        "状态错误应带官方风格的 reload plugin 与 PEM 解析原因：{error}"
    );
    let (bad_leaf, _) = tls_fetch(https_port).expect("坏证书后仍应能用旧证书握手");
    assert_eq!(
        bad_leaf,
        c2_der,
        "坏证书时必须继续使用上一次成功的 cert2。\n{}",
        dump_logs()
    );

    // 恢复 cert2（同 mtime）：reload 后错误清掉，证书仍是 cert2。
    fs::write(&crt, &c2_pem).unwrap();
    restore_mtime(&crt, original_mtime);
    let (ok, reload_out) = run_reload(&client_cfg);
    assert!(ok, "恢复合法证书后的 reload 应成功：{reload_out}");
    let cleared = wait_until(Duration::from_secs(5), || {
        let (registered, error) = status_proxy(web_port, "tls").ok()?;
        (registered && error.is_empty()).then_some(())
    });
    assert!(
        cleared.is_some(),
        "恢复合法证书后 /api/status 的证书错误应清掉（registered 保持 true）。\nreload: {reload_out}\n{}",
        dump_logs()
    );
    let (final_leaf, _) = tls_fetch(https_port).expect("恢复后 TLS 请求");
    assert_eq!(final_leaf, c2_der, "恢复后应继续发 cert2");

    drop(_cli);
    drop(_srv);
    let _ = fs::remove_dir_all(&dir);
}
