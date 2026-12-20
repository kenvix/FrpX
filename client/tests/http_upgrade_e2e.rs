//! 真实 `frpx-server` 二进制 + 真实 `frpx-client` 二进制的 HTTP Upgrade
//! 端到端回归：控制登录、TCP 代理注册、工作连接建立与回显全部走
//! `http-upgrade` / `http-upgrade-tls`。
//!
//! 服务端二进制由 Cargo 同工作区构建，与客户端二进制在同一 `target/debug`
//! 目录；找不到时（例如只单独构建了 client 包）打印 skip，不把普通
//! `cargo test` 变成必须依赖另一个包产物的门禁。进程内协议级 e2e 在
//! `server/tests/http_upgrade_e2e.rs` 始终运行。

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const CLIENT_BIN: &str = env!("CARGO_BIN_EXE_frpx-client");
const TOKEN: &str = "http-upgrade-binary-e2e-token";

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
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "frpx-http-upgrade-e2e-{tag}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("创建临时目录");
    dir
}

fn closed_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind 临时端口");
    let port = l.local_addr().unwrap().port();
    drop(l);
    port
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

/// 本机 TCP 回显服务（内网目标）。
fn spawn_echo() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind echo");
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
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
    });
    port
}

fn run_binary_case(
    server_bin: &Path,
    name: &str,
    protocol: &str,
    path: &str,
    upgrade: &str,
    tcp_mux: bool,
) {
    let dir = unique_dir(name);
    let control_port = closed_port();
    let remote_port = closed_port();
    let echo_port = spawn_echo();

    let server_cfg = dir.join("server.toml");
    let client_cfg = dir.join("client.toml");
    let http_upgrade_table = if !path.is_empty() || upgrade != "frp" {
        format!(
            "[transport.httpUpgrade]\n\
             path = \"{path}\"\n\
             upgrade = \"{upgrade}\"\n"
        )
    } else {
        String::new()
    };
    fs::write(
        &server_cfg,
        format!(
            "bindAddr = \"127.0.0.1\"\n\
             bindPort = {control_port}\n\
             auth.token = \"{TOKEN}\"\n\
             logLevel = \"debug\"\n\
             \n\
             [httpSys]\n\
             enable = false\n\
             \n\
             [transport]\n\
             protocol = \"{protocol}\"\n\
             \n\
             {http_upgrade_table}"
        ),
    )
    .expect("写 server.toml");
    fs::write(
        &client_cfg,
        format!(
            "serverAddr = \"127.0.0.1\"\n\
             serverPort = {control_port}\n\
             auth.token = \"{TOKEN}\"\n\
             loginFailExit = false\n\
             logLevel = \"debug\"\n\
             \n\
             [transport]\n\
             protocol = \"{protocol}\"\n\
             tcpMux = {tcp_mux}\n\
             \n\
             [transport.tls]\n\
             enable = false\n\
             \n\
             [transport.httpUpgrade]\n\
             path = \"{path}\"\n\
             upgrade = \"{upgrade}\"\n\
             \n\
             [[proxies]]\n\
             name = \"hu-echo\"\n\
             type = \"tcp\"\n\
             localIP = \"127.0.0.1\"\n\
             localPort = {echo_port}\n\
             remotePort = {remote_port}\n"
        ),
    )
    .expect("写 client.toml");

    let server_out = dir.join("server.out.log");
    let server_err = dir.join("server.err.log");
    let client_out = dir.join("client.out.log");
    let client_err = dir.join("client.err.log");

    let mut srv_cmd = Command::new(server_bin);
    srv_cmd
        .arg("-c")
        .arg(&server_cfg)
        .stdout(Stdio::from(fs::File::create(&server_out).unwrap()))
        .stderr(Stdio::from(fs::File::create(&server_err).unwrap()));
    hide_window(&mut srv_cmd);
    let _srv = KillOnDrop(srv_cmd.spawn().expect("启动 frpx-server"));

    std::thread::sleep(Duration::from_millis(500));

    let mut cli_cmd = Command::new(CLIENT_BIN);
    cli_cmd
        .arg("-c")
        .arg(&client_cfg)
        .stdout(Stdio::from(fs::File::create(&client_out).unwrap()))
        .stderr(Stdio::from(fs::File::create(&client_err).unwrap()));
    hide_window(&mut cli_cmd);
    let _cli = KillOnDrop(cli_cmd.spawn().expect("启动 frpx-client"));

    let deadline = Instant::now() + Duration::from_secs(20);
    let mut client_text;
    let mut server_text;
    loop {
        client_text = read_lossy(&client_out);
        server_text = read_lossy(&server_out);
        if client_text.contains("登录成功")
            && (server_text.contains("HTTP Upgrade 控制连接已建立")
                || server_text.contains("HTTP Upgrade"))
        {
            break;
        }
        if Instant::now() >= deadline {
            panic!(
                "{name}: 20 秒内没有完成 HTTP Upgrade 登录。\n\
                 --- frpx-client stdout ---\n{client_text}\n\
                 --- frpx-client stderr ---\n{}\n\
                 --- frpx-server stdout ---\n{server_text}\n\
                 --- frpx-server stderr ---\n{}",
                read_lossy(&client_err),
                read_lossy(&server_err),
            );
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    assert!(
        client_text.contains("控制连接改走 HTTP Upgrade 传输"),
        "{name}: 客户端必须真的走 HTTP Upgrade：\n{client_text}"
    );
    assert!(
        !client_text.contains("握手失败"),
        "{name}: HTTP Upgrade 握手不能失败：\n{client_text}"
    );
    assert!(
        server_text.contains("HTTP Upgrade 控制连接已建立"),
        "{name}: 服务端必须记录到 HTTP Upgrade 控制连接：\n{server_text}"
    );

    // 公网端口 -> 服务端 -> 升级后的工作连接 -> 本机回显。
    let payload = b"real-binary-http-upgrade-echo";
    let echo_deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let echoed = (|| -> Option<Vec<u8>> {
            let mut s = TcpStream::connect(("127.0.0.1", remote_port)).ok()?;
            s.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
            s.write_all(payload).ok()?;
            let mut buf = vec![0u8; payload.len()];
            s.read_exact(&mut buf).ok()?;
            Some(buf)
        })();
        if echoed.as_deref() == Some(payload.as_slice()) {
            break;
        }
        if Instant::now() >= echo_deadline {
            panic!(
                "{name}: 真实二进制经 HTTP Upgrade 的代理回显失败。\n\
                 --- frpx-client stdout ---\n{}\n\
                 --- frpx-client stderr ---\n{}\n\
                 --- frpx-server stdout ---\n{}\n\
                 --- frpx-server stderr ---\n{}",
                read_lossy(&client_out),
                read_lossy(&client_err),
                read_lossy(&server_out),
                read_lossy(&server_err),
            );
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    drop(_cli);
    drop(_srv);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn real_client_and_server_echo_over_http_upgrade_and_http_upgrade_tls() {
    let Some(server_bin) = server_binary() else {
        eprintln!("skip: 找不到同目录的 frpx-server 二进制（先构建整个 workspace 再跑此测试）");
        return;
    };

    // 明文：默认路径 + Upgrade: frp，tcpMux=false（每条工作连接各自升级）。
    run_binary_case(&server_bin, "plain-frp", "http-upgrade", "", "frp", false);
    // 默认 tcpMux=true：HTTP Upgrade 握手后跑 yamux，控制与工作连接共用同一会话。
    run_binary_case(
        &server_bin,
        "plain-frp-mux",
        "http-upgrade",
        "",
        "frp",
        true,
    );
    // TLS：自定义路径 + Upgrade: websocket 伪装；tls.enable=false 也要被
    // http-upgrade-tls 强制升级成 TLS。
    run_binary_case(
        &server_bin,
        "tls-ws-masquerade",
        "http-upgrade-tls",
        "/custom/http-upgrade/binary",
        "websocket",
        false,
    );
    // TLS + 默认 tcpMux=true：先 TLS，再 101，再 yamux（http-upgrade-tls 的
    // 完整生产默认形态）。
    run_binary_case(
        &server_bin,
        "tls-ws-masquerade-mux",
        "http-upgrade-tls",
        "/custom/http-upgrade/binary-mux",
        "websocket",
        true,
    );
}
