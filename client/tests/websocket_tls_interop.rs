//! Round 27 F1：`transport.protocol = "websocket"` + 默认 `transport.tls.enable = true`
//! 的四方线序互操作。
//!
//! 官方 frp v0.72.1 的 `websocket`（非 `wss`）hook 顺序是
//! 「明文 WebSocket 握手 → CustomTLSHeadByte（0x17 可选）→ TLS → yamux/frp」：
//! `client/connector.go:216-235` 先加 `DialHookWebsocket`（priority 10）、
//! 再加 `DialHookCustomTLSHeadByte`，最后才是 `WithTLSConfig`（priority MaxUint64）；
//! 服务端在 `HandleListener` 里对 websocketListener 套 `CheckAndEnableTLS`。
//!
//! FrpX 旧实现是 `TLS → WebSocket`（把 websocket 当 wss 处理），于是：
//! * 官方 frpc（默认 tls.enable=true）→ FrpX frps：WS 之后是 TLS，FrpX 把它当
//!   frp 消息读出 `0x16` 并失败；
//! * FrpX frpc → 官方 frps：官方先看到 `0x16` 走 tlsListener，然后把 `GET /~!frp`
//!   当成 frp 消息，握手失败。
//!
//! 本测试用真实的官方 frpc/frps 二进制（`FRPX_OFFICIAL_FRPS` /
//! `FRPX_OFFICIAL_FRPC`，或仓库 `tmp/interop-cache/official-0.72.1/`）与真实的
//! frpx-client/frpx-server 二进制跑全 4 向组合；找不到二进制时打印 skip。
//! 不显式写 `[transport.tls] enable`，让默认值 true 生效（这正是官方常见用法）。

use std::fs;
use std::io::Read;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const CLIENT_BIN: &str = env!("CARGO_BIN_EXE_frpx-client");
const TOKEN: &str = "r27-ws-default-tls-interop-token";

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("repo root")
        .to_path_buf()
}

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

fn official_bin(name: &str) -> Option<PathBuf> {
    let env_var = if name == "frps" {
        "FRPX_OFFICIAL_FRPS"
    } else {
        "FRPX_OFFICIAL_FRPC"
    };
    if let Some(p) = std::env::var_os(env_var) {
        let p = PathBuf::from(p);
        if p.is_file() {
            return Some(p);
        }
    }
    let p = repo_root()
        .join("tmp")
        .join("interop-cache")
        .join("official-0.72.1")
        .join(if cfg!(windows) {
            format!("{name}.exe")
        } else {
            name.to_string()
        });
    p.is_file().then_some(p)
}

fn unique_dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "frpx-ws-tls-interop-{tag}-{}-{nanos}",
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

/// 清掉子进程继承的代理环境变量（官方 frpc 默认把 `http_proxy` 当
/// `transport.proxyURL`；测试要测直连 loopback 的 WS/TLS 互操作）。
fn clear_proxy_env(cmd: &mut Command) {
    for key in [
        "http_proxy",
        "HTTP_PROXY",
        "https_proxy",
        "HTTPS_PROXY",
        "all_proxy",
        "ALL_PROXY",
    ] {
        cmd.env_remove(key);
    }
}

struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// 原样按「官方 websocket + tls.enable 默认 true」跑一次登录，断言双侧日志。
fn run_case(
    tag: &str,
    server_bin: &Path,
    client_bin: &Path,
    official_server: bool,
    official_client: bool,
    client_extra: &str,
) {
    let dir = unique_dir(tag);
    let port = closed_port();
    // 服务端：tcpMux=false 避免两端 mux 配置不一致；tls 全部用默认值（enable 默认 true）。
    let srv_cfg = dir.join("frps.toml");
    fs::write(
        &srv_cfg,
        format!(
            "bindAddr = \"127.0.0.1\"\n\
             bindPort = {port}\n\
             auth.token = \"{TOKEN}\"\n\
             transport.tcpMux = false\n\
             log.to = \"console\"\n\
             log.level = \"debug\"\n"
        ),
    )
    .expect("写服务端配置");
    let cli_cfg = dir.join("frpc.toml");
    fs::write(
        &cli_cfg,
        format!(
            "serverAddr = \"127.0.0.1\"\n\
             serverPort = {port}\n\
             auth.token = \"{TOKEN}\"\n\
             loginFailExit = false\n\
             transport.protocol = \"websocket\"\n\
             transport.tcpMux = false\n\
             {client_extra}\
             log.to = \"console\"\n\
             log.level = \"debug\"\n"
        ),
    )
    .expect("写客户端配置");

    let srv_out = dir.join("frps.out.log");
    let srv_err = dir.join("frps.err.log");
    let cli_out = dir.join("frpc.out.log");
    let cli_err = dir.join("frpc.err.log");

    let mut srv_cmd = Command::new(server_bin);
    srv_cmd
        .arg("-c")
        .arg(&srv_cfg)
        .stdout(Stdio::from(fs::File::create(&srv_out).unwrap()))
        .stderr(Stdio::from(fs::File::create(&srv_err).unwrap()));
    hide_window(&mut srv_cmd);
    clear_proxy_env(&mut srv_cmd);
    let _srv = KillOnDrop(srv_cmd.spawn().expect("启动服务端"));
    // 给服务端一点 bind 时间；客户端同时设了 loginFailExit=false，早到会重试。
    std::thread::sleep(Duration::from_millis(300));

    let mut cli_cmd = Command::new(client_bin);
    cli_cmd
        .arg("-c")
        .arg(&cli_cfg)
        .stdout(Stdio::from(fs::File::create(&cli_out).unwrap()))
        .stderr(Stdio::from(fs::File::create(&cli_err).unwrap()));
    hide_window(&mut cli_cmd);
    clear_proxy_env(&mut cli_cmd);
    let _cli = KillOnDrop(cli_cmd.spawn().expect("启动客户端"));

    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let client_text = read_lossy(&cli_out);
        let server_text = read_lossy(&srv_out);
        let client_ok = if official_client {
            client_text.contains("login to server success")
        } else {
            client_text.contains("登录成功")
        };
        let server_ok = if official_server {
            server_text.contains("client login info")
        } else {
            server_text.contains("客户端登录成功")
        };
        if client_ok && server_ok {
            break;
        }
        if Instant::now() >= deadline {
            panic!(
                "{tag}: 20 秒内没有完成 protocol=websocket + 默认 tls.enable=true 的登录。\n\
                 --- client stdout ---\n{client_text}\n\
                 --- client stderr ---\n{}\n\
                 --- server stdout ---\n{server_text}\n\
                 --- server stderr ---\n{}",
                read_lossy(&cli_err),
                read_lossy(&srv_err)
            );
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    drop(_cli);
    drop(_srv);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn websocket_default_tls_interop_four_way() {
    let Some(ofrps) = official_bin("frps") else {
        eprintln!(
            "skip: 找不到官方 frps v0.72.1（设置 FRPX_OFFICIAL_FRPS，或放到 \
             tmp/interop-cache/official-0.72.1/frps.exe）"
        );
        return;
    };
    let Some(ofrpc) = official_bin("frpc") else {
        eprintln!(
            "skip: 找不到官方 frpc v0.72.1（设置 FRPX_OFFICIAL_FRPC，或放到 \
             tmp/interop-cache/official-0.72.1/frpc.exe）"
        );
        return;
    };
    let Some(frpxs) = server_binary() else {
        eprintln!("skip: 找不到同目录的 frpx-server 二进制（只构建了 client 包？）");
        return;
    };
    let frpxc = PathBuf::from(CLIENT_BIN);

    // 基线：官方 ↔ 官方必须通过（证明「websocket + 默认 tls」确实是官方支持的组合）。
    run_case("official-official", &ofrps, &ofrpc, true, true, "");
    // 官方 frpc（默认 tls.enable=true）→ FrpX 服务端：需要服务端在 WS 握手后做 TLS。
    run_case("official-frpx", &frpxs, &ofrpc, false, true, "");
    // FrpX frpc → 官方 frps：需要客户端先明文 WS 握手、再套 TLS。
    run_case("frpx-official", &ofrps, &frpxc, true, false, "");
    // FrpX ↔ FrpX 同线序。
    run_case("frpx-frpx", &frpxs, &frpxc, false, false, "");
}

/// 官方 `transport.tls.disableCustomTLSFirstByte = false`（frp 自定义首字节
/// 0x17）时，0x17 必须写在 **WS 流内部、TLS 之前**（官方 hook 顺序）；与官方
/// 双向互操作都要通过。FrpX 的对应配置键同名（normalize 会取反成
/// `tls_custom_first_byte = true`）。
#[test]
fn websocket_default_tls_custom_first_byte_interop() {
    let Some(ofrps) = official_bin("frps") else {
        eprintln!("skip: 找不到官方 frps v0.72.1");
        return;
    };
    let Some(ofrpc) = official_bin("frpc") else {
        eprintln!("skip: 找不到官方 frpc v0.72.1");
        return;
    };
    let Some(frpxs) = server_binary() else {
        eprintln!("skip: 找不到同目录的 frpx-server 二进制");
        return;
    };
    let frpxc = PathBuf::from(CLIENT_BIN);
    let extra = "transport.tls.disableCustomTLSFirstByte = false\n";
    run_case(
        "custom-byte-official-frpx",
        &frpxs,
        &ofrpc,
        false,
        true,
        extra,
    );
    run_case(
        "custom-byte-frpx-official",
        &ofrps,
        &frpxc,
        true,
        false,
        extra,
    );
}
