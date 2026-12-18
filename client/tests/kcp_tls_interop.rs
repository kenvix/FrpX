//! Round 28：KCP 传输 + 默认 `transport.tls.enable = true` 的四方互操作。
//!
//! 官方 frpc 默认启用 TLS：对 KCP 同样会先发 TLS ClientHello(0x16)（或
//! `disableCustomTLSFirstByte=false` 时先发 0x17），官方 frps 的
//! `HandleListener` 对 KCP listener 也执行 `CheckAndEnableTLS`。
//! NFRP 服务端 KCP accept 曾直接 `handle_stream`，于是默认 TLS 的官方 frpc
//! 连不上（NS-OC）；NFRP 客户端 KCP 也完全没套 TLS（OS-NC / NS-NC 需同样
//! 修复）。本测试用真实二进制跑：
//!
//! * KCP + 默认 TLS 的 4 向组合（tcpMux true/false 各一遍，含 NS-OC）；
//! * KCP 明文 `tls.enable=false` 的 4 向组合（回归：必须仍可直连）；
//! * KCP + TLS + 自定义首字节 0x17 的 NS-OC / OS-NC 双向。
//!
//! 找不到官方或 nfrp-server 二进制时打印 skip。

use std::fs;
use std::io::Read;
use std::net::{TcpListener, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

const CLIENT_BIN: &str = env!("CARGO_BIN_EXE_nfrp-client");
const TOKEN: &str = "r28-kcp-tls-interop-token";

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("repo root")
        .to_path_buf()
}

fn server_binary() -> Option<PathBuf> {
    let name = if cfg!(windows) {
        "nfrp-server.exe"
    } else {
        "nfrp-server"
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
        "NFRP_OFFICIAL_FRPS"
    } else {
        "NFRP_OFFICIAL_FRPC"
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
        "nfrp-kcp-tls-interop-{tag}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("创建临时目录");
    dir
}

fn free_tcp_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind tcp");
    let port = l.local_addr().unwrap().port();
    drop(l);
    port
}

fn free_udp_port() -> u16 {
    let u = UdpSocket::bind("127.0.0.1:0").expect("bind udp");
    let port = u.local_addr().unwrap().port();
    drop(u);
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

/// 清掉子进程继承的代理环境变量。
///
/// 官方 frpc 的 `transport.proxyURL` 默认取 `http_proxy`；若测试环境里设了
/// HTTP 代理，官方客户端会把 KCP（UDP）的拨号也交给 HTTP 代理（`libnet`
/// 的行为），直连 loopback 的 KCP 互操作就会卡住。这里统一让子进程直连。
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

/// 跑一次 KCP 登录（两端 tcpMux 相同）；`tls_on=false` 时给客户端显式写
/// `transport.tls.enable=false`，`tls_on=true` 时省略（用默认 true）。
/// `client_extra` 可注入 `disableCustomTLSFirstByte=false` 等。
#[allow(clippy::too_many_arguments)]
fn run_case(
    tag: &str,
    server_bin: &Path,
    client_bin: &Path,
    official_server: bool,
    official_client: bool,
    mux: bool,
    tls_on: bool,
    client_extra: &str,
) {
    let dir = unique_dir(tag);
    let sp = free_tcp_port();
    let kp = free_udp_port();
    let mux_s = if mux { "true" } else { "false" };
    let srv_cfg = dir.join("frps.toml");
    fs::write(
        &srv_cfg,
        format!(
            "bindAddr = \"127.0.0.1\"\n\
             bindPort = {sp}\n\
             kcpBindPort = {kp}\n\
             auth.token = \"{TOKEN}\"\n\
             transport.tcpMux = {mux_s}\n\
             log.to = \"console\"\n\
             log.level = \"debug\"\n"
        ),
    )
    .expect("写服务端配置");
    let tls_line = if tls_on {
        String::new()
    } else {
        "transport.tls.enable = false\n".to_string()
    };
    let cli_cfg = dir.join("frpc.toml");
    fs::write(
        &cli_cfg,
        format!(
            "serverAddr = \"127.0.0.1\"\n\
             serverPort = {kp}\n\
             auth.token = \"{TOKEN}\"\n\
             loginFailExit = false\n\
             transport.protocol = \"kcp\"\n\
             transport.tcpMux = {mux_s}\n\
             {tls_line}\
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
                "{tag}: 20 秒内没有完成 KCP 登录（mux={mux}, tls={tls_on}）。\n\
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

fn official_pair() -> Option<(PathBuf, PathBuf, PathBuf)> {
    let ofrps = official_bin("frps")?;
    let ofrpc = official_bin("frpc")?;
    let nfrps = server_binary()?;
    Some((ofrps, ofrpc, nfrps))
}

#[test]
fn kcp_default_tls_interop_four_way() {
    let Some((ofrps, ofrpc, nfrps)) = official_pair() else {
        eprintln!("skip: 找不到官方 frps/frpc 或 nfrp-server 二进制");
        return;
    };
    let nfrpc = PathBuf::from(CLIENT_BIN);
    for mux in [true, false] {
        let m = if mux { "mux1" } else { "mux0" };
        run_case(
            &format!("tls-{m}-OS-OC"),
            &ofrps,
            &ofrpc,
            true,
            true,
            mux,
            true,
            "",
        );
        run_case(
            &format!("tls-{m}-NS-OC"),
            &nfrps,
            &ofrpc,
            false,
            true,
            mux,
            true,
            "",
        );
        run_case(
            &format!("tls-{m}-OS-NC"),
            &ofrps,
            &nfrpc,
            true,
            false,
            mux,
            true,
            "",
        );
        run_case(
            &format!("tls-{m}-NS-NC"),
            &nfrps,
            &nfrpc,
            false,
            false,
            mux,
            true,
            "",
        );
    }
}

#[test]
fn kcp_plaintext_interop_four_way() {
    let Some((ofrps, ofrpc, nfrps)) = official_pair() else {
        eprintln!("skip: 找不到官方 frps/frpc 或 nfrp-server 二进制");
        return;
    };
    let nfrpc = PathBuf::from(CLIENT_BIN);
    for mux in [true, false] {
        let m = if mux { "mux1" } else { "mux0" };
        run_case(
            &format!("plain-{m}-OS-OC"),
            &ofrps,
            &ofrpc,
            true,
            true,
            mux,
            false,
            "",
        );
        run_case(
            &format!("plain-{m}-NS-OC"),
            &nfrps,
            &ofrpc,
            false,
            true,
            mux,
            false,
            "",
        );
        run_case(
            &format!("plain-{m}-OS-NC"),
            &ofrps,
            &nfrpc,
            true,
            false,
            mux,
            false,
            "",
        );
        run_case(
            &format!("plain-{m}-NS-NC"),
            &nfrps,
            &nfrpc,
            false,
            false,
            mux,
            false,
            "",
        );
    }
}

/// 自定义首字节 0x17：官方 frpc/KCP 在 `disableCustomTLSFirstByte=false` 时
/// 会先写 0x17 再 TLS；NFRP 两端都要按「KCP → 0x17 → TLS」处理。
#[test]
fn kcp_default_tls_custom_first_byte_interop() {
    let Some((ofrps, ofrpc, nfrps)) = official_pair() else {
        eprintln!("skip: 找不到官方 frps/frpc 或 nfrp-server 二进制");
        return;
    };
    let nfrpc = PathBuf::from(CLIENT_BIN);
    let extra = "transport.tls.disableCustomTLSFirstByte = false\n";
    run_case(
        "custom-byte-NS-OC",
        &nfrps,
        &ofrpc,
        false,
        true,
        false,
        true,
        extra,
    );
    run_case(
        "custom-byte-OS-NC",
        &ofrps,
        &nfrpc,
        true,
        false,
        false,
        true,
        extra,
    );
}
