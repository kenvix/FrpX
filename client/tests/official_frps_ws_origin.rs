//! Round 21：NFRP 客户端到**官方 frps v0.72.1** 的 WebSocket 登录互操作回归。
//!
//! 背景：`ws::connect` 曾经完全不发 `Origin`。官方 frps v0.72.1 的 WebSocket
//! 入口是 `golang.org/x/net/websocket.Handler`，内置 `checkOrigin` 对空 Origin
//! 直接回 403，所以 `protocol = "websocket"` 的 NFRP 客户端永远登录不上官方
//! frps（NFRP↔NFRP 却正常，单元测试抓不到）。
//!
//! 本测试用仓库里的 `tmp/interop-cache/official-0.72.1/frps.exe`（或环境变量
//! `NFRP_OFFICIAL_FRPS` 指向的官方 frps 可执行文件）起一个真服务端，再用构建好
//! 的 `nfrp-client` 走 WebSocket 登录，断言：
//!
//! * 客户端日志出现“登录成功”，不再有 403 / 握手失败；
//! * 官方 frps 日志出现 `client login info`，证明 101 升级和登录都在官方侧成功。
//!
//! 没装官方二进制时（CI / 新 checkout 没有 tmp 缓存）打印 skip 并直接返回，
//! 让普通 `cargo test` 不依赖网络或外部文件。

use std::fs;
use std::io::Read;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// 工作区里真实构建出来的 NFRP 客户端（Cargo 保证 build 先于测试）。
const CLIENT_BIN: &str = env!("CARGO_BIN_EXE_nfrp-client");

fn official_frps() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("NFRP_OFFICIAL_FRPS") {
        let p = PathBuf::from(p);
        return p.is_file().then_some(p);
    }
    // client/ 的上一级是仓库根；官方二进制缓存在被 gitignore 的 tmp/ 下。
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()?
        .join("tmp")
        .join("interop-cache")
        .join("official-0.72.1")
        .join("frps.exe");
    p.is_file().then_some(p)
}

fn unique_dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "nfrp-official-ws-origin-{tag}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("创建临时目录");
    dir
}

/// 取一个当前没人监听的 TCP 端口（bind 后立即释放）。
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

/// 官方 frps 是控制台程序；Windows 上必须 `CREATE_NO_WINDOW`，否则测试会弹窗。
#[cfg(windows)]
fn hide_window(cmd: &mut Command) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    cmd.creation_flags(CREATE_NO_WINDOW);
}

#[cfg(not(windows))]
fn hide_window(_cmd: &mut Command) {}

/// 测试失败/提前返回时也要把自己拉起的进程收掉（只 kill 本测试的 PID）。
struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// 用官方 frps v0.72.1 + NFRP 客户端跑一次 `protocol = "websocket"` 登录。
///
/// 修复前：官方 frps 对没有 Origin 的升级回 403，客户端日志是
/// `WebSocket 握手失败：服务端返回 403`，永远等不到 `client login info`。
#[test]
fn websocket_client_logs_in_to_official_frps_v0_72_1() {
    let Some(frps_bin) = official_frps() else {
        eprintln!(
            "skip: 找不到官方 frps v0.72.1（设置 NFRP_OFFICIAL_FRPS，或放到 \
             tmp/interop-cache/official-0.72.1/frps.exe）"
        );
        return;
    };

    let dir = unique_dir("live");
    let port = closed_port();
    let token = "r21-ws-origin-interop";
    let srv_cfg = dir.join("frps.toml");
    let cli_cfg = dir.join("frpc.toml");
    fs::write(
        &srv_cfg,
        format!(
            "bindAddr = \"127.0.0.1\"\n\
             bindPort = {port}\n\
             auth.token = \"{token}\"\n\
             log.level = \"debug\"\n"
        ),
    )
    .expect("写官方 frps 配置");
    fs::write(
        &cli_cfg,
        format!(
            "serverAddr = \"127.0.0.1\"\n\
             serverPort = {port}\n\
             token = \"{token}\"\n\
             loginFailExit = false\n\
             logLevel = \"debug\"\n\
             \n\
             [transport]\n\
             protocol = \"websocket\"\n\
             \n\
             [transport.tls]\n\
             enable = false\n"
        ),
    )
    .expect("写 NFRP 客户端配置");

    let frps_out = dir.join("frps.out.log");
    let frps_err = dir.join("frps.err.log");
    let cli_out = dir.join("nfrp-client.out.log");
    let cli_err = dir.join("nfrp-client.err.log");

    let mut frps_cmd = Command::new(&frps_bin);
    frps_cmd
        .arg("-c")
        .arg(&srv_cfg)
        .stdout(Stdio::from(fs::File::create(&frps_out).unwrap()))
        .stderr(Stdio::from(fs::File::create(&frps_err).unwrap()));
    hide_window(&mut frps_cmd);
    let _frps = KillOnDrop(frps_cmd.spawn().expect("启动官方 frps"));

    // frps 启动很快；客户端 loginFailExit=false，即使早于端口就绪也会自己重试。
    std::thread::sleep(Duration::from_millis(500));

    let mut cli_cmd = Command::new(CLIENT_BIN);
    cli_cmd
        .arg("-c")
        .arg(&cli_cfg)
        .stdout(Stdio::from(fs::File::create(&cli_out).unwrap()))
        .stderr(Stdio::from(fs::File::create(&cli_err).unwrap()));
    hide_window(&mut cli_cmd);
    let _cli = KillOnDrop(cli_cmd.spawn().expect("启动 nfrp-client"));

    let deadline = Instant::now() + Duration::from_secs(20);
    let mut client_text;
    let mut server_text;
    loop {
        client_text = read_lossy(&cli_out);
        server_text = read_lossy(&frps_out);
        if client_text.contains("登录成功") && server_text.contains("client login info") {
            break;
        }
        if Instant::now() >= deadline {
            panic!(
                "20 秒内没有在官方 frps v0.72.1 上完成 WebSocket 登录。\n\
                 --- nfrp-client stdout ---\n{client_text}\n\
                 --- nfrp-client stderr ---\n{}\n\
                 --- official frps stdout ---\n{server_text}\n\
                 --- official frps stderr ---\n{}",
                read_lossy(&cli_err),
                read_lossy(&frps_err)
            );
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    assert!(
        client_text.contains("控制连接改走 WebSocket 传输"),
        "客户端必须真的走了 WebSocket 传输：\n{client_text}"
    );
    assert!(
        !client_text.contains("403"),
        "修复后不应再收到官方 frps 的 403（缺 Origin 的旧行为）：\n{client_text}"
    );
    assert!(
        !client_text.contains("握手失败"),
        "WebSocket 升级必须成功，不能停在握手失败：\n{client_text}"
    );
    assert!(
        server_text.contains("client login info"),
        "官方 frps 必须记录到客户端登录（说明 101 升级与 Login 都成功）：\n{server_text}"
    );
    assert!(
        !server_text.contains("403 Forbidden"),
        "官方 frps 不应回 403 Forbidden：\n{server_text}"
    );

    drop(_cli);
    drop(_frps);
    let _ = fs::remove_dir_all(&dir);
}
