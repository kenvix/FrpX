//! Round 24 config-auth finding 1：`auth.tokenSource` 的 exec helper 写满
//! stdout / stderr 管道时，真实客户端必须正常取到 token 并继续启动，而不是
//! 卡到 10 秒超时。
//!
//! 修复前 `ValueSource::run_exec` 只 `try_wait` 不读管道：helper 一旦写超过
//! 管道缓冲区（Windows 匿名管道几 KiB，Unix 通常 64 KiB）就阻塞在 `write`，
//! 客户端 10 秒后报 `tokenSource 命令 ... 超过 10 秒未结束` 退出 1；官方 frpc
//! 用 `cmd.Output()` 并发排空后正常进入连接阶段。这里用真实二进制锁住启动
//! 路径：既检查耗时与日志里没有超时，也检查 helper 只执行一次
//! （`auth.tokenSource` 在启动时一次性解析，不是每次登录重跑）。
//!
//! 连接阶段打的是不可达的本地端口；NFRP 对“网络未就绪”的首次登录失败会退避
//! 重试，所以测试等到启动日志出现后就主动收掉客户端进程，不依赖其退出。

#![cfg(any(windows, unix))]

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// 工作区里真实构建出来的客户端二进制（Cargo 保证 build 先于测试）。
const BIN: &str = env!("CARGO_BIN_EXE_nfrp-client");

/// 单个管道里塞的填充字节数：256 KiB 远大于 Windows / Unix 管道缓冲区。
const PIPE_PAD_BYTES: usize = 256 * 1024;

/// 等启动日志的上限；修复前这里会卡到 10 秒超时。
const STARTUP_WAIT: Duration = Duration::from_secs(9);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "nfrp-token-source-drain-{tag}-{}-{nanos}",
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

/// 提前失败时也要收掉客户端进程（只 kill 本测试拉起的 PID）。
struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[cfg(windows)]
fn hide_window(cmd: &mut Command) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    cmd.creation_flags(CREATE_NO_WINDOW);
}

#[cfg(unix)]
fn hide_window(_cmd: &mut Command) {}

/// TOML 字符串：优先单引号字面量（Windows 路径里的 `\` 不用转义）。
fn toml_str(s: &str) -> String {
    if s.contains('\'') {
        format!("{s:?}")
    } else {
        format!("'{s}'")
    }
}

/// 写一个约 256 KiB 的填充文件到临时目录，返回路径。
fn write_pad_file(dir: &Path) -> PathBuf {
    let path = dir.join("pad.txt");
    let line = format!("{}\n", "A".repeat(64));
    std::fs::write(&path, line.repeat(PIPE_PAD_BYTES / 65 + 1)).unwrap();
    path
}

#[cfg(windows)]
fn write_script(dir: &Path, name: &str, body: &str) -> (String, Vec<String>) {
    let script = dir.join(format!("{name}.cmd"));
    std::fs::write(&script, format!("@echo off\r\n{body}\r\n")).unwrap();
    (
        "cmd.exe".to_string(),
        vec!["/c".to_string(), script.to_string_lossy().into_owned()],
    )
}

#[cfg(unix)]
fn write_script(dir: &Path, name: &str, body: &str) -> (String, Vec<String>) {
    let script = dir.join(format!("{name}.sh"));
    std::fs::write(&script, format!("#!/bin/sh\n{body}\n")).unwrap();
    (
        "/bin/sh".to_string(),
        vec![script.to_string_lossy().into_owned()],
    )
}

#[cfg(windows)]
fn pad_to_stdout(pad: &Path) -> String {
    format!("type \"{}\"", pad.display())
}

#[cfg(unix)]
fn pad_to_stdout(pad: &Path) -> String {
    format!("cat \"{}\"", pad.display())
}

#[cfg(windows)]
fn pad_to_stderr(pad: &Path) -> String {
    format!("type \"{}\" 1>&2", pad.display())
}

#[cfg(unix)]
fn pad_to_stderr(pad: &Path) -> String {
    format!("cat \"{}\" >&2", pad.display())
}

/// 拿一个当前空闲的本地端口：连接它会立刻被拒绝，客户端进入登录重试阶段。
fn unused_local_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("local_addr").port()
}

/// 跑一次真实客户端启动：helper 在 stdout 或 stderr 上写满 256 KiB。
fn run_case(tag: &str, pad_on_stderr: bool) {
    let dir = TempDir::new(tag);
    let pad = write_pad_file(dir.path());
    let counter = dir.path().join("exec-count.txt");

    // helper 先记一次执行，再输出 token，最后往目标管道写 256 KiB。
    // `echo x>>"file"` 在 cmd 与 sh 里都会每次追加一行。
    let body = if pad_on_stderr {
        format!(
            "echo x>>\"{}\"\necho exec-needle-token\n{}",
            counter.display(),
            pad_to_stderr(&pad)
        )
    } else {
        format!(
            "echo x>>\"{}\"\n{}\necho exec-needle-token",
            counter.display(),
            pad_to_stdout(&pad)
        )
    };
    let (command, args) = write_script(dir.path(), "token_source", &body);
    let args_toml = args
        .iter()
        .map(|a| toml_str(a))
        .collect::<Vec<_>>()
        .join(", ");

    let config = dir.path().join("frpc.toml");
    let config_text = format!(
        "serverAddr = \"127.0.0.1\"\n\
         serverPort = {}\n\
         loginFailExit = true\n\
         [auth.tokenSource]\n\
         type = \"exec\"\n\
         [auth.tokenSource.exec]\n\
         command = {}\n\
         args = [{}]\n",
        unused_local_port(),
        toml_str(&command),
        args_toml
    );
    std::fs::write(&config, config_text).expect("写测试配置");

    let stdout_path = dir.path().join("client.stdout.log");
    let stderr_path = dir.path().join("client.stderr.log");
    let stdout = std::fs::File::create(&stdout_path).expect("创建 stdout 日志");
    let stderr = std::fs::File::create(&stderr_path).expect("创建 stderr 日志");

    let mut cmd = Command::new(BIN);
    cmd.args(["--allow-unsafe", "TokenSourceExec", "-c"])
        .arg(&config)
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout))
        .stderr(Stdio::from(stderr));
    hide_window(&mut cmd);

    let started = Instant::now();
    let mut child = KillOnDrop(cmd.spawn().expect("启动 nfrp-client"));
    let mut started_up = false;
    loop {
        let out = std::fs::read_to_string(&stdout_path).unwrap_or_default();
        let err = std::fs::read_to_string(&stderr_path).unwrap_or_default();
        if out.contains("nfrp-client 启动") {
            started_up = true;
            break;
        }
        if err.contains("超过 10 秒") {
            break;
        }
        // 进程提前退出也结束等待，由下面的断言给出具体日志。
        if matches!(child.0.try_wait(), Ok(Some(_))) {
            break;
        }
        if started.elapsed() >= STARTUP_WAIT {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let elapsed = started.elapsed();
    // 客户端此时在登录退避重试，主动收掉。
    let _ = child.0.kill();
    let _ = child.0.wait();

    let out = std::fs::read_to_string(&stdout_path).unwrap_or_default();
    let err = std::fs::read_to_string(&stderr_path).unwrap_or_default();
    let text = format!("{out}{err}");

    assert!(
        started_up,
        "{tag}: 客户端没有在 {STARTUP_WAIT:?} 内进入启动阶段（修复前会卡到 tokenSource 10 秒超时）\n{text}"
    );
    assert!(
        !text.contains("超过 10 秒") && !text.contains("已强制终止"),
        "{tag}: 大输出 helper 不应触发 tokenSource 超时\n{text}"
    );
    assert!(
        elapsed < STARTUP_WAIT,
        "{tag}: 启动耗时过长：{elapsed:?}\n{text}"
    );
    assert!(
        text.contains("认证令牌来自外部命令"),
        "{tag}: 启动日志应说明令牌来自外部命令\n{text}"
    );
    assert!(
        !text.contains("exec-needle-token"),
        "{tag}: token 本身不应进入日志\n{text}"
    );

    let executed = std::fs::read_to_string(&counter)
        .expect("helper 应留下执行计数")
        .lines()
        .count();
    assert_eq!(
        executed, 1,
        "{tag}: auth.tokenSource 启动时只解析一次，helper 不能被重复执行"
    );
}

/// 原始复现：stdout 是 token，stderr 写满 256 KiB。修复前必定 10 秒超时。
#[test]
fn auth_tokensource_exec_large_stderr_starts_without_timeout() {
    run_case("large-stderr", true);
}

/// 大 stdout：token 在 256 KiB 填充之后，必须完整排空后才能继续启动。
#[test]
fn auth_tokensource_exec_large_stdout_starts_without_timeout() {
    run_case("large-stdout", false);
}
