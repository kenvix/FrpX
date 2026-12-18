//! Round 23：`nfrp-server --check` 的 `auth.tokenSource` 语义对齐官方
//! `frps verify` —— 只校验形状 / 安全门，**不读取文件、不执行命令**；
//! 真正启动（不带 `--check`）仍然要 `resolve()`。

use std::path::PathBuf;
use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_nfrp-server");

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "nfrp-check-token-source-{tag}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("创建临时目录");
        Self(dir)
    }

    fn write(&self, name: &str, tail: &str) -> PathBuf {
        let path = self.0.join(name);
        std::fs::write(
            &path,
            format!("bindPort = 7000\nbindAddr = \"0.0.0.0\"\n{tail}"),
        )
        .expect("写测试配置");
        path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn output_text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// `--check` 不 resolve：文件不存在也应是 rc0（官方 verify 也是 rc0）。
#[test]
fn check_is_shape_only_for_token_source() {
    let dir = TempDir::new("missing-file");
    let cfg = dir.write(
        "server.toml",
        "[auth.tokenSource]\ntype = \"file\"\n[auth.tokenSource.file]\npath = \"C:/nfrp-no-such-server-token-file.txt\"\n",
    );

    let out = Command::new(BIN)
        .arg("--check")
        .arg("-c")
        .arg(&cfg)
        .output()
        .expect("运行 nfrp-server --check");
    let text = output_text(&out);
    assert_eq!(
        out.status.code(),
        Some(0),
        "--check 只校验 tokenSource 形状，不应读取不存在的文件\n{text}"
    );

    // 真正启动仍要读取文件：应报"读取令牌失败"（rc1），且不会走到 bind。
    let started = Command::new(BIN)
        .arg("-c")
        .arg(&cfg)
        .output()
        .expect("运行 nfrp-server -c");
    let started_text = output_text(&started);
    assert_eq!(started.status.code(), Some(1), "{started_text}");
    assert!(
        started_text.contains("tokenSource") || started_text.contains("令牌"),
        "启动失败信息要指出 tokenSource：{started_text}"
    );
}

/// exec tokenSource 的 `--allow-unsafe TokenSourceExec` 门在 `--check` 也要生效，
/// 但不能真的执行命令（命令不存在时 pass）。
#[test]
fn check_enforces_unsafe_gate_without_running_exec() {
    let dir = TempDir::new("exec-gate");
    let cfg = dir.write(
        "server.toml",
        "[auth.tokenSource]\ntype = \"exec\"\n[auth.tokenSource.exec]\ncommand = \"C:/nfrp-no-such-server-token-command.exe\"\n",
    );

    let denied = Command::new(BIN)
        .arg("--check")
        .arg("-c")
        .arg(&cfg)
        .output()
        .expect("运行 nfrp-server --check");
    let text = output_text(&denied);
    assert_eq!(denied.status.code(), Some(1), "{text}");
    assert!(text.contains("TokenSourceExec"), "{text}");

    let allowed = Command::new(BIN)
        .args(["--allow-unsafe", "TokenSourceExec", "--check", "-c"])
        .arg(&cfg)
        .output()
        .expect("运行 nfrp-server --allow-unsafe ... --check");
    let text = output_text(&allowed);
    assert_eq!(
        allowed.status.code(),
        Some(0),
        "--check 不应执行 exec tokenSource 命令\n{text}"
    );
}

/// 形状错误仍然要在 check 报出来。
#[test]
fn check_rejects_invalid_token_source_shape() {
    let dir = TempDir::new("bad-shape");
    let cfg = dir.write("server.toml", "[auth.tokenSource]\ntype = \"env\"\n");
    let out = Command::new(BIN)
        .arg("--check")
        .arg("-c")
        .arg(&cfg)
        .output()
        .expect("运行 nfrp-server --check");
    let text = output_text(&out);
    assert_eq!(out.status.code(), Some(1), "{text}");
    assert!(text.contains("auth.tokenSource"), "{text}");
    assert!(text.contains("env"), "{text}");
}
