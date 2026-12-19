//! Round 28：`nfrp-server` 的 CLI 退出码 / 参数解析对齐官方 frps v0.72.1。
//!
//! 官方 `frps` 用 cobra：`--help` / `-v` 是 rc 0；未知 flag / 未知子命令 /
//! 非法取值都是 `os.Exit(1)`。clap 默认用 rc 2 —— main 里已映射成 1。
//!
//! 另外：
//! * `frps verify` 不传 `-c` 时打印 `frps: the configuration file is not
//!   specified` 并 rc 0（不读 `./server.toml`，也不校验 flags）；
//! * `frps verify -c cfg` 忽略其余配置 flag（`verify.go` 只用 cfgFile /
//!   strictConfig / allowUnsafe），所以 `-p -1` 之类也是 rc 0；
//! * 运行 / `--check` 路径里端口 flag 越界与官方 `ValidatePort` 一样报
//!   `port number N must be in the range 0..65535`。

use std::path::{Path, PathBuf};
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
            "nfrp-cli-exit-{tag}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("创建临时目录");
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run_in(cwd: &Path, args: &[&str]) -> Output {
    Command::new(BIN)
        .args(args)
        .current_dir(cwd)
        .output()
        .expect("运行 nfrp-server")
}

fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

#[test]
fn usage_errors_exit_one_like_cobra_help_and_version_zero() {
    let dir = TempDir::new("usage");
    for args in [
        vec!["--definitely-unknown-flag"],
        vec!["not-a-subcommand"],
        vec!["verify", "--definitely-unknown-flag"],
        vec![
            "verify",
            "-c",
            "missing.toml",
            "--vhost-http-timeout",
            "bogus",
        ],
    ] {
        let out = run_in(&dir.0, &args);
        assert_eq!(
            out.status.code(),
            Some(1),
            "官方 cobra 的用法错误是 rc 1（clap 默认 2）：{args:?} -> {}",
            text(&out)
        );
    }
    // 帮助 / 版本仍为 0。
    for args in [
        vec!["--help"],
        vec!["-h"],
        vec!["-v"],
        vec!["--version"],
        vec!["help"],
    ] {
        let out = run_in(&dir.0, &args);
        assert_eq!(out.status.code(), Some(0), "{args:?} 应 rc 0");
    }
}

#[test]
fn verify_without_config_prints_not_specified_and_exits_zero() {
    let dir = TempDir::new("verify-no-config");
    let out = run_in(&dir.0, &["verify"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "官方 frps verify 无 -c 时 rc 0：{}",
        text(&out)
    );
    assert!(
        text(&out).contains("the configuration file is not specified"),
        "应打印官方同款提示：{}",
        text(&out)
    );

    // 官方 cobra：`-c ""` 等同未指定（`cfgFile == ""`）。`frps verify -c ""`
    // 同样打印 not specified 并 rc0（clap 默认会因空值报 "a value is required"）。
    let out = run_in(&dir.0, &["verify", "-c", ""]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "官方 frps verify -c \"\" rc 0：{}",
        text(&out)
    );
    assert!(
        text(&out).contains("the configuration file is not specified"),
        "-c \"\" 应打印官方同款提示：{}",
        text(&out)
    );

    // NFRP 扩展的 --check 保持旧的 flags-only 回落：默认 ./server.toml
    // 不存在时用默认 flag 值校验，仍 rc 0。`verify` 与它不同（官方不传 -c
    // 不读默认文件，只打印提示）。
    let out = run_in(&dir.0, &["--check"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "--check 无配置时回落 flags-only 默认值: {}",
        text(&out)
    );
}

#[test]
fn verify_checks_config_but_ignores_config_flags_like_official() {
    let dir = TempDir::new("verify-ignores-flags");
    let cfg = dir.0.join("server.toml");
    std::fs::write(&cfg, "bindPort = 7000\nbindAddr = \"127.0.0.1\"\n").unwrap();
    let cfg_s = cfg.to_string_lossy().into_owned();

    // 正常 verify 通过。
    let out = run_in(&dir.0, &["verify", "-c", &cfg_s]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out));

    // 官方 `verify.go` 不把配置 flag 应用到 cfg 上：负值 / 超范围 / 非法
    // 日志级别都应是 rc 0（与官方实测一致）。
    for extra in [
        vec!["-p", "-1"],
        vec!["-p", "65536"],
        vec!["--vhost-http-timeout", "-1"],
        vec!["--max-ports-per-client", "-1"],
        vec!["--log-level", "definitely-bogus"],
    ] {
        let mut args = vec!["verify", "-c", cfg_s.as_str()];
        args.extend(extra.iter().copied());
        let out = run_in(&dir.0, &args);
        assert_eq!(
            out.status.code(),
            Some(0),
            "官方 verify 忽略配置 flag：{extra:?} -> {}",
            text(&out)
        );
    }

    // 不存在 / 非法配置仍是 rc 1。
    let out = run_in(&dir.0, &["verify", "-c", "missing.toml"]);
    assert_eq!(out.status.code(), Some(1));
    let bad = dir.0.join("bad.toml");
    std::fs::write(&bad, "bindPort = 7000\nvhostHTTPTimeout = 60.5\n").unwrap();
    let out = run_in(&dir.0, &["verify", "-c", &bad.to_string_lossy()]);
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn negative_numeric_flags_parse_and_out_of_range_ports_match_official_validation() {
    let dir = TempDir::new("negative-flags");
    let cfg = dir.0.join("server.toml");
    std::fs::write(&cfg, "bindPort = 7000\nbindAddr = \"127.0.0.1\"\n").unwrap();
    let cfg_s = cfg.to_string_lossy().into_owned();

    // 负数是数值，不是未知 flag；--check（NFRP 扩展）会应用 flag 再校验，
    // i64 字段直接接受负数（vhost_http_timeout=-1 合法）。
    for extra in [
        vec!["--vhost-http-timeout", "-1"],
        vec!["--max-ports-per-client", "-1"],
        vec!["--log-max-days", "-1"],
    ] {
        let mut args = vec!["--check", "-c", cfg_s.as_str()];
        args.extend(extra.iter().copied());
        let out = run_in(&dir.0, &args);
        assert_eq!(
            out.status.code(),
            Some(0),
            "{extra:?} 应被接受：{}",
            text(&out)
        );
    }

    // 端口 flag 越界：与官方 ValidateServerConfig 一样报范围错误、rc 1。
    for (flag, value, field) in [
        ("-p", "-1", "bindPort"),
        ("--bind-port", "65536", "bindPort"),
        ("--kcp-bind-port", "-1", "kcpBindPort"),
        ("--vhost-http-port", "70000", "vhostHTTPPort"),
        ("--vhost-https-port", "-1", "vhostHTTPSPort"),
        ("--dashboard-port", "65536", "webServer.port"),
    ] {
        let out = run_in(&dir.0, &["--check", "-c", cfg_s.as_str(), flag, value]);
        assert_eq!(out.status.code(), Some(1), "{flag} {value}");
        let t = text(&out);
        assert!(
            t.contains(field) && t.contains("port number") && t.contains("0..65535"),
            "{flag} {value} 应报官方范围文案：{t}"
        );
    }
}
