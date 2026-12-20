//! Round 22 finding 2：`frpx-client verify` 不能跳过 `auth.tokenSource`
//! 的形状校验与 `TokenSourceExec` 安全门（官方 `frpc verify` 语义）。
//!
//! 这里启动**真实二进制**，覆盖 clap 的 flag 位置（`verify --allow-unsafe …`）、
//! 退出码与输出；只测内部 helper 会漏掉 `cmd_verify` 根本没调用它的情况。
//!
//! 同时锁死"只校验形状、不取值"：官方 `frpc verify` 不读取 `file.path`、
//! 不执行 `exec.command`（文件可能只在服务启动时才挂载）。

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// 工作区里真实构建出来的客户端二进制（Cargo 保证 build 先于测试）。
const BIN: &str = env!("CARGO_BIN_EXE_frpx-client");

const BASE: &str = "serverAddr = \"127.0.0.1\"\nserverPort = 7000\n";

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "frpx-verify-token-source-{tag}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("创建临时目录");
        Self(dir)
    }

    fn write(&self, name: &str, tail: &str) -> PathBuf {
        let path = self.0.join(name);
        std::fs::write(&path, format!("{BASE}{tail}")).expect("写测试配置");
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

/// `frpx-client verify <extra...> -c <cfg>`。
fn verify(config: &Path, extra: &[&str]) -> Output {
    Command::new(BIN)
        .arg("verify")
        .args(extra)
        .arg("-c")
        .arg(config)
        .output()
        .expect("运行 frpx-client verify")
}

/// `frpx-client <prefix...> verify -c <cfg>`（老写法 / 启动器可能把 flag 放前面）。
fn verify_with_prefix(config: &Path, prefix: &[&str]) -> Output {
    Command::new(BIN)
        .args(prefix)
        .arg("verify")
        .arg("-c")
        .arg(config)
        .output()
        .expect("运行 frpx-client verify")
}

fn assert_verify_rejects(out: &Output, label: &str) -> String {
    let text = output_text(out);
    assert_eq!(
        out.status.code(),
        Some(1),
        "{label}: 应该是 verify 校验失败（rc1），不能是 clap 用法错误（rc2）\n{text}"
    );
    assert!(
        text.contains("配置校验失败"),
        "{label}: 要点明校验失败\n{text}"
    );
    assert!(
        !text.contains("配置校验通过"),
        "{label}: 失败时不能打印通过\n{text}"
    );
    text
}

fn assert_verify_accepts(out: &Output, label: &str) -> String {
    let text = output_text(out);
    assert_eq!(out.status.code(), Some(0), "{label}: verify 应通过\n{text}");
    assert!(text.contains("配置校验通过"), "{label}: 应打印通过\n{text}");
    text
}

/// 官方 `frpc verify` 会拒的五种写法：不支持 type、空 type、空 file.path、
/// 空 exec.command（以及 exec 没开 allow-unsafe，见下一个测试）。
/// 这些配置在真正启动时也应在联网之前被拒 —— 两边口径必须一致。
#[test]
fn verify_rejects_invalid_token_source_shapes_like_startup() {
    let dir = TempDir::new("shapes");
    let cases = [
        (
            "unsupported-type",
            "[auth.tokenSource]\ntype = \"env\"\n",
            "env",
        ),
        ("empty-type", "[auth.tokenSource]\n", "type"),
        (
            "file-empty-path",
            "[auth.tokenSource]\ntype = \"file\"\n[auth.tokenSource.file]\npath = \"\"\n",
            "path",
        ),
        (
            "exec-empty-command",
            "[auth.tokenSource]\ntype = \"exec\"\n[auth.tokenSource.exec]\ncommand = \"\"\n",
            "command",
        ),
    ];

    for (tag, tail, expected) in cases {
        let cfg = dir.write(&format!("{tag}.toml"), tail);
        let out = verify(&cfg, &[]);
        let text = assert_verify_rejects(&out, tag);
        assert!(
            text.contains("auth.tokenSource"),
            "{tag}: 错误要指出 tokenSource 段\n{text}"
        );
        assert!(
            text.contains(expected),
            "{tag}: 错误要回显写错的具体项（{expected}）\n{text}"
        );

        // 启动路径（同一份配置、不联网）也必须拒绝，证明 verify 不是另一套口径。
        let started = Command::new(BIN)
            .arg("-c")
            .arg(&cfg)
            .output()
            .expect("运行 frpx-client -c");
        assert!(
            !started.status.success(),
            "{tag}: 启动也应拒绝该配置\n{}",
            output_text(&started)
        );
    }
}

/// `exec` 类型必须显式 `--allow-unsafe TokenSourceExec`；官方把该 flag 定义为
/// root 的 persistent flag，所以写在 `verify` 前后、逗号列表、重复出现都认。
#[test]
fn verify_exec_token_source_requires_allow_unsafe_in_official_flag_positions() {
    let dir = TempDir::new("exec-gate");
    let cfg = dir.write(
        "exec.toml",
        "[auth.tokenSource]\ntype = \"exec\"\n[auth.tokenSource.exec]\ncommand = \"C:/frpx-no-such-token-source-command.exe\"\n",
    );

    // 没有 flag：rc1 + 明确指出缺 TokenSourceExec 与怎么补 flag。
    let text = assert_verify_rejects(&verify(&cfg, &[]), "exec without flag");
    assert!(text.contains("TokenSourceExec"), "{text}");
    assert!(text.contains("--allow-unsafe"), "{text}");

    // 放行了别的特性也不行。
    assert_verify_rejects(
        &verify(&cfg, &["--allow-unsafe", "OtherFeature"]),
        "exec with unrelated feature",
    );

    // 官方写法：flag 在 `verify` 之后。
    assert_verify_accepts(
        &verify(&cfg, &["--allow-unsafe", "TokenSourceExec"]),
        "verify --allow-unsafe TokenSourceExec",
    );
    // 旧写法 / 启动器写法：flag 在子命令之前，仍要兼容。
    assert_verify_accepts(
        &verify_with_prefix(&cfg, &["--allow-unsafe", "TokenSourceExec"]),
        "--allow-unsafe TokenSourceExec verify",
    );
    // 官方 StringSlice：逗号列表与重复 flag。
    assert_verify_accepts(
        &verify(&cfg, &["--allow-unsafe", "OtherFeature,TokenSourceExec"]),
        "verify --allow-unsafe OtherFeature,TokenSourceExec",
    );
    assert_verify_accepts(
        &verify(
            &cfg,
            &[
                "--allow-unsafe",
                "OtherFeature",
                "--allow-unsafe",
                "TokenSourceExec",
            ],
        ),
        "verify --allow-unsafe OtherFeature --allow-unsafe TokenSourceExec",
    );

    // 启动路径仍要求同一个安全门（不联网就应该失败）。
    let started = Command::new(BIN)
        .arg("-c")
        .arg(&cfg)
        .output()
        .expect("运行 frpx-client -c");
    let started_text = output_text(&started);
    assert!(
        !started.status.success(),
        "启动时 exec tokenSource 没有 --allow-unsafe 应被拒\n{started_text}"
    );
    assert!(started_text.contains("TokenSourceExec"), "{started_text}");
}

/// 与官方 `frpc verify` 一致：只校验形状，**不读取文件、不执行命令**。
/// 文件不存在 / 命令不存在时 verify 仍应 rc0（否则会误报"挂载前预检失败"）。
#[test]
fn verify_token_source_is_shape_only_without_resolving() {
    let dir = TempDir::new("shape-only");
    let missing_path = dir
        .0
        .join("mounted-only-at-startup.txt")
        .to_string_lossy()
        .replace('\\', "/");
    let file_cfg = dir.write(
        "file-missing.toml",
        &format!(
            "[auth.tokenSource]\ntype = \"file\"\n[auth.tokenSource.file]\npath = \"{missing_path}\"\n"
        ),
    );
    assert_verify_accepts(&verify(&file_cfg, &[]), "file source with missing path");

    // exec 命令不存在：若 verify 偷偷 resolve 会失败，rc0 证明它没有执行。
    let exec_cfg = dir.write(
        "exec-missing.toml",
        "[auth.tokenSource]\ntype = \"exec\"\n[auth.tokenSource.exec]\ncommand = \"C:/frpx-no-such-token-source-command.exe\"\n",
    );
    assert_verify_accepts(
        &verify(&exec_cfg, &["--allow-unsafe", "TokenSourceExec"]),
        "exec source with missing command",
    );
}

/// Round 23：官方 v0.72.1 的 `auth.oidc.tokenSource`（`validateOIDCConfig`）。
/// 与 `auth.tokenSource` 是两套校验：同样要在 verify 就形状检查 + 过
/// `TokenSourceExec` 安全门，且与 `[auth.oidc]` 其它字段互斥。
#[test]
fn verify_validates_oidc_token_source_like_official() {
    let dir = TempDir::new("oidc-token-source");

    // file 形状合法：只校验形状，不读取不存在文件 ⇒ rc0。
    let file_cfg = dir.write(
        "oidc-file.toml",
        "auth.method = \"oidc\"\n\
         [auth.oidc.tokenSource]\n\
         type = \"file\"\n\
         [auth.oidc.tokenSource.file]\n\
         path = \"C:/frpx-no-such-oidc-token-file.txt\"\n",
    );
    assert_verify_accepts(&verify(&file_cfg, &[]), "oidc file tokenSource");

    // exec：verify 与官方一样要求显式 --allow-unsafe TokenSourceExec。
    let exec_cfg = dir.write(
        "oidc-exec.toml",
        "auth.method = \"oidc\"\n\
         [auth.oidc.tokenSource]\n\
         type = \"exec\"\n\
         [auth.oidc.tokenSource.exec]\n\
         command = \"C:/frpx-no-such-oidc-token-command.exe\"\n",
    );
    let text = assert_verify_rejects(&verify(&exec_cfg, &[]), "oidc exec without flag");
    assert!(text.contains("TokenSourceExec"), "{text}");
    assert!(text.contains("--allow-unsafe"), "{text}");
    assert_verify_accepts(
        &verify(&exec_cfg, &["--allow-unsafe", "TokenSourceExec"]),
        "oidc exec with TokenSourceExec",
    );
    assert_verify_accepts(
        &verify_with_prefix(&exec_cfg, &["--allow-unsafe", "TokenSourceExec"]),
        "oidc exec with flag before verify",
    );

    // 与官方一致：tokenSource 与 auth.oidc 的其它字段互斥。
    let conflict_cfg = dir.write(
        "oidc-conflict.toml",
        "auth.method = \"oidc\"\n\
         auth.oidc.clientID = \"client\"\n\
         [auth.oidc.tokenSource]\n\
         type = \"file\"\n\
         [auth.oidc.tokenSource.file]\n\
         path = \"some-token-file.txt\"\n",
    );
    let text = assert_verify_rejects(&verify(&conflict_cfg, &[]), "oidc tokenSource conflict");
    assert!(text.contains("cannot specify both"), "{text}");

    // 形状错误（type=env / 空 type / 空 path）也要在 verify 报出来。
    for (tag, tail, expected) in [
        ("oidc-unsupported-type", "type = \"env\"\n", "env"),
        ("oidc-empty-type", "", "type"),
        (
            "oidc-file-empty-path",
            "type = \"file\"\n[auth.oidc.tokenSource.file]\npath = \"\"\n",
            "path",
        ),
    ] {
        let cfg = dir.write(
            &format!("{tag}.toml"),
            &format!("auth.method = \"oidc\"\n[auth.oidc.tokenSource]\n{tail}"),
        );
        let text = assert_verify_rejects(&verify(&cfg, &[]), tag);
        assert!(text.contains("auth.oidc.tokenSource"), "{tag}: {text}");
        assert!(
            text.contains(expected),
            "{tag}: 要回显写错项 {expected}: {text}"
        );
    }
}
