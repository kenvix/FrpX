#![cfg(windows)]
//! Round 32：`frpx-client service ...` 的黑盒 CLI 测试。
//!
//! 只测公开命令行面：帮助文本、必填参数、`--start-type` 解析、默认服务名、
//! 配置缺失错误、非管理员安装错误 / 不创建服务、缺失服务的清晰报错。
//!
//! 整个文件 `#![cfg(windows)]`：非 Windows 构建不编译 `service` 子命令，
//! 这里编译成空测试目标（由非 Windows 构建任务另行验证）。
//!
//! 测试不要求管理员权限：当前会话非提权时验证 `service install` 的
//! “拒绝访问 + 管理员”提示且 SCM 中没有新服务。若测试进程恰好是提权的，
//! 安装类测试会跳过（避免真的创建 / 删除系统服务）。

use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const BIN: &str = env!("CARGO_BIN_EXE_frpx-client");
const DEFAULT_NAME: &str = "frpx-client";

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

/// 每个测试独占的临时目录；Drop 时清理（仅限 `%TEMP%` 下本测试创建的子目录）。
struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::SeqCst);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "frpx-r32-client-{tag}-{}-{nanos}-{id}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("创建测试临时目录");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn write(&self, name: &str, contents: &str) -> PathBuf {
        let path = self.0.join(name);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("创建临时子目录");
        }
        std::fs::write(&path, contents).expect("写临时文件");
        path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// 运行一个命令行程序。stdout/stderr 重定向到临时文件，避免轮询期间管道
/// 写满阻塞；带超时，防止（理论上不存在的）UAC 弹窗 / SCM 挂起拖死测试。
fn run_exe(exe: &Path, cwd: &Path, args: &[&str]) -> Output {
    let id = NEXT_ID.fetch_add(1, Ordering::SeqCst);
    let base = std::env::temp_dir().join(format!("frpx-r32-client-io-{}-{id}", std::process::id()));
    let out_path = base.with_extension("out");
    let err_path = base.with_extension("err");
    let stdout_file = std::fs::File::create(&out_path).expect("创建 stdout 捕获文件");
    let stderr_file = std::fs::File::create(&err_path).expect("创建 stderr 捕获文件");

    let mut child = Command::new(exe)
        .args(args)
        .current_dir(cwd)
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout_file))
        .stderr(Stdio::from(stderr_file))
        .spawn()
        .unwrap_or_else(|e| panic!("启动 {} 失败: {e}", exe.display()));

    let deadline = Instant::now() + Duration::from_secs(90);
    let status: ExitStatus = loop {
        match child.try_wait().expect("try_wait") {
            Some(status) => break status,
            None if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                let stdout = std::fs::read(&out_path).unwrap_or_default();
                let stderr = std::fs::read(&err_path).unwrap_or_default();
                let _ = std::fs::remove_file(&out_path);
                let _ = std::fs::remove_file(&err_path);
                panic!(
                    "命令超时（{}s）: {:?}\nstdout:\n{}\nstderr:\n{}",
                    90,
                    args,
                    String::from_utf8_lossy(&stdout),
                    String::from_utf8_lossy(&stderr)
                );
            }
            None => std::thread::sleep(Duration::from_millis(25)),
        }
    };

    let stdout = std::fs::read(&out_path).unwrap_or_default();
    let stderr = std::fs::read(&err_path).unwrap_or_default();
    let _ = std::fs::remove_file(&out_path);
    let _ = std::fs::remove_file(&err_path);
    Output {
        status,
        stdout,
        stderr,
    }
}

fn run_in(cwd: &Path, args: &[&str]) -> Output {
    run_exe(Path::new(BIN), cwd, args)
}

fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn run_ok(cwd: &Path, args: &[&str]) -> String {
    let out = run_in(cwd, args);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{args:?} 应 rc=0：\n{}",
        text(&out)
    );
    text(&out)
}

/// 当前进程是否处于提权（高完整性）令牌。
///
/// 用 `whoami /groups` 的完整性级别 SID 判断（与系统语言无关）：
/// Medium = S-1-16-8192（非提权），High = S-1-16-12288 / System = S-1-16-16384。
fn is_elevated() -> bool {
    let out = Command::new("whoami")
        .arg("/groups")
        .output()
        .expect("运行 whoami /groups");
    let groups = String::from_utf8_lossy(&out.stdout);
    groups.contains("S-1-16-12288") || groups.contains("S-1-16-16384")
}

/// `sc.exe query <name>` 的 (退出码, 输出)。1060 = 服务不存在。
fn sc_query(name: &str) -> (i32, String) {
    let out = Command::new("sc.exe")
        .arg("query")
        .arg(name)
        .output()
        .expect("运行 sc.exe query");
    (
        out.status.code().unwrap_or(-1),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

/// `icacls <path>` 的完整输出（用于确认非管理员 install 在 SCM 预检失败时
/// 没有改动任何 ACL）。
fn acl_text(path: &Path) -> String {
    let out = Command::new("icacls")
        .arg(path)
        .output()
        .expect("运行 icacls");
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// 一个合法的最小客户端配置；`service install` 只要求路径存在，但保持
/// 内容可被正常客户端配置解析，避免依赖“不解析配置”的实现细节。
fn valid_client_config(dir: &TempDir) -> PathBuf {
    dir.write(
        "client.toml",
        "serverAddr = \"127.0.0.1\"\nserverPort = 7000\n",
    )
}

/// 把被测二进制复制到临时目录，这样 `service install` 的 ACL 自动修正只会
/// 改临时副本，不触碰 `CARGO_TARGET_DIR` 里的真实构建产物。
fn copy_bin_to(dir: &TempDir) -> PathBuf {
    let dst = dir.path().join("frpx-client.exe");
    std::fs::copy(BIN, &dst).expect("复制 frpx-client.exe 到临时目录");
    dst
}

fn unique_name(tag: &str) -> String {
    let id = NEXT_ID.fetch_add(1, Ordering::SeqCst);
    format!("frpx-r32-{tag}-{}-{id}", std::process::id())
}

// ---------------------------------------------------------------------------
// 帮助 / 参数解析
// ---------------------------------------------------------------------------

#[test]
fn service_help_lists_all_actions() {
    let dir = TempDir::new("help");
    let out = run_in(dir.path(), &["service", "--help"]);
    assert_eq!(out.status.code(), Some(0), "service --help 应 rc=0");
    let help = text(&out);
    for action in [
        "install",
        "uninstall",
        "start",
        "stop",
        "pause",
        "continue",
        "status",
        "run",
    ] {
        assert!(
            help.contains(action),
            "`service --help` 应列出动作 {action}：\n{help}"
        );
    }

    // 顶层帮助也应暴露 service 子命令。
    let top = run_ok(dir.path(), &["--help"]);
    assert!(
        top.contains("service"),
        "顶层 --help 应列出 service：\n{top}"
    );

    // `-h` 同样 rc=0。
    let short = run_in(dir.path(), &["service", "-h"]);
    assert_eq!(short.status.code(), Some(0), "service -h 应 rc=0");
}

#[test]
fn each_action_help_exits_zero_and_documents_flags() {
    let dir = TempDir::new("action-help");
    for action in [
        "install",
        "uninstall",
        "start",
        "stop",
        "pause",
        "continue",
        "status",
        "run",
    ] {
        let out = run_in(dir.path(), &["service", action, "--help"]);
        assert_eq!(
            out.status.code(),
            Some(0),
            "`service {action} --help` 应 rc=0：\n{}",
            text(&out)
        );
        let help = text(&out);
        assert!(
            help.contains("--name <NAME>"),
            "`service {action} --help` 应显示 --name：\n{help}"
        );
        assert!(
            out.stderr.is_empty(),
            "`--help` 只应写 stdout，stderr 应空：\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // install：--name / --config 必填，--start-type 有默认值并列出三种取值。
    let install = run_ok(dir.path(), &["service", "install", "--help"]);
    for needle in [
        "--name <NAME>",
        "--config <PATH>",
        "--display-name",
        "--description",
        "--start-type",
        "auto",
        "demand",
        "disabled",
    ] {
        assert!(
            install.contains(needle),
            "install --help 应包含 {needle}：\n{install}"
        );
    }
    assert!(
        !install.contains("[default: frpx-client]"),
        "install 的 --name 必填、没有默认值：\n{install}"
    );
    assert!(
        install.contains("[default: auto]"),
        "install 的 --start-type 默认 auto：\n{install}"
    );

    // 其它管理动作仍有默认服务名。
    for action in ["uninstall", "start", "stop", "pause", "continue", "status"] {
        let help = run_ok(dir.path(), &["service", action, "--help"]);
        assert!(
            help.contains("[default: frpx-client]"),
            "`service {action}` 的 --name 应默认 frpx-client：\n{help}"
        );
    }
    let run = run_ok(dir.path(), &["service", "run", "--help"]);
    assert!(
        run.contains("[default: frpx-client]"),
        "run 的 --name 默认：\n{run}"
    );
    assert!(
        run.contains("--config <PATH>"),
        "run 应接受 --config：\n{run}"
    );
    assert!(
        !run.contains("[default: client.toml]"),
        "run 的 --config 是可选的 cwd 默认，不应在 help 里写死默认值：\n{run}"
    );
}

#[test]
fn install_requires_explicit_name_and_config() {
    let dir = TempDir::new("required");

    // 两个都缺：clap 用法错误 → main 归一化为 rc=1，提示两个必填参数。
    let out = run_in(dir.path(), &["service", "install"]);
    assert_eq!(out.status.code(), Some(1), "缺必填参数应 rc=1");
    let msg = text(&out);
    assert!(
        msg.contains("--name") && msg.contains("--config"),
        "应同时提示 --name 与 --config：\n{msg}"
    );
    assert!(
        !msg.contains("管理员") && !msg.contains("拒绝访问"),
        "缺参数不应走到 SCM：\n{msg}"
    );

    // 只缺 --config。
    let out = run_in(dir.path(), &["service", "install", "--name", "my-svc"]);
    assert_eq!(out.status.code(), Some(1));
    let msg = text(&out);
    assert!(msg.contains("--config"), "应提示缺少 --config：\n{msg}");

    // 只缺 --name。
    let out = run_in(dir.path(), &["service", "install", "-c", "client.toml"]);
    assert_eq!(out.status.code(), Some(1));
    let msg = text(&out);
    assert!(msg.contains("--name"), "应提示缺少 --name：\n{msg}");

    // 顶层 -c 不能替代 install 自己的必填 -c。
    let out = run_in(
        dir.path(),
        &["-c", "root.toml", "service", "install", "--name", "my-svc"],
    );
    assert_eq!(out.status.code(), Some(1));
    let msg = text(&out);
    assert!(
        msg.contains("--config"),
        "install 的 -c 必填，顶层 -c 不算：\n{msg}"
    );
}

#[test]
fn install_start_type_parsing_and_invalid_value() {
    let dir = TempDir::new("start-type");
    let _cfg = valid_client_config(&dir);

    // 非法取值：clap 解析错误 rc=1，列出候选值，且没有碰 SCM。
    let out = run_in(
        dir.path(),
        &[
            "service",
            "install",
            "--name",
            "frpx-r32-bad-start",
            "-c",
            "client.toml",
            "--start-type",
            "bogus",
        ],
    );
    assert_eq!(out.status.code(), Some(1), "--start-type bogus 应 rc=1");
    let msg = text(&out);
    assert!(msg.contains("bogus"), "应回显非法值：\n{msg}");
    assert!(
        msg.contains("invalid value"),
        "应是 clap 非法取值错误：\n{msg}"
    );
    for candidate in ["auto", "demand", "disabled"] {
        assert!(msg.contains(candidate), "应列出候选值 {candidate}：\n{msg}");
    }
    assert!(
        !msg.contains("管理员") && !msg.contains("拒绝访问"),
        "解析失败不应走到 SCM：\n{msg}"
    );
}

#[test]
fn unknown_action_and_missing_action_are_usage_errors() {
    let dir = TempDir::new("unknown-action");

    let out = run_in(dir.path(), &["service", "definitely-not-an-action"]);
    assert_eq!(out.status.code(), Some(1), "未知 service 动作应 rc=1");
    let msg = text(&out);
    assert!(
        msg.contains("definitely-not-an-action"),
        "应回显未知动作：\n{msg}"
    );

    let out = run_in(dir.path(), &["service"]);
    assert_eq!(out.status.code(), Some(1), "service 缺动作应 rc=1");
    let msg = text(&out);
    assert!(
        msg.contains("Usage") || msg.contains("用法"),
        "应打印用法：\n{msg}"
    );

    // 未知 flag 同样是用法错误（rc=1，而不是 clap 默认的 2）。
    let out = run_in(
        dir.path(),
        &["service", "status", "--definitely-unknown-flag"],
    );
    assert_eq!(out.status.code(), Some(1), "未知 flag 应 rc=1");
    assert!(
        text(&out).contains("--definitely-unknown-flag"),
        "应回显未知 flag：\n{}",
        text(&out)
    );
}

// ---------------------------------------------------------------------------
// 配置缺失 / 默认配置路径
// ---------------------------------------------------------------------------

#[test]
fn install_missing_config_reports_config_not_found_before_scm() {
    let dir = TempDir::new("install-missing-cfg");
    let out = run_in(
        dir.path(),
        &[
            "service",
            "install",
            "--name",
            "frpx-r32-missing-cfg",
            "-c",
            "no-such-client.toml",
        ],
    );
    assert_eq!(out.status.code(), Some(1), "配置缺失应 rc=1");
    let msg = text(&out);
    assert!(
        msg.contains("配置文件不存在"),
        "应明确报告配置文件不存在：\n{msg}"
    );
    assert!(
        msg.contains("no-such-client.toml"),
        "错误应包含缺失的路径：\n{msg}"
    );
    assert!(
        !msg.contains("管理员") && !msg.contains("拒绝访问"),
        "配置缺失应在触达 SCM 之前报错：\n{msg}"
    );
    // 没有创建服务。
    let (code, _) = sc_query("frpx-r32-missing-cfg");
    assert_eq!(code, 1060, "配置缺失时不应创建服务");
}

#[test]
fn run_missing_config_reports_config_not_found() {
    // 配置存在性检查在传给 run_service 的闭包内（SCM 注册之后）；终端执行时
    // dispatcher 先返回 1063，cmd_run 的 fallback 再复查配置并优先返回配置
    // 错误（保持 `service run -c missing.toml` 的既有语义）。
    let dir = TempDir::new("run-missing-cfg");

    let out = run_in(dir.path(), &["service", "run", "-c", "missing.toml"]);
    assert_eq!(out.status.code(), Some(1), "service run 缺配置应 rc=1");
    let msg = text(&out);
    assert!(
        msg.contains("配置文件不存在"),
        "应明确报告配置文件不存在：\n{msg}"
    );
    assert!(msg.contains("missing.toml"), "错误应包含路径：\n{msg}");
    assert!(
        !msg.contains("1063"),
        "缺失配置错误应优先于 1063 返回：\n{msg}"
    );
}

#[test]
fn run_defaults_to_client_toml_in_cwd() {
    let dir = TempDir::new("run-default-cfg");
    // 默认 ./client.toml 缺失：fallback 复查后返回配置错误（而不是 1063）。
    let out = run_in(dir.path(), &["service", "run"]);
    assert_eq!(out.status.code(), Some(1), "无 client.toml 的 cwd 应 rc=1");
    let msg = text(&out);
    assert!(
        msg.contains("配置文件不存在"),
        "默认应找 ./client.toml 并报不存在：\n{msg}"
    );
    assert!(
        msg.contains("client.toml"),
        "默认配置路径应为 client.toml：\n{msg}"
    );
    assert!(
        !msg.contains("1063"),
        "缺失默认配置错误应优先于 1063 返回：\n{msg}"
    );

    // 顶层 -c 是 run 的兜底：指向缺失文件时也报该文件不存在（优先于 1063）。
    let out = run_in(dir.path(), &["-c", "root-missing.toml", "service", "run"]);
    assert_eq!(out.status.code(), Some(1));
    let msg = text(&out);
    assert!(
        msg.contains("root-missing.toml") && msg.contains("配置文件不存在"),
        "run 应接受顶层 -c 兜底：\n{msg}"
    );
    assert!(
        !msg.contains("1063"),
        "顶层 -c 缺失配置错误应优先于 1063 返回：\n{msg}"
    );
}

// ---------------------------------------------------------------------------
// 缺失服务的只读 / 控制错误
// ---------------------------------------------------------------------------

#[test]
fn status_missing_service_reports_clear_not_found() {
    let dir = TempDir::new("status-missing");
    let name = unique_name("status-absent");
    let out = run_in(dir.path(), &["service", "status", "--name", &name]);
    assert_eq!(out.status.code(), Some(1), "缺失服务 status 应 rc=1");
    let msg = text(&out);
    assert!(msg.contains(&name), "错误应包含服务名：\n{msg}");
    assert!(msg.contains("不存在"), "错误应明确服务不存在：\n{msg}");
    assert!(
        msg.contains("service install --name"),
        "错误应给出安装提示：\n{msg}"
    );
}

#[test]
fn status_default_name_is_frpx_client() {
    let dir = TempDir::new("status-default");
    let (code, _) = sc_query(DEFAULT_NAME);
    if code != 1060 {
        eprintln!(
            "跳过：默认服务 `{DEFAULT_NAME}` 在当前机器上已存在（sc query rc={code}），\
             无法验证“不存在”错误里的默认名"
        );
        return;
    }
    let out = run_in(dir.path(), &["service", "status"]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "默认服务未安装时 status 应 rc=1"
    );
    let msg = text(&out);
    assert!(
        msg.contains(DEFAULT_NAME) && msg.contains("不存在"),
        "省略 --name 应查询默认服务 {DEFAULT_NAME}：\n{msg}"
    );
}

#[test]
fn status_reads_existing_read_only_service() {
    // 只读 SCM 查询：eventlog 在所有 Windows 上都是内置服务，非管理员也能查。
    let (sc_code, _) = sc_query("eventlog");
    if sc_code != 0 {
        eprintln!("跳过：当前环境没有 eventlog 服务（sc query rc={sc_code}）");
        return;
    }
    let dir = TempDir::new("status-existing");
    let out = run_in(dir.path(), &["service", "status", "--name", "eventlog"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "只读查询已存在服务应 rc=0：\n{}",
        text(&out)
    );
    let msg = text(&out);
    assert!(
        msg.contains("服务「eventlog」状态："),
        "应打印服务名与状态：\n{msg}"
    );
    assert!(
        [
            "running",
            "stopped",
            "paused",
            "start_pending",
            "stop_pending"
        ]
        .iter()
        .any(|state| msg.contains(state)),
        "应打印可读的 SCM 状态：\n{msg}"
    );
}

#[test]
fn all_management_actions_missing_service_report_clear_error() {
    let dir = TempDir::new("actions-missing");
    for action in ["uninstall", "start", "stop", "pause", "continue", "status"] {
        let name = unique_name(&format!("absent-{action}"));
        let out = run_in(dir.path(), &["service", action, "--name", &name]);
        assert_eq!(
            out.status.code(),
            Some(1),
            "`service {action}` 对缺失服务应 rc=1：\n{}",
            text(&out)
        );
        let msg = text(&out);
        // anyhow 在开启 backtrace 的环境会把栈回溯附在错误后面；栈帧名里的
        // `panicking` 不是错误正文，只检查回溯之前的诊断文本。
        let diagnostic = msg.split("Stack backtrace:").next().unwrap_or(&msg);
        assert!(
            diagnostic.contains(&name) && diagnostic.contains("不存在"),
            "`service {action}` 应清晰报告服务不存在：\n{msg}"
        );
        assert!(
            !diagnostic.to_lowercase().contains("panic"),
            "`service {action}` 不应 panic：\n{msg}"
        );
    }
}

// ---------------------------------------------------------------------------
// 非管理员 install：清晰的管理员提示、不创建服务、不弹 UAC
// ---------------------------------------------------------------------------

#[test]
fn non_admin_install_reports_admin_hint_and_creates_no_service() {
    if is_elevated() {
        eprintln!("跳过：当前测试进程已提权，install 可能真的创建服务");
        return;
    }
    let dir = TempDir::new("install-nonadmin");
    let _cfg = valid_client_config(&dir);
    let exe = copy_bin_to(&dir);
    let name = unique_name("install");
    let config = dir.path().join("client.toml");
    let acl_before_config = acl_text(&config);
    let acl_before_exe = acl_text(&exe);

    let out = run_exe(
        &exe,
        dir.path(),
        &[
            "service",
            "install",
            "--name",
            &name,
            "-c",
            "client.toml",
            "--start-type",
            "demand",
        ],
    );
    assert_eq!(out.status.code(), Some(1), "非管理员 install 应 rc=1");
    let msg = text(&out);
    assert!(
        msg.contains("已取消 service install"),
        "非管理员 install 应明确说明安装已取消：\n{msg}"
    );
    assert!(
        msg.contains("拒绝访问"),
        "非管理员 install 应给出清晰的拒绝访问提示：\n{msg}"
    );
    assert!(
        msg.contains("管理员"),
        "非管理员 install 的提示应说明需要管理员：\n{msg}"
    );
    assert!(
        !msg.to_lowercase().contains("panic"),
        "非管理员 install 不应 panic：\n{msg}"
    );
    assert!(
        !msg.contains("已安装 Windows 服务"),
        "非管理员不应报告安装成功：\n{msg}"
    );

    // SCM 管理员预检在 ACL 修改之前失败：配置文件 / 可执行文件 ACL 均不变。
    assert_eq!(
        acl_text(&config),
        acl_before_config,
        "非管理员 install 在 SCM 预检失败时不应修改配置 ACL"
    );
    assert_eq!(
        acl_text(&exe),
        acl_before_exe,
        "非管理员 install 在 SCM 预检失败时不应修改 exe ACL"
    );

    // SCM 里确实没有创建服务（1060 = 不存在）。
    let (code, sc_msg) = sc_query(&name);
    assert_eq!(
        code, 1060,
        "非管理员失败的 install 不应创建服务 `{name}`：\n{sc_msg}"
    );
    assert!(
        !sc_msg.contains("SERVICE_NAME"),
        "sc query 不应看到服务：\n{sc_msg}"
    );
}

#[test]
fn non_admin_install_accepts_all_start_types_and_aliases() {
    if is_elevated() {
        eprintln!("跳过：当前测试进程已提权，install 可能真的创建服务");
        return;
    }
    let dir = TempDir::new("install-start-types");
    let _cfg = valid_client_config(&dir);
    let exe = copy_bin_to(&dir);
    let name = unique_name("start-types");
    let config = dir.path().join("client.toml");
    let acl_before_config = acl_text(&config);
    let acl_before_exe = acl_text(&exe);

    for start_type in [
        "auto",
        "demand",
        "disabled",
        "automatic",
        "manual",
        "disable",
    ] {
        let out = run_exe(
            &exe,
            dir.path(),
            &[
                "service",
                "install",
                "--name",
                &name,
                "-c",
                "client.toml",
                "--start-type",
                start_type,
            ],
        );
        assert_eq!(
            out.status.code(),
            Some(1),
            "--start-type {start_type} 应被接受并走到 SCM（非管理员 rc=1）：\n{}",
            text(&out)
        );
        let msg = text(&out);
        assert!(
            !msg.contains("invalid value") && !msg.contains("unexpected argument"),
            "--start-type {start_type} 不应是 clap 用法错误：\n{msg}"
        );
        assert!(
            msg.contains("已取消 service install")
                && msg.contains("管理员")
                && msg.contains("拒绝访问"),
            "--start-type {start_type} 应被接受并走到 SCM 非管理员预检错误：\n{msg}"
        );
    }
    assert_eq!(
        acl_text(&config),
        acl_before_config,
        "非管理员 install 不应修改配置 ACL"
    );
    assert_eq!(
        acl_text(&exe),
        acl_before_exe,
        "非管理员 install 不应修改 exe ACL"
    );
    let (code, _) = sc_query(&name);
    assert_eq!(code, 1060, "非管理员 install 不应留下服务");
}

#[test]
fn install_rejects_invalid_service_names_before_scm() {
    let dir = TempDir::new("invalid-name");
    let _cfg = valid_client_config(&dir);

    let long = "a".repeat(257);
    let invalid: Vec<&str> = vec![
        "",
        "bad/name",
        "bad\\name",
        "bad\"name",
        " bad",
        "bad ",
        ".",
        "..",
        "bad\tname",
        "bad\nname",
        long.as_str(),
    ];
    for name in invalid {
        let out = run_in(
            dir.path(),
            &["service", "install", "--name", name, "-c", "client.toml"],
        );
        assert_eq!(
            out.status.code(),
            Some(1),
            "非法服务名 {name:?} 应 rc=1：\n{}",
            text(&out)
        );
        let msg = text(&out);
        assert!(
            msg.contains("服务名不合法"),
            "非法服务名 {name:?} 应报“服务名不合法”：\n{msg}"
        );
        assert!(
            !msg.contains("管理员") && !msg.contains("拒绝访问"),
            "非法服务名 {name:?} 应在触达 SCM 之前被拒绝：\n{msg}"
        );
    }
}

#[test]
fn install_validates_display_name_and_description_before_scm() {
    let dir = TempDir::new("invalid-meta");
    let _cfg = valid_client_config(&dir);
    let long_display = "x".repeat(257);
    let cases: Vec<(Vec<&str>, &str)> = vec![
        (vec!["--display-name", ""], "显示名称不合法"),
        (
            vec!["--display-name", long_display.as_str()],
            "显示名称不合法",
        ),
        (vec!["--description", ""], "服务描述不合法"),
    ];
    for (extra, needle) in cases {
        let mut args = vec![
            "service",
            "install",
            "--name",
            "frpx-r32-meta",
            "-c",
            "client.toml",
        ];
        args.extend(extra.iter().copied());
        let out = run_in(dir.path(), &args);
        assert_eq!(
            out.status.code(),
            Some(1),
            "非法显示名/描述应 rc=1：\n{}",
            text(&out)
        );
        let msg = text(&out);
        assert!(msg.contains(needle), "应报 {needle}：\n{msg}");
        assert!(
            !msg.contains("管理员") && !msg.contains("拒绝访问"),
            "显示名/描述校验应在 SCM 预检之前：\n{msg}"
        );
    }
}

#[test]
fn install_accepts_display_name_description_and_long_valid_name() {
    if is_elevated() {
        eprintln!("跳过：当前测试进程已提权，install 可能真的创建服务");
        return;
    }
    let dir = TempDir::new("install-options");
    let _cfg = valid_client_config(&dir);
    let exe = copy_bin_to(&dir);
    // 256 个 UTF-16 单元的服务名是上限内合法值（validate_service_name）。
    let name = "a".repeat(256);
    let out = run_exe(
        &exe,
        dir.path(),
        &[
            "service",
            "install",
            "--name",
            &name,
            "-c",
            "client.toml",
            "--display-name",
            "My FrpX Client",
            "--description",
            "FrpX client Windows service (round 32 test)",
            "--start-type",
            "auto",
        ],
    );
    assert_eq!(out.status.code(), Some(1), "非管理员 install 应 rc=1");
    let msg = text(&out);
    assert!(
        !msg.contains("服务名不合法") && !msg.contains("invalid value"),
        "256 字符的合法名 / 显示名 / 描述应被接受：\n{msg}"
    );
    assert!(
        msg.contains("已取消 service install") && msg.contains("管理员"),
        "合法 install 参数应走到 SCM 的非管理员错误：\n{msg}"
    );
}

// ---------------------------------------------------------------------------
// 非 SCM 上下文直接跑 `service run`：应快速给出 1063，而不是挂起
// ---------------------------------------------------------------------------

#[test]
fn run_outside_scm_fails_fast_with_controller_connect_error() {
    let dir = TempDir::new("run-outside-scm");
    let _cfg = valid_client_config(&dir);
    let out = run_in(dir.path(), &["service", "run", "-c", "client.toml"]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "非 SCM 上下文 `service run` 应 rc=1：\n{}",
        text(&out)
    );
    let msg = text(&out);
    assert!(
        msg.contains("1063") || msg.contains("无法连接 Windows 服务控制管理器"),
        "应报告 StartServiceCtrlDispatcherW 1063 / 无法连接服务控制管理器：\n{msg}"
    );
}
