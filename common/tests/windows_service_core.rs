#![cfg(windows)]
//! Round 32：`frpx_common::windows_service` 的纯逻辑 / 集成测试。
//!
//! 覆盖：
//! * `ServiceKind` / `ServiceStartMode` / 默认服务名、显示名、描述、
//!   `NETWORK SERVICE`（`lpServiceStartName`）契约；
//! * `validate_service_name`、`canonicalize_config_path`、
//!   `build_service_command_line`（空格 / 引号 / 元字符）；
//! * `InstallSpec` 默认值、builder / setter、`with_executable`、`validate()`；
//! * `ServiceState` / `ServiceControl` / `ServiceStatus` 的 SCM 映射与状态机；
//! * 暂停 / 关闭的进程级测试钩子；
//! * `query` 缺失服务错误；
//! * ACL：`ensure_service_file_access` 只做“安全增量”（config R、exe RX），
//!   不碰祖先目录 / 已有 ACE / 继承 / 无关 DENY；显式、继承、祖先 DENY
//!   在改动任何 ACL 之前取消；非管理员 `install` 在 SCM 预检失败时 ACL 不变。
//!
//! 整个文件 `#![cfg(windows)]`：非 Windows 构建没有 `windows_service`
//! 模块，这里编译成空测试目标。

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use frpx_common::windows_service::{
    __test_reset_globals, __test_set_paused, __test_trigger_shutdown, build_service_command_line,
    canonicalize_config_path, ensure_service_file_access, install, is_paused,
    plan_service_file_access, query, shutdown_requested, validate_description,
    validate_display_name, validate_service_name, wait_while_paused, InstallSpec, ServiceControl,
    ServiceKind, ServiceStartMode, ServiceState, ServiceStatus, NETWORK_SERVICE_ACCOUNT,
    SERVICE_EXIT_CODE_APP_ERROR, SERVICE_EXIT_CODE_APP_PANIC, SERVICE_EXIT_CODE_SHUTDOWN_TIMEOUT,
    SERVICE_STOP_GRACE, SERVICE_WAIT_TIMEOUT,
};

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::SeqCst);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "frpx-r32-core-{tag}-{}-{nanos}-{id}",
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

fn unique_name(tag: &str) -> String {
    let id = NEXT_ID.fetch_add(1, Ordering::SeqCst);
    format!("frpx-r32-{tag}-{}-{id}", std::process::id())
}

fn is_elevated() -> bool {
    let out = Command::new("whoami")
        .arg("/groups")
        .output()
        .expect("运行 whoami /groups");
    let groups = String::from_utf8_lossy(&out.stdout);
    groups.contains("S-1-16-12288") || groups.contains("S-1-16-16384")
}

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

/// 只写一个普通文件作为 ACL 测试专用“可执行文件”（内容不重要）。
fn fake_exe(dir: &TempDir) -> PathBuf {
    let exe = dir.path().join("bin").join("frpx-service-test.exe");
    std::fs::create_dir_all(exe.parent().unwrap()).expect("创建 exe 目录");
    std::fs::write(&exe, b"MZ fake executable for round 32 ACL tests").expect("写 fake exe");
    exe
}

fn config_file(dir: &TempDir) -> PathBuf {
    dir.write(
        "cfg/service.toml",
        "bindAddr = \"127.0.0.1\"\nbindPort = 7000\n",
    )
}

/// 用临时 config + 临时 exe 构造 spec（`with_executable` 保证 ACL 只作用于
/// 临时副本，而不是测试进程自己的 exe）。
fn temp_spec(dir: &TempDir, name: &str) -> InstallSpec {
    let cfg = config_file(dir);
    let exe = fake_exe(dir);
    InstallSpec::new(ServiceKind::Server, &cfg)
        .expect("临时 config 应可作为 InstallSpec")
        .with_executable(&exe)
        .with_name(name)
        .expect("合法服务名应被接受")
}

/// 取 plan 里的“去 verbatim 前缀”的普通路径，供 icacls / 错误消息断言使用。
fn plain_paths(spec: &InstallSpec) -> (PathBuf, PathBuf) {
    let plan = plan_service_file_access(spec).expect("plan_service_file_access");
    (plan.config_file, plan.executable)
}

fn run_icacls(args: &[&str]) {
    let out = Command::new("icacls")
        .args(args)
        .output()
        .expect("运行 icacls");
    assert!(
        out.status.success(),
        "icacls {:?} 失败（rc={:?}）：\n{}{}",
        args,
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// 解析 `icacls <path>` 的 ACE 行（去掉路径前缀与 “Successfully processed” 行），
/// 让 before/after 可直接比较。
fn acl_entries(path: &Path) -> Vec<String> {
    let out = Command::new("icacls")
        .arg(path)
        .output()
        .expect("运行 icacls");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "icacls {} 失败（rc={:?}）：\n{stdout}\n{stderr}",
        path.display(),
        out.status.code()
    );
    let prefix = path.to_string_lossy().to_string();
    stdout
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with("Successfully processed"))
        .map(|line| match line.strip_prefix(&prefix) {
            Some(rest) => rest.trim().to_string(),
            None => line.to_string(),
        })
        .filter(|line| !line.is_empty())
        .collect()
}

fn network_service_entries(entries: &[String]) -> Vec<String> {
    entries
        .iter()
        .filter(|entry| entry.contains("NETWORK SERVICE"))
        .cloned()
        .collect()
}

fn assert_err_starts_with(err: &anyhow::Error, prefix: &str) {
    let msg = err.to_string();
    assert!(
        msg.starts_with(prefix),
        "错误应以 {prefix:?} 开头，实际：{msg}"
    );
}

// ---------------------------------------------------------------------------
// 默认值 / 账号 / 常量契约
// ---------------------------------------------------------------------------

#[test]
fn service_kind_defaults_display_and_account_contract() {
    // CreateServiceW 的 lpServiceStartName 固定为 NETWORK SERVICE（非 LocalSystem）。
    assert_eq!(NETWORK_SERVICE_ACCOUNT, r"NT AUTHORITY\NetworkService");
    assert_eq!(
        NETWORK_SERVICE_ACCOUNT.to_ascii_lowercase(),
        r"nt authority\networkservice"
    );
    assert!(
        !NETWORK_SERVICE_ACCOUNT.eq_ignore_ascii_case("LocalSystem"),
        "服务账号必须是 NETWORK SERVICE，而不是 LocalSystem"
    );

    assert_eq!(ServiceKind::Server.default_name(), "frpx-server");
    assert_eq!(ServiceKind::Client.default_name(), "frpx-client");
    assert_eq!(ServiceKind::Server.default_display_name(), "FrpX Server");
    assert_eq!(ServiceKind::Client.default_display_name(), "FrpX Client");

    let server_desc = ServiceKind::Server.default_description();
    let client_desc = ServiceKind::Client.default_description();
    assert!(!server_desc.is_empty(), "服务端默认描述不能为空");
    assert!(!client_desc.is_empty(), "客户端默认描述不能为空");
    assert!(
        server_desc.contains("FrpX") && client_desc.contains("FrpX"),
        "默认描述应提到产品名 FrpX：server={server_desc:?} client={client_desc:?}"
    );
    assert_ne!(server_desc, client_desc, "server/client 默认描述应区分");

    // Display / parse 往返；parse 兼容短名和默认服务名（大小写不敏感）。
    assert_eq!(ServiceKind::Server.to_string(), "server");
    assert_eq!(ServiceKind::Client.to_string(), "client");
    for (raw, want) in [
        ("server", ServiceKind::Server),
        ("frpx-server", ServiceKind::Server),
        ("Server", ServiceKind::Server),
        ("FrpX-SERVER", ServiceKind::Server),
        ("client", ServiceKind::Client),
        ("frpx-client", ServiceKind::Client),
        ("Client", ServiceKind::Client),
    ] {
        assert_eq!(raw.parse::<ServiceKind>().unwrap(), want, "parse {raw:?}");
        assert_eq!(
            ServiceKind::parse(raw).unwrap(),
            want,
            "ServiceKind::parse {raw:?}"
        );
    }
    assert!("bogus".parse::<ServiceKind>().is_err());
    assert!(ServiceKind::parse("bogus").is_none());
    assert!(ServiceKind::parse("").is_none());
}

#[test]
fn service_start_mode_scm_values_and_parse() {
    assert_eq!(ServiceStartMode::default(), ServiceStartMode::Auto);
    assert_eq!(ServiceStartMode::Auto.as_scm(), 2, "SERVICE_AUTO_START");
    assert_eq!(ServiceStartMode::Demand.as_scm(), 3, "SERVICE_DEMAND_START");
    assert_eq!(ServiceStartMode::Disabled.as_scm(), 4, "SERVICE_DISABLED");

    for (mode, raw) in [
        (ServiceStartMode::Auto, "auto"),
        (ServiceStartMode::Demand, "demand"),
        (ServiceStartMode::Disabled, "disabled"),
        (ServiceStartMode::Auto, "automatic"),
        (ServiceStartMode::Demand, "manual"),
        (ServiceStartMode::Disabled, "disable"),
        (ServiceStartMode::Auto, "AUTO"),
        (ServiceStartMode::Demand, "Manual"),
    ] {
        assert_eq!(ServiceStartMode::parse(raw).unwrap(), mode);
    }
    for (mode, raw) in [
        (ServiceStartMode::Auto, "auto"),
        (ServiceStartMode::Demand, "demand"),
        (ServiceStartMode::Disabled, "disabled"),
    ] {
        assert_eq!(mode.as_str(), raw);
        assert_eq!(raw.parse::<ServiceStartMode>().unwrap(), mode);
        assert_eq!(mode.to_string(), raw);
    }
    for bad in ["", "bogus", "auto2", "on"] {
        assert!(
            ServiceStartMode::parse(bad).is_none(),
            "ServiceStartMode::parse({bad:?}) 应只接受规范值 auto/demand/disabled"
        );
    }
}

#[test]
fn timing_and_exit_code_constants_contract() {
    assert_eq!(SERVICE_STOP_GRACE, Duration::from_secs(10));
    assert_eq!(SERVICE_WAIT_TIMEOUT, Duration::from_secs(30));
    assert_eq!(SERVICE_EXIT_CODE_APP_ERROR, 1);
    assert_eq!(SERVICE_EXIT_CODE_APP_PANIC, 2);
    assert_eq!(SERVICE_EXIT_CODE_SHUTDOWN_TIMEOUT, 3);
    assert!(
        SERVICE_STOP_GRACE < SERVICE_WAIT_TIMEOUT,
        "停止宽限应小于总等待超时"
    );
}

// ---------------------------------------------------------------------------
// 服务名校验
// ---------------------------------------------------------------------------

#[test]
fn validate_service_name_accepts_valid_names_and_rejects_bad_ones() {
    let valid = [
        "frpx-server".to_string(),
        "frpx-client".to_string(),
        "my frpx service".to_string(),
        "FrpX.Service_1@prod".to_string(),
        "a".to_string(),
        "a".repeat(256),
        // 128 个 emoji = 256 个 UTF-16 码元（不是 128 个 char）。
        "😀".repeat(128),
    ];
    for name in &valid {
        validate_service_name(name).unwrap_or_else(|e| panic!("合法服务名 {name:?} 被拒绝：{e}"));
    }

    let invalid = vec![
        "".to_string(),
        "a".repeat(257),
        // 129 个 emoji = 258 个 UTF-16 码元，超过 256 上限。
        "😀".repeat(129),
        "bad/name".to_string(),
        "bad\\name".to_string(),
        "bad\"name".to_string(),
        "bad\nname".to_string(),
        "bad\rname".to_string(),
        "bad\tname".to_string(),
        " leading".to_string(),
        "trailing ".to_string(),
        ".".to_string(),
        "..".to_string(),
    ];
    for name in &invalid {
        let err = validate_service_name(name).expect_err(&format!("非法服务名 {name:?} 应被拒绝"));
        assert!(
            err.to_string().starts_with("服务名不合法："),
            "错误应以“服务名不合法：”开头：{err}"
        );
    }
}

// ---------------------------------------------------------------------------
// 配置路径规范化 / 命令行
// ---------------------------------------------------------------------------

#[test]
fn canonicalize_config_path_returns_canonical_path_and_clear_errors() {
    let dir = TempDir::new("canonicalize");
    let file = dir.write(
        "some dir/服务端 配置.toml",
        "bindAddr = \"127.0.0.1\"\nbindPort = 7000\n",
    );
    let got = canonicalize_config_path(&file).expect("存在的配置文件应可规范化");
    assert_eq!(got, std::fs::canonicalize(&file).unwrap());
    assert!(got.is_absolute(), "规范化结果必须是绝对路径");
    assert!(
        got.file_name().and_then(|n| n.to_str()) == Some("服务端 配置.toml"),
        "规范化应保留文件名：{}",
        got.display()
    );

    let missing = dir.path().join("missing config.toml");
    let err = canonicalize_config_path(&missing).expect_err("缺失的配置应报错");
    let msg = err.to_string();
    assert!(msg.starts_with("配置文件不存在："), "错误前缀：{msg}");
    assert!(
        msg.contains("missing config.toml"),
        "错误应包含缺失路径：{msg}"
    );

    let err = canonicalize_config_path(dir.path()).expect_err("目录不是配置文件");
    assert!(
        err.to_string().starts_with("配置文件不是普通文件："),
        "目录应报“配置文件不是普通文件”：{err}"
    );
}

#[test]
fn build_service_command_line_always_quotes_and_preserves_special_chars() {
    // 空格、括号、&、单引号都原样保留在双引号里；SCM 直接 CreateProcess，
    // 不经过 shell 解析，所以只做双引号包裹、不做其他转义。
    assert_eq!(
        build_service_command_line(
            Path::new(r"C:\Program Files (x86)\FrpX & Co\frpx-server.exe"),
            "FrpX Server (prod) & Co",
            Path::new(r"C:\ProgramData\FrpX Test\server config (prod).toml"),
        ),
        r#""C:\Program Files (x86)\FrpX & Co\frpx-server.exe" service run --name "FrpX Server (prod) & Co" --config "C:\ProgramData\FrpX Test\server config (prod).toml""#
    );

    // 没有空格的路径 / 名字也必须加双引号（规范化输出，不是有条件 quoting）。
    assert_eq!(
        build_service_command_line(
            Path::new(r"C:\frpx\frpx-client.exe"),
            "svc",
            Path::new(r"C:\cfg\a.toml"),
        ),
        r#""C:\frpx\frpx-client.exe" service run --name "svc" --config "C:\cfg\a.toml""#
    );

    // 单引号在双引号参数内部是普通字符，不需要转义，也不能被吞掉。
    assert_eq!(
        build_service_command_line(
            Path::new(r"C:\Users\O'Brien\bin\frpx-client.exe"),
            "Bob's FrpX",
            Path::new(r"C:\Users\O'Brien\client config.toml"),
        ),
        r#""C:\Users\O'Brien\bin\frpx-client.exe" service run --name "Bob's FrpX" --config "C:\Users\O'Brien\client config.toml""#
    );

    // 参数顺序固定，且每个值恰好被一对双引号包裹。
    let line = build_service_command_line(
        Path::new(r"C:\a b\frpx-server.exe"),
        "svc name",
        Path::new(r"C:\c d\s.toml"),
    );
    assert!(line.starts_with(
        r#""C:\a b\frpx-server.exe" service run --name "svc name" --config "C:\c d\s.toml""#
    ));
    assert_eq!(line.matches('"').count(), 6, "应恰好有 3 对双引号：{line}");
    assert_eq!(line.matches(" service run --name ").count(), 1);
    assert_eq!(line.matches(" --config ").count(), 1);
}

// ---------------------------------------------------------------------------
// InstallSpec：默认值 / builder / validate
// ---------------------------------------------------------------------------

#[test]
fn install_spec_new_uses_defaults_current_exe_and_canonical_config() {
    let dir = TempDir::new("spec-default");
    let cfg = dir.write("server config.toml", "bindPort = 7000\n");
    let spec = InstallSpec::new(ServiceKind::Server, &cfg).expect("InstallSpec::new");

    assert_eq!(spec.kind(), ServiceKind::Server);
    assert_eq!(spec.name(), "frpx-server");
    assert_eq!(spec.display_name(), "FrpX Server");
    assert_eq!(
        spec.description(),
        ServiceKind::Server.default_description()
    );
    assert_eq!(spec.start_mode(), ServiceStartMode::Auto);
    assert_eq!(
        spec.config_path(),
        std::fs::canonicalize(&cfg).unwrap().as_path()
    );
    assert!(spec.config_path().is_absolute());
    let current_exe = std::env::current_exe().expect("current_exe");
    assert_eq!(spec.executable(), current_exe.as_path());
    assert_eq!(
        spec.command_line(),
        build_service_command_line(spec.executable(), spec.name(), spec.config_path())
    );
    assert!(spec
        .command_line()
        .contains(r#" service run --name "frpx-server" --config ""#));
    assert_eq!(spec.command_line().matches('"').count(), 6);

    let client = InstallSpec::new(ServiceKind::Client, &cfg).expect("client spec");
    assert_eq!(client.kind(), ServiceKind::Client);
    assert_eq!(client.name(), "frpx-client");
    assert_eq!(client.display_name(), "FrpX Client");
    assert_eq!(
        client.description(),
        ServiceKind::Client.default_description()
    );
    assert!(client.command_line().contains(r#"--name "frpx-client""#));

    // 配置缺失 / 目录：构造 InstallSpec 时即失败（不是等到 install）。
    let missing = dir.path().join("missing.toml");
    let err = InstallSpec::new(ServiceKind::Server, &missing).expect_err("缺失配置应失败");
    assert_err_starts_with(&err, "配置文件不存在：");
    let err = InstallSpec::new(ServiceKind::Server, dir.path()).expect_err("目录应失败");
    assert_err_starts_with(&err, "配置文件不是普通文件：");
}

#[test]
fn install_spec_builders_setters_and_validate_contract() {
    let dir = TempDir::new("spec-builders");
    let cfg = config_file(&dir);
    let base = || InstallSpec::new(ServiceKind::Server, &cfg).unwrap();

    // with_name 会更新 command_line；显示名 / 描述 / 启动类型不影响命令行。
    let spec = base()
        .with_name("My FrpX Service")
        .expect("合法名字")
        .with_display_name("My Display")
        .with_description("My Description")
        .with_start_mode(ServiceStartMode::Demand);
    assert_eq!(spec.name(), "My FrpX Service");
    assert_eq!(spec.display_name(), "My Display");
    assert_eq!(spec.description(), "My Description");
    assert_eq!(spec.start_mode(), ServiceStartMode::Demand);
    assert!(spec.command_line().contains(r#"--name "My FrpX Service""#));
    assert!(spec.validate().is_ok(), "合法 spec 应通过 validate()");

    // with_name 拒绝非法名字，返回错误且不改变原 spec。
    let err = base().with_name("bad/name").expect_err("非法名字");
    assert_err_starts_with(&err, "服务名不合法：");
    let mut spec = base();
    let err = spec.set_name("bad\\name").expect_err("非法名字");
    assert_err_starts_with(&err, "服务名不合法：");
    assert_eq!(spec.name(), "frpx-server", "失败的 set_name 不应改名字");
    assert!(spec.command_line().contains(r#"--name "frpx-server""#));
    spec.set_name("renamed-svc").expect("合法 set_name");
    assert_eq!(spec.name(), "renamed-svc");
    assert!(spec.command_line().contains(r#"--name "renamed-svc""#));

    spec.set_display_name("Renamed Display");
    spec.set_description("Renamed Description");
    spec.set_start_mode(ServiceStartMode::Disabled);
    assert_eq!(spec.display_name(), "Renamed Display");
    assert_eq!(spec.description(), "Renamed Description");
    assert_eq!(spec.start_mode(), ServiceStartMode::Disabled);
    assert_eq!(spec.start_mode().as_scm(), 4);

    // with_executable / set_executable 会反映到 command_line 里。
    let fake = dir.path().join("bin").join("renamed exe.exe");
    std::fs::create_dir_all(fake.parent().unwrap()).unwrap();
    std::fs::write(&fake, b"fake").unwrap();
    let mut spec = base().with_executable(&fake);
    assert_eq!(spec.executable(), fake.as_path());
    assert!(
        spec.command_line()
            .starts_with(&format!("\"{}\" service run ", fake.display())),
        "command_line 应使用新 executable：{}",
        spec.command_line()
    );
    spec.set_executable(&fake);
    assert_eq!(spec.executable(), fake.as_path());
}

#[test]
fn display_name_and_description_validation_contract() {
    // 显示名：非空、<=256 个 UTF-16 单元、无 NUL / 控制字符。
    assert!(validate_display_name("FrpX Server").is_ok());
    assert!(validate_display_name("FrpX 服务端").is_ok());
    assert!(validate_display_name(&"a".repeat(256)).is_ok());
    assert!(validate_display_name("").is_err(), "显示名不能为空");
    assert!(
        validate_display_name(&"a".repeat(257)).is_err(),
        "显示名 >256"
    );
    assert!(
        validate_display_name("line1\nline2").is_err(),
        "显示名不能含控制字符"
    );
    assert!(validate_display_name("tab\there").is_err());
    assert!(validate_display_name("nul\0byte").is_err());

    // 描述：非空、<=32767 个 UTF-16 单元、无 NUL；允许换行（多行描述）。
    assert!(validate_description("").is_err(), "共享校验器要求描述非空");
    assert!(validate_description("line1\nline2").is_ok(), "描述可多行");
    assert!(validate_description(&"a".repeat(32767)).is_ok());
    assert!(
        validate_description(&"a".repeat(32768)).is_err(),
        "描述 >32767"
    );
    assert!(validate_description("nul\0byte").is_err());

    // validate() 覆盖显示名 / 描述约束（with_* 本身不返回 Result）。
    let dir = TempDir::new("spec-validate");
    let cfg = config_file(&dir);
    let base = || InstallSpec::new(ServiceKind::Server, &cfg).unwrap();
    assert!(base().with_display_name("").validate().is_err());
    assert!(base()
        .with_display_name("a".repeat(257))
        .validate()
        .is_err());
    assert!(base().with_display_name("bad\nname").validate().is_err());
    assert!(base().with_description("").validate().is_err());
    assert!(base().with_description("a\0b").validate().is_err());
    assert!(base()
        .with_description("a".repeat(32768))
        .validate()
        .is_err());
    assert!(base()
        .with_display_name("My FrpX")
        .with_description("line1\nline2")
        .validate()
        .is_ok());
}

// ---------------------------------------------------------------------------
// ServiceState / ServiceControl / ServiceStatus
// ---------------------------------------------------------------------------

#[test]
fn service_state_scm_mapping_predicates_and_strings() {
    assert_eq!(ServiceState::from_scm_state(1), ServiceState::Stopped);
    assert_eq!(ServiceState::from_scm_state(2), ServiceState::StartPending);
    assert_eq!(ServiceState::from_scm_state(3), ServiceState::StopPending);
    assert_eq!(ServiceState::from_scm_state(4), ServiceState::Running);
    assert_eq!(
        ServiceState::from_scm_state(5),
        ServiceState::ContinuePending
    );
    assert_eq!(ServiceState::from_scm_state(6), ServiceState::PausePending);
    assert_eq!(ServiceState::from_scm_state(7), ServiceState::Paused);
    assert_eq!(ServiceState::from_scm_state(0), ServiceState::Unknown(0));
    assert_eq!(ServiceState::from_scm_state(8), ServiceState::Unknown(8));
    assert_eq!(ServiceState::from_scm_state(42), ServiceState::Unknown(42));

    let known = [
        (1, ServiceState::Stopped, "stopped"),
        (2, ServiceState::StartPending, "start_pending"),
        (3, ServiceState::StopPending, "stop_pending"),
        (4, ServiceState::Running, "running"),
        (5, ServiceState::ContinuePending, "continue_pending"),
        (6, ServiceState::PausePending, "pause_pending"),
        (7, ServiceState::Paused, "paused"),
    ];
    for (raw, state, text) in &known {
        assert_eq!(state.scm_state(), Some(*raw));
        assert_eq!(state.as_str(), *text);
        assert_eq!(state.to_string(), *text, "Display 应与 as_str 一致");
    }
    assert_eq!(ServiceState::Unknown(42).scm_state(), None);
    assert_eq!(ServiceState::Unknown(42).as_str(), "unknown");

    assert!(ServiceState::Running.is_running());
    assert!(!ServiceState::Paused.is_running());
    assert!(ServiceState::Paused.is_paused());
    assert!(!ServiceState::Running.is_paused());
    assert!(ServiceState::Stopped.is_stopped());
    for pending in [
        ServiceState::StartPending,
        ServiceState::StopPending,
        ServiceState::ContinuePending,
        ServiceState::PausePending,
    ] {
        assert!(pending.is_pending(), "{pending} 应为 pending");
        assert!(!pending.is_running());
        assert!(!pending.is_stopped());
        assert!(!pending.is_paused());
        assert!(!pending.is_terminal());
    }
    assert!(ServiceState::Stopped.is_terminal(), "Stopped 是终态");
    assert!(!ServiceState::Running.is_terminal());
    assert!(!ServiceState::Paused.is_terminal());
    assert!(!ServiceState::Unknown(42).is_terminal());
}

#[test]
fn service_control_scm_codes_roundtrip() {
    for (code, control) in [
        (1u32, ServiceControl::Stop),
        (2, ServiceControl::Pause),
        (3, ServiceControl::Continue),
        (4, ServiceControl::Interrogate),
        (5, ServiceControl::Shutdown),
        (6, ServiceControl::ParamChange),
    ] {
        assert_eq!(ServiceControl::from_scm(code), control, "from_scm({code})");
        assert_eq!(control.scm_code(), code, "scm_code for {control:?}");
    }
    for code in [0u32, 7, 42, 255, u32::MAX] {
        let control = ServiceControl::from_scm(code);
        assert_eq!(control, ServiceControl::Other(code));
        assert_eq!(control.scm_code(), code);
    }
}

#[test]
fn service_state_accepted_controls_mask_and_predicate() {
    // SERVICE_ACCEPT_STOP(1) | PAUSE_CONTINUE(2) | SHUTDOWN(4) | PARAMCHANGE(8)
    assert_eq!(ServiceState::Running.accepted_controls(), 15);
    assert_eq!(ServiceState::Paused.accepted_controls(), 15);
    for state in [
        ServiceState::Stopped,
        ServiceState::StartPending,
        ServiceState::StopPending,
        ServiceState::ContinuePending,
        ServiceState::PausePending,
        ServiceState::Unknown(42),
    ] {
        assert_eq!(state.accepted_controls(), 0, "{state} accepted_controls");
    }

    for control in [
        ServiceControl::Stop,
        ServiceControl::Pause,
        ServiceControl::Continue,
        ServiceControl::ParamChange,
        ServiceControl::Shutdown,
        ServiceControl::Interrogate,
    ] {
        assert!(
            ServiceState::Running.accepts_control(control),
            "Running 应接受 {control:?}"
        );
    }
    assert!(
        ServiceState::Running.accepts_control(ServiceControl::Continue),
        "Running/Paused 都上报 PAUSE_CONTINUE 位；Running 下 CONTINUE 是被接受的无害空操作"
    );
    assert!(!ServiceState::Running.accepts_control(ServiceControl::Other(99)));
    for control in [
        ServiceControl::Stop,
        ServiceControl::Continue,
        ServiceControl::ParamChange,
        ServiceControl::Shutdown,
        ServiceControl::Interrogate,
    ] {
        assert!(
            ServiceState::Paused.accepts_control(control),
            "Paused 应接受 {control:?}"
        );
    }
    assert!(
        !ServiceState::Paused.accepts_control(ServiceControl::Pause),
        "Paused 下再 Pause 无效（Pause 只对 Running 有效）"
    );
    assert!(!ServiceState::Paused.accepts_control(ServiceControl::Other(99)));
    assert!(
        !ServiceState::Stopped.accepts_control(ServiceControl::Pause),
        "Stopped 的 accepted_controls=0"
    );
    assert!(
        ServiceState::Stopped.accepts_control(ServiceControl::Interrogate),
        "INTERROGATE 永远接受（不占 dwControlsAccepted 位）"
    );
    assert!(
        !ServiceState::Stopped.accepts_control(ServiceControl::Stop),
        "Stopped 的 accepted_controls=0，不应接受 Stop"
    );
    assert!(
        !ServiceState::StartPending.accepts_control(ServiceControl::Continue),
        "StartPending 的 accepted_controls=0"
    );
}

#[test]
fn service_state_after_control_transitions() {
    // 停止 / 关机：非 Stopped 一律进入 StopPending；Stopped 保持 Stopped。
    for state in [
        ServiceState::Running,
        ServiceState::Paused,
        ServiceState::StartPending,
        ServiceState::StopPending,
        ServiceState::ContinuePending,
        ServiceState::PausePending,
        ServiceState::Unknown(42),
    ] {
        assert_eq!(
            state.after_control(ServiceControl::Stop),
            ServiceState::StopPending,
            "{state} + Stop"
        );
        assert_eq!(
            state.after_control(ServiceControl::Shutdown),
            ServiceState::StopPending,
            "{state} + Shutdown"
        );
    }
    assert_eq!(
        ServiceState::Stopped.after_control(ServiceControl::Stop),
        ServiceState::Stopped
    );
    assert_eq!(
        ServiceState::Stopped.after_control(ServiceControl::Shutdown),
        ServiceState::Stopped
    );

    // Pause：Running -> Paused；Paused 保持 Paused。
    assert_eq!(
        ServiceState::Running.after_control(ServiceControl::Pause),
        ServiceState::Paused
    );
    assert_eq!(
        ServiceState::Paused.after_control(ServiceControl::Pause),
        ServiceState::Paused
    );

    // Continue：Paused -> Running；StartPending 保持 StartPending。
    assert_eq!(
        ServiceState::Paused.after_control(ServiceControl::Continue),
        ServiceState::Running
    );
    assert_eq!(
        ServiceState::StartPending.after_control(ServiceControl::Continue),
        ServiceState::StartPending
    );

    // Interrogate / ParamChange / Other 不改变状态。
    for state in [
        ServiceState::Stopped,
        ServiceState::StartPending,
        ServiceState::Running,
        ServiceState::Paused,
        ServiceState::Unknown(42),
    ] {
        for control in [
            ServiceControl::Interrogate,
            ServiceControl::ParamChange,
            ServiceControl::Other(99),
        ] {
            assert_eq!(state.after_control(control), state, "{state} + {control:?}");
        }
    }

    // Unknown 状态在非 Stop/Shutdown 控制下保持不变（不能凭空变成 Running）。
    for control in [
        ServiceControl::Pause,
        ServiceControl::Continue,
        ServiceControl::Interrogate,
        ServiceControl::ParamChange,
    ] {
        assert_eq!(
            ServiceState::Unknown(42).after_control(control),
            ServiceState::Unknown(42),
            "Unknown + {control:?}"
        );
    }
}

#[test]
fn service_status_from_raw_and_effective_exit_code() {
    let running = ServiceStatus::from_raw(4, 4321, 0, 0, 0);
    assert_eq!(running.state, ServiceState::Running);
    assert_eq!(running.pid, 4321);
    assert_eq!(running.exit_code, 0);
    assert_eq!(running.win32_exit_code, 0);
    assert_eq!(running.service_exit_code, 0);
    assert_eq!(running.wait_hint_ms, 0);
    assert!(running.is_running());
    assert!(!running.is_terminal());

    let stopped = ServiceStatus::from_raw(1, 0, 0, 0, 0);
    assert_eq!(stopped.state, ServiceState::Stopped);
    assert_eq!(stopped.exit_code, 0);
    assert!(!stopped.is_running());
    assert!(stopped.is_terminal());

    // win32=1066 (ERROR_SERVICE_SPECIFIC_ERROR) 时有效退出码取 service_exit_code。
    let app_failure = ServiceStatus::from_raw(1, 0, 1066, 7, 0);
    assert_eq!(app_failure.exit_code, 7);
    assert_eq!(app_failure.win32_exit_code, 1066);
    assert_eq!(app_failure.service_exit_code, 7);
    assert!(app_failure.is_terminal());

    // 其它 win32 码（例如超时 3 / 112）优先于 service_exit_code。
    let timeout = ServiceStatus::from_raw(1, 0, SERVICE_EXIT_CODE_SHUTDOWN_TIMEOUT, 9, 5000);
    assert_eq!(timeout.exit_code, SERVICE_EXIT_CODE_SHUTDOWN_TIMEOUT);
    assert_eq!(timeout.service_exit_code, 9);
    assert_eq!(timeout.wait_hint_ms, 5000);
    assert!(timeout.is_terminal());
    assert_eq!(
        ServiceStatus::from_raw(1, 0, 0, 7, 0).exit_code,
        0,
        "非 1066 时应取 win32_exit_code"
    );
    assert_eq!(
        ServiceStatus::from_raw(1, 0, 1066, 0, 0).exit_code,
        0,
        "1066 且 service_exit_code=0 时有效退出码为 0"
    );

    let pending = ServiceStatus::from_raw(2, 0, 0, 0, 1234);
    assert_eq!(pending.state, ServiceState::StartPending);
    assert!(!pending.is_running());
    assert!(!pending.is_terminal());
    assert_eq!(pending.wait_hint_ms, 1234);
}

// ---------------------------------------------------------------------------
// 暂停 / 关闭全局钩子
// ---------------------------------------------------------------------------

#[tokio::test]
async fn pause_and_shutdown_test_hooks_contract() {
    __test_reset_globals();
    assert!(!is_paused(), "reset 后不应处于暂停");

    // 未暂停时立即返回。
    tokio::time::timeout(Duration::from_secs(2), wait_while_paused())
        .await
        .expect("未暂停时 wait_while_paused 应立即返回");
    assert!(
        tokio::time::timeout(Duration::from_millis(100), shutdown_requested())
            .await
            .is_err(),
        "未触发 shutdown 时 shutdown_requested 应保持挂起"
    );

    // 暂停后 wait_while_paused 挂起，continue（清暂停）后返回。
    __test_set_paused(true);
    assert!(is_paused());
    let fut = wait_while_paused();
    tokio::pin!(fut);
    assert!(
        tokio::time::timeout(Duration::from_millis(100), &mut fut)
            .await
            .is_err(),
        "暂停期间 wait_while_paused 应挂起（不能立即返回）"
    );
    __test_set_paused(false);
    assert!(!is_paused());
    tokio::time::timeout(Duration::from_secs(2), fut)
        .await
        .expect("clear pause（continue）后 wait_while_paused 应返回");

    // shutdown 清除暂停，并唤醒暂停等待；shutdown_requested 永不丢失。
    __test_reset_globals();
    __test_set_paused(true);
    __test_trigger_shutdown();
    assert!(!is_paused(), "STOP / shutdown 应清除暂停态");
    tokio::time::timeout(Duration::from_secs(2), wait_while_paused())
        .await
        .expect("shutdown 后 wait_while_paused 应返回");
    tokio::time::timeout(Duration::from_secs(2), shutdown_requested())
        .await
        .expect("shutdown_requested 应立即返回");

    // 先触发再等待也不能丢（never lost）。
    __test_reset_globals();
    __test_trigger_shutdown();
    tokio::time::timeout(Duration::from_secs(2), shutdown_requested())
        .await
        .expect("预先触发的 shutdown_requested 不应丢失");

    __test_reset_globals();
    assert!(!is_paused(), "测试结束应恢复初始状态");
}

// ---------------------------------------------------------------------------
// 只读 query：缺失服务
// ---------------------------------------------------------------------------

#[test]
fn query_missing_service_reports_clear_not_found() {
    let name = unique_name("absent-query");
    let err = query(&name).expect_err("不存在的服务应报错");
    let msg = err.to_string();
    assert!(msg.contains(&name), "错误应包含服务名：{msg}");
    assert!(msg.contains("不存在"), "错误应明确服务不存在：{msg}");
    assert!(
        msg.contains("service install --name"),
        "错误应给出 service install 提示：{msg}"
    );
    let (code, _) = sc_query(&name);
    assert_eq!(code, 1060, "测试用的服务名应确实不存在");
}

// ---------------------------------------------------------------------------
// ACL：安全增量（config R / exe RX），不动祖先、继承、已有 ACE
// ---------------------------------------------------------------------------

#[test]
fn acl_helper_only_adds_network_service_read_and_execute() {
    let dir = TempDir::new("acl-add");
    let spec = temp_spec(&dir, "frpx-r32-acl-add");
    let (cfg, exe) = plain_paths(&spec);
    let cfg_parent = cfg.parent().unwrap().to_path_buf();
    let exe_parent = exe.parent().unwrap().to_path_buf();
    let sibling = cfg_parent.join("sibling.txt");
    std::fs::write(&sibling, "sibling must not be touched").unwrap();
    let top = dir.path().to_path_buf();

    let before_cfg = acl_entries(&cfg);
    let before_exe = acl_entries(&exe);
    let before_cfg_parent = acl_entries(&cfg_parent);
    let before_exe_parent = acl_entries(&exe_parent);
    let before_sibling = acl_entries(&sibling);
    let before_top = acl_entries(&top);

    ensure_service_file_access(&spec).expect("无 DENY 时 ACL helper 应成功");

    let after_cfg = acl_entries(&cfg);
    let after_exe = acl_entries(&exe);
    // 某些 runner 的临时目录 DACL 在首次 icacls /grant 时会把继承 ACE 物化
    // 为 `(I)` 行；只比较显式 ACE，继承项另由下面的保留断言覆盖。
    let explicit = |entries: &[String]| -> Vec<String> {
        entries
            .iter()
            .filter(|entry| !entry.contains("(I)"))
            .cloned()
            .collect()
    };

    // 只新增一条 NetworkService ACE：config (R)、exe (RX)。
    let cfg_ns = network_service_entries(&after_cfg);
    let exe_ns = network_service_entries(&after_exe);
    assert_eq!(
        cfg_ns,
        vec!["NT AUTHORITY\\NETWORK SERVICE:(R)".to_string()],
        "config 应只新增 NETWORK SERVICE:(R)：{after_cfg:#?}"
    );
    assert_eq!(
        exe_ns,
        vec!["NT AUTHORITY\\NETWORK SERVICE:(RX)".to_string()],
        "exe 应只新增 NETWORK SERVICE:(RX)：{after_exe:#?}"
    );
    assert_eq!(
        explicit(&after_cfg).len(),
        explicit(&before_cfg).len() + 1,
        "config 应恰好新增一个 ACE：{before_cfg:#?} -> {after_cfg:#?}"
    );
    assert_eq!(
        explicit(&after_exe).len(),
        explicit(&before_exe).len() + 1,
        "exe 应恰好新增一个 ACE：{before_exe:#?} -> {after_exe:#?}"
    );

    // 已有 ACE / 继承关系全部保留。
    for entry in &before_cfg {
        assert!(after_cfg.contains(entry), "config 原有 ACE 丢失：{entry}");
    }
    for entry in &before_exe {
        assert!(after_exe.contains(entry), "exe 原有 ACE 丢失：{entry}");
    }
    assert!(
        !after_cfg.iter().any(|e| e.contains("DENY")),
        "不应引入任何 DENY：{after_cfg:#?}"
    );
    assert!(
        !after_exe.iter().any(|e| e.contains("DENY")),
        "不应引入任何 DENY：{after_exe:#?}"
    );
    // 不给写 / 修改 / 完全控制权限，也不带继承标志（不是 :r/T）。
    for entry in &cfg_ns {
        assert!(entry.ends_with(":(R)"), "config 只应授予读：{entry}");
        for forbidden in ["(W)", "(M)", "(F)", "(D)", "(OI)", "(CI)"] {
            assert!(
                !entry.contains(forbidden),
                "config 权限不应含 {forbidden}：{entry}"
            );
        }
    }
    for entry in &exe_ns {
        assert!(entry.ends_with(":(RX)"), "exe 只应授予读/执行：{entry}");
        for forbidden in ["(W)", "(M)", "(F)", "(D)", "(OI)", "(CI)"] {
            assert!(
                !entry.contains(forbidden),
                "exe 权限不应含 {forbidden}：{entry}"
            );
        }
    }

    // 祖先目录、父目录、兄弟文件 ACL 必须完全不变（不授予祖先 X、不递归）。
    assert_eq!(
        acl_entries(&cfg_parent),
        before_cfg_parent,
        "config 父目录 ACL 不应被修改"
    );
    assert_eq!(
        acl_entries(&exe_parent),
        before_exe_parent,
        "exe 父目录 ACL 不应被修改"
    );
    assert_eq!(
        acl_entries(&sibling),
        before_sibling,
        "兄弟文件 ACL 不应被修改"
    );
    assert_eq!(acl_entries(&top), before_top, "顶层祖先目录 ACL 不应被修改");
    assert!(
        network_service_entries(&acl_entries(&cfg_parent)).is_empty(),
        "父目录不应被授予 NETWORK SERVICE ACE"
    );

    // 幂等：第二次调用不再改动 ACL。
    ensure_service_file_access(&spec).expect("第二次调用应幂等成功");
    assert_eq!(acl_entries(&cfg), after_cfg, "幂等调用不应修改 config ACL");
    assert_eq!(acl_entries(&exe), after_exe, "幂等调用不应修改 exe ACL");
}

#[test]
fn acl_helper_cancels_on_explicit_deny_without_any_change() {
    let dir = TempDir::new("acl-explicit-deny");
    let spec = temp_spec(&dir, "frpx-r32-acl-deny");
    let (cfg, exe) = plain_paths(&spec);
    run_icacls(&[cfg.to_str().unwrap(), "/deny", "*S-1-5-20:(R)"]);
    let before_cfg = acl_entries(&cfg);
    let before_exe = acl_entries(&exe);
    assert!(
        before_cfg.iter().any(|e| e.contains("DENY")),
        "前置条件：config 应有显式 DENY：{before_cfg:#?}"
    );

    let err = ensure_service_file_access(&spec).expect_err("有 DENY 时应取消");
    let msg = err.to_string();
    assert!(
        msg.starts_with("已取消 service install："),
        "取消消息前缀：{msg}"
    );
    assert!(msg.contains("DENY"), "应说明 DENY ACE：{msg}");
    assert!(
        msg.contains("未修改任何 ACL"),
        "应说明未修改任何 ACL：{msg}"
    );
    assert!(
        msg.contains("service.toml") || msg.contains("配置文件"),
        "应指明对象：{msg}"
    );

    assert_eq!(
        acl_entries(&cfg),
        before_cfg,
        "取消安装时 config ACL（含 DENY）必须原样保留"
    );
    assert_eq!(
        acl_entries(&exe),
        before_exe,
        "取消安装时 exe ACL 不应被改动（不能先给 exe 授权）"
    );
    assert!(
        !network_service_entries(&acl_entries(&exe))
            .iter()
            .any(|e| !e.contains("DENY")),
        "exe 不应因取消而新增 NETWORK SERVICE allow"
    );
}

#[test]
fn acl_helper_cancels_on_exe_deny_before_granting_config() {
    let dir = TempDir::new("acl-exe-deny");
    let spec = temp_spec(&dir, "frpx-r32-acl-exe-deny");
    let (cfg, exe) = plain_paths(&spec);
    run_icacls(&[exe.to_str().unwrap(), "/deny", "*S-1-5-20:(RX)"]);
    let before_cfg = acl_entries(&cfg);
    let before_exe = acl_entries(&exe);
    assert!(
        !network_service_entries(&before_cfg)
            .iter()
            .any(|e| !e.contains("DENY")),
        "前置条件：config 尚无 NETWORK SERVICE allow"
    );

    let err = ensure_service_file_access(&spec).expect_err("exe 有 DENY 时应取消");
    let msg = err.to_string();
    assert!(
        msg.starts_with("已取消 service install："),
        "取消消息前缀：{msg}"
    );
    assert!(msg.contains("DENY"), "应说明 DENY：{msg}");
    assert!(
        msg.contains("未修改任何 ACL"),
        "应说明未修改任何 ACL：{msg}"
    );
    assert_eq!(
        acl_entries(&cfg),
        before_cfg,
        "exe 的 DENY 应在任何 grant 之前被发现：config ACL 不能已被改动"
    );
    assert_eq!(acl_entries(&exe), before_exe, "exe ACL 必须原样保留");
}

#[test]
fn acl_helper_cancels_on_broad_trustee_deny() {
    // 联盟/内置组 DENY 也会挡住 NETWORK SERVICE：Everyone / Authenticated
    // Users / BUILTIN\Users / SERVICE。每个 trustee 单独测，确认取消且零改动。
    let trustees = [
        ("*S-1-1-0", "Everyone"),
        ("*S-1-5-11", "Authenticated Users"),
        ("*S-1-5-32-545", "BUILTIN\\Users"),
        ("*S-1-5-6", "SERVICE"),
    ];
    for (sid, label) in trustees {
        let dir = TempDir::new("acl-broad-deny");
        let spec = temp_spec(&dir, "frpx-r32-acl-broad");
        let (cfg, exe) = plain_paths(&spec);
        let deny = format!("{sid}:(R)");
        run_icacls(&[cfg.to_str().unwrap(), "/deny", &deny]);
        let before_cfg = acl_entries(&cfg);
        let before_exe = acl_entries(&exe);
        assert!(
            before_cfg.iter().any(|e| e.contains("DENY")),
            "{label} DENY 前置条件失败：{before_cfg:#?}"
        );

        let err =
            ensure_service_file_access(&spec).expect_err(&format!("{label} 的 DENY 应导致取消"));
        let msg = err.to_string();
        assert!(
            msg.starts_with("已取消 service install："),
            "{label}: {msg}"
        );
        assert!(msg.contains("DENY"), "{label}: 应说明 DENY：{msg}");
        assert!(
            msg.contains("未修改任何 ACL"),
            "{label}: 应说明未修改：{msg}"
        );
        assert_eq!(acl_entries(&cfg), before_cfg, "{label}: config ACL 不应变");
        assert_eq!(acl_entries(&exe), before_exe, "{label}: exe ACL 不应变");
    }
}

#[test]
fn acl_helper_cancels_on_inherited_deny() {
    let dir = TempDir::new("acl-inherited-deny");
    let raw_cfg = dir.write("cfg/inherited/service.toml", "bindPort = 7000\n");
    let raw_exe = fake_exe(&dir);
    let spec = InstallSpec::new(ServiceKind::Server, &raw_cfg)
        .unwrap()
        .with_executable(&raw_exe)
        .with_name("frpx-r32-acl-inherited")
        .unwrap();
    let (cfg, exe) = plain_paths(&spec);
    let deny_dir = cfg.parent().unwrap().to_path_buf();
    run_icacls(&[deny_dir.to_str().unwrap(), "/deny", "*S-1-5-20:(OI)(CI)(R)"]);
    let before_cfg = acl_entries(&cfg);
    let before_exe = acl_entries(&exe);
    let before_dir = acl_entries(&deny_dir);
    assert!(
        before_cfg
            .iter()
            .any(|e| e.contains("DENY") && e.contains("(I)")),
        "前置条件：config 应继承到 DENY：{before_cfg:#?}"
    );
    assert!(before_exe.iter().all(|e| !e.contains("DENY")));

    let err = ensure_service_file_access(&spec).expect_err("继承的 DENY 也应取消");
    let msg = err.to_string();
    assert!(
        msg.starts_with("已取消 service install："),
        "取消消息前缀：{msg}"
    );
    assert!(msg.contains("DENY"), "应说明 DENY：{msg}");
    assert!(
        msg.contains("未修改任何 ACL"),
        "应说明未修改任何 ACL：{msg}"
    );
    assert_eq!(acl_entries(&cfg), before_cfg, "config ACL 必须原样保留");
    assert_eq!(acl_entries(&exe), before_exe, "exe ACL 必须原样保留");
    assert_eq!(
        acl_entries(&deny_dir),
        before_dir,
        "父目录 DENY 必须原样保留"
    );
}

#[test]
fn acl_helper_cancels_on_ancestor_traverse_deny_without_changing_dirs() {
    let dir = TempDir::new("acl-ancestor-deny");
    let raw_cfg = dir.write("anc/cfg/service.toml", "bindPort = 7000\n");
    let raw_exe = dir.path().join("anc/bin/frpx-service-test.exe");
    std::fs::create_dir_all(raw_exe.parent().unwrap()).unwrap();
    std::fs::write(&raw_exe, b"fake").unwrap();
    let spec = InstallSpec::new(ServiceKind::Server, &raw_cfg)
        .unwrap()
        .with_executable(&raw_exe)
        .with_name("frpx-r32-acl-ancestor")
        .unwrap();
    let (cfg, exe) = plain_paths(&spec);
    let anc = cfg.parent().unwrap().parent().unwrap().to_path_buf();
    // 非继承 DENY：只作用于 anc 目录自身（阻止遍历）；不给 (OI)(CI)，所以
    // config/exe 的 DACL 里看不到它，专门触发“祖先目录”检查。
    run_icacls(&[anc.to_str().unwrap(), "/deny", "*S-1-5-20:(X)"]);

    let before_cfg = acl_entries(&cfg);
    let before_exe = acl_entries(&exe);
    let before_anc = acl_entries(&anc);
    assert!(
        before_cfg.iter().all(|e| !e.contains("DENY")),
        "前置条件：继承不应带入 DENY：{before_cfg:#?}"
    );
    assert!(before_anc.iter().any(|e| e.contains("DENY")));

    let err = ensure_service_file_access(&spec).expect_err("祖先目录 DENY 应取消");
    let msg = err.to_string();
    assert!(
        msg.starts_with("已取消 service install："),
        "取消消息前缀：{msg}"
    );
    assert!(msg.contains("祖先目录"), "应说明是祖先目录 DENY：{msg}");
    assert!(msg.contains("DENY"), "应说明 DENY：{msg}");
    assert!(
        msg.contains("未修改父目录 ACL") || msg.contains("未修改任何 ACL"),
        "应说明没有修改目录 ACL：{msg}"
    );
    assert_eq!(acl_entries(&cfg), before_cfg, "config ACL 必须原样保留");
    assert_eq!(acl_entries(&exe), before_exe, "exe ACL 必须原样保留");
    assert_eq!(acl_entries(&anc), before_anc, "祖先目录 ACL 必须原样保留");
}

#[test]
fn acl_helper_ignores_deny_that_does_not_overlap_required_access() {
    let dir = TempDir::new("acl-non-overlap");
    let spec = temp_spec(&dir, "frpx-r32-acl-non-overlap");
    let (cfg, exe) = plain_paths(&spec);
    // NEED_CONFIG/NEED_EXE 是完整的 FILE_GENERIC_READ（含 SYNCHRONIZE /
    // READ_CONTROL），所以 DENY `(W)` 仍会与 SYNCHRONIZE 重叠而取消。
    // 用真正不重叠的 `(DC)`（DeleteSubdirectoriesAndFiles，0x40）：
    // 它不挡 config 需要的读 / exe 需要的读执行。
    run_icacls(&[cfg.to_str().unwrap(), "/deny", "*S-1-5-20:(DC)"]);
    let before_cfg = acl_entries(&cfg);
    let before_exe = acl_entries(&exe);
    assert!(before_cfg.iter().any(|e| e.contains("DENY")));

    ensure_service_file_access(&spec).expect("不重叠的 DENY（只挡 DC）不应取消只读/只执行授权");
    let after_cfg = acl_entries(&cfg);
    let after_exe = acl_entries(&exe);
    let explicit = |entries: &[String]| -> Vec<String> {
        entries
            .iter()
            .filter(|entry| !entry.contains("(I)"))
            .cloned()
            .collect()
    };
    let after_cfg_ns = network_service_entries(&after_cfg);
    let after_exe_ns = network_service_entries(&after_exe);

    // 原来的 DENY (DC) 必须保留，同时新增 allow (R)。
    assert!(
        after_cfg_ns
            .iter()
            .any(|e| e.contains("DENY") && e.contains("(DC)")),
        "非重叠 DENY (DC) 应保留：{after_cfg_ns:#?}"
    );
    assert_eq!(
        after_cfg_ns
            .iter()
            .filter(|e| !e.contains("DENY"))
            .cloned()
            .collect::<Vec<_>>(),
        vec!["NT AUTHORITY\\NETWORK SERVICE:(R)".to_string()],
        "config 应新增 (R) allow：{after_cfg:#?}"
    );
    assert_eq!(
        after_exe_ns,
        vec!["NT AUTHORITY\\NETWORK SERVICE:(RX)".to_string()],
        "exe 应新增 (RX) allow：{after_exe:#?}"
    );
    for entry in &before_cfg {
        assert!(after_cfg.contains(entry), "原 config ACE 丢失：{entry}");
    }
    for entry in &before_exe {
        assert!(after_exe.contains(entry), "原 exe ACE 丢失：{entry}");
    }
    assert_eq!(
        explicit(&after_cfg).len(),
        explicit(&before_cfg).len() + 1,
        "只应新增一个 config ACE，不能移除 DENY"
    );
    assert_eq!(explicit(&after_exe).len(), explicit(&before_exe).len() + 1);
}

#[test]
fn acl_helper_missing_file_failure_paths_do_not_grant() {
    // 配置在 spec 构造后被删除：plan 阶段即失败；不新增任何 grant。
    let dir = TempDir::new("acl-missing-config");
    let spec = temp_spec(&dir, "frpx-r32-acl-missing-cfg");
    let (cfg, exe) = plain_paths(&spec);
    let before_exe = acl_entries(&exe);
    std::fs::remove_file(&cfg).expect("删除临时配置以测试失败路径");
    let err = ensure_service_file_access(&spec).expect_err("配置不存在应报错");
    let msg = err.to_string();
    assert!(
        msg.starts_with("配置文件不存在或不是普通文件："),
        "缺失配置文件应在 plan 阶段报错：{msg}"
    );
    assert!(msg.contains("service.toml"), "错误应包含缺失路径：{msg}");
    assert_eq!(
        acl_entries(&exe),
        before_exe,
        "配置 ACL 检查失败时不应先给 exe 授权"
    );

    // 可执行文件不存在：同样在授权前失败，config 保持原样。
    let dir = TempDir::new("acl-missing-exe");
    let cfg = config_file(&dir);
    let missing_exe = dir.path().join("bin").join("no-such-service.exe");
    let spec = InstallSpec::new(ServiceKind::Server, &cfg)
        .unwrap()
        .with_executable(&missing_exe)
        .with_name("frpx-r32-acl-missing-exe")
        .unwrap();
    let before_cfg = acl_entries(&cfg);
    let err = ensure_service_file_access(&spec).expect_err("exe 不存在应报错");
    let msg = err.to_string();
    assert!(
        msg.starts_with("可执行文件不存在或不是普通文件："),
        "缺失可执行文件应在 plan 阶段报错：{msg}"
    );
    assert!(
        msg.contains("no-such-service.exe"),
        "错误应包含缺失路径：{msg}"
    );
    assert_eq!(
        acl_entries(&cfg),
        before_cfg,
        "exe ACL 检查失败时不应先给 config 授权"
    );
}

#[test]
fn plan_service_file_access_lists_config_exe_and_ancestors_without_duplicates() {
    let dir = TempDir::new("acl-plan");
    let spec = temp_spec(&dir, "frpx-r32-acl-plan");
    let plan = plan_service_file_access(&spec).expect("plan 应成功");

    // plan 返回的是去掉 `\\?\` 前缀的普通路径；canonicalize 后应与 spec 一致。
    assert_eq!(
        std::fs::canonicalize(&plan.config_file).unwrap(),
        spec.config_path()
    );
    assert_eq!(
        std::fs::canonicalize(&plan.executable).unwrap(),
        std::fs::canonicalize(spec.executable()).unwrap()
    );
    let cfg_parent = plan.config_file.parent().unwrap().to_path_buf();
    let exe_parent = plan.executable.parent().unwrap().to_path_buf();
    let canonical_config = std::fs::canonicalize(&plan.config_file).unwrap();
    let canonical_exe = std::fs::canonicalize(&plan.executable).unwrap();
    assert!(
        plan.ancestor_dirs.contains(&cfg_parent),
        "祖先列表应包含 config 父目录：{:#?}",
        plan.ancestor_dirs
    );
    assert!(
        plan.ancestor_dirs.contains(&exe_parent),
        "祖先列表应包含 exe 父目录：{:#?}",
        plan.ancestor_dirs
    );
    assert!(
        !plan.ancestor_dirs.contains(&plan.config_file),
        "祖先列表不应包含 config 文件自身"
    );
    assert!(
        !plan.ancestor_dirs.contains(&plan.executable),
        "祖先列表不应包含 exe 文件自身"
    );
    // 去重且每个祖先都确实是 config 或 exe 的祖先。
    let mut sorted = plan.ancestor_dirs.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(sorted.len(), plan.ancestor_dirs.len(), "祖先目录应去重");
    for ancestor in &plan.ancestor_dirs {
        // Ancestor 可能来自 ImagePath 里的 8.3 短路径，而 plan.config_file /
        // plan.executable 是长路径；按 canonicalize 后的路径判断祖先关系。
        let canonical_ancestor =
            std::fs::canonicalize(ancestor).unwrap_or_else(|_| ancestor.to_path_buf());
        assert!(
            canonical_config.starts_with(&canonical_ancestor)
                || canonical_exe.starts_with(&canonical_ancestor),
            "{} 不是 config/exe 的祖先",
            ancestor.display()
        );
    }
}

#[test]
fn non_admin_install_precheck_fails_before_any_acl_change() {
    if is_elevated() {
        eprintln!("跳过：当前测试进程已提权，install 可能真的创建服务");
        return;
    }
    let dir = TempDir::new("install-precheck");
    let name = unique_name("precheck");
    let spec = temp_spec(&dir, &name);
    let (cfg, exe) = plain_paths(&spec);
    let before_cfg = acl_entries(&cfg);
    let before_exe = acl_entries(&exe);

    let err = install(&spec).expect_err("非管理员 install 应失败");
    let msg = err.to_string();
    assert!(
        msg.starts_with("已取消 service install："),
        "取消消息前缀：{msg}"
    );
    assert!(msg.contains("管理员"), "应提示需要管理员：{msg}");
    assert!(
        msg.contains("拒绝访问"),
        "应包含拒绝访问（错误码 5）：{msg}"
    );
    assert!(
        msg.contains("尚未修改任何 ACL"),
        "应说明 SCM 预检失败时尚未修改 ACL：{msg}"
    );

    assert_eq!(
        acl_entries(&cfg),
        before_cfg,
        "非管理员 SCM 预检失败后 config ACL 不应被修改"
    );
    assert_eq!(
        acl_entries(&exe),
        before_exe,
        "非管理员 SCM 预检失败后 exe ACL 不应被修改"
    );
    let (code, sc_msg) = sc_query(&name);
    assert_eq!(code, 1060, "失败的 install 不应创建服务：{sc_msg}");
    assert!(!sc_msg.contains("SERVICE_NAME"));
}
