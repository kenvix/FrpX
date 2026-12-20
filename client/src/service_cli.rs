//! Windows 服务（SCM）命令行与运行集成。
//!
//! 仅 Windows 构建编译本模块（`main.rs` 用 `#[cfg(windows)] mod service_cli;`），
//! 其它平台既没有 `service` 子命令，也不引入任何 SCM 代码。
//!
//! 命令面（`frpx-client service <action>`）：
//!
//! * `install --name NAME -c|--config PATH [--display-name TEXT]
//!   [--description TEXT] [--start-type auto|demand|disabled]`
//!   （`--name` 与 `-c/--config` 对 install **必填**，不回落到顶层 `-c` 或
//!   默认 `client.toml`：装错服务名/配置路径的代价远高于少敲两个参数）
//! * `uninstall|start|stop|pause|continue|status [--name NAME]`
//! * `run [--name NAME] [-c|--config PATH]`（由 SCM 调用）
//!
//! 其余动作默认服务名 `frpx-client`，默认启动类型 `auto`。`run` 的
//! `-c/--config` 子命令值优先，其次顶层 `-c`，最后是当前目录的
//! `client.toml`（与普通启动路径的默认值一致）。
//!
//! # 暂停 / 继续语义（`service pause` / `service continue`）
//!
//! * SCM 发出 `SERVICE_CONTROL_PAUSE` 后，核心模块把进程级暂停标志置位；
//!   主循环在下一次轮询（约 100ms）发现后 **abort 当前控制会话**、清空
//!   visitor 看到的 `session_tx`，然后停在 `wait_while_paused_or_exit` 里，
//!   不再重连、也不消耗重连退避。若正处在重连退避里，则直接暂停等待，
//!   `continue` 后跳过剩余退避立即重连。
//! * `SERVICE_CONTROL_CONTINUE` 清除暂停标志后，等待立即返回并 **马上重连**
//!   （不需要等完退避）。
//! * 暂停期间没有控制会话，也不会建立新的工作连接；但 **abort 只取消
//!   `run_session` 这一个 future**，它 spawn 出去的任务是独立的：
//!   - 已建立的工作连接中继是独立 `tokio::spawn` 任务，持有自己的连接和
//!     `Arc`，**会继续转发直到对端关闭**（与普通断线重连时一致）；
//!   - visitor 的本地监听保持绑定：暂停期间新接入的 visitor 连接会等
//!     `continue` 重连拿到新会话后再继续，已经打通的 visitor 连接继续转发；
//!   - 会话级 P2P 隧道管理器缓存由 `Drop` guard 清掉，但已经在执行的 P2P
//!     任务不会被 abort，可能继续跑；
//!   - 需要新控制会话/新工作连接才能开始的流量，要等 `continue` 重连。
//! * 等待暂停期间仍然响应退出：SCM 停止/关机时核心置位 shutdown 信号
//!   （`util::shutdown_signal()` 在 Windows 上也监听它），主循环的暂停
//!   等待与 `shutdown` / 管理面 `stop` 一起 select —— 任一退出信号到达就
//!   立即返回并退出，不会挂在暂停等待里；核心随后在宽限期内看到运行
//!   future 正常结束并报告 SERVICE_STOPPED。
//!
//! # `service run` 的工作目录
//!
//! SCM 启动的服务进程工作目录通常是 `System32`。`service run` 会把
//! `--config` 解析成绝对路径，并把当前目录切到配置文件所在目录，再走与
//! 普通启动完全相同的 [`crate::run_normal`] —— 因此配置里的相对日志文件、
//! store、证书等路径都相对于配置文件目录（与用启动器在配置目录下运行
//! `frpx-client -c client.toml` 的语义一致），而不是相对于 System32。
//!
//! 配置路径的绝对化 / 存在性检查与切换目录发生在传给核心 `run_service` 的
//! 闭包里（SCM 调度器与 handler 注册、START_PENDING/RUNNING 上报之后）：
//! 配置在服务启动时消失/不可读会变成应用错误（STOPPED + service-specific
//! exit 1），而不是进程在注册 SCM 之前退出、让 SCM 等约 30 秒后报 1053。
//! 反过来，在终端里直接执行 `service run`（未由 SCM 启动）会在
//! `StartServiceCtrlDispatcherW` 处以 1063 失败、闭包不会执行；此时若配置
//! 不存在/不可读，`cmd_run` 会在 `run_service` 返回后复查配置并优先报告
//! “配置文件不存在”（保持旧语义），配置有效时则原样返回 1063。

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use clap::{Args, Subcommand, ValueEnum};
use frpx_common::config::default_config_path;
use frpx_common::windows_service::{
    self, InstallSpec, ServiceKind, ServiceStartMode, ServiceStatus,
};

use crate::cli::{Cli, Command};

/// 默认的 Windows 服务名。
pub(crate) const DEFAULT_SERVICE_NAME: &str = "frpx-client";

/// 仅当本进程由 SCM 以 `service run` 拉起后置位。
///
/// 普通启动路径（控制台 / 启动器）从不置位：`is_paused()` 恒为 false，
/// 主循环里的暂停分支等价于永远挂起，不影响任何既有行为。
static SERVICE_MODE: AtomicBool = AtomicBool::new(false);

/// 进入 `service run` 模式（在调用核心 `run_service` 之前设置）。
pub(crate) fn enter_service_mode() {
    SERVICE_MODE.store(true, Ordering::SeqCst);
}

/// 单测用：恢复“非服务模式”，避免测试进程里残留的 `SERVICE_MODE` 影响
/// 其它测试（生产代码路径不会调用）。
#[cfg(test)]
pub(crate) fn reset_service_mode_for_test() {
    SERVICE_MODE.store(false, Ordering::SeqCst);
}

/// 当前是否以 Windows 服务主体（`service run`）运行。
pub(crate) fn is_service_mode() -> bool {
    SERVICE_MODE.load(Ordering::SeqCst)
}

/// 服务是否处于暂停态。普通启动 / 非服务模式恒为 false。
pub(crate) fn is_service_paused() -> bool {
    is_service_mode() && frpx_common::windows_service::is_paused()
}

/// 暂停检测轮询间隔。
///
/// 核心只提供 `is_paused` / `wait_while_paused`（没有“进入暂停”的异步
/// 通知），所以主循环用 100ms 轮询发现 `SERVICE_CONTROL_PAUSE`；发现后
/// 才调用 `wait_while_paused` 真正挂起。延迟上限 100ms，远小于 SCM 的
/// 暂停应答超时（默认 30s）。
const PAUSE_POLL_INTERVAL: Duration = Duration::from_millis(100);

/// `service run` 模式下等待进入暂停态；普通启动 / 非 Windows 永不完成。
pub(crate) async fn wait_until_paused() {
    loop {
        if is_service_paused() {
            return;
        }
        tokio::time::sleep(PAUSE_POLL_INTERVAL).await;
    }
}

/// 等待服务从暂停恢复（`service continue` 清除暂停标志后返回）。
///
/// 核心的 `wait_while_paused` 在暂停标志清除后返回；这里再用 `while`
/// 包一层，保证返回时 `is_service_paused()` 确实为 false（防止虚假唤醒，
/// 也兼容 `wait_while_paused` 在未暂停时立即返回的实现）。
pub(crate) async fn wait_until_resumed() {
    while is_service_paused() {
        frpx_common::windows_service::wait_while_paused().await;
    }
}

/// `service` 子命令的参数集合。
#[derive(Args, Debug, Clone)]
pub(crate) struct ServiceArgs {
    #[command(subcommand)]
    pub(crate) command: ServiceCommand,
}

/// `service <action>`。
#[derive(Subcommand, Debug, Clone)]
pub(crate) enum ServiceCommand {
    /// 安装为 Windows 服务（需要管理员权限；以 NETWORK SERVICE 身份运行）
    Install(ServiceInstallArgs),

    /// 卸载 Windows 服务
    Uninstall(ServiceNameArgs),

    /// 启动 Windows 服务
    Start(ServiceNameArgs),

    /// 停止 Windows 服务
    Stop(ServiceNameArgs),

    /// 暂停 Windows 服务（断开当前控制会话并等待 continue）
    Pause(ServiceNameArgs),

    /// 继续已暂停的 Windows 服务（立即重连）
    Continue(ServiceNameArgs),

    /// 查看 Windows 服务状态
    Status(ServiceNameArgs),

    /// 作为服务主体运行（由 SCM 调用，一般无需手动执行）
    Run(ServiceRunArgs),
}

/// 服务启动类型（`--start-type`）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum ServiceStartType {
    /// 开机自动启动（默认）
    #[value(name = "auto", alias = "automatic")]
    Auto,

    /// 手动（按需）启动
    #[value(name = "demand", alias = "manual")]
    Demand,

    /// 禁用（不允许启动）
    #[value(name = "disabled", alias = "disable")]
    Disabled,
}

/// `service install` 的参数。
///
/// 与服务端 / 其它动作不同：`--name` 和 `-c/--config` **必填**（无默认值、
/// 不回落顶层 `-c`）。安装时把服务名与配置绝对路径写进 SCM 注册表，装错后
/// 服务会以错误身份/配置悄悄运行，所以要求显式给出。
#[derive(Args, Debug, Clone)]
pub(crate) struct ServiceInstallArgs {
    /// Windows 服务名（必填；如 frpx-client）
    #[arg(long, value_name = "NAME", required = true)]
    pub(crate) name: String,

    /// 服务的显示名称（服务管理器里显示；默认由核心模块按产品名生成）
    #[arg(long = "display-name", value_name = "TEXT")]
    pub(crate) display_name: Option<String>,

    /// 服务的描述文本（默认由核心模块按产品名生成）
    #[arg(long, value_name = "TEXT")]
    pub(crate) description: Option<String>,

    /// 启动类型：auto（自动，默认）/ demand（手动）/ disabled（禁用）
    #[arg(
        long = "start-type",
        value_enum,
        value_name = "TYPE",
        default_value = "auto"
    )]
    pub(crate) start_type: ServiceStartType,

    /// 客户端配置文件（必填；安装时解析并记录为绝对路径，服务按此路径运行）
    #[arg(
        short,
        long,
        value_name = "PATH",
        required = true,
        value_parser = crate::cli::parse_config_path_allow_empty
    )]
    pub(crate) config: PathBuf,
}

/// 只需要服务名的动作（uninstall / start / stop / pause / continue / status）。
#[derive(Args, Debug, Clone)]
pub(crate) struct ServiceNameArgs {
    /// Windows 服务名（默认 frpx-client）
    #[arg(long, value_name = "NAME", default_value = DEFAULT_SERVICE_NAME)]
    pub(crate) name: String,
}

/// `service run` 的参数（由 SCM 按安装时记录的 ImagePath 调用）。
#[derive(Args, Debug, Clone)]
pub(crate) struct ServiceRunArgs {
    /// Windows 服务名（默认 frpx-client）
    #[arg(long, value_name = "NAME", default_value = DEFAULT_SERVICE_NAME)]
    pub(crate) name: String,

    /// 客户端配置文件（默认 ./client.toml）；会解析为绝对路径并切换工作目录
    #[arg(
        short,
        long,
        value_name = "PATH",
        value_parser = crate::cli::parse_config_path_allow_empty
    )]
    pub(crate) config: Option<PathBuf>,
}

impl ServiceRunArgs {
    /// 子命令 `-c` 优先，其次顶层 `-c`，最后 `./client.toml`。
    pub(crate) fn effective_config(&self, root_config: Option<&Path>) -> PathBuf {
        effective_service_config(self.config.as_deref(), root_config)
    }
}

/// 配置文件路径的优先级：子命令 `-c` > 顶层 `-c` > 当前目录 `client.toml`。
///
/// 只做路径解析（不检查存在性），便于单测；调用方用 [`absolute_service_config`]
/// 转成绝对路径并校验。
pub(crate) fn effective_service_config(
    subcommand_config: Option<&Path>,
    root_config: Option<&Path>,
) -> PathBuf {
    subcommand_config
        .map(Path::to_path_buf)
        .or_else(|| root_config.map(Path::to_path_buf))
        .unwrap_or_else(|| default_config_path("client.toml"))
}

/// 把配置路径规范成绝对路径，并确认它确实是一个存在的文件。
///
/// 用 `std::path::absolute`（不跟随符号链接、不要求路径存在，也不会加上
/// Windows 的 `\\?\` 前缀）：`service run` 之后要把工作目录切到它的父目录，
/// 安装时也要把这个绝对路径写进服务命令行。
pub(crate) fn absolute_service_config(path: &Path) -> Result<PathBuf> {
    let abs = std::path::absolute(path)
        .with_context(|| format!("无法解析配置文件路径：{}", path.display()))?;
    if !abs.is_file() {
        bail!(
            "配置文件不存在：{}\n请检查 -c/--config（默认 ./client.toml）",
            abs.display()
        );
    }
    Ok(abs)
}

impl From<ServiceStartType> for ServiceStartMode {
    fn from(value: ServiceStartType) -> Self {
        match value {
            ServiceStartType::Auto => ServiceStartMode::Auto,
            ServiceStartType::Demand => ServiceStartMode::Demand,
            ServiceStartType::Disabled => ServiceStartMode::Disabled,
        }
    }
}

/// 分派 `frpx-client service <action>`。
///
/// 管理动作（install / uninstall / start / stop / pause / continue / status）
/// 不读取客户端配置、不初始化日志、不建立任何网络连接；`service run` 由
/// SCM 拉起，走核心 [`windows_service::run_service`]，回调里调用与普通启动
/// 完全相同的 [`crate::run_normal`]。
pub(crate) async fn run(cli: Cli) -> Result<()> {
    let Some(Command::Service(args)) = &cli.command else {
        bail!("内部错误：service_cli::run 收到非 service 子命令");
    };
    match &args.command {
        ServiceCommand::Install(a) => cmd_install(a),
        ServiceCommand::Uninstall(a) => {
            windows_service::uninstall(&a.name)?;
            println!("已卸载 Windows 服务「{}」", a.name);
            Ok(())
        }
        ServiceCommand::Start(a) => {
            windows_service::start_service(&a.name)?;
            println!("已启动 Windows 服务「{}」", a.name);
            Ok(())
        }
        ServiceCommand::Stop(a) => {
            windows_service::stop_service(&a.name)?;
            println!("已停止 Windows 服务「{}」", a.name);
            Ok(())
        }
        ServiceCommand::Pause(a) => {
            windows_service::pause_service(&a.name)?;
            println!(
                "已暂停 Windows 服务「{}」（客户端会断开控制会话并等待 continue 恢复）",
                a.name
            );
            Ok(())
        }
        ServiceCommand::Continue(a) => {
            windows_service::continue_service(&a.name)?;
            println!("已继续 Windows 服务「{}」（客户端会立即重连）", a.name);
            Ok(())
        }
        ServiceCommand::Status(a) => {
            let status = windows_service::query(&a.name)?;
            print_status(&a.name, &status);
            Ok(())
        }
        ServiceCommand::Run(a) => {
            let name = a.name.clone();
            let config = a.effective_config(cli.config.as_deref());
            cmd_run(cli, name, config).await
        }
    }
}

/// 安装服务：解析并校验配置路径（必须存在），把绝对路径交给核心的
/// `InstallSpec::new`；核心负责 ImagePath（`"<exe>" service run --name
/// <name> --config "<abs>"`）、NETWORK SERVICE 身份与 ACL 修正。
fn cmd_install(args: &ServiceInstallArgs) -> Result<()> {
    // `InstallSpec::new` 负责 canonicalize + 校验配置存在（随后的 ACL 修正与
    // CreateService 都在核心 `install` 里，失败原样上抛）。
    let mut spec =
        InstallSpec::new(ServiceKind::Client, &args.config)?.with_name(args.name.clone())?;
    if let Some(display_name) = &args.display_name {
        spec = spec.with_display_name(display_name.clone());
    }
    if let Some(description) = &args.description {
        spec = spec.with_description(description.clone());
    }
    spec = spec.with_start_mode(args.start_type.into());
    windows_service::install(&spec)?;
    println!("已安装 Windows 服务「{}」", args.name);
    println!("配置文件：{}", spec.config_path().display());
    println!(
        "可使用 `frpx-client service start --name {}` 启动（需要管理员权限）",
        args.name
    );
    Ok(())
}

/// SCM 服务态运行：切到配置文件的父目录、把 `cli.config` 设为绝对路径、
/// 清掉 `service` 子命令后，交给核心 `run_service` 驱动 SCM 生命周期。
///
/// 配置路径的绝对化 / 存在性检查与 `set_current_dir` 都在传给 `run_service`
/// 的闭包里做（而不是在注册 SCM 调度器之前）：若配置在服务启动时被删/不可读，
/// 进程必须先在 SCM 里注册 handler 并上报状态，再以应用错误（STOPPED +
/// service-specific exit 1）退出；否则进程会在 `StartServiceCtrlDispatcherW`
/// 之前退出，SCM 只能等约 30 秒后报 1053，控制台执行 `service run` 也拿不到
/// 1063 的“未在 SCM 中运行”错误。
async fn cmd_run(mut cli: Cli, name: String, config: PathBuf) -> Result<()> {
    // 先把配置路径绝对化（纯路径运算，不要求文件存在）：这样进入闭包后即使
    // 已经 `set_current_dir`，事后用同一个路径复查也不会按新 cwd 重新解释。
    let config_abs = std::path::absolute(&config).unwrap_or_else(|_| config.clone());
    // `service` 子命令不是 run_normal 的输入；清掉后走与普通启动完全一致
    // 的路径（single-proxy / verify 等分支自然不匹配）。
    cli.command = None;
    // 让主循环里的暂停分支生效；普通启动不会经过这里。
    enter_service_mode();
    // `run_service` 的 `&name` 借用与闭包捕获 `name` 不能同时移动同一个 String，
    // 所以给闭包 / 错误上下文用一份 clone；`run_service` 本身仍用真实服务名。
    let service_name = name.clone();
    let config_for_run = config_abs.clone();
    let result = windows_service::run_service(&name, move || async move {
        // 以下都在 SCM 调度器已注册、服务状态已上报之后执行：任何失败都是
        // 应用错误（STOPPED + exit 1），而不是进程提前退出（SCM 1053）。
        let config = absolute_service_config(&config_for_run)?;
        let parent = config
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from("."));
        std::env::set_current_dir(&parent)
            .with_context(|| format!("切换到配置文件目录 {} 失败", parent.display()))?;
        // 切换 cwd 后所有相对路径都以配置目录为准；`cli.config` 用绝对路径，
        // 避免 run_normal 再按（已改变的）cwd 解析出别的文件。
        cli.config = Some(config);
        crate::run_normal(cli)
            .await
            .with_context(|| format!("Windows 服务「{service_name}」运行失败"))
    });
    match result {
        Ok(()) => Ok(()),
        Err(err) => {
            // 非 SCM 上下文（1063）时闭包没有执行；若配置确实不存在 / 不可读，
            // 优先返回配置错误（保持 `service run -c missing.toml` 报
            // `配置文件不存在` 的旧语义，与服务端实现一致），否则返回
            // `run_service` 的错误（1063 / 应用错误）。SCM 上下文下闭包里的
            // 配置错误已被核心记为应用失败，这里再报同一份配置错误也一致。
            if let Err(config_err) = absolute_service_config(&config_abs) {
                Err(config_err)
            } else {
                Err(err)
            }
        }
    }
}

/// 打印 `service status` 的结果（服务名、状态、PID 等可读信息）。
fn print_status(name: &str, status: &ServiceStatus) {
    println!("服务「{name}」状态：{}", status.state);
    if status.pid != 0 {
        println!("进程 PID：{}", status.pid);
    }
    if status.exit_code != 0 {
        println!("退出码：{}", status.exit_code);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    use crate::cli::{Cli, Command};

    fn service_args(argv: &[&str]) -> ServiceArgs {
        let mut full = vec!["frpx-client", "service"];
        full.extend_from_slice(argv);
        let cli = Cli::try_parse_from(full).unwrap_or_else(|e| panic!("{argv:?}: {e}"));
        match cli.command {
            Some(Command::Service(a)) => a,
            other => panic!("{argv:?} 应解析为 service：{other:?}"),
        }
    }

    /// 安装必须显式给 `--name` 与 `-c/--config`：没有默认服务名，也没有
    /// `./client.toml` / 顶层 `-c` 的回落。
    #[test]
    fn install_必须显式给出_name_与_config() {
        for argv in [
            vec!["install"],
            vec!["install", "--name", "my-svc"],
            vec!["install", "-c", "client.toml"],
        ] {
            let mut full = vec!["frpx-client", "service"];
            full.extend_from_slice(&argv);
            let err = Cli::try_parse_from(full)
                .expect_err(&format!("{argv:?} 缺 --name 或 -c 应报用法错误"));
            assert!(
                err.to_string().contains("--name") || err.to_string().contains("--config"),
                "{argv:?}: {err}"
            );
        }

        // 顶层 -c 不能替代 install 自己的 -c。
        let err = Cli::try_parse_from([
            "frpx-client",
            "-c",
            "root.toml",
            "service",
            "install",
            "--name",
            "my-svc",
        ])
        .expect_err("install 的 -c 必填，顶层 -c 不算");
        assert!(err.to_string().contains("--config"), "{err}");

        let ServiceArgs {
            command: ServiceCommand::Install(a),
        } = service_args(&["install", "--name", "my-svc", "-c", "conf/my.toml"])
        else {
            panic!("应解析为 service install");
        };
        assert_eq!(a.name, "my-svc");
        assert_eq!(a.start_type, ServiceStartType::Auto, "启动类型默认 auto");
        assert!(a.display_name.is_none());
        assert!(a.description.is_none());
        assert_eq!(a.config, PathBuf::from("conf/my.toml"));
    }

    #[test]
    fn install_解析全部参数与三种启动类型() {
        for (raw, want) in [
            ("auto", ServiceStartType::Auto),
            ("demand", ServiceStartType::Demand),
            ("disabled", ServiceStartType::Disabled),
        ] {
            let ServiceArgs {
                command: ServiceCommand::Install(a),
            } = service_args(&[
                "install",
                "--name",
                "my-svc",
                "--display-name",
                "My FrpX",
                "--description",
                "my tunnel service",
                "--start-type",
                raw,
                "-c",
                "conf/my.toml",
            ])
            else {
                panic!("应解析为 service install");
            };
            assert_eq!(a.name, "my-svc");
            assert_eq!(a.display_name.as_deref(), Some("My FrpX"));
            assert_eq!(a.description.as_deref(), Some("my tunnel service"));
            assert_eq!(a.start_type, want);
            assert_eq!(a.config, PathBuf::from("conf/my.toml"));
        }
        let bad = Cli::try_parse_from([
            "frpx-client",
            "service",
            "install",
            "--name",
            "svc",
            "-c",
            "client.toml",
            "--start-type",
            "bogus",
        ]);
        assert!(bad.is_err(), "--start-type 只接受 auto/demand/disabled");
    }

    #[test]
    fn 各动作默认服务名与_name_覆盖() {
        for (action, want_name) in [
            ("uninstall", "frpx-client"),
            ("start", "frpx-client"),
            ("stop", "frpx-client"),
            ("pause", "frpx-client"),
            ("continue", "frpx-client"),
            ("status", "frpx-client"),
        ] {
            let parsed = service_args(&[action]);
            let name = match parsed.command {
                ServiceCommand::Uninstall(a)
                | ServiceCommand::Start(a)
                | ServiceCommand::Stop(a)
                | ServiceCommand::Pause(a)
                | ServiceCommand::Continue(a)
                | ServiceCommand::Status(a) => a.name,
                other => panic!("{action} 解析成 {other:?}"),
            };
            assert_eq!(name, want_name, "{action} 默认服务名");
            let parsed = service_args(&[action, "--name", "other-svc"]);
            let name = match parsed.command {
                ServiceCommand::Uninstall(a)
                | ServiceCommand::Start(a)
                | ServiceCommand::Stop(a)
                | ServiceCommand::Pause(a)
                | ServiceCommand::Continue(a)
                | ServiceCommand::Status(a) => a.name,
                other => panic!("{action} --name 解析成 {other:?}"),
            };
            assert_eq!(name, "other-svc", "{action} --name");
        }
    }

    #[test]
    fn run_解析名称与配置() {
        let ServiceArgs {
            command: ServiceCommand::Run(a),
        } = service_args(&["run", "--name", "svc", "-c", "x.toml"])
        else {
            panic!("应解析为 service run");
        };
        assert_eq!(a.name, "svc");
        assert_eq!(a.config.as_deref(), Some(Path::new("x.toml")));

        let ServiceArgs {
            command: ServiceCommand::Run(a),
        } = service_args(&["run"])
        else {
            panic!("应解析为 service run");
        };
        assert_eq!(a.name, "frpx-client");
        assert!(a.config.is_none());
    }

    /// `service run` 的 `-c` 可以回落到顶层 `-c`；`service install` 的 `-c`
    /// 必须写在自己的子命令上（不给回落），同时给出时以子命令为准。
    #[test]
    fn config_优先级_子命令优先于顶层() {
        let cli = Cli::try_parse_from([
            "frpx-client",
            "-c",
            "root.toml",
            "service",
            "install",
            "--name",
            "svc",
            "-c",
            "sub.toml",
        ])
        .unwrap();
        match cli.command {
            Some(Command::Service(ServiceArgs {
                command: ServiceCommand::Install(a),
            })) => {
                assert_eq!(a.config, PathBuf::from("sub.toml"));
                assert_eq!(
                    cli.config.as_deref(),
                    Some(Path::new("root.toml")),
                    "顶层 -c 仍解析，但不参与 install"
                );
            }
            other => panic!("{other:?}"),
        }

        let cli = Cli::try_parse_from([
            "frpx-client",
            "service",
            "run",
            "-c",
            "sub.toml",
            "--name",
            "svc",
        ])
        .unwrap();
        match cli.command {
            Some(Command::Service(ServiceArgs {
                command: ServiceCommand::Run(a),
            })) => {
                assert_eq!(
                    a.effective_config(cli.config.as_deref()),
                    PathBuf::from("sub.toml")
                );
            }
            other => panic!("{other:?}"),
        }

        // 顶层 -c 是 service run 的兜底（写在 service 之前）。
        let cli = Cli::try_parse_from([
            "frpx-client",
            "-c",
            "root.toml",
            "service",
            "run",
            "--name",
            "svc",
        ])
        .unwrap();
        match cli.command {
            Some(Command::Service(ServiceArgs {
                command: ServiceCommand::Run(a),
            })) => {
                assert_eq!(
                    a.effective_config(cli.config.as_deref()),
                    PathBuf::from("root.toml")
                );
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn absolute_service_config_要求文件存在并返回绝对路径() {
        let dir =
            std::env::temp_dir().join(format!("frpx-client-service-config-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("client.toml");
        std::fs::write(&file, "serverAddr = \"127.0.0.1\"\n").unwrap();
        let abs = absolute_service_config(&file).unwrap();
        assert!(abs.is_absolute());
        assert_eq!(
            abs.file_name().and_then(|n| n.to_str()),
            Some("client.toml")
        );

        let missing = dir.join("no-such.toml");
        let err = absolute_service_config(&missing).unwrap_err();
        assert!(
            format!("{err:#}").contains("配置文件不存在"),
            "应明确报告配置文件不存在：{err:#}"
        );
    }
}

/// 暂停 / 继续的等待语义（用核心的测试钩子驱动进程级暂停标志与 shutdown）。
///
/// 只在本模块内串行触碰核心全局量：本 crate 的其它单测不调用
/// `windows_service` 的测试钩子。
#[cfg(test)]
mod pause_tests {
    use super::*;
    use frpx_common::windows_service as ws;
    use tokio::sync::watch;

    /// 核心的暂停等待必须：
    /// 1. 在 `SERVICE_CONTROL_PAUSE` 后约 100ms 内被主循环的轮询发现；
    /// 2. `continue` 后返回 false（立即重连，不退出）；
    /// 3. 暂停期间收到管理面 `stop` 时返回 true（退出）；
    /// 4. 暂停期间收到 SCM STOP/SHUTDOWN（核心 shutdown 信号）时返回 true
    ///    （退出），不能挂在暂停等待里。
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn 暂停等待响应_continue_stop_与_shutdown() {
        ws::__test_reset_globals();
        enter_service_mode();

        // 1) 轮询发现“进入暂停”：未暂停时挂起，置位后 ≤2s 内返回。
        ws::__test_set_paused(false);
        let waiter = tokio::spawn(wait_until_paused());
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert!(!waiter.is_finished(), "未暂停时 wait_until_paused 应挂起");
        ws::__test_set_paused(true);
        tokio::time::timeout(Duration::from_secs(2), waiter)
            .await
            .expect("暂停后被轮询发现")
            .expect("wait_until_paused 任务不应 panic");
        assert!(is_service_paused());

        // 2) continue：清除暂停标志 → 暂停等待返回 false（应立即重连）。
        let (_tx, rx) = watch::channel(false);
        let mut stop_rx = Some(rx);
        let mut shutdown = std::future::pending::<()>();
        {
            let wait = crate::wait_while_paused_or_exit(&mut shutdown, &mut stop_rx);
            tokio::pin!(wait);
            assert!(
                tokio::time::timeout(Duration::from_millis(150), &mut wait)
                    .await
                    .is_err(),
                "未 continue 前暂停等待不应完成"
            );
            ws::__test_set_paused(false);
            let exit = tokio::time::timeout(Duration::from_secs(2), &mut wait)
                .await
                .expect("continue 后暂停等待必须返回");
            assert!(!exit, "continue 后应返回 false（立即重连，不退出）");
        }
        assert!(!is_service_paused());

        // 3) 管理面 stop：暂停等待返回 true（退出）。
        ws::__test_set_paused(true);
        let (stop_tx, stop_rx) = watch::channel(false);
        let mut stop_rx = Some(stop_rx);
        let mut shutdown = std::future::pending::<()>();
        {
            let wait = crate::wait_while_paused_or_exit(&mut shutdown, &mut stop_rx);
            tokio::pin!(wait);
            assert!(
                tokio::time::timeout(Duration::from_millis(100), &mut wait)
                    .await
                    .is_err(),
                "未 stop 前暂停等待不应完成"
            );
            stop_tx.send(true).expect("发送 stop 信号");
            let exit = tokio::time::timeout(Duration::from_secs(2), &mut wait)
                .await
                .expect("管理面 stop 必须唤醒暂停等待");
            assert!(exit, "管理面 stop 后应返回 true（退出）");
        }

        // 4) SCM STOP / SHUTDOWN：核心置位 shutdown；Windows 上的
        //    `util::shutdown_signal()` 也监听它 → 暂停等待返回 true。
        ws::__test_reset_globals();
        ws::__test_set_paused(true);
        let shutdown = frpx_common::util::shutdown_signal();
        tokio::pin!(shutdown);
        let mut stop_rx = None;
        {
            let wait = crate::wait_while_paused_or_exit(&mut shutdown, &mut stop_rx);
            tokio::pin!(wait);
            assert!(
                tokio::time::timeout(Duration::from_millis(100), &mut wait)
                    .await
                    .is_err(),
                "未 shutdown 前暂停等待不应完成"
            );
            ws::__test_trigger_shutdown();
            let exit = tokio::time::timeout(Duration::from_secs(2), &mut wait)
                .await
                .expect("shutdown 必须唤醒暂停等待");
            assert!(exit, "shutdown 后应返回 true（退出）");
        }
        assert!(!is_service_paused(), "STOP 后核心应清除暂停标志");

        ws::__test_reset_globals();
        reset_service_mode_for_test();
    }
}
