//! Windows 服务（SCM）命令行与运行集成。
//!
//! 仅 Windows 构建编译本模块（`main.rs` 用 `#[cfg(windows)] mod service_cli;`），
//! 其它平台既没有 `service` 子命令，也不引入任何 SCM 代码。
//!
//! 命令面（`frpx-server service <action>`）：
//!
//! * `install --name NAME -c|--config PATH [--display-name TEXT]
//!   [--description TEXT] [--start-type auto|demand|disabled]`
//!   —— `--name` 与 `-c/--config` **必填**（不回落默认服务名 / `server.toml`）；
//! * `uninstall|start|stop|pause|continue|status [--name NAME]` —— 默认
//!   `frpx-server`；
//! * `run [--name NAME] [-c|--config PATH]`（由 SCM 按安装时记录的
//!   ImagePath 调用，一般不需要手动执行）。
//!
//! 默认启动类型 `auto`。`--start-type` 取值为 `auto` / `demand` / `disabled`
//! （兼容别名 `automatic` / `manual` / `disable`）。
//!
//! 真正的 SCM 调用（安装 / 卸载 / 启停 / 暂停 / 继续 / 查询 / 服务态运行）
//! 都在 `frpx_common::windows_service`；本模块只负责参数解析、配置路径的
//! 绝对化与工作目录切换、以及用户可读的结果输出。
//!
//! # 安装（`service install`）
//!
//! * 安装必须由管理员执行（本命令不会主动弹 UAC / 提权）；核心模块的 SCM
//!   错误会带上管理员提示。
//! * 核心把服务配置为以 **NETWORK SERVICE** 身份运行。安装器先**只读预检**
//!   可执行文件、配置文件与祖先目录的 DACL：存在可能阻止 NETWORK SERVICE
//!   的 DENY ACE、无法读取 ACL 或遇到未知 ACE 类型时会取消安装（不删除
//!   DENY、不改继承、不修改祖先目录 ACL）。预检通过后只给可执行文件追加
//!   RX、配置文件追加 R 的最小 ALLOW ACE（不给写权限；祖先目录穿越依赖
//!   NETWORK SERVICE 默认的 SeChangeNotifyPrivilege）；无法修正时报错。
//! * 核心把配置文件的**绝对路径**与当前可执行文件一起写进服务 ImagePath
//!   （`"<exe>" service run --name <name> --config "<abs>"`）；服务启动时
//!   不依赖 SCM 的工作目录。
//!
//! # `service run` 的工作目录
//!
//! SCM 启动的服务进程工作目录通常是 `System32`。`service run` 会把
//! `--config` 解析成绝对路径，并把当前目录切到配置文件所在目录，再走与
//! 普通启动完全相同的 [`crate::run_normal`] —— 因此配置里的相对日志文件、
//! store、证书等路径都相对于配置文件目录，而不是相对于 System32。
//!
//! 这些步骤（配置存在性检查、`chdir`、设置 `cli.config`）都在
//! `run_service` 的 SCM 回调 **内部** 执行：进程先向 SCM 注册控制处理器，
//! 再读取配置 / 切目录。这样即使配置文件在服务启动时缺失或不可读，SCM 也会
//! 立刻收到 `STOPPED` + 应用错误码，而不是等服务 30 秒后报 1053 超时。
//! 在终端手动执行 `service run`（非 SCM 上下文）时 `run_service` 返回 1063，
//! 此时仍会优先报出配置不存在（保持 `service run -c missing.toml` 的
//! 本地排查体验）。
//!
//! # 暂停 / 继续语义（`service pause` / `service continue`）
//!
//! * SCM 发出 `SERVICE_CONTROL_PAUSE` 后，核心把进程级暂停标志置位，并把
//!   服务状态报告为 `PAUSED`（`service pause` 等 SCM 状态变为 `PAUSED` 后
//!   返回）。
//! * 主协议入口的 accept 循环在 `server/src/serve/startup.rs` 内等待
//!   `windows_service::wait_while_paused().await`：TCP 主端口、QUIC 与 KCP
//!   在**暂停期间不再接受新连接**（已经完成 TCP 握手、但在暂停期间到达的
//!   主端口连接会先留在已 accept 的缓冲里，等 `continue` 后再分发）；
//!   `continue` 后立即恢复。
//! * **已建立的隧道继续转发**（控制连接、工作连接、bridge relay 都是已
//!   spawn 的任务，暂停不会打断它们）。
//! * 单独监听的 vhost HTTP/HTTPS 端口、面板 / metrics / SSH 网关 / P2P /
//!   VNet 等监听器不经过这道门，暂停期间仍会接受新连接（见
//!   `serve/startup.rs` 中的说明）。
//! * `service stop` / 退出信号在暂停等待期间仍然生效（等待与关闭 future
//!   一起 select）。

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use clap::{Args, Subcommand, ValueEnum};
use frpx_common::config::default_config_path;
use frpx_common::windows_service::{
    self, InstallSpec, ServiceKind, ServiceStartMode, ServiceStatus,
};

use crate::Cli;

/// 默认的 Windows 服务名（`install` 例外：必须显式给出 `--name`）。
pub(crate) const DEFAULT_SERVICE_NAME: &str = "frpx-server";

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
    ///
    /// 必须显式给出 `--name` 与 `-c/--config`（不会回落到默认服务名或
    /// `server.toml`）。安装时记录配置文件的绝对路径；核心安装器先只读预检
    /// 可执行文件 / 配置文件 / 祖先目录，再按需为配置（R）与可执行文件（RX）
    /// 追加 NETWORK SERVICE 的最小 ALLOW ACE（阻断性 DENY 等会取消安装）。
    Install(ServiceInstallArgs),

    /// 卸载 Windows 服务
    Uninstall(ServiceNameArgs),

    /// 启动 Windows 服务
    Start(ServiceNameArgs),

    /// 停止 Windows 服务
    Stop(ServiceNameArgs),

    /// 暂停 Windows 服务（暂停新的主端口连接；已有隧道继续）
    Pause(ServiceNameArgs),

    /// 继续已暂停的 Windows 服务
    Continue(ServiceNameArgs),

    /// 查询 Windows 服务状态
    Status(ServiceNameArgs),

    /// 作为 Windows 服务主体运行（由 SCM 调用，一般无需手动执行）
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

impl From<ServiceStartType> for ServiceStartMode {
    fn from(value: ServiceStartType) -> Self {
        match value {
            ServiceStartType::Auto => ServiceStartMode::Auto,
            ServiceStartType::Demand => ServiceStartMode::Demand,
            ServiceStartType::Disabled => ServiceStartMode::Disabled,
        }
    }
}

/// `service install` 的参数。
#[derive(Args, Debug, Clone)]
pub(crate) struct ServiceInstallArgs {
    /// Windows 服务名（必填，无默认值）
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

    /// 服务端配置文件（必填，无默认值）；安装时记录为绝对路径
    #[arg(
        short,
        long,
        value_name = "PATH",
        required = true,
        value_parser = crate::parse_config_path_allow_empty
    )]
    pub(crate) config: PathBuf,
}

/// 只需要服务名的动作（uninstall / start / stop / pause / continue / status）。
#[derive(Args, Debug, Clone)]
pub(crate) struct ServiceNameArgs {
    /// Windows 服务名（默认 frpx-server）
    #[arg(long, value_name = "NAME", default_value = DEFAULT_SERVICE_NAME)]
    pub(crate) name: String,
}

/// `service run` 的参数（由 SCM 按安装时记录的 ImagePath 调用）。
#[derive(Args, Debug, Clone)]
pub(crate) struct ServiceRunArgs {
    /// Windows 服务名（默认 frpx-server）
    #[arg(long, value_name = "NAME", default_value = DEFAULT_SERVICE_NAME)]
    pub(crate) name: String,

    /// 服务端配置文件（默认 ./server.toml）；会解析为绝对路径并切换工作目录
    #[arg(
        short,
        long,
        value_name = "PATH",
        value_parser = crate::parse_config_path_allow_empty
    )]
    pub(crate) config: Option<PathBuf>,
}

impl ServiceRunArgs {
    /// 子命令 `-c` 优先，其次顶层 `-c`，最后 `./server.toml`。
    pub(crate) fn effective_config(&self, root_config: Option<&Path>) -> PathBuf {
        effective_service_config(self.config.as_deref(), root_config)
    }
}

/// `service run` 的配置路径优先级：子命令 `-c` > 顶层 `-c` > `./server.toml`。
///
/// 只做路径选择（不检查存在性），便于单测；调用方用
/// [`absolute_service_config`] 转成绝对路径并确认文件存在。
pub(crate) fn effective_service_config(
    subcommand_config: Option<&Path>,
    root_config: Option<&Path>,
) -> PathBuf {
    subcommand_config
        .map(Path::to_path_buf)
        .or_else(|| root_config.map(Path::to_path_buf))
        .unwrap_or_else(|| default_config_path("server.toml"))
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
            "配置文件不存在：{}\n请检查 -c/--config 是否指向存在的服务端配置文件",
            abs.display()
        );
    }
    Ok(abs)
}

/// 分派 `frpx-server service <action>`。
///
/// 管理动作（install/uninstall/start/stop/pause/continue/status）不加载
/// 服务端配置、不初始化日志，直接调用 SCM；`run` 由 SCM 拉起，走
/// [`run_service`] 并在回调里调用与前台完全相同的 [`crate::run_normal`]。
pub(crate) async fn dispatch(cli: Cli, args: ServiceArgs) -> Result<()> {
    match args.command {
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
                "已暂停 Windows 服务「{}」（暂停期间不再接受新的主端口连接，已有隧道继续）",
                a.name
            );
            Ok(())
        }
        ServiceCommand::Continue(a) => {
            windows_service::continue_service(&a.name)?;
            println!("已继续 Windows 服务「{}」", a.name);
            Ok(())
        }
        ServiceCommand::Status(a) => {
            let status = windows_service::query(&a.name)?;
            print_status(&a.name, &status);
            Ok(())
        }
        ServiceCommand::Run(a) => cmd_run(cli, a).await,
    }
}

/// 安装服务：解析并校验配置路径（必须存在），把绝对路径交给核心的
/// `InstallSpec::new`；核心负责 ImagePath、NETWORK SERVICE 身份与 ACL 修正。
fn cmd_install(args: ServiceInstallArgs) -> Result<()> {
    // `InstallSpec::new` 负责 canonicalize + 校验配置存在；随后的 ACL 修正与
    // CreateServiceW 都在核心 `install` 里，失败原样上抛。
    let mut spec =
        InstallSpec::new(ServiceKind::Server, &args.config)?.with_name(args.name.clone())?;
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
        "可使用 `frpx-server service start --name {}` 启动（需要管理员权限）",
        args.name
    );
    Ok(())
}

/// SCM 服务态运行：先调用核心 `run_service` 向 SCM 注册，再在其回调里把
/// 配置绝对化 / 切到配置目录 / 设置 `cli.config` 并调用 [`crate::run_normal`]。
///
/// 配置检查与 `chdir` 必须放在回调里：若在 `run_service` 之前失败，进程会在
/// `StartServiceCtrlDispatcherW` 之前退出，SCM 要等约 30 秒才报 1053；放进
/// 回调后能立即以 `STOPPED` + 应用错误码上报。
///
/// 非 SCM 上下文（`service run` 在终端里跑）时 `run_service` 返回 1063 且
/// 不会执行回调；这时再做一次配置存在性检查，优先给出配置错误（与
/// `service run -c missing.toml` 的既有 CLI 行为一致）。
async fn cmd_run(mut cli: Cli, args: ServiceRunArgs) -> Result<()> {
    let config = args.effective_config(cli.config.as_deref());
    // 在 chdir 之前先把路径词法绝对化：闭包失败后（cwd 已经切到配置目录）
    // 的兜底检查也用它，避免把相对 `--config` 按新 cwd 再解析一次而误报
    // “配置文件不存在”掩盖真正的运行错误。`std::path::absolute` 不检查
    // 存在性，所以这一步不需要提前失败（不阻塞 SCM 注册）。
    let config_abs = std::path::absolute(&config).unwrap_or(config);
    let name = args.name;
    let name_for_error = name.clone();
    let config_for_run = config_abs.clone();
    let result = windows_service::run_service(&name, move || async move {
        // 以下都在 SCM 回调内部：配置缺失/不可读时服务已注册，core 会立即
        // 上报 STOPPED + 应用错误码，而不是让 SCM 等 30s 超时（1053）。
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
        // `service` 子命令不是 run_normal 的输入；清掉后走与普通启动完全一致
        // 的路径（verify / completion 等分支自然不匹配）。
        cli.command = None;
        crate::run_normal(cli)
            .await
            .with_context(|| format!("Windows 服务「{name_for_error}」运行失败"))
    });

    match result {
        Ok(()) => Ok(()),
        Err(err) => {
            // 非 SCM 上下文（1063）回调没有执行；此时若配置确实不存在，优先
            // 返回配置错误（保持旧的 `service run -c missing.toml` 语义）。
            // SCM 上下文下闭包里的配置错误已被 core 记为应用失败；再报同一
            // 份配置错误也一致。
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
    println!("服务「{name}」状态：{}", status.state.as_str());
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

    use crate::Command;

    fn service_args(argv: &[&str]) -> ServiceArgs {
        let mut full = vec!["frpx-server", "service"];
        full.extend_from_slice(argv);
        let cli = Cli::try_parse_from(full).unwrap_or_else(|e| panic!("{argv:?}: {e}"));
        match cli.command {
            Some(Command::Service(a)) => a,
            other => panic!("{argv:?} 应解析为 service：{other:?}"),
        }
    }

    #[test]
    fn install_必须显式给出_name_与_config() {
        // 两个都缺失：clap 用法错误。
        assert!(!service_argv_parses(&["install"]));
        // 只给一个也必须是错误（无默认服务名 / 无默认 server.toml 回落）。
        assert!(!service_argv_parses(&["install", "--name", "my-svc"]));
        assert!(!service_argv_parses(&["install", "-c", "server.toml"]));

        // 顶层 -c 不能替代 install 自己的必填 -c。
        let err = Cli::try_parse_from([
            "frpx-server",
            "-c",
            "root.toml",
            "service",
            "install",
            "--name",
            "svc",
        ])
        .expect_err("install 未显式给 --config 应报用法错误");
        let msg = err.to_string();
        assert!(
            msg.contains("--config") && (msg.contains("required") || msg.contains("必填")),
            "应提示 --config 必填：{msg}"
        );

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
            "demand",
            "-c",
            "conf/my.toml",
        ])
        else {
            panic!("应解析为 service install");
        };
        assert_eq!(a.name, "my-svc");
        assert_eq!(a.display_name.as_deref(), Some("My FrpX"));
        assert_eq!(a.description.as_deref(), Some("my tunnel service"));
        assert_eq!(a.start_type, ServiceStartType::Demand);
        assert_eq!(a.config, PathBuf::from("conf/my.toml"));
    }

    fn service_argv_parses(argv: &[&str]) -> bool {
        let mut full = vec!["frpx-server", "service"];
        full.extend_from_slice(argv);
        Cli::try_parse_from(full).is_ok()
    }

    #[test]
    fn install_三种启动类型与别名及默认值() {
        for (raw, want) in [
            ("auto", ServiceStartType::Auto),
            ("automatic", ServiceStartType::Auto),
            ("demand", ServiceStartType::Demand),
            ("manual", ServiceStartType::Demand),
            ("disabled", ServiceStartType::Disabled),
            ("disable", ServiceStartType::Disabled),
        ] {
            let ServiceArgs {
                command: ServiceCommand::Install(a),
            } = service_args(&[
                "install",
                "--name",
                "svc",
                "-c",
                "x.toml",
                "--start-type",
                raw,
            ])
            else {
                panic!("应解析为 service install");
            };
            assert_eq!(a.start_type, want, "--start-type {raw}");
        }
        let ServiceArgs {
            command: ServiceCommand::Install(a),
        } = service_args(&["install", "--name", "svc", "-c", "x.toml"])
        else {
            panic!("应解析为 service install");
        };
        assert_eq!(a.start_type, ServiceStartType::Auto);
        assert!(a.display_name.is_none());
        assert!(a.description.is_none());

        assert!(
            !service_argv_parses(&[
                "install",
                "--name",
                "svc",
                "-c",
                "x.toml",
                "--start-type",
                "bogus"
            ]),
            "--start-type 只接受 auto/demand/disabled"
        );
    }

    #[test]
    fn 各管理动作默认服务名与_name_覆盖() {
        for (action, want_name) in [
            ("uninstall", "frpx-server"),
            ("start", "frpx-server"),
            ("stop", "frpx-server"),
            ("pause", "frpx-server"),
            ("continue", "frpx-server"),
            ("status", "frpx-server"),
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
    fn run_解析名称与配置且保留顶层_config_回落() {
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
        assert_eq!(a.name, "frpx-server");
        assert!(a.config.is_none());
        let cfg = a.effective_config(None);
        assert_eq!(
            cfg.file_name().and_then(|n| n.to_str()),
            Some("server.toml")
        );
        assert!(cfg.is_absolute(), "默认配置路径应是当前目录下的绝对路径");

        // 顶层 -c 是 run 的兜底；子命令 -c 优先于顶层 -c。
        let cli = Cli::try_parse_from([
            "frpx-server",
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
            })) => assert_eq!(
                a.effective_config(cli.config.as_deref()),
                PathBuf::from("root.toml"),
                "顶层 -c 作为 run 的兜底"
            ),
            other => panic!("{other:?}"),
        }
        let cli = Cli::try_parse_from([
            "frpx-server",
            "-c",
            "root.toml",
            "service",
            "run",
            "-c",
            "sub.toml",
        ])
        .unwrap();
        match cli.command {
            Some(Command::Service(ServiceArgs {
                command: ServiceCommand::Run(a),
            })) => assert_eq!(
                a.effective_config(cli.config.as_deref()),
                PathBuf::from("sub.toml"),
                "子命令 -c 必须优先于顶层 -c"
            ),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn absolute_service_config_要求文件存在并返回绝对路径() {
        let dir =
            std::env::temp_dir().join(format!("frpx-server-service-config-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("server.toml");
        std::fs::write(&file, "bindPort = 7000\n").unwrap();
        let abs = absolute_service_config(&file).unwrap();
        assert!(abs.is_absolute());
        assert_eq!(
            abs.file_name().and_then(|n| n.to_str()),
            Some("server.toml")
        );

        let missing = dir.join("no-such.toml");
        let err = absolute_service_config(&missing).unwrap_err();
        assert!(
            format!("{err:#}").contains("配置文件不存在"),
            "应明确报告配置文件不存在：{err:#}"
        );
    }
}
