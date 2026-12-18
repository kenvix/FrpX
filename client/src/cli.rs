//! 客户端命令行接口（clap 定义）。
//!
//! 职责：声明 `nfrp-client` 的顶层参数与 `verify` / `reload` / `status` / `stop` 子命令，
//! 只做解析，不含任何业务逻辑。
//! 并发/所有权契约：纯数据，`main` 解析后按值持有；没有任务、通道、原子计数。
//! 不变量：字段名与 clap 注解（尤其 `-v/--frp-version` 只输出裸版本号）是面板 /
//! 启动器逐字符解析的对外契约，改动会直接改变 `frpc -v` 的输出。

use clap::Parser;

#[derive(Parser, Debug)]
#[command(
    name = "nfrp-client",
    disable_version_flag = true,
    about = "NFrp 客户端（兼容原版 frp）"
)]
pub(crate) struct Cli {
    /// 打印 NFRp 包版本（等价官方 `frpc -V` 的格式）
    #[arg(short = 'V')]
    pub(crate) pkg_version: bool,

    /// 子命令：`verify` / `status` / `reload` / `stop`，对应原版 frpc 的同名命令。
    ///
    /// **不写子命令时行为与以前完全一致**（读配置、跑隧道）—— 只是多了一层
    /// 可选的分支，老脚本、启动器拉的 `nfrp-client -c xxx.toml` 不受影响。
    #[command(subcommand)]
    pub(crate) command: Option<Command>,

    /// 打印上游 frp 兼容版本号（同官方 `frpc -v` / `frpc --version`）
    ///
    /// 只输出裸版本号（如 `0.71.0`），一个多余的字都不加 —— 因为面板和启动器
    /// 会逐字符解析它：NetTool 里的樱花、OpenFrp 都是跑 `frpc -v` 拿到版本号后
    /// 报给平台，平台据此决定下发 **legacy INI** 还是 **TOML** 配置。
    /// 这一项解析不出来时对方会当我们是远古版本，于是丢来一份 INI。
    ///
    /// 想看 NFrp 自己的版本请用 `--version`。
    #[arg(short = 'v', long = "version")]
    pub(crate) version: bool,

    /// 打印上游 frp 兼容版本号（NFrp 扩展的别名）
    #[arg(long = "frp-version")]
    pub(crate) frp_version: bool,

    /// 配置文件路径（默认 ./client.toml）
    #[arg(short, long, value_name = "PATH")]
    pub(crate) config: Option<std::path::PathBuf>,

    /// 打印一份示例配置到标准输出
    #[arg(long)]
    pub(crate) print_example: bool,

    /// 生成示例配置文件到指定路径
    #[arg(long, value_name = "PATH")]
    pub(crate) gen_config: Option<std::path::PathBuf>,

    /// 覆盖配置里的日志级别
    #[arg(long, value_name = "LEVEL")]
    pub(crate) log_level: Option<String>,

    /// 覆盖配置里的线协议（frp-v2 / nfrp）
    #[arg(long, value_name = "PROTOCOL")]
    pub(crate) protocol: Option<String>,

    /// 服务端地址（覆盖配置）
    #[arg(long, value_name = "ADDR")]
    pub(crate) server_addr: Option<String>,

    /// 服务端端口（覆盖配置）
    #[arg(short, long, value_name = "PORT")]
    pub(crate) server_port: Option<u16>,

    /// 认证 token（覆盖配置）
    #[arg(short, long, value_name = "TOKEN")]
    pub(crate) token: Option<String>,
    /// 官方不安全的可选特性（如 TokenSourceExec），可重复或逗号分隔
    ///
    /// `global = true`：与官方 frpc 的 persistent flag 一致，写在子命令
    /// （`verify`）前后都认 —— `frpc verify --allow-unsafe TokenSourceExec -c cfg`。
    #[arg(
        long,
        value_name = "FEATURES",
        global = true,
        value_delimiter = ',',
        action = clap::ArgAction::Append
    )]
    pub(crate) allow_unsafe: Vec<String>,
}

/// 子命令（对齐原版 frpc 的命令面）。
#[derive(clap::Subcommand, Debug)]
pub(crate) enum Command {
    /// 校验配置文件（等价原版 `frpc verify -c <配置>`）
    ///
    /// 解析配置并检查语义（代理类型是否支持、必填项是否齐全），**不建立任何连接**。
    /// 退出码 0 = 通过，非 0 = 有问题 —— 启动器/脚本可以据此判断。
    Verify(VerifyArgs),

    /// 查看运行中的客户端状态（走本地管理界面的 API，需配置里开了 [webServer]）
    Status(AdminArgs),

    /// 让运行中的客户端重载配置（等价原版 `frpc reload -c <配置>`）
    ///
    /// 和官方一样：读取配置里的 `[webServer]` 地址 / 凭据，向本地管理界面发
    /// `GET /api/reload`；只影响 proxies / visitors / `start`，全局参数保持启动值。
    Reload(ReloadArgs),

    /// 停止运行中的客户端（等价原版 `frpc stop`）
    Stop(AdminArgs),
}

/// `verify` 的参数。
#[derive(clap::Args, Debug)]
pub(crate) struct VerifyArgs {
    /// 要校验的配置文件（默认 ./client.toml）
    #[arg(short, long, value_name = "PATH")]
    pub(crate) config: Option<std::path::PathBuf>,
}

/// `status` / `stop` 共享的参数：都要从配置里找到管理界面地址。
#[derive(clap::Args, Debug)]
pub(crate) struct AdminArgs {
    /// 客户端配置文件（用于取 [webServer] 的地址，默认 ./client.toml）
    #[arg(short, long, value_name = "PATH")]
    pub(crate) config: Option<std::path::PathBuf>,
}

/// `reload` 的参数（对齐官方 `frpc reload` 的 `--api-timeout`）。
#[derive(clap::Args, Debug)]
pub(crate) struct ReloadArgs {
    /// 客户端配置文件（用于取 [webServer] 的地址，默认 ./client.toml）
    #[arg(short, long, value_name = "PATH")]
    pub(crate) config: Option<std::path::PathBuf>,

    /// 本地管理 API 调用超时（Go 风格时长：30s / 1m / 500ms；默认 30s）
    #[arg(long, value_name = "DURATION", default_value = "30s")]
    pub(crate) api_timeout: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Round 22 finding 2：官方 `--allow-unsafe` 是 root 的 persistent flag，
    /// 放在 `verify` 前后都必须能解析。
    #[test]
    fn verify_接受写在子命令前后的_allow_unsafe() {
        for argv in [
            vec![
                "nfrp-client",
                "verify",
                "--allow-unsafe",
                "TokenSourceExec",
                "-c",
                "client.toml",
            ],
            vec![
                "nfrp-client",
                "--allow-unsafe",
                "TokenSourceExec",
                "verify",
                "-c",
                "client.toml",
            ],
            vec![
                "nfrp-client",
                "verify",
                "-c",
                "client.toml",
                "--allow-unsafe",
                "TokenSourceExec",
            ],
        ] {
            let cli = Cli::try_parse_from(argv.iter().copied())
                .unwrap_or_else(|e| panic!("{argv:?}: {e}"));
            assert_eq!(cli.allow_unsafe, vec!["TokenSourceExec".to_string()]);
            match cli.command {
                Some(Command::Verify(a)) => {
                    assert_eq!(
                        a.config.as_deref(),
                        Some(std::path::Path::new("client.toml"))
                    );
                }
                other => panic!("应解析为 verify 子命令：{other:?}"),
            }
        }
    }

    /// 官方 `StringSliceVarP` 支持逗号列表与重复出现，两种写法都要接受。
    #[test]
    fn allow_unsafe_支持逗号列表和重复出现() {
        let cli = Cli::try_parse_from([
            "nfrp-client",
            "verify",
            "--allow-unsafe",
            "OtherFeature,TokenSourceExec",
            "--allow-unsafe",
            "ThirdFeature",
            "-c",
            "client.toml",
        ])
        .expect("逗号列表 + 重复 flag 应可解析");
        assert_eq!(
            cli.allow_unsafe,
            vec![
                "OtherFeature".to_string(),
                "TokenSourceExec".to_string(),
                "ThirdFeature".to_string()
            ]
        );
    }

    /// 不带子命令的启动路径仍能解析同一个 flag（不能因为 global 而丢掉）。
    #[test]
    fn 启动路径仍接受_allow_unsafe() {
        let cli = Cli::try_parse_from([
            "nfrp-client",
            "--allow-unsafe",
            "TokenSourceExec",
            "-c",
            "client.toml",
        ])
        .expect("启动路径的 --allow-unsafe 应可解析");
        assert_eq!(cli.allow_unsafe, vec!["TokenSourceExec".to_string()]);
        assert!(cli.command.is_none());
    }

    /// 官方 `frpc reload -c cfg --api-timeout 5s` 的命令面。
    #[test]
    fn reload_子命令解析配置与_api_timeout() {
        let cli = Cli::try_parse_from([
            "nfrp-client",
            "reload",
            "-c",
            "client.toml",
            "--api-timeout",
            "5s",
        ])
        .expect("reload 子命令应可解析");
        match cli.command {
            Some(Command::Reload(a)) => {
                assert_eq!(
                    a.config.as_deref(),
                    Some(std::path::Path::new("client.toml"))
                );
                assert_eq!(a.api_timeout, "5s");
            }
            other => panic!("应解析为 reload 子命令：{other:?}"),
        }
    }

    /// 官方 `-c` 是 persistent flag：写在子命令前后都认（reload 会把顶层
    /// `-c` 作为兜底传给 `cmd_reload`）。
    #[test]
    fn reload_接受写在子命令前后的_config() {
        for argv in [
            vec!["nfrp-client", "reload", "-c", "client.toml"],
            vec!["nfrp-client", "-c", "client.toml", "reload"],
        ] {
            let cli = Cli::try_parse_from(argv.iter().copied())
                .unwrap_or_else(|e| panic!("{argv:?}: {e}"));
            assert!(
                matches!(cli.command, Some(Command::Reload(_))),
                "{argv:?} 应解析为 reload"
            );
            let cfg = match &cli.command {
                Some(Command::Reload(a)) => a.config.clone().or_else(|| cli.config.clone()),
                _ => None,
            };
            assert_eq!(cfg.as_deref(), Some(std::path::Path::new("client.toml")));
        }
    }

    #[test]
    fn reload_api_timeout_默认三十秒() {
        let cli = Cli::try_parse_from(["nfrp-client", "reload"]).expect("reload 应可解析");
        match cli.command {
            Some(Command::Reload(a)) => assert_eq!(a.api_timeout, "30s"),
            other => panic!("应解析为 reload 子命令：{other:?}"),
        }
    }
}
