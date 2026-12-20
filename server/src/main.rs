//! `frpx-server` 的命令行入口。
//!
//! 这里只负责：**解析参数 -> 读配置 -> 组装 Registry -> 交棒给 [`serve`]**。
//! 全部业务逻辑都在库里，方便测试也方便复用。

use std::sync::Arc;

use anyhow::{Context, Result};
use clap::{Args, CommandFactory, Parser, Subcommand};
use frpx_common::{
    config::{default_config_path, ServerConfig},
    util,
};
use frpx_server::{limits_from, Registry};

// Windows 服务控制管理器（SCM）CLI：仅 Windows 编译；非 Windows 上连
// `service` 子命令都不存在（见下方 `Command::Service` 的 cfg）。
#[cfg(windows)]
mod service_cli;

#[derive(Parser, Debug, Clone)]
#[command(
    name = "frpx-server",
    disable_version_flag = true,
    about = "FrpX 服务端（兼容原版 frp）"
)]
struct Cli {
    /// 打印 FrpX 包版本（等价官方 `frps -V` 的格式）
    #[arg(short = 'V')]
    pkg_version: bool,

    /// 打印**上游 frp 兼容版本号**（等价于原版 frps 的 `frps -v`）
    ///
    /// 只输出裸版本号（如 `0.71.0`），方便脚本解析。
    /// 想看 FrpX 自己的版本请用 `--version`。
    #[arg(short = 'v', long = "version")]
    version: bool,

    /// 打印上游 frp 兼容版本号（FrpX 扩展的别名）
    #[arg(long = "frp-version")]
    frp_version: bool,

    /// 配置文件路径（默认 ./server.toml）
    #[arg(short, long, value_name = "PATH", value_parser = parse_config_path_allow_empty)]
    config: Option<std::path::PathBuf>,

    /// 严格配置解析模式：未知字段报错（官方 `--strict_config`，默认 true）
    ///
    /// `--strict-config=false` / `--strict_config=false` 时按官方语义忽略
    /// 未知字段。
    #[arg(
        long = "strict-config",
        alias = "strict_config",
        value_name = "BOOL",
        default_value_t = true,
        num_args = 0..=1,
        default_missing_value = "true",
        action = clap::ArgAction::Set,
        global = true
    )]
    strict_config: bool,

    /// 打印一份示例配置到标准输出
    #[arg(long)]
    print_example: bool,

    /// 生成示例配置文件到指定路径
    #[arg(long, value_name = "PATH")]
    gen_config: Option<std::path::PathBuf>,

    /// 覆盖配置里的日志级别（官方 `--log_level`）
    #[arg(
        long = "log-level",
        alias = "log_level",
        value_name = "LEVEL",
        global = true
    )]
    log_level: Option<String>,

    /// 覆盖配置里的线协议（frp-v2 / frpx；FrpX 扩展）
    #[arg(long, value_name = "PROTOCOL", global = true)]
    protocol: Option<String>,

    /// 控制/工作复用端口（官方 `-p/--bind_port`；FrpX 旧拼写 `--port` 保留为别名）
    #[arg(
        short = 'p',
        long = "bind-port",
        alias = "bind_port",
        alias = "port",
        value_name = "PORT",
        allow_negative_numbers = true,
        global = true
    )]
    bind_port: Option<i64>,

    /// 认证 token（官方 `-t/--token`）
    #[arg(short = 't', long, value_name = "TOKEN", global = true)]
    token: Option<String>,

    /// 官方不安全的可选特性（如 TokenSourceExec），可重复或逗号分隔
    #[arg(
        long = "allow-unsafe",
        alias = "allow_unsafe",
        value_name = "FEATURES",
        global = true,
        value_delimiter = ',',
        action = clap::ArgAction::Append
    )]
    allow_unsafe: Vec<String>,

    // ---- 官方 frps flags（v0.72.1 `RegisterServerConfigFlags`）----
    /// 监听地址（官方 `--bind_addr`，默认 0.0.0.0）
    #[arg(
        long = "bind-addr",
        alias = "bind_addr",
        value_name = "ADDR",
        global = true
    )]
    bind_addr: Option<String>,

    /// KCP 监听 UDP 端口（官方 `--kcp_bind_port`）
    #[arg(
        long = "kcp-bind-port",
        alias = "kcp_bind_port",
        value_name = "PORT",
        allow_negative_numbers = true,
        global = true
    )]
    kcp_bind_port: Option<i64>,

    /// QUIC 监听 UDP 端口（官方 `--quic_bind_port`）
    #[arg(
        long = "quic-bind-port",
        alias = "quic_bind_port",
        value_name = "PORT",
        allow_negative_numbers = true,
        global = true
    )]
    quic_bind_port: Option<i64>,

    /// 代理/虚拟主机监听地址（官方 `--proxy_bind_addr`，默认 0.0.0.0）
    #[arg(
        long = "proxy-bind-addr",
        alias = "proxy_bind_addr",
        value_name = "ADDR",
        global = true
    )]
    proxy_bind_addr: Option<String>,

    /// HTTP 虚拟主机端口（官方 `--vhost_http_port`）
    #[arg(
        long = "vhost-http-port",
        alias = "vhost_http_port",
        value_name = "PORT",
        allow_negative_numbers = true,
        global = true
    )]
    vhost_http_port: Option<i64>,

    /// HTTPS 虚拟主机端口（官方 `--vhost_https_port`）
    #[arg(
        long = "vhost-https-port",
        alias = "vhost_https_port",
        value_name = "PORT",
        allow_negative_numbers = true,
        global = true
    )]
    vhost_https_port: Option<i64>,

    /// vhost HTTP 响应头超时秒数（官方 `--vhost_http_timeout`，默认 60）
    #[arg(
        long = "vhost-http-timeout",
        alias = "vhost_http_timeout",
        value_name = "SECS",
        allow_negative_numbers = true,
        global = true
    )]
    vhost_http_timeout: Option<i64>,

    /// 面板监听地址（官方 `--dashboard_addr`，默认 0.0.0.0）
    #[arg(
        long = "dashboard-addr",
        alias = "dashboard_addr",
        value_name = "ADDR",
        global = true
    )]
    dashboard_addr: Option<String>,

    /// 面板端口（官方 `--dashboard_port`，0/不写 = 不启用）
    #[arg(
        long = "dashboard-port",
        alias = "dashboard_port",
        value_name = "PORT",
        allow_negative_numbers = true,
        global = true
    )]
    dashboard_port: Option<i64>,

    /// 面板用户名（官方 `--dashboard_user`，默认 admin）
    #[arg(
        long = "dashboard-user",
        alias = "dashboard_user",
        value_name = "USER",
        global = true
    )]
    dashboard_user: Option<String>,

    /// 面板密码（官方 `--dashboard_pwd`，默认 admin）
    #[arg(
        long = "dashboard-pwd",
        alias = "dashboard_pwd",
        value_name = "PASSWORD",
        global = true
    )]
    dashboard_pwd: Option<String>,

    /// 开启 Prometheus 指标（官方 `--enable_prometheus`）
    #[arg(long = "enable-prometheus", alias = "enable_prometheus", value_name = "BOOL", num_args = 0..=1, default_missing_value = "true", global = true)]
    enable_prometheus: Option<bool>,

    /// 日志文件路径（官方 `--log_file`，默认 console）
    #[arg(
        long = "log-file",
        alias = "log_file",
        value_name = "PATH",
        global = true
    )]
    log_file: Option<String>,

    /// 日志保留天数（官方 `--log_max_days`，默认 3）
    #[arg(
        long = "log-max-days",
        alias = "log_max_days",
        value_name = "DAYS",
        allow_negative_numbers = true,
        global = true
    )]
    log_max_days: Option<i64>,

    /// 禁用控制台 ANSI 颜色（官方 `--disable_log_color`）
    #[arg(long = "disable-log-color", alias = "disable_log_color", value_name = "BOOL", num_args = 0..=1, default_missing_value = "true", global = true)]
    disable_log_color: Option<bool>,

    /// 泛域名后缀（官方 `--subdomain_host`）
    #[arg(
        long = "subdomain-host",
        alias = "subdomain_host",
        value_name = "HOST",
        global = true
    )]
    subdomain_host: Option<String>,

    /// 允许客户端申请的端口范围（官方 `--allow_ports`，如 `20000-30000`）
    #[arg(
        long = "allow-ports",
        alias = "allow_ports",
        value_name = "RANGES",
        global = true
    )]
    allow_ports: Option<String>,

    /// 单个客户端最多端口数（官方 `--max_ports_per_client`）
    #[arg(
        long = "max-ports-per-client",
        alias = "max_ports_per_client",
        value_name = "N",
        allow_negative_numbers = true,
        global = true
    )]
    max_ports_per_client: Option<i64>,

    /// 强制客户端使用 TLS（官方 `--tls_only`，对应 transport.tls.force）
    #[arg(long = "tls-only", alias = "tls_only", value_name = "BOOL", num_args = 0..=1, default_missing_value = "true", global = true)]
    tls_only: Option<bool>,

    /// 面板 TLS 证书（官方 `--dashboard_tls_cert_file`）
    #[arg(
        long = "dashboard-tls-cert-file",
        alias = "dashboard_tls_cert_file",
        value_name = "PATH",
        global = true
    )]
    dashboard_tls_cert_file: Option<String>,

    /// 面板 TLS 私钥（官方 `--dashboard_tls_key_file`）
    #[arg(
        long = "dashboard-tls-key-file",
        alias = "dashboard_tls_key_file",
        value_name = "PATH",
        global = true
    )]
    dashboard_tls_key_file: Option<String>,

    /// 开启面板 TLS（官方 `--dashboard_tls_mode`；需同时给证书/私钥）
    #[arg(long = "dashboard-tls-mode", alias = "dashboard_tls_mode", value_name = "BOOL", num_args = 0..=1, default_missing_value = "true", global = true)]
    dashboard_tls_mode: Option<bool>,

    /// 只检查配置文件是否合法，不真正启动（用于 systemd reload 前的预检 / CI）
    #[arg(long)]
    check: bool,

    /// 子命令（与官方 `frps` 对齐：`verify`、`completion`）
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand, Debug, Clone)]
enum Command {
    /// 校验配置文件（等价官方 `frps verify -c <配置>` 与 FrpX `--check`）
    Verify(VerifyArgs),

    /// 生成 shell 自动补全脚本（官方 `frps completion bash|zsh|fish|powershell`）
    Completion(CompletionArgs),

    /// 管理 Windows 服务：安装 / 卸载 / 启动 / 停止 / 暂停 / 继续 / 查询 / 服务态运行
    ///
    /// 仅 Windows 构建提供。安装 / 启停 / 卸载需要管理员权限（本命令不会主动
    /// 弹 UAC，请从管理员终端运行）；服务默认以 NETWORK SERVICE 身份运行。
    #[cfg(windows)]
    Service(service_cli::ServiceArgs),
}

#[derive(Args, Debug, Clone)]
struct CompletionArgs {
    /// 目标 shell：bash / zsh / fish / powershell
    #[arg(value_enum, value_name = "SHELL")]
    shell: clap_complete::Shell,

    /// 关闭补全描述（与官方同名 flag；zsh/fish 等描述型输出会移除描述）
    #[arg(long = "no-descriptions")]
    no_descriptions: bool,
}

#[derive(Args, Debug, Clone)]
struct VerifyArgs {
    /// 要校验的配置文件（默认 ./server.toml）
    #[arg(short, long, value_name = "PATH", value_parser = parse_config_path_allow_empty)]
    config: Option<std::path::PathBuf>,
}

/// `-c ""`：官方 cobra 把空串当"未指定配置"（`cfgFile == ""`）——`frps -c ""`
/// 走 flags-only 模式、`frps verify -c ""` 打印 not specified 并 rc0。clap 的
/// `PathBuf` 值解析器默认拒绝空串，这里允许（语义在 `main` 里按官方处理）。
fn parse_config_path_allow_empty(s: &str) -> std::result::Result<std::path::PathBuf, String> {
    Ok(std::path::PathBuf::from(s))
}

/// `completion --no-descriptions`：清空所有命令/参数描述，供描述型
/// clap_complete 生成器（zsh/fish 等）输出无描述脚本。
fn strip_completion_descriptions(cmd: clap::Command) -> clap::Command {
    let subcommands: Vec<String> = cmd
        .get_subcommands()
        .map(|c| c.get_name().to_string())
        .collect();
    let mut cmd = cmd
        .about(None::<&str>)
        .long_about(None::<&str>)
        .mut_args(|arg| arg.help(None::<&str>).long_help(None::<&str>));
    for name in subcommands {
        cmd = cmd.mut_subcommand(name, strip_completion_descriptions);
    }
    cmd
}

#[tokio::main]
async fn main() -> Result<()> {
    // 官方 frps 用 cobra：`--help` / `--version` 走正常路径（rc 0），
    // 其余用法错误（未知 flag / 未知子命令 / 非法取值）一律 `os.Exit(1)`。
    // clap 默认把用法错误记为 rc 2 —— 这里改回官方的 1；帮助 / 版本仍是 0。
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(err) => {
            let _ = err.print();
            std::process::exit(if err.exit_code() == 0 { 0 } else { 1 });
        }
    };

    if cli.pkg_version {
        println!("frpx-server {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    // 与原版 frps 一致：`-v` 只打印版本号就退出（脚本/面板会解析它）。
    // 版本 flag 优先于子命令（保留 `-v verify` / `-v completion` 的既有行为）。
    if cli.version || cli.frp_version {
        println!("{}", frpx_common::frp::FRP_WIRE_VERSION);
        return Ok(());
    }

    // Windows 服务管理在读取 / 校验配置**之前**分派：`install` 只记录配置
    // 路径；`start`/`stop`/`pause` 等不依赖本地配置；`service run` 的配置
    // 解析与工作目录切换在 `service_cli` 内完成，随后回调 `run_normal`。
    #[cfg(windows)]
    if let Some(Command::Service(cmd)) = cli.command.clone() {
        return service_cli::dispatch(cli, cmd).await;
    }

    run_normal(cli).await
}

/// 前台服务端主流程：`verify` / `completion` / 版本信息 / 配置加载 / `serve`。
///
/// 与 `service run` 共用同一份实现 —— 服务模式下只是多了一层 SCM 生命周期
/// 管理，配置解析、校验、监听与优雅关闭的行为保持一致。
async fn run_normal(mut cli: Cli) -> Result<()> {
    // 官方 `frps` 用 `verify` 子命令做配置预检；FrpX 历史上用 `--check`。
    // 两者落到同一条只校验、不启动的路径上，避免再长出一套漂移的校验逻辑。
    if let Some(Command::Verify(args)) = &cli.command {
        cli.check = true;
        if let Some(path) = &args.config {
            cli.config = Some(path.clone());
        }
    }

    if let Some(Command::Completion(a)) = &cli.command {
        use std::io::Write as _;
        let mut cmd = Cli::command();
        if a.no_descriptions {
            cmd = strip_completion_descriptions(cmd);
        }
        let mut out = Vec::new();
        clap_complete::generate(a.shell, &mut cmd, "frpx-server", &mut out);
        if a.no_descriptions && matches!(a.shell, clap_complete::Shell::Bash) {
            out.extend_from_slice(
                b"\n# frpx-server bash completion: descriptions disabled (--no-descriptions)\n",
            );
        }
        std::io::stdout().write_all(&out)?;
        return Ok(());
    }

    if cli.print_example {
        println!("{}", ServerConfig::example_toml());
        return Ok(());
    }
    if let Some(path) = &cli.gen_config {
        ServerConfig::write_example(path)?;
        println!("已生成示例配置：{}", path.display());
        return Ok(());
    }

    // 官方 `frps verify` 不传 `-c` 时（`cmd/frps/verify.go`）：
    // `cfgFile == ""` → 打印一句 "not specified" 返回 nil（rc 0），**不读**
    // 默认 `./server.toml`、也不校验 CLI flags。FrpX 的 `--check` 是扩展，
    // 仍保留"默认 ./server.toml"的旧行为（见下方 path 选择）。
    if matches!(cli.command, Some(Command::Verify(_)))
        && cli.config.as_ref().is_none_or(|p| p.as_os_str().is_empty())
    {
        println!("frps: the configuration file is not specified");
        return Ok(());
    }

    let verify_only = matches!(cli.command, Some(Command::Verify(_)));
    // 官方 cobra：`-c ""` 等于 `cfgFile == ""`。`frps -c ""` 走 flags-only
    // 模式（不读默认 `server.toml`）；`verify` 已在上面提前打印 not specified。
    let config_arg_empty = cli
        .config
        .as_ref()
        .is_some_and(|p| p.as_os_str().is_empty());
    let explicit_config = cli.config.is_some() && !config_arg_empty;
    let path = cli
        .config
        .clone()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| default_config_path("server.toml"));
    let (path, mut cfg) = if config_arg_empty {
        (None, ServerConfig::default())
    } else if path.exists() {
        // 官方 `--strict-config`（默认 true）；false 时未知字段按官方语义忽略。
        let cfg = frpx_common::config::load_server_config(&path, cli.strict_config)
            .with_context(|| format!("读取配置 {} 失败", path.display()))?;
        (Some(path), cfg)
    } else if !explicit_config && !verify_only {
        // 官方 frps 不传 `-c` 时完全由 flags 配置（v0.72.1 `RegisterServerConfigFlags`）；
        // FrpX 传统上默认读 ./server.toml。保留"默认文件存在则优先读文件"的
        // 既有行为，文件不存在时回落到官方 flags 模式（默认 + 显式 flags）。
        (None, ServerConfig::default())
    } else {
        anyhow::bail!(
            "配置文件不存在：{}\n可先执行：{} --gen-config {}",
            path.display(),
            std::env::args()
                .next()
                .unwrap_or_else(|| "frpx-server".into()),
            path.display()
        );
    };
    let flags_only = path.is_none();
    // 所有官方 frps flags 在这里落到 ServerConfig 上；已有 FrpX 覆盖项
    // （--protocol/--port/--token/--log-level）同样保留。flags-only 模式用
    // 官方 flag 默认值补齐；读文件时只覆盖显式给出的 flag。
    //
    // 官方 `frps verify` 只加载 `-c` 指向的文件（`cmd/frps/verify.go`），
    // 绑定到 flag 的 `serverCfg` 根本没被用到：`verify -c cfg -p -1` 官方
    // 也是 rc0。这里对齐该行为；FrpX 的 `--check` 是扩展，保留“先套 flag
    // 再校验”的既有语义。
    if !verify_only {
        apply_server_cli_flags(&mut cfg, &cli, flags_only)?;
    }

    // `auth.tokenSource` —— 服务端的**期望 token** 也能来自外部源。
    //
    // 位置说明：必须放在 `check_token_strength` **之前** —— 那个检查看的是
    //   实际生效的 token，先检查后解析等于在检查空字符串（会误报"token 太弱"）。
    //   但此时 tracing 还没初始化，所以这里**只做解析，失败就 `?` 返回**
    //   （启动错误用户一定看得到），"令牌来自文件/命令"这类提示放到
    //   日志初始化之后再打。
    //
    // 官方 `validateAuthTokenSource` 要求 `auth.token` 与 `auth.tokenSource`
    // 互斥（`parse_server_toml` 已按官方报错）。此处保留兜底：若仍同时存在，
    // 以 tokenSource 为准。CLI `-t` 是用户即时意图，优先级最高。
    let mut token_source_conflict = false;
    let token_source_kind: Option<String> = match &cfg.auth.token_source {
        Some(src) if cli.token.is_none() => {
            src.validate()
                .with_context(|| "auth.tokenSource 配置有误")?;
            if src.kind == "exec"
                && !cli.allow_unsafe.iter().any(|v| {
                    v.split(',')
                        .any(|f| f.trim().eq_ignore_ascii_case("TokenSourceExec"))
                })
            {
                anyhow::bail!(
                    "auth.tokenSource 使用 exec 需要显式 --allow-unsafe TokenSourceExec（官方默认拒绝执行外部命令）"
                );
            }
            if cli.check {
                // Round 23：与官方 `frps verify` 对齐 —— `--check` 只校验
                // tokenSource 的形状与 `TokenSourceExec` 安全门，**不读取
                // 文件、不执行命令**。此前 `--check` 会 `resolve()`，于是
                // "文件只在服务启动时才挂载"的部署会得到一个假的预检失败
                // （官方 rc0 / FrpX rc1）。真正启动（`cli.check == false`）
                // 才解析并写进 `auth.token`。
                Some(src.kind.clone())
            } else {
                let resolved = src
                    .resolve()
                    .with_context(|| "从 auth.tokenSource 读取令牌失败")?;
                let previous = cfg.effective_auth().token;
                if !previous.is_empty() && previous != resolved {
                    token_source_conflict = true;
                }
                cfg.auth.token = resolved;
                // 顶层 token 同步清空：避免 `effective_auth()` 的回落逻辑
                // 在热重载等路径上读到两份不一致的值
                cfg.token.clear();
                Some(src.kind.clone())
            }
        }
        Some(_) => None, // 命令行 -t 优先
        None => None,
    };
    let level = cli
        .log_level
        .clone()
        .unwrap_or_else(|| cfg.log_level.clone());
    // 开了热重载就用可替换的日志过滤器，这样改 log_level 不用重启
    let log_handle = if cfg.hot_reload {
        util::init_tracing_reloadable(&level, &cfg.log_to, cfg.max_days, cfg.disable_print_color)
    } else {
        util::init_tracing(&level, &cfg.log_to, cfg.max_days, cfg.disable_print_color);
        None
    };

    // 弱/占位 token 的强告警。
    //
    // **必须在 tracing 初始化之后**：这些告警只有 `tracing::warn!`，初始化前
    // 没有任何订阅者，事件会被静默丢弃。判据也必须读 `effective_auth().token`
    // （`[auth] token`、tokenSource 解析后的值都落在那里；顶层 `token` 只是
    // 回落项），否则官方 `[auth] token` 写法和 tokenSource 部署都不会被检查。
    //
    // 背景：v1 控制通道的登录凭证是
    // `md5(token + timestamp)`，而且服务端**对 timestamp 不做新鲜性校验**
    // （只用报文自报的 ts 重算比对）。攻击者抓到**一条** Login 报文后，
    // 枚举一个候选 token 只需要 **1 次 MD5** —— 也就是说 token 的实际强度
    // 取决于它自己够不够随机，PBKDF2 那 64 次迭代帮不上忙（那个参数是
    // 官方 golib 硬编码的，改了就跟官方断互通，**不能改**）。
    //
    // 所以这里只能在**启动期**把风险摆出来。不拒绝启动：用户的既有部署
    // 可能正用着某个短 token，直接拒绝会比漏洞本身更难处理。
    check_token_strength(&cfg);

    // 令牌来源的提示（放在日志初始化之后，见上面 tokenSource 解析处的说明）
    if let Some(kind) = &token_source_kind {
        match kind.as_str() {
            "file" => {
                let p = cfg
                    .auth
                    .token_source
                    .as_ref()
                    .and_then(|s| s.file.as_ref())
                    .map(|f| f.path.as_str())
                    .unwrap_or_default();
                tracing::info!("服务端期望令牌来自文件 [{p}]");
            }
            "exec" => {
                let c = cfg
                    .auth
                    .token_source
                    .as_ref()
                    .and_then(|s| s.exec.as_ref())
                    .map(|e| e.command.as_str())
                    .unwrap_or_default();
                tracing::info!("服务端期望令牌来自外部命令 [{c}]（以本进程身份执行）");
            }
            _ => {}
        }
        if token_source_conflict {
            tracing::warn!(
                "auth.token 与 auth.tokenSource 同时配置且值不同（配置校验已要求二者互斥；此处兜底），以 tokenSource 为准"
            );
        }
    }

    // 官方 frp 支持、但 frpx **未实现**的字段：官方 frps 默认 strict 解析，
    // 未知字段直接报错；FrpX 的 serde 不拒绝未知字段，于是它们被**静默吞掉**。
    // 其中既有"限流/鉴权"语义的（静默忽略会让管理员以为已经限制住了，
    // 实际全部放开），也有纯功能项 —— 必须在日志里明说。
    // 注意放在 init_tracing 之后，否则日志根本没被订阅。
    if !cfg.unsupported_fields.is_empty() {
        tracing::warn!(
            "配置里有 {} 项字段是官方 frps 支持、但 FrpX 未实现的，已按默认值忽略：{}",
            cfg.unsupported_fields.len(),
            cfg.unsupported_fields.join(", ")
        );
    }
    // **明文控制通道也要告警**。
    //
    // 原先"空 token""面板无密码"都有强告警，唯独 `transport.tls.force = false`
    // （= 控制通道可明文）**完全静默** —— 三处安全项、两处有告警。
    //
    // 为什么值得说：控制通道明文意味着 token / 面板凭据 / 全部代理元数据
    // 在链路上可被嗅探；而 `login` 报文里的 `privilege_key` 也可以被
    // **原样重放**（M3 只把重放窗口压到 5 分钟，没消除重放本身）。
    //
    // 与官方 frp 一致：官方也默认不强制 TLS（`transport.tls.force` 默认 false），
    //   所以**只告警、不拒绝启动** —— 拒绝会破坏"官方客户端零配置直连"
    //   这个核心承诺（官方 frpc 默认 `tls.enable = false` 时走明文）。
    if !cfg.effective_tls_force() {
        tracing::warn!(
            "未强制 TLS（transport.tls.force = false）—— 控制通道可能以明文建立，\
             token 与登录凭据在链路上可被嗅探。\
             跨公网部署请设 transport.tls.force = true（官方 frpc 默认走明文，\
             置 true 前请确认客户端也开了 tls.enable）"
        );
    }

    // 端口白名单是安全项：配了就明确说一句"生效范围"，免得用户不确定到底拦没拦住。
    if !cfg.allow_ports.is_empty() {
        tracing::info!(
            "allowPorts 已生效：客户端只能申请这些远端端口 {}",
            frpx_common::config::format_port_ranges(&cfg.allow_ports)
        );
    } else {
        // **空白名单必须告警**。
        //
        // 原先只有 `if`、**没有 `else`** —— 于是 `allowPorts` 留空（= 全放行）
        // 这件事在启动日志里**完全静默**。
        //
        // 为什么值得告警：管理员写了 `allowPorts` 却因为拼错键名 / 放错段
        // 而没生效时，日志同样是静默的 ⇒ 他以为限制了、实际全放行。
        // 而同样是安全项的"空 token""面板无密码"都有强告警，
        // 唯独这一项没有（`serve.rs` 里有对应的强告警，启动路径漏了）。
        //
        // 只是 warn 不是拒绝：默认配置就是全放行，
        //   拒绝启动会让出厂配置起不来（与空 token 那条同一个考量）。
        tracing::warn!(
            "未配置 allowPorts —— 客户端可以申请任意远端端口（除系统保留端口）。\
             若要限制，请配置 allowPorts = [\"20000-30000\"] 之类的范围"
        );
    }

    // RBAC 的经典陷阱：配了 [[roles]] 却忘了 denyUnknown。
    //
    // 此时**没匹配到任何角色**的用户会拿到 `unrestricted`（全权）——
    // 因为 `role_for` 里那条分支是为了"老配置不启用 RBAC 时行为不变"而留的。
    // 但一旦你写了角色表，本意显然是"只有名单里的人能用"，于是拼错用户名、
    // 或者某个新同事还没加进名单，都能拿到**比任何角色都大的权限**。
    //
    // 这个默认值不能直接改（会破坏"配了角色表但想放行其余人"的合法用法），
    // 但可以明确告警，把"你以为的限制"和"实际的行为"对齐。
    if !cfg.roles.is_empty() && !cfg.deny_unknown && cfg.default_role.is_empty() {
        tracing::warn!(
            "配置了 {} 个 [[roles]] 角色，但既没写 denyUnknown 也没写 defaultRole —— \
             没匹配到任何角色的用户会拿到不受限的全权角色（可以注册任意类型代理、\
             占任意端口）。如果本意是「只有名单里的人能用」，请加 denyUnknown = true；\
             如果想给其他人一个受限角色，请加 defaultRole = \"<角色名>\"。",
            cfg.roles.len()
        );
    }
    if cfg.max_ports_per_client > 0 {
        tracing::info!(
            "maxPortsPerClient 已生效：单客户端最多占用 {} 个端口",
            cfg.max_ports_per_client
        );
    }

    // **配了 [[roles]] 但用共享 token
    //   ⇒ 整套分权可以被伪造**。
    //
    // 判据与完整说明见 [`rbac_identity_is_unverifiable`]。
    if rbac_identity_is_unverifiable(&cfg) {
        tracing::warn!(
            "配置了 {} 个 [[roles]] 角色，但认证方式是共享 token —— \
             user 是客户端自报字段、服务端无法验证，所以任何持有 token 的人 \
             都可以把自己报成别人的 user，从而拿到那个人的全部角色\
             （端口范围 / 代理类型 / 代理数 / allowManage / allow_users 白名单）。\
             也就是说：这里的角色划分不是租户隔离，只是一层防误操作。\
             需要真正的隔离请改用 [auth] method = \"oidc\"（身份来自验签过的 sub），\
             或给每个租户发独立 token 并分实例部署。",
            cfg.roles.len()
        );
    }

    frpx_server::serve::ensure_protocol(&cfg)?;

    // 插件地址/路径的合法性在启动前就检查，`--check` 也要能发现。
    let plugin_manager = std::sync::Arc::new(frpx_common::plugin::PluginManager::from_config(
        &cfg.http_plugins,
    )?);
    if !plugin_manager.is_empty() {
        tracing::info!(
            "HTTP 插件已装载：{} 个插件，{} 个 op 订阅",
            cfg.http_plugins.len(),
            cfg.http_plugins.iter().map(|p| p.ops.len()).sum::<usize>()
        );
    }

    if cli.check {
        // **预检必须与启动同口径**。
        //
        // 原先这里只调 `validate(&cfg)` 就返回，而真正启动还会构造
        // `SecurityContext`（ACL / RBAC / 认证 / 审计一整块校验）。
        // ⇒ 实测 `--check` 放过了 5/7 条"启动时必然失败"的配置
        //   （`deny = ["10.0.0.1/33"]`、`portRange = "abc"`、
        //     `portRange = "30000-20000"` …）。
        //
        // `--check` 的用途是「systemd reload 前预检 / CI」，放过这些
        // 等于给了一个**假绿灯** —— 而它恰好在安全相关配置上最容易被信。
        validate(&cfg)?;
        frpx_server::serve::preflight(&cfg)?;
        match &path {
            Some(path) => println!("配置 {} 合法", path.display()),
            None => println!("命令行参数配置合法（未使用配置文件）"),
        }
        return Ok(());
    }
    validate(&cfg)?;

    let cfg = Arc::new(cfg);
    let registry = Arc::new(Registry::new(limits_from(&cfg)));
    registry.set_plugins(plugin_manager);
    let extras = frpx_server::ServeExtras {
        config_path: path.clone(),
        log_handle,
        strict_config: cli.strict_config,
        cli_overrides: Some(reload_cli_overrides(&cli)),
    };
    frpx_server::serve_with(cfg, registry, extras).await
}

/// **配了 `[[roles]]` 但身份不可验证** —— 即"角色划分看起来是租户隔离、
/// 实际只是防误操作"。
///
///
/// # 为什么这是个真问题（而不是"已知设计"）
///
/// 角色解析的输入是登录报文里的 `Login.user`，由客户端**自报**、
/// 服务端不验任何东西 ⇒ 任何**持有 token** 的人把 `user` 写成 `"bob"`，
/// 就拿到 bob 的全部角色：`portRange`、`allowProxyTypes`、`maxProxies`、
/// `allowManage`，以及 `allow_users` 白名单里的身份。
///
/// 实测（`tmp/audit6-d/d05_identity.py`）：
/// * 冒充者(user=bob) 登录成功并**拿到 bob 的端口段**（占 alice 段被正确拒绝）
/// * 能注册进 `bob.*` 命名空间，并以 bob 身份穿过 `allow_users=["bob"]` 白名单
/// * 面板上同时出现两个 `user=bob`，管理员**无法区分**
///
/// 审计任务书里提示"默认无 RBAC 时 `user` 只是自报标签是已知设计" ——
/// **这一条不是那个**：管理员写了 `[[roles]]`，已经**明确表达**了
/// "alice 只能占 A 段 / bob 只能占 B 段"的意图，而 `user` 不可验证
/// 让这个意图**完全无法落地**。frp 的 token 是**服务端级共享凭据**，
/// 而 `[[roles]]` 存在的理由**恰恰就是在共享 token 之上用 user 再分权**。
///
/// ⇒ **假安全比不配更危险**：配了角色表会让人以为已经隔离了。
///
/// # 判据
///
/// * 有角色表（`roles` 非空），**且**
/// * 认证方式是 token 且 token 非空（共享凭据）
///
/// 配 OIDC 时身份来自**验签过的** `sub`（见 `remember_subject`），
/// `user` 不再是唯一判据，所以不告警；token 为空时压根没认证，
/// 另有更严重的告警。
///
/// # 为什么不在这个版本里直接改成"按 token 指纹匹配角色"
///
/// 那会**改变 `[[roles]]` 的语义**：既有配置里 `users = ["alice"]` 是按
/// 用户名匹配的，改成按凭据指纹匹配会让所有既有部署**静默失效**
/// （所有人都匹配不上角色）。正确做法是新增一种角色匹配方式并让
/// 两者共存、文档说明迁移路径 —— 那是独立的架构改动，不该塞进一个
/// 安全修复版本里。本版先做**诚实告警**，把"你以为的"和"实际的"对齐。
/// 把官方 frps 命令行 flags（v0.72.1 `RegisterServerConfigFlags`）应用到
/// `ServerConfig`，并保留 FrpX 自己的 `--protocol` / `--port`（作为
/// `--bind-port` 的别名）/ `--token` / `--log-level` 覆盖项。
///
/// `flags_only = true`（没传 `-c` 且默认 `server.toml` 不存在）时按官方
/// flag 默认值填 `ServerConfig::default()`；读文件时只覆盖显式给出的 flag，
/// 避免官方默认值（如 dashboard 0.0.0.0/admin）盖掉配置文件里的值。
///
/// 端口 flag 用 `i64` 接收（官方 Go `int`）：负数值不再被 clap 当成未知
/// flag，而是由 [`cli_port_to_u16`] 按官方 `ValidatePort` 的范围口径拒绝
/// （`port number -1 must be in the range 0..65535`）。`verify` 子命令与
/// 官方一致**不应用**这些 flag（官方 `frps verify` 只读 `-c`），所以
/// `frps verify -c cfg -p -1` 这类官方 rc0 的调用也能通过。
fn cli_port_to_u16(flag: &str, value: i64) -> Result<u16> {
    if (0..=i64::from(u16::MAX)).contains(&value) {
        Ok(value as u16)
    } else {
        Err(anyhow::anyhow!(
            "{flag}: port number {value} must be in the range 0..65535"
        ))
    }
}

fn apply_server_cli_flags(cfg: &mut ServerConfig, cli: &Cli, flags_only: bool) -> Result<()> {
    if let Some(p) = &cli.protocol {
        cfg.protocol = p
            .parse::<frpx_common::config::Protocol>()
            .map_err(anyhow::Error::msg)?;
    }
    if let Some(port) = cli.bind_port {
        // 0 与官方 `Complete()` 的 `EmptyOr(bindPort, 7000)` 一致：保留
        // `Some(0)`，`frp_bind_port()` 会折算成 7000。
        cfg.bind_port = Some(cli_port_to_u16("bindPort", port)?);
    } else if flags_only {
        cfg.bind_port = Some(7000);
    }
    if let Some(token) = &cli.token {
        cfg.token = token.clone();
        cfg.auth.token = token.clone();
        // 热重载据此区分「CLI 覆盖的 token」与文件里的静态 token（Round 25）；
        // 仅仅两处字段相等不足以判断 —— `[auth] token` 经 hoist 后也如此。
        cfg.token_from_cli = true;
    }
    if let Some(addr) = &cli.bind_addr {
        cfg.bind_addr = addr.trim().to_string();
        cfg.bind_addr_explicitly_set = true;
    } else if flags_only {
        cfg.bind_addr = "0.0.0.0".to_string();
    }
    if let Some(port) = cli.kcp_bind_port {
        let port = cli_port_to_u16("kcpBindPort", port)?;
        cfg.kcp_bind_port = (port > 0).then_some(port);
    }
    if let Some(port) = cli.quic_bind_port {
        let port = cli_port_to_u16("quicBindPort", port)?;
        cfg.quic_bind_port = (port > 0).then_some(port);
    }
    if let Some(addr) = &cli.proxy_bind_addr {
        cfg.proxy_bind_addr = addr.clone();
    } else if flags_only {
        cfg.proxy_bind_addr = "0.0.0.0".to_string();
    }
    if let Some(port) = cli.vhost_http_port {
        let port = cli_port_to_u16("vhostHTTPPort", port)?;
        cfg.vhost_http_port = (port > 0).then_some(port);
    }
    if let Some(port) = cli.vhost_https_port {
        let port = cli_port_to_u16("vhostHTTPSPort", port)?;
        cfg.vhost_https_port = (port > 0).then_some(port);
    }
    if let Some(timeout) = cli.vhost_http_timeout {
        cfg.vhost_http_timeout = timeout;
    }

    // 官方 dashboard_* flags 写的是 `c.WebServer.*`；FrpX 同时有历史顶层
    // `dashboard_*` 字段，两个都写，保证 effective_dashboard_* 与面板安全
    // 检查看到同一份值。
    if let Some(addr) = &cli.dashboard_addr {
        cfg.web_server.addr = addr.clone();
    } else if flags_only {
        cfg.web_server.addr = "0.0.0.0".to_string();
    }
    if let Some(port) = cli.dashboard_port {
        let port = cli_port_to_u16("webServer.port", port)?;
        cfg.dashboard_port = (port > 0).then_some(port);
        cfg.web_server.port = port;
    }
    let dashboard_user = cli
        .dashboard_user
        .clone()
        .or_else(|| flags_only.then(|| "admin".to_string()));
    let dashboard_pwd = cli
        .dashboard_pwd
        .clone()
        .or_else(|| flags_only.then(|| "admin".to_string()));
    if let Some(user) = dashboard_user {
        cfg.dashboard_user = user.clone();
        cfg.web_server.user = user;
    }
    if let Some(pwd) = dashboard_pwd {
        cfg.dashboard_pwd = pwd.clone();
        cfg.web_server.password = pwd;
    }
    if let Some(enabled) = cli.enable_prometheus {
        cfg.enable_prometheus = enabled;
    }
    if let Some(to) = &cli.log_file {
        cfg.log_to = to.clone();
    }
    if let Some(days) = cli.log_max_days {
        // 官方 `LogConfig.Complete()` 的 `EmptyOr(0, 3)`：CLI 显式传 0 也折成
        // 默认 3（flags-only 路径是 Complete 之后覆盖，这里补同一折算）。
        cfg.max_days = if days == 0 {
            frpx_common::config::DEFAULT_LOG_MAX_DAYS
        } else {
            days
        };
    }
    if let Some(disabled) = cli.disable_log_color {
        cfg.disable_print_color = disabled;
    }
    if let Some(level) = &cli.log_level {
        cfg.log_level = level.clone();
    }
    if let Some(host) = &cli.subdomain_host {
        cfg.subdomain_host = host.clone();
    }
    if let Some(ranges) = &cli.allow_ports {
        cfg.allow_ports =
            frpx_common::config::parse_port_ranges(ranges).map_err(anyhow::Error::msg)?;
    }
    if let Some(max) = cli.max_ports_per_client {
        cfg.max_ports_per_client = max;
    }
    if let Some(tls_only) = cli.tls_only {
        cfg.tls_force = tls_only;
    }
    if cli.dashboard_tls_mode == Some(true) {
        cfg.web_server.tls.present = true;
        if let Some(cert) = &cli.dashboard_tls_cert_file {
            cfg.web_server.tls.cert_file = cert.clone();
        }
        if let Some(key) = &cli.dashboard_tls_key_file {
            cfg.web_server.tls.key_file = key.clone();
        }
    }
    Ok(())
}

/// 生成热重载时重新应用启动 CLI 覆盖的回调。
///
/// 热重载每次都从磁盘重新读取原始文件配置；只有把同一份 CLI 覆盖重新应用到
/// 新配置，CLI 优先级才会和启动时一致（`--dashboard-user/--dashboard-pwd`、
/// `--log-level`、以及 bind/vhost 等启动字段）。它与启动路径共用同一个
/// [`apply_server_cli_flags`]，避免两处 flag 语义漂移。
fn reload_cli_overrides(cli: &Cli) -> frpx_server::reload::CliOverrideReapply {
    let cli = cli.clone();
    Arc::new(move |cfg| apply_server_cli_flags(cfg, &cli, false))
}

fn rbac_identity_is_unverifiable(cfg: &ServerConfig) -> bool {
    !cfg.roles.is_empty() && !cfg.effective_auth().token.is_empty()
}

/// 弱 token 检测。
/// 为什么值得单独做一件事：v1 的登录凭证是 `md5(token + timestamp)`，
/// 抓到一条 Login 之后离线枚举一条候选只要 1 次 MD5。token 的强度
/// **完全取决于它自身的随机性**，协议层面没有补救空间
/// （PBKDF2 的 64 次迭代是官方 golib 的硬编码值）。
///
/// 更正：本注释原先写"服务端对 `timestamp` **没有新鲜性校验**"，
/// 那句已经**过时** —— M3给主登录加了 ±300 秒窗口，
/// G-1把它铺到了全部 6 个凭证入口。
///   但**弱 token 依然是问题**：窗口只把重放面从"永久"压到 5 分钟，
///   攻击者在窗口内抓到一条 Login 仍然能离线枚举 token
///   （枚举成本与时间窗口无关）。所以这条检测继续保留。
///
/// 这里只告警、不拒绝启动 —— 既有部署可能正在用短 token，
/// 直接拦下来会比风险本身造成更大的破坏。但要把"为什么危险"说清楚。
fn check_token_strength(cfg: &ServerConfig) {
    let effective = cfg.effective_auth();
    let token = effective.token.trim();
    if token.is_empty() {
        return; // 空 token 走上面那条"未配置 token"的告警，别重复报
    }

    // 常见的占位/示例值：照抄文档里那句 `your_secret_token` 等于没设
    const PLACEHOLDERS: &[&str] = &[
        "your_secret_token",
        "change_me",
        "changeme",
        "your_token",
        "secret",
        "password",
        "123456",
        "admin",
        "test",
        "token",
    ];
    let lower = token.to_ascii_lowercase();
    if PLACEHOLDERS.contains(&lower.as_str()) {
        tracing::warn!(
            "token 是示例里的占位值（{:?}）—— 这等于没有设置 token：\
             任何看过示例配置的人都能直接连上本服务端。请换成随机串。",
            token
        );
    }

    // 长度与字符集：太短或只有单一字符类的，都在"可离线枚举"的范围里
    let len = token.chars().count();
    let classes = [
        token.chars().any(|c| c.is_ascii_lowercase()),
        token.chars().any(|c| c.is_ascii_uppercase()),
        token.chars().any(|c| c.is_ascii_digit()),
        token.chars().any(|c| !c.is_ascii_alphanumeric()),
    ]
    .iter()
    .filter(|b| **b)
    .count();

    if len < 16 || classes < 2 {
        tracing::warn!(
            "token 强度偏低（长度 {len}，字符类 {classes} 种）：\
             v1 登录凭证是 md5(token+timestamp) 且服务端不校验时间戳新鲜性，\
             攻击者抓到一条登录报文后枚举一个候选只要 1 次 MD5。\
             建议换成至少 16 位、含大小写/数字/符号的随机串\
             （例如 openssl rand -base64 24），或用 [auth] method = \"oidc\"。"
        );
    }
}

/// 一个实际会 bind 的监听口（启动前端口冲突检查用）。
///
/// Round 15：端口号相同不一定是冲突 —— 绑定地址不同（例如 `bindAddr =
/// 127.0.0.2` + `metricsServer.addr = 127.0.0.1`，或 `proxyBindAddr` 与
/// `bindAddr` 不同）时两个 socket 可以同时存在。必须带上真实生效的地址一起比。
struct BoundPort {
    name: &'static str,
    host: String,
    /// 用 `i64`：`sshTunnelGateway.bindPort` 是官方 `int`，越界值也要进入
    /// 碰撞列表（与合法端口不会同号；真正的 bind 失败由网关启动时报）。
    port: i64,
}

/// 监听口的传输层。
///
/// TCP 与 UDP 的端口空间彼此独立（见 [`validate`]）：同一个数字端口可以同时
/// 被 TCP 与 UDP 监听，但同一传输层内同号的两个通配/具体监听是否抢同一个
/// bind 取决于操作系统的 socket 语义（见 [`wildcard_and_specific_can_coexist`]）。
/// 传输层枚举用于把 TCP / UDP 两组监听口分开比较，也让调用点/测试的意图更清楚。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ListenerTransport {
    Tcp,
    Udp,
}

fn normalized_bind_host(host: &str) -> String {
    let host = host.trim();
    let host = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    host.to_ascii_lowercase()
}

/// 解析用于重叠判定的 IP：去掉 IPv6 zone（`fe80::1%eth0`），并把 IPv4-mapped
/// IPv6 归一成 IPv4。解析失败（域名）返回 `None`。
fn parse_bind_ip(host: &str) -> Option<std::net::IpAddr> {
    use std::net::IpAddr;
    let host = host.split_once('%').map_or(host, |(ip, _)| ip);
    match host.parse::<IpAddr>().ok()? {
        IpAddr::V6(v6) => Some(v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4)),
        ip => Some(ip),
    }
}

/// 根据 Linux kernel release 判断是否跑在 WSL1（Windows 套接字栈）上。
///
/// WSL1 的 `uname -r` 形如 `4.4.0-26100-Microsoft`；WSL2 形如
/// `6.18.54.1-microsoft-standard-WSL2`（更老的内核也带 `microsoft-standard`）。
/// WSL1 沿用 Windows 套接字栈，但 **TCP 与 UDP 的结论不同**：
/// * TCP：mio 给 listener 设了 `SO_REUSEADDR`，通配 + 同端口具体地址两个
///   方向都能共存；
/// * UDP：裸 bind，Round 20 实测只有「具体先、通配后」可以，反向 `EACCES`
///   （见 [`wildcard_covers_on`] 与 [`bind_hosts_overlap_on`]）。
///
/// 原生 Linux / WSL2 上两者都 `EADDRINUSE`。
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn kernel_release_is_wsl1(release: &str) -> bool {
    let release = release.trim().to_ascii_lowercase();
    release.contains("microsoft")
        && !release.contains("wsl2")
        && !release.contains("microsoft-standard")
}

/// 当前 Linux 内核是不是 WSL1（读 `/proc/sys/kernel/osrelease`，结果缓存）。
///
/// 用于选择 [`BindPlatform::Wsl1`]：TCP 两个方向都能同时 listen（Round 18
/// 实测），UDP 则按启动 bind 顺序判定（Round 19/20，见
/// [`bind_hosts_overlap_on`]）；WSL2 6.18 两者都冲突。
#[cfg(target_os = "linux")]
fn linux_running_on_wsl1() -> bool {
    static WSL1: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *WSL1.get_or_init(|| {
        std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .map(|release| kernel_release_is_wsl1(&release))
            .unwrap_or(false)
    })
}

/// 当前进程所在平台的 socket bind 语义（规则判定与测试共用）。
///
/// 拆成独立枚举而不是散落的 `cfg!`，是为了把「平台 × 传输层（× WSL1 UDP
/// 的 bind 顺序）」整张规则表抽成纯函数，这样在 Windows / WSL1 / macOS
/// 任意一台机器上都能断言所有分支，而不只是当前主机那一行。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
// 规则表按所有平台枚举；当前 target 只会构造其中一支（Linux 上是 Wsl1 /
// LinuxLike，Windows 上只有 Windows，macOS 上是 MacOsLike，*BSD 上是
// BsdV6Only），其余变体仍保留给纯函数单测与 `current_bind_platform` 的对照
// 断言用。
#[allow(dead_code)]
enum BindPlatform {
    /// 原生 Windows 套接字栈。
    Windows,
    /// WSL1：Linux 用户态，但 socket 走 Windows 套接字栈。
    Wsl1,
    /// macOS / iOS（XNU）：TCP 因 `SO_REUSEADDR` 允许通配 + 具体共存；
    /// `net.inet6.ip6.v6only` 默认 0，`::` 是双栈，UDP 上也会占住 IPv4。
    MacOsLike,
    /// FreeBSD / NetBSD / OpenBSD / DragonFly：TCP 同样因 `SO_REUSEADDR`
    /// 允许通配 + 具体共存；但 `net.inet6.ip6.v6only` 默认 1，UDP 的 `::`
    /// 只占 IPv6，可与同端口 IPv4 通配/具体地址共存。
    BsdV6Only,
    /// 原生 Linux / WSL2，以及没有实测数据的未知平台（保守按冲突处理）。
    LinuxLike,
}

fn current_bind_platform() -> BindPlatform {
    #[cfg(windows)]
    {
        BindPlatform::Windows
    }
    #[cfg(target_os = "linux")]
    {
        if linux_running_on_wsl1() {
            BindPlatform::Wsl1
        } else {
            BindPlatform::LinuxLike
        }
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        if cfg!(any(target_os = "macos", target_os = "ios")) {
            BindPlatform::MacOsLike
        } else if cfg!(any(
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "openbsd",
            target_os = "dragonfly",
        )) {
            BindPlatform::BsdV6Only
        } else {
            BindPlatform::LinuxLike
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        BindPlatform::LinuxLike
    }
}

/// 通配地址 + 同端口具体地址是否**无条件**可以同时 bind（两个方向都行）——
/// 按传输层区分。当前平台版本（只有规则对照与单测会调用；实际预检走
/// [`bind_hosts_overlap_on`]，因为 WSL1 的 UDP 还与 bind 顺序有关）。
///
/// Round 19 审计发现：旧规则把 TCP 的 `SO_REUSEADDR` 宽松结论照抄到 UDP，
/// 但 mio 只给 `TcpListener::bind` 设 `SO_REUSEADDR`（`mio::net::UdpSocket::bind`
/// 是裸 bind）。UDP 监听（QUIC / KCP / p2p / NLink QUIC / UDP 代理）都没有
/// 这个选项。
///
/// TCP（Unix 上 mio 设了 `SO_REUSEADDR`）：
/// * Windows / WSL1（Windows 套接字栈）：允许（Round 16/18 实测）；
/// * macOS / BSD（Darwin 及 *BSD）：`SO_REUSEADDR` 语义允许（Round 18 真 bind）；
/// * 原生 Linux / WSL2：不允许 —— Round 17 在 WSL2 kernel 6.18 实测 listener
///   即使带 `SO_REUSEADDR`，两个活监听同端口仍 `EADDRINUSE`
///   （`SO_REUSEADDR` 只帮 `TIME_WAIT`）。
///
/// UDP（裸 bind，无 `SO_REUSEADDR`）：
/// * Windows：允许（Windows 默认不要求 `SO_REUSEADDR`，Round 16/18 实测）；
/// * WSL1：**不是无条件允许** —— Round 20 在 WSL1 `4.4.0-26100-Microsoft`
///   复核：`127.0.0.1` 先 bind、`0.0.0.0` 后 bind 可以；`0.0.0.0` 先 bind
///   再 bind `127.0.0.1` 会 `EACCES`。因此这里返回 `false`，真实判定按
///   bind 顺序走 [`bind_hosts_overlap_on`]；
/// * macOS / BSD / 原生 Linux / WSL2：不允许（UDP socket 没设 `SO_REUSEADDR`，
///   通配已占住同端口具体地址）。
#[cfg_attr(not(test), allow(dead_code))]
fn wildcard_and_specific_can_coexist(transport: ListenerTransport) -> bool {
    wildcard_and_specific_can_coexist_on(current_bind_platform(), transport)
}

/// [`wildcard_and_specific_can_coexist`] 的纯规则表（平台显式传入，可跨平台单测）。
///
/// WSL1 的 UDP 对 bind 顺序敏感（见 [`bind_hosts_overlap_on`]），所以这里
/// 只表示「两个方向都允许」；WSL1 返回 `false`，但「具体先」那一半仍合法。
fn wildcard_and_specific_can_coexist_on(
    platform: BindPlatform,
    transport: ListenerTransport,
) -> bool {
    match transport {
        ListenerTransport::Tcp => matches!(
            platform,
            BindPlatform::Windows
                | BindPlatform::Wsl1
                | BindPlatform::MacOsLike
                | BindPlatform::BsdV6Only
        ),
        // 只有 Windows 的 UDP bind 不需要 SO_REUSEADDR 也能让通配 + 具体共存。
        ListenerTransport::Udp => matches!(platform, BindPlatform::Windows),
    }
}

/// `platform` 上通配地址 `wildcard` 是否会占住同端口的 `other`（IP 或
/// `localhost`）。
///
/// `0.0.0.0` 只覆盖 IPv4。`::` 的覆盖范围取决于默认 `IPV6_V6ONLY`：
/// * macOS / iOS（XNU `ip6_v6only = 0`）、Linux / WSL2 / WSL1（默认双栈）：
///   `::` 连 IPv4 也一起占，IPv4 具体地址与 `0.0.0.0` 都受影响；
/// * FreeBSD / NetBSD / OpenBSD / DragonFly（默认 `net.inet6.ip6.v6only = 1`）：
///   `::` 只占 IPv6，可与同端口 IPv4 通配/具体地址共存（Round 20）。
///
/// 其它域名无法静态解析；`localhost` 也不当作“任意回环”，而是先按
/// [`localhost_bind_ip_on`] 映射到该平台 resolver 的首个答案，再照普通具体
/// 地址判断是否被通配覆盖（Round 21 extra）：Windows / macOS / BSD 的
/// `localhost` 是 `::1`，`0.0.0.0` 并不覆盖它；Linux / WSL 的 `localhost`
/// 是 `127.0.0.1`，`0.0.0.0` 与双栈 `::` 都覆盖它。
fn wildcard_covers_on(platform: BindPlatform, wildcard: &str, other: &str) -> bool {
    use std::net::IpAddr;
    let Some(wc) = parse_bind_ip(wildcard) else {
        return false;
    };
    if !wc.is_unspecified() {
        return false;
    }
    let other_ip = match parse_bind_ip(other) {
        Some(ip) => Some(ip),
        None if other == "localhost" => Some(localhost_bind_ip_on(platform)),
        None => None,
    };
    match (wc, other_ip) {
        (IpAddr::V4(_), Some(ip)) => ip.is_ipv4(),
        (IpAddr::V6(_), Some(ip)) => !matches!(platform, BindPlatform::BsdV6Only) || ip.is_ipv6(),
        (_, None) => false,
    }
}

/// `platform` 上两个地址同端口是否因为通配覆盖而冲突（**对称**，不区分
/// bind 顺序）。顺序不敏感的场合（TCP、UDP 的 Windows / macOS / BSD / Linux
/// 规则）直接用；WSL1 UDP 的「具体先、通配后」方向也等于它（此时 `::`
/// 仍是双栈）。
fn wildcard_and_specific_conflict_on(platform: BindPlatform, a: &str, b: &str) -> bool {
    wildcard_covers_on(platform, a, b) || wildcard_covers_on(platform, b, a)
}

/// 两个监听口在同一端口上是否会真正冲突。
///
/// 只按地址文本判断（预检是同步的，不做 DNS 解析）：
/// * 同一个具体 IP / 同一个省略地址 ⇒ 冲突；
/// * 不同具体 IP（`127.0.0.1` vs `127.0.0.2`，或 IPv4 与 IPv6 具体地址）⇒
///   不冲突（TCP/UDP 都可共存，Linux 与 Windows 实测）；
/// * 通配地址 vs 同端口其它地址 ⇒ 看平台、传输层，WSL1 UDP 还看 bind 顺序：
///   - TCP：Windows / WSL1 / macOS / BSD 允许；原生 Linux / WSL2 冲突
///     （Round 17 在 WSL2 kernel 6.18 实测 TCP listener 即使带
///     `SO_REUSEADDR`，两个活监听同端口仍 `EADDRINUSE`；`SO_REUSEADDR`
///     只帮 `TIME_WAIT`）；
///   - UDP：
///     * Windows 全部允许；
///     * WSL1 **方向敏感**：只允许「具体先、通配后」（startup 先 bind NLink
///       QUIC、后 bind p2p / 标准 QUIC / KCP），通配先会 `EACCES`；先绑
///       `::` 也会挡住后面的 IPv4 / IPv6 监听，而先绑 `0.0.0.0` 再绑 `::`
///       在 WSL1 上可以（Round 19/20 实测）；
///     * macOS（v6only=0）与 Linux / WSL2（v6only=0）：通配会占住同端口，
///       `::` 双栈连 IPv4 一起覆盖，两个方向都冲突；
///     * FreeBSD / NetBSD / OpenBSD / DragonFly（v6only=1）：`::` 只占 IPv6，
///       与 IPv4 通配地址、IPv4 具体地址可同端口共存；同族通配 + 具体仍冲突。
/// * `localhost` 只与它在当前平台实际解析到的**首个**回环地址视为同一地址
///   （[`localhost_bind_ip_on`]：Windows / macOS / BSD 为 `::1`，Linux / WSL
///   为 `127.0.0.1`）；同端口另一个回环地址或同族其它具体地址不冲突
///   （Round 21 extra）。其它域名无法静态确定，按不同地址处理（宁可让 bind
///   自己报冲突，也不误拒合法配置）。
///
/// `earlier` / `later` 的先后只在 WSL1 的 UDP 上有意义：调用方必须按
/// **真实 bind 顺序**传入（见 [`validate`] 里的 `udp_ports`）。
fn bind_hosts_overlap_on(
    platform: BindPlatform,
    earlier: &str,
    later: &str,
    transport: ListenerTransport,
) -> bool {
    let a = normalized_bind_host(earlier);
    let b = normalized_bind_host(later);
    if a.is_empty() || b.is_empty() {
        return a == b;
    }
    if a == b {
        return true;
    }
    let same_address = match (
        resolved_bind_ip_on(platform, &a),
        resolved_bind_ip_on(platform, &b),
    ) {
        (Some(ia), Some(ib)) => ia == ib,
        _ => false,
    };
    if same_address {
        return true;
    }
    // Round 19/20：平台规则按传输层区分 —— TCP 在 Unix 上有 mio 的
    // SO_REUSEADDR，而 UDP 没有；WSL1 的 UDP 还要按 bind 顺序判定。
    match transport {
        ListenerTransport::Tcp => {
            !wildcard_and_specific_can_coexist_on(platform, ListenerTransport::Tcp)
                && wildcard_and_specific_conflict_on(platform, &a, &b)
        }
        ListenerTransport::Udp => match platform {
            BindPlatform::Windows => false,
            // WSL1：只有「先 bind 的地址是通配」时才会挡住后 bind 的监听；
            // 「具体先、通配后」可以，先 `0.0.0.0` 再 `::` 也可以。
            BindPlatform::Wsl1 => wildcard_covers_on(platform, &a, &b),
            BindPlatform::MacOsLike | BindPlatform::BsdV6Only | BindPlatform::LinuxLike => {
                wildcard_and_specific_conflict_on(platform, &a, &b)
            }
        },
    }
}

/// [`bind_hosts_overlap_on`] 的当前平台版本；`earlier` 是先 bind 的监听。
fn bind_hosts_overlap(earlier: &str, later: &str, transport: ListenerTransport) -> bool {
    bind_hosts_overlap_on(current_bind_platform(), earlier, later, transport)
}

/// `localhost` 在 `platform` 上默认解析到的**第一个**回环地址。
///
/// `startup.rs` 走 [`frpx_common::util::resolve_addr`]（`tokio::net::lookup_host`），
/// 只取 resolver 的首个答案；因此 `localhost` 实际只占用一个具体地址：
/// * Windows：`getaddrinfo("localhost")` 把 `::1` 排在前面；本机
///   `TcpListener::bind("localhost:0")` 也落在 `[::1]`（Round 21 extra 实测）。
///   此时 `127.0.0.1` 是另一个可同端口 bind 的具体地址；
/// * macOS / *BSD：默认 hosts 加 RFC 6724 排序同样是 IPv6 在前（`::1`）；
/// * Linux / WSL1 / WSL2：glibc 按 `/etc/hosts` 返回 `127.0.0.1` 在前；WSL1
///   虽然是 Windows 套接字栈，但名字解析仍由 Linux 用户态完成。
///
/// 预检仍不做任意域名解析；若用户改过 hosts / `gai.conf` / 解析器顺序，
/// 这里只能按系统默认顺序近似。该取舍与预检的其它域名处理一致。
fn localhost_bind_ip_on(platform: BindPlatform) -> std::net::IpAddr {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    match platform {
        BindPlatform::Windows | BindPlatform::MacOsLike | BindPlatform::BsdV6Only => {
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        }
        BindPlatform::Wsl1 | BindPlatform::LinuxLike => IpAddr::V4(Ipv4Addr::LOCALHOST),
    }
}

/// 用于“是否同一个具体地址”比较的地址：IP 字面量走 [`parse_bind_ip`]；
/// 字面 `localhost` 映射成平台首答；其它域名不解析，返回 `None`（按不同地址
/// 处理，让实际 bind 决定）。
fn resolved_bind_ip_on(platform: BindPlatform, host: &str) -> Option<std::net::IpAddr> {
    parse_bind_ip(host).or_else(|| (host == "localhost").then(|| localhost_bind_ip_on(platform)))
}

/// 按列表顺序比较：`listeners[i]` 先 bind、`listeners[i + 1..]` 后 bind。
///
/// WSL1 的 UDP 判定依赖这个顺序，所以 `udp_ports` 必须按 startup.rs 的真实
/// bind 顺序构造（NLink QUIC → p2p → 标准 QUIC → KCP）；TCP 顺序无关。
fn check_listener_collisions(listeners: &[BoundPort], transport: ListenerTransport) -> Result<()> {
    for (i, a) in listeners.iter().enumerate() {
        for b in &listeners[i + 1..] {
            if a.port == b.port && bind_hosts_overlap(&a.host, &b.host, transport) {
                anyhow::bail!(
                    "{} 与 {} 不能相同（{} @ {} / {}）",
                    a.name,
                    b.name,
                    a.port,
                    a.host,
                    b.host
                );
            }
        }
    }
    Ok(())
}

/// 解析 `httpSys.httpUrlPrefixes` / `httpsUrlPrefixes` 中的显式 URL 前缀的 host 与端口。
///
/// 只用于启动前冲突检查；完整 URL 合法性由 HTTP.sys 绑定 / http_sys.rs 负责。
#[cfg(target_os = "windows")]
fn parse_http_sys_explicit_prefix(raw: &str) -> Option<(String, u16)> {
    let s = raw.trim();
    // 省略 `:port` 的前缀同样会占住默认端口（HTTP 80 / HTTPS 443），冲突检查
    // 不能因为没写端口就把它当成"没有端口"放过。
    let (default_port, rest) = s
        .strip_prefix("http://")
        .map(|rest| (80u16, rest))
        .or_else(|| s.strip_prefix("https://").map(|rest| (443u16, rest)))?;
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() {
        return None;
    }
    let (host, port) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let close = after_bracket.find(']')?;
        let host = &after_bracket[..close];
        let tail = &after_bracket[close + 1..];
        if tail.is_empty() {
            (host, default_port)
        } else {
            let port = tail
                .strip_prefix(':')?
                .parse::<u16>()
                .ok()
                .filter(|p| *p > 0)?;
            (host, port)
        }
    } else if let Some((host, port_str)) = authority.rsplit_once(':') {
        let port = port_str.parse::<u16>().ok().filter(|p| *p > 0)?;
        (host, port)
    } else {
        (authority, default_port)
    };
    if host.is_empty() {
        return None;
    }
    Some((host.to_string(), port))
}

/// 显式 `httpSys` URL 前缀会让 HTTP.sys 先占端口；它们必须与 admin/SSH/VNet/
/// tcpmux 等 raw TCP 监听做同一套冲突检查，否则 `--check` 会给绿灯而启动时
/// raw bind 才撞上 HTTP.sys 已占用的端口。
///
/// 与同 scheme 的 `vhostHTTPPort` / `vhostHTTPSPort` 同号是**预期接管**，跳过；
/// 其他同号（包括跨 scheme）都要在预检阶段报出来。
#[cfg(target_os = "windows")]
fn check_http_sys_explicit_prefix_collisions(
    cfg: &ServerConfig,
    tcp_ports: &[BoundPort],
    bind_port: u16,
) -> Result<()> {
    if !cfg.http_sys.enable {
        return Ok(());
    }
    let wildcard = |host: &str| {
        let h = normalized_bind_host(host);
        matches!(h.as_str(), "" | "+" | "*" | "0.0.0.0" | "::" | "localhost")
    };
    for (https, prefixes, name) in [
        (
            false,
            &cfg.http_sys.http_url_prefixes,
            "httpSys.httpUrlPrefixes",
        ),
        (
            true,
            &cfg.http_sys.https_url_prefixes,
            "httpSys.httpsUrlPrefixes",
        ),
    ] {
        for raw in prefixes {
            let Some((host, port)) = parse_http_sys_explicit_prefix(raw) else {
                // 非法前缀由运行期 warning 处理；这里不额外把 --check 变红。
                continue;
            };
            if port == bind_port {
                // startup/effective_groups 会跳过与主监听同号的 HTTP.sys 前缀。
                continue;
            }
            let same_scheme_takeover = if https {
                cfg.vhost_https_port == Some(port)
            } else {
                cfg.vhost_http_port == Some(port)
            };
            if same_scheme_takeover {
                continue;
            }
            for existing in tcp_ports {
                if existing.port != i64::from(port) {
                    continue;
                }
                let conflict = wildcard(&host)
                    || wildcard(&existing.host)
                    || bind_hosts_overlap_on(
                        current_bind_platform(),
                        &existing.host,
                        &host,
                        ListenerTransport::Tcp,
                    );
                if conflict {
                    anyhow::bail!(
                        "{name} 与 {} 不能相同（{port} @ {host} / {}）",
                        existing.name,
                        existing.host
                    );
                }
            }
        }
    }
    Ok(())
}

/// 启动前把明显不合理 / 互相冲突的配置挡下来。
///
/// 这类错误往往要等很久才会表现为奇怪的运行时故障（比如面板端口和控制端口
/// 撞在一起时，只有一个能抢到端口，另一个失败得莫名其妙），不如提前说清楚。
fn validate(cfg: &ServerConfig) -> Result<()> {
    let frp_port = cfg.frp_bind_port();
    // **按真实传输层分别检查端口冲突**。
    //
    // TCP 与 UDP 的端口空间彼此独立：同一个数字端口可以同时被 TCP 和
    // UDP 监听。官方 frps 完整示例里 `bindPort = kcpBindPort = 7000` 就是
    // 合法配置；反过来说，同一个传输层内撞号必然有一个 bind 失败。
    //
    // 每个列表都必须来自**真实 bind 点**，不能按字段名猜传输层：
    //   * TCP：`bindPort`、面板（`dashboard_port` / `[webServer] port`）、
    //     vhost（HTTP/HTTPS/tcpmux）、`sshTunnelGateway.bindPort`、
    //     `metricsServer.port`、VirtualNet（`vnet_port` / `[vnet] serverPort`）。
    //     **VirtualNet 是 TCP**（startup.rs 用 `TcpListener::bind`），所以它可以
    //     与 UDP 的 kcp / p2p / QUIC 同号，但不能与上述任何 TCP 监听同号。
    //   * UDP：`p2p_port`、`kcp_bind_port`、实际生效的标准 QUIC 口
    //     （配了 `quic_bind_port` 就用它；没配但 `transport_protocol = quic`
    //     时按 startup.rs 的旧行为占用 `bindPort` 的同名 UDP 口），以及
    //     **实际启用的 NLink QUIC**（`nlink.enable` + `quic` 能力 +
    //     非空 `nlink.quic_listen`；startup.rs 会为它再 bind 一个 UDP socket）。
    //
    // 这些口撞在一起时只有一个能抢到端口，另一个在 bind 时报"地址被占用"，
    // 错误信息完全指不到配置上（尤其是 KCP / QUIC：绑不上只表现为客户端连不上）。
    //
    // 地址重叠按「平台 × 传输层（× WSL1 UDP 的 bind 顺序）」区分
    // （Round 17/18/19/20）：
    //   * TCP：Windows、WSL1（Windows 套接字栈）与 macOS/BSD 允许通配 + 具体
    //     同端口；原生 Linux / WSL2 不允许（WSL2 实测 TCP listener 即使带
    //     SO_REUSEADDR 也会 EADDRINUSE）。
    //   * UDP：Windows 全部允许；WSL1 只允许「具体先、通配后」（startup 先
    //     bind NLink QUIC、后 bind p2p / 标准 QUIC / KCP），通配 NLink 先会
    //     挡住后面的具体地址；macOS 与 Linux / WSL2（v6only=0）两个方向都
    //     冲突，`::` 双栈还覆盖 IPv4；FreeBSD / NetBSD / OpenBSD / DragonFly
    //     （v6only=1）的 `::` 只占 IPv6，可与 IPv4 通配/具体地址同端口共存。
    //     详见 [`bind_hosts_overlap_on`]。
    // 与 startup.rs 同口径：显式 `0` 的 `quic_bind_port` 等价于未配置
    // （不启用独立 QUIC 端口）；`transport_protocol = quic` 时才回落到
    // `bindPort` 的同名 UDP 口。漏掉 `> 0` 过滤会让 `quicBindPort = 0` +
    // `transport_protocol = quic` 的预检跳过实际生效的 UDP 口。
    let quic_explicit = cfg.quic_bind_port.filter(|p| *p > 0);
    let quic_port = quic_explicit
        .or_else(|| frpx_common::config::is_quic(&cfg.transport_protocol).then_some(frp_port));
    let quic_name = if quic_explicit.is_some() {
        "quic_bind_port"
    } else {
        "quic(transport_protocol = quic)"
    };
    let proxy_host = cfg.effective_proxy_bind_addr();
    // Round 15：与上游 `service.go` 的 `httpMuxOn` / `httpsMuxOn` 对齐 ——
    // `bindAddr == proxyBindAddr` 且 vhost 端口 == bindPort 时，vhost 复用主
    // 监听端口（startup.rs 按首字节分流），不再单独 bind；预检必须跳过这一对，
    // 否则会把官方合法配置误拒。
    let same_bind_host = cfg.bind_addr.trim() == proxy_host.trim();
    let http_muxed = same_bind_host && cfg.vhost_http_port == Some(frp_port);
    let https_muxed = same_bind_host && cfg.vhost_https_port == Some(frp_port);

    let mut tcp_ports: Vec<BoundPort> = vec![BoundPort {
        name: "bind_port",
        host: cfg.bind_addr.clone(),
        port: i64::from(frp_port),
    }];
    if let Some(p) = cfg.effective_dashboard_port().filter(|p| *p != 0) {
        tcp_ports.push(BoundPort {
            name: "dashboard_port",
            host: cfg.effective_dashboard_addr().to_string(),
            port: i64::from(p),
        });
    }
    for (name, port, muxed) in [
        ("vhost_http_port", cfg.vhost_http_port, http_muxed),
        ("vhost_https_port", cfg.vhost_https_port, https_muxed),
        (
            "tcpmux_http_connect_port",
            cfg.tcpmux_http_connect_port,
            false,
        ),
    ] {
        if let Some(p) = port.filter(|p| *p != 0) {
            // 已复用到 bindPort 上的 vhost 不是独立 socket；它和别的监听
            // 冲突时会由 bind_port 那一项照样报出来。
            if !muxed {
                tcp_ports.push(BoundPort {
                    name,
                    host: proxy_host.to_string(),
                    port: i64::from(p),
                });
            }
        }
    }
    if cfg.ssh_tunnel_gateway.enabled() {
        tcp_ports.push(BoundPort {
            name: "sshTunnelGateway.bindPort",
            host: cfg.bind_addr.clone(),
            port: cfg.ssh_tunnel_gateway.bind_port,
        });
    }
    if cfg.metrics_server.is_enabled() {
        tcp_ports.push(BoundPort {
            name: "metricsServer.port",
            host: cfg.metrics_server.effective_addr().to_string(),
            port: i64::from(cfg.metrics_server.port),
        });
    }
    // `[vnet] serverPort` / 文档里的 `bindPort` 与顶层 `vnet_port` 等价，
    // 实际监听口以 `vnet_listen_port()` 为准；它是 **TCP** 监听器。
    if let Some(p) = cfg.vnet_listen_port() {
        tcp_ports.push(BoundPort {
            name: "vnet_port",
            host: cfg.bind_addr.clone(),
            port: i64::from(p),
        });
    }

    // **顺序必须与 startup.rs 的真实 bind 顺序一致**：WSL1 的 UDP 规则是
    // directional 的（先绑通配会挡住后绑的具体地址，反之可以），而
    // `check_listener_collisions` 把列表里靠前的当「先 bind」。startup.rs：
    // NLink QUIC :566 → p2p :746 → 标准 QUIC :882 → KCP :931。
    let mut udp_ports: Vec<BoundPort> = Vec::new();
    if let Some(addr) = nlink_quic_listen_addr(cfg)? {
        if addr.port() != 0 {
            udp_ports.push(BoundPort {
                name: "nlink.quic_listen",
                host: addr.ip().to_string(),
                port: i64::from(addr.port()),
            });
        }
    }
    for (name, port) in [
        ("p2p_port", cfg.p2p_port),
        (quic_name, quic_port),
        ("kcp_bind_port", cfg.kcp_bind_port),
    ] {
        if let Some(p) = port.filter(|p| *p != 0) {
            udp_ports.push(BoundPort {
                name,
                host: cfg.bind_addr.clone(),
                port: i64::from(p),
            });
        }
    }

    // 同一传输层内，只有真正会抢同一个 bind 的同号端口才算冲突（跨层同号
    // 允许）。地址重叠规则见 [`bind_hosts_overlap_on`]：TCP 在 Windows /
    // WSL1 / macOS / BSD 允许通配 + 具体共存；UDP 只有 Windows 无条件允许，
    // WSL1 按上面的真实 bind 顺序判定，macOS/Linux 按通配覆盖判定，v6only=1
    // 的 BSD 只让 `::` 覆盖 IPv6。
    check_listener_collisions(&tcp_ports, ListenerTransport::Tcp)?;
    // HTTP.sys 显式 URL 前缀在 Windows 上会先于 raw 监听 bind；它们省略在
    // `tcp_ports` 构造处会让 `--check` 对冲突配置报绿、启动才在 raw bind 失败。
    #[cfg(target_os = "windows")]
    check_http_sys_explicit_prefix_collisions(cfg, &tcp_ports, frp_port)?;
    check_listener_collisions(&udp_ports, ListenerTransport::Udp)?;
    if cfg.max_total_conns > 0 && cfg.max_conns_per_client > cfg.max_total_conns {
        tracing::warn!(
            "max_conns_per_client({}) 大于 max_total_conns({})，实际只会按后者生效",
            cfg.max_conns_per_client,
            cfg.max_total_conns
        );
    }

    // ---- 面板鉴权：对外监听时**必须**配 dashboard_user ----
    //
    // 原先只要 `dashboard_user` 为空，`dashboard.rs` 就整块跳过鉴权。而面板
    // 跟随 `bind_addr` —— 默认 `0.0.0.0` ⇒ 面板端口一旦配了就是**公网可写**：
    // 匿名者能读 `/api/status`（全部客户端、代理名、端口、流量），能
    // `POST /api/clients/kick` 踢掉任意客户端（这条连能力协商都不需要，
    // 无条件生效），若目标客户端是 frpx 自研的还能 `POST /api/proxies/add`
    // 直接开公网端口。已实测复现过。
    //
    // 所以：绑非回环 + 没配用户名 ⇒ **拒绝启动**，而不是只打一条 warn 让人
    // 从日志里自己发现。真要裸奔（比如面板只在跳板机能到的内网里），
    // 显式写 `allow_insecure_dashboard = true` 表明是知情选择。
    //
    // 判据同时看**用户名与密码**。
    //
    // 原先这里只判 `dashboard_user.trim().is_empty()`，而上面那段注释写的却是
    // "配置 dashboard_user + dashboard_pwd" —— **注释与实现不符**，
    // 这也正是审计漏看它的原因。
    //
    // 为什么空密码必须算"没有凭据"：鉴权处把两者拼成 `"user:pwd"` 再比
    // Basic 头，密码为空时期望值就是 `"admin:"` —— 攻击者随手可构造，
    // 等于**鉴权退化成"知道用户名就能进"**。空密码不是弱密码，是**没有密码**。
    //
    // 四个判据现在共用 `frpx_common::config::has_dashboard_creds()` 这一个真源
    //   （本处 + 热重载闸门 + 暴露判定 + 客户端 webServer 校验）。
    if cfg.effective_dashboard_port().is_some() && {
        let (u, p) = cfg.effective_dashboard_creds();
        !frpx_common::config::has_dashboard_creds(&u, &p)
    } {
        let loopback = frpx_common::util::is_loopback_addr(cfg.effective_dashboard_addr());
        if loopback {
            tracing::warn!(
                "面板未配置完整凭据（dashboard_user / dashboard_pwd 需同时非空）—— \
                 当前只监听回环地址 {}，仅本机可访问。",
                cfg.effective_dashboard_addr()
            );
        } else {
            anyhow::ensure!(
                cfg.allow_insecure_dashboard,
                "面板端口 {} 配在了非回环地址 {}，但没有配置完整的凭据 —— \
                 这会让匿名者可以读面板、踢掉任意客户端、并（对 FrpX 客户端）直接开公网端口。\n\
                 请二选一：① 配置 dashboard_user + dashboard_pwd（两者都不能为空）；\
                ② 把 bind_addr 设成 127.0.0.1 只让本机访问；\
                 ③ 确实要裸奔就显式写 allow_insecure_dashboard = true（自担风险）。",
                cfg.effective_dashboard_port().unwrap_or_default(),
                cfg.effective_dashboard_addr()
            );
        }
    }

    // ---- 认证：空 token + 显式对外监听 ⇒ **拒绝启动**----
    //
    // 与上面面板那条同一标准；但 **这里有个关键差异，不能照抄**：
    //
    // 面板是**可选功能** —— 不配 `dashboard_port` 就压根没有面板，所以
    // "配了面板 + 无凭据 + 对外"可以安全地判为"用户搞错了"。
    //
    // 而 `bind_addr` / `token` 是**核心项**，且 `ServerConfig::default()` 的
    // 出厂值就是 `bind_addr = "0.0.0.0"` + 空 token（与官方 frps 一致）。
    // 若无条件 `ensure!` 拒绝，**出厂默认配置将完全无法启动** ——
    // 连 `--gen-config` 生成的示例都起不来。这不是理论担忧：实测加上
    // 无条件 ensure 后当场打破 5 条既有测试。
    //
    // 所以口径分三档：
    //   * 绑**回环** ⇒ 合法（只有本机能连），只 warn；
    //   * 绑**对外** + 用户**显式写过** `bind_addr` ⇒ 拒绝启动，
    //     除非显式 `allow_insecure_no_auth = true`（知情选择）；
    //   * 绑**对外** + `bind_addr` 是**默认值**（用户没写过）⇒
    //     不拒绝启动（否则默认配置废掉），但给出可操作的强告警。
    // 判据改用**唯一真源** `has_no_auth()`。
    //
    // 原先这里是 `cfg.token.is_empty()` —— **只看顶层 token 字段、且不看
    // `auth.method`**。而 `guard.rs` 那边用的是
    // `auth.method() == Token && cfg.effective_auth().token.is_empty()`。
    // 两套口径。
    //
    // 后果：**纯 OIDC 部署**（`[auth] method = "oidc"` + `issuer`，
    // **不配 token —— 这是完全正确的配置**）下 `cfg.token` 为空 ⇒
    // 会打出"未配置 token 且正在监听对外地址 —— **任何人**都能连上来注册代理"。
    // **而事实是 OIDC 认证已正确启用，告警与事实完全相反。**
    //
    // `effective_auth()` 会做字段合并（`[auth] token` 为空时回落到顶层 `token`），
    // 所以判据必须走它；`has_no_auth()` 同时判了 `method`，
    // 这样 OIDC 模式下"没有 token"就不会被误判成"没有认证"。
    if cfg.has_no_auth() {
        if frpx_common::util::is_loopback_addr(&cfg.bind_addr) {
            tracing::warn!(
                "未配置 token：任何人只要能连上 {}:{} 就能使用本服务端（当前只监听回环，仅本机可达）",
                cfg.bind_addr,
                cfg.frp_bind_port()
            );
        } else if cfg.bind_addr_explicitly_set {
            anyhow::ensure!(
                cfg.allow_insecure_no_auth,
                "未配置 token，却把 bind_addr 显式设成了对外地址 {}:{} —— \
                 这等于对外开放一个无认证的 frps：任何人都能连上来注册代理、\
                 申请公网端口，把你的服务器当成公共内网穿透节点。\n\
                 请三选一：① 配置 token（推荐）；\
                 ② 把 bind_addr 设成 127.0.0.1 只让本机访问；\
                 ③ 确实要这样跑就显式写 allow_insecure_no_auth = true（自担风险）。",
                cfg.bind_addr,
                cfg.frp_bind_port()
            );
            tracing::warn!(
                "已显式允许「无 token + 对外监听」：{}:{} 上任何人都能使用本服务端。\
                 仅在你确认网络层已隔离（安全组 / 防火墙 / 跳板机）时才这样跑。",
                cfg.bind_addr,
                cfg.frp_bind_port()
            );
        } else {
            // 出厂默认（用户没写过 bind_addr）：不拒绝启动，但把话说到位
            tracing::warn!(
                "未配置 token 且正在监听对外地址 {}:{}（默认值）—— \
                 任何人都能连上来注册代理、申请公网端口。\
                 若这台机器有公网入口，请务必配置 token（或用 [acl] 限制来源 IP）；\
                 纯内网使用可忽略本告警。",
                cfg.bind_addr,
                cfg.frp_bind_port()
            );
        }
    }
    Ok(())
}

/// 实际启用的 NLink QUIC 监听地址（与 startup.rs 的启用条件保持一致）。
///
/// 条件：`nlink.enable`、协商能力里含 `quic`、`quic_listen` 非空。只要启用了，
/// startup.rs 就会为 `nlink.quic_listen` 单独 bind 一个 UDP socket；它若与
/// 标准 QUIC / kcp / p2p 的 UDP 口同号，后 bind 的那个会 EADDRINUSE。
///
/// 地址格式与 startup.rs 一致（`SocketAddr`，如 `0.0.0.0:7000`）；格式不合法时
/// 在这里就报出来，`--check` 与真正启动同口径。
fn nlink_quic_listen_addr(cfg: &ServerConfig) -> Result<Option<std::net::SocketAddr>> {
    let enabled = cfg.nlink.enable
        && cfg
            .nlink
            .features()
            .active()
            .contains(frpx_common::nlink::CAP_QUIC);
    if !enabled {
        return Ok(None);
    }
    let raw = cfg.nlink.quic_listen.trim();
    if raw.is_empty() {
        return Ok(None);
    }
    let addr: std::net::SocketAddr = raw.parse().with_context(|| {
        format!("[nlink] quic_listen 不是合法地址：{raw:?}（应形如 0.0.0.0:7000）")
    })?;
    Ok((addr.port() != 0).then_some(addr))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> ServerConfig {
        ServerConfig::default()
    }

    #[test]
    fn default_config_passes_validation() {
        assert!(validate(&cfg()).is_ok());
    }

    /// Round 27：CLI 覆盖必须能重新应用到“重新读盘”的文件配置上，否则无关
    /// 编辑会把 CLI 的 dashboard 凭据 / log_level / bind 端口覆盖回文件值。
    #[test]
    fn cli_overrides_reapply_preserves_dashboard_auth_and_log_level() {
        let cli = Cli::try_parse_from([
            "frpx-server",
            "--dashboard-user",
            "cliuser",
            "--dashboard-pwd",
            "clipw",
            "--log-level",
            "debug",
            "--bind-port",
            "7100",
        ])
        .expect("解析 CLI flags");
        let file_before = ServerConfig {
            bind_addr: "127.0.0.1".into(),
            bind_port: Some(7000),
            dashboard_port: Some(7500),
            dashboard_user: "fileuser".into(),
            dashboard_pwd: "filepw".into(),
            log_level: "info".into(),
            ..Default::default()
        };
        let mut live = file_before.clone();
        apply_server_cli_flags(&mut live, &cli, false).expect("启动时应用 CLI flags");
        assert_eq!(live.log_level, "debug");
        assert_eq!(live.bind_port, Some(7100));
        assert_eq!(
            live.effective_dashboard_creds(),
            ("cliuser".into(), "clipw".into())
        );

        // 模拟一次无关编辑后的文件：log_level / 凭据都仍与 CLI 覆盖不同。
        let mut new = file_before;
        new.log_level = "warn".into();
        new.dashboard_user = "fileuser2".into();
        new.dashboard_pwd = "filepw2".into();
        reload_cli_overrides(&cli)(&mut new).expect("热重载时重新应用 CLI flags");
        assert_eq!(new.log_level, "debug");
        assert_eq!(new.bind_port, Some(7100));
        assert_eq!(
            new.effective_dashboard_creds(),
            ("cliuser".into(), "clipw".into())
        );

        let auth = Arc::new(std::sync::RwLock::new(Some((
            "cliuser".to_string(),
            "clipw".to_string(),
        ))));
        let pending = frpx_server::reload::apply_dynamic(&live, &new, None, &auth);
        assert!(
            pending.fields.is_empty(),
            "CLI 覆盖下无关编辑不得误报需重启：{:?}",
            pending.fields
        );
        assert!(pending.applied.is_empty());
        assert_eq!(
            auth.read().unwrap().clone(),
            Some(("cliuser".to_string(), "clipw".to_string())),
            "CLI 面板凭据不得被文件值覆盖"
        );
    }

    /// Round 27：HTTP.sys 显式 URL 前缀会先占端口，必须与 raw TCP 监听做预检冲突。
    #[cfg(target_os = "windows")]
    #[test]
    fn http_sys_explicit_prefix_collides_with_raw_listeners_in_validate() {
        let mut c = cfg();
        c.bind_addr = "127.0.0.1".into();
        c.metrics_server.addr = "127.0.0.1".into();
        c.metrics_server.port = 7501;
        c.http_sys.enable = true;
        c.http_sys.http_url_prefixes = vec!["http://127.0.0.1:7501/".into()];
        let e = validate(&c).expect_err("显式 HTTP.sys 前缀与 metricsServer 同号必须报冲突");
        let e = e.to_string();
        assert!(
            e.contains("httpSys.httpUrlPrefixes") && e.contains("metricsServer.port"),
            "冲突应点名两者：{e}"
        );

        // 通配前缀（+）同样会占住端口，即使 metrics 绑的是具体回环地址。
        c.http_sys.http_url_prefixes = vec!["http://+:7501/".into()];
        let e = validate(&c).expect_err("通配 HTTP.sys 前缀与 metricsServer 同号必须报冲突");
        assert!(e.to_string().contains("metricsServer.port"), "{e}");

        // 与同 scheme 的 vhostHTTPPort 同号是预期接管，不能误报。
        let mut c = cfg();
        c.bind_addr = "127.0.0.1".into();
        c.vhost_http_port = Some(7502);
        c.http_sys.http_url_prefixes = vec!["http://127.0.0.1:7502/".into()];
        assert!(
            validate(&c).is_ok(),
            "同 scheme vhost 端口的 HTTP.sys 接管不应误报：{:?}",
            validate(&c).err()
        );
    }

    /// Round 28：省略 `:port` 的显式前缀要按 scheme 折算默认端口（80 / 443），
    /// 否则 `http://127.0.0.1/` 这类前缀在冲突预检里被直接跳过。也覆盖
    /// `IP:port` / `Hostname:port` 两种写法的默认端口。
    #[cfg(target_os = "windows")]
    #[test]
    fn http_sys_explicit_prefix_defaults_to_scheme_port() {
        use super::parse_http_sys_explicit_prefix;

        assert_eq!(
            parse_http_sys_explicit_prefix("http://127.0.0.1/"),
            Some(("127.0.0.1".to_string(), 80))
        );
        assert_eq!(
            parse_http_sys_explicit_prefix("http://127.0.0.1"),
            Some(("127.0.0.1".to_string(), 80))
        );
        assert_eq!(
            parse_http_sys_explicit_prefix("https://[::1]/"),
            Some(("::1".to_string(), 443))
        );
        assert_eq!(
            parse_http_sys_explicit_prefix("https://localhost:8443/"),
            Some(("localhost".to_string(), 8443))
        );
        assert_eq!(
            parse_http_sys_explicit_prefix("http://127.0.0.1:7501/"),
            Some(("127.0.0.1".to_string(), 7501))
        );
        // 显式非法端口仍返回 None，由运行期 warning 处理。
        assert_eq!(parse_http_sys_explicit_prefix("http://127.0.0.1:0/"), None);
        assert_eq!(
            parse_http_sys_explicit_prefix("http://127.0.0.1:abc/"),
            None
        );
        assert_eq!(parse_http_sys_explicit_prefix("ftp://127.0.0.1/"), None);

        // 默认端口 80 的前缀必须能和 metricsServer 的 80 报冲突；否则
        // `--check` 会给绿灯，启动时 HTTP.sys 先占 80，metrics bind 才失败。
        let mut c = cfg();
        c.bind_addr = "127.0.0.1".into();
        c.metrics_server.addr = "127.0.0.1".into();
        c.metrics_server.port = 80;
        c.http_sys.enable = true;
        c.http_sys.http_url_prefixes = vec!["http://127.0.0.1/".into()];
        let e = validate(&c).expect_err("无端口 http 前缀（默认 80）必须与 metrics 80 冲突");
        assert!(e.to_string().contains("metricsServer.port"), "{e}");

        // 默认端口 443 亦然（https 前缀）。
        let mut c = cfg();
        c.bind_addr = "127.0.0.1".into();
        c.metrics_server.addr = "127.0.0.1".into();
        c.metrics_server.port = 443;
        c.http_sys.enable = true;
        c.http_sys.https_url_prefixes = vec!["https://127.0.0.1/".into()];
        let e = validate(&c).expect_err("无端口 https 前缀（默认 443）必须与 metrics 443 冲突");
        assert!(e.to_string().contains("metricsServer.port"), "{e}");
    }

    /// 官方 `frps verify -c <config>` 的 CLI 形状必须可用；它与 `--check`
    /// 落到同一个 `cli.check` 标志，且 `--allow-unsafe` 是 persistent flag，
    /// 写在子命令前后都应能解析。
    #[test]
    fn official_verify_subcommand_and_check_are_equivalent() {
        let verify = Cli::try_parse_from([
            "frpx-server",
            "verify",
            "--allow-unsafe",
            "TokenSourceExec",
            "-c",
            "server.toml",
        ])
        .expect("官方 frps verify 子命令应可解析");
        assert!(matches!(verify.command, Some(Command::Verify(_))));
        assert_eq!(
            verify.command.as_ref().and_then(|cmd| match cmd {
                Command::Verify(a) => a.config.clone(),
                _ => None,
            }),
            Some("server.toml".into())
        );
        assert_eq!(verify.allow_unsafe, vec!["TokenSourceExec".to_string()]);

        let old = Cli::try_parse_from(["frpx-server", "--check", "-c", "server.toml"])
            .expect("FrpX 原有 --check 仍可解析");
        assert!(old.check);
        assert!(old.command.is_none());

        let allow_before = Cli::try_parse_from([
            "frpx-server",
            "--allow-unsafe",
            "TokenSourceExec",
            "verify",
            "-c",
            "server.toml",
        ]);
        assert!(
            allow_before.is_ok(),
            "persistent --allow-unsafe 写在 verify 前也应可解析"
        );
    }

    /// Round 13/14：TCP 与 UDP 端口空间彼此独立 —— UDP 监听口与 TCP 控制端口
    /// 同号必须放行。官方 frps 完整示例就是 `bindPort = kcpBindPort = 7000`。
    /// 反过来，VirtualNet 是 TCP 监听器，与 bindPort 同号必须拦下。
    #[test]
    fn udp_ports_may_equal_tcp_control_port() {
        // 官方完整示例：bindPort = kcpBindPort = 7000（其余 UDP 口未启用）。
        let mut c = cfg();
        c.kcp_bind_port = Some(c.frp_bind_port());
        assert!(
            validate(&c).is_ok(),
            "同一数字端口可同时被 TCP 与 KCP 的 UDP 监听：{:?}",
            validate(&c).err()
        );

        // p2p / QUIC 同理：它们都是 UDP 口，与 TCP bindPort 同号不冲突。
        let mut c = cfg();
        c.p2p_port = Some(c.frp_bind_port());
        assert!(validate(&c).is_ok(), "p2p_port 与 TCP 控制端口同号应允许");

        let mut c = cfg();
        c.quic_bind_port = Some(c.frp_bind_port());
        assert!(
            validate(&c).is_ok(),
            "quic_bind_port 与 TCP 控制端口同号应允许"
        );
    }

    /// UDP 口之间仍然互斥：p2p / kcp / QUIC 任意两个同号都要在预检阶段拦住。
    #[test]
    fn udp_ports_must_not_collide_with_each_other() {
        let mut c = cfg();
        c.p2p_port = Some(7100);
        c.kcp_bind_port = Some(7100);
        let e = validate(&c).unwrap_err().to_string();
        assert!(
            e.contains("p2p_port") && e.contains("kcp_bind_port"),
            "p2p 与 kcp 同号要报出两个配置项：{e}"
        );

        let mut c = cfg();
        c.kcp_bind_port = Some(7200);
        c.quic_bind_port = Some(7200);
        let e = validate(&c).unwrap_err().to_string();
        assert!(
            e.contains("kcp_bind_port") && e.contains("quic_bind_port"),
            "kcp 与 QUIC 同号要报出两个配置项：{e}"
        );

        let mut c = cfg();
        c.p2p_port = Some(7300);
        c.quic_bind_port = Some(7300);
        let e = validate(&c).unwrap_err().to_string();
        assert!(
            e.contains("p2p_port") && e.contains("quic_bind_port"),
            "p2p 与 QUIC 同号要报出两个配置项：{e}"
        );
    }

    /// Round 13/14：QUIC 实际生效的 UDP 口也要纳入 UDP 冲突集合 ——
    /// `quic_bind_port` 配了就用它，否则 `transport_protocol = quic` 时
    /// 按 startup.rs 的旧行为占用 `bindPort` 的同名 UDP 口。
    #[test]
    fn quic_effective_udp_port_participates_in_udp_collision_check() {
        // transport_protocol = quic 且没配 quic_bind_port ⇒ 生效口 = bindPort。
        let mut c = cfg();
        c.transport_protocol = "quic".into();
        assert!(
            validate(&c).is_ok(),
            "只有 QUIC 自己占 bindPort/udp 时不应报冲突"
        );

        // 此时 kcp 也配成 bindPort ⇒ 两个 UDP 监听抢同一个口，必须拦下。
        let mut c = cfg();
        c.transport_protocol = "quic".into();
        c.kcp_bind_port = Some(c.frp_bind_port());
        let e = validate(&c).unwrap_err().to_string();
        assert!(
            e.contains("quic") && e.contains("kcp_bind_port"),
            "生效的 QUIC UDP 口与 kcp 冲突要报出来：{e}"
        );

        // 显式 `quicBindPort = 0` 等价于未配置（startup 用 `.filter(|p| *p > 0)`），
        // 此时 `transport_protocol = quic` 仍回落到 `bindPort/udp`；预检必须
        // 同口径把它算进去，否则 kcp 同号会通过 `--check` 再在 bind 时失败。
        let mut c = cfg();
        c.quic_bind_port = Some(0);
        c.transport_protocol = "quic".into();
        c.kcp_bind_port = Some(c.frp_bind_port());
        let e = validate(&c).unwrap_err().to_string();
        assert!(
            e.contains("quic") && e.contains("kcp_bind_port"),
            "quicBindPort=0 回落到 bindPort/udp 后与 kcp 冲突要拦：{e}"
        );

        // p2p 与生效 QUIC 口同号同样冲突。
        let mut c = cfg();
        c.transport_protocol = "quic".into();
        c.p2p_port = Some(c.frp_bind_port());
        let e = validate(&c).unwrap_err().to_string();
        assert!(e.contains("quic") && e.contains("p2p_port"), "{e}");

        // 独立 quic_bind_port：即使 transport_protocol 是 tcp 也会开 QUIC UDP 口。
        let mut c = cfg();
        c.quic_bind_port = Some(7100);
        c.kcp_bind_port = Some(7100);
        let e = validate(&c).unwrap_err().to_string();
        assert!(
            e.contains("quic_bind_port") && e.contains("kcp_bind_port"),
            "显式 quic_bind_port 与 kcp 冲突要拦：{e}"
        );

        // quic_bind_port 与 TCP bindPort 同号允许（UDP/TCP 独立）。
        let mut c = cfg();
        c.quic_bind_port = Some(c.frp_bind_port());
        assert!(
            validate(&c).is_ok(),
            "quic_bind_port 与 TCP bindPort 同号应允许"
        );
    }

    /// Round 14：VirtualNet 实际是 **TCP** 监听器（startup.rs 用
    /// `TcpListener::bind`），Round 13 把它塞进 UDP 集合是错的：
    /// * 它不能与 bindPort / 面板 / vhost / SSH / metrics 等 TCP 监听同号；
    /// * 它可以与 kcp / p2p / QUIC 这些 UDP 监听同号。
    #[test]
    fn vnet_is_tcp_and_collides_with_tcp_listeners_but_not_udp_ports() {
        fn expect_conflict(c: &ServerConfig, a: &str, b: &str) {
            let e = validate(c).expect_err("应报 TCP 端口冲突").to_string();
            assert!(
                e.contains(a) && e.contains(b),
                "错误应同时点名 {a} 与 {b}：{e}"
            );
        }

        // vnet == bindPort（顶层 vnet_port）
        let mut c = cfg();
        c.vnet_port = Some(c.frp_bind_port());
        expect_conflict(&c, "bind_port", "vnet_port");

        // vnet == bindPort（[vnet] serverPort 别名，vnet_listen_port 为准）
        let mut c = cfg();
        c.vnet.server_port = c.frp_bind_port();
        expect_conflict(&c, "bind_port", "vnet_port");

        // vnet == 面板（dashboard_port 与 [webServer] port 两种写法）
        let mut c = cfg();
        c.dashboard_port = Some(18101);
        c.vnet_port = Some(18101);
        expect_conflict(&c, "dashboard_port", "vnet_port");
        let mut c = cfg();
        // [webServer].addr 默认 127.0.0.1；要与默认 bindAddr 0.0.0.0 上的
        // vnet 同号冲突，需让面板也绑到 0.0.0.0。
        c.web_server.addr = "0.0.0.0".into();
        c.web_server.port = 18102;
        c.vnet_port = Some(18102);
        expect_conflict(&c, "dashboard_port", "vnet_port");

        // vnet == vhost（HTTP / HTTPS / tcpmux）
        let mut c = cfg();
        c.vhost_http_port = Some(18103);
        c.vnet_port = Some(18103);
        expect_conflict(&c, "vhost_http_port", "vnet_port");
        let mut c = cfg();
        c.vhost_https_port = Some(18104);
        c.vnet_port = Some(18104);
        expect_conflict(&c, "vhost_https_port", "vnet_port");
        let mut c = cfg();
        c.tcpmux_http_connect_port = Some(18105);
        c.vnet_port = Some(18105);
        expect_conflict(&c, "tcpmux_http_connect_port", "vnet_port");

        // vnet == SSH 网关 / metricsServer
        let mut c = cfg();
        c.ssh_tunnel_gateway.bind_port = 18106;
        c.vnet_port = Some(18106);
        expect_conflict(&c, "sshTunnelGateway.bindPort", "vnet_port");
        let mut c = cfg();
        // metricsServer.addr 默认 127.0.0.1；要与默认 bindAddr 0.0.0.0 同号
        // 冲突，需要先让 bind_addr 也是 127.0.0.1（不同地址同号是合法的）。
        c.bind_addr = "127.0.0.1".into();
        c.metrics_server.port = 18107;
        c.vnet_port = Some(18107);
        expect_conflict(&c, "metricsServer.port", "vnet_port");

        // TCP vnet 与 UDP 的 kcp / p2p / QUIC 同号是合法的。
        let mut c = cfg();
        c.kcp_bind_port = Some(18110);
        c.vnet_port = Some(18110);
        assert!(
            validate(&c).is_ok(),
            "vnet(TCP) 与 kcp(UDP) 同号应允许：{:?}",
            validate(&c).err()
        );
        let mut c = cfg();
        c.p2p_port = Some(18111);
        c.vnet_port = Some(18111);
        assert!(
            validate(&c).is_ok(),
            "vnet(TCP) 与 p2p(UDP) 同号应允许：{:?}",
            validate(&c).err()
        );
        let mut c = cfg();
        c.quic_bind_port = Some(18112);
        c.vnet_port = Some(18112);
        assert!(
            validate(&c).is_ok(),
            "vnet(TCP) 与 QUIC(UDP) 同号应允许：{:?}",
            validate(&c).err()
        );
    }

    /// Round 14：其余 TCP 监听口两两之间也要检查（原先只查了各自与
    /// bindPort，以及三个 vhost 端口彼此）。
    #[test]
    fn all_tcp_listeners_participate_in_collision_check() {
        fn expect_conflict(setup: impl FnOnce(&mut ServerConfig), a: &str, b: &str) {
            let mut c = cfg();
            // Round 15：冲突只在**同一地址**上成立。这里把所有监听地址
            // 统一成 127.0.0.1（否则 metrics 默认 127.0.0.1 与默认
            // bindAddr 0.0.0.0 同号是合法的，不再报冲突）。
            c.bind_addr = "127.0.0.1".into();
            c.proxy_bind_addr = "127.0.0.1".into();
            c.web_server.addr = "127.0.0.1".into();
            c.metrics_server.addr = "127.0.0.1".into();
            setup(&mut c);
            let e = validate(&c).expect_err("应报 TCP 端口冲突").to_string();
            assert!(
                e.contains(a) && e.contains(b),
                "错误应同时点名 {a} 与 {b}：{e}"
            );
        }

        // bindPort vs tcpmux / SSH / metrics
        // （HTTP/HTTPS vhost 与 bindPort 同号且地址相同时走官方 mux，允许；
        //   见单独测试 `http_https_vhost_may_mux_on_bind_port`。）
        expect_conflict(
            |c| c.tcpmux_http_connect_port = Some(c.frp_bind_port()),
            "bind_port",
            "tcpmux_http_connect_port",
        );
        expect_conflict(
            |c| c.ssh_tunnel_gateway.bind_port = i64::from(c.frp_bind_port()),
            "bind_port",
            "sshTunnelGateway.bindPort",
        );
        expect_conflict(
            |c| c.metrics_server.port = c.frp_bind_port(),
            "bind_port",
            "metricsServer.port",
        );

        // dashboard vs vhost / SSH / metrics
        expect_conflict(
            |c| {
                c.dashboard_port = Some(18301);
                c.vhost_http_port = Some(18301);
            },
            "dashboard_port",
            "vhost_http_port",
        );
        expect_conflict(
            |c| {
                c.web_server.port = 18302;
                c.vhost_https_port = Some(18302);
            },
            "dashboard_port",
            "vhost_https_port",
        );
        expect_conflict(
            |c| {
                c.dashboard_port = Some(18303);
                c.ssh_tunnel_gateway.bind_port = 18303;
            },
            "dashboard_port",
            "sshTunnelGateway.bindPort",
        );
        expect_conflict(
            |c| {
                c.dashboard_port = Some(18304);
                c.metrics_server.port = 18304;
            },
            "dashboard_port",
            "metricsServer.port",
        );

        // vhost vs metrics / SSH
        expect_conflict(
            |c| {
                c.vhost_http_port = Some(18305);
                c.metrics_server.port = 18305;
            },
            "vhost_http_port",
            "metricsServer.port",
        );
        expect_conflict(
            |c| {
                c.vhost_http_port = Some(18306);
                c.ssh_tunnel_gateway.bind_port = 18306;
            },
            "vhost_http_port",
            "sshTunnelGateway.bindPort",
        );
        expect_conflict(
            |c| {
                c.tcpmux_http_connect_port = Some(18307);
                c.metrics_server.port = 18307;
            },
            "tcpmux_http_connect_port",
            "metricsServer.port",
        );

        // metrics vs SSH
        expect_conflict(
            |c| {
                c.metrics_server.port = 18308;
                c.ssh_tunnel_gateway.bind_port = 18308;
            },
            "metricsServer.port",
            "sshTunnelGateway.bindPort",
        );
    }

    /// Round 15：与上游 `httpMuxOn` / `httpsMuxOn` 对齐 ——
    /// `bindAddr == proxyBindAddr` 且 `vhostHTTPPort` / `vhostHTTPSPort` 等于
    /// `bindPort` 时，vhost 复用到主监听端口上，**不能**按同端口冲突拒绝。
    /// tcpmux 上游不做 mux，仍按独立监听检查。
    #[test]
    fn http_https_vhost_may_mux_on_bind_port() {
        let mut c = cfg();
        c.bind_addr = "127.0.0.1".into();
        // proxyBindAddr 留空 ⇒ effective_proxy_bind_addr == bind_addr。
        c.vhost_http_port = Some(c.frp_bind_port());
        assert!(
            validate(&c).is_ok(),
            "HTTP vhost 与 bindPort 同号、同地址应允许 mux：{:?}",
            validate(&c).err()
        );
        c.vhost_https_port = Some(c.frp_bind_port());
        assert!(
            validate(&c).is_ok(),
            "HTTP + HTTPS 同时 mux 到 bindPort 应允许：{:?}",
            validate(&c).err()
        );
        // 显式写相同 proxyBindAddr 同样允许。
        c.proxy_bind_addr = "127.0.0.1".into();
        assert!(validate(&c).is_ok());

        // tcpmux 不参与 mux：同地址同号仍是冲突。
        let mut c = cfg();
        c.bind_addr = "127.0.0.1".into();
        c.tcpmux_http_connect_port = Some(c.frp_bind_port());
        let e = validate(&c)
            .expect_err("tcpmux 不参与 bindPort mux，应报冲突")
            .to_string();
        assert!(
            e.contains("bind_port") && e.contains("tcpmux_http_connect_port"),
            "{e}"
        );

        // 地址字符串不同（localhost vs 127.0.0.1）⇒ 不满足 mux 条件。
        // Round 21 extra：localhost 只占 resolver 的首个答案 —— Linux / WSL
        // 是 127.0.0.1，同号仍冲突；Windows / macOS / BSD 是 ::1，与
        // 127.0.0.1 是两个具体地址，同号可共存（真实 bind 见下方回归）。
        let mut c = cfg();
        c.bind_addr = "localhost".into();
        c.proxy_bind_addr = "127.0.0.1".into();
        c.vhost_http_port = Some(c.frp_bind_port());
        if localhost_bind_ip_on(current_bind_platform()).is_ipv4() {
            let e = validate(&c)
                .expect_err("localhost 解析到 127.0.0.1 时，同回环同号应冲突")
                .to_string();
            assert!(
                e.contains("bind_port") && e.contains("vhost_http_port"),
                "{e}"
            );
        } else {
            assert!(
                validate(&c).is_ok(),
                "localhost 解析到 ::1 时与 127.0.0.1 同号可分属两个回环族：{:?}",
                validate(&c).err()
            );
        }
    }

    /// Round 15：显式 `0` 的可选监听端口等价于不启用（不参与冲突）；直接
    /// 绕过解析构造的 `bindPort = Some(0)` 按官方 `Complete()` 折算为 7000，
    /// 与 `frp_bind_port()` / startup 的防御口径一致。
    #[test]
    fn explicit_zero_ports_are_disabled_and_bind_port_zero_defaults_7000() {
        let mut c = cfg();
        c.kcp_bind_port = Some(0);
        c.quic_bind_port = Some(0);
        c.p2p_port = Some(0);
        c.vhost_http_port = Some(0);
        c.vhost_https_port = Some(0);
        c.tcpmux_http_connect_port = Some(0);
        c.bind_port = Some(0);
        assert_eq!(c.frp_bind_port(), 7000);
        assert!(
            validate(&c).is_ok(),
            "显式 0 的可选端口不应参与冲突：{:?}",
            validate(&c).err()
        );
        // 0 → 7000 后与 bindPort 同号且地址相同 ⇒ 按 HTTP mux 允许。
        c.vhost_http_port = Some(7000);
        assert!(
            validate(&c).is_ok(),
            "bindPort=0 折算 7000 后与 vhostHTTPPort=7000 走 mux：{:?}",
            validate(&c).err()
        );
    }

    /// Round 15：不同绑定地址上的同号端口是合法配置（官方 frps 与 Round 14
    /// 之前的 FrpX 都能同时 bind）；只有同一地址（`localhost` 按其平台首答
    /// 地址参与比较，见 [`localhost_bind_ip_on`]）才报冲突。覆盖审计给出的
    /// 两个误拒样例与同地址反例。
    ///
    /// Round 17/18/19：本测试里的「通配 + 具体」都是 **TCP** 监听 —— Windows、
    /// WSL1、macOS/BSD 允许共存；原生 Linux / WSL2 冲突（WSL2 实测，mio 的
    /// `SO_REUSEADDR` 帮不了两个活监听）。UDP 没有 `SO_REUSEADDR`，平台规则
    /// 不同，见 `udp_wildcard_and_specific_same_port_follows_os_bind_semantics`。
    #[test]
    fn distinct_bind_addresses_may_share_port() {
        // bindAddr = 127.0.0.2，默认 metricsServer.addr = 127.0.0.1，同号。
        let mut c = cfg();
        c.bind_addr = "127.0.0.2".into();
        c.metrics_server.port = c.frp_bind_port();
        assert!(
            validate(&c).is_ok(),
            "控制端口 127.0.0.2 与 metrics 127.0.0.1 同号应允许：{:?}",
            validate(&c).err()
        );

        // bindAddr = 127.0.0.1，proxyBindAddr = 127.0.0.2，vhost 同 bindPort。
        let mut c = cfg();
        c.bind_addr = "127.0.0.1".into();
        c.proxy_bind_addr = "127.0.0.2".into();
        c.vhost_http_port = Some(c.frp_bind_port());
        assert!(
            validate(&c).is_ok(),
            "控制端口与 vhost 在不同地址上同号应允许：{:?}",
            validate(&c).err()
        );

        // 官方有效配置：vhost HTTP 绑 0.0.0.0:48331，面板绑 127.0.0.1:48331。
        let mut c = cfg();
        c.bind_addr = "127.0.0.1".into();
        c.proxy_bind_addr = "0.0.0.0".into();
        c.vhost_http_port = Some(48331);
        c.web_server.addr = "127.0.0.1".into();
        c.web_server.port = 48331;
        if wildcard_and_specific_can_coexist(ListenerTransport::Tcp) {
            assert!(
                validate(&c).is_ok(),
                "Windows / WSL1 / macOS / BSD 上通配 vhost 与回环面板同号应允许：{:?}",
                validate(&c).err()
            );
        } else {
            let e = validate(&c)
                .expect_err("原生 Linux / WSL2 上通配 vhost 与回环面板同号会 EADDRINUSE")
                .to_string();
            assert!(
                e.contains("dashboard_port") && e.contains("vhost_http_port"),
                "冲突应点名两个配置项：{e}"
            );
        }

        // 通配 bindAddr 0.0.0.0 与默认 metrics 127.0.0.1 同号：Windows / WSL1 /
        // macOS / BSD 允许；原生 Linux / WSL2 上两个活 listener 会 EADDRINUSE。
        let mut c = cfg();
        c.metrics_server.port = c.frp_bind_port();
        if wildcard_and_specific_can_coexist(ListenerTransport::Tcp) {
            assert!(
                validate(&c).is_ok(),
                "Windows / WSL1 / macOS / BSD 上通配控制端口与回环 metrics 同号应允许：{:?}",
                validate(&c).err()
            );
        } else {
            let e = validate(&c)
                .expect_err("原生 Linux / WSL2 上通配控制端口与回环 metrics 同号会 EADDRINUSE")
                .to_string();
            assert!(
                e.contains("bind_port") && e.contains("metricsServer.port"),
                "冲突应点名两个配置项：{e}"
            );
        }

        // 反例：同一地址上的 dashboard 与 vhost 同号仍必须拦住。
        let mut c = cfg();
        c.bind_addr = "127.0.0.1".into();
        c.proxy_bind_addr = "127.0.0.1".into();
        c.vhost_http_port = Some(48332);
        c.web_server.addr = "127.0.0.1".into();
        c.web_server.port = 48332;
        let e = validate(&c)
            .expect_err("同地址上的 dashboard/vhost 同号必须冲突")
            .to_string();
        assert!(
            e.contains("dashboard_port") && e.contains("vhost_http_port"),
            "{e}"
        );

        // 反例：两个通配监听同号必然冲突。
        let mut c = cfg();
        c.bind_addr = "0.0.0.0".into();
        c.proxy_bind_addr = "0.0.0.0".into();
        c.vhost_http_port = Some(48333);
        c.web_server.addr = "0.0.0.0".into();
        c.web_server.port = 48333;
        assert!(validate(&c).is_err(), "两个 0.0.0.0 监听同号必须冲突");

        // 反例：同绑定地址上的 bindPort 与 metrics 同号仍冲突。
        let mut c = cfg();
        c.bind_addr = "127.0.0.1".into();
        c.metrics_server.addr = "127.0.0.1".into();
        c.metrics_server.port = c.frp_bind_port();
        let e = validate(&c)
            .expect_err("同地址上的 control/metrics 同号必须冲突")
            .to_string();
        assert!(
            e.contains("bind_port") && e.contains("metricsServer.port"),
            "{e}"
        );
    }

    /// Round 16：不同具体地址上的同号 UDP 端口仍可共存（`127.0.0.1` vs
    /// `127.0.0.2`，Linux/Windows 实测），不能因为收紧通配规则把这类合法
    /// 配置误拒。
    #[test]
    fn udp_distinct_specific_addresses_may_share_port() {
        let mut c = cfg();
        c.bind_addr = "127.0.0.1".into();
        c.bind_port = Some(16_401);
        c.kcp_bind_port = Some(18420);
        c.nlink.enable = true;
        c.nlink.features = vec!["quic".into()];
        c.nlink.quic_listen = "127.0.0.2:18420".into();
        assert!(
            validate(&c).is_ok(),
            "不同具体地址（127.0.0.1 / 127.0.0.2）上的 UDP 同号应允许：{:?}",
            validate(&c).err()
        );
        for transport in [ListenerTransport::Tcp, ListenerTransport::Udp] {
            assert!(!bind_hosts_overlap("127.0.0.1", "127.0.0.2", transport));
            assert!(!bind_hosts_overlap("127.0.0.1", "::1", transport));
        }
    }

    /// Round 16/17/18/19/20：通配地址 + 同端口具体地址的 UDP 冲突规则按
    /// **平台 × 传输层 × bind 顺序** 区分。本用例都是 NLink QUIC（startup
    /// 先 bind）与 KCP（用 `bind_addr`，后 bind）搭同一端口：
    ///
    /// * Windows：两个方向都允许（Windows 默认不要求 `SO_REUSEADDR`）；
    /// * WSL1：只允许「具体 NLink 先、通配 bindAddr 后」（Round 20 实测
    ///   `127.0.0.1` → `0.0.0.0` 成功）；「通配 NLink 先、具体后」`EACCES`；
    /// * macOS / BSD / 原生 Linux / WSL2：两个方向都冲突（UDP 裸 bind，无
    ///   `SO_REUSEADDR`；macOS / Linux 的 `::` 还是双栈）。
    ///
    /// 复现配置：`bindAddr = 127.0.0.1, kcpBindPort = 18421` +
    /// `[nlink] enable = true, features = ["quic"], quic_listen = "0.0.0.0:18421"`。
    #[test]
    fn udp_wildcard_and_specific_same_port_follows_os_bind_semantics() {
        fn with_pair(bind_host: &str, quic_listen: &str, port: u16) -> ServerConfig {
            let mut c = cfg();
            c.bind_addr = bind_host.into();
            c.bind_port = Some(16_402);
            c.kcp_bind_port = Some(port);
            c.nlink.enable = true;
            c.nlink.features = vec!["quic".into()];
            c.nlink.quic_listen = quic_listen.into();
            c
        }

        let platform = current_bind_platform();

        // 通配 NLink QUIC（先 bind） + 具体 KCP（后 bind）：只有 Windows 允许。
        let c = with_pair("127.0.0.1", "0.0.0.0:18421", 18421);
        if platform == BindPlatform::Windows {
            assert!(
                validate(&c).is_ok(),
                "Windows 允许 UDP 通配 + 具体同端口：{:?}",
                validate(&c).err()
            );
        } else {
            let e = validate(&c)
                .expect_err(
                    "WSL1/Linux/macOS/BSD 上通配先 bind 会挡住同端口具体地址，预检必须报冲突",
                )
                .to_string();
            assert!(
                e.contains("nlink.quic_listen") && e.contains("kcp_bind_port"),
                "冲突应点名两个配置项：{e}"
            );
        }

        // 具体 NLink QUIC（先 bind） + 通配 bindAddr 上的 KCP（后 bind）：
        // Windows 与 WSL1 可以（WSL1 的 bind 顺序固定为 NLink 在前）；
        // Linux/WSL2/macOS/BSD 上反向也会 EADDRINUSE。
        let c = with_pair("0.0.0.0", "127.0.0.1:18422", 18422);
        if matches!(platform, BindPlatform::Windows | BindPlatform::Wsl1) {
            assert!(
                validate(&c).is_ok(),
                "Windows/WSL1 允许具体 NLink 先、通配 KCP 后：{:?}",
                validate(&c).err()
            );
        } else {
            let e = validate(&c)
                .expect_err("Linux/macOS/BSD 上具体先、通配后仍会 EADDRINUSE")
                .to_string();
            assert!(
                e.contains("nlink.quic_listen") && e.contains("kcp_bind_port"),
                "冲突应点名两个配置项：{e}"
            );
        }
    }

    /// Round 17/18/19/20：通配 + 同端口具体地址的规则按「平台 × 传输层 ×
    /// （WSL1 UDP 的）bind 顺序」区分。显式传入 `BindPlatform`，任意主机都能
    /// 断言全部分支；真实内核行为由后面的 `#[cfg(...)]` 真 bind 测试兜底。
    #[test]
    fn wildcard_overlap_follows_platform_bind_semantics() {
        use BindPlatform::{BsdV6Only, LinuxLike, MacOsLike, Windows, Wsl1};
        let tcp = ListenerTransport::Tcp;
        let udp = ListenerTransport::Udp;

        // TCP：Windows / WSL1 / macOS / BSD 两个方向都允许通配 + 具体；
        // 原生 Linux / WSL2 冲突（即使 mio 设了 SO_REUSEADDR）。
        for (platform, coexist) in [
            (Windows, true),
            (Wsl1, true),
            (MacOsLike, true),
            (BsdV6Only, true),
            (LinuxLike, false),
        ] {
            for (a, b) in [
                ("0.0.0.0", "127.0.0.1"),
                ("127.0.0.1", "0.0.0.0"),
                ("::", "::1"),
                ("::1", "::"),
                ("::", "127.0.0.1"),
                ("127.0.0.1", "::"),
                ("0.0.0.0", "localhost"),
                ("::", "localhost"),
            ] {
                assert_eq!(
                    bind_hosts_overlap_on(platform, a, b, tcp),
                    !coexist,
                    "{platform:?} TCP {a} -> {b} 与平台规则不符（coexist={coexist}）"
                );
            }
        }

        // UDP：Windows 两个方向都允许通配 + 具体（包括 `::` 与 IPv4）。
        for (a, b) in [
            ("0.0.0.0", "127.0.0.1"),
            ("127.0.0.1", "0.0.0.0"),
            ("::", "::1"),
            ("::1", "::"),
            ("::", "127.0.0.1"),
            ("127.0.0.1", "::"),
            ("::", "0.0.0.0"),
            ("0.0.0.0", "::"),
            ("0.0.0.0", "localhost"),
            ("::", "localhost"),
        ] {
            assert!(
                !bind_hosts_overlap_on(Windows, a, b, udp),
                "Windows UDP {a} -> {b} 应允许"
            );
        }

        // WSL1 UDP 是方向敏感的：具体先、通配后可以；通配先会占住后绑的
        // 具体地址。`0.0.0.0` 先、`::` 后也可以（Round 20 在 WSL1 实测）。
        for (earlier, later) in [
            ("127.0.0.1", "0.0.0.0"),
            ("::1", "::"),
            ("127.0.0.1", "::"),
            ("::1", "0.0.0.0"),
            ("0.0.0.0", "::"),
            // Round 21 extra：WSL1 的 localhost 解析到 127.0.0.1，属于“具体
            // 先、通配后”的合法方向。
            ("localhost", "0.0.0.0"),
            ("localhost", "::"),
        ] {
            assert!(
                !bind_hosts_overlap_on(Wsl1, earlier, later, udp),
                "WSL1 UDP {earlier} -> {later} 应允许（具体先、通配后）"
            );
        }
        for (earlier, later) in [
            ("0.0.0.0", "127.0.0.1"),
            ("0.0.0.0", "127.0.0.2"),
            ("::", "::1"),
            ("::", "127.0.0.1"),
            ("::", "0.0.0.0"),
            ("0.0.0.0", "localhost"),
            ("::", "localhost"),
        ] {
            assert!(
                bind_hosts_overlap_on(Wsl1, earlier, later, udp),
                "WSL1 UDP {earlier} -> {later} 应冲突（通配先 bind 挡住后绑地址）"
            );
        }

        // macOS / Linux（v6only=0）：同族通配 + 具体两个方向都冲突；`::`
        // 双栈连 IPv4 也占住。
        for platform in [MacOsLike, LinuxLike] {
            for (a, b) in [
                ("0.0.0.0", "127.0.0.1"),
                ("127.0.0.1", "0.0.0.0"),
                ("::", "::1"),
                ("::1", "::"),
                ("::", "0.0.0.0"),
                ("0.0.0.0", "::"),
                ("::", "127.0.0.1"),
                ("127.0.0.1", "::"),
                ("::", "localhost"),
                ("localhost", "::"),
            ] {
                assert!(
                    bind_hosts_overlap_on(platform, a, b, udp),
                    "{platform:?} UDP {a} -> {b} 应冲突"
                );
            }
        }
        // `0.0.0.0` 只覆盖 IPv4：macOS 的 localhost 是 ::1（不被 IPv4 通配
        // 覆盖，UDP 可与 ::1 同端口共存）；Linux 的 localhost 是 127.0.0.1
        // （被 0.0.0.0 覆盖，仍冲突）。
        for (a, b) in [("0.0.0.0", "localhost"), ("localhost", "0.0.0.0")] {
            assert!(
                bind_hosts_overlap_on(LinuxLike, a, b, udp),
                "Linux UDP {a} -> {b} 应冲突（localhost = 127.0.0.1）"
            );
            assert!(
                !bind_hosts_overlap_on(MacOsLike, a, b, udp),
                "macOS UDP {a} -> {b} 应允许（localhost = ::1，0.0.0.0 不覆盖）"
            );
        }

        // FreeBSD / NetBSD / OpenBSD / DragonFly（v6only=1）：`::` 只占 IPv6，
        // 可与 IPv4 通配地址、IPv4 具体地址同端口共存（两个方向都可以）。
        for (a, b) in [
            ("0.0.0.0", "::"),
            ("::", "0.0.0.0"),
            ("::", "127.0.0.1"),
            ("127.0.0.1", "::"),
            ("0.0.0.0", "::1"),
            ("::1", "0.0.0.0"),
            ("127.0.0.1", "::1"),
            // Round 21 extra：BSD 的 localhost 是 ::1，IPv4 通配不覆盖它。
            ("0.0.0.0", "localhost"),
            ("localhost", "0.0.0.0"),
        ] {
            assert!(
                !bind_hosts_overlap_on(BsdV6Only, a, b, udp),
                "BSD v6only=1 UDP {a} -> {b} 应允许（:: 只占 IPv6）"
            );
        }
        for (a, b) in [
            ("0.0.0.0", "127.0.0.1"),
            ("127.0.0.1", "0.0.0.0"),
            ("::", "::1"),
            ("::1", "::"),
            ("::", "localhost"),
            ("localhost", "::"),
        ] {
            assert!(
                bind_hosts_overlap_on(BsdV6Only, a, b, udp),
                "BSD v6only=1 UDP 同族 {a} -> {b} 应冲突（UDP 无 SO_REUSEADDR）"
            );
        }

        // 所有平台：`0.0.0.0` 不覆盖 IPv6 具体地址；不同具体 IP 不冲突；
        // 同一地址 / 同通配仍然冲突。
        for platform in [Windows, Wsl1, MacOsLike, BsdV6Only, LinuxLike] {
            for transport in [tcp, udp] {
                assert!(!bind_hosts_overlap_on(
                    platform, "0.0.0.0", "::1", transport
                ));
                assert!(!bind_hosts_overlap_on(
                    platform, "::1", "0.0.0.0", transport
                ));
                assert!(!bind_hosts_overlap_on(
                    platform,
                    "127.0.0.1",
                    "127.0.0.2",
                    transport
                ));
                assert!(!bind_hosts_overlap_on(
                    platform,
                    "127.0.0.1",
                    "::1",
                    transport
                ));
                assert!(bind_hosts_overlap_on(
                    platform, "0.0.0.0", "0.0.0.0", transport
                ));
                assert!(bind_hosts_overlap_on(platform, "::", "::", transport));
                assert!(bind_hosts_overlap_on(
                    platform,
                    "127.0.0.1",
                    "127.0.0.1",
                    transport
                ));
            }
        }
    }

    /// Round 21 extra：`localhost` 只占用平台 resolver 的首个答案，不再与任意
    /// 回环地址等同。Windows / macOS / BSD 上首答是 `::1`，所以同端口的
    /// `127.0.0.1` 是另一个具体地址、可以共存；Linux / WSL1 / WSL2 上首答是
    /// `127.0.0.1`，同端口的 `::1` 可以共存。`localhost` 与首答地址（及它
    /// 自己）仍必须冲突，保证真正同地址的配置不被放行。
    #[test]
    fn localhost_matches_only_first_resolved_loopback_address() {
        use BindPlatform::{BsdV6Only, LinuxLike, MacOsLike, Windows, Wsl1};
        let ipv4: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        let ipv6: std::net::IpAddr = "::1".parse().unwrap();
        for (platform, first) in [
            (Windows, ipv6),
            (MacOsLike, ipv6),
            (BsdV6Only, ipv6),
            (Wsl1, ipv4),
            (LinuxLike, ipv4),
        ] {
            assert_eq!(localhost_bind_ip_on(platform), first);
            for transport in [ListenerTransport::Tcp, ListenerTransport::Udp] {
                // 与首答地址同一个具体地址、或同名 ⇒ 仍冲突。
                assert!(bind_hosts_overlap_on(
                    platform,
                    "localhost",
                    &first.to_string(),
                    transport
                ));
                assert!(bind_hosts_overlap_on(
                    platform,
                    &first.to_string(),
                    "localhost",
                    transport
                ));
                assert!(bind_hosts_overlap_on(
                    platform,
                    "localhost",
                    "localhost",
                    transport
                ));
                // 归一化后仍是 localhost（大小写不敏感）。
                assert!(bind_hosts_overlap_on(
                    platform,
                    "LOCALHOST",
                    "localhost",
                    transport
                ));
                // 另一个回环族不共享具体地址 ⇒ 不冲突。
                let other = if first.is_ipv4() { ipv6 } else { ipv4 };
                assert!(!bind_hosts_overlap_on(
                    platform,
                    "localhost",
                    &other.to_string(),
                    transport
                ));
                assert!(!bind_hosts_overlap_on(
                    platform,
                    &other.to_string(),
                    "localhost",
                    transport
                ));
                // 同族其它地址也不冲突：localhost 从来不是 127.0.0.2。
                assert!(!bind_hosts_overlap_on(
                    platform,
                    "localhost",
                    "127.0.0.2",
                    transport
                ));
                assert!(!bind_hosts_overlap_on(
                    platform,
                    "127.0.0.2",
                    "localhost",
                    transport
                ));
            }
        }

        // 固定审计给出的两个 Windows 对抗样例：localhost + 127.0.0.1 同号
        // 必须放行；localhost + ::1 / localhost 同号仍必须拦住。
        for transport in [ListenerTransport::Tcp, ListenerTransport::Udp] {
            assert!(!bind_hosts_overlap_on(
                Windows,
                "localhost",
                "127.0.0.1",
                transport
            ));
            assert!(!bind_hosts_overlap_on(
                Windows,
                "127.0.0.1",
                "localhost",
                transport
            ));
            assert!(bind_hosts_overlap_on(
                Windows,
                "localhost",
                "::1",
                transport
            ));
            assert!(bind_hosts_overlap_on(
                Windows,
                "::1",
                "localhost",
                transport
            ));
        }
        // Linux / WSL：localhost 是 127.0.0.1，与 127.0.0.2 可共存，
        // 与 127.0.0.1 冲突。
        for platform in [Wsl1, LinuxLike] {
            for transport in [ListenerTransport::Tcp, ListenerTransport::Udp] {
                assert!(bind_hosts_overlap_on(
                    platform,
                    "localhost",
                    "127.0.0.1",
                    transport
                ));
                assert!(bind_hosts_overlap_on(
                    platform,
                    "127.0.0.1",
                    "localhost",
                    transport
                ));
                assert!(!bind_hosts_overlap_on(
                    platform,
                    "localhost",
                    "127.0.0.2",
                    transport
                ));
                assert!(!bind_hosts_overlap_on(
                    platform,
                    "localhost",
                    "::1",
                    transport
                ));
            }
        }
    }

    /// Round 21 extra：`validate()` 的端口冲突判定与解析首答同口径 ——
    /// `bindAddr = localhost` 与同端口的 metrics / vhost 监听只有落在首答
    /// 地址上才报冲突；落在另一个回环族上的等价配置必须放行。
    #[test]
    fn localhost_validation_keeps_same_address_conflicts_and_allows_other_family() {
        let first = localhost_bind_ip_on(current_bind_platform());
        let other = if first.is_ipv4() { "::1" } else { "127.0.0.1" };

        // metrics：与 localhost 首答同地址同号 ⇒ 冲突。
        let mut c = cfg();
        c.bind_addr = "localhost".into();
        c.metrics_server.addr = first.to_string();
        c.metrics_server.port = c.frp_bind_port();
        let e = validate(&c)
            .expect_err("localhost 与首答地址上的 metrics 同号必须冲突")
            .to_string();
        assert!(
            e.contains("bind_port") && e.contains("metricsServer.port"),
            "冲突应点名 bind_port 与 metricsServer.port：{e}"
        );

        // metrics：另一个回环族同号 ⇒ 允许。
        let mut c = cfg();
        c.bind_addr = "localhost".into();
        c.metrics_server.addr = other.into();
        c.metrics_server.port = c.frp_bind_port();
        assert!(
            validate(&c).is_ok(),
            "localhost 与另一个回环族 {other} 同号应允许：{:?}",
            validate(&c).err()
        );

        // vhost：同首答地址同号（非 mux）⇒ 冲突。
        let mut c = cfg();
        c.bind_addr = "localhost".into();
        c.proxy_bind_addr = first.to_string();
        c.vhost_http_port = Some(c.frp_bind_port());
        let e = validate(&c)
            .expect_err("localhost 与首答地址上的 vhost 同号必须冲突")
            .to_string();
        assert!(
            e.contains("bind_port") && e.contains("vhost_http_port"),
            "冲突应点名 bind_port 与 vhost_http_port：{e}"
        );

        // vhost：另一个回环族同号 ⇒ 允许。
        let mut c = cfg();
        c.bind_addr = "localhost".into();
        c.proxy_bind_addr = other.into();
        c.vhost_http_port = Some(c.frp_bind_port());
        assert!(
            validate(&c).is_ok(),
            "localhost 与另一个回环族 {other} 的 vhost 同号应允许：{:?}",
            validate(&c).err()
        );

        // localhost 从不解析到 127.0.0.2，任何平台都不与它冲突。
        let mut c = cfg();
        c.bind_addr = "localhost".into();
        c.metrics_server.addr = "127.0.0.2".into();
        c.metrics_server.port = c.frp_bind_port();
        assert!(
            validate(&c).is_ok(),
            "localhost 与 127.0.0.2 同号应允许：{:?}",
            validate(&c).err()
        );
    }

    /// Round 18/20：WSL1 的 kernel release 识别 —— WSL1 是 `...-Microsoft`，WSL2
    /// 是 `...-microsoft-standard-WSL2`（更老的 WSL2 内核也带
    /// `microsoft-standard`），原生 Linux 不含 `microsoft`。只有 WSL1 沿用
    /// Windows 套接字栈：TCP 两个方向都允许通配 + 具体；UDP 没有
    /// `SO_REUSEADDR` 且 bind 顺序敏感（见 [`bind_hosts_overlap_on`]）。
    #[test]
    fn wsl1_kernel_release_detection() {
        for release in [
            "4.4.0-26100-Microsoft\n",
            "4.4.0-19041-Microsoft",
            "4.4.0-17763-Microsoft\n",
        ] {
            assert!(kernel_release_is_wsl1(release), "{release:?} 应判为 WSL1");
        }
        for release in [
            "6.18.54.1-microsoft-standard-WSL2\n",
            "5.15.153.1-microsoft-standard-WSL2",
            "5.4.72-microsoft-standard-WSL2",
            "4.19.104-microsoft-standard",
            "6.8.0-31-generic",
            "",
        ] {
            assert!(
                !kernel_release_is_wsl1(release),
                "{release:?} 不应判为 WSL1"
            );
        }
    }

    /// Round 19/20：规则表必须是「平台 × 传输层」二维的 —— 审计发现旧实现把
    /// TCP 的 `SO_REUSEADDR` 宽松结论套给了 UDP。显式传入平台，因此在任意
    /// 主机上都能把 Windows / WSL1 / macOS / BSD / Linux 的分支一起断言掉。
    #[test]
    fn wildcard_coexist_matrix_is_transport_aware() {
        use BindPlatform::{BsdV6Only, LinuxLike, MacOsLike, Windows, Wsl1};
        for (platform, tcp_ok, udp_ok) in [
            (Windows, true, true),
            // WSL1 的 TCP listener 带 SO_REUSEADDR（mio 设），UDP 是裸 bind 且
            // 顺序敏感：只有「具体先、通配后」可以，不是无条件共存。
            (Wsl1, true, false),
            // macOS：TCP 有 SO_REUSEADDR；UDP 没有，且默认 v6only=0。
            (MacOsLike, true, false),
            // *BSD：TCP 有 SO_REUSEADDR；UDP 没有，默认 v6only=1。
            (BsdV6Only, true, false),
            // 原生 Linux / WSL2：TCP 两个活 listener 也 EADDRINUSE，UDP 同理。
            (LinuxLike, false, false),
        ] {
            assert_eq!(
                wildcard_and_specific_can_coexist_on(platform, ListenerTransport::Tcp),
                tcp_ok,
                "{platform:?} TCP 通配 + 具体共存规则不对"
            );
            assert_eq!(
                wildcard_and_specific_can_coexist_on(platform, ListenerTransport::Udp),
                udp_ok,
                "{platform:?} UDP 通配 + 具体共存规则不对"
            );
        }
    }

    /// Round 18/19/20（macOS/BSD）：**TCP** 上 `SO_REUSEADDR` 允许通配 + 具体
    /// 同端口共存；**UDP** 监听没有 `SO_REUSEADDR`（mio 只给 TCP 设），同族
    /// 通配 + 具体同端口会冲突。跨族（`0.0.0.0` vs `::`、`::` vs IPv4 具体）
    /// 取决于默认 v6only：macOS/iOS（0，双栈）冲突，*BSD（1）可共存。
    #[cfg(all(
        unix,
        any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "openbsd",
            target_os = "dragonfly"
        )
    ))]
    #[test]
    fn macos_and_bsd_allow_tcp_wildcard_but_not_udp_same_family_same_port() {
        let tcp = ListenerTransport::Tcp;
        let udp = ListenerTransport::Udp;
        assert!(wildcard_and_specific_can_coexist(tcp));
        assert!(
            !wildcard_and_specific_can_coexist(udp),
            "macOS/BSD 的 UDP 监听没设 SO_REUSEADDR，不能沿用 TCP 的宽松规则"
        );
        for (a, b) in [
            ("0.0.0.0", "127.0.0.1"),
            ("127.0.0.1", "0.0.0.0"),
            ("::", "::1"),
            ("::1", "::"),
        ] {
            assert!(
                !bind_hosts_overlap(a, b, tcp),
                "macOS/BSD TCP {a} vs {b} 应允许"
            );
            assert!(
                bind_hosts_overlap(a, b, udp),
                "macOS/BSD UDP 同族 {a} vs {b} 应冲突（UDP socket 无 SO_REUSEADDR）"
            );
        }

        // 跨族：macOS/iOS 的 `::` 双栈会占住 IPv4；*BSD 默认 v6only=1，
        // `::` 只占 IPv6，可与 IPv4 通配 / 具体地址共存（两个方向都看）。
        let bsd_v6only = cfg!(any(
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "openbsd",
            target_os = "dragonfly"
        ));
        for (a, b) in [
            ("0.0.0.0", "::"),
            ("::", "0.0.0.0"),
            ("::", "127.0.0.1"),
            ("127.0.0.1", "::"),
        ] {
            assert_eq!(
                bind_hosts_overlap(a, b, udp),
                !bsd_v6only,
                "macOS/BSD UDP 跨族 {a} -> {b}：通配 :: 在 BSD v6only=1 允许共存，macOS 双栈冲突"
            );
        }
        // `0.0.0.0` 只占 IPv4，不覆盖 IPv6 具体地址 `::1`；macOS 与 BSD 都允许。
        for (a, b) in [("0.0.0.0", "::1"), ("::1", "0.0.0.0")] {
            assert!(
                !bind_hosts_overlap(a, b, udp),
                "macOS/BSD UDP 跨族 {a} -> {b}：IPv4 通配不覆盖 IPv6 具体地址"
            );
        }
    }

    /// Round 20：把 v6only=1 的 BSD 与 macOS 分开 —— `0.0.0.0` + `[::]`
    /// （以及 `::` + IPv4 具体地址）在 FreeBSD / NetBSD / OpenBSD / DragonFly
    /// 上可同端口共存，在 macOS（XNU `ip6_v6only=0`）上仍是冲突。纯函数
    /// 断言，任意主机都能跑；真实内核 bind 由下面的 cfg 用例覆盖。
    #[test]
    fn bsd_v6only_platforms_allow_distinct_wildcard_families_but_macos_does_not() {
        use BindPlatform::{BsdV6Only, MacOsLike};
        let udp = ListenerTransport::Udp;
        for (a, b) in [
            ("0.0.0.0", "::"),
            ("::", "0.0.0.0"),
            ("::", "127.0.0.1"),
            ("127.0.0.1", "::"),
        ] {
            assert!(
                !bind_hosts_overlap_on(BsdV6Only, a, b, udp),
                "FreeBSD/NetBSD 等 v6only=1 的 BSD 上 UDP {a} -> {b} 应允许"
            );
            assert!(
                bind_hosts_overlap_on(MacOsLike, a, b, udp),
                "macOS（v6only=0）上 UDP {a} -> {b} 应冲突"
            );
        }
        // `0.0.0.0` 不覆盖 IPv6 具体地址：macOS 与 BSD 都允许。
        for (a, b) in [("0.0.0.0", "::1"), ("::1", "0.0.0.0")] {
            assert!(!bind_hosts_overlap_on(BsdV6Only, a, b, udp));
            assert!(!bind_hosts_overlap_on(MacOsLike, a, b, udp));
        }
        for platform in [BsdV6Only, MacOsLike] {
            for (a, b) in [
                ("0.0.0.0", "127.0.0.1"),
                ("127.0.0.1", "0.0.0.0"),
                ("::", "::1"),
                ("::1", "::"),
            ] {
                assert!(
                    bind_hosts_overlap_on(platform, a, b, udp),
                    "{platform:?} UDP 同族 {a} -> {b} 应冲突（UDP 无 SO_REUSEADDR）"
                );
            }
        }
    }

    /// Round 20（FreeBSD / NetBSD / OpenBSD / DragonFly）：默认 v6only=1，
    /// 真实 UDP bind 两个方向都能让 IPv4 / IPv6 通配同端口共存；`::` 与
    /// IPv4 具体地址也能共存。用真实内核验证 `BsdV6Only` 规则不是凭空放宽。
    #[cfg(all(
        unix,
        any(
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "openbsd",
            target_os = "dragonfly"
        )
    ))]
    #[tokio::test]
    async fn bsd_v6only_wildcard_families_really_coexist() {
        // 0.0.0.0 先、:: 后。
        let first = tokio::net::UdpSocket::bind("0.0.0.0:0").await.unwrap();
        let port = first.local_addr().unwrap().port();
        let second = tokio::net::UdpSocket::bind(("::", port))
            .await
            .expect("BSD v6only=1：0.0.0.0 已 bind 时 :: 同端口应可 bind");
        drop((first, second));

        // :: 先、0.0.0.0 后。
        let first = tokio::net::UdpSocket::bind("[::]:0").await.unwrap();
        let port = first.local_addr().unwrap().port();
        let second = tokio::net::UdpSocket::bind(("0.0.0.0", port))
            .await
            .expect("BSD v6only=1：:: 已 bind 时 0.0.0.0 同端口应可 bind");
        drop((first, second));

        // :: 与 IPv4 具体地址。
        let first = tokio::net::UdpSocket::bind("[::]:0").await.unwrap();
        let port = first.local_addr().unwrap().port();
        let second = tokio::net::UdpSocket::bind(("127.0.0.1", port))
            .await
            .expect("BSD v6only=1：:: 已 bind 时 127.0.0.1 同端口应可 bind");
        drop((first, second));

        // 同族通配 + 具体仍冲突（UDP 无 SO_REUSEADDR）。
        let first = tokio::net::UdpSocket::bind("0.0.0.0:0").await.unwrap();
        let port = first.local_addr().unwrap().port();
        let err = tokio::net::UdpSocket::bind(("127.0.0.1", port))
            .await
            .expect_err("BSD 上 UDP 0.0.0.0 已 bind 时 127.0.0.1 同端口应冲突");
        assert_eq!(err.kind(), std::io::ErrorKind::AddrInUse);
        drop(first);

        // 预检同口径：IPv4 通配 bindAddr + IPv6 通配 NLink 同端口应放行。
        let mut c = cfg();
        c.bind_addr = "0.0.0.0".into();
        c.bind_port = Some(16_500);
        c.kcp_bind_port = Some(18_431);
        c.nlink.enable = true;
        c.nlink.features = vec!["quic".into()];
        c.nlink.quic_listen = "[::]:18431".into();
        assert!(
            validate(&c).is_ok(),
            "BSD v6only=1 上 0.0.0.0 与 [::] 同端口应允许：{:?}",
            validate(&c).err()
        );
    }

    /// Round 20（macOS / iOS）：XNU 默认 `ip6_v6only=0`，`::` 双栈会占住
    /// IPv4，所以与 Linux 一样，`0.0.0.0` + `[::]` 同端口仍必须报冲突。
    #[cfg(all(unix, any(target_os = "macos", target_os = "ios")))]
    #[test]
    fn macos_dual_stack_wildcard_families_still_conflict() {
        let mut c = cfg();
        c.bind_addr = "0.0.0.0".into();
        c.bind_port = Some(16_501);
        c.kcp_bind_port = Some(18_432);
        c.nlink.enable = true;
        c.nlink.features = vec!["quic".into()];
        c.nlink.quic_listen = "[::]:18432".into();
        let e = validate(&c)
            .expect_err("macOS 的 :: 是双栈，与 0.0.0.0 同端口应冲突")
            .to_string();
        assert!(
            e.contains("nlink.quic_listen") && e.contains("kcp_bind_port"),
            "冲突应点名两个配置项：{e}"
        );
    }

    /// Round 17/18（Unix，**TCP**）：`--check` 对「通配 vhost / metrics + 同端口
    /// 具体地址」必须跟当前 Unix 内核一致：
    ///
    /// * 原生 Linux / WSL2：两个活 listener 同端口会 `EADDRINUSE`，必须在 bind
    ///   前拒绝（Round 17 在 WSL2 kernel 6.18 实测 TCP listener 也如此）；
    /// * WSL1（Windows 套接字栈）与 macOS/BSD：`SO_REUSEADDR` 语义允许共存，
    ///   不能误拒（Round 18 在 WSL1 实测，macOS/BSD 见各自的真 bind 测试）。
    #[cfg(unix)]
    #[test]
    fn unix_tcp_wildcard_and_specific_same_port_follows_os_bind_semantics() {
        let coexist = wildcard_and_specific_can_coexist(ListenerTransport::Tcp);

        // 审计 fixture 1：loopback 控制端口 + 通配 vhost 同号。
        let mut c = cfg();
        c.bind_addr = "127.0.0.1".into();
        c.proxy_bind_addr = "0.0.0.0".into();
        c.vhost_http_port = Some(c.frp_bind_port());
        if coexist {
            assert!(
                validate(&c).is_ok(),
                "WSL1/macOS/BSD 允许通配 vhost + 具体控制端口同号：{:?}",
                validate(&c).err()
            );
        } else {
            let e = validate(&c)
                .expect_err("Linux TCP 通配 vhost + 具体控制端口同号会 EADDRINUSE")
                .to_string();
            assert!(
                e.contains("bind_port") && e.contains("vhost_http_port"),
                "冲突应点名两个配置项：{e}"
            );
        }

        // 审计 fixture 2：通配控制端口 0.0.0.0 + 回环 metrics 同号。
        let mut c = cfg();
        c.metrics_server.port = c.frp_bind_port();
        if coexist {
            assert!(
                validate(&c).is_ok(),
                "WSL1/macOS/BSD 允许通配控制端口 + 回环 metrics 同号：{:?}",
                validate(&c).err()
            );
        } else {
            let e = validate(&c)
                .expect_err("Linux TCP 通配控制端口 + 回环 metrics 同号会 EADDRINUSE")
                .to_string();
            assert!(
                e.contains("bind_port") && e.contains("metricsServer.port"),
                "冲突应点名两个配置项：{e}"
            );
        }

        // 审计 fixture 3：loopback 控制端口 + 通配 vhost 与回环面板同号。
        let mut c = cfg();
        c.bind_addr = "127.0.0.1".into();
        c.proxy_bind_addr = "0.0.0.0".into();
        c.vhost_http_port = Some(48312);
        c.web_server.addr = "127.0.0.1".into();
        c.web_server.port = 48312;
        if coexist {
            assert!(
                validate(&c).is_ok(),
                "WSL1/macOS/BSD 允许通配 vhost + 回环面板同号：{:?}",
                validate(&c).err()
            );
        } else {
            let e = validate(&c)
                .expect_err("Linux TCP 通配 vhost + 回环面板同号会 EADDRINUSE")
                .to_string();
            assert!(
                e.contains("dashboard_port") && e.contains("vhost_http_port"),
                "冲突应点名两个配置项：{e}"
            );
        }
    }

    /// Round 17/18（Linux，TCP）：真实内核 bind 回归 —— 按 `/proc/sys/kernel/osrelease`
    /// 区分 WSL1 与原生 Linux/WSL2：
    ///
    /// * 原生 Linux / WSL2：`0.0.0.0:P` 与 `127.0.0.1:P` 两个方向都不能同时
    ///   listen（即使 mio 设了 `SO_REUSEADDR`），而 `0.0.0.0` 与 `[::1]` 可共存；
    /// * WSL1：走 Windows 套接字栈，两个方向都能同时 listen（Round 18 实测），
    ///   预检必须放行。
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn linux_tcp_wildcard_vs_specific_same_port_matches_runtime_kernel() {
        if linux_running_on_wsl1() {
            let first = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
            let port = first.local_addr().unwrap().port();
            let second = tokio::net::TcpListener::bind(("127.0.0.1", port))
                .await
                .expect("WSL1 上 0.0.0.0 已监听时 127.0.0.1 同端口应可 bind");
            drop((first, second));

            let first = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = first.local_addr().unwrap().port();
            let second = tokio::net::TcpListener::bind(("0.0.0.0", port))
                .await
                .expect("WSL1 上 127.0.0.1 已监听时 0.0.0.0 同端口应可 bind");
            drop((first, second));
            return;
        }

        // 通配先 bind，再 bind 具体：EADDRINUSE。
        let first = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
        let port = first.local_addr().unwrap().port();
        let err = tokio::net::TcpListener::bind(("127.0.0.1", port))
            .await
            .expect_err("0.0.0.0 已监听时 127.0.0.1 同端口应 EADDRINUSE");
        assert_eq!(err.kind(), std::io::ErrorKind::AddrInUse);
        drop(first);

        // 具体先 bind，再 bind 通配：同样 EADDRINUSE（Round 16 以为这里能成功）。
        let first = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = first.local_addr().unwrap().port();
        let err = tokio::net::TcpListener::bind(("0.0.0.0", port))
            .await
            .expect_err("127.0.0.1 已监听时 0.0.0.0 同端口应 EADDRINUSE");
        assert_eq!(err.kind(), std::io::ErrorKind::AddrInUse);
        drop(first);

        // 对照：0.0.0.0 不覆盖 IPv6 具体地址，两个方向都能 bind。
        let first = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
        let port = first.local_addr().unwrap().port();
        let v6 = tokio::net::TcpListener::bind(("::1", port)).await;
        match v6 {
            Ok(v6) => drop(v6),
            Err(e) => panic!("0.0.0.0 与 [::1] 同端口应可共存：{e}"),
        }
        drop(first);
    }

    /// Round 19/20（Linux）：当前 Linux 主机上的规则必须与真实内核一致 ——
    /// WSL1 的 **TCP** 允许通配 + 具体共存，**UDP** 则只允许「具体先、通配
    /// 后」（UDP socket 没有 `SO_REUSEADDR`，WSL1 的 Windows 套接字栈反向会
    /// `EACCES`）；WSL2 / 原生 Linux 上同族通配 + 具体两个方向都冲突。
    #[cfg(target_os = "linux")]
    #[test]
    fn linux_tcp_and_udp_wildcard_rules_differ_where_mio_sets_reuseaddr() {
        let is_wsl1 = linux_running_on_wsl1();
        assert_eq!(
            current_bind_platform(),
            if is_wsl1 {
                BindPlatform::Wsl1
            } else {
                BindPlatform::LinuxLike
            }
        );
        assert_eq!(
            wildcard_and_specific_can_coexist(ListenerTransport::Tcp),
            is_wsl1,
            "Linux TCP：只有 WSL1（SO_REUSEADDR 生效）允许通配 + 具体共存"
        );
        assert!(
            !wildcard_and_specific_can_coexist(ListenerTransport::Udp),
            "UDP 监听无 SO_REUSEADDR，不是无条件允许通配 + 具体（WSL1 仅具体先可以）"
        );

        let udp = ListenerTransport::Udp;
        if is_wsl1 {
            // Round 20 WSL1 实测：具体先、通配后可以；通配先会挡住具体后。
            assert!(!bind_hosts_overlap("127.0.0.1", "0.0.0.0", udp));
            assert!(!bind_hosts_overlap("::1", "::", udp));
            assert!(!bind_hosts_overlap("127.0.0.1", "::", udp));
            assert!(!bind_hosts_overlap("::1", "0.0.0.0", udp));
            assert!(!bind_hosts_overlap("0.0.0.0", "::", udp));
            assert!(bind_hosts_overlap("0.0.0.0", "127.0.0.1", udp));
            assert!(bind_hosts_overlap("::", "::1", udp));
            assert!(bind_hosts_overlap("::", "127.0.0.1", udp));
            assert!(bind_hosts_overlap("::", "0.0.0.0", udp));
        } else {
            // 原生 Linux / WSL2（v6only=0）：两个方向都冲突，通配对也冲突。
            for (a, b) in [
                ("127.0.0.1", "0.0.0.0"),
                ("0.0.0.0", "127.0.0.1"),
                ("::1", "::"),
                ("::", "::1"),
                ("0.0.0.0", "::"),
                ("::", "0.0.0.0"),
                ("127.0.0.1", "::"),
                ("::", "127.0.0.1"),
            ] {
                assert!(
                    bind_hosts_overlap(a, b, udp),
                    "Linux/WSL2 上 UDP {a} -> {b} 应冲突"
                );
            }
        }
    }

    /// Round 19/20（Linux）：真实 UDP bind 回归 —— 验证规则表与当前内核一致：
    ///
    /// * 原生 Linux / WSL2（v6only=0）：同族通配 + 具体两个方向都 `EADDRINUSE`；
    ///   `0.0.0.0` 与 `::` 两个通配也互相冲突；`0.0.0.0` 不覆盖 `::1`；
    /// * WSL1 `4.4.0-26100-Microsoft`：`0.0.0.0:P` 先 bind，再 bind
    ///   `127.0.0.1:P` 返回 `EACCES`；反向（具体先、通配后）可以。`::` 先
    ///   bind 同样会挡住后面的 `0.0.0.0` / `::1`；但 `0.0.0.0` 先、`::`
    ///   后，以及 `127.0.0.1` 先、`::` 后，在 WSL1 上可以（Round 20 复核）。
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn linux_udp_wildcard_bind_order_matches_runtime_kernel() {
        let is_wsl1 = linux_running_on_wsl1();
        assert!(!wildcard_and_specific_can_coexist(ListenerTransport::Udp));

        let first = tokio::net::UdpSocket::bind("0.0.0.0:0").await.unwrap();
        let port = first.local_addr().unwrap().port();
        let err = tokio::net::UdpSocket::bind(("127.0.0.1", port))
            .await
            .expect_err("UDP 监听无 SO_REUSEADDR：0.0.0.0 已 bind 时 127.0.0.1 同端口应失败");
        assert!(
            matches!(
                err.kind(),
                std::io::ErrorKind::AddrInUse | std::io::ErrorKind::PermissionDenied
            ),
            "意外的 UDP bind 错误类型（WSL1 是 EACCES，Linux/WSL2 是 EADDRINUSE）：{err:?}"
        );
        drop(first);

        // 具体先、通配后：WSL1 能成功、Linux/WSL2 失败。
        let first = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = first.local_addr().unwrap().port();
        let second = tokio::net::UdpSocket::bind(("0.0.0.0", port)).await;
        if is_wsl1 {
            assert!(
                second.is_ok(),
                "WSL1 上 UDP 具体先 bind 再 bind 通配应可成功（Round 19/20 实测）：{:?}",
                second.err()
            );
        } else {
            assert!(
                second.is_err(),
                "Linux/WSL2 上 UDP 具体先 bind 再 bind 通配也应 EADDRINUSE"
            );
        }
        drop((first, second));

        // IPv6 具体先、通配后：WSL1 能成功、Linux/WSL2 失败。
        let first = tokio::net::UdpSocket::bind("[::1]:0").await.unwrap();
        let port = first.local_addr().unwrap().port();
        let second = tokio::net::UdpSocket::bind(("::", port)).await;
        if is_wsl1 {
            assert!(
                second.is_ok(),
                "WSL1 上 ::1 先 bind 再 bind :: 应可成功：{:?}",
                second.err()
            );
        } else {
            assert!(
                second.is_err(),
                "Linux/WSL2 上 ::1 先 bind 再 bind :: 也应 EADDRINUSE"
            );
        }
        drop((first, second));

        // 0.0.0.0 先、:: 后：WSL1 可以；Linux/WSL2 上 :: 双栈会 EADDRINUSE。
        let first = tokio::net::UdpSocket::bind("0.0.0.0:0").await.unwrap();
        let port = first.local_addr().unwrap().port();
        let second = tokio::net::UdpSocket::bind(("::", port)).await;
        if is_wsl1 {
            assert!(
                second.is_ok(),
                "WSL1 上 0.0.0.0 先 bind 再 bind :: 应可成功：{:?}",
                second.err()
            );
        } else {
            assert!(
                second.is_err(),
                "Linux/WSL2 上 0.0.0.0 先 bind 再 bind :: 也应 EADDRINUSE"
            );
        }
        drop((first, second));

        // :: 先、0.0.0.0 后：两边都失败（WSL1 的 :: 默认双栈，会挡住 IPv4）。
        let first = tokio::net::UdpSocket::bind("[::]:0").await.unwrap();
        let port = first.local_addr().unwrap().port();
        let second = tokio::net::UdpSocket::bind(("0.0.0.0", port)).await;
        assert!(
            second.is_err(),
            ":: 先 bind 时 0.0.0.0 同端口应失败（WSL1 EACCES / Linux EADDRINUSE）"
        );
        drop(first);

        // :: 先、::1 后：两边都失败；::1 先、:: 后 WSL1 成功 / Linux 失败（上一段）。
        let first = tokio::net::UdpSocket::bind("[::]:0").await.unwrap();
        let port = first.local_addr().unwrap().port();
        let second = tokio::net::UdpSocket::bind(("::1", port)).await;
        assert!(second.is_err(), ":: 先 bind 时 ::1 同端口应失败");
        drop(first);

        // 跨族具体先：127.0.0.1 先、:: 后 WSL1 成功 / Linux 失败；
        // ::1 先、0.0.0.0 后同理。
        let first = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = first.local_addr().unwrap().port();
        let second = tokio::net::UdpSocket::bind(("::", port)).await;
        if is_wsl1 {
            assert!(
                second.is_ok(),
                "WSL1 上 127.0.0.1 先 bind 再 bind :: 应可成功：{:?}",
                second.err()
            );
        } else {
            assert!(
                second.is_err(),
                "Linux/WSL2 上 127.0.0.1 先 bind 再 bind :: 也应 EADDRINUSE"
            );
        }
        drop((first, second));

        // `0.0.0.0` 不覆盖 IPv6 具体地址：`::1` 先、`0.0.0.0` 后在 WSL1 /
        // Linux / WSL2 上都应可共存（与 `0.0.0.0` → `::1` 一致）。
        let first = tokio::net::UdpSocket::bind("[::1]:0").await.unwrap();
        let port = first.local_addr().unwrap().port();
        let second = tokio::net::UdpSocket::bind(("0.0.0.0", port))
            .await
            .expect("`0.0.0.0` 不覆盖 IPv6 具体地址，::1 已 bind 时同端口应可 bind");
        drop((first, second));
    }

    /// Round 20（WSL1）：真实启动顺序回归 —— startup.rs `:566` 先 bind NLink
    /// QUIC（`quic_listen` 的具体地址），`:746` p2p、`:882` 标准 QUIC、`:931`
    /// KCP 之后才 bind `bind_addr`。WSL1 的 UDP 恰好只允许「具体先、通配后」：
    ///   * `bindAddr=0.0.0.0` + 具体 `quic_listen=127.0.0.1:P`（p2p / 标准 QUIC /
    ///     KCP 同号）必须通过 `validate`，且能在同一端口按 startup 顺序真实 bind；
    ///   * 反向 `bindAddr=127.0.0.1` + 通配 `quic_listen=0.0.0.0:P` 必须被拒；
    ///   * 跨族 `bindAddr=0.0.0.0` + `quic_listen=[::]:P` 是 `::` 先、`0.0.0.0`
    ///     后（WSL1 实测 EACCES），必须拒绝；`bindAddr=::` + `quic_listen=
    ///     0.0.0.0:P` 是 `0.0.0.0` 先、`::` 后，可以，必须放行。
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn wsl1_nlink_specific_then_wildcard_udp_listeners_match_startup_order() {
        if !linux_running_on_wsl1() {
            return;
        }
        assert_eq!(current_bind_platform(), BindPlatform::Wsl1);

        // 具体 `127.0.0.1` 先、通配 `0.0.0.0` 后：真实 bind 成功（NLink → KCP/p2p/QUIC）。
        let nlink = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = nlink.local_addr().unwrap().port();
        let wildcard = tokio::net::UdpSocket::bind(("0.0.0.0", port))
            .await
            .expect("WSL1 上 NLink 具体地址先 bind、KCP/p2p/QUIC 通配地址后 bind 应成功");
        drop((nlink, wildcard));

        fn config_with_other(other: &str, port: u16) -> ServerConfig {
            let mut c = cfg();
            c.bind_addr = "0.0.0.0".into();
            c.bind_port = Some(16_510);
            match other {
                "p2p" => c.p2p_port = Some(port),
                "quic" => c.quic_bind_port = Some(port),
                "kcp" => c.kcp_bind_port = Some(port),
                _ => unreachable!(),
            }
            c.nlink.enable = true;
            c.nlink.features = vec!["quic".into()];
            c.nlink.quic_listen = format!("127.0.0.1:{port}");
            c
        }
        for other in ["p2p", "quic", "kcp"] {
            let c = config_with_other(other, 18_441);
            assert!(
                validate(&c).is_ok(),
                "WSL1 具体 NLink 先 + 通配 {other} 后应放行：{:?}",
                validate(&c).err()
            );
        }
        assert!(!bind_hosts_overlap(
            "127.0.0.1",
            "0.0.0.0",
            ListenerTransport::Udp
        ));
        assert!(bind_hosts_overlap(
            "0.0.0.0",
            "127.0.0.1",
            ListenerTransport::Udp
        ));

        // 反向：通配 NLink 先、具体 bindAddr 后 —— WSL1 实测 EACCES，必须拒绝。
        let wildcard = tokio::net::UdpSocket::bind("0.0.0.0:0").await.unwrap();
        let port = wildcard.local_addr().unwrap().port();
        let err = tokio::net::UdpSocket::bind(("127.0.0.1", port))
            .await
            .expect_err("WSL1 上通配 NLink 先 bind 后，具体 bindAddr 监听再 bind 应 EACCES");
        assert!(matches!(
            err.kind(),
            std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::AddrInUse
        ));
        drop(wildcard);

        let mut c = cfg();
        c.bind_addr = "127.0.0.1".into();
        c.bind_port = Some(16_511);
        c.kcp_bind_port = Some(18_442);
        c.nlink.enable = true;
        c.nlink.features = vec!["quic".into()];
        c.nlink.quic_listen = "0.0.0.0:18442".into();
        let e = validate(&c)
            .expect_err("WSL1 通配 NLink 先 bind 必须被预检拒绝")
            .to_string();
        assert!(
            e.contains("nlink.quic_listen") && e.contains("kcp_bind_port"),
            "冲突应点名两个配置项：{e}"
        );

        // 跨族：`::` 先、`0.0.0.0` 后（WSL1 上 :: 默认双栈）会 EACCES，必须拒绝。
        let v6 = tokio::net::UdpSocket::bind("[::]:0").await.unwrap();
        let port = v6.local_addr().unwrap().port();
        let err = tokio::net::UdpSocket::bind(("0.0.0.0", port))
            .await
            .expect_err("WSL1 上 :: 先 bind 时 0.0.0.0 同端口应 EACCES");
        assert!(matches!(
            err.kind(),
            std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::AddrInUse
        ));
        drop(v6);

        let mut c = cfg();
        c.bind_addr = "0.0.0.0".into();
        c.bind_port = Some(16_512);
        c.kcp_bind_port = Some(18_443);
        c.nlink.enable = true;
        c.nlink.features = vec!["quic".into()];
        c.nlink.quic_listen = "[::]:18443".into();
        let e = validate(&c)
            .expect_err("WSL1 [::] NLink 先、0.0.0.0 KCP 后必须被预检拒绝")
            .to_string();
        assert!(
            e.contains("nlink.quic_listen") && e.contains("kcp_bind_port"),
            "冲突应点名两个配置项：{e}"
        );

        // 反向跨族：`0.0.0.0` 先、`::` 后（WSL1 实测可以）：必须放行且真实 bind 成功。
        let v4 = tokio::net::UdpSocket::bind("0.0.0.0:0").await.unwrap();
        let port = v4.local_addr().unwrap().port();
        let v6 = tokio::net::UdpSocket::bind(("::", port))
            .await
            .expect("WSL1 上 0.0.0.0 先 bind、:: 后 bind 应可成功");
        drop((v4, v6));

        let mut c = cfg();
        c.bind_addr = "::".into();
        c.bind_port = Some(16_513);
        c.kcp_bind_port = Some(18_444);
        c.nlink.enable = true;
        c.nlink.features = vec!["quic".into()];
        c.nlink.quic_listen = "0.0.0.0:18444".into();
        assert!(
            validate(&c).is_ok(),
            "WSL1 0.0.0.0 NLink 先、:: bindAddr 后应放行：{:?}",
            validate(&c).err()
        );
    }

    /// Round 16/17/18（Windows）：Windows 实测允许 TCP/UDP 的通配 + 具体同端口
    /// 共存（`0.0.0.0` / `::` 与任意同端口具体地址都能 bind），不能套用
    /// Linux 的冲突规则把 Windows 上合法的配置误拒。
    #[cfg(windows)]
    #[test]
    fn windows_allows_wildcard_and_specific_same_port() {
        let udp = ListenerTransport::Udp;
        let tcp = ListenerTransport::Tcp;
        for (a, b) in [
            ("0.0.0.0", "127.0.0.1"),
            ("127.0.0.1", "0.0.0.0"),
            ("::", "::1"),
            ("::1", "::"),
            ("::", "0.0.0.0"),
            ("0.0.0.0", "::"),
            ("::", "127.0.0.1"),
            ("0.0.0.0", "::1"),
            ("0.0.0.0", "localhost"),
        ] {
            assert!(
                !bind_hosts_overlap(a, b, udp),
                "Windows UDP {a} vs {b} 应允许"
            );
            assert!(
                !bind_hosts_overlap(a, b, tcp),
                "Windows TCP {a} vs {b} 应允许"
            );
        }
        // 同地址仍然冲突。
        assert!(bind_hosts_overlap("0.0.0.0", "0.0.0.0", udp));
        assert!(bind_hosts_overlap("127.0.0.1", "127.0.0.1", udp));

        // 预检层面：Unix 上会报冲突的三种 TCP 布局在 Windows 上必须放行。
        let mut c = cfg();
        c.bind_addr = "127.0.0.1".into();
        c.proxy_bind_addr = "0.0.0.0".into();
        c.vhost_http_port = Some(c.frp_bind_port());
        assert!(
            validate(&c).is_ok(),
            "Windows 允许通配 vhost + 具体控制端口同号：{:?}",
            validate(&c).err()
        );

        let mut c = cfg();
        c.metrics_server.port = c.frp_bind_port();
        assert!(
            validate(&c).is_ok(),
            "Windows 允许通配控制端口 + 回环 metrics 同号：{:?}",
            validate(&c).err()
        );

        let mut c = cfg();
        c.bind_addr = "127.0.0.1".into();
        c.proxy_bind_addr = "0.0.0.0".into();
        c.vhost_http_port = Some(48312);
        c.web_server.addr = "127.0.0.1".into();
        c.web_server.port = 48312;
        assert!(
            validate(&c).is_ok(),
            "Windows 允许通配 vhost + 回环面板同号：{:?}",
            validate(&c).err()
        );
    }

    /// Round 18/19（Windows）：真实 bind 回归 —— 预检放行的通配 + 具体同端口
    /// 必须真的能同时 listen（Windows 套接字栈对 TCP/UDP 都允许），不能只是
    /// 纸上规则；也证明 UDP 规则里「只有 Windows 允许」不是凭空保守。
    #[cfg(windows)]
    #[tokio::test]
    async fn windows_tcp_wildcard_and_specific_same_port_really_coexist() {
        let first = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
        let port = first.local_addr().unwrap().port();
        let second = tokio::net::TcpListener::bind(("127.0.0.1", port))
            .await
            .expect("Windows 上 0.0.0.0 已监听时 127.0.0.1 同端口应可 bind");
        drop((first, second));

        let first = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = first.local_addr().unwrap().port();
        let second = tokio::net::TcpListener::bind(("0.0.0.0", port))
            .await
            .expect("Windows 上 127.0.0.1 已监听时 0.0.0.0 同端口应可 bind");
        drop((first, second));

        // Round 19：Windows 的 UDP 不需要 SO_REUSEADDR 也能通配 + 具体共存。
        let first = tokio::net::UdpSocket::bind("0.0.0.0:0").await.unwrap();
        let port = first.local_addr().unwrap().port();
        let second = tokio::net::UdpSocket::bind(("127.0.0.1", port))
            .await
            .expect("Windows 上 0.0.0.0 UDP 已 bind 时 127.0.0.1 同端口应可 bind");
        drop((first, second));

        let first = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = first.local_addr().unwrap().port();
        let second = tokio::net::UdpSocket::bind(("0.0.0.0", port))
            .await
            .expect("Windows 上 127.0.0.1 UDP 已 bind 时 0.0.0.0 同端口应可 bind");
        drop((first, second));
    }

    /// Round 21 extra（Windows）：`localhost` 的 resolver 首答是 `[::1]`；它和
    /// 同端口的 `127.0.0.1` 分属两个具体地址，两个 bind 方向都能同时 listen。
    /// 预检对等价配置必须放行；`localhost` 与 `::1` 同号仍会被拦。
    #[cfg(windows)]
    #[tokio::test]
    async fn windows_localhost_and_ipv4_loopback_same_port_really_coexist() {
        // localhost 先、127.0.0.1 后。
        let first = tokio::net::TcpListener::bind("localhost:0").await.unwrap();
        let port = first.local_addr().unwrap().port();
        assert!(
            first.local_addr().unwrap().is_ipv6(),
            "Windows 的 localhost 应解析并 bind 到 [::1]，实际是 {:?}",
            first.local_addr().unwrap()
        );
        let second = tokio::net::TcpListener::bind(("127.0.0.1", port))
            .await
            .expect("Windows 上 localhost 已监听 [::1] 时 127.0.0.1 同端口应可 bind");
        assert_eq!(second.local_addr().unwrap().port(), port);
        drop((first, second));

        // 127.0.0.1 先、localhost 后。
        let first = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = first.local_addr().unwrap().port();
        let second = tokio::net::TcpListener::bind(("localhost", port))
            .await
            .expect("Windows 上 127.0.0.1 已监听时 localhost([::1]) 同端口应可 bind");
        assert!(
            second.local_addr().unwrap().is_ipv6(),
            "localhost 应绑定 [::1]，实际是 {:?}",
            second.local_addr().unwrap()
        );
        drop((first, second));

        // UDP 监听同样按具体地址区分：两个 bind 方向都能让 localhost([::1])
        // 与 127.0.0.1 同端口共存（Round 21 extra 标准库 probe 一致）。
        let first = tokio::net::UdpSocket::bind("localhost:0").await.unwrap();
        let port = first.local_addr().unwrap().port();
        assert!(
            first.local_addr().unwrap().is_ipv6(),
            "Windows 的 localhost UDP 应绑定 [::1]，实际是 {:?}",
            first.local_addr().unwrap()
        );
        let second = tokio::net::UdpSocket::bind(("127.0.0.1", port))
            .await
            .expect("Windows 上 localhost UDP 已监听 [::1] 时 127.0.0.1 同端口应可 bind");
        assert_eq!(second.local_addr().unwrap().port(), port);
        drop((first, second));

        let first = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = first.local_addr().unwrap().port();
        let second = tokio::net::UdpSocket::bind(("localhost", port))
            .await
            .expect("Windows 上 127.0.0.1 UDP 已监听时 localhost([::1]) 同端口应可 bind");
        assert!(
            second.local_addr().unwrap().is_ipv6(),
            "localhost UDP 应绑定 [::1]，实际是 {:?}",
            second.local_addr().unwrap()
        );
        drop((first, second));

        // UDP 的 localhost 与真正同地址的 ::1 同端口仍冲突。
        let first = tokio::net::UdpSocket::bind("localhost:0").await.unwrap();
        let port = first.local_addr().unwrap().port();
        let second = tokio::net::UdpSocket::bind(("::1", port)).await;
        assert!(
            second.is_err(),
            "localhost UDP 已占 [::1]:{port} 时同端口 ::1 应 bind 失败"
        );
        drop(first);

        // localhost 与真正的首答地址 ::1 同端口仍冲突。
        let first = tokio::net::TcpListener::bind("localhost:0").await.unwrap();
        let port = first.local_addr().unwrap().port();
        let second = tokio::net::TcpListener::bind(("::1", port)).await;
        assert!(
            second.is_err(),
            "localhost 已占 [::1]:{port} 时同端口 ::1 应 bind 失败"
        );
        drop(first);

        // 预检：localhost + 127.0.0.1 同号（metrics / vhost）放行；+ ::1 拒绝。
        let mut c = cfg();
        c.bind_addr = "localhost".into();
        c.metrics_server.addr = "127.0.0.1".into();
        c.metrics_server.port = c.frp_bind_port();
        assert!(
            validate(&c).is_ok(),
            "Windows localhost + metrics 127.0.0.1 同端口应放行：{:?}",
            validate(&c).err()
        );

        let mut c = cfg();
        c.bind_addr = "localhost".into();
        c.proxy_bind_addr = "127.0.0.1".into();
        c.vhost_http_port = Some(c.frp_bind_port());
        assert!(
            validate(&c).is_ok(),
            "Windows localhost + vhost 127.0.0.1 同端口应放行：{:?}",
            validate(&c).err()
        );

        let mut c = cfg();
        c.bind_addr = "localhost".into();
        c.metrics_server.addr = "::1".into();
        c.metrics_server.port = c.frp_bind_port();
        let e = validate(&c)
            .expect_err("Windows localhost 与 ::1 同端口必须报冲突")
            .to_string();
        assert!(
            e.contains("bind_port") && e.contains("metricsServer.port"),
            "冲突应点名 bind_port 与 metricsServer.port：{e}"
        );
    }

    /// Round 18/19/20（macOS/BSD）：真实 bind 回归 —— TCP 上 `SO_REUSEADDR`
    /// 允许通配 + 具体同端口共存，两个方向都必须能同时 listen，不能被 Linux
    /// 的冲突规则误拒；UDP 没有 `SO_REUSEADDR`，**同族**通配先 bind 时具体
    /// 地址必须冲突（否则 `--check` 仍会放过启动必失败的配置）。跨族通配
    /// （v6only=1 的 BSD）由 `bsd_v6only_wildcard_families_really_coexist`
    /// 单独验证。
    #[cfg(all(
        unix,
        any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "openbsd",
            target_os = "dragonfly"
        )
    ))]
    #[tokio::test]
    async fn bsd_like_tcp_wildcard_coexists_but_udp_same_family_conflicts() {
        let first = tokio::net::TcpListener::bind("0.0.0.0:0").await.unwrap();
        let port = first.local_addr().unwrap().port();
        let second = tokio::net::TcpListener::bind(("127.0.0.1", port))
            .await
            .expect("macOS/BSD 上 0.0.0.0 已监听时 127.0.0.1 同端口应可 bind");
        drop((first, second));

        let first = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = first.local_addr().unwrap().port();
        let second = tokio::net::TcpListener::bind(("0.0.0.0", port))
            .await
            .expect("macOS/BSD 上 127.0.0.1 已监听时 0.0.0.0 同端口应可 bind");
        drop((first, second));

        // UDP 监听（mio 的 UdpSocket::bind 不设 SO_REUSEADDR）：同族通配先
        // bind 后，同端口具体地址必须 EADDRINUSE。
        let first = tokio::net::UdpSocket::bind("0.0.0.0:0").await.unwrap();
        let port = first.local_addr().unwrap().port();
        let err = tokio::net::UdpSocket::bind(("127.0.0.1", port))
            .await
            .expect_err("macOS/BSD 上 UDP 0.0.0.0 已 bind 时 127.0.0.1 同端口应冲突");
        assert_eq!(err.kind(), std::io::ErrorKind::AddrInUse);
        drop(first);
    }

    /// Round 14：实际启用的 NLink QUIC（`nlink.enable` + `quic` 能力 +
    /// 非空 `quic_listen`）也是 UDP 监听器，必须与标准 QUIC / kcp / p2p 互斥；
    /// 未启用时配置里的 quic_listen 不占端口，不该误报。
    #[test]
    fn nlink_quic_listen_participates_in_udp_collision_check() {
        fn enabled(port: u16) -> ServerConfig {
            let mut c = cfg();
            // NLink QUIC 监听地址是显式的 127.0.0.1；KCP / p2p / 标准 QUIC
            // 用 bind_addr。统一成同一地址才会真的抢同一个 UDP 端口。
            c.bind_addr = "127.0.0.1".into();
            c.nlink.enable = true;
            c.nlink.features = vec!["quic".into()];
            c.nlink.quic_listen = format!("127.0.0.1:{port}");
            c
        }
        fn expect_conflict(c: &ServerConfig, other: &str) {
            let e = validate(c).expect_err("应报 UDP 端口冲突").to_string();
            assert!(
                e.contains("nlink.quic_listen") && e.contains(other),
                "错误应点名 nlink.quic_listen 与 {other}：{e}"
            );
        }

        // 与标准 QUIC（显式 quic_bind_port）同号。
        let mut c = enabled(18401);
        c.quic_bind_port = Some(18401);
        expect_conflict(&c, "quic_bind_port");

        // 与 kcp / p2p 同号。
        let mut c = enabled(18402);
        c.kcp_bind_port = Some(18402);
        expect_conflict(&c, "kcp_bind_port");
        let mut c = enabled(18403);
        c.p2p_port = Some(18403);
        expect_conflict(&c, "p2p_port");

        // transport_protocol = quic 时标准 QUIC 按旧行为占用 bindPort/udp；
        // NLink QUIC 也配成同号 ⇒ 两个 UDP socket 抢同一端口。
        let mut c = enabled(cfg().frp_bind_port());
        c.transport_protocol = "quic".into();
        let e = validate(&c).expect_err("应报 UDP 端口冲突").to_string();
        assert!(
            e.contains("nlink.quic_listen") && e.contains("quic"),
            "应与生效的标准 QUIC 口冲突：{e}"
        );

        // 与 TCP 的 bindPort / vnet 同号允许（UDP/TCP 独立）。
        let c = enabled(cfg().frp_bind_port());
        assert!(
            validate(&c).is_ok(),
            "NLink QUIC(UDP) 与控制端口(TCP) 同号应允许：{:?}",
            validate(&c).err()
        );
        let mut c = enabled(18404);
        c.vnet_port = Some(18404);
        assert!(
            validate(&c).is_ok(),
            "NLink QUIC(UDP) 与 vnet(TCP) 同号应允许：{:?}",
            validate(&c).err()
        );

        // nlink.enable = false：即使写了 quic_listen 也不监听，不参与冲突。
        let mut c = cfg();
        c.nlink.quic_listen = "127.0.0.1:18405".into();
        c.kcp_bind_port = Some(18405);
        assert!(
            validate(&c).is_ok(),
            "未启用 NLink 时不应按 quic_listen 报冲突"
        );

        // 能力里没有 quic（即使 enable = true）同样不监听。
        let mut c = cfg();
        c.nlink.enable = true;
        c.nlink.features = vec![];
        c.nlink.quic_listen = "127.0.0.1:18406".into();
        c.kcp_bind_port = Some(18406);
        assert!(validate(&c).is_ok(), "未启用 quic 能力时不应报冲突");
        c.nlink.features = vec!["resume".into()];
        assert!(validate(&c).is_ok(), "只启用其它能力时不应报冲突");

        // 启用后地址不合法：预检也要失败（与 startup.rs 同口径）。
        let mut c = enabled(18407);
        c.nlink.quic_listen = "not-a-socket-addr".into();
        assert!(validate(&c).is_err(), "非法 quic_listen 应在预检报错");
    }

    #[test]
    fn dashboard_port_must_not_collide_with_control_port() {
        let mut c = cfg();
        c.dashboard_port = Some(c.frp_bind_port());
        assert!(validate(&c).is_err());
    }

    #[test]
    fn http_and_https_vhost_ports_must_differ() {
        let mut c = cfg();
        c.vhost_http_port = Some(8080);
        c.vhost_https_port = Some(8080);
        assert!(validate(&c).is_err());
        c.vhost_https_port = Some(8443);
        assert!(validate(&c).is_ok());
    }

    #[test]
    fn per_client_greater_than_total_only_warns() {
        let mut c = cfg();
        c.max_total_conns = 10;
        c.max_conns_per_client = 999;
        assert!(validate(&c).is_ok(), "这只是浪费配额，不是错误");
    }

    /// 回归测试：面板配在非回环地址上却不配用户名，必须**拒绝启动**。
    ///
    /// 这是实测复现过的漏洞：`dashboard_user` 为空 ⇒ `dashboard.rs` 整块
    /// 跳过鉴权 ⇒ 匿名者能读 `/api/status`、踢掉任意客户端、并对 frpx
    /// 客户端直接开公网端口。
    #[test]
    fn 面板对外监听却不配用户名必须拒绝启动() {
        let mut c = cfg();
        c.dashboard_port = Some(17500);
        c.bind_addr = "0.0.0.0".into();
        // 用户名留空
        let e = validate(&c).expect_err("必须拒绝启动").to_string();
        assert!(e.contains("dashboard_user"), "错误里要点名配置项：{e}");

        // 补上用户名就能起
        c.dashboard_user = "admin".into();
        c.dashboard_pwd = "s3cret".into();
        assert!(validate(&c).is_ok());

        // 或者显式声明"我知道风险"
        c.dashboard_user.clear();
        c.allow_insecure_dashboard = true;
        assert!(validate(&c).is_ok());
    }

    /// 绑回环时留空用户名是允许的（只有本机能连），不该拦。
    #[test]
    fn 面板只监听回环时留空用户名可以启动() {
        let mut c = cfg();
        c.dashboard_port = Some(17500);
        c.bind_addr = "127.0.0.1".into();
        assert!(validate(&c).is_ok());
    }

    /// 压根没配面板端口时，上面那条规则不该生效。
    #[test]
    fn 没配面板端口时用户名留空不影响启动() {
        let c = cfg();
        assert!(c.dashboard_port.is_none());
        assert!(validate(&c).is_ok());
    }

    /// `[[roles]]` + 共享 token
    /// ⇒ 身份不可验证，必须告警。
    ///
    /// 锁三件事：
    /// 1. 有角色表 + 非空 token ⇒ **告警**（这是被测的那条）
    /// 2. 没有角色表 ⇒ 不告警（"user 只是标签"在那个场景下是已知设计）
    /// 3. token 为空 ⇒ 不告警（另有"根本没认证"的告警，不该重复刷屏）
    #[test]
    fn 配了角色表又用共享token时必须告警() {
        // ① 被测：有角色表 + 共享 token
        let mut c = cfg();
        c.token = "s3cret".into();
        c.roles = vec![frpx_common::security::RoleConfig {
            name: "dev".into(),
            users: vec!["alice".into()],
            ..Default::default()
        }];
        assert!(
            rbac_identity_is_unverifiable(&c),
            "配了 [[roles]] 且认证是共享 token 时必须告警 —— \
             否则管理员会以为角色表就是租户隔离"
        );

        // ② 没有角色表：不告警（此时 user 只是标签，是已知设计）
        let mut c = cfg();
        c.token = "s3cret".into();
        c.roles = vec![];
        assert!(
            !rbac_identity_is_unverifiable(&c),
            "没配角色表时不该告警（那是已知设计，不是缺陷）"
        );

        // ③ token 为空：不告警（另有更严重的"没有认证"告警）
        let mut c = cfg();
        c.token = String::new();
        c.roles = vec![frpx_common::security::RoleConfig {
            name: "dev".into(),
            users: vec!["alice".into()],
            ..Default::default()
        }];
        assert!(
            !rbac_identity_is_unverifiable(&c),
            "空 token 时不该走这条告警（已有『没有认证』的告警）"
        );
    }

    /// 弱 token 不阻止启动。
    #[test]
    fn 弱token不阻止启动() {
        for weak in [
            "short",
            "your_secret_token",
            "aaaaaaaaaaaaaaaaaaaa",
            "123456",
        ] {
            let mut c = cfg();
            c.token = weak.into();
            assert!(
                validate(&c).is_ok(),
                "token={weak:?} 不该拦启动（只能告警）"
            );
            check_token_strength(&c); // 不应 panic
        }
    }

    /// 强 token 与空 token 都不该触发占位值分支。
    #[test]
    fn 强token与空token都能通过检查() {
        let mut c = cfg();
        c.token = String::new();
        check_token_strength(&c);

        c.token = "Xk9#mQ2$vL7@pR4!wZ8&".into();
        check_token_strength(&c);

        // 占位值判定应当大小写不敏感
        c.token = "Your_Secret_Token".into();
        check_token_strength(&c);
    }

    /// 极简 WARN 捕获订阅者：只收集 `message` 字段，用来断言
    /// `check_token_strength` 真的发出了告警（而不是像原先那样在 tracing
    /// 初始化前被静默丢弃）。
    #[derive(Clone, Default)]
    struct CaptureLogs(Arc<std::sync::Mutex<String>>);

    struct MessageVisitor(String);

    impl tracing::field::Visit for MessageVisitor {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            if field.name() == "message" {
                self.0.push_str(&format!("{value:?}"));
            }
        }

        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            if field.name() == "message" {
                self.0.push_str(value);
            }
        }
    }

    struct CaptureSubscriber(CaptureLogs);

    impl tracing::subscriber::Subscriber for CaptureSubscriber {
        fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
            true
        }

        fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }

        fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

        fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

        fn event(&self, event: &tracing::Event<'_>) {
            if event.metadata().level() == &tracing::Level::WARN {
                let mut visitor = MessageVisitor(String::new());
                event.record(&mut visitor);
                if let Ok(mut logs) = self.0 .0.lock() {
                    logs.push_str(&visitor.0);
                    logs.push('\n');
                }
            }
        }

        fn enter(&self, _span: &tracing::span::Id) {}

        fn exit(&self, _span: &tracing::span::Id) {}
    }

    fn capture_token_warnings(f: impl FnOnce()) -> String {
        let logs = CaptureLogs::default();
        tracing::subscriber::with_default(CaptureSubscriber(logs.clone()), f);
        logs.0.lock().map(|s| s.clone()).unwrap_or_default()
    }

    /// Round 14：弱/占位 token 告警必须真正发得出来，且判据是实际生效的
    /// `effective_auth().token`（顶层 token / `[auth] token` / tokenSource
    /// 解析后的值都覆盖；`[auth] token` 优先于顶层 token）。
    ///
    /// 回归点：原先 `check_token_strength(&cfg)` 在 `init_tracing` 之前调用，
    /// 事件没有订阅者、全部被丢弃；且只读 `cfg.token`，官方 `[auth] token`
    /// 写法与 tokenSource 部署根本不会被检查。
    #[test]
    fn 弱token告警可见且检查_effective_auth_token() {
        // 顶层 token：占位值告警必须被捕获。
        let mut c = cfg();
        c.token = "your_secret_token".into();
        let logs = capture_token_warnings(|| check_token_strength(&c));
        assert!(
            logs.contains("占位值") && logs.contains("your_secret_token"),
            "顶层弱 token 的占位值告警未发出：{logs:?}"
        );

        // 顶层 token：太短 / 单字符类告警也必须被捕获。
        let mut c = cfg();
        c.token = "short".into();
        let logs = capture_token_warnings(|| check_token_strength(&c));
        assert!(
            logs.contains("强度偏低"),
            "顶层弱 token 的强度告警未发出：{logs:?}"
        );

        // 官方写法 `[auth] token`：顶层 token 为空，也必须检查。
        let mut c = cfg();
        c.token.clear();
        c.auth.token = "short".into();
        let logs = capture_token_warnings(|| check_token_strength(&c));
        assert!(
            logs.contains("强度偏低"),
            "[auth] token 里的弱 token 未被检查：{logs:?}"
        );

        // tokenSource 解析后的状态（main 会把解析值写进 auth.token 并清空
        // 顶层 token）：同样要能被检查到。
        let mut c = cfg();
        c.token.clear();
        c.auth.token = "your_secret_token".into();
        let logs = capture_token_warnings(|| check_token_strength(&c));
        assert!(
            logs.contains("占位值"),
            "tokenSource 解析后的占位 token 未被检查：{logs:?}"
        );

        // 有效值以 `[auth] token` 为准：顶层是弱占位值也不应误报。
        let mut c = cfg();
        c.token = "your_secret_token".into();
        c.auth.token = "Xk9#mQ2$vL7@pR4!wZ8&".into();
        let logs = capture_token_warnings(|| check_token_strength(&c));
        assert!(
            logs.is_empty(),
            "effective token 是 [auth] 强值，不应再报顶层弱 token：{logs:?}"
        );

        // 反向：顶层是强值、`[auth] token` 是弱值 ⇒ 仍要报。
        let mut c = cfg();
        c.token = "Xk9#mQ2$vL7@pR4!wZ8&".into();
        c.auth.token = "short".into();
        let logs = capture_token_warnings(|| check_token_strength(&c));
        assert!(
            logs.contains("强度偏低"),
            "[auth] 弱 token 应覆盖顶层强值并告警：{logs:?}"
        );

        // 空 token 无告警（另有"没有认证"的告警）。
        let c = cfg();
        let logs = capture_token_warnings(|| check_token_strength(&c));
        assert!(logs.is_empty(), "空 token 不应触发强度告警：{logs:?}");
    }

    // ------------------------------------------------------------------
    // M4：空 token + **显式**对外监听必须拒绝启动
    // ------------------------------------------------------------------

    /// M4 核心回归：**显式**把 bind_addr 写成对外地址 + 空 token ⇒ 拒绝启动。
    ///
    /// 原先只打一条 `warn!` 就放行：那等于对外开放一个任何人都能用的 frps
    /// （注册代理 + 申请公网端口），而同一个风险在面板路径上是 `ensure!` 拒绝的。
    #[test]
    fn 空token且显式对外监听必须拒绝启动() {
        let mut c = cfg();
        c.token = String::new();
        c.bind_addr = "0.0.0.0".into();
        c.bind_addr_explicitly_set = true; // 用户确实写过这一行
        let e = validate(&c).expect_err("显式对外 + 空 token 必须被拒绝");
        let msg = e.to_string();
        assert!(
            msg.contains("allow_insecure_no_auth"),
            "错误里要给出逃生开关：{msg}"
        );
        assert!(msg.contains("无认证"), "错误要说清后果：{msg}");
    }

    /// **出厂默认配置必须能启动** —— 这是"拒绝启动"不能无条件的理由。
    ///
    /// `ServerConfig::default()` 就是 `bind_addr = "0.0.0.0"` + 空 token
    /// （与官方 frps 一致）。若无条件拒绝，连 `--gen-config` 生成的示例
    /// 都起不来。实测：加上无条件 `ensure!` 后当场打破 5 条既有测试。
    #[test]
    fn 出厂默认配置必须能启动() {
        let c = cfg();
        assert!(c.token.is_empty(), "默认就是空 token");
        assert!(!c.bind_addr_explicitly_set, "默认没写过 bind_addr");
        assert!(
            validate(&c).is_ok(),
            "出厂默认配置必须能启动，否则默认部署全废"
        );
    }

    /// 逃生开关生效：显式声明后可启动。
    #[test]
    fn 空token对外监听可用逃生开关放行() {
        let mut c = cfg();
        c.token = String::new();
        c.bind_addr = "0.0.0.0".into();
        c.bind_addr_explicitly_set = true;
        c.allow_insecure_no_auth = true;
        assert!(validate(&c).is_ok(), "显式声明后应当放行（知情选择）");
    }

    /// 空 token 绑回环是合法的（只有本机能连），不该拦。
    #[test]
    fn 空token绑回环可以启动() {
        for lo in ["127.0.0.1", "::1", "127.5.5.5"] {
            let mut c = cfg();
            c.token = String::new();
            c.bind_addr = lo.into();
            c.bind_addr_explicitly_set = true;
            assert!(validate(&c).is_ok(), "{lo} 是回环，不该拦");
        }
    }

    /// 配了 token 就与这条规则无关（无论绑哪里）。
    #[test]
    fn 有token时对外监听不受影响() {
        let mut c = cfg();
        c.token = "a-sufficiently-long-token-123456".into();
        c.bind_addr = "0.0.0.0".into();
        c.bind_addr_explicitly_set = true;
        assert!(validate(&c).is_ok());
    }

    /// `parse_server_toml` 必须正确识别"用户写没写过 bind_addr"
    /// —— 这是上面那套判定的输入。
    #[test]
    fn 能识别用户是否显式写过_bind_addr() {
        use frpx_common::config::parse_server_toml;

        // 没写 ⇒ false（走"默认值"分支，不拒绝启动）
        let c = parse_server_toml("bind_port = 7000\n").unwrap();
        assert!(!c.bind_addr_explicitly_set);

        // 写了 ⇒ true（走"显式"分支）
        let c = parse_server_toml("bind_addr = \"0.0.0.0\"\nbind_port = 7000\n").unwrap();
        assert!(c.bind_addr_explicitly_set);

        // 官方驼峰写法也算
        let c = parse_server_toml("bindAddr = \"0.0.0.0\"\n").unwrap();
        assert!(c.bind_addr_explicitly_set, "官方 bindAddr 写法也要认");

        // 显式写空值仍算“用户写过 bind_addr”；归一化后是 0.0.0.0。
        // 无 token 时必须按“显式对外 + 无认证”拒绝，而不是当作未配置默认值放行。
        for raw in ["bind_addr = \"\"\n", "bindAddr = \"  \"\n"] {
            let c = parse_server_toml(raw).unwrap();
            assert_eq!(c.bind_addr, "0.0.0.0");
            assert!(
                c.bind_addr_explicitly_set,
                "显式空 bind_addr 也要算用户写过：{raw:?}"
            );
            let e = validate(&c)
                .expect_err("空 bindAddr 归一成 0.0.0.0 后，无 token 必须拒绝启动")
                .to_string();
            assert!(e.contains("allow_insecure_no_auth"), "{e}");
        }
    }

    /// Round 17/18：`bindAddr = ""` 归一成 `0.0.0.0` 之后，`--check` 看到的是
    /// 真实会 bind 的通配地址：与回环 `[webServer]` / metrics 同号时按平台
    /// 判定冲突（TCP：Windows / WSL1 / macOS / BSD 允许；原生 Linux / WSL2 冲突），
    /// 并且不再出现“空 host 只和空 host 冲突”导致的假绿灯。带 token 以排除
    /// 无认证策略的干扰。
    #[test]
    fn 空bindaddr_归一后参与真实端口冲突检查() {
        let c = frpx_common::config::parse_server_toml(
            "bindAddr = \"\"\nbindPort = 49351\ntoken = \"a-sufficiently-long-token-123456\"\n\
             [webServer]\naddr = \"127.0.0.1\"\nport = 49351\n",
        )
        .unwrap();
        assert_eq!(c.bind_addr, "0.0.0.0");
        if wildcard_and_specific_can_coexist(ListenerTransport::Tcp) {
            assert!(
                validate(&c).is_ok(),
                "Windows / WSL1 / macOS / BSD 上 0.0.0.0 与 127.0.0.1 同端口可共存：{:?}",
                validate(&c).err()
            );
        } else {
            let e = validate(&c)
                .expect_err("归一成 0.0.0.0 后与回环 webServer 同号必须报冲突")
                .to_string();
            assert!(
                e.contains("bind_port") && e.contains("dashboard_port"),
                "冲突应点名 bind_port 与 dashboard_port：{e}"
            );
        }

        // 没有端口冲突时，空 bindAddr 归一后 `--check` 必须通过（Linux 上原先
        // 也是通过的，但启动会解析 `:port` 失败；现在 check 与 startup 同址）。
        let c = frpx_common::config::parse_server_toml(
            "bindAddr = \"\"\nbindPort = 49351\ntoken = \"a-sufficiently-long-token-123456\"\n",
        )
        .unwrap();
        assert_eq!(c.bind_addr, "0.0.0.0");
        assert!(
            validate(&c).is_ok(),
            "空 bindAddr 归一成 0.0.0.0 后应通过预检：{:?}",
            validate(&c).err()
        );
    }

    /// Round 18：`--check` 走 parse → complete → validate；`proxyBindAddr` /
    /// `webServer.addr` / `metricsServer.addr` 的空白必须在 validate 之前被去掉，
    /// 否则 `--check` 通过（validate 自己 trim）而 startup 的 `resolve_addr`
    /// 用带空格的 `" 127.0.0.1 :port"` 解析失败。
    #[test]
    fn 空白监听地址经解析后_validate_看到的是_trim_后的值() {
        use frpx_common::config::parse_server_toml;

        let c = parse_server_toml(
            r#"
bindAddr = "127.0.0.1"
bindPort = 48360
token = "a-sufficiently-long-token-123456"
proxyBindAddr = " 127.0.0.1 "
vhostHTTPPort = 48361
[webServer]
addr = " 127.0.0.1 "
port = 48362
user = "admin"
password = "pw123456"
[metricsServer]
addr = " 127.0.0.1 "
port = 48363
"#,
        )
        .expect("空白补齐的监听地址应被 complete 归一，而不是解析失败");
        assert_eq!(c.bind_addr, "127.0.0.1");
        assert_eq!(c.proxy_bind_addr, "127.0.0.1");
        assert_eq!(c.effective_proxy_bind_addr(), "127.0.0.1");
        assert_eq!(c.web_server.addr, "127.0.0.1");
        assert_eq!(c.effective_dashboard_addr(), "127.0.0.1");
        assert_eq!(c.metrics_server.addr, "127.0.0.1");
        assert_eq!(c.metrics_server.effective_addr(), "127.0.0.1");
        assert!(
            validate(&c).is_ok(),
            "trim 后的监听地址应通过预检：{:?}",
            validate(&c).err()
        );
    }

    // ---- Round 25：官方 frps flags / strict-config / completion ----

    /// Round 30：官方 `LogConfig.Complete()` 的 `MaxDays = EmptyOr(MaxDays, 3)`
    /// 对 CLI 覆盖同样生效（flags-only 路径先 `Complete()` 再覆盖，显式 0 会被
    /// 折成 3）；FrpX 在 `apply_server_cli_flags` 里补同一折算。
    #[test]
    fn cli_log_max_days_zero_folds_to_default_three() {
        let cli = Cli::try_parse_from(["frpx-server", "--log-max-days", "0"])
            .expect("--log-max-days 0 应可解析");
        let mut cfg = ServerConfig::default();
        apply_server_cli_flags(&mut cfg, &cli, true).expect("flags 应可应用");
        assert_eq!(
            cfg.max_days, 3,
            "官方 CLI --log_max_days 0 -> Complete EmptyOr(0, 3)"
        );
    }

    #[test]
    fn official_frps_flags_解析并落到_server_config() {
        let cli = Cli::try_parse_from([
            "frpx-server",
            "--bind-addr",
            "127.0.0.1",
            "-p",
            "17100",
            "--kcp-bind-port",
            "17101",
            "--quic-bind-port",
            "17102",
            "--proxy-bind-addr",
            "127.0.0.2",
            "--vhost-http-port",
            "18080",
            "--vhost-https-port",
            "18443",
            "--vhost-http-timeout",
            "42",
            "--dashboard-addr",
            "127.0.0.3",
            "--dashboard-port",
            "17500",
            "--dashboard-user",
            "boss",
            "--dashboard-pwd",
            "s3cret",
            "--enable-prometheus",
            "--log-file",
            "console",
            "--log-level",
            "debug",
            "--log-max-days",
            "9",
            "--disable-log-color",
            "-t",
            "a-sufficiently-long-token-123456",
            "--subdomain-host",
            "example.com",
            "--allow-ports",
            "20000-20002,21000",
            "--max-ports-per-client",
            "5",
            "--tls-only",
            "--dashboard-tls-cert-file",
            "dash.pem",
            "--dashboard-tls-key-file",
            "dash.key",
            "--dashboard-tls-mode",
        ])
        .expect("官方 frps flags 应全部可解析");
        let mut cfg = ServerConfig::default();
        apply_server_cli_flags(&mut cfg, &cli, true).expect("flags 应可应用");
        assert_eq!(cfg.bind_addr, "127.0.0.1");
        assert!(cfg.bind_addr_explicitly_set);
        assert_eq!(cfg.bind_port, Some(17100));
        assert_eq!(cfg.frp_bind_port(), 17100);
        assert_eq!(cfg.kcp_bind_port, Some(17101));
        assert_eq!(cfg.quic_bind_port, Some(17102));
        assert_eq!(cfg.proxy_bind_addr, "127.0.0.2");
        assert_eq!(cfg.vhost_http_port, Some(18080));
        assert_eq!(cfg.vhost_https_port, Some(18443));
        assert_eq!(cfg.vhost_http_timeout, 42);
        assert_eq!(cfg.dashboard_port, Some(17500));
        assert_eq!(cfg.web_server.port, 17500);
        assert_eq!(cfg.web_server.addr, "127.0.0.3");
        assert_eq!(cfg.dashboard_user, "boss");
        assert_eq!(cfg.dashboard_pwd, "s3cret");
        assert_eq!(cfg.web_server.user, "boss");
        assert_eq!(cfg.web_server.password, "s3cret");
        assert!(cfg.enable_prometheus);
        assert_eq!(cfg.log_to, "console");
        assert_eq!(cfg.log_level, "debug");
        assert_eq!(cfg.max_days, 9);
        assert!(cfg.disable_print_color);
        assert_eq!(
            cfg.effective_auth().token,
            "a-sufficiently-long-token-123456"
        );
        assert!(
            cfg.token_from_cli,
            "CLI -t 覆盖必须记录 token_from_cli 标记（热重载据此区分 CLI 与文件 token）"
        );
        assert_eq!(cfg.subdomain_host, "example.com");
        assert_eq!(
            frpx_common::config::format_port_ranges(&cfg.allow_ports),
            "20000-20002,21000"
        );
        assert_eq!(cfg.max_ports_per_client, 5);
        assert!(cfg.tls_force);
        assert!(cfg.web_server.tls.present);
        assert_eq!(cfg.web_server.tls.cert_file, "dash.pem");
        assert_eq!(cfg.web_server.tls.key_file, "dash.key");
    }

    #[test]
    fn flags_only_默认值对齐官方且旧_port_别名仍可用() {
        let cli = Cli::try_parse_from(["frpx-server"]).unwrap();
        let mut cfg = ServerConfig::default();
        apply_server_cli_flags(&mut cfg, &cli, true).unwrap();
        assert!(
            !cfg.token_from_cli,
            "没给 -t 时不得把文件/默认 token 标成 CLI 覆盖"
        );
        assert_eq!(cfg.bind_port, Some(7000));
        assert_eq!(cfg.bind_addr, "0.0.0.0");
        assert_eq!(cfg.proxy_bind_addr, "0.0.0.0");
        assert_eq!(cfg.web_server.addr, "0.0.0.0");
        assert_eq!(cfg.dashboard_user, "admin");
        assert_eq!(cfg.dashboard_pwd, "admin");
        assert_eq!(cfg.web_server.user, "admin");
        assert_eq!(cfg.web_server.password, "admin");
        assert_eq!(cfg.dashboard_port, None);

        let old = Cli::try_parse_from(["frpx-server", "--port", "17123"]).unwrap();
        let mut cfg = ServerConfig::default();
        apply_server_cli_flags(&mut cfg, &old, false).unwrap();
        assert_eq!(cfg.bind_port, Some(17123));
        // 读文件模式只覆盖显式 flag，不拿官方默认值盖掉配置。
        let mut cfg = ServerConfig {
            bind_addr: "10.0.0.1".into(),
            proxy_bind_addr: "10.0.0.2".into(),
            ..Default::default()
        };
        apply_server_cli_flags(&mut cfg, &cli, false).unwrap();
        assert_eq!(cfg.bind_addr, "10.0.0.1");
        assert_eq!(cfg.proxy_bind_addr, "10.0.0.2");
    }

    #[test]
    fn strict_config_与_completion_解析() {
        for argv in [
            vec!["frpx-server", "--strict-config=false"],
            vec!["frpx-server", "--strict_config=false"],
            vec![
                "frpx-server",
                "verify",
                "-c",
                "s.toml",
                "--strict-config=false",
            ],
        ] {
            let cli = Cli::try_parse_from(argv.iter().copied()).unwrap();
            assert!(!cli.strict_config, "{argv:?}");
        }
        assert!(Cli::try_parse_from(["frpx-server"]).unwrap().strict_config);

        for shell in ["bash", "zsh", "fish", "powershell"] {
            let cli = Cli::try_parse_from(["frpx-server", "completion", shell])
                .unwrap_or_else(|e| panic!("{shell}: {e}"));
            assert!(matches!(cli.command, Some(Command::Completion(_))));
        }
        let mut cmd = Cli::command();
        let mut out = Vec::new();
        clap_complete::generate(
            clap_complete::Shell::Bash,
            &mut cmd,
            "frpx-server",
            &mut out,
        );
        assert!(String::from_utf8_lossy(&out).contains("frpx-server"));
    }

    #[test]
    fn completion_关闭描述会改变输出() {
        for shell in [
            clap_complete::Shell::Bash,
            clap_complete::Shell::Zsh,
            clap_complete::Shell::Fish,
        ] {
            let mut with = Vec::new();
            let mut cmd = Cli::command();
            clap_complete::generate(shell, &mut cmd, "frpx-server", &mut with);
            let with = String::from_utf8_lossy(&with).into_owned();

            let mut without = Vec::new();
            let mut cmd = strip_completion_descriptions(Cli::command());
            clap_complete::generate(shell, &mut cmd, "frpx-server", &mut without);
            if matches!(shell, clap_complete::Shell::Bash) {
                // 与 main 分支保持一致：bash 静态生成器没有描述，靠标记区分。
                without.extend_from_slice(
                    b"\n# frpx-server bash completion: descriptions disabled (--no-descriptions)\n",
                );
            }
            let without = String::from_utf8_lossy(&without).into_owned();

            assert_ne!(with, without, "{shell:?}");
            if !matches!(shell, clap_complete::Shell::Bash) {
                assert!(!without.contains("校验配置文件"), "{shell:?}");
            }
        }
    }

    // ---- Round 32：Windows 服务（SCM）CLI ----

    #[cfg(windows)]
    fn service_help(argv: &[&str]) -> String {
        let err = Cli::command()
            .try_get_matches_from(argv)
            .expect_err("--help 应返回 DisplayHelp 错误");
        assert_eq!(err.kind(), clap::error::ErrorKind::DisplayHelp, "{argv:?}");
        err.to_string()
    }

    #[cfg(windows)]
    #[test]
    fn service_help_列出全部动作与参数() {
        let top = service_help(&["frpx-server", "--help"]);
        assert!(
            top.contains("service"),
            "顶层 help 应列出 service 子命令：{top}"
        );
        let svc = service_help(&["frpx-server", "service", "--help"]);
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
                svc.contains(action),
                "service --help 应列出 {action}：{svc}"
            );
        }
        let install = service_help(&["frpx-server", "service", "install", "--help"]);
        for flag in [
            "--name",
            "--display-name",
            "--description",
            "--start-type",
            "--config",
            "-c",
        ] {
            assert!(
                install.contains(flag),
                "install --help 应包含 {flag}：{install}"
            );
        }
        // install 的 --name / --config 是必填：usage 里不带可选方括号。
        assert!(
            install.contains("--name <NAME>") && install.contains("--config <PATH>"),
            "install --help 应展示必填的 --name <NAME> 与 --config <PATH>：{install}"
        );
        for v in ["auto", "demand", "disabled"] {
            assert!(
                install.contains(v),
                "install --help 应列出 --start-type 取值 {v}：{install}"
            );
        }
        for action in [
            "uninstall",
            "start",
            "stop",
            "pause",
            "continue",
            "status",
            "run",
        ] {
            let h = service_help(&["frpx-server", "service", action, "--help"]);
            assert!(
                h.contains("frpx-server"),
                "{action} --help 应显示默认服务名：{h}"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn service_解析全部动作_默认名_必填参数与启动类型() {
        use service_cli::{ServiceArgs, ServiceCommand, ServiceStartType};

        fn parse(argv: &[&str]) -> Cli {
            let mut full = vec!["frpx-server", "service"];
            full.extend_from_slice(argv);
            Cli::try_parse_from(full).unwrap_or_else(|e| panic!("{argv:?}: {e}"))
        }

        for (action, want_default) in [
            ("uninstall", "frpx-server"),
            ("start", "frpx-server"),
            ("stop", "frpx-server"),
            ("pause", "frpx-server"),
            ("continue", "frpx-server"),
            ("status", "frpx-server"),
        ] {
            for (extra, want_name) in [
                (vec![], want_default),
                (vec!["--name", "custom-svc"], "custom-svc"),
            ] {
                let mut argv = vec![action];
                argv.extend(extra);
                let cli = parse(&argv);
                let name = match cli.command {
                    Some(Command::Service(ServiceArgs { command })) => match command {
                        ServiceCommand::Uninstall(a)
                        | ServiceCommand::Start(a)
                        | ServiceCommand::Stop(a)
                        | ServiceCommand::Pause(a)
                        | ServiceCommand::Continue(a)
                        | ServiceCommand::Status(a) => a.name,
                        other => panic!("{action} 解析成 {other:?}"),
                    },
                    other => panic!("{action} 应解析为 service：{other:?}"),
                };
                assert_eq!(name, want_name, "{action} {argv:?}");
            }
        }

        // `service run` 保留默认服务名 / 配置回落，安装时由 SCM 传显式参数。
        let cli = parse(&["run", "--name", "svc", "-c", "server.toml"]);
        match cli.command {
            Some(Command::Service(ServiceArgs {
                command: ServiceCommand::Run(a),
            })) => {
                assert_eq!(a.name, "svc");
                assert_eq!(
                    a.config.as_deref(),
                    Some(std::path::Path::new("server.toml"))
                );
            }
            other => panic!("{other:?}"),
        }
        let cli = parse(&["run"]);
        match cli.command {
            Some(Command::Service(ServiceArgs {
                command: ServiceCommand::Run(a),
            })) => {
                assert_eq!(a.name, "frpx-server");
                assert!(a.config.is_none());
            }
            other => panic!("{other:?}"),
        }

        // install 必须显式 `--name` 与 `-c/--config`：缺任一都是用法错误。
        for bad in [
            vec!["install"],
            vec!["install", "--name", "svc"],
            vec!["install", "-c", "server.toml"],
        ] {
            let mut full = vec!["frpx-server", "service"];
            full.extend_from_slice(&bad);
            assert!(
                Cli::try_parse_from(&full).is_err(),
                "install 缺必填参数应报用法错误：{bad:?}"
            );
        }
        // 顶层 -c 不能充当 install 的必填 --config。
        let err = Cli::try_parse_from([
            "frpx-server",
            "-c",
            "root.toml",
            "service",
            "install",
            "--name",
            "svc",
        ])
        .expect_err("install 未显式给 -c/--config 应报用法错误");
        assert!(err.to_string().contains("--config"), "{err}");

        let cli = parse(&[
            "install",
            "--name",
            "custom",
            "-c",
            "conf/server.toml",
            "--display-name",
            "Custom",
            "--description",
            "desc",
            "--start-type",
            "disabled",
        ]);
        match cli.command {
            Some(Command::Service(ServiceArgs {
                command: ServiceCommand::Install(a),
            })) => {
                assert_eq!(a.name, "custom");
                assert_eq!(a.config, std::path::PathBuf::from("conf/server.toml"));
                assert_eq!(a.display_name.as_deref(), Some("Custom"));
                assert_eq!(a.description.as_deref(), Some("desc"));
                assert_eq!(a.start_type, ServiceStartType::Disabled);
            }
            other => panic!("{other:?}"),
        }
        for (raw, want) in [
            ("auto", ServiceStartType::Auto),
            ("demand", ServiceStartType::Demand),
            ("disabled", ServiceStartType::Disabled),
        ] {
            let cli = parse(&[
                "install",
                "--name",
                "x",
                "-c",
                "server.toml",
                "--start-type",
                raw,
            ]);
            match cli.command {
                Some(Command::Service(ServiceArgs {
                    command: ServiceCommand::Install(a),
                })) => assert_eq!(a.start_type, want, "--start-type {raw}"),
                other => panic!("{other:?}"),
            }
        }
        assert!(
            Cli::try_parse_from([
                "frpx-server",
                "service",
                "install",
                "--name",
                "x",
                "-c",
                "server.toml",
                "--start-type",
                "bogus",
            ])
            .is_err(),
            "--start-type 只接受 auto/demand/disabled"
        );
    }

    #[cfg(not(windows))]
    #[test]
    fn service_子命令在非_windows_不编译() {
        let help = Cli::command().render_long_help().to_string();
        assert!(
            !help.contains("service"),
            "非 Windows 的 help 不应出现 service 子命令：{help}"
        );
        let err = Cli::try_parse_from(["frpx-server", "service", "status"])
            .expect_err("非 Windows 上 service 应是未知子命令");
        assert_eq!(err.kind(), clap::error::ErrorKind::InvalidSubcommand);
    }
}
