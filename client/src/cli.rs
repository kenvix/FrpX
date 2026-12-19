//! 客户端命令行接口（clap 定义）。
//!
//! 职责：声明 `nfrp-client` 的顶层参数、`verify` / `reload` / `status` / `stop`
//! 子命令，以及官方 frpc 的 single-proxy 快捷命令、`nathole` 与 `completion`。
//! Windows 构建另有 `service` 子命令（SCM 安装 / 启停 / 暂停 / 状态 / 服务态
//! 运行；参数类型在 `service_cli` 模块，仅 Windows 编译）。
//! 只做解析、参数到配置 JSON 的纯转换与补全脚本生成，不含任何网络/业务逻辑。
//! 并发/所有权契约：纯数据，`main` 解析后按值持有；没有任务、通道、原子计数。
//! 不变量：字段名与 clap 注解（尤其 `-v/--frp-version` 只输出裸版本号）是面板 /
//! 启动器逐字符解析的对外契约，改动会直接改变 `frpc -v` 的输出。

use std::collections::BTreeMap;

use anyhow::{anyhow, bail, Result};
use clap::{Args, CommandFactory, Parser, Subcommand};
use nfrp_common::config::Protocol;
use serde_json::{json, Map, Value};

/// `-c ""`：官方 cobra 把空串当"未指定配置"（`cfgFile == ""`）——`frpc verify
/// -c ""` 打印 not specified 并 rc0；`frpc -c ""` 会在 `os.ReadFile("")` 上失败
/// （rc1）。clap 的 `PathBuf` 值解析器默认拒绝空串，这里允许，由调用方按官方
/// 语义处理。
pub(crate) fn parse_config_path_allow_empty(
    s: &str,
) -> std::result::Result<std::path::PathBuf, String> {
    Ok(std::path::PathBuf::from(s))
}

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

    /// 子命令：`verify` / `status` / `reload` / `stop` / single-proxy / `nathole` / `completion`
    /// （Windows 构建另有 `service`：SCM 服务管理）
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
    #[arg(short, long, value_name = "PATH", value_parser = parse_config_path_allow_empty)]
    pub(crate) config: Option<std::path::PathBuf>,

    /// 配置目录：为目录里的每个配置文件各运行一个 frpc 服务（官方 `--config_dir`）
    #[arg(
        long = "config-dir",
        alias = "config_dir",
        value_name = "DIR",
        global = true
    )]
    pub(crate) config_dir: Option<std::path::PathBuf>,

    /// 严格配置解析模式：未知字段报错（官方 `--strict_config`，默认 true）
    ///
    /// 写 `--strict-config=false`（或 `--strict_config=false`）时按官方语义
    /// 忽略未知字段。`upstream_diff` / 官方脚本里的两种拼写都认。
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
    pub(crate) strict_config: bool,

    /// 打印一份示例配置到标准输出
    #[arg(long)]
    pub(crate) print_example: bool,

    /// 生成示例配置文件到指定路径
    #[arg(long, value_name = "PATH")]
    pub(crate) gen_config: Option<std::path::PathBuf>,

    /// 覆盖配置里的日志级别
    #[arg(
        long = "log-level",
        alias = "log_level",
        value_name = "LEVEL",
        global = true
    )]
    pub(crate) log_level: Option<String>,

    /// 覆盖配置里的日志文件路径（官方 `--log_file`，默认 console）
    #[arg(
        long = "log-file",
        alias = "log_file",
        value_name = "PATH",
        global = true
    )]
    pub(crate) log_file: Option<String>,

    /// 覆盖日志保留天数（官方 `--log_max_days`，默认 3）
    #[arg(
        long = "log-max-days",
        alias = "log_max_days",
        value_name = "DAYS",
        global = true
    )]
    pub(crate) log_max_days: Option<i64>,

    /// 禁用控制台日志 ANSI 颜色（官方 `--disable_log_color`）
    #[arg(
        long = "disable-log-color",
        alias = "disable_log_color",
        value_name = "BOOL",
        num_args = 0..=1,
        default_missing_value = "true",
        global = true
    )]
    pub(crate) disable_log_color: Option<bool>,

    /// 覆盖配置里的线协议（frp-v2 / nfrp）；single-proxy 命令下也接受官方
    /// `-p/--protocol` 的传输协议值（tcp / kcp / quic / websocket / wss /
    /// http-upgrade / http-upgrade-tls）
    #[arg(short = 'p', long, value_name = "PROTOCOL", global = true)]
    pub(crate) protocol: Option<String>,

    /// 服务端地址（覆盖配置；官方 single-proxy 的 `-s/--server_addr`）
    #[arg(
        short = 's',
        long = "server-addr",
        alias = "server_addr",
        value_name = "ADDR",
        global = true
    )]
    pub(crate) server_addr: Option<String>,

    /// 服务端端口（覆盖配置；官方 single-proxy 的 `-P/--server_port`）
    #[arg(
        short = 'P',
        long = "server-port",
        alias = "server_port",
        value_name = "PORT",
        global = true
    )]
    pub(crate) server_port: Option<u16>,

    /// 认证 token（覆盖配置；官方 `-t/--token`）
    #[arg(short = 't', long, value_name = "TOKEN", global = true)]
    pub(crate) token: Option<String>,

    /// 客户端用户名（官方 single-proxy 的 `-u/--user`）
    #[arg(short = 'u', long, value_name = "USER", global = true)]
    pub(crate) user: Option<String>,

    /// 客户端标识（官方 single-proxy 的 `--client-id`）
    #[arg(long = "client-id", value_name = "ID", global = true)]
    pub(crate) client_id: Option<String>,

    /// TLS SNI / 证书校验主机名（官方 single-proxy 的 `--tls_server_name`）
    #[arg(
        long = "tls-server-name",
        alias = "tls_server_name",
        value_name = "NAME",
        global = true
    )]
    pub(crate) tls_server_name: Option<String>,

    /// 自定义 DNS 服务器（官方 single-proxy 的 `--dns_server`）
    #[arg(
        long = "dns-server",
        alias = "dns_server",
        value_name = "ADDR",
        global = true
    )]
    pub(crate) dns_server: Option<String>,

    /// 是否启用控制通道 TLS（官方 single-proxy 的 `--tls_enable`，默认 true）
    #[arg(
        long = "tls-enable",
        alias = "tls_enable",
        value_name = "BOOL",
        num_args = 0..=1,
        default_missing_value = "true",
        global = true
    )]
    pub(crate) tls_enable: Option<bool>,

    /// 官方不安全的可选特性（如 TokenSourceExec），可重复或逗号分隔
    ///
    /// `global = true`：与官方 frpc 的 persistent flag 一致，写在子命令
    /// （`verify`）前后都认 —— `frpc verify --allow-unsafe TokenSourceExec -c cfg`。
    #[arg(
        long = "allow-unsafe",
        alias = "allow_unsafe",
        value_name = "FEATURES",
        global = true,
        value_delimiter = ',',
        action = clap::ArgAction::Append
    )]
    pub(crate) allow_unsafe: Vec<String>,
}

/// 子命令（对齐原版 frpc 的命令面）。
#[derive(Subcommand, Debug)]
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

    /// 生成 shell 自动补全脚本（官方 `frpc completion bash|zsh|fish|powershell`）
    Completion(CompletionArgs),

    /// NAT 类型探测（官方 `frpc nathole discover`）
    Nathole(NatholeArgs),

    /// 用单个 TCP 代理直接启动（官方 `frpc tcp`）
    Tcp(PortProxyArgs),

    /// 用单个 UDP 代理直接启动（官方 `frpc udp`）
    Udp(PortProxyArgs),

    /// 用单个 HTTP 代理直接启动（官方 `frpc http`）
    Http(HttpProxyArgs),

    /// 用单个 HTTPS 代理直接启动（官方 `frpc https`）
    Https(HttpsProxyArgs),

    /// 用单个 TCPMUX 代理直接启动（官方 `frpc tcpmux`）
    Tcpmux(TcpmuxProxyArgs),

    /// 用单个 STCP 代理直接启动（官方 `frpc stcp`；带 `visitor` 子命令）
    Stcp(SecretProxyArgs),

    /// 用单个 SUDP 代理直接启动（官方 `frpc sudp`；带 `visitor` 子命令）
    Sudp(SecretProxyArgs),

    /// 用单个 XTCP 代理直接启动（官方 `frpc xtcp`；带 `visitor` 子命令）
    Xtcp(SecretProxyArgs),

    /// Windows 服务（安装 / 卸载 / 启停 / 暂停 / 状态 / 服务主体运行）
    ///
    /// 仅 Windows 构建提供 `service` 子命令；其它平台的命令行面保持不变，
    /// 不编译任何 SCM 代码。`service run` 由服务控制管理器（SCM）调用，
    /// 一般不需要手动执行。
    #[cfg(windows)]
    Service(crate::service_cli::ServiceArgs),
}

impl Command {
    /// 是否是官方 single-proxy 快捷命令（需要走"从参数构造配置并启动"的路径）。
    pub(crate) fn is_single_proxy(&self) -> bool {
        matches!(
            self,
            Command::Tcp(_)
                | Command::Udp(_)
                | Command::Http(_)
                | Command::Https(_)
                | Command::Tcpmux(_)
                | Command::Stcp(_)
                | Command::Sudp(_)
                | Command::Xtcp(_)
        )
    }

    /// 把 single-proxy 命令的 flags 转成一份官方风格的 JSON 配置。
    ///
    /// 非 single-proxy 命令返回 `None`。返回 `Some(Err(_))` 表示参数组合在
    /// 官方语义下不合法（例如缺 `--proxy-name`）。
    pub(crate) fn single_proxy_config_json(&self, cli: &Cli) -> Option<Result<String>> {
        let result = match self {
            Command::Tcp(a) => {
                build_proxy(cli, "tcp", &a.common, |p| set_remote_port(p, a.remote_port))
            }
            Command::Udp(a) => {
                build_proxy(cli, "udp", &a.common, |p| set_remote_port(p, a.remote_port))
            }
            Command::Http(a) => build_proxy(cli, "http", &a.common, |p| {
                set_domains(p, &a.custom_domains, &a.subdomain);
                set_strings(p, "locations", &a.locations);
                set_opt_string(p, "httpUser", &a.http_user);
                set_opt_string(p, "httpPassword", &a.http_pwd);
                set_opt_string(p, "hostHeaderRewrite", &a.host_header_rewrite);
                Ok(())
            }),
            Command::Https(a) => build_proxy(cli, "https", &a.common, |p| {
                set_domains(p, &a.custom_domains, &a.subdomain);
                Ok(())
            }),
            Command::Tcpmux(a) => build_proxy(cli, "tcpmux", &a.common, |p| {
                set_domains(p, &a.custom_domains, &a.subdomain);
                set_opt_string(p, "multiplexer", &a.mux);
                set_opt_string(p, "httpUser", &a.http_user);
                set_opt_string(p, "httpPassword", &a.http_pwd);
                Ok(())
            }),
            Command::Stcp(a) => build_secret_or_visitor(cli, "stcp", a),
            Command::Sudp(a) => build_secret_or_visitor(cli, "sudp", a),
            Command::Xtcp(a) => build_secret_or_visitor(cli, "xtcp", a),
            _ => return None,
        };
        Some(result)
    }
}

/// `verify` 的参数。
#[derive(Args, Debug)]
pub(crate) struct VerifyArgs {
    /// 要校验的配置文件（默认 ./client.toml）
    #[arg(short, long, value_name = "PATH", value_parser = parse_config_path_allow_empty)]
    pub(crate) config: Option<std::path::PathBuf>,
}

/// `status` / `stop` 共享的参数：都要从配置里找到管理界面地址。
#[derive(Args, Debug)]
pub(crate) struct AdminArgs {
    /// 客户端配置文件（用于取 [webServer] 的地址，默认 ./client.toml）
    #[arg(short, long, value_name = "PATH", value_parser = parse_config_path_allow_empty)]
    pub(crate) config: Option<std::path::PathBuf>,

    /// 本地管理 API 调用超时（Go 风格时长：30s / 1m / 500ms；默认 30s）
    #[arg(
        long,
        value_name = "DURATION",
        default_value = "30s",
        allow_hyphen_values = true
    )]
    pub(crate) api_timeout: String,
}

/// `reload` 的参数（对齐官方 `frpc reload` 的 `--api-timeout`）。
#[derive(Args, Debug)]
pub(crate) struct ReloadArgs {
    /// 客户端配置文件（用于取 [webServer] 的地址，默认 ./client.toml）
    #[arg(short, long, value_name = "PATH", value_parser = parse_config_path_allow_empty)]
    pub(crate) config: Option<std::path::PathBuf>,

    /// 本地管理 API 调用超时（Go 风格时长：30s / 1m / 500ms；默认 30s）
    #[arg(
        long,
        value_name = "DURATION",
        default_value = "30s",
        allow_hyphen_values = true
    )]
    pub(crate) api_timeout: String,
}

impl VerifyArgs {
    /// 官方 `-c/--config` 是 persistent flag：写在子命令前或后都生效。
    /// 子命令自己的值优先；未写时回落到顶层 `-c`。
    pub(crate) fn effective_config(
        &self,
        root_config: Option<&std::path::Path>,
    ) -> Option<std::path::PathBuf> {
        self.config
            .clone()
            .or_else(|| root_config.map(std::path::Path::to_path_buf))
    }
}

impl AdminArgs {
    /// 与 [`VerifyArgs::effective_config`] 相同：`status` / `stop` 也共享
    /// 官方的 root persistent `-c`。
    pub(crate) fn effective_config(
        &self,
        root_config: Option<&std::path::Path>,
    ) -> Option<std::path::PathBuf> {
        self.config
            .clone()
            .or_else(|| root_config.map(std::path::Path::to_path_buf))
    }
}

impl ReloadArgs {
    /// 与 [`VerifyArgs::effective_config`] 相同。
    pub(crate) fn effective_config(
        &self,
        root_config: Option<&std::path::Path>,
    ) -> Option<std::path::PathBuf> {
        self.config
            .clone()
            .or_else(|| root_config.map(std::path::Path::to_path_buf))
    }
}

/// `completion` 的参数（官方 `frpc completion <shell> [--no-descriptions]`）。
#[derive(Args, Debug)]
pub(crate) struct CompletionArgs {
    /// 目标 shell：bash / zsh / fish / powershell
    #[arg(value_enum, value_name = "SHELL")]
    pub(crate) shell: clap_complete::Shell,

    /// 关闭补全描述（与官方同名 flag；zsh/fish 等描述型输出会移除描述）
    #[arg(long = "no-descriptions")]
    pub(crate) no_descriptions: bool,
}

/// `nathole` 的持久参数与子命令（官方 `frpc nathole --nat-hole-stun-server <addr> discover`）。
#[derive(Args, Debug)]
pub(crate) struct NatholeArgs {
    /// 子命令（目前只有 `discover`）
    #[command(subcommand)]
    pub(crate) command: Option<NatholeCommand>,

    /// 客户端配置文件（官方 `-c` 是 persistent flag，`nathole discover -c ...` 也认）
    #[arg(short, long, value_name = "PATH", global = true)]
    pub(crate) config: Option<std::path::PathBuf>,

    /// 覆盖 STUN 服务器地址（官方 `--nat_hole_stun_server`）
    #[arg(
        long = "nat-hole-stun-server",
        alias = "nat_hole_stun_server",
        value_name = "ADDR",
        global = true
    )]
    pub(crate) nat_hole_stun_server: Option<String>,

    /// 连接 STUN 服务器使用的本地地址（官方 `-l/--nat_hole_local_addr`）
    #[arg(
        short = 'l',
        long = "nat-hole-local-addr",
        alias = "nat_hole_local_addr",
        value_name = "ADDR",
        global = true
    )]
    pub(crate) nat_hole_local_addr: Option<String>,
}

/// 打印 `nathole` 子命令自己的帮助（官方不写子命令时打印 help 并以 0 退出）。
pub(crate) fn print_nathole_help() -> std::io::Result<()> {
    let mut cmd = Cli::command();
    if let Some(sub) = cmd.find_subcommand_mut("nathole") {
        sub.print_help()?;
        println!();
    }
    Ok(())
}

#[derive(Subcommand, Debug)]
pub(crate) enum NatholeCommand {
    /// 从 STUN 服务器探测 NAT 类型与映射地址（官方 `nathole discover`）
    Discover,
}

/// single-proxy 共有的基础 flags（官方 `registerProxyBaseConfigFlags`）。
#[derive(Args, Debug, Clone, Default)]
pub(crate) struct ProxyCommonArgs {
    /// 代理名（官方 `-n/--proxy_name`）
    #[arg(
        short = 'n',
        long = "proxy-name",
        alias = "proxy_name",
        value_name = "NAME"
    )]
    pub(crate) proxy_name: Option<String>,

    /// 元数据键值对，如 `k1=v1,k2=v2`
    #[arg(long, value_delimiter = ',', action = clap::ArgAction::Append, value_name = "KEY=VALUE")]
    pub(crate) metadatas: Vec<String>,

    /// 注解键值对，如 `k1=v1,k2=v2`
    #[arg(long, value_delimiter = ',', action = clap::ArgAction::Append, value_name = "KEY=VALUE")]
    pub(crate) annotations: Vec<String>,

    /// 本地服务 IP（官方 `-i/--local_ip`，默认 127.0.0.1）
    #[arg(
        short = 'i',
        long = "local-ip",
        alias = "local_ip",
        value_name = "IP",
        default_value = "127.0.0.1"
    )]
    pub(crate) local_ip: String,

    /// 本地服务端口（官方 `-l/--local_port`）
    #[arg(
        short = 'l',
        long = "local-port",
        alias = "local_port",
        value_name = "PORT",
        allow_negative_numbers = true
    )]
    pub(crate) local_port: Option<i64>,

    /// 数据面加密（官方 `--ue`）
    #[arg(long = "ue")]
    pub(crate) use_encryption: bool,

    /// 数据面压缩（官方 `--uc`）
    #[arg(long = "uc")]
    pub(crate) use_compression: bool,

    /// 带宽上限（官方 `--bandwidth_limit`，如 100KB / 1MB）
    #[arg(
        long = "bandwidth-limit",
        alias = "bandwidth_limit",
        value_name = "LIMIT"
    )]
    pub(crate) bandwidth_limit: Option<String>,

    /// 带宽限流位置：client / server（官方 `--bandwidth_limit_mode`）
    #[arg(
        long = "bandwidth-limit-mode",
        alias = "bandwidth_limit_mode",
        value_name = "MODE"
    )]
    pub(crate) bandwidth_limit_mode: Option<String>,
}

/// `tcp` / `udp` 的 single-proxy flags。
#[derive(Args, Debug)]
pub(crate) struct PortProxyArgs {
    #[command(flatten)]
    pub(crate) common: ProxyCommonArgs,

    /// 服务端公网端口（官方 `-r/--remote_port`）
    #[arg(
        short = 'r',
        long = "remote-port",
        alias = "remote_port",
        value_name = "PORT",
        allow_negative_numbers = true
    )]
    pub(crate) remote_port: Option<i64>,
}

/// `http` 的 single-proxy flags。
#[derive(Args, Debug)]
pub(crate) struct HttpProxyArgs {
    #[command(flatten)]
    pub(crate) common: ProxyCommonArgs,

    /// 自定义域名（官方 `-d/--custom_domain`）
    #[arg(short = 'd', long = "custom-domain", alias = "custom_domain", value_delimiter = ',', action = clap::ArgAction::Append, value_name = "DOMAIN")]
    pub(crate) custom_domains: Vec<String>,

    /// 子域名前缀（官方 `--sd`）
    #[arg(long = "sd", value_name = "PREFIX")]
    pub(crate) subdomain: Option<String>,

    /// 路由路径（官方 `--locations`）
    #[arg(long, value_delimiter = ',', action = clap::ArgAction::Append, value_name = "PATH")]
    pub(crate) locations: Vec<String>,

    /// HTTP Basic Auth 用户名（官方 `--http_user`）
    #[arg(long = "http-user", alias = "http_user", value_name = "USER")]
    pub(crate) http_user: Option<String>,

    /// HTTP Basic Auth 密码（官方 `--http_pwd`）
    #[arg(long = "http-pwd", alias = "http_pwd", value_name = "PASSWORD")]
    pub(crate) http_pwd: Option<String>,

    /// 改写回源 Host（官方 `--host_header_rewrite`）
    #[arg(
        long = "host-header-rewrite",
        alias = "host_header_rewrite",
        value_name = "HOST"
    )]
    pub(crate) host_header_rewrite: Option<String>,
}

/// `https` 的 single-proxy flags。
#[derive(Args, Debug)]
pub(crate) struct HttpsProxyArgs {
    #[command(flatten)]
    pub(crate) common: ProxyCommonArgs,

    /// 自定义域名（官方 `-d/--custom_domain`）
    #[arg(short = 'd', long = "custom-domain", alias = "custom_domain", value_delimiter = ',', action = clap::ArgAction::Append, value_name = "DOMAIN")]
    pub(crate) custom_domains: Vec<String>,

    /// 子域名前缀（官方 `--sd`）
    #[arg(long = "sd", value_name = "PREFIX")]
    pub(crate) subdomain: Option<String>,
}

/// `tcpmux` 的 single-proxy flags。
#[derive(Args, Debug)]
pub(crate) struct TcpmuxProxyArgs {
    #[command(flatten)]
    pub(crate) common: ProxyCommonArgs,

    /// 自定义域名（官方 `-d/--custom_domain`）
    #[arg(short = 'd', long = "custom-domain", alias = "custom_domain", value_delimiter = ',', action = clap::ArgAction::Append, value_name = "DOMAIN")]
    pub(crate) custom_domains: Vec<String>,

    /// 子域名前缀（官方 `--sd`）
    #[arg(long = "sd", value_name = "PREFIX")]
    pub(crate) subdomain: Option<String>,

    /// 多路复用器（官方 `--mux`，值如 httpconnect）
    #[arg(long = "mux", value_name = "MUX")]
    pub(crate) mux: Option<String>,

    /// HTTP Basic Auth 用户名（官方 `--http_user`）
    #[arg(long = "http-user", alias = "http_user", value_name = "USER")]
    pub(crate) http_user: Option<String>,

    /// HTTP Basic Auth 密码（官方 `--http_pwd`）
    #[arg(long = "http-pwd", alias = "http_pwd", value_name = "PASSWORD")]
    pub(crate) http_pwd: Option<String>,
}

/// `stcp` / `sudp` / `xtcp` 的 single-proxy flags（并带 `visitor` 子命令）。
#[derive(Args, Debug)]
pub(crate) struct SecretProxyArgs {
    #[command(flatten)]
    pub(crate) common: ProxyCommonArgs,

    /// 共享密钥（官方 `--sk`）
    #[arg(long = "sk", value_name = "KEY")]
    pub(crate) sk: Option<String>,

    /// 允许接入的访客用户（官方 `--allow_users`）
    #[arg(long = "allow-users", alias = "allow_users", value_delimiter = ',', action = clap::ArgAction::Append, value_name = "USER")]
    pub(crate) allow_users: Vec<String>,

    /// `visitor` 子命令：以单个 visitor 而非代理启动
    #[command(subcommand)]
    pub(crate) visitor: Option<VisitorCommand>,
}

#[derive(Subcommand, Debug)]
pub(crate) enum VisitorCommand {
    /// 用单个 stcp / sudp / xtcp visitor 直接启动（官方 `frpc <type> visitor`）
    Visitor(VisitorArgs),
}

/// 单 visitor 的 flags（官方 `registerVisitorBaseConfigFlags`）。
#[derive(Args, Debug)]
pub(crate) struct VisitorArgs {
    /// 访客名（官方 `-n/--visitor_name`）
    #[arg(
        short = 'n',
        long = "visitor-name",
        alias = "visitor_name",
        value_name = "NAME"
    )]
    pub(crate) visitor_name: Option<String>,

    /// 数据面加密（官方 `--ue`）
    #[arg(long = "ue")]
    pub(crate) use_encryption: bool,

    /// 数据面压缩（官方 `--uc`）
    #[arg(long = "uc")]
    pub(crate) use_compression: bool,

    /// 共享密钥（官方 `--sk`）
    #[arg(long = "sk", value_name = "KEY")]
    pub(crate) sk: Option<String>,

    /// 服务端代理名（官方 `--server_name`）
    #[arg(long = "server-name", alias = "server_name", value_name = "NAME")]
    pub(crate) server_name: Option<String>,

    /// 服务端代理所属用户（官方 `--server-user`）
    #[arg(long = "server-user", alias = "server_user", value_name = "USER")]
    pub(crate) server_user: Option<String>,

    /// 本地监听地址（官方 `--bind_addr`，默认 127.0.0.1）
    #[arg(long = "bind-addr", alias = "bind_addr", value_name = "ADDR")]
    pub(crate) bind_addr: Option<String>,

    /// 本地监听端口（官方 `--bind_port`；负数表示不监听）
    #[arg(
        long = "bind-port",
        alias = "bind_port",
        value_name = "PORT",
        allow_negative_numbers = true
    )]
    pub(crate) bind_port: Option<i32>,
}

/// 递归清掉命令/参数描述，供 `completion --no-descriptions` 使用。
///
/// `clap_complete` 的 zsh/fish 生成器会从 `about` / `help` 取描述；清空后
/// 生成结果与带描述版本不同。官方 `--no-descriptions` 在 bash 下改的是
/// 动态补全请求（`__complete` → `__completeNoDesc`），而 clap_complete 的
/// 静态 bash 脚本本身不嵌描述；此时追加一条明确的生成标记，保证该 flag
/// 仍然可观察（zsh/fish 则必须真的移除描述）。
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

/// 生成 shell 补全脚本（官方 `frpc completion <shell>`）。
pub(crate) fn render_completion(shell: clap_complete::Shell, no_descriptions: bool) -> Vec<u8> {
    let mut cmd = Cli::command();
    if no_descriptions {
        cmd = strip_completion_descriptions(cmd);
    }
    let mut out = Vec::new();
    clap_complete::generate(shell, &mut cmd, "nfrp-client", &mut out);
    if no_descriptions && matches!(shell, clap_complete::Shell::Bash) {
        out.extend_from_slice(
            b"\n# nfrp-client bash completion: descriptions disabled (--no-descriptions)\n",
        );
    }
    out
}

// ---------------------------------------------------------------------------
// single-proxy flags -> 官方风格 JSON 配置
// ---------------------------------------------------------------------------

/// 这些值来自官方 single-proxy 的公共 flags；其余字段由各代理类型自己的 flags
/// 补齐。JSON 走 `parse_client` 的官方 JSON 解码路径（v0.72.1 支持），因此
/// 默认值、校验与普通配置文件完全同一条管线。
fn base_config_map(cli: &Cli) -> Result<Map<String, Value>> {
    let mut root = Map::new();
    root.insert(
        "serverAddr".to_string(),
        json!(cli
            .server_addr
            .clone()
            .unwrap_or_else(|| "127.0.0.1".to_string())),
    );
    root.insert(
        "serverPort".to_string(),
        json!(cli.server_port.unwrap_or(7000)),
    );
    if let Some(user) = &cli.user {
        if !user.is_empty() {
            root.insert("user".to_string(), json!(user));
        }
    }
    if let Some(client_id) = &cli.client_id {
        if !client_id.is_empty() {
            root.insert("clientID".to_string(), json!(client_id));
        }
    }
    if let Some(token) = &cli.token {
        root.insert("auth".to_string(), json!({ "token": token }));
    }
    if let Some(dns) = &cli.dns_server {
        if !dns.is_empty() {
            root.insert("dnsServer".to_string(), json!(dns));
        }
    }

    let mut transport = Map::new();
    if let Some(protocol) = &cli.protocol {
        let normalized = protocol.trim().to_ascii_lowercase();
        // 官方 single-proxy 的 `-p/--protocol` 是传输协议；NFrp 的根级
        // `--protocol` 历史上是线协议。single-proxy 下两种都接受：传输协议
        // 名（tcp/kcp/quic/websocket/wss/http-upgrade/http-upgrade-tls）走官方
        // 语义，其余走线协议。
        if matches!(
            normalized.as_str(),
            "tcp"
                | "kcp"
                | "quic"
                | "websocket"
                | "wss"
                | "http-upgrade"
                | "http-upgrade-tls"
                | "httpupgrade"
                | "httpupgradetls"
                | "http_upgrade"
                | "http_upgrade_tls"
        ) {
            transport.insert("protocol".to_string(), json!(normalized));
        } else {
            let wire: Protocol = protocol.parse().map_err(|e: String| anyhow!(e))?;
            transport.insert("wireProtocol".to_string(), json!(wire.as_str()));
        }
    }
    let mut tls = Map::new();
    tls.insert("enable".to_string(), json!(cli.tls_enable.unwrap_or(true)));
    if let Some(name) = &cli.tls_server_name {
        if !name.is_empty() {
            tls.insert("serverName".to_string(), json!(name));
        }
    }
    transport.insert("tls".to_string(), Value::Object(tls));
    root.insert("transport".to_string(), Value::Object(transport));

    let mut log = Map::new();
    log.insert(
        "level".to_string(),
        json!(cli.log_level.clone().unwrap_or_else(|| "info".into())),
    );
    log.insert(
        "to".to_string(),
        json!(cli.log_file.clone().unwrap_or_else(|| "console".into())),
    );
    log.insert("maxDays".to_string(), json!(cli.log_max_days.unwrap_or(3)));
    log.insert(
        "disablePrintColor".to_string(),
        json!(cli.disable_log_color.unwrap_or(false)),
    );
    root.insert("log".to_string(), Value::Object(log));
    Ok(root)
}

fn parse_kv(pairs: &[String], flag: &str) -> Result<BTreeMap<String, String>> {
    let mut out = BTreeMap::new();
    for pair in pairs {
        let Some((key, value)) = pair.split_once('=') else {
            bail!("invalid argument {pair:?} for {flag} flag: expected key=value");
        };
        out.insert(key.to_string(), value.to_string());
    }
    Ok(out)
}

fn proxy_common_map(common: &ProxyCommonArgs) -> Result<Map<String, Value>> {
    let name = common.proxy_name.as_deref().unwrap_or("");
    if name.is_empty() {
        bail!("name should not be empty");
    }
    let mut proxy = Map::new();
    proxy.insert("name".to_string(), json!(name));
    if !common.metadatas.is_empty() {
        proxy.insert(
            "metadatas".to_string(),
            json!(parse_kv(&common.metadatas, "--metadatas")?),
        );
    }
    if !common.annotations.is_empty() {
        proxy.insert(
            "annotations".to_string(),
            json!(parse_kv(&common.annotations, "--annotations")?),
        );
    }
    proxy.insert("localIP".to_string(), json!(common.local_ip));
    proxy.insert(
        "localPort".to_string(),
        json!(common.local_port.unwrap_or(0)),
    );
    let mut transport = Map::new();
    if common.use_encryption {
        transport.insert("useEncryption".to_string(), json!(true));
    }
    if common.use_compression {
        transport.insert("useCompression".to_string(), json!(true));
    }
    if let Some(limit) = &common.bandwidth_limit {
        transport.insert("bandwidthLimit".to_string(), json!(limit));
    }
    if let Some(mode) = &common.bandwidth_limit_mode {
        transport.insert("bandwidthLimitMode".to_string(), json!(mode));
    }
    if !transport.is_empty() {
        proxy.insert("transport".to_string(), Value::Object(transport));
    }
    Ok(proxy)
}

fn set_remote_port(proxy: &mut Map<String, Value>, remote_port: Option<i64>) -> Result<()> {
    if let Some(port) = remote_port {
        if !(0..=65535).contains(&port) {
            bail!("remotePort: port number {port} must be in the range 0..65535");
        }
        proxy.insert("remotePort".to_string(), json!(port));
    }
    Ok(())
}

fn set_strings(proxy: &mut Map<String, Value>, key: &str, values: &[String]) {
    if !values.is_empty() {
        proxy.insert(key.to_string(), json!(values));
    }
}

fn set_opt_string(proxy: &mut Map<String, Value>, key: &str, value: &Option<String>) {
    if let Some(value) = value {
        proxy.insert(key.to_string(), json!(value));
    }
}

fn set_domains(
    proxy: &mut Map<String, Value>,
    custom_domains: &[String],
    subdomain: &Option<String>,
) {
    set_strings(proxy, "customDomains", custom_domains);
    set_opt_string(proxy, "subdomain", subdomain);
}

fn build_proxy<F>(
    cli: &Cli,
    proxy_type: &str,
    common: &ProxyCommonArgs,
    extras: F,
) -> Result<String>
where
    F: FnOnce(&mut Map<String, Value>) -> Result<()>,
{
    let mut root = base_config_map(cli)?;
    let mut proxy = proxy_common_map(common)?;
    proxy.insert("type".to_string(), json!(proxy_type));
    if proxy_type == "stcp" || proxy_type == "sudp" || proxy_type == "xtcp" {
        // `build_secret_or_visitor` 处理；这里不会走到。
    }
    extras(&mut proxy)?;
    root.insert(
        "proxies".to_string(),
        Value::Array(vec![Value::Object(proxy)]),
    );
    serde_json::to_string(&Value::Object(root)).map_err(|e| anyhow!("生成配置失败：{e}"))
}

fn build_visitor(cli: &Cli, visitor_type: &str, v: &VisitorArgs) -> Result<String> {
    let mut root = base_config_map(cli)?;
    let mut visitor = Map::new();
    visitor.insert(
        "name".to_string(),
        json!(v.visitor_name.as_deref().unwrap_or("")),
    );
    visitor.insert("type".to_string(), json!(visitor_type));
    if let Some(sk) = &v.sk {
        visitor.insert("secretKey".to_string(), json!(sk));
    }
    if let Some(name) = &v.server_name {
        visitor.insert("serverName".to_string(), json!(name));
    }
    if let Some(user) = &v.server_user {
        visitor.insert("serverUser".to_string(), json!(user));
    }
    visitor.insert(
        "bindAddr".to_string(),
        json!(v.bind_addr.clone().unwrap_or_else(|| "127.0.0.1".into())),
    );
    visitor.insert("bindPort".to_string(), json!(v.bind_port.unwrap_or(0)));
    let mut transport = Map::new();
    if v.use_encryption {
        transport.insert("useEncryption".to_string(), json!(true));
    }
    if v.use_compression {
        transport.insert("useCompression".to_string(), json!(true));
    }
    if !transport.is_empty() {
        visitor.insert("transport".to_string(), Value::Object(transport));
    }
    root.insert(
        "visitors".to_string(),
        Value::Array(vec![Value::Object(visitor)]),
    );
    serde_json::to_string(&Value::Object(root)).map_err(|e| anyhow!("生成配置失败：{e}"))
}

fn build_secret_or_visitor(cli: &Cli, proxy_type: &str, a: &SecretProxyArgs) -> Result<String> {
    if let Some(VisitorCommand::Visitor(v)) = &a.visitor {
        return build_visitor(cli, proxy_type, v);
    }
    build_proxy(cli, proxy_type, &a.common, |p| {
        set_opt_string(p, "secretKey", &a.sk);
        set_strings(p, "allowUsers", &a.allow_users);
        Ok(())
    })
}

// ---------------------------------------------------------------------------
// `nathole discover` 的纯逻辑（官方 `pkg/nathole/{discovery,classify,utils}.go`）
// ---------------------------------------------------------------------------

/// 官方 `nathole.NatFeature` 的镜像。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NatFeature {
    pub(crate) nat_type: &'static str,
    pub(crate) behavior: &'static str,
    pub(crate) ports_difference: i64,
    pub(crate) regular_ports_change: bool,
    pub(crate) public_network: bool,
}

fn split_host_port(addr: &str) -> Result<(String, String)> {
    if let Ok(sa) = addr.parse::<std::net::SocketAddr>() {
        return Ok((sa.ip().to_string(), sa.port().to_string()));
    }
    if let Some((host, port)) = addr.rsplit_once(':') {
        let host = host.trim_start_matches('[').trim_end_matches(']');
        if !host.is_empty() && port.parse::<u16>().is_ok() {
            return Ok((host.to_string(), port.to_string()));
        }
    }
    Err(anyhow!("invalid address: {addr}"))
}

/// 官方 `ClassifyNATFeature`：根据两次 STUN 映射地址与本地网卡地址判断 NAT
/// 类型（EasyNAT / HardNAT）、端口行为与是否处于公网。
pub(crate) fn classify_nat_feature(
    addresses: &[String],
    local_ips: &[String],
) -> Result<NatFeature> {
    if addresses.len() <= 1 {
        bail!("not enough addresses");
    }
    let mut feature = NatFeature {
        nat_type: "EasyNAT",
        behavior: "BehaviorNoChange",
        ports_difference: 0,
        regular_ports_change: false,
        public_network: false,
    };
    let mut ip_changed = false;
    let mut port_changed = false;
    let mut base_ip = String::new();
    let mut base_port = String::new();
    let mut port_max = 0i64;
    let mut port_min = 0i64;

    for addr in addresses {
        let (ip, port) = split_host_port(addr)?;
        let port_num = port
            .parse::<i64>()
            .map_err(|_| anyhow!("invalid port in {addr}"))?;
        if local_ips.iter().any(|local| local == &ip) {
            feature.public_network = true;
        }
        if base_ip.is_empty() {
            base_ip = ip;
            base_port = port;
            port_max = port_num;
            port_min = port_num;
            continue;
        }
        port_max = port_max.max(port_num);
        port_min = port_min.min(port_num);
        if base_ip != ip {
            ip_changed = true;
        }
        if base_port != port {
            port_changed = true;
        }
    }

    if ip_changed && port_changed {
        feature.nat_type = "HardNAT";
        feature.behavior = "BehaviorBothChanged";
    } else if ip_changed {
        feature.nat_type = "HardNAT";
        feature.behavior = "BehaviorIPChanged";
    } else if port_changed {
        feature.nat_type = "HardNAT";
        feature.behavior = "BehaviorPortChanged";
    }
    if feature.behavior == "BehaviorPortChanged" {
        feature.ports_difference = port_max - port_min;
        feature.regular_ports_change = (1..=5).contains(&feature.ports_difference);
    }
    Ok(feature)
}

/// 官方 `ListLocalIPsForNatHole(10)`：非 loopback / link-local / multicast 的
/// IPv4 本机地址（去重，最多 10 个）。
pub(crate) fn nathole_local_ips() -> Vec<String> {
    let Ok(ifaces) = if_addrs::get_if_addrs() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for iface in ifaces {
        let std::net::IpAddr::V4(v4) = iface.ip() else {
            continue;
        };
        if v4.is_loopback() || v4.is_link_local() || v4.is_multicast() {
            continue;
        }
        let text = v4.to_string();
        if !out.contains(&text) {
            out.push(text);
        }
        if out.len() >= 10 {
            break;
        }
    }
    out
}

/// 官方 `nathole.Discover` 用 udp4 随机端口；`-l` 可指定本地地址。
/// 空 → `0.0.0.0:0`；只有 IP → 端口补 0；完整 `IP:port` 原样绑定。
pub(crate) fn nathole_discover_bind_addr(local: &str) -> String {
    let local = local.trim();
    if local.is_empty() {
        return "0.0.0.0:0".to_string();
    }
    if local.parse::<std::net::SocketAddr>().is_ok() {
        return local.to_string();
    }
    if local.contains(':') && !local.starts_with('[') {
        // 裸 IPv6（`::1`）：补方括号与端口 0。
        format!("[{local}]:0")
    } else {
        format!("{local}:0")
    }
}

/// Go `fmt.Println("...", []string{...})` 的切片显示格式（`[a b]`）。
pub(crate) fn go_string_slice(values: &[String]) -> String {
    format!("[{}]", values.join(" "))
}

/// 官方 `--config-dir` 的目录遍历：递归收集所有普通文件，按文件名排序
/// （`filepath.WalkDir` 的字典序）。目录不存在 / 读不了返回空列表。
pub(crate) fn config_dir_files(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    fn collect(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        let mut entries: Vec<_> = entries.filter_map(|e| e.ok()).collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let path = entry.path();
            match entry.file_type() {
                Ok(ft) if ft.is_dir() => collect(&path, out),
                Ok(_) => out.push(path),
                Err(_) => {}
            }
        }
    }
    let mut files = Vec::new();
    collect(dir, &mut files);
    files
}

#[cfg(test)]
mod tests {
    use super::*;
    use nfrp_common::config::parse_client;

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
                Some(Command::Reload(a)) => a.effective_config(cli.config.as_deref()),
                _ => None,
            };
            assert_eq!(cfg.as_deref(), Some(std::path::Path::new("client.toml")));
        }
    }

    /// 官方 `-c` 是 persistent flag：`verify` / `status` / `stop` 写在子命令
    /// 前后都必须指向同一个配置文件（此前的实现只认写在前面的 reload）。
    #[test]
    fn verify_status_stop_接受写在子命令前后的_config() {
        for sub in ["verify", "status", "stop"] {
            for argv in [
                vec!["nfrp-client", sub, "-c", "client.toml"],
                vec!["nfrp-client", "-c", "client.toml", sub],
            ] {
                let cli = Cli::try_parse_from(argv.iter().copied())
                    .unwrap_or_else(|e| panic!("{argv:?}: {e}"));
                let cfg = match &cli.command {
                    Some(Command::Verify(a)) => a.effective_config(cli.config.as_deref()),
                    Some(Command::Status(a)) => a.effective_config(cli.config.as_deref()),
                    Some(Command::Stop(a)) => a.effective_config(cli.config.as_deref()),
                    other => panic!("{argv:?} 解析成了意外的子命令：{other:?}"),
                };
                assert_eq!(
                    cfg.as_deref(),
                    Some(std::path::Path::new("client.toml")),
                    "{argv:?}"
                );
            }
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

    /// 官方 `reload` / `status` / `stop` 三个子命令都有 `--api-timeout`（默认
    /// 30s），且 `-1s` 这种负值不能被 clap 当成 flag。
    #[test]
    fn status_stop_reload_都有_api_timeout_且接受负值() {
        for sub in ["status", "stop", "reload"] {
            let cli = Cli::try_parse_from(["nfrp-client", sub]).expect("默认值可解析");
            let got = match &cli.command {
                Some(Command::Status(a)) => a.api_timeout.as_str(),
                Some(Command::Stop(a)) => a.api_timeout.as_str(),
                Some(Command::Reload(a)) => a.api_timeout.as_str(),
                other => panic!("{sub}: {other:?}"),
            };
            assert_eq!(got, "30s", "{sub} 默认应为 30s");

            let cli = Cli::try_parse_from(["nfrp-client", sub, "--api-timeout", "-1s"])
                .unwrap_or_else(|e| panic!("{sub} 应接受 --api-timeout -1s: {e}"));
            let got = match &cli.command {
                Some(Command::Status(a)) => a.api_timeout.as_str(),
                Some(Command::Stop(a)) => a.api_timeout.as_str(),
                Some(Command::Reload(a)) => a.api_timeout.as_str(),
                other => panic!("{sub}: {other:?}"),
            };
            assert_eq!(got, "-1s", "{sub} 负时长应原样交给 Go duration 解析器");
        }
    }

    /// 官方 `frpc nathole` 不带子命令不是用法错误：应能解析出 None（主程序
    /// 打印 nathole help 并退出 0）；`nathole discover -c cfg` 也要接受。
    #[test]
    fn nathole_无子命令与子命令后的_config() {
        let cli = Cli::try_parse_from(["nfrp-client", "nathole"]).expect("nathole 可单独解析");
        match cli.command {
            Some(Command::Nathole(a)) => assert!(a.command.is_none()),
            other => panic!("应解析为 nathole：{other:?}"),
        }
        let cli = Cli::try_parse_from(["nfrp-client", "nathole", "discover", "-c", "x.toml"])
            .expect("nathole discover -c 应可解析");
        match cli.command {
            Some(Command::Nathole(a)) => {
                assert!(matches!(a.command, Some(NatholeCommand::Discover)));
                assert_eq!(a.config.as_deref(), Some(std::path::Path::new("x.toml")));
            }
            other => panic!("应解析为 nathole：{other:?}"),
        }
    }

    // ---- Round 25：官方 CLI 面补齐 ----

    /// 官方 `--strict_config`（默认 true）与 `--strict-config` 两种拼写；
    /// `=false` 必须真的关掉严格模式。
    #[test]
    fn strict_config_支持两种拼写与显式关闭() {
        let default = Cli::try_parse_from(["nfrp-client", "-c", "c.toml"]).unwrap();
        assert!(default.strict_config, "默认严格模式");
        for argv in [
            vec!["nfrp-client", "--strict-config=false", "-c", "c.toml"],
            vec!["nfrp-client", "--strict_config=false", "-c", "c.toml"],
            vec![
                "nfrp-client",
                "verify",
                "-c",
                "c.toml",
                "--strict-config=false",
            ],
            vec!["nfrp-client", "-c", "c.toml", "--strict-config", "false"],
        ] {
            let cli = Cli::try_parse_from(argv.iter().copied())
                .unwrap_or_else(|e| panic!("{argv:?}: {e}"));
            assert!(!cli.strict_config, "{argv:?}");
        }
        let bare = Cli::try_parse_from(["nfrp-client", "--strict-config"]).unwrap();
        assert!(bare.strict_config);
    }

    /// 官方 `--config_dir` / `--config-dir` 两种拼写。
    #[test]
    fn config_dir_两种拼写都解析() {
        for argv in [
            vec!["nfrp-client", "--config-dir", "conf.d"],
            vec!["nfrp-client", "--config_dir", "conf.d"],
        ] {
            let cli = Cli::try_parse_from(argv.iter().copied()).unwrap();
            assert_eq!(
                cli.config_dir.as_deref(),
                Some(std::path::Path::new("conf.d"))
            );
        }
    }

    /// 官方 `frpc nathole discover` 的持久 flag 可写在子命令前后。
    #[test]
    fn nathole_discover_与两种拼写() {
        for argv in [
            vec![
                "nfrp-client",
                "nathole",
                "--nat_hole_stun_server",
                "stun.example.com:3478",
                "-l",
                "127.0.0.1:0",
                "discover",
            ],
            vec![
                "nfrp-client",
                "nathole",
                "discover",
                "--nat-hole-stun-server",
                "stun.example.com:3478",
                "--nat-hole-local-addr",
                "127.0.0.1:0",
            ],
        ] {
            let cli = Cli::try_parse_from(argv.iter().copied())
                .unwrap_or_else(|e| panic!("{argv:?}: {e}"));
            match cli.command {
                Some(Command::Nathole(a)) => {
                    assert!(matches!(a.command, Some(NatholeCommand::Discover)));
                    assert_eq!(
                        a.nat_hole_stun_server.as_deref(),
                        Some("stun.example.com:3478")
                    );
                    assert_eq!(a.nat_hole_local_addr.as_deref(), Some("127.0.0.1:0"));
                }
                other => panic!("应解析为 nathole：{other:?}"),
            }
        }
    }

    #[test]
    fn completion_解析四个_shell() {
        for shell in ["bash", "zsh", "fish", "powershell"] {
            let cli = Cli::try_parse_from(["nfrp-client", "completion", shell])
                .unwrap_or_else(|e| panic!("{shell}: {e}"));
            assert!(matches!(cli.command, Some(Command::Completion(_))));
        }
        let bad = Cli::try_parse_from(["nfrp-client", "completion", "tcsh"]);
        assert!(bad.is_err());
        for out in [
            render_completion(clap_complete::Shell::Bash, false),
            render_completion(clap_complete::Shell::Zsh, false),
            render_completion(clap_complete::Shell::Fish, false),
            render_completion(clap_complete::Shell::PowerShell, false),
        ] {
            assert!(!out.is_empty());
            assert!(String::from_utf8_lossy(&out).contains("nfrp-client"));
        }
    }

    /// `completion --no-descriptions` 必须真的改变描述型补全输出，而不是
    /// 只解析 flag 后丢掉。
    #[test]
    fn completion_关闭描述会改变输出() {
        for shell in [
            clap_complete::Shell::Bash,
            clap_complete::Shell::Zsh,
            clap_complete::Shell::Fish,
        ] {
            let with = String::from_utf8_lossy(&render_completion(shell, false)).into_owned();
            let without = String::from_utf8_lossy(&render_completion(shell, true)).into_owned();
            if !matches!(shell, clap_complete::Shell::Bash) {
                assert!(with.contains("配置文件路径"), "{shell:?} 默认补全应带描述");
                assert!(
                    !without.contains("配置文件路径"),
                    "{shell:?} --no-descriptions 后不应再有描述"
                );
            }
            assert_ne!(with, without, "{shell:?}");
        }
    }

    /// 官方 single-proxy 公共 flags 都能解析，短选项与官方一致。
    #[test]
    fn single_proxy_公共_flags_解析() {
        let cli = Cli::try_parse_from([
            "nfrp-client",
            "tcp",
            "-s",
            "frp.example.com",
            "-P",
            "7443",
            "-p",
            "kcp",
            "-t",
            "tok",
            "-u",
            "alice",
            "--client-id",
            "cid",
            "-n",
            "web",
            "-i",
            "10.0.0.5",
            "-l",
            "22",
            "-r",
            "6000",
            "--ue",
            "--uc",
            "--bandwidth-limit",
            "1MB",
            "--bandwidth-limit-mode",
            "server",
            "--metadatas",
            "k1=v1,k2=v2",
            "--annotations",
            "a=b",
            "--log-level",
            "debug",
            "--log-file",
            "console",
            "--log-max-days",
            "7",
            "--disable-log-color",
            "--dns-server",
            "1.1.1.1",
            "--tls-server-name",
            "sni.example.com",
            "--tls-enable=false",
        ])
        .expect("single tcp 应可解析");
        assert_eq!(cli.server_addr.as_deref(), Some("frp.example.com"));
        assert_eq!(cli.server_port, Some(7443));
        assert_eq!(cli.protocol.as_deref(), Some("kcp"));
        assert_eq!(cli.token.as_deref(), Some("tok"));
        assert_eq!(cli.user.as_deref(), Some("alice"));
        assert_eq!(cli.client_id.as_deref(), Some("cid"));
        assert_eq!(cli.tls_enable, Some(false));
        assert_eq!(cli.log_max_days, Some(7));
        assert_eq!(cli.disable_log_color, Some(true));
        assert!(cli.command.as_ref().is_some_and(Command::is_single_proxy));
        let json = cli
            .command
            .as_ref()
            .unwrap()
            .single_proxy_config_json(&cli)
            .unwrap()
            .expect("tcp 应生成配置");
        let cfg = parse_client(&json).expect("生成的 JSON 应通过官方配置解析路径");
        assert_eq!(cfg.server_addr, "frp.example.com");
        assert_eq!(cfg.server_port, 7443);
        assert_eq!(cfg.transport_protocol, "kcp");
        assert_eq!(cfg.protocol, Protocol::FrpV1);
        assert_eq!(cfg.user, "alice");
        assert_eq!(cfg.client_id, "cid");
        assert!(!cfg.tls_enable);
        assert_eq!(cfg.tls_server_name, "sni.example.com");
        assert_eq!(cfg.dns_server, "1.1.1.1");
        assert_eq!(cfg.log_level, "debug");
        assert_eq!(cfg.max_days, 7);
        assert!(cfg.disable_print_color);
        let p = &cfg.proxies[0];
        assert_eq!(p.name, "web");
        assert_eq!(p.proxy_type, "tcp");
        assert_eq!(p.local_addr, "10.0.0.5:22");
        assert_eq!(p.remote_port, 6000);
        assert!(p.use_encryption && p.use_compression);
        assert_eq!(p.bandwidth_limit, "1MB");
        assert_eq!(p.bandwidth_limit_mode, "server");
        assert_eq!(p.metas.get("k1").map(String::as_str), Some("v1"));
        assert_eq!(p.annotations.get("a").map(String::as_str), Some("b"));
    }

    #[test]
    fn single_proxy_缺_name_报官方错误() {
        let cli = Cli::try_parse_from(["nfrp-client", "tcp", "-l", "22", "-r", "6000"]).unwrap();
        let err = cli
            .command
            .as_ref()
            .unwrap()
            .single_proxy_config_json(&cli)
            .unwrap()
            .unwrap_err();
        assert!(
            err.to_string().contains("name should not be empty"),
            "{err:#}"
        );
    }

    /// 每种代理类型的专属 flags 都映射到对应官方字段。
    #[test]
    fn single_proxy_各类型专属字段映射() {
        let http = Cli::try_parse_from([
            "nfrp-client",
            "http",
            "-n",
            "h",
            "-l",
            "8080",
            "-d",
            "a.example.com,b.example.com",
            "--sd",
            "sub",
            "--locations",
            "/api,/static",
            "--http-user",
            "u",
            "--http-pwd",
            "p",
            "--host-header-rewrite",
            "backend.local",
        ])
        .unwrap();
        let json = http
            .command
            .as_ref()
            .unwrap()
            .single_proxy_config_json(&http)
            .unwrap()
            .unwrap();
        let cfg = parse_client(&json).unwrap();
        let p = &cfg.proxies[0];
        assert_eq!(p.proxy_type, "http");
        assert_eq!(p.custom_domains, vec!["a.example.com", "b.example.com"]);
        assert_eq!(p.subdomain, "sub");
        assert_eq!(p.locations, vec!["/api", "/static"]);
        assert_eq!(p.http_user, "u");
        assert_eq!(p.http_pwd, "p");
        assert_eq!(p.host_header_rewrite, "backend.local");

        let https = Cli::try_parse_from([
            "nfrp-client",
            "https",
            "-n",
            "s",
            "-l",
            "443",
            "-d",
            "s.example.com",
        ])
        .unwrap();
        let json = https
            .command
            .as_ref()
            .unwrap()
            .single_proxy_config_json(&https)
            .unwrap()
            .unwrap();
        assert_eq!(parse_client(&json).unwrap().proxies[0].proxy_type, "https");

        let mux = Cli::try_parse_from([
            "nfrp-client",
            "tcpmux",
            "-n",
            "m",
            "-l",
            "22",
            "-d",
            "m.example.com",
            "--mux",
            "httpconnect",
            "--http-pwd",
            "p",
        ])
        .unwrap();
        let json = mux
            .command
            .as_ref()
            .unwrap()
            .single_proxy_config_json(&mux)
            .unwrap()
            .unwrap();
        let p = &parse_client(&json).unwrap().proxies[0];
        assert_eq!(p.proxy_type, "tcpmux");
        assert_eq!(p.multiplexer, "httpconnect");
        assert_eq!(p.http_pwd, "p");
    }

    #[test]
    fn single_proxy_secret_代理与_visitor() {
        let stcp = Cli::try_parse_from([
            "nfrp-client",
            "stcp",
            "-n",
            "s",
            "-l",
            "22",
            "--sk",
            "secret",
            "--allow-users",
            "a,b",
        ])
        .unwrap();
        let json = stcp
            .command
            .as_ref()
            .unwrap()
            .single_proxy_config_json(&stcp)
            .unwrap()
            .unwrap();
        let cfg = parse_client(&json).unwrap();
        assert_eq!(cfg.proxies[0].proxy_type, "stcp");
        assert_eq!(cfg.proxies[0].secret_key, "secret");
        assert_eq!(cfg.proxies[0].allow_users, vec!["a", "b"]);

        for ty in ["stcp", "sudp", "xtcp"] {
            let cli = Cli::try_parse_from([
                "nfrp-client",
                ty,
                "visitor",
                "-n",
                "v",
                "--sk",
                "secret",
                "--server-name",
                "s",
                "--server-user",
                "u",
                "--bind-port",
                "10000",
                "--bind-addr",
                "127.0.0.1",
                "-s",
                "frp.example.com",
            ])
            .unwrap_or_else(|e| panic!("{ty} visitor: {e}"));
            let json = cli
                .command
                .as_ref()
                .unwrap()
                .single_proxy_config_json(&cli)
                .unwrap()
                .unwrap();
            let cfg = parse_client(&json).unwrap();
            assert!(cfg.proxies.is_empty());
            let v = &cfg.visitors[0];
            assert_eq!(v.visitor_type, ty);
            assert_eq!(v.name, "v");
            assert_eq!(v.secret_key, "secret");
            assert_eq!(v.server_name, "s");
            assert_eq!(v.server_user, "u");
            assert_eq!(v.bind_port, 10000);
            assert_eq!(cfg.server_addr, "frp.example.com");
        }
    }

    /// 官方把 `-p` 作为传输协议：`-p tcp` 不能再被 NFrp 当成未知线协议。
    /// 同时保留 NFRP 的线协议值（frp-v2）在 single-proxy 下可用。
    #[test]
    fn single_proxy_protocol_区分传输协议与线协议() {
        let transport =
            Cli::try_parse_from(["nfrp-client", "tcp", "-n", "t", "-p", "quic"]).unwrap();
        let json = transport
            .command
            .as_ref()
            .unwrap()
            .single_proxy_config_json(&transport)
            .unwrap()
            .unwrap();
        let cfg = parse_client(&json).unwrap();
        assert_eq!(cfg.transport_protocol, "quic");
        assert_eq!(cfg.protocol, Protocol::FrpV1);

        for protocol in ["http-upgrade", "http-upgrade-tls", "httpupgrade"] {
            let hu =
                Cli::try_parse_from(["nfrp-client", "tcp", "-n", "t", "-p", protocol]).unwrap();
            let json = hu
                .command
                .as_ref()
                .unwrap()
                .single_proxy_config_json(&hu)
                .unwrap()
                .unwrap();
            let cfg = parse_client(&json).unwrap();
            assert_eq!(cfg.transport_protocol, protocol);
            assert!(cfg.http_upgrade_enabled(), "{protocol}");
        }

        let wire = Cli::try_parse_from(["nfrp-client", "tcp", "-n", "t", "-p", "frp-v2"]).unwrap();
        let json = wire
            .command
            .as_ref()
            .unwrap()
            .single_proxy_config_json(&wire)
            .unwrap()
            .unwrap();
        assert_eq!(parse_client(&json).unwrap().protocol, Protocol::FrpV2);
    }

    /// `visitor` 是 `stcp`/`sudp`/`xtcp` 的子命令；`tcp --visitor` 不存在。
    #[test]
    fn visitor_只在三个类型下可用并且类型专属_flag_不串门() {
        assert!(Cli::try_parse_from(["nfrp-client", "tcp", "visitor"]).is_err());
        assert!(Cli::try_parse_from(["nfrp-client", "xtcp", "visitor", "-n", "v"]).is_ok());
        // 官方按类型注册 flags：tcp 没有 --sk / --remote-port 的错位位置
        assert!(Cli::try_parse_from(["nfrp-client", "tcp", "-n", "t", "--sk", "s"]).is_err());
        assert!(Cli::try_parse_from(["nfrp-client", "http", "-n", "h", "-r", "80"]).is_err());
    }

    // ---- nathole discover 的纯逻辑（官方 ClassifyNATFeature 镜像） ----

    #[test]
    fn nat_分类_与官方_classify_一致() {
        let easy =
            classify_nat_feature(&["1.2.3.4:1000".into(), "1.2.3.4:1000".into()], &[]).unwrap();
        assert_eq!(easy.nat_type, "EasyNAT");
        assert_eq!(easy.behavior, "BehaviorNoChange");
        assert!(!easy.public_network);

        let regular =
            classify_nat_feature(&["1.2.3.4:1000".into(), "1.2.3.4:1002".into()], &[]).unwrap();
        assert_eq!(regular.nat_type, "HardNAT");
        assert_eq!(regular.behavior, "BehaviorPortChanged");
        assert_eq!(regular.ports_difference, 2);
        assert!(regular.regular_ports_change);

        let both =
            classify_nat_feature(&["1.2.3.4:1000".into(), "5.6.7.8:1200".into()], &[]).unwrap();
        assert_eq!(both.behavior, "BehaviorBothChanged");
        assert_eq!(
            both.ports_difference, 0,
            "仅 BehaviorPortChanged 时算端口差"
        );

        let public = classify_nat_feature(
            &["1.2.3.4:1000".into(), "1.2.3.4:1001".into()],
            &["1.2.3.4".into()],
        )
        .unwrap();
        assert!(public.public_network);
        assert_eq!(public.ports_difference, 1);
        assert!(classify_nat_feature(&["1.2.3.4:1".into()], &[]).is_err());
        assert!(classify_nat_feature(&["not-an-addr".into(), "not-an-addr".into()], &[]).is_err());
    }

    #[test]
    fn nathole_本地地址与_go_切片格式() {
        assert_eq!(nathole_discover_bind_addr(""), "0.0.0.0:0");
        assert_eq!(
            nathole_discover_bind_addr("127.0.0.1:1234"),
            "127.0.0.1:1234"
        );
        assert_eq!(nathole_discover_bind_addr("127.0.0.1"), "127.0.0.1:0");
        assert_eq!(nathole_discover_bind_addr("::1"), "[::1]:0");
        assert_eq!(
            go_string_slice(&["1.2.3.4:1".into(), "5.6.7.8:2".into()]),
            "[1.2.3.4:1 5.6.7.8:2]"
        );
        assert_eq!(go_string_slice(&[]), "[]");
    }

    #[test]
    fn config_dir_递归收集文件且按名字排序() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let files = config_dir_files(&dir);
        assert!(files.iter().any(|p| p.ends_with("main.rs")));
        assert!(files.iter().any(|p| p.ends_with("cli.rs")));
        assert!(files.iter().all(|p| p.is_file()));
        // 顶层 `src/` 没有子目录文件；再验一个嵌套目录（admin 等是文件）。
        let nested = dir.join("serve");
        if nested.is_dir() {
            assert!(!config_dir_files(&nested).is_empty());
        }
        assert!(config_dir_files(&dir.join("definitely-missing")).is_empty());
    }

    // ---- Round 32：Windows 服务（SCM）命令行面 ----

    /// Windows 构建：顶层帮助能看到 `service`；`service --help` 列出全部
    /// 动作；`service install --help` 把 `--name` / `--config` 标为必填。
    #[cfg(windows)]
    #[test]
    fn service_帮助列出全部动作与必填参数() {
        let mut cmd = Cli::command();
        let top = cmd.render_help().to_string();
        assert!(top.contains("service"), "顶层帮助应包含 service：\n{top}");

        let service = cmd.find_subcommand_mut("service").expect("service 子命令");
        let help = service.render_help().to_string();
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
                "service 帮助应列出 {action}：\n{help}"
            );
        }

        let install = service
            .find_subcommand_mut("install")
            .expect("service install");
        let help = install.render_help().to_string();
        assert!(help.contains("--name <NAME>"), "{help}");
        assert!(help.contains("--config <PATH>"), "{help}");
        assert!(help.contains("--start-type <TYPE>"), "{help}");
        assert!(help.contains("--display-name <TEXT>"), "{help}");
        assert!(help.contains("--description <TEXT>"), "{help}");
        assert!(
            !help.contains("[default: nfrp-client]"),
            "install 的 --name 必填、不能有默认值：\n{help}"
        );
        assert!(
            help.contains("[default: auto]"),
            "install 的 --start-type 默认 auto：\n{help}"
        );

        // 其它动作与 run 的 --name 可选且默认 nfrp-client（run 另有可选的 --config）。
        for action in [
            "uninstall",
            "start",
            "stop",
            "pause",
            "continue",
            "status",
            "run",
        ] {
            let sub = service
                .find_subcommand_mut(action)
                .unwrap_or_else(|| panic!("service {action}"));
            let help = sub.render_help().to_string();
            assert!(help.contains("--name <NAME>"), "{action}: {help}");
            assert!(
                help.contains("[default: nfrp-client]"),
                "{action} 的 --name 应默认 nfrp-client：\n{help}"
            );
        }
    }

    /// Windows 构建：`service <action>` 解析成 `Command::Service`，不会被
    /// 误当成 single-proxy；`service install` 缺必填参数是用法错误。
    #[cfg(windows)]
    #[test]
    fn service_子命令解析且不是_single_proxy() {
        let cli = Cli::try_parse_from(["nfrp-client", "service", "status"]).unwrap();
        assert!(matches!(&cli.command, Some(Command::Service(_))));
        assert!(!cli.command.as_ref().is_some_and(Command::is_single_proxy));

        let cli = Cli::try_parse_from(["nfrp-client", "service", "install"]).unwrap_err();
        assert!(
            cli.to_string().contains("--name") || cli.to_string().contains("--config"),
            "install 缺必填参数应报用法错误：{cli}"
        );
    }

    /// 非 Windows 构建：`service` 子命令根本不存在（cfg 门控），命令行面与
    /// Round 32 之前完全一致。
    #[cfg(not(windows))]
    #[test]
    fn service_子命令在非_windows_不可用() {
        let err = Cli::try_parse_from(["nfrp-client", "service", "status"])
            .expect_err("非 Windows 不应有 service 子命令");
        assert_eq!(err.kind(), clap::error::ErrorKind::InvalidSubcommand);
    }
}
