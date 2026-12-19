//! `nfrp-client`：frp v2 兼容的客户端（等价于原版 frpc）。
//!
//! 支持的代理类型：`tcp` / `udp` / `http` / `https` / `tcpmux` / `stcp` /
//! `xtcp` / `sudp`（与官方 frpc 一致；对应的 visitor 侧是 `stcp` / `xtcp` / `sudp`）。
//! 其中 http / https 在客户端侧与 tcp 无差别（服务端已经把 HTTP 语义处理完了，
//! 客户端只负责把裸字节转给内网服务）；stcp / xtcp 还额外支持 `[[visitors]]`
//! （作为接入方）。
//!
//! Windows 构建另有 `service` 子命令（`service_cli` 模块）：经 SCM 安装 /
//! 启停 / 暂停服务；`service run` 由 SCM 拉起，切换配置目录后走同一条
//! `run_normal` 启动路径。

mod health;
mod nlink;
mod p2p;
mod plugin;
mod plugin_bridge;
mod registry;
mod reload;
mod runtime_metrics;
mod store;
mod udp_proxy;
mod visitor;
// VirtualNet 客户端侧随 feature 裁剪
#[cfg(feature = "vnet")]
mod vnet;
#[cfg(feature = "vnet")]
mod vnet_wire;
mod web;

mod admin;
mod cli;
mod commands;
mod dial;
mod link;
mod reports;
#[cfg(windows)]
mod service_cli;
mod session;
mod work_conn;

#[cfg(test)]
mod tests;

use std::{sync::Arc, time::Duration};

use anyhow::{anyhow, bail, Context, Result};
use clap::Parser;
use nfrp_common::{
    config::{
        default_config_path, load_client_config, parse_client_with_strict, ClientConfig, Protocol,
        VisitorConfig,
    },
    frp::conn,
    util,
};
use tracing::{debug, error, info, warn};

pub(crate) use link::ServerLink;
#[cfg(feature = "vnet")]
pub(crate) use session::current_credential;
pub(crate) use session::ClientSession;
pub(crate) use work_conn::spawn_work_conn;

use crate::{
    admin::{check_web_server_is_safe, cmd_reload, cmd_status, cmd_stop, cmd_verify},
    cli::{Cli, Command, NatholeArgs, NatholeCommand},
    session::{run_session, SessionDeps},
};

#[tokio::main]
async fn main() -> Result<()> {
    // 官方 frpc（cobra）对未知 flag / 未知子命令 / 非法 flag 值统一退出 1，
    // 只有 `--help` / `-h` 退出 0；clap 默认对用法错误退出 2。这里按官方口径
    // 归一化退出码（帮助仍走 0）。
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(e) if e.kind() == clap::error::ErrorKind::InvalidSubcommand => {
            // 官方 `frpc nathole <未知子命令>` 打印 nathole help 并以 0 退出。
            if std::env::args_os().any(|a| a == "nathole") {
                let _ = cli::print_nathole_help();
                std::process::exit(0);
            }
            let _ = e.print();
            std::process::exit(1);
        }
        Err(e) => {
            let code = if e.exit_code() == 0 { 0 } else { 1 };
            let _ = e.print();
            std::process::exit(code);
        }
    };

    if cli.pkg_version {
        println!("nfrp-client {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    // 必须**第一个**处理：原版 frpc 的 `-v` 就是"打印版本号然后退出"，
    // 面板/启动器会在拉起隧道之前先跑它做格式协商。
    if cli.version || cli.frp_version {
        println!("{}", nfrp_common::frp::FRP_WIRE_VERSION);
        return Ok(());
    }

    // Windows 服务子命令（`nfrp-client service ...`，仅 Windows 构建存在）：
    // * install / uninstall / start / stop / pause / continue / status 是一次性
    //   管理动作，直接调用 SCM，不加载客户端配置、不启动任何网络任务；
    // * `service run` 由 SCM 按安装时写入的 ImagePath 拉起：解析并切换工作
    //   目录后，经核心 `run_service` 回到下面的 [`run_normal`]。
    #[cfg(windows)]
    if matches!(&cli.command, Some(Command::Service(_))) {
        return service_cli::run(cli).await;
    }

    run_normal(cli).await
}

/// 普通客户端启动路径（无子命令 / verify / reload / status / stop /
/// completion / nathole / single-proxy）。
///
/// 这里就是 Round 32 之前 `main` 的完整函数体；`service run` 在把工作目录
/// 切到配置文件所在目录、把 `cli.config` 设成绝对路径并清掉 `service`
/// 子命令后，也走同一条路径（与 `nfrp-client -c <abs cfg>` 完全一致）。
async fn run_normal(cli: Cli) -> Result<()> {
    // 子命令：管理类 / 补全 / nathole 处理完直接退出；single-proxy 命令继续走
    // 下面的"构造配置并启动"路径。
    if let Some(cmd) = &cli.command {
        match cmd {
            Command::Verify(a) => {
                return cmd_verify(
                    a,
                    &cli.allow_unsafe,
                    cli.strict_config,
                    cli.config.as_deref(),
                )
            }
            Command::Status(a) => {
                return cmd_status(a, cli.strict_config, cli.config.as_deref()).await
            }
            Command::Reload(a) => {
                return cmd_reload(a, cli.config.as_deref(), cli.strict_config).await
            }
            Command::Stop(a) => return cmd_stop(a, cli.strict_config, cli.config.as_deref()).await,
            Command::Completion(a) => {
                use std::io::Write as _;
                let script = cli::render_completion(a.shell, a.no_descriptions);
                std::io::stdout().write_all(&script)?;
                return Ok(());
            }
            Command::Nathole(a) => {
                if a.command.is_none() {
                    // 官方 `frpc nathole`（不带子命令）打印 nathole help 并退出 0。
                    cli::print_nathole_help()?;
                    return Ok(());
                }
                let config = a.config.as_deref().or(cli.config.as_deref());
                return nathole_discover(a, config, cli.strict_config).await;
            }
            _ => debug_assert!(cmd.is_single_proxy()),
        }
    }

    if cli.print_example {
        println!("{}", ClientConfig::example_toml());
        return Ok(());
    }
    if let Some(path) = &cli.gen_config {
        ClientConfig::write_example(path)?;
        println!("已生成示例配置：{}", path.display());
        return Ok(());
    }

    // 官方 `--config-dir`：仅根命令（没有子命令）时生效；为目录里每个文件各跑
    // 一个 frpc 服务。用子进程实现，每个服务有独立的进程级管理状态
    // （reload/admin state），与官方"每个文件一个 frpc service"等价。
    if cli.command.is_none() {
        if let Some(dir) = &cli.config_dir {
            return run_config_dir(dir, &cli).await;
        }
    }

    let (path, mut cfg) = if let Some(cmd) = &cli.command {
        // single-proxy 快捷命令：官方不读 `-c`（`-c` 只是 root 的持久 flag），
        // 配置完全来自命令行 flags。这里构造官方风格 JSON 并走 v0.72.1 的
        // JSON 解码 + 校验管线（与配置文件同一套默认值/校验）。
        let json = cmd
            .single_proxy_config_json(&cli)
            .ok_or_else(|| anyhow!("内部错误：非 single-proxy 命令走到 single-proxy 配置构造路径"))?
            .map_err(anyhow::Error::msg)?;
        let cfg = parse_client_with_strict(&json, cli.strict_config)
            .context("解析 single-proxy 命令行参数失败")?;
        // single-proxy 没有配置文件；reload / `/api/config` 的路径相关行为按
        // "无配置文件"处理（官方同样不读 cfgFile）。
        (std::path::PathBuf::from("<single-proxy>"), cfg)
    } else {
        let path = cli
            .config
            .clone()
            .unwrap_or_else(|| default_config_path("client.toml"));
        if !path.exists() {
            bail!(
                "配置文件不存在：{}\n可先执行：{} --gen-config {}",
                path.display(),
                std::env::args()
                    .next()
                    .unwrap_or_else(|| "nfrp-client".into()),
                path.display()
            );
        }
        // 官方 `--strict-config`（默认 true）；false 时未知字段按官方语义忽略。
        let mut cfg = load_client_config(&path, cli.strict_config)
            .with_context(|| format!("读取配置 {} 失败", path.display()))?;
        if let Some(p) = &cli.protocol {
            cfg.protocol = p.parse::<Protocol>().map_err(anyhow::Error::msg)?;
        }
        if let Some(a) = &cli.server_addr {
            cfg.server_addr = a.clone();
        }
        if let Some(p) = cli.server_port {
            cfg.server_port = i64::from(p);
        }
        if let Some(t) = &cli.token {
            cfg.token = t.clone();
            cfg.auth.token = t.clone();
        }
        // 与官方 single-proxy 同名的其余 flag 也作为普通启动的覆盖项；没给
        // （`Option::None`）时不动配置文件里的值。
        if let Some(v) = &cli.log_file {
            cfg.log_to = v.clone();
        }
        if let Some(v) = cli.log_max_days {
            // 官方 `LogConfig.Complete()` 的 `EmptyOr(0, 3)`。
            cfg.max_days = if v == 0 {
                nfrp_common::config::DEFAULT_LOG_MAX_DAYS
            } else {
                v
            };
        }
        if let Some(v) = cli.disable_log_color {
            cfg.disable_print_color = v;
        }
        if let Some(v) = &cli.tls_server_name {
            cfg.tls_server_name = v.clone();
        }
        if let Some(v) = &cli.dns_server {
            cfg.dns_server = v.clone();
        }
        if let Some(v) = cli.tls_enable {
            cfg.tls_enable = v;
        }
        if let Some(v) = &cli.user {
            cfg.user = v.clone();
        }
        if let Some(v) = &cli.client_id {
            cfg.client_id = v.clone();
        }
        (path, cfg)
    };

    let level = cli
        .log_level
        .clone()
        .unwrap_or_else(|| cfg.log_level.clone());
    util::init_tracing(&level, &cfg.log_to, cfg.max_days, cfg.disable_print_color);

    // `auth.tokenSource` —— 从文件 / 外部命令取 token。
    //
    // 位置很关键：必须在 CLI 的 `-t/--token` **之后**、真正登录**之前**。
    // 官方 `validateAuthTokenSource` 要求 `auth.token` 与 `auth.tokenSource`
    // 互斥（`finalize_client_config` 已在解析阶段报
    // `cannot specify both auth.token and auth.tokenSource`）。这里保留兜底：
    // 若仍同时存在（绕过配置解析的构造），以 tokenSource 为准并告警。
    //
    // CLI 显式给了 `-t` 是用户的即时意图，优先级最高；但只要 tokenSource
    // 存在且 CLI 没给，就走 tokenSource。
    //
    // 先统一校验形状与安全门（**含** `auth.oidc.tokenSource`）：官方
    // `validateAuthConfig` 不看 `auth.method`，verify 与启动都跑同一套。
    cfg.auth.validate_token_source(&cli.allow_unsafe)?;
    if let Some(src) = cfg.auth.token_source.clone() {
        if cli.token.is_some() {
            debug!("命令行给了 -t/--token，本次忽略 auth.tokenSource");
        } else {
            // 形状与安全门已在上面校验过（与 `verify` 共用同一条路径），
            // 这里只负责把"写错 / 未放行"报在取 token 之前。
            match src.kind.as_str() {
                "file" => {
                    let p = src
                        .file
                        .as_ref()
                        .map(|f| f.path.as_str())
                        .unwrap_or_default();
                    info!("认证令牌来自文件 [{}]", p);
                }
                "exec" => {
                    // exec 会执行外部程序，必须让审计日志能看见
                    let c = src
                        .exec
                        .as_ref()
                        .map(|e| e.command.as_str())
                        .unwrap_or_default();
                    info!("认证令牌来自外部命令 [{}]（以本进程身份执行）", c);
                }
                _ => {}
            }
            let resolved = src
                .resolve()
                .with_context(|| "从 auth.tokenSource 读取认证令牌失败")?;
            if !cfg.token.is_empty() && cfg.token != resolved {
                warn!(
                    "auth.token 与 auth.tokenSource 同时配置且值不同，\
                     （配置校验已要求二者互斥；此处兜底）以 tokenSource 为准"
                );
            }
            cfg.token = resolved.clone();
            cfg.auth.token = resolved;
        }
    }

    // 官方 frp 支持、但 nfrp **未实现**的字段：官方 frpc 默认 strict 解析，
    // 未知字段**直接报错**；FrpX 的 serde 不拒绝未知字段，于是它们被**静默
    // 吞掉**。最危险的是 useEncryption / useCompression —— 用户以为加密了，
    // 实际跑的是明文，日志里一个字都没有。这里必须明说，不能留"配了就等于生效"的错觉。
    if !cfg.unsupported_fields.is_empty() {
        warn!(
            "配置里有 {} 项字段是官方 frp 支持、但 nfrp 未实现的，已按默认值忽略：{} \
             —— 它们不会生效（尤其是 useEncryption / useCompression：写了也仍是明文、不压缩）",
            cfg.unsupported_fields.len(),
            cfg.unsupported_fields.join(", ")
        );
    }

    // 线协议：默认 v1，与官方 frpc 的 `transport.wireProtocol` 默认值一致。
    // 樱花这类第三方 frps 分支只认 v1，配成 v2 会连不上（报错通常是"连上就断"）。
    let wire = cfg.protocol.wire_version().ok_or_else(|| {
        anyhow!("当前版本尚未实现 FrpX 自研协议，请把 protocol 设为 frp-v1（默认）或 frp-v2")
    })?;
    if cfg.proxies.is_empty() && cfg.visitors.is_empty() {
        warn!("配置里既没有 [[proxies]] 也没有 [[visitors]]，客户端不会做任何转发");
    }

    // PROXY 协议版本写错是个**静默**故障：不生效、日志里也看不出。
    // 在这里逐个代理点出来，别让用户对着后端"protocol error"猜半天。
    for p in &cfg.proxies {
        if let Some(bad) = p.has_invalid_proxy_protocol_version() {
            warn!(
                proxy = %p.name,
                value = %bad,
                "proxyProtocolVersion 只认 \"v1\" / \"v2\"（大小写不敏感），\
                 其它值一律不启用 PROXY 协议，已按不启用处理"
            );
        }
    }

    // 认证配置先校验一遍：字段写错要在**启动时**就报出来，
    // 而不是等每次连接都失败、用户对着"登录失败"发呆。
    cfg.auth.validate()?;
    // 与 `nfrp-client verify` 共用同一套 VirtualNet 预检：官方 address-only
    // `[virtualNet]` 不再因为没写 NFRP 私有 `serverPort` 而拒绝启动；
    // 只配 `virtual_net` 插件却没开 VirtualNet 运行时的配置则提前报清楚。
    nfrp_common::config::validate_virtual_net_preflight(&cfg)?;
    let token_source = match cfg.auth.method {
        nfrp_common::security::AuthMethod::Oidc => {
            let ts = nfrp_common::auth::oidc::TokenSource::new(cfg.auth.oidc.clone())?;
            if cfg.auth.oidc.token_source.is_some() {
                info!(
                    "OIDC 认证：从 auth.oidc.tokenSource 获取 access token（每次登录重新取值，不缓存）"
                );
            } else {
                info!(
                    endpoint = %cfg.auth.oidc.token_endpoint_url,
                    "OIDC 认证：连接前用 Client Credentials 换取 access token（带缓存）"
                );
            }
            Some(ts)
        }
        nfrp_common::security::AuthMethod::Token => None,
    };
    // OIDC 下服务端会用验签后的 `sub` 覆盖客户端自报的 `user`，并拿它当
    // `{user}.` 线上命名空间。visitor / fallback 的 target 在启动时就固定了，
    // 所以这里先预取一次 token、从里面预读 `sub` 初始化生效身份；登录成功后
    // 还会用 `LoginResp.user` 的回显再校准一次（`run_session`）。
    // 预取失败不拦启动：会话登录时会再取（TokenSource 自带缓存 / 重试）。
    // `prefetch` 会把 tokenSource 的取值暂存给首次登录：官方每个 SetLogin
    // 只 Resolve 一次，不能让启动预读导致 exec 命令被执行两次。
    if let Some(ts) = &token_source {
        match ts.prefetch().await {
            Ok(token) => {
                match nfrp_common::auth::oidc::subject_from_access_token_unverified(&token) {
                    Ok(sub) => {
                        info!(sub = %sub, "已预取 OIDC access token：线上身份按 sub 前缀处理");
                        cfg.set_effective_user(Some(sub));
                    }
                    Err(e) => {
                        warn!("无法从 OIDC access token 预读 sub，线上身份等登录回显校准：{e:#}")
                    }
                }
            }
            Err(e) => {
                warn!("启动时预取 OIDC access token 失败（登录时会再试）：{e:#}")
            }
        }
    }

    // 动态代理（面板 / Web API 加过的）从 store 里恢复，**并进 `cfg.proxies`**。
    //
    // 并进配置而不是单独维护一张表，是因为后面有四个消费者：健康检查、
    // 登录时逐条发 NewProxy、工作连接查本地表、面板列表。并一次，
    // 四处都自然看得见；分开维护就迟早会漏掉其中一处。
    let store = Arc::new(
        if cli.command.as_ref().is_some_and(Command::is_single_proxy) {
            // single-proxy 没有真实配置文件（官方 cfgFilePath == ""），
            // 相对 store 路径仍以进程 cwd 为基准。
            store::Store::from_config(&cfg)?
        } else {
            store::Store::from_config_with_config_path(&cfg, &path)?
        },
    );
    // 记住**哪些名字来自配置文件**。
    //
    // `merge_initial` 把 store 恢复的动态代理并进了 `cfg.proxies`，
    // 于是那份列表里配置代理与动态代理混在一起、看不出区别了。
    // 而代理表必须区分它们（远程下发只许动动态的），所以在合并**之前**
    // 先把配置里的名字记下来，构造表时据此打来源标记。
    let config_proxy_names: std::collections::HashSet<String> =
        cfg.proxies.iter().map(|p| p.name.clone()).collect();
    if store.is_enabled() {
        let restored = store.dynamic();
        if !restored.is_empty() {
            info!(
                count = restored.len(),
                names = %store.dynamic_names().join(", "),
                "从 store 恢复了动态添加的代理"
            );
        }
        cfg.proxies = store::merge_initial(&cfg.proxies, restored);
        // Round 28：store 文件现在同时持久化 visitors（官方 v0.72.1 的
        // `{proxies:[...],visitors:[...]}` 形状）；启动时按与代理相同的口径
        // 并进配置（配置里的同名 visitor 优先），随后与代理一起再过一遍
        // `start` / `enabled` 过滤。
        let restored_visitors = store.dynamic_visitors();
        if !restored_visitors.is_empty() {
            info!(
                count = restored_visitors.len(),
                names = %store.visitor_names().join(", "),
                "从 store 恢复了动态添加的访客"
            );
        }
        cfg.visitors = store::merge_initial_visitors(&cfg.visitors, restored_visitors);
        // store 恢复发生在配置解析（`start` / `enabled` 过滤）**之后**，所以
        // 这里必须按同一套规则再过滤一次：否则 `start` 没点名的动态代理、
        // 或 `enabled = false` 的 store 条目会绕过过滤被注册/启动。
        reapply_startup_filters(&mut cfg);
    }

    reports::start()?;
    let cfg = Arc::new(cfg);

    // 热重载 / `/api/config` 的进程级管理状态：启动时的配置路径（reload 必须读
    // 同一份文件）、`--allow-unsafe` 放行列表、以及发给 main select 循环的请求
    // 通道。必须在本地管理界面启动之前安装。
    let (reload_handle, mut reload_rx) = reload::channel();
    reload::install(
        path.clone(),
        cli.allow_unsafe.clone(),
        cfg.visitors.clone(),
        reload_handle,
    );

    // 健康检查是进程级的：跨重连持续探测，状态不随会话重建而丢失
    let health = health::Monitor::start(&cfg);

    info!(
        "nfrp-client 启动：连接 {}:{}（线协议 {}），共 {} 个代理 / {} 个访客",
        cfg.server_addr,
        cfg.server_port,
        wire,
        cfg.proxies.len(),
        cfg.visitors.len()
    );

    // VirtualNet 的官方 frp STCP 线协议（`[virtualNet] mode = "official"`）。
    // 必须早于 visitor 任务启动：visitor 的 `virtual_net` 插件要用这个运行时。
    // 官方 frps 没有 VNet 专用端口；provider 的工作连接和 visitor 的 STCP
    // 连接都走普通 frp 控制/工作连接，所以这里只打开本机 TUN，不主动连服务端。
    #[cfg(feature = "vnet")]
    let _official_vnet = if cfg.virtual_net.is_official_mode() {
        let runtime = vnet_wire::start(cfg.clone()).await?;
        info!(
            tun = runtime.tun_name(),
            address = %cfg.virtual_net.address,
            "VirtualNet 使用官方 STCP virtual_net 线协议（NFRP 原生 vnet_port 未启用）"
        );
        vnet_wire::install(runtime.clone());
        Some(runtime)
    } else {
        None
    };

    // visitor 是**进程级**的：本地监听只绑一次，跨重连复用。
    // 通过 watch 通道拿到"当前有效的控制会话"，避免重连后拿到已死的连接。
    let (session_tx, session_rx) = tokio::sync::watch::channel::<Option<Arc<ClientSession>>>(None);
    // 当前生效的 visitor 配置：启动时是配置里的列表；reload 成功后由
    // `reload::handle_request` 就地替换，main 据此重启 visitor 任务。
    let mut current_visitors = cfg.visitors.clone();
    let mut visitor_tasks = spawn_visitors(&cfg, &current_visitors, &session_rx);

    // VirtualNet：给本机加一块虚拟网卡，与同网段的其他客户端三层互通。
    //
    // 与普通代理不同，它**不是**由控制会话驱动的：控制连接断了虚拟网络照样
    // 应该重连（两条连接本来就独立），所以单独起一个常驻任务。
    #[cfg(feature = "vnet")]
    if cfg.virtual_net.is_enabled() && !cfg.virtual_net.is_official_mode() {
        // 上面 `validate_virtual_net_preflight` 已做过地址/网段/MTU 校验。
        // 官方 v0.72.1 的 `[virtualNet]` 没有 `serverPort`：未显式配置时用
        // 默认端口（见 `VirtualNetConfig::effective_server_port`），不再报错。
        info!(
            port = cfg.virtual_net.effective_server_port(),
            default_port = nfrp_common::vnet::DEFAULT_VNET_SERVER_PORT,
            "VirtualNet 使用独立 vnet_port 通道（服务端需配置相同 vnet_port 与 [vnet] subnet）"
        );
        let c = cfg.clone();
        let ts = token_source.clone();
        tokio::spawn(async move {
            if let Err(e) = vnet::run(c, ts).await {
                error!("VirtualNet 已停止：{e:#}");
            }
        });
    }

    // 没编 vnet 却配了 [virtualNet]：必须明确拒绝，不能让用户以为网卡在跑
    #[cfg(not(feature = "vnet"))]
    if cfg.virtual_net.is_enabled() {
        bail!("本产物未编译 VirtualNet 支持（vnet feature），请换用带 vnet 的构建");
    }

    // 代理表是**进程级**的：本地管理界面与会话共用同一张表。
    //
    // 各建一张的话，"刚在界面上加的代理"要等下次重连才会被会话看见 ——
    // 而那期间界面显示"已添加"、流量却进不来。
    // 配置来源的先建表，**store 恢复的再作为动态并入**。
    //
    // 不能一把 `from_iter(cfg.proxies)` 了事 —— 那样所有条目（含 store 恢复的
    // 动态代理）都会被标成 `Config`，于是面板连自己加的代理都删不掉了。
    let proxies = registry::ProxyTable::from_iter(
        cfg.proxies
            .iter()
            .filter(|p| config_proxy_names.contains(&p.name))
            .cloned(),
    );
    proxies.load_dynamic(
        cfg.proxies
            .iter()
            .filter(|p| !config_proxy_names.contains(&p.name))
            .cloned(),
    );

    // 启动时**预检插件配置**。
    //
    // `Plugin::from_proxy` 是纯函数（不连网、不落盘），但原先只有工作连接
    // 真正建立时才会调用 —— 于是"Windows 上配了 unix_domain_socket 插件"
    // 这类**一眼可知**的错误要等到第一条用户流量进来，才在工作连接收尾里
    // 以 `debug`（默认看不见）留一句。这里在启动时逐条检查，一次说清。
    for p in cfg.proxies.iter() {
        if let Some(Err(e)) = plugin::Plugin::from_proxy(p) {
            warn!(
                proxy = %p.name,
                "代理的插件配置有问题，该代理将无法工作：{e:#}"
            );
        }
    }

    // 客户端本地管理界面（`[webServer]`）。
    //
    // `port` 为 0（默认）时整段都不执行：不绑端口、不起任务，
    // 与没有这个功能的版本**完全一致**。
    let hub = if cfg.web_server.is_enabled() {
        // 安全检查必须在 **bind 之前**。
        //
        // 非回环 + 无凭据 = 任何能访问这个端口的人都能增删隧道、直接停止
        // 客户端。原先只打一条 warn 就放行。
        //
        // 这里必须 `bail!` 而不是"起了任务再在里面 return" —— 那样端口已经
        // 绑上了、监听已经在跑，日志写着"已拒绝启动"而实际开着，比不检查更糟。
        check_web_server_is_safe(&cfg)?;
        let addr = format!(
            "{}:{}",
            cfg.web_server.effective_addr(),
            cfg.web_server.port
        );
        let listener = tokio::net::TcpListener::bind(&addr)
            .await
            .with_context(|| {
                format!("客户端管理界面绑定 {addr} 失败（检查 [webServer] 的 addr / port）")
            })?;
        let hub = web::Hub::new(
            cfg.clone(),
            proxies.clone(),
            store.clone(),
            health.clone(),
            session_rx.clone(),
        );
        let serving = hub.clone();
        // 官方 `[webServer.tls]`：与 frps 面板同一套语义，配置 cert/key 后
        // 本地面板只接受 HTTPS。
        let tls_acceptor = match cfg.web_server.tls.files()? {
            Some((cert, key)) => {
                let tls = nfrp_common::frp::tls::server_config_from_pem_with_ca(cert, key, "")
                    .with_context(|| format!("加载客户端面板 HTTPS 证书失败（{cert} / {key}）"))?;
                Some(tokio_rustls::TlsAcceptor::from(tls))
            }
            None => None,
        };
        if tls_acceptor.is_some() {
            tokio::spawn(web::run_with_tls(listener, serving, tls_acceptor));
        } else {
            tokio::spawn(web::run(listener, serving));
        }
        Some(hub)
    } else {
        None
    };

    // `stop` 子命令的信号源（[webServer] 没启用时为 None，永远不触发）。
    let mut stop_rx = hub.as_ref().map(|h| h.stop_receiver());

    // 官方 0.72 `metricsServer`：独立于 webServer 的健康检查 / 运行时指标
    // 监听器。port = 0（默认）不启动；TLS 证书有误在 bind 前直接失败。
    if cfg.metrics_server.is_enabled() {
        let ms = cfg.metrics_server.clone();
        let addr = format!("{}:{}", ms.effective_addr(), ms.port);
        let listener = tokio::net::TcpListener::bind(&addr)
            .await
            .with_context(|| {
                format!(
                    "客户端 metricsServer 绑定 {addr} 失败（检查 [metricsServer] 的 addr / port）"
                )
            })?;
        let tls_acceptor = match ms.tls.files()? {
            Some((cert, key)) => {
                let tls = nfrp_common::frp::tls::server_config_from_pem_with_ca(cert, key, "")
                    .with_context(|| {
                        format!("加载客户端 metricsServer HTTPS 证书失败（{cert} / {key}）")
                    })?;
                Some(tokio_rustls::TlsAcceptor::from(tls))
            }
            None => None,
        };
        let handler: nfrp_common::metrics_http::MetricsHandler = Arc::new(runtime_metrics::render);
        if let Some(acceptor) = tls_acceptor {
            tokio::spawn(nfrp_common::metrics_http::run_with_tls(
                listener,
                Arc::new(ms),
                Some(handler),
                Some(acceptor),
            ));
        } else {
            tokio::spawn(nfrp_common::metrics_http::run(
                listener,
                Arc::new(ms),
                Some(handler),
            ));
        }
    }

    let shutdown = util::shutdown_signal();
    tokio::pin!(shutdown);

    // 进程生命周期内**是否成功登录过**。
    //
    // 登录成功后断线 → 按 `reconnect_interval` 无限重连；
    // 从未登录成功 → 区分"连不上"与"被服务端拒绝"：
    //   * 连不上（dial / DNS / 代理 / KCP(UDP) / 握手超时）：开机自启时网络、
    //     代理、UDP 通道都可能还没就绪，**必须退避重试**，不能被 loginFailExit
    //     一刀切杀掉进程；
    //   * 被拒绝（服务端已回包且明确报错）：重试不会变，按 `loginFailExit` 退出，
    //     让启动器把配置错误如实报出来。
    let logged_in_once = Arc::new(std::sync::atomic::AtomicBool::new(false));
    // 首次登录连续失败次数：只用于指数退避与日志升级（登录成功后不再累加）。
    let mut first_login_failures: u32 = 0;
    // 上一次登录成功时服务端下发的 run_id，重连时原样带回，让服务端替换
    // 可能仍半开的旧控制会话（与官方 frpc 的 control_session.go 一致）。
    let previous_run_id = Arc::new(std::sync::Mutex::new(None));

    'reconnect: loop {
        // Windows 服务在上一轮会话/退避期间被暂停：不先建控制会话，直接等
        // continue（或退出信号），恢复后立即连接。
        if service_paused() {
            info!("Windows 服务处于暂停状态，等待 continue…");
            if wait_while_paused_or_exit(&mut shutdown, &mut stop_rx).await {
                return Ok(());
            }
            info!("Windows 服务已继续，立即连接");
        }
        let deps = SessionDeps {
            cfg: cfg.clone(),
            session_tx: session_tx.clone(),
            health: health.clone(),
            logged_in_once: logged_in_once.clone(),
            token_source: token_source.clone(),
            store: store.clone(),
            proxies: proxies.clone(),
            hub: hub.clone(),
            previous_run_id: previous_run_id.clone(),
            register_timeouts: Default::default(),
        };
        // Round 19：`run_session` 的握手 future 在 debug 构建下非常大（TLS +
        // frp-v2 握手 + 整段会话状态机）。直接在本函数里 `.await` 会让它
        // 跟着 `#[tokio::main]` 的主 future 在**主线程 1 MiB 栈**上轮询：
        // Windows debug 实测 `protocol = "frp-v2"` + `tls_enable = true` +
        // `tcp_mux = false` 会在打印「开始握手」后栈溢出（0xc00000fd）。
        // `Box::pin` 只把 future 状态搬上堆，轮询栈仍在主线程，所以不够。
        // 这里用 `tokio::spawn` 把整段会话放到 tokio worker 线程（默认 2 MiB
        // 栈）上执行，main 只 await `JoinHandle`；关停/stop 时 abort 并等它
        // 收尾，保持原来 select 的取消语义。
        let mut session = tokio::spawn(async move { run_session(deps).await });
        let mut retry_delay = Duration::from_secs(cfg.reconnect_interval);
        // 等会话结束 / reload / 退出。reload 由 main 处理：
        // * 没有变化或仅 visitor 变化：继续等同一个会话（visitor 任务已在
        //   分支里按新配置重启，不动控制连接）；
        // * 代理集合变化：abort 当前会话、清空 session_tx，然后立即重连。
        let joined = loop {
            tokio::select! {
                joined = &mut session => break joined,
                // Windows 服务被 `service pause` 暂停：断开当前控制会话，停在
                // 暂停等待里（不重连、不消耗退避），continue 后立即重连。
                // 普通启动 / 非 Windows 下这个 future 永远挂起，不改变行为。
                // 注意：abort 只取消 run_session future；它 spawn 出去的
                // work_conn 中继与已建立的 visitor 连接是独立任务，会继续
                // 转发到对端关闭（详见 service_cli 模块的暂停语义说明）。
                _ = wait_until_service_paused() => {
                    if !session.is_finished() {
                        session.abort();
                        let _ = session.await;
                    }
                    let _ = session_tx.send(None);
                    info!("Windows 服务已暂停：已断开控制会话，等待 continue…");
                    if wait_while_paused_or_exit(&mut shutdown, &mut stop_rx).await {
                        return Ok(());
                    }
                    info!("Windows 服务已继续，立即重新连接");
                    continue 'reconnect;
                }
                Some(req) = reload_rx.recv() => {
                    let disposition = apply_reload_request(
                        req,
                        &cfg,
                        &proxies,
                        &health,
                        &store,
                        hub.as_ref(),
                        &mut current_visitors,
                        &mut visitor_tasks,
                        &session_rx,
                    )
                    .await;
                    if disposition.restart_session {
                        // 会话可能恰好在同一轮 select 里已经结束（`joined` 分支
                        // 被 poll 到 Ready 但选了 reload 分支）：此时 JoinHandle
                        // 已 poll 过完成态，再 await 可能 panic，直接丢弃即可。
                        if !session.is_finished() {
                            session.abort();
                            let _ = session.await;
                        }
                        let _ = session_tx.send(None);
                        info!("配置热重载需要重建控制会话，立即重新连接");
                        continue 'reconnect;
                    }
                }
                _ = &mut shutdown => {
                    session.abort();
                    let _ = session.await;
                    info!("客户端已停止");
                    return Ok(());
                }
                _ = wait_stop(&mut stop_rx) => {
                    session.abort();
                    let _ = session.await;
                    info!("收到 stop 命令（来自本地管理界面），客户端退出");
                    // 官方 Stop 用 `GracefulClose(100ms)`：先回 HTTP 200 再退出。
                    // 这里同样留出 100ms，避免主循环立刻返回把正在写 `stop
                    // success` 响应 / 收尾的连接一起中止（`nfrp-client stop`
                    // 会因此只看到连接被关闭）。
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    return Ok(());
                }
            }
        };
        let r = match joined {
            Ok(r) => r,
            // 任务 panic 仍按原语义在 main 上继续展开/中止进程，
            // 不能悄悄变成「会话出错 → 无限重连」把 panic 藏起来。
            Err(e) if e.is_panic() => std::panic::resume_unwind(e.into_panic()),
            Err(e) => Err(anyhow!("会话任务异常结束：{e}")),
        };
        match r {
            Ok(()) => {
                info!("与控制服务端的会话结束");
                if let Some(h) = &hub {
                    h.note_session_error("控制连接已断开（正在重连）");
                }
            }
            Err(e) => {
                // 把失败原因也写进本地面板。
                //
                // 开机自启用 `frpc.vbs` 隐藏窗口拉起，没有控制台；
                // 0.7.5 起进程又按退避策略持续重试、不再退出 ——
                // 结果就是"进程活着、代理列表空白、却没有任何线索"。
                // 面板（`[webServer]` 启用时）是唯一还能看到原因的地方。
                if let Some(h) = &hub {
                    h.note_session_error(format!("{e:#}"));
                }
                if logged_in_once.load(std::sync::atomic::Ordering::SeqCst) {
                    // 已经成功登录过：这次只是普通断线。
                    error!("会话出错：{e:#}");
                } else if is_login_rejected(&e) {
                    // 服务端明确拒绝（令牌错 / 用户被禁用 / 协议不兼容…）。
                    if cfg.login_fail_exit {
                        return Err(e).with_context(|| {
                            format!(
                                "登录 {}:{} 被服务端拒绝；已启用 loginFailExit（默认行为），\
                                 不再重试。loginFailExit 只对“服务端明确拒绝”生效 —— \
                                 连不上（网络/代理/KCP 未就绪）会自动退避重试。",
                                cfg.server_addr, cfg.server_port
                            )
                        });
                    }
                    warn!("服务端拒绝登录（loginFailExit = false，将继续重试）：{e:#}");
                } else {
                    // 连不上：开机自启场景最常见的失败点。
                    first_login_failures = first_login_failures.saturating_add(1);
                    retry_delay = startup_retry_delay(first_login_failures);
                    if first_login_failures >= 5 {
                        error!(
                            attempt = first_login_failures,
                            delay = retry_delay.as_secs(),
                            "首次登录连续失败（{e:#}）；{} 秒后继续重试。\
                             若 serverAddr / 端口 / proxyURL 写错，请检查配置",
                            retry_delay.as_secs()
                        );
                    } else {
                        warn!(
                            attempt = first_login_failures,
                            delay = retry_delay.as_secs(),
                            "首次登录失败（网络 / 代理 / KCP(UDP) 可能尚未就绪），\
                             {} 秒后重试：{e:#}",
                            retry_delay.as_secs()
                        );
                    }
                }
            }
        }
        // 会话已失效，visitor 在拿到新会话之前不要再用旧连接
        let _ = session_tx.send(None);

        info!("{} 秒后重连…", retry_delay.as_secs());
        // 退避期间仍响应 reload：代理集合变化时立即重连（不白等退避）；
        // 仅 visitor 变化 / 无变化则继续等完这次退避。
        // 用绝对时刻而不是每轮重建 sleep：无变化的 reload 不能把整段退避
        // 重新计时（否则连续 reload 可以把重连无限往后推）。
        let retry_at = tokio::time::Instant::now() + retry_delay;
        loop {
            tokio::select! {
                _ = tokio::time::sleep_until(retry_at) => break,
                // 退避期间被暂停：暂停等待，continue 后跳过剩余退避立即重连。
                _ = wait_until_service_paused() => {
                    info!("Windows 服务已暂停：暂停重连，等待 continue…");
                    if wait_while_paused_or_exit(&mut shutdown, &mut stop_rx).await {
                        return Ok(());
                    }
                    info!("Windows 服务已继续，跳过重连退避立即连接");
                    continue 'reconnect;
                }
                Some(req) = reload_rx.recv() => {
                    let disposition = apply_reload_request(
                        req,
                        &cfg,
                        &proxies,
                        &health,
                        &store,
                        hub.as_ref(),
                        &mut current_visitors,
                        &mut visitor_tasks,
                        &session_rx,
                    )
                    .await;
                    if disposition.restart_session {
                        info!("配置热重载需要重建控制会话，跳过重连退避立即连接");
                        continue 'reconnect;
                    }
                }
                _ = &mut shutdown => {
                    info!("客户端已停止");
                    return Ok(());
                }
                _ = wait_stop(&mut stop_rx) => {
                    info!("收到 stop 命令（来自本地管理界面），客户端退出");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    return Ok(());
                }
            }
        }
    }
}

/// 官方 `frpc --config-dir <dir>`：递归扫描目录里的每个文件，各启动一个
/// 独立的 `nfrp-client -c <file>` 子进程（等价官方 `runMultipleClients` 的
/// "one frpc service for each file"）。
///
/// 用子进程而不是进程内并发：`reload` / `/api/config` 等管理状态是进程级
/// 静态量，多客户端同进程会互相覆盖；子进程天然隔离，且每个客户端保持
/// 原来的日志 / 信号 / reload 行为。
///
/// 语义对齐官方：目录不存在或为空则静默成功（exit 0）；单个配置文件失败
/// 只打印 `frpc service error for config file [path]`，等其余全部结束后仍
/// 返回成功；`--strict-config` 与 `--allow-unsafe` 传给每个子进程。
async fn run_config_dir(dir: &std::path::Path, cli: &Cli) -> Result<()> {
    let files = cli::config_dir_files(dir);
    if files.is_empty() {
        return Ok(());
    }
    let exe = std::env::current_exe().context("定位 nfrp-client 可执行文件失败")?;
    let mut children = Vec::new();
    for file in files {
        let mut command = std::process::Command::new(&exe);
        command.arg("--config").arg(&file);
        command.arg(format!("--strict-config={}", cli.strict_config));
        for feature in &cli.allow_unsafe {
            command.arg("--allow-unsafe").arg(feature);
        }
        match command.spawn() {
            Ok(child) => children.push((file, child)),
            Err(e) => eprintln!(
                "frpc service error for config file [{}]: {e}",
                file.display()
            ),
        }
    }
    // 先全部启动、再逐个等待（不是串行启动）；与官方 WaitGroup 一样会等所有
    // 子服务结束。单个子进程非 0 退出只报告、不改变父进程的 exit 0。
    for (file, mut child) in children {
        match child.wait() {
            Ok(status) if status.success() => {}
            Ok(status) => eprintln!(
                "frpc service error for config file [{}] (exit {status})",
                file.display()
            ),
            Err(e) => eprintln!(
                "frpc service error for config file [{}]: {e}",
                file.display()
            ),
        }
    }
    Ok(())
}

/// 官方 `frpc nathole discover`：向 STUN 服务器探测两个映射地址并打印 NAT
/// 类型 / 行为 / 外部地址 / 本地地址 / 是否公网。
///
/// 配置加载与官方一致：读 `-c`（默认 `client.toml`），读不到就退回默认
/// ClientCommonConfig；`--nat-hole-stun-server` 覆盖配置里的 STUN 服务器，
/// `-l/--nat-hole-local-addr` 指定本地绑定地址。默认 STUN 服务器沿用官方
/// `Complete()` 的 `stun.easyvoip.com:3478`。
async fn nathole_discover(
    args: &NatholeArgs,
    config: Option<&std::path::Path>,
    strict: bool,
) -> Result<()> {
    let Some(NatholeCommand::Discover) = args.command else {
        return Ok(());
    };
    let config_path = config
        .map(std::path::Path::to_path_buf)
        .unwrap_or_else(|| default_config_path("client.toml"));
    // 官方先 `LoadClientConfig(cfgFile)`，失败时静默改用空配置 + Complete。
    let mut cfg = load_client_config(&config_path, strict).unwrap_or_default();
    if cfg.nat_hole_stun_server.trim().is_empty() {
        // 官方 `ClientCommonConfig.Complete()` 默认值。
        cfg.nat_hole_stun_server = "stun.easyvoip.com:3478".to_string();
    }
    if let Some(server) = &args.nat_hole_stun_server {
        // 官方 `cmd/frpc/sub/nathole.go`：只有 flag 非空才覆盖配置；
        // `--nat_hole_stun_server ""` 保留 `Complete()` 的默认 STUN 服务器。
        if !server.is_empty() {
            cfg.nat_hole_stun_server = server.clone();
        }
    }
    let stun_server = cfg.nat_hole_stun_server.trim().to_string();
    if stun_server.is_empty() {
        bail!("nat_hole_stun_server can not be empty");
    }

    let bind = cli::nathole_discover_bind_addr(args.nat_hole_local_addr.as_deref().unwrap_or(""));
    let socket = tokio::net::UdpSocket::bind(&bind)
        .await
        .with_context(|| format!("绑定本地 UDP 地址 {bind} 失败"))?;
    let local_addr = socket.local_addr().context("读取本地 UDP 地址失败")?;
    // 官方 `nathole.Discover` 每个 STUN 请求的超时是 3s（主请求 + OTHER-ADDRESS
    // 跟随各一次，最坏 6s）；`probe_with_all` 默认只有 3s 总预算，可能来不及
    // 跟随第二个地址。这里用更宽的预算，但仍受总上限约束，不会无限挂起。
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let mapped: Vec<String> = match nfrp_common::stun::probe_with_all_until(
        &socket,
        &stun_server,
        &cfg.dns_server,
        deadline,
    )
    .await
    {
        Ok(addrs) => addrs.iter().map(ToString::to_string).collect(),
        Err(e) => bail!("discover error: {e:#}"),
    };
    if mapped.len() < 2 {
        bail!(
            "discover error: can not get enough addresses, need 2, got: {}",
            cli::go_string_slice(&mapped)
        );
    }
    let local_ips = cli::nathole_local_ips();
    let feature = cli::classify_nat_feature(&mapped, &local_ips)
        .map_err(|e| anyhow!("classify nat feature error: {e:#}"))?;
    println!("STUN server: {stun_server}");
    println!("Your NAT type is: {}", feature.nat_type);
    println!("Behavior is: {}", feature.behavior);
    println!("External address is: {}", cli::go_string_slice(&mapped));
    println!("Local address is: {local_addr}");
    println!("Public Network: {}", feature.public_network);
    Ok(())
}

/// 首次登录**连不上**时的重试间隔：1、2、4、8、10、10… 秒。
///
/// 与官方 frpc 的 `loopLoginUntilSuccess` 同一思路（`wait.FastBackoffManager`，
/// 起始 1 秒、翻倍、上限 10 秒）。上限 10 秒是为了让开机时"网络刚就绪"
/// 能在十秒内被接住，而不是退到几分钟后才重连。
fn startup_retry_delay(failures: u32) -> Duration {
    const CAP_SECS: u64 = 10;
    let secs = match failures {
        0 | 1 => 1,
        n => 1u64 << (n - 1).min(4), // 1,2,4,8,16 → 与上限取 min
    };
    Duration::from_secs(secs.min(CAP_SECS))
}

/// 拨号阶段、以及握手 / 等 LoginResp 阶段**各自**的墙钟上限。
///
/// OIDC 的 token 获取不在这个死线里：它有自己的有界预算
/// （`nfrp_common::auth::oidc::OIDC_TOKEN_FETCH_TIMEOUT`，覆盖 httpc 的
/// 单次 20 秒请求预算与 Basic→Form 回退），`LoginResp` 仍拿到完整的
/// `login_stage_timeout` 等待时间；整个登录仍由这三段各自的上限界定。
///
/// 沿用 `dialServerTimeout`（官方默认 10 秒）。配 0（"不设拨号超时"）时这里
/// 仍取 10 秒 —— 拨号与 LoginResp 等待**不能**没有死线：KCP/UDP 的"连接"
/// 只是建本地 socket，服务端不存在时不会报错，只能靠这个上限把它变成一次
/// 可重试的失败。
pub(crate) fn login_stage_timeout(cfg: &ClientConfig) -> Duration {
    // dialServerTimeout < 0：Go 的 `net.Dialer.Timeout` 为负 → 立即 i/o timeout。
    if cfg.dial_server_timeout < 0 {
        return Duration::ZERO;
    }
    let secs = if cfg.dial_server_timeout == 0 {
        10
    } else {
        cfg.dial_server_timeout as u64
    };
    Duration::from_secs(secs)
}

/// 这次失败是不是"服务端明确拒绝登录"。
///
/// 只有 [`conn::LoginRejected`] 才算；dial 失败、DNS 未就绪、代理/KCP 通道
/// 未起、等待 LoginResp 超时等都算**瞬时**失败 → 退避重试。
fn is_login_rejected(e: &anyhow::Error) -> bool {
    e.chain()
        .any(|cause| cause.downcast_ref::<conn::LoginRejected>().is_some())
}

/// 在 store 恢复之后重新应用官方的 `start` / `enabled` 启动过滤。
///
/// 配置解析阶段（[`ClientConfig::load`] / `parse_client`）已经按这两个字段
/// 过滤过一次，但 `store::merge_initial` 是在那之后才把动态代理并进
/// `cfg.proxies` 的；不补这一刀，store 里的条目就能绕过 `start` 白名单和
/// `enabled = false`。`apply_start_filter` 同时覆盖访客（空列表 = 不过滤）。
fn reapply_startup_filters(cfg: &mut ClientConfig) {
    cfg.apply_start_filter();
    cfg.apply_enabled_filter();
}

/// 一个访客任务的完整生命周期句柄：外层 `visitor::run_tracked` 任务 + 它
/// 登记到 [`visitor::VisitorAuxTasks`] 的 keepTunnelOpen 等附属任务。
///
/// 只存 `run` 的 `JoinHandle` 不够：`keepTunnelOpen` worker 是独立 tokio
/// 任务，abort 外层 listener 不会结束它，旧 worker 会继续用旧目标打洞。
struct VisitorTask {
    run: tokio::task::JoinHandle<()>,
    aux: Arc<visitor::VisitorAuxTasks>,
}

/// 启动一批 visitor 任务（启动路径与 reload 重启 visitor 共用）。
///
/// visitor 在登录**之前**就启动：不能把此时的 `wire_user()` 拍成快照。
/// OIDC 的 sub 要等 `LoginResp.user` 回显、登录插件也会改写 user；把共享的
/// `ClientConfig` 传进去，每条连接 / fallback 查表时再取当前身份。
fn spawn_visitors(
    cfg: &Arc<ClientConfig>,
    visitors: &[VisitorConfig],
    session_rx: &tokio::sync::watch::Receiver<Option<Arc<ClientSession>>>,
) -> Vec<VisitorTask> {
    visitors
        .iter()
        .map(|v| {
            let name = v.name.clone();
            let rx = session_rx.clone();
            let v = v.clone();
            let user = cfg.clone();
            let dns_server = cfg.dns_server.clone();
            // worker 的 JoinHandle 由 run_tracked 登记到 aux；reload 时 main
            // 先停外层 run 任务，再 stop_all（abort + await）附属任务。
            let track_keepalive = v.visitor_type == "xtcp" && v.keep_tunnel_open;
            let aux = Arc::new(visitor::VisitorAuxTasks::default());
            let run_aux = Arc::clone(&aux);
            let run = tokio::spawn(async move {
                let result = if track_keepalive {
                    visitor::run_tracked(rx, v, user, dns_server, run_aux).await
                } else {
                    // 没有 keepTunnelOpen 附属任务的 visitor 不需要跨任务
                    // 持有 aux；走自管理生命周期的 `run`。
                    drop(run_aux);
                    visitor::run(rx, v, user, dns_server).await
                };
                if let Err(e) = result {
                    error!("visitor [{name}] 退出：{e:#}");
                }
            });
            VisitorTask { run, aux }
        })
        .collect()
}

/// 停掉全部 visitor 任务并等它们收尾（reload 换 visitor 配置时用）。
///
/// 每个 visitor 由外层 `run` 任务 + 其 `VisitorAuxTasks`（keepTunnelOpen
/// worker 等）组成；两边都要 abort + await：只停 `run` 会让 worker 继续用
/// 旧配置打洞/重试。`abort` 后必须 `await`：旧任务的本地监听 socket 要等
/// 任务真正被 drop 后才释放，立刻按新配置重新 bind 同一端口时否则可能撞
/// "address in use"。
async fn stop_visitor_tasks(tasks: &mut Vec<VisitorTask>) {
    for task in tasks.drain(..) {
        task.run.abort();
        let _ = task.run.await;
        // 等外层 run 任务结束后再停 aux：run 首次被 poll 时才会登记 worker，
        // 先 await run 可避免与它登记 worker 的窗口竞争；之后 stop_all 会
        // abort 并 await 所有仍在运行的 keepalive worker。
        task.aux.stop_all().await;
    }
}

/// reload 的 visitor 重启路径：先停旧任务（含 keepalive worker）再按新配置启动。
async fn restart_visitor_tasks(
    tasks: &mut Vec<VisitorTask>,
    cfg: &Arc<ClientConfig>,
    visitors: &[VisitorConfig],
    session_rx: &tokio::sync::watch::Receiver<Option<Arc<ClientSession>>>,
) {
    stop_visitor_tasks(tasks).await;
    *tasks = spawn_visitors(cfg, visitors, session_rx);
}

/// 处理一条 admin reload 请求，并在需要时重启 visitor 任务；返回是否需要
/// 重建控制会话（由调用方 abort 旧会话并立即重连）。
///
/// 会话控制权在 main：这里只做 `handle_request`（读盘/校验/diff/更新共享
/// 代理表与健康状态）以及 visitor 任务重启，不直接碰控制连接。
#[allow(clippy::too_many_arguments)]
async fn apply_reload_request(
    req: reload::ReloadRequest,
    cfg: &Arc<ClientConfig>,
    proxies: &registry::ProxyTable,
    health: &Arc<health::Monitor>,
    store: &Arc<store::Store>,
    hub: Option<&Arc<web::Hub>>,
    current_visitors: &mut Vec<VisitorConfig>,
    visitor_tasks: &mut Vec<VisitorTask>,
    session_rx: &tokio::sync::watch::Receiver<Option<Arc<ClientSession>>>,
) -> reload::ReloadDisposition {
    let disposition = reload::handle_request(
        req,
        reload::ReloadApplyCtx {
            cfg,
            proxies,
            health,
            store,
            current_visitors,
            hub,
        },
    )
    .await;
    if disposition.restart_visitors {
        restart_visitor_tasks(visitor_tasks, cfg, current_visitors, session_rx).await;
    }
    disposition
}

/// 等 `stop` 信号；没启用 `[webServer]` 时（None）永远挂起。
///
/// 先看**当前值**再等变化：`watch` 的 `changed()` 只等下一次变化，
/// 若 stop 请求在订阅之前就到了，光等 `changed()` 会永远等下去。
async fn wait_stop(rx: &mut Option<tokio::sync::watch::Receiver<bool>>) {
    match rx.as_mut() {
        Some(r) => {
            if *r.borrow() {
                return;
            }
            let _ = r.changed().await;
        }
        None => std::future::pending::<()>().await,
    }
}

/// 当前 Windows 服务是否处于暂停态（非 Windows / 普通启动恒为 false）。
fn service_paused() -> bool {
    #[cfg(windows)]
    {
        service_cli::is_service_paused()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// 等待 Windows 服务进入暂停态；普通启动 / 非 Windows 永不完成。
async fn wait_until_service_paused() {
    #[cfg(windows)]
    {
        service_cli::wait_until_paused().await;
    }
    #[cfg(not(windows))]
    {
        std::future::pending::<()>().await;
    }
}

/// 等待 Windows 服务从暂停恢复；未暂停 / 非 Windows 立即返回。
async fn wait_for_service_resume() {
    #[cfg(windows)]
    {
        service_cli::wait_until_resumed().await;
    }
}

/// 停在服务暂停等待里：`continue` 返回 false（调用方应立即重连），
/// 退出信号（Ctrl+C / Ctrl+Break / 管理面 `stop`）返回 true。
///
/// SCM 的 STOP / SHUTDOWN 由核心 `run_service` 负责（取消运行 future 并
/// 报告 SERVICE_STOPPED），所以即使主循环正停在这里也不会卡住进程退出。
async fn wait_while_paused_or_exit(
    shutdown: &mut (impl std::future::Future<Output = ()> + Unpin),
    stop_rx: &mut Option<tokio::sync::watch::Receiver<bool>>,
) -> bool {
    tokio::select! {
        // 退出信号优先：STOP 与 CONTINUE 同时到达时不先重连。
        biased;
        _ = &mut *shutdown => {
            info!("客户端已停止");
            true
        }
        _ = wait_stop(stop_rx) => {
            info!("收到 stop 命令（来自本地管理界面），客户端退出");
            // 与主循环里的 stop 分支一致：给 HTTP 200 响应留 100ms 收尾。
            tokio::time::sleep(Duration::from_millis(100)).await;
            true
        }
        _ = wait_for_service_resume() => false,
    }
}

#[cfg(test)]
mod startup_tests {
    use super::*;

    fn proxy(name: &str) -> nfrp_common::config::ProxyConfig {
        nfrp_common::config::ProxyConfig {
            name: name.into(),
            proxy_type: "tcp".into(),
            local_addr: "127.0.0.1:8080".into(),
            remote_port: 6000,
            ..Default::default()
        }
    }

    /// Round 9：`start` 在配置解析阶段就过滤了，而 store 是之后才恢复的。
    /// 恢复后必须重新应用 `start`，否则没被点名的动态代理仍会被启动。
    #[test]
    fn start_过滤在_store_恢复之后仍然生效() {
        let mut cfg = ClientConfig::default();
        cfg.start = vec!["keep-config".into(), "keep-stored".into()];
        cfg.proxies = vec![proxy("keep-config")];
        cfg.proxies = store::merge_initial(
            &cfg.proxies,
            vec![proxy("keep-stored"), proxy("not-in-start")],
        );
        assert_eq!(
            cfg.proxies.len(),
            3,
            "merge_initial 本身不负责 start 过滤；确认测试确实覆盖到恢复后的阶段"
        );

        reapply_startup_filters(&mut cfg);

        let names: Vec<&str> = cfg.proxies.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(
            names,
            vec!["keep-config", "keep-stored"],
            "store 恢复的未点名代理不得启动，已点名的必须保留"
        );
    }

    /// Round 9：store 恢复出来的 `enabled = false` 代理同样不能启动；
    /// 未写 / `enabled = true` 的照常保留。
    #[test]
    fn enabled_过滤在_store_恢复之后仍然生效() {
        let mut cfg = ClientConfig::default();
        let mut disabled = proxy("stored-disabled");
        disabled.enabled = Some(false);
        let mut enabled = proxy("stored-enabled");
        enabled.enabled = Some(true);
        cfg.proxies = store::merge_initial(&[], vec![proxy("stored-default"), disabled, enabled]);
        assert_eq!(cfg.proxies.len(), 3);

        reapply_startup_filters(&mut cfg);

        let names: Vec<&str> = cfg.proxies.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(
            names,
            vec!["stored-default", "stored-enabled"],
            "enabled = false 的 store 条目必须在恢复后被过滤掉"
        );
    }

    /// 开机自启回归：只有"服务端明确拒绝"才算致命，连不上必须继续重试。
    #[test]
    fn 首次登录失败分类_拒绝才算致命() {
        let rejected = anyhow::Error::new(conn::LoginRejected {
            message: "token 不正确".into(),
        });
        assert!(is_login_rejected(&rejected));
        // context 包一层也不能丢类型（实际链路里会带 `首次登录 …` 之类上下文）
        let wrapped = rejected.context("登录 1.2.3.4:7000 被拒绝");
        assert!(is_login_rejected(&wrapped));

        let dial = anyhow::Error::new(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "actively refused",
        ))
        .context("连接 127.0.0.1:1 失败");
        assert!(
            !is_login_rejected(&dial),
            "拨号失败是瞬时错误，必须走退避重试"
        );

        let timeout = anyhow!("等待登录应答超时（10 秒）：服务端未回 LoginResp");
        assert!(!is_login_rejected(&timeout), "登录超时同样必须重试");
    }

    /// 首次登录退避：1、2、4、8、10、10… 秒，有上限、不回到 0。
    #[test]
    fn 首次登录退避_指数增长且封顶() {
        let got: Vec<u64> = (1..=7).map(|n| startup_retry_delay(n).as_secs()).collect();
        assert_eq!(got, vec![1, 2, 4, 8, 10, 10, 10]);
        assert_eq!(startup_retry_delay(0).as_secs(), 1, "0 次也要有正延迟");
        assert_eq!(
            startup_retry_delay(u32::MAX).as_secs(),
            10,
            "溢出/极值都不能 panic，且仍要封顶"
        );
    }

    /// 登录阶段必须有墙钟上限：KCP/UDP 与"接通但不回包"都靠它变成可重试失败。
    #[test]
    fn 登录阶段超时_默认十秒_配零也兜底() {
        let mut cfg = ClientConfig::default();
        assert_eq!(login_stage_timeout(&cfg).as_secs(), 10);
        cfg.dial_server_timeout = 3;
        assert_eq!(login_stage_timeout(&cfg).as_secs(), 3);
        cfg.dial_server_timeout = 0;
        assert_eq!(
            login_stage_timeout(&cfg).as_secs(),
            10,
            "dialServerTimeout = 0（不设拨号超时）时登录阶段仍要死线"
        );
        // 官方 Go `net.Dialer.Timeout < 0` → 立即 i/o timeout（不再兜底 10s）。
        cfg.dial_server_timeout = -1;
        assert_eq!(login_stage_timeout(&cfg), Duration::ZERO);
    }

    /// Round 25：visitor-only reload/移除不能只 abort 外层 run 任务：
    /// keepTunnelOpen worker 是独立 tokio 任务，必须随 visitor 一起 abort + await。
    /// 这里走 `restart_visitor_tasks`（`apply_reload_request` 的 visitor 分支），
    /// 用 tokio 的 `num_alive_tasks` 验证重载不遗留旧 worker、移除后回到基线 0。
    #[tokio::test]
    async fn round25_visitor_reload_stops_keep_tunnel_open_workers() {
        fn alive() -> usize {
            tokio::runtime::Handle::current()
                .metrics()
                .num_alive_tasks()
        }
        async fn wait_alive(target: usize) -> usize {
            let mut current = alive();
            for _ in 0..200 {
                current = alive();
                if current >= target {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            current
        }

        let before = alive();
        let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("reserve port");
        let port = probe.local_addr().unwrap().port();
        drop(probe);
        let cfg = Arc::new(ClientConfig {
            visitors: vec![VisitorConfig {
                name: "r25-reload-keepalive".into(),
                visitor_type: "xtcp".into(),
                server_name: "target".into(),
                secret_key: "reload-sk".into(),
                keep_tunnel_open: true,
                bind_addr: "127.0.0.1".into(),
                bind_port: i32::from(port),
                min_retry_interval: 60,
                ..Default::default()
            }],
            ..Default::default()
        });
        let (_session_tx, session_rx) =
            tokio::sync::watch::channel::<Option<Arc<ClientSession>>>(None);
        let mut tasks = spawn_visitors(&cfg, &cfg.visitors, &session_rx);
        let during = wait_alive(before + 2).await;
        assert_eq!(
            during,
            before + 2,
            "visitor reload 前应有两个任务：外层 run + keepTunnelOpen worker"
        );

        // 1) visitor 配置改动（protocol quic -> kcp）触发 reload：重启后的任务
        //    不得复用上一轮 worker（旧 worker 会让 alive_tasks 变成 before+3）。
        let mut changed = cfg.visitors.clone();
        changed[0].protocol = "kcp".into();
        restart_visitor_tasks(&mut tasks, &cfg, &changed, &session_rx).await;
        let mut after_reload = alive();
        for _ in 0..200 {
            after_reload = alive();
            if after_reload == before + 2 {
                tokio::time::sleep(Duration::from_millis(20)).await;
                after_reload = alive();
                if after_reload == before + 2 {
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            after_reload,
            before + 2,
            "reload 后不得遗留上一轮 keepTunnelOpen worker：alive_tasks before={before}, during={during}, after_reload={after_reload}"
        );

        // 2) reload 移除全部 visitor：alive_tasks 必须回落到基线（fresh runtime 为 0）。
        restart_visitor_tasks(&mut tasks, &cfg, &[], &session_rx).await;
        let after_removal = alive();
        eprintln!(
            "round25 visitor reload alive_tasks: before={before}, during={during}, after_reload={after_reload}, after_removal={after_removal}"
        );
        assert_eq!(
            after_removal, before,
            "移除 visitor 后 alive_tasks 必须回落（fresh runtime 为 0）：before={before}, after_removal={after_removal}"
        );
        assert!(tasks.is_empty(), "移除后不应残留 visitor 任务句柄");
    }

    /// Round 25：bindPort = -1 的 xtcp visitor 没有本地 listener，run 任务会
    /// 立即返回；keepTunnelOpen worker 仍由 VisitorTask.aux 持有，reload/移除时
    /// 必须被 stop_visitor_tasks abort+await，而不是泄漏到下一次配置。
    #[tokio::test]
    async fn round25_bind_port_negative_keepalive_worker_is_stopped_by_visitor_tasks() {
        fn alive() -> usize {
            tokio::runtime::Handle::current()
                .metrics()
                .num_alive_tasks()
        }
        let before = alive();
        let cfg = Arc::new(ClientConfig {
            visitors: vec![VisitorConfig {
                name: "r25-keepalive-no-listen".into(),
                visitor_type: "xtcp".into(),
                server_name: "target".into(),
                secret_key: "keepalive-sk".into(),
                keep_tunnel_open: true,
                bind_port: -1,
                min_retry_interval: 60,
                ..Default::default()
            }],
            ..Default::default()
        });
        let (_session_tx, session_rx) =
            tokio::sync::watch::channel::<Option<Arc<ClientSession>>>(None);
        let mut tasks = spawn_visitors(&cfg, &cfg.visitors, &session_rx);
        let mut during = alive();
        for _ in 0..200 {
            during = alive();
            if tasks[0].run.is_finished() && during == before + 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            tasks[0].run.is_finished(),
            "bindPort=-1 的 xtcp visitor 外层 run 任务应已返回（worker 由 aux 跟踪）"
        );
        assert_eq!(
            during,
            before + 1,
            "run 返回后 keepTunnelOpen worker 仍应存活：alive_tasks before={before}, during={during}"
        );

        stop_visitor_tasks(&mut tasks).await;
        let after = alive();
        eprintln!(
            "round25 bind_port=-1 reload alive_tasks: before={before}, during={during}, after={after}"
        );
        assert_eq!(
            after, before,
            "移除/重载 bindPort=-1 visitor 后 keepTunnelOpen worker 必须退出：alive_tasks before={before}, during={during}, after={after}"
        );
        assert!(tasks.is_empty());
    }
}
