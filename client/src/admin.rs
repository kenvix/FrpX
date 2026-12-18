//! 本地管理子命令与 `[webServer]` 启动期安全校验。
//!
//! 职责：实现 `verify` / `status` / `stop`（后两者走本地管理界面 HTTP API），
//! 以及必须发生在 bind 之前的 `check_web_server_is_safe`。
//! 并发/所有权契约：没有长驻任务；只读 `ClientConfig`，不持有通道或原子计数。
//! 不变量：`check_web_server_is_safe` 必须在绑定端口之前调用 —— 绑定后再拒绝会
//! 留下"日志说拒绝、端口却开着"的状态；`verify` 的"通过"只能在校验全过后打印。

use std::time::Duration;

use anyhow::{bail, Context, Result};
use nfrp_common::config::{default_config_path, ClientConfig};

use crate::cli::{AdminArgs, ReloadArgs, VerifyArgs};

/// `verify` 子命令：解析配置并报告结果，**不建立任何连接**。
///
/// 等价原版 `frpc verify -c <配置>`：官方默认 strict 解析、有问题就非 0 退出，
/// 启动器据此判断"这份配置能不能用"。这里把 `unsupported_fields` 一并报出来 ——
/// 官方 frpc 对未知字段会**直接报错**，NFrp 只是忽略，得让用户知道差在哪。
///
/// **必须跑完整启动校验，不能只解析配置**。
///
/// # round 22：tokenSource 也不能漏
///
/// `auth.tokenSource` 的形状（type / 必填子段 / 空 path / 空 command）与
/// `exec` 的 `--allow-unsafe TokenSourceExec` 安全门原先只在启动时检查，
/// `verify` 会给出假绿灯。现在 `verify` 调用与启动共用的
/// [`nfrp_common::security::validate_token_source`]（形状 + 安全门），
/// **只校验、不读取文件也不执行命令** —— 与官方 `frpc verify` 一致。
///
/// # 原先为什么错了
///
/// 原实现只调 `parse_client` 就报"配置校验通过"，而真正启动还会跑
/// [`check_web_server_is_safe`] 等启动期检查。实测
/// （`tmp/audit6-aclverify/verify_client_verify.py`）：
///
/// ```toml
/// [webServer]
/// addr = "0.0.0.0"    # 绑对外
/// port = 17300        # 且没配 user/password
/// ```
///
/// * `frpc verify` ⇒ **"配置校验通过"**（退出码 0）
/// * 真正启动 ⇒ **立刻退出**，报的是"请二选一：① 配 user+password；
///   ② 把 addr 改回 127.0.0.1；③ 显式写 allowInsecureRemote = true"
///
/// ⇒ 与服务端 `frps --check` 是**同一个毛病**（预检只做浅层校验），
///   属系统性缺陷而非某一处的疏漏。
///
/// # 为什么这个方向的假绿灯特别危险
///
/// 被漏掉的那条检查恰恰是**安全**检查（对外裸奔的管理界面 = 任何能访问
/// 该端口的人都能增删隧道、直接停掉客户端）。绿灯会让人**不去检查**它。
/// 本项目**此前已因"假绿灯"栽过一次**：`reject_unimplemented_plugin` 的注释里
/// 写着 `frpc verify` 对着未实现的插件回"配置校验通过"，用户拿绿灯上线、
/// 全量连接才逐个失败。
pub(crate) fn cmd_verify(
    a: &VerifyArgs,
    allow_unsafe: &[String],
    strict: bool,
    root_config: Option<&std::path::Path>,
) -> Result<()> {
    let path = a
        .effective_config(root_config)
        .unwrap_or_else(|| default_config_path("client.toml"));
    if !path.exists() {
        bail!("配置文件不存在：{}", path.display());
    }
    // 走与真正启动相同的 `ClientConfig::load`：模板渲染（`.Envs` 等）、
    // `includes` 合并、重名检查都在这里；不再自己读原文调 `parse_client`，
    // 否则 `verify` 与启动会走两条逐渐漂移的路径。
    match nfrp_common::config::load_client_config(&path, strict) {
        Ok(cfg) => {
            // 与启动同口径的启动期校验。
            //
            // 注意**放在打印"通过"之前** —— 否则会先打"配置校验通过"
            // 再报错退出，用户（和解析输出的启动器）会被那句"通过"误导。
            // 这是本节修复的要点：不是"多跑一个检查"，而是
            // **"通过"这两个字必须只在校验全过之后才出现**。
            // 与 `main::run` 相同的启动期预检：句柄安全 + VirtualNet。
            // 报告里点名的假绿灯就是 `virtualNet.address` 缺 NFRP 私有
            // `serverPort`（启动 bails、verify 却通过）与只配 `virtual_net`
            // 插件却没有 VirtualNet 运行时。现在两边共用同一个函数，且都在
            // 打印「配置校验通过」之前执行。
            let preflight: Result<()> = (|| {
                // 与启动时一致：tokenSource 的形状与 TokenSourceExec 安全门
                // 也要在 verify 就报（官方 `frpc verify` 同样会校验它们）。
                // 只做形状校验，**不读取文件 / 不执行命令**：官方 verify 也
                // 不解析 tokenSource，预检成功不代表运行时文件已就绪。
                cfg.auth.validate_token_source(allow_unsafe)?;
                // 与启动时一致：OIDC 必填项等认证配置错误也要在 verify 就报。
                cfg.auth.validate()?;
                check_web_server_is_safe(&cfg)?;
                nfrp_common::config::validate_virtual_net_preflight(&cfg)
                    .map_err(anyhow::Error::from)?;
                #[cfg(not(feature = "vnet"))]
                if cfg.virtual_net.is_enabled() {
                    bail!("本产物未编译 VirtualNet 支持（vnet feature），请换用带 vnet 的构建");
                }
                Ok(())
            })();
            if let Err(e) = preflight {
                eprintln!("配置校验失败：{}", path.display());
                eprintln!("{e:#}");
                std::process::exit(1);
            }

            println!("配置校验通过：{}", path.display());
            println!("  服务端：{}:{}", cfg.server_addr, cfg.server_port);
            println!(
                "  代理 {} 个 / 访客 {} 个",
                cfg.proxies.len(),
                cfg.visitors.len()
            );
            for p in &cfg.proxies {
                if p.plugin.is_empty() {
                    println!("    - [{}] {} -> {}", p.name, p.proxy_type, p.local_addr);
                } else {
                    // 插件代理不看 `localIP` / `localPort`，工作连接是交给插件的。
                    // 照直打会得到 `127.0.0.1:0`，看着像配错了 —— 显示插件的上游。
                    let up = if p.plugin_local_addr.is_empty() {
                        &p.local_addr
                    } else {
                        &p.plugin_local_addr
                    };
                    println!(
                        "    - [{}] {} + 插件 [{}] -> {}",
                        p.name, p.proxy_type, p.plugin, up
                    );
                }
            }
            for v in &cfg.visitors {
                if v.plugin.is_empty() {
                    println!(
                        "    - [{}] {} -> {}.{}",
                        v.name, v.visitor_type, v.server_user, v.server_name
                    );
                } else {
                    // 官方 `[visitors.plugin]` 此前被静默丢弃，verify 输出里
                    // 完全看不出它带了 virtual_net —— 这里明确显示插件的
                    // 类型与 destinationIP，别再让用户以为它只是普通 stcp。
                    println!(
                        "    - [{}] {} + 插件 [{}] -> {}.{} (destinationIP {})",
                        v.name,
                        v.visitor_type,
                        v.plugin,
                        v.server_user,
                        v.server_name,
                        v.plugin_destination_ip
                    );
                }
            }
            if !cfg.unsupported_fields.is_empty() {
                println!(
                    "  警告：{} 项是官方 frp 支持、但 NFrp 未实现的字段（已忽略）：{}",
                    cfg.unsupported_fields.len(),
                    cfg.unsupported_fields.join(", ")
                );
            }
            Ok(())
        }
        Err(e) => {
            eprintln!("配置校验失败：{}", path.display());
            eprintln!("{e:#}");
            std::process::exit(1);
        }
    }
}

/// 启动前检查 `[webServer]` 的鉴权配置是否安全。
///
/// **必须在 bind 之前调用** —— 这是"拒绝启动"与"起了一半"的分界：
/// 端口一旦绑上，管理界面就已经在服务了，此时再 `return` 只会留下
/// "日志说拒绝了、端口却开着"的误导状态。
///
/// 规则：监听非回环地址时**必须**配 `user`/`password`，除非显式写
/// `allowInsecureRemote = true` 表明知情。回环地址上留空是允许的
/// （默认值就是 127.0.0.1，只有本机能连）。
///
/// 判据同时看 `user` **与** `password`。
///
/// 原先只判 `user.trim().is_empty()`，但上面这段注释写的是
/// "必须配 `user`/`password`" —— **注释与实现不符**（审计报告 H1 的 C 处）。
///
/// 为什么空密码必须算"没有凭据"：`web.rs` 的鉴权把两者拼成
/// `format!("{}:{}", user, password)` 再比 Basic 头，密码为空时期望值就是
/// `"admin:"` —— 任何能访问该端口的人送一个 `admin:` 就能进来，
/// 等于**鉴权退化成"知道用户名就能进"**。
///
/// 与服务端共用同一个真源 `nfrp_common::config::has_dashboard_creds()`，
///   保证两端口径永不漂移。
pub(crate) fn check_web_server_is_safe(cfg: &ClientConfig) -> Result<()> {
    // 先校验 TLS 文件成对，避免端口已经绑定后才在启动路径深处失败。
    cfg.web_server.tls.files()?;
    let has_creds =
        nfrp_common::config::has_dashboard_creds(&cfg.web_server.user, &cfg.web_server.password);
    if !has_creds
        && !nfrp_common::util::is_loopback_addr(cfg.web_server.effective_addr())
        && !cfg.web_server.allow_insecure_remote
    {
        bail!(
            "管理界面配置为监听 {}:{} 却没有配置**完整的** user/password（两者都不能为空）—— \
             任何能访问这个端口的人都能增删你的隧道、并可直接停止客户端。\n\
             请二选一：① 配置 [webServer] user + password；\
             ② 把 addr 改回 127.0.0.1；\
             ③ 确实要裸奔就显式写 allowInsecureRemote = true（自担风险）。",
            cfg.web_server.effective_addr(),
            cfg.web_server.port
        );
    }
    Ok(())
}

/// 启动 / verify / reload 共用的客户端配置预检。
///
/// 与 `main` 启动路径和 [`cmd_verify`] 同口径：tokenSource 形状与安全门、
/// auth、`[webServer]` 安全（仅在其启用时，与启动路径一致）、VirtualNet 预检。
///
/// `virtual_net_runtime_enabled` 只在 reload 用到：VNet 运行时是启动期固化的，
/// 新配置要求 VNet 而启动时没启用时，官方 reload 也明确报错要求重启
/// （`client/service.go` 的 `vnetController == nil && requirements.VirtualNet`）。
pub(crate) fn preflight_client_config(
    cfg: &ClientConfig,
    allow_unsafe: &[String],
    virtual_net_runtime_enabled: bool,
) -> Result<()> {
    cfg.auth.validate_token_source(allow_unsafe)?;
    cfg.auth.validate()?;
    if cfg.web_server.is_enabled() {
        check_web_server_is_safe(cfg)?;
    }
    nfrp_common::config::validate_virtual_net_preflight(cfg).map_err(anyhow::Error::from)?;
    #[cfg(not(feature = "vnet"))]
    if cfg.virtual_net.is_enabled() {
        bail!("本产物未编译 VirtualNet 支持（vnet feature），请换用带 vnet 的构建");
    }
    if cfg.virtual_net.is_enabled() && !virtual_net_runtime_enabled {
        bail!(
            "新配置启用了 VirtualNet，但启动时没有启用 VNet 运行时；\
             请重启客户端，或把 [virtualNet] / featureGates 改回启动时的配置"
        );
    }
    Ok(())
}

/// 从配置的 `[webServer]` 取本地管理界面地址。
///
/// `status` / `stop` 靠它定位运行中的进程 —— 官方 frpc 也是这个路子
/// （读配置里的 `webServer.addr/port`，再打本地 API）。
fn admin_base(cfg: &ClientConfig) -> Result<String> {
    if !cfg.web_server.is_enabled() {
        bail!(
            "配置里没有启用 [webServer]，无法定位运行中的客户端。\n\
             请在配置里加上：\n  [webServer]\n  addr = \"127.0.0.1\"\n  port = 7400"
        );
    }
    let host = cfg.web_server.effective_addr();
    let host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    let scheme = if cfg.web_server.tls.is_enabled() {
        "https"
    } else {
        "http"
    };
    Ok(format!("{scheme}://{host}:{}", cfg.web_server.port))
}

/// 读配置、算出管理界面地址。
fn load_admin_cfg_path(
    path: Option<std::path::PathBuf>,
    strict: bool,
) -> Result<(ClientConfig, String)> {
    let path = path.unwrap_or_else(|| default_config_path("client.toml"));
    if !path.exists() {
        bail!("配置文件不存在：{}", path.display());
    }
    let cfg = nfrp_common::config::load_client_config(&path, strict)
        .with_context(|| format!("读取配置 {} 失败", path.display()))?;
    let base = admin_base(&cfg)?;
    Ok((cfg, base))
}

fn load_admin_cfg(
    a: &AdminArgs,
    root_config: Option<&std::path::Path>,
    strict: bool,
) -> Result<(ClientConfig, String)> {
    load_admin_cfg_path(a.effective_config(root_config), strict)
}

fn admin_headers(cfg: &ClientConfig, csrf: bool) -> Vec<(String, String)> {
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    let mut h = Vec::new();
    if !cfg.web_server.user.is_empty() || !cfg.web_server.password.is_empty() {
        let raw = format!("{}:{}", cfg.web_server.user, cfg.web_server.password);
        h.push((
            "Authorization".to_string(),
            format!("Basic {}", STANDARD.encode(raw.as_bytes())),
        ));
    }
    if csrf {
        h.push(("X-Nfrp-Client".to_string(), "1".to_string()));
    }
    h
}

fn header_refs(h: &[(String, String)]) -> Vec<(&str, &str)> {
    h.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect()
}

/// `status` 子命令：打印运行中客户端的状态（走本地管理界面 API）。
pub(crate) async fn cmd_status(
    a: &AdminArgs,
    strict: bool,
    root_config: Option<&std::path::Path>,
) -> Result<()> {
    let (cfg, base) = load_admin_cfg(a, root_config, strict)?;
    let url = format!("{base}/api/status");
    let headers = admin_headers(&cfg, false);
    let opts = nfrp_common::httpc::Options {
        insecure_skip_verify: cfg.web_server.tls.is_enabled(),
        ..Default::default()
    };
    let resp = nfrp_common::httpc::get(&url, &header_refs(&headers), &opts)
        .await
        .with_context(|| format!("请求 {url} 失败（客户端没在跑？或 [webServer] 地址不对）"))?;
    println!("{}", String::from_utf8_lossy(&resp.body));
    if resp.status != 200 {
        std::process::exit(1);
    }
    Ok(())
}

/// `stop` 子命令：让运行中的客户端退出（走本地管理界面 API）。
pub(crate) async fn cmd_stop(
    a: &AdminArgs,
    strict: bool,
    root_config: Option<&std::path::Path>,
) -> Result<()> {
    let (cfg, base) = load_admin_cfg(a, root_config, strict)?;
    let url = format!("{base}/api/stop");
    let headers = admin_headers(&cfg, true);
    let opts = nfrp_common::httpc::Options {
        insecure_skip_verify: cfg.web_server.tls.is_enabled(),
        ..Default::default()
    };
    let resp = nfrp_common::httpc::request("POST", &url, &header_refs(&headers), None, &opts)
        .await
        .with_context(|| format!("请求 {url} 失败（客户端没在跑？或 [webServer] 地址不对）"))?;
    println!("{}", String::from_utf8_lossy(&resp.body).trim());
    if resp.status != 200 {
        std::process::exit(1);
    }
    Ok(())
}

/// 解析 `--api-timeout`：官方是 Go duration（`30s` / `1m` / `500ms`），无单位
/// 按秒处理；支持 `1m30s` 这类拼接。与官方 `frpc reload --api-timeout` 的默认
/// 30 秒一致。
fn parse_api_timeout(raw: &str) -> Result<Duration> {
    let s = raw.trim();
    if s.is_empty() {
        bail!("--api-timeout 不能为空");
    }
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut total_ms: u128 = 0;
    let mut any = false;
    while i < bytes.len() {
        let start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if start == i {
            bail!("--api-timeout 格式非法：{raw:?}（示例：30s / 1m / 500ms）");
        }
        let n: u128 = s[start..i]
            .parse()
            .with_context(|| format!("--api-timeout 数值过大：{raw:?}"))?;
        let unit_ms: u128 = if s[i..].starts_with("ms") {
            i += 2;
            1
        } else if bytes.get(i) == Some(&b's') {
            i += 1;
            1_000
        } else if bytes.get(i) == Some(&b'm') {
            i += 1;
            60_000
        } else if bytes.get(i) == Some(&b'h') {
            i += 1;
            3_600_000
        } else if i == bytes.len() {
            // 无单位：按秒（`--api-timeout 30`）
            1_000
        } else {
            bail!("--api-timeout 单位非法：{raw:?}（支持 ms / s / m / h）");
        };
        total_ms = total_ms.saturating_add(n.saturating_mul(unit_ms));
        any = true;
    }
    if !any || total_ms == 0 {
        bail!("--api-timeout 必须大于 0：{raw:?}");
    }
    Ok(Duration::from_millis(total_ms.min(u64::MAX as u128) as u64))
}

/// `reload` 子命令：让运行中的客户端重载配置（等价原版 `frpc reload -c cfg`）。
///
/// 官方 `frpc reload` 也是读配置里的 `[webServer]` 地址 / 凭据，再打本地
/// `GET /api/reload`（`strictConfig` 由 `--strict-config` 决定，默认 true）；
/// 成功打印 `reload success`，失败打印服务端错误并非 0 退出。
///
/// `root_config` 是写在子命令**之前**的 `-c`（`nfrp-client -c cfg reload`）：
/// 官方 `-c` 是 persistent flag，两种位置都认；本 crate 的顶层 `-c` 与子命令
/// `-c` 是两个独立字段，这里显式兜底。
pub(crate) async fn cmd_reload(
    a: &ReloadArgs,
    root_config: Option<&std::path::Path>,
    strict: bool,
) -> Result<()> {
    let path = a.effective_config(root_config);
    let (cfg, base) = load_admin_cfg_path(path, strict)?;
    let timeout = parse_api_timeout(&a.api_timeout)?;
    let url = format!("{base}/api/reload?strictConfig={strict}");
    let headers = admin_headers(&cfg, false);
    let opts = nfrp_common::httpc::Options {
        insecure_skip_verify: cfg.web_server.tls.is_enabled(),
        // httpc 以秒为单位；向上取整，至少 1 秒（与 `--api-timeout` 的语义一致）。
        timeout_secs: timeout.as_secs().max(1),
        ..Default::default()
    };
    let resp = nfrp_common::httpc::get(&url, &header_refs(&headers), &opts)
        .await
        .with_context(|| format!("请求 {url} 失败（客户端没在跑？或 [webServer] 地址不对）"))?;
    if resp.status != 200 {
        let body = String::from_utf8_lossy(&resp.body);
        eprintln!("{}", body.trim());
        std::process::exit(1);
    }
    println!("reload success");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 回归测试：管理界面监听非回环却不配凭据，必须**拒绝启动**。
    ///
    /// 原先只打一条 warn 就放行 ⇒ 任何能访问该端口的人都能增删隧道、
    /// 直接停止客户端。而且这个检查必须在 bind **之前** —— 否则端口已经
    /// 在服务了，日志说拒绝了也没用。
    #[test]
    fn 管理界面对外监听却不配凭据必须拒绝启动() {
        let mut cfg = ClientConfig::default();
        cfg.web_server.port = 7400;
        cfg.web_server.addr = "0.0.0.0".into();
        let e = check_web_server_is_safe(&cfg)
            .expect_err("必须拒绝启动")
            .to_string();
        assert!(e.contains("user"), "错误里要点名该怎么修：{e}");

        // 配了用户名就能起
        cfg.web_server.user = "admin".into();
        cfg.web_server.password = "pw".into();
        assert!(check_web_server_is_safe(&cfg).is_ok());

        // 或者显式声明知情
        cfg.web_server.user.clear();
        cfg.web_server.allow_insecure_remote = true;
        assert!(check_web_server_is_safe(&cfg).is_ok());
    }

    /// 绑回环时不配凭据是合法的（默认配置就是这样），不能误伤。
    #[test]
    fn 管理界面只监听回环时不配凭据可以启动() {
        let mut cfg = ClientConfig::default();
        cfg.web_server.port = 7400;
        // 默认 addr 就是 127.0.0.1
        assert_eq!(cfg.web_server.addr, "127.0.0.1");
        assert!(check_web_server_is_safe(&cfg).is_ok());
    }

    /// `verify` 与其它子命令一样接受写在子命令前面的根级 `-c`；不能偷偷
    /// 回落到 cwd 的 `client.toml`。
    #[test]
    fn verify_使用根级_config_回落() {
        let dir = std::env::temp_dir().join(format!("nfrp-root-config-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("frpc.toml");
        std::fs::write(&path, "serverAddr = \"127.0.0.1\"\n").unwrap();
        let args = VerifyArgs { config: None };
        cmd_verify(&args, &[], true, Some(&path)).expect("根级 -c 应被子命令使用");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn api_timeout_parses_go_style_durations() {
        assert_eq!(parse_api_timeout("30s").unwrap(), Duration::from_secs(30));
        assert_eq!(parse_api_timeout("30").unwrap(), Duration::from_secs(30));
        assert_eq!(parse_api_timeout("1m").unwrap(), Duration::from_secs(60));
        assert_eq!(
            parse_api_timeout("500ms").unwrap(),
            Duration::from_millis(500)
        );
        assert_eq!(parse_api_timeout("1m30s").unwrap(), Duration::from_secs(90));
        assert_eq!(parse_api_timeout("1h").unwrap(), Duration::from_secs(3600));
        assert!(parse_api_timeout("").is_err());
        assert!(parse_api_timeout("0s").is_err());
        assert!(parse_api_timeout("abc").is_err());
        assert!(parse_api_timeout("30x").is_err());
        assert!(parse_api_timeout("s").is_err());
    }
}
