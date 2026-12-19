//! 本地管理子命令与 `[webServer]` 启动期安全校验。
//!
//! 职责：实现 `verify` / `status` / `stop`（后两者走本地管理界面 HTTP API），
//! 以及必须发生在 bind 之前的 `check_web_server_is_safe`。
//! 并发/所有权契约：没有长驻任务；只读 `ClientConfig`，不持有通道或原子计数。
//! 不变量：`check_web_server_is_safe` 必须在绑定端口之前调用 —— 绑定后再拒绝会
//! 留下"日志说拒绝、端口却开着"的状态；`verify` 的"通过"只能在校验全过后打印。

use std::{collections::BTreeMap, time::Duration};

use anyhow::{bail, Context, Result};
use nfrp_common::config::{default_config_path, ClientConfig};
use serde::Deserialize;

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
    let effective = a.effective_config(root_config);
    // 官方 frpc verify（`cfgFile == ""`，即 `-c ""`）：打印 not specified 并
    // rc0，不读默认 ./frpc.ini（实测 v0.72.1）。
    if effective.as_ref().is_some_and(|p| p.as_os_str().is_empty()) {
        println!("frpc: the configuration file is not specified");
        return Ok(());
    }
    let path = effective.unwrap_or_else(|| default_config_path("client.toml"));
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

/// 用 `--api-timeout` 包住一次 httpc 调用。
///
/// `httpc::Options` 只有**整秒** `timeout_secs`，而官方 `--api-timeout` 是 Go
/// `time.Duration`（可以是 `500ms` / `1.5s` / `100us`）。这里用外层
/// `tokio::time::timeout` 保住精确时长；内层 `httpc` 的秒数只做「不早于外层」
/// 的安全上限（向上取整），因此不会出现 500ms 被提前或延后到 1 秒的问题。
async fn api_get(
    cfg: &ClientConfig,
    url: &str,
    headers: &[(String, String)],
    timeout: Duration,
) -> Result<nfrp_common::httpc::Response> {
    let opts = api_http_options(cfg, timeout);
    match tokio::time::timeout(
        timeout,
        nfrp_common::httpc::get(url, &header_refs(headers), &opts),
    )
    .await
    {
        Ok(resp) => resp
            .with_context(|| format!("请求 {url} 失败（客户端没在跑？或 [webServer] 地址不对）")),
        Err(_) => bail!("请求 {url} 超时（--api-timeout 为 {timeout:?}）"),
    }
}

async fn api_post(
    cfg: &ClientConfig,
    url: &str,
    headers: &[(String, String)],
    timeout: Duration,
) -> Result<nfrp_common::httpc::Response> {
    let opts = api_http_options(cfg, timeout);
    match tokio::time::timeout(
        timeout,
        nfrp_common::httpc::request("POST", url, &header_refs(headers), None, &opts),
    )
    .await
    {
        Ok(resp) => resp
            .with_context(|| format!("请求 {url} 失败（客户端没在跑？或 [webServer] 地址不对）")),
        Err(_) => bail!("请求 {url} 超时（--api-timeout 为 {timeout:?}）"),
    }
}

fn api_http_options(cfg: &ClientConfig, timeout: Duration) -> nfrp_common::httpc::Options {
    // 向上取整到秒，至少 1 秒：httpc 的内层 deadline 不能比外层的精确
    // deadline 更早到；真正生效的是上面的 `tokio::time::timeout(timeout, ..)`。
    let mut secs = timeout.as_secs();
    if timeout.subsec_nanos() > 0 {
        secs = secs.saturating_add(1);
    }
    nfrp_common::httpc::Options {
        // 与官方 `SetAuth` 一样只用于本机管理界面：HTTPS 证书由配置显式提供，
        // 沿用原来的自签证书放行口径。
        insecure_skip_verify: cfg.web_server.tls.is_enabled(),
        timeout_secs: secs.max(1),
        ..Default::default()
    }
}

/// `status` 子命令：打印运行中客户端的状态（走本地管理界面 API）。
pub(crate) async fn cmd_status(
    a: &AdminArgs,
    strict: bool,
    root_config: Option<&std::path::Path>,
) -> Result<()> {
    // 与官方 cobra 一致：flag 值先解析（非法 duration 在加载配置之前就报错）。
    let timeout = parse_api_timeout(&a.api_timeout)?;
    let (cfg, base) = load_admin_cfg(a, root_config, strict)?;
    let url = format!("{base}/api/status");
    let headers = admin_headers(&cfg, false);
    let resp = api_get(&cfg, &url, &headers, timeout).await?;
    if resp.status != 200 {
        println!("api status code [{}]", resp.status);
        std::process::exit(1);
    }
    let body = String::from_utf8_lossy(&resp.body);
    match render_official_status(&body) {
        Ok(table) => print!("{table}"),
        Err(e) => {
            // 官方 SDK / 命令在 JSON 解析失败时把 `unmarshal http response
            // error: ...` 打到 stdout 并退出 1。
            println!("{e:#}");
            std::process::exit(1);
        }
    }
    Ok(())
}

/// `stop` 子命令：让运行中的客户端退出（走本地管理界面 API）。
pub(crate) async fn cmd_stop(
    a: &AdminArgs,
    strict: bool,
    root_config: Option<&std::path::Path>,
) -> Result<()> {
    let timeout = parse_api_timeout(&a.api_timeout)?;
    let (cfg, base) = load_admin_cfg(a, root_config, strict)?;
    let url = format!("{base}/api/stop");
    // 官方 `frpc stop` 只带 Basic Auth，不带自定义头；服务端按与 frps 面板
    // 相同的 CSRF 口径放行「无浏览器元数据的 Basic 写请求」。
    let headers = admin_headers(&cfg, false);
    let resp = api_post(&cfg, &url, &headers, timeout).await?;
    if resp.status != 200 {
        let body = String::from_utf8_lossy(&resp.body);
        if !body.trim().is_empty() {
            eprintln!("{}", body.trim());
        }
        println!("api status code [{}]", resp.status);
        std::process::exit(1);
    }
    println!("stop success");
    Ok(())
}

/// 解析 `--api-timeout`：**严格对齐 Go `time.ParseDuration`**（官方 frpc 0.72.1
/// 的 `--api-timeout` 是 `pflag.DurationVar`）。
///
/// 语法：`[-+]?([0-9]*(\.[0-9]*)?[a-zµμ]+)+`，单位 `ns` / `us` / `µs` / `μs` /
/// `ms` / `s` / `m` / `h`；按分量拼接（`1h2m3s`）、每段可带小数（`.5s`、
/// `1.5h30m`）、可带正负号。**只有 `0`（可带符号）允许不带单位**；`30` 在官方
/// 是 `missing unit in duration`，`1e3s` / `1h-2m` / `" 5s"` 也都非法。
///
/// `0` 与负数在 Go 里表示 deadline 已过期（立即 `context deadline exceeded`），
/// 这里统一返回 [`Duration::ZERO`]；调用方的外层 timeout 会立刻超时。
fn parse_api_timeout(raw: &str) -> Result<Duration> {
    let orig = raw;
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    let mut neg = false;
    if i < bytes.len() && matches!(bytes[i], b'+' | b'-') {
        neg = bytes[i] == b'-';
        i += 1;
    }
    // Go 的特例：去掉符号后**恰好**是 "0" 才允许不带单位。
    if &raw[i..] == "0" {
        return Ok(Duration::ZERO);
    }
    if i == bytes.len() {
        bail!("--api-timeout 格式非法：{orig:?}（Go 时长示例：30s / 1m / 500ms；0 可单独写）");
    }

    let mut total_ns: i128 = 0;
    let mut any = false;
    while i < bytes.len() {
        let int_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        let has_int = int_start < i;
        let int_part: u128 = if has_int {
            raw[int_start..i]
                .parse::<u128>()
                .with_context(|| format!("--api-timeout 数值过大：{orig:?}"))?
        } else {
            0
        };

        let mut frac_part: u128 = 0;
        let mut frac_scale: u128 = 1;
        let mut has_frac_digits = false;
        if i < bytes.len() && bytes[i] == b'.' {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                // 与 Go 的 leadingFraction 一样只保留有限位十进制精度；
                // 更低位只消耗字符，不再参与计算（避免 u128 溢出）。
                if frac_scale < 10_000_000_000_000_000_000 {
                    frac_part = frac_part * 10 + u128::from(bytes[i] - b'0');
                    frac_scale *= 10;
                }
                has_frac_digits = true;
                i += 1;
            }
        }
        if !has_int && !has_frac_digits {
            bail!("--api-timeout 格式非法：{orig:?}（Go 时长示例：30s / 1m / 500ms）");
        }
        any = true;

        let unit_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_digit() && bytes[i] != b'.' {
            i += 1;
        }
        if unit_start == i {
            bail!("--api-timeout 格式非法：{orig:?}（缺少单位，示例：30s / 1m / 500ms）");
        }
        let unit = &raw[unit_start..i];
        let unit_ns: u128 = match unit {
            "ns" => 1,
            "us" | "µs" | "μs" => 1_000,
            "ms" => 1_000_000,
            "s" => 1_000_000_000,
            "m" => 60_000_000_000,
            "h" => 3_600_000_000_000,
            other => {
                bail!("--api-timeout 单位非法：{other:?}（支持 ns / us / µs / ms / s / m / h）")
            }
        };

        let whole = int_part
            .checked_mul(unit_ns)
            .ok_or_else(|| anyhow::anyhow!("--api-timeout 数值过大：{orig:?}"))?;
        let frac = frac_part
            .checked_mul(unit_ns)
            .map(|v| v / frac_scale)
            .unwrap_or(0);
        total_ns = total_ns
            .checked_add(whole as i128)
            .and_then(|v| v.checked_add(frac as i128))
            .ok_or_else(|| anyhow::anyhow!("--api-timeout 数值过大：{orig:?}"))?;
        if total_ns > i128::from(i64::MAX) {
            bail!("--api-timeout 数值过大：{orig:?}");
        }
    }
    if !any {
        bail!("--api-timeout 格式非法：{orig:?}");
    }
    let signed = if neg { -total_ns } else { total_ns };
    if signed <= 0 {
        // 0 / 负数：Go 的 context.WithTimeout 立即使 deadline 过期。
        return Ok(Duration::ZERO);
    }
    Ok(Duration::from_nanos(signed as u64))
}

/// 官方 `frpc status` 输出里的代理类型顺序（`cmd/frpc/sub/proxy.go` 的
/// `proxyTypes`）。状态 JSON 本身是无序 map，表格按这个固定顺序打印。
const OFFICIAL_PROXY_TYPES: &[&str] = &[
    "tcp", "udp", "tcpmux", "http", "https", "stcp", "sudp", "xtcp",
];

/// 官方 `model.ProxyStatusResp`（只需表格用到的字段）。
#[derive(Debug, Deserialize, Default)]
struct OfficialProxyStatus {
    #[serde(default)]
    name: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    err: String,
    #[serde(default)]
    local_addr: String,
    #[serde(default)]
    plugin: String,
    #[serde(default)]
    remote_addr: String,
}

fn push_status_row(out: &mut String, cols: &[&str], widths: &[usize; 6]) {
    for (col, width) in cols.iter().zip(widths.iter()) {
        out.push_str(col);
        let pad = width.saturating_sub(col.chars().count()) + 2;
        for _ in 0..pad {
            out.push(' ');
        }
    }
    out.push('\n');
}

/// 按官方 `frpc status` 的版面（rodaine/table 默认样式：无边框、列宽=最大内容
/// 宽度+2 空格、每行末尾保留填充空格）打印一个类型分组的表格。
fn render_status_table(rows: &[OfficialProxyStatus]) -> String {
    let headers = [
        "Name",
        "Status",
        "LocalAddr",
        "Plugin",
        "RemoteAddr",
        "Error",
    ];
    let mut rows: Vec<&OfficialProxyStatus> = rows.iter().collect();
    rows.sort_by(|a, b| a.name.cmp(&b.name));
    let mut widths = headers.map(|h| h.chars().count());
    for row in &rows {
        let cols = [
            row.name.as_str(),
            row.status.as_str(),
            row.local_addr.as_str(),
            row.plugin.as_str(),
            row.remote_addr.as_str(),
            row.err.as_str(),
        ];
        for (w, c) in widths.iter_mut().zip(cols.iter()) {
            *w = (*w).max(c.chars().count());
        }
    }
    let mut out = String::new();
    push_status_row(&mut out, &headers, &widths);
    for row in rows {
        let cols = [
            row.name.as_str(),
            row.status.as_str(),
            row.local_addr.as_str(),
            row.plugin.as_str(),
            row.remote_addr.as_str(),
            row.err.as_str(),
        ];
        push_status_row(&mut out, &cols, &widths);
    }
    out
}

/// 把官方 `/api/status` 的 `{type: [ProxyStatusResp]}` 渲染成 `frpc status` 的
/// 文本输出（`Proxy Status...\n\n` + 每个类型一节，类型顺序固定）。
///
/// 解析失败时返回的错误文本与官方 SDK 一致（`unmarshal http response error:
/// <body>`），调用方把它打到 stdout 并退出 1 —— 官方 `frpc status` 面对非官方
/// 形状（例如旧版 NFRP 的 `{"data":...}`）就是这个行为。
fn render_official_status(body: &str) -> Result<String> {
    let parsed: BTreeMap<String, Vec<OfficialProxyStatus>> = serde_json::from_str(body)
        .with_context(|| format!("unmarshal http response error: {}", body.trim()))?;
    let mut out = String::from("Proxy Status...\n\n");
    for typ in OFFICIAL_PROXY_TYPES {
        let Some(rows) = parsed.get(*typ) else {
            continue;
        };
        if rows.is_empty() {
            continue;
        }
        out.push_str(&typ.to_ascii_uppercase());
        out.push('\n');
        out.push_str(&render_status_table(rows));
        out.push('\n');
    }
    Ok(out)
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
    let timeout = parse_api_timeout(&a.api_timeout)?;
    let (cfg, base) = load_admin_cfg_path(path, strict)?;
    let url = format!("{base}/api/reload?strictConfig={strict}");
    let headers = admin_headers(&cfg, false);
    let resp = api_get(&cfg, &url, &headers, timeout).await?;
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
        assert_eq!(parse_api_timeout("1m").unwrap(), Duration::from_secs(60));
        assert_eq!(
            parse_api_timeout("500ms").unwrap(),
            Duration::from_millis(500)
        );
        assert_eq!(parse_api_timeout("1m30s").unwrap(), Duration::from_secs(90));
        assert_eq!(parse_api_timeout("1h").unwrap(), Duration::from_secs(3600));
        // Go 允许的小数、拼接、符号、微秒/纳秒与 µs/μs 两种写法。
        assert_eq!(
            parse_api_timeout("1.5s").unwrap(),
            Duration::from_millis(1500)
        );
        assert_eq!(
            parse_api_timeout(".5s").unwrap(),
            Duration::from_millis(500)
        );
        assert_eq!(parse_api_timeout("+2s").unwrap(), Duration::from_secs(2));
        assert_eq!(
            parse_api_timeout("1.5h30m").unwrap(),
            Duration::from_secs(5400 + 1800)
        );
        assert_eq!(
            parse_api_timeout("1h2m3s").unwrap(),
            Duration::from_secs(3723)
        );
        assert_eq!(
            parse_api_timeout("2h45m").unwrap(),
            Duration::from_secs(9900)
        );
        assert_eq!(
            parse_api_timeout("100us").unwrap(),
            Duration::from_micros(100)
        );
        assert_eq!(
            parse_api_timeout("100ns").unwrap(),
            Duration::from_nanos(100)
        );
        assert_eq!(
            parse_api_timeout("1.5µs").unwrap(),
            Duration::from_nanos(1500)
        );
        assert_eq!(
            parse_api_timeout("1.5μs").unwrap(),
            Duration::from_nanos(1500)
        );
        assert_eq!(parse_api_timeout("1.s").unwrap(), Duration::from_secs(1));
        assert_eq!(parse_api_timeout("00s").unwrap(), Duration::ZERO);
        assert_eq!(parse_api_timeout("0.0s").unwrap(), Duration::ZERO);
        // 0 与负数在 Go 里是「deadline 已过期」。
        assert_eq!(parse_api_timeout("0").unwrap(), Duration::ZERO);
        assert_eq!(parse_api_timeout("-0").unwrap(), Duration::ZERO);
        assert_eq!(parse_api_timeout("-1s").unwrap(), Duration::ZERO);

        // Go 的「无单位」特例只有精确的 `0`：`30` / `00` / `0.0` 都是
        // missing unit（官方实测 `frpc stop --api-timeout 30` 报错 exit 1）。
        for bad in [
            "", "30", "00", "0.0", "abc", "30x", "s", "1e3s", "1h-2m", " 5s", "5s ", "1h30",
            "1.2.3s", "--1s", "+", "-", "1.", ".s",
        ] {
            assert!(
                parse_api_timeout(bad).is_err(),
                "{bad:?} 在 Go time.ParseDuration 下应非法"
            );
        }
        // 溢出（超过 int64 纳秒）应报错而不是回绕。
        assert!(parse_api_timeout("9223372036854775808ns").is_err());
        assert_eq!(
            parse_api_timeout("9223372036854775807ns").unwrap(),
            Duration::from_nanos(i64::MAX as u64)
        );
    }

    /// `frpc status` 的输出必须与官方 v0.72.1 逐字节一致（含行尾填充空格与
    /// 类型顺序）；空 map 只打印标题。
    #[test]
    fn status_table_matches_official_frpc_layout() {
        let body = r#"{
            "http":[{"name":"site","type":"http","status":"running","err":"",
                     "local_addr":"127.0.0.1:8080","plugin":"","remote_addr":"example.com"}],
            "tcp":[
                {"name":"web2","type":"tcp","status":"start error","err":"port already used",
                 "local_addr":"127.0.0.1:81","plugin":"static_file","remote_addr":"","source":"store"},
                {"name":"web","type":"tcp","status":"running","err":"",
                 "local_addr":"127.0.0.1:80","plugin":"","remote_addr":"1.2.3.4:7000"}
            ]
        }"#;
        let want = "Proxy Status...\n\nTCP\n\
Name  Status       LocalAddr     Plugin       RemoteAddr    Error              \n\
web   running      127.0.0.1:80               1.2.3.4:7000                     \n\
web2  start error  127.0.0.1:81  static_file                port already used  \n\
\nHTTP\n\
Name  Status   LocalAddr       Plugin  RemoteAddr   Error  \n\
site  running  127.0.0.1:8080          example.com         \n\n";
        assert_eq!(render_official_status(body).unwrap(), want);

        assert_eq!(render_official_status("{}").unwrap(), "Proxy Status...\n\n");
        // 官方只遍历固定的 proxyTypes；未知 key 被忽略。
        assert_eq!(
            render_official_status(r#"{"bogus":[{"name":"x","status":"running"}]}"#).unwrap(),
            "Proxy Status...\n\n"
        );
        // 旧版 NFRP 的 `{"data":...}` 形状：官方 SDK 解析失败 → 打印
        // `unmarshal http response error: <body>` 并以 1 退出。
        let err = render_official_status(r#"{"data":{"proxies":[]}}"#).unwrap_err();
        assert!(
            format!("{err:#}").contains("unmarshal http response error: {\"data\""),
            "{err:#}"
        );
    }

    async fn slow_api_server(delay: Duration) -> (String, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = stream.read(&mut buf).await;
            tokio::time::sleep(delay).await;
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
            let _ = stream.shutdown().await;
        });
        (format!("http://{addr}/api/status"), task)
    }

    /// 亚秒 `--api-timeout` 必须精确生效（不是取整到秒）：
    /// * 1.4s 超时、服务端 1.1s 才回 → 必须成功（旧实现把 1.4 截成 1s 会误超时）；
    /// * 1.2s 超时、服务端 1.9s 才回 → 必须在 1.2s 左右报超时，而不是等到 1.9s。
    #[tokio::test]
    async fn api_timeout_preserves_subsecond_precision() {
        let cfg = ClientConfig::default();

        let (url, task) = slow_api_server(Duration::from_millis(1100)).await;
        let resp = tokio::time::timeout(
            Duration::from_secs(3),
            api_get(&cfg, &url, &[], Duration::from_millis(1400)),
        )
        .await
        .expect("外层不应超时")
        .expect("1.4s 超时下 1.1s 响应必须成功（亚秒预算不能被截成 1s）");
        assert_eq!(resp.status, 200);
        task.await.unwrap();

        let (url, _task) = slow_api_server(Duration::from_millis(1900)).await;
        let started = std::time::Instant::now();
        let err = api_get(&cfg, &url, &[], Duration::from_millis(1200))
            .await
            .expect_err("1.2s 超时下 1.9s 响应必须超时");
        let elapsed = started.elapsed();
        assert!(format!("{err:#}").contains("超时"), "{err:#}");
        assert!(
            elapsed < Duration::from_millis(1800),
            "应在 1.2s 超时附近返回，而不是等服务端 1.9s：{elapsed:?}"
        );
    }

    /// 内层 httpc 秒数只能向上取整（不能早于外层精确 deadline）。
    #[test]
    fn api_http_options_round_up_seconds() {
        let cfg = ClientConfig::default();
        assert_eq!(
            api_http_options(&cfg, Duration::from_millis(500)).timeout_secs,
            1
        );
        assert_eq!(
            api_http_options(&cfg, Duration::from_millis(1400)).timeout_secs,
            2
        );
        assert_eq!(
            api_http_options(&cfg, Duration::from_secs(30)).timeout_secs,
            30
        );
        assert_eq!(api_http_options(&cfg, Duration::ZERO).timeout_secs, 1);
        let mut tls = cfg;
        tls.web_server.tls.cert_file = "c".into();
        tls.web_server.tls.key_file = "k".into();
        assert!(api_http_options(&tls, Duration::from_secs(1)).insecure_skip_verify);
    }
}
