//! 客户端侧的**健康检查**。
//!
//! frp 的健康检查由 frpc 自己做：它比谁都清楚内网服务是不是还活着。
//! 判定不健康之后这里采取的做法与上游一致 —— **向服务端注销该代理**
//! （会话循环发 `CloseProxy`），服务端随即把它从端口 / 域名 / 负载均衡组里
//! 摘掉；探测恢复后再发一条 `NewProxy` 重新注册。只拒绝工作连接是不够的：
//! 负载均衡组仍会把流量轮询到已经死掉的后端上，用户看到的就是连上立刻 EOF。
//!
//! 健康状态是**进程级**的（跨重连保留）；本模块只维护状态并发布变化快照，
//! 真正的控制消息由 `session` 在控制连接上发送（见 [`Monitor::subscribe`]）。

use std::{collections::HashMap, sync::Arc, time::Duration};

use nfrp_common::config::ClientConfig;
use tokio::{io::AsyncWriteExt, sync::watch, time::Instant};
use tracing::{info, warn};

/// 一次探测的结果记录。
#[derive(Debug, Clone, Copy, Default)]
struct State {
    healthy: bool,
    consecutive_failures: u32,
}

impl State {
    /// 初始状态是**待探测**（按不健康处理）。
    ///
    /// 与上游 `ProxyWrapper.health = 1` 一致：首次探测立即执行，成功之后
    /// 该代理才会被注册到服务端。若初始就当健康，一个后端已经挂掉的代理
    /// 会先被注册、再等满一个 `interval` 才被摘掉 —— 这期间的流量全打到
    /// 死后端上。
    fn new() -> Self {
        Self {
            healthy: false,
            consecutive_failures: 0,
        }
    }
}

/// 健康快照：`配置里的原始代理名 -> 是否健康`。只含启用了健康检查的代理。
pub type HealthSnapshot = HashMap<String, bool>;

/// 全进程共享的健康状态表。
pub struct Monitor {
    states: std::sync::Mutex<HashMap<String, State>>,
    /// 每次状态翻转后的完整健康快照。
    ///
    /// 用 `watch` 而不是事件队列：只保留最新一份、发送端永不阻塞，探测任务
    /// 不会被慢会话 / 满队列卡住；会话循环醒来后拿快照与上次比对，
    /// 即便短时间内连续翻转也不会丢事件。
    health: watch::Sender<HealthSnapshot>,
}

impl Monitor {
    fn new() -> Arc<Self> {
        let (health, _) = watch::channel(HealthSnapshot::new());
        Arc::new(Self {
            states: std::sync::Mutex::new(HashMap::new()),
            health,
        })
    }

    /// 仅测试：不启动探测任务，由测试直接 [`Monitor::record`] 确定性驱动状态。
    #[cfg(test)]
    pub(crate) fn detached() -> Arc<Self> {
        Self::new()
    }

    /// 按配置启动探测任务；没有配健康检查的代理不会出现在表里。
    pub fn start(cfg: &ClientConfig) -> Arc<Self> {
        let m = Self::new();
        for p in &cfg.proxies {
            if p.health_check_type.is_empty() {
                continue;
            }
            // 与上游 `client/proxy/proxy_wrapper.go` 一致：
            // `HealthCheck.Type != "" && LocalPort > 0` 才创建健康检查。
            // 插件代理（static_file / http_proxy 等）不监听本地端口，配置里
            // 常见 `local_addr = "127.0.0.1:0"`；去探 0 端口必然失败，会把
            // 本来正常的插件代理误判成不健康。端口为 0 / 缺失时直接跳过，
            // 不登记状态（缺失即视为健康）。
            if local_addr_port(&p.local_addr).unwrap_or(0) == 0 {
                info!(
                    proxy = %p.name,
                    local_addr = %p.local_addr,
                    "健康检查已跳过：本机端口为 0（插件代理不监听本地端口，与上游 LocalPort > 0 一致）"
                );
                continue;
            }
            // 键用**配置里的原始 `name`**（不带 `{user}.` 前缀）。
            // 服务端回包里的名字前缀策略各实现不一致，统一在这里剥掉再查。
            let wire = p.name.clone();
            m.lock().insert(wire.clone(), State::new());

            let mon = m.clone();
            let p = p.clone();
            // 官方把 `dnsServer` 设成全局 resolver；本机健康检查解析
            // `local_addr` 里的主机名时也要跟随它（IP 字面量不受影响）。
            let dns_server = cfg.dns_server.clone();
            let interval = Duration::from_secs(p.health_check_interval_s.max(1));
            let timeout = Duration::from_secs(p.health_check_timeout_s.max(1));
            tokio::spawn(async move {
                info!(proxy = %p.name, kind = %p.health_check_type, "健康检查已启动");
                // 与上游 `health.Monitor.checkWorker` 一致：**先探测、后等待**。
                // 初次探测立即执行，探测成功就接管；失败则等一个 interval。
                loop {
                    let ok = match p.health_check_type.as_str() {
                        "http" => {
                            probe_http(
                                &p.local_addr,
                                &p.health_check_url,
                                &p.health_check_http_headers,
                                timeout,
                                &dns_server,
                            )
                            .await
                        }
                        _ => probe_tcp(&p.local_addr, timeout, &dns_server).await,
                    };
                    mon.record(&wire, &p.name, ok, p.health_check_max_failed.max(1));
                    tokio::time::sleep(interval).await;
                }
            });
        }
        // 初始快照里必须包含刚登记的 pending（不健康）状态：会话据此在
        // 首次探测成功之前不注册该代理。
        m.publish_snapshot();
        Arc::clone(&m)
    }

    /// 订阅健康快照（值在每次翻转后整体替换）。
    ///
    /// 会话循环在 `select!` 里等 `changed().await`，醒来后把快照与上一次
    /// 见过的值比对，得到「哪些代理刚变健康 / 哪些刚变不健康」。
    pub fn subscribe(&self) -> watch::Receiver<HealthSnapshot> {
        self.health.subscribe()
    }

    /// 该代理现在能提供服务吗？没配健康检查的永远返回 true。
    pub fn is_healthy(&self, proxy: &str) -> bool {
        self.lock().get(proxy).map(|s| s.healthy).unwrap_or(true)
    }

    /// 忘掉某条代理的健康状态，回到“未登记 ⇒ 按健康处理”。
    ///
    /// 动态代理经面板 `ServerCmd(add_proxy)` **替换**时，旧状态是旧配置的
    /// 探测结果：继续拿它判断刚生效的新配置，会把已成功注册的新代理当成
    /// 不健康 —— 续传对账 `ResumeCommit` 漏掉它，注册窗口结束时残留的
    /// `skipped_unhealthy` 还会补发 `CloseProxy` 把新代理注销掉。
    ///
    /// 这里**不广播新快照**：调用方（session）此时正在处理注册窗口里的
    /// `ServerCmd`，会自行清理 `skipped_unhealthy` 并把新代理记入
    /// `registered`。若在这里广播“状态由 false 变缺失”，会话会把它当成
    /// 一次恢复翻转而补发 `NewProxy`；而面板新增路径已经由服务端 admin
    /// 直接 `register_proxy`，不需要客户端再注册一遍。下一次真实探测结果
    /// 到达时会按新登记项重新发布快照。
    pub(crate) fn reset(&self, proxy: &str) {
        self.lock().remove(proxy);
    }

    /// 记录一次探测结果；**只在状态翻转时打日志**，否则日志会被探测刷屏。
    ///
    /// 状态翻转时发布一份新快照唤醒会话循环（发 `CloseProxy` / `NewProxy`）。
    /// `pub(crate)` 是为了让 `session` 的回归测试能确定性驱动状态，而不必
    /// 依赖真实时钟等待探测。
    pub(crate) fn record(&self, wire: &str, name: &str, ok: bool, max_failed: u32) {
        let mut g = self.lock();
        let is_new = !g.contains_key(wire);
        let st = g.entry(wire.to_string()).or_default();
        let was = st.healthy;
        if ok {
            st.consecutive_failures = 0;
            st.healthy = true;
        } else {
            st.consecutive_failures = st.consecutive_failures.saturating_add(1);
            if st.consecutive_failures >= max_failed {
                st.healthy = false;
            }
        }
        if was && !st.healthy {
            warn!(
                proxy = %name,
                failed = st.consecutive_failures,
                "健康检查连续失败，已停止为该代理提供服务"
            );
        } else if !was && st.healthy {
            info!(proxy = %name, "健康检查恢复，重新提供服务");
        }
        if is_new || was != st.healthy {
            let snap: HealthSnapshot = g.iter().map(|(k, v)| (k.clone(), v.healthy)).collect();
            self.health.send_replace(snap);
        }
    }

    /// 把当前状态表整体发布成快照（构造 / 启动时用）。
    fn publish_snapshot(&self) {
        let snap: HealthSnapshot = self
            .lock()
            .iter()
            .map(|(k, v)| (k.clone(), v.healthy))
            .collect();
        self.health.send_replace(snap);
    }

    /// 取状态表的锁；**锁被 poison 时照用不误**。
    ///
    /// 这里原先直接 `.unwrap()`。危害不在于"当场 panic"，而在于 panic 之后：
    /// 一旦某个持锁者 panic 把锁写脏，**后续每一次**探测/查询都会 panic。
    /// 探测任务跑在 `tokio::spawn` 里，panic 表现为任务静默消失 ——
    /// 而 `is_healthy` 那侧因为 `.unwrap_or(true)` 会退化成"永远健康"，
    /// 于是故障被彻底掩盖：隧道明明已经不通，界面和日志都说没事。
    ///
    /// 与 `store.rs` / `registry.rs` 的处理方式保持一致。
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, State>> {
        self.states.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// 从 `local_addr`（`host:port` / `[v6]:port`）里取出端口。
///
/// 只做字符串解析，不做 DNS：健康检查是否启用取决于配置里的本地端口，
/// 与上游 `LocalPort > 0` 同口径。空串 / 无端口 / 非法端口返回 `None`，
/// 上层按 0 处理（跳过探测）。
fn local_addr_port(addr: &str) -> Option<u16> {
    let addr = addr.trim();
    let port = if let Some(rest) = addr.strip_prefix('[') {
        rest.split_once("]:")?.1
    } else {
        addr.rsplit_once(':')?.1
    };
    port.parse().ok()
}

/// TCP 探测：能连上就算活着（不发送任何数据，避免污染服务）。
///
/// 整个探测（**含 DNS 解析**）共享同一个 `timeout` 截止时刻；多地址交给
/// [`nfrp_common::httpc::connect_happy_eyeballs`] 错峰拨号：首地址立即尝试，
/// 之后每 250ms 补下一个，任一成功即返回。原先串行 `for addr { connect }`
/// 时，首个黑洞地址会把整份 timeout 耗尽，后面明明可用的 A/AAAA 永远没机会。
async fn probe_tcp(addr: &str, timeout: Duration, dns_server: &str) -> bool {
    let deadline = Instant::now() + timeout;
    let addrs = match tokio::time::timeout_at(
        deadline,
        nfrp_common::dns::resolve_all_with(dns_server, addr),
    )
    .await
    {
        Ok(Ok(addrs)) => addrs,
        // DNS 超时 / 解析失败都算不健康；DNS 也计入 timeout 预算。
        _ => return false,
    };
    if addrs.is_empty() {
        return false;
    }
    nfrp_common::httpc::connect_happy_eyeballs(&addrs, Some(deadline))
        .await
        .is_ok()
}

/// HTTP 探测：**只有 2xx 才算活着**。
///
/// 官方：官方 `client/health/health.go` 的 `doHTTPCheck` 用的是
/// `if resp.StatusCode/100 != 2 { return error }` —— **严格 2xx**。
///
/// 原先这里判的是 `code < 400`，把 3xx 也算健康。差别在真实场景里很明显：
///
/// * 服务配了强制 HTTPS 跳转（301/302）时，探测请求永远拿到 301，
///   旧判据会认为它**一直健康** —— 但那个端口其实没在提供内容；
/// * 反向代理返回 404 时同理（404 在旧判据里也是"健康"）。
///
/// 对齐官方之后，这类部署需要把 `healthCheckPath` 指到一个真的返回 2xx
/// 的路径上 —— 这正是官方文档要求的行为。
async fn probe_http(
    addr: &str,
    path: &str,
    headers: &[nfrp_common::config::HttpHeader],
    timeout: Duration,
    dns_server: &str,
) -> bool {
    let deadline = Instant::now() + timeout;
    let addrs = match tokio::time::timeout_at(
        deadline,
        nfrp_common::dns::resolve_all_with(dns_server, addr),
    )
    .await
    {
        Ok(Ok(addrs)) => addrs,
        _ => return false,
    };
    if addrs.is_empty() {
        return false;
    }
    // 连接同样走 Happy Eyeballs（含 DNS 在内的同一 deadline）；连上之后再
    // 在**剩余预算**里发请求 / 读状态行。
    //
    // 但「TCP 连上」不等于「这一层代理健康」：这个地址可能返回 500 / 畸形
    // 状态行，或在回响应前复位。此时不能直接判整次探测失败 —— 旧实现会
    // 继续试下一个 A/AAAA，多地址解析里首个地址异常不应掩盖后续可用地址。
    // 因此保留尚未验证的地址集合：一次尝试失败就剔除**本次实际连上的**
    // 远端地址，再用同一 deadline 对剩余地址做错峰拨号，直到成功或预算耗尽。
    let mut remaining = addrs;
    while !remaining.is_empty() {
        let Ok(mut s) =
            nfrp_common::httpc::connect_happy_eyeballs(&remaining, Some(deadline)).await
        else {
            // 剩余地址全部连不上，或 deadline 已到。
            return false;
        };
        let peer = s.peer_addr().ok();
        let ok = tokio::time::timeout_at(deadline, probe_http_stream(&mut s, path, headers))
            .await
            .unwrap_or(false);
        if ok {
            return true;
        }
        // 只剔除本次实际连上的地址；其余候选（含 Happy Eyeballs 尚未轮到的
        // 地址）留给下一轮。peer_addr 在已连接的 TCP 流上基本不会失败，
        // 但若失败 / 对不上，保守地丢掉一个候选，避免原地重试死循环。
        match peer {
            Some(peer) => match remaining.iter().position(|a| *a == peer) {
                Some(pos) => {
                    remaining.swap_remove(pos);
                }
                None => {
                    remaining.remove(0);
                }
            },
            None => {
                remaining.remove(0);
            }
        }
        if Instant::now() >= deadline {
            return false;
        }
    }
    false
}

/// 在一条已建立的连接上发一次 HTTP 探测，只读状态行并严格要求 2xx。
///
/// 失败时由 [`probe_http`] 排除该远端地址并回退到剩余地址，所以这里不负责
/// 关闭 / 重试连接。
async fn probe_http_stream(
    s: &mut tokio::net::TcpStream,
    path: &str,
    headers: &[nfrp_common::config::HttpHeader],
) -> bool {
    let req = build_probe_request(path, headers);
    if s.write_all(req.as_bytes()).await.is_err() {
        return false;
    }
    let mut buf = [0u8; 64];
    // 只读状态行就够了，没必要把整个响应读完
    let Ok(n) = tokio::io::AsyncReadExt::read(s, &mut buf).await else {
        return false;
    };
    let head = String::from_utf8_lossy(&buf[..n]).to_string();
    let Some(code) = head
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse::<u16>().ok())
    else {
        return false;
    };
    // 严格 2xx，与官方 doHTTPCheck 一致
    (200..300).contains(&code)
}

/// 拼一次 HTTP 探测请求。
///
///   官方在 `doHTTPCheck` 里把配置的 header 全设进 `req.Header`，再用
///   `req.Host = header.Get("Host")` 单独覆盖 Host。这里照做：
///   配置里有 `Host` 就用它，没有才用兜底值 `healthcheck`。
///
/// # 头注入防护
///
/// 这里是**手写**请求，不像 Go 的 `http.Header` 会替我们校验，
/// 所以必须自己挡：头名和头值里都不能出现 CR / LF。
/// 否则配一个含 `\r\n` 的值就能往探测请求里插入任意额外的头，
/// 甚至拼出第二条请求（请求走私）。
fn build_probe_request(path: &str, headers: &[nfrp_common::config::HttpHeader]) -> String {
    let path = if path.is_empty() { "/" } else { path };
    let mut req = format!("GET {path} HTTP/1.1\r\n");
    let mut host_written = false;

    for h in headers {
        // 头名同样要清洗：`X-A: 1\r\nInjected` 这种形态会被当成两行
        let name = h.name.trim().replace(['\r', '\n'], "");
        if name.is_empty() {
            continue;
        }
        let value = h.value.replace(['\r', '\n'], "");
        if name.eq_ignore_ascii_case("host") {
            req.push_str(&format!("Host: {value}\r\n"));
            host_written = true;
        } else {
            req.push_str(&format!("{name}: {value}\r\n"));
        }
    }

    if !host_written {
        req.push_str("Host: healthcheck\r\n");
    }
    req.push_str("Connection: close\r\n\r\n");
    req
}

#[cfg(test)]
mod tests {
    use super::*;
    use nfrp_common::config::ProxyConfig;
    use std::net::Ipv4Addr;

    // ------------------------------------------------------------------
    // 探测请求构造（对齐官方 HTTPHeaders）
    // ------------------------------------------------------------------

    fn hdr(name: &str, value: &str) -> nfrp_common::config::HttpHeader {
        nfrp_common::config::HttpHeader {
            name: name.into(),
            value: value.into(),
        }
    }

    /// 不配 header 时用兜底 Host，且请求形态完整。
    #[test]
    fn probe_request_defaults() {
        let req = build_probe_request("", &[]);
        assert!(
            req.starts_with("GET / HTTP/1.1\r\n"),
            "空路径应当用 /：{req:?}"
        );
        assert!(req.contains("Host: healthcheck\r\n"), "应当有兜底 Host");
        assert!(req.ends_with("\r\n\r\n"), "请求头必须以空行结束");
    }

    /// 配置的 header 全部出现在请求里。
    #[test]
    fn probe_request_includes_configured_headers() {
        let req = build_probe_request(
            "/healthz",
            &[hdr("Authorization", "Bearer t0ken"), hdr("X-Src", "nfrp")],
        );
        assert!(req.starts_with("GET /healthz HTTP/1.1\r\n"), "{req:?}");
        assert!(req.contains("Authorization: Bearer t0ken\r\n"), "{req:?}");
        assert!(req.contains("X-Src: nfrp\r\n"), "{req:?}");
        // 没配 Host 时仍要有兜底
        assert!(req.contains("Host: healthcheck\r\n"), "{req:?}");
    }

    /// 配了 Host 就用配置的，不重复写。
    #[test]
    fn probe_request_honours_configured_host() {
        let req = build_probe_request("/", &[hdr("Host", "api.internal:8080")]);
        assert!(req.contains("Host: api.internal:8080\r\n"), "{req:?}");
        assert!(
            !req.contains("Host: healthcheck"),
            "配了 Host 就不该再写兜底值：{req:?}"
        );
        // 整个请求里只能出现一个 Host 行
        assert_eq!(req.matches("Host:").count(), 1, "Host 头必须唯一：{req:?}");
    }

    /// 头注入：值里的 CR/LF 必须被剥掉，不能让配置伪造出额外请求头。
    ///
    /// 手写 HTTP 请求不像 Go 的 `http.Header` 会替我们校验，
    /// 一个含 `\r\n` 的值就能插进任意头、甚至拼出第二条请求。
    ///
    /// 判据要精确：剥掉 CR/LF 之后，攻击者控制的**字符串本身**仍会出现在
    ///   请求里（被压进上一个头的值），那是无害的 —— 关键是它**不能构成
    ///   独立的头行**。所以这里验"请求行的结构"，而非"某串字面量不存在"。
    #[test]
    fn probe_request_strips_crlf_from_values() {
        let req = build_probe_request(
            "/",
            &[hdr(
                "X-Evil",
                "a\r\nX-Injected: yes\r\n\r\nGET /admin HTTP/1.1",
            )],
        );

        let lines: Vec<&str> = req.split("\r\n").collect();

        // ① 每个非空行都必须以已知的请求行/头名开头，不能凭空多一行
        for line in &lines {
            if line.is_empty() {
                continue;
            }
            assert!(
                line.starts_with("GET ")
                    || line.starts_with("Host:")
                    || line.starts_with("Connection:")
                    || line.starts_with("X-Evil:"),
                "出现了非预期的请求行（注入成功）：{line:?}"
            );
        }

        // ② 注入的头不能变成独立行
        assert!(
            !lines.iter().any(|l| l.starts_with("X-Injected:")),
            "注入的头不能被拆成独立行：{req:?}"
        );

        // ③ 不能拼出第二条请求
        assert!(
            !lines.iter().any(|l| l.starts_with("GET /admin")),
            "不能拼出第二条请求行：{req:?}"
        );

        // ④ 整个请求只有一个空行（结尾那个）
        assert_eq!(
            req.matches("\r\n\r\n").count(),
            1,
            "请求里只能有一个空行（结尾）：{req:?}"
        );

        // ⑤ 注入内容被压成了同一个头的值
        assert!(
            req.contains("X-Evil: aX-Injected: yesGET /admin HTTP/1.1\r\n"),
            "CR/LF 应被剥掉、内容压进同一个头的值里：{req:?}"
        );
    }

    /// 头名里的 CR/LF 同样要剥掉。
    #[test]
    fn probe_request_strips_crlf_from_names() {
        let req = build_probe_request("/", &[hdr("X-Bad\r\nX-Leak", "v")]);

        let lines: Vec<&str> = req.split("\r\n").collect();
        assert!(
            !lines.iter().any(|l| l.starts_with("X-Leak:")),
            "头名里的注入不能被拆成独立行：{req:?}"
        );
        assert_eq!(req.matches("\r\n\r\n").count(), 1, "{req:?}");
    }

    /// 空头名的条目直接跳过，不要产出 `: value` 这种非法行。
    #[test]
    fn probe_request_skips_empty_names() {
        let req = build_probe_request("/", &[hdr("   ", "v"), hdr("", "v2")]);
        assert!(!req.contains(": v"), "空头名不该产出非法请求行：{req:?}");
        assert!(req.contains("Host: healthcheck\r\n"), "{req:?}");
    }

    fn mon() -> Monitor {
        Arc::try_unwrap(Monitor::new()).unwrap_or_else(|_| unreachable!())
    }

    /// Round 9：插件代理的 `local_addr` 端口为 0 时不能去探 0 端口。
    /// 上游只在 `LocalPort > 0` 时才创建 health monitor；探 `127.0.0.1:0`
    /// 必然失败，会让本来健康的插件代理被摘掉。
    #[tokio::test]
    async fn plugin_proxy_with_zero_local_port_is_not_probed_unhealthy() {
        let mut cfg = ClientConfig::default();
        cfg.proxies.push(ProxyConfig {
            name: "plugin-zero".into(),
            proxy_type: "tcp".into(),
            local_addr: "127.0.0.1:0".into(),
            plugin: "static_file".into(),
            plugin_local_path: "C:/data/site".into(),
            health_check_type: "tcp".into(),
            health_check_interval_s: 1,
            health_check_timeout_s: 1,
            health_check_max_failed: 1,
            ..Default::default()
        });

        let m = Monitor::start(&cfg);
        assert!(
            !m.lock().contains_key("plugin-zero"),
            "端口为 0 的代理不该启动健康检查探测"
        );
        assert!(m.is_healthy("plugin-zero"));
        // 等过一个探测周期：若仍去探 127.0.0.1:0，这里会变成不健康。
        tokio::time::sleep(Duration::from_millis(1300)).await;
        assert!(
            m.is_healthy("plugin-zero"),
            "端口为 0 的插件代理不能因为探不到 127.0.0.1:0 而变不健康"
        );
    }

    /// Round 10：首个探测成功之前代理必须按**不健康**处理（与上游
    /// `pw.health = 1` 一致），初始快照里也必须是 `false`，否则会话会在
    /// 第一次探测前先把一个可能已经挂掉的后端注册上去。
    #[tokio::test]
    async fn health_checked_proxy_starts_pending_until_first_success() {
        let mut cfg = ClientConfig::default();
        cfg.proxies.push(ProxyConfig {
            name: "pending".into(),
            proxy_type: "tcp".into(),
            // TEST-NET 地址：首次探测在测试窗口内不可能成功，状态保持 pending。
            local_addr: "192.0.2.1:80".into(),
            health_check_type: "tcp".into(),
            health_check_interval_s: 10,
            health_check_timeout_s: 1,
            health_check_max_failed: 1,
            ..Default::default()
        });
        let m = Monitor::start(&cfg);
        assert!(!m.is_healthy("pending"), "首次探测成功前不能当健康");
        let rx = m.subscribe();
        assert_eq!(
            rx.borrow().get("pending"),
            Some(&false),
            "初始快照必须把 pending 状态带给会话，会话据此先不注册"
        );
    }

    /// Round 10：首次探测**立即执行**（不再先睡一个 interval）。否则默认
    /// interval=10s 时，一个早已挂掉的后端会被注册并服务 10 秒才被摘掉。
    #[tokio::test]
    async fn first_probe_runs_immediately_and_notifies_subscribers() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = l.accept().await {
                drop(stream);
            }
        });
        let mut cfg = ClientConfig::default();
        cfg.proxies.push(ProxyConfig {
            name: "first-probe".into(),
            proxy_type: "tcp".into(),
            local_addr: live.to_string(),
            health_check_type: "tcp".into(),
            health_check_interval_s: 10,
            health_check_timeout_s: 2,
            health_check_max_failed: 1,
            ..Default::default()
        });
        let m = Monitor::start(&cfg);
        let mut rx = m.subscribe();
        tokio::time::timeout(Duration::from_secs(3), async {
            loop {
                if m.is_healthy("first-probe") {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("首次探测应立即执行，而不是先等 10 秒 interval");
        // 翻转还必须通过 watch 快照通知出来（会话靠它发 NewProxy）。
        tokio::time::timeout(Duration::from_secs(1), async {
            while rx.borrow_and_update().get("first-probe") != Some(&true) {
                rx.changed().await.unwrap();
            }
        })
        .await
        .expect("健康翻转后订阅端应被唤醒");
    }

    /// 端口为正数的普通代理仍要正常登记健康检查，跳过逻辑不能扩大化。
    #[tokio::test]
    async fn positive_local_port_still_gets_health_monitor() {
        let mut cfg = ClientConfig::default();
        cfg.proxies.push(ProxyConfig {
            name: "normal-tcp".into(),
            proxy_type: "tcp".into(),
            local_addr: "127.0.0.1:8080".into(),
            health_check_type: "tcp".into(),
            ..Default::default()
        });
        let m = Monitor::start(&cfg);
        assert!(
            m.lock().contains_key("normal-tcp"),
            "非 0 端口的代理必须照常登记探测状态"
        );
    }

    #[test]
    fn local_addr_port_parses_v4_v6_and_missing() {
        assert_eq!(local_addr_port("127.0.0.1:0"), Some(0));
        assert_eq!(local_addr_port("[::1]:0"), Some(0));
        assert_eq!(
            local_addr_port("[fe80::1%12]:9000"),
            Some(9000),
            "带 scope id 的 IPv6 本地地址也要能取出端口"
        );
        assert_eq!(local_addr_port("localhost:8080"), Some(8080));
        assert_eq!(local_addr_port("[::1]:9000"), Some(9000));
        assert_eq!(local_addr_port(""), None);
        assert_eq!(local_addr_port("127.0.0.1"), None);
    }

    #[test]
    fn unknown_proxy_is_healthy() {
        // 没配健康检查的代理不该被拦住
        assert!(mon().is_healthy("whatever"));
    }

    /// Round 14：同名动态代理被面板替换后，旧配置留下的不健康状态必须被清掉。
    /// 否则新配置已经由服务端直接注册，客户端却仍按旧状态判它不健康。
    #[test]
    fn reset_clears_stale_unhealthy_state_for_replaced_proxy() {
        let m = mon();
        m.record("target", "target", true, 1);
        m.record("target", "target", false, 1);
        assert!(!m.is_healthy("target"), "前提：旧配置的探测状态是不健康");
        m.reset("target");
        assert!(
            m.is_healthy("target"),
            "替换后的新配置不再沿用旧探测的失败状态（未登记按健康处理）"
        );
        // 新配置后续的真实探测结果仍可重新登记状态。
        m.record("target", "target", false, 1);
        assert!(!m.is_healthy("target"));
    }

    #[test]
    fn needs_several_failures_before_giving_up() {
        let m = mon();
        m.record("p", "p", true, 3);
        assert!(m.is_healthy("p"));
        // 前两次失败只是抖动，仍然服务
        m.record("p", "p", false, 3);
        assert!(m.is_healthy("p"), "一次抖动不该让后端下线");
        m.record("p", "p", false, 3);
        assert!(m.is_healthy("p"));
        // 第三次达到阈值
        m.record("p", "p", false, 3);
        assert!(!m.is_healthy("p"), "连续失败到阈值必须下线");
    }

    #[test]
    fn one_success_clears_the_streak() {
        let m = mon();
        m.record("p", "p", false, 2);
        m.record("p", "p", false, 2);
        assert!(!m.is_healthy("p"));
        m.record("p", "p", true, 2);
        assert!(m.is_healthy("p"), "恢复后必须立刻重新服务");
        // 恢复一次之后又要重新累计
        m.record("p", "p", false, 2);
        assert!(m.is_healthy("p"));
        m.record("p", "p", false, 2);
        assert!(!m.is_healthy("p"));
    }

    #[tokio::test]
    async fn tcp_probe_detects_dead_ports() {
        // 端口几乎不可能有人监听
        assert!(!probe_tcp("127.0.0.1:1", Duration::from_millis(200), "").await);
    }

    #[tokio::test]
    async fn tcp_probe_detects_live_ports() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                if l.accept().await.is_err() {
                    break;
                }
            }
        });
        assert!(probe_tcp(&addr.to_string(), Duration::from_secs(2), "").await);
    }

    #[tokio::test]
    async fn http_probe_rejects_bad_status() {
        // 起一个只回 500 的小服务
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                use tokio::io::AsyncReadExt;
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(b"HTTP/1.1 500 Internal Server Error\r\n\r\n")
                    .await;
            }
        });
        assert!(
            !probe_http(&addr.to_string(), "/", &[], Duration::from_secs(2), "").await,
            "500 不能算健康"
        );
    }

    #[tokio::test]
    async fn http_probe_accepts_2xx() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                use tokio::io::AsyncReadExt;
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                    .await;
            }
        });
        assert!(
            probe_http(
                &addr.to_string(),
                "/healthz",
                &[],
                Duration::from_secs(2),
                ""
            )
            .await
        );
    }

    /// 最小 UDP DNS 应答器：A 查询按给定顺序返回（AAAA 回空）。
    async fn spawn_mock_dns_answers(answers: Vec<Ipv4Addr>) -> std::net::SocketAddr {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            loop {
                let Ok((n, peer)) = sock.recv_from(&mut buf).await else {
                    break;
                };
                let query = &buf[..n];
                if query.len() < 12 {
                    continue;
                }
                let mut pos = 12;
                while pos < query.len() && query[pos] != 0 {
                    pos += 1 + query[pos] as usize;
                }
                if pos + 5 > query.len() {
                    continue;
                }
                let qtype = u16::from_be_bytes([query[pos + 1], query[pos + 2]]);
                let question = &query[12..pos + 5];
                let answer = qtype == 1;
                let count = if answer { answers.len() as u16 } else { 0 };
                let mut resp = Vec::new();
                resp.extend_from_slice(&query[..2]);
                resp.extend_from_slice(&0x8180u16.to_be_bytes());
                resp.extend_from_slice(&1u16.to_be_bytes());
                resp.extend_from_slice(&count.to_be_bytes());
                resp.extend_from_slice(&0u16.to_be_bytes());
                resp.extend_from_slice(&0u16.to_be_bytes());
                resp.extend_from_slice(question);
                for ip in &answers {
                    resp.extend_from_slice(&[0xC0, 0x0C]);
                    resp.extend_from_slice(&1u16.to_be_bytes());
                    resp.extend_from_slice(&1u16.to_be_bytes());
                    resp.extend_from_slice(&60u32.to_be_bytes());
                    resp.extend_from_slice(&4u16.to_be_bytes());
                    resp.extend_from_slice(&ip.octets());
                }
                let _ = sock.send_to(&resp, peer).await;
            }
        });
        addr
    }

    /// 任意 A 查询都回 127.0.0.1，AAAA 回空。
    async fn spawn_mock_dns_loopback() -> std::net::SocketAddr {
        spawn_mock_dns_answers(vec![Ipv4Addr::LOCALHOST]).await
    }

    /// 回归（Round 9）：健康检查解析 `local_addr` 里的主机名时也要跟随
    /// `dnsServer`；原先走系统 resolver，只在自定义 DNS 里可解析的本地目标
    /// 会被误判成不健康。
    #[tokio::test]
    async fn tcp_probe_uses_configured_dns_server() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = l.accept().await {
                drop(stream);
            }
        });
        let dns = spawn_mock_dns_loopback().await;
        assert!(
            probe_tcp(
                &format!("health-dns-only.invalid:{}", live.port()),
                Duration::from_secs(2),
                &dns.to_string()
            )
            .await,
            "配了 dnsServer 时，健康检查必须能解析只在自定义 DNS 里的主机名"
        );
    }

    /// Round 10：多地址解析里**首地址黑洞**时，后续地址必须还能在同一个
    /// timeout 内被尝试。旧实现串行 `for addr { connect }`，首个黑洞地址
    /// 会吃掉整个 timeout，明明有可用的 127.0.0.1 也会被判不健康。
    #[tokio::test]
    async fn tcp_probe_happy_eyeballs_beats_blackholed_first_answer() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = l.accept().await {
                drop(stream);
            }
        });
        // 192.0.2.1 在真实网络里是黑洞（本机实测 connect 要 ~21s）；若环境
        // 直接回不可达也只会更快失败，不影响断言。
        let dns =
            spawn_mock_dns_answers(vec![Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::LOCALHOST]).await;
        let started = std::time::Instant::now();
        let ok = probe_tcp(
            &format!("blackhole-first.invalid:{}", live.port()),
            Duration::from_secs(3),
            &dns.to_string(),
        )
        .await;
        assert!(
            ok,
            "首地址黑洞时，后续可用的 127.0.0.1 必须被尝试（耗时 {:?}）",
            started.elapsed()
        );
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "必须在探测 timeout 内通过错峰拨号成功，实际 {:?}",
            started.elapsed()
        );
    }

    /// HTTP 探测同样要多地址错峰：连上首地址之前就卡死时，后面的地址也要试。
    #[tokio::test]
    async fn http_probe_happy_eyeballs_beats_blackholed_first_answer() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live = l.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                use tokio::io::AsyncReadExt;
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                    .await;
            }
        });
        let dns =
            spawn_mock_dns_answers(vec![Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::LOCALHOST]).await;
        let started = std::time::Instant::now();
        let ok = probe_http(
            &format!("blackhole-http.invalid:{}", live.port()),
            "/",
            &[],
            Duration::from_secs(3),
            &dns.to_string(),
        )
        .await;
        assert!(ok, "HTTP 探测也必须能在首地址黑洞时回退到后续地址");
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    /// 在指定 IPv4 地址上起一个假 HTTP 服务，按固定状态行应答（`None` =
    /// 收到连接后不给任何响应直接断开）。返回实际端口与 accept 次数。
    async fn spawn_http_probe_server(
        ip: Ipv4Addr,
        port: u16,
        reply: Option<&'static str>,
    ) -> (u16, Arc<std::sync::atomic::AtomicUsize>) {
        let l = tokio::net::TcpListener::bind((ip, port)).await.unwrap();
        let port = l.local_addr().unwrap().port();
        let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hits2 = hits.clone();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                hits2.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if let Some(reply) = reply {
                    tokio::spawn(async move {
                        use tokio::io::AsyncReadExt;
                        let mut buf = [0u8; 1024];
                        let _ = s.read(&mut buf).await;
                        let _ = s.write_all(reply.as_bytes()).await;
                    });
                }
                // reply=None：流在这里 drop，模拟回响应前复位 / EOF。
            }
        });
        (port, hits)
    }

    /// 两个 DNS 地址（127.0.0.1 → 127.0.0.2）指向同一端口：首地址按
    /// `first_reply` 应答，第二地址固定回 200。返回 `(探测结果, 首地址命中数,
    /// 第二地址命中数)`。
    async fn probe_two_addresses(first_reply: Option<&'static str>) -> (bool, usize, usize) {
        let (port, first_hits) = spawn_http_probe_server(Ipv4Addr::LOCALHOST, 0, first_reply).await;
        let second_ip = Ipv4Addr::new(127, 0, 0, 2);
        let (same_port, second_hits) = spawn_http_probe_server(
            second_ip,
            port,
            Some("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
        )
        .await;
        assert_eq!(same_port, port, "两个地址必须监听同一端口");
        let dns = spawn_mock_dns_answers(vec![Ipv4Addr::LOCALHOST, second_ip]).await;
        let ok = probe_http(
            &format!("two-address-http.invalid:{port}"),
            "/healthz",
            &[],
            Duration::from_secs(3),
            &dns.to_string(),
        )
        .await;
        let first = first_hits.load(std::sync::atomic::Ordering::SeqCst);
        let second = second_hits.load(std::sync::atomic::Ordering::SeqCst);
        (ok, first, second)
    }

    /// 回归（Round 12）：首地址 TCP 连上但返回非 2xx（500）时，必须把该地址
    /// 剔除并在同一 deadline 内继续尝试剩余的 A/AAAA 地址；第二地址回 200
    /// 时整次 HTTP 探测必须判健康。Round 10 的 Happy Eyeballs 改写只在
    /// 「连不上」时回退，连上之后拿到 500 就直接返回 false 了。
    #[tokio::test]
    async fn http_probe_falls_back_to_remaining_address_after_non_2xx() {
        let (ok, first, second) =
            probe_two_addresses(Some("HTTP/1.1 500 Internal Server Error\r\n\r\n")).await;
        assert!(
            ok,
            "首地址返回 500 后必须继续尝试剩余地址并接受第二地址的 200"
        );
        assert_eq!(first, 1, "必须先实际尝试 127.0.0.1");
        assert_eq!(second, 1, "必须回退到 127.0.0.2");
    }

    /// 回归（Round 12）：首地址返回畸形状态行，或连上后不发任何字节就断开
    /// （复位 / EOF）时，同样必须继续尝试剩余地址。此前这两类失败都会在
    /// 第一次尝试后直接判不健康，后面的可用地址永远没有机会。
    #[tokio::test]
    async fn http_probe_falls_back_after_malformed_status_or_reset() {
        let cases: [(&str, Option<&'static str>); 2] = [
            ("畸形状态行", Some("NOT-HTTP\r\n\r\n")),
            ("回响应前复位", None),
        ];
        for (label, reply) in cases {
            let (ok, first, second) = probe_two_addresses(reply).await;
            assert!(ok, "{label} 后必须继续尝试剩余地址并接受第二地址的 200");
            assert_eq!(first, 1, "{label}: 必须先尝试首地址");
            assert_eq!(second, 1, "{label}: 必须回退到第二个地址");
        }
    }

    /// DNS 解析时间必须计入探测 timeout：自定义 DNS 不回包时，探测应在
    /// timeout 附近返回，而不是先阻塞在 5 秒的 DNS 查询上再花一整份 timeout。
    #[tokio::test]
    async fn probe_timeout_covers_dns_resolution() {
        // 绑一个 UDP 端口但从不回包：自定义 DNS 查询会一直等。
        let silent_dns = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dns = silent_dns.local_addr().unwrap();
        let started = std::time::Instant::now();
        let ok = probe_tcp(
            "dns-silent.invalid:80",
            Duration::from_millis(300),
            &dns.to_string(),
        )
        .await;
        assert!(!ok, "DNS 没有响应时探测必须判失败");
        assert!(
            started.elapsed() < Duration::from_millis(1500),
            "DNS 解析必须计入 timeout（300ms），实际耗时 {:?}",
            started.elapsed()
        );
    }
}
